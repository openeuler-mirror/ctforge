/* 磁盘 SMART 原始数据采集（不依赖目标机 smartctl）
 *
 * 设计：agent 只负责取原始字节并 base64 上报，SMART/健康字段的
 * 解析与判定统一在服务端（后台）完成——目标系统无需安装任何工具。
 *
 * 通道：
 *   - NVMe   : 控制器字符设备 + NVME_IOCTL_ADMIN_CMD 读 SMART/Health Log(0x02)
 *   - SATA   : SG_IO ATA PASS-THROUGH(16) 读 IDENTIFY DEVICE(0xEC) /
 *              SMART READ DATA(0xB0/D0) / SMART RETURN STATUS(0xB0/DA)
 *   - virtio / usb / 其他：无直读通道，smart_error 留空由服务端按
 *     transport 标注「不支持」，整盘信息仍来自 sysfs。
 *
 * 全部基于 /sys、/proc 与 ioctl，最小化外部依赖。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <scsi/sg.h>
#include <linux/nvme_ioctl.h>
#include <time.h>
#include <pthread.h>

#define DS_MAX_DISKS   32
#define DS_BUF_SZ      (256 * 1024)

/* ---- 小工具 ---- */

static char *dsEsc(const char *s) {
    if (!s) return strdup("");
    size_t cap = strlen(s) * 2 + 2, n = 0;
    char *out = malloc(cap);
    if (!out) return strdup("");
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\') { out[n++] = '\\'; out[n++] = *p; }
        else if (*p == '\n' || *p == '\t' || *p == '\r' || (unsigned char)*p < 0x20) out[n++] = ' ';
        else out[n++] = *p;
    }
    out[n] = 0;
    return out;
}

/* 读文件首行并去空白 */
static void dsReadLine(const char *path, char *buf, size_t sz) {
    buf[0] = 0;
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (!fgets(buf, (int)sz, f)) buf[0] = 0;
    fclose(f);
    size_t n = strlen(buf);
    while (n && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == ' ')) buf[--n] = 0;
    /* 去头部空白 */
    char *p = buf;
    while (*p == ' ') p++;
    if (p != buf) memmove(buf, p, strlen(p) + 1);
}

static unsigned long long dsReadULL(const char *path) {
    char buf[64];
    dsReadLine(path, buf, sizeof(buf));
    return strtoull(buf, NULL, 0);
}

/* 单调时钟毫秒：SMART 命令可能触发休眠盘唤醒（10-30s），全量采集
 * 必须有总预算，超预算的盘标注跳过，保证整体总能快速返回。 */
static unsigned long long dsNowMs(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
}

/* ---- ATA PASS-THROUGH(16) ---- */

/* PIO Data-In：读 1 扇区（512B）到 out512。
 * CDB 布局按 SAT/内核 libata-scsi.c 的 ATA PASS-THROUGH(16) 解码：
 * [3]=FEATURES(15:8) [4]=FEATURES(7:0)，[5]=COUNT(15:8) [6]=COUNT(7:0)，
 * [7]/[8]=LBA_LOW(15:8/7:0)，[9]/[10]=LBA_MID，[11]/[12]=LBA_HIGH，
 * [13]=DEVICE [14]=COMMAND。SMART 子命令签名：LBA_MID=0x4F, LBA_HIGH=0xC2。 */
static int ata_pt16_pio_read(int fd, unsigned char feat, unsigned char lba_lo,
                             unsigned char lba_mid, unsigned char lba_hi,
                             unsigned char dev_reg, unsigned char cmd,
                             unsigned char *out512, char *errbuf, size_t errsz) {
    unsigned char cdb[16] = {0};
    cdb[0] = 0x85;   /* ATA PASS-THROUGH (16) */
    cdb[1] = 0x08;   /* PROTOCOL: PIO Data-In (4<<1) */
    cdb[2] = 0x0E;   /* T_LENGTH=SECTOR_COUNT, BYT_BLOK=块, T_DIR=设备→主机 */
    cdb[4] = feat;   /* FEATURES (7:0) */
    cdb[6] = 1;      /* SECTOR_COUNT (7:0) */
    cdb[8] = lba_lo; cdb[10] = lba_mid; cdb[12] = lba_hi;
    cdb[13] = dev_reg; cdb[14] = cmd;

    unsigned char sense[64] = {0};
    sg_io_hdr_t io;
    memset(&io, 0, sizeof(io));
    io.interface_id = 'S';
    io.cmd_len = 16;
    io.mx_sb_len = sizeof(sense);
    io.dxfer_direction = SG_DXFER_FROM_DEV;
    io.dxfer_len = 512;
    io.dxferp = out512;
    io.cmdp = cdb;
    io.sbp = sense;
    io.timeout = 5000;
    if (ioctl(fd, SG_IO, &io) < 0) {
        snprintf(errbuf, errsz, "SG_IO: %s", strerror(errno));
        return -1;
    }
    if (io.status != 0 || io.host_status != 0 || io.driver_status != 0) {
        snprintf(errbuf, errsz, "ata status=0x%02x host=0x%02x drv=0x%02x",
                 io.status, io.host_status, io.driver_status);
        return -2;
    }
    return 0;
}

/* Non-Data + CK_COND：SMART RETURN STATUS，从 sense 的
 * ATA RETURN 描述符(0x09)取回 LBA_MID/HIGH 原始字节。
 * 判定规则（是否越过阈值）由服务端解释。 */
static int ata_pt16_return_status(int fd, unsigned char *mid, unsigned char *high,
                                  char *errbuf, size_t errsz) {
    unsigned char cdb[16] = {0};
    cdb[0] = 0x85;
    cdb[1] = 0x06;   /* PROTOCOL: Non-Data (3<<1) */
    cdb[2] = 0x20;   /* T_LENGTH=0, CK_COND=1 */
    cdb[4] = 0xDA;   /* SMART RETURN STATUS (FEATURES) */
    cdb[10] = 0x4F; cdb[12] = 0xC2;  /* SMART LBA_MID/HIGH 签名 */
    cdb[13] = 0x00; cdb[14] = 0xB0;  /* device | SMART */

    unsigned char sense[128] = {0};
    sg_io_hdr_t io;
    memset(&io, 0, sizeof(io));
    io.interface_id = 'S';
    io.cmd_len = 16;
    io.mx_sb_len = sizeof(sense);
    io.dxfer_direction = SG_DXFER_NONE;
    io.cmdp = cdb;
    io.sbp = sense;
    io.timeout = 5000;
    if (ioctl(fd, SG_IO, &io) < 0) {
        snprintf(errbuf, errsz, "SG_IO: %s", strerror(errno));
        return -1;
    }
    /* CK_COND 下正常完成：status=0x02（CHECK CONDITION），sense 为
     * current 格式(0x72/0x73)且 sense key ∈ {NO_SENSE, RECOVERED} */
    if (io.sb_len_wr < 8 || (sense[0] != 0x72 && sense[0] != 0x73) || sense[1] > 1) {
        snprintf(errbuf, errsz, "return status sense invalid (st=0x%02x key=0x%02x)",
                 io.status, sense[1]);
        return -3;
    }
    /* 描述符区从 offset 8 起：[type, len, data...]；找 0x09 ATA RETURN。
     * 数据块 12 字节（SAT）：[extend, error, res, res, lba_low(7:0),
     * lba_mid(15:8), lba_high(7:0), lba_mid(7:0), lba_low(15:8),
     * lba_high(15:8)... 布局以 smartctl -r ioctl 的 sense dump 为准：
     * d[7]=LBA_MID(7:0)、d[9]=LBA_HIGH(7:0)、d[10]=device、d[11]=status
     * （已在真实盘上验证：LM=0x4F / LH=0xC2 / DEV=0x40 / STS=0x50） */
    size_t off = 8;
    while (off + 1 < io.sb_len_wr) {
        unsigned char t = sense[off], l = sense[off + 1];
        if (t == 0x09 && l >= 12 && off + 2 + l <= io.sb_len_wr) {
            const unsigned char *d = sense + off + 2;
            *mid = d[7];   /* LBA_MID (7:0) */
            *high = d[9];  /* LBA_HIGH (7:0) */
            return 0;
        }
        off += 2 + l;
    }
    snprintf(errbuf, errsz, "ata return descriptor not found");
    return -4;
}

/* ---- NVMe SMART/Health Log ---- */

/* 块设备名 nvmeXnY → 控制器字符设备 /dev/nvmeX */
static int nvme_ctrl_from_block(const char *blk, char *out, size_t outsz) {
    if (strncmp(blk, "nvme", 4) != 0) return -1;
    size_t i = 4;
    if (!isdigit((unsigned char)blk[i])) return -1;
    while (isdigit((unsigned char)blk[i])) i++;
    if (blk[i] != 'n') return -1;
    snprintf(out, outsz, "/dev/%.*s", (int)i, blk);
    return 0;
}

/* ctrl：控制器字符设备（如 /dev/nvme0）；out512：512 字节健康日志 */
static int nvme_health_raw(const char *ctrl, unsigned char *out512) {
    int fd = open(ctrl, O_RDONLY);
    if (fd < 0) return -1;
    struct nvme_admin_cmd c;
    memset(&c, 0, sizeof(c));
    c.opcode = 0x02;            /* NVME_ADMIN_GET_LOG_PAGE */
    c.nsid = 0xFFFFFFFF;        /* SMART/Health 为控制器级日志 */
    c.addr = (unsigned long)out512;
    c.data_len = 512;
    c.cdw10 = ((512 / 4 - 1) << 16) | 0x02; /* NUMD | LID=0x02 */
    c.timeout_ms = 5000;
    int rc = ioctl(fd, NVME_IOCTL_ADMIN_CMD, &c) < 0 ? -2 : 0;
    close(fd);
    return rc;
}

/* ---- 设备枚举 ---- */

/* 候选物理盘：排除虚拟/环回/软设备；nbd 由 link 判定排除 */
static int is_candidate(const char *name) {
    if (!strncmp(name, "loop", 4) || !strncmp(name, "ram", 3) ||
        !strncmp(name, "zram", 4) || !strncmp(name, "sr", 2) ||
        !strncmp(name, "dm-", 3) || !strncmp(name, "md", 2) ||
        !strncmp(name, "nbd", 3) || !strncmp(name, "bcache", 6) ||
        !strncmp(name, "pmem", 4) || !strncmp(name, "sdz_dummy", 9))
        return 0;
    return 1;
}

/* 传输类型：优先 readlink 判定，名字前缀兜底 */
static void detect_transport(const char *name, char *out, size_t outsz) {
    char path[256], link[512] = "";
    snprintf(path, sizeof(path), "/sys/block/%s", name);
    ssize_t n = readlink(path, link, sizeof(link) - 1);
    if (n > 0) link[n] = 0;
    if (strstr(link, "/nvme/") || !strncmp(name, "nvme", 4))
        snprintf(out, outsz, "nvme");
    else if (!strncmp(name, "vd", 2) || !strncmp(name, "xvd", 3) || strstr(link, "/virtio/"))
        snprintf(out, outsz, "virtio");
    else if (strstr(link, "/usb"))
        snprintf(out, outsz, "usb");
    else if (strstr(link, "/ata") || !strncmp(name, "sd", 2) || !strncmp(name, "hd", 2))
        snprintf(out, outsz, "sata");
    else if (strstr(link, "/nvme-subsystem"))
        snprintf(out, outsz, "nvme");
    else
        snprintf(out, outsz, "unknown");
}

/* ---- 单盘 SMART 原始提取 ---- */

typedef struct {
    char name[64];
    char device[96];
    char model[128];
    char serial[128];
    char firmware[64];
    unsigned long long size_bytes;
    int rotational;
    char transport[24];
    char mount_on[192];
    char smart_format[20];   /* nvme_health / ata_smart / "" */
    char smart_raw[760];     /* base64(512B) */
    char identify_raw[760];  /* base64(512B)，ATA 专用 */
    int  status_mid;         /* SMART RETURN STATUS 原始字节 */
    int  status_high;
    char smart_error[128];
} ds_disk;

/* deadline_ms 为采集预算绝对时刻（dsNowMs 口径）；SMART 命令可能触发
 * 休眠盘唤醒而长时间阻塞，超预算的命令/整盘跳过并标注原因。 */
static void extract_smart(ds_disk *d, unsigned long long deadline_ms) {
    unsigned char buf512[512];

    if (dsNowMs() >= deadline_ms) {
        snprintf(d->smart_error, sizeof(d->smart_error), "smart collection skipped: time budget exceeded");
        return;
    }

    if (!strcmp(d->transport, "nvme")) {
        char ctrl[64];
        if (nvme_ctrl_from_block(d->name, ctrl, sizeof(ctrl)) != 0) {
            snprintf(d->smart_error, sizeof(d->smart_error), "bad nvme block name");
            return;
        }
        int rc = nvme_health_raw(ctrl, buf512);
        if (rc == 0) {
            char *b64 = ctc_base64_encode(buf512, 512);
            if (b64) { snprintf(d->smart_raw, sizeof(d->smart_raw), "%s", b64); free(b64); }
            snprintf(d->smart_format, sizeof(d->smart_format), "nvme_health");
        } else {
            snprintf(d->smart_error, sizeof(d->smart_error), "nvme ioctl: %s", rc == -1 ? strerror(errno) : "failed");
        }
        return;
    }

    if (!strcmp(d->transport, "sata")) {
        char err[160] = "";
        int fd = open(d->device, O_RDONLY | O_NONBLOCK);
        if (fd < 0) {
            snprintf(d->smart_error, sizeof(d->smart_error), "open %s: %s", d->device, strerror(errno));
            return;
        }
        /* IDENTIFY DEVICE(0xEC)：型号/序列号/固件等由服务端解析 */
        memset(buf512, 0, sizeof(buf512));
        if (ata_pt16_pio_read(fd, 0x00, 0, 0, 0, 0x00, 0xEC, buf512, err, sizeof(err)) == 0) {
            char *b64 = ctc_base64_encode(buf512, 512);
            if (b64) { snprintf(d->identify_raw, sizeof(d->identify_raw), "%s", b64); free(b64); }
        }
        /* SMART READ DATA(0xB0/D0，LBA_MID=0x4F LBA_HIGH=0xC2) */
        memset(buf512, 0, sizeof(buf512));
        if (dsNowMs() < deadline_ms &&
            ata_pt16_pio_read(fd, 0xD0, 0x00, 0x4F, 0xC2, 0x00, 0xB0, buf512, err, sizeof(err)) == 0) {
            char *b64 = ctc_base64_encode(buf512, 512);
            if (b64) { snprintf(d->smart_raw, sizeof(d->smart_raw), "%s", b64); free(b64); }
            snprintf(d->smart_format, sizeof(d->smart_format), "ata_smart");
            /* 整体健康位：RETURN STATUS（原始字节，服务端判定） */
            unsigned char mid = 0, high = 0;
            if (dsNowMs() < deadline_ms &&
                ata_pt16_return_status(fd, &mid, &high, err, sizeof(err)) == 0) {
                d->status_mid = mid;
                d->status_high = high;
            }
        } else {
            snprintf(d->smart_error, sizeof(d->smart_error),
                     "%s", err[0] ? err : "smart collection skipped: time budget exceeded");
        }
        close(fd);
        return;
    }
    /* virtio/usb/其他：无直读通道，smart_format 留空 */
}

/* ---- 挂载点（/proc/mounts 前缀匹配，取第一个） ---- */

static void find_mount(const char *name, char *out, size_t outsz) {
    out[0] = 0;
    FILE *f = fopen("/proc/mounts", "r");
    if (!f) return;
    char dev[160], mnt[256], fst[64];
    size_t nl = strlen(name);
    while (fscanf(f, "%159s %255s %63s %*[^\n]\n", dev, mnt, fst) == 3) {
        if (strncmp(dev, "/dev/", 5) != 0) continue;
        const char *base = dev + 5;
        if (strncmp(base, name, nl) != 0) continue;
        char next = base[nl];
        if (next == 0 || isdigit((unsigned char)next) || next == 'p') {
            snprintf(out, outsz, "%s", mnt);
            break;
        }
    }
    fclose(f);
}

/* ---- 快照采集：完整跑一遍磁盘清单 + SMART 直读，产出含时间戳的 JSON ---- */

static char *ds_collect_snapshot(void) {
    ds_disk disks[DS_MAX_DISKS];
    int nd = 0;
    unsigned long long t0 = dsNowMs();
    /* 采集预算：sysfs 基础信息照常读取；SMART 直读（可能触发休眠盘
     * 唤醒，单盘最坏 3×5s 超时）超预算即跳过并在 smart_error 标注，
     * 保证整体返回时间有上界，不拖死 agent 事件循环与 server 等待。 */
    const unsigned long long budget_ms = 8000ULL;

    DIR *dir = opendir("/sys/block");
    if (dir) {
        const struct dirent *e;
        while ((e = readdir(dir)) && nd < DS_MAX_DISKS) {
            if (e->d_name[0] == '.') continue;
            if (!is_candidate(e->d_name)) continue;
            ds_disk *d = &disks[nd];
            memset(d, 0, sizeof(*d));
            snprintf(d->name, sizeof(d->name), "%s", e->d_name);
            snprintf(d->device, sizeof(d->device), "/dev/%s", e->d_name);
            char p[192];

            /* 基础信息（sysfs，部分设备可能缺字段） */
            snprintf(p, sizeof(p), "/sys/block/%s/device/model", d->name);
            dsReadLine(p, d->model, sizeof(d->model));
            snprintf(p, sizeof(p), "/sys/block/%s/device/serial", d->name);
            dsReadLine(p, d->serial, sizeof(d->serial));
            snprintf(p, sizeof(p), "/sys/block/%s/device/rev", d->name);
            dsReadLine(p, d->firmware, sizeof(d->firmware));
            snprintf(p, sizeof(p), "/sys/block/%s/queue/rotational", d->name);
            d->rotational = (int)dsReadULL(p);
            /* size：512 字节扇区数 */
            snprintf(p, sizeof(p), "/sys/block/%s/size", d->name);
            d->size_bytes = dsReadULL(p) * 512ULL;

            detect_transport(d->name, d->transport, sizeof(d->transport));
            find_mount(d->name, d->mount_on, sizeof(d->mount_on));
            extract_smart(d, t0 + budget_ms);
            nd++;
        }
        closedir(dir);
    }

    /* 组装 JSON */
    char *out = malloc(DS_BUF_SZ);
    if (!out) return strdup("{\"error\":\"oom\"}");
    size_t n = 0;
    n += snprintf(out + n, DS_BUF_SZ - n, "{\"disks\":[");
    for (int i = 0; i < nd; i++) {
        const ds_disk *d = &disks[i];
        char *e_model = dsEsc(d->model), *e_serial = dsEsc(d->serial);
        char *e_fw = dsEsc(d->firmware), *e_mount = dsEsc(d->mount_on);
        char *e_err = dsEsc(d->smart_error), *e_fmt = dsEsc(d->smart_format);
        char *e_raw = dsEsc(d->smart_raw), *e_id = dsEsc(d->identify_raw);
        /* 条目预留必须覆盖单条真实最坏：字面 ~213 + name 63 + device 95
         * + model/serial/firmware/mount/error 转义翻倍 ~1273 + base64 对
         * 684×2（base64 字母表无引号反斜杠，不翻倍）+ 数值 ~60 ≈ 2930。
         * 此前 2048 沿用 hardware 条目口径、未计入 base64 对——当前被
         * DS_MAX_DISKS=32 掩盖（32×2930 ≈ 94K 填不满 256K，n 到不了
         * 截断窗口），但预留正是尾部 "]," append 不越界的承重不变量
         * （截断会让 n 越过 DS_BUF_SZ，`DS_BUF_SZ - n` 下溢成巨大 size）。
         * 对齐同族（disks/net/pci/usb/disk_io）的「预留=真实最坏」约定。 */
        if (n + 4096 > DS_BUF_SZ) {
            free(e_model); free(e_serial); free(e_fw); free(e_mount);
            free(e_err); free(e_fmt); free(e_raw); free(e_id);
            break;
        }
        if (i > 0) n += snprintf(out + n, DS_BUF_SZ - n, ",");
        n += snprintf(out + n, DS_BUF_SZ - n,
            "{\"name\":\"%s\",\"device\":\"%s\",\"model\":\"%s\",\"serial\":\"%s\","
            "\"firmware\":\"%s\",\"size_bytes\":%llu,\"rotational\":%d,\"transport\":\"%s\","
            "\"mount_on\":\"%s\",\"smart_format\":\"%s\",\"smart_raw\":\"%s\","
            "\"identify_raw\":\"%s\",\"ata_status_mid\":%d,\"ata_status_high\":%d,"
            "\"smart_error\":\"%s\"}",
            d->name, d->device, e_model, e_serial, e_fw,
            d->size_bytes, d->rotational, d->transport, e_mount,
            e_fmt, e_raw, e_id, d->status_mid, d->status_high, e_err);
        free(e_model); free(e_serial); free(e_fw); free(e_mount);
        free(e_err); free(e_fmt); free(e_raw); free(e_id);
    }
    snprintf(out + n, DS_BUF_SZ - n, "],\"collected_at\":%lld}", (long long)time(NULL));
    return out;
}

/* ---- 快照缓存：后台线程周期刷新，请求直接回最近快照（打开零等待） ---- */

static pthread_mutex_t g_ds_mu = PTHREAD_MUTEX_INITIALIZER;
static char *g_ds_json = NULL;   /* 最近完整快照（含 collected_at） */
static int   g_ds_started = 0;   /* 后台刷新线程是否已启动 */

char *ctc_disk_smart_json(void) {
    pthread_mutex_lock(&g_ds_mu);
    char *snap = g_ds_json ? strdup(g_ds_json) : NULL;
    int started = g_ds_started;
    pthread_mutex_unlock(&g_ds_mu);
    if (snap) return snap;
    if (started) return strdup("{\"disks\":[],\"collected_at\":0}"); /* 首个快照采集中 */
    return ds_collect_snapshot(); /* 后台未启动（调试/单测）：同步采集兜底 */
}

/* ---- 后台周期刷新：独立线程采集，不阻塞主事件循环（心跳/命令照常） ---- */

/* 刷新间隔：SMART 属性变化缓慢，5 分钟足够新鲜；采集自带 8s 预算，
 * 即便遇到慢盘也有上界，且在独立线程执行，不影响主循环响应 */
#define DS_REFRESH_SEC 300

static void *ds_refresh_loop(void *unused) {
    (void)unused;
    for (;;) {
        char *snap = ds_collect_snapshot();
        if (snap) {
            pthread_mutex_lock(&g_ds_mu);
            free(g_ds_json);
            g_ds_json = snap;
            pthread_mutex_unlock(&g_ds_mu);
        }
        sleep(DS_REFRESH_SEC);
    }
    return NULL;
}

int ctc_disk_smart_start(void) {
    pthread_mutex_lock(&g_ds_mu);
    if (g_ds_started) {
        pthread_mutex_unlock(&g_ds_mu);
        return 0;
    }
    g_ds_started = 1;
    pthread_mutex_unlock(&g_ds_mu);
    pthread_t tid;
    if (pthread_create(&tid, NULL, ds_refresh_loop, NULL) != 0) {
        pthread_mutex_lock(&g_ds_mu);
        g_ds_started = 0;
        pthread_mutex_unlock(&g_ds_mu);
        return -1;
    }
    pthread_detach(tid);
    return 0;
}
