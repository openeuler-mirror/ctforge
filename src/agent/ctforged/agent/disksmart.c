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
