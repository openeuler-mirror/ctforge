/* 硬件信息与磁盘 IO 采集
 * 全部基于 /sys、/proc、dmidecode（可选），最小化外部依赖。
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
#include <time.h>

static char *hEsc(const char *s) {
    if (!s) return strdup("");
    size_t cap = strlen(s) * 2 + 2, n = 0;
    char *out = malloc(cap);
    if (!out) return strdup("");
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\') { out[n++] = '\\'; out[n++] = *p; }
        else if (*p == '\n' || *p == '\t' || *p == '\r') { out[n++] = ' '; }
        else if ((unsigned char)*p < 0x20) { out[n++] = ' '; }
        else out[n++] = *p;
    }
    out[n] = 0;
    return out;
}

/* 读文件首行并去空白 */
static void readFirstLine(const char *path, char *buf, size_t sz) {
    buf[0] = 0;
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (!fgets(buf, (int)sz, f)) buf[0] = 0;
    fclose(f);
    size_t n = strlen(buf);
    while (n && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == ' ')) buf[--n] = 0;
}

/* ---- CPU ---- */
static void collectCPU(char *model, size_t msz, int *cores, int *threads, double *mhz) {
    model[0] = 0; *cores = 0; *threads = 0; *mhz = 0;

    FILE *f = fopen("/proc/cpuinfo", "r");
    if (f) {
        char line[512];
        int phys_ids[256] = {0}, core_ids_seen = 0;
        int cpu_cores_field = 0, siblings = 0;
        int last_phys = -1, last_core = -1;
        int pairs[512][2]; int npairs = 0;
        while (fgets(line, sizeof(line), f)) {
            if (!strncmp(line, "model name", 10) && !model[0]) {
                char *c = strchr(line, ':');
                if (c) { c++; while (*c == ' ') c++; snprintf(model, msz, "%s", c);
                         size_t n = strlen(model);
                         while (n && (model[n-1]=='\n'||model[n-1]=='\r')) model[--n]=0; }
            } else if (!strncmp(line, "cpu cores", 9)) {
                const char *c = strchr(line, ':'); if (c) cpu_cores_field = atoi(c+1);
            } else if (!strncmp(line, "siblings", 8)) {
                const char *c = strchr(line, ':'); if (c) siblings = atoi(c+1);
            } else if (!strncmp(line, "physical id", 11)) {
                const char *c = strchr(line, ':'); if (c) last_phys = atoi(c+1);
            } else if (!strncmp(line, "core id", 7)) {
                const char *c = strchr(line, ':'); if (c) last_core = atoi(c+1);
            } else if (!strncmp(line, "cpu MHz", 7)) {
                const char *c = strchr(line, ':'); if (c && *mhz == 0) *mhz = atof(c+1);
            } else if (line[0] == '\n') {
                /* 一个处理器块结束 */
                if (last_phys >= 0 && last_core >= 0 && npairs < 512) {
                    pairs[npairs][0] = last_phys; pairs[npairs][1] = last_core; npairs++;
                }
                (*threads)++;
                last_phys = last_core = -1;
            }
        }
        fclose(f);

        /* 去重 (phys, core) 得到物理核数 */
        int uniq = 0;
        for (int i = 0; i < npairs; i++) {
            int dup = 0;
            for (int j = 0; j < i; j++)
                if (pairs[j][0] == pairs[i][0] && pairs[j][1] == pairs[i][1]) { dup = 1; break; }
            if (!dup) uniq++;
        }
        if (uniq > 0) *cores = uniq;
        else if (cpu_cores_field > 0) *cores = cpu_cores_field;
        else *cores = *threads > 0 ? *threads : 1;

        (void)phys_ids; (void)core_ids_seen; (void)siblings;
    }
    if (*threads == 0) {
        long n = sysconf(_SC_NPROCESSORS_ONLN);
        *threads = n > 0 ? (int)n : 1;
        if (*cores == 0) *cores = *threads;
    }
}

/* ---- 内存 ---- */
static void collectMem(uint64_t *mem_kb, uint64_t *swap_kb) {
    *mem_kb = 0; *swap_kb = 0;
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return;
    char key[64]; unsigned long long v; char unit[16];
    while (fscanf(f, "%63s %llu %15s", key, &v, unit) == 3) {
        if (!strcmp(key, "MemTotal:")) *mem_kb = v;
        else if (!strcmp(key, "SwapTotal:")) *swap_kb = v;
    }
    fclose(f);
}

/* ---- 磁盘 ---- */
static void collectDisks(char *out, size_t outsz) {
    size_t n = 0;
    n += snprintf(out + n, outsz - n, "[");

    /* 1) lsblk 获取物理盘大小型号 */
    typedef struct { char name[64]; char model[128]; double size_gb; int rot; } DiskRec;
    DiskRec disks[64]; int nd = 0;

    FILE *f = popen("lsblk -dbno NAME,SIZE,MODEL,ROTA 2>/dev/null | head -40", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f) && nd < 64) {
            char name[64] = {0}, model[128] = {0};
            unsigned long long bytes = 0; int rota = 0;
            /* 格式：sda  512110190592  Samsung SSD 860 1
             * MODEL 可能含空格，故从尾部解析 rota 和 size */
            char *tok = strtok(line, " \n");
            if (!tok) continue;
            snprintf(name, sizeof(name), "%s", tok);
            tok = strtok(NULL, " \n");
            if (!tok) continue;
            bytes = strtoull(tok, NULL, 10);
            /* 剩余部分是 model + rota（最后一段是 rota） */
            char rest[256] = {0};
            const char *p = tok + strlen(tok) + 1;
            snprintf(rest, sizeof(rest), "%s", p);
            size_t rl = strlen(rest);
            while (rl && (rest[rl-1]=='\n'||rest[rl-1]==' ')) rest[--rl]=0;
            char *lastsp = strrchr(rest, ' ');
            if (lastsp) {
                rota = atoi(lastsp + 1);
                *lastsp = 0;
            }
            snprintf(model, sizeof(model), "%s", rest);
            /* 跳过 loop/ram/sr/zram 设备 */
            if (!strncmp(name, "loop", 4) || !strncmp(name, "ram", 3) || !strncmp(name, "sr", 2) ||
                !strncmp(name, "zram", 4) || !strncmp(name, "dm-", 3))
                continue;
            /* disks[nd] gets every member written here before
             * nd is bumped, and reads after the loop stay below
             * nd. The legacy cppcheck engine cannot correlate
             * loop-indexed aggregate writes with later reads and
             * reports a false uninitialized access; clang
             * --analyze and gcc -fanalyzer both stay clean.
             * Proven false positive, suppressed. */
            // cppcheck-suppress legacyUninitvar
            snprintf(disks[nd].name, sizeof(disks[nd].name), "%s", name);
            snprintf(disks[nd].model, sizeof(disks[nd].model), "%s", model);
            disks[nd].size_gb = (double)bytes / 1024.0 / 1024.0 / 1024.0;
            disks[nd].rot = rota;
            nd++;
        }
        pclose(f);
    }

    /* 2) 挂载点映射 / 文件系统 */
    typedef struct { char dev[64]; char mount[128]; char fstype[32]; } MountRec;
    MountRec mounts[128]; int nm = 0;
    FILE *mf = fopen("/proc/mounts", "r");
    if (mf) {
        char dev[128], mnt[256], fst[64];
        while (fscanf(mf, "%127s %255s %63s %*[^\n]\n", dev, mnt, fst) == 3 && nm < 128) {
            if (strncmp(dev, "/dev/", 5) != 0) continue;
            /* mounts[nm] gets every member written here before
             * nm is bumped, and reads after the loop stay below
             * nm. Same legacy-engine loop-index imprecision as
             * the disks loop above; both path-sensitive analyzers
             * stay clean. Proven false positive, suppressed. */
            // cppcheck-suppress legacyUninitvar
            snprintf(mounts[nm].dev, sizeof(mounts[nm].dev), "%s", dev);
            snprintf(mounts[nm].mount, sizeof(mounts[nm].mount), "%s", mnt);
            snprintf(mounts[nm].fstype, sizeof(mounts[nm].fstype), "%s", fst);
            nm++;
        }
        fclose(mf);
    }

    for (int i = 0; i < nd; i++) {
        const char *type = disks[i].rot ? "hdd" : "ssd";
        /* Reserve the full worst-case entry (escaped name+model ~384,
         * mount point 256, fs type 64, literals ~120): 512 was not
         * enough and the unguarded mount append could push n past
         * outsz, underflowing outsz - n on the next write.
         * Guard BEFORE the hEsc allocations: a break placed after
         * them would skip the trailing free and leak both strings
         * (the net loop below already guards before allocating). */
        if (n + 1024 > outsz) break;
        char *e_name = hEsc(disks[i].name);
        char *e_model = hEsc(disks[i].model);
        if (i > 0) n += snprintf(out + n, outsz - n, ",");
        n += snprintf(out + n, outsz - n,
            "{\"name\":\"%s\",\"model\":\"%s\",\"size_gb\":%.1f,\"type\":\"%s\"",
            e_name, e_model, disks[i].size_gb, type);

        /* 找该盘的分区挂载点（/dev/sdaN 或 /dev/nvme0n1pN） */
        for (int j = 0; j < nm; j++) {
            if (strncmp(mounts[j].dev, "/dev/", 5) != 0) continue;
            const char *base = mounts[j].dev + 5;
            if (strncmp(base, disks[i].name, strlen(disks[i].name)) != 0) continue;
            /* 前缀匹配且下一个字符是数字或 p（分区） */
            char next = base[strlen(disks[i].name)];
            if (next == 0 || isdigit((unsigned char)next) || next == 'p') {
                char *e_m = hEsc(mounts[j].mount);
                char *e_f = hEsc(mounts[j].fstype);
                n += snprintf(out + n, outsz - n,
                    ",\"mount_on\":\"%s\",\"fs_type\":\"%s\"", e_m, e_f);
                free(e_m); free(e_f);
                break;
            }
        }
        n += snprintf(out + n, outsz - n, "}");
        free(e_name); free(e_model);
    }
    snprintf(out + n, outsz - n, "]");
}

/* ---- 网卡 ---- */
static void collectNetCards(char *out, size_t outsz) {
    size_t n = 0;
    n += snprintf(out + n, outsz - n, "[");
    DIR *d = opendir("/sys/class/net");
    if (!d) { snprintf(out + n, outsz - n, "]"); return; }
    const struct dirent *e;
    int first = 1;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        if (!strcmp(e->d_name, "lo")) continue;
        if (!strncmp(e->d_name, "docker", 6) || !strncmp(e->d_name, "veth", 4) ||
            !strncmp(e->d_name, "br-", 3)) continue;

        /* Worst-case entry (escaped name 510 + mac 128 + speed 64 +
         * driver 256 + literals) is ~1KB: reserve it or stop, so the
         * accumulation can never wrap past outsz (a truncated snprintf
         * returns the would-be length and outsz - n would underflow).
         */
        if (n + 1024 > outsz) break;
        char path[256], mac[64] = "", speed[32] = "", driver[128] = "";
        char link[512] = "";
        snprintf(path, sizeof(path), "/sys/class/net/%s/address", e->d_name);
        readFirstLine(path, mac, sizeof(mac));
        snprintf(path, sizeof(path), "/sys/class/net/%s/speed", e->d_name);
        readFirstLine(path, speed, sizeof(speed));
        if (speed[0] == 0 || atoi(speed) <= 0) snprintf(speed, sizeof(speed), "-");
        /* driver 是符号链接 */
        snprintf(path, sizeof(path), "/sys/class/net/%s/device/driver", e->d_name);
        ssize_t ln = readlink(path, link, sizeof(link) - 1);
        if (ln > 0) {
            link[ln] = 0;
            const char *slash = strrchr(link, '/');
            snprintf(driver, sizeof(driver), "%s", slash ? slash + 1 : link);
        }

        char *e_n = hEsc(e->d_name), *e_mac = hEsc(mac), *e_sp = hEsc(speed), *e_dr = hEsc(driver);
        if (!first) n += snprintf(out + n, outsz - n, ",");
        n += snprintf(out + n, outsz - n,
            "{\"name\":\"%s\",\"mac\":\"%s\",\"speed\":\"%s\",\"driver\":\"%s\"}",
            e_n, e_mac, e_sp, e_dr);
        free(e_n); free(e_mac); free(e_sp); free(e_dr);
        first = 0;
    }
    closedir(d);
    snprintf(out + n, outsz - n, "]");
}

/* ---- 主板 / BIOS / 虚拟化 ---- */
static void collectSysInfo(char *bios, size_t bsz, char *board, size_t brsz, char *virt, size_t vsz) {
    bios[0] = 0; board[0] = 0; virt[0] = 0;
    readFirstLine("/sys/class/dmi/id/bios_vendor", bios, bsz);
    readFirstLine("/sys/class/dmi/id/board_name", board, brsz);

    /* 虚拟化检测 */
    if (access("/.dockerenv", F_OK) == 0) snprintf(virt, vsz, "docker");
    else if (access("/run/.containerenv", F_OK) == 0) snprintf(virt, vsz, "podman");
    else {
        FILE *f = fopen("/proc/cpuinfo", "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                if (strstr(line, " hypervisor") || strstr(line, "hypervisor ")) {
                    snprintf(virt, vsz, "hypervisor");
                    break;
                }
            }
            fclose(f);
        }
        if (!virt[0]) snprintf(virt, vsz, "bare-metal");
    }
}

/* ---- PCI / USB 设备枚举：sysfs 直读 + hwdata ids 查名 ----
 *
 * pci.ids 与 usb.ids 同构：4 位 hex 的 vendor 行 + 缩进的 device 行，
 * 缺少名称数据时所有查找优雅退化为空（前端回显裸 ID）。
 * 数据库懒加载一次常驻（首次硬件请求时读入，约 1.4MB），失败不重试。
 */

typedef struct {
    char *buf;   /* 文件整体内容，行间以 \0 截断复用为字符串 */
    long  len;   /* buf 有效长度 */
    int  *vid;   /* vendor id 列表 */
    long *voff;  /* 各 vendor 行在 buf 中的偏移 */
    int   nv;
    int   state; /* 0 未尝试 1 可用 -1 不可用 */
} IdsDB;

static IdsDB g_pci_ids, g_usb_ids;

static const char *const PCI_IDS_PATHS[] = {
    "/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids", "/usr/share/pci.ids", NULL,
};
static const char *const USB_IDS_PATHS[] = {
    "/usr/share/hwdata/usb.ids", "/usr/share/misc/usb.ids", "/usr/share/usb.ids", NULL,
};

/* 加载 ids 数据库：识别 vendor 行（"XXXX  Name"，4 位 hex + 两空格），
 * 跳过注释与缩进行。行内 \n 改写 \0，名称即行内指针。 */
static int ids_load_once(IdsDB *db, const char *const *paths) {
    if (db->state) return db->state == 1;
    db->state = -1;
    for (int i = 0; paths[i]; i++) {
        FILE *f = fopen(paths[i], "r");
        if (!f) continue;
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (sz <= 0 || sz > 16 * 1024 * 1024) { fclose(f); continue; }
        char *buf = malloc((size_t)sz + 1);
        if (!buf) { fclose(f); continue; }
        size_t got = fread(buf, 1, (size_t)sz, f);
        fclose(f);
        if (got == 0) { free(buf); continue; }
        buf[got] = 0;

        int cap = 512, nv = 0;
        int *vid = malloc(sizeof(int) * (size_t)cap);
        long *voff = malloc(sizeof(long) * (size_t)cap);
        if (!vid || !voff) { free(buf); free(vid); free(voff); continue; }

        /* 逐行扫描并就地截断 */
        char *p = buf, *end = buf + got;
        long off = 0;
        while (p < end) {
            char *nl = memchr(p, '\n', (size_t)(end - p));
            if (nl) *nl = 0;
            size_t ll = strlen(p);
            /* vendor 行：4 位 hex + 两空格；类行 "C xx"（第 5 字符非空格）被自然排除 */
            if (ll >= 6 && p[0] != '#' && p[0] != '\t'
                && isxdigit((unsigned char)p[0]) && isxdigit((unsigned char)p[1])
                && isxdigit((unsigned char)p[2]) && isxdigit((unsigned char)p[3])
                && p[4] == ' ' && p[5] == ' ') {
                if (nv == cap) {
                    cap *= 2;
                    int *nvid = realloc(vid, sizeof(int) * (size_t)cap);
                    long *noff = realloc(voff, sizeof(long) * (size_t)cap);
                    if (!nvid || !noff) { free(buf); free(nvid ? nvid : vid); free(noff ? noff : voff); vid = NULL; voff = NULL; break; }
                    vid = nvid; voff = noff;
                }
                const char hex[5] = { p[0], p[1], p[2], p[3], 0 };
                vid[nv] = (int)strtol(hex, NULL, 16);
                voff[nv] = off;
                nv++;
            }
            if (!nl) break;
            p = nl + 1;
            off += (long)ll + 1;
        }
        if (vid && voff && nv > 0) {
            db->buf = buf; db->len = got;
            db->vid = vid; db->voff = voff; db->nv = nv;
            db->state = 1;
        } else {
            free(buf); free(vid); free(voff);
        }
        break; /* 首个可解析文件即生效 */
    }
    return db->state == 1;
}

/* vendor 名称：命中返回行内名称指针（跳过 "XXXX  " 6 字节前缀），未命中 NULL */
static const char *ids_vendor_name(IdsDB *db, int vid) {
    if (!db || db->state != 1 || !db->buf) return NULL;
    for (int i = 0; i < db->nv; i++)
        if (db->vid[i] == vid)
            return db->buf + db->voff[i] + 6;
    return NULL;
}

/* device 名称：进入 vendor 块后扫缩进行（"\tXXXX  Name"），
 * 双缩进的 subsystem 行跳过；vendor 块中间的 # 注释行跳过不终止扫描
 * （pci.ids 实际存在块内注释，如 AMD Server device 分段注释）；
 * 其余非缩进行才是块结束。 */
static const char *ids_device_name(IdsDB *db, int vid, int did) {
    if (!db || db->state != 1 || !db->buf) return NULL;
    int idx = -1;
    for (int i = 0; i < db->nv; i++)
        if (db->vid[i] == vid) { idx = i; break; }
    if (idx < 0) return NULL;
    const char *end = db->buf + db->len;
    const char *p = db->buf + db->voff[idx] + strlen(db->buf + db->voff[idx]) + 1;
    while (p < end) {
        if (p[0] == '#') { p += strlen(p) + 1; continue; } /* 块内注释行 */
        if (p[0] != '\t') break;                            /* 非缩进行 = 块结束 */
        if (p[1] == '\t') { p += strlen(p) + 1; continue; }
        if (isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])
            && isxdigit((unsigned char)p[3]) && isxdigit((unsigned char)p[4])
            && p[5] == ' ' && p[6] == ' ') {
            const char hex[5] = { p[1], p[2], p[3], p[4], 0 };
            if ((int)strtol(hex, NULL, 16) == did)
                return p + 7;
        }
        p += strlen(p) + 1;
    }
    return NULL;
}

/* ---- PCI 设备 ---- */

typedef struct {
    char addr[24];        /* 0000:01:00.0 */
    char vendor_id[8];    /* 8086（统一去 0x、小写） */
    char device_id[8];
    char class_id[12];    /* 原始类码，如 020000 */
    char revision[8];
    char driver[64];
    char subsys_vid[8];   /* 板卡厂商标识 */
    char subsys_did[8];
    char vendor[96];      /* 以下为查名结果，后续填充 */
    char device[128];
    char cls[96];
    char subsystem[128];
} PCIDev;

#define PCI_MAX 256

/* sysfs 属性 "0x8086" 与裸 "8086" 统一：去前缀、转小写（与 ids 文件口径一致） */
static void strip_hex(const char *in, char *out, size_t osz) {
    out[0] = 0;
    if (!in || !in[0]) return;
    const char *p = in;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    snprintf(out, osz, "%s", p);
    for (char *q = out; *q; q++) *q = (char)tolower((unsigned char)*q);
}

static int pci_addr_cmp(const void *a, const void *b) {
    return strcmp(((const PCIDev *)a)->addr, ((const PCIDev *)b)->addr);
}

/* 遍历 /sys/bus/pci/devices：每目录一个功能（domain:bus:dev.func）。
 * 无 vendor 文件的条目跳过；最多 PCI_MAX 条防失控。 */
static int scan_pci(PCIDev *out, int max) {
    DIR *d = opendir("/sys/bus/pci/devices");
    if (!d) return 0;
    const struct dirent *e;
    int n = 0;
    while ((e = readdir(d)) != NULL && n < max) {
        if (e->d_name[0] == '.') continue;
        char base[160], path[192];
        snprintf(base, sizeof(base), "/sys/bus/pci/devices/%s", e->d_name);
        char tmp[32] = "";
        snprintf(path, sizeof(path), "%s/vendor", base);
        readFirstLine(path, tmp, sizeof(tmp));
        if (!tmp[0]) continue;
        PCIDev *p = &out[n];
        memset(p, 0, sizeof(*p));
        snprintf(p->addr, sizeof(p->addr), "%s", e->d_name);
        strip_hex(tmp, p->vendor_id, sizeof(p->vendor_id));
        snprintf(path, sizeof(path), "%s/device", base);
        readFirstLine(path, tmp, sizeof(tmp));
        strip_hex(tmp, p->device_id, sizeof(p->device_id));
        snprintf(path, sizeof(path), "%s/class", base);
        readFirstLine(path, tmp, sizeof(tmp));
        strip_hex(tmp, p->class_id, sizeof(p->class_id));
        snprintf(path, sizeof(path), "%s/revision", base);
        readFirstLine(path, tmp, sizeof(tmp));
        strip_hex(tmp, p->revision, sizeof(p->revision));
        snprintf(path, sizeof(path), "%s/subsystem_vendor", base);
        readFirstLine(path, tmp, sizeof(tmp));
        strip_hex(tmp, p->subsys_vid, sizeof(p->subsys_vid));
        snprintf(path, sizeof(path), "%s/subsystem_device", base);
        readFirstLine(path, tmp, sizeof(tmp));
        strip_hex(tmp, p->subsys_did, sizeof(p->subsys_did));
        /* driver 是符号链接，取末段 */
        snprintf(path, sizeof(path), "%s/driver", base);
        char link[512] = "";
        ssize_t ln = readlink(path, link, sizeof(link) - 1);
        if (ln > 0) {
            link[ln] = 0;
            const char *slash = strrchr(link, '/');
            snprintf(p->driver, sizeof(p->driver), "%s", slash ? slash + 1 : link);
        }
        n++;
    }
    closedir(d);
    qsort(out, (size_t)n, sizeof(PCIDev), pci_addr_cmp);
    return n;
}

/* subsystem 板卡名：定位 device 块后扫双缩进行（"\t\tVVVV DDDD  Name"），
 * 前缀 13 字节；子设备块内多条 subsystem 逐条比对。
 * 块内 # 注释行跳过（pci.ids 块内注释合法存在）。 */
static const char *ids_subsys_name(IdsDB *db, int vid, int did, int svid, int sdid) {
    if (!db || db->state != 1 || !db->buf) return NULL;
    int idx = -1;
    for (int i = 0; i < db->nv; i++)
        if (db->vid[i] == vid) { idx = i; break; }
    if (idx < 0) return NULL;
    const char *end = db->buf + db->len;
    const char *p = db->buf + db->voff[idx] + strlen(db->buf + db->voff[idx]) + 1;
    int in_dev = 0;
    while (p < end) {
        if (p[0] == '#') { p += strlen(p) + 1; continue; } /* 块内注释行 */
        if (p[0] != '\t') break;                            /* 非缩进行 = 块结束 */
        if (p[1] == '\t') {
            if (in_dev
                && isxdigit((unsigned char)p[2]) && isxdigit((unsigned char)p[3])
                && isxdigit((unsigned char)p[4]) && isxdigit((unsigned char)p[5])
                && p[6] == ' '
                && isxdigit((unsigned char)p[7]) && isxdigit((unsigned char)p[8])
                && isxdigit((unsigned char)p[9]) && isxdigit((unsigned char)p[10])
                && p[11] == ' ' && p[12] == ' ') {
                const char hv[5] = { p[2], p[3], p[4], p[5], 0 };
                const char hd[5] = { p[7], p[8], p[9], p[10], 0 };
                if ((int)strtol(hv, NULL, 16) == svid && (int)strtol(hd, NULL, 16) == sdid)
                    return p + 13;
            }
            p += strlen(p) + 1;
            continue;
        }
        in_dev = 0;
        if (isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])
            && isxdigit((unsigned char)p[3]) && isxdigit((unsigned char)p[4])
            && p[5] == ' ' && p[6] == ' ') {
            const char hex[5] = { p[1], p[2], p[3], p[4], 0 };
            if ((int)strtol(hex, NULL, 16) == did) in_dev = 1;
        }
        p += strlen(p) + 1;
    }
    return NULL;
}

/* ---- PCI 类名索引（pci.ids 顶部类区块：类级行 + 缩进子类行） ---- */

typedef struct { int cls, sub; const char *name; } IdsClass;
static IdsClass g_pci_classes[1024];
static int g_n_pci_classes;
static int g_classes_state; /* 0 未尝试 1 可用 -1 不可用 */

static void ids_load_classes(IdsDB *db) {
    if (g_classes_state) return;
    g_classes_state = -1;
    if (!ids_load_once(db, PCI_IDS_PATHS) || db->state != 1 || !db->buf) return;
    const char *end = db->buf + db->len;
    const char *p = db->buf;
    int cur_cls = -1;
    while (p < end) {
        if (p[0] == 'C' && p[1] == ' ') {
            cur_cls = -1;
            if (isxdigit((unsigned char)p[2]) && isxdigit((unsigned char)p[3])
                && p[4] == ' ' && p[5] == ' '
                && g_n_pci_classes < (int)(sizeof(g_pci_classes) / sizeof(g_pci_classes[0]))) {
                const char hx[3] = { p[2], p[3], 0 };
                cur_cls = (int)strtol(hx, NULL, 16);
                g_pci_classes[g_n_pci_classes].cls = cur_cls;
                g_pci_classes[g_n_pci_classes].sub = -1; /* 类级回退名 */
                g_pci_classes[g_n_pci_classes].name = p + 6;
                g_n_pci_classes++;
            }
        } else if (p[0] == '\t' && p[1] != '\t' && cur_cls >= 0
                   && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])
                   && p[3] == ' ' && p[4] == ' '
                   && g_n_pci_classes < (int)(sizeof(g_pci_classes) / sizeof(g_pci_classes[0]))) {
            const char sx[3] = { p[1], p[2], 0 };
            g_pci_classes[g_n_pci_classes].cls = cur_cls;
            g_pci_classes[g_n_pci_classes].sub = (int)strtol(sx, NULL, 16);
            g_pci_classes[g_n_pci_classes].name = p + 5;
            g_n_pci_classes++;
        }
        p += strlen(p) + 1;
    }
    g_classes_state = 1;
}

/* 类名：先精确子类（如 "Ethernet controller"），缺省回退类级名 */
static const char *ids_class_name(int cls, int sub) {
    ids_load_classes(&g_pci_ids);
    if (g_classes_state != 1) return NULL;
    for (int i = 0; i < g_n_pci_classes; i++)
        if (g_pci_classes[i].cls == cls && g_pci_classes[i].sub == sub)
            return g_pci_classes[i].name;
    for (int i = 0; i < g_n_pci_classes; i++)
        if (g_pci_classes[i].cls == cls && g_pci_classes[i].sub == -1)
            return g_pci_classes[i].name;
    return NULL;
}

/* 把 ids 查名结果回填到扫描出的设备数组（数据库缺失时字段留空） */
static void resolve_pci_names(PCIDev *devs, int n) {
    if (!ids_load_once(&g_pci_ids, PCI_IDS_PATHS)) return;
    for (int i = 0; i < n; i++) {
        PCIDev *p = &devs[i];
        int vid = (int)strtol(p->vendor_id, NULL, 16);
        int did = (int)strtol(p->device_id, NULL, 16);
        const char *v = ids_vendor_name(&g_pci_ids, vid);
        if (v) snprintf(p->vendor, sizeof(p->vendor), "%s", v);
        const char *d = ids_device_name(&g_pci_ids, vid, did);
        if (d) snprintf(p->device, sizeof(p->device), "%s", d);
        /* class_id 形如 "020000"：前 2 位类、中 2 位子类 */
        if (strlen(p->class_id) >= 4) {
            const char hx[3] = { p->class_id[0], p->class_id[1], 0 };
            const char sx[3] = { p->class_id[2], p->class_id[3], 0 };
            const char *c = ids_class_name((int)strtol(hx, NULL, 16), (int)strtol(sx, NULL, 16));
            if (c) snprintf(p->cls, sizeof(p->cls), "%s", c);
        }
        if (p->subsys_vid[0] && p->subsys_did[0]) {
            int sv = (int)strtol(p->subsys_vid, NULL, 16);
            int sd = (int)strtol(p->subsys_did, NULL, 16);
            const char *s = ids_subsys_name(&g_pci_ids, vid, did, sv, sd);
            if (s) snprintf(p->subsystem, sizeof(p->subsystem), "%s", s);
        }
    }
}

/* PCI 数组序列化：malloc 返回（调用方 free）。
 * 每条最坏情形 = 各字段 hEsc 转义翻倍上限之和：
 *   addr 48 + vid 16 + did 16 + vendor 192 + device 256 + cls 192
 *   + revision 16 + subsystem 256 + driver 128 + JSON 字面量 ~140 ≈ 1460
 * → 每条预留 1536、写前 reserve 1500；条目超限宁可截断不可越界。 */
static char *pci_json_build(const PCIDev *devs, int n) {
    size_t cap = 1024 + (size_t)n * 1536;
    char *out = malloc(cap);
    if (!out) return strdup("[]");
    size_t k = 0;
    k += snprintf(out + k, cap - k, "[");
    for (int i = 0; i < n; i++) {
        const PCIDev *p = &devs[i];
        if (k + 1500 > cap) break;
        char *e_addr = hEsc(p->addr), *e_vid = hEsc(p->vendor_id), *e_did = hEsc(p->device_id);
        char *e_v = hEsc(p->vendor), *e_d = hEsc(p->device), *e_c = hEsc(p->cls);
        char *e_rev = hEsc(p->revision), *e_sub = hEsc(p->subsystem), *e_dr = hEsc(p->driver);
        if (i > 0) k += snprintf(out + k, cap - k, ",");
        k += snprintf(out + k, cap - k,
            "{\"addr\":\"%s\",\"vendor_id\":\"%s\",\"device_id\":\"%s\","
            "\"vendor\":\"%s\",\"device\":\"%s\",\"class\":\"%s\","
            "\"revision\":\"%s\",\"subsystem\":\"%s\",\"driver\":\"%s\"}",
            e_addr, e_vid, e_did, e_v, e_d, e_c, e_rev, e_sub, e_dr);
        free(e_addr); free(e_vid); free(e_did);
        free(e_v); free(e_d); free(e_c);
        free(e_rev); free(e_sub); free(e_dr);
    }
    snprintf(out + k, cap - k, "]");
    return out;
}

/* ---- USB 设备 ---- */

typedef struct {
    int  bus, dev;
    char vendor_id[8];   /* 1d6b（sysfs 裸 hex） */
    char product_id[8];
    char vendor[96];     /* sysfs manufacturer，缺失时 usb.ids 兜底 */
    char product[128];
    char serial[64];
    char cls[64];        /* bDeviceClass 查静态表 */
    char speed[16];      /* Mbps 数值字符串 */
} USBDev;

#define USB_MAX 128

/* bDeviceClass → 常见类名（usb.ids 无设备类区块，用内置表）。
 * 00 表示真实类型在接口级（如 CDC 聚合设备），保留原语义。 */
static const struct { const char *id, *name; } usb_class_names[] = {
    { "00", "Interface defined" }, { "01", "Audio" }, { "02", "Communications" },
    { "03", "HID" },               { "05", "Physical" }, { "06", "Image" },
    { "07", "Printer" },           { "08", "Mass storage" }, { "09", "Hub" },
    { "0a", "CDC-Data" },          { "0b", "Smart card" },   { "0d", "Content security" },
    { "0e", "Video" },             { "0f", "Personal healthcare" },
    { "dc", "Diagnostic" },        { "e0", "Wireless" },     { "ef", "Miscellaneous" },
    { "fe", "Application specific" }, { "ff", "Vendor specific" },
};

static const char *usb_class_lookup(const char *hex) {
    for (size_t i = 0; i < sizeof(usb_class_names) / sizeof(usb_class_names[0]); i++)
        if (!strcmp(usb_class_names[i].id, hex))
            return usb_class_names[i].name;
    return NULL;
}

static int usb_dev_cmp(const void *a, const void *b) {
    const USBDev *x = a, *y = b;
    if (x->bus != y->bus) return x->bus - y->bus;
    return x->dev - y->dev;
}

/* 遍历 /sys/bus/usb/devices：接口条目名含 ':'（如 1-0:1.0）跳过；
 * 根 hub devpath=0 跳过（USB 控制器已在 PCI 列表）。
 * manufacturer/product/serial 是内核已读好的字符串描述符，直接用。 */
static int scan_usb(USBDev *out, int max) {
    DIR *d = opendir("/sys/bus/usb/devices");
    if (!d) return 0;
    const struct dirent *e;
    int n = 0;
    while ((e = readdir(d)) != NULL && n < max) {
        if (e->d_name[0] == '.') continue;
        if (strchr(e->d_name, ':')) continue;
        char base[160], path[192];
        snprintf(base, sizeof(base), "/sys/bus/usb/devices/%s", e->d_name);
        char tmp[64] = "";
        snprintf(path, sizeof(path), "%s/idVendor", base);
        readFirstLine(path, tmp, sizeof(tmp));
        if (!tmp[0]) continue;
        snprintf(path, sizeof(path), "%s/devpath", base);
        char devpath[16] = "";
        readFirstLine(path, devpath, sizeof(devpath));
        if (devpath[0] && !strcmp(devpath, "0")) continue;

        USBDev *u = &out[n];
        memset(u, 0, sizeof(*u));
        strip_hex(tmp, u->vendor_id, sizeof(u->vendor_id));
        snprintf(path, sizeof(path), "%s/idProduct", base);
        readFirstLine(path, tmp, sizeof(tmp));
        strip_hex(tmp, u->product_id, sizeof(u->product_id));
        snprintf(path, sizeof(path), "%s/busnum", base);
        readFirstLine(path, tmp, sizeof(tmp));
        u->bus = atoi(tmp);
        snprintf(path, sizeof(path), "%s/devnum", base);
        readFirstLine(path, tmp, sizeof(tmp));
        u->dev = atoi(tmp);
        snprintf(path, sizeof(path), "%s/manufacturer", base);
        readFirstLine(path, u->vendor, sizeof(u->vendor));
        snprintf(path, sizeof(path), "%s/product", base);
        readFirstLine(path, u->product, sizeof(u->product));
        snprintf(path, sizeof(path), "%s/serial", base);
        readFirstLine(path, u->serial, sizeof(u->serial));
        snprintf(path, sizeof(path), "%s/bDeviceClass", base);
        readFirstLine(path, tmp, sizeof(tmp));
        char cls[8] = "";
        strip_hex(tmp, cls, sizeof(cls));
        const char *cn = usb_class_lookup(cls);
        if (cn) snprintf(u->cls, sizeof(u->cls), "%s", cn);
        else if (cls[0]) snprintf(u->cls, sizeof(u->cls), "Class 0x%s", cls);
        snprintf(path, sizeof(path), "%s/speed", base);
        readFirstLine(path, u->speed, sizeof(u->speed));
        n++;
    }
    closedir(d);
    qsort(out, (size_t)n, sizeof(USBDev), usb_dev_cmp);
    return n;
}

/* 部分设备不带字符串描述符（manufacturer/product 为空）：
 * 用 usb.ids 兜底厂商/产品名；无数据库则保留空由前端回显裸 ID。 */
static void resolve_usb_names(USBDev *devs, int n) {
    int have_db = ids_load_once(&g_usb_ids, USB_IDS_PATHS);
    for (int i = 0; i < n; i++) {
        USBDev *u = &devs[i];
        int vid = (int)strtol(u->vendor_id, NULL, 16);
        if (!u->vendor[0] && have_db) {
            const char *v = ids_vendor_name(&g_usb_ids, vid);
            if (v) snprintf(u->vendor, sizeof(u->vendor), "%s", v);
        }
        if (!u->product[0] && have_db) {
            const char *p = ids_device_name(&g_usb_ids, vid, (int)strtol(u->product_id, NULL, 16));
            if (p) snprintf(u->product, sizeof(u->product), "%s", p);
        }
    }
}

/* USB 数组序列化：malloc 返回（调用方 free）。
 * 每条最坏 = vid 16 + pid 16 + vendor 192 + product 256 + serial 128
 *   + cls 128 + speed 32 + 数值/字面量 ~100 ≈ 970
 * → 每条预留 1024、写前 reserve 980。 */
static char *usb_json_build(const USBDev *devs, int n) {
    size_t cap = 1024 + (size_t)n * 1024;
    char *out = malloc(cap);
    if (!out) return strdup("[]");
    size_t k = 0;
    k += snprintf(out + k, cap - k, "[");
    for (int i = 0; i < n; i++) {
        const USBDev *u = &devs[i];
        if (k + 980 > cap) break;
        char *e_vid = hEsc(u->vendor_id), *e_pid = hEsc(u->product_id);
        char *e_v = hEsc(u->vendor), *e_p = hEsc(u->product), *e_s = hEsc(u->serial);
        char *e_c = hEsc(u->cls), *e_sp = hEsc(u->speed);
        if (i > 0) k += snprintf(out + k, cap - k, ",");
        k += snprintf(out + k, cap - k,
            "{\"bus\":%d,\"dev\":%d,\"vendor_id\":\"%s\",\"product_id\":\"%s\","
            "\"vendor\":\"%s\",\"product\":\"%s\",\"serial\":\"%s\","
            "\"class\":\"%s\",\"speed\":\"%s\"}",
            u->bus, u->dev, e_vid, e_pid, e_v, e_p, e_s, e_c, e_sp);
        free(e_vid); free(e_pid); free(e_v); free(e_p); free(e_s); free(e_c); free(e_sp);
    }
    snprintf(out + k, cap - k, "]");
    return out;
}

char *ctc_hardware_json(void) {
    char model[256] = "", bios[128] = "", board[128] = "", virt[64] = "", machine_id[128] = "";
    int cores = 0, threads = 0;
    double mhz = 0;
    uint64_t mem = 0, swap = 0;

    collectCPU(model, sizeof(model), &cores, &threads, &mhz);
    collectMem(&mem, &swap);
    collectSysInfo(bios, sizeof(bios), board, sizeof(board), virt, sizeof(virt));
    readFirstLine("/etc/machine-id", machine_id, sizeof(machine_id));

    char disks[8192];
    collectDisks(disks, sizeof(disks));
    char nics[4096];
    collectNetCards(nics, sizeof(nics));

    /* PCI：设备结构 ~600B/条，256 条上限约 150KB，放堆上 */
    PCIDev *pci_devs = malloc(sizeof(PCIDev) * PCI_MAX);
    char *pci_arr = NULL;
    if (pci_devs) {
        int n_pci = scan_pci(pci_devs, PCI_MAX);
        resolve_pci_names(pci_devs, n_pci);
        pci_arr = pci_json_build(pci_devs, n_pci);
        free(pci_devs);
    }
    if (!pci_arr) pci_arr = strdup("[]");

    /* USB：同 PCI 模式，堆上扫描 + ids 兜底 */
    USBDev *usb_devs = malloc(sizeof(USBDev) * USB_MAX);
    char *usb_arr = NULL;
    if (usb_devs) {
        int n_usb = scan_usb(usb_devs, USB_MAX);
        resolve_usb_names(usb_devs, n_usb);
        usb_arr = usb_json_build(usb_devs, n_usb);
        free(usb_devs);
    }
    if (!usb_arr) usb_arr = strdup("[]");

    char *e_model = hEsc(model), *e_bios = hEsc(bios), *e_board = hEsc(board);
    char *e_virt = hEsc(virt), *e_mid = hEsc(machine_id);

    size_t cap = strlen(disks) + strlen(nics) + strlen(pci_arr) + strlen(usb_arr) + 2048;
    char *out = malloc(cap);
    if (!out) {
        free(pci_arr); free(usb_arr);
        free(e_model); free(e_bios); free(e_board); free(e_virt); free(e_mid);
        return strdup("{\"cpu_model\":\"\",\"cpu_cores\":0,\"cpu_threads\":0,\"cpu_mhz\":0,"
            "\"mem_total_kb\":0,\"swap_total_kb\":0,\"disks\":[],\"net_cards\":[],"
            "\"pci\":[],\"usb\":[],\"virtualization\":\"\",\"bios_vendor\":\"\","
            "\"board_name\":\"\",\"machine_id\":\"\"}");
    }
    snprintf(out, cap,
        "{\"cpu_model\":\"%s\",\"cpu_cores\":%d,\"cpu_threads\":%d,\"cpu_mhz\":%.0f,"
        "\"mem_total_kb\":%llu,\"swap_total_kb\":%llu,"
        "\"disks\":%s,\"net_cards\":%s,\"pci\":%s,\"usb\":%s,"
        "\"virtualization\":\"%s\",\"bios_vendor\":\"%s\",\"board_name\":\"%s\",\"machine_id\":\"%s\"}",
        e_model, cores, threads, mhz, (unsigned long long)mem, (unsigned long long)swap,
        disks, nics, pci_arr, usb_arr, e_virt, e_bios, e_board, e_mid);

    free(pci_arr);
    free(usb_arr);
    free(e_model); free(e_bios); free(e_board); free(e_virt); free(e_mid);
    return out;
}

/* ---- 磁盘 IO（基于 /proc/diskstats 两次采样差值，与上次调用间隔）----
 * 两个消费方各自独立基线（channel）：按需的硬件面板调用节奏不定，
 * 周期上报固定 30s——共用基线会互相污染差分窗口。
 * channel 0 = 按需面板（完整对象 {"timestamp":..,"devices":[..]}）
 * channel 1 = 周期上报（裸数组 [..]，内嵌进 metrics 消息） */
static char *disk_io_core(int channel, int bare_array) {
    typedef struct { char name[32]; unsigned long long reads, rmerge, rsect, rtime;
                     unsigned long long writes, wmerge, wsect, wtime, iotime; } DiskStat;
    static DiskStat prev_arr[2][64];
    static int nprev_arr[2] = {0, 0};
    static time_t prev_time_arr[2] = {0, 0};
    DiskStat *prev = prev_arr[channel];
    int *nprev = &nprev_arr[channel];
    time_t *prev_time = &prev_time_arr[channel];

    DiskStat cur[64]; int ncur = 0;
    FILE *f = fopen("/proc/diskstats", "r");
    if (!f) return strdup(bare_array ? "[]" : "{\"devices\":[]}");
    char line[512];
    while (fgets(line, sizeof(line), f) && ncur < 64) {
        char name[32] = {0};
        unsigned long long vals[20] = {0};
        int n = sscanf(line,
            " %*d %*d %31s %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
            name, &vals[0], &vals[1], &vals[2], &vals[3],
            &vals[4], &vals[5], &vals[6], &vals[7], &vals[8], &vals[9]);
        if (n < 11) continue;
        /* 只看物理盘：sda / vda / xvda / nvme0n1（不含分区） */
        int is_partition = 0;
        size_t ln = strlen(name);
        if (ln > 1 && name[ln-1] >= '0' && name[ln-1] <= '9') {
            if (!strncmp(name, "nvme", 4)) {
                /* nvme0n1 是盘，nvme0n1p1 是分区 */
                if (strchr(name, 'p')) is_partition = 1;
            } else if (!strncmp(name, "mmcblk", 6)) {
                if (strchr(name, 'p')) is_partition = 1;
            } else {
                is_partition = 1; /* sda1, vda1 等 */
            }
        }
        if (is_partition) continue;
        if (!strncmp(name, "loop", 4) || !strncmp(name, "ram", 3) || !strncmp(name, "dm-", 3))
            continue;

        snprintf(cur[ncur].name, sizeof(cur[ncur].name), "%s", name);
        cur[ncur].reads  = vals[0];
        cur[ncur].rsect  = vals[2];
        cur[ncur].writes = vals[4];
        cur[ncur].wsect  = vals[6];
        cur[ncur].iotime = vals[9];
        ncur++;
    }
    fclose(f);

    time_t now = time(NULL);
    double dt = (*prev_time > 0) ? (double)(now - *prev_time) : 0;

    /* 64 devices * worst-case ~200-byte entries need ~13KB; the old
     * 4096 chunk truncated around 42 devices and then wrote the tail
     * out of bounds. Size for the documented 64-device bound and keep
     * a guard so a pathological entry still cannot wrap n past cap.
     */
    size_t cap = 16384;
    char *out = malloc(cap);
    if (!out) return strdup(bare_array ? "[]" : "{\"devices\":[]}");
    size_t n = 0;
    struct timespec tsp;
    clock_gettime(CLOCK_REALTIME, &tsp);
    if (bare_array) {
        n += snprintf(out + n, cap - n, "[");
    } else {
        n += snprintf(out + n, cap - n, "{\"timestamp\":%lld,\"devices\":[",
                      (long long)tsp.tv_sec * 1000 + tsp.tv_nsec / 1000000);
    }

    int first = 1;
    for (int i = 0; i < ncur; i++) {
        double read_kbps = 0, write_kbps = 0, read_iops = 0, write_iops = 0, util = 0;
        if (dt > 0.5) {
            for (int j = 0; j < *nprev; j++) {
                if (strcmp(prev[j].name, cur[i].name) != 0) continue;
                double dr = (double)(cur[i].rsect - prev[j].rsect);
                double dw = (double)(cur[i].wsect - prev[j].wsect);
                double dri = (double)(cur[i].reads - prev[j].reads);
                double dwi = (double)(cur[i].writes - prev[j].writes);
                double dit = (double)(cur[i].iotime - prev[j].iotime);
                if (dr < 0) dr = 0;
                if (dw < 0) dw = 0;
                read_kbps  = dr * 512.0 / 1024.0 / dt;
                write_kbps = dw * 512.0 / 1024.0 / dt;
                read_iops  = dri / dt;
                write_iops = dwi / dt;
                util = dit / (dt * 1000.0) * 100.0;
                if (util > 100) util = 100;
                if (util < 0) util = 0;
                break;
            }
        }
        /* Reserve the worst-case entry (escaped name + five floats
         * can reach ~250 bytes) so n never wraps past cap.
         */
        if (n + 256 > cap) break;
        char *e_n = hEsc(cur[i].name);
        if (!first) n += snprintf(out + n, cap - n, ",");
        n += snprintf(out + n, cap - n,
            "{\"name\":\"%s\",\"read_kbps\":%.1f,\"write_kbps\":%.1f,"
            "\"read_iops\":%.1f,\"write_iops\":%.1f,\"util_pct\":%.1f}",
            e_n, read_kbps, write_kbps, read_iops, write_iops, util);
        free(e_n);
        first = 0;
    }
    if (bare_array)
        snprintf(out + n, cap - n, "]");
    else
        snprintf(out + n, cap - n, "]}");

    /* 保存本次采样 */
    memcpy(prev, cur, sizeof(DiskStat) * (size_t)ncur);
    *nprev = ncur;
    *prev_time = now;
    return out;
}

char *ctc_disk_io_json(void) { return disk_io_core(0, 0); }
char *ctc_disk_io_arr_json(void) { return disk_io_core(1, 1); }

/* ---- 硬件温度（hwmon sysfs 直读，目标机零依赖，无需 lm-sensors） ----
 * 传感器标识 chip.name + label（label 缺省 tempN）；
 * 异常值（<=0 或 >150°C）跳过；上限 12 个防 JSON 失控。 */
char *ctc_temps_json(void) {
    size_t cap = 4096;
    char *out = malloc(cap);
    if (!out) return strdup("[]");
    size_t n = 0;
    n += snprintf(out + n, cap - n, "[");

    int count = 0;
    int first = 1;
    DIR *d = opendir("/sys/class/hwmon");
    if (!d) {
        snprintf(out + n, cap - n, "]");
        return out;
    }
    const struct dirent *de;
    while ((de = readdir(d)) && count < 12) {
        if (de->d_name[0] == '.') continue;
        char base[256];
        snprintf(base, sizeof(base), "/sys/class/hwmon/%s", de->d_name);

        char chip[64] = "";
        char p[300];
        snprintf(p, sizeof(p), "%s/name", base);
        FILE *nf = fopen(p, "r");
        if (nf) {
            if (fgets(chip, sizeof(chip), nf)) {
                char *nl = strchr(chip, '\n');
                if (nl) *nl = 0;
            }
            fclose(nf);
        }
        if (!chip[0]) continue;

        DIR *td = opendir(base);
        if (!td) continue;
        const struct dirent *te;
        while ((te = readdir(td)) && count < 12) {
            int idx = 0;
            if (sscanf(te->d_name, "temp%d_input", &idx) != 1 || idx <= 0) continue;
            snprintf(p, sizeof(p), "%s/temp%d_input", base, idx);
            FILE *tf = fopen(p, "r");
            if (!tf) continue;
            long milli = 0;
            if (fscanf(tf, "%ld", &milli) != 1) { fclose(tf); continue; }
            fclose(tf);
            double c = (double)milli / 1000.0;
            if (c <= 0 || c > 150) continue; /* 未接线/故障传感器常报 0 或极端值 */

            char label[64] = "";
            snprintf(p, sizeof(p), "%s/temp%d_label", base, idx);
            FILE *lf = fopen(p, "r");
            if (lf) {
                if (fgets(label, sizeof(label), lf)) {
                    char *nl = strchr(label, '\n');
                    if (nl) *nl = 0;
                }
                fclose(lf);
            }

            char *e_chip = hEsc(chip);
            char *e_label = hEsc(label);
            if (n < cap)
                n += snprintf(out + n, cap - n,
                    "%s{\"name\":\"%s\",\"label\":\"%s\",\"temp_index\":%d,\"celsius\":%.1f}",
                    first ? "" : ",", e_chip, e_label, idx, c);
            free(e_chip);
            free(e_label);
            first = 0;
            count++;
        }
        closedir(td);
    }
    closedir(d);
    if (n < cap) snprintf(out + n, cap - n, "]");
    else out[cap - 1] = 0;
    return out;
}
