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
