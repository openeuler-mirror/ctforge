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
