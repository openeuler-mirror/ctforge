/*
 * crash.c —— 宕机分析采集（内核崩溃日志 + Call Trace 提取）
 *
 * 数据源（按可信度排序，取到即止）：
 *   1. kdump 落盘的上次崩溃 dmesg（/var/crash 下的 vmcore-dmesg.txt，最权威）
 *   2. journalctl -k -b -1             上一次启动的内核日志（含 panic 尾部）
 *   3. journalctl -k                   当前启动（兜底：正在发生的 oops/panic）
 *
 * 从原始 dmesg 文本中提取：
 *   - panic/oops 消息行（崩溃原因一句话）
 *   - Call Trace 帧序列（函数名 + 偏移 + 模块标签）
 *   - 关联事件（OOM / lockup / hung task / RCU stall）概要行
 *
 * JSON 形态（沿用列表类通用形态 entries/total）：
 *   {"entries":[{"source":"vmcore","crash_time":<epoch_sec>,
 *                "panic":"...","frames":[{"func":"...","raw":"...","module":"xfs"}],
 *                "events":[{"kind":"oom","line":"..."}],"raw_tail":"..."}],
 *    "total":N,"kernel":"...","collected_at":<ms>}
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ctforge.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>

#define CR_FILE_CAP (8 * 1024 * 1024) /* 单文件读取上限（与 loginlog 对齐） */
#define CR_MAX_FRAMES 128             /* 单次崩溃最多提取的 Call Trace 帧数 */
#define CR_RAW_TAIL_LINES 64          /* raw_tail 保留的尾部行数 */

static char *crKernelRelease(void);

/* ---- JSON 转义与动态缓冲（本文件 static 独立，与 loginlog.c 同风格） ---- */

static char *crEsc(const char *s) {
    if (!s) return strdup("");
    size_t cap = strlen(s) * 2 + 8, n = 0;
    char *out = malloc(cap);
    if (!out) return strdup("");
    for (const char *p = s; *p; p++) {
        char c = *p;
        if (c == '"' || c == '\\') { out[n++] = '\\'; out[n++] = c; }
        else if (c == '\n') { out[n++] = '\\'; out[n++] = 'n'; }
        else if (c == '\t') { out[n++] = '\\'; out[n++] = 't'; }
        else if (c == '\r') { /* skip */ }
        else if ((unsigned char)c < 0x20) { out[n++] = ' '; }
        else out[n++] = c;
    }
    out[n] = 0;
    return out;
}

typedef struct { char *p; size_t n, cap; } crBuf;
static void crbInit(crBuf *b) { b->cap = 8192; b->n = 0; b->p = malloc(b->cap); b->p[0] = 0; }
static void crbPut(crBuf *b, const char *s) {
    size_t l = strlen(s);
    while (b->n + l + 1 > b->cap) { b->cap *= 2; b->p = realloc(b->p, b->cap); }
    memcpy(b->p + b->n, s, l + 1);
    b->n += l;
}

/*
 * 宕机日志采集入口：三级数据源各产出至多一个 entry（取到即止的顺序
 * 在 ctc_crash_log_json 内协调）。本骨架先返回空集，采集/提取逐步落位。
 */
char *ctc_crash_log_json(void) {
    char *kernel = crKernelRelease();
    char *ek = crEsc(kernel ? kernel : "");
    crBuf b;
    crbInit(&b);
    crbPut(&b, "{\"entries\":[],\"total\":0");
    if (ek && *ek) { crbPut(&b, ",\"kernel\":\""); crbPut(&b, ek); crbPut(&b, "\""); }
    crbPut(&b, ",\"collected_at\":");
    {
        char ts[32];
        snprintf(ts, sizeof(ts), "%lld", (long long)time(NULL) * 1000);
        crbPut(&b, ts);
    }
    crbPut(&b, "}");
    free(kernel);
    free(ek);
    return b.p;
}

/* 当前内核版本（/proc/sys/kernel/osrelease，一行） */
static char *crKernelRelease(void) {
    FILE *f = fopen("/proc/sys/kernel/osrelease", "r");
    if (!f) return NULL;
    char line[256] = "";
    if (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = 0;
        fclose(f);
        return strdup(line);
    }
    fclose(f);
    return NULL;
}

