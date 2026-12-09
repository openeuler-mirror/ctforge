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

/* ---- 数据源一：kdump 落盘的崩溃 dmesg ---- */

#define CR_CRASH_DIR "/var/crash"
#define CR_VMCORE_NAME "vmcore-dmesg.txt"

/*
 * 扫描 /var/crash 找 mtime 最新的 vmcore-dmesg.txt。
 * 兼容两种落盘布局：kdump 标准的子目录形态（/var/crash/<dir>/vmcore-dmesg.txt）
 * 与直接放在顶层的形态。返回 malloc 的绝对路径；未找到返回 NULL。
 */
static char *crFindVmcore(void) {
    DIR *d = opendir(CR_CRASH_DIR);
    if (!d) return NULL;
    char best[1024] = "";
    long long best_mt = -1;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char path[1024];
        if (e->d_type == DT_DIR || e->d_type == DT_UNKNOWN) {
            /* 子目录形态：/var/crash/<dir>/vmcore-dmesg.txt */
            snprintf(path, sizeof(path), "%s/%s/%s", CR_CRASH_DIR, e->d_name, CR_VMCORE_NAME);
        } else {
            /* 顶层直接文件形态 */
            if (strcmp(e->d_name, CR_VMCORE_NAME)) continue;
            snprintf(path, sizeof(path), "%s/%s", CR_CRASH_DIR, e->d_name);
        }
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        if (st.st_size <= 0) continue;
        long long mt = (long long)st.st_mtime;
        if (mt > best_mt) { best_mt = mt; snprintf(best, sizeof(best), "%s", path); }
    }
    closedir(d);
    return best_mt >= 0 ? strdup(best) : NULL;
}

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

/* 整读一个文本文件（上限截断），返回 malloc 的 NUL 结尾缓冲；空文件/不可读返回 NULL */
static char *crReadFile(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t cap = 65536, n = 0;
    char *buf = malloc(cap);
    if (!buf) { fclose(f); return NULL; }
    size_t r;
    while ((r = fread(buf + n, 1, cap - n - 1, f)) > 0) {
        n += r;
        if (n >= CR_FILE_CAP) break;
        if (n + 1 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
    }
    fclose(f);
    if (!n) { free(buf); return NULL; }
    buf[n] = 0;
    return buf;
}

/*
 * 崩溃痕迹粗筛：文本里出现内核崩溃标志串才算崩溃现场。
 * vmcore 与「上一次启动」journal 用最严口径（panic/oops/Call Trace）；
 * 「当前启动」另算 OOM/lockup 等未死成的现场（crHasAnomaly）。
 */
static int crHasPanicTrace(const char *s) {
    if (!s) return 0;
    return strstr(s, "Kernel panic") || strstr(s, "kernel oops") ||
           strstr(s, "Oops:") || strstr(s, "BUG:") || strstr(s, "Call Trace");
}

static int crHasAnomaly(const char *s) {
    if (!s) return 0;
    return strstr(s, "Out of memory") || strstr(s, "oom-killer") ||
           strstr(s, "soft lockup") || strstr(s, "hard lockup") ||
           strstr(s, "hung task") || strstr(s, "rcu_sched") || strstr(s, "RCU stall");
}

/* ---- 数据源二/三：journalctl 内核日志 ---- */

/*
 * 运行 journalctl 采集内核日志（超时 15s、stderr 丢弃，与 loginlog 同防护）。
 * which=CR_PREV_BOOT 取上一次启动，CR_CUR_BOOT 取当前启动。
 * 返回 malloc 的日志文本；journalctl 不存在/无记录返回 NULL。
 */
#define CR_PREV_BOOT 1
#define CR_CUR_BOOT 2

static char *crJournalKernel(int which) {
    const char *boot = (which == CR_PREV_BOOT) ? "-b -1" : "-b";
    char cmd[256];
    /* short-unix：行首直接是 epoch 微秒时间戳，解析崩溃时间无需年份推断 */
    snprintf(cmd, sizeof(cmd),
             "journalctl -k %s --no-pager -o short-unix --no-hostname 2>/dev/null",
             boot);
    if (strlen(cmd) >= sizeof(cmd) - 1) return NULL;
    char wrapped[320];
    snprintf(wrapped, sizeof(wrapped), "timeout 15 %s", cmd);
    FILE *f = popen(wrapped, "r");
    if (!f) return NULL;
    size_t cap = 65536, n = 0;
    char *buf = malloc(cap);
    if (!buf) { pclose(f); return NULL; }
    size_t r;
    while ((r = fread(buf + n, 1, cap - n - 1, f)) > 0) {
        n += r;
        if (n >= CR_FILE_CAP) break;
        if (n + 1 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
    }
    pclose(f);
    if (!n) { free(buf); return NULL; }
    buf[n] = 0;
    return buf;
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
    crbPut(&b, "{\"entries\":[");
    /* 数据源一：kdump vmcore（存在即说明上次崩溃已落盘，权威源优先） */
    int total = 0;
    char *vmcore_path = crFindVmcore();
    if (vmcore_path) {
        char *raw = crReadFile(vmcore_path);
        if (raw) {
            if (total) crbPut(&b, ",");
            crbPut(&b, "{\"source\":\"vmcore\",\"panic\":\"\",\"frames\":[],\"events\":[],\"raw_tail\":\"(采集落位中)\"}");
            total++;
            free(raw);
        }
        free(vmcore_path);
    }
    /* 数据源二：journalctl 上一次启动（含 panic 尾部；无 kdump 时的崩溃现场）。
     * 只在文本确有 panic/oops 痕迹时产出 entry，普通开关机日志不算崩溃 */
    char *jprev = crJournalKernel(CR_PREV_BOOT);
    if (jprev) {
        if (crHasPanicTrace(jprev)) {
            if (total) crbPut(&b, ",");
            crbPut(&b, "{\"source\":\"journal_prev\",\"panic\":\"\",\"frames\":[],\"events\":[],\"raw_tail\":\"(采集落位中)\"}");
            total++;
        }
        free(jprev);
    }
    /* 数据源三：journalctl 当前启动（运行期 oops/OOM/lockup 现场采集） */
    char *jcur = crJournalKernel(CR_CUR_BOOT);
    if (jcur) {
        if (crHasPanicTrace(jcur) || crHasAnomaly(jcur)) {
            if (total) crbPut(&b, ",");
            crbPut(&b, "{\"source\":\"journal_current\",\"panic\":\"\",\"frames\":[],\"events\":[],\"raw_tail\":\"(采集落位中)\"}");
            total++;
        }
        free(jcur);
    }
    crbPut(&b, "],\"total\":");
    {
        char n[16];
        snprintf(n, sizeof(n), "%d", total);
        crbPut(&b, n);
    }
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

