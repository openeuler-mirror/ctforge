#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/* 登录日志与重启日志：自研解析 utmp 二进制记录，不依赖目标机 last/lastb。
 *
 * 数据源与语义（与 last/lastb 同源）：
 *   /var/log/wtmp  正常会话记录 —— USER_PROCESS 为登录成功
 *   /var/log/btmp  失败登录尝试 —— lastb 展示的即此文件
 *   重启语义       BOOT_TIME（开机）、RUN_LVL 且 user=shutdown（关机）
 * 轮转文件同样处理：base.1 为原始格式、base.2.gz 等用 zlib 解压（-lz 已链接），
 * 按 N 降序（旧→新）依次读入，文件内记录天然时间有序。
 * 字段布局以 glibc <utmp.h> struct utmp 为准，整块读入后按记录长度游走。
 */
#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <utmp.h>
#include <zlib.h>

#define LL_MAX_EVENTS 400   /* 事件上限（超出丢最旧） */
#define LL_MAX_ROT    5     /* 最多回溯 base.N.gz */
#define LL_FILE_CAP   (8 * 1024 * 1024) /* 单文件读取上限 */

/* ---- JSON 组装（与 sysops.c 同风格，本文件 static 独立） ---- */

static char *llEsc(const char *s) {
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

typedef struct { char *p; size_t n, cap; } llBuf;
static void llbInit(llBuf *b) { b->cap = 8192; b->n = 0; b->p = malloc(b->cap); b->p[0] = 0; }
static void llbPut(llBuf *b, const char *s) {
    size_t l = strlen(s);
    while (b->n + l + 1 > b->cap) { b->cap *= 2; b->p = realloc(b->p, b->cap); }
    memcpy(b->p + b->n, s, l + 1);
    b->n += l;
}

/* ---- 文件读取（原始 / gz） ---- */

static char *llReadPlain(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t cap = 65536, n = 0;
    char *buf = malloc(cap);
    if (!buf) { fclose(f); return NULL; }
    size_t r;
    while ((r = fread(buf + n, 1, cap - n, f)) > 0) {
        n += r;
        if (n >= LL_FILE_CAP) break;
        if (n + 1 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
    }
    fclose(f);
    if (!n) { free(buf); return NULL; }
    *len = n;
    return buf;
}

static char *llReadGz(const char *path, size_t *len) {
    gzFile g = gzopen(path, "rb");
    if (!g) return NULL;
    size_t cap = 65536, n = 0;
    char *buf = malloc(cap);
    if (!buf) { gzclose(g); return NULL; }
    for (;;) {
        if (n + 1 >= cap) {
            if (cap >= LL_FILE_CAP) break;
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) { buf = NULL; break; }
            buf = nb;
        }
        int r = gzread(g, buf + n, (unsigned)(cap - n - 1));
        if (r <= 0) break;
        n += (size_t)r;
        if (n >= LL_FILE_CAP) break;
    }
    gzclose(g);
    if (!buf || !n) { free(buf); return NULL; }
    *len = n;
    return buf;
}

/* 一个 utmp 库（base）的全部记录拼接读出：轮转序（旧→新），
 * 顺序为 base.N.gz ... base.2.gz、base.1、base。 */
static char *llReadUtmpSet(const char *base, size_t *len) {
    char p[256];
    char *acc = NULL;
    size_t acc_len = 0;
    for (int i = LL_MAX_ROT; i >= 2; i--) {
        snprintf(p, sizeof(p), "%s.%d.gz", base, i);
        size_t l = 0;
        char *d = llReadGz(p, &l);
        if (!d) continue;
        char *na = realloc(acc, acc_len + l);
        if (na) { memcpy(na + acc_len, d, l); acc = na; acc_len += l; }
        free(d);
    }
    snprintf(p, sizeof(p), "%s.1", base);
    for (int pass = 0; pass < 2; pass++) {  /* pass0: base.1 原始；pass1: base 当前 */
        size_t l = 0;
        char *d = pass == 0 ? llReadPlain(p, &l) : llReadPlain(base, &l);
        if (!d) continue;
        char *na = realloc(acc, acc_len + l);
        if (na) { memcpy(na + acc_len, d, l); acc = na; acc_len += l; }
        free(d);
    }
    *len = acc_len;
    return acc;
}

/* ---- 登录事件收集 ---- */

typedef struct {
    time_t time;
    char user[40];
    char terminal[40];
    char host[168];
    int   failed;   /* 0=成功(wtmp USER_PROCESS) 1=失败(btmp) */
} llEv;

/* utmp 固定字段不以 NUL 结尾：按精度拷贝并去尾随空白 */
static void llField(char *dst, size_t dstsz, const char *src, size_t srcsz) {
    size_t n = srcsz < dstsz - 1 ? srcsz : dstsz - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
    while (n > 0 && (dst[n - 1] == ' ' || dst[n - 1] == '\0')) dst[--n] = 0;
}

static int llEvCmp(const void *a, const void *b) {
    const llEv *x = a, *y = b;
    return x->time < y->time ? -1 : x->time > y->time ? 1 : 0;
}

/* failed=0：wtmp 成功登录（USER_PROCESS）；failed=1：btmp 全部有用户名记录 */
static void llWalk(const char *data, size_t len, int failed, llEv *ev, int *ne, int cap) {
    size_t cnt = len / sizeof(struct utmp);
    for (size_t i = 0; i < cnt && *ne < cap; i++) {
        const struct utmp *u = (const struct utmp *)(data + i * sizeof(struct utmp));
        if (u->ut_tv.tv_sec <= 0) continue;
        if (!failed) {
            if (u->ut_type != USER_PROCESS) continue;
        } else {
            if (u->ut_type != USER_PROCESS && u->ut_type != LOGIN_PROCESS) continue;
        }
        if (!u->ut_user[0]) continue;
        llEv *e = &ev[(*ne)++];
        memset(e, 0, sizeof(*e));
        e->time = (time_t)u->ut_tv.tv_sec;
        e->failed = failed;
        llField(e->user, sizeof(e->user), u->ut_user, sizeof(u->ut_user));
        llField(e->terminal, sizeof(e->terminal), u->ut_line, sizeof(u->ut_line));
        llField(e->host, sizeof(e->host), u->ut_host, sizeof(u->ut_host));
    }
}

char *ctc_login_log_json(void) {
    size_t wl = 0, bl = 0;
    char *w = llReadUtmpSet("/var/log/wtmp", &wl);
    char *b = llReadUtmpSet("/var/log/btmp", &bl);

    llEv ev[LL_MAX_EVENTS];
    int ne = 0;
    if (w) llWalk(w, wl, 0, ev, &ne, LL_MAX_EVENTS);
    if (b) llWalk(b, bl, 1, ev, &ne, LL_MAX_EVENTS);
    free(w);
    free(b);
    if (!ne) return strdup("{\"entries\":[],\"total\":0}");

    /* 统一时间序：升序排序后超限丢最旧，再倒序输出（最近在前） */
    qsort(ev, ne, sizeof(llEv), llEvCmp);
    if (ne > LL_MAX_EVENTS) ne = LL_MAX_EVENTS;

    llBuf o;
    llbInit(&o);
    llbPut(&o, "{\"entries\":[");
    for (int i = ne - 1; i >= 0; i--) {
        llEv *e = &ev[i];
        char ts[32], *eu = llEsc(e->user), *et = llEsc(e->terminal), *eh = llEsc(e->host);
        char line[1024];
        snprintf(ts, sizeof(ts), "%lld", (long long)e->time);
        snprintf(line, sizeof(line),
                 "%s{\"time\":%s,\"user\":\"%s\",\"terminal\":\"%s\",\"host\":\"%s\",\"status\":\"%s\"}",
                 i == ne - 1 ? "" : ",", ts, eu, et, eh, e->failed ? "failed" : "success");
        llbPut(&o, line);
        free(eu); free(et); free(eh);
    }
    char tail[64];
    snprintf(tail, sizeof(tail), "],\"total\":%d}", ne);
    llbPut(&o, tail);
    return o.p;
}

/* ---- 重启日志：wtmp BOOT_TIME / shutdown 配对 ---- */

#define LL_BOOT_MAX 128

typedef struct {
    time_t boot;        /* 开机时刻 */
    time_t shutdown;    /* 关机时刻，0=未记录 */
    long long dur;      /* 时长秒，0=未知 */
    char   state[16];   /* running / clean / crash */
    char   kernel[96];  /* 开机记录 ut_host 常为内核版本 */
} llBoot;

/* /proc/stat 的 btime：本机当前开机的绝对时刻 */
static time_t llBootTime(void) {
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return 0;
    char line[512];
    time_t bt = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "btime ", 6) == 0) { bt = (time_t)strtoll(line + 6, NULL, 10); break; }
    }
    fclose(f);
    return bt;
}

/* /proc/uptime 首个字段：已运行秒数 */
static long long llUptime(void) {
    FILE *f = fopen("/proc/uptime", "r");
    if (!f) return 0;
    double up = 0;
    if (fscanf(f, "%lf", &up) != 1) up = 0;
    fclose(f);
    return (long long)up;
}

char *ctc_reboot_log_json(void) {
    size_t wl = 0;
    char *w = llReadUtmpSet("/var/log/wtmp", &wl);
    time_t btime = llBootTime();

    llBoot boots[LL_BOOT_MAX];
    int nb = 0;
    int open = -1;   /* 尚未配到关机记录的下标 */

    if (w) {
        size_t cnt = wl / sizeof(struct utmp);
        for (size_t i = 0; i < cnt && nb < LL_BOOT_MAX; i++) {
            const struct utmp *u = (const struct utmp *)(w + i * sizeof(struct utmp));
            if (u->ut_tv.tv_sec <= 0) continue;
            if (u->ut_type == BOOT_TIME) {
                /* 上一个 boot 未等到关机记录 → 异常掉电 */
                if (open >= 0) snprintf(boots[open].state, sizeof(boots[open].state), "crash");
                llBoot *bt = &boots[nb++];
                memset(bt, 0, sizeof(*bt));
                bt->boot = (time_t)u->ut_tv.tv_sec;
                snprintf(bt->state, sizeof(bt->state), "%s", "clean"); /* 先按正常，无后续关机记录再修正 */
                llField(bt->kernel, sizeof(bt->kernel), u->ut_host, sizeof(u->ut_host));
                open = nb - 1;
            } else if (u->ut_type == RUN_LVL && open >= 0) {
                /* shutdown 记录：user=shutdown（util-linux logwtmp 与 systemd 同口径） */
                char user[16];
                llField(user, sizeof(user), u->ut_user, sizeof(u->ut_user));
                if (strcmp(user, "shutdown") == 0 && boots[open].shutdown == 0) {
                    boots[open].shutdown = (time_t)u->ut_tv.tv_sec;
                    boots[open].dur = (long long)(boots[open].shutdown - boots[open].boot);
                    if (boots[open].dur < 0) boots[open].dur = 0;
                    open = -1;
                }
            }
        }
        free(w);
    }
    if (open >= 0) {
        /* 最后一个 boot：与 btime 吻合即运行中，否则视为异常中断 */
        if (btime && llabs((long long)(boots[open].boot - btime)) <= 5)
            snprintf(boots[open].state, sizeof(boots[open].state), "%s", "running");
        else
            snprintf(boots[open].state, sizeof(boots[open].state), "%s", "crash");
    }
    /* wtmp 丢失当前 boot 记录的兜底：用 btime 补一条运行中 */
    if (btime && (nb == 0 || llabs((long long)(boots[nb - 1].boot - btime)) > 5) && nb < LL_BOOT_MAX) {
        llBoot *bt = &boots[nb++];
        memset(bt, 0, sizeof(*bt));
        bt->boot = btime;
        snprintf(bt->state, sizeof(bt->state), "%s", "running");
    }

    llBuf o;
    llbInit(&o);
    llbPut(&o, "{\"boots\":[");
    for (int i = nb - 1; i >= 0; i--) {   /* 最近在前 */
        llBoot *bt = &boots[i];
        char bs[32], ss[32], ds[32], *ek = llEsc(bt->kernel);
        snprintf(bs, sizeof(bs), "%lld", (long long)bt->boot);
        snprintf(ss, sizeof(ss), "%lld", (long long)bt->shutdown);
        snprintf(ds, sizeof(ds), "%lld", bt->dur);
        char line[512];
        snprintf(line, sizeof(line),
                 "%s{\"boot_time\":%s,\"shutdown_time\":%s,\"duration_sec\":%s,\"state\":\"%s\",\"kernel\":\"%s\"}",
                 i == nb - 1 ? "" : ",", bs, ss, ds, bt->state, ek);
        llbPut(&o, line);
        free(ek);
    }
    char tail[192];
    long long up = llUptime();
    snprintf(tail, sizeof(tail), "],\"current\":{\"boot_time\":%lld,\"uptime_sec\":%lld},\"total\":%d}",
             (long long)btime, up, nb);
    llbPut(&o, tail);
    return o.p;
}
