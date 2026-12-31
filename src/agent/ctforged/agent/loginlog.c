#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/* 主机日志族（登录/重启见下方第一、二节）：
 *   认证日志   auth.log / secure 解析 sudo、su、sshd 成功失败与会话事件
 *   内核日志   klogctl 读内核环形缓冲（无外部依赖），墙钟 = btime + 偏移
 *   定时任务   journalctl _COMM=cron 精确定位，cron/syslog 文件兜底
 *   软件包     dpkg.log / yum.log 安装、升级、卸载流水
 * 文本日志支持轮转文件（base.1 原始、base.N.gz zlib 解压）。
 * wtmp/btmp/BOOT 记录自研解析，不依赖 last/lastb。
 * 字段布局以 glibc <utmp.h> struct utmp 为准，整块读入后按记录长度游走。
 */
#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <utmp.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/klog.h>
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
/* OOM 语义：分配失败置 p=NULL，Put 变 no-op，最终 return NULL——
 * 调用方（agent.c 派发）对 NULL result 有统一兜底，不崩进程 */
static void llbInit(llBuf *b) {
    b->cap = 8192; b->n = 0;
    b->p = malloc(b->cap);
    if (!b->p) { b->cap = 0; return; }
    b->p[0] = 0;
}
static void llbPut(llBuf *b, const char *s) {
    if (!b->p) return;
    size_t l = strlen(s);
    while (b->n + l + 1 > b->cap) {
        b->cap *= 2;
        char *np = realloc(b->p, b->cap);
        if (!np) { free(b->p); b->p = NULL; b->cap = 0; b->n = 0; return; }
        b->p = np;
    }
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
    while ((r = fread(buf + n, 1, cap - n - 1, f)) > 0) {
        n += r;
        if (n + 1 >= cap) {
            if (cap >= LL_FILE_CAP) break;
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
    }
    fclose(f);
    if (!n) { free(buf); return NULL; }
    buf[n] = 0; /* 下游按 C 字符串消费（strtok_r 按行拆）：显式终止 */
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
    buf[n] = 0; /* 同 llReadPlain：字符串消费需终止符 */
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
        char *na = realloc(acc, acc_len + l + 1); /* +1 终止符：拼接结果同样按 C 字符串契约消费 */
        if (!na) { free(d); break; } /* 拼不动即止：不静音丢段 */
        memcpy(na + acc_len, d, l); acc = na; acc_len += l;
        acc[acc_len] = 0;
        free(d);
    }
    snprintf(p, sizeof(p), "%s.1", base);
    for (int pass = 0; pass < 2; pass++) {  /* pass0: base.1 原始；pass1: base 当前 */
        size_t l = 0;
        char *d = pass == 0 ? llReadPlain(p, &l) : llReadPlain(base, &l);
        if (!d) continue;
        char *na = realloc(acc, acc_len + l + 1); /* 同上：+1 终止符 */
        if (!na) { free(d); break; } /* 同上：拼接失败即止 */
        memcpy(na + acc_len, d, l); acc = na; acc_len += l;
        acc[acc_len] = 0;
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

/* failed=0：wtmp 成功登录（USER_PROCESS）；failed=1：btmp 全部有用户名记录
 * 倒序游走（新→旧），超 cap 时保留最新一段：正序游走会留下最旧 cap 条，
 * wtmp 一满就把 btmp 整体挤掉——失败登录恰是这个页面的安全关注点。 */
static void llWalk(const char *data, size_t len, int failed, llEv *ev, int *ne, int cap) {
    size_t cnt = len / sizeof(struct utmp);
    for (size_t k = 0; k < cnt && *ne < cap; k++) {
        size_t i = cnt - 1 - k;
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

    /* 双桶各留最新 cap 条（llWalk 倒序游走），再按时间归并取全局最新
     * cap 条：单桶直填时大文件会把另一来源整体挤出——wtmp 量大时
     * btmp（失败登录，本页面的安全关注点）一条不剩，且留下的还是
     * 最旧段。两桶归并在数学上等价于全局最新 cap 条：全局前 N 条
     * 必落在各源前 N 条之内。 */
    llEv evw[LL_MAX_EVENTS], evb[LL_MAX_EVENTS], ev[LL_MAX_EVENTS];
    int nw = 0, nb = 0, ne = 0, iw = 0, ib = 0;
    if (w) llWalk(w, wl, 0, evw, &nw, LL_MAX_EVENTS);
    if (b) llWalk(b, bl, 1, evb, &nb, LL_MAX_EVENTS);
    free(w);
    free(b);
    if (!nw && !nb) return strdup("{\"entries\":[],\"total\":0}");

    /* 两桶均已时间倒序（新→旧），双指针归并 */
    while (ne < LL_MAX_EVENTS && (iw < nw || ib < nb)) {
        int from_w;
        if (iw >= nw) from_w = 0;
        else if (ib >= nb) from_w = 1;
        else from_w = (evw[iw].time >= evb[ib].time);
        ev[ne++] = from_w ? evw[iw++] : evb[ib++];
    }

    /* 全局升序排序，输出倒序（最近在前） */
    /* ev[0..ne) are struct copies of entries llWalk emitted;
     * llWalk memset-zeroes each entry through its out-param
     * before bumping *ne. cppcheck cannot track the (*ne)++
     * indexed writes across the call boundary and misreads the
     * sort input as uninitialized; clang --analyze and gcc
     * -fanalyzer both stay clean here. Proven false positive,
     * suppressed. */
    // cppcheck-suppress uninitvar
    qsort(ev, ne, sizeof(llEv), llEvCmp);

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
        const llBoot *bt = &boots[i];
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

/* ================= 认证日志 ================= */

/* popen 跑只读命令（journalctl 兜底），带 timeout 包裹 */
static char *llRun(const char *cmd) {
    char wrapped[2048];
    snprintf(wrapped, sizeof(wrapped), "timeout 15 %s 2>/dev/null", cmd);
    if (strlen(wrapped) >= sizeof(wrapped) - 1) return NULL;
    FILE *f = popen(wrapped, "r");
    if (!f) return NULL;
    size_t cap = 65536, n = 0;
    char *buf = malloc(cap);
    if (!buf) { pclose(f); return NULL; }
    size_t r;
    while ((r = fread(buf + n, 1, cap - n - 1, f)) > 0) {
        n += r;
        if (n >= LL_FILE_CAP) break;
        if (n + 1 >= cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
    }
    pclose(f);
    buf[n] = 0;
    return buf;
}

/* 文本日志集合读取：与 llReadUtmpSet 同轮转序（复用其实现思路，命名泛化） */

static char *llReadTextSet(const char *base, size_t *len) {
    return llReadUtmpSet(base, len);
}

/* 时间戳解析：
 *   syslog   "Nov 27 10:30:01"（无年份 → 取当前年，超次日则回退一年）
 *   short-iso "2026-11-27T10:30:00+08:00"（journalctl -o short-iso） */
static time_t llParseTs(const char *s, int iso) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    if (iso) {
        if (!strptime(s, "%Y-%m-%dT%H:%M", &tm)) return 0;
        /* 秒可能出现在 +08:00 前，也可能是毫秒形式，取分钟精度已够用 */
        return mktime(&tm);
    }
    if (!strptime(s, "%b %d %H:%M:%S", &tm) && !strptime(s, "%b  %d %H:%M:%S", &tm)) return 0;
    time_t now = time(NULL);
    const struct tm *lt = localtime(&now);
    tm.tm_year = lt->tm_year;
    time_t t = mktime(&tm);
    if (t > now + 86400) {  /* 12 月底写次年日志的跨年修正 */
        tm.tm_year--;
        t = mktime(&tm);
    }
    return t;
}

/* 拆一行日志 → (时间, 消息体)。返回 NULL 表示行不可解析。
 * 消息体已去掉时间戳/主机名前缀，含 "ident[pid]: rest"。 */
static char *llSplitLine(char *line, time_t *out) {
    char *p = line;
    while (*p == ' ') p++;
    if (!*p) return NULL;
    if (isdigit((unsigned char)p[0]) && p[1] && isdigit((unsigned char)p[1]) &&
        isdigit((unsigned char)p[2]) && isdigit((unsigned char)p[3]) && p[4] == '-') {
        /* short-iso：ts host ident[pid]: msg */
        char ts[48] = {0};
        sscanf(p, "%47s", ts);
        char *host = p + strlen(ts);
        while (*host == ' ') host++;
        char *sp = strchr(host, ' ');
        if (!sp) return NULL;
        *out = llParseTs(ts, 1);
        char *body = sp + 1;
        while (*body == ' ') body++;
        return body;
    }
    /* syslog：Mon DD HH:MM:SS host ident[pid]: msg（日可能补空格） */
    char mon[8] = {0}, day[4] = {0}, hms[16] = {0}, host[128] = {0};
    int used = 0;
    if (sscanf(p, "%7s %3s %15s %127s %n", mon, day, hms, host, &used) < 4) return NULL;
    char ts[48];
    snprintf(ts, sizeof(ts), "%s %s %s", mon, day, hms);
    *out = llParseTs(ts, 0);
    char *body = p + used;
    while (*body == ' ') body++;
    return body;
}

/* 认证事件 */
typedef struct {
    time_t time;
    char kind[20];     /* sudo / su / ssh_ok / ssh_fail / ssh_invalid / session_open / session_close */
    char user[64];
    char host[128];
    char detail[256];
} llAuth;

/* 从消息体提取 "user"（token 到空白/':'）与 " from IP" */
static void llAuthUser(llAuth *e, const char *s) {
    size_t j = 0;
    while (s && *s && *s != ' ' && *s != ':' && j < sizeof(e->user) - 1) e->user[j++] = *s++;
    e->user[j] = 0;
}
static void llAuthHost(llAuth *e, const char *s) {
    /* s 指向 " from " 之后的 IP/host */
    if (!s) return;
    size_t j = 0;
    while (*s && *s != ' ' && j < sizeof(e->host) - 1) e->host[j++] = *s++;
    e->host[j] = 0;
}

/* 认证消息体（已含 ident 前缀）→ 事件；返回 0=不识别不收 */
static int llAuthParse(char *body, time_t t, llAuth *e) {
    memset(e, 0, sizeof(*e));
    e->time = t;

    if (strncmp(body, "sudo:", 5) == 0) {
        snprintf(e->kind, sizeof(e->kind), "%s", "sudo");
        char *rest = body + 5;
        while (*rest == ' ') rest++;
        llAuthUser(e, rest);
        const char *cmd = strstr(rest, "COMMAND=");
        if (cmd) snprintf(e->detail, sizeof(e->detail), "%s", cmd + 8);
        else snprintf(e->detail, sizeof(e->detail), "%s", rest);
        return 1;
    }
    if (strncmp(body, "su:", 3) == 0 || strncmp(body, "su[", 3) == 0) {
        snprintf(e->kind, sizeof(e->kind), "%s", "su");
        const char *rest = strstr(body, ": ");
        snprintf(e->detail, sizeof(e->detail), "%s", rest ? rest + 2 : body);
        /* su: (to root) user on pts/0；pam 行形如 "session opened for user X(uid=..)" */
        const char *to = strstr(body, "(to ");
        const char *by = strstr(body, ") ");
        if (to && by && by > to) {
            size_t n = (size_t)(by - to - 4);
            if (n < sizeof(e->user)) { memcpy(e->user, to + 4, n); e->user[n] = 0; }
        }
        if (!e->user[0]) {
            const char *fu = strstr(body, "for user ");
            if (fu) llAuthUser(e, fu + 9);
        }
        return 1;
    }
    if (strncmp(body, "sshd", 4) == 0) {
        char *rest = strstr(body, ": ");
        if (!rest) return 0;
        rest += 2;
        if (strncmp(rest, "Accepted ", 9) == 0) {
            snprintf(e->kind, sizeof(e->kind), "%s", "ssh_ok");
            const char *forp = strstr(rest, " for ");
            if (forp) llAuthUser(e, forp + 5);
            const char *from = strstr(rest, " from ");
            if (from) llAuthHost(e, from + 6);
            snprintf(e->detail, sizeof(e->detail), "%s", rest);
            return 1;
        }
        if (strncmp(rest, "Failed ", 7) == 0) {
            snprintf(e->kind, sizeof(e->kind), "%s", "ssh_fail");
            char *forp = strstr(rest, " for ");
            char *u = forp ? forp + 5 : NULL;
            if (u && strncmp(u, "invalid user ", 13) == 0) u += 13;
            llAuthUser(e, u);
            const char *from = strstr(rest, " from ");
            if (from) llAuthHost(e, from + 6);
            snprintf(e->detail, sizeof(e->detail), "%s", rest);
            return 1;
        }
        if (strncmp(rest, "Invalid user ", 13) == 0) {
            snprintf(e->kind, sizeof(e->kind), "%s", "ssh_invalid");
            llAuthUser(e, rest + 13);
            const char *from = strstr(rest, " from ");
            if (from) llAuthHost(e, from + 6);
            snprintf(e->detail, sizeof(e->detail), "%s", rest);
            return 1;
        }
        if (strncmp(rest, "session opened for user ", 24) == 0) {
            snprintf(e->kind, sizeof(e->kind), "%s", "session_open");
            llAuthUser(e, rest + 24);
            return 1;
        }
        if (strncmp(rest, "session closed for user ", 24) == 0) {
            snprintf(e->kind, sizeof(e->kind), "%s", "session_close");
            llAuthUser(e, rest + 24);
            return 1;
        }
        return 0;
    }
    return 0;
}

/* 认证日志正文集合：auth.log / secure 文件优先，journalctl 兜底 */
static int llAuthLoad(llAuth *ev, int cap) {
    static const char *files[] = { "/var/log/auth.log", "/var/log/secure", NULL };
    int ne = 0;
    for (int i = 0; files[i] && ne < cap; i++) {
        size_t l = 0;
        char *data = llReadTextSet(files[i], &l);
        if (!data) continue;
        char *save = NULL;
        for (char *line = strtok_r(data, "\n", &save); line && ne < cap;
             line = strtok_r(NULL, "\n", &save)) {
            time_t t = 0;
            char *body = llSplitLine(line, &t);
            if (!body) continue;
            if (llAuthParse(body, t, &ev[ne])) ne++;
        }
        free(data);
        if (ne > 0) break;   /* 已从文件拿到事件，不再兜底 */
    }
    if (ne == 0) {
        /* journalctl 兜底：short-iso 输出，同样的消息体解析 */
        char *out = llRun("journalctl --no-pager -o short-iso -n 2000 "
                          "_COMM=sudo _COMM=su _COMM=sshd _COMM=sshd-session");
        if (out) {
            char *save = NULL;
            for (char *line = strtok_r(out, "\n", &save); line && ne < cap;
                 line = strtok_r(NULL, "\n", &save)) {
                time_t t = 0;
                char *body = llSplitLine(line, &t);
                if (!body) continue;
                if (llAuthParse(body, t, &ev[ne])) ne++;
            }
            free(out);
        }
    }
    return ne;
}

char *ctc_auth_log_json(void) {
    llAuth ev[300];
    int ne = llAuthLoad(ev, 300);
    qsort(ev, ne, sizeof(llAuth), llEvCmp);
    if (ne > 300) ne = 300;

    llBuf o;
    llbInit(&o);
    llbPut(&o, "{\"entries\":[");
    for (int i = ne - 1; i >= 0; i--) {
        const llAuth *e = &ev[i];
        char ts[32], line[1024];
        char *ek = llEsc(e->kind), *eu = llEsc(e->user), *eh = llEsc(e->host), *ed = llEsc(e->detail);
        snprintf(ts, sizeof(ts), "%lld", (long long)e->time);
        snprintf(line, sizeof(line),
                 "%s{\"time\":%s,\"kind\":\"%s\",\"user\":\"%s\",\"host\":\"%s\",\"detail\":\"%s\"}",
                 i == ne - 1 ? "" : ",", ts, ek, eu, eh, ed);
        llbPut(&o, line);
        free(ek); free(eu); free(eh); free(ed);
    }
    char tail[64];
    snprintf(tail, sizeof(tail), "],\"total\":%d}", ne);
    llbPut(&o, tail);
    return o.p;
}

/* ================= 内核日志 ================= */

/* 内核事件 */
typedef struct {
    time_t time;
    int level;          /* 0-7 syslog 级别 */
    char msg[512];
} llKmsg;

static const char *kmsgLevelName(int lv) {
    static const char *names[8] = {
        "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
    };
    return (lv >= 0 && lv < 8) ? names[lv] : "unknown";
}

/* /dev/kmsg 结构化读取（root 可读）：记录格式 "level,seq,ts_us,flags;msg"，
 * ts_us 为开机起微秒数，墙钟 = btime + ts_us/1e6；
 * O_NONBLOCK 顺序读到 0/EAGAIN 即环形缓冲末尾（旧→新）。返回事件数，-1=不可用 */
static int llKmsgFromDev(llKmsg *ev, int cap) {
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -1;
    int ne = 0;
    char buf[4096];
    time_t btime = llBootTime();
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf) - 1);
        if (r <= 0) break;
        buf[r] = 0;
        /* 手工拆 "level,seq,ts,flags"：flags 到 ';' 为止，避免 %s 吞掉消息。
         * 用户态进程经 /dev/kmsg 写入的记录级别字段带 facility 位（如 30=daemon<<3|6），
         * 掩码取低 3 位即 syslog 级别 */
        const char *p = buf;
        char *end = NULL;
        long lv = strtol(p, &end, 10);
        if (end == p || *end != ',') continue;
        lv &= 7;
        p = end + 1;
        strtoull(p, &end, 10);          /* seq */
        if (*end != ',') continue;
        p = end + 1;
        double us = strtod(p, &end);
        if (end == p) continue;
        p = end;
        if (*p != ',') continue;
        const char *semi = strchr(p + 1, ';');
        if (!semi) continue;

        if (ne >= cap) {  /* 只留最新：滚动丢最旧 */
            memmove(ev, ev + 1, (size_t)(cap - 1) * sizeof(llKmsg));
            ne = cap - 1;
        }
        llKmsg *e = &ev[ne++];
        memset(e, 0, sizeof(*e));
        e->level = (int)lv;
        e->time = btime + (time_t)(us / 1e6);
        snprintf(e->msg, sizeof(e->msg), "%s", semi + 1);
        size_t ml = strlen(e->msg);
        while (ml > 0 && (e->msg[ml - 1] == '\n' || e->msg[ml - 1] == '\r')) e->msg[--ml] = 0;
    }
    close(fd);
    return ne;
}

char *ctc_kernel_log_json(void) {
    llKmsg ev[300];
    int ne = llKmsgFromDev(ev, 300);

    if (ne <= 0) {
        /* 兜底：klogctl(READ_ALL) 整读环形缓冲；行形如 "[off.us] msg"，
         * 部分内核带 "<lv>" 前缀；无级别时默认 info */
        static char kbuf[512 * 1024];
        int r = klogctl(3 /* READ_ALL */, kbuf, (int)sizeof(kbuf) - 1);
        if (r > 0) {
            kbuf[r] = 0;
            time_t btime = llBootTime();
            char *save = NULL;
            for (char *line = strtok_r(kbuf, "\n", &save); line && ne < 300;
                 line = strtok_r(NULL, "\n", &save)) {
                char *msg = line;
                int lv = 6;
                double off = 0;
                if (msg[0] == '<') {
                    lv = (int)strtol(msg + 1, NULL, 10) & 7;  /* 剥 facility 位 */
                    char *gt = strchr(msg, '>');
                    msg = gt ? gt + 1 : msg;
                }
                if (msg[0] == '[') {
                    char *end = strchr(msg, ']');
                    if (end && sscanf(msg, "[%lf]", &off) == 1) msg = end + 1;
                }
                while (*msg == ' ') msg++;
                if (!*msg) continue;
                llKmsg *e = &ev[ne++];
                memset(e, 0, sizeof(*e));
                e->level = lv;
                e->time = btime + (time_t)off;
                snprintf(e->msg, sizeof(e->msg), "%s", msg);
            }
        }
    }

    llBuf o;
    llbInit(&o);
    llbPut(&o, "{\"entries\":[");
    for (int i = ne - 1; i >= 0; i--) {   /* 最新在前 */
        const llKmsg *e = &ev[i];
        char ts[32], line[1024];
        char *em = llEsc(e->msg);
        snprintf(ts, sizeof(ts), "%lld", (long long)e->time);
        snprintf(line, sizeof(line),
                 "%s{\"time\":%s,\"level\":%d,\"level_name\":\"%s\",\"message\":\"%s\"}",
                 i == ne - 1 ? "" : ",", ts, e->level, kmsgLevelName(e->level), em);
        llbPut(&o, line);
        free(em);
    }
    char tail[64];
    snprintf(tail, sizeof(tail), "],\"total\":%d}", ne);
    llbPut(&o, tail);
    return o.p;
}

/* ================= 定时任务日志 ================= */

/* cron 事件 */
typedef struct {
    time_t time;
    char user[64];
    char command[384];
} llCron;

/* 消息体形如 "CRON[2733]: (root) CMD (/usr/bin/foo args)"（crond 同构），
 * 提取 user 与 command；非 CMD 行（pam 会话等）不收 */
static int llCronParse(char *body, time_t t, llCron *e) {
    char *mark = strstr(body, ") CMD (");
    if (!mark) return 0;
    const char *open = NULL;
    for (char *q = mark; q > body; q--) {
        if (*q == '(') { open = q; break; }
    }
    if (!open) return 0;
    memset(e, 0, sizeof(*e));
    e->time = t;
    size_t un = (size_t)(mark - open - 1);
    if (un >= sizeof(e->user)) un = sizeof(e->user) - 1;
    memcpy(e->user, open + 1, un);
    e->user[un] = 0;

    const char *cmd = mark + 7;
    size_t cl = strlen(cmd);
    while (cl > 0 && (cmd[cl - 1] == '\n' || cmd[cl - 1] == ' ')) cl--;
    if (cl > 0 && cmd[cl - 1] == ')') cl--;   /* 去尾部配对括号 */
    if (cl >= sizeof(e->command)) cl = sizeof(e->command) - 1;
    memcpy(e->command, cmd, cl);
    e->command[cl] = 0;
    return e->user[0] && e->command[0];
}

static int llCronLoad(llCron *ev, int cap) {
    int ne = 0;
    /* journalctl 精确定位 cron/crond 进程日志（systemd 主机必有 journal） */
    char *out = llRun("journalctl --no-pager -o short-iso -n 1000 _COMM=cron _COMM=crond");
    if (out) {
        char *save = NULL;
        for (char *line = strtok_r(out, "\n", &save); line && ne < cap;
             line = strtok_r(NULL, "\n", &save)) {
            time_t t = 0;
            char *body = llSplitLine(line, &t);
            if (!body) continue;
            if (strncmp(body, "CRON", 4) != 0) continue;
            if (llCronParse(body, t, &ev[ne])) ne++;
        }
        free(out);
    }
    if (ne == 0) {
        /* 文件兜底：RHEL /var/log/cron；Debian rsyslog 走 /var/log/syslog */
        static const char *files[] = { "/var/log/cron", "/var/log/syslog", NULL };
        for (int i = 0; files[i] && ne < cap; i++) {
            size_t l = 0;
            char *data = llReadTextSet(files[i], &l);
            if (!data) continue;
            char *save = NULL;
            for (char *line = strtok_r(data, "\n", &save); line && ne < cap;
                 line = strtok_r(NULL, "\n", &save)) {
                time_t t = 0;
                char *body = llSplitLine(line, &t);
                if (!body) continue;
                if (strncmp(body, "CRON", 4) != 0) continue;
                if (llCronParse(body, t, &ev[ne])) ne++;
            }
            free(data);
            if (ne > 0) break;
        }
    }
    return ne;
}

char *ctc_cron_log_json(void) {
    llCron ev[300];
    int ne = llCronLoad(ev, 300);
    qsort(ev, ne, sizeof(llCron), llEvCmp);
    if (ne > 300) ne = 300;

    llBuf o;
    llbInit(&o);
    llbPut(&o, "{\"entries\":[");
    for (int i = ne - 1; i >= 0; i--) {
        const llCron *e = &ev[i];
        char ts[32], line[1024];
        char *eu = llEsc(e->user), *ec = llEsc(e->command);
        snprintf(ts, sizeof(ts), "%lld", (long long)e->time);
        snprintf(line, sizeof(line),
                 "%s{\"time\":%s,\"user\":\"%s\",\"command\":\"%s\"}",
                 i == ne - 1 ? "" : ",", ts, eu, ec);
        llbPut(&o, line);
        free(eu); free(ec);
    }
    char tail[64];
    snprintf(tail, sizeof(tail), "],\"total\":%d}", ne);
    llbPut(&o, tail);
    return o.p;
}

/* ================= 软件包管理日志 ================= */

/* 软件包事件 */
typedef struct {
    time_t time;
    char action[12];      /* install / upgrade / remove / purge */
    char package[160];
    char version[96];     /* 新版本 */
    char old_version[96]; /* 旧版本（安装为空） */
} llPkg;

/* dpkg.log 行："2026-11-27 10:30:01 install foo:amd64 <none> 1.2.3"
 * 只收 install/upgrade/remove/purge；status/configure/startup 等流水跳过 */
static int llPkgParseDpkg(char *line, llPkg *e) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    char *rest = strptime(line, "%Y-%m-%d %H:%M:%S ", &tm);
    if (!rest) return 0;
    char action[24] = {0};
    if (sscanf(rest, "%23s", action) != 1) return 0;
    if (strcmp(action, "install") && strcmp(action, "upgrade") &&
        strcmp(action, "remove") && strcmp(action, "purge")) return 0;
    memset(e, 0, sizeof(*e));
    e->time = mktime(&tm);
    snprintf(e->action, sizeof(e->action), "%s", action);
    char *p = rest + strlen(action);
    while (*p == ' ') p++;
    /* "pkg [old] [new]"：去掉 "<none>" 后按位次填充 */
    char tok[160] = {0};
    int slot = 0;
    char *save = NULL;
    for (const char *t = strtok_r(p, " \t", &save); t && slot < 3; t = strtok_r(NULL, " \t", &save)) {
        if (!strcmp(t, "<none>")) { slot++; continue; }
        if (slot == 0) snprintf(e->package, sizeof(e->package), "%s", t);
        else if (slot == 1) snprintf(e->old_version, sizeof(e->old_version), "%s", t);
        else if (slot == 2) snprintf(e->version, sizeof(e->version), "%s", t);
        slot++;
    }
    (void)tok;
    return e->package[0] != 0;
}

/* yum.log 行："Nov 27 10:30:01 Installed: foo-1.2.3-1.el8.x86_64"（Updated/Erased 同构） */
static int llPkgParseYum(char *line, llPkg *e) {
    char mon[8] = {0}, day[4] = {0}, hms[16] = {0}, act[24] = {0};
    int used = 0;
    if (sscanf(line, "%7s %3s %15s %23s %n", mon, day, hms, act, &used) != 4) return 0;
    if (strcmp(act, "Installed:") == 0) snprintf(e->action, sizeof(e->action), "%s", "install");
    else if (strcmp(act, "Updated:") == 0) snprintf(e->action, sizeof(e->action), "%s", "upgrade");
    else if (strcmp(act, "Erased:") == 0) snprintf(e->action, sizeof(e->action), "%s", "remove");
    else return 0;
    char ts[48];
    snprintf(ts, sizeof(ts), "%s %s %s", mon, day, hms);
    e->time = llParseTs(ts, 0);
    char *pkg = line + used;
    while (*pkg == ' ') pkg++;
    size_t pl = strlen(pkg);
    while (pl > 0 && pkg[pl - 1] == '\n') pl--;
    if (!pl) return 0;
    if (pl >= sizeof(e->package)) pl = sizeof(e->package) - 1;
    memcpy(e->package, pkg, pl);
    e->package[pl] = 0;
    return 1;
}

/* dnf.rpm.log 行："2026-12-01T22:49:25+0800 SUBDEBUG Installed: tree-2.1.1-1.ctl4.x86_64"
 * 动词映射到统一动作集；Upgraded 的旧版本走 Cleanup 行，v1 不拆包名对应，仅记新版本 */
static int llPkgParseDnf(char *line, llPkg *e) {
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    char *rest = strptime(line, "%Y-%m-%dT%H:%M:%S", &tm);
    if (!rest) return 0;
    while (*rest == '+' || *rest == '-' || isdigit((unsigned char)*rest)) rest++;  /* 时区偏移，日志为本地时间 */
    while (*rest == ' ') rest++;
    char *sp = strchr(rest, ' ');
    if (!sp) return 0;                      /* 跳过 INFO/DEBUG/SUBDEBUG 级别标签 */
    char *msg = sp + 1;

    static const struct { const char *verb, *action; } verbs[] = {
        { "Installed: ",   "install" },
        { "Reinstalled: ", "install" },
        { "Upgraded: ",    "upgrade" },
        { "Downgraded: ",  "upgrade" },
        { "Erased: ",      "remove" },
        { "Obsoleted: ",   "remove" },
    };
    for (size_t i = 0; i < sizeof(verbs) / sizeof(verbs[0]); i++) {
        size_t vl = strlen(verbs[i].verb);
        if (strncmp(msg, verbs[i].verb, vl) == 0) {
            memset(e, 0, sizeof(*e));
            e->time = mktime(&tm);
            snprintf(e->action, sizeof(e->action), "%s", verbs[i].action);
            const char *pkg = msg + vl;
            size_t pl = strlen(pkg);
            while (pl > 0 && (pkg[pl - 1] == '\n' || pkg[pl - 1] == ' ')) pl--;
            if (!pl) return 0;
            if (pl >= sizeof(e->package)) pl = sizeof(e->package) - 1;
            memcpy(e->package, pkg, pl);
            e->package[pl] = 0;
            /* NEVRA 里 "名-版本-释出.架构"，整串保留（yum.log 同口径） */
            return 1;
        }
    }
    return 0;   /* Cleanup:/Verify: 等其他动词不收 */
}

static int llPkgLoad(llPkg *ev, int cap) {
    int ne = 0;
    static const struct {
        const char *file;
        int (*parse)(char *, llPkg *);
    } srcs[] = {
        { "/var/log/dpkg.log",    llPkgParseDpkg },
        { "/var/log/yum.log",     llPkgParseYum },
        { "/var/log/dnf.rpm.log", llPkgParseDnf },
    };
    for (size_t i = 0; i < sizeof(srcs) / sizeof(srcs[0]) && ne < cap; i++) {
        size_t l = 0;
        char *data = llReadTextSet(srcs[i].file, &l);
        if (!data) continue;
        char *save = NULL;
        for (char *line = strtok_r(data, "\n", &save); line && ne < cap;
             line = strtok_r(NULL, "\n", &save)) {
            if (srcs[i].parse(line, &ev[ne])) ne++;
        }
        free(data);
        if (ne > 0) break;
    }
    return ne;
}

char *ctc_pkg_log_json(void) {
    llPkg ev[300];
    int ne = llPkgLoad(ev, 300);
    qsort(ev, ne, sizeof(llPkg), llEvCmp);
    if (ne > 300) ne = 300;

    llBuf o;
    llbInit(&o);
    llbPut(&o, "{\"entries\":[");
    for (int i = ne - 1; i >= 0; i--) {
        const llPkg *e = &ev[i];
        char ts[32], line[1024];
        char *ea = llEsc(e->action), *ep = llEsc(e->package);
        char *ev2 = llEsc(e->version), *eo = llEsc(e->old_version);
        snprintf(ts, sizeof(ts), "%lld", (long long)e->time);
        snprintf(line, sizeof(line),
                 "%s{\"time\":%s,\"action\":\"%s\",\"package\":\"%s\",\"version\":\"%s\",\"old_version\":\"%s\"}",
                 i == ne - 1 ? "" : ",", ts, ea, ep, ev2, eo);
        llbPut(&o, line);
        free(ea); free(ep); free(ev2); free(eo);
    }
    char tail[64];
    snprintf(tail, sizeof(tail), "],\"total\":%d}", ne);
    llbPut(&o, tail);
    return o.p;
}
