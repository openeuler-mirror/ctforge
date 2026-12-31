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
#include <sys/klog.h>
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
 * 与直接放在顶层的形态。返回 malloc 的绝对路径（mtime 经出参带回）；未找到返回 NULL。
 */
static char *crFindVmcore(long long *mtime_out) {
    if (mtime_out) *mtime_out = 0;
    DIR *d = opendir(CR_CRASH_DIR);
    if (!d) return NULL;
    char best[1024] = "";
    long long best_mt = -1;
    const struct dirent *e;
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
    if (best_mt < 0) return NULL;
    if (mtime_out) *mtime_out = best_mt;
    return strdup(best);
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

typedef struct { char *p; size_t n, cap; int oom; } crBuf;
static void crbInit(crBuf *b) {
    b->cap = 8192; b->n = 0; b->oom = 0;
    b->p = malloc(b->cap);
    if (!b->p) { b->oom = 1; b->cap = 0; return; }
    b->p[0] = 0;
}
static void crbPut(crBuf *b, const char *s) {
    if (b->oom) return; /* 失效后丢弃后续片段，由出口统一作废 */
    size_t l = strlen(s);
    while (b->n + l + 1 > b->cap) {
        size_t nc = b->cap * 2;
        char *np = realloc(b->p, nc);
        if (!np) { b->oom = 1; return; } /* 原缓冲保留：不泄漏、状态不失真 */
        b->p = np; b->cap = nc;
    }
    memcpy(b->p + b->n, s, l + 1);
    b->n += l;
}

/* 整读一个文本文件（超上限保尾截断），返回 malloc 的 NUL 结尾缓冲；
 * 空文件/不可读返回 NULL */
static char *crReadFile(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    /* 崩溃现场（panic 行/Call Trace/寄存器上下文）集中在日志尾部：
     * 超过上限时保尾不保头——保头恰好把真正的崩溃痕迹截在保留窗之外 */
    if (fseeko(f, 0, SEEK_END) == 0) {
        off_t sz = ftello(f);
        if (sz > (off_t)CR_FILE_CAP) {
            fseeko(f, sz - (off_t)CR_FILE_CAP, SEEK_SET);
            int ch;
            while ((ch = fgetc(f)) != EOF && ch != '\n') {} /* 丢弃被截半的首行 */
        } else {
            rewind(f);
        }
    } else {
        rewind(f);
    }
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
    /* 与 crReadFile 同一保尾策略：管道不可 seek，缓冲写满后丢弃最旧的
     * 一半、保留最近的一半，最终留下的是日志尾部（崩溃现场所在） */
    for (;;) {
        if (n + 1 >= cap) {
            if (cap < CR_FILE_CAP) {
                cap *= 2;
                char *nb = realloc(buf, cap);
                if (!nb) break; /* 保留已读内容，与整读失败语义一致 */
                buf = nb;
            } else {
                size_t keep = cap / 2;
                memmove(buf, buf + n - keep, keep);
                n = keep;
            }
        }
        size_t r = fread(buf + n, 1, cap - n - 1, f);
        if (!r) break;
        n += r;
    }
    pclose(f);
    if (!n) { free(buf); return NULL; }
    buf[n] = 0;
    return buf;
}

/* ---- 兜底数据源：klogctl 内核环形缓冲 ---- */

/*
 * journalctl 缺席（非 systemd 主机）或查询为空时，退回 klogctl(READ_ALL)
 * 直接读当前启动的内核环形缓冲。行形如 "<lv>[123.456] msg"，前缀由
 * crParseLine 统一归一化；相对时间戳换不出墙钟，crash_time 走兜底路径。
 * 返回 malloc 文本；读不到返回 NULL。
 */
static char *crKlogDump(void) {
    int cap = klogctl(10 /* SYSLOG_ACTION_SIZE_BUFFER */, NULL, 0);
    if (cap <= 0) cap = 512 * 1024;
    if (cap > (int)CR_FILE_CAP) cap = (int)CR_FILE_CAP;
    char *buf = malloc((size_t)cap + 1);
    if (!buf) return NULL;
    int r = klogctl(3 /* READ_ALL */, buf, cap);
    if (r <= 0) { free(buf); return NULL; }
    buf[r] = 0;
    return buf;
}

/* ---- 行遍历、前缀归一化与崩溃要点提取 ---- */

#define CR_MAX_LINE 2048

typedef struct {
    long long epoch_sec;      /* journalctl short-unix 行首墙钟秒，0=无 */
    double rel_sec;           /* dmesg [123.456] 相对秒，<0=无 */
    char text[CR_MAX_LINE];   /* 剥掉全部前缀后的消息文本 */
} crLine;

/*
 * 行遍历：取 text 中从 *pos 起的下一行（剥掉行尾 \r\n）拷入 line。
 * 返回 1 表示取到一行（可能是空行），0 表示遍历结束；*pos 前进到下一行行首。
 */
static int crNextLine(const char *text, size_t *pos, char *line, size_t cap) {
    if (!text || !pos || !line || cap < 2) return 0;
    size_t start = *pos;
    if (!text[start]) return 0;
    const char *p = text + start;
    const char *nl = strchr(p, '\n');
    size_t raw = nl ? (size_t)(nl - p) : strlen(p);
    size_t n = raw < cap - 1 ? raw : cap - 1;
    memcpy(line, p, n);
    line[n] = 0;
    while (n > 0 && line[n - 1] == '\r') line[--n] = 0;
    *pos = nl ? (start + raw + 1) : (start + raw);
    return 1;
}

/*
 * 归一化一行原始日志，剥掉三类前缀：
 *   1. journalctl short-unix 的行首墙钟时间戳（<epoch 秒.微秒>，整数部分即秒）
 *   2. dmesg 相对时间戳（[ 1234.567890]）
 *   3. klogctl 级别标签（<3>）与 journalctl 短格式 "kernel: " 标识
 * 归一化结果（含时间元数据）写入 out。
 */
static void crParseLine(const char *raw, crLine *out) {
    if (!raw || !out) return;
    memset(out, 0, sizeof(*out));
    out->rel_sec = -1;
    const char *p = raw;
    while (*p == ' ' || *p == '\t') p++;
    /* <3> 级别标签（klogctl 形态） */
    if (*p == '<') {
        const char *q = p + 1;
        while (*q >= '0' && *q <= '9') q++;
        if (*q == '>' && q > p + 1) p = q + 1;
    }
    if (*p == '[') {
        /* dmesg 相对时间戳 */
        char *end = NULL;
        double v = strtod(p + 1, &end);
        if (end && *end == ']' && v >= 0) {
            out->rel_sec = v;
            p = end + 1;
        }
    } else {
        /* journalctl short-unix：<epoch_sec>.<micro>（整数部分即墙钟秒） */
        const char *q = p, *dot = NULL;
        while ((*q >= '0' && *q <= '9') || *q == '.') {
            if (*q == '.') { if (dot) break; dot = q; }
            q++;
        }
        if (dot && q > dot + 1 && (*q == ' ' || *q == '\t')) {
            out->epoch_sec = strtoll(p, NULL, 10);
            p = q;
        }
    }
    while (*p == ' ' || *p == '\t') p++;
    if (!strncasecmp(p, "kernel: ", 8)) {
        p += 8;
    } else {
        /* journalctl short-unix 在时间戳与 kernel: 之间带主机名：
         * "1733673600.100000 host kernel: msg"。跳过一个非空白 token
         * （主机名）再认 kernel:；认不出保持原位——dmesg/klogctl 行
         * 无主机名，普通用户态消息也不带 kernel: 标识 */
        const char *q = p;
        while (*q && *q != ' ' && *q != '\t') q++;
        while (*q == ' ' || *q == '\t') q++;
        if (!strncasecmp(q, "kernel: ", 8)) p = q + 8;
    }
    /* 再去一次前导空白（kernel: 后常见双空格；帧行也常缩进） */
    while (*p == ' ' || *p == '\t') p++;
    size_t l = strlen(p);
    while (l > 0 && (p[l - 1] == '\r' || p[l - 1] == '\n')) l--;
    if (l >= CR_MAX_LINE) l = CR_MAX_LINE - 1;
    memcpy(out->text, p, l);
    out->text[l] = 0;
}

/* 归一化后的行是否为崩溃原因行（panic/oops/BUG/保护性异常） */
static int crIsPanicLine(const char *t) {
    if (!t) return 0;
    return !strncmp(t, "Kernel panic", 12) || !strncmp(t, "Oops:", 5) ||
           !strncmp(t, "BUG:", 4) ||
           !strncmp(t, "general protection fault", 24) ||
           !strncmp(t, "Unable to handle", 16);
}

/*
 * 提取崩溃原因：第一处 panic/oops 行的归一化文本。
 * 命中返回 malloc 的 JSON 字符串值（带引号），未命中返回 NULL。
 */
static char *crPanicReason(const char *text) {
    if (!text) return NULL;
    char line[CR_MAX_LINE];
    size_t pos = 0;
    while (crNextLine(text, &pos, line, sizeof(line))) {
        crLine ln;
        crParseLine(line, &ln);
        if (!ln.text[0] || !crIsPanicLine(ln.text)) continue;
        char *esc = crEsc(ln.text);
        size_t cap = strlen(esc) + 3;
        char *out = malloc(cap);
        if (out) snprintf(out, cap, "\"%s\"", esc);
        free(esc);
        return out;
    }
    return NULL;
}

/*
 * 崩溃时刻：优先 panic/oops 行自带的墙钟时间；没有时退而取日志的
 * 最后一行墙钟时间（上一次启动日志的尾部≈崩溃前瞬间）；都没有再退
 * 回调用方给的场景兜底（vmcore 文件 mtime）。全部不可得返回 0。
 */
static long long crCrashTime(const char *text, long long fallback) {
    if (!text) return fallback;
    char line[CR_MAX_LINE];
    size_t pos = 0;
    long long last_ep = 0;
    while (crNextLine(text, &pos, line, sizeof(line))) {
        crLine ln;
        crParseLine(line, &ln);
        if (ln.epoch_sec > 0) last_ep = ln.epoch_sec;
        if (!ln.text[0] || !crIsPanicLine(ln.text)) continue;
        if (ln.epoch_sec > 0) return ln.epoch_sec;
    }
    return last_ep > 0 ? last_ep : fallback;
}

/*
 * 识别一行 Call Trace 帧：归一化行内应含 <func>+0xHEX/0xHEX [module]。
 * 兼容新旧内核两种形态（老内核帧行带 [<addr>] 地址前缀，扫描时从最后一个
 * +0x 反推函数名可同时覆盖）。`?` 开头的不确定帧同样视为帧。
 * 返回 1 并填充 func/raw/module（module 可为空串）；不像帧返回 0。
 */
static int crParseFrame(const char *t, char *func, size_t fcap, char *raw, size_t rcap,
                        char *module, size_t mcap) {
    if (!t || !func || !raw || !module || !fcap || !rcap || !mcap) return 0;
    func[0] = 0; raw[0] = 0; module[0] = 0;
    /* 找最后一个 +0x（帧行的偏移标记；地址前缀里若也有 +0x 会被后面校验排除） */
    const char *plus = NULL;
    for (const char *q = t; (q = strstr(q, "+0x")) != NULL; q += 3) plus = q;
    if (!plus) return 0;
    /* +0x 后必须是十六进制并以 /0x 收尾（帧的 size 段） */
    const char *q = plus + 3;
    while (*q && ((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f') || (*q >= 'A' && *q <= 'F'))) q++;
    if (strncmp(q, "/0x", 3)) return 0;
    /* 从 + 往回扫函数名（内核符号字符集：字母数字 _ . $） */
    const char *fs = plus;
    while (fs > t) {
        char c = fs[-1];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '$')
            fs--;
        else break;
    }
    if (fs == plus || fs < t) return 0;
    size_t fl = (size_t)(plus - fs);
    if (fl >= fcap) fl = fcap - 1;
    memcpy(func, fs, fl);
    func[fl] = 0;
    /* raw 段：func+0xOFF/0xSIZE */
    const char *re = q + 3;
    while (*re && ((*re >= '0' && *re <= '9') || (*re >= 'a' && *re <= 'f') || (*re >= 'A' && *re <= 'F'))) re++;
    size_t rl = (size_t)(re - fs);
    if (rl >= rcap) rl = rcap - 1;
    memcpy(raw, fs, rl);
    raw[rl] = 0;
    /* 可选模块标签 [xfs]（仅在 raw 段之后的第一个方括号） */
    const char *m = *re ? strchr(re, '[') : NULL;
    if (m && (m == re || m[-1] == ' ')) {
        const char *me = strchr(m + 1, ']');
        if (me && me > m + 1) {
            size_t ml = (size_t)(me - m - 1);
            if (ml >= mcap) ml = mcap - 1;
            memcpy(module, m + 1, ml);
            module[ml] = 0;
        }
    }
    return 1;
}

/*
 * 提取全部 Call Trace 帧（跨多个 Trace 段累计，上限 CR_MAX_FRAMES）。
 * 帧序列直接作为 JSON 数组写入 b。
 */
static void crPutFrames(crBuf *b, const char *text) {
    crBuf f;
    crbInit(&f);
    int n = 0, in_trace = 0;
    char line[CR_MAX_LINE];
    size_t pos = 0;
    while (crNextLine(text, &pos, line, sizeof(line)) && n < CR_MAX_FRAMES) {
        crLine ln;
        crParseLine(line, &ln);
        if (!ln.text[0]) continue;
        if (!strncmp(ln.text, "Call Trace:", 11) || strstr(ln.text, "--- interrupt ---")) {
            in_trace = 1;
            continue;
        }
        if (!in_trace) continue;
        /* 标记行：跳过但不终止段 */
        if (!strcmp(ln.text, "<TASK>") || !strcmp(ln.text, "</TASK>") ||
            !strcmp(ln.text, "<IRQ>") || !strcmp(ln.text, "</IRQ>") ||
            !strcmp(ln.text, "<EOE>"))
            continue;
        /* 寄存器/上下文头行（RIP:/Code:/Comm: 等）：终止本段，防止误当帧行 */
        if (!strncmp(ln.text, "RIP:", 4) || !strncmp(ln.text, "EIP:", 4) ||
            !strncmp(ln.text, "NIP:", 4) || !strncmp(ln.text, "Code:", 5) ||
            !strncmp(ln.text, "CR2:", 4) || !strncmp(ln.text, "Comm:", 5) ||
            !strncmp(ln.text, "CPU:", 4) || !strncmp(ln.text, "Pid:", 4) ||
            !strncmp(ln.text, "Tainted:", 8) || !strncmp(ln.text, "Hardware", 8) ||
            !strncmp(ln.text, "Mem-Info:", 9) || !strncmp(ln.text, "RSP:", 4) ||
            !strncmp(ln.text, "LR:", 3) || !strncmp(ln.text, "GPR", 3)) {
            in_trace = 0;
            continue;
        }
        char func[256], raw[512], module[128];
        if (!crParseFrame(ln.text, func, sizeof(func), raw, sizeof(raw), module, sizeof(module))) {
            /* 非帧行（RIP:/Comm:/--- end trace --- 等）终止本段，等待下一个 Trace 段 */
            in_trace = 0;
            continue;
        }
        char *ef = crEsc(func), *er = crEsc(raw), *em = crEsc(module);
        if (n) crbPut(&f, ",");
        /* crEsc 每字节最多膨胀 2 倍（引号/反斜杠/换行/制表转义），
         * 帧缓冲必须按转义后的最坏和预留：2*(511+255+127)+JSON 开销，
         * 与 crPutEvents 的 CR_MAX_LINE*2+64 同一形式。按原始字段上限
         * (512+256+128) 预留时，对抗性内核日志行（超长符号 + 引号
         * 模块名）会把帧截断成无收尾引号的残缺片段，整份 frames
         * 数组变非法 JSON，崩溃报告整份被丢弃。 */
        if (module[0]) {
            char one[(512 + 256 + 128) * 2 + 64];
            snprintf(one, sizeof(one), "{\"func\":\"%s\",\"raw\":\"%s\",\"module\":\"%s\"}", ef, er, em);
            crbPut(&f, one);
        } else {
            char one[(512 + 256) * 2 + 64];
            snprintf(one, sizeof(one), "{\"func\":\"%s\",\"raw\":\"%s\"}", ef, er);
            crbPut(&f, one);
        }
        free(ef); free(er); free(em);
        n++;
    }
    if (f.oom) b->oom = 1;
    crbPut(b, "[");
    crbPut(b, f.p);
    crbPut(b, "]");
    free(f.p);
}

/*
 * 关联事件提取：把 OOM、lockup、hung task、RCU stall、文件系统与 IO/硬件
 * 错误等「未死成或伴生」的关键行分类成 events。同类同文去重（oom 横幅与
 * lockup 提示会反复刷屏），上限 CR_MAX_EVENTS。
 */
#define CR_MAX_EVENTS 24

static const struct { const char *kind; const char *needle; } crEventKinds[] = {
    {"oom",         "Out of memory"},
    {"oom",         "oom-killer"},
    {"oom",         "Killed process"},
    {"soft_lockup", "soft lockup"},
    {"hard_lockup", "hard lockup"},
    {"hard_lockup", "Watchdog detected hard"},
    {"hung_task",   "hung_task"},
    {"hung_task",   "blocked for more than"},
    {"rcu_stall",   "detected stall"},
    {"rcu_stall",   "RCU stall"},
    {"fs_error",    "EXT4-fs error"},
    {"fs_error",    "XFS"},
    {"fs_error",    "BTRFS"},
    {"io_error",    "I/O error"},
    {"io_error",    "medium error"},
    {"hw_error",    "Machine check"},
    {"hw_error",    "Hardware Error"},
    {"segfault",    "segfault at"},
};

static void crPutEvents(crBuf *b, const char *text) {
    crBuf e;
    crbInit(&e);
    int n = 0;
    char seen[CR_MAX_EVENTS][160];
    char line[CR_MAX_LINE];
    size_t pos = 0;
    crbPut(b, "[");
    while (crNextLine(text, &pos, line, sizeof(line)) && n < CR_MAX_EVENTS) {
        crLine ln;
        crParseLine(line, &ln);
        if (!ln.text[0]) continue;
        const char *kind = NULL;
        for (size_t i = 0; i < sizeof(crEventKinds) / sizeof(crEventKinds[0]); i++) {
            if (strstr(ln.text, crEventKinds[i].needle)) { kind = crEventKinds[i].kind; break; }
        }
        if (!kind) continue;
        char key[160];
        snprintf(key, sizeof(key), "%s|%s", kind, ln.text);
        int dup = 0;
        for (int i = 0; i < n; i++)
            if (!strcmp(seen[i], key)) { dup = 1; break; }
        if (dup) continue;
        snprintf(seen[n], sizeof(seen[n]), "%s", key);
        char *el = crEsc(ln.text);
        char one[CR_MAX_LINE * 2 + 64];
        snprintf(one, sizeof(one), "%s{\"kind\":\"%s\",\"line\":\"%s\"}", n ? "," : "", kind, el);
        crbPut(&e, one);
        free(el);
        n++;
    }
    if (e.oom) b->oom = 1;
    crbPut(b, e.p);
    crbPut(b, "]");
    free(e.p);
}

/*
 * 原文尾巴：保留崩溃文本最后 CR_RAW_TAIL_LINES 行（panic 现场、Call Trace
 * 与寄存器上下文都集中在尾部），供前端原样展示与大模型做全文分析。
 */
static void crPutRawTail(crBuf *b, const char *text) {
    if (!text || !text[0]) { crbPut(b, "\"\""); return; }
    char ring[CR_RAW_TAIL_LINES][CR_MAX_LINE];
    int cnt = 0, idx = 0;
    size_t pos = 0;
    while (crNextLine(text, &pos, ring[idx], sizeof(ring[idx]))) {
        idx = (idx + 1) % CR_RAW_TAIL_LINES;
        if (cnt < CR_RAW_TAIL_LINES) cnt++;
    }
    crBuf t;
    crbInit(&t);
    /* 回读起点：写满过（发生滚动）从 idx 起是最旧行；未写满从 0 起 */
    int start = (cnt < CR_RAW_TAIL_LINES) ? 0 : idx;
    for (int i = 0; i < cnt; i++) {
        const char *one = ring[(start + i) % CR_RAW_TAIL_LINES];
        if (!one[0]) continue;
        char *e = crEsc(one);
        if (t.n) crbPut(&t, "\\n"); /* JSON 转义换行（两字符），不是真实换行字节 */
        crbPut(&t, e);
        if (t.oom) b->oom = 1;
        free(e);
    }
    crbPut(b, "\"");
    crbPut(b, t.p);
    crbPut(b, "\"");
    free(t.p);
}

/*
 * 提取 Tainted 标志（如 "Tainted: G W  O  E"）——污染标志决定崩溃是否
 * 可能与闭源模块、固件错误或强制卸载相关，是宕机归因与上游报障的重要
 * 上下文。返回 malloc 的 JSON 字符串值（带引号）；未找到返回 NULL。
 */
static char *crTaintedFlags(const char *text) {
    if (!text) return NULL;
    char line[CR_MAX_LINE];
    size_t pos = 0;
    while (crNextLine(text, &pos, line, sizeof(line))) {
        crLine ln;
        crParseLine(line, &ln);
        if (!ln.text[0] || strncmp(ln.text, "Tainted:", 8)) continue;
        char *esc = crEsc(ln.text);
        size_t cap = strlen(esc) + 3;
        char *out = malloc(cap);
        if (out) snprintf(out, cap, "\"%s\"", esc);
        free(esc);
        return out;
    }
    return NULL;
}

/*
 * 组装一个崩溃 entry。text 为归一化前的原始采集文本，path 供 vmcore
 * 源标注崩溃文件位置（前端展示与后续取证用），无则传 NULL。
 */
static void crAppendEntry(crBuf *b, int *total, const char *source, const char *text,
                          long long mtime, const char *path) {
    if (*total) crbPut(b, ",");
    crbPut(b, "{\"source\":\"");
    crbPut(b, source);
    crbPut(b, "\",\"crash_time\":");
    {
        char t[32];
        snprintf(t, sizeof(t), "%lld", crCrashTime(text, mtime));
        crbPut(b, t);
    }
    crbPut(b, ",\"panic\":");
    {
        char *panic = crPanicReason(text);
        crbPut(b, panic ? panic : "null");
        free(panic);
    }
    crbPut(b, ",\"frames\":");
    crPutFrames(b, text);
    crbPut(b, ",\"events\":");
    crPutEvents(b, text);
    crbPut(b, ",\"tainted\":");
    {
        char *tnt = crTaintedFlags(text);
        crbPut(b, tnt ? tnt : "null");
        free(tnt);
    }
    crbPut(b, ",\"raw_tail\":");
    crPutRawTail(b, text);
    if (path && *path) {
        char *ep = crEsc(path);
        crbPut(b, ",\"path\":\"");
        crbPut(b, ep);
        crbPut(b, "\"");
        free(ep);
    }
    crbPut(b, "}");
    (*total)++;
}

/*
 * 上一次启动日志是否值得单独产出 entry：有 panic 痕迹，且与 vmcore
 * 不是同一次崩溃。kdump 落盘的那次崩溃恰好就是上一次启动——panic
 * 原因行相同即视为同一现场，压制重复条目（一个崩溃只报一处）；
 * 原因不同（vmcore 是旧崩溃、上次启动又崩了新的一次）则两边都留。
 */
static int crPrevBootIsNewCrash(const char *jprev, const char *vm_panic) {
    if (!crHasPanicTrace(jprev)) return 0;
    if (!vm_panic) return 1;
    char *jp = crPanicReason(jprev);
    int dup = jp && strcmp(vm_panic, jp) == 0;
    free(jp);
    return !dup;
}

/*
 * 宕机日志采集入口：三级数据源各产出至多一个 entry（取到即止的顺序
 * 在此协调）。
 */
char *ctc_crash_log_json(void) {
    char *kernel = crKernelRelease();
    char *ek = crEsc(kernel ? kernel : "");
    crBuf b;
    crbInit(&b);
    crbPut(&b, "{\"entries\":[");
    /* 数据源一：kdump vmcore（存在即说明上次崩溃已落盘，权威源优先） */
    int total = 0;
    long long vmtime = 0;
    char *vm_panic = NULL;
    char *vmcore_path = crFindVmcore(&vmtime);
    if (vmcore_path) {
        char *raw = crReadFile(vmcore_path);
        if (raw) {
            vm_panic = crPanicReason(raw);
            crAppendEntry(&b, &total, "vmcore", raw, vmtime, vmcore_path);
            free(raw);
        }
        free(vmcore_path);
    }
    /* 数据源二：journalctl 上一次启动（含 panic 尾部；无 kdump 时的崩溃现场）。
     * 只在文本确有 panic/oops 痕迹时产出 entry，普通开关机日志不算崩溃；
     * 与 vmcore 同因（同一崩溃）时去重 */
    char *jprev = crJournalKernel(CR_PREV_BOOT);
    if (jprev) {
        if (crPrevBootIsNewCrash(jprev, vm_panic))
            crAppendEntry(&b, &total, "journal_prev", jprev, 0, NULL);
        free(jprev);
    }
    /* 数据源三：journalctl 当前启动（运行期 oops/OOM/lockup 现场采集）；
     * journalctl 缺席或无输出时退回 klogctl 读内核环形缓冲 */
    char *jcur = crJournalKernel(CR_CUR_BOOT);
    if (!jcur) jcur = crKlogDump();
    if (jcur) {
        if (crHasPanicTrace(jcur) || crHasAnomaly(jcur))
            crAppendEntry(&b, &total, "journal_current", jcur, 0, NULL);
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
    free(vm_panic);
    free(kernel);
    free(ek);
    /* 任一缓冲分配失败即整体作废：截断的 JSON 不是可分析的回复，
     * 宁可返 NULL 让服务端超时重试，绝不把半截帧当结果交出去 */
    if (b.oom) { free(b.p); return NULL; }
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

