/* SSH 登录事件流上报：扫描 sshd 日志增量，成功登录逐条上报（ssh_login）、
 * 失败登录聚合成增量计数 + 来源 IP 样本（ssh_fail），服务端按每主机
 * 规则做滑动窗口判定与告警（阈值可配，agent 不再做本地阈值判定）。
 *
 * 日志源：journalctl（sshd/ssh 单元，--since @epoch 精确增量）；无
 * journalctl 的精简系统回退读 /var/log/auth.log、/var/log/secure 尾部
 * （syslog 时间戳解析成 epoch 后同样按 ts 增量，256KB 足够覆盖 15s 轮询
 * 间隔内的新行 + 首扫基线去重）。
 *
 * 增量语义：last_ts = 已处理到的最新行时刻，只处理 ts > last_ts 的行
 * （同秒多行也逐行处理——爆破场景同一秒多行失败很常见）。基线以
 * boot_ts（进程启动时刻）为界：开机历史行（ts <= boot_ts）只推进水位
 * 不上报（避免重启风暴），启动后的实时行照常上报——即便落在首扫里
 * （静默主机首扫后的第一批实时事件不再被整体吞掉）。日志轮转/时间
 * 回跳由 last_ts 单调推进天然规避（旧窗口行 ts <= last_ts 全部跳过）。
 *
 * 历史上的 net_spike / ssh_brute 本地阈值检查已移除：服务端有 1s 指标
 * 流与每主机规则，评估更准且可配置；未升级的旧服务端仍有自身兜底检查。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define SSH_SCAN_INTERVAL 15      /* 扫描节流：~15s 一轮（心跳驱动） */
#define SSH_BASELINE_SEC  120     /* 首扫基线窗口：忽略该窗口内的历史行 */
#define SSH_TAIL_BYTES    262144  /* 文件回退的尾部读取量（256KB） */
#define SSH_MAX_LOGINS    3       /* 单轮成功登录上报上限（防连接风暴刷屏） */
#define SSH_MAX_IPS       4       /* 失败来源 IP 样本上限 */
#define SSH_IP_MAX        46      /* IPv6 地址上限（含结尾 \0） */

void ctc_anomaly_init(ctc_anomaly *st) {
    memset(st, 0, sizeof(*st));
    st->has_journal = -1;
    st->boot_ts = time(NULL); /* 启动锚点：晚于它才是实时事件 */
}

/* 发一条 anomaly 上报（detail 转义引号/反斜杠/换行） */
static void send_anomaly_msg(int fd, const char *kind, const char *level, const char *detail) {
    if (fd < 0) return;
    char esc[768];
    size_t j = 0;
    for (const char *p = detail; *p && j + 2 < sizeof(esc); p++) {
        if (*p == '"' || *p == '\\') esc[j++] = '\\';
        if (*p == '\n') { esc[j++] = '\\'; esc[j++] = 'n'; continue; }
        esc[j++] = *p;
    }
    esc[j] = 0;
    char payload[1024];
    snprintf(payload, sizeof(payload),
        "{\"kind\":\"%s\",\"level\":\"%s\",\"detail\":\"%s\"}", kind, level, esc);
    ctc_send_simple(fd, MSG_ANOMALY, payload);
}

/* journalctl 可用性探测（system 走 sh），结果缓存进状态 */
static int journal_available(ctc_anomaly *st) {
    if (st->has_journal < 0)
        st->has_journal = (system("command -v journalctl >/dev/null 2>&1") == 0) ? 1 : 0;
    return st->has_journal;
}

/* syslog 时间戳（"Dec  4 15:09:15"）→ epoch：无年份按当年推算；
 * 跨年边界（去年 12 月的日志在 1 月读，结果超前 now+1 天）回退一年。
 * 解析失败返回 0（调用方跳过该行）。 */
static time_t parse_syslog_ts(const char *line, time_t now) {
    static const char *months[] = { "Jan","Feb","Mar","Apr","May","Jun",
                                    "Jul","Aug","Sep","Oct","Nov","Dec" };
    char mon[8] = {0};
    int day = 0, hh = 0, mm = 0, ss = 0;
    if (sscanf(line, "%3s %d %d:%d:%d", mon, &day, &hh, &mm, &ss) != 5)
        return 0;
    int mi = 0;
    for (; mi < 12; mi++)
        if (!strcmp(mon, months[mi])) break;
    if (mi >= 12 || day < 1 || day > 31) return 0;
    struct tm tmv;
    const struct tm *cur = localtime(&now);
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = cur->tm_year;
    tmv.tm_mon = mi;
    tmv.tm_mday = day;
    tmv.tm_hour = hh;
    tmv.tm_min = mm;
    tmv.tm_sec = ss;
    time_t ts = mktime(&tmv);
    if (ts > now + 86400) { /* 跨年 */
        tmv.tm_year -= 1;
        ts = mktime(&tmv);
    }
    return ts;
}

/* 从 sshd 日志消息体提取用户与来源 IP（Accepted/Failed 行通用；
 * "for invalid user X from IP" 跳过 invalid user 前缀）。返回 0 成功。 */
static int parse_login_line(const char *msg, char *user, size_t usz,
                            char *ip, size_t ipsz) {
    const char *p = strstr(msg, " for ");
    if (!p) return -1;
    p += 5;
    if (!strncmp(p, "invalid user ", 13)) p += 13;
    /* 宽度尊重调用方缓冲：scanf 转换符的宽度字段不能引用形参，
     * 此前硬编码 63/45 把签名承诺的 usz/ipsz 架空——小于 64/46
     * 的调用方缓冲会被原样越界写。运行时拼接转换符即可兑现承诺
     * （生成串与原字面量逐字节一致），缓冲至少留 1 字节收 NUL。 */
    if (usz < 2 || ipsz < 2) return -1;
    char fmt[80];
    snprintf(fmt, sizeof(fmt), "%%%zu[a-zA-Z0-9._-] from %%%zu[0-9a-fA-F.:]",
             usz - 1, ipsz - 1);
    if (sscanf(p, fmt, user, ip) == 2)
        return 0;
    snprintf(fmt, sizeof(fmt), "%%%zu[a-zA-Z0-9._-]", usz - 1);
    if (sscanf(p, fmt, user) == 1) {
        ip[0] = 0; /* pam 折叠行可能无 from */
        return 0;
    }
    return -1;
}

/* 行级水位决策：返回 1 = 新行该处理，0 = 跳过（已处理过 / 时钟异常）。
 * max_ts 只收正常时刻的行——未来戳行（时钟回拨矫正下的旧日志，
 * ts 超出 now 2s 容差）不报也不推水位：推了会把水位顶到未来，时钟
 * 追上之前的真实事件全被去重门吞掉（检测暗窗）；先跳过则等时钟追上
 * 后照常处理（本就是真实发生过的事件）。 */
static int ssh_line_ts_take(time_t ts, time_t now, time_t last_ts, time_t *max_ts) {
    if (ts > now + 2) return 0;
    if (ts > *max_ts) *max_ts = ts;
    return ts > last_ts;
}

/* 每次心跳调用；内部 15s 节流。扫描窗口内 sshd 日志增量：
 * 新成功登录 → ssh_login 事件（逐条）；新失败 → ssh_fail 聚合
 * （count + 来源 IP 样本）。服务端滑动窗口累计判定；旧服务端不识别
 * 新 kind 静默忽略，无副作用。 */
void ctc_anomaly_check(int fd, ctc_anomaly *st) {
    if (fd < 0) return;
    time_t now = time(NULL);
    if (now - st->last_report < SSH_SCAN_INTERVAL) return;
    st->last_report = now;

    int has_journal = journal_available(st);
    int first = (st->last_ts == 0);
    time_t since = first ? now - SSH_BASELINE_SEC : st->last_ts;

    char cmd[512];
    if (has_journal) {
        snprintf(cmd, sizeof(cmd),
            "journalctl -u sshd -u ssh --since '@%ld' --no-pager -o short-unix 2>/dev/null",
            (long)since);
    } else {
        snprintf(cmd, sizeof(cmd),
            "{ tail -c %d /var/log/auth.log 2>/dev/null; "
            "tail -c %d /var/log/secure 2>/dev/null; }",
            SSH_TAIL_BYTES, SSH_TAIL_BYTES);
    }

    FILE *f = popen(cmd, "r");
    if (!f) return;

    long new_fails = 0;
    int sent_logins = 0;
    char ips[SSH_MAX_IPS][SSH_IP_MAX];
    int n_ips = 0;
    time_t max_ts = st->last_ts;
    char line[1024];

    while (fgets(line, sizeof(line), f)) {
        /* 行时刻与消息体：journal 行首浮点秒；文件行首 syslog 时间戳 */
        time_t ts = 0;
        const char *msg = NULL;
        if (has_journal) {
            const char *sp = strchr(line, ' ');
            if (!sp) continue;
            ts = (time_t)atof(line);
            const char *colon = strchr(sp + 1, ':');
            if (ts <= 0 || !colon) continue;
            msg = colon + 1;
        } else {
            const char *sp = strchr(line, ' ');
            if (!sp) continue;
            const char *colon = strchr(sp + 1, ':');
            if (!colon) continue;
            ts = parse_syslog_ts(line, now);
            if (ts <= 0) continue;
            msg = colon + 1;
        }
        /* 已处理过的旧行（含轮转回卷）照旧跳过；未来戳行连水位都不推
         * （防检测暗窗，时钟追上后照常处理）。 */
        if (!ssh_line_ts_take(ts, now, st->last_ts, &max_ts)) continue;

        int is_login = strstr(msg, "Accepted password") != NULL ||
                       strstr(msg, "Accepted publickey") != NULL;
        int is_fail = strstr(msg, "Failed password") != NULL ||
                      strstr(msg, "Invalid user") != NULL;
        if (!is_login && !is_fail) continue;

        /* 基线边界（仅首扫判定）：启动前的开机历史行只建基线不上报；
         * 启动后的实时行照常上报——静默主机的第一批实时事件不再被
         * 首扫整体吞掉。时钟异常（未来戳）行已在水位决策处整体跳过。 */
        int hist = first ? (ts <= st->boot_ts) : 0;
        char user[64] = {0}, ip[SSH_IP_MAX] = {0};
        if (parse_login_line(msg, user, sizeof(user), ip, sizeof(ip)) != 0) {
            if (is_fail && !hist) new_fails++; /* 解析不出细节也计数 */
            continue;
        }
        if (hist) continue; /* 开机历史行：建基线不报 */

        if (is_login) {
            if (sent_logins < SSH_MAX_LOGINS) {
                char detail[128];
                if (ip[0]) snprintf(detail, sizeof(detail), "%s from %s", user, ip);
                else snprintf(detail, sizeof(detail), "%s", user);
                send_anomaly_msg(fd, "ssh_login", "info", detail);
                sent_logins++;
            }
        } else {
            new_fails++;
            if (n_ips < SSH_MAX_IPS && ip[0]) {
                int dup = 0;
                for (int i = 0; i < n_ips; i++)
                    if (!strcmp(ips[i], ip)) { dup = 1; break; }
                if (!dup) snprintf(ips[n_ips++], SSH_IP_MAX, "%s", ip);
            }
        }
    }
    pclose(f);

    st->last_ts = max_ts; /* 单调推进（未识别行也推进，防窗口无限回扫） */

    /* 失败聚合上报：count + 来源 IP 样本（逗号拼接，JSON 里 ips 字段） */
    if (new_fails > 0) {
        char ipcsv[256] = {0};
        size_t off = 0;
        for (int i = 0; i < n_ips && off + SSH_IP_MAX < sizeof(ipcsv); i++) {
            if (i) ipcsv[off++] = ',';
            off += (size_t)snprintf(ipcsv + off, sizeof(ipcsv) - off, "%s", ips[i]);
        }
        char payload[512];
        snprintf(payload, sizeof(payload),
            "{\"kind\":\"ssh_fail\",\"level\":\"warning\",\"count\":%ld,\"ips\":\"%s\","
            "\"detail\":\"SSH 登录失败 %ld 次\"}",
            new_fails, ipcsv, new_fails);
        ctc_send_simple(fd, MSG_ANOMALY, payload);
    }
}
