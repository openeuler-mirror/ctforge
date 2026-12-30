#include <sys/time.h>
/* 服务端扫描与批准握手
 *
 * 流程：
 *   1. 候选地址 = 局域网发现（UDP 广播）+ 配置 server_host(s) 列表
 *   2. 逐个握手：发 handshake_req，服务端回 handshake_ack
 *   3. 批准 → 记住批准来源地址，随后用该地址 register 进入会话
 *   4. 未批准（pending/rejected）= 被服务端阻断；批准状态完全以
 *      服务端为准（agent 无本地身份/绑定持久化）
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/utsname.h>
#include <ifaddrs.h>

/* ---- 系统信息采集 ---- */

/* 读 /etc/os-release 取 PRETTY_NAME */
void ctc_sysinfo(char *os_version, size_t os_sz, char *kernel, size_t k_sz) {
    os_version[0] = 0;
    kernel[0] = 0;

    FILE *f = fopen("/etc/os-release", "r");
    if (!f) f = fopen("/usr/lib/os-release", "r");
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (!strncmp(line, "PRETTY_NAME=", 12)) {
                char *v = line + 12;
                char *nl = strchr(v, '\n');
                if (nl) *nl = 0;
                /* 去引号 */
                if (*v == '"') {
                    v++;
                    char *q = strchr(v, '"');
                    if (q) *q = 0;
                }
                snprintf(os_version, os_sz, "%s", v);
                break;
            }
        }
        fclose(f);
    }
    struct utsname un;
    if (uname(&un) == 0) {
        snprintf(kernel, k_sz, "%s", un.release);
    }
}

/* ---- 握手 ---- */

/* JSON 字符串转义（身份字段防破帧）：name 可由服务端经 MSG_CONFIG_SET
 * 设成含引号/反斜杠的任意串——原样 %s 拼进握手帧会让 JSON 破损，
 * 服务端解析失败即拒绝注册。返回 malloc 串，失败返回 NULL。
 * 控制字符（<0x20）同样必须转义：Go 解码器对字符串字面量里的裸
 * 控制字节严格拒绝，而 config-set 的 name 无字符过滤、
 * ctc_json_get_string 又会把 \n/\t/\r 还原成裸字节存进配置——只转
 * 引号/反斜杠时含换行的名字依然破帧。\n/\t/\r 用短转义，其余控制
 * 字符用 \u00XX；每字符最坏 6 字节。 */
static char *hs_esc(const char *s) {
    if (!s) s = "";
    char *out = malloc(strlen(s) * 6 + 1);
    if (!out) return NULL;
    size_t n = 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            out[n++] = '\\';
            out[n++] = (char)c;
        } else if (c == '\n') {
            out[n++] = '\\';
            out[n++] = 'n';
        } else if (c == '\t') {
            out[n++] = '\\';
            out[n++] = 't';
        } else if (c == '\r') {
            out[n++] = '\\';
            out[n++] = 'r';
        } else if (c < 0x20) {
            n += (size_t)sprintf(out + n, "\\u%04x", (unsigned)c);
        } else {
            out[n++] = *p;
        }
    }
    out[n] = 0;
    return out;
}

/* 在已连接的 fd 上执行 handshake_req/ack 交换。
 * 成功且批准返回 0（out 记录批准来源地址，供随后 register）；未批准
 * 返回 1；失败返回 -1。 */
int ctc_handshake(int fd, const ctc_config *cfg, const char *host, int port, ctc_binding *out) {
    memset(out, 0, sizeof(*out));

    char os_ver[256] = "", kernel[128] = "";
    ctc_sysinfo(os_ver, sizeof(os_ver), kernel, sizeof(kernel));

    struct utsname un;
    uname(&un);

    ctc_metrics m;
    ctc_collect_metrics(&m);

    /* 自报本机对外 IP：服务端部署在 docker 端口映射后时，连接来源地址
     * 会被统一 SNAT 成网关（如 172.24.0.1），本机地址必须由 agent 自报 */
    char local_ip[64] = "";
    ctc_detect_local_ip(fd, NULL, local_ip, sizeof(local_ip));

    /* 身份字段转义后拼帧（name 等含引号时帧必须仍是合法 JSON）；
     * hostname 同样可含任意字节（sethostname），一并转义 */
    char *e_agent_id = hs_esc(cfg->agent_id);
    char *e_machineid = hs_esc(cfg->machineid);
    char *e_name = hs_esc(cfg->name);
    char *e_hostname = hs_esc(un.nodename);
    if (!e_agent_id || !e_machineid || !e_name || !e_hostname) {
        free(e_agent_id); free(e_machineid); free(e_name); free(e_hostname);
        return -1;
    }

    /* 构造 handshake_req 的 payload（machineid=主机唯一标识）。
     * 转义后各字段最长膨胀 6 倍（\u%04x），定长小缓冲装不下时
     * 帧会被拦腰截断——按最坏情况放足缓冲并校验 would-be 长度。 */
    char payload[4096];
    int pn = snprintf(payload, sizeof(payload),
        "{\"agent_id\":\"%s\",\"machineid\":\"%s\",\"name\":\"%s\",\"hostname\":\"%s\",\"ip\":\"%s\",\"os\":\"%s\","
        "\"os_version\":\"%s\",\"kernel\":\"%s\",\"arch\":\"%s\",\"version\":\"%s\","
        "\"disk_total_kb\":%llu,\"disk_used_kb\":%llu,\"disk_percent\":%.2f}",
        e_agent_id, e_machineid, e_name, e_hostname, local_ip, un.sysname,
        os_ver, kernel, un.machine, CTC_VERSION,
        (unsigned long long)m.disk_total_kb,
        (unsigned long long)m.disk_used_kb,
        m.disk_percent);
    free(e_agent_id); free(e_machineid); free(e_name); free(e_hostname);
    if (pn < 0 || (size_t)pn >= sizeof(payload)) return -1;

    /* 直接构造完整消息（含 token） */
    char full[4608];
    int fn = snprintf(full, sizeof(full),
        "{\"id\":\"hs-%ld\",\"type\":\"%s\",\"version\":%d,\"token\":\"%s\",\"payload\":%s}",
        (long)time(NULL), MSG_HANDSHAKE_REQ, CTC_PROTO_VERSION, cfg->token, payload);
    if (fn < 0 || (size_t)fn >= sizeof(full)) return -1;

    /* 用 ctc_send 无法带 token，这里手工发帧 */
    extern int ctc_tls_write(int fd, const void *buf, int n);
    uint32_t len = (uint32_t)strlen(full);
    uint32_t be = htonl(len);
    if (ctc_tls_write(fd, &be, 4) != 4) return -1;
    if (ctc_tls_write(fd, full, (int)len) != (int)len) return -1;

    /* 等应答 */
    ctc_message resp = {0};
    if (ctc_recv(fd, &resp) < 0) return -1;

    int rc = -1;
    if (resp.type && !strcmp(resp.type, MSG_HANDSHAKE_ACK)) {
        int approved = 0;
        if (resp.payload) {
            approved = ctc_json_get_bool(resp.payload, "approved", 0);
        }
        /* 信任模型：配置指定服务端地址 + 服务端批准门控。不再校验
         * server_id 一致性——服务端重建/迁移后身份即变，只要它批准
         * 本 agent 就接管使用；未批准（pending/rejected）即被阻断。 */
        if (approved) {
            snprintf(out->bound_server_ip, sizeof(out->bound_server_ip), "%s", host);
            out->bound_server_port = port;
            out->approved = 1;
            rc = 0;
        } else {
            rc = 1; /* 未批准 */
        }
    } else if (resp.type && !strcmp(resp.type, MSG_ERROR)) {
        rc = -1;
    }
    ctc_message_free(&resp);
    return rc;
}

/* ---- 局域网扫描 ---- */

/* 探测包格式（与 discover 服务端一致）：
 *   "CTC1" + 2B BE 长度 + JSON{type:"scan_req", agent_id:"..."} */

typedef struct {
    char ip[64];
    int port;
} server_cand;

/* 向局域网广播 scan 请求，收集应答 */
static int scan_lan(ctc_config *cfg, server_cand *out, int max) {
    int cnt = 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;

    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes));
    struct timeval tv = {1, 500000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    /* 绑定任意端口以接收应答 */
    struct sockaddr_in me = {0};
    me.sin_family = AF_INET;
    me.sin_port = 0; /* 临时端口 */
    me.sin_addr.s_addr = INADDR_ANY;
    bind(fd, (struct sockaddr *)&me, sizeof(me));

    /* 探测包：agent_id 可经 MSG_CONFIG_SET 设成含引号/反斜杠/控制
     * 字符的任意串（见 hs_esc 注释——握手帧同族问题已修，scan_req
     * 是最后一个未转义拼帧点）。原样拼进 JSON 会让帧破损，服务端
     * 解析失败静默丢包，LAN 扫描悄悄失效；转义后每字符最坏 6 字节
     * （\u%04x），agent_id 上限 127 字节，body 按 6x+128 放足，并对
     * would-be 长度校验（截断帧宁可不发）。 */
    char *e_agent_id = hs_esc(cfg->agent_id);
    if (!e_agent_id) return cnt;
    char body[1024];
    int blen = snprintf(body, sizeof(body),
        "{\"type\":\"scan_req\",\"agent_id\":\"%s\",\"version\":\"%s\"}",
        e_agent_id, CTC_VERSION);
    free(e_agent_id);
    if (blen < 0 || (size_t)blen >= sizeof(body)) return cnt;
    unsigned char pkt[1030];
    memcpy(pkt, "CTC1", 4);
    pkt[4] = (unsigned char)((blen >> 8) & 0xFF);
    pkt[5] = (unsigned char)(blen & 0xFF);
    memcpy(pkt + 6, body, (size_t)blen);

    /* 向广播地址和常见网段广播 */
    struct sockaddr_in to = {0};
    to.sin_family = AF_INET;
    to.sin_port = htons((unsigned short)(cfg->discover_port > 0 ? cfg->discover_port : CTC_DISCOVER_PORT));
    inet_pton(AF_INET, "255.255.255.255", &to.sin_addr);
    sendto(fd, pkt, (size_t)(6 + blen), 0, (struct sockaddr *)&to, sizeof(to));

    /* 同时向本机各网卡的定向广播地址发一份（更可靠） */
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
            if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
            if (!p->ifa_broadaddr) continue;
            const struct sockaddr_in *baddr = (struct sockaddr_in *)p->ifa_broadaddr;
            to.sin_addr = baddr->sin_addr;
            sendto(fd, pkt, (size_t)(6 + blen), 0, (struct sockaddr *)&to, sizeof(to));
        }
        freeifaddrs(ifa);
    }

    /* 收集应答（最多等 2 秒） */
    time_t deadline = time(NULL) + 2;
    unsigned char rbuf[1024];
    while (cnt < max && time(NULL) <= deadline) {
        struct sockaddr_in from = {0};
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&from, &flen);
        if (n < 6) continue;
        if (memcmp(rbuf, "CTC1", 4) != 0) continue;
        int bl = (rbuf[4] << 8) | rbuf[5];
        if (bl <= 0 || bl > (int)n - 6) continue;
        char resp[1024];
        memcpy(resp, rbuf + 6, (size_t)bl);
        resp[bl] = 0;

        /* 应答 JSON: {"type":"scan_resp","port":9000,"server_id":"..."} */
        char ip[64];
        snprintf(ip, sizeof(ip), "%s", inet_ntoa(from.sin_addr));
        int port = (int)ctc_json_get_int(resp, "port", 9000);

        /* 去重 */
        int dup = 0;
        for (int i = 0; i < cnt; i++) {
            if (!strcmp(out[i].ip, ip) && out[i].port == port) { dup = 1; break; }
        }
        if (!dup) {
            snprintf(out[cnt].ip, sizeof(out[cnt].ip), "%s", ip);
            out[cnt].port = port;
            cnt++;
        }
    }
    close(fd);
    return cnt;
}

/* 连接到指定服务端并握手（内部用） */
static int try_connect_handshake(const char *host, int port, const ctc_config *cfg,
                                 ctc_binding *out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    /* TLS 升级 */
    if (cfg->use_tls) {
        if (ctc_tls_wrap(fd, host, cfg->server_fingerprint[0] ? cfg->server_fingerprint : NULL,
                         cfg->tls_skip_verify) < 0) {
            close(fd);
            return -1;
        }
    }
    int rc = ctc_handshake(fd, cfg, host, port, out);
    extern void ctc_tls_cleanup(int fd);
    ctc_tls_cleanup(fd);
    close(fd);
    return rc;
}

/* 扫描局域网内的服务端并尝试握手。返回：
 *   0 = 已绑定成功（out 填充）
 *   1 = 找到服务端但未批准（待批准）
 *  -1 = 未找到任何服务端 */
int ctc_scan_server(ctc_config *cfg, ctc_binding *out) {
    memset(out, 0, sizeof(*out));

    /* 信任模型：配置指定服务端地址 + 服务端批准门控。无身份绑定——
     * 候选 = 局域网发现 + 配置地址列表，逐个握手，批准即接管。 */

    /* 扫描局域网 */
    server_cand cands[16];
    int n = scan_lan(cfg, cands, 16);
    if (n <= 0) {
        /* 回退：遍历 server_hosts 列表中的每个候选地址 */
        if (cfg->server_hosts[0]) {
            char hosts[512];
            strncpy(hosts, cfg->server_hosts, sizeof(hosts) - 1);
            hosts[sizeof(hosts) - 1] = '\0';
            char *saveptr = NULL;
            for (char *ip = strtok_r(hosts, ",", &saveptr); ip;
                 ip = strtok_r(NULL, ",", &saveptr)) {
                while (*ip == ' ' || *ip == '\t') ip++;
                size_t len = strlen(ip);
                while (len > 0 && (ip[len-1] == ' ' || ip[len-1] == '\t')) ip[--len] = '\0';
                if (!len) continue;

                fprintf(stderr, "[ctc-agent] scan fallback: trying %s:%d\n", ip, cfg->server_port);
                int rc = try_connect_handshake(ip, cfg->server_port, cfg, out);
                if (rc == 0) {
                    fprintf(stderr, "[ctc-agent] scan fallback: connected to %s:%d\n", ip, cfg->server_port);
                    return 0;
                }
                if (rc == 1) return 1;
            }
        }
        return -1;
    }

    int saw_pending = 0;
    for (int i = 0; i < n; i++) {
        ctc_binding got = {0};
        int rc = try_connect_handshake(cands[i].ip, cands[i].port, cfg, &got);
        if (rc == 0) {
            *out = got;
            if (!out->bound_server_ip[0]) {
                snprintf(out->bound_server_ip, sizeof(out->bound_server_ip), "%s", cands[i].ip);
            }
            /* 更新配置里的 server_host 为最新地址 */
            snprintf(cfg->server_host, sizeof(cfg->server_host), "%s", cands[i].ip);
            cfg->server_port = cands[i].port;
            return 0;
        }
        if (rc == 1) saw_pending = 1;
    }
    return saw_pending ? 1 : -1;
}
