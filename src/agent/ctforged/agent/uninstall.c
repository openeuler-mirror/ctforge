#include <sys/time.h>
/* 卸载保护：agent 必须获得服务端批准才能卸载。
 *
 * 用法：ctforge-agent --uninstall
 *   1. 连接服务端（走正常 TLS + 身份绑定）
 *   2. 发送 uninstall_req
 *   3. 服务端应答 approved=true 才允许卸载
 *   4. 未批准/连接失败 → 拒绝卸载，进程保持在线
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
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>

extern int ctc_tls_wrap(int fd, const char *host, const char *fp, int skip_verify);
extern void ctc_tls_cleanup(int fd);
extern int ctc_tls_write(int fd, const void *buf, int n);

/* 连接服务端（复用主流程的简化版） */
static int connect_server_quick(const ctc_config *cfg) {
    char port[16];
    snprintf(port, sizeof(port), "%d", cfg->server_port);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(cfg->server_host, port, &hints, &res) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {10, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;
    if (cfg->use_tls) {
        if (ctc_tls_wrap(fd, cfg->server_host,
                         cfg->server_fingerprint[0] ? cfg->server_fingerprint : NULL,
                         cfg->tls_skip_verify) < 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

/* 请求里的身份字段来自配置文件与主机名，可含任意字节；构帧
 * 遵循握手/注册帧的同一套转义规则（见 binding.c hs_esc）。 */
static char *un_esc(const char *s) {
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

/* 请求服务端批准卸载。返回 0=批准，1=未批准，-1=连接失败 */
int ctc_uninstall_request(const ctc_config *cfg) {
    int fd = connect_server_quick(cfg);
    if (fd < 0) {
        fprintf(stderr, "[ctc-agent] cannot reach server %s:%d — uninstall blocked\n",
                cfg->server_host, cfg->server_port);
        return -1;
    }

    char *e_id = un_esc(cfg->agent_id), *e_name = un_esc(cfg->name);
    if (!e_id || !e_name) {
        free(e_id); free(e_name);
        ctc_tls_cleanup(fd); close(fd);
        return -1;
    }

    /* 转义后身份字段最长膨胀 6 倍（\u%04x），定长小缓冲会把帧截
     * 成非法 JSON；帧放不下时按失败处理，卸载保持被拒绝。 */
    char payload[2048];
    int pn = snprintf(payload, sizeof(payload),
        "{\"agent_id\":\"%s\",\"hostname\":\"%s\",\"reason\":\"admin requested uninstall\"}",
        e_id, e_name);
    free(e_id); free(e_name);
    if (pn < 0 || (size_t)pn >= sizeof(payload)) {
        ctc_tls_cleanup(fd); close(fd);
        return -1;
    }

    /* 构造带 token 的顶层消息 */
    char full[4096];
    int fn = snprintf(full, sizeof(full),
        "{\"id\":\"uninstall-%ld\",\"type\":\"%s\",\"version\":%d,\"token\":\"%s\",\"payload\":%s}",
        (long)time(NULL), MSG_UNINSTALL_REQ, CTC_PROTO_VERSION, cfg->token, payload);
    if (fn < 0 || (size_t)fn >= sizeof(full)) {
        ctc_tls_cleanup(fd); close(fd);
        return -1;
    }

    uint32_t len = (uint32_t)strlen(full);
    uint32_t be = htonl(len);
    if (ctc_tls_write(fd, &be, 4) != 4 || ctc_tls_write(fd, full, (int)len) != (int)len) {
        ctc_tls_cleanup(fd);
        close(fd);
        return -1;
    }

    ctc_message resp = {0};
    if (ctc_recv(fd, &resp) < 0) {
        ctc_tls_cleanup(fd);
        close(fd);
        return -1;
    }

    int approved = 0;
    if (resp.type && !strcmp(resp.type, MSG_UNINSTALL_ACK) && resp.payload) {
        approved = ctc_json_get_bool(resp.payload, "approved", 0);
        char msg[256] = "";
        ctc_json_get_string(resp.payload, "message", msg, sizeof(msg));
        fprintf(stderr, "[ctc-agent] uninstall response: %s (approved=%d)\n", msg, approved);
    }
    ctc_message_free(&resp);
    ctc_tls_cleanup(fd);
    close(fd);
    return approved ? 0 : 1;
}

/* 执行卸载（仅在获批后调用） */
int ctc_do_uninstall(void) {
    /* 停掉 systemd 服务（合体形态：agent 即 ctforged 本体） */
    system("systemctl stop ctforged 2>/dev/null");
    system("systemctl disable ctforged 2>/dev/null");
    system("rm -f /etc/systemd/system/ctforged.service");
    system("systemctl stop ctforge-agent 2>/dev/null");
    system("systemctl disable ctforge-agent 2>/dev/null");
    system("rm -f /etc/systemd/system/ctforge-agent.service");
    system("systemctl daemon-reload 2>/dev/null");
    /* 删除二进制和配置 */
    unlink("/usr/sbin/ctforged");
    unlink("/usr/local/bin/ctforge-agent");
    system("rm -rf /etc/ctforge");
    system("rm -f /usr/share/ctforge/ctforge.socket");
    return 0;
}
