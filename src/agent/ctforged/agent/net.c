#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <ifaddrs.h>

/* TLS 层接口（tls.c 实现；未 TLS 化时回退到原始 read/write） */
extern int ctc_tls_read(int fd, void *buf, int n);
extern int ctc_tls_write(int fd, const void *buf, int n);

/* 帧格式: 4字节大端长度 + JSON */
static int write_all(int fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n > 0) {
        /* errno 预清零：write 返回 0（TLS 错误映射）是成功语义、不更新
         * errno，线程残留的 EINTR 会把重试门变成死循环；只有本次调用
         * 真实设置的 EINTR 才允许重试。 */
        errno = 0;
        int w = ctc_tls_write(fd, p, (int)n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

static int read_all(int fd, void *buf, size_t n) {
    char *p = buf;
    while (n > 0) {
        /* errno 预清零：read 返回 0（EOF；TLS 侧为 SSL_read 的 0 返回
         * 错误映射）不更新 errno，线程残留的 EINTR 会把重试门变成
         * 死循环——服务端重启断连正是这条路径；只有本次调用真实
         * 设置的 EINTR 才允许重试。 */
        errno = 0;
        int r = ctc_tls_read(fd, p, (int)n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r; n -= (size_t)r;
    }
    return 0;
}

/* JSON 字符串转义输出到动态缓冲 */
static char *json_escape(const char *s) {
    if (!s) return strdup("");
    size_t cap = strlen(s) * 2 + 1, n = 0;
    char *out = malloc(cap);
    if (!out) return NULL;
    for (const char *p = s; *p; p++) {
        const char *rep = NULL;
        char tmp[8];
        switch (*p) {
            case '"': rep = "\\\""; break;
            case '\\': rep = "\\\\"; break;
            case '\n': rep = "\\n"; break;
            case '\r': rep = "\\r"; break;
            case '\t': rep = "\\t"; break;
            default:
                if ((unsigned char)*p < 0x20) { snprintf(tmp, sizeof(tmp), "\\u%04x", *p); rep = tmp; }
        }
        if (rep) {
            size_t rl = strlen(rep);
            if (n + rl + 1 > cap) {
                cap *= 2;
                char *np = realloc(out, cap);
                if (!np) { free(out); return NULL; } /* 与初始分配失败同一回退语义 */
                out = np;
            }
            memcpy(out + n, rep, rl); n += rl;
        } else {
            if (n + 2 > cap) {
                cap *= 2;
                char *np = realloc(out, cap);
                if (!np) { free(out); return NULL; } /* 同上：先释放原块再回退 */
                out = np;
            }
            out[n++] = *p;
        }
    }
    out[n] = 0;
    return out;
}

static int send_frame(int fd, const char *json) {
    uint32_t len = (uint32_t)strlen(json);
    if (len == 0 || len > CTC_MAX_MSG) return -1;
    uint32_t be = htonl(len);
    if (write_all(fd, &be, 4) < 0) return -1;
    return write_all(fd, json, len);
}

int ctc_send(int fd, const char *type, const char *id, const char *session_id, const char *payload_json) {
    char *etype = json_escape(type);
    /* cap 计入转义后的 type：json_escape 可能膨胀源串，固定 256 余量兜不住
     * 长 type——前缀一旦截断，返回的期望长度会把 n 推过 cap，后续 cap-n
     * 下溢成巨大 size_t，追加点即越界堆写 */
    size_t cap = 256 + (etype ? strlen(etype) : 0) + (id ? strlen(id) : 0)
               + (session_id ? strlen(session_id) : 0)
               + (payload_json ? strlen(payload_json) : 0);
    char *buf = malloc(cap);
    if (!etype || !buf) { free(etype); free(buf); return -1; }
    size_t n = snprintf(buf, cap, "{\"type\":\"%s\",\"version\":%d", etype, CTC_PROTO_VERSION);
    /* 追加链逐步校验：任一步截断即中止回收（下一步的 cap-n 已不可信） */
    if (n >= cap) goto fail;
    if (id && *id) {
        n += snprintf(buf + n, cap - n, ",\"id\":\"%s\"", id);
        if (n >= cap) goto fail;
    }
    if (session_id && *session_id) {
        n += snprintf(buf + n, cap - n, ",\"session_id\":\"%s\"", session_id);
        if (n >= cap) goto fail;
    }
    if (payload_json) {
        n += snprintf(buf + n, cap - n, ",\"payload\":%s", payload_json);
        if (n >= cap) goto fail;
    }
    snprintf(buf + n, cap - n, "}");
    int rc = send_frame(fd, buf);
    free(etype); free(buf);
    return rc;
fail:
    free(etype); free(buf);
    return -1;
}

int ctc_send_simple(int fd, const char *type, const char *payload_json) {
    return ctc_send(fd, type, NULL, NULL, payload_json);
}

/* 取本机对外 IPv4（见 ctforge.h 注释）：三级回退——已连接 fd 本地端 →
 * UDP 连 peer 的路由源地址 → getifaddrs 首个非回环 IPv4。 */
void ctc_detect_local_ip(int fd, const char *peer, char *out, size_t outlen)
{
    out[0] = '\0';

    /* 1) 已连接 socket 的本地端：最能代表"这条连接从哪个地址出去"，
     *    也是 server 在无 NAT 时看到的对端地址 */
    if (fd >= 0) {
        struct sockaddr_in sa;
        socklen_t slen = sizeof(sa);
        memset(&sa, 0, sizeof(sa));
        if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0 && sa.sin_family == AF_INET) {
            unsigned char b0 = (unsigned char)(sa.sin_addr.s_addr & 0xFF);
            if (b0 != 127 && b0 != 0)
                snprintf(out, outlen, "%s", inet_ntoa(sa.sin_addr));
        }
    }

    /* 2) UDP 连 peer（不发包，仅让内核选路由）：适合无已连接 fd 的
     *    场景，如发现广播前取源地址 */
    if (!out[0] && peer && peer[0]) {
        int ufd = socket(AF_INET, SOCK_DGRAM, 0);
        if (ufd >= 0) {
            struct sockaddr_in to, me;
            memset(&to, 0, sizeof(to));
            memset(&me, 0, sizeof(me));
            to.sin_family = AF_INET;
            to.sin_port = htons(9); /* discard 端口，不产生流量 */
            if (inet_pton(AF_INET, peer, &to.sin_addr) == 1
                && connect(ufd, (struct sockaddr *)&to, sizeof(to)) == 0
                && getsockname(ufd, (struct sockaddr *)&me, &(socklen_t){sizeof(me)}) == 0) {
                unsigned char b0 = (unsigned char)(me.sin_addr.s_addr & 0xFF);
                if (b0 != 127 && b0 != 0)
                    snprintf(out, outlen, "%s", inet_ntoa(me.sin_addr));
            }
            close(ufd);
        }
    }

    /* 3) 接口表兜底：首个非回环 IPv4 */
    if (!out[0]) {
        struct ifaddrs *ifa = NULL;
        if (getifaddrs(&ifa) == 0) {
            for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
                if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
                struct sockaddr_in *sa = (struct sockaddr_in *)p->ifa_addr;
                unsigned char b0 = (unsigned char)(sa->sin_addr.s_addr & 0xFF);
                if (b0 == 127 || b0 == 0) continue;
                snprintf(out, outlen, "%s", inet_ntoa(sa->sin_addr));
                break;
            }
            freeifaddrs(ifa);
        }
    }

    if (!out[0]) snprintf(out, outlen, "127.0.0.1");
}

/* 提取顶层字段原文（用于 id/type/session_id），payload 保留原始 JSON 子串 */
static char *dup_field_raw(const char *json, const char *key) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p == '"') {
        p++;
        const char *start = p;
        while (*p && !(*p == '"' && p[-1] != '\\')) p++;
        return strndup(start, (size_t)(p - start));
    }
    /* 非字符串：取到 , 或 } */
    const char *start = p;
    while (*p && *p != ',' && *p != '}') p++;
    return strndup(start, (size_t)(p - start));
}

static char *dup_payload_raw(const char *json) {
    const char *p = strstr(json, "\"payload\"");
    if (!p) return NULL;
    p += strlen("\"payload\"");
    while (*p == ' ' || *p == ':') p++;
    if (*p != '{' && *p != '[') return NULL;
    int depth = 0; const char *start = p;
    int in_str = 0, esc = 0;
    for (; *p; p++) {
        if (esc) { esc = 0; continue; }
        if (*p == '\\') { esc = 1; continue; }
        if (*p == '"') { in_str = !in_str; continue; }
        if (in_str) continue;
        if (*p == '{' || *p == '[') depth++;
        else if (*p == '}' || *p == ']') {
            depth--;
            if (depth == 0) return strndup(start, (size_t)(p - start + 1));
        }
    }
    return NULL;
}

int ctc_recv(int fd, ctc_message *out) {
    uint32_t be;
    if (read_all(fd, &be, 4) < 0) return -1;
    uint32_t len = ntohl(be);
    if (len == 0 || len > CTC_MAX_MSG) return -1;
    char *buf = malloc(len + 1);
    if (!buf) return -1;
    if (read_all(fd, buf, len) < 0) { free(buf); return -1; }
    buf[len] = 0;

    out->id = dup_field_raw(buf, "id");
    out->type = dup_field_raw(buf, "type");
    out->session_id = dup_field_raw(buf, "session_id");
    out->payload = dup_payload_raw(buf);
    free(buf);
    if (!out->type) { ctc_message_free(out); return -1; }
    return 0;
}

void ctc_message_free(ctc_message *m) {
    if (!m) return;
    free(m->id); free(m->type); free(m->session_id); free(m->payload);
    m->id = m->type = m->session_id = m->payload = NULL;
}
