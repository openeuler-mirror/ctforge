/*
 * ctforge.c - CTForge eBPF 框架桥接模块
 *
 * 通过 ctforged 的 JSON-RPC 接口（unix socket 或 tcp）转发控制命令。
 * 支持方法: lsmod / insmod / rmmod / mod / status
 */

#include "ctforge.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netdb.h>
#include <unistd.h>

/* socket I/O 超时：防止 ctforged 挂起时 agent 永远阻塞 */
#define CTFORGE_IO_TIMEOUT_SEC 10

#define CTFORGE_CFG_PATH "/etc/ctforge/ctforge.cfg"
#define CTFORGE_RESP_MAX (256 * 1024)

#include <sys/time.h>

static int ctforge_set_timeout(int fd)
{
    struct timeval tv;
    tv.tv_sec = CTFORGE_IO_TIMEOUT_SEC;
    tv.tv_usec = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0)
        return -1;
    return 0;
}

/* 从 ctforged 配置文件读取 listen 地址（"127.0.0.1:7000" 或 "unix:///path"） */
static int ctforge_read_listen(char *buf, size_t buflen)
{
    FILE *fp = fopen(CTFORGE_CFG_PATH, "r");
    if (!fp)
        return -1;

    char line[512];
    int found = -1;
    while (fgets(line, sizeof(line), fp)) {
        const char *p = strstr(line, "\"listen\"");
        if (!p)
            continue;
        const char *colon = strchr(p, ':');
        if (!colon)
            continue;
        const char *q1 = strchr(colon, '"');
        if (!q1)
            continue;
        const char *q2 = strchr(q1 + 1, '"');
        if (!q2)
            continue;
        size_t n = (size_t)(q2 - q1 - 1);
        if (n >= buflen)
            n = buflen - 1;
        memcpy(buf, q1 + 1, n);
        buf[n] = '\0';
        found = 0;
        break;
    }
    fclose(fp);
    return found;
}

static int ctforge_connect_unix(const char *path)
{
    if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "[ctforge] socket path too long (%zu >= %zu): %s\n",
                strlen(path),
                sizeof(((struct sockaddr_un *)0)->sun_path), path);
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (ctforge_set_timeout(fd) < 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int ctforge_connect_tcp(const char *host, int port)
{
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_str, &hints, &res) != 0)
        return -1;
    int fd = -1;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0)
            continue;
        if (ctforge_set_timeout(fd) < 0) {
            close(fd);
            fd = -1;
            continue;
        }
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* 建立到 ctforged 的连接；失败返回 -1 */
static int ctforge_connect(void)
{
    char listen_addr[256] = {0};
    if (ctforge_read_listen(listen_addr, sizeof(listen_addr)) != 0)
        return -1;

    if (strncmp(listen_addr, "unix://", 7) == 0)
        return ctforge_connect_unix(listen_addr + 7);

    char host[200] = {0};
    int port = 0;
    const char *colon = strrchr(listen_addr, ':');
    if (!colon)
        return -1;
    size_t hlen = (size_t)(colon - listen_addr);
    if (hlen >= sizeof(host))
        return -1;
    memcpy(host, listen_addr, hlen);
    port = atoi(colon + 1);
    if (port <= 0)
        return -1;
    return ctforge_connect_tcp(host, port);
}

/*
 * 向 ctforged 发送 JSON-RPC 请求并读取响应（一行 JSON）。
 * 返回 malloc 的响应字符串，调用方负责 free；失败返回 NULL。
 */
/*
 * JSON 字符串转义：转义 "、\ 与全部控制字符（RFC 8259 要求，
 * 控制字符用 \n/\r/\t 命名转义，其余用 \u00XX 形式）。
 * 关键防线：ctforged 按行分帧，params 中混入裸换行会把请求切成
 * 两帧，第二帧成为绕过 ctc_ctforge_exec 方法白名单的走私请求，
 * 因此输出中不得残留任何裸控制字符。最坏情况每个输入字符展开为
 * 6 字节（\u00XX），按 6*strlen(src)+1 分配（2n+1 会写越界）。
 * 失败返回 NULL，调用方负责 free。
 */
static char *ctforge_json_escape(const char *src)
{
    if (!src)
        return strdup("");
    size_t slen = strlen(src);
    /* 上限校验：防止超大 payload 导致内存耗尽（限制 1MB） */
    if (slen > 1024 * 1024)
        return NULL;
    char *dst = malloc(6 * slen + 1);
    if (!dst)
        return NULL;
    size_t off = 0;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)src[i];

        switch (c) {
        case '"':
            dst[off++] = '\\';
            dst[off++] = '"';
            break;
        case '\\':
            dst[off++] = '\\';
            dst[off++] = '\\';
            break;
        case '\n':
            dst[off++] = '\\';
            dst[off++] = 'n';
            break;
        case '\r':
            dst[off++] = '\\';
            dst[off++] = 'r';
            break;
        case '\t':
            dst[off++] = '\\';
            dst[off++] = 't';
            break;
        default:
            if (c < 0x20)
                off += (size_t)snprintf(dst + off, 7, "\\u%04x", c);
            else
                dst[off++] = (char)c;
        }
    }
    dst[off] = '\0';
    return dst;
}

static char *ctforge_rpc(const char *method, const char *params)
{
    int fd = ctforge_connect();
    if (fd < 0)
        return NULL;

    /* JSON 转义 params 防止注入（动态分配，支持长参数） */
    char *params_escaped = ctforge_json_escape(params ? params : "");
    if (!params_escaped) {
        close(fd);
        return NULL;
    }

    /* 构造与 ctforgectl 一致的请求格式 */
    const char *fmt =
        "{\"jsonrpc\":\"6.0\",\"type\":0,\"taskid\":%ld,"
        "\"method\":\"%s\",\"reqmsg\":{\"params\":\"%s\"}}\n";
    char *req = NULL;
    if (asprintf(&req, fmt, (long)time(NULL), method,
                 params_escaped) < 0) {
        free(params_escaped);
        close(fd);
        return NULL;
    }
    free(params_escaped);
    params_escaped = NULL;

    size_t off = 0, len = strlen(req);
    while (off < len) {
        ssize_t n = write(fd, req + off, len - off);
        if (n <= 0) {
            free(req);
            close(fd);
            return NULL;
        }
        off += (size_t)n;
    }
    free(req);

    char *resp = malloc(CTFORGE_RESP_MAX);
    if (!resp) {
        close(fd);
        return NULL;
    }
    size_t total = 0;
    while (total < CTFORGE_RESP_MAX - 1) {
        ssize_t n = read(fd, resp + total, CTFORGE_RESP_MAX - 1 - total);
        if (n <= 0)
            break;
        total += (size_t)n;
        if (memchr(resp, '\n', total))
            break;
    }
    close(fd);
    resp[total] = '\0';

    if (total == 0) {
        free(resp);
        return NULL;
    }
    /* 去掉行尾换行 */
    char *nl = strchr(resp, '\n');
    if (nl)
        *nl = '\0';
    return resp;
}

/*
 * 从 ctforged 响应 JSON 中提取 resmsg 字段并重新序列化。
 * 手动解析：找到 "resmsg": 后，根据值的第一个字符判断类型：
 *   - '{' 或 '['：扫描到匹配的闭合括号
 *   - '"'：扫描到下一个未转义的 '"'
 *   - 其他（数字/布尔/null）：扫描到 ',' 或 '}'
 * 不依赖 json-c，避免新增链接依赖。
 */
static char *ctforge_extract_resmsg(const char *resp)
{
    if (!resp)
        return NULL;

    const char *key = "\"resmsg\":";
    const char *p = strstr(resp, key);
    if (!p)
        return strdup(resp); /* 没有 resmsg 时返回原文 */
    p += strlen(key);

    /* 跳过空白 */
    while (*p == ' ' || *p == '\t')
        p++;

    if (!*p)
        return strdup(resp);

    const char *start = p;
    size_t len = 0;

    if (*p == '{' || *p == '[') {
        /* 对象或数组：找匹配的闭合括号 */
        int depth = 0;
        char open = *p, close = (*p == '{') ? '}' : ']';
        const char *s = p;
        int in_str = 0, escaped = 0;
        while (*s) {
            if (escaped) {
                escaped = 0;
            } else if (*s == '\\' && in_str) {
                escaped = 1;
            } else if (*s == '"') {
                in_str = !in_str;
            } else if (!in_str) {
                if (*s == open)
                    depth++;
                else if (*s == close) {
                    depth--;
                    if (depth == 0) {
                        s++;
                        break;
                    }
                }
            }
            s++;
        }
        len = (size_t)(s - start);
    } else if (*p == '"') {
        /* 字符串：找下一个未转义的引号 */
        const char *s = p + 1;
        int escaped = 0;
        while (*s) {
            if (escaped) {
                escaped = 0;
            } else if (*s == '\\') {
                escaped = 1;
            } else if (*s == '"') {
                s++;
                break;
            }
            s++;
        }
        len = (size_t)(s - start);
    } else {
        /* 数字/布尔/null：扫描到 ',' 或 '}' 或空白 */
        const char *s = p;
        while (*s && *s != ',' && *s != '}' && *s != ' ' && *s != '\t' && *s != '\n')
            s++;
        len = (size_t)(s - start);
    }

    if (len == 0)
        return strdup(resp);

    char *out = malloc(len + 1);
    if (!out)
        return NULL;
    memcpy(out, start, len);
    out[len] = '\0';
    return out;
}

/*
 * 对外接口：执行 ctforge 命令，返回 JSON 字符串（malloc）。
 * method: lsmod / insmod / rmmod / mod / status / show / events / ttl
 * params: 命令参数（如模块名/ttl 参数），可为空字符串
 */
char *ctc_ctforge_exec(const char *method, const char *params)
{
    if (!method || !*method)
        return strdup("{\"error\":\"empty method\"}");

    /* 仅允许白名单方法，防止任意 RPC 调用 */
    static const char *allowed[] = {"lsmod", "insmod", "rmmod",
                                    "mod",   "status", "show",
                                    "events", "ttl", NULL};
    int ok = 0;
    for (int i = 0; allowed[i]; i++) {
        if (strcmp(method, allowed[i]) == 0) {
            ok = 1;
            break;
        }
    }
    if (!ok)
        return strdup("{\"error\":\"method not allowed\"}");

    char *resp = ctforge_rpc(method, params ? params : "");
    if (!resp)
        return strdup("{\"error\":\"cannot connect to ctforged, "
                      "please check ctforged service\"}");

    char *resmsg = ctforge_extract_resmsg(resp);
    free(resp);
    if (!resmsg)
        return strdup("{\"error\":\"out of memory\"}");
    return resmsg;
}
