/* UDP 局域网发现：周期向 255.255.255.255:discover_port 广播本机信息，
 * 服务端监听同端口即可在控制台展示"局域网内有哪些 agent"。
 * 报文: 4B 魔数 "CTC1" + 2B BE 长度 + JSON
 */
#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/utsname.h>

static int g_discover_run = 0;
static pthread_t g_tid;

/* 身份字段 JSON 转义（引号/反斜杠/控制字符）——与握手帧 hs_esc 同族：
 * name 管理员可设、hostname 内核接受任意字节，含特殊字符时帧必须仍是
 * 合法 JSON，否则服务端 json.Unmarshal 失败静默丢弃，主机永不上发现列表 */
static char *disc_esc(const char *s) {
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

static void *discover_loop(void *arg) {
    ctc_config cfg = *(ctc_config *)arg;
    free(arg);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return NULL;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes));

    struct sockaddr_in to = {0};
    to.sin_family = AF_INET;
    to.sin_port = htons((unsigned short)(cfg.discover_port > 0 ? cfg.discover_port : CTC_DISCOVER_PORT));
    inet_pton(AF_INET, "255.255.255.255", &to.sin_addr);

    struct utsname un;
    uname(&un);
    /* 采集发行版详细版本 + 内核，供服务端「批准管理」直接展示 */
    char os_ver[256] = "", kernel[128] = "";
    ctc_sysinfo(os_ver, sizeof(os_ver), kernel, sizeof(kernel));
    if (!kernel[0]) snprintf(kernel, sizeof(kernel), "%s", un.release);

    /* 磁盘占用 */
    ctc_metrics m;
    ctc_collect_metrics(&m);

    /* 探测本机对外 IPv4，供服务端展示真实 IP（而非回环） */
    char my_ip[64] = "";
    ctc_detect_local_ip(-1, "255.255.255.255", my_ip, sizeof(my_ip));

    /* body 与报文缓冲对齐（pkt[1152] = 6 头 + 1146 体）：合法字段
     * 上限约 821B，留足余量；would-be 检查保证 blen 同时是实际写入长度 */
    char body[1146];
    /* 转义后拼帧（would-be 长度校验）：任一字段转义失败或超出帧容量
     * 则放弃本轮广播——snprintf 返回值是期望长度而非写入上限，
     * 截断帧是非法 JSON，广播出去同样会被服务端丢弃 */
    char *e_id = disc_esc(cfg.agent_id);
    char *e_name = disc_esc(cfg.name);
    char *e_host = disc_esc(un.nodename);
    if (!e_id || !e_name || !e_host) {
        free(e_id); free(e_name); free(e_host);
        close(fd);
        return NULL;
    }
    int blen = snprintf(body, sizeof(body),
        "{\"agent_id\":\"%s\",\"name\":\"%s\",\"hostname\":\"%s\",\"os\":\"%s\","
        "\"os_version\":\"%s\",\"kernel\":\"%s\",\"arch\":\"%s\",\"version\":\"%s\","
        "\"ip\":\"%s\",\"disk_percent\":%.2f,\"port\":%d}",
        e_id, e_name, e_host, un.sysname,
        os_ver, kernel, un.machine, CTC_VERSION, my_ip, m.disk_percent, cfg.server_port);
    free(e_id); free(e_name); free(e_host);
    if (blen < 0 || (size_t)blen >= sizeof(body)) {
        close(fd);
        return NULL;
    }

    unsigned char pkt[1152];
    memcpy(pkt, "CTC1", 4);
    pkt[4] = (unsigned char)((blen >> 8) & 0xFF);
    pkt[5] = (unsigned char)(blen & 0xFF);
    memcpy(pkt + 6, body, (size_t)blen);

    while (g_discover_run) {
        sendto(fd, pkt, (size_t)(6 + blen), 0, (struct sockaddr *)&to, sizeof(to));
        /* 间隔 15s，分 15 次 sleep 便于快速退出 */
        for (int i = 0; i < 150 && g_discover_run; i++) usleep(100000);
    }
    close(fd);
    return NULL;
}

int ctc_discover_start(const ctc_config *cfg) {
    if (!cfg->discover_enable) return 0;
    if (g_discover_run) return 0;
    g_discover_run = 1;
    ctc_config *copy = malloc(sizeof(ctc_config));
    if (!copy) {
        /* 复制配置失败：还原旗标并如实返回失败，绝不写穿 NULL
         * 拖垮 agent 启动路径；调用方据此跳过发现功能 */
        g_discover_run = 0;
        return -1;
    }
    *copy = *cfg;
    if (pthread_create(&g_tid, NULL, discover_loop, copy) != 0) {
        free(copy);
        g_discover_run = 0;
        return -1;
    }
    pthread_detach(g_tid);
    return 0;
}

void ctc_discover_stop(void) { g_discover_run = 0; }
