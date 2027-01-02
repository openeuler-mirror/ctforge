#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>
#include <time.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netdb.h>
#include <signal.h>
#include <sys/utsname.h>
#include <arpa/inet.h>

/* portforward.c */
extern char *ctc_hardware_json(void);
extern char *ctc_disk_io_json(void);
extern char *ctc_disk_smart_json(void);
extern char *ctc_upgrade_json(const char *url, const char *sha256, const char *version);
extern int  ctc_pf_open(int sock, const char *fid, const char *th, int tp, const char *lh, int lp);
extern void ctc_pf_close(const char *fid);
extern void ctc_pf_close_all(void);
extern int  ctc_pf_write(const char *fid, const char *cid, const unsigned char *data, size_t len);
extern void ctc_pf_conn_close(const char *fid, const char *cid);
extern int  ctc_pf_accept_conn(const char *fid, const char *cid);

/* sysadmin.c docker */
extern char *ctc_docker_list_json(void);
extern char *ctc_docker_action_json(const char *container_id, const char *action);
extern char *ctc_docker_logs_json(const char *container_id, int lines);
extern char *ctc_docker_images_json(void);
extern char *ctc_docker_inspect_json(const char *container_id);
extern char *ctc_docker_create_json(const char *payload_json);
extern char *ctc_docker_compose_json(const char *payload_json);
/* libvirt.c 虚拟机管理 */
extern char *ctc_libvirt_list_json(void);
extern char *ctc_libvirt_info_json(const char *domain);
extern char *ctc_libvirt_action_json(const char *domain, const char *action);

/* tls.c */
extern int ctc_tls_write(int fd, const void *buf, int n);
extern void ctc_tls_cleanup(int fd);
/* uninstall.c */
extern int  ctc_uninstall_request(const ctc_config *cfg);
extern int  ctc_do_uninstall(void);
/* discover.c */
extern int  ctc_discover_start(const ctc_config *cfg);
extern int  ctc_disk_smart_start(void);
extern void ctc_discover_stop(void);

/* 客户端与 server 的会话循环：注册 -> 心跳/指标 -> 派发命令
 * 合体形态：作为 ctforged 的内嵌线程运行，信号由 daemon 统一处理 */
static volatile int g_running = 1;
void ctc_agent_stop(void) { g_running = 0; }

static char *now_ms_str(void) {
    static _Thread_local char buf[32];
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    snprintf(buf, sizeof(buf), "%lld%03d", (long long)ts.tv_sec, (int)(ts.tv_nsec / 1000000));
    return buf;
}

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void send_log(int fd, const char *level, const char *msg) {
    char *esc = NULL;
    /* 简单转义引号/反斜杠。OOM 时整行丢弃：日志是最可牺牲的载荷，
     * 栈上心跳仍在流动，半转义帧也绝不会发出去。 */
    size_t n = strlen(msg), j = 0;
    esc = malloc(n * 2 + 1);
    if (!esc) return;
    for (size_t i = 0; i < n; i++) {
        if (msg[i] == '"' || msg[i] == '\\') esc[j++] = '\\';
        esc[j++] = msg[i];
    }
    esc[j] = 0;
    char payload[1024];
    snprintf(payload, sizeof(payload),
             "{\"timestamp\":%lld,\"level\":\"%s\",\"message\":\"%s\"}",
             now_ms(), level, esc);
    free(esc);
    ctc_send_simple(fd, MSG_LOG, payload);
}

static void send_heartbeat(int fd, const ctc_metrics *m, const char *local_ip) {
    char payload[512];
    snprintf(payload, sizeof(payload),
             "{\"timestamp\":%lld,\"uptime_sec\":%llu,\"ip\":\"%s\",\"load1\":%.2f,\"mem_percent\":%.2f,\"disk_percent\":%.2f}",
             now_ms(), (unsigned long long)m->uptime_sec, local_ip && local_ip[0] ? local_ip : "", m->load1, m->mem_percent, m->disk_percent);
    ctc_send_simple(fd, MSG_HEARTBEAT, payload);
}

/* ---- 四级指标上报：每级报文带 class 标记且只携带本级字段的最新值，
 * 服务端按 class 合并进主机指标态并分级写时序库（class 空 = 旧版全量）。
 * 注意兼容方向：旧服务端不识别 class，会把部分报文当全量整包覆盖——
 * 升级顺序必须先服务端后 agent。 ---- */

/* fast 级（默认 1s）：cpu/mem/swap + net/disk_io/tcp 扩展数组。
 * 扩展数组随网卡/磁盘数量浮动（上限合计约 10KB），动态分配。 */
static void send_metrics_fast(int fd, const ctc_metrics *m) {
    char base[1152];
    snprintf(base, sizeof(base),
             "{\"timestamp\":%lld,\"class\":\"fast\","
             "\"cpu_percent\":%.2f,\"cpu_steal_percent\":%.2f,"
             "\"mem_total_kb\":%llu,\"mem_used_kb\":%llu,\"mem_percent\":%.2f,"
             "\"mem_available_kb\":%llu,\"mem_cached_kb\":%llu,\"mem_buffers_kb\":%llu,"
             "\"swap_total_kb\":%llu,\"swap_used_kb\":%llu,\"swap_percent\":%.2f",
             now_ms(), m->cpu_percent, m->cpu_steal_percent,
             (unsigned long long)m->mem_total_kb, (unsigned long long)m->mem_used_kb, m->mem_percent,
             (unsigned long long)m->mem_available_kb, (unsigned long long)m->mem_cached_kb, (unsigned long long)m->mem_buffers_kb,
             (unsigned long long)m->swap_total_kb, (unsigned long long)m->swap_used_kb, m->swap_percent);

    char *net = ctc_net_rates_json();
    char *dio = ctc_disk_io_arr_json();
    char *tcp = ctc_tcp_states_json();

    size_t cap = strlen(base) + strlen(net) + strlen(dio) + strlen(tcp) + 48;
    char *payload = malloc(cap);
    if (!payload) {
        free(net); free(dio); free(tcp);
        return;
    }
    snprintf(payload, cap,
             "%s,\"net\":%s,\"disk_io\":%s,\"tcp\":%s}",
             base, net, dio, tcp);
    ctc_send_simple(fd, MSG_METRICS, payload);

    free(net); free(dio); free(tcp);
    free(payload);
}

/* temp 级（默认 5s）：hwmon 温度数组。帧缓冲按实际长度组装（同
 * send_metrics_fast 的 malloc 形式）——此前用固定 payload[4352]，只靠
 * 注释里「采集器上限 4KB」撑住：超长温度表（>4300 字节）会把
 * 帧尾截掉，payload 失去收尾花括号变非法 JSON，服务端整帧丢弃。 */
static void send_metrics_temp(int fd) {
    char *temps = ctc_temps_json();
    size_t cap = strlen(temps) + 64; /* 帧头/时间戳/帧尾+NUL 冗余 */
    char *payload = malloc(cap);
    if (!payload) {
        free(temps);
        return;
    }
    snprintf(payload, cap,
             "{\"timestamp\":%lld,\"class\":\"temp\",\"temps\":%s}",
             now_ms(), temps);
    ctc_send_simple(fd, MSG_METRICS, payload);
    free(payload);
    free(temps);
}

/* disk 级（默认 30s）：根分区容量 */
static void send_metrics_disk(int fd, const ctc_metrics *m) {
    char payload[256];
    snprintf(payload, sizeof(payload),
             "{\"timestamp\":%lld,\"class\":\"disk\","
             "\"disk_total_kb\":%llu,\"disk_used_kb\":%llu,\"disk_percent\":%.2f}",
             now_ms(), (unsigned long long)m->disk_total_kb,
             (unsigned long long)m->disk_used_kb, m->disk_percent);
    ctc_send_simple(fd, MSG_METRICS, payload);
}

/* host 级（默认 60s）：uptime/load/procs */
static void send_metrics_host(int fd, const ctc_metrics *m) {
    char payload[256];
    snprintf(payload, sizeof(payload),
             "{\"timestamp\":%lld,\"class\":\"host\","
             "\"uptime_sec\":%llu,\"load1\":%.2f,\"load5\":%.2f,\"load15\":%.2f,\"procs\":%d}",
             now_ms(), (unsigned long long)m->uptime_sec,
             m->load1, m->load5, m->load15, m->procs);
    ctc_send_simple(fd, MSG_METRICS, payload);
}

/* 尝试连接单个 host，返回 fd 或 -1 */
static int connect_host(const ctc_config *cfg, const char *host) {
    char port[16];
    snprintf(port, sizeof(port), "%d", cfg->server_port);
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;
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
    return fd;
}

/* 尝试连接单个 host 并完成 TLS 升级（带明文回退），返回 fd 或 -1 */
static int connect_host_with_tls(const ctc_config *cfg, const char *host) {
    int fd = connect_host(cfg, host);
    if (fd < 0) return -1;

    struct timeval tv = {0, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (!cfg->use_tls) return fd;

    int tls_rc = ctc_tls_wrap(fd, host,
                     cfg->server_fingerprint[0] ? cfg->server_fingerprint : NULL,
                     cfg->tls_skip_verify);
    if (tls_rc >= 0) return fd;

    /* TLS 失败：回退明文重连 */
    fprintf(stderr, "[ctc-agent] TLS connect failed on %s, retry plaintext\n", host);
    close(fd);
    fd = connect_host(cfg, host);
    if (fd >= 0) {
        struct timeval tv2 = {0, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv2, sizeof(tv2));
    }
    return fd;
}

/* 遍历所有候选服务端地址，返回首个连通 fd 或 -1 */
static int connect_server(const ctc_config *cfg) {
    /* 单地址（无逗号）：直接连 */
    if (!strchr(cfg->server_hosts, ','))
        return connect_host_with_tls(cfg, cfg->server_host);

    /* 多地址：逐个尝试 */
    char hosts[512];
    strncpy(hosts, cfg->server_hosts, sizeof(hosts) - 1);
    hosts[sizeof(hosts) - 1] = '\0';

    char *saveptr = NULL;
    for (char *ip = strtok_r(hosts, ",", &saveptr); ip;
         ip = strtok_r(NULL, ",", &saveptr)) {
        /* trim 首尾空白 */
        while (*ip == ' ' || *ip == '\t') ip++;
        size_t len = strlen(ip);
        while (len > 0 && (ip[len-1] == ' ' || ip[len-1] == '\t')) ip[--len] = '\0';
        if (!len) continue;

        fprintf(stderr, "[ctc-agent] trying server %s:%d\n", ip, cfg->server_port);
        int fd = connect_host_with_tls(cfg, ip);
        if (fd >= 0) {
            fprintf(stderr, "[ctc-agent] connected to %s:%d\n", ip, cfg->server_port);
            return fd;
        }
        fprintf(stderr, "[ctc-agent] %s:%d unreachable, trying next\n", ip, cfg->server_port);
    }
    return -1;
}

/* JSON 字符串转义（身份字段防破帧）：name 可由服务端经 MSG_CONFIG_SET
 * 设成含引号/反斜杠的任意串——原样 %s 拼进 register 帧会让 JSON 破损，
 * 服务端解析失败即注册失败。与 binding.c 的 hs_esc 同理。控制字符
 * （<0x20）同样必须转义：Go 解码器对字符串字面量里的裸控制字节严格
 * 拒绝，而 config-set 的 name 无字符过滤、ctc_json_get_string 又会把
 * \n/\t/\r 还原成裸字节——只转引号/反斜杠时含换行的名字依然破帧。 */
static char *reg_esc(const char *s) {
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

static int do_register(int fd, const ctc_config *cfg) {
    struct utsname un;
    uname(&un);
    char *e_agent_id = reg_esc(cfg->agent_id);
    char *e_machineid = reg_esc(cfg->machineid);
    char *e_name = reg_esc(cfg->name);
    char *e_hostname = reg_esc(un.nodename);
    if (!e_agent_id || !e_machineid || !e_name || !e_hostname) {
        free(e_agent_id); free(e_machineid); free(e_name); free(e_hostname);
        return -1;
    }
    /* hostname 与配置字段同一信任级（sethostname 可设任意字节），
     * 一并转义；转义后最长 6 倍膨胀，按最坏情况放足缓冲并校验。 */
    char payload[4096];
    int pn = snprintf(payload, sizeof(payload),
             "{\"agent_id\":\"%s\",\"machineid\":\"%s\",\"name\":\"%s\",\"hostname\":\"%s\",\"os\":\"%s\",\"arch\":\"%s\",\"version\":\"%s\"}",
             e_agent_id, e_machineid, e_name, e_hostname, un.sysname, un.machine, CTC_VERSION);
    free(e_agent_id); free(e_machineid); free(e_name); free(e_hostname);
    if (pn < 0 || (size_t)pn >= sizeof(payload)) return -1;
    /* register 需要带 token，直接手工构造顶层消息 */
    char full[4608];
    int fn = snprintf(full, sizeof(full),
             "{\"id\":\"reg-%s\",\"type\":\"register\",\"version\":%d,\"token\":\"%s\",\"payload\":%s}",
             now_ms_str(), CTC_PROTO_VERSION, cfg->token, payload);
    if (fn < 0 || (size_t)fn >= sizeof(full)) return -1;
    uint32_t len = (uint32_t)strlen(full);
    uint32_t be = htonl(len);
    if (ctc_tls_write(fd, &be, 4) != 4) return -1;
    if (ctc_tls_write(fd, full, (int)len) != (int)len) return -1;
    ctc_message resp = {0};
    if (ctc_recv(fd, &resp) < 0) return -1;
    int ok = resp.type && !strcmp(resp.type, MSG_ACK);
    ctc_message_free(&resp);
    return ok ? 0 : -1;
}

/* 处理一条来自服务端的命令 */
static void handle_command(int fd, const ctc_message *msg, ctc_config *cfg, const char *cfg_path) {
    const char *t = msg->type;
    if (!t) return;

    if (!strcmp(t, MSG_TERMINAL_OPEN)) {
        int cols = 80, rows = 24;
        if (msg->payload) {
            cols = (int)ctc_json_get_int(msg->payload, "cols", 80);
            rows = (int)ctc_json_get_int(msg->payload, "rows", 24);
        }
        ctc_term_open(fd, msg->session_id ? msg->session_id : "t0", cols, rows);
        return;
    }
    if (!strcmp(t, MSG_TERMINAL_INPUT)) {
        char b64[8192];
        if (msg->payload && ctc_json_get_string(msg->payload, "data_base64", b64, sizeof(b64))) {
            size_t dlen = 0;
            unsigned char *data = ctc_base64_decode(b64, &dlen);
            if (data) {
                ctc_term_input(msg->session_id, data, dlen);
                free(data);
            }
        }
        return;
    }
    if (!strcmp(t, MSG_TERMINAL_CLOSE)) {
        ctc_term_close(msg->session_id);
        return;
    }

    /* 需要应答的命令 */
    char *result = NULL;
    if (!strcmp(t, MSG_CONFIG_GET)) {
        result = ctc_config_to_json(cfg);
    } else if (!strcmp(t, MSG_CONFIG_SET)) {
        char key[64] = {0}, val[256] = {0};
        if (msg->payload && ctc_json_get_string(msg->payload, "key", key, sizeof(key)) &&
            ctc_json_get_string(msg->payload, "value", val, sizeof(val))) {
            if (ctc_config_set(cfg, key, val) == 0) {
                ctc_config_save(cfg, cfg_path);
                result = strdup("{\"ok\":true,\"message\":\"updated\"}");
                send_log(fd, "info", "config updated by server");
            } else {
                result = strdup("{\"error\":\"unsupported key\"}");
            }
        } else {
            result = strdup("{\"error\":\"bad payload\"}");
        }
    } else if (!strcmp(t, MSG_FILE_LIST)) {
        char path[1024] = "/";
        if (msg->payload) ctc_json_get_string(msg->payload, "path", path, sizeof(path));
        result = ctc_file_list_json(path);
    } else if (!strcmp(t, MSG_FILE_READ)) {
        char path[1024] = {0};
        long long off = 0, lim = 0;
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "path", path, sizeof(path));
            off = (long long)ctc_json_get_int(msg->payload, "offset", 0);
            lim = (long long)ctc_json_get_int(msg->payload, "limit", 0);
        }
        if (off > 0 || lim > 0) {
            result = ctc_file_read_range_json(path, off, lim);
        } else {
            result = ctc_file_read_json(path);
        }
    } else if (!strcmp(t, MSG_FILE_WRITE)) {
        result = ctc_file_write_json(msg->payload ? msg->payload : "{}");
    } else if (!strcmp(t, MSG_FILE_DELETE)) {
        result = ctc_file_simple_json("delete", msg->payload ? msg->payload : "{}");
    } else if (!strcmp(t, MSG_FILE_RENAME)) {
        result = ctc_file_simple_json("rename", msg->payload ? msg->payload : "{}");
    } else if (!strcmp(t, MSG_FILE_MKDIR)) {
        result = ctc_file_simple_json("mkdir", msg->payload ? msg->payload : "{}");
    } else if (!strcmp(t, MSG_SERVICE_LIST)) {
        char filter[128] = "";
        if (msg->payload) ctc_json_get_string(msg->payload, "filter", filter, sizeof(filter));
        result = ctc_service_list_json(filter);
    } else if (!strcmp(t, MSG_SERVICE_ACTION)) {
        char name[256] = "", action[32] = "";
        if (msg->payload &&
            ctc_json_get_string(msg->payload, "name", name, sizeof(name)) &&
            ctc_json_get_string(msg->payload, "action", action, sizeof(action))) {
            result = ctc_service_action_json(name, action);
        } else {
            result = strdup("{\"error\":\"bad payload\"}");
        }
    } else if (!strcmp(t, MSG_PKG_UPDATES)) {
        result = ctc_pkg_updates_json();
    } else if (!strcmp(t, MSG_PKG_UPGRADE)) {
        result = ctc_pkg_upgrade_json(msg->payload && strstr(msg->payload, "packages") ? msg->payload : NULL);
    } else if (!strcmp(t, MSG_PKG_HISTORY)) {
        result = ctc_pkg_history_json();
    } else if (!strcmp(t, MSG_SECURITY_AUDIT)) {
        result = ctc_security_audit_json();
    } else if (!strcmp(t, MSG_PING)) {
        long long ts = 0;
        if (msg->payload) ts = ctc_json_get_int(msg->payload, "timestamp", 0);
        result = ctc_pong_json(ts);
    } else if (!strcmp(t, MSG_SYS_USER_LIST)) {
        result = ctc_sys_user_list_json();
    } else if (!strcmp(t, MSG_SYS_USER_PASSWD)) {
        char un[128] = "", pw[256] = "";
        if (msg->payload &&
            ctc_json_get_string(msg->payload, "username", un, sizeof(un)) &&
            ctc_json_get_string(msg->payload, "new_password", pw, sizeof(pw))) {
            result = ctc_sys_user_passwd_json(un, pw);
            memset(pw, 0, sizeof(pw)); /* 立即清零内存中的密码 */
        } else {
            result = strdup("{\"error\":\"bad payload\"}");
        }
    } else if (!strcmp(t, MSG_SYS_USER_LOCK)) {
        char un[128] = "";
        int lock = 1;
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "username", un, sizeof(un));
            char ls[8] = "";
            if (ctc_json_get_string(msg->payload, "lock", ls, sizeof(ls)))
                lock = (!strcmp(ls, "true") || ctc_json_get_int(msg->payload, "lock", 1) != 0);
        }
        result = ctc_sys_user_lock_json(un, lock);
    } else if (!strcmp(t, MSG_SYS_LOG)) {
        char source[32] = "", priority[32] = "", unit[128] = "", keyword[256] = "";
        int lines = 100;
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "source", source, sizeof(source));
            ctc_json_get_string(msg->payload, "priority", priority, sizeof(priority));
            ctc_json_get_string(msg->payload, "unit", unit, sizeof(unit));
            ctc_json_get_string(msg->payload, "keyword", keyword, sizeof(keyword));
            lines = (int)ctc_json_get_int(msg->payload, "lines", 100);
        }
        result = ctc_sys_log_json(source, priority, unit, keyword, lines);
    } else if (!strcmp(t, MSG_NET_TRAFFIC)) {
        result = ctc_net_traffic_json();
    } else if (!strcmp(t, MSG_NET_CONN)) {
        result = ctc_net_conn_json();
    } else if (!strcmp(t, MSG_TASK_RUN)) {
        char task_id[128] = "", cmd[2048] = "";
        int timeout_sec = 60;
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "task_id", task_id, sizeof(task_id));
            char task_name[256] = "";
            ctc_json_get_string(msg->payload, "task_name", task_name, sizeof(task_name));
            ctc_json_get_string(msg->payload, "command", cmd, sizeof(cmd));
            timeout_sec = (int)ctc_json_get_int(msg->payload, "timeout_sec", 60);
        }
        if (cmd[0]) {
            char *r = ctc_cmd_exec_json(cmd, timeout_sec, "/bin/bash");
            /* task_result 的 payload 需要把执行结果字段展平到顶层，
             * 服务端按 CmdExecResult 结构解析（ok/exit_code/stdout/...）。
             * 执行结果受 stdout 128KB 上限约束、JSON 转义后可达数百 KB，
             * 按实际长度分配：定长 16KB 缓冲会把大输出任务截成非法 JSON
             * 半帧，服务端解析失败后整条结果丢失（命令实际已执行）。
             * OOM 时丢帧返回，与 xb 缓冲退役同哲学。 */
            size_t pcap = strlen(task_id) + (r ? strlen(r) : 0) + 64;
            char *payload = malloc(pcap);
            if (!payload) { free(r); return; }
            if (r && r[0] == '{') {
                /* r 形如 {"ok":true,"exit_code":0,...}，去掉首尾花括号后拼接 */
                size_t rl = strlen(r);
                if (rl >= 2 && r[rl-1] == '}') {
                    r[rl-1] = 0;
                    snprintf(payload, pcap,
                        "{\"task_id\":\"%s\",\"executed_at\":%lld,%s}",
                        task_id, (long long)time(NULL) * 1000, r + 1);
                } else {
                    snprintf(payload, pcap,
                        "{\"task_id\":\"%s\",\"ok\":false,\"exit_code\":-1,\"executed_at\":%lld}",
                        task_id, (long long)time(NULL) * 1000);
                }
            } else {
                snprintf(payload, pcap,
                    "{\"task_id\":\"%s\",\"ok\":false,\"exit_code\":-1,\"executed_at\":%lld}",
                    task_id, (long long)time(NULL) * 1000);
            }
            ctc_send(fd, MSG_TASK_RESULT, msg->id, NULL, payload);
            free(payload);
            free(r);
        }
        return;
    } else if (!strcmp(t, MSG_HARDWARE)) {
        result = ctc_hardware_json();
    } else if (!strcmp(t, MSG_DISK_IO)) {
        result = ctc_disk_io_json();
    } else if (!strcmp(t, MSG_DISK_SMART)) {
        /* SMART 原始数据（base64），解析在服务端 */
        result = ctc_disk_smart_json();
    } else if (!strcmp(t, MSG_LOGIN_LOG)) {
        /* 登录日志：wtmp 成功登录 + btmp 失败尝试 */
        result = ctc_login_log_json();
    } else if (!strcmp(t, MSG_REBOOT_LOG)) {
        /* 重启日志：开关机历史与当前开机状态 */
        result = ctc_reboot_log_json();
    } else if (!strcmp(t, MSG_AUTH_LOG)) {
        /* 认证日志：sudo/su/SSH 成功失败与会话事件 */
        result = ctc_auth_log_json();
    } else if (!strcmp(t, MSG_KERNEL_LOG)) {
        /* 内核日志：环形缓冲最近事件 */
        result = ctc_kernel_log_json();
    } else if (!strcmp(t, MSG_CRASH_LOG)) {
        /* 宕机分析：kdump/journal 的崩溃 dmesg 与 Call Trace 提取 */
        result = ctc_crash_log_json();
    } else if (!strcmp(t, MSG_CRON_LOG)) {
        /* 定时任务日志：cron 执行的用户与命令 */
        result = ctc_cron_log_json();
    } else if (!strcmp(t, MSG_PKG_LOG)) {
        /* 软件包日志：安装/升级/卸载流水 */
        result = ctc_pkg_log_json();
    } else if (!strcmp(t, MSG_UPGRADE)) {
        char url[1024] = "", sha[128] = "", ver[64] = "";
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "url", url, sizeof(url));
            ctc_json_get_string(msg->payload, "sha256", sha, sizeof(sha));
            ctc_json_get_string(msg->payload, "version", ver, sizeof(ver));
        }
        result = ctc_upgrade_json(url, sha, ver);
    } else if (!strcmp(t, MSG_PF_OPEN)) {
        char fid[64] = "", th[64] = "", lh[64] = "";
        int tp = 0, lp = 0;
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "forward_id", fid, sizeof(fid));
            ctc_json_get_string(msg->payload, "target_host", th, sizeof(th));
            ctc_json_get_string(msg->payload, "local_host", lh, sizeof(lh));
            tp = (int)ctc_json_get_int(msg->payload, "target_port", 0);
            lp = (int)ctc_json_get_int(msg->payload, "local_port", 0);
        }
        if (fid[0] && lp > 0) {
            int rc = ctc_pf_open(fd, fid, th, tp, lh, lp);
            result = rc == 0 ? strdup("{\"ok\":true}") : strdup("{\"error\":\"pf open failed\"}");
        } else {
            result = strdup("{\"error\":\"bad payload\"}");
        }
    } else if (!strcmp(t, MSG_PF_CLOSE)) {
        char fid[64] = "";
        if (msg->payload) ctc_json_get_string(msg->payload, "forward_id", fid, sizeof(fid));
        ctc_pf_close(fid);
        result = strdup("{\"ok\":true}");
    } else if (!strcmp(t, MSG_PF_DATA)) {
        char fid[64] = "", cid[48] = "", b64[65536] = "";
        int closed = 0;
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "forward_id", fid, sizeof(fid));
            ctc_json_get_string(msg->payload, "conn_id", cid, sizeof(cid));
            ctc_json_get_string(msg->payload, "data_base64", b64, sizeof(b64));
            closed = ctc_json_get_bool(msg->payload, "closed", 0);
        }
        if (closed) {
            ctc_pf_conn_close(fid, cid);
        } else {
            size_t dlen = 0;
            unsigned char *data = ctc_base64_decode(b64, &dlen);
            if (data && dlen > 0) {
                ctc_pf_write(fid, cid, data, dlen);
            }
            free(data);
        }
        return;
    } else if (!strcmp(t, MSG_PF_ACCEPT)) {
        char fid[64] = "", cid[48] = "";
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "forward_id", fid, sizeof(fid));
            ctc_json_get_string(msg->payload, "conn_id", cid, sizeof(cid));
        }
        /* pf_accept 为服务端 SendNoWait 下发的单向消息，从不读应答（同
         * pf_data）：连接失败由 ctc_pf_accept_conn 内部记日志，不回包。 */
        ctc_pf_accept_conn(fid, cid);
        return;
    } else if (!strcmp(t, MSG_DOCKER_LIST)) {
        result = ctc_docker_list_json();
    } else if (!strcmp(t, MSG_DOCKER_IMAGES)) {
        result = ctc_docker_images_json();
    } else if (!strcmp(t, MSG_DOCKER_ACTION)) {
        char cid[128] = "", act[32] = "";
        if (msg->payload &&
            ctc_json_get_string(msg->payload, "container_id", cid, sizeof(cid)) &&
            ctc_json_get_string(msg->payload, "action", act, sizeof(act))) {
            result = ctc_docker_action_json(cid, act);
        } else {
            result = strdup("{\"error\":\"bad payload\"}");
        }
    } else if (!strcmp(t, MSG_DOCKER_INSPECT)) {
        char cid[128] = "";
        if (msg->payload) ctc_json_get_string(msg->payload, "container_id", cid, sizeof(cid));
        result = ctc_docker_inspect_json(cid);
    } else if (!strcmp(t, MSG_DOCKER_CREATE)) {
        result = ctc_docker_create_json(msg->payload ? msg->payload : "{}");
    } else if (!strcmp(t, MSG_DOCKER_COMPOSE)) {
        result = ctc_docker_compose_json(msg->payload ? msg->payload : "{}");
    } else if (!strcmp(t, MSG_LIBVIRT_LIST)) {
        result = ctc_libvirt_list_json();
    } else if (!strcmp(t, MSG_LIBVIRT_INFO)) {
        char dom[128] = "";
        if (msg->payload)
            ctc_json_get_string(msg->payload, "domain", dom, sizeof(dom));
        if (dom[0])
            result = ctc_libvirt_info_json(dom);
        else
            result = strdup("{\"ok\":false,\"error\":\"missing domain\"}");
    } else if (!strcmp(t, MSG_LIBVIRT_ACTION)) {
        char dom[128] = "", act[32] = "";
        if (msg->payload &&
            ctc_json_get_string(msg->payload, "domain", dom, sizeof(dom)) &&
            ctc_json_get_string(msg->payload, "action", act, sizeof(act)))
            result = ctc_libvirt_action_json(dom, act);
        else
            result = strdup("{\"ok\":false,\"error\":\"bad payload\"}");
    } else if (!strcmp(t, MSG_DOCKER_LOGS)) {
        char cid[128] = "";
        int lines = 200;
        if (msg->payload) {
            ctc_json_get_string(msg->payload, "container_id", cid, sizeof(cid));
            lines = (int)ctc_json_get_int(msg->payload, "lines", 200);
        }
        result = ctc_docker_logs_json(cid, lines);
    } else if (!strcmp(t, MSG_UNINSTALL)) {
        /* 服务端下发的远程卸载：先回 ack，再清理自身 */
        send_log(fd, "warn", "remote uninstall requested by server");
        ctc_send(fd, MSG_ACK, msg->id, NULL, "{\"ok\":true,\"message\":\"uninstalling\"}");
        fprintf(stderr, "[ctc-agent] remote uninstall requested, removing in 2s...\n");
        if (fork() == 0) {
            sleep(2);
            ctc_do_uninstall();
            _exit(0);
        }
        return;
    } else if (!strcmp(t, MSG_CMD_EXEC)) {
        char cmd[2048] = "", shell[64] = "";
        if (msg->payload &&
            ctc_json_get_string(msg->payload, "command", cmd, sizeof(cmd))) {
            ctc_json_get_string(msg->payload, "shell", shell, sizeof(shell));
            int timeout_sec = (int)ctc_json_get_int(msg->payload, "timeout_sec", 60);
            send_log(fd, "info", "remote command executed by server");
            result = ctc_cmd_exec_json(cmd, timeout_sec, shell);
        } else {
            result = strdup("{\"error\":\"bad payload\"}");
        }
    } else if (!strcmp(t, MSG_CTF_LSMOD)) {
        result = ctc_ctforge_exec("lsmod", "");
    } else if (!strcmp(t, MSG_CTF_INSMOD)) {
        char modname[256] = "";
        if (msg->payload &&
            ctc_json_get_string(msg->payload, "module", modname, sizeof(modname))) {
            /* optional load arguments: kmod module-params, elf child argv */
            char params[256] = "";
            ctc_json_get_string(msg->payload, "params", params, sizeof(params));
            char combined[512];
            snprintf(combined, sizeof(combined), "%s%s%s", modname,
                     params[0] ? " " : "", params);
            result = ctc_ctforge_exec("insmod", combined);
        } else {
            result = strdup("{\"error\":\"module name required\"}");
        }
    } else if (!strcmp(t, MSG_CTF_RMMOD)) {
        char modname[256] = "";
        if (msg->payload &&
            ctc_json_get_string(msg->payload, "module", modname, sizeof(modname))) {
            result = ctc_ctforge_exec("rmmod", modname);
        } else {
            result = strdup("{\"error\":\"module name required\"}");
        }
    } else if (!strcmp(t, MSG_CTF_MOD)) {
        char modname[256] = "";
        if (msg->payload &&
            ctc_json_get_string(msg->payload, "module", modname, sizeof(modname))) {
            char subcmd[512] = "";
            ctc_json_get_string(msg->payload, "subcmd", subcmd, sizeof(subcmd));
            char combined[768];
            snprintf(combined, sizeof(combined), "%s %s", modname, subcmd);
            result = ctc_ctforge_exec("mod", combined);
        } else {
            result = strdup("{\"error\":\"module name required\"}");
        }
    } else if (!strcmp(t, MSG_CTF_STATUS)) {
        result = ctc_ctforge_exec("status", "");
    } else if (!strcmp(t, MSG_CTF_SHOW)) {
        /* payload_dir 全量模块目录（name/loaded/path） */
        result = ctc_ctforge_exec("show", "");
    } else if (!strcmp(t, MSG_CTF_EVENTS)) {
        /* 事件收集器状态 */
        result = ctc_ctforge_exec("events", "");
    } else if (!strcmp(t, MSG_CTF_TTL)) {
        /* 限时规则：params 原样透传（list / apply SECS 'cmd' -- 'revert' / cancel ID） */
        char params[512] = "";
        if (msg->payload)
            ctc_json_get_string(msg->payload, "params", params, sizeof(params));
        result = ctc_ctforge_exec("ttl", params);
    }

    /* 兜底：未匹配任何已知消息（升级过渡期新消息到达旧 agent）时
     * 显式回错误而非静默丢弃——静默会让服务端一直等到 RPC 超时，
     * 前端表现为页面无限转圈。 */
    if (!result)
        result = strdup("{\"error\":\"unsupported message\"}");

    if (result) {
        const char *type;
        if (!strcmp(t, MSG_PING)) type = "pong";
        /* ctforge 桥接响应走透传：payload 已含结构化 JSON，不靠子串匹配 */
        else if (!strncmp(t, "ctf_", 4)) type = MSG_ACK;
        /* 应答类型只认顶层 "error" 键（错误返回恒为 {"error":...} 起头的
         * 整对象）。此前用 strstr 在全载荷里找 "error" 子串——成功载荷
         * 里嵌套同名串（文件列表含名为 error 的文件、docker/系统日志
         * 原文带 error 键）会被误判成失败，服务端 Request 收到 MsgError
         * 即抛错且丢弃数据，用户看到空错误；libvirt 的 {"ok":false,
         * "error":...} 结构化结果（设计上由服务端解析）同样被打成
         * MsgError，破坏透传契约。顶层前缀匹配两种形态都不再误伤。 */
        else type = (!strncmp(result, "{\"error\"", 8)) ? MSG_ERROR : MSG_ACK;
        ctc_send(fd, type, msg->id, msg->session_id, result);
        free(result);
    }
}

int ctc_conn_run(ctc_config *cfg) {
    const char *cfg_path = getenv("CTC_CONFIG");
    if (!cfg_path) cfg_path = "/etc/ctforge/ctforge.cfg";

    /* 合体形态：信号由 ctforged 主进程统一处理，此处不再注册 */

    /* 启动局域网发现广播 */
    if (ctc_discover_start(cfg) == 0 && cfg->discover_enable)
        fprintf(stderr, "[ctc-agent] LAN discovery broadcast on udp:%d\n", cfg->discover_port);

    /* SMART 快照后台刷新（独立线程周期采集，面板请求直接回缓存） */
    if (ctc_disk_smart_start() == 0)
        fprintf(stderr, "[ctc-agent] disk smart snapshot refresher started\n");

    fprintf(stderr, "[ctc-agent] no local binding state, will scan for servers\n");

    ctc_anomaly anom;
    ctc_anomaly_init(&anom);

    int backoff = 1;
    while (g_running) {
        /* 未批准：扫描服务端并握手（批准状态以服务端为准） */
        if (!cfg->approved) {
            ctc_binding got;
            int rc = ctc_scan_server(cfg, &got);
            if (rc == 0) {
                /* 已批准：记住批准来源地址（内存态，不持久化身份） */
                snprintf(cfg->bound_server_ip, sizeof(cfg->bound_server_ip), "%s",
                         got.bound_server_ip[0] ? got.bound_server_ip : cfg->server_host);
                cfg->bound_server_port = got.bound_server_port ? got.bound_server_port : cfg->server_port;
                cfg->approved = 1;
                ctc_config_save(cfg, cfg_path);
                fprintf(stderr, "[ctc-agent] APPROVED by server at %s:%d\n",
                        cfg->bound_server_ip, cfg->bound_server_port);
                /* 同步配置里的 server_host（register 用） */
                snprintf(cfg->server_host, sizeof(cfg->server_host), "%s", cfg->bound_server_ip);
                cfg->server_port = cfg->bound_server_port;
            } else if (rc == 1) {
                fprintf(stderr, "[ctc-agent] server found but PENDING approval, retry in 15s\n");
                for (int i = 0; i < 15 && g_running; i++) sleep(1);
                continue;
            } else {
                fprintf(stderr, "[ctc-agent] no server found on LAN, retry in %ds\n", backoff);
                sleep(backoff);
                if (backoff < 30) backoff *= 2;
                continue;
            }
        }

        int fd = connect_server(cfg);
        if (fd < 0) {
            fprintf(stderr, "[ctc-agent] connect %s:%d failed: %s, retry in %ds\n",
                    cfg->server_host, cfg->server_port, strerror(errno), backoff);
            /* 连不上：候选地址可能全部失效，清标记触发重新扫描 */
            cfg->approved = 0;
            sleep(backoff);
            if (backoff < 30) backoff *= 2;
            continue;
        }
        backoff = 1;
        if (do_register(fd, cfg) < 0) {
            fprintf(stderr, "[ctc-agent] register failed — server may have lost approval, re-scanning\n");
            ctc_tls_cleanup(fd);
            close(fd);
            /* 服务端重启/数据重置后批准可能丢失：清本地标记，重新走扫描+握手 */
            cfg->approved = 0;
            sleep(5);
            continue;
        }
        fprintf(stderr, "[ctc-agent] connected to %s:%d as %s\n",
                cfg->server_host, cfg->server_port, cfg->agent_id);
        send_log(fd, "info", "agent connected");

        /* 注册成功后：检查并拉起 ctforged，结果上报服务端 */
        {
            char *ctfd_report = ctfd_ensure_running();
            if (ctfd_report) {
                ctc_send_simple(fd, MSG_CTF_DAEMON, ctfd_report);
                free(ctfd_report);
            }
        }

        /* 四级上报计时器：fast(1s)/temp(5s)/disk(30s)/host(60s) 各自独立节奏。
         * 共用一份 ctc_metrics：fast/host/disk 各自只刷新本级字段，发送器也
         * 只读本级字段——不 memset，跨级值自然留存；负载/磁盘不随 fast 重采。 */
        time_t last_hb = 0, last_fast = 0, last_temp = 0, last_disk = 0, last_host = 0;
        ctc_metrics m; memset(&m, 0, sizeof(m));
        /* 本连接的对外地址（连接本地端）：随心跳自报，服务端据此刷新
         * 主机 IP——DHCP 换址/换网口后无需重新握手也能更正 */
        char local_ip[64] = "";
        ctc_detect_local_ip(fd, NULL, local_ip, sizeof(local_ip));
        while (g_running) {
            time_t now = time(NULL);
            if (now - last_hb >= cfg->heartbeat_interval) {
                /* 心跳摘要需要全量：host+fast+disk 依次刷新复用 m */
                ctc_collect_host(&m);
                ctc_collect_fast(&m);
                ctc_collect_disk(&m);
                send_heartbeat(fd, &m, local_ip);
                last_hb = now;
            }
            if (cfg->fast_interval > 0 && now - last_fast >= cfg->fast_interval) {
                ctc_collect_fast(&m);
                send_metrics_fast(fd, &m);
                last_fast = now;
            }
            if (cfg->temp_interval > 0 && now - last_temp >= cfg->temp_interval) {
                send_metrics_temp(fd);
                last_temp = now;
            }
            if (cfg->disk_interval > 0 && now - last_disk >= cfg->disk_interval) {
                ctc_collect_disk(&m);
                send_metrics_disk(fd, &m);
                last_disk = now;
            }
            if (cfg->host_interval > 0 && now - last_host >= cfg->host_interval) {
                ctc_collect_host(&m);
                send_metrics_host(fd, &m);
                last_host = now;
            }
            /* 异常检测（内部有节流） */
            ctc_anomaly_check(fd, &anom);
            /* 非阻塞收命令 */
            fd_set rfds;
            FD_ZERO(&rfds); FD_SET(fd, &rfds);
            struct timeval tv = {1, 0};
            int r = select(fd + 1, &rfds, NULL, NULL, &tv);
            if (r > 0 && FD_ISSET(fd, &rfds)) {
                ctc_message msg = {0};
                if (ctc_recv(fd, &msg) < 0) {
                    fprintf(stderr, "[ctc-agent] connection lost\n");
                    break;
                }
                handle_command(fd, &msg, cfg, cfg_path);
                ctc_message_free(&msg);
            } else if (r < 0 && errno != EINTR) {
                break;
            }
        }
        ctc_term_close_all();
        ctc_pf_close_all();
        send_log(fd, "info", "agent disconnected");
        /* 优雅下线通知（服务端据此立即记离线事件） */
        ctc_send_simple(fd, MSG_OFFLINE, "{}");
        ctc_tls_cleanup(fd);
        close(fd);
        if (g_running) sleep(3);
    }
    ctc_discover_stop();
    return 0;
}

/* 合体入口：由 ctforged 作为线程启动（原 main 的参数经环境变量传入：
 * CTC_CONFIG=配置路径  CTC_SERVER=强制服务端  CTC_PORT=强制端口） */
int ctc_agent_main(void) {
    /* 配置文件多路径候选：合一配置 ctforge.cfg 优先；旧版 agent.conf
     * 兼容读取（升级过渡，保存时按原格式回写或并入 ctforge.cfg） */
    static const char *cfg_candidates[] = {
        "/etc/ctforge/ctforge.cfg",
        "/etc/ctforge/agent.conf",
        "/etc/ctforge-agent.conf",
        NULL
    };
    const char *force_server = getenv("CTC_SERVER");
    const char *force_port = getenv("CTC_PORT");

    ctc_config cfg;
    const char *cfg_path = getenv("CTC_CONFIG");
    int loaded = 0;

    if (cfg_path) {
        /* 显式指定：直接用（失败时 cfg 保持 defaults） */
        loaded = ctc_config_load(&cfg, cfg_path) == 0;
        fprintf(stderr, "[ctc-agent] %s %s\n",
                loaded ? "config loaded from" : "no config at",
                cfg_path);
    } else {
        /* 自动探测：首个可加载的候选（daemon-only JSON 不算 agent 配置） */
        for (int j = 0; cfg_candidates[j]; j++) {
            if (ctc_config_load(&cfg, cfg_candidates[j]) == 0) {
                cfg_path = cfg_candidates[j];
                loaded = 1;
                break;
            }
        }
        if (loaded) {
            fprintf(stderr, "[ctc-agent] config loaded from %s\n", cfg_path);
        } else {
            cfg_path = cfg_candidates[0]; /* 默认落点：合一 ctforge.cfg */
            ctc_config_load(&cfg, cfg_path);
            fprintf(stderr, "[ctc-agent] no config found, using defaults\n");
        }
    }

    if (loaded) {
        /* 旧版嵌套 "agent" 段 → 顶层扁平迁移：就地改写（字段名不变，
         * 仅去掉 "agent" 包裹；daemon 字段/machineid 原样保留）。
         * 扁平/旧版 kv 配置不受影响。 */
        if (ctc_config_is_legacy_json(cfg_path)) {
            ctc_config_save(&cfg, cfg_path);
            fprintf(stderr, "[ctc-agent] config migrated to flat format: %s\n", cfg_path);
        }
    }

    /* 环境变量覆盖配置文件 */
    if (force_server) {
        strncpy(cfg.server_host, force_server, sizeof(cfg.server_host) - 1);
        fprintf(stderr, "[ctc-agent] server overridden by --server: %s\n", cfg.server_host);
    }
    if (force_port) {
        cfg.server_port = atoi(force_port);
        fprintf(stderr, "[ctc-agent] port overridden by CTC_PORT: %d\n", cfg.server_port);
    }
    setenv("CTC_CONFIG", cfg_path, 1);

    /* 注：合体形态卸载走运行时通道（服务端批准的 MSG_UNINSTALL 消息，
     * 见 handle_command 的 MSG_UNINSTALL 分支），无命令行入口 */

    return ctc_conn_run(&cfg);
}
