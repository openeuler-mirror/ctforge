#ifndef CTFORGE_PROTOCOL_H
#define CTFORGE_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <json-c/json.h>

#define CTC_VERSION "0.2.1"
#define CTC_PROTO_VERSION 1
#define CTC_MAX_MSG (32u * 1024u * 1024u)
#define CTC_DISCOVER_PORT 9001

/* 消息类型 */
#define MSG_REGISTER        "register"
#define MSG_HEARTBEAT       "heartbeat"
#define MSG_METRICS         "metrics"
#define MSG_LOG             "log"
#define MSG_TERMINAL_OPEN   "terminal_open"
#define MSG_TERMINAL_INPUT  "terminal_input"
#define MSG_TERMINAL_OUTPUT "terminal_output"
#define MSG_TERMINAL_CLOSE  "terminal_close"
#define MSG_CONFIG_GET      "config_get"
#define MSG_CONFIG_SET      "config_set"
#define MSG_FILE_LIST       "file_list"
#define MSG_FILE_READ       "file_read"
#define MSG_FILE_WRITE      "file_write"
#define MSG_FILE_DELETE     "file_delete"
#define MSG_FILE_RENAME     "file_rename"
#define MSG_FILE_MKDIR      "file_mkdir"
#define MSG_ACK             "ack"
#define MSG_ERROR           "error"
#define MSG_SERVICE_LIST    "service_list"
#define MSG_SERVICE_ACTION  "service_action"
#define MSG_PKG_UPDATES     "pkg_updates"
#define MSG_PKG_UPGRADE     "pkg_upgrade"
#define MSG_PKG_HISTORY     "pkg_history"
#define MSG_SECURITY_AUDIT  "security_audit"
#define MSG_PING            "ping"
#define MSG_PONG            "pong"
#define MSG_SYS_USER_LIST   "sys_user_list"
#define MSG_SYS_USER_PASSWD "sys_user_passwd"
#define MSG_SYS_USER_LOCK   "sys_user_lock"
#define MSG_SYS_LOG         "sys_log"
#define MSG_NET_TRAFFIC     "net_traffic"
#define MSG_NET_CONN        "net_conn"
#define MSG_CMD_EXEC        "cmd_exec"
/* 批准制握手 */
#define MSG_HANDSHAKE_REQ   "handshake_req"
#define MSG_HANDSHAKE_ACK   "handshake_ack"
#define MSG_OFFLINE         "offline"
#define MSG_PENDING_APPROVAL "pending_approval"
/* 定时任务 */
#define MSG_TASK_RUN        "task_run"
#define MSG_TASK_RESULT     "task_result"
/* 异常上报 */
#define MSG_ANOMALY         "anomaly"
/* 卸载审批 */
#define MSG_UNINSTALL_REQ   "uninstall_req"
#define MSG_UNINSTALL_ACK   "uninstall_ack"
#define MSG_UNINSTALL       "uninstall"
/* 端口转发 */
#define MSG_PF_OPEN         "pf_open"
#define MSG_PF_CLOSE        "pf_close"
#define MSG_PF_DATA         "pf_data"
#define MSG_PF_ACCEPT       "pf_accept"
/* 远程升级 */
#define MSG_UPGRADE         "upgrade"
/* 硬件信息 / 磁盘 IO */
#define MSG_HARDWARE        "hardware"
#define MSG_DISK_IO         "disk_io"
#define MSG_DISK_SMART      "disk_smart"
/* 登录 / 重启日志 */
#define MSG_LOGIN_LOG       "login_log"
#define MSG_REBOOT_LOG      "reboot_log"
/* 认证 / 内核 / 定时任务 / 软件包日志 */
#define MSG_AUTH_LOG        "auth_log"
#define MSG_KERNEL_LOG      "kernel_log"
#define MSG_CRON_LOG        "cron_log"
#define MSG_PKG_LOG         "pkg_log"
/* 宕机分析：崩溃 dmesg 采集 */
#define MSG_CRASH_LOG       "crash_log"
/* Docker 管理 */
#define MSG_DOCKER_LIST     "docker_list"
#define MSG_DOCKER_ACTION   "docker_action"
#define MSG_DOCKER_LOGS     "docker_logs"
#define MSG_DOCKER_IMAGES   "docker_images"
#define MSG_DOCKER_INSPECT  "docker_inspect"
#define MSG_DOCKER_CREATE   "docker_create"
#define MSG_DOCKER_COMPOSE  "docker_compose"

/* 虚拟机管理（libvirt：检测/管控/运维目标环境虚机） */
#define MSG_LIBVIRT_LIST    "libvirt_list"
#define MSG_LIBVIRT_INFO    "libvirt_info"
#define MSG_LIBVIRT_ACTION  "libvirt_action"

/* CTForge eBPF 框架桥接消息 */
#define MSG_CTF_LSMOD       "ctf_lsmod"
#define MSG_CTF_INSMOD      "ctf_insmod"
#define MSG_CTF_RMMOD       "ctf_rmmod"
#define MSG_CTF_MOD         "ctf_mod"
#define MSG_CTF_STATUS      "ctf_status"
/* 模块目录（payload_dir 全量，含加载状态/路径） */
#define MSG_CTF_SHOW        "ctf_show"
/* 事件收集器状态 */
#define MSG_CTF_EVENTS      "ctf_events"
/* 限时规则：params 形如 "list" / "apply SECS 'cmd' -- 'revert'" / "cancel ID" */
#define MSG_CTF_TTL         "ctf_ttl"
/* ctforged 守护进程状态上报 */
#define MSG_CTF_DAEMON      "ctf_daemon"

/* 客户端本地配置（可被服务端修改）。
 * 合一配置：daemon 与 agent 线程共用 /etc/ctforge/ctforge.cfg（JSON），
 * agent 字段位于顶层 "agent" 对象内；旧版 key=value 的 agent.conf
 * 仍可读取（升级兼容），保存时按原文件格式回写。 */
typedef struct {
    char machineid[64];       /* 主机唯一标识（配置 root 层字段，daemon 首启确定：
                                  物理机/虚机=OS machine-id，容器=每实例 UUID）。
                                  agent_id 未配置时以其为身份 */
    char server_host[128];
    char server_hosts[512]; /* 逗号分隔的服务端候选 IP 列表（自动切换） */
    int  server_port;
    char agent_id[128];
    char name[128];
    char token[256];
    int  metrics_interval;   /* 秒（旧版全量周期，兼容读取，不再驱动上报） */
    int  fast_interval;      /* 秒：fast 级（cpu/mem/swap/net/disk_io/tcp）上报节奏，默认 1 */
    int  temp_interval;      /* 秒：温度上报节奏，默认 5 */
    int  disk_interval;      /* 秒：磁盘容量上报节奏，默认 30 */
    int  host_interval;      /* 秒：uptime/load/procs 上报节奏，默认 60 */
    int  heartbeat_interval; /* 秒 */
    int  log_level;          /* 0 debug 1 info 2 warn 3 error */
    int  use_tls;            /* 1=TLS 连接（默认），0=明文（仅联调） */
    int  tls_skip_verify;    /* 1=不校验证书（不推荐），0=校验 */
    char server_fingerprint[128]; /* 服务端证书 SHA-256 指纹（hex）， pinning 校验 */
    int  discover_enable;    /* 1=开启 UDP 发现广播（默认） */
    int  discover_port;      /* 默认 9001 */
    /* 服务端地址（server_host 可逗号分隔多地址，逐个尝试）；批准状态
     * 以服务端为准（agent 无本地绑定/身份持久化） */
    char bound_server_ip[64];  /* 最近批准我的服务端地址（仅内存缓存，加速重连） */
    int  bound_server_port;    /* 对应端口 */
    int  approved;             /* 1=当前已被某服务端批准（内存态，随握手/注册结果更新） */
} ctc_config;

/* 握手结果：批准来源地址（供随后 register 使用） */
typedef struct {
    char bound_server_ip[64];
    int  bound_server_port;
    int  approved;
} ctc_binding;

/* 异常检测状态：SSH 登录事件流（服务端滑动窗口聚合的数据源）。
 * last_ts = 已处理到的最新日志行时刻：增量扫描只处理 ts > last_ts 的
 * 行（同秒多行也逐行处理，爆破场景不漏报）。boot_ts = 进程启动时刻：
 * 首扫的基线界——开机历史行（ts <= boot_ts）不上报（防重启风暴），
 * 启动后的实时行（含静默主机首扫后的第一批）照常上报。 */
typedef struct {
    time_t last_ts;      /* 已处理到的日志行时刻（秒） */
    time_t last_report;  /* 扫描节流（~15s 一轮） */
    time_t boot_ts;      /* 进程启动时刻：首扫的基线界（秒） */
    int    has_journal;  /* journalctl 可用性缓存（-1 未知） */
} ctc_anomaly;

void ctc_config_defaults(ctc_config *cfg);
char *ctc_config_to_json(const ctc_config *cfg);
int  ctc_config_set(ctc_config *cfg, const char *key, const char *value);

/* ---- 合一配置（ctforge.cfg JSON）公共助手 ----
 * 文件能解析为 JSON 对象则返回 root（调用方负责 json_object_put），
 * 否则返回 NULL（缺失/非 JSON → 走旧版 key=value 路径）。 */
json_object *ctc_config_read_json(const char *path);
/* 取持有 agent 字段的 JSON 对象：旧版嵌套 "agent" 段优先（兼容）；
 * 顶层含 agent 特征键则返回 root（扁平格式）；均无时 create=0 返回
 * NULL、create=1 返回 root（顶层就地扁平新增）。 */
json_object *ctc_config_agent_obj(json_object *root, int create);
/* 检测 JSON 配置是否为旧版嵌套 "agent" 段格式（供启动迁移判断）。 */
int  ctc_config_is_legacy_json(const char *path);
/* 带缩进原子写回（.tmp + rename），保留未知字段由调用方 root 保证。 */
int  ctc_config_write_json(const char *path, json_object *root);

/* 终端 */
int  ctc_term_open(int sock, const char *session_id, int cols, int rows);
int  ctc_term_input(const char *session_id, const unsigned char *data, size_t len);
int  ctc_term_close(const char *session_id);
void ctc_term_close_all(void);

/* 系统服务管理 */
char *ctc_service_list_json(const char *filter);
char *ctc_service_action_json(const char *name, const char *action);

/* 软件包管理 */
char *ctc_pkg_updates_json(void);
char *ctc_pkg_upgrade_json(const char *packages_json); /* packages_json: ["pkg1","pkg2"] 或 NULL=全部 */
char *ctc_pkg_history_json(void);

/* 安全审计 */
char *ctc_security_audit_json(void);

/* 心跳延迟测量 */
char *ctc_pong_json(long long server_ts);

/* Docker 管理 */
char *ctc_docker_list_json(void);
char *ctc_docker_action_json(const char *container_id, const char *action);
char *ctc_docker_logs_json(const char *container_id, int lines);
char *ctc_docker_images_json(void);
char *ctc_docker_inspect_json(const char *container_id);
char *ctc_docker_create_json(const char *payload_json);
char *ctc_docker_compose_json(const char *payload_json);

/* 虚拟机管理（libvirt） */
char *ctc_libvirt_list_json(void);
char *ctc_libvirt_info_json(const char *domain);
char *ctc_libvirt_action_json(const char *domain, const char *action);

/* 系统账户管理 */
char *ctc_sys_user_list_json(void);
char *ctc_sys_user_passwd_json(const char *username, const char *new_password);
char *ctc_sys_user_lock_json(const char *username, int lock);

/* 系统日志 */
char *ctc_sys_log_json(const char *source, const char *priority, const char *unit, const char *keyword, int lines);

/* 网络监控 */
char *ctc_net_traffic_json(void);
char *ctc_net_conn_json(void);
char *ctc_net_rates_json(void);   /* 周期采样：网卡速率（差分基线，随 metrics 上报） */
char *ctc_tcp_states_json(void);  /* 周期采样：TCP 状态计数（随 metrics 上报） */

/* 远程命令 */
char *ctc_cmd_exec_json(const char *command, int timeout_sec, const char *shell);

/* 文件 */
char *ctc_file_list_json(const char *path);
char *ctc_file_read_json(const char *path);
char *ctc_file_read_range_json(const char *path, long long offset, long long limit);
char *ctc_file_write_json(const char *payload);
char *ctc_file_simple_json(const char *action, const char *payload);

/* 连接对象（简单同步模型 + 终端线程） */
typedef struct ctc_conn ctc_conn;

/* 协议 IO（sock 可能是 TCP fd，也可能是 TLS 封装后的句柄） */
int  ctc_send(int fd, const char *type, const char *id, const char *session_id, const char *payload_json);
int  ctc_send_simple(int fd, const char *type, const char *payload_json);
/* 读取一帧，返回新分配的消息（调用方负责 free 各字段） */
typedef struct {
    char *id;
    char *type;
    char *session_id;
    char *payload; /* 原始 json，可能为 NULL */
} ctc_message;
int  ctc_recv(int fd, ctc_message *out);
void ctc_message_free(ctc_message *m);

/* 本机对外 IPv4 检测：优先已连接 fd 的本地端（即 server 实际看到的来源
 * 地址，不受部署侧 NAT/docker 网关改写影响）；fd<0 时用 UDP 连 peer
 * 的路由源地址；再退回 getifaddrs 首个非回环 IPv4。out 恒有值。 */
void ctc_detect_local_ip(int fd, const char *peer, char *out, size_t outlen);

/* json 工具（极简） */
const char *ctc_json_get_string(const char *json, const char *key, char *buf, size_t buflen);
long        ctc_json_get_int(const char *json, const char *key, long defval);
int         ctc_json_get_bool(const char *json, const char *key, int defval);

/* base64 */
char  *ctc_base64_encode(const unsigned char *data, size_t len);
unsigned char *ctc_base64_decode(const char *b64, size_t *outlen);

/* 采集 */
typedef struct {
    uint64_t uptime_sec;
    double   cpu_percent;
    double   cpu_steal_percent; /* 虚机被宿主偷走的时间占比 */
    double   load1, load5, load15;
    uint64_t mem_total_kb, mem_used_kb;
    double   mem_percent;
    uint64_t mem_available_kb, mem_cached_kb, mem_buffers_kb;
    uint64_t swap_total_kb, swap_used_kb;
    double   swap_percent;
    uint64_t disk_total_kb, disk_used_kb;
    double   disk_percent;
    int      procs;
} ctc_metrics;
/* 分级采集：每级只填本级字段（详见 metrics.c）；全量组合供心跳摘要 */
void ctc_collect_host(ctc_metrics *m);
void ctc_collect_fast(ctc_metrics *m);
void ctc_collect_disk(ctc_metrics *m);
void ctc_collect_metrics(ctc_metrics *m);

/* 配置 */
int  ctc_config_load(ctc_config *cfg, const char *path);
int  ctc_config_save(const ctc_config *cfg, const char *path);

/* 日志 */
void ctc_logf(ctc_conn *c, int level, const char *fmt, ...);

/* TLS：fd 为原始 TCP socket，成功返回 0，之后 ctc_send/ctc_recv 自动走 TLS。
   fingerprint 为 NULL 时仅做加密不做 pinning；非 NULL 时校验服务端证书 SHA-256。 */
int  ctc_tls_wrap(int fd, const char *server_hostname, const char *fingerprint_hex, int skip_verify);
void ctc_tls_cleanup(int fd);

/* UDP 发现广播线程（周期发送，直到进程退出） */
int  ctc_discover_start(const ctc_config *cfg);

/* 绑定与扫描 */
int  ctc_scan_server(ctc_config *cfg, ctc_binding *binding);
int  ctc_handshake(int fd, const ctc_config *cfg, const char *host, int port, ctc_binding *out);

/* 异常检测与上报 */
void ctc_anomaly_init(ctc_anomaly *st);
void ctc_anomaly_check(int fd, ctc_anomaly *st);

/* 系统信息采集（用于握手上报） */
void ctc_sysinfo(char *os_version, size_t os_sz, char *kernel, size_t k_sz);

/* 卸载：需服务端批准。返回 0=已批准可卸载，1=未批准，-1=连不上服务端 */
int ctc_uninstall_request(const ctc_config *cfg);

/* 硬件信息 / 磁盘 IO / 磁盘 SMART（原始数据上报，服务端解析） */
char *ctc_hardware_json(void);
char *ctc_disk_io_json(void);
char *ctc_disk_io_arr_json(void); /* 周期采样：磁盘 IO 裸数组（独立基线，随 metrics 上报） */
char *ctc_temps_json(void);       /* 周期采样：hwmon 温度（随 metrics 上报） */
char *ctc_disk_smart_json(void);

/* 登录 / 重启日志（wtmp/btmp/procfs 自研解析） */
char *ctc_login_log_json(void);
char *ctc_reboot_log_json(void);

/* 认证 / 内核 / 定时任务 / 软件包日志（文本日志结构化解析） */
char *ctc_auth_log_json(void);
char *ctc_kernel_log_json(void);
char *ctc_cron_log_json(void);
char *ctc_pkg_log_json(void);

/* 宕机分析：崩溃 dmesg 与 Call Trace 提取（crash.c） */
char *ctc_crash_log_json(void);

/* 端口转发：服务端要求把本机某端口流量转发到服务端 */
int  ctc_pf_open(int sock, const char *forward_id, const char *target_host, int target_port,
                 const char *local_host, int local_port);
void ctc_pf_close(const char *forward_id);
void ctc_pf_close_all(void);
/* 在终端读线程里调：转发数据回服务端 */
int  ctc_pf_send_data(int sock, const char *forward_id, const char *conn_id,
                      const unsigned char *data, size_t len);
int  ctc_pf_send_close(int sock, const char *forward_id, const char *conn_id);
/* 服务端 -> agent 方向 */
int  ctc_pf_write(const char *forward_id, const char *conn_id,
                  const unsigned char *data, size_t len);
void ctc_pf_conn_close(const char *forward_id, const char *conn_id);
int  ctc_pf_accept_conn(const char *forward_id, const char *conn_id);

/* 远程升级：从服务端拉取新版本并原地替换 */
char *ctc_upgrade_json(const char *url, const char *sha256, const char *version);

/* 连接/主循环 */
int ctc_conn_run(ctc_config *cfg);

/* ctforge eBPF 桥接：执行 ctforged 命令，返回 JSON 字符串（malloc） */
char *ctc_ctforge_exec(const char *method, const char *params);

/* 确保 ctforged 运行，返回上报 JSON 字符串（malloc，调用方 free） */
char *ctfd_ensure_running(void);

#endif
