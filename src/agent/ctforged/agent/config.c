#include "ctforge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ---- 合一配置（ctforge.cfg JSON）公共助手 ---- */

/* 读文件并解析为 JSON 对象；缺失/非 JSON/非对象返回 NULL */
json_object *ctc_config_read_json(const char *path)
{
    FILE *f;
    char *buf;
    long len;
    json_object *root;

    if (!path) return NULL;
    f = fopen(path, "r");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    len = ftell(f);
    if (len <= 0 || len > 4 * 1024 * 1024) { fclose(f); return NULL; }
    rewind(f);
    buf = malloc((size_t)len + 1);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)len, f) != (size_t)len) {
        free(buf); fclose(f); return NULL;
    }
    buf[len] = '\0';
    fclose(f);

    root = json_tokener_parse(buf);
    free(buf);
    if (!root || !json_object_is_type(root, json_type_object)) {
        if (root) json_object_put(root);
        return NULL;
    }
    return root;
}

/* 顶层 agent 特征键：任一存在即视为扁平格式的 agent 配置
 * （daemon 专用键 listen/payload_dir/log_dir/private_key/public_key/
 *   control_uids/machineid 与 agent 字段零重叠，扁平合一安全） */
static const char *agent_flat_keys[] = {
    "server_host", "server_port", "agent_id", "token",
    "server_fingerprint", "discover_port",
    "heartbeat_interval", NULL
};

/* 取持有 agent 字段的 JSON 对象：
 * - 旧版嵌套 "agent" 段存在 → 返回该段（兼容已装机旧配置，保存时迁移）
 * - 顶层含 agent 特征键（扁平格式）→ 返回 root 本身
 * - 均无：create=0 返回 NULL（非 agent 配置）；create=1 返回 root
 *   （在顶层就地新增扁平字段） */
json_object *ctc_config_agent_obj(json_object *root, int create)
{
    json_object *a = NULL;

    if (!root) return NULL;
    if (json_object_object_get_ex(root, "agent", &a) &&
        json_object_is_type(a, json_type_object))
        return a;
    for (int i = 0; agent_flat_keys[i]; i++) {
        if (json_object_object_get_ex(root, agent_flat_keys[i], &a))
            return root;
    }
    if (!create)
        return NULL;
    return root;
}

/* 检测 JSON 配置是否为旧版嵌套 "agent" 段格式（供启动迁移判断） */
int ctc_config_is_legacy_json(const char *path)
{
    json_object *root = ctc_config_read_json(path);
    json_object *a = NULL;

    if (!root) return 0;
    int legacy = json_object_object_get_ex(root, "agent", &a) &&
                 json_object_is_type(a, json_type_object);
    json_object_put(root);
    return legacy;
}

/* 带缩进原子写回（.tmp + rename） */
int ctc_config_write_json(const char *path, json_object *root)
{
    char tmp[512];
    int rc;

    if (!path || !root) return -1;
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return -1;
    rc = json_object_to_file_ext(tmp, root,
                                 JSON_C_TO_STRING_PRETTY |
                                 JSON_C_TO_STRING_NOSLASHESCAPE);
    if (rc != 0)
        return -1;
    if (rename(tmp, path) != 0)
        return -1;
    return 0;
}

/* 从 JSON 对象取字符串字段（空串/类型不符跳过） */
static void json_get_str(json_object *obj, const char *key,
                         char *out, size_t n)
{
    json_object *v = NULL;

    if (!obj || !json_object_object_get_ex(obj, key, &v) ||
        !json_object_is_type(v, json_type_string))
        return;
    const char *s = json_object_get_string(v);
    if (!s || !*s) /* 空值视为未设置（保持默认） */
        return;
    snprintf(out, n, "%s", s);
}

/* 从 JSON 对象取整数字段 */
static int json_get_int(json_object *obj, const char *key, int *out)
{
    json_object *v = NULL;

    if (!obj || !json_object_object_get_ex(obj, key, &v))
        return 0;
    if (json_object_is_type(v, json_type_int)) {
        *out = json_object_get_int(v);
        return 1;
    }
    if (json_object_is_type(v, json_type_string)) {
        const char *s = json_object_get_string(v);
        if (s && *s) {
            *out = atoi(s);
            return 1;
        }
    }
    return 0;
}

/* 写字符串/整数字段到 JSON 对象（覆盖或新增；空串也写，保持字段齐整） */
static void json_set_str(json_object *obj, const char *key, const char *val)
{
    json_object_object_add(obj, key, json_object_new_string(val ? val : ""));
}

static void json_set_int(json_object *obj, const char *key, int val)
{
    json_object_object_add(obj, key, json_object_new_int(val));
}


/* hostname 太通用（多台机器同名会撞 agent_id 被服务端互踢）时返回真 */
static int generic_hostname(const char *h) {
    if (!h || !*h) return 1;
    static const char *bad[] = {
        "localhost", "localhost.localdomain", "openwrt", "istoreos",
        "router", "ubuntu", "debian", "fedora", "linux", NULL
    };
    char low[128] = {0};
    size_t i = 0;
    for (; i < sizeof(low) - 1 && h[i]; i++) low[i] = (char)tolower((unsigned char)h[i]);
    for (int j = 0; bad[j]; j++) if (!strcmp(low, bad[j])) return 1;
    return 0;
}

/* 取本机第一个非回环 IPv4 地址；失败返回 0 */
static int primary_ipv4(char *out, size_t n) {
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return 0;
    int ok = 0;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *a = (struct sockaddr_in *)p->ifa_addr;
        if (ntohl(a->sin_addr.s_addr) >> 24 == 127) continue; /* 跳过回环 */
        if (!inet_ntop(AF_INET, &a->sin_addr, out, (socklen_t)n)) continue;
        ok = 1;
        break;
    }
    freeifaddrs(ifa);
    return ok;
}

static void trim(char *s) {
    char *p = s;
    while (isspace((unsigned char)*p)) p++;
    if (p != s) memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1])) s[--n] = 0;
}

void ctc_config_defaults(ctc_config *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    strcpy(cfg->server_host, "127.0.0.1");
    cfg->server_port = 9000;
    cfg->metrics_interval = 30;   /* 旧版全量周期：兼容读取/回写，不再驱动上报 */
    cfg->fast_interval = 1;       /* fast 级：cpu/mem/swap/net/disk_io/tcp */
    cfg->temp_interval = 5;       /* 温度 */
    cfg->disk_interval = 30;      /* 磁盘容量 */
    cfg->host_interval = 60;      /* uptime/load/procs */
    cfg->heartbeat_interval = 10;
    cfg->log_level = 1;
    char host[128] = {0};
    if (gethostname(host, sizeof(host) - 1) == 0) {
        if (generic_hostname(host)) {
            char ip[64] = {0};
            if (primary_ipv4(ip, sizeof(ip))) {
                strncpy(cfg->agent_id, ip, sizeof(cfg->agent_id) - 1);
                strncpy(cfg->name, ip, sizeof(cfg->name) - 1);
            } else {
                strncpy(cfg->agent_id, host, sizeof(cfg->agent_id) - 1);
                strncpy(cfg->name, host, sizeof(cfg->name) - 1);
            }
        } else {
            strncpy(cfg->agent_id, host, sizeof(cfg->agent_id) - 1);
            strncpy(cfg->name, host, sizeof(cfg->name) - 1);
        }
    }
}

/* 加载配置：
 * - JSON 格式（合一 ctforge.cfg）：agent 字段在顶层（扁平格式）或旧版
 *   嵌套 "agent" 段（兼容已装机配置）；两者皆无的 daemon-only JSON
 *   视为不可用（返回 -1，让调用方尝试下一候选）
 * - 旧版 key=value（agent.conf / ctforge-agent.conf）：按行解析
 * 返回 0 成功；失败时 cfg 仍为 defaults，可继续使用 */
int ctc_config_load(ctc_config *cfg, const char *path) {
    ctc_config_defaults(cfg);

    json_object *root = ctc_config_read_json(path);
    if (root) {
        json_object *a = ctc_config_agent_obj(root, 0);
        if (!a) {
            json_object_put(root);
            return -1; /* JSON 但无 agent 字段：非 agent 配置 */
        }
        char hosts[512] = {0};
        /* server_host 为唯一事实源（可逗号分隔多地址，与 legacy 语义一致）；
         * 首个地址进 server_host，完整列表进运行时派生的 server_hosts */
        json_get_str(a, "server_host", hosts, sizeof(hosts));
        if (hosts[0]) {
            snprintf(cfg->server_hosts, sizeof(cfg->server_hosts), "%s", hosts);
            const char *comma = strchr(hosts, ',');
            size_t n = comma ? (size_t)(comma - hosts) : strlen(hosts);
            if (n >= sizeof(cfg->server_host)) n = sizeof(cfg->server_host) - 1;
            memcpy(cfg->server_host, hosts, n);
            cfg->server_host[n] = '\0';
        }
        json_get_int(a, "server_port", &cfg->server_port);
        /* agent_id 先读入临时缓冲：JSON 空值时按 machineid 回退（见下） */
        char agent_id_cfg[128] = {0};
        json_get_str(a, "agent_id", agent_id_cfg, sizeof(agent_id_cfg));
        /* 顶层 "machineid"：主机唯一标识（daemon 首启已确定并持久化） */
        json_get_str(root, "machineid", cfg->machineid, sizeof(cfg->machineid));
        json_get_str(a, "name", cfg->name, sizeof(cfg->name));
        json_get_str(a, "token", cfg->token, sizeof(cfg->token));
        json_get_int(a, "metrics_interval", &cfg->metrics_interval);
        json_get_int(a, "fast_interval", &cfg->fast_interval);
        json_get_int(a, "temp_interval", &cfg->temp_interval);
        json_get_int(a, "disk_interval", &cfg->disk_interval);
        json_get_int(a, "host_interval", &cfg->host_interval);
        json_get_int(a, "heartbeat_interval", &cfg->heartbeat_interval);
        json_get_int(a, "log_level", &cfg->log_level);
        json_get_int(a, "use_tls", &cfg->use_tls);
        json_get_int(a, "tls_skip_verify", &cfg->tls_skip_verify);
        json_get_str(a, "server_fingerprint", cfg->server_fingerprint,
                     sizeof(cfg->server_fingerprint));
        json_get_int(a, "discover_enable", &cfg->discover_enable);
        json_get_int(a, "discover_port", &cfg->discover_port);
        /* 旧配置中的绑定/批准字段（bound_server_*、approved）已废弃：
         * 批准状态以服务端为准，读取时直接忽略 */
        /* agent_id 回退：显式配置 > machineid（主机唯一标识，hostname/IP
         * 会因多机同名/换网撞身份）> defaults 的 hostname/IP 兜底
         * （仅 ctforged 未曾初始化配置的极端情况走到） */
        if (agent_id_cfg[0])
            snprintf(cfg->agent_id, sizeof(cfg->agent_id), "%s", agent_id_cfg);
        else if (cfg->machineid[0])
            snprintf(cfg->agent_id, sizeof(cfg->agent_id), "%s", cfg->machineid);
        json_object_put(root);
        return 0;
    }

    /* 旧版 key=value 格式 */
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == ';') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *k = line, *v = eq + 1;
        trim(k); trim(v);
        if (!strcmp(k, "server_host")) {
            /* 支持逗号分隔的多服务端地址：
               server_host 存第一个 IP（向后兼容），server_hosts 存完整列表 */
            strncpy(cfg->server_hosts, v, sizeof(cfg->server_hosts) - 1);
            const char *comma = strchr(v, ',');
            if (comma) {
                size_t n = (size_t)(comma - v);
                if (n >= sizeof(cfg->server_host))
                    n = sizeof(cfg->server_host) - 1;
                memcpy(cfg->server_host, v, n);
                cfg->server_host[n] = '\0';
            } else {
                strncpy(cfg->server_host, v, sizeof(cfg->server_host) - 1);
            }
        }
        else if (!strcmp(k, "server_port")) cfg->server_port = atoi(v);
        else if (!strcmp(k, "agent_id")) strncpy(cfg->agent_id, v, sizeof(cfg->agent_id) - 1);
        else if (!strcmp(k, "name")) strncpy(cfg->name, v, sizeof(cfg->name) - 1);
        else if (!strcmp(k, "token")) strncpy(cfg->token, v, sizeof(cfg->token) - 1);
        else if (!strcmp(k, "metrics_interval")) cfg->metrics_interval = atoi(v);
        else if (!strcmp(k, "fast_interval")) cfg->fast_interval = atoi(v);
        else if (!strcmp(k, "temp_interval")) cfg->temp_interval = atoi(v);
        else if (!strcmp(k, "disk_interval")) cfg->disk_interval = atoi(v);
        else if (!strcmp(k, "host_interval")) cfg->host_interval = atoi(v);
        else if (!strcmp(k, "heartbeat_interval")) cfg->heartbeat_interval = atoi(v);
        else if (!strcmp(k, "log_level")) cfg->log_level = atoi(v);
        else if (!strcmp(k, "use_tls")) cfg->use_tls = atoi(v);
        else if (!strcmp(k, "tls_skip_verify")) cfg->tls_skip_verify = atoi(v);
        else if (!strcmp(k, "server_fingerprint")) strncpy(cfg->server_fingerprint, v, sizeof(cfg->server_fingerprint) - 1);
        else if (!strcmp(k, "discover_enable")) cfg->discover_enable = atoi(v);
        else if (!strcmp(k, "discover_port")) cfg->discover_port = atoi(v);
        /* 旧配置中的绑定/批准字段（bound_server_id、bound_server_ip、
         * bound_server_port、approved）已废弃：读取时忽略 */
    }
    fclose(f);
    return 0;
}

/* 保存配置（按目标文件格式嗅探）：
 * - JSON（合一 ctforge.cfg，或目标文件尚不存在）：读入-改写-写回，
 *   agent 字段一律写顶层扁平格式；旧版嵌套 "agent" 段就地迁移删除
 *   （cfg 加载时已含旧段值，不丢数据），daemon 字段与 machineid 原样保留
 * - 旧版 key=value（agent.conf 等已存在的 kv 文件）：整段重写 */
int ctc_config_save(const ctc_config *cfg, const char *path) {
    if (!path) return -1; /* read_json 容忍 NULL，但下方 access(path) 不容忍：入口拒绝 */
    json_object *root = ctc_config_read_json(path);
    int file_exists = access(path, F_OK) == 0;

    if (root || !file_exists) {
        /* JSON 写回路径（含新建） */
        if (!root) {
            root = json_object_new_object();
            if (!root) return -1;
        }
        /* 旧版嵌套 "agent" 段：删除，字段全部改写顶层（扁平迁移） */
        json_object_object_del(root, "agent");
        /* server_host 键承载完整逗号列表（load 时的唯一事实源）：
         * 回写完整候选列表，仅当 server_hosts 为空（defaults 单地址
         * 场景）才回退 server_host；否则任何一次无关字段的保存都会
         * 把多地址列表静默截断成首个地址，故障转移备份随保存丢失 */
        json_set_str(root, "server_host",
                     cfg->server_hosts[0] ? cfg->server_hosts : cfg->server_host);
        json_set_int(root, "server_port", cfg->server_port);
        json_set_str(root, "agent_id", cfg->agent_id);
        json_set_str(root, "name", cfg->name);
        json_set_str(root, "token", cfg->token);
        json_set_int(root, "metrics_interval", cfg->metrics_interval);
        json_set_int(root, "fast_interval", cfg->fast_interval);
        json_set_int(root, "temp_interval", cfg->temp_interval);
        json_set_int(root, "disk_interval", cfg->disk_interval);
        json_set_int(root, "host_interval", cfg->host_interval);
        json_set_int(root, "heartbeat_interval", cfg->heartbeat_interval);
        json_set_int(root, "log_level", cfg->log_level);
        json_set_int(root, "use_tls", cfg->use_tls);
        json_set_int(root, "tls_skip_verify", cfg->tls_skip_verify);
        json_set_str(root, "server_fingerprint", cfg->server_fingerprint);
        json_set_int(root, "discover_enable", cfg->discover_enable);
        json_set_int(root, "discover_port", cfg->discover_port);
        int rc = ctc_config_write_json(path, root);
        json_object_put(root);
        return rc;
    }

    /* 旧版 key=value 文件：保持原格式（server_host 键承载完整逗号列表，
     * 与 JSON 写回路径同一截断防护，见上方说明） */
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    const char *hosts_out =
        cfg->server_hosts[0] ? cfg->server_hosts : cfg->server_host;
    fprintf(f,
        "# ctforge agent config (legacy key=value)\n"
        "server_host=%s\n"
        "server_port=%d\n"
        "agent_id=%s\n"
        "name=%s\n"
        "token=%s\n"
        "metrics_interval=%d\n"
        "fast_interval=%d\n"
        "temp_interval=%d\n"
        "disk_interval=%d\n"
        "host_interval=%d\n"
        "heartbeat_interval=%d\n"
        "log_level=%d\n"
        "use_tls=%d\n"
        "tls_skip_verify=%d\n"
        "server_fingerprint=%s\n"
        "discover_enable=%d\n"
        "discover_port=%d\n",
        hosts_out, cfg->server_port, cfg->agent_id, cfg->name,
        cfg->token, cfg->metrics_interval,
        cfg->fast_interval, cfg->temp_interval, cfg->disk_interval, cfg->host_interval,
        cfg->heartbeat_interval, cfg->log_level,
        cfg->use_tls, cfg->tls_skip_verify, cfg->server_fingerprint,
        cfg->discover_enable, cfg->discover_port);
    fclose(f);
    return rename(tmp, path);
}

/* 将扁平配置序列化为 JSON（用于 config_get 应答）。
 * 身份字段转义（与握手帧 hs_esc 同族）：name/server_host 可经 config_set
 * 远程设成任意字节，含引号时帧非法——服务端 DecodePayload 失败，该 agent
 * 的配置页从此 500，且无法从 UI 改回；machineid/agent_id 虽为本地生成，
 * 身份帧家族统一转义。转义后最坏 ~5.2KB（server_hosts 512 字段 6 倍
 * 膨胀独占 ~3KB），8192 放足。 */
static char *cfg_esc(const char *s) {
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

char *ctc_config_to_json(const ctc_config *cfg) {
    char *buf = malloc(8192);
    if (!buf) return NULL;
    char *e_mid = cfg_esc(cfg->machineid);
    /* server_host 应答完整逗号列表（与 save 同一截断防护）：显示端
     * 预填的就是完整列表，操作员改任意字段回推不再截断多地址 */
    char *e_host = cfg_esc(cfg->server_hosts[0] ? cfg->server_hosts
                                                : cfg->server_host);
    char *e_aid = cfg_esc(cfg->agent_id);
    char *e_name = cfg_esc(cfg->name);
    if (!e_mid || !e_host || !e_aid || !e_name) {
        free(e_mid); free(e_host); free(e_aid); free(e_name);
        free(buf);
        return NULL;
    }
    int n = snprintf(buf, 8192,
        "{\"config\":{"
        "\"machineid\":\"%s\","
        "\"server_host\":\"%s\","
        "\"server_port\":\"%d\","
        "\"agent_id\":\"%s\","
        "\"name\":\"%s\","
        "\"metrics_interval\":\"%d\","
        "\"fast_interval\":\"%d\","
        "\"temp_interval\":\"%d\","
        "\"disk_interval\":\"%d\","
        "\"host_interval\":\"%d\","
        "\"heartbeat_interval\":\"%d\","
        "\"log_level\":\"%d\","
        "\"use_tls\":\"%d\","
        "\"discover_enable\":\"%d\","
        "\"discover_port\":\"%d\""
        "}}",
        e_mid, e_host, cfg->server_port, e_aid, e_name,
        cfg->metrics_interval,
        cfg->fast_interval, cfg->temp_interval, cfg->disk_interval, cfg->host_interval,
        cfg->heartbeat_interval, cfg->log_level,
        cfg->use_tls, cfg->discover_enable, cfg->discover_port);
    free(e_mid); free(e_host); free(e_aid); free(e_name);
    if (n < 0 || (size_t)n >= 8192) {
        free(buf);
        return NULL; /* 超容不应发生（字段有界），防御性放弃而非发截断帧 */
    }
    return buf;
}

/* 修改单个配置项，返回 0 成功 */
int ctc_config_set(ctc_config *cfg, const char *key, const char *value) {
    if (!strcmp(key, "server_host")) {
        /* 与 load 同族派生：完整列表进 server_hosts（连接故障转移的
         * 事实源），首个地址进 server_host（单地址视图向后兼容）。
         * 若整串塞进 server_host，运行时候选列表滞留旧值——改址后
         * 重连仍连旧服务端，直到进程重启才恢复 */
        size_t vn = strlen(value);
        if (vn >= sizeof(cfg->server_hosts)) vn = sizeof(cfg->server_hosts) - 1;
        memcpy(cfg->server_hosts, value, vn);
        cfg->server_hosts[vn] = '\0';
        const char *comma = strchr(value, ',');
        size_t n = comma ? (size_t)(comma - value) : strlen(value);
        if (n >= sizeof(cfg->server_host)) n = sizeof(cfg->server_host) - 1;
        memcpy(cfg->server_host, value, n);
        cfg->server_host[n] = '\0';
    }
    else if (!strcmp(key, "server_port")) cfg->server_port = atoi(value);
    else if (!strcmp(key, "name")) strncpy(cfg->name, value, sizeof(cfg->name) - 1);
    else if (!strcmp(key, "metrics_interval")) { int v = atoi(value); if (v >= 5) cfg->metrics_interval = v; }
    /* 四级间隔：0 = 关闭该级上报；正值有下限（过密无意义且挤占带宽） */
    else if (!strcmp(key, "fast_interval")) { int v = atoi(value); if (v == 0 || v >= 1) cfg->fast_interval = v; }
    else if (!strcmp(key, "temp_interval")) { int v = atoi(value); if (v == 0 || v >= 2) cfg->temp_interval = v; }
    else if (!strcmp(key, "disk_interval")) { int v = atoi(value); if (v == 0 || v >= 5) cfg->disk_interval = v; }
    else if (!strcmp(key, "host_interval")) { int v = atoi(value); if (v == 0 || v >= 10) cfg->host_interval = v; }
    else if (!strcmp(key, "heartbeat_interval")) { int v = atoi(value); if (v >= 3) cfg->heartbeat_interval = v; }
    else if (!strcmp(key, "log_level")) cfg->log_level = atoi(value);
    else if (!strcmp(key, "discover_enable")) cfg->discover_enable = atoi(value) ? 1 : 0;
    else if (!strcmp(key, "discover_port")) { int v = atoi(value); if (v > 0 && v < 65536) cfg->discover_port = v; }
    else if (!strcmp(key, "server_fingerprint")) strncpy(cfg->server_fingerprint, value, sizeof(cfg->server_fingerprint) - 1);
    else return -1; /* agent_id / token / use_tls 不允许远程修改 */
    return 0;
}
