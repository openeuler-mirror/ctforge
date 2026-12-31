#include "ctforge.h"
#include <unistd.h>

/* 清理任务注册表（register_cleanup 填充，shutdown_cleanup 逆序执行）；
 * 仅本文件使用，static 避免与其它编译单元的同名全局冲突。 */
static struct cleanup_task tasks[MAX_CLEANUP_TASKS];
static int task_count;

/* 生成一个 UUID v4 字符串（36 字符）。
 * 优先读内核 /proc/sys/kernel/random/uuid；不可用时回退 /dev/urandom
 * 自行拼装（置 version/variant 位）。返回 0 成功。 */
static int gen_machine_uuid(char *out, size_t n)
{
	FILE *fp;

	if (n < 37)
		return -1;

	fp = fopen("/proc/sys/kernel/random/uuid", "r");
	if (fp) {
		int ok = 0;
		char line[64];
		if (fgets(line, sizeof(line), fp)) {
			char *p = line;
			char *q;

			while (*p == ' ' || *p == '\t')
				p++;
			/* 在首个非 UUID 字符（换行等）处截断 */
			q = p;
			while (*q && strchr("0123456789abcdefABCDEF-", *q))
				q++;
			*q = '\0';
			if (strlen(p) == 36) {
				snprintf(out, n, "%s", p);
				ok = 1;
			}
		}
		fclose(fp);
		if (ok)
			return 0;

		/* /proc 存在但读出的内容不像 UUID（异常内核） */
		return -1;
	} else {
		unsigned char raw[16];
		size_t i;
		static const char hex[] = "0123456789abcdef";

		fp = fopen("/dev/urandom", "r");
		if (!fp)
			return -1;
		if (fread(raw, 1, sizeof(raw), fp) != sizeof(raw)) {
			fclose(fp);
			return -1;
		}
		fclose(fp);
		raw[6] = (unsigned char)((raw[6] & 0x0f) | 0x40);
		raw[8] = (unsigned char)((raw[8] & 0x3f) | 0x80);
		for (i = 0; i < 16; i++) {
			if (i == 4 || i == 6 || i == 8 || i == 10)
				*out++ = '-';
			*out++ = hex[raw[i] >> 4];
			*out++ = hex[raw[i] & 0x0f];
		}
		*out = '\0';
		return 0;
	}
}

/* 将 root 以带缩进的 JSON 原子写回 config_path（先写 .tmp 再改名）。
 * 返回 0 成功。 */
static int write_config_json(const char *config_path,
			     json_object *root)
{
	char tmp_path[512];
	int rc;

	if (!config_path || !root)
		return -1;

	if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp",
		     config_path) >= (int)sizeof(tmp_path))
		return -1;

	rc = json_object_to_file_ext(tmp_path, root,
				     JSON_C_TO_STRING_PRETTY |
					     JSON_C_TO_STRING_NOSLASHESCAPE);
	if (rc != 0) {
		pr_err("Failed to write config temp file %s\n", tmp_path);
		return -1;
	}

	if (rename(tmp_path, config_path) != 0) {
		pr_err("Failed to replace config %s: %s\n", config_path,
		       strerror(errno));
		return -1;
	}

	return 0;
}

/* 容器环境检测：/.dockerenv（docker run 创建）或 /run/.containerenv
 * （podman 等创建）。容器内 /etc/machine-id 通常是镜像烘焙的共享值
 * （同一镜像的所有容器完全相同），不能作为主机唯一标识——须跳过
 * OS 标识，改用每实例生成的 UUID。 */
static int in_container_env(void)
{
	return access("/.dockerenv", F_OK) == 0 ||
	       access("/run/.containerenv", F_OK) == 0;
}

/* 读取 OS 级机器标识：/etc/machine-id（systemd）→ /var/lib/dbus/machine-id。
 * 内容约定 32 位十六进制（无连字符）；空、"uninitialized" 或格式异常均
 * 视为无效。容器内不读（镜像共享值，见 in_container_env）。返回 0 成功。 */
static int read_os_machineid(char *out, size_t n)
{
	static const char *const paths[] = {
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
	};
	size_t i;

	if (n < 33)
		return -1;
	if (in_container_env())
		return -1;

	for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		FILE *fp = fopen(paths[i], "r");
		char line[128];
		char *p, *q;

		if (!fp)
			continue;
		p = fgets(line, sizeof(line), fp);
		fclose(fp);
		if (!p)
			continue;
		while (*p == ' ' || *p == '\t')
			p++;
		q = p + strlen(p);
		while (q > p && (q[-1] == '\n' || q[-1] == '\r' ||
				 q[-1] == ' ' || q[-1] == '\t'))
			q--;
		*q = '\0';
		if (strlen(p) == 32 &&
		    strspn(p, "0123456789abcdefABCDEF") == 32) {
			snprintf(out, n, "%s", p);
			return 0;
		}
	}
	return -1;
}

/* 确保 root 上有可用的 "machineid"（非空字符串）。缺失/为空时：
 * 物理机/虚机优先继承 OS 机器标识（每台唯一，跨 ctforge 重装稳定），
 * 容器内或无 OS 标识时生成 UUID；两种来源均回写配置文件持久化。
 * 返回 0 时 cfg->machineid 已填充。root 为 NULL 表示配置文件缺失/
 * 为空，此时新建一份含全部默认字段的 root。 */
static int ensure_machineid(json_object *root, const char *config_path,
			    struct ctforge_config *cfg)
{
	json_object *mid = NULL;
	int have_root = root != NULL;

	if (!have_root) {
		static const char default_listen[] =
			"unix:///usr/share/ctforge/ctforge.socket";
		static const char default_payload_dir[] =
			"/usr/share/ctforge/payload/";
		static const char default_log_dir[] = "/var/log/ctforge/";

		root = json_object_new_object();
		if (!root)
			return -1;
		json_object_object_add(root, "listen",
			json_object_new_string(default_listen));
		json_object_object_add(root, "payload_dir",
			json_object_new_string(default_payload_dir));
		json_object_object_add(root, "log_dir",
			json_object_new_string(default_log_dir));
		json_object_object_add(root, "control_uids",
			json_object_new_array());
	}

	if (json_object_object_get_ex(root, "machineid", &mid) &&
	    json_object_is_type(mid, json_type_string)) {
		const char *s = json_object_get_string(mid);

		if (s && strlen(s) > 0 && strlen(s) < sizeof(cfg->machineid)) {
			snprintf(cfg->machineid, sizeof(cfg->machineid),
				 "%s", s);
			if (!have_root)
				json_object_put(root);
			return 0;
		}
	}

	/* 缺失或为空：确定新 machineid 并持久化（来源优先级见函数头） */
	{
		char uuid[64];
		int from_os = read_os_machineid(uuid, sizeof(uuid)) == 0;

		if (!from_os && gen_machine_uuid(uuid, sizeof(uuid)) != 0) {
			pr_err("Failed to generate machineid\n");
			if (!have_root)
				json_object_put(root);
			return -1;
		}
		snprintf(cfg->machineid, sizeof(cfg->machineid), "%s", uuid);

		/* json_object_object_add 会覆盖同名的空值/非字符串条目 */
		json_object_object_add(root, "machineid",
				       json_object_new_string(uuid));
		if (write_config_json(config_path, root) != 0)
			pr_err("Warning: machineid persisted in memory only\n");
		else if (from_os)
			pr_info("machineid inherited from OS machine-id: [%s]\n",
				uuid);
		else
			pr_info("machineid generated: [%s]\n", uuid);
	}

	if (!have_root)
		json_object_put(root);
	return 0;
}

/* Parse the "control_uids" JSON array into the config whitelist.
 * Accepts numeric uids or user names; empty/absent field falls back
 * to root-only. Returns 0 on success, -1 on a malformed entry.
 */
static int parse_control_uids(json_object *root, struct ctforge_config *cfg)
{
	json_object *uids_obj = NULL;
	size_t i, count;

	cfg->control_uid_count = 0;

	if (!json_object_object_get_ex(root, "control_uids", &uids_obj))
		return 0;

	if (json_object_is_type(uids_obj, json_type_null))
		return 0;

	if (!json_object_is_type(uids_obj, json_type_array)) {
		pr_err("Config error: field 'control_uids' must be an array\n");
		return -1;
	}

	count = json_object_array_length(uids_obj);
	if (count > CTFORGE_MAX_CONTROL_UIDS) {
		pr_err("Config error: 'control_uids' has %zu entries, max is %d\n",
		       count, CTFORGE_MAX_CONTROL_UIDS);
		return -1;
	}

	for (i = 0; i < count; i++) {
		json_object *ent = json_object_array_get_idx(uids_obj, i);
		const char *name;
		const struct passwd *pw;

		if (json_object_is_type(ent, json_type_int)) {
			int64_t val = json_object_get_int64(ent);

			/* Validate the full uid_t range: the entry must
			 * name a peer uid exactly as SO_PEERCRED reports
			 * it. Parsing through json_object_get_int would
			 * instead fold a literal outside int range into
			 * an int (clamped or wrapped, depending on the
			 * json-c build), silently whitelisting a uid the
			 * operator never wrote.
			 */
			if (val < 0 || val > (int64_t)(uid_t)-1) {
				pr_err("Config error: uid %lld in 'control_uids' is out of range\n",
				       (long long)val);
				return -1;
			}
			cfg->control_uids[cfg->control_uid_count++] =
				(uid_t)val;
			continue;
		}

		name = json_object_get_string(ent);
		if (!name || strlen(name) == 0) {
			pr_err("Config error: empty entry in 'control_uids'\n");
			return -1;
		}

		pw = getpwnam(name);
		if (!pw) {
			pr_err("Config error: unknown user '%s' in 'control_uids'\n",
			       name);
			return -1;
		}
		cfg->control_uids[cfg->control_uid_count++] = pw->pw_uid;
	}

	return 0;
}

char *ctforged_config_strdup(const char *s, const char *field_name)
{
	char *dup = NULL;

	if (!s) {
		errno = EINVAL;
		return NULL;
	}

	dup = strdup(s);
	if (!dup) {
		pr_err("Out of memory duplicating config field '%s'\n",
		       field_name);
		errno = ENOMEM;
	}
	return dup;
}

const char *ctforged_get_config(json_object *root, const char *field_name,
				const char *default_value)
{
	json_object *obj = NULL;
	const char *value;

	if (!root)
		return default_value;

	if (!json_object_object_get_ex(root, field_name, &obj))
		return default_value;

	if (!json_object_is_type(obj, json_type_string)) {
		pr_err("Config error: field '%s' must be a string\n",
		       field_name);
		return NULL;
	}

	value = json_object_get_string(obj);
	if (!value || strlen(value) == 0) {
		pr_err("Config error: field '%s' cannot be empty\n",
		       field_name);
		return NULL;
	}

	return value;
}

void ctforged_clean_config(void)
{
	free(ctforged_config.listen);
	free(ctforged_config.payload_dir);
	free(ctforged_config.log_dir);
	memset(&ctforged_config, 0, sizeof(ctforged_config));
}

/**
 * ctforged_init_config - Initialize configuration from a JSON file or defaults.
 * @config_path: Path to the configuration file (may be NULL to force defaults).
 * @cfg:        Pointer to the config structure to populate.
 *
 * This function attempts to read and parse a JSON configuration file.
 * If the file does not exist, is empty, or is not provided, default values
 * are used. All string fields in @cfg are allocated dynamically and must
 * be freed using ctforged_clean_config().
 *
 * Returns 0 on success, -1 on error (with errno set appropriately).
 */
int ctforged_init_config(const char *config_path, struct ctforge_config *cfg)
{
	static const char default_listen[] =
		"unix:///usr/share/ctforge/ctforge.socket";
	static const char default_payload_dir[] = "/usr/share/ctforge/payload/";
	static const char default_log_dir[] = "/var/log/ctforge/";

	const char *listen_val;
	const char *payload_dir_val;
	const char *log_dir_val;

	json_object *root = NULL;
	FILE *fp = NULL;
	char *buf = NULL;
	long len;
	int ret = -1;

	if (!config_path || !cfg) {
		errno = EINVAL;
		return -1;
	}

	memset(cfg, 0, sizeof(*cfg));

	/* Try to open the config file. */
	fp = fopen(config_path, "r");
	if (!fp) {
		if (errno == ENOENT) {
			/* Config file missing — proceed with defaults. */
			root = NULL;
			goto use_defaults;
		}
		pr_err("Failed to open config file %s: %s\n", config_path,
		       strerror(errno));
		goto cleanup;
	}

	/* Determine file size. */
	if (fseek(fp, 0, SEEK_END) != 0) {
		pr_err("fseek(SEEK_END) failed on %s: %s\n", config_path,
		       strerror(errno));
		goto cleanup;
	}

	len = ftell(fp);
	if (len < 0) {
		pr_err("ftell() failed on %s: %s\n", config_path,
		       strerror(errno));
		goto cleanup;
	}

	if (len == 0) {
		/* Empty file — treat as no config. */
		fclose(fp);
		fp = NULL;
		root = NULL;
		goto use_defaults;
	}

	if (fseek(fp, 0, SEEK_SET) != 0) {
		pr_err("fseek(SEEK_SET) failed on %s: %s\n", config_path,
		       strerror(errno));
		goto cleanup;
	}

	buf = malloc((size_t)len + 1);
	if (!buf) {
		pr_err("malloc() failed: %s\n", strerror(errno));
		goto cleanup;
	}

	if (fread(buf, 1, (size_t)len, fp) != (size_t)len) {
		pr_err("Failed to read config file %s: %s\n", config_path,
		       strerror(errno));
		goto cleanup;
	}
	buf[len] = '\0';

	fclose(fp);
	fp = NULL;

	/* Parse JSON content. */
	root = json_tokener_parse(buf);
	if (!root) {
		pr_err("Failed to parse JSON config file: %s\n", config_path);
		goto cleanup;
	}

	if (!json_object_is_type(root, json_type_object)) {
		pr_err("Root of config must be a JSON object\n");
		goto cleanup;
	}

use_defaults:

	/* 顶层 "machineid"：主机唯一标识，已有则用；缺失/为空时按
	 * 「OS 机器标识（非容器）→ 生成 UUID」的优先级确定并回写配置
	 * 文件（文件缺失时新建含默认字段的完整配置）。失败不阻断启动，
	 * 仅内存内无 machineid。 */
	if (ensure_machineid(root, config_path, cfg) != 0)
		pr_err("Warning: machineid unavailable\n");

	listen_val = ctforged_get_config(root, "listen", default_listen);
	if (!listen_val)
		goto cleanup;
	cfg->listen = ctforged_config_strdup(listen_val, "listen");
	if (!cfg->listen)
		goto cleanup;

	payload_dir_val =
		ctforged_get_config(root, "payload_dir", default_payload_dir);
	if (!payload_dir_val)
		goto cleanup;
	cfg->payload_dir =
		ctforged_config_strdup(payload_dir_val, "payload_dir");
	if (!cfg->payload_dir)
		goto cleanup;

	log_dir_val = ctforged_get_config(root, "log_dir", default_log_dir);
	if (!log_dir_val)
		goto cleanup;
	cfg->log_dir = ctforged_config_strdup(log_dir_val, "log_dir");
	if (!cfg->log_dir)
		goto cleanup;

	/* Optional uid whitelist for the control plane (SO_PEERCRED). */
	if (parse_control_uids(root, cfg) != 0)
		goto cleanup;

	register_cleanup(ctforged_clean_config, "clean config");
	ret = 0;

cleanup:
	if (fp)
		fclose(fp);
	free(buf);
	if (root)
		json_object_put(root);

	if (ret != 0)
		ctforged_clean_config();

	return ret;
}

int register_cleanup(void (*fn)(void), const char *name)
{
	if (!fn || !name)
		return -1;

	if (task_count >= MAX_CLEANUP_TASKS) {
		pr_err("cleanup: too many tasks\n");
		return -1;
	}

	tasks[task_count].fn = fn;
	tasks[task_count].name = name;
	task_count++;

	return 0;
}

void shutdown_cleanup(void)
{
	int i;

	for (i = task_count - 1; i >= 0; i--) {
		if (tasks[i].fn) {
			pr_info("cleanup: running %s", tasks[i].name);
			tasks[i].fn();
		}
	}

	task_count = 0;
}
