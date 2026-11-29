#include "ctforge.h"
#include "payload_backend.h"

/* 内嵌 agent 线程（合体形态）：agent/ 目录下的客户端模块经
 * unix socket 自连本进程的 JSON-RPC 服务，与 daemon 同生命周期 */
extern int ctc_agent_main(void);
extern void ctc_agent_stop(void);

static pthread_t agent_tid;
static int agent_tid_valid;

static void *ctforged_agent_thread(void *arg)
{
	(void)arg;
	ctc_agent_main();
	return NULL;
}

static int ctforged_agent_start(void)
{
	if (pthread_create(&agent_tid, NULL, ctforged_agent_thread, NULL) != 0)
		return -1;
	agent_tid_valid = 1;
	return 0;
}

static void ctforged_agent_stop(void)
{
	ctc_agent_stop();
	if (agent_tid_valid) {
		pthread_join(agent_tid, NULL);
		agent_tid_valid = 0;
	}
}

#define MAX_CTFORGED_METHODS 64

struct ctforge_config ctforged_config = { 0 };

/* 进程启动时刻（main 记录），ops_status uptime_sec 数据源 */
static time_t ctforged_start_time;

uv_loop_t *ctforged_uv_loop;
uv_tcp_t ctforged_tcp_server;
uv_pipe_t ctforged_unix_server;

static struct {
	char *name;
	jsonrpc_method_fn fn;
	void *user_data;
	int async; /* run on the workpool, reply via async_responder */
} method_table[MAX_CTFORGED_METHODS];

static int ctforged_method_count;

LIST_HEAD(module_list_head);

int check_ctforge_cmdline(void)
{
	char cmdline[4096];
	FILE *cmdline_file = fopen("/proc/cmdline", "r");

	if (cmdline_file == NULL) {
		pr_err("Error opening /proc/cmdline");
		return 0;
	}

	if (fgets(cmdline, sizeof(cmdline), cmdline_file) == NULL) {
		pr_err("Error reading /proc/cmdline");
		fclose(cmdline_file);
		return 0;
	}
	fclose(cmdline_file);

	if (strstr(cmdline, "ctforge=1") != NULL)
		return 1;
	else
		return 0;
}

void do_exit_clean(void)
{
	shutdown_cleanup();
	pr_info("Clean and exit! Good bye!");
	exit(0);
}

/*
 * Shutdown runs through libuv's signal handling: the callback fires
 * in event-loop context, between request callbacks, not inside the
 * signal delivery itself. Module operations no longer run on this
 * thread (they are queued to the workpool), so the callback fires
 * promptly; shutdown_cleanup() then joins the workers before any
 * module teardown, which defers the exit until an in-flight insmod
 * finishes -- the cleanup path can never deadlock on a lock held
 * by another thread, and every cleanup step (mutexes, joins,
 * unlink, buffered stdio) runs in a normal, async-signal-safe-free
 * context.
 */
static uv_signal_t sigterm_watcher;
static uv_signal_t sigint_watcher;

static void on_shutdown_signal(uv_signal_t *handle, int signum)
{
	pr_info("Received signal [%d], shutting down", signum);
	(void)handle;
	do_exit_clean();
}

int ctforged_init_signal(void)
{
	if (uv_signal_init(ctforged_uv_loop, &sigterm_watcher) != 0) {
		pr_err("uv_signal_init(SIGTERM) failed");
		return -1;
	}
	if (uv_signal_start(&sigterm_watcher, on_shutdown_signal,
			    SIGTERM) != 0) {
		pr_err("uv_signal_start(SIGTERM) failed");
		return -1;
	}
	pr_info("Register SIGTERM handled");

	if (uv_signal_init(ctforged_uv_loop, &sigint_watcher) != 0) {
		pr_err("uv_signal_init(SIGINT) failed");
		return -1;
	}
	if (uv_signal_start(&sigint_watcher, on_shutdown_signal,
			    SIGINT) != 0) {
		pr_err("uv_signal_start(SIGINT) failed");
		return -1;
	}
	pr_info("Register SIGINT handled");
	return 0;
}

static void on_write_done(uv_write_t *req, int status)
{
	struct ctforge_write_req *wr = (struct ctforge_write_req *)req->data;

	if (status < 0)
		fprintf(stderr, "Write error: %s\n", uv_strerror(status));

	free(wr->buf);
	free(wr);
}

jsonrpc_method_fn find_method(const char *name, void **user_data,
			      int *is_async)
{
	for (int i = 0; i < ctforged_method_count; i++) {
		if (strcmp(method_table[i].name, name) == 0) {
			*user_data = method_table[i].user_data;
			if (is_async)
				*is_async = method_table[i].async;
			return method_table[i].fn;
		}
	}
	return NULL;
}

void ctforged_clean_sock(void)
{
	const char *listen_addr;
	const char *path;
	struct stat st;

	listen_addr = ctforged_config.listen;
	if (!listen_addr)
		return;

	if (strncmp(listen_addr, "unix://", 7) != 0)
		return;

	path = listen_addr + 7;
	if (*path == '\0')
		return;

	if (stat(path, &st) != 0)
		return;

	if (!S_ISSOCK(st.st_mode))
		return;

	(void)unlink(path);
}

/* load one module (name + optional params) and append its reply */
static int ops_insmod_one(const char *name, const char *params,
			  json_object *mod_array)
{
	json_object *data_obj = json_object_new_object();
	char jmsg[128];
	int ret;

	if (!data_obj) {
		pr_err("insmod: out of memory");
		return -1;
	}

	pr_dbg("try insmod %s", name);

	json_object_object_add(data_obj, "modname",
			       json_object_new_string(name));

	ret = do_one_insmod((char *)name, params);

	json_object_object_add(data_obj, "ret",
			       json_object_new_int(ret));
	if (!ret) {
		snprintf(jmsg, sizeof(jmsg), "%s load success!", name);
		json_object_object_add(data_obj, "msg",
				       json_object_new_string(jmsg));
	} else {
		snprintf(jmsg, sizeof(jmsg), "%s load failed!", name);
		json_object_object_add(data_obj, "msg",
				       json_object_new_string(jmsg));
	}

	json_object_array_add(mod_array, data_obj);
	return 0;
}

int ops_insmod(json_object *reqmsg, json_object **result, void *user_data)
{
	json_object *msg_obj;
	char cur_name[NAME_MAX] = { 0 };
	char cur_params[512] = { 0 };

	/* params must be a plain command string: a non-string type
	 * would silently serialize to JSON text and be parsed as a
	 * garbage module name
	 */
	if (!json_object_object_get_ex(reqmsg, "params", &msg_obj) ||
	    !json_object_is_type(msg_obj, json_type_string))
		return -1;

	const char *msg = json_object_get_string(msg_obj);

	if (!msg) {
		*result = json_object_new_string("empty input");
		return 0;
	}
	char *msg_copy = strdup(msg);

	if (!msg_copy)
		return -1;

	char *saveptr;
	char *token = strtok_r(msg_copy, " \t\n\r\f\v", &saveptr);

	json_object *mod_array = json_object_new_array();

	if (!mod_array) {
		free(msg_copy);
		return -1;
	}

	/* A token containing '=' continues the current module's
	 * parameter string (kmod module params); a plain token
	 * flushes the current module and starts a new one. Module
	 * names reject '=', so the split is unambiguous.
	 */
	while (token != NULL) {
		if (cur_name[0] && strchr(token, '=')) {
			size_t plen = strlen(cur_params);

			if (plen && plen < sizeof(cur_params) - 1)
				cur_params[plen++] = ' ';
			if (plen < sizeof(cur_params))
				snprintf(cur_params + plen,
					 sizeof(cur_params) - plen, "%s",
					 token);
			token = strtok_r(NULL, " \t\n\r\f\v", &saveptr);
			continue;
		}

		if (cur_name[0] &&
		    ops_insmod_one(cur_name,
				   cur_params[0] ? cur_params : NULL,
				   mod_array))
			break;
		snprintf(cur_name, sizeof(cur_name), "%s", token);
		cur_params[0] = '\0';
		token = strtok_r(NULL, " \t\n\r\f\v", &saveptr);
	}
	if (cur_name[0])
		ops_insmod_one(cur_name, cur_params[0] ? cur_params : NULL,
			       mod_array);

	free(msg_copy);
	*result = mod_array;
	return 0;
}

int ops_lsmod(json_object *reqmsg, json_object **result, void *user_data)
{
	json_object *msg_obj;

	if (!json_object_object_get_ex(reqmsg, "params", &msg_obj))
		return -1;

	/* The snapshot is built under module_list_lock inside payload.c:
	 * the restore path runs on a workpool thread and an unlocked
	 * walk here could race a concurrent list_add/list_del.
	 */
	if (payload_module_list_json(result) != 0) {
		*result = json_object_new_string("server alloc memory failed");
		return (*result) ? 0 : -1;
	}
	return 0;
}

/*
 * ops_show - list every payload module available in payload_dir,
 * including whether it is currently loaded, the module name and
 * its on-disk path.
 */
int ops_show(json_object *reqmsg, json_object **result, void *user_data)
{
	DIR *dir;
	struct dirent *de;
	json_object *result_array;
	char module_name[NAME_MAX];
	const char *payload_dir = ctforged_config.payload_dir;
	const char *prefix = "ctforge_";
	size_t prefix_len = strlen(prefix);

	(void)reqmsg;
	(void)user_data;

	if (!payload_dir)
		payload_dir = "/usr/share/ctforge/payload";

	dir = opendir(payload_dir);
	if (!dir) {
		json_object *err = json_object_new_object();

		json_object_object_add(err, "code", json_object_new_int(-1));
		json_object_object_add(err, "msg",
				       json_object_new_string("cannot open payload directory"));
		*result = err;
		return -1;
	}

	result_array = json_object_new_array();
	if (!result_array) {
		closedir(dir);
		*result = json_object_new_string("server alloc memory failed");
		return -1;
	}

	while ((de = readdir(dir)) != NULL) {
		const char *fname = de->d_name;
		size_t len = strlen(fname);
		char fullpath[PATH_MAX];
		json_object *mod_obj;
		const struct payload_backend *matched = NULL;
		const struct payload_backend *const *be;
		size_t matched_len = 0;
		int loaded;

		/* match ctforge_<name><backend suffix> */
		if (len <= prefix_len ||
		    strncmp(fname, prefix, prefix_len) != 0)
			continue;

		for (be = payload_backend_all(); *be; be++) {
			const char *suffix = (*be)->file_suffix;
			size_t suffix_len = strlen(suffix);

			if (len <= prefix_len + suffix_len)
				continue;
			if (strcmp(fname + len - suffix_len, suffix) != 0)
				continue;
			matched = *be;
			matched_len = suffix_len;
			break;
		}
		if (!matched)
			continue;

		snprintf(module_name, sizeof(module_name), "%.*s",
			 (int)(len - prefix_len - matched_len),
			 fname + prefix_len);

		snprintf(fullpath, sizeof(fullpath), "%s/%s",
			 payload_dir, fname);

		loaded = (find_module(module_name) != NULL);

		mod_obj = json_object_new_object();
		if (!mod_obj)
			continue;

		json_object_object_add(mod_obj, "name",
				       json_object_new_string(module_name));
		json_object_object_add(mod_obj, "path",
				       json_object_new_string(fullpath));
		json_object_object_add(mod_obj, "loaded",
				       json_object_new_boolean(loaded));
		json_object_object_add(mod_obj, "type",
				       json_object_new_string(matched->kind_name));

		json_object_array_add(result_array, mod_obj);
	}
	closedir(dir);

	if (json_object_array_length(result_array) == 0) {
		json_object_put(result_array);
		json_object *err = json_object_new_object();

		json_object_object_add(err, "code", json_object_new_int(-1));
		json_object_object_add(err, "msg",
				       json_object_new_string("no module available"));
		*result = err;
		return 0;
	}

	*result = result_array;
	return 0;
}

int ops_rmmod(json_object *reqmsg, json_object **result, void *user_data)
{
	json_object *msg_obj;
	int ret = -1;
	json_object *data_obj;
	json_object *mod_array;
	char *saveptr, *token;
	char *msg_copy;
	const char *msg;
	char jmsg[128];

	/* params must be a plain command string, see ops_insmod */
	if (!json_object_object_get_ex(reqmsg, "params", &msg_obj) ||
	    !json_object_is_type(msg_obj, json_type_string))
		return -1;

	msg = json_object_get_string(msg_obj);
	if (!msg) {
		*result = json_object_new_string("empty input");
		return 0;
	}

	msg_copy = strdup(msg);
	if (!msg_copy)
		return -1;

	token = strtok_r(msg_copy, " \t\n\r\f\v", &saveptr);

	mod_array = json_object_new_array();
	if (!mod_array) {
		free(msg_copy);
		return -1;
	}

	while (token != NULL) {
		pr_dbg("try rmmod %s", token);
		data_obj = json_object_new_object();

		if (!data_obj) {
			pr_err("rmmod: out of memory");
			break;
		}

		json_object_object_add(data_obj, "modname",
				       json_object_new_string(token));

		ret = do_one_rmmod(token);

		json_object_object_add(data_obj, "ret",
				       json_object_new_int(ret));

		if (!ret) {
			snprintf(jmsg, sizeof(jmsg), "%s unload success!",
				 token);
			json_object_object_add(data_obj, "msg",
					       json_object_new_string(jmsg));
		} else {
			snprintf(jmsg, sizeof(jmsg), "%s unload failed!",
				 token);
			json_object_object_add(data_obj, "msg",
					       json_object_new_string(jmsg));
		}

		json_object_array_add(mod_array, data_obj);
		token = strtok_r(NULL, " \t\n\r\f\v", &saveptr);
	}
	*result = mod_array;
	return 0;
}

int ops_mod(json_object *reqmsg, json_object **result, void *user_data)
{
	json_object *msg_obj;
	const char *params;
	int ret;

	(void)user_data;

	/* params must be a plain command string, see ops_insmod */
	if (!json_object_object_get_ex(reqmsg, "params", &msg_obj) ||
	    !json_object_is_type(msg_obj, json_type_string)) {
		*result = json_object_new_object();
		if (*result) {
			json_object_object_add(
				*result, "code",
				json_object_new_int(-1));
			json_object_object_add(
				*result, "msg",
				json_object_new_string(
					"Invalid parameter"));
		}
		return (*result) ? 0 : -1;
	}

	params = json_object_get_string(msg_obj);

	/* shared dispatch path (also used by TTL expiry), holding
	 * module_op_lock from module lookup through the so call
	 */
	ret = payload_module_dispatch(params, result);

	return (ret == 0 && *result) ? 0 : -1;
}

/*
 * ops_ttl - time-limited rules with automatic revert.
 *
 * params forms (space separated):
 *   "apply SECONDS <module cmd> -- <revert cmd>"
 *       runs <module cmd> now (e.g. "banopen update --global /f 1"),
 *       then replays <revert cmd> when SECONDS elapse
 *   "cancel ID"   drop the timer, the rule stays as-is
 *   "list"        show pending ttl rules
 */
static json_object *ttl_err_json(const char *msg)
{
	json_object *res = json_object_new_object();

	if (!res)
		return NULL;
	json_object_object_add(res, "code", json_object_new_int(-1));
	json_object_object_add(res, "msg", json_object_new_string(msg));
	return res;
}

int ops_ttl(json_object *reqmsg, json_object **result, void *user_data)
{
	json_object *msg_obj;
	const char *params;
	char *params_copy = NULL;
	char *token, *save_ptr;
	char *apply_cmd = NULL;
	char *revert_cmd = NULL;
	char *p;
	int seconds = 0;
	int seen_sep = 0;
	int ret = -1;

	(void)user_data;
	*result = NULL;

	/* params must be a plain command string, see ops_insmod */
	if (!json_object_object_get_ex(reqmsg, "params", &msg_obj) ||
	    !json_object_is_type(msg_obj, json_type_string)) {
		*result = ttl_err_json("Invalid parameter");
		goto out;
	}

	params = json_object_get_string(msg_obj);
	if (!params) {
		*result = ttl_err_json("empty input");
		goto out;
	}

	params_copy = strdup(params);
	if (!params_copy) {
		*result = ttl_err_json("out of memory");
		goto out;
	}

	token = strtok_r(params_copy, " ", &save_ptr);
	if (!token) {
		*result = ttl_err_json("Invalid parameter");
		goto out;
	}

	if (strcmp(token, "list") == 0) {
		ret = ttl_list(result);
		goto out;
	}

	if (strcmp(token, "cancel") == 0) {
		char *end;
		long id_val;
		int id;
		char *id_str = strtok_r(NULL, " ", &save_ptr);

		if (!id_str || strtok_r(NULL, " ", &save_ptr)) {
			*result = ttl_err_json("usage: ttl cancel ID");
			goto out;
		}
		id_val = strtol(id_str, &end, 10);
		id = (int)id_val;
		if (*end != '\0' || id_val <= 0 || (long)id != id_val) {
			*result = ttl_err_json("invalid ttl id");
			goto out;
		}
		ret = ttl_cancel(id, result);
		goto out;
	}

	if (strcmp(token, "apply") != 0) {
		*result = ttl_err_json("unknown ttl subcommand");
		goto out;
	}

	token = strtok_r(NULL, " ", &save_ptr);
	if (!token) {
		*result = ttl_err_json(
			"usage: ttl apply SECONDS <module cmd> -- <revert cmd>");
		goto out;
	}
	{
		char *end;
		long val = strtol(token, &end, 10);

		seconds = (int)val;
		if (*end != '\0' || val <= 0 || (long)seconds != val) {
			*result = ttl_err_json("ttl seconds must be positive");
			goto out;
		}
	}

	/* collect apply tokens until "--", then the revert tokens */
	apply_cmd = calloc(1, TTL_CMD_MAX);
	revert_cmd = calloc(1, TTL_CMD_MAX);
	if (!apply_cmd || !revert_cmd) {
		*result = ttl_err_json("out of memory");
		goto out;
	}

	while ((token = strtok_r(NULL, " ", &save_ptr)) != NULL) {
		if (strcmp(token, "--") == 0) {
			seen_sep = 1;
			continue;
		}
		p = seen_sep ? revert_cmd : apply_cmd;
		if (strlen(p) + strlen(token) + 2 > TTL_CMD_MAX) {
			*result = ttl_err_json("ttl command too long");
			goto out;
		}
		if (p[0])
			strcat(p, " ");
		strcat(p, token);
	}

	if (apply_cmd[0] == '\0' || revert_cmd[0] == '\0') {
		*result = ttl_err_json(
			"usage: ttl apply SECONDS <module cmd> -- <revert cmd>");
		goto out;
	}

	pr_info("ttl: apply %ds [%s] revert [%s]", seconds, apply_cmd,
		revert_cmd);
	ret = ttl_apply(apply_cmd, revert_cmd, seconds, result);

out:
	free(params_copy);
	free(apply_cmd);
	free(revert_cmd);
	return (ret == 0 && *result) ? 0 : -1;
}

int ops_status(json_object *reqmsg, json_object **result, void *user_data)
{
	json_object *res_obj = json_object_new_object();
	time_t now;

	(void)reqmsg;
	(void)user_data;

	if (!res_obj)
		return -1;

	now = time(NULL);

	json_object_object_add(res_obj, "daemon", json_object_new_string("ok"));
	json_object_object_add(res_obj, "version",
			       json_object_new_string(CTFORGE_VERSION_STR));
	json_object_object_add(res_obj, "pid", json_object_new_int(getpid()));
	json_object_object_add(res_obj, "uptime_sec",
			       json_object_new_int64(
				       (int64_t)(now > ctforged_start_time ?
							 now - ctforged_start_time :
							 0)));
	if (ctforged_config.payload_dir)
		json_object_object_add(res_obj, "payload_dir",
				       json_object_new_string(
					       ctforged_config.payload_dir));
	if (ctforged_config.listen)
		json_object_object_add(res_obj, "listen",
				       json_object_new_string(
					       ctforged_config.listen));

	/* 已加载模块数：复用 lsmod 的快照构建（低频调用，构建后即释放）。
	 * 注意零模块时 payload_module_list_json 返回的是 {"msg":...} 对象
	 * 而非数组，直接 json_object_array_length 会类型混淆段错误 */
	json_object *mods = NULL;
	if (payload_module_list_json(&mods) == 0 && mods) {
		int cnt = json_object_is_type(mods, json_type_array)
				  ? (int)json_object_array_length(mods)
				  : 0;
		json_object_object_add(res_obj, "loaded_count",
				       json_object_new_int(cnt));
		json_object_put(mods);
	}

	if (check_ctforge_cmdline())
		json_object_object_add(res_obj, "kernel_ctforge",
				       json_object_new_boolean(1));
	else
		json_object_object_add(res_obj, "kernel_ctforge",
				       json_object_new_boolean(0));

	*result = res_obj;
	return 0;
}

int ops_events(json_object *reqmsg, json_object **result, void *user_data)
{
	return collector_status(result);
}

static int jsonrpc_register_flags(const char *method_name,
				  jsonrpc_method_fn fn, void *user_data,
				  int async)
{
	char *name;

	if (ctforged_method_count >= MAX_CTFORGED_METHODS)
		return -1;
	name = strdup(method_name);
	if (!name)
		return -1;
	method_table[ctforged_method_count].name = name;
	method_table[ctforged_method_count].fn = fn;
	method_table[ctforged_method_count].user_data = user_data;
	method_table[ctforged_method_count].async = async;
	ctforged_method_count++;
	return 0;
}

int jsonrpc_register(const char *method_name, jsonrpc_method_fn fn,
		     void *user_data)
{
	return jsonrpc_register_flags(method_name, fn, user_data, 0);
}

/* Async methods run ops that execute payload-module code under
 * module_op_lock (insmod/rmmod/mod/ttl-apply); the workpool keeps
 * them off the loop thread so the control plane stays responsive
 * while they run.
 */
int jsonrpc_register_async(const char *method_name, jsonrpc_method_fn fn,
			   void *user_data)
{
	return jsonrpc_register_flags(method_name, fn, user_data, 1);
}

int main(int argc, char **argv)
{
	int ret;

	/* 进程启动时刻：ops_status uptime_sec 数据源 */
	ctforged_start_time = time(NULL);

	if (argc > 1) {
		printf("ctforged %s - CTForge daemon\n", CTFORGE_VERSION);
		printf("\n");
		printf("This is a systemd service, not an interactive command:\n");
		printf("  systemctl start|stop|status ctforged\n");
		printf("  journalctl -u ctforged -f          # follow the daemon log\n");
		printf("\n");
		printf("Configuration: %s\n", CONFIG_PATH);
		printf("Client CLI:    ctforgectl (run \"ctforgectl\" for help)\n");
		return 0;
	}

	ctforged_uv_loop = uv_default_loop();
	pr_info("CTForge start, version: [%s]", CTFORGE_VERSION);

	pr_info("Reading config from [%s]", CONFIG_PATH);
	ret = ctforged_init_config(CONFIG_PATH, &ctforged_config);
	if (ret != 0) {
		pr_err("Failed to load config from %s ret=[%d]\n", CONFIG_PATH,
		       ret);
		return 1;
	}

	pr_info("Init signal handle");
	ret = ctforged_init_signal();
	if (ret != 0) {
		pr_err("Failed to set signal handle ret=[%d]\n", ret);
		return 1;
	}

	pr_info("Setting rlimit");
	ret = update_rlimit();
	if (ret != 0) {
		pr_err("Failed to set rlimit ret=[%d]\n", ret);
		return 1;
	}

	pr_info("Enable loging");
	ret = ctforged_log_init();
	if (ret != 0) {
		pr_err("Failed to init logging ret=[%d]\n", ret);
		return 1;
	}

	pr_info("Enable workpool");
	ret = threadpoll_init();
	if (ret != 0) {
		pr_err("Failed to init workpool ret=[%d]\n", ret);
		return 1;
	}

	pr_info("Enable event collector");
	ret = collector_start();
	if (ret != 0)
		pr_err("collector start failed (non-fatal) ret=[%d]", ret);
	register_cleanup(collector_stop, "collector_stop");

	pr_info("Enable ttl thread");
	ret = ttl_start();
	if (ret != 0)
		pr_err("ttl start failed (non-fatal) ret=[%d]", ret);
	register_cleanup(ttl_stop, "ttl_stop");

	pr_info("Start netlink thread");
	ret = netlink_thread_start();
	if (ret != 0)
		pr_err("netlink thread start failed (non-fatal) ret=[%d]",
		       ret);
	register_cleanup(netlink_thread_stop, "netlink_stop");

	pr_info("Start agent thread");
	ret = ctforged_agent_start();
	if (ret != 0)
		pr_err("agent thread start failed (non-fatal) ret=[%d]", ret);
	else
		register_cleanup(ctforged_agent_stop, "agent_stop");

	/* Cleanups run in reverse registration order, so the actual
	 * shutdown sequence is: clean_unix_socket -> workpool_cleanup
	 * -> async_response_drain -> netlink_stop -> ttl_stop ->
	 * collector_stop -> clean config. The workers are joined
	 * before the reply queue is drained (finishing workers may
	 * still post completions) and before the ttl thread is
	 * stopped (its dispatches share module_op_lock with them).
	 */
	register_cleanup(async_response_drain, "async_response_drain");
	register_cleanup(workpool_cleanup, "workpool_cleanup");

	pr_info("Workpool add payload_init");
	if (threadpool_add(workpool, (void (*)(void *))payload_init, NULL))
		pr_err("Failed to queue payload_init task");

	pr_info("Register ops method");
	ctforged_method_count = 0;
	jsonrpc_register_async("insmod", ops_insmod, NULL);
	jsonrpc_register("lsmod", ops_lsmod, NULL);
	jsonrpc_register_async("rmmod", ops_rmmod, NULL);
	jsonrpc_register_async("mod", ops_mod, NULL);
	jsonrpc_register("status", ops_status, NULL);
	jsonrpc_register("events", ops_events, NULL);
	jsonrpc_register_async("ttl", ops_ttl, NULL);
	jsonrpc_register("show", ops_show, NULL);

	pr_info("Starting server");
	if (start_uv_server(&ctforged_config) != 0)
		return 1;
	return 0;
}
