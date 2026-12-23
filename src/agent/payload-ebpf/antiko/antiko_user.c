#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <json-c/json.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "antiko_skel.h"

static struct antiko_kern *skel;

const char *antiko_help =
	"\nantiko help info:\n"
	"    antiko update MODULE_NAME ACTION   # Block/unblock a module\n"
	"    antiko dump                        # Show blocked modules & stats\n"
	"    antiko log                        # Monitor live events\n"
	"\n"
	"ACTION: 0 = unblock, 1 = block\n"
	"Special module name 'all' blocks all module loading.\n"
	"\n"
	"Examples:\n"
	"    antiko update test.ko 1    # Block test.ko\n"
	"    antiko update all 1        # Block ALL modules\n"
	"    antiko update test.ko 0    # Unblock test.ko\n";

json_object *ctforge_antiko_update(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	const char *module_name;
	int action;
	char *endptr;
	int map_fd;
	char key[64] = { 0 };
	char msg[128];

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	module_name = argv[2];
	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * unblock action -- and atoi("1x") yields 1, so a
	 * typo'd action string would silently unblock the module
	 * and still report success. The 0/1 domain check below
	 * now only sees well-formed integers.
	 */
	errno = 0;
	action = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0') {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %s; must be 0 or 1\n", argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (strlen(module_name) == 0 ||
	    strlen(module_name) >= sizeof(key)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid module name (must be 1-63 chars): %s\n",
			 module_name);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (action < 0 || action > 1) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %d; must be 0 or 1\n", action);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	map_fd = skel->maps.blocked_modules.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to get blocked_modules map fd"));
		return result;
	}

	snprintf(key, sizeof(key), "%s", module_name);
	if (action == 1) {
		__u32 value = 1;

		if (bpf_map_update_elem(map_fd, &key, &value, BPF_ANY)) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to block module '%s': %s\n",
				 module_name, strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "Successfully blocked module: %s",
			 module_name);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (bpf_map_delete_elem(map_fd, &key)) {
		if (errno == ENOENT) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Module '%s' was not blocked", module_name);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to unblock module '%s': %s",
			 module_name, strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "Successfully unblocked module: %s",
		 module_name);
	json_object_object_add(result, "msg", json_object_new_string(msg));

	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(antiko_help));
	return result;
}

json_object *ctforge_antiko_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int map_fd = skel->maps.blocked_modules.map_fd;
	char key[64], next_key[64];
	__u32 value;
	int stats_fd;
	bool first = true;
	int ret;
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;

	if (map_fd < 0)
		goto err;
	memset(&key, 0, sizeof(key));
	while (true) {
		ret = bpf_map_get_next_key(map_fd, first ? NULL : &key,
					   &next_key);
		if (ret != 0)
			break;

		if (bpf_map_lookup_elem(map_fd, &next_key, &value) == 0) {
			json_object *entry = json_object_new_object();

			json_object_object_add(
				entry, "module",
				json_object_new_string((char *)next_key));
			json_object_object_add(
				entry, "action",
				json_object_new_string("BLOCKED"));
			json_object_array_add(rules, entry);
		}

		memcpy(&key, &next_key, sizeof(key));
		first = false;
	}
	json_object_object_add(result, "rules", rules);

	stats_fd = skel->maps.stats.map_fd;
	if (stats_fd >= 0) {
		__u64 count;

		if (bpf_map_lookup_elem(stats_fd, &(const __u32){ 0 },
					&count) == 0)
			json_object_object_add(stats, "attempts",
					       json_object_new_uint64(count));
		if (bpf_map_lookup_elem(stats_fd, &(const __u32){ 1 },
					&count) == 0)
			json_object_object_add(stats, "blocked",
					       json_object_new_uint64(count));
		if (bpf_map_lookup_elem(stats_fd, &(const __u32){ 2 },
					&count) == 0)
			json_object_object_add(stats, "allowed",
					       json_object_new_uint64(count));
	}
	json_object_object_add(result, "stats", stats);

	return result;
err:
	if (rules) {
		json_object_put(rules);
		rules = NULL;
	}
	if (stats) {
		json_object_put(stats);
		stats = NULL;
	}
	/*
	 * An error path must answer with code:-1 and a message; returning
	 * an empty NULL response leaves the client without any answer.
	 */
	if (!result)
		return NULL;
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "Failed to dump antiko state"));
	return result;
}

json_object *ctforge_antiko_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.antiko_log.map_fd;
	if (map_fd >= 0) {
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "logmap",
				       json_object_new_int(map_fd));
		json_object_object_add(result, "msg",
				       json_object_new_string("show log"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "logmap", json_object_new_int(map_fd));
	json_object_object_add(result, "msg",
			       json_object_new_string("map fd is not valid"));
	return result;
}

json_object *ctforge_antiko_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(antiko_help));
	return result;
}

json_object *ctforge_antiko_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = antiko_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (antiko_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		antiko_kern__destroy(skel);
		skel = NULL;
		return result;
	}

	for (key = 0; key < 3; key++)
		bpf_map_update_elem(skel->maps.stats.map_fd, &key, &zero,
				    BPF_ANY);

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(
		result, "msg",
		json_object_new_string(
			"antiko eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_antiko_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		antiko_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("antiko unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("antiko not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char antiko_meta_json[] =
	"{\"desc\":\"内核模块加载防护（封禁指定 .ko 或全部）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删封禁模块\",\"forms\":[{\"title\":\"封禁策略\",\"tokens\":[\"$target\",\"$act\"],\"vars\":[{\"k\":\"target\",\"label\":\"模块名\",\"type\":\"string\",\"req\":true,\"ph\":\"如 test.ko，或 all 封禁全部\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}],\"policy\":{\"list\":\"rules\",\"row\":{\"module\":\"target\"},\"fix\":{\"act\":\"0\"}}},{\"name\":\"dump\",\"desc\":\"查看封禁列表与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时防护日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_antiko_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(antiko_meta_json) - 1;

	(void)argc;
	(void)argv;
	if (!result)
		return NULL;
	tok = json_tokener_new();
	if (!tok) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string("meta: tokener oom"));
		return result;
	}
	meta = json_tokener_parse_ex(tok, antiko_meta_json, (int)len);
	if (!meta || json_tokener_get_error(tok) != json_tokener_success) {
		if (meta)
			json_object_put(meta);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string("meta: bad json"));
		json_tokener_free(tok);
		return result;
	}
	json_tokener_free(tok);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "meta", meta);
	return result;
}
/* ==== META-END ==== */
