#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdarg.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "banlinksuid_skel.h"

static struct banlinksuid_kern *skel;
static const char *banlinksuid_help =
	"\nbanlinksuid help:\n"
	"  banlinksuid update ACTION      # Enable/disable global protection\n"
	"  banlinksuid dump               # Show current configuration\n"
	"  banlinksuid log                # Show log info\n"
	"  banlinksuid help               # Show help message\n"
	"\n"
	"ACTION: 0=disable, 1=enable\n";

/**
 * Process update command for global settings
 * @param argc Argument count
 * @param argv Argument array
 * @return 0 on success, -1 on failure
 */
json_object *ctforge_banlinksuid_update(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	char msg[128];
	int ret;

	if (!result)
		return NULL;
	if (argc != 3)
		goto usage;

	int action;
	char *endptr;

	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * disable action -- and atoi("1x") yields 1, so a
	 * typo'd action string would silently disable the
	 * protection and still report success.
	 */
	errno = 0;
	action = (int)strtol(argv[2], &endptr, 10);
	if (errno || endptr == argv[2] || *endptr != '\0' ||
	    (action != 0 && action != 1)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %s, should be 0 or 1", argv[2]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	__u32 key = 0;
	__u32 value = action;

	ret = bpf_map_update_elem(skel->maps.config_map.map_fd, &key,
				  &value, BPF_ANY);
	if (ret) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "fail to set banlinksuid config: %s",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "banlinksuid status %s",
		 action ? "enabled" : "disabled");
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(banlinksuid_help));
	return result;
}

/**
 * Dump current configuration state
 * @param argc Argument count
 * @param argv Argument array
 * @return Allocated string with dump information, NULL on failure
 */
json_object *ctforge_banlinksuid_dump(int argc, char **argv)
{
	__u32 key = 0;
	__u32 value;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char jmsg[128];
	int lookup_result;
	char *policy;
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;

	// Check if global configuration is enabled
	lookup_result = bpf_map_lookup_elem(skel->maps.config_map.map_fd,
					    &key, &value);
	if (lookup_result < 0) {
		snprintf(jmsg, sizeof(jmsg), "Failed to get policy ret=%d",
			 lookup_result);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	policy = (lookup_result == 0 && value != 0) ? "Enabled" : "Disabled";
	json_object_object_add(result, "config",
			       json_object_new_string(policy));

	stats_mapfd = skel->maps.stats.map_fd;
	if (stats_mapfd >= 0) {
		__u64 count;
		__u32 stat_key;

		stat_key = 0; /* ATTEMPT */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "attempts",
					       json_object_new_uint64(count));
		}

		stat_key = 1; /* BLOCK */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "blocked",
					       json_object_new_uint64(count));
		}

		stat_key = 2; /* ALLOW */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "allowed",
					       json_object_new_uint64(count));
		}
	}
	json_object_object_add(result, "rules", rules);
	json_object_object_add(result, "stats", stats);
	return result;
err:
	if (rules) {
		json_object_put(rules);
		rules = NULL;
	}
	if (result) {
		json_object_put(result);
		result = NULL;
	}
	if (stats) {
		json_object_put(stats);
		stats = NULL;
	}
	return NULL;
}

json_object *ctforge_banlinksuid_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.banlinksuid_log.map_fd;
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

json_object *ctforge_banlinksuid_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(banlinksuid_help));
	return result;
}

json_object *ctforge_banlinksuid_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = banlinksuid_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (banlinksuid_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		banlinksuid_kern__destroy(skel);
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
			"banlinksuid eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_banlinksuid_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		banlinksuid_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("banlinksuid unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(
		result, "msg",
		json_object_new_string("banlinksuid not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char banlinksuid_meta_json[] =
	"{\"desc\":\"suid 硬链接创建封禁\",\"cmds\":[{\"name\":\"update\",\"desc\":\"启停防护\",\"forms\":[{\"title\":\"防护开关\",\"tokens\":[\"$act\"],\"vars\":[{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"启用\"},{\"v\":\"0\",\"l\":\"停用\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看当前配置\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时防护日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_banlinksuid_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(banlinksuid_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, banlinksuid_meta_json, (int)len);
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
