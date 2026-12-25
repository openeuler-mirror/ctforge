#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "forkbomb_skel.h"

/* Match the default in forkbomb_kern.c */
#define DEFAULT_RATE_LIMIT 100

static struct forkbomb_kern *skel;
static const char *forkbomb_help =
	"\nforkbomb help info:\n"
	"    forkbomb update N  # set fork rate limit to N forks/second (per UID)\n"
	"    forkbomb update 0  # disarm the limiter (unlimited forks)\n"
	"    forkbomb dump      # show current protection status\n"
	"    forkbomb log       # stream kernel trace events (e.g., blocked forks)\n"
	"    note: thread creation counts toward the same per-UID budget\n";

json_object *ctforge_forkbomb_update(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;
	if (argc != 3)
		goto usage;

	/* Empty strings are not a rate: strtol("") returns 0,
	 * which is the documented DISARM value -- a crafted empty
	 * argument would silently disarm the fork rate limiter
	 * and still report success. Reject the empty parse first.
	 */
	char *endptr;
	long rate = strtol(argv[2], &endptr, 10);

	if (endptr == argv[2] || *endptr != '\0' ||
	    rate < 0 || rate > 1000000) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid rate limit: must be an integer in [0, 1000000]");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	__u32 key = 0;
	__u32 value = (__u32)rate;

	int err = bpf_map_update_elem(skel->maps.config_map.map_fd, &key,
				       &value, 0);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "%s Failed to update map!",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	if (value == 0)
		snprintf(msg, sizeof(msg), "fork rate limiter disarmed (unlimited)");
	else
		snprintf(msg, sizeof(msg), "rate limit updated to %u forks/second",
			 value);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(forkbomb_help));
	return result;
}

json_object *ctforge_forkbomb_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char jmsg[128];
	int err;
	(void)argc;
	(void)argv;

	__u32 key = 0;
	__u32 rate_limit = 0;

	err = bpf_map_lookup_elem(skel->maps.config_map.map_fd, &key,
				  &rate_limit);
	if (err) {
		snprintf(jmsg, sizeof(jmsg), "failed to read config_map: %s",
			 strerror(-err));
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(stats);
		return result;
	}

	if (rate_limit == 0) {
		snprintf(jmsg, sizeof(jmsg),
			 "forkbomb unlimited (limiter disarmed)");
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(stats);
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(jmsg, sizeof(jmsg), "forkbomb limit to %u", rate_limit);
	json_object_object_add(result, "msg", json_object_new_string(jmsg));

	stats_mapfd = skel->maps.stats.map_fd;
	if (stats_mapfd >= 0) {
		__u64 count;
		__u32 stat_key;

		stat_key = 0; /* ATTEMPT: task allocations seen while armed */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "attempts",
					       json_object_new_uint64(count));
		}

		stat_key = 1; /* BLOCK: forks denied */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "blocked",
					       json_object_new_uint64(count));
		}

		stat_key = 2; /* ALLOW: forks passed */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "allowed",
					       json_object_new_uint64(count));
		}
	}
	json_object_object_add(result, "stats", stats);
	return result;
}

json_object *ctforge_forkbomb_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.forkbomb_log.map_fd;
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

json_object *ctforge_forkbomb_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(forkbomb_help));
	return result;
}

json_object *ctforge_forkbomb_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	struct rlimit rl = { .rlim_cur = RLIM_INFINITY,
			     .rlim_max = RLIM_INFINITY };
	int err;
	char jmsg[128];
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	if (setrlimit(RLIMIT_MEMLOCK, &rl))
		fprintf(stderr, "Warning: failed to raise RLIMIT_MEMLOCK\n");

	skel = forkbomb_kern__open_and_load();
	if (!skel) {
		snprintf(jmsg, sizeof(jmsg),
			 "Failed to open and load BPF skeleton");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	/* Initialize config_map with the default rate limit, before
	 * attach: the module loads armed, with no unprotected window.
	 */
	__u32 key = 0;
	__u32 default_rate = DEFAULT_RATE_LIMIT;

	err = bpf_map_update_elem(skel->maps.config_map.map_fd, &key,
				  &default_rate, 0);
	if (err) {
		snprintf(jmsg, sizeof(jmsg),
			 "failed to initialize config_map: %s", strerror(-err));
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	err = forkbomb_kern__attach(skel);
	if (err) {
		forkbomb_kern__destroy(skel);
		skel = NULL;
		snprintf(jmsg, sizeof(jmsg), "Failed to attach BPF program: %d",
			 err);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	snprintf(jmsg, sizeof(jmsg), "forkbomb protection activated, rate: %u",
		 default_rate);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg", json_object_new_string(jmsg));
	return result;
}

json_object *ctforge_forkbomb_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		forkbomb_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("forkbomb unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("forkbomb not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char forkbomb_meta_json[] =
	"{\"desc\":\"fork 炸弹防护（每 UID fork 速率限制）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"调整速率上限\",\"forms\":[{\"title\":\"速率上限\",\"tokens\":[\"$rate\"],\"vars\":[{\"k\":\"rate\",\"label\":\"forks/秒（每 UID）\",\"type\":\"int\",\"req\":true,\"ph\":\"0 关闭限制\"}]}]},{\"name\":\"dump\",\"desc\":\"查看当前状态\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时防护日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_forkbomb_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(forkbomb_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, forkbomb_meta_json, (int)len);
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
