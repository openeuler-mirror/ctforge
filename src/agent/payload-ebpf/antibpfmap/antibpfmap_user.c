#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/types.h>
#include <linux/types.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "antibpfmap_skel.h"

#define PID_ALL 0xFFFFFFFFU
#define MAP_ID_ANY 0U
#define POLICY_DENY 1U
#define POLICY_ALLOW 2U

struct antibpfmap_key {
	__u32 pid;
	__u32 map_id;
};

static struct antibpfmap_kern *skel;
static const char *antibpfmap_help =
	"\nantibpfmap help:\n"
	"  antibpfmap update <PID|all> <MAP_ID|any> <ACTION|del>\n"
	"      ACTION: 1=deny, 2=allow, del=remove rule\n"
	"  antibpfmap dump                              # show config rules\n"
	"  antibpfmap log                               # show log info\n"
	"\n"
	"Rule precedence (most specific wins):\n"
	"  (pid, map_id) > (pid, any) > (all, map_id) > (all, any)\n"
	"  'all any deny' blocks every map for everyone without a\n"
	"  more specific allow -- including maps created later.\n"
	"  WARNING: 'all any deny' without allowing the ctforged pid\n"
	"  blocks the daemon's own map access too.\n";

static int parse_pid(const char *arg, __u32 *pid)
{
	if (strcmp(arg, "all") == 0) {
		*pid = PID_ALL;
		return 0;
	}

	char *end;
	unsigned long val = strtoul(arg, &end, 10);

	/* end == arg rejects the empty string: it would fold
	 * to 0 and silently install a rule for pid 0.
	 */
	if (end == arg || *end != '\0' || val > 0xFFFFFFFFUL) {
		fprintf(stderr, "Invalid PID: '%s' (use number or 'all')\n",
			arg);
		return -1;
	}
	*pid = (__u32)val;
	return 0;
}

static int parse_map_id(const char *arg, __u32 *map_id)
{
	if (strcmp(arg, "any") == 0) {
		*map_id = MAP_ID_ANY;
		return 0;
	}

	char *end;
	unsigned long val = strtoul(arg, &end, 0);

	/* end == arg rejects the empty string: it would fold
	 * to 0 -- MAP_ID_ANY, the any-wildcard -- and
	 * silently install a rule covering every map for
	 * the pid.
	 */
	if (end == arg || *end != '\0' || val > 0xFFFFFFFFUL) {
		fprintf(stderr,
			"Invalid MAP_ID: '%s' (use number or 'any')\n", arg);
		return -1;
	}
	*map_id = (__u32)val;
	return 0;
}

static const char *policy_str(__u32 policy)
{
	switch (policy) {
	case POLICY_DENY:
		return "deny";
	case POLICY_ALLOW:
		return "allow";
	default:
		return "unknown";
	}
}

json_object *ctforge_antibpfmap_update(int argc, char **argv)
{
	__u32 pid, map_id;
	__u32 policy;
	struct antibpfmap_key key;
	int err;
	json_object *result = json_object_new_object();
	char msg[128];
	int map_fd;

	if (!result)
		return NULL;

	if (argc != 5)
		goto usage;

	if (parse_pid(argv[2], &pid) < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid pid %s", argv[2]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (parse_map_id(argv[3], &map_id) < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid map id %s", argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (strcmp(argv[4], "del") == 0) {
		policy = 0;
	} else {
		char *end;
		unsigned long val = strtoul(argv[4], &end, 0);

		if (*end != '\0' ||
		    (val != POLICY_DENY && val != POLICY_ALLOW)) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid policy '%s' (1=deny, 2=allow, del)",
				 argv[4]);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		policy = (__u32)val;
	}

	map_fd = skel->maps.antibpfmap.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get antibpfmap fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	key.pid = pid;
	key.map_id = map_id;

	if (policy == 0) {
		/* Delete entry to revert to the next matching rule or
		 * the default allow
		 */
		err = bpf_map_delete_elem(map_fd, &key);
		if (err && errno != ENOENT) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Remove rule failed! ret=%d",
				 err);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "Removed rule: PID=%s, map_id=%s",
			 (pid == PID_ALL) ? "all" : argv[2],
			 (map_id == MAP_ID_ANY) ? "any" : argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	err = bpf_map_update_elem(map_fd, &key, &policy, BPF_ANY);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "update rule failed! ret=%d", err);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg),
		 "update rule: PID=%s, map_id=%s set %s",
		 (pid == PID_ALL) ? "all" : argv[2],
		 (map_id == MAP_ID_ANY) ? "any" : argv[3],
		 policy_str(policy));
	json_object_object_add(result, "msg",
			       json_object_new_string(msg));
	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(antibpfmap_help));
	return result;
}

/*
 * Dump all rules in antibpfmap for debugging
 */
json_object *ctforge_antibpfmap_dump(int argc, char **argv)
{
	int map_fd;
	struct antibpfmap_key key, *prev_key = NULL;
	__u32 policy;
	int err;
	unsigned int num_elems = 0;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char jmsg[128];
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;

	map_fd = skel->maps.antibpfmap.map_fd;
	if (map_fd < 0) {
		snprintf(jmsg, sizeof(jmsg), "Failed to get rules map fd");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	memset(&key, 0, sizeof(key));
	prev_key = NULL;
	while (1) {
		err = bpf_map_get_next_key(map_fd, prev_key, &key);
		if (err) {
			break;
		}
		if (!bpf_map_lookup_elem(map_fd, &key, &policy)) {
			if (key.pid == PID_ALL) {
				json_object *entry = json_object_new_object();

				json_object_object_add(
					entry, "pid",
					json_object_new_string("all"));
				json_object_object_add(
					entry, "map_id",
					key.map_id == MAP_ID_ANY ?
						json_object_new_string(
							"any") :
						json_object_new_uint64(
							key.map_id));
				json_object_object_add(
					entry, "policy",
					json_object_new_string(
						policy_str(policy)));
				json_object_array_add(rules, entry);
			} else {
				json_object *entry = json_object_new_object();

				json_object_object_add(
					entry, "pid",
					json_object_new_uint64(key.pid));
				json_object_object_add(
					entry, "map_id",
					key.map_id == MAP_ID_ANY ?
						json_object_new_string(
							"any") :
						json_object_new_uint64(
							key.map_id));
				json_object_object_add(
					entry, "policy",
					json_object_new_string(
						policy_str(policy)));
				json_object_array_add(rules, entry);
			}
			num_elems++;
		}
		prev_key = &key;
	}

	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));
	if (num_elems == 0) {
		json_object_put(rules);
		json_object_object_add(result, "rules",
				       json_object_new_string("no rules"));
	} else {
		json_object_object_add(result, "rules", rules);
	}

	stats_mapfd = skel->maps.stats.map_fd;
	if (stats_mapfd >= 0) {
		__u64 count;
		__u32 stat_key;

		stat_key = 0; /* ATTEMPT: map fd opens seen */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "attempts",
					       json_object_new_uint64(count));
		}

		stat_key = 1; /* BLOCK: map fd opens denied */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "blocked",
					       json_object_new_uint64(count));
		}

		stat_key = 2; /* ALLOW: map fd opens allowed */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "allowed",
					       json_object_new_uint64(count));
		}
	}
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

json_object *ctforge_antibpfmap_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.antibpfmap_log.map_fd;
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

json_object *ctforge_antibpfmap_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(antibpfmap_help));

	return result;
}

json_object *ctforge_antibpfmap_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = antibpfmap_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (antibpfmap_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		antibpfmap_kern__destroy(skel);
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
			"antibpfmap eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_antibpfmap_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		antibpfmap_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("antibpfmap unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("antibpfmap not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char antibpfmap_meta_json[] =
	"{\"desc\":\"eBPF map 访问管控（按 PID × map id 策略）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删 map 访问策略\",\"forms\":[{\"title\":\"map 访问策略\",\"tokens\":[\"$pid\",\"$map\",\"$pol\"],\"vars\":[{\"k\":\"pid\",\"label\":\"PID\",\"type\":\"string\",\"req\":true,\"ph\":\"数字或 all\"},{\"k\":\"map\",\"label\":\"Map ID\",\"type\":\"string\",\"req\":true,\"ph\":\"数字或 any\"},{\"k\":\"pol\",\"label\":\"策略\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"拒绝\"},{\"v\":\"2\",\"l\":\"放行\"},{\"v\":\"del\",\"l\":\"删除规则\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看策略与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时管控日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_antibpfmap_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(antibpfmap_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, antibpfmap_meta_json, (int)len);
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
