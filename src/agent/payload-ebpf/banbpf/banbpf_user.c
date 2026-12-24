#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <inttypes.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "banbpf_skel.h"

static struct banbpf_kern *skel;

#define SPECIAL_KEY_ALL 0xFFFF

static const char *banbpf_help =
	"\nbanbpf help info:\n"
	"    banbpf update ban [type|all]     # ban specific type or all type\n"
	"    banbpf update unban [type|all]   # unban specific type or all type\n"
	"    banbpf dump                      # list currently banned types\n"
	"    banbpf log                       # show log\n"
	"\n"
	"Examples:\n"
	"    banbpf update ban 2        # Ban program type 2\n"
	"    banbpf update ban all      # Ban all program types\n"
	"    banbpf update unban 2      # Unban program type 2\n"
	"    banbpf update unban all    # Unban all program types\n";

json_object *ctforge_banbpf_update(int argc, char **argv)
{
	int map_fd, err;
	uint32_t key;
	uint32_t value = 1;
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;
	if (argc != 4)
		goto usage;

	map_fd = skel->maps.banned_prog_types.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get config map");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	// Check if the third argument is an action
	if ((strcmp(argv[2], "ban") == 0)) {
		const char *type_str = argv[3];

		if (strcmp(type_str, "all") == 0) {
			key = SPECIAL_KEY_ALL;
		} else {
			char *endptr;
			unsigned long type = strtoul(type_str, &endptr, 0);

			/* endptr == type_str rejects the empty string: it
			 * would fold to 0 and, on ban, silently install a
			 * dead rule for program type 0 while still
			 * reporting success.
			 */
			if (endptr == type_str || *endptr != '\0' ||
			    type > UINT32_MAX) {
				json_object_object_add(result, "code",
						       json_object_new_int(-1));
				snprintf(msg, sizeof(msg),
					 "invalid program type: %s\n",
					 type_str);
				json_object_object_add(
					result, "msg",
					json_object_new_string(msg));
				return result;
			}
			key = (uint32_t)type;
		}
		err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "failed to update with %s(%u): %s", type_str,
				 key, strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		if (key == SPECIAL_KEY_ALL) {
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg),
				 "banned all eBPF program types");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "banned eBPF program type %u", key);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;

	} else if (strcmp(argv[2], "unban") == 0) {
		const char *type_str = argv[3];

		if (strcmp(type_str, "all") == 0) {
			// unban all
			key = SPECIAL_KEY_ALL;
		} else {
			char *endptr;
			unsigned long type = strtoul(type_str, &endptr, 0);

			/* endptr == type_str rejects the empty string: it
			 * would fold to 0 and, on ban, silently install a
			 * dead rule for program type 0 while still
			 * reporting success.
			 */
			if (endptr == type_str || *endptr != '\0' ||
			    type > UINT32_MAX) {
				json_object_object_add(result, "code",
						       json_object_new_int(-1));
				snprintf(msg, sizeof(msg),
					 "invalid program type: %s\n",
					 type_str);
				json_object_object_add(
					result, "msg",
					json_object_new_string(msg));
				return result;
			}
			key = (uint32_t)type;
			// unban specific type
		}
		err = bpf_map_delete_elem(map_fd, &key);
		if (err) {
			if (errno == ENOENT) {
				json_object_object_add(result, "code",
						       json_object_new_int(0));
				snprintf(msg, sizeof(msg),
					 "program type %u was not banned", key);
				json_object_object_add(
					result, "msg",
					json_object_new_string(msg));
				return result;
			}
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to unban program type %u error: %s",
				 key, strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		if (key == SPECIAL_KEY_ALL) {
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg),
				 "unbanned all eBPF program types");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "unbanned eBPF program type %u",
			 key);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(-1));
	snprintf(msg, sizeof(msg), "invalid parameter %s", argv[2]);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(banbpf_help));
	return result;
}

json_object *ctforge_banbpf_dump(int argc, char **argv)
{
	int map_fd;
	uint32_t key = 0, next_key;
	uint32_t value;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	unsigned int num_elems = 0;
	(void)argc;
	(void)argv;

	map_fd = skel->maps.banned_prog_types.map_fd;
	if (map_fd < 0) {
		char msg[216];
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	while (bpf_map_get_next_key(map_fd, &key, &next_key) == 0) {
		if (bpf_map_lookup_elem(map_fd, &next_key, &value) == 0) {
			if (next_key == SPECIAL_KEY_ALL) {
				json_object *entry = json_object_new_object();

				json_object_object_add(
					entry, "global",
					json_object_new_string(
						"ban all program types"));
				json_object_object_add(
					entry, "action",
					json_object_new_uint64(value));
				json_object_array_add(rules, entry);
			} else {
				json_object *entry = json_object_new_object();

				json_object_object_add(
					entry, "type",
					json_object_new_uint64(next_key));
				json_object_object_add(
					entry, "action",
					json_object_new_uint64(value));
				json_object_array_add(rules, entry);
			}
			num_elems++;
		}
		key = next_key;
	}
	json_object_object_add(result, "rules", rules);
	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));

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

	json_object_object_add(result, "stats", stats);
	return result;
}

json_object *ctforge_banbpf_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.banbpf_log.map_fd;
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

json_object *ctforge_banbpf_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(banbpf_help));
	return result;
}

json_object *ctforge_banbpf_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = banbpf_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (banbpf_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		banbpf_kern__destroy(skel);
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
			"banbpf eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_banbpf_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		banbpf_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("banbpf unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("banbpf not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char banbpf_meta_json[] =
	"{\"desc\":\"eBPF 程序加载封禁（按程序类型）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"封禁/解封程序类型\",\"forms\":[{\"title\":\"封禁类型\",\"tokens\":[\"ban\",\"$type\"],\"vars\":[{\"k\":\"type\",\"label\":\"程序类型号\",\"type\":\"string\",\"req\":true,\"ph\":\"如 2，或 all\"}]},{\"title\":\"解封类型\",\"tokens\":[\"unban\",\"$type\"],\"vars\":[{\"k\":\"type\",\"label\":\"程序类型号\",\"type\":\"string\",\"req\":true,\"ph\":\"如 2，或 all\"}]}],\"policy\":{\"list\":\"rules\",\"row\":{\"type\":\"type\"},\"form\":1}},{\"name\":\"dump\",\"desc\":\"查看封禁类型与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时封禁日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_banbpf_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(banbpf_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, banbpf_meta_json, (int)len);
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
