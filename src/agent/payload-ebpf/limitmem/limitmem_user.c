#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "limitmem_skel.h"

static struct limitmem_kern *skel;
const char *limitmem_help =
	"\nlimitmem help info:\n"
	"    limitmem update UID QUOTA_PAGES   # set memory allocation limit\n"
	"    limitmem dump                     # show all policy\n"
	"    limitmem log                      # show events\n"
	"\n"
	"QUOTA_PAGES: memory allocation limit in pages (4KB each).\n"
	"Only UIDs >= 1000 are limited; a UID's page counter is reset\n"
	"after 10s without allocations. A UID first seen allocating gets\n"
	"a default quota of 100000 pages (400 MB).\n";

// Structure for user memory limits
struct user_mem_key {
	unsigned int uid;
};

struct user_mem_value {
	unsigned long long last_update;
	unsigned long long allocated_pages;
	unsigned long long quota_pages;
};

/*
 * Keep in sync with UID_THRESHOLD in limitmem_kern.c: the kernel skips
 * quota enforcement for UIDs below it, so such a rule can never take
 * effect and is rejected at update time.
 */
#define UID_THRESHOLD 1000

json_object *ctforge_limitmem_update(int argc, char **argv)
{
	const char *uid_str;
	const char *quota_str;
	char *endp;
	unsigned long uid_val;
	long long quota;
	int err;
	int map_fd;
	json_object *result = json_object_new_object();
	char msg[128];

	struct user_mem_key key;
	struct user_mem_value value;

	if (argc != 4)
		goto usage;

	uid_str = argv[2];
	quota_str = argv[3];

	/*
	 * Strict numeric parsing: atoi()/atoll() silently map garbage
	 * to 0 (which would create a rule for uid 0) and map negative
	 * values to huge unsigned quota values.
	 */
	errno = 0;
	uid_val = strtoul(uid_str, &endp, 10);
	if (*uid_str == '\0' || *endp != '\0' || errno == ERANGE ||
	    uid_val >= (1UL << 32)) {
		snprintf(msg, sizeof(msg), "Invalid UID: %s", uid_str);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (uid_val < UID_THRESHOLD) {
		snprintf(msg, sizeof(msg),
			 "UID %lu below %d is never enforced by the kernel",
			 uid_val, UID_THRESHOLD);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	errno = 0;
	quota = strtoll(quota_str, &endp, 10);
	if (*quota_str == '\0' || *endp != '\0' || errno == ERANGE ||
	    quota < 0) {
		snprintf(msg, sizeof(msg),
			 "Invalid quota %s, must be 0 or a positive page count",
			 quota_str);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	key.uid = (unsigned int)uid_val;

	map_fd = skel->maps.user_memory_limits.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	/* Quota 0 removes the custom rule: the meta form placeholder
	 * promises "0 removes the limit" and the policy fix action
	 * sends pages=0, but the update only ever wrote entries --
	 * the remove path did not exist. The kernel falls back to
	 * its default quota for UIDs it first sees allocating.
	 */
	if (quota == 0) {
		err = bpf_map_delete_elem(map_fd, &key);
		if (err && errno == ENOENT) {
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg),
				 "no custom quota for UID %u", key.uid);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "fail to remove ret=%d",
				 err);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "removed custom quota for UID %u,"
			 " default quota applies",
			 key.uid);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	value.last_update = 0; // Will be set by kernel
	value.allocated_pages = 0; // Will be tracked by kernel
	value.quota_pages = (unsigned long long)quota;

	printf("Setting memory quota for UID %u to %llu pages, map fd=%d\n",
	       key.uid, value.quota_pages, map_fd);

	err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "fail to update ret=%d", err);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "set memory quota for UID %u: %llu pages",
		 key.uid, value.quota_pages);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(limitmem_help));
	return result;
}

json_object *ctforge_limitmem_dump(int argc, char **argv)
{
	int user_memory_mapfd;
	struct user_mem_key *key = NULL, *prev_key = NULL;
	struct user_mem_value *value = NULL;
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

	key = malloc(sizeof(struct user_mem_key));
	value = malloc(sizeof(struct user_mem_value));
	if (!key || !value)
		goto err;

	user_memory_mapfd = skel->maps.user_memory_limits.map_fd;
	if (user_memory_mapfd < 0) {
		free(key);
		free(value);
		snprintf(jmsg, sizeof(jmsg), "Failed to get map fd");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	prev_key = NULL;

	while (1) {
		err = bpf_map_get_next_key(user_memory_mapfd, prev_key, key);
		if (err) {
			break;
		}
		if (!bpf_map_lookup_elem(user_memory_mapfd, key, value)) {
			json_object *entry = json_object_new_object();

			json_object_object_add(
				entry, "uid", json_object_new_uint64(key->uid));
			json_object_object_add(
				entry, "quota",
				json_object_new_uint64(value->quota_pages));
			json_object_object_add(
				entry, "allocated",
				json_object_new_uint64(value->allocated_pages));
			json_object_array_add(rules, entry);
			/* Count only entries actually added to the array,
			 * otherwise rules_num can exceed its length when a
			 * concurrent removal makes the lookup fail.
			 */
			num_elems++;
		}

		prev_key = key;
	}
	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));
	if (num_elems == 0) {
		json_object_object_add(result, "rules",
				       json_object_new_string("no rules"));
		json_object_put(rules);
	} else {
		json_object_object_add(result, "rules", rules);
	}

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

		stat_key = 3; /* DROPPED */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "dropped",
					       json_object_new_uint64(count));
		}
	}
	json_object_object_add(result, "stats", stats);
	free(key);
	free(value);
	return result;
err:
	free(key);
	free(value);
	if (rules) {
		json_object_put(rules);
		rules = NULL;
	}
	if (stats) {
		json_object_put(stats);
		stats = NULL;
	}
	if (result) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "dump failed: out of memory"));
	}
	return result;
}

json_object *ctforge_limitmem_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.limitmem_log.map_fd;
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

json_object *ctforge_limitmem_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(limitmem_help));
	return result;
}

json_object *ctforge_limitmem_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = limitmem_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (limitmem_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		limitmem_kern__destroy(skel);
		skel = NULL;
		return result;
	}

	/* Zero all four stat slots (ATTEMPT..DROPPED) */
	for (key = 0; key < 4; key++)
		bpf_map_update_elem(skel->maps.stats.map_fd, &key, &zero,
				    BPF_ANY);

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(
		result, "msg",
		json_object_new_string(
			"limitmem eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_limitmem_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		limitmem_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("limitmem unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("limitmem not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char limitmem_meta_json[] =
	"{\"desc\":\"内存配额（按 UID 限制内存分配）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"设置配额\",\"forms\":[{\"title\":\"内存配额\",\"tokens\":[\"$uid\",\"$pages\"],\"vars\":[{\"k\":\"uid\",\"label\":\"UID\",\"type\":\"int\",\"req\":true,\"ph\":\"1000（>=1000 生效）\"},{\"k\":\"pages\",\"label\":\"配额（页，4KB/页）\",\"type\":\"int\",\"req\":true,\"ph\":\"0 取消限制\"}]}],\"policy\":{\"list\":\"rules\",\"row\":{\"uid\":\"uid\"},\"fix\":{\"pages\":\"0\"}}},{\"name\":\"dump\",\"desc\":\"查看配额与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时配额日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_limitmem_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(limitmem_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, limitmem_meta_json, (int)len);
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
