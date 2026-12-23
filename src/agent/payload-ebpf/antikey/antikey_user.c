#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <pwd.h>

#include "antikey_skel.h"

static struct antikey_kern *skel;
const char *antikey_help =
	"\nantikey help info:\n"
	"    antikey update USERNAME ACTION  # deny/allow user from reading/viewing keys\n"
	"    antikey dump                    # show policy\n"
	"    antikey log                     # show log\n"
	"\n"
	"ACTION: 0=allow, 1=deny\n";

uid_t get_uid_by_name(const char *username)
{
	const struct passwd *pw = getpwnam(username);

	if (!pw) {
		fprintf(stderr, "User '%s' not found\n", username);
		return (uid_t)-1;
	}
	return pw->pw_uid;
}

/*
 * Usage:
 *   antikey update <username> 1   -> block this user (add uid to blocked_uids)
 *   antikey update <username> 0   -> unblock this user (remove uid from blocked_uids)
 */
json_object *ctforge_antikey_update(int argc, char **argv)
{
	unsigned int uid;
	int action;
	char *endptr;
	int err;
	json_object *result = json_object_new_object();
	char jmsg[256];
	int map_fd;
	uint32_t key;

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	uid = get_uid_by_name(argv[2]);
	if (uid == (uid_t)-1) {
		snprintf(jmsg, sizeof(jmsg), "Invalid user %s", argv[2]);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * unblock action -- and atoi("1x") yields 1, so a
	 * typo'd action string would silently unblock the user
	 * and still report success.
	 */
	errno = 0;
	action = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0' ||
	    (action != 0 && action != 1)) {
		snprintf(jmsg, sizeof(jmsg),
			 "Invalid action %s, should be 0 or 1", argv[3]);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	key = uid;
	map_fd = skel->maps.blocked_uids.map_fd;
	if (map_fd < 0) {
		snprintf(jmsg, sizeof(jmsg), "Failed to get map fd");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}
	if (action == 1) {
		// Block user: insert UID into map with value 1
		uint32_t value = 1;

		err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
		if (err) {
			snprintf(jmsg, sizeof(jmsg),
				 "Failed to block UID %u: %s", uid,
				 strerror(errno));
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(result, "msg",
					       json_object_new_string(jmsg));
			return result;
		}
		snprintf(jmsg, sizeof(jmsg),
			 "uid %u is now blocked from key access", uid);
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}
	// Unblock user: delete UID from map
	err = bpf_map_delete_elem(map_fd, &key);
	if (err && errno != ENOENT) {
		snprintf(jmsg, sizeof(jmsg), "Failed to unblock UID %u: %s",
			 uid, strerror(errno));
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}
	snprintf(jmsg, sizeof(jmsg), "uid %u is now allow from key access",
		 uid);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg", json_object_new_string(jmsg));
	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(antikey_help));
	return result;
}

/*
 * Dump list of currently blocked UIDs.
 */
json_object *ctforge_antikey_dump(int argc, char **argv)
{
	int map_fd;
	__u32 key;
	const __u32 *prev_key = NULL;
	(void)argc;
	(void)argv;
	/* The map value is a u32: a narrower buffer would make the
	 * lookup syscall overwrite adjacent stack bytes.
	 */
	__u32 policy;
	int err;
	unsigned int num_elems = 0;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char jmsg[128];

	if (!result || !rules || !stats)
		goto err;

	map_fd = skel->maps.blocked_uids.map_fd;
	if (map_fd < 0) {
		snprintf(jmsg, sizeof(jmsg),
			 "Failed to get blocked_uids map fd");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	prev_key = NULL;
	while (1) {
		err = bpf_map_get_next_key(map_fd, prev_key, &key);
		if (err) {
			break;
		}
		if (!bpf_map_lookup_elem(map_fd, &key, &policy)) {
			char *policy_str = policy ? "deny" : "allow";
			json_object *entry = json_object_new_object();

			json_object_object_add(entry, "uid",
					       json_object_new_uint64(key));
			json_object_object_add(
				entry, "policy",
				json_object_new_string(policy_str));
			json_object_array_add(rules, entry);
			/* Count entries actually added, so rules_num
			 * always matches the rules array; a uid rule
			 * deleted between the walk and the lookup
			 * would otherwise be counted.
			 */
			num_elems++;
		}
		prev_key = &key;
	}

	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));
	if (num_elems == 0) {
		/* The array stays unattached in this branch: release it */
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

json_object *ctforge_antikey_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.antikey_log.map_fd;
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

json_object *ctforge_antikey_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(antikey_help));
	return result;
}

json_object *ctforge_antikey_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = antikey_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (antikey_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		antikey_kern__destroy(skel);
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
			"antikey eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_antikey_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		antikey_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("antikey unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("antikey not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char antikey_meta_json[] =
	"{\"desc\":\"SSH 私钥读取防护（按用户拒绝读密钥）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删密钥读取限制\",\"forms\":[{\"title\":\"密钥读取限制\",\"tokens\":[\"$user\",\"$act\"],\"vars\":[{\"k\":\"user\",\"label\":\"用户名\",\"type\":\"string\",\"req\":true,\"ph\":\"root\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"防护\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看策略与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时防护日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_antikey_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(antikey_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, antikey_meta_json, (int)len);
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
