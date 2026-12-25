#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <json-c/json.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "bannetlisten_skel.h"

static struct bannetlisten_kern *skel;
const char *bannetlisten_help =
	"\nbannetlisten help info:\n"
	"    bannetlisten update PORT ACTION  # add/update port protection\n"
	"    bannetlisten dump                # dump all protected ports\n"
	"    bannetlisten log                # log  protection events\n"
	"\n"
	"ACTION: 0=unprotected, 1=protected\n";

json_object *ctforge_bannetlisten_update(int argc, char **argv)
{
	/* update PORT action */
	/* action: 0=unprotected, 1=protected */
	int port;
	int action;
	int err;
	int map_fd;
	char *endptr;
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	/* strtol with full-string validation: atoi("12x")
	 * would silently yield 12 and protect the wrong port,
	 * and atoi overflow is undefined. The 1-65535 range
	 * check below now only sees well-formed integers.
	 */
	errno = 0;
	port = (int)strtol(argv[2], &endptr, 10);
	if (errno || endptr == argv[2] || *endptr != '\0') {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid port number: %s", argv[2]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	/* strtol with full-string validation: atoi("abc")
	 * would silently yield 0 -- the unprotected action --
	 * and atoi("1x") yields 1, so a typod action string
	 * would silently unprotect the port and still report
	 * success. The 0/1 domain check below now only sees
	 * well-formed integers.
	 */
	errno = 0;
	action = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0') {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %s, should be 0 or 1", argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (port <= 0 || port > 65535) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid port number: %d", port);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (action < 0 || action > 1) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %d, should be 0 or 1", action);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	__u16 key = (__u16)port;

	map_fd = skel->maps.protected_ports.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	/* Action 1 installs the rule. Action 0 REMOVES it: the
	 * policy fix action sends act=0, but the update only ever
	 * wrote value 0 -- dump still listed the entry, so the
	 * delete button left a zombie protected=0 row forever and
	 * the map only ever grew. The hook blocks only on value 1,
	 * so deleting the entry is the exact remove semantics.
	 */
	if (action == 1) {
		__u32 value = 1;

		err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to update map! [%s]",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "Successfully protected TCP port: %d", key);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	err = bpf_map_delete_elem(map_fd, &key);
	if (err && errno == ENOENT) {
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "port %d was not protected", key);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Failed to remove protection! [%s]",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "Successfully unprotected TCP port: %d",
		 key);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(bannetlisten_help));
	return result;
}

json_object *ctforge_bannetlisten_dump(int argc, char **argv)
{
	int protected_ports_mapfd;
	__u16 *key = NULL, *prev_key = NULL;
	__u32 *value = NULL;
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
	key = malloc(sizeof(__u16));
	value = malloc(sizeof(__u32));
	if (!key || !value)
		goto err;

	protected_ports_mapfd = skel->maps.protected_ports.map_fd;
	if (protected_ports_mapfd < 0) {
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
		err = bpf_map_get_next_key(protected_ports_mapfd, prev_key,
					   key);
		if (err) {
			break;
		}

		if (!bpf_map_lookup_elem(protected_ports_mapfd, key, value)) {
			json_object *entry = json_object_new_object();

			json_object_object_add(entry, "port",
					       json_object_new_uint64(*key));
			json_object_object_add(entry, "protected",
					       json_object_new_uint64(*value));
			json_object_array_add(rules, entry);
			/* Count entries actually added, so rules_num
			 * always matches the rules array; a protected
			 * port deleted between the walk and the lookup
			 * would otherwise be counted.
			 */
			num_elems++;
		}
		prev_key = key;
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

	if (key) {
		free(key);
		key = NULL;
	}
	if (value) {
		free(value);
		value = NULL;
	}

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
	if (key) {
		free(key);
		key = NULL;
	}
	if (value) {
		free(value);
		value = NULL;
	}
	return NULL;
}

json_object *ctforge_bannetlisten_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.bannetlisten_log.map_fd;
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

json_object *ctforge_bannetlisten_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(bannetlisten_help));
	return result;
}

json_object *ctforge_bannetlisten_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = bannetlisten_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (bannetlisten_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		bannetlisten_kern__destroy(skel);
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
			"bannetlisten eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_bannetlisten_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		bannetlisten_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("bannetlisten unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(
		result, "msg",
		json_object_new_string("bannetlisten not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char bannetlisten_meta_json[] =
	"{\"desc\":\"端口监听封禁（阻止恶意监听端口）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删监听封禁\",\"forms\":[{\"title\":\"监听封禁\",\"tokens\":[\"$port\",\"$act\"],\"vars\":[{\"k\":\"port\",\"label\":\"端口\",\"type\":\"int\",\"req\":true,\"ph\":\"4444\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}],\"policy\":{\"list\":\"rules\",\"row\":{\"port\":\"port\"},\"fix\":{\"act\":\"0\"}}},{\"name\":\"dump\",\"desc\":\"查看封禁端口与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时封禁日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_bannetlisten_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(bannetlisten_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, bannetlisten_meta_json, (int)len);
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
