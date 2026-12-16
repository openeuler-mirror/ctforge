#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "auditnet_skel.h"

static struct auditnet_kern *skel;
const char *auditnet_help =
	"\nauditnet help:\n"
	"  auditnet dump    # Show connect/listen/accept event counters\n"
	"  auditnet log     # Show log info (ring buffer for collector)\n"
	"\n"
	"Records connect/listen/accept events (AF_INET and v4-mapped\n"
	"AF_INET6) to the daemon event collector as structured v1\n"
	"records. Audit only, connections are never denied.\n";

json_object *ctforge_auditnet_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = auditnet_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (auditnet_kern__attach(skel)) {
		auditnet_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		return result;
	}

	for (key = 0; key < 4; key++)
		bpf_map_update_elem(skel->maps.stats.map_fd, &key,
				    &zero, BPF_ANY);

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(
		result, "msg",
		json_object_new_string(
			"auditnet eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_auditnet_exit(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	if (skel) {
		auditnet_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code",
				       json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "auditnet unloaded"));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "auditnet not loaded"));
	return result;
}

json_object *ctforge_auditnet_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *stats = json_object_new_object();
	int map_fd;
	__u64 val;
	__u32 key;

	(void)argc;
	(void)argv;

	if (!result || !stats)
		goto err;

	map_fd = skel->maps.stats.map_fd;
	if (map_fd < 0)
		goto err;

	key = 0;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "connect_events",
				       json_object_new_uint64(val));
	key = 1;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "listen_events",
				       json_object_new_uint64(val));
	key = 2;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "accept_events",
				       json_object_new_uint64(val));
	key = 3;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "dropped_events",
				       json_object_new_uint64(val));

	json_object_object_add(result, "statistics", stats);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "auditnet statistics"));
	return result;
err:
	if (stats)
		json_object_put(stats);
	if (result) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "Failed to dump stats"));
	}
	return result;
}

json_object *ctforge_auditnet_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.auditnet_log.map_fd;
	if (map_fd >= 0) {
		json_object_object_add(result, "code",
				       json_object_new_int(0));
		json_object_object_add(result, "logmap",
				       json_object_new_int(map_fd));
		json_object_object_add(result, "msg",
				       json_object_new_string("show log"));
		return result;
	}
	json_object_object_add(result, "code",
			       json_object_new_int(-1));
	json_object_object_add(result, "logmap", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("map fd is not valid"));
	return result;
}

json_object *ctforge_auditnet_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(auditnet_help));
	return result;
}

/* ==== META-BEGIN ==== */
static const char auditnet_meta_json[] =
	"{\"desc\":\"网络事件审计（connect/listen/accept 计数与明细）\",\"cmds\":[{\"name\":\"dump\",\"desc\":\"查看事件计数\",\"report\":true},{\"name\":\"log\",\"desc\":\"审计日志（环缓冲）\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_auditnet_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(auditnet_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, auditnet_meta_json, (int)len);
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
