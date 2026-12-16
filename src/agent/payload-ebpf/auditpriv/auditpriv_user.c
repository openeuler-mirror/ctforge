#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "auditpriv_skel.h"

static struct auditpriv_kern *skel;
const char *auditpriv_help =
	"\nauditpriv help:\n"
	"  auditpriv dump    # Show setuid/setgid/capset event counters\n"
	"  auditpriv log     # Show log info (ring buffer for collector)\n"
	"\n"
	"Records credential transitions (setuid/setgid/capset) as\n"
	"structured v1 records for the daemon event collector. Audit\n"
	"only, transitions are never denied. No-op transitions are\n"
	"skipped; unprivileged setuid(0) fails in the syscall before\n"
	"the hook, s-bit execs bypass task_fix_setuid (correlate\n"
	"auditproc exec events for those).\n";

json_object *ctforge_auditpriv_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = auditpriv_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (auditpriv_kern__attach(skel)) {
		auditpriv_kern__destroy(skel);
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
			"auditpriv eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_auditpriv_exit(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	if (skel) {
		auditpriv_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code",
				       json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "auditpriv unloaded"));
		return result;
	}

	json_object_object_add(result, "code",
			       json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "auditpriv not loaded"));
	return result;
}

json_object *ctforge_auditpriv_dump(int argc, char **argv)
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
		json_object_object_add(stats, "setuid_events",
				       json_object_new_uint64(val));
	key = 1;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "setgid_events",
				       json_object_new_uint64(val));
	key = 2;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "capset_events",
				       json_object_new_uint64(val));
	key = 3;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "dropped_events",
				       json_object_new_uint64(val));

	json_object_object_add(result, "statistics", stats);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "auditpriv statistics"));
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

json_object *ctforge_auditpriv_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.auditpriv_log.map_fd;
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

json_object *ctforge_auditpriv_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(auditpriv_help));
	return result;
}

/* ==== META-BEGIN ==== */
static const char auditpriv_meta_json[] =
	"{\"desc\":\"特权事件审计（setuid/setgid/capset）\",\"cmds\":[{\"name\":\"dump\",\"desc\":\"查看事件计数\",\"report\":true},{\"name\":\"log\",\"desc\":\"审计日志（环缓冲）\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_auditpriv_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(auditpriv_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, auditpriv_meta_json, (int)len);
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
