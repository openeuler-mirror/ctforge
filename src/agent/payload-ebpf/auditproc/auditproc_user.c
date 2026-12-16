#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "auditproc_skel.h"

static struct auditproc_kern *skel;
static int tp_link_fds[3] = { -1, -1, -1 };
const char *auditproc_help =
	"\nauditproc help:\n"
	"  auditproc dump    # Show fork/exec/exit event counters\n"
	"  auditproc log     # Show log info (ring buffer for collector)\n"
	"\n"
	"Records process lifecycle events (fork/exec/exit) to the\n"
	"daemon event collector as structured v1 events.\n";

json_object *ctforge_auditproc_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = auditproc_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	/* the light skeleton does not auto-attach tracepoint programs,
	 * so attach all three by hand
	 */
	tp_link_fds[0] = ctforge_attach_tracepoint(
		skel->progs.tracepoint__sched__sched_process_fork.prog_fd,
		"sched", "sched_process_fork");
	tp_link_fds[1] = ctforge_attach_tracepoint(
		skel->progs.tracepoint__sched__sched_process_exec.prog_fd,
		"sched", "sched_process_exec");
	tp_link_fds[2] = ctforge_attach_tracepoint(
		skel->progs.tracepoint__sched__sched_process_exit.prog_fd,
		"sched", "sched_process_exit");
	if (tp_link_fds[0] < 0 || tp_link_fds[1] < 0 || tp_link_fds[2] < 0) {
		int i;

		for (i = 0; i < 3; i++) {
			if (tp_link_fds[i] >= 0) {
				close(tp_link_fds[i]);
				tp_link_fds[i] = -1;
			}
		}
		auditproc_kern__destroy(skel);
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
			"auditproc eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_auditproc_exit(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	if (skel) {
		int i;

		for (i = 0; i < 3; i++) {
			if (tp_link_fds[i] >= 0) {
				close(tp_link_fds[i]);
				tp_link_fds[i] = -1;
			}
		}
		auditproc_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code",
				       json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "auditproc unloaded"));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "auditproc not loaded"));
	return result;
}

json_object *ctforge_auditproc_dump(int argc, char **argv)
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
		json_object_object_add(stats, "fork_events",
				       json_object_new_uint64(val));
	key = 1;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "exec_events",
				       json_object_new_uint64(val));
	key = 2;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "exit_events",
				       json_object_new_uint64(val));
	key = 3;
	if (bpf_map_lookup_elem(map_fd, &key, &val) == 0)
		json_object_object_add(stats, "dropped_events",
				       json_object_new_uint64(val));

	json_object_object_add(result, "statistics", stats);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "auditproc statistics"));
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

json_object *ctforge_auditproc_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.auditproc_log.map_fd;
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

json_object *ctforge_auditproc_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(auditproc_help));
	return result;
}

/* ==== META-BEGIN ==== */
static const char auditproc_meta_json[] =
	"{\"desc\":\"进程事件审计（fork/exec/exit）\",\"cmds\":[{\"name\":\"dump\",\"desc\":\"查看事件计数\",\"report\":true},{\"name\":\"log\",\"desc\":\"审计日志（环缓冲）\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_auditproc_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(auditproc_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, auditproc_meta_json, (int)len);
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
