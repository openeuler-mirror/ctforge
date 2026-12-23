#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/sysmacros.h>
#include <stdarg.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "antiptrace_skel.h"

static struct antiptrace_kern *skel;

const char *antiptrace_help =
	"\nantiptrace help info:\n"
	"    antiptrace update PID ACTION     # add/update process protection\n"
	"    antiptrace update global ACTION  # enable/disable global protection\n"
	"    antiptrace dump                  # dump all protected processes\n"
	"    antiptrace log                   # show protection events\n"
	"\n"
	"ACTION: 0=unprotected, 1=protected\n"
	"PID: process ID to protect, 'global' for global protection\n";

/* Structure to identify target process: device and inode */
struct ptrace_target_key {
	__u64 dev; /* Device number */
	__u64 ino; /* Inode number */
};

#define MAX_CACHE_ENTRIES 1024

struct pid_cache_entry {
	pid_t pid;
	__u64 dev;
	__u64 ino;
	int valid;
};

static struct pid_cache_entry pid_cache[MAX_CACHE_ENTRIES] = { 0 };

static int find_or_insert_cache(pid_t pid, __u64 dev, __u64 ino,
				int insert_if_missing)
{
	for (int i = 0; i < MAX_CACHE_ENTRIES; i++) {
		if (pid_cache[i].valid && pid_cache[i].pid == pid) {
			if (dev != 0 || ino != 0) {
				pid_cache[i].dev = dev;
				pid_cache[i].ino = ino;
			}
			return i;
		}
	}
	if (insert_if_missing && dev != 0 && ino != 0) {
		for (int i = 0; i < MAX_CACHE_ENTRIES; i++) {
			if (!pid_cache[i].valid) {
				pid_cache[i].pid = pid;
				pid_cache[i].dev = dev;
				pid_cache[i].ino = ino;
				pid_cache[i].valid = 1;
				return i;
			}
		}
	}
	return -1;
}

/* Function to get device and inode for a process executable */
static int get_proc_exe_dev_ino(pid_t pid, __u64 *dev, __u64 *ino)
{
	char exe_path[256];
	char link_path[256];
	struct stat statbuf;
	ssize_t len;

	snprintf(exe_path, sizeof(exe_path), "/proc/%d/exe", pid);

	len = readlink(exe_path, link_path, sizeof(link_path) - 1);
	if (len == -1) {
		perror("readlink");
		return -1;
	}
	link_path[len] = '\0';

	if (stat(link_path, &statbuf) == -1) {
		perror("stat");
		return -1;
	}

	*dev = ((unsigned long long)major(statbuf.st_dev) << 20) |
	       minor(statbuf.st_dev);
	*ino = (__u64)statbuf.st_ino;

	return 0;
}

/* Function to update protected processes map */
json_object *ctforge_antiptrace_update(int argc, char **argv)
{
	const char *target;
	int action;
	char *endptr;
	int err;
	int protected_map_fd;
	struct ptrace_target_key key;
	__u32 value;
	json_object *result = json_object_new_object();
	char jmsg[256];

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	target = argv[2];

	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * disable action -- and atoi("1x") yields 1, so a
	 * typo'd action string would silently disable the
	 * ptrace protection and still report success.
	 */
	errno = 0;
	action = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0' ||
	    (action < 0 || action > 1)) {
		snprintf(jmsg, sizeof(jmsg),
			 "Invalid action %s, should be 0 or 1", argv[3]);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	/* Handle global protection */
	if (strcmp(target, "global") == 0) {
		__u32 global_key = 0;

		value = (__u32)action;
		int global_map_fd = skel->maps.global_protection.map_fd;

		if (global_map_fd < 0) {
			snprintf(jmsg, sizeof(jmsg),
				 "Failed to get global protection map fd\n");
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(result, "msg",
					       json_object_new_string(jmsg));
			return result;
		}
		err = bpf_map_update_elem(global_map_fd, &global_key, &value,
					  BPF_ANY);
		if (err) {
			snprintf(
				jmsg, sizeof(jmsg),
				"%s: Failed to update global protection map!\n",
				strerror(errno));
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(result, "msg",
					       json_object_new_string(jmsg));
			return result;
		}
		snprintf(jmsg, sizeof(jmsg),
			 "Successfully %s global ptrace protection\n",
			 action ? "enabled" : "disabled");
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	/* Handle PID-based protection */
	int pid;

	/* Same validation for the PID: the previous bare parse
	 * accepted trailing garbage ("12abc" parsed as 12) and
	 * overflow wraps were undefined; reject anything that
	 * is not a full positive integer string.
	 */
	errno = 0;
	pid = (int)strtol(target, &endptr, 10);
	if (errno || endptr == target || *endptr != '\0' ||
	    pid <= 0) {
		snprintf(jmsg, sizeof(jmsg), "Invalid PID: %s\n", target);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	// Try to retrieve from cache first
	int cache_idx = find_or_insert_cache(pid, 0, 0, 0);

	if (cache_idx >= 0) {
		key.dev = pid_cache[cache_idx].dev;
		key.ino = pid_cache[cache_idx].ino;
	} else if (action == 1) {
		// Only allow reading /proc when enabling
		if (get_proc_exe_dev_ino(pid, &key.dev, &key.ino) < 0) {
			snprintf(jmsg, sizeof(jmsg),
				 "Failed to get executable info for PID %d\n",
				 pid);
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(result, "msg",
					       json_object_new_string(jmsg));
			return result;
		}
		// Cache it
		find_or_insert_cache(pid, key.dev, key.ino, 1);
	} else {
		snprintf(
			jmsg, sizeof(jmsg),
			"Cannot disable protection for PID %d: no cached dev/ino found.\n"
			"Protection must be enabled first via 'antiptrace update %d 1'.\n",
			pid, pid);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	protected_map_fd = skel->maps.protected_processes.map_fd;
	if (protected_map_fd < 0) {
		snprintf(jmsg, sizeof(jmsg),
			 "Failed to get protected processes map fd\n");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	value = (__u32)action;
	printf("Setting PID %d (dev: %llu, ino: %llu) to action %d\n", pid,
	       key.dev, key.ino, action);

	err = bpf_map_update_elem(protected_map_fd, &key, &value, BPF_ANY);
	if (err) {
		snprintf(jmsg, sizeof(jmsg),
			 "%s: Failed to update protected_processes map!\n",
			 strerror(errno));
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}

	if (action == 1) {
		snprintf(jmsg, sizeof(jmsg),
			 "Successfully protected process: PID %d\n", pid);
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		return result;
	}
	snprintf(jmsg, sizeof(jmsg),
		 "Successfully unprotected process: PID %d\n", pid);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg", json_object_new_string(jmsg));
	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(antiptrace_help));
	return result;
}

json_object *ctforge_antiptrace_dump(int argc, char **argv)
{
	int protected_map_fd;
	int global_map_fd;
	struct ptrace_target_key *key = NULL, *prev_key = NULL;
	__u32 *value = NULL;
	int err;
	unsigned int num_elems = 0;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	char jmsg[256];
	int stats_mapfd;
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;

	key = malloc(sizeof(struct ptrace_target_key));
	value = malloc(sizeof(__u32));
	if (!key || !value)
		goto err;

	protected_map_fd = skel->maps.protected_processes.map_fd;
	if (protected_map_fd < 0) {
		free(key);
		free(value);
		snprintf(jmsg, sizeof(jmsg),
			 "Failed to get protected processes map fd");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	prev_key = NULL;

	/* Global status */
	global_map_fd = skel->maps.global_protection.map_fd;
	if (global_map_fd >= 0) {
		__u32 global_key = 0;
		__u32 global_val;

		if (bpf_map_lookup_elem(global_map_fd, &global_key,
					&global_val) == 0) {
			snprintf(jmsg, sizeof(jmsg), "%s",
				 (global_val == 1) ? "ENABLED" : "DISABLED");
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			json_object_object_add(result, "global",
					       json_object_new_string(jmsg));
		}
	}

	while (1) {
		err = bpf_map_get_next_key(protected_map_fd, prev_key, key);
		if (err) {
			break;
		}

		if (!bpf_map_lookup_elem(protected_map_fd, key, value)) {
			unsigned int major_dev = (key->dev >> 20) & 0xfff;
			unsigned int minor_dev = key->dev & 0xfffff;

			json_object *entry = json_object_new_object();

			json_object_object_add(
				entry, "dev", json_object_new_uint64(key->dev));
			json_object_object_add(
				entry, "inode",
				json_object_new_uint64(key->ino));
			json_object_object_add(
				entry, "major",
				json_object_new_uint64(major_dev));
			json_object_object_add(
				entry, "minor",
				json_object_new_uint64(minor_dev));
			json_object_object_add(entry, "action",
					       json_object_new_uint64(*value));
			json_object_array_add(rules, entry);
			/* Count entries actually added, so rules_num
			 * always matches the rules array; a protected
			 * process deleted between the walk and the
			 * lookup would otherwise be counted.
			 */
			num_elems++;
		}
		prev_key = key;
	}

	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));
	/* an empty array already means "no rules" (rules_num == 0) */
	json_object_object_add(result, "rules", rules);

	stats_mapfd = skel->maps.stats.map_fd;
	if (stats_mapfd >= 0) {
		__u64 count;
		__u32 stat_key;

		stat_key = 0; /* ATTEMPTED */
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

json_object *ctforge_antiptrace_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.antiptrace_log.map_fd;
	if (map_fd >= 0) {
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "logmap",
				       json_object_new_int(map_fd));
		json_object_object_add(
			result, "msg",
			json_object_new_string("show log"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "logmap", json_object_new_int(map_fd));
	json_object_object_add(result, "msg",
			       json_object_new_string("map fd is not valid"));
	return result;
}

json_object *ctforge_antiptrace_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(antiptrace_help));

	return result;
}

json_object *ctforge_antiptrace_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	int err;
	(void)argc;
	(void)argv;

	skel = antiptrace_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	err = antiptrace_kern__attach(skel);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		antiptrace_kern__destroy(skel);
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
			"antiptrace eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_antiptrace_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		antiptrace_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("antiptrace unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("antiptrace not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char antiptrace_meta_json[] =
	"{\"desc\":\"反调试（ptrace 防护，进程级 + 全局开关）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删 ptrace 防护\",\"forms\":[{\"title\":\"进程级\",\"tokens\":[\"$pid\",\"$act\"],\"vars\":[{\"k\":\"pid\",\"label\":\"进程 PID\",\"type\":\"int\",\"req\":true},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"防护\"},{\"v\":\"0\",\"l\":\"解除\"}]}]},{\"title\":\"全局开关\",\"tokens\":[\"global\",\"$act\"],\"vars\":[{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"防护\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看防护进程与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时防护日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_antiptrace_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(antiptrace_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, antiptrace_meta_json, (int)len);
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
