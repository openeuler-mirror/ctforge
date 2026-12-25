#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "filemac_skel.h"

static struct filemac_kern *skel;
const char *filemac_help =
	"\nfilemac help:\n"
	"  filemac update /path/to/file rw   # protect read+write\n"
	"  filemac update /path/to/file x    # protect execute\n"
	"  filemac update /path/to/file 0    # remove protection\n"
	"  filemac dump                      # list all protected files\n"
	"  filemac log                       # show log info\n";

struct protected_file_key {
	unsigned long long dev;
	unsigned long long ino;
};

static int get_dev_ino_by_path(const char *path, unsigned long long *dev,
			       unsigned long long *ino)
{
	struct stat st;
	unsigned int major_num, minor_num;

	if (stat(path, &st) < 0) {
		perror("stat");
		return -1;
	}

	major_num = major(st.st_dev);
	minor_num = minor(st.st_dev);
	*dev = ((unsigned long long)major_num << 20) | minor_num;
	*ino = (unsigned long long)st.st_ino;

	printf("File %s: dev=%llu (major=%u, minor=%u), ino=%llu\n", path, *dev,
	       major_num, minor_num, *ino);
	return 0;
}

json_object *ctforge_filemac_update(int argc, char **argv)
{
	const char *target;
	const char *perm_str;
	int map_fd;
	struct protected_file_key key;
	__u32 policy = 0;
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	target = argv[2];
	perm_str = argv[3];

	if (strlen(perm_str) == 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Empty permission string");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	for (size_t i = 0; i < strlen(perm_str); i++) {
		switch (perm_str[i]) {
		case 'r':
			policy |= 4; /* MAY_READ */
			break;
		case 'w':
			policy |= 2; /* MAY_WRITE */
			break;
		case 'x':
			policy |= 1; /* MAY_EXEC */
			break;
		case '0':
			/* '0' means remove and is only meaningful alone;
			 * mixed with r/w/x it silently folded the whole
			 * string to the opposite of the user's intent:
			 * "r0" removed the protection instead of setting
			 * it, and "0r" silently installed read
			 * protection.
			 */
			if (strlen(perm_str) != 1) {
				json_object_object_add(result, "code",
						       json_object_new_int(-1));
				snprintf(msg, sizeof(msg),
				 "Invalid perm '%s': '0' must be alone",
				 perm_str);
				json_object_object_add(result, "msg",
						       json_object_new_string(msg));
				return result;
			}
			policy = 0;
			break;
		default:
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid char '%c' in perm string\n",
				 perm_str[i]);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
	}

	if (get_dev_ino_by_path(target, &key.dev, &key.ino) < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to stat %s", target);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	map_fd = skel->maps.protected_files.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (policy == 0) {
		/* Remove protection */
		if (bpf_map_delete_elem(map_fd, &key) == 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg), "removed protection for: %s",
				 target);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "File was not protected: %s",
			 target);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	if (bpf_map_update_elem(map_fd, &key, &policy, BPF_ANY) == 0) {
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "set %s with policy: %s (mask=0x%x)",
			 target, perm_str, policy);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	snprintf(msg, sizeof(msg), "set %s with policy: %s (mask=0x%x) failed!",
		 target, perm_str, policy);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(filemac_help));
	return result;
}

json_object *ctforge_filemac_dump(int argc, char **argv)
{
	int map_fd;
	struct protected_file_key key = {}, next_key;
	__u32 policy;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char jmsg[128];
	unsigned int num_elems = 0;
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;
	map_fd = skel->maps.protected_files.map_fd;
	if (map_fd < 0) {
		snprintf(jmsg, sizeof(jmsg),
			 "Failed to get protected files map fd");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	while (bpf_map_get_next_key(map_fd, &key, &next_key) == 0) {
		if (bpf_map_lookup_elem(map_fd, &next_key, &policy) == 0) {
			unsigned int major = (next_key.dev >> 20) & 0xfff;
			unsigned int minor = next_key.dev & 0xfffff;
			char perm[4] = { 0 };
			int idx = 0;
			json_object *entry = json_object_new_object();

			if (policy & 4)
				perm[idx++] = 'r';
			if (policy & 2)
				perm[idx++] = 'w';
			if (policy & 1)
				perm[idx++] = 'x';

			json_object_object_add(
				entry, "dev",
				json_object_new_uint64(next_key.dev));
			json_object_object_add(
				entry, "inode",
				json_object_new_uint64(next_key.ino));
			json_object_object_add(entry, "major",
					       json_object_new_uint64(major));
			json_object_object_add(entry, "minor",
					       json_object_new_uint64(minor));
			json_object_object_add(entry, "perm",
					       json_object_new_string(perm));
			json_object_object_add(entry, "hexperm",
					       json_object_new_uint64(policy));
			json_object_array_add(rules, entry);
			num_elems++;
		}
		key = next_key;
	}

	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));

	if (num_elems == 0) {
		json_object_object_add(result, "rules",
				       json_object_new_string("no rules"));
		/* the empty array never becomes a child of result;
		 * drop it or it leaks on every dump
		 */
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

json_object *ctforge_filemac_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.filemac_log.map_fd;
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

json_object *ctforge_filemac_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(filemac_help));
	return result;
}

json_object *ctforge_filemac_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = filemac_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (filemac_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		filemac_kern__destroy(skel);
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
			"filemac eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_filemac_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		filemac_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("filemac unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("filemac not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char filemac_meta_json[] =
	"{\"desc\":\"文件强制访问控制（读/写/执行粒度）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"设置访问控制\",\"forms\":[{\"title\":\"文件权限\",\"tokens\":[\"$path\",\"$perm\"],\"vars\":[{\"k\":\"path\",\"label\":\"文件路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/usr/bin/wget\"},{\"k\":\"perm\",\"label\":\"权限\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"rw\",\"l\":\"读+写\"},{\"v\":\"x\",\"l\":\"执行\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看保护清单\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时拦截日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_filemac_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(filemac_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, filemac_meta_json, (int)len);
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
