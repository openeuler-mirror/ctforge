#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <pwd.h>
#include <json-c/json.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "banwrite_skel.h"

static struct banwrite_kern *skel;
const char *banwrite_help =
	"\nbanwrite help:\n"
	"  banwrite update FILEPATH ACTION   # protect/unprotect file\n"
	"  banwrite dump                     # list protected files\n"
	"  banwrite log                     # monitor blocked writes\n"
	"\n"
	"ACTION: 0=unprotected, 1=protected\n";

static int get_dev_ino(const char *path, unsigned long long *dev,
		       unsigned long long *ino)
{
	struct stat st;

	if (stat(path, &st) < 0) {
		perror("stat");
		return -1;
	}

	unsigned int major_dev = major(st.st_dev);
	unsigned int minor_dev = minor(st.st_dev);

	*dev = ((unsigned long long)major_dev << 20) | minor_dev;
	*ino = (unsigned long long)st.st_ino;

	printf("File %s: dev=%llu (major=%u, minor=%u), ino=%llu\n", path, *dev,
	       major_dev, minor_dev, *ino);
	return 0;
}

struct protected_file_key {
	unsigned long long dev;
	unsigned long long ino;
};

json_object *ctforge_banwrite_update(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	char msg[128];
	unsigned long long dev, ino;

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	const char *path = argv[2];
	char *endptr;
	int action;

	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * unprotect action -- and atoi("1x") yields 1, so a
	 * typo'd action string would silently unprotect the file
	 * and still report success.
	 */
	errno = 0;
	action = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0' ||
	    (action < 0 || action > 1)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid action %s (must be 0 or 1)",
			 argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (path[0] != '/') {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Path [%s] must be absolute", path);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (get_dev_ino(path, &dev, &ino) < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "get file %s (dev,ino) failed!",
			 path);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	struct protected_file_key key = { .dev = dev, .ino = ino };
	__u32 value = (__u32)action;

	int map_fd = skel->maps.protected_files.map_fd;

	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Failed to get protected_files map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	int err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);

	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to update map: %s\n",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "%s file: %s ", path,
		 action ? "Protected" : "Unprotected");
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(banwrite_help));
	return result;
}

json_object *ctforge_banwrite_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	char jmsg[128];
	int map_fd;
	int stats_fd;
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;

	map_fd = skel->maps.protected_files.map_fd;
	if (map_fd < 0) {
		snprintf(jmsg, sizeof(jmsg), "Failed to get map fd");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	struct protected_file_key key, *prev = NULL;
	__u32 value;
	int num_elems = 0;

	while (bpf_map_get_next_key(map_fd, prev, &key) == 0) {
		if (bpf_map_lookup_elem(map_fd, &key, &value) == 0) {
			unsigned int major = (key.dev >> 20) & 0xfff;
			unsigned int minor = key.dev & 0xfffff;

			json_object *entry = json_object_new_object();

			json_object_object_add(entry, "dev",
					       json_object_new_uint64(key.dev));
			json_object_object_add(entry, "major",
					       json_object_new_uint64(major));
			json_object_object_add(entry, "minor",
					       json_object_new_uint64(minor));
			json_object_object_add(entry, "inode",
					       json_object_new_uint64(key.ino));
			json_object_object_add(entry, "action",
					       json_object_new_uint64(value));
			json_object_array_add(rules, entry);

			num_elems++;
		}
		prev = &key;
	}
	json_object_object_add(result, "rules", rules);

	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));

	/* The dump desc in the module meta promises the counters
	 * along with the rules list, and the kern already keeps
	 * them as stats keys 0/1/2 (ATTEMPTED/BLOCK/ALLOW).
	 * Surface them under the family-standard names.
	 */
	stats_fd = skel->maps.stats.map_fd;
	if (stats_fd >= 0) {
		__u64 count;
		__u32 stat_key;

		stat_key = 0; /* ATTEMPTED */
		if (!bpf_map_lookup_elem(stats_fd, &stat_key, &count))
			json_object_object_add(stats, "attempts",
					       json_object_new_uint64(count));

		stat_key = 1; /* BLOCK */
		if (!bpf_map_lookup_elem(stats_fd, &stat_key, &count))
			json_object_object_add(stats, "blocked",
					       json_object_new_uint64(count));

		stat_key = 2; /* ALLOW */
		if (!bpf_map_lookup_elem(stats_fd, &stat_key, &count))
			json_object_object_add(stats, "allowed",
					       json_object_new_uint64(count));
	}
	json_object_object_add(result, "stats", stats);

	return result;
err:
	if (rules) {
		json_object_put(rules);
		rules = NULL;
	}
	if (stats) {
		json_object_put(stats);
		stats = NULL;
	}
	if (result) {
		json_object_put(result);
		result = NULL;
	}
	return NULL;
}

json_object *ctforge_banwrite_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.banwrite_log.map_fd;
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

json_object *ctforge_banwrite_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(banwrite_help));
	return result;
}

json_object *ctforge_banwrite_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = banwrite_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (banwrite_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		banwrite_kern__destroy(skel);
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
			"banwrite eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_banwrite_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		banwrite_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("banwrite unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("banwrite not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char banwrite_meta_json[] =
	"{\"desc\":\"文件写入封禁（防篡改）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删除写封禁\",\"forms\":[{\"title\":\"写入封禁\",\"tokens\":[\"$path\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"文件路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/etc/passwd\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看封禁清单与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时封禁日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_banwrite_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(banwrite_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, banwrite_meta_json, (int)len);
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
