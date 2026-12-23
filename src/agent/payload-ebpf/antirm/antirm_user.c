#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "antirm_skel.h"

static struct antirm_kern *skel;
const char *antirm_help =
	"\nantirm help info:\n"
	"    antirm update FILEPATH ACTION     # add/update file protection\n"
	"    antirm dump                      # dump all protected files\n"
	"    antirm log                      # log  protection events\n"
	"\n"
	"ACTION: 0=unprotected, 1=fully protected\n";

struct protected_file_key {
	unsigned long long dev; // device id
	unsigned long long ino; // inode id
};

static int get_dev_ino_by_path(const char *path, unsigned long long *dev,
			       unsigned long long *ino)
{
	struct stat statbuf;

	if (stat(path, &statbuf) == -1) {
		perror("stat");
		return -1;
	}

	/* The unlink hook never fires for rmdir (a different LSM hook)
	 * and unlink(2) on a directory fails with EISDIR before the
	 * hook runs, so protecting a directory would be a silent no-op
	 */
	if (S_ISDIR(statbuf.st_mode)) {
		fprintf(stderr, "Error: %s is a directory\n", path);
		return -1;
	}

	unsigned int major_dev = major(statbuf.st_dev);
	unsigned int minor_dev = minor(statbuf.st_dev);

	*dev = ((unsigned long long)(major_dev << 20) | minor_dev);
	*ino = (unsigned long long)statbuf.st_ino;

	printf("File %s: dev=%llu (major=%u, minor=%u), ino=%llu", path, *dev,
	       major_dev, minor_dev, *ino);
	return 0;
}

json_object *ctforge_antirm_update(int argc, char **argv)
{
	const char *target;
	int action;
	char *endptr;
	int err;
	int map_fd;
	json_object *result = json_object_new_object();
	char msg[128];
	struct protected_file_key key;
	__u32 value;

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	target = argv[2];
	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * unprotect action -- and atoi("1x") yields 1, so a
	 * typo'd action string would silently unprotect the
	 * file and still report success. The 0/1 domain check
	 * below now only sees well-formed integers.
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

	if (strlen(target) == 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid target path: %s", target);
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

	if (strncmp(target, "/", 1) == 0) {
		unsigned long long dev, ino;

		if (get_dev_ino_by_path(target, &dev, &ino) < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to get dev,inode from path %s",
				 target);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		key.dev = dev;
		key.ino = ino;
		value = (__u32)action;

		map_fd = skel->maps.protected_files.map_fd;
		if (map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Failed to get map fd");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		snprintf(msg, sizeof(msg),
			 "file %s [dev=%llu,ino=%llu] set action %d, map fd=%d",
			 target, key.dev, key.ino, action, map_fd);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));

		err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "%s Failed to update map!",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		if (action == 1) {
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg),
				 "Successfully protected file: %s", target);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "Successfully unprotected file: %s",
			 target);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(-1));
	snprintf(msg, sizeof(msg),
		 "Invalid path format: %s (must start with /)", target);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(antirm_help));
	return result;
}

json_object *ctforge_antirm_dump(int argc, char **argv)
{
	int protected_files_mapfd;
	struct protected_file_key *key = NULL, *prev_key = NULL;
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

	key = malloc(sizeof(struct protected_file_key));
	value = malloc(sizeof(__u32));
	if (!key || !value)
		goto err;

	protected_files_mapfd = skel->maps.protected_files.map_fd;
	if (protected_files_mapfd < 0) {
		free(key);
		free(value);
		snprintf(jmsg, sizeof(jmsg),
			 "Failed to get protected files map fd");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(jmsg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	prev_key = NULL;

	while (1) {
		err = bpf_map_get_next_key(protected_files_mapfd, prev_key,
					   key);
		if (err) {
			break;
		}

		if (!bpf_map_lookup_elem(protected_files_mapfd, key, value)) {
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
			 * file deleted between the walk and the lookup
			 * would otherwise be counted.
			 */
			num_elems++;

		} else {
			fprintf(stderr,
				"Can't lookup element with dev=0x%016llX, ino=0x%016llX",
				key->dev, key->ino);
		}
		prev_key = key;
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

json_object *ctforge_antirm_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.antirm_log.map_fd;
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

json_object *ctforge_antirm_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(antirm_help));
	return result;
}

json_object *ctforge_antirm_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = antirm_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (antirm_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		antirm_kern__destroy(skel);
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
			"antirm eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_antirm_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		antirm_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("antirm unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("antirm not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char antirm_meta_json[] =
	"{\"desc\":\"敏感文件删除防护\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删删除防护\",\"forms\":[{\"title\":\"删除防护\",\"tokens\":[\"$path\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"文件路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/etc/passwd\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"防护\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看防护清单与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时防护日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_antirm_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(antirm_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, antirm_meta_json, (int)len);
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
