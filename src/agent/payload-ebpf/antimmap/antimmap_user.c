#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/sysmacros.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "antimmap_skel.h"

static struct antimmap_kern *skel;
const char *antimmap_help =
	"\nantimmap help info:\n"
	"    antimmap update FILEPATH ACTION  # add/update file blocking\n"
	"    antimmap update global ACTION    # enable/disable global blocking\n"
	"    antimmap dump                    # Show config\n"
	"    antimmap log                     # Show log info\n"
	"\n"
	"ACTION: 0=allowed, 1=blocked\n"
	"FILEPATH: path to file to block, 'global' for global blocking\n";

/* Structure to identify target file: device and inode */
struct mmap_target_key {
	__u64 dev; /* Device number */
	__u64 ino; /* Inode number */
};

/* Function to get device and inode for a file */
static int get_file_dev_ino(const char *path, __u64 *dev, __u64 *ino)
{
	struct stat statbuf;

	if (stat(path, &statbuf) == -1) {
		perror("stat");
		return -1;
	}

	/* Encode device number as major << 20 | minor */
	*dev = ((unsigned long long)major(statbuf.st_dev) << 20) |
	       minor(statbuf.st_dev);
	*ino = (__u64)statbuf.st_ino;

	return 0;
}

/* Function to update blocked files map */
json_object *ctforge_antimmap_update(int argc, char **argv)
{
	/* update FILEPATH ACTION or update global ACTION */
	/* action: 0=allowed, 1=blocked */
	const char *target;
	int action;
	char *endptr;
	int err;
	int blocked_map_fd;
	int global_map_fd;
	json_object *result = json_object_new_object();
	char msg[128];
	struct mmap_target_key key;
	__u32 value;

	if (!result)
		return NULL;
	if (argc != 4)
		goto usage;

	target = argv[2];

	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * allow action -- and atoi("1x") yields 1, so a typo'd
	 * action string would silently disable the protection
	 * and still report success.
	 */
	errno = 0;
	action = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0' ||
	    (action != 0 && action != 1)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid action %s (must be 0 or 1)",
			 argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	/* Check if we're setting global protection */
	if (strcmp(target, "global") == 0) {
		/* Set global protection flag */
		__u32 global_key = 0;

		value = (__u32)action;
		global_map_fd = skel->maps.global_protection.map_fd;
		if (global_map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(
				result, "msg",
				json_object_new_string("Failed to get map fd"));
			return result;
		}

		err = bpf_map_update_elem(global_map_fd, &global_key, &value,
					  BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "%s Failed to update global protection map!",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		if (action == 1) {
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg),
				 "enabled global mmap protection");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "disabled global mmap protection");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	/* Handle file-based blocking */
	if (strlen(target) == 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid file path: %s", target);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	/* Get device and inode for the file */
	if (get_file_dev_ino(target, &key.dev, &key.ino) < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get file info for %s",
			 target);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	/* Prepare map value */
	value = (__u32)action;

	/* Get map file descriptor */
	blocked_map_fd = skel->maps.blocked_files.map_fd;
	if (blocked_map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string("Failed to get map fd"));
		return result;
	}

	printf("Try to set file %s (dev: %llu, ino: %llu) to action %d\n",
	       target, key.dev, key.ino, action);

	/* Update map */
	err = bpf_map_update_elem(blocked_map_fd, &key, &value, BPF_ANY);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "%s Failed to update map!",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (action == 1) {
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "blocked file mmap: %s (dev: %llu, ino: %llu)", target,
			 key.dev, key.ino);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg),
		 "unblocked file mmap: %s (dev: %llu, ino: %llu)", target,
		 key.dev, key.ino);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(antimmap_help));
	return result;
}

/* Function to dump blocked files */
json_object *ctforge_antimmap_dump(int argc, char **argv)
{
	int blocked_map_fd;
	int global_map_fd;
	struct mmap_target_key *key = NULL, *prev_key = NULL;
	__u32 *value = NULL;
	int err;
	unsigned int num_elems = 0;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char msg[128];
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;
	key = malloc(sizeof(struct mmap_target_key));
	value = malloc(sizeof(__u32));
	if (!key || !value)
		goto err;

	blocked_map_fd = skel->maps.blocked_files.map_fd;
	if (blocked_map_fd < 0) {
		free(key);
		free(value);
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	prev_key = NULL;

	/* Check global protection status */
	global_map_fd = skel->maps.global_protection.map_fd;
	if (global_map_fd < 0) {
		free(key);
		free(value);
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	__u32 global_key = 0;
	__u32 global_val;

	if (bpf_map_lookup_elem(global_map_fd, &global_key, &global_val) == 0) {
		snprintf(msg, sizeof(msg), "global mmap protection: %s",
			 (global_val == 1) ? "enabled" : "disabled");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
	}

	/* Iterate through all elements in the map */
	while (1) {
		err = bpf_map_get_next_key(blocked_map_fd, prev_key, key);
		if (err) {
			break;
		}

		if (!bpf_map_lookup_elem(blocked_map_fd, key, value)) {
			/* Decode device number to major and minor */
			unsigned int major_dev = (key->dev >> 20) & 0xfff;
			unsigned int minor_dev = key->dev & 0xfffff;
			json_object *entry = json_object_new_object();

			json_object_object_add(
				entry, "devid",
				json_object_new_uint64(key->dev));
			json_object_object_add(
				entry, "major_dev",
				json_object_new_uint64(major_dev));
			json_object_object_add(
				entry, "minor_dev",
				json_object_new_uint64(minor_dev));
			json_object_object_add(
				entry, "inode",
				json_object_new_uint64(key->ino));
			json_object_object_add(entry, "blocked",
					       json_object_new_uint64(*value));
			json_object_array_add(rules, entry);
			/* Count entries actually added, so rules_num
			 * always matches the rules array; a blocked
			 * file deleted between the walk and the lookup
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

		stat_key = 0; /* MMAP_ATTEMPTED */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "attempts",
					       json_object_new_uint64(count));
		}

		stat_key = 1; /* MMAP_BLOCKED */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "blocked",
					       json_object_new_uint64(count));
		}

		stat_key = 2; /* MMAP_ALLOWED */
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

json_object *ctforge_antimmap_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.antimmap_log.map_fd;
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

json_object *ctforge_antimmap_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(antimmap_help));
	return result;
}

json_object *ctforge_antimmap_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = antimmap_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (antimmap_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		antimmap_kern__destroy(skel);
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
			"antimmap eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_antimmap_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		antimmap_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("antimmap unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("antimmap not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char antimmap_meta_json[] =
	"{\"desc\":\"敏感文件 mmap 防护（文件级 + 全局开关）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删 mmap 防护\",\"forms\":[{\"title\":\"文件级\",\"tokens\":[\"$path\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"文件路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/etc/shadow\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]},{\"title\":\"全局开关\",\"tokens\":[\"global\",\"$act\"],\"vars\":[{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看防护配置\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时防护日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_antimmap_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(antimmap_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, antimmap_meta_json, (int)len);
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
