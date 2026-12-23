#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <stdarg.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "antikill_skel.h"

static struct antikill_kern *skel;
const char *antikill_help =
	"\nantikill help info:\n"
	"    antikill update BINARYPATH ACTION    # add/update binary protection\n"
	"    antikill dump                        # dump all protected binaries\n"
	"    antikill log                        # log  protection events\n"
	"\n"
	"ACTION: 0=unprotected, 1=protected\n"
	"\n"
	"Example:\n"
	"    antikill update /bin/bash 1    # Protect bash from kill signals\n"
	"    antikill update /bin/ls 0      # Remove protection for ls\n";

/**
 * struct protected_file_key - Key for protected files map
 * @inode: Inode number of the file
 * @devid: Device ID of the file
 */
struct protected_file_key {
	__u64 inode;
	__u64 devid;
};

/**
 * struct protected_file_data - Data for protected files map
 * @path: Path of the protected file
 * @path_len: Length of the path string
 * @enabled: Whether protection is enabled
 */
struct protected_file_data {
	char path[256];
	__u32 path_len;
	__u32 enabled;
};

/**
 * get_file_inode_devid - Get inode and device ID for a file path
 * @path: File path to query
 * @inode: Pointer to store inode number
 * @devid: Pointer to store device ID
 *
 * Returns: 0 on success, negative error code on failure
 */
static int get_file_inode_devid(const char *path, __u64 *inode, __u32 *devid)
{
	struct stat st;

	if (stat(path, &st) != 0) {
		perror("stat");
		return -1;
	}

	unsigned int major_dev = major(st.st_dev);
	unsigned int minor_dev = minor(st.st_dev);

	*inode = st.st_ino;
	*devid = ((unsigned long long)(major_dev << 20) | minor_dev);

	return 0;
}

/**
 * ctforge_antikill_update - Update protection action for a binary
 * @argc: Argument count
 * @argv: Argument vector
 *
 * Updates the protection action for a specified binary file.
 * Usage: antikill update /PATH/TO/BINARY LEVEL
 * LEVEL: 0=unprotected, 1=protected
 *
 * Returns: 0 on success, negative error code on failure
 */
json_object *ctforge_antikill_update(int argc, char **argv)
{
	const char *target;
	int action;
	char *endptr;
	int err;
	int map_fd;
	struct protected_file_key key;
	/* Zero-init the whole value: snprintf only fills path up to
	 * its NUL byte and the full struct is copied into the kernel
	 * map, which must not receive uninitialized stack bytes.
	 */
	struct protected_file_data value = {};
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;
	if (argc != 4)
		goto usage;

	target = argv[2];

	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * unprotected level -- and atoi("1x") yields 1, so a
	 * typo'd level string would silently unprotect the
	 * binary and still report success.
	 */
	errno = 0;
	action = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0' ||
	    (action != 0 && action != 1)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %s, should be 0 or 1", argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (strlen(target) == 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid target path: %s\n", target);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (strncmp(target, "/", 1) == 0) {
		__u64 inode;
		__u32 devid;

		if (get_file_inode_devid(target, &inode, &devid) != 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to get inode and devid for %s",
				 target);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		key.inode = inode;
		key.devid = devid;

		snprintf(value.path, sizeof(value.path), "%s", target);

		value.path[sizeof(value.path) - 1] = '\0';
		value.path_len = strlen(value.path);
		value.enabled = action;

		map_fd = skel->maps.protected_files.map_fd;
		if (map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Failed to get map fd");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		if (action == 1) {
			err = bpf_map_update_elem(map_fd, &key, &value,
						  BPF_ANY);
			if (err) {
				json_object_object_add(result, "code",
						       json_object_new_int(-1));
				snprintf(
					msg, sizeof(msg),
					"%s Failed to add protection for binary!",
					strerror(errno));
				json_object_object_add(
					result, "msg",
					json_object_new_string(msg));
				return result;
			}
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg),
				 "Successfully protected binary: %s\n", target);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		err = bpf_map_delete_elem(map_fd, &key);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "%s Failed to remove protection for binary!",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "Successfully unprotected binary: %s\n", target);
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
			       json_object_new_string(antikill_help));
	return result;
}

/**
 * ctforge_antikill_dump - Dump all protected binaries and statistics
 * @argc: Argument count
 * @argv: Argument vector
 *
 * Returns: String containing dump information, or NULL on failure
 */
json_object *ctforge_antikill_dump(int argc, char **argv)
{
	int protected_files_mapfd;
	struct protected_file_key *key = NULL, *prev_key = NULL;
	struct protected_file_data *value = NULL;
	int err;
	unsigned int num_elems = 0;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char msg[216];
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;

	key = malloc(sizeof(struct protected_file_key));
	value = malloc(sizeof(struct protected_file_data));
	if (!key || !value)
		goto err;

	protected_files_mapfd = skel->maps.protected_files.map_fd;
	if (protected_files_mapfd < 0) {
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

	while (1) {
		err = bpf_map_get_next_key(protected_files_mapfd, prev_key,
					   key);
		if (err) {
			break;
		}

		if (!bpf_map_lookup_elem(protected_files_mapfd, key, value)) {
			json_object *entry = json_object_new_object();

			json_object_object_add(
				entry, "inode",
				json_object_new_uint64(key->inode));
			json_object_object_add(
				entry, "devid",
				json_object_new_uint64(key->devid));
			json_object_object_add(
				entry, "path",
				json_object_new_string(value->path));
			json_object_object_add(
				entry, "len",
				json_object_new_uint64(value->path_len));
			json_object_object_add(
				entry, "enabled",
				json_object_new_uint64(value->enabled));
			json_object_array_add(rules, entry);
			/* Count entries actually added, so rules_num
			 * always matches the rules array; a protected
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

		stat_key = 0; /* KILL_ATTEMPTED */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "attempts",
					       json_object_new_uint64(count));
		}

		stat_key = 1; /* KILL_BLOCKED */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "blocked",
					       json_object_new_uint64(count));
		}

		stat_key = 2; /* KILL_ALLOWED */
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

json_object *ctforge_antikill_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.antikill_log.map_fd;
	if (map_fd > 0) {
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

json_object *ctforge_antikill_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(antikill_help));
	return result;
}

json_object *ctforge_antikill_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = antikill_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (antikill_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		antikill_kern__destroy(skel);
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
			"antikill eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_antikill_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		antikill_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("antikill unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("antikill not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char antikill_meta_json[] =
	"{\"desc\":\"进程信号防护（保护关键进程免受 kill）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删信号防护\",\"forms\":[{\"title\":\"信号防护\",\"tokens\":[\"$path\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"二进制路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/bin/bash\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"防护\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}],\"policy\":{\"list\":\"rules\",\"row\":{\"path\":\"path\"},\"fix\":{\"act\":\"0\"}}},{\"name\":\"dump\",\"desc\":\"查看防护清单与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时防护日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_antikill_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(antikill_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, antikill_meta_json, (int)len);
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
