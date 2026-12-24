#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/mount.h>
#include <stdarg.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "banumount_skel.h"

typedef unsigned int u32;
typedef unsigned long long u64;

static struct banumount_kern *skel;
const char *banumount_help =
	"\nbanumount help info:\n"
	"    banumount update PATH ACTION      # block/allow umounts\n"
	"    banumount dump                   # show current rules\n"
	"    banumount log                   # monitor events\n"
	"\n"
	"ACTION: 0=allow, 1=block\n"
	"PATH: block device (e.g., /dev/nvme0n1) or 'all' for global\n";

// Get the device ID (major:minor) of a block device file (e.g., /dev/nvme0n1)
// This uses st_rdev, not st_dev.
static int get_block_device_rdev(const char *dev_path, u64 *out_dev)
{
	struct stat st;

	if (stat(dev_path, &st) == -1) {
		perror("stat");
		return -1;
	}

	// Ensure it's a block device
	if (!S_ISBLK(st.st_mode)) {
		fprintf(stderr, "Error: %s is not a block device\n", dev_path);
		return -1;
	}

	unsigned int major_dev = major(st.st_rdev);
	unsigned int minor_dev = minor(st.st_rdev);

	*out_dev = ((u64)major_dev << 20) | minor_dev;

	printf("Block device %s: major=%u, minor=%u => dev_id=0x%016llX\n",
	       dev_path, major_dev, minor_dev, *out_dev);
	return 0;
}

// Key structure matching the BPF program
struct mount_protection_key {
	u64 dev;
};

// Update mount protection policy
json_object *ctforge_banumount_update(int argc, char **argv)
{
	/* Usage: banumount update PATH ACTION */
	/* ACTION: 0 = allow, 1 = block */
	/* PATH: block device path (e.g., /dev/sda1) or "all" for global block */
	json_object *result = json_object_new_object();
	char msg[128];
	int map_fd;
	int err;

	if (!result)
		return NULL;
	if (argc != 4)
		goto usage;

	const char *path = argv[2];
	char *endptr;
	long val;

	/* strtol with full-string validation: atoi("abc")
	 * would silently yield 0 -- the allow action -- and
	 * atoi("1x") yields 1, so a typo'd action string
	 * would silently allow umounts from the blocked device
	 * again and still report success. Validate the long
	 * BEFORE the u32 cast: negative values would wrap in
	 * the cast, so the domain check rejects them as raw
	 * strings instead.
	 */
	errno = 0;
	val = strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0' ||
	    val < 0 || val > 1) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %s, should be 0 or 1", argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	u32 action = (u32)val;

	map_fd = skel->maps.umount_protection_map.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (strcmp(path, "all") == 0) {
		/* Global block: sentinel dev chosen so that no real block
		 * device packs (major<<20|minor) to the same value
		 */
		struct mount_protection_key global_key = {
			.dev = 0xFFFFFFFFULL,
		};
		__u32 value = action;

		err = bpf_map_update_elem(map_fd, &global_key, &value, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to update global sentinel key: %s",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		if (action == 1) {
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg),
				 "global umount blocking enabled");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		bpf_map_delete_elem(map_fd, &global_key);
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "global umount blocking disabled");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	// Block specific block device (e.g., /dev/nvme0n1)
	u64 dev_id;

	if (get_block_device_rdev(path, &dev_id) < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Failed to get block device ID for %s", path);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	/* The rule key is the packed device id of the block device */
	struct mount_protection_key key = {
		.dev = dev_id,
	};
	__u32 value = action;

	err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to update map: %s",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (action == 1) {
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "successfully blocked umounts from device %s", path);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	bpf_map_delete_elem(map_fd, &key);
	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "removed umount block for device %s", path);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(banumount_help));
	return result;
}

// Dump all entries in the mount protection map
json_object *ctforge_banumount_dump(int argc, char **argv)
{
	unsigned int num_elems = 0;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char msg[216];
	int protection_mapfd;
	struct mount_protection_key *key = malloc(sizeof(*key));
	__u32 *value = malloc(sizeof(__u32));
	int err;
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;
	if (!key || !value) {
		free(key);
		free(value);
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Memory allocation failed");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	protection_mapfd = skel->maps.umount_protection_map.map_fd;
	if (protection_mapfd < 0) {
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

	struct mount_protection_key *prev_key = NULL;

	while (1) {
		err = bpf_map_get_next_key(protection_mapfd, prev_key, key);
		if (err) {
			if (errno == ENOENT)
				break;
			break;
		}

		if (bpf_map_lookup_elem(protection_mapfd, key, value) == 0) {
			if (key->dev == 0xFFFFFFFFULL) {
				json_object *entry = json_object_new_object();

				json_object_object_add(
					entry, "global",
					json_object_new_string(
						"disable all umount"));
				json_object_object_add(
					entry, "action",
					json_object_new_uint64(*value));
				json_object_array_add(rules, entry);
			} else {
				json_object *entry = json_object_new_object();

				json_object_object_add(
					entry, "dev",
					json_object_new_uint64(key->dev));
				json_object_object_add(
					entry, "action",
					json_object_new_uint64(*value));
				json_object_array_add(rules, entry);
			}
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

json_object *ctforge_banumount_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.banumount_log.map_fd;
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

json_object *ctforge_banumount_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(banumount_help));
	return result;
}

json_object *ctforge_banumount_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = banumount_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (banumount_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		banumount_kern__destroy(skel);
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
			"banumount eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_banumount_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		banumount_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("banumount unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("banumount not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char banumount_meta_json[] =
	"{\"desc\":\"卸载封禁（阻止指定块设备 umount）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删卸载封禁\",\"forms\":[{\"title\":\"卸载封禁\",\"tokens\":[\"$path\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"块设备路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/dev/nvme0n1\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看封禁规则与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时封禁日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_banumount_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(banumount_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, banumount_meta_json, (int)len);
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
