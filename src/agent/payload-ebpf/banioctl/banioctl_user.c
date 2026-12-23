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

#include "banioctl_skel.h"

static struct banioctl_kern *skel;
const char *banioctl_help =
	"\nbanioctl help:\n"
	"  banioctl update --global PATH ACTION      # Block/unblock globally\n"
	"  banioctl update --user PATH USER ACTION   # Per-user block\n"
	"  banioctl global ACTION                    # Enable/disable all ioctl\n"
	"  banioctl dump                             # Show rules\n"
	"  banioctl log                              # Live logs\n"
	"\n"
	"ACTION: 0=unprotected, 1=protected\n";

struct file_ioctl_target_key {
	unsigned long long dev;
	unsigned long long ino;
};

struct file_ioctl_user_target_key {
	unsigned long long dev;
	unsigned long long ino;
	unsigned int uid;
};

static int get_dev_ino_by_path(const char *path, unsigned long long *dev,
			       unsigned long long *ino)
{
	struct stat st;

	if (stat(path, &st) == -1) {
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

static uid_t get_uid_by_name(const char *username)
{
	const struct passwd *pw = getpwnam(username);

	if (!pw) {
		fprintf(stderr, "User '%s' not found\n", username);
		return (uid_t)-1;
	}
	return pw->pw_uid;
}

json_object *ctforge_banioctl_update(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;

	if (argc != 5 && argc != 6)
		goto usage;

	const char *mode = argv[2];
	int map_fd, err;
	__u32 value;

	if (strcmp(mode, "--global") == 0) {
		if (argc != 5)
			goto usage;
		const char *path = argv[3];
		int action;
		char *endptr;

		/* strtol with full-string validation, matching the
		 * lockdown form: atoi("abc") silently yields 0 -- the
		 * unprotected action -- and atoi("1x") yields 1, so a
		 * typo'd action string would silently unprotect the
		 * file and still report success. The domain check
		 * below now only sees well-formed integers.
		 */
		errno = 0;
		action = (int)strtol(argv[4], &endptr, 10);
		if (errno || endptr == argv[4] || *endptr != '\0') {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid action %s, should be 0 or 1",
				 argv[4]);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		if (action < 0 || action > 1)
			goto usage;

		struct file_ioctl_target_key key;

		if (get_dev_ino_by_path(path, &key.dev, &key.ino) < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Invalid path (dev,ino): %s",
				 path);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		value = action ? 1 : 0;
		map_fd = skel->maps.global_blocked_files.map_fd;
		if (map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to get global map fd");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Update failed: %s",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "path %s %s for all user", path,
			 action ? "blocked" : "unblocked");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;

	} else if (strcmp(mode, "--user") == 0) {
		if (argc != 6)
			goto usage;
		const char *path = argv[3];
		const char *user = argv[4];
		int action;
		char *endptr;

		/* Full-string strtol validation as in the --global
		 * branch: atoi("abc") silently yields 0, the unblock
		 * action, so a typo'd action string would silently
		 * unblock the file for the user and still report
		 * success. The domain check below now only sees
		 * well-formed integers.
		 */
		errno = 0;
		action = (int)strtol(argv[5], &endptr, 10);
		if (errno || endptr == argv[5] || *endptr != '\0') {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid action %s, should be 0 or 1",
				 argv[5]);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		if (action != 0 && action != 1) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid action %d, should be 0 or 1", action);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		uid_t uid = get_uid_by_name(user);

		if (uid == (uid_t)-1) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Invalid uid : %d", uid);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		struct file_ioctl_user_target_key key;

		/* zero the whole key: the struct has trailing padding
		 * bytes that must match the zeroed key used by kern
		 */
		memset(&key, 0, sizeof(key));

		if (get_dev_ino_by_path(path, &key.dev, &key.ino) < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to get dev,inode from path %s", path);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		key.uid = uid;

		value = action ? 1 : 0;
		map_fd = skel->maps.user_blocked_files.map_fd;
		if (map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Failed to get user map fd");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Update failed: %s",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "path [%s] %s for user %s (UID=%u)",
			 path, action ? "blocked" : "unblocked", user, uid);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(-1));
	snprintf(msg, sizeof(msg), "Invalid mode: %s", mode);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(banioctl_help));
	return result;
}

json_object *ctforge_banioctl_global(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;

	if (argc != 3)
		goto usage;

	int action;
	char *endptr;

	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- which
	 * disables the global ioctl protection -- and atoi("1x")
	 * yields 1, so a typo'd action string would silently
	 * disable the protection and still report success. The
	 * domain check below now only sees well-formed integers.
	 */
	errno = 0;
	action = (int)strtol(argv[2], &endptr, 10);
	if (errno || endptr == argv[2] || *endptr != '\0') {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %s, should be 0 or 1",
			 argv[2]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (action != 0 && action != 1) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %d, should be 0 or 1", action);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	__u32 key = 0, val = action;
	int map_fd = skel->maps.global_protection.map_fd;

	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Failed to access global_protection map");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (bpf_map_update_elem(map_fd, &key, &val, BPF_ANY)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Failed to set global protection: %s",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "Global ioctl protection %s.\n",
		 action ? "enabled" : "disabled");
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(banioctl_help));
	return result;
}

json_object *ctforge_banioctl_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *path_rules = json_object_new_array();
	json_object *user_rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char msg[216];
	int num_elems = 0;
	__u32 val;
	struct file_ioctl_target_key key, *prev = NULL;
	(void)argc;
	(void)argv;

	if (!result || !path_rules || !user_rules || !stats)
		goto err;

	int map_fd = skel->maps.global_blocked_files.map_fd;

	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(path_rules);
		json_object_put(user_rules);
		json_object_put(stats);
		return result;
	}

	while (bpf_map_get_next_key(map_fd, prev, &key) == 0) {
		if (bpf_map_lookup_elem(map_fd, &key, &val) == 0 && val) {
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
			json_object_array_add(path_rules, entry);
			num_elems++;
		}
		prev = &key;
	}
	json_object_object_add(result, "path_rules", path_rules);
	json_object_object_add(result, "path_rules_num",
			       json_object_new_uint64(num_elems));

	num_elems = 0;
	map_fd = skel->maps.user_blocked_files.map_fd;
	if (map_fd >= 0) {
		struct file_ioctl_user_target_key ukey, *uprev = NULL;

		while (bpf_map_get_next_key(map_fd, uprev, &ukey) == 0) {
			if (bpf_map_lookup_elem(map_fd, &ukey, &val) == 0 &&
			    val) {
				unsigned int major = (ukey.dev >> 20) & 0xfff;
				unsigned int minor = ukey.dev & 0xfffff;
				json_object *entry = json_object_new_object();

				json_object_object_add(
					entry, "dev",
					json_object_new_uint64(ukey.dev));
				json_object_object_add(
					entry, "major",
					json_object_new_uint64(major));
				json_object_object_add(
					entry, "minor",
					json_object_new_uint64(minor));
				json_object_object_add(
					entry, "inode",
					json_object_new_uint64(ukey.ino));
				json_object_object_add(
					entry, "userid",
					json_object_new_uint64(ukey.uid));
				json_object_array_add(user_rules, entry);
				num_elems++;
			}
			uprev = &ukey;
		}
	}
	json_object_object_add(result, "user_rules", user_rules);
	json_object_object_add(result, "user_rules_num",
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
	return result;
err:
	if (path_rules) {
		json_object_put(path_rules);
		path_rules = NULL;
	}
	if (user_rules) {
		json_object_put(user_rules);
		user_rules = NULL;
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

json_object *ctforge_banioctl_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.banioctl_log.map_fd;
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

json_object *ctforge_banioctl_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(banioctl_help));
	return result;
}

json_object *ctforge_banioctl_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;
	/* global_protection is a single-entry ARRAY map: index 0 must
	 * be written explicitly, not with the uninitialized key the
	 * stats loop below reuses
	 */
	__u32 key = 0;
	__u64 zero = 0;

	if (!result)
		return NULL;

	skel = banioctl_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (banioctl_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		banioctl_kern__destroy(skel);
		skel = NULL;
		return result;
	}

	bpf_map_update_elem(skel->maps.global_protection.map_fd, &key,
			    &zero, BPF_ANY);
	for (key = 0; key < 3; key++)
		bpf_map_update_elem(skel->maps.stats.map_fd, &key, &zero,
				    BPF_ANY);

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(
		result, "msg",
		json_object_new_string(
			"banioctl eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_banioctl_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		banioctl_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("banioctl unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("banioctl not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char banioctl_meta_json[] =
	"{\"desc\":\"ioctl 封禁（全局/按用户）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删 ioctl 封禁\",\"forms\":[{\"title\":\"全局封禁\",\"tokens\":[\"--global\",\"$path\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"设备路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/dev/mem\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]},{\"title\":\"按用户封禁\",\"tokens\":[\"--user\",\"$path\",\"$user\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"设备路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/dev/mem\"},{\"k\":\"user\",\"label\":\"用户名\",\"type\":\"string\",\"req\":true,\"ph\":\"root\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看封禁规则\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时封禁日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_banioctl_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(banioctl_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, banioctl_meta_json, (int)len);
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
