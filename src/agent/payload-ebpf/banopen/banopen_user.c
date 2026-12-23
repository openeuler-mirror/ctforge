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

#include "banopen_skel.h"

static struct banopen_kern *skel;
const char *banopen_help =
	"\nbanopen help:\n"
	"  banopen update --global PATH ACTION      # Block/unblock file globally\n"
	"  banopen update --user PATH USER ACTION   # Block/unblock for specific user\n"
	"  banopen dump                             # Show all blocked files and stats\n"
	"  banopen log                              # Show log info\n"
	"\n"
	"ACTION: 0=unprotected, 1=protected\n";

struct file_open_target_key {
	unsigned long long dev;
	unsigned long long ino;
};

struct file_open_user_target_key {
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

json_object *ctforge_banopen_update(int argc, char **argv)
{
	const char *mode = NULL;
	const char *path = NULL;
	int action;
	int map_fd;
	int err;
	char *endptr;
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;
	if (argc != 5 && argc != 6)
		goto usage;

	mode = argv[2];
	if (strcmp(mode, "--global") == 0) {
		if (argc != 5)
			goto usage;
		path = argv[3];
		/* strtol with full-string validation, matching the
		 * lockdown form: atoi("abc") silently yields 0 -- the
		 * unprotected action -- and atoi("1x") yields 1, so a
		 * typo'd action string would silently unprotect the
		 * file and still report success. Reject out-of-domain
		 * values too: the help text promises ACTION is 0 or 1.
		 */
		errno = 0;
		action = (int)strtol(argv[4], &endptr, 10);
		if (errno || endptr == argv[4] || *endptr != '\0' ||
		    (action != 0 && action != 1)) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid action %s, should be 0 or 1",
				 argv[4]);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		struct file_open_target_key key;

		if (get_dev_ino_by_path(path, &key.dev, &key.ino) < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to get dev,inode from path %s",
				 path);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		__u32 value = action ? 1 : 0;

		map_fd = skel->maps.global_blocked_files.map_fd;
		if (map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(
				result, "msg",
				json_object_new_string(
					"Failed to get global_blocked_files map fd"));
			return result;
		}

		err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(
				result, "msg",
				json_object_new_string(
					"Failed to update global_blocked_files"));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "%s %s globally.",
			 action ? "Blocked" : "Unblocked", path);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;

	} else if (strcmp(mode, "--user") == 0) {
		if (argc != 6)
			goto usage;

		path = argv[3];
		const char *username = argv[4];
		uid_t uid = get_uid_by_name(username);

		/* Full-string strtol validation with a 0/1 domain
		 * check, as in the --global branch: atoi("abc")
		 * silently yields 0, the unprotected action, so a
		 * typo'd action string would silently unprotect the
		 * file for the user and still report success.
		 */
		errno = 0;
		action = (int)strtol(argv[5], &endptr, 10);
		if (errno || endptr == argv[5] || *endptr != '\0' ||
		    (action != 0 && action != 1)) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid action %s, should be 0 or 1",
				 argv[5]);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		if (uid == (uid_t)-1) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Invalid uid : %d", uid);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		struct file_open_user_target_key key;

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
		__u32 value = action ? 1 : 0;

		map_fd = skel->maps.user_blocked_files.map_fd;
		if (map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(
				result, "msg",
				json_object_new_string(
					"Failed to get user_blocked_files map fd"));
			return result;
		}

		err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(
				result, "msg",
				json_object_new_string(
					"Failed to update user_blocked_files"));
			return result;
		}

		if (action == 1) {
			json_object_object_add(result, "code",
					       json_object_new_int(0));
			snprintf(msg, sizeof(msg),
				 "Successfully protected file: %s", path);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "Successfully unprotected file: %s",
			 path);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(banopen_help));
	return result;
}

json_object *ctforge_banopen_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *global_blocked = json_object_new_array();
	json_object *user_blocked = json_object_new_array();
	json_object *stats = json_object_new_object();
	char msg[216];
	int err;
	unsigned int num_elems;
	int map_fd;
	struct file_open_target_key key, *prev = NULL;
	__u32 val;
	(void)argc;
	(void)argv;

	if (!result || !global_blocked || !user_blocked || !stats)
		goto err;

	map_fd = skel->maps.global_blocked_files.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(global_blocked);
		json_object_put(user_blocked);
		json_object_put(stats);
		return result;
	}

	num_elems = 0;

	while (1) {
		err = bpf_map_get_next_key(map_fd, prev, &key);
		if (err) {
			break;
		}
		if (!bpf_map_lookup_elem(map_fd, &key, &val)) {
			unsigned int maj = (key.dev >> 20) & 0xfff;
			unsigned int min = key.dev & 0xfffff;
			json_object *entry = json_object_new_object();

			json_object_object_add(entry, "dev",
					       json_object_new_uint64(key.dev));
			json_object_object_add(entry, "major",
					       json_object_new_int(maj));
			json_object_object_add(entry, "minor",
					       json_object_new_int(min));
			json_object_object_add(entry, "ino",
					       json_object_new_uint64(key.ino));

			json_object_array_add(global_blocked, entry);
			/* Count entries actually added, so
			 * global_blocked_num always matches the
			 * global_blocked array; a blocked file deleted
			 * between the walk and the lookup would
			 * otherwise be counted.
			 */
			num_elems++;
		}
		prev = &key;
	}

	json_object_object_add(result, "global_blocked", global_blocked);
	json_object_object_add(result, "global_blocked_num",
			       json_object_new_uint64(num_elems));

	num_elems = 0;
	map_fd = skel->maps.user_blocked_files.map_fd;
	if (map_fd >= 0) {
		struct file_open_user_target_key ukey, *uprev = NULL;

		while (bpf_map_get_next_key(map_fd, uprev, &ukey) == 0) {
			if (bpf_map_lookup_elem(map_fd, &ukey, &val) == 0 &&
			    val) {
				unsigned int maj = (ukey.dev >> 20) & 0xfff;
				unsigned int min = ukey.dev & 0xfffff;

				json_object *entry = json_object_new_object();

				json_object_object_add(
					entry, "dev",
					json_object_new_uint64(ukey.dev));
				json_object_object_add(
					entry, "major",
					json_object_new_int(maj));
				json_object_object_add(
					entry, "minor",
					json_object_new_int(min));
				json_object_object_add(
					entry, "ino",
					json_object_new_uint64(ukey.ino));
				json_object_object_add(
					entry, "uid",
					json_object_new_uint64(ukey.uid));

				json_object_array_add(user_blocked, entry);
				/* Count entries actually added, so
				 * user_blocked_num always matches the
				 * user_blocked array; a user rule deleted
				 * between the walk and the lookup would
				 * otherwise be counted.
				 */
				num_elems++;
			}
			uprev = &ukey;
		}
	}
	json_object_object_add(result, "user_blocked", user_blocked);
	json_object_object_add(result, "user_blocked_num",
			       json_object_new_uint64(num_elems));

	map_fd = skel->maps.stats.map_fd;
	if (map_fd >= 0) {
		__u64 count;
		__u32 stat_key;

		stat_key = 0;
		if (bpf_map_lookup_elem(map_fd, &stat_key, &count) == 0)
			json_object_object_add(stats, "file_open_attempts",
					       json_object_new_uint64(count));

		stat_key = 1;
		if (bpf_map_lookup_elem(map_fd, &stat_key, &count) == 0)
			json_object_object_add(stats, "blocked_opens",
					       json_object_new_uint64(count));

		stat_key = 2;
		if (bpf_map_lookup_elem(map_fd, &stat_key, &count) == 0)
			json_object_object_add(stats, "allowed_opens",
					       json_object_new_uint64(count));
	}
	json_object_object_add(result, "statistics", stats);

	return result;
err:
	if (user_blocked) {
		json_object_put(user_blocked);
		user_blocked = NULL;
	}
	if (global_blocked) {
		json_object_put(global_blocked);
		global_blocked = NULL;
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
json_object *ctforge_banopen_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	int map_fd = skel->maps.banopen_log.map_fd;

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

json_object *ctforge_banopen_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(banopen_help));
	return result;
}

json_object *ctforge_banopen_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = banopen_kern__open_and_load();
	if (!skel) {
		fprintf(stderr, "[banopen] open_and_load failed\n");
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (banopen_kern__attach(skel)) {
		banopen_kern__destroy(skel);
		/* the global must not dangle: exit() would destroy twice */
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));

		return result;
	}

	for (key = 0; key < 3; key++)
		bpf_map_update_elem(skel->maps.stats.map_fd, &key, &zero,
				    BPF_ANY);

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(
		result, "msg",
		json_object_new_string(
			"banopen eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_banopen_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;

	if (skel) {
		banopen_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("banopen unloaded"));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("banopen not loaded"));

	return result;
}

/* ==== META-BEGIN ==== */
static const char banopen_meta_json[] =
	"{\"desc\":\"文件打开封禁（全局/按用户）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删打开封禁\",\"forms\":[{\"title\":\"全局封禁\",\"tokens\":[\"--global\",\"$path\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"文件路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/etc/passwd\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]},{\"title\":\"按用户封禁\",\"tokens\":[\"--user\",\"$path\",\"$user\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"文件路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/etc/passwd\"},{\"k\":\"user\",\"label\":\"用户名\",\"type\":\"string\",\"req\":true,\"ph\":\"root\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看封禁清单与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时封禁日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_banopen_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(banopen_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, banopen_meta_json, (int)len);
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
