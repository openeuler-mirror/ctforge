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

#include "blp_skel.h"

static struct blp_kern *skel;
static const char *blp_help =
	"\nblp help info:\n"
	"    blp update FILEPATH LEVEL          # add/update file level\n"
	"    blp update USERNAME LEVEL          # add/update user level\n"
	"    blp dump                           # dump all settings\n"
	"\n"
	"LEVEL: 0-100 sensitivity level (higher = more secret)\n"
	"target starting with '/' is a file path, otherwise a user name\n"
	"BLP rules: no read up / no write down; unlabeled side is exempt\n";

static uid_t get_uid_by_username(const char *username)
{
	const struct passwd *pwd = getpwnam(username);

	if (pwd == NULL) {
		perror("getpwnam");
		return -1;
	}
	return pwd->pw_uid;
}

/* must match struct blp_file_key in blp_kern.c */
struct blp_file_key {
	unsigned long long dev;
	unsigned long long ino;
};

static int get_dev_ino_by_path(const char *path, struct blp_file_key *key)
{
	struct stat statbuf;

	if (stat(path, &statbuf) == -1) {
		perror("stat");
		return -1;
	}
	/* The hook keys on the in-kernel s_dev, which on this platform
	 * is encoded as (major << 20) | minor, while stat(2) reports
	 * the userspace encoding. Repack from stat's major/minor so
	 * map keys match the hook on any device, not only major-0
	 * ones (e.g. tmpfs) where both encodings coincide.
	 */
	key->dev = ((unsigned long long)major(statbuf.st_dev) << 20) |
		   minor(statbuf.st_dev);
	key->ino = statbuf.st_ino;
	return 0;
}

json_object *ctforge_blp_update(int argc, char **argv)
{
	/* update /PATH/TO/FILE level */
	/* update USERNAME      level */
	const char *target;
	int level;
	int target_id;
	int err;
	int map_fd;
	char *endptr;
	long val;
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;
	if (argc != 4)
		goto usage;

	target = argv[2];
	/* validate the level instead of letting atoi() silently store
	 * 0 (a real label) for non-numeric input
	 */
	errno = 0;
	val = strtol(argv[3], &endptr, 10);
	if (errno != 0 || endptr == argv[3] || *endptr != '\0' ||
	    val < 0 || val > 100) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid level %s (must be 0-100)",
			 argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	level = (int)val;
	if (strlen(target) == 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "useless target %s", target);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	if (strncmp(target, "/", 1) == 0) {
		/* this is file path */
		struct blp_file_key fkey = {};

		if (get_dev_ino_by_path(target, &fkey) < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "file %s not found!",
				 target);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		map_fd = skel->maps.blp_filepath.map_fd;
		if (map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg), "Failed to get map fd");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		err = bpf_map_update_elem(map_fd, &fkey, &level, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "%s Failed to update from map!",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg), "update file:%s level:%d ok", target,
			 level);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	target_id = get_uid_by_username(target);
	if (target_id < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "user %s not found! [%d]", target,
			 target_id);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	map_fd = skel->maps.blp_user.map_fd;
	err = bpf_map_update_elem(map_fd, &target_id, &level, BPF_ANY);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "%s Failed to update from map!",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "update user:%s level:%d ok!", target,
		 level);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg", json_object_new_string(blp_help));
	return result;
}

json_object *ctforge_blp_dump(int argc, char **argv)
{
	int filepath_mapfd, user_mapfd, stats_mapfd;
	void *key = NULL, *value = NULL, *prev_key = NULL;
	int err;
	unsigned int num_elems = 0;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *users = json_object_new_array();
	json_object *stats = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats || !users)
		goto err;

	key = malloc(sizeof(struct blp_file_key));
	value = malloc(4);
	if (!key || !value)
		goto err;

	filepath_mapfd = skel->maps.blp_filepath.map_fd;
	prev_key = NULL;

	while (1) {
		err = bpf_map_get_next_key(filepath_mapfd, prev_key, key);
		if (err) {
			break;
		}
		if (!bpf_map_lookup_elem(filepath_mapfd, key, value)) {
			struct blp_file_key *fk = key;
			json_object *entry = json_object_new_object();

			json_object_object_add(
				entry, "dev",
				json_object_new_uint64(fk->dev));
			json_object_object_add(
				entry, "ino",
				json_object_new_uint64(fk->ino));
			json_object_object_add(
				entry, "level",
				json_object_new_uint64(*(int *)value));
			json_object_array_add(rules, entry);
			/* Count entries actually added, so the
			 * rules_num always matches the rules array;
			 * a file rule deleted between the walk and
			 * the lookup would otherwise be counted.
			 */
			num_elems++;
		}
		prev_key = key;
	}
	json_object_object_add(result, "rules", rules);
	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));

	user_mapfd = skel->maps.blp_user.map_fd;
	prev_key = NULL;
	num_elems = 0;
	while (1) {
		err = bpf_map_get_next_key(user_mapfd, prev_key, key);
		if (err) {
			break;
		}
		if (!bpf_map_lookup_elem(user_mapfd, key, value)) {
			json_object *entry = json_object_new_object();

			json_object_object_add(
				entry, "userid",
				json_object_new_uint64(*(int *)key));
			json_object_object_add(
				entry, "level",
				json_object_new_uint64(*(int *)value));
			json_object_array_add(users, entry);
			/* Count entries actually added, so the
			 * user_num always matches the users array;
			 * a user rule deleted between the walk and
			 * the lookup would otherwise be counted.
			 */
			num_elems++;
		}
		prev_key = key;
	}
	json_object_object_add(result, "users", users);
	json_object_object_add(result, "user_num",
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

json_object *ctforge_blp_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.blp_log.map_fd;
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

json_object *ctforge_blp_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg", json_object_new_string(blp_help));
	return result;
}

json_object *ctforge_blp_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = blp_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (blp_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		blp_kern__destroy(skel);
		skel = NULL;
		return result;
	}

	for (key = 0; key < 3; key++)
		bpf_map_update_elem(skel->maps.stats.map_fd, &key, &zero,
				    BPF_ANY);

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(
		result, "msg",
		json_object_new_string("blp eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_blp_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		blp_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string("blp unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("blp not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char blp_meta_json[] =
	"{\"desc\":\"BLP 机密性强制（文件/用户级别）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"设置机密性级别\",\"forms\":[{\"title\":\"文件级别\",\"tokens\":[\"$path\",\"$level\"],\"vars\":[{\"k\":\"path\",\"label\":\"文件路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/etc/shadow\"},{\"k\":\"level\",\"label\":\"级别(0-100)\",\"type\":\"int\",\"req\":true}]},{\"title\":\"用户级别\",\"tokens\":[\"$user\",\"$level\"],\"vars\":[{\"k\":\"user\",\"label\":\"用户名\",\"type\":\"string\",\"req\":true,\"ph\":\"root\"},{\"k\":\"level\",\"label\":\"级别(0-100)\",\"type\":\"int\",\"req\":true}]}]},{\"name\":\"dump\",\"desc\":\"查看全部级别设置\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时违规日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_blp_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(blp_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, blp_meta_json, (int)len);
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
