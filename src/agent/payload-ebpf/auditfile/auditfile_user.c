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

#include "auditfile_skel.h"

static struct auditfile_kern *skel;
const char *auditfile_help =
	"\nauditfile help:\n"
	"  auditfile update PATH ACTION   # watch/unwatch file open events\n"
	"  auditfile dump                 # Show watched files and stats\n"
	"  auditfile log                  # Show log info (ring buffer fd)\n"
	"\n"
	"ACTION: 0=unwatch, 1=watch\n"
	"Records open events of watched files (dev+ino) as structured\n"
	"v1 records for the daemon event collector. Audit only, opens\n"
	"are never denied.\n";

struct watched_key {
	unsigned long long dev;
	unsigned long long ino;
};

static int get_dev_ino_by_path(const char *path,
			       unsigned long long *dev,
			       unsigned long long *ino)
{
	struct stat st;

	if (stat(path, &st) == -1) {
		perror("stat");
		return -1;
	}

	*dev = ((unsigned long long)major(st.st_dev) << 20) |
	       minor(st.st_dev);
	*ino = (unsigned long long)st.st_ino;

	printf("File %s: dev=%llu, ino=%llu\n", path, *dev, *ino);
	return 0;
}

json_object *ctforge_auditfile_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = auditfile_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (auditfile_kern__attach(skel)) {
		auditfile_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		return result;
	}

	for (key = 0; key < 2; key++)
		bpf_map_update_elem(skel->maps.stats.map_fd, &key,
				    &zero, BPF_ANY);

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(
		result, "msg",
		json_object_new_string(
			"auditfile eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_auditfile_exit(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	if (skel) {
		auditfile_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code",
				       json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "auditfile unloaded"));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "auditfile not loaded"));
	return result;
}

json_object *ctforge_auditfile_update(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	const char *path;
	char msg[160];
	struct watched_key key;
	__u32 value;
	int map_fd;
	int action;
	char *endptr;
	int err;

	if (!result)
		return NULL;
	if (argc != 4)
		goto usage;

	path = argv[2];

	/* strtol with full-string validation, matching the
	 * lockdown form: atoi("abc") silently yields 0 -- the
	 * unwatch action -- and atoi("1x") yields 1, so a typo'd
	 * action string would silently stop auditing the file
	 * and still report success.
	 */
	errno = 0;
	action = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0' ||
	    (action != 0 && action != 1)) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %s, should be 0 or 1",
			 argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	value = action ? 1 : 0;

	/* zero the whole key so padding bytes match the zeroed
	 * key built by the kern side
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

	map_fd = skel->maps.watched_files.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "Failed to get map fd"));
		return result;
	}

	err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
	if (err) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "Failed to update map"));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "%s watching %s",
		 action ? "Started" : "Stopped", path);
	json_object_object_add(result, "msg",
			       json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(auditfile_help));
	return result;
}

json_object *ctforge_auditfile_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *watched = json_object_new_array();
	json_object *stats = json_object_new_object();
	struct watched_key key, *prev = NULL;
	unsigned int num_elems = 0;
	int map_fd;
	__u32 watched_val;
	__u64 val;
	__u32 k;

	(void)argc;
	(void)argv;

	if (!result || !watched || !stats)
		goto err;

	map_fd = skel->maps.watched_files.map_fd;
	if (map_fd < 0)
		goto err;

	/* watched_files values are __u32: read them into a __u32 so the
	 * lookup syscall fills the whole variable. An oversized __u64
	 * buffer keeps stale stack bytes in its upper half and made
	 * unwatched (value 0) entries still show up as watched.
	 */
	while (bpf_map_get_next_key(map_fd, prev, &key) == 0) {
		if (bpf_map_lookup_elem(map_fd, &key, &watched_val) == 0 &&
		    watched_val) {
			json_object *entry = json_object_new_object();

			if (!entry)
				goto err;
			json_object_object_add(entry, "dev",
					       json_object_new_uint64(
						       key.dev));
			json_object_object_add(entry, "ino",
					       json_object_new_uint64(
						       key.ino));
			json_object_array_add(watched, entry);
			/* count active rules only, so watched_num always
			 * matches the watched array; an unwatched key
			 * stays in the map as a disabled (0) entry
			 */
			num_elems++;
		}
		prev = &key;
	}
	json_object_object_add(result, "watched", watched);
	json_object_object_add(result, "watched_num",
			       json_object_new_uint64(num_elems));

	map_fd = skel->maps.stats.map_fd;
	if (map_fd >= 0) {
		k = 0;
		if (bpf_map_lookup_elem(map_fd, &k, &val) == 0)
			json_object_object_add(
				stats, "open_events",
				json_object_new_uint64(val));
		k = 1;
		if (bpf_map_lookup_elem(map_fd, &k, &val) == 0)
			json_object_object_add(
				stats, "dropped_events",
				json_object_new_uint64(val));
	}
	json_object_object_add(result, "statistics", stats);
	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "auditfile statistics"));
	return result;
err:
	if (watched)
		json_object_put(watched);
	if (stats)
		json_object_put(stats);
	if (result) {
		json_object_object_add(result, "code",
				       json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(
					       "Failed to dump stats"));
	}
	return result;
}

json_object *ctforge_auditfile_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.auditfile_log.map_fd;
	if (map_fd >= 0) {
		json_object_object_add(result, "code",
				       json_object_new_int(0));
		json_object_object_add(result, "logmap",
				       json_object_new_int(map_fd));
		json_object_object_add(result, "msg",
				       json_object_new_string("show log"));
		return result;
	}
	json_object_object_add(result, "code",
			       json_object_new_int(-1));
	json_object_object_add(result, "logmap", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("map fd is not valid"));
	return result;
}

json_object *ctforge_auditfile_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();

	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(auditfile_help));
	return result;
}

/* ==== META-BEGIN ==== */
static const char auditfile_meta_json[] =
	"{\"desc\":\"文件打开审计（按 dev+ino 记录结构化事件）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删审计监控\",\"forms\":[{\"title\":\"审计监控\",\"tokens\":[\"$path\",\"$act\"],\"vars\":[{\"k\":\"path\",\"label\":\"文件路径\",\"type\":\"path\",\"req\":true,\"ph\":\"/etc/passwd\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"监控\"},{\"v\":\"0\",\"l\":\"取消\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看监控列表与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"审计日志（环缓冲）\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_auditfile_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(auditfile_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, auditfile_meta_json, (int)len);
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
