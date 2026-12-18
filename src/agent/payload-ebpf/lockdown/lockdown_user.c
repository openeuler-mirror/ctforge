#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "lockdown_skel.h"

static struct lockdown_kern *skel;
static const char *lockdown_help =
	"\nlockdown help:\n"
	"  lockdown update REASON ACTION        # enable/disable enforcement\n"
	"  lockdown dump                     # show enforced reasons\n"
	"  lockdown log                      # show log info\n"
	"\n"
	"Common REASON values: module_signature, kexec, hibernation, devmem\n"
	"\n"
	"ACTION: 0=unprotected, 1=protected\n";

/* Map lockdown reason names to enum values (include/linux/security.h).
 * Values must match the enum of the kernel this module is built against
 * (see vmlinux.h): this build has LOCKDOWN_XEN_USER_ACTIONS at 20, so
 * every reason from INTEGRITY_MAX onward is shifted by one compared to
 * pre-XEN kernels. The _MAX markers and reasons with no call site on
 * this platform are intentionally not offered for enforcement.
 */
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))

static const struct {
	const char *name;
	int value;
} lockdown_reasons[] = {
	{ "module_signature", 1 },
	{ "devmem", 2 },
	{ "efi_test", 3 },
	{ "kexec", 4 },
	{ "hibernation", 5 },
	{ "pci_access", 6 },
	{ "ioport", 7 },
	{ "msr", 8 },
	{ "acpi_tables", 9 },
	{ "device_tree", 10 },
	{ "pcmcia_cis", 11 },
	{ "tiocsserial", 12 },
	{ "module_params", 13 },
	{ "mmiotrace", 14 },
	{ "debugfs", 15 },
	{ "xmon_wr", 16 },
	{ "bpf_write_user", 17 },
	{ "dbg_write_kernel", 18 },
	{ "rtas_error_injection", 19 },
	/* skip: XEN_USER_ACTIONS(20), INTEGRITY_MAX(21) markers; the
	 * kernel never calls security_locked_down() with a marker.
	 */
	{ "kcore", 22 },
	{ "kprobes", 23 },
	{ "bpf_read_kernel", 24 },
	{ "dbg_read_kernel", 25 },
	{ "perf", 26 },
	{ "tracefs", 27 },
	{ "xmon_rw", 28 },
	{ "xfrm_secret", 29 },
	/* skip: CONFIDENTIALITY_MAX(30) marker */
};

#define NUM_LOCKDOWN_REASONS ARRAY_SIZE(lockdown_reasons)

static int parse_lockdown_reason(const char *name)
{
	size_t i;

	for (i = 0; i < NUM_LOCKDOWN_REASONS; i++) {
		if (strcmp(name, lockdown_reasons[i].name) == 0)
			return lockdown_reasons[i].value;
	}
	return -1;
}

json_object *ctforge_lockdown_update(int argc, char **argv)
{
	const char *reason_str;
	int reason_val;
	__u32 enable;
	char *endptr;
	int map_fd;
	int err;
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	reason_str = argv[2];

	/* strtol with full-string validation: atoi("1x") silently yields 1
	 * (enabling enforcement by accident) while atoi("abc") yields 0
	 * (silently disabling it).
	 */
	errno = 0;
	enable = (__u32)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0' ||
	    (enable != 0 && enable != 1)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid action %s, should be 0 or 1",
			 argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	reason_val = parse_lockdown_reason(reason_str);
	if (reason_val < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Unknown lockdown reason: %s",
			 reason_str);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	map_fd = skel->maps.enforced_reasons.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Failed to get enforced_reasons map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (enable == 0) {
		err = bpf_map_delete_elem(map_fd, &reason_val);
		if (err && errno != ENOENT) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to update enforced_reasons map");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "Disabled lockdown enforcement for '%s'", reason_str);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	__u32 val = 1;

	err = bpf_map_update_elem(map_fd, &reason_val, &val, BPF_ANY);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Failed to update enforced_reasons map");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "Enabled lockdown enforcement for '%s'",
		 reason_str);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(lockdown_help));
	return result;
}

json_object *ctforge_lockdown_dump(int argc, char **argv)
{
	int map_fd;
	int key, prev_key;
	int *prev_key_ptr = NULL;
	__u32 val;
	int err;
	size_t i;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char msg[216];
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;

	map_fd = skel->maps.enforced_reasons.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	while (1) {
		err = bpf_map_get_next_key(map_fd, prev_key_ptr, &key);
		if (err) {
			if (errno == ENOENT)
				err = 0;
			break;
		}
		if (!bpf_map_lookup_elem(map_fd, &key, &val)) {
			const char *name = "unknown";
			json_object *entry = json_object_new_object();

			for (i = 0; i < NUM_LOCKDOWN_REASONS; i++) {
				if (lockdown_reasons[i].value == key) {
					name = lockdown_reasons[i].name;
					break;
				}
			}
			json_object_object_add(entry, "name",
					       json_object_new_string(name));
			json_object_object_add(entry, "action",
					       json_object_new_uint64(val));
			json_object_array_add(rules, entry);
		}
		prev_key = key;
		prev_key_ptr = &prev_key;
	}
	json_object_object_add(result, "rules", rules);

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

json_object *ctforge_lockdown_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.lockdown_log.map_fd;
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

json_object *ctforge_lockdown_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(lockdown_help));
	return result;
}

json_object *ctforge_lockdown_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = lockdown_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (lockdown_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		lockdown_kern__destroy(skel);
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
			"lockdown eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_lockdown_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		lockdown_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("lockdown unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("lockdown not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char lockdown_meta_json[] =
	"{\"desc\":\"内核 lockdown 场景加固（按 REASON 启停）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"按场景启停\",\"forms\":[{\"title\":\"场景加固\",\"tokens\":[\"$reason\",\"$act\"],\"vars\":[{\"k\":\"reason\",\"label\":\"场景\",\"type\":\"string\",\"req\":true,\"ph\":\"module_signature/kexec/hibernation/devmem\"},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"防护\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}],\"policy\":{\"list\":\"rules\",\"row\":{\"name\":\"reason\"},\"fix\":{\"act\":\"0\"}}},{\"name\":\"dump\",\"desc\":\"查看已加固场景\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_lockdown_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(lockdown_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, lockdown_meta_json, (int)len);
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
