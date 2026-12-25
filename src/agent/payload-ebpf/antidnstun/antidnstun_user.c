#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <net/if.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/pkt_cls.h>
#include <pthread.h>

#include "antidnstun_skel.h"

static struct antidnstun_kern *skel;
static const char *antidnstun_help =
	"\nantidnstun help info:\n"
	"  antidnstun update attach <ifname> # Attach to interface egress\n"
	"  antidnstun update detach <ifname> # Detach from interface egress\n"
	"  antidnstun update maxdns <size>   # Set max DNS payload bytes (0 disables)\n"
	"  antidnstun dump                   # Show current config and stats\n"
	"  antidnstun log                    # Watch real-time events\n"
	"\n"
	"Examples:\n"
	"  antidnstun update attach eth0     # Enable monitoring on eth0 egress\n"
	"  antidnstun update maxdns 512      # Block DNS queries >512 bytes\n";

struct tc_entry {
	char ifname[IF_NAMESIZE];
	unsigned int ifindex;
	enum bpf_tc_attach_point attach_point;
	struct tc_entry *next;
};

static struct tc_entry *g_tc_list_head;
static pthread_mutex_t g_tc_list_lock = PTHREAD_MUTEX_INITIALIZER;

static int execute_tc_detach(const char *ifname, unsigned int ifindex)
{
	struct bpf_tc_hook hook = {};
	int err;

	hook.sz = sizeof(hook);
	hook.ifindex = ifindex;

	fprintf(stdout,
		"Info: Destroying TC hook (clsact qdisc) on %s (ifindex=%u)...\n",
		ifname, ifindex);

	/* bpf_tc_hook_destroy() with a single attach point only flushes
	 * the filters and leaves the clsact qdisc installed; the
	 * combined INGRESS|EGRESS point is what deletes the qdisc
	 * itself, restoring the pre-attach qdisc state.
	 */
	hook.attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS;

	err = bpf_tc_hook_destroy(&hook);
	if (err && err != -ENOENT) {
		fprintf(stderr,
			"Warning: Failed to destroy TC hook on %s: %s\n",
			ifname, strerror(-err));
		return -1;
	}

	return 0;
}

static void tc_list_add(const char *ifname, unsigned int ifindex,
			enum bpf_tc_attach_point point)
{
	pthread_mutex_lock(&g_tc_list_lock);
	struct tc_entry *curr = g_tc_list_head;

	while (curr) {
		if (curr->ifindex == ifindex && curr->attach_point == point) {
			fprintf(stderr,
				"Debug: TC hook for %s already tracked.\n",
				ifname);
			pthread_mutex_unlock(&g_tc_list_lock);
			return;
		}
		curr = curr->next;
	}

	struct tc_entry *new_node = (struct tc_entry *)malloc(sizeof(struct tc_entry));

	if (!new_node) {
		fprintf(stderr,
			"Error: Memory allocation failed for TC list.\n");
		pthread_mutex_unlock(&g_tc_list_lock);
		return;
	}

	snprintf(new_node->ifname, sizeof(new_node->ifname), "%s", ifname);
	new_node->ifname[IF_NAMESIZE - 1] = '\0';
	new_node->ifindex = ifindex;
	new_node->attach_point = point;
	new_node->next = g_tc_list_head;
	g_tc_list_head = new_node;

	fprintf(stdout, "Info: Added %s (egress) to TC tracking list.\n",
		ifname);
	pthread_mutex_unlock(&g_tc_list_lock);
}

static void tc_list_remove(const char *ifname, enum bpf_tc_attach_point point)
{
	pthread_mutex_lock(&g_tc_list_lock);
	struct tc_entry *curr = g_tc_list_head;
	struct tc_entry *prev = NULL;

	while (curr) {
		if (strcmp(curr->ifname, ifname) == 0 &&
		    curr->attach_point == point) {
			if (prev)
				prev->next = curr->next;
			else
				g_tc_list_head = curr->next;

			free(curr);
			fprintf(stdout,
				"Info: Removed %s from TC tracking list.\n",
				ifname);
			pthread_mutex_unlock(&g_tc_list_lock);
			return;
		}
		prev = curr;
		curr = curr->next;
	}

	pthread_mutex_unlock(&g_tc_list_lock);
}

static void tc_list_cleanup_all(void)
{
	pthread_mutex_lock(&g_tc_list_lock);
	fprintf(stdout, "Info: Cleaning up all tracked TC hooks on exit...\n");

	struct tc_entry *curr = g_tc_list_head;

	while (curr) {
		struct tc_entry *next = curr->next;

		execute_tc_detach(curr->ifname, curr->ifindex);

		free(curr);
		curr = next;
	}
	g_tc_list_head = NULL;

	pthread_mutex_unlock(&g_tc_list_lock);
	fprintf(stdout, "Info: TC cleanup complete.\n");
}

/**
 * ctforge_antidnstun_update - Update runtime configuration or attach BPF program.
 *
 * Supported subcommands:
 *   - update maxdns <size>: Set maximum allowed DNS UDP payload size (0 = disable).
 *   - update attach <ifname>: Attach BPF program to egress of <ifname>.
 *
 * Returns: 0 on success, non-zero on error.
 */
json_object *ctforge_antidnstun_update(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	char msg[128];
	unsigned int size;
	int map_fd;
	uint32_t key = 0;

	if (!result)
		return NULL;
	if (argc != 4)
		goto usage;

	const char *target = argv[2];

	if (strcmp(target, "maxdns") == 0) {
		char *endptr;
		unsigned long val;

		/* strtoul with a NULL endptr has no failure mode:
		 * "abc" folds to 0 -- which DISABLES the payload
		 * limit (0 = disable) -- and values past 32 bits
		 * truncate through the cast so the post-cast range
		 * check misses them. Validate the full string and
		 * the long value before the cast.
		 */
		errno = 0;
		val = strtoul(argv[3], &endptr, 10);
		if (errno || endptr == argv[3] || *endptr != '\0' ||
		    val > 65535) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid size: %s (must be <= 65535)",
				 argv[3]);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		size = (unsigned int)val;

		map_fd = skel->maps.max_dns_size.map_fd;
		if (map_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to get max_dns_size map fd");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		int err = bpf_map_update_elem(map_fd, &key, &size, BPF_ANY);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to update max_dns_size: %s",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "set max DNS payload size to %u bytes", size);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;

	} else if (strcmp(target, "attach") == 0) {
		const char *ifname = argv[3];

		struct bpf_tc_hook hook = {};
		struct bpf_tc_opts opts = {};
		int prog_fd, err;

		prog_fd = skel->progs.dns_tunnel_detect.prog_fd;
		if (prog_fd < 0) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to get program fd");
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		/* Initialize TC hook for egress on the specified interface */
		hook.sz = sizeof(hook);
		hook.ifindex = if_nametoindex(ifname);
		if (!hook.ifindex) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid or unknown interface name: %s",
				 ifname);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		hook.attach_point = BPF_TC_EGRESS;

		/* Create clsact qdisc (idempotent; succeeds if already exists) */
		err = bpf_tc_hook_create(&hook);
		if (err && err != -EEXIST) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to create clsact qdisc on %s: %s",
				 ifname, strerror(-err));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		/* Attach the BPF program to the egress hook.  No
		 * opts.flags is needed: libbpf's bpf_tc_attach() only
		 * accepts BPF_TC_F_REPLACE there and always sets the
		 * direct-action flag itself, which is what makes the
		 * kernel honour the program's TC_ACT_* verdicts.
		 */
		opts.sz = sizeof(opts);
		opts.prog_fd = prog_fd;

		err = bpf_tc_attach(&hook, &opts);
		if (err) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(
				msg, sizeof(msg),
				"Failed to attach BPF program to %s egress: %s",
				ifname, strerror(-err));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		tc_list_add(ifname, hook.ifindex, BPF_TC_EGRESS);
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "Successfully attached BPF program to %s egress",
			 ifname);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	} else if (strcmp(target, "detach") == 0) {
		const char *ifname = argv[3];
		unsigned int ifindex;
		struct bpf_tc_hook hook = {};
		int err;

		ifindex = if_nametoindex(ifname);
		if (!ifindex) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Invalid or unknown interface name: %s",
				 ifname);
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		hook.sz = sizeof(hook);
		hook.ifindex = ifindex;
		/* Single-point destroy only flushes filters; the combined
		 * point deletes the clsact qdisc itself (see
		 * execute_tc_detach).
		 */
		hook.attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS;

		err = bpf_tc_hook_destroy(&hook);

		if (err) {
			if (err == -ENOENT) {
				json_object_object_add(result, "code",
						       json_object_new_int(0));
				snprintf(
					msg, sizeof(msg),
					"Interface %s has no clsact qdisc (already detached?)",
					ifname);
				json_object_object_add(
					result, "msg",
					json_object_new_string(msg));

				tc_list_remove(ifname, BPF_TC_EGRESS);
				return result;
			}

			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to detach BPF program from %s: %s",
				 ifname, strerror(-err));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}

		tc_list_remove(ifname, BPF_TC_EGRESS);

		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "Successfully detached BPF program from %s egress",
			 ifname);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	snprintf(msg, sizeof(msg), "Unsupported target: %s", target);
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(antidnstun_help));
	return result;
}

/**
 * ctforge_antidnstun_dump - Dump current configuration and statistics from BPF maps.
 *
 * Returns: Dynamically allocated string containing formatted info, or NULL on error.
 */
json_object *ctforge_antidnstun_dump(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char msg[128];
	int config_map_fd;
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;
	// Read max_dns_size configuration
	config_map_fd = skel->maps.max_dns_size.map_fd;
	if (config_map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}

	uint32_t key = 0, max_size = 0;

	/* The array map always answers key 0 with a zero-initialised
	 * value, so a failed lookup is practically unreachable; a value
	 * of 0 means the kernel hook enforces no size limit.  Report
	 * that state honestly instead of implying a "0 bytes" threshold
	 * that would block every query.
	 */
	if (bpf_map_lookup_elem(config_map_fd, &key, &max_size) == 0 &&
	    max_size > 0) {
		snprintf(msg, sizeof(msg), "Max DNS payload size: %u bytes",
			 max_size);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
	} else {
		snprintf(msg, sizeof(msg),
			 "max dns size not set (enforcement disabled)");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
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

	/* The tracking list the update attach/detach paths maintain
	 * is the module's own record of the attach state the help
	 * text and the meta desc promise ("查看挂载与统计"): walk it
	 * under the list lock and serve one entry per attach so the
	 * UI can see it. The walk only reads fields that never
	 * change after insertion, and each json entry owns its own
	 * allocations, so no entry can vanish mid-walk.
	 */
	pthread_mutex_lock(&g_tc_list_lock);
	{
		const struct tc_entry *curr;

		for (curr = g_tc_list_head; curr; curr = curr->next) {
			json_object *entry = json_object_new_object();

			if (!entry)
				continue;
			json_object_object_add(entry, "ifname",
					       json_object_new_string(curr->ifname));
			json_object_object_add(entry, "ifindex",
					       json_object_new_int((int)curr->ifindex));
			json_object_array_add(rules, entry);
		}
	}
	pthread_mutex_unlock(&g_tc_list_lock);

	json_object_object_add(result, "rules", rules);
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

json_object *ctforge_antidnstun_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.antidnstun_log.map_fd;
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

json_object *ctforge_antidnstun_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(antidnstun_help));
	return result;
}

json_object *ctforge_antidnstun_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	g_tc_list_head = NULL;
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	skel = antidnstun_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (antidnstun_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		antidnstun_kern__destroy(skel);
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
			"antidnstun eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_antidnstun_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		tc_list_cleanup_all();
		antidnstun_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("antidnstun unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("antidnstun not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char antidnstun_meta_json[] =
	"{\"desc\":\"DNS 隧道检测（egress 限长 + 白名单统计）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"调整检测配置\",\"forms\":[{\"title\":\"挂载网卡\",\"tokens\":[\"attach\",\"$if\"],\"vars\":[{\"k\":\"if\",\"label\":\"网卡名\",\"type\":\"string\",\"req\":true,\"ph\":\"eth0\"}]},{\"title\":\"卸载网卡\",\"tokens\":[\"detach\",\"$if\"],\"vars\":[{\"k\":\"if\",\"label\":\"网卡名\",\"type\":\"string\",\"req\":true,\"ph\":\"eth0\"}]},{\"title\":\"DNS 报文上限\",\"tokens\":[\"maxdns\",\"$size\"],\"vars\":[{\"k\":\"size\",\"label\":\"最大字节数\",\"type\":\"int\",\"req\":true,\"ph\":\"512，0 关闭\"}]}]},{\"name\":\"dump\",\"desc\":\"查看挂载与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时检测日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_antidnstun_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(antidnstun_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, antidnstun_meta_json, (int)len);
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
