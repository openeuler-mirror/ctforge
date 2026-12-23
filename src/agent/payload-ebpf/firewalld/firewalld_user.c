#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <asm/unistd.h>
#include <errno.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <arpa/inet.h>
#include <json-c/json.h>
#include <pthread.h>
#include "firewalld_skel.h"

static struct firewalld_kern *skel;
static const char *firewalld_help =
	"\nfirewalld help info:\n"
	"firewalld attach Ethernet      # attach eBPF to specific ethernet\n"
	"firewalld detach Ethernet      # detach eBPF from specific ethernet\n"
	"firewalld update whitelist IP  # add ip to whitelist\n"
	"firewalld update blacklist IP  # add ip to blacklist\n"
	"firewalld dump                 # show all config\n"
	"firewalld log                  # show log\n"
	"firewalld help                 # show help info\n";

struct xdp_entry {
	char ifname[IF_NAMESIZE];
	unsigned int ifindex;
	struct xdp_entry *next;
};

static struct xdp_entry *g_xdp_list_head;
static pthread_mutex_t g_xdp_list_lock = PTHREAD_MUTEX_INITIALIZER;

static int eth_xdp_off(const char *ifname)
{
	int ifindex = if_nametoindex(ifname);
	int err;

	if (ifindex == 0) {
		fprintf(stderr, "Invalid interface name: %s\n", ifname);
		return -1;
	}

	err = bpf_xdp_detach(ifindex, 0, NULL);
	if (err < 0) {
		fprintf(stderr, "Failed to detach XDP from %s\n", ifname);
		return -1;
	}

	return 0;
}

static void xdp_list_add(const char *ifname, unsigned int ifindex)
{
	pthread_mutex_lock(&g_xdp_list_lock);

	struct xdp_entry *curr = g_xdp_list_head;

	while (curr) {
		if (strcmp(curr->ifname, ifname) == 0) {
			fprintf(stderr,
				"Debug: Interface %s already in XDP list.\n",
				ifname);
			pthread_mutex_unlock(&g_xdp_list_lock);
			return;
		}
		curr = curr->next;
	}

	struct xdp_entry *new_node =
		(struct xdp_entry *)malloc(sizeof(struct xdp_entry));

	if (!new_node) {
		fprintf(stderr,
			"Error: Failed to allocate memory for XDP list.\n");
		pthread_mutex_unlock(&g_xdp_list_lock);
		return;
	}

	snprintf(new_node->ifname, sizeof(new_node->ifname), "%s", ifname);
	new_node->ifname[IF_NAMESIZE - 1] = '\0';
	new_node->ifindex = ifindex;
	new_node->next = NULL;

	new_node->next = g_xdp_list_head;
	g_xdp_list_head = new_node;

	fprintf(stdout, "Info: Added %s to XDP tracking list.\n", ifname);
	pthread_mutex_unlock(&g_xdp_list_lock);
}

static void xdp_list_remove(const char *ifname)
{
	pthread_mutex_lock(&g_xdp_list_lock);

	struct xdp_entry *curr = g_xdp_list_head;
	struct xdp_entry *prev = NULL;

	while (curr) {
		if (strcmp(curr->ifname, ifname) == 0) {
			if (prev)
				prev->next = curr->next;
			else
				g_xdp_list_head = curr->next;

			free(curr);
			fprintf(stdout,
				"Info: Removed %s from XDP tracking list.\n",
				ifname);
			pthread_mutex_unlock(&g_xdp_list_lock);
			return;
		}
		prev = curr;
		curr = curr->next;
	}

	fprintf(stderr,
		"Warning: Tried to remove %s from XDP list, but not found.\n",
		ifname);
	pthread_mutex_unlock(&g_xdp_list_lock);
}

static void xdp_list_cleanup_all(void)
{
	pthread_mutex_lock(&g_xdp_list_lock);

	fprintf(stdout,
		"Info: Cleaning up all tracked XDP interfaces on exit...\n");

	struct xdp_entry *curr = g_xdp_list_head;

	while (curr) {
		struct xdp_entry *next = curr->next;

		eth_xdp_off(curr->ifname);
		free(curr);

		curr = next;
	}

	g_xdp_list_head = NULL;
	pthread_mutex_unlock(&g_xdp_list_lock);

	fprintf(stdout, "Info: XDP cleanup complete.\n");
}

static unsigned int ipToInt(const char *p)
{
	int k, i = 0, b;
	unsigned int ip = 0, mk = 0xffffffff;

	for (k = 0; k < 4; k++) {
		b = 0;
		if (p[i] < '0' || p[i] > '9')
			return 0;
		while (p[i] >= '0' && p[i] <= '9') {
			b = b * 10 + p[i++] - '0';
			if (b > 255)
				return 0;
		}
		if (k < 3 && p[i] != '.')
			return 0;
		if (k == 3 && p[i] != 0 && p[i] != '/')
			return 0;
		ip = (ip << 8) | b;
		if (k == 3)
			break;
		i++;
	}
	if (p[i] == 0)
		mk = 0xffffffff;
	else if (p[i] == '/') {
		i++;
		b = 0;
		while (p[i] >= '0' && p[i] <= '9') {
			b = b * 10 + p[i++] - '0';
			if (b > 32)
				return 0;
		}
		if (p[i] != 0 || b > 32 || b < 1)
			return 0;
		b = 32 - b;
		mk >>= b;
		mk <<= b;
	} else
		return 0;
	return ip & mk;
}

json_object *ctforge_firewalld_update(int argc, char **argv)
{
	int value = -1;
	int map_fd;
	unsigned int ip;
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;

	if (argc != 4)
		goto usage;

	map_fd = skel->maps.ctk_fwrules.map_fd;
	ip = ipToInt(argv[3]);
	if (ip == 0) {
		snprintf(msg, sizeof(msg), "ip network %s not valid", argv[3]);
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	if (strcmp(argv[2], "whitelist") == 0) {
		value = 0;
		if (bpf_map_update_elem(map_fd, &ip, &value, BPF_ANY)) {
			snprintf(msg, sizeof(msg),
				 "Failed to update map element");
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		snprintf(msg, sizeof(msg), "ip %s add to whitelist", argv[3]);
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	} else if (strcmp(argv[2], "blacklist") == 0) {
		value = 1;
		if (bpf_map_update_elem(map_fd, &ip, &value, BPF_ANY)) {
			snprintf(msg, sizeof(msg),
				 "Failed to update map element");
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		snprintf(msg, sizeof(msg), "ip %s add to blacklist", argv[3]);
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	snprintf(msg, sizeof(msg), "Invalid parameter %s", argv[2]);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(firewalld_help));
	return result;
}

json_object *ctforge_firewalld_dump(int argc, char **argv)
{
	int fw_map;
	void *key = NULL, *value = NULL, *prev_key = NULL;
	int err;
	unsigned int num_elems = 0;
	char *ipstr = NULL;
	int ip;
	int action;
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char msg[216];
	(void)argc;
	(void)argv;

	if (!result || !rules || !stats)
		goto err;
	key = malloc(4);
	value = malloc(4);
	ipstr = malloc(16);
	if (!key || !value || !ipstr) {
		free(key);
		free(value);
		free(ipstr);
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Memory allocation failed");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		json_object_put(rules);
		json_object_put(stats);
		return result;
	}
	fw_map = skel->maps.ctk_fwrules.map_fd;
	if (fw_map < 0) {
		free(key);
		free(value);
		free(ipstr);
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
		memset(ipstr, 0, 16);
		err = bpf_map_get_next_key(fw_map, prev_key, key);
		if (err) {
			break;
		}
		if (!bpf_map_lookup_elem(fw_map, key, value)) {
			ip = *(int *)key;
			action = *(int *)value;
			sprintf(ipstr, "%d.%d.%d.%d", (ip >> 24) & 0xFF,
				(ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
			json_object *entry = json_object_new_object();

			json_object_object_add(entry, "ip",
					       json_object_new_string(ipstr));
			json_object_object_add(
				entry, "action",
				json_object_new_string(action ? "DENY" :
								      "ALLOW"));

			json_object_array_add(rules, entry);
			/* Count entries actually added, so rules_num
			 * always matches the rules array; a firewall
			 * rule deleted between the walk and the lookup
			 * would otherwise be counted.
			 */
			num_elems++;
		}
		prev_key = key;
	}
	json_object_object_add(result, "rules", rules);
	json_object_object_add(result, "rules_num",
			       json_object_new_uint64(num_elems));

	/* The xdp tracking list the attach/detach paths maintain
	 * is the module's own record of the attach half of the
	 * dump promise ("查看挂载与名单"): walk it under the list
	 * lock and serve one entry per attach so the UI can see
	 * it. The walk only reads fields that never change after
	 * insertion, and each json entry owns its own allocations,
	 * so no entry can vanish mid-walk. OOM of the array or an
	 * entry skips just that piece; the rule list and the
	 * stats below are unaffected.
	 */
	json_object *attaches = json_object_new_array();

	if (attaches) {
		const struct xdp_entry *curr;
		unsigned int num_attaches = 0;

		pthread_mutex_lock(&g_xdp_list_lock);
		for (curr = g_xdp_list_head; curr; curr = curr->next) {
			json_object *entry = json_object_new_object();

			if (!entry)
				continue;
			json_object_object_add(entry, "ifname",
				       json_object_new_string(curr->ifname));
			json_object_object_add(entry, "ifindex",
				       json_object_new_int((int)curr->ifindex));
			json_object_array_add(attaches, entry);
			num_attaches++;
		}
		pthread_mutex_unlock(&g_xdp_list_lock);
		json_object_object_add(result, "attaches", attaches);
		json_object_object_add(result, "attaches_num",
			       json_object_new_uint64(num_attaches));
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

	free(key);
	free(value);
	free(ipstr);

	return result;
err:
	json_object_put(rules);
	json_object_put(stats);
	if (!result)
		return NULL;
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(
				       "Memory allocation failed"));
	return result;
}

json_object *ctforge_firewalld_attach(int argc, char **argv)
{
	char *eth_name;
	unsigned int ifindex;
	int prog_fd;
	int ret;
	json_object *result = json_object_new_object();
	char msg[128];

	__u32 prog_id = 0;
	DECLARE_LIBBPF_OPTS(bpf_xdp_attach_opts, opts);

	if (!result)
		return NULL;
	if (argc != 3)
		goto usage;

	eth_name = argv[2];

	prog_fd = skel->progs.ctk_firewalld.prog_fd;
	if (prog_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get program fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	ifindex = if_nametoindex(eth_name);
	if (!ifindex) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "eth %s index not found!", eth_name);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (bpf_xdp_query_id(ifindex, 0, &prog_id)) {
		if (errno != ENOENT) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "bpf_xdp_query_id failed: %s",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
		prog_id = 0;
	}

	if (prog_id) {
		/* detach without XDP_FLAGS_REPLACE: a replace request that
		 * carries no expected fd is rejected with EEXIST by the
		 * kernel whenever a program is still attached
		 */
		if (bpf_xdp_detach(ifindex, 0, &opts)) {
			json_object_object_add(result, "code",
					       json_object_new_int(-1));
			snprintf(msg, sizeof(msg),
				 "Failed to detach existing XDP program: %s",
				 strerror(errno));
			json_object_object_add(result, "msg",
					       json_object_new_string(msg));
			return result;
		}
	}

	ret = bpf_xdp_attach(ifindex, prog_fd, XDP_FLAGS_REPLACE, &opts);
	if (ret < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Fail to link to %s [%d] %s",
			 eth_name, ret, strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	xdp_list_add(eth_name, ifindex);
	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "attach xdp to %s success!", eth_name);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(firewalld_help));
	return result;
}

json_object *ctforge_firewalld_detach(int argc, char **argv)
{
	char *eth_name;
	unsigned int ifindex;
	int err;
	json_object *result = json_object_new_object();
	char msg[128];

	if (!result)
		return NULL;
	if (argc != 3)
		goto usage;
	eth_name = argv[2];

	ifindex = if_nametoindex(eth_name);
	if (!ifindex) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "eth %s index not found!", eth_name);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	err = eth_xdp_off(eth_name);
	if (err != 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Failed to detach XDP from %s", eth_name);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	xdp_list_remove(eth_name);
	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg), "detach xdp from %s success!", eth_name);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;

usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(firewalld_help));
	return result;
}

json_object *ctforge_firewalld_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.firewalld_log.map_fd;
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

json_object *ctforge_firewalld_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(firewalld_help));
	return result;
}

#define FWRULES_PIN_PATH "/sys/fs/bpf/ctk_fwrules"

/*
 * The regular skeleton auto-pinned ctk_fwrules under /sys/fs/bpf
 * (LIBBPF_PIN_BY_NAME) and reused the pinned map across reloads.
 * The light skeleton always creates a fresh map, so pin it by hand
 * and carry the rules of an existing pin over to the fresh map.
 */
static int pin_fwrules_map(int new_fd)
{
	__u32 key, next_key, value;
	int err, old_fd;

	old_fd = bpf_obj_get(FWRULES_PIN_PATH);
	if (old_fd >= 0) {
		for (key = 0; ; key = next_key) {
			if (bpf_map_lookup_elem(old_fd, &key, &value) == 0)
				bpf_map_update_elem(new_fd, &key, &value,
						    BPF_ANY);
			if (bpf_map_get_next_key(old_fd, &key,
						 &next_key) != 0)
				break;
		}
		close(old_fd);
		unlink(FWRULES_PIN_PATH);
	}

	err = bpf_obj_pin(new_fd, FWRULES_PIN_PATH);
	if (err) {
		char errbuf[128];
		snprintf(errbuf, sizeof(errbuf),
			 "pin ctk_fwrules to %s failed: %s",
			 FWRULES_PIN_PATH, strerror(errno));
		fprintf(stderr, "%s\n", errbuf);
		return -1;
	}
	return 0;
}

json_object *ctforge_firewalld_init(int argc, char **argv)
{
	int err;
	int key;
	__u64 zero = 0;
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;
	g_xdp_list_head = NULL;
	skel = firewalld_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	err = firewalld_kern__attach(skel);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF skeleton"));
		firewalld_kern__destroy(skel);
		skel = NULL;
		return result;
	}

	for (key = 0; key < 3; key++)
		bpf_map_update_elem(skel->maps.stats.map_fd, &key, &zero,
				    BPF_ANY);

	/* the light skeleton does not auto-pin ctk_fwrules */
	if (pin_fwrules_map(skel->maps.ctk_fwrules.map_fd)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to pin firewall rules map"));
		firewalld_kern__destroy(skel);
		skel = NULL;
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(
		result, "msg",
		json_object_new_string(
			"firewalld eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_firewalld_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		xdp_list_cleanup_all();
		firewalld_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("firewalld unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string("firewalld not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char firewalld_meta_json[] =
	"{\"desc\":\"XDP 防火墙（黑白名单，按网卡挂载）\",\"cmds\":[{\"name\":\"attach\",\"desc\":\"挂载网卡\",\"forms\":[{\"title\":\"挂载\",\"tokens\":[\"$eth\"],\"vars\":[{\"k\":\"eth\",\"label\":\"网卡名\",\"type\":\"string\",\"req\":true,\"ph\":\"eth0\"}]}]},{\"name\":\"detach\",\"desc\":\"卸载网卡\",\"forms\":[{\"title\":\"卸载\",\"tokens\":[\"$eth\"],\"vars\":[{\"k\":\"eth\",\"label\":\"网卡名\",\"type\":\"string\",\"req\":true,\"ph\":\"eth0\"}]}]},{\"name\":\"update\",\"desc\":\"维护黑白名单\",\"forms\":[{\"title\":\"白名单\",\"tokens\":[\"whitelist\",\"$ip\"],\"vars\":[{\"k\":\"ip\",\"label\":\"IP\",\"type\":\"string\",\"req\":true,\"ph\":\"10.0.0.5\"}]},{\"title\":\"黑名单\",\"tokens\":[\"blacklist\",\"$ip\"],\"vars\":[{\"k\":\"ip\",\"label\":\"IP\",\"type\":\"string\",\"req\":true,\"ph\":\"192.168.1.9\"}]}]},{\"name\":\"dump\",\"desc\":\"查看挂载与名单\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时拦截日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_firewalld_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(firewalld_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, firewalld_meta_json, (int)len);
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
