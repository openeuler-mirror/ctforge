#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "bannetconnect_skel.h"

static struct bannetconnect_kern *skel;
const char *bannetconnect_help =
	"\nbannetconnect help info:\n"
	"    bannetconnect update IP PORT PROTOCOL ACTION  # add/update connection blocking\n"
	"    bannetconnect dump                            # dump all blocked connections\n"
	"    bannetconnect log                             # log blocking events\n"
	"\n"
	"PROTOCOL: tcp/udp or protocol number\n"
	"ACTION: 0=unblocked, 1=blocked\n";

struct ip_protocol {
	__u32 ip_addr; /* IP address in network byte order */
	__u16 port; /* Port in network byte order */
	__u16 protocol; /* Protocol type */
};

/* Function to parse protocol string to protocol number */
static int parse_protocol(const char *protocol_str)
{
	if (strcmp(protocol_str, "tcp") == 0 ||
	    strcmp(protocol_str, "TCP") == 0) {
		return IPPROTO_TCP;
	} else if (strcmp(protocol_str, "udp") == 0 ||
		   strcmp(protocol_str, "UDP") == 0) {
		return IPPROTO_UDP;
	} else {
		char *end;
		long val = strtol(protocol_str, &end, 10);

		/*
		 * The kernel socket layer accepts protocol numbers
		 * 0..IPPROTO_MAX - 1 only; anything else can never match
		 * sk_protocol.  Plain atoi() would silently fold garbage
		 * into a never-matching rule that still reports success.
		 */
		if (end == protocol_str || *end != '\0' || val < 0 ||
		    val > 255)
			return -1;
		return (int)val;
	}
}

/* Function to update blocked connections map */
json_object *ctforge_bannetconnect_update(int argc, char **argv)
{
	/* update IP PORT PROTOCOL ACTION */
	/* action: 0=unblocked, 1=blocked */
	char *ip_str;
	int port;
	int protocol;
	int action;
	int err;
	int map_fd;
	char *endptr;
	json_object *result = json_object_new_object();
	char msg[128];
	struct {
		__u32 ip_addr; /* IP address in network byte order */
		__u16 port; /* Port in network byte order */
		__u16 protocol; /* Protocol type */
	} key;
	__u32 value;

	if (!result)
		return NULL;

	if (argc != 6)
		goto usage;

	ip_str = argv[2];
	/* strtol with full-string validation, matching the
	 * parse_protocol form: atoi("12x") silently yields 12
	 * and creates the rule for the wrong port, and atoi
	 * overflow is undefined. The 1-65535 range check
	 * below now only sees well-formed integers.
	 */
	errno = 0;
	port = (int)strtol(argv[3], &endptr, 10);
	if (errno || endptr == argv[3] || *endptr != '\0') {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid port number: %s", argv[3]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}
	protocol = parse_protocol(argv[4]);
	/* strtol with full-string validation, matching the
	 * parse_protocol form: atoi("abc") silently yields 0 --
	 * the unblock action -- and atoi("1x") yields 1, so a
	 * typo'd action string would silently unblock the
	 * connection and still report success. The 0/1 domain
	 * check below now only sees well-formed integers.
	 */
	errno = 0;
	action = (int)strtol(argv[5], &endptr, 10);
	if (errno || endptr == argv[5] || *endptr != '\0') {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid action %s, should be 0 or 1", argv[5]);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (port <= 0 || port > 65535) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid port number: %d", port);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (protocol < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg),
			 "Invalid protocol: %s (expect tcp/udp or 0-255)",
			 argv[4]);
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

	/* Convert IP string to network format */
	if (inet_pton(AF_INET, ip_str, &key.ip_addr) != 1) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Invalid IP address: %s", ip_str);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	/* Prepare map key and value */
	key.port = htons((__u16)port);
	key.protocol = (__u16)protocol;
	value = (__u32)action;

	/* Get map file descriptor */
	map_fd = skel->maps.blocked_connections.map_fd;
	if (map_fd < 0) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "Failed to get map fd");
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	printf("Try to set IP %s (port: %d, protocol: %d) to action %d\n",
	       ip_str, port, protocol, action);

	/* Update map */
	err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
	if (err) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		snprintf(msg, sizeof(msg), "%s Failed to update map!\n",
			 strerror(errno));
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	if (action == 1) {
		json_object_object_add(result, "code", json_object_new_int(0));
		snprintf(msg, sizeof(msg),
			 "block connection to IP: %s, port: %d, protocol: %d",
			 ip_str, port, protocol);
		json_object_object_add(result, "msg",
				       json_object_new_string(msg));
		return result;
	}

	json_object_object_add(result, "code", json_object_new_int(0));
	snprintf(msg, sizeof(msg),
		 "unblock connection to IP: %s, port: %d, protocol: %d", ip_str,
		 port, protocol);
	json_object_object_add(result, "msg", json_object_new_string(msg));
	return result;
usage:
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(result, "msg",
			       json_object_new_string(bannetconnect_help));
	return result;
}
/* Function to dump blocked connections */
json_object *ctforge_bannetconnect_dump(int argc, char **argv)
{
	int blocked_map_fd;
	struct ip_protocol *key = NULL;
	struct ip_protocol *prev_key = NULL;
	__u32 *value = NULL;
	unsigned int num_elems = 0;
	char ip_str[INET_ADDRSTRLEN];
	json_object *result = json_object_new_object();
	json_object *rules = json_object_new_array();
	json_object *stats = json_object_new_object();
	int stats_mapfd;
	char msg[216];
	(void)argc;
	(void)argv;

	/* Allocate memory */
	key = malloc(sizeof(*key));
	value = malloc(sizeof(__u32));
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

	blocked_map_fd = skel->maps.blocked_connections.map_fd;
	if (blocked_map_fd < 0) {
		fprintf(stderr, "Failed to get map fd\n");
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

	/* Iterate through all elements in the map */
	while (1) {
		int err = bpf_map_get_next_key(blocked_map_fd, prev_key, key);
		if (err) {
			break;
		}

		if (!bpf_map_lookup_elem(blocked_map_fd, key, value)) {
			/* Convert IP to string */
			inet_ntop(AF_INET, &key->ip_addr, ip_str,
				  sizeof(ip_str));

			const char *protocol_str =
				(key->protocol == IPPROTO_TCP) ? "TCP" :
				(key->protocol == IPPROTO_UDP) ? "UDP" :
								       "OTHER";
			json_object *entry = json_object_new_object();

			json_object_object_add(entry, "ip",
					       json_object_new_string(ip_str));
			json_object_object_add(
				entry, "port",
				json_object_new_uint64(ntohs(key->port)));
			json_object_object_add(
				entry, "protocol",
				json_object_new_string(protocol_str));
			json_object_object_add(entry, "action",
					       json_object_new_uint64(*value));
			json_object_array_add(rules, entry);
			/* Count entries actually added, so rules_num
			 * always matches the rules array; a blocked
			 * connection deleted between the walk and the
			 * lookup would otherwise be counted.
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

		stat_key = 0; /* CONNECT_ATTEMPTED */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "attempts",
					       json_object_new_uint64(count));
		}

		stat_key = 1; /* CONNECT_BLOCKED */
		if (!bpf_map_lookup_elem(stats_mapfd, &stat_key, &count)) {
			json_object_object_add(stats, "blocked",
					       json_object_new_uint64(count));
		}

		stat_key = 2; /* CONNECT_ALLOWED */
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
}

json_object *ctforge_bannetconnect_log(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	int map_fd;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "log", json_object_new_int(1));
	map_fd = skel->maps.bannetconnect_log.map_fd;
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

json_object *ctforge_bannetconnect_help(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	json_object_object_add(result, "code", json_object_new_int(0));
	json_object_object_add(result, "msg",
			       json_object_new_string(bannetconnect_help));
	return result;
}

json_object *ctforge_bannetconnect_init(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	__u32 key;
	__u64 zero = 0;
	(void)argc;
	(void)argv;

	if (!result)
		return NULL;

	skel = bannetconnect_kern__open_and_load();
	if (!skel) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to open and load BPF skeleton"));
		return result;
	}

	if (bannetconnect_kern__attach(skel)) {
		json_object_object_add(result, "code", json_object_new_int(-1));
		json_object_object_add(
			result, "msg",
			json_object_new_string(
				"Failed to attach BPF programs"));
		bannetconnect_kern__destroy(skel);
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
			"bannetconnect eBPF module loaded successfully"));
	return result;
}

json_object *ctforge_bannetconnect_exit(int argc, char **argv)
{
	json_object *result = NULL;
	(void)argc;
	(void)argv;

	result = json_object_new_object();
	if (!result)
		return NULL;
	if (skel) {
		bannetconnect_kern__destroy(skel);
		skel = NULL;
		json_object_object_add(result, "code", json_object_new_int(0));
		json_object_object_add(
			result, "msg",
			json_object_new_string("bannetconnect unloaded"));
		return result;
	}
	json_object_object_add(result, "code", json_object_new_int(-1));
	json_object_object_add(
		result, "msg",
		json_object_new_string("bannetconnect not loaded"));
	return result;
}

/* ==== META-BEGIN ==== */
static const char bannetconnect_meta_json[] =
	"{\"desc\":\"外联封禁（IP × 端口 × 协议）\",\"cmds\":[{\"name\":\"update\",\"desc\":\"增删外联封禁\",\"forms\":[{\"title\":\"外联封禁\",\"tokens\":[\"$ip\",\"$port\",\"$proto\",\"$act\"],\"vars\":[{\"k\":\"ip\",\"label\":\"目标 IP\",\"type\":\"string\",\"req\":true,\"ph\":\"10.0.0.5 或 CIDR\"},{\"k\":\"port\",\"label\":\"端口\",\"type\":\"int\",\"req\":true,\"ph\":\"0=全部\"},{\"k\":\"proto\",\"label\":\"协议\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"tcp\",\"l\":\"TCP\"},{\"v\":\"udp\",\"l\":\"UDP\"}]},{\"k\":\"act\",\"label\":\"动作\",\"type\":\"enum\",\"req\":true,\"enum\":[{\"v\":\"1\",\"l\":\"封禁\"},{\"v\":\"0\",\"l\":\"解除\"}]}]}]},{\"name\":\"dump\",\"desc\":\"查看封禁规则与统计\",\"report\":true},{\"name\":\"log\",\"desc\":\"实时封禁日志\"}]}";

/* ==== META-BEGIN: web 可视化配置元数据（gen-module-meta.py 生成，勿手改） ==== */
json_object *ctforge_bannetconnect_meta(int argc, char **argv)
{
	json_object *result = json_object_new_object();
	json_object *meta;
	json_tokener *tok;
	size_t len = sizeof(bannetconnect_meta_json) - 1;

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
	meta = json_tokener_parse_ex(tok, bannetconnect_meta_json, (int)len);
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
