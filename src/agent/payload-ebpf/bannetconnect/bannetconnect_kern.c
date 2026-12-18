#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct connection_key {
	__u32 ip_addr; /* Target IPv4 address in network byte order */
	__u16 port; /* Target port in network byte order */
	__u16 protocol; /* Protocol: IPPROTO_TCP=6, IPPROTO_UDP=17 */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct connection_key);
	__type(value, __u32);
} blocked_connections SEC(".maps");

enum stat_type {
	CONNECT_ATTEMPTED = 0,
	CONNECT_BLOCKED,
	CONNECT_ALLOWED,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct msg_t {
	char msg[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} bannetconnect_log SEC(".maps");

#ifndef EPERM
#define EPERM 1
#endif

/* Network to host byte order for 16-bit values */
#define BPF_NTOHS(x) ((((x)&0xFF) << 8) | (((x)&0xFF00) >> 8))

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

SEC("fmod_ret/security_socket_connect")
int BPF_PROG(socket_connect_hook, struct socket *sock, struct sockaddr *addr,
	     int addrlen, int ret)
{
	(void)ctx;
	if (ret != 0)
		return ret;

	/*
	 * move_addr_to_kernel() copies only addrlen bytes into the
	 * sockaddr_storage (nothing at all for a zero length), so a short
	 * address would make the fields below read uninitialized stack.
	 * Such a call is never a rule decision on an IPv4 target: skip it
	 * uncounted so that attempts == blocked + allowed stays exact for
	 * the connection attempts that were actually judged.
	 */
	if (!sock || !addr || addrlen < (int)sizeof(struct sockaddr))
		goto out;

	/*
	 * sk hangs off a kernel-internal pointer chain: read each hop via
	 * CO-RE.  A naked sock->sk dereference -- also inside BPF_CORE_READ
	 * arguments -- bakes in a fixed offset that reads garbage once the
	 * kernel layout drifts.
	 */
	struct sock *sk = BPF_CORE_READ(sock, sk);

	if (!sk)
		goto out;

	__u16 family = BPF_CORE_READ(addr, sa_family);
	__u16 protocol = (__u16)BPF_CORE_READ(sk, sk_protocol);
	__u32 v4_addr;
	__u16 port;

	if (family == AF_INET) {
		/*
		 * Safely interpret sockaddr as sockaddr_in.
		 * This is a common pattern in eBPF programs when
		 * dealing with AF_INET.
		 */
		struct {
			__u16 sin_family;
			__u16 sin_port;
			__u32 sin_addr;
			__u8 pad[8]; /* match sizeof(struct sockaddr) = 16 */
		} *addr_in = (void *)addr;

		v4_addr = addr_in->sin_addr;
		port = addr_in->sin_port;
	} else if (family == AF_INET6) {
		/* A dual-stack socket reaches an IPv4 target as
		 * ::ffff:a.b.c.d; skipping those would bypass every
		 * rule. Pure IPv6 targets stay out of scope for
		 * these IPv4 rules.
		 */
		struct sockaddr_in6 *a6 = (void *)addr;
		__u8 v6[16];
		bool mapped = true;
		int i;

		if (addrlen < (int)sizeof(struct sockaddr_in6))
			goto out;
		port = BPF_CORE_READ(a6, sin6_port);
		bpf_probe_read_kernel(v6, sizeof(v6),
				      (void *)&a6->sin6_addr);

		for (i = 0; i < 10; i++) {
			if (v6[i]) {
				mapped = false;
				break;
			}
		}
		if (!mapped || v6[10] != 0xff || v6[11] != 0xff)
			goto out;

		v4_addr = (__u32)v6[12] | ((__u32)v6[13] << 8) |
			  ((__u32)v6[14] << 16) | ((__u32)v6[15] << 24);
	} else {
		goto out;
	}

	struct connection_key key = {
		.ip_addr = v4_addr,
		.port = port,
		.protocol = protocol,
	};

	/* Increment attempt counter */
	__u32 stats_key = CONNECT_ATTEMPTED;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	__u32 *blocked = bpf_map_lookup_elem(&blocked_connections, &key);

	if (!blocked || *blocked != 1)
		goto allow;

	/* Block: update stats and send log */
	stats_key = CONNECT_BLOCKED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	struct msg_t *data =
		bpf_ringbuf_reserve(&bannetconnect_log, sizeof(*data), 0);

	if (data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		__u32 ip_host = bpf_ntohl(key.ip_addr);
		__u16 port_host = BPF_NTOHS(key.port);
		const char *action = "BLOCK";
		__u64 args[5] = { (__u64)pid, (__u64)ip_host, (__u64)port_host,
				  (__u64)key.protocol, (__u64)action };
		long len = bpf_snprintf(data->msg, sizeof(data->msg),
					"pid:%u ip:%u port:%u proto:%u action:%s",
					args, sizeof(args));

		/* A reserved record must never be submitted unformatted:
		 * ringbuf pages are not zeroed on reuse, so the consumer
		 * would read stale bytes as a garbage event.
		 */
		if (len < 0)
			bpf_ringbuf_discard(data, 0);
		else
			bpf_ringbuf_submit(data, 0);
	}

	return -EPERM;

allow:
	stats_key = CONNECT_ALLOWED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
out:
	/* Out of scope for these IPv4 rules: not counted. */
	return 0;
}

char _license[] SEC("license") = "GPL";
