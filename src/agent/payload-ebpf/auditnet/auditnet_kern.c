/*
 * auditnet_kern.c - eBPF audit module for network connection records
 *
 * Records connect (security_socket_connect), listen
 * (security_socket_listen) and accept (security_socket_accept)
 * events as structured v1 records (struct ctforge_event) in the
 * auditnet ring buffer. Pure audit: connections are recorded but
 * never denied.
 *
 * Scope: AF_INET targets plus v4-mapped AF_INET6 targets (dual-stack
 * sockets reaching IPv4 peers). Pure IPv6 destinations have no typed
 * fields in the v1 layout and are not recorded (same scope as
 * bannetconnect rules). The accept hook fires before ops->accept,
 * so the peer address is not yet known: accept records carry the
 * listening socket's local port.
 */

#include "../../include/ctforge_event.h"
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

enum stat_type {
	CONNECT_EVENTS = 0,
	LISTEN_EVENTS,
	ACCEPT_EVENTS,
	DROPPED_EVENTS,
};

/* context string selectors; BPF_SNPRINTF needs literal formats,
 * so send_event picks the literal by selector
 */
enum ctx_id {
	CTX_CONNECT = 0,
	CTX_LISTEN,
	CTX_ACCEPT,
};

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} auditnet_log SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
	__u64 *cnt = bpf_map_lookup_elem(&stats, &idx);

	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

/* Send one v1 event. value carries the port (host byte order);
 * a0..a3 render the IPv4 destination bytes (connect only) and a4
 * the IP protocol number.
 */
static __always_inline void send_event(__u8 type, __u32 pid, __u32 uid,
				       __u64 value, int ctx_sel, __u64 a0,
				       __u64 a1, __u64 a2, __u64 a3,
				       __u64 a4)
{
	struct ctforge_event *ev;
	int len;

	ev = bpf_ringbuf_reserve(&auditnet_log, sizeof(*ev), 0);
	if (!ev) {
		inc_stat(DROPPED_EVENTS);
		return;
	}

	/* ringbuf records are recycled memory: zero the whole
	 * record so unused typed fields (dev/ino) never leak stale
	 * bytes into the events file
	 */
	__builtin_memset(ev, 0, sizeof(*ev));

	ev->version = CTFORGE_EVENT_VERSION;
	ev->type = type;
	ev->flags = CTFORGE_EV_FLAG_ALLOWED;
	ev->ts_ns = bpf_ktime_get_ns();
	ev->pid = pid;
	ev->uid = uid;
	ev->value = value;

	if (ctx_sel == CTX_CONNECT)
		len = BPF_SNPRINTF(ev->ctx, sizeof(ev->ctx),
				   "connect dst:%u.%u.%u.%u:%u proto:%u",
				   a0, a1, a2, a3, value, a4);
	else if (ctx_sel == CTX_LISTEN)
		len = BPF_SNPRINTF(ev->ctx, sizeof(ev->ctx),
				   "listen port:%u proto:%u", value, a4);
	else
		len = BPF_SNPRINTF(ev->ctx, sizeof(ev->ctx),
				   "accept lport:%u proto:%u", value, a4);

	/* a record whose ctx failed to render is worthless for an
	 * audit trail: drop it instead of submitting an empty one
	 */
	if (len < 0) {
		bpf_ringbuf_discard(ev, 0);
		inc_stat(DROPPED_EVENTS);
		return;
	}

	bpf_ringbuf_submit(ev, 0);
}

SEC("fmod_ret/security_socket_connect")
int BPF_PROG(socket_connect_hook, struct socket *sock, struct sockaddr *addr,
	     int addrlen, int ret)
{
	(void)ctx;
	struct sockaddr_in *a4 = (void *)addr;
	struct sockaddr_in6 *a6 = (void *)addr;
	struct sock *sk;
	__u64 id = bpf_get_current_pid_tgid();
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u32 ip_host = 0;
	__u16 family, proto, port;
	__u8 v6[16];
	bool mapped = false;
	int i;

	if (ret != 0)
		return ret;

	if (!sock || !addr)
		return 0;

	/*
	 * move_addr_to_kernel() copies only addrlen bytes into the
	 * caller's sockaddr_storage, so a short address would make
	 * the fields below read uninitialized stack and record a
	 * fabricated destination.  Skip short addresses uncounted;
	 * the protocol layer rejects them with EINVAL right after
	 * the hook anyway.
	 */
	if (addrlen < (int)sizeof(struct sockaddr))
		return 0;

	/*
	 * sk hangs off a kernel-internal pointer chain: read each
	 * hop via CO-RE.  A naked sock->sk dereference -- including
	 * one inside BPF_CORE_READ arguments -- bakes in a fixed
	 * offset that reads garbage once the kernel layout drifts.
	 */
	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;

	family = BPF_CORE_READ(addr, sa_family);
	proto = (__u16)BPF_CORE_READ(sk, sk_protocol);

	if (family == AF_INET) {
		/* sin_port and sin_addr.s_addr are network byte
		 * order; render the address in host order
		 */
		port = BPF_CORE_READ(a4, sin_port);
		ip_host = bpf_ntohl(BPF_CORE_READ(a4, sin_addr.s_addr));
	} else if (family == AF_INET6) {
		/* A dual-stack socket reaches an IPv4 target as
		 * ::ffff:a.b.c.d; skipping those would lose records.
		 * Pure IPv6 targets stay out of scope (no typed
		 * fields for them in the v1 layout).
		 */
		if (addrlen < (int)sizeof(struct sockaddr_in6))
			return 0;
		port = BPF_CORE_READ(a6, sin6_port);
		if (bpf_core_read(v6, sizeof(v6), &a6->sin6_addr))
			return 0;
		mapped = true;
		for (i = 0; i < 10; i++) {
			if (v6[i]) {
				mapped = false;
				break;
			}
		}
		if (!mapped || v6[10] != 0xff || v6[11] != 0xff)
			return 0;
		ip_host = bpf_ntohl((__u32)v6[12] | (__u32)v6[13] << 8 |
				    (__u32)v6[14] << 16 |
				    (__u32)v6[15] << 24);
	} else {
		return 0;
	}

	inc_stat(CONNECT_EVENTS);
	send_event(CTFORGE_EV_NET_CONNECT, (__u32)(id >> 32), uid,
		   bpf_ntohs(port), CTX_CONNECT,
		   (ip_host >> 24) & 0xff, (ip_host >> 16) & 0xff,
		   (ip_host >> 8) & 0xff, ip_host & 0xff, proto);

	return 0;
}

SEC("fmod_ret/security_socket_listen")
int BPF_PROG(socket_listen_hook, struct socket *sock, int backlog, int ret)
{
	(void)ctx;
	(void)backlog;
	struct sock *sk;
	__u64 id = bpf_get_current_pid_tgid();
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u16 family, proto, port;

	if (ret != 0)
		return ret;

	if (!sock)
		return 0;

	/* same CO-RE discipline as the connect hook */
	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;

	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;

	/* skc_num is the local port in host byte order */
	port = (__u16)BPF_CORE_READ(sk, __sk_common.skc_num);
	proto = (__u16)BPF_CORE_READ(sk, sk_protocol);

	inc_stat(LISTEN_EVENTS);
	send_event(CTFORGE_EV_NET_LISTEN, (__u32)(id >> 32), uid, port,
		   CTX_LISTEN, 0, 0, 0, 0, proto);

	return 0;
}

SEC("fmod_ret/security_socket_accept")
int BPF_PROG(socket_accept_hook, struct socket *sock, struct socket *newsock,
	     int ret)
{
	(void)ctx;
	(void)newsock;
	struct sock *sk;
	__u64 id = bpf_get_current_pid_tgid();
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u16 family, proto, port;

	if (ret != 0)
		return ret;

	if (!sock)
		return 0;

	/* same CO-RE discipline as the connect hook */
	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;

	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;

	/* sock is the listening socket: record the local service
	 * port; the peer address is only known after ops->accept
	 */
	port = (__u16)BPF_CORE_READ(sk, __sk_common.skc_num);
	proto = (__u16)BPF_CORE_READ(sk, sk_protocol);

	inc_stat(ACCEPT_EVENTS);
	send_event(CTFORGE_EV_NET_ACCEPT, (__u32)(id >> 32), uid, port,
		   CTX_ACCEPT, 0, 0, 0, 0, proto);

	return 0;
}

char _license[] SEC("license") = "GPL";
