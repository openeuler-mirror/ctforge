#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1

/**
 * @brief eBPF hash map for protected TCP ports
 * Key: u16 port number
 * Value: u32 (1 = protected)
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, u16);
	__type(value, u32);
} protected_ports SEC(".maps");

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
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
} bannetlisten_log SEC(".maps");

static __always_inline void send_log_msg(const char *action, __u64 port)
{
	struct msg_t *data;

	data = bpf_ringbuf_reserve(&bannetlisten_log, sizeof(*data), 0);
	if (!data)
		return;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;

	/* Prepare arguments for bpf_snprintf */
	__u64 args[3] = { (__u64)pid, (__u64)port, (__u64)action };
	long len;

	len = bpf_snprintf(data->msg, sizeof(data->msg),
		     "pid:%u try listen port:%u action:%s", args, sizeof(args));
	/* Discard the record when formatting failed: submitting it
	 * would surface leftover ringbuf page bytes as an event.
	 */
	if (len < 0) {
		bpf_ringbuf_discard(data, 0);
		return;
	}

	bpf_ringbuf_submit(data, 0);
}

SEC("fmod_ret/security_socket_listen")
int BPF_PROG(socket_listen_hook, struct socket *sock, int backlog, int ret)
{
	(void)ctx;
	(void)backlog;
	if (ret != 0)
		return ret;

	if (!sock)
		return 0;

	/* Read sock->sk and the local port through CO-RE hops; a plain
	 * dereference would bake the field offsets in without
	 * relocations.  skc_num holds the local port in host byte order
	 * for inet sockets; other listen-capable families (AF_UNIX etc.)
	 * never set it, read 0 here and cannot match a rule, since
	 * update rejects port 0.
	 */
	struct sock *sk = BPF_CORE_READ(sock, sk);

	if (!sk)
		return 0;

	u16 port = (u16)BPF_CORE_READ(sk, __sk_common.skc_num);

	u32 stats_key;
	u64 *count;

	/* Update attempt counter */
	stats_key = ATTEMPT;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	/* Check if port is protected */
	u32 *protected = bpf_map_lookup_elem(&protected_ports, &port);

	if (protected && *protected == 1) {
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		send_log_msg("BLOCK", port);
		return -EPERM;
	}

	/* Allow */
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
