#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#ifndef EPERM
#define EPERM 1
#endif

#define BPF_PROG_TYPE_ALL 0xFFFF

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32); /* BPF program type or BPF_PROG_TYPE_ALL */
	__type(value, __u32); /* 1 = blocked */
} banned_prog_types SEC(".maps");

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
} banbpf_log SEC(".maps");

SEC("fmod_ret/security_bpf_prog")
int BPF_PROG(security_bpf_prog, struct bpf_prog *prog, int ret)
{
	(void)ctx;
	/* Only enforce policy if previous hooks allowed the operation.
	 * A call another hook already denied is not an attempt of
	 * this module: the guard path touches no counter, so every
	 * counted attempt decomposes into blocked + allowed.
	 */
	if (ret != 0)
		return ret;

	/* Always count attempt */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);
	struct msg_t *log_data;

	if (count)
		__sync_fetch_and_add(count, 1);

	if (!prog) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	__u32 prog_type = prog->type;
	__u32 key_all = BPF_PROG_TYPE_ALL;
	__u32 *blocked;

	/* Check global block (all types) */
	blocked = bpf_map_lookup_elem(&banned_prog_types, &key_all);
	if (blocked && *blocked == 1)
		goto block;

	/* Check specific program type */
	blocked = bpf_map_lookup_elem(&banned_prog_types, &prog_type);
	if (blocked && *blocked == 1)
		goto block;

	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return 0;

block:
	/* Log blocked BPF program load */
	log_data = bpf_ringbuf_reserve(&banbpf_log, sizeof(*log_data), 0);

	if (log_data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *action = "BLOCK";
		__u64 args[3] = { (__u64)pid, (__u64)prog_type, (__u64)action };
		long len;

		len = bpf_snprintf(log_data->msg, sizeof(log_data->msg),
				   "pid:%u prog_type:%u action:%s", args,
				   sizeof(args));
		/* The reserved ringbuf memory is not zeroed: only
		 * submit a successfully formatted record, otherwise
		 * the consumer would read stale ringbuf page bytes.
		 */
		if (len < 0)
			bpf_ringbuf_discard(log_data, 0);
		else
			bpf_ringbuf_submit(log_data, 0);
	}

	stats_key = BLOCK;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return -EPERM;
}

char _license[] SEC("license") = "GPL";
