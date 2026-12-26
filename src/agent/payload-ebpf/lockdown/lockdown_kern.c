#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#ifndef EPERM
#define EPERM 1
#endif

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, int);
	__type(value, u32);
} enforced_reasons SEC(".maps");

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
} lockdown_log SEC(".maps");

SEC("fmod_ret/security_locked_down")
int BPF_PROG(security_locked_down, enum lockdown_reason what, int ret)
{
	(void)ctx;
	if (ret != 0) {
		/* Already denied by another LSM; count as block? No — let original handle it.
		 * We only enforce our own policy. So treat as "not our decision".
		 * Not an attempt of this module either: every counted attempt
		 * decomposes into blocked + allowed.
		 */
		return ret;
	}

	/* Always count attempt */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	u32 *enforced = bpf_map_lookup_elem(&enforced_reasons, &what);

	if (!enforced || *enforced != 1) {
		/* Allow: either not configured or explicitly allowed */
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	/* Enforce lockdown: block this reason */
	struct msg_t *log_data =
		bpf_ringbuf_reserve(&lockdown_log, sizeof(*log_data), 0);

	if (log_data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *action = "BLOCK";
		__u64 args[3] = { (__u64)pid, (__u64)what, (__u64)action };
		long len = bpf_snprintf(log_data->msg, sizeof(log_data->msg),
					"pid:%u reason:%d action:%s", args,
					sizeof(args));

		/* Reserved ringbuf memory is not zeroed: submit only fully
		 * formatted records, otherwise the consumer would read
		 * stale page bytes left by earlier entries.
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
