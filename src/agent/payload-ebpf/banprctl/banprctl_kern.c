#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1

/* List of dangerous prctl options to block */
#define PR_SET_DUMPABLE 4
#define PR_SET_PTRACER 0x59616d61 /* "Yama" */
#define PR_SET_SECCOMP 22

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

// Global configuration switch map - controls whether the feature is enabled
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u32);
} config_map SEC(".maps");

// Statistics map: [ATTEMPT, BLOCK, ALLOW]
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

// Ring buffer for logging events
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} banprctl_log SEC(".maps");

struct msg_t {
	char msg[256];
};

SEC("fmod_ret/security_task_prctl")
int BPF_PROG(security_task_prctl, int option, unsigned long arg2,
	     unsigned long arg3, unsigned long arg4, unsigned long arg5,
	     int ret)
{
	(void)ctx;
	(void)arg3;
	(void)arg4;
	(void)arg5;
	/* Only enforce policy if previous hooks allowed the operation.
	 * A call another hook already denied is not an attempt of
	 * this module: the guard path touches no counter, so every
	 * counted attempt decomposes into blocked + allowed.
	 */
	if (ret != 0)
		return ret;

	/* Update attempt counter */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	/* Check if global configuration switch enables the feature */
	u32 key = 0;
	u32 *enabled = bpf_map_lookup_elem(&config_map, &key);

	if (!enabled || *enabled == 0) {
		/* Feature off: allow through and count the decision --
		 * the attempt was already counted above.
		 */
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	bool should_block = false;
	const char *action = "UNKNOWN";
	const char *reason = "";

	switch (option) {
	case PR_SET_DUMPABLE:
		if (arg2 == 1) {
			should_block = true;
			action = "BLOCK";
			reason = "PR_SET_DUMPABLE=1";
		}
		break;

	case PR_SET_PTRACER:
		should_block = true;
		action = "BLOCK";
		reason = "PR_SET_PTRACER";
		break;

	case PR_SET_SECCOMP:
		should_block = true;
		action = "BLOCK";
		reason = "PR_SET_SECCOMP";
		break;

	default:
		/* Allow unknown options */
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	if (should_block) {
		/* Log via ringbuf */
		struct msg_t *data =
			bpf_ringbuf_reserve(&banprctl_log, sizeof(*data), 0);

		if (data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			__u64 args[5] = { (__u64)pid, (__u64)option, arg2,
					  (__u64)action, (__u64)reason };
			long len;

			len = bpf_snprintf(
				data->msg, sizeof(data->msg),
				"pid:%u option:%u arg2:%llu action:%s reason:%s",
				args, sizeof(args));
			/* The reserved ringbuf memory is not zeroed: only
			 * submit a successfully formatted record, otherwise
			 * the consumer would read stale ringbuf page bytes.
			 */
			if (len < 0)
				bpf_ringbuf_discard(data, 0);
			else
				bpf_ringbuf_submit(data, 0);
		}

		/* Update block counter */
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		return -EPERM;
	}

	/* Allow the non-blocked PR_SET_DUMPABLE variant (arg2 != 1) */
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
