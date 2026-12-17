#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1
#define CAP_SYS_ADMIN 21

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} config_map SEC(".maps");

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
} bancapset_log SEC(".maps");

SEC("fmod_ret/security_capset")
int BPF_PROG(capset_hook, struct cred *new, const struct cred *old,
	     kernel_cap_t *effective, kernel_cap_t *inheritable,
	     kernel_cap_t *permitted, int ret)
{
	(void)ctx;
	(void)new;
	(void)old;
	if (ret != 0)
		return ret;

	/* Update attempt counter */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	/* Read global switch value */
	__u32 key = 0;
	__u32 *enabled = bpf_map_lookup_elem(&config_map, &key);

	if (!enabled || *enabled == 0) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0; /* Allow if switch is off */
	}

	/* Read capability values */
	__u32 eff[2] = { 0 }, inh[2] = { 0 }, perm[2] = { 0 };

	bpf_probe_read_kernel(eff, sizeof(eff), effective);
	bpf_probe_read_kernel(inh, sizeof(inh), inheritable);
	bpf_probe_read_kernel(perm, sizeof(perm), permitted);

	__u32 cap_word = CAP_SYS_ADMIN / 32;
	__u32 cap_bit = CAP_SYS_ADMIN % 32;

	if ((eff[cap_word] & (1U << cap_bit)) ||
	    (inh[cap_word] & (1U << cap_bit)) ||
	    (perm[cap_word] & (1U << cap_bit))) {
		/* Send log via ringbuf */
		struct msg_t *data =
			bpf_ringbuf_reserve(&bancapset_log, sizeof(*data), 0);

		if (data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			__u64 args[2] = { (__u64)pid, (__u64) "CAP_SYS_ADMIN" };
			long len;

			len = bpf_snprintf(data->msg, sizeof(data->msg),
					   "pid:%u attempted to acquire %s",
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

	/* Allow: no restricted capability requested */
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
