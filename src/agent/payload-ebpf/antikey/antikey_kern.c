#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u32); /* uid */
	__type(value, u32); /* 1 = blocked */
} blocked_uids SEC(".maps");

/* Stats: must match reference code enum order */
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
} antikey_log SEC(".maps");

SEC("fmod_ret/security_key_permission")
int BPF_PROG(security_key_permission, key_ref_t key_ref,
	     const struct cred *cred, enum key_need_perm need_perm, int ret)
{
	(void)ctx;
	(void)key_ref;
	/* Only intervene if previous LSM hooks allowed the operation */
	if (ret != 0)
		return ret;

	if (!cred)
		return 0;

	/* Update attempt counter */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	u32 uid = BPF_CORE_READ(cred, uid.val);

	/* Only monitor READ/VIEW permissions */
	if (need_perm != KEY_NEED_READ && need_perm != KEY_NEED_VIEW) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	u32 *blocked = bpf_map_lookup_elem(&blocked_uids, &uid);

	if (!blocked) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	/* Block the access */
	const char *action = "BLOCK";

	/* Send log via ringbuf */
	struct msg_t *data =
		bpf_ringbuf_reserve(&antikey_log, sizeof(*data), 0);

	if (data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		long len;

		__u64 args[4] = { (__u64)pid, (__u64)uid, (__u64)need_perm,
				  (__u64)action };

		len = bpf_snprintf(data->msg, sizeof(data->msg),
				"pid:%u uid:%u need_perm:%u action:%s",
				args, sizeof(args));
		if (len < 0) {
			/* A reserved record that failed to format would
			 * surface stale ringbuf bytes as a garbage
			 * event; discard it instead of submitting.
			 */
			bpf_ringbuf_discard(data, 0);
		} else {
			bpf_ringbuf_submit(data, 0);
		}
	}

	/* Update block counter */
	stats_key = BLOCK;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return -EPERM;
}

char _license[] SEC("license") = "GPL";
