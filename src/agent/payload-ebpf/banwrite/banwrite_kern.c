#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1
#define MAY_WRITE 0x02

enum stat_type {
	ATTEMPTED = 0,
	BLOCK,
	ALLOW,
};

struct protected_file_key {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct protected_file_key);
	__type(value, __u32); /* 1 = protected */
} protected_files SEC(".maps");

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
} banwrite_log SEC(".maps");

static inline bool is_file_protected(__u64 dev, __u64 ino)
{
	struct protected_file_key key = { .dev = dev, .ino = ino };
	__u32 *val;

	val = bpf_map_lookup_elem(&protected_files, &key);
	return val && *val == 1;
}

static inline bool is_current_user_exempt(void)
{
	/* For simplicity, no UID exemption by default.
	 * To add: compare bpf_get_current_uid_gid() >> 32 with allowed UIDs.
	 */
	return false;
}

SEC("fmod_ret/security_inode_permission")
int BPF_PROG(security_inode_permission, struct inode *inode, int mask, int ret)
{
	(void)ctx;
	__u64 dev, ino;
	__u32 stats_key;
	__u64 *count;

	/* Only intercept if original hook succeeded */
	if (ret != 0)
		return ret;

	/* Only care about write attempts */
	if (!(mask & MAY_WRITE))
		return 0;

	if (!inode)
		return 0;

	/* kernel memory must be read through CO-RE helpers so field
	 * offsets are relocated against the target kernel BTF
	 */
	struct super_block *sb = BPF_CORE_READ(inode, i_sb);

	if (!sb)
		return 0;

	dev = (__u64)BPF_CORE_READ(sb, s_dev);
	ino = (__u64)BPF_CORE_READ(inode, i_ino);

	/*
	 * An exempt user is outside the enforcement scope: check
	 * before the counter so a future real exemption can never
	 * orphan an attempt, and every counted attempt keeps
	 * decomposing into blocked + allowed.
	 */
	if (is_current_user_exempt())
		return 0;

	/* Update attempted count */
	stats_key = ATTEMPTED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	if (is_file_protected(dev, ino)) {
		/* Log and block specific file */
		struct msg_t *data =
			bpf_ringbuf_reserve(&banwrite_log, sizeof(*data), 0);

		if (data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			const char *action = "BLOCK";
			__u64 args[5] = { (__u64)pid, (__u64) "<protected>",
					  dev, ino, (__u64)action };

			long len = bpf_snprintf(
				data->msg, sizeof(data->msg),
				"pid:%u filename:%s dev:%llu ino:%llu action:%s",
				args, sizeof(args));

			if (len < 0) {
				/* A reserved record that failed to format
				 * would surface stale ringbuf bytes;
				 * discard it instead of submitting.
				 */
				bpf_ringbuf_discard(data, 0);
			} else {
				bpf_ringbuf_submit(data, 0);
			}
		}

		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		return -EPERM;
	}

	/* Allow case: log only if needed (optional, currently omitted for performance) */
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
