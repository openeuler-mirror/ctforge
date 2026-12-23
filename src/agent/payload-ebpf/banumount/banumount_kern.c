#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct mount_protection_key {
	u64 dev;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct mount_protection_key);
	__type(value, u32);
} umount_protection_map SEC(".maps");

#define EPERM 1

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
} banumount_log SEC(".maps");

SEC("fmod_ret/security_sb_umount")
int BPF_PROG(security_sb_umount, struct vfsmount *mnt, int flags, int ret)
{
	(void)ctx;
	(void)flags;
	/* Only enforce policy if previous hooks allowed the operation */
	if (ret != 0)
		return ret;

	/* Update attempt counter */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	if (!mnt) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return ret;
	}

	struct super_block *sb = BPF_CORE_READ(mnt, mnt_sb);

	if (!sb) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return ret;
	}

	u64 dev = BPF_CORE_READ(sb, s_dev);

	/* Check global block rule (dev = 0xFFFFFFFF, matches the
	 * sentinel inserted by the userspace "all" rule)
	 */
	struct mount_protection_key global_key = {
		.dev = 0xFFFFFFFFULL,
	};
	u32 *global_entry =
		bpf_map_lookup_elem(&umount_protection_map, &global_key);

	if (global_entry && *global_entry == 1) {
		const char *action = "BLOCK";
		/* Send log via ringbuf */
		struct msg_t *data =
			bpf_ringbuf_reserve(&banumount_log, sizeof(*data), 0);

		if (data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			__u64 args[3] = { (__u64)pid, dev, (__u64)action };

			long len = bpf_snprintf(data->msg, sizeof(data->msg),
				     "pid:%u dev:%llu action:%s", args,
				     sizeof(args));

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

		/* Update block counter */
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		return -EPERM;
	}

	/* Check per-device block rule */
	struct mount_protection_key fs_key = {
		.dev = dev,
	};
	u32 *fs_entry = bpf_map_lookup_elem(&umount_protection_map, &fs_key);

	if (fs_entry && *fs_entry == 1) {
		const char *action = "BLOCK";

		/* Send log via ringbuf */
		struct msg_t *data =
			bpf_ringbuf_reserve(&banumount_log, sizeof(*data), 0);

		if (data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			__u64 args[3] = { (__u64)pid, dev, (__u64)action };

			long len = bpf_snprintf(data->msg, sizeof(data->msg),
				     "pid:%u dev:%llu action:%s", args,
				     sizeof(args));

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

		/* Update block counter */
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		return -EPERM;
	}

	/* Allow umount */
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return ret;
}

char _license[] SEC("license") = "GPL";
