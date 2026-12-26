#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/* file label key: (dev, ino) so identical inode numbers on
 * different devices never collide and 64-bit inodes (e.g. XFS)
 * are not truncated
 */
struct biba_file_key {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct biba_file_key);
	__type(value, u32);
} biba_filepath SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, u32);
	__type(value, u32);
} biba_user SEC(".maps");

#define O_ACCMODE 00000003
#define O_RDONLY 00000000
#define O_WRONLY 00000001
#define O_RDWR 00000002

#ifndef EPERM
#define EPERM 1
#endif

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
} biba_log SEC(".maps");

SEC("fmod_ret/security_file_open")
int BPF_PROG(security_file_open, struct file *file, int ret)
{
	(void)ctx;
	if (ret != 0)
		return ret;

	if (!file)
		return 0;

	uid_t uid = bpf_get_current_uid_gid() >> 32;
	struct inode *inode = BPF_CORE_READ(file, f_inode);

	if (!inode)
		return 0;

	struct biba_file_key fkey = {
		.dev = BPF_CORE_READ(inode, i_sb, s_dev),
		.ino = BPF_CORE_READ(inode, i_ino),
	};

	u32 *uid_label = bpf_map_lookup_elem(&biba_user, &uid);
	u32 *inode_label = bpf_map_lookup_elem(&biba_filepath, &fkey);

	if (!uid_label || !inode_label)
		return 0;

	/*
	 * Count the attempt only now that both labels are
	 * pinned: an open whose subject or object has no label
	 * is outside the policy and touches no counter, so
	 * every counted attempt keeps
	 * decomposing into blocked + allowed.
	 */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	if (*inode_label == *uid_label) {
		/* Allow: same label */
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	unsigned int f_flags = BPF_CORE_READ(file, f_flags);
	int mode = f_flags & O_ACCMODE;

	bool should_block = false;

	if (mode == O_RDONLY) {
		if (*inode_label >= *uid_label) {
			/* Simple Integrity (no read down): a subject may
			 * only read objects whose integrity level is
			 * no lower than its own
			 */
			stats_key = ALLOW;
			count = bpf_map_lookup_elem(&stats, &stats_key);
			if (count)
				__sync_fetch_and_add(count, 1);
			return 0;
		}
		should_block = true;
	} else if (mode == O_WRONLY) {
		if (*inode_label <= *uid_label) {
			/* *-Integrity (no write up): a subject may only
			 * write objects whose integrity level is no
			 * higher than its own
			 */
			stats_key = ALLOW;
			count = bpf_map_lookup_elem(&stats, &stats_key);
			if (count)
				__sync_fetch_and_add(count, 1);
			return 0;
		}
		should_block = true;
	} else if (mode == O_RDWR || mode == (O_RDWR | O_WRONLY)) {
		/* read+write needs both directional rules to hold at
		 * once, which for Biba means equal labels (the equal
		 * case already returned above). The syscall layer
		 * accepts O_RDWR|O_WRONLY and checks it as
		 * read+write access, so fold it in here instead of
		 * letting it escape judgement.
		 */
		should_block = true;
	} else {
		/* unreachable: f_flags & O_ACCMODE is 2 bits and all
		 * four values are handled above
		 */
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	if (should_block) {
		/* Send log via ringbuf */
		struct msg_t *data =
			bpf_ringbuf_reserve(&biba_log, sizeof(*data), 0);

		if (data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			const char *filename =
				BPF_CORE_READ(file, f_path.dentry, d_name.name);
			/* Prepare args for bpf_snprintf */
			__u64 args[5] = { (__u64)pid, (__u64)filename,
					  fkey.dev, fkey.ino, (__u64)"BLOCK" };
			long len;

			len = bpf_snprintf(
				data->msg, sizeof(data->msg),
				"pid:%u filename:%s dev:%llu ino:%llu action:%s",
				args, sizeof(args));
			/* The reserved ringbuf memory is not zeroed:
			 * only submit a successfully formatted record,
			 * otherwise the consumer would read stale
			 * ringbuf page bytes.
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

	return 0;
}

char _license[] SEC("license") = "GPL";
