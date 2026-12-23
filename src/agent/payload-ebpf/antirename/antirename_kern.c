#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct protected_file_key {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct protected_file_key);
	__type(value, __u32);
} protected_files SEC(".maps");

enum stat_type {
	RENAME_ATTEMPTED = 0,
	RENAME_BLOCKED,
	RENAME_ALLOWED,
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
} antirename_log SEC(".maps");

#ifndef EPERM
#define EPERM 1
#endif

static __always_inline int handle_rename(struct dentry *old_dentry,
					 bool is_path_hook)
{
	if (!old_dentry)
		return 0;

	struct inode *inode = BPF_CORE_READ(old_dentry, d_inode);

	if (!inode)
		return 0;

	struct protected_file_key key = {
		.dev = BPF_CORE_READ(inode, i_sb, s_dev),
		.ino = BPF_CORE_READ(inode, i_ino),
	};

	/* Count a rename exactly once: both security_path_rename and
	 * security_inode_rename fire for one allowed rename, so only
	 * the path hook (which runs first) updates the counters. A
	 * blocked rename never reaches the inode hook.
	 */
	if (is_path_hook) {
		__u32 stats_key = RENAME_ATTEMPTED;
		__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

		if (count)
			__sync_fetch_and_add(count, 1);
	}

	__u32 *protected = bpf_map_lookup_elem(&protected_files, &key);

	if (!protected || *protected != 1)
		goto allow;

	/* Block: update stats and log */
	{
		__u32 stats_key = RENAME_BLOCKED;
		__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

		if (count)
			__sync_fetch_and_add(count, 1);
	}

	/* Send log via ring buffer */
	struct msg_t *data =
		bpf_ringbuf_reserve(&antirename_log, sizeof(*data), 0);
	if (data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *action = "BLOCK";
		__u64 args[4] = { (__u64)pid, key.dev, key.ino, (__u64)action };

		long len = bpf_snprintf(data->msg, sizeof(data->msg),
			     "pid:%u dev:%llu ino:%llu action:%s", args,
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

	return -EPERM;

allow:
	if (is_path_hook) {
		__u32 stats_key = RENAME_ALLOWED;
		__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

		if (count)
			__sync_fetch_and_add(count, 1);
	}

	return 0;
}

SEC("fmod_ret/security_inode_rename")
int BPF_PROG(inode_rename_hook, struct inode *old_dir,
	     struct dentry *old_dentry, struct inode *new_dir,
	     struct dentry *new_dentry, int flags, int ret)
{
	(void)ctx;
	(void)old_dir;
	(void)new_dir;
	(void)new_dentry;
	(void)flags;
	if (ret != 0)
		return ret;

	return handle_rename(old_dentry, false);
}

SEC("fmod_ret/security_path_rename")
int BPF_PROG(path_rename_hook, const struct path *old_path,
	     struct dentry *old_dentry, const struct path *new_path,
	     struct dentry *new_dentry, unsigned int flags, int ret)
{
	(void)ctx;
	(void)old_path;
	(void)new_path;
	(void)new_dentry;
	(void)flags;
	if (ret != 0)
		return ret;

	return handle_rename(old_dentry, true);
}

char _license[] SEC("license") = "GPL";
