#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct file_ioctl_target_key {
	__u64 dev;
	__u64 ino;
};

struct file_ioctl_user_target_key {
	__u64 dev;
	__u64 ino;
	__u32 uid;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct file_ioctl_target_key);
	__type(value, __u32);
} global_blocked_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct file_ioctl_user_target_key);
	__type(value, __u32);
} user_blocked_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} global_protection SEC(".maps");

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
} banioctl_log SEC(".maps");

#ifndef EPERM
#define EPERM 1
#endif

static __always_inline int check_ioctl_access(struct file *file)
{
	if (!file)
		goto allow;

	struct inode *inode = BPF_CORE_READ(file, f_inode);

	if (!inode)
		goto allow;

	/* Update attempt counter */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	__u64 dev = BPF_CORE_READ(inode, i_sb, s_dev);
	__u64 ino = BPF_CORE_READ(inode, i_ino);

	/* uid must be initialized before any goto can reach the
	 * block path: the global-protection branch jumps over the
	 * per-user lookup below
	 */
	__u32 uid = bpf_get_current_uid_gid() >> 32;

	/* Check global protection mode */
	__u32 key0 = 0;
	__u32 *global_flag = bpf_map_lookup_elem(&global_protection, &key0);

	if (global_flag && *global_flag == 1)
		goto block;

	struct file_ioctl_target_key global_key = {
		.dev = dev,
		.ino = ino,
	};

	/* Check global blocklist */
	__u32 *blocked =
		bpf_map_lookup_elem(&global_blocked_files, &global_key);

	if (blocked && *blocked == 1)
		goto block;

	/* Check per-user blocklist */
	struct file_ioctl_user_target_key user_key = {
		.dev = dev,
		.ino = ino,
		.uid = uid,
	};

	blocked = bpf_map_lookup_elem(&user_blocked_files, &user_key);
	if (blocked && *blocked == 1)
		goto block;

allow:
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return 0;

block:
	stats_key = BLOCK;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	/* Send log via ring buffer */
	struct msg_t *data =
		bpf_ringbuf_reserve(&banioctl_log, sizeof(*data), 0);

	if (data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *action = "BLOCK";
		__u64 args[5] = { (__u64)pid, dev, ino, (__u64)uid,
				  (__u64)action };

		long len = bpf_snprintf(data->msg, sizeof(data->msg),
			     "pid:%u dev:%llu ino:%llu uid:%u action:%s", args,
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
}

SEC("fmod_ret/security_file_ioctl")
int BPF_PROG(file_ioctl_hook, struct file *file, unsigned int cmd,
	     unsigned long arg, int ret)
{
	(void)ctx;
	(void)cmd;
	(void)arg;
	if (ret != 0)
		return ret;

	return check_ioctl_access(file);
}

/* 32-bit compat tasks reach the LSM through the compat hook only:
 * fs/ioctl.c calls security_file_ioctl_compat instead of
 * security_file_ioctl for them, so the same check must run there.
 */
SEC("fmod_ret/security_file_ioctl_compat")
int BPF_PROG(file_ioctl_compat_hook, struct file *file, unsigned int cmd,
	     unsigned long arg, int ret)
{
	(void)ctx;
	(void)cmd;
	(void)arg;
	if (ret != 0)
		return ret;

	return check_ioctl_access(file);
}

char _license[] SEC("license") = "GPL";
