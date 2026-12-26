#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef EPERM
#define EPERM 1
#endif

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

struct mount_protection_key {
	__u64 dev;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct mount_protection_key);
	__type(value, __u32);
} mount_protection_map SEC(".maps");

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
} banmount_log SEC(".maps");

SEC("fmod_ret/security_sb_set_mnt_opts")
int BPF_PROG(security_sb_set_mnt_opts, struct super_block *sb, void *mnt_opts,
	     unsigned long kern_flags, unsigned long *set_kern_flags, int ret)
{
	(void)ctx;
	(void)mnt_opts;
	(void)kern_flags;
	(void)set_kern_flags;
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

	if (!sb) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return ret;
	}

	/* kernel memory must be read through CO-RE helpers so field
	 * offsets are relocated against the target kernel BTF
	 */
	__u64 dev = (__u64)BPF_CORE_READ(sb, s_dev);

	/* 1. Check global block: sentinel key with dev = 0xFFFFFFFFULL */
	struct mount_protection_key global_key = {
		.dev = 0xFFFFFFFFULL,
	};

	__u32 *global_entry =
		bpf_map_lookup_elem(&mount_protection_map, &global_key);

	if (global_entry && *global_entry == 1)
		goto block;

	/* 2. Check per-device block */
	struct mount_protection_key fs_key = {
		.dev = dev,
	};
	__u32 *fs_entry = bpf_map_lookup_elem(&mount_protection_map, &fs_key);

	if (fs_entry && *fs_entry == 1)
		goto block;

	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return ret;

block:
	/* Log blocked mount attempt */
	log_data = bpf_ringbuf_reserve(&banmount_log, sizeof(*log_data), 0);

	if (log_data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *action = "BLOCK";
		__u64 args[3] = { (__u64)pid, dev, (__u64)action };

		long len = bpf_snprintf(log_data->msg, sizeof(log_data->msg),
			     "pid:%u dev:%llu action:%s", args, sizeof(args));

		if (len < 0) {
			/* A reserved record that failed to format
			 * would surface stale ringbuf bytes;
			 * discard it instead of submitting.
			 */
			bpf_ringbuf_discard(log_data, 0);
		} else {
			bpf_ringbuf_submit(log_data, 0);
		}
	}

	stats_key = BLOCK;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return -EPERM;
}

char _license[] SEC("license") = "GPL";
