#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/* File type macros */
#define S_ISCHR(mode) (((mode)&0170000) == 020000)
#define S_ISBLK(mode) (((mode)&0170000) == 060000)

#ifndef EACCES
#define EACCES 13
#endif

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

// Global configuration switch map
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
} limitmknod_log SEC(".maps");

SEC("fmod_ret/security_inode_mknod")
int BPF_PROG(inode_mknod, struct inode *dir, struct dentry *dentry,
	     umode_t mode, dev_t dev, int ret)
{
	(void)ctx;
	(void)dir;
	(void)dev;
	if (ret != 0)
		return ret;

	/*
	 * Only device-node creations are judged. A non-device mknod
	 * (fifo, regular file) is out of scope and touches no counter,
	 * so every counted attempt decomposes into blocked + allowed
	 * exactly like the other out-of-scope skips in this payload.
	 */
	if (!S_ISCHR(mode) && !S_ISBLK(mode))
		return 0;

	/* Increment attempt counter */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	/* Check global enable switch */
	__u32 key = 0;
	__u32 *enabled = bpf_map_lookup_elem(&config_map, &key);

	if (!enabled || *enabled == 0) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	__u32 current_uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

	struct msg_t *data =
		bpf_ringbuf_reserve(&limitmknod_log, sizeof(*data), 0);

	if (data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *filename = BPF_CORE_READ(dentry, d_name.name);
		__u64 args[4] = { (__u64)pid, (__u64)current_uid, (__u64)mode,
				  (__u64)filename };
		long len;

		len = bpf_snprintf(
			data->msg, sizeof(data->msg),
			"pid:%u uid:%u blocked mknod (mode=0x%llx) to file: %s",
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

	stats_key = BLOCK;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return -EACCES;
}

char _license[] SEC("license") = "GPL";
