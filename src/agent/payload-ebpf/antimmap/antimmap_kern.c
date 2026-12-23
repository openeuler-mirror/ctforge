#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/* Structure to identify target file: device and inode */
struct mmap_target_key {
	__u64 dev; /* Device number */
	__u64 ino; /* Inode number */
};

/* eBPF hash map for blocked files */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct mmap_target_key);
	__type(value, __u32);
} blocked_files SEC(".maps");

/* Statistics type enumeration */
enum stat_type {
	MMAP_ATTEMPTED = 0,
	MMAP_BLOCKED,
	MMAP_ALLOWED,
};

/* eBPF array map for statistics */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/* Global protection flag */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} global_protection SEC(".maps");

/* Ring buffer for logging blocked events */
struct msg_t {
	char msg[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} antimmap_log SEC(".maps");

#ifndef EPERM
#define EPERM 1
#endif

SEC("fmod_ret/security_mmap_file")
int BPF_PROG(mmap_file_hook, struct file *file, unsigned long prot,
	     unsigned long flags, int ret)
{
	(void)ctx;
	(void)prot;
	(void)flags;
	if (ret != 0)
		return ret;

	/* Anonymous mappings (file == NULL) carry no file identity and
	 * are outside this module's scope.  Return early without
	 * touching the stats so that attempted == blocked + allowed
	 * stays exact: counting them only as "allowed" would inflate
	 * that counter on every malloc arena / thread stack.
	 */
	if (!file)
		return 0;

	/* Increment attempt counter */
	__u32 stats_key = MMAP_ATTEMPTED;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	/* Check global protection flag */
	/* key must be initialized before any goto can reach the
	 * block path: the global-protection branch jumps over the
	 * per-file key computation below
	 */
	struct mmap_target_key key = {};

	__u32 global_key = 0;
	__u32 *global_flag =
		bpf_map_lookup_elem(&global_protection, &global_key);

	if (global_flag && *global_flag == 1) {
		/* Block all mmap operations globally */
		goto block;
	}

	struct inode *inode = BPF_CORE_READ(file, f_inode);

	if (!inode)
		goto allow;

	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	key.ino = BPF_CORE_READ(inode, i_ino);

	__u32 *blocked = bpf_map_lookup_elem(&blocked_files, &key);

	if (blocked && *blocked == 1)
		goto block;

allow:
	stats_key = MMAP_ALLOWED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return 0;

block:
	stats_key = MMAP_BLOCKED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	/* Send log via ring buffer */
	struct msg_t *data =
		bpf_ringbuf_reserve(&antimmap_log, sizeof(*data), 0);

	if (data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *action = "BLOCK";
		/* bpf_snprintf consumes args positionally, one per
		 * conversion in the format: keep the array packed or
		 * the %s slot reads a placeholder instead of the
		 * action string (observed as empty "action:" events).
		 */
		__u64 args[4] = { (__u64)pid, key.dev, key.ino,
				  (__u64)action };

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
}

char _license[] SEC("license") = "GPL";
