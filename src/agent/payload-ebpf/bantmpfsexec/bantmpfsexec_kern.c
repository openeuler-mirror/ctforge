#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef EPERM
#define EPERM 1
#endif

/* uapi/linux/magic.h constant, not exported through vmlinux.h */
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994
#endif

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

/*
 * Global configuration: feature enabled?
 * Key: 0 (fixed)
 * Value: u32; non-zero means enabled.
 */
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
} bantmpfsexec_log SEC(".maps");

SEC("fmod_ret/security_bprm_check")
int BPF_PROG(bprm_check, struct linux_binprm *bprm, int ret)
{
	(void)ctx;
	/* Always count attempt if feature might be active */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	/* Check if feature is enabled */
	__u32 cfg_key = 0;
	__u32 *enabled = bpf_map_lookup_elem(&config_map, &cfg_key);

	if (!enabled || *enabled == 0) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return ret;
	}

	if (ret != 0 || !bprm) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return ret;
	}

	/* Read bprm->file through CO-RE like every other field below:
	 * a plain dereference would bake the offset in without a
	 * relocation.
	 */
	struct file *exec_file = BPF_CORE_READ(bprm, file);

	if (!exec_file) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return ret;
	}

	struct inode *inode = BPF_CORE_READ(exec_file, f_inode);

	if (!inode) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return ret;
	}

	struct super_block *sb = BPF_CORE_READ(inode, i_sb);

	if (!sb) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return ret;
	}

	dev_t s_dev = BPF_CORE_READ(sb, s_dev);
	unsigned int s_magic = BPF_CORE_READ(sb, s_magic);

	/* Block execution from tmpfs, detected by filesystem magic.
	 * Checking major == 0 would also hit overlayfs, ramfs and
	 * rootfs; each of them has its own distinct s_magic. The
	 * kernel dev_t encoding also puts major in bits 20+.
	 */
	if (s_magic == TMPFS_MAGIC) {
		/* Block execution from tmpfs */
		struct msg_t *log_data = bpf_ringbuf_reserve(
			&bantmpfsexec_log, sizeof(*log_data), 0);

		if (log_data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			const char *action = "BLOCK";
			__u64 args[3] = { (__u64)pid, (__u64)s_dev,
					  (__u64)action };
			long len;

			len = bpf_snprintf(log_data->msg, sizeof(log_data->msg),
				     "pid:%u dev:%llu action:%s", args,
				     sizeof(args));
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

	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return ret;
}

char _license[] SEC("license") = "GPL";
