#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EACCES 13

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

// Global configuration switch map - controls whether the feature is enabled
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
} banlinksuid_log SEC(".maps");

/*
 * fmod_ret/lsm_inode_link hook:
 *   int inode_link(struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
 *
 * Block hard links to SUID/SGID binaries while the global switch
 * is on -- deliberately for every caller, root included: the
 * operator flips the switch off for maintenance windows instead
 * of the policy growing a per-uid exemption. This mitigates
 * TOCTOU attacks where an attacker hard-links a SUID binary
 * into a writable directory and races the path resolution.
 */
SEC("fmod_ret/security_inode_link")
int BPF_PROG(inode_link, struct dentry *old_dentry, struct inode *dir,
	     struct dentry *new_dentry, int ret)
{
	(void)ctx;
	(void)dir;
	(void)new_dentry;
	if (ret != 0)
		return ret;

	if (!old_dentry)
		return 0;

	/* Update attempt counter */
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

	struct inode *old_inode = BPF_CORE_READ(old_dentry, d_inode);

	if (!old_inode)
		goto allow;

	umode_t mode = BPF_CORE_READ(old_inode, i_mode);

	/* Only care about SUID or SGID files */
	if (!(mode & 04000) && !(mode & 02000)) // S_ISUID | S_ISGID
		goto allow;

	__u32 current_uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;

	/* Block hard link creation */
	struct msg_t *data =
		bpf_ringbuf_reserve(&banlinksuid_log, sizeof(*data), 0);

	if (data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *filename = BPF_CORE_READ(old_dentry, d_name.name);
		__u64 args[3] = { (__u64)pid, (__u64)current_uid,
				  (__u64)filename };
		long len;

		len = bpf_snprintf(data->msg, sizeof(data->msg),
				   "pid:%u uid:%u blocked link to SUID/SGID file: %s",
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

allow:
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
