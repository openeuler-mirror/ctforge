#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1

struct protected_file_key {
	u64 dev;
	u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct protected_file_key);
	__type(value, u32);
} protected_files SEC(".maps");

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
} antirm_log SEC(".maps");

static __always_inline void
send_log_msg(enum stat_type type, const char *filename, __u64 dev, __u64 ino)
{
	struct msg_t *data;

	/* Nothing useful to log without a filename; bail out before
	 * reserving so an uninitialized record is never submitted
	 */
	if (!filename)
		return;

	data = bpf_ringbuf_reserve(&antirm_log, sizeof(*data), 0);
	if (!data)
		return;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	const char *action = "UNKNOWN";

	if (type == BLOCK)
		action = "BLOCK";
	else if (type == ALLOW)
		action = "ALLOW";

	/* Prepare arguments for bpf_snprintf */
	__u64 args[5] = { (__u64)pid, (__u64)filename, dev, ino,
			  (__u64)action };

	long len = bpf_snprintf(data->msg, sizeof(data->msg),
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

/**
 * BPF_PROG(security_inode_unlink) - LSM hook for inode unlink operations
 * @dir: parent directory inode
 * @dentry: directory entry to be unlinked
 * @ret: return value from previous hooks
 *
 * This hook intercepts file deletion attempts and checks if the target file
 * is protected. Protected files are identified by device and inode number.
 * Returns -EPERM if file is protected, 0 otherwise.
 *
 * Every unlink path (unlink(2), nfsd, ecryptfs, overlayfs, ksmbd,
 * cachefiles) funnels through vfs_unlink() which calls this hook, so this
 * is the single enforcement and accounting point.  There is deliberately
 * no fmod_ret/security_path_unlink program: do_unlinkat() calls that hook
 * before vfs_unlink(), so it would silently preempt this one and blocked
 * deletions would never be counted in stats nor logged to the ring buffer.
 */
SEC("fmod_ret/security_inode_unlink")
int BPF_PROG(security_inode_unlink, struct inode *dir, struct dentry *dentry,
	     int ret)
{
	(void)ctx;
	(void)dir;
	if (ret != 0)
		return ret;

	if (!dentry)
		return 0;

	/* Kernel memory must be read through CO-RE helpers so field
	 * offsets are relocated against the target kernel BTF
	 */
	struct inode *inode = BPF_CORE_READ(dentry, d_inode);

	if (!inode)
		return 0;

	struct super_block *sb = BPF_CORE_READ(inode, i_sb);

	if (!sb)
		return 0;

	struct protected_file_key key = {};

	key.dev = (u64)BPF_CORE_READ(sb, s_dev);
	key.ino = (u64)BPF_CORE_READ(inode, i_ino);

	const unsigned char *filename = BPF_CORE_READ(dentry, d_name.name);

	u32 stats_key = ATTEMPT;
	u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	u32 *protected = bpf_map_lookup_elem(&protected_files, &key);

	if (protected && *protected == 1) {
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		send_log_msg(BLOCK, filename, key.dev, key.ino);
		return -EPERM;
	}

	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	send_log_msg(ALLOW, filename, key.dev, key.ino);
	return 0;
}

char _license[] SEC("license") = "GPL";
