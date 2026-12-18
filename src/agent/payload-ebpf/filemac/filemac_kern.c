#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef EPERM
#define EPERM 1
#endif

/* File type macros (from stat.h) */
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IFDIR 0040000

#define S_ISREG(mode) (((mode)&S_IFMT) == S_IFREG)
#define S_ISDIR(mode) (((mode)&S_IFMT) == S_IFDIR)

#define MAY_READ 4
#define MAY_WRITE 2
#define MAY_EXEC 1

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

struct protected_file_key {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct protected_file_key);
	__type(value,
	       __u32); /* bitmask: denied permissions (MAY_READ|WRITE|EXEC) */
} protected_files SEC(".maps");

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
} filemac_log SEC(".maps");

/**
 * BPF_PROG(security_inode_permission) - Enforce MAC on file access
 * @inode: target inode
 * @mask: requested access (MAY_READ/WRITE/EXEC)
 * @ret: return from prior hooks
 *
 * Deny non-root access to protected files based on policy bitmask.
 * Only applies to regular files and directories.
 */
SEC("fmod_ret/security_inode_permission")
int BPF_PROG(security_inode_permission, struct inode *inode, int mask, int ret)
{
	(void)ctx;
	if (ret != 0)
		return ret;

	if (!inode)
		return 0;

	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	umode_t mode = BPF_CORE_READ(inode, i_mode);

	if (!S_ISREG(mode) && !S_ISDIR(mode)) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	struct super_block *sb = BPF_CORE_READ(inode, i_sb);

	if (!sb)
		goto allow;

	struct protected_file_key key = {
		.dev = BPF_CORE_READ(sb, s_dev),
		.ino = BPF_CORE_READ(inode, i_ino),
	};

	__u32 *policy = bpf_map_lookup_elem(&protected_files, &key);

	if (!policy)
		goto allow;

	/* Policy defines *denied* bits: if any requested bit is set in
	 * policy, deny. Root (uid 0) is exempt and keeps full access,
	 * so a mistyped rule can always be repaired.
	 */
	__u32 current_uid = bpf_get_current_uid_gid() >> 32;

	if (current_uid != 0 && (mask & *policy)) {
		/* Send log via ringbuf */
		struct msg_t *data =
			bpf_ringbuf_reserve(&filemac_log, sizeof(*data), 0);

		if (data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			__u64 args[5] = { (__u64)pid, (__u64)current_uid,
					  (__u64)mask, key.dev, key.ino };
			long len;

			len = bpf_snprintf(
				data->msg, sizeof(data->msg),
				"pid:%u uid:%u denied access mask=0x%llx dev=%llu ino=%llu",
				args, sizeof(args));
			/* Reserved ringbuf memory is not zeroed: submit
			 * only a fully formatted record, otherwise the
			 * consumer reads stale bytes left over in the
			 * ringbuf page.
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

		return -EPERM;
	}

allow:
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
