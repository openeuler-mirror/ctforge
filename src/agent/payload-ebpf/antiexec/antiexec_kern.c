#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_PATH_LEN 255
#define EPERM 1

struct protected_file_key {
	__u64 inode;
	__u64 devid;
};

struct protected_file_data {
	char path[MAX_PATH_LEN + 1];
	__u32 path_len;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct protected_file_key);
	__type(value, struct protected_file_data);
} protected_files SEC(".maps");

enum stat_type {
	ATTEMPTED = 0,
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
} antiexec_log SEC(".maps");

static __always_inline void
send_log_msg(const char *filename, __u64 dev, __u64 ino)
{
	struct msg_t *data;
	long len;

	data = bpf_ringbuf_reserve(&antiexec_log, sizeof(*data), 0);
	if (!data)
		return;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	const char *action = "BLOCK";

	/* The record must always be formatted before it is submitted:
	 * a reserved but unwritten one would surface whatever bytes
	 * the ring buffer page still holds.  bprm->filename is never
	 * NULL in practice, but substitute an explicit marker if it
	 * ever is instead of skipping the formatting.
	 */
	if (!filename)
		filename = "(null)";

	/* bpf_snprintf consumes args positionally, one per conversion
	 * in the format: keep the array packed, no placeholder slots.
	 */
	__u64 args[5] = { (__u64)pid, (__u64)filename, dev, ino,
			  (__u64)action };

	len = bpf_snprintf(data->msg, sizeof(data->msg),
			   "pid:%u filename:%s dev:%llu ino:%llu action:%s",
			   args, sizeof(args));
	if (len < 0) {
		/* Discard rather than submit an unwritten record. */
		bpf_ringbuf_discard(data, 0);
		return;
	}

	bpf_ringbuf_submit(data, 0);
}

/**
 * bprm_check_security - LSM hook for binary execution security checking
 * @bprm: Binary program parameters
 * @ret: Return value from previous hooks
 *
 * This function hooks into the bprm_check_security LSM point to prevent
 * execution of protected binaries. It checks if the binary's inode and
 * device ID are in the protected_files map and returns -EPERM if found.
 */
SEC("fmod_ret/security_bprm_check")
int BPF_PROG(bprm_check_security, struct linux_binprm *bprm, int ret)
{
	(void)ctx;
	__u64 *count;
	__u32 stats_key;
	struct protected_file_key key = {};
	struct protected_file_data *protected_data;
	struct file *exec_file;
	__u64 inode_no;
	__u32 devid;
	const char *filename_ptr;

	/* If previous security checks failed, return early */
	if (ret != 0)
		return ret;

	/* Basic parameter validation */
	if (!bprm)
		return 0;

	/* Get the executable file from bprm */
	exec_file = BPF_CORE_READ(bprm, file);
	if (!exec_file)
		return 0;

	/* Get inode number and device ID using BPF_CORE_READ */
	inode_no = BPF_CORE_READ(exec_file, f_inode, i_ino);
	devid = BPF_CORE_READ(exec_file, f_inode, i_sb, s_dev);

	/* Build key with inode and device ID */
	key.inode = inode_no;
	key.devid = devid;

	/* Update execution attempt statistics */
	stats_key = ATTEMPTED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	/* Check if file is in protected files map */
	protected_data = bpf_map_lookup_elem(&protected_files, &key);
	if (protected_data) {
		/* Get filename for logging */
		filename_ptr = BPF_CORE_READ(bprm, filename);
		send_log_msg(filename_ptr, key.devid, key.inode);

		/* Update blocked execution statistics */
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		return -EPERM;
	}

	/* Update allowed execution statistics */
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
