#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_PATH_LEN 255
#ifndef EPERM
#define EPERM 1
#endif

struct protected_file_key {
	__u64 inode;
	__u64 devid;
};

struct protected_file_data {
	char path[MAX_PATH_LEN + 1];
	__u32 path_len;
	__u32 enabled;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct protected_file_key);
	__type(value, struct protected_file_data);
} protected_files SEC(".maps");

enum kill_stat_type {
	KILL_ATTEMPTED = 0,
	KILL_BLOCKED,
	KILL_ALLOWED,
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
} antikill_log SEC(".maps");

SEC("fmod_ret/security_task_kill")
int BPF_PROG(security_task_kill, struct task_struct *p,
	     struct kernel_siginfo *info, int sig, const struct cred *cred,
	     int ret)
{
	(void)ctx;
	(void)info;
	(void)sig;
	(void)cred;
	if (ret != 0)
		return ret;

	if (!p)
		return 0;

	__u32 stats_key = KILL_ATTEMPTED;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	struct file *exec_file = BPF_CORE_READ(p, mm, exe_file);

	if (!exec_file) {
		struct task_struct *real_parent = BPF_CORE_READ(p, real_parent);

		if (real_parent)
			exec_file = BPF_CORE_READ(real_parent, mm, exe_file);
	}

	if (!exec_file)
		goto allow;

	__u64 inode_no = BPF_CORE_READ(exec_file, f_inode, i_ino);
	__u64 devid = BPF_CORE_READ(exec_file, f_inode, i_sb, s_dev);

	struct protected_file_key key = {
		.inode = inode_no,
		.devid = devid,
	};

	struct protected_file_data *protected_data =
		bpf_map_lookup_elem(&protected_files, &key);

	if (!protected_data || !protected_data->enabled)
		goto allow;

	/* Block the kill */
	stats_key = KILL_BLOCKED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	/* Log only on block */
	struct msg_t *data =
		bpf_ringbuf_reserve(&antikill_log, sizeof(*data), 0);

	if (data) {
		__u32 sender_pid = bpf_get_current_pid_tgid() >> 32;
		/* ->tgid is the process id the operator correlates;
		 * ->pid is only the thread id of the target task.
		 */
		__u32 target_pid = BPF_CORE_READ(p, tgid);
		const char *action = "BLOCK";
		__u64 args[5] = { (__u64)sender_pid, (__u64)target_pid, devid,
				  inode_no, (__u64)action };
		long len;

		len = bpf_snprintf(data->msg, sizeof(data->msg),
				"sender:%u target:%u dev:%llu ino:%llu action:%s",
				args, sizeof(args));
		if (len < 0) {
			/* A reserved record that failed to format would
			 * surface stale ringbuf bytes as a garbage
			 * event; discard it instead of submitting.
			 */
			bpf_ringbuf_discard(data, 0);
		} else {
			bpf_ringbuf_submit(data, 0);
		}
	}

	return -EPERM;

allow:
	stats_key = KILL_ALLOWED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
