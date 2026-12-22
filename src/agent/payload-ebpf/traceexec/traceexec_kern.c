#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#include "traceexec.h"

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} traceexec_log SEC(".maps");

struct msg_t {
	char msg[256];
};

SEC("tracepoint/syscalls/sys_enter_execve")
int tracepoint__syscalls__sys_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
	struct task_struct *task;
	pid_t pid, ppid;
	uid_t uid;
	char *cmd_ptr;

	/* Collect basic process info */
	u64 id = bpf_get_current_pid_tgid();

	pid = (pid_t)(id >> 32);
	/* bpf_get_current_uid_gid() packs uid in the low 32 bits and gid
	 * in the high ones (the opposite of bpf_get_current_pid_tgid()),
	 * so truncating to uid_t keeps the uid.
	 */
	uid = (uid_t)bpf_get_current_uid_gid();

	task = (struct task_struct *)bpf_get_current_task();
	ppid = (pid_t)BPF_CORE_READ(task, real_parent, tgid);

	/* Reserve space in ring buffer */
	struct msg_t *msg =
		bpf_ringbuf_reserve(&traceexec_log, sizeof(*msg), 0);

	if (!msg)
		return 0;

	/* Read command name from execve arg[0]. This is a USER
	 * space pointer, it must be read with the _user helper
	 */
	cmd_ptr = (char *)BPF_CORE_READ(ctx, args[0]);
	char comm[TASK_COMM_LEN] = {};

	bpf_probe_read_user_str(comm, sizeof(comm), cmd_ptr);

	/* Read parent comm from task->comm (kernel space pointer) */
	char pcomm[TASK_COMM_LEN] = {};

	cmd_ptr = (char *)BPF_CORE_READ(task, comm);
	/* task->comm is a 16-byte array; bound the copy by the source
	 * size so the read cannot run past it if the NUL terminator
	 * were ever missing.
	 */
	bpf_probe_read_str(pcomm, sizeof(task->comm), cmd_ptr);

	/* Format log message */
	__u64 args[5] = { (__u64)pid, (__u64)comm, (__u64)pcomm, (__u64)ppid,
			  (__u64)uid };

	long len = bpf_snprintf(msg->msg, sizeof(msg->msg),
		     "pid:%u comm:%s pcomm:%s ppid:%u uid:%u", args,
		     sizeof(args));

	if (len < 0) {
		/* A reserved record that failed to format
		 * would surface stale ringbuf bytes;
		 * discard it instead of submitting.
		 */
		bpf_ringbuf_discard(msg, 0);
	} else {
		bpf_ringbuf_submit(msg, 0);
	}

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
