/*
 * auditproc_kern.c - eBPF audit module for process lifecycle
 *
 * Records fork (sched_process_fork), exec (sched_process_exec) and
 * exit (sched_process_exit) tracepoint events as structured v1
 * records (struct ctforge_event) in the auditproc ring buffer.
 * Pure audit: no policy map, every event is flagged ALLOW.
 */

#include "../../include/ctforge_event.h"
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

enum stat_type {
	FORK_EVENTS = 0,
	EXEC_EVENTS,
	EXIT_EVENTS,
	DROPPED_EVENTS,
};

/* context string selectors; BPF_SNPRINTF needs literal formats,
 * so send_event picks the literal by selector instead of taking
 * a format pointer argument
 */
enum ctx_id {
	CTX_FORK = 0,
	CTX_EXEC,
	CTX_EXIT,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} auditproc_log SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
	__u64 *cnt = bpf_map_lookup_elem(&stats, &idx);

	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

/* Send one v1 event. var is the single argument of the context
 * format string (a pid value or a kernel string pointer, 0 when
 * the caller has no argument to render).
 */
static __always_inline void send_event(__u8 type, __u32 pid, __u32 uid,
				       int ctx_sel, __u64 var)
{
	struct ctforge_event *ev;
	int len;

	ev = bpf_ringbuf_reserve(&auditproc_log, sizeof(*ev), 0);
	if (!ev) {
		inc_stat(DROPPED_EVENTS);
		return;
	}

	/* ringbuf records are recycled memory: zero the whole
	 * record so unused typed fields (dev/ino/value) never leak
	 * stale bytes into the events file
	 */
	__builtin_memset(ev, 0, sizeof(*ev));

	ev->version = CTFORGE_EVENT_VERSION;
	ev->type = type;
	ev->flags = CTFORGE_EV_FLAG_ALLOWED;
	ev->ts_ns = bpf_ktime_get_ns();
	ev->pid = pid;
	ev->uid = uid;

	if (ctx_sel == CTX_FORK)
		len = BPF_SNPRINTF(ev->ctx, sizeof(ev->ctx),
				   "fork parent_pid:%u", var);
	else if (ctx_sel == CTX_EXEC)
		len = BPF_SNPRINTF(ev->ctx, sizeof(ev->ctx),
				   "exec filename:%s", var);
	else
		len = BPF_SNPRINTF(ev->ctx, sizeof(ev->ctx),
				   "exit comm:%s", var);

	/* a record whose ctx failed to render is worthless for an
	 * audit trail: drop it instead of submitting an empty one
	 */
	if (len < 0) {
		bpf_ringbuf_discard(ev, 0);
		inc_stat(DROPPED_EVENTS);
		return;
	}

	bpf_ringbuf_submit(ev, 0);
}

SEC("tracepoint/sched/sched_process_fork")
int tracepoint__sched__sched_process_fork(
	struct trace_event_raw_sched_process_fork *tp)
{
	__u32 uid = (__u32)bpf_get_current_uid_gid();

	inc_stat(FORK_EVENTS);
	send_event(CTFORGE_EV_PROCESS, (__u32)tp->child_pid, uid,
		   CTX_FORK, (__u64)tp->parent_pid);
	return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int tracepoint__sched__sched_process_exec(
	struct trace_event_raw_sched_process_exec *tp)
{
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u64 fname_ptr;

	/* __data_loc packs the filename offset in the low 16 bits
	 * (relative to the record start) and its length in the high
	 * 16 bits; bpf_snprintf %s copies the string safely and
	 * renders an empty string if the read fails
	 */
	fname_ptr = (__u64)tp + (tp->__data_loc_filename & 0xffff);

	inc_stat(EXEC_EVENTS);
	send_event(CTFORGE_EV_PROCESS, (__u32)tp->pid, uid,
		   CTX_EXEC, fname_ptr);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tracepoint__sched__sched_process_exit(
	struct trace_event_raw_sched_process_template *tp)
{
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	char comm[16];

	inc_stat(EXIT_EVENTS);
	/* sched_process_exit 触发时 current 即退出任务本身；新内核
	 * （如 6.x/7.x）的 trace template 已去掉 comm 成员（构建机
	 * BTF 无此字段会编译失败），改用 helper 取当前任务 comm，
	 * 4.15+ 全内核可用且不依赖任何 BTF 字段，语义不变
	 */
	__builtin_memset(comm, 0, sizeof(comm));
	bpf_get_current_comm(comm, sizeof(comm));
	send_event(CTFORGE_EV_PROCESS, (__u32)tp->pid, uid,
		   CTX_EXIT, (__u64)comm);
	return 0;
}

char _license[] SEC("license") = "GPL";
