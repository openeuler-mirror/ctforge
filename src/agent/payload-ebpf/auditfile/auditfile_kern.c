/*
 * auditfile_kern.c - eBPF audit module for sensitive file access
 *
 * Watches opens of configured files (dev+ino keys, e.g. /etc/passwd,
 * ssh keys, credentials) via the security_file_open LSM hook and
 * emits structured v1 events (struct ctforge_event) to the ring
 * buffer. Pure audit: opens are recorded but never denied.
 */

#include "../../include/ctforge_event.h"
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

enum stat_type {
	OPEN_EVENTS = 0,
	DROPPED_EVENTS,
};

struct watched_key {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct watched_key);
	__type(value, __u32);
} watched_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} auditfile_log SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
	__u64 *cnt = bpf_map_lookup_elem(&stats, &idx);

	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

/* Send one v1 event. name is a kernel pointer to the dentry name
 * (d_name.name); it renders as an empty string when unreadable.
 */
static __always_inline void send_event(__u32 pid, __u32 uid, __u64 dev,
				       __u64 ino, __u64 name)
{
	struct ctforge_event *ev;

	ev = bpf_ringbuf_reserve(&auditfile_log, sizeof(*ev), 0);
	if (!ev) {
		inc_stat(DROPPED_EVENTS);
		return;
	}

	/* ringbuf records are recycled memory: zero the whole
	 * record so unused typed fields never leak stale bytes
	 * into the events file
	 */
	__builtin_memset(ev, 0, sizeof(*ev));

	ev->version = CTFORGE_EVENT_VERSION;
	ev->type = CTFORGE_EV_FILE_OPEN;
	ev->flags = CTFORGE_EV_FLAG_ALLOWED;
	ev->ts_ns = bpf_ktime_get_ns();
	ev->pid = pid;
	ev->uid = uid;
	ev->dev = dev;
	ev->ino = ino;

	BPF_SNPRINTF(ev->ctx, sizeof(ev->ctx), "watched_open name:%s",
		     name);

	bpf_ringbuf_submit(ev, 0);
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(file_open_hook, struct file *file, int ret)
{
	struct inode *inode;
	struct watched_key key = {};
	__u64 id = bpf_get_current_pid_tgid();
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u32 *watched;
	__u64 dev, ino;

	if (ret != 0)
		return ret;

	if (!file)
		return 0;

	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return 0;

	key.dev = (__u64)BPF_CORE_READ(inode, i_sb, s_dev);
	key.ino = (__u64)BPF_CORE_READ(inode, i_ino);

	watched = bpf_map_lookup_elem(&watched_files, &key);
	if (!watched || !*watched)
		return 0;

	inc_stat(OPEN_EVENTS);
	send_event(id >> 32, uid, key.dev, key.ino,
		   (__u64)BPF_CORE_READ(file, f_path.dentry, d_name.name));

	return 0;
}

char _license[] SEC("license") = "GPL";
