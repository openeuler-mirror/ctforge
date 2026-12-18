/*
 * banopen_kern.c - eBPF kernel module for file open access control
 * Implements file open protection via fmod_ret LSM hook security_file_open
 * Events are sent via BPF ring buffer as struct ctforge_event (v1)
 * Copyright (c) 2024
 */

#include "../../include/ctforge_event.h"
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

enum log_type {
	LOG_GLOBAL_FILE_BLOCK = 0,
	LOG_USER_FILE_BLOCK,
};

struct file_open_target_key {
	__u64 dev;
	__u64 ino;
};

struct file_open_user_target_key {
	__u64 dev;
	__u64 ino;
	__u32 uid;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct file_open_target_key);
	__type(value, __u32);
} global_blocked_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct file_open_user_target_key);
	__type(value, __u32);
} user_blocked_files SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 10);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

enum stat_type {
	FILE_OPEN_ATTEMPTED = 0,
	FILE_OPEN_BLOCKED,
	FILE_OPEN_ALLOWED,
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} banopen_log SEC(".maps");

#define EPERM 1

static __always_inline void send_event(enum log_type type, __u32 uid,
				       __u64 dev, __u64 ino)
{
	struct ctforge_event *ev;
	const char *action = "UNKNOWN";
	unsigned short flags = CTFORGE_EV_FLAG_DENIED;

	if (type == LOG_GLOBAL_FILE_BLOCK)
		action = "global_block";
	else if (type == LOG_USER_FILE_BLOCK)
		action = "user_block";

	ev = bpf_ringbuf_reserve(&banopen_log, sizeof(*ev), 0);
	if (!ev)
		return;

	/* ringbuf records are recycled memory: zero the whole
	 * record so unused typed fields (value/_pad) never leak
	 * stale bytes into the events file
	 */
	__builtin_memset(ev, 0, sizeof(*ev));

	ev->version = CTFORGE_EVENT_VERSION;
	ev->type = CTFORGE_EV_FILE_OPEN;
	ev->flags = flags;
	ev->ts_ns = bpf_ktime_get_ns();
	ev->pid = bpf_get_current_pid_tgid() >> 32;
	ev->uid = uid;
	ev->dev = dev;
	ev->ino = ino;

	BPF_SNPRINTF(ev->ctx, sizeof(ev->ctx), "file_open %s", action);

	bpf_ringbuf_submit(ev, 0);
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(file_open_hook, struct file *file, int ret)
{
	(void)ctx;
	u64 *count;
	u32 stats_key;
	struct file_open_target_key global_key = {};
	struct file_open_user_target_key user_key = {};

	if (ret != 0)
		return ret;

	if (!file)
		return 0;

	struct inode *inode = BPF_CORE_READ(file, f_inode);

	if (!inode)
		return 0;

	stats_key = FILE_OPEN_ATTEMPTED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	__u32 uid = (__u32)BPF_CORE_READ(
		(struct task_struct *)bpf_get_current_task(), cred, uid.val);

	global_key.dev = (u64)BPF_CORE_READ(inode, i_sb, s_dev);
	global_key.ino = (u64)BPF_CORE_READ(inode, i_ino);

	user_key.dev = global_key.dev;
	user_key.ino = global_key.ino;
	user_key.uid = uid;

	/* Check global block list */
	__u32 *global_blocked =
		bpf_map_lookup_elem(&global_blocked_files, &global_key);

	if (global_blocked && *global_blocked == 1) {
		stats_key = FILE_OPEN_BLOCKED;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		send_event(LOG_GLOBAL_FILE_BLOCK, uid, global_key.dev,
			   global_key.ino);
		return -EPERM;
	}

	/* Check user-specific block list */
	__u32 *user_blocked =
		bpf_map_lookup_elem(&user_blocked_files, &user_key);

	if (user_blocked && *user_blocked == 1) {
		stats_key = FILE_OPEN_BLOCKED;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		send_event(LOG_USER_FILE_BLOCK, uid, global_key.dev,
			   global_key.ino);
		return -EPERM;
	}

	/* Allow */
	stats_key = FILE_OPEN_ALLOWED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
