/*
 * antiptrace_kern.c - eBPF kernel module for ptrace access control
 * Implements ptrace protection using fmod_ret LSM hook for ptrace_access_check
 * Copyright (c) 2025
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/* Error code definition */
#define EPERM 1

/* Structure to identify target process: device and inode */
struct ptrace_target_key {
	__u64 dev; /* Device number */
	__u64 ino; /* Inode number */
};

/* eBPF hash map for is_protected processes */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct ptrace_target_key);
	__type(value, __u32);
} protected_processes SEC(".maps");

/* Global protection flag */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} global_protection SEC(".maps");

/* eBPF array map for statistics */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 10);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/* Statistics type enumeration (indexes into the stats ARRAY map) */
enum stat_type {
	ATTEMPTED = 0, /* Number of ptrace attempts */
	BLOCK, /* Number of blocked ptrace operations */
	ALLOW, /* Number of allowed ptrace operations */
};

struct msg_t {
	char msg[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} antiptrace_log SEC(".maps");

static __always_inline void send_log_msg(const char *action, __u64 targetpid)
{
	struct msg_t *data;
	long len;

	data = bpf_ringbuf_reserve(&antiptrace_log, sizeof(*data), 0);
	if (!data)
		return;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;

	/* Prepare arguments for bpf_snprintf */
	__u64 args[3] = { (__u64)pid, (__u64)targetpid, (__u64)action };

	len = bpf_snprintf(data->msg, sizeof(data->msg),
			   "pid:%u target pid:%u action:%s", args,
			   sizeof(args));

	/*
	 * A reserved record must be formatted before it is submitted:
	 * ringbuf pages are only zeroed on first use, so submitting a
	 * record whose bpf_snprintf failed would surface stale page
	 * bytes as a garbage event. Discard it instead.
	 */
	if (len < 0) {
		bpf_ringbuf_discard(data, 0);
		return;
	}

	bpf_ringbuf_submit(data, 0);
}

/* LSM hook for security_ptrace_access_check */
SEC("fmod_ret/security_ptrace_access_check")
int BPF_PROG(ptrace_access_check_hook, struct task_struct *child,
	     unsigned int mode, int ret)
{
	(void)ctx;
	(void)mode;
	u64 *count;
	u32 stats_key;
	__u32 *is_protected;
	struct ptrace_target_key key = {};
	__u32 targetpid;

	/* If previous security hook already denied, return directly */
	if (ret != 0)
		return ret;

	/* Basic parameter validation */
	if (!child)
		return 0;

	/* Update statistics: increment ptrace attempt counter */
	stats_key = ATTEMPTED;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	/* Check global protection flag */
	__u32 global_key = 0;
	__u32 *global_flag =
		bpf_map_lookup_elem(&global_protection, &global_key);
	if (global_flag && *global_flag == 1) {
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		/* Log blocked ptrace attempt */
		targetpid = BPF_CORE_READ(child, tgid);
		send_log_msg("GLOBAL_BLOCK", targetpid);

		/* Return permission denied error */
		return -EPERM;
	}

	/* Get target process executable information */
	struct file *exe_file = BPF_CORE_READ(child, mm, exe_file);

	if (!exe_file) {
		/* Update statistics: increment allowed counter */
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0; /* Allow if no executable file */
	}

	/* Get device and inode from executable file */
	struct inode *inode = BPF_CORE_READ(exe_file, f_inode);

	if (!inode) {
		/* Update statistics: increment allowed counter */
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0; /* Allow if no executable file */
	}

	/* Create key for is_protected processes map */
	key.dev = (u64)BPF_CORE_READ(inode, i_sb, s_dev);
	key.ino = (u64)BPF_CORE_READ(inode, i_ino);

	is_protected = bpf_map_lookup_elem(&protected_processes, &key);
	if (is_protected && *is_protected == 1) {
		/* Process executable is is_protected, block ptrace operation */

		/* Update statistics: increment blocked counter */
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		/* ->tgid is the process id the operator correlates;
		 * ->pid is only the thread id of the target task.
		 */
		targetpid = BPF_CORE_READ(child, tgid);
		send_log_msg("BLOCK", targetpid);

		/* Return permission denied error */
		return -EPERM;
	}

	/* Process is not is_protected, allow ptrace operation to continue */

	/* Update statistics: increment allowed counter */
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
