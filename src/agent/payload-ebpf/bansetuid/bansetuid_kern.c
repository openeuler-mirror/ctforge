#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef EPERM
#define EPERM 1
#endif

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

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
} bansetuid_log SEC(".maps");

SEC("lsm/task_fix_setuid")
int BPF_PROG(task_fix_setuid, struct cred *new, const struct cred *old,
	     int flags)
{
	(void)ctx;
	(void)flags;
	/* ATTEMPT */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	__u32 cfg_key = 0;
	__u32 *enabled = bpf_map_lookup_elem(&config_map, &cfg_key);

	if (!enabled || *enabled == 0) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	/* fsuid must be covered as well: it is the identity used for
	 * file permission checks, so setfsuid(0) would bypass the
	 * module otherwise. old->suid == 0 means a root process that
	 * temporarily dropped euid: restoring it is legitimate. The
	 * same restoration logic applies to fsuid and fsgid: a caller
	 * already holding root file-access identity is not an
	 * escalation target.
	 */
	if ((new->uid.val == 0 || new->euid.val == 0 || new->suid.val == 0 ||
	     new->fsuid.val == 0) &&
	    (old->uid.val != 0 && old->euid.val != 0 &&
	     old->suid.val != 0 && old->fsuid.val != 0)) {
		/* BLOCK */
		struct msg_t *log_data = bpf_ringbuf_reserve(
			&bansetuid_log, sizeof(*log_data), 0);

		if (log_data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			const char *op = "setuid";
			const char *action = "BLOCK";
			__u64 args[3] = { (__u64)pid, (__u64)op,
					  (__u64)action };
			int len = bpf_snprintf(log_data->msg,
					       sizeof(log_data->msg),
					       "pid:%u op:%s action:%s",
					       args, sizeof(args));

			if (len < 0)
				bpf_ringbuf_discard(log_data, 0);
			else
				bpf_ringbuf_submit(log_data, 0);
		}
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return -EPERM;
	}

	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return 0;
}

SEC("lsm/task_fix_setgid")
int BPF_PROG(task_fix_setgid, struct cred *new, const struct cred *old,
	     int flags)
{
	(void)ctx;
	(void)flags;
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	__u32 cfg_key = 0;
	__u32 *enabled = bpf_map_lookup_elem(&config_map, &cfg_key);

	if (!enabled || *enabled == 0) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	/* fsgid must be covered as well (see the setuid hook above) */
	if ((new->gid.val == 0 || new->egid.val == 0 || new->sgid.val == 0 ||
	     new->fsgid.val == 0) &&
	    (old->gid.val != 0 && old->egid.val != 0 &&
	     old->sgid.val != 0 && old->fsgid.val != 0)) {
		struct msg_t *log_data = bpf_ringbuf_reserve(
			&bansetuid_log, sizeof(*log_data), 0);

		if (log_data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			const char *op = "setgid";
			const char *action = "BLOCK";
			__u64 args[3] = { (__u64)pid, (__u64)op,
					  (__u64)action };
			int len = bpf_snprintf(log_data->msg,
					       sizeof(log_data->msg),
					       "pid:%u op:%s action:%s",
					       args, sizeof(args));

			if (len < 0)
				bpf_ringbuf_discard(log_data, 0);
			else
				bpf_ringbuf_submit(log_data, 0);
		}
		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return -EPERM;
	}

	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return 0;
}

/* Exec of a setuid/setgid-bit binary never passes through the
 * task_fix_set* hooks: bprm_fill_uid() writes the file owner straight
 * into bprm->cred->euid/egid during exec.  Hooking bprm_creds_from_file
 * (which runs right after bprm_fill_uid) closes the classic "non-root
 * execs a setuid-root binary" escalation path.
 *
 * The capability LSM runs first in this hook and rewrites the saved
 * and file-access ids of bprm->cred to mirror the new euid/egid, so
 * those fields no longer carry the caller's own values here.  The
 * old-side test is therefore evaluated on the caller's current cred,
 * mirroring the two hooks above: a zero on the caller side means root
 * or retained root privilege, so ending at euid/egid 0 is not an
 * escalation.
 *
 * Stats only count genuine root-ward transitions; ordinary execs (root
 * included) are invisible so stat windows stay meaningful and exact.
 */
SEC("lsm/bprm_creds_from_file")
int BPF_PROG(bprm_creds_from_file, struct linux_binprm *bprm,
	     struct file *file)
{
	(void)ctx;
	(void)file;
	struct task_struct *task;
	struct msg_t *log_data;
	__u32 b_euid, b_egid;
	__u32 cur_uid, cur_euid, cur_suid, cur_fsuid;
	__u32 cur_gid, cur_egid, cur_sgid, cur_fsgid;
	__u32 stats_key;
	__u64 *count;
	__u32 cfg_key = 0;
	__u32 *enabled;

	b_euid = BPF_CORE_READ(bprm, cred, euid.val);
	b_egid = BPF_CORE_READ(bprm, cred, egid.val);

	/* Cheap exit first: this exec cannot end up with euid/egid 0. */
	if (b_euid != 0 && b_egid != 0)
		return 0;

	task = (struct task_struct *)bpf_get_current_task();
	cur_uid = BPF_CORE_READ(task, cred, uid.val);
	cur_euid = BPF_CORE_READ(task, cred, euid.val);
	cur_suid = BPF_CORE_READ(task, cred, suid.val);
	cur_fsuid = BPF_CORE_READ(task, cred, fsuid.val);
	cur_gid = BPF_CORE_READ(task, cred, gid.val);
	cur_egid = BPF_CORE_READ(task, cred, egid.val);
	cur_sgid = BPF_CORE_READ(task, cred, sgid.val);
	cur_fsgid = BPF_CORE_READ(task, cred, fsgid.val);

	if (!((b_euid == 0 && cur_uid != 0 && cur_euid != 0 &&
	       cur_suid != 0 && cur_fsuid != 0) ||
	      (b_egid == 0 && cur_gid != 0 && cur_egid != 0 &&
	       cur_sgid != 0 && cur_fsgid != 0)))
		return 0;

	/* ATTEMPT */
	stats_key = ATTEMPT;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	enabled = bpf_map_lookup_elem(&config_map, &cfg_key);
	if (!enabled || *enabled == 0) {
		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	/* BLOCK */
	log_data = bpf_ringbuf_reserve(&bansetuid_log,
				       sizeof(*log_data), 0);
	if (log_data) {
		__u32 pid = bpf_get_current_pid_tgid() >> 32;
		const char *op = "exec";
		const char *action = "BLOCK";
		__u64 args[3] = { (__u64)pid, (__u64)op,
				  (__u64)action };
		int len = bpf_snprintf(log_data->msg, sizeof(log_data->msg),
				       "pid:%u op:%s action:%s", args,
				       sizeof(args));

		if (len < 0)
			bpf_ringbuf_discard(log_data, 0);
		else
			bpf_ringbuf_submit(log_data, 0);
	}
	stats_key = BLOCK;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return -EPERM;
}

char LICENSE[] SEC("license") = "GPL";
