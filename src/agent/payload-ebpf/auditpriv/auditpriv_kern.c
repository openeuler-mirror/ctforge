/*
 * auditpriv_kern.c - eBPF audit module for privilege transitions
 *
 * Records credential transitions via the security_task_fix_setuid,
 * security_task_fix_setgid and security_capset LSM hooks as
 * structured v1 records (struct ctforge_event) in the auditpriv
 * ring buffer. Pure audit: transitions are recorded but never
 * denied.
 *
 * Only transitions that actually change a credential field are
 * recorded: no-op setuid family calls (e.g. root setuid(0)) are
 * skipped. Unprivileged setuid(0) attempts fail in the syscall
 * logic before the LSM hook runs, so they never appear here; the
 * syscall returns EPERM without calling security_task_fix_setuid.
 * Setuid-bit execs install credentials via commit_creds and do
 * not pass through task_fix_setuid either (correlate auditproc
 * exec events for those). sudo/su/runuser are covered through
 * their explicit setuid+setgid+capset syscalls.
 *
 * Typed fields: value carries the new euid (setuid), the new egid
 * (setgid) or the new effective capability set (capset); ctx
 * renders the old->new pairs.
 */

#include "../../include/ctforge_event.h"
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

enum stat_type {
	SETUID_EVENTS = 0,
	SETGID_EVENTS,
	CAPSET_EVENTS,
	DROPPED_EVENTS,
};

/* context string selectors; BPF_SNPRINTF needs literal formats,
 * so send_event picks the literal by selector
 */
enum ctx_id {
	CTX_SETUID = 0,
	CTX_SETGID,
	CTX_CAPSET,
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
} auditpriv_log SEC(".maps");

static __always_inline void inc_stat(__u32 idx)
{
	__u64 *cnt = bpf_map_lookup_elem(&stats, &idx);

	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

/* Send one v1 event. value carries the destination id (new euid
 * or new egid) or the new effective capability set; a0..a8 render
 * the old->new credential pairs plus the LSM_SETID_* flags (uid
 * and gid hooks) or the capability pairs (capset hook).
 */
static __always_inline void send_event(__u8 type, __u32 pid, __u32 uid,
				       __u64 value, int ctx_sel, __u64 a0,
				       __u64 a1, __u64 a2, __u64 a3,
				       __u64 a4, __u64 a5, __u64 a6,
				       __u64 a7, __u64 a8)
{
	struct ctforge_event *ev;
	int len;

	ev = bpf_ringbuf_reserve(&auditpriv_log, sizeof(*ev), 0);
	if (!ev) {
		inc_stat(DROPPED_EVENTS);
		return;
	}

	/* ringbuf records are recycled memory: zero the whole
	 * record so unused typed fields (dev/ino) never leak stale
	 * bytes into the events file
	 */
	__builtin_memset(ev, 0, sizeof(*ev));

	ev->version = CTFORGE_EVENT_VERSION;
	ev->type = type;
	ev->flags = CTFORGE_EV_FLAG_ALLOWED;
	ev->ts_ns = bpf_ktime_get_ns();
	ev->pid = pid;
	ev->uid = uid;
	ev->value = value;

	if (ctx_sel == CTX_SETUID)
		len = BPF_SNPRINTF(
			ev->ctx, sizeof(ev->ctx),
			"setuid uid:%u->%u euid:%u->%u suid:%u->%u fsuid:%u->%u flags:%u",
			a0, a1, a2, a3, a4, a5, a6, a7, a8);
	else if (ctx_sel == CTX_SETGID)
		len = BPF_SNPRINTF(
			ev->ctx, sizeof(ev->ctx),
			"setgid gid:%u->%u egid:%u->%u sgid:%u->%u fsgid:%u->%u flags:%u",
			a0, a1, a2, a3, a4, a5, a6, a7, a8);
	else
		len = BPF_SNPRINTF(
			ev->ctx, sizeof(ev->ctx),
			"capset eff:%llx->%llx perm:%llx->%llx inh:%llx->%llx",
			a0, a1, a2, a3, a4, a5);

	/* A reserved record must be formatted before it is submitted:
	 * submitting after a failed bpf_snprintf would surface an
	 * empty ctx record. Count it as dropped so the per-type
	 * counters stay reconcilable with the events file.
	 */
	if (len < 0) {
		bpf_ringbuf_discard(ev, 0);
		inc_stat(DROPPED_EVENTS);
		return;
	}

	bpf_ringbuf_submit(ev, 0);
}

SEC("fmod_ret/security_task_fix_setuid")
int BPF_PROG(task_fix_setuid_hook, struct cred *new,
	     const struct cred *old, int flags, int ret)
{
	(void)ctx;
	__u64 id = bpf_get_current_pid_tgid();
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u32 o_uid, o_euid, o_suid, o_fsuid;
	__u32 n_uid, n_euid, n_suid, n_fsuid;

	if (ret != 0)
		return ret;

	if (!new || !old)
		return 0;

	o_uid = BPF_CORE_READ(old, uid.val);
	o_euid = BPF_CORE_READ(old, euid.val);
	o_suid = BPF_CORE_READ(old, suid.val);
	o_fsuid = BPF_CORE_READ(old, fsuid.val);
	n_uid = BPF_CORE_READ(new, uid.val);
	n_euid = BPF_CORE_READ(new, euid.val);
	n_suid = BPF_CORE_READ(new, suid.val);
	n_fsuid = BPF_CORE_READ(new, fsuid.val);

	/* record real transitions only: a no-change setuid call
	 * (root setuid(0), or a no-op setresuid) is not a
	 * privilege event
	 */
	if (n_uid == o_uid && n_euid == o_euid && n_suid == o_suid &&
	    n_fsuid == o_fsuid)
		return 0;

	inc_stat(SETUID_EVENTS);
	send_event(CTFORGE_EV_PRIV, (__u32)(id >> 32), uid, n_euid,
		   CTX_SETUID, o_uid, n_uid, o_euid, n_euid, o_suid,
		   n_suid, o_fsuid, n_fsuid, flags);

	return 0;
}

SEC("fmod_ret/security_task_fix_setgid")
int BPF_PROG(task_fix_setgid_hook, struct cred *new,
	     const struct cred *old, int flags, int ret)
{
	(void)ctx;
	__u64 id = bpf_get_current_pid_tgid();
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u32 o_gid, o_egid, o_sgid, o_fsgid;
	__u32 n_gid, n_egid, n_sgid, n_fsgid;

	if (ret != 0)
		return ret;

	if (!new || !old)
		return 0;

	o_gid = BPF_CORE_READ(old, gid.val);
	o_egid = BPF_CORE_READ(old, egid.val);
	o_sgid = BPF_CORE_READ(old, sgid.val);
	o_fsgid = BPF_CORE_READ(old, fsgid.val);
	n_gid = BPF_CORE_READ(new, gid.val);
	n_egid = BPF_CORE_READ(new, egid.val);
	n_sgid = BPF_CORE_READ(new, sgid.val);
	n_fsgid = BPF_CORE_READ(new, fsgid.val);

	/* record real transitions only (see the setuid hook) */
	if (n_gid == o_gid && n_egid == o_egid && n_sgid == o_sgid &&
	    n_fsgid == o_fsgid)
		return 0;

	inc_stat(SETGID_EVENTS);
	send_event(CTFORGE_EV_PRIV, (__u32)(id >> 32), uid, n_egid,
		   CTX_SETGID, o_gid, n_gid, o_egid, n_egid, o_sgid,
		   n_sgid, o_fsgid, n_fsgid, flags);

	return 0;
}

SEC("fmod_ret/security_capset")
int BPF_PROG(capset_hook, struct cred *new, const struct cred *old,
	     const kernel_cap_t *effective,
	     const kernel_cap_t *inheritable,
	     const kernel_cap_t *permitted, int ret)
{
	(void)ctx;
	__u64 id = bpf_get_current_pid_tgid();
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u64 o_eff, o_inh, o_perm;
	__u64 n_eff, n_inh, n_perm;

	if (ret != 0)
		return ret;

	if (!new || !old || !effective || !inheritable || !permitted)
		return 0;

	/* the hook receives the proposed new sets computed by the
	 * capset syscall; compare them against the current ones
	 */
	o_eff = BPF_CORE_READ(old, cap_effective.val);
	o_inh = BPF_CORE_READ(old, cap_inheritable.val);
	o_perm = BPF_CORE_READ(old, cap_permitted.val);
	n_eff = BPF_CORE_READ(effective, val);
	n_inh = BPF_CORE_READ(inheritable, val);
	n_perm = BPF_CORE_READ(permitted, val);

	/* record real changes only: identical capability sets mean
	 * a no-op capset (common during login session setup)
	 */
	if (n_eff == o_eff && n_inh == o_inh && n_perm == o_perm)
		return 0;

	inc_stat(CAPSET_EVENTS);
	send_event(CTFORGE_EV_PRIV, (__u32)(id >> 32), uid, n_eff,
		   CTX_CAPSET, o_eff, n_eff, o_perm, n_perm, o_inh,
		   n_inh, 0, 0, 0);

	return 0;
}

char _license[] SEC("license") = "GPL";
