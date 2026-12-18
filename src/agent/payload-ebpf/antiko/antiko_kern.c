#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_MODULE_NAME_LEN 64
#ifndef EPERM
#define EPERM 1
#endif

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, char[MAX_MODULE_NAME_LEN]);
	__type(value, __u32);
} blocked_modules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

enum log_type {
	BLOCK = 0,
	ALLOW,
};

struct msg_t {
	char msg[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} antiko_log SEC(".maps");

static __always_inline void inc_stat(__u32 key)
{
	__u64 *val = bpf_map_lookup_elem(&stats, &key);

	if (val)
		__sync_fetch_and_add(val, 1);
}

static __always_inline void send_log_msg(enum log_type type,
					 const char *mod_name)
{
	const char *action = (type == BLOCK) ? "BLOCK" : "ALLOW";
	struct msg_t *data;
	long len;

	data = bpf_ringbuf_reserve(&antiko_log, sizeof(*data), 0);
	if (!data)
		return;

	__u32 pid = bpf_get_current_pid_tgid() >> 32;

	/* Prepare arguments for bpf_snprintf */
	__u64 args[3] = { (__u64)pid, (__u64)mod_name, (__u64)action };

	/*
	 * A reserved ringbuf record must always be formatted before it
	 * is submitted: ringbuf pages are not zeroed on reuse, so
	 * submitting an unformatted record would hand stale bytes from
	 * a previously consumed record to the consumer.
	 */
	len = bpf_snprintf(data->msg, sizeof(data->msg),
			   "pid:%u module:%s action:%s", args, sizeof(args));
	if (len < 0) {
		bpf_ringbuf_discard(data, 0);
		return;
	}

	bpf_ringbuf_submit(data, 0);
}

SEC("fmod_ret/security_kernel_read_file")
int BPF_PROG(security_kernel_read_file, struct file *file,
	     enum kernel_read_file_id id, bool contents, int ret)
{
	(void)ctx;
	(void)contents;
	char mod_name[MAX_MODULE_NAME_LEN] = { 0 };
	char all_key[MAX_MODULE_NAME_LEN] = "all";
	struct dentry *dentry;
	const char *dname;
	__u32 *blocked;
	long nread;

	/* Pass a prior LSM/BPF decision through instead of overriding it. */
	if (ret != 0)
		return ret;

	if (id != READING_MODULE)
		return 0;

	if (!file)
		return 0;

	/*
	 * Read the file name one hop at a time: a bare dereference
	 * chain like file->f_path.dentry is a native fixed-offset load
	 * without CO-RE relocation, which reads garbage as soon as the
	 * kernel struct layout drifts.
	 */
	dentry = BPF_CORE_READ(file, f_path.dentry);
	if (!dentry)
		return 0;

	dname = BPF_CORE_READ(dentry, d_name.name);
	if (!dname)
		return 0;

	nread = bpf_probe_read_kernel_str(mod_name, sizeof(mod_name), dname);
	if (nread <= 0)
		return 0;

	inc_stat(0); /* attempted */

	blocked = bpf_map_lookup_elem(&blocked_modules, all_key);
	if (blocked && *blocked) {
		send_log_msg(BLOCK, "blocking ALL modules");
		inc_stat(1);
		return -EPERM;
	}

	/* Check exact filename (e.g., "vboxdrv.ko") */
	blocked = bpf_map_lookup_elem(&blocked_modules, mod_name);
	if (blocked && *blocked) {
		send_log_msg(BLOCK, mod_name);
		inc_stat(1);
		return -EPERM;
	}

	send_log_msg(ALLOW, mod_name);

	inc_stat(2);
	return 0;
}

char _license[] SEC("license") = "GPL";
