#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_ENTRIES 1024
#define UID_THRESHOLD 1000

struct user_mem_key {
	__u32 uid;
};

struct user_mem_value {
	__u64 last_update;
	__u64 allocated_pages;
	__u64 quota_pages;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct user_mem_key);
	__type(value, struct user_mem_value);
} user_memory_limits SEC(".maps");

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
	DROPPED, /* deny events lost to ringbuf reserve/format failure */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct msg_t {
	char msg[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} limitmem_log SEC(".maps");

/*
 * Emit a deny event. A record that cannot be reserved or formatted is
 * counted as dropped so that blocked == emitted events + dropped stays
 * observable from the stats map.
 */
static __always_inline void send_deny_event(__u32 uid, __u64 allocated_pages)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	__u64 args[3] = { (__u64)pid, (__u64)uid, allocated_pages };
	__u32 stats_key = DROPPED;
	__u64 *count;
	struct msg_t *data;
	long len;

	data = bpf_ringbuf_reserve(&limitmem_log, sizeof(*data), 0);
	if (!data)
		goto dropped;

	/*
	 * A reserved record must be formatted before it is submitted:
	 * ringbuf pages are only zeroed on first use, so submitting a
	 * record whose bpf_snprintf failed would surface stale page
	 * bytes as a garbage event. Discard it instead.
	 */
	len = bpf_snprintf(data->msg, sizeof(data->msg),
			   "pid:%u uid:%u mem_alloc denied: allocated_pages=%llu",
			   args, sizeof(args));
	if (len < 0) {
		bpf_ringbuf_discard(data, 0);
		goto dropped;
	}

	bpf_ringbuf_submit(data, 0);
	return;
dropped:
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
}

#ifndef ENOMEM
#define ENOMEM 12
#endif

/**
 * BPF_PROG(security_vm_enough_memory_mm) - LSM hook for memory allocation
 * @mm: mm struct
 * @pages: number of pages to allocate
 * @ret: return value from previous hooks
 *
 * This hook intercepts memory allocation attempts and checks if the user
 * has exceeded their memory allocation quota. Returns -ENOMEM if quota is
 * exceeded, 0 otherwise.
 */
SEC("fmod_ret/security_vm_enough_memory_mm")
int BPF_PROG(security_vm_enough_memory_mm, struct mm_struct *mm, long pages,
	     int ret)
{
	(void)ctx;
	if (ret != 0)
		return ret;

	struct task_struct *task;

	if (!mm)
		return 0;

	/* Plain dereference would bake in the offset; go through CO-RE */
	task = BPF_CORE_READ(mm, owner);
	if (!task)
		return 0;

	__u32 uid = BPF_CORE_READ(task, cred, uid.val);

	/*
	 * Skip system users entirely: they are never limited, and
	 * counting them as allowed would break the invariant
	 * attempts == blocked + allowed (system daemons allocate
	 * constantly and would flood the allowed counter).
	 */
	if (uid < UID_THRESHOLD)
		return 0;

	/* Increment attempt counter */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	struct user_mem_key key = { .uid = uid };
	struct user_mem_value *value =
		bpf_map_lookup_elem(&user_memory_limits, &key);

	if (!value) {
		/* Initialize new user entry. The first allocation must
		 * also respect the quota, otherwise a fresh user can
		 * request any amount in a single call.
		 */
		struct user_mem_value new_value = {
			.last_update = bpf_ktime_get_ns(),
			.allocated_pages = pages,
			.quota_pages = 100000, /* 400 MB default (4KB/page) */
		};

		bpf_map_update_elem(&user_memory_limits, &key, &new_value,
				    BPF_ANY);

		if (new_value.allocated_pages > new_value.quota_pages) {
			send_deny_event(uid, new_value.allocated_pages);

			stats_key = BLOCK;
			count = bpf_map_lookup_elem(&stats, &stats_key);
			if (count)
				__sync_fetch_and_add(count, 1);

			return -ENOMEM;
		}

		stats_key = ALLOW;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);
		return 0;
	}

	__u64 current_time = bpf_ktime_get_ns();
	__u64 time_diff = current_time - value->last_update;

	/* Reset quota every 10 seconds */
	if (time_diff > 10000000000ULL) { /* 10e9 ns = 10 sec */
		value->allocated_pages = pages;
		value->last_update = current_time;
	} else {
		/* atomic add: concurrent mmaps on several CPUs must
		 * not lose updates, otherwise the quota under-enforces
		 */
		__sync_fetch_and_add(&value->allocated_pages, pages);
	}

	if (value->allocated_pages > value->quota_pages) {
		send_deny_event(uid, value->allocated_pages);

		stats_key = BLOCK;
		count = bpf_map_lookup_elem(&stats, &stats_key);
		if (count)
			__sync_fetch_and_add(count, 1);

		return -ENOMEM;
	}

	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return 0;
}

char _license[] SEC("license") = "GPL";
