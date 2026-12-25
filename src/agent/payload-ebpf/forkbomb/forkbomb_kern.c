#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef EPERM
#define EPERM 1
#endif

#define MAX_UIDS 65536
#define DEFAULT_RATE_LIMIT 100
#define WINDOW_NS 1000000000ULL /* 1 second */

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

/*
 * Rate state packed into one 64-bit word, so a single atomic XADD
 * both increments the counter and observes the window:
 *   bits 63..32: window epoch = now / WINDOW_NS
 *   bits 31..0:  forks within the current window
 *
 * The previous {last_ts_ns, count} layout reset the window with a
 * plain map_update that overwrote both fields while concurrent
 * forks on other CPUs were still XADDing the counter -- torn state
 * and lost updates, i.e. under-enforcement precisely under the
 * concurrent fork storm this module exists to stop. With the
 * packed word the window switch is a compare-and-swap that either
 * wins (installs the new epoch with count 1) or loses (another
 * CPU switched first). A couple of events may be lost at a window
 * boundary; a whole window can no longer be.
 *
 * Fixed epoch windows mean a storm straddling a boundary can burst
 * up to limit*2 within WINDOW_NS; the alternative (sliding window)
 * cannot be maintained with one atomic word.
 */
#define RATE_EPOCH_SHIFT 32
#define RATE_COUNT_MASK 0xFFFFFFFFULL

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, MAX_UIDS);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} uid_rate SEC(".maps");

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
} forkbomb_log SEC(".maps");

static __always_inline void inc_stat(__u32 which)
{
	__u64 *count = bpf_map_lookup_elem(&stats, &which);

	if (count)
		__sync_fetch_and_add(count, 1);
}

SEC("fmod_ret/security_task_alloc")
int BPF_PROG(task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
	(void)ctx;
	/* Prior hooks may already have denied this task_alloc:
	 * the fmod_ret chain does not short-circuit, so a plain
	 * return 0 on the allow paths would OVERRIDE the denial
	 * and let the fork through. Pass non-zero returns
	 * through untouched, before any map traffic.
	 */
	if (ret != 0)
		return ret;
	(void)task;
	(void)clone_flags;
	__u64 now = bpf_ktime_get_ns();
	__u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	__u32 cfg_key = 0;
	__u32 *rate_limit = bpf_map_lookup_elem(&config_map, &cfg_key);
	__u64 *packed;
	__u64 epoch, old;
	__u32 limit;

	/* With no limit configured the hook must cost one map lookup
	 * and out -- no cross-CPU stat atomics on every fork of every
	 * uid on the system. Stats only accumulate while the limiter
	 * is armed.
	 */
	if (!rate_limit || *rate_limit == 0)
		return 0;
	limit = *rate_limit;

	inc_stat(ATTEMPT);
	epoch = now / WINDOW_NS;

	packed = bpf_map_lookup_elem(&uid_rate, &uid);
	if (!packed) {
		/* First tracked fork of this uid. Two CPUs racing the
		 * first fork both write BPF_ANY and both pass: at most
		 * one fork escapes the very first window.
		 */
		__u64 init = (epoch << RATE_EPOCH_SHIFT) | 1;

		bpf_map_update_elem(&uid_rate, &uid, &init, BPF_ANY);
		inc_stat(ALLOW);
		return 0;
	}

	old = __sync_fetch_and_add(packed, 1);

	if ((old >> RATE_EPOCH_SHIFT) != epoch) {
		/* Window rolled over: install the new epoch with
		 * count 1. The expected value is old + 1 (our own
		 * increment); losing the race only means another CPU
		 * switched first.
		 */
		__u64 fresh = (epoch << RATE_EPOCH_SHIFT) | 1;

		__sync_val_compare_and_swap(packed, old + 1, fresh);
		inc_stat(ALLOW);
		return 0;
	}

	if ((old & RATE_COUNT_MASK) + 1 > limit) {
		/* Fork ordinal exceeds the limit: block and log */
		struct msg_t *data;
		__u64 count = (old & RATE_COUNT_MASK) + 1;
		long len;

		data = bpf_ringbuf_reserve(&forkbomb_log, sizeof(*data), 0);

		if (data) {
			__u32 pid = bpf_get_current_pid_tgid() >> 32;
			__u64 args[3] = { (__u64)pid, (__u64)uid, count };

			/*
			 * A reserved ringbuf record must always be
			 * formatted before it is submitted: ringbuf
			 * pages are not zeroed on reuse, so submitting
			 * an unformatted record would hand stale bytes
			 * from a previously consumed record to the
			 * consumer.
			 */
			len = bpf_snprintf(data->msg, sizeof(data->msg),
					   "pid:%u uid:%u blocked: fork count=%llu exceeds limit",
					   args, sizeof(args));
			if (len < 0)
				bpf_ringbuf_discard(data, 0);
			else
				bpf_ringbuf_submit(data, 0);
		}

		inc_stat(BLOCK);
		return -EPERM;
	}

	inc_stat(ALLOW);
	return 0;
}

char _license[] SEC("license") = "GPL";
