#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TGID_ALL 0xFFFFFFFFU
#define MAP_ID_ANY 0U

/* rule values; 0 is not a valid rule (absent entries) */
#define POLICY_DENY 1U
#define POLICY_ALLOW 2U

#define EPERM 1

struct policy_key {
	u32 tgid;
	u32 map_id;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct policy_key);
	__type(value, u32);
} antibpfmap SEC(".maps");

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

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
} antibpfmap_log SEC(".maps");

static __always_inline void inc_stat(u32 which)
{
	__u64 *count = bpf_map_lookup_elem(&stats, &which);

	if (count)
		__sync_fetch_and_add(count, 1);
}

/* look up the rule for (tgid, map_id); returns POLICY_DENY,
 * POLICY_ALLOW or 0 when no rule exists
 */
static __always_inline int rule_verdict(u32 tgid, u32 map_id)
{
	struct policy_key key = {
		.tgid = tgid,
		.map_id = map_id,
	};
	u32 *rule = bpf_map_lookup_elem(&antibpfmap, &key);

	return rule ? (int)*rule : 0;
}

SEC("fmod_ret/security_bpf_map")
int BPF_PROG(security_bpf_map, struct bpf_map *map, fmode_t fmode, int ret)
{
	(void)ctx;
	(void)fmode;
	/* Only enforce policy on successful accesses */
	if (ret != 0)
		return ret;

	if (!map)
		return ret;

	const u32 map_id = BPF_CORE_READ(map, id);
	const u32 current_tgid = bpf_get_current_pid_tgid() >> 32;
	int verdict;

	inc_stat(ATTEMPT);

	/* Rule precedence, most specific first:
	 *   1. (tgid, map_id)        this process on this map
	 *   2. (tgid, MAP_ID_ANY)    this process on every map
	 *   3. (TGID_ALL, map_id)    every process on this map
	 *   4. (TGID_ALL, MAP_ID_ANY)  the global default
	 *   5. no rule at all        allow
	 *
	 * Rule values: POLICY_DENY(1) blocks, POLICY_ALLOW(2) passes.
	 * The wildcards are what close the policy: a level-4 deny
	 * blocks every map -- including maps that do not exist yet --
	 * for every process without a more specific rule, so an
	 * attacker can no longer sidestep the blacklist by creating a
	 * fresh map with an unlisted id. Explicit allow rules finally
	 * work as exceptions (previously any lookup hit on level 3
	 * denied first, so the specific-allow branch was dead code).
	 */
	verdict = rule_verdict(current_tgid, map_id);
	if (!verdict)
		verdict = rule_verdict(current_tgid, MAP_ID_ANY);
	if (!verdict)
		verdict = rule_verdict(TGID_ALL, map_id);
	if (!verdict)
		verdict = rule_verdict(TGID_ALL, MAP_ID_ANY);

	if (verdict == POLICY_DENY) {
		/* Denied by policy: block and log */
		const char *action = "BLOCK";
		struct msg_t *data;
		long len;

		/* Send log via ringbuf */
		data = bpf_ringbuf_reserve(&antibpfmap_log, sizeof(*data), 0);

		if (data) {
			__u64 args[3] = { (__u64)current_tgid, (__u64)map_id,
					  (__u64)action };

			/*
			 * A reserved ringbuf record must always be
			 * formatted before it is submitted: ringbuf
			 * pages are not zeroed on reuse, so submitting
			 * an unformatted record would hand stale bytes
			 * from a previously consumed record to the
			 * consumer.
			 */
			len = bpf_snprintf(data->msg, sizeof(data->msg),
					   "pid:%u map_id:%u action:%s", args,
					   sizeof(args));
			if (len < 0)
				bpf_ringbuf_discard(data, 0);
			else
				bpf_ringbuf_submit(data, 0);
		}

		inc_stat(BLOCK);
		return -EPERM;
	}

	/* Default: allow (explicit allow rule or no matching rule) */
	inc_stat(ALLOW);
	return 0;
}

char _license[] SEC("license") = "GPL";
