#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define ETH_P_IP 0x0800 /* Internet Protocol packet     */
#define ETH_P_IPV6 0x86DD /* IPv6 over bluebook           */
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8
#define ETH_ALEN 6

/* allow libcs like musl to deactivate this, glibc does not implement this. */
#ifndef __UAPI_DEF_ETHHDR
#define __UAPI_DEF_ETHHDR 1
#endif

#ifndef __LITTLE_ENDIAN
#define __LITTLE_ENDIAN 1234
#endif
#ifndef __LITTLE_ENDIAN_BITFIELD
#define __LITTLE_ENDIAN_BITFIELD
#endif

#ifndef __BIG_ENDIAN
#define __BIG_ENDIAN 4321
#endif
#ifndef __BIG_ENDIAN_BITFIELD
#define __BIG_ENDIAN_BITFIELD
#endif

static u16 htons(u16 x)
{
	union {
		unsigned int a;
		unsigned char b;
	} c;
	c.a = 1;

	if (c.b == 1)
		return ((x & 0x00ff) << 8) | ((x & 0xff00) >> 8);

	return x;
}

/* pinning is handled from user space (pin_fwrules_map): the
 * light-skeleton generator would otherwise try to pin the map on the
 * build host while tracing the object load
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(key_size, sizeof(unsigned int));
	__uint(value_size, sizeof(unsigned int));
	__uint(max_entries, 4096);
} ctk_fwrules SEC(".maps");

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
} firewalld_log SEC(".maps");

SEC("xdp")
int ctk_firewalld(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct ethhdr *eth = data;
	struct iphdr *iph;
	u16 h_proto;
	u64 nh_off;
	unsigned int sip = 0;
	unsigned int m = 0xffffffff;
	unsigned int *value = NULL;
	int i;
	struct msg_t *log_data;

	/* Update attempt counter */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	nh_off = sizeof(*eth);
	if (data + nh_off > data_end)
		goto allow;

	h_proto = eth->h_proto;
	/* unwrap up to two stacked VLAN headers (802.1Q and 802.1ad) so
	 * that double-tagged IPv4 cannot slip past the filter
	 */
	for (i = 0; i < 2; i++) {
		struct vlan_hdr *vhdr;

		if (h_proto != htons(ETH_P_8021Q) &&
		    h_proto != htons(ETH_P_8021AD))
			break;

		vhdr = data + nh_off;
		nh_off += sizeof(struct vlan_hdr);
		if (data + nh_off > data_end)
			goto allow;

		h_proto = vhdr->h_vlan_encapsulated_proto;
	}

	if (h_proto != htons(ETH_P_IP))
		goto allow;

	if (data + nh_off + sizeof(*iph) > data_end)
		goto allow;

	iph = data + nh_off;

	/* filter source ip */
	sip = iph->saddr;
	sip = (sip >> 24) | (((sip >> 16) & 0xff) << 8) |
	      (((sip >> 8) & 0xff) << 16) | ((sip & 0xff) << 24);

	/* eBPF loop limit: split into 3 parts to satisfy verifier */
	for (i = 0; i < 14; i++) {
		sip &= m;
		value = bpf_map_lookup_elem(&ctk_fwrules, &sip);
		if (value) {
			if (*value)
				goto block;
			goto allow;
		}
		m <<= 1;
	}
	for (i = 14; i < 28; i++) {
		sip &= m;
		value = bpf_map_lookup_elem(&ctk_fwrules, &sip);
		if (value) {
			if (*value)
				goto block;
			goto allow;
		}
		m <<= 1;
	}
	for (i = 28; i < 32; i++) {
		sip &= m;
		value = bpf_map_lookup_elem(&ctk_fwrules, &sip);
		if (value) {
			if (*value)
				goto block;
			goto allow;
		}
		m <<= 1;
	}

allow:
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);
	return XDP_PASS;

block:
	/* Log blocked packet */
	log_data = bpf_ringbuf_reserve(&firewalld_log, sizeof(*log_data), 0);

	if (log_data) {
		/* %pI4 renders the four bytes at the given address in
		 * network byte order; sip is host-order for the longest
		 * prefix lookup, so format iph->saddr instead
		 */
		__u64 args[2] = { (__u64)&iph->saddr, (__u64) "BLOCK" };
		long len;

		len = bpf_snprintf(log_data->msg, sizeof(log_data->msg),
				   "src_ip:%pI4 action:%s", args,
				   sizeof(args));
		/* a reserved record must be formatted before it is
		 * submitted, otherwise the consumer would read whatever
		 * stale bytes the ringbuf page held before
		 */
		if (len < 0)
			bpf_ringbuf_discard(log_data, 0);
		else
			bpf_ringbuf_submit(log_data, 0);
	}

	stats_key = BLOCK;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
