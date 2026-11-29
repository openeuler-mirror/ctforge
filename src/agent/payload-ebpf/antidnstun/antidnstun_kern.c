#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#ifndef EPERM
#define EPERM 1
#endif

#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif

#ifndef ETH_HLEN
#define ETH_HLEN 14
#endif

#define IPPROTO_UDP 17

#define TC_ACT_UNSPEC (-1)
#define TC_ACT_OK 0
#define TC_ACT_DROP 2

enum stat_type {
	ATTEMPT = 0,
	BLOCK,
	ALLOW,
};

/*
 * Configuration: max allowed DNS payload size (UDP payload only).
 * Key: 0 (fixed)
 * Value: __u32 bytes; if 0 or missing, no restriction.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} max_dns_size SEC(".maps");

/*
 * Statistics counters.
 * Key: ATTEMPT, ALLOW, BLOCK
 * Value: __u64
 */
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
} antidnstun_log SEC(".maps");

SEC("classifier")
int dns_tunnel_detect(struct __sk_buff *skb)
{
	/* Count every inspected packet as an attempt */
	__u32 stats_key = ATTEMPT;
	__u64 *count = bpf_map_lookup_elem(&stats, &stats_key);

	if (count)
		__sync_fetch_and_add(count, 1);

	if (skb->protocol != bpf_htons(ETH_P_IP))
		goto allow;

	__u32 nh_off = ETH_HLEN;

	if (nh_off + sizeof(struct iphdr) > skb->len)
		goto allow;

	struct iphdr ip;

	if (bpf_skb_load_bytes(skb, nh_off, &ip, sizeof(ip)) != 0)
		goto allow;

	if (ip.protocol != IPPROTO_UDP)
		goto allow;

	/* A truncated IP header cannot be parsed safely: ihl must be
	 * at least 5 (20 bytes), otherwise l4_off points before the
	 * end of the IP header.
	 */
	if (ip.ihl < 5)
		goto allow;

	__u32 l4_off = nh_off + (ip.ihl * 4);

	if (l4_off + sizeof(struct udphdr) > skb->len)
		goto allow;

	struct udphdr udp;

	if (bpf_skb_load_bytes(skb, l4_off, &udp, sizeof(udp)) != 0)
		goto allow;

	/* Only inspect packets to port 53 */
	if (bpf_ntohs(udp.dest) != 53)
		goto allow;

	__u16 udp_len = bpf_ntohs(udp.len);

	if (udp_len < sizeof(struct udphdr))
		goto allow;

	__u32 dns_payload_len = udp_len - sizeof(struct udphdr);
	__u32 dns_off = l4_off + sizeof(struct udphdr);

	/* Ensure minimal DNS header (12 bytes) is present */
	if (dns_off + 12 > skb->len)
		goto allow;

	/* Do not trust the UDP length field beyond the bytes actually
	 * present in the frame: bound the payload by skb->len so a
	 * forged udp.len can neither inflate the size verdict nor the
	 * length reported in the event.
	 */
	if (dns_payload_len > skb->len - dns_off)
		dns_payload_len = skb->len - dns_off;

	/* Read DNS flags (offset 2 in DNS header) */
	__u16 flags;

	if (bpf_skb_load_bytes(skb, dns_off + 2, &flags, sizeof(flags)) != 0)
		goto allow;

	/* Skip DNS responses (QR bit = 1); only queries (QR = 0) */
	if ((bpf_ntohs(flags) & 0x8000) != 0)
		goto allow;

	/* Check size policy */
	__u32 key0 = 0;
	__u32 *max_len = bpf_map_lookup_elem(&max_dns_size, &key0);

	if (!max_len || *max_len == 0)
		goto allow;

	if (dns_payload_len <= *max_len)
		goto allow;

	/* BLOCK: suspicious large DNS query */
	struct msg_t *log_data =
		bpf_ringbuf_reserve(&antidnstun_log, sizeof(*log_data), 0);

	if (log_data) {
		const char *action = "BLOCK";
		__u64 args[2] = { (__u64)dns_payload_len, (__u64)action };
		long len;

		len = bpf_snprintf(log_data->msg, sizeof(log_data->msg),
				   "dns_payload_len:%u action:%s", args,
				   sizeof(args));
		/* Reserved ringbuf memory is not zeroed: submit only a
		 * fully formatted record, otherwise the consumer reads
		 * stale bytes left over in the ringbuf page.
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

	return TC_ACT_DROP;

allow:
	stats_key = ALLOW;
	count = bpf_map_lookup_elem(&stats, &stats_key);
	if (count)
		__sync_fetch_and_add(count, 1);

	return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
