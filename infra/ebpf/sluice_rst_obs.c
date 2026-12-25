/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Sluice Read-Only Linux eBPF TCX Passive TCP RST / SYN / FIN Observer.
 *
 * Compiles cleanly via `clang -O2 -g -target bpf` on Linux >= 6.6 (Ubuntu 26.04,
 * kernel 6.17 / 7.0) and attaches read-only at Order::First (`BPF_F_BEFORE`) on
 * Virtax data-plane interfaces (`virtax-net0` / `vx-ing`).
 *
 * Safety & non-interference guarantees:
 *   - Strictly read-only: never mutates packet payload, headers, or skb metadata.
 *   - Unconditionally returns TCX_NEXT (-1 / TC_ACT_UNSPEC) so Virtax's own TCX
 *     and tc programs always execute identically downstream.
 *   - Zero loops and strict `ptr + sizeof(...) <= data_end` checks on every header.
 *   - Uses only non-GPL helper `bpf_map_lookup_elem` (Apache-2.0 compatible).
 */

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>

#if defined(__has_include) && __has_include(<bpf/bpf_helpers.h>)
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#else
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
static void *(*const bpf_map_lookup_elem)(void *map, const void *key) =
	(void *)BPF_FUNC_map_lookup_elem;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#else
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#endif
#endif

#include "sluice_rst_common.h"

/* 802.1Q / 802.1AD VLAN tag header (4 bytes). */
struct sluice_vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

/*
 * Pinned per-CPU array counting exact wire-level TCP frames per 16-bit port.
 * Each CPU updates its own slot lock-free with preemption disabled.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SLUICE_MAX_PORTS);
	__type(key, __u32);
	__type(value, struct sluice_port_stats);
} sluice_rst_stats SEC(".maps");

/*
 * Pinned 2-slot per-CPU array tracking total ingress (0) and egress (1)
 * wire-level TCP / SYN / FIN / RST frames for O(1) global inspection.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SLUICE_DIR_COUNT);
	__type(key, __u32);
	__type(value, struct sluice_global_stats);
} sluice_rst_global SEC(".maps");

static __always_inline void observe_tcp_packet(struct __sk_buff *skb, __u32 dir)
{
	unsigned char *data = (unsigned char *)(unsigned long)skb->data;
	unsigned char *data_end = (unsigned char *)(unsigned long)skb->data_end;

	/* L2 Ethernet header bounds check. */
	if (data + sizeof(struct ethhdr) > data_end)
		return;

	struct ethhdr *eth = (struct ethhdr *)data;
	unsigned char *cursor = data + sizeof(struct ethhdr);
	__be16 h_proto = eth->h_proto;

	/* Bounded single optional 802.1Q / 802.1AD VLAN tag (zero loops). */
	if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
		if (cursor + sizeof(struct sluice_vlan_hdr) > data_end)
			return;
		struct sluice_vlan_hdr *vh = (struct sluice_vlan_hdr *)cursor;
		h_proto = vh->h_vlan_encapsulated_proto;
		cursor += sizeof(struct sluice_vlan_hdr);
	}

	/* L3 IPv4 / IPv6 parsing with strict verifier bounds checks. */
	struct tcphdr *tcp = (struct tcphdr *)0;

	if (h_proto == bpf_htons(ETH_P_IP)) {
		if (cursor + sizeof(struct iphdr) > data_end)
			return;
		struct iphdr *ip = (struct iphdr *)cursor;
		if (ip->version != 4 || ip->protocol != IPPROTO_TCP)
			return;

		__u32 ip_hdr_len = (__u32)ip->ihl * 4U;
		if (ip_hdr_len < sizeof(struct iphdr) || ip_hdr_len > 60U)
			return;
		if (cursor + ip_hdr_len > data_end)
			return;

		tcp = (struct tcphdr *)(cursor + ip_hdr_len);
	} else if (h_proto == bpf_htons(ETH_P_IPV6)) {
		if (cursor + sizeof(struct ipv6hdr) > data_end)
			return;
		struct ipv6hdr *ip6 = (struct ipv6hdr *)cursor;
		if (ip6->nexthdr != IPPROTO_TCP)
			return;

		tcp = (struct tcphdr *)(cursor + sizeof(struct ipv6hdr));
	} else {
		return;
	}

	/* L4 TCP header bounds check right before field reads. */
	if ((unsigned char *)tcp + sizeof(struct tcphdr) > data_end)
		return;

	__u32 dport = (__u32)bpf_ntohs(tcp->dest) & 0xFFFFU;
	__u32 sport = (__u32)bpf_ntohs(tcp->source) & 0xFFFFU;
	__u64 is_syn = tcp->syn ? 1ULL : 0ULL;
	__u64 is_fin = tcp->fin ? 1ULL : 0ULL;
	__u64 is_rst = tcp->rst ? 1ULL : 0ULL;

	struct sluice_global_stats *global = bpf_map_lookup_elem(&sluice_rst_global, &dir);
	if (global) {
		global->tcp_packets += 1ULL;
		global->syn_packets += is_syn;
		global->fin_packets += is_fin;
		global->rst_packets += is_rst;
	}

	struct sluice_port_stats *dst_stats = bpf_map_lookup_elem(&sluice_rst_stats, &dport);
	if (dst_stats) {
		dst_stats->tcp_packets += 1ULL;
		dst_stats->syn_packets += is_syn;
		dst_stats->fin_packets += is_fin;
		dst_stats->rst_packets += is_rst;
	}

	/*
	 * Also record RST frames keyed by source port so server- or VM-emitted
	 * TCP RST segments (src_port = service port, dst_port = client ephemeral)
	 * are attributed cleanly to the service port under observation.
	 */
	if (is_rst) {
		struct sluice_port_stats *src_stats =
			bpf_map_lookup_elem(&sluice_rst_stats, &sport);
		if (src_stats)
			src_stats->rst_from_port += 1ULL;
	}
}

SEC("tcx/ingress")
int sluice_rst_ingress(struct __sk_buff *skb)
{
	observe_tcp_packet(skb, SLUICE_DIR_INGRESS);
	return TCX_NEXT;
}

SEC("tcx/egress")
int sluice_rst_egress(struct __sk_buff *skb)
{
	observe_tcp_packet(skb, SLUICE_DIR_EGRESS);
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "Apache-2.0";
