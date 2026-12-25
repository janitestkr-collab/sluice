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
 *   - Zero loops, strict `ptr + sizeof(...) <= data_end` linear fast-path checks,
 *     and read-only `bpf_skb_load_bytes()` fallback for non-linear / paged skbs.
 *   - Guards IPv4 non-initial fragments (`frag_off & 0x1FFF != 0`) and avoids
 *     double-counting RST frames when `sport == dport`.
 *   - Uses only non-GPL helpers `bpf_map_lookup_elem` and `bpf_skb_load_bytes`
 *     (Apache-2.0 compatible).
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
static long (*const bpf_skb_load_bytes)(const void *skb, __u32 offset,
					void *to, __u32 len) =
	(void *)BPF_FUNC_skb_load_bytes;
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#else
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#endif
#endif

#include "sluice_rst_common.h"

#define SLUICE_IPV4_FRAG_OFFSET_MASK ((__u16)0x1FFFU)
#define SLUICE_L4_MIN_OFF ((__u32)(sizeof(struct ethhdr) + sizeof(struct iphdr)))
#define SLUICE_L4_MAX_OFF ((__u32)(sizeof(struct ethhdr) + sizeof(struct sluice_vlan_hdr) + 60U))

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

	/* L2 Ethernet header (linear fast-path + read-only non-linear fallback). */
	struct ethhdr eth;
	if (data + sizeof(eth) <= data_end) {
		__builtin_memcpy(&eth, data, sizeof(eth));
	} else if (bpf_skb_load_bytes(skb, 0U, &eth, sizeof(eth)) < 0) {
		return;
	}

	__u32 off = (__u32)sizeof(struct ethhdr);
	__be16 h_proto = eth.h_proto;

	/* Bounded single optional 802.1Q / 802.1AD VLAN tag (zero loops). */
	if (h_proto == bpf_htons(ETH_P_8021Q) || h_proto == bpf_htons(ETH_P_8021AD)) {
		struct sluice_vlan_hdr vh;
		unsigned char *vlan_ptr = data + sizeof(struct ethhdr);
		if (vlan_ptr + sizeof(vh) <= data_end) {
			__builtin_memcpy(&vh, vlan_ptr, sizeof(vh));
		} else if (bpf_skb_load_bytes(skb, off, &vh, sizeof(vh)) < 0) {
			return;
		}
		h_proto = vh.h_vlan_encapsulated_proto;
		off += (__u32)sizeof(struct sluice_vlan_hdr);
	}

	/* L3 IPv4 / IPv6 parsing with strict verifier bounds & non-linear fallback. */
	if (h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;
		unsigned char *l3 = data + off;
		if (l3 + sizeof(ip) <= data_end) {
			__builtin_memcpy(&ip, l3, sizeof(ip));
		} else if (bpf_skb_load_bytes(skb, off, &ip, sizeof(ip)) < 0) {
			return;
		}
		if (ip.version != 4 || ip.protocol != IPPROTO_TCP)
			return;
		/* Non-initial IPv4 fragments carry payload, not a TCP header. */
		if ((ip.frag_off & bpf_htons(SLUICE_IPV4_FRAG_OFFSET_MASK)) != 0)
			return;

		__u32 ip_hdr_len = (__u32)ip.ihl * 4U;
		if (ip_hdr_len < sizeof(struct iphdr) || ip_hdr_len > 60U)
			return;
		off += ip_hdr_len;
	} else if (h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip6;
		unsigned char *l3 = data + off;
		if (l3 + sizeof(ip6) <= data_end) {
			__builtin_memcpy(&ip6, l3, sizeof(ip6));
		} else if (bpf_skb_load_bytes(skb, off, &ip6, sizeof(ip6)) < 0) {
			return;
		}
		if (ip6.nexthdr != IPPROTO_TCP)
			return;
		off += (__u32)sizeof(struct ipv6hdr);
	} else {
		return;
	}

	/* Explicit verifier range check before L4 TCP read (off in [34, 78]). */
	if (off < SLUICE_L4_MIN_OFF || off > SLUICE_L4_MAX_OFF)
		return;

	struct tcphdr tcp;
	unsigned char *l4 = data + off;
	if (l4 + sizeof(tcp) <= data_end) {
		__builtin_memcpy(&tcp, l4, sizeof(tcp));
	} else if (bpf_skb_load_bytes(skb, off, &tcp, sizeof(tcp)) < 0) {
		return;
	}

	__u32 dport = (__u32)bpf_ntohs(tcp.dest) & 0xFFFFU;
	__u32 sport = (__u32)bpf_ntohs(tcp.source) & 0xFFFFU;
	__u64 is_syn = tcp.syn ? 1ULL : 0ULL;
	__u64 is_fin = tcp.fin ? 1ULL : 0ULL;
	__u64 is_rst = tcp.rst ? 1ULL : 0ULL;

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
	 * Guard sport != dport so symmetric-port RSTs are never double-counted.
	 */
	if (is_rst && sport != dport) {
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
