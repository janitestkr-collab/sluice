/* SPDX-License-Identifier: Apache-2.0 */
/* Shared ABI definitions for Sluice passive eBPF TCX TCP RST observer. */

#ifndef SLUICE_RST_COMMON_H
#define SLUICE_RST_COMMON_H

#include <linux/types.h>

#define SLUICE_MAX_PORTS   65536U
#define SLUICE_DIR_INGRESS 0U
#define SLUICE_DIR_EGRESS  1U
#define SLUICE_DIR_COUNT   2U

/*
 * Per-CPU packet counters indexed by 16-bit TCP port (0..65535).
 *
 * - rst_packets:   wire frames with tcp->rst == 1 targeting dst_port == key
 * - rst_from_port: wire frames with tcp->rst == 1 emitted from src_port == key
 *                  when src_port != dst_port (captures backend/ingress-generated
 *                  TCP RST responses without double-counting sport == dport)
 */
struct sluice_port_stats {
	__u64 tcp_packets;
	__u64 syn_packets;
	__u64 fin_packets;
	__u64 rst_packets;
	__u64 rst_from_port;
	__u64 reserved;
};

/* Per-CPU global summary counters indexed by direction (0 = ingress, 1 = egress). */
struct sluice_global_stats {
	__u64 tcp_packets;
	__u64 syn_packets;
	__u64 fin_packets;
	__u64 rst_packets;
};

_Static_assert(sizeof(struct sluice_port_stats) == 48,
	       "sluice_port_stats must remain 48 bytes (8-byte aligned)");
_Static_assert(sizeof(struct sluice_global_stats) == 32,
	       "sluice_global_stats must remain 32 bytes (8-byte aligned)");

#endif /* SLUICE_RST_COMMON_H */
