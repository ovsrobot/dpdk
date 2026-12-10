/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright (c) 2016 Freescale Semiconductor, Inc. All rights reserved.
 *   Copyright 2016-2024,2026 NXP
 *
 */

#include <time.h>
#include <net/if.h>

#include <eal_export.h>
#include <rte_mbuf.h>
#include <ethdev_driver.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>
#include <rte_string_fns.h>
#include <dev_driver.h>

#include <bus_fslmc_driver.h>
#include <fslmc_vfio.h>
#include <dpaa2_hw_pvt.h>
#include <dpaa2_hw_dpio.h>
#include <dpaa2_hw_mempool.h>

#include "dpaa2_pmd_logs.h"
#include "dpaa2_ethdev.h"
#include "base/dpaa2_hw_dpni_annot.h"
#include "dpaa2_parser_decode.h"

#define DPAA2_FAST_PATH_PTYPE_ETH_IPV4 (RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV4)
#define DPAA2_FAST_PATH_PTYPE_ETH_IPV6 (RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV6)
#define DPAA2_FAST_PATH_PTYPE_ETH_IPV4_UDP \
	(DPAA2_FAST_PATH_PTYPE_ETH_IPV4 | RTE_PTYPE_L4_UDP)
#define DPAA2_FAST_PATH_PTYPE_ETH_IPV6_UDP \
	(DPAA2_FAST_PATH_PTYPE_ETH_IPV6 | RTE_PTYPE_L4_UDP)
#define DPAA2_FAST_PATH_PTYPE_ETH_IPV4_TCP \
	(DPAA2_FAST_PATH_PTYPE_ETH_IPV4 | RTE_PTYPE_L4_TCP)
#define DPAA2_FAST_PATH_PTYPE_ETH_IPV6_TCP \
	(DPAA2_FAST_PATH_PTYPE_ETH_IPV6 | RTE_PTYPE_L4_TCP)

static void enable_tx_tstamp(struct qbman_fd *fd) __rte_unused;

static inline rte_mbuf_timestamp_t *
dpaa2_timestamp_dynfield(struct rte_mbuf *mbuf)
{
	return RTE_MBUF_DYNFIELD(mbuf,
		dpaa2_timestamp_dynfield_offset, rte_mbuf_timestamp_t *);
}

#define DPAA2_MBUF_TO_CONTIG_FD(_mbuf, _fd, _bpid)  do { \
	DPAA2_SET_FD_ADDR(_fd, DPAA2_MBUF_VADDR_TO_IOVA(_mbuf)); \
	DPAA2_SET_FD_LEN(_fd, _mbuf->data_len); \
	DPAA2_SET_ONLY_FD_BPID(_fd, _bpid); \
	DPAA2_SET_FD_OFFSET(_fd, _mbuf->data_off); \
	DPAA2_SET_FD_FRC(_fd, 0);		\
	DPAA2_RESET_FD_CTRL(_fd);		\
	DPAA2_RESET_FD_FLC(_fd);		\
} while (0)

static __rte_noinline void
dpaa2_dev_rx_parse_vlan(struct rte_mbuf *m, uint32_t *packet_type,
	const struct dpaa2_annot_hdr *annotation, bool qinq, bool sp)
{
	union {
		uint64_t word3;
		struct dpaa2_annot_word3_parse parse;
	} word3_u;
	union {
		uint64_t word5;
		struct dpaa2_psr_result_word5 psr_word5;
	} word5_u;
	struct rte_vlan_hdr vlan_buf;
	const struct rte_vlan_hdr *vlan;
	uint32_t vlan_offset, outer_vlan_offset;
	rte_be16_t tci_buf;
	const rte_be16_t *vlan_tci;
	uint16_t outer_tci, inner_tci;

	word5_u.word5 = rte_cpu_to_be_64(annotation->word5);
	outer_vlan_offset = word5_u.psr_word5.vlan_tci_1_off;
	vlan_tci = rte_pktmbuf_read(m, outer_vlan_offset, sizeof(tci_buf), &tci_buf);
	if (!vlan_tci)
		goto invalid_vlan;
	memcpy(&outer_tci, vlan_tci, sizeof(outer_tci));
	outer_tci = rte_be_to_cpu_16(outer_tci);
	inner_tci = outer_tci;
	if (qinq) {
		word3_u.word3 = annotation->word3;
		vlan_offset = word5_u.psr_word5.vlan_tci_n_off;
		if (sp && word3_u.parse.faf_l.vxlan) {
			/* The VXLAN soft parser reuses the last VLAN offset for inner MAC data. */
			vlan_offset = outer_vlan_offset;
			do {
				vlan = rte_pktmbuf_read(m, vlan_offset,
					sizeof(vlan_buf), &vlan_buf);
				if (!vlan)
					goto invalid_vlan;
				inner_tci = rte_be_to_cpu_16(vlan->vlan_tci);
				vlan_offset += sizeof(*vlan);
			} while (vlan->eth_proto == rte_cpu_to_be_16(RTE_ETHER_TYPE_VLAN) ||
				vlan->eth_proto == rte_cpu_to_be_16(RTE_ETHER_TYPE_QINQ));
			if (vlan_offset == outer_vlan_offset + sizeof(*vlan))
				goto invalid_vlan;
		} else {
			vlan_tci = rte_pktmbuf_read(m, vlan_offset, sizeof(tci_buf), &tci_buf);
			if (!vlan_tci)
				goto invalid_vlan;
			memcpy(&inner_tci, vlan_tci, sizeof(inner_tci));
			inner_tci = rte_be_to_cpu_16(inner_tci);
		}
	}
	*packet_type &= (~RTE_PTYPE_L2_MASK);
	*packet_type |= qinq ? RTE_PTYPE_L2_ETHER_QINQ : RTE_PTYPE_L2_ETHER_VLAN;
	m->ol_flags |= RTE_MBUF_F_RX_VLAN;
	if (qinq) {
		m->vlan_tci_outer = outer_tci;
		m->ol_flags |= RTE_MBUF_F_RX_QINQ;
	}
	m->vlan_tci = inner_tci;
	return;

invalid_vlan:
	DPAA2_PMD_ERR("Invalid Rx VLAN header or parser offset");
}

static inline void
dpaa2_dev_rx_parse_checksum(struct rte_mbuf *m,
	const struct dpaa2_annot_hdr *annotation)
{
	if (BIT_ISSET_AT_POS(annotation->word1, DPAA2_ETH_FAS_L3CE))
		m->ol_flags |= RTE_MBUF_F_RX_IP_CKSUM_BAD;
	else if (BIT_ISSET_AT_POS(annotation->word1, DPAA2_ETH_FAS_L3CV))
		m->ol_flags |= RTE_MBUF_F_RX_IP_CKSUM_GOOD;

	if (BIT_ISSET_AT_POS(annotation->word1, DPAA2_ETH_FAS_L4CE))
		m->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_BAD;
	else if (BIT_ISSET_AT_POS(annotation->word1, DPAA2_ETH_FAS_L4CV))
		m->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_GOOD;
}

static inline uint32_t
dpaa2_dev_rx_parse_l4(const struct dpaa2_annot_hdr *annotation)
{
	if (BIT_ISSET_AT_POS(annotation->word4,
		L3_IP_1_FIRST_FRAGMENT | L3_IP_1_MORE_FRAGMENT |
		L3_IP_N_FIRST_FRAGMENT | L3_IP_N_MORE_FRAGMENT))
		return RTE_PTYPE_L4_FRAG;
	if (BIT_ISSET_AT_POS(annotation->word4, L3_PROTO_UDP_PRESENT))
		return RTE_PTYPE_L4_UDP;
	if (BIT_ISSET_AT_POS(annotation->word4, L3_PROTO_TCP_PRESENT))
		return RTE_PTYPE_L4_TCP;
	if (BIT_ISSET_AT_POS(annotation->word4, L3_PROTO_SCTP_PRESENT))
		return RTE_PTYPE_L4_SCTP;
	if (BIT_ISSET_AT_POS(annotation->word4, L3_PROTO_ICMP_PRESENT))
		return RTE_PTYPE_L4_ICMP;

	return RTE_PTYPE_UNKNOWN;
}

static __rte_noinline uint32_t
dpaa2_dev_rx_parse_detailed(const void *fd_frc, struct rte_mbuf *m,
	const struct dpaa2_annot_hdr *annotation, bool sp)
{
	const struct dpaa2_ingress_frc *frc = fd_frc;
	const struct dpaa2_psr_summary *sum = &frc->psr_sum.sum;
	const union dpaa2_psr_summary_l *sum_l = &sum->sum_l;
	int ip4_6 = 0, vxlan = 0;
	uint32_t packet_type = RTE_PTYPE_UNKNOWN, l4_type;
	union {
		uint64_t word3;
		struct dpaa2_annot_word3_parse parse;
	} word3_u;

	/* Annotation is also needed for VXLAN inner IPv6 (custom flag 4). */

	if (sum_l->l4.l3 == DPAA2_PSR_SUMMARY_IPV4) {
		packet_type |= RTE_PTYPE_L3_IPV4;
		ip4_6 = 1;
	} else if (sum_l->l4.l3 == DPAA2_PSR_SUMMARY_IPV6) {
		packet_type |= RTE_PTYPE_L3_IPV6;
		ip4_6 = 1;
	}

	if (sum->vlan == DPAA2_PSR_SUMMARY_VLAN_SINGLE ||
		sum->vlan == DPAA2_PSR_SUMMARY_VLAN_DOUBLE) {
		dpaa2_dev_rx_parse_vlan(m, &packet_type, annotation,
			sum->vlan == DPAA2_PSR_SUMMARY_VLAN_DOUBLE, sp);
	} else if (sum->vlan == DPAA2_PSR_SUMMARY_L2_EXT_SELECTOR) {
		/* This selector describes an L2 extension, not a VLAN count. */
		if (BIT_ISSET_AT_POS(annotation->word3,
			L2_VLAN_1_PRESENT | L2_VLAN_N_PRESENT))
			dpaa2_dev_rx_parse_vlan(m, &packet_type, annotation,
				BIT_ISSET_AT_POS(annotation->word3, L2_VLAN_N_PRESENT), sp);

		if (BIT_ISSET_AT_POS(annotation->word3, L2_ARP_PRESENT)) {
			packet_type = (packet_type & ~RTE_PTYPE_L2_MASK) |
				RTE_PTYPE_L2_ETHER_ARP;
		} else if (BIT_ISSET_AT_POS(annotation->word3, L2_ETH_MAC_PRESENT)) {
			if (BIT_ISSET_AT_POS(annotation->word3,
				L2_MPLS_1_PRESENT | L2_MPLS_N_PRESENT))
				packet_type = (packet_type & ~RTE_PTYPE_L2_MASK) |
					RTE_PTYPE_L2_ETHER_MPLS;
			else if (!(packet_type & RTE_PTYPE_L2_MASK))
				packet_type |= RTE_PTYPE_L2_ETHER;
		}
	} else if (ip4_6) {
		packet_type |= RTE_PTYPE_L2_ETHER;
	}

	if (ip4_6) {
		if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_IP_FRAG) {
			packet_type |= RTE_PTYPE_L4_FRAG;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_IP_OPTION) {
			packet_type = (packet_type & ~RTE_PTYPE_L3_MASK) |
				(sum_l->l4.l3 == DPAA2_PSR_SUMMARY_IPV4 ?
				RTE_PTYPE_L3_IPV4_EXT : RTE_PTYPE_L3_IPV6_EXT);
			packet_type |= dpaa2_dev_rx_parse_l4(annotation);
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_ICMP) {
			packet_type |= RTE_PTYPE_L4_ICMP;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_IPSEC_ESP) {
			packet_type |= RTE_PTYPE_TUNNEL_ESP;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_TCP) {
			packet_type |= RTE_PTYPE_L4_TCP;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_UDP) {
			packet_type |= RTE_PTYPE_L4_UDP;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_SCTP) {
			packet_type |= RTE_PTYPE_L4_SCTP;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_PTP) {
			packet_type |= RTE_PTYPE_L4_UDP;
#if defined(RTE_LIBRTE_IEEE1588)
			m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_PTP;
#endif
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_UDP_ESP_IKE) {
			packet_type |= RTE_PTYPE_L4_UDP;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_GTPU) {
			packet_type |= RTE_PTYPE_L4_UDP | RTE_PTYPE_TUNNEL_GTPU;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_GTPC) {
			packet_type |= RTE_PTYPE_L4_UDP | RTE_PTYPE_TUNNEL_GTPC;
		} else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_VXLAN) {
			packet_type |= RTE_PTYPE_L4_UDP | RTE_PTYPE_TUNNEL_VXLAN;
			vxlan = 1;
		} else {
			l4_type = dpaa2_dev_rx_parse_l4(annotation);
			packet_type |= l4_type ? l4_type : RTE_PTYPE_L4_NONFRAG;
		}
	} else if (sum_l->l4_ext.l3 == DPAA2_PSR_SUMMARY_L4_EXT) {
		if (sum->vlan == DPAA2_PSR_SUMMARY_VLAN_NONE)
			packet_type |= RTE_PTYPE_L2_ETHER;
		if (sum_l->l4_ext.ip == DPAA2_PSR_SUMMARY_IPV4)
			packet_type |= RTE_PTYPE_L3_IPV4;
		else if (sum_l->l4_ext.ip == DPAA2_PSR_SUMMARY_IPV6)
			packet_type |= RTE_PTYPE_L3_IPV6;
		if (sum_l->l4_ext.l4_ext == DPAA2_PSR_SUMMARY_GRE_IPV4 ||
			sum_l->l4_ext.l4_ext == DPAA2_PSR_SUMMARY_GRE_IPV6 ||
			sum_l->l4_ext.l4_ext == DPAA2_PSR_SUMMARY_GRE_IPV4_UDP_TCP ||
			sum_l->l4_ext.l4_ext == DPAA2_PSR_SUMMARY_GRE_IPV6_UDP_TCP)
			packet_type |= RTE_PTYPE_TUNNEL_GRE;
	} else if (sum_l->non_ip.non_ip == DPAA2_PSR_SUMMARY_NONIP) {
		if (sum_l->non_ip.l2 == DPAA2_PSR_SUMMARY_ARP) {
			packet_type = (packet_type & ~RTE_PTYPE_L2_MASK) |
				RTE_PTYPE_L2_ETHER_ARP;
		} else if (sum_l->non_ip.l2 == DPAA2_PSR_SUMMARY_NONIP_PTP) {
			packet_type = (packet_type & ~RTE_PTYPE_L2_MASK) |
				RTE_PTYPE_L2_ETHER_TIMESYNC;
#if defined(RTE_LIBRTE_IEEE1588)
			m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_PTP;
#endif
		} else if (sum_l->non_ip.l2 == DPAA2_PSR_SUMMARY_MPLS) {
			packet_type = (packet_type & ~RTE_PTYPE_L2_MASK) |
				RTE_PTYPE_L2_ETHER_MPLS;
		} else if (!(packet_type & RTE_PTYPE_L2_MASK) &&
			BIT_ISSET_AT_POS(annotation->word3, L2_ETH_MAC_PRESENT)) {
			packet_type |= RTE_PTYPE_L2_ETHER;
		}
	}

	if (sum->vlan != DPAA2_PSR_SUMMARY_L2_EXT_SELECTOR &&
		sum->l2_l2_ext == DPAA2_PSR_SUMMARY_L2_MPLS) {
		packet_type = (packet_type & ~RTE_PTYPE_L2_MASK) |
			RTE_PTYPE_L2_ETHER_MPLS;
	}

	dpaa2_dev_rx_parse_checksum(m, annotation);

	if (!sp)
		goto final_type;

	/** eCPRI and RoCEv2 have no matching RTE_PTYPE value.
	 * Do not interpret their custom flags as tunnel flags.
	 */
	if (sum->fafe0 || sum->fafe1)
		goto final_type;

	if (vxlan) {
		if (sum_l->l4.fafe3) {
			packet_type |= RTE_PTYPE_INNER_L2_ETHER;
			packet_type |= RTE_PTYPE_INNER_L3_IPV4;
		} else {
			word3_u.word3 = annotation->word3;
			if (word3_u.parse.fafe.rocev2_tunnel.in_ipv6) {
				packet_type |= RTE_PTYPE_INNER_L2_ETHER;
				packet_type |= RTE_PTYPE_INNER_L3_IPV6;
			}
		}
	} else if (sum->fafe2) {
		packet_type |= RTE_PTYPE_TUNNEL_GENEVE;
	}

final_type:
	/* Supplement summary encodings that do not identify IP options. */
	if (unlikely(BIT_ISSET_AT_POS(annotation->word4, L3_IP_1_OPT_PRESENT))) {
		switch (packet_type & RTE_PTYPE_L3_MASK) {
		case RTE_PTYPE_L3_IPV4:
			packet_type = (packet_type & ~RTE_PTYPE_L3_MASK) |
				RTE_PTYPE_L3_IPV4_EXT;
			break;
		case RTE_PTYPE_L3_IPV6:
			packet_type = (packet_type & ~RTE_PTYPE_L3_MASK) |
				RTE_PTYPE_L3_IPV6_EXT;
			break;
		default:
			break;
		}
	}

	return packet_type;
}

static inline void
dpaa2_dev_rx_mbuf_flc_offload(struct rte_mbuf *m,
	const struct qbman_fd *fd, bool rx_rss_hash)
{
	uint32_t flc_lo, tc, flow;

	flc_lo = fd->simple.flc_lo;
	if (flc_lo & (RTE_BIT32(DPAA2_FS_FLC_FS_MARK_OFFSET))) {
		tc = (flc_lo >> DPAA2_FS_FLC_TC_OFFSET) & DPAA2_FS_FLC_TC_MASK;
		flow = flc_lo >> DPAA2_FS_FLC_FLOW_OFFSET;
		m->hash.fdir.hi = (tc << RTE_DPAA2_MBUF_F_RX_FDIR_TC_OFFSET) | flow;
		m->ol_flags |= RTE_MBUF_F_RX_FDIR;
		DPAA2_PMD_DP_DEBUG("FS frame received from TC[%d].flow%d", tc, flow);
	} else if (rx_rss_hash) {
		m->hash.rss = fd->simple.flc_hi;
		m->ol_flags |= RTE_MBUF_F_RX_RSS_HASH;
		DPAA2_PMD_DP_DEBUG("Hash frame received with RSS(%08x)", m->hash.rss);
	}
}

static inline void __rte_hot
dpaa2_dev_rx_parse_new(const struct dpaa2_dev_priv *priv,
	struct rte_mbuf *m, const struct qbman_fd *fd,
	void *hw_annot_addr, bool is_vlan)
{
	union {
		uint16_t u16;
		struct dpaa2_psr_summary sum;
	} frc_u;
	struct dpaa2_annot_hdr *annotation = hw_annot_addr;
	bool default_parsed = false, parse_vlan = false;

	frc_u.u16 = DPAA2_GET_FD_FRC_PARSE_SUM(fd);
	m->packet_type = RTE_PTYPE_UNKNOWN;
	if (unlikely(is_vlan && frc_u.sum.vlan < DPAA2_PSR_SUMMARY_VLAN_DOUBLE)) {
		frc_u.u16 &= (~DPAA2_PKT_TYPE_VLAN);
		parse_vlan = true;
	}
	switch (frc_u.u16) {
	case DPAA2_PKT_TYPE_IPV4_UDP:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV4_UDP;
		break;
	case DPAA2_PKT_TYPE_IPV4_TCP:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV4_TCP;
		break;
	case DPAA2_PKT_TYPE_IPV4:
		if (unlikely(parse_vlan))
			goto parse_detailed;
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV4;
		break;
	case DPAA2_PKT_TYPE_IPV6_UDP:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV6_UDP;
		break;
	case DPAA2_PKT_TYPE_IPV6_TCP:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV6_TCP;
		break;
	case DPAA2_PKT_TYPE_IPV6:
		if (unlikely(parse_vlan))
			goto parse_detailed;
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV6;
		break;
	/* IP Option summaries need annotation to identify fragments or transport. */
	case DPAA2_PKT_TYPE_IPV4_EXT:
	case DPAA2_PKT_TYPE_IPV6_EXT:
		m->packet_type = RTE_PTYPE_L2_ETHER |
			(frc_u.u16 == DPAA2_PKT_TYPE_IPV4_EXT ?
			RTE_PTYPE_L3_IPV4_EXT : RTE_PTYPE_L3_IPV6_EXT) |
			dpaa2_dev_rx_parse_l4(annotation);
		if (!parse_vlan)
			dpaa2_dev_rx_parse_checksum(m, annotation);
		break;
	case DPAA2_PKT_TYPE_IPV4_FRAG:
		if (unlikely(parse_vlan))
			goto parse_detailed;
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV4 | RTE_PTYPE_L4_FRAG;
		break;
	case DPAA2_PKT_TYPE_IPV6_FRAG:
		if (unlikely(parse_vlan))
			goto parse_detailed;
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV6 | RTE_PTYPE_L4_FRAG;
		break;
	case DPAA2_PKT_TYPE_IPV4_ESP:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV4 | RTE_PTYPE_TUNNEL_ESP;
		break;
	case DPAA2_PKT_TYPE_IPV6_ESP:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV6 | RTE_PTYPE_TUNNEL_ESP;
		break;
	case DPAA2_PKT_TYPE_IPV4_GTPU:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV4_UDP | RTE_PTYPE_TUNNEL_GTPU;
		break;
	case DPAA2_PKT_TYPE_IPV6_GTPU:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV6_UDP | RTE_PTYPE_TUNNEL_GTPU;
		break;
	case DPAA2_PKT_TYPE_IPV4_GTPC:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV4_UDP | RTE_PTYPE_TUNNEL_GTPC;
		break;
	case DPAA2_PKT_TYPE_IPV6_GTPC:
		m->packet_type = DPAA2_FAST_PATH_PTYPE_ETH_IPV6_UDP | RTE_PTYPE_TUNNEL_GTPC;
		break;
	case DPAA2_PKT_TYPE_ETHER:
		m->packet_type = RTE_PTYPE_L2_ETHER;
		break;
	default:
parse_detailed:
		m->packet_type = dpaa2_dev_rx_parse_detailed(&fd->simple.frc, m,
			annotation, priv->sp_protocol);
		default_parsed = true;
	}

	if (unlikely(parse_vlan && !default_parsed)) {
		dpaa2_dev_rx_parse_vlan(m, &m->packet_type, annotation,
			false, priv->sp_protocol);
		dpaa2_dev_rx_parse_checksum(m, annotation);
	}

#if defined(RTE_LIBRTE_IEEE1588)
	if ((default_parsed ||
		frc_u.u16 == DPAA2_PKT_TYPE_IPV4_EXT ||
		frc_u.u16 == DPAA2_PKT_TYPE_IPV6_EXT) &&
		BIT_ISSET_AT_POS(annotation->word1, DPAA2_ETH_FAS_PTP))
		m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_PTP;
#endif

	if (dpaa2_enable_ts[m->port]) {
		*dpaa2_timestamp_dynfield(m) = annotation->word2;
		m->ol_flags |= dpaa2_timestamp_rx_dynflag;
#if defined(RTE_LIBRTE_IEEE1588)
		if (m->ol_flags & RTE_MBUF_F_RX_IEEE1588_PTP)
			m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_TMST;
#endif
		DPAA2_PMD_DP_DEBUG("pkt timestamp: 0x%lx", annotation->word2);
	}

	DPAA2_PMD_DP_DEBUG("HW frc = 0x%x packet type = 0x%x ol_flags = 0x%" PRIx64,
		frc_u.u16, m->packet_type, m->ol_flags);
}

static inline uint32_t __rte_hot
dpaa2_dev_rx_parse_slow(struct rte_mbuf *mbuf,
			struct dpaa2_annot_hdr *annotation, bool sp)
{
	uint32_t pkt_type = RTE_PTYPE_UNKNOWN;

	DPAA2_PMD_DP_DEBUG("(slow parse)annotation(3)=0x%" PRIx64 "\t"
			"(4)=0x%" PRIx64 "\t",
			annotation->word3, annotation->word4);

#if defined(RTE_LIBRTE_IEEE1588)
	if (BIT_ISSET_AT_POS(annotation->word1, DPAA2_ETH_FAS_PTP)) {
		mbuf->ol_flags |= RTE_MBUF_F_RX_IEEE1588_PTP;
		mbuf->ol_flags |= RTE_MBUF_F_RX_IEEE1588_TMST;
	}
#endif

	if (BIT_ISSET_AT_POS(annotation->word3, L2_VLAN_1_PRESENT |
		L2_VLAN_N_PRESENT)) {
		dpaa2_dev_rx_parse_vlan(mbuf, &pkt_type, annotation,
			BIT_ISSET_AT_POS(annotation->word3, L2_VLAN_N_PRESENT), sp);
	}

	if (BIT_ISSET_AT_POS(annotation->word3, L2_ARP_PRESENT)) {
		pkt_type = (pkt_type & ~RTE_PTYPE_L2_MASK) | RTE_PTYPE_L2_ETHER_ARP;
		goto parse_done;
	} else if (BIT_ISSET_AT_POS(annotation->word3, L2_ETH_MAC_PRESENT)) {
		if (!(pkt_type & RTE_PTYPE_L2_MASK))
			pkt_type |= RTE_PTYPE_L2_ETHER;
	} else {
		goto parse_done;
	}

	if (BIT_ISSET_AT_POS(annotation->word3, L2_MPLS_1_PRESENT | L2_MPLS_N_PRESENT))
		pkt_type = (pkt_type & ~RTE_PTYPE_L2_MASK) | RTE_PTYPE_L2_ETHER_MPLS;

	if (BIT_ISSET_AT_POS(annotation->word4, L3_IPV4_1_PRESENT | L3_IPV4_N_PRESENT)) {
		pkt_type |= RTE_PTYPE_L3_IPV4;
		if (BIT_ISSET_AT_POS(annotation->word4, L3_IP_1_OPT_PRESENT | L3_IP_N_OPT_PRESENT))
			pkt_type |= RTE_PTYPE_L3_IPV4_EXT;
		if (BIT_ISSET_AT_POS(annotation->word4,
			L3_PROTO_IPSEC_ESP_PRESENT | L3_PROTO_ESP_PRESENT))
			pkt_type |= RTE_PTYPE_TUNNEL_ESP;
	} else if (BIT_ISSET_AT_POS(annotation->word4, L3_IPV6_1_PRESENT | L3_IPV6_N_PRESENT)) {
		pkt_type |= RTE_PTYPE_L3_IPV6;
		if (BIT_ISSET_AT_POS(annotation->word4, L3_IP_1_OPT_PRESENT | L3_IP_N_OPT_PRESENT))
			pkt_type |= RTE_PTYPE_L3_IPV6_EXT;
		if (BIT_ISSET_AT_POS(annotation->word4,
			L3_PROTO_IPSEC_ESP_PRESENT | L3_PROTO_ESP_PRESENT))
			pkt_type |= RTE_PTYPE_TUNNEL_ESP;
	} else {
		goto parse_done;
	}

	dpaa2_dev_rx_parse_checksum(mbuf, annotation);

	if (BIT_ISSET_AT_POS(annotation->word4, L3_IP_1_FIRST_FRAGMENT |
	    L3_IP_1_MORE_FRAGMENT | L3_IP_N_FIRST_FRAGMENT | L3_IP_N_MORE_FRAGMENT)) {
		pkt_type |= RTE_PTYPE_L4_FRAG;
		goto parse_done;
	}

	if (BIT_ISSET_AT_POS(annotation->word4, L3_PROTO_UDP_PRESENT))
		pkt_type |= RTE_PTYPE_L4_UDP;
	else if (BIT_ISSET_AT_POS(annotation->word4, L3_PROTO_TCP_PRESENT))
		pkt_type |= RTE_PTYPE_L4_TCP;
	else if (BIT_ISSET_AT_POS(annotation->word4, L3_PROTO_SCTP_PRESENT))
		pkt_type |= RTE_PTYPE_L4_SCTP;
	else if (BIT_ISSET_AT_POS(annotation->word4, L3_PROTO_ICMP_PRESENT))
		pkt_type |= RTE_PTYPE_L4_ICMP;
	else
		pkt_type |= RTE_PTYPE_L4_NONFRAG;

parse_done:
	return pkt_type;
}

static inline uint32_t __rte_hot
dpaa2_dev_rx_parse(const struct dpaa2_dev_priv *priv,
	struct rte_mbuf *mbuf, void *hw_annot_addr)
{
	struct dpaa2_annot_hdr *annotation = hw_annot_addr;

	DPAA2_PMD_DP_DEBUG("(fast parse) Annotation = 0x%" PRIx64 "\t",
		annotation->word4);

	dpaa2_dev_rx_parse_checksum(mbuf, annotation);

	if (dpaa2_enable_ts[mbuf->port]) {
		*dpaa2_timestamp_dynfield(mbuf) = annotation->word2;
		mbuf->ol_flags |= dpaa2_timestamp_rx_dynflag;
		DPAA2_PMD_DP_DEBUG("pkt timestamp: 0x%" PRIx64 "",
				*dpaa2_timestamp_dynfield(mbuf));
	}

	/* Only ordinary Ethernet flags are handled by the fast path. */
	if (unlikely(!(annotation->word3 & L2_ETH_MAC_PRESENT) ||
		(annotation->word3 & DPAA2_ANNOT_WORD3_SLOW_PARSE_MASK)))
		return dpaa2_dev_rx_parse_slow(mbuf, annotation, priv->sp_protocol);

	/* Return some common types from parse processing */
	switch (annotation->word4) {
	case DPAA2_L3_IPv4:
		return DPAA2_FAST_PATH_PTYPE_ETH_IPV4;
	case DPAA2_L3_IPv6:
		return DPAA2_FAST_PATH_PTYPE_ETH_IPV6;
	case DPAA2_L3_IPv4_TCP:
		return DPAA2_FAST_PATH_PTYPE_ETH_IPV4_TCP;
	case DPAA2_L3_IPv4_UDP:
		return DPAA2_FAST_PATH_PTYPE_ETH_IPV4_UDP;
	case DPAA2_L3_IPv6_TCP:
		return DPAA2_FAST_PATH_PTYPE_ETH_IPV6_TCP;
	case DPAA2_L3_IPv6_UDP:
		return DPAA2_FAST_PATH_PTYPE_ETH_IPV6_UDP;
	default:
		break;
	}

	return dpaa2_dev_rx_parse_slow(mbuf, annotation, priv->sp_protocol);
}

static inline struct rte_mbuf *__rte_hot
dpaa2_dev_sg_fd_to_mbuf(const struct dpaa2_dev_priv *priv,
	const struct qbman_fd *fd)
{
	struct qbman_sge *sgt, *sge;
	size_t sg_addr, fd_addr;
	int i = 0;
	bool is_vlan = false;
	void *hw_annot_addr;
	struct rte_mbuf *first_seg, *next_seg, *cur_seg, *temp;

	if (unlikely(priv->svr_family == SVR_LX2160A &&
		(DPAA2_GET_FD_FRC_PARSE_SUM(fd) & DPAA2_PKT_TYPE_VLAN)))
		is_vlan = true;

	fd_addr = (size_t)DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	hw_annot_addr = (void *)(fd_addr + DPAA2_FD_PTA_SIZE);

	/* Get Scatter gather table address */
	sgt = (struct qbman_sge *)(fd_addr + DPAA2_GET_FD_OFFSET(fd));

	sge = &sgt[i++];
	sg_addr = (size_t)DPAA2_IOVA_TO_VADDR(DPAA2_GET_FLE_ADDR(sge));

	/* First Scatter gather entry */
	first_seg = DPAA2_INLINE_MBUF_FROM_BUF(sg_addr,
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size);
	/* Prepare all the metadata for first segment */
	first_seg->buf_addr = (uint8_t *)sg_addr;
	first_seg->ol_flags = 0;
	first_seg->data_off = DPAA2_GET_FLE_OFFSET(sge);
	first_seg->data_len = sge->length  & 0x1FFFF;
	first_seg->pkt_len = DPAA2_GET_FD_LEN(fd);
	first_seg->nb_segs = 1;
	first_seg->next = NULL;
	first_seg->port = priv->port_id;
	rte_mbuf_refcnt_set(first_seg, 1);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	rte_mempool_check_cookies(rte_mempool_from_obj((void *)first_seg),
			(void **)&first_seg, 1, 1);
#endif
	cur_seg = first_seg;
	while (!DPAA2_SG_IS_FINAL(sge) && i < DPAA2_MAX_SGS) {
		sge = &sgt[i++];
		sg_addr = (size_t)DPAA2_IOVA_TO_VADDR(
				DPAA2_GET_FLE_ADDR(sge));
		next_seg = DPAA2_INLINE_MBUF_FROM_BUF(sg_addr,
			rte_dpaa2_bpid_info[DPAA2_GET_FLE_BPID(sge)].meta_data_size);
		next_seg->buf_addr  = (uint8_t *)sg_addr;
		next_seg->data_off  = DPAA2_GET_FLE_OFFSET(sge);
		next_seg->data_len  = sge->length  & 0x1FFFF;
		first_seg->nb_segs += 1;
		rte_mbuf_refcnt_set(next_seg, 1);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
		rte_mempool_check_cookies(rte_mempool_from_obj((void *)next_seg),
				(void **)&next_seg, 1, 1);
#endif
		cur_seg->next = next_seg;
		next_seg->next = NULL;
		cur_seg = next_seg;
	}
	if (priv->svr_family == SVR_LX2160A)
		dpaa2_dev_rx_parse_new(priv, first_seg, fd, hw_annot_addr, is_vlan);
	else
		first_seg->packet_type = dpaa2_dev_rx_parse(priv, first_seg, hw_annot_addr);
	dpaa2_dev_rx_mbuf_flc_offload(first_seg, fd,
		!!(priv->flags & DPAA2_RX_RSS_HASH_FLAG));

	temp = DPAA2_INLINE_MBUF_FROM_BUF(fd_addr,
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size);
	rte_mbuf_refcnt_set(temp, 1);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
		rte_mempool_check_cookies(rte_mempool_from_obj((void *)temp),
				(void **)&temp, 1, 1);
#endif
	rte_pktmbuf_free_seg(temp);

	return (void *)first_seg;
}

static inline struct rte_mbuf *__rte_hot
dpaa2_dev_fd_to_mbuf(const struct dpaa2_dev_priv *priv,
	const struct qbman_fd *fd)
{
	void *v_addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	void *hw_annot_addr = (void *)((size_t)v_addr + DPAA2_FD_PTA_SIZE);
	struct rte_mbuf *mbuf = DPAA2_INLINE_MBUF_FROM_BUF(v_addr,
		     rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size);
	bool is_vlan = false;

	if (unlikely(priv->svr_family == SVR_LX2160A &&
		(DPAA2_GET_FD_FRC_PARSE_SUM(fd) & DPAA2_PKT_TYPE_VLAN))) {
		rte_prefetch0((char *)v_addr + DPAA2_GET_FD_OFFSET(fd));
		rte_prefetch0(hw_annot_addr);
		is_vlan = true;
	}

	/* need to repopulated some of the fields,
	 * as they may have changed in last transmission
	 */
	mbuf->nb_segs = 1;
	mbuf->ol_flags = 0;
	mbuf->data_off = DPAA2_GET_FD_OFFSET(fd);
	mbuf->data_len = DPAA2_GET_FD_LEN(fd);
	mbuf->pkt_len = mbuf->data_len;
	mbuf->port = priv->port_id;
	mbuf->next = NULL;
	mbuf->hash.sched.color = DPAA2_GET_FD_DROPP(fd);
	rte_mbuf_refcnt_set(mbuf, 1);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	rte_mempool_check_cookies(rte_mempool_from_obj((void *)mbuf),
		(void **)&mbuf, 1, 1);
#endif

	/* Parse the packet */
	/* parse results for LX2 are there in FRC field of FD.
	 * For other DPAA2 platforms , parse results are after
	 * the private - sw annotation area
	 */

	if (priv->svr_family == SVR_LX2160A)
		dpaa2_dev_rx_parse_new(priv, mbuf, fd, hw_annot_addr, is_vlan);
	else
		mbuf->packet_type = dpaa2_dev_rx_parse(priv, mbuf, hw_annot_addr);

	dpaa2_dev_rx_mbuf_flc_offload(mbuf, fd,
		!!(priv->flags & DPAA2_RX_RSS_HASH_FLAG));

	DPAA2_PMD_DP_DEBUG("to mbuf - mbuf =%p, mbuf->buf_addr =%p, off = %d,"
		"fd_off=%d fd =%" PRIx64 ", meta = %d  bpid =%d, len=%d",
		mbuf, mbuf->buf_addr, mbuf->data_off,
		DPAA2_GET_FD_OFFSET(fd), DPAA2_GET_FD_ADDR(fd),
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size,
		DPAA2_GET_FD_BPID(fd), DPAA2_GET_FD_LEN(fd));

	return mbuf;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dev_rx_fd_to_mbuf)
struct rte_mbuf *
dpaa2_dev_rx_fd_to_mbuf(struct dpaa2_queue *rxq, const struct qbman_fd *fd)
{
	struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;
	struct rte_mbuf *m;

	dpaa2_dev_rx_print_parser_result(priv, fd);
	if (DPAA2_FD_GET_FORMAT(fd) == qbman_fd_sg)
		m = dpaa2_dev_sg_fd_to_mbuf(priv, fd);
	else
		m = dpaa2_dev_fd_to_mbuf(priv, fd);
#if defined(RTE_LIBRTE_IEEE1588)
	if (m->ol_flags & RTE_MBUF_F_RX_IEEE1588_TMST)
		priv->rx_timestamp = *dpaa2_timestamp_dynfield(m);
#endif
	dpaa2_dev_rx_print_mbuf_result(priv, m, rxq);
	rxq->rx_pkts++;
	return m;
}

static int __rte_noinline __rte_hot
eth_mbuf_to_sg_fd(struct rte_mbuf *mbuf,
		  struct rte_mempool *sg_pool,
		  struct qbman_fd *fd,
		  struct sw_buf_free *free_buf,
		  uint32_t *free_count,
		  uint32_t pkt_id,
		  uint16_t bpid)
{
	struct rte_mbuf *cur_seg = mbuf, *mi, *temp;
	struct qbman_sge *sgt, *sge = NULL;
	uint16_t sg_size = mbuf->nb_segs * sizeof(struct qbman_sge);
	int i, offset = 0;

	if (unlikely(!mbuf->nb_segs || mbuf->nb_segs > DPAA2_MAX_SGS)) {
		DPAA2_PMD_DP_DEBUG("Invalid S/G segment count: %u", mbuf->nb_segs);
		return -EINVAL;
	}

#ifdef RTE_LIBRTE_IEEE1588
	/* annotation area for timestamp in first buffer */
	offset = 0x64;
#endif
	if (RTE_MBUF_DIRECT(mbuf) &&
		(mbuf->data_off > sg_size + offset)) {
		temp = mbuf;
		if (rte_mbuf_refcnt_read(temp) > 1) {
			/* If refcnt > 1, invalid bpid is set to ensure
			 * buffer is not freed by HW
			 */
			fd->simple.bpid_offset = 0;
			DPAA2_SET_FD_IVP(fd);
			rte_mbuf_refcnt_update(temp, -1);
		} else {
			DPAA2_SET_ONLY_FD_BPID(fd, bpid);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
			rte_mempool_check_cookies(rte_mempool_from_obj((void *)temp),
					(void **)&temp, 1, 0);
#endif
		}
		DPAA2_SET_FD_OFFSET(fd, offset);
	} else {
		if (unlikely(!sg_pool)) {
			DPAA2_PMD_DP_DEBUG("No S/G pool configured");
			return -ENODEV;
		}
		temp = rte_pktmbuf_alloc(sg_pool);
		if (!temp) {
			DPAA2_PMD_DP_DEBUG("No memory to allocate S/G table");
			return -ENOMEM;
		}
		if (unlikely(rte_pktmbuf_tailroom(temp) < sg_size)) {
			DPAA2_PMD_DP_DEBUG("Insufficient space for S/G table: %u", sg_size);
			rte_pktmbuf_free(temp);
			return -ENOSPC;
		}
#ifdef RTE_LIBRTE_IEEE1588
		/* Confirmation reads the timestamp request from the FD buffer. */
		temp->ol_flags |= mbuf->ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST;
#endif
		DPAA2_SET_ONLY_FD_BPID(fd, mempool_to_bpid(sg_pool));
		DPAA2_SET_FD_OFFSET(fd, temp->data_off);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
		rte_mempool_check_cookies(rte_mempool_from_obj((void *)temp),
			(void **)&temp, 1, 0);
#endif
	}
	DPAA2_SET_FD_ADDR(fd, DPAA2_MBUF_VADDR_TO_IOVA(temp));
	DPAA2_SET_FD_LEN(fd, mbuf->pkt_len);
	DPAA2_FD_SET_FORMAT(fd, qbman_fd_sg);
	DPAA2_RESET_FD_FRC(fd);
	DPAA2_RESET_FD_CTRL(fd);
	DPAA2_RESET_FD_FLC(fd);
	/*Set Scatter gather table and Scatter gather entries*/
	sgt = (struct qbman_sge *)(
			(size_t)DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd))
			+ DPAA2_GET_FD_OFFSET(fd));

	for (i = 0; i < mbuf->nb_segs; i++) {
		sge = &sgt[i];
		/*Resetting the buffer pool id and offset field*/
		sge->fin_bpid_offset = 0;
		DPAA2_SET_FLE_ADDR(sge, rte_pktmbuf_iova(cur_seg));
		sge->length = cur_seg->data_len;
		if (RTE_MBUF_DIRECT(cur_seg)) {
			/* if we are using inline SGT in same buffers
			 * set the FLE FMT as Frame Data Section
			 */
			if (temp == cur_seg) {
				DPAA2_SG_SET_FORMAT(sge, qbman_fd_list);
				DPAA2_SET_FLE_IVP(sge);
			} else {
				if (rte_mbuf_refcnt_read(cur_seg) > 1) {
				/* If refcnt > 1, invalid bpid is set to ensure
				 * buffer is not freed by HW
				 */
					DPAA2_SET_FLE_IVP(sge);
					rte_mbuf_refcnt_update(cur_seg, -1);
				} else {
					DPAA2_SET_FLE_BPID(sge,
						mempool_to_bpid(cur_seg->pool));
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
				rte_mempool_check_cookies(rte_mempool_from_obj((void *)cur_seg),
					(void **)&cur_seg, 1, 0);
#endif
				}
			}
		} else if (RTE_MBUF_HAS_EXTBUF(cur_seg)) {
			free_buf[*free_count].seg = cur_seg;
			free_buf[*free_count].pkt_id = pkt_id;
			++*free_count;
			DPAA2_SET_FLE_IVP(sge);
		} else {
			/* Get owner MBUF from indirect buffer */
			mi = rte_mbuf_from_indirect(cur_seg);
			if (rte_mbuf_refcnt_read(mi) > 1) {
				/* If refcnt > 1, invalid bpid is set to ensure
				 * owner buffer is not freed by HW
				 */
				DPAA2_SET_FLE_IVP(sge);
			} else {
				DPAA2_SET_FLE_BPID(sge,
						   mempool_to_bpid(mi->pool));
				rte_mbuf_refcnt_update(mi, 1);
			}
			free_buf[*free_count].seg = cur_seg;
			free_buf[*free_count].pkt_id = pkt_id;
			++*free_count;
		}
		cur_seg = cur_seg->next;
	}
	DPAA2_SG_SET_FINAL(sge, true);
	return 0;
}

static __rte_always_inline void
dpaa2_annotation_prefetch(const struct qbman_fd *fd)
{
	const struct dpaa2_annot_hdr *annotation;
	uint64_t annot_iova;

	annot_iova = DPAA2_GET_FD_ADDR(fd) + DPAA2_FD_PTA_SIZE;
	annotation = DPAA2_IOVA_TO_VADDR(annot_iova);
	rte_prefetch0(&annotation->word3);
}

static inline void
dpaa2_dev_prefetch_next_psr(const struct qbman_result *dq)
{
	dpaa2_annotation_prefetch(qbman_result_DQ_fd(dq + 1));
}

static void
eth_mbuf_to_fd(struct rte_mbuf *mbuf,
	       struct qbman_fd *fd,
	       struct sw_buf_free *buf_to_free,
	       uint32_t *free_count,
	       uint32_t pkt_id,
	       uint16_t bpid) __rte_unused;

static void __rte_noinline __rte_hot
eth_mbuf_to_fd(struct rte_mbuf *mbuf,
	       struct qbman_fd *fd,
	       struct sw_buf_free *buf_to_free,
	       uint32_t *free_count,
	       uint32_t pkt_id,
	       uint16_t bpid)
{
	DPAA2_MBUF_TO_CONTIG_FD(mbuf, fd, bpid);

	DPAA2_PMD_DP_DEBUG("mbuf =%p, mbuf->buf_addr =%p, off = %d,"
		"fd_off=%d fd =%" PRIx64 ", meta = %d  bpid =%d, len=%d",
		mbuf, mbuf->buf_addr, mbuf->data_off,
		DPAA2_GET_FD_OFFSET(fd), DPAA2_GET_FD_ADDR(fd),
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size,
		DPAA2_GET_FD_BPID(fd), DPAA2_GET_FD_LEN(fd));
	if (RTE_MBUF_DIRECT(mbuf)) {
		if (rte_mbuf_refcnt_read(mbuf) > 1) {
			DPAA2_SET_FD_IVP(fd);
			rte_mbuf_refcnt_update(mbuf, -1);
		}
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
		else
			rte_mempool_check_cookies(rte_mempool_from_obj((void *)mbuf),
				(void **)&mbuf, 1, 0);
#endif
	} else if (RTE_MBUF_HAS_EXTBUF(mbuf)) {
		buf_to_free[*free_count].seg = mbuf;
		buf_to_free[*free_count].pkt_id = pkt_id;
		++*free_count;
		DPAA2_SET_FD_IVP(fd);
	} else {
		struct rte_mbuf *mi;

		mi = rte_mbuf_from_indirect(mbuf);
		if (rte_mbuf_refcnt_read(mi) > 1)
			DPAA2_SET_FD_IVP(fd);
		else
			rte_mbuf_refcnt_update(mi, 1);

		buf_to_free[*free_count].seg = mbuf;
		buf_to_free[*free_count].pkt_id = pkt_id;
		++*free_count;
	}
}

static inline int __rte_hot
eth_copy_mbuf_to_fd(struct rte_eth_dev_data *eth_data,
	struct rte_mbuf *mbuf, struct qbman_fd *fd)
{
	struct dpaa2_queue *rxq = eth_data->nb_rx_queues ? eth_data->rx_queues[0] : NULL;
	struct rte_mempool *mp;
	uint16_t data_room_size;
	struct rte_mbuf *m;

	if (!rxq || !rxq->mb_pool) {
		DPAA2_PMD_ERR("Port %u has no Rx mempool for Tx copies", eth_data->port_id);
		return -EINVAL;
	}
	mp = rxq->mb_pool;
	data_room_size = rte_pktmbuf_data_room_size(mp);
	if (mbuf->data_off > data_room_size ||
		mbuf->pkt_len > (uint32_t)(data_room_size - mbuf->data_off)) {
		DPAA2_PMD_ERR("Packet length %u at offset %u exceeds Tx copy pool %s buffer size %u",
			mbuf->pkt_len, mbuf->data_off, mp->name, data_room_size);
		return -ENOSPC;
	}
	m = rte_pktmbuf_alloc(mp);
	if (!m) {
		DPAA2_PMD_ERR("Unable to allocate Tx copy buffer from pool %s", mp->name);
		return -ENOMEM;
	}
	memcpy((char *)m->buf_addr + mbuf->data_off,
	       (void *)((char *)mbuf->buf_addr + mbuf->data_off),
		mbuf->pkt_len);

	/* Copy required fields */
	m->data_off = mbuf->data_off;
	m->data_len = mbuf->data_len;
	m->pkt_len = mbuf->pkt_len;
	m->ol_flags = mbuf->ol_flags & ~(RTE_MBUF_F_INDIRECT | RTE_MBUF_F_EXTERNAL);
	m->packet_type = mbuf->packet_type;
	m->tx_offload = mbuf->tx_offload;

	DPAA2_MBUF_TO_CONTIG_FD(m, fd, mempool_to_bpid(mp));

#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	rte_mempool_check_cookies(rte_mempool_from_obj((void *)m),
		(void **)&m, 1, 0);
#endif
	DPAA2_PMD_DP_DEBUG(
		"mbuf: %p, BMAN buf addr: %p, fdaddr: %" PRIx64 ", bpid: %d,"
		" meta: %d, off: %d, len: %d",
		(void *)mbuf,
		mbuf->buf_addr,
		DPAA2_GET_FD_ADDR(fd),
		DPAA2_GET_FD_BPID(fd),
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size,
		DPAA2_GET_FD_OFFSET(fd),
		DPAA2_GET_FD_LEN(fd));

return 0;
}

static void
dpaa2_dev_free_unsent_copy(const struct qbman_fd *fd)
{
	void *addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	struct rte_mbuf *m = DPAA2_INLINE_MBUF_FROM_BUF(addr,
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size);

#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	rte_mempool_check_cookies(m->pool, (void **)&m, 1, 1);
#endif
	rte_pktmbuf_free_seg(m);
}

static void
dpaa2_dev_rx_err_pkts_dump(struct dpaa2_queue *dpaa2_q)
{
	const struct dpaa2_dev_priv *priv = dpaa2_q->eth_data->dev_private;
	/* Function receive frames for a given device and VQ */
	struct qbman_result *dq_storage;
	uint32_t fqid = dpaa2_q->fqid;
	int ret, num_rx = 0;
	uint8_t pending, status;
	struct qbman_swp *swp;
	const struct qbman_fd *fd;
	struct qbman_pull_desc pulldesc;
	uint32_t lcore_id = rte_lcore_id();
	void *v_addr, *hw_annot_addr;
	struct dpaa2_fas *fas;
	uint32_t fas_status;
	struct rte_mbuf *mbuf;
	char title[32];

	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		ret = dpaa2_affine_qbman_swp();
		if (ret) {
			DPAA2_PMD_ERR("Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return;
		}
	}
	swp = DPAA2_PER_LCORE_PORTAL;

	dq_storage = dpaa2_q->q_storage[lcore_id]->dq_storage[0];
	qbman_pull_desc_clear(&pulldesc);
	qbman_pull_desc_set_fq(&pulldesc, fqid);
	qbman_pull_desc_set_storage(&pulldesc, dq_storage,
			(size_t)(DPAA2_VADDR_TO_IOVA(dq_storage)), 1);
	qbman_pull_desc_set_numframes(&pulldesc, DPAA2_PER_LCORE_DPIO->max_pull_size);

	while (1) {
		if (qbman_swp_pull(swp, &pulldesc)) {
			DPAA2_PMD_DP_DEBUG("VDQ command is not issued.QBMAN is busy");
			/* Portal was busy, try again */
			continue;
		}
		break;
	}

	/* Check if the previous issued command is completed. */
	while (!qbman_check_command_complete(dq_storage))
		;

	pending = 1;
	do {
		/* Loop until the dq_storage is updated with
		 * new token by QBMAN
		 */
		while (!qbman_check_new_result(dq_storage))
			;

		/* Check whether Last Pull command is Expired and
		 * setting Condition for Loop termination
		 */
		if (qbman_result_DQ_is_pull_complete(dq_storage)) {
			pending = 0;
			/* Check for valid frame. */
			status = qbman_result_DQ_flags(dq_storage);
			if (unlikely((status &
				QBMAN_DQ_STAT_VALIDFRAME) == 0))
				continue;
		}
		fd = qbman_result_DQ_fd(dq_storage);
		v_addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
		hw_annot_addr = (void *)((size_t)v_addr + DPAA2_FD_PTA_SIZE);
		fas = hw_annot_addr;
		fas_status = fas->status;

		if (priv->flags & DPAA2_RX_PRINT_PSR_RESULT_FLAG)
			dpaa2_dev_rx_print_parser_result(priv, fd);
		else
			dpaa2_print_parse_result(hw_annot_addr, priv->sp_protocol);

		if (DPAA2_FD_GET_FORMAT(fd) == qbman_fd_sg)
			mbuf = dpaa2_dev_sg_fd_to_mbuf(priv, fd);
		else
			mbuf = dpaa2_dev_fd_to_mbuf(priv, fd);

		dpaa2_dev_rx_print_mbuf_result(priv, mbuf, dpaa2_q);

		DPAA2_PMD_ERR("Err pkt on port[%d]:", priv->port_id);
		DPAA2_PMD_ERR("FD offset: %d, FD err: %x, FAS status: %x",
			DPAA2_GET_FD_OFFSET(fd), DPAA2_GET_FD_ERR(fd),
			fas_status);

		if (mbuf) {
			__rte_mbuf_sanity_check(mbuf, 1);
			if (mbuf->nb_segs > 1) {
				struct rte_mbuf *seg = mbuf;
				int i = 0;

				while (seg) {
					snprintf(title, sizeof(title), "Payload seg[%d]", i);
					dpaa2_dump_hex_print(stderr, title,
						rte_pktmbuf_mtod(seg, const uint8_t *),
						seg->data_len);
					seg = seg->next;
					i++;
				}
			} else {
				dpaa2_dump_hex_print(stderr, "Payload",
					rte_pktmbuf_mtod(mbuf, const uint8_t *),
					mbuf->data_len);
			}
			rte_pktmbuf_free(mbuf);
		}
		dq_storage++;
		num_rx++;
	} while (pending);

	dpaa2_q->err_pkts += num_rx;
}

/* This function assumes that caller will be keep the same value for nb_pkts
 * across calls per queue, if that is not the case, better use non-prefetch
 * version of rx call.
 * It will return the packets as requested in previous call without honoring
 * the current nb_pkts or bufs space.
 */
static __rte_always_inline uint16_t
dpaa2_dev_prefetch_rx_common(void *queue, struct rte_mbuf **bufs,
			     uint16_t nb_pkts, bool by_channel)
{
	/* Function receive frames for a given device and VQ*/
	struct dpaa2_queue *dpaa2_q = queue;
	struct qbman_result *dq_storage, *dq_storage1 = NULL;
	int ret, num_rx = 0, pull_size;
	uint8_t pending, status;
	struct qbman_swp *swp;
	const struct qbman_fd *fd;
	struct qbman_pull_desc pulldesc;
	struct queue_storage_info_t *q_storage;
	struct dpaa2_dev_priv *priv = dpaa2_q->eth_data->dev_private;

	q_storage = dpaa2_q->q_storage[rte_lcore_id()];

	if (!by_channel && unlikely(priv->flags & DPAA2_RX_ERROR_QUEUE_FLAG))
		dpaa2_dev_rx_err_pkts_dump(priv->rx_err_vq);

	if (unlikely(!DPAA2_PER_LCORE_ETHRX_DPIO)) {
		ret = dpaa2_affine_qbman_ethrx_swp();
		if (ret) {
			DPAA2_PMD_ERR("Failure in affining portal");
			return 0;
		}
	}

	if (!by_channel && unlikely(!rte_dpaa2_bpid_info &&
		     rte_eal_process_type() == RTE_PROC_SECONDARY))
		rte_dpaa2_bpid_info = dpaa2_q->bp_array;

	swp = DPAA2_PER_LCORE_ETHRX_PORTAL;
	pull_size = RTE_MIN(nb_pkts, DPAA2_PER_LCORE_ETHRX_DPIO->max_pull_size);
	if (unlikely(!q_storage->active_dqs)) {
		q_storage->toggle = 0;
		dq_storage = q_storage->dq_storage[q_storage->toggle];
		q_storage->last_num_pkts = pull_size;
		qbman_pull_desc_clear(&pulldesc);
		qbman_pull_desc_set_numframes(&pulldesc,
					      q_storage->last_num_pkts);
		if (by_channel)
			qbman_pull_desc_set_channel(&pulldesc,
				dpaa2_q->napi_dpcon->qbman_ch_id,
				qbman_pull_type_active);
		else
			qbman_pull_desc_set_fq(&pulldesc, dpaa2_q->fqid);
		qbman_pull_desc_set_storage(&pulldesc, dq_storage,
			(uint64_t)(DPAA2_VADDR_TO_IOVA(dq_storage)), 1);
		if (check_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index)) {
			while (!qbman_check_command_complete(
			       get_swp_active_dqs(
			       DPAA2_PER_LCORE_ETHRX_DPIO->index)))
				;
			clear_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index);
		}
		while (1) {
			if (qbman_swp_pull(swp, &pulldesc)) {
				DPAA2_PMD_DP_DEBUG("VDQ command is not issued."
						  " QBMAN is busy (1)");
				/* Portal was busy, try again */
				continue;
			}
			break;
		}
		q_storage->active_dqs = dq_storage;
		q_storage->active_dpio_id = DPAA2_PER_LCORE_ETHRX_DPIO->index;
		set_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index,
				   dq_storage);
	}

	dq_storage = q_storage->active_dqs;
	rte_prefetch0((void *)(size_t)(dq_storage));
	rte_prefetch0((void *)(size_t)(dq_storage + 1));

	/* Prepare next pull descriptor. This will give space for the
	 * prefetching done on DQRR entries
	 */
	q_storage->toggle ^= 1;
	dq_storage1 = q_storage->dq_storage[q_storage->toggle];
	qbman_pull_desc_clear(&pulldesc);
	qbman_pull_desc_set_numframes(&pulldesc, pull_size);
	if (by_channel)
		qbman_pull_desc_set_channel(&pulldesc,
			dpaa2_q->napi_dpcon->qbman_ch_id,
			qbman_pull_type_active);
	else
		qbman_pull_desc_set_fq(&pulldesc, dpaa2_q->fqid);
	qbman_pull_desc_set_storage(&pulldesc, dq_storage1,
		(uint64_t)(DPAA2_VADDR_TO_IOVA(dq_storage1)), 1);

	/* Check if the previous issued command is completed.
	 * Also seems like the SWP is shared between the Ethernet Driver
	 * and the SEC driver.
	 */
	while (!qbman_check_command_complete(dq_storage))
		;
	if (dq_storage == get_swp_active_dqs(q_storage->active_dpio_id))
		clear_swp_active_dqs(q_storage->active_dpio_id);

	pending = 1;

	do {
		/* Loop until the dq_storage is updated with
		 * new token by QBMAN
		 */
		while (!qbman_check_new_result(dq_storage))
			;
		rte_prefetch0((void *)((size_t)(dq_storage + 2)));
		/* Check whether Last Pull command is Expired and
		 * setting Condition for Loop termination
		 */
		if (qbman_result_DQ_is_pull_complete(dq_storage)) {
			pending = 0;
			/* Check for valid frame. */
			status = qbman_result_DQ_flags(dq_storage);
			if (unlikely((status & QBMAN_DQ_STAT_VALIDFRAME) == 0))
				continue;
		}
		if (priv->svr_family != SVR_LX2160A)
			/** Packet type is parsed from FRC for LX2160A.*/
			dpaa2_dev_prefetch_next_psr(dq_storage);

		fd = qbman_result_DQ_fd(dq_storage);
		dpaa2_dev_rx_print_parser_result(priv, fd);

		if (unlikely(DPAA2_FD_GET_FORMAT(fd) == qbman_fd_sg))
			bufs[num_rx] = dpaa2_dev_sg_fd_to_mbuf(priv, fd);
		else
			bufs[num_rx] = dpaa2_dev_fd_to_mbuf(priv, fd);
#if defined(RTE_LIBRTE_IEEE1588)
		if (bufs[num_rx]->ol_flags & RTE_MBUF_F_RX_IEEE1588_TMST) {
			priv->rx_timestamp =
				*dpaa2_timestamp_dynfield(bufs[num_rx]);
		}
#endif
		dpaa2_dev_rx_print_mbuf_result(priv, bufs[num_rx], dpaa2_q);

		dq_storage++;
		num_rx++;
	} while (pending);

	if (check_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index)) {
		while (!qbman_check_command_complete(
		       get_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index)))
			;
		clear_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index);
	}
	/* issue a volatile dequeue command for next pull */
	while (1) {
		if (qbman_swp_pull(swp, &pulldesc)) {
			DPAA2_PMD_DP_DEBUG("VDQ command is not issued."
					  "QBMAN is busy (2)");
			continue;
		}
		break;
	}
	q_storage->active_dqs = dq_storage1;
	q_storage->active_dpio_id = DPAA2_PER_LCORE_ETHRX_DPIO->index;
	set_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index, dq_storage1);

	dpaa2_q->rx_pkts += num_rx;

	return num_rx;
}

uint16_t __rte_hot
dpaa2_dev_prefetch_rx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	return dpaa2_dev_prefetch_rx_common(queue, bufs, nb_pkts, false);
}

/* rx interrupt/CDAN path: each Rx FQ is scheduled to its own DPCON channel,
 * which a CDAN notifies on empty->non-empty. A VDQ on a scheduled FQ never
 * completes, so the channel is drained by a volatile pull on the CHANNEL (not
 * the FQID); one FQ per channel, so no demux is needed. Same prefetch pipeline
 * as dpaa2_dev_prefetch_rx (one VDQ kept in flight to mask the ~700 cycle
 * latency); the portal's single in-flight VDQ (global_active_dqs) must be
 * quiesced before an interrupt sleep.
 */
uint16_t __rte_hot
dpaa2_dev_prefetch_rx_channel(void *queue, struct rte_mbuf **bufs,
			      uint16_t nb_pkts)
{
	return dpaa2_dev_prefetch_rx_common(queue, bufs, nb_pkts, true);
}

void __rte_hot
dpaa2_dev_process_parallel_event(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev)
{
	const struct qbman_fd *fd = qbman_result_DQ_fd(dq);
	struct dpaa2_event_ctx *ev_ctx = ctx;
	struct dpaa2_queue *rxq = container_of(ev_ctx, struct dpaa2_queue, event_ctx);
	const struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;
	struct qbman_swp *swp = dpio_dev->sw_portal;

	if (priv->svr_family != SVR_LX2160A)
		dpaa2_annotation_prefetch(fd);

	dpaa2_event_header_set_from_ctx(ev_ctx, ev, RTE_EVENT_TYPE_ETHDEV);

	dpaa2_dev_rx_print_parser_result(priv, fd);
	ev->mbuf = dpaa2_dev_fd_to_mbuf(priv, fd);
	dpaa2_dev_rx_print_mbuf_result(priv, ev->mbuf, rxq);

	qbman_swp_dqrr_consume(swp, dq);
}

void __rte_hot
dpaa2_dev_process_atomic_event(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev)
{
	const struct qbman_fd *fd = qbman_result_DQ_fd(dq);
	struct dpaa2_event_ctx *ev_ctx = ctx;
	struct dpaa2_queue *rxq = container_of(ev_ctx, struct dpaa2_queue, event_ctx);
	const struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;

	if (priv->svr_family != SVR_LX2160A)
		dpaa2_annotation_prefetch(fd);

	dpaa2_event_header_set_from_ctx(ev_ctx, ev, RTE_EVENT_TYPE_ETHDEV);

	dpaa2_dev_rx_print_parser_result(priv, fd);
	ev->mbuf = dpaa2_dev_fd_to_mbuf(priv, fd);
	dpaa2_dev_rx_print_mbuf_result(priv, ev->mbuf, rxq);

	dpaa2_dq_atomic_save(dq, ev->mbuf, dpio_dev);
	ev->impl_opaque = qbman_get_dqrr_idx(dq) + 1;
}

void __rte_hot
dpaa2_dev_process_ordered_event(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev)
{
	const struct qbman_fd *fd = qbman_result_DQ_fd(dq);
	struct dpaa2_event_ctx *ev_ctx = ctx;
	struct dpaa2_queue *rxq = container_of(ev_ctx, struct dpaa2_queue, event_ctx);
	const struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;
	struct qbman_swp *swp = dpio_dev->sw_portal;

	if (priv->svr_family != SVR_LX2160A)
		dpaa2_annotation_prefetch(fd);

	dpaa2_event_header_set_from_ctx(ev_ctx, ev, RTE_EVENT_TYPE_ETHDEV);

	dpaa2_dev_rx_print_parser_result(priv, fd);
	ev->mbuf = dpaa2_dev_fd_to_mbuf(priv, fd);
	dpaa2_dev_rx_print_mbuf_result(priv, ev->mbuf, rxq);

	*dpaa2_seqn(ev->mbuf) = DPAA2_ENQUEUE_FLAG_ORP;
	dpaa2_seq(ev->mbuf)->seq_dpio_dq = NULL;
	dpaa2_seq(ev->mbuf)->generation = 0;
	*dpaa2_seqn(ev->mbuf) |= qbman_result_DQ_odpid(dq) << DPAA2_EQCR_OPRID_SHIFT;
	*dpaa2_seqn(ev->mbuf) |= qbman_result_DQ_seqnum(dq) << DPAA2_EQCR_SEQNUM_SHIFT;

	qbman_swp_dqrr_consume(swp, dq);
}

static __rte_always_inline uint16_t
dpaa2_dev_rx_common(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts,
		    bool by_channel)
{
	/* Function receive frames for a given device and VQ */
	struct dpaa2_queue *dpaa2_q = queue;
	struct qbman_result *dq_storage;
	uint32_t fqid = dpaa2_q->fqid;
	int ret, num_rx = 0, next_pull = nb_pkts, num_pulled;
	uint8_t pending, status, max_pull_size;
	struct qbman_swp *swp;
	const struct qbman_fd *fd;
	struct qbman_pull_desc pulldesc;
	struct rte_eth_dev_data *eth_data = dpaa2_q->eth_data;
	struct dpaa2_dev_priv *priv = eth_data->dev_private;

	/* the error-queue drain runs on the regular portal (DPAA2_PER_LCORE_PORTAL);
	 * the channel/interrupt path owns the ethrx portal, so skip it there
	 */
	if (!by_channel && unlikely(priv->flags & DPAA2_RX_ERROR_QUEUE_FLAG))
		dpaa2_dev_rx_err_pkts_dump(priv->rx_err_vq);

	if (by_channel) {
		if (unlikely(!DPAA2_PER_LCORE_ETHRX_DPIO)) {
			ret = dpaa2_affine_qbman_ethrx_swp();
			if (ret) {
				DPAA2_PMD_ERR("Failure in affining portal");
				return 0;
			}
		}
		swp = DPAA2_PER_LCORE_ETHRX_PORTAL;
		max_pull_size = DPAA2_PER_LCORE_ETHRX_DPIO->max_pull_size;
	} else {
		if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
			ret = dpaa2_affine_qbman_swp();
			if (ret) {
				DPAA2_PMD_ERR("Failed to allocate IO portal, tid: %d",
					rte_gettid());
				return 0;
			}
		}
		swp = DPAA2_PER_LCORE_PORTAL;
		max_pull_size = DPAA2_PER_LCORE_DPIO->max_pull_size;
	}

	do {
		dq_storage = dpaa2_q->q_storage[0]->dq_storage[0];
		qbman_pull_desc_clear(&pulldesc);
		if (by_channel)
			qbman_pull_desc_set_channel(&pulldesc,
				dpaa2_q->napi_dpcon->qbman_ch_id,
				qbman_pull_type_active);
		else
			qbman_pull_desc_set_fq(&pulldesc, fqid);
		qbman_pull_desc_set_storage(&pulldesc, dq_storage,
				(size_t)(DPAA2_VADDR_TO_IOVA(dq_storage)), 1);

		if (next_pull > max_pull_size) {
			qbman_pull_desc_set_numframes(&pulldesc,
				max_pull_size);
			next_pull -= max_pull_size;
		} else {
			qbman_pull_desc_set_numframes(&pulldesc, next_pull);
			next_pull = 0;
		}

		while (1) {
			if (qbman_swp_pull(swp, &pulldesc)) {
				DPAA2_PMD_DP_DEBUG(
					"VDQ command is not issued.QBMAN is busy");
				/* Portal was busy, try again */
				continue;
			}
			break;
		}

		rte_prefetch0((void *)((size_t)(dq_storage + 1)));
		/* Check if the previous issued command is completed. */
		while (!qbman_check_command_complete(dq_storage))
			;

		num_pulled = 0;
		pending = 1;
		do {
			/* Loop until the dq_storage is updated with
			 * new token by QBMAN
			 */
			while (!qbman_check_new_result(dq_storage))
				;
			rte_prefetch0((void *)((size_t)(dq_storage + 2)));
			/* Check whether Last Pull command is Expired and
			 * setting Condition for Loop termination
			 */
			if (qbman_result_DQ_is_pull_complete(dq_storage)) {
				pending = 0;
				/* Check for valid frame. */
				status = qbman_result_DQ_flags(dq_storage);
				if (unlikely((status &
					QBMAN_DQ_STAT_VALIDFRAME) == 0))
					continue;
			}
			if (priv->svr_family != SVR_LX2160A)
				/** Packet type is parsed from FRC for LX2160A.*/
				dpaa2_dev_prefetch_next_psr(dq_storage);

			fd = qbman_result_DQ_fd(dq_storage);
			dpaa2_dev_rx_print_parser_result(priv, fd);

			if (unlikely(DPAA2_FD_GET_FORMAT(fd) == qbman_fd_sg))
				bufs[num_rx] = dpaa2_dev_sg_fd_to_mbuf(priv, fd);
			else
				bufs[num_rx] = dpaa2_dev_fd_to_mbuf(priv, fd);

#if defined(RTE_LIBRTE_IEEE1588)
		if (bufs[num_rx]->ol_flags & RTE_MBUF_F_RX_IEEE1588_TMST) {
			priv->rx_timestamp =
				*dpaa2_timestamp_dynfield(bufs[num_rx]);
		}
#endif
			dpaa2_dev_rx_print_mbuf_result(priv, bufs[num_rx], dpaa2_q);

			dq_storage++;
			num_rx++;
			num_pulled++;
		} while (pending);
	/* Last VDQ provided all packets and more packets are requested */
	} while (next_pull && num_pulled == max_pull_size);

	dpaa2_q->rx_pkts += num_rx;

	return num_rx;
}

uint16_t
dpaa2_dev_rx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	return dpaa2_dev_rx_common(queue, bufs, nb_pkts, false);
}

/* rx-interrupt path: synchronous volatile dequeue on the queue's DPCON channel
 * (no prefetch pipeline, so nothing is left in flight across an interrupt
 * sleep, and a channel VDQ -- unlike an FQ VDQ -- completes on a scheduled FQ).
 */
uint16_t __rte_hot
dpaa2_dev_rx_channel(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	return dpaa2_dev_rx_common(queue, bufs, nb_pkts, true);
}

uint16_t dpaa2_dev_tx_conf(void *queue)
{
	/* Function receive frames for a given device and VQ */
	struct dpaa2_queue *dpaa2_q = (struct dpaa2_queue *)queue;
	struct rte_eth_dev_data *eth_data = dpaa2_q->eth_data;
	struct dpaa2_dev_priv *priv = eth_data->dev_private;
	struct qbman_result *dq_storage;
	uint32_t fqid = dpaa2_q->fqid;
	int ret, num_tx_conf = 0, num_pulled;
	uint8_t pending, status;
	struct qbman_swp *swp;
	const struct qbman_fd *fd;
	struct qbman_pull_desc pulldesc;
	struct qbman_release_desc releasedesc;
	uint32_t bpid;
	uint64_t buf;
#if defined(RTE_LIBRTE_IEEE1588)
	struct dpaa2_annot_hdr *annotation;
	void *v_addr;
	struct rte_mbuf *mbuf;
#endif

	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		ret = dpaa2_affine_qbman_swp();
		if (ret) {
			DPAA2_PMD_ERR(
				"Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return 0;
		}
	}
	swp = DPAA2_PER_LCORE_PORTAL;

	do {
		dq_storage = dpaa2_q->q_storage[0]->dq_storage[0];
		qbman_pull_desc_clear(&pulldesc);
		qbman_pull_desc_set_fq(&pulldesc, fqid);
		qbman_pull_desc_set_storage(&pulldesc, dq_storage,
				(size_t)(DPAA2_VADDR_TO_IOVA(dq_storage)), 1);

		qbman_pull_desc_set_numframes(&pulldesc, DPAA2_PER_LCORE_DPIO->max_pull_size);

		while (1) {
			if (qbman_swp_pull(swp, &pulldesc)) {
				DPAA2_PMD_DP_DEBUG("VDQ command is not issued."
						   "QBMAN is busy");
				/* Portal was busy, try again */
				continue;
			}
			break;
		}

		rte_prefetch0((void *)((size_t)(dq_storage + 1)));
		/* Check if the previous issued command is completed. */
		while (!qbman_check_command_complete(dq_storage))
			;

		num_pulled = 0;
		pending = 1;
		do {
			/* Loop until the dq_storage is updated with
			 * new token by QBMAN
			 */
			while (!qbman_check_new_result(dq_storage))
				;
			rte_prefetch0((void *)((size_t)(dq_storage + 2)));
			/* Check whether Last Pull command is Expired and
			 * setting Condition for Loop termination
			 */
			if (qbman_result_DQ_is_pull_complete(dq_storage)) {
				pending = 0;
				/* Check for valid frame. */
				status = qbman_result_DQ_flags(dq_storage);
				if (unlikely((status &
					QBMAN_DQ_STAT_VALIDFRAME) == 0))
					continue;
			}
			if (priv->svr_family != SVR_LX2160A)
				/** Packet type is parsed from FRC for LX2160A.*/
				dpaa2_dev_prefetch_next_psr(dq_storage);

			fd = qbman_result_DQ_fd(dq_storage);
			bpid = DPAA2_GET_FD_BPID(fd);

			/* Create a release descriptor required for releasing
			 * buffers into QBMAN
			 */
			qbman_release_desc_clear(&releasedesc);
			qbman_release_desc_set_bpid(&releasedesc, bpid);

			buf = DPAA2_GET_FD_ADDR(fd);
			/* feed them to bman */
			do {
				ret = qbman_swp_release(swp, &releasedesc,
							&buf, 1);
			} while (ret == -EBUSY);

			dq_storage++;
			num_tx_conf++;
			num_pulled++;
#if defined(RTE_LIBRTE_IEEE1588)
			v_addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
			mbuf = DPAA2_INLINE_MBUF_FROM_BUF(v_addr,
				rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size);

			if (mbuf->ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST) {
				annotation = (struct dpaa2_annot_hdr *)((size_t)
					DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd)) +
					DPAA2_FD_PTA_SIZE);
				priv->tx_timestamp = annotation->word2;
			}
#endif
		} while (pending);

	/* Last VDQ provided all packets and more packets are requested */
	} while (num_pulled == DPAA2_PER_LCORE_DPIO->max_pull_size);

	dpaa2_q->rx_pkts += num_tx_conf;

	return num_tx_conf;
}

/* Configure the egress frame annotation for timestamp update */
static void enable_tx_tstamp(struct qbman_fd *fd)
{
	struct dpaa2_faead *fd_faead;

	/* Set frame annotation status field as valid */
	(fd)->simple.frc |= DPAA2_FD_FRC_FASV;

	/* Set frame annotation egress action descriptor as valid */
	(fd)->simple.frc |= DPAA2_FD_FRC_FAEADV;

	/* Set Annotation Length as 128B */
	(fd)->simple.ctrl |= DPAA2_FD_CTRL_ASAL;

	/* enable update of confirmation frame annotation */
	fd_faead = (struct dpaa2_faead *)((size_t)
			DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd)) +
			DPAA2_FD_PTA_SIZE + DPAA2_FD_HW_ANNOT_FAEAD_OFFSET);
	fd_faead->ctrl = DPAA2_ANNOT_FAEAD_A2V | DPAA2_ANNOT_FAEAD_UPDV |
				DPAA2_ANNOT_FAEAD_UPD;
}

void
dpaa2_dev_free_eqresp_buf(uint16_t eqresp_ci,
	struct dpaa2_queue *dpaa2_q)
{
	const struct dpaa2_dev_priv *priv = dpaa2_q->eth_data->dev_private;
	struct dpaa2_dpio_dev *dpio_dev = DPAA2_PER_LCORE_DPIO;
	struct qbman_fd *fd;
	struct rte_mbuf *m;

	fd = qbman_result_eqresp_fd(&dpio_dev->eqresp[eqresp_ci]);

	m = dpaa2_dev_fd_to_mbuf(priv, fd);
	rte_pktmbuf_free(m);
}

static __rte_always_inline struct dpaa2_queue *
dpaa2_set_enqueue_descriptor(struct dpaa2_queue *dpaa2_q,
			     struct rte_mbuf *m, uint32_t dca_flags,
			     struct qbman_eq_desc *eqdesc)
{
	struct rte_eth_dev_data *eth_data = dpaa2_q->eth_data;
	struct dpaa2_dev_priv *priv = eth_data->dev_private;
	struct dpaa2_dpio_dev *dpio_dev = DPAA2_PER_LCORE_DPIO;
	struct eqresp_metadata *eqresp_meta;
	uint16_t orpid, seqnum;

	qbman_eq_desc_clear(eqdesc);
	if (*dpaa2_seqn(m) & DPAA2_ENQUEUE_FLAG_ORP) {
		dpaa2_q = priv->tx_vq[0];
		qbman_eq_desc_set_fq(eqdesc, dpaa2_q->fqid);
		orpid = (*dpaa2_seqn(m) & DPAA2_EQCR_OPRID_MASK) >>
			DPAA2_EQCR_OPRID_SHIFT;
		seqnum = (*dpaa2_seqn(m) & DPAA2_EQCR_SEQNUM_MASK) >>
			DPAA2_EQCR_SEQNUM_SHIFT;

		if (!priv->en_loose_ordered) {
			qbman_eq_desc_set_orp(eqdesc, 1, orpid, seqnum, 0);
			qbman_eq_desc_set_response(eqdesc, (uint64_t)
				DPAA2_VADDR_TO_IOVA(&dpio_dev->eqresp[
				dpio_dev->eqresp_pi]), 1);
			qbman_eq_desc_set_token(eqdesc, 1);

			eqresp_meta = &dpio_dev->eqresp_meta[
				dpio_dev->eqresp_pi];
			eqresp_meta->dpaa2_q = dpaa2_q;
			eqresp_meta->mp = m->pool;

			dpio_dev->eqresp_pi + 1 < MAX_EQ_RESP_ENTRIES ?
				dpio_dev->eqresp_pi++ :
				(dpio_dev->eqresp_pi = 0);
		} else {
			qbman_eq_desc_set_orp(eqdesc, 0, orpid, seqnum, 0);
		}
	} else {
		qbman_eq_desc_set_no_orp(eqdesc, DPAA2_EQ_RESP_ERR_FQ);
		qbman_eq_desc_set_fq(eqdesc, dpaa2_q->fqid);
		if (dca_flags) {
			qbman_eq_desc_set_dca(eqdesc, 1,
				dca_flags & QBMAN_EQCR_DCA_IDXMASK, 0);
		}
	}
	return dpaa2_q;
}

static __rte_always_inline int
dpaa2_dev_tx_build_slow_fd(struct rte_eth_dev_data *eth_data, struct rte_mbuf *m,
	struct rte_mempool *mp, struct qbman_fd *fd,
	struct sw_buf_free *buf_to_free, uint32_t *free_count,
	uint32_t pkt_id, bool *copied)
{
	const struct dpaa2_dev_priv *priv = eth_data->dev_private;
	uint16_t bpid;
	int ret;

	if (unlikely(!mp)) {
		DPAA2_PMD_ERR("Tx packet has no mempool");
		return -EINVAL;
	}

	if (mp->ops_index != priv->mem_ops_index) {
		DPAA2_PMD_WARN("Non DPAA2 buffer pool");
		if (unlikely(m->nb_segs > 1)) {
			DPAA2_PMD_ERR("S/G not supp for non hw offload buffer");
			return -ENOTSUP;
		}
		ret = eth_copy_mbuf_to_fd(eth_data, m, fd);
		if (ret)
			return ret;
		*copied = true;
		buf_to_free[*free_count].seg = m;
		buf_to_free[(*free_count)++].pkt_id = pkt_id;
	} else {
		bpid = mempool_to_bpid(mp);
		if (unlikely(m->nb_segs > 1))
			return eth_mbuf_to_sg_fd(m, priv->tx_sg_pool, fd,
				buf_to_free, free_count, pkt_id, bpid);
		eth_mbuf_to_fd(m, fd, buf_to_free, free_count, pkt_id, bpid);
	}
	return 0;
}

static __rte_always_inline int
dpaa2_dev_tx_enqueue_ordered(struct qbman_swp *swp,
	struct qbman_eq_desc *eqdesc, struct qbman_fd *fd,
	struct rte_mbuf **mbufs, struct dpaa2_seq_t *saved,
	const uint32_t *dca_flags, uint32_t count)
{
	int ret;

	dpaa2_eq_seq_prepare(mbufs, saved, count);
	ret = qbman_swp_enqueue_multiple_desc(swp, eqdesc, fd, count);
	dpaa2_eq_seq_finish(DPAA2_PER_LCORE_DPIO, mbufs, saved,
		dca_flags, count, ret);
	return ret;
}

static __rte_always_inline void
dpaa2_dev_tx_free_copies(struct qbman_fd *fd, const bool *copied,
	uint32_t sent, uint32_t count)
{
	uint32_t i;

	for (i = sent; i < count; i++) {
		if (copied[i])
			dpaa2_dev_free_unsent_copy(&fd[i]);
	}
}

static __rte_always_inline void
dpaa2_dev_tx_free_sent_bufs(struct sw_buf_free *buf_to_free,
	uint32_t free_count, uint32_t sent)
{
	uint32_t i;

	for (i = 0; i < free_count; i++) {
		if (buf_to_free[i].pkt_id < sent)
			rte_pktmbuf_free_seg(buf_to_free[i].seg);
	}
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dev_tx_multi_txq_ordered)
uint16_t
dpaa2_dev_tx_multi_txq_ordered(void **queue,
		struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	/* Function to transmit the frames to multiple queues respectively.*/
	uint32_t loop, retry_count;
	int32_t ret;
	struct qbman_fd fd_arr[MAX_TX_RING_SLOTS];
	uint32_t frames_to_send, num_free_eq_desc = 0;
	struct rte_mempool *mp;
	struct qbman_eq_desc eqdesc[MAX_TX_RING_SLOTS];
	struct dpaa2_queue *dpaa2_q[MAX_TX_RING_SLOTS];
	struct qbman_swp *swp;
	struct rte_mbuf *mi;
	struct rte_eth_dev_data *eth_data;
	struct dpaa2_dev_priv *priv;
	struct sw_buf_free buf_to_free[DPAA2_MAX_SGS * MAX_TX_RING_SLOTS];
	uint32_t free_count = 0;
	struct rte_mbuf *mbufs[MAX_TX_RING_SLOTS];
	struct dpaa2_seq_t saved[MAX_TX_RING_SLOTS];
	uint32_t dca_flags[MAX_TX_RING_SLOTS];
	uint16_t response_pi[MAX_TX_RING_SLOTS];
	bool copied[MAX_TX_RING_SLOTS];

	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		ret = dpaa2_affine_qbman_swp();
		if (ret) {
			DPAA2_PMD_ERR(
				"Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return 0;
		}
	}
	swp = DPAA2_PER_LCORE_PORTAL;

	frames_to_send = RTE_MIN(nb_pkts, DPAA2_PER_LCORE_DPIO->max_eqcr_size);

	for (loop = 0; loop < frames_to_send; loop++) {
		response_pi[loop] = DPAA2_PER_LCORE_DPIO->eqresp_pi;
		mbufs[loop] = *bufs;
		copied[loop] = false;
		dca_flags[loop] = dpaa2_eq_atomic_flags(*bufs,
			dpaa2_seq(*bufs), DPAA2_PER_LCORE_DPIO);
		dpaa2_q[loop] = (struct dpaa2_queue *)queue[loop];
		eth_data = dpaa2_q[loop]->eth_data;
		priv = eth_data->dev_private;
		if (!priv->en_loose_ordered) {
			if (*dpaa2_seqn(*bufs) & DPAA2_ENQUEUE_FLAG_ORP) {
				if (!num_free_eq_desc) {
					num_free_eq_desc = dpaa2_free_eq_descriptors();
					if (!num_free_eq_desc)
						goto send_frames;
				}
				num_free_eq_desc--;
			}
		}

		DPAA2_PMD_DP_DEBUG("===> eth_data =%p, fqid =%d",
				   eth_data, dpaa2_q[loop]->fqid);

		/* Check if the queue is congested */
		retry_count = 0;
		while (qbman_result_SCN_state(dpaa2_q[loop]->cscn)) {
			retry_count++;
			/* Retry for some time before giving up */
			if (retry_count > CONG_RETRY_COUNT)
				goto send_frames;
		}

		/* Prepare enqueue descriptor */
		dpaa2_set_enqueue_descriptor(dpaa2_q[loop], *bufs,
			dca_flags[loop], &eqdesc[loop]);

		if (likely(RTE_MBUF_DIRECT(*bufs))) {
			mp = (*bufs)->pool;
			/* Check the basic scenario and set
			 * the FD appropriately here itself.
			 */
			if (likely(mp && mp->ops_index ==
				priv->mem_ops_index &&
				(*bufs)->nb_segs == 1 &&
				rte_mbuf_refcnt_read((*bufs)) == 1)) {
				DPAA2_MBUF_TO_CONTIG_FD((*bufs),
					&fd_arr[loop],
					mempool_to_bpid(mp));
				bufs++;
				continue;
			}
		} else {
			mi = rte_mbuf_from_indirect(*bufs);
			mp = mi->pool;
		}
		if (dpaa2_dev_tx_build_slow_fd(eth_data, *bufs, mp, &fd_arr[loop],
			buf_to_free, &free_count, loop, &copied[loop]))
			goto send_frames;

		bufs++;
	}

send_frames:
	if (loop < frames_to_send)
		DPAA2_PER_LCORE_DPIO->eqresp_pi = response_pi[loop];
	frames_to_send = loop;
	loop = 0;
	retry_count = 0;
	while (loop < frames_to_send) {
		ret = dpaa2_dev_tx_enqueue_ordered(swp, &eqdesc[loop],
			&fd_arr[loop], &mbufs[loop], &saved[loop],
			&dca_flags[loop], frames_to_send - loop);
		if (likely(ret > 0)) {
			loop += ret;
			retry_count = 0;
		} else {
			retry_count++;
			if (retry_count > DPAA2_MAX_TX_RETRY_COUNT) {
				DPAA2_PMD_ERR("Enqueue made no progress");
				break;
			}
		}
	}

	if (loop < frames_to_send)
		DPAA2_PER_LCORE_DPIO->eqresp_pi = response_pi[loop];
	dpaa2_dev_tx_free_copies(fd_arr, copied, loop, frames_to_send);
	dpaa2_dev_tx_free_sent_bufs(buf_to_free, free_count, loop);
	return loop;
}

/* Handle DCA/ORP and mixed bursts through WRIOP. */
uint16_t
dpaa2_dev_tx_ordered(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	/* Function to transmit the frames to given device and VQ*/
	struct dpaa2_queue *dpaa2_q = queue;
	struct rte_eth_dev_data *eth_data = dpaa2_q->eth_data;
	struct dpaa2_dev_priv *priv = eth_data->dev_private;
	struct qbman_fd fd_arr[MAX_TX_RING_SLOTS];
	struct rte_mbuf *mi, *mbufs[MAX_TX_RING_SLOTS];
	struct rte_mempool *mp;
	struct qbman_eq_desc eqdesc[MAX_TX_RING_SLOTS];
	struct qbman_swp *swp;
	uint32_t frames_to_send, num_free_eq_desc, loop, retry_count, free_count = 0;
	int32_t ret;
	uint16_t num_tx = 0;
	struct sw_buf_free buf_to_free[DPAA2_MAX_SGS * MAX_TX_RING_SLOTS];
	struct dpaa2_seq_t saved[MAX_TX_RING_SLOTS];
	uint32_t dca_flags[MAX_TX_RING_SLOTS];
	uint16_t response_pi[MAX_TX_RING_SLOTS];
	bool copied[MAX_TX_RING_SLOTS], build_failed;
#ifdef RTE_LIBRTE_IEEE1588
	struct dpaa2_queue *sendq;
	struct dpaa2_queue *timestamp_queue[MAX_TX_RING_SLOTS];
	uint32_t i;
#endif

	if (!nb_pkts)
		return 0;
	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		ret = dpaa2_affine_qbman_swp();
		if (ret) {
			DPAA2_PMD_ERR(
				"Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return 0;
		}
	}
	swp = DPAA2_PER_LCORE_PORTAL;

	DPAA2_PMD_DP_DEBUG("===> eth_data =%p, fqid =%d",
			   eth_data, dpaa2_q->fqid);

	/* This would also handle normal and atomic queues as any type
	 * of packet can be enqueued when ordered queues are being used.
	 */
	while (nb_pkts) {
		build_failed = false;
		free_count = 0;
		/*Check if the queue is congested*/
		retry_count = 0;
		while (qbman_result_SCN_state(dpaa2_q->cscn)) {
			retry_count++;
			/* Retry for some time before giving up */
			if (retry_count > CONG_RETRY_COUNT) {
				if (dpaa2_q->tm_sw_td)
					goto sw_td;
				goto skip_tx;
			}
		}

		frames_to_send = RTE_MIN(nb_pkts, DPAA2_PER_LCORE_DPIO->max_eqcr_size);

		num_free_eq_desc = 0;

		for (loop = 0; loop < frames_to_send; loop++) {
			response_pi[loop] = DPAA2_PER_LCORE_DPIO->eqresp_pi;
			mbufs[loop] = *bufs;
			copied[loop] = false;
			dca_flags[loop] = dpaa2_eq_atomic_flags(*bufs,
				dpaa2_seq(*bufs), DPAA2_PER_LCORE_DPIO);
			if (!priv->en_loose_ordered &&
				(*dpaa2_seqn(*bufs) & DPAA2_ENQUEUE_FLAG_ORP)) {
				if (!num_free_eq_desc)
					num_free_eq_desc = dpaa2_free_eq_descriptors();
				if (!num_free_eq_desc)
					goto send_n_return;
				num_free_eq_desc--;
			}
			/*Prepare enqueue descriptor*/
#ifdef RTE_LIBRTE_IEEE1588
			sendq =
#endif
				dpaa2_set_enqueue_descriptor(dpaa2_q, *bufs,
					dca_flags[loop], &eqdesc[loop]);
#ifdef RTE_LIBRTE_IEEE1588
			timestamp_queue[loop] = NULL;
			if ((*bufs)->ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST) {
				if (!sendq->tx_conf_queue) {
					DPAA2_PMD_ERR("No Tx confirmation queue for timestamp");
					goto send_n_return;
				}
				timestamp_queue[loop] = sendq->tx_conf_queue;
			}
#endif

			if (likely(RTE_MBUF_DIRECT(*bufs))) {
				mp = (*bufs)->pool;
				/* Check the basic scenario and set
				 * the FD appropriately here itself.
				 */
				if (likely(mp && mp->ops_index ==
				    priv->mem_ops_index &&
				    (*bufs)->nb_segs == 1 &&
				    rte_mbuf_refcnt_read((*bufs)) == 1)) {
					DPAA2_MBUF_TO_CONTIG_FD((*bufs), &fd_arr[loop],
						mempool_to_bpid(mp));
					goto fd_ready;
				}
			} else {
				mi = rte_mbuf_from_indirect(*bufs);
				mp = mi->pool;
			}
			if (unlikely(RTE_MBUF_HAS_EXTBUF(*bufs))) {
				if (unlikely((*bufs)->nb_segs > 1)) {
					mp = (*bufs)->pool;
					if (eth_mbuf_to_sg_fd(*bufs,
						priv->tx_sg_pool, &fd_arr[loop],
						buf_to_free, &free_count, loop,
						mempool_to_bpid(mp)))
						goto send_n_return;
				} else {
					eth_mbuf_to_fd(*bufs, &fd_arr[loop],
						buf_to_free, &free_count, loop, 0);
				}
				goto fd_ready;
			}
			if (dpaa2_dev_tx_build_slow_fd(eth_data, *bufs, mp, &fd_arr[loop],
				buf_to_free, &free_count, loop, &copied[loop]))
				goto send_n_return;
fd_ready:
#ifdef RTE_LIBRTE_IEEE1588
			enable_tx_tstamp(&fd_arr[loop]);
			if (timestamp_queue[loop])
				dpaa2_dev_tx_conf(timestamp_queue[loop]);
#endif
			bufs++;
		}

		goto send_frames;
send_n_return:
		build_failed = true;
		DPAA2_PER_LCORE_DPIO->eqresp_pi = response_pi[loop];
send_frames:
		frames_to_send = loop;
		loop = 0;
		retry_count = 0;
		while (loop < frames_to_send) {
			ret = dpaa2_dev_tx_enqueue_ordered(swp, &eqdesc[loop],
				&fd_arr[loop], &mbufs[loop], &saved[loop],
				&dca_flags[loop], frames_to_send - loop);
			if (unlikely(ret <= 0)) {
				retry_count++;
				if (retry_count > DPAA2_MAX_TX_RETRY_COUNT) {
					DPAA2_PMD_ERR("Enqueue made no progress");
					break;
				}
			} else {
#ifdef RTE_LIBRTE_IEEE1588
				for (i = loop; i < loop + (uint32_t)ret; i++) {
					if (timestamp_queue[i]) {
						priv->next_tx_conf_queue = timestamp_queue[i];
						priv->tx_timestamp = 0;
					}
				}
#endif
				loop += ret;
				retry_count = 0;
			}
		}

		num_tx += loop;
		nb_pkts -= loop;
		if (loop < frames_to_send)
			DPAA2_PER_LCORE_DPIO->eqresp_pi = response_pi[loop];
		dpaa2_dev_tx_free_sent_bufs(buf_to_free, free_count, loop);
		free_count = 0;
		dpaa2_dev_tx_free_copies(fd_arr, copied, loop, frames_to_send);
		if (build_failed || loop < frames_to_send)
			break;
	}
skip_tx:
	dpaa2_q->tx_pkts += num_tx;
	return num_tx;
sw_td:
	/* free the pending buffers */
	rte_pktmbuf_free_bulk(bufs, nb_pkts);

	num_tx += nb_pkts;
	dpaa2_q->tx_pkts += num_tx;

	return num_tx;
}

/*
 * Callback to handle sending packets through WRIOP based interface
 */
uint16_t
dpaa2_dev_tx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	/* Function to transmit the frames to given device and VQ*/
	uint32_t loop, retry_count;
	int32_t ret;
	struct qbman_fd fd_arr[MAX_TX_RING_SLOTS];
	struct rte_mbuf *mi;
	uint32_t frames_to_send;
	struct rte_mempool *mp;
	struct qbman_eq_desc eqdesc;
	struct dpaa2_queue *dpaa2_q = (struct dpaa2_queue *)queue;
	struct qbman_swp *swp;
	uint16_t num_tx = 0;
	uint16_t bpid;
	struct rte_eth_dev_data *eth_data = dpaa2_q->eth_data;
	struct dpaa2_dev_priv *priv = eth_data->dev_private;
	uint32_t flags[MAX_TX_RING_SLOTS] = {0};
	struct sw_buf_free buf_to_free[DPAA2_MAX_SGS * MAX_TX_RING_SLOTS];
	uint32_t free_count = 0;
	uint32_t batch_free_start;
	uint32_t prefix_sent = 0;
	bool ordered = false;

	if (!nb_pkts)
		return 0;

	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		ret = dpaa2_affine_qbman_swp();
		if (ret) {
			DPAA2_PMD_ERR("Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return 0;
		}
	}
	swp = DPAA2_PER_LCORE_PORTAL;

	/*Prepare enqueue descriptor*/
	qbman_eq_desc_clear(&eqdesc);
	qbman_eq_desc_set_no_orp(&eqdesc, DPAA2_EQ_RESP_ERR_FQ);
	qbman_eq_desc_set_fq(&eqdesc, dpaa2_q->fqid);

	/*Clear the unused FD fields before sending*/
	while (nb_pkts) {
		frames_to_send = RTE_MIN(nb_pkts, DPAA2_PER_LCORE_DPIO->max_eqcr_size);
		batch_free_start = free_count;

		/*Check if the queue is congested*/
		retry_count = 0;
		while (qbman_result_SCN_state(dpaa2_q->cscn)) {
			retry_count++;
			/* Retry for some time before giving up */
			if (retry_count > CONG_RETRY_COUNT) {
				if (dpaa2_q->tm_sw_td)
					goto sw_td;
				goto skip_tx;
			}
		}

		for (loop = 0; loop < frames_to_send; loop++) {
			if (unlikely(*dpaa2_seqn(*bufs) &
				(DPAA2_ENQUEUE_FLAG_ORP | QBMAN_ENQUEUE_FLAG_DCA)))
				goto send_ordered;
#ifdef RTE_LIBRTE_IEEE1588
			if (!num_tx && !loop &&
				((*bufs)->ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST)) {
				priv->next_tx_conf_queue = dpaa2_q->tx_conf_queue;
				dpaa2_dev_tx_conf(dpaa2_q->tx_conf_queue);
				priv->tx_timestamp = 0;
			}
#endif
			if (likely(RTE_MBUF_DIRECT(*bufs))) {
				mp = (*bufs)->pool;
				/* Check the basic scenario and set
				 * the FD appropriately here itself.
				 */
				if (likely(mp && mp->ops_index ==
				    priv->mem_ops_index &&
				    (*bufs)->nb_segs == 1 &&
				    rte_mbuf_refcnt_read((*bufs)) == 1)) {
					DPAA2_MBUF_TO_CONTIG_FD((*bufs),
						&fd_arr[loop],
						mempool_to_bpid(mp));
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
					rte_mempool_check_cookies
						(rte_mempool_from_obj((void *)*bufs),
						(void **)bufs, 1, 0);
#endif
					bufs++;
#ifdef RTE_LIBRTE_IEEE1588
					enable_tx_tstamp(&fd_arr[loop]);
#endif
					continue;
				}
			} else {
				mi = rte_mbuf_from_indirect(*bufs);
				mp = mi->pool;
			}
			if (unlikely(RTE_MBUF_HAS_EXTBUF(*bufs))) {
				if (unlikely((*bufs)->nb_segs > 1)) {
					mp = (*bufs)->pool;
					if (eth_mbuf_to_sg_fd(*bufs, priv->tx_sg_pool,
						&fd_arr[loop], buf_to_free, &free_count,
						loop, mempool_to_bpid(mp)))
						goto send_n_return;
				} else {
					eth_mbuf_to_fd(*bufs, &fd_arr[loop],
						buf_to_free, &free_count, loop, 0);
				}
				bufs++;
#ifdef RTE_LIBRTE_IEEE1588
				enable_tx_tstamp(&fd_arr[loop]);
#endif
				continue;
			}
			/* Not a hw_pkt pool allocated frame */
			if (unlikely(!mp)) {
				DPAA2_PMD_ERR("Tx packet has no mempool");
				goto send_n_return;
			}

			if (mp->ops_index != priv->mem_ops_index) {
				DPAA2_PMD_WARN("Non DPAA2 buffer pool");
				if (unlikely((*bufs)->nb_segs > 1)) {
					DPAA2_PMD_ERR(
						"S/G not supp for non hw offload buffer");
					goto send_n_return;
				}
				if (eth_copy_mbuf_to_fd(eth_data, *bufs,
							&fd_arr[loop])) {
					goto send_n_return;
				}
				/* free the original packet */
				rte_pktmbuf_free(*bufs);
			} else {
				bpid = mempool_to_bpid(mp);
				if (unlikely((*bufs)->nb_segs > 1)) {
					if (eth_mbuf_to_sg_fd(*bufs,
							priv->tx_sg_pool,
							&fd_arr[loop],
							buf_to_free,
							&free_count,
							loop,
							bpid))
						goto send_n_return;
				} else {
					eth_mbuf_to_fd(*bufs,
							&fd_arr[loop],
							buf_to_free,
							&free_count,
							loop, bpid);
				}
			}
#ifdef RTE_LIBRTE_IEEE1588
			enable_tx_tstamp(&fd_arr[loop]);
#endif
			bufs++;
		}

		loop = 0;
		retry_count = 0;
		while (loop < frames_to_send) {
			ret = qbman_swp_enqueue_multiple(swp, &eqdesc,
					&fd_arr[loop], &flags[loop],
					frames_to_send - loop);
			if (unlikely(ret < 0)) {
				retry_count++;
				if (retry_count > DPAA2_MAX_TX_RETRY_COUNT) {
					num_tx += loop;
					nb_pkts -= loop;
					goto send_n_return;
				}
			} else {
				loop += ret;
				retry_count = 0;
			}
		}

		num_tx += loop;
		nb_pkts -= loop;
	}
	dpaa2_q->tx_pkts += num_tx;

	for (loop = 0; loop < free_count; loop++) {
		if (buf_to_free[loop].pkt_id < num_tx)
			rte_pktmbuf_free_seg(buf_to_free[loop].seg);
	}

	return num_tx;

send_ordered:
	/* Do not submit the event suffix until the ordinary prefix is accepted. */
	frames_to_send = loop;
	ordered = true;
send_n_return:
	/* send any already prepared fd */
	if (loop) {
		retry_count = 0;
		while (prefix_sent < loop) {
			ret = qbman_swp_enqueue_multiple(swp, &eqdesc,
				&fd_arr[prefix_sent], &flags[prefix_sent],
				loop - prefix_sent);
			if (unlikely(ret < 0 || (ordered && !ret))) {
				retry_count++;
				if (retry_count > DPAA2_MAX_TX_RETRY_COUNT) {
					if (ordered)
						DPAA2_PMD_ERR("Enqueue made no progress");
					break;
				}
			} else {
				prefix_sent += ret;
				retry_count = 0;
			}
		}
		num_tx += prefix_sent;
	}
skip_tx:
	dpaa2_q->tx_pkts += num_tx;
	for (loop = 0; loop < free_count; loop++) {
		if (ordered ?
			(loop < batch_free_start || buf_to_free[loop].pkt_id < prefix_sent) :
			buf_to_free[loop].pkt_id < num_tx)
			rte_pktmbuf_free_seg(buf_to_free[loop].seg);
	}

	if (ordered && prefix_sent == frames_to_send)
		return num_tx + dpaa2_dev_tx_ordered(queue, bufs,
			nb_pkts - frames_to_send);
	return num_tx;
sw_td:
	for (loop = 0; loop < free_count; loop++) {
		if (buf_to_free[loop].pkt_id < num_tx)
			rte_pktmbuf_free_seg(buf_to_free[loop].seg);
	}

	/* free the pending buffers */
	rte_pktmbuf_free_bulk(bufs, nb_pkts);

	num_tx += nb_pkts;
	dpaa2_q->tx_pkts += num_tx;

	return num_tx;
}

/* This function loopbacks all the received packets.*/
uint16_t
dpaa2_dev_loopback_rx(void *queue,
		      struct rte_mbuf **bufs __rte_unused,
		      uint16_t nb_pkts)
{
	/* Function receive frames for a given device and VQ*/
	struct dpaa2_queue *dpaa2_q = (struct dpaa2_queue *)queue;
	struct qbman_result *dq_storage, *dq_storage1 = NULL;
	uint32_t fqid = dpaa2_q->fqid;
	int ret, num_rx = 0, num_tx = 0, pull_size;
	uint8_t pending, status;
	struct qbman_swp *swp;
	struct qbman_fd *fd[DPAA2_LX2_DQRR_RING_SIZE];
	struct qbman_pull_desc pulldesc;
	struct qbman_eq_desc eqdesc;
	struct queue_storage_info_t *q_storage;
	struct rte_eth_dev_data *eth_data = dpaa2_q->eth_data;
	struct dpaa2_dev_priv *priv = eth_data->dev_private;
	struct dpaa2_queue *tx_q = priv->tx_vq[0];
	/* todo - currently we are using 1st TX queue only for loopback*/

	q_storage = dpaa2_q->q_storage[rte_lcore_id()];
	if (unlikely(!DPAA2_PER_LCORE_ETHRX_DPIO)) {
		ret = dpaa2_affine_qbman_ethrx_swp();
		if (ret) {
			DPAA2_PMD_ERR("Failure in affining portal");
			return 0;
		}
	}
	swp = DPAA2_PER_LCORE_ETHRX_PORTAL;
	pull_size = RTE_MIN(nb_pkts, DPAA2_PER_LCORE_ETHRX_DPIO->max_pull_size);
	if (unlikely(!q_storage->active_dqs)) {
		q_storage->toggle = 0;
		dq_storage = q_storage->dq_storage[q_storage->toggle];
		q_storage->last_num_pkts = pull_size;
		qbman_pull_desc_clear(&pulldesc);
		qbman_pull_desc_set_numframes(&pulldesc,
					      q_storage->last_num_pkts);
		qbman_pull_desc_set_fq(&pulldesc, fqid);
		qbman_pull_desc_set_storage(&pulldesc, dq_storage,
			(size_t)(DPAA2_VADDR_TO_IOVA(dq_storage)), 1);
		if (check_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index)) {
			while (!qbman_check_command_complete(
			       get_swp_active_dqs(
			       DPAA2_PER_LCORE_ETHRX_DPIO->index)))
				;
			clear_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index);
		}
		while (1) {
			if (qbman_swp_pull(swp, &pulldesc)) {
				DPAA2_PMD_DP_DEBUG(
					"VDQ command not issued.QBMAN busy");
				/* Portal was busy, try again */
				continue;
			}
			break;
		}
		q_storage->active_dqs = dq_storage;
		q_storage->active_dpio_id = DPAA2_PER_LCORE_ETHRX_DPIO->index;
		set_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index,
				   dq_storage);
	}

	dq_storage = q_storage->active_dqs;
	rte_prefetch0((void *)(size_t)(dq_storage));
	rte_prefetch0((void *)(size_t)(dq_storage + 1));

	/* Prepare next pull descriptor. This will give space for the
	 * prefetching done on DQRR entries
	 */
	q_storage->toggle ^= 1;
	dq_storage1 = q_storage->dq_storage[q_storage->toggle];
	qbman_pull_desc_clear(&pulldesc);
	qbman_pull_desc_set_numframes(&pulldesc, pull_size);
	qbman_pull_desc_set_fq(&pulldesc, fqid);
	qbman_pull_desc_set_storage(&pulldesc, dq_storage1,
		(size_t)(DPAA2_VADDR_TO_IOVA(dq_storage1)), 1);

	/*Prepare enqueue descriptor*/
	qbman_eq_desc_clear(&eqdesc);
	qbman_eq_desc_set_no_orp(&eqdesc, DPAA2_EQ_RESP_ERR_FQ);
	qbman_eq_desc_set_response(&eqdesc, 0, 0);
	qbman_eq_desc_set_fq(&eqdesc, tx_q->fqid);

	/* Check if the previous issued command is completed.
	 * Also seems like the SWP is shared between the Ethernet Driver
	 * and the SEC driver.
	 */
	while (!qbman_check_command_complete(dq_storage))
		;
	if (dq_storage == get_swp_active_dqs(q_storage->active_dpio_id))
		clear_swp_active_dqs(q_storage->active_dpio_id);

	pending = 1;

	do {
		/* Loop until the dq_storage is updated with
		 * new token by QBMAN
		 */
		while (!qbman_check_new_result(dq_storage))
			;
		rte_prefetch0((void *)((size_t)(dq_storage + 2)));
		/* Check whether Last Pull command is Expired and
		 * setting Condition for Loop termination
		 */
		if (qbman_result_DQ_is_pull_complete(dq_storage)) {
			pending = 0;
			/* Check for valid frame. */
			status = qbman_result_DQ_flags(dq_storage);
			if (unlikely((status & QBMAN_DQ_STAT_VALIDFRAME) == 0))
				continue;
		}
		fd[num_rx] = RTE_PTR_UNQUAL(qbman_result_DQ_fd(dq_storage));

		dq_storage++;
		num_rx++;
	} while (pending);

	while (num_tx < num_rx) {
		num_tx += qbman_swp_enqueue_multiple_fd(swp, &eqdesc,
				&fd[num_tx], 0, num_rx - num_tx);
	}

	if (check_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index)) {
		while (!qbman_check_command_complete(
		       get_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index)))
			;
		clear_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index);
	}
	/* issue a volatile dequeue command for next pull */
	while (1) {
		if (qbman_swp_pull(swp, &pulldesc)) {
			DPAA2_PMD_DP_DEBUG("VDQ command is not issued."
					  "QBMAN is busy (2)");
			continue;
		}
		break;
	}
	q_storage->active_dqs = dq_storage1;
	q_storage->active_dpio_id = DPAA2_PER_LCORE_ETHRX_DPIO->index;
	set_swp_active_dqs(DPAA2_PER_LCORE_ETHRX_DPIO->index, dq_storage1);

	dpaa2_q->rx_pkts += num_rx;
	dpaa2_q->tx_pkts += num_tx;

	return 0;
}
