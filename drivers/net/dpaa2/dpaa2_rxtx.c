/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright (c) 2016 Freescale Semiconductor, Inc. All rights reserved.
 *   Copyright 2016-2024,2026 NXP
 *
 */

#include <time.h>
#include <net/if.h>
#include <inttypes.h>
#include <sys/types.h>

#include <eal_export.h>
#include <rte_mbuf.h>
#include <ethdev_driver.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>
#include <rte_pause.h>
#include <rte_cycles.h>
#include <rte_io.h>
#include <rte_string_fns.h>
#include <dev_driver.h>

#include <bus_fslmc_driver.h>
#include <fslmc_vfio.h>
#include <dpaa2_hw_pvt.h>
#include <dpaa2_hw_dpio.h>
#include <dpaa2_hw_mempool.h>
#include <dpaax_ptp.h>

#include "dpaa2_pmd_logs.h"
#include "dpaa2_ethdev.h"
#include "base/dpaa2_hw_dpni_annot.h"
#include "dpaa2_parser_decode.h"

#define DPAA2_TX_FD_FAEAD_OFFSET \
	(DPAA2_FD_PTA_SIZE + DPAA2_FD_HW_ANNOT_FAEAD_OFFSET)

#define DPAA2_DYN_TX_FD_MIN_HEADROOM \
	(DPAA2_TX_FD_FAEAD_OFFSET + sizeof(struct dpaa2_faead))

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

typedef void (*dpaa2_dev_rx_cb)(struct dpaa2_queue *rxq,
	const struct qbman_fd *fd, struct qbman_fd *out_fd, struct rte_mbuf **mbuf);
typedef void (*dpaa2_dev_dq_prefetch)(const struct qbman_result *dq);

static void
dpaa2_dev_eqresp_log_error(const char *ring_name, int ret)
{
	DPAA2_PMD_ERR(DPAA2_EQRESP_ENQUEUE_ERR_FMT, ring_name, ret);
}

static __rte_always_inline bool
dpaa2_dev_rx_dedicated_ready(struct dpaa2_queue *rxq)
{
	if (unlikely(rte_eal_process_type() != RTE_PROC_PRIMARY)) {
		DPAA2_PMD_ERR("rxq flow %u: dedicated DPIO requires the primary process",
			rxq->flow_id);
		return false;
	}
	if (unlikely((rxq->napi.lcore != rte_lcore_id() || !rxq->napi.stash_bound) &&
		dpaa2_dev_rx_queue_bind(rxq)))
		return false;
	return true;
}

static __rte_always_inline struct dpaa2_dpio_dev *
dpaa2_dev_rxtx_dpio(struct dpaa2_queue *rxq, bool ethrx)
{
	if (rxq && rxq->napi.dpio) {
		if (unlikely(!dpaa2_dev_rx_dedicated_ready(rxq)))
			return NULL;
		return rxq->napi.dpio;
	}
	if (ethrx) {
		if (unlikely(!DPAA2_PER_LCORE_ETHRX_DPIO)) {
			if (dpaa2_affine_qbman_ethrx_swp()) {
				DPAA2_PMD_ERR("Failure in affining ethrx portal");
				return NULL;
			}
		}
		return DPAA2_PER_LCORE_ETHRX_DPIO;
	}
	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		if (dpaa2_affine_qbman_swp()) {
			DPAA2_PMD_ERR("Failure in affining portal");
			return NULL;
		}
	}
	return DPAA2_PER_LCORE_DPIO;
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

#define DPAA2_MBUF_TO_CONF_CONTIG_FD(_mbuf, _fd) do { \
	const struct rte_mbuf *conf_pkt = (_mbuf); \
	struct qbman_fd *conf_desc = (_fd); \
	\
	DPAA2_MBUF_TO_CONTIG_FD(conf_pkt, conf_desc, MAX_BPID); \
	DPAA2_SET_FD_IVP(conf_desc); \
	DPAA2_SET_FD_FLC(conf_desc, conf_pkt); \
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
			m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_PTP;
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
			m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_PTP;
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

static __rte_always_inline void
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

static __rte_always_inline void
dpaa2_dev_rx_read_timestamp(struct dpaa2_dev_priv *priv,
	struct rte_mbuf *m, const struct dpaa2_annot_hdr *annotation)
{
	struct dpaa2_dev_tm_sync *tm_sync = &priv->tm_sync;
	rte_mbuf_timestamp_t *ts;

	if (!tm_sync->rx_tm_en)
		return;

	ts = RTE_MBUF_DYNFIELD(m, tm_sync->rx_ts_offset, void *);
	*ts = annotation->word2;
	m->ol_flags |= tm_sync->rx_ts_flag;
	if (BIT_ISSET_AT_POS(annotation->word1, DPAA2_ETH_FAS_PTP)) {
		m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_PTP;
		m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_TMST;
		rte_spinlock_lock(&tm_sync->rx_timestamp_lock);
		tm_sync->rx_timestamp = *ts;
		tm_sync->rx_timestamp_valid = true;
		rte_spinlock_unlock(&tm_sync->rx_timestamp_lock);
	}
	dpaa2_timestamp_debug(tm_sync, __func__, *ts);
}

static __rte_always_inline void __rte_hot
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

	if ((default_parsed ||
		frc_u.u16 == DPAA2_PKT_TYPE_IPV4_EXT ||
		frc_u.u16 == DPAA2_PKT_TYPE_IPV6_EXT) &&
		BIT_ISSET_AT_POS(annotation->word1, DPAA2_ETH_FAS_PTP))
		m->ol_flags |= RTE_MBUF_F_RX_IEEE1588_PTP;

	DPAA2_PMD_DP_DEBUG("HW frc = 0x%x packet type = 0x%x ol_flags = 0x%" PRIx64,
		frc_u.u16, m->packet_type, m->ol_flags);
}

static uint32_t
dpaa2_dev_rx_parse_slow(struct rte_mbuf *mbuf,
			struct dpaa2_annot_hdr *annotation, bool sp)
{
	uint32_t pkt_type = RTE_PTYPE_UNKNOWN;

	DPAA2_PMD_DP_DEBUG("(slow parse)annotation(3)=0x%" PRIx64 "\t"
			"(4)=0x%" PRIx64 "\t",
			annotation->word3, annotation->word4);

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

static uint32_t
dpaa2_dev_rx_parse(const struct dpaa2_dev_priv *priv,
	struct rte_mbuf *mbuf, void *hw_annot_addr)
{
	struct dpaa2_annot_hdr *annotation = hw_annot_addr;

	DPAA2_PMD_DP_DEBUG("(fast parse) Annotation = 0x%" PRIx64 "\t",
		annotation->word4);

	dpaa2_dev_rx_parse_checksum(mbuf, annotation);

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

static __rte_noinline struct rte_mbuf *
dpaa2_dev_rx_build_sg_chain(const struct qbman_fd *fd, uint8_t *v_addr, bool is_vlan)
{
	struct qbman_sge *sgt, *sge;
	struct rte_mbuf *mbuf, *cur_seg, *next_seg;
	uint16_t i = 1;
	uint8_t *sg_addr;

	sgt = (void *)(v_addr + DPAA2_GET_FD_OFFSET(fd));
	sge = sgt;

	rte_prefetch0(sgt);
	sg_addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FLE_ADDR(sge));
	if (unlikely(is_vlan))
		rte_prefetch0(sg_addr + DPAA2_GET_FLE_OFFSET(sge));
	mbuf = DPAA2_INLINE_MBUF_FROM_BUF(sg_addr,
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size);
	mbuf->buf_addr = sg_addr;
	mbuf->data_off = DPAA2_GET_FLE_OFFSET(sge);
	mbuf->data_len = sge->length & 0x1FFFF;
	mbuf->nb_segs = 1;
	mbuf->next = NULL;
	cur_seg = mbuf;
	while (!DPAA2_SG_IS_FINAL(sge) && i < DPAA2_MAX_SGS) {
		sge = &sgt[i++];
		sg_addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FLE_ADDR(sge));
		next_seg = DPAA2_INLINE_MBUF_FROM_BUF(sg_addr,
			rte_dpaa2_bpid_info[DPAA2_GET_FLE_BPID(sge)].meta_data_size);
		next_seg->buf_addr = sg_addr;
		next_seg->data_off = DPAA2_GET_FLE_OFFSET(sge);
		next_seg->data_len = sge->length & 0x1FFFF;
		mbuf->nb_segs++;
		rte_mbuf_refcnt_set(next_seg, 1);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
		rte_mempool_check_cookies(rte_mempool_from_obj((void *)next_seg),
			(void **)&next_seg, 1, 1);
#endif
		cur_seg->next = next_seg;
		next_seg->next = NULL;
		cur_seg = next_seg;
	}

	return mbuf;
}

static __rte_always_inline struct rte_mbuf *__rte_hot
dpaa2_dev_fd_to_mbuf(struct dpaa2_dev_priv *priv,
	const struct qbman_fd *fd)
{
	uint8_t *v_addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	void *hw_annot_addr = v_addr + DPAA2_FD_PTA_SIZE;
	struct rte_mbuf *mbuf = DPAA2_INLINE_MBUF_FROM_BUF(v_addr,
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size);
	struct rte_mbuf *sg_table = NULL;
	bool is_vlan = false;

	if (unlikely(priv->svr_family == SVR_LX2160A &&
		(DPAA2_GET_FD_FRC_PARSE_SUM(fd) & DPAA2_PKT_TYPE_VLAN))) {
		rte_prefetch0(hw_annot_addr);
		is_vlan = true;
		if (DPAA2_FD_GET_FORMAT(fd) != qbman_fd_sg)
			rte_prefetch0(v_addr + DPAA2_GET_FD_OFFSET(fd));
	}

	if (unlikely(DPAA2_FD_GET_FORMAT(fd) == qbman_fd_sg)) {
		sg_table = mbuf;
		mbuf = dpaa2_dev_rx_build_sg_chain(fd, v_addr, is_vlan);
	} else {
		mbuf->buf_addr = v_addr;
		mbuf->data_off = DPAA2_GET_FD_OFFSET(fd);
		mbuf->data_len = DPAA2_GET_FD_LEN(fd);
		mbuf->nb_segs = 1;
		mbuf->next = NULL;
	}

	mbuf->ol_flags = 0;
	mbuf->pkt_len = DPAA2_GET_FD_LEN(fd);
	mbuf->port = priv->port_id;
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

	dpaa2_dev_rx_mbuf_flc_offload(mbuf, fd, !!(priv->flags & DPAA2_RX_RSS_HASH_FLAG));
	dpaa2_dev_rx_read_timestamp(priv, mbuf, hw_annot_addr);

	/* The SG table buffer holds the annotation used above. */
	if (unlikely(sg_table)) {
		rte_mbuf_refcnt_set(sg_table, 1);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
		rte_mempool_check_cookies(rte_mempool_from_obj((void *)sg_table),
			(void **)&sg_table, 1, 1);
#endif
		rte_pktmbuf_free_seg(sg_table);
	}

	DPAA2_PMD_DP_DEBUG("to mbuf - mbuf =%p, mbuf->buf_addr =%p, off = %d,"
		"fd_off=%d fd =%" PRIx64 ", meta = %d  bpid =%d, len=%d",
		mbuf, mbuf->buf_addr, mbuf->data_off,
		DPAA2_GET_FD_OFFSET(fd), DPAA2_GET_FD_ADDR(fd),
		rte_dpaa2_bpid_info[DPAA2_GET_FD_BPID(fd)].meta_data_size,
		DPAA2_GET_FD_BPID(fd), DPAA2_GET_FD_LEN(fd));

	return mbuf;
}

static __rte_always_inline void
dpaa2_dev_rx_mbuf_cb(struct dpaa2_queue *rxq, const struct qbman_fd *fd,
	struct qbman_fd *out_fd __rte_unused, struct rte_mbuf **mbuf)
{
	*mbuf = dpaa2_dev_fd_to_mbuf(rxq->eth_data->dev_private, fd);
}

static __rte_always_inline void
dpaa2_dev_rx_mbuf_slow_cb(struct dpaa2_queue *rxq, const struct qbman_fd *fd,
	struct qbman_fd *out_fd, struct rte_mbuf **mbuf)
{
	struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;

	dpaa2_dev_rx_print_parser_result(priv, fd);
	dpaa2_dev_rx_mbuf_cb(rxq, fd, out_fd, mbuf);
	dpaa2_dev_rx_print_mbuf_result(priv, *mbuf, rxq);
}

static __rte_always_inline bool
dpaa2_dev_rx_needs_slow_cb(const struct dpaa2_dev_priv *priv)
{
	if (priv->tm_sync.rx_tm_en)
		return true;
	return !!(priv->flags & DPAA2_RX_PRINT_PSR_RESULT_FLAG);
}

static __rte_always_inline bool
dpaa2_dev_rx_check_active_dq(struct qbman_result *dq,
	struct dpaa2_dpio_dev *dpio, bool clear_active)
{
	if (!dq || !qbman_check_command_complete(dq))
		return false;
	if (clear_active && dq == get_swp_active_dqs(dpio))
		clear_swp_active_dqs(dpio);
	return true;
}

static __rte_always_inline void
dpaa2_dev_rx_wait_active_dq_fast(struct qbman_result *dq,
	struct dpaa2_dpio_dev *dpio, bool clear_active)
{
	if (!dq)
		return;
	while (!dpaa2_dev_rx_check_active_dq(dq, dpio, clear_active))
		rte_pause();
}

struct qbman_result *
dpaa2_dev_rx_wait_active_dq(struct queue_storage_info_t *q_storage,
	struct qbman_result *dq, struct dpaa2_dpio_dev *dpio, bool clear_active)
{
	if (!dq && q_storage)
		dq = q_storage->active_dqs;
	if (!dpio && q_storage)
		dpio = q_storage->active_dpio;
	if (!dq)
		return NULL;

	dpaa2_dev_rx_wait_active_dq_fast(dq, dpio, clear_active);

	return dq;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dev_rx_fd_to_mbuf)
struct rte_mbuf *
dpaa2_dev_rx_fd_to_mbuf(struct dpaa2_queue *rxq, const struct qbman_fd *fd)
{
	struct rte_mbuf *m;

	dpaa2_dev_rx_mbuf_slow_cb(rxq, fd, NULL, &m);
	rxq->rx_pkts++;
	return m;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dev_rx_active_dq_storage)
void
dpaa2_dev_rx_active_dq_storage(struct queue_storage_info_t *q_storage,
	struct dpaa2_dpio_dev *dpio, uint32_t id, uint8_t pull_size,
	bool by_channel, enum qbman_pull_type_e dct)
{
	struct qbman_result *dq_storage;
	struct qbman_pull_desc pulldesc;
	struct qbman_swp *swp = dpio->sw_portal;
	int ret;

	q_storage->toggle = 0;
	dq_storage = q_storage->dq_storage[q_storage->toggle];
	q_storage->last_num_pkts = pull_size;
	dpaa2_dev_qbman_pull(&pulldesc, id, pull_size, dq_storage,
		q_storage->iova_dq_storage[q_storage->toggle], by_channel, dct);
	dpaa2_dev_rx_wait_active_dq_fast(get_swp_active_dqs(dpio), dpio, true);
	while ((ret = qbman_swp_pull(swp, &pulldesc))) {
		DPAA2_PMD_DP_DEBUG("Failed(%d) to pull", ret);
		rte_pause();
	}
	q_storage->active_dqs = dq_storage;
	q_storage->active_dpio = dpio;
	set_swp_active_dqs(dpio, dq_storage);
}

static __rte_always_inline bool
dpaa2_dev_tx_headroom_private(const struct rte_mbuf *mbuf)
{
	return RTE_MBUF_DIRECT(mbuf) && rte_mbuf_refcnt_read(mbuf) == 1;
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

static __rte_always_inline void
dpaa2_dev_prefetch_next_psr(const struct qbman_result *dq)
{
	dpaa2_annotation_prefetch(qbman_result_DQ_fd(dq + 1));
}

static __rte_always_inline void
dpaa2_dev_prefetch_next_psr_dummy(const struct qbman_result *dq __rte_unused)
{
}

static __rte_always_inline uint16_t
dpaa2_dev_rx_common(struct dpaa2_queue *dpaa2_q, struct qbman_fd *fds,
	struct queue_storage_info_t *q_storage, struct rte_mbuf **bufs,
	uint16_t nb_pkts, dpaa2_dev_rx_cb rx_cb, dpaa2_dev_dq_prefetch dq_prefetch)
{
	/* Function receive frames for a given device and VQ */
	struct qbman_result *dq_storage;
	uint32_t id;
	uint16_t num_rx = 0, next_pull = nb_pkts, num_pulled;
	uint8_t max_pull_size, pull_size, pending, status;
	struct dpaa2_dpio_dev *dpio;
	struct qbman_swp *swp;
	const struct qbman_fd *fd;
	struct qbman_pull_desc pulldesc;
	bool by_channel = !!dpaa2_q->napi.dpcon;

	if (unlikely(!nb_pkts))
		return 0;

	dpio = dpaa2_dev_rxtx_dpio(dpaa2_q, false);
	if (unlikely(!dpio))
		return 0;
	swp = dpio->sw_portal;
	max_pull_size = dpio->max_pull_size;

	id = by_channel ? dpaa2_q->napi.dpcon->qbman_ch_id : dpaa2_q->fqid;

	do {
		dq_storage = q_storage->dq_storage[0];
		pull_size = RTE_MIN(next_pull, max_pull_size);
		dpaa2_dev_qbman_pull(&pulldesc, id, pull_size, dq_storage,
			q_storage->iova_dq_storage[0], by_channel, qbman_pull_type_active);
		next_pull -= pull_size;

		while (1) {
			if (qbman_swp_pull(swp, &pulldesc)) {
				DPAA2_PMD_DP_DEBUG("VDQ command is not issued.QBMAN is busy");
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
				if (unlikely(!(status & QBMAN_DQ_STAT_VALIDFRAME)))
					continue;
			}

			fd = qbman_result_DQ_fd(dq_storage);
			dq_prefetch(dq_storage);
			rx_cb(dpaa2_q, fd, fds ? &fds[num_rx] : NULL,
				bufs ? &bufs[num_rx] : NULL);

			dq_storage++;
			num_rx++;
			num_pulled++;
		} while (pending);
	/* Last VDQ provided all packets and more packets are requested */
	} while (next_pull && num_pulled == max_pull_size);

	return num_rx;
}

static void
dpaa2_dev_err_rx_cb(struct dpaa2_queue *dpaa2_q, const struct qbman_fd *fd,
	struct qbman_fd *out_fd __rte_unused, struct rte_mbuf **out_mbuf)
{
	struct dpaa2_dev_priv *priv = dpaa2_q->eth_data->dev_private;
	void *v_addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	void *hw_annot_addr = (char *)v_addr + DPAA2_FD_PTA_SIZE;
	struct dpaa2_fas *fas = hw_annot_addr;
	uint32_t fas_status = fas->status, i;
	struct rte_mbuf *mbuf, *seg;
	char title[32];

	if (priv->flags & DPAA2_RX_PRINT_PSR_RESULT_FLAG)
		dpaa2_dev_rx_print_parser_result(priv, fd);
	else
		dpaa2_print_parse_result(hw_annot_addr, priv->sp_protocol);

	mbuf = dpaa2_dev_fd_to_mbuf(priv, fd);
	*out_mbuf = mbuf;
	dpaa2_dev_rx_print_mbuf_result(priv, mbuf, dpaa2_q);

	DPAA2_PMD_ERR("Err pkt on port[%d]:", priv->port_id);
	DPAA2_PMD_ERR("FD offset: %d, FD err: %x, FAS status: %x",
		DPAA2_GET_FD_OFFSET(fd), DPAA2_GET_FD_ERR(fd), fas_status);

	__rte_mbuf_sanity_check(mbuf, 1);
	if (mbuf->nb_segs > 1) {
		seg = mbuf;
		i = 0;
		while (seg) {
			snprintf(title, sizeof(title), "Payload seg[%d]", i);
			dpaa2_dump_hex_print(stderr, title,
				rte_pktmbuf_mtod(seg, const uint8_t *), seg->data_len);
			seg = seg->next;
			i++;
		}
	} else {
		dpaa2_dump_hex_print(stderr, "Payload",
			rte_pktmbuf_mtod(mbuf, const uint8_t *), mbuf->data_len);
	}
}

static void
dpaa2_dev_rx_err_pkts_dump(struct dpaa2_queue *err_rxq)
{
	struct rte_mbuf *mbufs[DPAA2_MAX_PULL_SIZE];
	uint16_t num_rx;
	struct dpaa2_dpio_dev *dpio;

	dpio = dpaa2_dev_rxtx_dpio(NULL, false);
	if (unlikely(!dpio)) {
		DPAA2_PMD_ERR("Failed to allocate IO portal, tid: %d", rte_gettid());
		return;
	}
	num_rx = dpaa2_dev_rx_common(err_rxq, NULL, err_rxq->q_storage[rte_lcore_id()],
		mbufs, dpio->max_pull_size,
		dpaa2_dev_err_rx_cb, dpaa2_dev_prefetch_next_psr_dummy);
	err_rxq->err_pkts += num_rx;
	rte_pktmbuf_free_bulk(mbufs, num_rx);
}

static __rte_always_inline uint16_t
dpaa2_dev_rx_consume_storage(struct dpaa2_queue *rxq,
	struct queue_storage_info_t *storage, struct qbman_fd *fds,
	struct rte_mbuf **bufs, uint16_t limit, bool bounded, dpaa2_dev_rx_cb rx_cb,
	dpaa2_dev_dq_prefetch dq_prefetch)
{
	struct qbman_result *dq = storage->active_dqs;
	const struct qbman_fd *fd;
	uint16_t num_rx = 0;
	bool pending = true;

	if (!dq || !limit)
		return 0;
	dpaa2_dev_rx_wait_active_dq_fast(dq, storage->active_dpio, true);
	do {
		while (!qbman_check_new_result(dq))
			;
		rte_prefetch0(dq + 2);
		if (qbman_result_DQ_is_pull_complete(dq)) {
			pending = false;
			if (unlikely(!(qbman_result_DQ_flags(dq) & QBMAN_DQ_STAT_VALIDFRAME)))
				continue;
		}
		fd = qbman_result_DQ_fd(dq);
		dq_prefetch(dq);
		rx_cb(rxq, fd, fds ? &fds[num_rx] : NULL,
			bufs ? &bufs[num_rx] : NULL);
		dq++;
		num_rx++;
		if (bounded && pending && num_rx == limit) {
			storage->active_dqs = dq;
			return num_rx;
		}
	} while (pending);
	/* Per-lcore mode replaces these pointers after issuing the next pull. */
	if (bounded) {
		storage->active_dqs = NULL;
		storage->active_dpio = NULL;
	}
	return num_rx;
}

static __rte_cold __rte_noinline uint16_t
dpaa2_dev_rx_consume_pending(struct dpaa2_queue *rxq, struct qbman_fd *fds,
	struct rte_mbuf **bufs, uint16_t nb_pkts, dpaa2_dev_rx_cb rx_cb,
	dpaa2_dev_dq_prefetch dq_prefetch)
{
	struct queue_storage_info_t *storage;
	uint16_t num_rx = 0;
	ssize_t lcore;

	RTE_BITSET_FOREACH_SET(lcore, rxq->napi.pending_lcores, RTE_MAX_LCORE) {
		storage = rxq->q_storage[lcore];
		if (storage && storage->active_dqs)
			num_rx += dpaa2_dev_rx_consume_storage(rxq, storage,
				fds ? &fds[num_rx] : NULL, bufs ? &bufs[num_rx] : NULL,
				nb_pkts - num_rx, true, rx_cb, dq_prefetch);
		if (!storage || !storage->active_dqs)
			dpaa2_napi_pending_clear(&rxq->napi, lcore);
		if (num_rx == nb_pkts)
			break;
	}
	dpaa2_napi_pending_update(&rxq->napi);
	return num_rx;
}

int
dpaa2_dev_rx_queue_drain(struct dpaa2_queue *rxq)
{
	uint32_t lcore;
	struct queue_storage_info_t *storage;
	struct qbman_result *dq;
	bool complete;

	for (lcore = 0; lcore < RTE_MAX_LCORE; lcore++) {
		storage = rxq->q_storage[lcore];
		if (!storage || !storage->active_dqs)
			continue;
		dq = storage->active_dqs;
		if (!dpaa2_dev_rx_check_active_dq(dq, storage->active_dpio, true))
			return -EAGAIN;
		do {
			if (!qbman_check_new_result(dq)) {
				storage->active_dqs = dq;
				return -EAGAIN;
			}
			complete = qbman_result_DQ_is_pull_complete(dq);
			if (!complete || (qbman_result_DQ_flags(dq) & QBMAN_DQ_STAT_VALIDFRAME)) {
				rte_pktmbuf_free(dpaa2_dev_fd_to_mbuf(rxq->eth_data->dev_private,
					qbman_result_DQ_fd(dq)));
			}
			dq++;
		} while (!complete);
		storage->active_dqs = NULL;
		storage->active_dpio = NULL;
	}
	dpaa2_napi_pending_reset(&rxq->napi);
	dpaa2_napi_lcore_set(&rxq->napi, LCORE_ID_ANY);
	return 0;
}

/* The per-lcore prefetch path assumes the same nb_pkts across calls per queue.
 * It returns the packets requested in the previous call without honoring the
 * current nb_pkts or bufs space.
 */
static __rte_always_inline uint16_t
dpaa2_dev_prefetch_rx_common(struct dpaa2_queue *dpaa2_q, struct qbman_fd *fds,
	struct rte_mbuf **bufs, uint16_t nb_pkts, dpaa2_dev_rx_cb rx_cb,
	dpaa2_dev_dq_prefetch dq_prefetch)
{
	/* Function receive frames for a given device and VQ*/
	struct qbman_result *dq_storage, *dq_storage1 = NULL;
	uint16_t num_rx = 0;
	uint8_t pull_size;
	uint32_t id;
	struct qbman_swp *swp;
	struct dpaa2_dpio_dev *dpio;
	struct qbman_pull_desc pulldesc;
	struct queue_storage_info_t *q_storage;
	bool by_channel = !!dpaa2_q->napi.dpcon;
	bool dedicated = by_channel && !!dpaa2_q->napi.dpio;

	if (unlikely(!nb_pkts))
		return 0;

	dpio = dpaa2_dev_rxtx_dpio(dedicated ? dpaa2_q : NULL, true);
	if (unlikely(!dpio))
		return 0;

	if (unlikely(dedicated && dpaa2_q->napi.pending)) {
		num_rx = dpaa2_dev_rx_consume_pending(dpaa2_q, fds, bufs, nb_pkts,
			rx_cb, dq_prefetch);
		if (num_rx == nb_pkts)
			return num_rx;
	}

	q_storage = dpaa2_q->q_storage[rte_lcore_id()];
	swp = dpio->sw_portal;
	id = by_channel ? dpaa2_q->napi.dpcon->qbman_ch_id : dpaa2_q->fqid;
	pull_size = RTE_MIN(nb_pkts, dpio->max_pull_size);
	if (unlikely(!q_storage->active_dqs)) {
		dpaa2_dev_rx_active_dq_storage(q_storage, dpio,
			id, dedicated ? RTE_MIN(nb_pkts - num_rx, pull_size) : pull_size,
			by_channel, qbman_pull_type_active);
	}

	dq_storage = q_storage->active_dqs;
	if (dedicated) {
		num_rx += dpaa2_dev_rx_consume_storage(dpaa2_q, q_storage,
			fds ? &fds[num_rx] : NULL, bufs ? &bufs[num_rx] : NULL,
			nb_pkts - num_rx, true, rx_cb, dq_prefetch);
		if (q_storage->active_dqs)
			return num_rx;
	} else {
		rte_prefetch0((void *)(size_t)(dq_storage));
		rte_prefetch0((void *)(size_t)(dq_storage + 1));
	}

	/* Prepare next pull descriptor. This will give space for the
	 * prefetching done on DQRR entries
	 */
	q_storage->toggle ^= 1;
	dq_storage1 = q_storage->dq_storage[q_storage->toggle];
	dpaa2_dev_qbman_pull(&pulldesc, id, pull_size, dq_storage1,
		q_storage->iova_dq_storage[q_storage->toggle],
		by_channel, qbman_pull_type_active);

	if (!dedicated) {
		num_rx += dpaa2_dev_rx_consume_storage(dpaa2_q, q_storage,
			fds, bufs, nb_pkts, false, rx_cb, dq_prefetch);
	}

	dpaa2_dev_rx_wait_active_dq_fast(get_swp_active_dqs(dpio), dpio, true);
	/* issue a volatile dequeue command for next pull */
	while (1) {
		if (qbman_swp_pull(swp, &pulldesc)) {
			if (dedicated)
				rte_pause();
			else
				DPAA2_PMD_DP_DEBUG("QBMAN is busy (2)");
			continue;
		}
		break;
	}
	q_storage->active_dqs = dq_storage1;
	q_storage->active_dpio = dpio;
	set_swp_active_dqs(dpio, dq_storage1);

	return num_rx;
}

static void
dpaa2_dev_rx_fd_cb(struct dpaa2_queue *dpaa2_q __rte_unused,
	const struct qbman_fd *fd, struct qbman_fd *out_fd,
	struct rte_mbuf **mbuf __rte_unused)
{
	*out_fd = *fd;
}

uint16_t __rte_hot
dpaa2_dev_prefetch_rx(void *queue, struct rte_mbuf **bufs,
	uint16_t nb_pkts)
{
	struct dpaa2_queue *dpaa2_q = queue;
	struct dpaa2_dev_priv *priv = dpaa2_q->eth_data->dev_private;
	dpaa2_dev_dq_prefetch dq_prefetch;
	dpaa2_dev_rx_cb rx_cb;
	uint16_t num_rx;

	if (unlikely(!nb_pkts))
		return 0;

	if (unlikely(!rte_dpaa2_bpid_info &&
		rte_eal_process_type() == RTE_PROC_SECONDARY))
		rte_dpaa2_bpid_info = dpaa2_q->bp_array;
	if (unlikely(priv->flags & DPAA2_RX_ERROR_QUEUE_FLAG))
		dpaa2_dev_rx_err_pkts_dump(priv->rx_err_vq);

	/*
	 * Keep both callbacks constant on the LX2160A fast path to allow
	 * inlining of mbuf conversion and elimination of the no-op prefetch.
	 * Merging this call with the fallback can leave per-packet indirect calls.
	 */
	if (likely(priv->svr_family == SVR_LX2160A &&
		!dpaa2_dev_rx_needs_slow_cb(priv))) {
		num_rx = dpaa2_dev_prefetch_rx_common(dpaa2_q, NULL, bufs, nb_pkts,
			dpaa2_dev_rx_mbuf_cb, dpaa2_dev_prefetch_next_psr_dummy);
	} else {
		if (dpaa2_dev_rx_needs_slow_cb(priv))
			rx_cb = dpaa2_dev_rx_mbuf_slow_cb;
		else
			rx_cb = dpaa2_dev_rx_mbuf_cb;
		if (priv->svr_family == SVR_LX2160A)
			dq_prefetch = dpaa2_dev_prefetch_next_psr_dummy;
		else
			dq_prefetch = dpaa2_dev_prefetch_next_psr;
		num_rx = dpaa2_dev_prefetch_rx_common(dpaa2_q, NULL, bufs, nb_pkts,
			rx_cb, dq_prefetch);
	}

	dpaa2_q->rx_pkts += num_rx;
	return num_rx;
}

void __rte_hot
dpaa2_dev_process_parallel_event(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev)
{
	const struct qbman_fd *fd = qbman_result_DQ_fd(dq);
	struct dpaa2_event_ctx *ev_ctx = ctx;
	struct dpaa2_queue *rxq = container_of(ev_ctx, struct dpaa2_queue, event_ctx);
	struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;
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
	struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;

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
	struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;
	struct qbman_swp *swp = dpio_dev->sw_portal;

	if (priv->svr_family != SVR_LX2160A)
		dpaa2_annotation_prefetch(fd);

	dpaa2_event_header_set_from_ctx(ev_ctx, ev, RTE_EVENT_TYPE_ETHDEV);

	dpaa2_dev_rx_print_parser_result(priv, fd);
	ev->mbuf = dpaa2_dev_fd_to_mbuf(priv, fd);
	dpaa2_dev_rx_print_mbuf_result(priv, ev->mbuf, rxq);

	dpaa2_dq_order_save(dq, ev->mbuf, priv->en_loose_ordered ?
		DPAA2_QUEUE_LOOSE_ORP_ORDER : DPAA2_QUEUE_STRICT_ORP_ORDER);

	qbman_swp_dqrr_consume(swp, dq);
}

uint16_t
dpaa2_dev_rx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	struct dpaa2_queue *rxq = queue;
	struct dpaa2_dev_priv *priv = rxq->eth_data->dev_private;
	dpaa2_dev_dq_prefetch dq_prefetch;
	dpaa2_dev_rx_cb rx_cb;
	uint16_t num_rx;

	if (unlikely(!nb_pkts))
		return 0;

	if (unlikely(dpaa2_dev_rx_needs_slow_cb(priv)))
		rx_cb = dpaa2_dev_rx_mbuf_slow_cb;
	else
		rx_cb = dpaa2_dev_rx_mbuf_cb;
	if (likely(priv->svr_family == SVR_LX2160A))
		dq_prefetch = dpaa2_dev_prefetch_next_psr_dummy;
	else
		dq_prefetch = dpaa2_dev_prefetch_next_psr;

	if (unlikely(!rte_dpaa2_bpid_info &&
		rte_eal_process_type() == RTE_PROC_SECONDARY))
		rte_dpaa2_bpid_info = rxq->bp_array;
	if (unlikely(priv->flags & DPAA2_RX_ERROR_QUEUE_FLAG))
		dpaa2_dev_rx_err_pkts_dump(priv->rx_err_vq);

	num_rx = dpaa2_dev_rx_common(rxq, NULL, rxq->q_storage[0], bufs,
		nb_pkts, rx_cb, dq_prefetch);
	rxq->rx_pkts += num_rx;
	return num_rx;
}

static __rte_always_inline struct rte_mbuf *
dpaa2_dev_tx_conf_buf(const struct qbman_fd *fd,
	struct rte_mbuf *mbuf, const struct dpaa2_dev_priv *priv)
{
	void *addr;
	size_t metadata_size;

	if (DPAA2_FD_GET_FORMAT(fd) != qbman_fd_sg ||
		DPAA2_GET_FD_ADDR(fd) == DPAA2_MBUF_VADDR_TO_IOVA(mbuf))
		return mbuf;
	addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	if (!addr || !priv->tx_sg_pool) {
		DPAA2_PMD_ERR("Missing Tx S/G table or its pool");
		return NULL;
	}
	metadata_size = sizeof(struct rte_mbuf) + rte_pktmbuf_priv_size(priv->tx_sg_pool);
	return DPAA2_INLINE_MBUF_FROM_BUF(addr, metadata_size);
}

static int
dpaa2_dev_tx_conf_free_sgt(const struct qbman_fd *fd,
	struct rte_mbuf *mbuf, const struct dpaa2_dev_priv *priv)
{
	struct rte_mbuf *sg_mbuf = dpaa2_dev_tx_conf_buf(fd, mbuf, priv);

	if (!sg_mbuf)
		return -EINVAL;
	if (sg_mbuf != mbuf)
		rte_pktmbuf_free_seg(sg_mbuf);
	return 0;
}

static int
dpaa2_dev_free_tx_fd(const struct qbman_fd *fd, const struct dpaa2_dev_priv *priv)
{
	struct rte_mbuf *mbufs[DPAA2_MAX_SGS + 1], *m;
	const struct qbman_sge *sgt;
	void *fd_addr, *addr;
	uint64_t flc = DPAA2_GET_FD_FLC(fd);
	uint32_t format = DPAA2_FD_GET_FORMAT(fd);
	uint16_t bpid, count = 0, i, j;
	bool final = false;
	int ret;

	if (format != qbman_fd_single && format != qbman_fd_sg) {
		DPAA2_PMD_ERR("Unsupported Tx FD format: %u", format);
		return -ENOTSUP;
	}
	if (DPAA2_GET_FD_IVP(fd) && flc) {
		m = (void *)(uintptr_t)flc;
		ret = dpaa2_dev_tx_conf_free_sgt(fd, m, priv);
		if (ret)
			return ret;
		rte_pktmbuf_free(m);
		return 0;
	}
	fd_addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	if (!fd_addr) {
		DPAA2_PMD_ERR("Invalid Tx FD buffer address");
		return -EINVAL;
	}
	if (format == qbman_fd_sg) {
		sgt = (const void *)((const char *)fd_addr + DPAA2_GET_FD_OFFSET(fd));
		for (i = 0; i < DPAA2_MAX_SGS && !final; i++) {
			final = DPAA2_SG_IS_FINAL(&sgt[i]);
			if (DPAA2_GET_SG_IVP(&sgt[i]))
				continue;
			bpid = DPAA2_GET_FLE_BPID(&sgt[i]);
			if (bpid >= MAX_BPID) {
				DPAA2_PMD_ERR("Invalid Tx SGE BPID: %u", bpid);
				return -EINVAL;
			}
			addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FLE_ADDR(&sgt[i]));
			if (!addr) {
				DPAA2_PMD_ERR("Invalid Tx SGE buffer address");
				return -EINVAL;
			}
			if (addr == fd_addr)
				continue;
			m = DPAA2_INLINE_MBUF_FROM_BUF(addr,
				rte_dpaa2_bpid_info[bpid].meta_data_size);
			for (j = 0; j < count; j++) {
				if (mbufs[j] == m) {
					DPAA2_PMD_ERR("Duplicate buffer in Tx SGT");
					return -EINVAL;
				}
			}
			mbufs[count++] = m;
		}
		if (!final) {
			DPAA2_PMD_ERR("Tx SGT has no final entry");
			return -EINVAL;
		}
	}
	if (!DPAA2_GET_FD_IVP(fd)) {
		bpid = DPAA2_GET_FD_BPID(fd);
		if (bpid >= MAX_BPID) {
			DPAA2_PMD_ERR("Invalid Tx FD BPID: %u", bpid);
			return -EINVAL;
		}
		mbufs[count++] = DPAA2_INLINE_MBUF_FROM_BUF(fd_addr,
			rte_dpaa2_bpid_info[bpid].meta_data_size);
	}
	for (i = 0; i < count; i++) {
		mbufs[i]->ol_flags = 0;
		rte_mbuf_refcnt_set(mbufs[i], 1);
		mbufs[i]->next = NULL;
		mbufs[i]->nb_segs = 1;
		mbufs[i]->data_len = 0;
		mbufs[i]->pkt_len = 0;
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
		rte_mempool_check_cookies(mbufs[i]->pool, (void **)&mbufs[i], 1, 1);
#endif
	}
	if (count)
		rte_pktmbuf_free_bulk(mbufs, count);
	return 0;
}

static __rte_always_inline bool
dpaa2_dev_tx_conf_counted(const struct dpaa2_dev_priv *priv, const struct qbman_fd *fd)
{
	return priv->tx_conf_type == DPAA2_TX_ABSOLUTE_CONF ||
		(priv->tx_conf_type == DPAA2_TX_DYNAMIC_CONF &&
		 DPAA2_GET_FD_IVP(fd) && DPAA2_GET_FD_FLC(fd));
}

static int
dpaa2_dev_tx_conf_timestamp(const struct qbman_fd *fd,
	struct dpaa2_dev_priv *priv, struct rte_mbuf *mbuf)
{
	struct dpaa2_dev_tm_sync *tm_sync = &priv->tm_sync;
	struct rte_mbuf *timestamp_mbuf = NULL;
	const struct dpaa2_annot_hdr *annotation;
	uint8_t *addr;

	if (!tm_sync->tx_tm_en)
		return 0;
	if (mbuf) {
		timestamp_mbuf = dpaa2_dev_tx_conf_buf(fd, mbuf, priv);
		if (!timestamp_mbuf)
			return -EINVAL;
		if (!(timestamp_mbuf->ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST))
			return 0;
	} else if (!(fd->simple.frc & DPAA2_FD_FRC_FASV)) {
		return 0;
	}
	addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	if (!addr) {
		DPAA2_PMD_ERR("Invalid Tx timestamp annotation address");
		return -EINVAL;
	}
	annotation = (const void *)(addr + DPAA2_FD_PTA_SIZE);
	rte_spinlock_lock(&tm_sync->tx_timestamp_lock);
	tm_sync->tx_timestamp = annotation->word2;
	rte_atomic_store_explicit(&tm_sync->tx_timestamp_valid, true,
		rte_memory_order_relaxed);
	rte_spinlock_unlock(&tm_sync->tx_timestamp_lock);
	dpaa2_timestamp_debug(tm_sync, __func__, annotation->word2);
	/* Peeking and reclaiming share a latch in the FD buffer's metadata. */
	if (timestamp_mbuf)
		timestamp_mbuf->ol_flags &= ~RTE_MBUF_F_TX_IEEE1588_TMST;
	return 0;
}

static int
dpaa2_dev_tx_conf_mbuf(const struct qbman_fd *fd, struct dpaa2_dev_priv *priv,
	struct rte_mbuf **mbuf_out)
{
	struct rte_mbuf *mbuf = NULL;
	int ret;

	*mbuf_out = NULL;
	if (DPAA2_GET_FD_IVP(fd)) {
		mbuf = (void *)(uintptr_t)DPAA2_GET_FD_FLC(fd);
		if (!mbuf) {
			DPAA2_PMD_ERR("Missing mbuf in software-owned Tx confirmation");
			return -EINVAL;
		}
	}
	ret = dpaa2_dev_tx_conf_timestamp(fd, priv, mbuf);
	if (ret)
		return ret;
	if (!mbuf)
		return dpaa2_dev_free_tx_fd(fd, priv);
	ret = dpaa2_dev_tx_conf_free_sgt(fd, mbuf, priv);
	if (ret)
		return ret;
	*mbuf_out = mbuf;
	return 0;
}

static __rte_always_inline rte_spinlock_t *
dpaa2_tx_conf_lock(struct dpaa2_queue *q)
{
	struct dpaa2_dev_priv *priv = q->eth_data->dev_private;
	struct dpaa2_queue *base = priv->tx_conf_vq[0];

	/* Confirmation queues are allocated consecutively in q_base. */
	return &priv->tm_sync.tx_conf_lock[q - base];
}

static uint16_t
dpaa2_dev_tx_conf_common(void *queue, int drain)
{
	struct dpaa2_queue *q = queue;
	struct dpaa2_dev_priv *priv = q->eth_data->dev_private;
	struct dpaa2_dpio_dev *dpio;
	struct rte_mbuf *mbufs[DPAA2_MAX_PULL_SIZE], *mbuf;
	struct qbman_fd fds[DPAA2_MAX_PULL_SIZE];
	uint32_t total = 0;
	uint16_t pull_size, num_rx, count, pending, i;

	if (unlikely(rte_lcore_id() >= RTE_MAX_LCORE)) {
		DPAA2_PMD_ERR("Tx confirmation requires a registered lcore");
		return 0;
	}
	dpio = dpaa2_dev_rxtx_dpio(NULL, true);
	if (unlikely(!dpio)) {
		DPAA2_PMD_ERR("Failed to allocate Tx confirmation portal");
		return 0;
	}
	pull_size = dpio->max_pull_size;
	do {
		num_rx = dpaa2_dev_prefetch_rx_common(q, fds, NULL, pull_size,
			dpaa2_dev_rx_fd_cb, dpaa2_dev_prefetch_next_psr_dummy);
		count = 0;
		pending = 0;
		for (i = 0; i < num_rx; i++) {
			if (dpaa2_dev_tx_conf_mbuf(&fds[i], priv, &mbuf))
				continue;
			pending += dpaa2_dev_tx_conf_counted(priv, &fds[i]);
			if (mbuf)
				mbufs[count++] = mbuf;
		}
		if (count)
			rte_pktmbuf_free_bulk(mbufs, count);
		if (pending) {
			rte_atomic_fetch_sub_explicit(&priv->tx_conf_pending, pending,
				rte_memory_order_relaxed);
		}
		q->rx_pkts += num_rx;
		total += num_rx;
	} while (drain && num_rx == pull_size);
	return total;
}

uint16_t
dpaa2_dev_tx_conf(void *queue, int drain)
{
	struct dpaa2_queue *q = queue;
	struct dpaa2_queue *conf_q = q->tx_conf_queue ? q->tx_conf_queue : q;
	struct dpaa2_dev_priv *priv = q->eth_data->dev_private;
	uint16_t count;

	if (!priv->tm_sync.tx_tm_en)
		return dpaa2_dev_tx_conf_common(conf_q, drain);
	if (!rte_spinlock_trylock(dpaa2_tx_conf_lock(conf_q)))
		return 0;
	count = dpaa2_dev_tx_conf_common(conf_q, drain);
	rte_spinlock_unlock(dpaa2_tx_conf_lock(conf_q));
	return count;
}

static bool
dpaa2_tx_conf_drain_expired(uint64_t start)
{
	return rte_get_timer_cycles() - start >= rte_get_timer_hz();
}

static int
dpaa2_tx_conf_drain_lock(struct dpaa2_queue *q, uint64_t start)
{
	while (!rte_spinlock_trylock(dpaa2_tx_conf_lock(q))) {
		if (dpaa2_tx_conf_drain_expired(start))
			return -ETIMEDOUT;
		rte_pause();
	}
	return 0;
}

static int
dpaa2_tx_conf_drain_storage(struct dpaa2_queue *q,
	struct queue_storage_info_t *qs, uint64_t start, uint64_t timeout, bool wait)
{
	struct dpaa2_dev_priv *priv = q->eth_data->dev_private;
	struct qbman_result *dq = qs->active_dqs;
	struct rte_mbuf *mbufs[DPAA2_MAX_PULL_SIZE];
	struct rte_mbuf *mbuf;
	uint32_t i, count;
	uint16_t mbuf_count = 0, pending_count = 0;
	int ret;

	if (!dq)
		return 0;
	if (rte_get_timer_cycles() - start >= timeout)
		return -ETIMEDOUT;
	for (i = 0; i < qs->last_num_pkts; i++) {
		while (!qbman_check_command_complete(&dq[i])) {
			if (!wait)
				return -EAGAIN;
			if (rte_get_timer_cycles() - start >= timeout)
				return -ETIMEDOUT;
			rte_pause();
		}
		if (qbman_result_DQ_is_pull_complete(&dq[i]))
			break;
	}
	count = i < qs->last_num_pkts ? i + 1 : qs->last_num_pkts;
	if (dq == get_swp_active_dqs(qs->active_dpio))
		clear_swp_active_dqs(qs->active_dpio);
	for (i = 0; i < count; i++) {
		if (!(qbman_result_DQ_flags(&dq[i]) & QBMAN_DQ_STAT_VALIDFRAME)) {
			(void)qbman_check_new_result(&dq[i]);
			continue;
		}
		ret = dpaa2_dev_tx_conf_mbuf(qbman_result_DQ_fd(&dq[i]), priv, &mbuf);
		if (ret) {
			qs->active_dqs = &dq[i];
			qs->last_num_pkts = count - i;
			goto out;
		}
		if (mbuf)
			mbufs[mbuf_count++] = mbuf;
		if (dpaa2_dev_tx_conf_counted(priv, qbman_result_DQ_fd(&dq[i])))
			pending_count++;
		q->rx_pkts++;
		(void)qbman_check_new_result(&dq[i]);
	}
	qs->active_dqs = NULL;
	qs->active_dpio = NULL;
	ret = 0;
out:
	if (mbuf_count)
		rte_pktmbuf_free_bulk(mbufs, mbuf_count);
	if (pending_count) {
		rte_atomic_fetch_sub_explicit(&priv->tx_conf_pending, pending_count,
			rte_memory_order_relaxed);
	}
	return ret;
}

static int
dpaa2_tx_conf_drain_prefetched(struct dpaa2_dev_priv *priv, uint64_t start)
{
	struct dpaa2_queue *txq, *q;
	uint32_t i, lcore;
	int ret;

	for (i = 0; i < priv->nb_tx_queues; i++) {
		txq = priv->tx_vq[i];
		if (!txq || !txq->tx_conf_queue)
			continue;
		q = txq->tx_conf_queue;
		if (q->fqid == DPAA2_INVALID_FQ_ID)
			continue;
		ret = dpaa2_tx_conf_drain_lock(q, start);
		if (ret)
			return ret;
		for (lcore = 0; lcore < RTE_MAX_LCORE; lcore++) {
			if (!q->q_storage[lcore])
				continue;
			ret = dpaa2_tx_conf_drain_storage(q, q->q_storage[lcore], start,
				rte_get_timer_hz(), true);
			if (ret)
				break;
		}
		rte_spinlock_unlock(dpaa2_tx_conf_lock(q));
		if (ret)
			return ret;
	}
	return 0;
}

static int
dpaa2_tx_conf_drain_eqresp(struct dpaa2_dev_priv *priv, uint64_t start, bool *pending)
{
	struct dpaa2_queue *q;
	uint32_t i;

	*pending = false;
	for (i = 0; i < priv->nb_tx_queues; i++) {
		q = priv->tx_vq[i];
		if (!q || !q->eq_resp.pool_len)
			continue;
		if (dpaa2_tx_conf_drain_expired(start))
			return -ETIMEDOUT;
		dpaa2_enq_rsp_process(q, q->eq_resp.pool_len, dpaa2_dev_eqresp_log_error);
		if (rte_ring_count(q->eq_resp.free_ring) != q->eq_resp.pool_len - 1U)
			*pending = true;
	}
	return 0;
}

static int
dpaa2_tx_conf_drain_pull(struct dpaa2_queue *q, struct dpaa2_dpio_dev *dpio,
	struct queue_storage_info_t *qs, uint64_t start, uint64_t timeout, bool wait)
{
	struct qbman_pull_desc pull;
	struct qbman_result *rst;
	int ret;

	if (!qs)
		return -EINVAL;
	if (rte_get_timer_cycles() - start >= timeout)
		return -ETIMEDOUT;
	rst = get_swp_active_dqs(dpio);
	while (rst && !qbman_check_command_complete(rst)) {
		if (!wait)
			return -EAGAIN;
		if (rte_get_timer_cycles() - start >= timeout)
			return -ETIMEDOUT;
		rte_pause();
	}
	clear_swp_active_dqs(dpio);
	qs->toggle = 0;
	rst = qs->dq_storage[0];
	qs->last_num_pkts = dpio->max_pull_size;
	dpaa2_dev_qbman_pull(&pull, q->fqid, qs->last_num_pkts, rst,
		qs->iova_dq_storage[0], false, qbman_pull_type_active);
	while ((ret = qbman_swp_pull(dpio->sw_portal, &pull))) {
		if (ret != -EBUSY)
			return ret;
		if (!wait)
			return -EAGAIN;
		if (rte_get_timer_cycles() - start >= timeout)
			return -ETIMEDOUT;
		rte_pause();
	}
	qs->active_dqs = rst;
	qs->active_dpio = dpio;
	set_swp_active_dqs(dpio, rst);
	return dpaa2_tx_conf_drain_storage(q, qs, start, timeout, wait);
}

int
dpaa2_dev_tx_conf_drain(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *txq;
	struct dpaa2_dpio_dev *dpio;
	uint64_t start;
	uint32_t i;
	bool responses_pending;
	int ret;

	if (!priv->q_base || priv->tx_conf_type == DPAA2_TX_NO_CONF)
		return 0;
	start = rte_get_timer_cycles();
	ret = dpaa2_tx_conf_drain_prefetched(priv, start);
	if (ret)
		goto error;
	while (true) {
		ret = dpaa2_tx_conf_drain_eqresp(priv, start, &responses_pending);
		if (ret)
			goto error;
		if (!responses_pending &&
			!rte_atomic_load_explicit(&priv->tx_conf_pending, rte_memory_order_relaxed))
			return 0;
		if (dpaa2_tx_conf_drain_expired(start)) {
			ret = -ETIMEDOUT;
			goto error;
		}
		if (rte_atomic_load_explicit(&priv->tx_conf_pending, rte_memory_order_relaxed)) {
			dpio = dpaa2_dev_rxtx_dpio(NULL, true);
			if (unlikely(!dpio)) {
				ret = -ENODEV;
				goto error;
			}
			for (i = 0; i < priv->nb_tx_queues; i++) {
				if (!rte_atomic_load_explicit(&priv->tx_conf_pending,
					rte_memory_order_relaxed))
					break;
				txq = priv->tx_vq[i];
				if (!txq || !txq->tx_conf_queue ||
					txq->tx_conf_queue->fqid == DPAA2_INVALID_FQ_ID)
					continue;
				ret = dpaa2_tx_conf_drain_lock(txq->tx_conf_queue, start);
				if (ret)
					goto error;
				ret = dpaa2_tx_conf_drain_pull(txq->tx_conf_queue, dpio,
					txq->tx_conf_queue->q_storage[0], start,
					rte_get_timer_hz(), true);
				rte_spinlock_unlock(dpaa2_tx_conf_lock(txq->tx_conf_queue));
				if (ret)
					goto error;
			}
		}
		rte_pause();
	}
error:
	DPAA2_PMD_ERR("Port %u: Tx confirmation drain failed: %d", priv->port_id, ret);
	return ret;
}

static int
dpaa2_tx_timestamp_prefetched(struct dpaa2_queue *q,
	struct dpaa2_dev_priv *priv, uint64_t start, uint64_t timeout)
{
	struct queue_storage_info_t *qs;
	struct qbman_result result;
	const struct qbman_fd *fd;
	struct rte_mbuf *mbuf, *timestamp_mbuf;
	uint32_t lcore, i;

	for (lcore = 0; lcore < RTE_MAX_LCORE; lcore++) {
		if (rte_get_timer_cycles() - start >= timeout)
			return -ETIMEDOUT;
		qs = q->q_storage[lcore];
		if (!qs || !qs->active_dqs)
			continue;
		for (i = 0; i < qs->last_num_pkts; i++) {
			if (rte_get_timer_cycles() - start >= timeout)
				return -ETIMEDOUT;
			memcpy(&result, &qs->active_dqs[i], sizeof(result));
			if (!qbman_check_new_result(&result))
				break;
			rte_io_rmb();
			if (qbman_result_DQ_flags(&qs->active_dqs[i]) & QBMAN_DQ_STAT_VALIDFRAME) {
				fd = qbman_result_DQ_fd(&qs->active_dqs[i]);
				if (DPAA2_GET_FD_IVP(fd) && DPAA2_GET_FD_FLC(fd)) {
					mbuf = (void *)(uintptr_t)DPAA2_GET_FD_FLC(fd);
					timestamp_mbuf = dpaa2_dev_tx_conf_buf(fd, mbuf, priv);
					if (!timestamp_mbuf)
						return -EINVAL;
					if (timestamp_mbuf->ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST)
						return dpaa2_dev_tx_conf_timestamp(fd, priv, mbuf);
				}
			}
			if (qbman_result_DQ_is_pull_complete(&qs->active_dqs[i]))
				break;
		}
	}
	return 0;
}

int
dpaa2_dev_tx_timestamp_poll(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *txq, *q;
	struct queue_storage_info_t *qs;
	struct dpaa2_dpio_dev *dpio;
	uint64_t start, timeout = RTE_MAX(rte_get_timer_hz() / 10000, UINT64_C(1));
	uint32_t lcore = rte_lcore_id();
	int ret;

	if (lcore >= RTE_MAX_LCORE) {
		DPAA2_PMD_ERR("Tx timestamp polling requires a registered lcore");
		return -ENOTSUP;
	}
	txq = rte_atomic_load_explicit(&priv->tm_sync.txq, rte_memory_order_acquire);
	if (!txq)
		return -EAGAIN;
	q = txq->tx_conf_queue;
	if (!q || !q->q_storage[lcore]) {
		DPAA2_PMD_ERR("Tx timestamp confirmation queue is not configured");
		return -EINVAL;
	}
	if (!rte_spinlock_trylock(dpaa2_tx_conf_lock(q)))
		return -EAGAIN;

	start = rte_get_timer_cycles();
	qs = q->q_storage[lcore];
	ret = dpaa2_tx_timestamp_prefetched(q, priv, start, timeout);
	if (rte_atomic_load_explicit(&priv->tm_sync.tx_timestamp_valid,
		rte_memory_order_relaxed)) {
		ret = 0;
		goto out;
	}
	if (ret)
		goto out;
	if (!DPAA2_PER_LCORE_ETHRX_DPIO) {
		rte_spinlock_unlock(dpaa2_tx_conf_lock(q));
		ret = dpaa2_affine_qbman_ethrx_swp();
		if (ret) {
			DPAA2_PMD_ERR("Failed to allocate Tx timestamp polling portal: %d", ret);
			return ret;
		}
		return -EAGAIN;
	}
	dpio = DPAA2_PER_LCORE_ETHRX_DPIO;
	ret = dpaa2_tx_conf_drain_storage(q, qs, start, timeout, false);
	if (!ret && !rte_atomic_load_explicit(&priv->tm_sync.tx_timestamp_valid,
		rte_memory_order_relaxed))
		ret = dpaa2_tx_conf_drain_pull(q, dpio, qs, start, timeout, false);
out:
	rte_spinlock_unlock(dpaa2_tx_conf_lock(q));
	return ret == -ETIMEDOUT ? -EAGAIN : ret;
}

static __rte_always_inline void
dpaa2_tx_timestamp_queue(struct dpaa2_queue *txq, const bool *tstamp, uint32_t count)
{
	struct dpaa2_dev_priv *priv = txq->eth_data->dev_private;
	uint32_t i;

	for (i = 0; i < count; i++) {
		if (tstamp[i]) {
			rte_atomic_store_explicit(&priv->tm_sync.txq, txq,
				rte_memory_order_release);
			break;
		}
	}
}

static void
dpaa2_dev_tx_ptp_one_step_warn(struct dpaa2_dev_priv *priv, struct rte_mbuf *mbuf)
{
	struct dpaa2_dev_tm_sync *tm_sync = &priv->tm_sync;
	uint16_t ts_offset, cfg_offset;
	bool is_udp, cfg_udp;

	if (!dpaax_timesync_ptp_parse(mbuf, NULL, &ts_offset, &is_udp))
		return;
	cfg_offset = rte_atomic_load_explicit(&tm_sync->tx_tm_offset,
		rte_memory_order_acquire);
	cfg_udp = rte_atomic_load_explicit(&tm_sync->tx_tm_udp,
		rte_memory_order_acquire);
	if (ts_offset == cfg_offset && is_udp == cfg_udp)
		return;
	rte_spinlock_lock(&tm_sync->tx_timestamp_lock);
	if (tm_sync->tx_tm_mismatch_warned) {
		rte_spinlock_unlock(&tm_sync->tx_timestamp_lock);
		return;
	}
	tm_sync->tx_tm_mismatch_warned = true;
	rte_spinlock_unlock(&tm_sync->tx_timestamp_lock);
	DPAA2_PMD_WARN("dpni.%d PTP one-step packet format mismatch", priv->hw_id);
	DPAA2_PMD_WARN("Packet ts offset=%d, UDP=%d, Configure ts offset=%d UDP=%d",
		ts_offset, is_udp, cfg_offset, cfg_udp);
}

static __rte_always_inline void
dpaa2_dev_tx_conf_account(struct dpaa2_dev_priv *priv, const struct qbman_fd *fds,
	uint32_t count)
{
	uint32_t i, pending = 0;

	if (priv->tx_conf_type == DPAA2_TX_NO_CONF)
		return;
	for (i = 0; i < count; i++)
		pending += dpaa2_dev_tx_conf_counted(priv, &fds[i]);
	if (pending) {
		rte_atomic_fetch_add_explicit(&priv->tx_conf_pending, pending,
			rte_memory_order_relaxed);
	}
}

static __rte_always_inline bool
dpaa2_tx_dynamic_need_conf(const struct dpaa2_dev_priv *priv, const struct rte_mbuf *m)
{
	const struct rte_mbuf *seg;
	uint16_t i;

	if (priv->tx_conf_type != DPAA2_TX_DYNAMIC_CONF)
		return false;
	for (seg = m, i = 0; seg && i < DPAA2_MAX_SGS; seg = seg->next, i++) {
		if (!RTE_MBUF_DIRECT(seg) || seg->pool->ops_index != priv->mem_ops_index ||
			rte_mbuf_refcnt_read(seg) > 1)
			return true;
	}
	return false;
}

static __rte_always_inline int
dpaa2_tx_config_dynamic_conf(struct qbman_fd *fd, struct dpaa2_queue *txq, bool tstamp)
{
	uint8_t *addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	struct dpaa2_faead *faead;

	if (!addr || DPAA2_GET_FD_OFFSET(fd) < DPAA2_DYN_TX_FD_MIN_HEADROOM ||
		!txq->tx_conf_queue) {
		DPAA2_PMD_ERR("Invalid dynamic Tx confirmation annotation or queue");
		return -EINVAL;
	}
	faead = (void *)(addr + DPAA2_TX_FD_FAEAD_OFFSET);
	DPAA2_SET_FD_FRC(fd, DPAA2_GET_FD_FRC(fd) | DPAA2_FD_FRC_FAEADV);
	faead->fqid = txq->tx_conf_queue->fqid;
	faead->ctrl = DPAA2_TX_CONFIRM_ENABLE;
	if (tstamp) {
		DPAA2_SET_FD_FRC(fd, DPAA2_GET_FD_FRC(fd) | DPAA2_FD_FRC_FASV);
		fd->simple.ctrl |= DPAA2_FD_CTRL_ASAL;
		faead->ctrl |= DPAA2_ANNOT_FAEAD_A2V |
			DPAA2_ANNOT_FAEAD_UPDV | DPAA2_ANNOT_FAEAD_UPD;
	}
	return 0;
}

struct dpaa2_tx_release {
	struct rte_mbuf *original;
	struct rte_mbuf *copy;
};

struct dpaa2_tx_pending {
	struct dpaa2_tx_release release[DPAA2_MAX_SGS];
	uint16_t count;
};

struct dpaa2_tx_packet {
	struct rte_mbuf *sgt;
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	struct rte_mbuf *cookie_mbuf;
	const struct qbman_sge *cookie_sgt;
	uint16_t cookie_sge_count;
#endif
	uint16_t first;
	uint16_t last;
	uint16_t index;
};

static __rte_always_inline struct rte_mempool *
dpaa2_dev_tx_copy_pool(const struct rte_eth_dev_data *data)
{
	const struct dpaa2_queue *rxq = data->nb_rx_queues ? data->rx_queues[0] : NULL;

	return rxq ? rxq->mb_pool : NULL;
}

static __rte_always_inline int
dpaa2_dev_copy_seg_payload(struct rte_mbuf *dst, const struct rte_mbuf *src, uint32_t len)
{
	if (src->data_off > dst->buf_len ||
		len > (uint32_t)(dst->buf_len - src->data_off))
		return -ENOSPC;
	dst->data_off = src->data_off;
	rte_memcpy(rte_pktmbuf_mtod(dst, void *), rte_pktmbuf_mtod(src, const void *), len);
	return 0;
}

static int
dpaa2_dev_mbuf_copy_one_seg(const struct rte_mbuf *src, struct rte_mempool *mp,
	struct rte_mbuf **copy)
{
	struct rte_mbuf *m;
	int ret;

	if (!mp) {
		DPAA2_PMD_ERR("No Rx mempool available for Tx copies");
		return -ENODEV;
	}
	m = rte_pktmbuf_alloc(mp);
	if (!m) {
		DPAA2_PMD_ERR("No Tx copy buffer available in pool %s", mp->name);
		return -ENOMEM;
	}
	ret = dpaa2_dev_copy_seg_payload(m, src, src->data_len);
	if (ret) {
		DPAA2_PMD_ERR("Tx segment length %u at offset %u exceeds pool %s buffer size %u",
			src->data_len, src->data_off, mp->name, m->buf_len);
		rte_pktmbuf_free(m);
		return ret;
	}
	m->data_len = src->data_len;
	m->pkt_len = m->data_len;
	m->ol_flags = src->ol_flags & ~(RTE_MBUF_F_INDIRECT | RTE_MBUF_F_EXTERNAL);
	m->packet_type = src->packet_type;
	m->tx_offload = src->tx_offload;
	*copy = m;
	return 0;
}

#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
static void
dpaa2_dev_tx_sge_cookies(const struct qbman_sge *sgt, uint16_t count, int op)
{
	struct rte_mbuf *m;
	void *addr;
	uint16_t i, bpid;

	for (i = 0; i < count; i++) {
		if (DPAA2_GET_SG_IVP(&sgt[i]))
			continue;
		bpid = DPAA2_GET_FLE_BPID(&sgt[i]);
		addr = DPAA2_IOVA_TO_VADDR(DPAA2_GET_FLE_ADDR(&sgt[i]));
		m = DPAA2_INLINE_MBUF_FROM_BUF(addr, rte_dpaa2_bpid_info[bpid].meta_data_size);
		rte_mempool_check_cookies(m->pool, (void **)&m, 1, op);
	}
}
#endif

static void
dpaa2_dev_tx_finish_packet(const struct dpaa2_tx_packet *packet,
	const struct dpaa2_tx_pending *pending, bool accepted)
{
	const struct dpaa2_tx_release *release;
	uint16_t i;

#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	if (!accepted) {
		dpaa2_dev_tx_sge_cookies(packet->cookie_sgt, packet->cookie_sge_count, 1);
		if (packet->cookie_mbuf) {
			rte_mempool_check_cookies(packet->cookie_mbuf->pool,
				(void * const *)&packet->cookie_mbuf, 1, 1);
		}
	}
#endif
	for (i = packet->first; i < packet->last; i++) {
		release = &pending->release[i];
		if (accepted)
			rte_pktmbuf_free_seg(release->original);
		else
			rte_pktmbuf_free_seg(release->copy);
	}
	if (!accepted && packet->sgt)
		rte_pktmbuf_free_seg(packet->sgt);
}

static void
dpaa2_dev_tx_finish_batch(const struct dpaa2_tx_packet *packets,
	const struct dpaa2_tx_pending *pending, uint32_t count, uint32_t sent)
{
	uint32_t i;

	for (i = 0; i < count; i++)
		dpaa2_dev_tx_finish_packet(&packets[i], pending, packets[i].index < sent);
}

static int __rte_noinline __rte_hot
dpaa2_dev_tx_mbuf_to_sg_fd(struct rte_mempool *hw_mp, struct rte_mbuf *mbuf,
	struct qbman_fd *fd, struct dpaa2_queue *txq,
	struct dpaa2_tx_pending *pending, struct dpaa2_tx_packet *packet, bool tstamp)
{
	struct dpaa2_dev_priv *priv = txq->eth_data->dev_private;
	struct rte_mbuf *seg, *sg_mbuf, *data_seg;
	struct qbman_sge *sgt, *sge;
	bool dynamic = dpaa2_tx_dynamic_need_conf(priv, mbuf);
	bool confirm = tstamp || dynamic || priv->tx_conf_type == DPAA2_TX_ABSOLUTE_CONF;
	uint16_t i, offset = 0, nb_segs = mbuf->nb_segs;
	uint32_t sg_size = (uint32_t)nb_segs * sizeof(*sgt);
	int ret;

	if (!nb_segs || nb_segs > DPAA2_MAX_SGS) {
		DPAA2_PMD_ERR("Invalid Tx segment count: %u", nb_segs);
		return -EINVAL;
	}
	for (seg = mbuf, i = 0; i < nb_segs; seg = seg->next, i++) {
		if (!seg || seg->data_off > DPAA2_SG_OFFSET_MASK) {
			DPAA2_PMD_ERR("Invalid Tx segment or offset at index %u", i);
			return -EINVAL;
		}
	}
	if (seg) {
		DPAA2_PMD_ERR("Tx segment chain exceeds nb_segs");
		return -EINVAL;
	}
	if (confirm)
		offset = RTE_MAX(offset, DPAA2_DYN_TX_FD_MIN_HEADROOM);
	if ((confirm || mbuf->pool->ops_index == priv->mem_ops_index) &&
		dpaa2_dev_tx_headroom_private(mbuf) &&
		mbuf->data_off >= RTE_ALIGN(sg_size + offset, 8)) {
		sg_mbuf = mbuf;
	} else {
		sg_mbuf = priv->tx_sg_pool ? rte_pktmbuf_alloc(priv->tx_sg_pool) : NULL;
		if (!sg_mbuf) {
			DPAA2_PMD_ERR("No Tx S/G table buffer available");
			return -ENOMEM;
		}
		packet->sgt = sg_mbuf;
		if (confirm)
			sg_mbuf->data_off = RTE_ALIGN(offset, 8);
		offset = sg_mbuf->data_off;
	}
	if ((uint32_t)offset + sg_size > sg_mbuf->buf_len) {
		DPAA2_PMD_ERR("Insufficient space for Tx S/G table");
		return -ENOSPC;
	}
	sgt = (void *)((char *)sg_mbuf->buf_addr + offset);
	if (tstamp)
		sg_mbuf->ol_flags |= RTE_MBUF_F_TX_IEEE1588_TMST;
	DPAA2_SET_FD_ADDR(fd, DPAA2_MBUF_VADDR_TO_IOVA(sg_mbuf));
	DPAA2_SET_FD_LEN(fd, mbuf->pkt_len);
	DPAA2_SET_ONLY_FD_BPID(fd, confirm ? MAX_BPID : mempool_to_bpid(sg_mbuf->pool));
	if (confirm)
		DPAA2_SET_FD_IVP(fd);
	DPAA2_SET_FD_OFFSET(fd, offset);
	DPAA2_FD_SET_FORMAT(fd, qbman_fd_sg);
	DPAA2_RESET_FD_FRC(fd);
	DPAA2_RESET_FD_CTRL(fd);
	DPAA2_RESET_FD_FLC(fd);
	if (confirm)
		DPAA2_SET_FD_FLC(fd, mbuf);
	for (seg = mbuf, i = 0; i < nb_segs; seg = seg->next, i++) {
		data_seg = seg;
		if (!confirm && (!RTE_MBUF_DIRECT(seg) ||
			seg->pool->ops_index != priv->mem_ops_index ||
			rte_mbuf_refcnt_read(seg) > 1)) {
			ret = dpaa2_dev_mbuf_copy_one_seg(seg, hw_mp, &data_seg);
			if (ret)
				return ret;
			pending->release[pending->count++] =
				(struct dpaa2_tx_release){seg, data_seg};
		}
		sge = &sgt[i];
		sge->fin_bpid_offset = 0;
		DPAA2_SET_FLE_ADDR(sge, DPAA2_MBUF_VADDR_TO_IOVA(data_seg));
		DPAA2_SET_FLE_OFFSET(sge, data_seg->data_off);
		DPAA2_SET_FLE_LEN(sge, data_seg->data_len);
		if (confirm || data_seg == sg_mbuf) {
			DPAA2_SET_FLE_BPID(sge, MAX_BPID);
			DPAA2_SET_FLE_IVP(sge);
		} else {
			DPAA2_SET_FLE_BPID(sge, mempool_to_bpid(data_seg->pool));
		}
		if (data_seg == sg_mbuf)
			DPAA2_SG_SET_FORMAT(sge, qbman_fd_list);
	}
	DPAA2_SG_SET_FINAL(&sgt[nb_segs - 1], true);
	if (dynamic || tstamp)
		return dpaa2_tx_config_dynamic_conf(fd, txq, tstamp);
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	if (!confirm) {
		packet->cookie_sgt = sgt;
		packet->cookie_sge_count = nb_segs;
		dpaa2_dev_tx_sge_cookies(sgt, nb_segs, 0);
		packet->cookie_mbuf = sg_mbuf;
		rte_mempool_check_cookies(sg_mbuf->pool, (void **)&sg_mbuf, 1, 0);
	}
#endif
	return 0;
}

static __rte_always_inline int
dpaa2_dev_tx_build_packet(struct dpaa2_queue *txq, struct rte_mbuf *mbuf,
	struct qbman_fd *fd, struct dpaa2_tx_pending *pending,
	struct dpaa2_tx_packet *packet, bool tstamp)
{
	struct dpaa2_dev_priv *priv = txq->eth_data->dev_private;
	struct rte_mempool *hw_mp = dpaa2_dev_tx_copy_pool(txq->eth_data);
	struct rte_mbuf *m = mbuf;
	bool dynamic = dpaa2_tx_dynamic_need_conf(priv, mbuf);
	bool confirm = tstamp || dynamic || priv->tx_conf_type == DPAA2_TX_ABSOLUTE_CONF;
	int ret;

	if (confirm &&
		(!txq->tx_conf_queue || txq->tx_conf_queue->fqid == DPAA2_INVALID_FQ_ID)) {
		DPAA2_PMD_ERR("Missing configured Tx confirmation queue");
		return -EINVAL;
	}
	if (mbuf->nb_segs != 1 || (confirm &&
		(!dpaa2_dev_tx_headroom_private(mbuf) ||
		 mbuf->data_off < DPAA2_DYN_TX_FD_MIN_HEADROOM))) {
		ret = dpaa2_dev_tx_mbuf_to_sg_fd(hw_mp, mbuf, fd, txq, pending, packet, tstamp);
		packet->last = pending->count;
		return ret;
	}
	if (mbuf->data_off > DPAA2_SG_OFFSET_MASK) {
		DPAA2_PMD_ERR("Tx offset %u exceeds FD limit", mbuf->data_off);
		return -EINVAL;
	}
	if (confirm) {
		DPAA2_MBUF_TO_CONF_CONTIG_FD(mbuf, fd);
		return dynamic || tstamp ? dpaa2_tx_config_dynamic_conf(fd, txq, tstamp) : 0;
	}
	if (!RTE_MBUF_DIRECT(mbuf) || mbuf->pool->ops_index != priv->mem_ops_index ||
		rte_mbuf_refcnt_read(mbuf) > 1) {
		ret = dpaa2_dev_mbuf_copy_one_seg(mbuf, hw_mp, &m);
		if (ret)
			return ret;
		pending->release[pending->count++] = (struct dpaa2_tx_release){mbuf, m};
		packet->last = pending->count;
	}
	DPAA2_MBUF_TO_CONTIG_FD(m, fd, mempool_to_bpid(m->pool));
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
	packet->cookie_mbuf = m;
	rte_mempool_check_cookies(m->pool, (void **)&m, 1, 0);
#endif
	return 0;
}

struct rte_mbuf *
dpaa2_dev_eqresp_cb(const struct qbman_fd *fd, void *queue)
{
	struct dpaa2_queue *q = queue;
	struct dpaa2_dev_priv *priv = q->eth_data->dev_private;
	bool confirmed = dpaa2_dev_tx_conf_counted(priv, fd);

	if (dpaa2_dev_free_tx_fd(fd, priv))
		return NULL;
	if (confirmed) {
		rte_atomic_fetch_sub_explicit(&priv->tx_conf_pending, 1,
			rte_memory_order_relaxed);
	}
	return NULL;
}

static __rte_always_inline int
dpaa2_dev_tx_enqueue_ordered(struct dpaa2_dpio_dev *dpio,
	struct qbman_eq_desc *eqdesc, struct qbman_fd *fd,
	struct rte_mbuf **mbufs, struct dpaa2_seq_t *saved,
	const uint32_t *dca_flags, uint32_t count)
{
	int ret;

	dpaa2_eq_seq_prepare(mbufs, saved, count);
	ret = qbman_swp_enqueue_multiple_desc(dpio->sw_portal, eqdesc, fd, count);
	dpaa2_eq_seq_finish(dpio, mbufs, saved, dca_flags, count, ret);
	return ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dev_tx_multi_txq_ordered)
uint16_t
dpaa2_dev_tx_multi_txq_ordered(void **queue,
	struct rte_mbuf **bufs, uint16_t nb_pkts, bool same_q)
{
	uint32_t loop, retry_count, finish, frames_to_send;
	int32_t ret;
	struct qbman_fd fd_arr[MAX_TX_RING_SLOTS];
	struct dpaa2_tx_packet packets[MAX_TX_RING_SLOTS];
	struct dpaa2_tx_pending pending = {.count = 0};
	struct qbman_eq_desc eqdesc[MAX_TX_RING_SLOTS];
	struct dpaa2_queue *dpaa2_q[MAX_TX_RING_SLOTS];
	struct dpaa2_dpio_dev *dpio;
	struct dpaa2_dev_priv *priv;
	struct rte_mbuf *mbufs[MAX_TX_RING_SLOTS];
	struct dpaa2_seq_t saved[MAX_TX_RING_SLOTS];
	uint32_t dca_flags[MAX_TX_RING_SLOTS];
	uint16_t response_slot[MAX_TX_RING_SLOTS];
	bool tstamp[MAX_TX_RING_SLOTS];

	if (!nb_pkts)
		return 0;
	dpio = dpaa2_dev_rxtx_dpio(NULL, false);
	if (unlikely(!dpio)) {
		DPAA2_PMD_ERR("Failed to allocate IO portal");
		return 0;
	}

	frames_to_send = RTE_MIN(nb_pkts, dpio->max_eqcr_size);
	if (same_q)
		dpaa2_enq_rsp_process(queue[0], frames_to_send, dpaa2_dev_eqresp_log_error);

	for (loop = 0; loop < frames_to_send; loop++) {
		if (pending.count && bufs[loop]->nb_segs > DPAA2_MAX_SGS - pending.count) {
			frames_to_send = loop;
			break;
		}
		mbufs[loop] = bufs[loop];
		dpaa2_q[loop] = queue[same_q ? 0 : loop];
		if (!same_q)
			dpaa2_enq_rsp_process(dpaa2_q[loop], 1, dpaa2_dev_eqresp_log_error);
		if ((!same_q || !loop) && dpaa2_q[loop]->tx_conf_queue)
			dpaa2_dev_tx_conf(dpaa2_q[loop]->tx_conf_queue, 0);
		response_slot[loop] = DPAA2_EQRESP_NO_SLOT;
		retry_count = 0;
		while (qbman_result_SCN_state(dpaa2_q[loop]->cscn)) {
			if (++retry_count > CONG_RETRY_COUNT)
				goto send_frames;
		}
		dca_flags[loop] = dpaa2_eq_atomic_flags(bufs[loop], dpaa2_seq(bufs[loop]), dpio);
		if (dpaa2_set_enqueue_desc(dpaa2_q[loop], *dpaa2_seqn(bufs[loop]), &eqdesc[loop],
			dca_flags[loop], &response_slot[loop]))
			goto send_frames;
		priv = dpaa2_q[loop]->eth_data->dev_private;
		tstamp[loop] = priv->tm_sync.tx_tm_en &&
			(bufs[loop]->ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST);
		if (tstamp[loop])
			dpaa2_dev_tx_ptp_one_step_warn(priv, bufs[loop]);
		packets[loop] = (struct dpaa2_tx_packet) {
			.first = pending.count,
			.last = pending.count,
			.index = loop,
		};
		ret = dpaa2_dev_tx_build_packet(dpaa2_q[loop], bufs[loop],
			&fd_arr[loop], &pending, &packets[loop], tstamp[loop]);
		if (ret) {
			dpaa2_dev_tx_finish_packet(&packets[loop], &pending, false);
			goto send_frames;
		}
	}

send_frames:
	if (loop < frames_to_send) {
		dpaa2_eqresp_finish(dpaa2_q[loop], response_slot[loop], false,
			dpaa2_dev_eqresp_log_error);
	}
	frames_to_send = loop;
	loop = 0;
	retry_count = 0;
	while (loop < frames_to_send) {
		ret = dpaa2_dev_tx_enqueue_ordered(dpio, &eqdesc[loop],
			&fd_arr[loop], &mbufs[loop], &saved[loop],
			&dca_flags[loop], frames_to_send - loop);
		if (likely(ret > 0)) {
			for (finish = loop; finish < loop + (uint32_t)ret; finish++) {
				priv = dpaa2_q[finish]->eth_data->dev_private;
				dpaa2_dev_tx_conf_account(priv, &fd_arr[finish], 1);
				if (!tstamp[finish])
					continue;
				dpaa2_tx_timestamp_queue(dpaa2_q[finish], &tstamp[finish], 1);
			}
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

	dpaa2_dev_tx_finish_batch(packets, &pending, frames_to_send, loop);
	for (finish = 0; finish < frames_to_send; finish++) {
		dpaa2_eqresp_finish(dpaa2_q[finish], response_slot[finish],
			finish < loop, dpaa2_dev_eqresp_log_error);
	}
	return loop;
}

/* Handle DCA/ORP and mixed bursts through WRIOP. */
uint16_t
dpaa2_dev_tx_ordered(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	struct dpaa2_queue *dpaa2_q = queue;
	struct dpaa2_dpio_dev *dpio;
	void *mq[MAX_TX_RING_SLOTS];
	uint32_t frames_to_send, loop, retry_count;
	uint16_t num_tx = 0, sent;

	if (!nb_pkts)
		return 0;
	dpio = dpaa2_dev_rxtx_dpio(NULL, false);
	if (unlikely(!dpio))
		return 0;

	while (nb_pkts) {
		/*Check if the queue is congested*/
		retry_count = 0;
		while (qbman_result_SCN_state(dpaa2_q->cscn)) {
			retry_count++;
			/* Retry for some time before giving up */
			if (retry_count > CONG_RETRY_COUNT)
				goto skip_tx;
		}

		frames_to_send = RTE_MIN(nb_pkts, dpio->max_eqcr_size);
		for (loop = 0; loop < frames_to_send; loop++)
			mq[loop] = dpaa2_q;
		sent = dpaa2_dev_tx_multi_txq_ordered(mq, bufs, frames_to_send, true);
		num_tx += sent;
		nb_pkts -= sent;
		bufs += sent;
		if (sent < frames_to_send)
			break;
	}
skip_tx:
	dpaa2_q->tx_pkts += num_tx;
	return num_tx;
}

static __rte_always_inline uint32_t
dpaa2_dev_tx_enqueue_range(struct qbman_swp *swp,
	const struct qbman_eq_desc *eqdesc, struct qbman_fd *fd_arr,
	uint32_t count)
{
	uint32_t sent = 0, retry_count = 0;
	int32_t ret;

	while (sent < count) {
		ret = qbman_swp_enqueue_multiple(swp, eqdesc, &fd_arr[sent],
			NULL, count - sent);
		if (unlikely(ret <= 0)) {
			retry_count++;
			if (retry_count > DPAA2_MAX_TX_RETRY_COUNT) {
				DPAA2_PMD_ERR("Enqueue made no progress");
				break;
			}
		} else {
			sent += ret;
			retry_count = 0;
		}
	}

	return sent;
}

static __rte_always_inline uint16_t
dpaa2_dev_tx_common(struct dpaa2_queue *dpaa2_q, struct rte_mbuf **bufs,
	uint16_t nb_pkts, bool conf_enabled)
{
	uint32_t loop, retry_count, sent;
	int32_t ret;
	struct qbman_fd fd_arr[MAX_TX_RING_SLOTS];
	struct dpaa2_tx_packet packets[MAX_TX_RING_SLOTS];
	struct dpaa2_tx_pending pending;
	struct qbman_eq_desc eqdesc;
	struct dpaa2_dpio_dev *dpio;
	struct qbman_swp *swp;
	struct rte_mbuf *mbuf;
	uint16_t num_tx = 0, packet_count, frames_to_send;
	struct rte_eth_dev_data *eth_data = dpaa2_q->eth_data;
	struct dpaa2_dev_priv *priv = eth_data->dev_private;
	enum dpaa2_tx_conf_type conf = conf_enabled ? priv->tx_conf_type : DPAA2_TX_NO_CONF;
	bool ordered, quit_sending, native_pool, ptp_requested;
	bool timestamp_requested[MAX_TX_RING_SLOTS];

	if (!nb_pkts)
		return 0;
	dpio = dpaa2_dev_rxtx_dpio(NULL, false);
	if (unlikely(!dpio)) {
		DPAA2_PMD_ERR("Failed to allocate IO portal, tid: %d", rte_gettid());
		return 0;
	}
	swp = dpio->sw_portal;
	if (conf_enabled &&
		(!dpaa2_q->tx_conf_queue ||
		 dpaa2_q->tx_conf_queue->fqid == DPAA2_INVALID_FQ_ID)) {
		DPAA2_PMD_ERR("Missing configured Tx confirmation queue");
		return 0;
	}
	if (conf_enabled)
		dpaa2_dev_tx_conf(dpaa2_q->tx_conf_queue, 0);
	qbman_eq_desc_clear(&eqdesc);
	qbman_eq_desc_set_no_orp(&eqdesc, DPAA2_EQ_RESP_ERR_FQ);
	qbman_eq_desc_set_fq(&eqdesc, dpaa2_q->fqid);

	while (nb_pkts) {
		retry_count = 0;
		while (qbman_result_SCN_state(dpaa2_q->cscn)) {
			if (++retry_count > CONG_RETRY_COUNT)
				goto skip_tx;
		}
		frames_to_send = RTE_MIN(nb_pkts, dpio->max_eqcr_size);
		pending.count = 0;
		packet_count = 0;
		ordered = false;
		quit_sending = false;
		ptp_requested = false;
		for (loop = 0; loop < frames_to_send; loop++) {
			mbuf = bufs[loop];
			if (unlikely(!mbuf->pool)) {
				DPAA2_PMD_ERR("Tx packet has no mempool");
				quit_sending = true;
				break;
			}
			if (unlikely(*dpaa2_seqn(mbuf) &
				(DPAA2_ENQUEUE_FLAG_ORP | QBMAN_ENQUEUE_FLAG_DCA))) {
				ordered = true;
				break;
			}
			if (pending.count && mbuf->nb_segs > DPAA2_MAX_SGS - pending.count)
				break;
			if (conf_enabled) {
				timestamp_requested[loop] = priv->tm_sync.tx_tm_en &&
					(mbuf->ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST);
				if (timestamp_requested[loop]) {
					dpaa2_dev_tx_ptp_one_step_warn(priv, mbuf);
					ptp_requested = true;
				}
			}
			ret = -EAGAIN;
			if ((!conf_enabled || !timestamp_requested[loop]) &&
				likely(RTE_MBUF_DIRECT(mbuf) && mbuf->nb_segs == 1 &&
				       rte_mbuf_refcnt_read(mbuf) == 1 &&
				       mbuf->data_off <= DPAA2_SG_OFFSET_MASK)) {
				native_pool = mbuf->pool->ops_index == priv->mem_ops_index;
				if (likely(conf == DPAA2_TX_NO_CONF) ||
					(conf == DPAA2_TX_DYNAMIC_CONF && native_pool)) {
					if (native_pool) {
						DPAA2_MBUF_TO_CONTIG_FD(mbuf, &fd_arr[loop],
							mempool_to_bpid(mbuf->pool));
						ret = 0;
					}
				} else if (mbuf->data_off >= DPAA2_DYN_TX_FD_MIN_HEADROOM) {
					DPAA2_MBUF_TO_CONF_CONTIG_FD(mbuf, &fd_arr[loop]);
					ret = 0;
					if (conf == DPAA2_TX_DYNAMIC_CONF)
						ret = dpaa2_tx_config_dynamic_conf(&fd_arr[loop],
							dpaa2_q, false);
				}
			}
#ifdef RTE_LIBRTE_MEMPOOL_DEBUG
			if (!ret && !DPAA2_GET_FD_IVP(&fd_arr[loop])) {
				rte_mempool_check_cookies(mbuf->pool, (void **)&mbuf, 1, 0);
				packets[packet_count++] = (struct dpaa2_tx_packet) {
					.cookie_mbuf = mbuf,
					.first = pending.count,
					.last = pending.count,
					.index = loop,
				};
			}
#endif
			if (ret == -EAGAIN) {
				packets[packet_count] = (struct dpaa2_tx_packet) {
					.first = pending.count,
					.last = pending.count,
					.index = loop,
				};
				ret = dpaa2_dev_tx_build_packet(dpaa2_q, mbuf,
					&fd_arr[loop], &pending, &packets[packet_count],
					conf_enabled && timestamp_requested[loop]);
				if (ret) {
					dpaa2_dev_tx_finish_packet(&packets[packet_count],
						&pending, false);
				} else {
					packet_count++;
				}
			}
			if (unlikely(ret)) {
				quit_sending = true;
				break;
			}
		}

		sent = dpaa2_dev_tx_enqueue_range(swp, &eqdesc, fd_arr, loop);
		dpaa2_dev_tx_conf_account(priv, fd_arr, sent);
		if (conf_enabled && ptp_requested)
			dpaa2_tx_timestamp_queue(dpaa2_q, timestamp_requested, sent);
		dpaa2_dev_tx_finish_batch(packets, &pending, packet_count, sent);
		num_tx += sent;
		bufs += sent;
		nb_pkts -= sent;
		if (sent < loop || quit_sending)
			break;
		if (ordered) {
			dpaa2_q->tx_pkts += num_tx;
			return num_tx + dpaa2_dev_tx_ordered(dpaa2_q, bufs, nb_pkts);
		}
	}
skip_tx:
	dpaa2_q->tx_pkts += num_tx;
	return num_tx;
}

uint16_t
dpaa2_dev_tx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	struct dpaa2_queue *txq = queue;

	if (txq->tx_conf_queue)
		return dpaa2_dev_tx_common(txq, bufs, nb_pkts, true);
	return dpaa2_dev_tx_common(txq, bufs, nb_pkts, false);
}

/* This function loopbacks all the received packets.*/
uint16_t
dpaa2_dev_loopback_rx(void *queue,
	struct rte_mbuf **bufs __rte_unused, uint16_t nb_pkts)
{
	/* Function receive frames for a given device and VQ*/
	struct dpaa2_queue *dpaa2_q = queue;
	int ret;
	uint16_t num_rx, num_tx = 0;
	struct dpaa2_dpio_dev *dpio;
	struct qbman_swp *swp;
	struct qbman_fd tx_fd[DPAA2_MAX_PULL_SIZE];
	struct qbman_eq_desc eqdesc;
	struct dpaa2_dev_priv *priv = dpaa2_q->eth_data->dev_private;
	struct dpaa2_queue *tx_q = priv->tx_vq[0];
	/* todo - currently we are using 1st TX queue only for loopback*/

	if (unlikely(!nb_pkts))
		return 0;
	if (tx_q->tx_conf_queue)
		dpaa2_dev_tx_conf(tx_q->tx_conf_queue, 0);

	qbman_eq_desc_clear(&eqdesc);
	qbman_eq_desc_set_no_orp(&eqdesc, DPAA2_EQ_RESP_ERR_FQ);
	qbman_eq_desc_set_response(&eqdesc, 0, 0);
	qbman_eq_desc_set_fq(&eqdesc, tx_q->fqid);
	dpio = dpaa2_dev_rxtx_dpio(dpaa2_q, true);
	if (unlikely(!dpio))
		return 0;
	swp = dpio->sw_portal;
	if (dpaa2_q->napi.dpio)
		nb_pkts = RTE_MIN(nb_pkts, DPAA2_MAX_PULL_SIZE);
	num_rx = dpaa2_dev_prefetch_rx_common(dpaa2_q, tx_fd, NULL, nb_pkts,
		dpaa2_dev_rx_fd_cb, dpaa2_dev_prefetch_next_psr_dummy);
	while (num_tx < num_rx) {
		ret = qbman_swp_enqueue_multiple(swp, &eqdesc, &tx_fd[num_tx],
			NULL, num_rx - num_tx);
		if (unlikely(ret <= 0)) {
			if (ret < 0)
				DPAA2_PMD_DP_DEBUG("Failed(%d) to enqueue loopback frames", ret);
			rte_pause();
			continue;
		}
		num_tx += ret;
	}
	if (priv->tx_conf_type == DPAA2_TX_ABSOLUTE_CONF && num_tx) {
		rte_atomic_fetch_add_explicit(&priv->tx_conf_pending, num_tx,
			rte_memory_order_relaxed);
	}
	if (priv->tx_conf_type == DPAA2_TX_ABSOLUTE_CONF && tx_q->tx_conf_queue)
		dpaa2_dev_tx_conf(tx_q->tx_conf_queue, 0);

	dpaa2_q->rx_pkts += num_rx;
	dpaa2_q->tx_pkts += num_tx;

	return 0;
}
