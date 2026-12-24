/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_RXTX_H_
#define _NSE_RXTX_H_

#include "nse_lan_tx_rx.h"

#define NSE_ALIGN_RING_DESC	32
#define NSE_MIN_RING_DESC	64
#define NSE_MAX_RING_DESC	8160
#define NSE_DFLT_NUM_CQ_DESC	(2048 * 128)

#define NSE_RX_MAX_BURST	32
#define NSE_TX_MAX_BURST	32
#define NSE_RX_MAX_NSEG		2
#define NSE_TX_MAX_MTU_SEG	8

#define NSE_RING_BASE_ALIGN	128
#define NSE_SUPPORT_CHAIN_NUM	8
#define NSE_RX_MAX_DATA_BUF_SIZE	(16 * 1024 - 128)

#ifdef RTE_LIBRTE_NSE_16BYTE_RX_DESC
#define nse_rx_desc nse_16b_rx_desc
#else
#define nse_rx_desc nse_32b_rx_desc
#endif

struct nse_rx_entry {
	struct rte_mbuf *mbuf;
};

struct nse_rx_queue_stats {
	uint64_t qsrc_cnt[4];
};

struct nse_rx_queue {
	volatile union nse_rx_desc *rx_ring;
	struct rte_mempool *mp;
	const struct rte_memzone *mz;
	rte_iova_t rx_ring_dma;
	struct nse_rx_entry *sw_ring;
	struct rte_mbuf fake_mbuf;
	struct rte_mbuf *rx_stage[NSE_RX_MAX_BURST * 2];
	u16 nb_rx_desc;
	u16 rx_free_thresh;
	u16 rx_tail;
	u16 nb_rx_hold;
	u16 rx_nb_avail;
	u16 rx_next_avail;
	u16 rx_free_trigger;

	struct nse_rx_entry *sw_split_buf;
	struct rte_eth_rxseg_split rxseg[NSE_RX_MAX_NSEG];
	struct rte_mbuf *pkt_first_seg;
	struct rte_mbuf *pkt_last_seg;
	u16 nb_rxseg;

	u16 port_id;
	u16 queue_id;
	u16 reg_idx;
	u16 rx_buf_len;
	u16 rx_hdr_len;
	u16 max_pkt_len;
	u8 crc_len;
	u8 drop_en;
	u64 offloads;
	volatile u8 *qrx_tail;
	struct nse_vsi *vsi;
	bool q_set;
	bool rx_deferred_start;
	struct nse_ring *mng_rx_ring;
	u32 exist_magic;

	void (*rel_mbufs)(struct nse_rx_queue *rxq);

	struct nse_rx_queue_stats stats;
};

struct nse_tx_entry {
	struct rte_mbuf *mbuf;
	u16 next_id;
	u16 last_id;
};

struct nse_txcq_queue {
	volatile struct nse_lan_txcq_desc *desc;
	const struct rte_memzone *mz;
	rte_iova_t dma;
	u32 next_to_clean;
	u32 count;
	u32 size;
	u16 queue_index;
	u16 cq_abs_id;
	u32 generation;
	struct nse_ring *mng_txcq_ring;
	u32 exist_magic;
};

struct nse_tx_queue {
	volatile struct nse_tx_desc *tx_ring;
	const struct rte_memzone *mz;
	rte_iova_t tx_ring_dma;
	struct nse_tx_entry *sw_ring;
	u16 nb_tx_desc;
	u16 tx_tail;
	u16 nb_tx_used;
	u16 last_desc_cleaned;
	u16 nb_tx_free;
	u16 tx_next_dd;
	u16 tx_next_rs;
	u16 tx_free_thresh;
	u16 tx_rs_thresh;
	u8 pthresh;
	u8 hthresh;
	u8 wthresh;

	u16 port_id;
	u16 queue_id;
	u16 reg_idx;
	u64 offloads;
	volatile u8 *qtx_tail;
	struct nse_vsi *vsi;
	bool q_set;
	bool tx_deferred_start;
	struct nse_ring *mng_tx_ring;
	u32 exist_magic;

	void (*rel_mbufs)(struct nse_tx_queue *txq);
};

struct nse_tx_ring_meta {
	u32 q_tnid;	/* Tx-scheduler element identifier */
	u16 q_abs_id;
	u16 q_handle;	/* Relative index of Tx queue within TC */
	u16 vsi_idx;	/* VSI index that Tx queue belongs to */
	u8 tc;		/* TC number that Tx queue belongs to */
};

struct nse_tx_offload_params {
	u64 td_cmd_type_offset_bsz;
	u64 td_tlen;
	u32 cd_tunneling_params;
	u16 cd_l2tag2;
	u16 cd_control;
	u64 cd_qw1;
	u32 header_len;
	u32 tx_flags;
};

#define NSE_TX_FLAGS_TSO		BIT(0)
#define NSE_TX_FLAGS_VLAN	BIT(1)
#define NSE_TX_FLAGS_VLAN_QINQ	BIT(2)
#define NSE_TX_FLAGS_TCSUM	BIT(3)
#define NSE_TX_FLAGS_IPV4	BIT(5)
#define NSE_TX_FLAGS_IPV6	BIT(6)
#define NSE_TX_FLAGS_TUNNEL	BIT(7)

/* The default values of TSO MSS */
#define NSE_MIN_TX_LEN			17
#define NSE_MIN_TSO_MSS			88
#define NSE_MAX_TSO_MSS			8088
#define NSE_MAX_TSO_FRAME_SIZE		262144

#define NSE_SUPPORT_TUNNEL_TYPES	(RTE_MBUF_F_TX_TUNNEL_IPIP | \
					 RTE_MBUF_F_TX_TUNNEL_VXLAN | \
					 RTE_MBUF_F_TX_TUNNEL_VXLAN_GPE | \
					 RTE_MBUF_F_TX_TUNNEL_GENEVE | \
					 RTE_MBUF_F_TX_TUNNEL_GRE)

#define NSE_TX_CKSUM_OFFLOAD_MASK	(RTE_MBUF_F_TX_IPV4 | \
					 RTE_MBUF_F_TX_IPV6 | \
					 RTE_MBUF_F_TX_IP_CKSUM | \
					 RTE_MBUF_F_TX_L4_MASK | \
					 RTE_MBUF_F_TX_TCP_SEG | \
					 RTE_MBUF_F_TX_UDP_SEG | \
					 RTE_MBUF_F_TX_OUTER_IP_CKSUM | \
					 RTE_MBUF_F_TX_OUTER_UDP_CKSUM)

#define NSE_TX_OFFLOAD_MASK	(RTE_MBUF_F_TX_OUTER_IPV6 | \
				 RTE_MBUF_F_TX_OUTER_IPV4 | \
				 RTE_MBUF_F_TX_IPV6 | \
				 RTE_MBUF_F_TX_IPV4 | \
				 RTE_MBUF_F_TX_VLAN | \
				 RTE_MBUF_F_TX_QINQ | \
				 RTE_MBUF_F_TX_IP_CKSUM | \
				 RTE_MBUF_F_TX_L4_MASK | \
				 RTE_MBUF_F_TX_TCP_SEG | \
				 RTE_MBUF_F_TX_UDP_SEG | \
				 RTE_MBUF_F_TX_TUNNEL_MASK | \
				 RTE_MBUF_F_TX_OUTER_IP_CKSUM | \
				 RTE_MBUF_F_TX_OUTER_UDP_CKSUM)

#define NSE_TX_OFFLOAD_NOTSUP_MASK \
		(RTE_MBUF_F_TX_OFFLOAD_MASK ^ NSE_TX_OFFLOAD_MASK)

int nse_rx_queue_start(struct rte_eth_dev *dev, u16 queue_id);
int nse_rx_queue_stop(struct rte_eth_dev *dev, u16 queue_id);
int nse_tx_queue_start(struct rte_eth_dev *dev, u16 queue_id);
int nse_tx_queue_stop(struct rte_eth_dev *dev, u16 queue_id);

int nse_vsi_stop_tx_rings(struct nse_vsi *vsi, bool tdm_stopped);
int nse_vsi_stop_txcq_rings(struct nse_vsi *vsi, bool tdm_stopped);
int nse_vsi_stop_rx_rings(struct nse_vsi *vsi, bool rdm_stopped);

void nse_dev_rx_queue_release(struct rte_eth_dev *dev, u16 qid);
void nse_dev_tx_queue_release(struct rte_eth_dev *dev, u16 qid);
int nse_dev_rx_queue_setup(struct rte_eth_dev *dev, u16 queue_idx, u16 nb_desc,
			   unsigned int socket_id,
			   const struct rte_eth_rxconf *rx_conf,
			   struct rte_mempool *mp);
int nse_dev_tx_queue_setup(struct rte_eth_dev *dev, u16 queue_idx, u16 nb_desc,
			   unsigned int socket_id,
			   const struct rte_eth_txconf *tx_conf);
void nse_dev_rxq_info_get(struct rte_eth_dev *dev, u16 queue_id,
			  struct rte_eth_rxq_info *qinfo);
void nse_dev_txq_info_get(struct rte_eth_dev *dev, u16 queue_id,
			  struct rte_eth_txq_info *qinfo);
int nse_start_queues(struct rte_eth_dev *dev);
void nse_free_queues(struct rte_eth_dev *dev);

int nse_rx_queue_count(void *rx_queue);
int nse_rx_descriptor_status(void *rx_queue, u16 offset);
int nse_tx_descriptor_status(void *tx_queue, u16 offset);
u16 nse_recv_pkts(void *rx_queue, struct rte_mbuf **rx_pkts, u16 nb_pkts);
const u32 *nse_dev_supported_ptypes_get(struct rte_eth_dev *dev,
					size_t *no_of_elements);
void nse_set_rx_function(struct rte_eth_dev *dev);
int nse_rx_burst_mode_get(struct rte_eth_dev *dev, u16 queue_id,
			  struct rte_eth_burst_mode *mode);

u16 nse_xmit_pkts(void *tx_queue, struct rte_mbuf **tx_pkts, u16 nb_pkts);
u16 nse_prep_pkts(void *tx_queue, struct rte_mbuf **tx_pkts, u16 nb_pkts);
void nse_set_tx_function(struct rte_eth_dev *dev);
int nse_tx_done_cleanup(void *tx_queue, u32 free_cnt);
int nse_tx_burst_mode_get(struct rte_eth_dev *dev, u16 queue_id,
			  struct rte_eth_burst_mode *mode);

#endif /* _NSE_RXTX_H_ */
