/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef __JMND2_RXTX_H__
#define __JMND2_RXTX_H__

#include <stdint.h>
#include <rte_memory.h>
#include <rte_mempool.h>
#include <rte_ethdev.h>

#include "jmnd2_common_core.h"
#include "jmnd2_logs.h"
#include "jmnd2.h"
#include "jmnd2_dev_cmds.h"

#define Q_STOPPED_WAIT_LOOP_CNT 10
#define JMND2_NB_QPS_MAX 128
#define JMND2_NB_QUEUES_MAX (JMND2_NB_QPS_MAX * 2)
#define JNET_BURST_MAX 64
#define JMND2_RX_DESCS_PER_LOOP_VEC 8U

struct __rte_packed_begin jmnd2_rqe_bd {
	uint16_t bd_size : 3;
	uint16_t rsv1 : 13;
	uint16_t buf_id;
	uint16_t buf_len;
	uint16_t rsv2;
	uint64_t addr;
} __rte_packed_end;

#define JMND2_RX_CQE_BD_SIZE_MASK 0x7
#define JMND2_RX_CQE_BD_TYPE_MASK (0x3 << 3)

enum jmnd2_rx_cqe_l3_hdr_type {
	JMND2_L3_HDR_TYPE_NONE = 0,
	JMND2_L3_HDR_TYPE_IPV6,
	JMND2_L3_HDR_TYPE_IPV4,
	JMND2_L3_HDR_TYPE_END
};

enum jmnd2_rx_cqe_l4_hdr_type {
	JMND2_L4_HDR_TYPE_NONE = 0,
	JMND2_L4_HDR_TYPE_TCP,
	JMND2_L4_HDR_TYPE_UDP,
	JMND2_L4_HDR_TYPE_TCP_WITHOUT_ACK,
	JMND2_L4_HDR_TYPE_TCP_WITH_ACK,
	JMND2_L4_HDR_TYPE_END
};

enum jmnd2_rx_cqe_tunnel_mode {
	JMND2_RX_NOT_TUNNEL = 0,
	JMND2_RX_TUNNEL_ERROR,
	JMND2_RX_FIRST_FLOOR_TUNNEL,
	JMND2_RX_SECOND_FLOOR_TUNNEL,
	JMND2_RX_TUNNEL_MODE_END
};

#define JMND2_L2_BIT_POS				RTE_BIT32(0)
#define JMND2_IPV4_BIT_POS				RTE_BIT32(1)
#define JMND2_IPV6_BIT_POS				RTE_BIT32(2)
#define JMND2_IP_EXT_BIT_POS			RTE_BIT32(3)
#define JMND2_IPF_BIT_POS				RTE_BIT32(4)
#define JMND2_TCP_BIT_POS				RTE_BIT32(5)
#define JMND2_UDP_BIT_POS				RTE_BIT32(6)
#define JMND2_TUNNEL_IPV4_BIT_POS		RTE_BIT32(7)
#define JMND2_TUNNEL_IPV6_BIT_POS		RTE_BIT32(8)
#define JMND2_TUNNEL_IP_EXT_BIT_POS		RTE_BIT32(9)

struct __rte_packed_begin jmnd2_rq_cqe_32B {
	/* dw0 */
	uint16_t bd_size : 3;
	uint16_t bd_type : 2;
	uint16_t rsv : 2;
	uint16_t wrap_counter : 1;
	uint16_t pkt_err_type : 3;
	uint16_t l4_chksum_ok : 1;
	uint16_t l3_chksum_ok : 1;
	uint16_t l2_type : 2;
	uint16_t ptp_type : 1;
	uint16_t buf_id;

	/* dw1 here bit span byte so not use bit*/
	uint32_t pkt_len : 17;
	uint32_t l4_hdr_type : 3;
	uint32_t l3_hdr_type : 3;
	uint32_t outer_l3_type : 1;
	uint32_t ip_frag : 1;
	uint32_t tunnel_mode : 2;
	uint32_t l2_valid : 1;
	uint32_t outer_ip_ext_opts : 1;
	uint32_t tunnel_ip_ext_opts : 1;
	uint32_t tunnel_l3_type : 1;
	uint32_t ip_ext_opts : 1;

	/* dw2 */
	uint16_t src_port_id : 12;
	uint16_t rsv1 : 4;
	uint16_t pkt_type : 4;
	uint16_t rsv2 : 2;
	uint16_t rss_level : 2;
	uint16_t rss_type : 8;

	/* dw3 */
	uint32_t rss_hash;
	/* dw4 */
	uint32_t timestamp;
	/* dw5 */
	uint16_t vlan_tci;
	uint16_t strip_vlan_tpid : 3;
	uint16_t vlan_strip : 1;
	uint16_t rsv3 : 4;
	uint16_t rx_drop_counter : 8;
	/* dw6 */
	uint32_t metadata0;
	/* dw7 */
	uint32_t metadata1;
} __rte_packed_end;

#define JNET_SQE_BD_SIZE_SHIFT 0

/* Maximum transmit burst for JMND vector mode.  */
#define RTE_JMND2_MAX_TX_BURST 64U
struct __rte_packed_begin jmnd2_sqe_16B {
	/* dw 0 */
	uint16_t bd_size : 3;
	uint16_t rsv0 : 2;
	uint16_t eop : 1;
	uint16_t debug_trace : 1;
	uint16_t rsv1 : 1;
	uint16_t bd_num : 6;
	uint16_t outmost_l3_cksum : 1;
	uint16_t outmost_l4_cksum : 1;
	uint16_t buf_id;
	/* dw 1 */
	uint16_t dst_port : 12;
	uint16_t rsv2 : 3;
	uint16_t dst_port_valid : 1;
	uint16_t buf_len;
	/* dw 2/3 */
	uint64_t addr;
} __rte_packed_end;

struct __rte_packed_begin jmnd2_sq_cqe {
	/* dw 0 */
	uint16_t bd_size : 3;
	uint16_t bd_type : 2;
	uint16_t rsv0 : 2;
	uint16_t wrap_counter : 1;
	uint16_t rsv1 : 8;
	uint16_t buf_id;
	/* dw 1 */
	uint32_t errors;
	/* dw 2 */
	uint32_t rsv2;
	/* dw 3 */
	uint32_t timestamp;
} __rte_packed_end;

#define CQE_SIZE_16B 0
#define CQE_SIZE_32B 1
#define CQE_SIZE_64B 3

#define CQE_TYPE_DATA 0
#define CQE_TYPE_PADDING 1
#define CQE_TYPE_EVT 2
#define SQ_CQE_MULT 4
#define SQ_CQE_PADDING_MASK 0x3
#define SQ_CQE_CACHE_SEGMENTS 0x4
#define SQ_RSV_CNT 2

#define JMND2_CQE_TYPE_INVALID 0x1F
#define JMND2_BYTES_PER_DW 4
#define JMND2_SOP_PADDING_LEN 2
#define JMND2_RX_MAX_DROP_CNT 255
#define JMND2_TX_MAX_SEGS 63

enum {
	JMND2_SQE_TYPE_16B = 0,
	JMND2_SQE_TYPE_32B = 1,
	JMND2_SQE_TYPE_48B = 2,
	JMND2_SQE_TYPE_INVALID = 0xF,
};

enum jmnd2_event_type {
	/* completion group */
	CMD_PATH_COMPLETE = 0x100,
	ADMIN_QUEUE_COMPLETE = 0x101,
	/* error report group */
	RX_REPORT_TEST = 0x300,
	/* data transfer group */
	PTP_TIMESTAMP = 0x400,
};

static inline bool
jmnd2_check_event_signature(struct jmnd_evt_buff *evt_buff)
{
	uint8_t i;
	uint8_t signature = 0;
	uint8_t len = (evt_buff->event_entry_length + JMND_EVT_BUFF_HDR_SIZE) *
		      JMND2_BYTES_PER_DW;
	uint8_t *data = (uint8_t *)evt_buff;

	/* skip wrap_counter when calculating the signature */
	signature ^= (data[0] & 0x7f);

	for (i = 1; i < len; i++)
		signature ^= data[i];

	return signature == 0xff;
}

static inline int
get_rq_cqe_type_size(volatile struct jmnd2_rq_cqe_32B *cqe, uint16_t *bd_size)
{
	uint16_t bd_type = cqe->bd_type;

	if (bd_type != CQE_TYPE_DATA && bd_type != CQE_TYPE_PADDING &&
	    bd_type != CQE_TYPE_EVT)
		return JMND2_CQE_TYPE_INVALID;

	*bd_size = cqe->bd_size;
	return bd_type;
}

static inline int
sq_cqe_is_used(volatile struct jmnd2_sq_cqe *cqe, struct jnet_queue *jq)
{
	uint16_t wrap_cnt = cqe->wrap_counter;

	rte_io_rmb();
	return wrap_cnt == jq->cq_wrap_cnt;
}

static inline int
rq_cqe_is_used(volatile struct jmnd2_rq_cqe_32B *cqe, struct jnet_queue *jq)
{
	uint16_t wrap_cnt = cqe->wrap_counter;
	if (wrap_cnt == jq->cq_wrap_cnt) {
		rte_atomic_thread_fence(rte_memory_order_acquire);
		return 1;
	}
	return 0;
}

static inline void
jmnd2_update_cqe_idx(struct jnet_queue *jq, uint16_t step)
{
	jq->cq_cons_idx += step;
	if (jq->cq_cons_idx >= jq->cq_nentries) {
		jq->cq_cons_idx -= jq->cq_nentries;
		jq->cq_wrap_cnt ^= 1;
		jq->rxq.stats.cq_wrap_stats++;
	}
	jq->cq_doorbell_idx += (step << 1);
}

void jmnd2_set_rxtx_funcs(struct rte_eth_dev *eth_dev);

int jmnd2_rx_queue_mbufs_refill(struct jnet_queue *jq, struct rte_mbuf **cookies, uint16_t num);
void jmnd2_rx_queue_mbufs_release(struct jnet_queue *jq);
const uint32_t *jmnd2_dev_supported_ptypes_get(struct rte_eth_dev *dev,
					       size_t *no_of_elements);

void jmnd2_init_jq_ring(struct rte_eth_dev *dev, uint16_t queue_idx);
int jmnd2_alloc_one_queue(struct rte_eth_dev *dev, uint16_t queue_id, uint16_t queue_nentries,
			  int queue_type, int socket_id);
void jmnd2_free_one_queue(struct rte_eth_dev *dev, uint16_t queue_idx);
int jmnd2_reset_queues(struct rte_eth_dev *dev, uint16_t que_start, uint16_t nb_queues);
int jmnd2_rx_queue_stop(struct rte_eth_dev *eth_dev, uint16_t rx_qid);
int jmnd2_rx_queue_start(struct rte_eth_dev *eth_dev, uint16_t rx_qid);
int jmnd2_tx_queue_stop(struct rte_eth_dev *eth_dev, uint16_t tx_qid);
int jmnd2_tx_queue_start(struct rte_eth_dev *eth_dev, uint16_t tx_qid);
int jmnd2_hw_queues_manage(struct rte_eth_dev *eth_dev, uint16_t cmd_id,
			   uint32_t qid_start, uint16_t nb_queues);

int jmnd2_rx_queue_setup(struct rte_eth_dev *dev, uint16_t rx_queue_id,
			 uint16_t nb_rx_desc, unsigned int socket_id,
			 const struct rte_eth_rxconf *rx_conf,
			 struct rte_mempool *mb_pool);

int jmnd2_rx_queue_setup_finish(struct rte_eth_dev *dev, uint16_t queue_id);

void jmnd2_rx_queue_release(struct rte_eth_dev *dev, uint16_t queue_id);
int jmnd2_tx_queue_setup(struct rte_eth_dev *dev, uint16_t tx_queue_id,
			 uint16_t nb_tx_desc, unsigned int socket_id,
			 const struct rte_eth_txconf *tx_conf);

void jmnd2_tx_queue_release(struct rte_eth_dev *dev, uint16_t queue_id);
int jmnd2_rx_queue_count(void *rx_queue);
int jmnd2_rx_descriptor_status(void *rx_queue, uint16_t offset);
int jmnd2_tx_descriptor_status(void *tx_queue, uint16_t offset);

int jmnd2_rx_burst_mode_get(struct rte_eth_dev *dev, uint16_t queue_id __rte_unused,
			    struct rte_eth_burst_mode *mode);
int jmnd2_tx_burst_mode_get(struct rte_eth_dev *dev, uint16_t queue_id __rte_unused,
			    struct rte_eth_burst_mode *mode);

void jmnd2_rxq_info_get(struct rte_eth_dev *dev, uint16_t rx_queue_id,
			struct rte_eth_rxq_info *qinfo);
void jmnd2_txq_info_get(struct rte_eth_dev *dev, uint16_t tx_queue_id,
			struct rte_eth_txq_info *qinfo);

uint16_t jmnd2_xmit_cleanup(struct jnet_queue *jq, uint16_t num);
uint16_t jmnd2_xmit_pkts(void *tx_queue, struct rte_mbuf **tx_pkts, uint16_t nb_pkts);
uint16_t jmnd2_recv_pkts(void *rx_queue, struct rte_mbuf **rx_pkts, uint16_t nb_pkts);

static inline uint16_t
jmnd2_tx_bds_inflight(struct jnet_queue *jq)
{
	return jq->que_avail_idx - jq->cq_cons_buf_idx;
}

#endif
