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

#define JNET_SQE_BD_SIZE_SHIFT 0

/* Maximum transmit burst for JMND vector mode.  */
#define RTE_JMND2_MAX_TX_BURST 64U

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

#define JMND2_SOP_PADDING_LEN 2

enum jmnd2_event_type {
	/* completion group */
	CMD_PATH_COMPLETE = 0x100,
	ADMIN_QUEUE_COMPLETE = 0x101,
	/* error report group */
	RX_REPORT_TEST = 0x300,
	/* data transfer group */
	PTP_TIMESTAMP = 0x400,
};

static inline int
sq_cqe_is_used(volatile struct jmnd2_sq_cqe *cqe, struct jnet_queue *jq)
{
	uint16_t wrap_cnt = cqe->wrap_counter;

	rte_io_rmb();
	return wrap_cnt == jq->cq_wrap_cnt;
}

int jmnd2_rx_queue_mbufs_refill(struct jnet_queue *jq, struct rte_mbuf **cookies, uint16_t num);
void jmnd2_rx_queue_mbufs_release(struct jnet_queue *jq);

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

uint16_t jmnd2_xmit_cleanup(struct jnet_queue *jq, uint16_t num);

#endif
