/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 *
 * Small portions derived from code Copyright(c) 2014-2018 Netronome Systems, Inc.
 * and Copyright(c) 2010-2015 Intel Corporation.
 */
#include <inttypes.h>
#include <stdlib.h>

#include <ethdev_driver.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_malloc.h>
#include <rte_net.h>
#include <rte_string_fns.h>

#include "jmnd2_rxtx.h"
#include "jmnd2_common_chl.h"
#include "jmnd2_hwrm.h"

void
jmnd2_init_jq_ring(struct rte_eth_dev *dev, uint16_t queue_idx)
{
	int queue_type = jnet_get_queue_type(queue_idx);
	struct jnet_queue *jq = jmnd2_get_jnet_queue(dev, queue_idx);
	struct jnet_rx *rxq = NULL;
	struct jnet_tx *txq = NULL;

	if (!jq) {
		JMND2_INIT_LOG(ERR, "port[%u] has no queue[%u], need alloct first.",
			       dev->data->port_id, queue_idx);
		return;
	}

	if (queue_type == JNET_RQ) {
		rxq = &jq->rxq;
		rxq->next_buf_id = 0;
		jq->que_free_cnt = jq->que_nentries - rxq->evt_rsv;
		memset(rxq->mz->addr, 0, rxq->mz->len);
		memset(rxq->mz_cq->addr, 0, rxq->mz_cq->len);
	} else {
		txq = &jq->txq;
		txq->next_buf_id = 0;
		jq->que_free_cnt = jq->que_nentries - SQ_RSV_CNT;
		memset(txq->mz->addr, 0, txq->mz->len);
		memset(txq->mz_cq->addr, 0, txq->mz_cq->len);
	}

	jq->last_evt_seq = 0;
	jq->cq_wrap_cnt = JMND2_CQ_WRAP_CNT;
	jq->cq_cons_idx = 0;
	jq->que_avail_idx = 0;
	jq->cq_doorbell_idx = 0;
	jq->cq_cons_buf_idx = 0;
	memset(jq->que_descx, 0, sizeof(struct que_desc_extra) * jq->que_nentries);
}

/*
 * queue_index: index of queues, even value means rx, odd value means tx;
 *
 * return: 0 -> success
 *         non-0 -> failed
 */
static int
jmnd2_alloc_jq_ring(struct rte_eth_dev *dev, uint16_t queue_index)
{
	char mz_nm[JNET_QUEUE_MAX_NAME_SZ];
	char mz_cq_nm[JNET_QUEUE_MAX_NAME_SZ];
	const struct rte_memzone *mz = NULL;
	const struct rte_memzone *mz_cq = NULL;

	struct jnet_rx *rxq = NULL;
	struct jnet_tx *txq = NULL;
	struct jnet_queue *jq = jmnd2_get_jnet_queue(dev, queue_index);
	int queue_type = jnet_get_queue_type(queue_index);
	int numa_node = dev->device->numa_node;

	snprintf(mz_nm, sizeof(mz_nm), "port%d_q%d", dev->data->port_id, queue_index);
	snprintf(mz_cq_nm, sizeof(mz_cq_nm), "port%d_cq%d", dev->data->port_id, queue_index);

	JMND2_INIT_LOG(DEBUG, "%s queue mem size: 0x%x,cq mem size: 0x%x",
		       mz_nm, jq->que_ring_mem_size, jq->cq_ring_mem_size);

	mz = rte_memzone_reserve_aligned(mz_nm, jq->que_ring_mem_size, numa_node,
					 RTE_MEMZONE_IOVA_CONTIG, JNET_QUEUE_ADDR_ALIGN);
	if (mz == NULL) {
		JMND2_INIT_LOG(ERR, "fail to alloc mz_nm:%s! mem size:0x%x.",
			       mz_nm, jq->que_ring_mem_size);
		return -ENOMEM;
	}
	mz_cq = rte_memzone_reserve_aligned(mz_cq_nm, jq->cq_ring_mem_size, numa_node,
					    RTE_MEMZONE_IOVA_CONTIG, JNET_QUEUE_ADDR_ALIGN);
	if (mz_cq == NULL) {
		rte_memzone_free(mz);
		JMND2_INIT_LOG(ERR, "fail to alloc mz_cq_nm:%s! mem size:0x%x.",
			       mz_cq_nm, jq->cq_ring_mem_size);
		return -ENOMEM;
	}

	JMND2_INIT_LOG(DEBUG, "%s q addr %p,iova: 0x%" PRIx64, mz_nm, mz->addr, mz->iova);
	JMND2_INIT_LOG(DEBUG, "%s cq addr %p,iova: 0x%" PRIx64, mz_cq_nm, mz_cq->addr, mz_cq->iova);

	if (queue_type == JNET_RQ) {
		rxq = &jq->rxq;
		rxq->rxq_ring_addr = mz->addr;
		rxq->rxq_ring_mem_iova = mz->iova;
		rxq->cq_ring_addr = mz_cq->addr;
		rxq->cq_ring_mem_iova = mz_cq->iova;
		rxq->port_id = dev->data->port_id;
		rxq->mz = mz;
		rxq->mz_cq = mz_cq;
		rxq->queue_id = queue_index / 2;
		rxq->evt_rsv = JNET_EQ_SIZE;
	} else {
		txq = &jq->txq;
		txq->txq_ring_addr = mz->addr;
		txq->txq_ring_mem_iova = mz->iova;
		txq->cq_ring_addr = mz_cq->addr;
		txq->cq_ring_mem_iova = mz_cq->iova;
		txq->port_id = dev->data->port_id;
		txq->mz = mz;
		txq->mz_cq = mz_cq;
		txq->queue_id = queue_index / 2;
	}

	jmnd2_init_jq_ring(dev, queue_index);
	return 0;
}

/*
 * queue_id: index of (tx or rx) queues;
 * queue_nentries: number of 16B entries;
 * queue_type: tx or rx;
 *
 * return: 0 -> alloc success
 *         non-0 -> alloc failed
 */
int
jmnd2_alloc_one_queue(struct rte_eth_dev *dev, uint16_t queue_id, uint16_t queue_nentries,
		      int queue_type, int socket_id)
{
	char jq_name[JNET_QUEUE_MAX_NAME_SZ];
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jnet_queue *jq = NULL;
	int ret = 0;
	uint32_t size = 0;
	uint16_t rsv_entries, que_nentries;
	uint32_t q_idx;

	if (queue_nentries > hw->max_queue_size) {
		JMND2_INIT_LOG(ERR, "err queue_nentries exceeds the HW capability! (%u>%u).",
			       queue_nentries, hw->max_queue_size);
		queue_nentries = hw->max_queue_size;
	}

	if (!rte_is_power_of_2(queue_nentries))
		queue_nentries = rte_align32pow2(queue_nentries);

	que_nentries = queue_nentries <= JMND2_MAX_QSIZE ? queue_nentries : JMND2_MAX_QSIZE;

	if (queue_type == JNET_RQ) {
		rsv_entries = JMND2_RX_DESCS_PER_LOOP_VEC;
		q_idx = 2 * queue_id;
	} else {
		rsv_entries = 0;
		q_idx = 2 * queue_id + 1;
	}

	snprintf(jq_name, sizeof(jq_name), "port%d_q%d", dev->data->port_id, q_idx);
	size = RTE_ALIGN_CEIL(sizeof(struct jnet_queue) + (que_nentries + rsv_entries) *
								  sizeof(struct que_desc_extra),
			      RTE_CACHE_LINE_SIZE);
	jq = rte_zmalloc_socket(jq_name, size, RTE_CACHE_LINE_SIZE, socket_id);
	if (jq == NULL) {
		JMND2_INIT_LOG(ERR, "%s alloc jq failed!! need mem size:0x%x.", jq_name, size);
		return -ENOMEM;
	}
	jq->que_nentries = que_nentries;
	jq->hw = hw;
	jq->queue_index = q_idx;
	jq->cq_wrap_cnt = JMND2_CQ_WRAP_CNT;
	jq->que_avail_idx = 0;
	if (rte_eal_iova_mode() == RTE_IOVA_VA)
		jq->mbuf_addr_offset = offsetof(struct rte_mbuf, buf_addr);
	else
		jq->mbuf_addr_offset = offsetof(struct rte_mbuf, buf_iova);
	jq->doorbell_addr = (uint32_t *)hw->cfg.p_net_cfg_space;
	jq->swq_started = 0;

	/* HW device's default rq/sq and rcq/tcq ring entry base size are both 16B and
	 * HW device allowed max rcq/tcq nentries is 32K. Due to 64B rx cqe supporting,
	 * rcq ring size should be 4*rq ring size (max rq/sq ring size is 8K * 16B).
	 */

	if (queue_type == JNET_RQ) {
		jq->que_ring_mem_size = jq->que_nentries * JNET_RQ_BD_SZ;
		/* PMD: rcq nentries should be 2*rq nentries for 64B rx cqe supporting. */
		jq->cq_nentries = jq->que_nentries * 2;
		jq->cq_ring_mem_size = (jq->cq_nentries + rsv_entries) * JNET_RCQ_BD_SZ;
		dev->data->rx_queues[queue_id] = jq;
	} else {
		/* HW device's default sq and scq ring entry base size are both 16B. */
		jq->que_nentries = queue_nentries;
		jq->que_ring_mem_size = jq->que_nentries * JNET_SQ_BD_SZ;
		/* Due to the need to support CQE padding, the TX CQE will */
		/* be 4 times the size of the SQE. */
		jq->cq_nentries = jq->que_nentries * SQ_CQE_MULT;
		jq->cq_ring_mem_size = jq->cq_nentries * JNET_SCQ_BD_SZ;
		dev->data->tx_queues[queue_id] = jq;
	}

	ret = jmnd2_alloc_jq_ring(dev, q_idx);
	if (ret)
		goto free_jq;

	ret = jmnd2_hw_queues_manage(dev, JMND_OPC_CREATE_QUEUE, q_idx, 1);
	if (ret)
		goto free_jq;

	JMND2_INIT_LOG(DEBUG,
		       "setup queue: %s on socket %d, queue_size =%u, queue type=%u done.",
		       jq_name, socket_id, queue_nentries, queue_type);
	return 0;

free_jq:
	jmnd2_free_one_queue(dev, q_idx);
	JMND2_INIT_LOG(ERR,
		"setup queue: %s on socket %d, queue_size =%u, queue type=%u failed.(ret=%d).",
		jq_name, socket_id, queue_nentries, queue_type, ret);
	return ret;
}

void
jmnd2_free_one_queue(struct rte_eth_dev *dev, uint16_t queue_idx)
{
	struct jnet_queue *jq = jmnd2_get_jnet_queue(dev, queue_idx);
	int queue_type = jnet_get_queue_type(queue_idx);

	if (jq == NULL)
		return;

	/* free jq ring mem*/
	if (queue_type == JNET_RQ) {
		rte_memzone_free(jq->rxq.mz);
		rte_memzone_free(jq->rxq.mz_cq);
		dev->data->rx_queues[queue_idx / 2] = NULL;
	} else {
		rte_memzone_free(jq->txq.mz);
		rte_memzone_free(jq->txq.mz_cq);
		dev->data->tx_queues[queue_idx / 2] = NULL;
	}

	/* free jq mem */
	rte_free(jq);
}

int
jmnd2_reset_queues(struct rte_eth_dev *dev, uint16_t que_start, uint16_t nb_queues)
{
	uint16_t q_idx, max_free_cnt;
	int queue_type;
	struct jnet_queue *jq = NULL;

	for (q_idx = que_start; q_idx < (que_start + nb_queues); q_idx++) {
		jq = jmnd2_get_jnet_queue(dev, q_idx);
		queue_type = jnet_get_queue_type(q_idx);

		if (queue_type == JNET_TQ) {
			jmnd2_xmit_cleanup(jq, jq->que_nentries - jq->que_free_cnt);
			max_free_cnt = jq->que_nentries - SQ_RSV_CNT;
		} else {
			jmnd2_rx_queue_mbufs_release(jq);
			max_free_cnt = jq->que_nentries - jq->rxq.evt_rsv;
		}

		if (jq->que_free_cnt != max_free_cnt)
			JMND2_DRV_LOG(WARNING,
				"port%u que%u reset, free_cnt:%u not equal to max_free_cnt:%u",
				dev->data->port_id, q_idx, jq->que_free_cnt, max_free_cnt);

		jmnd2_init_jq_ring(dev, jq->queue_index);
	}

	return 0;
}

static void
fill_io_q_contex(struct rte_eth_dev *eth_dev, struct jnet_queue *jq,
				 struct jmnd_cmd_io_q_context *ctx)
{
	int queue_type = jnet_get_queue_type(jq->queue_index);
	const struct rte_memzone *mz = NULL;
	const struct rte_memzone *mz_cq = NULL;

	if (queue_type == JNET_RQ) {
		mz = jq->rxq.mz;
		mz_cq = jq->rxq.mz_cq;
		ctx->queue_size = jq->que_nentries;
		ctx->cq_size = jq->cq_nentries * 2;
		if (eth_dev->data->dev_conf.intr_conf.rxq)
			ctx->queue_vec = jq->queue_index / 2 + 1;
		else
			ctx->queue_vec = 0xFFFF;
	} else {
		mz = jq->txq.mz;
		mz_cq = jq->txq.mz_cq;
		ctx->queue_size = jq->que_ring_mem_size / JNET_HW_BD_BASESIZE;
		ctx->cq_size = jq->cq_ring_mem_size / JNET_HW_BD_BASESIZE;
		ctx->queue_vec = 0xFFFF;
	}

	ctx->qid = jq->queue_index; /* Rx and Tx are distinguished by parity */
	ctx->event_credit = JNET_EQ_SIZE;
	if (rte_eal_iova_mode() == RTE_IOVA_VA) {
		ctx->sq_base = (uint64_t)mz->addr;
		ctx->cq_base = (uint64_t)mz_cq->addr;
	} else {
		ctx->sq_base = mz->iova;
		ctx->cq_base = mz_cq->iova;
	}
}

int
jmnd2_hw_queues_manage(struct rte_eth_dev *eth_dev, uint16_t cmd_id,
		       uint32_t qid_start, uint16_t nb_queues)
{
	int i, ret = 0;
	struct jnet_queue *jq;
	uint32_t *op_data;
	struct jmnd_cmd_io_q_context *op_ctx;
	struct jmnd_cmd_io_queue_result *out_result;

	struct jmnd_cmd_input_header *cmd_in = NULL;
	uint32_t in_len = sizeof(struct jmnd_cmd_input_header);
	struct jmnd_cmd_output_header *cmd_out = NULL;
	uint32_t out_len = sizeof(struct jmnd_cmd_output_header);
	uint32_t expect_out_len = 0;

	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);

	if (cmd_id < JMND_OPC_CREATE_QUEUE ||
	    cmd_id > JMND_OPC_GET_QUEUE_STATE) {
		JMND2_DRV_LOG(ERR, "port %u hwq mng unsupported cmd(0x%x) !!",
			      eth_dev->data->port_id, cmd_id);
		return -EINVAL;
	}

	if (nb_queues == 0 || qid_start + nb_queues > JMND2_NB_QUEUES_MAX) {
		JMND2_DRV_LOG(ERR, "port %u hwq mng failed! qid_start %u, nb_queues %u.",
			      eth_dev->data->port_id, qid_start, nb_queues);
		return -EINVAL;
	}

	in_len += (cmd_id == JMND_OPC_CREATE_QUEUE ?
		   nb_queues * sizeof(struct jmnd_cmd_io_q_context) :
		   nb_queues * sizeof(uint32_t));
	out_len += (nb_queues * sizeof(struct jmnd_cmd_io_queue_result));
	expect_out_len = out_len;

	cmd_in = calloc(1, in_len);
	cmd_out = calloc(1, out_len);
	if (cmd_in == NULL || cmd_out == NULL) {
		JMND2_DRV_LOG(ERR, "port %u hwq mng alloc cmd buf failed",
			      eth_dev->data->port_id);
		ret = -ENOMEM;
		goto out;
	}

	op_data = (uint32_t *)jmnd_cmd_in_data(cmd_in);
	op_ctx = (struct jmnd_cmd_io_q_context *)op_data;
	cmd_in->command_id = cmd_id;
	cmd_in->command_op = nb_queues;

	out_result = (struct jmnd_cmd_io_queue_result *)jmnd_cmd_out_data(cmd_out);

	for (i = 0; i < nb_queues; i++) {
		if (cmd_id == JMND_OPC_CREATE_QUEUE) {
			jq = jmnd2_get_jnet_queue(eth_dev, qid_start + i);
			fill_io_q_contex(eth_dev, jq, &op_ctx[i]);
		} else {
			op_data[i] = qid_start + i;
		}
	}

	ret = jmnd2_cmd_send_bcr(priv->pub_data->cmd_channel, cmd_in, in_len, cmd_out, &out_len);
	if (ret != 0 || out_len != expect_out_len || cmd_out->status != 0) {
		JMND2_DRV_LOG(ERR, "port %u mng hwq failed(cmd=0x%x), ret=%d, out: %u, %u--%u.",
			      eth_dev->data->port_id, cmd_in->command_id, ret, cmd_out->status,
			      out_len, expect_out_len);
		ret = -EIO;
		goto out;
	}

	for (i = 0; i < nb_queues; i++) {
		if (out_result[i].op_result != JMND_QUEUE_OP_SUCCESS) {
			JMND2_DRV_LOG(ERR, "p-q %u-%u cmd 0x%x err! op_result:%u, hw state:%u.",
				      eth_dev->data->port_id, out_result[i].qid,
				      cmd_in->command_id, out_result[i].op_result,
				      out_result[i].state);
			ret = -EIO;
			goto out;
		}

		if (cmd_id == JMND_OPC_GET_QUEUE_STATE)
			JMND2_DRV_LOG(DEBUG, "port %u que %u hw state:%u.",
				      eth_dev->data->port_id, qid_start + i,
				      out_result[i].state);
	}

out:
	free(cmd_in);
	free(cmd_out);
	return ret;
}

int
jmnd2_rx_queue_setup(struct rte_eth_dev *dev, uint16_t rx_queue_id,
		     uint16_t nb_rx_desc, unsigned int socket_id,
		     const struct rte_eth_rxconf *rx_conf, struct rte_mempool *mb_pool)
{
	int ret;
	struct jnet_queue *jq;
	struct jnet_rx *rxq;
	uint32_t data_room_size;
	uint16_t buffer_size;
	uint64_t offloads;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	JMND2_INIT_FUNC_TRACE();

	if (dev->data->rx_queues[rx_queue_id] != NULL) {
		JMND2_INIT_LOG(ERR, "rx queue is exist! (port=%u queue=%u).",
			       dev->data->port_id, rx_queue_id);
		return -EINVAL;
	}

	if (nb_rx_desc < JMND2_MIN_QSIZE) {
		JMND2_INIT_LOG(ERR,
			       "Unsupported rx ring size: %u,min size: %u (port=%u queue=%u).",
			       nb_rx_desc, JMND2_MIN_QSIZE, dev->data->port_id, rx_queue_id);
		return -EINVAL;
	}

	data_room_size = rte_pktmbuf_data_room_size(mb_pool);
	if (data_room_size < (uint32_t)RTE_PKTMBUF_HEADROOM + JMND2_MIN_RX_BUFSIZE) {
		JMND2_INIT_LOG(ERR,
			"Unsupported rx mbuf data room: %u, min: %u (port=%u queue=%u).",
			data_room_size,
			(uint32_t)RTE_PKTMBUF_HEADROOM + JMND2_MIN_RX_BUFSIZE,
			dev->data->port_id, rx_queue_id);
		return -EINVAL;
	}
	buffer_size = (uint16_t)(data_room_size - RTE_PKTMBUF_HEADROOM);

	if (JMND2_MRU((uint32_t)dev->data->mtu) > buffer_size) {
		JMND2_INIT_LOG(ERR,
			       "Rx buf size %u < MRU %u (port=%u queue=%u).",
			       buffer_size, JMND2_MRU((uint32_t)dev->data->mtu),
			       dev->data->port_id, rx_queue_id);
		return -ENOTSUP;
	}

	ret = jmnd2_alloc_one_queue(dev, rx_queue_id, nb_rx_desc, JNET_RQ, socket_id);
	if (ret)
		return ret;

	jq = dev->data->rx_queues[rx_queue_id];

	rxq = &jq->rxq;
	rxq->mpool = mb_pool;
	rxq->rx_deferred_start = rx_conf->rx_deferred_start;

	rxq->rx_free_thresh = RTE_MIN((uint16_t)(rte_align32pow2(nb_rx_desc) >> 2),
				      (uint16_t)JNET_BURST_MAX);

	if (jq->hw->features.netdev & JMND2_NETDEV_F_SOP_PADDING)
		rxq->rx_offset_padding = JMND2_SOP_PADDING_LEN;
	else
		rxq->rx_offset_padding = 0;

	if (!rxq->rx_deferred_start)
		jq->swq_started = 1;

	offloads = dev->data->dev_conf.rxmode.offloads | rx_conf->offloads;

	JMND2_INIT_LOG_RAW(INFO, "port %u rx queue %u rx free thresh %d, offloads 0x%" PRIx64 ".",
		       dev->data->port_id, rx_queue_id, rxq->rx_free_thresh, offloads);

	return 0;
}

static void
jmnd2_rx_queue_rqe_init(struct jnet_queue *jq)
{
	uint32_t i;
	struct jmnd2_rqe_bd *rqe_base = jq->rxq.rxq_ring_addr;
	struct que_desc_extra *dxp;

	for (i = 0; i < jq->que_nentries + JMND2_RX_DESCS_PER_LOOP_VEC; i++) {
		dxp = &jq->que_descx[i];
		dxp->cookie = &jq->rxq.fake_mbuf;
		if (i < jq->que_nentries) {
			rqe_base[i].buf_len = rte_pktmbuf_data_room_size(jq->rxq.mpool) -
					      RTE_PKTMBUF_HEADROOM;
			rqe_base[i].buf_id = i;
		}
	}
}

int
jmnd2_rx_queue_setup_finish(struct rte_eth_dev *dev, uint16_t queue_id)
{
	struct jnet_queue *jq = dev->data->rx_queues[queue_id];
	struct jnet_rx *rxq = &jq->rxq;
	uint16_t free_cnt = jq->que_free_cnt;
	struct rte_mbuf **pkts;
	int ret, i;

	jmnd2_rx_queue_rqe_init(jq);

	pkts = malloc(sizeof(*pkts) * free_cnt);
	if (pkts == NULL) {
		JMND2_INIT_LOG(ERR, "alloc mbuf array failed (port=%u queue=%u)",
			       dev->data->port_id, queue_id);
		return -ENOMEM;
	}

	ret = rte_pktmbuf_alloc_bulk(rxq->mpool, pkts, free_cnt);
	if (ret == 0) {
		ret = jmnd2_rx_queue_mbufs_refill(jq, pkts, free_cnt);
		if (unlikely(ret != 0)) {
			for (i = 0; i < free_cnt; i++)
				rte_pktmbuf_free(pkts[i]);
			JMND2_INIT_LOG(ERR, "rx fill bufs failed (port=%u queue=%u)",
				       dev->data->port_id, queue_id);
			free(pkts);
			return ret;
		}
		JMND2_INIT_LOG(DEBUG, "Allocated %d bufs done !(port=%u queue=%u)", free_cnt,
			       dev->data->port_id, queue_id);
	} else {
		JMND2_INIT_LOG(ERR, "Allocated %d bufs failed (port=%u queue=%u)", free_cnt,
			       dev->data->port_id, queue_id);
	}
	free(pkts);
	return ret;
}

void
jmnd2_rx_queue_release(struct rte_eth_dev *dev, uint16_t queue_id)
{
	struct jnet_queue *jq = dev->data->rx_queues[queue_id];
	struct jnet_rx *rxq = &jq->rxq;

	JMND2_INIT_FUNC_TRACE();
	rte_memzone_free(rxq->mz);
	rte_memzone_free(rxq->mz_cq);
	rte_free(jq);
}

int
jmnd2_tx_queue_setup(struct rte_eth_dev *dev, uint16_t tx_queue_id,
		     uint16_t nb_tx_desc, unsigned int socket_id,
		     const struct rte_eth_txconf *tx_conf)
{
	int ret;
	struct jnet_queue *jq;
	struct jnet_tx *txq;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	JMND2_INIT_FUNC_TRACE();

	if (dev->data->tx_queues[tx_queue_id] != NULL) {
		JMND2_INIT_LOG(ERR, "tx queue is exist!! (port=%u,tx_queue_id=%u).",
			       dev->data->port_id, tx_queue_id);
		return -EINVAL;
	}

	if (nb_tx_desc < JMND2_MIN_QSIZE) {
		JMND2_INIT_LOG(ERR,
			       "Unsupported tx ring size: %u,min size: %u (port=%u queue=%u).",
			       nb_tx_desc, JMND2_MIN_QSIZE, dev->data->port_id, tx_queue_id);
		return -EINVAL;
	}

	ret = jmnd2_alloc_one_queue(dev, tx_queue_id, nb_tx_desc, JNET_TQ, socket_id);
	if (ret)
		return ret;
	jq = dev->data->tx_queues[tx_queue_id];
	txq = &jq->txq;
	txq->tx_free_thresh = RTE_MIN(rte_align32pow2(nb_tx_desc) / 4, RTE_JMND2_MAX_TX_BURST);
	txq->tx_deferred_start = tx_conf->tx_deferred_start;
	txq->offloads = dev->data->dev_conf.txmode.offloads | tx_conf->offloads;

	JMND2_INIT_LOG_RAW(INFO, "port %u tx queue %u tx free thresh %d, offloads 0x%" PRIx64 ".",
		       dev->data->port_id, tx_queue_id, txq->tx_free_thresh, txq->offloads);

	if (!txq->tx_deferred_start)
		jq->swq_started = 1;

	return 0;
}

void
jmnd2_tx_queue_release(struct rte_eth_dev *dev, uint16_t queue_id)
{
	struct jnet_queue *jq = dev->data->tx_queues[queue_id];
	struct jnet_tx *txq = &jq->txq;

	JMND2_INIT_FUNC_TRACE();
	rte_memzone_free(txq->mz);
	rte_memzone_free(txq->mz_cq);
	rte_free(jq);
}

int
jmnd2_rx_queue_start(struct rte_eth_dev *eth_dev, uint16_t rx_qid)
{
	int ret = 0;
	uint32_t q_idx = 2 * rx_qid;
	struct jnet_queue *jq = eth_dev->data->rx_queues[rx_qid];
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	ret = jmnd2_rx_queue_setup_finish(eth_dev, rx_qid);
	if (ret != 0)
		return ret;

	ret = jmnd2_hwrm_queue_enable(hw, q_idx, 1);
	if (ret) {
		jmnd2_rx_queue_mbufs_release(jq);
		jmnd2_init_jq_ring(eth_dev, q_idx);
		return ret;
	}

	/* Sends db before swq started, prevents multi-cores
	 * from operating on the same queue in parallel.
	 */
	jnet_doorbell_rq(jq);
	eth_dev->data->rx_queue_state[rx_qid] = RTE_ETH_QUEUE_STATE_STARTED;
	jq->swq_started = 1;
	return 0;
}

int
jmnd2_rx_queue_stop(struct rte_eth_dev *eth_dev, uint16_t rx_qid)
{
	int ret;
	uint32_t q_idx = 2 * rx_qid;
	struct jnet_queue *jq = eth_dev->data->rx_queues[rx_qid];
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	ret = jmnd2_hwrm_queue_enable(hw, q_idx, 0);
	if (ret)
		return ret;

	ret = jmnd2_hw_queues_manage(eth_dev, JMND_OPC_RESET_QUEUE, q_idx, 1);
	if (ret)
		return ret;

	/*Wait for swq_started to take effect to prevent multi-core accessing jq sw resource*/
	rte_delay_ms(1);

	ret = jmnd2_reset_queues(eth_dev, q_idx, 1);
	if (ret) {
		JMND2_DRV_LOG(ERR, "port %u rxq %u resource reset err! ret=%d.",
			      eth_dev->data->port_id, rx_qid, ret);
		return ret;
	}
	eth_dev->data->rx_queue_state[rx_qid] = RTE_ETH_QUEUE_STATE_STOPPED;
	jq->swq_started = 0;
	return 0;
}

int
jmnd2_tx_queue_start(struct rte_eth_dev *eth_dev, uint16_t tx_qid)
{
	int ret = 0;
	uint32_t q_idx = 2 * tx_qid + 1;
	struct jnet_queue *jq = eth_dev->data->tx_queues[tx_qid];
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	ret = jmnd2_hwrm_queue_enable(hw, q_idx, 1);
	if (ret)
		return ret;

	eth_dev->data->tx_queue_state[tx_qid] = RTE_ETH_QUEUE_STATE_STARTED;
	jq->swq_started = 1;
	return 0;
}

int
jmnd2_tx_queue_stop(struct rte_eth_dev *eth_dev, uint16_t tx_qid)
{
	int ret = 0;
	uint32_t q_idx = 2 * tx_qid + 1;
	struct jnet_queue *jq = eth_dev->data->tx_queues[tx_qid];
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	ret = jmnd2_hwrm_queue_enable(hw, q_idx, 0);
	if (ret)
		return ret;

	ret = jmnd2_hw_queues_manage(eth_dev, JMND_OPC_RESET_QUEUE, q_idx, 1);
	if (ret)
		return ret;

	/*Wait for swq_started to take effect to prevent multi-core accessing jq sw resource*/
	rte_delay_ms(1);

	ret = jmnd2_reset_queues(eth_dev, q_idx, 1);
	if (ret) {
		JMND2_DRV_LOG(ERR, "port %u txq %u resource reset err! ret=%d.",
			      eth_dev->data->port_id, tx_qid, ret);
		return ret;
	}
	eth_dev->data->tx_queue_state[tx_qid] = RTE_ETH_QUEUE_STATE_STOPPED;
	jq->swq_started = 0;

	return 0;
}

void
jmnd2_rx_queue_mbufs_release(struct jnet_queue *jq)
{
	uint16_t i, count = 0;
	uint16_t rx_max_free_cnt = jq->que_nentries - jq->rxq.evt_rsv;

	if (jq->que_free_cnt == rx_max_free_cnt)
		goto free_done;

	for (i = 0; i < jq->que_nentries; i++) {
		if (jq->que_descx[i].cookie != NULL &&
		    jq->que_descx[i].cookie != &jq->rxq.fake_mbuf) {
			rte_pktmbuf_free_seg(jq->que_descx[i].cookie);
			jq->que_descx[i].cookie = NULL;
			count++;
		}
	}
	JMND2_DRV_LOG(DEBUG, "port %u rxq %u release mbufs! (used cnt %u,max %u,need free %u).",
		      jq->rxq.port_id, jq->queue_index / 2, jq->que_free_cnt, rx_max_free_cnt,
		      count);
free_done:
	jq->que_avail_idx = 0;
	jq->cq_cons_buf_idx = 0;
	jq->que_free_cnt = rx_max_free_cnt;
}

int
jmnd2_rx_queue_mbufs_refill(struct jnet_queue *jq, struct rte_mbuf **cookies, uint16_t num)
{
	struct que_desc_extra *dxp;
	struct jmnd2_rqe_bd *rqe_base;
	uint16_t head_idx, idx, i = 0;

	if (unlikely(jq->que_free_cnt == 0))
		return -ENOSPC;
	if (unlikely(jq->que_free_cnt < num))
		return -EMSGSIZE;

	head_idx = jq->que_avail_idx & (jq->que_nentries - 1);
	rqe_base = jq->rxq.rxq_ring_addr;

	while (i < num) {
		idx = head_idx & (jq->que_nentries - 1);
		dxp = &jq->que_descx[idx];
		dxp->cookie = cookies[i];
		rqe_base[idx].addr = JMND2_MBUF_ADDR(cookies[i], jq) + cookies[i]->data_off;
		rqe_base[idx].buf_len = cookies[i]->buf_len - RTE_PKTMBUF_HEADROOM;
		rqe_base[idx].buf_id = idx;
		head_idx++;
		i++;
	}
	jq->que_avail_idx += num;
	jq->que_free_cnt = (uint16_t)(jq->que_free_cnt - num);
	return 0;
}

static inline uint16_t
jmnd2_free_send_mbuf(struct jnet_queue *jq, struct que_desc_extra *dxp, uint16_t buf_idx)
{
	struct rte_mbuf *send_mbuf;
	uint16_t step = 0;

	send_mbuf = dxp->cookie;
	if (likely(send_mbuf != NULL)) {
		step = send_mbuf->nb_segs;
		rte_pktmbuf_free(send_mbuf);
		dxp->cookie = NULL;
	} else {
		JMND2_TX_LOG(ERR, "queue %d-%d buf idx 0x%x mbuf is NULL", jq->txq.port_id,
			     jq->txq.queue_id, buf_idx);
	}

	return step;
}

static inline uint16_t
jmnd2_xmit_free_bufs_inorder(struct jnet_queue *jq, uint16_t used_idx, uint16_t last_buf_id,
			     uint16_t buf_id)
{
	struct que_desc_extra *dxp;
	uint16_t i, step = 0;
	uint16_t free_cnt = 0;

	if (unlikely(buf_id >= jq->que_nentries)) {
		JMND2_TX_LOG(ERR, "queue %u-%u cqe idx 0x%x invalid buf_id 0x%x",
			     jq->txq.port_id, jq->txq.queue_id, used_idx, buf_id);
		return 0;
	}

	for (i = last_buf_id; i != buf_id; i = (i + step) & (jq->que_nentries - 1)) {
		dxp = &jq->que_descx[i];
		step = jmnd2_free_send_mbuf(jq, dxp, i);
		if (step == 0)
			return free_cnt;

		free_cnt += step;
	}

	dxp = &jq->que_descx[buf_id];
	step = jmnd2_free_send_mbuf(jq, dxp, buf_id);
	if (step == 0)
		return free_cnt;

	free_cnt += step;
	jq->txq.next_buf_id = (buf_id + step) & (jq->que_nentries - 1);

	if (unlikely(free_cnt > jq->que_nentries)) {
		JMND2_TX_LOG(ERR,
			"queue %d-%d cqe idx 0x%x, invalid free cnt %d,buf idx 0x%x",
			jq->txq.port_id, jq->txq.queue_id, used_idx, free_cnt, buf_id);
		return 0;
	}
	return free_cnt;
}

uint16_t
jmnd2_xmit_cleanup(struct jnet_queue *jq, uint16_t num)
{
	uint16_t used_idx, id, free_cnt = 0;
	uint16_t size = jq->cq_nentries;
	struct jmnd2_sq_cqe *cqe = jq->txq.cq_ring_addr;
	uint16_t entry_free_cnt;
	int nb = num;
	uint16_t next_buf_id;
	uint16_t padding_step;

	used_idx = jq->cq_cons_idx;
	while (nb > 0 && (jq->que_free_cnt + free_cnt < jq->que_nentries) &&
	       sq_cqe_is_used(&cqe[used_idx], jq)) {
		if (cqe[used_idx].bd_type == CQE_TYPE_PADDING) {
			padding_step =
				SQ_CQE_CACHE_SEGMENTS - (used_idx & SQ_CQE_PADDING_MASK);
			used_idx += padding_step;
			if (used_idx >= size) {
				used_idx -= size;
				jq->cq_wrap_cnt ^= 1;
				jq->txq.stats.cq_wrap_stats++;
			}
			jq->cq_doorbell_idx += padding_step;
			continue;
		}
		next_buf_id = jq->txq.next_buf_id;
		id = cqe[used_idx].buf_id;
		if (unlikely(id >= jq->que_nentries)) {
			JMND2_TX_LOG(ERR, "queue %u-%u cqe idx 0x%x invalid buf_id 0x%x",
				     jq->txq.port_id, jq->txq.queue_id, used_idx, id);
			break;
		}
		entry_free_cnt = jmnd2_xmit_free_bufs_inorder(jq, used_idx, next_buf_id, id);
		free_cnt += entry_free_cnt;
		nb -= entry_free_cnt;
		used_idx++;
		if (used_idx >= size) {
			used_idx -= size;
			jq->cq_wrap_cnt ^= 1;
			jq->txq.stats.cq_wrap_stats++;
		}
		jq->cq_doorbell_idx++;
	}

	jq->cq_cons_idx = used_idx;
	jq->que_free_cnt += free_cnt;
	jq->cq_cons_buf_idx += free_cnt;

	return jq->que_free_cnt;
}
