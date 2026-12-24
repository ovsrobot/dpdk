/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <ethdev_driver.h>
#include <rte_mbuf.h>
#include <rte_mbuf_ptype.h>

#include "nse_type.h"
#include "nse_ethdev.h"
#include "nse_rxtx.h"
#include "nse_common.h"
#include "nse_lib.h"
#include "nse_sched.h"
#include "nse_logs.h"
#include "nse_hw_reg.h"

static int
nse_vsi_cfg_rx_ring(struct nse_ring *ring)
{
	struct nse_vsi *vsi = ring->vsi;
	struct nse_hw *hw = vsi->hw;
	int err = 0;

	err = nse_setup_lan_rxq_ctx(ring);
	if (err) {
		nse_err(hw,
			"[%s] FAIL: setup_rx_ctx(), VSI(abs_id=%d, rel_id=%d) TXQ(idx=%d)",
			__func__, vsi->vsi_abs_num, vsi->vsi_rel_num, ring->q_index);
		return -EIO;
	}

	return 0;
}

static int
nse_vsi_stop_rx_ring(struct nse_ring *ring, bool rdm_stopped)
{
	u16 rxq_abs_id = ring->pf->lan_rxq_space_start + ring->reg_idx;
	struct nse_vsi *vsi = ring->vsi;
	int status;

	if (rdm_stopped || !ring->enabled)
		goto skip_aq_cmd;

	status = nse_disable_lan_rxq(ring, rxq_abs_id,
				     ring->already_in_irqll ? ring->irqll_msix :
				    NSE_IRQLL_INVALD_MSIX);
	if (status) {
		nse_err_s(vsi->hw, status, "[%s] FAIL: disable_lan_rxq(), "
			  "vsi (rel_id=%d, abs_id=%d), rxq (idx=%d, abs_id=%d)",
			  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num,
			  ring->q_index, rxq_abs_id);
		return -EIO;
	}

skip_aq_cmd:
	ring->already_in_irqll = false;
	ring->enabled = false;

	return 0;
}

static int
nse_vsi_start_rx_ring(struct nse_ring *ring)
{
	u16 rxq_abs_id = ring->pf->lan_rxq_space_start + ring->reg_idx;
	struct nse_vsi *vsi = ring->vsi;
	int status;

	status = nse_enable_lan_rxq(ring, rxq_abs_id, ring->irqll_msix);
	if (status) {
		nse_err_s(vsi->hw, status, "[%s] FAIL: enable_lan_rxq(), "
			  "vsi (rel_id=%d, abs_id=%d), rxq (idx=%d, abs_id=%d)",
			  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num,
			  ring->q_index, rxq_abs_id);
		return -EIO;
	}

	if (ring->need_irqll)
		ring->already_in_irqll = true;
	else
		ring->already_in_irqll = false;

	ring->enabled = true;

	return 0;
}

static struct nse_ring *
nse_vsi_get_txcq_ring_by_idx(struct nse_vsi *vsi, u16 q_idx)
{
	struct nse_hw *hw = vsi->hw;

	if (q_idx >= vsi->alloc_txcq) {
		nse_err(hw, "[%s] BAD: txcq_ring index(%d) is out of range(%d)",
			__func__, q_idx, vsi->alloc_txcq);
		return NULL;
	}
	if (!vsi->txcq_rings || !vsi->txcq_rings[q_idx]) {
		nse_err(hw, "[%s] BAD: txcq_ring is not allocated", __func__);
		return NULL;
	}

	return vsi->txcq_rings[q_idx];
}

static int
nse_vsi_cfg_txcq_ring(struct nse_vsi *vsi, struct nse_ring *txcq_ring)
{
	int ret;

	if (!txcq_ring->dma) {
		nse_err(vsi->hw, "[%s] BAD: txcq_ring->dma not set, "
			"VSI(abs_id=%d, rel_id=%d) LAN-TXCQ(idx=%d, abs_id=%d)",
			__func__, vsi->vsi_abs_num, vsi->vsi_rel_num,
			txcq_ring->q_index, txcq_ring->abs_id);
		return -EINVAL;
	}

	ret = nse_setup_lan_txcq_ctx(txcq_ring);
	if (ret) {
		nse_err(vsi->hw, "[%s] FAIL: setup_lan_txcq_ctx(), "
			"VSI(abs_id=%d, rel_id=%d) LAN-TXCQ(idx=%d, abs_id=%d)",
			__func__, vsi->vsi_abs_num, vsi->vsi_rel_num,
			txcq_ring->q_index, txcq_ring->abs_id);
		return -EIO;
	}

	return 0;
}

static int
nse_vsi_cfg_txcq_ring_by_idx(struct nse_vsi *vsi, u16 q_idx)
{
	struct nse_ring *ring;

	if (!vsi->sw_conf.lan_tx_use_cq)
		return 0;

	ring = nse_vsi_get_txcq_ring_by_idx(vsi, q_idx);
	if (!ring)
		return -EINVAL;

	return nse_vsi_cfg_txcq_ring(vsi, ring);
}

static int
nse_vsi_stop_txcq_ring(struct nse_vsi *vsi, struct nse_ring *ring, bool tdm_stopped)
{
	int ret = 0;

	if (!vsi->sw_conf.lan_tx_use_cq)
		return 0;

	if (tdm_stopped || !ring->enabled)
		goto skip_aq_cmd;

	ret = nse_disable_lan_txcq(ring, ring->abs_id,
				   ring->already_in_irqll ? ring->irqll_msix :
				    NSE_IRQLL_INVALD_MSIX);
	if (ret) {
		nse_err(vsi->hw,
			"[%s] FAIL: disable_lan_txcq(), "
			"vsi (rel_id=%d, abs_id=%d), txcq(idx=%d, abs_id=%d)",
			__func__, vsi->vsi_rel_num, vsi->vsi_abs_num,
			ring->q_index, ring->abs_id);
		return -EIO;
	}

skip_aq_cmd:
	ring->already_in_irqll = false;
	ring->enabled = false;

	return 0;
}

static int
nse_vsi_stop_txcq_ring_by_idx(struct nse_vsi *vsi, u16 q_idx, bool tdm_stopped)
{
	struct nse_ring *ring;

	if (!vsi->sw_conf.lan_tx_use_cq)
		return 0;

	ring = nse_vsi_get_txcq_ring_by_idx(vsi, q_idx);
	if (!ring)
		return -EINVAL;

	return nse_vsi_stop_txcq_ring(vsi, ring, tdm_stopped);
}

static int
nse_vsi_start_txcq_ring(struct nse_vsi *vsi, struct nse_ring *ring)
{
	int ret = 0;

	ret = nse_enable_lan_txcq(ring, ring->abs_id, ring->irqll_msix);
	if (ret) {
		nse_err(vsi->hw, "[%s] FAIL: enable_lan_txcq(), "
			"vsi (rel_id=%d, abs_id=%d), rxq (idx=%d, abs_id=%d)",
			__func__, vsi->vsi_rel_num, vsi->vsi_abs_num,
			ring->q_index, ring->abs_id);
		return -EIO;
	}

	if (ring->need_irqll)
		ring->already_in_irqll = true;
	else
		ring->already_in_irqll = false;

	ring->enabled = true;

	return 0;
}

static int
nse_vsi_start_txcq_ring_by_idx(struct nse_vsi *vsi, u16 q_idx)
{
	struct nse_ring *ring;

	if (!vsi->sw_conf.lan_tx_use_cq)
		return 0;

	ring = nse_vsi_get_txcq_ring_by_idx(vsi, q_idx);
	if (!ring)
		return -EINVAL;

	return nse_vsi_start_txcq_ring(vsi, ring);
}

static int
nse_vsi_cfg_tx_ring(struct nse_ring *ring)
{
	struct nse_vsi *vsi = ring->vsi;
	struct nse_hw *hw = vsi->hw;
	u32 leaf_node_tnid;
	int status;

	/* write TXQ context*/
	status = nse_setup_lan_txq_ctx(ring);
	if (status) {
		nse_err(hw,
			"[%s] FAIL: setup_tx_ctx(): VSI(abs_id=%d, rel_id=%d) TXQ(idx=%d)",
			__func__, vsi->vsi_abs_num, vsi->vsi_rel_num,
			ring->q_index);
		return -EIO;
	}

	status = nse_ena_vsi_tx_ring(ring, vsi->idx, 0, &leaf_node_tnid);
	if (status) {
		nse_err_s(hw, status,
			  "[%s] FAIL: ena_vsi_tx_ring(txq rel_id=%d, abs_id=%d)",
			  __func__, ring->reg_idx, ring->abs_id);
		return -ENODEV;
	}

	/* Add Tx Queue TEID into the VSI Tx ring from the
	 * response. This will complete configuring and
	 * enabling the queue.
	 */
	ring->txq_tnid = leaf_node_tnid;

	return 0;
}

static int
nse_vsi_stop_tx_ring(struct nse_ring *ring, struct nse_tx_ring_meta *txr_meta,
		     bool tdm_stopped)
{
	struct nse_vsi *vsi = ring->vsi;
	struct nse_hw *hw = vsi->hw;
	int status;

	/* if request disable Q, and we are in reset_recovery.
	 * Then we know Q is already disabled by underlying-FW-cleanup,
	 * so no need to send adminq-cmd.
	 * Besides, underlying-FW-cleanup might already disable adminq,
	 * aq-cmd would definitely fail.
	 */
	if (!tdm_stopped && ring->enabled)
		nse_disable_lan_txq(ring, txr_meta->q_abs_id,
				    ring->already_in_irqll ? ring->irqll_msix :
				    NSE_IRQLL_INVALD_MSIX);

	ring->already_in_irqll = false;
	ring->enabled = false;

	/* destroy LEAF-node */
	status = nse_dis_vsi_tx_ring(ring, txr_meta->vsi_idx,
				     txr_meta->tc, txr_meta->q_handle,
				     txr_meta->q_tnid);

	ring->txq_tnid = NSE_SCHED_INVAL_TNID;

	if (status == NSE_ERR_HIGH_RST_ON) {
		nse_info(hw,
			 "[%s] txq_abs_id=%d, High_Reset in progress. "
			 "LAN Tx queues already disabled",
			 __func__, txr_meta->q_abs_id);
	} else if (status == NSE_ERR_DOES_NOT_EXIST) {
		nse_info(hw,
			 "[%s] txq_abs_id=%d, LAN Tx queues do not exist, nothing to disable",
			 __func__, txr_meta->q_abs_id);
	} else if (status) {
		nse_err_s(hw, status,
			  "[%s] txq_abs_id=%d, Failed to disable LAN Tx queues",
			  __func__, txr_meta->q_abs_id);
		return -EIO;
	}

	return 0;
}

static int
nse_vsi_start_tx_ring(struct nse_ring *ring)
{
	u16 txq_abs_id = ring->pf->lan_txq_space_start + ring->reg_idx;
	struct nse_vsi *vsi = ring->vsi;
	int ret = 0;

	ret = nse_enable_lan_txq(ring, txq_abs_id, ring->irqll_msix);
	if (ret) {
		nse_err(vsi->hw, "[%s] FAIL: enable_lan_txq(), "
			"vsi (rel_id=%d, abs_id=%d), txq (idx=%d, abs_id=%d)",
			__func__, vsi->vsi_rel_num, vsi->vsi_abs_num,
			ring->q_index, txq_abs_id);
		return -EIO;
	}

	if (ring->need_irqll)
		ring->already_in_irqll = true;
	else
		ring->already_in_irqll = false;

	ring->enabled = true;

	return 0;
}

static int
nse_cfg_rx_queue_for_pf_main_vsi(struct nse_rx_queue *rxq)
{
	struct rte_eth_dev_data *dev_data = rxq->vsi->pf->dev_data;
	struct nse_ring *mng_ring = rxq->mng_rx_ring;
	u32 frame_size;
	u16 buf_size;
	int err;

	if (rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT) {
		if (dev_data->scattered_rx ||
		    rte_pktmbuf_data_room_size(rxq->mp) <
		    NSE_RX_HDR_BUF_SIZE + RTE_PKTMBUF_HEADROOM) {
			PMD_DRV_LOG(ERR, "Buffer split requires a full header buffer without scatter");
			return -EINVAL;
		}
		buf_size = rte_pktmbuf_data_room_size(rxq->rxseg[1].mp);
	} else {
		buf_size = rte_pktmbuf_data_room_size(rxq->mp);
	}
	buf_size -= RTE_PKTMBUF_HEADROOM;
	rxq->rx_buf_len = RTE_ALIGN_FLOOR(buf_size,
					  BIT(NSE_LAN_RXQ_CTX_DBUFF_SHIFT));
	rxq->rx_buf_len = RTE_MIN(rxq->rx_buf_len, NSE_RX_MAX_DATA_BUF_SIZE);

	frame_size = dev_data->mtu + NSE_ETH_OVERHEAD;
	if ((rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT) &&
	    frame_size > rxq->rx_buf_len) {
		PMD_DRV_LOG(ERR, "Split payload buffer is too small for the maximum frame");
		return -EINVAL;
	}
	if (frame_size > (u32)NSE_SUPPORT_CHAIN_NUM * rxq->rx_buf_len) {
		PMD_DRV_LOG(ERR, "Maximum frame exceeds the Rx buffer chain capacity");
		return -EINVAL;
	}
	rxq->max_pkt_len = frame_size;

	if (rxq->max_pkt_len <= RTE_ETHER_MIN_LEN ||
	    rxq->max_pkt_len > NSE_FRAME_SIZE_MAX) {
		PMD_DRV_LOG(ERR,
			    "maximum packet length must be larger than %u and smaller than %u",
			    RTE_ETHER_MIN_LEN, NSE_FRAME_SIZE_MAX);
		return -EINVAL;
	}

	mng_ring->rx_buf_len = rxq->rx_buf_len;
	mng_ring->max_pkt_len = rxq->max_pkt_len;

	if ((rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT) &&
	    rxq->rxseg[0].proto_hdr != RTE_PTYPE_UNKNOWN)
		mng_ring->rxseg_split_proto_hdr = rxq->rxseg[0].proto_hdr;

	err = nse_vsi_cfg_rx_ring(mng_ring);
	if (err)
		return err;

	rxq->rx_hdr_len = mng_ring->rx_hdr_len;

	/* Check if scattered RX needs to be used. */
	if ((rxq->offloads & RTE_ETH_RX_OFFLOAD_SCATTER) ||
	    frame_size > rxq->rx_buf_len)
		dev_data->scattered_rx = 1;

	rxq->qrx_tail = mng_ring->tail;

	/* Init the Rx tail register*/
	writel(0, rxq->qrx_tail);

	return 0;
}

static int
nse_check_rx_burst_bulk_alloc_preconditions(struct nse_rx_queue *rxq)
{
	int ret = 0;

	if (!(rxq->rx_free_thresh >= NSE_RX_MAX_BURST)) {
		PMD_INIT_LOG(DEBUG, "Rx Burst Bulk Alloc Preconditions: "
			     "rxq->rx_free_thresh=%u, NSE_RX_MAX_BURST=%u",
			     rxq->rx_free_thresh, NSE_RX_MAX_BURST);
		ret = -EINVAL;
	} else if (!(rxq->rx_free_thresh < rxq->nb_rx_desc)) {
		PMD_INIT_LOG(DEBUG, "Rx Burst Bulk Alloc Preconditions: "
			     "rxq->rx_free_thresh=%u, rxq->nb_rx_desc=%u",
			     rxq->rx_free_thresh, rxq->nb_rx_desc);
		ret = -EINVAL;
	} else if (rxq->nb_rx_desc % rxq->rx_free_thresh != 0) {
		PMD_INIT_LOG(DEBUG, "Rx Burst Bulk Alloc Preconditions: "
			     "rxq->nb_rx_desc=%u, rxq->rx_free_thresh=%u",
			     rxq->nb_rx_desc, rxq->rx_free_thresh);
		ret = -EINVAL;
	}

	return ret;
}

static void
nse_set_tx_function_flag(struct rte_eth_dev *dev, struct nse_tx_queue *txq)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct nse_pf *pf = &ad->pf;
	struct nse_hw *hw = &ad->hw;

	/* Use a simple Tx queue if possible (only fast free is allowed) */
	ad->tx_simple_allowed =
		(txq->offloads == (txq->offloads &
				   RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) &&
		 txq->tx_rs_thresh >= NSE_TX_MAX_BURST);

	if (pf->sw_conf.lan_tx_use_cq)
		ad->tx_simple_allowed = false;

	if (hw->devargs.loopback_mode == NSE_LOOPBACK_MODE_SWITCH)
		ad->tx_simple_allowed = false;

	if (ad->tx_simple_allowed)
		PMD_INIT_LOG(INFO,
			     "Simple Tx can be enabled on Tx queue %u.",
			     txq->queue_id);
	else
		PMD_INIT_LOG(INFO,
			     "Simple Tx can NOT be enabled on Tx queue %u.",
			     txq->queue_id);
}

static void
nse_fill_tx_ring_meta(struct nse_vsi *vsi, struct nse_ring *ring,
		      struct nse_tx_ring_meta *txr_meta)
{
	txr_meta->q_abs_id = ring->abs_id;
	txr_meta->q_tnid = ring->txq_tnid;
	txr_meta->q_handle = ring->q_handle;
	txr_meta->vsi_idx = vsi->idx;
	txr_meta->tc = 0;
}

static int
nse_alloc_rx_queue_mbufs(struct nse_rx_queue *rxq)
{
	struct nse_rx_entry *rxe = rxq->sw_ring;
	u64 dma_addr;
	u16 i;

	for (i = 0; i < rxq->nb_rx_desc; i++) {
		volatile union nse_rx_desc *rxd = &rxq->rx_ring[i];
		struct rte_mbuf *mbuf = rte_mbuf_raw_alloc(rxq->mp);

		if (unlikely(!mbuf)) {
			PMD_DRV_LOG(ERR, "Failed to allocate mbuf for RX");
			return -ENOMEM;
		}

		mbuf->data_off = RTE_PKTMBUF_HEADROOM;
		mbuf->nb_segs = 1;
		mbuf->port = rxq->port_id;

		dma_addr = cpu_to_le64(rte_mbuf_data_iova_default(mbuf));

		if (!(rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT)) {
			rte_mbuf_refcnt_set(mbuf, 1);
			mbuf->next = NULL;
			rxd->read.hdr_addr = 0;
			rxd->read.pkt_addr = dma_addr;
		} else {
			struct rte_mbuf *mbuf_pay;

			mbuf_pay = rte_mbuf_raw_alloc(rxq->rxseg[1].mp);
			if (unlikely(!mbuf_pay)) {
				PMD_DRV_LOG(ERR, "Failed to allocate payload mbuf for RX");
				rte_pktmbuf_free(mbuf);
				return -ENOMEM;
			}

			mbuf_pay->next = NULL;
			mbuf_pay->data_off = RTE_PKTMBUF_HEADROOM;
			mbuf_pay->nb_segs = 1;
			mbuf_pay->port = rxq->port_id;
			mbuf->next = mbuf_pay;

			rxd->read.hdr_addr = dma_addr;
			/* The LS bit should be set to zero regardless of
			 * buffer split enablement.
			 */
			rxd->read.pkt_addr = cpu_to_le64(rte_mbuf_data_iova_default(mbuf_pay));
		}

		rxe[i].mbuf = mbuf;
	}

	return 0;
}

static void
nse_rx_queue_release_mbufs(struct nse_rx_queue *rxq)
{
	u16 i;

	if (!rxq || !rxq->sw_ring) {
		PMD_DRV_LOG(DEBUG, "Pointer to sw_ring is NULL");
		return;
	}

	for (i = 0; i < rxq->nb_rx_desc; i++) {
		if (rxq->sw_ring[i].mbuf) {
			rte_pktmbuf_free(rxq->sw_ring[i].mbuf);
			rxq->sw_ring[i].mbuf = NULL;
		}
	}

	if (rxq->pkt_first_seg) {
		rte_pktmbuf_free(rxq->pkt_first_seg);
		rxq->pkt_first_seg = NULL;
		rxq->pkt_last_seg = NULL;
	}

	if (rxq->rx_nb_avail == 0)
		return;

	for (i = 0; i < rxq->rx_nb_avail; i++)
		rte_pktmbuf_free(rxq->rx_stage[rxq->rx_next_avail + i]);

	rxq->rx_nb_avail = 0;
}

static void
nse_tx_queue_release_mbufs(struct nse_tx_queue *txq)
{
	u16 i;

	if (!txq || !txq->sw_ring) {
		PMD_DRV_LOG(DEBUG, "Pointer to txq or sw_ring is NULL");
		return;
	}

	for (i = 0; i < txq->nb_tx_desc; i++) {
		if (txq->sw_ring[i].mbuf) {
			rte_pktmbuf_free_seg(txq->sw_ring[i].mbuf);
			txq->sw_ring[i].mbuf = NULL;
		}
	}
}

static void
nse_reset_rx_queue(struct nse_rx_queue *rxq)
{
	u16 len;
	u32 i;

	if (!rxq) {
		PMD_DRV_LOG(DEBUG, "Pointer to rxq is NULL");
		return;
	}

	len = rxq->nb_rx_desc + NSE_RX_MAX_BURST;

	for (i = 0; i < len * sizeof(union nse_rx_desc); i++)
		((volatile char *)rxq->rx_ring)[i] = 0;

	memset(&rxq->fake_mbuf, 0x0, sizeof(rxq->fake_mbuf));
	for (i = 0; i < NSE_RX_MAX_BURST; ++i)
		rxq->sw_ring[rxq->nb_rx_desc + i].mbuf = &rxq->fake_mbuf;

	rxq->rx_nb_avail = 0;
	rxq->rx_next_avail = 0;
	rxq->rx_free_trigger = (uint16_t)(rxq->rx_free_thresh - 1);

	rxq->rx_tail = 0;
	rxq->nb_rx_hold = 0;
	rxq->pkt_first_seg = NULL;
	rxq->pkt_last_seg = NULL;
}

static void
nse_reset_txcq(struct nse_vsi *vsi, u16 q_idx)
{
	struct nse_txcq_queue *cq = NULL;

	if (!vsi || !vsi->sw_conf.lan_tx_use_cq ||
	    !vsi->txcq_rings || !vsi->txcq_rings[q_idx])
		return;

	cq = (struct nse_txcq_queue *)vsi->txcq_rings[q_idx]->txcq;
	if (!cq)
		return;

	cq->next_to_clean = 0;
	cq->generation = 1;
	if (cq->desc)
		memset((void *)(uintptr_t)cq->desc, 0xFF, cq->size);
}

static void
nse_reset_tx_queue(struct nse_tx_queue *txq)
{
	struct nse_tx_entry *txe;
	size_t i, size;
	u16 prev;

	if (!txq) {
		PMD_DRV_LOG(DEBUG, "Pointer to txq is NULL");
		return;
	}

	txe = txq->sw_ring;
	size = sizeof(struct nse_tx_desc) * txq->nb_tx_desc;
	for (i = 0; i < size; i++)
		((volatile char *)txq->tx_ring)[i] = 0;

	prev = txq->nb_tx_desc - 1;
	for (i = 0; i < txq->nb_tx_desc; i++) {
		volatile struct nse_tx_desc *txd = &txq->tx_ring[i];

		txd->cmd_type_offset_bsz = cpu_to_le64(NSE_TXD_DD);
		txe[i].mbuf =  NULL;
		txe[i].last_id = i;
		txe[prev].next_id = i;
		prev = i;
	}

	txq->tx_next_dd = txq->tx_rs_thresh - 1;
	txq->tx_next_rs = txq->tx_rs_thresh - 1;

	txq->tx_tail = 0;
	txq->nb_tx_used = 0;

	txq->last_desc_cleaned = txq->nb_tx_desc - 1;
	txq->nb_tx_free = txq->nb_tx_desc - 1;

	nse_reset_txcq(txq->vsi, txq->queue_id);
}

int
nse_rx_queue_stop(struct rte_eth_dev *dev, uint16_t rx_queue_id)
{
	struct nse_ring *mng_ring;
	struct nse_rx_queue *rxq;
	int ret;

	PMD_INIT_FUNC_TRACE();

	if (rx_queue_id < dev->data->nb_rx_queues) {
		rxq = dev->data->rx_queues[rx_queue_id];

		if (!rxq)
			return 0;

		mng_ring = rxq->mng_rx_ring;
		if (!mng_ring)
			return 0;

		ret = nse_vsi_stop_rx_ring(mng_ring, false);
		if (ret)
			return ret;

		rxq->rel_mbufs(rxq);
		nse_reset_rx_queue(rxq);
		dev->data->rx_queue_state[rx_queue_id] = RTE_ETH_QUEUE_STATE_STOPPED;
	}

	return 0;
}

int
nse_rx_queue_start(struct rte_eth_dev *dev, uint16_t rx_queue_id)
{
	struct nse_rx_queue *rxq;
	int err;

	PMD_INIT_FUNC_TRACE();

	if (rx_queue_id >= dev->data->nb_rx_queues) {
		PMD_DRV_LOG(ERR, "RX queue %u is out of range %u",
			    rx_queue_id, dev->data->nb_rx_queues);
		return -EINVAL;
	}

	rxq = dev->data->rx_queues[rx_queue_id];
	if (!rxq || !rxq->q_set) {
		PMD_DRV_LOG(ERR, "RX queue %u not available or setup",
			    rx_queue_id);
		return -EINVAL;
	}

	if (dev->data->rx_queue_state[rx_queue_id] ==
	    RTE_ETH_QUEUE_STATE_STARTED)
		return 0;

	err = nse_cfg_rx_queue_for_pf_main_vsi(rxq);
	if (err) {
		PMD_DRV_LOG(ERR, "fail to program RX queue %u",
			    rx_queue_id);
		return -EIO;
	}

	err = nse_alloc_rx_queue_mbufs(rxq);
	if (err) {
		PMD_DRV_LOG(ERR, "Failed to allocate RX queue mbuf");
		rxq->rel_mbufs(rxq);
		nse_reset_rx_queue(rxq);
		return -ENOMEM;
	}

	err = nse_vsi_start_rx_ring(rxq->mng_rx_ring);
	if (err) {
		PMD_DRV_LOG(ERR, "Failed to switch RX queue %u on",
			    rx_queue_id);

		rxq->rel_mbufs(rxq);
		nse_reset_rx_queue(rxq);
		return -EIO;
	}

	/* Init the RX tail register. */
	writel(rxq->nb_rx_desc - 1, rxq->qrx_tail);

	dev->data->rx_queue_state[rx_queue_id] = RTE_ETH_QUEUE_STATE_STARTED;

	return 0;
}

int
nse_tx_queue_stop(struct rte_eth_dev *dev, u16 queue_id)
{
	struct nse_tx_ring_meta txr_meta = { 0 };
	struct nse_ring *mng_ring;
	struct nse_tx_queue *txq;
	struct nse_vsi *vsi;

	PMD_INIT_FUNC_TRACE();

	if (queue_id >= dev->data->nb_tx_queues) {
		PMD_DRV_LOG(ERR, "TX queue %u is out of range %u",
			    queue_id, dev->data->nb_tx_queues);
		return -EINVAL;
	}

	txq = dev->data->tx_queues[queue_id];
	if (!txq) {
		PMD_DRV_LOG(ERR, "TX queue %u is not available",
			    queue_id);
		return -EINVAL;
	}

	mng_ring = txq->mng_tx_ring;
	if (!mng_ring) {
		PMD_DRV_LOG(ERR, "TX queue %u does not associate to mng_tx_ring",
			    queue_id);
		return -EINVAL;
	}

	vsi = mng_ring->vsi;
	nse_vsi_stop_txcq_ring_by_idx(vsi, queue_id, false);

	nse_fill_tx_ring_meta(vsi, mng_ring, &txr_meta);
	nse_vsi_stop_tx_ring(mng_ring, &txr_meta, false);

	txq->rel_mbufs(txq);
	nse_reset_tx_queue(txq);
	dev->data->tx_queue_state[queue_id] = RTE_ETH_QUEUE_STATE_STOPPED;

	return 0;
}

int
nse_tx_queue_start(struct rte_eth_dev *dev, u16 queue_id)
{
	struct nse_hw *hw = nse_dev_hw(dev);
	struct nse_ring *mng_ring;
	struct nse_tx_queue *txq;
	struct nse_vsi *vsi;
	int ret;

	PMD_INIT_FUNC_TRACE();

	if (queue_id >= dev->data->nb_tx_queues) {
		PMD_DRV_LOG(ERR, "TX queue %u is out of range %u",
			    queue_id, dev->data->nb_tx_queues);
		return -EINVAL;
	}

	txq = dev->data->tx_queues[queue_id];
	if (!txq || !txq->q_set) {
		PMD_DRV_LOG(ERR, "TX queue %u is not available or setup",
			    queue_id);
		return -EINVAL;
	}

	mng_ring = txq->mng_tx_ring;
	if (!mng_ring) {
		PMD_DRV_LOG(ERR, "TX queue %u does not associate to mng_tx_ring",
			    queue_id);
		return -EINVAL;
	}

	vsi = mng_ring->vsi;

	/* need recall this here for auto_reset: nse_rebuild_reopen_main_vsi()
	 * because no Q setup would be called in auto_reset
	 */
	nse_set_tx_function_flag(dev, txq);

	if (vsi->sw_conf.lan_tx_use_cq) {
		ret = nse_vsi_cfg_txcq_ring_by_idx(vsi, queue_id);
		if (ret) {
			nse_err(hw, "[%s] FAIL: vsi_cfg_txcq_ring_by_idx(qidx=%d)",
				__func__, queue_id);
			return ret;
		}

		ret = nse_vsi_start_txcq_ring_by_idx(vsi, queue_id);
		if (ret) {
			nse_err(hw, "[%s] FAIL: vsi_start_txcq_ring_by_idx(qidx=%d)",
				__func__, queue_id);
			return ret;
		}
	}

	ret = nse_vsi_cfg_tx_ring(mng_ring);
	if (ret) {
		nse_err(hw, "[%s] FAIL: vsi_cfg_tx_ring( TX queue %u ), ret=%d",
			__func__, queue_id, ret);
		goto roll_back_txcq;
	}

	ret = nse_vsi_start_tx_ring(mng_ring);
	if (ret) {
		nse_err(hw, "[%s] FAIL: vsi_start_tx_ring( TX queue %u ), ret=%d",
			__func__, queue_id, ret);

		txq->rel_mbufs(txq);
		nse_reset_tx_queue(txq);
		goto roll_back_txcq;
	}

	txq->qtx_tail = mng_ring->tail;

	dev->data->tx_queue_state[queue_id] = RTE_ETH_QUEUE_STATE_STARTED;

	return 0;

roll_back_txcq:
	nse_vsi_stop_txcq_ring_by_idx(vsi, queue_id, false);

	return ret;
}

static void
nse_rx_queue_release(void *queue)
{
	struct nse_rx_queue *rxq = (struct nse_rx_queue *)queue;
	struct nse_ring *mng_ring = NULL;

	if (!rxq) {
		PMD_DRV_LOG(DEBUG, "Pointer to rxq is NULL");
		return;
	}

	rxq->exist_magic = 0;

	if (rxq->rel_mbufs != NULL)
		rxq->rel_mbufs(rxq);

	mng_ring = rxq->mng_rx_ring;
	if (mng_ring) {
		mng_ring->rxq = NULL;
		mng_ring->dma = 0;
	}
	rxq->mng_rx_ring = NULL;

	rte_free(rxq->sw_ring);
	rte_memzone_free(rxq->mz);
	rte_free(rxq);
}

void
nse_dev_rx_queue_release(struct rte_eth_dev *dev, u16 qid)
{
	nse_rx_queue_release(dev->data->rx_queues[qid]);
}

int
nse_dev_rx_queue_setup(struct rte_eth_dev *dev, u16 queue_idx, u16 nb_desc,
		       unsigned int socket_id,
		       const struct rte_eth_rxconf *rx_conf,
		       struct rte_mempool *mp)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct nse_vsi *vsi = ad->pf.main_vsi;
	u16 n_seg = rx_conf->rx_nseg;
	const struct rte_memzone *rz;
	struct nse_ring *mng_ring;
	struct nse_rx_queue *rxq;
	u32 ring_size;
	u16 len, tlen;
	u64 offloads;
	u16 i;

	if (nb_desc < NSE_MIN_RING_DESC || nb_desc > NSE_MAX_RING_DESC ||
	    nb_desc % NSE_ALIGN_RING_DESC) {
		PMD_INIT_LOG(ERR,
			     "Number (%u) of receive descriptors is invalid",
			     nb_desc);
		return -EINVAL;
	}

	offloads = rx_conf->offloads | dev->data->dev_conf.rxmode.offloads;

	if (mp)
		n_seg = 1;

	if (n_seg > 1 && !(offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT)) {
		PMD_INIT_LOG(ERR,
			     "port %u queue index %u split offload not configured",
			     dev->data->port_id, queue_idx);
		return -EINVAL;
	}

	if (rx_conf->rx_free_thresh >= nb_desc) {
		PMD_INIT_LOG(ERR, "Rx free threshold must be less than %u", nb_desc);
		return -EINVAL;
	}

	if (offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT) {
		if (mp || n_seg != NSE_RX_MAX_NSEG ||
		    rx_conf->rx_seg[0].split.proto_hdr == RTE_PTYPE_UNKNOWN ||
		    (offloads & RTE_ETH_RX_OFFLOAD_SCATTER)) {
			PMD_INIT_LOG(ERR, "Buffer split requires two segments without scatter");
			return -EINVAL;
		}
	}

	/* Free memory if needed */
	if (dev->data->rx_queues[queue_idx]) {
		nse_rx_queue_release(dev->data->rx_queues[queue_idx]);
		dev->data->rx_queues[queue_idx] = NULL;
	}

	/* Allocate the rx queue data structure */
	rxq = rte_zmalloc_socket("nse rxq", sizeof(struct nse_rx_queue),
				 RTE_CACHE_LINE_SIZE, socket_id);
	if (!rxq) {
		PMD_INIT_LOG(ERR,
			     "Failed to allocate memory for rx queue data structure");
		return -ENOMEM;
	}

	rxq->nb_rxseg = n_seg;
	if (n_seg > 1) {
		for (i = 0; i < n_seg; i++)
			memcpy(&rxq->rxseg[i], &rx_conf->rx_seg[i].split,
			       sizeof(struct rte_eth_rxseg_split));

		rxq->mp = rxq->rxseg[0].mp;
	} else {
		rxq->mp = mp;
	}

	rxq->nb_rx_desc = nb_desc;
	rxq->rx_free_thresh = rx_conf->rx_free_thresh ?
		rx_conf->rx_free_thresh : NSE_DEFAULT_RX_FREE_THRESH;
	rxq->queue_id = queue_idx;
	rxq->reg_idx = vsi->vsi_rxq_space_start + queue_idx;
	rxq->port_id = dev->data->port_id;
	rxq->crc_len = 0;
	rxq->drop_en = rx_conf->rx_drop_en;
	rxq->rx_deferred_start = rx_conf->rx_deferred_start;
	rxq->offloads = offloads;
	rxq->vsi = vsi;

	/* always reserve more for bulk alloc */
	len = nb_desc + NSE_RX_MAX_BURST;
	ring_size = sizeof(union nse_rx_desc) * len;
	rz = rte_eth_dma_zone_reserve(dev, "rx_ring", queue_idx,
				      ring_size, NSE_RING_BASE_ALIGN,
				      socket_id);
	if (!rz) {
		nse_rx_queue_release(rxq);
		PMD_INIT_LOG(ERR, "Failed to reserve DMA memory for RX");
		return -ENOMEM;
	}

	rxq->mz = rz;
	/* Zero all the descriptors in the ring. */
	memset(rz->addr, 0, ring_size);

	rxq->rx_ring_dma = rz->iova;
	rxq->rx_ring = rz->addr;

	/* Allocate extra entries for SW split buffer. */
	tlen = ((rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT) != 0) ?
		rxq->rx_free_thresh : 0;
	tlen += len;

	/* Allocate the software ring. */
	rxq->sw_ring = rte_zmalloc_socket("rxq->sw_ring",
					  sizeof(struct nse_rx_entry) * tlen,
					  RTE_CACHE_LINE_SIZE,
					  socket_id);
	if (!rxq->sw_ring) {
		nse_rx_queue_release(rxq);
		PMD_INIT_LOG(ERR, "Failed to allocate memory for SW ring");
		return -ENOMEM;
	}

	rxq->sw_split_buf = (tlen == len) ? NULL : rxq->sw_ring + len;

	nse_reset_rx_queue(rxq);
	rxq->q_set = true;
	dev->data->rx_queues[queue_idx] = rxq;
	rxq->rel_mbufs = nse_rx_queue_release_mbufs;
	rxq->exist_magic = NSE_EXIST_MAGIC;

	if (nse_check_rx_burst_bulk_alloc_preconditions(rxq)) {
		PMD_INIT_LOG(DEBUG,
			     "Rx Burst Bulk Alloc Preconditions are not satisfied, "
			     "Scattered Rx is requested on port=%d, queue=%d.",
			     rxq->port_id, rxq->queue_id);
		ad->rx_bulk_alloc_allowed = false;
	} else {
		PMD_INIT_LOG(DEBUG,
			     "Rx Burst Bulk Alloc Preconditions are satisfied. "
			     "Rx Burst Bulk Alloc function will be used on port=%d, queue=%d.",
			     rxq->port_id, rxq->queue_id);
	}

	mng_ring = vsi->rx_rings[queue_idx];
	rxq->mng_rx_ring = mng_ring;

	mng_ring->rxq = (void *)rxq;
	mng_ring->dma = (u64)rxq->rx_ring_dma;
	mng_ring->count = rxq->nb_rx_desc;
	mng_ring->need_irqll = false;
	mng_ring->already_in_irqll = false;

	return 0;
}

static void
nse_txcq_queue_release(struct nse_vsi *vsi, u16 queue_idx)
{
	struct nse_ring *mng_ring = NULL;
	struct nse_txcq_queue *cq = NULL;

	if (!vsi || !vsi->sw_conf.lan_tx_use_cq)
		return;

	mng_ring = vsi->txcq_rings[queue_idx];
	if (mng_ring && mng_ring->txcq) {
		cq = (struct nse_txcq_queue *)mng_ring->txcq;

		cq->exist_magic = 0;
		mng_ring->txcq = NULL;
		mng_ring->dma = 0;
		cq->mng_txcq_ring = NULL;

		rte_memzone_free(cq->mz);
		rte_free(cq);
	}
}

static int
nse_txcq_queue_setup(struct nse_vsi *vsi, u16 queue_idx, unsigned int socket_id)
{
	struct rte_eth_dev *dev = vsi->pf->adapter->eth_dev;
	struct nse_ring *mng_ring = NULL;
	struct nse_txcq_queue *cq = NULL;
	u32 ring_size;
	const struct rte_memzone *mz;
	const char *name = NULL;

	if (!vsi->sw_conf.lan_tx_use_cq)
		return 0;

	mng_ring = vsi->txcq_rings[queue_idx];

	cq = rte_zmalloc_socket(NULL, sizeof(struct nse_txcq_queue),
				RTE_CACHE_LINE_SIZE, socket_id);
	if (!cq) {
		PMD_INIT_LOG(ERR,
			     "Failed to allocate memory for txcq data structure");
		return -ENOMEM;
	}

	cq->queue_index = queue_idx;
	cq->cq_abs_id = mng_ring->abs_id;
	cq->count = NSE_DFLT_NUM_CQ_DESC;

	if (vsi->type == NSE_VSI_SWITCHDEV_CTRL)
		name = "txcq_swdev";
	else
		name = "txcq";

	ring_size = sizeof(struct nse_lan_txcq_desc) * cq->count;
	mz = rte_eth_dma_zone_reserve(dev, name, queue_idx, ring_size,
				      NSE_RING_BASE_ALIGN, socket_id);
	if (!mz) {
		PMD_INIT_LOG(ERR, "Failed to reserve DMA memory for CQ");
		rte_free(cq);
		return -ENOMEM;
	}

	cq->size = ring_size;
	cq->dma = mz->iova;
	cq->desc = (volatile struct nse_lan_txcq_desc *)mz->addr;
	cq->mz = mz;
	cq->next_to_clean = 0;
	memset((void *)(uintptr_t)cq->desc, 0xFF, cq->size);

	cq->generation = 1;
	cq->exist_magic = NSE_EXIST_MAGIC;

	cq->mng_txcq_ring = mng_ring;
	mng_ring->txcq = (void *)cq;
	mng_ring->dma = (u64)cq->dma;
	mng_ring->count = cq->count;
	mng_ring->need_irqll = false;
	mng_ring->already_in_irqll = false;

	return 0;
}

static void
nse_tx_queue_release(void *queue)
{
	struct nse_tx_queue *txq = (struct nse_tx_queue *)queue;
	struct nse_ring *mng_ring = NULL;

	if (!txq) {
		PMD_DRV_LOG(DEBUG, "Pointer to TX queue is NULL");
		return;
	}

	txq->exist_magic = 0;

	if (txq->rel_mbufs != NULL)
		txq->rel_mbufs(txq);

	mng_ring = txq->mng_tx_ring;
	if (mng_ring) {
		mng_ring->txq = NULL;
		mng_ring->dma = 0;
	}
	txq->mng_tx_ring = NULL;

	nse_txcq_queue_release(txq->vsi, txq->queue_id);

	rte_free(txq->sw_ring);
	rte_memzone_free(txq->mz);
	rte_free(txq);
}

void
nse_dev_tx_queue_release(struct rte_eth_dev *dev, u16 qid)
{
	nse_tx_queue_release(dev->data->tx_queues[qid]);
}

int
nse_dev_tx_queue_setup(struct rte_eth_dev *dev, u16 queue_idx, u16 nb_desc,
		       unsigned int socket_id,
		       const struct rte_eth_txconf *tx_conf)
{
	struct nse_vsi *vsi = nse_dev_adapter(dev)->pf.main_vsi;
	u16 tx_rs_thresh, tx_free_thresh;
	const struct rte_memzone *tz;
	struct nse_ring *mng_ring;
	struct nse_tx_queue *txq;
	u64 offloads;
	int ret;

	offloads = tx_conf->offloads | dev->data->dev_conf.txmode.offloads;

	if (nb_desc % NSE_ALIGN_RING_DESC != 0 ||
	    nb_desc > NSE_MAX_RING_DESC ||
	    nb_desc < NSE_MIN_RING_DESC) {
		PMD_INIT_LOG(ERR,
			     "Number (%u) of transmit descriptors is invalid",
			     nb_desc);
		return -EINVAL;
	}

	tx_free_thresh = tx_conf->tx_free_thresh ? tx_conf->tx_free_thresh :
						   NSE_DEFAULT_TX_FREE_THRESH;
	/* force tx_rs_thresh to adapt an aggressive tx_free_thresh */
	tx_rs_thresh =
		(NSE_DEFAULT_TX_RSBIT_THRESH + tx_free_thresh > nb_desc) ?
			nb_desc - tx_free_thresh : NSE_DEFAULT_TX_RSBIT_THRESH;
	if (tx_conf->tx_rs_thresh)
		tx_rs_thresh = tx_conf->tx_rs_thresh;
	if (tx_rs_thresh + tx_free_thresh > nb_desc) {
		PMD_INIT_LOG(ERR,
			     "tx_rs_thresh + tx_free_thresh must not exceed nb_desc. "
			     "(tx_rs_thresh=%u tx_free_thresh=%u nb_desc=%u port = %u queue=%u)",
			     tx_rs_thresh, tx_free_thresh, nb_desc,
			     dev->data->port_id, queue_idx);
		return -EINVAL;
	}
	if (tx_rs_thresh >= (nb_desc - 2)) {
		PMD_INIT_LOG(ERR,
			     "tx_rs_thresh must be less than the number of TX descriptors minus 2."
			     " (tx_rs_thresh=%u port=%u queue=%u)",
			     tx_rs_thresh, dev->data->port_id, queue_idx);
		return -EINVAL;
	}
	if (tx_free_thresh >= (nb_desc - 3)) {
		PMD_INIT_LOG(ERR,
			     "tx_rs_thresh must be less than the tx_free_thresh "
			     "must be less than the number of TX descriptors minus 3. "
			     "(tx_free_thresh=%u port=%u queue=%u)",
			     tx_free_thresh, dev->data->port_id, queue_idx);
		return -EINVAL;
	}
	if (tx_rs_thresh > tx_free_thresh) {
		PMD_INIT_LOG(ERR,
			     "tx_rs_thresh must be less than or equal to tx_free_thresh. "
			     "(tx_free_thresh=%u tx_rs_thresh=%u port=%u queue=%u)",
			     tx_free_thresh, tx_rs_thresh,
			     dev->data->port_id, queue_idx);
		return -EINVAL;
	}
	if ((nb_desc % tx_rs_thresh) != 0) {
		PMD_INIT_LOG(ERR,
			     "tx_rs_thresh must be a divisor of the number of TX descriptors. "
			     "(tx_rs_thresh=%u port=%u queue=%u)",
			     tx_rs_thresh, dev->data->port_id, queue_idx);
		return -EINVAL;
	}
	if (tx_rs_thresh > 1 && tx_conf->tx_thresh.wthresh != 0) {
		PMD_INIT_LOG(ERR,
			     "TX WTHRESH must be set to 0 if tx_rs_thresh is greater than 1. "
			     "(tx_rs_thresh=%u port=%u queue=%u)",
			     tx_rs_thresh, dev->data->port_id, queue_idx);
		return -EINVAL;
	}

	/* Free memory if needed. */
	if (dev->data->tx_queues[queue_idx]) {
		nse_tx_queue_release(dev->data->tx_queues[queue_idx]);
		dev->data->tx_queues[queue_idx] = NULL;
	}

	/* Allocate the TX queue data structure. */
	txq = rte_zmalloc_socket("nse txq",
				 sizeof(struct nse_tx_queue),
				 RTE_CACHE_LINE_SIZE,
				 socket_id);
	if (!txq) {
		PMD_INIT_LOG(ERR,
			     "Failed to allocate memory for tx queue structure");
		return -ENOMEM;
	}

	/* Allocate TX hardware ring descriptors. */
	tz = rte_eth_dma_zone_reserve(dev, "tx_ring", queue_idx,
				      sizeof(struct nse_tx_desc) * nb_desc,
				      NSE_RING_BASE_ALIGN, socket_id);
	if (!tz) {
		PMD_INIT_LOG(ERR, "Failed to reserve DMA memory for TX");
		ret = -ENOMEM;
		goto fail;
	}

	txq->mz = tz;
	txq->tx_ring_dma = tz->iova;
	txq->tx_ring = tz->addr;

	txq->nb_tx_desc = nb_desc;
	txq->tx_rs_thresh = tx_rs_thresh;
	txq->tx_free_thresh = tx_free_thresh;
	txq->pthresh = tx_conf->tx_thresh.pthresh;
	txq->hthresh = tx_conf->tx_thresh.hthresh;
	txq->wthresh = tx_conf->tx_thresh.wthresh;

	txq->queue_id = queue_idx;
	txq->reg_idx = vsi->vsi_txq_space_start + queue_idx;
	txq->port_id = dev->data->port_id;
	txq->tx_deferred_start = tx_conf->tx_deferred_start;
	txq->offloads = offloads;
	txq->vsi = vsi;

	/* Allocate software ring */
	txq->sw_ring = rte_zmalloc_socket("txq->sw_ring",
					  sizeof(struct nse_tx_entry) * nb_desc,
					  RTE_CACHE_LINE_SIZE, socket_id);
	if (!txq->sw_ring) {
		PMD_INIT_LOG(ERR, "Failed to allocate memory for SW TX ring");
		ret = -ENOMEM;
		goto fail;
	}

	nse_reset_tx_queue(txq);
	txq->q_set = true;
	dev->data->tx_queues[queue_idx] = txq;
	txq->rel_mbufs = nse_tx_queue_release_mbufs;
	txq->exist_magic = NSE_EXIST_MAGIC;

	nse_set_tx_function_flag(dev, txq);

	mng_ring = vsi->tx_rings[queue_idx];
	txq->mng_tx_ring = mng_ring;

	mng_ring->txq = (void *)txq;
	mng_ring->dma = (u64)txq->tx_ring_dma;
	mng_ring->count = txq->nb_tx_desc;
	mng_ring->txq_tnid = NSE_SCHED_INVAL_TNID;
	mng_ring->need_irqll = false;
	mng_ring->already_in_irqll = false;

	ret = nse_txcq_queue_setup(vsi, queue_idx, socket_id);
	if (ret)
		goto fail;

	return 0;

fail:
	nse_tx_queue_release(txq);
	return ret;
}

void
nse_dev_rxq_info_get(struct rte_eth_dev *dev, u16 queue_id,
		     struct rte_eth_rxq_info *qinfo)
{
	struct nse_rx_queue *rxq = dev->data->rx_queues[queue_id];

	qinfo->mp = rxq->mp;
	qinfo->scattered_rx = dev->data->scattered_rx;
	qinfo->nb_desc = rxq->nb_rx_desc;
	qinfo->conf.rx_free_thresh = rxq->rx_free_thresh;
	qinfo->conf.rx_drop_en = rxq->drop_en;
	qinfo->conf.offloads = rxq->offloads;
	qinfo->conf.rx_deferred_start = rxq->rx_deferred_start;
}

void
nse_dev_txq_info_get(struct rte_eth_dev *dev, u16 queue_id,
		     struct rte_eth_txq_info *qinfo)
{
	struct nse_tx_queue *txq = dev->data->tx_queues[queue_id];

	qinfo->nb_desc = txq->nb_tx_desc;
	qinfo->conf.tx_thresh.pthresh = txq->pthresh;
	qinfo->conf.tx_thresh.hthresh = txq->hthresh;
	qinfo->conf.tx_thresh.wthresh = txq->wthresh;
	qinfo->conf.tx_free_thresh = txq->tx_free_thresh;
	qinfo->conf.tx_rs_thresh = txq->tx_rs_thresh;
	qinfo->conf.offloads = txq->offloads;
	qinfo->conf.tx_deferred_start = txq->tx_deferred_start;
}

int
nse_start_queues(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct rte_eth_dev_data *data = dev->data;
	struct nse_hw *hw = &ad->hw;
	struct nse_rx_queue *rxq;
	struct nse_tx_queue *txq;
	u16 nb_rxq, nb_txq;
	int ret;

	PMD_INIT_FUNC_TRACE();

	/* sanity check first */
	for (nb_rxq = 0; nb_rxq < data->nb_rx_queues; nb_rxq++) {
		rxq = data->rx_queues[nb_rxq];
		if (!rxq || !rxq->q_set) {
			nse_err(hw,
				"[%s] BAD: RX queue %u not available or setup",
				__func__, nb_rxq);
			return -EINVAL;
		}
	}
	for (nb_txq = 0; nb_txq < data->nb_tx_queues; nb_txq++) {
		txq = data->tx_queues[nb_txq];
		if (!txq || !txq->q_set) {
			nse_err(hw,
				"[%s] BAD: TX queue %u not available or setup",
				__func__, nb_txq);
			return -EINVAL;
		}
	}

	/* actually start RXQ, skip rx_deferred_start */
	for (nb_rxq = 0; nb_rxq < data->nb_rx_queues; nb_rxq++) {
		rxq = data->rx_queues[nb_rxq];
		if (rxq->rx_deferred_start)
			continue;

		ret = nse_rx_queue_start(dev, nb_rxq);
		if (ret)
			goto rx_err;
	}
	ret = nse_rss_update_lut_with_enabled_rx_rings(ad->pf.main_vsi);
	if (ret)
		goto rx_err;

	/* actually start TXQ, skip tx_deferred_start */
	for (nb_txq = 0; nb_txq < data->nb_tx_queues; nb_txq++) {
		txq = data->tx_queues[nb_txq];
		if (txq->tx_deferred_start)
			continue;

		ret = nse_tx_queue_start(dev, nb_txq);
		if (ret)
			goto tx_err;
	}

	return 0;

tx_err:
	for (; nb_txq > 0; nb_txq--) {
		txq = data->rx_queues[nb_txq - 1];
		if (txq->tx_deferred_start)
			continue;
		nse_tx_queue_stop(dev, nb_txq - 1);
	}

rx_err:
	for (; nb_rxq > 0; nb_rxq--) {
		rxq = data->rx_queues[nb_rxq - 1];
		if (rxq->rx_deferred_start)
			continue;
		nse_rx_queue_stop(dev, nb_rxq - 1);
	}

	return ret;
}

void
nse_free_queues(struct rte_eth_dev *dev)
{
	u16 i;

	PMD_INIT_FUNC_TRACE();

	for (i = 0; i < dev->data->nb_rx_queues; i++) {
		if (!dev->data->rx_queues[i])
			continue;
		nse_rx_queue_release(dev->data->rx_queues[i]);
		dev->data->rx_queues[i] = NULL;
	}
	dev->data->nb_rx_queues = 0;

	for (i = 0; i < dev->data->nb_tx_queues; i++) {
		if (!dev->data->tx_queues[i])
			continue;
		nse_tx_queue_release(dev->data->tx_queues[i]);
		dev->data->tx_queues[i] = NULL;
	}
	dev->data->nb_tx_queues = 0;
}
