/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <ethdev_driver.h>
#include <rte_mbuf.h>
#include <rte_mbuf_ptype.h>
#include <rte_prefetch.h>
#include <rte_net.h>

#include "nse_type.h"
#include "nse_ethdev.h"
#include "nse_rxtx.h"
#include "nse_common.h"
#include "nse_lib.h"
#include "nse_sched.h"
#include "nse_logs.h"
#include "nse_hw_reg.h"
#include "nse_ptype.h"

static int nse_vsi_stop_tx_ring(struct nse_ring *ring,
				struct nse_tx_ring_meta *txr_meta,
				bool tdm_stopped);
static void nse_fill_tx_ring_meta(struct nse_vsi *vsi, struct nse_ring *ring,
				  struct nse_tx_ring_meta *txr_meta);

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

int
nse_vsi_stop_txcq_rings(struct nse_vsi *vsi, bool tdm_stopped)
{
	struct nse_ring **rings = vsi->txcq_rings;
	struct nse_hw *hw = vsi->hw;
	int ret = 0;
	int q_idx;

	if (!vsi->sw_conf.lan_tx_use_cq)
		return ret;

	nse_debug(hw, NSE_DBG_LAN,
		  "[%s] vsi=(rel_id:%d, abs_id=%d), num_txcq=%d, tdm_stopped=%d",
		  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num, vsi->num_txcq,
		  tdm_stopped);

	if (!vsi->num_txcq)
		return ret;

	if (!rings) {
		nse_err(hw, "[%s] BAD: rings = NULL ?", __func__);
		return -EINVAL;
	}

	for (q_idx = 0; q_idx < vsi->num_txcq; q_idx++) {
		if (!rings[q_idx])
			continue;

		ret = nse_vsi_stop_txcq_ring(vsi, rings[q_idx], tdm_stopped);
		if (ret)
			nse_warn(hw, "[%s] FAIL: vsi_stop_txcq_ring(q_idx=%d)",
				 __func__, q_idx);
	}

	return ret;
}

int
nse_vsi_stop_tx_rings(struct nse_vsi *vsi, bool tdm_stopped)
{
	struct nse_ring **rings = vsi->tx_rings;
	struct nse_hw *hw = vsi->hw;
	int ret = 0;
	int q_idx;

	nse_debug(hw, NSE_DBG_LAN,
		  "[%s] vsi=(rel_id=%d, abs_id=%d), num_txq=%d, tdm_stopped=%d",
		  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num, vsi->num_txq,
		  tdm_stopped);

	if (!vsi->num_txq)
		return ret;

	if (!rings) {
		nse_err(hw, "[%s] BAD: rings = NULL ?", __func__);
		return -EINVAL;
	}

	for (q_idx = (vsi->num_txq - 1); q_idx >= 0; q_idx--) {
		struct nse_tx_ring_meta txr_meta = { };

		if (!rings[q_idx]) {
			nse_err(hw, "[%s] BAD: rings[q_idx=%d] = NULL ?",
				__func__, q_idx);
			return -EINVAL;
		}

		nse_fill_tx_ring_meta(vsi, rings[q_idx], &txr_meta);

		ret = nse_vsi_stop_tx_ring(rings[q_idx], &txr_meta, tdm_stopped);
		if (ret) {
			nse_err(hw,
				"[%s] FAIL: vsi_stop_tx_ring(rings[q_idx=%d]), ret=%d",
				__func__, q_idx, ret);
			return ret;
		}
	}

	return ret;
}

int
nse_vsi_stop_rx_rings(struct nse_vsi *vsi, bool rdm_stopped)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_ring *ring;
	int ret = 0;
	u16 i;

	nse_debug(hw, NSE_DBG_LAN,
		  "[%s] vsi=(rel_id=%d, abs_id=%d), rdm_stopped=%d",
		  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num, rdm_stopped);

	for (i = 0; i < vsi->num_rxq; i++) {
		ring = vsi->rx_rings[i];
		if (!ring)
			continue;

		ret = nse_vsi_stop_rx_ring(ring, rdm_stopped);
		if (ret) {
			nse_err(hw,
				"[%s] FAIL: vsi_stop_rx_ring(ena=FALSE, i=%d), ret=%d",
				__func__, i, ret);
			break;
		}
	}

	return ret;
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

int
nse_rx_queue_count(void *rx_queue)
{
#define NSE_RXQ_SCAN_INTERVAL 4
	volatile union nse_rx_desc *rxdp;
	struct nse_rx_queue *rxq;
	u16 desc = 0;

	rxq = rx_queue;
	rxdp = &rxq->rx_ring[rxq->rx_tail];

	while ((desc < rxq->nb_rx_desc) &&
	       (le16_to_cpu(rxdp->wb.status_error0) & NSE_RXD_STATUS0_DD_M)) {
		/**
		 * Check the DD bit of a rx descriptor of each 4 in a group,
		 * to avoid checking too frequently and downgrading performance
		 * too much.
		 */
		desc += NSE_RXQ_SCAN_INTERVAL;
		rxdp += NSE_RXQ_SCAN_INTERVAL;
		if (rxq->rx_tail + desc >= rxq->nb_rx_desc)
			rxdp = &(rxq->rx_ring[rxq->rx_tail +
				 desc - rxq->nb_rx_desc]);
	}

	return desc;
}

int
nse_rx_descriptor_status(void *rx_queue, u16 offset)
{
	struct nse_rx_queue *rxq = rx_queue;
	volatile union nse_rx_desc *rxdp;
	u32 desc;

	if (unlikely(offset >= rxq->nb_rx_desc))
		return -EINVAL;

	if (offset >= rxq->nb_rx_desc - rxq->nb_rx_hold)
		return RTE_ETH_RX_DESC_UNAVAIL;

	desc = rxq->rx_tail + offset;
	if (desc >= rxq->nb_rx_desc)
		desc -= rxq->nb_rx_desc;

	rxdp = &rxq->rx_ring[desc];
	if (le16_to_cpu(rxdp->wb.status_error0) & NSE_RXD_STATUS0_DD_M)
		return RTE_ETH_RX_DESC_DONE;

	return RTE_ETH_RX_DESC_AVAIL;
}

int
nse_tx_descriptor_status(void *tx_queue, u16 offset)
{
	struct nse_tx_queue *txq = tx_queue;
	u32 desc;

	if (unlikely(offset >= txq->nb_tx_desc))
		return -EINVAL;

	desc = txq->tx_tail + offset;
	/* go to next desc that has the RS bit */
	desc = ((desc + txq->tx_rs_thresh - 1) / txq->tx_rs_thresh) *
		txq->tx_rs_thresh;
	if (desc >= txq->nb_tx_desc) {
		desc -= txq->nb_tx_desc;
		if (desc >= txq->nb_tx_desc)
			desc -= txq->nb_tx_desc;
	}

	if (le64_to_cpu(txq->tx_ring[desc].cmd_type_offset_bsz) & NSE_TXD_DD)
		return RTE_ETH_TX_DESC_DONE;

	return RTE_ETH_TX_DESC_FULL;
}

static inline void
nse_rxd_to_vlan_tci(struct rte_mbuf *mb, union nse_rx_desc *rxd)
{
#ifndef RTE_LIBRTE_NSE_16BYTE_RX_DESC
	struct nse_32b_rx_desc_nic *rx_desc = (struct nse_32b_rx_desc_nic *)rxd;
	u16 status0;
	u8 status1;

	status0 = le16_to_cpu(rx_desc->status_error0);
	status1 = rx_desc->status_error1;

	if ((status0 & NSE_RXD_STATUS0_L2TAG1P_M) && (status1 & NSE_RXD_STATUS1_L2TAG2P_M)) {
		mb->ol_flags |= RTE_MBUF_F_RX_QINQ_STRIPPED | RTE_MBUF_F_RX_QINQ |
				RTE_MBUF_F_RX_VLAN_STRIPPED | RTE_MBUF_F_RX_VLAN;

		mb->vlan_tci_outer = le16_to_cpu(rx_desc->l2tag2_2nd);
		mb->vlan_tci = le16_to_cpu(rx_desc->l2tag1_nextp);
	} else if (status1 & NSE_RXD_STATUS1_L2TAG2P_M) {
		mb->ol_flags |= RTE_MBUF_F_RX_VLAN | RTE_MBUF_F_RX_VLAN_STRIPPED;

		mb->vlan_tci = le16_to_cpu(rx_desc->l2tag2_2nd);
	} else if (status0 & NSE_RXD_STATUS0_L2TAG1P_M) {
		mb->ol_flags |= RTE_MBUF_F_RX_VLAN | RTE_MBUF_F_RX_VLAN_STRIPPED;

		mb->vlan_tci = le16_to_cpu(rx_desc->l2tag1_nextp);
	}
#else
	struct nse_16b_rx_desc_nic *rx_desc = (struct nse_16b_rx_desc_nic *)rxd;
	u16 status0;

	status0 = le16_to_cpu(rx_desc->status_error0);

	if (status0 & NSE_RXD_STATUS0_L2TAG1P_M) {
		mb->ol_flags |= RTE_MBUF_F_RX_VLAN | RTE_MBUF_F_RX_VLAN_STRIPPED;

		mb->vlan_tci = le16_to_cpu(rx_desc->l2tag1_nextp);
	}
#endif
}

/* Translate the rx descriptor status and error fields to pkt flags */
static inline void
nse_rxd_to_pkt_flags(struct rte_mbuf *mb, union nse_rx_desc *rxd)
{
#ifndef RTE_LIBRTE_NSE_16BYTE_RX_DESC
	struct nse_32b_rx_desc_nic *rx_desc = (struct nse_32b_rx_desc_nic *)rxd;
#else
	struct nse_16b_rx_desc_nic *rx_desc = (struct nse_16b_rx_desc_nic *)rxd;
#endif
	struct nse_rx_ptype_decoded decoded;
	u16 status_error0;
	u64 flags = 0;

	mb->packet_type = nse_hw_ptype_2_mbuf_ptype(rx_desc->ptype);

	status_error0 = le16_to_cpu(rx_desc->status_error0);

	decoded = nse_decode_rx_desc_ptype(rx_desc->ptype);

	if ((rx_desc->qsrc_sport_md01valid & NSE_RXD_QSRC_M) == NSE_RXD_QSRC_RSS)
		flags |= RTE_MBUF_F_RX_RSS_HASH;
	else if ((rx_desc->qsrc_sport_md01valid & NSE_RXD_QSRC_M) == NSE_RXD_QSRC_FD)
		flags |= RTE_MBUF_F_RX_FDIR;

	if (decoded.known && decoded.outer_ip) {
		if (!(status_error0 & (NSE_RXD_STATUS0_XSUM_IPE_M |
				       NSE_RXD_STATUS0_XSUM_L4E_M |
				       NSE_RXD_STATUS0_XSUM_EIPE_M |
				       NSE_RXD_STATUS0_XSUM_EUDPE_M))) {
			flags |= (RTE_MBUF_F_RX_IP_CKSUM_GOOD |
				  RTE_MBUF_F_RX_L4_CKSUM_GOOD |
				  RTE_MBUF_F_RX_OUTER_L4_CKSUM_GOOD);
		} else {
			if (status_error0 & NSE_RXD_STATUS0_XSUM_IPE_M)
				flags |= RTE_MBUF_F_RX_IP_CKSUM_BAD;
			else
				flags |= RTE_MBUF_F_RX_IP_CKSUM_GOOD;

			if (status_error0 & NSE_RXD_STATUS0_XSUM_L4E_M)
				flags |= RTE_MBUF_F_RX_L4_CKSUM_BAD;
			else
				flags |= RTE_MBUF_F_RX_L4_CKSUM_GOOD;

			if (status_error0 & NSE_RXD_STATUS0_XSUM_EIPE_M)
				flags |= RTE_MBUF_F_RX_OUTER_IP_CKSUM_BAD;

			if (status_error0 & NSE_RXD_STATUS0_XSUM_EUDPE_M)
				flags |= RTE_MBUF_F_RX_OUTER_L4_CKSUM_BAD;
			else
				flags |= RTE_MBUF_F_RX_OUTER_L4_CKSUM_GOOD;
		}
	}

	if (flags & RTE_MBUF_F_RX_RSS_HASH)
		mb->hash.rss = le32_to_cpu(rx_desc->rss_hash);

#ifndef RTE_LIBRTE_NSE_16BYTE_RX_DESC
	if (flags & RTE_MBUF_F_RX_FDIR) {
		mb->hash.fdir.hash = le16_to_cpu(rx_desc->fdir_hash_result);
		mb->hash.fdir.id = le16_to_cpu(rx_desc->fdir_filter_id);

		flags |= RTE_MBUF_F_RX_FDIR_ID;
	}
#endif

	mb->ol_flags |= flags;
}

static void
nse_process_mbuf_fields_from_rxd(struct rte_mbuf *mb, union nse_rx_desc *rxd)
{
	nse_rxd_to_vlan_tci(mb, rxd);
	nse_rxd_to_pkt_flags(mb, rxd);
}

u16
nse_recv_pkts(void *rx_queue, struct rte_mbuf **rx_pkts, u16 nb_pkts)
{
	struct nse_rx_queue *rxq = rx_queue;
	volatile union nse_rx_desc *rx_ring;
	struct rte_eth_dev_data *dev_data;
	volatile union nse_rx_desc *rxdp;
	struct nse_rx_entry *sw_ring;
	struct nse_rx_entry *rxe;
	struct rte_mbuf *nmb_pay;
	union nse_rx_desc rxd;
	struct rte_mbuf *nmb;
	struct rte_mbuf *rxm;
	u16 rx_packet_len;
	u16 rx_header_len;
	u16 rx_stat_err0;
	u16 nb_hold = 0;
	u16 nb_rx = 0;
	u64 dma_addr;
	u16 rx_id;
	u32 qsrc;

	dev_data = rxq->vsi->pf->dev_data;
	rx_ring = rxq->rx_ring;
	sw_ring = rxq->sw_ring;
	rx_id = rxq->rx_tail;

	while (nb_rx < nb_pkts) {
		rxdp = &rx_ring[rx_id];
		rx_stat_err0 = le16_to_cpu(rxdp->wb.status_error0);

		/* Check the DD bit first */
		if (!(rx_stat_err0 & NSE_RXD_STATUS0_DD_M))
			break;

		rte_atomic_thread_fence(rte_memory_order_acquire);

		/* allocate mbuf */
		nmb = rte_mbuf_raw_alloc(rxq->mp);
		if (unlikely(!nmb)) {
			dev_data->rx_mbuf_alloc_failed++;
			break;
		}

		rxd = *rxdp; /* copy descriptor in ring to temp variable */

		nb_hold++;
		rxe = &sw_ring[rx_id]; /* get corresponding mbuf in SW ring */
		rx_id++;
		if (unlikely(rx_id == rxq->nb_rx_desc))
			rx_id = 0;
		rxm = rxe->mbuf;
		rxe->mbuf = nmb;
		dma_addr = cpu_to_le64(rte_mbuf_data_iova_default(nmb));

		if (!(rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT)) {
			/**
			 * fill the read format of descriptor with physic address in
			 * new allocated mbuf: nmb
			 */
			rxdp->read.hdr_addr = 0;
			rxdp->read.pkt_addr = dma_addr;
		} else {
			/* allocate payload mbuf */
			nmb_pay = rte_mbuf_raw_alloc(rxq->rxseg[1].mp);
			if (unlikely(!nmb_pay)) {
				dev_data->rx_mbuf_alloc_failed++;
				rxe->mbuf = rxm;
				nb_hold--;
				if (unlikely(rx_id == 0))
					rx_id = rxq->nb_rx_desc;

				rx_id--;
				rte_pktmbuf_free(nmb);
				break;
			}

			nmb->next = nmb_pay;
			nmb_pay->next = NULL;
			nmb_pay->data_off = RTE_PKTMBUF_HEADROOM;

			/**
			 * fill the read format of descriptor with physic address in
			 * new allocated mbuf: nmb
			 */
			rxdp->read.hdr_addr = dma_addr;
			rxdp->read.pkt_addr = cpu_to_le64(rte_mbuf_data_iova_default(nmb_pay));
		}

		/* fill old mbuf with received descriptor: rxd */
		rxm->data_off = RTE_PKTMBUF_HEADROOM;
		rte_prefetch0(RTE_PTR_ADD(rxm->buf_addr, RTE_PKTMBUF_HEADROOM));
		if (!(rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT)) {
			rxm->nb_segs = 1;
			rxm->next = NULL;
			/* calculate rx_packet_len of the received pkt */
			rx_packet_len = le16_to_cpu(rxd.wb.pktlen_sph_reentry) &
					NSE_RXD_PKT_LEN_M;
			rxm->pkt_len = rx_packet_len;
			rxm->data_len = rx_packet_len;
		} else {
			rxm->nb_segs = (u16)(rxm->nb_segs + rxm->next->nb_segs);
			rxm->next->next = NULL;
			/* calculate rx_packet_len of the received pkt */
			rx_header_len = le16_to_cpu(rxd.wb.hdrlen_rsccnt) & NSE_RXD_HDR_LEN_M;
			rx_packet_len = le16_to_cpu(rxd.wb.pktlen_sph_reentry) &
					NSE_RXD_PKT_LEN_M;
			rxm->data_len = rx_header_len;
			rxm->pkt_len = rx_header_len + rx_packet_len;
			rxm->next->data_len = rx_packet_len;

#ifdef RTE_ETHDEV_DEBUG_RX
			rte_pktmbuf_dump(stdout, rxm, rte_pktmbuf_pkt_len(rxm));
#endif
		}
		rxm->port = rxq->port_id;
		rxm->ol_flags = 0;

		/* fdir matched/missed count */
		qsrc = (rxd.wb.qsrc_sport_md01valid & NSE_RXD_QSRC_M) >>
		       NSE_RXD_QSRC_S;
		rxq->stats.qsrc_cnt[qsrc]++;

		nse_process_mbuf_fields_from_rxd(rxm, &rxd);

		/* copy old mbuf to rx_pkts */
		rx_pkts[nb_rx++] = rxm;
	}

	rxq->rx_tail = rx_id;
	/**
	 * If the number of free RX descriptors is greater than the RX free
	 * threshold of the queue, advance the receive tail register of queue.
	 * Update that register with the value of the last processed RX
	 * descriptor minus 1.
	 */
	nb_hold = (u16)(nb_hold + rxq->nb_rx_hold);
	if (nb_hold > rxq->rx_free_thresh) {
		rx_id = (u16)(rx_id == 0 ?
			      (rxq->nb_rx_desc - 1) : (rx_id - 1));
		/* write TAIL register */
		rte_write32_wc(cpu_to_le32(rx_id), rxq->qrx_tail);
		nb_hold = 0;
	}
	rxq->nb_rx_hold = nb_hold;

	/* return received packet in the burst */
	return nb_rx;
}

#define NSE_LOOK_AHEAD 8

static inline int
nse_rx_scan_hw_ring(struct nse_rx_queue *rxq)
{
	volatile union nse_rx_desc *rxdp;
	s32 s[NSE_LOOK_AHEAD], nb_dd;
	struct nse_rx_entry *rxep;
	union nse_rx_desc rxd;
	u16 pkt_len, hdr_len;
	struct rte_mbuf *mb;
	s32 i, j, nb_rx = 0;
	u16 stat_err0;
	u32 qsrc;

	rxdp = &rxq->rx_ring[rxq->rx_tail];
	rxep = &rxq->sw_ring[rxq->rx_tail];

	stat_err0 = le16_to_cpu(rxdp->wb.status_error0);

	/* Make sure there is at least 1 packet to receive */
	if (!(stat_err0 & NSE_RXD_STATUS0_DD_M))
		return 0;

	/**
	 * Scan LOOK_AHEAD descriptors at a time to determine which
	 * descriptors reference packets that are ready to be received.
	 */
	for (i = 0; i < NSE_RX_MAX_BURST; i += NSE_LOOK_AHEAD,
	     rxdp += NSE_LOOK_AHEAD, rxep += NSE_LOOK_AHEAD) {
		/* Read desc statuses backwards to avoid race condition */
		for (j = NSE_LOOK_AHEAD - 1; j >= 0; j--)
			s[j] = le16_to_cpu(rxdp[j].wb.status_error0);

		rte_atomic_thread_fence(rte_memory_order_acquire);

		/* Compute how many status bits were set */
		for (j = 0, nb_dd = 0; j < NSE_LOOK_AHEAD; j++)
			nb_dd += s[j] & NSE_RXD_STATUS0_DD_M;

		nb_rx += nb_dd;

		/* Translate descriptor info to mbuf parameters */
		for (j = 0; j < nb_dd; j++) {
			mb = rxep[j].mbuf;
			if (!(rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT)) {
				pkt_len = (le16_to_cpu(rxdp[j].wb.pktlen_sph_reentry) &
					NSE_RXD_PKT_LEN_M);
				mb->data_len = pkt_len;
				mb->pkt_len = pkt_len;
			} else {
				mb->nb_segs = 2;
				mb->next->next = NULL;
				hdr_len = le16_to_cpu(rxdp[j].wb.hdrlen_rsccnt) &
					NSE_RXD_HDR_LEN_M;
				pkt_len = (le16_to_cpu(rxdp[j].wb.pktlen_sph_reentry) &
					NSE_RXD_PKT_LEN_M);
				mb->data_len = hdr_len;
				mb->pkt_len = hdr_len + pkt_len;
				mb->next->data_len = pkt_len;
#ifdef RTE_ETHDEV_DEBUG_RX
				rte_pktmbuf_dump(stdout, mb, rte_pktmbuf_pkt_len(mb));
#endif
			}

			mb->ol_flags = 0;

			rxd = rxdp[j];

			/* fdir matched/missed count */
			qsrc = (rxd.wb.qsrc_sport_md01valid & NSE_RXD_QSRC_M) >>
			       NSE_RXD_QSRC_S;
			rxq->stats.qsrc_cnt[qsrc]++;

			nse_process_mbuf_fields_from_rxd(mb, &rxd);
		}

		for (j = 0; j < NSE_LOOK_AHEAD; j++)
			rxq->rx_stage[i + j] = rxep[j].mbuf;

		if (nb_dd != NSE_LOOK_AHEAD)
			break;
	}

	/* Clear software ring entries */
	for (i = 0; i < nb_rx; i++)
		rxq->sw_ring[rxq->rx_tail + i].mbuf = NULL;

	PMD_RX_LOG(DEBUG, "port_id=%u, queue_id=%u, nb_rx=%d",
		   rxq->port_id, rxq->queue_id, nb_rx);

	return nb_rx;
}

static inline u16
nse_rx_fill_from_stage(struct nse_rx_queue *rxq,
		       struct rte_mbuf **rx_pkts,
		       u16 nb_pkts)
{
	struct rte_mbuf **stage;
	u16 i;

	stage = &rxq->rx_stage[rxq->rx_next_avail];

	nb_pkts = (u16)RTE_MIN(nb_pkts, rxq->rx_nb_avail);

	for (i = 0; i < nb_pkts; i++)
		rx_pkts[i] = stage[i];

	rxq->rx_nb_avail = (u16)(rxq->rx_nb_avail - nb_pkts);
	rxq->rx_next_avail = (u16)(rxq->rx_next_avail + nb_pkts);

	return nb_pkts;
}

static inline int
nse_rx_alloc_bufs(struct nse_rx_queue *rxq)
{
	volatile union nse_rx_desc *rxdp;
	struct nse_rx_entry *rxep;
	struct rte_mbuf *mb;
	int diag, diag_pay;
	u16 alloc_idx, i;
	u64 dma_addr;
	u64 pay_addr;

	/* Allocate buffers in bulk */
	alloc_idx = (u16)(rxq->rx_free_trigger - (rxq->rx_free_thresh - 1));
	rxep = &rxq->sw_ring[alloc_idx];
	diag = rte_mempool_get_bulk(rxq->mp, (void *)rxep,
				    rxq->rx_free_thresh);
	if (unlikely(diag != 0)) {
		PMD_RX_LOG(ERR, "Failed to get mbufs in bulk");
		return -ENOMEM;
	}

	if (rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT) {
		diag_pay = rte_mempool_get_bulk(rxq->rxseg[1].mp,
				(void *)rxq->sw_split_buf, rxq->rx_free_thresh);
		if (unlikely(diag_pay != 0)) {
			PMD_RX_LOG(ERR, "Failed to get payload mbufs in bulk");
			rte_mempool_put_bulk(rxq->mp, (void **)rxep,
					     rxq->rx_free_thresh);
			memset(rxep, 0, sizeof(*rxep) * rxq->rx_free_thresh);
			return -ENOMEM;
		}
	}

	rxdp = &rxq->rx_ring[alloc_idx];
	for (i = 0; i < rxq->rx_free_thresh; i++) {
		if (likely(i < (rxq->rx_free_thresh - 1)))
			/* Prefetch next mbuf */
			rte_prefetch0(rxep[i + 1].mbuf);

		mb = rxep[i].mbuf;
		rte_mbuf_refcnt_set(mb, 1);
		mb->next = NULL;
		mb->data_off = RTE_PKTMBUF_HEADROOM;
		mb->nb_segs = 1;
		mb->port = rxq->port_id;
		dma_addr = cpu_to_le64(rte_mbuf_data_iova_default(mb));

		if (!(rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT)) {
			mb->next = NULL;
			rxdp[i].read.hdr_addr = 0;
			rxdp[i].read.pkt_addr = dma_addr;
		} else {
			mb->next = rxq->sw_split_buf[i].mbuf;
			rte_mbuf_refcnt_set(mb->next, 1);
			mb->next->next = NULL;
			mb->next->data_off = RTE_PKTMBUF_HEADROOM;
			mb->next->nb_segs = 1;
			mb->next->port = rxq->port_id;
			pay_addr = cpu_to_le64(rte_mbuf_data_iova_default(mb->next));
			rxdp[i].read.hdr_addr = dma_addr;
			rxdp[i].read.pkt_addr = pay_addr;
		}
	}

	/* Update Rx tail register */
	writel(rxq->rx_free_trigger, rxq->qrx_tail);

	rxq->rx_free_trigger = (u16)(rxq->rx_free_trigger + rxq->rx_free_thresh);
	if (rxq->rx_free_trigger >= rxq->nb_rx_desc)
		rxq->rx_free_trigger = (u16)(rxq->rx_free_thresh - 1);

	return 0;
}

static inline u16
nse_rx_recv_pkts(void *rx_queue, struct rte_mbuf **rx_pkts, u16 nb_pkts)
{
	struct nse_rx_queue *rxq = (struct nse_rx_queue *)rx_queue;
	u16 nb_rx = 0;

	if (!nb_pkts)
		return 0;

	if (rxq->rx_nb_avail)
		return nse_rx_fill_from_stage(rxq, rx_pkts, nb_pkts);

	nb_rx = (u16)nse_rx_scan_hw_ring(rxq);
	rxq->rx_next_avail = 0;
	rxq->rx_nb_avail = nb_rx;
	rxq->rx_tail = (u16)(rxq->rx_tail + nb_rx);

	if (rxq->rx_tail > rxq->rx_free_trigger) {
		if (nse_rx_alloc_bufs(rxq) != 0) {
			u16 i, j;

			rxq->vsi->pf->dev_data->rx_mbuf_alloc_failed +=
				rxq->rx_free_thresh;
			PMD_RX_LOG(DEBUG, "Rx mbuf alloc failed for "
				   "port_id=%u, queue_id=%u",
				   rxq->port_id, rxq->queue_id);
			rxq->rx_nb_avail = 0;
			rxq->rx_tail = (u16)(rxq->rx_tail - nb_rx);
			for (i = 0, j = rxq->rx_tail; i < nb_rx; i++, j++)
				rxq->sw_ring[j].mbuf = rxq->rx_stage[i];

			return 0;
		}
	}

	if (rxq->rx_tail >= rxq->nb_rx_desc)
		rxq->rx_tail = 0;

	if (rxq->rx_nb_avail)
		return nse_rx_fill_from_stage(rxq, rx_pkts, nb_pkts);

	return 0;
}

static u16
nse_recv_pkts_bulk_alloc(void *rx_queue, struct rte_mbuf **rx_pkts,
			 u16 nb_pkts)
{
	u16 nb_rx = 0;
	u16 count;
	u16 n;

	if (unlikely(nb_pkts == 0))
		return nb_rx;

	if (likely(nb_pkts <= NSE_RX_MAX_BURST))
		return nse_rx_recv_pkts(rx_queue, rx_pkts, nb_pkts);

	while (nb_pkts) {
		n = RTE_MIN(nb_pkts, NSE_RX_MAX_BURST);
		count = nse_rx_recv_pkts(rx_queue, &rx_pkts[nb_rx], n);
		nb_rx = (u16)(nb_rx + count);
		nb_pkts = (u16)(nb_pkts - count);
		if (count < n)
			break;
	}

	return nb_rx;
}

static u16
nse_recv_scattered_pkts(void *rx_queue,
		  struct rte_mbuf **rx_pkts,
		  u16 nb_pkts)
{
	struct nse_rx_queue *rxq = rx_queue;
	volatile union nse_rx_desc *rx_ring;
	volatile union nse_rx_desc *rxdp;
	struct nse_rx_entry *sw_ring;
	struct rte_mbuf *first_seg;
	struct rte_mbuf *last_seg;
	struct nse_rx_entry *rxe;
	union nse_rx_desc rxd;
	struct rte_mbuf *nmb;
	struct rte_mbuf *rxm;
	u16 rx_packet_len;
	u16 rx_stat_err0;
	u16 nb_hold = 0;
	u16 nb_rx = 0;
	u64 dma_addr;
	u16 rx_id;
	u32 qsrc;

	rx_ring = rxq->rx_ring;
	sw_ring = rxq->sw_ring;
	first_seg = rxq->pkt_first_seg;
	last_seg = rxq->pkt_last_seg;
	rx_id = rxq->rx_tail;

	while (nb_rx < nb_pkts) {
		rxdp = &rx_ring[rx_id];
		rx_stat_err0 = le16_to_cpu(rxdp->wb.status_error0);

		/* Check the DD bit first */
		if (!(rx_stat_err0 & NSE_RXD_STATUS0_DD_M))
			break;

		rte_atomic_thread_fence(rte_memory_order_acquire);

		/* allocate mbuf */
		nmb = rte_mbuf_raw_alloc(rxq->mp);
		if (unlikely(!nmb)) {
			rxq->vsi->pf->dev_data->rx_mbuf_alloc_failed++;
			break;
		}
		rxd = *rxdp; /* copy descriptor in ring to temp variable */

		nb_hold++;
		rxe = &sw_ring[rx_id]; /* get corresponding mbuf in SW ring */
		rx_id++;
		if (unlikely(rx_id == rxq->nb_rx_desc))
			rx_id = 0;

		/* Prefetch next mbuf */
		rte_prefetch0(sw_ring[rx_id].mbuf);

		/**
		 * When next RX descriptor is on a cache line boundary,
		 * prefetch the next 4 RX descriptors and next 8 pointers
		 * to mbufs.
		 */
		if ((rx_id & 0x3) == 0) {
			rte_prefetch0(&rx_ring[rx_id]);
			rte_prefetch0(&sw_ring[rx_id]);
		}

		rxm = rxe->mbuf;
		rxe->mbuf = nmb;
		dma_addr = cpu_to_le64(rte_mbuf_data_iova_default(nmb));

		/* Set data buffer address and data length of the mbuf */
		rxdp->read.hdr_addr = 0;
		rxdp->read.pkt_addr = dma_addr;
		rx_packet_len = le16_to_cpu(rxd.wb.pktlen_sph_reentry) &
				NSE_RXD_PKT_LEN_M;
		rxm->data_len = rx_packet_len;
		rxm->next = NULL;
		rxm->data_off = RTE_PKTMBUF_HEADROOM;

		/**
		 * If this is the first buffer of the received packet, set the
		 * pointer to the first mbuf of the packet and initialize its
		 * context. Otherwise, update the total length and the number
		 * of segments of the current scattered packet, and update the
		 * pointer to the last mbuf of the current packet.
		 */
		if (!first_seg) {
			first_seg = rxm;
			first_seg->nb_segs = 1;
			first_seg->pkt_len = rx_packet_len;
		} else {
			first_seg->pkt_len += rx_packet_len;
			first_seg->nb_segs++;
			last_seg->next = rxm;
		}

		/**
		 * If this is not the last buffer of the received packet,
		 * update the pointer to the last mbuf of the current scattered
		 * packet and continue to parse the RX ring.
		 */
		if (!(rx_stat_err0 & NSE_RXD_STATUS0_EOP_M)) {
			last_seg = rxm;
			continue;
		}

		rxm->next = NULL;

		first_seg->port = rxq->port_id;
		first_seg->ol_flags = 0;

		/* fdir matched/missed count */
		qsrc = (rxd.wb.qsrc_sport_md01valid & NSE_RXD_QSRC_M) >>
		       NSE_RXD_QSRC_S;
		rxq->stats.qsrc_cnt[qsrc]++;

		nse_process_mbuf_fields_from_rxd(first_seg, &rxd);

		/* Prefetch data of first segment, if configured to do so. */
		rte_prefetch0(RTE_PTR_ADD(first_seg->buf_addr,
					  first_seg->data_off));
		rx_pkts[nb_rx++] = first_seg;
		first_seg = NULL;
	}

	/* Record index of the next RX descriptor to probe. */
	rxq->rx_tail = rx_id;
	rxq->pkt_first_seg = first_seg;
	rxq->pkt_last_seg = last_seg;

	/**
	 * If the number of free RX descriptors is greater than the RX free
	 * threshold of the queue, advance the Receive Descriptor Tail (RDT)
	 * register. Update the RDT with the value of the last processed RX
	 * descriptor minus 1, to guarantee that the RDT register is never
	 * equal to the RDH register, which creates a "full" ring situation
	 * from the hardware point of view.
	 */
	nb_hold = (u16)(nb_hold + rxq->nb_rx_hold);
	if (nb_hold > rxq->rx_free_thresh) {
		rx_id = (u16)(rx_id == 0 ?
				 (rxq->nb_rx_desc - 1) : (rx_id - 1));
		/* write TAIL register */
		rte_write32_wc(cpu_to_le32(rx_id), rxq->qrx_tail);
		nb_hold = 0;
	}
	rxq->nb_rx_hold = nb_hold;

	/* return received packet in the burst */
	return nb_rx;
}

const u32 *
nse_dev_supported_ptypes_get(struct rte_eth_dev *dev __rte_unused,
			     size_t *no_of_elements)
{
	static const u32 ptypes_os[] = {
		RTE_PTYPE_L2_ETHER,
		RTE_PTYPE_L2_ETHER_TIMESYNC,
		RTE_PTYPE_L2_ETHER_LLDP,
		RTE_PTYPE_L2_ETHER_ARP,
		RTE_PTYPE_L3_IPV4_EXT_UNKNOWN,
		RTE_PTYPE_L3_IPV6_EXT_UNKNOWN,
		RTE_PTYPE_L4_FRAG,
		RTE_PTYPE_L4_ICMP,
		RTE_PTYPE_L4_NONFRAG,
		RTE_PTYPE_L4_SCTP,
		RTE_PTYPE_L4_TCP,
		RTE_PTYPE_L4_UDP,
		RTE_PTYPE_TUNNEL_GRENAT,
		RTE_PTYPE_TUNNEL_IP,
		RTE_PTYPE_INNER_L2_ETHER,
		RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN,
		RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN,
		RTE_PTYPE_INNER_L4_FRAG,
		RTE_PTYPE_INNER_L4_ICMP,
		RTE_PTYPE_INNER_L4_NONFRAG,
		RTE_PTYPE_INNER_L4_SCTP,
		RTE_PTYPE_INNER_L4_TCP,
		RTE_PTYPE_INNER_L4_UDP,
	};

	*no_of_elements = RTE_DIM(ptypes_os);
	return ptypes_os;
}

void
nse_set_rx_function(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct nse_rx_queue *rxq;
	u32 frame_size, buf_size;
	u16 i;

	PMD_INIT_FUNC_TRACE();

	dev->data->scattered_rx = 0;
	for (i = 0; i < dev->data->nb_rx_queues; i++) {
		rxq = dev->data->rx_queues[i];
		if (!rxq)
			continue;
		if (rxq->offloads & RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT)
			continue;
		buf_size = rte_pktmbuf_data_room_size(rxq->mp) - RTE_PKTMBUF_HEADROOM;
		buf_size = RTE_ALIGN_FLOOR(buf_size, BIT(NSE_LAN_RXQ_CTX_DBUFF_SHIFT));
		buf_size = RTE_MIN(buf_size, (u32)NSE_RX_MAX_DATA_BUF_SIZE);
		frame_size = dev->data->mtu + NSE_ETH_OVERHEAD;
		if ((rxq->offloads & RTE_ETH_RX_OFFLOAD_SCATTER) || frame_size > buf_size)
			dev->data->scattered_rx = 1;
	}

	if (dev->data->scattered_rx) {
		/* Set the non-LRO scattered function */
		PMD_INIT_LOG(DEBUG,
			     "Using a Scattered function on port %d.",
			     dev->data->port_id);
		dev->rx_pkt_burst = nse_recv_scattered_pkts;
	} else if (ad->rx_bulk_alloc_allowed) {
		PMD_INIT_LOG(DEBUG,
			     "Rx Burst Bulk Alloc Preconditions are "
			     "satisfied. Rx Burst Bulk Alloc function "
			     "will be used on port %d.",
			     dev->data->port_id);
		dev->rx_pkt_burst = nse_recv_pkts_bulk_alloc;
	} else {
		PMD_INIT_LOG(DEBUG,
			     "Rx Burst Bulk Alloc Preconditions are not "
			     "satisfied, Normal Rx will be used on port %d.",
			     dev->data->port_id);
		dev->rx_pkt_burst = nse_recv_pkts;
	}
}

static const struct {
	eth_rx_burst_t pkt_burst;
	const char *info;
} nse_rx_burst_infos[] = {
	{ nse_recv_scattered_pkts,          "Scalar Scattered" },
	{ nse_recv_pkts_bulk_alloc,         "Scalar Bulk Alloc" },
	{ nse_recv_pkts,                    "Scalar" },
};

int
nse_rx_burst_mode_get(struct rte_eth_dev *dev, __rte_unused u16 queue_id,
		      struct rte_eth_burst_mode *mode)
{
	eth_rx_burst_t pkt_burst = dev->rx_pkt_burst;
	int ret = -EINVAL;
	unsigned int i;

	for (i = 0; i < RTE_DIM(nse_rx_burst_infos); ++i) {
		if (pkt_burst == nse_rx_burst_infos[i].pkt_burst) {
			snprintf(mode->info, sizeof(mode->info), "%s",
				 nse_rx_burst_infos[i].info);
			ret = 0;
			break;
		}
	}

	return ret;
}

static int
nse_xmit_cleanup_by_dd(struct nse_tx_queue *txq)
{
	volatile struct nse_tx_desc *txd = txq->tx_ring;
	u16 last_desc_cleaned = txq->last_desc_cleaned;
	struct nse_tx_entry *sw_ring = txq->sw_ring;
	u16 nb_tx_desc = txq->nb_tx_desc;
	u16 desc_to_clean_to;
	u16 nb_tx_to_clean;

	/* Determine the last descriptor needing to be cleaned */
	desc_to_clean_to = (u16)(last_desc_cleaned + txq->tx_rs_thresh);
	if (desc_to_clean_to >= nb_tx_desc)
		desc_to_clean_to = (u16)(desc_to_clean_to - nb_tx_desc);

	/* Check to make sure the last descriptor to clean is done */
	desc_to_clean_to = sw_ring[desc_to_clean_to].last_id;
	if (!(txd[desc_to_clean_to].cmd_type_offset_bsz &
	    cpu_to_le64(NSE_TXD_DD))) {
		PMD_TX_LOG(DEBUG, "TX descriptor %4u is not done "
			   "(port=%d queue=%d) value=0x%" PRIx64,
			   desc_to_clean_to,
			   txq->port_id, txq->queue_id,
			   txd[desc_to_clean_to].cmd_type_offset_bsz);
		/* Failed to clean any descriptors */
		return -1;
	}

	/* Figure out how many descriptors will be cleaned */
	if (last_desc_cleaned > desc_to_clean_to)
		nb_tx_to_clean = (u16)((nb_tx_desc - last_desc_cleaned) +
				       desc_to_clean_to);
	else
		nb_tx_to_clean = (u16)(desc_to_clean_to - last_desc_cleaned);

	/* The last descriptor to clean is done, so that means all the
	 * descriptors from the last descriptor that was cleaned
	 * up to the last descriptor with the RS bit set
	 * are done. Only reset the threshold descriptor.
	 */
	txd[desc_to_clean_to].cmd_type_offset_bsz = 0;

	/* Update the txq to reflect the last descriptor that was cleaned */
	txq->last_desc_cleaned = desc_to_clean_to;
	txq->nb_tx_free = (u16)(txq->nb_tx_free + nb_tx_to_clean);

	return 0;
}

static int
nse_xmit_cleanup_by_txcq_one_cqd(struct nse_tx_queue *txq, u32 cqd)
{
	u16 cqd_txq_q_index = (u16)NSE_LAN_TXCQD_TXQ_ID(cqd);
	u16 cqd_txq_head = (u16)NSE_LAN_TXCQD_TX_HEAD(cqd);
	struct nse_tx_entry *sw_ring = txq->sw_ring;
	u16 nb_tx_desc = txq->nb_tx_desc;
	u16 last_desc_cleaned;
	u16 desc_to_clean_to;
	u16 nb_tx_to_clean;
	int ret = -1;

	if (cqd_txq_q_index != txq->queue_id) {
		PMD_TX_LOG(DEBUG,
			   "[%s] BAD case: cqd_txq_q_index=%d, txq->queue_id=%d",
			   __func__, cqd_txq_q_index, txq->queue_id);
		return -1;
	}

	while (1) {
		nb_tx_to_clean = 0;

		last_desc_cleaned = txq->last_desc_cleaned;

		desc_to_clean_to = (u16)(last_desc_cleaned + txq->tx_rs_thresh);
		if (desc_to_clean_to >= nb_tx_desc)
			desc_to_clean_to = (u16)(desc_to_clean_to - nb_tx_desc);

		desc_to_clean_to = sw_ring[desc_to_clean_to].last_id;

		if (last_desc_cleaned < desc_to_clean_to) {
			/* Without wrap, a head inside this range is not done. */
			if (cqd_txq_head >= last_desc_cleaned &&
			    cqd_txq_head <= desc_to_clean_to)
				break;

			nb_tx_to_clean = (u16)(desc_to_clean_to - last_desc_cleaned);
			ret = 0;
		} else {
			/* With wrap, the head must be between the two endpoints. */
			if (cqd_txq_head >= last_desc_cleaned ||
			    cqd_txq_head <= desc_to_clean_to)
				break;

			nb_tx_to_clean = (u16)(nb_tx_desc - last_desc_cleaned + desc_to_clean_to);
			ret = 0;
		}

		txq->last_desc_cleaned = desc_to_clean_to;
		txq->nb_tx_free = (u16)(txq->nb_tx_free + nb_tx_to_clean);
	}

	return ret;
}

static int
nse_xmit_cleanup_by_txcq(struct nse_vsi *vsi, struct nse_tx_queue *txq,
			 bool one_cqd)
{
	volatile struct nse_lan_txcq_desc *cq_desc;
	struct nse_txcq_queue *cq;
	u32 cqd_generation;
	int ret_one_cqd;
	u32 cqd;
	u32 ntc;
	int ret;

	cq = (struct nse_txcq_queue *)vsi->txcq_rings[txq->queue_id]->txcq;
	ntc = cq->next_to_clean;
	ret = -1;
	ret_one_cqd = -1;

	do {
		cq_desc = &cq->desc[ntc];
		cqd = le32_to_cpu(cq_desc->data);
		cqd_generation = NSE_LAN_TXCQD_GENERATION(cqd);

		if (cqd_generation == cq->generation)
			break;

		ret_one_cqd = nse_xmit_cleanup_by_txcq_one_cqd(txq, cqd);
		if (!ret_one_cqd) /* some tx-desc are DONE */
			ret = 0;

		ntc++;
		if (ntc == cq->count) {
			ntc = 0;
			cq->generation = !cq->generation;
		}
	} while (!one_cqd);

	cq->next_to_clean = ntc;

	return ret;
}

static int
nse_xmit_cleanup(struct nse_tx_queue *txq)
{
	if (txq->vsi->sw_conf.lan_tx_use_cq)
		return nse_xmit_cleanup_by_txcq(txq->vsi, txq, true);
	else
		return nse_xmit_cleanup_by_dd(txq);
}

/* HW requires that TX buffer size ranges from 1B up to (16K-1)B. */
#define NSE_MAX_DATA_PER_TXD	0x3FFFULL

/* Calculate the number of TX descriptors needed for each pkt */
static inline u16
nse_calc_pkt_desc(struct rte_mbuf *tx_pkt)
{
	struct rte_mbuf *txd = tx_pkt;
	u16 count = 0;

	while (txd != NULL) {
		count += DIV_ROUND_UP(txd->data_len, NSE_MAX_DATA_PER_TXD);
		txd = txd->next;
	}

	return count;
}

static inline void
nse_build_tx_offload_params(struct nse_tx_offload_params *off,
			    struct nse_tx_queue *txq, struct rte_mbuf *m,
			    u16 *nb_desc_ctx)
{
	u64 cd_mss, td_tlen_tso;
	struct nse_vsi *vsi;
	struct nse_hw *hw;
	u64 val64;

	vsi = txq->vsi;
	hw = vsi->hw;

	*nb_desc_ctx = 0;

	if (m->ol_flags & RTE_MBUF_F_TX_TUNNEL_MASK)
		val64 = m->outer_l2_len;
	else
		val64 = m->l2_len;

	if (val64 < RTE_ETHER_HDR_LEN)
		val64 = RTE_ETHER_HDR_LEN;

	off->td_cmd_type_offset_bsz |= NSE_TXD_MACLEN(val64 >> 1);

	if (m->ol_flags & RTE_MBUF_F_TX_QINQ) {
		*nb_desc_ctx = 1;

		off->tx_flags |= NSE_TX_FLAGS_VLAN_QINQ;

		off->cd_qw1 |= NSE_TXD_CTX_IL2TAG2 | NSE_TXD_CTX_IL2TAG1;
		off->cd_qw1 |= (u64)NSE_TXD_CTX_L2TAG1(m->vlan_tci);
		off->cd_l2tag2 = m->vlan_tci_outer;
	} else if (m->ol_flags & RTE_MBUF_F_TX_VLAN) {
		*nb_desc_ctx = 1;

		off->tx_flags |= NSE_TX_FLAGS_VLAN;

		if (vsi->vlan_tx_flag & NSE_VLAN_TX_FLAG_TAG_LOC_L2TAG2) {
			off->cd_qw1 |= NSE_TXD_CTX_IL2TAG2;
			off->cd_l2tag2 = m->vlan_tci;
		} else {
			off->cd_qw1 |= NSE_TXD_CTX_IL2TAG1;
			off->cd_qw1 |= (u64)NSE_TXD_CTX_L2TAG1(m->vlan_tci);
		}
	}

	off->td_tlen = m->pkt_len;

	if (m->ol_flags & (RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_UDP_SEG)) {
		*nb_desc_ctx = 1;

		off->tx_flags |= NSE_TX_FLAGS_TSO;
		off->header_len = m->l2_len + m->l3_len + m->l4_len;
		off->header_len += (m->ol_flags & RTE_MBUF_F_TX_TUNNEL_MASK) ?
				   (m->outer_l2_len + m->outer_l3_len) : 0;

		td_tlen_tso = m->pkt_len - off->header_len;
		cd_mss = m->tso_segsz;

		off->cd_qw1 |= NSE_TXD_CTX_TSO_M | NSE_TXD_CTX_MSS(cd_mss);

		off->td_tlen = td_tlen_tso;
	}

	if (m->ol_flags & NSE_TX_CKSUM_OFFLOAD_MASK) {
		if (!(off->tx_flags & NSE_TX_FLAGS_TSO))
			off->tx_flags |= NSE_TX_FLAGS_TCSUM;

		if (m->ol_flags & RTE_MBUF_F_TX_TUNNEL_MASK) {
			if (m->ol_flags & RTE_MBUF_F_TX_OUTER_IP_CKSUM)
				off->cd_tunneling_params |= NSE_TXD_CTX_EIPT_IPV4_CSUM;
			else if (m->ol_flags & RTE_MBUF_F_TX_OUTER_IPV4)
				off->cd_tunneling_params |= NSE_TXD_CTX_EIPT_IPV4_NO_CSUM;
			else if (m->ol_flags & RTE_MBUF_F_TX_OUTER_IPV6)
				off->cd_tunneling_params |= NSE_TXD_CTX_EIPT_IPV6;

			/* EIPLEN: External (outer) IP header length, in DWords */
			off->cd_tunneling_params |=
				NSE_TXD_CTX_EIPLEN((u32)m->outer_l3_len >> 2);

			switch (m->ol_flags & RTE_MBUF_F_TX_TUNNEL_MASK) {
			case RTE_MBUF_F_TX_TUNNEL_IPIP:
				break;
			case RTE_MBUF_F_TX_TUNNEL_VXLAN:
			case RTE_MBUF_F_TX_TUNNEL_VXLAN_GPE:
			case RTE_MBUF_F_TX_TUNNEL_GENEVE:
				off->cd_tunneling_params |= NSE_TXD_CTX_L4TUNT_UDP;
				if (m->ol_flags & RTE_MBUF_F_TX_OUTER_UDP_CKSUM)
					off->cd_tunneling_params |= NSE_TXD_CTX_L4T_CS_M;
				break;
			case RTE_MBUF_F_TX_TUNNEL_GRE:
				off->cd_tunneling_params |= NSE_TXD_CTX_L4TUNT_GRE;
				break;
			default:
				/* prep_pkts() already checked unsupported tunnel types */
				break;
			}

			/* L4TUNLEN: L4 Tunneling Length, in Words
			 *
			 * We depend on app to set rte_mbuf.l2_len correctly.
			 * For IP in GRE it should be set to the length of the GRE
			 * header;
			 * For MAC in GRE or MAC in UDP it should be set to the length
			 * of the GRE or UDP headers plus the inner MAC up to including
			 * its last Ethertype.
			 * If MPLS labels exists, it should include them as well.
			 */
			off->cd_tunneling_params |=
				NSE_TXD_CTX_L4TUNLE((u32)m->l2_len >> 1);

			off->tx_flags |= NSE_TX_FLAGS_TUNNEL;

			*nb_desc_ctx = 1;
		}

		if (m->ol_flags & RTE_MBUF_F_TX_IP_CKSUM) {
			off->td_cmd_type_offset_bsz |= NSE_TXD_IIPT_IPV4_CSUM;
			off->td_cmd_type_offset_bsz |=
				NSE_TXD_IPLEN((u64)m->l3_len >> 2);
		} else if (m->ol_flags & RTE_MBUF_F_TX_IPV4) {
			off->td_cmd_type_offset_bsz |= NSE_TXD_IIPT_IPV4_NO_CSUM;
			off->td_cmd_type_offset_bsz |=
				NSE_TXD_IPLEN((u64)m->l3_len >> 2);
		} else if (m->ol_flags & RTE_MBUF_F_TX_IPV6) {
			off->td_cmd_type_offset_bsz |= NSE_TXD_IIPT_IPV6;
			off->td_cmd_type_offset_bsz |=
				NSE_TXD_IPLEN((u64)m->l3_len >> 2);
		}

		if ((m->ol_flags & RTE_MBUF_F_TX_TCP_SEG) ||
		    ((m->ol_flags & RTE_MBUF_F_TX_L4_MASK) == RTE_MBUF_F_TX_TCP_CKSUM)) {
			/* TSO or TCP CSUM offload */
			off->td_cmd_type_offset_bsz |=
				(NSE_TXD_L4TYPE_TCP | NSE_TXD_L4CSUM);
			off->td_cmd_type_offset_bsz |=
				NSE_TXD_L4LEN((u64)m->l4_len >> 2);
		} else if ((m->ol_flags & RTE_MBUF_F_TX_UDP_SEG) ||
			   ((m->ol_flags & RTE_MBUF_F_TX_L4_MASK) ==
			    RTE_MBUF_F_TX_UDP_CKSUM)) {
			/* USO or UDP CSUM offload */
			off->td_cmd_type_offset_bsz |=
				(NSE_TXD_L4TYPE_UDP | NSE_TXD_L4CSUM);
			off->td_cmd_type_offset_bsz |=
				NSE_TXD_L4LEN((u64)m->l4_len >> 2);
		} else if ((m->ol_flags & RTE_MBUF_F_TX_L4_MASK) ==
			   RTE_MBUF_F_TX_SCTP_CKSUM) {
			/* SCTP CRC offload */
			off->td_cmd_type_offset_bsz |=
				(NSE_TXD_L4TYPE_SCTP | NSE_TXD_L4CSUM);
			off->td_cmd_type_offset_bsz |=
				NSE_TXD_L4LEN((u64)m->l4_len >> 2);
		}
	}

	if (hw->devargs.loopback_mode == NSE_LOOPBACK_MODE_SWITCH) {
		*nb_desc_ctx = 1;
		off->cd_qw1 |= (NSE_TX_DESC_DTYPE_CTX << NSE_TXD_CTX_DTYPE_S) |
				NSE_TXD_CTX_SWITCH_UPLINK;
	}

	if (*nb_desc_ctx) {
		off->cd_qw1 |= (NSE_TX_DESC_DTYPE_CTX << NSE_TXD_CTX_DTYPE_S);
		off->td_cmd_type_offset_bsz |= NSE_TXD_CC;
	}
}

static inline void
nse_fill_data_desc(volatile struct nse_tx_desc *desc,
		   struct nse_tx_offload_params *off, u16 buffsz,
		   u64 buffer_addr)
{
	/* fill data descriptor qw1 from template */
	desc->cmd_type_offset_bsz =
		cpu_to_le64((NSE_TX_DESC_DTYPE_DATA << NSE_TXD_DTYPE_S) |
			    off->td_cmd_type_offset_bsz |
			    NSE_TXD_TLEN(off->td_tlen) |
			    NSE_TXD_BSIZE((u64)buffsz));

	desc->buf_addr = cpu_to_le64(buffer_addr);
}

static inline void
nse_fill_data_desc_simple(volatile struct nse_tx_desc *desc,
	u64 td_cmd_type_offset_bsz, u64 td_tlen, u16 buffsz,
	u64 buffer_addr)
{
	/* fill data descriptor qw1 from template */
	desc->cmd_type_offset_bsz =
		cpu_to_le64((NSE_TX_DESC_DTYPE_DATA << NSE_TXD_DTYPE_S) |
			    td_cmd_type_offset_bsz |
			    NSE_TXD_TLEN(td_tlen) |
			    NSE_TXD_BSIZE((u64)buffsz));

	desc->buf_addr = cpu_to_le64(buffer_addr);
}

u16
nse_xmit_pkts(void *tx_queue, struct rte_mbuf **tx_pkts, u16 nb_pkts)
{
	u16 nb_desc_ctx, nb_desc_data, nb_desc_required;
	struct nse_tx_offload_params tx_offload;
	volatile struct nse_tx_desc *tx_ring;
	volatile struct nse_tx_desc *txd;
	struct nse_tx_entry *txe, *txn;
	struct nse_tx_entry *sw_ring;
	struct nse_tx_queue *txq;
	struct rte_mbuf *tx_pkt;
	struct rte_mbuf *m_seg;
	u64 buf_dma_addr;
	u16 tx_last;
	u16 tx_id;
	u16 nb_tx;
	u16 slen;

	txq = tx_queue;
	sw_ring = txq->sw_ring;
	tx_ring = txq->tx_ring;
	tx_id = txq->tx_tail;
	txe = &sw_ring[tx_id];

	/* Check if the descriptor ring needs to be cleaned. */
	if (txq->nb_tx_free < txq->tx_free_thresh)
		(void)nse_xmit_cleanup(txq);

	for (nb_tx = 0; nb_tx < nb_pkts; nb_tx++) {
		memset(&tx_offload, 0, sizeof(tx_offload));

		tx_pkt = *tx_pkts++;

		nb_desc_data = tx_pkt->nb_segs;

		nse_build_tx_offload_params(&tx_offload, txq, tx_pkt, &nb_desc_ctx);

		/* The number of descriptors that must be allocated for
		 * a packet equals to the number of the segments of that
		 * packet plus the number of context descriptor if needed.
		 * Recalculate the needed tx descs when TSO enabled in case
		 * the mbuf data size exceeds max data size that hw allows
		 * per tx desc.
		 */
		if (tx_pkt->ol_flags & (RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_UDP_SEG))
			nb_desc_required = nse_calc_pkt_desc(tx_pkt) + nb_desc_ctx;
		else
			nb_desc_required = nb_desc_data + nb_desc_ctx;

		tx_last = (u16)(tx_id + nb_desc_required - 1);

		/* Circular ring */
		if (tx_last >= txq->nb_tx_desc)
			tx_last = (u16)(tx_last - txq->nb_tx_desc);

		if (nb_desc_required > txq->nb_tx_free) {
			if (nse_xmit_cleanup(txq) != 0)
				goto cleanup_failed;
			if (unlikely(nb_desc_required > txq->tx_rs_thresh)) {
				while (nb_desc_required > txq->nb_tx_free) {
					if (nse_xmit_cleanup(txq) != 0)
						goto cleanup_failed;
				}
			}
		}

		/* Setup TX context descriptor if required */
		if (nb_desc_ctx) {
			volatile struct nse_tx_ctx_desc *cdesc =
				(volatile struct nse_tx_ctx_desc *)&tx_ring[tx_id];

			txn = &sw_ring[txe->next_id];
			RTE_MBUF_PREFETCH_TO_FREE(txn->mbuf);
			if (txe->mbuf) {
				rte_pktmbuf_free_seg(txe->mbuf);
				txe->mbuf = NULL;
			}

			/* setup context descriptor */
			cdesc->tunneling_params = cpu_to_le32(tx_offload.cd_tunneling_params);
			cdesc->l2tag2 = cpu_to_le16(tx_offload.cd_l2tag2);
			cdesc->control = cpu_to_le16(tx_offload.cd_control);
			cdesc->qw1 = cpu_to_le64(tx_offload.cd_qw1);

			txe->last_id = tx_last;
			tx_id = txe->next_id;
			txe = txn;
		}

		m_seg = tx_pkt;

		do {
			txd = &tx_ring[tx_id];
			txn = &sw_ring[txe->next_id];

			if (txe->mbuf)
				rte_pktmbuf_free_seg(txe->mbuf);

			txe->mbuf = m_seg;

			/* Setup TX Descriptor */
			slen = m_seg->data_len;

			buf_dma_addr = rte_mbuf_data_iova(m_seg);

			while ((m_seg->ol_flags & (RTE_MBUF_F_TX_TCP_SEG |
						   RTE_MBUF_F_TX_UDP_SEG)) &&
			       unlikely(slen > NSE_MAX_DATA_PER_TXD)) {
				nse_fill_data_desc(txd, &tx_offload,
						   NSE_MAX_DATA_PER_TXD,
						   buf_dma_addr);

				buf_dma_addr += NSE_MAX_DATA_PER_TXD;
				slen -= NSE_MAX_DATA_PER_TXD;

				txe->last_id = tx_last;
				tx_id = txe->next_id;
				txe = txn;
				txd = &tx_ring[tx_id];
				txn = &sw_ring[txe->next_id];
			}

			if (slen) {
				nse_fill_data_desc(txd, &tx_offload,
						   slen, buf_dma_addr);

				txe->last_id = tx_last;
				tx_id = txe->next_id;
				txe = txn;
			}

			m_seg = m_seg->next;
		} while (m_seg);

		/* fill the last descriptor with End of Packet (EOP) bit */
		tx_offload.td_cmd_type_offset_bsz |= NSE_TXD_EOP;
		/* set RS bit on the last descriptor of one packet */
		if (!txq->vsi->hw->devargs.lan_tx_rs)
			tx_offload.td_cmd_type_offset_bsz |= NSE_TXD_RS;

		txq->nb_tx_used = (u16)(txq->nb_tx_used + nb_desc_required);
		txq->nb_tx_free = (u16)(txq->nb_tx_free - nb_desc_required);

		if (txq->nb_tx_used >= txq->tx_rs_thresh) {
			PMD_TX_LOG(DEBUG,
				   "Setting RS bit on TXD id="
				   "%4u (port=%d queue=%d)",
				   tx_last, txq->port_id, txq->queue_id);

			tx_offload.td_cmd_type_offset_bsz |= NSE_TXD_RS;

			/* Update txq RS bit counters */
			txq->nb_tx_used = 0;
		}

		/* add EOP and RS if any */
		txd->cmd_type_offset_bsz |= cpu_to_le64(tx_offload.td_cmd_type_offset_bsz);
	}

end_of_tx:
	rte_wmb();

	/* update Tail register */
	writel(tx_id, txq->qtx_tail);
	txq->tx_tail = tx_id;

	return nb_tx;

cleanup_failed:
	if (nb_tx == 0)
		return 0;
	goto end_of_tx;
}

static inline int
nse_tx_free_bufs(struct nse_tx_queue *txq)
{
	struct nse_tx_entry *txep;
	u16 i;

	if (!(txq->tx_ring[txq->tx_next_dd].cmd_type_offset_bsz &
	      cpu_to_le64(NSE_TXD_DD)))
		return 0;

	txep = &txq->sw_ring[txq->tx_next_dd - (txq->tx_rs_thresh - 1)];

	for (i = 0; i < txq->tx_rs_thresh; i++)
		rte_prefetch0((txep + i)->mbuf);

	if (txq->offloads & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) {
		for (i = 0; i < txq->tx_rs_thresh; ++i, ++txep) {
			rte_mempool_put(txep->mbuf->pool, txep->mbuf);
			txep->mbuf = NULL;
		}
	} else {
		for (i = 0; i < txq->tx_rs_thresh; ++i, ++txep) {
			rte_pktmbuf_free_seg(txep->mbuf);
			txep->mbuf = NULL;
		}
	}

	txq->nb_tx_free = (u16)(txq->nb_tx_free + txq->tx_rs_thresh);
	txq->tx_next_dd = (u16)(txq->tx_next_dd + txq->tx_rs_thresh);
	if (txq->tx_next_dd >= txq->nb_tx_desc)
		txq->tx_next_dd = (u16)(txq->tx_rs_thresh - 1);

	return txq->tx_rs_thresh;
}

static int
nse_tx_done_cleanup_full(struct nse_tx_queue *txq,
			u32 free_cnt)
{
	struct nse_tx_entry *swr_ring = txq->sw_ring;
	u16 i, tx_last, tx_id;
	u16 nb_tx_free_last;
	u16 nb_tx_to_clean;
	u32 pkt_cnt;

	/* Start free mbuf from the next of tx_tail */
	tx_last = txq->tx_tail;
	tx_id  = swr_ring[tx_last].next_id;

	if (txq->nb_tx_free == 0 && nse_xmit_cleanup(txq))
		return 0;

	nb_tx_to_clean = txq->nb_tx_free;
	nb_tx_free_last = txq->nb_tx_free;
	if (!free_cnt)
		free_cnt = txq->nb_tx_desc;

	/* Loop through swr_ring to count the amount of
	 * freeable mbufs and packets.
	 */
	for (pkt_cnt = 0; pkt_cnt < free_cnt; ) {
		for (i = 0; i < nb_tx_to_clean &&
		     pkt_cnt < free_cnt &&
		     tx_id != tx_last; i++) {
			if (swr_ring[tx_id].mbuf != NULL) {
				rte_pktmbuf_free_seg(swr_ring[tx_id].mbuf);
				swr_ring[tx_id].mbuf = NULL;

				/* Count the last segment in the packet. */
				pkt_cnt += (swr_ring[tx_id].last_id == tx_id);
			}

			tx_id = swr_ring[tx_id].next_id;
		}

		if (txq->tx_rs_thresh > txq->nb_tx_desc -
		    txq->nb_tx_free || tx_id == tx_last)
			break;

		if (pkt_cnt < free_cnt) {
			if (nse_xmit_cleanup(txq))
				break;

			nb_tx_to_clean = txq->nb_tx_free - nb_tx_free_last;
			nb_tx_free_last = txq->nb_tx_free;
		}
	}

	return (int)pkt_cnt;
}

static int
nse_tx_done_cleanup_simple(struct nse_tx_queue *txq,
			u32 free_cnt)
{
	int i, n, cnt;

	if (free_cnt == 0 || free_cnt > txq->nb_tx_desc)
		free_cnt = txq->nb_tx_desc;

	cnt = free_cnt - free_cnt % txq->tx_rs_thresh;

	for (i = 0; i < cnt; i += n) {
		if (txq->nb_tx_desc - txq->nb_tx_free < txq->tx_rs_thresh)
			break;

		n = nse_tx_free_bufs(txq);

		if (n == 0)
			break;
	}

	return i;
}

int
nse_tx_done_cleanup(void *txq, u32 free_cnt)
{
	struct nse_tx_queue *q = txq;
	struct nse_adapter *ad;

	ad = nse_dev_adapter(&rte_eth_devices[q->port_id]);

	if (ad->tx_simple_allowed)
		return nse_tx_done_cleanup_simple(q, free_cnt);
	else
		return nse_tx_done_cleanup_full(q, free_cnt);
}

/* Populate 4 descriptors with data from 4 mbufs */
static inline void
nse_tx4(volatile struct nse_tx_desc *txdp, struct rte_mbuf **pkts)
{
	u64 dma_addr, cmd_type_offset_bsz;
	u32 i;

	for (i = 0; i < 4; i++, txdp++, pkts++) {
		dma_addr = rte_mbuf_data_iova(*pkts);

		if ((*pkts)->l2_len >= RTE_ETHER_HDR_LEN)
			cmd_type_offset_bsz = NSE_TXD_MACLEN((u64)((*pkts)->l2_len >> 1));
		else
			cmd_type_offset_bsz = NSE_TXD_MACLEN((u64)(RTE_ETHER_HDR_LEN >> 1));

		cmd_type_offset_bsz |= (u64)NSE_TXD_EOP;

		nse_fill_data_desc_simple(txdp, cmd_type_offset_bsz,
					  (*pkts)->data_len, (*pkts)->data_len, dma_addr);
	}
}

/* Populate 1 descriptor with data from 1 mbuf */
static inline void
nse_tx1(volatile struct nse_tx_desc *txdp, struct rte_mbuf **pkts)
{
	u64 dma_addr, cmd_type_offset_bsz;

	dma_addr = rte_mbuf_data_iova(*pkts);

	if ((*pkts)->l2_len >= RTE_ETHER_HDR_LEN)
		cmd_type_offset_bsz = NSE_TXD_MACLEN((u64)((*pkts)->l2_len >> 1));
	else
		cmd_type_offset_bsz = NSE_TXD_MACLEN((u64)(RTE_ETHER_HDR_LEN >> 1));

	cmd_type_offset_bsz |= (u64)NSE_TXD_EOP;

	nse_fill_data_desc_simple(txdp, cmd_type_offset_bsz,
				  (*pkts)->data_len, (*pkts)->data_len, dma_addr);
}

#define NSE_TX_DESCS_PER_LOOP 4
#define NSE_TX_DESCS_PER_LOOP_MASK (NSE_TX_DESCS_PER_LOOP - 1)

static inline void
nse_tx_fill_hw_ring(struct nse_tx_queue *txq, struct rte_mbuf **pkts,
		    u16 nb_pkts)
{
	volatile struct nse_tx_desc *txdp = &txq->tx_ring[txq->tx_tail];
	struct nse_tx_entry *txep = &txq->sw_ring[txq->tx_tail];
	int mainpart, leftover;
	int i, j;

	/**
	 * Process most of the packets in chunks of N pkts.  Any
	 * leftover packets will get processed one at a time.
	 */
	mainpart = nb_pkts & ((u32)~NSE_TX_DESCS_PER_LOOP_MASK);
	leftover = nb_pkts & ((u32)NSE_TX_DESCS_PER_LOOP_MASK);
	for (i = 0; i < mainpart; i += NSE_TX_DESCS_PER_LOOP) {
		/* Copy N mbuf pointers to the S/W ring */
		for (j = 0; j < NSE_TX_DESCS_PER_LOOP; ++j)
			(txep + i + j)->mbuf = *(pkts + i + j);
		nse_tx4(txdp + i, pkts + i);
	}

	if (unlikely(leftover > 0)) {
		for (i = 0; i < leftover; ++i) {
			(txep + mainpart + i)->mbuf = *(pkts + mainpart + i);
			nse_tx1(txdp + mainpart + i, pkts + mainpart + i);
		}
	}
}

static inline u16
nse_tx_xmit_pkts(struct nse_tx_queue *txq, struct rte_mbuf **tx_pkts,
		 u16 nb_pkts)
{
	volatile struct nse_tx_desc *txr = txq->tx_ring;
	u16 n = 0;

	/**
	 * Begin scanning the H/W ring for done descriptors when the number
	 * of available descriptors drops below tx_free_thresh. For each done
	 * descriptor, free the associated buffer.
	 */
	if (txq->nb_tx_free < txq->tx_free_thresh)
		nse_tx_free_bufs(txq);

	/* Use available descriptor only */
	nb_pkts = (u16)RTE_MIN(txq->nb_tx_free, nb_pkts);
	if (unlikely(!nb_pkts))
		return 0;

	txq->nb_tx_free = (u16)(txq->nb_tx_free - nb_pkts);
	if ((txq->tx_tail + nb_pkts) > txq->nb_tx_desc) {
		n = (u16)(txq->nb_tx_desc - txq->tx_tail);
		nse_tx_fill_hw_ring(txq, tx_pkts, n);
		txr[txq->tx_next_rs].cmd_type_offset_bsz |=
			cpu_to_le64((u64)NSE_TXD_RS);
		txq->tx_next_rs = (u16)(txq->tx_rs_thresh - 1);
		txq->tx_tail = 0;
	}

	/* Fill hardware descriptor ring with mbuf data */
	nse_tx_fill_hw_ring(txq, tx_pkts + n, (u16)(nb_pkts - n));
	txq->tx_tail = (u16)(txq->tx_tail + (nb_pkts - n));

	/* Determine if RS bit needs to be set */
	if (txq->tx_tail > txq->tx_next_rs) {
		txr[txq->tx_next_rs].cmd_type_offset_bsz |=
			cpu_to_le64(((u64)NSE_TXD_RS));
		txq->tx_next_rs = (u16)(txq->tx_next_rs + txq->tx_rs_thresh);
		if (txq->tx_next_rs >= txq->nb_tx_desc)
			txq->tx_next_rs = (u16)(txq->tx_rs_thresh - 1);
	}

	if (txq->tx_tail >= txq->nb_tx_desc)
		txq->tx_tail = 0;

	/* Update the tx tail register */
	rte_write32_wc(cpu_to_le32(txq->tx_tail), txq->qtx_tail);

	return nb_pkts;
}

static u16
nse_xmit_pkts_simple(void *tx_queue, struct rte_mbuf **tx_pkts, u16 nb_pkts)
{
	u16 nb_tx = 0;

	if (likely(nb_pkts <= NSE_TX_MAX_BURST))
		return nse_tx_xmit_pkts((struct nse_tx_queue *)tx_queue,
					tx_pkts, nb_pkts);

	while (nb_pkts) {
		u16 ret, num;

		num = (u16)RTE_MIN(nb_pkts, NSE_TX_MAX_BURST);
		ret = nse_tx_xmit_pkts((struct nse_tx_queue *)tx_queue,
				       &tx_pkts[nb_tx], num);
		nb_tx = (u16)(nb_tx + ret);
		nb_pkts = (u16)(nb_pkts - ret);
		if (ret < num)
			break;
	}

	return nb_tx;
}

u16
nse_prep_pkts(void *tx_queue, struct rte_mbuf **tx_pkts, u16 nb_pkts)
{
	struct nse_tx_queue *txq = tx_queue;
	struct rte_mbuf *m;
	u64 ol_flags;
	int i, ret;

	for (i = 0; i < nb_pkts; i++) {
		m = tx_pkts[i];
		ol_flags = m->ol_flags;

		if (!(ol_flags & (RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_UDP_SEG))) {
			if (m->nb_segs > NSE_TX_MAX_MTU_SEG ||
			    m->pkt_len > NSE_FRAME_SIZE_MAX) {
				rte_errno = EINVAL;
				return i;
			}
		} else {
			if (ol_flags & RTE_MBUF_F_TX_IEEE1588_TMST) {
				rte_errno = EINVAL;
				return i;
			}

			if (m->tso_segsz < NSE_MIN_TSO_MSS ||
			    m->tso_segsz > NSE_MAX_TSO_MSS ||
			    m->pkt_len > NSE_MAX_TSO_FRAME_SIZE ||
			    m->nb_segs > txq->nb_tx_desc) {
				/* MSS outside the range are considered malicious */
				rte_errno = EINVAL;
				return i;
			}
		}

		if (ol_flags & NSE_TX_OFFLOAD_NOTSUP_MASK) {
			rte_errno = ENOTSUP;
			return i;
		}

		if (m->pkt_len < NSE_MIN_TX_LEN) {
			rte_errno = EINVAL;
			return i;
		}

		if (m->ol_flags & RTE_MBUF_F_TX_TUNNEL_MASK) {
			/* unsupported tunnel types */
			if (((m->ol_flags & RTE_MBUF_F_TX_TUNNEL_MASK) |
			     NSE_SUPPORT_TUNNEL_TYPES) !=
			    NSE_SUPPORT_TUNNEL_TYPES) {
				rte_errno = EINVAL;
				return i;
			}

			if (m->outer_l2_len > NSE_TXD_CTX_MACLEN_MAX_IN_BYTE ||
			    (m->outer_l2_len & 0x1)) {
				rte_errno = EINVAL;
				return i;
			}

			if (m->outer_l3_len > NSE_TXD_IPLEN_MAX_IN_BYTE ||
			    (m->outer_l3_len & 0x3)) {
				rte_errno = EINVAL;
				return i;
			}
		} else {
			if (m->l2_len > NSE_TXD_CTX_MACLEN_MAX_IN_BYTE ||
			    (m->l2_len & 0x1)) {
				rte_errno = EINVAL;
				return i;
			}

			if (m->l3_len > NSE_TXD_IPLEN_MAX_IN_BYTE ||
			    (m->l3_len & 0x3)) {
				rte_errno = EINVAL;
				return i;
			}
		}

		if (m->l4_len > NSE_TXD_L4LEN_MAX_IN_BYTE || (m->l4_len & 0x3)) {
			rte_errno = EINVAL;
			return i;
		}

#ifdef RTE_ETHDEV_DEBUG_TX
		ret = rte_validate_tx_offload(m);
		if (ret != 0) {
			rte_errno = -ret;
			return i;
		}
#endif
		ret = rte_net_intel_cksum_prepare(m);
		if (ret != 0) {
			rte_errno = -ret;
			return i;
		}
	}
	return i;
}

void __rte_cold
nse_set_tx_function(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);

	if (ad->tx_simple_allowed) {
		PMD_INIT_LOG(DEBUG, "Simple tx finally be used.");
		dev->tx_pkt_burst = nse_xmit_pkts_simple;
		dev->tx_pkt_prepare = NULL;
	} else {
		PMD_INIT_LOG(DEBUG, "Normal tx finally be used.");
		dev->tx_pkt_burst = nse_xmit_pkts;
		dev->tx_pkt_prepare = nse_prep_pkts;
	}
}

static const struct {
	eth_tx_burst_t pkt_burst;
	const char *info;
} nse_tx_burst_infos[] = {
	{ nse_xmit_pkts_simple,   "Scalar Simple" },
	{ nse_xmit_pkts,          "Scalar" },
};

int
nse_tx_burst_mode_get(struct rte_eth_dev *dev, __rte_unused u16 queue_id,
		      struct rte_eth_burst_mode *mode)
{
	eth_tx_burst_t pkt_burst = dev->tx_pkt_burst;
	unsigned int i;
	int ret = -EINVAL;

	for (i = 0; i < RTE_DIM(nse_tx_burst_infos); ++i) {
		if (pkt_burst == nse_tx_burst_infos[i].pkt_burst) {
			snprintf(mode->info, sizeof(mode->info), "%s",
				 nse_tx_burst_infos[i].info);
			ret = 0;
			break;
		}
	}

	return ret;
}
