/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <rte_mbuf_ptype.h>

#include "nse_type.h"
#include "nse_logs.h"
#include "nse_adminq.h"
#include "nse_hw_reg.h"
#include "nse_lan_tx_rx.h"
#include "nse_common.h"

static int
nse_aq_dis_ena_lan_rxq_txq(struct nse_ring *ring, u8 opc_subcode,
			   u16 q_abs_id, u16 irqll_msix)
{
	struct nse_aqc_lan_ena_dis_rxq_txq cmd_data = { 0 };
	struct nse_hw *hw = ring->hw;
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_common_hdr(hw, &cmd_data.hdr, NSE_VSI_INVAL_ID);
	cmd_data.q_abs_id = cpu_to_le16(q_abs_id);
	cmd_data.irqll_msix = cpu_to_le16(irqll_msix);

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LAN, opc_subcode);

	return nse_aq_send_cmd(hw, &desc, &cmd_data, sizeof(cmd_data));
}

static int
nse_aq_dis_ena_lan_txcq(struct nse_ring *ring, u8 opc_subcode,
			u16 abs_id, u16 irqll_msix)
{
	struct nse_aqc_disable_enable_lan_cq cmd_data;
	struct nse_vsi *vsi = ring->vsi;
	struct nse_hw *hw = ring->hw;
	struct nse_aq_desc desc;

	if (!vsi || !hw)
		return NSE_ERR_BAD_PTR;

	memset(&cmd_data, 0, sizeof(cmd_data));
	nse_fill_dflt_aq_common_hdr(hw, &cmd_data.hdr, vsi->vsi_abs_num);

	cmd_data.cq_abs_id = cpu_to_le16(abs_id);
	cmd_data.irqll_msix = cpu_to_le16(irqll_msix);

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LAN, opc_subcode);

	return nse_aq_send_cmd(hw, &desc, &cmd_data, sizeof(cmd_data));
}

static int
nse_aq_lan_rw_rxq_txq_ctx(struct nse_hw *hw,
			  struct nse_aqc_lan_rxq_txq_ctx *cmd_data,
			  u8 opc_subcode)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LAN, opc_subcode);

	return nse_aq_send_cmd(hw, &desc, cmd_data, sizeof(*cmd_data));
}

static int
nse_write_rxq_ctx(struct nse_hw *hw, struct nse_vsi *vsi,
		  struct nse_lan_rxq_ctx *rlan_ctx,
		  u16 rxq_abs_id)
{
	struct nse_aqc_lan_rxq_txq_ctx *cmd_data = NULL;
	int ret;
	u32 i;

	if (!rlan_ctx)
		return NSE_ERR_BAD_PTR;

	if (!rlan_ctx->ctx_data_len ||
	    rlan_ctx->ctx_data_len > NSE_LAN_RXQ_CTX_LEN_IN_DWORD_MAX) {
		nse_err(hw, "[%s] BAD: ctx_data_len=%d",
			__func__, rlan_ctx->ctx_data_len);
		return NSE_ERR_INVAL_SIZE;
	}

	cmd_data = rte_zmalloc(NULL, sizeof(*cmd_data), 0);
	if (!cmd_data)
		return NSE_ERR_NOMEM;

	nse_fill_dflt_aq_common_hdr(hw, &cmd_data->hdr, vsi->vsi_abs_num);
	cmd_data->q_abs_id = cpu_to_le16(rxq_abs_id);

	for (i = 0; i < rlan_ctx->ctx_data_len; i++)
		cmd_data->ctx_data[i] = cpu_to_le32(rlan_ctx->data[i]);

	ret = nse_aq_lan_rw_rxq_txq_ctx(hw, cmd_data, NSE_AQ_OPC_WRITE_LAN_RXQ_CTX);

	rte_free(cmd_data);
	return ret;
}

static int
nse_write_txq_ctx(struct nse_hw *hw, struct nse_vsi *vsi,
		  struct nse_lan_txq_ctx *tlan_ctx,
		  u16 txq_abs_id)
{
	struct nse_aqc_lan_rxq_txq_ctx *cmd_data = NULL;
	int ret;
	u32 i;

	if (!tlan_ctx)
		return NSE_ERR_BAD_PTR;

	if (!tlan_ctx->ctx_data_len ||
	    tlan_ctx->ctx_data_len > NSE_LAN_TXQ_CTX_LEN_IN_DWORD_MAX) {
		nse_err(hw, "[%s] BAD: ctx_data_len=%d",
			__func__, tlan_ctx->ctx_data_len);
		return NSE_ERR_INVAL_SIZE;
	}

	cmd_data = rte_zmalloc(NULL, sizeof(*cmd_data), 0);
	if (!cmd_data)
		return NSE_ERR_NOMEM;

	nse_fill_dflt_aq_common_hdr(hw, &cmd_data->hdr, vsi->vsi_abs_num);
	cmd_data->q_abs_id = cpu_to_le16(txq_abs_id);

	for (i = 0; i < tlan_ctx->ctx_data_len; i++)
		cmd_data->ctx_data[i] = cpu_to_le32(tlan_ctx->data[i]);

	ret = nse_aq_lan_rw_rxq_txq_ctx(hw, cmd_data, NSE_AQ_OPC_WRITE_LAN_TXQ_CTX);

	rte_free(cmd_data);
	return ret;
}

int
nse_disable_lan_rxq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix)
{
	return nse_aq_dis_ena_lan_rxq_txq(ring, NSE_AQ_OPC_DISABLE_LAN_RXQ,
					  abs_id, irqll_msix);
}

int
nse_enable_lan_rxq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix)
{
	return nse_aq_dis_ena_lan_rxq_txq(ring, NSE_AQ_OPC_ENABLE_LAN_RXQ,
					  abs_id, irqll_msix);
}

int
nse_disable_lan_txq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix)
{
	return nse_aq_dis_ena_lan_rxq_txq(ring, NSE_AQ_OPC_DISABLE_LAN_TXQ,
					  abs_id, irqll_msix);
}

int
nse_enable_lan_txq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix)
{
	return nse_aq_dis_ena_lan_rxq_txq(ring, NSE_AQ_OPC_ENABLE_LAN_TXQ,
					  abs_id, irqll_msix);
}

int
nse_disable_lan_txcq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix)
{
	return nse_aq_dis_ena_lan_txcq(ring, NSE_AQ_OPC_DISABLE_LAN_CQ,
				       abs_id, irqll_msix);
}

int
nse_enable_lan_txcq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix)
{
	return nse_aq_dis_ena_lan_txcq(ring, NSE_AQ_OPC_ENABLE_LAN_CQ,
				       abs_id, irqll_msix);
}

static void
nse_lan_rxq_ctx_dump_amber(struct nse_hw *hw,
			   struct nse_lan_rxq_ctx_amber *rlan_ctx,
			   u32 dump_dword_bitmap)
{
	u64 val64;
	u32 val32;

	/* DATA[0]: BASE_low */
	/* DATA[1]: BASE_high, TPHRDesc, TPHWDesc, Desc_coalesc_en, Cause_en */
	if ((dump_dword_bitmap & BIT(0)) ||
	    (dump_dword_bitmap & BIT(1))) {
		nse_info(hw, "\t raw_data[0]: %X", rlan_ctx->data[0]);
		nse_info(hw, "\t raw_data[1]: %X", rlan_ctx->data[1]);

		/* get the base */
		val64 = rlan_ctx->data[1] & AM_LAN_RXQ_CTX_BASE_HIGH_M;
		val64 <<= 32;
		val64 |= rlan_ctx->data[0];
		val64 <<= AM_LAN_RXQ_BASE_SHIFT;

		nse_info(hw, "BASE: 0x%lX", (unsigned long)val64);
		val32 = !!(rlan_ctx->data[1] & AM_LAN_RXQ_CTX_TPHRDESC);
		nse_info(hw, "TPHRDESC: %d", val32);
		val32 = !!(rlan_ctx->data[1] & AM_LAN_RXQ_CTX_TPHWDESC);
		nse_info(hw, "TPHWDESC: %d", val32);
		val32 = !!(rlan_ctx->data[1] & AM_LAN_RXQ_CTX_DESC_COALESC_EN);
		nse_info(hw, "DESC_COALESC_EN: %d", val32);
		val32 = !!(rlan_ctx->data[1] & AM_LAN_RXQ_CTX_CAUSE_EN);
		nse_info(hw, "CAUSE_EN: %d", val32);
	}

	/* DATA[2]: Msix_idx, DBUFF, HBUFF, CPUID, TS */
	if (dump_dword_bitmap & BIT(2)) {
		nse_info(hw, "\t raw_data[2]: %X", rlan_ctx->data[2]);
		val32 = AM_LAN_RXQ_CTX_MSIX_IDX_G(rlan_ctx->data[2]);
		nse_info(hw, "MSIX_IDX: %d", val32);
		val32 = AM_LAN_RXQ_CTX_DBUFF_G(rlan_ctx->data[2]);
		nse_info(hw, "DBUFF: %d", val32);
		val32 = AM_LAN_RXQ_CTX_HBUFF_G(rlan_ctx->data[2]);
		nse_info(hw, "HBUFF: %d", val32);
		val32 = AM_LAN_RXQ_CTX_CPUID_G(rlan_ctx->data[2]);
		nse_info(hw, "CPUID: %d", val32);
		val32 = !!(rlan_ctx->data[2] & AM_LAN_RXQ_CTX_TS);
		nse_info(hw, "TS: %d", val32);
	}

	/* DATA[3]: QLEN, Rsc_en, Rsc_max_buf, Rsc_overflow, DTYPE, DSIZE, L2TSEL, L2TAG_STRIP_EN,
	 * TPHData, TPHHead, LRXQTRESH, LL, Pf_num, Drop_ctrl, QTYPE(native or virtio)
	 */

	if (dump_dword_bitmap & BIT(3)) {
		nse_info(hw, "\t raw_data[3]: %X", rlan_ctx->data[3]);
		val32 = AM_LAN_RXQ_CTX_QLEN_G(rlan_ctx->data[3]);
		nse_info(hw, "QLEN: %d", val32);
		val32 = !!(rlan_ctx->data[3] & AM_LAN_RXQ_CTX_RSC_EN);
		nse_info(hw, "RSC_EN: %d", val32);
		val32 = AM_LAN_RXQ_CTX_RSC_MAX_BUF_G(rlan_ctx->data[3]);
		nse_info(hw, "RSC_MAX_BUF: %d", val32);
		val32 = !!(rlan_ctx->data[3] & AM_LAN_RXQ_CTX_RSC_OVERFLOW);
		nse_info(hw, "RSC_OVERFLOW: %d", val32);
		val32 = AM_LAN_RXQ_CTX_DTYPE_G(rlan_ctx->data[3]);
		nse_info(hw, "DTYPE: %d", val32);
		val32 = AM_LAN_RXQ_CTX_DSIZE_G(rlan_ctx->data[3]);
		nse_info(hw, "DSIZE: %d", val32);
		val32 = !!(rlan_ctx->data[3] & AM_LAN_RXQ_CTX_L2TSEL);
		nse_info(hw, "L2TSEL: %d", val32);
		val32 = !!(rlan_ctx->data[3] & AM_LAN_RXQ_CTX_L2TAG_STRIP_EN);
		nse_info(hw, "L2TAG_STRIP_EN: %d", val32);
		val32 = !!(rlan_ctx->data[3] & AM_LAN_RXQ_CTX_TPHDATA);
		nse_info(hw, "TPHDATA: %d", val32);
		val32 = !!(rlan_ctx->data[3] & AM_LAN_RXQ_CTX_TPHHEAD);
		nse_info(hw, "TPHHEAD: %d", val32);
		val32 = AM_LAN_RXQ_CTX_LRXQTRESH_G(rlan_ctx->data[3]);
		nse_info(hw, "LRXQTRESH: %d", val32);
		val32 = !!(rlan_ctx->data[3] & AM_LAN_RXQ_CTX_LL);
		nse_info(hw, "LL: %d", val32);
		val32 = AM_LAN_RXQ_CTX_PF_NUM_G(rlan_ctx->data[3]);
		nse_info(hw, "PF_NUM: %d", val32);
		val32 = AM_LAN_RXQ_CTX_DROP_CTRL_G(rlan_ctx->data[3]);
		nse_info(hw, "DROP_CTRL: %d", val32);
		val32 = AM_LAN_RXQ_CTX_QTYPE_G(rlan_ctx->data[3]);
		nse_info(hw, "QTYPE: %d", val32);
	}

	/* DATA[4]: RXDID, HSPLIT_0, HSPLIT_1, VSI, Statistic_cnt_id, Statistic_en */
	if (dump_dword_bitmap & BIT(4)) {
		nse_info(hw, "\t raw_data[4]: %X", rlan_ctx->data[4]);
		val32 = AM_LAN_RXQ_CTX_RXDID_G(rlan_ctx->data[4]);
		nse_info(hw, "RXDID: %d", val32);
		val32 = AM_LAN_RXQ_CTX_HSPLIT0_G(rlan_ctx->data[4]);
		nse_info(hw, "HSPLIT0: %d", val32);
		val32 = AM_LAN_RXQ_CTX_HSPLIT1_G(rlan_ctx->data[4]);
		nse_info(hw, "HSPLIT1: %d", val32);
		val32 = AM_LAN_RXQ_CTX_VSI_G(rlan_ctx->data[4]);
		nse_info(hw, "VSI: %d", val32);
		val32 = AM_LAN_RXQ_CTX_STATS_CNT_ID_G(rlan_ctx->data[4]);
		nse_info(hw, "STATS_CNT_ID: %d", val32);
		val32 = !!(rlan_ctx->data[4] & AM_LAN_RXQ_CTX_STATS_EN);
		nse_info(hw, "STATS_EN: %d", val32);
	}

	/* DATA[5]: vis_addr_l */
	/* DATA[6]: vis_addr_h */
	if (dump_dword_bitmap & BIT(5)) {
		nse_info(hw, "\t raw_data[5]: %X", rlan_ctx->data[5]);
		nse_info(hw, "vis_addr_l: %X", rlan_ctx->data[5]);
	}
	if (dump_dword_bitmap & BIT(6)) {
		nse_info(hw, "\t raw_data[6]: %X", rlan_ctx->data[6]);
		nse_info(hw, "vis_addr_h: %X", rlan_ctx->data[6]);
	}

	/* DATA[7]: TAIL, TAIL_WRAP_CNT, HEAD, HEAD_WRAP_CNT */
	if (dump_dword_bitmap & BIT(7)) {
		nse_info(hw, "\t raw_data[7]: %X", rlan_ctx->data[7]);
		val32 = AM_LAN_RXQ_CTX_TAIL_G(rlan_ctx->data[7]);
		nse_info(hw, "TAIL: %d", val32);
		val32 = !!(rlan_ctx->data[7] & AM_LAN_RXQ_CTX_TAIL_WRAP_CNT);
		nse_info(hw, "TAIL_WRAP_CNT: %d", val32);
		val32 = AM_LAN_RXQ_CTX_HEAD_G(rlan_ctx->data[7]);
		nse_info(hw, "HEAD: %d", val32);
		val32 = !!(rlan_ctx->data[7] & AM_LAN_RXQ_CTX_HEAD_WRAP_CNT);
		nse_info(hw, "HEAD_WRAP_CNT: %d", val32);
	}

	if (dump_dword_bitmap & BIT(8)) {
		nse_info(hw, "\t raw_data[8]: %X", rlan_ctx->data[8]);
		val32 = !!(rlan_ctx->data[8] & AM_LAN_RXQ_CTX_PRE_USED_WRAP_CNT);
		nse_info(hw, "PRE_USED_WRAP_CNT: %d", val32);
		val32 = AM_LAN_RXQ_CTX_PRE_USED_G(rlan_ctx->data[8]);
		nse_info(hw, "PRE_USED: %d", val32);
		val32 = !!(rlan_ctx->data[8] & AM_LAN_RXQ_CTX_FETCH_WRAP_CNT);
		nse_info(hw, "FETCH_WRAP_CNT: %d", val32);
		val32 = AM_LAN_RXQ_CTX_FETCH_G(rlan_ctx->data[8]);
		nse_info(hw, "FETCH: %d", val32);
	}

	if (dump_dword_bitmap & BIT(9)) {
		nse_info(hw, "\t raw_data[9]: %X", rlan_ctx->data[9]);
		val32 = AM_LAN_RXQ_CTX_QMRD_CNT_G(rlan_ctx->data[9]);
		nse_info(hw, "QMRD_CNT: %d", val32);
		val32 = AM_LAN_RXQ_CTX_REAL_CNT_G(rlan_ctx->data[9]);
		nse_info(hw, "REAL_CNT: %d", val32);
	}

	if (dump_dword_bitmap & BIT(10)) {
		nse_info(hw, "\t raw_data[10]: %X", rlan_ctx->data[10]);
		val32 = AM_LAN_RXQ_CTX_VIRTIO_DESC_LEN_G(rlan_ctx->data[10]);
		nse_info(hw, "VIRTIO_DESC_LEN: %d", val32);
		val32 = AM_LAN_RXQ_CTX_EST_CNT_G(rlan_ctx->data[10]);
		nse_info(hw, "REAL_CNT: %d", val32);
	}
}

static void
nse_lan_rxq_ctx_dump_ms(struct nse_hw *hw,
			struct nse_lan_rxq_ctx_ms *rlan_ctx,
			u32 dump_dword_bitmap)
{
	u64 val64;
	u32 val32;

	/* DATA[0]: */
	/* DATA[1]: */
	if ((dump_dword_bitmap & BIT(0)) ||
	    (dump_dword_bitmap & BIT(1))) {
		nse_info(hw, "\t raw_data[0]: %X", rlan_ctx->data[0]);
		nse_info(hw, "\t raw_data[1]: %X", rlan_ctx->data[1]);

		/* get the base */
		val64 = rlan_ctx->data[1] & MS_LAN_RXQ_CTX_BASE_HIGH_M;
		val64 <<= 32;
		val64 |= rlan_ctx->data[0];
		val64 <<= MS_LAN_RXQ_BASE_SHIFT;

		nse_info(hw, "BASE: 0x%lX", (unsigned long)val64);
		val32 = !!(rlan_ctx->data[1] & MS_LAN_RXQ_CTX_CAUSE_EN);
		nse_info(hw, "CAUSE_EN: %d", val32);
		val32 = !!(rlan_ctx->data[1] & MS_LAN_RXQ_CTX_DESC_COALESC_EN);
		nse_info(hw, "DESC_COALESC_EN: %d", val32);
		val32 = !!(rlan_ctx->data[1] & MS_LAN_RXQ_CTX_TPHWDESC);
		nse_info(hw, "TPHWDESC: %d", val32);
		val32 = !!(rlan_ctx->data[1] & MS_LAN_RXQ_CTX_TPHRDESC);
		nse_info(hw, "TPHRDESC: %d", val32);
	}

	/* DATA[2]: */
	if (dump_dword_bitmap & BIT(2)) {
		nse_info(hw, "\t raw_data[2]: %X", rlan_ctx->data[2]);
		val32 = !!(rlan_ctx->data[2] & MS_LAN_RXQ_CTX_TS);
		nse_info(hw, "TS: %d", val32);
		val32 = MS_LAN_RXQ_CTX_CPUID_G(rlan_ctx->data[2]);
		nse_info(hw, "CPUID: %d", val32);
		val32 = MS_LAN_RXQ_CTX_DBUFF_G(rlan_ctx->data[2]);
		nse_info(hw, "DBUFF: %d", val32);
		val32 = MS_LAN_RXQ_CTX_MSIX_IDX_G(rlan_ctx->data[2]);
		nse_info(hw, "MSIX_IDX: %d", val32);
	}

	/* DATA[3]: */
	if (dump_dword_bitmap & BIT(3)) {
		nse_info(hw, "\t raw_data[3]: %X", rlan_ctx->data[3]);
		val32 = MS_LAN_RXQ_CTX_DROP_CTRL_G(rlan_ctx->data[3]);
		nse_info(hw, "DROP_CTRL: %d", val32);
		val32 = MS_LAN_RXQ_CTX_PF_NUM_G(rlan_ctx->data[3]);
		nse_info(hw, "PF_NUM: %d", val32);
		val32 = MS_LAN_RXQ_CTX_LRXQTRESH_G(rlan_ctx->data[3]);
		nse_info(hw, "LRXQTRESH: %d", val32);
		val32 = !!(rlan_ctx->data[3] & MS_LAN_RXQ_CTX_TPHDATA);
		nse_info(hw, "TPHDATA: %d", val32);
		val32 = !!(rlan_ctx->data[3] & MS_LAN_RXQ_CTX_L2TAG_STRIP_EN);
		nse_info(hw, "L2TAG_STRIP_EN: %d", val32);
		val32 = !!(rlan_ctx->data[3] & MS_LAN_RXQ_CTX_L2TSEL);
		nse_info(hw, "L2TSEL: %d", val32);
		val32 = MS_LAN_RXQ_CTX_DSIZE_G(rlan_ctx->data[3]);
		nse_info(hw, "DSIZE: %d", val32);
		val32 = MS_LAN_RXQ_CTX_QLEN_G(rlan_ctx->data[3]);
		nse_info(hw, "QLEN: %d", val32);
	}

	/* DATA[4]: */
	if (dump_dword_bitmap & BIT(4)) {
		nse_info(hw, "\t raw_data[4]: %X", rlan_ctx->data[4]);
		val32 = MS_LAN_RXQ_CTX_VSI_G(rlan_ctx->data[4]);
		nse_info(hw, "VSI: %d", val32);
	}

	/* DATA[5]: not used in ms */
	/* DATA[6]: not used in ms  */
	/* DATA[7]: */
	if (dump_dword_bitmap & BIT(7)) {
		nse_info(hw, "\t raw_data[7]: %X", rlan_ctx->data[7]);
		val32 = !!(rlan_ctx->data[7] & MS_LAN_RXQ_CTX_HEAD_WRAP_CNT);
		nse_info(hw, "HEAD_WRAP_CNT: %d", val32);
		val32 = MS_LAN_RXQ_CTX_HEAD_G(rlan_ctx->data[7]);
		nse_info(hw, "HEAD: %d", val32);
		val32 = !!(rlan_ctx->data[7] & MS_LAN_RXQ_CTX_TAIL_WRAP_CNT);
		nse_info(hw, "TAIL_WRAP_CNT: %d", val32);
		val32 = MS_LAN_RXQ_CTX_TAIL_G(rlan_ctx->data[7]);
		nse_info(hw, "TAIL: %d", val32);
	}

	/* DATA[8]: */
	if (dump_dword_bitmap & BIT(8)) {
		nse_info(hw, "\t raw_data[8]: %X", rlan_ctx->data[8]);
		val32 = !!(rlan_ctx->data[8] & MS_LAN_RXQ_CTX_PRE_USED_WRAP_CNT);
		nse_info(hw, "PRE_USED_WRAP_CNT: %d", val32);
		val32 = MS_LAN_RXQ_CTX_PRE_USED_G(rlan_ctx->data[8]);
		nse_info(hw, "PRE_USED: %d", val32);
		val32 = !!(rlan_ctx->data[8] & MS_LAN_RXQ_CTX_FETCH_WRAP_CNT);
		nse_info(hw, "FETCH_WRAP_CNT: %d", val32);
		val32 = MS_LAN_RXQ_CTX_FETCH_G(rlan_ctx->data[8]);
		nse_info(hw, "FETCH: %d", val32);
	}

	if (dump_dword_bitmap & BIT(9)) {
		nse_info(hw, "\t raw_data[9]: %X", rlan_ctx->data[9]);
		val32 = MS_LAN_RXQ_CTX_QMRD_CNT_G(rlan_ctx->data[9]);
		nse_info(hw, "QMRD_CNT: %d", val32);
		val32 = MS_LAN_RXQ_CTX_REAL_CNT_G(rlan_ctx->data[9]);
		nse_info(hw, "REAL_CNT: %d", val32);
	}

	if (dump_dword_bitmap & BIT(10)) {
		nse_info(hw, "\t raw_data[10]: %X", rlan_ctx->data[10]);
		val32 = MS_LAN_RXQ_CTX_EST_CNT_G(rlan_ctx->data[10]);
		nse_info(hw, "REAL_CNT: %d", val32);
	}
}

static void
nse_lan_rxq_ctx_dump(struct nse_hw *hw, u16 qid_pf, u16 qid_abs,
		     struct nse_lan_rxq_ctx *rlan_ctx, u32 dump_dword_bitmap)
{
	nse_info(hw, "RXQ context: qid_pf=%d, qid_abs=%d", qid_pf, qid_abs);

	if (hw->mac_type == NSE_MAC_TYPE_AMBER)
		nse_lan_rxq_ctx_dump_amber(hw, &rlan_ctx->amber, dump_dword_bitmap);
	else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		nse_lan_rxq_ctx_dump_ms(hw, &rlan_ctx->ms, dump_dword_bitmap);
}

static int
nse_lan_rxq_ctx_generate_amber(struct nse_ring *ring,
			       struct nse_lan_rxq_ctx_amber *ctx)
{
	struct nse_vsi *vsi = ring->vsi;
	u32 hsplit_0 = 0, hsplit_1 = 0;
	struct nse_hw *hw = vsi->hw;
	u32 dtype = 0;
	u32 proto_hdr;
	u64 base;

	/* clear the context structure first */
	memset(ctx, 0, sizeof(*ctx));

	if (vsi->type == NSE_VSI_PF && ring->rxseg_split_proto_hdr) {
		proto_hdr = ring->rxseg_split_proto_hdr;

		if (proto_hdr == RTE_PTYPE_UNKNOWN) {
			nse_err(hw, "Buffer split protocol must be configured");
			return NSE_ERR_PARAM;
		}

		switch (proto_hdr & RTE_PTYPE_L4_MASK) {
		case RTE_PTYPE_L4_TCP:
		case RTE_PTYPE_L4_UDP:
			dtype = AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC;
			hsplit_0 = AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_TCP_UDP;
			goto set_hsplit_finish;
		}

		switch (proto_hdr & RTE_PTYPE_L3_MASK) {
		case RTE_PTYPE_L3_IPV4_EXT_UNKNOWN:
		case RTE_PTYPE_L3_IPV6_EXT_UNKNOWN:
			dtype = AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC;
			hsplit_0 = AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_IP;
			goto set_hsplit_finish;
		}

		switch (proto_hdr & RTE_PTYPE_L2_MASK) {
		case RTE_PTYPE_L2_ETHER:
			dtype = AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC;
			hsplit_0 = AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_L2;
			hsplit_1 = AM_LAN_RXQ_CTX_HSPLIT1_SPLIT_L2;
			goto set_hsplit_finish;
		}

		switch (proto_hdr & RTE_PTYPE_INNER_L4_MASK) {
		case RTE_PTYPE_INNER_L4_TCP:
		case RTE_PTYPE_INNER_L4_UDP:
			dtype = AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC;
			hsplit_0 = AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_TCP_UDP;
			goto set_hsplit_finish;
		}

		switch (proto_hdr & RTE_PTYPE_INNER_L3_MASK) {
		case RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN:
		case RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN:
			dtype = AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC;
			hsplit_0 = AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_IP;
			goto set_hsplit_finish;
		}

		switch (proto_hdr & RTE_PTYPE_INNER_L2_MASK) {
		case RTE_PTYPE_INNER_L2_ETHER:
			dtype = AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC;
			hsplit_0 = AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_L2;
			goto set_hsplit_finish;
		}

		switch (proto_hdr & RTE_PTYPE_TUNNEL_MASK) {
		case RTE_PTYPE_TUNNEL_GRENAT:
			dtype = AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC;
			hsplit_1 = AM_LAN_RXQ_CTX_HSPLIT1_SPLIT_ALWAYS;
			goto set_hsplit_finish;
		}

		nse_err(hw, "Buffer split protocol is not supported");
		return NSE_ERR_PARAM;

set_hsplit_finish:
		ring->rx_hdr_len = NSE_RX_HDR_BUF_SIZE;
	} else {
		ring->rx_hdr_len = 0;

		/* No Protocol Based Buffer Split mode */
		dtype = AM_LAN_RXQ_CTX_DTYPE_SINGLE_BUF_DESC;
	}

	/* DATA[0]: BASE_low */
	/* BASE is in 16-byte units, leaving 60 bits. */
	base = ring->dma >> AM_LAN_RXQ_BASE_SHIFT;

	ctx->data[0] = (u32)AM_LAN_RXQ_CTX_BASE_LOW_S(base);

	/* DATA[1]: BASE_high, TPHRDesc, TPHWDesc, Desc_coalesc_en, Cause_en */
	/* explicitly set:
	 *   BASE_high, Desc_coalesc_en, Cause_en
	 *
	 * implicit = 0:
	 *   TPHRDesc, TPHWDesc
	 */
	ctx->data[1] = AM_LAN_RXQ_CTX_BASE_HIGH_S((u32)(base >> 32));
	if (hw->devargs.lan_desc_cache & NSE_LAN_DESC_CACHE_RX)
		ctx->data[1] |= AM_LAN_RXQ_CTX_DESC_COALESC_EN;
	if (vsi->rxq_vec_map[ring->q_index])
		ctx->data[1] |= AM_LAN_RXQ_CTX_CAUSE_EN;

	/* DATA[2]: Msix_idx, DBUFF, HBUFF, CPUID, TS */
	/* explicitly set:
	 *   Msix_idx, DBUFF, TS
	 *
	 * implicit = 0:
	 *   CPUID, HBUFF unless header split is enabled
	 */
	ctx->data[2] = AM_LAN_RXQ_CTX_MSIX_IDX_S((u32)vsi->rxq_vec_map[ring->q_index]);
	if (dtype == AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC)
		ctx->data[2] |= AM_LAN_RXQ_CTX_HBUFF_S((u32)ring->rx_hdr_len >>
						       AM_LAN_RXQ_CTX_HBUFF_SHIFT);

	ctx->data[2] |= AM_LAN_RXQ_CTX_DBUFF_S((u32)ring->rx_buf_len >>
					       AM_LAN_RXQ_CTX_DBUFF_SHIFT);

	if (vsi->type == NSE_VSI_PF)
		ctx->data[2] |= AM_LAN_RXQ_CTX_TS;

	/* DATA[3]: QLEN, Rsc_en, Rsc_max_buf, Rsc_overflow, DTYPE, DSIZE, L2TSEL, L2TAG_STRIP_EN,
	 * TPHData, TPHHead, LRXQTRESH, LL, Pf_num, Drop_ctrl, QTYPE(native or virtio)
	 */
	/* explicitly set:
	 *   QLEN, DTYPE, DSIZE, L2TSEL, L2TAG_STRIP_EN, LRXQTRESH,
	 *   Pf_num, Drop_ctrl, QTYPE
	 *
	 * implicit = 0:
	 *   Rsc_en, Rsc_max_buf, Rsc_overflow, TPHData, TPHHead, LL
	 */
	ctx->data[3] = AM_LAN_RXQ_CTX_QLEN_S(ring->count);
	ctx->data[3] |= dtype;

#ifndef RTE_LIBRTE_NSE_16BYTE_RX_DESC
	ctx->data[3] |= AM_LAN_RXQ_CTX_DSIZE_32B;
#else
	ctx->data[3] |= AM_LAN_RXQ_CTX_DSIZE_16B;
#endif

	/* L2TSEL flag - we support DVM from the very beginning. */
	ctx->data[3] &= ~AM_LAN_RXQ_CTX_L2TSEL;
	ctx->data[3] |= AM_LAN_RXQ_CTX_L2TAG_STRIP_EN;
	/* Rx queue threshold in units of 64 */
	ctx->data[3] |= AM_LAN_RXQ_CTX_LRXQTRESH_S(0);

	ctx->data[3] |= AM_LAN_RXQ_CTX_PF_NUM_S((u32)hw->pcore_pf_id);
	ctx->data[3] |= AM_LAN_RXQ_CTX_DROP_CTRL_ALLOW_DROP;
	ctx->data[3] |= AM_LAN_RXQ_CTX_QTYPE_NATIVE;

	/* DATA[4]: RXDID, HSPLIT_0, HSPLIT_1, VSI, Statistic_cnt_id, Statistic_en */
	/* explicitly set:
	 *   RXDID, VSI, HSPLIT_0 and HSPLIT_1 when header split is enabled
	 *
	 * implicit = 0:
	 *   Statistic_cnt_id, Statistic_en (HW internal debug)
	 */
	ctx->data[4] = AM_LAN_RXQ_CTX_RXDID_S(vsi->rxdid);
	ctx->data[4] |= AM_LAN_RXQ_CTX_VSI_S(vsi->vsi_abs_num);
	if (dtype == AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC) {
		ctx->data[4] |= hsplit_0;
		ctx->data[4] |= hsplit_1;
	}

	return 0;
}

static int
nse_lan_rxq_ctx_generate_ms(struct nse_ring *ring,
			    struct nse_lan_rxq_ctx_ms *ctx)
{
	struct nse_vsi *vsi = ring->vsi;
	struct nse_hw *hw = vsi->hw;
	u64 base;

	/* clear the context structure first */
	memset(ctx, 0, sizeof(*ctx));

	if (ring->rxseg_split_proto_hdr) {
		nse_err(hw, "Buffer split protocol is not supported");
		return NSE_ERR_PARAM;
	}

	/* DATA[0]: BASE_low
	 * BASE is in 16-byte units, leaving 60 bits.
	 */
	base = ring->dma >> MS_LAN_RXQ_BASE_SHIFT;

	ctx->data[0] = (u32)MS_LAN_RXQ_CTX_BASE_LOW_S(base);

	/* DATA[1]: BASE_high, TPHRDesc, TPHWDesc, Desc_coalesc_en, Cause_en
	 * explicitly set:
	 *   BASE_high, Desc_coalesc_en, Cause_en
	 *
	 * implicit = 0:
	 *   TPHRDesc, TPHWDesc
	 */
	ctx->data[1] = MS_LAN_RXQ_CTX_BASE_HIGH_S((u32)(base >> 32));
	if (hw->devargs.lan_desc_cache & NSE_LAN_DESC_CACHE_RX)
		ctx->data[1] |= MS_LAN_RXQ_CTX_DESC_COALESC_EN;
	if (vsi->rxq_vec_map[ring->q_index])
		ctx->data[1] |= MS_LAN_RXQ_CTX_CAUSE_EN;

	/* DATA[2]: Msix_idx, DBUFF, HBUFF, CPUID, TS
	 * explicitly set:
	 *   Msix_idx, DBUFF, TS
	 *
	 * implicit = 0:
	 *   CPUID, HBUFF
	 */
	if (vsi->rxq_vec_map[ring->q_index])
		ctx->data[2] = MS_LAN_RXQ_CTX_MSIX_IDX_S((u32)vsi->rxq_vec_map[ring->q_index]);
	ctx->data[2] |= MS_LAN_RXQ_CTX_DBUFF_S((u32)ring->rx_buf_len >>
					       MS_LAN_RXQ_CTX_DBUFF_SHIFT);

	if (vsi->type == NSE_VSI_PF)
		ctx->data[2] |= MS_LAN_RXQ_CTX_TS;

	/* DATA[3]: QLEN, Rsc_en, Rsc_max_buf, Rsc_overflow, DTYPE, DSIZE, L2TSEL, L2TAG_STRIP_EN,
	 * TPHData, TPHHead, LRXQTRESH, LL, Pf_num, Drop_ctrl, QTYPE(native or virtio)
	 *
	 * explicitly set:
	 *   QLEN, DSIZE, L2TSEL, L2TAG_STRIP_EN, LRXQTRESH, Pf_num, Drop_ctrl
	 *
	 * implicit = 0:
	 *   TPHData, TPHHead, LL
	 */
	ctx->data[3] = MS_LAN_RXQ_CTX_QLEN_S(ring->count);
	ctx->data[3] |= MS_LAN_RXQ_CTX_DSIZE_32B;
	ctx->data[3] &= ~MS_LAN_RXQ_CTX_L2TSEL;
	ctx->data[3] |= MS_LAN_RXQ_CTX_L2TAG_STRIP_EN;
	ctx->data[3] |= MS_LAN_RXQ_CTX_LRXQTRESH_S(1);	/* Rx queue threshold in units of 64 */

	ctx->data[3] |= MS_LAN_RXQ_CTX_PF_NUM_S((u32)hw->pcore_pf_id);
	ctx->data[3] |= MS_LAN_RXQ_CTX_DROP_CTRL_ALLOW_DROP;

	/* DATA[4]: RXDID, HSPLIT_0, HSPLIT_1, VSI, Statistic_cnt_id, Statistic_en
	 * explicitly set:
	 *   VSI
	 *
	 * implicit = 0:
	 *   RXDID, HSPLIT_0, HSPLIT_1, Statistic_cnt_id, Statistic_en
	 */
	ctx->data[4] |= MS_LAN_RXQ_CTX_VSI_S((u32)vsi->vsi_abs_num);

	return 0;
}

static int
nse_lan_rxq_ctx_generate(struct nse_ring *ring, struct nse_lan_rxq_ctx *ctx)
{
	struct nse_hw *hw = ring->hw;
	int ret;

	if (hw->mac_type == NSE_MAC_TYPE_AMBER) {
		ret = nse_lan_rxq_ctx_generate_amber(ring, &ctx->amber);
		ctx->ctx_data_len = NSE_LAN_RXQ_CTX_LEN_IN_DWORD_AMBER;
	} else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE) {
		ret = nse_lan_rxq_ctx_generate_ms(ring, &ctx->ms);
		ctx->ctx_data_len = NSE_LAN_RXQ_CTX_LEN_IN_DWORD_MS;
	} else {
		ret = NSE_ERR_NOT_SUP;
	}

	return ret;
}

static bool
nse_lan_rxq_is_need_irqll_amber(struct nse_lan_rxq_ctx_amber *rctx, u16 *msix)
{
	bool ret = false;

	if (rctx->data[1] & AM_LAN_RXQ_CTX_DESC_COALESC_EN)
		ret = true;

	if (rctx->data[3] & AM_LAN_RXQ_CTX_RSC_EN)
		ret = true;

	if ((rctx->data[3] & AM_LAN_RXQ_CTX_QTYPE_VIRTIO) &&
	    (rctx->data[5] || rctx->data[6]))
		ret = true;

	/* relative ID inside PCI function */
	if (ret)
		*msix = AM_LAN_RXQ_CTX_MSIX_IDX_G(rctx->data[2]);

	return ret;
}

static bool
nse_lan_rxq_is_need_irqll_ms(struct nse_lan_rxq_ctx_ms *rctx, u16 *msix)
{
	bool ret = false;

	if (rctx->data[1] & MS_LAN_RXQ_CTX_DESC_COALESC_EN)
		ret = true;

	/* relative ID inside PCI function */
	if (ret)
		*msix = MS_LAN_RXQ_CTX_MSIX_IDX_G(rctx->data[2]);

	return ret;
}

static bool
nse_lan_rxq_is_need_irqll(struct nse_hw *hw, struct nse_lan_rxq_ctx *rctx, u16 *msix)
{
	if (hw->mac_type == NSE_MAC_TYPE_AMBER)
		return nse_lan_rxq_is_need_irqll_amber(&rctx->amber, msix);
	else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		return nse_lan_rxq_is_need_irqll_ms(&rctx->ms, msix);
	else
		return false;
}

static void
nse_lan_rxq_determine_irqll(struct nse_hw *hw, struct nse_vsi *vsi, struct nse_ring *ring)
{
	struct nse_lan_rxq_ctx *rctx = &ring->saved_lan_rxq_ctx;
	struct nse_pf *pf = vsi->pf;
	u16 msix;

	ring->need_irqll = false;
	ring->irqll_msix = NSE_IRQLL_INVALD_MSIX;

	if (!nse_lan_rxq_is_need_irqll(hw, rctx, &msix))
		return;

	msix += pf->irq_space_start;

	ring->need_irqll = true;
	ring->irqll_msix = msix;
}

int
nse_setup_lan_rxq_ctx(struct nse_ring *ring)
{
	struct nse_vsi *vsi = ring->vsi;
	struct nse_lan_rxq_ctx rlan_ctx;
	struct nse_pf *pf = vsi->pf;
	struct nse_hw *hw = vsi->hw;
	u16 pf_q, rxq_abs_id;
	int status, ret;

	/* rel ID inside PF rxq space */
	pf_q = ring->reg_idx;
	/* abs ID inside LAN rxq space */
	rxq_abs_id = pf->lan_rxq_space_start + pf_q;

	ret = nse_lan_rxq_ctx_generate(ring, &rlan_ctx);
	if (ret) {
		nse_err_s(hw, ret,
			  "[%s] FAIL: lan_rxq_ctx_generate(qid_rel=%d, qid_abs=%d)",
			  __func__, pf_q, rxq_abs_id);
		return ret;
	}

	if (hw->debug_mask & NSE_DBG_LAN)
		nse_lan_rxq_ctx_dump(hw, pf_q, rxq_abs_id, &rlan_ctx, 0xFF);

	/* here, for satety, we set TAIL to 0 before write rxq context */
	ring->tail = hw->hw_addr + NSE_REG_QRX_TAIL(pf_q);
	writel(0, ring->tail);

	/* Absolute queue number out of 1K needs to be passed */
	status = nse_write_rxq_ctx(hw, vsi, &rlan_ctx, rxq_abs_id);
	if (status) {
		nse_err_s(hw, status,
			  "[%s] FAIL: Write LAN RXQ context for RXQ (qid_abs=%d)",
			  __func__, rxq_abs_id);
		return status;
	}

	memcpy(&ring->saved_lan_rxq_ctx, &rlan_ctx, sizeof(rlan_ctx));

	nse_lan_rxq_determine_irqll(hw, vsi, ring);

	return 0;
}

static void
nse_lan_txq_ctx_dump_amber(struct nse_hw *hw,
			   struct nse_lan_txq_ctx_amber *tlan_ctx,
			   u32 dump_dword_bitmap)
{
	u64 val64;
	u32 val32;

	/* DATA[0]: BASE_low */
	/* DATA[1]: BASE_high, Port_id, Port_lock, Port_vld */
	if ((dump_dword_bitmap & BIT(0)) ||
	    (dump_dword_bitmap & BIT(1))) {
		nse_info(hw, "\t raw_data[0]: %X", tlan_ctx->data[0]);
		nse_info(hw, "\t raw_data[1]: %X", tlan_ctx->data[1]);

		/* get the base */
		val64 = tlan_ctx->data[1] & AM_LAN_TXQ_CTX_BASE_HIGH_M;
		val64 <<= 32;
		val64 |= tlan_ctx->data[0];
		val64 <<= AM_LAN_TXQ_BASE_SHIFT;
		nse_info(hw, "BASE: 0x%lX", (unsigned long)val64);

		val32 = AM_LAN_TXQ_CTX_PORT_ID_G(tlan_ctx->data[1]);
		nse_info(hw, "PORT_ID: %d", val32);
		val32 = !!(tlan_ctx->data[1] & AM_LAN_TXQ_CTX_PORT_LOCK);
		nse_info(hw, "PORT_LOCK: %d", val32);
		val32 = !!(tlan_ctx->data[1] & AM_LAN_TXQ_CTX_PORT_VLD);
		nse_info(hw, "PORT_VLD: %d", val32);
	}

	/* DATA[2]: TC, SRC_VSI, TSYN_ENA, CPUID, WB_mode, TPHRDdesc, TPHRDdata, TPHWRdesc */
	if (dump_dword_bitmap & BIT(2)) {
		nse_info(hw, "\t raw_data[2]: %X", tlan_ctx->data[2]);

		val32 = AM_LAN_TXQ_CTX_TC_G(tlan_ctx->data[2]);
		nse_info(hw, "TC: %d", val32);
		val32 = AM_LAN_TXQ_CTX_SRC_VSI_G(tlan_ctx->data[2]);
		nse_info(hw, "SRC_VSI: %d", val32);
		val32 = !!(tlan_ctx->data[2] & AM_LAN_TXQ_CTX_TSYN_ENA);
		nse_info(hw, "TSYN_ENA: %d", val32);
		val32 = AM_LAN_TXQ_CTX_CPUID_G(tlan_ctx->data[2]);
		nse_info(hw, "CPUID: %d", val32);
		val32 = AM_LAN_TXQ_CTX_WB_MODE_G(tlan_ctx->data[2]);
		nse_info(hw, "WB_MODE: %d", val32);
		val32 = !!(tlan_ctx->data[2] & AM_LAN_TXQ_CTX_TPHRDDESC);
		nse_info(hw, "TPHRDDESC: %d", val32);
		val32 = !!(tlan_ctx->data[2] & AM_LAN_TXQ_CTX_TPHRDDATA);
		nse_info(hw, "TPHRDDATA: %d", val32);
		val32 = !!(tlan_ctx->data[2] & AM_LAN_TXQ_CTX_TPHWRDESC);
		nse_info(hw, "TPHWRDESC: %d", val32);
	}

	/* DATA[3]: CMPQ_ID, Qnum_in_func */
	if (dump_dword_bitmap & BIT(3)) {
		nse_info(hw, "\t raw_data[3]: %X", tlan_ctx->data[3]);

		val32 = AM_LAN_TXQ_CTX_CMPQ_ID_G(tlan_ctx->data[3]);
		nse_info(hw, "CMPQ_ID: %d", val32);
		val32 = AM_LAN_TXQ_CTX_QNUM_IN_FUNC_G(tlan_ctx->data[3]);
		nse_info(hw, "QNUM_IN_FUNC: %d", val32);
	}

	/* DATA[4]: Queue length, TSO_enabled_queue, Queue_type, LL */
	if (dump_dword_bitmap & BIT(4)) {
		nse_info(hw, "\t raw_data[4]: %X", tlan_ctx->data[4]);

		val32 = AM_LAN_TXQ_CTX_QLEN_G(tlan_ctx->data[4]);
		nse_info(hw, "QLEN: %d", val32);
		val32 = !!(tlan_ctx->data[4] & AM_LAN_TXQ_CTX_TSO_ENA_QUEUE);
		nse_info(hw, "TSO_ENA: %d", val32);
		val32 = AM_LAN_TXQ_CTX_QTYPE_G(tlan_ctx->data[4]);
		nse_info(hw, "QTYPE: %d", val32);
		val32 = !!(tlan_ctx->data[4] & AM_LAN_TXQ_CTX_LL);
		nse_info(hw, "LL: %d", val32);
	}

	/* DATA[5]: MSIx_idx, Cause_en, PF_NUM, Local_desc, desc_coalesce_en,
	 * statistic_en, statistic_cnt_id
	 */
	if (dump_dword_bitmap & BIT(5)) {
		nse_info(hw, "\t raw_data[5]: %X", tlan_ctx->data[5]);

		val32 = AM_LAN_TXQ_CTX_MSIX_IDX_G(tlan_ctx->data[5]);
		nse_info(hw, "MSIX_IDX: %d", val32);
		val32 = AM_LAN_TXQ_CTX_PF_ID_G(tlan_ctx->data[5]);
		nse_info(hw, "PF_ID: %d", val32);
		val32 = !!(tlan_ctx->data[5] & AM_LAN_TXQ_CTX_CAUSE_EN);
		nse_info(hw, "CAUSE_EN: %d", val32);
		val32 = !!(tlan_ctx->data[5] & AM_LAN_TXQ_CTX_LOCAL_DESC);
		nse_info(hw, "LOCAL_DESC: %d", val32);
		val32 = !!(tlan_ctx->data[5] & AM_LAN_TXQ_CTX_DESC_COALESCE_EN);
		nse_info(hw, "DESC_COALESCE_EN: %d", val32);
		val32 = !!(tlan_ctx->data[5] & AM_LAN_TXQ_CTX_STATS_EN);
		nse_info(hw, "STATS_EN: %d", val32);
		val32 = AM_LAN_TXQ_CTX_STATS_CNT_ID_G(tlan_ctx->data[5]);
		nse_info(hw, "STATS_CNT_ID: %d", val32);
	}

	if (dump_dword_bitmap & BIT(6)) {
		nse_info(hw, "\t raw_data[6]: %X", tlan_ctx->data[6]);

		nse_info(hw, "vis_addr_lsb: %X", tlan_ctx->data[6]);
	}

	if (dump_dword_bitmap & BIT(7)) {
		nse_info(hw, "\t raw_data[7]: %X", tlan_ctx->data[7]);

		nse_info(hw, "vis_addr_msb: %X", tlan_ctx->data[7]);
	}

	if (dump_dword_bitmap & BIT(8)) {
		nse_info(hw, "\t raw_data[8]: %X", tlan_ctx->data[8]);

		val32 = !!(tlan_ctx->data[8] & AM_LAN_TXQ_CTX_DEV_WRAP_CNT);
		nse_info(hw, "DEV_WRAP_CNT: %d", val32);
		val32 = AM_LAN_TXQ_CTX_WBPTR_G(tlan_ctx->data[8]);
		nse_info(hw, "WBPTR: %d", val32);
		val32 = !!(tlan_ctx->data[8] & AM_LAN_TXQ_CTX_DRV_WRAP_CNT);
		nse_info(hw, "DRV_WRAP_CNT: %d", val32);
		val32 = AM_LAN_TXQ_CTX_WPTR_G(tlan_ctx->data[8]);
		nse_info(hw, "WPTR: %d", val32);
	}

	if (dump_dword_bitmap & BIT(9)) {
		nse_info(hw, "\t raw_data[9]: %X", tlan_ctx->data[9]);

		val32 = AM_LAN_TXQ_CTX_RPTR_G(tlan_ctx->data[9]);
		nse_info(hw, "RPTR: %d", val32);
		val32 = AM_LAN_TXQ_CTX_FPTR_G(tlan_ctx->data[9]);
		nse_info(hw, "FPTR: %d", val32);
	}

	if (dump_dword_bitmap & BIT(10)) {
		nse_info(hw, "\t raw_data[10]: %X", tlan_ctx->data[10]);

		val32 = !!(tlan_ctx->data[10] & AM_LAN_TXQ_CTX_RCV_QUANTA_CNT_UNFL);
		nse_info(hw, "RCV_QUANTA_CNT_UNFL: %d", val32);
		val32 = AM_LAN_TXQ_CTX_RCV_QUANTA_BYTE_G(tlan_ctx->data[10]);
		nse_info(hw, "RCV_QUANTA_BYTE: %d", val32);
	}

	if (dump_dword_bitmap & BIT(11)) {
		nse_info(hw, "\t raw_data[11]: %X", tlan_ctx->data[11]);

		val32 = AM_LAN_TXQ_CTX_ADJ_CNT_G(tlan_ctx->data[11]);
		nse_info(hw, "ADJ_CNT: %d", val32);
	}

	if (dump_dword_bitmap & BIT(12)) {
		nse_info(hw, "\t raw_data[12]: %X", tlan_ctx->data[12]);

		val32 = AM_LAN_TXQ_CTX_ACC_QUANTA_CONSUME_DESC_CNT_G(tlan_ctx->data[12]);
		nse_info(hw, "ACC_QUANTA_CONSUME_DESC_CNT: %d", val32);
		val32 = AM_LAN_TXQ_CTX_ACC_QUANTA_CNT_G(tlan_ctx->data[12]);
		nse_info(hw, "ACC_QUANTA_CNT: %d", val32);
		val32 = AM_LAN_TXQ_CTX_PREDICT_DESC_NUM_G(tlan_ctx->data[12]);
		nse_info(hw, "PREDICT_DESC_NUM: %d", val32);
	}

	if (dump_dword_bitmap & BIT(13)) {
		nse_info(hw, "\t raw_data[13]: %X", tlan_ctx->data[13]);
		val32 = AM_LAN_TXQ_CTX_SUM_DESC_BSIZE_G(tlan_ctx->data[13]);
		nse_info(hw, "SUM_DESC_BSIZE: %d", val32);
	}

	if (dump_dword_bitmap & BIT(14)) {
		nse_info(hw, "\t raw_data[14]: %X", tlan_ctx->data[14]);

		val32 = AM_LAN_TXQ_CTX_PENDING_BYTE_G(tlan_ctx->data[14]);
		nse_info(hw, "PENDING_BYTE: %d", val32);
	}
}

static void
nse_lan_txq_ctx_dump_ms(struct nse_hw *hw,
			struct nse_lan_txq_ctx_ms *tlan_ctx,
			u32 dump_dword_bitmap)
{
	u64 val64;
	u32 val32;

	/* DATA[0]: */
	/* DATA[1]: */
	if ((dump_dword_bitmap & BIT(0)) ||
	    (dump_dword_bitmap & BIT(1))) {
		nse_info(hw, "\t raw_data[0]: %X", tlan_ctx->data[0]);
		nse_info(hw, "\t raw_data[1]: %X", tlan_ctx->data[1]);

		/* get the base */
		val64 = tlan_ctx->data[1] & MS_LAN_TXQ_CTX_BASE_HIGH_M;
		val64 <<= 32;
		val64 |= tlan_ctx->data[0];
		val64 <<= MS_LAN_TXQ_BASE_SHIFT;

		nse_info(hw, "BASE: 0x%lX", (unsigned long)val64);
	}

	/* DATA[2]: */

	if (dump_dword_bitmap & BIT(2)) {
		nse_info(hw, "\t raw_data[2]: %X", tlan_ctx->data[2]);

		val32 = !!(tlan_ctx->data[2] & MS_LAN_TXQ_CTX_TPHWRDESC);
		nse_info(hw, "TPHWRDESC: %d", val32);

		val32 = !!(tlan_ctx->data[2] & MS_LAN_TXQ_CTX_TPHRDDATA);
		nse_info(hw, "TPHRDDATA: %d", val32);

		val32 = !!(tlan_ctx->data[2] & MS_LAN_TXQ_CTX_TPHRDDESC);
		nse_info(hw, "TPHRDDESC: %d", val32);

		val32 = MS_LAN_TXQ_CTX_WB_MODE_G(tlan_ctx->data[2]);
		nse_info(hw, "WB_MODE: %d", val32);

		val32 = MS_LAN_TXQ_CTX_CPUID_G(tlan_ctx->data[2]);
		nse_info(hw, "CPUID: %d", val32);

		val32 = !!(tlan_ctx->data[2] & MS_LAN_TXQ_CTX_TSYN_ENA);
		nse_info(hw, "TSYN_ENA: %d", val32);

		val32 = MS_LAN_TXQ_CTX_SRC_VSI_G(tlan_ctx->data[2]);
		nse_info(hw, "SRC_VSI: %d", val32);

		val32 = MS_LAN_TXQ_CTX_TC_G(tlan_ctx->data[2]);
		nse_info(hw, "TC: %d", val32);
	}

	/* DATA[3]: */

	if (dump_dword_bitmap & BIT(3)) {
		nse_info(hw, "\t raw_data[3]: %X", tlan_ctx->data[3]);

		val32 = MS_LAN_TXQ_CTX_QNUM_IN_FUNC_G(tlan_ctx->data[3]);
		nse_info(hw, "QNUM_IN_FUNC: %d", val32);

		val32 = MS_LAN_TXQ_CTX_CMPQ_ID_G(tlan_ctx->data[3]);
		nse_info(hw, "CMPQ_ID: %d", val32);
	}

	/* DATA[4]: */
	if (dump_dword_bitmap & BIT(4)) {
		nse_info(hw, "\t raw_data[4]: %X", tlan_ctx->data[4]);

		val32 = !!(tlan_ctx->data[4] & MS_LAN_TXQ_CTX_LL);
		nse_info(hw, "LL: %d", val32);

		val32 = MS_LAN_TXQ_CTX_QTYPE_G(tlan_ctx->data[4]);
		nse_info(hw, "QTYPE: %d", val32);

		val32 = !!(tlan_ctx->data[4] & MS_LAN_TXQ_CTX_TSO_ENA_QUEUE);
		nse_info(hw, "TSO_ENA: %d", val32);

		val32 = MS_LAN_TXQ_CTX_QLEN_G(tlan_ctx->data[4]);
		nse_info(hw, "QLEN: %d", val32);
	}

	/* DATA[5]: MSIx_idx, Cause_en, PF_NUM, Local_desc, desc_coalesce_en, statistic_en,
	 * statistic_cnt_id
	 */

	if (dump_dword_bitmap & BIT(5)) {
		nse_info(hw, "\t raw_data[5]: %X", tlan_ctx->data[5]);

		val32 = !!(tlan_ctx->data[5] & MS_LAN_TXQ_CTX_DESC_COALESCE_EN);
		nse_info(hw, "DESC_COALESCE_EN: %d", val32);

		val32 = !!(tlan_ctx->data[5] & MS_LAN_TXQ_CTX_CAUSE_EN);
		nse_info(hw, "CAUSE_EN: %d", val32);

		val32 = MS_LAN_TXQ_CTX_PF_ID_G(tlan_ctx->data[5]);
		nse_info(hw, "PF_ID: %d", val32);

		val32 = MS_LAN_TXQ_CTX_MSIX_IDX_G(tlan_ctx->data[5]);
		nse_info(hw, "MSIX_IDX: %d", val32);
	}

	if (dump_dword_bitmap & BIT(8)) {
		nse_info(hw, "\t raw_data[8]: %X", tlan_ctx->data[8]);

		val32 = !!(tlan_ctx->data[8] & MS_LAN_TXQ_CTX_DEV_WRAP_CNT);
		nse_info(hw, "DEV_WRAP_CNT: %d", val32);

		val32 = MS_LAN_TXQ_CTX_WBPTR_G(tlan_ctx->data[8]);
		nse_info(hw, "WBPTR: %d", val32);

		val32 = !!(tlan_ctx->data[8] & MS_LAN_TXQ_CTX_DRV_WRAP_CNT);
		nse_info(hw, "DRV_WRAP_CNT: %d", val32);

		val32 = MS_LAN_TXQ_CTX_WPTR_G(tlan_ctx->data[8]);
		nse_info(hw, "WPTR: %d", val32);
	}

	if (dump_dword_bitmap & BIT(9)) {
		nse_info(hw, "\t raw_data[9]: %X", tlan_ctx->data[9]);

		val32 = MS_LAN_TXQ_CTX_RPTR_G(tlan_ctx->data[9]);
		nse_info(hw, "RPTR: %d", val32);

		val32 = MS_LAN_TXQ_CTX_FPTR_G(tlan_ctx->data[9]);
		nse_info(hw, "FPTR: %d", val32);
	}

	if (dump_dword_bitmap & BIT(10)) {
		nse_info(hw, "\t raw_data[10]: %X", tlan_ctx->data[10]);

		val32 = !!(tlan_ctx->data[10] & MS_LAN_TXQ_CTX_RCV_QUANTA_CNT_UNFL);
		nse_info(hw, "RCV_QUANTA_CNT_UNFL: %d", val32);

		val32 = MS_LAN_TXQ_CTX_RCV_QUANTA_BYTE_G(tlan_ctx->data[10]);
		nse_info(hw, "RCV_QUANTA_BYTE: %d", val32);
	}
}

static void
nse_lan_txq_ctx_dump(struct nse_hw *hw, u16 qid_pf, u16 qid_abs,
		     struct nse_lan_txq_ctx *tlan_ctx,
		     u32 dump_dword_bitmap)
{
	nse_info(hw, "TXQ context: qid_pf=%d, qid_abs=%d", qid_pf, qid_abs);

	if (hw->mac_type == NSE_MAC_TYPE_AMBER)
		nse_lan_txq_ctx_dump_amber(hw, &tlan_ctx->amber,
					   dump_dword_bitmap);
	else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		nse_lan_txq_ctx_dump_ms(hw, &tlan_ctx->ms, dump_dword_bitmap);
}

static void
nse_lan_txq_ctx_generate_amber(struct nse_ring *ring,
			       struct nse_lan_txq_ctx_amber *ctx)
{
	struct nse_vsi *vsi = ring->vsi;
	struct nse_hw *hw = vsi->hw;
	u32 txcq_abs_id;
	u64 base;

	/* clear the context structure first */
	memset(ctx, 0, sizeof(*ctx));

	/* DATA[0]: BASE_low */
	/* BASE is in 16-byte units, leaving 60 bits. */
	base = ring->dma >> AM_LAN_TXQ_BASE_SHIFT;
	ctx->data[0] = (u32)AM_LAN_TXQ_CTX_BASE_LOW_S(base);

	/* DATA[1]: BASE_high, Port_id, Port_lock, Port_vld */
	ctx->data[1] = AM_LAN_TXQ_CTX_BASE_HIGH_S((u32)(base >> 32));
	if (vsi->type != NSE_VSI_VF) {
		ctx->data[1] |= AM_LAN_TXQ_CTX_PORT_ID_S((u32)hw->lan_id);
		ctx->data[1] |= AM_LAN_TXQ_CTX_PORT_LOCK;
		ctx->data[1] |= AM_LAN_TXQ_CTX_PORT_VLD;
	}

	/* DATA[2]: TC, SRC_VSI, TSYN_ENA, CPUID, WB_mode, TPHRDdesc, TPHRDdata, TPHWRdesc
	 *   explicitly set:
	 *     TC, SRC_VSI, TSYN_ENA, WB_mode
	 *   implicit = 0:
	 *     CPUID, TPHRDdesc, TPHRDdata, TPHWRdesc
	 */
	ctx->data[2] |= AM_LAN_TXQ_CTX_TC_S(0);
	ctx->data[2] |= AM_LAN_TXQ_CTX_SRC_VSI_S((u32)vsi->vsi_abs_num);
	if (vsi->type == NSE_VSI_PF)
		ctx->data[2] |= AM_LAN_TXQ_CTX_TSYN_ENA;
	if (vsi->sw_conf.lan_tx_use_cq)
		ctx->data[2] |= AM_LAN_TXQ_CTX_WB_MODE_CMPQ;
	else
		ctx->data[2] |= AM_LAN_TXQ_CTX_WB_MODE_DESCRIPTOR;

	/* DATA[3]: CMPQ_ID, Qnum_in_func */
	if (vsi->sw_conf.lan_tx_use_cq) {
		txcq_abs_id = vsi->txcq_rings[ring->q_index]->abs_id;
		ctx->data[3] |= AM_LAN_TXQ_CTX_CMPQ_ID_S(txcq_abs_id);
		ctx->data[3] |= AM_LAN_TXQ_CTX_QNUM_IN_FUNC_S((u32)ring->q_index);
	}

	/* DATA[4]: Queue length, TSO_enabled_queue, Queue_type, LL
	 *   explicitly set:
	 *      Queue length, TSO_enabled_queue
	 *      Queue_type = 0b = native descriptor
	 *
	 *   implicit = 0: LL
	 */

	ctx->data[4] = AM_LAN_TXQ_CTX_QLEN_S((u32)ring->count);
	ctx->data[4] |= AM_LAN_TXQ_CTX_TSO_ENA_QUEUE;
	ctx->data[4] |= AM_LAN_TXQ_CTX_QTYPE_NATIVE;

	/* DATA[5]: MSIx_idx, Cause_en, PF_NUM, Local_desc, desc_coalesce_en,
	 * statistic_en, statistic_cnt_id
	 *   explicitly set:
	 *     MSIx_idx, Cause_en, PF_NUM, desc_coalesce en
	 *
	 *   implicit = 0:
	 *     Local_desc, statistic_en, statistic_cnt_id
	 */
	ctx->data[5] |= AM_LAN_TXQ_CTX_MSIX_IDX_S((u32)vsi->txq_vec_map[ring->q_index]);
	if (vsi->txq_vec_map[ring->q_index])
		ctx->data[5] |= AM_LAN_TXQ_CTX_CAUSE_EN;
	ctx->data[5] |= AM_LAN_TXQ_CTX_PF_ID_S((u32)hw->pcore_pf_id);
	if (hw->devargs.lan_desc_cache & NSE_LAN_DESC_CACHE_TX)
		ctx->data[5] |= AM_LAN_TXQ_CTX_DESC_COALESCE_EN;
}

static void
nse_lan_txq_ctx_generate_ms(struct nse_ring *ring,
			    struct nse_lan_txq_ctx_ms *ctx)
{
	struct nse_vsi *vsi = ring->vsi;
	struct nse_hw *hw = ring->hw;
	u32 txcq_abs_id;
	u64 base;

	/* clear the context structure first */
	memset(ctx, 0, sizeof(*ctx));

	/* DATA[0]: BASE_low */
	/* BASE is in 16-byte units, leaving 60 bits. */
	base = ring->dma >> MS_LAN_TXQ_BASE_SHIFT;
	ctx->data[0] = (u32)MS_LAN_TXQ_CTX_BASE_LOW_S(base);

	/* DATA[1]: BASE_high */
	ctx->data[1] = MS_LAN_TXQ_CTX_BASE_HIGH_S((u32)(base >> 32));

	/* DATA[2]: TC, SRC_VSI, TSYN_ENA, CPUID, WB_mode, TPHRDdesc,
	 * TPHRDdata, TPHWRdesc
	 */
	if (vsi->sw_conf.lan_tx_use_cq)
		ctx->data[2] |= MS_LAN_TXQ_CTX_WB_MODE_CMPQ;
	else
		ctx->data[2] |= MS_LAN_TXQ_CTX_WB_MODE_DESCRIPTOR;
	if (vsi->type == NSE_VSI_PF)
		ctx->data[2] |= MS_LAN_TXQ_CTX_TSYN_ENA;
	ctx->data[2] |= MS_LAN_TXQ_CTX_SRC_VSI_S((u32)vsi->vsi_abs_num);
	ctx->data[2] |= MS_LAN_TXQ_CTX_TC_S(0);

	/* DATA[3]: CMPQ_ID, Qnum_in_func */
	if (vsi->sw_conf.lan_tx_use_cq) {
		txcq_abs_id = vsi->txcq_rings[ring->q_index]->abs_id;
		ctx->data[3] |= MS_LAN_TXQ_CTX_QNUM_IN_FUNC_S((u32)ring->q_index);
		ctx->data[3] |= MS_LAN_TXQ_CTX_CMPQ_ID_S(txcq_abs_id);
	}

	/* DATA[4]: Queue length, TSO_enabled_queue, Queue_type, LL */
	ctx->data[4] |= MS_LAN_TXQ_CTX_QTYPE_NATIVE;
	ctx->data[4] |= MS_LAN_TXQ_CTX_TSO_ENA_QUEUE;
	ctx->data[4] |= MS_LAN_TXQ_CTX_QLEN_S((u32)ring->count);

	/* DATA[5]: MSIx_idx, Cause_en, PF_NUM, Local_desc, desc_coalesce_en,
	 * statistic_en, statistic_cnt_id
	 */
	if (hw->devargs.lan_desc_cache & NSE_LAN_DESC_CACHE_TX)
		ctx->data[5] |= MS_LAN_TXQ_CTX_DESC_COALESCE_EN;
	ctx->data[5] |= MS_LAN_TXQ_CTX_MSIX_IDX_S((u32)vsi->txq_vec_map[ring->q_index]);
	if (vsi->txq_vec_map[ring->q_index])
		ctx->data[5] |= MS_LAN_TXQ_CTX_CAUSE_EN;
	ctx->data[5] |= MS_LAN_TXQ_CTX_PF_ID_S((u32)hw->pcore_pf_id);
}

static void
nse_lan_txq_ctx_generate(struct nse_ring *ring, struct nse_lan_txq_ctx *ctx)
{
	struct nse_hw *hw = ring->hw;

	if (hw->mac_type == NSE_MAC_TYPE_AMBER) {
		nse_lan_txq_ctx_generate_amber(ring, &ctx->amber);
		ctx->ctx_data_len = NSE_LAN_TXQ_CTX_LEN_IN_DWORD_AMBER;
	} else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE) {
		nse_lan_txq_ctx_generate_ms(ring, &ctx->ms);
		ctx->ctx_data_len = NSE_LAN_TXQ_CTX_LEN_IN_DWORD_MS;
	}
}

static bool
nse_lan_txq_is_need_irqll_amber(struct nse_lan_txq_ctx_amber *tctx, u16 *msix)
{
	bool ret = false;

	if (AM_LAN_TXQ_CTX_QTYPE_G(tctx->data[4]) == AM_LAN_TXQ_CTX_QTYPE_NATIVE) {
		if (AM_LAN_TXQ_CTX_WB_MODE_G(tctx->data[2]) ==
		    AM_LAN_TXQ_CTX_WB_MODE_DESCRIPTOR)
			ret = true;
	} else if (AM_LAN_TXQ_CTX_QTYPE_G(tctx->data[4]) == AM_LAN_TXQ_CTX_QTYPE_VIRTIO) {
		if (tctx->data[5] & AM_LAN_TXQ_CTX_DESC_COALESCE_EN)
			ret = true;
		if (tctx->data[7] || tctx->data[8])
			ret = true;
	}

	/* relative ID inside PCI function */
	if (ret)
		*msix = AM_LAN_TXQ_CTX_MSIX_IDX_G(tctx->data[5]);

	return ret;
}

static bool
nse_lan_txq_is_need_irqll_ms(struct nse_lan_txq_ctx_ms *tctx, u16 *msix)
{
	bool ret = false;

	if (MS_LAN_TXQ_CTX_WB_MODE_G(tctx->data[2]) == MS_LAN_TXQ_CTX_WB_MODE_DESCRIPTOR &&
	    MS_LAN_TXQ_CTX_QTYPE_G(tctx->data[4]) == MS_LAN_TXQ_CTX_QTYPE_NATIVE)
		ret = true;

	/* relative ID inside PCI function */
	if (ret)
		*msix = MS_LAN_TXQ_CTX_MSIX_IDX_G(tctx->data[5]);

	return ret;
}

static bool
nse_lan_txq_is_need_irqll(struct nse_hw *hw,
			  struct nse_lan_txq_ctx *rctx, u16 *msix)
{
	if (hw->mac_type == NSE_MAC_TYPE_AMBER)
		return nse_lan_txq_is_need_irqll_amber(&rctx->amber, msix);
	else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		return nse_lan_txq_is_need_irqll_ms(&rctx->ms, msix);
	else
		return false;
}

static void
nse_lan_txq_determine_irqll(struct nse_ring *ring)
{
	struct nse_lan_txq_ctx *tctx = &ring->saved_lan_txq_ctx;
	struct nse_pf *pf = ring->pf;
	u16 msix;

	ring->need_irqll = false;
	ring->irqll_msix = NSE_IRQLL_INVALD_MSIX;

	if (!nse_lan_txq_is_need_irqll(ring->hw, tctx, &msix))
		return;

	msix += pf->irq_space_start;

	ring->need_irqll = true;
	ring->irqll_msix = msix;
}

int nse_setup_lan_txq_ctx(struct nse_ring *ring)
{
	struct nse_lan_txq_ctx tlan_ctx;
	struct nse_vsi *vsi = ring->vsi;
	struct nse_pf *pf = vsi->pf;
	struct nse_hw *hw = vsi->hw;
	u16 pf_q, txq_abs_id;
	int status;

	/* rel ID inside PF txq space */
	pf_q = ring->reg_idx;
	/* abs ID insider LAN txq space */
	txq_abs_id = pf->lan_txq_space_start + pf_q;

	nse_lan_txq_ctx_generate(ring, &tlan_ctx);
	if (hw->debug_mask & NSE_DBG_LAN)
		nse_lan_txq_ctx_dump(hw, pf_q, txq_abs_id, &tlan_ctx, 0xFF);

	/* here, for satety, we set TAIL to 0 before write txq context */
	ring->tail = hw->hw_addr + NSE_REG_QTX_DBELL(pf_q);
	writel(0, ring->tail);

	/* Write into TXQ context */
	status = nse_write_txq_ctx(hw, vsi, &tlan_ctx, txq_abs_id);
	if (status) {
		nse_err_s(hw, status,
			  "[%s] FAIL: Write LAN TXQ context for TXQ (qid_abs=%d)",
			  __func__, txq_abs_id);
		return status;
	}

	memcpy(&ring->saved_lan_txq_ctx, &tlan_ctx, sizeof(tlan_ctx));

	nse_lan_txq_determine_irqll(ring);

	writel(0, ring->tail);

	return NSE_SUCCESS;
}

static void
nse_lan_txcq_ctx_dump(struct nse_hw *hw, u16 qid_pf, u16 qid_abs,
		      struct nse_lan_txcq_ctx *cq_ctx,
		      u32 dump_dword_bitmap)
{
	u64 val64;
	u32 val32;

	nse_info(hw, "LAN-TXCQ context: qid_pf=%d, qid_abs=%d", qid_pf, qid_abs);

	/* DATA[0]: BASE_low */
	/* DATA[1]: BASE_high */
	if ((dump_dword_bitmap & BIT(0)) ||
	    (dump_dword_bitmap & BIT(1))) {
		nse_info(hw, "\t raw_data[0]: %X", cq_ctx->data[0]);
		nse_info(hw, "\t raw_data[1]: %X", cq_ctx->data[1]);

		/* get the base */
		val64 = cq_ctx->data[1] & LAN_TXCQ_CTX_BASE_HIGH_M;
		val64 <<= 32;
		val64 |= cq_ctx->data[0];
		val64 <<= LAN_TXCQ_BASE_SHIFT;
		nse_info(hw, "BASE: 0x%lX", (unsigned long)val64);
	}

	/* DATA[2]: Queue length */
	if (dump_dword_bitmap & BIT(2)) {
		nse_info(hw, "\t raw_data[2]: %X", cq_ctx->data[2]);

		val32 = cq_ctx->data[2] & LAN_TXCQ_CTX_QLEN_M;
		nse_info(hw, "QLEN: %d (x 16 desc unit = %d)", val32, (val32 * 16));
	}

	/* DATA[3]: src_vsi, desc_coalesce_en, cause_en, msix_idx, tphwr_desc, cpuid */
	if (dump_dword_bitmap & BIT(3)) {
		nse_info(hw, "\t raw_data[3]: %X", cq_ctx->data[3]);

		val32 = LAN_TXCQ_CTX_SRC_VSI_G(cq_ctx->data[3]);
		nse_info(hw, "SRC_VSI: %d", val32);

		val32 = !!(cq_ctx->data[3] & LAN_TXCQ_CTX_DESC_COALESCE_EN);
		nse_info(hw, "DESC_COALESCE_EN: %d", val32);

		val32 = !!(cq_ctx->data[3] & LAN_TXCQ_CTX_CAUSE_EN);
		nse_info(hw, "CAUSE_EN: %d", val32);

		val32 = LAN_TXCQ_CTX_MSIX_IDX_G(cq_ctx->data[3]);
		nse_info(hw, "MSIX_IDX: %d", val32);

		val32 = !!(cq_ctx->data[3] & LAN_TXCQ_CTX_TPHWRDESC);
		nse_info(hw, "TPHWRDESC: %d", val32);

		val32 = cq_ctx->data[3] & LAN_TXCQ_CTX_CPUID_M;
		nse_info(hw, "CPUID: %d", val32);
	}

	/* DATA[4]: cq_wptr, generation */
	if (dump_dword_bitmap & BIT(4)) {
		nse_info(hw, "\t raw_data[4]: %X", cq_ctx->data[4]);

		val32 = LAN_TXCQ_CTX_WPTR_G(cq_ctx->data[4]);
		nse_info(hw, "WPTR: %d", val32);

		val32 = !!(cq_ctx->data[4] & LAN_TXCQ_CTX_GENERATION);
		nse_info(hw, "GENERATION: %d", val32);
	}
}

static void
nse_lan_txcq_ctx_compare(struct nse_hw *hw, struct nse_lan_txcq_ctx *ctx_0,
			 struct nse_lan_txcq_ctx *ctx_1, u32 dword_num)
{
	u32 diff_dword_bitmap = 0;
	u32 i;

	nse_info(hw, "Compare LAN-TX-CQ context: ctx_0 is saved one, ctx_1 is newly read one");

	for (i = 0; i < 5 && i < dword_num; i++) {
		if (ctx_0->data[i] != ctx_1->data[i])
			diff_dword_bitmap |= BIT(i);
	}

	if (!diff_dword_bitmap) {
		nse_info(hw, "Result: Same");
	} else {
		nse_info(hw, "!!! Result: Different, dump different parts");
		nse_lan_txcq_ctx_dump(hw, -1, -1, ctx_0, diff_dword_bitmap);
		nse_lan_txcq_ctx_dump(hw, -1, -1, ctx_1, diff_dword_bitmap);
	}
}

static int
nse_lan_txcq_ctx_read(struct nse_hw *hw, struct nse_lan_txcq_ctx *cq_ctx,
		      u16 cq_abs_id)
{
	struct nse_aqc_read_write_lan_cq_ctx *cmd_data = NULL;
	struct nse_aq_desc desc;
	int i, ret;

	if (!cq_ctx)
		return NSE_ERR_BAD_PTR;

	cmd_data = rte_zmalloc(NULL, sizeof(*cmd_data), 0);
	if (!cmd_data)
		return NSE_ERR_NOMEM;

	nse_fill_dflt_aq_common_hdr(hw, &cmd_data->hdr, NSE_VSI_INVAL_ID);
	cmd_data->cq_abs_id = cpu_to_le16(cq_abs_id);

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LAN,
			      NSE_AQ_OPC_READ_LAN_CQ_CTX);

	ret = nse_aq_send_cmd(hw, &desc, cmd_data, sizeof(*cmd_data));
	if (!ret) {
		for (i = 0; i < NSE_LAN_TXCQ_CTX_LEN_IN_DWORD; i++)
			cq_ctx->data[i] = le32_to_cpu(cmd_data->ctx_data[i]);
	}

	rte_free(cmd_data);
	return ret;
}

static int
nse_lan_txcq_ctx_write(struct nse_hw *hw, struct nse_vsi *vsi,
		       struct nse_lan_txcq_ctx *cq_ctx,
		       u16 cq_abs_id)
{
	struct nse_aqc_read_write_lan_cq_ctx *cmd_data = NULL;
	struct nse_aq_desc desc;
	int i, ret;

	if (!cq_ctx)
		return NSE_ERR_BAD_PTR;

	cmd_data = rte_zmalloc(NULL, sizeof(*cmd_data), 0);
	if (!cmd_data)
		return NSE_ERR_NOMEM;

	nse_fill_dflt_aq_common_hdr(hw, &cmd_data->hdr, vsi->vsi_abs_num);
	cmd_data->cq_abs_id = cpu_to_le16(cq_abs_id);
	for (i = 0; i < NSE_LAN_TXCQ_CTX_LEN_IN_DWORD; i++)
		cmd_data->ctx_data[i] = cpu_to_le32(cq_ctx->data[i]);

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LAN,
			      NSE_AQ_OPC_WRITE_LAN_CQ_CTX);

	ret = nse_aq_send_cmd(hw, &desc, cmd_data, sizeof(*cmd_data));

	rte_free(cmd_data);
	return ret;
}

static void
nse_lan_txcq_ctx_generate(struct nse_ring *ring, struct nse_lan_txcq_ctx *ctx)
{
	struct nse_vsi *vsi = ring->vsi;
	struct nse_hw *hw = vsi->hw;
	u64 base;

	/* clear the context structure first */
	memset(ctx, 0, sizeof(*ctx));

	/* DATA[0]: BASE_low */
	base = (ring->dma >> LAN_TXCQ_BASE_SHIFT);
	ctx->data[0] = (u32)LAN_TXCQ_CTX_BASE_LOW(base);

	/* DATA[1]: BASE_high */
	ctx->data[1] = LAN_TXCQ_CTX_BASE_HIGH((u32)(base >> 32));

	/* DATA[2]: Queue length */
	ctx->data[2] = LAN_TXCQ_CTX_QLEN((u32)ring->count >> LAN_TXCQ_QLEN_SHIFT);

	/* DATA[3]: src_vsi, desc_coalesce_en, cause_en, msix_idx, tphwr_desc, cpuid
	 * implicily:
	 *     tphwr_desc = 0
	 *     cpuid = 0
	 */
	ctx->data[3] = LAN_TXCQ_CTX_SRC_VSI_S((u32)vsi->vsi_abs_num);
	if (hw->devargs.lan_desc_cache & NSE_LAN_DESC_CACHE_TX)
		ctx->data[3] |= LAN_TXCQ_CTX_DESC_COALESCE_EN;
	if (vsi->txcq_vec_map[ring->q_index])
		ctx->data[3] |= LAN_TXCQ_CTX_CAUSE_EN;
	ctx->data[3] |= LAN_TXCQ_CTX_MSIX_IDX_S((u32)vsi->txcq_vec_map[ring->q_index]);
}

static void
nse_lan_txcq_determine_irqll(struct nse_ring *cq_ring)
{
	struct nse_lan_txcq_ctx *cqctx = &cq_ring->saved_lan_txcq_ctx;
	struct nse_pf *pf = cq_ring->pf;
	u16 msix;

	cq_ring->need_irqll = false;
	cq_ring->irqll_msix = NSE_IRQLL_INVALD_MSIX;

	/* does not need irq */
	if (!(cqctx->data[3] & LAN_TXCQ_CTX_DESC_COALESCE_EN))
		return;

	msix = LAN_TXCQ_CTX_MSIX_IDX_G(cqctx->data[3]);
	msix += pf->irq_space_start;

	cq_ring->need_irqll = true;
	cq_ring->irqll_msix = msix;
}

int
nse_setup_lan_txcq_ctx(struct nse_ring *cq_ring)
{
	struct nse_vsi *vsi = cq_ring->vsi;
	struct nse_hw *hw = cq_ring->hw;
	struct nse_lan_txcq_ctx cq_ctx;
	int status = NSE_SUCCESS;

	nse_lan_txcq_ctx_generate(cq_ring, &cq_ctx);

	if (hw->debug_mask & NSE_DBG_LAN)
		nse_lan_txcq_ctx_dump(hw, cq_ring->reg_idx, cq_ring->abs_id,
				      &cq_ctx, 0xFF);

	status = nse_lan_txcq_ctx_write(hw, vsi, &cq_ctx, cq_ring->abs_id);
	if (status) {
		nse_err_s(hw, status,
			"[%s] FAIL: Write LAN-TX-CQ context for CQ (qid_abs=%d)",
			__func__, cq_ring->abs_id);
		return status;
	}

	memcpy(&cq_ring->saved_lan_txcq_ctx, &cq_ctx, sizeof(cq_ctx));

	nse_lan_txcq_determine_irqll(cq_ring);

	/* here make a check */
	if (!(hw->debug_mask & NSE_DBG_LAN))
		return NSE_SUCCESS;

	status = nse_lan_txcq_ctx_read(hw, &cq_ctx, cq_ring->abs_id);
	if (status) {
		nse_err_s(hw, status,
			"[%s] FAIL: Read LAN-TX-CQ context for CQ (qid_abs=%d)",
			__func__, cq_ring->abs_id);
		/* ignore the error, check it later in debugfs */
		status = NSE_SUCCESS;
	} else {
		nse_lan_txcq_ctx_compare(hw, &cq_ring->saved_lan_txcq_ctx,
					 &cq_ctx, 5);
	}

	return status;
}
