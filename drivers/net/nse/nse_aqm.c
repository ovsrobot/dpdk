/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_osdep.h"
#include "nse_logs.h"
#include "nse_hw_reg.h"
#include "nse_adminq.h"
#include "nse_mem.h"
#include "nse_aqm.h"
#include "nse_type.h"
#include "nse_common.h"

static void nse_init_aqm_locks(struct nse_aqm *aqm)
{
	nse_init_lock(&aqm->sq_lock);
	nse_init_lock(&aqm->rq_lock);
}

static void nse_aq_sq_lock(struct nse_aqm *aqm)
{
	nse_acquire_lock(&aqm->sq_lock);
}

static void nse_aq_sq_unlock(struct nse_aqm *aqm)
{
	nse_release_lock(&aqm->sq_lock);
}

static void nse_aq_rq_lock(struct nse_aqm *aqm)
{
	nse_acquire_lock(&aqm->rq_lock);
}

static void nse_aq_rq_unlock(struct nse_aqm *aqm)
{
	nse_release_lock(&aqm->rq_lock);
}

bool nse_is_regval_reset_magic(u32 regval)
{
	return (regval == NSE_REG_VALUE_RESET_MAGIC_1) ||
	       (regval == NSE_REG_VALUE_RESET_MAGIC_2) ||
	       (regval == NSE_REG_VALUE_RESET_MAGIC_3);
}

static u32 nse_time_scale(struct nse_hw *hw, u32 base)
{
	return base * hw->devargs.timeout_scale;
}

static int
nse_shutdown_q_fw(struct nse_hw *hw, struct nse_aqm_ring *ring)
{
	u32 timeout = nse_time_scale(hw, NSE_AQM_CMD_TIMEOUT_BASE);
	u32 tick = NSE_AQM_CMD_USEC;
	u32 len, i;

	for (i = 0; i < timeout; i++) {
		udelay(tick);

		len = rd32(hw, ring->len);
		if (nse_is_regval_reset_magic(len) || hw->high_reset_ongoing)
			return NSE_ERR_AQ_ERROR;

		if (!(len & (NSE_REG_AQM_QLEN_Q_PAUSE_N |
			     NSE_REG_AQM_QLEN_Q_EN)))
			return NSE_SUCCESS;
	}

	return NSE_ERR_AQ_TIMEOUT;
}

static int
nse_shutdown_q_sw(struct nse_hw *hw, struct nse_aqm_ring *ring)
{
	u32 timeout = nse_time_scale(hw, NSE_AQM_CMD_TIMEOUT_BASE);
	u32 tick = NSE_AQM_CMD_USEC;
	u32 len, i;

	len = rd32(hw, ring->len);
	if (!(len & (NSE_REG_AQM_QLEN_Q_PAUSE_N | NSE_REG_AQM_QLEN_Q_EN)))
		return NSE_SUCCESS; /* already shutdown by fw */

	/* clear pause */
	len = rd32(hw, ring->len);
	if (len & NSE_REG_AQM_QLEN_Q_PAUSE_N) {
		len &= ~(NSE_REG_AQM_QLEN_STAT_BIT_M |
			 NSE_REG_AQM_QLEN_EXEC |
			 NSE_REG_AQM_QLEN_OP_M);
		len |= NSE_REG_AQM_QLEN_STAT_Q_PAUSE_N |
			NSE_REG_AQM_QLEN_EXEC |
			NSE_REG_AQM_QLEN_OP_CLEAR;
		wr32(hw, ring->len, len);
		nse_flush(hw);

		for (i = 0; i < timeout; i++) {
			udelay(tick);

			len = rd32(hw, ring->len);
			if (nse_is_regval_reset_magic(len) ||
			    hw->high_reset_ongoing)
				return NSE_ERR_AQ_ERROR;

			if (!(len & NSE_REG_AQM_QLEN_Q_PAUSE_N))
				break;
		}
	}

	/* disable queue */
	len = rd32(hw, ring->len);
	if (len & NSE_REG_AQM_QLEN_Q_EN) {
		len &= ~(NSE_REG_AQM_QLEN_STAT_BIT_M |
			 NSE_REG_AQM_QLEN_EXEC |
			 NSE_REG_AQM_QLEN_OP_M);
		len |= NSE_REG_AQM_QLEN_STAT_Q_EN |
			NSE_REG_AQM_QLEN_EXEC |
			NSE_REG_AQM_QLEN_OP_CLEAR;
		wr32(hw, ring->len, len);
		nse_flush(hw);

		for (i = 0; i < timeout; i++) {
			udelay(tick);

			len = rd32(hw, ring->len);
			if (nse_is_regval_reset_magic(len) ||
			    hw->high_reset_ongoing)
				return NSE_ERR_AQ_ERROR;

			if (!(len & NSE_REG_AQM_QLEN_Q_EN))
				break;
		}
	}

	len = rd32(hw, ring->len);
	if (len & (NSE_REG_AQM_QLEN_Q_PAUSE_N | NSE_REG_AQM_QLEN_Q_EN)) {
		nse_err(hw, "FAIL to shutdown sq by SW(pause=%x,en=%x)",
			len & NSE_REG_AQM_QLEN_Q_PAUSE_N ? 1 : 0,
			len & NSE_REG_AQM_QLEN_Q_EN ? 1 : 0);
		return NSE_ERR_AQ_TIMEOUT;
	}

	return NSE_SUCCESS;
}

static int
nse_init_aqm_regs(struct nse_hw *hw, struct nse_aqm_ring *ring,
		  u16 num_entries, bool is_rq)
{
	const char *qtype = is_rq ? "rq" : "sq";
	u32 tick = NSE_AQM_CMD_USEC;
	int status = NSE_SUCCESS;
	u32 wait_timeout, i;
	u32 reg;

	wait_timeout = nse_time_scale(hw, NSE_AQM_CMD_TIMEOUT_BASE);

	wr32(hw, ring->head, 0);
	wr32(hw, ring->tail, 0);
	wr32(hw, ring->bal, LO_DWORD(ring->desc.pa));
	wr32(hw, ring->bah, HI_DWORD(ring->desc.pa));
	nse_flush(hw);

	/* Enable queue */
	rte_wmb();

	reg = NSE_REG_AQM_QLEN_STAT_Q_EN |
	      NSE_REG_AQM_QLEN_EXEC |
	      NSE_REG_AQM_QLEN_OP_SET |
	      (num_entries & NSE_REG_AQM_QLEN_LEN_M);
	wr32(hw, ring->len, reg);
	nse_flush(hw);

	for (i = 0; i < wait_timeout; i++) {
		udelay(tick);

		reg = rd32(hw, ring->len);
		if (nse_is_regval_reset_magic(reg) ||
		    (reg & NSE_REG_AQM_QLEN_LEN_M) != num_entries) {
			status = NSE_ERR_AQ_ERROR;
			break;
		}
		if (reg & NSE_REG_AQM_QLEN_Q_EN)
			break;
	}

	if (i == wait_timeout)
		status = NSE_ERR_AQ_TIMEOUT;

	if (status) {
		nse_err(hw, "FAIL to set q_en, readback value: 0x%X", reg);
		goto out;
	}

	/* Clear pause bit */
	rte_wmb();

	reg = NSE_REG_AQM_QLEN_STAT_Q_PAUSE_N |
	      NSE_REG_AQM_QLEN_EXEC |
	      NSE_REG_AQM_QLEN_OP_SET |
	      (num_entries & NSE_REG_AQM_QLEN_LEN_M);
	wr32(hw, ring->len, reg);
	nse_flush(hw);

	for (i = 0; i < wait_timeout; i++) {
		udelay(tick);

		reg = rd32(hw, ring->len);
		if (nse_is_regval_reset_magic(reg) ||
		    (reg & NSE_REG_AQM_QLEN_LEN_M) != num_entries) {
			status = NSE_ERR_AQ_ERROR;
			break;
		}
		if (reg & NSE_REG_AQM_QLEN_Q_PAUSE_N)
			break;
	}

	if (i == wait_timeout)
		status = NSE_ERR_AQ_TIMEOUT;

	if (status) {
		nse_err(hw, "FAIL to set q_pause_n, readback value: 0x%X", reg);
		goto out;
	}

	/* Check one register to verify that config was applied */
	reg = rd32(hw, ring->bal);
	if (reg != LO_DWORD(ring->desc.pa)) {
		nse_err(hw, "FAIL to set BAL value 0x%X, readback value: 0x%X",
			LO_DWORD(ring->desc.pa), reg);
		status = NSE_ERR_AQ_ERROR;
		goto out;
	}

	/* Update tail in the HW to post pre-allocated buffers */
	if (is_rq)
		wr32(hw, ring->tail, ring->count - 1);

out:
	nse_debug(hw, NSE_DBG_AQM_MSG,
		  "%s head [BAR0 reg: %X, value: %X], expect: 0",
		  qtype, ring->head, rd32(hw, ring->head));
	nse_debug(hw, NSE_DBG_AQM_MSG,
		  "%s tail [BAR0 reg: %X, value: %X], expect: %X",
		  qtype, ring->tail, rd32(hw, ring->tail),
		  is_rq ? ring->count - 1 : 0);
	nse_debug(hw, NSE_DBG_AQM_MSG,
		  "%s len [BAR0 reg: %X, value: %X], expect: %lX",
		  qtype, ring->len, rd32(hw, ring->len),
		  num_entries |
		  NSE_REG_AQM_QLEN_Q_PAUSE_N | NSE_REG_AQM_QLEN_Q_EN);
	nse_debug(hw, NSE_DBG_AQM_MSG,
		  "%s bal [BAR0 reg: %X, value: %X], expect: %X",
		  qtype, ring->bal, rd32(hw, ring->bal),
		  LO_DWORD(ring->desc.pa));
	nse_debug(hw, NSE_DBG_AQM_MSG,
		  "%s bah [BAR0 reg: %X, value: %X], expect: %X",
		  qtype, ring->bah, rd32(hw, ring->bah),
		  HI_DWORD(ring->desc.pa));

	return status;
}

static void nse_free_aqm_bufs(struct nse_aqm_ring *ring)
{
	int i;

	if (ring->bi) {
		for (i = 0; i < ring->count; i++) {
			if (ring->bi[i].pa)
				nse_free_dma_mem(&ring->bi[i]);
		}
	}
	rte_free(ring->dma_head);
	ring->dma_head = NULL;
	ring->bi = NULL;
	ring->count = 0;
	ring->buf_size = 0;
}

static int
nse_alloc_ring_bufs(struct nse_aqm_ring *ring, bool is_rq)
{
	int status = 0;
	void *head;
	int i;

	head = nse_calloc(ring->count, sizeof(ring->desc));
	if (!head)
		return NSE_ERR_NOMEM;

	ring->dma_head = head;
	ring->bi = (struct nse_dma_mem *)head;

	/* allocate the mapped buffers */
	for (i = 0; i < ring->count; i++) {
		struct nse_dma_mem *bi;

		bi = &ring->bi[i];
		status = nse_alloc_dma_mem(bi, ring->buf_size);
		if (status)
			goto free_bufs;

		/* Configure the descriptors for use */
		if (is_rq) {
			struct nse_aq_desc *desc = NSE_AQ_DESC(ring, i);

			desc->flags = cpu_to_le16(NSE_AQ_FLAG_BUF);
			if (ring->buf_size > NSE_AQ_LARGE_BUF)
				desc->flags |= cpu_to_le16(NSE_AQ_FLAG_LB);
			desc->opcode = 0;
			desc->datalen = cpu_to_le16(bi->size);
			desc->addr_high = cpu_to_le32(HI_DWORD(bi->pa));
			desc->addr_low = cpu_to_le32(LO_DWORD(bi->pa));
		}
	}

	return NSE_SUCCESS;

free_bufs:
	i--;
	for (; i >= 0; i--)
		nse_free_dma_mem(&ring->bi[i]);
	rte_free(head);
	ring->bi = NULL;
	ring->dma_head = NULL;

	return status;
}

static int
nse_init_aqm_ring(struct nse_hw *hw, struct nse_aqm_ring *ring, bool is_rq)
{
	size_t size;
	int status;

	/* allocate the ring memory */
	size = ring->count * sizeof(struct nse_aq_desc);
	status = nse_alloc_dma_mem(&ring->desc, size);
	if (status) {
		nse_err_s(hw, status, "FAIL to alloc ring mem");
		ring->count = 0;
		return status;
	}

	/* allocate buffers in the rings */
	status = nse_alloc_ring_bufs(ring, is_rq);
	if (status) {
		nse_err_s(hw, status, "FAIL to alloc ring bufs");
		goto free_rings;
	}

	/* initialize base registers */
	status = nse_init_aqm_regs(hw, ring, ring->count, is_rq);
	if (status) {
		nse_err_s(hw, status, "FAIL to init regs");
		goto shutdown_q;
	}

	return NSE_SUCCESS;

shutdown_q:
	nse_shutdown_q_sw(hw, ring);
free_rings:
	nse_free_aqm_bufs(ring);
	nse_free_dma_mem(&ring->desc);
	return status;
}

/**
 * nse_init_sq - main initialization routine for AQM send queue
 * @hw: pointer to the hardware structure
 * @aqm: pointer to the AQM structure
 *
 * This is the main initialization routine for AdminQ/UtilQ send queue.
 */
static int nse_init_sq(struct nse_hw *hw, struct nse_aqm *aqm)
{
	int status;

	nse_aq_sq_lock(aqm);

	if (aqm->sq.count > 0) {
		/* queue already initialized */
		status = NSE_ERR_NOT_READY;
		goto unlock;
	}

	/* verify input for valid configuration */
	if (!aqm->num_sq_entries || !aqm->sq_buf_size) {
		status = NSE_ERR_CFG;
		goto unlock;
	}

	aqm->sq.next_to_use = 0;
	aqm->sq.next_to_clean = 0;
	aqm->sq.count = aqm->num_sq_entries;
	aqm->sq.buf_size = aqm->sq_buf_size;

	aqm->sq_retry_buf_cpy = rte_zmalloc(NULL, aqm->sq_buf_size, 0);
	if (!aqm->sq_retry_buf_cpy) {
		status = NSE_ERR_NOMEM;
		goto unlock;
	}

	status = nse_init_aqm_ring(hw, &aqm->sq, false);
unlock:
	if (status && aqm->sq_retry_buf_cpy) {
		rte_free(aqm->sq_retry_buf_cpy);
		aqm->sq_retry_buf_cpy = NULL;
	}
	nse_aq_sq_unlock(aqm);
	return status;
}

/**
 * nse_init_rq - main initialization routine for AQM receive queue
 * @hw: pointer to the hardware structure
 * @aqm: pointer to the AQM structure
 *
 * This is the main initialization routine for AdminQ receive queue.
 * Only AdminQ use this queue to receive the firmware message.
 */
static int nse_init_rq(struct nse_hw *hw, struct nse_aqm *aqm)
{
	int status;

	nse_aq_rq_lock(aqm);

	if (aqm->rq.count > 0) {
		/* queue already initialized */
		status = NSE_ERR_NOT_READY;
		goto unlock;
	}

	/* verify input for valid configuration */
	if (!aqm->num_rq_entries || !aqm->rq_buf_size) {
		status = NSE_ERR_CFG;
		goto unlock;
	}

	aqm->rq.next_to_use = 0;
	aqm->rq.next_to_clean = 0;
	aqm->rq.count = aqm->num_rq_entries;
	aqm->rq.buf_size = aqm->rq_buf_size;

	status = nse_init_aqm_ring(hw, &aqm->rq, true);
unlock:
	nse_aq_rq_unlock(aqm);
	return status;
}

/**
 * nse_shutdown_aqm_ring - shutdown the AQM send queue or receive queue
 * @hw: pointer to the hardware structure
 * @aqm: pointer to the AQM structure
 * @is_rq: whether the queue is receive queue
 * @wait_fw_shutdown: whether to wait for firmware to shut down the queue
 *
 * For AdminQ, optionally wait for firmware to shut down the queue. If the wait
 * times out, fall back to software shutdown. For the utility queue, or when
 * wait_fw_shutdown is false, proceed directly with software shutdown.
 */
static void
nse_shutdown_aqm_ring(struct nse_hw *hw, struct nse_aqm *aqm,
		      struct nse_aqm_ring *ring, bool wait_fw_shutdown)
{
	int status = NSE_SUCCESS;

	/* adminq wait FW shutdown */
	if (aqm->type == NSE_AQM_ADMIN && wait_fw_shutdown) {
		status = nse_shutdown_q_fw(hw, ring);
		if (!status)
			goto shutdown_end;
		if (status == NSE_ERR_AQ_ERROR)
			goto free_bufs;
	}

	/* SW shutdown */
	status = nse_shutdown_q_sw(hw, ring);
	if (status == NSE_ERR_AQ_ERROR)
		goto free_bufs;

shutdown_end: /* necessary actions at the end of shutdown */
	wr32(hw, ring->len, 0);
	nse_flush(hw);

	wr32(hw, ring->head, 0);
	wr32(hw, ring->tail, 0);

free_bufs: /* broken shutdown */
	mdelay(100);
	nse_free_aqm_bufs(ring);
	nse_free_dma_mem(&ring->desc);
}

static void
nse_shutdown_sq(struct nse_hw *hw, struct nse_aqm *aqm, bool wait_fw_shutdown)
{
	struct nse_aqm_ring *sq = &aqm->sq;

	nse_aq_sq_lock(aqm);

	if (sq->count)
		nse_shutdown_aqm_ring(hw, aqm, sq, wait_fw_shutdown);

	wr32(hw, sq->bal, NSE_REG_AQM_BA_MAGIC_DEINIT);
	wr32(hw, sq->bah, NSE_REG_AQM_BA_MAGIC_DEINIT);

	if (aqm->sq_retry_buf_cpy) {
		rte_free(aqm->sq_retry_buf_cpy);
		aqm->sq_retry_buf_cpy = NULL;
	}
	nse_aq_sq_unlock(aqm);
}

static void
nse_shutdown_rq(struct nse_hw *hw, struct nse_aqm *aqm, bool wait_fw_shutdown)
{
	struct nse_aqm_ring *rq = &aqm->rq;

	nse_aq_rq_lock(aqm);

	if (rq->count)
		nse_shutdown_aqm_ring(hw, aqm, rq, wait_fw_shutdown);

	wr32(hw, rq->bal, NSE_REG_AQM_BA_MAGIC_DEINIT);
	wr32(hw, rq->bah, NSE_REG_AQM_BA_MAGIC_DEINIT);

	nse_aq_rq_unlock(aqm);
}

static void
nse_aq_cmd_shutdown(struct nse_hw *hw, bool drv_unloading)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_BASIC,
			      NSE_AQ_OPC_Q_SHUTDOWN);
	if (drv_unloading)
		desc.param0 = cpu_to_le32(1);

	nse_aq_send_cmd(hw, &desc, NULL, 0);
}

void nse_shutdown_adminq(struct nse_hw *hw, bool drv_unloading)
{
	struct nse_aqm *aq = &hw->adminq;
	bool sq_alive;

	if (hw->high_reset_ongoing)
		sq_alive = false;
	else
		sq_alive = nse_check_sq_alive(hw, &aq->sq);

	if (sq_alive)
		nse_aq_cmd_shutdown(hw, drv_unloading);

	nse_shutdown_sq(hw, aq, sq_alive);
	nse_shutdown_rq(hw, aq, sq_alive);
}

void nse_fill_dflt_aq_desc(struct nse_aq_desc *desc,
			   u8 opc_category, u8 opc_subcode)
{
	/* zero out the desc */
	memset(desc, 0, sizeof(*desc));
	desc->opc_category = opc_category;
	desc->opc_subcode = opc_subcode;
	/* Do not generate IRQ on complete */
	desc->flags = cpu_to_le16(NSE_AQ_FLAG_SI);

	/* We send to FW mailbox by default.
	 * If send to VF mailbox, need to set it outside.
	 */
	desc->mailbox_id = cpu_to_le16(NSE_AQ_MBOX_ID_FW);
}

void nse_fill_dflt_aq_common_hdr(struct nse_hw *hw,
				 struct nse_aqc_generic_common_hdr *hdr,
				 u16 vsi_abs_id)
{
	memset(hdr, 0, sizeof(*hdr));

	hdr->magic = 0x88;
	hdr->pcore_id = hw->pcore_id;
	hdr->pcore_pf_id = hw->pcore_pf_id;
	hdr->dma_id = hw->dma_id;
	hdr->dma_pf_id = hw->dma_pf_id;
	hdr->chan_id = hw->chan_id;
	hdr->chan_pf_id = hw->chan_pf_id;
	hdr->lan_id = hw->lan_id;
	hdr->vsi_abs_id = cpu_to_le16(vsi_abs_id);
}

static bool
nse_sq_cmd_is_no_wait(u8 opc_category, u8 opc_subcode)
{
	if (opc_category == NSE_AQ_OPC_CATEGORY_BASIC &&
	    opc_subcode == NSE_AQ_OPC_Q_SHUTDOWN)
		return true;

	return false;
}

static bool nse_sq_done(struct nse_aq_desc *desc)
{
	return (le16_to_cpu(desc->flags) & NSE_AQ_FLAG_DD);
}

static u16 nse_clean_sq_by_dd(struct nse_aqm_ring *sq)
{
	u16 ntc = sq->next_to_clean;
	struct nse_aq_desc *desc;

	desc = NSE_AQ_DESC(sq, ntc);

	while (1) {
		if (nse_sq_done(desc)) {
			memset(desc, 0, sizeof(*desc));
			ntc++;
			if (ntc == sq->count)
				ntc = 0;
			desc = NSE_AQ_DESC(sq, ntc);
		} else {	/* !DD */
			break;
		}
	}

	sq->next_to_clean = ntc;

	return NSE_AQ_DESC_UNUSED(sq);
}

bool nse_check_sq_alive(struct nse_hw *hw, struct nse_aqm_ring *sq)
{
	u32 stat_mask = NSE_REG_AQM_QLEN_Q_PAUSE_N | NSE_REG_AQM_QLEN_Q_EN;
	u32 len_mask = NSE_REG_AQM_QLEN_LEN_M;
	u32 sq_len;

	/* check both queue-length and queue-enable fields */
	if (sq->len) {
		sq_len = rd32(hw, sq->len);
		if (nse_is_regval_reset_magic(sq_len))
			return false;

		return (sq_len & (len_mask | stat_mask)) == (sq->count | stat_mask);
	}

	return false;
}

static void nse_debug_aqm(struct nse_hw *hw, struct nse_aq_desc *desc,
			  void *buf, u16 buf_len)
{
	u16 datalen, flags;

	if (!((NSE_DBG_AQM_DESC | NSE_DBG_AQM_BUF) & hw->debug_mask))
		return;

	if (!desc)
		return;

	datalen = le16_to_cpu(desc->datalen);
	flags = le16_to_cpu(desc->flags);

	nse_debug(hw, NSE_DBG_AQM_DESC,
		  "CQ CMD: opcode 0x%04X, flags 0x%04X, datalen 0x%04X, retval 0x%04X",
		  le16_to_cpu(desc->opcode), flags & ~NSE_AQ_FLAG_RC_M, datalen,
		  NSE_AQ_FLAG_RC(flags));
	nse_debug(hw, NSE_DBG_AQM_DESC, "\tparam (0,1)  0x%08X 0x%08X",
		  le32_to_cpu(desc->param0),
		  le32_to_cpu(desc->param1));
	nse_debug(hw, NSE_DBG_AQM_DESC, "\taddr (h,l)   0x%08X 0x%08X",
		  le32_to_cpu(desc->addr_high),
		  le32_to_cpu(desc->addr_low));

	if (buf && desc->datalen != 0 &&
	    (flags & NSE_AQ_FLAG_DD || flags & NSE_AQ_FLAG_RD)) {
		nse_debug(hw, NSE_DBG_AQM_BUF, "Buffer:");
		nse_debug_array(hw, NSE_DBG_AQM_BUF, buf,
				MIN_T(u16, buf_len, datalen));
	}
}

/**
 * nse_clean_rq_elem
 * @hw: pointer to the HW struct
 * @e: event info from the receive descriptor, includes any buffers
 * @pending: number of events that could be left to process
 *
 * This function cleans one Admin Receive Queue element and returns
 * the contents through e. It can also return how many events are
 * left to process through 'pending'.
 */
int nse_clean_rq_elem(struct nse_hw *hw, struct nse_rq_event_info *e,
		      u16 *pending)
{
	struct nse_aqm *aqm = &hw->adminq;
	struct nse_aqm_ring *rq = &aqm->rq;
	u16 ntc = rq->next_to_clean;
	u16 desc_idx, datalen, flags;
	enum nse_aq_err rq_last_status;
	struct nse_aq_desc *desc;
	struct nse_dma_mem *bi;
	u32 head_val;
	u16 ntu;
	int ret_code = NSE_SUCCESS;

	if (nse_is_reset_in_progress(hw)) {
		nse_debug(hw, NSE_DBG_AQM_MSG,
			  "[%s, %d] reset_in_progress() = TRUE, return AQ_NO_WORK",
			  __func__, __LINE__);
		return NSE_ERR_AQ_NO_WORK;
	}

	/* pre-clean the event info */
	memset(&e->desc, 0, sizeof(e->desc));

	/* take the lock before we start messing with the ring */
	nse_aq_rq_lock(aqm);

	if (!rq->count) {
		nse_err(hw, "Control Receive queue not initialized.");
		ret_code = NSE_ERR_AQ_EMPTY;
		goto clean_rq_elem_err;
	}

	/* set next_to_use to head */
	head_val = rd32(hw, rq->head);
	if (nse_is_regval_reset_magic(head_val)) {
		nse_err(hw, "[%s] reset detected, return early", __func__);
		ret_code = NSE_ERR_AQ_EMPTY;
		goto clean_rq_elem_err;
	}

	ntu = (u16)(head_val & NSE_REG_AQM_QHEAD_M);

	if (ntu == ntc) {
		/* nothing to do - shouldn't need to update ring's values */
		ret_code = NSE_ERR_AQ_NO_WORK;
		goto clean_rq_elem_out;
	}

	/* now clean the next descriptor */
	desc = NSE_AQ_DESC(rq, ntc);
	desc_idx = ntc;

	flags = le16_to_cpu(desc->flags);
	rq_last_status = NSE_AQ_FLAG_RC(flags);
	if (rq_last_status != NSE_AQ_RC_OK) {
		ret_code = NSE_ERR_AQ_ERROR;
		nse_err(hw,
			"Control Receive Queue Event 0x%04X received with error 0x%X",
			le16_to_cpu(desc->opcode), rq_last_status);
	}
	memcpy(&e->desc, desc, sizeof(e->desc));
	datalen = le16_to_cpu(desc->datalen);
	e->msg_len = MIN_T(u16, datalen, e->buf_len);
	if (e->msg_buf && e->msg_len)
		memcpy(e->msg_buf, rq->bi[desc_idx].va, e->msg_len);

	nse_debug(hw, NSE_DBG_AQM_DESC, "ARQ: desc and buffer:");
	nse_debug_aqm(hw, desc, e->msg_buf, rq->buf_size);

	/* Restore the original datalen and buffer address in the desc,
	 * FW updates datalen to indicate the event message size
	 */
	bi = &rq->bi[ntc];
	memset(desc, 0, sizeof(*desc));
	desc->flags = cpu_to_le16(NSE_AQ_FLAG_BUF);
	if (rq->buf_size > NSE_AQ_LARGE_BUF)
		desc->flags |= cpu_to_le16(NSE_AQ_FLAG_LB);
	desc->datalen = cpu_to_le16(bi->size);
	desc->addr_high = cpu_to_le32(HI_DWORD(bi->pa));
	desc->addr_low = cpu_to_le32(LO_DWORD(bi->pa));

	/* set tail = the last cleaned desc index. */
	wr32(hw, rq->tail, ntc);
	/* ntc is updated to tail + 1 */
	ntc++;
	if (ntc == rq->count)
		ntc = 0;
	rq->next_to_clean = ntc;
	rq->next_to_use = ntu;

clean_rq_elem_out:
	/* Set pending if needed, unlock and return */
	if (pending) {
		/* re-read HW head to calculate actual pending messages */
		ntu = (u16)(rd32(hw, rq->head) & NSE_REG_AQM_QHEAD_M);
		*pending = (u16)((ntc > ntu ? rq->count : 0) + (ntu - ntc));
	}
clean_rq_elem_err:
	nse_aq_rq_unlock(aqm);

	return ret_code;
}

static bool
nse_sq_cmd_is_need_retry(u8 opc_category, u8 opc_subcode,
			 u32 *retry_times, u32 *retry_interval_us)
{
	bool ret = false;

	*retry_times = NSE_SQ_CMD_RETRY_TIMES_DFLT;
	*retry_interval_us = NSE_SQ_CMD_RETRY_INTERVAL_US_DFLT;

	if (opc_category == NSE_AQ_OPC_CATEGORY_MISC) {
		switch (opc_subcode) {
		case NSE_AQ_OPC_MANAGE_MAC_READ:
		case NSE_AQ_OPC_MANAGE_MAC_WRITE:
			ret = true;
			*retry_times = NSE_SQ_CMD_RETRY_TIMES_MAX;
			break;
		default:
			break;
		}
	} else if (opc_category == NSE_AQ_OPC_CATEGORY_SWITCH) {
		switch (opc_subcode) {
		case NSE_AQ_OPC_ADD_LUT_NODE:
		case NSE_AQ_OPC_UPDATE_LUT_NODE:
		case NSE_AQ_OPC_REMOVE_LUT_NODE:
		case NSE_AQ_OPC_GET_LUT_NODE:
			ret = true;
			*retry_times = NSE_SQ_CMD_RETRY_TIMES_MAX;
			*retry_interval_us = NSE_SQ_CMD_RETRY_INTERVAL_US_MIN;
			break;
		default:
			break;
		}
	} else if (opc_category == NSE_AQ_OPC_CATEGORY_LMAC_PHY) {
		switch (opc_subcode) {
		case NSE_AQ_OPC_LMAC_GET_SET_BASIC_CFG:
			ret = true;
			*retry_times = NSE_SQ_CMD_RETRY_TIMES_MAX;
			break;
		default:
			break;
		}
	}

	return ret;
}

static int
nse_sq_send_cmd_nolock(struct nse_hw *hw, struct nse_aqm *aqm,
		       struct nse_aq_desc *desc, void *buf, u16 buf_size)
{
	u32 timeout = nse_time_scale(hw, NSE_AQM_CMD_TIMEOUT_BASE);
	struct nse_aqm_ring *sq = &aqm->sq;
	struct nse_dma_mem *dma_buf = NULL;
	struct nse_aq_desc *desc_on_ring;
	u32 tick = NSE_AQM_CMD_USEC;
	bool cmd_completed = false;
	int status = NSE_SUCCESS;
	bool no_wait = false;
	u16 free_slot;
	u8 retval = 0;
	u32 val = 0;

	if (nse_sq_cmd_is_no_wait(desc->opc_category, desc->opc_subcode))
		no_wait = true;

	if (hw->high_reset_ongoing)
		return NSE_ERR_HIGH_RST_ON;

	aqm->sq_last_status = NSE_AQ_RC_OK;

	if (!sq->count) {
		nse_err(hw, "Send queue not initialized");
		status = NSE_ERR_AQ_EMPTY;
		return status;
	}

	if ((buf && !buf_size) || (!buf && buf_size))
		return NSE_ERR_PARAM;

	if (buf) {
		if (buf_size > sq->buf_size) {
			nse_err(hw, "Invalid buffer size for send queue: %d",
				buf_size);
			status = NSE_ERR_INVAL_SIZE;
			return status;
		}

		desc->flags |= cpu_to_le16(NSE_AQ_FLAG_RD);
		desc->flags |= cpu_to_le16(NSE_AQ_FLAG_BUF);
		if (buf_size > NSE_AQ_LARGE_BUF)
			desc->flags |= cpu_to_le16(NSE_AQ_FLAG_LB);
	}

	val = rd32(hw, sq->head);
	if (nse_is_regval_reset_magic(val)) {
		nse_debug(hw, NSE_DBG_SYS,
			  "[%s, %d]sq.head is reset magic: 0x%X, maybe in reset, return early",
			  __func__, __LINE__, val);
		return NSE_ERR_AQ_EMPTY;
	}

	if (val >= sq->count) {
		nse_err(hw, "Send queue head overrun at %d", val);
		status = NSE_ERR_AQ_EMPTY;
		return status;
	}

	free_slot = nse_clean_sq_by_dd(sq);
	if (free_slot == 0) {
		nse_err(hw, "Error: Send queue is full");
		status = NSE_ERR_AQ_FULL;
		return status;
	}

	/* initialize the temp desc pointer with the right desc */
	desc_on_ring = NSE_AQ_DESC(sq, sq->next_to_use);

	/* if the desc is available copy the temp desc to the right place */
	memcpy(desc_on_ring, desc, sizeof(*desc_on_ring));

	/* if buf is not NULL assume indirect command */
	if (buf) {
		dma_buf = &sq->bi[sq->next_to_use];
		/* copy the user buf into the respective DMA buf */
		memcpy(dma_buf->va, buf, buf_size);
		desc_on_ring->datalen = cpu_to_le16(buf_size);

		/* Update the address values in the desc with the pa value
		 * for respective buffer
		 */
		desc_on_ring->addr_high = cpu_to_le32(HI_DWORD(dma_buf->pa));
		desc_on_ring->addr_low = cpu_to_le32(LO_DWORD(dma_buf->pa));
	}

	/* Debug desc and buffer */
	if (le16_to_cpu(desc_on_ring->opcode) !=
	    (NSE_AQ_OPC_CATEGORY_SWITCH << 8 | NSE_AQ_OPC_GET_COUNTER))
		nse_debug(hw, NSE_DBG_AQM_MSG,
			  "send aq-cmd: opcode(%X, category=%X, subcode=%X)",
			  le16_to_cpu(desc_on_ring->opcode),
			  desc_on_ring->opc_category, desc_on_ring->opc_subcode);

	nse_debug(hw, NSE_DBG_AQM_DESC, "AQM Send queue desc and buffer");
	nse_debug_aqm(hw, desc_on_ring, buf, buf_size);

	/* check again before actually write SQ TAIL */
	if (hw->high_reset_ongoing)
		return NSE_ERR_HIGH_RST_ON;

	sq->next_to_use++;
	if (sq->next_to_use == sq->count)
		sq->next_to_use = 0;
	wr32(hw, sq->tail, sq->next_to_use);

	if (!no_wait) {
		u32 times = 1;

		do {
			udelay(tick);
			if (nse_sq_done(desc_on_ring))
				break;

			/* detect every 16 times */
			if (!(times & 0xF)) {
				if (hw->high_reset_ongoing)
					return NSE_ERR_HIGH_RST_ON;
				if (!nse_check_sq_alive(hw, sq))
					return NSE_ERR_AQ_EMPTY;
			}
			times++;
		} while (times < timeout);
	}

	/* if ready, copy the desc back to temp */
	if (nse_sq_done(desc_on_ring)) {
		rte_atomic_thread_fence(rte_memory_order_acquire);

		memcpy(desc, desc_on_ring, sizeof(*desc));
		if (buf) {
			/* get returned length to copy */
			u16 copy_size = le16_to_cpu(desc->datalen);

			if (copy_size > buf_size) {
				nse_debug(hw, NSE_DBG_AQM_ERR,
					  "[%s, %d]opcode=0x%04X, return len %d > than buf len %d",
					  __func__, __LINE__,
					  le16_to_cpu(desc->opcode),
					  copy_size, buf_size);
				status = NSE_ERR_AQ_ERROR;
			} else {
				memcpy(buf, dma_buf->va, copy_size);
			}
		}
		retval = NSE_AQ_FLAG_RC(le16_to_cpu(desc->flags));
		if (retval != NSE_AQ_RC_OK)
			nse_debug(hw, NSE_DBG_AQM_ERR,
				  "[%s, %d]opcode=0x%04X, completed write-back with RETVAL=0x%X",
				  __func__, __LINE__,
				  le16_to_cpu(desc->opcode), retval);
		cmd_completed = true;

		if (!status && retval != NSE_AQ_RC_OK)
			status = nse_aq_err_to_status(retval);

		aqm->sq_last_status = (int)retval;
	}

	nse_debug(hw, NSE_DBG_AQM_DESC, "ATQ: desc and buffer writeback:");
	nse_debug_aqm(hw, desc, buf, buf_size);

	/* update the error if time out occurred */
	if (!cmd_completed && !no_wait) {
		if (rd32(hw, aqm->rq.len) & NSE_REG_AQM_QLEN_CRIT ||
		    rd32(hw, aqm->sq.len) & NSE_REG_AQM_QLEN_CRIT) {
			nse_err(hw, "Critical FW error");
			status = NSE_ERR_AQ_FW_CRITICAL;
		} else {
			nse_err(hw,
				"Send queue write-back timeout: HEAD=%X, TAIL=%X",
				rd32(hw, sq->head), rd32(hw, sq->tail));
			status = NSE_ERR_AQ_TIMEOUT;
		}
	}

	return status;
}

/**
 * nse_aq_send_cmd - send Admin Queue command
 * @hw: pointer to the HW struct
 * @desc: descriptor describing the command
 * @buf: buffer to use for indirect commands (NULL for direct commands)
 * @buf_size: size of buffer for indirect commands (0 for direct commands)
 *
 * Helper function to send Admin Queue commands.
 */
int nse_aq_send_cmd(struct nse_hw *hw, struct nse_aq_desc *desc,
		    void *buf, u16 buf_size)
{
	u32 retry_times = 0, retry_interval_us = 0;
	struct nse_aqm *aq = &hw->adminq;
	bool need_retry = false;
	u32 idx = 0;
	int status;

	need_retry = nse_sq_cmd_is_need_retry(desc->opc_category,
					      desc->opc_subcode,
					      &retry_times,
					      &retry_interval_us);

	retry_times *= hw->devargs.timeout_scale;
	if (retry_times < NSE_SQ_CMD_RETRY_TIMES_MIN)
		retry_times = NSE_SQ_CMD_RETRY_TIMES_MIN;

	retry_interval_us *= hw->devargs.timeout_scale;
	if (retry_interval_us < NSE_SQ_CMD_RETRY_INTERVAL_US_MIN)
		retry_interval_us = NSE_SQ_CMD_RETRY_INTERVAL_US_MIN;

	nse_aq_sq_lock(aq);

	if (need_retry) {
		if (buf && (!aq->sq_retry_buf_cpy ||
			    buf_size > aq->sq_buf_size)) {
			/* cannot snapshot the buffer faithfully */
			need_retry = false;
		} else {
			memcpy(&aq->sq_retry_desc_cpy, desc, sizeof(*desc));
			if (buf)
				memcpy(aq->sq_retry_buf_cpy, buf, buf_size);
		}
	}

	do {
		status = nse_sq_send_cmd_nolock(hw, aq, desc, buf, buf_size);

		if (!(need_retry &&
		      !(status == NSE_SUCCESS ||
			status == NSE_ERR_HIGH_RST_ON) &&
		      (aq->sq_last_status == NSE_AQ_RC_EAGAIN ||
		       aq->sq_last_status == NSE_AQ_RC_EBUSY)))
			break;

		memcpy(desc, &aq->sq_retry_desc_cpy, sizeof(*desc));
		if (buf)
			memcpy(buf, aq->sq_retry_buf_cpy, buf_size);

		nse_debug(hw, NSE_DBG_AQM_MSG,
			  "Retry %d time to send adminq cmd(0x%x, 0x%x)",
			  idx + 1, desc->opc_category, desc->opc_subcode);

		udelay(retry_interval_us);
	} while (++idx < retry_times);

	nse_aq_sq_unlock(aq);

	if (status)
		nse_debug(hw, NSE_DBG_AQM_ERR,
			  "[%s]FAIL: opcode=0x%04X, status=%d, sq_last_status=%d",
			  __func__, le16_to_cpu(desc->opcode), status,
			  aq->sq_last_status);
	return status;
}

/**
 * nse_aq_xchg_sw_fw_ver
 * @hw: pointer to the HW struct
 *
 * Send cmd: nse_aqc_opc_xchg_sw_fw_ver to FW.
 * and save FW version in response into hw->fw_ver.
 */
static int nse_aq_xchg_sw_fw_ver(struct nse_hw *hw)
{
	struct nse_aqc_xchg_sw_fw_ver sw_fw_ver;
	struct nse_aq_desc desc;
	int status;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_BASIC,
			      NSE_AQ_OPC_XCHG_SW_FW_VER);

	memset(&sw_fw_ver, 0, sizeof(sw_fw_ver));
	sw_fw_ver.sw_ver.major_ver	= DRV_VERSION_MAJOR;
	sw_fw_ver.sw_ver.minor_ver	= DRV_VERSION_MINOR;
	sw_fw_ver.sw_ver.mini_ver	= DRV_VERSION_MINI;
	sw_fw_ver.sw_ver.patch_ver	= DRV_VERSION_PATCH;
	sw_fw_ver.sw_ver.build_ver	= DRV_VERSION_BUILD;
	sw_fw_ver.sw_ver.sw_drv_type = cpu_to_le32(NSE_SW_DRV_TYPE_DPDK);

	status = nse_aq_send_cmd(hw, &desc, &sw_fw_ver, sizeof(sw_fw_ver));

	if (!status) {
		hw->refused_by_fw = !!sw_fw_ver.refused_by_fw;
		if (hw->refused_by_fw) {
			status = NSE_ERR_FW_API_VER;
			nse_err(hw, "FW refuse");
		} else {
			memcpy(&hw->fw_ver, &sw_fw_ver.fw_ver, sizeof(hw->fw_ver));
		}
	}

	return status;
}

static int nse_setup_adminq_ring(struct nse_hw *hw)
{
	struct nse_aqm *aq = &hw->adminq;
	int status;

	/* allocate the send queue */
	status = nse_init_sq(hw, aq);
	if (status) {
		nse_err(hw, "FAIL to init send queue");
		return status;
	}

	/* allocate the receive queue */
	status = nse_init_rq(hw, aq);
	if (status) {
		nse_err(hw, "FAIL to init receive queue");
		goto free_sq;
	}

	return NSE_SUCCESS;

free_sq:
	nse_shutdown_sq(hw, aq, 0);
	return status;
}

static void
nse_init_adminq_param(struct nse_aqm *aq)
{
	/* fields for adminq */
	aq->num_rq_entries = NSE_ADMINQ_RQ_LEN;
	aq->num_sq_entries = NSE_ADMINQ_SQ_LEN;
	aq->rq_buf_size = NSE_AQ_MAX_BUF_LEN;
	aq->sq_buf_size = NSE_AQ_MAX_BUF_LEN;
}

static void nse_init_adminq_regs(struct nse_aqm *aq)
{
	aq->sq.head = NSE_REG_PMBX_ATQH;
	aq->sq.tail = NSE_REG_PMBX_ATQT;
	aq->sq.len = NSE_REG_PMBX_ATQLEN;
	aq->sq.bah = NSE_REG_PMBX_ATQBAH;
	aq->sq.bal = NSE_REG_PMBX_ATQBAL;
	aq->rq.head = NSE_REG_PMBX_ARQH;
	aq->rq.tail = NSE_REG_PMBX_ARQT;
	aq->rq.len = NSE_REG_PMBX_ARQLEN;
	aq->rq.bah = NSE_REG_PMBX_ARQBAH;
	aq->rq.bal = NSE_REG_PMBX_ARQBAL;
}

/**
 * nse_adminq_write_context() - Write Adminq context.
 * @hw: pointer to the hardware structure
 * @msix_idx: irq vector which adminq is bound to.
 * @cause_en: enable adminq as irq cause to irq vector.
 */
static void
nse_adminq_write_context(struct nse_hw *hw, u32 msix_idx, bool cause_en)
{
	u32 reg = 0;

	reg = NSE_REG_PMBX_CTL_MSIX_IDX(msix_idx);
	if (cause_en)
		reg |= NSE_REG_PMBX_CTL_CAUSE_EN;
	/*
	 * We keep all other fields in PMBX_CTL as 0.
	 */
	wr32(hw, NSE_REG_PMBX_CTL, reg);
}

static int nse_setup_adminq(struct nse_hw *hw)
{
	u32 delay = nse_time_scale(hw, NSE_AQM_ADMIN_INIT_MSEC_BASE);
	u32 retry = 0;
	int status;

	nse_adminq_write_context(hw, 0, false);

	do {
		status = nse_setup_adminq_ring(hw);
		if (status) {
			nse_err(hw, "FAIL to init adminq ring");
			return status;
		}

		status = nse_aq_xchg_sw_fw_ver(hw);
		if (status != NSE_ERR_AQ_FW_CRITICAL)
			break;

		nse_shutdown_adminq(hw, false);
		mdelay(delay);
	} while (retry++ < NSE_AQM_ADMIN_INIT_TIMEOUT);

	return status;
}

int nse_init_adminq(struct nse_hw *hw)
{
	struct nse_aqm *aq = &hw->adminq;

	aq->type = NSE_AQM_ADMIN;

	nse_init_aqm_locks(aq);
	nse_init_adminq_param(aq);
	nse_init_adminq_regs(aq);

	return nse_setup_adminq(hw);
}
