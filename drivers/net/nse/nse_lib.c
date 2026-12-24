/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <ethdev_driver.h>
#include <rte_tailq.h>

#include "nse_type.h"
#include "nse_ethdev.h"
#include "nse_switch.h"
#include "nse_sched.h"
#include "nse_fltr.h"
#include "nse_logs.h"
#include "nse_lib.h"
#include "nse_common.h"
#include "nse_hw_reg.h"
#include "nse_rxtx.h"
#include "nse_vsi_vlan.h"

const char *nse_vsi_type_str(enum nse_vsi_type vsi_type)
{
	switch (vsi_type) {
	case NSE_VSI_PF:
		return "NSE_VSI_PF";
	case NSE_VSI_VF:
		return "NSE_VSI_VF";
	case NSE_VSI_SWITCHDEV_CTRL:
		return "NSE_VSI_SWITCHDEV_CTRL";
	default:
		return "unknown";
	}
}

static int nse_nonvf_vsi_owner_id(enum nse_vsi_type type, u16 *res_owner_id)
{
	if (type == NSE_VSI_PF) /* only 1 PF VSI */
		*res_owner_id = NSE_RES_VSI_ID_PF;
	else if (type == NSE_VSI_SWITCHDEV_CTRL)
		*res_owner_id = NSE_RES_VSI_ID_SWITCHDEV_CTRL;
	else
		return -ENOTSUP;

	return 0;
}

int nse_init_vsi_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	nse_init_lock(&pf->vsi_tracker_mutex);

	pf->next_nonvf_vsi = 0;
	pf->nonvf_vsi_region_size = pf->vsi_space_size;

	pf->vsi_tracker = rte_zmalloc(NULL,
				      nse_struct_size(pf->vsi_tracker, list,
						      pf->vsi_space_size), 0);
	if (!pf->vsi_tracker)
		goto err;

	pf->vsi_tracker->num_entries = pf->vsi_space_size;
	pf->vsi_tracker->end = pf->vsi_space_size;

	pf->vsi = rte_zmalloc(NULL, pf->vsi_space_size * sizeof(*pf->vsi), 0);
	if (!pf->vsi)
		goto err;

	return 0;

err:
	nse_clear_vsi_scheme(pf);
	return -ENOMEM;
}

void nse_clear_vsi_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	if (pf->vsi_tracker) {
		rte_free(pf->vsi_tracker);
		pf->vsi_tracker = NULL;
	}

	if (pf->vsi) {
		rte_free(pf->vsi);
		pf->vsi = NULL;
	}
}

int nse_init_lanq_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	nse_init_lock(&pf->lan_rxq_tracker_mutex);
	nse_init_lock(&pf->lan_txq_tracker_mutex);
	nse_init_lock(&pf->lan_txcq_tracker_mutex);

	pf->lan_rxq_tracker = rte_zmalloc(NULL,
					  nse_struct_size(pf->lan_rxq_tracker,
							  list,
							  pf->lan_rxq_space_size),
					  0);
	pf->lan_txq_tracker = rte_zmalloc(NULL,
					  nse_struct_size(pf->lan_txq_tracker,
							  list,
							  pf->lan_txq_space_size),
					  0);

	if (!pf->lan_rxq_tracker || !pf->lan_txq_tracker)
		goto err;

	pf->lan_rxq_tracker->num_entries = pf->lan_rxq_space_size;
	pf->lan_rxq_tracker->end = pf->lan_rxq_space_size;
	pf->lan_txq_tracker->num_entries = pf->lan_txq_space_size;
	pf->lan_txq_tracker->end = pf->lan_txq_space_size;

	if (pf->lan_txcq_space_valid && pf->sw_conf.lan_tx_use_cq) {
		pf->lan_txcq_tracker = rte_zmalloc(NULL,
						   nse_struct_size(pf->lan_txcq_tracker,
								   list,
								   pf->lan_txcq_space_size),
						   0);
		if (!pf->lan_txcq_tracker)
			goto err;

		pf->lan_txcq_tracker->num_entries = pf->lan_txcq_space_size;
		pf->lan_txcq_tracker->end = pf->lan_txcq_space_size;
	}

	return 0;

err:
	nse_clear_lanq_scheme(pf);
	return -ENOMEM;
}

void nse_clear_lanq_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	if (pf->lan_rxq_tracker) {
		rte_free(pf->lan_rxq_tracker);
		pf->lan_rxq_tracker = NULL;
	}

	if (pf->lan_txq_tracker) {
		rte_free(pf->lan_txq_tracker);
		pf->lan_txq_tracker = NULL;
	}

	if (pf->lan_txcq_tracker) {
		rte_free(pf->lan_txcq_tracker);
		pf->lan_txcq_tracker = NULL;
	}
}

int nse_init_rss_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	nse_init_lock(&pf->rss_lut_tracker_mutex);

	pf->rss_lut_tracker = rte_zmalloc(NULL,
					  nse_struct_size(pf->rss_lut_tracker,
							  list,
							  pf->rss_lut_size),
					  0);
	if (!pf->rss_lut_tracker)
		return -ENOMEM;

	pf->rss_lut_tracker->num_entries = pf->rss_lut_size;
	pf->rss_lut_tracker->end = pf->rss_lut_size;

	return 0;
}

void nse_clear_rss_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	if (pf->rss_lut_tracker) {
		rte_free(pf->rss_lut_tracker);
		pf->rss_lut_tracker = NULL;
	}
}

int nse_init_interrupt_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	nse_init_lock(&pf->irq_tracker_self_region_mutex);

	pf->irq_tracker_self_region = rte_zmalloc(NULL,
			nse_struct_size(pf->irq_tracker_self_region, list,
					pf->irq_space_size), 0);
	if (!pf->irq_tracker_self_region)
		return -ENOMEM;

	pf->irq_tracker_self_region->num_entries = pf->irq_space_size;
	pf->irq_tracker_self_region->end = pf->irq_space_size;
	pf->irq_tracker_self_region_size = pf->irq_space_size;

	return 0;
}

void nse_clear_interrupt_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	if (pf->irq_tracker_self_region) {
		rte_free(pf->irq_tracker_self_region);
		pf->irq_tracker_self_region = NULL;
	}
}

/**
 * nse_search_res - Search the tracker for a block of resources
 * @res: pointer to the resource
 * @needed: size of the block needed
 * @id: identifier to track owner
 *
 * Returns the base item index of the block, or -ENOMEM for error
 */
static int nse_search_res(struct nse_res_tracker *res, u16 needed, u16 id)
{
	u16 start = 0, end = 0;

	if (needed > res->end)
		return -ENOMEM;

	id |= NSE_RES_VALID_BIT;

	do {
		/* skip already allocated entries */
		if (res->list[end++] & NSE_RES_VALID_BIT) {
			start = end;
			if ((start + needed) > res->end)
				break;
		}

		if (end == (start + needed)) {
			int i = start;

			/* there was enough, so assign it to the requestor */
			while (i != end)
				res->list[i++] = id;

			return start;
		}
	} while (end < res->end);

	return -ENOMEM;
}

/**
 * nse_get_res - get a block of resources
 * @res: pointer to the resource
 * @needed: size of the block needed
 * @id: identifier to track owner
 * @index: output base item index of the block, updated only on success
 *
 * Returns 0 on success, or a negative error code on failure
 */
int
nse_get_res(struct nse_res_tracker *res, u16 needed, u16 id, u16 *index)
{
	int ret;

	if (!res || !index)
		return -EINVAL;

	if (!needed || needed > res->num_entries || id >= NSE_RES_VALID_BIT) {
		PMD_INIT_LOG(ERR,
			     "param err: needed=%d, num_entries = %d id=0x%04x",
			     needed, res->num_entries, id);
		return -EINVAL;
	}

	ret = nse_search_res(res, needed, id);
	if (ret < 0)
		return ret;

	*index = ret;
	return 0;
}

/**
 * nse_free_res - free a block of resources
 * @res: pointer to the resource
 * @index: starting index previously provided by nse_get_res
 * @id: identifier to track owner
 */
void
nse_free_res(struct nse_res_tracker *res, u16 index, u16 id)
{
	int i;

	if (!res || index >= res->end)
		return;

	id |= NSE_RES_VALID_BIT;
	for (i = index; i < res->end && res->list[i] == id; i++)
		res->list[i] = 0;
}

static u16 nse_get_free_res_count(struct nse_res_tracker *res)
{
	u16 i, count = 0;

	for (i = 0; i < res->end; i++)
		if (!(res->list[i] & NSE_RES_VALID_BIT))
			count++;

	return count;
}

static u16 nse_get_free_res_count_max_contig(struct nse_res_tracker *res)
{
	u16 i, cur_count = 0, max_count = 0;

	for (i = 0; i < res->end; i++) {
		if (!(res->list[i] & NSE_RES_VALID_BIT)) {
			cur_count++;
		} else {
			if (cur_count > max_count)
				max_count = cur_count;

			cur_count = 0;
		}
	}

	/* for all valid case */
	if (cur_count > max_count)
		max_count = cur_count;

	return max_count;
}

static u16 nse_get_avail_rxq_count(struct nse_pf *pf)
{
	u16 ret;

	nse_acquire_lock(&pf->lan_rxq_tracker_mutex);
	ret = nse_get_free_res_count(pf->lan_rxq_tracker);
	nse_release_lock(&pf->lan_rxq_tracker_mutex);

	return ret;
}

static u16 nse_get_avail_rxq_count_max_contig(struct nse_pf *pf)
{
	u16 ret;

	nse_acquire_lock(&pf->lan_rxq_tracker_mutex);
	ret = nse_get_free_res_count_max_contig(pf->lan_rxq_tracker);
	nse_release_lock(&pf->lan_rxq_tracker_mutex);

	return ret;
}

static u16 nse_get_avail_txq_count(struct nse_pf *pf)
{
	u16 ret;

	nse_acquire_lock(&pf->lan_txq_tracker_mutex);
	ret = nse_get_free_res_count(pf->lan_txq_tracker);
	nse_release_lock(&pf->lan_txq_tracker_mutex);

	return ret;
}

static u16 nse_get_avail_txq_count_max_contig(struct nse_pf *pf)
{
	u16 ret;

	nse_acquire_lock(&pf->lan_txq_tracker_mutex);
	ret = nse_get_free_res_count_max_contig(pf->lan_txq_tracker);
	nse_release_lock(&pf->lan_txq_tracker_mutex);

	return ret;
}

static u16 nse_get_avail_txcq_count(struct nse_pf *pf)
{
	u16 ret;

	if (!pf->sw_conf.lan_tx_use_cq)
		return 0;

	nse_acquire_lock(&pf->lan_txcq_tracker_mutex);
	ret = nse_get_free_res_count(pf->lan_txcq_tracker);
	nse_release_lock(&pf->lan_txcq_tracker_mutex);

	return ret;
}

static u16 nse_get_avail_txcq_count_max_contig(struct nse_pf *pf)
{
	u16 ret;

	if (!pf->sw_conf.lan_tx_use_cq)
		return 0;

	nse_acquire_lock(&pf->lan_txcq_tracker_mutex);
	ret = nse_get_free_res_count_max_contig(pf->lan_txcq_tracker);
	nse_release_lock(&pf->lan_txcq_tracker_mutex);

	return ret;
}

static u16 nse_get_avail_irq_self_region_count(struct nse_pf *pf)
{
	u16 ret;

	nse_acquire_lock(&pf->irq_tracker_self_region_mutex);
	ret = nse_get_free_res_count(pf->irq_tracker_self_region);
	nse_release_lock(&pf->irq_tracker_self_region_mutex);

	return ret;
}

static u16 nse_get_avail_irq_self_region_max_contig(struct nse_pf *pf)
{
	u16 ret;

	nse_acquire_lock(&pf->irq_tracker_self_region_mutex);
	ret = nse_get_free_res_count_max_contig(pf->irq_tracker_self_region);
	nse_release_lock(&pf->irq_tracker_self_region_mutex);

	return ret;
}

static int nse_vsi_determine_lanq_irq_space_pf(struct nse_vsi *vsi)
{
	u16 val16, avail, need_reserve = 0;
	struct nse_pf *pf = vsi->pf;
	struct nse_hw *hw = vsi->hw;

	val16 = nse_get_avail_irq_self_region_count(pf);
	if (val16 <= need_reserve) {
		nse_err(hw,
			"Cannot determine PF-main-VSI IRQ space, avail=%d <= %d",
			val16, need_reserve);
		return -ENOSPC;
	}
	val16 -= need_reserve;

	avail = nse_get_avail_irq_self_region_max_contig(pf);
	if (val16 > avail)
		val16 = avail;
	vsi->num_q_vectors = val16;

	val16 = nse_get_avail_rxq_count(pf);
	if (val16 <= need_reserve) {
		nse_err(hw,
			"Cannot determine PF-main-VSI RXQ space, avail=%d <= %d",
			val16, need_reserve);
		return -ENOSPC;
	}
	val16 -= need_reserve;

	avail = nse_get_avail_rxq_count_max_contig(pf);
	if (val16 > avail)
		val16 = avail;
	vsi->alloc_rxq = val16;

	val16 = nse_get_avail_txq_count(pf);
	if (val16 <= need_reserve) {
		nse_err(hw,
			"Cannot determine PF-main-VSI TXQ space, avail=%d <= %d",
			val16, need_reserve);
		return -ENOSPC;
	}
	val16 -= need_reserve;

	avail = nse_get_avail_txq_count_max_contig(pf);
	if (val16 > avail)
		val16 = avail;
	vsi->alloc_txq = val16;

	/* get the least out of 3 ... */
	vsi->alloc_txq = min(vsi->alloc_txq, NSE_MAIN_VSI_MAX_QPS);
	vsi->alloc_txq = min(vsi->alloc_txq, vsi->num_q_vectors);
	vsi->alloc_txq = min(vsi->alloc_txq, vsi->alloc_rxq);

	if (vsi->sw_conf.lan_tx_use_cq) {
		val16 = nse_get_avail_txcq_count(pf);
		if (val16 <= need_reserve) {
			nse_err(hw,
				"Cannot determine PF-main-VSI TXCQ space, avail=%d <= %d",
				val16, need_reserve);
			return -ENOSPC;
		}
		val16 -= need_reserve;

		avail = nse_get_avail_txcq_count_max_contig(pf);
		if (val16 > avail)
			val16 = avail;
		vsi->alloc_txcq = val16;

		/* get the least --- also consider TXCQ */
		vsi->alloc_txq = min(vsi->alloc_txq, vsi->alloc_txcq);
		vsi->alloc_txcq = vsi->alloc_txq;
	}

	vsi->alloc_rxq = vsi->alloc_txq;
	vsi->num_q_vectors = vsi->alloc_txq;

	nse_debug(hw, NSE_DBG_LAN,
		  "[%s]PF-main-VSI, num_q_vectors=%d, alloc_rxq=%d, alloc_txq=%d, alloc_txcq=%d",
		  __func__, vsi->num_q_vectors, vsi->alloc_rxq, vsi->alloc_txq, vsi->alloc_txcq);

	if (!vsi->num_q_vectors || !vsi->alloc_rxq || !vsi->alloc_txq) {
		nse_err(hw,
			"[%s]BAD: one zero in PF-main-VSI, num_q_vectors=%d, alloc rxq=%d, txq=%d",
			__func__, vsi->num_q_vectors, vsi->alloc_rxq, vsi->alloc_txq);
		return -ENOSPC;
	}

	return 0;
}

static int nse_vsi_determine_lanq_irq_space(struct nse_vsi *vsi)
{
	enum nse_vsi_type vsi_type = vsi->type;
	struct nse_hw *hw = vsi->hw;

	if (vsi_type == NSE_VSI_PF)
		return nse_vsi_determine_lanq_irq_space_pf(vsi);

	if (vsi_type == NSE_VSI_SWITCHDEV_CTRL) {
		vsi->alloc_rxq = 1;
		vsi->alloc_txq = 1;
		vsi->alloc_txcq = 1;
		vsi->num_q_vectors = 1;
	} else {
		nse_err(hw, "[%s]BAD: Unknown VSI type %d", __func__, vsi_type);
		return -EINVAL;
	}

	return 0;
}

static int nse_vsi_accquire_lanq_irq_space(struct nse_vsi *vsi)
{
	u16 rxq_owner_id = 0, txq_owner_id = 0, txcq_owner_id = 0, irq_owner_id = 0;
	struct nse_pf *pf = vsi->pf;
	struct nse_hw *hw = vsi->hw;
	int ret = 0;

	/* for nonVF VSI */
	nse_acquire_lock(&pf->lan_rxq_tracker_mutex);
	nse_acquire_lock(&pf->lan_txq_tracker_mutex);
	nse_acquire_lock(&pf->lan_txcq_tracker_mutex);
	nse_acquire_lock(&pf->irq_tracker_self_region_mutex);

	if (vsi->type == NSE_VSI_PF) {
		rxq_owner_id = NSE_RES_LAN_RXQ_ID_PF;
		txq_owner_id = NSE_RES_LAN_TXQ_ID_PF;
		txcq_owner_id = NSE_RES_LAN_TXCQ_ID_NONVF_VSI_BASE + vsi->idx;
	} else if (vsi->type == NSE_VSI_SWITCHDEV_CTRL) {
		rxq_owner_id = NSE_RES_LAN_RXQ_ID_SWITCHDEV_CTRL;
		txq_owner_id = NSE_RES_LAN_TXQ_ID_SWITCHDEV_CTRL;
		txcq_owner_id = NSE_RES_LAN_TXCQ_ID_NONVF_VSI_BASE + vsi->idx;
	} else {
		nse_err(hw, "[%s] FAIL to get res: unsupported vsi->type = %d",
			__func__, vsi->type);
		ret = -ENOTSUP;
		goto unlock;
	}

	ret = nse_get_res(pf->lan_rxq_tracker, vsi->alloc_rxq, rxq_owner_id,
			  &vsi->vsi_rxq_space_start);
	if (ret) {
		nse_err(hw,
			"[%s] FAIL: acquire VSI-RXQ-space, alloc_rxq=%d, avail=%d",
			__func__, vsi->alloc_rxq,
			nse_get_free_res_count_max_contig(pf->lan_rxq_tracker));
		goto fail;
	}

	ret = nse_get_res(pf->lan_txq_tracker, vsi->alloc_txq, txq_owner_id,
			  &vsi->vsi_txq_space_start);
	if (ret) {
		nse_err(hw,
			"[%s] FAIL: acquire VSI-TXQ-space, alloc_txq=%d, avail=%d",
			__func__, vsi->alloc_txq,
			nse_get_free_res_count_max_contig(pf->lan_txq_tracker));
		goto fail;
	}

	if (vsi->sw_conf.lan_tx_use_cq) {
		ret = nse_get_res(pf->lan_txcq_tracker, vsi->alloc_txcq, txcq_owner_id,
				  &vsi->vsi_txcq_space_start);
		if (ret) {
			nse_err(hw,
				"[%s] FAIL: acquire VSI-TXCQ-space, alloc_txq=%d, avail=%d",
				__func__, vsi->alloc_txcq,
				nse_get_free_res_count_max_contig(pf->lan_txcq_tracker));
			goto fail;
		}
	}

	irq_owner_id = NSE_RES_IRQ_ID_NONVF_VSI_BASE + vsi->idx;
	ret = nse_get_res(pf->irq_tracker_self_region, vsi->num_q_vectors, irq_owner_id,
			  &vsi->base_vector);
	if (ret) {
		nse_err(hw,
			"[%s] FAIL: acquire VSI-IRQ-space, num_q_vectors=%d, avail=%d",
			__func__, vsi->num_q_vectors,
			nse_get_free_res_count_max_contig(pf->irq_tracker_self_region));
		goto fail;
	}

	goto unlock;

fail:
	if (vsi->vsi_rxq_space_start != NSE_INVAL_Q_ID)
		nse_free_res(pf->lan_rxq_tracker, vsi->vsi_rxq_space_start, rxq_owner_id);

	if (vsi->vsi_txq_space_start != NSE_INVAL_Q_ID)
		nse_free_res(pf->lan_txq_tracker, vsi->vsi_txq_space_start, txq_owner_id);

	if (vsi->sw_conf.lan_tx_use_cq && vsi->vsi_txcq_space_start != NSE_INVAL_Q_ID)
		nse_free_res(pf->lan_txcq_tracker, vsi->vsi_txcq_space_start, txcq_owner_id);

	if (vsi->base_vector != NSE_INVAL_IRQ_ID)
		nse_free_res(pf->irq_tracker_self_region, vsi->base_vector, irq_owner_id);

	vsi->vsi_rxq_space_start = NSE_INVAL_Q_ID;
	vsi->vsi_txq_space_start = NSE_INVAL_Q_ID;
	vsi->vsi_txcq_space_start = NSE_INVAL_Q_ID;
	vsi->base_vector = NSE_INVAL_IRQ_ID;

unlock:
	nse_release_lock(&pf->irq_tracker_self_region_mutex);
	nse_release_lock(&pf->lan_txcq_tracker_mutex);
	nse_release_lock(&pf->lan_txq_tracker_mutex);
	nse_release_lock(&pf->lan_rxq_tracker_mutex);

	return ret;
}

static void nse_vsi_release_lanq_irq_space(struct nse_vsi *vsi)
{
	u16 rxq_owner_id = 0, txq_owner_id = 0, txcq_owner_id = 0, irq_owner_id = 0;
	struct nse_pf *pf = vsi->pf;

	/* the whole VF-rxq/txq region would be put as a whole, not per-VF */
	if (vsi->type == NSE_VSI_VF)
		return;

	/* the following logic only handle nonVF VSI */
	if (vsi->type == NSE_VSI_PF) {
		rxq_owner_id = NSE_RES_LAN_RXQ_ID_PF;
		txq_owner_id = NSE_RES_LAN_TXQ_ID_PF;
		txcq_owner_id = NSE_RES_LAN_TXCQ_ID_NONVF_VSI_BASE + vsi->idx;
	} else if (vsi->type == NSE_VSI_SWITCHDEV_CTRL) {
		rxq_owner_id = NSE_RES_LAN_RXQ_ID_SWITCHDEV_CTRL;
		txq_owner_id = NSE_RES_LAN_TXQ_ID_SWITCHDEV_CTRL;
		txcq_owner_id = NSE_RES_LAN_TXCQ_ID_NONVF_VSI_BASE + vsi->idx;
	} else {
		return;
	}

	irq_owner_id = NSE_RES_IRQ_ID_NONVF_VSI_BASE + vsi->idx;

	nse_acquire_lock(&pf->lan_rxq_tracker_mutex);
	nse_acquire_lock(&pf->lan_txq_tracker_mutex);
	nse_acquire_lock(&pf->lan_txcq_tracker_mutex);
	nse_acquire_lock(&pf->irq_tracker_self_region_mutex);

	if (vsi->vsi_rxq_space_start != NSE_INVAL_Q_ID)
		nse_free_res(pf->lan_rxq_tracker, vsi->vsi_rxq_space_start, rxq_owner_id);

	if (vsi->vsi_txq_space_start != NSE_INVAL_Q_ID)
		nse_free_res(pf->lan_txq_tracker, vsi->vsi_txq_space_start, txq_owner_id);

	if (vsi->sw_conf.lan_tx_use_cq && vsi->vsi_txcq_space_start != NSE_INVAL_Q_ID)
		nse_free_res(pf->lan_txcq_tracker, vsi->vsi_txcq_space_start, txcq_owner_id);

	if (vsi->base_vector != NSE_INVAL_IRQ_ID)
		nse_free_res(pf->irq_tracker_self_region, vsi->base_vector, irq_owner_id);

	vsi->vsi_rxq_space_start = NSE_INVAL_Q_ID;
	vsi->vsi_txq_space_start = NSE_INVAL_Q_ID;
	vsi->vsi_txcq_space_start = NSE_INVAL_Q_ID;
	vsi->base_vector = NSE_INVAL_IRQ_ID;

	nse_release_lock(&pf->irq_tracker_self_region_mutex);
	nse_release_lock(&pf->lan_txcq_tracker_mutex);
	nse_release_lock(&pf->lan_txq_tracker_mutex);
	nse_release_lock(&pf->lan_rxq_tracker_mutex);
}

static void nse_vsi_free_arrays(struct nse_vsi *vsi)
{
	if (vsi->rxq_vec_map)
		rte_free(vsi->rxq_vec_map);
	if (vsi->txq_vec_map)
		rte_free(vsi->txq_vec_map);
	if (vsi->txcq_vec_map)
		rte_free(vsi->txcq_vec_map);
	if (vsi->rx_rings)
		rte_free(vsi->rx_rings);
	if (vsi->tx_rings)
		rte_free(vsi->tx_rings);
	if (vsi->txcq_rings)
		rte_free(vsi->txcq_rings);

	vsi->rxq_vec_map = NULL;
	vsi->txq_vec_map = NULL;
	vsi->txcq_vec_map = NULL;

	vsi->rx_rings = NULL;
	vsi->tx_rings = NULL;
	vsi->txcq_rings = NULL;
}

static int nse_vsi_alloc_arrays(struct nse_vsi *vsi)
{
	vsi->rxq_vec_map = rte_calloc(NULL, vsi->alloc_rxq, sizeof(u16), 0);
	vsi->txq_vec_map = rte_calloc(NULL, vsi->alloc_txq, sizeof(u16), 0);
	if (!vsi->rxq_vec_map || !vsi->txq_vec_map)
		goto mem_fail;

	if (vsi->sw_conf.lan_tx_use_cq) {
		vsi->txcq_vec_map = rte_calloc(NULL, vsi->alloc_txcq,
					       sizeof(u16), 0);
		if (!vsi->txcq_vec_map)
			goto mem_fail;
	}

	/* allocate memory for both Tx and Rx ring pointers */
	vsi->tx_rings = rte_calloc(NULL, vsi->alloc_txq,
				   sizeof(*vsi->tx_rings), 0);
	if (!vsi->tx_rings)
		goto mem_fail;

	vsi->rx_rings = rte_calloc(NULL, vsi->alloc_rxq,
				   sizeof(*vsi->rx_rings), 0);
	if (!vsi->rx_rings)
		goto mem_fail;

	if (vsi->sw_conf.lan_tx_use_cq) {
		vsi->txcq_rings = rte_calloc(NULL, vsi->alloc_txcq,
					     sizeof(*vsi->txcq_rings), 0);
		if (!vsi->txcq_rings)
			goto mem_fail;
	}

	return 0;

mem_fail:
	nse_vsi_free_arrays(vsi);
	return -ENOMEM;
}

static int nse_get_free_slot(void *array, int size)
{
	int **tmp_array = (int **)array;
	int i = 0, next;

	while ((i < size) && (tmp_array[i]))
		i++;
	if (i == size)
		next = NSE_NO_VSI;
	else
		next = i;

	return next;
}

static void
nse_init_main_vsi_filter_list(struct nse_vsi *vsi)
{
	TAILQ_INIT(&vsi->main_vsi_mac_list);
	TAILQ_INIT(&vsi->main_vsi_vlan_list);
	vsi->main_vsi_mac_num = 0;
	vsi->main_vsi_vlan_num = 0;
}

static void
nse_remove_main_vsi_filter_list(struct nse_vsi *vsi)
{
	struct nse_vlan_filter *v_f;
	struct nse_mac_filter *m_f;
	void *temp;

	if (vsi->type != NSE_VSI_PF)
		return;

	RTE_TAILQ_FOREACH_SAFE(m_f, &vsi->main_vsi_mac_list, next, temp) {
		/* Remove the mac addr from mac list */
		TAILQ_REMOVE(&vsi->main_vsi_mac_list, m_f, next);
		rte_free(m_f);
	}

	vsi->main_vsi_mac_num = 0;

	RTE_TAILQ_FOREACH_SAFE(v_f, &vsi->main_vsi_vlan_list, next, temp) {
		/* Remove the vlan id from vlan list */
		TAILQ_REMOVE(&vsi->main_vsi_vlan_list, v_f, next);
		rte_free(v_f);
	}

	vsi->main_vsi_vlan_num = 0;
}

static int nse_vsi_clear(struct nse_vsi *vsi)
{
	struct nse_pf *pf;
	struct nse_hw *hw;

	if (!vsi)
		return 0;

	if (!vsi->pf || !vsi->hw)
		return -EINVAL;

	pf = vsi->pf;
	hw = vsi->hw;

	if (!pf->vsi[vsi->idx] || pf->vsi[vsi->idx] != vsi) {
		nse_debug(hw, NSE_DBG_SW,
			  "[%s] vsi does not exist at pf->vsi[%d]",
			  __func__, vsi->idx);
		return -EINVAL;
	}

	nse_acquire_lock(&pf->vsi_tracker_mutex);

	/* updates the PF for this cleared VSI */

	pf->vsi[vsi->idx] = NULL;
	if (pf->main_vsi == vsi)
		pf->main_vsi = NULL;
	if (vsi->type != NSE_VSI_VF) {
		pf->next_nonvf_vsi = vsi->idx;
		if (vsi->vsi_rel_num != NSE_VSI_INVAL_ID)
			nse_free_res(pf->vsi_tracker, vsi->vsi_rel_num,
				     vsi->nonvf_vsi_res_owner_id);
	}

	nse_release_lock(&pf->vsi_tracker_mutex);

	nse_vsi_free_arrays(vsi);
	rte_free(vsi);

	return 0;
}

static struct nse_vsi *
nse_vsi_alloc(struct nse_pf *pf, enum nse_vsi_type vsi_type)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	struct nse_vsi *vsi = NULL;
	int ret;

	nse_acquire_lock(&pf->vsi_tracker_mutex);

	/* Not implemented yet */
	if (vsi_type == NSE_VSI_VF)
		goto unlock;

	if (pf->next_nonvf_vsi == NSE_NO_VSI) {
		nse_err(hw, "[%s] BAD: out of VSI slots!", __func__);
		goto unlock;
	}

	vsi = rte_zmalloc(NULL, sizeof(struct nse_vsi), 0);
	if (!vsi) {
		nse_err(hw, "[%s] FAIL to alloc mem!", __func__);
		goto unlock;
	}

	vsi->type = vsi_type;
	vsi->adapter = pf->adapter;
	vsi->pf = pf;
	vsi->hw = hw;

	/* set fixed right after vsi allocated */
	vsi->sw_conf.lan_tx_use_cq = pf->sw_conf.lan_tx_use_cq;

	vsi->vlan_anti_spoof_on = 0;
	vsi->vlan_filter_on = 1;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_TDM_ONLY_HANDLE_L2TAG1))
		vsi->vlan_tx_flag = NSE_VLAN_TX_FLAG_TAG_LOC_L2TAG1;
	else
		vsi->vlan_tx_flag = NSE_VLAN_TX_FLAG_TAG_LOC_L2TAG2;

	nse_init_main_vsi_filter_list(vsi);

	/* SW allocate VSI from vsi_tracker. */
	vsi->vsi_rel_num = NSE_VSI_INVAL_ID;
	vsi->vsi_abs_num = NSE_VSI_INVAL_ID;

	/* here we peek pf->next_nonvf_vsi, cauz we are sure gonna use it */
	if (nse_nonvf_vsi_owner_id(vsi_type, &vsi->nonvf_vsi_res_owner_id)) {
		nse_err(hw, "[%s] FAIL: nonvf_vsi_owner_id()", __func__);
		goto err;
	}

	ret = nse_get_res(pf->vsi_tracker, 1, vsi->nonvf_vsi_res_owner_id,
			  &vsi->vsi_rel_num);
	if (ret) {
		nse_err(hw, "[%s] FAIL: get_res(vsi_tracker)", __func__);
		goto err;
	}

	vsi->vsi_abs_num = pf->vsi_space_start + vsi->vsi_rel_num;

	if (vsi->type == NSE_VSI_SWITCHDEV_CTRL)
		vsi->rxdid = NSE_RXDID_FLEX_SWITCHDEV;
	else
		vsi->rxdid = NSE_RXDID_FLEX_NIC;

	/* later we will set in nse_vsi_accquire_lanq_irq_space() */
	vsi->vsi_rxq_space_start = NSE_INVAL_Q_ID;
	vsi->vsi_txq_space_start = NSE_INVAL_Q_ID;
	vsi->vsi_txcq_space_start = NSE_INVAL_Q_ID;
	vsi->base_vector = NSE_INVAL_IRQ_ID;

	ret = nse_vsi_determine_lanq_irq_space(vsi);
	if (ret)
		goto err;

	ret = nse_vsi_alloc_arrays(vsi);
	if (ret) {
		nse_err(hw, "[%s] FAIL: vsi_alloc_arrays()", __func__);
		goto err;
	}

	/* fill slot and make note of the index */
	vsi->idx = pf->next_nonvf_vsi;
	pf->vsi[vsi->idx] = vsi;

	/* prepare pf->next_vsi for next use */
	pf->next_nonvf_vsi = nse_get_free_slot(pf->vsi,
					       pf->nonvf_vsi_region_size);

	goto unlock;

err:
	if (vsi && vsi->vsi_rel_num != NSE_VSI_INVAL_ID)
		nse_free_res(pf->vsi_tracker, vsi->vsi_rel_num,
			     vsi->nonvf_vsi_res_owner_id);

	if (vsi) {
		rte_free(vsi);
		vsi = NULL;
	}

unlock:
	nse_release_lock(&pf->vsi_tracker_mutex);
	return vsi;
}

/**
 * nse_simple_log2 - floor(log2(v))
 * @v: input value
 *
 * Locate the highest set bit by narrowing the search to 8, 4, 2
 * and finally 1 bit, accumulating the corresponding shifts.
 *
 * Return floor(log2(v)), or 0 if v is 0.
 */
static u16 nse_simple_log2(u16 v)
{
	u16 shift, r;

	r = (v > 0xFF) << 3;
	v >>= r;

	shift = (v > 0xF) << 2;
	v >>= shift;
	r |= shift;

	shift = (v > 0x3) << 1;
	v >>= shift;
	r |= shift;

	r |= (v >> 1);

	return r;
}

static int nse_vsi_rss_init(struct nse_vsi *vsi)
{
	struct nse_pf *pf = vsi->pf;
	struct nse_hw *hw = vsi->hw;
	int ret = 0;

	if (!vsi->alloc_rxq)
		return -EINVAL;

	vsi->rss_key_size = NSE_RSS_KEY_SIZE;
	vsi->rss_lut_size = vsi->alloc_rxq * NSE_RXQ_RSS_LUT_SCALE;
	vsi->rss_lut_size_log2 = nse_simple_log2(vsi->rss_lut_size);
	vsi->rss_lut_size_aligned = 1 << vsi->rss_lut_size_log2;

	vsi->rss_ctl_user_req_alg = NSE_VSI_RSS_CTL_ALG_IPV4_TCP |
				    NSE_VSI_RSS_CTL_ALG_IPV4 |
				    NSE_VSI_RSS_CTL_ALG_IPV6 |
				    NSE_VSI_RSS_CTL_ALG_IPV6_TCP;

	nse_acquire_lock(&pf->rss_lut_tracker_mutex);

	vsi->rss_key = rte_zmalloc(NULL, NSE_RSS_KEY_SIZE, 0);
	vsi->rss_lut = rte_zmalloc(NULL, sizeof(u16) * vsi->rss_lut_size_aligned, 0);

	if (!vsi->rss_key || !vsi->rss_lut) {
		nse_err(hw, "[%s] FAIL: alloc rss_key or rss_lut", __func__);
		ret = -ENOMEM;
		goto fail;
	}

	/* here use vsi->idx as ID, since it is unique inside [0, 255]*/
	ret = nse_get_res(pf->rss_lut_tracker, vsi->rss_lut_size,
			  vsi->idx, &vsi->rss_lut_start);
	if (ret) {
		nse_err(hw, "[%s] FAIL: get_res(rss_lut_size=%d)",
			__func__, vsi->rss_lut_size);
		goto fail;
	}

	goto unlock;

fail:
	if (vsi->rss_key)
		rte_free(vsi->rss_key);
	if (vsi->rss_lut)
		rte_free(vsi->rss_lut);

	vsi->rss_key = NULL;
	vsi->rss_lut = NULL;
	vsi->rss_lut_size = 0;

unlock:
	nse_release_lock(&pf->rss_lut_tracker_mutex);
	return ret;
}

static void nse_vsi_rss_deinit(struct nse_vsi *vsi)
{
	struct nse_pf *pf = vsi->pf;

	/* not init yet */
	if (!vsi->rss_lut_size)
		return;

	nse_acquire_lock(&pf->rss_lut_tracker_mutex);
	nse_free_res(pf->rss_lut_tracker, vsi->rss_lut_start, vsi->idx);
	nse_release_lock(&pf->rss_lut_tracker_mutex);

	if (vsi->rss_key)
		rte_free(vsi->rss_key);
	if (vsi->rss_lut)
		rte_free(vsi->rss_lut);

	vsi->rss_key = NULL;
	vsi->rss_lut = NULL;
	vsi->rss_lut_size = 0;
}

static int nse_aq_rss_set_ctl(struct nse_vsi *vsi, u32 rssctl)
{
	struct nse_aqc_rss_get_set_ctl cmd_buf = { 0 };
	struct nse_hw *hw = vsi->hw;
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_RCF,
			      NSE_AQ_OPC_RSS_SET_CTL);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_buf.hdr, vsi->vsi_abs_num);

	cmd_buf.ctl = cpu_to_le32(rssctl);

	return nse_aq_send_cmd(hw, &desc, &cmd_buf, sizeof(cmd_buf));
}

static int nse_aq_rss_set_key(struct nse_vsi *vsi, u8 *key)
{
	struct nse_aqc_rss_get_set_key cmd_buf = { 0 };
	struct nse_hw *hw = vsi->hw;
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_RCF,
			      NSE_AQ_OPC_RSS_SET_KEY);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_buf.hdr, vsi->vsi_abs_num);

	memcpy(cmd_buf.key, key, NSE_RSS_KEY_SIZE);

	return nse_aq_send_cmd(hw, &desc, &cmd_buf, sizeof(cmd_buf));
}

static int nse_aq_rss_get_key(struct nse_vsi *vsi, u8 *key)
{
	struct nse_aqc_rss_get_set_key *cmd_buf;
	struct nse_hw *hw = vsi->hw;
	struct nse_aq_desc desc;
	int status;

	cmd_buf = rte_zmalloc(NULL, sizeof(*cmd_buf), 0);
	if (!cmd_buf)
		return NSE_ERR_NOMEM;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_RCF,
			      NSE_AQ_OPC_RSS_GET_KEY);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_buf->hdr, vsi->vsi_abs_num);

	status = nse_aq_send_cmd(hw, &desc, cmd_buf, sizeof(*cmd_buf));
	if (!status)
		memcpy(key, cmd_buf->key, NSE_RSS_KEY_SIZE);

	rte_free(cmd_buf);
	return status;
}

static int nse_aq_rss_get_lut(struct nse_vsi *vsi, u16 lut_start,
			      u16 lut_size, u16 *lut_data)
{
	struct nse_aqc_rss_get_set_lut *buf;
	struct nse_hw *hw = vsi->hw;
	struct nse_aq_desc desc;
	size_t buf_size;
	int status;
	u16 i;

	buf_size = sizeof(*buf) + (size_t)lut_size * sizeof(u16);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_RCF,
			      NSE_AQ_OPC_RSS_GET_LUT);
	nse_fill_dflt_aq_common_hdr(hw, &buf->hdr, vsi->vsi_abs_num);

	buf->lut_start = cpu_to_le16(lut_start);
	buf->lut_size = cpu_to_le16(lut_size);

	status = nse_aq_send_cmd(hw, &desc, buf, buf_size);
	if (!status) {
		for (i = 0; i < lut_size; i++)
			lut_data[i] = le16_to_cpu(buf->lut_data[i]);
	}

	rte_free(buf);
	return status;
}

static int nse_aq_rss_set_lut(struct nse_vsi *vsi, u16 lut_start,
			      u16 lut_size, u16 *lut_data)
{
	struct nse_aqc_rss_get_set_lut *buf;
	struct nse_hw *hw = vsi->hw;
	struct nse_aq_desc desc;
	size_t buf_size;
	int status;
	u16 i = 0;

	buf_size = sizeof(*buf) + (lut_size * sizeof(u16));
	buf = (struct nse_aqc_rss_get_set_lut *)rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_RCF,
			      NSE_AQ_OPC_RSS_SET_LUT);
	nse_fill_dflt_aq_common_hdr(hw, &buf->hdr, vsi->vsi_abs_num);

	buf->lut_start = cpu_to_le16(lut_start);
	buf->lut_size = cpu_to_le16(lut_size);

	/* need to convert to LE order */
	for (i = 0; i < lut_size; i++)
		buf->lut_data[i] = cpu_to_le16(lut_data[i]);

	status = nse_aq_send_cmd(hw, &desc, buf, buf_size);

	rte_free(buf);
	return status;
}

static int nse_rss_set_ctl(struct nse_vsi *vsi)
{
	struct nse_pf *pf = vsi->pf;
	struct nse_hw *hw = vsi->hw;
	u32 rss_ctl;
	int status;

	/* not init yet */
	if (!vsi->rss_lut_size)
		return -EIO;

	/* construct rss_ctl */
	vsi->rss_ctl = NSE_VSI_RSS_CTL_EN;
	vsi->rss_ctl |= NSE_VSI_RSS_CTL_RSSBIT(vsi->rss_lut_size_log2);
	vsi->rss_ctl |= NSE_VSI_RSS_CTL_FIRST_LUT(vsi->rss_lut_start +
						  pf->rss_lut_start);
	rss_ctl = vsi->rss_ctl | vsi->rss_ctl_user_req_alg;
	status = nse_aq_rss_set_ctl(vsi, rss_ctl);
	if (status) {
		nse_err_s(hw, status, "FAIL: aq_rss_set_ctl()");
		return -EIO;
	}

	/* save alg in rss_ctl only after success */
	vsi->rss_ctl = rss_ctl;

	return 0;
}

int nse_rss_set_hf(struct nse_vsi *vsi, u64 rss_hf)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	/* RSS hash configuration */
	vsi->rss_ctl_user_req_alg = 0;
	if (rss_hf & NSE_ETH_RSS_IPV4)
		vsi->rss_ctl_user_req_alg |= NSE_VSI_RSS_CTL_ALG_IPV4;
	if (rss_hf & NSE_ETH_RSS_IPV6)
		vsi->rss_ctl_user_req_alg |= NSE_VSI_RSS_CTL_ALG_IPV6;
	if (rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_TCP)
		vsi->rss_ctl_user_req_alg |= NSE_VSI_RSS_CTL_ALG_IPV4_TCP;
	if (rss_hf & RTE_ETH_RSS_NONFRAG_IPV6_TCP)
		vsi->rss_ctl_user_req_alg |= NSE_VSI_RSS_CTL_ALG_IPV6_TCP;
	if (rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_UDP)
		vsi->rss_ctl_user_req_alg |= NSE_VSI_RSS_CTL_ALG_IPV4_UDP;
	if (rss_hf & RTE_ETH_RSS_NONFRAG_IPV6_UDP)
		vsi->rss_ctl_user_req_alg |= NSE_VSI_RSS_CTL_ALG_IPV6_UDP;
	if (rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_SCTP)
		vsi->rss_ctl_user_req_alg |= NSE_VSI_RSS_CTL_ALG_IPV4_SCTP;
	if (rss_hf & RTE_ETH_RSS_NONFRAG_IPV6_SCTP)
		vsi->rss_ctl_user_req_alg |= NSE_VSI_RSS_CTL_ALG_IPV6_SCTP;

	status = nse_rss_set_ctl(vsi);
	if (status)
		nse_err(hw, "[%s] FAIL: rss_set_ctl()", __func__);

	vsi->rss_hf = rss_hf & NSE_RSS_OFFLOAD_ALL;

	return status;
}

int nse_rss_get_key(struct nse_vsi *vsi, u8 *seed)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	if (!seed)
		return -EINVAL;

	status = nse_aq_rss_get_key(vsi, seed);
	if (status) {
		nse_err_s(hw, status, "FAIL: aq_rss_get_key()");
		return -EIO;
	}

	return 0;
}

int nse_rss_set_key(struct nse_vsi *vsi, u8 *seed)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	if (!seed)
		return -EINVAL;

	status = nse_aq_rss_set_key(vsi, seed);
	if (status) {
		nse_err_s(hw, status, "FAIL: aq_rss_set_key()");
		return -EIO;
	}

	return 0;
}

int nse_rss_get_lut(struct nse_vsi *vsi, u16 *lut, u16 lut_size)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_pf *pf = vsi->pf;
	u16 i, rel_id;
	int status;

	if (!lut || !lut_size)
		return -EINVAL;

	/* not allow to get beyond my part */
	if (lut_size > vsi->rss_lut_size_aligned)
		return -EINVAL;

	status = nse_aq_rss_get_lut(vsi, vsi->rss_lut_start + pf->rss_lut_start,
				    lut_size, lut);
	if (status) {
		nse_err_s(hw, status, "FAIL: aq_rss_get_lut()");
		return -EIO;
	}

	for (i = 0; i < lut_size; i++) {
		rel_id = lut[i] - (pf->lan_rxq_space_start +
				   vsi->vsi_rxq_space_start);

		if (rel_id >= vsi->alloc_rxq) {
			nse_err(hw, "RSS lut out of range, lut[%d]=%d", i, lut[i]);
			return -ERANGE;
		}

		lut[i] = rel_id;
	}

	return 0;
}

int nse_rss_set_lut(struct nse_vsi *vsi, u16 *lut, u16 lut_size)
{
	struct nse_pf *pf = vsi->pf;
	struct nse_hw *hw = vsi->hw;
	u16 *abs_lut = NULL;
	int status;
	u16 i = 0;

	if (!lut || !lut_size)
		return -EINVAL;

	/* not allow to set beyond my part */
	if (lut_size > vsi->rss_lut_size_aligned)
		return -EINVAL;

	abs_lut = rte_zmalloc(NULL, sizeof(u16) * lut_size, 0);
	if (!abs_lut)
		return -ENOMEM;

	for (i = 0; i < lut_size; i++) {
		if (lut[i] >= vsi->alloc_rxq) {
			nse_warn(hw,
				 "[%s]detect RSS LUT out of range, lut[%d]=%d, adjust it to 0",
				 __func__, i, lut[i]);

			/* Don't actually change lut[i] to 0 here,
			 * beause I don't want change INPUT arguments.
			 */
			abs_lut[i] = pf->lan_rxq_space_start +
				     vsi->vsi_rxq_space_start;
		} else {
			abs_lut[i] = pf->lan_rxq_space_start +
				     vsi->vsi_rxq_space_start + lut[i];
		}
	}

	status = nse_aq_rss_set_lut(vsi, vsi->rss_lut_start + pf->rss_lut_start,
				    lut_size, abs_lut);
	rte_free(abs_lut);
	if (status) {
		nse_err_s(hw, status, "[%s] FAIL: aq_rss_set_lut()", __func__);
		return -EIO;
	}

	return 0;
}

static void nse_rss_fill_lut_default(u16 *lut, u16 rss_table_size, u16 rss_size)
{
	u16 i;

	for (i = 0; i < rss_table_size; i++) {
		if (rss_size)
			lut[i] = i % rss_size;
		else
			lut[i] = 0;
	}
}

int nse_rss_update_lut_with_enabled_rx_rings(struct nse_vsi *vsi)
{
	u16 first_active_qid = 0, qid, i;
	struct nse_ring *ring;
	u16 *lut = NULL;
	int err;

	lut = rte_zmalloc(NULL, sizeof(u16) * vsi->rss_lut_size_aligned, 0);
	if (!lut)
		return -ENOMEM;

	if (vsi->rss_lut)
		memcpy(lut, vsi->rss_lut,
		       sizeof(u16) * vsi->rss_lut_size_aligned);
	else
		nse_rss_fill_lut_default(lut, vsi->rss_lut_size_aligned,
					 vsi->num_rxq);

	for (qid = 0; qid < vsi->alloc_rxq; qid++) {
		ring = vsi->rx_rings[qid];
		if (!ring)
			continue;

		if (ring->enabled) {
			first_active_qid = qid;
			break;
		}
	}

	for (i = 0; i < vsi->rss_lut_size_aligned; i++) {
		qid = lut[i];

		if (qid >= vsi->alloc_rxq) {
			lut[i] = first_active_qid;
		} else {
			ring = vsi->rx_rings[qid];
			if (!ring || !ring->enabled)
				lut[i] = first_active_qid;
		}
	}

	err = nse_rss_set_lut(vsi, lut, vsi->rss_lut_size_aligned);

	if (!err && vsi->rss_lut)
		memcpy(vsi->rss_lut, lut, sizeof(u16) * vsi->rss_lut_size_aligned);

	rte_free(lut);
	return 0;
}

static int nse_vsi_rss_cfg_dflt(struct nse_vsi *vsi, bool init)
{
	struct nse_hw *hw = vsi->hw;
	int ret = 0;

	ret = nse_rss_set_ctl(vsi);
	if (ret) {
		nse_err(hw, "[%s] FAIL: rss_set_ctl()", __func__);
		return ret;
	}

	if (init) {
		/* key and LUT are all 0 by default */
		memset(vsi->rss_key, 0, NSE_RSS_KEY_SIZE);
		memset(vsi->rss_lut, 0, sizeof(u16) * vsi->rss_lut_size_aligned);
	}

	ret = nse_rss_set_key(vsi, vsi->rss_key);
	if (ret) {
		nse_err(hw, "[%s] FAIL: rss_set_key()", __func__);
		return ret;
	}

	ret = nse_rss_set_lut(vsi, vsi->rss_lut, vsi->rss_lut_size_aligned);
	if (ret) {
		nse_err(hw, "[%s] FAIL: rss_set_lut()", __func__);
		return ret;
	}

	return 0;
}

int nse_init_rss_for_main_vsi(struct nse_pf *pf)
{
	struct rte_eth_dev_data *dev_data = pf->dev_data;
	struct nse_vsi *vsi = pf->main_vsi;
	struct nse_hw *hw = nse_pf_hw(pf);
	struct rte_eth_rss_conf *rss_conf;
	u16 nb_q, i;
	int ret = 0;

	rss_conf = &dev_data->dev_conf.rx_adv_conf.rss_conf;
	nb_q = dev_data->nb_rx_queues;

	/* RSS hash configuration */
	ret = nse_rss_set_hf(vsi, rss_conf->rss_hf);
	if (ret) {
		nse_err(hw, "[%s] FAIL: rss_hash_set_hf()", __func__);
		return ret;
	}

	/* configure RSS key */
	if (!rss_conf->rss_key) {
		for (i = 0; i < vsi->rss_key_size; i++)
			vsi->rss_key[i] = (u8)rte_rand();
	} else {
		rte_memcpy(vsi->rss_key, rss_conf->rss_key,
			   min(rss_conf->rss_key_len, vsi->rss_key_size));
	}

	ret = nse_rss_set_key(vsi, vsi->rss_key);
	if (ret) {
		nse_err(hw, "[%s] FAIL: set_rss_key()", __func__);
		return ret;
	}

	/* init RSS LUT table */
	for (i = 0; i < vsi->rss_lut_size_aligned; i++)
		vsi->rss_lut[i] = i % nb_q;

	ret = nse_rss_set_lut(vsi, vsi->rss_lut, vsi->rss_lut_size_aligned);
	if (ret) {
		nse_err(hw, "[%s] FAIL: rss_set_lut()", __func__);
		return ret;
	}

	return ret;
}

static void nse_vsi_set_tc_cfg(struct nse_vsi *vsi)
{
	vsi->tc_cfg.ena_tc = NSE_DFLT_TRAFFIC_CLASS;
	vsi->tc_cfg.numtc = 1;
}

/**
 * nse_set_dflt_vsi_ctx - Set default VSI context before adding a VSI
 * @hw: HW structure used to determine the VLAN mode of the device
 * @ctxt: the VSI context being set
 *
 * This initializes a default VSI context for all sections except the Queues.
 */
static void nse_set_dflt_vsi_ctx(struct nse_hw *hw, struct nse_vsi *vsi,
				 struct nse_vsi_ctx *ctxt)
{
	struct nse_aqc_vsi_props *props = &ctxt->info;
	u16 valid_sections = 0;

	memset(&ctxt->info, 0, sizeof(ctxt->info));

	nse_fill_dflt_aq_common_hdr(hw, &ctxt->info.hdr, vsi->vsi_abs_num);

	ctxt->vsi_abs_num = vsi->vsi_abs_num;
	ctxt->info.vsi_abs_num = cpu_to_le16(vsi->vsi_abs_num);

	/*
	 * section: Switching
	 */
	valid_sections |= NSE_AQ_VSI_PROP_SECTION_SW_VALID;
	if (!nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX)) {
		props->sw_section_dummy = 0;
	} else {
		/* Src pruning enabled by default
		 * Traffic from VSI can be sent to LAN
		 */
		props->rpp_per_vsi_ctxt |= cpu_to_le32(NSE_AQ_VSI_SW_FLAG_RPP_VSI_EN);
		props->rpp_per_vsi_ctxt |= cpu_to_le32(NSE_AQ_VSI_SW_FLAG_RPP_SRC_PRUNE);

		props->tpp_per_vsi_ctxt |= cpu_to_le32(NSE_AQ_VSI_SW_FLAG_TPP_VSI_EN);
		props->tpp_per_vsi_ctxt |= cpu_to_le32(NSE_AQ_VSI_SW_FLAG_TPP_SRC_PRUNE |
						       NSE_AQ_VSI_SW_FLAG_TPP_LAN_ENA);
		/* if the switch is in VEB mode, allow VSI loopback */
		if (vsi->vsw->bridge_mode == BRIDGE_MODE_VEB)
			props->tpp_per_vsi_ctxt |=
				cpu_to_le32(NSE_AQ_VSI_SW_FLAG_TPP_TX_ALLOW_LB |
					    NSE_AQ_VSI_SW_FLAG_TPP_RX_ALLOW_LB);
		props->tpp_per_vsi_ctxt |=
			cpu_to_le32(NSE_AQ_VSI_SW_FLAG_TPP_SW_ID_S(vsi->port_info->sw_id));
		props->rpp_per_vsi_ctxt |=
			cpu_to_le32(NSE_AQ_VSI_SW_FLAG_RPP_SW_ID_S(vsi->port_info->sw_id));
		/* Allow control frames out of main VSI */
		if (vsi->type == NSE_VSI_PF)
			props->tpp_per_vsi_ctxt |=
				cpu_to_le32(NSE_AQ_VSI_SW_FLAG_TPP_ALLOW_DEST_OVRD);
	}

	/*
	 * section: RXMAX
	 */
	valid_sections |= NSE_AQ_VSI_PROP_SECTION_RXMAX_VALID;
	props->rxmax = cpu_to_le32(NSE_FRAME_SIZE_MAX);

	/* section: "STag Handling"
	 * section: "CTag Handling"
	 */
	valid_sections |= NSE_AQ_VSI_PROP_SECTION_STAG_VALID;
	valid_sections |= NSE_AQ_VSI_PROP_SECTION_CTAG_VALID;

	props->stag_port_based = 0;
	props->stag_port_based_tci = 0;
	props->stag_host_insertion_mode = NSE_AQ_VSI_STAG_HOST_INSERTION_MODE_ACCEPT_ALL;
	props->stag_host_expose_mode = NSE_AQ_VSI_STAG_HOST_EXPOSE_MODE_DO_NOTHING;

	props->ctag_port_based = 0;
	props->ctag_port_based_tci = 0;
	props->ctag_host_insertion_mode = NSE_AQ_VSI_CTAG_HOST_INSERTION_MODE_ACCEPT_ALL;
	props->ctag_host_expose_mode = NSE_AQ_VSI_CTAG_HOST_EXPOSE_MODE_DO_NOTHING;

	/*
	 * section: "PASID" - all-0 by default.
	 */
	props->valid_sections = cpu_to_le16(valid_sections);
}

static void nse_vsi_setup_q_map(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;

	/* at least TC0 should be enabled by default */
	vsi->tc_cfg.ena_tc = NSE_DFLT_TRAFFIC_CLASS;
	vsi->tc_cfg.numtc = 1;

	vsi->num_rxq = vsi->alloc_rxq;
	vsi->num_txq = vsi->alloc_txq;

	nse_debug(hw, NSE_DBG_SYS, "[%s] VSI: type=%s, num_rxq=%u, num_txq=%u",
		  __func__, nse_vsi_type_str(vsi->type), vsi->num_rxq, vsi->num_txq);
}

static void
nse_dump_vsi_props(struct nse_hw *hw, struct nse_aqc_vsi_props *props)
{
	u32 val32;

	nse_info(hw, "====== VSI props (nse_aqc_vsi_props)");

	nse_info(hw, "lan_id: %d", props->hdr.lan_id);
	nse_info(hw, "chan_id: %d", props->hdr.chan_id);
	nse_info(hw, "dma_id: %d", props->hdr.dma_id);
	nse_info(hw, "vsi_abs_num: %d", le16_to_cpu(props->vsi_abs_num));
	nse_info(hw, "valid_sections: %X", le16_to_cpu(props->valid_sections));

	if (le16_to_cpu(props->valid_sections) & NSE_AQ_VSI_PROP_SECTION_SW_VALID) {
		nse_info(hw, "--- section: SW");

		if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX)) {
			val32 = le32_to_cpu(props->rpp_per_vsi_ctxt);
			nse_info(hw, "rpp_per_vsi_ctxt: %X", val32);

			nse_info(hw, "\t prune_rx_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_RPP_RX_PRUNE));
			nse_info(hw, "\t src_prune_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_RPP_SRC_PRUNE));
			nse_info(hw, "\t en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_RPP_VSI_EN));
			nse_info(hw, "\t ovs_miss_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_RPP_OVS_MISS));
			nse_info(hw, "\t dflt_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_RPP_DFLT_VSI));
			nse_info(hw, "\t mac_sp_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_RPP_MAC_SRC_PRUNE));
			nse_info(hw, "\t mirr_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_RPP_MIRR_EN));
			nse_info(hw, "\t mirr_vsi: %d",
				 NSE_AQ_VSI_SW_FLAG_RPP_MIRR_VSI_G(val32));
			nse_info(hw, "\t swid: %d",
				 NSE_AQ_VSI_SW_FLAG_RPP_SW_ID_G(val32));

			val32 = le32_to_cpu(props->tpp_per_vsi_ctxt);
			nse_info(hw, "tpp_per_vsi_ctxt: %X", val32);
			nse_info(hw, "\t prune_tx_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_TX_PRUNE));
			nse_info(hw, "\t prune_rx_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_RX_PRUNE));
			nse_info(hw, "\t dest_ovrd_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_ALLOW_DEST_OVRD));
			nse_info(hw, "\t src_prune_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_SRC_PRUNE));
			nse_info(hw, "\t en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_VSI_EN));
			nse_info(hw, "\t lan_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_LAN_ENA));
			nse_info(hw, "\t lb_tx_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_TX_ALLOW_LB));
			nse_info(hw, "\t lb_rx_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_RX_ALLOW_LB));
			nse_info(hw, "\t ovs_miss_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_OVS_MISS));
			nse_info(hw, "\t mac_as_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_MAC_ANTI_SPOOF));
			nse_info(hw, "\t vlan_as_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_VLAN_ANTI_SPOOF));
			nse_info(hw, "\t mirr_en: %d",
				 !!(val32 & NSE_AQ_VSI_SW_FLAG_TPP_MIRR_EN));
			nse_info(hw, "\t mirr_vsi: %d",
				 NSE_AQ_VSI_SW_FLAG_TPP_MIRR_VSI_G(val32));
			nse_info(hw, "\t swid: %d",
				 NSE_AQ_VSI_SW_FLAG_TPP_SW_ID_G(val32));
		} else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY)) {
			val32 = le32_to_cpu(props->rsw_per_vsi_l2ctxt);
			nse_info(hw, "rsw_per_vsi_l2ctxt: %X", val32);

			nse_info(hw, "\t UPE: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_UPE));
			nse_info(hw, "\t MPE: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_MPE));
			nse_info(hw, "\t BAM: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_BAM));
			nse_info(hw, "\t VPE: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_VPE));
			nse_info(hw, "\t VACCEPT: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_VACCEPT));
			nse_info(hw, "\t AUPE: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_AUPE));
			nse_info(hw, "\t RX_DEF: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_RX_DEF));
			nse_info(hw, "\t MAC_SRC_PRUNE: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_MAC_SRC_PRUNE));
			nse_info(hw, "\t EG_MIRROR: %d",
				 !!(val32 & NSE_AQ_VSI_L2_CTRL_FLAG_RSW_EG_MIRROR));
		} else {
			nse_info(hw, "sw_section_dummy: %X", props->sw_section_dummy);
		}
	}

	if (le16_to_cpu(props->valid_sections) & NSE_AQ_VSI_PROP_SECTION_RXMAX_VALID) {
		nse_info(hw, "--- section: RXMAX");
		nse_info(hw, "rxmax: %d", le32_to_cpu(props->rxmax));
	}

	if (le16_to_cpu(props->valid_sections) & NSE_AQ_VSI_PROP_SECTION_CTAG_VALID) {
		nse_info(hw, "--- section: CTAG");
		nse_info(hw, "ctag_port_based_tci: %X",
			 le16_to_cpu(props->ctag_port_based_tci));
		nse_info(hw, "ctag_host_insertion_mode: %X",
			 le16_to_cpu(props->ctag_host_insertion_mode));
		nse_info(hw, "ctag_port_based: %X",
			 le16_to_cpu(props->ctag_port_based));
		nse_info(hw, "ctag_host_expose_mode: %X",
			 le16_to_cpu(props->ctag_host_expose_mode));
	}

	if (le16_to_cpu(props->valid_sections) & NSE_AQ_VSI_PROP_SECTION_STAG_VALID) {
		nse_info(hw, "--- section: STAG");
		nse_info(hw, "stag_port_based_tci: %X",
			 le16_to_cpu(props->stag_port_based_tci));
		nse_info(hw, "stag_host_insertion_mode: %X",
			 le16_to_cpu(props->stag_host_insertion_mode));
		nse_info(hw, "stag_port_based: %X",
			 le16_to_cpu(props->stag_port_based));
		nse_info(hw, "stag_host_expose_mode: %X",
			 le16_to_cpu(props->stag_host_expose_mode));
	}

	if (le16_to_cpu(props->valid_sections) & NSE_AQ_VSI_PROP_SECTION_PE_VALID) {
		nse_info(hw, "--- section: PE");
		nse_info(hw, "pe_flags: %X", props->pe_flags);
	}

	if (le16_to_cpu(props->valid_sections) & NSE_AQ_VSI_PROP_SECTION_PASID_VALID) {
		nse_info(hw, "--- section: PASID");
		if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_MISC_SUPPORT_SIOV))  {
			nse_info(hw, "pasid_flags: %X", le32_to_cpu(props->pasid_flags));
			nse_info(hw, "pasid_id: %X", le32_to_cpu(props->pasid_id));
		} else {
			nse_info(hw, "pasid_section_dummy: %X",
				 le32_to_cpu(props->pasid_section_dummy));
		}
	}
}

static int nse_aq_add_vsi(struct nse_hw *hw, struct nse_vsi_ctx *vsi_ctx)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, NSE_AQ_OPC_CFG_VSI);
	nse_fill_dflt_aq_common_hdr(hw, &vsi_ctx->info.hdr, vsi_ctx->vsi_abs_num);

	vsi_ctx->info.valid_sections = cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_VALID_ALL);

	if (hw->debug_mask & NSE_DBG_SW)
		nse_dump_vsi_props(hw, &vsi_ctx->info);

	return nse_aq_send_cmd(hw, &desc, &vsi_ctx->info, sizeof(vsi_ctx->info));
}

static int nse_aq_free_vsi(struct nse_hw *hw, struct nse_vsi_ctx *vsi_ctx)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, NSE_AQ_OPC_FREE_VSI);
	nse_fill_dflt_aq_common_hdr(hw, &vsi_ctx->info.hdr, vsi_ctx->vsi_abs_num);

	if (hw->debug_mask & NSE_DBG_SW)
		nse_dump_vsi_props(hw, &vsi_ctx->info);

	return nse_aq_send_cmd(hw, &desc, &vsi_ctx->info, sizeof(vsi_ctx->info));
}

static int nse_aq_update_vsi(struct nse_hw *hw, struct nse_vsi_ctx *vsi_ctx)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, NSE_AQ_OPC_CFG_VSI);
	nse_fill_dflt_aq_common_hdr(hw, &vsi_ctx->info.hdr, vsi_ctx->vsi_abs_num);

	if (hw->debug_mask & NSE_DBG_SW)
		nse_dump_vsi_props(hw, &vsi_ctx->info);

	return nse_aq_send_cmd(hw, &desc, &vsi_ctx->info, sizeof(vsi_ctx->info));
}

/**
 * nse_is_vsi_valid - check whether the VSI is valid or not
 * @hw: pointer to the HW struct
 * @vsi_handle: VSI handle
 *
 * check whether the VSI is valid or not
 */
bool nse_is_vsi_valid(struct nse_hw *hw, u16 vsi_handle)
{
	return vsi_handle < NSE_MAX_VSI && hw->vsi_ctx[vsi_handle];
}

/**
 * nse_get_hw_vsi_num - return the HW VSI number
 * @hw: pointer to the HW struct
 * @vsi_handle: VSI handle
 *
 * return the HW VSI number
 * Caution: call this function only if VSI is valid (nse_is_vsi_valid)
 */
u16 nse_get_hw_vsi_num(struct nse_hw *hw, u16 vsi_handle)
{
	return hw->vsi_ctx[vsi_handle]->vsi_abs_num;
}

/**
 * nse_get_vsi_ctx - return the VSI context entry for a given VSI handle
 * @hw: pointer to the HW struct
 * @vsi_handle: VSI handle
 *
 * return the VSI context entry for a given VSI handle
 */
struct nse_vsi_ctx *nse_get_vsi_ctx(struct nse_hw *hw, u16 vsi_handle)
{
	return (vsi_handle >= NSE_MAX_VSI) ? NULL : hw->vsi_ctx[vsi_handle];
}

/**
 * nse_save_vsi_ctx - save the VSI context for a given VSI handle
 * @hw: pointer to the HW struct
 * @vsi_handle: VSI handle
 * @vsi: VSI context pointer
 *
 * save the VSI context entry for a given VSI handle
 */
static void
nse_save_vsi_ctx(struct nse_hw *hw, u16 vsi_handle, struct nse_vsi_ctx *vsi)
{
	hw->vsi_ctx[vsi_handle] = vsi;
}

/**
 * nse_clear_vsi_q_ctx - clear VSI queue contexts for all TCs
 * @hw: pointer to the HW struct
 * @vsi_handle: VSI handle
 */
static void nse_clear_vsi_q_ctx(struct nse_hw *hw, u16 vsi_handle)
{
	struct nse_vsi_ctx *vsi;
	u8 i;

	vsi = nse_get_vsi_ctx(hw, vsi_handle);
	if (!vsi)
		return;

	for (i = 0; i < NSE_MAX_TRAFFIC_CLASS; i++) {
		if (vsi->lan_q_ctx[i]) {
			rte_free(vsi->lan_q_ctx[i]);
			vsi->lan_q_ctx[i] = NULL;
		}
	}
}

/**
 * nse_clear_vsi_ctx - clear the VSI context entry
 * @hw: pointer to the HW struct
 * @vsi_handle: VSI handle
 *
 * clear the VSI context entry
 */
static void nse_clear_vsi_ctx(struct nse_hw *hw, u16 vsi_handle)
{
	struct nse_vsi_ctx *vsi;

	vsi = nse_get_vsi_ctx(hw, vsi_handle);
	if (vsi) {
		nse_clear_vsi_q_ctx(hw, vsi_handle);
		rte_free(vsi);
		hw->vsi_ctx[vsi_handle] = NULL;
	}
}

/**
 * nse_add_vsi - add VSI context to the hardware and VSI handle list
 * @hw: pointer to the HW struct
 * @vsi_handle: unique VSI handle provided by drivers
 * @vsi_ctx: pointer to a VSI context struct
 *
 * Add a VSI context to the hardware also add it into the VSI handle list.
 * If this function gets called after reset for existing VSIs then update
 * with the new HW VSI number in the corresponding VSI handle list entry.
 */
static int
nse_add_vsi(struct nse_hw *hw, u16 vsi_handle, struct nse_vsi_ctx *vsi_ctx)
{
	struct nse_vsi_ctx *tmp_vsi_ctx;
	int status;

	if (vsi_handle >= NSE_MAX_VSI)
		return NSE_ERR_PARAM;

	status = nse_aq_add_vsi(hw, vsi_ctx);
	if (status)
		return status;

	tmp_vsi_ctx = nse_get_vsi_ctx(hw, vsi_handle);
	if (!tmp_vsi_ctx) {
		/* Create a new VSI context */
		tmp_vsi_ctx = rte_zmalloc(NULL, sizeof(*tmp_vsi_ctx), 0);
		if (!tmp_vsi_ctx) {
			nse_aq_free_vsi(hw, vsi_ctx);
			return NSE_ERR_NOMEM;
		}

		*tmp_vsi_ctx = *vsi_ctx;
		nse_save_vsi_ctx(hw, vsi_handle, tmp_vsi_ctx);
	} else {
		/* update with new HW VSI num */
		tmp_vsi_ctx->vsi_abs_num = vsi_ctx->vsi_abs_num;
	}

	return 0;
}

static int
nse_free_vsi(struct nse_hw *hw, u16 vsi_handle, struct nse_vsi_ctx *vsi_ctx)
{
	int status;

	if (!nse_is_vsi_valid(hw, vsi_handle))
		return NSE_ERR_PARAM;

	status = nse_aq_free_vsi(hw, vsi_ctx);
	if (!status)
		nse_clear_vsi_ctx(hw, vsi_handle);

	return status;
}

int
nse_update_vsi(struct nse_hw *hw, u16 vsi_handle, struct nse_vsi_ctx *vsi_ctx)
{
	if (!nse_is_vsi_valid(hw, vsi_handle))
		return NSE_ERR_PARAM;

	return nse_aq_update_vsi(hw, vsi_ctx);
}

int nse_vsi_cfg_rx_max(struct nse_vsi *vsi, u32 rxmax)
{
	struct nse_vsi_ctx ctxt = { 0 };
	struct nse_hw *hw = vsi->hw;
	int status;

	ctxt.vsi_abs_num = vsi->vsi_abs_num;
	ctxt.info = vsi->info;
	ctxt.info.rxmax = cpu_to_le32(rxmax);
	ctxt.info.valid_sections = cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_RXMAX_VALID);

	status = nse_update_vsi(hw, vsi->idx, &ctxt);
	if (status) {
		nse_err_s(hw, status, "Failed to update VSI maximum frame size");
		return status;
	}

	vsi->info.rxmax = ctxt.info.rxmax;
	return 0;
}

static int nse_vsi_init(struct nse_vsi *vsi, bool init_vsi)
{
	struct nse_vsi_ctx ctxt = { 0 };
	struct nse_hw *hw = vsi->hw;
	int status;

	nse_debug(hw, NSE_DBG_SYS, "[%s] vsi(rel_id=%d, abs_id=%d), init_vsi=%d",
		  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num, init_vsi);

	nse_set_dflt_vsi_ctx(hw, vsi, &ctxt);

	nse_vsi_setup_q_map(vsi);

	if (init_vsi) {
		status = nse_add_vsi(hw, vsi->idx, &ctxt);
		if (status) {
			nse_err_s(hw, status, "[%s] FAIL: add_vsi()", __func__);
			return -EIO;
		}
	} else {
		status = nse_update_vsi(hw, vsi->idx, &ctxt);
		if (status) {
			nse_err_s(hw, status, "[%s] FAIL: update_vsi()", __func__);
			return -EIO;
		}
	}

	/* keep context for update VSI operations */
	vsi->info = ctxt.info;

	return 0;
}

static void nse_vsi_delete(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_vsi_ctx ctxt;
	int status;

	ctxt.vsi_abs_num = vsi->vsi_abs_num;
	memcpy(&ctxt.info, &vsi->info, sizeof(ctxt.info));

	status = nse_free_vsi(hw, vsi->idx, &ctxt);
	if (status)
		nse_err_s(hw, status, "[%s] FAIL: free_vsi(abs_id=%d, rel_id=%d)",
			  __func__, vsi->vsi_abs_num, vsi->vsi_rel_num);
}

static void nse_vsi_clear_rings(struct nse_vsi *vsi)
{
	struct nse_ring *ring;
	int i;

	if (vsi->tx_rings) {
		for (i = 0; i < vsi->alloc_txq; i++) {
			ring = vsi->tx_rings[i];
			vsi->tx_rings[i] = NULL;
			if (ring)
				rte_free(ring);
		}
	}

	if (vsi->rx_rings) {
		for (i = 0; i < vsi->alloc_rxq; i++) {
			ring = vsi->rx_rings[i];
			vsi->rx_rings[i] = NULL;
			if (ring)
				rte_free(ring);
		}
	}

	if (vsi->sw_conf.lan_tx_use_cq && vsi->txcq_rings) {
		for (i = 0; i < vsi->alloc_txcq; i++) {
			ring = vsi->txcq_rings[i];
			vsi->txcq_rings[i] = NULL;
			if (ring)
				rte_free(ring);
		}
	}
}

static int nse_vsi_alloc_rings(struct nse_vsi *vsi)
{
	struct nse_pf *pf = vsi->pf;
	struct nse_hw *hw = vsi->hw;
	struct nse_ring *ring;
	u16 i;

	/* Allocate Tx rings */
	for (i = 0; i < vsi->alloc_txq; i++) {
		ring = rte_zmalloc(NULL, sizeof(*ring), 0);

		if (!ring)
			goto err_out;

		ring->q_index = i;
		ring->q_handle = i;
		ring->reg_idx = vsi->vsi_txq_space_start + i;
		ring->abs_id = ring->reg_idx + pf->lan_txq_space_start;
		ring->vsi = vsi;
		ring->pf = pf;
		ring->hw = hw;
		ring->txq_tnid = NSE_SCHED_INVAL_TNID;
		ring->need_irqll = false;
		ring->irqll_msix = NSE_IRQLL_INVALD_MSIX;

		vsi->tx_rings[i] = ring;
	}

	/* Allocate Rx rings */
	for (i = 0; i < vsi->alloc_rxq; i++) {
		ring = rte_zmalloc(NULL, sizeof(*ring), 0);
		if (!ring)
			goto err_out;

		ring->q_index = i;
		ring->q_handle = i;
		ring->reg_idx = vsi->vsi_rxq_space_start + i;
		ring->abs_id = ring->reg_idx + pf->lan_rxq_space_start;
		ring->vsi = vsi;
		ring->pf = vsi->pf;
		ring->hw = hw;
		ring->need_irqll = false;
		ring->irqll_msix = NSE_IRQLL_INVALD_MSIX;

		vsi->rx_rings[i] = ring;
	}

	if (vsi->sw_conf.lan_tx_use_cq) {
		for (i = 0; i < vsi->alloc_txcq; i++) {
			ring = rte_zmalloc(NULL, sizeof(*ring), 0);
			if (!ring)
				goto err_out;

			ring->q_index = i;
			ring->q_handle = i;
			/* even TXCQ does not have register */
			ring->reg_idx = vsi->vsi_txcq_space_start + i;
			ring->abs_id = ring->reg_idx + pf->lan_txcq_space_start;
			ring->vsi = vsi;
			ring->pf = pf;
			ring->hw = hw;
			ring->need_irqll = false;
			ring->irqll_msix = NSE_IRQLL_INVALD_MSIX;

			vsi->txcq_rings[i] = ring;
		}
	}

	return 0;

err_out:
	nse_vsi_clear_rings(vsi);
	return -ENOMEM;
}

void nse_vsi_map_rings_to_vectors_default(struct nse_vsi *vsi)
{
	u16 i;

	for (i = 0; i < vsi->alloc_rxq; i++)
		vsi->rxq_vec_map[i] = vsi->base_vector + i;

	for (i = 0; i < vsi->alloc_txq; i++)
		vsi->txq_vec_map[i] =  vsi->base_vector + i;

	if (vsi->sw_conf.lan_tx_use_cq) {
		for (i = 0; i < vsi->alloc_txcq; i++)
			vsi->txcq_vec_map[i] =  vsi->base_vector + i;

		vsi->num_txcq = vsi->alloc_txcq;
	}
}

/**
 * nse_cfg_vsi_qs - configure the new/existing VSI queues
 * @vsi: VSI to configure
 * @maxqs: max queues array per TC
 * @owner: LAN or RDMA
 *
 * This function adds/updates the VSI queues per TC.
 */
static int nse_cfg_vsi_qs(struct nse_vsi *vsi, const u16 *maxqs, u8 owner)
{
	struct nse_sched_info *si = &vsi->port_info->sched_info;
	u32 tc_bitmap = vsi->tc_cfg.ena_tc;
	struct nse_sched_node *tc_node;
	int status = 0;
	u8 i;

	if (si->sched_state != NSE_SCHED_STATE_READY)
		return NSE_ERR_CFG;

	if (!nse_is_vsi_valid(vsi->hw, vsi->idx))
		return NSE_ERR_PARAM;

	nse_acquire_lock(&si->sched_lock);

	for (i = 0; i < NSE_MAX_TRAFFIC_CLASS; i++) {
		/* configuration is possible only if TC node is present */
		tc_node = nse_sched_get_tc_node(si, i);
		if (!tc_node)
			continue;

		status = nse_sched_cfg_vsi(si, tc_node, vsi->idx, i, maxqs[i],
					   owner, nse_is_bit_set(i, &tc_bitmap));
		if (status)
			break;
	}

	nse_release_lock(&si->sched_lock);
	return status;
}

/**
 * nse_cfg_vsi_lan - configure VSI LAN queues
 * @vsi: VSI to configure
 *
 * This function adds/updates the VSI LAN queues per TC.
 */
static int nse_cfg_vsi_lan(struct nse_vsi *vsi)
{
	u16 max_lanqs[NSE_MAX_TRAFFIC_CLASS] = { 0 };

	if (!vsi)
		return NSE_ERR_PARAM;

	/* Only TC0 is currently enabled by the VSI queue mapping. */
	max_lanqs[0] = vsi->alloc_txq;

	return nse_cfg_vsi_qs(vsi, max_lanqs, NSE_SCHED_NODE_OWNER_LAN);
}

/**
 * nse_rm_vsi_lan_cfg - remove VSI and its LAN children nodes
 * @vsi: VSI to configure
 * @vsi_handle: software VSI handle
 *
 * This function clears the VSI and its LAN children nodes from scheduler tree
 * for all TCs.
 */
static void nse_rm_vsi_lan_cfg(struct nse_vsi *vsi, u16 vsi_handle)
{
	struct nse_hw *hw = vsi->hw;

	nse_sched_rm_vsi_cfg(hw, vsi_handle, NSE_SCHED_NODE_OWNER_LAN);
}

static struct nse_vsi *
nse_vsi_setup(struct nse_pf *pf, enum nse_vsi_type type)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	struct nse_vsi *vsi = NULL;
	int status;
	int ret;

	nse_debug(hw, NSE_DBG_SYS, "[%s] type = %s",
		  __func__, nse_vsi_type_str(type));

	vsi = nse_vsi_alloc(pf, type);
	if (!vsi) {
		nse_err(hw, "FAIL: vsi_alloc()");
		return NULL;
	}

	vsi->port_info = hw->port_info;
	vsi->vsw = &pf->first_sw;

	ret = nse_vsi_accquire_lanq_irq_space(vsi);
	if (ret) {
		nse_err(hw, "FAIL: vsi_accquire_lanq_irq_space()");
		goto clear_vsi;
	}

	ret = nse_vsi_rss_init(vsi);
	if (ret) {
		nse_err(hw, "FAIL: vsi_rss_init()");
		goto release_lanq_irq_space;
	}

	ret = nse_vsi_rss_cfg_dflt(vsi, true);
	if (ret) {
		nse_err(hw, "FAIL: rss_cfg_dflt()");
		goto deinit_rss;
	}

	/* set TC configuration */
	nse_vsi_set_tc_cfg(vsi);

	ret = nse_vsi_init(vsi, true);
	if (ret) {
		nse_err(hw, "FAIL: vsi_init()");
		goto deinit_rss;
	}

	ret = nse_vsi_alloc_rings(vsi);
	if (ret) {
		nse_err(hw, "FAIL: vsi_alloc_rings()");
		goto delete_vsi;
	}

	nse_vsi_map_rings_to_vectors_default(vsi);

	nse_vsi_init_vlan_ops(vsi);

	status = nse_cfg_vsi_lan(vsi);
	if (status) {
		nse_err_s(hw, status, "FAIL: cfg_vsi_lan()");
		goto clear_lan_cfg;
	}

	return vsi;

clear_lan_cfg:
	nse_rm_vsi_lan_cfg(vsi, vsi->idx);
	nse_vsi_clear_rings(vsi);
delete_vsi:
	nse_vsi_delete(vsi);
deinit_rss:
	nse_vsi_rss_deinit(vsi);
release_lanq_irq_space:
	nse_vsi_release_lanq_irq_space(vsi);
clear_vsi:
	nse_vsi_clear(vsi);

	return NULL;
}

static u16
nse_calc_lan_irq_vector_reg_idx(struct nse_vsi *vsi, u16 v_idx)
{
	return v_idx + vsi->base_vector;
}

void nse_vsi_dis_irq(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;
	u16 reg_idx, i;

	if (!vsi->base_vector || vsi->base_vector == NSE_INVAL_IRQ_ID)
		return;

	for (i = 0; i < vsi->num_q_vectors; i++) {
		reg_idx = nse_calc_lan_irq_vector_reg_idx(vsi, i);

		/* mask it: INTMSK_VLD=1, INTMSK=1 */
		wr32(hw, NSE_REG_INT_DYN_CTLN(reg_idx),
		     (NSE_REG_INT_DYN_CTLN_INTMSK_VLD |
		      NSE_REG_INT_DYN_CTLN_INTMSK |
		      NSE_REG_INT_DYN_CTLN_WB_ON_ITR));
	}

	nse_flush(hw);
}

static void nse_vsi_release(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;

	nse_debug(hw, NSE_DBG_SYS, "[%s] VSI (idx=%d, rel_id=%d, abs_id=%d)",
		  __func__, vsi->idx, vsi->vsi_rel_num, vsi->vsi_abs_num);

	nse_vsi_dis_irq(vsi);

	if (vsi->type != NSE_VSI_VF)
		nse_vsi_release_lanq_irq_space(vsi);

	if (vsi->type == NSE_VSI_PF)
		nse_fltr_cfg_sw_lldp(vsi, false, false);

	nse_fltr_remove_all(vsi);
	/* after nse_fltr_remove_all(), which deleted HW-filters */
	nse_remove_main_vsi_filter_list(vsi);

	nse_rm_vsi_lan_cfg(vsi, vsi->idx);

	nse_vsi_clear_rings(vsi);
	nse_vsi_delete(vsi);
	nse_vsi_rss_deinit(vsi);
	nse_vsi_clear(vsi);
}

void nse_vsi_release_all(struct nse_pf *pf)
{
	u16 i;

	if (!pf->vsi)
		return;

	nse_for_each_vsi(pf, i) {
		if (pf->vsi[i])
			nse_vsi_release(pf->vsi[i]);
	}
}

static int nse_setup_main_vsi_default_rules(struct nse_vsi *vsi)
{
	u8 *lan_addr = vsi->port_info->mac.perm_addr;

	return nse_fltr_add_mac_and_broadcast(vsi, lan_addr, NSE_FWD_TO_VSI);
}

static int nse_aq_set_port_params(struct nse_hw *hw)
{
	struct nse_aqc_set_port_params buf = { 0 };
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH,
			      NSE_AQ_OPC_SET_PORT_PARAMS);
	nse_fill_dflt_aq_common_hdr(hw, &buf.hdr, NSE_VSI_INVAL_ID);

	return nse_aq_send_cmd(hw, &desc, &buf, sizeof(buf));
}

int nse_setup_pf_sw(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	struct nse_vsi *vsi;
	int status;

	nse_ftrace(hw, NSE_DBG_SYS);

	status = nse_aq_set_port_params(hw);
	if (status)
		nse_info(hw,
			 "[%s]aq_set_port_params() fails but not a fatal configuration error",
			 __func__);

	if (hw->evb_veb)
		pf->first_sw.bridge_mode = BRIDGE_MODE_VEB;
	else
		pf->first_sw.bridge_mode = BRIDGE_MODE_VEPA;

	pf->first_sw.sw_id = hw->port_info->sw_id;

	vsi = nse_vsi_setup(pf, NSE_VSI_PF);
	if (!vsi) {
		nse_err(hw, "[%s] FAIL: vsi_setup()", __func__);
		return -EIO;
	}

	pf->main_vsi = vsi;

	status = nse_switch_rpp_set_bypass(hw, false, 0, 0);
	if (status) {
		nse_err_s(hw, status,
			  "[%s]FAIL: switch_rpp_set_bypass(false)", __func__);
		goto vsi_release;
	}


	status = nse_setup_main_vsi_default_rules(vsi);
	if (status) {
		nse_err_s(hw, status,
			  "[%s]FAIL: setup_main_vsi_default_rules()", __func__);
		goto vsi_release;
	}

	return 0;

vsi_release:
	nse_vsi_release(vsi);
	return -EIO;
}

void
nse_vsi_reset_stats(struct nse_vsi *vsi)
{
	memset(&vsi->hw_stats_prev, 0, sizeof(vsi->hw_stats_prev));
	memset(&vsi->hw_stats_new, 0, sizeof(vsi->hw_stats_new));
	memset(&vsi->hw_stats_raw, 0, sizeof(vsi->hw_stats_raw));
	vsi->hw_stats_prev_loaded = false;
}

void
nse_pf_reset_stats(struct nse_pf *pf)
{
	/* Clear all stats counters */
	memset(&pf->stats_prev, 0, sizeof(pf->stats_prev));
	memset(&pf->stats_new, 0, sizeof(pf->stats_new));
	pf->stat_prev_loaded = false;
}

int
nse_vsi_rebuild(struct nse_hw *hw, struct nse_vsi *vsi, bool init_vsi)
{
	int ret;

	nse_debug(hw, NSE_DBG_SYS,
		  "[%s] vsi (rel_id=%d, abs_id=%d), type=%s, init_vsi=%d",
		  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num,
		  nse_vsi_type_str(vsi->type), init_vsi);

	nse_vsi_init_vlan_ops(vsi);

	nse_rm_vsi_lan_cfg(vsi, vsi->idx);

	nse_vsi_set_tc_cfg(vsi);

	/* Initialize VSI struct elements and update VSI in FW */
	ret = nse_vsi_init(vsi, init_vsi);
	if (ret) {
		nse_err(hw, "[%s] FAIL: vsi_init(idx=%d, type=%s), ret=%d",
			__func__, vsi->idx, nse_vsi_type_str(vsi->type), ret);
		return ret;
	}

	ret = nse_vsi_rss_cfg_dflt(vsi, false);
	if (ret) {
		nse_err(hw, "[%s] FAIL: rss_cfg_dflt(), ret=%d", __func__, ret);
		return ret;
	}

	ret = nse_cfg_vsi_lan(vsi);
	if (ret) {
		nse_err(hw, "[%s] FAIL: cfg_vsi_lan(), ret=%d", __func__, ret);
		return -EIO;
	}

	nse_vsi_reset_stats(vsi);

	return 0;
}

void
nse_vsi_clear_q_irqll_status(struct nse_vsi *vsi)
{
	struct nse_ring *q;
	int i;

	if (vsi->rx_rings) {
		for (i = 0; i < vsi->alloc_rxq; i++) {
			q = vsi->rx_rings[i];
			if (q)
				q->already_in_irqll = false;
		}
	}

	if (vsi->tx_rings) {
		for (i = 0; i < vsi->alloc_txq; i++) {
			q = vsi->tx_rings[i];
			if (q)
				q->already_in_irqll = false;
		}
	}
}

int
nse_down(struct nse_hw *hw, struct nse_vsi *vsi)
{
	int vlan_err, tx_err = 0, txcq_err = 0, rx_err = 0;
	bool tdm_rdm_stopped = false;

	nse_debug(hw, NSE_DBG_LAN, "[%s] vsi=(rel_id:%d, abs_id=%d)",
		  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num);

	if (vsi->type == NSE_VSI_PF) {
		hw->link_up = false;
		nse_set_no_poll(hw, true);

		vlan_err = nse_vsi_del_vlan_zero(vsi);
		if (vlan_err)
			nse_warn(hw,
				 "[%s]: vsi_del_vlan_zero(), VSI(abs_id=%d, rel_id=%d) error %d",
				 __func__, vsi->vsi_abs_num, vsi->vsi_rel_num,
				 vlan_err);
	}

	nse_vsi_dis_irq(vsi);

	/* If in PFLR, then FW should have stopped all Q */
	if (nse_is_bit_set(NSE_RESET_STATE_PFLR_IN_PROGRESS, hw->reset_state))
		tdm_rdm_stopped = true;

	if (hw->high_reset_ongoing)
		tdm_rdm_stopped = true;

	tx_err = nse_vsi_stop_tx_rings(vsi, tdm_rdm_stopped);
	if (tx_err)
		nse_warn(hw,
			 "[%s]: Failed stop Tx rings, VSI(abs_id=%d, rel_id=%d) error %d",
			 __func__, vsi->vsi_abs_num, vsi->vsi_rel_num, tx_err);

	txcq_err = nse_vsi_stop_txcq_rings(vsi, tdm_rdm_stopped);
	if (txcq_err)
		nse_warn(hw,
			 "[%s]: Failed stop TxCQ rings, VSI(abs_id=%d, rel_id=%d) error %d",
			 __func__, vsi->vsi_abs_num, vsi->vsi_rel_num, txcq_err);

	rx_err = nse_vsi_stop_rx_rings(vsi, tdm_rdm_stopped);
	if (rx_err)
		nse_warn(hw,
			 "[%s]: Failed stop Rx rings, VSI(abs_id=%d, rel_id=%d) error %d",
			 __func__, vsi->vsi_abs_num, vsi->vsi_rel_num, rx_err);

	if (tx_err || txcq_err || rx_err)
		return -EIO;

	nse_vsi_reset_stats(vsi);

	return 0;
}

void
nse_vsi_close(struct nse_hw *hw, struct nse_vsi *vsi)
{
	nse_debug(hw, NSE_DBG_LAN, "[%s] vsi=(rel_id:%d, abs_id=%d)",
		  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num);

	nse_down(hw, vsi);
}

void
nse_dis_vsi_under_pf_drv(struct nse_hw *hw, struct nse_vsi *vsi)
{
	nse_debug(hw, NSE_DBG_SYS,
		  "[%s] vsi (rel_id=%d, abs_id=%d), vsi_type=%s",
		  __func__, vsi->vsi_rel_num, vsi->vsi_abs_num,
		  nse_vsi_type_str(vsi->type));

	if (vsi->type != NSE_VSI_PF &&
	    vsi->type != NSE_VSI_SWITCHDEV_CTRL)
		return;

	nse_vsi_close(hw, vsi);
}

int nse_vsi_update_switch(struct nse_vsi *vsi,
			  void (*fill)(struct nse_vsi_ctx *))
{
	struct nse_vsi_ctx ctx = { 0 };
	int status;

	ctx.vsi_abs_num = vsi->vsi_abs_num;

	ctx.info = vsi->info;
	ctx.info.valid_sections = cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_SW_VALID);
	fill(&ctx);

	status = nse_update_vsi(vsi->hw, vsi->idx, &ctx);
	if (status)
		return status;

	vsi->info.rpp_per_vsi_ctxt = ctx.info.rpp_per_vsi_ctxt;
	vsi->info.tpp_per_vsi_ctxt = ctx.info.tpp_per_vsi_ctxt;
	vsi->info.rsw_per_vsi_l2ctxt = ctx.info.rsw_per_vsi_l2ctxt;

	return NSE_SUCCESS;
}

/**
 * nse_vsi_l2_ctrl_set_rx_upe - turn on UPE in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void nse_vsi_l2_ctrl_set_rx_upe(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt |= cpu_to_le32(NSE_AQ_VSI_L2_CTRL_FLAG_RSW_UPE);
}

/**
 * nse_vsi_l2_ctrl_clear_rx_upe - turn off UPE in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void nse_vsi_l2_ctrl_clear_rx_upe(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt &= cpu_to_le32(~NSE_AQ_VSI_L2_CTRL_FLAG_RSW_UPE);
}

/**
 * nse_vsi_l2_ctrl_set_rx_mpe - turn on MPE in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void nse_vsi_l2_ctrl_set_rx_mpe(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt |= cpu_to_le32(NSE_AQ_VSI_L2_CTRL_FLAG_RSW_MPE);
}

/**
 * nse_vsi_l2_ctrl_clear_rx_mpe - turn off MPE in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void nse_vsi_l2_ctrl_clear_rx_mpe(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt &= cpu_to_le32(~NSE_AQ_VSI_L2_CTRL_FLAG_RSW_MPE);
}

/**
 * nse_vsi_l2_ctrl_set_rx_bam - turn on BAM in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void nse_vsi_l2_ctrl_set_rx_bam(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt |= cpu_to_le32(NSE_AQ_VSI_L2_CTRL_FLAG_RSW_BAM);
}

/**
 * nse_vsi_l2_ctrl_clear_rx_bam - turn off BAM in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void nse_vsi_l2_ctrl_clear_rx_bam(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt &= cpu_to_le32(~NSE_AQ_VSI_L2_CTRL_FLAG_RSW_BAM);
}

void
nse_vsi_ctx_set_vlan_antispoof(struct nse_vsi_ctx *ctx)
{
	ctx->info.tpp_per_vsi_ctxt |= cpu_to_le32(NSE_AQ_VSI_SW_FLAG_TPP_VLAN_ANTI_SPOOF);
}

void
nse_vsi_ctx_clear_vlan_antispoof(struct nse_vsi_ctx *ctx)
{
	ctx->info.tpp_per_vsi_ctxt &= cpu_to_le32(~NSE_AQ_VSI_SW_FLAG_TPP_VLAN_ANTI_SPOOF);
}

void
nse_vsi_ctx_set_vlan_rx_filter(struct nse_vsi_ctx *ctx)
{
	ctx->info.rpp_per_vsi_ctxt |= cpu_to_le32(NSE_AQ_VSI_SW_FLAG_RPP_RX_PRUNE);
	ctx->info.tpp_per_vsi_ctxt |= cpu_to_le32(NSE_AQ_VSI_SW_FLAG_TPP_RX_PRUNE);
}

void
nse_vsi_ctx_clear_vlan_rx_filter(struct nse_vsi_ctx *ctx)
{
	ctx->info.rpp_per_vsi_ctxt &= cpu_to_le32(~NSE_AQ_VSI_SW_FLAG_RPP_RX_PRUNE);
	ctx->info.tpp_per_vsi_ctxt &= cpu_to_le32(~NSE_AQ_VSI_SW_FLAG_TPP_RX_PRUNE);
}

/**
 * nse_vsi_l2_ctrl_set_rx_vaccept - turn on VACCEPT in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void
nse_vsi_l2_ctrl_set_rx_vaccept(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt |= cpu_to_le32(NSE_AQ_VSI_L2_CTRL_FLAG_RSW_VACCEPT);
}

/**
 * nse_vsi_l2_ctrl_clear_rx_vaccept - turn off VACCEPT in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void
nse_vsi_l2_ctrl_clear_rx_vaccept(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt &= cpu_to_le32(~NSE_AQ_VSI_L2_CTRL_FLAG_RSW_VACCEPT);
}

/**
 * nse_vsi_l2_ctrl_set_rx_aupe - turn on AUPE in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void
nse_vsi_l2_ctrl_set_rx_aupe(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt |= cpu_to_le32(NSE_AQ_VSI_L2_CTRL_FLAG_RSW_AUPE);
}

/**
 * nse_vsi_l2_ctrl_clear_rx_aupe - turn off AUPE in hardware legacy switcher mode
 * @ctx: pointer to VSI ctx structure
 */
void
nse_vsi_l2_ctrl_clear_rx_aupe(struct nse_vsi_ctx *ctx)
{
	ctx->info.rsw_per_vsi_l2ctxt &= cpu_to_le32(~NSE_AQ_VSI_L2_CTRL_FLAG_RSW_AUPE);
}

static int
nse_vsi_add_vlan_zero_flex(struct nse_vsi *vsi)
{
	struct nse_vsi_vlan_ops *vlan_ops = nse_get_compat_vsi_vlan_ops(vsi);
	struct nse_vlan vlan;
	int err;

	vlan = NSE_VLAN(vsi->pf->stag_ethertype, 0, 0);
	err = vlan_ops->add_vlan(vsi, &vlan);
	if (err && err != -EEXIST)
		return err;

	return 0;
}

static int
nse_vsi_add_vlan_zero_legacy(struct nse_vsi *vsi)
{
	return nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_set_rx_aupe);
}

int
nse_vsi_add_vlan_zero(struct nse_vsi *vsi)
{
	struct nse_hw *hw;
	int err = 0;

	if (!vsi)
		return -EINVAL;

	hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		err = nse_vsi_add_vlan_zero_flex(vsi);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		err = nse_vsi_add_vlan_zero_legacy(vsi);

	return err;
}

static int
nse_vsi_del_vlan_zero_flex(struct nse_vsi *vsi)
{
	struct nse_vsi_vlan_ops *vlan_ops = nse_get_compat_vsi_vlan_ops(vsi);
	struct nse_vlan vlan;
	int err;

	vlan = NSE_VLAN(vsi->pf->stag_ethertype, 0, 0);
	err = vlan_ops->del_vlan(vsi, &vlan);
	if (err && err != -EEXIST)
		return err;

	/* when deleting the last VLAN filter, make sure to disable the VLAN
	 * promisc mode so the filter isn't left by accident
	 */
	err = nse_clear_vsi_promisc(vsi->hw, vsi->idx,
				    NSE_MCAST_VLAN_PROMISC_BITS, 0);
	if (err)
		return err;

	return 0;
}

static int
nse_vsi_del_vlan_zero_legacy(struct nse_vsi *vsi)
{
	int err;

	err = nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_clear_rx_aupe);
	if (err)
		return err;

	return 0;
}

int
nse_vsi_del_vlan_zero(struct nse_vsi *vsi)
{
	struct nse_hw *hw;
	int err = 0;

	if (!vsi)
		return -EINVAL;

	hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		err = nse_vsi_del_vlan_zero_flex(vsi);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		err = nse_vsi_del_vlan_zero_legacy(vsi);

	return err;
}
