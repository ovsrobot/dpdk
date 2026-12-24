/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <errno.h>
#include <sys/queue.h>
#include <unistd.h>

#include <rte_stdatomic.h>
#include <rte_tailq.h>
#include <rte_thread.h>

#include "ethdev_driver.h"

#include "nse_osdep.h"
#include "nse_devids.h"
#include "nse_hw_reg.h"
#include "nse_status.h"
#include "nse_type.h"
#include "nse_logs.h"
#include "nse_fwmng.h"
#include "nse_common.h"
#include "nse_ethdev.h"
#include "nse_switch.h"
#include "nse_sched.h"

#define NSE_MAX_EVENT_PENDING	16

struct nse_event_element {
	TAILQ_ENTRY(nse_event_element) next;
	struct rte_eth_dev *dev;
	enum rte_eth_event_type event;
	void *param;
	size_t param_alloc_size;
	uint8_t param_alloc_data[];
};

struct nse_event_handler {
	RTE_ATOMIC(uint16_t) ndev;
	rte_thread_t tid;
	int fd[2];
	struct nse_lock lock;
	TAILQ_HEAD(event_list, nse_event_element) pending;
};

static struct nse_event_handler event_handler = {
	.fd = { -1, -1 },
};

static RTE_ATOMIC(uint32_t) nse_event_thread_run;

static uint32_t
nse_dev_event_handle(void *param __rte_unused)
{
	struct nse_event_handler *handler = &event_handler;
	TAILQ_HEAD(event_list, nse_event_element) pending;
	struct nse_event_element *pos, *tmp;
	char unused[NSE_MAX_EVENT_PENDING];
	ssize_t nr;

	while (rte_atomic_load_explicit(&nse_event_thread_run,
				       rte_memory_order_relaxed)) {
		nr = read(handler->fd[0], unused, sizeof(unused));
		if (nr <= 0)
			break;

		TAILQ_INIT(&pending);
		nse_acquire_lock(&handler->lock);
		TAILQ_CONCAT(&pending, &handler->pending, next);
		nse_release_lock(&handler->lock);

		RTE_TAILQ_FOREACH_SAFE(pos, &pending, next, tmp) {
			TAILQ_REMOVE(&pending, pos, next);
			rte_eth_dev_callback_process(pos->dev, pos->event,
						     pos->param);
			rte_free(pos);
		}
	}

	return 0;
}

void
nse_dev_event_post(struct rte_eth_dev *dev,
		   enum rte_eth_event_type event,
		   void *param, size_t param_alloc_size)
{
	struct nse_event_handler *handler = &event_handler;
	struct nse_event_element *elem;
	char notify_byte = 0;
	ssize_t nw;

	if (handler->fd[1] < 0)
		return;

	elem = rte_malloc(NULL, sizeof(*elem) + param_alloc_size, 0);
	if (elem == NULL)
		return;

	elem->dev = dev;
	elem->event = event;
	elem->param = param;
	elem->param_alloc_size = param_alloc_size;
	if (param != NULL && param_alloc_size != 0) {
		memcpy(elem->param_alloc_data, param, param_alloc_size);
		elem->param = elem->param_alloc_data;
	}

	nse_acquire_lock(&handler->lock);
	TAILQ_INSERT_TAIL(&handler->pending, elem, next);
	nse_release_lock(&handler->lock);

	nw = write(handler->fd[1], &notify_byte, sizeof(notify_byte));
	RTE_SET_USED(nw);
}

int
nse_dev_event_handler_init(void)
{
	struct nse_event_handler *handler = &event_handler;
	int ret;

	if (rte_atomic_fetch_add_explicit(&handler->ndev, 1,
					  rte_memory_order_acq_rel) >= 1)
		return 0;

	ret = pipe(handler->fd);
	if (ret != 0) {
		ret = -errno;
		goto err_ndev;
	}

	TAILQ_INIT(&handler->pending);
	nse_init_lock(&handler->lock);
	rte_atomic_store_explicit(&nse_event_thread_run, 1,
				  rte_memory_order_relaxed);

	ret = rte_thread_create_control(&handler->tid, "nse-event",
					nse_dev_event_handle, NULL);
	if (ret != 0) {
		close(handler->fd[0]);
		close(handler->fd[1]);
		handler->fd[0] = -1;
		handler->fd[1] = -1;
		goto err_ndev;
	}

	return 0;

err_ndev:
	rte_atomic_fetch_sub_explicit(&handler->ndev, 1,
				      rte_memory_order_release);
	return ret;
}

void
nse_dev_event_handler_fini(void)
{
	struct nse_event_handler *handler = &event_handler;
	struct nse_event_element *pos, *tmp;
	char notify_byte = 0;
	ssize_t nw;

	if (rte_atomic_fetch_sub_explicit(&handler->ndev, 1,
					  rte_memory_order_acq_rel) > 1)
		return;

	rte_atomic_store_explicit(&nse_event_thread_run, 0,
				  rte_memory_order_relaxed);
	if (handler->fd[1] >= 0) {
		nw = write(handler->fd[1], &notify_byte,
			   sizeof(notify_byte));
		RTE_SET_USED(nw);
	}
	rte_thread_join(handler->tid, NULL);

	close(handler->fd[0]);
	close(handler->fd[1]);
	handler->fd[0] = -1;
	handler->fd[1] = -1;

	nse_acquire_lock(&handler->lock);
	RTE_TAILQ_FOREACH_SAFE(pos, &handler->pending, next, tmp) {
		TAILQ_REMOVE(&handler->pending, pos, next);
		rte_free(pos);
	}
	nse_release_lock(&handler->lock);
}

static int nse_set_mac_type(struct nse_hw *hw)
{
	if (hw->vendor_id != PCI_VENDOR_ID_WANGXUN)
		return NSE_ERR_DEV_NOT_SUP;

	if (hw->device_id == NSE_DEV_ID_AMBER_FPGA ||
		hw->device_id == NSE_DEV_ID_AMBER_FDBTACXX ||
		hw->device_id == NSE_DEV_ID_AMBER_FDBTACRX ||
		hw->device_id == NSE_DEV_ID_AMBER_DDATACRX ||
		hw->device_id == NSE_DEV_ID_AMBER_DDATAIRX ||
		hw->device_id == NSE_DEV_ID_AMBER_FQATACRX ||
		hw->device_id == NSE_DEV_ID_AMBER_DQATACXX)
		hw->mac_type = NSE_MAC_TYPE_AMBER;
	else if (hw->device_id == NSE_DEV_ID_MOONSTONE)
		hw->mac_type = NSE_MAC_TYPE_MOONSTONE;
	else
		return NSE_ERR_DEV_NOT_SUP;

	return NSE_SUCCESS;
}

static int nse_reset_wait_complete(struct nse_hw *hw, u16 wait_flags)
{
	u16 high_reset_wait_timeout, pf_reset_wait_timeout;
	struct nse_fwmng_cmd_rsp_generic fwmng_rsp;
	u16 tick = NSE_RESET_WAIT_TICK;
	int status = NSE_SUCCESS;
	u32 cnt, reg = 0;
	u32 rsp_id;

	high_reset_wait_timeout = NSE_HIGH_RESET_WAIT_TIMEOUT_BASE;
	pf_reset_wait_timeout = NSE_PF_RESET_WAIT_TIMEOUT_BASE;

	wait_flags &= ~(hw->reset_wait_flags_mask);

	if (wait_flags & NSE_RESET_WAIT_FLAG_WAIT_FWMNG)
		nse_acquire_lock(&hw->fwmng_lock);

	if (wait_flags & NSE_RESET_WAIT_FLAG_WAIT_FWMNG) {
		memset(&fwmng_rsp, 0, sizeof(fwmng_rsp));

		for (cnt = 0; cnt < high_reset_wait_timeout; cnt++) {
			mdelay(tick);

			nse_fwmng_read_clear_rsp(hw, &fwmng_rsp, true, 0);
			rsp_id = NSE_FWMNG_CMD_REQ_RSP_GET_ID(fwmng_rsp.rsp);
			if (rsp_id == NSE_FWMNG_CMD_HIGH_RESET &&
			    fwmng_rsp.rsp_buf[2] == 0) {
				nse_fwmng_clear_rsp(hw, true, NSE_FWMNG_CLEAR_RSP_VALID_ONLY);
				nse_info(hw,
					 "fwmng_rsp high_reset DONE, reset_type=%d, wait_times=%d",
					 fwmng_rsp.rsp_buf[0], cnt);
				break;
			}
		}

		if (cnt == high_reset_wait_timeout) {
			status = NSE_ERR_RST_FAILED;
			nse_err(hw, "wait for fwmng_rsp high_reset DONE timeout");
			goto out;
		}
	}

	if (wait_flags & NSE_RESET_WAIT_FLAG_WAIT_FRTRIG) {
		for (cnt = 0; cnt < pf_reset_wait_timeout; cnt++) {
			/* underlying-FW/HW-cleanup done, FW clear this bit */
			reg = rd32(hw, NSE_REG_CTL);
			if (!(reg & NSE_REG_CTL_FRTRIG_STATUS)) {
				nse_info(hw,
					 "PF FRTRIG cleared by underlying-cleanup, wait_times=%d",
					 cnt);
				break;
			}

			mdelay(tick);
		}

		if (cnt == pf_reset_wait_timeout) {
			status = NSE_ERR_RST_FAILED;
			nse_err(hw, "wait for PF FRTRIG cleared timeout");
			goto out;
		}
	}

	if (wait_flags & NSE_RESET_WAIT_FLAG_WAIT_ST_MNG) {
		for (cnt = 0; cnt < high_reset_wait_timeout; cnt++) {
			reg = rd32(hw, NSE_REG_ST);
			if ((reg & NSE_REG_ST_MNG_INIT_DN) &&
			    !(reg & NSE_REG_ST_MNG_INIT_FAIL)) {
				nse_info(hw,
					 "ST->mng_init status OK, wait_times=%d",
					 cnt);
				break;
			}

			mdelay(tick);
		}

		if (cnt == high_reset_wait_timeout) {
			status = NSE_ERR_RST_FAILED;
			nse_info(hw,
				 "wait for ST->mng_init status OK timeout, reg_ST=0x%X",
				 reg);
			goto out;
		}
	}

out:
	if (wait_flags & NSE_RESET_WAIT_FLAG_WAIT_FWMNG)
		nse_release_lock(&hw->fwmng_lock);

	hw->reset_wait_flags_mask = 0;

	return status;
}

static int nse_pf_reset(struct nse_hw *hw)
{
	u16 reset_wait_flags;
	u32 reg;

	PMD_INIT_FUNC_TRACE();

	reg = rd32(hw, NSE_REG_CTL);
	if (reg & NSE_REG_CTL_FRTRIG_STATUS) {
		nse_info(hw, "FRTRIG already set (high_reset?), wait for clear");
	} else {
		nse_info(hw, "write FRTRIG to trigger");
		wr32(hw, NSE_REG_CTL, NSE_REG_CTL_SET_FRTRIG);
	}

	reset_wait_flags = NSE_RESET_WAIT_FLAG_WAIT_FRTRIG | NSE_RESET_WAIT_FLAG_WAIT_ST_MNG;

	return nse_reset_wait_complete(hw, reset_wait_flags);
}

bool nse_is_reset_in_progress(struct nse_hw *hw)
{
	return nse_is_bit_set(NSE_RESET_STATE_PFR_IN_PROGRESS, hw->reset_state) ||
	       nse_is_bit_set(NSE_RESET_STATE_PFLR_IN_PROGRESS, hw->reset_state) ||
	       nse_is_bit_set(NSE_RESET_STATE_OICR_RECV, hw->reset_state) ||
	       nse_is_bit_set(NSE_RESET_STATE_HIGH_RESET_CORER_REQ, hw->reset_state) ||
	       nse_is_bit_set(NSE_RESET_STATE_HIGH_RESET_CORER_RECV, hw->reset_state);
}

void nse_high_reset_detect_on_oicr_core_reset(struct nse_hw *hw)
{
	nse_info(hw, "[%s] detect high_reset", __func__);

	hw->high_reset_oicr_corer_count++;

	if (!nse_test_and_set_bit(NSE_RESET_STATE_OICR_RECV, hw->reset_state)) {
		nse_set_bit(NSE_RESET_STATE_HIGH_RESET_CORER_RECV, hw->reset_state);

		nse_set_no_poll(hw, false);

		hw->high_reset_ongoing = true;
	}
}

/**
 * nse_aq_discover_func_caps
 * @hw: pointer to the HW struct
 *
 * Send cmd: nse_aqc_opc_discover_func_caps to FW
 * Caller should provide buf and buf_size as IN/OUT arguments.
 */
static int
nse_aq_discover_func_caps(struct nse_hw *hw, void *buf, u16 buf_size)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_BASIC,
			      NSE_AQ_OPC_DISCOVER_FUNC_CAPS);

	return nse_aq_send_cmd(hw, &desc, buf, buf_size);
}

static int
nse_parse_func_caps(struct nse_hw *hw,
		    struct nse_aqc_discover_func_caps *aqc_func_caps)
{
	u32 cap_elem_count = le32_to_cpu(aqc_func_caps->count);
	struct nse_hw_func_caps *func_caps = &hw->func_caps;
	struct nse_aqc_discover_cap_elem *cap_elem = NULL;
	u16 cap_elem_id = 0;
	u32 val = 0;
	u32 i = 0;

	memset(func_caps, 0, sizeof(hw->func_caps));

	if (cap_elem_count == 0 || cap_elem_count > NSE_AQC_DISCOVER_CAP_ELEMS_MAX)
		return NSE_ERR_INVAL_SIZE;

	for (i = 0; i < cap_elem_count; i++) {
		cap_elem = &aqc_func_caps->caps[i];
		cap_elem_id = le16_to_cpu(cap_elem->cap_id);

		if (cap_elem_id == NSE_AQC_CAP_ID_BASIC) {
			val = le32_to_cpu(cap_elem->val0);
			func_caps->pcore_id	= NSE_G(val, 0xF, 0);
			func_caps->pcore_pf_id	= NSE_G(val, 0xF, 4);
			func_caps->dma_id	= NSE_G(val, 0xF, 8);
			func_caps->dma_pf_id	= NSE_G(val, 0xF, 12);
			func_caps->chan_id	= NSE_G(val, 0xF, 16);
			func_caps->chan_pf_id	= NSE_G(val, 0xF, 20);
			func_caps->lan_id	= NSE_G(val, 0xF, 24);
			func_caps->pf_type	= NSE_G(val, 0xF, 28);

			val = le32_to_cpu(cap_elem->val1);
			func_caps->lan_bitmap        = NSE_G(val, 0xF, 0);
			func_caps->pcore_0_pf_bitmap = NSE_G(val, 0xF, 8);
			func_caps->pcore_1_pf_bitmap = NSE_G(val, 0xF, 16);
			if (!func_caps->pcore_id)
				func_caps->cur_pcore_pf_bitmap = func_caps->pcore_0_pf_bitmap;
			else
				func_caps->cur_pcore_pf_bitmap = func_caps->pcore_1_pf_bitmap;
		} else if (cap_elem_id == NSE_AQC_CAP_ID_VSI_SPACE) {
			func_caps->vsi_space_valid = le32_to_cpu(cap_elem->val0) & 0x1;
			func_caps->first_vsi = le32_to_cpu(cap_elem->val1) & 0xFF;
			func_caps->last_vsi = le32_to_cpu(cap_elem->val2) & 0xFF;
		} else if (cap_elem_id == NSE_AQC_CAP_ID_LANRXQ_SPACE) {
			func_caps->lanrxq_space_valid = le32_to_cpu(cap_elem->val0) & 0x1;
			func_caps->first_lanrxq = le32_to_cpu(cap_elem->val1) & 0xFFFF;
			func_caps->last_lanrxq = le32_to_cpu(cap_elem->val2) & 0xFFFF;
		} else if (cap_elem_id == NSE_AQC_CAP_ID_LANTXQ_SPACE) {
			func_caps->lantxq_space_valid = le32_to_cpu(cap_elem->val0) & 0x1;
			func_caps->first_lantxq = le32_to_cpu(cap_elem->val1) & 0xFFFF;
			func_caps->last_lantxq = le32_to_cpu(cap_elem->val2) & 0xFFFF;
		} else if (cap_elem_id == NSE_AQC_CAP_ID_IRQ_SPACE) {
			func_caps->irq_space_valid = le32_to_cpu(cap_elem->val0) & 0x1;
			func_caps->first_irq = le32_to_cpu(cap_elem->val1) & 0xFFFF;
			func_caps->last_irq = le32_to_cpu(cap_elem->val2) & 0xFFFF;
		} else if (cap_elem_id == NSE_AQC_CAP_ID_VF_SPACE) {
			func_caps->vf_space_valid = le32_to_cpu(cap_elem->val0) & 0x1;
			func_caps->first_vf = le32_to_cpu(cap_elem->val1) & 0xFF;
			func_caps->vf_num = le32_to_cpu(cap_elem->val2) & 0xFF;
		} else if (cap_elem_id == NSE_AQC_CAP_ID_LAN_TX_CQ_SPACE) {
			func_caps->lan_txcq_space_valid = le32_to_cpu(cap_elem->val0) & 0x1;
			func_caps->first_lan_txcq = le32_to_cpu(cap_elem->val1) & 0xFFFF;
			func_caps->last_lan_txcq = le32_to_cpu(cap_elem->val2) & 0xFFFF;
		} else if (cap_elem_id == NSE_AQC_CAP_ID_RDMA_QSET_SPACE) {
			func_caps->rdma_qset_space_valid = le32_to_cpu(cap_elem->val0) & 0x1;
			func_caps->first_rdma_qset = le32_to_cpu(cap_elem->val1) & 0xFFFF;
			func_caps->last_rdma_qset = le32_to_cpu(cap_elem->val2) & 0xFFFF;
		} else if (cap_elem_id == NSE_AQC_CAP_ID_HW_PLATFORM) {
			func_caps->hw_platform_valid = le32_to_cpu(cap_elem->val0) & 0x1;
			func_caps->hw_platform = le32_to_cpu(cap_elem->val1);
		} else if (cap_elem_id == NSE_AQC_CAP_ID_LINK_TYPES_SPEEDS) {
			func_caps->supported_link_types_speeds_from_fw = 1;
			func_caps->supported_link_speeds = le32_to_cpu(cap_elem->val32);
			func_caps->supported_link_types = le64_to_cpu(cap_elem->val64);
		} else {
			nse_info(hw, "unknown func_cap element ID: %d",
				 cap_elem_id);
		}
	}

	func_caps->func_caps_valid = true;
	return NSE_SUCCESS;
}

/**
 * nse_get_caps
 * @hw: pointer to the HW struct
 *
 * Send the cmd: nse_aqc_opc_discover_func_caps to FW
 * Parse the response, and init nse_hw -> struct nse_hw_func_caps func_caps
 */
static int nse_get_caps(struct nse_hw *hw)
{
	struct nse_aqc_discover_func_caps *aqc_func_caps = NULL;
	u32 cap_elem_count = 0;
	int status;

	aqc_func_caps = rte_zmalloc(NULL, NSE_AQ_MAX_BUF_LEN, 0);
	if (!aqc_func_caps)
		return NSE_ERR_NOMEM;

	cap_elem_count = NSE_AQC_DISCOVER_CAP_ELEMS_MAX;

	aqc_func_caps->count = cpu_to_le32(cap_elem_count);

	status = nse_aq_discover_func_caps(hw, aqc_func_caps,
					   NSE_AQ_MAX_BUF_LEN);
	if (!status)
		status = nse_parse_func_caps(hw, aqc_func_caps);

	rte_free(aqc_func_caps);

	return status;
}

static int
nse_sanity_check_caps(struct nse_hw *hw)
{
	struct nse_hw_func_caps *func_caps = &hw->func_caps;
	struct nse_hw_conf *hw_conf = &hw->hw_conf;
	int status = NSE_SUCCESS;
	u8 peer_lan_id = 0;

	if (!func_caps->func_caps_valid) {
		nse_err(hw, "the whole func_caps_valid = FALSE");
		status = NSE_ERR_PARAM;
	}

	/* copy these fields from func_caps to hw, for later runtime easy reference */
	hw->pcore_id		= func_caps->pcore_id;
	hw->pcore_pf_id		= func_caps->pcore_pf_id;
	hw->dma_id		= func_caps->dma_id;
	hw->dma_pf_id		= func_caps->dma_pf_id;
	hw->chan_id		= func_caps->chan_id;
	hw->chan_pf_id		= func_caps->chan_pf_id;
	hw->lan_id		= func_caps->lan_id;
	hw->lan_bitmap		= func_caps->lan_bitmap;
	hw->cur_pcore_pf_bitmap = func_caps->cur_pcore_pf_bitmap;

	hw->pf_type		= func_caps->pf_type;
	if (hw->pf_type == NSE_PF_TYPE_MH_DPU_SECONDARY)
		hw->is_mh_dpu_secondary_pf = true;
	else
		hw->is_mh_dpu_secondary_pf = false;

	/* shortcut for future check */
	if (hw->lan_id & 0x1)
		peer_lan_id = hw->lan_id & ~(0x1);
	else
		peer_lan_id = hw->lan_id | 0x1;

	if (hw->lan_bitmap & (1 << peer_lan_id))
		hw->is_only_lan_in_chan = false;
	else
		hw->is_only_lan_in_chan = true;

	if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		hw->is_only_lan_in_chan = true;

	if (!func_caps->vsi_space_valid ||
	    func_caps->first_vsi > func_caps->last_vsi ||
	    (func_caps->last_vsi - func_caps->first_vsi) >= hw_conf->max_vsi_space) {
		nse_err(hw, "vsi_space_valid=%d, first_vsi=%d, last_vsi=%d",
			func_caps->vsi_space_valid,
			func_caps->first_vsi, func_caps->last_vsi);
		status = NSE_ERR_PARAM;
	}

	if (!func_caps->lanrxq_space_valid ||
	    func_caps->first_lanrxq > func_caps->last_lanrxq ||
	    (func_caps->last_lanrxq - func_caps->first_lanrxq) >= hw_conf->max_lan_rxq_space) {
		nse_err(hw,
			"lanrxq_space_valid=%d, first_lanrxq=%d, last_lanrxq=%d",
			func_caps->lanrxq_space_valid,
			func_caps->first_lanrxq, func_caps->last_lanrxq);
		status = NSE_ERR_PARAM;
	}

	if (!func_caps->lantxq_space_valid ||
	    func_caps->first_lantxq > func_caps->last_lantxq ||
	    (func_caps->last_lantxq - func_caps->first_lantxq) >= hw_conf->max_lan_txq_space) {
		nse_err(hw,
			"lantxq_space_valid=%d, first_lantxq=%d, last_lantxq=%d",
			func_caps->lantxq_space_valid,
			func_caps->first_lantxq, func_caps->last_lantxq);
		status = NSE_ERR_PARAM;
	}

	/* need symmetric lan-rxq/txq space */
	if (func_caps->first_lanrxq != func_caps->first_lantxq ||
	    func_caps->last_lanrxq != func_caps->last_lantxq) {
		nse_err(hw, "lan rxq / txq space not symmetric");
		nse_err(hw, "\tfirst_lanrxq=%d, last_lanrxq=%d",
			func_caps->first_lanrxq, func_caps->last_lanrxq);
		nse_err(hw, "\tfirst_lantxq=%d, last_lantxq=%d",
			func_caps->first_lantxq, func_caps->last_lantxq);
		status = NSE_ERR_PARAM;
	}

	if (!func_caps->irq_space_valid ||
	    func_caps->first_irq > func_caps->last_irq ||
	    (func_caps->last_irq - func_caps->first_irq) >= hw_conf->max_irq_space) {
		nse_err(hw, "irq_space_valid=%d, first_irq=%d, last_irq=%d",
			func_caps->irq_space_valid, func_caps->first_irq,
			func_caps->last_irq);
		status = NSE_ERR_PARAM;
	}

	if (func_caps->lan_txcq_space_valid &&
	    (func_caps->first_lan_txcq > func_caps->last_lan_txcq ||
	     ((func_caps->last_lan_txcq - func_caps->first_lan_txcq) >=
	      hw_conf->max_lan_txcq_space))) {
		nse_err(hw,
			"lan_txcq_space_valid=%d, first_lan_txcq=%d, last_lan_txcq=%d",
			func_caps->lan_txcq_space_valid,
			func_caps->first_lan_txcq, func_caps->last_lan_txcq);
		status = NSE_ERR_PARAM;

		/* Even CQ space not right, we can still use LAN with TXQ
		 * traditional mode, without CQ
		 */
		func_caps->lan_txcq_space_valid = 0;
	}

	return status;
}

static int
nse_clear_pf_cfg(struct nse_hw *hw)
{
	struct nse_aq_desc desc;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return NSE_SUCCESS;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, NSE_AQ_OPC_CLEAR_PF_CFG);

	return nse_aq_send_cmd(hw, &desc, NULL, 0);
}

static int
nse_aq_manage_mac_read(struct nse_hw *hw, struct nse_aqc_manage_mac *buf)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_MISC,
			      NSE_AQ_OPC_MANAGE_MAC_READ);

	buf->lan_id = hw->lan_id;

	return nse_aq_send_cmd(hw, &desc, buf, sizeof(*buf));
}

static int
nse_manage_mac_read(struct nse_hw *hw, u8 *factory_addr)
{
	struct nse_aqc_manage_mac *buf = NULL;
	int status;

	buf = rte_calloc(NULL, 1, sizeof(*buf), 0);
	if (!buf) {
		status = NSE_ERR_NOMEM;
		goto out;
	}

	status = nse_aq_manage_mac_read(hw, buf);
	if (status)
		goto out;

	/* return address value into OUTPUT arguments if not NULL */
	if (factory_addr)
		memcpy(factory_addr,
		       buf->addrs[NSE_AQC_MAN_MAC_ADDR_TYPE_FACTORY].mac_addr,
		       ETH_ALEN);

out:
	if (buf != NULL)
		rte_free(buf);

	return status;
}

int
nse_aq_manage_mac_write(struct nse_hw *hw, const u8 *addr, u16 wflags, u8 wol_mpe)
{
	struct nse_aqc_manage_mac *buf = NULL;
	struct nse_aq_desc desc;
	int status;

	if (!addr) {
		status = NSE_ERR_PARAM;
		goto out;
	}

	buf = rte_calloc(NULL, 1, sizeof(*buf), 0);
	if (!buf) {
		status = NSE_ERR_NOMEM;
		goto out;
	}

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_MISC,
			      NSE_AQ_OPC_MANAGE_MAC_WRITE);

	buf->lan_id = hw->lan_id;
	buf->wflags = cpu_to_le16(wflags);
	buf->wol_mpe = wol_mpe;

	memcpy(buf->addrs[NSE_AQC_MAN_MAC_ADDR_TYPE_LMAC].mac_addr,
	       addr, ETH_ALEN);
	memcpy(buf->addrs[NSE_AQC_MAN_MAC_ADDR_TYPE_WOL].mac_addr,
	       addr, ETH_ALEN);

	status = nse_aq_send_cmd(hw, &desc, buf, sizeof(*buf));

out:
	if (buf != NULL)
		rte_free(buf);

	return status;
}

/**
 * nse_init_hw - main hardware initialization routine
 * @hw: pointer to the hardware structure
 */
int nse_init_hw(struct nse_hw *hw)
{
	u8 factory_addr[ETH_ALEN];
	int status;

	PMD_INIT_FUNC_TRACE();

	status = nse_set_mac_type(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to set MAC type");
		return status;
	}

	nse_init_lock(&hw->fwmng_lock);
	nse_fwmng_clear_rsp(hw, false, NSE_FWMNG_CLEAR_RSP_ALL);

	status = nse_pf_reset(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to reset PF");
		return status;
	}

	status = nse_init_adminq(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to init Adminq");
		goto err_shutdown_adminq;
	}

	status = nse_get_caps(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to get caps");
		goto err_shutdown_adminq;
	}

	status = nse_init_hw_conf(hw);
	if (status) {
		nse_err_s(hw, status,  "FAIL to init hw conf");
		goto err_shutdown_adminq;
	}

	status = nse_init_fw_conf(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to init fw conf");
		goto err_shutdown_adminq;
	}

	status = nse_sanity_check_caps(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to sanity check caps");
		goto err_shutdown_adminq;
	}

	status = nse_clear_pf_cfg(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to clear pf cfg");
		goto err_shutdown_adminq;
	}

	hw->port_info = (struct nse_port_info *)
			rte_zmalloc(NULL, sizeof(*hw->port_info), 0);
	if (!hw->port_info) {
		status = NSE_ERR_NOMEM;
		nse_err_s(hw, status, "FAIL to alloc hw->port_info");
		goto err_shutdown_adminq;
	}

	/* set the back pointer to HW */
	hw->port_info->hw = hw;

	hw->port_info->sched_info.factor_tbl =
			rte_zmalloc(NULL, sizeof(u64) * NSE_SCHED_FACTOR_TBL_LEN, 0);
	if (!hw->port_info->sched_info.factor_tbl) {
		status = NSE_ERR_NOMEM;
		nse_err(hw, "FAIL: alloc hw->port_info->sched_info.factor_tbl");
		goto err_free_port_info;
	}

	status = nse_get_initial_sw_cfg(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to get initial sw cfg");
		goto err_free_port_info;
	}

	hw->evb_veb = true;
	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_ONLY_VEPA))
		hw->evb_veb = false;

	status = nse_sched_init(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to init scheduler");
		goto err_clean_sched;
	}

	status = nse_init_sw_fltr_mgmt(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to init sw fltr mgmt");
		goto err_clean_sched;
	}

	status = nse_lmac_phy_init_early(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to init lmac phy");
		goto err_clean_fltr_mgmt;
	}

	/* Get MAC information */
	status = nse_manage_mac_read(hw, factory_addr);
	if (status) {
		nse_err_s(hw, status, "FAIL to read manage MAC");
		goto err_clean_fltr_mgmt;
	}

	if (rte_is_valid_assigned_ether_addr((struct rte_ether_addr *)factory_addr) &&
	    !hw->is_mh_dpu_secondary_pf)
		memcpy(hw->port_info->mac.perm_addr, factory_addr, ETH_ALEN);
	else
		rte_eth_random_addr(hw->port_info->mac.perm_addr);

	memcpy(hw->port_info->mac.lan_addr, hw->port_info->mac.perm_addr, ETH_ALEN);

	/* set LAN/WoL address to HW */
	if (!hw->is_mh_dpu_secondary_pf) {
		u16 wflags;

		wflags = NSE_AQC_MAN_MAC_WFLAG_UPDATE_LMAC_ADDR;
		if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_MISC_SUPPORT_WOL))
			wflags |= NSE_AQC_MAN_MAC_WFLAG_UPDATE_WOL_ADDR;

		status = nse_aq_manage_mac_write(hw, hw->port_info->mac.lan_addr,
						 wflags, 0);
		if (status) {
			nse_err_s(hw, status,
				  "FAIL to write manage MAC to set LAN/WoL address");
			goto err_clean_fltr_mgmt;
		}
	}

	return NSE_SUCCESS;

err_clean_fltr_mgmt:
	nse_cleanup_sw_fltr_mgmt(hw);
err_clean_sched:
	nse_sched_cleanup_all(hw);
err_free_port_info:
	if (hw->port_info) {
		if (hw->port_info->sched_info.factor_tbl)
			rte_free(hw->port_info->sched_info.factor_tbl);
		rte_free(hw->port_info);
	}
	hw->port_info = NULL;
err_shutdown_adminq:
	nse_shutdown_adminq(hw, true);
	return status;
}

void nse_deinit_hw(struct nse_hw *hw)
{
	nse_cleanup_sw_fltr_mgmt(hw);
	nse_sched_cleanup_all(hw);

	if (hw->port_info) {
		if (hw->port_info->sched_info.factor_tbl)
			rte_free(hw->port_info->sched_info.factor_tbl);
		rte_free(hw->port_info);
		hw->port_info = NULL;
	}

	nse_shutdown_adminq(hw, true);
}

static void nse_init_pf_resource_space_info(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);

	/* we already did the check in nse_sanity_check_caps() */
	pf->vsi_space_start = hw->func_caps.first_vsi;
	pf->vsi_space_size = hw->func_caps.last_vsi -
			     hw->func_caps.first_vsi + 1;

	pf->lan_rxq_space_start = hw->func_caps.first_lanrxq;
	pf->lan_rxq_space_size = hw->func_caps.last_lanrxq -
				 hw->func_caps.first_lanrxq + 1;

	pf->lan_txq_space_start = hw->func_caps.first_lantxq;
	pf->lan_txq_space_size = hw->func_caps.last_lantxq -
				 hw->func_caps.first_lantxq + 1;

	if (hw->func_caps.lan_txcq_space_valid) {
		pf->lan_txcq_space_valid = 1;
		pf->lan_txcq_space_start = hw->func_caps.first_lan_txcq;
		pf->lan_txcq_space_size = hw->func_caps.last_lan_txcq -
					  hw->func_caps.first_lan_txcq + 1;
	}

	/* 4096 / 1024 = 4 */
	pf->rss_lut_start = pf->lan_rxq_space_start * NSE_RXQ_RSS_LUT_SCALE;
	pf->rss_lut_size = pf->lan_rxq_space_size * NSE_RXQ_RSS_LUT_SCALE;

	pf->irq_space_start = hw->func_caps.first_irq;
	pf->irq_space_size = hw->func_caps.last_irq -
			     hw->func_caps.first_irq + 1;
}

static int nse_init_pf_sw_conf(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	struct nse_pf_sw_conf *conf;

	conf = &pf->sw_conf;
	memset(conf, 0, sizeof(*conf));

	conf->lan_tx_use_cq = hw->devargs.lan_tx_use_cq;
	conf->lan_tx_use_cq_for_vf = hw->devargs.lan_tx_use_cq_for_vf;
	if (conf->lan_tx_use_cq_for_vf && !conf->lan_tx_use_cq)
		conf->lan_tx_use_cq_for_vf = 0;
	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_TDM_ONLY_CQ_WB)) {
		conf->lan_tx_use_cq = 1;
		conf->lan_tx_use_cq_for_vf = 1;
	}

	/* sanity check */
	if (conf->lan_tx_use_cq &&
	    (!pf->lan_txcq_space_valid || !pf->lan_txcq_space_size)) {
		nse_err(hw, "[%s]LAN-CQ is used, but LAN-CQ space not available", __func__);
		return NSE_ERR_NOT_SUP;
	}

	return 0;
}

static int nse_aq_query_stag_type(struct nse_hw *hw, u16 *stag_ethertype)
{
	struct nse_aq_desc desc;
	int status;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_BASIC,
			      NSE_AQ_OPC_QUERY_STAG_TYPE);

	status = nse_aq_send_cmd(hw, &desc, NULL, 0);
	if (!status)
		*stag_ethertype = le32_to_cpu(desc.param0);

	return status;
}

static int nse_determine_stag_type(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	int status;

	status = nse_aq_query_stag_type(hw, &pf->stag_ethertype);
	if (!status) {
		if (pf->stag_ethertype != ETH_P_8021Q &&
		    pf->stag_ethertype != ETH_P_8021AD)
			status = NSE_ERR_NOT_SUP;
	}

	if (status)
		nse_err_s(hw, status, "FAIL: determine_stag_type()");

	return status;
}

static int nse_aq_lan_set_tso_hsb(struct nse_hw *hw, u64 dma_addr)
{
	struct nse_aqc_set_tso_hsb cmd_buf = {};
	struct nse_aq_desc desc;
	u32 val32;

	dma_addr >>= 12; /* 4KB boundary */

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LAN, NSE_AQ_OPC_SET_TSO_HSB);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_buf.hdr, NSE_VSI_INVAL_ID);

	cmd_buf.reg_id = hw->pcore_pf_id;

	val32 = (dma_addr & UINT32_MAX);
	cmd_buf.hsb_lsb = cpu_to_le32(val32);

	val32 = (dma_addr >> 32);
	cmd_buf.hsb_msb = cpu_to_le32(val32);

	return nse_aq_send_cmd(hw, &desc, &cmd_buf, sizeof(cmd_buf));
}

static void nse_lan_deinit_tso_hsb(struct nse_pf *pf)
{
	pf->tso_hsb_usable = false;
	if (pf->tso_hsb.va)
		nse_free_dma_mem(&pf->tso_hsb);

	memset(&pf->tso_hsb, 0, sizeof(pf->tso_hsb));
}

static void nse_lan_init_tso_hsb(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	u64 tso_hsb_size = 512 * 1024;

	memset(&pf->tso_hsb, 0, sizeof(pf->tso_hsb));

	if (nse_alloc_dma_mem(&pf->tso_hsb, tso_hsb_size)) {
		nse_info(hw, "FAIL to alloc tso_hsb, disable TSO for all VSI of this PF");
		goto fail;
	}

	if (nse_aq_lan_set_tso_hsb(hw, pf->tso_hsb.pa)) {
		nse_info(hw, "FAIL to set tso_hsb to HW, disable TSO for all VSI of this PF");
		goto fail;
	}

	pf->tso_hsb_usable = true;
	return;

fail:
	nse_lan_deinit_tso_hsb(pf);
}

static int
nse_aq_psr_set_ctrl(struct nse_hw *hw, struct nse_aqc_psr_set_ctrl *cmd_buf)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_MISC, NSE_AQ_OPC_PSR_SET_CTRL);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_buf->hdr, NSE_VSI_INVAL_ID);

	return nse_aq_send_cmd(hw, &desc, cmd_buf, sizeof(*cmd_buf));
}

static void nse_udp_tunnels_init(struct nse_pf *pf)
{
	struct nse_aqc_psr_set_ctrl psr_cmd_buf;
	struct nse_hw *hw = nse_pf_hw(pf);

	if (!nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_PSR_SUPPORT_TNL) ||
				      hw->is_mh_dpu_secondary_pf)
		return;

	memset(&psr_cmd_buf, 0, sizeof(psr_cmd_buf));
	psr_cmd_buf.flags = cpu_to_le32(NSE_AQC_PSR_SET_CTRL_FLAG_RPSR |
					NSE_AQC_PSR_SET_CTRL_FLAG_TPSR);
	psr_cmd_buf.dis_or_en = 0; /* dis = 0 */
	psr_cmd_buf.ctrl_type = NSE_AQC_PSR_CTRL_TYPE_VXLAN_UDP;
	if (pf->vxlan_port)
		psr_cmd_buf.port_or_etype = cpu_to_le16(pf->vxlan_port);
	else
		psr_cmd_buf.port_or_etype = cpu_to_le16(4789); /*default*/
	nse_aq_psr_set_ctrl(hw, &psr_cmd_buf);

	psr_cmd_buf.ctrl_type = NSE_AQC_PSR_CTRL_TYPE_VXLAN_GPE_UDP;
	if (pf->vxlan_gpe_port)
		psr_cmd_buf.port_or_etype = cpu_to_le16(pf->vxlan_gpe_port);
	else
		psr_cmd_buf.port_or_etype = cpu_to_le16(4790); /*default*/
	nse_aq_psr_set_ctrl(hw, &psr_cmd_buf);

	psr_cmd_buf.ctrl_type = NSE_AQC_PSR_CTRL_TYPE_GENEVE_UDP;
	if (pf->geneve_port)
		psr_cmd_buf.port_or_etype = cpu_to_le16(pf->geneve_port);
	else
		psr_cmd_buf.port_or_etype = cpu_to_le16(6081); /*default*/
	nse_aq_psr_set_ctrl(hw, &psr_cmd_buf);
}

static void nse_lan_set_tdm_legacy_wb_mode(struct nse_pf *pf)
{
	struct nse_aqc_conf_tdm_legacy_wb_mode cmd = {};
	struct nse_hw *hw = nse_pf_hw(pf);
	struct nse_aq_desc desc;
	int status;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LAN,
			      NSE_AQ_OPC_CONF_TDM_LEGACY_WB_MODE);
	nse_fill_dflt_aq_common_hdr(hw, &cmd.hdr, NSE_VSI_INVAL_ID);

	cmd.rw = 0; /* for write */
	cmd.val = cpu_to_le32(1); /* enable */

	status = nse_aq_send_cmd(hw, &desc, &cmd, sizeof(cmd));
	if (status)
		nse_warn(hw, "%s fail, status=%d, tdm wb perf may be lower a little bit",
			 __func__, status);
}

static int nse_aq_fw_lldp_agent_get_status(struct nse_hw *hw, u32 *st)
{
	struct nse_aqc_fw_lldp_agent_get_status cmd_data = {};
	struct nse_aq_desc desc;
	int ret;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_BASIC,
			      NSE_AQ_OPC_FW_LLDP_AGENT_GET_STATUS);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_data.hdr, NSE_VSI_INVAL_ID);

	ret = nse_aq_send_cmd(hw, &desc, &cmd_data, sizeof(cmd_data));
	if (!ret)
		*st = le32_to_cpu(cmd_data.status);

	return ret;
}

static int nse_aq_fw_lldp_agent_start_stop(struct nse_hw *hw, bool start)
{
	struct nse_aqc_fw_lldp_agent_start_stop cmd_data = {};
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_BASIC,
			      NSE_AQ_OPC_FW_LLDP_AGENT_START_STOP);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_data.hdr, NSE_VSI_INVAL_ID);

	if (start)
		cmd_data.start_or_stop = cpu_to_le32(1);
	else
		cmd_data.start_or_stop = cpu_to_le32(0);

	return nse_aq_send_cmd(hw, &desc, &cmd_data, sizeof(cmd_data));
}

static void nse_init_pf_fw_opt_features(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	u32 st = 0;

	nse_debug(hw, NSE_DBG_SYS, "[%s]probe_remove_state=0x%X",
		  __func__, hw->probe_remove_state);

	if (hw->probe_remove_state != NSE_PROBE_REMOVE_STATE_IN_PROBE)
		return;

	if (!nse_is_fw_fea_set(hw, NSE_FW_FEA_SUPPORT_LLDP))
		return;

	nse_debug(hw, NSE_DBG_SYS, "handle fw-lldp");

	if (!(nse_aq_fw_lldp_agent_get_status(hw, &st))) {
		nse_debug(hw, NSE_DBG_SYS, "fw-lldp-agent status=0x%X", st);
		if (st & FW_LLDP_AGENT_NVM_DEFAULT_RUN)
			nse_set_bit(NSE_PF_FW_LLDP_AGENT_DFLT_ENA, pf->flags);
	}

	nse_aq_fw_lldp_agent_start_stop(hw, false); /* stop */
}

static void nse_deinit_pf_fw_opt_features(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);

	nse_debug(hw, NSE_DBG_SYS, "[%s]probe_remove_state=0x%X",
		  __func__, hw->probe_remove_state);

	if (hw->probe_remove_state != NSE_PROBE_REMOVE_STATE_IN_REMOVE)
		return;

	if (!nse_is_fw_fea_set(hw, NSE_FW_FEA_SUPPORT_LLDP))
		return;

	/* resume fw-lldp-agent after DPDK unloaded */
	if (nse_is_bit_set(NSE_PF_FW_LLDP_AGENT_DFLT_ENA, pf->flags))
		nse_aq_fw_lldp_agent_start_stop(hw, true);
}

int nse_init_pf(struct nse_pf *pf)
{
	int status = NSE_SUCCESS;

	nse_zero_bitmap(pf->flags, NSE_PF_FLAGS_NBITS);

	nse_init_pf_resource_space_info(pf);

	status = nse_init_pf_sw_conf(pf);
	if (status)
		return status;

	status = nse_determine_stag_type(pf);
	if (status)
		return status;

	nse_lan_init_tso_hsb(pf);
	nse_udp_tunnels_init(pf);

	nse_lan_set_tdm_legacy_wb_mode(pf);

	nse_init_pf_fw_opt_features(pf);

	return NSE_SUCCESS;
}

void nse_deinit_pf(struct nse_pf *pf)
{
	nse_lan_deinit_tso_hsb(pf);
	nse_deinit_pf_fw_opt_features(pf);
}

int nse_switch_rpp_set_bypass(struct nse_hw *hw, bool en,
			      u16 vsi_abs_num, u8 ll_tc_map)
{
	struct nse_aqc_switch_rpp_set_bypass buf;
	struct nse_aq_desc desc;
	u32 ll_ctrl;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return NSE_SUCCESS;

	memset(&buf, 0, sizeof(buf));

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH,
			      NSE_AQ_OPC_SWITCH_RPP_SET_BYPASS);
	nse_fill_dflt_aq_common_hdr(hw, &buf.hdr, vsi_abs_num);

	if (en) {
		buf.rpp_bypass = cpu_to_le32(1);
		ll_ctrl = BIT(27) | /* vsi_en = TRUE */
			  NSE_S(vsi_abs_num, 0xFF, 19) | /* vsi */
			  ll_tc_map;
	} else {
		buf.rpp_bypass = cpu_to_le32(0);
		ll_ctrl = 0;
	}

	buf.ll_ctrl_val = cpu_to_le32(ll_ctrl);

	return nse_aq_send_cmd(hw, &desc, &buf, sizeof(buf));
}

static int
nse_aq_read_or_clear_dma_chan_per_vsi_stats(struct nse_hw *hw, u16 vsi_abs_id,
					    u8 read_or_clear,
					    struct nse_aqc_rc_dma_chan_per_vsi_stats *vsi_stats)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LAN,
			      NSE_AQ_OPC_RC_DMA_CHAN_PER_VSI_STATS);
	nse_fill_dflt_aq_common_hdr(hw, &vsi_stats->hdr, vsi_abs_id);

	vsi_stats->read_or_clear = read_or_clear;

	return nse_aq_send_cmd(hw, &desc, vsi_stats, sizeof(*vsi_stats));
}

static int
nse_aq_qos_db_get_stat_cnt(struct nse_hw *hw,
			   struct nse_aqc_qos_db_stat_cnt *db_stat_cnt)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_QOS,
			      NSE_AQ_OPC_QOS_DB_GET_STAT_CNT);
	nse_fill_dflt_aq_common_hdr(hw, &db_stat_cnt->hdr, NSE_VSI_INVAL_ID);

	return nse_aq_send_cmd(hw, &desc, db_stat_cnt, sizeof(*db_stat_cnt));
}


static void
nse_pf_stats_raw_2_normalized_db_stats_amber(struct nse_hw *hw,
					     struct nse_hw_port_stats *dst,
					     struct nse_aqc_qos_db_stat_cnt_amber *db_stat)
{
	int i;

	for (i = 0; i < 8; i++) {
		dst->db_rpb_rx_pkt[i] =
			le32_to_cpu(db_stat->rpb[hw->lan_id].rpb_rx_pkt[i]);
		dst->db_rpb_miss_pkt[i] =
			le32_to_cpu(db_stat->rpb[hw->lan_id].rpb_miss_pkt[i]);
	}

	dst->db_rdb_rx_pkt = le32_to_cpu(db_stat->rdb[hw->chan_id].rdb_rx_pkt);
	dst->db_rdb_drp_pkt = le32_to_cpu(db_stat->rdb[hw->chan_id].rdb_drp_pkt);
	dst->db_rdb_miss_pkt = le32_to_cpu(db_stat->rdb[hw->chan_id].rdb_miss_pkt);
}

static void
nse_pf_stats_raw_2_normalized_db_stats_ms(struct nse_hw_port_stats *dst,
					  struct nse_aqc_qos_db_stat_cnt_ms *db_stat)
{
	int i;

	for (i = 0; i < 9; i++) {
		dst->db_rpb_rx_pkt[i] = le32_to_cpu(db_stat->rpb.rpb_rx_cnt[i]);
		dst->db_rpb_miss_pkt[i] =
			le32_to_cpu(db_stat->rpb.rpb_miss_cnt[i]);
	}

	dst->db_rdb_rx_pkt = le32_to_cpu(db_stat->rdb.rdb_rx_pkt);
	dst->db_rdb_drp_pkt = le32_to_cpu(db_stat->rdb.rdb_drp_pkt);
	dst->db_rdb_miss_pkt = le32_to_cpu(db_stat->rdb.rdb_miss_pkt);
}

static void
nse_pf_stats_raw_2_normalized_amber(struct nse_pf *pf)
{
	struct nse_hw_port_stats *new_ps;
	struct nse_hw *hw = nse_pf_hw(pf);

	new_ps = &pf->stats_new;

	memset(new_ps, 0, sizeof(*new_ps));

	nse_lmac_stats_type1_raw_2_normalized(new_ps,
					      &pf->stats_raw.raw_lmac_stats.stats_type1);
	nse_pf_stats_raw_2_normalized_db_stats_amber(hw, new_ps,
						     &pf->stats_raw.raw_db_stats.amber);
}

static void
nse_pf_stats_raw_2_normalized_ms(struct nse_pf *pf)
{
	struct nse_hw_port_stats *new_ps;

	new_ps = &pf->stats_new;

	memset(new_ps, 0, sizeof(*new_ps));

	nse_lmac_stats_type2_raw_2_normalized(new_ps,
					      &pf->stats_raw.raw_lmac_stats.stats_type2);
	nse_pf_stats_raw_2_normalized_db_stats_ms(new_ps,
						  &pf->stats_raw.raw_db_stats.ms);
}

static void
nse_pf_stats_raw_2_normalized(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);

	if (hw->mac_type == NSE_MAC_TYPE_AMBER)
		nse_pf_stats_raw_2_normalized_amber(pf);
	else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		nse_pf_stats_raw_2_normalized_ms(pf);
}

int
nse_get_pf_stats(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	int status;

	status = nse_aq_lmac_read_stats(hw, &pf->stats_raw.raw_lmac_stats);
	if (status) {
		nse_err_s(hw, status, "aq_lmac_read_stats() fails");
		return status;
	}

	status = nse_aq_qos_db_get_stat_cnt(hw, &pf->stats_raw.raw_db_stats);
	if (status) {
		nse_err_s(hw, status, "aq_qos_db_get_stat_cnt() fails");
		return status;
	}

	nse_pf_stats_raw_2_normalized(pf);

	return 0;
}

static void
nse_per_vsi_hw_stats_raw_2_normalized(struct nse_vsi *vsi)
{
	struct nse_aqc_rc_dma_chan_per_vsi_stats *src =
					&vsi->hw_stats_raw.raw_vsi_stats;
	struct nse_vsi_hw_stats *dst = &vsi->hw_stats_new;

	dst->rx_drop_err =
		RDM_VSI_DROP_ERR_CNT(le32_to_cpu(src->rdm_vsi_drop_err));
	dst->rx_drop_no_desc =
		RDM_VSI_DROP_ERR_NO_DESC_CNT(le32_to_cpu(src->rdm_vsi_drop_err));
	dst->rx_dpkt = ((u64)le32_to_cpu(src->rdm_vsi_dpkt_lo)) |
		       ((u64)le32_to_cpu(src->rdm_vsi_dpkt_hi) << 32);
	dst->rx_goct = ((u64)le32_to_cpu(src->rdm_vsi_goct_lo)) |
		       ((u64)le32_to_cpu(src->rdm_vsi_goct_hi) << 32);
	dst->rx_gpkt = ((u64)le32_to_cpu(src->rdm_vsi_gpkt_lo)) |
		       ((u64)le32_to_cpu(src->rdm_vsi_gpkt_hi) << 32);
	dst->rx_mpkt = ((u64)le32_to_cpu(src->rdm_vsi_mpkt_lo)) |
		       ((u64)le32_to_cpu(src->rdm_vsi_mpkt_hi) << 32);
	dst->rx_bpkt = ((u64)le32_to_cpu(src->rdm_vsi_bpkt_lo)) |
		       ((u64)le32_to_cpu(src->rdm_vsi_bpkt_hi) << 32);

	dst->rx_upkt = 0;
	if (dst->rx_gpkt > (dst->rx_mpkt + dst->rx_bpkt))
		dst->rx_upkt = dst->rx_gpkt - dst->rx_mpkt - dst->rx_bpkt;

	dst->tx_gptc = ((u64)le32_to_cpu(src->tdm_vsi_gptc_lo)) |
		       ((u64)le32_to_cpu(src->tdm_vsi_gptc_hi) << 32);
	dst->tx_gotc = ((u64)le32_to_cpu(src->tdm_vsi_gotc_lo)) |
		       ((u64)le32_to_cpu(src->tdm_vsi_gotc_hi) << 32);
	dst->tx_dptc = ((u64)le32_to_cpu(src->tdm_vsi_dptc_lo)) |
		       ((u64)le32_to_cpu(src->tdm_vsi_dptc_hi) << 32);
	dst->tx_mptc = ((u64)le32_to_cpu(src->tdm_vsi_mptc_lo)) |
		       ((u64)le32_to_cpu(src->tdm_vsi_mptc_hi) << 32);
	dst->tx_bptc = ((u64)le32_to_cpu(src->tdm_vsi_bptc_lo)) |
		       ((u64)le32_to_cpu(src->tdm_vsi_bptc_hi) << 32);

	dst->tx_uptc = 0;
	if (dst->tx_gptc > (dst->tx_mptc + dst->tx_bptc))
		dst->tx_uptc = dst->tx_gptc - dst->tx_mptc - dst->tx_bptc;
}

int
nse_get_vsi_stats(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	status = nse_aq_read_or_clear_dma_chan_per_vsi_stats(hw,
							     vsi->vsi_abs_num,
							     1,
							     &vsi->hw_stats_raw.raw_vsi_stats);
	if (status) {
		nse_err_s(hw, status, "read_dma_chan_per_vsi_stats() fails");
		return status;
	}

	nse_per_vsi_hw_stats_raw_2_normalized(vsi);

	return 0;
}