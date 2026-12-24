/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_osdep.h"
#include "nse_hw_reg.h"
#include "nse_status.h"
#include "nse_type.h"
#include "nse_logs.h"
#include "nse_fwmng.h"
#include "nse_common.h"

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

static int
nse_clear_pf_cfg(struct nse_hw *hw)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, NSE_AQ_OPC_CLEAR_PF_CFG);

	return nse_aq_send_cmd(hw, &desc, NULL, 0);
}

/**
 * nse_init_hw - main hardware initialization routine
 * @hw: pointer to the hardware structure
 */
int nse_init_hw(struct nse_hw *hw)
{
	int status;

	PMD_INIT_FUNC_TRACE();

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

	status = nse_clear_pf_cfg(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to clear pf cfg");
		goto err_shutdown_adminq;
	}

	return NSE_SUCCESS;

err_shutdown_adminq:
	nse_shutdown_adminq(hw, true);
	return status;
}

void nse_deinit_hw(struct nse_hw *hw)
{
	nse_shutdown_adminq(hw, true);
}
