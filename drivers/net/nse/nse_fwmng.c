/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_osdep.h"
#include "nse_type.h"
#include "nse_fwmng.h"
#include "nse_hw_reg.h"

void nse_fwmng_clear_rsp(struct nse_hw *hw, bool fwmng_locked, unsigned int clear_rsp_op)
{
	u32 rsp;

	if (!fwmng_locked)
		nse_acquire_lock(&hw->fwmng_lock);

	if (clear_rsp_op == NSE_FWMNG_CLEAR_RSP_VALID_ONLY) {
		/* clear NSE_REG_RSP_VLD_M, but keep reset of data */
		rsp = rd32(hw, NSE_REG_RSP);
		rsp &= ~(NSE_REG_RSP_VLD_M);
		wr32(hw, NSE_REG_RSP, rsp);
	} else if (clear_rsp_op == NSE_FWMNG_CLEAR_RSP_ONLY) {
		/* clear register: RSP, but keep reset of RSP_BUF[0 - 3] */
		wr32(hw, NSE_REG_RSP, 0);
	} else if (clear_rsp_op == NSE_FWMNG_CLEAR_RSP_ALL) {
		wr32(hw, NSE_REG_RSP, 0);
		wr32(hw, NSE_REG_RSP_BUF(0), 0);
		wr32(hw, NSE_REG_RSP_BUF(1), 0);
		wr32(hw, NSE_REG_RSP_BUF(2), 0);
		wr32(hw, NSE_REG_RSP_BUF(3), 0);
	}

	if (!fwmng_locked)
		nse_release_lock(&hw->fwmng_lock);
}
