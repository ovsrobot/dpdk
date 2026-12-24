/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_osdep.h"
#include "nse_status.h"
#include "nse_type.h"
#include "nse_logs.h"
#include "nse_fwmng.h"
#include "nse_common.h"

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

	status = nse_init_adminq(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL to init Adminq");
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
