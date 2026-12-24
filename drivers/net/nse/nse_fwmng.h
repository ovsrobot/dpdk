/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_FWMNG_H
#define _NSE_FWMNG_H

#define NSE_FWMNG_CLEAR_RSP_VALID_ONLY		BIT(0)
#define NSE_FWMNG_CLEAR_RSP_ONLY		BIT(1)
#define NSE_FWMNG_CLEAR_RSP_ALL			BIT(2)

void nse_fwmng_clear_rsp(struct nse_hw *hw, bool fwmng_locked, u32 clear_rsp_op);

#endif /* _NSE_FWMNG_H */
