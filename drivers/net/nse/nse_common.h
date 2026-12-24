/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_COMMON_H_
#define _NSE_COMMON_H_

bool nse_check_sq_alive(struct nse_hw *hw, struct nse_aqm_ring *sq);
int nse_aq_send_cmd(struct nse_hw *hw, struct nse_aq_desc *desc,
		    void *buf, u16 buf_size);
int nse_init_adminq(struct nse_hw *hw);
void nse_shutdown_adminq(struct nse_hw *hw, bool drv_unloading);
int nse_init_hw(struct nse_hw *hw);
void nse_deinit_hw(struct nse_hw *hw);

#endif /* _NSE_COMMON_H_ */
