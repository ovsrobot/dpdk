/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_FWMNG_H
#define _NSE_FWMNG_H

#define NSE_FWMNG_CMD_CODE(category, subcode) (((category) << 4) | (subcode))
#define NSE_FWMNG_CMD_REQ_RSP_GET_ID(reg)	((reg) & 0x7F) /* 7 bits [0:6] */

enum nse_fwmng_cmd_category {
	NSE_FWMNG_CMD_CATEGORY_RESET			= 0x4,
	NSE_FWMNG_CMD_CATEGORY_MAX			= 0x7,
};

enum nse_fwmng_cmd_category_high_reset_subcodes {
	NSE_FWMNG_CMD_HIGH_RESET			= 0x0,
	NSE_FWMNG_CMD_AQM_ERROR				= 0x2,
};

#define NSE_FWMNG_CMD_HIGH_RESET \
	NSE_FWMNG_CMD_CODE(NSE_FWMNG_CMD_CATEGORY_RESET, NSE_FWMNG_CMD_HIGH_RESET)

struct nse_fwmng_cmd_rsp_generic {
	u32 rsp;
	u32 rsp_buf[4];
};

typedef struct nse_fwmng_cmd_req_generic nse_fwmng_cmd_req_generic_t;
typedef struct nse_fwmng_cmd_rsp_generic nse_fwmng_cmd_rsq_generic_t;

#define NSE_FWMNG_CLEAR_RSP_VALID_ONLY		BIT(0)
#define NSE_FWMNG_CLEAR_RSP_ONLY		BIT(1)
#define NSE_FWMNG_CLEAR_RSP_ALL			BIT(2)

void nse_fwmng_clear_rsp(struct nse_hw *hw, bool fwmng_locked, u32 clear_rsp_op);
void nse_fwmng_read_clear_rsp(struct nse_hw *hw,
			      nse_fwmng_cmd_rsq_generic_t *cmd_rsp,
			      bool fwmng_locked,
			      unsigned int clear_rsp_op);

#endif /* _NSE_FWMNG_H */
