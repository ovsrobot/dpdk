/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_FW_CONF_H
#define _NSE_FW_CONF_H

enum nse_fw_fea_flags {
	NSE_FW_FEA_SUPPORT_DDP,
	NSE_FW_FEA_SUPPORT_NSCI,
	NSE_FW_FEA_SUPPORT_LLDP,
	NSE_FW_FEA_FLAGS_NBITS	/* must be last */
};

struct nse_fw_conf {
	nse_declare_bitmap(fw_fea, NSE_FW_FEA_FLAGS_NBITS);
};

#endif /* _NSE_FW_CONF_H */
