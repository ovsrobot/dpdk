/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_ETHDEV_H_
#define _NSE_ETHDEV_H_

struct nse_adapter_init_param {
	bool in_probe_first;
};

/**
 * Structure to store private data for each PF/VF instance.
 */
struct nse_adapter {
	/* Common for both PF and VF */
	struct nse_hw hw;
};

#endif /* _NSE_ETHDEV_H_ */
