/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_TYPE_H_
#define _NSE_TYPE_H_

#include "nse_osdep.h"

enum nse_probe_remove_state {
	NSE_PROBE_REMOVE_STATE_IN_PROBE  = 1,  /* in probe_first, not probe_again */
	NSE_PROBE_REMOVE_STATE_IN_REMOVE = 2,
};

/* Bus parameters */
struct nse_bus_info {
	u16 device;
	u8 func;
	u8 bus_num;
};

/* Port hardware description */
struct nse_hw {
	u8 *hw_addr;

	u64 debug_mask; /* NSE_DBG_XXX */

	/* pci info */
	u16 device_id;
	u16 vendor_id;
	u16 subsystem_device_id;
	u16 subsystem_vendor_id;
	struct nse_bus_info bus;

	unsigned int probe_remove_state;
};

#endif /* _NSE_TYPE_H_ */
