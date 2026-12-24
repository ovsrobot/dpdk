/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_TYPE_H_
#define _NSE_TYPE_H_

#include "nse_osdep.h"

enum nse_probe_remove_state {
	NSE_PROBE_REMOVE_STATE_IN_PROBE  = 1,  /* in probe_first, not probe_again */
	NSE_PROBE_REMOVE_STATE_IN_REMOVE = 2,
};

/* Port hardware description */
struct nse_hw {
	u8 *hw_addr;

	/* pci info */
	u16 device_id;
	u16 vendor_id;
	u16 subsystem_device_id;
	u16 subsystem_vendor_id;

	unsigned int probe_remove_state;
};

#endif /* _NSE_TYPE_H_ */
