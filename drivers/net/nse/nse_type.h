/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_TYPE_H_
#define _NSE_TYPE_H_

#include "nse_osdep.h"
#include "nse_adminq.h"
#include "nse_aqm.h"

#define DRV_VERSION_MAJOR	0
#define DRV_VERSION_MINOR	1
#define DRV_VERSION_MINI	0
#define DRV_VERSION_PATCH	0
#define DRV_VERSION_BUILD	0

#define NSE_HIGH_RESET_WAIT_TIMEOUT_BASE	2000	/* 2000 x 10 ms = 20 s */
#define NSE_PF_RESET_WAIT_TIMEOUT_BASE		1000	/* 1000 x 10 ms = 10 s */
#define NSE_RESET_WAIT_TICK			10	/* ms */

enum nse_probe_remove_state {
	NSE_PROBE_REMOVE_STATE_IN_PROBE  = 1,  /* in probe_first, not probe_again */
	NSE_PROBE_REMOVE_STATE_IN_REMOVE = 2,
};

struct nse_devargs {
	u32 timeout_scale;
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
	struct nse_devargs devargs;

	/* pci info */
	u16 device_id;
	u16 vendor_id;
	u16 subsystem_device_id;
	u16 subsystem_vendor_id;
	struct nse_bus_info bus;

	unsigned int probe_remove_state;

	struct nse_lock fwmng_lock; /* for serializing fwmng */
	struct nse_aqc_xchg_ver_fw_ver fw_ver;
	bool refused_by_fw;

	bool high_reset_ongoing;
	u16 reset_wait_flags_mask;

	struct nse_aqm adminq; /* Also use it to acchieve PF mailboxq */
};

#endif /* _NSE_TYPE_H_ */
