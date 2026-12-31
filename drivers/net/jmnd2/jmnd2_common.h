/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_COMMON_H_
#define _JMND2_COMMON_H_

#include "ethdev_driver.h"
#include "jmnd2_dev_cmds.h"

struct jmnd_cmd_channel *
jmnd2_get_cmd_channel(struct rte_eth_dev *dev);

int
jmnd2_set_eswitch_mode(struct rte_eth_dev *dev,
		       uint16_t eswitch_mode);

#endif
