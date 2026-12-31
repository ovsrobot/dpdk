/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_ETHDEV_H_
#define _JMND2_ETHDEV_H_
#include "ethdev_driver.h"
#include "jmnd2.h"

int jmnd2_get_dev_attr(struct rte_eth_dev *dev);
int jmnd2_vport_ctx_clean(struct rte_eth_dev *dev);
#endif
