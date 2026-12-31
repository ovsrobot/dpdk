/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_STATS_H_
#define _JMND2_STATS_H_

#include <ethdev_driver.h>
#include <rte_ethdev.h>

int jmnd2_stats_get(struct rte_eth_dev *dev, struct rte_eth_stats *stats,
		struct eth_queue_stats *qstats);
int jmnd2_stats_reset(struct rte_eth_dev *dev);
#endif
