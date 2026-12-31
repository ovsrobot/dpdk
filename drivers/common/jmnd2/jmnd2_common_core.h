/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_COMMON_CORE_H_
#define _JMND2_COMMON_CORE_H_

#include <stdbool.h>
#include <stdint.h>

#include <rte_compat.h>

#include "jmnd2_common_logs.h"
#include "jmnd2_common_priv.h"

#define JMND_MAGIC_NUM		0xdeadbeef

bool
jmnd2_dev_is_pci(const struct rte_device *dev);

__rte_internal
int
jmnd2_class_driver_register(struct jmnd_class_driver *driver);

__rte_internal
void
jmnd2_common_init(void);

#endif /* _JMND2_COMMON_CORE_H_ */
