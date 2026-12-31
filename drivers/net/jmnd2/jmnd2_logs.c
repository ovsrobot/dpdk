/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <rte_log.h>

#include "jmnd2_logs.h"

int jmnd2_logtype_init;
int jmnd2_logtype_driver;

RTE_LOG_REGISTER_SUFFIX(jmnd2_logtype_init, init, INFO);
RTE_LOG_REGISTER_SUFFIX(jmnd2_logtype_driver, driver, INFO);
