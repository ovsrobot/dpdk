/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_LOGS_H_
#define _JMND2_LOGS_H_

#include <rte_log.h>

extern int jmnd2_logtype_init;
#define RTE_LOGTYPE_JMND2_INIT jmnd2_logtype_init
extern int jmnd2_logtype_driver;
#define RTE_LOGTYPE_JMND2_DRIVER jmnd2_logtype_driver

#define JMND2_INIT_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, JMND2_INIT, "%s(): ", __func__, __VA_ARGS__)

#define JMND2_INIT_LOG_RAW(level, ...) \
	RTE_LOG_LINE(level, JMND2_INIT, __VA_ARGS__)

#define JMND2_INIT_FUNC_TRACE() JMND2_INIT_LOG(DEBUG, ">>")

#define JMND2_DRV_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, JMND2_DRIVER, "%s(): ", __func__, __VA_ARGS__)

#define JMND2_RX_LOG(level, ...) \
	RTE_LOG_DP_LINE_PREFIX(level, JMND2_DRIVER, "%s() rx: ", __func__, __VA_ARGS__)

#define JMND2_TX_LOG(level, ...) \
	RTE_LOG_DP_LINE_PREFIX(level, JMND2_DRIVER, "%s() tx: ", __func__, __VA_ARGS__)

#define JMND2_EVT_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, JMND2_DRIVER, "%s() evt: ", __func__, __VA_ARGS__)

#endif /* _JMND2_LOGS_H_ */
