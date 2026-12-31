/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_COMMON_LOGS_H_
#define _JMND2_COMMON_LOGS_H_

#include <rte_log.h>

extern int jmnd2_common_logtype;
#define RTE_LOGTYPE_JMND2_COMMON jmnd2_common_logtype

#define JMND2_COMMON_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, JMND2_COMMON, "%s(): ", __func__, __VA_ARGS__)

#endif /* _JMND2_COMMON_LOGS_H_ */
