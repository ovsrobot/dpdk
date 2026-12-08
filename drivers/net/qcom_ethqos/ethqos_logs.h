/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 Qualcomm Technologies, Inc.
 */

#ifndef _ETHQOS_LOGS_H_
#define _ETHQOS_LOGS_H_

#include <rte_log.h>

extern int ethqos_logtype_pmd;
#define RTE_LOGTYPE_ETHQOS_NET ethqos_logtype_pmd

#define ETHQOS_PMD_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, ETHQOS_NET, "%s()", __func__, __VA_ARGS__)

#define ETHQOS_PMD_DEBUG(fmt, ...) \
	ETHQOS_PMD_LOG(DEBUG, fmt, ## __VA_ARGS__)
#define ETHQOS_PMD_ERR(fmt, ...) \
	ETHQOS_PMD_LOG(ERR, fmt, ## __VA_ARGS__)
#define ETHQOS_PMD_INFO(fmt, ...) \
	ETHQOS_PMD_LOG(INFO, fmt, ## __VA_ARGS__)
#define ETHQOS_PMD_WARN(fmt, ...) \
	ETHQOS_PMD_LOG(WARNING, fmt, ## __VA_ARGS__)

#endif /* _ETHQOS_LOGS_H_ */
