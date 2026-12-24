/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_LOGS_H_
#define _NSE_LOGS_H_

extern int nse_logtype_init;
extern int nse_logtype_driver;

#define RTE_LOGTYPE_NSE_INIT nse_logtype_init
#define PMD_INIT_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, NSE_INIT, "%s(): ", __func__, __VA_ARGS__)

#define RTE_LOGTYPE_NSE_DRIVER nse_logtype_driver
#define PMD_DRV_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, NSE_DRIVER, "%s(): ", __func__, __VA_ARGS__)

#define PMD_INIT_FUNC_TRACE() PMD_INIT_LOG(DEBUG, " >>")

#ifdef RTE_ETHDEV_DEBUG_RX
extern int nse_logtype_rx;
#define RTE_LOGTYPE_NSE_RX nse_logtype_rx
#define PMD_RX_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, NSE_RX, "%s(): ", __func__, __VA_ARGS__)
#else
#define PMD_RX_LOG(...) do { } while (0)
#endif

#ifdef RTE_ETHDEV_DEBUG_TX
extern int nse_logtype_tx;
#define RTE_LOGTYPE_NSE_TX nse_logtype_tx
#define PMD_TX_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, NSE_TX, "%s(): ", __func__, __VA_ARGS__)
#else
#define PMD_TX_LOG(...) do { } while (0)
#endif

#endif /* _NSE_LOGS_H_ */
