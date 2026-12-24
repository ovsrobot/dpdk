/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_LOGS_H_
#define _NSE_LOGS_H_

#include <inttypes.h>
#include <rte_log.h>

#include "nse_status.h"

extern int nse_logtype_init;
extern int nse_logtype_driver;

#define RTE_LOGTYPE_NSE_INIT nse_logtype_init
#define PMD_INIT_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, NSE_INIT, "%s(): ", __func__, __VA_ARGS__)

#define RTE_LOGTYPE_NSE_DRIVER nse_logtype_driver
#define PMD_DRV_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, NSE_DRIVER, "%s(): ", __func__, __VA_ARGS__)

#define PMD_INIT_FUNC_TRACE() PMD_INIT_LOG(DEBUG, " >>")

#define nse_log(h, level, ...) \
do { \
	struct nse_hw *hw_ = (h);                                     \
	if (hw_ == NULL) {                                            \
		RTE_LOG_LINE(level, NSE_DRIVER, "nse: " __VA_ARGS__); \
	} else {                                                      \
		RTE_LOG_LINE_PREFIX(level, NSE_DRIVER,                \
				    "nse %02x:%02x.%x: ",             \
				    hw_->bus.bus_num RTE_LOG_COMMA    \
				    hw_->bus.device RTE_LOG_COMMA     \
				    hw_->bus.func,                    \
				    __VA_ARGS__);                     \
	} \
} while (0)

#define nse_info(hw, ...) nse_log(hw, INFO, __VA_ARGS__)
#define nse_warn(hw, ...) nse_log(hw, WARNING, __VA_ARGS__)
#define nse_err(hw, ...) nse_log(hw, ERR, __VA_ARGS__)

/* Error logging with status */
#define nse_err_s(h, s, fmt, ...) \
do { \
	struct nse_hw *hw_ = (h);                                        \
	if (hw_ == NULL) {                                               \
		RTE_LOG_LINE(ERR, NSE_DRIVER,                            \
			     "nse : " fmt ", status=%d(%s)",             \
			     ##__VA_ARGS__, s, nse_stat_str(s));         \
	} else {                                                         \
		RTE_LOG_LINE(ERR, NSE_DRIVER,                            \
			     "nse %02x:%02x.%x: " fmt ", status=%d(%s)", \
			     hw_->bus.bus_num, hw_->bus.device,          \
			     hw_->bus.func,                              \
			     ##__VA_ARGS__, s, nse_stat_str(s));         \
	} \
} while (0)

#define nse_debug(h, m, ...) \
do { \
	struct nse_hw *hw_ = (h);                                     \
	if (hw_ == NULL) {                                            \
		RTE_LOG_LINE(DEBUG, NSE_DRIVER, "nse: " __VA_ARGS__); \
	} else if (((m) & hw_->debug_mask)) {                         \
		RTE_LOG_LINE_PREFIX(DEBUG, NSE_DRIVER,                \
				    "nse %02x:%02x.%x: ",             \
				    hw_->bus.bus_num RTE_LOG_COMMA    \
				    hw_->bus.device RTE_LOG_COMMA     \
				    hw_->bus.func,                    \
				    __VA_ARGS__);                     \
	} \
} while (0)

/*
 * Function entry trace.  Printed only when the caller's mask bit is
 * enabled in the hw_debug_mask devarg.
 */
#define nse_ftrace(h, m) \
	nse_debug((h), (m), "[%s]", __func__)

#define nse_debug_array(hw, type, buf, len) \
do { \
	struct nse_hw *hw_l = hw;                      \
	u16 len_l = len;                               \
	u8 *buf_l = buf;                               \
	int i;                                         \
\
	for (i = 0; i < len_l; i += 8)                 \
		nse_debug(hw_l, type,                  \
			  "0x%04X  0x%016" PRIx64,     \
			  i, *((u64 *)((buf_l) + i))); \
} while (0)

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
