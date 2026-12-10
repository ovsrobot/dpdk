/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2017-2026 NXP
 */

#ifndef _DPAA2_PMD_LOGS_H_
#define _DPAA2_PMD_LOGS_H_

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <rte_common.h>
#include <rte_hexdump.h>
#include <rte_log.h>

extern int dpaa2_logtype_pmd;
#define RTE_LOGTYPE_DPAA2_NET dpaa2_logtype_pmd

#define DPAA2_PMD_LOG(level, ...) \
	RTE_LOG_LINE(level, DPAA2_NET, __VA_ARGS__)

#define DPAA2_PMD_DEBUG(...) \
	RTE_LOG_LINE_PREFIX(DEBUG, DPAA2_NET, "%s(): ", __func__, __VA_ARGS__)

#define PMD_INIT_FUNC_TRACE() DPAA2_PMD_DEBUG(">>")

#define DPAA2_PMD_CRIT(fmt, ...) \
	DPAA2_PMD_LOG(CRIT, fmt, ## __VA_ARGS__)
#define DPAA2_PMD_INFO(fmt, ...) \
	DPAA2_PMD_LOG(INFO, fmt, ## __VA_ARGS__)
#define DPAA2_PMD_ERR(fmt, ...) \
	DPAA2_PMD_LOG(ERR, fmt, ## __VA_ARGS__)
#define DPAA2_PMD_WARN(fmt, ...) \
	DPAA2_PMD_LOG(WARNING, fmt, ## __VA_ARGS__)

/* DP Logs, toggled out at compile time if level lower than current level */
#define DPAA2_PMD_DP_LOG(level, ...) \
	RTE_LOG_DP_LINE(level, DPAA2_NET, __VA_ARGS__)

#define DPAA2_PMD_DP_DEBUG(fmt, ...) \
	DPAA2_PMD_DP_LOG(DEBUG, fmt, ## __VA_ARGS__)
#define DPAA2_PMD_DP_INFO(fmt, ...) \
	DPAA2_PMD_DP_LOG(INFO, fmt, ## __VA_ARGS__)
#define DPAA2_PMD_DP_WARN(fmt, ...) \
	DPAA2_PMD_DP_LOG(WARNING, fmt, ## __VA_ARGS__)

static inline __rte_format_printf(1, 2) void
dpaa2_dump_print(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	rte_vlog(RTE_LOG_NOTICE, dpaa2_logtype_pmd, fmt, ap);
	va_end(ap);
}

#define DPAA2_DUMP_BYTES_PER_LINE 16

/* A NULL stream selects NOTICE logging; an explicit stream bypasses logging. */
static __rte_always_inline void
dpaa2_dump_hex_print(FILE *f, const char *title, const void *data, uint32_t len)
{
	const uint8_t *buf = data;
	char line[DPAA2_DUMP_BYTES_PER_LINE * 3 + 1];
	uint32_t i, j;
	int pos;

	if (f) {
		rte_hexdump(f, title, data, len);
		return;
	}

	if (title)
		dpaa2_dump_print("%s\n", title);

	for (i = 0; i < len; i += j) {
		pos = 0;
		for (j = 0; j < DPAA2_DUMP_BYTES_PER_LINE && j < len - i; j++)
			pos += snprintf(line + pos, sizeof(line) - pos, "%02x ", buf[i + j]);
		line[pos - 1] = '\0';
		dpaa2_dump_print("%s\n", line);
	}
}
#endif /* _DPAA2_PMD_LOGS_H_ */
