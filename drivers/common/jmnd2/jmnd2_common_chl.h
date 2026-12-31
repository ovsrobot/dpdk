/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_COMMON_CHL_H_
#define _JMND2_COMMON_CHL_H_

#include <stdint.h>

#include <rte_compat.h>

#include "jmnd2_cmd_api.h"

__rte_internal
int
jmnd2_cmd_send_bcr(struct jmnd_cmd_channel *channel, void *input, uint32_t input_len, void *output,
		uint32_t *out_len);

int
jmnd2_cmd_internal(struct jmnd_cmd_channel *cmd_channel,
		  uint16_t cmd_id, uint16_t cmd_op,
		  void *input, uint32_t input_len,
		  void *output, uint32_t expect_out_len);
#endif
