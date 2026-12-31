/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */

#include <errno.h>
#include <string.h>

#include <eal_export.h>
#include <rte_spinlock.h>

#include "jmnd2_common_chl.h"
#include "jmnd2_common_logs.h"

/* jmnd cmd send
 * b: block
 * c: copy
 * r: raw
 */
RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_send_bcr)
int
jmnd2_cmd_send_bcr(struct jmnd_cmd_channel *channel,
		  void *input, uint32_t input_len,
		  void *output, uint32_t *out_len)
{
	int32_t ret;

	rte_spinlock_lock(&channel->lock);

	ret = jmnd2_cmd_send(channel, input, input_len, *out_len);

	if (ret != 0) {
		JMND2_COMMON_LOG(WARNING, "cmd send error!");
		rte_spinlock_unlock(&channel->lock);
		jmnd2_cmd_set_status_and_error_type(output,
						   CMD_SEND_STAT_SEND_ERR, 0);
		return -EIO;
	}
	ret = jmnd2_cmd_poll_result(channel, output, (int32_t *)out_len);
	if (ret != 0) {
		JMND2_COMMON_LOG(WARNING, "cmd poll result err %d!", ret);
		ret = -EIO;
	}

	rte_spinlock_unlock(&channel->lock);

	return ret;
}

int
jmnd2_cmd_internal(struct jmnd_cmd_channel *cmd_channel,
		  uint16_t cmd_id, uint16_t cmd_op,
		  void *input, uint32_t input_len,
		  void *output, uint32_t expect_out_len)
{
	int ret;
	uint32_t out_len = expect_out_len;
	struct jmnd_cmd_input_header *in_hdr = NULL;
	struct jmnd_cmd_output_header *out_hdr = NULL;

	in_hdr = (struct jmnd_cmd_input_header *)input;
	out_hdr = (struct jmnd_cmd_output_header *)output;

	memset(output, 0, expect_out_len);
	in_hdr->command_id = cmd_id;
	in_hdr->command_op = cmd_op;

	ret = jmnd2_cmd_send_bcr(cmd_channel, input, input_len, output, &out_len);
	if (ret) {
		JMND2_COMMON_LOG(WARNING, "send cmd 0x%x, op %u err %d", cmd_id, cmd_op, ret);
		return ret;
	}

	if (out_hdr->status) {
		JMND2_COMMON_LOG(WARNING, "cmd 0x%x, op %u return status %u, err_type %u",
			     cmd_id, cmd_op, out_hdr->status, out_hdr->error_type);
		return -EIO;
	}

	if (out_len != expect_out_len) {
		JMND2_COMMON_LOG(WARNING, "cmd 0x%x, op %u out len %u != expected len %u",
			     cmd_id, cmd_op, out_len, expect_out_len);
		return -EBADMSG;
	}

	return 0;
}
