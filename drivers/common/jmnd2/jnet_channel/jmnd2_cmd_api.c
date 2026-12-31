/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */

#include <stdio.h>
#include <stdlib.h>

#include <rte_spinlock.h>
#include <rte_string_fns.h>

#include "jmnd2_cmd_api.h"
#include "jmnd2_common_logs.h"

void
jmnd2_cmd_set_status_and_error_type(void *out_data,
				   uint8_t status,
				   uint32_t error_type)
{
	struct jmnd_cmd_output_header *out_header;

	out_header = (struct jmnd_cmd_output_header *)out_data;
	out_header->status = status;
	out_header->error_type = error_type;
}

static const struct jmnd_cmd_channel_ops *g_ops_table[JMND_CMD_CHANNEL_MAX];

void
jmnd2_cmd_channel_register(jmnd_cmd_channel_type_t type,
			  const struct jmnd_cmd_channel_ops *ops)
{
	if (type >= JMND_CMD_CHANNEL_MAX)
		return;

	g_ops_table[type] = ops;
}

static const struct jmnd_cmd_channel_ops *
jmnd_cmd_get_channel_ops(jmnd_cmd_channel_type_t type)
{
	if (type >= JMND_CMD_CHANNEL_MAX || !g_ops_table[type]) {
		JMND2_COMMON_LOG(WARNING, "unsupported channel type %u!", type);
		return NULL;
	}

	return g_ops_table[type];
}

struct jmnd_cmd_channel *
jmnd2_cmd_channel_create(const char *name,
			struct jmnd_cmd_channel_param *param)
{
	const struct jmnd_cmd_channel_ops *ops = jmnd_cmd_get_channel_ops(param->channel_type);
	struct jmnd_cmd_channel *channel = NULL;
	int ret;

	if (ops == NULL)
		return NULL;

	channel = calloc(1, sizeof(*channel));
	if (channel == NULL) {
		JMND2_COMMON_LOG(WARNING, "failed to alloc memory for channel %s", name);
		return NULL;
	}

	if (strlcpy(channel->name, name, sizeof(channel->name)) >=
	    sizeof(channel->name)) {
		JMND2_COMMON_LOG(WARNING, "channel %s namesize err", name);
		goto ERR;
	}

	channel->type = param->channel_type;
	ret = ops->init(channel, param);
	if (ret)
		goto ERR;
	channel->ops = *ops;
	rte_spinlock_init(&channel->lock);
	return channel;

ERR:
	free(channel);
	return NULL;
}

int32_t
jmnd2_cmd_channel_destroy(struct jmnd_cmd_channel *channel)
{
	struct jmnd_cmd_channel_ops *ops = NULL;
	int32_t ret;

	if (!channel) {
		JMND2_COMMON_LOG(WARNING, "cannot destroy NULL channel");
		return -1;
	}
	ops = &channel->ops;
	ret = ops->cleanup(channel);
	free(channel);
	return ret;
}

int32_t
jmnd2_cmd_send(struct jmnd_cmd_channel *channel, char *cmd_data,
	      int32_t cmd_data_size, int32_t result_buf_size)
{
	return channel->ops.send_cpy(channel, cmd_data, cmd_data_size, result_buf_size);
}

int32_t
jmnd2_cmd_poll_result(struct jmnd_cmd_channel *channel, char *result_addr,
		     int32_t *result_length)
{
	/* The command path has a single entry, its ID is always 0. */
	return channel->ops.poll_result(channel, 0, result_addr, result_length);
}
