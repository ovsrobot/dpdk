/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_io.h>
#include <rte_lcore.h>
#include <rte_memzone.h>

#include "jmnd2_cmd_api.h"
#include "jmnd2_common_logs.h"

#define JMND_BYTE2DW(x) ((uint32_t)(((uint64_t)(x) + 3) >> 2))
#define JMND_DW2BYTE(x) ((x) << 2)

static uint8_t
jmnd_xor(const uint8_t *start, uint32_t size)
{
	uint8_t result = start[0];

	for (uint32_t i = 1; i < size; i++)
		result = result ^ start[i];

	return result;
}

/* sub func */
static void
jmnd_bar_write_by_8bytes(const void *from, volatile void *to, size_t size)
{
	const uint8_t *src = from;
	volatile uint8_t *dest = to;
	uint64_t val;
	size_t i;

	for (i = 0; i + sizeof(val) <= size; i += sizeof(val)) {
		memcpy(&val, src + i, sizeof(val));
		rte_write64(val, dest + i);
	}

	for (; i < size; i++)
		rte_write8(src[i], dest + i);
}

static void
jmnd_bar_read_by_8bytes(const volatile void *from, void *to, size_t size)
{
	const volatile uint8_t *src = from;
	uint8_t *dest = to;
	uint64_t val;
	size_t i;

	for (i = 0; i + sizeof(val) <= size; i += sizeof(val)) {
		val = rte_read64(src + i);
		memcpy(dest + i, &val, sizeof(val));
	}

	for (; i < size; i++)
		dest[i] = rte_read8(src + i);
}

static void
jmnd_memset_zero_by_8bytes(volatile void *to, size_t size)
{
	volatile uint8_t *dest = to;
	size_t i;

	for (i = 0; i + sizeof(uint64_t) <= size; i += sizeof(uint64_t))
		rte_write64(0, dest + i);

	for (; i < size; i++)
		rte_write8(0, dest + i);
}

static struct jmnd_cmd_entry_item *
jmnd_entry_list_init(struct jmnd_cmd_entry *entry_base,
		     struct jmnd_cmd_channel *channel, int32_t entry_num)
{
	struct jmnd_cmd_entry_item *head_item = NULL;
	struct jmnd_cmd_entry_item *tail = NULL;

	if (entry_num < JMND_CMD_PATH_ENTRY_NUM_MAX ||
	    entry_num > JMND_ADMIN_Q_ENTRY_NUM_MAX) {
		JMND2_COMMON_LOG(WARNING, "unsupport entry number %d", entry_num);
		goto ERR;
	}

	head_item = calloc(entry_num, sizeof(struct jmnd_cmd_entry_item));
	if (head_item == NULL) {
		JMND2_COMMON_LOG(WARNING, "Failed to alloc memory for entry_list");
		goto ERR;
	}

	/* the command path entry is in the BAR, access it 8 bytes at a time */
	jmnd_memset_zero_by_8bytes(entry_base, entry_num * sizeof(struct jmnd_cmd_entry));

	tail = head_item;
	for (int32_t i = 0; i < entry_num; i++) {
		struct jmnd_cmd_entry_item *entry_item = head_item + i;

		entry_item->channel = channel;
		entry_item->entry_id = i;
		entry_item->entry = (struct jmnd_cmd_entry *)(entry_base + i);
		entry_item->next = NULL;

		if (i != 0) {
			while (tail->next != NULL)
				tail = tail->next;

			tail->next = entry_item;
		}
	}

	return head_item;

ERR:
	free(head_item);

	return NULL;
}

static struct jmnd_cmd_entry_item *
jmnd_cmd_entry_alloc(struct jmnd_cmd_channel_adminq *info)
{
	struct jmnd_cmd_entry_item *current_item = NULL;

	if (info->free_entry_head == NULL) {
		JMND2_COMMON_LOG(WARNING, "free entry list null!");
		return NULL;
	}

	current_item = info->free_entry_head;

	info->free_entry_head = current_item->next;
	current_item->next = NULL;

	return current_item;
}

static void
jmnd_reset_entry_item(struct jmnd_cmd_entry_item *entry_item)
{
	volatile struct jmnd_cmd_entry *entry = entry_item->entry;

	entry_item->input_bd = NULL;
	entry_item->output_bd = NULL;
	entry_item->next = NULL;

	if (entry)
		jmnd_memset_zero_by_8bytes(entry, sizeof(struct jmnd_cmd_entry));
}

static int32_t
jmnd_cmd_entry_free(struct jmnd_cmd_entry_item *entry_item)
{
	struct jmnd_cmd_channel_adminq *info = NULL;
	struct jmnd_cmd_channel *channel = entry_item->channel;
	struct jmnd_cmd_entry_item *last_item = NULL;

	info = (struct jmnd_cmd_channel_adminq *)channel->info;
	if (entry_item->next) {
		JMND2_COMMON_LOG(WARNING, "entry item not in inflight, can't free");
		return -1;
	}
	jmnd_reset_entry_item(entry_item);

	last_item = info->free_entry_head;

	if (last_item == NULL) {
		info->free_entry_head = entry_item;
	} else {
		/* To be optimized */
		while (last_item->next != NULL)
			last_item = last_item->next;
		last_item->next = entry_item;
	}

	return 0;
}

static int32_t
jmnd_build_cmd_bd(void *bd_ptr, char *cmd_data,
		  int32_t cmd_data_size, uint8_t is_input)
{
	struct jmnd_cmd_bd *cmd_bd;
	uint8_t signature;

	cmd_bd = (struct jmnd_cmd_bd *)bd_ptr;

	memset(cmd_bd, 0, cmd_data_size + sizeof(struct jmnd_cmd_bd));
	cmd_bd->block_num = 0;
	cmd_bd->cmd_data_length = JMND_BYTE2DW(cmd_data_size);
	cmd_bd->next_pointer = 0;
	cmd_bd->next_length = 0;
	if (is_input && cmd_data) {
		memcpy(cmd_bd->cmd_data, cmd_data, cmd_data_size);
		signature = jmnd_xor((uint8_t *)cmd_bd, cmd_data_size + sizeof(struct jmnd_cmd_bd));
		cmd_bd->signature = ~signature;
	}

	return 0;
}

static inline void
jmnd_set_entry_parameter(struct jmnd_cmd_entry *entry,
			 int32_t cmd_data_size, int32_t result_buf_size)
{
	entry->cmd_encap_type = JMND_CMD_PROTOCOL_RAW;
	entry->input_inline = cmd_data_size <= JMND_INLINE_CMD_DATA_LEN_MAX;
	entry->output_inline = result_buf_size <= JMND_INLINE_CMD_DATA_LEN_MAX;
	entry->input_length = JMND_BYTE2DW(cmd_data_size);
	entry->output_length = JMND_BYTE2DW(JMND_INLINE_CMD_DATA_LEN_MAX);
	entry->status = CMD_ENTRY_NO_ERR;
	entry->owner = CMD_ENTRY_DEV_PROCESSING;
}

static inline int32_t
jmnd_entry_indata_prepare(struct jmnd_cmd_entry *entry,
			  struct jmnd_cmd_entry_item *entry_item,
			  struct jmnd_channel_mem *input_mem,
			  char *cmd_data, int32_t cmd_data_size)
{
	if (entry->input_inline) {
		if (cmd_data_size > 0)
			memcpy(entry->inline_cmd_data, cmd_data, cmd_data_size);
	} else if (input_mem != NULL) {
		if ((uint64_t)cmd_data_size + sizeof(struct jmnd_cmd_bd) > input_mem->len) {
			JMND2_COMMON_LOG(WARNING, "cmd len %d exceeds max supported %u",
					cmd_data_size, input_mem->len);
			return -1;
		}
		jmnd_build_cmd_bd(input_mem->addr, cmd_data, cmd_data_size, true);
		entry->input_bd_iova_lo = (uint32_t)input_mem->iova & 0xFFFFFFFF;
		entry->input_bd_iova_hi = (uint32_t)(input_mem->iova >> 32) & 0xFFFFFFFF;
		entry->input_length += JMND_BYTE2DW(sizeof(struct jmnd_cmd_bd));
		entry_item->input_bd = input_mem->addr;
	} else {
		JMND2_COMMON_LOG(WARNING, "no suitable bd mem for no-inline input cmd");
		return -1;
	}
	return 0;
}

static inline int32_t
jmnd_entry_outdata_prepare(struct jmnd_cmd_entry *entry,
			   struct jmnd_cmd_entry_item *entry_item,
			   struct jmnd_channel_mem *output_mem,
			   int32_t result_buf_size)
{
	if (entry->output_inline)
		return 0;

	if (output_mem != NULL) {
		if ((uint64_t)result_buf_size + sizeof(struct jmnd_cmd_bd) > output_mem->len) {
			JMND2_COMMON_LOG(WARNING, "result len %d exceeds max supported %u",
					result_buf_size, output_mem->len);
			return -1;
		}
		jmnd_build_cmd_bd(output_mem->addr, NULL,
				  output_mem->len - sizeof(struct jmnd_cmd_bd), false);
		entry->output_bd_iova_lo = (uint32_t)output_mem->iova & 0xFFFFFFFF;
		entry->output_bd_iova_hi = (uint32_t)(output_mem->iova >> 32) & 0xFFFFFFFF;
		entry->output_length = JMND_BYTE2DW(output_mem->len);
		entry_item->output_bd = output_mem->addr;
	} else {
		JMND2_COMMON_LOG(WARNING, "no suitable bd mem for no-inline result");
		return -1;
	}
	return 0;
}

static struct jmnd_cmd_entry_item *
jmnd_data_copy_build_entry(struct jmnd_cmd_channel_adminq *info,
			   char *cmd_data, int32_t cmd_data_size,
			   int32_t result_buf_size)
{
	struct jmnd_cmd_entry_item *entry_item;
	struct jmnd_cmd_entry entry = {0};
	struct jmnd_channel_mem *input_mem, *output_mem;
	uint8_t signature;
	int16_t entry_id = 0;

	entry_item = jmnd_cmd_entry_alloc(info);
	if (!entry_item) {
		JMND2_COMMON_LOG(WARNING, "entry item alloc fail!");
		return NULL;
	}

	entry_id = entry_item->entry_id;
	input_mem = info->entry_input_bd_mems[entry_id];
	output_mem = info->entry_output_bd_mems[entry_id];

	jmnd_set_entry_parameter(&entry, cmd_data_size, result_buf_size);

	if (jmnd_entry_indata_prepare(&entry, entry_item, input_mem,
				      cmd_data, cmd_data_size))
		goto ERR;

	if (jmnd_entry_outdata_prepare(&entry, entry_item, output_mem,
				       result_buf_size))
		goto ERR;

	signature = jmnd_xor((const uint8_t *)&entry, sizeof(struct jmnd_cmd_entry));
	entry.signature = ~signature;
	jmnd_bar_write_by_8bytes(&entry, entry_item->entry, sizeof(struct jmnd_cmd_entry));

	return entry_item;

ERR:
	jmnd_cmd_entry_free(entry_item);

	return NULL;
}

static inline int32_t
jmnd_channel_doorbell(struct jmnd_cmd_channel_adminq *info,
		      struct jmnd_cmd_entry_item *send_item)
{
	uint32_t entry_mask = 0;
	int32_t ret = 0;

	entry_mask |= RTE_BIT32(send_item->entry_id);
	/* the command path doorbell bit is followed by a 31-bit reserved field */
	rte_write32(entry_mask, info->doorbell_addr);
	return ret;
}

static void
jmnd_entry_link_busy(struct jmnd_cmd_channel_adminq *info,
		     struct jmnd_cmd_entry_item *entry_item)
{
	struct jmnd_cmd_entry_item *last_item = info->busy_entry_head;

	if (last_item == NULL) {
		info->busy_entry_head = entry_item;
	} else {
		while (last_item->next != NULL)
			last_item = last_item->next;

		last_item->next = entry_item;
	}
}

static struct jmnd_cmd_entry_item *
jmnd_entry_free_busy(struct jmnd_cmd_channel_adminq *info, uint8_t entry_id)
{
	struct jmnd_cmd_entry_item *current_item = info->busy_entry_head;
	struct jmnd_cmd_entry_item *prev_item = NULL;

	while (current_item != NULL) {
		if (current_item->entry_id == entry_id)
			break;

		prev_item = current_item;
		current_item = current_item->next;
	}

	if (current_item != NULL) {
		if (prev_item == NULL)
			info->busy_entry_head = current_item->next;
		else
			prev_item->next = current_item->next;
		current_item->next = NULL;
	}

	return current_item;
}

static struct jmnd_cmd_entry_item *
jmnd_cmd_entry_poll_busy(struct jmnd_cmd_channel_adminq *info, uint8_t cid)
{
	struct jmnd_cmd_entry_item *current_item = info->busy_entry_head;
	struct jmnd_cmd_entry_item *prev_item = NULL;
	volatile struct jmnd_cmd_entry *entry = NULL;

	while (current_item != NULL) {
		if (current_item->entry_id == cid) {
			entry = current_item->entry;
			if (entry->owner == CMD_ENTRY_DRV_PROCESSING) {
				/* need driver process */
				rte_io_rmb();
				break;
			}
			return NULL;
		}

		prev_item = current_item;
		current_item = current_item->next;
	}

	if (current_item != NULL) {
		if (prev_item == NULL)
			info->busy_entry_head = current_item->next;
		else
			prev_item->next = current_item->next;
		current_item->next = NULL;
	}

	return current_item;
}

static volatile void *
jmnd_cmd_entry_get_data(struct jmnd_cmd_entry_item *entry_item,
			int32_t direction, uint32_t *data_length)
{
	volatile void *data_ptr = NULL;
	volatile struct jmnd_cmd_entry *entry = entry_item->entry;

	if (direction == JMND_CMD_DATA_DIRECTION_INPUT) {
		if (entry->input_inline)
			data_ptr = entry->inline_cmd_data;
		else
			data_ptr = entry_item->input_bd->cmd_data;

		*data_length = JMND_DW2BYTE(entry->input_length);
	}

	if (direction == JMND_CMD_DATA_DIRECTION_OUTPUT) {
		if (entry->output_inline)
			data_ptr = entry->inline_cmd_data;
		else
			data_ptr = entry_item->output_bd->cmd_data;

		*data_length = JMND_DW2BYTE(entry->output_length);
	}

	return data_ptr;
}

static struct jmnd_channel_mem *
jmnd_cmd_alloc_bd_mem(char *name, uint32_t bd_size)
{
	struct jmnd_channel_mem *mem = NULL;
	const struct rte_memzone *mz = NULL;

	mem = calloc(1, sizeof(struct jmnd_channel_mem));
	if (mem == NULL)
		return NULL;

	mem->len = bd_size;
	mz = rte_memzone_reserve_aligned(name,
					 bd_size, rte_socket_id(),
					 RTE_MEMZONE_IOVA_CONTIG,
					 RTE_CACHE_LINE_SIZE);
	if (mz == NULL) {
		free(mem);
		return NULL;
	}

	mem->addr = mz->addr;
	mem->iova = mz->iova;
	mem->mz = mz;
	return mem;
}

static void
jmnd_cmd_free_bd_mem(struct jmnd_channel_mem *bd_mem)
{
	rte_memzone_free(bd_mem->mz);
	free(bd_mem);
}

static struct jmnd_channel_mem **
jmnd_cmd_alloc_entrybd_mem(char *name, int32_t entry_num)
{
	char mem_name[RTE_MEMZONE_NAMESIZE] = {0};
	struct jmnd_channel_mem **entry = NULL;
	uint32_t bd_mem_size = sizeof(struct jmnd_cmd_bd) + JMND_DESC_CMD_DATA_LEN + 512;
	int32_t i;

	entry = calloc(entry_num, sizeof(struct jmnd_channel_mem *));
	if (!entry) {
		JMND2_COMMON_LOG(WARNING, "alloc mem for entry array failed");
		return NULL;
	}

	for (i = 0; i < entry_num; i++) {
		snprintf(mem_name, sizeof(mem_name), "mz_%s_%d", name, i);
		entry[i] = jmnd_cmd_alloc_bd_mem(mem_name, bd_mem_size);
		if (entry[i] == NULL) {
			JMND2_COMMON_LOG(WARNING, "alloc mem for entry failed");
			goto ERR;
		}
	}

	return entry;

ERR:
	for (; i > 0; i--) {
		if (entry[i - 1] != NULL)
			jmnd_cmd_free_bd_mem(entry[i - 1]);
	}

	free(entry);
	return NULL;
}

static void
jmnd_cmd_free_entrybd_mem(struct jmnd_channel_mem **input_mem,
			  struct jmnd_channel_mem **output_mem, int32_t entry_num)
{
	int32_t i = 0;

	if (input_mem) {
		for (i = 0; i < entry_num; i++) {
			if (input_mem[i])
				jmnd_cmd_free_bd_mem(input_mem[i]);
		}
		free(input_mem);
	}

	if (output_mem) {
		for (i = 0; i < entry_num; i++) {
			if (output_mem[i])
				jmnd_cmd_free_bd_mem(output_mem[i]);
		}
		free(output_mem);
	}
}

/* ops */
static int32_t
jmnd_cmdpath_channel_init(struct jmnd_cmd_channel *channel,
			  struct jmnd_cmd_channel_param *channel_param)
{
	struct jmnd_cmd_param_adminq *param = &channel_param->param.adminq;
	struct jmnd_cmd_channel_adminq *cmdpath = NULL;
	char in_name[RTE_MEMZONE_NAMESIZE] = {0};
	char out_name[RTE_MEMZONE_NAMESIZE] = {0};

	cmdpath = calloc(1, sizeof(*cmdpath));
	if (cmdpath == NULL) {
		JMND2_COMMON_LOG(WARNING, "Failed to alloc memory for cmdpath %s", channel->name);
		return -1;
	}
	cmdpath->entry_num = param->entry_num;
	cmdpath->doorbell_addr = &param->cfg->cmd_doorbell;
	cmdpath->entry_base = (struct jmnd_cmd_entry *)param->cfg->cmd_path_entry;

	snprintf(in_name, sizeof(in_name), "%s_in", channel->name);
	snprintf(out_name, sizeof(out_name), "%s_out", channel->name);

	cmdpath->entry_input_bd_mems =
		jmnd_cmd_alloc_entrybd_mem(in_name, cmdpath->entry_num);
	cmdpath->entry_output_bd_mems =
		jmnd_cmd_alloc_entrybd_mem(out_name, cmdpath->entry_num);

	if (cmdpath->entry_input_bd_mems == NULL ||
	    cmdpath->entry_output_bd_mems == NULL) {
		JMND2_COMMON_LOG(WARNING, "Failed to init bd mems");
		goto ERR;
	}
	cmdpath->entry_items =
		jmnd_entry_list_init(cmdpath->entry_base, channel, cmdpath->entry_num);
	if (cmdpath->entry_items == NULL) {
		JMND2_COMMON_LOG(WARNING, "Failed to init entry list");
		goto ERR;
	}
	cmdpath->free_entry_head = cmdpath->entry_items;
	channel->info = cmdpath;

	return 0;

ERR:
	jmnd_cmd_free_entrybd_mem(cmdpath->entry_input_bd_mems,
				  cmdpath->entry_output_bd_mems,
				  cmdpath->entry_num);
	free(cmdpath);
	return -1;
}

static int32_t
jmnd_cmdpath_channel_cleanup(struct jmnd_cmd_channel *channel)
{
	int32_t entry_num;
	struct jmnd_channel_mem **input_mem, **output_mem;
	struct jmnd_cmd_channel_adminq *info = NULL;

	info = (struct jmnd_cmd_channel_adminq *)channel->info;
	if (info == NULL)
		return 0;

	entry_num = info->entry_num;
	input_mem = info->entry_input_bd_mems;
	output_mem = info->entry_output_bd_mems;

	jmnd_cmd_free_entrybd_mem(input_mem, output_mem, entry_num);
	free(info->entry_items);
	free(info);
	channel->info = NULL;
	return 0;
}

static int32_t
jmnd_cmdpath_send_copy(struct jmnd_cmd_channel *channel, char *cmd_data,
		       int32_t cmd_data_size, int32_t result_buf_size)
{
	struct jmnd_cmd_entry_item *entry_send = NULL;
	int32_t ret = 0;
	struct jmnd_cmd_channel_adminq *info = NULL;

	info = (struct jmnd_cmd_channel_adminq *)channel->info;
	if (cmd_data_size < 0 || result_buf_size < 0 ||
	    (cmd_data_size > 0 && cmd_data == NULL)) {
		JMND2_COMMON_LOG(WARNING, "invalid cmd size(%d) or result size(%d)!",
				 cmd_data_size, result_buf_size);
		return -1;
	}

	entry_send = jmnd_data_copy_build_entry(info, cmd_data, cmd_data_size,
						result_buf_size);
	if (!entry_send) {
		JMND2_COMMON_LOG(WARNING, "entry to send NULL!");
		return -1;
	}
	jmnd_entry_link_busy(info, entry_send);
	ret = jmnd_channel_doorbell(info, entry_send);
	if (ret) {
		JMND2_COMMON_LOG(WARNING, "channel kick doorbell fail! ret:%d", ret);
		goto ERR;
	}

	return 0;
ERR:
	jmnd_entry_free_busy(info, entry_send->entry_id);
	jmnd_cmd_entry_free(entry_send);
	return ret;
}

static int32_t
jmnd_cmdpath_poll_result(struct jmnd_cmd_channel *channel, uint8_t cid,
			 char *result_addr, int32_t *result_length)
{
	int32_t poll_num = JMND_CMD_POLL_MAX_NUM;
	uint32_t outlen = 0;
	uint32_t expect_outlen;
	uint32_t max_src_len;
	struct jmnd_cmd_entry_item *polled_item = NULL;
	volatile void *data;
	struct jmnd_cmd_channel_adminq *info = NULL;

	if (result_length == NULL || *result_length < 0 ||
	    (*result_length > 0 && result_addr == NULL)) {
		JMND2_COMMON_LOG(WARNING, "invalid result buffer parameters!");
		return -1;
	}

	expect_outlen = (uint32_t)*result_length;
	info = (struct jmnd_cmd_channel_adminq *)channel->info;
	while (1) {
		polled_item = jmnd_cmd_entry_poll_busy(info, cid);
		if (polled_item != NULL)
			break;
		rte_delay_us(1);
		poll_num--;
		if (poll_num == 0) {
			JMND2_COMMON_LOG(WARNING, "msg timeout!");
			goto ERR;
		}
	}

	data = jmnd_cmd_entry_get_data(polled_item, JMND_CMD_DATA_DIRECTION_OUTPUT,
				       &outlen);
	if (polled_item->entry->output_inline) {
		max_src_len = JMND_INLINE_CMD_DATA_LEN_MAX;
	} else {
		struct jmnd_channel_mem *output_mem =
			info->entry_output_bd_mems[polled_item->entry_id];

		if (output_mem == NULL || polled_item->output_bd == NULL ||
		    output_mem->len < sizeof(struct jmnd_cmd_bd)) {
			*result_length = 0;
			jmnd_cmd_entry_free(polled_item);
			return -1;
		}
		max_src_len = output_mem->len - sizeof(struct jmnd_cmd_bd);
	}
	if (outlen > max_src_len || outlen > expect_outlen) {
		JMND2_COMMON_LOG(WARNING,
				 "result buf size %u invalid (max_src %u, expect %u)!",
				 outlen, max_src_len, expect_outlen);
		if (expect_outlen >= sizeof(struct jmnd_cmd_output_header))
			jmnd2_cmd_set_status_and_error_type(result_addr,
							   CMD_SEND_STAT_OUT_BUF_ERR, 0);
		*result_length = 0;
		jmnd_cmd_entry_free(polled_item);
		return -1;
	}
	*result_length = outlen;
	if (outlen > 0) {
		if (polled_item->entry->output_inline)
			jmnd_bar_read_by_8bytes(data, result_addr, outlen);
		else
			memcpy(result_addr, polled_item->output_bd->cmd_data, outlen);
	}
	jmnd_cmd_entry_free(polled_item);
	return 0;
ERR:
	polled_item = jmnd_entry_free_busy(info, cid);
	if (polled_item)
		jmnd_cmd_entry_free(polled_item);
	else
		JMND2_COMMON_LOG(WARNING, "cid %u is not in busy list", cid);
	return -1;
}

static const struct jmnd_cmd_channel_ops jmnd_cmdpath_ops = {
	.init = jmnd_cmdpath_channel_init,
	.cleanup = jmnd_cmdpath_channel_cleanup,
	.send_cpy = jmnd_cmdpath_send_copy,
	.poll_result = jmnd_cmdpath_poll_result,
};

RTE_INIT(jmnd_cmdpath_register)
{
	jmnd2_cmd_channel_register(JMND_CMD_CHANNEL_CMD_PATH, &jmnd_cmdpath_ops);
}
