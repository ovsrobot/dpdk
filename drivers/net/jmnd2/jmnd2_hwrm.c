/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <rte_common.h>

#include "jmnd2_logs.h"
#include "jmnd2_common_chl.h"
#include "jmnd2_dev_cmds.h"
#include "jmnd2_hwrm.h"

int
jmnd2_hwrm_get_dev_sfi(struct rte_eth_dev *dev, uint16_t command_op, uint32_t value,
		       uint16_t *sfi)
{
	int ret;
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd_public_data *pub_data = priv->pub_data;
	uint32_t out_val = 0;

	ret = jmnd2_cmd_get_dev_val(pub_data->cmd_channel, priv->cmd_mem.cmd_in_mem,
				   priv->cmd_mem.cmd_out_mem, JMND_OPC_GET_DEV_SFI, command_op,
				   &value, &out_val);
	if (ret) {
		JMND2_INIT_LOG(ERR, "port=%u failed get_dev_sfi.", priv->dev_port);
		return ret;
	}

	*sfi = (uint16_t)out_val;
	JMND2_INIT_LOG(DEBUG, "port=%u get_dev_sfi(%u) success!.", priv->dev_port, out_val);
	return ret;
}

int
jmnd2_hwrm_queue_enable(struct jmnd2_priv *hw, uint16_t qid, uint16_t enable)
{
	int ret;
	uint64_t cmd_in[RTE_ALIGN_CEIL(sizeof(struct jmnd_cmd_input_header) +
				       sizeof(struct jmnd_cmd_qid_set_info),
				       sizeof(uint64_t)) / sizeof(uint64_t)] = {0};
	uint64_t cmd_out[RTE_ALIGN_CEIL(sizeof(struct jmnd_cmd_output_header) +
					sizeof(struct jmnd_cmd_io_queue_result),
					sizeof(uint64_t)) / sizeof(uint64_t)] = {0};

	/* Use per-call buffers to avoid clobbering shared cmd_mem from the LSC thread. */
	ret = jmnd2_cmd_fw_queue_enable(hw->pub_data->cmd_channel, cmd_in,
				       cmd_out, hw->dev_attr.vnic_id, qid,
				       enable);
	if (ret)
		JMND2_INIT_LOG(ERR, "Queue %s operation failed: port=%u qid=%u (error=%d)",
			       (enable == 0) ? "disable" : "enable", hw->dev_port, qid, ret);
	return ret;
}

int jmnd2_hwrm_set_dev_status(struct jmnd2_priv *priv, uint32_t dev_status)
{
	int ret = 0;
	uint32_t fw_dev_status = (uint32_t)-1;

	ret = jmnd2_cmd_set_dev_data(priv->pub_data->cmd_channel,
				    priv->cmd_mem.cmd_in_mem, priv->cmd_mem.cmd_out_mem,
				    JMND_OPC_SET_STATUS, 0x1,
				    (void *)&dev_status, sizeof(dev_status));
	if (ret) {
		JMND2_DRV_LOG(ERR, "port=%u failed set_dev_status.", priv->dev_port);
		return ret;
	}

	ret = jmnd2_cmd_get_dev_data(priv->pub_data->cmd_channel,
				    priv->cmd_mem.cmd_in_mem, priv->cmd_mem.cmd_out_mem,
				    JMND_OPC_GET_STATUS, 0x1,
				    sizeof(fw_dev_status), &fw_dev_status);
	if (ret) {
		JMND2_DRV_LOG(ERR, "port=%u failed get_dev_type.", priv->dev_port);
		return ret;
	}

	if (dev_status != fw_dev_status) {
		JMND2_DRV_LOG(ERR, "port=%u get_dev_status (in:%u,out:%u).",
			      priv->dev_port, dev_status, fw_dev_status);
		return -EIO;
	}

	JMND2_DRV_LOG(DEBUG, "port=%u set_dev_status success! val=%u.",
		      priv->dev_port, dev_status);
	return ret;
}

int
jmnd2_hwrm_set_dev_type(struct jmnd2_priv *hw, uint16_t dev_type)
{
	int ret;
	uint32_t fw_dev_type = (uint32_t)-1;

	ret = jmnd2_cmd_set_dev_data(hw->pub_data->cmd_channel,
				    hw->cmd_mem.cmd_in_mem, hw->cmd_mem.cmd_out_mem,
				    JMND_OPC_SET_DEV_TYPE, 0,
				    (void *)&dev_type, sizeof(dev_type));
	if (ret) {
		JMND2_INIT_LOG(ERR, "port=%u failed set_dev_type.", hw->dev_port);
		return ret;
	}

	ret = jmnd2_cmd_get_dev_data(hw->pub_data->cmd_channel,
				    hw->cmd_mem.cmd_in_mem, hw->cmd_mem.cmd_out_mem,
				    JMND_OPC_GET_DEV_TYPE, 0,
				    sizeof(fw_dev_type), &fw_dev_type);
	if (ret) {
		JMND2_INIT_LOG(ERR, "port=%u failed get_dev_type.", hw->dev_port);
		return ret;
	}

	if (dev_type != fw_dev_type) {
		JMND2_INIT_LOG(ERR, "port=%u get_dev_type (in:%u,out:%u).",
			       hw->dev_port, dev_type, fw_dev_type);
		return -EIO;
	}

	JMND2_INIT_LOG(DEBUG, "port=%u set_dev_type success! val=%u.",
		       hw->dev_port, dev_type);
	return ret;
}

int jmnd2_hwrm_set_dev_qp_num(struct jmnd2_priv *hw, uint32_t qp_num)
{
	return jmnd2_cmd_fw_qp_set(hw->pub_data->cmd_channel,
				 hw->cmd_mem.cmd_in_mem, hw->cmd_mem.cmd_out_mem,
				 hw->dev_attr.vnic_id, qp_num);
}

int
jmnd2_hwrm_enable_dev_umb_stats(struct jmnd2_priv *hw, uint16_t *group_id)
{
	uint32_t sfi = (uint32_t)hw->dev_attr.vnic_id;
	struct jmnd_dev_umb_stats_output_para output_para = {0};
	uint32_t cmd_in_size = sizeof(struct jmnd_cmd_input_header) + sizeof(sfi);
	uint32_t expect_out_size = sizeof(struct jmnd_cmd_output_header) + sizeof(output_para);
	uint32_t out_size = expect_out_size;
	struct jmnd_cmd_input_header *cmd_in = hw->cmd_mem.cmd_in_mem;
	struct jmnd_cmd_output_header *cmd_out = hw->cmd_mem.cmd_out_mem;
	int ret;

	if (cmd_in == NULL || cmd_out == NULL) {
		JMND2_INIT_LOG(ERR, "invalid cmd buffer (in_null=%d, out_null=%d)",
			       cmd_in == NULL, cmd_out == NULL);
		return -EINVAL;
	}

	cmd_in->command_id = JMND_OPC_DEV_ENABLE_UMB_STATS;
	cmd_in->command_op = 0;
	memcpy(jmnd_cmd_in_data(cmd_in), &sfi, sizeof(sfi));

	ret = jmnd2_cmd_send_bcr(hw->pub_data->cmd_channel, cmd_in, cmd_in_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0) {
		JMND2_INIT_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%d.",
			cmd_in->command_id, cmd_in->command_op, ret, cmd_out->status);
		return ret < 0 ? ret : -EIO;
	}

	if (out_size < expect_out_size) {
		JMND2_INIT_LOG(ERR, "cmd %u short response: out_size=%u expect=%u",
			       cmd_in->command_id, out_size, expect_out_size);
		return -EBADMSG;
	}

	memcpy(&output_para, jmnd_cmd_out_data(cmd_out), sizeof(output_para));

	*group_id = output_para.group_id;

	return 0;
}

int
jmnd2_hwrm_disable_dev_umb_stats(struct jmnd2_priv *hw)
{
	int ret;
	uint32_t sfi = (uint32_t)hw->dev_attr.vnic_id;

	ret = jmnd2_cmd_set_dev_data(hw->pub_data->cmd_channel,
				    hw->cmd_mem.cmd_in_mem, hw->cmd_mem.cmd_out_mem,
				    JMND_OPC_DEV_DISABLE_UMB_STATS, 0,
				    (void *)&sfi, sizeof(sfi));
	if (ret) {
		JMND2_INIT_LOG(ERR, "port=%u disable_dev_umb_stats failed!", hw->dev_port);
		return ret;
	}

	hw->dev_umb_stats_group_id = 0;
	hw->dev_umb_stats_enable = false;
	JMND2_INIT_LOG(DEBUG, "port=%u disable_dev_umb_stats success!", hw->dev_port);
	return ret;
}

int
jmnd2_hwrm_clear_dev_umb_stats(struct jmnd2_priv *hw)
{
	int ret;
	uint32_t sfi = (uint32_t)hw->dev_attr.vnic_id;

	ret = jmnd2_cmd_set_dev_data(hw->pub_data->cmd_channel,
				    hw->cmd_mem.cmd_in_mem, hw->cmd_mem.cmd_out_mem,
				    JMND_OPC_CLEAR_DEV_UMB_STATS, 0,
				    (void *)&sfi, sizeof(sfi));
	if (ret) {
		JMND2_INIT_LOG(ERR, "port=%u clear_dev_umb_stats failed", hw->dev_port);
		return ret;
	}

	JMND2_INIT_LOG(DEBUG, "port=%u clear_dev_umb_stats success!", hw->dev_port);
	return ret;
}

int
jmnd2_hwrm_get_port_umb_stats(struct jmnd2_priv *hw, struct jmnd_umb_stats *umb_stats)
{
	struct jmnd_queue_umb_stats_input_para input_para = {
		.qp_id = 0,
		.sfi = hw->dev_attr.vnic_id,
	};
	uint32_t cmd_in_size = sizeof(struct jmnd_cmd_input_header) + sizeof(input_para);
	uint32_t expect_out_size = sizeof(struct jmnd_cmd_output_header) + sizeof(*umb_stats);
	uint32_t out_size = expect_out_size;
	struct jmnd_cmd_input_header *cmd_in = hw->cmd_mem.cmd_in_mem;
	struct jmnd_cmd_output_header *cmd_out = hw->cmd_mem.cmd_out_mem;
	int ret;

	if (cmd_in == NULL || cmd_out == NULL) {
		JMND2_INIT_LOG(ERR, "invalid cmd buffer (in_null=%d, out_null=%d)",
			       cmd_in == NULL, cmd_out == NULL);
		return -EINVAL;
	}

	cmd_in->command_id = JMND_OPC_GET_DEV_UMB_STATS;
	cmd_in->command_op = 0;
	memcpy(jmnd_cmd_in_data(cmd_in), &input_para, sizeof(input_para));

	ret = jmnd2_cmd_send_bcr(hw->pub_data->cmd_channel, cmd_in, cmd_in_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0) {
		JMND2_INIT_LOG(ERR, "port=%u get_dev_umb_stats failed, ret=%d, status=%d",
			       hw->dev_port, ret, cmd_out->status);
		return ret < 0 ? ret : -EIO;
	}

	if (out_size < expect_out_size) {
		JMND2_INIT_LOG(ERR, "port=%u get_dev_umb_stats short response: %u < %u",
			       hw->dev_port, out_size, expect_out_size);
		return -EBADMSG;
	}

	memcpy(umb_stats, jmnd_cmd_out_data(cmd_out), sizeof(*umb_stats));

	return 0;
}

int
jmnd2_hwrm_set_cacheline_size(struct jmnd2_priv *hw, uint16_t size)
{
	uint32_t cmd_in_size = sizeof(struct jmnd_cmd_input_header) + sizeof(uint32_t);
	uint32_t out_size = sizeof(struct jmnd_cmd_output_header);
	uint64_t cmd_in_tmp[RTE_ALIGN_CEIL(sizeof(struct jmnd_cmd_input_header) + sizeof(uint32_t),
				       sizeof(uint64_t)) / sizeof(uint64_t)] = {0};
	uint64_t cmd_out_tmp[RTE_ALIGN_CEIL(sizeof(struct jmnd_cmd_output_header),
					sizeof(uint64_t)) / sizeof(uint64_t)] = {0};
	struct jmnd_cmd_input_header *cmd_in = (struct jmnd_cmd_input_header *)cmd_in_tmp;
	struct jmnd_cmd_output_header *cmd_out = (struct jmnd_cmd_output_header *)cmd_out_tmp;
	int ret;

	cmd_in->command_id = JMND_OPC_SET_CACHELINE_SIZE;
	cmd_in->command_op = 0;
	memcpy(jmnd_cmd_in_data(cmd_in), &size, sizeof(size));

	ret = jmnd2_cmd_send_bcr(hw->pub_data->cmd_channel, cmd_in, cmd_in_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0) {
		JMND2_INIT_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%d.",
			cmd_in->command_id, cmd_in->command_op, ret, cmd_out->status);
		return ret < 0 ? ret : -EIO;
	}

	return ret;
}
