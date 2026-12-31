/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <eal_export.h>

#include "jmnd2_common_chl.h"
#include "jmnd2_common_logs.h"
#include "jmnd2_dev_cmds.h"

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_get_dev_attr)
int
jmnd2_cmd_get_dev_attr(struct jmnd_cmd_channel *cmd_channel,
			  struct jmnd_input_dev_attr *cmd_in,
			  struct jmnd_output_dev_attr *cmd_out)
{
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_GET_DEV_ATTR, 0,
				 cmd_in,
				 sizeof(struct jmnd_input_dev_attr),
				 cmd_out,
				 sizeof(struct jmnd_output_dev_attr));

}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_get_dev_link_attr)
int
jmnd2_cmd_get_dev_link_attr(struct jmnd_cmd_channel *cmd_channel,
			       struct jmnd_input_dev_attr *cmd_in,
			       struct jmnd_output_dev_attr *cmd_out)
{
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_GET_DEV_ATTR, 1,
				 cmd_in,
				 sizeof(struct jmnd_input_dev_attr),
				 cmd_out,
				 sizeof(struct jmnd_output_dev_attr));

}

static bool
jmnd_dev_cap_type_valid(enum jmnd_dev_cap_type type)
{
	return (unsigned int)type <= JMND_DEV_CAP_IPSEC;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_get_dev_cap)
int
jmnd2_cmd_get_dev_cap(struct jmnd_cmd_channel *cmd_channel,
		     enum jmnd_dev_cap_type type, uint16_t sfi,
		     uint32_t cap_len, uint8_t *cap)
{
	struct jmnd_dev_cap_get_cmd_in cmd_in = {0};
	struct jmnd_dev_cap_get_cmd_out cmd_out = {0};
	uint32_t expect_out_size;
	uint32_t out_size;
	int ret;

	if (cmd_channel == NULL || !jmnd_dev_cap_type_valid(type) || cap == NULL ||
	    cap_len == 0 || cap_len > JMND_DEV_CAP_MAX_LEN)
		return -EINVAL;

	memset(cap, 0, cap_len);

	cmd_in.header.command_id = JMND_OPC_DEV_CAPABILITY;
	cmd_in.header.command_op = JMND_DEV_CAP_OP_GET;
	cmd_in.info.type_id = type;
	cmd_in.info.sfi = sfi;
	expect_out_size = sizeof(cmd_out) - sizeof(cmd_out.cap) + cap_len;
	out_size = expect_out_size;

	ret = jmnd2_cmd_send_bcr(cmd_channel, &cmd_in, sizeof(cmd_in),
				&cmd_out, &out_size);
	if (ret != 0 || cmd_out.header.status != 0) {
		JMND2_COMMON_LOG(DEBUG,
				"get dev cap failed: type=%u sfi=%u ret=%d status=%u err_type=%u",
				type, sfi, ret, cmd_out.header.status,
				cmd_out.header.error_type);
		return ret < 0 ? ret : -EIO;
	}

	if (out_size != expect_out_size || cmd_out.len != cap_len) {
		JMND2_COMMON_LOG(DEBUG,
				"get dev cap length mismatch: type=%u expect=%u actual_out=%u actual_cap=%u",
				type, expect_out_size, out_size, cmd_out.len);
		return -EBADMSG;
	}

	memcpy(cap, cmd_out.cap, cap_len);

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_dev_data)
int
jmnd2_cmd_set_dev_data(struct jmnd_cmd_channel *cmd_channel,
			  void *in_mem, void *out_mem,
			  uint16_t cmd_id, uint16_t cmd_op,
			  void *cmd_data, uint32_t cmd_len)
{
	uint32_t cmd_in_size;
	uint32_t out_size = sizeof(struct jmnd_cmd_output_header);
	struct jmnd_cmd_input_header *cmd_in = in_mem;
	struct jmnd_cmd_output_header *cmd_out = out_mem;
	int ret;

	if (cmd_in == NULL || cmd_out == NULL) {
		JMND2_COMMON_LOG(ERR, "invalid cmd buffer (in_null=%d, out_null=%d)",
				 cmd_in == NULL, cmd_out == NULL);
		return -EINVAL;
	}

	if ((cmd_len > 0 && cmd_data == NULL) ||
	    cmd_len > UINT32_MAX - sizeof(struct jmnd_cmd_input_header)) {
		JMND2_COMMON_LOG(ERR, "invalid cmd_len %u", cmd_len);
		return -EINVAL;
	}
	cmd_in_size = sizeof(struct jmnd_cmd_input_header) + cmd_len;

	cmd_in->command_id = cmd_id;
	cmd_in->command_op = cmd_op;
	if (cmd_len > 0 && cmd_data != NULL)
		memcpy(jmnd_cmd_in_data(cmd_in), cmd_data, cmd_len);
	ret = jmnd2_cmd_send_bcr(cmd_channel, cmd_in, cmd_in_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%d.",
				cmd_in->command_id, cmd_in->command_op,
				ret, cmd_out->status);
		return ret < 0 ? ret : -EIO;
	}

	JMND2_COMMON_LOG(DEBUG, "cmd set dev! [cmd_id=%u,op=%u] ret=%d,status=%d.",
			cmd_in->command_id, cmd_in->command_op,
			ret, cmd_out->status);
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_get_dev_data)
int
jmnd2_cmd_get_dev_data(struct jmnd_cmd_channel *cmd_channel,
			  void *in_mem, void *out_mem,
			  uint16_t cmd_id, uint16_t cmd_op,
			  uint32_t out_len, void *out_data)
{
	uint32_t cmd_in_size = sizeof(struct jmnd_cmd_input_header);
	uint32_t expect_out_size;
	uint32_t out_size;
	struct jmnd_cmd_input_header *cmd_in = in_mem;
	struct jmnd_cmd_output_header *cmd_out = out_mem;
	int ret;

	if (cmd_in == NULL || cmd_out == NULL) {
		JMND2_COMMON_LOG(ERR, "invalid cmd buffer (in_null=%d, out_null=%d)",
				 cmd_in == NULL, cmd_out == NULL);
		return -EINVAL;
	}

	if ((out_len > 0 && out_data == NULL) ||
	    out_len > UINT32_MAX - sizeof(struct jmnd_cmd_output_header)) {
		JMND2_COMMON_LOG(ERR, "invalid out_len %u", out_len);
		return -EINVAL;
	}
	expect_out_size = sizeof(struct jmnd_cmd_output_header) + out_len;
	out_size = expect_out_size;

	cmd_in->command_id = cmd_id;
	cmd_in->command_op = cmd_op;
	ret = jmnd2_cmd_send_bcr(cmd_channel, cmd_in, cmd_in_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%d.",
				cmd_in->command_id, cmd_in->command_op,
				ret, cmd_out->status);
		return ret < 0 ? ret : -EIO;
	}

	if (out_size < expect_out_size) {
		JMND2_COMMON_LOG(ERR, "cmd %u short response: out_size=%u expect=%u",
				cmd_in->command_id, out_size, expect_out_size);
		return -EBADMSG;
	}

	if (out_len > 0)
		memcpy(out_data, jmnd_cmd_out_data(cmd_out), out_len);
	JMND2_COMMON_LOG(DEBUG, "cmd get dev! [cmd_id=%u,op=%u] ret=%d,status=%d.",
			cmd_in->command_id, cmd_in->command_op,
			ret, cmd_out->status);

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_get_dev_val)
int
jmnd2_cmd_get_dev_val(struct jmnd_cmd_channel *cmd_channel,
			 void *in_mem, void *out_mem,
			 uint16_t cmd_id, uint16_t cmd_op,
			 uint32_t *in_val, uint32_t *out_val)
{
	uint32_t cmd_in_size = sizeof(struct jmnd_cmd_input_header) + sizeof(*in_val);
	uint32_t expect_out_size = sizeof(struct jmnd_cmd_output_header) + sizeof(*out_val);
	uint32_t out_size = expect_out_size;
	struct jmnd_cmd_input_header *cmd_in = in_mem;
	struct jmnd_cmd_output_header *cmd_out = out_mem;
	int ret;

	if (cmd_in == NULL || cmd_out == NULL || in_val == NULL || out_val == NULL) {
		JMND2_COMMON_LOG(ERR,
				 "invalid cmd buffer (in=%d, out=%d, in_val=%d, out_val=%d)",
				 cmd_in == NULL, cmd_out == NULL,
				 in_val == NULL, out_val == NULL);
		return -EINVAL;
	}

	cmd_in->command_id = cmd_id;
	cmd_in->command_op = cmd_op;
	memcpy(jmnd_cmd_in_data(cmd_in), in_val, sizeof(*in_val));
	ret = jmnd2_cmd_send_bcr(cmd_channel, cmd_in, cmd_in_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0) {
		JMND2_COMMON_LOG(ERR, "cmd=%u,op=%u, get_val err(%d,%d).", cmd_id,
				cmd_op, ret, cmd_out->status);
		return ret < 0 ? ret : -EIO;
	}

	if (out_size < expect_out_size) {
		JMND2_COMMON_LOG(ERR, "cmd %u short response: out_size=%u expect=%u",
				cmd_in->command_id, out_size, expect_out_size);
		return -EBADMSG;
	}

	memcpy(out_val, jmnd_cmd_out_data(cmd_out), sizeof(*out_val));

	JMND2_COMMON_LOG(DEBUG, "cmd=%u,op=%u, get_val success val=%u.", cmd_id,
			cmd_op, *out_val);
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_get_net_feature)
int
jmnd2_cmd_get_net_feature(struct jmnd_cmd_channel *cmd_channel, uint16_t sfi,
			 uint16_t cmd_op, uint16_t *en)
{
	int ret;
	struct jmnd_cmd_dev_feature_input cmd_in = {0};
	struct jmnd_cmd_dev_feature_output cmd_out = {0};

	cmd_in.sfi = sfi;
	ret = jmnd2_cmd_internal(cmd_channel, JMND_OPC_GET_FEATURE_STATE, cmd_op, &cmd_in,
				sizeof(struct jmnd_cmd_dev_feature_input), &cmd_out,
				sizeof(struct jmnd_cmd_dev_feature_output));
	if (ret != 0)
		return ret;

	*en = cmd_out.en;
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_dev_cqe_templ)
int
jmnd2_cmd_set_dev_cqe_templ(struct jmnd_cmd_channel *cmd_channel, uint16_t cmd_op,
			   struct jmnd_set_cqe_agg_templ *cqe_templ)
{
	struct jmnd_cmd_set_cqe_agg_templ_input cmd_in = {0};
	struct jmnd_cmd_set_agg_templ_output cmd_out = {0};

	memcpy(&cmd_in.cqe_templ, cqe_templ, sizeof(struct jmnd_set_cqe_agg_templ));
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_SETUP_CQE_AGG_TEMPL, cmd_op, &cmd_in,
				 sizeof(struct jmnd_cmd_set_cqe_agg_templ_input), &cmd_out,
				 sizeof(struct jmnd_cmd_set_agg_templ_output));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_dev_intr_templ)
int
jmnd2_cmd_set_dev_intr_templ(struct jmnd_cmd_channel *cmd_channel, uint16_t cmd_op,
			    struct jmnd_set_intr_agg_templ *intr_templ)
{
	struct jmnd_cmd_set_intr_agg_templ_input cmd_in = {0};
	struct jmnd_cmd_set_agg_templ_output cmd_out = {0};

	memcpy(&cmd_in.intr_templ, intr_templ, sizeof(struct jmnd_set_intr_agg_templ));
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_SETUP_INTR_AGG_TEMPL, cmd_op, &cmd_in,
				 sizeof(struct jmnd_cmd_set_intr_agg_templ_input), &cmd_out,
				 sizeof(struct jmnd_cmd_set_agg_templ_output));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_dev_unbind_templates)
int
jmnd2_cmd_dev_unbind_templates(struct jmnd_cmd_channel *cmd_channel, uint16_t cmd_id,
			      uint16_t cmd_op, uint16_t sfi)
{
	struct jmnd_cmd_unbind_agg_templ_input cmd_in = { 0 };
	struct jmnd_cmd_output_header cmd_out = { 0 };

	cmd_in.sfi = sfi;
	return jmnd2_cmd_internal(cmd_channel, cmd_id, cmd_op, &cmd_in,
				 sizeof(struct jmnd_cmd_unbind_agg_templ_input), &cmd_out,
				 sizeof(struct jmnd_cmd_output_header));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_mtu)
int
jmnd2_cmd_set_mtu(struct jmnd_cmd_channel *cmd_channel,
		     struct jmnd_cmd_mtu_set_info *mtu_info)
{
	struct jmnd_mtu_set_cmd_in cmd_in = {0};
	struct jmnd_cmd_output_header cmd_out = {0};

	memcpy(&cmd_in.mtu_info, mtu_info, sizeof(struct jmnd_cmd_mtu_set_info));
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_MTU, 0, &cmd_in, sizeof(cmd_in),
				 &cmd_out, sizeof(cmd_out));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_traffic_en)
int
jmnd2_cmd_set_traffic_en(struct jmnd_cmd_channel *cmd_channel,
			    struct jmnd_cmd_traffic_en_set_info *traffic_en_info)
{
	struct jmnd_traffic_en_set_cmd_in cmd_in = {0};
	struct jmnd_cmd_output_header cmd_out = {0};

	memcpy(&cmd_in.traffic_en_info, traffic_en_info,
		   sizeof(struct jmnd_cmd_traffic_en_set_info));
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_PORT_TRAFFIC_EN, 0,
			     &cmd_in, sizeof(cmd_in), &cmd_out, sizeof(cmd_out));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_speed_duplex)
int
jmnd2_cmd_set_speed_duplex(struct jmnd_cmd_channel *cmd_channel,
			      struct jmnd_cmd_speed_duplex_set_info *speed_duplex_info)
{
	struct jmnd_speed_duplex_set_cmd_in cmd_in = {0};
	struct jmnd_cmd_output_header cmd_out = {0};

	memcpy(&cmd_in.speed_duplex_info, speed_duplex_info,
		   sizeof(struct jmnd_cmd_speed_duplex_set_info));
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_PORT_SPEED_DUPLEX, 0, &cmd_in,
			     sizeof(cmd_in), &cmd_out, sizeof(cmd_out));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_get_speed_duplex)
int
jmnd2_cmd_get_speed_duplex(struct jmnd_cmd_channel *cmd_channel,
			      void *in_mem, void *out_mem,
			      struct jmnd_in_ctx_speed_duplex *in_info,
			      struct jmnd_out_ctx_speed_duplex *out_info)
{
	uint32_t cmd_in_size = sizeof(struct jmnd_cmd_input_header) + sizeof(*in_info);
	uint32_t expect_out_size = sizeof(struct jmnd_cmd_output_header) + sizeof(*out_info);
	uint32_t out_size = expect_out_size;
	struct jmnd_cmd_input_header *cmd_in = in_mem;
	struct jmnd_cmd_output_header *cmd_out = out_mem;
	int ret;

	if (cmd_in == NULL || cmd_out == NULL) {
		JMND2_COMMON_LOG(ERR, "invalid cmd buffer (in_null=%d, out_null=%d)",
				 cmd_in == NULL, cmd_out == NULL);
		return -EINVAL;
	}

	cmd_in->command_id = JMND_OPC_GET_PORT_SPEED_DUPLEX;
	cmd_in->command_op = 0;
	memcpy(jmnd_cmd_in_data(cmd_in), in_info, sizeof(*in_info));

	ret = jmnd2_cmd_send_bcr(cmd_channel, cmd_in, cmd_in_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%d.",
				cmd_in->command_id, cmd_in->command_op,
				ret, cmd_out->status);
		return ret < 0 ? ret : -EIO;
	}

	if (out_size < expect_out_size) {
		JMND2_COMMON_LOG(ERR, "cmd %u short response: out_size=%u expect=%u",
				cmd_in->command_id, out_size, expect_out_size);
		return -EBADMSG;
	}

	memcpy(out_info, jmnd_cmd_out_data(cmd_out), sizeof(*out_info));
	JMND2_COMMON_LOG(DEBUG, "cmd speed_duplex! [cmd_id=%u,op=%u] ret=%d,status=%d.",
			cmd_in->command_id, cmd_in->command_op,
			ret, cmd_out->status);
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_fw_queue_enable)
int
jmnd2_cmd_fw_queue_enable(struct jmnd_cmd_channel *cmd_channel,
			     void *in_mem, void *out_mem,
			     uint16_t vnic_id, uint16_t qid, uint16_t enable)
{
	uint32_t input_size = sizeof(struct jmnd_cmd_input_header) +
			      sizeof(struct jmnd_cmd_qid_set_info);
	uint32_t expect_out_size = sizeof(struct jmnd_cmd_output_header) +
				   sizeof(struct jmnd_cmd_io_queue_result);
	uint32_t out_size = expect_out_size;
	struct jmnd_cmd_input_header *cmd_in = in_mem;
	struct jmnd_cmd_output_header *cmd_out = out_mem;
	struct jmnd_cmd_io_queue_result *out_result;
	struct jmnd_cmd_qid_set_info qid_set_info = {0};
	int ret;

	if (cmd_in == NULL || cmd_out == NULL) {
		JMND2_COMMON_LOG(ERR, "invalid cmd buffer (in_null=%d, out_null=%d)",
				 cmd_in == NULL, cmd_out == NULL);
		return -EINVAL;
	}

	if (enable)
		cmd_in->command_id = JMND_OPC_ENABLE_QUEUE;
	else
		cmd_in->command_id = JMND_OPC_DISABLE_QUEUE;
	cmd_in->command_op = 1;
	qid_set_info.sfi = vnic_id;
	qid_set_info.qid = qid;
	memcpy(jmnd_cmd_in_data(cmd_in), &qid_set_info, sizeof(qid_set_info));

	ret = jmnd2_cmd_send_bcr(cmd_channel, cmd_in, input_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0) {
		JMND2_COMMON_LOG(ERR, "set queue_enable failed ret=%d, status=%d",
				ret, cmd_out->status);
		return ret < 0 ? ret : -EIO;
	}

	if (out_size < expect_out_size) {
		JMND2_COMMON_LOG(ERR, "cmd %u short response: out_size=%u expect=%u",
				cmd_in->command_id, out_size, expect_out_size);
		return -EBADMSG;
	}

	out_result = (struct jmnd_cmd_io_queue_result *)jmnd_cmd_out_data(cmd_out);
	if (out_result->op_result != JMND_QUEUE_OP_SUCCESS) {
		JMND2_COMMON_LOG(ERR, "in_qid:%u, cmd=0x%x err!out_result=%u,q=%u,state=%u.",
				qid, cmd_in->command_id, out_result->op_result,
				out_result->qid, out_result->state);
		return -EIO;
	}

	JMND2_COMMON_LOG(DEBUG, "in_qid:%u, cmd=0x%x success!out_result=%u,q=%u,state=%u.",
			qid, cmd_in->command_id, out_result->op_result,
			out_result->qid, out_result->state);
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_rss)
int
jmnd2_cmd_set_rss(struct jmnd_cmd_channel *cmd_channel,
		     struct jmnd_rss_info *rss)
{
	struct jmnd_input_rss cmd_in = {0};
	struct jmnd_cmd_output_header cmd_out = {0};

	memcpy(&cmd_in.rss, rss, sizeof(struct jmnd_rss_info));
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_RX_RSS, 0,
				 &cmd_in,
				 sizeof(struct jmnd_input_rss),
				 &cmd_out,
				 sizeof(struct jmnd_cmd_output_header));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_get_permanent_mac)
int
jmnd2_cmd_get_permanent_mac(struct jmnd_cmd_channel *cmd_channel,
			       struct jmnd_input_get_permanet_mac *in,
			       struct jmnd_output_get_permanet_mac *out)
{
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_GET_PERMANET_MAC, 0,
				 in,
				 sizeof(struct jmnd_input_get_permanet_mac),
				 out,
				 sizeof(struct jmnd_output_get_permanet_mac));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_rx_mode)
int
jmnd2_cmd_set_rx_mode(struct jmnd_cmd_channel *cmd_channel,
			 struct jmnd_rx_mode *rx_mode,
			 uint16_t op)
{
	struct jmnd_input_rx_mode cmd_in = {0};
	struct jmnd_cmd_output_header cmd_out = {0};

	memcpy(&cmd_in.rx_mode, rx_mode, sizeof(struct jmnd_rx_mode));
	return jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_VPORT_RX_MODE, op,
				 &cmd_in,
				 sizeof(struct jmnd_input_rx_mode),
				 &cmd_out,
				 sizeof(struct jmnd_cmd_output_header));
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_l2_filter)
int
jmnd2_cmd_set_l2_filter(struct jmnd_cmd_channel *cmd_channel,
			 struct jmnd_l2_filter_data *l2_filter)
{
	int ret;
	struct jmnd_cmd_l2_filter cmd_in = {0};
	struct jmnd_cmd_l2_filter_out cmd_out = {0};

	memcpy(&cmd_in.data, l2_filter, sizeof(struct jmnd_l2_filter_data));
	ret = jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_L2_FILETER,
				 JMND_MAC_ADD,
				 &cmd_in,
				 sizeof(struct jmnd_cmd_l2_filter),
				 &cmd_out,
				 sizeof(cmd_out));
	if (ret != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%u.",
				JMND_OPC_SET_L2_FILETER, JMND_MAC_ADD,
				ret, cmd_out.header.status);
		return ret;
	}

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_l2_filter_rx_flag)
int
jmnd2_cmd_set_l2_filter_rx_flag(struct jmnd_cmd_channel *cmd_channel,
				   struct jmnd_cmd_l2filter_rx_flag *rx_flag)
{
	int ret;
	struct jmnd_cmd_l2_filter_rx_flag cmd_in = {0};
	struct jmnd_cmd_l2_filter_rx_flag_out cmd_out = {0};

	memcpy(&cmd_in.data, rx_flag, sizeof(struct jmnd_cmd_l2filter_rx_flag));
	ret = jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_L2_FILETER,
				 JMND_SET_RX_FLAG,
				 &cmd_in,
				 sizeof(struct jmnd_cmd_l2_filter_rx_flag),
				 &cmd_out,
				 sizeof(cmd_out));
	if (ret != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%u.",
				JMND_OPC_SET_L2_FILETER, JMND_SET_RX_FLAG,
				ret, cmd_out.header.status);
		return ret;
	}

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_reset_l2_filter)
int
jmnd2_cmd_reset_l2_filter(struct jmnd_cmd_channel *cmd_channel,
			 struct jmnd_l2_filter_reset_t *l2_reset)
{
	int ret;
	struct jmnd_cmd_l2_filter_reset cmd_in = {0};
	struct jmnd_cmd_output_header cmd_out = {0};

	memcpy(&cmd_in.reset, l2_reset, sizeof(struct jmnd_l2_filter_reset_t));
	ret = jmnd2_cmd_internal(cmd_channel, JMND_OPC_RESET_L2_FILETER,
				 0,
				 &cmd_in,
				 sizeof(struct jmnd_cmd_l2_filter_reset),
				 &cmd_out,
				 sizeof(struct jmnd_cmd_output_header));
	if (ret != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%u.",
				JMND_OPC_RESET_L2_FILETER, 0,
				ret, cmd_out.status);
		return ret;
	}
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_del_l2_filter)
int
jmnd2_cmd_del_l2_filter(struct jmnd_cmd_channel *cmd_channel,
			 struct jmnd_l2_filter_data *l2_filter)
{
	int ret;
	struct jmnd_cmd_l2_filter cmd_in = {0};
	struct jmnd_cmd_output_header cmd_out = {0};

	memcpy(&cmd_in.data, l2_filter, sizeof(struct jmnd_l2_filter_data));
	ret = jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_L2_FILETER,
				 JMND_MAC_DEL,
				 &cmd_in,
				 sizeof(struct jmnd_cmd_l2_filter),
				 &cmd_out,
				 sizeof(struct jmnd_cmd_output_header));
	if (ret != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%u.",
				JMND_OPC_SET_L2_FILETER, JMND_MAC_DEL,
				ret, cmd_out.status);
		return ret;
	}
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_vport_context)
int
jmnd2_cmd_set_vport_context(struct jmnd_cmd_channel *cmd_channel,
			 struct jmnd_cmd_vport_ctx_upd *vport_ctx,
			uint32_t len)
{
	int ret;
	struct jmnd_cmd_output_header cmd_out = {0};

	ret = jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_VPORT_CTX_UPD,
				 JMND_VPORT_CONTEXT_OP_USER,
				 (void *)vport_ctx,
				 len,
				 &cmd_out,
				 sizeof(struct jmnd_cmd_output_header));
	if (ret != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%u.",
				JMND_OPC_SET_VPORT_CTX_UPD, JMND_VPORT_CONTEXT_OP_USER,
				ret, cmd_out.status);
		return ret;
	}
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_clean_vport_context)
int
jmnd2_cmd_clean_vport_context(struct jmnd_cmd_channel *cmd_channel,
				 struct jmnd_cmd_vport_ctx_upd *vport_ctx,
				 uint32_t len)
{
	int ret;
	struct jmnd_cmd_output_header cmd_out = {0};

	ret = jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_VPORT_CTX_UPD,
				 JMND_VPORT_CONTEXT_OP_CLEAN,
				 (void *)vport_ctx,
				 len,
				 &cmd_out,
				 sizeof(struct jmnd_cmd_output_header));
	if (ret != 0) {
		JMND2_COMMON_LOG(ERR, "cmd error! [cmd_id=%u,op=%u] ret=%d,status=%u.",
				JMND_OPC_SET_VPORT_CTX_UPD, JMND_VPORT_CONTEXT_OP_CLEAN,
				ret, cmd_out.status);
		return ret;
	}
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_set_eswitch_mode)
int
jmnd2_cmd_set_eswitch_mode(struct jmnd_cmd_channel *cmd_channel,
			  struct jmnd_set_eswitch *in,
			  struct jmnd_set_eswitch_mode_out *out,
			  uint16_t op)
{
	int ret;
	struct jmnd_set_eswitch_mode_in cmd_in;

	memcpy(&cmd_in.set_eswitch, in, sizeof(*in));
	ret = jmnd2_cmd_internal(cmd_channel, JMND_OPC_SET_ESWITCH_MODE, op,
				&cmd_in,
				sizeof(cmd_in),
				out,
				sizeof(*out));

	return ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_cmd_fw_qp_set)
int
jmnd2_cmd_fw_qp_set(struct jmnd_cmd_channel *cmd_channel,
		       void *in_mem, void *out_mem,
		       uint16_t vnic_id, uint32_t qp_num)
{
	uint32_t cmd_in_size = sizeof(struct jmnd_cmd_input_header) +
			       sizeof(struct jmnd_cmd_qp_num_set_info);
	uint32_t out_size = sizeof(struct jmnd_cmd_output_header);
	struct jmnd_cmd_input_header *cmd_in = (struct jmnd_cmd_input_header *)in_mem;
	struct jmnd_cmd_output_header *cmd_out = (struct jmnd_cmd_output_header *)out_mem;
	struct jmnd_cmd_qp_num_set_info qp_num_info = {0};
	int ret;

	if (cmd_in == NULL || cmd_out == NULL) {
		JMND2_COMMON_LOG(ERR, "invalid cmd buffer (in_null=%d, out_null=%d)",
				 cmd_in == NULL, cmd_out == NULL);
		return -EINVAL;
	}

	cmd_in->command_id = JMND_OPC_SET_QP_NUM;
	cmd_in->command_op = 0;
	qp_num_info.sfi = vnic_id;
	qp_num_info.qp_num = qp_num;
	memcpy(jmnd_cmd_in_data(cmd_in), &qp_num_info, sizeof(qp_num_info));

	ret = jmnd2_cmd_send_bcr(cmd_channel, cmd_in, cmd_in_size,
				cmd_out, &out_size);
	if (ret != 0 || cmd_out->status != 0)
		ret = ret < 0 ? ret : -EIO;

	JMND2_COMMON_LOG(DEBUG, "fw_qp_set: cmd=0x%x,qp_num=%u,ret=%d,state=%u.",
			cmd_in->command_id, qp_num, ret, cmd_out->status);

	return ret;
}
