/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <errno.h>
#include <inttypes.h>
#include <rte_common.h>
#include <rte_memory.h>
#include <rte_malloc.h>
#include <rte_dev.h>
#include <ethdev_driver.h>

#include "jmnd2.h"
#include "jmnd2_logs.h"
#include "jmnd2_cmd_api.h"
#include "jmnd2_dev_cmds.h"

void
jmnd2_handle_offload_features(struct rte_eth_dev *dev, uint64_t *p_net_fs, uint64_t *p_ol_fs)
{
	const struct rte_eth_rxmode *rxmode = &dev->data->dev_conf.rxmode;

	if (rxmode->offloads & RTE_ETH_RX_OFFLOAD_SCATTER)
		*p_net_fs |= JMND2_NETDEV_F_RX_MERGE; /* rx_merge_en forever on */

	if (rxmode->offloads & RTE_ETH_RX_OFFLOAD_KEEP_CRC)
		*p_ol_fs |= JMND2_OFFLOAD_F_RX_KEEP_CRC;
	if (rxmode->offloads & RTE_ETH_RX_OFFLOAD_RSS_HASH)
		*p_ol_fs |= JMND2_OFFLOAD_F_RX_RSS_HASH;
}

void
jmnd2_get_rte_offloads(struct rte_eth_dev *dev, uint64_t *rx_offloads)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	uint64_t net_fs = priv->fs_cap.netdev;
	uint64_t ol_fs = priv->fs_cap.offloads;

	if (net_fs & JMND2_NETDEV_F_RX_MERGE)
		*rx_offloads |= RTE_ETH_RX_OFFLOAD_SCATTER;

	if (ol_fs & JMND2_OFFLOAD_F_RX_KEEP_CRC)
		*rx_offloads |= RTE_ETH_RX_OFFLOAD_KEEP_CRC;

	/* RSS hash is enabled by firmware by default. */
	*rx_offloads |= RTE_ETH_RX_OFFLOAD_RSS_HASH;
}

int
jmnd2_get_dev_feature(struct rte_eth_dev *dev, uint16_t feature_type, uint64_t *payload)
{
	int ret;
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);

	if (feature_type > JMND2_F_OP_OFFLOAD) {
		JMND2_INIT_LOG(ERR, "unknown feature_type %u", feature_type);
		return -EINVAL;
	}

	ret = jmnd2_cmd_get_dev_data(priv->pub_data->cmd_channel,
				    priv->cmd_mem.cmd_in_mem, priv->cmd_mem.cmd_out_mem,
				    JMND_OPC_GET_FEATURES, feature_type,
				    sizeof(*payload), payload);
	if (ret) {
		JMND2_INIT_LOG(ERR, "port=%u failed get_dev_feature.", priv->dev_port);
		return ret;
	}

	JMND2_INIT_LOG(DEBUG, "port=%u get_dev_feature success! type=%u,val=%" PRIx64 ".",
		       priv->dev_port, feature_type, *payload);
	return ret;
}

int
jmnd2_set_dev_feature(struct rte_eth_dev *dev, uint16_t feature_type, uint64_t payload)
{
	int ret;
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);

	if (feature_type > JMND2_F_OP_OFFLOAD) {
		JMND2_INIT_LOG(ERR, "unknown feature_type %u", feature_type);
		return -EINVAL;
	}

	ret = jmnd2_cmd_set_dev_data(priv->pub_data->cmd_channel,
				    priv->cmd_mem.cmd_in_mem, priv->cmd_mem.cmd_out_mem,
				    JMND_OPC_SET_FEATURES, feature_type,
				    (void *)&payload, sizeof(payload));
	if (ret) {
		JMND2_INIT_LOG(ERR, "port=%u failed set_dev_feature.", priv->dev_port);
		return ret;
	}

	JMND2_INIT_LOG(DEBUG, "port=%u set_dev_feature success! type=%u, val=%" PRIx64 ".",
		       priv->dev_port, feature_type, payload);
	return ret;
}

int
jmnd2_get_net_feature(struct rte_eth_dev *dev, uint16_t op_type, uint16_t *en)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);

	return jmnd2_cmd_get_net_feature(priv->pub_data->cmd_channel,
				       priv->dev_attr.vnic_id, op_type, en);
}

int
jmnd2_set_dev_cqe_templates(struct rte_eth_dev *dev, uint16_t cmd_op,
			    struct jmnd_set_cqe_agg_templ *cqe_templ)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);

	return jmnd2_cmd_set_dev_cqe_templ(priv->pub_data->cmd_channel, cmd_op, cqe_templ);
}

int
jmnd2_set_dev_intr_templates(struct rte_eth_dev *dev, uint16_t cmd_op,
			     struct jmnd_set_intr_agg_templ *intr_templ)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);

	return jmnd2_cmd_set_dev_intr_templ(priv->pub_data->cmd_channel, cmd_op, intr_templ);
}

int
jmnd2_dev_unbind_templates(struct rte_eth_dev *dev, uint16_t cmd_id, uint16_t cmd_op)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);

	return jmnd2_cmd_dev_unbind_templates(priv->pub_data->cmd_channel, cmd_id, cmd_op,
					 priv->dev_attr.vnic_id);
}

int
jmnd2_negotiate_features(struct rte_eth_dev *eth_dev, uint64_t feature_type,
			 uint64_t req_features, uint64_t *hw_features, uint64_t *neg_feature)
{
	int ret;

	ret = jmnd2_get_dev_feature(eth_dev, feature_type, hw_features);
	if (ret)
		return ret;

	*neg_feature = *hw_features & req_features;
	return jmnd2_set_dev_feature(eth_dev, feature_type, *neg_feature);
}

const uint32_t jmnd2_link_speed[JMND2_SPEED_MAX] = {
	[JMND2_SPEED_10GBASE] = RTE_ETH_SPEED_NUM_10G,
	[JMND2_SPEED_25GBASE] = RTE_ETH_SPEED_NUM_25G,
	[JMND2_SPEED_40GBASE] = RTE_ETH_SPEED_NUM_40G,
	[JMND2_SPEED_50GBASE] = RTE_ETH_SPEED_NUM_50G,
	[JMND2_SPEED_100GBASE] = RTE_ETH_SPEED_NUM_100G,
	[JMND2_SPEED_200GBASE] = RTE_ETH_SPEED_NUM_200G,
	[JMND2_SPEED_400GBASE] = RTE_ETH_SPEED_NUM_400G,
};

static const uint32_t jmnd2_link_duplex[JMND2_DUPLEX_MAX] = {
	[JMND2_HALF_DUPLEX] = RTE_ETH_LINK_HALF_DUPLEX,
	[JMND2_FULL_DUPLEX] = RTE_ETH_LINK_FULL_DUPLEX,
};

int
jmnd2_get_fw_link_info(struct rte_eth_dev *dev, struct rte_eth_link *link)
{
	int ret;
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd_input_dev_attr cmd_in = {0};
	struct jmnd_output_dev_attr cmd_out = {0};
	struct jmnd_in_ctx_speed_duplex in_info = {0};
	struct jmnd_out_ctx_speed_duplex out_info = {0};
	uint64_t speed_cmd_in[RTE_ALIGN_CEIL(sizeof(struct jmnd_cmd_input_header) +
					     sizeof(struct jmnd_in_ctx_speed_duplex),
					     sizeof(uint64_t)) / sizeof(uint64_t)] = {0};
	uint64_t speed_cmd_out[RTE_ALIGN_CEIL(sizeof(struct jmnd_cmd_output_header) +
					      sizeof(struct jmnd_out_ctx_speed_duplex),
					      sizeof(uint64_t)) / sizeof(uint64_t)] = {0};

	cmd_in.vnic_id = priv->dev_attr.vnic_id;
	ret = jmnd2_cmd_get_dev_link_attr(priv->pub_data->cmd_channel, &cmd_in, &cmd_out);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "port=%u failed to get attr info, ret=%d",
				  priv->dev_port, ret);
		return ret;
	}
	link->link_status = cmd_out.output.link_state;
	priv->dev_attr.link_state = link->link_status;

	in_info.vport_id = priv->dev_attr.vnic_id;
	ret = jmnd2_cmd_get_speed_duplex(priv->pub_data->cmd_channel,
					speed_cmd_in, speed_cmd_out,
					&in_info, &out_info);
	if (ret != 0) {
		JMND2_DRV_LOG(INFO, "port=%u failed to get speed duplex info, ret=%d",
			      priv->dev_port, ret);
		return ret;
	}

	if (out_info.speed < JMND2_SPEED_MAX)
		link->link_speed = jmnd2_link_speed[out_info.speed];
	else
		link->link_speed = RTE_ETH_SPEED_NUM_UNKNOWN;

	if (out_info.duplex_mode < JMND2_DUPLEX_MAX)
		link->link_duplex = jmnd2_link_duplex[out_info.duplex_mode];
	else
		link->link_duplex = RTE_ETH_LINK_FULL_DUPLEX;

	return 0;
}
