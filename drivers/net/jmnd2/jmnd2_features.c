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
