/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <sys/queue.h>
#include <stdio.h>
#include <errno.h>
#include <stdint.h>
#include <stdarg.h>

#include <rte_common.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ether.h>
#include <ethdev_driver.h>
#include <rte_dev.h>

#include "jmnd2.h"
#include "jmnd2_logs.h"
#include "jmnd2_rss.h"
#include "jmnd2_common_core.h"

#define RSS_L3_SRC	0x8
#define RSS_L3_DST	0x4
#define RSS_L4_SRC	0x2
#define RSS_L4_DST	0x1

#define RSS_L2_TYPE	0x4
#define RSS_L2_SRC	0x2
#define RSS_L2_DST	0x1

const uint8_t jmnd2_rss_hash_default_key[JMND2_RSS_HASH_KEY_LEN] = {
	0xDA, 0x56, 0x5A, 0x6D,
	0xC2, 0x0E, 0x5B, 0x25,
	0x3D, 0x25, 0x67, 0x41,
	0xB0, 0x8F, 0xA3, 0x43,
	0xCB, 0x2B, 0xCA, 0xD0,
	0xB4, 0x30, 0x7B, 0xAE,
	0xA3, 0x2D, 0xCB, 0x77,
	0x0C, 0xF2, 0x30, 0x80,
	0x3B, 0xB7, 0x42, 0x6A,
	0xFA, 0x01, 0xAC, 0xBE
};

static const uint64_t jmnd2_supported_hf =
	RTE_ETH_RSS_IPV4 | RTE_ETH_RSS_FRAG_IPV4 | RTE_ETH_RSS_NONFRAG_IPV4_TCP |
	RTE_ETH_RSS_NONFRAG_IPV4_UDP | RTE_ETH_RSS_NONFRAG_IPV4_SCTP |
	RTE_ETH_RSS_NONFRAG_IPV4_OTHER | RTE_ETH_RSS_IPV6 | RTE_ETH_RSS_FRAG_IPV6 |
	RTE_ETH_RSS_NONFRAG_IPV6_TCP | RTE_ETH_RSS_NONFRAG_IPV6_UDP |
	RTE_ETH_RSS_NONFRAG_IPV6_SCTP | RTE_ETH_RSS_NONFRAG_IPV6_OTHER |
	RTE_ETH_RSS_L2_PAYLOAD | RTE_ETH_RSS_PORT | RTE_ETH_RSS_ETH | RTE_ETH_RSS_L3_SRC_ONLY |
	RTE_ETH_RSS_L3_DST_ONLY | RTE_ETH_RSS_L4_SRC_ONLY | RTE_ETH_RSS_L4_DST_ONLY |
	RTE_ETH_RSS_L2_SRC_ONLY | RTE_ETH_RSS_L2_DST_ONLY | RTE_ETH_RSS_LEVEL_OUTERMOST |
	RTE_ETH_RSS_IPV6_EX | RTE_ETH_RSS_IPV6_UDP_EX | RTE_ETH_RSS_IPV6_TCP_EX |
	RTE_ETH_RSS_LEVEL_INNERMOST;

int
jmnd2_get_default_rss_config(uint64_t *rss_hf)
{
	*rss_hf = jmnd2_supported_hf;
	return 0;
}

static uint64_t jmnd2_get_rss_hash_l3_mask(uint64_t rss_hash_types)
{
	uint64_t mask = 0;

	if (rss_hash_types & RTE_ETH_RSS_L3_SRC_ONLY)
		mask |= RSS_L3_SRC;
	if (rss_hash_types & RTE_ETH_RSS_L3_DST_ONLY)
		mask |= RSS_L3_DST;

	if (mask == 0)
		mask = RSS_L3_SRC | RSS_L3_DST;
	return mask;
}

static uint64_t jmnd2_get_rss_hash_l4_mask(uint64_t rss_hash_types)
{
	uint64_t mask = 0;

	if (rss_hash_types & RTE_ETH_RSS_L4_SRC_ONLY)
		mask |= RSS_L4_SRC;
	if (rss_hash_types & RTE_ETH_RSS_L4_DST_ONLY)
		mask |= RSS_L4_DST;

	if (mask == 0)
		mask = RSS_L4_SRC | RSS_L4_DST;
	return mask;
}

static uint64_t
jmnd2_get_rss_hash_l3l4_mask(uint64_t rss_hash_types)
{
	return jmnd2_get_rss_hash_l3_mask(rss_hash_types) |
	       jmnd2_get_rss_hash_l4_mask(rss_hash_types);
}

static uint64_t jmnd2_get_rss_hash_l2_mask(uint64_t rss_hash_types)
{
	uint64_t mask = 0;

	if (rss_hash_types & RTE_ETH_RSS_L2_SRC_ONLY)
		mask |= RSS_L2_SRC;
	if (rss_hash_types & RTE_ETH_RSS_L2_DST_ONLY)
		mask |= RSS_L2_DST;
	if (rss_hash_types & RTE_ETH_RSS_L2_PAYLOAD)
		mask |= RSS_L2_TYPE;

	if (mask == 0)
		mask = RSS_L2_SRC | RSS_L2_DST | RSS_L2_TYPE;
	return mask;
}

static void
jmnd2_get_rss_hash_mask(uint64_t *hash_mask, uint64_t rss_hash_types)
{
	uint64_t mask = 0;

	if (rss_hash_types & RTE_ETH_RSS_IPV4 ||
	    rss_hash_types & RTE_ETH_RSS_NONFRAG_IPV4_OTHER) {
		mask |= (jmnd2_get_rss_hash_l3_mask(rss_hash_types) << 12);
		rss_hash_types |= RTE_ETH_RSS_NONFRAG_IPV4_TCP;
		rss_hash_types |= RTE_ETH_RSS_NONFRAG_IPV4_UDP;
		rss_hash_types |= RTE_ETH_RSS_NONFRAG_IPV4_SCTP;
	}

	if (rss_hash_types & RTE_ETH_RSS_FRAG_IPV4)
		mask |= (jmnd2_get_rss_hash_l3_mask(rss_hash_types) << 16);

	if (rss_hash_types & RTE_ETH_RSS_NONFRAG_IPV4_TCP)
		mask |= (jmnd2_get_rss_hash_l3l4_mask(rss_hash_types) << 4);

	if (rss_hash_types & RTE_ETH_RSS_NONFRAG_IPV4_UDP)
		mask |= (jmnd2_get_rss_hash_l3l4_mask(rss_hash_types));

	if (rss_hash_types & RTE_ETH_RSS_NONFRAG_IPV4_SCTP)
		mask |= (jmnd2_get_rss_hash_l3l4_mask(rss_hash_types) << 8);

	if (rss_hash_types & RTE_ETH_RSS_IPV6_EX)
		rss_hash_types |= RTE_ETH_RSS_IPV6;

	if (rss_hash_types & RTE_ETH_RSS_IPV6 ||
	    rss_hash_types & RTE_ETH_RSS_NONFRAG_IPV6_OTHER) {
		mask |= (jmnd2_get_rss_hash_l3_mask(rss_hash_types) << 32);
		rss_hash_types |= RTE_ETH_RSS_NONFRAG_IPV6_TCP;
		rss_hash_types |= RTE_ETH_RSS_NONFRAG_IPV6_UDP;
		rss_hash_types |= RTE_ETH_RSS_NONFRAG_IPV6_SCTP;
	}

	if (rss_hash_types & RTE_ETH_RSS_FRAG_IPV6)
		mask |= (jmnd2_get_rss_hash_l3_mask(rss_hash_types) << 36);

	if (rss_hash_types & RTE_ETH_RSS_IPV6_TCP_EX)
		rss_hash_types |= RTE_ETH_RSS_NONFRAG_IPV6_TCP;

	if (rss_hash_types & RTE_ETH_RSS_NONFRAG_IPV6_TCP)
		mask |= (jmnd2_get_rss_hash_l3l4_mask(rss_hash_types) << 24);

	if (rss_hash_types & RTE_ETH_RSS_IPV6_UDP_EX)
		rss_hash_types |= RTE_ETH_RSS_NONFRAG_IPV6_UDP;

	if (rss_hash_types & RTE_ETH_RSS_NONFRAG_IPV6_UDP)
		mask |= (jmnd2_get_rss_hash_l3l4_mask(rss_hash_types) << 20);

	if (rss_hash_types & RTE_ETH_RSS_NONFRAG_IPV6_SCTP)
		mask |= (jmnd2_get_rss_hash_l3l4_mask(rss_hash_types) << 28);

	if (rss_hash_types & RTE_ETH_RSS_L2_PAYLOAD ||
	    rss_hash_types & RTE_ETH_RSS_ETH) {
		mask |= (jmnd2_get_rss_hash_l2_mask(rss_hash_types) << 40);
	}

	if (rss_hash_types & RTE_ETH_RSS_PORT) {
		mask |= (jmnd2_get_rss_hash_l4_mask(rss_hash_types));
		mask |= (jmnd2_get_rss_hash_l4_mask(rss_hash_types) << 4);
		mask |= (jmnd2_get_rss_hash_l4_mask(rss_hash_types) << 8);
		mask |= (jmnd2_get_rss_hash_l4_mask(rss_hash_types) << 20);
		mask |= (jmnd2_get_rss_hash_l4_mask(rss_hash_types) << 24);
		mask |= (jmnd2_get_rss_hash_l4_mask(rss_hash_types) << 28);
	}
	*hash_mask = ~(mask);
}

int
jmnd2_rss_hash_update(struct rte_eth_dev *dev,
		      struct rte_eth_rss_conf *rss_conf)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_rss_info *priv_rss = &priv->rss_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_rss_info rss_info = {0};
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	/* Check rss_hf. */
	if ((rss_conf->rss_hf & ~jmnd2_supported_hf) != 0)
		return -EINVAL;

	/* Check rss_key. */
	if (rss_conf->rss_key != NULL && rss_conf->rss_key_len != JMND2_RSS_HASH_KEY_LEN) {
		JMND2_DRV_LOG(ERR, "invalid RSS key length:%u, should be:%u",
			      rss_conf->rss_key_len, JMND2_RSS_HASH_KEY_LEN);
		return -EINVAL;
	}

	/* Check if consistent with the previous */
	if (rss_conf->rss_hf == priv_rss->rss_hf && rss_conf->algorithm == priv_rss->rss_htype) {
		if (rss_conf->rss_key == NULL)
			return 0;

		ret = memcmp(rss_conf->rss_key, priv_rss->rss_key, JMND2_RSS_HASH_KEY_LEN);
		if (ret == 0)
			return 0;
	}

	rss_info.set_hash_mask_flag = 1;
	rss_info.vport_id = priv->dev_attr.vnic_id;

	switch (rss_conf->algorithm) {
	case RTE_ETH_HASH_FUNCTION_TOEPLITZ:
		rss_info.hash_alg = JMND_HASH_ALGO_TOEPLITZ;
		break;
	case RTE_ETH_HASH_FUNCTION_SIMPLE_XOR:
		rss_info.hash_alg = JMND_HASH_ALGO_XOR;
		break;
	case RTE_ETH_HASH_FUNCTION_SYMMETRIC_TOEPLITZ:
		rss_info.hash_alg = JMND_HASH_ALGO_SYMMETRIC_TOEPLITZ;
		break;
	default:
		rss_info.hash_alg = JMND_HASH_ALGO_TOEPLITZ;
		break;
	}

	switch (rss_conf->rss_hf & RTE_ETH_RSS_LEVEL_MASK) {
	case RTE_ETH_RSS_LEVEL_OUTERMOST:
		rss_info.ot_tunnel_num = JMND_HASH_LEVEL_OUTER_TUNNEL;
		rss_info.it_tunnel_num = JMND_HASH_LEVEL_INNER_TUNNEL;
		break;
	case RTE_ETH_RSS_LEVEL_INNERMOST:
		rss_info.ot_tunnel_num = JMND_HASH_LEVEL_INNER_PACKET;
		rss_info.it_tunnel_num = JMND_HASH_LEVEL_INNER_PACKET;
		break;
	default:
		rss_info.ot_tunnel_num = JMND_HASH_LEVEL_INNER_PACKET;
		rss_info.it_tunnel_num = JMND_HASH_LEVEL_INNER_PACKET;
		break;
	}

	if (rss_conf->rss_key != NULL) {
		rss_info.set_key_flag = 1;
		rss_info.key_len = rss_conf->rss_key_len;
		memcpy(rss_info.key, rss_conf->rss_key, rss_conf->rss_key_len);
	}

	jmnd2_get_rss_hash_mask(&rss_info.hash_mask, rss_conf->rss_hf);

	ret = jmnd2_cmd_set_rss(cmd_channel, &rss_info);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "Failed to apply new RSS config to the device, ret=%d", ret);
		return ret;
	}

	priv_rss->rss_htype = rss_conf->algorithm;
	priv_rss->rss_hf = rss_conf->rss_hf;
	if (rss_conf->rss_key != NULL) {
		priv_rss->rss_key_len = rss_conf->rss_key_len;
		memcpy(priv_rss->rss_key, rss_conf->rss_key, rss_conf->rss_key_len);
	}
	return 0;
}

int
jmnd2_rss_hash_conf_get(struct rte_eth_dev *dev,
			struct rte_eth_rss_conf *rss_conf)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_rss_info *priv_rss = &priv->rss_info;

	if (rss_conf == NULL)
		return -EINVAL;

	if (rss_conf->rss_key != NULL && rss_conf->rss_key_len >= priv_rss->rss_key_len)
		memcpy(rss_conf->rss_key, priv_rss->rss_key, priv_rss->rss_key_len);

	rss_conf->rss_key_len = priv_rss->rss_key_len;
	rss_conf->rss_hf = priv_rss->rss_hf;
	rss_conf->algorithm = priv_rss->rss_htype;
	return 0;
}

int
jmnd2_rss_reta_update(struct rte_eth_dev *dev,
		      struct rte_eth_rss_reta_entry64 *reta_conf,
		      uint16_t reta_size)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_rss_info *priv_rss = &priv->rss_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_rss_info rss_info = {0};
	int ret;
	uint32_t idx;
	uint32_t shift;
	uint32_t reta_size_max = RTE_MIN((uint32_t)priv->dev_attr.rss_max_ind_tbl_len,
					 (uint32_t)RTE_ETH_RSS_RETA_SIZE_512);

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	if (reta_size == 0)
		return 0;

	if (reta_size > reta_size_max) {
		JMND2_DRV_LOG(ERR, "reta_size should not exceed %u", reta_size_max);
		return -EINVAL;
	}

	rss_info.vport_id = priv->dev_attr.vnic_id;
	rss_info.set_reta_flag = 1;
	rss_info.reta_table_size = reta_size;
	memcpy(rss_info.reta_table, priv_rss->rss_ind_tbl, reta_size_max);

	for (uint32_t i = 0; i < reta_size; i++) {
		idx = i / RTE_ETH_RETA_GROUP_SIZE;
		shift = i % RTE_ETH_RETA_GROUP_SIZE;
		if ((reta_conf[idx].mask & RTE_BIT64(shift)) == 0)
			continue;

		if (reta_conf[idx].reta[shift] >= dev->data->nb_rx_queues) {
			JMND2_DRV_LOG(ERR, "queue id(%u) should not exceed %u",
				      reta_conf[idx].reta[shift], dev->data->nb_rx_queues);
			return -EINVAL;
		}

		rss_info.reta_table[i] = reta_conf[idx].reta[shift];
	}

	ret = jmnd2_cmd_set_rss(cmd_channel, &rss_info);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "Failed to apply new RSS config to the device, ret=%d", ret);
		return ret;
	}

	priv_rss->rss_ind_tbl_len = reta_size;
	for (uint32_t i = 0; i < reta_size; i++) {
		idx = i / RTE_ETH_RETA_GROUP_SIZE;
		shift = i % RTE_ETH_RETA_GROUP_SIZE;

		if ((reta_conf[idx].mask & RTE_BIT64(shift)) != 0)
			priv_rss->rss_ind_tbl[i] = reta_conf[idx].reta[shift];
	}

	return 0;
}

int
jmnd2_rss_reta_query(struct rte_eth_dev *dev,
		     struct rte_eth_rss_reta_entry64 *reta_conf,
		     uint16_t reta_size)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_rss_info *priv_rss = &priv->rss_info;
	uint32_t idx;
	uint32_t shift;
	uint32_t reta_size_max = RTE_MIN((uint32_t)priv->dev_attr.rss_max_ind_tbl_len,
					 (uint32_t)RTE_ETH_RSS_RETA_SIZE_512);

	if (reta_size == 0 || reta_size > reta_size_max)
		return -EINVAL;

	for (uint32_t i = 0; i < reta_size; i++) {
		idx = i / RTE_ETH_RETA_GROUP_SIZE;
		shift = i % RTE_ETH_RETA_GROUP_SIZE;
		if ((reta_conf[idx].mask & RTE_BIT64(shift)) != 0)
			reta_conf[idx].reta[shift] = priv_rss->rss_ind_tbl[i];
	}

	return 0;
}
