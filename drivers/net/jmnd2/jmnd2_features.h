/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef __JMND2_FEATURES_H__
#define __JMND2_FEATURES_H__

#include <stdint.h>
#include <rte_ethdev.h>

/* Crete netdev Features(negotiated by driver and device) */
#define JMND2_NETDEV_F_SOP_PADDING RTE_BIT64(0)
#define JMND2_NETDEV_F_EOP_PADDING RTE_BIT64(1)/*only decided by device, driver does nothing*/
#define JMND2_NETDEV_F_AUTO_SUPPRESS RTE_BIT64(2)
#define JMND2_NETDEV_F_INT_MODERATION RTE_BIT64(3)
#define JMND2_NETDEV_F_TX_INORDER RTE_BIT64(4)
#define JMND2_NETDEV_F_CQE_AGGREGATION RTE_BIT64(5)
#define JMND2_NETDEV_F_RX_MERGE RTE_BIT64(6)

#define JMND2_GLOBAL_F_TX_CQE_PADDING RTE_BIT32(0)
#define JMND2_GLOBAL_F_RX_CQE_PADDING RTE_BIT32(1)

#define JMND2_NET_FEAT_OP_RX_CQE_PADDING (5)
#define JMND2_NET_FEAT_OP_TX_CQE_PADDING (6)

#define JMND2_PMD_SUPPORTED_NETDEV_FEATURES \
	(JMND2_NETDEV_F_SOP_PADDING | \
	JMND2_NETDEV_F_EOP_PADDING  | \
	JMND2_NETDEV_F_AUTO_SUPPRESS    | \
	JMND2_NETDEV_F_INT_MODERATION   | \
	JMND2_NETDEV_F_TX_INORDER       | \
	JMND2_NETDEV_F_CQE_AGGREGATION  | \
	JMND2_NETDEV_F_RX_MERGE)

/* Crete Offload Features(negotiated by driver and device) */
#define JMND2_OFFLOAD_F_RX_RSS_HASH			RTE_BIT64(11)
#define JMND2_OFFLOAD_F_RX_TIMESTAMP		RTE_BIT64(12)
#define JMND2_OFFLOAD_F_RX_KEEP_CRC			RTE_BIT64(13)
#define JMND2_OFFLOAD_F_TX_SEND_ON_TIMESTAMP	RTE_BIT64(43)

#define JMND2_PMD_SUPPORTED_OFFLOAD_FEATURES	\
	(JMND2_OFFLOAD_F_RX_RSS_HASH | \
	JMND2_OFFLOAD_F_RX_KEEP_CRC)

#define JMND2_TEMPL_RX RTE_BIT32(0)
#define JMND2_TEMPL_TX RTE_BIT32(1)

enum jmnd2_features_op_type {
	JMND2_F_OP_NETDEV = 0,
	JMND2_F_OP_VIRTIO,
	JMND2_F_OP_OFFLOAD,
};

enum jmnd2_dev_type {
	JMND2_DEV_TYPE_VIRTIO_NET = 0,
	JMND2_DEV_TYPE_JMND_NET = 1,
};

struct jmnd2_features {
	uint64_t netdev; /*See JMND2_NETDEV_F_* above*/
	uint64_t virtio;
	uint64_t offloads; /*See JMND2_OFFLOAD_F_* above*/
	uint32_t net_global_features; /*cqe padding */
};

enum jmnd2_link_speed_op {
	JMND2_SPEED_10GBASE = 1,
	JMND2_SPEED_25GBASE,
	JMND2_SPEED_40GBASE,
	JMND2_SPEED_50GBASE,
	JMND2_SPEED_100GBASE,
	JMND2_SPEED_200GBASE,
	JMND2_SPEED_400GBASE,
	JMND2_SPEED_MAX,
};

enum jmnd2_link_duplex_op {
	JMND2_HALF_DUPLEX = 0,
	JMND2_FULL_DUPLEX,
	JMND2_DUPLEX_MAX,
};

extern const uint32_t jmnd2_link_speed[JMND2_SPEED_MAX];

#define JMND2_TX 1
#define JMND2_RX 0
#define JMND2_DEFAULT_FRAMES_MAX 20
#define JMND2_DEFAULT_INTR_MIN 1
#define JMND2_DEFAULT_INTR_MAX 2
#define JMND2_DEFAULT_AGG_TIMEOUT 50

struct rte_eth_dev;

void jmnd2_handle_offload_features(struct rte_eth_dev *dev, uint64_t *p_net_fs, uint64_t *p_ol_fs);
void jmnd2_get_rte_offloads(struct rte_eth_dev *dev, uint64_t *rx_offloads);
int jmnd2_get_dev_feature(struct rte_eth_dev *dev, uint16_t feature_type, uint64_t *payload);
int jmnd2_set_dev_feature(struct rte_eth_dev *dev, uint16_t feature_type, uint64_t payload);
int jmnd2_get_net_feature(struct rte_eth_dev *dev, uint16_t op_type, uint16_t *en);
int jmnd2_set_dev_cqe_templates(struct rte_eth_dev *dev, uint16_t cmd_op,
				struct jmnd_set_cqe_agg_templ *cqe_templ);
int jmnd2_set_dev_intr_templates(struct rte_eth_dev *dev, uint16_t cmd_op,
				 struct jmnd_set_intr_agg_templ *intr_templ);
int jmnd2_dev_unbind_templates(struct rte_eth_dev *dev, uint16_t cmd_id, uint16_t cmd_op);
int jmnd2_negotiate_features(struct rte_eth_dev *eth_dev, uint64_t feature_type,
			     uint64_t req_features, uint64_t *hw_features, uint64_t *neg_feature);
int jmnd2_get_fw_link_info(struct rte_eth_dev *dev, struct rte_eth_link *link);

#endif
