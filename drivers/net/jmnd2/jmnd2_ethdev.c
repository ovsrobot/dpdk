/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <inttypes.h>
#include <sys/queue.h>
#include <stdio.h>
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdarg.h>

#include <rte_common.h>
#include <rte_interrupts.h>
#include <rte_byteorder.h>
#include <rte_debug.h>
#include <rte_pci.h>
#include <rte_bus_pci.h>
#include <rte_ether.h>
#include <ethdev_driver.h>
#include <ethdev_pci.h>
#include <rte_memory.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_malloc.h>
#include <rte_dev.h>

#include "jmnd2.h"
#include "jmnd2_rxtx.h"
#include "jmnd2_logs.h"
#include "jmnd2_common_core.h"
#include "jmnd2_rss.h"
#include "jmnd2_features.h"
#include "jmnd2_ethdev.h"
#include "jmnd2_common.h"
#include "jmnd2_common_chl.h"
#include "jmnd2_hwrm.h"
#include "jmnd2_stats.h"

/* Vector value used to disable MSI for queue. */
#define JMND2_MSI_NO_VECTOR 0xFFFF
#define JMND2_JNET_DEFAULT_TEMPL_ID 0xFFFF /* jnet use 8-15 templ */
#define JMND2_JNET_DEFAULT_AGG_CNT 8

static const struct rte_pci_id pci_id_jmnd2_map[] = {
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_JMND, PCI_DEVICE_ID_JMND2_PF) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_JMND, PCI_DEVICE_ID_JMND2_VF) },
	{
		.vendor_id = 0,
	},
};

/* Default interrupt moderation templates */
static const struct jmnd_set_intr_agg_templ jmnd2_intr_mod_templ[] = {
	{
		.templ_id = JMND2_JNET_DEFAULT_TEMPL_ID,
		.coalesced_frames = JMND2_DEFAULT_FRAMES_MAX,
		.intr_timer_min = JMND2_DEFAULT_INTR_MIN,
		.intr_timer_max = JMND2_DEFAULT_INTR_MAX,
		.dir = JMND2_TX,
	},
	{
		.templ_id = JMND2_JNET_DEFAULT_TEMPL_ID,
		.coalesced_frames = JMND2_DEFAULT_FRAMES_MAX,
		.intr_timer_min = JMND2_DEFAULT_INTR_MIN,
		.intr_timer_max = JMND2_DEFAULT_INTR_MAX,
		.dir = JMND2_RX,
	},
};

/* Default CQE aggregation templates */
static const struct jmnd_set_cqe_agg_templ jmnd2_cqe_agg_templ[] = {
	{
		.templ_id = JMND2_JNET_DEFAULT_TEMPL_ID,
		.dir = JMND2_TX,
		.agg_timeout = JMND2_DEFAULT_AGG_TIMEOUT,
		.agg_count = JMND2_JNET_DEFAULT_AGG_CNT,
	},
	{
		.templ_id = JMND2_JNET_DEFAULT_TEMPL_ID,
		.dir = JMND2_RX,
		.agg_timeout = JMND2_DEFAULT_AGG_TIMEOUT,
		.agg_count = JMND2_JNET_DEFAULT_AGG_CNT,
	},
};

static int
jmnd2_mtu_set(struct rte_eth_dev *dev, uint16_t mtu);

static int
jmnd2_vport_ctx_upd_uc_and_mc(struct jmnd2_vport_info *vport,
			      struct jmnd_cmd_channel *cmd_channel,
			      uint8_t promisc_en, uint8_t promisc_chg,
			      uint8_t allmulticast_en, uint8_t allmulticast_chg);

static uint16_t
jmnd2_set_lsc_irq(struct jmnd2_priv *hw, uint16_t vec)
{
	struct jmnd_common_space *p_com_space =
		hw->pub_data->cfg.p_common_cfg_space;

	rte_write16(vec, (void *)(&p_com_space->event_vector));
	return rte_read16((void *)(&p_com_space->event_vector));
}

/* Caller must hold hw->state_lock */
static int
jmnd2_update_link_info(struct rte_eth_dev *dev)
{
	int ret = 0;
	struct rte_eth_link link = {0};
	struct rte_eth_conf *dev_conf = &dev->data->dev_conf;

	ret = jmnd2_get_fw_link_info(dev, &link);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "port%u get link info fail", dev->data->port_id);
		return ret;
	}

	link.link_autoneg = !(dev_conf->link_speeds & RTE_ETH_LINK_SPEED_FIXED);
	rte_eth_linkstatus_set(dev, &link);

	return ret;
}

static int
jmnd2_event_path_handler(struct rte_eth_dev *eth_dev,
			 union jmnd_evt_path_status evt_status,
			 struct jmnd_common_space *common_space)
{
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);
	struct jmnd_evt_entry *evt_entry_base, *evt_entry;
	struct jmnd_evt_buff evt_buff;
	uint32_t raw[sizeof(struct jmnd_evt_buff) / sizeof(uint32_t)];
	struct rte_eth_link prev_link, cur_link;
	bool lsc_changed = false;
	uint8_t offset = 0;
	uint8_t i;
	int ret = 0;

	/* Lock cross-repo contract: driver struct must match FW
	 * event_buffer size, otherwise MMIO over-read + stack corrupt.
	 */
	RTE_BUILD_BUG_ON(sizeof(struct jmnd_evt_buff) !=
			 sizeof(((struct jmnd_common_space *)0)->event_buffer));

	rte_spinlock_lock(&hw->state_lock);

	/* Copy event buffer from MMIO using rte_read32() to avoid direct
	 * dereference which causes SIGBUS on ARM64.  Use an intermediate
	 * uint32_t buffer to avoid alignment and strict-aliasing issues
	 * with casting &evt_buff (alignof(struct jmnd_evt_buff) == 1).
	 */
	for (i = 0; i < RTE_DIM(raw); i++)
		raw[i] = rte_read32(&((uint32_t *)common_space->event_buffer)[i]);
	memcpy(&evt_buff, raw, sizeof(evt_buff));

	if ((evt_buff.event_seq || hw->last_event_path_seq) &&
	    (hw->last_event_path_seq == evt_buff.event_seq ||
	     (uint8_t)(evt_buff.event_seq - hw->last_event_path_seq) > 1))
		JMND2_DRV_LOG(ERR, "check seq fail, seq:[%u-%u]",
			      evt_buff.event_seq, hw->last_event_path_seq);

	hw->last_event_path_seq = evt_buff.event_seq;

	if (evt_buff.event_entry_length > JMND_EVT_ENTRY_LEN_MAX) {
		JMND2_DRV_LOG(ERR, "the entry length=%u is out of range.",
			      evt_buff.event_entry_length);
		ret = -EINVAL;
		goto out;
	}

	if (!jmnd2_check_event_signature(&evt_buff)) {
		JMND2_DRV_LOG(ERR, "signature = %u check err", evt_buff.event_signature);
		ret = -EINVAL;
		goto out;
	}

	evt_entry_base = (struct jmnd_evt_entry *)evt_buff.event_entries;
	while (offset < evt_buff.event_entry_length) {
		evt_entry = (struct jmnd_evt_entry *)((uint32_t *)evt_entry_base + offset);

		if (evt_entry->event_data_length > JMND_EVT_ENTRY_LEN_MAX - 1) {
			JMND2_DRV_LOG(ERR,
				      "the data length=%u is out of range",
				      evt_entry->event_data_length);
			ret = -EINVAL;
			goto out;
		}

		offset = offset + evt_entry->event_data_length + JMND_EVT_ENTRY_HDR_SIZE;
		if (offset > evt_buff.event_entry_length) {
			JMND2_DRV_LOG(ERR,
				      "the data length is out of range, offset:%u entry_length:%u",
				      offset, evt_buff.event_entry_length);
			ret = -EINVAL;
			goto out;
		}

		switch (evt_entry->event_type) {
		case E_EVT_ENTRY_LSC:
			if (!hw->started)
				break;
			rte_eth_linkstatus_get(eth_dev, &prev_link);
			if (jmnd2_update_link_info(eth_dev) != 0) {
				JMND2_DRV_LOG(ERR, "Failed to update link info");
			} else {
				rte_eth_linkstatus_get(eth_dev, &cur_link);
				if (prev_link.link_status != cur_link.link_status)
					lsc_changed = true;
			}
			break;
		default:
			JMND2_DRV_LOG(INFO, "unsupported event entry type=0x%x",
				      evt_entry->event_type);
			break;
		}
	}

out:
	evt_status.event_busy = 0;
	rte_write8(evt_status.event_path_status, &common_space->evt_status.event_path_status);
	rte_spinlock_unlock(&hw->state_lock);

	if (lsc_changed)
		rte_eth_dev_callback_process(eth_dev, RTE_ETH_EVENT_INTR_LSC, NULL);

	return ret;
}

static void
jmnd2_parse_event_buff(struct rte_eth_dev *eth_dev)
{
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);
	struct jmnd_common_space *common_space = hw->pub_data->cfg.p_common_cfg_space;
	union jmnd_evt_path_status evt_status;

	evt_status.event_path_status = rte_read8(&common_space->evt_status.event_path_status);
	if (evt_status.event_busy == 0) {
		JMND2_DRV_LOG(DEBUG, "[%u] none interrupt occurred, status = %u.",
			      hw->dev_port, evt_status.event_path_status);
		return;
	}

	if (!evt_status.event_inline) {
		JMND2_DRV_LOG(DEBUG, "[%u] not inline, status = %u.",
			      hw->dev_port, evt_status.event_path_status);
		return;
	}

	if (jmnd2_event_path_handler(eth_dev, evt_status, common_space)) {
		JMND2_DRV_LOG(DEBUG, "[%u] event handle failed", hw->dev_port);
		return;
	}
}

static void
jmnd2_mac_swap(struct jmnd_mac *jmac)
{
	for (uint8_t idx = 0, tmp; idx < 3; idx++) {
		tmp = jmac->mac[idx];
		jmac->mac[idx] = jmac->mac[5 - idx];
		jmac->mac[5 - idx] = tmp;
	}
}

static void
jmnd2_interrupt_handler(void *param)
{
	struct rte_eth_dev *eth_dev = (struct rte_eth_dev *)param;

	jmnd2_parse_event_buff(eth_dev);

	if (rte_intr_ack(eth_dev->intr_handle) < 0)
		JMND2_DRV_LOG(ERR, "port %u failed to ack interrupt",
			      eth_dev->data->port_id);
}

static int
jmnd2_negotiate_all_features(struct rte_eth_dev *eth_dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);
	uint64_t req_netdev_fs = priv->features.netdev;
	uint64_t req_offloads_fs = priv->features.offloads;
	int ret;

	ret = jmnd2_negotiate_features(eth_dev, JMND2_F_OP_NETDEV,
				       req_netdev_fs, &priv->fs_cap.netdev, &priv->features.netdev);
	if (ret) {
		JMND2_INIT_LOG(ERR, "port %d nego net features failed! 0x%" PRIx64 "-0x%" PRIx64 ", ret=%d.",
			       eth_dev->data->port_id, req_netdev_fs, priv->features.netdev, ret);
		return ret;
	}
	priv->fs_cap.netdev &= JMND2_PMD_SUPPORTED_NETDEV_FEATURES;

	ret = jmnd2_negotiate_features(eth_dev, JMND2_F_OP_OFFLOAD, req_offloads_fs,
				       &priv->fs_cap.offloads, &priv->features.offloads);
	if (ret) {
		JMND2_INIT_LOG(ERR,
			       "port %d nego offload features failed! 0x%" PRIx64 "-0x%" PRIx64
			       ", ret=%d.", eth_dev->data->port_id, req_offloads_fs,
			       priv->features.offloads, ret);
		return ret;
	}
	priv->fs_cap.offloads &= JMND2_PMD_SUPPORTED_OFFLOAD_FEATURES;

#if defined(RTE_ARCH_ARM64) || defined(RTE_ARCH_ARM)
	ret = jmnd2_hwrm_set_cacheline_size(priv, RTE_CACHE_LINE_SIZE);
	if (ret) {
		JMND2_INIT_LOG(ERR, "port %u set cacheline size failed, ret=%d.",
			eth_dev->data->port_id, ret);
		return ret;
	}
#endif

	return 0;
}

static int
jmnd2_setup_net_features(struct rte_eth_dev *eth_dev)
{
	uint16_t i, templ_cnt;
	int ret;
	struct jmnd_set_cqe_agg_templ cqe_info;
	struct jmnd_set_intr_agg_templ intr_info;
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);
	uint16_t cqe_padd_en = 0;

	templ_cnt = RTE_DIM(jmnd2_cqe_agg_templ);
	for (i = 0; i < templ_cnt; i++) {
		cqe_info = jmnd2_cqe_agg_templ[i];
		cqe_info.sfi = priv->dev_attr.vnic_id;
		ret = jmnd2_set_dev_cqe_templates(eth_dev, 0, &cqe_info);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "[port%u] set cqe agg templ fail, ret=%d",
				      eth_dev->data->port_id, ret);
			return ret;
		}
	}

	templ_cnt = RTE_DIM(jmnd2_intr_mod_templ);
	for (i = 0; i < templ_cnt; i++) {
		intr_info = jmnd2_intr_mod_templ[i];
		intr_info.sfi = priv->dev_attr.vnic_id;
		ret = jmnd2_set_dev_intr_templates(eth_dev, 0, &intr_info);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "[port%u] set intr agg templ fail, ret=%d",
				      eth_dev->data->port_id, ret);
			return ret;
		}
	}

	priv->features.net_global_features = 0;
	ret = jmnd2_get_net_feature(eth_dev, JMND2_NET_FEAT_OP_RX_CQE_PADDING, &cqe_padd_en);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "[port%u] get rx cqe padding stat failed, ret=%d",
			      eth_dev->data->port_id, ret);
		return ret;
	}

	if (cqe_padd_en != 0)
		priv->features.net_global_features |= JMND2_GLOBAL_F_RX_CQE_PADDING;

	ret = jmnd2_get_net_feature(eth_dev, JMND2_NET_FEAT_OP_TX_CQE_PADDING, &cqe_padd_en);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "[port%u] get tx cqe padding stat failed, ret=%d",
			      eth_dev->data->port_id, ret);
		return ret;
	}
	if (cqe_padd_en != 0)
		priv->features.net_global_features |= JMND2_GLOBAL_F_TX_CQE_PADDING;

	return 0;
}

static int
jmnd2_unbind_net_templates(struct rte_eth_dev *eth_dev)
{
	int ret;

	ret = jmnd2_dev_unbind_templates(eth_dev, JMND_OPC_DEV_UNBIND_INTR_AGG_TEMPL,
					 JMND2_TEMPL_RX | JMND2_TEMPL_TX);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "[port%u] unbind intr agg templ fail, ret=%d",
			      eth_dev->data->port_id, ret);
		return ret;
	}

	ret = jmnd2_dev_unbind_templates(eth_dev, JMND_OPC_DEV_UNBIND_CQE_AGG_TEMPL,
					 JMND2_TEMPL_RX | JMND2_TEMPL_TX);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "[port%u] unbind cqe agg templ fail, ret=%d",
			      eth_dev->data->port_id, ret);
		return ret;
	}

	return 0;
}

static int
jmnd2_dev_configure(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);
	int ret;
	uint64_t req_feature = 0;
	uint64_t neo_feature = 0;
	uint64_t net_feature = hw->features.netdev;
	const bool use_app_rss_key =
		dev->data->dev_conf.rx_adv_conf.rss_conf.rss_key != NULL;
	struct rte_eth_rss_conf rss_conf = {0};
	uint8_t rss_key[JMND2_RSS_HASH_KEY_LEN] = {0};

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	JMND2_DRV_LOG(DEBUG, "JMND2 DEV configure, (dev-port: 0x%x-%u).",
		      hw->device_id, dev->data->port_id);

	if ((dev->data->dev_conf.rxmode.mq_mode & ~RTE_ETH_MQ_RX_RSS_FLAG) != 0) {
		JMND2_DRV_LOG(ERR, "port %u unsupported Rx mq_mode 0x%x",
			      dev->data->port_id, dev->data->dev_conf.rxmode.mq_mode);
		return -EINVAL;
	}

	if (dev->data->dev_conf.rxmode.mq_mode & RTE_ETH_MQ_RX_RSS_FLAG) {
		if (use_app_rss_key &&
		    dev->data->dev_conf.rx_adv_conf.rss_conf.rss_key_len !=
		    JMND2_RSS_HASH_KEY_LEN) {
			JMND2_DRV_LOG(ERR, "port %u RSS key len must be %s Bytes long",
				      dev->data->port_id, RTE_STR(JMND2_RSS_HASH_KEY_LEN));
			return -EINVAL;
		}
		memcpy(rss_key,
		       use_app_rss_key ?
		       dev->data->dev_conf.rx_adv_conf.rss_conf.rss_key :
		       jmnd2_rss_hash_default_key,
		       JMND2_RSS_HASH_KEY_LEN);
		rss_conf.rss_hf = dev->data->dev_conf.rx_adv_conf.rss_conf.rss_hf;
		switch (dev->data->dev_conf.rx_adv_conf.rss_conf.algorithm) {
		case RTE_ETH_HASH_FUNCTION_DEFAULT:
		case RTE_ETH_HASH_FUNCTION_TOEPLITZ:
			rss_conf.algorithm = RTE_ETH_HASH_FUNCTION_TOEPLITZ;
			break;
		case RTE_ETH_HASH_FUNCTION_SIMPLE_XOR:
		case RTE_ETH_HASH_FUNCTION_SYMMETRIC_TOEPLITZ:
			rss_conf.algorithm = dev->data->dev_conf.rx_adv_conf.rss_conf.algorithm;
			break;
		default:
			JMND2_DRV_LOG(WARNING,
				      "port %u unsupported RSS hash algorithm %u, using Toeplitz",
				      dev->data->port_id,
				      dev->data->dev_conf.rx_adv_conf.rss_conf.algorithm);
			rss_conf.algorithm = RTE_ETH_HASH_FUNCTION_TOEPLITZ;
			break;
		}
	} else {
		memcpy(rss_key, jmnd2_rss_hash_default_key, JMND2_RSS_HASH_KEY_LEN);
		rss_conf.rss_hf = 0;
		rss_conf.algorithm = RTE_ETH_HASH_FUNCTION_TOEPLITZ;
	}
	rss_conf.rss_key = rss_key;
	rss_conf.rss_key_len = JMND2_RSS_HASH_KEY_LEN;
	ret = jmnd2_rss_hash_update(dev, &rss_conf);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "JMND2 init rss failed, (dev-port: 0x%x-%u).",
			      hw->device_id, dev->data->port_id);
		return ret;
	}
	if (dev->data->dev_conf.rxmode.mq_mode & RTE_ETH_MQ_RX_RSS_FLAG)
		dev->data->dev_conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_RSS_HASH;
	jmnd2_handle_offload_features(dev, &net_feature, &req_feature);
	neo_feature = req_feature & hw->fs_cap.offloads;

	if (net_feature != hw->features.netdev) {
		ret = jmnd2_set_dev_feature(dev, JMND2_F_OP_NETDEV, net_feature);
		if (ret)
			return ret;

		hw->features.netdev = net_feature;
	}

	if (neo_feature != hw->features.offloads) {
		ret = jmnd2_set_dev_feature(dev, JMND2_F_OP_OFFLOAD, neo_feature);
		if (ret)
			return ret;

		hw->features.offloads = neo_feature;
	}
	ret = jmnd2_mtu_set(dev, dev->data->mtu);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "Port %u init mtu %u failed, ret=%d.",
			      dev->data->port_id, dev->data->mtu, ret);
		return ret;
	}

	return 0;
}

static int
check_speed(uint32_t link_speeds)
{
	uint32_t one_speed;

	if (!(link_speeds & RTE_ETH_LINK_SPEED_FIXED)) {
		JMND2_DRV_LOG(ERR, "Jmnd2 link_speeds 0x%x requires fixed speed", link_speeds);
		return -EINVAL;
	}

	one_speed = link_speeds & ~RTE_ETH_LINK_SPEED_FIXED;
	if (one_speed == 0 || (one_speed & (one_speed - 1))) {
		JMND2_DRV_LOG(ERR, "Jmnd2 link_speeds 0x%x must specify a single speed",
			      link_speeds);
		return -EINVAL;
	}
	if ((one_speed & JMND2_SPEED_CAPA) != one_speed) {
		JMND2_DRV_LOG(ERR, "Jmnd2 link_speeds 0x%x unsupported", link_speeds);
		return -EINVAL;
	}
	return 0;
}

static uint16_t
jmnd2_parse_link_speeds(uint32_t link_speeds)
{
	switch (link_speeds & ~RTE_ETH_LINK_SPEED_FIXED) {
	case RTE_ETH_LINK_SPEED_10G:
		return JMND2_SPEED_10GBASE;
	case RTE_ETH_LINK_SPEED_25G:
		return JMND2_SPEED_25GBASE;
	case RTE_ETH_LINK_SPEED_40G:
		return JMND2_SPEED_40GBASE;
	case RTE_ETH_LINK_SPEED_50G:
		return JMND2_SPEED_50GBASE;
	case RTE_ETH_LINK_SPEED_100G:
		return JMND2_SPEED_100GBASE;
	case RTE_ETH_LINK_SPEED_200G:
		return JMND2_SPEED_200GBASE;
	case RTE_ETH_LINK_SPEED_400G:
		return JMND2_SPEED_400GBASE;
	default:
		return JMND2_SPEED_10GBASE;
	}
}

static int
jmnd2_dev_set_link_up(struct rte_eth_dev *dev)
{
	struct rte_eth_link link = {0};
	struct jmnd2_priv *hw = dev->data->dev_private;
	struct rte_eth_conf *dev_conf = &dev->data->dev_conf;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_cmd_speed_duplex_set_info speed_duplex_info = {0};
	struct jmnd_cmd_traffic_en_set_info traffic_en_info = {0};
	int ret = 0;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	rte_spinlock_lock(&hw->state_lock);

	if (!hw->started) {
		JMND2_DRV_LOG(ERR, "Err eth dev not start, port_id=%u", dev->data->port_id);
		ret = -EIO;
		goto unlock;
	}

	rte_eth_linkstatus_get(dev, &link);

	if (link.link_status == RTE_ETH_LINK_UP)
		goto unlock;

	link.link_status = RTE_ETH_LINK_UP;
	link.link_speed = RTE_ETH_SPEED_NUM_NONE;
	link.link_duplex = RTE_ETH_LINK_FULL_DUPLEX;
	link.link_autoneg = !(dev_conf->link_speeds & RTE_ETH_LINK_SPEED_FIXED);

	if (hw->dev_attr.is_pf) {
		if (dev_conf->link_speeds) {
			ret = check_speed(dev_conf->link_speeds);
			if (ret) {
				JMND2_DRV_LOG(ERR,
					      "Jmnd2 set link up with invalid speeds 0x%x, port_id=%u",
					      dev_conf->link_speeds, dev->data->port_id);
				goto unlock;
			}
			speed_duplex_info.vport_id = hw->dev_attr.vnic_id;
			speed_duplex_info.auto_neg = 0;
			speed_duplex_info.duplex_mode = JMND2_FULL_DUPLEX;
			speed_duplex_info.speed = jmnd2_parse_link_speeds(dev_conf->link_speeds);
			link.link_speed = jmnd2_link_speed[speed_duplex_info.speed];
			ret = jmnd2_cmd_set_speed_duplex(cmd_channel, &speed_duplex_info);
			if (ret) {
				JMND2_DRV_LOG(ERR,
					      "Jmnd2 set link up with speeds 0x%x failed, port_id=%u",
					      dev_conf->link_speeds, dev->data->port_id);
				goto unlock;
			}
		}
		traffic_en_info.vport_id = hw->dev_attr.vnic_id;
		traffic_en_info.enable = 1;
		ret = jmnd2_cmd_set_traffic_en(cmd_channel, &traffic_en_info);
		if (ret) {
			JMND2_DRV_LOG(ERR,
				      "Jmnd2 set link up Failed, port_id=%u", dev->data->port_id);
			goto unlock;
		}
	}

	rte_eth_linkstatus_set(dev, &link);

unlock:
	rte_spinlock_unlock(&hw->state_lock);
	return ret;
}

static int
jmnd2_dev_set_link_down(struct rte_eth_dev *dev)
{
	struct rte_eth_link link = {0};
	struct jmnd_cmd_traffic_en_set_info traffic_en_info = {0};
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd2_priv *hw = dev->data->dev_private;
	int ret = 0;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	rte_spinlock_lock(&hw->state_lock);

	rte_eth_linkstatus_get(dev, &link);

	if (link.link_status == RTE_ETH_LINK_DOWN)
		goto unlock;

	if (hw->dev_attr.is_pf) {
		traffic_en_info.vport_id = hw->dev_attr.vnic_id;
		traffic_en_info.enable = 0;
		ret = jmnd2_cmd_set_traffic_en(cmd_channel, &traffic_en_info);
		if (ret) {
			JMND2_DRV_LOG(ERR,
				      "Jmnd2 set link down Failed, port_id=%u", dev->data->port_id);
			goto unlock;
		}
	}

	link.link_status = RTE_ETH_LINK_DOWN;
	rte_eth_linkstatus_set(dev, &link);

unlock:
	rte_spinlock_unlock(&hw->state_lock);
	return ret;
}

static int
jmnd2_link_update(struct rte_eth_dev *dev, int wait_to_complete __rte_unused)
{
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);
	int ret;

	/* lsc has been update link status */
	if (dev->data->dev_conf.intr_conf.lsc)
		return 0;

	rte_spinlock_lock(&hw->state_lock);
	ret = jmnd2_update_link_info(dev);
	rte_spinlock_unlock(&hw->state_lock);

	return ret;
}

static int
jmnd2_intr_enable(struct rte_eth_dev *dev)
{
	if (rte_intr_enable(dev->intr_handle) < 0)
		return -EIO;
	return 0;
}

static int
jmnd2_intr_disable(struct rte_eth_dev *dev)
{
	int ret;
	off_t msix_cap_pos;
	uint16_t msix_cap_ctrl;
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, struct rte_pci_device);
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);

	if (rte_intr_disable(dev->intr_handle) < 0)
		return -EIO;
	msix_cap_pos = rte_pci_find_capability(pci_dev, RTE_PCI_CAP_ID_MSIX);
	if (msix_cap_pos > 0) {
		ret = rte_pci_read_config(pci_dev,
					  &msix_cap_ctrl,
					  sizeof(msix_cap_ctrl),
					  msix_cap_pos + RTE_PCI_MSIX_FLAGS);
		if (ret == sizeof(msix_cap_ctrl))
			hw->msix_en = !!(msix_cap_ctrl & RTE_PCI_MSIX_FLAGS_ENABLE);
	}

	return 0;
}

static int
jmnd2_configure_intr(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	int ret;

	if (dev->data->dev_conf.intr_conf.lsc == 0)
		return 0;

	if (jmnd2_set_lsc_irq(priv, 0) == JMND_MSI_NO_VECTOR) {
		JMND2_DRV_LOG(ERR, "failed to set lsc intr vector");
		return -EIO;
	}

	ret = rte_intr_callback_register(dev->intr_handle,
					 jmnd2_interrupt_handler,
					 dev);
	if (ret < 0) {
		JMND2_DRV_LOG(ERR, "failed to register lsc intr callback: %d", ret);
		(void)jmnd2_set_lsc_irq(priv, JMND_MSI_NO_VECTOR);
		return ret;
	}

	ret = jmnd2_intr_enable(dev);
	if (ret < 0) {
		JMND2_DRV_LOG(ERR, "interrupt enable failed");
		rte_intr_callback_unregister_sync(dev->intr_handle,
						  jmnd2_interrupt_handler,
						  dev);
		(void)jmnd2_set_lsc_irq(priv, JMND_MSI_NO_VECTOR);
		return ret;
	}

	priv->lsc_intr_enabled = true;
	return 0;
}

static int
jmnd2_disable_intr(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	int ret, unreg_ret;

	if (!priv->lsc_intr_enabled)
		return 0;

	ret = jmnd2_intr_disable(dev);
	if (ret < 0)
		JMND2_DRV_LOG(ERR, "port %u failed to disable interrupt",
			      dev->data->port_id);

	(void)jmnd2_set_lsc_irq(priv, JMND_MSI_NO_VECTOR);

	unreg_ret = rte_intr_callback_unregister_sync(dev->intr_handle,
						      jmnd2_interrupt_handler,
						      dev);
	if (unreg_ret < 0) {
		JMND2_DRV_LOG(ERR, "port %u failed to unregister interrupt callback: %d",
			      dev->data->port_id, unreg_ret);
		if (ret == 0)
			ret = unreg_ret;
	}

	priv->lsc_intr_enabled = false;
	return ret;
}

static int
jmnd2_dev_stop_internal(struct rte_eth_dev *dev)
{
	int ret = 0, q_ret, intr_ret, i;
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct rte_eth_link link;

	if (priv->dev_umb_stats_enable) {
		(void)jmnd2_hwrm_clear_dev_umb_stats(priv);
		(void)jmnd2_hwrm_disable_dev_umb_stats(priv);
	}

	for (i = 0; i < dev->data->nb_rx_queues; i++) {
		if (dev->data->rx_queue_state[i] != RTE_ETH_QUEUE_STATE_STARTED)
			continue;
		q_ret = jmnd2_rx_queue_stop(dev, i);
		if (q_ret < 0) {
			JMND2_DRV_LOG(ERR, "port %u failed to stop rxq %d, ret=%d",
				      dev->data->port_id, i, q_ret);
			if (ret == 0)
				ret = q_ret;
		}
	}

	for (i = 0; i < dev->data->nb_tx_queues; i++) {
		if (dev->data->tx_queue_state[i] != RTE_ETH_QUEUE_STATE_STARTED)
			continue;
		q_ret = jmnd2_tx_queue_stop(dev, i);
		if (q_ret < 0) {
			JMND2_DRV_LOG(ERR, "port %u failed to stop txq %d, ret=%d",
				      dev->data->port_id, i, q_ret);
			if (ret == 0)
				ret = q_ret;
		}
	}

	/*
	 * Disable and synchronously unregister the LSC interrupt outside state_lock
	 * because the interrupt handler acquires state_lock and
	 * rte_intr_callback_unregister_sync() spins while the handler runs.
	 */
	intr_ret = jmnd2_disable_intr(dev);
	if (intr_ret < 0 && ret == 0)
		ret = intr_ret;

	rte_spinlock_lock(&priv->state_lock);
	memset(&link, 0, sizeof(link));
	rte_eth_linkstatus_set(dev, &link);
	rte_spinlock_unlock(&priv->state_lock);

	if (ret == 0) {
		priv->started = 0;
		dev->data->dev_started = 0;
	}

	return ret;
}

static int
jmnd2_dev_stop(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct rte_eth_intr_conf *intr_conf = &dev->data->dev_conf.intr_conf;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	JMND2_DRV_LOG(DEBUG, "port %u dev stop, intr_conf:(lsc=%u, rxq=%u).",
		      dev->data->port_id, intr_conf->lsc, intr_conf->rxq);
	if (priv->started == 0)
		return 0;

	return jmnd2_dev_stop_internal(dev);
}

static int
jmnd2_get_rx_scattered(struct rte_eth_dev *eth_dev)
{
	uint16_t buf_size;
	int i;

	if (eth_dev->data->dev_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER)
		return 1;

	for (i = 0; i < eth_dev->data->nb_rx_queues; i++) {
		struct jnet_queue *jq = eth_dev->data->rx_queues[i];

		buf_size = (uint16_t)(rte_pktmbuf_data_room_size(jq->rxq.mpool) -
				      RTE_PKTMBUF_HEADROOM);
		if (eth_dev->data->mtu + JMND2_PKT_OVERHEAD_MAX > buf_size)
			return 1;
	}
	return 0;
}

/*
 * VLAN filtering and stripping are not supported, but they may have been
 * left enabled in the device by a previous user.
 */
static int
jmnd2_vlan_offload_disable(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd_rx_mode rx_mode = {0};

	rx_mode.dvport_id = priv->dev_attr.vnic_id;
	rx_mode.vlan_filter = 0;
	rx_mode.vlan_strip = 0;

	return jmnd2_cmd_set_rx_mode(jmnd2_get_cmd_channel(dev), &rx_mode,
				     JMND_RX_MODE_VLAN_FILTER_EN | JMND_RX_MODE_VLAN_STRIP_EN);
}

static int
jmnd2_dev_start(struct rte_eth_dev *dev)
{
	int ret;
	uint16_t i;
	uint16_t group_id = 0;
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	JMND2_INIT_LOG(DEBUG, "start port %d,rx queues %u,tx queues %u.", dev->data->port_id,
		       dev->data->nb_rx_queues, dev->data->nb_tx_queues);

	ret = jmnd2_hwrm_set_dev_status(hw, JMND2_DEV_OK);
	if (ret) {
		JMND2_INIT_LOG(ERR, "port_id=%d set dev status %d failed.ret=%d", hw->dev_port,
			       JMND2_DEV_OK, ret);
		goto failed;
	}

	/* Finish the initialization of the queues */
	for (i = 0; i < dev->data->nb_rx_queues; i++) {
		ret = jmnd2_rx_queue_start(dev, i);
		if (ret < 0)
			goto failed;
	}

	for (i = 0; i < dev->data->nb_tx_queues; i++) {
		ret = jmnd2_tx_queue_start(dev, i);
		if (ret < 0)
			goto failed;
	}

	ret = jmnd2_hwrm_set_dev_qp_num(hw, dev->data->nb_rx_queues);
	if (ret) {
		JMND2_INIT_LOG(ERR, "port%u set qp num fail, ret=%d", dev->data->port_id, ret);
		goto failed;
	}

	ret = jmnd2_hwrm_enable_dev_umb_stats(hw, &group_id);
	if (ret == 0) {
		hw->dev_umb_stats_group_id = group_id;
		hw->dev_umb_stats_enable = true;
	}

	dev->data->scattered_rx = jmnd2_get_rx_scattered(dev);
	jmnd2_set_rxtx_funcs(dev);
	/*
	 * The embedded switch mode may be left over from a previous user
	 * of the device, only the legacy mode is supported.
	 */
	jmnd2_set_eswitch_mode(dev, JMND_ESWITCH_LEGACY);
	hw->started = 1;
	dev->data->dev_started = 1;
	ret = jmnd2_vlan_offload_disable(dev);
	if (ret) {
		JMND2_DRV_LOG(ERR,
			      "port %u failed to disable vlan offload",
			      dev->data->port_id);
		goto failed;
	}
	ret = jmnd2_configure_intr(dev);
	if (ret < 0)
		goto failed;

	/* Initialize Link state */
	rte_spinlock_lock(&hw->state_lock);
	jmnd2_update_link_info(dev);
	rte_spinlock_unlock(&hw->state_lock);
	JMND2_INIT_LOG(DEBUG, "Port %u started successfully.", dev->data->port_id);
	return 0;
failed:
	JMND2_INIT_LOG(ERR, "Port %u start failed", dev->data->port_id);
	jmnd2_dev_stop_internal(dev);
	return ret;
}

static int
jmnd2_dev_close(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	int ret = 0, stop_ret;

	JMND2_DRV_LOG(DEBUG, "port %u dev close, process type %u", dev->data->port_id,
		      rte_eal_process_type());

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	stop_ret = jmnd2_dev_stop(dev);
	if (stop_ret != 0)
		JMND2_DRV_LOG(ERR, "jmnd2 stop failed! ret %d", stop_ret);

	/* reset the NIC */
	if (dev->data->dev_flags & RTE_ETH_DEV_INTR_LSC)
		(void)jmnd2_set_lsc_irq(priv, JMND_MSI_NO_VECTOR);

	ret = jmnd2_unbind_net_templates(dev);
	if (ret != 0)
		JMND2_DRV_LOG(ERR, "jmnd2 unbind templates fail");

	for (int i = 0; i < dev->data->nb_rx_queues; i++)
		jmnd2_free_one_queue(dev, i * 2);

	for (int i = 0; i < dev->data->nb_tx_queues; i++)
		jmnd2_free_one_queue(dev, i * 2 + 1);

	if (dev->data->mac_addrs) {
		rte_free(dev->data->mac_addrs);
		dev->data->mac_addrs = NULL;
	}

	if (priv->cmd_mem.cmd_in_mem) {
		rte_free(priv->cmd_mem.cmd_in_mem);
		priv->cmd_mem.cmd_in_mem = NULL;
	}

	if (priv->cmd_mem.cmd_out_mem) {
		rte_free(priv->cmd_mem.cmd_out_mem);
		priv->cmd_mem.cmd_out_mem = NULL;
	}
	rte_free(priv->vport_info.uc_addrs);
	priv->vport_info.uc_addrs = NULL;

	rte_free(priv->vport_info.mc_addrs);
	priv->vport_info.mc_addrs = NULL;

	if (ret == 0)
		ret = stop_ret;

	return ret;
}

static int
jmnd2_set_rx_flag(struct jmnd_cmd_channel *cmd_channel, struct jmnd2_priv *priv,
		  uint8_t promisc_en, uint8_t promisc_chg,
		  uint8_t allmulticast_en, uint8_t allmulticast_chg)
{
	struct jmnd_cmd_l2filter_rx_flag rx_flag = {0};
	int ret;

	rx_flag.svport_id = priv->dev_attr.vnic_id;
	rx_flag.dvport_id = priv->dev_attr.vnic_id;
	rx_flag.bc_flag = 1;
	rx_flag.allmulticast_flag = allmulticast_chg;
	rx_flag.promisc_flag = promisc_chg;
	rx_flag.bc_on = 1;
	rx_flag.allmulticast_on = allmulticast_en;
	rx_flag.promisc_on = promisc_en;

	ret = jmnd2_cmd_set_l2_filter_rx_flag(cmd_channel, &rx_flag);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "pf Failed to set rx flag");
		return -EAGAIN;
	}

	return 0;
}

static int
jmnd2_promiscuous_enable(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	uint8_t allmulticast_en;
	uint8_t allmulticast_chg;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	if (dev->data->promiscuous) {
		JMND2_DRV_LOG(DEBUG,
			      "vnic(%d) already in promisc mode, no need to set",
			      priv->dev_attr.vnic_id);
		return 0;
	}

	rte_spinlock_lock(&priv->state_lock);
	allmulticast_en = priv->dev_attr.allmulticast_en;
	allmulticast_chg = priv->dev_attr.allmulticast_chg_flag;
	if (priv->dev_attr.is_pf) {
		ret = jmnd2_set_rx_flag(cmd_channel, priv, 1, 1,
					allmulticast_en, allmulticast_chg);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "failed to set rx flag");
			rte_spinlock_unlock(&priv->state_lock);
			return -EAGAIN;
		}
		priv->dev_attr.promisc_en = 1;
		priv->dev_attr.promisc_chg_flag = 1;
	}
	rte_spinlock_unlock(&priv->state_lock);

	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_upd_uc_and_mc(vport, cmd_channel,
						    1, 1, allmulticast_en,
						    allmulticast_chg);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "vf failed to enable promisc");
			return -EAGAIN;
		}
		rte_spinlock_lock(&priv->state_lock);
		priv->dev_attr.promisc_en = 1;
		priv->dev_attr.promisc_chg_flag = 1;
		rte_spinlock_unlock(&priv->state_lock);
	}

	vport->rx_flag |= JMND2_VPORT_RX_PROMISC;
	dev->data->promiscuous = 1;

	return 0;
}

static int
jmnd2_promiscuous_disable(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	uint8_t allmulticast_en;
	uint8_t allmulticast_chg;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	if (!dev->data->promiscuous) {
		JMND2_DRV_LOG(DEBUG,
			      "vnic(%d) already disable promisc mode, no need to set",
			      priv->dev_attr.vnic_id);
		return 0;
	}

	rte_spinlock_lock(&priv->state_lock);
	allmulticast_en = priv->dev_attr.allmulticast_en;
	allmulticast_chg = priv->dev_attr.allmulticast_chg_flag;
	if (priv->dev_attr.is_pf) {
		ret = jmnd2_set_rx_flag(cmd_channel, priv, 0, 1,
					allmulticast_en, allmulticast_chg);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "failed to set rx flag");
			rte_spinlock_unlock(&priv->state_lock);
			return -EAGAIN;
		}
		priv->dev_attr.promisc_en = 0;
		priv->dev_attr.promisc_chg_flag = 1;
	}
	rte_spinlock_unlock(&priv->state_lock);

	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_upd_uc_and_mc(vport, cmd_channel,
						    0, 1, allmulticast_en,
						    allmulticast_chg);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "vf failed to disable promisc");
			return -EAGAIN;
		}
		rte_spinlock_lock(&priv->state_lock);
		priv->dev_attr.promisc_en = 0;
		priv->dev_attr.promisc_chg_flag = 1;
		rte_spinlock_unlock(&priv->state_lock);
	}

	vport->rx_flag &= ~JMND2_VPORT_RX_PROMISC;
	dev->data->promiscuous = 0;

	return 0;
}

static int
jmnd2_allmulticast_enable(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	uint8_t promisc_en;
	uint8_t promisc_chg;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	if (dev->data->all_multicast) {
		JMND2_DRV_LOG(DEBUG,
			      "vnic(%d) already enable allmulticast, no need to set",
			      priv->dev_attr.vnic_id);
		return 0;
	}

	rte_spinlock_lock(&priv->state_lock);
	promisc_en = priv->dev_attr.promisc_en;
	promisc_chg = priv->dev_attr.promisc_chg_flag;
	if (priv->dev_attr.is_pf) {
		ret = jmnd2_set_rx_flag(cmd_channel, priv,
					promisc_en, promisc_chg, 1, 1);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "failed to set rx flag");
			rte_spinlock_unlock(&priv->state_lock);
			return -EAGAIN;
		}
		priv->dev_attr.allmulticast_en = 1;
		priv->dev_attr.allmulticast_chg_flag = 1;
	}
	rte_spinlock_unlock(&priv->state_lock);

	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_upd_uc_and_mc(vport, cmd_channel,
						    promisc_en, promisc_chg,
						    1, 1);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "vf failed to enable allmulticast");
			return -EAGAIN;
		}
		rte_spinlock_lock(&priv->state_lock);
		priv->dev_attr.allmulticast_en = 1;
		priv->dev_attr.allmulticast_chg_flag = 1;
		rte_spinlock_unlock(&priv->state_lock);
	}

	vport->rx_flag |= JMND2_VPORT_RX_ALLMULTI;
	dev->data->all_multicast = 1;

	return 0;
}

static int
jmnd2_allmulticast_disable(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	uint8_t promisc_en;
	uint8_t promisc_chg;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	if (!dev->data->all_multicast) {
		JMND2_DRV_LOG(DEBUG,
			      "vnic(%d) already disable allmulticast, no need to set",
			      priv->dev_attr.vnic_id);
		return 0;
	}

	rte_spinlock_lock(&priv->state_lock);
	promisc_en = priv->dev_attr.promisc_en;
	promisc_chg = priv->dev_attr.promisc_chg_flag;
	if (priv->dev_attr.is_pf) {
		ret = jmnd2_set_rx_flag(cmd_channel, priv,
					promisc_en, promisc_chg, 0, 1);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "failed to set rx flag");
			rte_spinlock_unlock(&priv->state_lock);
			return -EAGAIN;
		}
		priv->dev_attr.allmulticast_en = 0;
		priv->dev_attr.allmulticast_chg_flag = 1;
	}
	rte_spinlock_unlock(&priv->state_lock);

	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_upd_uc_and_mc(vport, cmd_channel,
						    promisc_en, promisc_chg,
						    0, 1);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "vf failed to disable allmulticast");
			return -EAGAIN;
		}
		rte_spinlock_lock(&priv->state_lock);
		priv->dev_attr.allmulticast_en = 0;
		priv->dev_attr.allmulticast_chg_flag = 1;
		rte_spinlock_unlock(&priv->state_lock);
	}

	vport->rx_flag &= ~JMND2_VPORT_RX_ALLMULTI;
	dev->data->all_multicast = 0;

	return 0;
}

static int
jmnd2_infos_get(struct rte_eth_dev *dev, struct rte_eth_dev_info *info)
{
	uint64_t rss_hash_types = 0;
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);

	info->min_rx_bufsize = JMND2_MIN_RX_BUFSIZE;
	info->max_rx_pktlen = JMND2_MAX_PKT_LEN;

	info->min_mtu = RTE_ETHER_MIN_MTU;
	info->max_mtu = JMND2_MTU_MAX;

	/*
	 * Since we need one CQ per QP, the limit is the minimum number
	 * between the two values.
	 */
	info->max_rx_queues = priv->max_queue_pairs;
	info->max_tx_queues = priv->max_queue_pairs;
	info->max_mac_addrs = priv->vport_info.uc_num;
	info->hash_key_size = JMND2_RSS_HASH_KEY_LEN;
	info->speed_capa = JMND2_SPEED_CAPA;

	jmnd2_get_rte_offloads(dev, &info->rx_offload_capa);
	info->tx_offload_capa |= RTE_ETH_TX_OFFLOAD_MULTI_SEGS;

	jmnd2_get_default_rss_config(&rss_hash_types);
	info->reta_size = RTE_MIN((uint32_t)priv->dev_attr.rss_max_ind_tbl_len,
				  (uint32_t)RTE_ETH_RSS_RETA_SIZE_512);
	info->flow_type_rss_offloads = rss_hash_types;
	info->rss_algo_capa = RTE_ETH_HASH_ALGO_CAPA_MASK(DEFAULT) |
			      RTE_ETH_HASH_ALGO_CAPA_MASK(TOEPLITZ) |
			      RTE_ETH_HASH_ALGO_CAPA_MASK(SIMPLE_XOR) |
			      RTE_ETH_HASH_ALGO_CAPA_MASK(SYMMETRIC_TOEPLITZ);

	info->rx_desc_lim = (struct rte_eth_desc_lim) {
		.nb_max = JMND2_MAX_QSIZE,
		.nb_min = JMND2_MIN_QSIZE,
		.nb_align = JMND2_QSIZE_ALIGN, /*power of 2*/
	};

	info->tx_desc_lim = (struct rte_eth_desc_lim) {
		.nb_max = JMND2_MAX_QSIZE,
		.nb_min = JMND2_MIN_QSIZE,
		.nb_align = JMND2_QSIZE_ALIGN, /*power of 2*/
		.nb_seg_max = JMND2_TX_MAX_SEGS,
		.nb_mtu_seg_max = JMND2_TX_MAX_SEGS,
	};

	info->default_txconf = (struct rte_eth_txconf){
		.tx_free_thresh = 32,
	};

	return 0;
}

static bool
jmnd2_dev_cap_mru_frag_supported(struct jmnd_cmd_channel *cmd_channel,
				 uint16_t sfi)
{
	struct jmnd_dev_common_cap cap = {0};
	int ret;

	ret = jmnd2_cmd_get_dev_cap(cmd_channel, JMND_DEV_CAP_COMMON, sfi,
				   sizeof(cap), (uint8_t *)&cap);
	if (ret) {
		JMND2_DRV_LOG(DEBUG, "failed to get common dev cap, ret=%d", ret);
		return false;
	}

	return cap.mru_frag_supported != 0;
}

static void
jmnd2_dev_probe_set_link_up(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_dev_common_cap cap = {0};
	struct jmnd_cmd_traffic_en_set_info link_force_down_info = {0};
	int ret;

	/* link force down cap is only meaningful for PF */
	if (!hw->dev_attr.is_pf)
		return;

	ret = jmnd2_cmd_get_dev_cap(cmd_channel, JMND_DEV_CAP_COMMON,
				   hw->dev_attr.vnic_id, sizeof(cap),
				   (uint8_t *)&cap);
	if (ret) {
		JMND2_DRV_LOG(DEBUG, "failed to get common dev cap, ret=%d", ret);
		return;
	}

	if (!cap.link_force_down_supported)
		return;

	link_force_down_info.vport_id = hw->dev_attr.vnic_id;
	/* 0x817 on crete fw means link force down: enable=0 cancels force, link up */
	link_force_down_info.enable = 0;
	ret = jmnd2_cmd_set_traffic_en(cmd_channel, &link_force_down_info);
	if (ret)
		JMND2_DRV_LOG(ERR,
			      "Jmnd2 probe set link up Failed, port_id=%u",
			      dev->data->port_id);
}

static int
jmnd2_mtu_set(struct rte_eth_dev *dev, uint16_t mtu)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_cmd_mtu_set_info mtu_info = {0};
	uint32_t mru;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	if (dev->data->dev_started) {
		JMND2_DRV_LOG(ERR, "Stop port %u before changing MTU!", dev->data->port_id);
		return -EBUSY;
	}

	mru = (uint32_t)mtu + JMND2_PKT_OVERHEAD_MAX;

	if (!(dev->data->dev_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER) &&
	    jmnd2_mru_is_invalid(dev, mru)) {
		/* New MTU is larger than rx buf and RX_OFFLOAD_SCATTER is disable */
		JMND2_DRV_LOG(ERR, "Error New MTU (0x%x).!", mtu);
		return -ENOTSUP;
	}

	if (priv->mtu_inited && priv->cur_mtu == mtu)
		return 0;

	mtu_info.dvport_id = priv->dev_attr.vnic_id;
	mtu_info.mtu = mru;

	if (!jmnd2_dev_cap_mru_frag_supported(cmd_channel, priv->dev_attr.vnic_id)) {
		JMND2_DRV_LOG(DEBUG, "skip set mtu %u, mru frag capability unsupported", mru);
	} else {
		ret = jmnd2_cmd_set_mtu(cmd_channel, &mtu_info);
		if (ret != 0) {
			JMND2_DRV_LOG(ERR, "Failed to set mtu, (MTU:%u, MRU:%u)", mtu, mru);
			return -EAGAIN;
		}
	}

	dev->data->mtu = mtu;
	priv->cur_mtu = mtu;
	priv->mtu_inited = true;
	return 0;
}

static int
jmnd2_vlan_filter_clear(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd_rx_mode rx_mode = {0};

	rx_mode.svport_id = priv->dev_attr.vnic_id;
	rx_mode.dvport_id = priv->dev_attr.vnic_id;
	rx_mode.vlan_filter = 0;
	rx_mode.vlan_range_num = 0;

	return jmnd2_cmd_set_rx_mode(jmnd2_get_cmd_channel(dev), &rx_mode,
				     JMND_RX_MODE_VLAN_RANGE_SET |
				     JMND_RX_MODE_VLAN_FILTER_EN);
}

int
jmnd2_vport_ctx_clean(struct rte_eth_dev *dev)
{
	int ret;
	uint32_t len = 0;
	struct jmnd_cmd_vport_ctx_upd *vport_ctx = NULL;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);

	len = sizeof(struct jmnd_cmd_vport_ctx_upd);
	len = RTE_ALIGN(len, sizeof(uint32_t));
	vport_ctx = calloc(1, len);
	if (vport_ctx == NULL) {
		JMND2_DRV_LOG(ERR, "vf failed to get vport ctx memory");
		return -ENOMEM;
	}

	vport_ctx->data.uc_chg_flag = 1;
	vport_ctx->data.mc_chg_flag = 1;
	vport_ctx->data.allmulticast_chg_flag = 1;
	vport_ctx->data.promisc_chg_flag = 1;
	vport_ctx->data.bc_chg_flag = 1;
	vport_ctx->data.allmulticast_on = 0;
	vport_ctx->data.promisc_on = 0;
	vport_ctx->data.bc_on = 0;
	vport_ctx->data.uc_list_num = 0;
	vport_ctx->data.mc_list_num = 0;

	ret = jmnd2_cmd_clean_vport_context(cmd_channel, vport_ctx, len);
	if (ret) {
		JMND2_DRV_LOG(ERR, "vf failed to clean vport ctx");
		free(vport_ctx);
		return -EAGAIN;
	}

	free(vport_ctx);
	return ret;
}

static int
jmnd2_vport_ctx_upd_uc_and_mc(struct jmnd2_vport_info *vport,
			      struct jmnd_cmd_channel *cmd_channel,
			      uint8_t promisc_en, uint8_t promisc_chg,
			      uint8_t allmulticast_en, uint8_t allmulticast_chg)
{
	int ret = 0;
	uint32_t uc_list_num = 0;
	uint32_t mc_list_num = 0;
	uint32_t i = 0;
	uint32_t j = 0;
	uint32_t pos = 0;
	uint32_t len = 0;
	struct jmnd_cmd_vport_ctx_upd *vport_ctx = NULL;

	for (i = 0; i < vport->uc_num; i++) {
		if (!rte_is_zero_ether_addr(&vport->uc_addrs[i]))
			uc_list_num++;
	}

	for (j = 0; j < vport->mc_num; j++) {
		if (!rte_is_zero_ether_addr(&vport->mc_addrs[j]))
			mc_list_num++;
	}

	len = sizeof(struct jmnd_cmd_vport_ctx_upd) +
				(uc_list_num + mc_list_num) * sizeof(struct jmnd_mac);
	len = RTE_ALIGN(len, sizeof(uint32_t));
	vport_ctx = calloc(1, len);
	if (vport_ctx == NULL) {
		JMND2_DRV_LOG(ERR, "vf Failed to get mac memory");
		return -ENOMEM;
	}

	vport_ctx->data.uc_list_num = uc_list_num;
	vport_ctx->data.mc_list_num = mc_list_num;
	vport_ctx->data.uc_chg_flag = 1;
	vport_ctx->data.allmulticast_on = allmulticast_en;
	vport_ctx->data.promisc_on = promisc_en;
	vport_ctx->data.allmulticast_chg_flag = allmulticast_chg;
	vport_ctx->data.promisc_chg_flag = promisc_chg;

	for (i = 0; i < vport->uc_num; i++) {
		if (rte_is_zero_ether_addr(&vport->uc_addrs[i]))
			continue;

		rte_ether_addr_copy(&vport->uc_addrs[i],
				    (struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
		pos++;
	}

	for (j = 0; j < vport->mc_num; j++) {
		if (rte_is_zero_ether_addr(&vport->mc_addrs[j]))
			continue;

		rte_ether_addr_copy(&vport->mc_addrs[j],
				    (struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
		pos++;
	}

	ret = jmnd2_cmd_set_vport_context(cmd_channel, vport_ctx, len);
	if (ret != 0) {
		JMND2_DRV_LOG(ERR, "vf failed to update vport context");
		free(vport_ctx);
		return -EAGAIN;
	}

	free(vport_ctx);
	return ret;
}

static int
jmnd2_vport_ctx_upd_uc(struct jmnd2_priv *priv,
		       struct jmnd2_vport_info *vport,
		       struct jmnd_cmd_channel *cmd_channel,
		       struct rte_ether_addr *mac_addr,
		       bool default_mac)
{
	int ret;
	uint32_t uc_list_num = 0;
	uint32_t mc_list_num = 0;
	uint32_t i = 0;
	uint32_t j = 0;
	uint32_t pos = 0;
	uint32_t len = 0;
	bool exist = false;
	struct jmnd_cmd_vport_ctx_upd *vport_ctx = NULL;

	if (default_mac)
		uc_list_num = 1;

	for (i = default_mac ? 1 : 0; i < vport->uc_num; i++) {
		if (rte_is_same_ether_addr(&vport->uc_addrs[i], mac_addr)) {
			exist = true;
			continue;
		}
		if (!rte_is_zero_ether_addr(&vport->uc_addrs[i]))
			uc_list_num++;
	}

	for (j = 0; j < vport->mc_num; j++) {
		if (rte_is_same_ether_addr(&vport->mc_addrs[j], mac_addr)) {
			exist = true;
			continue;
		}
		if (!rte_is_zero_ether_addr(&vport->mc_addrs[j]))
			mc_list_num++;
	}
	if (!exist && !default_mac)
		uc_list_num++;

	len = sizeof(struct jmnd_cmd_vport_ctx_upd) +
				(uc_list_num + mc_list_num) * sizeof(struct jmnd_mac);
	len = RTE_ALIGN(len, sizeof(uint32_t));
	vport_ctx = calloc(1, len);
	if (vport_ctx == NULL) {
		JMND2_DRV_LOG(ERR, "vf Failed to get mac memory");
		return -ENOMEM;
	}
	vport_ctx->data.uc_list_num = uc_list_num;
	vport_ctx->data.mc_list_num = mc_list_num;

	vport_ctx->data.uc_chg_flag = 1;
	vport_ctx->data.allmulticast_on = priv->dev_attr.allmulticast_en;
	vport_ctx->data.promisc_on = priv->dev_attr.promisc_en;
	vport_ctx->data.allmulticast_chg_flag = priv->dev_attr.allmulticast_chg_flag;
	vport_ctx->data.promisc_chg_flag = priv->dev_attr.promisc_chg_flag;

	if (default_mac) {
		rte_ether_addr_copy(mac_addr,
				    (struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
		pos++;
	}
	for (i = default_mac ? 1 : 0; i < vport->uc_num; i++) {
		if (rte_is_same_ether_addr(&vport->uc_addrs[i], mac_addr))
			continue;
		if (!rte_is_zero_ether_addr(&vport->uc_addrs[i])) {
			rte_ether_addr_copy(&vport->uc_addrs[i],
				(struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
			pos++;
		}
	}
	if (!exist && !default_mac) {
		rte_ether_addr_copy(mac_addr,
			    (struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
		pos++;
	}
	for (j = 0; j < vport->mc_num; j++) {
		if (rte_is_same_ether_addr(&vport->mc_addrs[j], mac_addr))
			continue;
		if (!rte_is_zero_ether_addr(&vport->mc_addrs[j])) {
			rte_ether_addr_copy(&vport->mc_addrs[j],
			    (struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
			pos++;
		}
	}

	ret = jmnd2_cmd_set_vport_context(cmd_channel, vport_ctx, len);
	if (ret) {
		JMND2_DRV_LOG(ERR, "vf Failed to set mac address");
		free(vport_ctx);
		return -EAGAIN;
	}
	free(vport_ctx);
	return ret;
}

static int
jmnd2_default_mac_addr_set(struct rte_eth_dev *dev, struct rte_ether_addr *mac_addr)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_l2_filter_data l2_filter = {};
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	/* Check mac_addr. */
	if (!rte_is_unicast_ether_addr(mac_addr) || rte_is_zero_ether_addr(mac_addr)) {
		JMND2_DRV_LOG(ERR, "invalid macs, mac_addr=" RTE_ETHER_ADDR_PRT_FMT ".",
			      RTE_ETHER_ADDR_BYTES(mac_addr));
		return -EINVAL;
	}

	if (rte_is_same_ether_addr(&vport->uc_addrs[0], mac_addr))
		return 0;

	/*pf notify one cell*/
	if (priv->dev_attr.is_pf) {
		l2_filter.svport_id = priv->dev_attr.vnic_id;
		l2_filter.destination = priv->dev_attr.vnic_id;
		rte_ether_addr_copy(&vport->uc_addrs[0], (struct rte_ether_addr *)&l2_filter.mac);
		jmnd2_mac_swap(&l2_filter.mac);
		ret = jmnd2_cmd_del_l2_filter(cmd_channel, &l2_filter);
		if (ret) {
			JMND2_DRV_LOG(ERR, "pf Failed to del mac address");
			return -EAGAIN;
		}

		rte_ether_addr_copy(mac_addr, (struct rte_ether_addr *)&l2_filter.mac);
		jmnd2_mac_swap(&l2_filter.mac);
		ret = jmnd2_cmd_set_l2_filter(cmd_channel, &l2_filter);
		if (ret) {
			JMND2_DRV_LOG(ERR, "pf Failed to set mac address");
			return -EAGAIN;
		}
		rte_ether_addr_copy(mac_addr, &vport->uc_addrs[0]);
	}

	/*vf notify all cell */
	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_upd_uc(priv, vport, cmd_channel, mac_addr, true);
		if (ret) {
			JMND2_DRV_LOG(ERR, "vf Failed to set default mac address");
			return ret;
		}
		rte_ether_addr_copy(mac_addr, &vport->uc_addrs[0]);
	}

	return 0;
}

static int
jmnd2_mac_addr_add(struct rte_eth_dev *dev, struct rte_ether_addr *mac_addr,
		   uint32_t index __rte_unused, uint32_t vmdq __rte_unused)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_l2_filter_data l2_filter = {};
	uint32_t i = 0;
	uint32_t uc_list_num = 0;
	uint32_t ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	/* Check if dev is pf or trust_vf. */
	if (JMND2_VF(vport) && !JMND2_VF_IS_TRUSTED(vport)) {
		JMND2_DRV_LOG(ERR, "cannot add MAC address to a VF interface");
		return -ENOTSUP;
	}

	/* Check mac_addr. */
	if (!rte_is_unicast_ether_addr(mac_addr) || rte_is_zero_ether_addr(mac_addr)) {
		JMND2_DRV_LOG(ERR, "invalid macs, mac_addr=" RTE_ETHER_ADDR_PRT_FMT ".",
			      RTE_ETHER_ADDR_BYTES(mac_addr));
		return -EINVAL;
	}

	for (i = 0; i < vport->uc_num; i++) {
		if (rte_is_same_ether_addr(mac_addr, &vport->uc_addrs[i])) {
			JMND2_DRV_LOG(ERR,
				      "two same macs, mac_addrs=" RTE_ETHER_ADDR_PRT_FMT ".",
				      RTE_ETHER_ADDR_BYTES(mac_addr));
			return -EINVAL;
		}

		if (!rte_is_zero_ether_addr(&vport->uc_addrs[i]))
			uc_list_num++;
	}


	if (uc_list_num >= vport->uc_num) {
		JMND2_DRV_LOG(ERR, "set uc mac exceed support %u num",
				vport->uc_num);
		return -ENOTSUP;
	}

	/* pf notify add cell */
	if (priv->dev_attr.is_pf) {
		l2_filter.svport_id = priv->dev_attr.vnic_id;
		l2_filter.destination = priv->dev_attr.vnic_id;
		rte_ether_addr_copy(mac_addr, (struct rte_ether_addr *)&l2_filter.mac);
		jmnd2_mac_swap(&l2_filter.mac);
		ret = jmnd2_cmd_set_l2_filter(cmd_channel, &l2_filter);
		if (ret) {
			JMND2_DRV_LOG(ERR, "pf Failed to set mac address");
			return -EAGAIN;
		}
	}

	/*vf notify all cell */
	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_upd_uc(priv, vport, cmd_channel, mac_addr, false);
		if (ret) {
			JMND2_DRV_LOG(ERR, "vf Failed to set mac address");
			return -EAGAIN;
		}
	}

	for (i = 0; i < vport->uc_num; i++) {
		if (rte_is_zero_ether_addr(&vport->uc_addrs[i])) {
			rte_ether_addr_copy(mac_addr, &vport->uc_addrs[i]);
			break;
		}
	}

	return 0;
}

static void
jmnd2_mac_addr_remove(struct rte_eth_dev *dev, uint32_t index)
{
	struct rte_ether_addr *mac_addr = NULL;
	struct rte_ether_addr null_mac_addr = {0};
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_l2_filter_data l2_filter = {};
	bool find = false;
	uint32_t ret;
	uint32_t i = 0;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return;

	/* Check if dev is pf or trust_vf. */
	if (JMND2_VF(vport) && !JMND2_VF_IS_TRUSTED(vport)) {
		JMND2_DRV_LOG(ERR, "cannot remove MAC address from a VF interface");
		return;
	}

	/* Check mac_addr. */
	mac_addr = &dev->data->mac_addrs[index];
	if (!rte_is_unicast_ether_addr(mac_addr) || rte_is_zero_ether_addr(mac_addr)) {
		JMND2_DRV_LOG(ERR, "invalid macs, mac_addr=" RTE_ETHER_ADDR_PRT_FMT ".",
			      RTE_ETHER_ADDR_BYTES(mac_addr));
		return;
	}

	for (i = 0; i < vport->uc_num; i++) {
		if (rte_is_unicast_ether_addr(&vport->uc_addrs[i]) &&
		    !rte_is_zero_ether_addr(&vport->uc_addrs[i]) &&
		    rte_is_same_ether_addr(&vport->uc_addrs[i], mac_addr)) {
			rte_ether_addr_copy(&vport->uc_addrs[i],
			    (struct rte_ether_addr *)&l2_filter.mac);
			find = true;
			break;
		}
	}
	if (!find) {
		JMND2_DRV_LOG(ERR, "mac remove mac_addr=" RTE_ETHER_ADDR_PRT_FMT " not found",
			      RTE_ETHER_ADDR_BYTES(mac_addr));
		return;
	}
	if (priv->dev_attr.is_pf) {
		l2_filter.svport_id = priv->dev_attr.vnic_id;
		l2_filter.destination = priv->dev_attr.vnic_id;
		rte_ether_addr_copy(mac_addr, (struct rte_ether_addr *)&l2_filter.mac);
		jmnd2_mac_swap(&l2_filter.mac);
		ret = jmnd2_cmd_del_l2_filter(cmd_channel, &l2_filter);
		if (ret) {
			JMND2_DRV_LOG(ERR, "pf failed to delete mac address");
			return;
		}
	}

	/* A VF also updates its vport context. */
	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_upd_uc(priv, vport, cmd_channel, mac_addr, false);
		if (ret) {
			JMND2_DRV_LOG(ERR, "vf failed to delete mac address");
			return;
		}
	}

	for (i = 0; i < vport->uc_num; i++)
		if (rte_is_same_ether_addr(&vport->uc_addrs[i], mac_addr))
			rte_ether_addr_copy(&null_mac_addr, &vport->uc_addrs[i]);
}

static bool
jmnd2_mc_mac_addr_is_exist(struct rte_ether_addr *mc_addrs, uint32_t num,
			   struct rte_ether_addr *mc_addr)
{
	uint32_t i = 0;

	for (i = 0; i < num; i++) {
		if (rte_is_same_ether_addr(mc_addr, &mc_addrs[i]))
			return true;
	}
	return false;
}

static int
jmnd2_vport_ctx_upd_mc_list(struct jmnd2_priv *priv,
			    struct jmnd2_vport_info *vport,
			    struct jmnd_cmd_channel *cmd_channel,
			    struct jmnd2_vport_mc_batch_data *mc_batch)
{
	int ret = 0;
	uint32_t uc_list_num = 0;
	uint32_t mc_list_num = 0;
	uint32_t i = 0;
	uint32_t j = 0;
	uint32_t pos = 0;
	uint32_t len = 0;

	struct jmnd_cmd_vport_ctx_upd *vport_ctx = NULL;

	for (i = 0; i < vport->uc_num; i++)
		if (!rte_is_zero_ether_addr(&vport->uc_addrs[i]))
			uc_list_num++;

	for (j = 0; j < mc_batch->add_num; j++) {
		if (!rte_is_zero_ether_addr(&mc_batch->mc_add[j]))
			mc_list_num++;
	}
	for (j = 0; j < mc_batch->retain_num; j++) {
		if (!rte_is_zero_ether_addr(&mc_batch->mc_retain[j]))
			mc_list_num++;
	}

	len = sizeof(struct jmnd_cmd_vport_ctx_upd) +
				(uc_list_num + mc_list_num) * sizeof(struct jmnd_mac);
	len = RTE_ALIGN(len, sizeof(uint32_t));
	vport_ctx = calloc(1, len);
	if (vport_ctx == NULL) {
		JMND2_DRV_LOG(ERR, "vf Failed to get mac memory");
		return -ENOMEM;
	}

	vport_ctx->data.uc_list_num = uc_list_num;
	vport_ctx->data.mc_list_num = mc_list_num;

	vport_ctx->data.mc_chg_flag = 1;
	vport_ctx->data.allmulticast_on = priv->dev_attr.allmulticast_en;
	vport_ctx->data.promisc_on = priv->dev_attr.promisc_en;
	vport_ctx->data.allmulticast_chg_flag = priv->dev_attr.allmulticast_chg_flag;
	vport_ctx->data.promisc_chg_flag = priv->dev_attr.promisc_chg_flag;

	for (i = 0; i < vport->uc_num; i++) {
		if (!rte_is_zero_ether_addr(&vport->uc_addrs[i])) {
			rte_ether_addr_copy(&vport->uc_addrs[i],
			    (struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
			pos++;
		}
	}

	for (j = 0; j < mc_batch->add_num; j++) {
		if (!rte_is_zero_ether_addr(&mc_batch->mc_add[j])) {
			rte_ether_addr_copy(&mc_batch->mc_add[j],
			    (struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
			pos++;
		}
	}

	for (j = 0; j < mc_batch->retain_num; j++) {
		if (!rte_is_zero_ether_addr(&mc_batch->mc_retain[j])) {
			rte_ether_addr_copy(&mc_batch->mc_retain[j],
			    (struct rte_ether_addr *)&vport_ctx->data.mac_list[pos]);
			pos++;
		}
	}

	ret = jmnd2_cmd_set_vport_context(cmd_channel, vport_ctx, len);
	if (ret) {
		JMND2_DRV_LOG(ERR, "vf failed to set multicast mac address");
		free(vport_ctx);
		return -EAGAIN;
	}
	free(vport_ctx);
	return ret;
}

static int
jmnd2_mc_list_get_batch(struct jmnd2_priv *priv,
			struct rte_ether_addr *mc_addr_set,
			uint32_t nb_mc_addr,
			struct jmnd2_vport_mc_batch_data *mc_batch)
{
	int ret = 0;
	uint32_t i = 0;
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct rte_ether_addr *mc_retain = NULL;
	struct rte_ether_addr *mc_add = NULL;
	struct rte_ether_addr *mc_del = NULL;
	uint32_t add_num = 0;
	uint32_t del_num = 0;
	uint32_t retain_num = 0;

	mc_retain = calloc(priv->vport_info.mc_num, sizeof(*mc_retain));
	mc_add = calloc(priv->vport_info.mc_num, sizeof(*mc_add));
	mc_del = calloc(priv->vport_info.mc_num, sizeof(*mc_del));

	if (mc_retain == NULL || mc_add == NULL || mc_del == NULL) {
		ret = -ENOMEM;
		JMND2_DRV_LOG(ERR, "mc_list mem fail");
		goto error;
	}

	for (i = 0; i < nb_mc_addr; i++) {
		if (rte_is_zero_ether_addr(&mc_addr_set[i]))
			continue;
		if (jmnd2_mc_mac_addr_is_exist(vport->mc_addrs,
					       priv->vport_info.mc_num,
					       &mc_addr_set[i])) {
			mc_retain[retain_num] = mc_addr_set[i];
			retain_num++;
		} else {
			mc_add[add_num++] = mc_addr_set[i];
		}
	}

	for (i = 0; i < priv->vport_info.mc_num; i++) {
		if (rte_is_zero_ether_addr(&vport->mc_addrs[i]))
			continue;
		if (!jmnd2_mc_mac_addr_is_exist(mc_addr_set,
						nb_mc_addr,
						&vport->mc_addrs[i])) {
			mc_del[del_num] = vport->mc_addrs[i];
			del_num++;
		}
	}

	mc_batch->add_num = add_num;
	mc_batch->del_num = del_num;
	mc_batch->retain_num = retain_num;
	mc_batch->mc_retain = mc_retain;
	mc_batch->mc_add = mc_add;
	mc_batch->mc_del = mc_del;

	return 0;
error:
	free(mc_add);
	free(mc_del);
	free(mc_retain);

	return ret;
}

static void
jmnd2_mc_list_ret_batch(struct jmnd2_vport_mc_batch_data *mc_batch)
{
	free(mc_batch->mc_add);
	free(mc_batch->mc_del);
	free(mc_batch->mc_retain);
}

static int
jmnd2_mc_mac_addr_list_set(struct rte_eth_dev *dev, struct rte_ether_addr *mc_addr_set,
			   uint32_t nb_mc_addr)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &priv->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	uint32_t i = 0;
	uint32_t j = 0;
	uint32_t pos = 0;
	int ret = 0;
	struct jmnd2_vport_mc_batch_data mc_batch = {};
	struct jmnd_l2_filter_data l2_filter = {};

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -E_RTE_SECONDARY;

	/* Check nb_mc_addr. */
	if (nb_mc_addr > priv->vport_info.mc_num) {
		JMND2_DRV_LOG(ERR, "invalid nb_mc_addr, nb_mc_addr=%u mc_num=%u",
			      nb_mc_addr, priv->vport_info.mc_num);
		return -EINVAL;
	}

	if (priv->vport_info.mc_num == 0)
		return 0;

	/* Check mc_addr_set. */
	for (i = 0; i < nb_mc_addr; i++) {
		if (!rte_is_multicast_ether_addr(&mc_addr_set[i])) {
			JMND2_DRV_LOG(ERR, "invalid macs, mac_addr=" RTE_ETHER_ADDR_PRT_FMT ".",
				      RTE_ETHER_ADDR_BYTES(&mc_addr_set[i]));
			return -EINVAL;
		}

		for (j = i + 1; j < nb_mc_addr; j++) {
			if (rte_is_same_ether_addr(&mc_addr_set[i], &mc_addr_set[j])) {
				JMND2_DRV_LOG(ERR,
					      "two same macs, mac_addrs=" RTE_ETHER_ADDR_PRT_FMT ".",
					      RTE_ETHER_ADDR_BYTES(&mc_addr_set[i]));
				return -EINVAL;
			}
		}
	}
	ret = jmnd2_mc_list_get_batch(priv, mc_addr_set, nb_mc_addr, &mc_batch);
	if (ret) {
		JMND2_DRV_LOG(ERR, "mc list get batch ret = %d err", ret);
		return ret;
	}

	if (priv->dev_attr.is_pf) {
		l2_filter.svport_id = priv->dev_attr.vnic_id;
		l2_filter.destination = priv->dev_attr.vnic_id;
		for (i = 0; i < mc_batch.del_num; i++) {
			rte_ether_addr_copy(&mc_batch.mc_del[i],
					    (struct rte_ether_addr *)&l2_filter.mac);
			jmnd2_mac_swap(&l2_filter.mac);
			ret = jmnd2_cmd_del_l2_filter(cmd_channel, &l2_filter);
			if (ret) {
				JMND2_DRV_LOG(ERR, "pf mc mac list del l2 filter fail");
				ret = -EAGAIN;
				goto error;
			}
		}

		for (i = 0; i < mc_batch.add_num; i++) {
			rte_ether_addr_copy(&mc_batch.mc_add[i],
					(struct rte_ether_addr *)&l2_filter.mac);
			jmnd2_mac_swap(&l2_filter.mac);
			ret = jmnd2_cmd_set_l2_filter(cmd_channel, &l2_filter);
			if (ret) {
				JMND2_DRV_LOG(ERR, "pf mc mac list add l2 filter fail");
				ret = -EAGAIN;
				goto error;
			}
		}
	}

	/* A VF also updates its vport context. */
	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_upd_mc_list(priv, vport, cmd_channel, &mc_batch);
		if (ret) {
			JMND2_DRV_LOG(ERR, "vf mc list upd ctx fail");
			ret = -EAGAIN;
			goto error;
		}
	}

	if (mc_batch.add_num || mc_batch.retain_num) {
		vport->rx_flag |= JMND2_VPORT_RX_MCAST;
		memset(vport->mc_addrs, 0,
			priv->vport_info.mc_num * sizeof(struct rte_ether_addr));

		for (i = 0; i < mc_batch.retain_num; i++) {
			rte_ether_addr_copy(&mc_batch.mc_retain[i], &vport->mc_addrs[pos]);
			pos++;
		}

		for (i = 0; i < mc_batch.add_num; i++) {
			rte_ether_addr_copy(&mc_batch.mc_add[i], &vport->mc_addrs[pos]);
			pos++;
		}
	} else {
		vport->rx_flag &= (~JMND2_VPORT_RX_MCAST);
		memset(vport->mc_addrs, 0,
			priv->vport_info.mc_num * sizeof(struct rte_ether_addr));
	}

	jmnd2_mc_list_ret_batch(&mc_batch);

	return 0;
error:
	jmnd2_mc_list_ret_batch(&mc_batch);
	return ret;
}

static int
jmnd2_fw_version_get(struct rte_eth_dev *dev, char *fw_ver, size_t fw_size)
{
	char version[JMND_FW_VERSION_LEN];
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(dev->data->dev_private);

	snprintf(version, JMND_FW_VERSION_LEN, "%u.%u.%u", priv->fw_ver_major,
		 priv->fw_ver_minor, priv->fw_revision);

	size_t size = strnlen(version, sizeof(version)) + 1;

	if (fw_size < size)
		return size;

	if (fw_ver != NULL)
		strlcpy(fw_ver, version, fw_size);

	return 0;
}

static const struct eth_dev_ops jmnd2_eth_ops = {
	.dev_configure = jmnd2_dev_configure,
	.dev_start = jmnd2_dev_start,
	.dev_stop = jmnd2_dev_stop,
	.dev_set_link_up = jmnd2_dev_set_link_up,
	.dev_set_link_down = jmnd2_dev_set_link_down,
	.dev_close = jmnd2_dev_close,
	.promiscuous_enable = jmnd2_promiscuous_enable,
	.promiscuous_disable = jmnd2_promiscuous_disable,
	.allmulticast_enable = jmnd2_allmulticast_enable,
	.allmulticast_disable = jmnd2_allmulticast_disable,
	.link_update = jmnd2_link_update,
	.stats_get = jmnd2_stats_get,
	.stats_reset = jmnd2_stats_reset,
	.dev_infos_get = jmnd2_infos_get,
	.dev_supported_ptypes_get = jmnd2_dev_supported_ptypes_get,
	.mtu_set = jmnd2_mtu_set,
	.rx_queue_start = jmnd2_rx_queue_start,
	.rx_queue_stop = jmnd2_rx_queue_stop,
	.tx_queue_start = jmnd2_tx_queue_start,
	.tx_queue_stop = jmnd2_tx_queue_stop,
	.rx_queue_setup = jmnd2_rx_queue_setup,
	.rx_queue_release = jmnd2_rx_queue_release,
	.tx_queue_setup = jmnd2_tx_queue_setup,
	.tx_queue_release = jmnd2_tx_queue_release,
	.rx_burst_mode_get = jmnd2_rx_burst_mode_get,
	.tx_burst_mode_get = jmnd2_tx_burst_mode_get,
	.mac_addr_set = jmnd2_default_mac_addr_set,
	.mac_addr_add = jmnd2_mac_addr_add,
	.mac_addr_remove = jmnd2_mac_addr_remove,
	.set_mc_addr_list = jmnd2_mc_mac_addr_list_set,
	.rxq_info_get = jmnd2_rxq_info_get,
	.txq_info_get = jmnd2_txq_info_get,
	.fw_version_get = jmnd2_fw_version_get,
	.reta_update = jmnd2_rss_reta_update,
	.reta_query = jmnd2_rss_reta_query,
	.rss_hash_update = jmnd2_rss_hash_update,
	.rss_hash_conf_get = jmnd2_rss_hash_conf_get,
};

static void
jmnd2_priv_fw_version_fill(struct jmnd2_priv *priv)
{
	struct jmnd_common_space *common_cfg = priv->cfg.p_common_cfg_space;

	if (common_cfg) {
		priv->fw_ver_major = rte_read16((void *)&common_cfg->fw_ver_major);
		priv->fw_ver_minor = rte_read16((void *)&common_cfg->fw_ver_minor);
		priv->fw_revision = rte_read16((void *)&common_cfg->fw_revision);
	}
}

static int
jmnd2_get_qp_capability(struct jmnd2_priv *priv)
{
	int ret;
	struct jmnd_cmd_qp_capbility_result result = {0};

	ret = jmnd2_cmd_get_dev_data(priv->pub_data->cmd_channel,
				    priv->cmd_mem.cmd_in_mem, priv->cmd_mem.cmd_out_mem,
				    JMND_OPC_GET_QP_CAP, 0,
				    sizeof(result), &result);
	if (ret) {
		JMND2_INIT_LOG(ERR, "sfi=%u failed get_qp_capability.", priv->dev_attr.vnic_id);
		return ret;
	}

	priv->max_queue_pairs = result.max_qp_num;
	priv->max_queue_size = result.max_queue_size;
	/* ctrl_queue_size = result.ctrl_queue_size; */
	JMND2_INIT_LOG(DEBUG, "sfi=%u get_qp_capability success! qp_num=%u,q_size=%u,ctrl_qsize=%u)",
		       priv->dev_attr.vnic_id, result.max_qp_num,
		       result.max_queue_size, result.ctrl_queue_size);
	return ret;
}

/*only no sriov and pf*/
static int
jmnd2_reset_l2_filter(struct rte_eth_dev *dev)
{
	int ret;
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_l2_filter_reset_t l2_filter_reset = {};

	if (!hw->dev_attr.is_pf)
		return 0;

	l2_filter_reset.svport_id =  hw->dev_attr.vnic_id;
	l2_filter_reset.eswitch_reset = 0;

	ret = jmnd2_cmd_reset_l2_filter(cmd_channel, &l2_filter_reset);
	if (ret) {
		JMND2_DRV_LOG(ERR, "pf = %u reset l2 filter fail",
				l2_filter_reset.svport_id);
		return -EAGAIN;
	}

	return 0;
}
int
jmnd2_get_dev_attr(struct rte_eth_dev *dev)
{
	int rtn;
	uint32_t len = 0;
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);
	struct jmnd2_vport_info *vport = &hw->vport_info;
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd_input_dev_attr cmd_in;
	struct jmnd_output_dev_attr cmd_out;

	cmd_in.vnic_id = hw->dev_attr.vnic_id;
	rtn = jmnd2_cmd_get_dev_attr(cmd_channel, &cmd_in, &cmd_out);
	if (rtn) {
		JMND2_DRV_LOG(ERR, "get dev attr failed!");
		return -EIO;
	}

	if (hw->dev_attr.vnic_id == cmd_out.output.vnic_id) {
		memcpy(&hw->dev_attr, &cmd_out.output, sizeof(hw->dev_attr));
	} else {
		JMND2_DRV_LOG(ERR, "the return sfi %d and expected sfi %d are not equal",
			      cmd_out.output.vnic_id, hw->dev_attr.vnic_id);
		return -EIO;
	}

	if (hw->dev_attr.is_trust)
		vport->attr_flag |= JMND2_VPORT_TRUSTED_VF_EN;

	if (hw->dev_attr.is_pf)
		vport->uc_num = hw->dev_attr.fw_uc_list_num;
	else
		vport->uc_num = JMND2_MAX_UC_MAC_NUM;
	vport->uc_num = RTE_MIN(vport->uc_num,
				(uint32_t)RTE_ETH_NUM_RECEIVE_MAC_ADDR);

	if (hw->dev_attr.is_pf)
		vport->mc_num = hw->dev_attr.eswitch_mc_mac_num;
	else
		vport->mc_num = JMND2_MAX_MC_MAC_NUM;

	if (vport->uc_num) {
		len = vport->uc_num * sizeof(struct rte_ether_addr);
		vport->uc_addrs = rte_zmalloc(NULL, len, 0);
		if (vport->uc_addrs == NULL) {
			JMND2_DRV_LOG(ERR, "dev attr uc addr mem failed");
			rtn = -ENOMEM;
			goto error;
		}
	}
	if (vport->mc_num) {
		len = vport->mc_num * sizeof(struct rte_ether_addr);
		vport->mc_addrs = rte_zmalloc(NULL, len, 0);
		if (vport->mc_addrs == NULL) {
			JMND2_DRV_LOG(ERR, "dev attr mc addr mem failed");
			rtn = -ENOMEM;
			goto error;
		}
	}

	JMND2_DRV_LOG(DEBUG, "DEV_ATTR vnic_id=%d", hw->dev_attr.vnic_id);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR fw_uc_list_num=%u", hw->dev_attr.fw_uc_list_num);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR fw_vst_vlan_layer=%u", hw->dev_attr.fw_vst_vlan_layer);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR fw_vgt_vlan_layer=%u", hw->dev_attr.fw_vgt_vlan_layer);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR fw_mtu_max_size=%u", hw->dev_attr.fw_mtu_max_size);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR eswitch_uc_mac_num=%u", hw->dev_attr.eswitch_uc_mac_num);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR eswitch_mc_mac_num=%u", hw->dev_attr.eswitch_mc_mac_num);

	JMND2_DRV_LOG(DEBUG, "DEV_ATTR default_mac=0x%x-%x-%x-%x-%x-%x",
		      hw->dev_attr.default_mac[5],
		      hw->dev_attr.default_mac[4], hw->dev_attr.default_mac[3],
		      hw->dev_attr.default_mac[2], hw->dev_attr.default_mac[1],
		      hw->dev_attr.default_mac[0]);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR is_pf=%d", hw->dev_attr.is_pf);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR is_trust=%d", hw->dev_attr.is_trust);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR mac_port_id=%d", hw->dev_attr.mac_port_id);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR lag_id=%d", hw->dev_attr.lag_id);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR lag_enable=%d", hw->dev_attr.lag_enable);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR link_state=%d", hw->dev_attr.link_state);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR is_sriov=%d", hw->dev_attr.is_sriov);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR is_vf0=%d", hw->dev_attr.is_vf0);
	JMND2_DRV_LOG(DEBUG, "DEV_ATTR fw_mc_mac_list_num=%d", hw->dev_attr.fw_mc_mac_list_num);

	return 0;
error:
	rte_free(vport->uc_addrs);
	vport->uc_addrs = NULL;
	rte_free(vport->mc_addrs);
	vport->mc_addrs = NULL;
	return rtn;
}

static int
jmnd2_get_hwaddr(struct rte_eth_dev *eth_dev)
{
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(eth_dev);
	struct jmnd_input_get_permanet_mac in = {0};
	struct jmnd_output_get_permanet_mac out = {0};
	uint32_t max_mac = priv->vport_info.uc_num;
	int ret;

	if (max_mac == 0) {
		JMND2_DRV_LOG(ERR, "no unicast MAC address entry");
		return -EINVAL;
	}

	/* The table size must match max_mac_addrs reported in dev_infos_get. */
	if (eth_dev->data->mac_addrs == NULL)
		eth_dev->data->mac_addrs =
		    rte_zmalloc("jmnd2_mac_tbl", RTE_ETHER_ADDR_LEN * max_mac, 0);
	if (eth_dev->data->mac_addrs == NULL) {
		JMND2_DRV_LOG(ERR, "failed to allocate MAC address table");
		return -ENOMEM;
	}

	/* default use random mac */
	rte_eth_random_addr((uint8_t *)&eth_dev->data->mac_addrs[0]);

	/* try to get pf mac from crete */
	if (priv->dev_attr.is_pf) {
		if (rte_is_zero_ether_addr((struct rte_ether_addr *)priv->dev_attr.default_mac)) {
			JMND2_DRV_LOG(WARNING, "get pf mac is all zero");
			return 0;
		}

		rte_ether_addr_copy((struct rte_ether_addr *)priv->dev_attr.default_mac,
				    &eth_dev->data->mac_addrs[0]);
		jmnd2_mac_swap((struct jmnd_mac *)&eth_dev->data->mac_addrs[0]);
		return 0;
	}

	/* try to get vf mac from crete */
	ret = jmnd2_cmd_get_permanent_mac(cmd_channel, &in, &out);
	if (ret) {
		JMND2_DRV_LOG(WARNING, "can not get vf mac");
		return 0;
	}

	if (rte_is_zero_ether_addr((struct rte_ether_addr *)out.get_mac.mac)) {
		JMND2_DRV_LOG(WARNING, "get vf mac is all zero");
		return 0;
	}

	rte_ether_addr_copy((struct rte_ether_addr *)out.get_mac.mac,
			    &eth_dev->data->mac_addrs[0]);
	return 0;
}

static int
jmnd2_dev_init(struct rte_eth_dev *eth_dev, void *params)
{
	int ret;
	uint16_t sfi;
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(eth_dev, struct rte_pci_device);
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);
	struct jmnd2_init_info *dev_params = (struct jmnd2_init_info *)params;
	struct jmnd2_vport_info *vport = &priv->vport_info;

	eth_dev->dev_ops = &jmnd2_eth_ops;
	eth_dev->rx_queue_count = jmnd2_rx_queue_count;
	eth_dev->rx_descriptor_status = jmnd2_rx_descriptor_status;
	eth_dev->tx_descriptor_status = jmnd2_tx_descriptor_status;

	if (rte_eal_process_type() == RTE_PROC_SECONDARY) {
		jmnd2_set_rxtx_funcs(eth_dev);
		return 0;
	}

	rte_eth_copy_pci_info(eth_dev, pci_dev);

	priv->pub_data = dev_params->pub_data;

	memcpy(&priv->cfg, &dev_params->pub_data->cfg, sizeof(struct jmnd_p_cfg));
	memset(&priv->features, 0, sizeof(priv->features));
	rte_spinlock_init(&priv->state_lock);
	priv->dev_port = eth_dev->data->port_id;
	priv->vendor_id = pci_dev->id.vendor_id;
	priv->device_id = pci_dev->id.device_id;
	if (priv->device_id  == PCI_DEVICE_ID_JMND2_VF)
		priv->vport_info.attr_flag |= JMND2_VPORT_VF;

	priv->cmd_mem.cmd_in_mem = rte_malloc("cmd_input_mem", 1024, 0);
	if (priv->cmd_mem.cmd_in_mem == NULL) {
		JMND2_DRV_LOG(ERR, "reserve mem for cmd in desc fail!");
		ret = -ENOMEM;
		goto err_exit;
	}

	priv->cmd_mem.cmd_out_mem = rte_malloc("cmd_output_mem", 1024, 0);
	if (priv->cmd_mem.cmd_out_mem == NULL) {
		JMND2_DRV_LOG(ERR, "reserve mem for cmd out desc fail!");
		ret = -ENOMEM;
		goto err_exit;
	}

	jmnd2_priv_fw_version_fill(priv);
	JMND2_INIT_LOG(DEBUG, "fw_ver_major=%d, fw_ver_minor=%d, fw_revision=%d",
			priv->fw_ver_major, priv->fw_ver_minor, priv->fw_revision);

	ret = jmnd2_hwrm_set_dev_type(priv, JMND2_DEV_TYPE_JMND_NET);
	if (ret)
		goto err_exit;

	priv->dev_type = JMND2_DEV_TYPE_JMND_NET;
	ret = jmnd2_hwrm_get_dev_sfi(eth_dev, JMND_GET_DEV_SFI_OP_SELF, 0, &sfi);
	if (ret != 0) {
		JMND2_INIT_LOG(ERR, "Fail to get dev sfi, ret=%d", ret);
		goto err_exit;
	}

	priv->dev_attr.vnic_id = sfi;
	JMND2_INIT_LOG(DEBUG, "port_id %d[sfi %u] vendorID=0x%x deviceID=0x%x",
		       eth_dev->data->port_id, priv->dev_attr.vnic_id, pci_dev->id.vendor_id,
		       pci_dev->id.device_id);
	ret = jmnd2_get_dev_attr(eth_dev);
	if (ret != 0) {
		JMND2_INIT_LOG(ERR, "Fail to get dev attr,sfi=%d ret=%d", sfi, ret);
		goto err_exit;
	}

	jmnd2_dev_probe_set_link_up(eth_dev);

	ret = jmnd2_reset_l2_filter(eth_dev);
	if (ret != 0) {
		JMND2_INIT_LOG(ERR, "Fail to reset l2 filter,sfi=%d ret=%d", sfi, ret);
		goto err_exit;
	}

	if (JMND2_VF(vport)) {
		ret = jmnd2_vport_ctx_clean(eth_dev);
		if (ret)
			goto err_exit;

		/* A previous process may have left its vlan filter on this VF. */
		ret = jmnd2_vlan_filter_clear(eth_dev);
		if (ret)
			goto err_exit;
	}

	/* configure mac address */
	ret = jmnd2_get_hwaddr(eth_dev);
	if (ret)
		goto err_exit;
	ret = jmnd2_default_mac_addr_set(eth_dev, &eth_dev->data->mac_addrs[0]);
	if (ret)
		goto err_exit;

	priv->features.netdev = JMND2_PMD_SUPPORTED_NETDEV_FEATURES;
	priv->features.offloads = JMND2_PMD_SUPPORTED_OFFLOAD_FEATURES;
	ret = jmnd2_negotiate_all_features(eth_dev);
	if (ret)
		goto err_exit;

	ret = jmnd2_setup_net_features(eth_dev);
	if (ret)
		goto err_exit;

	ret = jmnd2_get_qp_capability(priv);
	if (ret)
		goto err_exit;

	JMND2_INIT_LOG(DEBUG, "port %u queue pair capability: max_qp=%u, max_qsize=%u.",
		       eth_dev->data->port_id, priv->max_queue_pairs, priv->max_queue_size);
	return 0;
err_exit:

	if (priv->cmd_mem.cmd_in_mem) {
		rte_free(priv->cmd_mem.cmd_in_mem);
		priv->cmd_mem.cmd_in_mem = NULL;
	}

	if (priv->cmd_mem.cmd_out_mem) {
		rte_free(priv->cmd_mem.cmd_out_mem);
		priv->cmd_mem.cmd_out_mem = NULL;
	}

	rte_free(vport->uc_addrs);
	vport->uc_addrs = NULL;
	rte_free(vport->mc_addrs);
	vport->mc_addrs = NULL;

	if (eth_dev->data->mac_addrs) {
		rte_free(eth_dev->data->mac_addrs);
		eth_dev->data->mac_addrs = NULL;
	}
	return ret;
}

static int
jmnd2_dev_uninit(struct rte_eth_dev *eth_dev)
{
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	jmnd2_dev_close(eth_dev);

	return 0;
}

static int
jmnd2_pci_probe(struct jmnd_common_device *cdev)
{
	struct rte_pci_device *pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
	struct jmnd2_init_info dev_params;
	int ret;

	JMND2_INIT_LOG_RAW(INFO, "JMND2: %s enter into %s", pci_dev->device.name, __func__);

	dev_params.pub_data = &cdev->pub_data;
	ret = rte_eth_dev_create(&pci_dev->device, pci_dev->device.name,
				 sizeof(struct jmnd2_priv),
				 eth_dev_pci_specific_init, pci_dev,
				 jmnd2_dev_init, &dev_params);
	if (ret != 0)
		JMND2_INIT_LOG(ERR, "dev %s probe failed.", pci_dev->device.name);

	return ret;
}

static int
jmnd2_pci_remove(struct jmnd_common_device *cdev)
{
	struct rte_pci_device *pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
	struct rte_eth_dev *eth_dev;

	eth_dev = rte_eth_dev_allocated(pci_dev->device.name);
	if (!eth_dev) {
		JMND2_INIT_LOG(DEBUG, "device %s has been removed", pci_dev->device.name);
		return 0;
	}

	return rte_eth_dev_destroy(eth_dev, jmnd2_dev_uninit);
}

static struct jmnd_class_driver jmnd2_net_driver = {
	.drv_class = JMND_CLASS_ETH,
	.name = "jmnd2_eth",
	.id_table = pci_id_jmnd2_map,
	.probe = jmnd2_pci_probe,
	.remove = jmnd2_pci_remove,
	.intr_lsc = 1,
};

/**
 * Driver initialization routine.
 */
RTE_INIT(rte_jmnd2_pmd_init)
{
	int ret;

	jmnd2_common_init();

	ret = jmnd2_class_driver_register(&jmnd2_net_driver);
	if (ret != 0)
		JMND2_INIT_LOG(ERR, "failed to register jmnd2 net class driver: %d", ret);
}

RTE_PMD_EXPORT_NAME(net_jmnd2);
RTE_PMD_REGISTER_PCI_TABLE(net_jmnd2, pci_id_jmnd2_map);
RTE_PMD_REGISTER_KMOD_DEP(net_jmnd2, "* igb_uio | uio_pci_generic | vfio-pci");
