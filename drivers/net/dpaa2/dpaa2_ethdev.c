/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2016 Freescale Semiconductor, Inc. All rights reserved.
 * Copyright 2016-2026 NXP
 */

#include <time.h>
#include <net/if.h>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include <errno.h>

#include <eal_export.h>
#include <rte_mbuf.h>
#include <rte_errno.h>
#include <ethdev_driver.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>
#include <rte_string_fns.h>
#include <rte_cycles.h>
#include <rte_epoll.h>
#include <rte_kvargs.h>
#include <dev_driver.h>
#include <bus_fslmc_driver.h>
#include <rte_flow_driver.h>
#include "rte_dpaa2_mempool.h"

#include "dpaa2_pmd_logs.h"
#include <fslmc_vfio.h>
#include <dpaa2_hw_pvt.h>
#include <dpaa2_hw_mempool.h>
#include <dpaa2_hw_dpio.h>
#include <fsl_dprc.h>
#include <mc/fsl_dpmng.h>
#include <mc/fsl_dpcon.h>
#include "dpaa2_ethdev.h"
#include <fsl_qbman_debug.h>
#include <dpaax_devarg.h>

static __rte_atomic dpaa2_eth_eventq_cleanup_t dpaa2_event_cleanup_cb;

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_eth_eventq_cleanup_register)
void
dpaa2_eth_eventq_cleanup_register(dpaa2_eth_eventq_cleanup_t cb)
{
	rte_atomic_store_explicit(&dpaa2_event_cleanup_cb, cb, rte_memory_order_release);
}

static void
dpaa2_dev_args_set_strict_order(void *vdev, const char *key, int val)
{
	struct rte_eth_dev *dev = vdev;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	RTE_SET_USED(key);

	priv->en_loose_ordered = !val;
}

static void
dpaa2_dev_args_set_rx_intr_dpio_mode(void *vdev, const char *key, int val)
{
	struct rte_eth_dev *dev = vdev;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	if (val != DPAA2_RX_INTR_DPIO_PER_QUEUE && val != DPAA2_RX_INTR_DPIO_PER_LCORE) {
		DPAA2_PMD_WARN("Invalid %s value %d; keeping previous setting", key, val);
		return;
	}
	priv->rx_intr_dpio_mode = val;
}

#define DRIVER_TX_CONF "drv_tx_conf"
#define DRIVER_TX_DYNAMIC_CONF "drv_tx_dyn_conf"

static void
dpaa2_dev_args_set_tx_conf(void *vdev, const char *key, int val)
{
	struct rte_eth_dev *dev = vdev;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	if (!strcmp(DRIVER_TX_CONF, key))
		priv->tx_conf_requested = !!val;
	else if (!strcmp(DRIVER_TX_DYNAMIC_CONF, key))
		priv->tx_dyn_conf_requested = !!val;
}

/* Generate the parse table and registered keys from the same list. */
#define DPAA2_DEVARGS(ENTRY) \
	ENTRY("drv_loopback", NULL, DPAA2_RX_LOOPBACK_MODE) \
	ENTRY("drv_no_prefetch", NULL, DPAA2_NO_PREFETCH_RX) \
	ENTRY(DRIVER_TX_CONF, dpaa2_dev_args_set_tx_conf, 0) \
	ENTRY(DRIVER_TX_DYNAMIC_CONF, dpaa2_dev_args_set_tx_conf, 0) \
	ENTRY("drv_rx_parse_drop", NULL, DPAA2_PARSE_ERR_DROP) \
	ENTRY("drv_rx_rss_hash", NULL, DPAA2_RX_RSS_HASH_FLAG) \
	ENTRY("drv_rx_print_parser_result", NULL, DPAA2_RX_PRINT_PSR_RESULT_FLAG) \
	ENTRY("drv_err_queue", NULL, DPAA2_RX_ERROR_QUEUE_FLAG) \
	ENTRY("drv_no_taildrop", NULL, DPAA2_RX_TAILDROP_OFF) \
	ENTRY("drv_no_data_stashing", NULL, DPAA2_RX_DATA_STASHING_OFF_FLAG) \
	ENTRY("drv_strict_order", dpaa2_dev_args_set_strict_order, 0) \
	ENTRY("drv_rx_intr_dpio_mode", dpaa2_dev_args_set_rx_intr_dpio_mode, 0)

#define CHECK_INTERVAL         100  /* 100ms */
#define MAX_REPEAT_TIME        90   /* 9s (90 * 100ms) in total */

static const struct dpaax_devargs s_dpaa2_devargs[] = {
	DPAA2_DEVARGS(DPAAX_DEVARG_TABLE_ENTRY)
};

/* Supported Rx offloads */
static uint64_t dev_rx_offloads_sup =
		RTE_ETH_RX_OFFLOAD_CHECKSUM |
		RTE_ETH_RX_OFFLOAD_SCTP_CKSUM |
		RTE_ETH_RX_OFFLOAD_OUTER_IPV4_CKSUM |
		RTE_ETH_RX_OFFLOAD_OUTER_UDP_CKSUM |
		RTE_ETH_RX_OFFLOAD_VLAN_FILTER |
		RTE_ETH_RX_OFFLOAD_TIMESTAMP;

/* Rx offloads which cannot be disabled */
static uint64_t
dpaa2_dev_rx_offloads_nodis(const struct dpaa2_dev_priv *priv)
{
	uint64_t offloads = RTE_ETH_RX_OFFLOAD_SCATTER;

	if (priv->flags & DPAA2_RX_RSS_HASH_FLAG)
		offloads |= RTE_ETH_RX_OFFLOAD_RSS_HASH;

	return offloads;
}

/* Supported Tx offloads */
static uint64_t dev_tx_offloads_sup =
		RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
		RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
		RTE_ETH_TX_OFFLOAD_TCP_CKSUM |
		RTE_ETH_TX_OFFLOAD_SCTP_CKSUM |
		RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM |
		RTE_ETH_TX_OFFLOAD_MT_LOCKFREE |
		RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;

/* Tx offloads which cannot be disabled */
static uint64_t dev_tx_offloads_nodis = RTE_ETH_TX_OFFLOAD_MULTI_SEGS;

#define DPAA2_SP_PTYPES \
	RTE_PTYPE_TUNNEL_GENEVE, \
	RTE_PTYPE_INNER_L2_ETHER, \
	RTE_PTYPE_INNER_L3_IPV4, \
	RTE_PTYPE_INNER_L3_IPV6

#define DPAA2_SP_PTYPE_COUNT \
	(sizeof((const uint32_t[]){ DPAA2_SP_PTYPES }) / sizeof(uint32_t))

/* enable timestamp in mbuf */
bool dpaa2_enable_ts[RTE_MAX_ETHPORTS];
uint64_t dpaa2_timestamp_rx_dynflag;
int dpaa2_timestamp_dynfield_offset = -1;

/* Rx descriptor limit when DPNI loads PFDRs in PEB */
#define MAX_NB_RX_DESC_IN_PEB	11264
static int total_nb_rx_desc;

/* Size of the RETA (Redirection Table) we expose to the standard DPDK API.
 * Must be a multiple of RTE_ETH_RETA_GROUP_SIZE (64). DPAA2 has no actual
 * indirection table in HW; this is the granularity at which uniform RSS
 * patterns are inspected by dpaa2_dev_rss_reta_update().
 */
#define DPAA2_RETA_SIZE		64

/* Values of dist_size accepted by the DPNI 'dpni_set_rx_hash_dist' MC command.
 * Source: fsl_dpni.h, "struct dpni_rx_dist_cfg::dist_size" documentation.
 * Used by dpaa2_dev_rss_reta_update() to validate user-requested patterns.
 */
static const uint16_t dpaa2_dist_size_allowed[] = {
	1, 2, 3, 4, 6, 7, 8, 12, 14, 16, 24, 28, 32, 48, 56, 64,
	96, 112, 128, 192, 224, 256, 384, 448, 512, 768, 896, 1024,
};

static bool
dpaa2_dist_size_is_supported(uint16_t n)
{
	size_t i;
	for (i = 0; i < RTE_DIM(dpaa2_dist_size_allowed); i++) {
		if (dpaa2_dist_size_allowed[i] == n)
			return true;
	}
	return false;
}

struct rte_dpaa2_xstats_name_off {
	char name[RTE_ETH_XSTATS_NAME_SIZE];
	uint8_t page_id; /* dpni statistics page id */
	uint8_t stats_id; /* stats id in the given page */
};

static const struct rte_dpaa2_xstats_name_off dpaa2_xstats_strings[] = {
	{"ingress_multicast_frames", 0, 2},
	{"ingress_multicast_bytes", 0, 3},
	{"ingress_broadcast_frames", 0, 4},
	{"ingress_broadcast_bytes", 0, 5},
	{"egress_multicast_frames", 1, 2},
	{"egress_multicast_bytes", 1, 3},
	{"egress_broadcast_frames", 1, 4},
	{"egress_broadcast_bytes", 1, 5},
	{"ingress_filtered_frames", 2, 0},
	{"ingress_discarded_frames", 2, 1},
	{"ingress_nobuffer_discards", 2, 2},
	{"egress_discarded_frames", 2, 3},
	{"egress_confirmed_frames", 2, 4},
	{"cgr_reject_frames", 4, 0},
	{"cgr_reject_bytes", 4, 1},
	{"TC_0_policer_cnt_red", 5, 0},
	{"TC_0_policer_cnt_yellow", 5, 1},
	{"TC_0_policer_cnt_green", 5, 2},
	{"TC_0_policer_cnt_re_red", 5, 3},
	{"TC_0_policer_cnt_re_yellow", 5, 4},
	{"TC_1_policer_cnt_red", 6, 0},
	{"TC_1_policer_cnt_yellow", 6, 1},
	{"TC_1_policer_cnt_green", 6, 2},
	{"TC_1_policer_cnt_re_red", 6, 3},
	{"TC_1_policer_cnt_re_yellow", 6, 4},
	{"TC_2_policer_cnt_red", 7, 0},
	{"TC_2_policer_cnt_yellow", 7, 1},
	{"TC_2_policer_cnt_green", 7, 2},
	{"TC_2_policer_cnt_re_red", 7, 3},
	{"TC_2_policer_cnt_re_yellow", 7, 4},
	{"TC_3_policer_cnt_red", 8, 0},
	{"TC_3_policer_cnt_yellow", 8, 1},
	{"TC_3_policer_cnt_green", 8, 2},
	{"TC_3_policer_cnt_re_red", 8, 3},
	{"TC_3_policer_cnt_re_yellow", 8, 4},
	{"TC_4_policer_cnt_red", 9, 0},
	{"TC_4_policer_cnt_yellow", 9, 1},
	{"TC_4_policer_cnt_green", 9, 2},
	{"TC_4_policer_cnt_re_red", 9, 3},
	{"TC_4_policer_cnt_re_yellow", 9, 4},
	{"TC_5_policer_cnt_red", 10, 0},
	{"TC_5_policer_cnt_yellow", 10, 1},
	{"TC_5_policer_cnt_green", 10, 2},
	{"TC_5_policer_cnt_re_red", 10, 3},
	{"TC_5_policer_cnt_re_yellow", 10, 4},
	{"TC_6_policer_cnt_red", 11, 0},
	{"TC_6_policer_cnt_yellow", 11, 1},
	{"TC_6_policer_cnt_green", 11, 2},
	{"TC_6_policer_cnt_re_red", 11, 3},
	{"TC_6_policer_cnt_re_yellow", 11, 4},
	{"TC_7_policer_cnt_red", 12, 0},
	{"TC_7_policer_cnt_yellow", 12, 1},
	{"TC_7_policer_cnt_green", 12, 2},
	{"TC_7_policer_cnt_re_red", 12, 3},
	{"TC_7_policer_cnt_re_yellow", 12, 4},
	{"mac_rx_64 bytes", 0, 0},
	{"mac_rx_65-127 bytes", 0, 0},
	{"mac_rx_128-255 bytes", 0, 0},
	{"mac_rx_256-511 bytes", 0, 0},
	{"mac_rx_512-1023 bytes", 0, 0},
	{"mac_rx_1024-1518 bytes", 0, 0},
	{"mac_rx_1519-max bytes", 0, 0},
	{"mac_rx_frags", 0, 0},
	{"mac_rx_jabber", 0, 0},
	{"mac_rx_frame discards", 0, 0},
	{"mac_rx_align errors", 0, 0},
	{"mac_tx_undersized", 0, 0},
	{"mac_rx_oversized", 0, 0},
	{"mac_rx_pause", 0, 0},
	{"mac_tx_b-pause", 0, 0},
	{"mac_rx_bytes", 0, 0},
	{"mac_rx_m-cast", 0, 0},
	{"mac_rx_b-cast", 0, 0},
	{"mac_rx_all frames", 0, 0},
	{"mac_rx_u-cast", 0, 0},
	{"mac_rx_frame errors", 0, 0},
	{"mac_tx_bytes", 0, 0},
	{"mac_tx_m-cast", 0, 0},
	{"mac_tx_b-cast", 0, 0},
	{"mac_tx_u-cast", 0, 0},
	{"mac_tx_frame errors", 0, 0},
	{"mac_rx_frames ok", 0, 0},
	{"mac_tx_frames ok", 0, 0},
	{"mac_tx_64 bytes", 0, 0},
	{"mac_tx_65-127 bytes", 0, 0},
	{"mac_tx_128-255 bytes", 0, 0},
	{"mac_tx_256-511 bytes", 0, 0},
	{"mac_tx_512-1023 bytes", 0, 0},
	{"mac_tx_1024-1518 bytes", 0, 0},
	{"mac_tx_1519-max bytes", 0, 0},
	{"mac_rx_all_bytes", 0, 0},
	{"mac_rx_fcs_err", 0, 0},
	{"mac_rx_vlan_frame", 0, 0},
	{"mac_rx_undersized", 0, 0},
	{"mac_rx_control_frame", 0, 0},
	{"mac_rx_frame_discard_not_trunc", 0, 0},
	{"mac_tx_all_bytes", 0, 0},
	{"mac_tx_fcs_err", 0, 0},
	{"mac_tx_vlan_frame", 0, 0},
	{"mac_tx_all_frame", 0, 0},
	{"mac_tx_control_frame", 0, 0},
};

static struct rte_dpaa2_driver rte_dpaa2_pmd;
static int dpaa2_dev_link_update(struct rte_eth_dev *dev,
				 int wait_to_complete);
static int dpaa2_dev_set_link_up(struct rte_eth_dev *dev);
static int dpaa2_dev_set_link_down(struct rte_eth_dev *dev);
static int dpaa2_dev_mtu_set(struct rte_eth_dev *dev, uint16_t mtu);

static int
dpaa2_vlan_filter_set(struct rte_eth_dev *dev, uint16_t vlan_id, int on)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;

	PMD_INIT_FUNC_TRACE();

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -EINVAL;
	}

	if (on)
		ret = dpni_add_vlan_id(dpni, CMD_PRI_LOW, priv->token,
				       vlan_id, 0, 0, 0);
	else
		ret = dpni_remove_vlan_id(dpni, CMD_PRI_LOW,
					  priv->token, vlan_id);

	if (ret < 0)
		DPAA2_PMD_ERR("ret = %d Unable to add/rem vlan %d hwid =%d",
			      ret, vlan_id, priv->hw_id);

	return ret;
}

static int
dpaa2_vlan_offload_set(struct rte_eth_dev *dev, int mask)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	int ret = 0;

	PMD_INIT_FUNC_TRACE();

	if (mask & RTE_ETH_VLAN_FILTER_MASK) {
		/* VLAN Filter not available */
		if (!priv->max_vlan_filters) {
			DPAA2_PMD_INFO("VLAN filter not available");
			return -ENOTSUP;
		}

		if (dev->data->dev_conf.rxmode.offloads &
			RTE_ETH_RX_OFFLOAD_VLAN_FILTER)
			ret = dpni_enable_vlan_filter(dpni, CMD_PRI_LOW,
						      priv->token, true);
		else
			ret = dpni_enable_vlan_filter(dpni, CMD_PRI_LOW,
						      priv->token, false);
		if (ret < 0)
			DPAA2_PMD_INFO("Unable to set vlan filter = %d", ret);
	}

	return ret;
}

static int
dpaa2_vlan_tpid_set(struct rte_eth_dev *dev,
	enum rte_vlan_type vlan_type __rte_unused,
	uint16_t tpid)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	int ret = -ENOTSUP;

	PMD_INIT_FUNC_TRACE();

	/* nothing to be done for standard vlan tpids */
	if (tpid == 0x8100 || tpid == 0x88A8)
		return 0;

	ret = dpni_add_custom_tpid(dpni, CMD_PRI_LOW,
				   priv->token, tpid);
	if (ret < 0)
		DPAA2_PMD_INFO("Unable to set vlan tpid = %d", ret);
	/* if already configured tpids, remove them first */
	if (ret == -EBUSY) {
		struct dpni_custom_tpid_cfg tpid_list = {0};

		ret = dpni_get_custom_tpid(dpni, CMD_PRI_LOW,
				   priv->token, &tpid_list);
		if (ret < 0)
			goto fail;
		ret = dpni_remove_custom_tpid(dpni, CMD_PRI_LOW,
				   priv->token, tpid_list.tpid1);
		if (ret < 0)
			goto fail;
		ret = dpni_add_custom_tpid(dpni, CMD_PRI_LOW,
					   priv->token, tpid);
	}
fail:
	return ret;
}

static int
dpaa2_fw_version_get(struct rte_eth_dev *dev,
	char *fw_version, size_t fw_size)
{
	int ret;
	const struct rte_dpaa2_device *dpaa2_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *dpaa2_dev);
	const struct rte_fslmc_bus_info *bus_info = dpaa2_dev->bus_info;

	PMD_INIT_FUNC_TRACE();

	ret = snprintf(fw_version, fw_size,
		"SVR(0x%08x)-mc(%u.%u.%u)", bus_info->svr,
		bus_info->mc_rev.major, bus_info->mc_rev.minor,
		bus_info->mc_rev.revision);
	if (ret < 0)
		return -EINVAL;

	ret += 1; /* add the size of '\0' */
	if (fw_size < (size_t)ret)
		return ret;
	else
		return 0;
}

static uint32_t dpaa2_speed_to_rte_link_speed(enum dpmac_link_speed dpmac_speed)
{
	switch (dpmac_speed) {
	case DPMAC_LINK_SPEED_10M:
		return RTE_ETH_LINK_SPEED_10M;
	case DPMAC_LINK_SPEED_100M:
		return RTE_ETH_LINK_SPEED_100M;
	case DPMAC_LINK_SPEED_1G:
		return RTE_ETH_LINK_SPEED_1G;
	case DPMAC_LINK_SPEED_2_5G:
		return RTE_ETH_LINK_SPEED_2_5G;
	case DPMAC_LINK_SPEED_5G:
		return RTE_ETH_LINK_SPEED_5G;
	case DPMAC_LINK_SPEED_10G:
		return RTE_ETH_LINK_SPEED_10G;
	case DPMAC_LINK_SPEED_25G:
		return RTE_ETH_LINK_SPEED_25G;
	case DPMAC_LINK_SPEED_40G:
		return RTE_ETH_LINK_SPEED_40G;
	case DPMAC_LINK_SPEED_50G:
		return RTE_ETH_LINK_SPEED_50G;
	case DPMAC_LINK_SPEED_100G:
		return RTE_ETH_LINK_SPEED_100G;
	default:
		return 0;
	}
}

static uint32_t dpaa2_dev_get_speed_capability(struct rte_eth_dev *dev)
{
	struct fsl_mc_io *dpni = (struct fsl_mc_io *)dev->process_private;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	enum dpmac_link_speed speed;
	uint32_t dpmac_speed_cap;
	uint32_t speed_capa = 0;
	int ret;

	/* The dpni_get_mac_supported_eth_if() API is only available starting
	 * with DPNI ver 8.6.
	 */
	if (dpaa2_dev_cmp_dpni_ver(priv, DPNI_GET_MAC_SUPPORTED_IFS_VER_MAJOR,
				   DPNI_GET_MAC_SUPPORTED_IFS_VER_MINOR) < 0)
		goto fallback;

	if (priv->ep_dev_type != DPAA2_MAC)
		goto fallback;

	ret = dpni_get_mac_speed_capability(dpni, CMD_PRI_LOW, priv->token,
					    &dpmac_speed_cap);
	if (ret < 0) {
		DPAA2_PMD_WARN("dpni_get_mac_speed_capability() failed with %d", ret);
		goto fallback;
	}
	for (speed = DPMAC_LINK_SPEED_10M; speed < DPMAC_LINK_SPEED_MAX; speed++) {
		if ((dpmac_speed_cap & (1 << speed)) == 0)
			continue;

		speed_capa |= dpaa2_speed_to_rte_link_speed(speed);
	}

	return speed_capa;

fallback:
	speed_capa = RTE_ETH_LINK_SPEED_1G | RTE_ETH_LINK_SPEED_2_5G |
		RTE_ETH_LINK_SPEED_10G;

	if (priv->svr_family == SVR_LX2160A)
		speed_capa |= RTE_ETH_LINK_SPEED_25G | RTE_ETH_LINK_SPEED_40G |
			RTE_ETH_LINK_SPEED_50G | RTE_ETH_LINK_SPEED_100G;

	return speed_capa;
}

static int
dpaa2_dev_info_get(struct rte_eth_dev *dev,
	struct rte_eth_dev_info *dev_info)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	PMD_INIT_FUNC_TRACE();

	dev_info->max_mac_addrs = priv->max_mac_filters;
	dev_info->max_rx_pktlen = DPAA2_MAX_RX_PKT_LEN;
	dev_info->min_rx_bufsize = DPAA2_MIN_RX_BUF_SIZE;
	dev_info->max_rx_queues = (uint16_t)priv->nb_rx_queues;
	dev_info->max_tx_queues = (uint16_t)priv->nb_tx_queues;
	dev_info->rx_offload_capa = dev_rx_offloads_sup |
					dpaa2_dev_rx_offloads_nodis(priv);
	dev_info->tx_offload_capa = dev_tx_offloads_sup |
					dev_tx_offloads_nodis;
	dev_info->dev_capa &= ~RTE_ETH_DEV_CAPA_FLOW_RULE_KEEP;

	dev_info->max_hash_mac_addrs = 0;
	dev_info->max_vfs = 0;
	dev_info->flow_type_rss_offloads = DPAA2_RSS_OFFLOAD_ALL;
	/* DPAA2 has no software-visible indirection table: incoming packets are
	 * dispatched to FQs via 'queue_id = hash % dist_size'. We expose the
	 * standard RETA API as an emulation that only accepts uniform patterns
	 * 'reta[i] = i % N' and translates them into a dpni_set_rx_hash_dist
	 * command with dist_size=N. See dpaa2_dev_rss_reta_update().
	 */
	dev_info->reta_size = DPAA2_RETA_SIZE;
	dev_info->hash_key_size = 0;

	dev_info->default_rxportconf.burst_size =
		priv->svr_family == SVR_LX2160A ?
		DPAA2_LX2_DQRR_RING_SIZE : DPAA2_DQRR_RING_SIZE;
	/* same is rx size for best perf */
	dev_info->default_txportconf.burst_size = dev_info->default_rxportconf.burst_size;

	dev_info->default_rxportconf.nb_queues = 1;
	dev_info->default_txportconf.nb_queues = 1;
	dev_info->default_txportconf.ring_size = CONG_ENTER_TX_THRESHOLD;
	dev_info->default_rxportconf.ring_size = DPAA2_RX_DEFAULT_NBDESC;

	dev_info->speed_capa = priv->speed_capa;

	return 0;
}

static int
dpaa2_dev_rx_burst_mode_get(struct rte_eth_dev *dev,
	__rte_unused uint16_t queue_id,
	struct rte_eth_burst_mode *mode)
{
	eth_rx_burst_t pkt_burst = dev->rx_pkt_burst;

	if (pkt_burst == dpaa2_dev_prefetch_rx)
		snprintf(mode->info, sizeof(mode->info), "%s", "Scalar Prefetch");
	else if (pkt_burst == dpaa2_dev_rx)
		snprintf(mode->info, sizeof(mode->info), "%s", "Scalar");
	else if (pkt_burst == dpaa2_dev_loopback_rx)
		snprintf(mode->info, sizeof(mode->info), "%s", "Loopback");
	else
		return -EINVAL;

	return 0;
}

static int
dpaa2_dev_tx_burst_mode_get(struct rte_eth_dev *dev,
	__rte_unused uint16_t queue_id, struct rte_eth_burst_mode *mode)
{
	eth_tx_burst_t pkt_burst = dev->tx_pkt_burst;

	if (pkt_burst == dpaa2_dev_tx)
		snprintf(mode->info, sizeof(mode->info), "%s", "Scalar and Ordered");
	else if (pkt_burst == rte_eth_pkt_burst_dummy)
		snprintf(mode->info, sizeof(mode->info), "%s", "Dummy");
	else
		return -EINVAL;

	return 0;
}

static int
dpaa2_alloc_rx_tx_queues(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *mc_q, *dpaa2_q;
	uint32_t tot_queues;
	int i, ret = 0;

	PMD_INIT_FUNC_TRACE();

	if (priv->tx_conf_type != DPAA2_TX_NO_CONF)
		tot_queues = priv->nb_rx_queues + 2 * priv->nb_tx_queues;
	else
		tot_queues = priv->nb_rx_queues + priv->nb_tx_queues;
	if (priv->flags & DPAA2_RX_ERROR_QUEUE_FLAG)
		tot_queues++;
	mc_q = rte_zmalloc(NULL, sizeof(struct dpaa2_queue) * tot_queues,
		RTE_CACHE_LINE_SIZE);
	if (!mc_q) {
		DPAA2_PMD_ERR("Memory allocation failed for rx/tx queues");
		return -ENOBUFS;
	}
	priv->q_base = mc_q;

	for (i = 0; i < priv->nb_rx_queues; i++) {
		mc_q->eth_data = dev->data;
		mc_q->tc_index = i / priv->dist_queues;
		mc_q->flow_id = i % priv->dist_queues;
		mc_q->fqid = DPAA2_INVALID_FQ_ID;
		dpaa2_napi_lcore_set(&mc_q->napi, LCORE_ID_ANY);
		mc_q->napi.registration_fd = -1;
		priv->rx_vq[i] = mc_q++;
		dpaa2_q = priv->rx_vq[i];
		ret = dpaa2_queue_storage_alloc(dpaa2_q,
			RTE_MAX_LCORE);
		if (ret) {
			dpaa2_queue_storage_free(dpaa2_q, RTE_MAX_LCORE);
			priv->rx_vq[i] = NULL;
			goto fail;
		}
	}

	if (priv->flags & DPAA2_RX_ERROR_QUEUE_FLAG) {
		priv->rx_err_vq = mc_q++;
		dpaa2_q = priv->rx_err_vq;
		dpaa2_q->eth_data = dev->data;
		ret = dpaa2_queue_storage_alloc(dpaa2_q,
			RTE_MAX_LCORE);
		if (ret)
			goto fail;
	}

	for (i = 0; i < priv->nb_tx_queues; i++) {
		mc_q->eth_data = dev->data;
		mc_q->tc_index = i % priv->num_tx_tc;
		mc_q->flow_id = 0;
		mc_q->fqid = DPAA2_INVALID_FQ_ID;
		priv->tx_vq[i] = mc_q++;
		dpaa2_q = (struct dpaa2_queue *)priv->tx_vq[i];
		dpaa2_q->cscn = rte_zmalloc(NULL, sizeof(struct qbman_result),
			RTE_CACHE_LINE_SIZE);
		if (!dpaa2_q->cscn) {
			ret = -ENOBUFS;
			priv->tx_vq[i] = NULL;
			goto fail_tx;
		}
	}

	if (priv->tx_conf_type != DPAA2_TX_NO_CONF) {
		/*Setup tx confirmation queues*/
		for (i = 0; i < priv->nb_tx_queues; i++) {
			mc_q->eth_data = dev->data;
			mc_q->tc_index = i % priv->num_tx_tc;
			mc_q->flow_id = 0;
			mc_q->fqid = DPAA2_INVALID_FQ_ID;
			priv->tx_conf_vq[i] = mc_q++;
			dpaa2_q = priv->tx_conf_vq[i];
			ret = dpaa2_queue_storage_alloc(dpaa2_q,
					RTE_MAX_LCORE);
			if (ret) {
				dpaa2_queue_storage_free(dpaa2_q, RTE_MAX_LCORE);
				priv->tx_conf_vq[i] = NULL;
				goto fail_tx_conf;
			}
		}
	}

	return 0;
fail_tx_conf:
	i -= 1;
	while (i >= 0) {
		dpaa2_q = priv->tx_conf_vq[i];
		dpaa2_queue_storage_free(dpaa2_q, RTE_MAX_LCORE);
		priv->tx_conf_vq[i--] = NULL;
	}
	i = priv->nb_tx_queues;
fail_tx:
	i -= 1;
	while (i >= 0) {
		dpaa2_q = priv->tx_vq[i];
		rte_free(dpaa2_q->cscn);
		priv->tx_vq[i--] = NULL;
	}
	i = priv->nb_rx_queues;
fail:
	i -= 1;
	while (i >= 0) {
		dpaa2_q = priv->rx_vq[i];
		dpaa2_queue_storage_free(dpaa2_q, RTE_MAX_LCORE);
		priv->rx_vq[i--] = NULL;
	}

	if (priv->rx_err_vq) {
		dpaa2_q = priv->rx_err_vq;
		dpaa2_queue_storage_free(dpaa2_q, RTE_MAX_LCORE);
		priv->rx_err_vq = NULL;
	}

	rte_free(priv->q_base);
	priv->q_base = NULL;
	return ret;
}

static void
dpaa2_clear_queue_active_dps(struct dpaa2_queue *q, int num_lcores)
{
	int i;

	for (i = 0; i < num_lcores; i++) {
		struct queue_storage_info_t *qs = q->q_storage[i];

		if (!qs)
			continue;

		if (qs->active_dqs) {
			(void)dpaa2_dev_rx_wait_active_dq(qs, NULL, NULL, true);
			qs->active_dqs = NULL;
			qs->active_dpio = NULL;
		}
	}
}

/* The worker disarms CDAN/DQRI; reset at close removes the FQ destination. */
static void
dpaa2_dev_rx_queue_intr_unbind(struct dpaa2_queue *dpaa2_q)
{
	if (!dpaa2_q || !dpaa2_q->napi.dpcon)
		return;
	if (dpaa2_q->napi.armed) {
		DPAA2_PMD_WARN("rxq(tc%d.flow%d) intr was not disabled ",
			dpaa2_q->tc_index, dpaa2_q->flow_id);
	}
	dpaa2_napi_sub_dpio_set(&dpaa2_q->napi, NULL);
}

static void
dpaa2_napi_drain_portal(struct dpaa2_dpio_dev *dpio)
{
	const struct qbman_result *dq;

	while ((dq = qbman_swp_dqrr_next(dpio->sw_portal)))
		qbman_swp_dqrr_consume(dpio->sw_portal, dq);
	qbman_swp_dqrr_consume(dpio->sw_portal, NULL);
	qbman_swp_interrupt_clear_status(dpio->sw_portal, QBMAN_SWP_INTERRUPT_DQRI);
}

static void
dpaa2_napi_disarm_portal(struct dpaa2_dpio_dev *dpio, bool mask_first)
{
	if (mask_first)
		qbman_swp_interrupt_set_inhibit(dpio->sw_portal, 1);
	dpaa2_napi_drain_portal(dpio);
	if (!mask_first)
		qbman_swp_interrupt_set_inhibit(dpio->sw_portal, 1);
}

static int
dpaa2_napi_disarm(struct dpaa2_queue *rxq)
{
	struct dpaa2_dpio_dev *dpio = rxq->napi.dpio;
	bool dedicated = !!dpio;
	uint64_t ev;
	ssize_t nb;
	int ret;

	if (!dedicated)
		dpio = dpaa2_napi_sub_dpio_get(&rxq->napi);
	if (!dpio || !rxq->napi.armed)
		return 0;
	if (dedicated) {
		if (rxq->napi.lcore != rte_lcore_id()) {
			DPAA2_PMD_ERR("rxq flow %u: disarm on polling lcore %u before stop",
				rxq->flow_id, rxq->napi.lcore);
			return -EPERM;
		}
		if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
			DPAA2_PMD_ERR("rxq flow %u: interrupt disarm requires the primary process",
				rxq->flow_id);
			return -ENOTSUP;
		}
		if (!rxq->napi.dpcon || !dpio->ethrx_intr_refcnt) {
			DPAA2_PMD_ERR("rxq flow %u has invalid interrupt state", rxq->flow_id);
			return -EIO;
		}
	} else {
		rxq->napi.armed = false;
	}
	ret = qbman_swp_CDAN_disable(dpio->sw_portal, rxq->napi.dpcon->qbman_ch_id);
	if (dedicated && ret) {
		DPAA2_PMD_ERR("rxq flow %u: CDAN disable failed: %d", rxq->flow_id, ret);
		return ret;
	}
	if (!dedicated && (!dpio->ethrx_intr_refcnt || --dpio->ethrx_intr_refcnt))
		return 0;
	dpaa2_napi_disarm_portal(dpio, dedicated);
	do {
		nb = read(rte_intr_fd_get(dpio->intr_handle), &ev, sizeof(ev));
	} while (dedicated && nb < 0 && errno == EINTR);
	if (dedicated) {
		if (nb != sizeof(ev) && !(nb < 0 && errno == EAGAIN)) {
			ret = nb < 0 ? -errno : -EIO;
			DPAA2_PMD_ERR("rxq flow %u: eventfd drain failed: %d", rxq->flow_id, ret);
			return ret;
		}
		rxq->napi.armed = false;
		dpio->ethrx_intr_refcnt--;
	} else if (nb != sizeof(ev) && errno != EAGAIN) {
		DPAA2_PMD_DEBUG("napi: eventfd drain rxq(tc%d.flow%d) (%zd)",
			rxq->tc_index, rxq->flow_id, nb);
	}
	return 0;
}

static int
dpaa2_quiesce_rx_intr_queues(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *rxq;
	int i, ret;

	if (!priv->q_base || priv->rx_intr_dpio_mode != DPAA2_RX_INTR_DPIO_PER_QUEUE)
		return 0;
	for (i = 0; i < priv->nb_rx_queues; i++) {
		rxq = priv->rx_vq[i];
		if (!rxq || !rxq->napi.dpio)
			continue;
		ret = dpaa2_napi_disarm(rxq);
		if (ret)
			return ret;
		ret = dpaa2_dev_rx_queue_drain(rxq);
		if (ret) {
			DPAA2_PMD_WARN("rxq %d: dequeue still pending: %d", i, ret);
			return ret;
		}
	}
	return 0;
}

static int
dpaa2_unregister_rx_intr(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct rte_epoll_event *event;
	int i, ret, first_error = 0;

	if (!dev->intr_handle || !priv->q_base)
		return 0;
	for (i = 0; i < priv->nb_rx_queues; i++) {
		event = rte_intr_elist_index_get(dev->intr_handle, i);
		if (!event) {
			ret = -rte_errno;
			DPAA2_PMD_ERR("rxq %d: cannot get epoll registration: %d", i, ret);
			if (!first_error)
				first_error = ret;
		} else if (rte_atomic_load_explicit(&event->status,
				rte_memory_order_acquire) != RTE_EPOLL_INVALID) {
			ret = rte_intr_rx_ctl(dev->intr_handle, event->epfd,
				RTE_INTR_EVENT_DEL, i + RTE_INTR_VEC_RXTX_OFFSET, NULL);
			if (ret) {
				DPAA2_PMD_ERR("rxq %d: interrupt epoll cleanup failed: %d", i, ret);
				if (!first_error)
					first_error = ret;
			}
		}
		ret = rte_intr_efds_index_set(dev->intr_handle, i, -1);
		if (ret) {
			DPAA2_PMD_ERR("rxq %d: interrupt fd cleanup failed: %d", i, ret);
			if (!first_error)
				first_error = ret;
		}
	}
	return first_error;
}

static int
dpaa2_release_rx_intr_resources(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *rxq;
	int i, ret, first_error = 0;

	if (!priv->q_base || priv->rx_intr_dpio_mode != DPAA2_RX_INTR_DPIO_PER_QUEUE)
		return 0;
	for (i = 0; i < priv->nb_rx_queues; i++) {
		rxq = priv->rx_vq[i];
		if (!rxq || !rxq->napi.dpio)
			continue;
		ret = dpaa2_dpio_free_or_defer(rxq->napi.dpio);
		if (ret) {
			DPAA2_PMD_ERR("rxq %d: DPIO cleanup deferred: %d", i, ret);
			if (!first_error)
				first_error = ret;
		}
		rxq->napi.dpio = NULL;
	}
	return first_error;
}

static void
dpaa2_free_rx_tx_queues(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *dpaa2_q;
	int i;

	PMD_INIT_FUNC_TRACE();

	/* Queue allocation base */
	if (priv->q_base) {
		/* cleaning up queue storage */
		for (i = 0; i < priv->nb_rx_queues; i++) {
			dpaa2_q = priv->rx_vq[i];
			if (dpaa2_q->napi.registration_fd >= 0) {
				if (close(dpaa2_q->napi.registration_fd)) {
					DPAA2_PMD_ERR("rxq %d: registration fd close failed: %s",
						i, strerror(errno));
				}
				dpaa2_q->napi.registration_fd = -1;
			}
			if (dpaa2_q->napi.dpcon) {	/* release the rx-intr channel */
				dpaa2_dev_rx_queue_intr_unbind(dpaa2_q);
				rte_dpaa2_free_dpcon_dev(dpaa2_q->napi.dpcon);
				dpaa2_q->napi.dpcon = NULL;
				dpaa2_napi_sub_dpio_set(&dpaa2_q->napi, NULL);
			}
			dpaa2_clear_queue_active_dps(dpaa2_q,
						RTE_MAX_LCORE);
			dpaa2_queue_storage_free(dpaa2_q,
				RTE_MAX_LCORE);
			total_nb_rx_desc -= dpaa2_q->nb_desc;
			priv->rx_queue_cfg_valid[i] = false;
			priv->rx_vq[i] = NULL;
		}
		/* cleanup tx queue cscn */
		for (i = 0; i < priv->nb_tx_queues; i++) {
			dpaa2_q = priv->tx_vq[i];
			rte_free(dpaa2_q->cscn);
			priv->tx_vq[i] = NULL;
		}
		if (priv->tx_conf_type != DPAA2_TX_NO_CONF) {
			/* cleanup tx conf queue storage */
			for (i = 0; i < priv->nb_tx_queues; i++) {
				dpaa2_q = priv->tx_conf_vq[i];
				dpaa2_queue_storage_free(dpaa2_q,
					RTE_MAX_LCORE);
				priv->tx_conf_vq[i] = NULL;
			}
		}
		if (priv->rx_err_vq) {
			dpaa2_q = priv->rx_err_vq;
			dpaa2_queue_storage_free(dpaa2_q, RTE_MAX_LCORE);
			priv->rx_err_vq = NULL;
		}

		rte_free(priv->q_base);
		priv->q_base = NULL;
	}
}

static int
dpaa2_eth_dev_configure(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct rte_eth_conf *eth_conf = &dev->data->dev_conf;
	uint64_t rx_offloads = eth_conf->rxmode.offloads;
	uint64_t tx_offloads = eth_conf->txmode.offloads;
	int rx_l3_csum_offload = false;
	int rx_l4_csum_offload = false;
	int tx_l3_csum_offload = false;
	int tx_l4_csum_offload = false;
	int ret, tc_index;
	uint32_t max_rx_pktlen;
#if defined(RTE_LIBRTE_IEEE1588)
	uint16_t ptp_correction_offset;
#endif

	PMD_INIT_FUNC_TRACE();

	if (priv->evq_attach_num) {
		DPAA2_PMD_ERR("Detach Rx event queues before reconfiguring %s", dev->data->name);
		return -EBUSY;
	}
	/* interrupt mode is fixed once set; the queue count may still change */
	if (priv->intr_mode_set &&
	    priv->intr_mode != eth_conf->intr_conf.rxq) {
		DPAA2_PMD_ERR("Rx interrupt mode is fixed after configure; close the port to change it");
		return -ENOTSUP;
	}
	priv->intr_mode = eth_conf->intr_conf.rxq;
	priv->intr_mode_set = 1;

	/* Rx offloads which are enabled by default */
	if (dpaa2_dev_rx_offloads_nodis(priv) & ~rx_offloads) {
		DPAA2_PMD_INFO(
		"Some of rx offloads enabled by default - requested 0x%" PRIx64
		" fixed are 0x%" PRIx64,
		rx_offloads, dpaa2_dev_rx_offloads_nodis(priv));
	}

	/* Tx offloads which are enabled by default */
	if (dev_tx_offloads_nodis & ~tx_offloads) {
		DPAA2_PMD_INFO(
		"Some of tx offloads enabled by default - requested 0x%" PRIx64
		" fixed are 0x%" PRIx64,
		tx_offloads, dev_tx_offloads_nodis);
	}

	max_rx_pktlen = eth_conf->rxmode.mtu + RTE_ETHER_HDR_LEN +
				RTE_ETHER_CRC_LEN + VLAN_TAG_SIZE;
	if (max_rx_pktlen <= DPAA2_MAX_RX_PKT_LEN) {
		ret = dpni_set_max_frame_length(dpni, CMD_PRI_LOW,
			priv->token, max_rx_pktlen - RTE_ETHER_CRC_LEN);
		if (ret != 0) {
			DPAA2_PMD_ERR("Unable to set mtu. check config");
			return ret;
		}
		DPAA2_PMD_DEBUG("MTU configured for the device: %d",
				dev->data->mtu);
	} else {
		DPAA2_PMD_ERR("Configured mtu %d and calculated max-pkt-len is %d which should be <= %d",
			eth_conf->rxmode.mtu, max_rx_pktlen, DPAA2_MAX_RX_PKT_LEN);
		return -1;
	}

	if (eth_conf->rxmode.mq_mode == RTE_ETH_MQ_RX_RSS) {
		for (tc_index = 0; tc_index < priv->num_rx_tc; tc_index++) {
			ret = dpaa2_setup_flow_dist(dev,
					eth_conf->rx_adv_conf.rss_conf.rss_hf,
					tc_index);
			if (ret) {
				DPAA2_PMD_ERR(
					"Unable to set flow distribution on tc%d."
					"Check queue config", tc_index);
				return ret;
			}
		}
	}

	if (rx_offloads & RTE_ETH_RX_OFFLOAD_IPV4_CKSUM)
		rx_l3_csum_offload = true;

	if ((rx_offloads & RTE_ETH_RX_OFFLOAD_UDP_CKSUM) ||
		(rx_offloads & RTE_ETH_RX_OFFLOAD_TCP_CKSUM) ||
		(rx_offloads & RTE_ETH_RX_OFFLOAD_SCTP_CKSUM))
		rx_l4_csum_offload = true;

	ret = dpni_set_offload(dpni, CMD_PRI_LOW, priv->token,
			       DPNI_OFF_RX_L3_CSUM, rx_l3_csum_offload);
	if (ret) {
		DPAA2_PMD_ERR("Error to set RX l3 csum:Error = %d", ret);
		return ret;
	}

	ret = dpni_set_offload(dpni, CMD_PRI_LOW, priv->token,
			       DPNI_OFF_RX_L4_CSUM, rx_l4_csum_offload);
	if (ret) {
		DPAA2_PMD_ERR("Error to get RX l4 csum:Error = %d", ret);
		return ret;
	}

#if !defined(RTE_LIBRTE_IEEE1588)
	if (rx_offloads & RTE_ETH_RX_OFFLOAD_TIMESTAMP)
#endif
	{
		ret = rte_mbuf_dyn_rx_timestamp_register(
				&dpaa2_timestamp_dynfield_offset,
				&dpaa2_timestamp_rx_dynflag);
		if (ret != 0) {
			DPAA2_PMD_ERR("Error to register timestamp field/flag");
			return -rte_errno;
		}
		dpaa2_enable_ts[priv->port_id] = true;
	}

#if defined(RTE_LIBRTE_IEEE1588)
	/* By default setting ptp correction offset for Ethernet SYNC packets */
	ptp_correction_offset = RTE_ETHER_HDR_LEN + 8;
	rte_pmd_dpaa2_set_one_step_ts(priv->port_id, ptp_correction_offset, 0);
#endif
	if (tx_offloads & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM)
		tx_l3_csum_offload = true;

	if ((tx_offloads & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) ||
		(tx_offloads & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) ||
		(tx_offloads & RTE_ETH_TX_OFFLOAD_SCTP_CKSUM))
		tx_l4_csum_offload = true;

	ret = dpni_set_offload(dpni, CMD_PRI_LOW, priv->token,
			       DPNI_OFF_TX_L3_CSUM, tx_l3_csum_offload);
	if (ret) {
		DPAA2_PMD_ERR("Error to set TX l3 csum:Error = %d", ret);
		return ret;
	}

	ret = dpni_set_offload(dpni, CMD_PRI_LOW, priv->token,
			       DPNI_OFF_TX_L4_CSUM, tx_l4_csum_offload);
	if (ret) {
		DPAA2_PMD_ERR("Error to get TX l4 csum:Error = %d", ret);
		return ret;
	}

	/* Enabling hash results in FD requires setting DPNI_FLCTYPE_HASH in
	 * dpni_set_offload API. Setting this FLCTYPE for DPNI sets the FD[SC]
	 * to 0 for LS2 in the hardware thus disabling data/annotation
	 * stashing. For LX2 this is fixed in hardware and thus hash result and
	 * parse results can be received in FD using this option.
	 */
	ret = dpni_set_offload(dpni, CMD_PRI_LOW, priv->token,
			DPNI_FLCTYPE_HASH, !!(priv->flags & DPAA2_RX_RSS_HASH_FLAG));
	if (ret) {
		DPAA2_PMD_ERR("Error setting FLCTYPE: Err = %d", ret);
		return ret;
	}

	if (rx_offloads & RTE_ETH_RX_OFFLOAD_VLAN_FILTER)
		dpaa2_vlan_offload_set(dev, RTE_ETH_VLAN_FILTER_MASK);

	if (eth_conf->lpbk_mode) {
		ret = dpaa2_dev_recycle_config(dev);
		if (ret) {
			DPAA2_PMD_ERR("Error to configure %s to recycle port.",
				dev->data->name);

			return ret;
		}
	} else {
		/** User may disable loopback mode by calling
		 * "dev_configure" with lpbk_mode cleared.
		 * No matter the port was configured recycle or not,
		 * recycle de-configure is called here.
		 * If port is not recycled, the de-configure will return directly.
		 */
		ret = dpaa2_dev_recycle_deconfig(dev);
		if (ret) {
			DPAA2_PMD_ERR("Error to de-configure recycle port %s.",
				dev->data->name);

			return ret;
		}
	}

	/* allocate the intr handle once, sized to the queue ceiling; kept across
	 * reconfigure and freed at dev_close so the app epoll registration holds
	 */
	if (dev->data->dev_conf.intr_conf.rxq && dev->intr_handle == NULL) {
		dev->intr_handle = rte_intr_instance_alloc(RTE_INTR_INSTANCE_F_PRIVATE);
		if (!dev->intr_handle ||
		    rte_intr_vec_list_alloc(dev->intr_handle, "rxq_intr",
				priv->nb_rx_queues) ||
		    rte_intr_nb_efd_set(dev->intr_handle, priv->nb_rx_queues) ||
		    rte_intr_type_set(dev->intr_handle, RTE_INTR_HANDLE_EXT)) {
			DPAA2_PMD_ERR("Failed to set up rx-queue interrupts");
			/* capture the error before cleanup may clobber rte_errno */
			ret = rte_errno ? -rte_errno : -EIO;
			if (dev->intr_handle) {
				rte_intr_vec_list_free(dev->intr_handle);
				rte_intr_instance_free(dev->intr_handle);
				dev->intr_handle = NULL;
			}
			return ret;
		}
	}

	dpaa2_tm_init(dev);

	return 0;
}

static int
dpaa2_dev_rx_cg_taildrop_set(struct rte_eth_dev *dev, uint8_t tc, uint32_t nb_desc)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpni_taildrop taildrop = {0};
	int ret;

	taildrop.enable = nb_desc && !(priv->flags & DPAA2_RX_TAILDROP_OFF);
	taildrop.units = DPNI_CONGESTION_UNIT_FRAMES;
	taildrop.threshold = nb_desc;
	ret = dpni_set_taildrop(dev->process_private, CMD_PRI_LOW, priv->token,
		DPNI_CP_CONGESTION_GROUP, DPNI_QUEUE_RX, tc, tc, &taildrop);
	if (ret) {
		DPAA2_PMD_ERR("TC %u: failed to set shared taildrop to %u: %d",
			tc, nb_desc, ret);
	}
	return ret;
}

static int
dpaa2_dev_rx_cg_taildrop_restore(struct rte_eth_dev *dev, uint8_t tc)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	int ret;

	ret = dpaa2_dev_rx_cg_taildrop_set(dev, tc, priv->cg_desc[tc].cg_nb_desc);
	priv->cg_desc[tc].cg_dirty = !!ret;
	if (ret)
		DPAA2_PMD_ERR("TC %u: shared taildrop rollback failed; recovery required", tc);
	return ret;
}

static int
dpaa2_dev_rx_queue_release_pending(struct rte_eth_dev *dev, uint16_t rx_queue_id)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *dpaa2_q = priv->rx_vq[rx_queue_id];
	struct fsl_mc_io *dpni = dev->process_private;
	uint8_t options = 0;
	uint32_t cg_nb_desc;
	int ret;
	struct dpni_queue cfg;

	if (dpaa2_q->event_ctx.attached) {
		DPAA2_PMD_ERR("Rx queue %u is still attached to an event destination",
			rx_queue_id);
		return -EBUSY;
	}
	if (dpaa2_q->napi.dpio) {
		ret = dpaa2_napi_disarm(dpaa2_q);
		if (ret)
			return ret;
		ret = dpaa2_dev_rx_queue_drain(dpaa2_q);
		if (ret)
			return ret;
	}
	if (priv->rx_queue_cfg_valid[rx_queue_id])
		cfg = priv->rx_queue_cfg[rx_queue_id];
	else
		memset(&cfg, 0, sizeof(cfg));
	PMD_INIT_FUNC_TRACE();

	if (dpaa2_q->cgid != DPAA2_INVALID_CGID) {
		options = DPNI_QUEUE_OPT_CLEAR_CGID;
		cfg.cgid = dpaa2_q->cgid;
		cg_nb_desc = priv->cg_desc[cfg.cgid].cg_nb_desc - dpaa2_q->nb_desc;
		ret = dpaa2_dev_rx_cg_taildrop_set(dev, cfg.cgid, cg_nb_desc);
		if (ret)
			return ret;

		ret = dpni_set_queue(dpni, CMD_PRI_LOW, priv->token, DPNI_QUEUE_RX,
			dpaa2_q->tc_index, dpaa2_q->flow_id, options, &cfg);
		if (ret) {
			DPAA2_PMD_ERR("Unable to clear CGR from q=%u err=%d", dpaa2_q->fqid, ret);
			dpaa2_dev_rx_cg_taildrop_restore(dev, cfg.cgid);
			return ret;
		}
		priv->cg_desc[cfg.cgid].cg_nb_desc = cg_nb_desc;
		priv->cg_desc[cfg.cgid].cgid_in_use--;
		dpaa2_q->cgid = DPAA2_INVALID_CGID;
	}
	total_nb_rx_desc -= dpaa2_q->nb_desc;
	dpaa2_q->nb_desc = 0;
	priv->rx_queue_cfg_valid[rx_queue_id] = false;

	/* keep the DPCON on the FQ across a reconfigure; freed at dev_close */
	if (dpaa2_q->napi.dpcon)
		dpaa2_dev_rx_queue_intr_unbind(dpaa2_q);

	dpaa2_q->mb_pool = NULL;
	dpaa2_q->fqid = DPAA2_INVALID_FQ_ID;
	priv->rx_release_pending[rx_queue_id] = false;
	return 0;
}

static int
dpaa2_dev_rx_cg_taildrop_sync(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	uint8_t tc;
	uint16_t qid;
	int ret;

	for (tc = 0; tc < MAX_TCS; tc++) {
		if (!priv->cg_desc[tc].cg_dirty)
			continue;
		ret = dpaa2_dev_rx_cg_taildrop_restore(dev, tc);
		if (ret)
			return ret;
	}
	for (qid = 0; qid < priv->nb_rx_queues; qid++) {
		if (!priv->rx_release_pending[qid])
			continue;
		ret = dpaa2_dev_rx_queue_release_pending(dev, qid);
		if (ret)
			return ret;
	}
	return 0;
}

static int
dpaa2_napi_intr_fd_set(struct rte_eth_dev *dev, uint16_t queue_id, int fd)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *rxq = priv->rx_vq[queue_id];
	struct rte_intr_handle *intr = dev->intr_handle;
	struct rte_epoll_event *event;
	uint32_t status;
	int old_fd, old_vec, vec = queue_id + RTE_INTR_VEC_RXTX_OFFSET;
	int epfd, ret, rollback_ret;
	void *data;
	bool registered;

	if (fd < 0) {
		ret = -EBADF;
		goto error;
	}
	event = rte_intr_elist_index_get(intr, queue_id);
	if (!event) {
		ret = -rte_errno;
		goto error;
	}
	old_vec = rte_intr_vec_list_index_get(intr, queue_id);
	if (old_vec < 0) {
		ret = old_vec;
		goto error;
	}
	old_fd = rte_intr_efds_index_get(intr, queue_id);
	if (old_fd == fd && old_vec == vec)
		return 0;
	status = rte_atomic_load_explicit(&event->status, rte_memory_order_acquire);
	if (status != RTE_EPOLL_INVALID && status != RTE_EPOLL_VALID) {
		ret = -EBUSY;
		goto error;
	}
	registered = status == RTE_EPOLL_VALID;
	epfd = registered ? event->epfd : -1;
	data = registered ? event->epdata.data : NULL;
	if (registered) {
		/* Only replace this queue's independently owned descriptor. */
		if (old_fd != rxq->napi.registration_fd || old_vec != vec) {
			DPAA2_PMD_ERR("rxq %u: unregister the borrowed fd before changing DPIO",
				queue_id);
			return -EBUSY;
		}
		ret = rte_intr_rx_ctl(intr, epfd, RTE_INTR_EVENT_DEL, old_vec, NULL);
		if (ret)
			goto error;
	}
	ret = rte_intr_vec_list_index_set(intr, queue_id, vec);
	if (!ret)
		ret = rte_intr_efds_index_set(intr, queue_id, fd);
	if (!ret && registered) {
		ret = rte_intr_rx_ctl(intr, epfd, RTE_INTR_EVENT_ADD, vec, data);
		if (ret == -EEXIST)
			ret = 0;
	}
	if (!ret)
		return 0;

	rollback_ret = rte_intr_vec_list_index_set(intr, queue_id, old_vec);
	if (!rollback_ret)
		rollback_ret = rte_intr_efds_index_set(intr, queue_id, old_fd);
	if (!rollback_ret && registered) {
		rollback_ret = rte_intr_rx_ctl(intr, epfd, RTE_INTR_EVENT_ADD, old_vec, data);
		if (rollback_ret == -EEXIST)
			rollback_ret = 0;
	}
	if (rollback_ret) {
		DPAA2_PMD_ERR("rxq %u: eventfd registration rollback failed: %d",
			queue_id, rollback_ret);
	}
error:
	DPAA2_PMD_ERR("rxq %u: eventfd binding failed: %d", queue_id, ret);
	return ret;
}

static int
dpaa2_napi_intr_fd_prepare(struct rte_eth_dev *dev, uint16_t queue_id)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *rxq = priv->rx_vq[queue_id];
	struct rte_epoll_event *event;
	bool allocated = rxq->napi.registration_fd < 0;
	int fd, ret;

	event = rte_intr_elist_index_get(dev->intr_handle, queue_id);
	if (!event) {
		ret = -rte_errno;
		DPAA2_PMD_ERR("rxq %u: cannot get epoll registration: %d", queue_id, ret);
		return ret;
	}
	if (rte_atomic_load_explicit(&event->status, rte_memory_order_acquire) ==
		RTE_EPOLL_VALID)
		return 0;
	fd = rxq->napi.registration_fd;
	if (allocated) {
		fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (fd < 0) {
			ret = -errno;
			DPAA2_PMD_ERR("rxq %u: cannot create registration eventfd: %d",
				queue_id, ret);
			return ret;
		}
	}
	ret = dpaa2_napi_intr_fd_set(dev, queue_id, fd);
	if (ret) {
		if (allocated && close(fd)) {
			DPAA2_PMD_ERR("rxq %u: registration fd rollback close failed: %s",
				queue_id, strerror(errno));
		}
		return ret;
	}
	rxq->napi.registration_fd = fd;
	return 0;
}

/* Function to setup RX flow information. It contains traffic class ID,
 * flow ID, destination configuration etc.
 */
static int
dpaa2_dev_rx_queue_setup(struct rte_eth_dev *dev,
	uint16_t rx_queue_id,
	uint16_t nb_rx_desc,
	unsigned int socket_id __rte_unused,
	const struct rte_eth_rxconf *rx_conf,
	struct rte_mempool *mb_pool)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	bool dpcon_allocated = false, dpio_allocated = false;
	bool intr_fd_updated = false;
	struct dpaa2_queue *dpaa2_q, *other_q;
	struct dpni_queue cfg;
	struct dpni_queue_id qid;
	uint8_t options = 0;
	uint16_t queue_id, flow_id;
	uint32_t cg_nb_desc = 0;
	struct dpni_taildrop taildrop;
	struct dpaa2_rx_cg_desc *cg_desc = NULL;
	int ret, cleanup_ret, old_vec = 0, old_fd = 0;

	PMD_INIT_FUNC_TRACE();

	DPAA2_PMD_DEBUG("dev =%p, queue =%d, pool = %p, conf =%p",
			dev, rx_queue_id, mb_pool, rx_conf);

	dpaa2_q = priv->rx_vq[rx_queue_id];
	if (dpaa2_q->event_ctx.attached) {
		DPAA2_PMD_ERR("Detach Rx queue %u before reconfiguration", rx_queue_id);
		return -EBUSY;
	}
	ret = dpaa2_dev_rx_cg_taildrop_sync(dev);
	if (ret)
		return ret;

	if (!mb_pool || mb_pool->ops_index != priv->mem_ops_index || !mb_pool->pool_data) {
		DPAA2_PMD_ERR("Rx queue %u requires a DPAA2 mempool", rx_queue_id);
		return -EINVAL;
	}
	for (queue_id = 0; queue_id < dev->data->nb_rx_queues; queue_id++) {
		other_q = dev->data->rx_queues[queue_id];
		if (queue_id == rx_queue_id || !other_q ||
			other_q->tc_index != dpaa2_q->tc_index)
			continue;
		if (other_q->mb_pool != mb_pool) {
			DPAA2_PMD_ERR("Rx queues %u and %u in TC %u must use the same mempool",
				rx_queue_id, queue_id, dpaa2_q->tc_index);
			return -EINVAL;
		}
	}
	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		ret = rte_dpaa2_bpid_info_init(mb_pool);
		if (ret)
			return ret;
	}

	if (!priv->rx_queue_cfg_valid[rx_queue_id]) {
		/* Release leaves destination and FLC programmed in hardware. */
		ret = dpni_get_queue(dpni, CMD_PRI_LOW, priv->token, DPNI_QUEUE_RX,
			dpaa2_q->tc_index, dpaa2_q->flow_id, &cfg, &qid);
		if (ret) {
			DPAA2_PMD_ERR("rxq %u: failed to read configuration: %d",
				rx_queue_id, ret);
			return ret;
		}
		cfg.cgid = DPAA2_INVALID_CGID;
	} else {
		cfg = priv->rx_queue_cfg[rx_queue_id];
	}

	dpaa2_q->offloads = rx_conf->offloads;

	/* NAPI: grab a DPCON channel so dev_start can bind this FQ statically.
	 * The DQRR burst replaces the poll path for every queue at once, so a
	 * missing channel is fatal rather than a silent per-queue fallback.
	 */
	dpaa2_napi_sub_dpio_set(&dpaa2_q->napi, NULL);
	if (dev->data->dev_conf.intr_conf.rxq && !dpaa2_q->napi.dpcon) {
		dpaa2_q->napi.dpcon = rte_dpaa2_alloc_dpcon_dev();
		if (!dpaa2_q->napi.dpcon) {
			DPAA2_PMD_ERR("rxq %d: no DPCON for rx-queue interrupts", rx_queue_id);
			ret = -ENODEV;
			goto err_free_dpcon;
		}
		dpcon_allocated = true;
		/* the DPCON must be enabled to generate CDAN notifications */
		ret = dpcon_enable(&dpaa2_q->napi.dpcon->dpcon, CMD_PRI_LOW,
				dpaa2_q->napi.dpcon->token);
		if (ret) {
			DPAA2_PMD_ERR("rxq %d: dpcon_enable: %d", rx_queue_id, ret);
			goto err_free_dpcon;
		}
	}

	if (dev->data->dev_conf.intr_conf.rxq &&
		priv->rx_intr_dpio_mode == DPAA2_RX_INTR_DPIO_PER_QUEUE) {
		if (!dpaa2_q->napi.dpio) {
			dpaa2_q->napi.dpio = rte_dpaa2_alloc_dpio_device(false, 0, -1);
			if (!dpaa2_q->napi.dpio) {
				DPAA2_PMD_ERR("rxq %u: no DPIO for Rx interrupts", rx_queue_id);
				ret = -ENODEV;
				goto err_free_dpcon;
			}
			dpio_allocated = true;
		}
		ret = dpaa2_dpio_intr_init(dpaa2_q->napi.dpio, 1, 0, false);
		if (ret)
			goto err_free_dpcon;
		qbman_swp_interrupt_set_inhibit(dpaa2_q->napi.dpio->sw_portal, 1);

		old_vec = rte_intr_vec_list_index_get(dev->intr_handle, rx_queue_id);
		if (old_vec < 0) {
			ret = old_vec;
			goto err_free_dpcon;
		}
		old_fd = rte_intr_efds_index_get(dev->intr_handle, rx_queue_id);
		ret = rte_intr_vec_list_index_set(dev->intr_handle, rx_queue_id,
			rx_queue_id + RTE_INTR_VEC_RXTX_OFFSET);
		if (ret)
			goto err_free_dpcon;
		intr_fd_updated = true;
		ret = rte_intr_efds_index_set(dev->intr_handle, rx_queue_id,
			rte_intr_fd_get(dpaa2_q->napi.dpio->intr_handle));
		if (ret)
			goto err_free_dpcon;
	}

	/*Get the flow id from given VQ id*/
	flow_id = dpaa2_q->flow_id;

	options = options | DPNI_QUEUE_OPT_USER_CTX;
	cfg.user_context = (size_t)(dpaa2_q);

	/* napi: schedule the FQ to its DPCON once, when the channel is first
	 * grabbed; never re-bound (the MC refuses scheduled->parked at runtime)
	 */
	if (dpcon_allocated) {
		options |= DPNI_QUEUE_OPT_DEST;
		cfg.destination.type = DPNI_DEST_DPCON;
		cfg.destination.id = dpaa2_q->napi.dpcon->dpcon_id;
	}

	if (dpaa2_q->tc_index < priv->max_cgs && dpaa2_q->tc_index < MAX_TCS) {
		cfg.cgid = dpaa2_q->tc_index;
		cg_desc = &priv->cg_desc[cfg.cgid];
	} else {
		cfg.cgid = DPAA2_INVALID_CGID;
	}

	if (cfg.cgid != DPAA2_INVALID_CGID)
		options |= DPNI_QUEUE_OPT_SET_CGID;

	/*if ls2088 or rev2 device, enable the stashing */

	if (priv->svr_family != SVR_LS2080A) {
		options |= DPNI_QUEUE_OPT_FLC;
		cfg.flc.stash_control = true;
		dpaa2_flc_stashing_clear_all(&cfg.flc.value);
		if (priv->flags & DPAA2_RX_DATA_STASHING_OFF_FLAG) {
			dpaa2_flc_stashing_set(DPAA2_FLC_DATA_STASHING, 0,
				&cfg.flc.value);
			dpaa2_q->data_stashing_off = 1;
		} else {
			dpaa2_flc_stashing_set(DPAA2_FLC_DATA_STASHING, 1,
				&cfg.flc.value);
			dpaa2_q->data_stashing_off = 0;
		}
		if (priv->svr_family != SVR_LX2160A) {
			dpaa2_flc_stashing_set(DPAA2_FLC_ANNO_STASHING, 1,
				&cfg.flc.value);
		}
	}
	if (cg_desc) {
		cg_nb_desc = cg_desc->cg_nb_desc - dpaa2_q->nb_desc + nb_rx_desc;
		ret = dpaa2_dev_rx_cg_taildrop_set(dev, cfg.cgid, cg_nb_desc);
		if (ret)
			goto err_free_dpcon;
	}
	ret = dpni_set_queue(dpni, CMD_PRI_LOW, priv->token, DPNI_QUEUE_RX,
			dpaa2_q->tc_index, flow_id, options, &cfg);
	if (ret) {
		DPAA2_PMD_ERR("Error in setting the rx flow: = %d", ret);
		if (cfg.cgid != DPAA2_INVALID_CGID)
			dpaa2_dev_rx_cg_taildrop_restore(dev, cfg.cgid);
		goto err_free_dpcon;
	}
	if (cg_desc) {
		if (!priv->rx_queue_cfg_valid[rx_queue_id])
			cg_desc->cgid_in_use++;
		cg_desc->cg_nb_desc = cg_nb_desc;
	}
	priv->rx_queue_cfg[rx_queue_id] = cfg;
	priv->rx_queue_cfg_valid[rx_queue_id] = true;
	dpaa2_q->cgid = cfg.cgid;
	/* The committed queue now owns this destination, even if taildrop fails. */
	dpcon_allocated = false;
	dpio_allocated = false;

	if (cfg.cgid == DPAA2_INVALID_CGID) {
		memset(&taildrop, 0, sizeof(taildrop));
		if (!(priv->flags & DPAA2_RX_TAILDROP_OFF)) {
			taildrop.enable = 1;
			taildrop.threshold = CONG_THRESHOLD_RX_BYTES_Q;
			taildrop.units = DPNI_CONGESTION_UNIT_BYTES;
			taildrop.oal = CONG_RX_OAL;
		}
		ret = dpni_set_taildrop(dpni, CMD_PRI_LOW, priv->token,
			DPNI_CP_QUEUE, DPNI_QUEUE_RX, dpaa2_q->tc_index, flow_id, &taildrop);
		if (ret) {
			DPAA2_PMD_ERR("Error in setting taildrop. err=(%d)", ret);
			goto err_free_dpcon;
		}
	}

	total_nb_rx_desc += (int)nb_rx_desc - dpaa2_q->nb_desc;
	dpaa2_q->nb_desc = nb_rx_desc;
	if (total_nb_rx_desc > MAX_NB_RX_DESC_IN_PEB &&
	    (priv->options & DPNI_OPT_V1_PFDR_IN_PEB)) {
		DPAA2_PMD_WARN("RX descriptor exceeds limit(%d) to load PFDR in PEB",
			       MAX_NB_RX_DESC_IN_PEB);
		DPAA2_PMD_WARN("Suggest removing 0x%08x from DPNI creating options(0x%08x)",
			       DPNI_OPT_V1_PFDR_IN_PEB, priv->options);
		DPAA2_PMD_WARN("Or reduce RX descriptor number(%d) per queue",
			       nb_rx_desc);
	}

	if (dev->data->dev_conf.intr_conf.rxq &&
		priv->rx_intr_dpio_mode == DPAA2_RX_INTR_DPIO_PER_LCORE) {
		ret = dpaa2_napi_intr_fd_prepare(dev, rx_queue_id);
		if (ret)
			goto err_free_dpcon;
	}
	dpaa2_q->mb_pool = mb_pool;
	dpaa2_q->bp_array = rte_dpaa2_bpid_info;
	dev->data->rx_queues[rx_queue_id] = dpaa2_q;
	return 0;

err_free_dpcon:
	if (intr_fd_updated) {
		cleanup_ret = rte_intr_vec_list_index_set(dev->intr_handle, rx_queue_id, old_vec);
		if (cleanup_ret) {
			DPAA2_PMD_ERR("rxq %u: vector rollback failed: %d",
				rx_queue_id, cleanup_ret);
		}
		cleanup_ret = rte_intr_efds_index_set(dev->intr_handle, rx_queue_id, old_fd);
		if (cleanup_ret) {
			DPAA2_PMD_ERR("rxq %u: interrupt fd rollback failed: %d",
				rx_queue_id, cleanup_ret);
		}
	}
	if (dpio_allocated) {
		cleanup_ret = rte_dpaa2_free_dpio_device(dpaa2_q->napi.dpio);
		if (cleanup_ret) {
			DPAA2_PMD_ERR("rxq %u: DPIO rollback failed: %d",
				rx_queue_id, cleanup_ret);
		} else {
			dpaa2_q->napi.dpio = NULL;
		}
	}
	/* free only the DPCON this call allocated; a pre-existing one belongs to
	 * an earlier setup and is released at dev_close
	 */
	if (dpcon_allocated) {
		rte_dpaa2_free_dpcon_dev(dpaa2_q->napi.dpcon);
		dpaa2_q->napi.dpcon = NULL;
	}
	return ret;
}

static int
dpaa2_dev_tx_queue_setup(struct rte_eth_dev *dev,
	uint16_t tx_queue_id,
	uint16_t nb_tx_desc,
	unsigned int socket_id __rte_unused,
	const struct rte_eth_txconf *tx_conf)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *dpaa2_q = priv->tx_vq[tx_queue_id];
	struct dpaa2_queue *dpaa2_tx_conf_q = priv->tx_conf_vq[tx_queue_id];
	struct fsl_mc_io *dpni = dev->process_private;
	struct dpni_queue tx_conf_cfg;
	struct dpni_queue tx_flow_cfg;
	uint8_t options = 0;
	uint16_t channel_id, flow_id;
	struct dpni_queue_id qid;
	uint32_t tc_id, tx_fqid;
	int ret, eqresp_free_ret;
	uint64_t iova;

	PMD_INIT_FUNC_TRACE();

	/* Return if queue already configured */
	if (dpaa2_q->fqid != DPAA2_INVALID_FQ_ID) {
		DPAA2_PMD_WARN("%s: TXQ[%d] has been setup",
			dev->data->name, tx_queue_id);
		dev->data->tx_queues[tx_queue_id] = dpaa2_q;
		return 0;
	}

	dpaa2_q->nb_desc = nb_tx_desc;
	dpaa2_q->offloads = tx_conf->offloads;
	memset(&tx_conf_cfg, 0, sizeof(struct dpni_queue));
	memset(&tx_flow_cfg, 0, sizeof(struct dpni_queue));

	tc_id = dpaa2_q->tc_index;
	channel_id = tx_queue_id / priv->num_tx_tc;
	flow_id = dpaa2_q->flow_id;

	ret = dpni_set_queue(dpni, CMD_PRI_LOW, priv->token, DPNI_QUEUE_TX,
			DPNI_BUILD_PARAM(channel_id, tc_id), flow_id, options, &tx_flow_cfg);
	if (ret) {
		DPAA2_PMD_ERR("Error in setting the tx flow: "
			"tc_id=%d, flow=%d err=%d",
			tc_id, flow_id, ret);
		return ret;
	}

	ret = dpni_get_queue(dpni, CMD_PRI_LOW, priv->token,
			DPNI_QUEUE_TX, DPNI_BUILD_PARAM(channel_id, tc_id),
			flow_id, &tx_flow_cfg, &qid);
	if (ret) {
		DPAA2_PMD_ERR("Error in getting LFQID err=%d", ret);
		return ret;
	}
	tx_fqid = qid.fqid;

	if (!(priv->flags & DPAA2_TX_CGR_OFF)) {
		struct dpni_congestion_notification_cfg cong_notif_cfg = {0};

		cong_notif_cfg.units = DPNI_CONGESTION_UNIT_FRAMES;
		cong_notif_cfg.threshold_entry = nb_tx_desc;
		/* Notify that the queue is not congested when the data in
		 * the queue is below this threshold.(90% of value)
		 */
		cong_notif_cfg.threshold_exit = (nb_tx_desc * 9) / 10;
		cong_notif_cfg.message_ctx = 0;

		iova = DPAA2_VADDR_TO_IOVA_AND_CHECK(dpaa2_q->cscn,
			sizeof(struct qbman_result));
		if (iova == RTE_BAD_IOVA) {
			DPAA2_PMD_ERR("No IOMMU map for cscn(%p)(size=%x)",
				dpaa2_q->cscn, (uint32_t)sizeof(struct qbman_result));

			return -ENOBUFS;
		}

		cong_notif_cfg.message_iova = iova;
		cong_notif_cfg.dest_cfg.dest_type = DPNI_DEST_NONE;
		cong_notif_cfg.notification_mode =
					 DPNI_CONG_OPT_WRITE_MEM_ON_ENTER |
					 DPNI_CONG_OPT_WRITE_MEM_ON_EXIT |
					 DPNI_CONG_OPT_COHERENT_WRITE;
		cong_notif_cfg.cg_point = DPNI_CP_QUEUE;

		ret = dpni_set_congestion_notification(dpni,
				CMD_PRI_LOW, priv->token, DPNI_QUEUE_TX,
				DPNI_BUILD_PARAM(channel_id, tc_id), &cong_notif_cfg);
		if (ret) {
			DPAA2_PMD_ERR("Set TX congestion notification err=%d",
			   ret);
			return ret;
		}
	}
	ret = dpaa2_queue_eqresp_create(dpaa2_q, dpaa2_dev_eqresp_cb);
	if (ret) {
		DPAA2_PMD_ERR("TX queue %u: eqresp create failed: %d", tx_queue_id, ret);
		return ret;
	}

	if (priv->tx_conf_type != DPAA2_TX_NO_CONF) {
		tc_id = dpaa2_tx_conf_q->tc_index;
		flow_id = dpaa2_tx_conf_q->flow_id;
		dpaa2_q->tx_conf_queue = dpaa2_tx_conf_q;
		options = options | DPNI_QUEUE_OPT_USER_CTX;
		tx_conf_cfg.user_context = (size_t)(dpaa2_q);
		ret = dpni_set_queue(dpni, CMD_PRI_LOW, priv->token,
				DPNI_QUEUE_TX_CONFIRM,
				DPNI_BUILD_PARAM(channel_id, tc_id),
				flow_id, options, &tx_conf_cfg);
		if (ret) {
			DPAA2_PMD_ERR("Set TC[%d].TX[%d] conf flow err=%d",
				dpaa2_tx_conf_q->tc_index,
				dpaa2_tx_conf_q->flow_id, ret);
			goto err_eqresp;
		}

		ret = dpni_get_queue(dpni, CMD_PRI_LOW, priv->token,
				DPNI_QUEUE_TX_CONFIRM,
				DPNI_BUILD_PARAM(channel_id, tc_id),
				flow_id, &tx_conf_cfg, &qid);
		if (ret) {
			DPAA2_PMD_ERR("Error in getting LFQID err=%d", ret);
			goto err_eqresp;
		}
		dpaa2_tx_conf_q->fqid = qid.fqid;
	}
	dpaa2_q->fqid = tx_fqid;
	dev->data->tx_queues[tx_queue_id] = dpaa2_q;
	return 0;

err_eqresp:
	/* No enqueue path has observed this newly allocated pool. */
	eqresp_free_ret = dpaa2_queue_eqresp_free(dpaa2_q, NULL);
	if (eqresp_free_ret)
		DPAA2_PMD_ERR("Failed(%d) to cleanup EQRESP of TXQ", eqresp_free_ret);
	return ret;
}

static void
dpaa2_dev_rx_queue_release(struct rte_eth_dev *dev, uint16_t rx_queue_id)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	int ret;

	PMD_INIT_FUNC_TRACE();

	/* Ethdev clears its queue pointer even when this callback cannot finish. */
	priv->rx_release_pending[rx_queue_id] = true;
	ret = dpaa2_dev_rx_cg_taildrop_sync(dev);
	if (ret)
		DPAA2_PMD_ERR("rxq %u: release deferred after error %d", rx_queue_id, ret);
}

static int
dpaa2_dev_rx_queue_count(void *rx_queue)
{
	int32_t ret;
	struct dpaa2_queue *dpaa2_q;
	struct qbman_swp *swp;
	struct qbman_fq_query_np_rslt state;
	uint32_t frame_cnt = 0;

	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		ret = dpaa2_affine_qbman_swp();
		if (ret) {
			DPAA2_PMD_ERR(
				"Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return -EINVAL;
		}
	}
	swp = DPAA2_PER_LCORE_PORTAL;

	dpaa2_q = rx_queue;

	if (qbman_fq_query_state(swp, dpaa2_q->fqid, &state) == 0) {
		frame_cnt = qbman_fq_state_frame_count(&state);
		DPAA2_PMD_DP_DEBUG("RX frame count for q(%p) is %u",
				rx_queue, frame_cnt);
	}
	return frame_cnt;
}

static const uint32_t *
dpaa2_supported_ptypes_get(struct rte_eth_dev *dev, size_t *no_of_elements)
{
	const struct dpaa2_dev_priv *priv = dev->data->dev_private;
	static const uint32_t ptypes[] = {
		/* Keep soft-parser types first for offset-based selection. */
		DPAA2_SP_PTYPES,

		RTE_PTYPE_L2_ETHER,
		RTE_PTYPE_L2_ETHER_VLAN,
		RTE_PTYPE_L2_ETHER_QINQ,
		RTE_PTYPE_L2_ETHER_ARP,
		RTE_PTYPE_L2_ETHER_MPLS,
		RTE_PTYPE_L2_ETHER_TIMESYNC,
		RTE_PTYPE_L3_IPV4,
		RTE_PTYPE_L3_IPV4_EXT,
		RTE_PTYPE_L3_IPV6,
		RTE_PTYPE_L3_IPV6_EXT,
		RTE_PTYPE_L4_TCP,
		RTE_PTYPE_L4_UDP,
		RTE_PTYPE_L4_SCTP,
		RTE_PTYPE_L4_ICMP,
		RTE_PTYPE_L4_FRAG,
		RTE_PTYPE_L4_NONFRAG,
		RTE_PTYPE_TUNNEL_ESP,
		RTE_PTYPE_TUNNEL_GTPU,
		RTE_PTYPE_TUNNEL_GTPC,
		RTE_PTYPE_TUNNEL_GRE,
		RTE_PTYPE_TUNNEL_VXLAN,
	};
	size_t offset = priv->sp_protocol ? 0 : DPAA2_SP_PTYPE_COUNT;

	*no_of_elements = RTE_DIM(ptypes) - offset;
	return ptypes + offset;
}

/**
 * Dpaa2 link Interrupt handler
 *
 * @param param
 *  The address of parameter (struct rte_eth_dev *) registered before.
 *
 * @return
 *  void
 */
static void
dpaa2_interrupt_handler(void *param)
{
	struct rte_eth_dev *dev = param;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = (struct fsl_mc_io *)dev->process_private;
	int ret;
	int irq_index = DPNI_IRQ_INDEX;
	unsigned int status = 0, clear = 0;

	PMD_INIT_FUNC_TRACE();

	if (dpni == NULL) {
		DPAA2_PMD_ERR("dpni is NULL");
		return;
	}

	ret = dpni_get_irq_status(dpni, CMD_PRI_LOW, priv->token,
				  irq_index, &status);
	if (unlikely(ret)) {
		DPAA2_PMD_ERR("Can't get irq status (err %d)", ret);
		clear = 0xffffffff;
		goto out;
	}

	if (status & DPNI_IRQ_EVENT_LINK_CHANGED) {
		clear = DPNI_IRQ_EVENT_LINK_CHANGED;
		dpaa2_dev_link_update(dev, 0);
		/* calling all the apps registered for link status event */
		rte_eth_dev_callback_process(dev, RTE_ETH_EVENT_INTR_LSC, NULL);
	}
out:
	ret = dpni_clear_irq_status(dpni, CMD_PRI_LOW, priv->token,
				    irq_index, clear);
	if (unlikely(ret))
		DPAA2_PMD_ERR("Can't clear irq status (err %d)", ret);
}

static int
dpaa2_eth_setup_irqs(struct rte_eth_dev *dev, int enable)
{
	int err = 0;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = (struct fsl_mc_io *)dev->process_private;
	int irq_index = DPNI_IRQ_INDEX;
	unsigned int mask = DPNI_IRQ_EVENT_LINK_CHANGED;

	PMD_INIT_FUNC_TRACE();

	err = dpni_set_irq_mask(dpni, CMD_PRI_LOW, priv->token,
				irq_index, mask);
	if (err < 0) {
		DPAA2_PMD_ERR("Error: dpni_set_irq_mask():%d (%s)", err,
			      strerror(-err));
		return err;
	}

	err = dpni_set_irq_enable(dpni, CMD_PRI_LOW, priv->token,
				  irq_index, enable);
	if (err < 0)
		DPAA2_PMD_ERR("Error: dpni_set_irq_enable():%d (%s)", err,
			      strerror(-err));

	return err;
}

static int
dpaa2_dev_disable(struct rte_eth_dev *dev)
{
	struct fsl_mc_io *dpni = dev->process_private;
	const struct dpaa2_dev_priv *priv = dev->data->dev_private;
	int ret, enabled, retries = 10;

	do {
		ret = dpni_disable(dpni, 0, priv->token);
		if (ret) {
			DPAA2_PMD_ERR("DPNI.%d disable failed: %d", priv->hw_id, ret);
			return ret;
		}
		ret = dpni_is_enabled(dpni, 0, priv->token, &enabled);
		if (ret) {
			DPAA2_PMD_ERR("DPNI.%d enable check failed: %d", priv->hw_id, ret);
			return ret;
		}
		if (!enabled)
			return 0;
		rte_delay_ms(CHECK_INTERVAL);
	} while (--retries);

	DPAA2_PMD_ERR("DPNI.%d is still enabled after disable retries", priv->hw_id);
	return -ETIMEDOUT;
}

static int
dpaa2_tx_sg_pool_init(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	const uint16_t data_room_size = RTE_PKTMBUF_HEADROOM +
		DPAA2_MAX_SGS * sizeof(struct qbman_sge);
	struct dpaa2_queue *rxq;
	struct rte_mempool *mp;
	char name[RTE_MEMPOOL_NAMESIZE];
	uint16_t queue_id;
	int ret;

	if (priv->tx_sg_pool_owned)
		return 0;

	priv->tx_sg_pool = NULL;
	if (!dev->data->nb_tx_queues)
		return 0;

	for (queue_id = 0; queue_id < dev->data->nb_rx_queues; queue_id++) {
		rxq = dev->data->rx_queues[queue_id];
		mp = rxq->mb_pool;
		if (mp && mp->ops_index == priv->mem_ops_index &&
			rte_pktmbuf_data_room_size(mp) >= data_room_size) {
			priv->tx_sg_pool = mp;
			return 0;
		}
	}

	snprintf(name, sizeof(name), "dpaa2_tx_sg_%d", priv->hw_id);
	mp = rte_pktmbuf_pool_create_by_ops(name, DPAA2_POOL_SIZE,
		DPAA2_POOL_CACHE_SIZE, 0, data_room_size, rte_socket_id(),
		DPAA2_MEMPOOL_OPS_NAME);
	if (!mp) {
		ret = -rte_errno;
		DPAA2_PMD_ERR("dpni.%d: SG pool creation failed: %d", priv->hw_id, ret);
		return ret;
	}
	priv->tx_sg_pool = mp;
	priv->tx_sg_pool_owned = true;
	return 0;
}

static int
dpaa2_dev_start(struct rte_eth_dev *dev)
{
	struct rte_dpaa2_device *dpaa2_dev;
	struct rte_eth_dev_data *data = dev->data;
	struct dpaa2_dev_priv *priv = data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct dpni_queue cfg;
	struct dpni_error_cfg err_cfg;
	struct dpni_queue_id qid;
	struct dpaa2_queue *dpaa2_q;
	int ret, i, disable_ret;
	struct rte_intr_handle *intr_handle;

	dpaa2_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *dpaa2_dev);
	intr_handle = dpaa2_dev->intr_handle;

	PMD_INIT_FUNC_TRACE();

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		DPAA2_PMD_ERR("Device start must be performed by the primary process");
		return -EPERM;
	}

	ret = dpaa2_dev_rx_cg_taildrop_sync(dev);
	if (ret)
		return ret;

	if (data->nb_rx_queues) {
		ret = dpaa2_dev_disable(dev);
		if (ret)
			return ret;
		ret = dpaa2_dev_set_rx_pools(dev);
		if (ret)
			return ret;
	}

	ret = dpni_enable(dpni, CMD_PRI_LOW, priv->token);
	if (ret) {
		DPAA2_PMD_ERR("Failure(%d) in enabling dpni.%d", ret, priv->hw_id);
		return ret;
	}

	/* Keep the mapping frozen even if a later start step fails. */
	priv->tm_mapping_frozen = true;

	for (i = 0; i < data->nb_rx_queues; i++) {
		dpaa2_q = data->rx_queues[i];
		ret = dpni_get_queue(dpni, CMD_PRI_LOW, priv->token,
				DPNI_QUEUE_RX, dpaa2_q->tc_index,
				dpaa2_q->flow_id, &cfg, &qid);
		if (ret) {
			DPAA2_PMD_ERR("Error in getting flow information: err=%d", ret);
			goto disable;
		}
		dpaa2_q->fqid = qid.fqid;
	}

	if (priv->flags & DPAA2_RX_ERROR_QUEUE_FLAG) {
		ret = dpni_get_queue(dpni, CMD_PRI_LOW, priv->token,
				DPNI_QUEUE_RX_ERR, 0, 0, &cfg, &qid);
		if (ret) {
			DPAA2_PMD_ERR("Error getting rx err flow information: err=%d", ret);
			goto disable;
		}
		dpaa2_q = priv->rx_err_vq;
		dpaa2_q->fqid = qid.fqid;
		dpaa2_q->eth_data = dev->data;

		err_cfg.errors =  DPNI_ERROR_DISC;
		err_cfg.error_action = DPNI_ERROR_ACTION_SEND_TO_ERROR_QUEUE;
	} else {
		/* checksum errors, send them to normal path
		 * and set it in annotation
		 */
		err_cfg.errors = DPNI_ERROR_L3CE | DPNI_ERROR_L4CE;

		/* if packet with parse error are not to be dropped */
		if (!(priv->flags & DPAA2_PARSE_ERR_DROP))
			err_cfg.errors |= DPNI_ERROR_PHE | DPNI_ERROR_BLE;

		err_cfg.error_action = DPNI_ERROR_ACTION_CONTINUE;
	}
	err_cfg.set_frame_annotation = true;

	ret = dpni_set_errors_behavior(dpni, CMD_PRI_LOW, priv->token, &err_cfg);
	if (ret) {
		DPAA2_PMD_ERR("Error to dpni_set_errors_behavior: code = %d",
			      ret);
		goto disable;
	}

	ret = dpaa2_tx_sg_pool_init(dev);
	if (ret)
		goto disable;

	/* if the interrupts were configured on this devices*/
	if (intr_handle && rte_intr_fd_get(intr_handle) &&
	    dev->data->dev_conf.intr_conf.lsc != 0) {
		/* Registering LSC interrupt handler */
		rte_intr_callback_register(intr_handle,
			dpaa2_interrupt_handler, dev);

		/* enable vfio intr/eventfd mapping
		 * Interrupt index 0 is required, so we can not use
		 * rte_intr_enable.
		 */
		rte_dpaa2_intr_enable(intr_handle, DPNI_IRQ_INDEX);

		/* enable dpni_irqs */
		dpaa2_eth_setup_irqs(dev, 1);
	}

	/* Power up the phy. Needed to make the link go UP.
	 * Called after LSC interrupt setup so that the link-up
	 * event is not missed if the MAC negotiates quickly.
	 */
	dpaa2_dev_set_link_up(dev);

	for (i = 0; i < dev->data->nb_rx_queues; i++)
		dev->data->rx_queue_state[i] = RTE_ETH_QUEUE_STATE_STARTED;
	for (i = 0; i < dev->data->nb_tx_queues; i++)
		dev->data->tx_queue_state[i] = RTE_ETH_QUEUE_STATE_STARTED;

	return 0;

disable:
	disable_ret = dpni_disable(dpni, CMD_PRI_LOW, priv->token);
	if (disable_ret)
		DPAA2_PMD_ERR("dpni.%d: disable after start failure failed: %d",
			priv->hw_id, disable_ret);
	return ret;
}

/**
 *  This routine disables all traffic on the adapter by issuing a
 *  global reset on the MAC.
 */
static int
dpaa2_dev_stop(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	int ret;
	struct rte_eth_link link;
	struct rte_intr_handle *intr_handle;
	struct rte_dpaa2_device *dpaa2_dev;
	uint16_t i;

	dpaa2_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *dpaa2_dev);
	intr_handle = dpaa2_dev->intr_handle;

	PMD_INIT_FUNC_TRACE();

	ret = dpaa2_quiesce_rx_intr_queues(dev);
	if (ret)
		return ret;

	/* reset interrupt callback  */
	if (intr_handle && rte_intr_fd_get(intr_handle) &&
	    dev->data->dev_conf.intr_conf.lsc != 0) {
		/*disable dpni irqs */
		dpaa2_eth_setup_irqs(dev, 0);

		/* disable vfio intr before callback unregister */
		rte_dpaa2_intr_disable(intr_handle, DPNI_IRQ_INDEX);

		/* Unregistering LSC interrupt handler */
		rte_intr_callback_unregister(intr_handle,
					     dpaa2_interrupt_handler,
					     (void *)dev);
	}
	if (priv->tx_conf_type != DPAA2_TX_NO_CONF) {
		ret = dpaa2_dev_tx_conf_drain(dev);
		if (ret)
			return ret;
	}

	dpaa2_dev_set_link_down(dev);

	ret = dpni_disable(dpni, CMD_PRI_LOW, priv->token);
	if (ret) {
		DPAA2_PMD_ERR("Failure (ret %d) in disabling dpni %d dev",
			      ret, priv->hw_id);
		return ret;
	}

	/* clear the recorded link status */
	memset(&link, 0, sizeof(link));
	rte_eth_linkstatus_set(dev, &link);

	for (i = 0; i < dev->data->nb_rx_queues; i++)
		dev->data->rx_queue_state[i] = RTE_ETH_QUEUE_STATE_STOPPED;
	for (i = 0; i < dev->data->nb_tx_queues; i++)
		dev->data->tx_queue_state[i] = RTE_ETH_QUEUE_STATE_STOPPED;

	return 0;
}

static int
dpaa2_dev_close(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	int i, ret, cleanup_ret;
	struct rte_eth_link link;
	dpaa2_eth_eventq_cleanup_t cleanup;

	PMD_INIT_FUNC_TRACE();

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	if (priv->evq_attach_num) {
		cleanup = rte_atomic_load_explicit(&dpaa2_event_cleanup_cb,
			rte_memory_order_acquire);
		if (!cleanup) {
			DPAA2_PMD_ERR("No local event cleanup callback for %s", dev->data->name);
			return -EBUSY;
		}
		ret = cleanup(dev);
		if (ret) {
			DPAA2_PMD_ERR("Failed(%d) to cleanup; retaining queue resources", ret);
			return ret;
		}
	}
	if (priv->evq_attach_num) {
		DPAA2_PMD_ERR("Detach %u Rx event queues before closing %s",
			priv->evq_attach_num, dev->data->name);
		return -EBUSY;
	}
	if (!dpni) {
		DPAA2_PMD_WARN("Already closed or not started");
		return -EINVAL;
	}

	ret = dpaa2_quiesce_rx_intr_queues(dev);
	if (ret)
		return ret;
	if (priv->tx_conf_type != DPAA2_TX_NO_CONF) {
		ret = dpaa2_dev_tx_conf_drain(dev);
		if (ret)
			return ret;
	}
	if (priv->q_base) {
		for (i = 0; i < priv->nb_tx_queues; i++) {
			if (!priv->tx_vq[i])
				continue;
			ret = dpaa2_queue_eqresp_free(priv->tx_vq[i], NULL);
			if (ret) {
				DPAA2_PMD_ERR("Failed(%d) to cleanup EQRESP of TXQ.%d", i, ret);
				return ret;
			}
		}
	}
	cleanup_ret = dpaa2_unregister_rx_intr(dev);
	if (dev->intr_handle && priv->q_base)
		rte_intr_free_epoll_fd(dev->intr_handle);
	ret = dpaa2_release_rx_intr_resources(dev);
	if (!cleanup_ret)
		cleanup_ret = ret;

	dpaa2_tm_deinit(dev);
	dpaa2_flow_clean(dev);
	/* Clean the device first */
	ret = dpni_reset(dpni, CMD_PRI_LOW, priv->token);
	if (ret) {
		DPAA2_PMD_ERR("Failure cleaning dpni device: err=%d", ret);
		return ret;
	}

	if (priv->tx_sg_pool_owned)
		rte_mempool_free(priv->tx_sg_pool);
	priv->tx_sg_pool = NULL;
	priv->tx_sg_pool_owned = false;

	memset(&link, 0, sizeof(link));
	rte_eth_linkstatus_set(dev, &link);

	/* Free private queues memory */
	dpaa2_free_rx_tx_queues(dev);
	/* release the rx-queue interrupt vector and instance allocated at
	 * dev_configure (configure/close pair); the per-queue CDAN and portal
	 * teardown is the worker's job via rte_eth_dev_rx_intr_disable().
	 */
	if (dev->intr_handle) {
		rte_intr_vec_list_free(dev->intr_handle);
		rte_intr_instance_free(dev->intr_handle);
		dev->intr_handle = NULL;
	}
	/* Close the device at underlying layer*/
	ret = dpni_close(dpni, CMD_PRI_LOW, priv->token);
	if (ret)
		DPAA2_PMD_ERR("Failed(%d) to close dpni.%d", ret, priv->hw_id);

	/* Free the allocated memory for ethernet private data and dpni*/
	priv->hw = NULL;
	dev->process_private = NULL;
	rte_free(dpni);

	for (i = 0; i < MAX_TCS; i++)
		rte_free(priv->extract.tc_extract_param[i]);

	rte_free(priv->extract.qos_extract_param);

	rte_free(priv->cnt_idx_dma_mem);
	rte_free(priv->cnt_values_dma_mem);
	priv->cnt_idx_dma_mem = NULL;
	priv->cnt_values_dma_mem = NULL;

	DPAA2_PMD_INFO("%s: netdev deleted", dev->data->name);
	return cleanup_ret;
}

static int
dpaa2_dev_promiscuous_enable(struct rte_eth_dev *dev)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = (struct fsl_mc_io *)dev->process_private;

	PMD_INIT_FUNC_TRACE();

	if (dpni == NULL) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -ENODEV;
	}

	ret = dpni_set_unicast_promisc(dpni, CMD_PRI_LOW, priv->token, true);
	if (ret < 0)
		DPAA2_PMD_ERR("Unable to enable U promisc mode %d", ret);

	ret = dpni_set_multicast_promisc(dpni, CMD_PRI_LOW, priv->token, true);
	if (ret < 0)
		DPAA2_PMD_ERR("Unable to enable M promisc mode %d", ret);

	return ret;
}

static int
dpaa2_dev_promiscuous_disable(
		struct rte_eth_dev *dev)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = (struct fsl_mc_io *)dev->process_private;

	PMD_INIT_FUNC_TRACE();

	if (dpni == NULL) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -ENODEV;
	}

	ret = dpni_set_unicast_promisc(dpni, CMD_PRI_LOW, priv->token, false);
	if (ret < 0)
		DPAA2_PMD_ERR("Unable to disable U promisc mode %d", ret);

	if (dev->data->all_multicast == 0) {
		ret = dpni_set_multicast_promisc(dpni, CMD_PRI_LOW,
						 priv->token, false);
		if (ret < 0)
			DPAA2_PMD_ERR("Unable to disable M promisc mode %d",
				      ret);
	}

	return ret;
}

static int
dpaa2_dev_allmulticast_enable(
		struct rte_eth_dev *dev)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = (struct fsl_mc_io *)dev->process_private;

	PMD_INIT_FUNC_TRACE();

	if (dpni == NULL) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -ENODEV;
	}

	ret = dpni_set_multicast_promisc(dpni, CMD_PRI_LOW, priv->token, true);
	if (ret < 0)
		DPAA2_PMD_ERR("Unable to enable multicast mode %d", ret);

	return ret;
}

static int
dpaa2_dev_allmulticast_disable(struct rte_eth_dev *dev)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;

	PMD_INIT_FUNC_TRACE();

	if (dpni == NULL) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -ENODEV;
	}

	/* must remain on for all promiscuous */
	if (dev->data->promiscuous == 1)
		return 0;

	ret = dpni_set_multicast_promisc(dpni, CMD_PRI_LOW, priv->token, false);
	if (ret < 0)
		DPAA2_PMD_ERR("Unable to disable multicast mode %d", ret);

	return ret;
}

static int
dpaa2_dev_mtu_set(struct rte_eth_dev *dev, uint16_t mtu)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	uint32_t frame_size = mtu + RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN
				+ VLAN_TAG_SIZE;

	PMD_INIT_FUNC_TRACE();

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -EINVAL;
	}

	/* Set the Max Rx frame length as 'mtu' +
	 * Maximum Ethernet header length
	 */
	ret = dpni_set_max_frame_length(dpni, CMD_PRI_LOW, priv->token,
					frame_size - RTE_ETHER_CRC_LEN);
	if (ret) {
		DPAA2_PMD_ERR("Setting the max frame length failed");
		return ret;
	}
	dev->data->mtu = mtu;
	DPAA2_PMD_INFO("MTU configured for the device: %d", mtu);
	return 0;
}

static int
dpaa2_dev_add_mac_addr(struct rte_eth_dev *dev,
	struct rte_ether_addr *addr,
	__rte_unused uint32_t index,
	__rte_unused uint32_t pool)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;

	PMD_INIT_FUNC_TRACE();

	if (dpni == NULL) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -EINVAL;
	}

	ret = dpni_add_mac_addr(dpni, CMD_PRI_LOW, priv->token,
				addr->addr_bytes, 0, 0, 0);
	if (ret)
		DPAA2_PMD_ERR("ERR(%d) Adding the MAC ADDR failed", ret);
	return ret;
}

static void
dpaa2_dev_remove_mac_addr(struct rte_eth_dev *dev,
	uint32_t index)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct rte_eth_dev_data *data = dev->data;
	struct rte_ether_addr *macaddr;

	PMD_INIT_FUNC_TRACE();

	macaddr = &data->mac_addrs[index];

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return;
	}

	ret = dpni_remove_mac_addr(dpni, CMD_PRI_LOW,
				   priv->token, macaddr->addr_bytes);
	if (ret)
		DPAA2_PMD_ERR(
			"error: Removing the MAC ADDR failed: err = %d", ret);
}

static int
dpaa2_dev_set_mac_addr(struct rte_eth_dev *dev,
	struct rte_ether_addr *addr)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;

	PMD_INIT_FUNC_TRACE();

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -EINVAL;
	}

	ret = dpni_set_primary_mac_addr(dpni, CMD_PRI_LOW,
					priv->token, addr->addr_bytes);

	if (ret)
		DPAA2_PMD_ERR("ERR(%d) Setting the MAC ADDR failed", ret);

	return ret;
}

static int
dpaa2_dev_stats_get(struct rte_eth_dev *dev,
	struct rte_eth_stats *stats, struct eth_queue_stats *qstats)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	int32_t retcode;
	uint8_t page0 = 0, page1 = 1, page2 = 2;
	union dpni_statistics value;
	int i;
	struct dpaa2_queue *dpaa2_rxq, *dpaa2_txq;

	memset(&value, 0, sizeof(union dpni_statistics));

	PMD_INIT_FUNC_TRACE();

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -EINVAL;
	}

	if (!stats) {
		DPAA2_PMD_ERR("stats is NULL");
		return -EINVAL;
	}

	/*Get Counters from page_0*/
	retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
				      page0, 0, &value);
	if (retcode)
		goto err;

	stats->ipackets = value.page_0.ingress_all_frames;
	stats->ibytes = value.page_0.ingress_all_bytes;

	/*Get Counters from page_1*/
	retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
				      page1, 0, &value);
	if (retcode)
		goto err;

	stats->opackets = value.page_1.egress_all_frames;
	stats->obytes = value.page_1.egress_all_bytes;

	/*Get Counters from page_2*/
	retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
				      page2, 0, &value);
	if (retcode)
		goto err;

	/* Ingress drop frame count due to configured rules */
	stats->ierrors = value.page_2.ingress_filtered_frames;
	/* Ingress drop frame count due to error */
	stats->ierrors += value.page_2.ingress_discarded_frames;

	stats->oerrors = value.page_2.egress_discarded_frames;
	stats->imissed = value.page_2.ingress_nobuffer_discards;

	/* Fill in per queue stats. Byte counting is not implemented. */
	if (qstats != NULL) {
		for (i = 0; i < dev->data->nb_rx_queues; ++i) {
			dpaa2_rxq = priv->rx_vq[i];
			if (dpaa2_rxq)
				qstats[i].q_ipackets = dpaa2_rxq->rx_pkts;
		}
		for (i = 0; i < dev->data->nb_tx_queues; ++i) {
			dpaa2_txq = priv->tx_vq[i];
			if (dpaa2_txq)
				qstats[i].q_opackets = dpaa2_txq->tx_pkts;
		}
	}

	return 0;

err:
	DPAA2_PMD_ERR("Operation not completed:Error Code = %d", retcode);
	return retcode;
};

void
dpaa2_dev_mac_setup_stats(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	uint32_t *cnt_idx;
	int i;

	priv->cnt_idx_dma_mem = rte_malloc(NULL, DPAA2_MAC_STATS_INDEX_DMA_SIZE,
					   RTE_CACHE_LINE_SIZE);
	if (!priv->cnt_idx_dma_mem) {
		DPAA2_PMD_ERR("Failure to allocate memory for mac index");
		goto out;
	}

	priv->cnt_values_dma_mem = rte_malloc(NULL, DPAA2_MAC_STATS_VALUE_DMA_SIZE,
					      RTE_CACHE_LINE_SIZE);
	if (!priv->cnt_values_dma_mem) {
		DPAA2_PMD_ERR("Failure to allocate memory for mac values");
		goto err_alloc_values;
	}

	cnt_idx = priv->cnt_idx_dma_mem;
	for (i = 0; i < DPAA2_MAC_NUM_STATS; i++)
		*cnt_idx++ = rte_cpu_to_le_32((uint32_t)i);

	priv->cnt_idx_iova = rte_mem_virt2iova(priv->cnt_idx_dma_mem);
	if (priv->cnt_idx_iova == RTE_BAD_IOVA) {
		DPAA2_PMD_ERR("%s: No IOMMU map for count index dma mem(%p)",
			__func__, priv->cnt_idx_dma_mem);
		goto err_dma_map;
	}

	priv->cnt_values_iova = rte_mem_virt2iova(priv->cnt_values_dma_mem);
	if (priv->cnt_values_iova == RTE_BAD_IOVA) {
		DPAA2_PMD_ERR("%s: No IOMMU map for count values dma mem(%p)",
			__func__, priv->cnt_values_dma_mem);
		goto err_dma_map;
	}

	return;

err_dma_map:
	rte_free(priv->cnt_values_dma_mem);
err_alloc_values:
	rte_free(priv->cnt_idx_dma_mem);
out:
	priv->cnt_idx_dma_mem = NULL;
	priv->cnt_values_dma_mem = NULL;
}

/*
 * dpaa2_dev_xstats_get(): Get counters of dpni and dpmac.
 * MAC (mac_*) counters are supported on MC version > 10.39.0
 * TC_x_policer_* counters are supported only when Policer is enable.
 */
static int
dpaa2_dev_xstats_get(struct rte_eth_dev *dev,
	struct rte_eth_xstat *xstats, unsigned int n)
{
	struct fsl_mc_io *dpni = (struct fsl_mc_io *)dev->process_private;
	unsigned int i = 0, num = RTE_DIM(dpaa2_xstats_strings);
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	union dpni_statistics value[13] = {};
	struct dpni_rx_tc_policing_cfg cfg;
	uint8_t page_id, stats_id;
	uint64_t *cnt_values;
	int32_t retcode;
	int16_t tc;

	if (n < num)
		return num;

	if (!xstats)
		return 0;

	/* Get Counters from page_0*/
	retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
				      0, 0, &value[0]);
	if (retcode)
		goto err;

	/* Get Counters from page_1*/
	retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
				      1, 0, &value[1]);
	if (retcode)
		goto err;

	/* Get Counters from page_2*/
	retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
				      2, 0, &value[2]);
	if (retcode)
		goto err;

	/* Get Counters from page_4, as in dpaa2_xstats_get_by_id(). */
	retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
				      4, 0, &value[4]);
	if (retcode)
		goto err;

	for (tc = 0; tc < priv->num_rx_tc; tc++) {
		retcode = dpni_get_rx_tc_policing(dpni, CMD_PRI_LOW,
						  priv->token, tc,
						  &cfg);
		if (retcode) {
			DPAA2_PMD_ERR("Error to get the policer rule: %d", retcode);
			goto err;
		}

		/* get policer stats if policer is enabled */
		if (cfg.mode != 0) {
			/* Get Counters from page_5*/
			retcode = dpni_get_statistics(dpni, CMD_PRI_LOW,
						      priv->token, 5, tc,
						      &value[(tc + 5)]);
			if (retcode)
				goto err;
		}
	}

	while (i < (num - DPAA2_MAC_NUM_STATS)) {
		xstats[i].id = i;
		page_id = dpaa2_xstats_strings[i].page_id;
		stats_id = dpaa2_xstats_strings[i].stats_id;
		xstats[i].value = value[page_id].raw.counter[stats_id];
		i++;
	}

	if (priv->cnt_idx_dma_mem &&
	    !dpni_get_mac_statistics(dpni, CMD_PRI_LOW, priv->token,
				    priv->cnt_idx_iova,
				    priv->cnt_values_iova,
				    DPAA2_MAC_NUM_STATS)) {
		cnt_values = priv->cnt_values_dma_mem;
		while (i >= (num - DPAA2_MAC_NUM_STATS) && i < num) {
			xstats[i].id = i;
			xstats[i].value = rte_le_to_cpu_64(*cnt_values++);
			i++;
		}
		return i;
	}

	while (i >= (num - DPAA2_MAC_NUM_STATS) && i < num) {
		xstats[i].id = i;
		xstats[i].value = 0;
		i++;
	}

	return i;
err:
	DPAA2_PMD_ERR("Error in obtaining extended stats (%d)", retcode);
	return retcode;
}

static int
dpaa2_xstats_get_names(__rte_unused struct rte_eth_dev *dev,
	struct rte_eth_xstat_name *xstats_names,
	unsigned int limit)
{
	unsigned int i, stat_cnt = RTE_DIM(dpaa2_xstats_strings);

	if (limit < stat_cnt)
		return stat_cnt;

	if (xstats_names != NULL)
		for (i = 0; i < stat_cnt; i++)
			strlcpy(xstats_names[i].name,
				dpaa2_xstats_strings[i].name,
				sizeof(xstats_names[i].name));

	return stat_cnt;
}

static int
dpaa2_xstats_get_by_id(struct rte_eth_dev *dev, const uint64_t *ids,
	uint64_t *values, unsigned int n)
{
	unsigned int i, stat_cnt = RTE_DIM(dpaa2_xstats_strings);
	uint64_t values_copy[stat_cnt];
	uint8_t page_id, stats_id;

	if (!ids) {
		struct dpaa2_dev_priv *priv = dev->data->dev_private;
		struct fsl_mc_io *dpni = dev->process_private;
		int32_t retcode;
		union dpni_statistics value[5] = {};

		if (n < stat_cnt)
			return stat_cnt;

		if (!values)
			return 0;

		/* Get Counters from page_0*/
		retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
					      0, 0, &value[0]);
		if (retcode)
			return 0;

		/* Get Counters from page_1*/
		retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
					      1, 0, &value[1]);
		if (retcode)
			return 0;

		/* Get Counters from page_2*/
		retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
					      2, 0, &value[2]);
		if (retcode)
			return 0;

		/* Get Counters from page_4*/
		retcode = dpni_get_statistics(dpni, CMD_PRI_LOW, priv->token,
					      4, 0, &value[4]);
		if (retcode)
			return 0;

		for (i = 0; i < stat_cnt; i++) {
			page_id = dpaa2_xstats_strings[i].page_id;
			stats_id = dpaa2_xstats_strings[i].stats_id;
			values[i] = value[page_id].raw.counter[stats_id];
		}
		return stat_cnt;
	}

	dpaa2_xstats_get_by_id(dev, NULL, values_copy, stat_cnt);

	for (i = 0; i < n; i++) {
		if (ids[i] >= stat_cnt) {
			DPAA2_PMD_ERR("xstats id value isn't valid");
			return -EINVAL;
		}
		values[i] = values_copy[ids[i]];
	}
	return n;
}

static int
dpaa2_xstats_get_names_by_id(struct rte_eth_dev *dev,
	const uint64_t *ids,
	struct rte_eth_xstat_name *xstats_names,
	unsigned int limit)
{
	unsigned int i, stat_cnt = RTE_DIM(dpaa2_xstats_strings);
	struct rte_eth_xstat_name xstats_names_copy[stat_cnt];

	if (!ids)
		return dpaa2_xstats_get_names(dev, xstats_names, limit);

	dpaa2_xstats_get_names(dev, xstats_names_copy, limit);

	for (i = 0; i < limit; i++) {
		if (ids[i] >= stat_cnt) {
			DPAA2_PMD_ERR("xstats id value isn't valid");
			return -1;
		}
		strcpy(xstats_names[i].name, xstats_names_copy[ids[i]].name);
	}
	return limit;
}

static int
dpaa2_dev_stats_reset(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	int retcode;
	int i;
	struct dpaa2_queue *dpaa2_q;

	PMD_INIT_FUNC_TRACE();

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return -EINVAL;
	}

	retcode =  dpni_reset_statistics(dpni, CMD_PRI_LOW, priv->token);
	if (retcode)
		goto error;

	/* Reset the per queue stats in dpaa2_queue structure */
	for (i = 0; i < priv->nb_rx_queues; i++) {
		dpaa2_q = priv->rx_vq[i];
		if (dpaa2_q)
			dpaa2_q->rx_pkts = 0;
	}

	for (i = 0; i < priv->nb_tx_queues; i++) {
		dpaa2_q = priv->tx_vq[i];
		if (dpaa2_q)
			dpaa2_q->tx_pkts = 0;
	}

	return 0;

error:
	DPAA2_PMD_ERR("Operation not completed:Error Code = %d", retcode);
	return retcode;
};

/* return 0 means link status changed, -1 means not changed */
static int
dpaa2_dev_link_update(struct rte_eth_dev *dev,
		      int wait_to_complete)
{
	int ret;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct rte_eth_link link;
	struct dpni_link_state state = {0};
	uint8_t count;

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return 0;
	}

	for (count = 0; count <= MAX_REPEAT_TIME; count++) {
		ret = dpni_get_link_state(dpni, CMD_PRI_LOW, priv->token,
					  &state);
		if (ret < 0) {
			DPAA2_PMD_DEBUG("error: dpni_get_link_state %d", ret);
			return ret;
		}
		if (state.up == RTE_ETH_LINK_DOWN &&
		    wait_to_complete)
			rte_delay_ms(CHECK_INTERVAL);
		else
			break;
	}

	memset(&link, 0, sizeof(struct rte_eth_link));
	link.link_status = state.up;
	link.link_speed = state.rate;

	if (state.options & DPNI_LINK_OPT_HALF_DUPLEX)
		link.link_duplex = RTE_ETH_LINK_HALF_DUPLEX;
	else
		link.link_duplex = RTE_ETH_LINK_FULL_DUPLEX;

	ret = rte_eth_linkstatus_set(dev, &link);
	if (ret < 0) {
		DPAA2_PMD_DEBUG("No change in status");
	} else {
		DPAA2_PMD_INFO("Port %d Link is %s",
			priv->port_id, link.link_status ? "Up" : "Down");
	}

	return ret;
}

/**
 * Toggle the DPNI to enable, if not already enabled.
 * This is not strictly PHY up/down - it is more of logical toggling.
 */
static int
dpaa2_dev_set_link_up(struct rte_eth_dev *dev)
{
	int ret = -EINVAL;
	struct dpaa2_dev_priv *priv;
	struct fsl_mc_io *dpni;
	int en = 0;
	struct dpni_link_state state = {0};

	priv = dev->data->dev_private;
	dpni = dev->process_private;

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return ret;
	}

	/* Check if DPNI is currently enabled */
	ret = dpni_is_enabled(dpni, CMD_PRI_LOW, priv->token, &en);
	if (ret) {
		/* Unable to obtain dpni status; Not continuing */
		DPAA2_PMD_ERR("Interface Link UP failed (%d)", ret);
		return ret;
	}

	/* Enable link if not already enabled */
	if (!en) {
		ret = dpaa2_dev_rx_cg_taildrop_sync(dev);
		if (ret)
			return ret;
		ret = dpni_enable(dpni, CMD_PRI_LOW, priv->token);
		if (ret) {
			DPAA2_PMD_ERR("Interface Link UP failed (%d)", ret);
			return ret;
		}
	}
	priv->tm_mapping_frozen = true;
	ret = dpni_get_link_state(dpni, CMD_PRI_LOW, priv->token, &state);
	if (ret < 0) {
		DPAA2_PMD_DEBUG("Unable to get link state (%d)", ret);
		return ret;
	}

	/* changing tx burst function to start enqueues */
	dev->tx_pkt_burst = dpaa2_dev_tx;
	dev->data->dev_link.link_status = state.up;
	dev->data->dev_link.link_speed = state.rate;

	if (state.options & DPNI_LINK_OPT_HALF_DUPLEX)
		dev->data->dev_link.link_duplex = RTE_ETH_LINK_HALF_DUPLEX;
	else
		dev->data->dev_link.link_duplex = RTE_ETH_LINK_FULL_DUPLEX;

	if (state.up)
		DPAA2_PMD_DEBUG("Port %d Link is Up", priv->port_id);
	else
		DPAA2_PMD_DEBUG("Port %d Link is Down", priv->port_id);
	return ret;
}

/**
 * Toggle the DPNI to disable, if not already disabled.
 * This is not strictly PHY up/down - it is more of logical toggling.
 */
static int
dpaa2_dev_set_link_down(struct rte_eth_dev *dev)
{
	int ret = -EINVAL;
	struct fsl_mc_io *dpni;

	PMD_INIT_FUNC_TRACE();

	dpni = dev->process_private;

	if (!dpni) {
		DPAA2_PMD_ERR("Device has not yet been configured");
		return ret;
	}

	/*changing  tx burst function to avoid any more enqueues */
	dev->tx_pkt_burst = rte_eth_pkt_burst_dummy;

	ret = dpaa2_dev_disable(dev);
	if (ret)
		return ret;
	DPAA2_PMD_INFO("Port %d Link DOWN successful", dev->data->port_id);

	dev->data->dev_link.link_status = 0;

	return ret;
}

static int
dpaa2_flow_ctrl_get(struct rte_eth_dev *dev, struct rte_eth_fc_conf *fc_conf)
{
	int ret = -EINVAL;
	struct dpaa2_dev_priv *priv;
	struct fsl_mc_io *dpni;
	struct dpni_link_cfg cfg = {0};

	PMD_INIT_FUNC_TRACE();

	priv = dev->data->dev_private;
	dpni = dev->process_private;

	if (!dpni || !fc_conf) {
		DPAA2_PMD_ERR("device not configured");
		return ret;
	}

	ret = dpni_get_link_cfg(dpni, CMD_PRI_LOW, priv->token, &cfg);
	if (ret) {
		DPAA2_PMD_ERR("error: dpni_get_link_cfg %d", ret);
		return ret;
	}

	memset(fc_conf, 0, sizeof(struct rte_eth_fc_conf));
	if (cfg.options & DPNI_LINK_OPT_PAUSE) {
		/* DPNI_LINK_OPT_PAUSE set
		 *  if ASYM_PAUSE not set,
		 *	RX Side flow control (handle received Pause frame)
		 *	TX side flow control (send Pause frame)
		 *  if ASYM_PAUSE set,
		 *	RX Side flow control (handle received Pause frame)
		 *	No TX side flow control (send Pause frame disabled)
		 */
		if (!(cfg.options & DPNI_LINK_OPT_ASYM_PAUSE))
			fc_conf->mode = RTE_ETH_FC_FULL;
		else
			fc_conf->mode = RTE_ETH_FC_RX_PAUSE;
	} else {
		/* DPNI_LINK_OPT_PAUSE not set
		 *  if ASYM_PAUSE set,
		 *	TX side flow control (send Pause frame)
		 *	No RX side flow control (No action on pause frame rx)
		 *  if ASYM_PAUSE not set,
		 *	Flow control disabled
		 */
		if (cfg.options & DPNI_LINK_OPT_ASYM_PAUSE)
			fc_conf->mode = RTE_ETH_FC_TX_PAUSE;
		else
			fc_conf->mode = RTE_ETH_FC_NONE;
	}

	return ret;
}

static int
dpaa2_flow_ctrl_set(struct rte_eth_dev *dev, struct rte_eth_fc_conf *fc_conf)
{
	int ret = -EINVAL;
	struct dpaa2_dev_priv *priv;
	struct fsl_mc_io *dpni;
	struct dpni_link_cfg cfg = {0};

	PMD_INIT_FUNC_TRACE();

	priv = dev->data->dev_private;
	dpni = dev->process_private;

	if (!dpni) {
		DPAA2_PMD_ERR("dpni is NULL");
		return ret;
	}

	/* It is necessary to obtain the current cfg before setting fc_conf
	 * as MC would return error in case rate, autoneg or duplex values are
	 * different.
	 */
	ret = dpni_get_link_cfg(dpni, CMD_PRI_LOW, priv->token, &cfg);
	if (ret) {
		DPAA2_PMD_ERR("Unable to get link cfg (err=%d)", ret);
		return ret;
	}

	/* Disable link before setting configuration */
	dpaa2_dev_set_link_down(dev);

	/* update cfg with fc_conf */
	switch (fc_conf->mode) {
	case RTE_ETH_FC_FULL:
		/* Full flow control;
		 * OPT_PAUSE set, ASYM_PAUSE not set
		 */
		cfg.options |= DPNI_LINK_OPT_PAUSE;
		cfg.options &= ~DPNI_LINK_OPT_ASYM_PAUSE;
		break;
	case RTE_ETH_FC_TX_PAUSE:
		/* Enable RX flow control
		 * OPT_PAUSE not set;
		 * ASYM_PAUSE set;
		 */
		cfg.options |= DPNI_LINK_OPT_ASYM_PAUSE;
		cfg.options &= ~DPNI_LINK_OPT_PAUSE;
		break;
	case RTE_ETH_FC_RX_PAUSE:
		/* Enable TX Flow control
		 * OPT_PAUSE set
		 * ASYM_PAUSE set
		 */
		cfg.options |= DPNI_LINK_OPT_PAUSE;
		cfg.options |= DPNI_LINK_OPT_ASYM_PAUSE;
		break;
	case RTE_ETH_FC_NONE:
		/* Disable Flow control
		 * OPT_PAUSE not set
		 * ASYM_PAUSE not set
		 */
		cfg.options &= ~DPNI_LINK_OPT_PAUSE;
		cfg.options &= ~DPNI_LINK_OPT_ASYM_PAUSE;
		break;
	default:
		DPAA2_PMD_ERR("Incorrect Flow control flag (%d)",
			      fc_conf->mode);
		return -EINVAL;
	}

	ret = dpni_set_link_cfg(dpni, CMD_PRI_LOW, priv->token, &cfg);
	if (ret)
		DPAA2_PMD_ERR("Unable to set Link configuration (err=%d)",
			      ret);

	/* Enable link */
	dpaa2_dev_set_link_up(dev);

	return ret;
}

static int
dpaa2_dev_rss_hash_update(struct rte_eth_dev *dev,
			  struct rte_eth_rss_conf *rss_conf)
{
	struct rte_eth_dev_data *data = dev->data;
	struct dpaa2_dev_priv *priv = data->dev_private;
	struct rte_eth_conf *eth_conf = &data->dev_conf;
	int ret, tc_index;

	PMD_INIT_FUNC_TRACE();

	if (rss_conf->rss_hf) {
		for (tc_index = 0; tc_index < priv->num_rx_tc; tc_index++) {
			ret = dpaa2_setup_flow_dist(dev, rss_conf->rss_hf,
				tc_index);
			if (ret) {
				DPAA2_PMD_ERR("Unable to set flow dist on tc%d",
					tc_index);
				return ret;
			}
		}
	} else {
		for (tc_index = 0; tc_index < priv->num_rx_tc; tc_index++) {
			ret = dpaa2_remove_flow_dist(dev, tc_index);
			if (ret) {
				DPAA2_PMD_ERR(
					"Unable to remove flow dist on tc%d",
					tc_index);
				return ret;
			}
		}
	}
	eth_conf->rx_adv_conf.rss_conf.rss_hf = rss_conf->rss_hf;
	return 0;
}

static int
dpaa2_dev_rss_hash_conf_get(struct rte_eth_dev *dev,
			    struct rte_eth_rss_conf *rss_conf)
{
	struct rte_eth_dev_data *data = dev->data;
	struct rte_eth_conf *eth_conf = &data->dev_conf;

	/* dpaa2 does not support rss_key, so length should be 0*/
	rss_conf->rss_key_len = 0;
	rss_conf->rss_hf = eth_conf->rx_adv_conf.rss_conf.rss_hf;
	return 0;
}

/* Emulation of the standard DPDK RETA API on top of DPAA2's
 * dpni_set_rx_hash_dist MC command.
 *
 * DPAA2 hardware dispatches incoming frames using 'queue_id = hash % dist_size'
 * (no software-visible indirection table). To expose the standard
 * rte_eth_dev_rss_reta_update() interface, we accept ONLY uniform patterns of
 * the form 'reta[i] = i % N' where N is in the HW-allowed dist_size list. Any
 * other pattern (weighted RSS, non-contiguous queue IDs, gaps) is rejected
 * with -ENOTSUP. This is enough to support dynamic RSS scale-up/down across
 * a contiguous queue subset, which is the main use case for adaptive
 * dataplane CPU usage.
 *
 * Applies the new dist_size on every configured RX TC, mirroring the
 * behavior of dpaa2_dev_rss_hash_update().
 */
static int
dpaa2_dev_rss_reta_update(struct rte_eth_dev *dev,
			  struct rte_eth_rss_reta_entry64 *reta_conf,
			  uint16_t reta_size)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct rte_eth_conf *eth_conf = &dev->data->dev_conf;
	uint16_t i, max_q = 0, n;
	int tc_index, ret;
	bool any_set = false;

	PMD_INIT_FUNC_TRACE();

	if (reta_size != DPAA2_RETA_SIZE) {
		DPAA2_PMD_ERR("Invalid reta_size %u (expected %u)",
			      reta_size, DPAA2_RETA_SIZE);
		return -EINVAL;
	}

	/* dpaa2 cannot merge a partial RETA into the live table, so only a
	 * full update (every entry of every group) is accepted.
	 */
	for (i = 0; i < reta_size / RTE_ETH_RETA_GROUP_SIZE; i++) {
		if (reta_conf[i].mask != UINT64_MAX) {
			DPAA2_PMD_ERR("partial RETA update not supported; set all %u entries",
				      DPAA2_RETA_SIZE);
			return -ENOTSUP;
		}
	}

	/* First pass: validate queue IDs, find max, and require at least
	 * one slot to be selected via the per-group mask.
	 */
	for (i = 0; i < reta_size; i++) {
		uint16_t grp = i / RTE_ETH_RETA_GROUP_SIZE;
		uint16_t pos = i % RTE_ETH_RETA_GROUP_SIZE;
		uint16_t q;

		if (!(reta_conf[grp].mask & (1ULL << pos)))
			continue;
		any_set = true;

		q = reta_conf[grp].reta[pos];
		if (q >= dev->data->nb_rx_queues) {
			DPAA2_PMD_ERR("reta[%u] = %u out of range (max %u)",
				i, q, dev->data->nb_rx_queues - 1);
			return -EINVAL;
		}
		if (q > max_q)
			max_q = q;
	}

	if (!any_set) {
		DPAA2_PMD_WARN("reta_update called with empty mask, no-op");
		return 0;
	}

	n = max_q + 1;

	/* Second pass: enforce the uniform pattern reta[i] = i % n on every
	 * slot the user has selected. dpaa2 HW cannot honor any other layout.
	 */
	for (i = 0; i < reta_size; i++) {
		uint16_t grp = i / RTE_ETH_RETA_GROUP_SIZE;
		uint16_t pos = i % RTE_ETH_RETA_GROUP_SIZE;
		uint16_t expected = i % n;
		uint16_t q;

		if (!(reta_conf[grp].mask & (1ULL << pos)))
			continue;

		q = reta_conf[grp].reta[pos];
		if (q != expected) {
			DPAA2_PMD_ERR("Non-uniform RETA pattern at slot %u "
				"(got queue %u, expected %u). dpaa2 HW "
				"only supports queue_id = hash mod N with "
				"contiguous queues 0..N-1.",
				i, q, expected);
			return -ENOTSUP;
		}
	}

	if (!dpaa2_dist_size_is_supported(n)) {
		DPAA2_PMD_ERR("dist_size %u not supported by HW. Allowed: "
			"1,2,3,4,6,7,8,12,14,16,24,28,32,48,56,64,...",
			n);
		return -ENOTSUP;
	}

	/* Apply on every configured RX TC, matching rss_hash_update behavior. */
	for (tc_index = 0; tc_index < priv->num_rx_tc; tc_index++) {
		ret = dpaa2_setup_flow_dist_size(dev,
				eth_conf->rx_adv_conf.rss_conf.rss_hf,
				tc_index, n);
		if (ret) {
			DPAA2_PMD_ERR("Failed to apply dist_size=%u on tc%d (err=%d)",
				n, tc_index, ret);
			return ret;
		}
	}

	DPAA2_PMD_DEBUG("RETA updated: dist_size now %u on %u TC(s)",
			n, priv->num_rx_tc);
	return 0;
}

/* Synthesizes a RETA snapshot from the currently-active dist_size on TC 0.
 * Since DPAA2 always uses uniform 'hash mod N' distribution, the returned
 * RETA is reta[i] = i % dist_size_cur[0].
 */
static int
dpaa2_dev_rss_reta_query(struct rte_eth_dev *dev,
			 struct rte_eth_rss_reta_entry64 *reta_conf,
			 uint16_t reta_size)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	uint16_t i, n;

	PMD_INIT_FUNC_TRACE();

	if (reta_size != DPAA2_RETA_SIZE) {
		DPAA2_PMD_ERR("Invalid reta_size %u (expected %u)",
			      reta_size, DPAA2_RETA_SIZE);
		return -EINVAL;
	}

	/* Use the cached dist_size on TC 0 (representative). Fall back to the
	 * default (nb_rx_queues clamped to dist_queues) when never programmed.
	 */
	n = priv->dist_size_cur[0];
	if (n == 0) {
		n = priv->dist_queues;
		if (n > dev->data->nb_rx_queues)
			n = dev->data->nb_rx_queues;
	}
	if (n == 0)
		return -EINVAL;

	for (i = 0; i < reta_size; i++) {
		uint16_t grp = i / RTE_ETH_RETA_GROUP_SIZE;
		uint16_t pos = i % RTE_ETH_RETA_GROUP_SIZE;

		if (reta_conf[grp].mask & (1ULL << pos))
			reta_conf[grp].reta[pos] = i % n;
	}

	return 0;
}

static int
dpaa2_eth_eventq_attach_common(const struct rte_eth_dev *dev,
	int rxq_id, struct dpaa2_dpcon_dev *dpcon,
	const struct rte_event_eth_rx_adapter_queue_conf *queue_conf,
	const void *event_owner, bool standalone)
{
	struct dpaa2_dev_priv *eth_priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct dpaa2_queue *dpaa2_ethq;
	struct dpaa2_event_ctx saved_ctx, *ctx;
	dpaa2_eventq_cb *cb;
	uint8_t flow_id;
	struct dpni_queue cfg;
	struct opr_cfg ocfg;
	uint8_t options, priority;
	enum dpaa2_queue_order_type order_type;
	bool hold_active, enable_orp;
	int ret, opr_ret;

	if ((!event_owner && !standalone) || !eth_priv || rxq_id < 0 ||
		rxq_id >= eth_priv->nb_rx_queues ||
		!eth_priv->rx_vq[rxq_id] || !dev->data->rx_queues ||
		!dev->data->rx_queues[rxq_id]) {
		DPAA2_PMD_ERR("Invalid Rx event queue %d or owner", rxq_id);
		return -EINVAL;
	}
	dpaa2_ethq = eth_priv->rx_vq[rxq_id];
	ctx = &dpaa2_ethq->event_ctx;
	flow_id = dpaa2_ethq->flow_id;
	if (ctx->attached || dpaa2_ethq->napi.dpcon ||
		eth_priv->rx_release_pending[rxq_id]) {
		DPAA2_PMD_ERR("Rx queue %d already has a destination or pending release", rxq_id);
		return -EBUSY;
	}
	if (!dpni || !dpcon || !queue_conf) {
		DPAA2_PMD_ERR("Rx event attach has no local MC portal or destination");
		return -ESTALE;
	}
	if (!eth_priv->rx_queue_cfg_valid[rxq_id]) {
		DPAA2_PMD_ERR("%s: rxq %d not configured", dev->data->name, rxq_id);
		return -EINVAL;
	}
	cfg = eth_priv->rx_queue_cfg[rxq_id];
	if (cfg.destination.type != DPNI_DEST_NONE) {
		DPAA2_PMD_ERR("Rx queue %d already has a destination", rxq_id);
		return -EBUSY;
	}
	ret = dpaa2_eventq_attach_plan(queue_conf->ev.sched_type, !eth_priv->en_loose_ordered,
		&hold_active, &enable_orp, &order_type);
	if (ret) {
		DPAA2_PMD_ERR("Rx queue %d: unsupported scheduling type %u",
			rxq_id, queue_conf->ev.sched_type);
		return ret;
	}
	if (queue_conf->ev.sched_type == RTE_SCHED_TYPE_PARALLEL)
		cb = dpaa2_dev_process_parallel_event;
	else if (queue_conf->ev.sched_type == RTE_SCHED_TYPE_ATOMIC)
		cb = dpaa2_dev_process_atomic_event;
	else
		cb = dpaa2_dev_process_ordered_event;

	priority = dpaa2_event_priority(queue_conf->ev.priority, dpcon->num_priorities, false);

	options = DPNI_QUEUE_OPT_DEST;
	cfg.destination.type = DPNI_DEST_DPCON;
	cfg.destination.id = dpcon->dpcon_id;
	cfg.destination.priority = priority;

	if (cfg.destination.hold_active != hold_active)
		options |= DPNI_QUEUE_OPT_HOLD_ACTIVE;
	cfg.destination.hold_active = hold_active;

	if (enable_orp) {
		dpaa2_orp_config_helper(&ocfg, order_type == DPAA2_QUEUE_STRICT_ORP_ORDER,
			eth_priv->svr_family);
		ret = dpni_set_opr(dpni, CMD_PRI_LOW, eth_priv->token,
				dpaa2_ethq->tc_index, flow_id, OPR_OPT_CREATE, &ocfg, 0);
		if (ret) {
			DPAA2_PMD_ERR("Error setting opr: ret: %d", ret);
			return ret;
		}
	}

	options |= DPNI_QUEUE_OPT_USER_CTX;
	cfg.user_context = (uint64_t)ctx;

	/* The MC command can expose this context before it returns. */
	saved_ctx = *ctx;
	ctx->cb = cb;
	memcpy(&ctx->ev, &queue_conf->ev, sizeof(ctx->ev));
	ret = dpni_set_queue(dpni, CMD_PRI_LOW, eth_priv->token, DPNI_QUEUE_RX,
			     dpaa2_ethq->tc_index, flow_id, options, &cfg);
	if (ret) {
		*ctx = saved_ctx;
		if (enable_orp) {
			memset(&ocfg, 0, sizeof(ocfg));
			opr_ret = dpni_set_opr(dpni, CMD_PRI_LOW, eth_priv->token,
				dpaa2_ethq->tc_index, flow_id, OPR_OPT_RETIRE, &ocfg, 0);
			if (opr_ret)
				DPAA2_PMD_WARN("Error retiring opr after queue config failure: %d",
					opr_ret);
		}
		DPAA2_PMD_ERR("Error in dpni_set_queue: ret: %d", ret);
		return ret;
	}

	eth_priv->rx_queue_cfg[rxq_id] = cfg;
	ctx->order_type = order_type;
	ctx->event_owner = event_owner;
	ctx->attached = true;
	eth_priv->evq_attach_num++;

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_eth_eventq_attach)
int
dpaa2_eth_eventq_attach(const struct rte_eth_dev *dev, int rxq_id,
	struct dpaa2_dpcon_dev *dpcon,
	const struct rte_event_eth_rx_adapter_queue_conf *queue_conf,
	const void *event_owner)
{
	return dpaa2_eth_eventq_attach_common(dev, rxq_id, dpcon, queue_conf,
		event_owner, false);
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_eth_scheduler_attach)
int
dpaa2_eth_scheduler_attach(const struct rte_eth_dev *dev, int rx_queue_id,
	struct dpaa2_dpcon_dev *dpcon,
	const struct rte_event_eth_rx_adapter_queue_conf *queue_conf)
{
	return dpaa2_eth_eventq_attach_common(dev, rx_queue_id, dpcon, queue_conf, NULL, true);
}

static int
dpaa2_eth_eventq_detach_common(const struct rte_eth_dev *dev,
	int rxq_id, const void *event_owner,
	struct dpaa2_event_ctx **event_ctx, bool standalone)
{
	struct dpaa2_dev_priv *eth_priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct dpaa2_queue *dpaa2_ethq;
	struct dpaa2_event_ctx *ctx;
	uint8_t flow_id;
	struct dpni_queue cfg;
	struct opr_cfg ocfg;
	uint8_t options;
	bool clear_hold_active, retire_opr;
	int ret;

	if (event_ctx)
		*event_ctx = NULL;
	if ((!event_owner && !standalone) || !eth_priv || rxq_id < 0 ||
		rxq_id >= eth_priv->nb_rx_queues ||
		!eth_priv->rx_vq[rxq_id]) {
		DPAA2_PMD_ERR("Invalid Rx event queue %d or owner", rxq_id);
		return -EINVAL;
	}
	dpaa2_ethq = eth_priv->rx_vq[rxq_id];
	ctx = &dpaa2_ethq->event_ctx;
	if (!ctx->attached || ctx->event_owner != event_owner)
		return 0;
	if (dev->data->dev_started) {
		DPAA2_PMD_ERR("Stop Ethernet port before detaching Rx queue %d", rxq_id);
		return -EBUSY;
	}
	if (!dpni || !eth_priv->evq_attach_num) {
		DPAA2_PMD_ERR("Rx event detach has stale MC state or binding accounting");
		return -ESTALE;
	}
	if (!eth_priv->rx_queue_cfg_valid[rxq_id]) {
		DPAA2_PMD_ERR("Attached Rx queue has no cached configuration");
		return -EINVAL;
	}
	flow_id = dpaa2_ethq->flow_id;
	cfg = eth_priv->rx_queue_cfg[rxq_id];
	dpaa2_eventq_detach_plan(ctx->order_type, cfg.destination.hold_active,
		&clear_hold_active, &retire_opr);
	if (retire_opr) {
		memset(&ocfg, 0, sizeof(ocfg));
		ret = dpni_set_opr(dpni, CMD_PRI_LOW, eth_priv->token,
			dpaa2_ethq->tc_index, flow_id, OPR_OPT_RETIRE, &ocfg, 0);
		if (ret) {
			DPAA2_PMD_ERR("Error retiring opr: ret: %d", ret);
			return ret;
		}
	}
	options = DPNI_QUEUE_OPT_DEST | DPNI_QUEUE_OPT_USER_CTX;
	cfg.destination.type = DPNI_DEST_NONE;
	cfg.destination.id = 0;
	cfg.destination.priority = 0;
	if (clear_hold_active) {
		options |= DPNI_QUEUE_OPT_HOLD_ACTIVE;
		cfg.destination.hold_active = false;
	}
	cfg.user_context = (uint64_t)dpaa2_ethq;

	ret = dpni_set_queue(dpni, CMD_PRI_LOW, eth_priv->token, DPNI_QUEUE_RX,
			dpaa2_ethq->tc_index, flow_id, options, &cfg);
	if (ret) {
		if (standalone) {
			DPAA2_PMD_ERR("Failed(%d) to reset scheduler rxq.%d; retaining binding",
				ret, rxq_id);
			return ret;
		}
		DPAA2_PMD_WARN("Failed(%d) to reset rxq.%d; software detach only",
			ret, rxq_id);
	} else {
		eth_priv->rx_queue_cfg[rxq_id] = cfg;
		ctx->cb = NULL;
	}
	ctx->order_type = DPAA2_QUEUE_NONE_ORDER;
	ctx->attached = false;
	ctx->event_owner = NULL;
	eth_priv->evq_attach_num--;
	if (event_ctx)
		*event_ctx = ctx;

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_eth_eventq_detach)
int
dpaa2_eth_eventq_detach(const struct rte_eth_dev *dev, int rxq_id,
	const void *event_owner, struct dpaa2_event_ctx **event_ctx)
{
	return dpaa2_eth_eventq_detach_common(dev, rxq_id, event_owner, event_ctx, false);
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_eth_scheduler_detach)
int
dpaa2_eth_scheduler_detach(struct dpaa2_queue *rxq)
{
	struct rte_eth_dev *dev;
	struct dpaa2_dev_priv *priv;
	uint16_t qid;

	if (!rxq || !rxq->eth_data || rxq->event_ctx.event_owner) {
		DPAA2_PMD_ERR("Invalid standalone Rx queue or eventdev-owned binding");
		return -EINVAL;
	}
	dev = rte_eth_dev_allocated(rxq->eth_data->name);
	if (!dev || dev->data != rxq->eth_data || !dev->data->dev_private) {
		DPAA2_PMD_ERR("Standalone Rx queue has no matching local Ethernet device");
		return -ESTALE;
	}
	priv = dev->data->dev_private;
	if (priv->nb_rx_queues > MAX_RX_QUEUES) {
		DPAA2_PMD_ERR("Standalone Rx queue has stale queue accounting");
		return -ESTALE;
	}
	for (qid = 0; qid < priv->nb_rx_queues; qid++)
		if (priv->rx_vq[qid] == rxq)
			return dpaa2_eth_eventq_detach_common(dev, qid, NULL, NULL, true);
	DPAA2_PMD_ERR("Standalone Rx queue is no longer registered");
	return -ESTALE;
}

static int
dpaa2_dev_flow_ops_get(struct rte_eth_dev *dev,
		       const struct rte_flow_ops **ops)
{
	if (!dev)
		return -ENODEV;

	*ops = &dpaa2_flow_ops;
	return 0;
}

static void
dpaa2_rxq_info_get(struct rte_eth_dev *dev, uint16_t queue_id,
	struct rte_eth_rxq_info *qinfo)
{
	struct dpaa2_queue *rxq;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	uint16_t max_frame_length;

	rxq = dev->data->rx_queues[queue_id];

	qinfo->mp = rxq->mb_pool;
	qinfo->scattered_rx = dev->data->scattered_rx;
	qinfo->nb_desc = rxq->nb_desc;
	if (dpni_get_max_frame_length(dpni, CMD_PRI_LOW, priv->token,
				&max_frame_length) == 0)
		qinfo->rx_buf_size = max_frame_length;

	qinfo->conf.rx_free_thresh = 1;
	qinfo->conf.rx_drop_en = 1;
	qinfo->conf.rx_deferred_start = 0;
	qinfo->conf.offloads = rxq->offloads;
}

static void
dpaa2_txq_info_get(struct rte_eth_dev *dev, uint16_t queue_id,
	struct rte_eth_txq_info *qinfo)
{
	struct dpaa2_queue *txq;

	txq = dev->data->tx_queues[queue_id];

	qinfo->nb_desc = txq->nb_desc;
	qinfo->conf.tx_thresh.pthresh = 0;
	qinfo->conf.tx_thresh.hthresh = 0;
	qinfo->conf.tx_thresh.wthresh = 0;

	qinfo->conf.tx_free_thresh = 0;
	qinfo->conf.tx_rs_thresh = 0;
	qinfo->conf.offloads = txq->offloads;
	qinfo->conf.tx_deferred_start = 0;
}

static int
dpaa2_tm_ops_get(struct rte_eth_dev *dev, void *ops)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	if (priv->num_tx_tc > DPNI_MAX_TC) {
		DPAA2_PMD_ERR("TM does not support more than %u Tx TCs per channel",
			DPNI_MAX_TC);
		return -ENOTSUP;
	}
	*(const void **)ops = &dpaa2_tm_ops;

	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pmd_dpaa2_thread_init, 21.08)
void
rte_pmd_dpaa2_thread_init(void)
{
	int ret;

	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		ret = dpaa2_affine_qbman_swp();
		if (ret) {
			DPAA2_PMD_ERR(
				"Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return;
		}
	}
}

int
dpaa2_dev_rx_queue_bind(struct dpaa2_queue *rxq)
{
	uint32_t lcore = rte_lcore_id();
	uint64_t now;
	int ret;

	if (!rxq->napi.dpio || lcore >= RTE_MAX_LCORE) {
		DPAA2_PMD_ERR("rxq flow %u has no dedicated DPIO or registered lcore",
			rxq->flow_id);
		return -EINVAL;
	}
	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		DPAA2_PMD_ERR("rxq flow %u: dedicated DPIO requires the primary process",
			rxq->flow_id);
		return -ENOTSUP;
	}
	if (rxq->napi.lcore != lcore) {
		if (rxq->napi.armed) {
			DPAA2_PMD_ERR("rxq flow %u is still armed on lcore %u",
				rxq->flow_id, rxq->napi.lcore);
			return -EBUSY;
		}
		if (rxq->napi.lcore < RTE_MAX_LCORE &&
			rxq->q_storage[rxq->napi.lcore]->active_dqs) {
			dpaa2_napi_pending_set(&rxq->napi, rxq->napi.lcore);
		}
		dpaa2_napi_lcore_set(&rxq->napi, lcore);
	}

	if (!rxq->napi.stash_bound) {
		now = rte_get_timer_cycles();
		if (now >= rxq->napi.stash_retry_tsc) {
			ret = dpaa2_dpio_stash_to_current_cpu(rxq->napi.dpio);
			if (ret)
				rxq->napi.stash_retry_tsc = now + rte_get_timer_hz();
			else
				rxq->napi.stash_bound = true;
		}
	}
	return 0;
}

/* Quiesce this queue's in-flight prefetch VDQ before a sleep: a pull left in
 * flight strands the FQ (no empty->non-empty edge, no CDAN). Returns -EAGAIN if
 * the completed pull captured a frame -> abort the sleep and keep polling.
 */
static int
dpaa2_napi_quiesce_vdq(struct dpaa2_queue *dpaa2_q)
{
	struct queue_storage_info_t *qs = dpaa2_q->q_storage[rte_lcore_id()];
	struct qbman_result *dq;

	if (dpaa2_q->napi.dpio && dpaa2_q->napi.pending)
		return -EAGAIN;
	if (!qs || !qs->active_dqs)
		return 0;
	dq = dpaa2_dev_rx_wait_active_dq(qs, NULL, NULL, false);
	/* a completed pull holding a frame must not be dropped: leave it. Inspect
	 * without qbman_check_new_result(), which zeroes the token the next burst
	 * needs to detect completion.
	 */
	if (!qbman_result_DQ_is_pull_complete(dq) ||
	    (qbman_result_DQ_flags(dq) & QBMAN_DQ_STAT_VALIDFRAME)) {
		return -EAGAIN;
	}
	/* empty pull-complete: consume the token, drop the storage for a fresh pull */
	(void)dpaa2_dev_rx_wait_active_dq(qs, dq, NULL, true);
	while (!qbman_check_new_result(dq))
		;
	qs->active_dqs = NULL;
	qs->active_dpio = NULL;
	return 0;
}

/* Route this DPCON's CDAN to the worker's DPIO at MC level (re-issued on
 * re-home), with the queue as the wake-demux context.
 */
static int
dpaa2_napi_set_cdan_dest(struct dpaa2_queue *dpaa2_q, struct dpaa2_dpio_dev *dpio)
{
	struct dpcon_notification_cfg ncfg = {
		.dpio_id = dpio->hw_id,
		.priority = 0,
		.user_ctx = (uint64_t)(uintptr_t)dpaa2_q,
	};

	return dpcon_set_notification(&dpaa2_q->napi.dpcon->dpcon,
			CMD_PRI_LOW, dpaa2_q->napi.dpcon->token, &ncfg);
}

/* (Re)subscribe the queue's DPCON channel to dpio: set the CDAN context on the
 * new portal, route notifications there, and wire the queue's eventfd into the
 * generic rx-intr epoll. CDAN is not enabled here; the arm path is the sole
 * arming point. Runs on the initial arm and on an lcore re-home.
 */
static int
dpaa2_napi_subscribe(struct rte_eth_dev *dev, uint16_t queue_id,
	struct dpaa2_dpio_dev *dpio, struct dpaa2_dpio_dev *old)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *dpaa2_q = priv->rx_vq[queue_id];
	uint16_t chid = dpaa2_q->napi.dpcon->qbman_ch_id;
	int fd, old_fd, ret;
	bool alias = !dpaa2_q->napi.dpio;

	if (old) {
		/* re-home: CDAN already off old (-EBUSY ensures it was disabled
		 * first); just drop the sub, never touch a foreign portal.
		 */
		dpaa2_napi_sub_dpio_set(&dpaa2_q->napi, NULL);
	}
	/* push_set ORs the channel-0 bit (idempotent across queues sharing the
	 * portal); CDAN context = the queue, so the wake path can demux it.
	 */
	qbman_swp_push_set(dpio->sw_portal, 0, 1);
	/* context only; the arm path is the sole place that enables the CDAN */
	ret = qbman_swp_CDAN_set_context(dpio->sw_portal, chid, (uint64_t)dpaa2_q);
	if (ret) {
		DPAA2_PMD_ERR("napi: CDAN set_context rxq %d: %d", queue_id, ret);
		return ret;
	}
	ret = dpaa2_napi_set_cdan_dest(dpaa2_q, dpio);
	if (ret) {
		DPAA2_PMD_ERR("Failed(%d) to set CDAN of Rxq.%d to dpio.%d",
			ret, queue_id, dpio->hw_id);
		return ret;		/* CDAN not enabled here -> nothing to unwind */
	}
	DPAA2_PMD_DEBUG("napi-cdan rxq=%u dpio=%u chid=%u",
		queue_id, dpio->index, chid);
	fd = rte_intr_fd_get(dpio->intr_handle);
	if (alias) {
		/* Distinct descriptors isolate epoll registrations across ports/queues. */
		fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
		if (fd < 0) {
			ret = -errno;
			DPAA2_PMD_ERR("rxq %u: cannot duplicate DPIO interrupt fd: %d",
				queue_id, ret);
			return ret;
		}
	}
	ret = dpaa2_napi_intr_fd_set(dev, queue_id, fd);
	if (ret) {
		if (alias && close(fd)) {
			DPAA2_PMD_ERR("rxq %u: interrupt alias rollback close failed: %s",
				queue_id, strerror(errno));
		}
		return ret;
	}
	if (alias) {
		old_fd = dpaa2_q->napi.registration_fd;
		dpaa2_q->napi.registration_fd = fd;
		if (old_fd >= 0 && close(old_fd)) {
			ret = -errno;
			DPAA2_PMD_ERR("rxq %u: previous registration fd close failed: %d",
				queue_id, ret);
		}
	}
	dpaa2_napi_sub_dpio_set(&dpaa2_q->napi, dpio);
	/* pin this portal's MSI to the worker's core: a CDAN wake then lands on
	 * the same core the worker sleeps on, instead of the default spread.
	 */
	if (alias)
		dpaa2_dpio_affine_intr_to_core(dpio);
	return ret;
}

static int
dpaa2_dev_rx_queue_intr_enable(struct rte_eth_dev *dev, uint16_t queue_id)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_queue *dpaa2_q = priv->rx_vq[queue_id];
	struct dpaa2_dpio_dev *dpio, *old;
	uint64_t now;
	int ret;

	/* the generic API has no dev_started guard (unlike the burst dummy ops),
	 * so it can reach us after a stop; do not arm a stopped port, let the
	 * caller fall back to polling.
	 */
	if (!dev->data->dev_started)
		return -EIO;
	if (!dpaa2_q->napi.dpcon)
		return -ENOTSUP;	/* no channel -> caller keeps polling */

	if (dpaa2_q->napi.dpio) {
		ret = dpaa2_dev_rx_queue_bind(dpaa2_q);
		if (ret)
			return ret;
		dpio = dpaa2_q->napi.dpio;
	} else {
		if (dpaa2_affine_qbman_ethrx_swp())
			return -EIO;
		dpio = DPAA2_PER_LCORE_ETHRX_DPIO;
	}

	old = dpaa2_napi_sub_dpio_get(&dpaa2_q->napi);
	if (old && old != dpio && dpaa2_q->napi.armed) {
		DPAA2_PMD_ERR("rxq %d armed on dpio.%d != dpio.%d",
			queue_id, old->hw_id, dpio->hw_id);
		return -EBUSY;
	}

	ret = dpaa2_napi_quiesce_vdq(dpaa2_q);
	if (ret)
		return ret;

	/* holdoff 0: the DQRI fires immediately on the first entry, so the
	 * threshold is moot (1 here). build_epoll=false: the generic rx-intr API
	 * waits on the application epoll, not the portal's private one. Idempotent
	 * per dpio.
	 */
	ret = dpaa2_dpio_intr_init(dpio, 1, 0, false);
	if (ret)
		return ret;

	if (old != dpio) {
		ret = dpaa2_napi_subscribe(dev, queue_id, dpio, old);
		if (ret)
			return ret;
	}
	if (dpaa2_q->napi.dpio && !dpaa2_q->napi.intr_bound) {
		now = rte_get_timer_cycles();
		if (now >= dpaa2_q->napi.intr_retry_tsc) {
			ret = dpaa2_dpio_bind_to_current_cpu(dpio);
			if (ret) {
				DPAA2_PMD_WARN("rxq %u: ISR affinity failed: %d", queue_id, ret);
				dpaa2_q->napi.intr_retry_tsc = now + rte_get_timer_hz();
			} else {
				dpaa2_q->napi.intr_bound = true;
			}
		}
	}

	/* first arm on this portal: mask + drain stale CDANs, so the unmask on
	 * the 0 -> 1 edge below is the sole DQRI open (independent of prior state)
	 */
	if (!dpaa2_q->napi.armed && !dpio->ethrx_intr_refcnt) {
		qbman_swp_interrupt_set_inhibit(dpio->sw_portal, 1);
		dpaa2_napi_drain_portal(dpio);
	}

	/* CDAN is one-shot and the sole arming point, re-armed every sleep.
	 * Publish armed/refcnt only on a successful initial enable.
	 */
	ret = qbman_swp_CDAN_enable(dpio->sw_portal, dpaa2_q->napi.dpcon->qbman_ch_id);
	if (ret) {
		DPAA2_PMD_DEBUG("napi: CDAN arm rxq %d: %d", queue_id, ret);
		/* initial arm: nothing published; re-arm: state kept. Don't sleep. */
		return -EAGAIN;
	}

	if (!dpaa2_q->napi.armed) {
		dpaa2_q->napi.armed = true;
		/* unmask the portal DQRI once, on the 0 -> 1 armed-queue edge */
		if (!dpio->ethrx_intr_refcnt)
			qbman_swp_interrupt_set_inhibit(dpio->sw_portal, 0);
		dpio->ethrx_intr_refcnt++;
	}

	return 0;
}

/* Disarm rx-queue interrupts for this queue. The portal DQRI is masked only
 * once the last of its queues disarms; act on the portal the queue is actually
 * subscribed to, not the caller's current portal.
 */
static int
dpaa2_dev_rx_queue_intr_disable(struct rte_eth_dev *dev, uint16_t queue_id)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	return dpaa2_napi_disarm(priv->rx_vq[queue_id]);
}

static struct eth_dev_ops dpaa2_ethdev_ops = {
	.dev_configure	  = dpaa2_eth_dev_configure,
	.dev_start	      = dpaa2_dev_start,
	.dev_stop	      = dpaa2_dev_stop,
	.dev_close	      = dpaa2_dev_close,
	.promiscuous_enable   = dpaa2_dev_promiscuous_enable,
	.promiscuous_disable  = dpaa2_dev_promiscuous_disable,
	.allmulticast_enable  = dpaa2_dev_allmulticast_enable,
	.allmulticast_disable = dpaa2_dev_allmulticast_disable,
	.dev_set_link_up      = dpaa2_dev_set_link_up,
	.dev_set_link_down    = dpaa2_dev_set_link_down,
	.link_update	   = dpaa2_dev_link_update,
	.stats_get	       = dpaa2_dev_stats_get,
	.xstats_get	       = dpaa2_dev_xstats_get,
	.xstats_get_by_id     = dpaa2_xstats_get_by_id,
	.xstats_get_names_by_id = dpaa2_xstats_get_names_by_id,
	.xstats_get_names      = dpaa2_xstats_get_names,
	.stats_reset	   = dpaa2_dev_stats_reset,
	.xstats_reset	      = dpaa2_dev_stats_reset,
	.fw_version_get	   = dpaa2_fw_version_get,
	.dev_infos_get	   = dpaa2_dev_info_get,
	.dev_supported_ptypes_get = dpaa2_supported_ptypes_get,
	.mtu_set           = dpaa2_dev_mtu_set,
	.vlan_filter_set      = dpaa2_vlan_filter_set,
	.vlan_offload_set     = dpaa2_vlan_offload_set,
	.vlan_tpid_set	      = dpaa2_vlan_tpid_set,
	.rx_queue_setup    = dpaa2_dev_rx_queue_setup,
	.rx_queue_release  = dpaa2_dev_rx_queue_release,
	/* arm/disarm drive the per-lcore QBMan portal: the app must call
	 * rte_eth_dev_rx_intr_disable() from the polling lcore before stop/close.
	 */
	.rx_queue_intr_enable = dpaa2_dev_rx_queue_intr_enable,
	.rx_queue_intr_disable = dpaa2_dev_rx_queue_intr_disable,
	.tx_queue_setup    = dpaa2_dev_tx_queue_setup,
	.rx_burst_mode_get = dpaa2_dev_rx_burst_mode_get,
	.tx_burst_mode_get = dpaa2_dev_tx_burst_mode_get,
	.flow_ctrl_get	      = dpaa2_flow_ctrl_get,
	.flow_ctrl_set	      = dpaa2_flow_ctrl_set,
	.mac_addr_add         = dpaa2_dev_add_mac_addr,
	.mac_addr_remove      = dpaa2_dev_remove_mac_addr,
	.mac_addr_set         = dpaa2_dev_set_mac_addr,
	.rss_hash_update      = dpaa2_dev_rss_hash_update,
	.rss_hash_conf_get    = dpaa2_dev_rss_hash_conf_get,
	.reta_update          = dpaa2_dev_rss_reta_update,
	.reta_query           = dpaa2_dev_rss_reta_query,
	.flow_ops_get         = dpaa2_dev_flow_ops_get,
	.rxq_info_get	      = dpaa2_rxq_info_get,
	.txq_info_get	      = dpaa2_txq_info_get,
	.tm_ops_get	      = dpaa2_tm_ops_get,
#if defined(RTE_LIBRTE_IEEE1588)
	.timesync_enable      = dpaa2_timesync_enable,
	.timesync_disable     = dpaa2_timesync_disable,
	.timesync_read_time   = dpaa2_timesync_read_time,
	.timesync_write_time  = dpaa2_timesync_write_time,
	.timesync_adjust_time = dpaa2_timesync_adjust_time,
	.timesync_read_rx_timestamp = dpaa2_timesync_read_rx_timestamp,
	.timesync_read_tx_timestamp = dpaa2_timesync_read_tx_timestamp,
#endif
};

/* Populate the mac address from physically available (u-boot/firmware) and/or
 * one set by higher layers like MC (restool) etc.
 * Returns the table of MAC entries (multiple entries)
 */
static int
populate_mac_addr(struct fsl_mc_io *dpni_dev,
	struct dpaa2_dev_priv *priv, struct rte_ether_addr *mac_entry)
{
	int ret = 0;
	struct rte_ether_addr phy_mac, prime_mac;

	memset(&phy_mac, 0, sizeof(struct rte_ether_addr));
	memset(&prime_mac, 0, sizeof(struct rte_ether_addr));

	/* Get the physical device MAC address */
	ret = dpni_get_port_mac_addr(dpni_dev, CMD_PRI_LOW, priv->token,
				     phy_mac.addr_bytes);
	if (ret) {
		DPAA2_PMD_ERR("DPNI get physical port MAC failed: %d", ret);
		goto cleanup;
	}

	ret = dpni_get_primary_mac_addr(dpni_dev, CMD_PRI_LOW, priv->token,
					prime_mac.addr_bytes);
	if (ret) {
		DPAA2_PMD_ERR("DPNI get Prime port MAC failed: %d", ret);
		goto cleanup;
	}

	/* Now that both MAC have been obtained, do:
	 *  if not_empty_mac(phy) && phy != Prime, overwrite prime with Phy
	 *     and return phy
	 *  If empty_mac(phy), return prime.
	 *  if both are empty, create random MAC, set as prime and return
	 */
	if (!rte_is_zero_ether_addr(&phy_mac)) {
		/* If the addresses are not same, overwrite prime */
		if (!rte_is_same_ether_addr(&phy_mac, &prime_mac)) {
			ret = dpni_set_primary_mac_addr(dpni_dev, CMD_PRI_LOW,
							priv->token,
							phy_mac.addr_bytes);
			if (ret) {
				DPAA2_PMD_ERR("Unable to set MAC Address: %d",
					      ret);
				goto cleanup;
			}
			prime_mac = phy_mac;
		}
	} else if (rte_is_zero_ether_addr(&prime_mac)) {
		/* In case phys and prime, both are zero, create random MAC */
		rte_eth_random_addr(prime_mac.addr_bytes);
		ret = dpni_set_primary_mac_addr(dpni_dev, CMD_PRI_LOW,
						priv->token,
						prime_mac.addr_bytes);
		if (ret) {
			DPAA2_PMD_ERR("Unable to set MAC Address: %d", ret);
			goto cleanup;
		}
	}

	/* prime_mac the final MAC address */
	*mac_entry = prime_mac;
	return 0;

cleanup:
	return ret;
}

/* Resolve the DPNI endpoint for MAC speed capability discovery, recycle
 * handling and reporting through rte_pmd_dpaa2_ep_name().
 */
static int __rte_noinline
dpaa2_dev_ep_init(struct rte_dpaa2_device *dpaa2_dev,
	struct dpaa2_dev_priv *priv)
{
	struct dpaa2_dprc_dev *dprc_node = dpaa2_dev->container;
	struct dprc_endpoint endpoint1, endpoint2;
	int link_state, ret;

	if (!dprc_node)
		return -ENODEV;

	memset(&endpoint1, 0, sizeof(endpoint1));
	memset(&endpoint2, 0, sizeof(endpoint2));
	strlcpy(endpoint1.type, "dpni", sizeof(endpoint1.type));
	endpoint1.id = dpaa2_dev->object_id;
	ret = dprc_get_connection(&dprc_node->dprc, CMD_PRI_LOW,
		dprc_node->token, &endpoint1, &endpoint2, &link_state);
	if (ret)
		return ret;

	if (strcmp(endpoint2.type, "dpmac") == 0)
		priv->ep_dev_type = DPAA2_MAC;
	else if (strcmp(endpoint2.type, "dpni") == 0)
		priv->ep_dev_type = DPAA2_ETH;
	else if (strcmp(endpoint2.type, "dpdmux") == 0)
		priv->ep_dev_type = DPAA2_MUX;
	else if (strcmp(endpoint2.type, "dpsw") == 0)
		priv->ep_dev_type = DPAA2_SW;
	else
		priv->ep_dev_type = DPAA2_UNKNOWN;

	priv->ep_object_id = endpoint2.id;

	/* dpdmux and dpsw endpoints are per-interface, so the interface index
	 * is part of the name.
	 */
	if (priv->ep_dev_type == DPAA2_MUX || priv->ep_dev_type == DPAA2_SW) {
		snprintf(priv->ep_name, sizeof(priv->ep_name), "%s.%d.%d",
			endpoint2.type, endpoint2.id, endpoint2.if_id);
	} else {
		snprintf(priv->ep_name, sizeof(priv->ep_name), "%s.%d",
			endpoint2.type, endpoint2.id);
	}

	return 0;
}

static int __rte_noinline
dpaa2_dev_args_init(struct rte_eth_dev *eth_dev)
{
	struct dpaa2_dev_priv *priv = eth_dev->data->dev_private;

	priv->flags = 0;
	priv->en_loose_ordered = 1;
	priv->tx_conf_requested = false;
	priv->tx_dyn_conf_requested = false;
	priv->tx_conf_type = DPAA2_TX_NO_CONF;
	priv->rx_intr_dpio_mode = DPAA2_RX_INTR_DPIO_PER_LCORE;
	if (priv->svr_family == SVR_LX2160A)
		priv->flags |= DPAA2_RX_RSS_HASH_FLAG;
	dpaax_get_devargs(s_dpaa2_devargs, eth_dev, &priv->flags, dpaa2_logtype_pmd);
	if (priv->tx_conf_requested && priv->tx_dyn_conf_requested) {
		DPAA2_PMD_ERR("drv_tx_conf and drv_tx_dyn_conf are mutually exclusive");
		return -EINVAL;
	}
	if (priv->tx_conf_requested)
		priv->tx_conf_type = DPAA2_TX_ABSOLUTE_CONF;
	else if (priv->tx_dyn_conf_requested)
		priv->tx_conf_type = DPAA2_TX_DYNAMIC_CONF;
	priv->flags &= ~(DPAA2_TX_CONF_ENABLE | DPAA2_TX_DYNAMIC_CONF_ENABLE);
	if (priv->tx_conf_type == DPAA2_TX_ABSOLUTE_CONF)
		priv->flags |= DPAA2_TX_CONF_ENABLE;
	else if (priv->tx_conf_type == DPAA2_TX_DYNAMIC_CONF)
		priv->flags |= DPAA2_TX_CONF_ENABLE | DPAA2_TX_DYNAMIC_CONF_ENABLE;
	if ((priv->flags & DPAA2_RX_RSS_HASH_FLAG) && priv->svr_family != SVR_LX2160A) {
		DPAA2_PMD_WARN("RSS hash reporting enables hash FLC; "
			"on LS2 this disables data/annotation stashing for hash FLC frames");
	}
	/** Preserve support for the legacy environment variables.
	 * The equivalent devargs control already exists, but existing
	 * deployments may still rely on the environment variable.
	 * Keep honoring it to avoid silently changing user-visible behavior.
	 */
	if (getenv("DPAA2_DATA_STASHING_OFF"))
		priv->flags |= DPAA2_RX_DATA_STASHING_OFF_FLAG;
	if (getenv("DPAA2_PRINT_RX_PARSER_RESULT"))
		priv->flags |= DPAA2_RX_PRINT_PSR_RESULT_FLAG;
	if (getenv("DPAA2_STRICT_ORDERING_ENABLE"))
		priv->en_loose_ordered = 0;

	return 0;
}

static int
dpaa2_dev_init(struct rte_eth_dev *eth_dev)
{
	struct rte_dpaa2_device *dpaa2_dev;
	struct fsl_mc_io *dpni_dev;
	struct dpni_attr attr;
	struct dpaa2_dev_priv *priv = eth_dev->data->dev_private;
	struct dpni_buffer_layout layout;
	int ret, hw_id, i;
	uint16_t num_rx_queues;

	PMD_INIT_FUNC_TRACE();

	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		priv->mem_ops_index = rte_dpaa2_mpool_get_ops_idx();
		if (priv->mem_ops_index < 0)
			return priv->mem_ops_index;
	}

	dpni_dev = rte_zmalloc(NULL, sizeof(struct fsl_mc_io), 0);
	if (!dpni_dev) {
		DPAA2_PMD_ERR("Memory allocation failed for dpni device");
		return -ENOMEM;
	}
	dpni_dev->regs = dpaa2_get_mcp_ptr(MC_PORTAL_INDEX);
	eth_dev->process_private = dpni_dev;
	dpaa2_dev = RTE_CLASS_TO_BUS_DEVICE(eth_dev, *dpaa2_dev);

	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		priv->svr_family = rte_fslmc_get_svr_family(dpaa2_dev->bus_info->svr);
		ret = dpaa2_dev_args_init(eth_dev);
		if (ret) {
			DPAA2_PMD_ERR("Invalid DPAA2 devargs");
			rte_free(dpni_dev);
			eth_dev->process_private = NULL;
			return ret;
		}
	}

	eth_dev->dev_ops = &dpaa2_ethdev_ops;
	eth_dev->rx_queue_count = dpaa2_dev_rx_queue_count;
	if (priv->flags & DPAA2_RX_LOOPBACK_MODE)
		eth_dev->rx_pkt_burst = dpaa2_dev_loopback_rx;
	else if (priv->flags & DPAA2_NO_PREFETCH_RX)
		eth_dev->rx_pkt_burst = dpaa2_dev_rx;
	else
		eth_dev->rx_pkt_burst = dpaa2_dev_prefetch_rx;
	eth_dev->tx_pkt_burst = dpaa2_dev_tx;

	/* For secondary processes, the primary has done all the work */
	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		if (priv->rx_intr_dpio_mode == DPAA2_RX_INTR_DPIO_PER_QUEUE &&
			eth_dev->data->dev_conf.intr_conf.rxq) {
			DPAA2_PMD_ERR("Rx interrupts with a dedicated DPIO require the primary process");
			rte_free(dpni_dev);
			eth_dev->process_private = NULL;
			return -ENOTSUP;
		}
		/* In case of secondary, everything is done here.
		 */
		return 0;
	}

	priv->mc_rev = dpaa2_dev->bus_info->mc_rev;
	priv->rtc_handle = dpaa2_dev->bus_info->rtc_handle;
	hw_id = dpaa2_dev->object_id;
	ret = dpni_open(dpni_dev, CMD_PRI_LOW, hw_id, &priv->token);
	if (ret) {
		DPAA2_PMD_ERR("Failure in opening dpni@%d with err code %d",
			hw_id, ret);
		rte_free(dpni_dev);
		return ret;
	}

	if (eth_dev->data->dev_conf.lpbk_mode)
		dpaa2_dev_recycle_deconfig(eth_dev);

	/* Clean the device first */
	ret = dpni_reset(dpni_dev, CMD_PRI_LOW, priv->token);
	if (ret) {
		DPAA2_PMD_ERR("Failure cleaning dpni@%d with err code %d",
			hw_id, ret);
		goto init_err;
	}

	ret = dpni_get_attributes(dpni_dev, CMD_PRI_LOW, priv->token, &attr);
	if (ret) {
		DPAA2_PMD_ERR("Failure in get dpni@%d attribute, err code %d",
			hw_id, ret);
		goto init_err;
	}

	ret = dpaa2_dev_ep_init(dpaa2_dev, priv);
	if (ret) {
		DPAA2_PMD_ERR("Failure in get dpni@%d endpoint, err code %d",
			hw_id, ret);
		goto init_err;
	}

	ret = dpni_get_api_version(dpni_dev, CMD_PRI_LOW, &priv->dpni_ver_major,
			&priv->dpni_ver_minor);
	if (ret) {
		DPAA2_PMD_ERR("Failure in get dpni@%d API version, err code %d",
			hw_id, ret);
		goto init_err;
	}

	priv->num_rx_tc = attr.num_rx_tcs;
	priv->num_tx_tc = attr.num_tx_tcs;
	priv->qos_entries = attr.qos_entries;
	priv->fs_entries = attr.fs_entries;
	priv->dist_queues = attr.num_queues;
	priv->num_channels = attr.num_channels;
	priv->channel_inuse = 0;
	rte_spinlock_init(&priv->lpbk_qp_lock);

	/* only if the custom CG is enabled */
	if (attr.options & DPNI_OPT_CUSTOM_CG)
		priv->max_cgs = attr.num_cgs;
	else
		priv->max_cgs = 0;

	memset(priv->cg_desc, 0, sizeof(struct dpaa2_rx_cg_desc) * MAX_TCS);
	memset(priv->rx_release_pending, 0, sizeof(priv->rx_release_pending));
	if (priv->max_cgs && priv->max_cgs < priv->num_rx_tc) {
		DPAA2_PMD_WARN("Only %u CGIDs for %u Rx TCs; remaining TCs use queue taildrop",
			priv->max_cgs, priv->num_rx_tc);
	}

	num_rx_queues = (uint16_t)attr.num_rx_tcs * attr.num_queues;
	if (num_rx_queues > MAX_RX_QUEUES)
		DPAA2_PMD_WARN("Too many RXQs(%u) > %u, expose only the first %u",
			num_rx_queues, MAX_RX_QUEUES, MAX_RX_QUEUES);
	priv->nb_rx_queues = RTE_MIN(num_rx_queues, MAX_RX_QUEUES);

	if (!priv->num_tx_tc || priv->num_tx_tc > MAX_TX_QUEUES ||
		!priv->num_channels) {
		DPAA2_PMD_ERR("Invalid Tx topology: %u channels, %u TCs",
			priv->num_channels, priv->num_tx_tc);
		ret = -EINVAL;
		goto init_err;
	}
	if (priv->num_channels > DPAA2_MAX_CHANNELS) {
		DPAA2_PMD_WARN("Too many TX channels(%d) > %d, reduce it to %d",
			priv->num_channels, DPAA2_MAX_CHANNELS, DPAA2_MAX_CHANNELS);
		priv->num_channels = DPAA2_MAX_CHANNELS;
	}
	if (priv->num_channels > MAX_TX_QUEUES / priv->num_tx_tc) {
		DPAA2_PMD_WARN("Reducing TX channels from %u to %u to fit the queue limit",
			priv->num_channels, MAX_TX_QUEUES / priv->num_tx_tc);
		priv->num_channels = MAX_TX_QUEUES / priv->num_tx_tc;
	}
	priv->nb_tx_queues = priv->num_channels * priv->num_tx_tc;

	DPAA2_PMD_DEBUG("RX-TC= %d, rx_queues= %d, tx_queues=%d, max_cgs=%d",
			priv->num_rx_tc, priv->nb_rx_queues,
			priv->nb_tx_queues, priv->max_cgs);

	priv->hw = dpni_dev;
	priv->hw_id = hw_id;
	priv->options = attr.options;
	priv->max_mac_filters = attr.mac_filter_entries;
	priv->max_vlan_filters = attr.vlan_filter_entries;
	rte_atomic_store_explicit(&priv->tx_conf_pending, 0, rte_memory_order_relaxed);
#if defined(RTE_LIBRTE_IEEE1588)
	DPAA2_PMD_INFO("DPDK IEEE1588 is enabled");
	priv->tx_conf_requested = true;
	priv->tx_dyn_conf_requested = false;
	priv->tx_conf_type = DPAA2_TX_ABSOLUTE_CONF;
	priv->flags &= ~DPAA2_TX_DYNAMIC_CONF_ENABLE;
	priv->flags |= DPAA2_TX_CONF_ENABLE;
#endif
	/* Allocate memory for hardware structure for queues */
	ret = dpaa2_alloc_rx_tx_queues(eth_dev);
	if (ret) {
		DPAA2_PMD_ERR("Queue allocation Failed");
		goto init_err;
	}

	for (i = 0; i < priv->num_channels; i++) {
		/*Set tx-conf and error configuration*/
		if (priv->tx_conf_type == DPAA2_TX_ABSOLUTE_CONF) {
			ret = dpni_set_tx_confirmation_mode(dpni_dev,
				CMD_PRI_LOW, priv->token, i, DPNI_CONF_AFFINE);
		} else {
			ret = dpni_set_tx_confirmation_mode(dpni_dev,
				CMD_PRI_LOW, priv->token, i, DPNI_CONF_DISABLE);
		}
		if (ret) {
			DPAA2_PMD_ERR("Error(%d) in tx conf setting", ret);
			goto init_err;
		}
	}

	/* Allocate memory for storing MAC addresses.
	 * Table of mac_filter_entries size is allocated so that RTE ether lib
	 * can add MAC entries when rte_eth_dev_mac_addr_add is called.
	 */
	eth_dev->data->mac_addrs = rte_zmalloc(NULL,
		RTE_ETHER_ADDR_LEN * attr.mac_filter_entries, 0);
	if (!eth_dev->data->mac_addrs) {
		DPAA2_PMD_ERR("Failed to allocate memory for %d MAC filter entries",
			attr.mac_filter_entries);
		ret = -ENOMEM;
		goto init_err;
	}

	ret = populate_mac_addr(dpni_dev, priv, &eth_dev->data->mac_addrs[0]);
	if (ret) {
		DPAA2_PMD_ERR("Unable to fetch MAC Address for device");
		rte_free(eth_dev->data->mac_addrs);
		eth_dev->data->mac_addrs = NULL;
		goto init_err;
	}

	/* ... tx buffer layout ... */
	memset(&layout, 0, sizeof(struct dpni_buffer_layout));
	layout.options = DPNI_BUF_LAYOUT_OPT_FRAME_STATUS;
	if (priv->tx_conf_type != DPAA2_TX_NO_CONF) {
		layout.options |= DPNI_BUF_LAYOUT_OPT_TIMESTAMP;
		layout.pass_timestamp = true;
	}
	layout.pass_frame_status = 1;
	ret = dpni_set_buffer_layout(dpni_dev, CMD_PRI_LOW, priv->token,
		DPNI_QUEUE_TX, &layout);
	if (ret) {
		DPAA2_PMD_ERR("Error (%d) in setting tx buffer layout", ret);
		goto init_err;
	}
	/** Tx conf has same layout as TX.*/
	ret = dpni_set_buffer_layout(dpni_dev, CMD_PRI_LOW, priv->token,
		DPNI_QUEUE_TX_CONFIRM, &layout);
	if (ret) {
		DPAA2_PMD_ERR("Error (%d) in setting tx-conf buffer layout", ret);
		goto init_err;
	}

	/* Init fields w.r.t. classification */
	memset(&priv->extract.qos_key_extract, 0,
		sizeof(struct dpaa2_key_extract));
	priv->extract.qos_extract_param = rte_zmalloc(NULL,
		DPAA2_EXTRACT_PARAM_MAX_SIZE,
		RTE_CACHE_LINE_SIZE);
	if (!priv->extract.qos_extract_param) {
		DPAA2_PMD_ERR("Memory alloc failed");
		goto init_err;
	}

	for (i = 0; i < MAX_TCS; i++) {
		memset(&priv->extract.tc_key_extract[i], 0,
			sizeof(struct dpaa2_key_extract));
		priv->extract.tc_extract_param[i] = rte_zmalloc(NULL,
			DPAA2_EXTRACT_PARAM_MAX_SIZE,
			RTE_CACHE_LINE_SIZE);
		if (!priv->extract.tc_extract_param[i]) {
			DPAA2_PMD_ERR("Memory alloc failed");
			goto init_err;
		}
	}

	ret = dpni_set_max_frame_length(dpni_dev, CMD_PRI_LOW, priv->token,
		RTE_ETHER_MAX_LEN - RTE_ETHER_CRC_LEN + VLAN_TAG_SIZE);
	if (ret) {
		DPAA2_PMD_ERR("Unable to set mtu. check config");
		goto init_err;
	}
	eth_dev->data->mtu = RTE_ETHER_MTU;

	priv->sp_protocol = dpaa2_dev->bus_info->sp_protocol;
	DPAA2_PMD_INFO("%s: netdev created, connected to %s",
		eth_dev->data->name, priv->ep_name);

	priv->speed_capa = dpaa2_dev_get_speed_capability(eth_dev);

	/* mac_statistics supported on MC version > 10.39.0 */
	if (priv->mc_rev.major >= MC_VER_MAJOR &&
		priv->mc_rev.minor >= MC_VER_MINOR &&
		priv->mc_rev.revision > 0)
		dpaa2_dev_mac_setup_stats(eth_dev);

	return 0;
init_err:
	dpaa2_dev_close(eth_dev);

	return ret;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pmd_dpaa2_dev_is_dpaa2, 24.11)
int
rte_pmd_dpaa2_dev_is_dpaa2(uint32_t eth_id)
{
	struct rte_eth_dev *dev;

	if (eth_id >= RTE_MAX_ETHPORTS)
		return false;

	dev = &rte_eth_devices[eth_id];
	if (!dev->device)
		return false;

	return dev->device->driver == &rte_dpaa2_pmd.driver;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pmd_dpaa2_ep_name, 24.11)
const char *
rte_pmd_dpaa2_ep_name(uint32_t eth_id)
{
	struct rte_eth_dev *dev;
	struct dpaa2_dev_priv *priv;

	if (eth_id >= RTE_MAX_ETHPORTS)
		return NULL;

	if (!rte_pmd_dpaa2_dev_is_dpaa2(eth_id))
		return NULL;

	dev = &rte_eth_devices[eth_id];
	if (!dev->data)
		return NULL;

	if (!dev->data->dev_private)
		return NULL;

	priv = dev->data->dev_private;

	return priv->ep_name;
}

#if defined(RTE_LIBRTE_IEEE1588)
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pmd_dpaa2_get_one_step_ts, 24.11)
int
rte_pmd_dpaa2_get_one_step_ts(uint16_t port_id, bool mc_query)
{
	struct rte_eth_dev *dev = &rte_eth_devices[port_id];
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct dpni_single_step_cfg ptp_cfg;
	int err;

	if (!mc_query)
		return priv->ptp_correction_offset;

	err = dpni_get_single_step_cfg(dpni, CMD_PRI_LOW, priv->token, &ptp_cfg);
	if (err) {
		DPAA2_PMD_ERR("Failed to retrieve onestep configuration");
		return err;
	}

	if (!ptp_cfg.ptp_onestep_reg_base) {
		DPAA2_PMD_ERR("1588 onestep reg not available");
		return -1;
	}

	priv->ptp_correction_offset = ptp_cfg.offset;

	return priv->ptp_correction_offset;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pmd_dpaa2_set_one_step_ts, 24.11)
int
rte_pmd_dpaa2_set_one_step_ts(uint16_t port_id, uint16_t offset, uint8_t ch_update)
{
	struct rte_eth_dev *dev = &rte_eth_devices[port_id];
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct dpni_single_step_cfg cfg;
	int err;

	cfg.en = 1;
	cfg.ch_update = ch_update;
	cfg.offset = offset;
	cfg.peer_delay = 0;

	err = dpni_set_single_step_cfg(dpni, CMD_PRI_LOW, priv->token, &cfg);
	if (err)
		return err;

	priv->ptp_correction_offset = offset;

	return 0;
}
#endif

static_assert(DPAA2_RX_MIN_FD_OFFSET <= RTE_PKTMBUF_HEADROOM);

static int
rte_dpaa2_probe(struct rte_dpaa2_driver *dpaa2_drv,
	struct rte_dpaa2_device *dpaa2_dev)
{
	struct rte_eth_dev *eth_dev;
	struct dpaa2_dev_priv *dev_priv;
	int diag;

	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		eth_dev = rte_eth_dev_allocate(dpaa2_dev->device.name);
		if (!eth_dev)
			return -ENODEV;
		dev_priv = rte_zmalloc("ethdev private structure",
			sizeof(struct dpaa2_dev_priv), RTE_CACHE_LINE_SIZE);
		if (!dev_priv) {
			DPAA2_PMD_CRIT("Unable to allocate memory for private data");
			diag = -ENOMEM;
			goto probe_fail;
		}
		eth_dev->data->dev_private = (void *)dev_priv;
		/* Store a pointer to eth_dev in dev_private */
		dev_priv->port_id = eth_dev->data->port_id;
	} else {
		eth_dev = rte_eth_dev_attach_secondary(dpaa2_dev->device.name);
		if (!eth_dev) {
			DPAA2_PMD_DEBUG("returning enodev");
			return -ENODEV;
		}
	}

	eth_dev->device = &dpaa2_dev->device;

	eth_dev->data->rx_mbuf_alloc_failed = 0;

	if (dpaa2_drv->drv_flags & RTE_DPAA2_DRV_INTR_LSC)
		eth_dev->data->dev_flags |= RTE_ETH_DEV_INTR_LSC;

	eth_dev->data->dev_flags |= RTE_ETH_DEV_AUTOFILL_QUEUE_XSTATS;

	/* Invoke PMD device initialization function */
	diag = dpaa2_dev_init(eth_dev);
	if (!diag) {
		rte_eth_dev_probing_finish(eth_dev);
		return 0;
	}

probe_fail:
	rte_eth_dev_release_port(eth_dev);
	return diag;
}

static int
rte_dpaa2_remove(struct rte_dpaa2_device *dpaa2_dev)
{
	struct rte_eth_dev *eth_dev;
	int ret = 0;

	eth_dev = rte_eth_dev_allocated(dpaa2_dev->device.name);
	if (eth_dev) {
		ret = dpaa2_dev_close(eth_dev);
		if (ret) {
			DPAA2_PMD_ERR("dpaa2_dev_close ret= %d", ret);
			return ret;
		}

		ret = rte_eth_dev_release_port(eth_dev);
	}

	return ret;
}

static struct rte_dpaa2_driver rte_dpaa2_pmd = {
	.drv_flags = RTE_DPAA2_DRV_INTR_LSC | RTE_DPAA2_DRV_IOVA_AS_VA,
	.drv_type = DPAA2_ETH,
	.probe = rte_dpaa2_probe,
	.remove = rte_dpaa2_remove,
};

RTE_PMD_REGISTER_DPAA2(NET_DPAA2_PMD_DRIVER_NAME, rte_dpaa2_pmd);
RTE_PMD_REGISTER_PARAM_STRING(NET_DPAA2_PMD_DRIVER_NAME,
		DPAA2_DEVARGS(DPAAX_DEVARG_STRING_ENTRY)
);
RTE_LOG_REGISTER_DEFAULT(dpaa2_logtype_pmd, NOTICE);
