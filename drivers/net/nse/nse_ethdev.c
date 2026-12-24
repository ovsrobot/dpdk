/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <errno.h>
#include <stdlib.h>
#include <ethdev_pci.h>
#include <rte_alarm.h>
#include <rte_interrupts.h>
#include <rte_kvargs.h>
#include <rte_log.h>
#include <rte_string_fns.h>
#include <rte_tailq.h>

#include "nse_osdep.h"
#include "nse_devids.h"
#include "nse_type.h"
#include "nse_hw_reg.h"
#include "nse_logs.h"
#include "nse_fwmng.h"
#include "nse_common.h"
#include "nse_ethdev.h"
#include "nse_switch.h"
#include "nse_fltr.h"
#include "nse_lib.h"
#include "nse_vsi_vlan.h"
#include "nse_rxtx.h"

#define NSE_HW_DEBUG_MASK_ARG		"hw_debug_mask"
#define NSE_TIMEOUT_SCALE_ARG		"timeout_scale"
#define NSE_LOOPBACK_MODE_ARG		"loopback_mode"
#define NSE_LMAC_PHY_REQ_FEC_ARG	"req_fec"
#define NSE_LMAC_PHY_FORCE_EPHY_FTYPE	"force_ephy_ftype"
#define NSE_LAN_TX_USE_CQ_ARG		"lan_tx_use_cq"
#define NSE_LAN_TX_USE_CQ_FOR_VF_ARG	"lan_tx_use_cq_for_vf"
#define NSE_BYPASS_SCHED_ARG		"bypass_sched"
#define NSE_SCH_TREE_SCHEME_ARG		"sch_tree_scheme"
#define NSE_LAN_DESC_CACHE_ARG		"lan_desc_cache"
#define NSE_LAN_TX_RS_ARG		"lan_tx_rs"
#define NSE_ENABLE_AUTO_RESET_ARG	"auto_reset"

static const char * const nse_valid_devargs[] = {
	NSE_HW_DEBUG_MASK_ARG,
	NSE_TIMEOUT_SCALE_ARG,
	NSE_LOOPBACK_MODE_ARG,
	NSE_LMAC_PHY_REQ_FEC_ARG,
	NSE_LMAC_PHY_FORCE_EPHY_FTYPE,
	NSE_LAN_TX_USE_CQ_ARG,
	NSE_LAN_TX_USE_CQ_FOR_VF_ARG,
	NSE_BYPASS_SCHED_ARG,
	NSE_SCH_TREE_SCHEME_ARG,
	NSE_LAN_DESC_CACHE_ARG,
	NSE_LAN_TX_RS_ARG,
	NSE_ENABLE_AUTO_RESET_ARG,
	NULL
};

static const struct eth_dev_ops nse_eth_dev_ops;

static int nse_stats_reset(struct rte_eth_dev *dev);

static const struct rte_pci_id pci_id_nse_map[] = {
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_FPGA) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_FDBTACXX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_FDBTACRX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_DDATACRX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_DDATAIRX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_FQATACRX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_DQATACXX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_MOONSTONE) },
	{ .vendor_id = 0, /* sentinel */ },
};

/* store statistics names and its offset in stats structure */
struct nse_xstats_name_off {
	char name[RTE_ETH_XSTATS_NAME_SIZE];
	unsigned int offset;
};

static const struct nse_xstats_name_off nse_vsi_hw_stats_strings[] = {
	{"rx_packets", offsetof(struct nse_vsi_hw_stats, rx_gpkt)},
	{"rx_bytes", offsetof(struct nse_vsi_hw_stats, rx_goct)},
	{"rx_unicast_packets", offsetof(struct nse_vsi_hw_stats, rx_upkt)},
	{"rx_multicast_packets", offsetof(struct nse_vsi_hw_stats, rx_mpkt)},
	{"rx_broadcast_packets", offsetof(struct nse_vsi_hw_stats, rx_bpkt)},
	{"rx_dropped_packets", offsetof(struct nse_vsi_hw_stats, rx_dpkt)},
	{"tx_packets", offsetof(struct nse_vsi_hw_stats, tx_gptc)},
	{"tx_bytes", offsetof(struct nse_vsi_hw_stats, tx_gotc)},
	{"tx_unicast_packets", offsetof(struct nse_vsi_hw_stats, tx_uptc)},
	{"tx_multicast_packets", offsetof(struct nse_vsi_hw_stats, tx_mptc)},
	{"tx_broadcast_packets", offsetof(struct nse_vsi_hw_stats, tx_bptc)},
	{"tx_dropped_packets", offsetof(struct nse_vsi_hw_stats, tx_dptc)},
};

#define NSE_NB_VSI_HW_XSTATS (sizeof(nse_vsi_hw_stats_strings) / \
		sizeof(nse_vsi_hw_stats_strings[0]))

static const struct nse_xstats_name_off nse_hw_port_stats_strings[] = {
	{"rx_packets.nic", offsetof(struct nse_hw_port_stats, rx_pkts_good_bad)},
	{"rx_bytes.nic", offsetof(struct nse_hw_port_stats, rx_bytes_good_bad)},
	{"rx_unicast_packets.nic", offsetof(struct nse_hw_port_stats, rx_unicast_good)},
	{"rx_multicast_packets.nic", offsetof(struct nse_hw_port_stats, rx_multicast_good)},
	{"rx_broadcast_packets.nic", offsetof(struct nse_hw_port_stats, rx_broadcast_good)},
	{"rx_crc_errors.nic", offsetof(struct nse_hw_port_stats, rx_crc_error)},
	{"rx_runt_error.nic", offsetof(struct nse_hw_port_stats, rx_runt_error)},
	{"rx_len_errors.nic", offsetof(struct nse_hw_port_stats, rx_length_error)},
	{"rx_64_packets.nic", offsetof(struct nse_hw_port_stats, rx_64_good_bad)},
	{"rx_64_to_127_packets.nic", offsetof(struct nse_hw_port_stats, rx_64_to_127_good_bad)},
	{"rx_128_to_255_packets.nic", offsetof(struct nse_hw_port_stats, rx_128_to_255_good_bad)},
	{"rx_256_to_511_packets.nic", offsetof(struct nse_hw_port_stats, rx_256_to_511_good_bad)},
	{"rx_512_to_1023_packets.nic", offsetof(struct nse_hw_port_stats, rx_512_to_1023_good_bad)},
	{"rx_1024_to_max_packets.nic", offsetof(struct nse_hw_port_stats, rx_1024_to_max_good_bad)},
	{"rx_undersized_errors.nic", offsetof(struct nse_hw_port_stats, rx_undersize_good)},
	{"rx_oversize_errors.nic", offsetof(struct nse_hw_port_stats, rx_oversize_good)},
	{"rx_out_of_range.nic", offsetof(struct nse_hw_port_stats, rx_out_of_range)},
	{"rx_pause.nic", offsetof(struct nse_hw_port_stats, rx_lfc)},
	{"rx_jabber_errors.nic", offsetof(struct nse_hw_port_stats, rx_jabber_error)},
	{"tx_packets.nic", offsetof(struct nse_hw_port_stats, tx_pkts_good_bad)},
	{"tx_bytes.nic", offsetof(struct nse_hw_port_stats, tx_bytes_good_bad)},
	{"tx_unicast_packets.nic", offsetof(struct nse_hw_port_stats, tx_unicast_good_bad)},
	{"tx_multicast_packets.nic", offsetof(struct nse_hw_port_stats, tx_multicast_good_bad)},
	{"tx_broadcast_packets.nic", offsetof(struct nse_hw_port_stats, tx_broadcast_good_bad)},
	{"tx_64_packets.nic", offsetof(struct nse_hw_port_stats, tx_64_good_bad)},
	{"tx_64_to_127_packets.nic", offsetof(struct nse_hw_port_stats, tx_64_to_127_good_bad)},
	{"tx_128_to_255_packets.nic", offsetof(struct nse_hw_port_stats, tx_128_to_255_good_bad)},
	{"tx_256_to_511_packets.nic", offsetof(struct nse_hw_port_stats, tx_256_to_511_good_bad)},
	{"tx_512_to_1023_packets.nic", offsetof(struct nse_hw_port_stats, tx_512_to_1023_good_bad)},
	{"tx_1024_to_max_packets.nic", offsetof(struct nse_hw_port_stats, tx_1024_to_max_good_bad)},
	{"tx_underflow_error.nic", offsetof(struct nse_hw_port_stats, tx_underflow_error)},
	{"tx_pause.nic", offsetof(struct nse_hw_port_stats, tx_lfc)},
	{"tx_xon_packets.nic", offsetof(struct nse_hw_port_stats, tx_lfc_xon)},
	{"rx_xon_packets.nic", offsetof(struct nse_hw_port_stats, rx_lfc_xon)},
	{"tx_xoff_packets.nic", offsetof(struct nse_hw_port_stats, tx_lfc_xoff)},
	{"rx_xoff_packets.nic", offsetof(struct nse_hw_port_stats, rx_lfc_xoff)},
	{"db_rpb_rx_packets", offsetof(struct nse_hw_port_stats, db_rpb_rx_pkt_sum)},
	{"db_rpb_miss_packets", offsetof(struct nse_hw_port_stats, db_rpb_miss_pkt_sum)},
	{"db_rdb_rx_packets", offsetof(struct nse_hw_port_stats, db_rdb_rx_pkt)},
	{"db_rdb_drp_packets", offsetof(struct nse_hw_port_stats, db_rdb_drp_pkt)},
	{"db_rdb_miss_packets", offsetof(struct nse_hw_port_stats, db_rdb_miss_pkt)},
};

#define NSE_NB_HW_PORT_XSTATS (sizeof(nse_hw_port_stats_strings) / \
		sizeof(nse_hw_port_stats_strings[0]))

static int
parse_u32_base10(__rte_unused const char *key, const char *value, void *args)
{
	uint32_t *num = args;
	unsigned long tmp;
	char *tailp;

	if (value == NULL || args == NULL)
		return -EINVAL;

	errno = 0;
	tmp = strtoul(value, &tailp, 10);
	if (*value == '\0' || *tailp != '\0')
		return -EINVAL;

	if (errno == ERANGE || tmp > UINT32_MAX)
		return -ERANGE;

	*num = (uint32_t)tmp;

	return 0;
}

static int
parse_u64_base16(__rte_unused const char *key, const char *value, void *args)
{
	uint64_t *num = args;
	unsigned long tmp;
	char *tailp;

	if (value == NULL || args == NULL)
		return -EINVAL;

	errno = 0;
	tmp = strtoul(value, &tailp, 16);
	if (*value == '\0' || *tailp != '\0')
		return -EINVAL;

	if (errno == ERANGE || tmp > UINT64_MAX)
		return -ERANGE;

	*num = (uint64_t)tmp;

	return 0;
}

static int
parse_bool(__rte_unused const char *key, const char *value, void *args)
{
	bool *enabled = args;
	unsigned long tmp;
	char *tailp;

	if (value == NULL || args == NULL)
		return -EINVAL;

	errno = 0;
	tmp = strtoul(value, &tailp, 10);
	if (*value == '\0' || *tailp != '\0')
		return -EINVAL;

	if (errno == ERANGE || (tmp != 0 && tmp != 1))
		return -EINVAL;

	*enabled = tmp != 0;

	return 0;
}

static int
nse_parse_devargs(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = (struct nse_adapter *)dev->data->dev_private;
	struct rte_devargs *devargs = dev->device->devargs;
	struct rte_kvargs *kvlist = NULL;
	struct nse_hw *hw = &ad->hw;
	int ret = 0, i = 0;

	const struct {
		const char *name;
		arg_handler_t handler;
		void *data;
	} tbl[] = {
		{ NSE_HW_DEBUG_MASK_ARG, parse_u64_base16, &hw->debug_mask },
		{ NSE_TIMEOUT_SCALE_ARG, parse_u32_base10, &hw->devargs.timeout_scale },
		{ NSE_LOOPBACK_MODE_ARG, parse_u32_base10, &hw->devargs.loopback_mode },
		{ NSE_LMAC_PHY_REQ_FEC_ARG, parse_u32_base10, &hw->devargs.req_fec_from_user },
		{ NSE_LMAC_PHY_FORCE_EPHY_FTYPE, parse_u32_base10, &hw->devargs.force_ephy_ftype },
		{ NSE_LAN_TX_USE_CQ_ARG, parse_bool, &hw->devargs.lan_tx_use_cq},
		{ NSE_LAN_TX_USE_CQ_FOR_VF_ARG, parse_bool, &hw->devargs.lan_tx_use_cq_for_vf},
		{ NSE_BYPASS_SCHED_ARG, parse_bool, &hw->devargs.bypass_sched},
		{ NSE_SCH_TREE_SCHEME_ARG, parse_u32_base10, &hw->devargs.sch_tree_scheme},
		{ NSE_LAN_DESC_CACHE_ARG, parse_u32_base10, &hw->devargs.lan_desc_cache},
		{ NSE_LAN_TX_RS_ARG, parse_bool, &hw->devargs.lan_tx_rs},
		{ NSE_ENABLE_AUTO_RESET_ARG, parse_bool, &hw->devargs.auto_reset },
		{ NULL, NULL, NULL }
	};

	/* give some default values */
	hw->debug_mask = 0;
	hw->devargs.timeout_scale = 1;
	hw->devargs.loopback_mode = 0;
	hw->devargs.req_fec_from_user = 1;
	hw->devargs.force_ephy_ftype = 0;
	hw->devargs.lan_tx_use_cq = 1;
	hw->devargs.lan_tx_use_cq_for_vf = 0;
	hw->devargs.bypass_sched = 0;
	hw->devargs.sch_tree_scheme = NSE_SCH_TREE_SCHEME_10_LAYERS;
	hw->devargs.lan_desc_cache = NSE_LAN_DESC_CACHE_RX;
	hw->devargs.lan_tx_rs = 1;
	hw->devargs.auto_reset = 0;

	if (devargs == NULL)
		return 0;

	kvlist = rte_kvargs_parse(devargs->args, nse_valid_devargs);
	if (kvlist == NULL) {
		PMD_INIT_LOG(ERR, "Invalid kvargs key");
		return -EINVAL;
	}

	for (i = 0; tbl[i].name; i++) {
		ret = rte_kvargs_process(kvlist, tbl[i].name,
			tbl[i].handler, tbl[i].data);
		if (ret) {
			PMD_INIT_LOG(ERR, "Invalid kvargs value for %s",
				     tbl[i].name);
			break;
		}
	}

	rte_kvargs_free(kvlist);
	return ret;
}

#define NSE_UPDATE_PF_STATS_ONE_COUNTER(cname) \
	nse_stat_update(new_ps->cname, 64, pf->stat_prev_loaded, \
			&prev_ps->cname, &cur_ps->cname)

static void
nse_pf_stats_update_amber(struct nse_pf *pf)
{
	struct nse_hw_port_stats *new_ps, *prev_ps, *cur_ps;
	int i;

	new_ps = &pf->stats_new;
	prev_ps = &pf->stats_prev;
	cur_ps = &pf->stats;

	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_bytes_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_pkts_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_broadcast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_multicast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_64_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_64_to_127_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_128_to_255_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_256_to_511_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_512_to_1023_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_1024_to_max_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_unicast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_multicast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_broadcast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_underflow_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_bytes_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_pkts_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_lfc);

	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_pkts_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_bytes_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_bytes_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_broadcast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_multicast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_crc_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_runt_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_jabber_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_undersize_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_oversize_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_64_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_64_to_127_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_128_to_255_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_256_to_511_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_512_to_1023_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_1024_to_max_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_unicast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_length_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_out_of_range);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_lfc);

	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_lfc_xoff);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_lfc_xon);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_lfc_xoff);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_lfc_xon);

	for (i = 0; i < 8; i++) {
		NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_pfc_xoff[i]);
		NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_pfc_xon[i]);
		NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_pfc_xoff[i]);
		NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_pfc_xon[i]);
	}

	cur_ps->db_rpb_rx_pkt_sum = 0;
	cur_ps->db_rpb_miss_pkt_sum = 0;

	for (i = 0; i < 8; i++) {
		NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rpb_rx_pkt[i]);
		NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rpb_miss_pkt[i]);

		cur_ps->db_rpb_rx_pkt_sum += cur_ps->db_rpb_rx_pkt[i];
		cur_ps->db_rpb_miss_pkt_sum += cur_ps->db_rpb_miss_pkt[i];
	}

	NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rdb_rx_pkt);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rdb_drp_pkt);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rdb_miss_pkt);

	cur_ps->rx_error = cur_ps->rx_length_error + cur_ps->rx_crc_error +
			   cur_ps->rx_runt_error + cur_ps->rx_jabber_error;

	if (cur_ps->tx_bytes_good_bad > cur_ps->tx_bytes_good)
		cur_ps->tx_bytes_bad = cur_ps->tx_bytes_good_bad -
				       cur_ps->tx_bytes_good;

	if (cur_ps->tx_pkts_good_bad > cur_ps->tx_pkts_good)
		cur_ps->tx_pkts_bad = cur_ps->tx_pkts_good_bad -
				      cur_ps->tx_pkts_good;

	if (cur_ps->tx_broadcast_good_bad > cur_ps->tx_broadcast_good)
		cur_ps->tx_broadcast_bad = cur_ps->tx_broadcast_good_bad -
					   cur_ps->tx_broadcast_good;

	if (cur_ps->tx_multicast_good_bad > cur_ps->tx_multicast_good)
		cur_ps->tx_multicast_bad = cur_ps->tx_multicast_good_bad -
					   cur_ps->tx_multicast_good;

	if (cur_ps->tx_pkts_good > (cur_ps->tx_broadcast_good +
				    cur_ps->tx_multicast_good))
		cur_ps->tx_unicast_good = cur_ps->tx_pkts_good -
					  cur_ps->tx_broadcast_good -
					  cur_ps->tx_multicast_good;

	if (cur_ps->tx_unicast_good_bad > cur_ps->tx_unicast_good)
		cur_ps->tx_unicast_bad = cur_ps->tx_unicast_good_bad -
					 cur_ps->tx_unicast_good;

	cur_ps->rx_pkts_good = cur_ps->rx_broadcast_good +
			       cur_ps->rx_multicast_good +
			       cur_ps->rx_unicast_good;

	if (cur_ps->rx_pkts_good_bad > cur_ps->rx_pkts_good)
		cur_ps->rx_pkts_bad = cur_ps->rx_pkts_good_bad -
				      cur_ps->rx_pkts_good;

	if (cur_ps->rx_bytes_good_bad > cur_ps->rx_bytes_good)
		cur_ps->rx_bytes_bad = cur_ps->rx_bytes_good_bad -
				       cur_ps->rx_bytes_good;

	/* type1 can't calculate, if a rx_pkt is bad, then can not
	 * differentiate if it is BC/MC/UC
	 */
	cur_ps->rx_broadcast_bad = 0;
	cur_ps->rx_multicast_bad = 0;
	cur_ps->rx_unicast_bad = 0;
	cur_ps->rx_unicast_good_bad = cur_ps->rx_unicast_good;
}

static void
nse_pf_stats_update_ms(struct nse_pf *pf)
{
	struct nse_hw_port_stats *new_ps, *prev_ps, *cur_ps;
	int i;

	new_ps = &pf->stats_new;
	prev_ps = &pf->stats_prev;
	cur_ps = &pf->stats;

	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_bytes_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_bytes_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_broadcast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_broadcast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_broadcast_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_multicast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_multicast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_multicast_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_unicast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_unicast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_unicast_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_64_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_64_to_127_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_128_to_255_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_256_to_511_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_512_to_1023_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_1024_to_max_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_lfc);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(tx_pfc);

	cur_ps->tx_pkts_good_bad = cur_ps->tx_broadcast_good_bad +
				   cur_ps->tx_multicast_good_bad +
				   cur_ps->tx_unicast_good_bad;
	cur_ps->tx_pkts_good = cur_ps->tx_broadcast_good +
			       cur_ps->tx_multicast_good +
			       cur_ps->tx_unicast_good;

	if (cur_ps->tx_pkts_good_bad > cur_ps->tx_pkts_good)
		cur_ps->tx_pkts_bad = cur_ps->tx_pkts_good_bad -
				      cur_ps->tx_pkts_good;

	if (cur_ps->tx_bytes_good_bad > cur_ps->tx_bytes_good)
		cur_ps->tx_bytes_bad = cur_ps->tx_bytes_good_bad -
				       cur_ps->tx_bytes_good;

	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_bytes_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_bytes_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_broadcast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_broadcast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_broadcast_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_multicast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_multicast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_multicast_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_unicast_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_unicast_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_unicast_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_crc_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_runt_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_jabber_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_length_error);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_out_of_range);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_oversize_good);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_64_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_64_to_127_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_128_to_255_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_256_to_511_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_512_to_1023_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_1024_to_max_good_bad);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_lfc);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(rx_pfc);

	cur_ps->db_rpb_rx_pkt_sum = 0;
	cur_ps->db_rpb_miss_pkt_sum = 0;

	for (i = 0; i < 9; i++) {
		NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rpb_rx_pkt[i]);
		NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rpb_miss_pkt[i]);

		cur_ps->db_rpb_rx_pkt_sum += cur_ps->db_rpb_rx_pkt[i];
		cur_ps->db_rpb_miss_pkt_sum += cur_ps->db_rpb_miss_pkt[i];
	}

	NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rdb_rx_pkt);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rdb_drp_pkt);
	NSE_UPDATE_PF_STATS_ONE_COUNTER(db_rdb_miss_pkt);

	cur_ps->rx_pkts_good_bad = cur_ps->rx_broadcast_good_bad +
				   cur_ps->rx_multicast_good_bad +
				   cur_ps->rx_unicast_good_bad;
	cur_ps->rx_pkts_good = cur_ps->rx_broadcast_good +
			       cur_ps->rx_multicast_good +
			       cur_ps->rx_unicast_good;

	if (cur_ps->rx_pkts_good_bad > cur_ps->rx_pkts_good)
		cur_ps->rx_pkts_bad = cur_ps->rx_pkts_good_bad -
				      cur_ps->rx_pkts_good;

	if (cur_ps->rx_bytes_good_bad > cur_ps->rx_bytes_good)
		cur_ps->rx_bytes_bad = cur_ps->rx_bytes_good_bad -
				       cur_ps->rx_bytes_good;
}

#undef NSE_UPDATE_PF_STATS_ONE_COUNTER

/**
 * nse_update_pf_stats - Update PF port stats counters
 * @pf: PF whose stats needs to be updated
 */
void
nse_update_pf_stats(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	int status;

	status = nse_get_pf_stats(pf);
	if (status)
		return;

	if (hw->mac_type == NSE_MAC_TYPE_AMBER)
		nse_pf_stats_update_amber(pf);
	else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		nse_pf_stats_update_ms(pf);

	pf->stat_prev_loaded = true;
}

#define NSE_UPDATE_VSI_HW_STATS(cname, width) \
	nse_stat_update(new_hs->cname, width, vsi->hw_stats_prev_loaded, \
			&prev_hs->cname, &cur_hs->cname)

static void
nse_update_vsi_hw_stats(struct nse_vsi *vsi)
{
	struct nse_vsi_hw_stats *new_hs, *prev_hs, *cur_hs;
	int status;

	new_hs = &vsi->hw_stats_new;
	prev_hs = &vsi->hw_stats_prev;
	cur_hs = &vsi->hw_stats;

	memset(new_hs, 0, sizeof(*new_hs));

	/* hw_stats_new will be updated here */
	status = nse_get_vsi_stats(vsi);
	if (status)
		return;

	NSE_UPDATE_VSI_HW_STATS(rx_drop_err, 16);
	NSE_UPDATE_VSI_HW_STATS(rx_drop_no_desc, 16);
	NSE_UPDATE_VSI_HW_STATS(rx_dpkt, 64);
	NSE_UPDATE_VSI_HW_STATS(rx_goct, 64);
	NSE_UPDATE_VSI_HW_STATS(rx_gpkt, 48);
	NSE_UPDATE_VSI_HW_STATS(rx_mpkt, 48);
	NSE_UPDATE_VSI_HW_STATS(rx_bpkt, 48);
	NSE_UPDATE_VSI_HW_STATS(rx_upkt, 48);

	NSE_UPDATE_VSI_HW_STATS(tx_gptc, 48);
	NSE_UPDATE_VSI_HW_STATS(tx_gotc, 64);
	NSE_UPDATE_VSI_HW_STATS(tx_dptc, 48);
	NSE_UPDATE_VSI_HW_STATS(tx_mptc, 48);
	NSE_UPDATE_VSI_HW_STATS(tx_bptc, 48);
	NSE_UPDATE_VSI_HW_STATS(tx_uptc, 48);

	vsi->hw_stats_prev_loaded = true;
}

#undef NSE_UPDATE_VSI_HW_STATS

static void
nse_update_stats(struct nse_pf *pf)
{
	nse_update_pf_stats(pf);
	if (pf->main_vsi)
		nse_update_vsi_hw_stats(pf->main_vsi);
}

static void
nse_update_fdir_stats(struct rte_eth_dev *dev)
{
	struct nse_hw *hw = nse_dev_hw(dev);
	struct nse_pf *pf = nse_dev_pf(dev);
	struct nse_rx_queue *rxq;
	u64 fdir_match = 0;
	u64 fdir_miss = 0;
	u16 nb_rxq;

	for (nb_rxq = 0; nb_rxq < dev->data->nb_rx_queues; nb_rxq++) {
		rxq = dev->data->rx_queues[nb_rxq];
		fdir_match += rxq->stats.qsrc_cnt[NSE_RXD_QSRC_FD];
		fdir_miss += rxq->stats.qsrc_cnt[NSE_RXD_QSRC_RSS];
	}

	pf->stats.fdir_match = fdir_match;
	pf->stats.fdir_miss = fdir_miss;

	nse_debug(hw, NSE_DBG_RCF, "[%s] fdir_match=%ld, rss=%ld",
		  __func__, fdir_match, fdir_miss);
}

static void
nse_clear_sw_stats(struct rte_eth_dev *dev)
{
	struct nse_rx_queue *rxq;
	u16 nb_rxq;

	for (nb_rxq = 0; nb_rxq < dev->data->nb_rx_queues; nb_rxq++) {
		rxq = dev->data->rx_queues[nb_rxq];
		memset(&rxq->stats, 0, sizeof(rxq->stats));
	}
}

/* Get all statistics of a port */
static int
nse_stats_get(struct rte_eth_dev *dev, struct rte_eth_stats *stats,
	      __rte_unused struct eth_queue_stats *qstats)
{
	struct nse_pf *pf = nse_dev_pf(dev);
	struct nse_hw_port_stats *ns;
	struct nse_vsi *vsi;

	/* call read registers - updates values, now write them to struct */
	nse_update_stats(pf);
	nse_update_fdir_stats(dev);

	vsi = pf->main_vsi;
	if (vsi) {
		stats->ipackets = vsi->hw_stats.rx_gpkt;
		stats->ibytes = vsi->hw_stats.rx_goct;
		stats->opackets = vsi->hw_stats.tx_gptc;
		stats->obytes = vsi->hw_stats.tx_gotc;
		stats->imissed = vsi->hw_stats.rx_dpkt;
		stats->oerrors = vsi->hw_stats.tx_dptc;
	}

	ns = &pf->stats;
	/* Rx Errors */
	stats->ierrors = ns->rx_crc_error +
			 ns->rx_oversize_good +
			 ns->rx_undersize_good +
			 ns->rx_jabber_error +
			 ns->rx_length_error +
			 ns->rx_runt_error +
			 ns->rx_out_of_range;

	return 0;
}

/* Reset the statistics */
static int
nse_stats_reset(struct rte_eth_dev *dev)
{
	struct nse_pf *pf = nse_dev_pf(dev);

	/* Clear accumulated counters and reload the hardware baselines. */
	memset(&pf->stats, 0, sizeof(pf->stats));
	pf->stat_prev_loaded = false;

	if (pf->main_vsi) {
		memset(&pf->main_vsi->hw_stats, 0,
		       sizeof(pf->main_vsi->hw_stats));
		pf->main_vsi->hw_stats_prev_loaded = false;
	}

	/* read the stats, reading current register values into offset */
	nse_update_stats(pf);

	nse_clear_sw_stats(dev);

	return 0;
}

static u32
nse_xstats_calc_num(void)
{
	return NSE_NB_VSI_HW_XSTATS + NSE_NB_HW_PORT_XSTATS;
}

static int
nse_xstats_get(struct rte_eth_dev *dev, struct rte_eth_xstat *xstats,
	       unsigned int n)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	struct nse_pf *pf = nse_dev_pf(dev);
	unsigned int count;
	unsigned int i;

	count = nse_xstats_calc_num();
	if (n < count)
		return count;

	nse_update_stats(pf);

	if (!xstats)
		return 0;

	count = 0;

	for (i = 0; i < NSE_NB_VSI_HW_XSTATS; i++) {
		if (vsi)
			xstats[count].value =
				*(u64 *)((char *)&vsi->hw_stats +
					 nse_vsi_hw_stats_strings[i].offset);
		else
			xstats[count].value = 0;

		xstats[count].id = count;
		count++;
	}

	for (i = 0; i < NSE_NB_HW_PORT_XSTATS; i++) {
		xstats[count].value =
			*(u64 *)((char *)&pf->stats +
				 nse_hw_port_stats_strings[i].offset);
		xstats[count].id = count;
		count++;
	}

	return count;
}

static int
nse_xstats_get_names(__rte_unused struct rte_eth_dev *dev,
		     struct rte_eth_xstat_name *xstats_names,
		     unsigned int limit)
{
	unsigned int count = 0;
	unsigned int i;

	if (!xstats_names)
		return nse_xstats_calc_num();

	for (i = 0; i < NSE_NB_VSI_HW_XSTATS && count < limit; i++) {
		strlcpy(xstats_names[count].name,
			nse_vsi_hw_stats_strings[i].name,
			sizeof(xstats_names[count].name));
		count++;
	}

	for (i = 0; i < NSE_NB_HW_PORT_XSTATS && count < limit; i++) {
		strlcpy(xstats_names[count].name,
			nse_hw_port_stats_strings[i].name,
			sizeof(xstats_names[count].name));
		count++;
	}

	return count;
}

static int
nse_init_mac_address(struct rte_eth_dev *dev)
{
	struct nse_hw *hw = nse_dev_hw(dev);

	if (!rte_is_unicast_ether_addr((struct rte_ether_addr *)hw->port_info->mac.lan_addr)) {
		PMD_INIT_LOG(ERR, "Invalid MAC address");
		return -EINVAL;
	}

	rte_ether_addr_copy((struct rte_ether_addr *)hw->port_info->mac.lan_addr,
			    (struct rte_ether_addr *)hw->port_info->mac.perm_addr);

	dev->data->mac_addrs = rte_zmalloc(NULL,
					   sizeof(struct rte_ether_addr) *
					   NSE_MAIN_VSI_NUM_MACADDR_MAX, 0);
	if (!dev->data->mac_addrs) {
		PMD_INIT_LOG(ERR,
			     "Failed to allocate memory to store mac address");
		return -ENOMEM;
	}
	/* store it to dev data */
	rte_ether_addr_copy((struct rte_ether_addr *)hw->port_info->mac.lan_addr,
			    &dev->data->mac_addrs[0]);
	return 0;
}

/* Find out specific MAC filter */
static struct nse_mac_filter *
nse_find_mac_filter(struct nse_vsi *vsi, struct rte_ether_addr *macaddr)
{
	struct nse_mac_filter *f;

	TAILQ_FOREACH(f, &vsi->main_vsi_mac_list, next) {
		if (ether_addr_equal(macaddr, &f->mac_info.mac_addr))
			return f;
	}

	return NULL;
}

static int
nse_add_mac_filter(struct nse_vsi *vsi, struct rte_ether_addr *mac_addr)
{
	char mac_addr_str[RTE_ETHER_ADDR_FMT_SIZE];
	struct nse_mac_filter *f = NULL;
	struct nse_hw *hw = vsi->hw;
	int ret = 0, status;

	if (vsi->type != NSE_VSI_PF) {
		nse_err(hw, "[%s] this func only for PF-main-VSI, not vsi_type=%d, idx=%d",
			__func__, (int)vsi->type, vsi->idx);
		return -EINVAL;
	}

	rte_ether_format_addr(mac_addr_str, RTE_ETHER_ADDR_FMT_SIZE, mac_addr);

	/* If it's added and configured, return */
	f = nse_find_mac_filter(vsi, mac_addr);
	if (f) {
		PMD_DRV_LOG(INFO, "This MAC filter for %s already exists.", mac_addr_str);
		return 0;
	}

	f = rte_zmalloc(NULL, sizeof(*f), 0);
	if (!f) {
		PMD_DRV_LOG(ERR, "failed to allocate memory");
		ret = -ENOMEM;
		goto out;
	}

	/* Add the mac */
	status = nse_fltr_add_mac(vsi, mac_addr->addr_bytes, NSE_FWD_TO_VSI);
	if (status == NSE_ERR_ALREADY_EXISTS) {
		nse_debug(hw, NSE_DBG_SW, "[%s] filter for MAC %s already exists",
			  __func__, mac_addr_str);
	} else if (status) {
		PMD_DRV_LOG(ERR, "Failed to add MAC filter");
		ret = -EINVAL;
		goto out;
	}

	ether_addr_copy(&f->mac_info.mac_addr, mac_addr);
	TAILQ_INSERT_TAIL(&vsi->main_vsi_mac_list, f, next);
	vsi->main_vsi_mac_num++;

	ret = 0;

out:
	if (ret && f)
		rte_free(f);

	return ret;
}

static int
nse_remove_mac_filter(struct nse_vsi *vsi, struct rte_ether_addr *mac_addr)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_mac_filter *f;
	int status;

	if (vsi->type != NSE_VSI_PF) {
		nse_err(hw, "[%s] this func only for PF-main-VSI, not vsi_type=%d, idx=%d",
			__func__, (int)vsi->type, vsi->idx);
		return -EINVAL;
	}

	/* Can't find it, return an error */
	f = nse_find_mac_filter(vsi, mac_addr);
	if (!f)
		return 0;

	/* remove the mac filter */
	status = nse_fltr_remove_mac(vsi, (const u8 *)mac_addr->addr_bytes,
				     NSE_FWD_TO_VSI);
	if (status && status != NSE_ERR_DOES_NOT_EXIST) {
		PMD_DRV_LOG(ERR, "Failed to remove MAC filter");
		return -EINVAL;
	}

	/* Remove the mac addr from mac list */
	TAILQ_REMOVE(&vsi->main_vsi_mac_list, f, next);
	rte_free(f);
	vsi->main_vsi_mac_num--;

	return 0;
}

static int
nse_macaddr_set(struct rte_eth_dev *dev, struct rte_ether_addr *mac_addr)
{
	struct nse_hw *hw = nse_dev_hw(dev);
	struct nse_pf *pf = nse_dev_pf(dev);
	struct nse_vsi *vsi = pf->main_vsi;
	struct nse_mac_filter *f;
	u8 flags = 0;
	int status;
	int ret;

	if (!is_valid_ether_addr(mac_addr)) {
		PMD_DRV_LOG(ERR, "Tried to set invalid MAC address.");
		return -EINVAL;
	}

	nse_info(hw, "[%s]: Start to set mac addr(" ETHER_ADDR_PRT_FMT ")",
		 __func__, ETHER_ADDR_BYTES(mac_addr));

	TAILQ_FOREACH(f, &vsi->main_vsi_mac_list, next) {
		if (ether_addr_equal(&pf->dev_addr, &f->mac_info.mac_addr))
			break;
	}

	if (f) {
		ret = nse_remove_mac_filter(vsi, &f->mac_info.mac_addr);
		if (ret) {
			PMD_DRV_LOG(ERR, "Failed to delete mac filter, ret=%d", ret);
			return -EIO;
		}
	}

	ret = nse_add_mac_filter(vsi, mac_addr);
	if (ret) {
		PMD_DRV_LOG(ERR, "Failed to add mac filter, ret=%d", ret);
		return -EIO;
	}

	ether_addr_copy(&pf->dev_addr, mac_addr);

	flags = NSE_AQC_MAN_MAC_WFLAG_UPDATE_LMAC_ADDR;
	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_MISC_SUPPORT_WOL))
		flags |= NSE_AQC_MAN_MAC_WFLAG_UPDATE_WOL_ADDR;

	status = nse_aq_manage_mac_write(hw, mac_addr->addr_bytes, flags, 0);
	if (status)
		PMD_DRV_LOG(ERR, "Failed to set manage mac, status=%d", status);

	return 0;
}

/* Add a MAC address, and update filters */
static int
nse_macaddr_add(struct rte_eth_dev *dev, struct rte_ether_addr *mac_addr,
		__rte_unused u32 index, __rte_unused u32 pool)
{
	struct nse_pf *pf = nse_dev_pf(dev);
	struct nse_vsi *vsi = pf->main_vsi;
	int ret;

	if (!is_valid_ether_addr(mac_addr))
		return -EINVAL;

	ret = nse_add_mac_filter(vsi, mac_addr);
	if (ret)
		PMD_DRV_LOG(ERR, "Failed to add MAC filter, ret=%d", ret);

	return ret;
}

/* Remove a MAC address, and update filters */
static void
nse_macaddr_remove(struct rte_eth_dev *dev, u32 index)
{
	struct rte_eth_dev_data *data = dev->data;
	struct nse_pf *pf = nse_dev_pf(dev);
	struct nse_vsi *vsi = pf->main_vsi;
	struct rte_ether_addr *macaddr;
	int ret;

	macaddr = &data->mac_addrs[index];
	ret = nse_remove_mac_filter(vsi, macaddr);
	if (ret)
		PMD_DRV_LOG(ERR, "Failed to remove MAC filter, ret=%d", ret);
}

static int
nse_set_mc_addr_list(struct rte_eth_dev *dev,
		     struct rte_ether_addr *mc_addr_set, u32 nb_mc_addr)
{
	u32 nb_old = 0, removed = 0, added = 0;
	struct rte_ether_addr *old_addrs = NULL;
	struct nse_pf *pf = nse_dev_pf(dev);
	struct nse_vsi *vsi = pf->main_vsi;
	struct nse_mac_filter *f;
	int ret, rollback_ret;
	u32 i;

	if (nb_mc_addr > NSE_MAIN_VSI_NUM_MACADDR_MAX)
		return -ENOSPC;
	if (nb_mc_addr != 0 && mc_addr_set == NULL)
		return -EINVAL;

	for (i = 0; i < nb_mc_addr; i++) {
		if (!is_multicast_ether_addr(&mc_addr_set[i]) ||
		    is_broadcast_ether_addr(&mc_addr_set[i]))
			return -EINVAL;
	}

	if (vsi->main_vsi_mac_num != 0) {
		old_addrs = rte_malloc(NULL,
				       sizeof(*old_addrs) * vsi->main_vsi_mac_num, 0);
		if (old_addrs == NULL)
			return -ENOMEM;
	}

	TAILQ_FOREACH(f, &vsi->main_vsi_mac_list, next) {
		if (is_multicast_ether_addr(&f->mac_info.mac_addr) &&
		    !is_broadcast_ether_addr(&f->mac_info.mac_addr))
			ether_addr_copy(&old_addrs[nb_old++],
					&f->mac_info.mac_addr);
	}

	/* Replace the multicast list, preserving unicast and broadcast filters. */
	for (; removed < nb_old; removed++) {
		ret = nse_remove_mac_filter(vsi, &old_addrs[removed]);
		if (ret)
			goto rollback;
	}

	for (; added < nb_mc_addr; added++) {
		ret = nse_add_mac_filter(vsi, &mc_addr_set[added]);
		if (ret)
			goto rollback;
	}

	rte_free(old_addrs);
	return 0;

rollback:
	while (added != 0) {
		rollback_ret = nse_remove_mac_filter(vsi, &mc_addr_set[--added]);
		if (rollback_ret)
			PMD_DRV_LOG(ERR, "Failed to roll back multicast addition: %d",
				    rollback_ret);
	}
	while (removed != 0) {
		rollback_ret = nse_add_mac_filter(vsi, &old_addrs[--removed]);
		if (rollback_ret)
			PMD_DRV_LOG(ERR, "Failed to roll back multicast removal: %d",
				    rollback_ret);
	}

	rte_free(old_addrs);
	return ret;
}

/* Find out specific VLAN filter */
static struct nse_vlan_filter *
nse_find_vlan_filter(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_vlan_filter *f;

	TAILQ_FOREACH(f, &vsi->main_vsi_vlan_list, next) {
		if (vlan->tpid == f->vlan_info.vlan.tpid &&
		    vlan->vid == f->vlan_info.vlan.vid)
			return f;
	}

	return NULL;
}

static int
nse_add_vlan_filter(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_vsi_vlan_ops *vlan_ops;
	struct nse_hw *hw = vsi->hw;
	struct nse_vlan_filter *f;
	int ret = 0;

	if (vsi->type != NSE_VSI_PF) {
		nse_err(hw, "[%s] this func only for PF-main-VSI, not vsi_type=%d, idx=%d",
			__func__, (int)vsi->type, vsi->idx);
		return -EINVAL;
	}

	if (!nse_validate_vlan(vsi, vlan))
		return -EINVAL;

	if (vlan->vid > RTE_ETHER_MAX_VLAN_ID)
		return -EINVAL;

	/* If it's added and configured, return. */
	f = nse_find_vlan_filter(vsi, vlan);
	if (f) {
		PMD_DRV_LOG(INFO, "This VLAN filter already exists.");
		return 0;
	}

	if (!vsi->vlan_anti_spoof_on && !vsi->vlan_filter_on)
		return 0;

	f = rte_zmalloc(NULL, sizeof(*f), 0);
	if (!f) {
		PMD_DRV_LOG(ERR, "failed to allocate memory");
		return -ENOMEM;
	}

	vlan_ops = nse_get_compat_vsi_vlan_ops(vsi);

	/* Add the vlan */
	ret = vlan_ops->add_vlan(vsi, vlan);
	if (ret) {
		PMD_DRV_LOG(ERR, "Failed to add VLAN filter, ret=%d", ret);
		rte_free(f);
		return ret;
	}

	f->vlan_info.vlan.tpid = vlan->tpid;
	f->vlan_info.vlan.vid = vlan->vid;
	TAILQ_INSERT_TAIL(&vsi->main_vsi_vlan_list, f, next);
	vsi->main_vsi_vlan_num++;

	return 0;
}

static int
nse_remove_vlan_filter(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_vsi_vlan_ops *vlan_ops;
	struct nse_hw *hw = vsi->hw;
	struct nse_vlan_filter *f;
	int ret;

	if (vsi->type != NSE_VSI_PF) {
		nse_err(hw, "[%s] this func only for PF-main-VSI, not vsi_type=%d, idx=%d",
			__func__, (int)vsi->type, vsi->idx);
		return -EINVAL;
	}

	if (!nse_validate_vlan(vsi, vlan))
		return -EINVAL;

	if (vlan->vid > RTE_ETHER_MAX_VLAN_ID)
		return -EINVAL;

	/* Can't find it, return an error */
	f = nse_find_vlan_filter(vsi, vlan);
	if (!f)
		return -ENOENT;

	vlan_ops = nse_get_compat_vsi_vlan_ops(vsi);

	ret = vlan_ops->del_vlan(vsi, vlan);
	if (ret) {
		PMD_DRV_LOG(ERR, "Failed to remove VLAN filter, ret=%d", ret);
		return -EINVAL;
	}

	/* Remove the vlan id from vlan list */
	TAILQ_REMOVE(&vsi->main_vsi_vlan_list, f, next);
	rte_free(f);
	vsi->main_vsi_vlan_num--;

	return 0;
}

static int
nse_vlan_filter_set(struct rte_eth_dev *dev, uint16_t vlan_id, int on)
{
	struct nse_vlan vlan = NSE_VLAN(RTE_ETHER_TYPE_VLAN, vlan_id, 0);
	struct nse_pf *pf = nse_dev_pf(dev);
	struct nse_vsi *vsi = pf->main_vsi;
	int ret;

	PMD_INIT_FUNC_TRACE();

	/**
	 * Vlan 0 is the generic filter for untagged packets
	 * and can't be removed or added by user.
	 */
	if (vlan_id == 0)
		return 0;

	if (on) {
		ret = nse_add_vlan_filter(vsi, &vlan);
		if (ret)
			PMD_DRV_LOG(ERR, "Failed to add vlan filter, ret=%d", ret);
	} else {
		ret = nse_remove_vlan_filter(vsi, &vlan);
		if (ret)
			PMD_DRV_LOG(ERR, "Failed to remove vlan filter, ret=%d", ret);
	}

	return ret;
}

/* Configure vlan filter on or off */
static int
nse_vsi_config_vlan_filter(struct nse_vsi *vsi, bool on)
{
	struct nse_vsi_vlan_ops *vlan_ops = nse_get_compat_vsi_vlan_ops(vsi);
	struct nse_hw *hw = vsi->hw;
	int ret;

	if (on)
		ret = vlan_ops->ena_rx_filtering(vsi);
	else
		ret = vlan_ops->dis_rx_filtering(vsi);

	if (ret) {
		nse_err(hw, "[%s] FAIL: %s(vsi idx=%d)",
			__func__, on ? "ena_rx_filtering" : "dis_rx_filtering",
			vsi->idx);
		return -EIO;
	}

	/* consist with other drivers, allow untagged packet when vlan filter on */
	if (on)
		ret = nse_vsi_add_vlan_zero(vsi);
	else
		ret = nse_vsi_del_vlan_zero(vsi);

	return ret;
}

static int
nse_vsi_config_vlan_outer_stripping(struct nse_vsi *vsi, bool ena)
{
	int ret;

	if (ena)
		ret = nse_vsi_ena_outer_stripping(vsi,
						  vsi->pf->stag_ethertype);
	else
		ret = nse_vsi_dis_outer_stripping(vsi);

	return ret;
}

static int
nse_vsi_config_vlan_inner_stripping(struct nse_vsi *vsi, bool ena)
{
	int ret;

	if (ena)
		ret = nse_vsi_ena_inner_stripping(vsi, ETH_P_8021Q);
	else
		ret = nse_vsi_dis_inner_stripping(vsi);

	return ret;
}

static int
nse_vlan_offload_set(struct rte_eth_dev *dev, int mask)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	struct rte_eth_rxmode *rxmode;
	int ret;

	rxmode = &dev->data->dev_conf.rxmode;

	if (mask & RTE_ETH_VLAN_FILTER_MASK) {
		if (rxmode->offloads & RTE_ETH_RX_OFFLOAD_VLAN_FILTER)
			ret = nse_vsi_config_vlan_filter(vsi, true);
		else
			ret = nse_vsi_config_vlan_filter(vsi, false);
		if (ret)
			return ret;
	}

	if (mask & RTE_ETH_VLAN_STRIP_MASK) {
		if (rxmode->offloads & RTE_ETH_RX_OFFLOAD_VLAN_STRIP)
			ret = nse_vsi_config_vlan_outer_stripping(vsi, true);
		else
			ret = nse_vsi_config_vlan_outer_stripping(vsi, false);
		if (ret)
			return ret;
	}

	if (mask & RTE_ETH_QINQ_STRIP_MASK) {
		if (rxmode->offloads & RTE_ETH_RX_OFFLOAD_QINQ_STRIP)
			ret = nse_vsi_config_vlan_inner_stripping(vsi, true);
		else
			ret = nse_vsi_config_vlan_inner_stripping(vsi, false);
		if (ret)
			return ret;
	}

	return 0;
}

static int
nse_vlan_pvid_set(struct rte_eth_dev *dev, uint16_t pvid, int on)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	struct rte_eth_dev_data *data = dev->data;
	struct nse_vlan port_vlan = { 0 };
	struct nse_hw *hw = nse_dev_hw(dev);
	int ret = 0;

	if (!nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_TDM_SUPPORT_PVID)) {
		nse_err(hw, "[%s] BAD: this mac_type does not support port-based VLAN",
			__func__);
		return -ENOTSUP;
	}

	if (on) {
		if (!pvid)
			return -EINVAL;

		port_vlan.tpid = vsi->pf->stag_ethertype;
		port_vlan.vid = pvid;
		port_vlan.prio = 0;

		ret = nse_vsi_set_outer_port_vlan(vsi, &port_vlan);
		if (ret) {
			nse_err(hw, "[%s] FAIL: vsi_set_outer_port_vlan(), ret=%d",
				__func__, ret);
			return ret;
		}

		vsi->vlan_tx_flag = NSE_VLAN_TX_FLAG_TAG_LOC_L2TAG1;

		if (data->dev_conf.rxmode.offloads &
		    (RTE_ETH_RX_OFFLOAD_VLAN_STRIP | RTE_ETH_RX_OFFLOAD_QINQ_STRIP))
			nse_vsi_ena_inner_stripping(vsi, ETH_P_8021Q);
		else
			nse_vsi_dis_inner_stripping(vsi);

		if (data->dev_conf.txmode.offloads &
		    (RTE_ETH_TX_OFFLOAD_VLAN_INSERT | RTE_ETH_TX_OFFLOAD_QINQ_INSERT))
			nse_vsi_ena_inner_insertion(vsi, ETH_P_8021Q);
	} else {
		/* this is a trick before calling the following functions .... */
		vsi->info.stag_port_based = 0;
		vsi->info.stag_port_based_tci = 0;

		if (data->dev_conf.rxmode.offloads &
		    (RTE_ETH_RX_OFFLOAD_VLAN_STRIP | RTE_ETH_RX_OFFLOAD_QINQ_STRIP)) {
			nse_vsi_ena_outer_stripping(vsi, vsi->pf->stag_ethertype);

			if (data->dev_conf.rxmode.offloads &
			    RTE_ETH_RX_OFFLOAD_QINQ_STRIP)
				nse_vsi_ena_inner_stripping(vsi, ETH_P_8021Q);
		} else {
			nse_vsi_dis_outer_stripping(vsi);
			nse_vsi_dis_inner_stripping(vsi);
		}

		if (data->dev_conf.txmode.offloads &
		    (RTE_ETH_TX_OFFLOAD_VLAN_INSERT | RTE_ETH_TX_OFFLOAD_QINQ_INSERT)) {
			nse_vsi_ena_outer_insertion(vsi, vsi->pf->stag_ethertype);

			vsi->vlan_tx_flag = NSE_VLAN_TX_FLAG_TAG_LOC_L2TAG2;

			if (data->dev_conf.txmode.offloads &
			    RTE_ETH_TX_OFFLOAD_QINQ_INSERT)
				nse_vsi_ena_inner_insertion(vsi, ETH_P_8021Q);
		} else {
			nse_vsi_dis_outer_insertion(vsi);
			nse_vsi_dis_inner_insertion(vsi);
		}
	}

	return ret;
}

static int
nse_rss_reta_update(struct rte_eth_dev *dev,
		    struct rte_eth_rss_reta_entry64 *reta_conf,
		    u16 reta_size)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	u16 idx, shift, i;
	int ret;

	if (reta_size != vsi->rss_lut_size_aligned) {
		PMD_DRV_LOG(ERR,
			    "The size of hash lookup table configured (%u) doesn't "
			    "match the number the device can support (%u)",
			    reta_size, vsi->rss_lut_size_aligned);
		return -EINVAL;
	}

	for (i = 0; i < reta_size; i++) {
		idx = i / RTE_ETH_RETA_GROUP_SIZE;
		shift = i % RTE_ETH_RETA_GROUP_SIZE;
		if ((reta_conf[idx].mask & (1ULL << shift)) &&
		    (reta_conf[idx].reta[shift] < vsi->num_rxq))
			vsi->rss_lut[i] = reta_conf[idx].reta[shift];
	}

	ret = nse_rss_set_lut(vsi, vsi->rss_lut, vsi->rss_lut_size_aligned);

	return ret;
}

static int
nse_rss_reta_query(struct rte_eth_dev *dev,
		   struct rte_eth_rss_reta_entry64 *reta_conf,
		   u16 reta_size)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	u16 i, lut_size = vsi->rss_lut_size_aligned;
	u16 idx, shift;
	u16 *lut;
	int ret;

	if (reta_size != lut_size) {
		PMD_DRV_LOG(ERR,
			    "The size of hash lookup table configured (%u) doesn't "
			    "match the number hardware can support (%u)",
			    reta_size, lut_size);
		return -EINVAL;
	}

	lut = rte_zmalloc(NULL, sizeof(u16) * reta_size, 0);
	if (!lut) {
		PMD_DRV_LOG(ERR, "No memory can be allocated");
		return -ENOMEM;
	}

	ret = nse_rss_get_lut(vsi, lut, reta_size);
	if (ret)
		goto out;

	for (i = 0; i < reta_size; i++) {
		idx = i / RTE_ETH_RETA_GROUP_SIZE;
		shift = i % RTE_ETH_RETA_GROUP_SIZE;
		if (reta_conf[idx].mask & (1ULL << shift))
			reta_conf[idx].reta[shift] = lut[i];
	}

out:
	rte_free(lut);

	return ret;
}

static int
nse_rss_hash_update(struct rte_eth_dev *dev,
		    struct rte_eth_rss_conf *rss_conf)
{
	struct nse_pf *pf = nse_dev_pf(dev);
	struct nse_hw *hw = nse_dev_hw(dev);
	struct nse_vsi *vsi = pf->main_vsi;
	int ret;

	nse_debug(hw, NSE_DBG_RCF,
		  "[%s] rss_conf -> key_len=%d, rss_hf=0x%" PRIx64,
		  __func__, rss_conf->rss_key_len, rss_conf->rss_hf);

	/* set hash key */
	if (rss_conf->rss_key_len != 0) {
		if (rss_conf->rss_key_len != NSE_RSS_KEY_SIZE) {
			PMD_DRV_LOG(ERR, "Invalid key length %u",
				    rss_conf->rss_key_len);
			return -EINVAL;
		}

		ret = nse_rss_set_key(vsi, rss_conf->rss_key);
		if (ret) {
			PMD_DRV_LOG(ERR, "FAIL: rss_set_key(), ret=%d", ret);
			return ret;
		}

		memcpy(vsi->rss_key, rss_conf->rss_key, vsi->rss_key_size);
	}

	/* RSS hash configuration */
	ret = nse_rss_set_hf(vsi, rss_conf->rss_hf);
	if (ret)
		PMD_DRV_LOG(ERR, "FAIL: rss_set_hf(), ret=%d", ret);

	return ret;
}

static int
nse_rss_hash_conf_get(struct rte_eth_dev *dev,
		      struct rte_eth_rss_conf *rss_conf)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	int ret;

	ret = nse_rss_get_key(vsi, rss_conf->rss_key);
	if (ret)
		return ret;

	rss_conf->rss_key_len = NSE_RSS_KEY_SIZE;
	rss_conf->rss_hf = vsi->rss_hf;

	return 0;
}

static int
nse_dev_udp_tunnel_port_add(struct rte_eth_dev *dev,
			    struct rte_eth_udp_tunnel *udp_tunnel)
{
	struct nse_aqc_psr_set_ctrl psr_cmd_buf;
	struct nse_hw *hw = nse_dev_hw(dev);
	struct nse_pf *pf = nse_dev_pf(dev);
	u16 port;
	int ret = 0;

	if (udp_tunnel == NULL)
		return -EINVAL;

	port = udp_tunnel->udp_port;

	memset(&psr_cmd_buf, 0, sizeof(psr_cmd_buf));

	psr_cmd_buf.flags = cpu_to_le32(NSE_AQC_PSR_SET_CTRL_FLAG_RPSR |
					NSE_AQC_PSR_SET_CTRL_FLAG_TPSR);
	psr_cmd_buf.dis_or_en = 0; /* dis = 0 */
	psr_cmd_buf.port_or_etype = cpu_to_le16(port);

	switch (udp_tunnel->prot_type) {
	case RTE_ETH_TUNNEL_TYPE_VXLAN:
		if (pf->vxlan_port == port)
			return ret;

		if (pf->vxlan_port) {
			PMD_DRV_LOG(ERR,
				    "VXLAN port %d set, not adding port %d",
				    pf->vxlan_port, port);
			return -EBUSY;
		}

		psr_cmd_buf.ctrl_type = NSE_AQC_PSR_CTRL_TYPE_VXLAN_UDP;

		if (nse_aq_psr_set_ctrl(hw, &psr_cmd_buf)) {
			PMD_DRV_LOG(ERR, "VXLAN port %d fails to set", port);
			return -EIO;
		}

		pf->vxlan_port = port;
		break;
	case RTE_ETH_TUNNEL_TYPE_GENEVE:
		if (pf->geneve_port == port)
			return ret;

		if (pf->geneve_port) {
			PMD_DRV_LOG(ERR,
				    "GENEVE port %d set, not adding port %d",
				    pf->geneve_port, port);
			return -EBUSY;
		}

		psr_cmd_buf.ctrl_type = NSE_AQC_PSR_CTRL_TYPE_GENEVE_UDP;

		if (nse_aq_psr_set_ctrl(hw, &psr_cmd_buf)) {
			PMD_DRV_LOG(ERR, "GENEVE port %d fails to set", port);
			return -EIO;
		}

		pf->geneve_port = port;
		break;
	default:
		PMD_DRV_LOG(ERR, "Invalid tunnel type");
		ret = -EINVAL;
		break;
	}

	return ret;
}

static int
nse_dev_udp_tunnel_port_del(struct rte_eth_dev *dev,
			    struct rte_eth_udp_tunnel *udp_tunnel)
{
	struct nse_aqc_psr_set_ctrl psr_cmd_buf;
	struct nse_hw *hw = nse_dev_hw(dev);
	struct nse_pf *pf = nse_dev_pf(dev);
	u16 port;
	int ret = 0;

	if (udp_tunnel == NULL)
		return -EINVAL;

	port = udp_tunnel->udp_port;

	memset(&psr_cmd_buf, 0, sizeof(psr_cmd_buf));

	psr_cmd_buf.flags = cpu_to_le32(NSE_AQC_PSR_SET_CTRL_FLAG_RPSR |
					NSE_AQC_PSR_SET_CTRL_FLAG_TPSR);
	psr_cmd_buf.dis_or_en = 1; /* dis = 1 */
	psr_cmd_buf.port_or_etype = cpu_to_le16(port);

	switch (udp_tunnel->prot_type) {
	case RTE_ETH_TUNNEL_TYPE_VXLAN:
		if (pf->vxlan_port != port) {
			PMD_DRV_LOG(ERR, "VXLAN port %d not found", port);
			return -EINVAL;
		}

		psr_cmd_buf.ctrl_type = NSE_AQC_PSR_CTRL_TYPE_VXLAN_UDP;

		if (nse_aq_psr_set_ctrl(hw, &psr_cmd_buf))
			PMD_DRV_LOG(ERR, "VXLAN port %d fails to unset", port);

		pf->vxlan_port = 0; /* even fails, clear to 0 */
		break;
	case RTE_ETH_TUNNEL_TYPE_GENEVE:
		if (pf->geneve_port != port) {
			PMD_DRV_LOG(ERR, "GENEVE port %d not found", port);
			return -EINVAL;
		}

		psr_cmd_buf.ctrl_type = NSE_AQC_PSR_CTRL_TYPE_GENEVE_UDP;

		if (nse_aq_psr_set_ctrl(hw, &psr_cmd_buf))
			PMD_DRV_LOG(ERR, "GENEVE port %d fails to unset", port);

		pf->geneve_port = 0; /* even fails, clear to 0 */
		break;
	default:
		PMD_DRV_LOG(ERR, "Invalid tunnel type");
		ret = -EINVAL;
		break;
	}

	return ret;
}

void
nse_set_no_poll(struct nse_hw *hw, bool link_change)
{
	hw->no_poll = (link_change && !hw->link_up) ||
		      hw->high_reset_ongoing ||
		      nse_is_reset_in_progress(hw) ||
		      nse_is_bit_set(NSE_RESET_STATE_PREPARED_FOR_RESET,
				     hw->reset_state) ||
		      nse_is_bit_set(NSE_RESET_STATE_IN_AUTO_RESET_REBUILD,
				     hw->reset_state);

	nse_debug(hw, NSE_DBG_SYS,
		  "[%s] no_poll=%d, link_up=%d, reset_in_progress=%d, "
		  "prepared_for_reset=%d, auto_reset_rebuild=%d",
		  __func__,
		  hw->no_poll, hw->link_up,
		  nse_is_reset_in_progress(hw),
		  nse_is_bit_set(NSE_RESET_STATE_PREPARED_FOR_RESET,
				 hw->reset_state),
		  nse_is_bit_set(NSE_RESET_STATE_IN_AUTO_RESET_REBUILD,
				 hw->reset_state));
}

void
nse_pf_enable_irq0(struct nse_pf *pf)
{
	struct nse_hw *hw = &pf->adapter->hw;
	u32 val;

	/* reset the registers */
	wr32(hw, NSE_REG_OICR_ENA, 0); /* disable all first */
	wr32(hw, NSE_REG_OICR, 0xFFFFFFFF); /* write one to clear */
	nse_flush(hw);

	val = (NSE_REG_OICR_CORE_RESET |
	       NSE_REG_OICR_OVERHEAT |
	       NSE_REG_OICR_REG_TIMEOUT |
	       NSE_REG_OICR_HI_INT |
	       NSE_REG_OICR_ME_INT |
	       NSE_REG_OICR_LO_INT |
	       NSE_REG_OICR_PCORE_EVENT |
	       NSE_REG_OICR_TSC_REKEY |
	       NSE_REG_OICR_FDIR |
	       NSE_REG_OICR_HMC_ERR |
	       NSE_REG_OICR_PEC_WDT |
	       NSE_REG_OICR_MAL_DETECT);

	pf->oicr_ena = val;

	wr32(hw, NSE_REG_OICR_ENA, val);
	wr32(hw, NSE_REG_OICR_MASK, ~val); /* unmask all ENA, mask !ENA */
	nse_flush(hw);

	val = NSE_REG_OICR_CTL_MSIX_INDEX_S(pf->misc_irq_idx) |
	      NSE_REG_OICR_CTL_CAUSE_ENA;
	wr32(hw, NSE_REG_OICR_CTL, val);

	val = NSE_REG_PMBX_CTL_MSIX_IDX(pf->misc_irq_idx) |
	      NSE_REG_PMBX_CTL_CAUSE_EN |
	      NSE_REG_PMBX_CTL_PF_IDX_S(hw->pcore_pf_id);
	wr32(hw, NSE_REG_PMBX_CTL, val);
	nse_flush(hw);

	wr32(hw, NSE_REG_INT_DYN_CTLN(pf->misc_irq_idx),
	     NSE_REG_INT_DYN_CTLN_CLEARPBA | NSE_REG_INT_DYN_CTLN_INTMSK_VLD);
	nse_flush(hw);
}

void
nse_pf_disable_irq0(struct nse_pf *pf)
{
	struct nse_hw *hw = &pf->adapter->hw;

	/* Disable all interrupt types */
	wr32(hw, NSE_REG_INT_DYN_CTLN(pf->misc_irq_idx),
	     NSE_REG_INT_DYN_CTLN_WB_ON_ITR |
	     NSE_REG_INT_DYN_CTLN_INTMSK_VLD |
	     NSE_REG_INT_DYN_CTLN_INTMSK);

	nse_flush(hw);
}

static void
nse_init_interrupt_irqvec(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	u32 i;
	u32 regval;
	u32 itr;

	nse_ftrace(hw, NSE_DBG_SYS);

	itr = nse_calc_itr_interval(NSE_ITR_INTERVAL_DEFAULT);

	regval = (NSE_REG_INT_DYN_CTLN_INTMSK_VLD |
		  NSE_REG_INT_DYN_CTLN_INTMSK |
		  NSE_REG_INT_DYN_CTLN_CLEARPBA |
		  NSE_REG_INT_DYN_CTLN_ITR_VALID |
		  NSE_REG_INT_DYN_CTLN_ITR_INTERVAL_S(itr) |
		  NSE_REG_INT_DYN_CTLN_WB_ON_ITR);

	for (i = 0; i < pf->irq_space_size; i++)
		wr32(hw, NSE_REG_INT_DYN_CTLN(i), regval);
}

static void
nse_interrupt_handler(void *param)
{
	struct rte_eth_dev *dev = param;
	u32 oicr, oicr_ena, oicr_remain;
	struct nse_hw *hw;
	struct nse_pf *pf;

	hw = nse_dev_hw(dev);
	pf = nse_dev_pf(dev);

	/* Disable interrupt */
	nse_pf_disable_irq0(pf);

	/* read out interrupt causes */
	oicr = rd32(hw, NSE_REG_OICR);
	oicr_ena = rd32(hw, NSE_REG_OICR_ENA);

	if (oicr_ena != pf->oicr_ena) {
		nse_warn(hw, "configuration mismatch between OICR_ENA register and pf->oicr_ena");
		nse_warn(hw, "\t OICR_ENA register: %X", oicr_ena);
		nse_warn(hw, "\t pf->oicr_ena: %X", pf->oicr_ena);
	}

	if (oicr & (NSE_REG_OICR_HI_INT | NSE_REG_OICR_ME_INT |
		    NSE_REG_OICR_LO_INT)) {
		oicr_ena &= ~(NSE_REG_OICR_HI_INT | NSE_REG_OICR_ME_INT |
			      NSE_REG_OICR_LO_INT);

		if (oicr & NSE_REG_OICR_HI_INT)
			nse_err(hw,
				"[%s] receive HI_INT, expect FW should start high-reset flow soon",
				__func__);
		if (oicr & NSE_REG_OICR_ME_INT)
			nse_info(hw, "[%s] receive ME_INT, can ignore",
				 __func__);
		if (oicr & NSE_REG_OICR_LO_INT)
			nse_info(hw, "[%s] receive LO_INT, can ignore",
				 __func__);
	}

	if (oicr & NSE_REG_OICR_CORE_RESET) {
		/* we have a reset warning */
		oicr_ena &= ~NSE_REG_OICR_CORE_RESET;
		nse_high_reset_detect_on_oicr_core_reset(hw);
	}

	/* Report any remaining unexpected interrupts */
	oicr_remain = oicr & oicr_ena;
	if (oicr_remain)
		nse_err(hw, "unhandled interrupt oicr=0x%08x", oicr_remain);

	wr32(hw, NSE_REG_OICR, oicr); /* write one to clear */

	nse_set_bit(NSE_ADMINQ_EVENT_PENDING, pf->state);

	/* Enable interrupt */
	nse_pf_enable_irq0(pf);
	rte_intr_ack(dev->intr_handle);

	nse_service_task_schedule(pf);
}

static void
nse_handle_aq_msg(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	struct nse_rq_event_info event;
	u16 pending, opcode;
	int ret;

	if (nse_is_bit_set(NSE_RESET_STATE_FAILED, hw->reset_state) ||
	    nse_is_reset_in_progress(hw))
		return;

	event.buf_len = NSE_AQ_MAX_BUF_LEN;
	event.msg_buf = rte_zmalloc(NULL, event.buf_len, 0);
	if (!event.msg_buf) {
		PMD_DRV_LOG(ERR, "Failed to allocate mem");
		return;
	}

	pending = 1;
	while (pending) {
		ret = nse_clean_rq_elem(hw, &event, &pending);
		if (ret == NSE_ERR_AQ_NO_WORK || ret == NSE_ERR_AQ_EMPTY)
			break;
		if (ret != NSE_SUCCESS) {
			PMD_DRV_LOG(INFO,
				    "Failed to read msg from AdminQ, ret=%d",
				    ret);
			break;
		}

		opcode = le16_to_cpu(event.desc.opcode);

		if (opcode == MAKE_AQC_OPCODE(NSE_AQ_OPC_CATEGORY_LMAC_PHY,
					      NSE_AQ_OPC_LMAC_PHY_EVENT))
			nse_lmac_phy_handle_event(hw, &event);
		else if (opcode == MAKE_AQC_OPCODE(NSE_AQ_OPC_CATEGORY_LMAC_PHY,
						   NSE_AQ_OPC_FPGA_PHY_LSE))
			nse_test_phy_handle_link_event(hw, &event);
		else
			PMD_DRV_LOG(INFO,
				    "Receive Queue unknown event 0x%04x ignored",
				    opcode);
	}
	rte_free(event.msg_buf);
}

static bool
nse_aq_pending(struct nse_hw *hw)
{
	struct nse_aqm_ring *rq = &hw->adminq.rq;
	u32 rq_head;
	u16 ntu;

	rq_head = rd32(hw, rq->head);
	if (nse_is_regval_reset_magic(rq_head))
		return false;

	ntu = (u16)(rq_head & NSE_REG_AQM_QHEAD_M);
	return rq->next_to_clean != ntu;
}

static void
nse_clean_adminq_subtask(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);

	if (nse_is_reset_in_progress(hw)) {
		nse_clear_bit(NSE_ADMINQ_EVENT_PENDING, pf->state);
		return;
	}

	if (!nse_is_bit_set(NSE_ADMINQ_EVENT_PENDING, pf->state))
		return;

	nse_handle_aq_msg(pf);

	nse_clear_bit(NSE_ADMINQ_EVENT_PENDING, pf->state);

	if (nse_aq_pending(hw))
		nse_handle_aq_msg(pf);
}

static void
nse_service_task_complete(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);

	if (!nse_is_bit_set(NSE_SERVICE_SCHED, pf->state))
		nse_warn(hw, "[%s] NSE_SERVICE_SCHED unset?", __func__);

	nse_clear_bit(NSE_SERVICE_SCHED, pf->state);
}

static bool
nse_reset_detect_subtask(struct nse_pf *pf)
{
	unsigned int detect_high_reset_timeout;
	struct nse_hw *hw = nse_pf_hw(pf);
	u32 regval = 0;
	unsigned int i;

	detect_high_reset_timeout = hw->devargs.timeout_scale * 500;

	if (nse_is_high_reset_in_progress(hw)) {
		nse_info(hw,
			 "[%s] already detect high reset, maybe by OICR->CORER",
			 __func__);
		return true;
	}

	if (nse_is_reset_in_progress(hw))
		return false;

	nse_high_reset_detect_fwmng_rsp(hw);
	if (nse_is_high_reset_in_progress(hw)) {
		nse_info(hw,
			 "[%s] high_reset_detect_fwmng_rsp() detect high reset",
			 __func__);
		return true;
	}

	/* Adminq suddenly disabled, might be PFLR: FW cleanup disables it. */
	if (!nse_check_sq_alive(hw, &hw->adminq.sq)) {
		regval = rd32(hw, hw->adminq.sq.len);

		nse_info(hw,
			 "[%s] adminq suddenly disabled or broken (sq_len=0x%X), likely PFLR",
			 __func__, regval);
		nse_info(hw,
			 "[%s] further detect if caused by high_reset", __func__);

		/* detect again, in case we happen to miss in first detect */
		for (i = 0; i < detect_high_reset_timeout; i++) {
			nse_debug(hw, NSE_DBG_SYS,
				  "[%s] detect possible high_reset for %d/%d times",
				  __func__, i, detect_high_reset_timeout);

			mdelay(NSE_RESET_WAIT_TICK);

			nse_high_reset_detect_fwmng_rsp(hw);

			if (nse_is_high_reset_in_progress(hw)) {
				nse_info(hw,
					 "[%s] further detect it is actually a high_reset",
					 __func__);
				break;
			}
		}

		/* no high reset detected, then it is really PFLR */
		if (!nse_is_high_reset_in_progress(hw)) {
			nse_info(hw,
				 "[%s] high_reset not detected, should be a PFLR",
				 __func__);
			nse_set_bit(NSE_RESET_STATE_PFLR_IN_PROGRESS,
				    hw->reset_state);
		}

		return true;
	}

	return false;
}

static void
nse_service_task(void *cb_arg)
{
	struct nse_pf *pf = (struct nse_pf *)cb_arg;
	struct nse_adapter *ad = pf->adapter;
	struct nse_hw *hw = &ad->hw;
	bool in_reset;

	in_reset = nse_reset_detect_subtask(pf);
	if (in_reset) {
		nse_info(hw,
			 "[%s] reset_detect_subtask() detects something",
			 __func__);

		hw->link_up = false; /* in reset, force link down */
		nse_set_no_poll(hw, true);

		nse_service_task_stop(pf);

		nse_dev_event_post(ad->eth_dev, RTE_ETH_EVENT_INTR_RESET,
				   NULL, 0);
		return;
	}

	nse_clean_adminq_subtask(pf);

	nse_lmac_phy_subtask(pf);

	/* Clear NSE_SERVICE_SCHED flag to allow scheduling next event */
	nse_service_task_complete(pf);

	if (nse_is_bit_set(NSE_ADMINQ_EVENT_PENDING, pf->state))
		nse_service_task_schedule(pf);
}

int
nse_service_task_schedule(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	int ret = 0;

	if (!nse_is_bit_set(NSE_SERVICE_DIS, pf->state) &&
	    !nse_test_and_set_bit(NSE_SERVICE_SCHED, pf->state) &&
	    !nse_is_bit_set(NSE_NEEDS_RESTART, pf->state)) {
		ret = rte_eal_alarm_set(NSE_SERVICE_TASK_PERIOD,
					&nse_service_task, (void *)pf);
		if (ret) {
			nse_err(hw,
				"[%s] FAIL schedule service_task, ret=%d",
				__func__, ret);
			nse_clear_bit(NSE_SERVICE_SCHED, pf->state);
		}
	}

	return ret;
}

static void
nse_service_timer(void *cb_arg)
{
	struct nse_pf *pf = (struct nse_pf *)cb_arg;

	nse_service_task_schedule(pf);

	rte_eal_alarm_set(NSE_SERVICE_TIMER_PERIOD,
			  &nse_service_timer, (void *)pf);
}

int
nse_service_task_restart(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	int ret = 0;

	nse_clear_bit(NSE_SERVICE_DIS, pf->state);

	ret = nse_service_task_schedule(pf);
	if (ret) {
		nse_err(hw, "[%s] FAIL: service_task_schedule(), ret=%d",
			__func__, ret);
		return ret;
	}

	ret = rte_eal_alarm_set(NSE_SERVICE_TIMER_PERIOD,
				&nse_service_timer, (void *)pf);
	if (ret) {
		nse_err(hw, "[%s] FAIL: start service_timer, ret=%d",
			__func__, ret);
		return ret;
	}

	return ret;
}

void
nse_service_task_stop(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);

	nse_ftrace(hw, NSE_DBG_SYS);

	nse_set_bit(NSE_SERVICE_DIS, pf->state);
	rte_eal_alarm_cancel(&nse_service_timer, (void *)pf);
	rte_eal_alarm_cancel(&nse_service_task, (void *)pf);
	nse_clear_bit(NSE_SERVICE_SCHED, pf->state);
}

static void
nse_vsi_queues_bind_intr(struct nse_vsi *vsi, struct rte_eth_dev *dev)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	u16 nb_msix = RTE_MIN(vsi->num_q_vectors,
			      rte_intr_nb_efd_get(intr_handle));
	u16 msix_vect = vsi->base_vector;
	u16 queue_idx = 0;
	int record = 0;
	int i;

	/* PF bind interrupt */
	if (rte_intr_dp_is_en(intr_handle)) {
		queue_idx = 0;
		record = 1;
	}

	/* bind RXQ to lan-irq-vector */
	for (i = 0; i < vsi->num_rxq; i++) {
		if (nb_msix <= 1) {
			if (!rte_intr_allow_others(intr_handle))
				msix_vect = NSE_MISC_VEC_ID;

			/* uio mapping all queue to one msix_vect */
			for (; i < vsi->num_rxq; i++) {
				vsi->rxq_vec_map[i] = msix_vect;

				if (!!record)
					rte_intr_vec_list_index_set(intr_handle,
								    queue_idx + i,
								    msix_vect);
			}

			break;
		}

		vsi->rxq_vec_map[i] = msix_vect;

		/* vfio 1:1 queue/msix_vect mapping */
		if (!!record)
			rte_intr_vec_list_index_set(intr_handle,
						    queue_idx + i,
						    msix_vect);

		msix_vect++;
		nb_msix--;
	}
}

static void
nse_vsi_disable_queues_intr(struct nse_vsi *vsi, struct rte_eth_dev *dev)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	struct nse_hw *hw = vsi->hw;

	if (rte_intr_allow_others(intr_handle))
		/* vfio-pci */
		nse_vsi_dis_irq(vsi);
	else
		/* igb_uio */
		wr32(hw, NSE_REG_INT_DYN_CTLN(0),
		     NSE_REG_INT_DYN_CTLN_INTMSK_VLD |
		     NSE_REG_INT_DYN_CTLN_INTMSK |
		     NSE_REG_INT_DYN_CTLN_WB_ON_ITR);
}

static void
nse_vsi_enable_queues_intr(struct nse_vsi *vsi, struct rte_eth_dev *dev)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	struct nse_hw *hw = vsi->hw;
	u16 msix_intr, i;
	u32 regval;

	if (dev->data->dev_conf.intr_conf.rxq)
		regval = NSE_REG_INT_DYN_CTLN_CLEARPBA |
			 NSE_REG_INT_DYN_CTLN_INTMSK_VLD |
			 NSE_REG_INT_DYN_CTLN_WB_ON_ITR;
	else
		regval = NSE_REG_INT_DYN_CTLN_CLEARPBA |
			 NSE_REG_INT_DYN_CTLN_INTMSK_VLD |
			 NSE_REG_INT_DYN_CTLN_INTMSK |
			 NSE_REG_INT_DYN_CTLN_WB_ON_ITR;

	if (rte_intr_allow_others(intr_handle)) {
		for (i = 0; i < vsi->num_rxq; i++) {
			msix_intr = vsi->base_vector + i;
			wr32(hw, NSE_REG_INT_DYN_CTLN(msix_intr), regval);
		}
	} else {
		wr32(hw, NSE_REG_INT_DYN_CTLN(0), regval);
	}
}

static int
nse_rxq_intr_setup(struct rte_eth_dev *dev)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	struct nse_vsi *vsi = nse_dev_adapter(dev)->pf.main_vsi;
	u32 intr_vector = 0;

	rte_intr_disable(intr_handle);

	/* check and configure queue intr-vector mapping */
	if ((rte_intr_cap_multiple(intr_handle) ||
	     dev->data->dev_conf.intr_conf.rxq != 0)) {
		intr_vector = dev->data->nb_rx_queues;
		if (intr_vector > NSE_MAX_INTR_QUEUE_NUM ||
		    intr_vector > vsi->num_q_vectors) {
			PMD_DRV_LOG(ERR, "At most %d or %d intr queues supported",
				    NSE_MAX_INTR_QUEUE_NUM, vsi->num_q_vectors);
			return -ENOTSUP;
		}
		if (rte_intr_efd_enable(intr_handle, intr_vector))
			return -1;
	}

	if (rte_intr_dp_is_en(intr_handle)) {
		if (rte_intr_vec_list_alloc(intr_handle, NULL,
					    dev->data->nb_rx_queues)) {
			PMD_DRV_LOG(ERR,
				    "Failed to allocate %d rx_queues intr_vec",
				    dev->data->nb_rx_queues);
			return -ENOMEM;
		}
	}

	/* Map queues with MSIX interrupt */
	nse_vsi_queues_bind_intr(vsi, dev);

	/* Enable interrupts for all the queues */
	nse_vsi_enable_queues_intr(vsi, dev);

	rte_intr_enable(intr_handle);

	return 0;
}

static int
nse_rx_queue_intr_disable(struct rte_eth_dev *dev, u16 queue_id)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	struct nse_hw *hw = nse_dev_hw(dev);
	u16 msix_intr;

	msix_intr = rte_intr_vec_list_index_get(intr_handle, queue_id);

	if (msix_intr == NSE_MISC_VEC_ID) {
		/* don't disable misc-irq-vector */
		return 0;
	}

	wr32(hw, NSE_REG_INT_DYN_CTLN(msix_intr),
	     NSE_REG_INT_DYN_CTLN_INTMSK_VLD |
	     NSE_REG_INT_DYN_CTLN_INTMSK |
	     NSE_REG_INT_DYN_CTLN_WB_ON_ITR);

	nse_flush(hw);

	return 0;
}

static int
nse_rx_queue_intr_enable(struct rte_eth_dev *dev, u16 queue_id)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	struct nse_hw *hw = nse_dev_hw(dev);
	u16 msix_intr;

	msix_intr = rte_intr_vec_list_index_get(intr_handle, queue_id);

	wr32(hw, NSE_REG_INT_DYN_CTLN(msix_intr),
	     NSE_REG_INT_DYN_CTLN_CLEARPBA |
	     NSE_REG_INT_DYN_CTLN_INTMSK_VLD);

	nse_flush(hw);

	rte_intr_ack(pci_dev->intr_handle);

	return 0;
}

static int
nse_dev_init(struct rte_eth_dev *dev, void *param)
{
	struct nse_adapter_init_param *init_param = (struct nse_adapter_init_param *)param;
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	struct nse_adapter *ad = dev->data->dev_private;
	struct nse_hw *hw = &ad->hw;
	struct nse_pf *pf = &ad->pf;
	u16 misc_irq_idx;
	int ret = 0;

	dev->dev_ops = &nse_eth_dev_ops;
	dev->rx_queue_count = nse_rx_queue_count;
	dev->rx_descriptor_status = nse_rx_descriptor_status;
	dev->tx_descriptor_status = nse_tx_descriptor_status;
	dev->rx_pkt_burst = nse_recv_pkts;
	dev->tx_pkt_burst = nse_xmit_pkts;
	dev->tx_pkt_prepare = nse_prep_pkts;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		nse_set_rx_function(dev);
		nse_set_tx_function(dev);
		return 0;
	}

	dev->data->dev_flags |= RTE_ETH_DEV_AUTOFILL_QUEUE_XSTATS;

	ad->eth_dev = dev;
	ad->pci_dev = pci_dev;

	hw->hw_addr = (uint8_t *)pci_dev->mem_resource[0].addr;
	hw->vendor_id = pci_dev->id.vendor_id;
	hw->device_id = pci_dev->id.device_id;
	hw->subsystem_vendor_id = pci_dev->id.subsystem_vendor_id;
	hw->subsystem_device_id = pci_dev->id.subsystem_device_id;
	hw->bus.bus_num = pci_dev->addr.bus;
	hw->bus.device = pci_dev->addr.devid;
	hw->bus.func = pci_dev->addr.function;

	if (init_param && init_param->in_probe_first)
		hw->probe_remove_state = NSE_PROBE_REMOVE_STATE_IN_PROBE;

	ret = nse_parse_devargs(dev);
	if (ret)
		return ret;

	if (dev->data->dev_conf.lpbk_mode)
		hw->devargs.loopback_mode = NSE_LOOPBACK_MODE_SWITCH;

	/* pre set here, actually request later in local var: misc_irq_idx */
	pf->misc_irq_idx = 0;

	ret = nse_init_hw(hw);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_hw(), ret=%d", ret);
		return -EINVAL;
	}

	PMD_INIT_LOG(INFO, "FW %x.%x.%x.%x",
		     hw->fw_ver.major_ver,
		     hw->fw_ver.minor_ver,
		     hw->fw_ver.mini_ver,
		     hw->fw_ver.build_ver);

	pf->adapter = ad;
	pf->dev_data = dev->data;
	pf->adapter_stopped = true;

	ret = nse_init_pf(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_pf(), ret=%d", ret);
		ret = -EIO;
		goto err_deinit_pf;
	}

	ret = nse_init_vsi_scheme(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_vsi_scheme(), ret=%d", ret);
		goto err_deinit_pf;
	}

	ret = nse_init_lanq_scheme(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_lanq_scheme(), ret=%d", ret);
		goto err_clear_vsi;
	}

	ret = nse_init_rss_scheme(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_rss_scheme(), ret=%d", ret);
		goto err_clear_lanq;
	}

	ret = nse_init_interrupt_scheme(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_interrupt_scheme(), ret=%d", ret);
		goto err_clear_rss;
	}

	if (pf->irq_tracker_self_region_size > rte_intr_nb_intr_get(pci_dev->intr_handle)) {
		ret = rte_intr_event_list_update(pci_dev->intr_handle,
						 pf->irq_tracker_self_region_size);
		if (ret) {
			PMD_INIT_LOG(ERR, "FAIL: intr_event_list_update(), ret=%d", ret);
			goto err_clear_interrupt;
		}
	}

	ret = rte_intr_max_intr_set(pci_dev->intr_handle,
				   pf->irq_tracker_self_region_size);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: intr_max_intr_set(), ret=%d", ret);
		goto err_clear_interrupt;
	}

	nse_init_interrupt_irqvec(pf);

	ret = nse_get_res(pf->irq_tracker_self_region, 1,
			  NSE_RES_IRQ_ID_MISC, &misc_irq_idx);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: get_res() for misc irq, ret=%d", ret);
		goto err_clear_interrupt;
	}
	if (misc_irq_idx != 0) {
		PMD_INIT_LOG(ERR, "FAIL: misc irq idx %u is not 0", misc_irq_idx);
		nse_free_res(pf->irq_tracker_self_region, misc_irq_idx,
			     NSE_RES_IRQ_ID_MISC);
		ret = -EIO;
		goto err_clear_interrupt;
	}

	ret = nse_init_mac_address(dev);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_mac_address(), ret=%d", ret);
		goto err_free_misc_irq;
	}

	ret = nse_setup_pf_sw(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: setup_pf_sw(), ret=%d", ret);
		goto err_free_mac_addr;
	}

	ret = nse_service_task_restart(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: service_task_restart(), ret=%d", ret);
		goto err_stop_service_task;
	}

	/* register callback func to eal lib */
	ret = rte_intr_callback_register(intr_handle,
					 nse_interrupt_handler, dev);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: intr_callback_register(), ret=%d", ret);
		goto err_stop_service_task;
	}

	nse_pf_enable_irq0(pf);

	/* enable uio intr after callback register */
	ret = rte_intr_enable(intr_handle);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: intr_enable(), ret=%d", ret);
		goto err_unregister_intr;
	}

	/* reset all stats of the device, including pf and main vsi */
	nse_stats_reset(dev);

	hw->probe_remove_state = 0;

	return 0;

err_unregister_intr:
	rte_intr_disable(intr_handle);
	nse_pf_disable_irq0(pf);
	rte_intr_callback_unregister(intr_handle, nse_interrupt_handler, dev);
err_stop_service_task:
	nse_service_task_stop(pf);
	nse_vsi_release_all(pf);
	pf->main_vsi = NULL;
err_free_mac_addr:
	rte_free(dev->data->mac_addrs);
	dev->data->mac_addrs = NULL;
err_free_misc_irq:
	nse_free_res(pf->irq_tracker_self_region, misc_irq_idx,
		     NSE_RES_IRQ_ID_MISC);
err_clear_interrupt:
	nse_clear_interrupt_scheme(pf);
err_clear_rss:
	nse_clear_rss_scheme(pf);
err_clear_lanq:
	nse_clear_lanq_scheme(pf);
err_clear_vsi:
	nse_clear_vsi_scheme(pf);
err_deinit_pf:
	nse_deinit_pf(pf);
	nse_deinit_hw(hw);

	return ret;
}

static int
nse_pci_probe_first(struct rte_pci_device *pci_dev)
{
	struct nse_adapter_init_param ad_init_param = {};
	int ret;

	PMD_INIT_FUNC_TRACE();

	ad_init_param.in_probe_first = true;

	ret = nse_dev_event_handler_init();
	if (ret) {
		PMD_INIT_LOG(ERR,
			     "FAIL: dev_event_handler_init(), ret=%d", ret);
		return ret;
	}

	ret = rte_eth_dev_create(&pci_dev->device, pci_dev->device.name,
				 sizeof(struct nse_adapter),
				 eth_dev_pci_specific_init, pci_dev,
				 nse_dev_init, &ad_init_param);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: dev_create(), ret=%d", ret);
		nse_dev_event_handler_fini();
	}

	return ret;
}

int
nse_dev_configure(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct rte_eth_dev_data *data = dev->data;
	struct nse_pf *pf = &ad->pf;
	struct nse_vsi *vsi;
	int ret = 0;

	vsi = pf->main_vsi;
	if (!vsi)
		return -ENODEV;

	/* Initialize to TRUE. If any of Rx queues doesn't meet the
	 * bulk allocation or vector Rx preconditions we will reset it.
	 */
	ad->rx_bulk_alloc_allowed = true;
	ad->tx_simple_allowed = true;

	if (data->dev_conf.rxmode.mq_mode & RTE_ETH_MQ_RX_RSS_FLAG)
		data->dev_conf.rxmode.offloads |= RTE_ETH_RX_OFFLOAD_RSS_HASH;

	if (data->nb_rx_queues) {
		ret = nse_init_rss_for_main_vsi(pf);
		if (ret) {
			PMD_DRV_LOG(ERR, "FAIL: init_rss_for_main_vsi()");
			return -EINVAL;
		}
	}

	vsi->num_rxq = data->nb_rx_queues;
	vsi->num_txq = data->nb_tx_queues;

	nse_vsi_map_rings_to_vectors_default(vsi);

	/* enable Rx interrupt and mapping Rx queue to interrupt vector */
	ret = nse_rxq_intr_setup(dev);
	if (ret) {
		PMD_DRV_LOG(ERR, "FAIL: rxq_intr_setup(), ret=%d", ret);
		return ret;
	}

	return 0;
}

static void
nse_get_init_link_status(struct rte_eth_dev *dev)
{
	struct nse_hw *hw = nse_dev_hw(dev);
	int status;

	nse_lmac_phy_lock(hw);

	status = nse_lmac_phy_link_info_update(hw);

	if (status) {
		/* consider to be true */
		hw->init_link_up = true;
	} else {
		if (hw->port_info->lmac_phy_info.link_info.link_status)
			hw->init_link_up = true;
		else
			hw->init_link_up = false;
	}

	nse_lmac_phy_unlock(hw);
}

static inline int
nse_atomic_read_link_status(struct rte_eth_dev *dev,
			    struct rte_eth_link *link)
{
	struct rte_eth_link *src = &dev->data->dev_link;
	struct rte_eth_link *dst = link;

	/* NOTE: review for potential ordering optimization */
	if (!__atomic_compare_exchange_n((uint64_t *)dst, (uint64_t *)dst,
			*(uint64_t *)src, 0,
			__ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
		return -1;

	return 0;
}

int
nse_atomic_write_link_status(struct rte_eth_dev *dev,
			     struct rte_eth_link *link)
{
	struct rte_eth_link *dst = &dev->data->dev_link;
	struct rte_eth_link *src = link;

	/* NOTE: review for potential ordering optimization */
	if (!__atomic_compare_exchange_n((uint64_t *)dst, (uint64_t *)dst,
			*(uint64_t *)src, 0,
			__ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
		return -1;

	return 0;
}

static int
nse_link_update(struct rte_eth_dev *dev, int wait_to_complete)
{
#define CHECK_INTERVAL 100  /* 100ms */
#define MAX_REPEAT_TIME 10  /* 1s (10 * 100ms) in total */
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct nse_pf *pf = &ad->pf;
	struct nse_hw *hw = &ad->hw;
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct rte_eth_link link_new, link_old;
	unsigned int rep_cnt = MAX_REPEAT_TIME;

	nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
		  "[%s] wait_to_complete=%d", __func__, wait_to_complete);

	memset(&link_new, 0, sizeof(link_new));
	memset(&link_old, 0, sizeof(link_old));

	nse_atomic_read_link_status(dev, &link_old);

	if (wait_to_complete) {
		nse_lmac_phy_lock(hw);

		lpinfo->dyn_flags |= LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;

		(void)nse_service_task_schedule(pf);

		nse_lmac_phy_unlock(hw);
	} else {
		link_new.link_status =
			(lpinfo->link_info.link_status & NSE_ETH_LINK_UP) ?
			RTE_ETH_LINK_UP : RTE_ETH_LINK_DOWN;

		link_new.link_speed = nse_link_covert_to_rte_speed(hw,
							lpinfo->link_info.link_speed);

		goto out;
	}

	/* wait_to_complete */
	do {
		/* resolved by subtask */
		if (!(lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO)) {
			link_new.link_status =
				(lpinfo->link_info.link_status & NSE_ETH_LINK_UP) ?
				RTE_ETH_LINK_UP : RTE_ETH_LINK_DOWN;

			link_new.link_speed = nse_link_covert_to_rte_speed(hw,
						lpinfo->link_info.link_speed);
		} else {
			link_new.link_status = RTE_ETH_LINK_DOWN;
			link_new.link_speed = RTE_ETH_SPEED_NUM_NONE;
		}

		if (link_new.link_status == RTE_ETH_LINK_UP)
			break;

		rte_delay_ms(CHECK_INTERVAL);
	} while (--rep_cnt);

out:
	if (link_new.link_status) {
		link_new.link_duplex = RTE_ETH_LINK_FULL_DUPLEX;
		link_new.link_autoneg = RTE_ETH_LINK_SPEED_FIXED;
	}

	nse_atomic_write_link_status(dev, &link_new);

	return 0;
}

static int
nse_dev_set_link_up(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct nse_pf *pf = &ad->pf;
	struct nse_hw *hw = &ad->hw;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	nse_lmac_phy_lock(hw);

	hw->port_info->lmac_phy_info.dyn_flags |=
		(LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS |
		 LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN |
		 LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);

	nse_service_task_schedule(pf);

	nse_lmac_phy_unlock(hw);

	return 0;
}

static int
nse_dev_set_link_down(struct rte_eth_dev *dev)
{
	struct nse_hw *hw = nse_dev_hw(dev);

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	return 0;
}

int
nse_dev_stop(struct rte_eth_dev *dev)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct rte_eth_dev_data *data = dev->data;
	struct nse_pf *pf = &ad->pf;
	struct nse_hw *hw = &ad->hw;
	u16 i;

	for (i = 0; i < data->nb_rx_queues; i++)
		nse_rx_queue_stop(dev, i);

	for (i = data->nb_tx_queues; i > 0; i--)
		nse_tx_queue_stop(dev, i - 1);

	/* disable all queue interrupts */
	nse_vsi_disable_queues_intr(pf->main_vsi, dev);

	if (hw->init_link_up)
		nse_dev_set_link_up(dev);
	else
		nse_dev_set_link_down(dev);

	/* Clean datapath event and queue/vec mapping */
	rte_intr_efd_disable(intr_handle);
	rte_intr_vec_list_free(intr_handle);

	pf->adapter_stopped = true;
	data->dev_started = 0;
	return 0;
}

int
nse_dev_start(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct rte_eth_dev_data *data = dev->data;
	struct nse_vsi *vsi = ad->pf.main_vsi;
	struct nse_pf *pf = &ad->pf;
	u32 max_frame_size;
	int mask, ret;

	if (!vsi)
		return -ENODEV;
	if (!pf->adapter_stopped)
		return 0;

	max_frame_size = data->mtu + NSE_ETH_OVERHEAD;
	if (max_frame_size > NSE_FRAME_SIZE_MAX)
		return -EINVAL;

	ret = nse_vsi_cfg_rx_max(vsi, max_frame_size);
	if (ret)
		return -EIO;

	nse_set_rx_function(dev);
	nse_set_tx_function(dev);

	ret = nse_start_queues(dev);
	if (ret)
		return ret;

	mask = RTE_ETH_VLAN_STRIP_MASK | RTE_ETH_VLAN_FILTER_MASK |
		RTE_ETH_QINQ_STRIP_MASK;
	ret = nse_vlan_offload_set(dev, mask);
	if (ret) {
		PMD_DRV_LOG(ERR, "Unable to set VLAN offload, ret=%d", ret);
		return ret;
	}

	pf->adapter_stopped = false;

	nse_get_init_link_status(dev);

	nse_dev_set_link_up(dev);

	return 0;
}

static int
__nse_dev_close(struct rte_eth_dev *dev)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct rte_intr_handle *intr_handle = pci_dev->intr_handle;
	struct nse_adapter *ad = dev->data->dev_private;
	enum nse_reset_req reset_type;
	struct nse_hw *hw = &ad->hw;
	struct nse_pf *pf = &ad->pf;
	bool initiate_by_me;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	/* Since stop will make link down, then the link event will be
	 * triggered, disable the irq firstly to avoid the port_info etc
	 * resources deallocation causing the interrupt service thread
	 * crash.
	 */
	nse_pf_disable_irq0(pf);

	rte_intr_callback_unregister_sync(intr_handle,
					  nse_interrupt_handler, dev);

	nse_service_task_stop(pf);

	ret = nse_dev_stop(dev);
	if (ret)
		return ret;

	if (nse_is_high_reset_in_progress(hw)) {
		reset_type = NSE_RESET_REQ_HIGH_RESET;
		initiate_by_me = false;
	} else {
		reset_type = NSE_RESET_REQ_PFR;
		initiate_by_me = true;
	}

	nse_prepare_for_reset(pf, reset_type, initiate_by_me, false);

	nse_free_queues(dev);
	nse_vsi_release_all(pf);
	nse_clear_interrupt_scheme(pf);
	nse_clear_rss_scheme(pf);
	nse_clear_lanq_scheme(pf);
	nse_clear_vsi_scheme(pf);

	/* disable uio intr before deinit_hw */
	rte_intr_disable(intr_handle);

	nse_deinit_pf(pf);
	nse_deinit_hw(hw);

	/* a PFR, just for completeness; above cleanup is enough */
	nse_reset(hw, NSE_RESET_REQ_PFR);

	return 0;
}

static int
nse_dev_close(struct rte_eth_dev *dev)
{
	struct nse_hw *hw = nse_dev_hw(dev);

	hw->probe_remove_state = NSE_PROBE_REMOVE_STATE_IN_REMOVE;
	return __nse_dev_close(dev);
}

static u32
nse_dev_get_speed_capa(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	u32 ret = 0;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_10MB)
		ret |= RTE_ETH_LINK_SPEED_10M;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_100MB)
		ret |= RTE_ETH_LINK_SPEED_100M;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_1000MB)
		ret |= RTE_ETH_LINK_SPEED_1G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_2500MB)
		ret |= RTE_ETH_LINK_SPEED_2_5G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_5GB)
		ret |= RTE_ETH_LINK_SPEED_5G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_10GB)
		ret |= RTE_ETH_LINK_SPEED_10G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_20GB)
		ret |= RTE_ETH_LINK_SPEED_20G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_25GB)
		ret |= RTE_ETH_LINK_SPEED_25G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_40GB)
		ret |= RTE_ETH_LINK_SPEED_40G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_50GB)
		ret |= RTE_ETH_LINK_SPEED_50G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_100GB)
		ret |= RTE_ETH_LINK_SPEED_100G;

	if (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_200GB)
		ret |= RTE_ETH_LINK_SPEED_200G;

	if ((lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_400GB) ||
	    (lpinfo->supported_link_speeds & NSE_ETH_LINK_SPEED_800GB))
		ret |= RTE_ETH_LINK_SPEED_400G;

	return ret;
}

static int
nse_dev_info_get(struct rte_eth_dev *dev, struct rte_eth_dev_info *dev_info)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct nse_vsi *vsi = ad->pf.main_vsi;
	struct nse_hw *hw = &ad->hw;
	struct nse_pf *pf = &ad->pf;

	if (!vsi)
		return -ENODEV;

	dev_info->min_rx_bufsize = NSE_BUF_SIZE_MIN;
	dev_info->max_rx_pktlen = NSE_FRAME_SIZE_MAX;
	dev_info->max_rx_queues = vsi->alloc_rxq;
	dev_info->max_tx_queues = vsi->alloc_txq;
	dev_info->max_mac_addrs = NSE_MAIN_VSI_NUM_MACADDR_MAX;
	dev_info->max_vfs = pci_dev->max_vfs;
	dev_info->max_mtu = dev_info->max_rx_pktlen - NSE_ETH_OVERHEAD;
	dev_info->min_mtu = RTE_ETHER_MIN_MTU;

	dev_info->rx_offload_capa = RTE_ETH_RX_OFFLOAD_VLAN_STRIP |
				    RTE_ETH_RX_OFFLOAD_VLAN_EXTEND |
				    RTE_ETH_RX_OFFLOAD_SCATTER |
				    RTE_ETH_RX_OFFLOAD_VLAN_FILTER |
				    RTE_ETH_RX_OFFLOAD_IPV4_CKSUM |
				    RTE_ETH_RX_OFFLOAD_UDP_CKSUM |
				    RTE_ETH_RX_OFFLOAD_TCP_CKSUM |
				    RTE_ETH_RX_OFFLOAD_RSS_HASH;

	if (hw->mac_type == NSE_MAC_TYPE_AMBER)
		dev_info->rx_queue_offload_capa = RTE_ETH_RX_OFFLOAD_BUFFER_SPLIT;

	dev_info->tx_offload_capa = RTE_ETH_TX_OFFLOAD_VLAN_INSERT |
				    RTE_ETH_TX_OFFLOAD_MULTI_SEGS |
				    RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE |
				    RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
				    RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
				    RTE_ETH_TX_OFFLOAD_TCP_CKSUM;

#ifndef RTE_LIBRTE_NSE_16BYTE_RX_DESC
	dev_info->rx_offload_capa |= RTE_ETH_RX_OFFLOAD_QINQ_STRIP;
	dev_info->tx_offload_capa |= RTE_ETH_TX_OFFLOAD_QINQ_INSERT;
#endif

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_MISC_SUPPORT_SCTP_CRC))
		dev_info->tx_offload_capa |= RTE_ETH_TX_OFFLOAD_SCTP_CKSUM;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_TDM_SUPPORT_TNL_CSUM)) {
		dev_info->rx_offload_capa |= RTE_ETH_RX_OFFLOAD_OUTER_IPV4_CKSUM;

		dev_info->tx_offload_capa |= RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM |
					     RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;
	}

	if (pf->tso_hsb_usable) {
		dev_info->tx_offload_capa |= RTE_ETH_TX_OFFLOAD_TCP_TSO |
					     RTE_ETH_TX_OFFLOAD_UDP_TSO;

		if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_TDM_SUPPORT_TNL_TSO)) {
			dev_info->tx_offload_capa |= RTE_ETH_TX_OFFLOAD_VXLAN_TNL_TSO |
						     RTE_ETH_TX_OFFLOAD_GRE_TNL_TSO |
						     RTE_ETH_TX_OFFLOAD_IPIP_TNL_TSO |
						     RTE_ETH_TX_OFFLOAD_GENEVE_TNL_TSO;
		}
	}

	dev_info->flow_type_rss_offloads |= NSE_RSS_OFFLOAD_ALL;
	dev_info->reta_size = vsi->rss_lut_size_aligned;
	dev_info->hash_key_size = NSE_RSS_KEY_SIZE;

	dev_info->default_rxconf = (struct rte_eth_rxconf) {
		.rx_thresh = {
			.pthresh = NSE_DEFAULT_RX_PTHRESH,
			.hthresh = NSE_DEFAULT_RX_HTHRESH,
			.wthresh = NSE_DEFAULT_RX_WTHRESH,
		},
		.rx_free_thresh = NSE_DEFAULT_RX_FREE_THRESH,
		.rx_drop_en = 0,
		.offloads = 0,
	};

	dev_info->default_txconf = (struct rte_eth_txconf) {
		.tx_thresh = {
			.pthresh = NSE_DEFAULT_TX_PTHRESH,
			.hthresh = NSE_DEFAULT_TX_HTHRESH,
			.wthresh = NSE_DEFAULT_TX_WTHRESH,
		},
		.tx_free_thresh = NSE_DEFAULT_TX_FREE_THRESH,
		.tx_rs_thresh = NSE_DEFAULT_TX_RSBIT_THRESH,
		.offloads = 0,
	};

	dev_info->rx_desc_lim = (struct rte_eth_desc_lim) {
		.nb_max = NSE_MAX_RING_DESC,
		.nb_min = NSE_MIN_RING_DESC,
		.nb_align = NSE_ALIGN_RING_DESC,
	};

	dev_info->tx_desc_lim = (struct rte_eth_desc_lim) {
		.nb_max = NSE_MAX_RING_DESC,
		.nb_min = NSE_MIN_RING_DESC,
		.nb_align = NSE_ALIGN_RING_DESC,
		.nb_mtu_seg_max = NSE_TX_MAX_MTU_SEG,
		.nb_seg_max = NSE_MAX_RING_DESC,
	};

	dev_info->speed_capa = nse_dev_get_speed_capa(hw);

	dev_info->default_rxportconf.burst_size = NSE_RX_MAX_BURST;
	dev_info->default_txportconf.burst_size = NSE_TX_MAX_BURST;
	dev_info->default_rxportconf.nb_queues = 1;
	dev_info->default_txportconf.nb_queues = 1;
	dev_info->default_rxportconf.ring_size = NSE_BUF_SIZE_MIN;
	dev_info->default_txportconf.ring_size = NSE_BUF_SIZE_MIN;

	dev_info->rx_seg_capa.max_nseg = NSE_RX_MAX_NSEG;
	dev_info->rx_seg_capa.multi_pools = 1;
	dev_info->rx_seg_capa.offset_allowed = 0;
	dev_info->rx_seg_capa.offset_align_log2 = 0;

	dev_info->err_handle_mode = RTE_ETH_ERROR_HANDLE_MODE_PASSIVE;

	return 0;
}

static const u32 *
nse_buffer_split_supported_hdr_ptypes_get(struct rte_eth_dev *dev,
					 size_t *no_of_elements)
{
	static const u32 ptypes[] = {
		RTE_PTYPE_L2_ETHER,
		RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV4_EXT_UNKNOWN,
		RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV4_EXT_UNKNOWN | RTE_PTYPE_L4_UDP,
		RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV4_EXT_UNKNOWN | RTE_PTYPE_L4_TCP,
		RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV6_EXT_UNKNOWN,
		RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV6_EXT_UNKNOWN | RTE_PTYPE_L4_UDP,
		RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV6_EXT_UNKNOWN | RTE_PTYPE_L4_TCP,
		RTE_PTYPE_TUNNEL_GRENAT,
		RTE_PTYPE_TUNNEL_GRENAT | RTE_PTYPE_INNER_L2_ETHER,
		RTE_PTYPE_TUNNEL_GRENAT | RTE_PTYPE_INNER_L2_ETHER |
			RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN,
		RTE_PTYPE_TUNNEL_GRENAT | RTE_PTYPE_INNER_L2_ETHER |
			RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN,
		RTE_PTYPE_TUNNEL_GRENAT | RTE_PTYPE_INNER_L2_ETHER |
			RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN | RTE_PTYPE_INNER_L4_UDP,
		RTE_PTYPE_TUNNEL_GRENAT | RTE_PTYPE_INNER_L2_ETHER |
			RTE_PTYPE_INNER_L3_IPV4_EXT_UNKNOWN | RTE_PTYPE_INNER_L4_TCP,
		RTE_PTYPE_TUNNEL_GRENAT | RTE_PTYPE_INNER_L2_ETHER |
			RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN | RTE_PTYPE_INNER_L4_UDP,
		RTE_PTYPE_TUNNEL_GRENAT | RTE_PTYPE_INNER_L2_ETHER |
			RTE_PTYPE_INNER_L3_IPV6_EXT_UNKNOWN | RTE_PTYPE_INNER_L4_TCP,
	};

	if (nse_dev_hw(dev)->mac_type != NSE_MAC_TYPE_AMBER) {
		*no_of_elements = 0;
		return NULL;
	}

	*no_of_elements = RTE_DIM(ptypes);
	return ptypes;
}

static int
nse_fw_version_get(struct rte_eth_dev *dev, char *fw_version, size_t fw_size)
{
	struct nse_hw *hw = nse_dev_hw(dev);
	int ret;

	ret = snprintf(fw_version, fw_size,
		       "%x.%x.%x.%x-%x.%x.%x.%x",
		       hw->fw_ver.major_ver,
		       hw->fw_ver.minor_ver,
		       hw->fw_ver.mini_ver,
		       hw->fw_ver.build_ver,
		       hw->fw_ver.private_major_ver,
		       hw->fw_ver.private_minor_ver,
		       hw->fw_ver.private_mini_ver,
		       hw->fw_ver.private_build_ver);
	if (ret < 0)
		return -EINVAL;

	/* add the size of '\0' */
	ret += 1;
	if (fw_size < (size_t)ret)
		return ret;
	return 0;
}

static int
nse_promisc_enable(struct rte_eth_dev *dev)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	int status;
	u8 pmask;

	pmask = NSE_PROMISC_UCAST_RX | NSE_PROMISC_UCAST_TX |
		NSE_PROMISC_MCAST_RX | NSE_PROMISC_MCAST_TX;

	status = nse_fltr_set_vsi_promisc(vsi, pmask, 0);
	if (status) {
		PMD_DRV_LOG(ERR, "FAIL: fltr_set_vsi_promisc(), status=%d", status);
		return -EIO;
	}

	return 0;
}

static int
nse_promisc_disable(struct rte_eth_dev *dev)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	int status;
	u8 pmask;

	if (dev->data->all_multicast == 1)
		pmask = NSE_PROMISC_UCAST_RX | NSE_PROMISC_UCAST_TX;
	else
		pmask = NSE_PROMISC_UCAST_RX | NSE_PROMISC_UCAST_TX |
			NSE_PROMISC_MCAST_RX | NSE_PROMISC_MCAST_TX;

	status = nse_fltr_clear_vsi_promisc(vsi, pmask, 0);
	if (status) {
		PMD_DRV_LOG(ERR, "FAIL: fltr_clear_vsi_promisc(), status=%d",
			    status);
		return -EIO;
	}

	return 0;
}

static int
nse_allmulti_enable(struct rte_eth_dev *dev)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	int status;
	u8 pmask;

	pmask = NSE_PROMISC_MCAST_RX | NSE_PROMISC_MCAST_TX;

	status = nse_fltr_set_vsi_promisc(vsi, pmask, 0);
	if (status) {
		PMD_DRV_LOG(ERR, "Failed to enable allmulti, status=%d",
			    status);
		return -EIO;
	}

	return 0;
}

static int
nse_allmulti_disable(struct rte_eth_dev *dev)
{
	struct nse_vsi *vsi = nse_dev_pf(dev)->main_vsi;
	int status;
	u8 pmask;

	if (dev->data->promiscuous == 1)
		return 0; /* must remain in all_multicast mode */

	pmask = NSE_PROMISC_MCAST_RX | NSE_PROMISC_MCAST_TX;

	status = nse_fltr_clear_vsi_promisc(vsi, pmask, 0);
	if (status) {
		PMD_DRV_LOG(ERR, "Failed to clear allmulti, status=%d",
			    status);
		return -EIO;
	}

	return 0;
}

static int
nse_dev_uninit(struct rte_eth_dev *dev)
{
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	return __nse_dev_close(dev);
}

static int
nse_dev_reset(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	unsigned int reset_wait_flags;
	struct nse_pf *pf = &ad->pf;
	struct nse_hw *hw = &ad->hw;
	int status;
	int ret;

	nse_ftrace(hw, NSE_DBG_SYS);

	hw->link_up = false; /* in reset, consider link DOWN */
	nse_set_no_poll(hw, true);

	reset_wait_flags = NSE_RESET_WAIT_FLAG_WAIT_FRTRIG |
			   NSE_RESET_WAIT_FLAG_WAIT_ST_MNG;

	if (nse_is_high_reset_in_progress(hw))
		reset_wait_flags |= NSE_RESET_WAIT_FLAG_WAIT_FWMNG;

	status = nse_reset_wait_complete(hw, reset_wait_flags);
	if (status) {
		nse_err_s(hw, status,
			  "[%s] FAIL: reset_wait_complete()", __func__);
		goto fail;
	}

	nse_fwmng_clear_rsp(hw, false, NSE_FWMNG_CLEAR_RSP_ALL);

	hw->reset_wait_flags_mask = NSE_RESET_WAIT_FLAG_WAIT_FWMNG;

	nse_pf_disable_irq0(pf);

	nse_service_task_stop(pf);

	mdelay(100);

	nse_debug(hw, NSE_DBG_SYS, "[%s] begin: dev_uninit()", __func__);

	ret = nse_dev_uninit(dev);
	if (ret) {
		nse_err(hw, "[%s] FAIL: dev_uninit(), ret=%d", __func__, ret);
		goto fail;
	}

	/* MUST clear state AGAIN before init() */
	nse_clear_reset_all_state(hw);

	hw->high_reset_ongoing = false;

	nse_debug(hw, NSE_DBG_SYS, "[%s] begin: dev_init()", __func__);

	ret = nse_dev_init(dev, NULL);
	if (ret) {
		nse_err(hw, "[%s] FAIL: dev_init(), ret=%d", __func__, ret);
		goto fail;
	}

	nse_debug(hw, NSE_DBG_SYS, "[%s] done.", __func__);

	return 0;

fail:
	nse_clear_reset_all_state(hw);
	nse_set_bit(NSE_RESET_STATE_FAILED, hw->reset_state);

	return -ENXIO;
}

static int
nse_pci_probe(struct rte_pci_driver *pci_drv __rte_unused,
	      struct rte_pci_device *pci_dev)
{
	struct rte_eth_dev *ethdev;
	bool probe_again = false;
	int ret;

	PMD_INIT_FUNC_TRACE();

	ethdev = rte_eth_dev_allocated(pci_dev->device.name);
	if (ethdev)
		probe_again = true;

	if (!probe_again) {
		ret = nse_pci_probe_first(pci_dev);
		if (ret) {
			PMD_INIT_LOG(ERR, "[%s] FAIL: probe_first(), ret=%d", __func__, ret);
			return ret;
		}
	}

	return 0;
}

static int
nse_pci_remove(struct rte_pci_device *pci_dev)
{
	struct rte_eth_dev *ethdev;
	struct nse_adapter *ad;
	int ret;

	ethdev = rte_eth_dev_allocated(pci_dev->device.name);
	if (!ethdev)
		return 0;

	ad = (struct nse_adapter *)ethdev->data->dev_private;
	ad->hw.probe_remove_state = NSE_PROBE_REMOVE_STATE_IN_REMOVE;

	ret = rte_eth_dev_pci_generic_remove(pci_dev, nse_dev_uninit);
	if (ret)
		return ret;

	nse_dev_event_handler_fini();

	return 0;
}

static struct rte_pci_driver rte_nse_pmd = {
	.id_table = pci_id_nse_map,
	.drv_flags = RTE_PCI_DRV_NEED_MAPPING | RTE_PCI_DRV_INTR_LSC | RTE_PCI_DRV_PROBE_AGAIN,
	.probe = nse_pci_probe,
	.remove = nse_pci_remove,
};

static const struct eth_dev_ops nse_eth_dev_ops = {
	.dev_configure = nse_dev_configure,
	.dev_start = nse_dev_start,
	.dev_stop = nse_dev_stop,
	.dev_reset = nse_dev_reset,
	.dev_close = nse_dev_close,
	.dev_set_link_up = nse_dev_set_link_up,
	.dev_set_link_down = nse_dev_set_link_down,
	.dev_infos_get = nse_dev_info_get,
	.link_update = nse_link_update,
	.mac_addr_set = nse_macaddr_set,
	.mac_addr_add = nse_macaddr_add,
	.mac_addr_remove = nse_macaddr_remove,
	.set_mc_addr_list = nse_set_mc_addr_list,
	.vlan_filter_set = nse_vlan_filter_set,
	.vlan_offload_set = nse_vlan_offload_set,
	.vlan_pvid_set = nse_vlan_pvid_set,
	.reta_update = nse_rss_reta_update,
	.reta_query = nse_rss_reta_query,
	.rss_hash_update = nse_rss_hash_update,
	.rss_hash_conf_get = nse_rss_hash_conf_get,
	.promiscuous_enable = nse_promisc_enable,
	.promiscuous_disable = nse_promisc_disable,
	.allmulticast_enable = nse_allmulti_enable,
	.allmulticast_disable = nse_allmulti_disable,
	.udp_tunnel_port_add = nse_dev_udp_tunnel_port_add,
	.udp_tunnel_port_del = nse_dev_udp_tunnel_port_del,
	.dev_supported_ptypes_get = nse_dev_supported_ptypes_get,
	.rx_queue_start = nse_rx_queue_start,
	.rx_queue_stop = nse_rx_queue_stop,
	.tx_queue_start = nse_tx_queue_start,
	.tx_queue_stop = nse_tx_queue_stop,
	.rx_queue_setup = nse_dev_rx_queue_setup,
	.rx_queue_release = nse_dev_rx_queue_release,
	.rx_queue_intr_enable = nse_rx_queue_intr_enable,
	.rx_queue_intr_disable = nse_rx_queue_intr_disable,
	.tx_queue_setup = nse_dev_tx_queue_setup,
	.tx_queue_release = nse_dev_tx_queue_release,
	.tx_done_cleanup = nse_tx_done_cleanup,
	.stats_get = nse_stats_get,
	.stats_reset = nse_stats_reset,
	.xstats_get = nse_xstats_get,
	.xstats_get_names = nse_xstats_get_names,
	.xstats_reset = nse_stats_reset,
	.buffer_split_supported_hdr_ptypes_get = nse_buffer_split_supported_hdr_ptypes_get,
	.rxq_info_get = nse_dev_rxq_info_get,
	.txq_info_get = nse_dev_txq_info_get,
	.rx_burst_mode_get = nse_rx_burst_mode_get,
	.tx_burst_mode_get = nse_tx_burst_mode_get,
	.fw_version_get = nse_fw_version_get,
};

RTE_PMD_REGISTER_PCI(net_nse, rte_nse_pmd);
RTE_PMD_REGISTER_PCI_TABLE(net_nse, pci_id_nse_map);
RTE_PMD_REGISTER_KMOD_DEP(net_nse, "* igb_uio | uio_pci_generic | vfio-pci");
RTE_PMD_REGISTER_PARAM_STRING(net_nse,
			      NSE_HW_DEBUG_MASK_ARG "=0xXXXX"
			      NSE_TIMEOUT_SCALE_ARG "=<N>"
			      NSE_LOOPBACK_MODE_ARG "=<0|1|2|3>"
			      NSE_LMAC_PHY_REQ_FEC_ARG "=<0|1|2|3>"
			      NSE_LMAC_PHY_FORCE_EPHY_FTYPE "=<0|1>"
			      NSE_LAN_TX_USE_CQ_ARG "=<0|1>"
			      NSE_LAN_TX_USE_CQ_FOR_VF_ARG "=<0|1>"
			      NSE_BYPASS_SCHED_ARG "=<0|1>"
			      NSE_SCH_TREE_SCHEME_ARG "=<8|10>"
			      NSE_LAN_DESC_CACHE_ARG "=<1|2|3>"
			      NSE_LAN_TX_RS_ARG "=<0|1>"
			      NSE_ENABLE_AUTO_RESET_ARG "=<0|1>"
);
RTE_LOG_REGISTER_SUFFIX(nse_logtype_init, init, NOTICE);
RTE_LOG_REGISTER_SUFFIX(nse_logtype_driver, driver, NOTICE);
#ifdef RTE_ETHDEV_DEBUG_RX
	RTE_LOG_REGISTER_SUFFIX(nse_logtype_rx, rx, DEBUG);
#endif
#ifdef RTE_ETHDEV_DEBUG_TX
	RTE_LOG_REGISTER_SUFFIX(nse_logtype_tx, tx, DEBUG);
#endif
