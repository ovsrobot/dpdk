/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_TYPE_H_
#define _NSE_TYPE_H_

#include "nse_osdep.h"
#include "nse_list.h"
#include "nse_adminq.h"
#include "nse_aqm.h"
#include "nse_mem.h"
#include "nse_bitops.h"
#include "nse_hw_conf.h"
#include "nse_fw_conf.h"
#include "nse_lmac_phy.h"
#include "nse_lan_tx_rx.h"
#include "nse_vsi_vlan.h"

#define DRV_VERSION_MAJOR	0
#define DRV_VERSION_MINOR	1
#define DRV_VERSION_MINI	0
#define DRV_VERSION_PATCH	0
#define DRV_VERSION_BUILD	0

#define NSE_HIGH_RESET_WAIT_TIMEOUT_BASE	2000	/* 2000 x 10 ms = 20 s */
#define NSE_PF_RESET_WAIT_TIMEOUT_BASE		1000	/* 1000 x 10 ms = 10 s */
#define NSE_RESET_WAIT_TICK			10	/* ms */

#define NSE_MAX_TRAFFIC_CLASS	8
#define NSE_DFLT_TRAFFIC_CLASS	BIT(0)

#define NSE_VSI_INVAL_ID	0xFFFF
/* this is static max-max value, sometimes should use nse_hw_conf->max_vsi_space */
#define NSE_MAX_VSI		256
#define NSE_NO_VSI		0xFFFF
#define NSE_MAIN_VSI_MAX_QPS	256

#define NSE_INVAL_Q_ID		0xFFFF
#define NSE_INVAL_Q_HANDLE	0xFFFF
#define NSE_IRQLL_INVALD_MSIX	0xFFFF
#define NSE_SCHED_INVAL_TNID	0xFFFFFFFF

#define NSE_RSS_KEY_SIZE	40 /* size of RSS Hash Key in bytes */

#define NSE_FRAME_SIZE_MAX	9500

#define NSE_EXIST_MAGIC		0x80888926

#define NSE_LAN_DESC_CACHE_TX	0x1
#define NSE_LAN_DESC_CACHE_RX	0x2

enum nse_pf_flags {
	NSE_PF_FW_LLDP_AGENT_DFLT_ENA,	/* FW-LLDP-agent default running from NVM setting */
	NSE_PF_FLAGS_NBITS		/* must be last */
};

enum nse_pf_state {
	NSE_NEEDS_RESTART,
	NSE_ADMINQ_EVENT_PENDING,
	NSE_VF_DIS,
	NSE_SERVICE_SCHED,
	NSE_SERVICE_DIS,
	NSE_OICR_INTR_DIS,		/* Global OICR interrupt disabled */
	NSE_VF_RESETS_DISABLED,		/* disable resets during remove */
	NSE_STATE_NBITS			/* must be last */
};

struct nse_pf_sw_conf {
	/* fixed, only set at init time, not changed after */
	bool lan_tx_use_cq;
	bool lan_tx_use_cq_for_vf;
};

struct nse_res_tracker {
	u16 num_entries;
	u16 end;
	u16 list[];
};

struct nse_sw {
	u16 sw_id; /* switch ID for this switch */
	u16 bridge_mode; /* VEB/VEPA/Port Virtualizer */
};

#define BRIDGE_MODE_VEB		0 /* Default loopback mode */
#define BRIDGE_MODE_VEPA	1 /* 802.1Qbg defined VEPA mode */

struct nse_vsi_hw_stats_raw {
	struct nse_aqc_rc_dma_chan_per_vsi_stats raw_vsi_stats;
};

struct nse_vsi_hw_stats {
	u64 rx_drop_err;
	u64 rx_drop_no_desc;
	u64 rx_dpkt;
	u64 rx_goct;
	u64 rx_gpkt;
	u64 rx_mpkt;
	u64 rx_bpkt;
	u64 rx_upkt;

	u64 tx_gptc;
	u64 tx_gotc;
	u64 tx_dptc;
	u64 tx_mptc;
	u64 tx_bptc;
	u64 tx_uptc;
};

struct nse_hw_port_stats_raw {
	struct nse_aqc_lmac_stats raw_lmac_stats;
	struct nse_aqc_qos_db_stat_cnt raw_db_stats;
};

/* Statistics collected by the MAC */
struct nse_hw_port_stats {
	u64 tx_pkts_good_bad;
	u64 tx_pkts_good;
	u64 tx_pkts_bad;
	u64 tx_bytes_good_bad;
	u64 tx_bytes_good;
	u64 tx_bytes_bad;
	u64 tx_broadcast_good_bad;
	u64 tx_broadcast_good;
	u64 tx_broadcast_bad;
	u64 tx_multicast_good_bad;
	u64 tx_multicast_good;
	u64 tx_multicast_bad;
	u64 tx_unicast_good_bad;
	u64 tx_unicast_good;
	u64 tx_unicast_bad;
	u64 tx_64_good_bad;
	u64 tx_64_to_127_good_bad;
	u64 tx_128_to_255_good_bad;
	u64 tx_256_to_511_good_bad;
	u64 tx_512_to_1023_good_bad;
	u64 tx_1024_to_max_good_bad;
	u64 tx_underflow_error;
	u64 tx_lfc;
	u64 tx_pfc;

	u64 rx_pkts_good_bad;
	u64 rx_pkts_good;
	u64 rx_pkts_bad;
	u64 rx_bytes_good_bad;
	u64 rx_bytes_good;
	u64 rx_bytes_bad;
	u64 rx_broadcast_good_bad;
	u64 rx_broadcast_good;
	u64 rx_broadcast_bad;
	u64 rx_multicast_good_bad;
	u64 rx_multicast_good;
	u64 rx_multicast_bad;
	u64 rx_unicast_good_bad;
	u64 rx_unicast_good;
	u64 rx_unicast_bad;
	u64 rx_64_good_bad;
	u64 rx_64_to_127_good_bad;
	u64 rx_128_to_255_good_bad;
	u64 rx_256_to_511_good_bad;
	u64 rx_512_to_1023_good_bad;
	u64 rx_1024_to_max_good_bad;
	u64 rx_undersize_good;
	u64 rx_oversize_good;
	u64 rx_crc_error;
	u64 rx_runt_error;
	u64 rx_jabber_error;
	u64 rx_length_error;
	u64 rx_out_of_range;

	u64 rx_lfc;
	u64 rx_pfc;

	u64 rx_error;

	u64 fdir_match;
	u64 fdir_miss;

	u64 tx_lfc_xoff;
	u64 tx_lfc_xon;
	u64 rx_lfc_xoff;
	u64 rx_lfc_xon;
	u64 tx_pfc_xoff[8];
	u64 tx_pfc_xon[8];
	u64 rx_pfc_xoff[8];
	u64 rx_pfc_xon[8];

	/* DB stats, not show all, but some */
	u64 db_rpb_rx_pkt[9]; /* am is 8, ms is 9 */
	u64 db_rpb_rx_pkt_sum;
	u64 db_rpb_miss_pkt[9];
	u64 db_rpb_miss_pkt_sum;

	u64 db_rdb_rx_pkt;
	u64 db_rdb_drp_pkt;
	u64 db_rdb_miss_pkt;
};

struct nse_pf {
	struct nse_adapter *adapter;
	struct rte_eth_dev_data *dev_data;
	bool adapter_stopped;
	struct rte_ether_addr dev_addr; /* PF device mac address */
	nse_declare_bitmap(flags, NSE_PF_FLAGS_NBITS);
	nse_declare_bitmap(state, NSE_STATE_NBITS);

	struct nse_pf_sw_conf sw_conf;

	struct nse_hw_port_stats stats;
	struct nse_hw_port_stats stats_prev;
	struct nse_hw_port_stats stats_new;
	struct nse_hw_port_stats_raw stats_raw;
	bool stat_prev_loaded;

	u16 stag_ethertype;
	u16 vxlan_port;
	u16 vxlan_gpe_port;
	u16 geneve_port;

	struct nse_vsi *main_vsi;
	u16 vsi_space_start;
	u16 vsi_space_size;
	struct nse_res_tracker *vsi_tracker;
	struct nse_lock vsi_tracker_mutex;
	struct nse_vsi **vsi; /* VSIs created by the driver */
	u16 next_nonvf_vsi; /* Next free slot in pf->vsi[], for non-VF VSI - 0-based */
	u16 nonvf_vsi_region_size;

	u16 lan_rxq_space_start;
	u16 lan_rxq_space_size;
	u16 lan_txq_space_start;
	u16 lan_txq_space_size;
	u16 lan_txcq_space_start;
	u16 lan_txcq_space_size;
	u16 lan_txcq_space_valid;
	struct nse_res_tracker *lan_rxq_tracker;
	struct nse_res_tracker *lan_txq_tracker;
	struct nse_res_tracker *lan_txcq_tracker;
	struct nse_lock lan_rxq_tracker_mutex;
	struct nse_lock lan_txq_tracker_mutex;
	struct nse_lock lan_txcq_tracker_mutex;

	u16 rss_lut_start;
	u16 rss_lut_size;
	struct nse_res_tracker *rss_lut_tracker;
	struct nse_lock rss_lut_tracker_mutex;

	u16 irq_space_start;
	u16 irq_space_size;

	struct nse_res_tracker *irq_tracker_self_region;
	u16 irq_tracker_self_region_size;
	struct nse_lock irq_tracker_self_region_mutex;

	u16 misc_irq_idx;
	u32 oicr_ena;

	struct nse_dma_mem tso_hsb;
	bool tso_hsb_usable;

	struct nse_sw first_sw; /* first switch created by firmware */
};

#define NSE_RXQ_RSS_LUT_SCALE	4

enum nse_rxdid {
	NSE_RXDID_FLEX_BLANK		= 0,
	NSE_RXDID_FLEX_NIC		= 1,
	NSE_RXDID_FLEX_SWITCHDEV	= 2,
	NSE_RXDID_MAX			= 16,
};

/* Software VSI types. */
enum nse_vsi_type {
	NSE_VSI_PF = 0,
	NSE_VSI_VF = 1,
	NSE_VSI_SWITCHDEV_CTRL = 2,
};

enum nse_bw_type {
	NSE_BW_TYPE_PIR,
	NSE_BW_TYPE_CIR,
	NSE_BW_TYPE_CNT /* This must be last */
};

struct nse_bw_type_info {
	nse_declare_bitmap(bw_t_bitmap, NSE_BW_TYPE_CNT);
	u32 pir_user_bw; /* in kbps */
	u32 cir_user_bw; /* in kbps */
};

/* VSI queue context structure for given TC */
struct nse_q_ctx {
	u16  q_handle;
	u32  q_tnid;
	/* bw_t_info saves queue BW information */
	struct nse_bw_type_info bw_t_info;
};

struct nse_sched_vsi_info {
	struct nse_sched_node *vsi_node[NSE_MAX_TRAFFIC_CLASS];
	struct nse_sched_node *ag_node[NSE_MAX_TRAFFIC_CLASS];
	u16 max_lanq[NSE_MAX_TRAFFIC_CLASS];
	/* bw_t_info saves VSI BW information */
	struct nse_bw_type_info bw_t_info[NSE_MAX_TRAFFIC_CLASS];
};

/* VSI context structure for add/get/update/free operations */
struct nse_vsi_ctx {
	u16 vsi_abs_num; /* VSI abs ID, always set to be nse_vsi->vsi_abs_num */
	struct nse_aqc_vsi_props info;
	struct nse_sched_vsi_info sched;
	u16 num_lan_q_entries[NSE_MAX_TRAFFIC_CLASS];
	struct nse_q_ctx *lan_q_ctx[NSE_MAX_TRAFFIC_CLASS];
};

struct nse_vsi_sw_conf {
	bool lan_tx_use_cq; /* fixed, set from pf_sw_conf */
};

/* MAC filter structure */
struct nse_mac_filter_info {
	struct rte_ether_addr mac_addr;
};

/* MAC filter list structure */
struct nse_mac_filter {
	TAILQ_ENTRY(nse_mac_filter) next;
	struct nse_mac_filter_info mac_info;
};

TAILQ_HEAD(nse_mac_filter_list, nse_mac_filter);

struct nse_vlan {
	u16 tpid;
	u16 vid;
	u8 prio;
};

#define NSE_VLAN(tpid, vid, prio)	\
	((struct nse_vlan){ tpid, vid, prio })

/* VLAN filter structure */
struct nse_vlan_filter_info {
	struct nse_vlan vlan;
};

/* VLAN filter list structure */
struct nse_vlan_filter {
	TAILQ_ENTRY(nse_vlan_filter) next;
	struct nse_vlan_filter_info vlan_info;
};

TAILQ_HEAD(nse_vlan_filter_list, nse_vlan_filter);

struct nse_tc_cfg {
	u8 numtc; /* Total number of enabled TCs */
	u16 ena_tc; /* Tx map */
};

struct nse_vsi {
	struct nse_adapter *adapter;
	struct nse_pf *pf;
	struct nse_hw *hw;
	struct nse_sw *vsw; /* switch this VSI is on */
	struct nse_port_info *port_info;

	struct nse_aqc_vsi_props info; /* VSI properties */
	enum nse_vsi_type type; /* VSI types */
	struct nse_vsi_sw_conf sw_conf;
	u32 rxdid;

	struct nse_vlan port_vlan_info; /* Port VLAN ID, QoS, and TPID */
	struct nse_vsi_vlan_ops inner_vlan_ops;
	struct nse_vsi_vlan_ops outer_vlan_ops;
	u16 num_vlan;

	struct nse_mac_filter_list main_vsi_mac_list; /* mac filter list */
	u16 main_vsi_mac_num; /* Total mac number */
	struct nse_vlan_filter_list main_vsi_vlan_list; /* vlan filter list */
	u16 main_vsi_vlan_num; /* Total VLAN number */

	struct nse_ring **rx_rings;
	struct nse_ring **tx_rings;
	struct nse_ring **txcq_rings;

	/* queue information */
	u16 vsi_rxq_space_start; /* relative ID in PF rxq/txq space */
	u16 vsi_txq_space_start;
	u16 vsi_txcq_space_start; /* rel ID in PF space */
	u16 alloc_rxq; /* Allocated Rx queues */
	u16 alloc_txq; /* Allocated Tx queues */
	u16 alloc_txcq;
	u16 num_rxq; /* Used Rx queues */
	u16 num_txq; /* Used Tx queues */
	u16 num_txcq;
	u16 *rxq_vec_map;
	u16 *txq_vec_map;
	u16 *txcq_vec_map;

	u16 base_vector;
	u16 num_q_vectors;

	u16 vsi_abs_num; /* HW (absolute) index of this VSI */
	u16 vsi_rel_num; /* relative index of this VSI, inside PF VSI space */
	u16 idx; /* vsi_handle: SW index in hw->vsi_ctx, relative index in pf */
	u16 nonvf_vsi_res_owner_id; /* from nse_nonvf_vsi_owner_id(), only for nonVF VSI */

	u8 vlan_anti_spoof_on; /* The VLAN anti-spoofing enabled */
	u8 vlan_filter_on; /* The VLAN filter enabled */
	u8 vlan_tx_flag;

	struct nse_tc_cfg tc_cfg;

	/* rss information */
	u16 rss_key_size;
	u16 rss_lut_start;
	u16 rss_lut_size;
	u16 rss_lut_size_log2;
	u16 rss_lut_size_aligned; /* 1 << log2 */
	u32 rss_ctl;
	u32 rss_ctl_user_req_alg;
	u16 *rss_lut;
	u8 *rss_key;
	u64 rss_hf;

	struct nse_vsi_hw_stats hw_stats;
	struct nse_vsi_hw_stats hw_stats_prev;
	struct nse_vsi_hw_stats hw_stats_new;
	struct nse_vsi_hw_stats_raw hw_stats_raw;
	bool hw_stats_prev_loaded;
};

struct nse_ring {
	struct nse_vsi *vsi; /* Backreference to associated VSI */
	struct nse_pf *pf; /* Backreference to associated VSI's owner PF */
	struct nse_hw *hw;

	/* only used for non-VF VSI */
	union {
		void *rxq; /* struct nse_rx_queue */
		void *txq; /* struct nse_tx_queue */
		void *txcq; /* struct nse_txcq_queue */
	};

	/* Note, below fields are not common to rxq/txq/txcq */

	volatile u8 *tail; /* register address of tail */
	u64 dma;
	u32 count; /* Number of descriptors, CQ count should be u32 to accommodate */
	u16 q_index; /* Queue number of ring */
	u16 q_handle; /* Queue handle per TC */
	u16 reg_idx; /* HW register index of the ring */
	u16 abs_id; /* lan-channel absolute ID */
	u32 txq_tnid; /* Added Tx queue TNID */

	union {
		struct nse_lan_rxq_ctx saved_lan_rxq_ctx;
		struct nse_lan_txq_ctx saved_lan_txq_ctx;
		struct nse_lan_txcq_ctx saved_lan_txcq_ctx;
	};

	bool need_irqll;
	u16 irqll_msix;
	bool already_in_irqll;

	/* from nse_rx_queue */
	u16 rx_buf_len; /* The packet buffer size */
	u16 rx_hdr_len; /* The header buffer size */
	u16 max_pkt_len; /* Maximum packet length */
	u32 rxseg_split_proto_hdr;
	bool enabled; /* is Q enabled, from HW prospective */
};

enum nse_probe_remove_state {
	NSE_PROBE_REMOVE_STATE_IN_PROBE  = 1,  /* in probe_first, not probe_again */
	NSE_PROBE_REMOVE_STATE_IN_REMOVE = 2,
};

#define NSE_LOOPBACK_MODE_SWITCH	1
#define NSE_LOOPBACK_MODE_LMAC		2
#define NSE_LOOPBACK_MODE_PHY		3

struct nse_devargs {
	u32 timeout_scale;
	u32 loopback_mode;
	u32 req_fec_from_user;
	u32 force_ephy_ftype;
	bool lan_tx_use_cq;
	bool lan_tx_use_cq_for_vf;
	bool bypass_sched;
	u32 sch_tree_scheme;
	u32 lan_desc_cache;
	bool lan_tx_rs;
	bool auto_reset;
};

/* Bus parameters */
struct nse_bus_info {
	u16 device;
	u8 func;
	u8 bus_num;
};

/* MAC types */
enum nse_mac_type {
	NSE_MAC_TYPE_UNKNOWN = 0,
	NSE_MAC_TYPE_AMBER,
	NSE_MAC_TYPE_MOONSTONE,
};

enum nse_pf_type {
	NSE_PF_TYPE_NORMAL		= 0,
	NSE_PF_TYPE_MH_DPU_PRIMARY	= 1,
	NSE_PF_TYPE_MH_DPU_SECONDARY	= 2,
	NSE_PF_TYPE_MAX,
};

struct nse_hw_func_caps {
	bool func_caps_valid;	/* the whole struct contains valid data */

	u8 hw_platform_valid;
	u32 hw_platform;

	/* basic info */
	u8 pcore_id;
	u8 pcore_pf_id;
	u8 dma_id;
	u8 dma_pf_id;
	u8 chan_id;
	u8 chan_pf_id;
	u8 lan_id;
	enum nse_pf_type pf_type;

	u8 lan_bitmap;
	u8 pcore_0_pf_bitmap;
	u8 pcore_1_pf_bitmap;
	u8 cur_pcore_pf_bitmap;

	/* vsi space info */
	u8 vsi_space_valid;
	u8 first_vsi;
	u8 last_vsi;

	/* lan-rxq space info */
	u8 lanrxq_space_valid;
	u16 first_lanrxq;
	u16 last_lanrxq;

	/* lan-txq space info */
	u8 lantxq_space_valid;
	u16 first_lantxq;
	u16 last_lantxq;

	/* irq space info */
	u8 irq_space_valid;
	u16 first_irq;
	u16 last_irq;

	/* VF space info */
	u8 vf_space_valid;
	u8 first_vf;
	u8 vf_num;	/* max VF supported */

	/* lan-txcq space info */
	u8 lan_txcq_space_valid;
	u16 first_lan_txcq;
	u16 last_lan_txcq;

	/* rdma-qset space info */
	u8 rdma_qset_space_valid;
	u16 first_rdma_qset;
	u16 last_rdma_qset;

	u8 supported_link_types_speeds_from_fw;	/* if told by FW */
	u32 supported_link_speeds;
	u64 supported_link_types;
};

struct nse_mac_info {
	u8 lan_addr[ETH_ALEN];
	u8 perm_addr[ETH_ALEN];
	u8 port_addr[ETH_ALEN];
	u8 wol_addr[ETH_ALEN];
};

#define NSE_SCHED_STATE_INIT	0x0
#define NSE_SCHED_STATE_READY	0x1

#define NSE_SCH_TREE_MAX_LAYERS_NUM	16
#define NSE_SCH_TREE_SCHEME_6_LAYERS	6 /* Moonstone use 6 layer */
#define NSE_SCH_TREE_SCHEME_7_LAYERS	7 /* used on Amber-FPGA only */
#define NSE_SCH_TREE_SCHEME_8_LAYERS	8
#define NSE_SCH_TREE_SCHEME_10_LAYERS	10

#define NSE_SCHED_NODE_OWNER_LAN	0
#define NSE_SCHED_NODE_OWNER_AE		1
#define NSE_SCHED_NODE_OWNER_RDMA	2

struct nse_sched_node {
	void *hw;
	struct nse_sched_node *parent;
	/* next sibling in the same layer, like in pi->sib_head */
	struct nse_sched_node *layer_sibling;

	struct list_head direct_children_list;
	struct list_head direct_sibling;

	u16 num_children;
	u8 layer_id;
	u32 tnid; /* seid = (tnid >> 1), idx_in_se = (tnid & 0x1) */
	u32 suid;
	u32 logic_idx_in_su;
	u32 old_suid;
	u32 old_logic_idx_in_su;
	u32 flags;
	u8 in_use; /* suspended or in use */

	u16 vsi_handle;
	u16 vsi_abs_id;

	/* only make sense to LEAF-node */
	u16 qid;
	u16 qid_type;

	u8 tc_num;
	u8 owner;

	struct nse_sch_node_param sch_param;
};

struct nse_sched_layer_info {
	/* descriptive name of this layer, no actual use, only for display */
	char layer_name[32];
	u32 layer_id;
	/* max children number of a node allowed in this layer */
	u16 max_children;
	u16 flags;
};

struct nse_sched_layer_bp {
	const char *name;
	u16 max_children;
	u8 role;
};

struct nse_sched_info {
	struct nse_lock sched_lock; /* protect access to TX Sched tree */
	u8 sched_state;

	/* Tx Scheduler values */
	u16 layers_num;
	struct nse_sched_layer_info layers_info[NSE_SCH_TREE_MAX_LAYERS_NUM];

	u16 port_node_tnid;
	u16 tc_node_tnid_start;
	u16 tc_node_tnid_end;
	u16 layer_id_sw_entry_point;
	u16 layer_id_vsi;
	u16 layer_id_qgrp;
	u16 layer_id_leaf;
	unsigned int node_space_start;
	unsigned int node_space_size;

	/* shortcut to layer_info->max_children[] */
	u16 max_children[NSE_SCH_TREE_MAX_LAYERS_NUM];

	struct nse_sched_node *root;	/* Root Node per Port */
	struct nse_sched_node *port_node;
	struct nse_sched_node *tc_nodes[NSE_MAX_TRAFFIC_CLASS];
	struct nse_sched_node *layer_sibling_head[NSE_MAX_TRAFFIC_CLASS]
					      [NSE_SCH_TREE_MAX_LAYERS_NUM];

	/* u32 is not enough, should use u64 */
	u64 max_bw_per_lan_port;	/* Kbps */
	u64 max_bw_per_lan_channel;	/* Kbps */

	u64 *factor_tbl;
};

struct nse_port_info {
	struct nse_hw *hw;		/* back pointer to HW instance */
	struct nse_mac_info mac;
	struct nse_lmac_phy_info lmac_phy_info;
	struct nse_sched_info sched_info;
	u16 sw_id;
	u16 pf_vf_num;
	u8 lport;
	u8 is_vf;
};

/* member of hw->switch_info->lut_list array, indexed by lut_id
 * multi recipes in different profile will be mapping to one lut info
 * so this lut_info struct represent for recipe template
 */
struct nse_lut_info {
	u16 lut_id;
	struct list_head filt_rules;
	struct nse_lock filt_rule_lock;
	struct list_head filt_replay_rules;
};

#define NSE_MAX_NUM_LUTS	256

struct nse_switch_info {
	struct nse_hw *hw; /*back to hw*/
	struct list_head vsi_list_map_head;
	struct nse_lock vsi_list_lock;
	struct nse_lut_info *lut_list; /* it is array */
};

#define NSE_LEGACY_MAC_TALBE_ENTRY_NUM 16
#define NSE_LEGACY_VLAN_TALBE_ENTRY_NUM 8
#define NSE_LEGACY_ETHTYPE_TALBE_ENTRY_NUM 8

struct nse_legacy_mac_fltr {
	u8 addr[ETH_ALEN];
	u16 state; /* bitmask */
	u8 vsi_list;
};

struct nse_legacy_vlan_fltr {
	u16 vid;
	u16 state; /* bitmask */
	u8 vsi_list;
};

struct nse_legacy_ethtype_fltr {
	u16 ethtype;
	u16 state; /* bitmask */
	u8 vsi_list;
};

struct nse_legacy_switch {
	struct nse_hw *hw; /*back to hw*/
	struct nse_lock mac_tbl_lock;
	u32 num_mac_entries;
	struct nse_legacy_mac_fltr mac_table[NSE_LEGACY_MAC_TALBE_ENTRY_NUM];
	struct nse_lock vlan_tbl_lock;
	u32 num_vlan_entries;
	struct nse_legacy_vlan_fltr vlan_table[NSE_LEGACY_VLAN_TALBE_ENTRY_NUM];
	struct nse_lock ethtype_tbl_lock;
	u32 num_ethtype_entries;
	struct nse_legacy_ethtype_fltr ethtype_table[NSE_LEGACY_ETHTYPE_TALBE_ENTRY_NUM];
};

enum nse_reset_req {
	NSE_RESET_REQ_POR			= 0,
	NSE_RESET_REQ_INVAL			= 0,
	NSE_RESET_REQ_NO_RESET			= 0,

	NSE_RESET_REQ_PFR			= 1,

	/* DPDK driver itself never initiates core-reset -- but other Linux driver or FW might */
	NSE_RESET_REQ_HIGH_RESET		= 2,
	NSE_RESET_REQ_HIGH_RESET_CORER		= 2,
};

static inline bool nse_is_high_reset_type(enum nse_reset_req r)
{
	return r > NSE_RESET_REQ_PFR;
}

enum nse_reset_state {
	NSE_RESET_STATE_PREPARED_FOR_RESET,
	NSE_RESET_STATE_PFR_IN_PROGRESS,	/* PFR */
	NSE_RESET_STATE_PFLR_IN_PROGRESS,	/* PFLR */
	NSE_RESET_STATE_OICR_RECV,
	NSE_RESET_STATE_HIGH_RESET_CORER_REQ,	/* this driver instance is requesting core-reset */
	NSE_RESET_STATE_HIGH_RESET_CORER_RECV,	/* set by OICR handler */
	NSE_RESET_STATE_IN_AUTO_RESET_REBUILD,
	NSE_RESET_STATE_FAILED,			/* set by reset/rebuild */
	NSE_RESET_STATE_NBITS			/* must be last */
};

/* Port hardware description */
struct nse_hw {
	u8 *hw_addr;

	u64 debug_mask; /* NSE_DBG_XXX */
	struct nse_devargs devargs;

	/* pci info */
	u16 device_id;
	u16 vendor_id;
	u16 subsystem_device_id;
	u16 subsystem_vendor_id;
	struct nse_bus_info bus;

	enum nse_mac_type mac_type;

	/* basic info from nse_hw_func_caps */
	u8 pcore_id;
	u8 pcore_pf_id;
	u8 dma_id;
	u8 dma_pf_id;
	u8 chan_id;
	u8 chan_pf_id;
	u8 lan_id;
	u8 lan_bitmap;
	u8 cur_pcore_pf_bitmap;

	enum nse_pf_type pf_type;
	bool is_mh_dpu_secondary_pf;

	/* have any sibling PF using the same Channel ? */
	bool is_only_lan_in_chan;
	/* have any sibling PF using the same DMA ? */
	bool is_only_pf_in_dma;

	struct nse_hw_func_caps func_caps;	/* function capabilities */
	struct nse_hw_conf hw_conf;
	struct nse_fw_conf fw_conf;

	struct nse_port_info *port_info;
	struct nse_switch_info *switch_info; /* switch filter lists */
	struct nse_legacy_switch *legacy_switch; /*legacy switch filters*/
	struct nse_vsi_ctx *vsi_ctx[NSE_MAX_VSI];
	u8 evb_veb; /* true for VEB, false for VEPA */

	unsigned int probe_remove_state;

	struct nse_lock fwmng_lock; /* for serializing fwmng */
	struct nse_aqc_xchg_ver_fw_ver fw_ver;
	bool refused_by_fw;

	nse_declare_bitmap(reset_state, NSE_RESET_STATE_NBITS);
	bool high_reset_ongoing;
	u16 pfr_count;
	u16 high_reset_oicr_swint_count;
	u16 high_reset_oicr_corer_count;
	u16 reset_wait_flags_mask;

	bool no_poll;
	bool link_up;
	bool init_link_up;

	struct nse_aqm adminq; /* Also use it to acchieve PF mailboxq */
};

#endif /* _NSE_TYPE_H_ */
