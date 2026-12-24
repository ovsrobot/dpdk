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

#define DRV_VERSION_MAJOR	0
#define DRV_VERSION_MINOR	1
#define DRV_VERSION_MINI	0
#define DRV_VERSION_PATCH	0
#define DRV_VERSION_BUILD	0

#define NSE_HIGH_RESET_WAIT_TIMEOUT_BASE	2000	/* 2000 x 10 ms = 20 s */
#define NSE_PF_RESET_WAIT_TIMEOUT_BASE		1000	/* 1000 x 10 ms = 10 s */
#define NSE_RESET_WAIT_TICK			10	/* ms */

#define NSE_VSI_INVAL_ID	0xFFFF
/* this is static max-max value, sometimes should use nse_hw_conf->max_vsi_space */
#define NSE_MAX_VSI		256

enum nse_pf_flags {
	NSE_PF_FW_LLDP_AGENT_DFLT_ENA,	/* FW-LLDP-agent default running from NVM setting */
	NSE_PF_FLAGS_NBITS		/* must be last */
};

struct nse_pf_sw_conf {
	/* fixed, only set at init time, not changed after */
	bool lan_tx_use_cq;
	bool lan_tx_use_cq_for_vf;
};

struct nse_pf {
	struct nse_adapter *adapter;
	nse_declare_bitmap(flags, NSE_PF_FLAGS_NBITS);

	struct nse_pf_sw_conf sw_conf;

	u16 stag_ethertype;
	u16 vxlan_port;
	u16 vxlan_gpe_port;
	u16 geneve_port;

	u16 vsi_space_start;
	u16 vsi_space_size;

	u16 lan_rxq_space_start;
	u16 lan_rxq_space_size;
	u16 lan_txq_space_start;
	u16 lan_txq_space_size;
	u16 lan_txcq_space_start;
	u16 lan_txcq_space_size;
	u16 lan_txcq_space_valid;

	u16 rss_lut_start;
	u16 rss_lut_size;

	u16 irq_space_start;
	u16 irq_space_size;

	struct nse_dma_mem tso_hsb;
	bool tso_hsb_usable;
};

#define NSE_RXQ_RSS_LUT_SCALE	4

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

struct nse_port_info {
	struct nse_hw *hw;		/* back pointer to HW instance */
	struct nse_mac_info mac;
	struct nse_lmac_phy_info lmac_phy_info;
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
	u8 evb_veb; /* true for VEB, false for VEPA */

	unsigned int probe_remove_state;

	struct nse_lock fwmng_lock; /* for serializing fwmng */
	struct nse_aqc_xchg_ver_fw_ver fw_ver;
	bool refused_by_fw;

	bool high_reset_ongoing;
	u16 reset_wait_flags_mask;

	struct nse_aqm adminq; /* Also use it to acchieve PF mailboxq */
};

#endif /* _NSE_TYPE_H_ */
