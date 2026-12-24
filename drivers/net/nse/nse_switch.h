/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_SWITCH_H_
#define _NSE_SWITCH_H_

#define NSE_MAX_FLOW_ENCAP_CNT		2

#define NSE_FLTR_RX		BIT(0)
#define NSE_FLTR_TX		BIT(1)
#define NSE_FLTR_TX_RX		(NSE_FLTR_RX | NSE_FLTR_TX)

enum nse_sw_mode {
	NSE_SW_MODE_LEGACY = 0,
	NSE_SW_MODE_SWITCHDEV,
	NSE_SW_MODE_MAX
};

enum nse_vsi_list_type {
	NSE_VSI_LIST_TYPE_LEGACY = 0,
	NSE_VSI_LIST_TYPE_ADVANCED,
	NSE_VSI_LIST_TYPE_MAX
};

struct nse_vsi_list_map_info {
	struct list_head list_entry;
	nse_declare_bitmap(vsi_map, NSE_MAX_VSI);
	u16 vsi_list_id;
	/* counter to track how many rules are reusing this VSI list */
	RTE_ATOMIC(uint32_t)ref_cnt;
	u16 vsi_cnt; /* used by advanced filter */
	enum nse_vsi_list_type type;
};

/* Switch lut ID enum values are specific to hardware */
enum nse_sw_lkup_type {
	NSE_SW_LKUP_ETHERTYPE = 0,
	NSE_SW_LKUP_ROCE_MAC,
	NSE_SW_LKUP_MAC,
	NSE_SW_LKUP_MAC_VLAN,
	NSE_SW_LKUP_ETHERTYPE_MAC,
	NSE_SW_LKUP_VLAN,
	NSE_SW_LKUP_PROMISC,
	NSE_SW_LKUP_PROMISC_VLAN,
	NSE_SW_LKUP_BMC_MAC,
	NSE_SW_LKUP_LAST,
};

/* nse_sw_fwd_act_type is related to lut node only,
 * that means signal action in lut node.
 * If node state, NSE_LARGE_ACT is used.
 */
enum nse_sw_fwd_act_type {
	NSE_FWD_TO_VSI = 0,
	NSE_FWD_TO_VSI_LIST,
	NSE_FWD_TO_Q,
	NSE_FWD_TO_QGRP,
	NSE_DROP_PACKET,
	NSE_FWD_TO_LAN, /* to Lan only */
	NSE_LARGE_ACT,
	NSE_FAST_ACT,
	NSE_FWD_BMC,
	NSE_INVAL_ACT
};

enum nse_promisc_flags {
	NSE_PROMISC_UCAST_RX = 0x1,
	NSE_PROMISC_UCAST_TX = 0x2,
	NSE_PROMISC_MCAST_RX = 0x4,
	NSE_PROMISC_MCAST_TX = 0x8,
	NSE_PROMISC_BCAST_RX = 0x10,
	NSE_PROMISC_BCAST_TX = 0x20,
	NSE_PROMISC_VLAN_RX = 0x40,
	NSE_PROMISC_VLAN_TX = 0x80,
};

#define NSE_UCAST_PROMISC_BITS (NSE_PROMISC_UCAST_TX | NSE_PROMISC_UCAST_RX)
#define NSE_UCAST_VLAN_PROMISC_BITS (NSE_PROMISC_UCAST_TX | \
				     NSE_PROMISC_UCAST_RX | \
				     NSE_PROMISC_VLAN_TX  | \
				     NSE_PROMISC_VLAN_RX)
#define NSE_MCAST_PROMISC_BITS (NSE_PROMISC_MCAST_TX | NSE_PROMISC_MCAST_RX)
#define NSE_MCAST_VLAN_PROMISC_BITS (NSE_PROMISC_MCAST_TX | \
				     NSE_PROMISC_MCAST_RX | \
				     NSE_PROMISC_VLAN_TX  | \
				     NSE_PROMISC_VLAN_RX)

enum nse_promisc_mactype {
	NSE_PROMISC_MACTYPE_UCAST = 0,
	NSE_PROMISC_MACTYPE_BCAST = 0x0010,
	NSE_PROMISC_MACTYPE_MCAST = 0x0020,
};

struct nse_fltr_info {
	/* Look up type means LUT id fixed by firmware */
	enum nse_sw_lkup_type lkup_type;
	enum nse_sw_fwd_act_type fltr_act;
	/* rule ID returned by firmware once filter rule is created */
	u16 fltr_node_id;
	/* key0 in LUT */
	u16 sw_id;
	/* only valid in such LUT, which extract directioin MD as key */
	u16 dir;
	union {
		struct {
			u8 mac_addr[ETH_ALEN];
			u16 mactype;
		} mac;
		struct {
			u8 mac_addr[ETH_ALEN];
			u16 vlan_id;
		} mac_vlan;
		struct {
			u16 vlan_id;
			u16 tpid;
			u8 tpid_valid;
		} vlan;
		struct {
			u16 ethertype;
			u8 mac_addr[ETH_ALEN];
		} ethertype_mac;
		struct {
			u16 mactype;
			u16 vlan_id;
		} promisc;
	} l_data;
	/* Depending on filter action type */
	union {
		u16 q_id:10;
		u16 hw_vsi_id:10;
		u16 vsi_list_id:10;
	} fwd_id;

	/* Software VSI handle*/
	u16 vsi_handle;
	/* valid only in Tx Direction */
	u8 lb_en;
	u8 lan_en;
};

#define NSE_FILTER_DIR_INVD 0xFFFF
#define NSE_FILTER_DIR_RX   0
#define NSE_FILTER_DIR_TX   1

struct nse_fltr_list_entry {
	struct list_head list_entry;
	int status;
	struct nse_fltr_info fltr_info;
};

struct nse_fltr_mgmt_list_entry {
	/* back pointer to VSI list ID to VSI list mapping */
	struct nse_vsi_list_map_info *vsi_list_info;
	u16 vsi_count;
	u16 node_state_id;
	struct list_head list_entry;
	struct nse_fltr_info fltr_info;
};

#define NSE_NODE_STATE_ID_INVALD	0xffff

int nse_get_initial_sw_cfg(struct nse_hw *hw);
int nse_init_sw_fltr_mgmt(struct nse_hw *hw);
void nse_cleanup_sw_fltr_mgmt(struct nse_hw *hw);

int nse_add_mac_rule(struct nse_hw *hw, struct list_head *m_list);
int nse_add_eth_mac_rule(struct nse_hw *hw, struct list_head *em_list);
int nse_add_vlan_rule(struct nse_hw *hw, struct list_head *v_list);
int nse_add_mac_vlan_rule(struct nse_hw *hw, struct list_head *mv_list);
int nse_remove_rule_list(struct nse_hw *hw, struct list_head *list,
			 u32 allowed_types);
void nse_remove_vsi_fltr_rule(struct nse_hw *hw, u16 vsi_handle);

int nse_replay_vsi_all_fltr_flex(struct nse_hw *hw, u16 vsi_handle);
void nse_drain_sw_replay_list_flex(struct nse_hw *hw);
void nse_replace_sw_replay_list_flex(struct nse_hw *hw);

int nse_set_vsi_promisc(struct nse_hw *hw, u16 vsi_handle, u8 promisc_mask,
			u16 vid);
int nse_clear_vsi_promisc(struct nse_hw *hw, u16 vsi_handle, u8 promisc_mask,
			  u16 vid);

#endif /* _NSE_SWITCH_H_ */
