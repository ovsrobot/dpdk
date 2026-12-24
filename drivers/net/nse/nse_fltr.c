/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_type.h"
#include "nse_list.h"
#include "nse_logs.h"
#include "nse_switch.h"
#include "nse_switch_legacy.h"
#include "nse_common.h"
#include "nse_lib.h"
#include "nse_fltr.h"

/**
 * nse_fltr_free_list - free filter lists helper
 * @h: pointer to the list head to be freed
 *
 * Helper function to free filter lists
 */
static void
nse_fltr_free_list(struct list_head *h)
{
	struct nse_fltr_list_entry *e, *tmp;

	list_for_each_entry_safe(e, tmp, h, list_entry) {
		list_del(&e->list_entry);
		rte_free(e);
	}
}

/**
 * nse_fltr_add_entry_to_list - allocate and add filter entry to list
 * @info: filter info struct that gets added to the passed in list
 * @list: pointer to the list which contains MAC filters entry
 */
static int
nse_fltr_add_entry_to_list(struct nse_fltr_info *info, struct list_head *list)
{
	struct nse_fltr_list_entry *entry;

	entry = rte_zmalloc(NULL, sizeof(*entry), 0);
	if (!entry)
		return NSE_ERR_NOMEM;

	entry->fltr_info = *info;

	init_list_head(&entry->list_entry);
	list_add_tail(&entry->list_entry, list);

	return NSE_SUCCESS;
}

/**
 * nse_fltr_add_mac_to_list - add MAC filter info to exsisting list
 * @vsi: pointer to VSI struct
 * @list: list to add filter info to
 * @mac: MAC address to add
 * @act_type: filter act_type
 */
static int
nse_fltr_add_mac_to_list(struct nse_vsi *vsi, struct list_head *list,
			 const u8 *mac, enum nse_sw_fwd_act_type act_type)
{
	struct nse_fltr_info info = { 0 };

	info.sw_id = vsi->port_info->sw_id;
	info.lkup_type = NSE_SW_LKUP_MAC;
	info.fltr_act = act_type;
	info.vsi_handle = vsi->idx;
	ether_addr_copy(info.l_data.mac.mac_addr, mac);

	return nse_fltr_add_entry_to_list(&info, list);
}

/**
 * nse_fltr_prepare_mac - add or remove MAC rule
 * @vsi: pointer to VSI struct
 * @mac: MAC address to add
 * @act_type: act_type to be performed on filter match
 * @mac_action: pointer to add or remove MAC function
 */
static int
nse_fltr_prepare_mac(struct nse_vsi *vsi, const u8 *mac,
		     enum nse_sw_fwd_act_type act_type,
		     int (*mac_action)(struct nse_vsi *, struct list_head *))
{
	struct list_head tmp_list;
	int status;

	init_list_head(&tmp_list);

	status = nse_fltr_add_mac_to_list(vsi, &tmp_list, mac, act_type);
	if (status) {
		nse_fltr_free_list(&tmp_list);
		return status;
	}

	status = mac_action(vsi, &tmp_list);
	nse_fltr_free_list(&tmp_list);

	return status;
}

/**
 * nse_fltr_prepare_mac_and_broadcast - add or remove MAC and broadcast filter
 * @vsi: pointer to VSI struct
 * @mac: MAC address to add
 * @act_type: act_type to be performed on filter match
 * @mac_action: pointer to add or remove MAC function
 */
static int
nse_fltr_prepare_mac_and_broadcast(struct nse_vsi *vsi, const u8 *mac,
				   enum nse_sw_fwd_act_type act_type,
				   int (*mac_action)
				   (struct nse_vsi *, struct list_head *))
{
	u8 broadcast[ETH_ALEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
	struct list_head tmp_list;
	int status;

	init_list_head(&tmp_list);

	status = nse_fltr_add_mac_to_list(vsi, &tmp_list, mac, act_type);
	if (status)
		goto out;

	status = nse_fltr_add_mac_to_list(vsi, &tmp_list, broadcast, act_type);
	if (status)
		goto out;

	status = mac_action(vsi, &tmp_list);
out:
	nse_fltr_free_list(&tmp_list);
	return status;
}

static int
nse_fltr_add_mac_list(struct nse_vsi *vsi, struct list_head *list)
{
	if (!list || !vsi->hw)
		return NSE_ERR_PARAM;

	return nse_add_mac_rule(vsi->hw, list);
}

static int
nse_fltr_remove_mac_list(struct nse_vsi *vsi, struct list_head *list)
{
	if (!list || !vsi->hw)
		return NSE_ERR_PARAM;

	return nse_remove_rule_list(vsi->hw, list, RTE_BIT32(NSE_SW_LKUP_MAC));
}

static int
nse_fltr_add_mac_flex(struct nse_vsi *vsi, const u8 *mac,
		      enum nse_sw_fwd_act_type act_type)
{
	return nse_fltr_prepare_mac(vsi, mac, act_type, nse_fltr_add_mac_list);
}

static int
nse_fltr_add_mac_legacy(struct nse_vsi *vsi, const u8 *mac,
			enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;
	int status = NSE_SUCCESS;

	if (act_type != NSE_FWD_TO_VSI) {
		nse_err(hw,
			"[%s] only fwd_to_vsi action type is supported",
			__func__);
		return NSE_ERR_PARAM;
	}

	if (is_broadcast_ether_addr(mac)) {
		status = nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_set_rx_bam);
		if (status) {
			nse_err_s(hw, status, "[%s] Failed to set BAM", __func__);
			return NSE_ERR_DEV_NOT_SUP;
		}
	} else {
		if (is_zero_ether_addr(mac)) {
			nse_err(hw, "[%s] invalid mac zero address", __func__);
			return NSE_ERR_PARAM;
		}

		/*add to legacy mac table here.*/
		status = nse_legacy_sw_add_mac(hw, mac, vsi->idx);
		if (!status)
			return status;

		if (status == NSE_ERR_ALREADY_EXISTS) {
			nse_warn(hw,
				 "[%s] mac_addr " ETHER_ADDR_PRT_FMT " is already added to vsi(%d)",
				 __func__, ETHER_ADDR_BYTES(mac), vsi->vsi_abs_num);
			return NSE_SUCCESS;
		}

		nse_err_s(hw, status, "[%s] Failed to add mac filter", __func__);
	}

	return status;
}

/**
 * nse_fltr_add_mac - add single MAC filter
 * @vsi: pointer to VSI struct
 * @mac: MAC to add
 * @act_type: act_type to be performed on filter match
 */
int
nse_fltr_add_mac(struct nse_vsi *vsi, const u8 *mac,
		 enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;
	int status = NSE_SUCCESS;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		status = nse_fltr_add_mac_flex(vsi, mac, act_type);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		status = nse_fltr_add_mac_legacy(vsi, mac, act_type);

	return status;
}

static int
nse_fltr_remove_mac_legacy(struct nse_vsi *vsi, const u8 *mac,
			   enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;
	int status = NSE_SUCCESS;

	if (is_zero_ether_addr(mac)) {
		nse_err(hw, "[%s] invalid mac zero address", __func__);
		return NSE_ERR_PARAM;
	}

	if (act_type != NSE_FWD_TO_VSI) {
		nse_err(hw,
			"[%s] only fwd_to_vsi action type is supported",
			__func__);
		return NSE_ERR_PARAM;
	}

	if (is_broadcast_ether_addr(mac)) {
		status = nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_clear_rx_bam);
		if (status) {
			nse_err_s(hw, status,
				  "[%s] Failed to clear BAM",
				  __func__);
			return NSE_ERR_DEV_NOT_SUP;
		}
	} else {
		status = nse_legacy_sw_remove_mac(hw, mac, vsi->idx);
		if (status && status != NSE_ERR_DOES_NOT_EXIST) {
			nse_err_s(hw, status,
				  "[%s] Failed to remove mac filter",
				  __func__);
			return status;
		} else if (status == NSE_ERR_DOES_NOT_EXIST) {
			nse_warn(hw,
				"[%s] mac_addr " ETHER_ADDR_PRT_FMT " is not existed in vsi(%d)",
				__func__, ETHER_ADDR_BYTES(mac), vsi->vsi_abs_num);
		}
	}

	return NSE_SUCCESS;
}

static int
nse_fltr_remove_mac_flex(struct nse_vsi *vsi, const u8 *mac,
			 enum nse_sw_fwd_act_type act_type)
{
	return nse_fltr_prepare_mac(vsi, mac, act_type,
				    nse_fltr_remove_mac_list);
}

/**
 * nse_fltr_remove_mac - remove MAC filter
 * @vsi: pointer to VSI struct
 * @mac: filter MAC to remove
 * @act_type: act_type to remove
 */
int
nse_fltr_remove_mac(struct nse_vsi *vsi, const u8 *mac,
		    enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;
	int status = NSE_SUCCESS;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		status = nse_fltr_remove_mac_flex(vsi, mac, act_type);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		status = nse_fltr_remove_mac_legacy(vsi, mac, act_type);

	return status;
}

static int
nse_fltr_add_vlan_list(struct nse_vsi *vsi, struct list_head *list)
{
	return nse_add_vlan_rule(vsi->hw, list);
}

static int
nse_fltr_remove_vlan_list(struct nse_vsi *vsi, struct list_head *list)
{
	return nse_remove_rule_list(vsi->hw, list,
				     RTE_BIT32(NSE_SW_LKUP_VLAN));
}

static int
nse_fltr_add_mac_vlan_list(struct nse_vsi *vsi, struct list_head *list)
{
	return nse_add_mac_vlan_rule(vsi->hw, list);
}

static int
nse_fltr_remove_mac_vlan_list(struct nse_vsi *vsi, struct list_head *list)
{
	return nse_remove_rule_list(vsi->hw, list,
				     RTE_BIT32(NSE_SW_LKUP_MAC_VLAN));
}

static int
nse_fltr_add_vlan_to_list(struct nse_vsi *vsi, struct list_head *list,
			  struct nse_vlan *vlan)
{
	struct nse_fltr_info info = { 0 };

	info.sw_id = vsi->port_info->sw_id;
	info.lkup_type = NSE_SW_LKUP_VLAN;
	info.fltr_act = NSE_FWD_TO_VSI;
	info.vsi_handle = vsi->idx;
	info.l_data.vlan.vlan_id = vlan->vid;
	info.l_data.vlan.tpid = vlan->tpid;
	info.l_data.vlan.tpid_valid = true;

	return nse_fltr_add_entry_to_list(&info, list);
}

static int
nse_fltr_add_mac_vlan_to_list(struct nse_vsi *vsi, struct list_head *list,
			      const u8 *mac, u16 vlan_id,
			      enum nse_sw_fwd_act_type act_type)
{
	struct nse_fltr_info info = { 0 };

	if (!is_valid_ether_addr(mac) ||
	    is_broadcast_ether_addr(mac) || !vlan_id)
		return NSE_ERR_PARAM;

	info.sw_id = vsi->port_info->sw_id;
	info.lkup_type = NSE_SW_LKUP_MAC_VLAN;
	info.fltr_act = act_type;
	info.vsi_handle = vsi->idx;
	info.l_data.mac_vlan.vlan_id = vlan_id;
	ether_addr_copy(info.l_data.mac_vlan.mac_addr, mac);

	return nse_fltr_add_entry_to_list(&info, list);
}

static int
nse_fltr_prepare_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan,
		      int (*vlan_action)(struct nse_vsi *, struct list_head *))
{
	struct list_head tmp_list;
	int status;

	init_list_head(&tmp_list);

	status = nse_fltr_add_vlan_to_list(vsi, &tmp_list, vlan);
	if (status) {
		nse_fltr_free_list(&tmp_list);
		return status;
	}

	status = vlan_action(vsi, &tmp_list);
	nse_fltr_free_list(&tmp_list);

	return status;
}

static int
nse_fltr_prepare_mac_vlan(struct nse_vsi *vsi, const u8 *mac, u16 vlan_id,
			  enum nse_sw_fwd_act_type act_type,
			  int (*mac_vlan_action)(struct nse_vsi *,
						 struct list_head *))
{
	struct list_head tmp_list;
	int status;

	init_list_head(&tmp_list);

	status = nse_fltr_add_mac_vlan_to_list(vsi, &tmp_list, mac, vlan_id,
					       act_type);
	if (status) {
		nse_fltr_free_list(&tmp_list);
		return status;
	}

	status = mac_vlan_action(vsi, &tmp_list);
	nse_fltr_free_list(&tmp_list);

	return status;
}

static int
nse_fltr_add_vlan_flex(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	return nse_fltr_prepare_vlan(vsi, vlan, nse_fltr_add_vlan_list);
}

static int
nse_fltr_add_vlan_legacy(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	status = nse_legacy_sw_add_vlan(hw, vlan->vid, vsi->idx);
	if (status && status != NSE_ERR_ALREADY_EXISTS) {
		nse_err_s(hw, status,
			  "[%s] Failed to add vlan filter", __func__);
		return status;
	} else if (status == NSE_ERR_ALREADY_EXISTS) {
		nse_warn(hw,
			 "[%s] vlan id(%d) is already added to vsi(%d)",
			 __func__, vlan->vid, vsi->vsi_abs_num);
	}

	return NSE_SUCCESS;
}

/* Add a VLAN filter */
int
nse_fltr_add_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_hw *hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return nse_fltr_add_vlan_flex(vsi, vlan);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return nse_fltr_add_vlan_legacy(vsi, vlan);

	return NSE_SUCCESS;
}

/* Add a MAC VLAN filter */
int
nse_fltr_add_mac_vlan(struct nse_vsi *vsi, const u8 *mac, u16 vlan_id,
		      enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return NSE_SUCCESS;

	return nse_fltr_prepare_mac_vlan(vsi, mac, vlan_id, act_type,
					 nse_fltr_add_mac_vlan_list);
}

static int
nse_fltr_remove_vlan_flex(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	return nse_fltr_prepare_vlan(vsi, vlan, nse_fltr_remove_vlan_list);
}

static int
nse_fltr_remove_vlan_legacy(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	status = nse_legacy_sw_remove_vlan(hw, vlan->vid, vsi->idx);
	if (status && status != NSE_ERR_DOES_NOT_EXIST) {
		nse_err_s(hw, status,
			  "[%s] Failed to remove vlan filter", __func__);
		return status;
	} else if (status == NSE_ERR_DOES_NOT_EXIST) {
		nse_warn(hw, "[%s] vlan id(%d) is not existed in vsi(%d)",
			 __func__, vlan->vid, vsi->vsi_abs_num);
	}

	return NSE_SUCCESS;
}

/* Remove a VLAN filter */
int
nse_fltr_remove_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_hw *hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return nse_fltr_remove_vlan_flex(vsi, vlan);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return nse_fltr_remove_vlan_legacy(vsi, vlan);

	return NSE_SUCCESS;
}

/* Remove a MAC VLAN filter */
int
nse_fltr_remove_mac_vlan(struct nse_vsi *vsi, const u8 *mac, u16 vlan_id,
			 enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return NSE_SUCCESS;

	return nse_fltr_prepare_mac_vlan(vsi, mac, vlan_id, act_type,
					 nse_fltr_remove_mac_vlan_list);
}

static int
nse_fltr_add_mac_and_broadcast_flex(struct nse_vsi *vsi, const u8 *mac,
				    enum nse_sw_fwd_act_type act_type)
{
	return nse_fltr_prepare_mac_and_broadcast(vsi, mac, act_type,
						  nse_fltr_add_mac_list);
}

/**
 * nse_fltr_add_mac_and_broadcast - add single MAC and broadcast
 * @vsi: pointer to VSI struct
 * @mac: MAC to add
 * @act_type: act_type to be performed on filter match
 */
int
nse_fltr_add_mac_and_broadcast(struct nse_vsi *vsi, const u8 *mac,
			       enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return nse_fltr_add_mac_and_broadcast_flex(vsi, mac, act_type);

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY)) {
		u8 broadcast[ETH_ALEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

		status = nse_fltr_add_mac_legacy(vsi, broadcast, act_type);
		if (status && status != NSE_ERR_ALREADY_EXISTS) {
			nse_err_s(hw, status,
				  "[%s] Failed to add broadcast mac address",
				  __func__);
			return status;
		}

		status = nse_fltr_add_mac_legacy(vsi, mac, act_type);
		if (status && status != NSE_ERR_ALREADY_EXISTS) {
			/*remove the successful broadcast mac above  */
			nse_fltr_remove_mac_legacy(vsi, broadcast, act_type);
			nse_err_s(hw, status,
				  "[%s] Failed to add unicast mac address",
				  __func__);
			return status;
		}
	}

	return NSE_SUCCESS;
}

/**
 * nse_fltr_add_eth_to_list - add ethertype filter info to exsisting list
 * @vsi: pointer to VSI struct
 * @list: list to add filter info to
 * @ethertype: ethertype of packet that matches filter
 * @flag: filter direction, Tx or Rx
 * @act_type: filter act_type
 */
static int
nse_fltr_add_eth_to_list(struct nse_vsi *vsi, struct list_head *list,
			 u16 ethertype, u16 flag,
			 enum nse_sw_fwd_act_type act_type)
{
	struct nse_fltr_info info = { 0 };

	info.sw_id = vsi->port_info->sw_id;
	info.lkup_type = NSE_SW_LKUP_ETHERTYPE;
	info.fltr_act = act_type;
	info.vsi_handle = vsi->idx;
	info.l_data.ethertype_mac.ethertype = ethertype;

	if (flag == NSE_FLTR_TX)
		info.dir = NSE_FILTER_DIR_TX;
	else
		info.dir = NSE_FILTER_DIR_RX;

	return nse_fltr_add_entry_to_list(&info, list);
}

/**
 * nse_fltr_prepare_eth - add or remove ethertype filter
 * @vsi: pointer to VSI struct
 * @ethertype: ethertype of packet to be filtered
 * @flag: direction of packet, Tx or Rx
 * @act_type: act_type to be performed on filter match
 * @eth_action: pointer to add or remove ethertype function
 */
static int
nse_fltr_prepare_eth(struct nse_vsi *vsi, u16 ethertype, u16 flag,
		     enum nse_sw_fwd_act_type act_type,
		     int (*eth_action)
		     (struct nse_vsi *, struct list_head *))
{
	struct list_head tmp_list;
	int status;

	init_list_head(&tmp_list);

	if (nse_fltr_add_eth_to_list(vsi, &tmp_list, ethertype, flag, act_type))
		return NSE_ERR_NOMEM;

	status = eth_action(vsi, &tmp_list);
	nse_fltr_free_list(&tmp_list);

	return status;
}

/**
 * nse_fltr_add_eth_list - add list of ethertype filters
 * @vsi: pointer to VSI struct
 * @list: list of filters
 */
static int
nse_fltr_add_eth_list(struct nse_vsi *vsi, struct list_head *list)
{
	if (!list || !vsi->hw)
		return NSE_ERR_PARAM;

	return nse_add_eth_mac_rule(vsi->hw, list);
}

static int
nse_fltr_add_eth_flex(struct nse_vsi *vsi, u16 ethertype, u16 flag,
		      enum nse_sw_fwd_act_type act_type)
{
	return nse_fltr_prepare_eth(vsi, ethertype, flag, act_type,
				    nse_fltr_add_eth_list);
}

static int
nse_fltr_add_eth_legacy(struct nse_vsi *vsi, u16 ethertype, u16 flag,
			enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;
	int status = NSE_SUCCESS;

	/* there is no tsw in moonstone, we return success always here */
	if (flag == NSE_FLTR_TX)
		return NSE_SUCCESS;

	if (act_type != NSE_FWD_TO_VSI) {
		nse_err(hw, "[%s] only fwd_to_vsi action type is supported",
			__func__);
		return NSE_ERR_PARAM;
	}

	/*add to legacy ethtype table here.*/
	status = nse_legacy_sw_add_ethtype(hw, ethertype, vsi->idx);
	if (status == NSE_ERR_ALREADY_EXISTS) {
		nse_warn(hw, "[%s] ethtype(0x%x) is already added to vsi(%d)",
			__func__, ethertype, vsi->vsi_abs_num);
		status = NSE_SUCCESS;
	} else if (status) {
		nse_err_s(hw, status,
			  "[%s] Failed to add ethtype filter, status = %d",
			  __func__, status);
	}

	return status;
}

/**
 * nse_fltr_add_eth - add specyfic ethertype filter
 * @vsi: pointer to VSI struct
 * @ethertype: ethertype of filter
 * @flag: direction of packet to be filtered, Tx or Rx
 * @act_type: act_type to be performed on filter match
 */
static int
nse_fltr_add_eth(struct nse_vsi *vsi, u16 ethertype, u16 flag,
		 enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return nse_fltr_add_eth_flex(vsi, ethertype, flag, act_type);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return nse_fltr_add_eth_legacy(vsi, ethertype, flag, act_type);

	return NSE_SUCCESS;
}

/**
 * nse_fltr_remove_eth_list - remove list of ethertype filters
 * @vsi: pointer to VSI struct
 * @list: list of filters
 */
static int
nse_fltr_remove_eth_list(struct nse_vsi *vsi, struct list_head *list)
{
	if (!list || !vsi->hw)
		return NSE_ERR_PARAM;

	return nse_remove_rule_list(vsi->hw, list,
				    RTE_BIT32(NSE_SW_LKUP_ETHERTYPE) |
				    RTE_BIT32(NSE_SW_LKUP_ETHERTYPE_MAC));
}

/**
 * nse_fltr_remove_eth - remove ethertype filter
 * @vsi: pointer to VSI struct
 * @ethertype: ethertype of filter
 * @flag: direction of filter
 * @act_type: act_type to remove
 */
static int
nse_fltr_remove_eth_flex(struct nse_vsi *vsi, u16 ethertype, u16 flag,
			 enum nse_sw_fwd_act_type act_type)
{
	return nse_fltr_prepare_eth(vsi, ethertype, flag, act_type,
				    nse_fltr_remove_eth_list);
}

static int
nse_fltr_remove_eth_legacy(struct nse_vsi *vsi, u16 ethertype, u16 flag,
		    enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;
	int status = NSE_SUCCESS;

	/*there is no tsw in moonstone, we return success always here*/
	if (flag == NSE_FLTR_TX)
		return NSE_SUCCESS;

	if (act_type != NSE_FWD_TO_VSI) {
		nse_err(hw, "[%s] only fwd_to_vsi action type is supported",
			__func__);
		return NSE_ERR_PARAM;
	}

	status = nse_legacy_sw_remove_ethtype(hw, ethertype, vsi->idx);
	if (status == NSE_ERR_DOES_NOT_EXIST) {
		nse_warn(hw, "[%s] ethtype(0x%x) is not existed in vsi(%d)",
			 __func__, ethertype, vsi->vsi_abs_num);
		status = NSE_SUCCESS;
	} else if (status) {
		nse_err_s(hw, status,
			  "[%s] Failed to remove ethtype filter, err = %d",
			  __func__, status);
	}

	return status;
}

static int
nse_fltr_remove_eth(struct nse_vsi *vsi, u16 ethertype, u16 flag,
		    enum nse_sw_fwd_act_type act_type)
{
	struct nse_hw *hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return nse_fltr_remove_eth_flex(vsi, ethertype, flag, act_type);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return nse_fltr_remove_eth_legacy(vsi, ethertype, flag, act_type);

	return NSE_SUCCESS;
}

/*
 * nse_fltr_cfg_sw_lldp
 * @vsi: pointer to VSI struct
 * @tx: true for TX, false for RX
 * @create: true to create filter, false to remove
 *
 * Forward LLDP packets to default VSI by set switch rules.
 */
void
nse_fltr_cfg_sw_lldp(struct nse_vsi *vsi, bool tx, bool create)
{
	enum nse_sw_fwd_act_type act;
	struct nse_hw *hw = vsi->hw;
	int status;
	u16 flag;

	flag = tx ? NSE_FLTR_TX : NSE_FLTR_RX;
	act = tx ? NSE_DROP_PACKET : NSE_FWD_TO_VSI;

	if (create)
		status = nse_fltr_add_eth(vsi, ETH_P_LLDP, flag, act);
	else
		status = nse_fltr_remove_eth(vsi, ETH_P_LLDP, flag, act);

	if (status)
		nse_info(hw, "[%s] Fail %s %s LLDP rule on VSI %i error: %s",
			 __func__, create ? "adding" : "removing", tx ? "TX" : "RX",
			 vsi->vsi_abs_num, nse_stat_str(status));
}

static void
nse_fltr_remove_all_flex(struct nse_vsi *vsi)
{
	nse_remove_vsi_fltr_rule(vsi->hw, vsi->idx);
}

static void
nse_fltr_remove_all_legacy(struct nse_vsi *vsi)
{
	nse_legacy_sw_remove_vsi_fltr(vsi->hw, vsi->idx);
}

void
nse_fltr_remove_all(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;

	nse_ftrace(hw, NSE_DBG_SW);

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		nse_fltr_remove_all_flex(vsi);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		nse_fltr_remove_all_legacy(vsi);
}

static int
nse_fltr_set_vsi_promisc_flex(struct nse_hw *hw, u16 vsi_handle,
			      u8 promisc_mask, u16 vid)
{
	int status;

	nse_ftrace(hw, NSE_DBG_SW);

	status = nse_set_vsi_promisc(hw, vsi_handle, promisc_mask, vid);
	if (status && status != NSE_ERR_ALREADY_EXISTS)
		nse_err_s(hw, status,
			  "[%s]: Error setting promisc mode on VSI %i for VID %u",
			  __func__, nse_get_hw_vsi_num(hw, vsi_handle), vid);

	if (status == NSE_ERR_ALREADY_EXISTS) {
		nse_debug(hw, NSE_DBG_SW, "[%s] already exist, consider OK", __func__);
		status = NSE_SUCCESS;
	}

	return status;
}

static int
nse_fltr_set_vsi_promisc_legacy(struct nse_vsi *vsi, u8 promisc_mask)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	/* Only rx ucast / rx mcast modes are supported, ignore unsupported flags */
	if (promisc_mask & NSE_PROMISC_UCAST_RX) {
		status = nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_set_rx_upe);
		if (status) {
			nse_err_s(hw, status,
				  "Error setting ucast promisc mode on VSI %i",
				  vsi->vsi_abs_num);
			return NSE_ERR_DEV_NOT_SUP;
		}
	}

	if (promisc_mask & NSE_PROMISC_MCAST_RX) {
		status = nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_set_rx_mpe);
		if (status) {
			nse_err_s(hw, status,
				  "Error setting mcast promisc mode on VSI %i",
				  vsi->vsi_abs_num);
			if (promisc_mask & NSE_PROMISC_UCAST_RX)
				nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_clear_rx_upe);
			return NSE_ERR_DEV_NOT_SUP;
		}
	}

	return NSE_SUCCESS;
}

int
nse_fltr_set_vsi_promisc(struct nse_vsi *vsi, u8 promisc_mask, u16 vid)
{
	struct nse_hw *hw = vsi->hw;

	nse_debug(hw, NSE_DBG_SW, "[%s] vsi_handle=%d, promisc_mask=%X, vid=%d",
		  __func__, vsi->idx, promisc_mask, vid);

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return nse_fltr_set_vsi_promisc_flex(hw, vsi->idx,
						     promisc_mask, vid);

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return nse_fltr_set_vsi_promisc_legacy(vsi, promisc_mask);

	return NSE_SUCCESS;
}

static int
nse_fltr_clear_vsi_promisc_flex(struct nse_hw *hw, u16 vsi_handle,
				u8 promisc_mask, u16 vid)
{
	int status;

	nse_ftrace(hw, NSE_DBG_SW);

	status = nse_clear_vsi_promisc(hw, vsi_handle, promisc_mask, vid);
	if (status && status != NSE_ERR_DOES_NOT_EXIST)
		nse_err_s(hw, status,
			  "[%s]: Error clearing promisc mode on VSI %i for VID %u",
			  __func__, nse_get_hw_vsi_num(hw, vsi_handle), vid);

	if (status == NSE_ERR_DOES_NOT_EXIST) {
		nse_debug(hw, NSE_DBG_SW,
			  "[%s] does not exist, consider OK", __func__);
		status = NSE_SUCCESS;
	}

	return status;
}

static int
nse_fltr_clear_vsi_promisc_legacy(struct nse_vsi *vsi, u8 promisc_mask)
{
	struct nse_hw *hw = vsi->hw;
	int status;

	/* Only rx ucast / rx mcast modes are supported, ignore unsupported flags */
	if (promisc_mask & NSE_PROMISC_UCAST_RX) {
		status = nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_clear_rx_upe);
		if (status) {
			nse_err_s(hw, status,
				  "Error clearing ucast promisc mode on VSI %i",
				  vsi->vsi_abs_num);
			return NSE_ERR_DEV_NOT_SUP;
		}
	}

	if (promisc_mask & NSE_PROMISC_MCAST_RX) {
		status = nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_clear_rx_mpe);
		if (status) {
			nse_err_s(hw, status,
				  "Error clearing mcast promisc mode on VSI %i",
				  vsi->vsi_abs_num);
			if (promisc_mask & NSE_PROMISC_UCAST_RX)
				nse_vsi_update_switch(vsi, nse_vsi_l2_ctrl_set_rx_upe);
			return NSE_ERR_DEV_NOT_SUP;
		}
	}

	return NSE_SUCCESS;
}

int
nse_fltr_clear_vsi_promisc(struct nse_vsi *vsi, u8 promisc_mask, u16 vid)
{
	struct nse_hw *hw = vsi->hw;

	nse_debug(hw, NSE_DBG_SW,
		  "[%s] vsi_handle=%d, promisc_mask=%X, vid=%d",
		  __func__, vsi->idx, promisc_mask, vid);

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return nse_fltr_clear_vsi_promisc_flex(hw, vsi->idx,
						       promisc_mask, vid);

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return nse_fltr_clear_vsi_promisc_legacy(vsi, promisc_mask);

	return NSE_SUCCESS;
}
