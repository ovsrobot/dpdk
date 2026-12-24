/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_type.h"
#include "nse_common.h"
#include "nse_logs.h"
#include "nse_lib.h"
#include "nse_switch_legacy.h"

static int
nse_aq_cfg_legacy_sw_fltr(struct nse_hw *hw, void *buf, u16 buf_size,
			  enum nse_adminq_opc_category_switch_subcodes opc)
{
	struct nse_aq_desc desc;
	int status;

	if (opc != NSE_AQ_OPC_SET_LEGACY_FILTER &&
	    opc != NSE_AQ_OPC_GET_LEGACY_FILTER)
		return NSE_ERR_PARAM;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, opc);

	status = nse_aq_send_cmd(hw, &desc, buf, buf_size);
	if (opc != NSE_AQ_OPC_SET_LEGACY_FILTER &&
	    hw->adminq.sq_last_status == NSE_AQ_RC_ENOENT)
		status = NSE_ERR_DOES_NOT_EXIST;

	return status;
}

static int
nse_legacy_sw_sync_mac_table(struct nse_hw *hw)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct nse_aqc_legacy_fltrs *buf = NULL;
	struct nse_aqc_legacy_fltr_elem *elem;
	int status = NSE_SUCCESS;
	u16 i, buf_size;

	buf_size = nse_struct_size(buf, elem, 1);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	buf->count = cpu_to_le16(1);
	elem = buf->elem;
	elem->fltr_type = cpu_to_le16(NSE_AQC_LEGACY_MAC_FLTR);

	for (i = 0; i < sw->num_mac_entries; i++) {
		if (!(sw->mac_table[i].state & NSE_FLTR_STATE_MODIFIED))
			continue;

		u32 mac_fltr_reg0 = 0, mac_fltr_reg1 = 0;
		u8 *addr = sw->mac_table[i].addr;
		u16 addr_hi16;

		elem->index = cpu_to_le16(i);
		addr_hi16 = ((u32)addr[1] | ((u32)addr[0] << 8));
		if (sw->mac_table[i].state & NSE_FLTR_STATE_IN_USE) {
			mac_fltr_reg1 |= NSE_LEGACY_MAC_FLTR_EN;
			mac_fltr_reg1 |= NSE_LEGACY_MAC_FLTR_VSI_LIST(sw->mac_table[i].vsi_list);
			mac_fltr_reg1 |= NSE_LEGACY_MAC_FLTR_ADDR_HIGH_16(addr_hi16);
			mac_fltr_reg0 = ((u32)addr[5] | ((u32)addr[4] << 8) |
					((u32)addr[3] << 16) | ((u32)addr[2] << 24));
		} else { /* remove */
			mac_fltr_reg1 &= ~NSE_LEGACY_MAC_FLTR_EN;
		}

		elem->content0 = cpu_to_le32(mac_fltr_reg0);
		elem->content1 = cpu_to_le32(mac_fltr_reg1);

		nse_debug(hw, NSE_DBG_SW,
			  "Real to config hw mac filter, idx = %d, reg0 = 0x%x, reg1 = 0x%x",
			  i, mac_fltr_reg0, mac_fltr_reg1);
		status = nse_aq_cfg_legacy_sw_fltr(hw, buf, buf_size,
						   NSE_AQ_OPC_SET_LEGACY_FILTER);
		if (status) {
			nse_err_s(hw, status,
				  "Failed to set mac filter");
			break;
		}
		sw->mac_table[i].state &= ~NSE_FLTR_STATE_MODIFIED;
	}

	rte_free(buf);
	return status;
}

int
nse_legacy_sw_add_mac(struct nse_hw *hw, const u8 *addr, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = NULL;
	int status = NSE_ERR_MAX_LIMIT;
	u16 hw_vsi_id;
	u32 i;

	if (!hw)
		return NSE_ERR_BAD_PTR;

	sw = hw->legacy_switch;
	if (!sw) {
		nse_err(hw, "[%s] legacy switch info is NULL", __func__);
		return NSE_ERR_BAD_PTR;
	}

	if (is_zero_ether_addr(addr)) {
		nse_err(hw, "[%s] mac address is zero", __func__);
		return NSE_ERR_PARAM;
	}

	if (!nse_is_vsi_valid(hw, vsi_handle)) {
		nse_err(hw, "[%s] invalid vsi handle", __func__);
		return NSE_ERR_PARAM;
	}

	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	nse_acquire_lock(&sw->mac_tbl_lock);

	/* if find existed, update vsi list */
	for (i = 0; i < sw->num_mac_entries; i++) {
		if (!(sw->mac_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;
		if (!ether_addr_equal(addr, sw->mac_table[i].addr))
			continue;

		if (!(sw->mac_table[i].vsi_list & BIT(hw_vsi_id))) {
			sw->mac_table[i].state |= NSE_FLTR_STATE_MODIFIED;
			sw->mac_table[i].vsi_list |= BIT(hw_vsi_id);

			nse_debug(hw, NSE_DBG_SW,
				  "Start to update mac filter into legacy switch:");
			nse_debug(hw, NSE_DBG_SW,
				  "\t mac addr: " ETHER_ADDR_PRT_FMT "",
				  ETHER_ADDR_BYTES(addr));
			nse_debug(hw, NSE_DBG_SW,
				  "\t mac entry idx: %d, vsi_list: 0x%x, new vsi: %d",
				  i, sw->mac_table[i].vsi_list, hw_vsi_id);
			status = nse_legacy_sw_sync_mac_table(hw);
		} else if (sw->mac_table[i].state & NSE_FLTR_STATE_MODIFIED) {
			status = nse_legacy_sw_sync_mac_table(hw);
		} else {
			status = NSE_ERR_ALREADY_EXISTS;
		}

		goto unlock;
	}

	/* not existed, get a new one */
	for (i = 0; i < sw->num_mac_entries; i++) {
		if (sw->mac_table[i].state & NSE_FLTR_STATE_IN_USE)
			continue;

		sw->mac_table[i].state |= NSE_FLTR_STATE_MODIFIED |
					       NSE_FLTR_STATE_IN_USE;
		memcpy(sw->mac_table[i].addr, addr, ETH_ALEN);
		sw->mac_table[i].vsi_list |= BIT(hw_vsi_id);

		nse_debug(hw, NSE_DBG_SW,
			"Start to add a new mac filter into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t mac addr: " ETHER_ADDR_PRT_FMT "",
			  ETHER_ADDR_BYTES(addr));
		nse_debug(hw, NSE_DBG_SW,
			  "\t mac entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  i, sw->mac_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_mac_table(hw);
		goto unlock;
	}

unlock:
	nse_release_lock(&sw->mac_tbl_lock);
	return status;
}

static int
nse_legacy_sw_replay_mac(struct nse_hw *hw, const u8 *addr, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	int status = NSE_ERR_MAX_LIMIT;
	u16 hw_vsi_id;
	u32 i;

	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	nse_acquire_lock(&sw->mac_tbl_lock);

	/* if find exsited, replay vsi list */
	for (i = 0; i < sw->num_mac_entries; i++) {
		if (!(sw->mac_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;

		if (!ether_addr_equal(addr, sw->mac_table[i].addr))
			continue;

		sw->mac_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		sw->mac_table[i].vsi_list |= BIT(hw_vsi_id);

		nse_debug(hw, NSE_DBG_SW,
			  "Start to replay mac fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t mac addr: " ETHER_ADDR_PRT_FMT "",
			  ETHER_ADDR_BYTES(addr));
		nse_debug(hw, NSE_DBG_SW,
			  "\t mac entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  i, sw->mac_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_mac_table(hw);
		goto unlock;
	}

	/*not exsited, get a new one*/
	for (i = 0; i < sw->num_mac_entries; i++) {
		if (sw->mac_table[i].state & NSE_FLTR_STATE_IN_USE)
			continue;

		sw->mac_table[i].state |= NSE_FLTR_STATE_MODIFIED |
					  NSE_FLTR_STATE_IN_USE;
		memcpy(sw->mac_table[i].addr, addr, ETH_ALEN);
		sw->mac_table[i].vsi_list |= BIT(hw_vsi_id);

		nse_debug(hw, NSE_DBG_SW,
			"Start to replay a new mac fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t mac addr: " ETHER_ADDR_PRT_FMT "",
			  ETHER_ADDR_BYTES(addr));
		nse_debug(hw, NSE_DBG_SW,
			  "\t mac entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  i, sw->mac_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_mac_table(hw);
		goto unlock;
	}

unlock:
	nse_release_lock(&sw->mac_tbl_lock);
	return status;
}

int
nse_legacy_sw_remove_mac(struct nse_hw *hw, const u8 *addr, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct nse_legacy_mac_fltr old_entry;
	int status = NSE_SUCCESS;
	u16 hw_vsi_id;
	u32 i;

	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	nse_acquire_lock(&sw->mac_tbl_lock);

	for (i = 0; i < sw->num_mac_entries; i++) {
		if (!ether_addr_equal(addr, sw->mac_table[i].addr))
			continue;

		if (!(sw->mac_table[i].vsi_list & BIT(hw_vsi_id)))
			continue;

		/* Found with MAC address and HW VSI ID, sync it. */
		old_entry = sw->mac_table[i];
		sw->mac_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		if (sw->mac_table[i].vsi_list == BIT(hw_vsi_id)) {
			/* If the MAC address belongs only to this VSI, free it. */
			sw->mac_table[i].state &= ~NSE_FLTR_STATE_IN_USE;
			memset(sw->mac_table[i].addr, 0, ETH_ALEN);
			sw->mac_table[i].vsi_list = 0;
		} else {
			sw->mac_table[i].vsi_list &= ~BIT(hw_vsi_id);
		}

		nse_debug(hw, NSE_DBG_SW,
			  "Start to remove mac fltr from legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t mac addr: " ETHER_ADDR_PRT_FMT "",
			  ETHER_ADDR_BYTES(addr));
		nse_debug(hw, NSE_DBG_SW,
			  "\t mac entry idx: %d, vsi_list: 0x%x, removed vsi: %d",
			  i, sw->mac_table[i].vsi_list, hw_vsi_id);

		status = nse_legacy_sw_sync_mac_table(hw);
		if (status) {
			sw->mac_table[i] = old_entry;
			sw->mac_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		}
		goto unlock;
	}

	/* Not found. */
	status = NSE_ERR_DOES_NOT_EXIST;

unlock:
	nse_release_lock(&sw->mac_tbl_lock);
	return status;
}

static int
nse_legacy_sw_sync_vlan_table(struct nse_hw *hw)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct nse_aqc_legacy_fltrs *buf = NULL;
	struct nse_aqc_legacy_fltr_elem *elem;
	int status = NSE_SUCCESS;
	u16 i, buf_size;

	buf_size = nse_struct_size(buf, elem, 1);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	buf->count = cpu_to_le16(1);
	elem = buf->elem;
	elem->fltr_type = cpu_to_le16(NSE_AQC_LEGACY_VLAN_FLTR);

	for (i = 0; i < sw->num_vlan_entries; i++) {
		if (!(sw->vlan_table[i].state & NSE_FLTR_STATE_MODIFIED))
			continue;

		u32 vlan_fltr_reg = 0;

		elem->index = cpu_to_le16(i);
		if (sw->vlan_table[i].state & NSE_FLTR_STATE_IN_USE) {
			vlan_fltr_reg |= NSE_LEGACY_VLAN_FLTR_EN;
			vlan_fltr_reg |= NSE_LEGACY_VLAN_FLTR_VSI_LIST(sw->vlan_table[i].vsi_list);
			vlan_fltr_reg |= NSE_LEGACY_VLAN_FLTR_VID(sw->vlan_table[i].vid);
		} else { /* remove */
			vlan_fltr_reg &= ~NSE_LEGACY_VLAN_FLTR_EN;
		}

		elem->content0 = cpu_to_le32(vlan_fltr_reg);

		nse_debug(hw, NSE_DBG_SW,
			  "Real to config hw vlan filter, idx = %d, reg = 0x%x",
			  i, vlan_fltr_reg);
		status = nse_aq_cfg_legacy_sw_fltr(hw, buf, buf_size,
						   NSE_AQ_OPC_SET_LEGACY_FILTER);
		if (status) {
			nse_err_s(hw, status, "Failed to set vlan filter");
			break;
		}
		sw->vlan_table[i].state &= ~NSE_FLTR_STATE_MODIFIED;
	}

	rte_free(buf);
	return status;
}

int
nse_legacy_sw_add_vlan(struct nse_hw *hw, u16 vid, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = NULL;
	int status = NSE_ERR_MAX_LIMIT;
	u16 hw_vsi_id;
	u32 i;

	if (!hw)
		return NSE_ERR_BAD_PTR;

	sw = hw->legacy_switch;
	if (!sw) {
		nse_err(hw, "[%s] legacy switch info is NULL", __func__);
		return NSE_ERR_BAD_PTR;
	}

	if (!nse_is_vsi_valid(hw, vsi_handle)) {
		nse_err(hw, "[%s] invalid vsi handle", __func__);
		return NSE_ERR_PARAM;
	}

	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	nse_acquire_lock(&sw->vlan_tbl_lock);

	/* If found, update the VSI list. */
	for (i = 0; i < sw->num_vlan_entries; i++) {
		if (!(sw->vlan_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;

		if (vid != sw->vlan_table[i].vid)
			continue;

		if (!(sw->vlan_table[i].vsi_list & BIT_ULL(hw_vsi_id))) {
			sw->vlan_table[i].state |= NSE_FLTR_STATE_MODIFIED;
			sw->vlan_table[i].vsi_list |= BIT_ULL(hw_vsi_id);

			nse_debug(hw, NSE_DBG_SW,
				  "Start to update vlan fltr into legacy switch:");
			nse_debug(hw, NSE_DBG_SW,
				  "\t vlan id: %d, vlan entry idx: %d, vsi_list: 0x%x, new vsi: %d",
				  vid, i, sw->vlan_table[i].vsi_list, hw_vsi_id);

			status = nse_legacy_sw_sync_vlan_table(hw);
		} else {
			status = NSE_ERR_ALREADY_EXISTS;
		}

		goto unlock;
	}

	/* Not found, allocate a free entry. */
	for (i = 0; i < sw->num_vlan_entries; i++) {
		if (sw->vlan_table[i].state & NSE_FLTR_STATE_IN_USE)
			continue;

		sw->vlan_table[i].state |= NSE_FLTR_STATE_MODIFIED |
					   NSE_FLTR_STATE_IN_USE;
		sw->vlan_table[i].vid = vid;
		sw->vlan_table[i].vsi_list |= BIT_ULL(hw_vsi_id);

		nse_debug(hw, NSE_DBG_SW,
			  "Start to add a new vlan fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t vlan id: %d, vlan entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  vid, i, sw->vlan_table[i].vsi_list, hw_vsi_id);

		status = nse_legacy_sw_sync_vlan_table(hw);
		goto unlock;
	}

unlock:
	nse_release_lock(&sw->vlan_tbl_lock);
	return status;
}

static int
nse_legacy_sw_replay_vlan(struct nse_hw *hw, u16 vid, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	int status = NSE_ERR_MAX_LIMIT;
	u16 hw_vsi_id;
	u32 i;

	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	nse_acquire_lock(&sw->vlan_tbl_lock);

	/* If found, replay the VSI list. */
	for (i = 0; i < sw->num_vlan_entries; i++) {
		if (!(sw->vlan_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;

		if (vid != sw->vlan_table[i].vid)
			continue;

		sw->vlan_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		sw->vlan_table[i].vsi_list |= BIT_ULL(hw_vsi_id);

		nse_debug(hw, NSE_DBG_SW,
			  "Start to replay vlan fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t vlan id: %d, vlan entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  vid, i, sw->vlan_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_vlan_table(hw);
		goto unlock;
	}

	/* Not found, get a new entry. */
	for (i = 0; i < sw->num_vlan_entries; i++) {
		if (sw->vlan_table[i].state & NSE_FLTR_STATE_IN_USE)
			continue;

		sw->vlan_table[i].state |= NSE_FLTR_STATE_MODIFIED |
					   NSE_FLTR_STATE_IN_USE;
		sw->vlan_table[i].vid = vid;
		sw->vlan_table[i].vsi_list |= BIT_ULL(hw_vsi_id);

		nse_debug(hw, NSE_DBG_SW,
			  "Start to replay a new vlan fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t vlan id: %d, vlan entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  vid, i, sw->vlan_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_vlan_table(hw);
		goto unlock;
	}

unlock:
	nse_release_lock(&sw->vlan_tbl_lock);
	return status;
}

int
nse_legacy_sw_remove_vlan(struct nse_hw *hw, u16 vid, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct nse_legacy_vlan_fltr old_entry;
	int status = NSE_SUCCESS;
	u16 hw_vsi_id;
	u32 i;

	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	nse_acquire_lock(&sw->vlan_tbl_lock);

	for (i = 0; i < sw->num_vlan_entries; i++) {
		if (vid != sw->vlan_table[i].vid)
			continue;

		if (!(sw->vlan_table[i].vsi_list & BIT_ULL(hw_vsi_id)))
			continue;

		/* Found with VLAN ID and HW VSI ID, sync it. */
		old_entry = sw->vlan_table[i];
		sw->vlan_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		if (sw->vlan_table[i].vsi_list == BIT_ULL(hw_vsi_id)) {
			/* If the VLAN belongs only to this VSI, free it. */
			sw->vlan_table[i].state &= ~NSE_FLTR_STATE_IN_USE;
			sw->vlan_table[i].vid = 0;
			sw->vlan_table[i].vsi_list = 0;
		} else {
			sw->vlan_table[i].vsi_list &= ~BIT_ULL(hw_vsi_id);
		}

		nse_debug(hw, NSE_DBG_SW,
			  "Start to remove vlan fltr from legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t vlan id: %d, vlan entry idx: %d, vsi_list: 0x%x, removed vsi: %d",
			  vid, i, sw->vlan_table[i].vsi_list, hw_vsi_id);

		status = nse_legacy_sw_sync_vlan_table(hw);
		if (status) {
			sw->vlan_table[i] = old_entry;
			sw->vlan_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		}
		goto unlock;
	}

	/* Not found. */
	status = NSE_ERR_DOES_NOT_EXIST;

unlock:
	nse_release_lock(&sw->vlan_tbl_lock);
	return status;
}

static int
nse_legacy_sw_sync_ethtype_table(struct nse_hw *hw)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct nse_aqc_legacy_fltrs *buf = NULL;
	struct nse_aqc_legacy_fltr_elem *elem;
	int status = NSE_SUCCESS;
	u16 i, buf_size;

	buf_size = nse_struct_size(buf, elem, 1);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	buf->count = cpu_to_le16(1);
	elem = buf->elem;
	elem->fltr_type = cpu_to_le16(NSE_AQC_LEGACY_ETHTYPE_FLTR);

	for (i = 0; i < sw->num_ethtype_entries; i++) {
		struct nse_legacy_ethtype_fltr *etype_fltr = &sw->ethtype_table[i];
		u32 ethtype_reg0 = 0;
		u32 ethtype_reg1 = 0;

		if (!(etype_fltr->state & NSE_FLTR_STATE_MODIFIED))
			continue;

		elem->index = cpu_to_le16(i);
		if (etype_fltr->state & NSE_FLTR_STATE_IN_USE) {
			ethtype_reg0 |= NSE_LEGACY_ETYPE_FLTR_EN;
			ethtype_reg0 |= NSE_LEGACY_ETYPE_FLTR_ETYPE(etype_fltr->ethtype);
			ethtype_reg1 |= NSE_LEGACY_ETYPE_FLTR_VSI_LIST(etype_fltr->vsi_list);
		} else { /* remove */
			ethtype_reg0 &= ~NSE_LEGACY_ETYPE_FLTR_EN;
		}

		elem->content0 = cpu_to_le32(ethtype_reg0);
		elem->content1 = cpu_to_le32(ethtype_reg1);

		nse_debug(hw, NSE_DBG_SW,
			  "Real to config hw ethtype filter, idx = %d, reg0 = 0x%x, reg1 = 0x%x",
			  i, ethtype_reg0, ethtype_reg1);
		status = nse_aq_cfg_legacy_sw_fltr(hw, buf, buf_size,
						   NSE_AQ_OPC_SET_LEGACY_FILTER);
		if (status) {
			nse_err_s(hw, status,
				  "Failed to set ethtype filter");
			goto out;
		}
		etype_fltr->state &= ~NSE_FLTR_STATE_MODIFIED;
	}

out:
	rte_free(buf);
	return status;
}

int
nse_legacy_sw_add_ethtype(struct nse_hw *hw, u16 ethtype, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = NULL;
	int status = NSE_ERR_MAX_LIMIT;
	u16 hw_vsi_id;
	u32 i;

	if (!hw || !hw->legacy_switch)
		return NSE_ERR_BAD_PTR;

	if (!nse_is_vsi_valid(hw, vsi_handle))
		return NSE_ERR_PARAM;

	sw = hw->legacy_switch;
	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);
	nse_acquire_lock(&sw->ethtype_tbl_lock);

	for (i = 0; i < sw->num_ethtype_entries; i++) {
		if (!(sw->ethtype_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;

		if (ethtype != sw->ethtype_table[i].ethtype)
			continue;

		if (sw->ethtype_table[i].vsi_list & BIT(hw_vsi_id)) {
			if (sw->ethtype_table[i].state & NSE_FLTR_STATE_MODIFIED)
				status = nse_legacy_sw_sync_ethtype_table(hw);
			else
				status = NSE_ERR_ALREADY_EXISTS;
			goto unlock;
		}

		sw->ethtype_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		sw->ethtype_table[i].vsi_list |= BIT(hw_vsi_id);
		nse_debug(hw, NSE_DBG_SW,
			  "Start to update ethtype fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t etype: 0x%x, etype entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  ethtype, i, sw->ethtype_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_ethtype_table(hw);
		goto unlock;
	}

	for (i = 0; i < sw->num_ethtype_entries; i++) {
		if (sw->ethtype_table[i].state & NSE_FLTR_STATE_IN_USE)
			continue;

		sw->ethtype_table[i].state |= NSE_FLTR_STATE_MODIFIED |
					   NSE_FLTR_STATE_IN_USE;
		sw->ethtype_table[i].ethtype = ethtype;
		sw->ethtype_table[i].vsi_list |= BIT(hw_vsi_id);
		nse_debug(hw, NSE_DBG_SW,
			  "Start to add a new ethtype fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t etype: 0x%x, etype entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  ethtype, i, sw->ethtype_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_ethtype_table(hw);
		goto unlock;
	}

unlock:
	nse_release_lock(&sw->ethtype_tbl_lock);
	return status;
}

static int
nse_legacy_sw_replay_ethtype(struct nse_hw *hw, u16 ethtype, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	int status = NSE_ERR_MAX_LIMIT;
	u16 hw_vsi_id;
	u32 i;

	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	nse_acquire_lock(&sw->ethtype_tbl_lock);

	/* If found, replay the VSI list. */
	for (i = 0; i < sw->num_ethtype_entries; i++) {
		if (!(sw->ethtype_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;

		if (ethtype != sw->ethtype_table[i].ethtype)
			continue;

		sw->ethtype_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		sw->ethtype_table[i].vsi_list |= BIT_ULL(hw_vsi_id);

		nse_debug(hw, NSE_DBG_SW,
			  "Start to replay ethtype fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t etype: 0x%x, etype entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  ethtype, i, sw->ethtype_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_ethtype_table(hw);
		goto unlock;
	}

	/* Not found, get a new entry. */
	for (i = 0; i < sw->num_ethtype_entries; i++) {
		if (sw->ethtype_table[i].state & NSE_FLTR_STATE_IN_USE)
			continue;

		sw->ethtype_table[i].state |= NSE_FLTR_STATE_MODIFIED |
					      NSE_FLTR_STATE_IN_USE;
		sw->ethtype_table[i].ethtype = ethtype;
		sw->ethtype_table[i].vsi_list |= BIT_ULL(hw_vsi_id);

		nse_debug(hw, NSE_DBG_SW,
			  "Start to replay a new ethtype fltr into legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t etype: 0x%x, etype entry idx: %d, vsi_list: 0x%x, new vsi: %d",
			  ethtype, i, sw->ethtype_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_ethtype_table(hw);
		goto unlock;
	}

unlock:
	nse_release_lock(&sw->ethtype_tbl_lock);
	return status;
}

int
nse_legacy_sw_remove_ethtype(struct nse_hw *hw, u16 ethtype, u16 vsi_handle)
{
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct nse_legacy_ethtype_fltr old_entry;
	int status = NSE_SUCCESS;
	u16 hw_vsi_id;
	u32 i;

	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	nse_acquire_lock(&sw->ethtype_tbl_lock);

	for (i = 0; i < sw->num_ethtype_entries; i++) {
		if (ethtype != sw->ethtype_table[i].ethtype)
			continue;

		if (!(sw->ethtype_table[i].vsi_list & BIT(hw_vsi_id)))
			continue;

		/*found with ethtype and hw vsi id, should sync it*/
		old_entry = sw->ethtype_table[i];
		sw->ethtype_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		if (sw->ethtype_table[i].vsi_list == BIT(hw_vsi_id)) {
			/*if ethtype is only belong to current vsi, free it*/
			sw->ethtype_table[i].state &= ~NSE_FLTR_STATE_IN_USE;
			sw->ethtype_table[i].ethtype = 0;
			sw->ethtype_table[i].vsi_list = 0;
		} else {
			sw->ethtype_table[i].vsi_list &= ~BIT(hw_vsi_id);
		}

		nse_debug(hw, NSE_DBG_SW,
			  "Start to remove ethtype fltr from legacy switch:");
		nse_debug(hw, NSE_DBG_SW,
			  "\t etype: 0x%x, etype entry idx: %d, vsi_list: 0x%x, removed vsi: %d",
			  ethtype, i, sw->ethtype_table[i].vsi_list, hw_vsi_id);
		status = nse_legacy_sw_sync_ethtype_table(hw);
		if (status) {
			sw->ethtype_table[i] = old_entry;
			sw->ethtype_table[i].state |= NSE_FLTR_STATE_MODIFIED;
		}
		goto unlock;
	}

	/*not found*/
	status = NSE_ERR_DOES_NOT_EXIST;

unlock:
	nse_release_lock(&sw->ethtype_tbl_lock);
	return status;
}

static int
nse_legacy_sw_get_mac_list_by_vsi(struct nse_legacy_switch *sw,
				  u16 hw_vsi_id,
				  struct list_head *remove_list)
{
	struct nse_legacy_sw_fltr_list_entry *tmp, *list_itr;
	u32 i;

	for (i = 0; i < sw->num_mac_entries; i++) {
		if (!(sw->mac_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;

		if (!(sw->mac_table[i].vsi_list & BIT(hw_vsi_id)))
			continue;

		list_itr = rte_zmalloc(NULL, sizeof(*list_itr), 0);
		if (!list_itr) {
			list_for_each_entry_safe(list_itr, tmp, remove_list,
						 list_entry) {
				list_del(&list_itr->list_entry);
				rte_free(list_itr);
			}
			return NSE_ERR_NOMEM;
		}
		memcpy(list_itr->fltr_info.mac_addr,
			sw->mac_table[i].addr, ETH_ALEN);
		list_add_tail(&list_itr->list_entry, remove_list);
	}

	return NSE_SUCCESS;
}

static int
nse_legacy_sw_get_vlan_list_by_vsi(struct nse_legacy_switch *sw,
				   u16 hw_vsi_id,
				   struct list_head *remove_list)
{
	struct nse_legacy_sw_fltr_list_entry *tmp, *list_itr;
	u32 i;

	for (i = 0; i < sw->num_vlan_entries; i++) {
		if (!(sw->vlan_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;

		if (!(sw->vlan_table[i].vsi_list & BIT_ULL(hw_vsi_id)))
			continue;

		list_itr = rte_zmalloc(NULL, sizeof(*list_itr), 0);
		if (!list_itr) {
			list_for_each_entry_safe(list_itr, tmp, remove_list,
						 list_entry) {
				list_del(&list_itr->list_entry);
				rte_free(list_itr);
			}
			return NSE_ERR_NOMEM;
		}
		list_itr->fltr_info.vlan_id = sw->vlan_table[i].vid;
		list_add_tail(&list_itr->list_entry, remove_list);
	}

	return NSE_SUCCESS;
}

static int
nse_legacy_sw_get_ethtype_list_by_vsi(struct nse_legacy_switch *sw,
				      u16 hw_vsi_id,
				      struct list_head *remove_list)
{
	struct nse_legacy_sw_fltr_list_entry *tmp, *list_itr;
	u32 i;

	for (i = 0; i < sw->num_ethtype_entries; i++) {
		if (!(sw->ethtype_table[i].state & NSE_FLTR_STATE_IN_USE))
			continue;

		if (!(sw->ethtype_table[i].vsi_list & BIT(hw_vsi_id)))
			continue;


		list_itr = rte_zmalloc(NULL, sizeof(*list_itr), 0);
		if (!list_itr) {
			list_for_each_entry_safe(list_itr, tmp, remove_list,
						 list_entry) {
				list_del(&list_itr->list_entry);
				rte_free(list_itr);
			}
			return NSE_ERR_NOMEM;
		}
		list_itr->fltr_info.ethtype = sw->ethtype_table[i].ethtype;
		list_add_tail(&list_itr->list_entry, remove_list);
	}

	return NSE_SUCCESS;
}

static int
nse_legacy_sw_replay_rm_vsi_mac_fltr(struct nse_hw *hw,
				     u16 vsi_handle, bool is_replay)
{
	struct nse_legacy_sw_fltr_list_entry *tmp, *list_itr;
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct list_head temp_list;
	int status = NSE_SUCCESS;
	u16 hw_vsi_id;

	init_list_head(&temp_list);
	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);
	nse_acquire_lock(&sw->mac_tbl_lock);
	status = nse_legacy_sw_get_mac_list_by_vsi(sw, hw_vsi_id, &temp_list);
	nse_release_lock(&sw->mac_tbl_lock);
	if (status) {
		nse_err(hw, "[%s] Failed to get mac list by vsi(%d)",
			__func__, hw_vsi_id);
		return status;
	}

	list_for_each_entry_safe(list_itr, tmp, &temp_list, list_entry) {
		u8 *addr = list_itr->fltr_info.mac_addr;

		if (is_zero_ether_addr(addr)) {
			nse_err(hw, "[%s] mac address is zero", __func__);
			status = NSE_ERR_PARAM;
			goto out;
		}

		if (is_replay) {
			status = nse_legacy_sw_replay_mac(hw,
							  list_itr->fltr_info.mac_addr,
							  vsi_handle);
			if (status) {
				nse_err(hw,
					"[%s] Failed to replay mac addr(%pM) by vsi(%d)",
					__func__, list_itr->fltr_info.mac_addr, hw_vsi_id);
				goto out;
			}
		} else {
			status = nse_legacy_sw_remove_mac(hw,
							  list_itr->fltr_info.mac_addr,
							  vsi_handle);
			if (status && status != NSE_ERR_DOES_NOT_EXIST) {
				nse_err(hw,
					"[%s] Failed to remove mac addr(%pM) by vsi(%d)",
					__func__, list_itr->fltr_info.mac_addr, hw_vsi_id);
			}
		}
	}
out:
	/* memory of temp list need be freed always */
	list_for_each_entry_safe(list_itr, tmp, &temp_list, list_entry) {
		list_del(&list_itr->list_entry);
		rte_free(list_itr);
	}

	return status;
}

static int
nse_legacy_sw_replay_rm_vsi_vlan_fltr(struct nse_hw *hw,
				      u16 vsi_handle, bool is_replay)
{
	struct nse_legacy_sw_fltr_list_entry *tmp, *list_itr;
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct list_head temp_list;
	int status = NSE_SUCCESS;
	u16 hw_vsi_id;

	init_list_head(&temp_list);
	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);
	nse_acquire_lock(&sw->vlan_tbl_lock);
	status = nse_legacy_sw_get_vlan_list_by_vsi(sw, hw_vsi_id, &temp_list);
	nse_release_lock(&sw->vlan_tbl_lock);
	if (status) {
		nse_err(hw,
			"[%s] Failed to get vlan list by vsi(%d)",
			__func__, hw_vsi_id);
		return status;
	}

	list_for_each_entry_safe(list_itr, tmp, &temp_list, list_entry) {
		if (is_replay) {
			status = nse_legacy_sw_replay_vlan(hw,
							   list_itr->fltr_info.vlan_id,
							   vsi_handle);
			if (status) {
				nse_err(hw,
					"[%s] Failed to replay vlan(id=%d) by vsi(%d)",
					__func__, list_itr->fltr_info.vlan_id, hw_vsi_id);
				goto out;
			}
		} else {
			status = nse_legacy_sw_remove_vlan(hw,
							   list_itr->fltr_info.vlan_id,
							   vsi_handle);
			if (status && status != NSE_ERR_DOES_NOT_EXIST) {
				nse_err(hw,
					"[%s] Failed to remove vlan(id=%d) by vsi(%d)",
					__func__, list_itr->fltr_info.vlan_id, hw_vsi_id);
			}
		}
	}
out:
	/* memory of temp list need be freed always */
	list_for_each_entry_safe(list_itr, tmp, &temp_list, list_entry) {
		list_del(&list_itr->list_entry);
		rte_free(list_itr);
	}
	return status;
}

static int
nse_legacy_sw_replay_rm_vsi_ethtype_fltr(struct nse_hw *hw,
					 u16 vsi_handle, bool is_replay)
{
	struct nse_legacy_sw_fltr_list_entry *tmp, *list_itr;
	struct nse_legacy_switch *sw = hw->legacy_switch;
	struct list_head temp_list;
	int status = NSE_SUCCESS;
	u16 hw_vsi_id;

	init_list_head(&temp_list);
	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);
	nse_acquire_lock(&sw->ethtype_tbl_lock);
	status = nse_legacy_sw_get_ethtype_list_by_vsi(sw, hw_vsi_id, &temp_list);
	nse_release_lock(&sw->ethtype_tbl_lock);
	if (status) {
		nse_err(hw, "[%s] Failed to get ethtype list by vsi(%d)",
			__func__, hw_vsi_id);
		return status;
	}

	list_for_each_entry_safe(list_itr, tmp, &temp_list, list_entry) {
		if (is_replay) {
			status = nse_legacy_sw_replay_ethtype(hw,
							      list_itr->fltr_info.ethtype,
							      vsi_handle);
			if (status) {
				nse_err(hw,
					"[%s] Failed to replay ethtype(0x%x) by vsi(%d)",
					__func__, list_itr->fltr_info.ethtype, hw_vsi_id);
				goto out;
			}
		} else {
			status = nse_legacy_sw_remove_ethtype(hw,
							      list_itr->fltr_info.ethtype,
							      vsi_handle);
			if (status && status != NSE_ERR_DOES_NOT_EXIST) {
				nse_err(hw,
					"[%s] Failed to remove ethtype(0x%x) by vsi(%d)",
					__func__, list_itr->fltr_info.ethtype, hw_vsi_id);
			}
		}
	}
out:
	/* Always free the temporary filter list. */
	list_for_each_entry_safe(list_itr, tmp, &temp_list, list_entry) {
		list_del(&list_itr->list_entry);
		rte_free(list_itr);
	}

	return status;
}

void
nse_legacy_sw_remove_vsi_fltr(struct nse_hw *hw, u16 vsi_handle)
{
	if (!hw || !hw->legacy_switch)
		return;

	if (!nse_is_vsi_valid(hw, vsi_handle)) {
		nse_err(hw, "[%s] invalid vsi handle", __func__);
		return;
	}

	nse_legacy_sw_replay_rm_vsi_mac_fltr(hw, vsi_handle, false);
	nse_legacy_sw_replay_rm_vsi_vlan_fltr(hw, vsi_handle, false);
	nse_legacy_sw_replay_rm_vsi_ethtype_fltr(hw, vsi_handle, false);
}

int
nse_replay_vsi_all_fltr_legacy(struct nse_hw *hw, u16 vsi_handle)
{
	int status;

	if (!hw || !hw->legacy_switch)
		return NSE_ERR_BAD_PTR;

	if (!nse_is_vsi_valid(hw, vsi_handle)) {
		nse_err(hw, "[%s] invalid vsi handle", __func__);
		return NSE_ERR_PARAM;
	}

	status = nse_legacy_sw_replay_rm_vsi_mac_fltr(hw, vsi_handle, true);
	if (status)
		return status;

	status = nse_legacy_sw_replay_rm_vsi_vlan_fltr(hw, vsi_handle, true);
	if (status)
		return status;

	status = nse_legacy_sw_replay_rm_vsi_ethtype_fltr(hw, vsi_handle, true);
	return status;
}
