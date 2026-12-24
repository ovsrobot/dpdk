/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_type.h"
#include "nse_logs.h"
#include "nse_switch.h"
#include "nse_common.h"
#include "nse_lib.h"

static int nse_aq_get_sw_cfg(struct nse_hw *hw, void *buf, u16 buf_size)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, NSE_AQ_OPC_GET_SW_CFG);

	return nse_aq_send_cmd(hw, &desc, buf, buf_size);
}

static void
nse_init_port_info(struct nse_port_info *pi, u16 vsi_port_num, u8 type,
		   u16 swid, u16 pf_vf_num, bool is_vf)
{
	u8 lport_mask = 0xFF;

	if (type != NSE_AQC_GET_SW_CFG_PHYS_PORT) {
		nse_err(pi->hw, "incorrect VSI/port type received");
		return;
	}

	pi->lport = vsi_port_num & lport_mask;
	pi->sw_id = swid;
	pi->pf_vf_num = pf_vf_num;
	pi->is_vf = is_vf;
}

static int nse_get_initial_sw_cfg_flex(struct nse_hw *hw)
{
	struct nse_aqc_get_sw_cfg_resp_elem *ele;
	struct nse_aqc_get_sw_cfg *buf = NULL;
	u16 num_elems, max_num_elems, i;
	u8 num_total_ports = 1, j = 0;
	int status;

	buf = rte_zmalloc(NULL, NSE_AQ_MAX_BUF_LEN, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	/* set count&start_id to 0, means read all from element 0*/
	buf->count = cpu_to_le16(0);
	buf->start_id = cpu_to_le16(0);
	status = nse_aq_get_sw_cfg(hw, buf, NSE_AQ_MAX_BUF_LEN);
	if (status)
		goto out;

	num_elems = le16_to_cpu(buf->count);
	max_num_elems = (NSE_AQ_MAX_BUF_LEN - sizeof(buf->count)) /
			sizeof(struct nse_aqc_get_sw_cfg_resp_elem);
	if (num_elems > max_num_elems) {
		nse_err(hw, "invalid switch cfg elements, num_elems is 0x%x", num_elems);
		status = NSE_ERR_INVAL_SIZE;
		goto out;
	}

	ele = buf->elems;
	for (i = 0; i < num_elems; i++, ele++) {
		u16 pf_vf_num, swid, vsi_port_num;
		bool is_vf = false;
		u8 res_type;

		vsi_port_num = NSE_AQC_GET_SW_CFG_VSI_PORT_NUM(le16_to_cpu(ele->vsi_port_num));
		pf_vf_num = NSE_AQC_GET_SW_CFG_FUNC_NUM(le16_to_cpu(ele->pf_vf_num));
		swid = le16_to_cpu(ele->swid);

		if (le16_to_cpu(ele->pf_vf_num) & NSE_AQC_GET_SW_CFG_IS_VF)
			is_vf = true;

		res_type = NSE_AQC_GET_SW_CFG_TYPE(le16_to_cpu(ele->vsi_port_num));
		switch (res_type) {
		case NSE_AQC_GET_SW_CFG_PHYS_PORT:
		case NSE_AQC_GET_SW_CFG_VIRT_PORT:
			if (j == num_total_ports) {
				nse_err(hw, "more ports than expected");
				status = NSE_ERR_INVAL_SIZE;
				goto out;
			}
			nse_init_port_info(hw->port_info, vsi_port_num,
					   res_type, swid, pf_vf_num,
					   is_vf);
			j++;
			break;
		default:
			break;
		}
	}

out:
	rte_free(buf);
	return status;
}

int nse_get_initial_sw_cfg(struct nse_hw *hw)
{
	if (!nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return NSE_SUCCESS;

	return nse_get_initial_sw_cfg_flex(hw);
}

/**
 * nse_aq_sw_feature - set/get switch feature
 * @hw: pointer to the HW struct
 * @buf: pointer to the result buffer
 * @buf_size: length of the buffer available for response
 * @opc: lut nodes population command type - pass in the command opcode
 *
 */
static int nse_aq_sw_feature(struct nse_hw *hw, void *buf, u16 buf_size,
			     enum nse_adminq_opc_category_switch_subcodes opc)
{
	struct nse_aq_desc desc;

	if (opc != NSE_AQ_OPC_SET_FEATURE &&
	    opc != NSE_AQ_OPC_GET_FEATURE)
		return NSE_ERR_PARAM;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, opc);

	return nse_aq_send_cmd(hw, &desc, buf, buf_size);
}

/**
 * nse_sw_set_mode - set switch mode.
 * @hw: pointer to the hardware structure
 * @mode: switch mode
 */
static int nse_sw_set_mode(struct nse_hw *hw, enum nse_sw_mode mode)
{
	struct nse_aqc_sw_feature_elem *elem = NULL;
	struct nse_aqc_sw_feature *buf = NULL;
	int status = NSE_SUCCESS;
	u16 buf_size, count = 3;

	nse_debug(hw, NSE_DBG_SW, "[%s]sw_mode=%d", __func__, mode);

	buf_size = nse_struct_size(buf, elem, count);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	buf->count = cpu_to_le16(count);
	elem = buf->elem;
	elem[0].feature = cpu_to_le16(NSE_AQC_FEATURE_TYPE_SW_MODE);
	elem[0].param = cpu_to_le16(mode);

	if (mode == NSE_SW_MODE_SWITCHDEV) {
		elem[1].feature = cpu_to_le16(NSE_AQC_FEATURE_TYPE_GOTO);
		elem[1].param = cpu_to_le16(NSE_AQC_GOTO_ENABLE);
		elem[2].feature = cpu_to_le16(NSE_AQC_FEATURE_TYPE_AU_DUP);
		elem[2].param = cpu_to_le16(NSE_MAX_FLOW_ENCAP_CNT);
	} else {
		elem[1].feature = cpu_to_le16(NSE_AQC_FEATURE_TYPE_GOTO);
		elem[1].param = cpu_to_le16(NSE_AQC_GOTO_DISABLE);
		elem[2].feature = cpu_to_le16(NSE_AQC_FEATURE_TYPE_AU_DUP);
		elem[2].param = cpu_to_le16(0);
	}

	status = nse_aq_sw_feature(hw, buf, buf_size, NSE_AQ_OPC_SET_FEATURE);
	if (status)
		nse_err_s(hw, status, "[%s, %d]Failed to aqc set sw mode",
			  __func__, __LINE__);

	if (buf)
		rte_free(buf);

	return status;
}

/**
 * nse_init_def_lut - initialize the software book keeping tables
 * @lut_list: pointer to sw recipe list
 */
static int nse_init_def_lut(struct nse_lut_info **lut_list)
{
	struct nse_lut_info *luts;
	u16 i;

	luts = rte_calloc(NULL, NSE_MAX_NUM_LUTS, sizeof(struct nse_lut_info), 0);

	if (!luts)
		return NSE_ERR_NOMEM;

	for (i = 0; i < NSE_MAX_NUM_LUTS; i++) {
		luts[i].lut_id = i;
		init_list_head(&luts[i].filt_rules);
		init_list_head(&luts[i].filt_replay_rules);
		nse_init_lock(&luts[i].filt_rule_lock);
	}

	*lut_list = luts;

	return NSE_SUCCESS;
}

static int nse_init_sw_fltr_mgmt_flex(struct nse_hw *hw)
{
	struct nse_switch_info *sw;
	int status;

	nse_sw_set_mode(hw, NSE_SW_MODE_LEGACY);

	hw->switch_info = rte_zmalloc(NULL, sizeof(*hw->switch_info), 0);
	sw = hw->switch_info;
	if (!sw)
		return NSE_ERR_NOMEM;

	sw->hw = hw;

	init_list_head(&sw->vsi_list_map_head);
	nse_init_lock(&sw->vsi_list_lock);

	status = nse_init_def_lut(&hw->switch_info->lut_list);
	if (status) {
		rte_free(hw->switch_info);
		return status;
	}

	return NSE_SUCCESS;
}

static int nse_init_sw_fltr_mgmt_legacy(struct nse_hw *hw)
{
	struct nse_legacy_switch *legacy_sw;

	hw->legacy_switch = rte_zmalloc(NULL, sizeof(*hw->legacy_switch), 0);
	legacy_sw = hw->legacy_switch;
	if (!legacy_sw)
		return NSE_ERR_NOMEM;

	legacy_sw->hw = hw;

	nse_init_lock(&legacy_sw->mac_tbl_lock);
	legacy_sw->num_mac_entries = NSE_LEGACY_MAC_TALBE_ENTRY_NUM;
	nse_init_lock(&legacy_sw->vlan_tbl_lock);
	legacy_sw->num_vlan_entries = NSE_LEGACY_VLAN_TALBE_ENTRY_NUM;
	nse_init_lock(&legacy_sw->ethtype_tbl_lock);
	legacy_sw->num_ethtype_entries = NSE_LEGACY_ETHTYPE_TALBE_ENTRY_NUM;

	return NSE_SUCCESS;
}

int nse_init_sw_fltr_mgmt(struct nse_hw *hw)
{
	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		return nse_init_sw_fltr_mgmt_flex(hw);

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		return nse_init_sw_fltr_mgmt_legacy(hw);

	return NSE_SUCCESS;
}

static void nse_cleanup_sw_fltr_mgmt_flex(struct nse_hw *hw)
{
	struct nse_vsi_list_map_info *v_pos_map, *v_tmp_map;
	struct nse_switch_info *sw;
	struct nse_lut_info *luts;
	u16 i;

	sw = hw->switch_info;
	if (!sw)
		return;

	/* release glabol vsi map memory */
	list_for_each_entry_safe(v_pos_map, v_tmp_map, &sw->vsi_list_map_head,
				 list_entry) {
		list_del(&v_pos_map->list_entry);
		rte_free(v_pos_map);
	}

	luts = sw->lut_list;
	for (i = 0; i < NSE_MAX_NUM_LUTS; i++) {
		struct nse_fltr_mgmt_list_entry *lst_itr, *tmp_entry;

		luts[i].lut_id = i;

		/* release legacy filter entries one by one*/
		list_for_each_entry_safe(lst_itr, tmp_entry,
					 &luts[i].filt_rules,
					 list_entry) {
			list_del(&lst_itr->list_entry);
			rte_free(lst_itr);
		}
	}

	rte_free(sw->lut_list);
	rte_free(sw);
}

static void nse_cleanup_sw_fltr_mgmt_legacy(struct nse_hw *hw)
{
	struct nse_legacy_switch *legacy_sw;

	legacy_sw = hw->legacy_switch;
	if (!legacy_sw)
		return;

	rte_free(legacy_sw);
}

void nse_cleanup_sw_fltr_mgmt(struct nse_hw *hw)
{
	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		nse_cleanup_sw_fltr_mgmt_flex(hw);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		nse_cleanup_sw_fltr_mgmt_legacy(hw);
}

/**
 * nse_fill_sw_info - Helper function to populate lb_en and lan_en
 * @hw: pointer to the hardware structure
 * @fi: filter info structure to fill/update
 *
 * This helper function populates the lb_en and lan_en elements of the provided
 * nse_fltr_info struct using the switch's type and characteristics of the
 * switch rule being configured.
 */
static void nse_fill_sw_info(struct nse_hw *hw, struct nse_fltr_info *fi)
{
	fi->lb_en = false;
	fi->lan_en = false;

	if (fi->fltr_act != NSE_FWD_TO_VSI &&
	    fi->fltr_act != NSE_FWD_TO_VSI_LIST &&
	    fi->fltr_act != NSE_FWD_BMC)
		return;

	/* Setting LB for prune actions will result in replicated
	 * packets to the internal switch that will be dropped.
	 */
	if (fi->lkup_type != NSE_SW_LKUP_VLAN)
		fi->lb_en = true;

	if (hw->evb_veb) {
		if (fi->lkup_type == NSE_SW_LKUP_ETHERTYPE ||
		    fi->lkup_type == NSE_SW_LKUP_PROMISC ||
		    fi->lkup_type == NSE_SW_LKUP_ETHERTYPE_MAC ||
		    fi->lkup_type == NSE_SW_LKUP_PROMISC_VLAN ||
		    fi->lkup_type == NSE_SW_LKUP_VLAN ||
		    (fi->lkup_type == NSE_SW_LKUP_BMC_MAC &&
		     !is_unicast_ether_addr(fi->l_data.mac.mac_addr)) ||
		    (fi->lkup_type == NSE_SW_LKUP_MAC &&
		     !is_unicast_ether_addr(fi->l_data.mac.mac_addr)) ||
		    (fi->lkup_type == NSE_SW_LKUP_MAC_VLAN &&
		     !is_unicast_ether_addr(fi->l_data.mac.mac_addr)))
			fi->lan_en = true;
	} else {
		fi->lan_en = true;
	}
}

/**
 * nse_fill_lut_node - Helper function to fill one lut node structure
 * @hw: pointer to the hardware structure
 * @f_info: entry containing packet forwarding information
 * @lut_node: lut node structure to be filled in based on f_info
 * @opc: lut nodes population command type - pass in the command opcode
 */
static void
nse_fill_lut_node(struct nse_hw *hw, struct nse_fltr_info *f_info,
		  struct nse_aqc_lut_node_elem *lut_node,
		  enum nse_adminq_opc_category_switch_subcodes opc)
{
	u16 act = NSE_SINGLE_FWD_LAN_DISABLE;
	const u8 *mac = NULL;
	u8 i;

	if (opc == NSE_AQ_OPC_REMOVE_LUT_NODE ||
	    opc == NSE_AQ_OPC_GET_LUT_NODE) {
		lut_node->action = 0;
		lut_node->lut_id = cpu_to_le16(f_info->lkup_type);
		lut_node->node_id = cpu_to_le16(f_info->fltr_node_id);
		return;
	}

	nse_fill_sw_info(hw, f_info);

	switch (f_info->fltr_act) {
	case NSE_FWD_TO_VSI:
		act |= NSE_SINGLE_FWD_VSI_ID(f_info->fwd_id.hw_vsi_id);

		if (f_info->lkup_type != NSE_SW_LKUP_VLAN) {
			/* set action type to fwd */
			act |= NSE_SINGLE_ACT_TYPE_FWD;
			if (f_info->lb_en)
				act |= NSE_SINGLE_FWD_TYPE(FWD_VSI_EN_LB);
			else
				act |= NSE_SINGLE_FWD_TYPE(FWD_VSI_DIS_LB);
		} else {
			/* set action type to prune */
			act |= NSE_SINGLE_ACT_TYPE_PRUNE;
		}

		if (f_info->lan_en)
			act &= ~NSE_SINGLE_FWD_LAN_DISABLE;
		break;
	case NSE_FWD_TO_VSI_LIST:
		act |= NSE_SINGLE_FWD_VSI_LIST_ID(f_info->fwd_id.vsi_list_id);

		if (f_info->lkup_type != NSE_SW_LKUP_VLAN) {
			/* set action type to fwd */
			act |= NSE_SINGLE_ACT_TYPE_FWD;

			if (f_info->lb_en)
				act |= NSE_SINGLE_FWD_TYPE(FWD_VSI_LIST_EN_LB);
			else
				act |= NSE_SINGLE_FWD_TYPE(FWD_VSI_LIST_DIS_LB);
		} else {
			/* set action type to prune */
			act |= NSE_SINGLE_ACT_TYPE_PRUNE;

			act |= NSE_SINGLE_PRUNE_VSI_LIST;
		}

		if (f_info->lan_en)
			act &= ~NSE_SINGLE_FWD_LAN_DISABLE;
		break;
	case NSE_DROP_PACKET:
		/* set action type to fwd */
		act |= NSE_SINGLE_ACT_TYPE_FWD;
		/* set fwd type to Drop */
		act |= NSE_SINGLE_FWD_TYPE(FWD_DROP);
		break;
	case NSE_FWD_BMC:
		/* set action type to fwd */
		act |= NSE_SINGLE_ACT_TYPE_FWD;
		/* set fwd type to FWD BMC */
		act |= NSE_SINGLE_FWD_TYPE(FWD_BMC);

		if (f_info->lan_en)
			act &= ~NSE_SINGLE_FWD_LAN_DISABLE;
		break;

	default:
		return;
	}

	switch (f_info->lkup_type) {
	case NSE_SW_LKUP_ROCE_MAC:
		lut_node->key[4] = cpu_to_le16(NSE_LUT_KEY_ROCE_FLAG_VLD_BIT);
		/* fall through */
	case NSE_SW_LKUP_MAC:
	case NSE_SW_LKUP_BMC_MAC:
		lut_node->key[0] = cpu_to_le16(f_info->sw_id);
		mac = f_info->l_data.mac.mac_addr;
		break;
	case NSE_SW_LKUP_VLAN:
		lut_node->key[0] = cpu_to_le16(f_info->sw_id);
		lut_node->key[1] = cpu_to_le16(f_info->l_data.vlan.vlan_id);
		break;
	case NSE_SW_LKUP_ETHERTYPE:
		lut_node->key[0] = cpu_to_le16(f_info->sw_id);
		lut_node->key[1] = cpu_to_le16(f_info->l_data.ethertype_mac.ethertype);
		lut_node->key[2] = cpu_to_le16(f_info->dir);
		break;
	case NSE_SW_LKUP_ETHERTYPE_MAC:
		lut_node->key[0] = cpu_to_le16(f_info->dir);
		lut_node->key[4] = cpu_to_le16(f_info->l_data.ethertype_mac.ethertype);
		mac = f_info->l_data.ethertype_mac.mac_addr;
		break;
	case NSE_SW_LKUP_MAC_VLAN:
		lut_node->key[0] = cpu_to_le16(f_info->sw_id);
		lut_node->key[4] = cpu_to_le16(f_info->l_data.mac_vlan.vlan_id);
		mac = f_info->l_data.mac_vlan.mac_addr;
		break;
	case NSE_SW_LKUP_PROMISC_VLAN:
		lut_node->key[0] = cpu_to_le16(f_info->sw_id);
		lut_node->key[1] = cpu_to_le16(f_info->l_data.promisc.mactype);
		lut_node->key[2] = cpu_to_le16(f_info->l_data.promisc.vlan_id);
		lut_node->key[3] = cpu_to_le16(f_info->dir);
		break;
	case NSE_SW_LKUP_PROMISC:
		lut_node->key[0] = cpu_to_le16(f_info->sw_id);
		lut_node->key[1] = cpu_to_le16(f_info->l_data.promisc.mactype);
		lut_node->key[2] = cpu_to_le16(f_info->dir);
		break;
	default:
		break;
	}

	if (mac) {
		for (i = 0; i < ETH_ALEN / 2; i++)
			lut_node->key[i + 1] = cpu_to_le16((u16)(mac[2 * i] << 8 |
								 mac[2 * i + 1]));
	}

	lut_node->lut_id = cpu_to_le16(f_info->lkup_type);
	lut_node->action = cpu_to_le16(act);
	nse_debug(hw, NSE_DBG_SW, "[%s] lut id is 0x%x",
		  __func__, le16_to_cpu(lut_node->lut_id));
	nse_debug(hw, NSE_DBG_SW, "[%s] original node_id is 0x%x",
		  __func__, le16_to_cpu(lut_node->node_id));
	nse_debug(hw, NSE_DBG_SW, "[%s] key0 is 0x%x",
		  __func__, le16_to_cpu(lut_node->key[0]));
	nse_debug(hw, NSE_DBG_SW, "[%s] key1 is 0x%x",
		  __func__, le16_to_cpu(lut_node->key[1]));
	nse_debug(hw, NSE_DBG_SW, "[%s] key2 is 0x%x",
		  __func__, le16_to_cpu(lut_node->key[2]));
	nse_debug(hw, NSE_DBG_SW, "[%s] key3 is 0x%x",
		  __func__, le16_to_cpu(lut_node->key[3]));
	nse_debug(hw, NSE_DBG_SW, "[%s] key4 is 0x%x",
		  __func__, le16_to_cpu(lut_node->key[4]));
	nse_debug(hw, NSE_DBG_SW, "[%s] action is 0x%x",
		  __func__, le16_to_cpu(lut_node->action));
}

/**
 * nse_aq_lut_nodes - add/update/remove lut nodes
 * @hw: pointer to the HW struct
 * @buf: pointer to the result buffer
 * @buf_size: length of the buffer available for response
 * @opc: lut nodes population command type - pass in the command opcode
 */
static int
nse_aq_lut_nodes(struct nse_hw *hw, void *buf, u16 buf_size,
		 enum nse_adminq_opc_category_switch_subcodes opc)
{
	struct nse_aq_desc desc;
	int status;

	if (opc != NSE_AQ_OPC_ADD_LUT_NODE &&
	    opc != NSE_AQ_OPC_UPDATE_LUT_NODE &&
	    opc != NSE_AQ_OPC_REMOVE_LUT_NODE &&
	    opc != NSE_AQ_OPC_GET_LUT_NODE)
		return NSE_ERR_PARAM;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, opc);

	status = nse_aq_send_cmd(hw, &desc, buf, buf_size);
	if (opc != NSE_AQ_OPC_ADD_LUT_NODE &&
	    hw->adminq.sq_last_status == NSE_AQ_RC_ENOENT)
		status = NSE_ERR_DOES_NOT_EXIST;

	return status;
}

static int
nse_aq_alloc_free_res(struct nse_hw *hw, u16 num_entries,
		      struct nse_aqc_alloc_free_res_elem *buf, u16 buf_size,
		      enum nse_adminq_opc_category_switch_subcodes opc)
{
	struct nse_aq_desc desc;

	if (!buf)
		return NSE_ERR_PARAM;

	if (buf_size < num_entries * sizeof(buf->res_id[0]))
		return NSE_ERR_PARAM;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, opc);

	return nse_aq_send_cmd(hw, &desc, buf, buf_size);
}

static int
nse_aq_alloc_free_vsi_list(struct nse_hw *hw, u16 *vsi_list_id,
			   enum nse_sw_lkup_type lkup_type,
			   enum nse_adminq_opc_category_switch_subcodes opc)
{
	struct nse_aqc_alloc_free_res_elem *buf;
	u16 buf_size;
	int status;

	if (opc != NSE_AQ_OPC_ALLOC_RESOURCE &&
	    opc != NSE_AQ_OPC_FREE_RESOURCE)
		return NSE_ERR_PARAM;

	buf_size = nse_struct_size(buf, res_id, 1);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;
	buf->num_elems = cpu_to_le16(1);

	if (lkup_type == NSE_SW_LKUP_MAC ||
	    lkup_type == NSE_SW_LKUP_MAC_VLAN ||
	    lkup_type == NSE_SW_LKUP_ETHERTYPE ||
	    lkup_type == NSE_SW_LKUP_ETHERTYPE_MAC ||
	    lkup_type == NSE_SW_LKUP_VLAN ||
	    lkup_type == NSE_SW_LKUP_PROMISC ||
	    lkup_type == NSE_SW_LKUP_PROMISC_VLAN ||
	    lkup_type == NSE_SW_LKUP_LAST) {
		buf->res_type = cpu_to_le16(NSE_AQC_RES_TYPE_VSI_LIST_ID);
	} else {
		status = NSE_ERR_PARAM;
		goto out;
	}

	if (opc == NSE_AQ_OPC_FREE_RESOURCE)
		buf->res_id[0] = cpu_to_le16(*vsi_list_id);

	status = nse_aq_alloc_free_res(hw, 1, buf, buf_size, opc);
	if (status)
		goto out;

	if (opc == NSE_AQ_OPC_ALLOC_RESOURCE) {
		*vsi_list_id = le16_to_cpu(buf->res_id[0]);
		nse_debug(hw, NSE_DBG_SW, "[%s] alloced vsi list id = %d",
			  __func__, *vsi_list_id);
	} else if (opc == NSE_AQ_OPC_FREE_RESOURCE) {
		nse_debug(hw, NSE_DBG_SW, "[%s] Success to free vsi list id = %d",
			  __func__, *vsi_list_id);
	}

out:
	rte_free(buf);
	return status;
}

static int
nse_aq_vsi_list_rules(struct nse_hw *hw, void *buf, u16 buf_size,
		      enum nse_adminq_opc_category_switch_subcodes opc)
{
	struct nse_aq_desc desc;
	int status;

	if (opc != NSE_AQ_OPC_ADD_VSI_LIST &&
	    opc != NSE_AQ_OPC_UPDATE_VSI_LIST)
		return NSE_ERR_PARAM;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_SWITCH, opc);

	status = nse_aq_send_cmd(hw, &desc, buf, buf_size);
	if (opc != NSE_AQ_OPC_ADD_VSI_LIST &&
	    hw->adminq.sq_last_status == NSE_AQ_RC_ENOENT)
		status = NSE_ERR_DOES_NOT_EXIST;

	return status;
}

static int
nse_operate_vsi_list_rule(struct nse_hw *hw, u16 *vsi_handle_arr, u16 num_vsi,
			  u16 vsi_list_id, bool clear,
			  enum nse_adminq_opc_category_switch_subcodes opc,
			  enum nse_sw_lkup_type lkup_type)
{
	struct nse_aqc_vsi_lists_elem *buf;
	u16 opc_type = 0;
	u16 buf_size, i;
	int status;

	if (!num_vsi)
		return NSE_ERR_PARAM;

	/* check if not, opc_type value will not be determined */
	if (lkup_type == NSE_SW_LKUP_MAC ||
	    lkup_type == NSE_SW_LKUP_MAC_VLAN ||
	    lkup_type == NSE_SW_LKUP_ETHERTYPE ||
	    lkup_type == NSE_SW_LKUP_ETHERTYPE_MAC ||
	    lkup_type == NSE_SW_LKUP_VLAN ||
	    lkup_type == NSE_SW_LKUP_PROMISC ||
	    lkup_type == NSE_SW_LKUP_PROMISC_VLAN ||
	    lkup_type == NSE_SW_LKUP_LAST)
		opc_type = clear ? NSE_AQC_SW_RULES_T_VSI_LIST_CLEAR :
				   NSE_AQC_SW_RULES_T_VSI_LIST_SET;

	buf_size = nse_struct_size(buf, vsi, num_vsi);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	for (i = 0; i < num_vsi; i++) {
		if (!nse_is_vsi_valid(hw, vsi_handle_arr[i])) {
			status = NSE_ERR_PARAM;
			goto out;
		}

		buf->vsi[i] = cpu_to_le16(nse_get_hw_vsi_num(hw, vsi_handle_arr[i]));
	}
	buf->op_type = opc_type;
	buf->num_vsi = cpu_to_le16(num_vsi);
	buf->vsi_list_id = cpu_to_le16(vsi_list_id);

	status = nse_aq_vsi_list_rules(hw, buf, buf_size, opc);
out:
	rte_free(buf);
	return status;
}

/**
 * nse_create_vsi_list_rule - Creates and populates a VSI list rule
 * @hw: pointer to the HW struct
 * @vsi_handle_arr: array of VSI handles to form a VSI list
 * @num_vsi: number of VSI handles in the array
 * @vsi_list_id: stores the ID of the VSI list to be created
 * @lkup_type: switch rule filter's lookup type
 */
static int
nse_create_vsi_list_rule(struct nse_hw *hw, u16 *vsi_handle_arr, u16 num_vsi,
			 u16 *vsi_list_id, enum nse_sw_lkup_type lkup_type)
{
	int status, ret;

	/* first, alloc a vsi list id */
	status = nse_aq_alloc_free_vsi_list(hw, vsi_list_id, lkup_type,
					    NSE_AQ_OPC_ALLOC_RESOURCE);
	if (status)
		return status;

	/* second, add the vsi list content */
	status = nse_operate_vsi_list_rule(hw, vsi_handle_arr, num_vsi,
					   *vsi_list_id, false,
					   NSE_AQ_OPC_ADD_VSI_LIST, lkup_type);
	if (status) {
		nse_err_s(hw, status, "Failed to add VSI list, free the ID %u",
			  *vsi_list_id);
		ret = nse_aq_alloc_free_vsi_list(hw, vsi_list_id, lkup_type,
						 NSE_AQ_OPC_FREE_RESOURCE);
		if (ret)
			nse_err_s(hw, ret, "Failed to release VSI list %u",
				  *vsi_list_id);
	}

	return status;
}

/**
 * nse_update_pkt_fwd_rule
 * @hw: pointer to the hardware structure
 * @f_info: filter information for switch rule
 *
 * Call AQ command to update a previously created lut node with a
 * VSI list ID
 */
static int
nse_update_pkt_fwd_rule(struct nse_hw *hw, struct nse_fltr_info *f_info)
{
	struct nse_aqc_lut_node_elem *lut_node;
	struct nse_aqc_lut_nodes *buf;
	u16 buf_size;
	int status;

	buf_size = nse_struct_size(buf, elem, 1);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	buf->count = cpu_to_le16(1);
	lut_node = buf->elem;

	nse_fill_lut_node(hw, f_info, lut_node, NSE_AQ_OPC_ADD_LUT_NODE);

	lut_node->node_id = cpu_to_le16(f_info->fltr_node_id);

	nse_debug(hw, NSE_DBG_SW, "[%s] start to update node", __func__);
	nse_debug(hw, NSE_DBG_SW, "[%s] lut id is 0x%x",
		  __func__, cpu_to_le16(lut_node->lut_id));
	nse_debug(hw, NSE_DBG_SW, "[%s] node_id is 0x%x",
		  __func__, cpu_to_le16(lut_node->node_id));

	/* Update lut node with new rule to forward VSI list */
	status = nse_aq_lut_nodes(hw, buf, buf_size,
				  NSE_AQ_OPC_UPDATE_LUT_NODE);

	rte_free(buf);
	return status;
}

/**
 * nse_create_pkt_fwd_rule
 * @hw: pointer to the hardware structure
 * @lut: corresponding filter management lut
 * @f_entry: entry containing packet forwarding information
 *
 * Create lut node with given filter information and add an entry
 * to the corresponding filter management list to track this lut node
 * and VSI mapping
 */
static int
nse_create_pkt_fwd_rule(struct nse_hw *hw, struct nse_lut_info *lut,
			struct nse_fltr_list_entry *f_entry)
{
	struct nse_fltr_mgmt_list_entry *fm_entry;
	struct nse_aqc_lut_node_elem *lut_node;
	struct nse_aqc_lut_nodes *buf;
	u16 buf_size;
	int status;

	buf_size = nse_struct_size(buf, elem, 1);
	buf = rte_zmalloc(NULL, buf_size, 0);
	if (!buf)
		return NSE_ERR_NOMEM;

	buf->count = cpu_to_le16(1);
	lut_node = buf->elem;

	fm_entry = rte_zmalloc(NULL, sizeof(*fm_entry), 0);
	if (!fm_entry) {
		status = NSE_ERR_NOMEM;
		goto out;
	}

	fm_entry->fltr_info = f_entry->fltr_info;
	fm_entry->vsi_count = 1;
	fm_entry->node_state_id = NSE_NODE_STATE_ID_INVALD;

	nse_fill_lut_node(hw, &fm_entry->fltr_info, lut_node,
			  NSE_AQ_OPC_ADD_LUT_NODE);

	status = nse_aq_lut_nodes(hw, buf, buf_size, NSE_AQ_OPC_ADD_LUT_NODE);
	if (status) {
		rte_free(fm_entry);
		goto out;
	}

	f_entry->fltr_info.fltr_node_id = le16_to_cpu(lut_node->node_id);
	fm_entry->fltr_info.fltr_node_id = le16_to_cpu(lut_node->node_id);

	/*add entry to software filter DB after populating to HW*/
	list_add_tail(&fm_entry->list_entry, &lut->filt_rules);
	nse_debug(hw, NSE_DBG_SW, "[%s] returned node_id is %d",
		  __func__, f_entry->fltr_info.fltr_node_id);

out:
	rte_free(buf);
	return status;
}

/**
 * nse_create_vsi_list_map
 * @vsi_handle_arr: array of VSI handles to set in the VSI mapping
 * @num_vsi: number of VSI handles in the array
 * @vsi_list_id: VSI list ID generated as part of allocate resource
 *
 * Helper function to create a new entry of VSI list ID to VSI mapping
 * using the given VSI list ID
 */
static struct nse_vsi_list_map_info *
nse_create_vsi_list_map(u16 *vsi_handle_arr, u16 num_vsi,
			u16 vsi_list_id, enum nse_vsi_list_type vlist_type)
{
	struct nse_vsi_list_map_info *v_map;
	int i;

	v_map = rte_zmalloc(NULL, sizeof(*v_map), 0);
	if (!v_map)
		return NULL;

	v_map->vsi_list_id = vsi_list_id;
	rte_atomic_store_explicit(&v_map->ref_cnt, 1, rte_memory_order_relaxed);
	v_map->type = vlist_type;
	v_map->vsi_cnt = num_vsi;
	for (i = 0; i < num_vsi; i++)
		nse_set_bit(vsi_handle_arr[i], v_map->vsi_map);

	return v_map;
}

static int
nse_add_update_vsi_list(struct nse_hw *hw,
			struct nse_fltr_mgmt_list_entry *m_entry,
			struct nse_fltr_info *cur_fltr,
			struct nse_fltr_info *new_fltr)
{
	struct nse_switch_info *sw = hw->switch_info;
	int status = NSE_SUCCESS;
	u16 vsi_list_id = 0;

	if ((cur_fltr->fltr_act == NSE_FWD_TO_Q ||
	     cur_fltr->fltr_act == NSE_FWD_TO_QGRP))
		return NSE_ERR_NOT_SUP;

	if ((new_fltr->fltr_act == NSE_FWD_TO_Q ||
	     new_fltr->fltr_act == NSE_FWD_TO_QGRP) &&
	    (cur_fltr->fltr_act == NSE_FWD_TO_VSI ||
	     cur_fltr->fltr_act == NSE_FWD_TO_VSI_LIST))
		return NSE_ERR_NOT_SUP;

	if (m_entry->vsi_count < 2 && !m_entry->vsi_list_info) {
		/* creat a vsi list when first time */
		struct nse_vsi_list_map_info *v_map;
		struct nse_fltr_info tmp_fltr;
		u16 vsi_handle_arr[2];
		int ret;

		if (cur_fltr->fwd_id.hw_vsi_id == new_fltr->fwd_id.hw_vsi_id)
			return NSE_ERR_ALREADY_EXISTS;

		vsi_handle_arr[0] = cur_fltr->vsi_handle;
		vsi_handle_arr[1] = new_fltr->vsi_handle;
		v_map = nse_create_vsi_list_map(vsi_handle_arr, 2, 0,
						NSE_VSI_LIST_TYPE_LEGACY);
		if (!v_map)
			return NSE_ERR_NOMEM;

		status = nse_create_vsi_list_rule(hw, &vsi_handle_arr[0], 2,
						  &vsi_list_id,
						  new_fltr->lkup_type);
		if (status) {
			rte_free(v_map);
			return status;
		}
		v_map->vsi_list_id = vsi_list_id;

		tmp_fltr = *new_fltr;
		tmp_fltr.fltr_node_id = cur_fltr->fltr_node_id;
		tmp_fltr.fltr_act = NSE_FWD_TO_VSI_LIST;
		tmp_fltr.fwd_id.vsi_list_id = vsi_list_id;

		/* Update the existed lut node from "forward to VSI" to "fwd to VSI list" */
		status = nse_update_pkt_fwd_rule(hw, &tmp_fltr);
		if (status) {
			ret = nse_operate_vsi_list_rule(hw, vsi_handle_arr, 2,
							vsi_list_id, true,
							NSE_AQ_OPC_UPDATE_VSI_LIST,
							new_fltr->lkup_type);
			if (!ret)
				ret = nse_aq_alloc_free_vsi_list(hw, &vsi_list_id,
								 new_fltr->lkup_type,
								 NSE_AQ_OPC_FREE_RESOURCE);
			if (ret)
				nse_err_s(hw, ret, "Failed to release VSI list %u",
					  vsi_list_id);
			rte_free(v_map);
			return status;
		}

		/* Update software filter DB */
		cur_fltr->fwd_id.vsi_list_id = vsi_list_id;
		cur_fltr->fltr_act = NSE_FWD_TO_VSI_LIST;

		m_entry->vsi_list_info = v_map;

		nse_acquire_lock(&sw->vsi_list_lock);
		list_add_tail(&m_entry->vsi_list_info->list_entry,
			      &sw->vsi_list_map_head);
		nse_release_lock(&sw->vsi_list_lock);
	} else {
		/*vsi list is existed, add new vsi to it*/
		u16 vsi_handle = new_fltr->vsi_handle;

		if (!m_entry->vsi_list_info)
			return NSE_ERR_BAD_PTR;

		/* A rule already exists with the new VSI being added */
		if (nse_is_bit_set(vsi_handle, m_entry->vsi_list_info->vsi_map))
			return NSE_SUCCESS;

		/* Update the exsited VSI list with new VSI */
		vsi_list_id = cur_fltr->fwd_id.vsi_list_id;
		status = nse_operate_vsi_list_rule(hw, &vsi_handle, 1,
						   vsi_list_id, false,
						   NSE_AQ_OPC_UPDATE_VSI_LIST,
						   new_fltr->lkup_type);

		/* Update software VSI list mapping DB */
		if (!status)
			nse_set_bit(vsi_handle, m_entry->vsi_list_info->vsi_map);
	}
	if (!status)
		m_entry->vsi_count++;
	return status;
}

/**
 * nse_release_vsi_list
 * @hw: pointer to the hardware structure
 * @vsi_list_id: VSI list ID generated as part of allocate resource
 * @lkup_type: switch rule filter lookup type
 */
static int
nse_release_vsi_list(struct nse_hw *hw, u16 vsi_list_id,
		     enum nse_sw_lkup_type lkup_type)
{
	/* Free the vsi_list resource that we allocated. It is assumed that the
	 * list is empty at this point.
	 */
	return nse_aq_alloc_free_vsi_list(hw, &vsi_list_id, lkup_type,
					  NSE_AQ_OPC_FREE_RESOURCE);
}

/**
 * nse_find_rule_entry - Search a rule entry
 * @list_head: head of rule list
 * @f_info: rule information
 *
 * Helper function to search for a given rule entry
 * Returns pointer to entry storing the rule if found
 */
static struct nse_fltr_mgmt_list_entry *
nse_find_rule_entry(struct list_head *list_head,
		    struct nse_fltr_info *f_info)
{
	struct nse_fltr_mgmt_list_entry *list_itr, *ret = NULL;

	list_for_each_entry(list_itr, list_head, list_entry) {
		if (!memcmp(&f_info->l_data, &list_itr->fltr_info.l_data,
			    sizeof(f_info->l_data)) &&
		    f_info->dir == list_itr->fltr_info.dir &&
		    f_info->sw_id == list_itr->fltr_info.sw_id) {
			ret = list_itr;
			break;
		}
	}
	return ret;
}

/**
 * nse_add_rule_internal - add rule for a given lookup type
 * @hw: pointer to the hardware structure
 * @lut: lut table for which rule has to be added
 * @f_entry: structure containing MAC forwarding information
 *
 * Adds or updates the rule lists for a given recipe
 */
static int
nse_add_rule_internal(struct nse_hw *hw, struct nse_lut_info *lut,
		      struct nse_fltr_list_entry *f_entry)
{
	struct nse_fltr_info *new_fltr, *cur_fltr;
	struct nse_fltr_mgmt_list_entry *m_entry;
	struct nse_lock *rule_lock;
	int status = NSE_SUCCESS;

	if (!nse_is_vsi_valid(hw, f_entry->fltr_info.vsi_handle))
		return NSE_ERR_PARAM;

	if (f_entry->fltr_info.fltr_act == NSE_FWD_TO_VSI)
		f_entry->fltr_info.fwd_id.hw_vsi_id =
			nse_get_hw_vsi_num(hw, f_entry->fltr_info.vsi_handle);

	rule_lock = &lut->filt_rule_lock;

	nse_acquire_lock(rule_lock);
	new_fltr = &f_entry->fltr_info;
	m_entry = nse_find_rule_entry(&lut->filt_rules, new_fltr);
	if (!m_entry) {
		status = nse_create_pkt_fwd_rule(hw, lut, f_entry);
		goto unlock;
	}

	cur_fltr = &m_entry->fltr_info;
	status = nse_add_update_vsi_list(hw, m_entry, cur_fltr, new_fltr);

unlock:
	nse_release_lock(rule_lock);
	return status;
}

/**
 * nse_add_mac_rule - Add a MAC address based filter rule
 * @hw: pointer to the hardware structure
 * @m_list: list of MAC addresses and forwarding information
 */
int nse_add_mac_rule(struct nse_hw *hw, struct list_head *m_list)
{
	struct nse_lut_info *lut = &hw->switch_info->lut_list[NSE_SW_LKUP_MAC];
	struct nse_fltr_list_entry *m_list_itr;

	list_for_each_entry(m_list_itr, m_list, list_entry) {
		u8 *addr = &m_list_itr->fltr_info.l_data.mac.mac_addr[0];

		if (m_list_itr->fltr_info.lkup_type != NSE_SW_LKUP_MAC ||
		    is_zero_ether_addr(addr))
			return NSE_ERR_PARAM;

		/*add the rule one by one */
		m_list_itr->status = nse_add_rule_internal(hw, lut, m_list_itr);
		if (m_list_itr->status)
			return m_list_itr->status;
	}

	return NSE_SUCCESS;
}

/**
 * nse_add_eth_mac_rule - Add ethertype and MAC based filter rule
 * @hw: pointer to the hardware structure
 * @em_list: list of ether type MAC filter, MAC is optional
 */
int nse_add_eth_mac_rule(struct nse_hw *hw, struct list_head *em_list)
{
	struct nse_fltr_list_entry *em_list_itr;

	list_for_each_entry(em_list_itr, em_list, list_entry) {
		enum nse_sw_lkup_type l_type;
		struct nse_lut_info *lut;

		l_type = em_list_itr->fltr_info.lkup_type;
		lut = &hw->switch_info->lut_list[l_type];

		if (l_type != NSE_SW_LKUP_ETHERTYPE_MAC &&
		    l_type != NSE_SW_LKUP_ETHERTYPE)
			return NSE_ERR_PARAM;

		em_list_itr->status = nse_add_rule_internal(hw, lut,
							    em_list_itr);
		if (em_list_itr->status)
			return em_list_itr->status;
	}
	return NSE_SUCCESS;
}

/**
 * nse_add_vlan_rule - Add VLAN based filter rule
 * @hw: pointer to the hardware structure
 * @v_list: list of VLAN entries and forwarding information
 */
int
nse_add_vlan_rule(struct nse_hw *hw, struct list_head *v_list)
{
	struct nse_fltr_list_entry *v_list_itr;
	struct nse_lut_info *lut;

	if (!v_list || !hw)
		return NSE_ERR_PARAM;

	lut = &hw->switch_info->lut_list[NSE_SW_LKUP_VLAN];
	list_for_each_entry(v_list_itr, v_list, list_entry) {
		if (v_list_itr->fltr_info.lkup_type != NSE_SW_LKUP_VLAN)
			return NSE_ERR_PARAM;

		v_list_itr->status = nse_add_rule_internal(hw, lut,
							   v_list_itr);
		if (v_list_itr->status)
			return v_list_itr->status;
	}

	return NSE_SUCCESS;
}

/**
 * nse_add_mac_vlan_rule - Add MAC and VLAN pair based filter rule
 * @hw: pointer to the hardware structure
 * @mv_list: list of MAC and VLAN filters
 */
int
nse_add_mac_vlan_rule(struct nse_hw *hw, struct list_head *mv_list)
{
	struct nse_fltr_list_entry *mv_list_itr;
	struct nse_lut_info *lut;

	if (!mv_list || !hw)
		return NSE_ERR_PARAM;

	lut = &hw->switch_info->lut_list[NSE_SW_LKUP_MAC_VLAN];
	list_for_each_entry(mv_list_itr, mv_list, list_entry) {
		if (mv_list_itr->fltr_info.lkup_type != NSE_SW_LKUP_MAC_VLAN)
			return NSE_ERR_PARAM;

		mv_list_itr->status = nse_add_rule_internal(hw, lut,
							    mv_list_itr);
		if (mv_list_itr->status)
			return mv_list_itr->status;
	}

	return NSE_SUCCESS;
}

/**
 * nse_rem_update_vsi_list
 * @hw: pointer to the hardware structure
 * @vsi_handle: VSI handle of the VSI to remove
 * @fm_entry: filter management entry for which the VSI list management needs to
 *            be done
 */
static int
nse_rem_update_vsi_list(struct nse_hw *hw, u16 vsi_handle,
			struct nse_fltr_mgmt_list_entry *fm_entry)
{
	struct nse_vsi_list_map_info *vsi_list_info = fm_entry->vsi_list_info;
	struct nse_fltr_info tmp_fltr_info = fm_entry->fltr_info;
	u16 vsi_handle_arr[2], num_vsi = 1;
	u16 vsi_list_id, rem_vsi_handle;
	enum nse_sw_lkup_type lkup_type;
	int status, ret;

	if (fm_entry->fltr_info.fltr_act != NSE_FWD_TO_VSI_LIST ||
	    fm_entry->vsi_count == 0)
		return NSE_ERR_PARAM;

	/* A rule with the VSI being removed does not exist */
	if (!nse_is_bit_set(vsi_handle, vsi_list_info->vsi_map))
		return NSE_ERR_DOES_NOT_EXIST;

	lkup_type = fm_entry->fltr_info.lkup_type;
	vsi_list_id = fm_entry->fltr_info.fwd_id.vsi_list_id;

	if (fm_entry->vsi_count > 2) {
		status = nse_operate_vsi_list_rule(hw, &vsi_handle, 1,
						   vsi_list_id, true,
						   NSE_AQ_OPC_UPDATE_VSI_LIST,
						   lkup_type);
		if (status)
			return status;

		fm_entry->vsi_count--;
		nse_clear_bit(vsi_handle, vsi_list_info->vsi_map);
		return NSE_SUCCESS;
	}

	vsi_handle_arr[0] = vsi_handle;
	rem_vsi_handle = vsi_handle;
	if (fm_entry->vsi_count == 2) {
		nse_for_each_set_bit(rem_vsi_handle, vsi_list_info->vsi_map, NSE_MAX_VSI) {
			if (rem_vsi_handle != vsi_handle)
				break;
		}
		vsi_handle_arr[num_vsi++] = rem_vsi_handle;
	}
	if (!nse_is_vsi_valid(hw, rem_vsi_handle))
		return NSE_ERR_CFG;

	/* Keep the remaining VSI reachable before emptying the list. */
	tmp_fltr_info.fltr_act = NSE_FWD_TO_VSI;
	tmp_fltr_info.fwd_id.hw_vsi_id = nse_get_hw_vsi_num(hw, rem_vsi_handle);
	tmp_fltr_info.vsi_handle = rem_vsi_handle;
	status = nse_update_pkt_fwd_rule(hw, &tmp_fltr_info);
	if (status)
		return status;

	status = nse_operate_vsi_list_rule(hw, vsi_handle_arr, num_vsi,
					   vsi_list_id, true,
					   NSE_AQ_OPC_UPDATE_VSI_LIST,
					   lkup_type);
	if (status)
		goto restore_rule;

	status = nse_release_vsi_list(hw, vsi_list_id, lkup_type);
	if (status) {
		ret = nse_operate_vsi_list_rule(hw, vsi_handle_arr, num_vsi,
						vsi_list_id, false,
						NSE_AQ_OPC_UPDATE_VSI_LIST,
						lkup_type);
		if (ret) {
			nse_err_s(hw, ret, "Failed to restore VSI list %u",
				  vsi_list_id);
			return status;
		}
		goto restore_rule;
	}

	fm_entry->fltr_info = tmp_fltr_info;
	fm_entry->vsi_count = 1;
	nse_acquire_lock(&hw->switch_info->vsi_list_lock);
	list_del(&vsi_list_info->list_entry);
	nse_release_lock(&hw->switch_info->vsi_list_lock);
	rte_free(vsi_list_info);
	fm_entry->vsi_list_info = NULL;
	return NSE_SUCCESS;

restore_rule:
	ret = nse_update_pkt_fwd_rule(hw, &fm_entry->fltr_info);
	if (ret)
		nse_err_s(hw, ret, "Failed to restore forwarding rule %u",
			  fm_entry->fltr_info.fltr_node_id);
	return status;
}

/**
 * nse_remove_rule_internal - Remove a filter rule of a given type
 * @hw: pointer to the hardware structure
 * @lut: lut info for which the rule needs to removed
 * @f_entry: rule entry containing filter information
 */
static int
nse_remove_rule_internal(struct nse_hw *hw, struct nse_lut_info *lut,
		   struct nse_fltr_list_entry *f_entry)
{
	struct nse_fltr_mgmt_list_entry *fm_entry;
	struct nse_lock *rule_lock;
	bool remove_node = false;
	int status = NSE_SUCCESS;
	u16 vsi_handle;

	if (!nse_is_vsi_valid(hw, f_entry->fltr_info.vsi_handle))
		return NSE_ERR_PARAM;

	f_entry->fltr_info.fwd_id.hw_vsi_id =
		nse_get_hw_vsi_num(hw, f_entry->fltr_info.vsi_handle);

	rule_lock = &lut->filt_rule_lock;
	nse_acquire_lock(rule_lock);
	fm_entry = nse_find_rule_entry(&lut->filt_rules, &f_entry->fltr_info);
	if (!fm_entry) {
		status = NSE_ERR_DOES_NOT_EXIST;
		goto exit;
	}

	if (fm_entry->fltr_info.fltr_act != NSE_FWD_TO_VSI_LIST) {
		if (fm_entry->fltr_info.fltr_act == NSE_FWD_TO_VSI &&
		    fm_entry->fltr_info.vsi_handle != f_entry->fltr_info.vsi_handle) {
			status = NSE_ERR_DOES_NOT_EXIST;
			goto exit;
		}
		remove_node = true;
	} else if (!fm_entry->vsi_list_info) {
		status = NSE_ERR_DOES_NOT_EXIST;
		goto exit;
	} else if (rte_atomic_load_explicit(&fm_entry->vsi_list_info->ref_cnt,
					    rte_memory_order_relaxed) > 1) {
		/*not used now*/
		rte_atomic_fetch_sub_explicit(&fm_entry->vsi_list_info->ref_cnt, 1,
					      rte_memory_order_seq_cst);
		remove_node = true;
	} else {
		/* a ref_cnt of 1 indicates the vsi_list is only used by one rule.
		 * so clear the given vsi, remove rule when vsi list is empty
		 */
		vsi_handle = f_entry->fltr_info.vsi_handle;
		status = nse_rem_update_vsi_list(hw, vsi_handle, fm_entry);
		if (status)
			goto exit;
		/* A one-member list is converted before removing its rule. */
		if (fm_entry->fltr_info.fltr_act == NSE_FWD_TO_VSI &&
		    fm_entry->fltr_info.vsi_handle == vsi_handle)
			remove_node = true;
	}

	if (remove_node) {
		/* Remove the lut node */
		struct nse_aqc_lut_node_elem *lut_node;
		struct nse_aqc_lut_nodes *buf;
		u16 buf_size;

		buf_size = nse_struct_size(buf, elem, 1);
		buf = rte_zmalloc(NULL, buf_size, 0);
		if (!buf) {
			status = NSE_ERR_NOMEM;
			goto exit;
		}

		buf->count = cpu_to_le16(1);
		lut_node = buf->elem;
		nse_fill_lut_node(hw, &fm_entry->fltr_info, lut_node,
				  NSE_AQ_OPC_REMOVE_LUT_NODE);

		status = nse_aq_lut_nodes(hw, buf, buf_size,
					  NSE_AQ_OPC_REMOVE_LUT_NODE);

		rte_free(buf);
		if (status)
			goto exit;

		/* Remove the software filter DB entry from the list */
		list_del(&fm_entry->list_entry);
		rte_free(fm_entry);
	}
exit:
	nse_release_lock(rule_lock);
	return status;
}

/**
 * nse_remove_rule_list - Remove filter rules of the allowed lookup types
 * @hw: pointer to the hardware structure
 * @list: list of filter entries to remove
 * @allowed_types: bitmap of lookup types accepted in the list
 */
int
nse_remove_rule_list(struct nse_hw *hw, struct list_head *list,
		     u32 allowed_types)
{
	struct nse_fltr_list_entry *entry;

	if (!list)
		return NSE_ERR_PARAM;

	list_for_each_entry(entry, list, list_entry) {
		enum nse_sw_lkup_type l_type = entry->fltr_info.lkup_type;
		struct nse_lut_info *lut;

		if ((u32)l_type >= NSE_SW_LKUP_LAST ||
		    !(allowed_types & RTE_BIT32(l_type)))
			return NSE_ERR_PARAM;

		lut = &hw->switch_info->lut_list[l_type];
		entry->status = nse_remove_rule_internal(hw, lut, entry);
		if (entry->status)
			return entry->status;
	}

	return NSE_SUCCESS;
}

/**
 * nse_add_entry_to_vsi_fltr_list - Add copy of fltr_list_entry to remove list
 * @hw: pointer to the hardware structure
 * @vsi_handle: VSI handle to remove filters from
 * @vsi_list_head: pointer to the list to add entry to
 * @fi: pointer to fltr_info of filter entry to copy & add
 *
 * Helper function, used when creating a list of filters to remove from
 * a specific VSI. The entry added to vsi_list_head is a COPY of the
 * original filter entry, with the exception of fltr_info.fltr_act and
 * fltr_info.fwd_id fields. These are set such that later logic can
 * extract which VSI to remove the fltr from, and pass on that information.
 */
static int
nse_add_entry_to_vsi_fltr_list(struct nse_hw *hw, u16 vsi_handle,
			       struct list_head *vsi_list_head,
			       struct nse_fltr_info *fi)
{
	struct nse_fltr_list_entry *tmp;

	/* this memory is freed up in the caller function
	 * once filters for this VSI are removed
	 */
	tmp = rte_zmalloc(NULL, sizeof(*tmp), 0);
	if (!tmp)
		return NSE_ERR_NOMEM;

	tmp->fltr_info = *fi;

	/* Overwrite these fields to indicate which VSI to remove filter from,
	 * so find and remove logic can extract the information from the
	 * list entries. Note that original entries will still have proper values.
	 */
	tmp->fltr_info.fltr_act = NSE_FWD_TO_VSI;
	tmp->fltr_info.vsi_handle = vsi_handle;
	tmp->fltr_info.fwd_id.hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);

	list_add_tail(&tmp->list_entry, vsi_list_head);

	return NSE_SUCCESS;
}

/**
 * nse_vsi_uses_fltr - Determine if given VSI uses specified filter
 * @fm_entry: filter entry to inspect
 * @vsi_handle: VSI handle to compare with filter info
 */
static bool
nse_vsi_uses_fltr(struct nse_fltr_mgmt_list_entry *fm_entry, u16 vsi_handle)
{
	return ((fm_entry->fltr_info.fltr_act == NSE_FWD_TO_VSI &&
		fm_entry->fltr_info.vsi_handle == vsi_handle) ||
		(fm_entry->fltr_info.fltr_act == NSE_FWD_TO_VSI_LIST &&
		fm_entry->vsi_list_info &&
		(nse_is_bit_set(vsi_handle, fm_entry->vsi_list_info->vsi_map))));
}

/**
 * nse_add_to_vsi_fltr_list - Add VSI filters to the list
 * @hw: pointer to the hardware structure
 * @vsi_handle: VSI handle to remove filters from
 * @lkup_list_head: pointer to the list that has certain lookup type filters
 * @vsi_list_head: pointer to the list pertaining to VSI with vsi_handle
 *
 * Locates all filters in lkup_list_head that are used by the given VSI,
 * and adds COPIES of those entries to vsi_list_head (intended to be used
 * to remove the listed filters).
 * Note that this means all entries in vsi_list_head must be explicitly
 * deallocated by the caller when done with list.
 */
static int
nse_add_to_vsi_fltr_list(struct nse_hw *hw, u16 vsi_handle,
			 struct list_head *lkup_list_head,
			 struct list_head *vsi_list_head)
{
	struct nse_fltr_mgmt_list_entry *fm_entry;
	int status = NSE_SUCCESS;

	if (!nse_is_vsi_valid(hw, vsi_handle))
		return NSE_ERR_PARAM;

	list_for_each_entry(fm_entry, lkup_list_head, list_entry) {
		if (!nse_vsi_uses_fltr(fm_entry, vsi_handle))
			continue;

		status = nse_add_entry_to_vsi_fltr_list(hw, vsi_handle,
							vsi_list_head,
							&fm_entry->fltr_info);
		if (status)
			return status;
	}
	return status;
}

/**
 * nse_remove_vsi_lkup_fltr - Remove lookup type filters for a VSI
 * @hw: pointer to the hardware structure
 * @vsi_handle: VSI handle to remove filters from
 * @lkup_type: switch rule filter lookup type
 */
static void
nse_remove_vsi_lkup_fltr(struct nse_hw *hw, u16 vsi_handle,
			 enum nse_sw_lkup_type lkup_type)
{
	struct nse_lut_info *lut = &hw->switch_info->lut_list[lkup_type];
	struct nse_fltr_list_entry *f_entry;
	struct list_head remove_list_head;
	struct nse_fltr_list_entry *tmp;
	struct list_head *rule_head;
	struct nse_lock *rule_lock;
	int status;

	init_list_head(&remove_list_head);
	rule_lock = &lut->filt_rule_lock;
	rule_head = &lut->filt_rules;
	nse_acquire_lock(rule_lock);
	/* copy filter enties of this vsi from software DB to tmp list head
	 * [Note] struct in rule_head is nse_fltr_mgmt_list_entry,
	 *        but struct in remove_list_head is nse_fltr_list_entry
	 */
	status = nse_add_to_vsi_fltr_list(hw, vsi_handle, rule_head,
					  &remove_list_head);
	nse_release_lock(rule_lock);
	if (status)
		goto free_fltr_list;

	/*remove the list entries including firmware and software DBs*/
	switch (lkup_type) {
	case NSE_SW_LKUP_MAC:
	case NSE_SW_LKUP_VLAN:
	case NSE_SW_LKUP_MAC_VLAN:
	case NSE_SW_LKUP_ETHERTYPE:
	case NSE_SW_LKUP_ETHERTYPE_MAC:
	case NSE_SW_LKUP_PROMISC:
	case NSE_SW_LKUP_PROMISC_VLAN:
		nse_remove_rule_list(hw, &remove_list_head, RTE_BIT32(lkup_type));
		break;
	case NSE_SW_LKUP_BMC_MAC:
		nse_debug(hw, NSE_DBG_SW, "BMC MAC should be removed by fw event");
		break;
	case NSE_SW_LKUP_ROCE_MAC:
	case NSE_SW_LKUP_LAST:
		nse_debug(hw, NSE_DBG_SW, "Unsupported lookup type");
		break;
	}

free_fltr_list:
	list_for_each_entry_safe(f_entry, tmp, &remove_list_head, list_entry) {
		list_del(&f_entry->list_entry);
		rte_free(f_entry);
	}
}

/**
 * nse_remove_vsi_fltr_rule - Remove all filters for a VSI
 * @hw: pointer to the hardware structure
 * @vsi_handle: VSI handle to remove filters from
 */
void
nse_remove_vsi_fltr_rule(struct nse_hw *hw, u16 vsi_handle)
{
	nse_remove_vsi_lkup_fltr(hw, vsi_handle, NSE_SW_LKUP_MAC);
	nse_remove_vsi_lkup_fltr(hw, vsi_handle, NSE_SW_LKUP_MAC_VLAN);
	nse_remove_vsi_lkup_fltr(hw, vsi_handle, NSE_SW_LKUP_VLAN);
	nse_remove_vsi_lkup_fltr(hw, vsi_handle, NSE_SW_LKUP_ETHERTYPE);
	nse_remove_vsi_lkup_fltr(hw, vsi_handle,
				 NSE_SW_LKUP_ETHERTYPE_MAC);
	nse_remove_vsi_lkup_fltr(hw, vsi_handle, NSE_SW_LKUP_PROMISC);
	nse_remove_vsi_lkup_fltr(hw, vsi_handle,
				 NSE_SW_LKUP_PROMISC_VLAN);
}

/**
 * nse_replay_vsi_fltr - Replay filters for requested VSI
 * @hw: pointer to the hardware structure
 * @sw: pointer to switch info struct for which function replays filters
 * @vsi_handle: driver VSI handle
 * @lut_id: lut ID for which rules need to be replayed
 * @list_head: list for which filters need to be replayed
 */
static int
nse_replay_vsi_fltr(struct nse_hw *hw, struct nse_switch_info *sw,
		    u16 vsi_handle, u16 lut_id, struct list_head *list_head)
{
	struct nse_fltr_mgmt_list_entry *itr;
	struct nse_lut_info *lut;
	int status = 0;

	if (list_empty(list_head))
		return status;

	lut = &sw->lut_list[lut_id];

	list_for_each_entry(itr, list_head, list_entry) {
		struct nse_fltr_list_entry f_entry;

		f_entry.fltr_info = itr->fltr_info;
		if (itr->vsi_count < 2 &&
		    itr->fltr_info.vsi_handle == vsi_handle) {
			status = nse_add_rule_internal(hw, lut, &f_entry);
			if (status)
				goto end;

			continue;
		}

		if (!itr->vsi_list_info ||
		    !nse_is_bit_set(vsi_handle, itr->vsi_list_info->vsi_map))
			continue;

		/* Clearing it so that the logic can add it back */
		nse_clear_bit(vsi_handle, itr->vsi_list_info->vsi_map);
		f_entry.fltr_info.vsi_handle = vsi_handle;
		f_entry.fltr_info.fltr_act = NSE_FWD_TO_VSI;
		status = nse_add_rule_internal(hw, lut, &f_entry);
		if (status)
			goto end;
	}
end:
	return status;
}

/**
 * nse_replay_vsi_all_fltr_flex - replay all filters stored in bookkeeping lists
 * @hw: pointer to the hardware structure
 * @vsi_handle: driver VSI handle
 */
int
nse_replay_vsi_all_fltr_flex(struct nse_hw *hw, u16 vsi_handle)
{
	struct nse_switch_info *sw = hw->switch_info;
	int status;
	u16 i;

	for (i = 0; i < NSE_SW_LKUP_LAST; i++) {
		struct list_head *head;

		if (i == NSE_SW_LKUP_BMC_MAC)
			continue;

		head = &sw->lut_list[i].filt_replay_rules;
		status = nse_replay_vsi_fltr(hw, sw, vsi_handle, i, head);
		if (status)
			return status;
	}

	return NSE_SUCCESS;
}

static void
nse_rem_sw_replay_rule_info(struct nse_switch_info *sw)
{
	struct nse_fltr_mgmt_list_entry *entry, *tmp;
	u8 i;

	if (!sw)
		return;

	for (i = 0; i < NSE_SW_LKUP_LAST; i++) {
		struct list_head *head = &sw->lut_list[i].filt_replay_rules;

		list_for_each_entry_safe(entry, tmp, head, list_entry) {
			list_del(&entry->list_entry);
			rte_free(entry);
		}
	}
}

/**
 * nse_drain_sw_replay_list_flex - deletes filter replay rules
 * @hw: pointer to the hardware structure
 */
void
nse_drain_sw_replay_list_flex(struct nse_hw *hw)
{
	nse_rem_sw_replay_rule_info(hw->switch_info);
}

static void
nse_list_replace_init(struct list_head *old, struct list_head *new)
{
	if (list_empty(old)) {
		init_list_head(new);
		return;
	}

	new->next = old->next;
	new->next->prev = new;
	new->prev = old->prev;
	new->prev->next = new;
	init_list_head(old);
}

/**
 * nse_replace_sw_replay_list_flex - move operational rules to replay list
 * @hw: pointer to the hardware structure
 */
void
nse_replace_sw_replay_list_flex(struct nse_hw *hw)
{
	struct nse_switch_info *sw = hw->switch_info;
	u8 i;

	for (i = 0; i < NSE_SW_LKUP_LAST; i++)
		nse_list_replace_init(&sw->lut_list[i].filt_rules,
				      &sw->lut_list[i].filt_replay_rules);
}

/**
 * nse_determine_promisc_mask - determine promiscuous mask from filter info
 * @fi: filter info to parse
 */
static u8
nse_determine_promisc_mask(struct nse_fltr_info *fi)
{
	u16 mactype = fi->l_data.promisc.mactype;
	u16 vid = fi->l_data.promisc.vlan_id;
	bool is_tx_fltr = false;
	u8 promisc_mask = 0;

	/* replace dir with flag */
	if (fi->dir == NSE_FILTER_DIR_TX)
		is_tx_fltr = true;

	if (mactype == NSE_PROMISC_MACTYPE_BCAST)
		promisc_mask |= is_tx_fltr ?
			NSE_PROMISC_BCAST_TX : NSE_PROMISC_BCAST_RX;
	else if (mactype == NSE_PROMISC_MACTYPE_MCAST)
		promisc_mask |= is_tx_fltr ?
			NSE_PROMISC_MCAST_TX : NSE_PROMISC_MCAST_RX;
	else if (mactype == NSE_PROMISC_MACTYPE_UCAST)
		promisc_mask |= is_tx_fltr ?
			NSE_PROMISC_UCAST_TX : NSE_PROMISC_UCAST_RX;
	if (vid)
		promisc_mask |= is_tx_fltr ?
			NSE_PROMISC_VLAN_TX : NSE_PROMISC_VLAN_RX;

	return promisc_mask;
}

/**
 * _nse_clear_vsi_promisc - clear specified promiscuous mode(s)
 * @hw: pointer to the hardware structure
 * @vsi_handle: VSI handle to clear mode
 * @promisc_mask: mask of promiscuous config bits to clear
 * @vid: VLAN ID to clear VLAN promiscuous
 */
int
nse_clear_vsi_promisc(struct nse_hw *hw, u16 vsi_handle, u8 promisc_mask,
		      u16 vid)
{
	struct nse_switch_info *sw = hw->switch_info;
	struct nse_fltr_list_entry *fm_entry, *tmp;
	struct nse_fltr_mgmt_list_entry *itr;
	struct list_head remove_list_head;
	struct list_head *rule_head;
	struct nse_lock *rule_lock;
	int status = NSE_SUCCESS;
	u8 lut_id;

	if (!nse_is_vsi_valid(hw, vsi_handle))
		return NSE_ERR_PARAM;

	if (promisc_mask & (NSE_PROMISC_VLAN_RX | NSE_PROMISC_VLAN_TX))
		lut_id = NSE_SW_LKUP_PROMISC_VLAN;
	else
		lut_id = NSE_SW_LKUP_PROMISC;

	rule_head = &sw->lut_list[lut_id].filt_rules;
	rule_lock = &sw->lut_list[lut_id].filt_rule_lock;

	init_list_head(&remove_list_head);

	nse_acquire_lock(rule_lock);
	list_for_each_entry(itr, rule_head, list_entry) {
		struct nse_fltr_info *fltr_info;
		u8 fltr_promisc_mask = 0;

		if (!nse_vsi_uses_fltr(itr, vsi_handle))
			continue;
		fltr_info = &itr->fltr_info;

		if (lut_id == NSE_SW_LKUP_PROMISC_VLAN &&
		    vid != fltr_info->l_data.promisc.vlan_id)
			continue;

		fltr_promisc_mask |= nse_determine_promisc_mask(fltr_info);

		/* Skip if filter is not completely specified by given mask */
		if (fltr_promisc_mask & ~promisc_mask)
			continue;

		status = nse_add_entry_to_vsi_fltr_list(hw, vsi_handle,
							&remove_list_head,
							fltr_info);
		if (status) {
			nse_release_lock(rule_lock);
			goto free_fltr_list;
		}
	}
	nse_release_lock(rule_lock);

	status = nse_remove_rule_list(hw, &remove_list_head, RTE_BIT32(lut_id));

free_fltr_list:
	list_for_each_entry_safe(fm_entry, tmp, &remove_list_head, list_entry) {
		list_del(&fm_entry->list_entry);
		rte_free(fm_entry);
	}

	return status;
}

/**
 * nse_set_vsi_promisc - set given VSI to given promiscuous mode(s)
 * @hw: pointer to the hardware structure
 * @vsi_handle: VSI handle to configure
 * @promisc_mask: mask of promiscuous config bits
 * @vid: VLAN ID to set VLAN promiscuous
 */
int
nse_set_vsi_promisc(struct nse_hw *hw, u16 vsi_handle, u8 promisc_mask,
		    u16 vid)
{
	enum { UCAST_FLTR = 1, MCAST_FLTR, BCAST_FLTR };
	struct nse_fltr_list_entry f_list_entry = { 0 };
	struct nse_switch_info *sw = hw->switch_info;
	struct nse_fltr_info new_fltr = { 0 };
	struct nse_vsi_ctx *vsi_ctx;
	int status = NSE_SUCCESS;
	bool is_tx_fltr;
	u16 hw_vsi_id;
	int pkt_type;
	u8 lut_id;

	if (!nse_is_vsi_valid(hw, vsi_handle))
		return NSE_ERR_PARAM;
	hw_vsi_id = nse_get_hw_vsi_num(hw, vsi_handle);
	vsi_ctx = nse_get_vsi_ctx(hw, vsi_handle);
	if (!vsi_ctx)
		return NSE_ERR_PARAM;

	if (promisc_mask & (NSE_PROMISC_VLAN_RX | NSE_PROMISC_VLAN_TX)) {
		new_fltr.lkup_type = NSE_SW_LKUP_PROMISC_VLAN;
		new_fltr.l_data.promisc.vlan_id = vid;
		lut_id = NSE_SW_LKUP_PROMISC_VLAN;
	} else {
		new_fltr.lkup_type = NSE_SW_LKUP_PROMISC;
		lut_id = NSE_SW_LKUP_PROMISC;
	}

	while (promisc_mask) {
		struct nse_lut_info *lut_list;

		pkt_type = 0;
		is_tx_fltr = false;

		if (promisc_mask & NSE_PROMISC_UCAST_RX) {
			promisc_mask &= ~NSE_PROMISC_UCAST_RX;
			pkt_type = UCAST_FLTR;
		} else if (promisc_mask & NSE_PROMISC_UCAST_TX) {
			promisc_mask &= ~NSE_PROMISC_UCAST_TX;
			pkt_type = UCAST_FLTR;
			is_tx_fltr = true;
		} else if (promisc_mask & NSE_PROMISC_MCAST_RX) {
			promisc_mask &= ~NSE_PROMISC_MCAST_RX;
			pkt_type = MCAST_FLTR;
		} else if (promisc_mask & NSE_PROMISC_MCAST_TX) {
			promisc_mask &= ~NSE_PROMISC_MCAST_TX;
			pkt_type = MCAST_FLTR;
			is_tx_fltr = true;
		} else if (promisc_mask & NSE_PROMISC_BCAST_RX) {
			promisc_mask &= ~NSE_PROMISC_BCAST_RX;
			pkt_type = BCAST_FLTR;
		} else if (promisc_mask & NSE_PROMISC_BCAST_TX) {
			promisc_mask &= ~NSE_PROMISC_BCAST_TX;
			pkt_type = BCAST_FLTR;
			is_tx_fltr = true;
		}

		if (promisc_mask & NSE_PROMISC_VLAN_RX) {
			promisc_mask &= ~NSE_PROMISC_VLAN_RX;
		} else if (promisc_mask & NSE_PROMISC_VLAN_TX) {
			promisc_mask &= ~NSE_PROMISC_VLAN_TX;
			is_tx_fltr = true;
		}

		if (pkt_type == BCAST_FLTR)
			new_fltr.l_data.promisc.mactype = NSE_PROMISC_MACTYPE_BCAST;
		else if (pkt_type == MCAST_FLTR)
			new_fltr.l_data.promisc.mactype = NSE_PROMISC_MACTYPE_MCAST;
		else
			new_fltr.l_data.promisc.mactype = NSE_PROMISC_MACTYPE_UCAST;

		if (is_tx_fltr)
			new_fltr.dir = NSE_FILTER_DIR_TX;
		else
			new_fltr.dir = NSE_FILTER_DIR_RX;

		new_fltr.sw_id = NSE_AQ_VSI_SW_FLAG_TPP_SW_ID_G
					(le32_to_cpu(vsi_ctx->info.tpp_per_vsi_ctxt));
		new_fltr.fltr_act = NSE_FWD_TO_VSI;
		new_fltr.vsi_handle = vsi_handle;
		new_fltr.fwd_id.hw_vsi_id = hw_vsi_id;

		f_list_entry.fltr_info = new_fltr;
		lut_list = &sw->lut_list[lut_id];

		status = nse_add_rule_internal(hw, lut_list, &f_list_entry);
		if (status)
			return status;
	}

	return status;
}
