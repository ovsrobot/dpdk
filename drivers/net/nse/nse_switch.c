/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_type.h"
#include "nse_logs.h"
#include "nse_switch.h"
#include "nse_common.h"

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
