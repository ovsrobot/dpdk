/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>

#include "nse_type.h"
#include "nse_osdep.h"
#include "nse_common.h"
#include "nse_logs.h"
#include "nse_lib.h"
#include "nse_switch.h"
#include "nse_fltr.h"
#include "nse_vsi_vlan.h"
#include "nse_status.h"

static void
print_invalid_tpid(struct nse_vsi *vsi, u16 tpid)
{
	struct nse_hw *hw = vsi->hw;

	nse_err(hw, "%s vsi_abs_id=%d specified invalid VLAN tpid 0x%04x",
		nse_vsi_type_str(vsi->type), vsi->vsi_abs_num, tpid);
}

bool
nse_validate_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	if (vlan->tpid != vsi->pf->stag_ethertype &&
	    (vlan->tpid || vlan->vid)) {
		print_invalid_tpid(vsi, vlan->tpid);
		return false;
	}

	return true;
}

int
nse_vsi_add_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_hw *hw = vsi->hw;
	int err = 0;
	int status;

	if (!nse_validate_vlan(vsi, vlan))
		return -EINVAL;

	status = nse_fltr_add_vlan(vsi, vlan);
	if (status && status != NSE_ERR_ALREADY_EXISTS) {
		err = -EIO;
		nse_err(hw, "Failure Adding VLAN %d on VSI(abs_num=%d), status %s",
			vlan->vid, vsi->vsi_abs_num, nse_stat_str(status));
	} else {
		vsi->num_vlan++;
	}

	return err;
}

int
nse_vsi_del_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_hw *hw = vsi->hw;
	int err = 0;
	int status;

	if (!nse_validate_vlan(vsi, vlan))
		return -EINVAL;

	status = nse_fltr_remove_vlan(vsi, vlan);
	if (!status) {
		vsi->num_vlan--;
	} else if (status != NSE_ERR_DOES_NOT_EXIST &&
		   status != NSE_ERR_HIGH_RST_ON) {
		nse_err(hw, "Error removing VLAN %d on VSI(abs_num=%d) error: %s",
			vlan->vid, vsi->vsi_abs_num, nse_stat_str(status));
		err = -EIO;
	}

	return err;
}

static int
nse_vsi_manage_vlan_insertion(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_vsi_ctx ctxt;
	int status;

	memset(&ctxt, 0, sizeof(ctxt));

	ctxt.vsi_abs_num = vsi->vsi_abs_num;

	memcpy(&ctxt.info, &vsi->info, sizeof(ctxt.info));

	ctxt.info.ctag_port_based = 0;
	ctxt.info.ctag_port_based_tci = 0;
	ctxt.info.ctag_host_insertion_mode =
		cpu_to_le16(NSE_AQ_VSI_CTAG_HOST_INSERTION_MODE_ACCEPT_ALL);

	ctxt.info.valid_sections =
		cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_CTAG_VALID);

	status = nse_update_vsi(hw, vsi->idx, &ctxt);
	if (status) {
		nse_err_s(hw, status,
			  "update VSI for VLAN insert failed");
		return -EIO;
	}

	/* save temp ctxt.info changed content, into vsi->info */
	vsi->info.ctag_port_based = ctxt.info.ctag_port_based;
	vsi->info.ctag_port_based_tci = ctxt.info.ctag_port_based_tci;
	vsi->info.ctag_host_insertion_mode = ctxt.info.ctag_host_insertion_mode;

	return 0;
}

static int
nse_vsi_manage_vlan_stripping(struct nse_vsi *vsi, bool ena)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_vsi_ctx ctxt;
	int status;

	/* do not allow modifying VLAN stripping when a port VLAN is configured
	 * on this VSI
	 */
	if (vsi->info.ctag_port_based)
		return 0;

	memset(&ctxt, 0, sizeof(ctxt));
	ctxt.vsi_abs_num = vsi->vsi_abs_num;
	memcpy(&ctxt.info, &vsi->info, sizeof(ctxt.info));

	/* Here we are configuring what the VSI should do with the VLAN tag in
	 * the Rx packet. We can either leave the tag in the packet or put it in
	 * the Rx descriptor.
	 */
	if (ena)
		/* Strip VLAN tag from Rx packet and put it in the desc */
		ctxt.info.ctag_host_expose_mode =
			cpu_to_le16(NSE_AQ_VSI_CTAG_HOST_EXPOSE_MODE_SHOW_ALL_IN_DESC);
	else
		/* Disable stripping. Leave tag in packet */
		ctxt.info.ctag_host_expose_mode =
			cpu_to_le16(NSE_AQ_VSI_CTAG_HOST_EXPOSE_MODE_DO_NOTHING);

	/* Allow all packets untagged/tagged */
	ctxt.info.ctag_host_insertion_mode =
		cpu_to_le16(NSE_AQ_VSI_CTAG_HOST_INSERTION_MODE_ACCEPT_ALL);

	ctxt.info.valid_sections =
		cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_CTAG_VALID);

	status = nse_update_vsi(hw, vsi->idx, &ctxt);
	if (status) {
		nse_err_s(hw, status,
			  "update VSI for VLAN strip failed, ena = %d", ena);
		return -EIO;
	}

	/* save temp ctxt->info changed content, into vsi->info */
	vsi->info.ctag_host_expose_mode = ctxt.info.ctag_host_expose_mode;
	vsi->info.ctag_host_insertion_mode = ctxt.info.ctag_host_insertion_mode;

	return 0;
}

int
nse_vsi_ena_inner_stripping(struct nse_vsi *vsi, u16 tpid)
{
	if (tpid != ETH_P_8021Q) {
		print_invalid_tpid(vsi, tpid);
		return -EINVAL;
	}

	return nse_vsi_manage_vlan_stripping(vsi, true);
}

int
nse_vsi_dis_inner_stripping(struct nse_vsi *vsi)
{
	return nse_vsi_manage_vlan_stripping(vsi, false);
}

int
nse_vsi_ena_inner_insertion(struct nse_vsi *vsi, u16 tpid)
{
	if (tpid != ETH_P_8021Q) {
		print_invalid_tpid(vsi, tpid);
		return -EINVAL;
	}

	return nse_vsi_manage_vlan_insertion(vsi);
}

int
nse_vsi_dis_inner_insertion(struct nse_vsi *vsi)
{
	return nse_vsi_manage_vlan_insertion(vsi);
}

static int
nse_cfg_vlan_pruning_flex(struct nse_vsi *vsi, bool enable)
{
	if (!vsi)
		return -EINVAL;

	if (enable)
		return nse_vsi_update_switch(vsi,
					     nse_vsi_ctx_set_vlan_rx_filter);
	else
		return nse_vsi_update_switch(vsi,
					     nse_vsi_ctx_clear_vlan_rx_filter);
}

static int
nse_cfg_vlan_pruning_legacy(struct nse_vsi *vsi, bool enable)
{
	if (!vsi)
		return -EINVAL;

	/* When enabling Rx VLAN filter, clear VACCEPT so that unmatched
	 * VLAN packets are not received.
	 */
	if (enable)
		return nse_vsi_update_switch(vsi,
					     nse_vsi_l2_ctrl_clear_rx_vaccept);
	else
		return nse_vsi_update_switch(vsi,
					     nse_vsi_l2_ctrl_set_rx_vaccept);
}

int
nse_vsi_ena_rx_vlan_filtering(struct nse_vsi *vsi)
{
	struct nse_hw *hw;
	int err = 0;

	if (!vsi)
		return -EINVAL;

	hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		err = nse_cfg_vlan_pruning_flex(vsi, true);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		err = nse_cfg_vlan_pruning_legacy(vsi, true);

	return err;
}

int
nse_vsi_dis_rx_vlan_filtering(struct nse_vsi *vsi)
{
	struct nse_hw *hw;
	int err = 0;

	if (!vsi)
		return -EINVAL;

	hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		err = nse_cfg_vlan_pruning_flex(vsi, false);
	else if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_LEGACY))
		err = nse_cfg_vlan_pruning_legacy(vsi, false);

	return err;
}

static int
nse_cfg_vlan_antispoof_flex(struct nse_vsi *vsi, bool enable)
{
	if (!vsi)
		return -EINVAL;

	if (enable)
		return nse_vsi_update_switch(vsi,
					     nse_vsi_ctx_set_vlan_antispoof);
	else
		return nse_vsi_update_switch(vsi,
					     nse_vsi_ctx_clear_vlan_antispoof);
}

int
nse_vsi_ena_tx_vlan_filtering(struct nse_vsi *vsi)
{
	struct nse_hw *hw;
	int err = 0;

	if (!vsi)
		return -EINVAL;

	hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		err = nse_cfg_vlan_antispoof_flex(vsi, true);

	return err;
}

int
nse_vsi_dis_tx_vlan_filtering(struct nse_vsi *vsi)
{
	struct nse_hw *hw;
	int err = 0;

	if (!vsi)
		return -EINVAL;

	hw = vsi->hw;

	if (nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_SWITCH_FLEX))
		err = nse_cfg_vlan_antispoof_flex(vsi, false);

	return err;
}

int
nse_vsi_ena_outer_stripping(struct nse_vsi *vsi, u16 tpid)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_vsi_ctx ctxt;
	int err = 0;
	int status;

	/* do not allow modifying VLAN stripping when a port VLAN is configured
	 * on this VSI
	 */
	if (vsi->info.stag_port_based)
		return 0;

	if (tpid != vsi->pf->stag_ethertype)
		return -EINVAL;

	memset(&ctxt, 0, sizeof(ctxt));

	ctxt.vsi_abs_num = vsi->vsi_abs_num;

	memcpy(&ctxt.info, &vsi->info, sizeof(ctxt.info));

	ctxt.info.valid_sections =
		cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_STAG_VALID);

	ctxt.info.stag_host_expose_mode =
		cpu_to_le16(NSE_AQ_VSI_STAG_HOST_EXPOSE_MODE_SHOW_ALL_IN_DESC);

	status = nse_update_vsi(hw, vsi->idx, &ctxt);
	if (status) {
		nse_err_s(hw, status,
			  "Update VSI failed to enable outer VLAN stripping");
		err = -EIO;
	} else {
		vsi->info.stag_host_expose_mode = ctxt.info.stag_host_expose_mode;
	}

	return err;
}

int
nse_vsi_dis_outer_stripping(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_vsi_ctx ctxt;
	int err = 0;
	int status;

	if (vsi->info.stag_port_based)
		return 0;

	memset(&ctxt, 0, sizeof(ctxt));

	ctxt.vsi_abs_num = vsi->vsi_abs_num;

	memcpy(&ctxt.info, &vsi->info, sizeof(ctxt.info));

	ctxt.info.valid_sections =
		cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_STAG_VALID);

	ctxt.info.stag_host_expose_mode =
		cpu_to_le16(NSE_AQ_VSI_STAG_HOST_EXPOSE_MODE_DO_NOTHING);

	status = nse_update_vsi(hw, vsi->idx, &ctxt);
	if (status) {
		nse_err_s(hw, status,
			  "Update VSI failed to disable outer VLAN stripping");
		err = -EIO;
	} else {
		vsi->info.stag_host_expose_mode = ctxt.info.stag_host_expose_mode;
	}

	return err;
}

int
nse_vsi_ena_outer_insertion(struct nse_vsi *vsi, u16 tpid)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_vsi_ctx ctxt;
	int err = 0;
	int status;

	if (vsi->info.stag_port_based)
		return 0;

	if (tpid != vsi->pf->stag_ethertype)
		return -EINVAL;

	memset(&ctxt, 0, sizeof(ctxt));

	ctxt.vsi_abs_num = vsi->vsi_abs_num;

	memcpy(&ctxt.info, &vsi->info, sizeof(ctxt.info));

	ctxt.info.valid_sections =
		cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_STAG_VALID);

	ctxt.info.stag_port_based = 0;
	ctxt.info.stag_port_based_tci = 0;
	ctxt.info.stag_host_insertion_mode =
		cpu_to_le16(NSE_AQ_VSI_STAG_HOST_INSERTION_MODE_ACCEPT_ALL);

	status = nse_update_vsi(hw, vsi->idx, &ctxt);
	if (status) {
		nse_err_s(hw, status,
			  "FAIL: update_vsi() for outer VLAN insertion");
		err = -EIO;
	} else {
		/* save temp ctxt.info changed content, into vsi->info */
		vsi->info.stag_port_based = ctxt.info.stag_port_based;
		vsi->info.stag_port_based_tci = ctxt.info.stag_port_based_tci;
		vsi->info.stag_host_insertion_mode =
			ctxt.info.stag_host_insertion_mode;
	}

	return err;
}

int
nse_vsi_dis_outer_insertion(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_vsi_ctx ctxt;
	int err = 0;
	int status;

	if (vsi->info.stag_port_based)
		return 0;

	memset(&ctxt, 0, sizeof(ctxt));

	ctxt.vsi_abs_num = vsi->vsi_abs_num;

	memcpy(&ctxt.info, &vsi->info, sizeof(ctxt.info));

	ctxt.info.valid_sections =
		cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_STAG_VALID);
	ctxt.info.stag_port_based = 0;
	ctxt.info.stag_port_based_tci = 0;
	ctxt.info.stag_host_insertion_mode =
		cpu_to_le16(NSE_AQ_VSI_STAG_HOST_INSERTION_MODE_ACCEPT_ALL);

	status = nse_update_vsi(hw, vsi->idx, &ctxt);
	if (status) {
		nse_err_s(hw, status,
			  "FAIL: update_vsi() for outer VLAN insertion");
		err = -EIO;
	} else {
		/* save temp ctxt.info changed content, into vsi->info */
		vsi->info.stag_port_based = ctxt.info.stag_port_based;
		vsi->info.stag_port_based_tci = ctxt.info.stag_port_based_tci;
		vsi->info.stag_host_insertion_mode =
			ctxt.info.stag_host_insertion_mode;
	}

	return err;
}

int
__nse_vsi_set_outer_port_vlan(struct nse_vsi *vsi, u16 vlan_info, u16 tpid)
{
	struct nse_hw *hw = vsi->hw;
	struct nse_vsi_ctx ctxt;
	int err = 0;
	int status;

	if (!nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_TDM_SUPPORT_PVID)) {
		nse_err(hw, "[%s] BAD: this mac_type does not support port-based VLAN",
			__func__);
		return -ENOTSUP;
	}

	if (tpid != vsi->pf->stag_ethertype)
		return -EINVAL;

	memset(&ctxt, 0, sizeof(ctxt));

	ctxt.vsi_abs_num = vsi->vsi_abs_num;

	memcpy(&ctxt.info, &vsi->info, sizeof(ctxt.info));

	nse_vsi_ctx_set_vlan_rx_filter(&ctxt);

	ctxt.info.stag_port_based = cpu_to_le16(1);
	ctxt.info.stag_port_based_tci = cpu_to_le16(vlan_info);
	ctxt.info.stag_host_insertion_mode =
		cpu_to_le16(NSE_AQ_VSI_STAG_HOST_INSERTION_MODE_ACCEPT_UNTAGGED);
	ctxt.info.stag_host_expose_mode =
		cpu_to_le16(NSE_AQ_VSI_STAG_HOST_EXPOSE_MODE_SHOW_NONE);

	ctxt.info.valid_sections =
		cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_STAG_VALID);
	ctxt.info.valid_sections |= cpu_to_le16(NSE_AQ_VSI_PROP_SECTION_SW_VALID);

	status = nse_update_vsi(hw, vsi->idx, &ctxt);
	if (status) {
		nse_err_s(hw, status,
			  "update VSI for setting outer port based VLAN failed");
		err = -EIO;
	} else {
		/* save temp ctxt->info changed content, into vsi->info */
		vsi->info.stag_port_based = ctxt.info.stag_port_based;
		vsi->info.stag_port_based_tci = ctxt.info.stag_port_based_tci;
		vsi->info.stag_host_insertion_mode =
			ctxt.info.stag_host_insertion_mode;
		vsi->info.stag_host_expose_mode = ctxt.info.stag_host_expose_mode;
		vsi->info.rpp_per_vsi_ctxt = ctxt.info.rpp_per_vsi_ctxt;
		vsi->info.tpp_per_vsi_ctxt = ctxt.info.tpp_per_vsi_ctxt;
	}

	return err;
}

int
nse_vsi_set_outer_port_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan)
{
	struct nse_hw *hw = vsi->hw;
	u16 port_vlan_info;

	if (!nse_is_hw_static_fea_set(hw, NSE_HW_STATIC_FEA_TDM_SUPPORT_PVID)) {
		nse_err(hw, "[%s] BAD: this mac_type does not support port-based VLAN",
			__func__);
		return -ENOTSUP;
	}

	if (vlan->prio > (VLAN_PRIO_MASK >> VLAN_PRIO_SHIFT)) {
		nse_err(hw, "[%s] BAD vlan-prio=%d", __func__, vlan->prio);
		return -EINVAL;
	}

	port_vlan_info = vlan->vid | (vlan->prio << VLAN_PRIO_SHIFT);

	return __nse_vsi_set_outer_port_vlan(vsi, port_vlan_info, vlan->tpid);
}

static int
op_unsupported_vlan_arg(__rte_unused struct nse_vsi *vsi,
			__rte_unused struct nse_vlan *vlan)
{
	return -EOPNOTSUPP;
}

static int
op_unsupported_tpid_arg(__rte_unused struct nse_vsi *vsi,
			__rte_unused u16 tpid)
{
	return -EOPNOTSUPP;
}

static int
op_unsupported(__rte_unused struct nse_vsi *vsi)
{
	return -EOPNOTSUPP;
}

static const struct nse_vsi_vlan_ops ops_unsupported = {
	.add_vlan = op_unsupported_vlan_arg,
	.del_vlan = op_unsupported_vlan_arg,
	.ena_stripping = op_unsupported_tpid_arg,
	.dis_stripping = op_unsupported,
	.ena_insertion = op_unsupported_tpid_arg,
	.dis_insertion = op_unsupported,
	.ena_rx_filtering = op_unsupported,
	.dis_rx_filtering = op_unsupported,
	.ena_tx_filtering = op_unsupported,
	.dis_tx_filtering = op_unsupported,
	.set_port_vlan = op_unsupported_vlan_arg,
};

static void
nse_vsi_init_unsupported_vlan_ops(struct nse_vsi *vsi)
{
	vsi->outer_vlan_ops = ops_unsupported;
	vsi->inner_vlan_ops = ops_unsupported;
}

static void
nse_pf_vsi_init_vlan_ops(struct nse_vsi *vsi)
{
	struct nse_vsi_vlan_ops *vlan_ops;

	/* PF VSI always use outer_vlan_ops */
	vlan_ops = &vsi->outer_vlan_ops;

	vlan_ops->add_vlan = nse_vsi_add_vlan;
	vlan_ops->del_vlan = nse_vsi_del_vlan;
	vlan_ops->ena_stripping = nse_vsi_ena_outer_stripping;
	vlan_ops->dis_stripping = nse_vsi_dis_outer_stripping;
	vlan_ops->ena_insertion = nse_vsi_ena_outer_insertion;
	vlan_ops->dis_insertion = nse_vsi_dis_outer_insertion;
	vlan_ops->ena_rx_filtering = nse_vsi_ena_rx_vlan_filtering;
	vlan_ops->dis_rx_filtering = nse_vsi_dis_rx_vlan_filtering;

	/* setup inner VLAN ops */
	vlan_ops = &vsi->inner_vlan_ops;

	vlan_ops->ena_stripping = nse_vsi_ena_inner_stripping;
	vlan_ops->dis_stripping = nse_vsi_dis_inner_stripping;
	vlan_ops->ena_insertion = nse_vsi_ena_inner_insertion;
	vlan_ops->dis_insertion = nse_vsi_dis_inner_insertion;
}

void
nse_vsi_init_vlan_ops(struct nse_vsi *vsi)
{
	struct nse_hw *hw = vsi->hw;

	/* Initialize all VSI types to have unsupported VSI VLAN ops */
	nse_vsi_init_unsupported_vlan_ops(vsi);

	switch (vsi->type) {
	case NSE_VSI_PF:
	case NSE_VSI_SWITCHDEV_CTRL:
		nse_pf_vsi_init_vlan_ops(vsi);
		break;
	default:
		nse_info(hw, "%s does not support VLAN operations",
			 nse_vsi_type_str(vsi->type));
		break;
	}
}

struct nse_vsi_vlan_ops *
nse_get_compat_vsi_vlan_ops(struct nse_vsi *vsi)
{
	return &vsi->outer_vlan_ops;
}
