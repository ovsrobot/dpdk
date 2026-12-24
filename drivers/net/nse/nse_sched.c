/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_type.h"
#include "nse_logs.h"
#include "nse_sched.h"
#include "nse_common.h"
#include "nse_hw_conf_am_asic.h"
#include "nse_hw_conf_am_fpga.h"
#include "nse_hw_conf_ms.h"

static int
nse_sched_aqc_rw_ctl(struct nse_hw *hw, u32 rw_flag, u32 *sch_ctl_val)
{
	struct nse_aqc_qos_sch_rw_ctl cmd_buf;
	struct nse_aq_desc desc;
	enum nse_status ret;

	memset(&cmd_buf, 0, sizeof(cmd_buf));

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_QOS,
			      NSE_AQ_OPC_QOS_SCH_RW_CTL);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_buf.hdr, NSE_VSI_INVAL_ID);

	cmd_buf.rw_flag = cpu_to_le32(rw_flag);
	cmd_buf.sch_ctl = cpu_to_le32(*sch_ctl_val);

	ret = nse_aq_send_cmd(hw, &desc, &cmd_buf, sizeof(cmd_buf));
	if (!ret && !rw_flag)
		*sch_ctl_val = le32_to_cpu(cmd_buf.sch_ctl);

	return ret;
}

static int nse_sched_set_bypass(struct nse_hw *hw)
{
	u32 sch_ctl_val;

	if (hw->devargs.bypass_sched)
		sch_ctl_val = SCH_CTL_SCH_EN_BYPASS;
	else
		sch_ctl_val = SCH_CTL_CRL_CAL_EN |
			      SCH_CTL_PRL_CAL_EN |
			      SCH_CTL_SCH_EN_ENABLE;

	return nse_sched_aqc_rw_ctl(hw, 1, &sch_ctl_val);
}

/* Amber-ASIC, scheme (10): dflt_max_children = 8
 *
 * ROOT: whole DMA / LAN-channel.
 * AGG : sw_entry_point_layer (VSI number > 8; AGG grouping not impl yet).
 * inter-4 / inter-5 / inter-7: needed because 256 VSI-nodes / 256 PF-main-VSI TXQ
 *         exceed one layer of max_children = 8.
 */
static const struct nse_sched_layer_bp nse_sched_bp_amber_asic_10[] = {
	/* name    max_children                    role */
	{ "ROOT",  NSE_SCH_LAYER_MAX_CHILD_NUM_4,  NSE_SCHED_ROLE_NONE },
	{ "PORT",  NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_NONE },
	{ "TC",    NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_NONE },
	{ "AGG",   NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_SW_ENTRY },
	{ NULL,    NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_NONE }, /* inter-4 */
	{ NULL,    NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_NONE }, /* inter-5 */
	{ "VSI",   NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_VSI },
	{ NULL,    NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_NONE }, /* inter-7 */
	{ "QGRP",  NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_QGRP },
	{ "LEAF",  0,                              NSE_SCHED_ROLE_LEAF },
};

/* Amber-ASIC, scheme (8): dflt_max_children = 16
 * no inter-5 (256 VSI = inter-4(16) x VSI(8)), no inter-7
 */
static const struct nse_sched_layer_bp nse_sched_bp_amber_asic_8[] = {
	{ "ROOT",  NSE_SCH_LAYER_MAX_CHILD_NUM_4,  NSE_SCHED_ROLE_NONE },
	{ "PORT",  NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_NONE },
	{ "TC",    NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_NONE },
	{ "AGG",   NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_SW_ENTRY },
	{ NULL,    NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_NONE }, /* inter-4 */
	{ "VSI",   NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_VSI },
	{ "QGRP",  NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_QGRP },
	{ "LEAF",  0,                              NSE_SCHED_ROLE_LEAF },
};

/* Amber-FPGA, scheme (7): dflt_max_children = 16
 * each PF has only 16 VSI, so no inter layer beyond AGG
 */
static const struct nse_sched_layer_bp nse_sched_bp_amber_fpga_7[] = {
	{ "ROOT",  NSE_SCH_LAYER_MAX_CHILD_NUM_2,  NSE_SCHED_ROLE_NONE },
	{ "PORT",  NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_NONE },
	{ "TC",    NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_NONE },
	{ "AGG",   NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_SW_ENTRY },
	{ "VSI",   NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_VSI },
	{ "QGRP",  NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_QGRP },
	{ "LEAF",  0,                              NSE_SCHED_ROLE_LEAF },
};

/* Moonstone, scheme (6): dflt_max_children = 16
 * only 8 VSI, so no AGG / inter layer; VSI-layer is also the sw_entry_point
 */
static const struct nse_sched_layer_bp nse_sched_bp_moonstone_6[] = {
	{ "ROOT",  NSE_SCH_LAYER_MAX_CHILD_NUM_1,  NSE_SCHED_ROLE_NONE },
	{ "PORT",  NSE_SCH_LAYER_MAX_CHILD_NUM_8,  NSE_SCHED_ROLE_NONE },
	{ "TC",    NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_NONE },
	{ "VSI",   NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_VSI | NSE_SCHED_ROLE_SW_ENTRY },
	{ "QGRP",  NSE_SCH_LAYER_MAX_CHILD_NUM_16, NSE_SCHED_ROLE_QGRP },
	{ "LEAF",  0,                              NSE_SCHED_ROLE_LEAF },
};

static const struct nse_sched_layer_bp *
nse_sched_pick_layer_bp(struct nse_hw *hw, u16 *num)
{
	if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE) {
		*num = RTE_DIM(nse_sched_bp_moonstone_6);
		return nse_sched_bp_moonstone_6;
	}

	if (hw->mac_type != NSE_MAC_TYPE_AMBER) {
		nse_err(hw, "[%s]unsupported mac_type = %d",
			__func__, hw->mac_type);
		return NULL;
	}

	if (hw->hw_conf.hw_platform != NSE_HW_PLATFORM_ASIC) {
		*num = RTE_DIM(nse_sched_bp_amber_fpga_7);
		return nse_sched_bp_amber_fpga_7;
	}

	if (hw->devargs.sch_tree_scheme == NSE_SCH_TREE_SCHEME_10_LAYERS) {
		*num = RTE_DIM(nse_sched_bp_amber_asic_10);
		return nse_sched_bp_amber_asic_10;
	}

	if (hw->devargs.sch_tree_scheme != NSE_SCH_TREE_SCHEME_8_LAYERS)
		nse_info(hw, "[%s]invalid sch_tree_scheme: %d, make it to default (8)",
			 __func__, hw->devargs.sch_tree_scheme);

	*num = RTE_DIM(nse_sched_bp_amber_asic_8);
	return nse_sched_bp_amber_asic_8;
}

static int nse_sched_fill_layers_info(struct nse_hw *hw,
				      const struct nse_sched_layer_bp *bp,
				      u16 num)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	struct nse_sched_layer_info *li;
	u16 i;

	if (num > NSE_SCH_TREE_MAX_LAYERS_NUM) {
		nse_err(hw, "[%s] layer number %u > max 16", __func__, num);
		return NSE_ERR_NOT_SUP;
	}

	memset(si->layers_info, 0, sizeof(si->layers_info));

	si->layers_num = num;

	for (i = 0; i < num; i++) {
		li = &si->layers_info[i];

		li->layer_id = i;
		li->max_children = bp[i].max_children;
		li->flags = (bp[i].role & NSE_SCHED_ROLE_SW_ENTRY) ?
			    NSE_SCHED_LAYER_FLAG_SW_ENTRY_POINT : 0;

		if (bp[i].name)
			snprintf(li->layer_name, sizeof(li->layer_name),
				 "%s", bp[i].name);
		else
			snprintf(li->layer_name, sizeof(li->layer_name),
				 "inter-%u", i);

		if (bp[i].role & NSE_SCHED_ROLE_SW_ENTRY)
			si->layer_id_sw_entry_point = i;
		if (bp[i].role & NSE_SCHED_ROLE_VSI)
			si->layer_id_vsi = i;
		if (bp[i].role & NSE_SCHED_ROLE_QGRP)
			si->layer_id_qgrp = i;
		if (bp[i].role & NSE_SCHED_ROLE_LEAF)
			si->layer_id_leaf = i;
	}

	/* shortcut table used all over the tree code */
	for (i = 0; i < num; i++)
		si->max_children[i] = si->layers_info[i].max_children;

	return NSE_SUCCESS;
}

static int
nse_sched_init_determine_initial_nodes_tnid_amber_asic(struct nse_hw *hw)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	u16 tc_node_start, tc_node_end, port_node_tnid;

	if (hw->lan_id == 0) {
		port_node_tnid = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_0_TNID;
		tc_node_start = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_0_TC_TNID_START;
		tc_node_end = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_0_TC_TNID_END;
	} else if (hw->lan_id == 1) {
		port_node_tnid = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_1_TNID;
		tc_node_start = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_1_TC_TNID_START;
		tc_node_end = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_1_TC_TNID_END;
	} else if (hw->lan_id == 2) {
		port_node_tnid = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_2_TNID;
		tc_node_start = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_2_TC_TNID_START;
		tc_node_end = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_2_TC_TNID_END;
	} else if (hw->lan_id == 3) {
		port_node_tnid = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_3_TNID;
		tc_node_start = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_3_TC_TNID_START;
		tc_node_end = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_3_TC_TNID_END;
	} else {
		nse_err(hw, "BAD hw->lan_id = %d", hw->lan_id);
		return NSE_ERR_PARAM;
	}

	si->port_node_tnid = port_node_tnid;
	si->tc_node_tnid_start = tc_node_start;
	si->tc_node_tnid_end = tc_node_end;

	return NSE_SUCCESS;
}

static int
nse_sched_init_determine_initial_nodes_tnid_amber_fpga(struct nse_hw *hw)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	u16 tc_node_start, tc_node_end, port_node_tnid;

	if (!(hw->lan_id & 0x1)) {	/* LAN-0 in channel */
		port_node_tnid = NSE_AM_FPGA_SCHED_INIT_NODE_PORT_0_TNID;
		tc_node_start = NSE_AM_FPGA_SCHED_INIT_NODE_PORT_0_TC_TNID_START;
		tc_node_end = NSE_AM_FPGA_SCHED_INIT_NODE_PORT_0_TC_TNID_END;
	} else {
		port_node_tnid = NSE_AM_FPGA_SCHED_INIT_NODE_PORT_1_TNID;
		tc_node_start = NSE_AM_FPGA_SCHED_INIT_NODE_PORT_1_TC_TNID_START;
		tc_node_end = NSE_AM_FPGA_SCHED_INIT_NODE_PORT_1_TC_TNID_END;
	}

	si->port_node_tnid = port_node_tnid;
	si->tc_node_tnid_start = tc_node_start;
	si->tc_node_tnid_end = tc_node_end;

	return NSE_SUCCESS;
}

static enum nse_status
nse_sched_init_determine_initial_nodes_tnid_moonstone(struct nse_hw *hw)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	u16 tc_node_start, tc_node_end, port_node_tnid;

	port_node_tnid = NSE_MS_SCHED_INIT_NODE_PORT_0_TNID;
	tc_node_start = NSE_MS_SCHED_INIT_NODE_PORT_0_TC_TNID_START;
	tc_node_end = NSE_MS_SCHED_INIT_NODE_PORT_0_TC_TNID_END;

	si->port_node_tnid = port_node_tnid;
	si->tc_node_tnid_start = tc_node_start;
	si->tc_node_tnid_end = tc_node_end;

	return NSE_SUCCESS;
}

static int
nse_sched_init_determine_initial_nodes_tnid(struct nse_hw *hw)
{
	if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		return nse_sched_init_determine_initial_nodes_tnid_moonstone(hw);

	if (hw->mac_type != NSE_MAC_TYPE_AMBER) {
		nse_err(hw, "[%s]unsupported mac_type = %d",
			__func__, hw->mac_type);
		return NSE_ERR_NOT_SUP;
	}

	if (hw->hw_conf.hw_platform == NSE_HW_PLATFORM_ASIC)
		return nse_sched_init_determine_initial_nodes_tnid_amber_asic(hw);

	return nse_sched_init_determine_initial_nodes_tnid_amber_fpga(hw);
}

static int nse_sched_init_layers_info(struct nse_hw *hw)
{
	const struct nse_sched_layer_bp *bp;
	u16 num = 0;
	int status;

	bp = nse_sched_pick_layer_bp(hw, &num);
	if (!bp)
		return NSE_ERR_NOT_SUP;

	status = nse_sched_fill_layers_info(hw, bp, num);
	if (status)
		return status;

	return nse_sched_init_determine_initial_nodes_tnid(hw);
}

static int nse_sched_aqc_pf_init(struct nse_hw *hw)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	struct nse_aqc_qos_sch_per_pf_init cmd_data;
	struct nse_aq_desc desc;

	memset(&cmd_data, 0, sizeof(cmd_data));

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_QOS,
			      NSE_AQ_OPC_QOS_SCH_PER_PF_INIT);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_data.hdr, NSE_VSI_INVAL_ID);

	/* at this moment, pf->XXX_start, _size are not set yet, so have to use hw->func_caps*/
	cmd_data.lan_txq_space_start = hw->func_caps.first_lantxq;
	cmd_data.lan_txq_space_size = hw->func_caps.last_lantxq -
				      hw->func_caps.first_lantxq + 1;

	if (hw->func_caps.rdma_qset_space_valid) {
		cmd_data.rdma_qset_space_start = hw->func_caps.first_rdma_qset;
		cmd_data.rdma_qset_space_size = hw->func_caps.last_rdma_qset -
						hw->func_caps.first_rdma_qset + 1;
	}

	cmd_data.sch_qid2lnid_tdm_space_start = cmd_data.lan_txq_space_start;
	cmd_data.sch_qid2lnid_tdm_space_size = cmd_data.lan_txq_space_size;

	cmd_data.sch_qid2lnid_tpe_space_start =
		hw->hw_conf.sched_qid2lnid_table_tdm_pe_boundary_offset +
		cmd_data.rdma_qset_space_start;
	cmd_data.sch_qid2lnid_tpe_space_size = cmd_data.rdma_qset_space_size;

	cmd_data.sch_tc_node_tnid_start = si->tc_node_tnid_start;
	cmd_data.sch_tc_node_tnid_end = si->tc_node_tnid_end;

	si->node_space_start = hw->hw_conf.sched_node_table_initial_tree_size +
			       (((cmd_data.lan_txq_space_start +
				  cmd_data.rdma_qset_space_start) *
				 hw->hw_conf.sched_node_table_available_size) /
				(hw->hw_conf.max_lan_txq_space +
				 hw->hw_conf.max_rdma_qset_space));
	si->node_space_start &= ~0x1;
	si->node_space_size = ((cmd_data.lan_txq_space_size +
				cmd_data.rdma_qset_space_size) *
			       hw->hw_conf.sched_node_table_available_size) /
			      (hw->hw_conf.max_lan_txq_space +
			       hw->hw_conf.max_rdma_qset_space);
	si->node_space_size &= ~0x1;

	cmd_data.sch_node_space_start = si->node_space_start;
	cmd_data.sch_node_space_size = si->node_space_size;

	/* byteorder xfrm */
	cmd_data.lan_txq_space_start = cpu_to_le32(cmd_data.lan_txq_space_start);
	cmd_data.lan_txq_space_size = cpu_to_le32(cmd_data.lan_txq_space_size);

	cmd_data.rdma_qset_space_start = cpu_to_le32(cmd_data.rdma_qset_space_start);
	cmd_data.rdma_qset_space_size = cpu_to_le32(cmd_data.rdma_qset_space_size);

	cmd_data.sch_node_space_start = cpu_to_le32(cmd_data.sch_node_space_start);
	cmd_data.sch_node_space_size = cpu_to_le32(cmd_data.sch_node_space_size);

	cmd_data.sch_tc_node_tnid_start = cpu_to_le32(cmd_data.sch_tc_node_tnid_start);
	cmd_data.sch_tc_node_tnid_end = cpu_to_le32(cmd_data.sch_tc_node_tnid_end);

	cmd_data.sch_qid2lnid_tdm_space_start = cpu_to_le32(cmd_data.sch_qid2lnid_tdm_space_start);
	cmd_data.sch_qid2lnid_tdm_space_size = cpu_to_le32(cmd_data.sch_qid2lnid_tdm_space_size);

	cmd_data.sch_qid2lnid_tpe_space_start = cpu_to_le32(cmd_data.sch_qid2lnid_tpe_space_start);
	cmd_data.sch_qid2lnid_tpe_space_size = cpu_to_le32(cmd_data.sch_qid2lnid_tpe_space_size);

	return nse_aq_send_cmd(hw, &desc, &cmd_data, sizeof(cmd_data));
}

static void nse_sched_init_factor_tbl(struct nse_hw *hw)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	u64 time_tick_multi_100;
	u32 bandwidth_in_mbps;
	u32 clock_in_mhz;

	u64 res, res_i, df, df_i, df_df;
	u64 f_int, f_df_int, f_df_df;
	u32 i;

	si->max_bw_per_lan_channel = hw->hw_conf.max_bw_per_lan_channel;
	if (hw->is_only_lan_in_chan)
		si->max_bw_per_lan_port = si->max_bw_per_lan_channel;
	else
		si->max_bw_per_lan_port = si->max_bw_per_lan_channel / 2;

	/* hw_conf values are in Hz / Kbps, and are expected to be whole MHz / Mbps */
	clock_in_mhz = hw->hw_conf.main_clock_freq / 1000000;
	bandwidth_in_mbps = hw->hw_conf.max_bw_per_lan_channel / 1000;

	/* the cast to u64 is necessary: clock_in_mhz * 4096 * 8 * 100 would
	 * overflow 32-bit once clock_in_mhz >= 1311, i.e. 1311MHz
	 */
	time_tick_multi_100 = ((u64)clock_in_mhz * 4096ULL * 8ULL) * 100ULL /
			      (u64)bandwidth_in_mbps;

	for (i = 1; i <= NSE_SCHED_FACTOR_TBL_LEN; i++) {
		res = ((u64)NSE_SCHED_FACTOR_TBL_LEN * 10000ULL) / (u64)i;
		f_int = res / 10000ULL;
		res_i = f_int * 10000ULL;
		df = (res - res_i) * time_tick_multi_100;
		f_df_int = df / 10000ULL / 100ULL;	/* = df / 1000000ULL */
		df_i = f_df_int * 10000ULL * 100ULL;
		df_df = df - df_i;
		f_df_df = (df_df + 5000ULL) / 10000ULL;

		/* fix middle one (1/2), should be {2, 0, 0}
		 * it's necessary for 4xY NIC's port-node PIR
		 */
		if (i == (NSE_SCHED_FACTOR_TBL_LEN / 2))
			f_df_df = 0;

		/* fix largest one, should be {1, 0, 0} */
		if (i == NSE_SCHED_FACTOR_TBL_LEN)
			f_df_df = 0;

		si->factor_tbl[i - 1] = (f_int << 32) | (f_df_int << 16) | f_df_df;
	}
}

static struct nse_sched_node *
nse_sched_find_node_by_tnid(struct nse_sched_node *start_node, u32 tnid)
{
	struct nse_hw *hw = start_node->hw;
	struct nse_sched_node *cur = NULL;
	struct nse_sched_info *si;

	/* This function is lockless, the caller must acquire sched_lock */

	/* The TNID is same as that of the start_node */
	if (NSE_TXSCHED_GET_NODE_TNID(start_node) == tnid)
		return start_node;

	si = &hw->port_info->sched_info;
	/* The node has no children or is at the max layer */
	if (!start_node->num_children ||
	    start_node->layer_id >= si->layers_num ||
	    start_node->layer_id == si->layer_id_leaf)
		return NULL;

	/* Check if TNID matches to any of the children nodes */
	list_for_each_entry(cur, &start_node->direct_children_list, direct_sibling) {
		if (NSE_TXSCHED_GET_NODE_TNID(cur) == tnid)
			return cur;
	}

	/* Search within each child's sub-tree */
	list_for_each_entry(cur, &start_node->direct_children_list, direct_sibling) {
		struct nse_sched_node *tmp;

		tmp = nse_sched_find_node_by_tnid(cur, tnid);
		if (tmp)
			return tmp;
	}

	return NULL;
}

static void nse_link_initial_parent_child(struct nse_sched_node *parent,
					  struct nse_sched_node *child)
{
	struct nse_sched_node *near_sibling = NULL;
	struct nse_sched_node *cur = NULL;
	int i = 0;
	u32 suid;

	list_for_each_entry(cur, &parent->direct_children_list, direct_sibling) {
		if ((cur->tnid == (child->tnid + 1)) ||
		    (cur->tnid == (child->tnid - 1))) {
			near_sibling = cur;
			break;
		}
	}

	child->parent = parent;
	parent->num_children++;

	if (!near_sibling) {
		/* Have no existing sibling in the same HW-SE,
		 * add new child to the tail.
		 */
		list_add_tail(&child->direct_sibling, &parent->direct_children_list);
	} else {
		/* Have existing sibling in the same HW-SE,
		 * try to make their SW-node adjcent.
		 */
		if (near_sibling->tnid == (child->tnid - 1)) {
			/* add new after near_sibling */
			list_add(&child->direct_sibling, &near_sibling->direct_sibling);
		} else { /* twin_in_same_se->tnid == (child->tnid + 1)*/
			/* add new before twin_in_same_se */
			list_add_tail(&child->direct_sibling, &near_sibling->direct_sibling);
		}
	}

	/* Get big-brother, it may be changed after new child addition. */
	cur = list_first_entry(&parent->direct_children_list,
			       struct nse_sched_node, direct_sibling);
	suid = (cur->tnid >> 1);

	list_for_each_entry(child, &parent->direct_children_list, direct_sibling) {
		child->suid = suid;
		child->logic_idx_in_su = i++;
		child->old_suid = child->suid;
		child->old_logic_idx_in_su = child->logic_idx_in_su;
	}
}

static int nse_sched_add_initial_node(struct nse_hw *hw, int layer_id,
				      u32 parent_tnid, u32 child_tnid)
{
	struct nse_sched_node *new_node = NULL, *parent_node = NULL;
	struct nse_sched_info *si = &hw->port_info->sched_info;
	int status = NSE_SUCCESS;

	nse_acquire_lock(&si->sched_lock);

	if (layer_id >= NSE_SCHED_LAYER_ID_INITIAL_LAYER_MAX) {
		nse_err(hw, "[%s, %d]BAD layer_id = %d",
			__func__, __LINE__, layer_id);
		status = NSE_ERR_PARAM;
		goto out;
	}

	/* add ROOT-node */
	if (layer_id == NSE_SCHED_LAYER_ID_ROOT) {
		if (si->root) {
			nse_err(hw, "SW-ROOT-node already exist");
			status = NSE_ERR_EPERM;
			goto out;
		}

		new_node = rte_zmalloc(NULL, sizeof(*new_node), 0);
		if (!new_node) {
			nse_err(hw, "memory allocation fails");
			status = NSE_ERR_NOMEM;
			goto out;
		}

		new_node->hw = hw;
		init_list_head(&new_node->direct_children_list);
		init_list_head(&new_node->direct_sibling);

		new_node->layer_id = layer_id;
		new_node->tnid = child_tnid;
		new_node->suid = NSE_SCHED_INITIAL_SE_ROOT_SEID;
		new_node->logic_idx_in_su = 0;
		new_node->flags |= NSE_SCHED_NODE_FLAG_INITIAL_NODE;
		new_node->in_use = true; /* always in_use */

		si->root = new_node;
	} else { /* add other non-ROOT initial node */
		if (!si->root) {
			nse_err(hw, "[%s, %d]SW-ROOT-node not created yet",
				__func__, __LINE__);
			status = NSE_ERR_NOT_READY;
			goto out;
		}

		parent_node = nse_sched_find_node_by_tnid(si->root, parent_tnid);
		if (!parent_node) {
			nse_err(hw,
				"[%s, %d]SW-parent-node (tnid=%d) not created yet",
				__func__, __LINE__, parent_tnid);
			status = NSE_ERR_NOT_READY;
			goto out;
		}

		if (parent_node->num_children >= si->max_children[parent_node->layer_id]) {
			nse_err(hw,
				"[%s, %d]SW-parent-node (tnid=%d) can't add new child-node, parent layer_id=%d, parent_max_chidren=%d",
				__func__, __LINE__, parent_tnid,
				parent_node->layer_id,
				si->max_children[parent_node->layer_id]);
			status = NSE_ERR_MAX_LIMIT;
			goto out;
		}

		new_node = rte_zmalloc(NULL, sizeof(*new_node), 0);
		if (!new_node) {
			nse_err(hw, "[%s, %d]memory allocation fails",
				__func__, __LINE__);
			status = NSE_ERR_NOMEM;
			goto out;
		}

		new_node->hw = hw;
		init_list_head(&new_node->direct_children_list);
		init_list_head(&new_node->direct_sibling);

		new_node->layer_id = layer_id;
		new_node->tnid = child_tnid;

		new_node->flags |= NSE_SCHED_NODE_FLAG_INITIAL_NODE;
		new_node->in_use = true; /* always in_use */

		nse_link_initial_parent_child(parent_node, new_node);
	}

out:
	nse_release_lock(&si->sched_lock);
	return status;
}

static int nse_sched_init_sw_initial_tree_amber_asic(struct nse_hw *hw)
{
	int status;
	u32 i;

	/* ROOT-layer */
	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_ROOT, 0,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID);
	if (status)
		return status;

	/* PORT-layer */
	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_PORT,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID,
					    NSE_AM_ASIC_SCHED_INIT_NODE_PORT_0_TNID);
	if (status)
		return status;

	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_PORT,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID,
					    NSE_AM_ASIC_SCHED_INIT_NODE_PORT_1_TNID);
	if (status)
		return status;

	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_PORT,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID,
					    NSE_AM_ASIC_SCHED_INIT_NODE_PORT_2_TNID);
	if (status)
		return status;

	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_PORT,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID,
					    NSE_AM_ASIC_SCHED_INIT_NODE_PORT_3_TNID);
	if (status)
		return status;

	/* TC-layer */
	for (i = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_0_TC_TNID_START;
	     i < NSE_AM_ASIC_SCHED_INIT_NODE_PORT_0_TC_TNID_END; i++) {
		status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_TC,
						    NSE_AM_ASIC_SCHED_INIT_NODE_PORT_0_TNID,
						    i);
		if (status)
			return status;
	}

	for (i = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_1_TC_TNID_START;
	     i < NSE_AM_ASIC_SCHED_INIT_NODE_PORT_1_TC_TNID_END; i++) {
		status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_TC,
						    NSE_AM_ASIC_SCHED_INIT_NODE_PORT_1_TNID,
						    i);
		if (status)
			return status;
	}

	for (i = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_2_TC_TNID_START;
	     i < NSE_AM_ASIC_SCHED_INIT_NODE_PORT_2_TC_TNID_END; i++) {
		status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_TC,
						    NSE_AM_ASIC_SCHED_INIT_NODE_PORT_2_TNID,
						    i);
		if (status)
			return status;
	}

	for (i = NSE_AM_ASIC_SCHED_INIT_NODE_PORT_3_TC_TNID_START;
	     i < NSE_AM_ASIC_SCHED_INIT_NODE_PORT_3_TC_TNID_END; i++) {
		status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_TC,
						    NSE_AM_ASIC_SCHED_INIT_NODE_PORT_3_TNID,
						    i);
		if (status)
			return status;
	}

	return NSE_SUCCESS;
}

static int nse_sched_init_sw_initial_tree_amber_fpga(struct nse_hw *hw)
{
	int status;
	u32 i;

	/* ROOT-layer */
	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_ROOT, 0,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID);
	if (status)
		return status;

	/* PORT-layer */
	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_PORT,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID,
					    NSE_AM_FPGA_SCHED_INIT_NODE_PORT_0_TNID);
	if (status)
		return status;

	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_PORT,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID,
					    NSE_AM_FPGA_SCHED_INIT_NODE_PORT_1_TNID);
	if (status)
		return status;

	/* TC-layer */
	for (i = NSE_AM_FPGA_SCHED_INIT_NODE_PORT_0_TC_TNID_START;
	     i < NSE_AM_FPGA_SCHED_INIT_NODE_PORT_0_TC_TNID_END; i++) {
		status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_TC,
						    NSE_AM_FPGA_SCHED_INIT_NODE_PORT_0_TNID,
						    i);
		if (status)
			return status;
	}

	for (i = NSE_AM_FPGA_SCHED_INIT_NODE_PORT_1_TC_TNID_START;
	     i < NSE_AM_FPGA_SCHED_INIT_NODE_PORT_1_TC_TNID_END; i++) {
		status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_TC,
						    NSE_AM_FPGA_SCHED_INIT_NODE_PORT_1_TNID,
						    i);
		if (status)
			return status;
	}

	return NSE_SUCCESS;
}

static int nse_sched_init_sw_initial_tree_moonstone(struct nse_hw *hw)
{
	int status;
	u32 i;

	/* ROOT-layer */
	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_ROOT, 0,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID);
	if (status)
		return status;

	/* PORT-layer */
	status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_PORT,
					    NSE_SCHED_INITIAL_NODE_ROOT_TNID,
					    NSE_MS_SCHED_INIT_NODE_PORT_0_TNID);
	if (status)
		return status;

	/* TC-layer */
	for (i = NSE_MS_SCHED_INIT_NODE_PORT_0_TC_TNID_START;
	     i < NSE_MS_SCHED_INIT_NODE_PORT_0_TC_TNID_END; i++) {
		status = nse_sched_add_initial_node(hw, NSE_SCHED_LAYER_ID_TC,
						    NSE_MS_SCHED_INIT_NODE_PORT_0_TNID,
						    i);
		if (status)
			return status;
	}

	return NSE_SUCCESS;
}

static int nse_sched_init_sw_initial_tree(struct nse_hw *hw)
{
	if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		return nse_sched_init_sw_initial_tree_moonstone(hw);

	if (hw->mac_type != NSE_MAC_TYPE_AMBER) {
		nse_err(hw, "[%s]unsupported mac_type = %d",
			__func__, hw->mac_type);
		return NSE_ERR_NOT_SUP;
	}

	if (hw->hw_conf.hw_platform == NSE_HW_PLATFORM_ASIC)
		return nse_sched_init_sw_initial_tree_amber_asic(hw);

	return nse_sched_init_sw_initial_tree_amber_fpga(hw);
}

static void
nse_dump_aqc_node_param(struct nse_hw *hw, struct nse_sch_node_param *param)
{
	nse_info(hw, "sch-param:");
	nse_info(hw, "\t valid_section=%X", le16_to_cpu(param->valid_section));
	nse_info(hw, "\t\t SECTION_ARB_MODE_VALID=%d",
		 !!(le16_to_cpu(param->valid_section) & NODE_SECTION_ARB_MODE_VALID));
	nse_info(hw, "\t\t SECTION_SP_VAL_VALID=%d",
		 !!(le16_to_cpu(param->valid_section) & NODE_SECTION_SP_VAL_VALID));
	nse_info(hw, "\t\t SECTION_NODE_TYPE_VALID=%d",
		 !!(le16_to_cpu(param->valid_section) & NODE_SECTION_NODE_TYPE_VALID));
	nse_info(hw, "\t\t SECTION_PIR_VALID=%d",
		 !!(le16_to_cpu(param->valid_section) & NODE_SECTION_PIR_VALID));
	nse_info(hw, "\t\t SECTION_CIR_VALID=%d",
		 !!(le16_to_cpu(param->valid_section) & NODE_SECTION_CIR_VALID));
	nse_info(hw, "\t\t SECTION_TC_VAL_VALID=%d",
		 !!(le16_to_cpu(param->valid_section) & NODE_SECTION_TC_VAL_VALID));
	nse_info(hw, "\t\t SECTION_PORT_ID_VALID=%d",
		 !!(le16_to_cpu(param->valid_section) & NODE_SECTION_PORT_ID_VALID));

	nse_info(hw, "\t arb_mode=%d", le16_to_cpu(param->arb_mode));
	nse_info(hw, "\t sp_val=%d", le16_to_cpu(param->sp_val));
	nse_info(hw, "\t node_type=%d", le16_to_cpu(param->node_type));
	nse_info(hw, "\t pir=%d", le16_to_cpu(param->pir));
	nse_info(hw, "\t cir=%d", le16_to_cpu(param->cir));
	nse_info(hw, "\t tc_val=%d", le16_to_cpu(param->tc_val));
	nse_info(hw, "\t port_id=%d", le16_to_cpu(param->port_id));
}

static void
nse_dump_aqc_sch_get_set_node_param_one(struct nse_hw *hw,
					struct nse_aqc_qos_sch_get_set_node_param_one *cmd_data,
					bool get_or_set)
{
	nse_info(hw, "issue aq-cmd: NSE_AQ_OPC_QOS_SCH_GET_SET_NODE_PARAM_ONE, cmd_data:");
	nse_info(hw, "\t rw=%d", le32_to_cpu(cmd_data->rw));
	nse_info(hw, "\t tnid=%d", le32_to_cpu(cmd_data->tnid));

	if (!get_or_set)
		nse_dump_aqc_node_param(hw, &cmd_data->sch_param);
}

static int
nse_sched_aqc_get_or_set_node_param_one(struct nse_hw *hw,
					struct nse_aqc_qos_sch_get_set_node_param_one *cmd_data,
					bool get_or_set)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_QOS,
			      NSE_AQ_OPC_QOS_SCH_GET_SET_NODE_PARAM_ONE);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_data->hdr, NSE_VSI_INVAL_ID);

	cmd_data->rw = get_or_set ? cpu_to_le32(1) : 0;

	if (hw->debug_mask & NSE_DBG_SCHED_AQC)
		nse_dump_aqc_sch_get_set_node_param_one(hw, cmd_data, get_or_set);

	return nse_aq_send_cmd(hw, &desc, cmd_data, sizeof(*cmd_data));
}

static u16
nse_sched_factor_val_to_idx(struct nse_hw *hw, u16 fint, u16 dfint, u16 dfdf)
{
	u64 target_param = (u64)fint << 32 | (u64)dfint << 16 | (u64)dfdf;
	struct nse_sched_info *si = &hw->port_info->sched_info;
	bool found_exact = false;
	u16 min, max, mid;

	if (!target_param)
		return 0;

	if (target_param > si->factor_tbl[0])
		return 1;

	if (target_param < si->factor_tbl[(NSE_SCHED_FACTOR_TBL_LEN - 1)])
		return NSE_SCHED_FACTOR_TBL_LEN;

	min = 0;
	max = NSE_SCHED_FACTOR_TBL_LEN - 1;

	while (min <= max) {
		mid = (min + max) / 2;

		if (target_param == si->factor_tbl[mid]) {
			found_exact = true;
			break;
		} else if (target_param > si->factor_tbl[mid]) {
			max = mid - 1;
		} else {
			min = mid + 1;
		}
	}

	if (found_exact)
		return (mid + 1);

	/* no exact match, fall back to closest one */
	return (min + 1);
}

static void nse_sched_save_node_sch_param(struct nse_hw *hw,
					  struct nse_sch_node_param *dst,
					  struct nse_sch_node_param *src)
{
	dst->valid_section = src->valid_section;

	if (le16_to_cpu(src->valid_section) & NODE_SECTION_ARB_MODE_VALID)
		dst->arb_mode = src->arb_mode;

	if (le16_to_cpu(src->valid_section) & NODE_SECTION_SP_VAL_VALID)
		dst->sp_val = src->sp_val;

	if (le16_to_cpu(src->valid_section) & NODE_SECTION_NODE_TYPE_VALID)
		dst->node_type = src->node_type;

	if (le16_to_cpu(src->valid_section) & NODE_SECTION_PIR_VALID) {
		dst->pir_factor_int = src->pir_factor_int;
		dst->pir_factor_df_int = src->pir_factor_df_int;
		dst->pir_factor_df_df = src->pir_factor_df_df;

		dst->pir = nse_sched_factor_val_to_idx(hw, le16_to_cpu(dst->pir_factor_int),
						       le16_to_cpu(dst->pir_factor_df_int),
						       le16_to_cpu(dst->pir_factor_df_df));
		if (!dst->pir)
			dst->valid_section &= ~(le16_to_cpu(NODE_SECTION_PIR_VALID));
	} else {
		dst->pir = 0;
		dst->pir_factor_int = 0;
		dst->pir_factor_df_int = 0;
		dst->pir_factor_df_df = 0;
	}

	if (le16_to_cpu(src->valid_section) & NODE_SECTION_CIR_VALID) {
		dst->cir_factor_int = src->cir_factor_int;
		dst->cir_factor_df_int = src->cir_factor_df_int;
		dst->cir_factor_df_df = src->cir_factor_df_df;

		dst->cir = nse_sched_factor_val_to_idx(hw, le16_to_cpu(dst->cir_factor_int),
						       le16_to_cpu(dst->cir_factor_df_int),
						       le16_to_cpu(dst->cir_factor_df_df));
		if (!dst->cir)
			dst->valid_section &= ~cpu_to_le16(NODE_SECTION_CIR_VALID);
	} else {
		dst->cir = 0;
		dst->cir_factor_int = 0;
		dst->cir_factor_df_int = 0;
		dst->cir_factor_df_df = 0;
	}

	if (le16_to_cpu(src->valid_section) & NODE_SECTION_TC_VAL_VALID)
		dst->tc_val = src->tc_val;

	if (le16_to_cpu(src->valid_section) & NODE_SECTION_PORT_ID_VALID)
		dst->port_id = src->port_id;
}

static int nse_sched_get_node_sch_param(struct nse_hw *hw, u32 tnid,
					struct nse_sch_node_param *param)
{
	struct nse_aqc_qos_sch_get_set_node_param_one *cmd_data = NULL;
	int ret;

	cmd_data = rte_zmalloc(NULL, sizeof(*cmd_data), 0);
	if (!cmd_data)
		return NSE_ERR_NOMEM;

	cmd_data->tnid = cpu_to_le32(tnid);

	ret = nse_sched_aqc_get_or_set_node_param_one(hw, cmd_data, true);
	if (!ret)
		nse_sched_save_node_sch_param(hw, param, &cmd_data->sch_param);

	if (cmd_data)
		rte_free(cmd_data);

	return ret;
}

static int nse_sched_init_determine_initial_nodes(struct nse_hw *hw)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	u32 port_node_tnid, tc_node_start, tc_node_end;
	int status = NSE_SUCCESS;
	u8 tc = 0;

	port_node_tnid = si->port_node_tnid;
	tc_node_start = si->tc_node_tnid_start;
	tc_node_end = si->tc_node_tnid_end;

	nse_acquire_lock(&si->sched_lock);

	si->port_node = nse_sched_find_node_by_tnid(si->root, port_node_tnid);
	if (!si->port_node) {
		nse_err(hw, "[%s]port_node (TNID=%d) not found",
			__func__, port_node_tnid);
		status = NSE_ERR_DOES_NOT_EXIST;
		goto out;
	}

	status = nse_sched_get_node_sch_param(hw, si->port_node->tnid,
					      &si->port_node->sch_param);
	if (status) {
		nse_err(hw, "[%s]port_node (TNID=%d) param FAIL to get",
			__func__, port_node_tnid);
		goto out;
	}

	for (tc = 0; tc_node_start < tc_node_end; tc++, tc_node_start++) {
		si->tc_nodes[tc] = nse_sched_find_node_by_tnid(si->root,
							       tc_node_start);
		if (!si->tc_nodes[tc]) {
			nse_err(hw, "[%s]tc_node (TNID=%d, tc=%d) not found",
				__func__, tc_node_start, tc);
			status = NSE_ERR_DOES_NOT_EXIST;
			goto out;
		}

		status = nse_sched_get_node_sch_param(hw,
						      si->tc_nodes[tc]->tnid,
						      &si->tc_nodes[tc]->sch_param);
		if (status) {
			nse_err(hw, "[%s]tc_node (TNID=%d, tc=%d) param FAIL to get",
				__func__, tc_node_start, tc);
			goto out;
		}

		si->tc_nodes[tc]->tc_num = tc;
	}

out:
	nse_release_lock(&si->sched_lock);
	return status;
}

static void
nse_sched_node_sch_param_compute_pir_cir(struct nse_hw *hw,
					 u64 rate_kbps,
					 struct nse_sched_rl_factor *rl_factor)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	u64 result;

	/* user_bw = 0 means not enforce any limit */
	if (!rate_kbps) {
		rl_factor->factor_idx = 0;
		rl_factor->factor_int = 0;
		rl_factor->factor_df_int = 0;
		rl_factor->factor_df_df = 0;
	} else {
		result = rate_kbps * (u64)NSE_SCHED_FACTOR_TBL_LEN /
			 si->max_bw_per_lan_channel;

		if (result == 0)
			result = NSE_SCH_NODE_PARAM_PIR_CIR_MIN_VAL;
		else if (result > NSE_SCH_NODE_PARAM_PIR_CIR_MAX_VAL)
			result = NSE_SCH_NODE_PARAM_PIR_CIR_MAX_VAL;

		rl_factor->factor_idx = (u16)result;
		rl_factor->factor_int = (u16)(si->factor_tbl[result - 1] >> 32);
		rl_factor->factor_df_int = (u16)(si->factor_tbl[result - 1] >> 16);
		rl_factor->factor_df_df = (u16)(si->factor_tbl[result - 1]);
	}
}

static void nse_dump_aqc_conf_pir(struct nse_hw *hw,
				  struct nse_aqc_qos_sch_conf_pir *cmd_data)
{
	nse_info(hw, "issue aq-cmd: NSE_AQ_OPC_QOS_SCH_CONF_PIR, cmd_data:");
	nse_info(hw, "\t tnid=%d", le32_to_cpu(cmd_data->tnid));
	nse_info(hw, "\t op=%d", le16_to_cpu(cmd_data->op));
	nse_info(hw, "\t pir=%d", le16_to_cpu(cmd_data->pir));
	nse_info(hw, "\t factor_int=%d", le16_to_cpu(cmd_data->factor_int));
	nse_info(hw, "\t factor_df_int=%d", le16_to_cpu(cmd_data->factor_df_int));
	nse_info(hw, "\t factor_df_df=%d", le16_to_cpu(cmd_data->factor_df_df));
}

static int nse_sched_aqc_conf_pir(struct nse_hw *hw,
				  struct nse_aqc_qos_sch_conf_pir *cmd_data)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_QOS,
			      NSE_AQ_OPC_QOS_SCH_CONF_PIR);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_data->hdr, NSE_VSI_INVAL_ID);

	if (hw->debug_mask & NSE_DBG_SCHED_AQC)
		nse_dump_aqc_conf_pir(hw, cmd_data);

	return nse_aq_send_cmd(hw, &desc, cmd_data, sizeof(*cmd_data));
}

static int
nse_sched_conf_node_sch_param_pir(struct nse_hw *hw,
				  struct nse_sched_node *node, u16 op,
				  struct nse_sched_rl_factor *rlf)
{
	struct nse_aqc_qos_sch_conf_pir *cmd_data;
	int ret = NSE_SUCCESS;

	cmd_data = rte_zmalloc(NULL, sizeof(*cmd_data), 0);
	if (!cmd_data)
		return NSE_ERR_NOMEM;

	cmd_data->tnid = cpu_to_le32(node->tnid);
	cmd_data->op = cpu_to_le16(op);
	cmd_data->pir = cpu_to_le16(rlf->factor_idx);
	cmd_data->factor_int = cpu_to_le16(rlf->factor_int);
	cmd_data->factor_df_int = cpu_to_le16(rlf->factor_df_int);
	cmd_data->factor_df_df = cpu_to_le16(rlf->factor_df_df);

	ret = nse_sched_aqc_conf_pir(hw, cmd_data);
	if (ret) {
		nse_err(hw,
			"FAIL: sched_aqc_conf_pir(tnid=%d, op=%d, pir=%d), ret=%d",
			node->tnid, op, rlf->factor_idx, ret);
		goto out;
	}

	if (cmd_data->conf_status) {
		nse_err(hw,
			"FAIL: sched_aqc_conf_pir(tnid=%d, op=%d, pir=%d), conf_status=%d",
			node->tnid, op, rlf->factor_idx, cmd_data->conf_status);
		ret = NSE_ERR_CFG;
	}

out:
	if (cmd_data)
		rte_free(cmd_data);
	return ret;
}

static int nse_sched_set_port_node_pir(struct nse_hw *hw)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	struct nse_sched_rl_factor rlf;
	struct nse_sched_node *node;
	int status = NSE_SUCCESS;
	u16 op;

	if (!si->port_node)
		return NSE_ERR_PARAM;

	/* don't set port-node PIR for moonstone */
	if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		return NSE_SUCCESS;

	nse_acquire_lock(&si->sched_lock);

	node = si->port_node;

	nse_sched_node_sch_param_compute_pir_cir(hw, si->max_bw_per_lan_port, &rlf);

	nse_debug(hw, NSE_DBG_SCHED,
		  "[%s]port_bw=%" PRIu64 ", rlf -> factor_idx=%d (int=%d, df_int=%d, df_df=%d)",
		  __func__, si->max_bw_per_lan_port, rlf.factor_idx,
		  rlf.factor_int, rlf.factor_df_int, rlf.factor_df_df);

	op = rlf.factor_idx ? NSE_AQC_QOS_SCH_CONF_PIR_OP_SET :
			      NSE_AQC_QOS_SCH_CONF_PIR_OP_RESET;
	status = nse_sched_conf_node_sch_param_pir(hw, node, op, &rlf);
	if (!status) {
		if (rlf.factor_idx)
			node->sch_param.valid_section |= cpu_to_le16(NODE_SECTION_PIR_VALID);
		else
			node->sch_param.valid_section &= ~cpu_to_le16(NODE_SECTION_PIR_VALID);

		node->sch_param.pir = cpu_to_le16(rlf.factor_idx);
		node->sch_param.pir_factor_int = cpu_to_le16(rlf.factor_int);
		node->sch_param.pir_factor_df_int = cpu_to_le16(rlf.factor_df_int);
		node->sch_param.pir_factor_df_df = cpu_to_le16(rlf.factor_df_df);
	}

	nse_release_lock(&si->sched_lock);
	return status;
}

static void nse_unlink_parent_child(struct nse_sched_node *parent,
				    struct nse_sched_node *child)
{
	struct nse_sched_node *prev_sibling = NULL;
	u32 suid = 0;

	if (child->parent != parent) {
		nse_debug(parent->hw, NSE_DBG_SCHED,
			  "how come child(TNID=%d)->parent != parent(TNID=%d)?",
			  child->tnid, parent->tnid);
		/* still unlink from list, anyway */
		list_del_init(&child->direct_sibling);
		return;
	}

	list_del_init(&child->direct_sibling);
	parent->num_children--;

	if (list_empty(&parent->direct_children_list))
		return;

	child = list_first_entry(&parent->direct_children_list, /* big_brother */
				 struct nse_sched_node, direct_sibling);
	suid = child->tnid >> 1;

	list_for_each_entry(child, &parent->direct_children_list, direct_sibling) {
		child->old_suid = child->suid;
		child->old_logic_idx_in_su = child->logic_idx_in_su;
		child->suid = suid;

		if (child->direct_sibling.prev != &parent->direct_children_list)
			prev_sibling = list_prev_entry(child, direct_sibling);
		else
			prev_sibling = NULL;

		if (!prev_sibling) { /* I am big_brother */
			child->logic_idx_in_su = child->tnid & 0x1;
		} else if (is_forward_twin(prev_sibling->tnid, child->tnid)) {
			child->logic_idx_in_su = prev_sibling->logic_idx_in_su + 1;
		} else if (!(prev_sibling->tnid & 0x1)) {
			/* prev_sibling is node-0 in prev_SE */
			child->logic_idx_in_su = prev_sibling->logic_idx_in_su +
						 ((child->tnid & 0x1) ? 3 : 2);
		} else {
			/* prev_sibling is node-1 in prev_SE */
			child->logic_idx_in_su = prev_sibling->logic_idx_in_su +
						 ((child->tnid & 0x1) ? 2 : 1);
		}
	}
}

static struct nse_sched_node *
nse_sched_get_first_node(struct nse_sched_info *si,
			 struct nse_sched_node *parent, u8 layer)
{
	return si->layer_sibling_head[parent->tc_num][layer];
}

static void nse_sched_del_one_sw_node(struct nse_hw *hw,
				      struct nse_sched_node *parent,
				      struct nse_sched_node *node,
				      bool already_unlinked)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	struct nse_sched_node *p = NULL;

	if (!already_unlinked)
		nse_unlink_parent_child(parent, node);

	/* For LEAF-node,
	 * we don't add it to layer_sibling in nse_sched_add_one_sw_node(),
	 * we don't unlink it from layer_sibling here.
	 */
	if (node->layer_id != si->layer_id_leaf) {
		p = nse_sched_get_first_node(si, node, node->layer_id);
		while (p) {
			if (p->layer_sibling == node) {
				p->layer_sibling = node->layer_sibling;
				break;
			}
			p = p->layer_sibling;
		}

		/* update the sibling head if head is getting removed */
		if (si->layer_sibling_head[node->tc_num][node->layer_id] == node)
			si->layer_sibling_head[node->tc_num][node->layer_id] =
				node->layer_sibling;
	}

	rte_free(node);
}

static bool nse_sched_no_need_to_del_hw_node(struct nse_hw *hw)
{
	if (hw->high_reset_ongoing)
		return true;

	return false;
}

static int
nse_sched_fill_cmd_data_del_unlink_node(struct nse_hw *hw,
					struct nse_aqc_qos_sch_del_node_one *cmd_data,
					struct nse_sched_node *parent, u32 tnid,
					struct nse_sched_node **node_pptr,
					struct nse_sched_node **prev_sibling_pptr,
					struct nse_sched_node **next_sibling_pptr,
					bool is_leaf)
{
	u32 qid2lnid_tbl_off = hw->hw_conf.sched_qid2lnid_table_tdm_pe_boundary_offset;
	struct nse_sched_node *prev_sibling, *next_sibling, *cur, *sib_tail_child;
	int status = NSE_SUCCESS;
	u32 i = 0, flags = 0;
	bool exist = false;

	memset(cmd_data, 0, sizeof(*cmd_data));
	nse_fill_dflt_aq_common_hdr(hw, &cmd_data->hdr, NSE_VSI_INVAL_ID);

	*node_pptr = NULL;
	*prev_sibling_pptr = NULL;
	*next_sibling_pptr = NULL;
	prev_sibling = NULL;
	next_sibling = NULL;
	cur = NULL;
	sib_tail_child = NULL;

	if (!parent->num_children) {
		status = NSE_ERR_DOES_NOT_EXIST;
		goto out;
	}

	list_for_each_entry(cur, &parent->direct_children_list, direct_sibling) {
		if (cur->tnid == tnid) {
			*node_pptr = cur;

			if (!list_is_first(&cur->direct_sibling,
						&parent->direct_children_list))
				prev_sibling = list_prev_entry(cur, direct_sibling);

			if (!list_is_last(&cur->direct_sibling,
						&parent->direct_children_list))
				next_sibling = list_next_entry(cur, direct_sibling);

			exist = true;
			break;
		}
	}

	if (!exist) {
		status = NSE_ERR_DOES_NOT_EXIST;
		goto out;
	}

	/* fill in aq-cmd buff */
	cmd_data->parent_tnid = cpu_to_le32(parent->tnid);
	cmd_data->parent_suid = cpu_to_le32(parent->suid);
	cmd_data->parent_logic_idx_in_su = cpu_to_le32(parent->logic_idx_in_su);
	cmd_data->child_tnid = cpu_to_le32(tnid);

	if (prev_sibling) {
		flags |= NODE_ONE_FLAG_SUG_PREV_SIBLING_TNID;
		cmd_data->prev_sibling_tnid = cpu_to_le32(prev_sibling->tnid);

		if (!is_forward_twin(prev_sibling->tnid, (*node_pptr)->tnid)) {
			flags |= NODE_ONE_FLAG_PREV_SE;
			cmd_data->prev_se = cpu_to_le32(prev_sibling->tnid >> 1);
		} else {
			if (!list_is_first(&prev_sibling->direct_sibling,
					   &parent->direct_children_list)) {
				/* prev_sibling is my forward_twin in same SE,
				 * then prev_prev_sibing would definitely be another SE
				 */
				cur = list_prev_entry(prev_sibling, direct_sibling);
				flags |= NODE_ONE_FLAG_PREV_SE;
				cmd_data->prev_se = cpu_to_le32((cur->tnid >> 1));
			}
		}
	}

	if (next_sibling) {
		flags |= NODE_ONE_FLAG_SUG_NEXT_SIBLING_TNID;
		cmd_data->next_sibling_tnid = cpu_to_le32(next_sibling->tnid);

		if (!is_forward_twin((*node_pptr)->tnid, next_sibling->tnid)) {
			flags |= NODE_ONE_FLAG_NEXT_SE;
			cmd_data->next_se = cpu_to_le32((next_sibling->tnid >> 1));
		} else {
			if (!list_is_last(&next_sibling->direct_sibling,
					  &parent->direct_children_list)) {
				/* I and next_sibling are twin in same SE,
				 * then next_next_sibing would definitely be another SE
				 */
				cur = list_next_entry(next_sibling, direct_sibling);
				flags |= NODE_ONE_FLAG_NEXT_SE;
				cmd_data->next_se = cpu_to_le32((cur->tnid >> 1));
			}
		}
	}

	if ((*node_pptr)->tnid & 0x1) { /* node-1 in SE */
		if (!prev_sibling || !is_forward_twin(prev_sibling->tnid,
						      (*node_pptr)->tnid))
			flags |= NODE_ONE_FLAG_DEL_CHILD_SE;
	} else { /* node-0 in SE */
		if (!next_sibling || !is_forward_twin((*node_pptr)->tnid,
						      next_sibling->tnid))
			flags |= NODE_ONE_FLAG_DEL_CHILD_SE;
	}

	if (flags & NODE_ONE_FLAG_DEL_CHILD_SE) {
		if (!prev_sibling) /* equal to: no prev_se */
			flags |= NODE_ONE_FLAG_DEL_CHILD_SE_POS_HEAD;

		if (!next_sibling) /* equal to: no next_se */
			flags |= NODE_ONE_FLAG_DEL_CHILD_SE_POS_TAIL;

		if (prev_sibling && next_sibling) /* equal to: has prev_se && has next_se */
			flags |= NODE_ONE_FLAG_DEL_CHILD_SE_POS_MIDDLE;
	}

	flags |= NODE_ONE_FLAG_NEED_LOCK_PARENT_SE;

	/* prev_se is already set before */
	if ((flags & NODE_ONE_FLAG_PREV_SE) &&
	    (flags & NODE_ONE_FLAG_DEL_CHILD_SE))
		flags |= NODE_ONE_FLAG_NEED_LOCK_PREV_SE;

	if (is_leaf) {
		flags |= NODE_ONE_FLAG_LEAF;
		cmd_data->qid = cpu_to_le16((*node_pptr)->qid);
		cmd_data->qid_type = cpu_to_le16((*node_pptr)->qid_type);

		if ((*node_pptr)->qid_type == QID_TYPE_LAN_TXQ)
			cmd_data->leaf_qid2lnid = cpu_to_le32((u32)(*node_pptr)->qid);
		else
			cmd_data->leaf_qid2lnid =
				cpu_to_le32((u32)(*node_pptr)->qid + qid2lnid_tbl_off);
	}

	nse_unlink_parent_child(parent, *node_pptr);

	if (list_empty(&parent->direct_children_list))
		flags |= NODE_ONE_FLAG_SU_BECOME_EMPTY;

	/* the following statement must after nse_unlink_parent_child(),
	 * which update remain nodes's suid and logic_idx_in_su
	 */
	i = 0;
	sib_tail_child = NULL;

	if (!is_leaf) { /* not a LEAF-node, but a inter-parent nodes */
		/* scan remaing sib_nodes, see who has SUID and logical_idx changes */
		list_for_each_entry(cur, &parent->direct_children_list, direct_sibling) {
			/* no need for remain sib_node without children */
			if (!cur->num_children)
				continue;

			if (cur->suid == cur->old_suid && /* no change */
			    cur->logic_idx_in_su == cur->old_logic_idx_in_su)
				continue;

			sib_tail_child = list_last_entry(&cur->direct_children_list,
							 struct nse_sched_node, direct_sibling);

			cmd_data->remain_sib_tail_child_se[i] =
				cpu_to_le32((sib_tail_child->tnid >> 1));
			cmd_data->remain_sib_tail_child_se_new_ptr[i] =
				cpu_to_le32(cur->suid);
			cmd_data->remain_sib_tail_child_se_new_idx[i] =
				cpu_to_le32(cur->logic_idx_in_su);

			i++;
			if (i > NODE_ONE_EXIST_SIB_TAIL_CHILD_SE_CNT_MAX) {
				nse_err(hw,
					"[%s, %d]BAD: exist sib tail child se cnt out of range",
					__func__, __LINE__);
				status = NSE_ERR_RANGE;
				goto out;
			}
		}

		cmd_data->remain_sib_tail_child_se_cnt = cpu_to_le32(i);
	} else { /* LEAF-node */
		list_for_each_entry(cur, &parent->direct_children_list, direct_sibling) {
			if (cur->suid == cur->old_suid && /* no change */
			    cur->logic_idx_in_su == cur->old_logic_idx_in_su)
				continue;

			/* surely existing old sibling LEAF-node have QID2LNID */
			if (cur->qid_type == QID_TYPE_LAN_TXQ)
				cmd_data->remain_leaf_sib_qid2lnid[i] =
					cpu_to_le32((u32)cur->qid);
			else /* QID_TYPE_RDMA_QSET */
				cmd_data->remain_leaf_sib_qid2lnid[i] =
					cpu_to_le32((u32)cur->qid + qid2lnid_tbl_off);

			cmd_data->remain_leaf_sib_qid2lnid_new_ptr[i] = cur->suid;
			cmd_data->remain_leaf_sib_qid2lnid_new_idx[i] = cur->logic_idx_in_su;

			i++;
			if (i > NODE_ONE_EXIST_LEAF_SIB_QID2LNID_CNT_MAX) {
				nse_err(hw,
					"[%s, %d]BAD: exist sib tail child se cnt out of range",
					__func__, __LINE__);
				status = NSE_ERR_RANGE;
				goto out;
			}
		}

		cmd_data->remain_leaf_sib_qid2lnid_cnt = cpu_to_le32(i);
	}

	cmd_data->flags = cpu_to_le32(flags);

out:
	*prev_sibling_pptr = prev_sibling;
	*next_sibling_pptr = next_sibling;

	return status;
}

static void
nse_dump_aqc_del_node_one(struct nse_hw *hw,
			  struct nse_aqc_qos_sch_del_node_one *cmd_data)
{
	u32 i, cnt;

	nse_info(hw, "issue aq-cmd: NSE_AQ_OPC_QOS_SCH_DEL_NODE_ONE, cmd_data:");

	nse_info(hw, "\t parent_tnid=%d", le32_to_cpu(cmd_data->parent_tnid));
	nse_info(hw, "\t parent_suid=%d", le32_to_cpu(cmd_data->parent_suid));
	nse_info(hw, "\t parent_logic_idx_in_su=%d",
		 le32_to_cpu(cmd_data->parent_logic_idx_in_su));
	nse_info(hw, "\t flags=%X", le32_to_cpu(cmd_data->flags));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_DEL_CHILD_SE=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_DEL_CHILD_SE));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_SUGGEST_PREV_SIBLING_TNID=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_SUG_PREV_SIBLING_TNID));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_SUGGEST_NEXT_SIBLING_TNID=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_SUG_NEXT_SIBLING_TNID));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_LEAF=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_LEAF));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_PREV_SE=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_PREV_SE));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_NEXT_SE=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_NEXT_SE));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_NEED_LOCK_PARENT_SE=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_NEED_LOCK_PARENT_SE));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_NEED_LOCK_PREV_SE=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_NEED_LOCK_PREV_SE));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_DEL_CHILD_SE_POS_HEAD=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_DEL_CHILD_SE_POS_HEAD));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_DEL_CHILD_SE_POS_MIDDLE=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_DEL_CHILD_SE_POS_MIDDLE));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_DEL_CHILD_SE_POS_TAIL=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_DEL_CHILD_SE_POS_TAIL));
	nse_info(hw, "\t\t DEL_NODE_ONE_FLAG_SU_BECOME_EMPTY=%d",
		 !!(le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_SU_BECOME_EMPTY));
	nse_info(hw, "\t child_tnid=%d", le32_to_cpu(cmd_data->child_tnid));
	nse_info(hw, "\t prev_sibling_tnid=%d",
		 le32_to_cpu(cmd_data->prev_sibling_tnid));
	nse_info(hw, "\t next_sibling_tnid=%d",
		 le32_to_cpu(cmd_data->next_sibling_tnid));
	nse_info(hw, "\t prev_se=%d", le32_to_cpu(cmd_data->prev_se));
	nse_info(hw, "\t next_se=%d", le32_to_cpu(cmd_data->next_se));

	cnt = le32_to_cpu(cmd_data->remain_sib_tail_child_se_cnt);
	nse_info(hw, "\t remain_sib_tail_child_se_cnt=%d", cnt);
	for (i = 0; i < cnt; i++)
		nse_info(hw, "\t\t se=%d, new_ptr=%d, new_idx=%d",
			 le32_to_cpu(cmd_data->remain_sib_tail_child_se[i]),
			 le32_to_cpu(cmd_data->remain_sib_tail_child_se_new_ptr[i]),
			 le32_to_cpu(cmd_data->remain_sib_tail_child_se_new_idx[i]));

	cnt = le32_to_cpu(cmd_data->remain_leaf_sib_qid2lnid_cnt);
	nse_info(hw, "\t remain_leaf_sib_qid2lnid_cnt=%d", cnt);
	for (i = 0; i < cnt; i++)
		nse_info(hw, "\t\t qid2lnid=%d, new_ptr=%d, new_idx=%d",
			 le32_to_cpu(cmd_data->remain_leaf_sib_qid2lnid[i]),
			 le32_to_cpu(cmd_data->remain_leaf_sib_qid2lnid_new_ptr[i]),
			 le32_to_cpu(cmd_data->remain_leaf_sib_qid2lnid_new_idx[i]));

	if ((le32_to_cpu(cmd_data->flags) & NODE_ONE_FLAG_LEAF))
		nse_info(hw, "\t leaf_qid2lnid=%d, qid=%d, qid_type=%d",
			 le32_to_cpu(cmd_data->leaf_qid2lnid),
			 le16_to_cpu(cmd_data->qid),
			 le16_to_cpu(cmd_data->qid_type));
}

static int
nse_sched_aqc_del_node_one(struct nse_hw *hw,
			   struct nse_aqc_qos_sch_del_node_one *cmd_data)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_QOS,
			      NSE_AQ_OPC_QOS_SCH_DEL_NODE_ONE);
	nse_fill_dflt_aq_common_hdr(hw, &cmd_data->hdr, NSE_VSI_INVAL_ID);

	if (hw->debug_mask & NSE_DBG_SCHED_AQC)
		nse_dump_aqc_del_node_one(hw, cmd_data);

	return nse_aq_send_cmd(hw, &desc, cmd_data, sizeof(*cmd_data));
}

static void nse_sched_del_one_node(struct nse_hw *hw,
				   struct nse_sched_node *parent,
				   struct nse_sched_node *node,
				   struct nse_aqc_qos_sch_del_node_one *cmd_data)
{
	struct nse_sched_node *prev_sibling = NULL, *next_sibling = NULL;
	struct nse_sched_node *dummy = NULL;
	bool already_unlinked = false;
	int status;

	if (nse_sched_no_need_to_del_hw_node(hw))
		goto delete_sw_node;

	/* fill in cmd data for deleting a HW-node
	 *  (an inter-node, should without any children at this moment)
	 */
	status = nse_sched_fill_cmd_data_del_unlink_node(hw, cmd_data, parent,
							 node->tnid, &dummy,
							 &prev_sibling,
							 &next_sibling,
							 false);
	if (status) {
		/* skip aq-cmd to del HW-node, but just del SW-node */
		nse_err_s(hw, status,
			  "FAIL: sched_fill_cmd_data_del_unlink_node()");
		if (node == dummy)
			already_unlinked = true;
		goto delete_sw_node;
	}

	already_unlinked = true;

	/* issue aq-cmd: NSE_AQ_OPC_QOS_SCH_DEL_NODE_ONE */
	status = nse_sched_aqc_del_node_one(hw, cmd_data);
	if (status)
		nse_err_s(hw, status, "FAIL: sched_aqc_del_node_one()");

delete_sw_node:
	nse_sched_del_one_sw_node(hw, parent, node, already_unlinked);
}

static void nse_free_sched_node(struct nse_hw *hw, struct nse_sched_node *node,
				struct nse_aqc_qos_sch_del_node_one *cmd_data)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	bool cmd_data_alloc_internally = false;
	struct nse_sched_node *parent, *child;
	struct list_head *child_ptr, *tmp;

	nse_debug(hw, NSE_DBG_SCHED,
		  "[%s]node: tnid=%d, layer_id=%d, parent_tnid=%d",
		  __func__, node->tnid, node->layer_id,
		  node->parent ? node->parent->tnid : 0);

	if (!cmd_data) {
		cmd_data_alloc_internally = true;
		cmd_data = rte_zmalloc(NULL, sizeof(*cmd_data), 0);
		if (!cmd_data) {
			nse_sched_del_one_sw_node(hw, node->parent, node, false);
			return;
		}
	}

	if (!list_empty(&node->direct_children_list)) {
		list_for_each_prev_safe(child_ptr, tmp, &node->direct_children_list) {
			child = list_entry(child_ptr, struct nse_sched_node, direct_sibling);
			nse_free_sched_node(hw, child, cmd_data);
		}
	}

	/* At this moment, I don't have any children. */

	parent = node->parent;

	/* root has no parent */
	if (parent) {
		if (node->layer_id >= si->layer_id_sw_entry_point &&
		    node->layer_id != si->layer_id_leaf) {
			nse_sched_del_one_node(hw, parent, node, cmd_data);
		} else if (node->layer_id == si->layer_id_leaf) {
			nse_sched_del_one_sw_node(hw, parent, node, false);
		} else if (node->layer_id < si->layer_id_sw_entry_point) {
			/* for initial-nodes, we only delete its SW-nodes */
			nse_sched_del_one_sw_node(hw, parent, node, false);
		}
	} else {
		/* for SW-root-node, deallocate it directly */
		rte_free(node);
	}

	if (cmd_data_alloc_internally)
		rte_free(cmd_data);
}

static int nse_sched_init_port(struct nse_hw *hw)
{
	struct nse_sched_info *si = &hw->port_info->sched_info;
	int status;

	nse_ftrace(hw, NSE_DBG_SCHED);

	nse_sched_init_factor_tbl(hw);

	nse_init_lock(&si->sched_lock);

	status = nse_sched_init_sw_initial_tree(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL: sched_init_sw_initial_tree()");
		goto out;
	}

	status = nse_sched_init_determine_initial_nodes(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL: sched_init_determine_tc_nodes()");
		goto out;
	}

	/* set port node pir according to current PHY speed */
	status = nse_sched_set_port_node_pir(hw);
	if (status)
		nse_warn(hw, "WARN: sched_set_port_node_pir()");

	si->sched_state = NSE_SCHED_STATE_READY;
	status = NSE_SUCCESS;

out:
	if (status && si->root) {
		nse_free_sched_node(hw, si->root, NULL);
		si->root = NULL;
	}

	return status;
}

int nse_sched_init(struct nse_hw *hw)
{
	int status;

	nse_ftrace(hw, NSE_DBG_SCHED);

	status = nse_sched_set_bypass(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL: sched_set_bypass()");
		return status;
	}

	status = nse_sched_init_layers_info(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL: sched_init_layers_info()");
		return status;
	}

	status = nse_sched_aqc_pf_init(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL: sched_aqc_pf_init()");
		return status;
	}

	status = nse_sched_init_port(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL: sched_init_port()");
		return status;
	}

	return NSE_SUCCESS;
}

static void nse_sched_clear_tx_topo(struct nse_hw *hw)
{
	struct nse_sched_info *si;

	if (!hw || !hw->port_info)
		return;

	si = &hw->port_info->sched_info;
	if (si->root) {
		nse_free_sched_node(hw, si->root, NULL);
		si->root = NULL;
	}
}

static void nse_sched_clear_port(struct nse_hw *hw)
{
	struct nse_sched_info *si;

	if (!hw || !hw->port_info)
		return;

	si = &hw->port_info->sched_info;
	if (si->sched_state != NSE_SCHED_STATE_READY)
		return;

	nse_ftrace(hw, NSE_DBG_SCHED);

	si->sched_state = NSE_SCHED_STATE_INIT;

	nse_acquire_lock(&si->sched_lock);
	nse_sched_clear_tx_topo(hw);
	memset(si->tc_nodes, 0, sizeof(si->tc_nodes));
	nse_release_lock(&si->sched_lock);
}

static void nse_sched_clear_layers_info(struct nse_hw *hw)
{
	struct nse_sched_info *si;

	if (!hw || !hw->port_info)
		return;

	si = &hw->port_info->sched_info;
	si->layers_num = 0;
	memset(si->layers_info, 0, sizeof(si->layers_info));

	si->layer_id_sw_entry_point = 0;
	si->layer_id_vsi = 0;
	si->layer_id_qgrp = 0;
	si->layer_id_leaf = 0;

	memset(si->max_children, 0, sizeof(si->max_children));
}

void nse_sched_cleanup_all(struct nse_hw *hw)
{
	if (!hw || !hw->port_info)
		return;

	nse_ftrace(hw, NSE_DBG_SCHED);

	nse_sched_clear_port(hw);
	nse_sched_clear_layers_info(hw);
}
