/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_SCHED_H_
#define _NSE_SCHED_H_

enum nse_sched_layer_id {
	NSE_SCHED_LAYER_ID_ROOT = 0,
	NSE_SCHED_LAYER_ID_PORT,
	NSE_SCHED_LAYER_ID_TC,
	NSE_SCHED_LAYER_ID_INITIAL_LAYER_MAX,
};

struct nse_sched_rl_factor {
	u16 factor_idx;
	u16 factor_int;
	u16 factor_df_int;
	u16 factor_df_df;
};

#define NSE_SCH_LAYER_MAX_CHILD_NUM_1	1 /* only used in initial-tree */
#define NSE_SCH_LAYER_MAX_CHILD_NUM_2	2 /* only used in initial-tree */
#define NSE_SCH_LAYER_MAX_CHILD_NUM_4	4 /* only used in initial-tree */
#define NSE_SCH_LAYER_MAX_CHILD_NUM_8	8
#define NSE_SCH_LAYER_MAX_CHILD_NUM_16	16
/* indicate this layer is sw_entry_point_layer */
#define NSE_SCHED_LAYER_FLAG_SW_ENTRY_POINT	0x1

#define NSE_SCHED_ROLE_NONE		0x0
#define NSE_SCHED_ROLE_VSI		0x1
#define NSE_SCHED_ROLE_QGRP		0x2
#define NSE_SCHED_ROLE_LEAF		0x4
#define NSE_SCHED_ROLE_SW_ENTRY		0x8 /* this layer is sw_entry_point_layer */

#define NSE_SCHED_FACTOR_TBL_LEN	4000
#define NSE_SCHED_NODE_FLAG_INITIAL_NODE	0x1

/* NSE_SCHED_FACTOR_TBL_LEN == NSE_SCH_NODE_PARAM_PIR_CIR_MAX_VAL, **MUST** sync change */
#define NSE_SCH_NODE_PARAM_PIR_CIR_MIN_VAL	1
#define NSE_SCH_NODE_PARAM_PIR_CIR_MAX_VAL	4000

#define NSE_TXSCHED_GET_NODE_TNID(x)		((x)->tnid)

static inline bool is_forward_twin(u32 prev_tnid, u32 next_tnid)
{
	/* not node-0 in SE */
	if (prev_tnid & 0x1)
		return false;

	/* not node-1 in SE */
	if (!(next_tnid & 0x1))
		return false;

	/* not twins in same SE */
	if ((prev_tnid + 1) != next_tnid)
		return false;

	return true;
}

int nse_sched_init(struct nse_hw *hw);
void nse_sched_clear_port(struct nse_hw *hw);
void nse_sched_cleanup_all(struct nse_hw *hw);

struct nse_sched_node *nse_sched_get_tc_node(struct nse_sched_info *si, u8 tc);
int
nse_sched_cfg_vsi(struct nse_sched_info *si, struct nse_sched_node *tc_node,
		  u16 vsi_handle, u8 tc, u16 maxqs, u8 owner, bool enable);
int
nse_sched_rm_vsi_cfg(struct nse_hw *hw, u16 vsi_handle, u8 owner);

int nse_dis_vsi_tx_ring(struct nse_ring *tx_ring, u16 vsi_handle, u8 tc,
			u16 q_handle, u32 q_tnid);
int nse_ena_vsi_tx_ring(struct nse_ring *tx_ring, u16 vsi_handle, u8 tc,
			u32 *leaf_node_tnid);

#endif /* _NSE_SCHED_H_ */
