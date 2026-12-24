/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_COMMON_H_
#define _NSE_COMMON_H_

struct rte_eth_dev;

#define NSE_RESET_WAIT_FLAG_WAIT_FRTRIG		BIT(0)
/*
 * WAIT_FWMNG is meaningful for high reset only. Waiting for it after any
 * other reset type may hang the software, so set this flag only when the
 * reset is known to be a high reset.
 */
#define NSE_RESET_WAIT_FLAG_WAIT_FWMNG		BIT(1)
#define NSE_RESET_WAIT_FLAG_WAIT_ST_MNG		BIT(2)
#define NSE_RESET_WAIT_FLAG_WAIT_ST_PEC		BIT(3)

void nse_fill_dflt_aq_common_hdr(struct nse_hw *hw,
				 struct nse_aqc_generic_common_hdr *hdr,
				 u16 vsi_abs_id);
bool nse_check_sq_alive(struct nse_hw *hw, struct nse_aqm_ring *sq);
int nse_aq_send_cmd(struct nse_hw *hw, struct nse_aq_desc *desc,
		    void *buf, u16 buf_size);
int nse_init_adminq(struct nse_hw *hw);
void nse_shutdown_adminq(struct nse_hw *hw, bool drv_unloading);
int nse_clean_rq_elem(struct nse_hw *hw, struct nse_rq_event_info *e,
		      u16 *pending);
int nse_aq_manage_mac_write(struct nse_hw *hw, const u8 *addr,
			    u16 wflags, u8 wol_mpe);
int nse_aq_psr_set_ctrl(struct nse_hw *hw,
			struct nse_aqc_psr_set_ctrl *cmd_buf);
int nse_init_hw(struct nse_hw *hw);
void nse_deinit_hw(struct nse_hw *hw);

bool nse_is_hw_static_fea_set(struct nse_hw *hw, unsigned int f);
int nse_init_hw_conf(struct nse_hw *hw);
bool nse_is_fw_fea_set(struct nse_hw *hw, unsigned int f);
int nse_init_fw_conf(struct nse_hw *hw);

int nse_lmac_phy_init_early(struct nse_hw *hw);
void nse_lmac_phy_prepare_for_reset(struct nse_hw *hw,
				    enum nse_reset_req reset_type);
int nse_lmac_phy_rebuild(struct nse_hw *hw, enum nse_reset_req reset_type);

int nse_init_pf(struct nse_pf *pf);
void nse_deinit_pf(struct nse_pf *pf);

int nse_reset(struct nse_hw *hw, enum nse_reset_req req);
int nse_reset_wait_complete(struct nse_hw *hw, unsigned int wait_flags);
bool nse_is_reset_any_state_set(struct nse_hw *hw);
bool nse_is_reset_in_progress(struct nse_hw *hw);
bool nse_is_high_reset_in_progress(struct nse_hw *hw);
void nse_clear_reset_all_state(struct nse_hw *hw);
void nse_clear_reset_in_progress_state(struct nse_hw *hw);
void nse_high_reset_detect_on_oicr_core_reset(struct nse_hw *hw);
void nse_high_reset_detect_fwmng_rsp(struct nse_hw *hw);

void nse_replay_pre_init(struct nse_hw *hw, enum nse_reset_req reset_type);
void nse_replay_post(struct nse_hw *hw, enum nse_reset_req reset_type);

void nse_prepare_for_reset(struct nse_pf *pf, enum nse_reset_req reset_type,
			   bool initiate_by_me, bool shutdown_aq);
int nse_rebuild(struct nse_pf *pf, enum nse_reset_req reset_type);
void nse_reset_handle_auto_reset(struct rte_eth_dev *dev);

int nse_switch_rpp_set_bypass(struct nse_hw *hw, bool en,
			      u16 vsi_abs_num, u8 ll_tc_map);

u32 nse_link_covert_to_rte_speed(struct nse_hw *hw, u32 aq_speed);
int nse_lmac_phy_link_info_update(struct nse_hw *hw);

void nse_lmac_phy_handle_event(struct nse_hw *hw,
			       struct nse_rq_event_info *event);
void nse_test_phy_handle_link_event(struct nse_hw *hw,
				    struct nse_rq_event_info *event);
void nse_lmac_phy_subtask(struct nse_pf *pf);

int nse_aq_lmac_read_stats(struct nse_hw *hw,
			   struct nse_aqc_lmac_stats *lmac_stats);
void nse_lmac_stats_type1_raw_2_normalized(struct nse_hw_port_stats *dst,
					   struct nse_aqc_lmac_stats_type1 *raw_lmac_stats);
void nse_lmac_stats_type2_raw_2_normalized(struct nse_hw_port_stats *dst,
					   struct nse_aqc_lmac_stats_type2 *raw_lmac_stats);
int nse_get_pf_stats(struct nse_pf *pf);
int nse_get_vsi_stats(struct nse_vsi *vsi);

static inline void nse_lmac_phy_lock(struct nse_hw *hw)
{
	nse_acquire_lock(&hw->port_info->lmac_phy_info.mtx);
}

static inline void nse_lmac_phy_unlock(struct nse_hw *hw)
{
	nse_release_lock(&hw->port_info->lmac_phy_info.mtx);
}

#endif /* _NSE_COMMON_H_ */
