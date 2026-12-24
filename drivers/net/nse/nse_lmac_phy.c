/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_devids.h"
#include "nse_type.h"
#include "nse_logs.h"
#include "nse_common.h"

static int
nse_aq_lmac_get_basic_cfg(struct nse_hw *hw,
			  struct nse_aqc_lmac_get_set_basic_cfg *basic_cfg)
{
	struct nse_aq_desc desc;

	memset(basic_cfg, 0, sizeof(*basic_cfg)); /* basic_cfg->rw = 0 for read */

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY,
			      NSE_AQ_OPC_LMAC_GET_SET_BASIC_CFG);
	nse_fill_dflt_aq_common_hdr(hw, &basic_cfg->hdr, NSE_VSI_INVAL_ID);

	return nse_aq_send_cmd(hw, &desc, basic_cfg, sizeof(*basic_cfg));
}

static int
nse_aq_lmac_set_basic_cfg(struct nse_hw *hw,
			  struct nse_aqc_lmac_get_set_basic_cfg *basic_cfg)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY,
			      NSE_AQ_OPC_LMAC_GET_SET_BASIC_CFG);
	nse_fill_dflt_aq_common_hdr(hw, &basic_cfg->hdr, NSE_VSI_INVAL_ID);

	basic_cfg->rw = 1; /* for write */
	return nse_aq_send_cmd(hw, &desc, basic_cfg, sizeof(*basic_cfg));
}

static int nse_lmac_type1_set_basic_cfg(struct nse_hw *hw)
{
	struct nse_aqc_lmac_get_set_basic_cfg_type1 *cfg_type1;
	struct nse_aqc_lmac_get_set_basic_cfg basic_cfg;
	int status = NSE_SUCCESS;
	u32 val;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	status = nse_aq_lmac_get_basic_cfg(hw, &basic_cfg);
	if (status) {
		nse_err_s(hw, status, "FAIL: aq_lmac_get_basic_cfg()");
		return status;
	}

	cfg_type1 = &basic_cfg.cfg_type1;

	/* adjust register setting below */

	/**************
	 * lmac_tx_cfg
	 **************/
	val = le32_to_cpu(cfg_type1->lmac_tx_cfg);
	val &= ~LMAC_TYPE1_TX_CFG_CS;	/* databook suggest not set 1 in 100G mode */

	if (hw->hw_conf.hw_platform == NSE_HW_PLATFORM_ASIC) {
		/* let firmware set SS field */
		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "init SS=0x%X on ASIC", LMAC_TYPE1_TX_CFG_SS(val));
	} else {
		val &= ~LMAC_TYPE1_TX_CFG_SS_M;
		val |= LMAC_TYPE1_TX_CFG_SS_1_G;
		nse_debug(hw, NSE_DBG_LMAC_PHY, "use LMAC_TYPE1_TX_CFG_SS_1_G for FPGA");
	}

	val &= ~LMAC_TYPE1_TX_CFG_SARC_M;
	/* we set JD, even we don't transmit 16383 that large packet */
	val |= LMAC_TYPE1_TX_CFG_JD;

	/* IFP, IPG, ISR, ISM, DDIC - keep them reset default 0 */

	val |= LMAC_TYPE1_TX_CFG_TE;

	cfg_type1->lmac_tx_cfg = cpu_to_le32(val);

	/**************
	 * lmac_rx_cfg
	 **************/
	val = le32_to_cpu(cfg_type1->lmac_rx_cfg);

	/* GPSL as reset 0, because we set JE=1 */
	/* HDSMS as reset 0, because we don't use this feature */
	/* S2KP as reset 0, because we set JE=1 */
	if (hw->devargs.loopback_mode == NSE_LOOPBACK_MODE_LMAC)
		val |= LMAC_TYPE1_RX_CFG_LM;
	else
		val &= ~LMAC_TYPE1_RX_CFG_LM;

	/* IPC as reset 0, because we don't use this feature */

	/* JE=1, WD=0, GPSLICE=0 --- allow 10240 */
	val |= LMAC_TYPE1_RX_CFG_JE;
	val &= ~(LMAC_TYPE1_RX_CFG_WD | LMAC_TYPE1_RX_CFG_GPSLCE);

	/* USP, SPEN - keep them reset default 0 */

	val &= ~LMAC_TYPE1_RX_CFG_DCRCC;
	val |= LMAC_TYPE1_RX_CFG_CST | LMAC_TYPE1_RX_CFG_ACS;
	val |= LMAC_TYPE1_RX_CFG_RE;

	cfg_type1->lmac_rx_cfg = cpu_to_le32(val);

	/**************
	 * lmac_pkt_filter
	 **************/
	val = LMAC_TYPE1_PKT_FLT_PCF_FWD_ALL_BUT_FC;
	val |= LMAC_TYPE1_PKT_FLT_PM;
	val |= LMAC_TYPE1_PKT_FLT_PR;

	cfg_type1->lmac_pkt_filter = cpu_to_le32(val);

	/**************
	 * lmac_wd_timeout
	 **************/

	cfg_type1->lmac_wd_timeout = 0;

	/**************
	 * push all the register setting again.
	 **************/
	cfg_type1->flags = cpu_to_le32(LMAC_TYPE1_BASIC_CFG_FLAGS_ALL);

	status = nse_aq_lmac_set_basic_cfg(hw, &basic_cfg);
	if (status)
		nse_err_s(hw, status, "FAIL: nse_aq_lmac_set_basic_cfg()");

	return status;
}

static int
nse_lmac_set_basic_cfg(struct nse_hw *hw)
{
	int status = NSE_SUCCESS;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE) {
		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "\tMoonstone doesn't need lmac_set_basic_cfg, do later aq_eth_set_link_ms");
		return status;
	}

	if (hw->hw_conf.hw_lmac_type == NSE_HW_LMAC_TYPE_1)
		status = nse_lmac_type1_set_basic_cfg(hw);
	else
		nse_info(hw, "[%s]SW leave all up to FW", __func__);

	return status;
}

static void
nse_ephy_reset_info(struct nse_hw *hw, bool reset_raw_bytes_info)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;

	ephy_info->is_supported_mod = false;
	ephy_info->mod_supported_link_speeds = 0;
	ephy_info->mod_supported_link_types = 0;
	ephy_info->mod_media_type = 0;
	ephy_info->mod_supported_fec = FEC_OFF;
	ephy_info->mod_an_supported = false;

	if (reset_raw_bytes_info) {
		ephy_info->raw_bytes_info.valid = false;
		ephy_info->raw_bytes_info.ethtool_modinfo_type = 0;
		ephy_info->raw_bytes_info.ethtool_modinfo_eeprom_len = 0;
	}

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_EPHY_FTYPE)
		memset(&ephy_info->ftype_info, 0, sizeof(ephy_info->ftype_info));
	else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP)
		memset(&ephy_info->sfp_info, 0, sizeof(ephy_info->sfp_info));
	else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP)
		memset(&ephy_info->qsfp_info, 0, sizeof(ephy_info->qsfp_info));
}

static char *fec_str(u32 fec)
{
	static char str_buf[256] = {0};
	int cur_loc = 0;

	cur_loc += sprintf(str_buf + cur_loc, "fec encoding:");

	if (fec == FEC_NONE) {
		cur_loc += sprintf(str_buf + cur_loc, "NONE");
	} else {
		if (fec & FEC_AUTO)
			cur_loc += sprintf(str_buf + cur_loc, "AUTO,");
		if (fec & FEC_RS)
			cur_loc += sprintf(str_buf + cur_loc, "RS,");
		if (fec & FEC_BASER)
			cur_loc += sprintf(str_buf + cur_loc, "BASER,");
		if (fec & FEC_OFF)
			cur_loc += sprintf(str_buf + cur_loc, "OFF");
	}

	return str_buf;
}

static void nse_lp_req_fec_from_user(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	u32 req_fec_from_user;

	if (lpinfo->nic_type != NSE_NIC_TYPE_SFP && lpinfo->nic_type != NSE_NIC_TYPE_QSFP)
		return;

	if (hw->devargs.req_fec_from_user == 0)
		req_fec_from_user = FEC_OFF;
	else if (hw->devargs.req_fec_from_user == 2)
		req_fec_from_user = FEC_RS;
	else if (hw->devargs.req_fec_from_user == 3)
		req_fec_from_user = FEC_BASER;
	else
		req_fec_from_user = FEC_AUTO | FEC_RS | FEC_BASER | FEC_OFF;

	lpinfo->req_fec_from_user &= req_fec_from_user;

	nse_debug(hw, NSE_DBG_LMAC_PHY,
		  "lpinfo: req_fec_from_user=0x%X(%s), devargs.req_fec_from_user=0x%X(%s)",
		  lpinfo->req_fec_from_user, fec_str(lpinfo->req_fec_from_user),
		  req_fec_from_user, fec_str(req_fec_from_user));
}

static int
nse_lmac_phy_init_early_am(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;

	if (hw->hw_conf.hw_platform == NSE_HW_PLATFORM_ASIC) {
		if (hw->device_id == NSE_DEV_ID_AMBER_FDBTACXX ||
		    hw->device_id == NSE_DEV_ID_AMBER_FDBTACRX) {
			lpinfo->nic_type = NSE_NIC_TYPE_QSFP;
		} else if (hw->device_id == NSE_DEV_ID_AMBER_DDATACRX ||
			   hw->device_id == NSE_DEV_ID_AMBER_DDATAIRX ||
			   hw->device_id == NSE_DEV_ID_AMBER_FQATACRX ||
			   hw->device_id == NSE_DEV_ID_AMBER_DQATACXX) {
			lpinfo->nic_type = NSE_NIC_TYPE_SFP;
		} else {
			nse_err(hw, "[%s]BAD: unknown device_id=%X",
				__func__, hw->device_id);
			return NSE_ERR_NOT_SUP;
		}
	} else { /* FPGA */
		lpinfo->nic_type = NSE_NIC_TYPE_1000BASE_T;
		lpinfo->static_flags = LMAC_PHY_STATIC_FLAG_USE_TEST_PHY |
				       LMAC_PHY_STATIC_FLAG_EPHY_FTYPE;
	}

	lpinfo->an_info.an_supported = true;
	lpinfo->an_info.an_enabled = true;

	if (hw->devargs.force_ephy_ftype)
		lpinfo->static_flags |= LMAC_PHY_STATIC_FLAG_EPHY_FTYPE;
	if (hw->devargs.loopback_mode)
		lpinfo->static_flags |= LMAC_PHY_STATIC_FLAG_EPHY_FTYPE |
					LMAC_PHY_STATIC_FLAG_CONSIDER_ALWAYS_LINK_UP;

	if (lpinfo->nic_type == NSE_NIC_TYPE_SFP) {
		if (hw->device_id == NSE_DEV_ID_AMBER_DQATACXX) {
			/* 10GbaseR */
			lpinfo->supported_link_types = NSE_ETH_LINK_TYPE_10GBASER;
			lpinfo->supported_link_speeds = NSE_ETH_LINK_SPEED_10GB;
			lpinfo->supported_fec = FEC_BASER | FEC_OFF; /* 10G */
			lpinfo->req_link_types = NSE_ETH_LINK_TYPE_10GBASER;
			lpinfo->req_link_speeds = NSE_ETH_LINK_SPEED_10GB;
		} else {
			/* 25GbaseR */
			lpinfo->supported_link_types = NSE_ETH_LINK_TYPE_25GBASER |
						       NSE_ETH_LINK_TYPE_10GBASER;
			lpinfo->supported_link_speeds = NSE_ETH_LINK_SPEED_25GB |
							NSE_ETH_LINK_SPEED_10GB;
			lpinfo->supported_fec = FEC_RS | FEC_BASER | FEC_OFF; /* 25G */
			lpinfo->req_link_types = NSE_ETH_LINK_TYPE_25GBASER;
			lpinfo->req_link_speeds = NSE_ETH_LINK_SPEED_25GB;
		}

		lpinfo->supported_media_types = MEDIA_FIBER | MEDIA_DAC;
		lpinfo->req_fec_from_user = FEC_AUTO | lpinfo->supported_fec;
		lpinfo->req_fec_cur = FEC_NONE;
		lpinfo->ephy_info.ephy_type = NSE_EPHY_TYPE_SFP;
	} else if (lpinfo->nic_type == NSE_NIC_TYPE_QSFP) {
		lpinfo->supported_link_types = NSE_ETH_LINK_TYPE_100GBASER4 |
					       NSE_ETH_LINK_TYPE_40GBASER4 |
					       NSE_ETH_LINK_TYPE_25GBASER |
					       NSE_ETH_LINK_TYPE_10GBASER;
		lpinfo->supported_link_speeds = NSE_ETH_LINK_SPEED_100GB |
						NSE_ETH_LINK_SPEED_40GB |
						NSE_ETH_LINK_SPEED_25GB |
						NSE_ETH_LINK_SPEED_10GB;
		lpinfo->supported_fec = FEC_RS | FEC_BASER | FEC_OFF; /* 100G */
		lpinfo->supported_media_types = MEDIA_FIBER | MEDIA_DAC;
		lpinfo->req_link_types = NSE_ETH_LINK_TYPE_100GBASER4; /* initial */
		lpinfo->req_link_speeds = NSE_ETH_LINK_SPEED_100GB; /* initial */
		lpinfo->req_fec_from_user = FEC_AUTO | lpinfo->supported_fec;
		lpinfo->req_fec_cur = FEC_NONE;
		lpinfo->ephy_info.ephy_type = NSE_EPHY_TYPE_QSFP;
	} else if (lpinfo->nic_type == NSE_NIC_TYPE_1000BASE_T) {
		lpinfo->an_info.an_supported = false;
		lpinfo->an_info.an_enabled = false;
		lpinfo->supported_link_types = NSE_ETH_LINK_TYPE_1GBASET;
		/* lmac does not support 10MB,100MB */
		lpinfo->supported_link_speeds = NSE_ETH_LINK_SPEED_1000MB;
		lpinfo->supported_fec = FEC_OFF;
		lpinfo->supported_media_types = MEDIA_BASET;
		lpinfo->req_link_types = NSE_ETH_LINK_TYPE_1GBASET;
		lpinfo->req_link_speeds = NSE_ETH_LINK_SPEED_1000MB;
		lpinfo->req_fec_from_user = FEC_OFF;
		lpinfo->req_fec_cur = FEC_OFF;
		lpinfo->ephy_info.ephy_type = NSE_EPHY_TYPE_GEN_1G;
	} else {
		nse_err(hw,
			"[%s]BAD: nic_type=%d not impl yet, or device_id=%X not identified",
			__func__, lpinfo->nic_type, hw->device_id);

		return NSE_ERR_NOT_IMPL;
	}

	nse_lp_req_fec_from_user(hw);

	nse_ephy_reset_info(hw, true);

	return NSE_SUCCESS;
};

static int
nse_lmac_phy_init_early_ms(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;

	lpinfo->nic_type = NSE_NIC_TYPE_QSFP;

	if (hw->func_caps.supported_link_types_speeds_from_fw) {
		lpinfo->supported_link_speeds = hw->func_caps.supported_link_speeds;
		lpinfo->supported_link_types = hw->func_caps.supported_link_types;
	} else {
		nse_err(hw,
			"Moonstone rely link_types_speeds told by FW, but FW does not tell");
		return NSE_ERR_FW_API_VER;
	}

	if (lpinfo->supported_link_speeds != NSE_ETH_LINK_SPEED_200GB &&
	    lpinfo->supported_link_speeds != NSE_ETH_LINK_SPEED_400GB) {
		nse_err(hw,
			"Moonstone link_speeds(0x%X) is NOT 200GB or 400GB",
			lpinfo->supported_link_speeds);
		return NSE_ERR_FW_API_VER;
	}

	if (lpinfo->supported_link_types != NSE_ETH_LINK_TYPE_200GBASER4 &&
	    lpinfo->supported_link_types != NSE_ETH_LINK_TYPE_400GBASER4) {
		nse_err(hw,
			"Moonstone link_types(0x%lX) is NOT 200GB(0x10000) or 400GB(0x400000)",
			lpinfo->supported_link_types);
		return NSE_ERR_FW_API_VER;
	}

	lpinfo->static_flags = LMAC_PHY_STATIC_FLAG_EPHY_FTYPE;

	lpinfo->an_info.an_supported = false;
	lpinfo->an_info.an_enabled = false;

	if (lpinfo->supported_link_speeds == NSE_ETH_LINK_SPEED_200GB) {
		lpinfo->req_link_speeds = NSE_ETH_LINK_SPEED_200GB;
		lpinfo->req_link_types = NSE_ETH_LINK_TYPE_200GBASER4;
	} else {
		lpinfo->req_link_speeds = NSE_ETH_LINK_SPEED_400GB;
		lpinfo->req_link_types = NSE_ETH_LINK_TYPE_400GBASER4;
	}

	lpinfo->supported_fec = FEC_RS; /* 200G/400G not support _OFF */
	lpinfo->supported_media_types = (MEDIA_FIBER | MEDIA_DAC);
	lpinfo->req_fec_from_user = FEC_RS; /* ms: not add _AUTO */
	lpinfo->req_fec_cur = FEC_RS;

	lpinfo->ephy_info.ephy_type = NSE_EPHY_TYPE_QSFP;

	nse_ephy_reset_info(hw, true);

	return NSE_SUCCESS;
}

int nse_lmac_phy_init_early(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	int status;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	nse_init_lock(&lpinfo->mtx);

	lpinfo->req_link_speed_from_user = NSE_ETH_LINK_SPEED_UNKNOWN;
	lpinfo->req_link_types_from_user = NSE_ETH_LINK_TYPE_UNKNOWN;

	/* init lmac_phy_info RO fields */
	if (hw->mac_type == NSE_MAC_TYPE_AMBER) {
		status = nse_lmac_phy_init_early_am(hw);
	} else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE) {
		status = nse_lmac_phy_init_early_ms(hw);
	} else {
		status = NSE_ERR_NOT_SUP;
		nse_err(hw, "[%s]BAD: unsupported mac_type=%d",
			__func__, hw->mac_type);
	}

	if (status) {
		nse_err_s(hw, status, "FAIL to init lmac_phy_info");
		return status;
	}

	lpinfo->poll_link_info_prev = rte_get_timer_cycles();
	lpinfo->poll_link_info_period = LMAC_PHY_POLL_LINK_INFO_PERIOD;
	lpinfo->link_down_retry_whole_subtask_prev = rte_get_timer_cycles();

	if (lpinfo->an_info.an_enabled)
		lpinfo->link_down_retry_whole_subtask_period =
			LMAC_PHY_RETRY_WHOLE_SUBTASK_PERIOD;
	else
		lpinfo->link_down_retry_whole_subtask_period =
			LMAC_PHY_RETRY_WHOLE_SUBTASK_PERIOD_SHORT;

	/* also set in nse_init_pf_dcb() */
	lpinfo->fc_info.current_mode = NSE_FC_LFC_FULL;
	lpinfo->fc_info.req_mode = NSE_FC_LFC_FULL;
	lpinfo->fc_info.autoneg_lfc = true;

	/* enable jumbo frame support at MAC level */
	status = nse_lmac_set_basic_cfg(hw);
	if (status) {
		nse_err_s(hw, status, "FAIL: lmac_set_basic_cfg()");
		return status;
	}

	/* let serv_tmr and serv_task started in probe() to run subtask and handle this flags */
	lpinfo->dyn_flags = LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS |
			/* if ephy not ready, then would not start_link_or_an */
			    LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN |
			    LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;

	return NSE_SUCCESS;
}
