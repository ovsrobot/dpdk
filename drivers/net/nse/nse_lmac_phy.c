/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <ethdev_driver.h>
#include <rte_random.h>

#include "nse_devids.h"
#include "nse_type.h"
#include "nse_ethdev.h"
#include "nse_logs.h"
#include "nse_common.h"

static int
nse_aq_test_phy_get_link_status(struct nse_hw *hw, u32 *ls, u32 *speed)
{
	struct nse_aq_desc desc;
	int ret;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY,
			      NSE_AQ_OPC_FPGA_PHY_GET_LINK_STATUS);

	desc.param0 = cpu_to_le32(hw->lan_id);

	ret = nse_aq_send_cmd(hw, &desc, NULL, 0);
	if (!ret) {
		*ls = le32_to_cpu(desc.param0);
		*speed = le32_to_cpu(desc.param1);
	}

	return ret;
}

static int
nse_aq_eth_get_link_status(struct nse_hw *hw,
			   struct nse_aqc_eth_get_link_status *lk_sts)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY,
			      NSE_AQ_OPC_ETH_GET_LINK_STATUS);

	memset(lk_sts, 0, sizeof(*lk_sts));
	nse_fill_dflt_aq_common_hdr(hw, &lk_sts->hdr, NSE_VSI_INVAL_ID);

	return nse_aq_send_cmd(hw, &desc, lk_sts, sizeof(*lk_sts));
}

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

static int
nse_test_phy_link_info_update(struct nse_hw *hw)
{
	struct nse_link_info *li;
	u32 ls, speed;
	int status;

	li = &hw->port_info->lmac_phy_info.link_info;
	li->link_status = 0;

	status = nse_aq_test_phy_get_link_status(hw, &ls, &speed);
	if (!status) {
		/* update current link status information */
		li->link_status = ls ? NSE_ETH_LINK_UP : 0;

		switch (speed) {
		case 1:
			li->link_speed = NSE_ETH_LINK_SPEED_10MB;
			break;
		case 2:
			li->link_speed = NSE_ETH_LINK_SPEED_100MB;
			break;
		case 3:
			li->link_speed = NSE_ETH_LINK_SPEED_1000MB;
			break;
		default:
			li->link_speed = NSE_ETH_LINK_SPEED_UNKNOWN;
			break;
		}

		if (li->link_speed != NSE_ETH_LINK_SPEED_1000MB) {
			nse_debug(hw, NSE_DBG_LMAC_PHY,
				  "[%s] test_phy speed=0x%X, not 1000MB, consider link DOWN",
				  __func__, li->link_speed);
			li->link_status = 0;
		}
	}

	return status;
}

int
nse_lmac_phy_link_info_update(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_link_info *li = &lpinfo->link_info;
	struct nse_aqc_eth_get_link_status lk_sts;
	int status;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY_DETAIL);

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_USE_TEST_PHY) {
		status = nse_test_phy_link_info_update(hw);
	} else if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_CONSIDER_ALWAYS_LINK_UP) {
		nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
			  "[%s, %d] mac_type=%d, now consider always link UP and link speed=100G",
			  __func__, __LINE__, hw->mac_type);

		li->link_status = NSE_ETH_LINK_UP;
		li->link_speed = NSE_ETH_LINK_SPEED_100GB;

		status = NSE_SUCCESS;
	} else {
		status = nse_aq_eth_get_link_status(hw, &lk_sts);
		if (!status) {
			li->link_status = le32_to_cpu(lk_sts.link_status);
			li->link_speed = le32_to_cpu(lk_sts.link_speed);
		}
	}

	return status;
}

u32
nse_link_covert_to_rte_speed(struct nse_hw *hw, u32 aq_speed)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	u32 ret = RTE_ETH_SPEED_NUM_NONE;

	switch (aq_speed) {
	case NSE_ETH_LINK_SPEED_10MB:
		ret = RTE_ETH_SPEED_NUM_10M;
		break;
	case NSE_ETH_LINK_SPEED_100MB:
		ret = RTE_ETH_SPEED_NUM_100M;
		break;
	case NSE_ETH_LINK_SPEED_1000MB:
		ret = RTE_ETH_SPEED_NUM_1G;
		break;
	case NSE_ETH_LINK_SPEED_2500MB:
		ret = RTE_ETH_SPEED_NUM_2_5G;
		break;
	case NSE_ETH_LINK_SPEED_5GB:
		ret = RTE_ETH_SPEED_NUM_5G;
		break;
	case NSE_ETH_LINK_SPEED_10GB:
		ret = RTE_ETH_SPEED_NUM_10G;
		break;
	case NSE_ETH_LINK_SPEED_20GB:
		ret = RTE_ETH_SPEED_NUM_20G;
		break;
	case NSE_ETH_LINK_SPEED_25GB:
		ret = RTE_ETH_SPEED_NUM_25G;
		break;
	case NSE_ETH_LINK_SPEED_40GB:
		ret = RTE_ETH_SPEED_NUM_40G;
		break;
	case NSE_ETH_LINK_SPEED_50GB:
		ret = RTE_ETH_SPEED_NUM_50G;
		break;
	case NSE_ETH_LINK_SPEED_100GB:
		ret = RTE_ETH_SPEED_NUM_100G;
		break;
	case NSE_ETH_LINK_SPEED_200GB:
		ret = RTE_ETH_SPEED_NUM_200G;
		break;
	case NSE_ETH_LINK_SPEED_400GB:
	case NSE_ETH_LINK_SPEED_800GB:
		ret = RTE_ETH_SPEED_NUM_400G;
		break;
	case NSE_ETH_LINK_SPEED_UNKNOWN:
	default:
		if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_USE_TEST_PHY)
			ret = RTE_ETH_SPEED_NUM_1G;
		else
			ret = RTE_ETH_SPEED_NUM_UNKNOWN;
		break;
	}

	return ret;
}

static void
nse_lmac_phy_link_info_overwrite(struct nse_hw *hw, bool link_up,
				 u32 link_speed)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_link_info *li = &lpinfo->link_info;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] link_up=%d, link_speed=0x%X",
		  __func__, link_up, link_speed);

	li->link_status = link_up ? NSE_ETH_LINK_UP : 0;
	li->link_speed = link_speed;
}

static void
nse_vsi_link_event(struct nse_hw *hw, struct nse_vsi *vsi, bool link_up)
{
	if (!vsi)
		return;

	if (vsi->type == NSE_VSI_PF) {
		if (hw->link_up != link_up) {
			nse_debug(hw, NSE_DBG_LMAC_PHY,
				  "[%s] notify link_up=%d to stack",
				  __func__, link_up);
			hw->link_up = link_up;

			nse_set_no_poll(hw, true);
		}
	}
}

static int
nse_lmac_phy_link_info_notify(struct nse_hw *hw, bool force)
{
	struct nse_adapter *ad = container_of(hw, struct nse_adapter, hw);
	struct nse_pf *pf = &ad->pf;
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_vsi *vsi;
	struct rte_eth_link rte_link;
	bool old_link, new_link;
	u32 old_link_speed, new_link_speed;
	int ret = 0;

	vsi = pf->main_vsi;
	if (!vsi || !vsi->port_info)
		return -EINVAL;

	old_link = !!(lpinfo->link_info_old.link_status);
	new_link = !!(lpinfo->link_info.link_status);

	old_link_speed = lpinfo->link_info_old.link_speed;
	new_link_speed = lpinfo->link_info.link_speed;

	nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
		  "[%s] old_link=%d, old_speed=0x%X, new_link=%d, new_speed=0x%X, force=%d",
		  __func__, old_link, old_link_speed, new_link, new_link_speed,
		  force);

	/* if the old link up/down and speed is the same as the new */
	if (!force && (new_link == old_link) &&
	    (old_link_speed == new_link_speed))
		return ret;

	nse_debug(hw, NSE_DBG_LMAC_PHY,
		  "[%s] notify: old_link=%d, old_speed=0x%X, new_link=%d, new_speed=0x%X, force=%d",
		  __func__, old_link, old_link_speed, new_link, new_link_speed,
		  force);

	memset(&rte_link, 0, sizeof(rte_link));
	rte_link.link_status = new_link ? RTE_ETH_LINK_UP : RTE_ETH_LINK_DOWN;
	rte_link.link_speed = nse_link_covert_to_rte_speed(hw,
						lpinfo->link_info.link_speed);
	if (new_link) {
		rte_link.link_duplex = RTE_ETH_LINK_FULL_DUPLEX;
		rte_link.link_autoneg = RTE_ETH_LINK_SPEED_FIXED;
	}

	nse_atomic_write_link_status(ad->eth_dev, &rte_link);

	rte_eth_dev_callback_process(ad->eth_dev,
				     RTE_ETH_EVENT_INTR_LSC, NULL);

	lpinfo->prev_notify_link_down = !new_link;

	nse_vsi_link_event(hw, vsi, new_link);

	/* save current link_info as old */
	lpinfo->link_info_old = lpinfo->link_info;

	return ret;
}

void
nse_lmac_phy_handle_event(struct nse_hw *hw, struct nse_rq_event_info *event)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_aqc_lmac_phy_event *evt =
		(struct nse_aqc_lmac_phy_event *)event->msg_buf;
	struct nse_aqc_lmac_phy_event_eth *evt_eth = NULL;
	u32 evt_src = le32_to_cpu(evt->evt_src);
	u32 evt_id;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] enter: lan_id=%d, evt_src=%d",
		  __func__, evt->hdr.lan_id, evt->evt_src);

	nse_lmac_phy_lock(hw);

	if (evt->hdr.lan_id != hw->lan_id) {
		nse_info(hw, "[%s] BAD: evt lan_id=%d is not my lan_id=%d",
			 __func__, evt->hdr.lan_id, hw->lan_id);
		goto out;
	}

	if (evt_src == NSE_AQC_LMAC_PHY_EVT_SRC_ETH) {
		evt_eth = &evt->evt_eth;

		evt_id = le32_to_cpu(evt_eth->evt_id);

		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "[%s] evt_eth, evt_id=%d", __func__, evt_id);

		if (evt_id == NSE_AQC_LMAC_PHY_EVT_ETH_LSC)
			lpinfo->dyn_flags |= LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;
		else
			nse_info(hw, "[%s] unknown evt_eth evt_id=%d",
				 __func__, evt_id);
	} else if (evt_src == NSE_AQC_LMAC_PHY_EVT_SRC_EPHY) {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] evt_ephy", __func__);

		if (nse_is_nic_use_ephy(lpinfo->nic_type))
			lpinfo->dyn_flags |=
				(LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS |
				 LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);
		else
			nse_info(hw,
				 "[%s] bad, nic_type=0x%X does not have ephy but receive evt_ephy",
				 __func__, lpinfo->nic_type);
	} else {
		nse_info(hw, "[%s] unimpl evt_src=%d", __func__, evt_src);
	}

out:
	nse_lmac_phy_unlock(hw);

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] exit", __func__);
}

void
nse_test_phy_handle_link_event(struct nse_hw *hw,
			       struct nse_rq_event_info *event)
{
	nse_aqc_test_phy_lse_t *link_data =
		(nse_aqc_test_phy_lse_t *)event->msg_buf;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	if (link_data->lan_id != hw->lan_id) {
		nse_info(hw,
			 "[%s] not my LSE, my lan_id is %d, but LSE lan_id is %d",
			 __func__, hw->lan_id, link_data->lan_id);
		return;
	}

	hw->port_info->lmac_phy_info.dyn_flags |=
		LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;
}

void
nse_lmac_phy_subtask(struct nse_pf *pf)
{
	struct nse_hw *hw = nse_pf_hw(pf);
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	uint64_t sw_cur_time;
	bool link_status = false;
	bool notify_by_force = false;
	unsigned long random_delta, expect_time;
	int status, ret;

	if (pf->adapter_stopped || nse_is_reset_in_progress(hw))
		return;

	nse_lmac_phy_lock(hw);

	if (lpinfo->dyn_flags)
		nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
			  "[%s] dyn_flags=0x%X", __func__, lpinfo->dyn_flags);

	if (lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NOT_RUN_SUBTASK) {
		nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
			  "[%s] return early because NOT_RUN_SUBTASK flag",
			  __func__);
		goto out;
	}

	lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_UNKNOWN;

	if (lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NEED_FIRST_FORCE_NOTIFY_LINK_DOWN) {
		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "[%s, %d] NEED_FIRST_FORCE_NOTIFY_LINK_DOWN",
			  __func__, __LINE__);

		nse_lmac_phy_link_info_overwrite(hw, false,
						 NSE_ETH_LINK_SPEED_UNKNOWN);

		(void)nse_lmac_phy_link_info_notify(hw, true);
	}

	lpinfo->dyn_flags &= ~(LMAC_PHY_DYN_FLAG_NEED_FIRST_FORCE_NOTIFY_LINK_DOWN);

	sw_cur_time = rte_get_timer_cycles();

	if ((lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO) ||
	    ((sw_cur_time - lpinfo->poll_link_info_prev) >=
	     lpinfo->poll_link_info_period)) {
		nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
			  "[%s, %d] poll_link_info_prev=%ld, cur_time=%ld, dyn_flags=0x%X",
			  __func__, __LINE__, lpinfo->poll_link_info_prev,
			  sw_cur_time, lpinfo->dyn_flags);

		lpinfo->poll_link_info_prev = sw_cur_time;

		status = nse_lmac_phy_link_info_update(hw);
		if (status) {
			nse_err(hw,
				"[%s] FAIL: update_link_status(), status=%d, gonna retry again",
				__func__, status);

			lpinfo->link_info.link_status = 0;
			lpinfo->link_info.link_speed = NSE_ETH_LINK_SPEED_UNKNOWN;
			lpinfo->link_down_reason =
				LMAC_PHY_LINK_DOWN_REASON_UPDATE_LINK_INFO_FAIL;
		} else {
			nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
				  "[%s, %d] link_status=%d, link_speed=%X",
				  __func__, __LINE__,
				  lpinfo->link_info.link_status,
				  lpinfo->link_info.link_speed);

			if (lpinfo->link_info.link_status)
				lpinfo->link_down_reason =
					LMAC_PHY_LINK_DOWN_REASON_ALEADY_UP;
			else
				lpinfo->link_down_reason =
					LMAC_PHY_LINK_DOWN_REASON_NOT_UP_YET;
		}

		link_status = !!(lpinfo->link_info.link_status);

		if (!link_status)
			notify_by_force = !lpinfo->prev_notify_link_down;
		else
			notify_by_force =
				(lpinfo->dyn_flags &
				 LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);

		ret = nse_lmac_phy_link_info_notify(hw, notify_by_force);
		if (ret) {
			nse_err(hw,
				"[%s] FAIL: lmac_phy_link_info_notify(), ret=%d, gonna retry again",
				__func__, ret);

			lpinfo->link_info.link_status = 0;
			lpinfo->link_info.link_speed = NSE_ETH_LINK_SPEED_UNKNOWN;
			link_status = false;
			lpinfo->prev_notify_link_down = false;

			if (lpinfo->link_down_reason ==
			    LMAC_PHY_LINK_DOWN_REASON_UNKNOWN)
				lpinfo->link_down_reason =
					LMAC_PHY_LINK_DOWN_REASON_NOTIFY_LINK_INFO_FAIL;
		}

		lpinfo->dyn_flags &= ~(LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);

		sw_cur_time = rte_get_timer_cycles();

		if (!link_status) {
			switch (lpinfo->link_down_reason) {
			case LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY:
				lpinfo->dyn_flags |=
					LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS;
				break;

			case LMAC_PHY_LINK_DOWN_REASON_START_LINK_OR_AN_FAIL:
			case LMAC_PHY_LINK_DOWN_REASON_AN_TIMEOUT:
				lpinfo->dyn_flags |=
					LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN;
				break;

			case LMAC_PHY_LINK_DOWN_REASON_UPDATE_LINK_INFO_FAIL:
			case LMAC_PHY_LINK_DOWN_REASON_NOTIFY_LINK_INFO_FAIL:
			case LMAC_PHY_LINK_DOWN_REASON_NOT_UP_YET:
				lpinfo->dyn_flags |=
					LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;
				break;

			default:
				lpinfo->dyn_flags |=
					LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;
				break;
			}

			random_delta = (unsigned long)rte_rand() %
				LMAC_PHY_RETRY_WHOLE_SUBTASK_PERIOD_RANDOM_DELTA;
			expect_time =
				lpinfo->link_down_retry_whole_subtask_prev +
				lpinfo->link_down_retry_whole_subtask_period -
				random_delta;

			if (sw_cur_time >= expect_time) {
				nse_debug(hw, NSE_DBG_LMAC_PHY,
					  "[%s, %d] link down for long time, would retry the whole subtask",
					  __func__, __LINE__);

				lpinfo->link_down_retry_whole_subtask_prev =
					sw_cur_time;

				lpinfo->dyn_flags |=
					(LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS |
					 LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN |
					 LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);
			}
		} else {
			lpinfo->link_down_reason =
				LMAC_PHY_LINK_DOWN_REASON_ALEADY_UP;
			lpinfo->link_down_retry_whole_subtask_prev = sw_cur_time;
		}
	}

out:
	nse_lmac_phy_unlock(hw);
}
