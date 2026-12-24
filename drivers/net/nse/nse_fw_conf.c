/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_type.h"
#include "nse_common.h"
#include "nse_status.h"
#include "nse_fw_conf.h"

bool nse_is_fw_fea_set(struct nse_hw *hw, unsigned int f)
{
	if (f >= NSE_FW_FEA_FLAGS_NBITS)
		return false;

	return nse_is_bit_set(f, hw->fw_conf.fw_fea);
}

static void nse_init_fw_conf_amber(struct nse_hw *hw)
{
	struct nse_fw_conf *conf = &hw->fw_conf;

	nse_set_bit(NSE_FW_FEA_SUPPORT_DDP, conf->fw_fea);

	if (hw->hw_conf.hw_platform == NSE_HW_PLATFORM_ASIC)
		nse_set_bit(NSE_FW_FEA_SUPPORT_LLDP, conf->fw_fea);
}

static void nse_init_fw_conf_moonstone(struct nse_hw *hw)
{
	struct nse_fw_conf *conf = &hw->fw_conf;

	nse_clear_bit(NSE_FW_FEA_SUPPORT_DDP, conf->fw_fea);
}

int nse_init_fw_conf(struct nse_hw *hw)
{
	if (hw->mac_type == NSE_MAC_TYPE_AMBER)
		nse_init_fw_conf_amber(hw);
	else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE)
		nse_init_fw_conf_moonstone(hw);
	else
		return NSE_ERR_NOT_SUP;

	return NSE_SUCCESS;
}
