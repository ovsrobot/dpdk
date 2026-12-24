/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <ethdev_driver.h>
#include <rte_random.h>

#include "nse_devids.h"
#include "nse_type.h"
#include "nse_ethdev.h"
#include "nse_logs.h"
#include "nse_common.h"

static int nse_aq_eth_stop_an_and_set_link(struct nse_hw *hw);

static int find_set_bit_cnt_u32(u32 val)
{
	int i = 0;
	int ret = 0;

	for (i = 0; i < 32; i++) {
		if (val & BIT(i))
			ret++;
	}

	return ret;
}

static int find_set_bit_cnt_u64(u64 val)
{
	int i = 0;
	int ret = 0;

	for (i = 0; i < 64; i++) {
		if (val & BIT_ULL(i))
			ret++;
	}

	return ret;
}

static int find_highest_bit_u32(u32 val)
{
	int i = 0;
	int ret = -1;

	for (i = 31; i >= 0; i--) {
		if (val & BIT(i)) {
			ret = i;
			break;
		}
	}

	return ret;
}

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

int
nse_aq_lmac_read_stats(struct nse_hw *hw,
		       struct nse_aqc_lmac_stats *lmac_stats)
{
	struct nse_aq_desc desc;

	memset(lmac_stats, 0, sizeof(*lmac_stats));
	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY,
			      NSE_AQ_OPC_LMAC_READ_STATS);
	nse_fill_dflt_aq_common_hdr(hw, &lmac_stats->hdr, NSE_VSI_INVAL_ID);

	return nse_aq_send_cmd(hw, &desc, lmac_stats, sizeof(*lmac_stats));
}

#define LMAC_STATS_TYPE1_NORMALIZE_TX(dst_field_name, src_idx_name)	\
		dst->dst_field_name = ((u64)le32_to_cpu( \
		raw_lmac_stats->tx_stats[LMAC_TYPE1_##src_idx_name##_LOW])) | \
		((u64)le32_to_cpu( \
		raw_lmac_stats->tx_stats[LMAC_TYPE1_##src_idx_name##_HIGH]) << 32)

#define LMAC_STATS_TYPE1_NORMALIZE_RX(dst_field_name, src_idx_name)	\
		dst->dst_field_name = ((u64)le32_to_cpu( \
		raw_lmac_stats->rx_stats[LMAC_TYPE1_##src_idx_name##_LOW])) | \
		((u64)le32_to_cpu( \
		raw_lmac_stats->rx_stats[LMAC_TYPE1_##src_idx_name##_HIGH]) << 32)

void
nse_lmac_stats_type1_raw_2_normalized(struct nse_hw_port_stats *dst,
				      struct nse_aqc_lmac_stats_type1 *raw_lmac_stats)
{
	int i;

	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_bytes_good_bad,
				      TX_OCTET_COUNT_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_pkts_good_bad,
				      TX_FRAME_COUNT_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_broadcast_good,
				      TX_BROADCAST_FRAMES_GOOD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_multicast_good,
				      TX_MULTICAST_FRAMES_GOOD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_64_good_bad,
				      TX_64OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_64_to_127_good_bad,
				      TX_65TO127OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_128_to_255_good_bad,
				      TX_128TO255OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_256_to_511_good_bad,
				      TX_256TO511OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_512_to_1023_good_bad,
				      TX_512TO1023OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_1024_to_max_good_bad,
				      TX_1024TOMAXOCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_unicast_good_bad,
				      TX_UNICAST_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_multicast_good_bad,
				      TX_MULTICAST_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_broadcast_good_bad,
				      TX_BROADCAST_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_underflow_error,
				      TX_UNDERFLOW_ERROR_FRAMES);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_bytes_good,
				      TX_OCTET_COUNT_GOOD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_pkts_good,
				      TX_FRAME_COUNT_GOOD);
	LMAC_STATS_TYPE1_NORMALIZE_TX(tx_lfc, TX_PAUSE_FRAMES);

	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_pkts_good_bad,
				      RX_FRAME_COUNT_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_bytes_good_bad,
				      RX_OCTET_COUNT_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_bytes_good,
				      RX_OCTET_COUNT_GOOD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_broadcast_good,
				      RX_BROADCAST_FRAMES_GOOD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_multicast_good,
				      RX_MULTICAST_FRAMES_GOOD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_crc_error,
				      RX_CRC_ERROR_FRAMES);
	dst->rx_runt_error = (u64)
		le32_to_cpu(raw_lmac_stats->rx_stats[LMAC_TYPE1_RX_RUNT_ERROR_FRAMES]);
	dst->rx_jabber_error = (u64)
		le32_to_cpu(raw_lmac_stats->rx_stats[LMAC_TYPE1_RX_JABBER_ERROR_FRAMES]);
	dst->rx_undersize_good = (u64)
		le32_to_cpu(raw_lmac_stats->rx_stats[LMAC_TYPE1_RX_UNDERSIZE_FRAMES_GOOD]);
	dst->rx_oversize_good = (u64)
		le32_to_cpu(raw_lmac_stats->rx_stats[LMAC_TYPE1_RX_OVERSIZE_FRAMES_GOOD]);

	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_64_good_bad,
				      RX_64OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_64_to_127_good_bad,
				      RX_65TO127OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_128_to_255_good_bad,
				      RX_128TO255OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_256_to_511_good_bad,
				      RX_256TO511OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_512_to_1023_good_bad,
				      RX_512TO1023OCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_1024_to_max_good_bad,
				      RX_1024TOMAXOCTETS_FRAMES_GOOD_BAD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_unicast_good,
				      RX_UNICAST_FRAMES_GOOD);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_length_error,
				      RX_LENGTH_ERROR_FRAMES);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_out_of_range,
				      RX_OUTOFRANGE_FRAMES);
	LMAC_STATS_TYPE1_NORMALIZE_RX(rx_lfc, RX_PAUSE_FRAMES);

	dst->tx_lfc_xoff = le32_to_cpu(raw_lmac_stats->fc_lxofftxc);
	dst->tx_lfc_xon = le32_to_cpu(raw_lmac_stats->fc_lxontxc);
	dst->rx_lfc_xoff = le32_to_cpu(raw_lmac_stats->fc_lxoffrxc);
	dst->rx_lfc_xon = le32_to_cpu(raw_lmac_stats->fc_lxonrxc);

	for (i = 0; i < 8; i++) {
		dst->tx_pfc_xoff[i] = le32_to_cpu(raw_lmac_stats->fc_pxofftxc[i]);
		dst->tx_pfc_xon[i] = le32_to_cpu(raw_lmac_stats->fc_pxontxc[i]);
		dst->rx_pfc_xoff[i] = le32_to_cpu(raw_lmac_stats->fc_pxoffrxc[i]);
		dst->rx_pfc_xon[i] = le32_to_cpu(raw_lmac_stats->fc_pxonrxc[i]);
	}
}

#undef LMAC_STATS_TYPE1_NORMALIZE_TX
#undef LMAC_STATS_TYPE1_NORMALIZE_RX

#define LMAC_STATS_TYPE2_NORMALIZE_TX(dst_field_name, src_idx_name)	\
		dst->dst_field_name += ((u64)le32_to_cpu( \
		raw_lmac_stats->tx_stats[LMAC_TYPE2_##src_idx_name##_LO])) | \
		((u64)le32_to_cpu( \
		raw_lmac_stats->tx_stats[LMAC_TYPE2_##src_idx_name##_HI]) << 32)

#define LMAC_STATS_TYPE2_NORMALIZE_RX(dst_field_name, src_idx_name)	\
		dst->dst_field_name += ((u64)le32_to_cpu( \
		raw_lmac_stats->rx_stats[LMAC_TYPE2_##src_idx_name##_LO])) | \
		((u64)le32_to_cpu( \
		raw_lmac_stats->rx_stats[LMAC_TYPE2_##src_idx_name##_HI]) << 32)

void
nse_lmac_stats_type2_raw_2_normalized(struct nse_hw_port_stats *dst,
				      struct nse_aqc_lmac_stats_type2 *raw_lmac_stats)
{
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_64_good_bad, CNTR_TX_64B);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_64_to_127_good_bad,
				      CNTR_TX_65TO127B);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_128_to_255_good_bad,
				      CNTR_TX_128TO255B);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_256_to_511_good_bad,
				      CNTR_TX_256TO511B);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_512_to_1023_good_bad,
				      CNTR_TX_512TO1023B);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_1024_to_max_good_bad,
				      CNTR_TX_1024TO1518B);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_1024_to_max_good_bad,
				      CNTR_TX_1519TOMAXB);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_unicast_good_bad,
				      CNTR_TX_UCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_unicast_good_bad,
				      CNTR_TX_UCAST_CTRL_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_unicast_good_bad,
				      CNTR_TX_UCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_unicast_good_bad,
				      CNTR_TX_UCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_unicast_good,
				      CNTR_TX_UCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_unicast_good,
				      CNTR_TX_UCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_unicast_bad,
				      CNTR_TX_UCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_unicast_bad,
				      CNTR_TX_UCAST_CTRL_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_multicast_good_bad,
				      CNTR_TX_MCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_multicast_good_bad,
				      CNTR_TX_MCAST_CTRL_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_multicast_good_bad,
				      CNTR_TX_MCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_multicast_good_bad,
				      CNTR_TX_MCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_multicast_good,
				      CNTR_TX_MCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_multicast_good,
				      CNTR_TX_MCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_multicast_bad,
				      CNTR_TX_MCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_multicast_bad,
				      CNTR_TX_MCAST_CTRL_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_broadcast_good_bad,
				      CNTR_TX_BCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_broadcast_good_bad,
				      CNTR_TX_BCAST_CTRL_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_broadcast_good_bad,
				      CNTR_TX_BCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_broadcast_good_bad,
				      CNTR_TX_BCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_broadcast_good,
				      CNTR_TX_BCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_broadcast_good,
				      CNTR_TX_BCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_broadcast_bad,
				      CNTR_TX_BCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_broadcast_bad,
				      CNTR_TX_BCAST_CTRL_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_lfc, CNTR_TX_PAUSE);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_pfc, CNTR_TX_PFC);

	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_bytes_good_bad,
				      CNTR_TX_OCTETSOK);
	LMAC_STATS_TYPE2_NORMALIZE_TX(tx_bytes_good,
				      CNTR_TX_PAYLOADOCTETSOK);

	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_64_good_bad, CNTR_RX_64B);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_64_to_127_good_bad,
				      CNTR_RX_65TO127B);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_128_to_255_good_bad,
				      CNTR_RX_128TO255B);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_256_to_511_good_bad,
				      CNTR_RX_256TO511B);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_512_to_1023_good_bad,
				      CNTR_RX_512TO1023B);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_1024_to_max_good_bad,
				      CNTR_RX_1024TO1518B);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_1024_to_max_good_bad,
				      CNTR_RX_1519TOMAXB);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_broadcast_good,
				      CNTR_RX_BCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_broadcast_good,
				      CNTR_RX_BCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_broadcast_bad,
				      CNTR_RX_BCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_broadcast_bad,
				      CNTR_RX_BCAST_CTRL_ERR);

	dst->rx_broadcast_good_bad = dst->rx_broadcast_good +
				     dst->rx_broadcast_bad;

	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_multicast_good,
				      CNTR_RX_MCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_multicast_good,
				      CNTR_RX_MCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_multicast_bad,
				      CNTR_RX_MCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_multicast_bad,
				      CNTR_RX_MCAST_CTRL_ERR);

	dst->rx_multicast_good_bad = dst->rx_multicast_good +
				     dst->rx_multicast_bad;

	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_unicast_good,
				      CNTR_RX_UCAST_DATA_OK);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_unicast_good,
				      CNTR_RX_UCAST_CTRL);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_unicast_bad,
				      CNTR_RX_UCAST_DATA_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_unicast_bad,
				      CNTR_RX_UCAST_CTRL_ERR);

	dst->rx_unicast_good_bad = dst->rx_unicast_good +
				   dst->rx_unicast_bad;

	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_lfc, CNTR_RX_PAUSE);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_pfc, CNTR_RX_PFC);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_crc_error,
				      CNTR_RX_FCS_ERR_OKPKT);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_runt_error, CNTR_RX_RUNT);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_jabber_error,
				      CNTR_RX_JABBERS);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_oversize_good,
				      CNTR_RX_OVERSIZE);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_length_error,
				      CNTR_RX_LENERR);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_out_of_range,
				      CNTR_RX_LENERR);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_bytes_good_bad,
				      CNTR_RX_OCTETSOK);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_bytes_good,
				      CNTR_RX_PAYLOADOCTETSOK);

	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_error, CNTR_RX_FRAGMENTS);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_error, CNTR_RX_JABBERS);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_error,
				      CNTR_RX_FCS_ERR_OKPKT);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_error,
				      CNTR_RX_PAUSE_ERR);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_error, CNTR_RX_LENERR);
	LMAC_STATS_TYPE2_NORMALIZE_RX(rx_error, CNTR_RX_PFC_ERR);

}

#undef LMAC_STATS_TYPE2_NORMALIZE_TX
#undef LMAC_STATS_TYPE2_NORMALIZE_RX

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
	lpinfo->an_info.an_enabled_changed = true;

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

			/* 10G NIC does not support AN */
			lpinfo->an_info.an_supported = false;
			lpinfo->an_info.an_enabled = false;
			lpinfo->an_info.an_enabled_changed = false;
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
		lpinfo->an_info.an_enabled_changed = false;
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
	lpinfo->an_info.an_enabled_changed = false;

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
	lpinfo->start_link_or_an_prev = rte_get_timer_cycles();
	lpinfo->start_link_or_an_period = LMAC_PHY_START_LINK_OR_AN_PERIOD;
	lpinfo->link_down_retry_whole_subtask_prev = rte_get_timer_cycles();
	lpinfo->link_down_retry_whole_subtask_period =
		LMAC_PHY_RETRY_WHOLE_SUBTASK_PERIOD;

	/* also set in nse_init_pf_dcb() */
	lpinfo->fc_info.current_mode = NSE_FC_LFC_FULL;
	lpinfo->fc_info.req_mode = NSE_FC_LFC_FULL;
	lpinfo->fc_info.autoneg_lfc = true;

	status = nse_aq_eth_stop_an_and_set_link(hw);
	if (status) {
		nse_err(hw,
			"[%s] FAIL: aq_eth_stop_an_and_set_link(), status=%d(%s)",
			__func__, status, nse_stat_str(status));
		return status;
	}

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

static int
nse_aq_test_phy_startup(struct nse_hw *hw)
{
	struct nse_aq_desc desc;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY, NSE_AQ_OPC_FPGA_PHY_STARTUP);

	desc.param0 = cpu_to_le32(hw->lan_id);

	return nse_aq_send_cmd(hw, &desc, NULL, 0);
}

static int
nse_aq_ephy_cmd(struct nse_hw *hw, struct nse_aqc_ephy_cmd *cmd)
{
	struct nse_aq_desc desc;
	int status;

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY, NSE_AQ_OPC_EPHY_CMD);

	nse_fill_dflt_aq_common_hdr(hw, &cmd->hdr, NSE_VSI_INVAL_ID);

	status = nse_aq_send_cmd(hw, &desc, cmd, sizeof(*cmd));
	if (!status && le32_to_cpu(cmd->result) != NSE_AQ_RC_OK) {	/* also check output result ... */
		nse_err(hw, "[%s] FAIL: ephy_cmd->result=%d", __func__, le32_to_cpu(cmd->result));
		status = NSE_ERR_IO;
	}

	return status;
}

static int
nse_aq_ephy_cmd_sfp_get_pin_status(struct nse_hw *hw, struct sfp_pin_status *pin_status)
{
	struct nse_aqc_ephy_cmd *cmd = NULL;
	int status;

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);;
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	cmd->ephy_type = cpu_to_le32(NSE_EPHY_TYPE_SFP);

	cmd->sfp.cmd = cpu_to_le32(EPHY_CMD_SFP_GET_PIN_STATUS);

	status = nse_aq_ephy_cmd(hw, cmd);
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd(), status=%d", __func__, status);
		goto out;
	}

	pin_status->mod_abs = le32_to_cpu(cmd->sfp.pin_status.mod_abs);
	pin_status->tx_fault = le32_to_cpu(cmd->sfp.pin_status.tx_fault);
	pin_status->rx_los = le32_to_cpu(cmd->sfp.pin_status.rx_los);

out:
	if (cmd)
		rte_free(cmd);

	if (status)
		pin_status->valid = false;
	else
		pin_status->valid = true;

	return status;
}

static int
aq_ephy_cmd_sfp_read_write_bytes(struct nse_hw *hw, bool rw, bool r_in_rt,
				 u8 addr, u32 mng_if_type,
				 u8 bank, u8 page, u8 bytes_offset, u8 bytes_len,
				 u8 *bytes, u8 *bytes_len_actually_rw)
{
	struct nse_aqc_ephy_cmd *cmd = NULL;
	u32 bytes_len_u32;
	int status;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] rw=%d, addr=%d, page=%d, bytes_offset=%d, bytes_len=%d",
		  __func__, rw, addr, page, bytes_offset, bytes_len);

	bytes_len_u32 = (u32)bytes_offset + (u32)bytes_len;
	if (bytes_len_u32 > 256) {
		nse_err(hw, "[%s] BAD: bytes_offset=%d + bytes_len=%d > 256", __func__, bytes_offset, bytes_len);
		status = NSE_ERR_PARAM;
		goto out;
	}

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);;
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	cmd->ephy_type = cpu_to_le32(NSE_EPHY_TYPE_SFP);

	if (rw)
		cmd->sfp.cmd = r_in_rt ? cpu_to_le32(EPHY_CMD_SFP_READ_BYTES)
				       : cpu_to_le32(EPHY_CMD_SFP_READ_BYTES_IN_CBUF);
	else
		cmd->sfp.cmd = cpu_to_le32(EPHY_CMD_SFP_WRITE_BYTES);

	cmd->sfp.mng_if_type = cpu_to_le32(mng_if_type);

	cmd->sfp.rw_bytes.address = addr;
	cmd->sfp.rw_bytes.bank = bank;
	cmd->sfp.rw_bytes.page = page;
	cmd->sfp.rw_bytes.bytes_offset = bytes_offset;
	cmd->sfp.rw_bytes.bytes_len = bytes_len;

	status = nse_aq_ephy_cmd(hw, cmd);
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd(), status=%d", __func__, status);
		goto out;
	}

	*bytes_len_actually_rw = cmd->sfp.rw_bytes.bytes_len;
	if (rw && *bytes_len_actually_rw)
		memcpy(bytes, cmd->sfp.rw_bytes.bytes, *bytes_len_actually_rw);

out:
	if (cmd)
		rte_free(cmd);

	return status;
}

static int
nse_aq_ephy_cmd_sfp_read_bytes(struct nse_hw *hw, bool r_in_rt,
			       u8 addr, u32 mng_if_type,
			       u8 bank, u8 page, u8 bytes_offset, u8 bytes_len,
			       u8 *bytes, u8 *bytes_len_actually_r)
{
	return aq_ephy_cmd_sfp_read_write_bytes(hw, true, r_in_rt,
						addr, mng_if_type,
						bank, page, bytes_offset, bytes_len,
						bytes, bytes_len_actually_r);
}

static int
nse_aq_ephy_cmd_sfp_query_bytes_ready_in_cbuf(struct nse_hw *hw, bool *ready)
{
	struct nse_aqc_ephy_cmd *cmd = NULL;
	int status;

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	cmd->ephy_type = cpu_to_le32(NSE_EPHY_TYPE_SFP);

	cmd->sfp.cmd = cpu_to_le32(EPHY_CMD_SFP_QUERY_BYTES_READY_IN_CBUF);

	status = nse_aq_ephy_cmd(hw, cmd);
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd(), status=%d", __func__, status);
		goto out;
	}

	*ready = !!(cmd->sfp.query_bytes_ready_in_cbuf.ready);

out:
	if (cmd)
		rte_free(cmd);

	return status;
}

static int
nse_aq_ephy_cmd_qsfp_get_pin_status(struct nse_hw *hw, struct qsfp_pin_status *pin_status)
{
	struct nse_aqc_ephy_cmd *cmd = NULL;
	int status;

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);;
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	cmd->ephy_type = cpu_to_le32(NSE_EPHY_TYPE_QSFP);

	cmd->qsfp.cmd = cpu_to_le32(EPHY_CMD_QSFP_GET_PIN_STATUS);

	status = nse_aq_ephy_cmd(hw, cmd);
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd(), status=%d", __func__, status);
		goto out;
	}

	pin_status->modprsl = le32_to_cpu(cmd->qsfp.pin_status.modprsl);
	pin_status->intl = le32_to_cpu(cmd->qsfp.pin_status.intl);

out:
	if (cmd)
		rte_free(cmd);

	if (status)
		pin_status->valid = false;
	else
		pin_status->valid = true;

	return status;
}

static int
aq_ephy_cmd_qsfp_read_write_bytes(struct nse_hw *hw, bool rw, bool r_in_rt,
				  u8 addr, u32 mng_if_type,
				  u8 bank, u8 page, u8 bytes_offset, u8 bytes_len,
				  u8 *bytes, u8 *bytes_len_actually_rw)
{
	struct nse_aqc_ephy_cmd *cmd = NULL;
	u32 bytes_len_u32;
	int status;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] rw=%d, addr=%d, page=%d, bytes_offset=%d, bytes_len=%d",
		  __func__, rw, addr, page, bytes_offset, bytes_len);

	bytes_len_u32 = (u32)bytes_offset + (u32)bytes_len;
	if (bytes_len_u32 > 256) {
		nse_err(hw, "[%s] BAD: bytes_offset=%d + bytes_len=%d > 256", __func__, bytes_offset, bytes_len);
		status = NSE_ERR_PARAM;
		goto out;
	}

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);;
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	cmd->ephy_type = cpu_to_le32(NSE_EPHY_TYPE_QSFP);

	if (rw)
		cmd->sfp.cmd = r_in_rt ? cpu_to_le32(EPHY_CMD_QSFP_READ_BYTES)
				       : cpu_to_le32(EPHY_CMD_QSFP_READ_BYTES_IN_CBUF);
	else
		cmd->qsfp.cmd = cpu_to_le32(EPHY_CMD_QSFP_WRITE_BYTES);

	cmd->qsfp.mng_if_type = cpu_to_le32(mng_if_type);

	cmd->qsfp.rw_bytes.address = addr;
	cmd->qsfp.rw_bytes.bank = bank,
	cmd->qsfp.rw_bytes.page = page;
	cmd->qsfp.rw_bytes.bytes_offset = bytes_offset;
	cmd->qsfp.rw_bytes.bytes_len = bytes_len;

	status = nse_aq_ephy_cmd(hw, cmd);
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd(), status=%d", __func__, status);
		goto out;
	}

	*bytes_len_actually_rw = cmd->qsfp.rw_bytes.bytes_len;
	if (rw && *bytes_len_actually_rw)
		memcpy(bytes, cmd->qsfp.rw_bytes.bytes, *bytes_len_actually_rw);

out:
	if (cmd)
		rte_free(cmd);

	return status;
}

static int
nse_aq_ephy_cmd_qsfp_read_bytes(struct nse_hw *hw, bool r_in_rt,
				u8 addr, u32 mng_if_type,
				u8 bank, u8 page, u8 bytes_offset, u8 bytes_len,
				u8 *bytes, u8 *bytes_len_actually_r)
{
	return aq_ephy_cmd_qsfp_read_write_bytes(hw, true, r_in_rt,
						addr, mng_if_type,
						bank, page, bytes_offset, bytes_len, bytes, bytes_len_actually_r);
}

static int
nse_aq_ephy_cmd_qsfp_get_sff8636_int_status(struct nse_hw *hw,
					    struct qsfp_sff8636_int_status *int_status)
{
	u8 bytes[20] = {0};
	u8 bytes_len_actually_r = 0;
	int status = NSE_SUCCESS;

	status = nse_aq_ephy_cmd_qsfp_read_bytes(hw, false, 0xA0, XSFP_MNG_IF_TYPE_SFF8636,
						 0, 0, 2, 20,
						 bytes, &bytes_len_actually_r);
	if (status || bytes_len_actually_r != 20) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd_qsfp_read_bytes(), status=%d, bytes_len_actually_r=%d",
			__func__, status, bytes_len_actually_r);
		status = NSE_ERR_IO;
		goto out;
	}

	int_status->status_indicators = bytes[0];
	memcpy(int_status->interrupt_flags, &bytes[1], sizeof(int_status->interrupt_flags));

out:
	if (status)
		int_status->valid = false;
	else
		int_status->valid = true;

	return status;
}

static int
nse_aq_ephy_cmd_get_cmis_int_status(struct nse_hw *hw, struct cmis_int_status *int_status)
{
	struct nse_ephy_info *ephy_info = &hw->port_info->lmac_phy_info.ephy_info;
	struct xsfp_cmis_info *cinfo = NULL;
	u8 *bytes = NULL;
	u8 bytes_len_out = 0;
	u8 mod_addr;
	int (* read_bytes_func)(struct nse_hw *, bool,
					    u8, u32,
					    u8, u8, u8, u8,
					    u8 *, u8 *);
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] ephy_type=%d", __func__, ephy_info->ephy_type);

	if (ephy_info->ephy_type != NSE_EPHY_TYPE_SFP && ephy_info->ephy_type != NSE_EPHY_TYPE_QSFP) {
		nse_err(hw, "[%s] ephy_type=%d not right", __func__, ephy_info->ephy_type);
		status = NSE_ERR_PARAM;
		goto out;
	}

	bytes = rte_zmalloc(NULL, 256, 0);
	if (!bytes) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	mod_addr = 0xA0;

	if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		read_bytes_func = &nse_aq_ephy_cmd_sfp_read_bytes;

		cinfo = &ephy_info->sfp_info.cmis_info;
	} else {
		read_bytes_func = &nse_aq_ephy_cmd_qsfp_read_bytes;

		cinfo = &ephy_info->qsfp_info.cmis_info;
	}

	status = read_bytes_func(hw, false, mod_addr, XSFP_MNG_IF_TYPE_CMIS,
				 0, 0, 3, 11, bytes, &bytes_len_out);
	if (status || bytes_len_out != 11) {
		nse_err(hw, "[%s, %d] FAIL: status=%d, bytes_len_out=%d", __func__, __LINE__,
			status, bytes_len_out);
		status = NSE_ERR_IO;
		goto out;
	}

	int_status->global_status = bytes[0];
	memcpy(int_status->flags_summary, &bytes[1], 4);
	memcpy(int_status->mod_level_flags, &bytes[5], 6);

	int_status->mod_fault_info = bytes[41];	/* lazy to ready 1 byte */

	memset(int_status->lane_specific_flags, 0, sizeof(int_status->lane_specific_flags));

	if (cinfo->mem_model)	/* Flat memory don't have Page 11h */
		goto out;

	/* don't check lane_specific_flags, we always read
	 *		Bank 0, Page 11h
	 *
	 * it is unlikely we have a CMIS module whose lane cnt > 8
	 */
	status = read_bytes_func(hw, false, mod_addr, XSFP_MNG_IF_TYPE_CMIS,
				 0, 0x11, 134, 20, bytes, &bytes_len_out);
	if (status || bytes_len_out != 20) {
		nse_err(hw, "[%s, %d] FAIL: status=%d, bytes_len_out=%d", __func__, __LINE__,
			status, bytes_len_out);
		status = NSE_ERR_IO;
		goto out;
	}

	memcpy(int_status->lane_specific_flags, bytes, 20);

out:
	if (bytes)
		rte_free(bytes);

	if (status)
		int_status->valid = false;
	else
		int_status->valid = true;

	return status;
}

static int
nse_aq_ephy_cmd_qsfp_query_bytes_ready_in_cbuf(struct nse_hw *hw, bool *ready)
{
	struct nse_aqc_ephy_cmd *cmd = NULL;
	int status;

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	cmd->ephy_type = cpu_to_le32(NSE_EPHY_TYPE_QSFP);

	cmd->sfp.cmd = cpu_to_le32(EPHY_CMD_QSFP_QUERY_BYTES_READY_IN_CBUF);

	status = nse_aq_ephy_cmd(hw, cmd);
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd(), status=%d", __func__, status);
		goto out;
	}

	*ready = !!(cmd->qsfp.query_bytes_ready_in_cbuf.ready);

out:
	if (cmd)
		rte_free(cmd);

	return status;
}

static int
nse_aq_eth_set_link_amber(struct nse_hw *hw, u32 speed, u64 link_type, u32 fec)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_aq_desc desc;
	struct nse_aqc_eth_set_link *cmd = NULL;
	u32 result;
	int status = NSE_SUCCESS;

	nse_debug(
		hw, NSE_DBG_LMAC_PHY,
		"[%s] speed=0x%X, link_type=0x%lX, fec=0x%X, set_link_or_start_an_extra_flags=0x%X",
		__func__, speed, (unsigned long)link_type, fec,
		lpinfo->set_link_or_start_an_extra_flags);


	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY, NSE_AQ_OPC_ETH_SET_LINK);

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);;
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	nse_fill_dflt_aq_common_hdr(hw, &cmd->hdr, NSE_VSI_INVAL_ID);

	cmd->amber.flags = cpu_to_le32(AMBER_ETH_SET_LINK_FLAG_POST_TURN_ON_LMAC |
				       AMBER_ETH_SET_LINK_FLAG_POST_TUNE_LMAC_SS |
				       lpinfo->set_link_or_start_an_extra_flags);	/* add into cmd->amber.flags */

	lpinfo->set_link_or_start_an_extra_flags = 0;		/* clear it for one shot, even cmd may fail */

	cmd->amber.speed = cpu_to_le32(speed);

	cmd->amber.link_type = cpu_to_le64(link_type);

	cmd->amber.fec = cpu_to_le32(fec);

	status = nse_aq_send_cmd(hw, &desc, cmd, sizeof(*cmd));
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_send_cmd(), status=%d", __func__, status);
	} else if (cmd->result) {	/* also check result written back */
		result = le32_to_cpu(cmd->result);

		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] cmd->result=%d", __func__, result);

		if (result == NSE_AQ_RC_EINPROGRESS) {
			nse_info(hw, "[%s] in_progress consider OK", __func__);
			status = NSE_SUCCESS;
		} else if (result == NSE_AQ_RC_EINVAL) {
			nse_err(hw, "[%s] BAD: FW indicate invalid argument", __func__);
			status = NSE_ERR_PARAM;
		} else if (result == NSE_AQ_RC_ENOTSUPP) {
			nse_err(hw, "[%s] BAD: FW indicate not support this speed(0x%X) or link type(0x%lX) or fec(%d)",
				__func__, speed, (unsigned long)link_type, fec);
			status = NSE_ERR_NOT_SUP;
		} else {
			nse_err(hw, "[%s] un-identified cmd->result=%d, consider EIO", __func__, result);
			status = NSE_ERR_IO;
		}
	}

out:
	if (cmd)
		rte_free(cmd);

	return status;
}

static int
nse_aq_eth_set_link_ms(struct nse_hw *hw, u32 speed, u64 link_type, u32 fec)
{
	struct nse_aq_desc desc;
	struct nse_aqc_eth_set_link *cmd = NULL;
	u32 result;
	int status;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] speed=0x%X, link_type=0x%lX, fec=0x%X",
		  __func__, speed, (unsigned long)link_type, fec);

	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY, NSE_AQ_OPC_ETH_SET_LINK);

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);;
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	nse_fill_dflt_aq_common_hdr(hw, &cmd->hdr, NSE_VSI_INVAL_ID);

	cmd->ms.speed = cpu_to_le32(speed);

	cmd->ms.link_type = cpu_to_le64(link_type);

	cmd->ms.fec = cpu_to_le32(fec);

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] pre: cmd->result=%d", __func__, cmd->result);

	status = nse_aq_send_cmd(hw, &desc, cmd, sizeof(*cmd));
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_send_cmd(), status=%d", __func__, status);
	} else if (cmd->result) {	/* also check result written back */
		result = le32_to_cpu(cmd->result);

		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] cmd->result=%d", __func__, result);

		if (result == NSE_AQ_RC_EINPROGRESS) {
			nse_info(hw, "[%s] in_progress consider OK", __func__);
			status = NSE_SUCCESS;
		} else if (result == NSE_AQ_RC_EINVAL) {
			nse_err(hw, "[%s] BAD: FW indicate invalid argument", __func__);
			status = NSE_ERR_PARAM;
		} else if (result == NSE_AQ_RC_ENOTSUPP) {
			nse_err(hw, "[%s] BAD: FW indicate not support this speed(0x%X) or link type(0x%lX) or fec(%d)",
				__func__, speed, (unsigned long)link_type, fec);
			status = NSE_ERR_NOT_SUP;
		} else {
			nse_err(hw, "[%s] un-identified cmd->result=%d, consider EIO", __func__, result);
			status = NSE_ERR_IO;
		}
	}

out:
	if (cmd)
		rte_free(cmd);
	return status;
}

static int
nse_aq_eth_start_an_amber(struct nse_hw *hw, u32 speeds, u64 link_types, u32 fec_adv)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_aq_desc desc;
	struct nse_aqc_eth_start_an *cmd = NULL;
	u32 result;
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY,
		  "[%s] speeds=0x%X, link_types=0x%lX, fec_adv=0x%X(%s), "
		  "set_link_or_start_an_extra_flags=0x%X",
		  __func__, speeds, (unsigned long)link_types, fec_adv, fec_str(fec_adv),
		  lpinfo->set_link_or_start_an_extra_flags);


	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY, NSE_AQ_OPC_ETH_START_AN);

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	nse_fill_dflt_aq_common_hdr(hw, &cmd->hdr, NSE_VSI_INVAL_ID);

	cmd->amber.flags = cpu_to_le32(AMBER_ETH_SET_LINK_FLAG_POST_TURN_ON_LMAC |
				       AMBER_ETH_SET_LINK_FLAG_POST_TUNE_LMAC_SS |
				       lpinfo->set_link_or_start_an_extra_flags);	/* add into cmd->amber.flags */

	lpinfo->set_link_or_start_an_extra_flags = 0;		/* clear it for one shot, even cmd may fail */

	cmd->amber.speeds_set = cpu_to_le32(speeds);

	cmd->amber.link_types_set = cpu_to_le64(link_types);

	cmd->amber.fec_adv = cpu_to_le32(fec_adv);

	status = nse_aq_send_cmd(hw, &desc, cmd, sizeof(*cmd));
	if (status) {
		nse_err(hw, "[%s] FAIL: aq_send_cmd(), status=%d", __func__, status);
	} else if (cmd->result) {	/* also check result written back */
		result = le32_to_cpu(cmd->result);

		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] cmd->result=%d", __func__, result);

		if (result == NSE_AQ_RC_EINPROGRESS) {
			nse_info(hw, "[%s] in_progress consider OK", __func__);
			status = NSE_SUCCESS;
		} else if (result == NSE_AQ_RC_EINVAL) {
			nse_err(hw, "[%s] BAD: FW indicate invalid argument", __func__);
			status = NSE_ERR_PARAM;
		} else if (result == NSE_AQ_RC_ENOTSUPP) {
			nse_err(hw,
				"[%s] BAD: FW indicate not support this speed_set(0x%X) or "
				"link_types(0x%lX) or fec_adv(0x%X)",
				__func__, speeds, (unsigned long)link_types, fec_adv);
			status = NSE_ERR_NOT_SUP;
		} else {
			nse_err(hw, "[%s] un-identified cmd->result=%d, consider EIO", __func__, result);
			status = NSE_ERR_IO;
		}
	}

out:
	if (cmd)
		rte_free(cmd);

	return status;
}

static int
nse_aq_eth_stop_an_or_set_link(struct nse_hw *hw, u32 flags)
{
	struct nse_aq_desc desc;
	struct nse_aqc_eth_stop_an_or_set_link *cmd = NULL;
	int status = NSE_SUCCESS;

	if (hw->mac_type != NSE_MAC_TYPE_AMBER)
		return NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] flags=0x%X", __func__, flags);


	nse_fill_dflt_aq_desc(&desc, NSE_AQ_OPC_CATEGORY_LMAC_PHY, NSE_AQ_OPC_ETH_STOP_AN_OR_SET_LINK);

	cmd = rte_zmalloc(NULL, sizeof(*cmd), 0);
	if (!cmd) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	nse_fill_dflt_aq_common_hdr(hw, &cmd->hdr, NSE_VSI_INVAL_ID);

	cmd->flags = cpu_to_le32(flags);

	status = nse_aq_send_cmd(hw, &desc, cmd, sizeof(*cmd));
	if (status)
		nse_err(hw, "[%s] FAIL: aq_send_cmd(), status=%d", __func__, status);

out:
	if (cmd)
		rte_free(cmd);

	return status;
}

static int
nse_aq_eth_stop_an(struct nse_hw *hw)
{
	return nse_aq_eth_stop_an_or_set_link(hw, FLAG_STOP_AN);
}

static int
nse_aq_eth_stop_set_link(struct nse_hw *hw)
{
	return nse_aq_eth_stop_an_or_set_link(hw, FLAG_STOP_SET_LINK);
}

static int
nse_aq_eth_stop_an_and_set_link(struct nse_hw *hw)
{
	return nse_aq_eth_stop_an_or_set_link(hw, FLAG_STOP_AN | FLAG_STOP_SET_LINK);
}

static void
ephy_status_dump(struct nse_hw *hw, bool dump_all)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	int i;

	nse_info(hw, "[%s] dump_all=%d", __func__, dump_all);

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) {
		nse_info(hw, "FTYPE:");
		nse_info(hw, "\t present=%d", ephy_info->ftype_info.status.present);
		nse_info(hw, "\t signal_ok=%d", ephy_info->ftype_info.status.signal_ok);
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		nse_info(hw, "SFP:");

		nse_info(hw, "\t mod_abs=%d", ephy_info->sfp_info.pin_status.mod_abs);
		nse_info(hw, "\t tx_fault=%d", ephy_info->sfp_info.pin_status.tx_fault);
		nse_info(hw, "\t rx_los=%d", ephy_info->sfp_info.pin_status.rx_los);
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		nse_info(hw, "QSFP:");
		nse_info(hw, "\t modprsl=%d", ephy_info->qsfp_info.pin_status.modprsl);
		nse_info(hw, "\t intl=%d", ephy_info->qsfp_info.pin_status.intl);

		if (dump_all && !ephy_info->qsfp_info.pin_status.modprsl) {
			if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8636) {
				nse_info(hw, "\t SFF8636 int_status");

				nse_info(hw, "\t\t valid=%d", ephy_info->qsfp_info.sff8636_info.int_status.valid);

				nse_info(hw, "\t\t byte[2]: status_indicators=0x%X",
					 ephy_info->qsfp_info.sff8636_info.int_status
						 .status_indicators);

				for (i = 0; i < 19; i++)
					nse_info(hw, "\t\t byte[%d]: interrupt_flags[%d]=0x%X",
						 (i + 3), i,
						 ephy_info->qsfp_info.sff8636_info.int_status
							 .interrupt_flags[i]);
			} else if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS) {
				nse_info(hw, "\t CMIS int_status");

				nse_info(hw, "\t\t valid=%d", ephy_info->qsfp_info.cmis_info.int_status.valid);

				nse_info(hw, "\t\t global_status=0x%X",
					 ephy_info->qsfp_info.cmis_info.int_status.global_status);

				for (i = 0; i < 4; i++) {
					nse_info(hw, "\t\t flags_summary[%d]=0x%X", i,
						 ephy_info->qsfp_info.cmis_info.int_status
							 .flags_summary[i]);
				}

				for (i = 0; i < 6; i++) {
					nse_info(hw, "\t\t mod_level_flags[%d]=0x%X", i,
						 ephy_info->qsfp_info.cmis_info.int_status
							 .mod_level_flags[i]);
				}

				nse_info(hw, "\t\t mod_fault_info=0x%X",
					 ephy_info->qsfp_info.cmis_info.int_status.mod_fault_info);

				for (i = 0; i < 20; i++) {
					nse_info(hw, "\t\t lane_specific_flags[%d]=0x%X", i,
						 ephy_info->qsfp_info.cmis_info.int_status
							 .lane_specific_flags[i]);
				}
			}
		}
	} else {
		nse_info(hw, "\t ephy_type=%d unknown or not impl", ephy_info->ephy_type);
	}
}

static int
ephy_query_bytes_ready_in_cbuf(struct nse_hw *hw, bool *ready)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	int status;

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) {
		*ready = true;
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		status = nse_aq_ephy_cmd_sfp_query_bytes_ready_in_cbuf(hw, ready);
		if (status) {
			nse_debug(hw, NSE_DBG_LMAC_PHY,
				  "[%s] sfp_query_bytes_ready_in_cbuf() return %d", __func__,
				  status);
			/* consider ready=true, because usually we would do is_module_present(true) check before */
			*ready = true;
		}
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		status = nse_aq_ephy_cmd_qsfp_query_bytes_ready_in_cbuf(hw, ready);
		if (status) {
			nse_debug(hw, NSE_DBG_LMAC_PHY,
				  "[%s] qsfp_query_bytes_ready_in_cbuf() return %d", __func__,
				  status);
			/* consider ready=true, because usually we would do is_module_present(true) check before */
			*ready = true;
		}
	} else {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] ephy_type=%d not impl", __func__, ephy_info->ephy_type);
		*ready = false;
	}

	status = NSE_SUCCESS;

	return status;
}

static int
ephy_status_get_1st(struct nse_hw *hw)	/* get pin status */
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] ephy_type=%d", __func__, ephy_info->ephy_type);

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) {
		ephy_info->ftype_info.status.valid = true;

		ephy_info->ftype_info.status.present = 1;
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		status = nse_aq_ephy_cmd_sfp_get_pin_status(hw, &ephy_info->sfp_info.pin_status);
		if (status)
			nse_err(hw, "[%s] FAIL: aq_ephy_cmd_sfp_get_pin_status(), status=%d", __func__, status);
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		status = nse_aq_ephy_cmd_qsfp_get_pin_status(hw, &ephy_info->qsfp_info.pin_status);
		if (status)
			nse_err(hw, "[%s] FAIL: aq_ephy_cmd_qsfp_get_pin_status(), status=%d", __func__, status);
	} else {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] ephy_type=%d not impl", __func__, ephy_info->ephy_type);
	}

	return status;
}

static int
ephy_status_get_2nd(struct nse_hw *hw)	/* get some status to determine if signal OK */
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	bool bytes_ready_in_cbuf = false;
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] ephy_type=%d", __func__, ephy_info->ephy_type);

	status = ephy_query_bytes_ready_in_cbuf(hw, &bytes_ready_in_cbuf);
	if (status || !bytes_ready_in_cbuf) {
		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "[%s] query_bytes_ready_in_cbuf(), status=%d, bytes_ready_in_cbuf=%d",
			  __func__, status, bytes_ready_in_cbuf);
		return NSE_ERR_AGAIN;
	}

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) {
		ephy_info->ftype_info.status.valid = true;

		ephy_info->ftype_info.status.signal_ok = 1;
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		/* SFP signal OK is determined by SFP pin_status --- even if it is CMIS */
		//if (ephy_info->sfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8472) {
		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "[%s] do nothing for SFP, pin_status got in status_get_1st() was just "
			  "enough",
			  __func__);
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8636) {
			status = nse_aq_ephy_cmd_qsfp_get_sff8636_int_status(
				hw, &ephy_info->qsfp_info.sff8636_info.int_status);
			if (status)
				nse_err(hw,
					"[%s] FAIL: aq_ephy_cmd_qsfp_get_sff8636_int_status(), "
					"status=%d",
					__func__, status);
		} else if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS) {
			status = nse_aq_ephy_cmd_get_cmis_int_status(hw, &ephy_info->qsfp_info.cmis_info.int_status);
			if (status)
				nse_err(hw, "[%s] FAIL: aq_ephy_cmd_get_cmis_int_status( QSFP ), status=%d", __func__, status);
		}
	} else {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] ephy_type=%d not impl", __func__, ephy_info->ephy_type);
	}

	return status;
}

static bool
ephy_status_is_module_present(struct nse_hw *hw, bool status_new_or_old)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	bool ret = false;

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) {
		if (status_new_or_old)
			ret = ephy_info->ftype_info.status.valid &&
					ephy_info->ftype_info.status.present;
		else
			ret = ephy_info->ftype_info.status_old.valid &&
					ephy_info->ftype_info.status_old.present;
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		if (status_new_or_old)
			ret = ephy_info->sfp_info.pin_status.valid &&
					!ephy_info->sfp_info.pin_status.mod_abs;
		else
			ret = ephy_info->sfp_info.pin_status_old.valid &&
					!ephy_info->sfp_info.pin_status_old.mod_abs;
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		if (status_new_or_old)
			ret = ephy_info->qsfp_info.pin_status.valid &&
					!ephy_info->qsfp_info.pin_status.modprsl;
		else
			ret = ephy_info->qsfp_info.pin_status_old.valid &&
					!ephy_info->qsfp_info.pin_status_old.modprsl;
	} else {	/* unknown ephy_type, consider always present */
		ret = true;
	}

	return ret;
}

static void ephy_status_sync_old_new(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) {
		memcpy(&ephy_info->ftype_info.status_old, &ephy_info->ftype_info.status,
		       sizeof(ephy_info->ftype_info.status));
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		memcpy(&ephy_info->sfp_info.pin_status_old, &ephy_info->sfp_info.pin_status,
		       sizeof(ephy_info->sfp_info.pin_status));

		memcpy(&ephy_info->sfp_info.cmis_info.int_status_old,
		       &ephy_info->sfp_info.cmis_info.int_status,
		       sizeof(ephy_info->sfp_info.cmis_info.int_status));
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		memcpy(&ephy_info->qsfp_info.pin_status_old, &ephy_info->qsfp_info.pin_status,
		       sizeof(ephy_info->qsfp_info.pin_status));

		memcpy(&ephy_info->qsfp_info.sff8636_info.int_status_old,
		       &ephy_info->qsfp_info.sff8636_info.int_status,
		       sizeof(ephy_info->qsfp_info.sff8636_info.int_status));

		memcpy(&ephy_info->qsfp_info.cmis_info.int_status_old,
		       &ephy_info->qsfp_info.cmis_info.int_status,
		       sizeof(ephy_info->qsfp_info.cmis_info.int_status));
	}
}

static int
ephy_mem_read_basic_cmis(struct nse_hw *hw, u8 *bytes, u32 ephy_type)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	struct xsfp_cmis_info *cinfo = NULL;
	u8 bytes_len_out = 0;
	u8 mod_addr;
	int (* read_bytes_func)(struct nse_hw *, bool,
					    u8, u32,
					    u8, u8, u8, u8,
					    u8 *, u8 *);
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] ephy_type=%d", __func__, ephy_type);

	if (ephy_type != NSE_EPHY_TYPE_SFP && ephy_type != NSE_EPHY_TYPE_QSFP) {
		nse_err(hw, "[%s] BAD: ephy_type=%d, CMIS only work for SFP, QSFP", __func__, ephy_type);
		return NSE_ERR_PARAM;
	}

	mod_addr = 0xA0;

	if (ephy_type == NSE_EPHY_TYPE_SFP) {
		read_bytes_func = &nse_aq_ephy_cmd_sfp_read_bytes;

		cinfo = &ephy_info->sfp_info.cmis_info;
	} else {
		read_bytes_func = &nse_aq_ephy_cmd_qsfp_read_bytes;

		cinfo = &ephy_info->qsfp_info.cmis_info;
	}

	/*
	 * Table 8-3 Lower Memory Overview --- skip some fields not important
	 */

	/* bytes: 0 - 41 */
	status = read_bytes_func(hw, false, mod_addr, XSFP_MNG_IF_TYPE_CMIS,
				 0, 0, 0, 42, &bytes[0], &bytes_len_out);
	if (status || bytes_len_out != 42) {
		nse_err(hw, "[%s, %d] FAIL: status=%d, bytes_len_out=%d", __func__, __LINE__,
			status, bytes_len_out);
		return NSE_ERR_IO;
	}

	/* bytes: 85 - 117 */
	status = read_bytes_func(hw, false, mod_addr, XSFP_MNG_IF_TYPE_CMIS,
				 0, 0, 85, 33, &bytes[85], &bytes_len_out);
	if (status || bytes_len_out != 33) {
		nse_err(hw, "[%s, %d] FAIL: status=%d, bytes_len_out=%d", __func__, __LINE__,
			status, bytes_len_out);
		return NSE_ERR_IO;
	}

	/*
	 * Table 8-22 Page 00h Overview --- skip some fields not important
	 */

	/* bytes: 128 - 212 */
	status = read_bytes_func(hw, false, mod_addr, XSFP_MNG_IF_TYPE_CMIS,
				 0, 0, 128, 85, &bytes[128], &bytes_len_out);
	if (status || bytes_len_out != 85) {
		nse_err(hw, "[%s, %d] FAIL: status=%d, bytes_len_out=%d", __func__, __LINE__,
			status, bytes_len_out);
		return NSE_ERR_IO;
	}

	ephy_info->raw_bytes_info.valid = true;

	memcpy(ephy_info->raw_bytes_info.cmis_bytes.mem_lp_up0, bytes, 256);

	ephy_info->raw_bytes_info.cmis_bytes.mem_model = bytes[2] & BIT(7);	/* prev parse */

	cinfo->mem_model = bytes[2] & BIT(7);

	if (cinfo->mem_model)	/* Flat Memory does not have more pages */
		return status;

	/*
	 * Table 8-36 Page 01h Overview
	 */

	/* bytes: 128 - 158 */
	status = read_bytes_func(hw, false, mod_addr, XSFP_MNG_IF_TYPE_CMIS,
				 0, 1, 128, 31, &bytes[128], &bytes_len_out);
	if (status || bytes_len_out != 31) {
		nse_err(hw, "[%s, %d] FAIL: status=%d, bytes_len_out=%d", __func__, __LINE__,
			status, bytes_len_out);
		return NSE_ERR_IO;
	}

	memcpy(ephy_info->raw_bytes_info.cmis_bytes.mem_up1, &bytes[128], 31);

	return status;
}

static int
ephy_mem_read_basic_sfp(struct nse_hw *hw, u8 *bytes)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	u8 bytes_len_out = 0;
	bool bytes_ready_in_cbuf = false;
	int status = NSE_SUCCESS;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	status = nse_aq_ephy_cmd_sfp_query_bytes_ready_in_cbuf(hw, &bytes_ready_in_cbuf);
	if (!status) { /* FW support this query, then check query result. If a old FW does not
			  support this query, we simply continue */
		if (!bytes_ready_in_cbuf) {
			nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] bytes_ready_in_cbuf=false, retry again later", __func__);
			return NSE_ERR_AGAIN;
		}
	}

	status = nse_aq_ephy_cmd_sfp_read_bytes(hw, false, 0xA0, XSFP_MNG_IF_TYPE_UNKNOWN,
						0, 0, 0, 1,
						bytes, &bytes_len_out);
	if (status || bytes_len_out != 1) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd_sfp_read_bytes(dev_id), status=%d, bytes_len_out=%d",
			__func__, status, bytes_len_out);
		return NSE_ERR_IO;
	}

	ephy_info->sfp_info.dev_id = bytes[0];

	if (ephy_info->sfp_info.dev_id != SFF_DEV_ID_SFP_SFF8472 &&
	    ephy_info->sfp_info.dev_id != SFF_DEV_ID_SFP_PLUS_CMIS) {
		nse_err(hw, "[%s] BAD: dev_id=%d, not SFP", __func__, ephy_info->sfp_info.dev_id);
		return NSE_ERR_NOT_SUP;
	}

	ephy_info->sfp_info.mng_if_type =
		is_sff_dev_id_is_cmis(bytes[0]) ? XSFP_MNG_IF_TYPE_CMIS : XSFP_MNG_IF_TYPE_SFF8472;

	ephy_info->raw_bytes_info.mng_if_type = ephy_info->sfp_info.mng_if_type;

	/*
	 * CMIS read logic
	 */
	if (ephy_info->sfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS) {
		status = ephy_mem_read_basic_cmis(hw, bytes, NSE_EPHY_TYPE_SFP);

		if (status)
			nse_err(hw, "[%s] FAIL: mem_read_basic_cmis(), status=%d",
				__func__, status);
		return status;
	}

	/*
	 * SFF-8472 read logic
	 */

	status = nse_aq_ephy_cmd_sfp_read_bytes(hw, false, 0xA0, ephy_info->sfp_info.mng_if_type,
						0, 0, 0, 128,
						bytes, &bytes_len_out);
	if (status || bytes_len_out != 128) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd_sfp_read_bytes(rest), status=%d, bytes_len_out=%d",
			__func__, status, bytes_len_out);
		return NSE_ERR_IO;
	}

	ephy_info->raw_bytes_info.valid = true;

	memcpy(ephy_info->raw_bytes_info.sff8472_bytes.mem_a0, bytes, 128);

	/* pre parse */
	ephy_info->raw_bytes_info.sff8472_bytes.impl_mem_a2 = !!(bytes[92] & BIT(6));
	ephy_info->raw_bytes_info.sff8472_bytes.need_addr_change = !!(bytes[92] & BIT(2));

	if (ephy_info->raw_bytes_info.sff8472_bytes.impl_mem_a2) {
		ephy_info->raw_bytes_info.ethtool_modinfo_type = ETH_MODULE_SFF_8472;
		ephy_info->raw_bytes_info.ethtool_modinfo_eeprom_len = ETH_MODULE_SFF_8472_LEN;

		bytes_len_out = 0;
		status = nse_aq_ephy_cmd_sfp_read_bytes(hw, false, 0xA2, XSFP_MNG_IF_TYPE_SFF8472,
							0, 0, 0, 127,	/* skip 127 - Page Select */
							ephy_info->raw_bytes_info.sff8472_bytes.mem_a2, &bytes_len_out);
		if (status || bytes_len_out != 127)
			nse_debug(hw, NSE_DBG_LMAC_PHY,
				  "[%s, %d] FAIL: read 0xA2 bytes, status=%d, bytes_len_out=%d, "
				  "but it's OK",
				  __func__, __LINE__, status, bytes_len_out);

		status = NSE_SUCCESS;
	} else {
		ephy_info->raw_bytes_info.ethtool_modinfo_type = ETH_MODULE_SFF_8079;
		ephy_info->raw_bytes_info.ethtool_modinfo_eeprom_len = ETH_MODULE_SFF_8079_LEN;
	}

	return status;
}

static int
ephy_mem_read_basic_qsfp(struct nse_hw *hw, u8 *bytes)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	u8 bytes_len_out = 0;
	bool bytes_ready_in_cbuf = false;
	int status = NSE_SUCCESS;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	status = nse_aq_ephy_cmd_qsfp_query_bytes_ready_in_cbuf(hw, &bytes_ready_in_cbuf);
	if (!status) { /* FW support this query, then check query result. If a old FW does not
			  support this query, we simply continue */
		if (!bytes_ready_in_cbuf) {
			nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] bytes_ready_in_cbuf=false, retry again later", __func__);
			return NSE_ERR_AGAIN;
		}
	}

	status = nse_aq_ephy_cmd_qsfp_read_bytes(hw, false, 0xA0, XSFP_MNG_IF_TYPE_UNKNOWN,
						 0, 0, 0, 1,
						 bytes, &bytes_len_out);
	if (status || bytes_len_out != 1) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd_qsfp_read_bytes(dev_id), status=%d, bytes_len_out=%d",
			__func__, status, bytes_len_out);
		return NSE_ERR_IO;
	}

	ephy_info->qsfp_info.dev_id = bytes[0];

	if (ephy_info->qsfp_info.dev_id != SFF_DEV_ID_QSFP &&
	    ephy_info->qsfp_info.dev_id != SFF_DEV_ID_QSFP_PLUS &&
	    ephy_info->qsfp_info.dev_id != SFF_DEV_ID_QSFP28 &&
	    ephy_info->qsfp_info.dev_id != SFF_DEV_ID_QSFP_PLUS_CMIS) {
		nse_err(hw, "[%s] BAD: QSFP dev_id=%d not supported.", __func__, ephy_info->qsfp_info.dev_id);
		return NSE_ERR_NOT_SUP;
	}

	ephy_info->qsfp_info.mng_if_type =
		is_sff_dev_id_is_cmis(bytes[0]) ? XSFP_MNG_IF_TYPE_CMIS : XSFP_MNG_IF_TYPE_SFF8636;

	ephy_info->raw_bytes_info.mng_if_type = ephy_info->qsfp_info.mng_if_type;

	/*
	 * CMIS read logic
	 */
	if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS) {
		status = ephy_mem_read_basic_cmis(hw, bytes, NSE_EPHY_TYPE_QSFP);

		if (status)
			nse_err(hw, "[%s] FAIL: mem_read_basic_cmis(), status=%d",
				__func__, status);
		return status;
	}

	/*
	 * SFF-8636 read logic
	 */

	status = nse_aq_ephy_cmd_qsfp_read_bytes(hw, false, 0xA0, XSFP_MNG_IF_TYPE_SFF8636,
						 0, 0, 1, 2,
						 &bytes[1], &bytes_len_out);

	if (status || bytes_len_out != 2) {
		nse_err(hw,
			"[%s] FAIL: aq_ephy_cmd_qsfp_read_bytes(status_indicators), status=%d, "
			"bytes_len_out=%d",
			__func__, status, bytes_len_out);
		return NSE_ERR_IO;
	}

	/* skip read 6.2.3 Interrupt Flags (Page 00h, Bytes 3-21) because its bits is read-clear */

	status = nse_aq_ephy_cmd_qsfp_read_bytes(hw, false, 0xA0, XSFP_MNG_IF_TYPE_SFF8636,
						 0, 0, 22, 234,
						 &bytes[22], &bytes_len_out);
	if (status || bytes_len_out != 234) {
		nse_err(hw, "[%s] FAIL: aq_ephy_cmd_qsfp_read_bytes(rest), status=%d, bytes_len_out=%d",
			__func__, status, bytes_len_out);
		return NSE_ERR_IO;
	}

	ephy_info->raw_bytes_info.valid = true;

	memcpy(ephy_info->raw_bytes_info.sff8636_bytes.mem_lp_up0, bytes, 256);

	ephy_info->raw_bytes_info.sff8636_bytes.mem_model = bytes[2] & BIT(2);	/* pre parse */

	if (ephy_info->raw_bytes_info.sff8636_bytes
		    .mem_model) { /* Bit 2 = 1b: Flat memory (lower and upper pages 00h only) */
		ephy_info->raw_bytes_info.ethtool_modinfo_type = ETH_MODULE_SFF_8436;
		ephy_info->raw_bytes_info.ethtool_modinfo_eeprom_len = ETH_MODULE_SFF_8436_LEN;
	} else {
		ephy_info->raw_bytes_info.ethtool_modinfo_type = ETH_MODULE_SFF_8636;
		ephy_info->raw_bytes_info.ethtool_modinfo_eeprom_len =
			ETH_MODULE_SFF_8636_MAX_LEN; /* ETH_MODULE_SFF_8636_LEN can not work with
							ethtool */
	}

	return status;
}

static int
ephy_mem_read_basic(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	u8 *bytes = NULL;
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] ephy_type=%d", __func__, ephy_info->ephy_type);

	if (lpinfo->static_flags &
	    LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) { /* also includes ephy_type == NSE_EPHY_TYPE_GEN_1G */
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] skip for STATIC_FLAG_EPHY_FTYPE", __func__);
		goto out;
	}

	bytes = rte_zmalloc(NULL, 256, 0);
	if (!bytes) {
		nse_err(hw, "[%s] FAIL: alloc memory", __func__);
		status = NSE_ERR_NOMEM;
		goto out;
	}

	if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		status = ephy_mem_read_basic_sfp(hw, bytes);
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		status = ephy_mem_read_basic_qsfp(hw, bytes);
	} else {
		nse_err(hw, "[%s] FAIL: not impl for ephy_type=%d", __func__, ephy_info->ephy_type);
		status = NSE_ERR_NOT_IMPL;
	}

out:
	if (bytes)
		rte_free(bytes);

	return status;
}

static void ephy_mem_dump_basic_raw_sfp_sff8472(struct nse_hw *hw, struct nse_ephy_info *ephy_info)
{
	u8 *m = ephy_info->raw_bytes_info.sff8472_bytes.mem_a0;
	char str[32];

	nse_info(hw, "SFP(SFF8472) mem - A0h");

	nse_info(hw, "\t [0] id: %X", m[0]);
	nse_info(hw, "\t [1] ext id: %X", m[1]);
	nse_info(hw, "\t [2] connector: %X", m[2]);

	nse_info(hw, "\t [3] 10g_eth_and_ib_compliance: %X", m[3]);
	nse_info(hw, "\t [6] eth_compliance: %X", m[6]);
	nse_info(hw, "\t [7] channel link length and channel tech: %X", m[7]);
	nse_info(hw, "\t [8] channel tech and cable tech: %X", m[8]);
	nse_info(hw, "\t [9] channel transmission media: %X", m[9]);
	nse_info(hw, "\t [10] channel speed: %X", m[10]);

	nse_info(hw, "\t [11] encoding: %X", m[11]);
	nse_info(hw, "\t [12] signaling rate,nominal: %X", m[12]);
	nse_info(hw, "\t [13] rate identifier: %X", m[13]);

	nse_info(hw, "\t [14] length(SMF, km): %X", m[14]);
	nse_info(hw, "\t [15] length(SMF): %X", m[15]);
	nse_info(hw, "\t [16] length(50um): %X", m[16]);
	nse_info(hw, "\t [17] length(62.5um): %X", m[17]);
	nse_info(hw, "\t [18] length(OM4 or copper cable): %X", m[18]);
	nse_info(hw, "\t [19] length(OM3): %X", m[19]);

	memset(str, 0, 32);
	memcpy(str, &m[20], 16);
	nse_info(hw, "\t [20-35] vendor name: %s", str);

	nse_info(hw, "\t [36] ext compliance: %X", m[36]);

	nse_info(hw, "\t [37-39] vendor OUI: %X %X %X", m[37], m[38], m[39]);

	memset(str, 0, 32);
	memcpy(str, &m[56], 4);
	nse_info(hw, "\t [56-59] vendor rev: %s", str);

	nse_info(hw, "\t [60-61] wave length: %X %X", m[60], m[61]);

	nse_info(hw, "\t [62] channel speed 2: %X", m[62]);

	nse_info(hw, "\t [64-65] options: %X %X", m[64], m[65]);

	nse_info(hw, "\t [66] BR,max: %X", m[66]);
	nse_info(hw, "\t [67] BR,min: %X", m[67]);

	memset(str, 0, 32);
	memcpy(str, &m[68], 16);
	nse_info(hw, "\t [68-83] vendor SN: %s", str);

	memset(str, 0, 32);
	memcpy(str, &m[84], 8);
	nse_info(hw, "\t [84-91] date code: %s", str);

	nse_info(hw, "\t [92] diagnostic monitoring type: %X", m[92]);
	nse_info(hw, "\t [93] enhanced options: %X", m[93]);
	nse_info(hw, "\t [94] SFF-8472 compliance: %X", m[94]);
}

static void ephy_mem_dump_basic_raw_qsfp_sff8636(struct nse_hw *hw, struct nse_ephy_info *ephy_info)
{
	u8 *m = ephy_info->raw_bytes_info.sff8636_bytes.mem_lp_up0;
	char str[32];

	nse_info(hw, "QSFP(SFF8636) mem - A0h - lower page");

	nse_info(hw, "\t [0] id: %X", m[0]);
	nse_info(hw, "\t [1] rev compliance: %X", m[1]);
	nse_info(hw, "\t [2] status: %X", m[2]);

	nse_info(hw, "\t [100] M-Tx/M-Rx Mask: %X", m[100]);
	nse_info(hw, "\t [101] M-Tx Adapt EQ Fault / Transmitter Fault Mask: %X", m[101]);
	nse_info(hw, "\t [102] M-Tx/M-Rx CDR LOL Mask: %X", m[102]);
	nse_info(hw, "\t [103] M-Temp Mask: %X", m[103]);
	nse_info(hw, "\t [104] M-Vcc Mask: %X", m[104]);

	nse_info(hw, "QSFP mem(SFF8636) - A0h - upper page 0");

	nse_info(hw, "\t [128] id: %X", m[128]);
	nse_info(hw, "\t [129] ext id: %X", m[129]);
	nse_info(hw, "\t [130] connector: %X", m[130]);

	nse_info(hw, "\t [131] 10_40_100G_eth_compliance: %X", m[131]);
	nse_info(hw, "\t [134] 1G_eth_compliance: %X", m[134]);

	nse_info(hw, "\t [135] channel link length and channel tech: %X", m[135]);
	nse_info(hw, "\t [136] channel tech: %X", m[136]);
	nse_info(hw, "\t [137] channel transmission media and mod cap: %X", m[137]);
	nse_info(hw, "\t [138] channel speed: %X", m[138]);

	nse_info(hw, "\t [139] encoding: %X", m[139]);
	nse_info(hw, "\t [140] BR, nominal: %X", m[140]);
	nse_info(hw, "\t [141] ext rate select compliance: %X", m[141]);

	nse_info(hw, "\t [145] Length (OM1) or Copper Cable Attenuation: %X", m[145]);
	nse_info(hw, "\t [146] Length: Cable Assembly or Optical Fiber (OM4): %X", m[146]);
	nse_info(hw, "\t [147] Device Technology: %X", m[147]);

	memset(str, 0, 32);
	memcpy(str, &m[148], 16);
	nse_info(hw, "\t [148-163] vendor name: %s", str);

	nse_info(hw, "\t [165-167] vendor OUI: %X %X %X", m[165], m[166], m[167]);

	memset(str, 0, 32);
	memcpy(str, &m[168], 16);
	nse_info(hw, "\t [168-183] vendor PN: %s", str);

	memset(str, 0, 32);
	memcpy(str, &m[184], 2);
	nse_info(hw, "\t [184-185] vendor rev: %s", str);

	nse_info(hw, "\t [192] ext compliance: %X", m[192]);

	nse_info(hw, "\t [193-195] options: %X %X %X", m[193], m[194], m[195]);

	memset(str, 0, 32);
	memcpy(str, &m[196], 16);
	nse_info(hw, "\t [196-211] vendor SN: %s", str);

	memset(str, 0, 32);
	memcpy(str, &m[212], 8);
	nse_info(hw, "\t [212-219] date code: %s", str);

	nse_info(hw, "\t [220] diagnostic monitoring type: %X", m[220]);

	nse_info(hw, "\t [221] enhanced options: %X", m[221]);
}

static void ephy_mem_dump_basic_raw_cmis(struct nse_hw *hw, struct nse_ephy_info *ephy_info,
					 u32 ephy_type)
{
	u8 *m;
	char str[32];
	int i = 0, j = 0;

	m = ephy_info->raw_bytes_info.cmis_bytes.mem_lp_up0;

	nse_info(hw, "%s(CMIS) mem - lower page", (ephy_type == NSE_EPHY_TYPE_SFP) ? "SFP" : "QSFP");

	nse_info(hw, "\t [0] SFF8024Identifier: %X", m[0]);
	nse_info(hw, "\t [1] CmisRevision: %X", m[1]);
	nse_info(hw, "\t [2] : %X", m[2]);
	nse_info(hw, "\t [3] Global Status: %X", m[3]);
	nse_info(hw, "\t [39-40] Module Active Firmware Version: %X, %X", m[39], m[40]);
	nse_info(hw, "\t [41] ModuleFaultCause: %X", m[41]);

	nse_info(hw, "\t [85] MediaType: %X", m[85]);

	i = 1;
	j = 86;
	for (i = 1; i <= 8; i++) {
		nse_info(hw, "\t [%d] HostInterfaceIDApp%d: %X", j, i, m[j]);
		j++;
		nse_info(hw, "\t [%d] MediaInterfaceID%d: %X", j, i, m[j]);
		j++;
		nse_info(hw, "\t [%d] HostLaneCountApp%d,  MediaLaneCountApp%d: %X", j, i, i, m[j]);
		j++;
		nse_info(hw, "\t [%d] HostLaneAssignmentOptionsApp%d: %X", j, i, m[j]);
		j++;
	}

	nse_info(hw, "%s(CMIS) mem - page 00", (ephy_type == NSE_EPHY_TYPE_SFP) ? "SFP" : "QSFP");

	memset(str, 0, 32);
	memcpy(str, &m[129], 16);
	nse_info(hw, "\t [129-144] VendorName: %s", str);

	nse_info(hw, "\t [145-147] VendorOUI: %X %X %X", m[145], m[146], m[147]);

	memset(str, 0, 32);
	memcpy(str, &m[148], 16);
	nse_info(hw, "\t [148-163] VendorPN: %s", str);

	memset(str, 0, 32);
	memcpy(str, &m[166], 16);
	nse_info(hw, "\t [166-181] VendorSN: %s", str);

	memset(str, 0, 32);
	memcpy(str, &m[182], 8);
	nse_info(hw, "\t [182-189] DateCode: %s", str);

	memset(str, 0, 32);
	memcpy(str, &m[190], 10);
	nse_info(hw, "\t [190-199] CLEICode: %s", str);

	nse_info(hw, "\t [200] ModulePowerClass: %X", m[200]);
	nse_info(hw, "\t [201] MaxPower: %X", m[201]);

	nse_info(hw, "\t [203] ConnectorType: %X", m[203]);

	nse_info(hw, "\t [210] MediaLaneInformation: %X", m[210]);

	nse_info(hw, "\t [212] MediaInterfaceTechnology: %X", m[212]);

	if (m[2] & BIT(7))	/* flat memory, no other pages */
		return;

	m = ephy_info->raw_bytes_info.cmis_bytes.mem_up1;

	nse_info(hw, "%s(CMIS) mem - page 01", (ephy_type == NSE_EPHY_TYPE_SFP) ? "SFP" : "QSFP");

	nse_info(hw, "\t [142] Supported Pages: %X", m[142 - 128]);

	nse_info(hw, "\t [157-158] Supported Flags: %X, %X", m[157 - 128], m[158 - 128]);
}

static void ephy_mem_dump_basic_raw(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;

	if (lpinfo->static_flags & (LMAC_PHY_STATIC_FLAG_EPHY_FTYPE | LMAC_PHY_STATIC_FLAG_USE_TEST_PHY)) {
		nse_info(hw, "FTYPE or TEST_PHY: no data");
		return;
	}

	if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		if (ephy_info->sfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8472)
			ephy_mem_dump_basic_raw_sfp_sff8472(hw, ephy_info);
		else if (ephy_info->sfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS)
			ephy_mem_dump_basic_raw_cmis(hw, ephy_info, NSE_EPHY_TYPE_SFP);
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8636)
			ephy_mem_dump_basic_raw_qsfp_sff8636(hw, ephy_info);
		else if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS)
			ephy_mem_dump_basic_raw_cmis(hw, ephy_info, NSE_EPHY_TYPE_QSFP);
	} else
		nse_info(hw, "[%s] not impl for ephy_type=%d", __func__, ephy_info->ephy_type);
}

static void ephy_mem_dump_basic_parsing_result_sfp_sff8472(struct nse_hw *hw,
							   struct nse_ephy_info *ephy_info)
{
	struct nse_ephy_sfp_info *sfp_info = &ephy_info->sfp_info;

	nse_info(hw, "SFP(SFF8472) parsing info");

	nse_info(hw, "\t dev_id=%X", sfp_info->dev_id);
//	nse_info(hw, "\t dev_ext_id=%X", sfp_info->sff8472_info.dev_ext_id);

	nse_info(hw, "\t impl_rate_select=%d", sfp_info->sff8472_info.impl_rate_select);
	nse_info(hw, "\t impl_tx_disable=%d", sfp_info->sff8472_info.impl_tx_disable);
	nse_info(hw, "\t impl_tx_fault=%d", sfp_info->sff8472_info.impl_tx_fault);
	nse_info(hw, "\t impl_rx_los=%d", sfp_info->sff8472_info.impl_rx_los);

	nse_info(hw, "\t impl_mem_a2=%d", sfp_info->sff8472_info.impl_mem_a2);
	nse_info(hw, "\t need_addr_change=%d", sfp_info->sff8472_info.need_addr_change);

	nse_info(hw, "\t cable_tech=%d", sfp_info->sff8472_info.cable_tech);

	nse_info(hw, "\t compliance_ext_code=0x%X", sfp_info->sff8472_info.compliance_ext_code);
	nse_info(hw, "\t compliance_10g_eth_codes=0x%X", sfp_info->sff8472_info.compliance_10g_eth_codes);
}

static void ephy_mem_dump_basic_parsing_result_qsfp_sff8636(struct nse_hw *hw,
							    struct nse_ephy_info *ephy_info)
{
	struct nse_ephy_qsfp_info *qsfp_info = &ephy_info->qsfp_info;

	nse_info(hw, "QSFP(SFF8636) parsing info");

	nse_info(hw, "\t dev_id=%X", qsfp_info->dev_id);

	nse_info(hw, "\t impl_rate_select=%d", qsfp_info->sff8636_info.impl_rate_select);
	nse_info(hw, "\t rate_select_version=%d", qsfp_info->sff8636_info.rate_select_version);
	nse_info(hw, "\t impl_tx_disable=%d", qsfp_info->sff8636_info.impl_tx_disable);
	nse_info(hw, "\t impl_tx_fault=%d", qsfp_info->sff8636_info.impl_tx_fault);
	nse_info(hw, "\t impl_tx_los=%d", qsfp_info->sff8636_info.impl_tx_los);

	nse_info(hw, "\t compliance_10g_40g_100g_eth_codes=0x%X",
		 qsfp_info->sff8636_info.compliance_10g_40g_100g_eth_codes);
	nse_info(hw, "\t compliance_ext_code=0x%X", qsfp_info->sff8636_info.compliance_ext_code);
}

static void ephy_mem_dump_basic_parsing_result_cmis(struct nse_hw *hw,
						    struct nse_ephy_info *ephy_info, u32 ephy_type)
{
	struct xsfp_cmis_info *ci;

	nse_info(hw, "%s(CMIS) parsing info", (ephy_type == NSE_EPHY_TYPE_SFP) ? "SFP" : "QSFP");

	if (ephy_type == NSE_EPHY_TYPE_SFP) {
		ci = &ephy_info->sfp_info.cmis_info;

		nse_info(hw, "\t dev_id=%X", ephy_info->sfp_info.dev_id);
	} else {
		ci = &ephy_info->qsfp_info.cmis_info;

		nse_info(hw, "\t dev_id=%X", ephy_info->qsfp_info.dev_id);
	}

	nse_info(hw, "\t mem_model=%X", ci->mem_model);

	nse_info(hw, "\t host_if_id=%X", ci->host_if_id);
	nse_info(hw, "\t media_if_id=%X", ci->media_if_id);
	nse_info(hw, "\t host_lane_cnt=%X", ci->host_lane_cnt);
	nse_info(hw, "\t media_lane_cnt=%X", ci->media_lane_cnt);
	nse_info(hw, "\t media_lane_info=%X", ci->media_lane_info);
	nse_info(hw, "\t media_if_tech=%X", ci->media_if_tech);
	nse_info(hw, "\t supported_pages_adv=%X", ci->supported_pages_adv);

	nse_info(hw, "\t impl_tx_los=%d", ci->impl_tx_los);
	nse_info(hw, "\t impl_tx_fault=%d", ci->impl_tx_fault);
	nse_info(hw, "\t impl_rx_los=%d", ci->impl_rx_los);
}

static void ephy_mem_dump_basic_parsing_result(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;

	nse_info(hw, "is_supported_mod=%d", ephy_info->is_supported_mod);

	nse_info(hw, "mod_supported_link_speeds=0x%X", ephy_info->mod_supported_link_speeds);
	nse_info(hw, "mod_supported_link_types=0x%lX", (unsigned long)ephy_info->mod_supported_link_types);
	nse_info(hw, "mod_media_type=0x%X", ephy_info->mod_media_type);
	nse_info(hw, "mod_an_supported=%d", ephy_info->mod_an_supported);
	nse_info(hw, "mod_supported_fec=0x%X(%s)", ephy_info->mod_supported_fec,
		 fec_str(ephy_info->mod_supported_fec));

	if (lpinfo->static_flags & (LMAC_PHY_STATIC_FLAG_EPHY_FTYPE | LMAC_PHY_STATIC_FLAG_USE_TEST_PHY))
		return;

	if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
		if (ephy_info->sfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8472)
			ephy_mem_dump_basic_parsing_result_sfp_sff8472(hw, ephy_info);
		else if (ephy_info->sfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS)
			ephy_mem_dump_basic_parsing_result_cmis(hw, ephy_info, NSE_EPHY_TYPE_SFP);
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8636)
			ephy_mem_dump_basic_parsing_result_qsfp_sff8636(hw, ephy_info);
		else if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS)
			ephy_mem_dump_basic_parsing_result_cmis(hw, ephy_info, NSE_EPHY_TYPE_QSFP);
	} else
		nse_info(hw, "[%s] not impl for ephy_type=%d", __func__, ephy_info->ephy_type);
}

static void ephy_mem_parse_basic_cmis(struct nse_hw *hw, struct nse_ephy_info *ephy_info,
				      u32 ephy_type)
{
	struct xsfp_cmis_info *ci;
	u8 *m;
	int i = 0, j = 0;

	ephy_info->mod_supported_link_speeds = 0;
	ephy_info->mod_supported_link_types = 0;
	ephy_info->mod_media_type = MEDIA_FIBER;	/* default, may be overwritten later */
	ephy_info->mod_supported_fec = FEC_OFF;
	ephy_info->mod_an_supported = false;

	if (ephy_type == NSE_EPHY_TYPE_SFP)
		ci = &ephy_info->sfp_info.cmis_info;
	else
		ci = &ephy_info->qsfp_info.cmis_info;

	m = ephy_info->raw_bytes_info.cmis_bytes.mem_lp_up0;

	ci->media_type = m[85];

	/* App1*/
	i = 1;
	j = 86;
	for (i = 1; i <= 8; i++) {
		ci->host_if_id = m[j];
		j++;

		ci->media_if_id = m[j];
		j++;

		ci->host_lane_cnt = m[j] >> 4;
		ci->media_lane_cnt = m[j] & 0xF;
		j++;

		j++;	/* skip HostLaneAssignmentOptions */

		if (ci->host_if_id != 0xFF)	/* first non-empty one */
			break;
	}

	ci->media_lane_info = m[210];

	ci->media_if_tech = m[212];

	if (!ci->mem_model) {	/* Paged memory */
		m = ephy_info->raw_bytes_info.cmis_bytes.mem_up1;

		ci->supported_pages_adv = m[(142 - 128)];

		ci->impl_tx_los = !!(m[(157 - 128)] & BIT(1));
		ci->impl_tx_fault = !!(m[(157 - 128)] & BIT(0));
		ci->impl_rx_los = !!(m[(158 - 128)] & BIT(1));
	}

	if (ci->media_type == 0x1 || ci->media_type == 0x2) {
		ephy_info->mod_media_type = MEDIA_FIBER;
	} else if (ci->media_type == 0x3 || ci->media_type == 0x4) {
		ephy_info->mod_media_type = MEDIA_DAC;
	} else {
		nse_err(hw, "[%s] CMIS media_type=%X, not supported by us", __func__, ci->media_type);
		return;
	}

	/* <<SFF-8024>> / 4.6.1 Host Electrical Interface IDs*/
	if (ci->host_if_id == 0x14 ||
	    ci->host_if_id == 0x15 ||
	    ci->host_if_id == 0x16) {
		ephy_info->mod_supported_link_speeds = NSE_ETH_LINK_SPEED_25GB;
		ephy_info->mod_supported_link_types = NSE_ETH_LINK_TYPE_25GBASER;

		if (ci->host_if_id == 0x14)
			ephy_info->mod_supported_fec |= FEC_RS;
		else if (ci->host_if_id == 0x16)
			ephy_info->mod_supported_fec |= FEC_OFF;
	} else if (ci->host_if_id == 0x17) {
		ephy_info->mod_supported_link_speeds = NSE_ETH_LINK_SPEED_40GB;
		ephy_info->mod_supported_link_types = NSE_ETH_LINK_TYPE_40GBASER4;
	} else if (ci->host_if_id == 0x43 ||
		   ci->host_if_id == 0x44 ||
		   ci->host_if_id == 0x45) {
		ephy_info->mod_supported_link_speeds = NSE_ETH_LINK_SPEED_50GB;
		ephy_info->mod_supported_link_types = NSE_ETH_LINK_TYPE_50GBASER2;

		if (ci->host_if_id == 0x43)
			ephy_info->mod_supported_fec |= FEC_RS;
		else if (ci->host_if_id == 0x44)
			ephy_info->mod_supported_fec |= FEC_BASER;
		else
			ephy_info->mod_supported_fec |= FEC_OFF;
	} else if (ci->host_if_id == 0x18) {
		ephy_info->mod_supported_link_speeds = NSE_ETH_LINK_SPEED_50GB;
		ephy_info->mod_supported_link_types = NSE_ETH_LINK_TYPE_50GBASER1;
	} else if (ci->host_if_id == 0x1A) {
		ephy_info->mod_supported_link_speeds = NSE_ETH_LINK_SPEED_100GB;
		ephy_info->mod_supported_link_types = NSE_ETH_LINK_TYPE_100GBASER4;
	} else if (ci->host_if_id == 0x1C) {
		ephy_info->mod_supported_link_speeds = NSE_ETH_LINK_SPEED_200GB;
		ephy_info->mod_supported_link_types = NSE_ETH_LINK_TYPE_200GBASER4;
	} else if (ci->host_if_id == 0x48) {
		ephy_info->mod_supported_link_speeds = NSE_ETH_LINK_SPEED_400GB;
		ephy_info->mod_supported_link_types = NSE_ETH_LINK_TYPE_400GBASER4;
	} else {
		nse_err(hw, "[%s] CMIS host_if_id=%X, not supported by us", __func__, ci->host_if_id);

		return;
	}

	/* should check <<SFF-8024>> / 4.6.2 Media Interface IDs, according to MediaType */
}

static void ephy_mem_parse_basic_sfp_sff8472(struct nse_hw *hw, struct nse_ephy_info *ephy_info)
{
	struct nse_ephy_sfp_info *sfp_info = &ephy_info->sfp_info;
	struct sfp_sff8472_info *sff8472_info = &sfp_info->sff8472_info;
	u8 *m = ephy_info->raw_bytes_info.sff8472_bytes.mem_a0;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	ephy_info->mod_supported_link_speeds = 0;
	ephy_info->mod_supported_link_types = 0;
	ephy_info->mod_media_type = MEDIA_FIBER;	/* default, overwritten later */
	ephy_info->mod_supported_fec = FEC_OFF;
	ephy_info->mod_an_supported = false;

	sff8472_info->impl_rate_select = !!(m[65] & BIT(5));
	sff8472_info->impl_tx_disable = !!(m[65] & BIT(4));
	sff8472_info->impl_tx_fault = !!(m[65] & BIT(3));
	sff8472_info->impl_rx_los = !!(m[65] & BIT(1));

	sff8472_info->impl_mem_a2 = !!(m[92] & BIT(6));
	sff8472_info->need_addr_change = !!(m[92] & BIT(2));

	sff8472_info->cable_tech = m[8];

	sff8472_info->compliance_10g_eth_codes = (m[3] & 0xF0);	/* bits: 7,6,5,4 */
	sff8472_info->compliance_ext_code = m[36];

	if (sff8472_info->compliance_10g_eth_codes) {
		ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_10GB;
		ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_10GBASER;

		ephy_info->mod_supported_fec |= FEC_BASER;		/* 10G only support BASER */
	}

	if (sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GAOC_TYPE_1 ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseSR ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseLR ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseER ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GACC_TYPE_1 ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseCR_RS_FEC ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseCR_BASER_FEC ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseCR_NO_FEC ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GAOC_TYPE_2 ||
	    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GACC_TYPE_2) {
		ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_25GB;
		ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_25GBASER;
		ephy_info->mod_supported_fec |= (FEC_BASER | FEC_RS);	/* 25G support BASER and RS */

		if (sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GACC_TYPE_1 ||
		    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseCR_RS_FEC ||
		    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseCR_BASER_FEC ||
		    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GbaseCR_NO_FEC ||
		    sff8472_info->compliance_ext_code == SFF_EXT_COMPLIANCE_25GACC_TYPE_2) {
			ephy_info->mod_media_type = MEDIA_DAC;
			ephy_info->mod_an_supported = true;
		}
	}

	if ((sff8472_info->cable_tech &
	     (BIT(3) | BIT(2))) && /* Active Cable, Passive Cable, then means this mod is DAC */
	    sff8472_info->compliance_ext_code != SFF_EXT_COMPLIANCE_25GAOC_TYPE_1 &&
	    sff8472_info->compliance_ext_code != SFF_EXT_COMPLIANCE_25GAOC_TYPE_2) {
		/* some AOC module announce they are Active Cable, but they are not DAC */

		ephy_info->mod_media_type = MEDIA_DAC;

		ephy_info->mod_an_supported = true;
	}

	/* some 10G DAC does not announce their link speed capability in byte 3 and byte 36
	 * here we assume it is at least 10G since it can be plugged into SFP cage and read its bytes */
	if (ephy_info->mod_media_type == MEDIA_DAC) {
		ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_10GB;
		ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_10GBASER;
	}

	/* DAC is 10G only, then FW/SW does not do AN, but just set_link */
	if (ephy_info->mod_supported_link_speeds == NSE_ETH_LINK_SPEED_10GB)
		ephy_info->mod_an_supported = false;


	/* 10G only support BASER */
	if (ephy_info->mod_supported_link_speeds == NSE_ETH_LINK_SPEED_10GB)
		ephy_info->mod_supported_fec |= (FEC_BASER);
	else
		ephy_info->mod_supported_fec |= (FEC_BASER | FEC_RS);	/* seems we always set it */
}

static void ephy_mem_parse_basic_sfp(struct nse_hw *hw, struct nse_ephy_info *ephy_info)
{
	if (ephy_info->sfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8472)
		ephy_mem_parse_basic_sfp_sff8472(hw, ephy_info);
	else if (ephy_info->sfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS)
		ephy_mem_parse_basic_cmis(hw, ephy_info, NSE_EPHY_TYPE_SFP);
}

static void ephy_mem_parse_basic_qsfp_sff8636(struct nse_hw *hw, struct nse_ephy_info *ephy_info)
{
	struct nse_ephy_qsfp_info *qsfp_info = &ephy_info->qsfp_info;
	struct qsfp_sff8636_info *sff8636_info = &qsfp_info->sff8636_info;
	u8 *m = ephy_info->raw_bytes_info.sff8636_bytes.mem_lp_up0;
	u8 val;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	ephy_info->mod_supported_link_speeds = 0;
	ephy_info->mod_supported_link_types = 0;
	ephy_info->mod_media_type = MEDIA_FIBER;	/* default, may be overwritten later */
	ephy_info->mod_supported_fec = FEC_OFF;
	ephy_info->mod_an_supported = false;

	sff8636_info->mem_model = m[2] & BIT(2);

	sff8636_info->impl_rate_select = !!(m[195] & BIT(5));
	sff8636_info->rate_select_version = m[141];
	sff8636_info->impl_tx_disable = !!(m[195] & BIT(4));
	sff8636_info->impl_tx_fault = !!(m[195] & BIT(3));
	sff8636_info->impl_tx_los = !!(m[195] & BIT(1));

	sff8636_info->compliance_10g_40g_100g_eth_codes = m[131];
	sff8636_info->compliance_ext_code = m[192];

	sff8636_info->connector_type = m[130];
	sff8636_info->length_ca_or_of = m[146];
	sff8636_info->dev_tech = m[147];

	if (sff8636_info->compliance_10g_40g_100g_eth_codes & 0x70) {	/* BIT(6,5,4)*/
		ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_10GB;
		ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_10GBASER;

		ephy_info->mod_supported_fec |= FEC_BASER;
	}

	if (sff8636_info->compliance_10g_40g_100g_eth_codes & 0xF) {	/* BIT(3,2,1,0) */
		ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_40GB;
		ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_40GBASER4;

		ephy_info->mod_supported_fec |= (FEC_BASER | FEC_RS);

		if ((sff8636_info->compliance_10g_40g_100g_eth_codes & BIT(3)) ||
		    (sff8636_info->compliance_10g_40g_100g_eth_codes & BIT(0))) {
			ephy_info->mod_an_supported = true;
		}
	}

	if (sff8636_info->compliance_10g_40g_100g_eth_codes & BIT(7)) {
		if (sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_40GbaseER4 ||
		    sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_40GSWDM4) {
			ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_40GB;
			ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_40GBASER4;

			ephy_info->mod_supported_fec |= (FEC_BASER | FEC_RS);
		} else if (sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GAOC_TYPE_1 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GbaseSR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GbaseLR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GbaseER4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GCWDM4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GACC_TYPE_1 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GbaseCR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GAOC_TYPE_2 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GACC_TYPE_2 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GWDM_1500NM ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GSWDM4) {
			ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_100GB;
			ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_100GBASER4;

			ephy_info->mod_supported_fec |= FEC_RS;

			if (sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GACC_TYPE_1 ||
			    sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GbaseCR4 ||
			    sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_100GACC_TYPE_2) {
				ephy_info->mod_an_supported = true;

			}
		} else if (sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_200GbaseCR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_200GbaseSR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_200GbaseDR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_200GbaseLR4) {
			ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_200GB;
			ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_200GBASER4;

			ephy_info->mod_supported_fec |= FEC_RS;

			if (sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_200GbaseCR4) {
				ephy_info->mod_an_supported = true;

			}
		} else if (sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_400GbaseCR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_400GbaseDR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_400GbaseFR4 ||
			sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_400GbaseLR4) {
			ephy_info->mod_supported_link_speeds |= NSE_ETH_LINK_SPEED_400GB;
			ephy_info->mod_supported_link_types |= NSE_ETH_LINK_TYPE_400GBASER4;

			ephy_info->mod_supported_fec |= FEC_RS;

			if (sff8636_info->compliance_ext_code == SFF_EXT_COMPLIANCE_400GbaseCR4) {
				ephy_info->mod_an_supported = true;

			}
		}
	} else {
		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "[%s] INFO: qsfp_mod, byte 131=%X, BIT(7)=false, does not any "
			  "compliance_ext_code",
			  __func__, sff8636_info->compliance_10g_40g_100g_eth_codes);
	}

	val = (sff8636_info->dev_tech >> 4);	/* Transmitter technology */
	if (val >= 0xA) {	/* Table 6-20 Transmitter Technology (Page 00h Byte 147 Bits 7-4) */
		ephy_info->mod_media_type = MEDIA_DAC;
		ephy_info->mod_an_supported = true;
	}


	ephy_info->mod_supported_fec |= FEC_RS;
}

static void ephy_mem_parse_basic_qsfp(struct nse_hw *hw, struct nse_ephy_info *ephy_info)
{
	if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_SFF8636)
		ephy_mem_parse_basic_qsfp_sff8636(hw, ephy_info);
	else if (ephy_info->qsfp_info.mng_if_type == XSFP_MNG_IF_TYPE_CMIS)
		ephy_mem_parse_basic_cmis(hw, ephy_info, NSE_EPHY_TYPE_QSFP);
}

static void ephy_mem_parse_basic_ftype(struct nse_hw *hw, struct nse_ephy_info *ephy_info)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;

	ephy_info->mod_supported_link_speeds = lpinfo->supported_link_speeds;
	ephy_info->mod_supported_link_types = lpinfo->supported_link_types;

	ephy_info->mod_supported_fec = lpinfo->supported_fec;

	ephy_info->mod_an_supported = false;

	if (ephy_info->ephy_type == NSE_EPHY_TYPE_GEN_1G) {
		ephy_info->mod_media_type = MEDIA_BASET;
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP){
		ephy_info->mod_media_type = MEDIA_FIBER;
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
		ephy_info->mod_media_type = MEDIA_FIBER;
	}
}

static void ephy_mem_parse_basic(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;

	ephy_info->is_supported_mod = true;

	if (lpinfo->static_flags &
	    LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) { /* also includes ephy_type == NSE_EPHY_TYPE_GEN_1G */
		ephy_mem_parse_basic_ftype(hw, ephy_info);
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP)
		ephy_mem_parse_basic_sfp(hw, ephy_info);
	else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP)
		ephy_mem_parse_basic_qsfp(hw, ephy_info);
	else
		nse_info(hw, "[%s] not impl for ephy_type=%d", __func__, ephy_info->ephy_type);

	/* various sanity check */
	if (!(ephy_info->mod_supported_link_speeds & lpinfo->supported_link_speeds)) {
		nse_err(hw,
			"[%s] mod_supported_link_speeds (%X) and lp supported_link_speeds (%X) has "
			"no interset",
			__func__, ephy_info->mod_supported_link_speeds,
			lpinfo->supported_link_speeds);
		ephy_info->is_supported_mod = false;
	}

	if (!(ephy_info->mod_supported_link_types & lpinfo->supported_link_types)) {
		nse_err(hw,
			"[%s] mod_supported_link_types (%lX) and lp supported_link_types (%lX) has "
			"no interset",
			__func__, (unsigned long)ephy_info->mod_supported_link_types,
			(unsigned long)lpinfo->supported_link_types);
		ephy_info->is_supported_mod = false;
	}

	if (!(ephy_info->mod_media_type & lpinfo->supported_media_types)) {
		nse_err(hw, "[%s] mod_media_type (%X) and lp supported_media_types (%X) has no interset",
			__func__, ephy_info->mod_media_type, lpinfo->supported_media_types);
		ephy_info->is_supported_mod = false;
	}
}

static int
ephy_prepare_for_link(struct nse_hw *hw)	//on module present
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	int status = NSE_SUCCESS;

	nse_ftrace(hw, NSE_DBG_LMAC_PHY);

	if (lpinfo->static_flags &
	    LMAC_PHY_STATIC_FLAG_EPHY_FTYPE) { /* also includes ephy_type == NSE_EPHY_TYPE_GEN_1G */
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] skip for STATIC_FLAG_EPHY_FTYPE", __func__);
		return status;
	}

	if (ephy_info->ephy_type == NSE_EPHY_TYPE_SFP) {
	} else if (ephy_info->ephy_type == NSE_EPHY_TYPE_QSFP) {
	} else {
		nse_err(hw, "[%s] not impl for ephy_type=%d", __func__, ephy_info->ephy_type);

		status = NSE_ERR_NOT_IMPL;
	}

	return status;
}

static int
lmac_phy_eth_set_link(struct nse_hw *hw, u32 speed, u64 link_type, u32 fec)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_an_info *aninfo = &lpinfo->an_info;
	int i;
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] speed=0x%X, link_type=0x%lX, fec=0x%X",
		  __func__, speed, (unsigned long)link_type, fec);

	i = find_set_bit_cnt_u32(speed);
	if (i != 1) {
		nse_err(hw, "[%s] BAD param: speed(0x%X) contains not 1 bit", __func__, speed);
		return NSE_ERR_PARAM;
	}

	i = find_set_bit_cnt_u64(link_type);
	if (i != 1) {
		nse_err(hw, "[%s] BAD param: link_type(0x%lX) contains not 1 bit", __func__,
			(unsigned long)speed);
		return NSE_ERR_PARAM;
	}

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_USE_TEST_PHY) {
		status = nse_aq_test_phy_startup(hw);
		if (status) {
			nse_debug(hw, NSE_DBG_LMAC_PHY,
				  "\t even test_phy_startup() status=%d, consider it OK",
				  status);
			status = NSE_SUCCESS;
		}

		return status;
	}

	if (hw->mac_type == NSE_MAC_TYPE_AMBER) {
		if (aninfo->an_enabled_changed) {
			nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] stop_an first, before set_link", __func__);

			status = nse_aq_eth_stop_an(hw);
			if (status) {
				nse_err(hw, "[%s] fail: aq_eth_stop_an(), status=%d", __func__, status);
				return status;
			}

//			aninfo->an_enabled_changed = false;
		}

		status = nse_aq_eth_set_link_amber(hw, speed, link_type, fec);
	} else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE) {
		status = nse_aq_eth_set_link_ms(hw, speed, link_type, fec);
	} else {
		nse_err(hw, "[%s] BAD: not impl for this mac_type(%d)", __func__, hw->mac_type);
		status = NSE_ERR_NOT_IMPL;
	}

	return status;
}

static int
lmac_phy_eth_start_an(struct nse_hw *hw, u32 speeds, u64 link_types, u32 fec_adv)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_an_info *aninfo = &lpinfo->an_info;
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] speeds=0x%X, link_types=0x%lX, fec=0x%X(%s)",
		  __func__, speeds, (unsigned long)link_types, fec_adv, fec_str(fec_adv));

	if (lpinfo->static_flags & LMAC_PHY_STATIC_FLAG_USE_TEST_PHY) {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] use_test_phy, no need to do AN, simply ignore", __func__);
		goto out;
	}

	if (hw->mac_type == NSE_MAC_TYPE_AMBER) {
		if (aninfo->an_enabled_changed) {
			nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] stop_set_link first, before start_an", __func__);

			status = nse_aq_eth_stop_set_link(hw);
			if (status) {
				nse_err(hw, "[%s] fail: aq_eth_stop_set_link(), status=%d", __func__, status);
				goto out;
			}

//			aninfo->an_enabled_changed = false;
		}

		status = nse_aq_eth_start_an_amber(hw, speeds, link_types, fec_adv);
	} else {
		nse_err(hw, "[%s] BAD: not impl for this mac_type(%d)", __func__, hw->mac_type);
		status = NSE_ERR_NOT_IMPL;
	}

out:
	return status;
}

static void
select_fec_with_an_disabled(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	bool is_auto = !!(lpinfo->req_fec_from_user & FEC_AUTO);
	u32 req_fec_set = lpinfo->req_fec_from_user & ~FEC_AUTO;
	u32 fec_cur = FEC_OFF;
	int i;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] req_fec_from_user=0x%X(%s)",
		  __func__, __LINE__,
		  lpinfo->req_fec_from_user, fec_str(lpinfo->req_fec_from_user));

	req_fec_set &= lpinfo->supported_fec;

	if (nse_is_nic_use_ephy(lpinfo->nic_type) && ephy_status_is_module_present(hw, true) &&
	    ephy_info->is_supported_mod) {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] external mod_supported_fec=0x%X(%s)",
			  __func__, __LINE__, ephy_info->mod_supported_fec, fec_str(ephy_info->mod_supported_fec));

		req_fec_set &= ephy_info->mod_supported_fec;
	}

	if (lpinfo->req_link_speeds >= NSE_ETH_LINK_SPEED_100GB)
		req_fec_set &= ~FEC_BASER;

	if (lpinfo->req_link_speeds <= NSE_ETH_LINK_SPEED_20GB)
		req_fec_set &= ~FEC_RS;

	/* determine req_fec_cur */

	if (req_fec_set == FEC_NONE) {
		fec_cur = FEC_OFF;
	} else {
		/* at least 1 bit in (_RS, _BASER, _OFF) is set */

		if (req_fec_set == FEC_OFF) {
			/* only _OFF, then no need set _AUTO */

			fec_cur = FEC_OFF;
		} else {
			/* at least 1 bit in (_RS, _BASER) is set, might also contains _OFF */

			if (is_auto) {
				i = find_set_bit_cnt_u32(req_fec_set);
				if (i == 1)	/* if just 1 bit (RS or BASR), then add a extra _OFF for auto switch logic */
					req_fec_set |= FEC_OFF;

				fec_cur = FEC_AUTO | req_fec_set;	/* allow multi bits inside  */
			} else {	/* is_auto = false, then fix_bit: just allow 1 bit - let it be highest bit */
				i = find_highest_bit_u32(req_fec_set);	/* must be >=0, RS or BASR */

				fec_cur = BIT(i);
			}
		}
	}

	lpinfo->req_fec_cur = fec_cur;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] req_fec_cur=0x%X(%s)",
		  __func__, __LINE__,
		  fec_cur, fec_str(fec_cur));
}

static int select_link_speed_type_with_an_disabled(
	struct nse_hw *hw) /* select just one speed and one link_type */
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	u32 link_speed = NSE_ETH_LINK_SPEED_UNKNOWN;
	u64 link_type = NSE_ETH_LINK_TYPE_UNKNOWN;
	int val;
	int status = NSE_ERR_NOT_SUP;

	/*
	 * AN disabled, select req_link_types according to req_link_speed ( which might be from
	 * ethtool -s speed)
	 *
	 * select just one speed and one link_type
	 */

	nse_debug(hw, NSE_DBG_LMAC_PHY,
		  "[%s, %d] req_link_speed_from_user=0x%X, mod_supported_link_speeds=0x%X",
		  __func__, __LINE__, lpinfo->req_link_speed_from_user,
		  ephy_info->mod_supported_link_speeds);

	link_speed = lpinfo->req_link_speed_from_user;

	if (nse_is_nic_use_ephy(lpinfo->nic_type) && ephy_status_is_module_present(hw, true)) {
		if (!ephy_info->is_supported_mod) {
			nse_err(hw, "[%s, %d] external module not compatible", __func__, __LINE__);
			return status;
		}

		link_speed &= ephy_info->mod_supported_link_speeds;
	}

	if (link_speed == NSE_ETH_LINK_SPEED_UNKNOWN)	//0, then wish to choose highest speed
		link_speed = lpinfo->supported_link_speeds;
	else
		link_speed &= lpinfo->supported_link_speeds;

	/* previously already checked is_supported_mod, so must have a interset */
	if (nse_is_nic_use_ephy(lpinfo->nic_type) && ephy_status_is_module_present(hw, true))
		link_speed &= ephy_info->mod_supported_link_speeds;

	val = find_highest_bit_u32(link_speed);
	if (val < 0) {
		nse_err(hw, "[%s, %d] BAD: link_speed=%X", __func__, __LINE__, link_speed);
		return status;
	}

	link_speed = BIT(val);

	if (lpinfo->nic_type == NSE_NIC_TYPE_1000BASE_T) {
		if (link_speed == NSE_ETH_LINK_SPEED_1000MB) {
			link_type = NSE_ETH_LINK_TYPE_1GBASET;
		} else {
			nse_err(hw, "[%s, %d] BAD: link_speed=%X", __func__, __LINE__, link_speed);
			return status;
		}
	} else if (lpinfo->nic_type == NSE_NIC_TYPE_SFP) {
		if (link_speed == NSE_ETH_LINK_SPEED_25GB) {
			link_type = NSE_ETH_LINK_TYPE_25GBASER;
		} else if (link_speed == NSE_ETH_LINK_SPEED_10GB) {
			link_type = NSE_ETH_LINK_TYPE_10GBASER;
		} else {
			nse_err(hw, "[%s, %d] BAD: SFP link_speed=%X", __func__, __LINE__, link_speed);
			return status;
		}
	} else if (lpinfo->nic_type == NSE_NIC_TYPE_QSFP) {
		if (link_speed == NSE_ETH_LINK_SPEED_100GB) {
			link_type = NSE_ETH_LINK_TYPE_100GBASER4;
		} else if (link_speed == NSE_ETH_LINK_SPEED_50GB) {
			link_type = NSE_ETH_LINK_TYPE_50GBASER2;
		} else if (link_speed == NSE_ETH_LINK_SPEED_40GB) {
			link_type = NSE_ETH_LINK_TYPE_40GBASER4;
		} else if (link_speed == NSE_ETH_LINK_SPEED_25GB) {
			link_type = NSE_ETH_LINK_TYPE_25GBASER;
		} else if (link_speed == NSE_ETH_LINK_SPEED_200GB) {
			link_type = NSE_ETH_LINK_TYPE_200GBASER4;
		} else if (link_speed == NSE_ETH_LINK_SPEED_400GB) {
			link_type = NSE_ETH_LINK_TYPE_400GBASER4;
		} else {
			nse_err(hw, "[%s, %d] BAD: QSFP link_speed=%X not supported", __func__, __LINE__, link_speed);
			return status;
		}
	} else {
		nse_err(hw, "[%s, %d] not impl for nic_type=%d", __func__, __LINE__, lpinfo->nic_type);
		return NSE_ERR_NOT_IMPL;
	}

	lpinfo->req_link_speeds = link_speed;
	lpinfo->req_link_types = link_type;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] req_link_speeds=0x%X, req_link_types=0x%lX",
		  __func__, __LINE__, link_speed, (unsigned long)link_type);

	return NSE_SUCCESS;
}

static void
select_fec_with_an_enabled(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *ephy_info = &lpinfo->ephy_info;
	u32 req_fec_set = lpinfo->req_fec_from_user & ~FEC_AUTO;
	u32 fec_cur = FEC_OFF;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] req_fec_from_user=0x%X(%s)",
		  __func__, __LINE__,
		  lpinfo->req_fec_from_user, fec_str(lpinfo->req_fec_from_user));

	req_fec_set &= lpinfo->supported_fec;

	if (nse_is_nic_use_ephy(lpinfo->nic_type) && ephy_status_is_module_present(hw, true) &&
	    ephy_info->is_supported_mod) {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] external mod_supported_fec=0x%X(%s)",
			  __func__, __LINE__, ephy_info->mod_supported_fec, fec_str(ephy_info->mod_supported_fec));

		req_fec_set &= ephy_info->mod_supported_fec;
	}

	/* determine req_fec_cur */

	if (req_fec_set == FEC_NONE) {
		fec_cur = FEC_OFF;
	} else {
		/* at least 1 bit in (_RS, _BASER, _OFF) is set */

		if (req_fec_set == FEC_OFF) {
			/* only _OFF, then no need set _AUTO */

			fec_cur = FEC_OFF;
		} else {
			/* at least 1 bit in (_RS, _BASER) is set, might also contains _OFF */
			/* for clearness, don't set FEC_AUTO for now */

			req_fec_set &= ~(FEC_OFF);	/* so mask it out */

			fec_cur = req_fec_set;
		}
	}

	lpinfo->req_fec_cur = fec_cur;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] req_fec_cur=0x%X(%s)",
		  __func__, __LINE__,
		  fec_cur, fec_str(fec_cur));
}

static int
select_link_types_speeds_with_an_enabled(struct nse_hw *hw)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *epinfo = &lpinfo->ephy_info;
	u64 link_types = NSE_ETH_LINK_TYPE_UNKNOWN;
	u32 link_speeds = NSE_ETH_LINK_SPEED_UNKNOWN;
	int status = NSE_ERR_NOT_SUP;

	/*
	 * AN enabled, select req_link_types and req_link_speed according to lks->advertising from
	 * ethtool -s
	 */

	nse_debug(hw, NSE_DBG_LMAC_PHY,
		  "[%s, %d] req_link_types_from_user=0x%lX, mod_supported_link_types=0x%lX",
		  __func__, __LINE__, (unsigned long)lpinfo->req_link_types_from_user,
		  (unsigned long)epinfo->mod_supported_link_types);

	link_types = lpinfo->req_link_types_from_user;

	if (nse_is_nic_use_ephy(lpinfo->nic_type) && ephy_status_is_module_present(hw, true)) {
		if (!epinfo->is_supported_mod) {	// we should have true, but just in case
			nse_err(hw, "[%s, %d] external module not compatible", __func__, __LINE__);
			return status;
		}

		link_types &= epinfo->mod_supported_link_types;

		link_types &= lpinfo->supported_link_types;

		if (link_types == NSE_ETH_LINK_TYPE_UNKNOWN)
			link_types = lpinfo->supported_link_types & epinfo->mod_supported_link_types;
	} else {
		link_types &= lpinfo->supported_link_types;

		if (link_types == NSE_ETH_LINK_TYPE_UNKNOWN)
			link_types = lpinfo->supported_link_types;
	}

	/* mask out 10G if not backplane */
	if (nse_is_nic_use_ephy(lpinfo->nic_type))
		link_types &= ~NSE_ETH_LINK_TYPE_10GBASER;

	if (link_types == NSE_ETH_LINK_TYPE_UNKNOWN) {
		nse_err(hw, "[%s, %d] bad case #0", __func__, __LINE__);
		return status;
	}


	if (link_types & NSE_ETH_LINK_TYPE_25GBASER)
		link_speeds |= NSE_ETH_LINK_SPEED_25GB;

	if (link_types & NSE_ETH_LINK_TYPE_40GBASER4)
		link_speeds |= NSE_ETH_LINK_SPEED_40GB;

	if (link_types & NSE_ETH_LINK_TYPE_100GBASER4)
		link_speeds |= NSE_ETH_LINK_SPEED_100GB;

	if (link_types & NSE_ETH_LINK_TYPE_200GBASER4)
		link_speeds |= NSE_ETH_LINK_SPEED_200GB;

	if (link_types & NSE_ETH_LINK_TYPE_400GBASER4)
		link_speeds |= NSE_ETH_LINK_SPEED_400GB;

	lpinfo->req_link_types = link_types;
	lpinfo->req_link_speeds = link_speeds;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] req_link_speeds=0x%X, req_link_types=0x%lX",
		  __func__, __LINE__, link_speeds, (unsigned long)link_types);

	return NSE_SUCCESS;
}

static int
nse_lmac_phy_eth_start_link_or_an(struct nse_hw *hw, bool force_now)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	struct nse_ephy_info *epinfo = &lpinfo->ephy_info;
	bool start_an = false;
	unsigned long sw_cur_time;
	unsigned long random_delta, expect_time;
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] force_now=%d", __func__, force_now);

	sw_cur_time = (unsigned long)rte_get_timer_cycles();

	if (hw->devargs.loopback_mode) {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] skip and return early because loopback_mode=%d",
			  __func__, hw->devargs.loopback_mode);
		goto out;
	}

	random_delta = (unsigned long)rte_rand() % LMAC_PHY_START_LINK_OR_AN_PERIOD_RANDOM_DELTA;
	expect_time = lpinfo->start_link_or_an_prev + lpinfo->start_link_or_an_period - random_delta;

	if (!force_now) {
		if (sw_cur_time < expect_time) {
			nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] don't start_link_or_an too often", __func__);
			status = NSE_ERR_SW_AGAIN;
			goto out;
		}
	}

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] do work", __func__);

	if (lpinfo->an_info.an_supported && lpinfo->an_info.an_enabled) {
		if (nse_is_nic_use_ephy(lpinfo->nic_type)) {
			if (ephy_status_is_module_present(hw, true) && epinfo->is_supported_mod) {
				if (epinfo->mod_an_supported)
					start_an = true;
				else
					start_an = false;
			} else {	/* mod not present, don't try AN, but try fixed highest speed */
				start_an = false;
			}
		} else
			start_an = true;
	}

	if (start_an) {
		status = select_link_types_speeds_with_an_enabled(hw);
		if (status) {
			nse_err(hw,
				"[%s] FAIL: select_link_types_speeds_with_an_enabled(), status=%d",
				__func__, status);
			goto out;
		}

		select_fec_with_an_enabled(hw);

		status = lmac_phy_eth_start_an(hw, lpinfo->req_link_speeds, lpinfo->req_link_types,
					       lpinfo->req_fec_cur);
		if (status) {
			nse_err(hw, "[%s] FAIL: eth_start_an(), status=%d", __func__, status);
			goto out;
		}

		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "[%s] DONE: eth_start_an(), see later if can get eth link evt", __func__);
	} else {
		status = select_link_speed_type_with_an_disabled(hw);
		if (status) {
			nse_err(hw, "[%s] FAIL: select_link_speed_type_with_an_disabled(), status=%d", __func__, status);
			goto out;
		}

		select_fec_with_an_disabled(hw);

		status = lmac_phy_eth_set_link(hw, lpinfo->req_link_speeds, lpinfo->req_link_types,
					       lpinfo->req_fec_cur);
		if (status) {
			nse_err(hw, "[%s] FAIL: eth_set_link(), status=%d", __func__, status);
			goto out;
		}

		nse_debug(hw, NSE_DBG_LMAC_PHY,
			  "[%s] DONE: eth_set_link(), see later if can get eth link evt", __func__);
	}

out:
	if (!status)
		lpinfo->start_link_or_an_prev = sw_cur_time;

	return status;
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

void nse_lmac_phy_subtask(struct nse_pf *pf)
{
	struct nse_adapter *ad = pf->adapter;
	struct nse_hw *hw = &ad->hw;
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	uint64_t sw_cur_time;
	bool link_status = false;
	u32 link_speed = NSE_ETH_LINK_SPEED_UNKNOWN;
	bool overwrite_link_info = false;
	bool notify_by_force = false;
	unsigned long random_delta, expect_time;
	int status;
	int ret;

	if (pf->adapter_stopped ||
	    nse_is_reset_in_progress(hw))
		return;

	nse_lmac_phy_lock(hw);

	if (lpinfo->dyn_flags)
		nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL, "[%s] dyn_flags=0x%X", __func__, lpinfo->dyn_flags);

	if (lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NOT_RUN_SUBTASK) {
		nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
			  "[%s] return early because NOT_RUN_SUBTASK flag", __func__);
		goto out;
	}


	lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_UNKNOWN;

	if (lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NEED_FIRST_FORCE_NOTIFY_LINK_DOWN) {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] NEED_FIRST_FORCE_NOTIFY_LINK_DOWN", __func__, __LINE__);

		nse_lmac_phy_link_info_overwrite(
			hw, link_status, link_speed); /* link_status = false, speed = UNKNOWN */

		(void)nse_lmac_phy_link_info_notify(hw, true);
	}

	lpinfo->dyn_flags &= ~(LMAC_PHY_DYN_FLAG_NEED_FIRST_FORCE_NOTIFY_LINK_DOWN);

	/**************
	 * logic block: handle ephy
	 **************/

	if ((lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS) &&
	    nse_is_nic_use_ephy(lpinfo->nic_type)) {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] NEED_UPDATE_EPHY_STATUS", __func__, __LINE__);

		status = ephy_status_get_1st(hw);	/* get latest ephy pin status */
		if (status) {
			nse_err(hw, "[%s, %d] FAIL: ephy_status_get_1st(), status=%d, retry again",
				__func__, __LINE__, status);

			nse_ephy_reset_info(hw, true);

			overwrite_link_info = true;	/* link_status = false, speed = UNKNOWN */

			lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY;

			goto notify_link_info;		/* link_status=false */
		}

		if (hw->debug_mask & NSE_DBG_LMAC_PHY)
			ephy_status_dump(hw, false);

		/* module not represent */
		if (!ephy_status_is_module_present(hw, true)) {
			nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] ephy mod not present", __func__, __LINE__);

			nse_ephy_reset_info(hw, true);

			overwrite_link_info = true;

			lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY;

			goto notify_link_info;	/* link_status=false */
		}

		/* new module inserted - read module mem registers (basic) and parse it */
		if (ephy_status_is_module_present(hw, true) && !ephy_status_is_module_present(hw, false)) {
			if (lpinfo->an_info.an_supported)
				lpinfo->an_info.an_enabled_changed = true;

			status = ephy_mem_read_basic(hw);
			if (status) {
				if (status == NSE_ERR_AGAIN)
					nse_debug(hw, NSE_DBG_LMAC_PHY,
						  "[%s, %d] ephy mem_read_basic() would retry "
						  "again util bytes_ready_in_cbuf",
						  __func__, __LINE__);
				else
					nse_err(hw,
						"[%s, %d] FAIL: ephy mem_read_basic(), status=%d, "
						"retry again",
						__func__, __LINE__, status);

				nse_ephy_reset_info(hw, true);

				overwrite_link_info = true;

				lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY;

				goto notify_link_info;	/* link_status=false */
			}

			if (hw->debug_mask & NSE_DBG_LMAC_PHY)
				ephy_mem_dump_basic_raw(hw);

			ephy_mem_parse_basic(hw);

			if (hw->debug_mask & NSE_DBG_LMAC_PHY)
				ephy_mem_dump_basic_parsing_result(hw);

			/* if after parsing mem, is_supported_mod == FALSE , then should not configure it */
			if (!lpinfo->ephy_info.is_supported_mod) {
				nse_err(hw, "[%s, %d] ephy mod is_supported=FALSE, check next time", __func__, __LINE__);

				nse_ephy_reset_info(hw, false);

				overwrite_link_info = true;

				lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY;

				goto notify_link_info;	/* link_status=false */
			}

/* don't change req_link_types_from_user and req_link_speed_from_user
 *
 * logic goes into select_link_types_speeds_with_an_enabled() and
 * select_link_speed_type_with_an_disabled()
 */

			status = ephy_prepare_for_link(hw);
			if (status) {
				nse_err(hw, "[%s, %d] FAIL: ephy prepare_for_link(), status=%d", __func__, __LINE__, status);

				nse_ephy_reset_info(hw, false);

				overwrite_link_info = true;

				lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY;

				goto notify_link_info;	/* link_status=false */
			}
		}

		status = ephy_status_get_2nd(hw);
		if (status) {
			if (status == NSE_ERR_AGAIN)
				nse_debug(hw, NSE_DBG_LMAC_PHY,
					  "[%s, %d] status_get_2nd() tell us retry again", __func__,
					  __LINE__);
			else
				nse_err(hw, "[%s, %d] FAIL: ephy status_get_2nd(), status=%d", __func__, __LINE__, status);

			nse_ephy_reset_info(hw, false);

			overwrite_link_info = true;

			lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY;

			goto notify_link_info;	/* link_status=false */
		}

		if (ephy_status_is_module_present(hw, true) && !ephy_status_is_module_present(hw, false)) {
			nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] new module inserted, request NEED_START_LINK_OR_AN",
											__func__, __LINE__);
			lpinfo->dyn_flags |= LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN;
		}

		ephy_status_sync_old_new(hw);
	}

	lpinfo->dyn_flags &= ~(LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS);

	/**************
	 * logic block: start_link_or_an
	 **************/

	if (lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN) {
		nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] NEED_START_LINK_OR_AN", __func__, __LINE__);

		status = nse_lmac_phy_eth_start_link_or_an(hw, false);
		if (!status) {
			lpinfo->dyn_flags |= LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;
		} else if (status == NSE_ERR_AGAIN || status == NSE_ERR_SW_AGAIN) {
			nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s, %d] status=%d, retry again later",
				  __func__, __LINE__, status);
			goto out;
		} else {
			nse_err(hw, "[%s, %d] FAIL: eth_start_link_or_an(), status=%d, retry again",
				__func__, __LINE__, status);

			overwrite_link_info = true;

			lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_START_LINK_OR_AN_FAIL;

			goto notify_link_info;	/* link_status=false */
		}
	}

	lpinfo->dyn_flags &= ~(LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN);


	/**************
	 * logic block: update_link_info
	 **************/

	sw_cur_time = rte_get_timer_cycles();

	if ((lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO) ||
	    ((sw_cur_time - lpinfo->poll_link_info_prev) >= lpinfo->poll_link_info_period)) {
		nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL,
			  "[%s, %d] poll_link_info_prev=%ld, cur_time=%ld, dyn_flags=0x%X",
			  __func__, __LINE__, lpinfo->poll_link_info_prev, sw_cur_time,
			  lpinfo->dyn_flags);

		lpinfo->poll_link_info_prev = sw_cur_time;

		status = nse_lmac_phy_link_info_update(hw);

		if (status) {
			nse_err(hw, "[%s] FAIL: update_link_status(), status=%d, gonna retry again", __func__, status);

			lpinfo->link_info.link_status = 0;
			lpinfo->link_info.link_speed = NSE_ETH_LINK_SPEED_UNKNOWN;

			lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_UPDATE_LINK_INFO_FAIL;
		} else {
			nse_debug(hw, NSE_DBG_LMAC_PHY_DETAIL, "[%s, %d] link_status=%d, link_speed=%X",
				  __func__, __LINE__,
				  lpinfo->link_info.link_status, lpinfo->link_info.link_speed);

			if (lpinfo->link_info.link_status)
				lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_ALEADY_UP;
			else
				lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_NOT_UP_YET;
		}

		link_status = !!(lpinfo->link_info.link_status);
		link_speed = lpinfo->link_info.link_speed;


notify_link_info:

		if (overwrite_link_info)
			nse_lmac_phy_link_info_overwrite(hw, link_status, link_speed);

		if (!link_status)
			notify_by_force =
				!lpinfo->prev_notify_link_down; /* previously already notify DOWN,
								   may ignore repeatedly notify */
		else
			notify_by_force = (lpinfo->dyn_flags & LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);

		ret = nse_lmac_phy_link_info_notify(hw, notify_by_force);
		if (ret) {
			nse_err(hw, "[%s] FAIL: lmac_phy_link_info_notify(), ret=%d, gonna retry again", __func__, ret);

			lpinfo->link_info.link_status = 0;
			lpinfo->link_info.link_speed = NSE_ETH_LINK_SPEED_UNKNOWN;

			link_status = false;	//= !!(lpinfo->link_info.link_status), for later if (!link_status) logic

			lpinfo->prev_notify_link_down = false;

			if (lpinfo->link_down_reason == LMAC_PHY_LINK_DOWN_REASON_UNKNOWN)
				lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_NOTIFY_LINK_INFO_FAIL;
		}

		lpinfo->dyn_flags &= ~(LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);

		sw_cur_time = rte_get_timer_cycles();

		if (!link_status) {
			switch (lpinfo->link_down_reason) {
			case LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY:
				lpinfo->dyn_flags |= LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS;
				break;

			case LMAC_PHY_LINK_DOWN_REASON_START_LINK_OR_AN_FAIL:
			case LMAC_PHY_LINK_DOWN_REASON_AN_TIMEOUT:
				lpinfo->dyn_flags |= LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN;
				break;

			case LMAC_PHY_LINK_DOWN_REASON_UPDATE_LINK_INFO_FAIL:
			case LMAC_PHY_LINK_DOWN_REASON_NOTIFY_LINK_INFO_FAIL:
			case LMAC_PHY_LINK_DOWN_REASON_NOT_UP_YET:
				lpinfo->dyn_flags |= LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;
				break;

			default:
				lpinfo->dyn_flags |= LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO;
				break;
			}

			random_delta = (unsigned long)rte_rand() % LMAC_PHY_RETRY_WHOLE_SUBTASK_PERIOD_RANDOM_DELTA;
			expect_time = lpinfo->link_down_retry_whole_subtask_prev +
				      lpinfo->link_down_retry_whole_subtask_period - random_delta;

			if (sw_cur_time >= expect_time) {
				nse_debug(hw, NSE_DBG_LMAC_PHY,
					  "[%s, %d] link down for long time, would retry the whole "
					  "subtask",
					  __func__, __LINE__);

				lpinfo->link_down_retry_whole_subtask_prev = sw_cur_time;

				lpinfo->dyn_flags |=
					(LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS | /* if ephy not
											ready, then
											would not
											start_link_or_an
											and
											update_link_status
										      */
					 LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN |
					 LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);

			}
		} else {
			lpinfo->link_down_reason = LMAC_PHY_LINK_DOWN_REASON_ALEADY_UP;

			lpinfo->link_down_retry_whole_subtask_prev = sw_cur_time;
		}
	}

out:
	nse_lmac_phy_unlock(hw);
}

void
nse_lmac_phy_prepare_for_reset(struct nse_hw *hw,
				 enum nse_reset_req reset_type)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] enter, reset_type=%d",
		  __func__, reset_type);

	nse_lmac_phy_lock(hw);

	nse_ephy_reset_info(hw, true);

	lpinfo->dyn_flags = LMAC_PHY_DYN_FLAG_NOT_RUN_SUBTASK;
	lpinfo->prev_notify_link_down = false;

	nse_lmac_phy_unlock(hw);

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] exit", __func__);
}

int
nse_lmac_phy_rebuild(struct nse_hw *hw, enum nse_reset_req reset_type)
{
	struct nse_lmac_phy_info *lpinfo = &hw->port_info->lmac_phy_info;
	int status = NSE_SUCCESS;

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] enter, reset_type=%d",
		  __func__, reset_type);

	nse_lmac_phy_lock(hw);

	if (nse_is_high_reset_type(reset_type)) {
		status = nse_aq_eth_stop_an_and_set_link(hw);
		if (status) {
			nse_err_s(hw, status,
				  "[%s] FAIL: aq_eth_stop_an_and_set_link()",
				  __func__);
			goto out;
		}

		status = nse_lmac_set_basic_cfg(hw);
		if (status) {
			nse_err_s(hw, status,
				  "[%s] FAIL: lmac_set_basic_cfg()", __func__);
			goto out;
		}

		/* set LAN/WoL address to HW */
		if (!hw->is_mh_dpu_secondary_pf) {
			u16 wflags;

			wflags = NSE_AQC_MAN_MAC_WFLAG_UPDATE_LMAC_ADDR;
			if (nse_is_hw_static_fea_set(hw,
						     NSE_HW_STATIC_FEA_MISC_SUPPORT_WOL))
				wflags |= NSE_AQC_MAN_MAC_WFLAG_UPDATE_WOL_ADDR;

			(void)nse_aq_manage_mac_write(hw,
						     hw->port_info->mac.lan_addr,
						     wflags, 0);
		}
	}

	if (lpinfo->an_info.an_supported)
		lpinfo->an_info.an_enabled_changed = true;

	lpinfo->prev_notify_link_down = false;

	lpinfo->link_down_retry_whole_subtask_prev = rte_get_timer_cycles();

	lpinfo->dyn_flags = (LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS |
			     LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN |
			     LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO);

out:
	nse_lmac_phy_unlock(hw);

	nse_debug(hw, NSE_DBG_LMAC_PHY, "[%s] exit, status=%d",
		  __func__, status);

	return status;
}
