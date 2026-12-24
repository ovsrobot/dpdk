/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include "nse_type.h"
#include "nse_common.h"
#include "nse_status.h"
#include "nse_hw_conf_am_asic.h"
#include "nse_hw_conf_am_fpga.h"
#include "nse_hw_conf_ms.h"

bool nse_is_hw_static_fea_set(struct nse_hw *hw, unsigned int f)
{
	if (f >= NSE_HW_STATIC_FEA_FLAGS_NBITS)
		return false;

	return nse_is_bit_set(f, hw->hw_conf.hw_static_fea);
}

static void nse_init_hw_conf_amber_common(struct nse_hw_conf *conf)
{
	nse_clear_bit(NSE_HW_STATIC_FEA_TDM_ONLY_CQ_WB, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_TDM_SUPPORT_TNL_CSUM, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_TDM_SUPPORT_TNL_TSO, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_TDM_SUPPORT_PVID, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_TDM_ONLY_HANDLE_L2TAG1, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_RCF_HAVE_FDIR, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_DB_HAVE_TRT, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_DB_RPB_SHARED_BY_MULTI_PORTS, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_PSR_SUPPORT_TNL, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_SWITCH_FLEX, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_SWITCH_LEGACY, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_SWITCH_ONLY_VEPA, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_PTP_SUPPORT_FINE_MODE, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_MISC_SUPPORT_SIOV, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_MISC_SUPPORT_SCTP_CRC, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_MISC_SUPPORT_WOL, conf->hw_static_fea);

	conf->hw_lmac_type = NSE_HW_LMAC_TYPE_1;
}

/* asic or pldm */
static void nse_init_hw_conf_amber_asic(struct nse_hw_conf *conf)
{
	conf->hw_platform = NSE_HW_PLATFORM_ASIC;

	conf->main_clock_freq = NSE_AM_ASIC_MAIN_CLOCK_FREQ;
	conf->ptp_ref_clock_freq = 500000000;		/* 500 MHz*/

	conf->max_bw_per_lan_channel = NSE_AM_ASIC_MAX_BW_PER_LAN_CH;

	conf->max_vsi_space = NSE_AM_ASIC_MAX_VSI_SPACE;
	conf->max_irq_space = NSE_AM_ASIC_MAX_IRQ_SPACE;
	conf->max_lan_rxq_space = NSE_AM_ASIC_MAX_LAN_RXQ_SPACE;
	conf->max_lan_txq_space = NSE_AM_ASIC_MAX_LAN_TXQ_SPACE;
	conf->max_lan_txcq_space = NSE_AM_ASIC_MAX_LAN_TXCQ_SPACE;
	conf->max_rdma_qset_space = NSE_AM_ASIC_MAX_RDMA_QSET_SPACE;

	conf->fdir_max_num_pfilter = NSE_AM_ASIC_FDIR_MAX_NUM_PFILTER;
	conf->fdir_max_num_sfilter = NSE_AM_ASIC_FDIR_MAX_NUM_SFILTER;

	conf->max_tc_allowed = 8;

	conf->rpb_pb_total_size_per_lan = NSE_AM_ASIC_RPB_PB_TOTAL_SIZE_PER_LAN;
	conf->rpb_pb_total_size_per_lan_channel = NSE_AM_ASIC_RPB_PB_TOTAL_SIZE_PER_LAN_CH;

	conf->tdb_pb_sz_total = NSE_AM_ASIC_TDB_PB_SZ_TOTAL;

	conf->trt_pb_sz_total = NSE_AM_ASIC_TRT_PB_SZ_TOTAL;
	conf->trt_pb_sz_per_lan_dedicated_dflt = NSE_AM_ASIC_TRT_PB_SZ_PER_LAN_DEDICATE_DFLT;
	conf->trt_pb_sz_tmp_buf_size_dflt = NSE_AM_ASIC_TRT_PB_SZ_TMP_BUF_SIZE_DFLT;

	conf->meter_tick_ns = NSE_AM_ASIC_METER_TICK_NS;

	conf->sched_qid2lnid_table_tdm_pe_boundary_offset =
		NSE_AM_ASIC_SCHED_QID2LNID_TBL_TDM_PE_BDRY_OFFSET;
	conf->sched_node_table_initial_tree_size = NSE_AM_ASIC_SCHED_NODE_TBL_INIT_TREE_SIZE;
	conf->sched_node_table_available_size = NSE_AM_ASIC_SCHED_NODE_TBL_AVAL_SIZE;
}

static void nse_init_hw_conf_amber_fpga(struct nse_hw_conf *conf)
{
	conf->hw_platform = NSE_HW_PLATFORM_FPGA;

	conf->main_clock_freq = NSE_AM_FPGA_MAIN_CLOCK_FREQ;
	conf->ptp_ref_clock_freq = 25000000;		/* 25 MHz*/

	conf->max_bw_per_lan_channel = NSE_AM_FPGA_MAX_BW_PER_LAN_CH;

	conf->max_vsi_space = NSE_AM_FPGA_MAX_VSI_SPACE;
	conf->max_irq_space = NSE_AM_FPGA_MAX_IRQ_SPACE;
	conf->max_lan_rxq_space = NSE_AM_FPGA_MAX_LAN_RXQ_SPACE;
	conf->max_lan_txq_space = NSE_AM_FPGA_MAX_LAN_TXQ_SPACE;
	conf->max_lan_txcq_space = NSE_AM_FPGA_MAX_LAN_TXCQ_SPACE;

	conf->max_rdma_qset_space = NSE_AM_FPGA_MAX_RDMA_QSET_SPACE;

	conf->fdir_max_num_pfilter = NSE_AM_FPGA_FDIR_MAX_NUM_PFILTER;
	conf->fdir_max_num_sfilter = NSE_AM_FPGA_FDIR_MAX_NUM_SFILTER;

	conf->max_tc_allowed = 8;

	conf->rpb_pb_total_size_per_lan = NSE_AM_FPGA_RPB_PB_TOTAL_SIZE_PER_LAN;
	conf->rpb_pb_total_size_per_lan_channel = NSE_AM_FPGA_RPB_PB_TOTAL_SIZE_PER_LAN_CH;

	conf->tdb_pb_sz_total = NSE_AM_FPGA_TDB_PB_SZ_TOTAL;

	conf->trt_pb_sz_total = NSE_AM_FPGA_TRT_PB_SZ_TOTAL;
	conf->trt_pb_sz_per_lan_dedicated_dflt = NSE_AM_FPGA_TRT_PB_SZ_PER_LAN_DEDICATE_DFLT;
	conf->trt_pb_sz_tmp_buf_size_dflt = NSE_AM_FPGA_TRT_PB_SZ_TMP_BUF_SIZE_DFLT;

	conf->meter_tick_ns = NSE_AM_FPGA_METER_TICK_NS;

	conf->sched_qid2lnid_table_tdm_pe_boundary_offset =
		NSE_AM_FPGA_SCHED_QID2LNID_TBL_TDM_PE_BDRY_OFFSET;
	conf->sched_node_table_initial_tree_size = NSE_AM_FPGA_SCHED_NODE_TBL_INIT_TREE_SIZE;
	conf->sched_node_table_available_size = NSE_AM_FPGA_SCHED_NODE_TBL_AVAL_SIZE;
}

static void nse_init_hw_conf_moonstone(struct nse_hw_conf *conf)
{
	conf->hw_platform = NSE_HW_PLATFORM_FPGA;

	conf->main_clock_freq = NSE_MS_MAIN_CLOCK_FREQ;
	conf->ptp_ref_clock_freq = 200000000;		/* 200 MHz */

	conf->max_bw_per_lan_channel = NSE_MS_MAX_BW_PER_LAN_CH;

	conf->max_vsi_space = NSE_MS_MAX_VSI_SPACE;
	conf->max_irq_space = NSE_MS_MAX_IRQ_SPACE;
	conf->max_lan_rxq_space = NSE_MS_MAX_LAN_RXQ_SPACE;
	conf->max_lan_txq_space = NSE_MS_MAX_LAN_TXQ_SPACE;
	conf->max_lan_txcq_space = NSE_MS_MAX_LAN_TXCQ_SPACE;

	conf->max_rdma_qset_space = NSE_MS_MAX_RDMA_QSET_SPACE;

	conf->max_tc_allowed = 8;

	conf->rpb_pb_total_size_per_lan = NSE_MS_RPB_PB_TOTAL_SIZE_PER_LAN;
	conf->rpb_pb_total_size_per_lan_channel = NSE_MS_RPB_PB_TOTAL_SIZE_PER_LAN_CH;

	conf->tdb_pb_sz_total = NSE_MS_TDB_PB_SZ_TOTAL;

	conf->sched_qid2lnid_table_tdm_pe_boundary_offset =
		NSE_MS_SCHED_QID2LNID_TBL_TDM_PE_BDRY_OFFSET;
	conf->sched_node_table_initial_tree_size = NSE_MS_SCHED_NODE_TBL_INIT_TREE_SIZE;
	conf->sched_node_table_available_size = NSE_MS_SCHED_NODE_TBL_AVAL_SIZE;

	nse_set_bit(NSE_HW_STATIC_FEA_TDM_ONLY_CQ_WB, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_TDM_SUPPORT_TNL_CSUM, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_TDM_SUPPORT_TNL_TSO, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_TDM_SUPPORT_PVID, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_TDM_ONLY_HANDLE_L2TAG1, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_RCF_HAVE_FDIR, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_DB_HAVE_TRT, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_DB_RPB_SHARED_BY_MULTI_PORTS, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_PSR_SUPPORT_TNL, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_SWITCH_FLEX, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_SWITCH_LEGACY, conf->hw_static_fea);
	nse_set_bit(NSE_HW_STATIC_FEA_SWITCH_ONLY_VEPA, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_PTP_SUPPORT_FINE_MODE, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_MISC_SUPPORT_SIOV, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_MISC_SUPPORT_SCTP_CRC, conf->hw_static_fea);
	nse_clear_bit(NSE_HW_STATIC_FEA_MISC_SUPPORT_WOL, conf->hw_static_fea);

	conf->hw_lmac_type = NSE_HW_LMAC_TYPE_2;
}

int nse_init_hw_conf(struct nse_hw *hw)
{
	struct nse_hw_func_caps *func_caps = &hw->func_caps;
	struct nse_hw_conf *conf = &hw->hw_conf;

	if (hw->mac_type == NSE_MAC_TYPE_AMBER) {
		if (func_caps->hw_platform_valid &&
		    func_caps->hw_platform == NSE_HW_PLATFORM_ASIC)
			nse_init_hw_conf_amber_asic(conf);
		else
			nse_init_hw_conf_amber_fpga(conf);

		nse_init_hw_conf_amber_common(conf);
	} else if (hw->mac_type == NSE_MAC_TYPE_MOONSTONE) {
		nse_init_hw_conf_moonstone(conf);
	}

	if (conf->hw_lmac_type == NSE_HW_LMAC_TYPE_UNKNOWN)
		return NSE_ERR_NOT_SUP;

	return NSE_SUCCESS;
}
