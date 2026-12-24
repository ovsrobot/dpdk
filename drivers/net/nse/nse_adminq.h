/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015-2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_ADMINQ_H
#define _NSE_ADMINQ_H

#define NSE_ADMINQ_SQ_LEN	64
#define NSE_ADMINQ_RQ_LEN	128
#define NSE_AQ_MAX_BUF_LEN	4096
#define NSE_AQ_LARGE_BUF	512

#define NSE_AQ_DESC(R, i) \
	(&(((struct nse_aq_desc *)((R)->desc.va))[i]))
#define NSE_AQ_DESC_UNUSED(R) \
	((u16)((((R)->next_to_clean > (R)->next_to_use) ? 0 : (R)->count) + \
	       (R)->next_to_clean - (R)->next_to_use - 1))

struct __rte_packed_begin nse_aq_desc {
	__le16 flags;
	union {
		__le16 opcode;
		struct {
			u8 opc_subcode;
			u8 opc_category;
		};
	};
	__le16 datalen;
	__le16 mailbox_id;
	union {
		__le32 addr_high;
		__le32 param0;
	};
	union {
		__le32 addr_low;
		__le32 param1;
	};
} __rte_packed_end;

/* nse_aq_desc.flags */
#define NSE_AQ_FLAG_DD		BIT(0)
#define NSE_AQ_FLAG_RC_M	NSE_M(0x7F, 1) /* return error code */
#define NSE_AQ_FLAG_RC(v)	NSE_G((v), 0x7F, 1)
#define NSE_AQ_FLAG_WB		BIT(8)
#define NSE_AQ_FLAG_LB		BIT(9)
#define NSE_AQ_FLAG_RD		BIT(10)
#define NSE_AQ_FLAG_BUF		BIT(12)
#define NSE_AQ_FLAG_SI		BIT(13)
#define NSE_AQ_FLAG_EI		BIT(14)
#define NSE_AQ_FLAG_FE		BIT(15)

/* nse_aq_desc.mailbox_id */
#define NSE_AQ_MBOX_ID_FW	0x1FF	/* special ID, indicates, PF to FW */

struct __rte_packed_begin nse_aqc_generic_common_hdr {
	u8 magic;
	u8 pad_0[3];
	u8 pcore_id;
	u8 pcore_pf_id;
	u8 dma_id;
	u8 dma_pf_id;
	u8 chan_id;
	u8 chan_pf_id;
	u8 lan_id;
	u8 pad_1[1];
	__le16 vsi_abs_id;
	__le16 vsp_abs_id;
} __rte_packed_end;

typedef struct nse_aqc_generic_common_hdr nse_aqc_generic_common_hdr_t;

/*
 * Definitions for sw_type (but FW may not care):
 */
#define NSE_SW_DRV_TYPE_LINUX	0x0		/* nse-linux */
#define NSE_SW_DRV_TYPE_DPDK	0x1		/* nse-dpdk */

struct __rte_packed_begin nse_aqc_xchg_ver_sw_ver {
	u8 major_ver;
	u8 minor_ver;
	u8 mini_ver;
	u8 patch_ver;
	__le32 build_ver;
	__le32 sw_drv_type;
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_xchg_ver_fw_ver {
	u8 major_ver;
	u8 minor_ver;
	u8 mini_ver;
	u8 build_ver;
	u8 private_major_ver;
	u8 private_minor_ver;
	u8 private_mini_ver;
	u8 private_build_ver;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_XCHG_SW_FW_VER */
struct __rte_packed_begin nse_aqc_xchg_sw_fw_ver {
	union {
		/* set by SW, read by FW */
		struct nse_aqc_xchg_ver_sw_ver sw_ver;
		/* writeback by FW, read by SW */
		struct nse_aqc_xchg_ver_fw_ver fw_ver;
	};

	/* If FW think can not support this SW by version,
	 * then set it to TRUE to tell SW.
	 */
	__le32 refused_by_fw;
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_discover_cap_elem {
	__le16 cap_id;		/* capability ID */
	u8 major_ver;		/* currently, not used at all. */
	u8 minor_ver;
	union {
		struct __rte_packed_begin {
			__le32 val0;	/* depending on specific capability */
			__le32 val1;
			__le32 val2;
		} __rte_packed_end;
		struct __rte_packed_begin {
			__le32 val32;
			__le32 val64;
		} __rte_packed_end;
	};
} __rte_packed_end;

enum nse_aqc_discover_cap_elem_id {
	NSE_AQC_CAP_ID_BASIC		= 0,
	NSE_AQC_CAP_ID_VSI_SPACE,
	NSE_AQC_CAP_ID_LANRXQ_SPACE,
	NSE_AQC_CAP_ID_LANTXQ_SPACE,
	NSE_AQC_CAP_ID_IRQ_SPACE,
	NSE_AQC_CAP_ID_VF_SPACE,
	NSE_AQC_CAP_ID_LAN_TX_CQ_SPACE,
	NSE_AQC_CAP_ID_RDMA_QSET_SPACE,
	NSE_AQC_CAP_ID_HW_PLATFORM,
	NSE_AQC_CAP_ID_LINK_TYPES_SPEEDS,
	NSE_AQC_CAP_ID_MAX,
};

/* struct for cmd: NSE_AQ_OPC_DISCOVER_FUNC_CAPS */
struct __rte_packed_begin nse_aqc_discover_func_caps {
	/*
	 * Number of capability elements. For input, specify how many elements
	 * can be written in caps[]. For output, the actual element count
	 * written back by FW.
	 */
	__le32 count;
	struct nse_aqc_discover_cap_elem caps[0];
} __rte_packed_end;

/* Capability elements that fit in an NSE_AQ_MAX_BUF_LEN response buffer. */
#define NSE_AQC_DISCOVER_CAP_ELEMS_MAX \
	((NSE_AQ_MAX_BUF_LEN - sizeof(__le32)) / \
	 sizeof(struct nse_aqc_discover_cap_elem))

/* struct for cmd: NSE_AQ_OPC_FW_LLDP_AGENT_GET_STATUS */
struct __rte_packed_begin nse_aqc_fw_lldp_agent_get_status {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 status;
} __rte_packed_end;

#define FW_LLDP_AGENT_NVM_DEFAULT_RUN	0x100

/* struct for cmd: NSE_AQ_OPC_FW_LLDP_AGENT_START_STOP */
struct __rte_packed_begin nse_aqc_fw_lldp_agent_start_stop {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 start_or_stop;	/* 1 for start, 0 for stop. */
} __rte_packed_end;

enum nse_aqc_man_mac_addr_type {
	NSE_AQC_MAN_MAC_ADDR_TYPE_FACTORY	= 0,
	NSE_AQC_MAN_MAC_ADDR_TYPE_LMAC,
	NSE_AQC_MAN_MAC_ADDR_TYPE_WOL,
	NSE_AQC_MAN_MAC_ADDR_TYPE_MAX,
};

struct __rte_packed_begin nse_aqc_manage_mac_item {
	u8 mac_addr[ETH_ALEN];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_MANAGE_MAC_READ */
/* struct for cmd: NSE_AQ_OPC_MANAGE_MAC_WRITE */
struct __rte_packed_begin nse_aqc_manage_mac {
	u8 lan_id;
	u8 wol_mpe;
	__le16 wflags;
	struct nse_aqc_manage_mac_item addrs[NSE_AQC_MAN_MAC_ADDR_TYPE_MAX];
} __rte_packed_end;

#define NSE_AQC_MAN_MAC_WFLAG_UPDATE_LMAC_ADDR		BIT(0)
#define NSE_AQC_MAN_MAC_WFLAG_UPDATE_WOL_ADDR		BIT(1)
#define NSE_AQC_MAN_MAC_WFLAG_UPDATE_WOL_MPE		BIT(2)

/* struct for cmd: NSE_AQ_OPC_PSR_SET_CTRL */
struct __rte_packed_begin nse_aqc_psr_set_ctrl {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 flags;
	u8 ctrl_type;
	u8 dis_or_en;
	__le16 port_or_etype;
} __rte_packed_end;

#define NSE_AQC_PSR_SET_CTRL_FLAG_RPSR	BIT(0)
#define NSE_AQC_PSR_SET_CTRL_FLAG_TPSR	BIT(1)

enum nse_aqc_psr_ctrl_type {
	NSE_AQC_PSR_CTRL_TYPE_TS_ET,		/* ts_et_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_MPLS_ALT,		/* mpls_alt */
	NSE_AQC_PSR_CTRL_TYPE_GRE,		/* gre_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_VXLAN_UDP,	/* vxlan_udp_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_ALIVXLAN_UDP,	/* alivxlan_udp_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_VXLAN_GPE_UDP,	/* gpe_udp_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_GENEVE_UDP,	/* geneve_udp_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_MPLS_UDP,		/* mpls_udp_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_TS_UDP,		/* ts_udp_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_NSH,		/* nsh_ctrl */
	NSE_AQC_PSR_CTRL_TYPE_RFC1071,		/* rfc1071_ctrl, only in RPSR */
	NSE_AQC_PSR_CTRL_TYPE_MAX,
};

struct __rte_packed_begin nse_aqc_get_sw_cfg_resp_elem {
	/* VSI/Port Number */
	__le16 vsi_port_num;
	/* SWID VSI/Port belongs to */
	__le16 swid;
	/* Bit 14..0 : PF/VF number VSI belongs to
	 * Bit 15 : VF indication bit
	 */
	__le16 pf_vf_num;
} __rte_packed_end;

#define NSE_AQC_GET_SW_CFG_VSI_PORT_NUM(v)	NSE_G((v), 0x3FF, 0)
#define NSE_AQC_GET_SW_CFG_TYPE(v)		NSE_G((v), 0x3, 14)
#define NSE_AQC_GET_SW_CFG_PHYS_PORT		0
#define NSE_AQC_GET_SW_CFG_VIRT_PORT		1
#define NSE_AQC_GET_SW_CFG_VSI			2
#define NSE_AQC_GET_SW_CFG_FUNC_NUM(v)		NSE_G((v), 0x7FFF, 0)
#define NSE_AQC_GET_SW_CFG_IS_VF		BIT(15)

/* struct for cmd: NSE_AQ_OPC_GET_SW_CFG */
struct __rte_packed_begin nse_aqc_get_sw_cfg {
	/* element number in buf, 0 means get all */
	__le16 count;
	/* request: it is the start element id to get
	 * response: if there are element left, it is the next element id
	 * if there is no element left, it is set to zero by FW
	 */
	__le16 start_id;
	struct nse_aqc_get_sw_cfg_resp_elem elems[0];
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_sw_feature_elem {
	__le16 feature; /* feature type */
	__le16 param;  /* feature parameter, per feature type */
} __rte_packed_end;

#define NSE_AQC_FEATURE_TYPE_SW_MODE	0
#define NSE_AQC_FEATURE_TYPE_GOTO	1
#define NSE_AQC_FEATURE_TYPE_AU_DUP	2
#define NSE_AQC_SW_MODE_LEGACY		0
#define NSE_AQC_SW_MODE_SWITCHDEV	1
#define NSE_AQC_GOTO_DISABLE		0
#define NSE_AQC_GOTO_ENABLE		1

/* struct for cmd: NSE_AQ_OPC_SET_FEATURE */
struct __rte_packed_begin nse_aqc_sw_feature {
	__le16 count; /* element number in one buf */
	__le16 rsvd;
	struct nse_aqc_sw_feature_elem elem[0];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_RW_CTL */
struct __rte_packed_begin nse_aqc_qos_sch_rw_ctl {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 rw_flag;
	__le32 sch_ctl;
} __rte_packed_end;

#define SCH_CTL_CRL_CAL_EN		BIT(5)
#define SCH_CTL_PRL_CAL_EN		BIT(4)
#define SCH_CTL_SCH_EN_DISABLE		NSE_S(0, 0x3, 0)
#define SCH_CTL_SCH_EN_ENABLE		NSE_S(1, 0x3, 0)
#define SCH_CTL_SCH_EN_BYPASS		NSE_S(2, 0x3, 0)

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_PER_PF_INIT */
struct __rte_packed_begin nse_aqc_qos_sch_per_pf_init {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 lan_txq_space_start;
	__le32 lan_txq_space_size;
	__le32 rdma_qset_space_start;
	__le32 rdma_qset_space_size;
	__le32 sch_node_space_start;
	__le32 sch_node_space_size;
	__le32 sch_tc_node_tnid_start;
	__le32 sch_tc_node_tnid_end;
	__le32 sch_qid2lnid_tdm_space_start;
	__le32 sch_qid2lnid_tdm_space_size;
	__le32 sch_qid2lnid_tpe_space_start;
	__le32 sch_qid2lnid_tpe_space_size;
} __rte_packed_end;

struct __rte_packed_begin nse_sch_node_param {
	/*
	 * Bit 0: sch_mode
	 * Bit 1: sp_val (only available in SP mode)
	 * Bit 2: node_type
	 * Bit 3: pir
	 * Bit 4: cir
	 * Bit 5: tc value
	 * Bit 6: port id
	 * Bits 7-15: Reserved
	 */
	__le16 valid_section;
	__le16 arb_mode; /* 0: WFQ 1: SP  2:WSP */
	__le16 sp_val; /* only available in SP mode, range 0~7 */
	__le16 node_type; /* node type */
	__le16 pir; /* in 1/4000 multiplied by port rate */
	__le16 cir; /* in 1/4000 multiplied by port rate */
	__le16 tc_val; /* TC value, range 0~7, only available in TC node type */
	__le16 port_id; /* port id  range 0~3 */
	__le16 pir_factor_int;
	__le16 pir_factor_df_int;
	__le16 pir_factor_df_df;
	u8 pad_0[2];
	__le16 cir_factor_int;
	__le16 cir_factor_df_int;
	__le16 cir_factor_df_df;
	u8 pad_1[2];
} __rte_packed_end;

#define NODE_SECTION_ARB_MODE_VALID		1
#define NODE_SECTION_SP_VAL_VALID		2
#define NODE_SECTION_NODE_TYPE_VALID		4
#define NODE_SECTION_PIR_VALID			8
#define NODE_SECTION_CIR_VALID			16
#define NODE_SECTION_TC_VAL_VALID		32
#define NODE_SECTION_PORT_ID_VALID		64

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_DEL_NODE_ONE */
struct __rte_packed_begin nse_aqc_qos_sch_del_node_one {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 parent_tnid;
	__le32 parent_suid;
	__le32 parent_logic_idx_in_su;
	__le32 flags;
	__le32 child_tnid;
	__le32 prev_sibling_tnid;
	__le32 next_sibling_tnid;
	__le32 prev_se;
	__le32 next_se;

	__le32 remain_sib_tail_child_se_cnt;
	__le32 remain_sib_tail_child_se[14];
	__le32 remain_sib_tail_child_se_new_ptr[14];
	__le32 remain_sib_tail_child_se_new_idx[14];

	__le32 remain_leaf_sib_qid2lnid_cnt;
	__le32 remain_leaf_sib_qid2lnid[14];
	__le32 remain_leaf_sib_qid2lnid_new_ptr[14];
	__le32 remain_leaf_sib_qid2lnid_new_idx[14];
	__le32 leaf_qid2lnid;
	__le16 qid;
	__le16 qid_type; /* QID_TYPE_XXX */
} __rte_packed_end;

#define QID_TYPE_LAN_TXQ		0x1
#define QID_TYPE_RDMA_QSET		0x2

/* the whole child SE is gonna deleted, child_seid = (child_tnid >> 1) */
#define NODE_ONE_FLAG_DEL_CHILD_SE			BIT(0)
#define NODE_ONE_FLAG_SUG_PREV_SIBLING_TNID		BIT(1)
#define NODE_ONE_FLAG_SUG_NEXT_SIBLING_TNID		BIT(2)
/* add a leaf node, otherwise, a non-leaf node */
#define NODE_ONE_FLAG_LEAF				BIT(3)
#define NODE_ONE_FLAG_PREV_SE				BIT(4)
#define NODE_ONE_FLAG_NEXT_SE				BIT(5)
#define NODE_ONE_FLAG_NEED_LOCK_PARENT_SE		BIT(6)
#define NODE_ONE_FLAG_NEED_LOCK_PREV_SE			BIT(7)
#define NODE_ONE_FLAG_DEL_CHILD_SE_POS_HEAD		BIT(8)
#define NODE_ONE_FLAG_DEL_CHILD_SE_POS_MIDDLE		BIT(9)
#define NODE_ONE_FLAG_DEL_CHILD_SE_POS_TAIL		BIT(10)
#define NODE_ONE_FLAG_SU_BECOME_EMPTY			BIT(11)

#define NODE_ONE_EXIST_SIB_TAIL_CHILD_SE_CNT_MAX	14
#define NODE_ONE_EXIST_LEAF_SIB_QID2LNID_CNT_MAX	14

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_GET_SET_NODE_PARAM_ONE */
struct __rte_packed_begin nse_aqc_qos_sch_get_set_node_param_one {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 tnid;
	__le32 rw;
	struct nse_sch_node_param sch_param;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_CONF_PIR */
struct __rte_packed_begin nse_aqc_qos_sch_conf_pir {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 tnid;
	__le16 op;
	__le16 pir; /* not used */
	u8 conf_status;
	u8 pad_0;
	__le16 available_pir; /* not used */
	__le16 factor_int;
	__le16 factor_df_int;
	__le16 factor_df_df;
	u8 pad_1[2];
} __rte_packed_end;

#define NSE_AQC_QOS_SCH_CONF_PIR_OP_SET		0x0
#define NSE_AQC_QOS_SCH_CONF_PIR_OP_RESET	0x1

struct __rte_packed_begin nse_aqc_lmac_get_set_basic_cfg_type1 {
	nse_aqc_generic_common_hdr_t hdr;
	u8 rw;
	u8 pad[3];
	__le32 flags;
	__le32 lmac_tx_cfg;
	__le32 lmac_rx_cfg;
	__le32 lmac_pkt_filter;
	__le32 lmac_wd_timeout;
} __rte_packed_end;

#define LMAC_TYPE1_BASIC_CFG_FLAG_TX_CFG	BIT(0)
#define LMAC_TYPE1_BASIC_CFG_FLAG_RX_CFG	BIT(1)
#define LMAC_TYPE1_BASIC_CFG_FLAG_PKT_FILTER	BIT(2)
#define LMAC_TYPE1_BASIC_CFG_FLAG_WD_TIMEOUT	BIT(3)
#define LMAC_TYPE1_BASIC_CFG_FLAGS_ALL		(LMAC_TYPE1_BASIC_CFG_FLAG_TX_CFG | \
						 LMAC_TYPE1_BASIC_CFG_FLAG_RX_CFG | \
						 LMAC_TYPE1_BASIC_CFG_FLAG_PKT_FILTER | \
						 LMAC_TYPE1_BASIC_CFG_FLAG_WD_TIMEOUT)

#define LMAC_TYPE1_TX_CFG_CS			BIT(31)
/* here SS[30:28] = SS_2[30] + SS[29:28] in databook */
#define LMAC_TYPE1_TX_CFG_SS_M			NSE_M(0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS(v)			NSE_G((v), 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_40G		NSE_S(0x0, 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_25G		NSE_S(0x1, 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_50G		NSE_S(0x2, 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_100G		NSE_S(0x3, 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_10G		NSE_S(0x4, 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_5G			NSE_S(0x5, 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_2_5_G		NSE_S(0x6, 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_1_G		NSE_S(0x7, 0x7, 28)
#define LMAC_TYPE1_TX_CFG_SS_3_M		BIT(27)
#define LMAC_TYPE1_TX_CFG_SARC_M		NSE_M(0x7, 20)
#define LMAC_TYPE1_TX_CFG_JD			BIT(16)
#define LMAC_TYPE1_TX_CFG_IFP			BIT(11)
#define LMAC_TYPE1_TX_CFG_TE			BIT(0)

#define LMAC_TYPE1_RX_CFG_LM			BIT(10)
#define LMAC_TYPE1_RX_CFG_JE			BIT(8)
#define LMAC_TYPE1_RX_CFG_WD			BIT(7)
#define LMAC_TYPE1_RX_CFG_GPSLCE		BIT(6)
#define LMAC_TYPE1_RX_CFG_DCRCC			BIT(3)
#define LMAC_TYPE1_RX_CFG_CST			BIT(2)
#define LMAC_TYPE1_RX_CFG_ACS			BIT(1)
#define LMAC_TYPE1_RX_CFG_RE			BIT(0)

#define LMAC_TYPE1_PKT_FLT_PCF_FWD_NONE		NSE_S(0, 0x3, 6)
#define LMAC_TYPE1_PKT_FLT_PCF_FWD_ALL_BUT_FC	NSE_S(1, 0x3, 6)
#define LMAC_TYPE1_PKT_FLT_PCF_FWD_ALL		NSE_S(2, 0x3, 6)
#define LMAC_TYPE1_PKT_FLT_PCF_FWD_PASS_AF	NSE_S(3, 0x3, 6)
#define LMAC_TYPE1_PKT_FLT_PM			BIT(4)
#define LMAC_TYPE1_PKT_FLT_PR			BIT(0)

/* struct for cmd: NSE_AQ_OPC_LMAC_GET_SET_BASIC_CFG */
struct __rte_packed_begin nse_aqc_lmac_get_set_basic_cfg {
	union {
		struct __rte_packed_begin {
			nse_aqc_generic_common_hdr_t hdr;
			u8 rw;
			u8 pad[3];
		} __rte_packed_end;

		struct nse_aqc_lmac_get_set_basic_cfg_type1 cfg_type1;
	};
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_SET_TSO_HSB */
struct __rte_packed_begin nse_aqc_set_tso_hsb {
	nse_aqc_generic_common_hdr_t hdr;
	u8 reg_id;
	u8 pad[3];
	__le32 hsb_lsb;
	__le32 hsb_msb;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_CONF_TDM_LEGACY_WB_MODE */
struct __rte_packed_begin nse_aqc_conf_tdm_legacy_wb_mode {
	nse_aqc_generic_common_hdr_t hdr;
	u32 rw; /* 1 for read, 0 for write */
	u32 val;
} __rte_packed_end;

enum nse_adminq_opc_category {
	NSE_AQ_OPC_CATEGORY_BASIC	= 0x0,
	NSE_AQ_OPC_CATEGORY_MISC	= 0x1,
	NSE_AQ_OPC_CATEGORY_SWITCH	= 0x2,
	NSE_AQ_OPC_CATEGORY_QOS		= 0x3,
	NSE_AQ_OPC_CATEGORY_LMAC_PHY	= 0x4,
	NSE_AQ_OPC_CATEGORY_LAN		= 0x5,
	NSE_AQ_OPC_CATEGORY_COMM	= 0x6,
	NSE_AQ_OPC_CATEGORY_RCF		= 0x7,
	NSE_AQ_OPC_CATEGORY_DBG		= 0x8,
	NSE_AQ_OPC_CATEGORY_ACL		= 0x9,
	NSE_AQ_OPC_CATEGORY_MAX,
};

enum nse_adminq_opc_category_basic_subcodes {
	NSE_AQ_OPC_DUMMY			= 0x0,
	NSE_AQ_OPC_XCHG_SW_FW_VER		= 0x1,
	NSE_AQ_OPC_PING_FW			= 0x2,
	NSE_AQ_OPC_Q_SHUTDOWN			= 0x3,
	NSE_AQ_OPC_DISCOVER_FUNC_CAPS		= 0x4,
	NSE_AQ_OPC_QUERY_STAG_TYPE		= 0x7,
	NSE_AQ_OPC_FW_LLDP_AGENT_GET_STATUS	= 0x10,
	NSE_AQ_OPC_FW_LLDP_AGENT_START_STOP	= 0x11,
	NSE_AQ_OPC_CATEGORY_BASIC_MAX,
};

enum nse_adminq_opc_category_misc_subcodes {
	NSE_AQ_OPC_MANAGE_MAC_READ		= 0x2,
	NSE_AQ_OPC_MANAGE_MAC_WRITE		= 0x3,

	NSE_AQ_OPC_PSR_SET_CTRL			= 0x20,
	NSE_AQ_OPC_CATEGORY_MISC_MAX,
};

enum nse_adminq_opc_category_switch_subcodes {
	NSE_AQ_OPC_GET_SW_CFG			= 0x0,
	NSE_AQ_OPC_CLEAR_PF_CFG			= 0x5,
	NSE_AQ_OPC_GET_COUNTER			= 0x24,
	NSE_AQ_OPC_SET_FEATURE			= 0x31,
	NSE_AQ_OPC_GET_FEATURE			= 0x32,
	NSE_AQ_OPC_CATEGORY_SWITCH_MAX,
};

enum nse_adminq_opc_category_qos_subcodes {
	NSE_AQ_OPC_QOS_SCH_RW_CTL			= 0x10,
	NSE_AQ_OPC_QOS_SCH_PER_PF_INIT			= 0x11,
	NSE_AQ_OPC_QOS_SCH_DEL_NODE_ONE			= 0x13,
	NSE_AQ_OPC_QOS_SCH_GET_SET_NODE_PARAM_ONE	= 0x18,
	NSE_AQ_OPC_QOS_SCH_CONF_PIR			= 0x1C,
	NSE_AQ_OPC_CATEGORY_QOS_MAX,
};

enum nse_adminq_opc_category_lmac_phy_subcodes {
	NSE_AQ_OPC_LMAC_GET_SET_BASIC_CFG		= 0x0,
	NSE_AQ_OPC_CATEGORY_LMAC_PHY_MAX,
};

enum nse_adminq_opc_category_lan_subcodes {
	NSE_AQ_OPC_SET_TSO_HSB				= 0xB,
	NSE_AQ_OPC_CONF_TDM_LEGACY_WB_MODE		= 0x16,
	NSE_AQ_OPC_CATEGORY_LAN_MAX,
};

#define NSE_SQ_CMD_RETRY_INTERVAL_US_MAX	100000	/* 100 ms */
#define NSE_SQ_CMD_RETRY_INTERVAL_US_DFLT	10000	/* 10 ms */
#define NSE_SQ_CMD_RETRY_INTERVAL_US_MIN	1000	/* 1ms */
#define NSE_SQ_CMD_RETRY_TIMES_MAX		12
#define NSE_SQ_CMD_RETRY_TIMES_DFLT		5
#define NSE_SQ_CMD_RETRY_TIMES_MIN		3

#endif /* _NSE_ADMINQ_H */
