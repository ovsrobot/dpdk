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

#define MAKE_AQC_OPCODE(category, subcode) (((category) << 8) | (subcode))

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

/* struct for cmd: NSE_AQ_OPC_SET_PORT_PARAMS */
struct __rte_packed_begin nse_aqc_set_port_params {
	nse_aqc_generic_common_hdr_t hdr;
	__le16 cmd_flags;
	__le16 bad_frame_vsi;
	__le16 swid;
	u8 pad[2];
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_vsi_props {
	nse_aqc_generic_common_hdr_t hdr;
	__le16 vsi_abs_num; /* absolute ID in LAN VSI space [0, 256) */
	__le16 valid_sections;

	/*
	 * section: Switching
	 */
	union __rte_packed_begin {
		struct __rte_packed_begin { /* for amber */
			__le32 rpp_per_vsi_ctxt;
			__le32 tpp_per_vsi_ctxt;
		} __rte_packed_end;
		struct __rte_packed_begin { /* for moonstone */
			__le32 rsw_per_vsi_l2ctxt;
		} __rte_packed_end;
		__le32 sw_section_dummy;
	} __rte_packed_end;

	/*
	 * section: PE (RDMA)
	 */
	u8 pe_flags;
	u8 pad_2[3];

	/*
	 * section: "RXMAX"
	 */
	__le32	rxmax;

	/*
	 * section: "CTag Handling"
	 */
	__le16 ctag_port_based_tci;
	__le16 ctag_host_insertion_mode;
	__le16 ctag_port_based; /* TRUE or FALSE */
	__le16 ctag_host_expose_mode;

	/*
	 * section: "STag Handling"
	 */
	__le16 stag_port_based_tci;
	__le16 stag_host_insertion_mode;
	__le16 stag_port_based; /* TRUE or FALSE */
	__le16 stag_host_expose_mode;
	__le16 stag_etype; /* 0x88A8, 0x8100, 0x9100(maybe not use) */
	u8 pad_3[2];

	/*
	 * section: "PASID"
	 */
	union __rte_packed_begin {
		struct __rte_packed_begin { /* for amber */
			__le32 pasid_flags;
			__le32 pasid_id;
		} __rte_packed_end;
		__le32 pasid_section_dummy;
	} __rte_packed_end;
} __rte_packed_end;

/* @nse_aqc_vsi_props.valid_sections */
#define NSE_AQ_VSI_PROP_SECTION_SW_VALID	BIT(0)
#define NSE_AQ_VSI_PROP_SECTION_RXMAX_VALID	BIT(2)
#define NSE_AQ_VSI_PROP_SECTION_CTAG_VALID	BIT(3)
#define NSE_AQ_VSI_PROP_SECTION_STAG_VALID	BIT(4)
#define NSE_AQ_VSI_PROP_SECTION_PASID_VALID	BIT(5)
#define NSE_AQ_VSI_PROP_SECTION_PE_VALID	BIT(6)
#define NSE_AQ_VSI_PROP_SECTION_VALID_ALL (NSE_AQ_VSI_PROP_SECTION_SW_VALID | \
					   NSE_AQ_VSI_PROP_SECTION_RXMAX_VALID | \
					   NSE_AQ_VSI_PROP_SECTION_CTAG_VALID | \
					   NSE_AQ_VSI_PROP_SECTION_STAG_VALID | \
					   NSE_AQ_VSI_PROP_SECTION_PASID_VALID | \
					   NSE_AQ_VSI_PROP_SECTION_PE_VALID)
/* @nse_aqc_vsi_props.rpp_per_vsi_ctxt */
#define NSE_AQ_VSI_SW_FLAG_RPP_RX_PRUNE		BIT(1) /* vlan rx filter en bit */
#define NSE_AQ_VSI_SW_FLAG_RPP_SRC_PRUNE	BIT(3)
#define NSE_AQ_VSI_SW_FLAG_RPP_VSI_EN		BIT(4)
#define NSE_AQ_VSI_SW_FLAG_RPP_OVS_MISS		BIT(8)
#define NSE_AQ_VSI_SW_FLAG_RPP_DFLT_VSI		BIT(9)
#define NSE_AQ_VSI_SW_FLAG_RPP_MAC_SRC_PRUNE	BIT(10) /* rpp mac src prune used by VEPA Bridge */
#define NSE_AQ_VSI_SW_FLAG_RPP_MIRR_EN		BIT(15)
#define NSE_AQ_VSI_SW_FLAG_RPP_MIRR_VSI_S(v)	NSE_S((v), 0xFF, 16)
#define NSE_AQ_VSI_SW_FLAG_RPP_MIRR_VSI_G(v)	NSE_G((v), 0xFF, 16)
#define NSE_AQ_VSI_SW_FLAG_RPP_SW_ID_S(v)	NSE_S((v), 0xFF, 24)
#define NSE_AQ_VSI_SW_FLAG_RPP_SW_ID_G(v)	NSE_G((v), 0xFF, 24)

/* @nse_aqc_vsi_props.tpp_per_vsi_ctxt */
/* NSE_AQ_VSI_SW_FLAG_TPP_TX_PRUNE is hard-code to 0 in driver,
 *  tx prune always do, tx prune en flag influence lan_dis only
 */
#define NSE_AQ_VSI_SW_FLAG_TPP_TX_PRUNE		BIT(0)
#define NSE_AQ_VSI_SW_FLAG_TPP_RX_PRUNE		BIT(1) /* vlan rx filter en bit */
#define NSE_AQ_VSI_SW_FLAG_TPP_ALLOW_DEST_OVRD	BIT(2)
#define NSE_AQ_VSI_SW_FLAG_TPP_SRC_PRUNE	BIT(3)
#define NSE_AQ_VSI_SW_FLAG_TPP_VSI_EN		BIT(4)
#define NSE_AQ_VSI_SW_FLAG_TPP_LAN_ENA		BIT(5)
#define NSE_AQ_VSI_SW_FLAG_TPP_TX_ALLOW_LB	BIT(6)
#define NSE_AQ_VSI_SW_FLAG_TPP_RX_ALLOW_LB	BIT(7)
#define NSE_AQ_VSI_SW_FLAG_TPP_OVS_MISS		BIT(8)
#define NSE_AQ_VSI_SW_FLAG_TPP_MAC_ANTI_SPOOF	BIT(10)
#define NSE_AQ_VSI_SW_FLAG_TPP_VLAN_ANTI_SPOOF	BIT(11)
#define NSE_AQ_VSI_SW_FLAG_TPP_MIRR_EN		BIT(15)
#define NSE_AQ_VSI_SW_FLAG_TPP_MIRR_VSI_S(v)	NSE_S((v), 0xFF, 16)
#define NSE_AQ_VSI_SW_FLAG_TPP_MIRR_VSI_G(v)	NSE_G((v), 0xFF, 16)
#define NSE_AQ_VSI_SW_FLAG_TPP_SW_ID_S(v)	NSE_S((v), 0xFF, 24)
#define NSE_AQ_VSI_SW_FLAG_TPP_SW_ID_G(v)	NSE_G((v), 0xFF, 24)

/* @nse_aqc_vsi_props.rsw_per_vsi_l2ctxt */
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_UPE		BIT(0) /* Unicast promiscuous enable */
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_MPE		BIT(1) /* Multicast promiscuous enable */
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_BAM		BIT(2) /* Broadcast accept mode enable */
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_VPE		BIT(3) /* VLAN promiscuous enable */
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_VACCEPT		BIT(4)
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_AUPE		BIT(5)
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_RX_DEF		BIT(6)
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_MAC_SRC_PRUNE	BIT(7)
#define NSE_AQ_VSI_L2_CTRL_FLAG_RSW_EG_MIRROR		BIT(8)

#define NSE_AQ_VSI_CTAG_HOST_INSERTION_MODE_RSVD		0x00
#define NSE_AQ_VSI_CTAG_HOST_INSERTION_MODE_ACCEPT_UNTAGGED	0x01
#define NSE_AQ_VSI_CTAG_HOST_INSERTION_MODE_ACCEPT_TAGGED	0x02
#define NSE_AQ_VSI_CTAG_HOST_INSERTION_MODE_ACCEPT_ALL		0x03
#define NSE_AQ_VSI_CTAG_HOST_EXPOSE_MODE_SHOW_ALL_IN_DESC	0x00
#define NSE_AQ_VSI_CTAG_HOST_EXPOSE_MODE_SHOW_UP_IN_DESC	0x01
#define NSE_AQ_VSI_CTAG_HOST_EXPOSE_MODE_SHOW_NONE		0x02
#define NSE_AQ_VSI_CTAG_HOST_EXPOSE_MODE_DO_NOTHING		0x03

#define NSE_AQ_VSI_STAG_HOST_INSERTION_MODE_RSVD		0x00
#define NSE_AQ_VSI_STAG_HOST_INSERTION_MODE_ACCEPT_UNTAGGED	0x01
#define NSE_AQ_VSI_STAG_HOST_INSERTION_MODE_ACCEPT_TAGGED	0x02
#define NSE_AQ_VSI_STAG_HOST_INSERTION_MODE_ACCEPT_ALL		0x03
#define NSE_AQ_VSI_STAG_HOST_EXPOSE_MODE_SHOW_ALL_IN_DESC	0x00
#define NSE_AQ_VSI_STAG_HOST_EXPOSE_MODE_SHOW_UP_IN_DESC	0x01
#define NSE_AQ_VSI_STAG_HOST_EXPOSE_MODE_SHOW_NONE		0x02
#define NSE_AQ_VSI_STAG_HOST_EXPOSE_MODE_DO_NOTHING		0x03

/* struct for cmd: NSE_AQ_OPC_ALLOC_RESOURCE */
/* struct for cmd: NSE_AQ_OPC_FREE_RESOURCE */
struct __rte_packed_begin nse_aqc_alloc_free_res_elem {
	__le16 res_type;
	__le16 num_elems;
	__le16 res_id[]; /* resource id or CBUF addr */
} __rte_packed_end;

enum nse_aqc_alloc_free_res_type {
	NSE_AQC_RES_TYPE_VSI_LIST_ID	= 0x0,
	NSE_AQC_RES_TYPE_LUT_ID,
	NSE_AQC_RES_TYPE_NODE_STATE_ID,
	NSE_AQC_RES_TYPE_TASK_LIST_ID,
	NSE_AQC_RES_TYPE_DU_DATA_ID,
	NSE_AQC_RES_TYPE_COUNTER_ID,
	NSE_AQC_RES_TYPE_METER_ID,
	NSE_AQC_RES_TYPE_LITE_NODE_STATE,
	NSE_AQC_RES_TYPE_MAX,
};

struct __rte_packed_begin nse_aqc_lut_node_elem {
	__le16 lut_id;
	/* when add, firmware return node id if successfully */
	/* when update/remove/get, software fill node id */
	__le16 node_id;
	/* below is the content of hw node element */
	__le16 action;
	__le16 left_ptr;
	__le16 right_ptr;
	/* if key is used for packet content, its type should be __be16 */
	__le16 key[5];
} __rte_packed_end;

/* definition for fwd action */
#define NSE_SINGLE_ACT_TYPE_FWD		NSE_S(0x0, 0x3, 14) /* Bit 15:14 */
#define NSE_SINGLE_FWD_TYPE(v)		NSE_S((v), 0x7, 11) /* Bit 13:11 */
#define   FWD_VSI_DIS_LB		0x0 /* 0b000 */
#define   FWD_VSI_LIST_DIS_LB		0x1 /* 0b001 */
#define   FWD_QUEUE_DIS_LB		0x2 /* 0b010 */
#define   FWD_BMC			0x3 /* 0b011 */
#define   FWD_VSI_EN_LB			0x4 /* 0b100 */
#define   FWD_VSI_LIST_EN_LB		0x5 /* 0b101 */
#define   FWD_QUEUE_EN_LB		0x6 /* 0b110 */
#define   FWD_DROP			0x7 /* 0b111 */
#define NSE_SINGLE_FWD_VSI_LIST_ID(v)	NSE_S((v), 0x3FF, 0)
#define NSE_SINGLE_FWD_LAN_DISABLE	BIT(10)
#define NSE_SINGLE_FWD_VSI_ID(v)	NSE_S((v), 0xFF, 0)

/* definition for prune action */
#define NSE_SINGLE_ACT_TYPE_PRUNE	NSE_S(0x2, 0x7, 13) /* Bit 15:13 */
#define NSE_SINGLE_PRUNE_AND_NOT	BIT(12)
#define NSE_SINGLE_PRUNE_VSI_LIST	BIT(11)

#define NSE_LUT_KEY_ROCE_FLAG_VLD_BIT	BIT(8)

/* struct for cmd: NSE_AQ_OPC_ADD_LUT_NODE
 * struct for cmd: NSE_AQ_OPC_UPDATE_LUT_NODE
 * struct for cmd: NSE_AQ_OPC_REMOVE_LUT_NODE
 * struct for cmd: NSE_AQ_OPC_GET_LUT_NODE
 */
struct __rte_packed_begin nse_aqc_lut_nodes {
	__le16 count; /* element number in one buf */
	__le16 rsvd;
	struct nse_aqc_lut_node_elem elem[];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_ADD_VSI_LIST */
/* struct for cmd: NSE_AQ_OPC_UPDATE_VSI_LIST */
struct __rte_packed_begin nse_aqc_vsi_lists_elem {
	__le16 vsi_list_id; /* it is alloced first by ALLOC RESOURCE cmd */
	u8   op_type; /* set or clear */
	u8   rsvd;
	__le16 num_vsi;
	__le16 rsvd1;
	__le16 vsi[0];
} __rte_packed_end;

#define NSE_AQC_SW_RULES_T_VSI_LIST_CLEAR 0
#define NSE_AQC_SW_RULES_T_VSI_LIST_SET   1

/* struct for cmd: NSE_AQ_OPC_SWITCH_RPP_SET_BYPASS */
struct __rte_packed_begin nse_aqc_switch_rpp_set_bypass {
	nse_aqc_generic_common_hdr_t hdr;

	/* boolean: bypass RPP or not, TRUE for bypass, FALSE for not bypass */
	__le32 rpp_bypass;
	__le32 ll_ctrl_val;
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

struct __rte_packed_begin nse_aqc_legacy_fltr_elem {
	__le16 fltr_type;
	__le16 index;
	__le32 content0;
	__le32 content1;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_SET_LEGACY_FILTER */
/* struct for cmd: NSE_AQ_OPC_GET_LEGACY_FILTER */
struct __rte_packed_begin nse_aqc_legacy_fltrs {
	__le16 count; /* element number in one buf */
	__le16 rsvd;
	struct nse_aqc_legacy_fltr_elem elem[0];
} __rte_packed_end;

#define NSE_AQC_LEGACY_MAC_FLTR		0
#define NSE_AQC_LEGACY_VLAN_FLTR	1
#define NSE_AQC_LEGACY_ETHTYPE_FLTR	2
/* definition for mac fltr */
#define NSE_LEGACY_MAC_FLTR_EN			BIT(31)
#define NSE_LEGACY_MAC_FLTR_VSI_LIST(v)		NSE_S((v), 0xFF, 16) /* Bit 23:16 */
#define NSE_LEGACY_MAC_FLTR_ADDR_HIGH_16(v)	NSE_S((v), 0xFFFF, 0) /* Bit 15:0 */
/* definition for vlan fltr */
#define NSE_LEGACY_VLAN_FLTR_EN			BIT(31)
#define NSE_LEGACY_VLAN_FLTR_VSI_LIST(v)	NSE_S((v), 0xFF, 16) /* Bit 23:16 */
#define NSE_LEGACY_VLAN_FLTR_VID(v)		NSE_S((v), 0xFFF, 0) /* Bit 11:0 */
/* definition for ethertype fltr */
#define NSE_LEGACY_ETYPE_FLTR_EN		BIT(16)
#define NSE_LEGACY_ETYPE_FLTR_ETYPE(v)		NSE_S((v), 0xFFFF, 0) /* content0 Bit 15:0 */
#define NSE_LEGACY_ETYPE_FLTR_VSI_LIST(v)	NSE_S((v), 0xFF, 0) /* content1 Bit 7:0 */

struct __rte_packed_begin nse_aqc_qos_db_rpb_stat_cnt_amber {
	/* reg_rpb_rana[0, 1, 2, 3] /stat */
	__le32 rpb_stat;
	__le32 rpb_pb_sz_used[8];
	__le32 rpb_tc_share_sz_used[8];
	__le32 rpb_share_sz_used;
	__le32 rpb_global_sz_used;
	__le32 rpb_exist_pkt_cnt[8];
	__le32 rpb_pb_linklist_ptr[8];
	__le32 rpb_fbcb_linklist_ptr;
	__le32 rpb_tc_tail_stat1[8];
	__le32 rpb_tc_tail_stat2[8];

	/* reg_rpb_rana[0, 1, 2, 3] /cnt */
	__le32 rpb_rx_pkt[8];
	__le32 rpb_miss_pkt[8];
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_qos_db_rdb_stat_cnt_amber {
	/* reg_rdb[0, 1] /stat */
	__le32 rdb_stat;
	__le32 rdb_pb_sz_used;
	__le32 rdb_exist_pkt_cnt;
	__le32 rdb_exist_mpo_cnt;
	__le32 rdb_pb_linklist_ptr;
	__le32 rdb_fbcb_linklist_ptr;
	__le32 rdb_inter_buf_stat;

	/* reg_rdb[0, 1] /cnt */
	__le32 rdb_rx_pkt;
	__le32 rdb_drp_pkt;
	__le32 rdb_miss_pkt;
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_qos_db_tdb_stat_cnt_amber {
	/* reg_tdb[0, 1] /stat */
	__le32 tdb_stat;
	__le32 tdb_pb_sz_used[32];
	__le32 tdb_tc_share_sz_used[32];
	__le32 tdb_share_sz_used;
	__le32 tdb_exist_pkt_cnt[32];
	__le32 tdb_exist_mpo_cnt[32];
	__le32 tdb_pb_linklist_ptr[32];
	__le32 tdb_fbcb_linklist_ptr;

	/* reg_tdb[0, 1] /cnt */
	__le32 tdb_rx_pkt[32];
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_qos_db_trt_stat_cnt_amber {
	/* reg_trt[0, 1] /stat */
	__le32 trt_stat;
	__le32 trt_pb_sz_used[17];
	__le32 trt_tc_share_sz_used[17];
	__le32 trt_share_sz_used;
	__le32 trt_exist_pkt_cnt[17];
	__le32 trt_pb_linklist_ptr[17];
	__le32 trt_fbcb_linklist_ptr;
	__le32 trt_rfcs;
	__le32 trt_frsz_ctl_stat;
	__le32 trt_frsz_ctl_stat1;
	__le32 trt_tx_ctl_stat;
	__le32 trt_pkt_rel_stat;

	/* reg_trt[0, 1] /cnt */
	__le32 out_pkt[2];
	__le32 lpbk_pkt;
	__le32 mng_pkt;
	__le32 lpbk_drp_pkt;
	__le32 mng_drp_pkt;
	__le32 mng_oversz_drp_pkt;
	__le32 nodst_drp_pkt;
	__le32 mpos_drp_pkt;
	__le32 flush_drp_pkt[16];
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_qos_db_stat_cnt_amber {
	nse_aqc_generic_common_hdr_t hdr;
	struct nse_aqc_qos_db_rpb_stat_cnt_amber rpb[4];
	struct nse_aqc_qos_db_rdb_stat_cnt_amber rdb[2];
	struct nse_aqc_qos_db_tdb_stat_cnt_amber tdb[2];
	struct nse_aqc_qos_db_trt_stat_cnt_amber trt[2];
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_qos_db_rpb_stat_cnt_ms {
	/* reg_rpb0 /buffer_stat, stat, cnt */
	__le32 port_global_used;
	__le32 port_share_used;
	__le32 tc_share_used[8];
	__le32 tc_dedicate_used[8];
	__le32 rpb_stat;
	__le32 tc_pfc_stat;
	__le32 rpb_fifo_stat1;
	__le32 tc_linklist_ptr[8];
	__le32 free_linklist_ptr;
	__le32 rpb_exist_cnt[9];
	__le32 rpb_rx_cnt[9];
	__le32 rpb_mcast_cnt[9];
	__le32 rpb_miss_cnt[9];
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_qos_db_rdb_stat_cnt_ms {
	/* reg_rdb0 / stat, cnt */
	__le32 rdb_stat;
	__le32 rdb_pb_sz_used;
	__le32 rdb_exist_pkt_cnt;
	__le32 rdb_exist_mpo_cnt;
	__le32 rdb_pb_linklist_ptr;
	__le32 rdb_fbcb_linklist_ptr;
	__le32 rdb_rx_pkt;
	__le32 rdb_drp_pkt;
	__le32 rdb_miss_pkt;
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_qos_db_tdb_stat_cnt_ms {
	/* reg_tdb0 / stat, cnt */
	__le32 tdb_stat;
	__le32 tdb_pb_sz_used[8];
	__le32 tdb_tc_share_sz_used[8];
	__le32 tdb_share_sz_used;
	__le32 tdb_exist_pkt_cnt[8];
	__le32 tdb_exist_mpo_cnt[8];
	__le32 tdb_pb_linklist_ptr[8];
	__le32 tdb_fbcb_linklist_ptr;
	__le32 tdb_rx_pkt[8];
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_qos_db_stat_cnt_ms {
	nse_aqc_generic_common_hdr_t hdr;
	struct nse_aqc_qos_db_rpb_stat_cnt_ms rpb;
	struct nse_aqc_qos_db_rdb_stat_cnt_ms rdb;
	struct nse_aqc_qos_db_tdb_stat_cnt_ms tdb;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_QOS_DB_GET_STAT_CNT */
struct __rte_packed_begin nse_aqc_qos_db_stat_cnt {
	union {
		nse_aqc_generic_common_hdr_t hdr; /* common header to amber and ms */
		struct nse_aqc_qos_db_stat_cnt_amber amber;
		struct nse_aqc_qos_db_stat_cnt_ms ms;
	};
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
#define NODE_ARB_MODE_WFQ			0
#define NODE_ARB_MODE_SP			1
#define NODE_ARB_MODE_WSP			2
#define NODE_TYPE_LEAF				0
#define NODE_TYPE_PARENT			1
#define NODE_TYPE_LEAF_TC			2
#define NODE_TYPE_ROOT				3

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_ADD_NODE_ONE */
struct __rte_packed_begin nse_aqc_qos_sch_add_node_one {
	nse_aqc_generic_common_hdr_t hdr;

	__le32 parent_tnid;
	__le32 parent_suid;
	__le32 parent_logic_idx_in_su;
	__le32 flags;
	__le32 new_child_tnid; /* FW write back allocate node TNID to here */
	__le32 prev_sibling_tnid;
	__le32 next_sibling_tnid;
	__le32 leaf_node_qid;
	struct nse_sch_node_param sch_param;
} __rte_packed_end;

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

#define NODE_ONE_FLAG_SUG_CHILD_TNID			BIT(0)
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

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_SUSPEND_RESUME_NODE_ONE */
struct __rte_packed_begin nse_aqc_qos_sch_suspend_resume_node_one {
	nse_aqc_generic_common_hdr_t hdr;
	__le16 suspend; /* 1 for suspend, 0 for resume */
	__le16 resume_state;
	__le32 tnid;
} __rte_packed_end;

#define RESUME_STATE_EIR	0x2
#define RESUME_STATE_CIR	0x3

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_SET_UNSET_QID2LNID */
struct __rte_packed_begin nse_aqc_qos_sch_set_unset_qid2lnid {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 flags;
	__le32 leaf_tnid;
	__le32 leaf_suid;
	__le32 leaf_logic_idx_in_su;
	__le16 qid; /* LAN-TXQ ID or RDMA-QSET ID */
	__le16 qid_type;
	__le32 leaf_qid2lnid;
} __rte_packed_end;

#define SET_UNSET_QID2LNID_FLAG_SET	0x1
#define QID_TYPE_LAN_TXQ		0x1
#define QID_TYPE_RDMA_QSET		0x2

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_GET_SET_NODE_PARAM_ONE */
struct __rte_packed_begin nse_aqc_qos_sch_get_set_node_param_one {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 tnid;
	__le32 rw;
	struct nse_sch_node_param sch_param;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_QOS_SCH_CONF_CIR */
struct __rte_packed_begin nse_aqc_qos_sch_conf_cir {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 tnid;
	__le16 op;
	u8 pad_0[2];
	__le16 cir; /* only for debug print */
	u8 pad_1[6];
	__le16 factor_int;
	__le16 factor_df_int;
	__le16 factor_df_df;
	u8 conf_status;
	u8 pad_2;
} __rte_packed_end;

#define NSE_AQC_QOS_SCH_CONF_CIR_OP_SET		0x0
#define NSE_AQC_QOS_SCH_CONF_CIR_OP_RESET	0x1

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

enum lmac_type1_tx_stats_id {
	LMAC_TYPE1_TX_OCTET_COUNT_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_OCTET_COUNT_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_FRAME_COUNT_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_FRAME_COUNT_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_BROADCAST_FRAMES_GOOD_LOW,
	LMAC_TYPE1_TX_BROADCAST_FRAMES_GOOD_HIGH,
	LMAC_TYPE1_TX_MULTICAST_FRAMES_GOOD_LOW,
	LMAC_TYPE1_TX_MULTICAST_FRAMES_GOOD_HIGH,
	LMAC_TYPE1_TX_64OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_64OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_65TO127OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_65TO127OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_128TO255OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_128TO255OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_256TO511OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_256TO511OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_512TO1023OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_512TO1023OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_1024TOMAXOCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_1024TOMAXOCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_UNICAST_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_UNICAST_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_MULTICAST_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_MULTICAST_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_BROADCAST_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_TX_BROADCAST_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_TX_UNDERFLOW_ERROR_FRAMES_LOW,
	LMAC_TYPE1_TX_UNDERFLOW_ERROR_FRAMES_HIGH,
	LMAC_TYPE1_TX_OCTET_COUNT_GOOD_LOW,
	LMAC_TYPE1_TX_OCTET_COUNT_GOOD_HIGH,
	LMAC_TYPE1_TX_FRAME_COUNT_GOOD_LOW,
	LMAC_TYPE1_TX_FRAME_COUNT_GOOD_HIGH,
	LMAC_TYPE1_TX_PAUSE_FRAMES_LOW,
	LMAC_TYPE1_TX_PAUSE_FRAMES_HIGH,
	LMAC_TYPE1_TX_VLAN_FRAMES_GOOD_LOW,
	LMAC_TYPE1_TX_VLAN_FRAMES_GOOD_HIGH,
	LMAC_TYPE1_TX_STATS_ID_MAX,
};

enum lmac_type1_rx_stats_id {
	LMAC_TYPE1_RX_FRAME_COUNT_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_FRAME_COUNT_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_OCTET_COUNT_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_OCTET_COUNT_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_OCTET_COUNT_GOOD_LOW,
	LMAC_TYPE1_RX_OCTET_COUNT_GOOD_HIGH,
	LMAC_TYPE1_RX_BROADCAST_FRAMES_GOOD_LOW,
	LMAC_TYPE1_RX_BROADCAST_FRAMES_GOOD_HIGH,
	LMAC_TYPE1_RX_MULTICAST_FRAMES_GOOD_LOW,
	LMAC_TYPE1_RX_MULTICAST_FRAMES_GOOD_HIGH,
	LMAC_TYPE1_RX_CRC_ERROR_FRAMES_LOW,
	LMAC_TYPE1_RX_CRC_ERROR_FRAMES_HIGH,
	LMAC_TYPE1_RX_RUNT_ERROR_FRAMES,
	LMAC_TYPE1_RX_JABBER_ERROR_FRAMES,
	LMAC_TYPE1_RX_UNDERSIZE_FRAMES_GOOD,
	LMAC_TYPE1_RX_OVERSIZE_FRAMES_GOOD,
	LMAC_TYPE1_RX_64OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_64OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_65TO127OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_65TO127OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_128TO255OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_128TO255OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_256TO511OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_256TO511OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_512TO1023OCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_512TO1023OCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_1024TOMAXOCTETS_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_1024TOMAXOCTETS_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_UNICAST_FRAMES_GOOD_LOW,
	LMAC_TYPE1_RX_UNICAST_FRAMES_GOOD_HIGH,
	LMAC_TYPE1_RX_LENGTH_ERROR_FRAMES_LOW,
	LMAC_TYPE1_RX_LENGTH_ERROR_FRAMES_HIGH,
	LMAC_TYPE1_RX_OUTOFRANGE_FRAMES_LOW,
	LMAC_TYPE1_RX_OUTOFRANGE_FRAMES_HIGH,
	LMAC_TYPE1_RX_PAUSE_FRAMES_LOW,
	LMAC_TYPE1_RX_PAUSE_FRAMES_HIGH,
	LMAC_TYPE1_RX_VLAN_FRAMES_GOOD_BAD_LOW,
	LMAC_TYPE1_RX_VLAN_FRAMES_GOOD_BAD_HIGH,
	LMAC_TYPE1_RX_WATCHDOG_ERROR_FRAMES,
	LMAC_TYPE1_RX_STATS_ID_MAX,
};

struct __rte_packed_begin nse_aqc_lmac_stats_type1 {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 tx_stats[LMAC_TYPE1_TX_STATS_ID_MAX];
	__le32 rx_stats[LMAC_TYPE1_RX_STATS_ID_MAX];
	__le32 fc_lxofftxc;
	__le32 fc_lxontxc;
	__le32 fc_pxon2xoffc[8];
	__le32 fc_pxofftxc[8];
	__le32 fc_pxontxc[8];
	__le32 fc_lxoffrxc;
	__le32 fc_lxonrxc;
	__le32 fc_pxoffrxc[8];
	__le32 fc_pxonrxc[8];
} __rte_packed_end;

enum lmac_type2_rx_stats_id {
	LMAC_TYPE2_CNTR_RX_FRAGMENTS_LO,
	LMAC_TYPE2_CNTR_RX_FRAGMENTS_HI,
	LMAC_TYPE2_CNTR_RX_JABBERS_LO,
	LMAC_TYPE2_CNTR_RX_JABBERS_HI,
	LMAC_TYPE2_CNTR_RX_DUMMY_0_LO,
	LMAC_TYPE2_CNTR_RX_DUMMY_0_HI,
	LMAC_TYPE2_CNTR_RX_FCS_ERR_OKPKT_LO,
	LMAC_TYPE2_CNTR_RX_FCS_ERR_OKPKT_HI,
	LMAC_TYPE2_CNTR_RX_MCAST_DATA_ERR_LO,
	LMAC_TYPE2_CNTR_RX_MCAST_DATA_ERR_HI,
	LMAC_TYPE2_CNTR_RX_BCAST_DATA_ERR_LO,
	LMAC_TYPE2_CNTR_RX_BCAST_DATA_ERR_HI,
	LMAC_TYPE2_CNTR_RX_UCAST_DATA_ERR_LO,
	LMAC_TYPE2_CNTR_RX_UCAST_DATA_ERR_HI,
	LMAC_TYPE2_CNTR_RX_MCAST_CTRL_ERR_LO,
	LMAC_TYPE2_CNTR_RX_MCAST_CTRL_ERR_HI,
	LMAC_TYPE2_CNTR_RX_BCAST_CTRL_ERR_LO,
	LMAC_TYPE2_CNTR_RX_BCAST_CTRL_ERR_HI,
	LMAC_TYPE2_CNTR_RX_UCAST_CTRL_ERR_LO,
	LMAC_TYPE2_CNTR_RX_UCAST_CTRL_ERR_HI,
	LMAC_TYPE2_CNTR_RX_PAUSE_ERR_LO,
	LMAC_TYPE2_CNTR_RX_PAUSE_ERR_HI,
	LMAC_TYPE2_CNTR_RX_64B_LO,
	LMAC_TYPE2_CNTR_RX_64B_HI,
	LMAC_TYPE2_CNTR_RX_65TO127B_LO,
	LMAC_TYPE2_CNTR_RX_65TO127B_HI,
	LMAC_TYPE2_CNTR_RX_128TO255B_LO,
	LMAC_TYPE2_CNTR_RX_128TO255B_HI,
	LMAC_TYPE2_CNTR_RX_256TO511B_LO,
	LMAC_TYPE2_CNTR_RX_256TO511B_HI,
	LMAC_TYPE2_CNTR_RX_512TO1023B_LO,
	LMAC_TYPE2_CNTR_RX_512TO1023B_HI,
	LMAC_TYPE2_CNTR_RX_1024TO1518B_LO,
	LMAC_TYPE2_CNTR_RX_1024TO1518B_HI,
	LMAC_TYPE2_CNTR_RX_1519TOMAXB_LO,
	LMAC_TYPE2_CNTR_RX_1519TOMAXB_HI,
	LMAC_TYPE2_CNTR_RX_OVERSIZE_LO,
	LMAC_TYPE2_CNTR_RX_OVERSIZE_HI,
	LMAC_TYPE2_CNTR_RX_MCAST_DATA_OK_LO,
	LMAC_TYPE2_CNTR_RX_MCAST_DATA_OK_HI,
	LMAC_TYPE2_CNTR_RX_BCAST_DATA_OK_LO,
	LMAC_TYPE2_CNTR_RX_BCAST_DATA_OK_HI,
	LMAC_TYPE2_CNTR_RX_UCAST_DATA_OK_LO,
	LMAC_TYPE2_CNTR_RX_UCAST_DATA_OK_HI,
	LMAC_TYPE2_CNTR_RX_MCAST_CTRL_LO,
	LMAC_TYPE2_CNTR_RX_MCAST_CTRL_HI,
	LMAC_TYPE2_CNTR_RX_BCAST_CTRL_LO,
	LMAC_TYPE2_CNTR_RX_BCAST_CTRL_HI,
	LMAC_TYPE2_CNTR_RX_UCAST_CTRL_LO,
	LMAC_TYPE2_CNTR_RX_UCAST_CTRL_HI,
	LMAC_TYPE2_CNTR_RX_PAUSE_LO,
	LMAC_TYPE2_CNTR_RX_PAUSE_HI,
	LMAC_TYPE2_CNTR_RX_RUNT_LO,
	LMAC_TYPE2_CNTR_RX_RUNT_HI,
	LMAC_TYPE2_CNTR_RX_ST_LO,
	LMAC_TYPE2_CNTR_RX_ST_HI,
	LMAC_TYPE2_CNTR_RX_LENERR_LO,
	LMAC_TYPE2_CNTR_RX_LENERR_HI,
	LMAC_TYPE2_CNTR_RX_PFC_ERR_LO,
	LMAC_TYPE2_CNTR_RX_PFC_ERR_HI,
	LMAC_TYPE2_CNTR_RX_PFC_LO,
	LMAC_TYPE2_CNTR_RX_PFC_HI,
	LMAC_TYPE2_CNTR_RX_PAYLOADOCTETSOK_LO,
	LMAC_TYPE2_CNTR_RX_PAYLOADOCTETSOK_HI,
	LMAC_TYPE2_CNTR_RX_OCTETSOK_LO,
	LMAC_TYPE2_CNTR_RX_OCTETSOK_HI,
	LMAC_TYPE2_CNTR_RX_MALFORMED_LO,
	LMAC_TYPE2_CNTR_RX_MALFORMED_HI,
	LMAC_TYPE2_CNTR_RX_DROPPED_LO,
	LMAC_TYPE2_CNTR_RX_DROPPED_HI,
	LMAC_TYPE2_CNTR_RX_BADLT_LO,
	LMAC_TYPE2_CNTR_RX_BADLT_HI,
	LMAC_TYPE2_CNTR_RX_TOTAL_PTP_TS,
	LMAC_TYPE2_RX_STATS_ID_MAX,
};

enum lmac_type2_tx_stats_id {
	LMAC_TYPE2_CNTR_TX_FRAGMENTS_LO,
	LMAC_TYPE2_CNTR_TX_FRAGMENTS_HI,
	LMAC_TYPE2_CNTR_TX_JABBERS_LO,
	LMAC_TYPE2_CNTR_TX_JABBERS_HI,
	LMAC_TYPE2_CNTR_TX_DUMMY_0_LO,
	LMAC_TYPE2_CNTR_TX_DUMMY_0_HI,
	LMAC_TYPE2_CNTR_TX_FCS_ERR_OKPKT_LO,
	LMAC_TYPE2_CNTR_TX_FCS_ERR_OKPKT_HI,
	LMAC_TYPE2_CNTR_TX_MCAST_DATA_ERR_LO,
	LMAC_TYPE2_CNTR_TX_MCAST_DATA_ERR_HI,
	LMAC_TYPE2_CNTR_TX_BCAST_DATA_ERR_LO,
	LMAC_TYPE2_CNTR_TX_BCAST_DATA_ERR_HI,
	LMAC_TYPE2_CNTR_TX_UCAST_DATA_ERR_LO,
	LMAC_TYPE2_CNTR_TX_UCAST_DATA_ERR_HI,
	LMAC_TYPE2_CNTR_TX_MCAST_CTRL_ERR_LO,
	LMAC_TYPE2_CNTR_TX_MCAST_CTRL_ERR_HI,
	LMAC_TYPE2_CNTR_TX_BCAST_CTRL_ERR_LO,
	LMAC_TYPE2_CNTR_TX_BCAST_CTRL_ERR_HI,
	LMAC_TYPE2_CNTR_TX_UCAST_CTRL_ERR_LO,
	LMAC_TYPE2_CNTR_TX_UCAST_CTRL_ERR_HI,
	LMAC_TYPE2_CNTR_TX_PAUSE_ERR_LO,
	LMAC_TYPE2_CNTR_TX_PAUSE_ERR_HI,
	LMAC_TYPE2_CNTR_TX_64B_LO,
	LMAC_TYPE2_CNTR_TX_64B_HI,
	LMAC_TYPE2_CNTR_TX_65TO127B_LO,
	LMAC_TYPE2_CNTR_TX_65TO127B_HI,
	LMAC_TYPE2_CNTR_TX_128TO255B_LO,
	LMAC_TYPE2_CNTR_TX_128TO255B_HI,
	LMAC_TYPE2_CNTR_TX_256TO511B_LO,
	LMAC_TYPE2_CNTR_TX_256TO511B_HI,
	LMAC_TYPE2_CNTR_TX_512TO1023B_LO,
	LMAC_TYPE2_CNTR_TX_512TO1023B_HI,
	LMAC_TYPE2_CNTR_TX_1024TO1518B_LO,
	LMAC_TYPE2_CNTR_TX_1024TO1518B_HI,
	LMAC_TYPE2_CNTR_TX_1519TOMAXB_LO,
	LMAC_TYPE2_CNTR_TX_1519TOMAXB_HI,
	LMAC_TYPE2_CNTR_TX_OVERSIZE_LO,
	LMAC_TYPE2_CNTR_TX_OVERSIZE_HI,
	LMAC_TYPE2_CNTR_TX_MCAST_DATA_OK_LO,
	LMAC_TYPE2_CNTR_TX_MCAST_DATA_OK_HI,
	LMAC_TYPE2_CNTR_TX_BCAST_DATA_OK_LO,
	LMAC_TYPE2_CNTR_TX_BCAST_DATA_OK_HI,
	LMAC_TYPE2_CNTR_TX_UCAST_DATA_OK_LO,
	LMAC_TYPE2_CNTR_TX_UCAST_DATA_OK_HI,
	LMAC_TYPE2_CNTR_TX_MCAST_CTRL_LO,
	LMAC_TYPE2_CNTR_TX_MCAST_CTRL_HI,
	LMAC_TYPE2_CNTR_TX_BCAST_CTRL_LO,
	LMAC_TYPE2_CNTR_TX_BCAST_CTRL_HI,
	LMAC_TYPE2_CNTR_TX_UCAST_CTRL_LO,
	LMAC_TYPE2_CNTR_TX_UCAST_CTRL_HI,
	LMAC_TYPE2_CNTR_TX_PAUSE_LO,
	LMAC_TYPE2_CNTR_TX_PAUSE_HI,
	LMAC_TYPE2_CNTR_TX_RUNT_LO,
	LMAC_TYPE2_CNTR_TX_RUNT_HI,
	LMAC_TYPE2_CNTR_TX_ST_LO,
	LMAC_TYPE2_CNTR_TX_ST_HI,
	LMAC_TYPE2_CNTR_TX_LENERR_LO,
	LMAC_TYPE2_CNTR_TX_LENERR_HI,
	LMAC_TYPE2_CNTR_TX_PFC_ERR_LO,
	LMAC_TYPE2_CNTR_TX_PFC_ERR_HI,
	LMAC_TYPE2_CNTR_TX_PFC_LO,
	LMAC_TYPE2_CNTR_TX_PFC_HI,
	LMAC_TYPE2_CNTR_TX_PAYLOADOCTETSOK_LO,
	LMAC_TYPE2_CNTR_TX_PAYLOADOCTETSOK_HI,
	LMAC_TYPE2_CNTR_TX_OCTETSOK_LO,
	LMAC_TYPE2_CNTR_TX_OCTETSOK_HI,
	LMAC_TYPE2_CNTR_TX_MALFORMED_LO,
	LMAC_TYPE2_CNTR_TX_MALFORMED_HI,
	LMAC_TYPE2_CNTR_TX_DROPPED_LO,
	LMAC_TYPE2_CNTR_TX_DROPPED_HI,
	LMAC_TYPE2_CNTR_TX_BADLT_LO,
	LMAC_TYPE2_CNTR_TX_BADLT_HI,
	LMAC_TYPE2_CNTR_TX_TOTAL_PTP_PKTS,
	LMAC_TYPE2_CNTR_TX_TOTAL_1STEP_PTP_PKTS,
	LMAC_TYPE2_CNTR_TX_TOTAL_2STEP_PTP_PKTS,
	LMAC_TYPE2_CNTR_TX_TOTAL_V1_PTP_PKTS,
	LMAC_TYPE2_CNTR_TX_TOTAL_V2_PTP_PKTS,
	LMAC_TYPE2_TX_STATS_ID_MAX,
};

struct __rte_packed_begin nse_aqc_lmac_stats_type2 {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 tx_stats[LMAC_TYPE2_TX_STATS_ID_MAX];
	__le32 rx_stats[LMAC_TYPE2_RX_STATS_ID_MAX];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_LMAC_READ_STATS */
struct __rte_packed_begin nse_aqc_lmac_stats {
	union {
		nse_aqc_generic_common_hdr_t hdr;
		struct nse_aqc_lmac_stats_type1 stats_type1;
		struct nse_aqc_lmac_stats_type2 stats_type2;
	};
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_lmac_phy_event_ephy_sfp {
	__le32 mod_abs;
	__le32 tx_fault;
	__le32 rx_los;
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_lmac_phy_event_ephy_qsfp {
	__le32 modprsl;
	__le32 mng_if_type;	/* enum xsfp_mng_if_type */
	union {
		struct __rte_packed_begin {
			u8 status_indicators;
			u8 interrupt_flags[19];
		} __rte_packed_end sff8636;
		struct __rte_packed_begin {
			__le32 dummy;
		} __rte_packed_end cmis;
	};
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_lmac_phy_event_ephy {
	__le32 ephy_type;
	union {
		struct nse_aqc_lmac_phy_event_ephy_sfp sfp;
		struct nse_aqc_lmac_phy_event_ephy_qsfp qsfp;
	};
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_lmac_phy_event_eth {
	__le32 evt_id;
	union {
		struct __rte_packed_begin {
			__le32 link_status;
			__le32 link_speed;	/* NSE_ETH_LINK_SPEED_XXX */
		} __rte_packed_end lsc;
	};
} __rte_packed_end;

#define NSE_AQC_LMAC_PHY_EVT_ETH_LSC	0x0 /* link status change */

/* struct for cmd: NSE_AQ_OPC_LMAC_PHY_EVENT */
struct __rte_packed_begin nse_aqc_lmac_phy_event {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 evt_src;
	__le32 flags;
	union {
		struct nse_aqc_lmac_phy_event_ephy evt_ephy;
		struct nse_aqc_lmac_phy_event_eth evt_eth;
	};
} __rte_packed_end;

#define NSE_AQC_LMAC_PHY_EVT_SRC_EPHY		0x4
#define NSE_AQC_LMAC_PHY_EVT_SRC_ETH		0x5 /* overall */

struct __rte_packed_begin nse_aqc_ephy_cmd_sfp {
	__le32 cmd;
	__le32 mng_if_type;	/* enum xsfp_mng_if_type */
	union {
		/* cmd: TX_DISABLE  */
		__le32 tx_disable;	/* 1 or 0 */
		/* cmd: RATE_SELECT */
		struct __rte_packed_begin {
			__le32 rs0;
			__le32 rs1;
		} __rte_packed_end rs;
		/* cmd: READ_BYTES, WRITE_BYTES */
		struct __rte_packed_begin {
			u8 address;	/* 0xA0 or 0xA2 */
			u8 bank;	/* CMIS only */
			u8 page;
			u8 bytes_offset;
			u8 bytes_len;
			u8 pad_0[3];
			u8 bytes[256];
		} __rte_packed_end rw_bytes;
		/* cmd: GET_PIN_STATUS */
		struct __rte_packed_begin {
			__le32 mod_abs;
			__le32 tx_fault;
			__le32 rx_los;
		} __rte_packed_end pin_status;
		/* cmd: ADDR_CHANGE */
		struct __rte_packed_begin {
			u8 address;	/* 0xA0 or 0xA2 */
		} __rte_packed_end addr_change;
		/* cmd: QUERY_BYTES_READY_IN_CBUF */
		struct __rte_packed_begin {
			__le32 ready;
		} __rte_packed_end query_bytes_ready_in_cbuf;
	};
} __rte_packed_end;

#define EPHY_CMD_SFP_READ_BYTES			0x2
#define EPHY_CMD_SFP_WRITE_BYTES		0x3
#define EPHY_CMD_SFP_GET_PIN_STATUS		0x4
/* similar to READ_BYTES, but read cached bytes in buffer */
#define EPHY_CMD_SFP_READ_BYTES_IN_CBUF	0x5
#define EPHY_CMD_SFP_QUERY_BYTES_READY_IN_CBUF	0x7

#define EPHY_CMD_QSFP_READ_BYTES	0x2
#define EPHY_CMD_QSFP_WRITE_BYTES	0x3
#define EPHY_CMD_QSFP_GET_PIN_STATUS	0x4
/* similar to READ_BYTES, but read cached bytes in buffer */
#define EPHY_CMD_QSFP_READ_BYTES_IN_CBUF		0x5
/* reserved - 0x6 */
#define EPHY_CMD_QSFP_QUERY_BYTES_READY_IN_CBUF	0x7

struct __rte_packed_begin nse_aqc_ephy_cmd_qsfp {
	__le32 cmd;
	__le32 mng_if_type;	/* enum xsfp_mng_if_type */
	union {
		/* cmd: SET_LPMODE  */
		__le32 lpmode;	/* 1 or 0 */
		/* cmd: READ_BYTES, WRITE_BYTES */
		struct __rte_packed_begin {
			u8 address;	/* 0xA0 or 0xA2 */
			u8 bank;	/* CMIS only */
			u8 page;
			u8 bytes_offset;
			u8 bytes_len;
			u8 pad_0[3];
			u8 bytes[256];
		} __rte_packed_end rw_bytes;
		/* cmd: GET_PIN_STATUS */
		struct __rte_packed_begin {
			__le32 modprsl;
			__le32 intl;
		} __rte_packed_end pin_status;
		/* cmd: QUERY_BYTES_READY_IN_CBUF */
		struct __rte_packed_begin {
			__le32 ready;
		} __rte_packed_end query_bytes_ready_in_cbuf;
	};
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_EPHY_CMD */
struct __rte_packed_begin nse_aqc_ephy_cmd {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 ephy_type;
	__le32 result;
	union {
		struct nse_aqc_ephy_cmd_sfp sfp;
		struct nse_aqc_ephy_cmd_qsfp qsfp;
	};
} __rte_packed_end;

struct __rte_packed_begin amber_txeq_info {
	__le32 flags;
	__le32 main;
	__le32 pre;
	__le32 post;
} __rte_packed_end;

struct __rte_packed_begin amber_rxeq_info {
	__le32 flags;
	__le32 dfe_bypass;
	__le32 att_lvl;
	__le32 ctle_boost;
	__le32 ctle_pole;
	__le32 buf_gain;
	__le32 vga_gain;
	__le32 dfe_tap1;
	__le32 dfe_tap2;
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_eth_set_link_amber {
	__le32 flags;
	__le32 speed;		/* a single NSE_ETH_LINK_SPEED_XXX */
	__le64 link_type;	/* a single NSE_ETH_LINK_TYPE_XXX */
	__le32 fec;		/* enum nse_eth_fec */
	struct amber_txeq_info txeq;
	struct amber_rxeq_info rxeq;
} __rte_packed_end;

#define AMBER_ETH_SET_LINK_FLAG_POST_TURN_ON_LMAC	BIT(1)
#define AMBER_ETH_SET_LINK_FLAG_POST_TUNE_LMAC_SS	BIT(2)

struct __rte_packed_begin nse_aqc_eth_set_link_ms {
	__le32 speed;
	__le64 link_type;
	__le32 fec;		/* enum nse_eth_fec */
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_ETH_SET_LINK */
struct __rte_packed_begin nse_aqc_eth_set_link {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 result;
	union {
		struct nse_aqc_eth_set_link_amber amber;
		struct nse_aqc_eth_set_link_ms ms;
	};
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_ETH_GET_LINK_STATUS */
struct __rte_packed_begin nse_aqc_eth_get_link_status {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 link_status;
	__le32 link_speed; /* a NSE_ETH_LINK_SPEED_XXX */
	/* if link UP, return current local FEC setting: FEC_NONE, FEC_BASR, FEC_RS */
	__le32 fec;
} __rte_packed_end;

struct __rte_packed_begin nse_aqc_eth_start_an_amber {
	__le32 flags;	/* borrow set_link_amber -> flags */
	__le32 speeds_set;
	__le64 link_types_set;
	__le32 fec_adv;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_ETH_START_AN */
struct __rte_packed_begin nse_aqc_eth_start_an {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 result;
	union {
		struct nse_aqc_eth_start_an_amber amber;
		u8 rsv[256];
	};
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_ETH_STOP_AN_OR_SET_LINK */
struct __rte_packed_begin nse_aqc_eth_stop_an_or_set_link {
	nse_aqc_generic_common_hdr_t hdr;
	__le32 flags;
	__le32 result;
	union {
		u8 rsv[256];
	};
} __rte_packed_end;

#define FLAG_STOP_AN			0x1
#define FLAG_STOP_SET_LINK		0x2

/* struct for cmd: NSE_AQ_OPC_FPGA_PHY_LSE */
struct __rte_packed_begin nse_aqc_fpga_phy_lse {
	u8 lan_id;
	u8 pad[3];
	__le32 link_status;	/* 0 for DOWN, 1 for UP */
	__le32 link_speed;
} __rte_packed_end;

typedef struct nse_aqc_fpga_phy_lse nse_aqc_test_phy_lse_t;

/* struct for cmd: NSE_AQ_OPC_WRITE_LAN_RXQ_CTX */
/* struct for cmd: NSE_AQ_OPC_WRITE_LAN_TXQ_CTX */
struct __rte_packed_begin nse_aqc_lan_rxq_txq_ctx {
	nse_aqc_generic_common_hdr_t hdr;
	__le16 q_abs_id;
	__le16 flags;
	__le32 ctx_data[32];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_DISABLE_LAN_RXQ
 * struct for cmd: NSE_AQ_OPC_DISABLE_LAN_TXQ
 * struct for cmd: NSE_AQ_OPC_ENABLE_LAN_RXQ
 * struct for cmd: NSE_AQ_OPC_ENABLE_LAN_TXQ
 */
struct __rte_packed_begin nse_aqc_lan_ena_dis_rxq_txq {
	nse_aqc_generic_common_hdr_t hdr;
	__le16 q_abs_id;
	__le16 irqll_msix;
	u8 irqll_conf_result; /* writeback irqll ADD/DEL 'err' here */
	u8 pad[3];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_SET_TSO_HSB */
struct __rte_packed_begin nse_aqc_set_tso_hsb {
	nse_aqc_generic_common_hdr_t hdr;
	u8 reg_id;
	u8 pad[3];
	__le32 hsb_lsb;
	__le32 hsb_msb;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_RC_DMA_CHAN_TOTAL_STATS */
struct __rte_packed_begin nse_aqc_rc_dma_chan_total_stats {
	nse_aqc_generic_common_hdr_t hdr;
	u8 read_or_clear;
	u8 pad[3];
	__le32 rdm_total_gpkt_cnt_lo;
	__le32 rdm_total_gpkt_cnt_hi;
	__le32 rdm_total_goct_cnt_lo;
	__le32 rdm_total_goct_cnt_hi;
	__le32 rdm_total_dpkt_cnt_lo;
	__le32 rdm_total_dpkt_cnt_high;
	__le32 rdm_total_b2os_cnt_lo;
	__le32 rdm_total_b2os_cnt_hi;
	__le32 rdm_total_vlen_256_cnt;
	__le32 rdm_total_vlen_1024_cnt;
	__le32 rdm_total_vlen_1534_cnt;
	__le32 rdm_total_vlen_over1534_cnt;
	__le32 rdm_total_rel_cnt_lo;
	__le32 rdm_total_rel_cnt_hi;
	__le32 rdm_total_fetch_cnt_lo;
	__le32 rdm_total_fetch_cnt_hi;
	__le32 tdm_total_gptc_lo;
	__le32 tdm_total_gptc_hi;
	__le32 tdm_total_gotc_lo;
	__le32 tdm_total_gotc_hi;
	__le32 tdm_total_dptc_lo;
	__le32 tdm_total_dptc_hi;
	__le32 fdir_match_cnt;
	__le32 fdir_miss_cnt;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_RC_DMA_CHAN_PER_VSI_STATS */
struct __rte_packed_begin nse_aqc_rc_dma_chan_per_vsi_stats {
	nse_aqc_generic_common_hdr_t hdr;
	u8 read_or_clear;
	u8 pad[3];
	__le32 rdm_vsi_drop_err;
	__le32 rdm_vsi_dpkt_lo;
	__le32 rdm_vsi_dpkt_hi;
	__le32 rdm_vsi_goct_lo;
	__le32 rdm_vsi_goct_hi;
	__le32 rdm_vsi_gpkt_lo;
	__le32 rdm_vsi_gpkt_hi;
	__le32 rdm_vsi_mpkt_lo;
	__le32 rdm_vsi_mpkt_hi;
	__le32 rdm_vsi_bpkt_lo;
	__le32 rdm_vsi_bpkt_hi;
	__le32 tdm_vsi_gptc_lo;
	__le32 tdm_vsi_gptc_hi;
	__le32 tdm_vsi_dptc_lo;
	__le32 tdm_vsi_dptc_hi;
	__le32 tdm_vsi_gotc_lo;
	__le32 tdm_vsi_gotc_hi;
	__le32 tdm_vsi_mptc_lo;
	__le32 tdm_vsi_mptc_hi;
	__le32 tdm_vsi_bptc_lo;
	__le32 tdm_vsi_bptc_hi;
} __rte_packed_end;

#define RDM_VSI_DROP_ERR_NO_DESC_CNT(v)	NSE_G((v), 0xFFFF, 16)
#define RDM_VSI_DROP_ERR_CNT(v)		NSE_G((v), 0xFFFF, 0)

/* struct for cmd: NSE_AQ_OPC_READ_LAN_CQ_CTX */
/* struct for cmd: NSE_AQ_OPC_WRITE_LAN_CQ_CTX */
struct __rte_packed_begin nse_aqc_read_write_lan_cq_ctx {
	nse_aqc_generic_common_hdr_t hdr;
	__le16 cq_abs_id;
	__le16 cq_type;
	__le32 flags;
	__le32 ctx_data[32];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_DISABLE_LAN_CQ */
/* struct for cmd: NSE_AQ_OPC_ENABLE_LAN_CQ */
struct __rte_packed_begin nse_aqc_disable_enable_lan_cq {
	nse_aqc_generic_common_hdr_t hdr;
	__le16 cq_abs_id;
	__le16 irqll_msix;
	u8 irqll_conf_result;
	u8 pad[3];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_CONF_TDM_LEGACY_WB_MODE */
struct __rte_packed_begin nse_aqc_conf_tdm_legacy_wb_mode {
	nse_aqc_generic_common_hdr_t hdr;
	u32 rw; /* 1 for read, 0 for write */
	u32 val;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_RSS_GET_CTL */
/* struct for cmd: NSE_AQ_OPC_RSS_SET_CTL */
struct __rte_packed_begin nse_aqc_rss_get_set_ctl {
	nse_aqc_generic_common_hdr_t hdr;

	__le32 ctl;
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_RSS_GET_KEY */
/* struct for cmd: NSE_AQ_OPC_RSS_SET_KEY */
struct __rte_packed_begin nse_aqc_rss_get_set_key {
	nse_aqc_generic_common_hdr_t hdr;

	__le32 key[10];
} __rte_packed_end;

/* struct for cmd: NSE_AQ_OPC_RSS_GET_LUT */
/* struct for cmd: NSE_AQ_OPC_RSS_SET_LUT */
struct __rte_packed_begin nse_aqc_rss_get_set_lut {
	nse_aqc_generic_common_hdr_t hdr;

	__le16 lut_start;
	__le16 lut_size;
	__le16 lut_data[0]; /* actual size is determined by lut_size */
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
	NSE_AQ_OPC_SET_PORT_PARAMS		= 0x1,
	NSE_AQ_OPC_CFG_VSI			= 0x2,
	NSE_AQ_OPC_FREE_VSI			= 0x4,
	NSE_AQ_OPC_CLEAR_PF_CFG			= 0x5,

	/* switch rules population commands */
	NSE_AQ_OPC_ALLOC_RESOURCE		= 0x6,
	NSE_AQ_OPC_FREE_RESOURCE		= 0x7,
	NSE_AQ_OPC_ADD_LUT_NODE			= 0xa,
	NSE_AQ_OPC_UPDATE_LUT_NODE		= 0xb,
	NSE_AQ_OPC_REMOVE_LUT_NODE		= 0xc,
	NSE_AQ_OPC_GET_LUT_NODE			= 0xd,
	NSE_AQ_OPC_ADD_VSI_LIST			= 0xe,
	NSE_AQ_OPC_UPDATE_VSI_LIST		= 0xf,
	NSE_AQ_OPC_GET_COUNTER			= 0x24,
	NSE_AQ_OPC_SWITCH_RPP_SET_BYPASS	= 0x30,
	NSE_AQ_OPC_SET_FEATURE			= 0x31,
	NSE_AQ_OPC_GET_FEATURE			= 0x32,
	NSE_AQ_OPC_SET_LEGACY_FILTER		= 0x3b,
	NSE_AQ_OPC_GET_LEGACY_FILTER		= 0x3c,
	NSE_AQ_OPC_CATEGORY_SWITCH_MAX,
};

enum nse_adminq_opc_category_qos_subcodes {
	NSE_AQ_OPC_QOS_DB_GET_STAT_CNT			= 0x3,
	NSE_AQ_OPC_QOS_SCH_RW_CTL			= 0x10,
	NSE_AQ_OPC_QOS_SCH_PER_PF_INIT			= 0x11,
	NSE_AQ_OPC_QOS_SCH_ADD_NODE_ONE			= 0x12,
	NSE_AQ_OPC_QOS_SCH_DEL_NODE_ONE			= 0x13,
	NSE_AQ_OPC_QOS_SCH_SUSPEND_RESUME_NODE_ONE	= 0x14,
	NSE_AQ_OPC_QOS_SCH_SET_UNSET_QID2LNID		= 0x16,
	NSE_AQ_OPC_QOS_SCH_GET_SET_NODE_PARAM_ONE	= 0x18,
	NSE_AQ_OPC_QOS_SCH_CONF_CIR			= 0x1B,
	NSE_AQ_OPC_QOS_SCH_CONF_PIR			= 0x1C,
	NSE_AQ_OPC_CATEGORY_QOS_MAX,
};

enum nse_adminq_opc_category_lmac_phy_subcodes {
	NSE_AQ_OPC_LMAC_GET_SET_BASIC_CFG		= 0x0,
	NSE_AQ_OPC_LMAC_READ_STATS			= 0x1,
	NSE_AQ_OPC_LMAC_PHY_EVENT			= 0x2,
	NSE_AQ_OPC_EPHY_CMD				= 0x3,
	NSE_AQ_OPC_ETH_SET_LINK				= 0x4,
	NSE_AQ_OPC_ETH_GET_LINK_STATUS			= 0x5,
	NSE_AQ_OPC_ETH_START_AN				= 0x6,
	NSE_AQ_OPC_ETH_STOP_AN_OR_SET_LINK		= 0x7,
	NSE_AQ_OPC_FPGA_PHY_STARTUP			= 0x10,
	NSE_AQ_OPC_FPGA_PHY_GET_LINK_STATUS		= 0x11,
	NSE_AQ_OPC_FPGA_PHY_LSE				= 0x13,
	NSE_AQ_OPC_CATEGORY_LMAC_PHY_MAX,
};

enum nse_adminq_opc_category_lan_subcodes {
	NSE_AQ_OPC_WRITE_LAN_RXQ_CTX			= 0x0,
	NSE_AQ_OPC_WRITE_LAN_TXQ_CTX			= 0x1,
	NSE_AQ_OPC_DISABLE_LAN_RXQ			= 0x2,
	NSE_AQ_OPC_DISABLE_LAN_TXQ			= 0x3,
	NSE_AQ_OPC_ENABLE_LAN_RXQ			= 0x4,
	NSE_AQ_OPC_ENABLE_LAN_TXQ			= 0x5,
	NSE_AQ_OPC_SET_TSO_HSB				= 0xB,
	NSE_AQ_OPC_RC_DMA_CHAN_TOTAL_STATS		= 0xC,
	NSE_AQ_OPC_RC_DMA_CHAN_PER_VSI_STATS		= 0xD,
	NSE_AQ_OPC_READ_LAN_CQ_CTX			= 0xE,
	NSE_AQ_OPC_WRITE_LAN_CQ_CTX			= 0xF,
	NSE_AQ_OPC_DISABLE_LAN_CQ			= 0x10,
	NSE_AQ_OPC_ENABLE_LAN_CQ			= 0x11,
	NSE_AQ_OPC_CONF_TDM_LEGACY_WB_MODE		= 0x16,
	NSE_AQ_OPC_CATEGORY_LAN_MAX,
};

enum nse_adminq_opc_category_rcf_subcodes {
	NSE_AQ_OPC_RSS_GET_CTL			= 0x0,
	NSE_AQ_OPC_RSS_SET_CTL			= 0x1,
	NSE_AQ_OPC_RSS_GET_KEY			= 0x2,
	NSE_AQ_OPC_RSS_SET_KEY			= 0x3,
	NSE_AQ_OPC_RSS_GET_LUT			= 0x4,
	NSE_AQ_OPC_RSS_SET_LUT			= 0x5,
	NSE_AQ_OPC_CATEGORY_RCF_MAX,
};

#define NSE_SQ_CMD_RETRY_INTERVAL_US_MAX	100000	/* 100 ms */
#define NSE_SQ_CMD_RETRY_INTERVAL_US_DFLT	10000	/* 10 ms */
#define NSE_SQ_CMD_RETRY_INTERVAL_US_MIN	1000	/* 1ms */
#define NSE_SQ_CMD_RETRY_TIMES_MAX		12
#define NSE_SQ_CMD_RETRY_TIMES_DFLT		5
#define NSE_SQ_CMD_RETRY_TIMES_MIN		3

#endif /* _NSE_ADMINQ_H */
