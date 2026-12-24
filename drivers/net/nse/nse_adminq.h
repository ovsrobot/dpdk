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
	NSE_AQ_OPC_CATEGORY_BASIC_MAX,
};

enum nse_adminq_opc_category_switch_subcodes {
	NSE_AQ_OPC_CLEAR_PF_CFG			= 0x5,
	NSE_AQ_OPC_GET_COUNTER			= 0x24,
	NSE_AQ_OPC_CATEGORY_SWITCH_MAX,
};

#endif /* _NSE_ADMINQ_H */
