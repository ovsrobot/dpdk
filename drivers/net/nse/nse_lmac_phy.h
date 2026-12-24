/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_LMAC_PHY_H_
#define _NSE_LMAC_PHY_H_

enum nse_nic_type {
	NSE_NIC_TYPE_UNKNOWN = 0,
	NSE_NIC_TYPE_1000BASE_T, /* only for fpga test */
	NSE_NIC_TYPE_SFP,
	NSE_NIC_TYPE_QSFP,
	NSE_NIC_TYPE_BACKPLANE,
	NSE_NIC_TYPE_MAX,
};

static inline bool nse_is_nic_use_ephy(enum nse_nic_type nic_type)
{
	return (nic_type == NSE_NIC_TYPE_1000BASE_T ||
		nic_type == NSE_NIC_TYPE_SFP ||
		nic_type == NSE_NIC_TYPE_QSFP);
}

enum nse_ephy_type {
	NSE_EPHY_TYPE_NONE, /* backplane is none */
	NSE_EPHY_TYPE_SFP,
	NSE_EPHY_TYPE_QSFP,
	NSE_EPHY_TYPE_MII,
	NSE_EPHY_TYPE_GEN_1G, /* used by Amber FPGA or any future FPGA */
};

/* <<SFF-8024>> /4.2 Transceiver References /Table 4-1 Identifier Values */
#define SFF_DEV_ID_SFP_SFF8472		0x3
#define SFF_DEV_ID_QSFP				0xC
#define SFF_DEV_ID_QSFP_PLUS		0xD
#define SFF_DEV_ID_QSFP28			0x11
#define SFF_DEV_ID_QSFP_PLUS_CMIS	0x1E
#define SFF_DEV_ID_SFP_PLUS_CMIS	0x20
#define SFF_EXT_COMPLIANCE_100GAOC_TYPE_1						0x1
#define SFF_EXT_COMPLIANCE_25GAOC_TYPE_1						0x1
#define SFF_EXT_COMPLIANCE_100GbaseSR4							0x2
#define SFF_EXT_COMPLIANCE_25GbaseSR							0x2
#define SFF_EXT_COMPLIANCE_100GbaseLR4							0x3
#define SFF_EXT_COMPLIANCE_25GbaseLR							0x3
#define	SFF_EXT_COMPLIANCE_100GbaseER4							0x4
#define	SFF_EXT_COMPLIANCE_25GbaseER							0x4
#define SFF_EXT_COMPLIANCE_100GCWDM4							0x6
#define SFF_EXT_COMPLIANCE_100GACC_TYPE_1						0x8
#define SFF_EXT_COMPLIANCE_25GACC_TYPE_1						0x8
#define SFF_EXT_COMPLIANCE_100GbaseCR4								0xB
#define SFF_EXT_COMPLIANCE_25GbaseCR_RS_FEC							0xB
#define SFF_EXT_COMPLIANCE_25GbaseCR_BASER_FEC					0xC
#define SFF_EXT_COMPLIANCE_25GbaseCR_NO_FEC						0xD
#define SFF_EXT_COMPLIANCE_40GbaseER4							0x10
#define SFF_EXT_COMPLIANCE_100GAOC_TYPE_2						0x18
#define SFF_EXT_COMPLIANCE_25GAOC_TYPE_2						0x18
#define SFF_EXT_COMPLIANCE_100GACC_TYPE_2						0x19
#define SFF_EXT_COMPLIANCE_25GACC_TYPE_2						0x19
#define SFF_EXT_COMPLIANCE_100GWDM_1500NM						0x1B
#define SFF_EXT_COMPLIANCE_40GSWDM4							0x1F
#define SFF_EXT_COMPLIANCE_100GSWDM4							0x20
#define SFF_EXT_COMPLIANCE_400GbaseCR4							0x3F
#define SFF_EXT_COMPLIANCE_200GbaseCR4							0x40
#define SFF_EXT_COMPLIANCE_200GbaseSR4							0x41
#define SFF_EXT_COMPLIANCE_200GbaseDR4							0x42
#define SFF_EXT_COMPLIANCE_200GbaseLR4							0x46
#define SFF_EXT_COMPLIANCE_400GbaseDR4							0x47
#define SFF_EXT_COMPLIANCE_400GbaseFR4							0x48
#define SFF_EXT_COMPLIANCE_400GbaseLR4							0x49
#define ETH_MODULE_SFF_8079		0x1
#define ETH_MODULE_SFF_8079_LEN		256
#define ETH_MODULE_SFF_8472		0x2
#define ETH_MODULE_SFF_8472_LEN		512
#define ETH_MODULE_SFF_8636		0x3
#define ETH_MODULE_SFF_8436		0x4
#define ETH_MODULE_SFF_8436_LEN		256
#define ETH_MODULE_SFF_8636_MAX_LEN     640

static inline bool is_sff_dev_id_is_cmis(u8 dev_id)
{
	return dev_id == SFF_DEV_ID_QSFP_PLUS_CMIS ||
	       dev_id == SFF_DEV_ID_SFP_PLUS_CMIS;
}

struct sfp_pin_status {
	bool valid;
	/* current status pins's value - reported by aq-event or aq-cmd get status */
	u32 mod_abs;
	u32 tx_fault;
	u32 rx_los;
};

enum xsfp_mng_if_type {
	XSFP_MNG_IF_TYPE_UNKNOWN,
	XSFP_MNG_IF_TYPE_SFF8472, /* for SFP */
	XSFP_MNG_IF_TYPE_SFF8636, /* for QSFP */
	XSFP_MNG_IF_TYPE_CMIS,
};

struct sfp_sff8472_info {
	/* the following fields are parsing result of mem_a0,
	 * according to <<SFF-8472>>/4 Memory Organization
	 */
	bool impl_rate_select; /* byte 65 */
	bool impl_tx_disable;
	bool impl_tx_fault;
	bool impl_rx_los;

	bool impl_mem_a2;
	bool need_addr_change; /* <<SFF-8472>> / 8.9 Addressing Modes */

	u32 cable_tech; /* byte 8 */
	u32 cable_len;
	/* byte: 36 - SFF-8024 - Table 4-4 Extended Specification Compliance Codes */
	u8 compliance_ext_code;
	/* byte: 3 - bits: 7 - 4 */
	u8 compliance_10g_eth_codes;
};

struct cmis_int_status {
	bool valid;
	u8 global_status; /* 8.2.2 Global Status Information */
	u8 flags_summary[4]; /* 8.2.3 Flags Summary */
	u8 mod_level_flags[6]; /* 8.2.4 Module-Level Flags */
	u8 mod_fault_info; /* 8.2.10 Module Fault Information */
	u8 lane_specific_flags[20]; /* 8.9.3 Lane-Specific Flags */
	/* we only read Bank 0, Page 11h
	 * it is unlikely we have a CMIS module whose lane cnt > 8
	 */
};

struct xsfp_cmis_info {
	struct cmis_int_status int_status;
	struct cmis_int_status int_status_old;

	/* byte 2 - bit 7:
	 * 0b: Paged memory (Pages 00h-02h, 10h-11h supported),
	 * 1b: Flat memory (Page 00h supported only)
	 */
	/* Flat memory modules support only Lower Memory and Page 00h which is
	 * fixed mapped to Upper Memory.
	 */
	/* Paged memory modules must additionally support Pages 01h, 02h and
	 * Bank 0 of Pages 10h and 11h
	 */
	u8 mem_model;
	/* 8.2.11 Applications Advertising */
	u8 media_type;
	u8 host_if_id; /* App1 */
	u8 media_if_id;
	u8 host_lane_cnt;
	u8 media_lane_cnt;
	u8 media_lane_info; /* 8.3.7 Media Lane Information */
	u8 media_if_tech; /* 8.3.9 Media Interface Technology */
	u8 supported_pages_adv; /* 8.4.4 Supported Pages Advertising */

	/* 8.4.8 Supported Flags Advertisement */
	bool impl_tx_los;
	bool impl_tx_fault;
	bool impl_rx_los;
};

struct nse_ephy_sfp_info {
	struct sfp_pin_status pin_status;
	struct sfp_pin_status pin_status_old;
	/* mem byte 0 --- <<SFF-8024>> / 4.2 Transceiver References and determine mng_if */
	u8 dev_id;

	enum xsfp_mng_if_type mng_if_type; /* SFP SFF8472 or CMIS */
	/* sff8472_info - used if mng_if_type == SFF8472 */
	struct sfp_sff8472_info sff8472_info;
	/* cmis_info - used if mng_if_type == CMIS */
	struct xsfp_cmis_info cmis_info;
};

struct qsfp_pin_status {
	bool valid;
	u32 modprsl;
	u32 intl;
};

struct qsfp_sff8636_int_status {
	bool valid;
	u8 status_indicators;
	u8 interrupt_flags[19];
};

struct qsfp_sff8636_info {
	struct qsfp_sff8636_int_status int_status;
	struct qsfp_sff8636_int_status int_status_old;

	/* the following fields are parsing result of lp_up_0,
	 * according to <<SFF-8636>>/6 Memory Map
	 */
	u8 mem_model; /* Bit 2 = 1b: Flat memory, 0b: Paging */
	/* 6.3.4 Specification Compliance (00h 131-138) */
	u8 compliance_10g_40g_100g_eth_codes;
	/* 6.3.23 Extended Specification Compliance Codes (00h 192) */
	u8 compliance_ext_code;
	/* 6.3.3 Connector Type (00h 130) */
	u8 connector_type;
	/* 6.3.12 Length: Cable Assembly or Optical Fiber (OM4) (00h 146) */
	u8 length_ca_or_of;
	/* 6.3.13 Device Technology (00h 147) */
	u8 dev_tech;
	/* 6.3.24 Options (00h 193-195) */
	bool impl_rate_select;
	/* 6.3.7 Extended Rate Select Compliance (00h 141) */
	u8 rate_select_version;

	bool impl_tx_disable;
	bool impl_tx_fault;
	bool impl_tx_los;
};

struct nse_ephy_qsfp_info {
	/* current status pins's value */
	struct qsfp_pin_status pin_status;
	struct qsfp_pin_status pin_status_old;
	/* mem byte 0 --- <<SFF-8024>> / 4.2 Transceiver References and determine mng_if */
	u8 dev_id;
	enum xsfp_mng_if_type mng_if_type; /* QSFP SFF8636 or CMIS */
	/* sff8636_info - used if mng_if_type == SFF8636 */
	struct qsfp_sff8636_info sff8636_info;
	/* cmis_info - used if mng_if_type == CMIS */
	struct xsfp_cmis_info cmis_info;
};

struct ephy_ftype_status {
	bool valid;
	u32 present;
	u32 signal_ok;
};

struct nse_ephy_ftype_info {
	struct ephy_ftype_status status;
	struct ephy_ftype_status status_old;
};

struct sfp_sff8472_raw_bytes {
	/* <<SFF-8472>> / 4. Memory Organization / 2 wire address 1010000x (A0h) */
	u8 mem_a0[128];
	/* <<SFF-8472>> / 4. Memory Organization / 2 wire address 1010001x (A2h) */
	u8 mem_a2[128];

	bool need_addr_change;
	bool impl_mem_a2;
};

struct qsfp_sff8636_raw_bytes {
	/* <<SFF-8636>> /6.2 Lower Page 00h, /6.3 Upper Page 00h */
	u8 mem_lp_up0[256];
	u8 mem_model;
};

struct xsfp_cmis_raw_bytes {
	/* CMIS memory
	 *
	 * 8.1.2 Map of Supported Pages and Banks
	 *
	 *   Table 8-1 List of CMIS Pages
	 *
	 * 8.2 Lower Memory (Control and Status Essentials)
	 * 8.3 Page 00h (Administrative Information)
	 *
	 * 8.4 Page 01h (Advertising)
	 *
	 * 8.8 Banked Page 10h (Lane Control and Data Path Control)
	 * 8.9 Banked Page 11h (Lane Status and Data Path Status)
	 *
	 * 8 lanes group, 4 of 256
	 */
	u8 mem_lp_up0[256];
	u8 mem_up1[128];
	u8 mem_up10[4][128];
	u8 mem_up11[4][128];
	u8 mem_model;
};

struct xsfp_raw_bytes_info {
	bool valid;	/* at least basic part are valid */
	enum xsfp_mng_if_type mng_if_type;

	union {
		struct sfp_sff8472_raw_bytes sff8472_bytes;
		struct qsfp_sff8636_raw_bytes sff8636_bytes;
		struct xsfp_cmis_raw_bytes cmis_bytes;
	};

	u32 ethtool_modinfo_type;
	u32 ethtool_modinfo_eeprom_len;
};

struct nse_ephy_info {
	bool is_supported_mod;
	u32 ephy_type;	/* NSE_AQC_EPHY_TYPE_XXX */
	u32 mod_supported_link_speeds; /* bitmap of NSE_AQ_LINK_SPEED_XXX, supported by module */
	u64 mod_supported_link_types; /* bitmap of NSE_ETH_LINK_TYPE_XXX, supported by module */
	u32 mod_media_type; /* 1 << (enum nse_media_type) */
	/* like lpinfo->supported_fec --- RS | BASER | OFF -- MUST NOT include AUTO */
	u32 mod_supported_fec;
	bool mod_an_supported;
	union {
		struct nse_ephy_sfp_info sfp_info;
		struct nse_ephy_qsfp_info qsfp_info;
		struct nse_ephy_ftype_info ftype_info;
	};
	struct xsfp_raw_bytes_info raw_bytes_info;
};

enum nse_fc_mode {
	NSE_FC_LFC_NONE = 0,
	NSE_FC_LFC_RX_PAUSE,
	NSE_FC_LFC_TX_PAUSE,
	NSE_FC_LFC_FULL,
	NSE_FC_PFC,
};

/* Flow control (FC) parameters (including LFC or PFC) */
struct nse_fc_info {
	enum nse_fc_mode current_mode;	/* FC mode in effect */
	enum nse_fc_mode req_mode;	/* FC mode requested by caller */
	bool autoneg_lfc;
};

struct nse_an_info {
	bool an_supported;
	bool an_enabled;
	bool an_enabled_changed;
};

struct nse_link_info {
	u32 link_status; /* 1 (NSE_AQ_LINK_UP) for UP, 0 for down */
	u32 link_speed; /* a NSE_AQ_LINK_SPEED_* value */
};

struct nse_lmac_phy_info {
	struct nse_lock mtx; /* a big one */

	u64 supported_link_types;  /* bitmap of nse_eth_link_types */
	u32 supported_link_speeds; /* bitmap of NSE_ETH_LINK_SPEED_XXX */
	u32 supported_media_types; /* (1 << enum nse_media_type_bits) bitmap */
	u32 supported_fec; /* RS | BASER | OFF -- MUST NOT include AUTO */

	u32 static_flags;
	u32 dyn_flags; /* dynamic flags */

	bool prev_notify_link_down; /* avoid repeated notify link down */

	unsigned long poll_link_info_prev;
	unsigned long poll_link_info_period;

	unsigned long start_link_or_an_prev;
	unsigned long start_link_or_an_period;

	/* link down too long time, retry deep */
	unsigned long link_down_retry_whole_subtask_prev;
	unsigned long link_down_retry_whole_subtask_period;

	u32 link_down_reason;
	/* use to pass to aq-cmd: set_link and start_an */
	u32 set_link_or_start_an_extra_flags;

	enum nse_nic_type nic_type;
	struct nse_ephy_info ephy_info;
	struct nse_fc_info fc_info;
	struct nse_an_info an_info;
	struct nse_link_info link_info;
	struct nse_link_info link_info_old;

	u64 req_link_types;
	u32 req_link_speeds;
	u32 req_link_speed_from_user;
	u64 req_link_types_from_user;
	u32 req_fec_from_user;
	u32 req_fec_cur;
};

/********** static_flags **********/
#define LMAC_PHY_STATIC_FLAG_USE_TEST_PHY		BIT(0)
#define LMAC_PHY_STATIC_FLAG_EPHY_FTYPE			BIT(1)
#define LMAC_PHY_STATIC_FLAG_CONSIDER_ALWAYS_LINK_UP	BIT(2)

/********** dyn_flags **********/
/* to prevent egress traffic first and do configuration */
#define LMAC_PHY_DYN_FLAG_NEED_FIRST_FORCE_NOTIFY_LINK_DOWN	BIT(0)
#define LMAC_PHY_DYN_FLAG_NEED_UPDATE_EPHY_STATUS		BIT(1)
/* set fixed link or start AN */
#define LMAC_PHY_DYN_FLAG_NEED_START_LINK_OR_AN			BIT(2)
#define LMAC_PHY_DYN_FLAG_NEED_CHECK_AN_RESULT_OR_TIMEOUT	BIT(3)
#define LMAC_PHY_DYN_FLAG_NEED_UPDATE_LINK_INFO			BIT(4)
#define LMAC_PHY_DYN_FLAG_NOT_RUN_SUBTASK			BIT(31)

#define LMAC_PHY_LINK_DOWN_REASON_UNKNOWN		0x0
#define LMAC_PHY_LINK_DOWN_REASON_EPHY_NOT_READY	0x1
#define LMAC_PHY_LINK_DOWN_REASON_START_LINK_OR_AN_FAIL	0x2
#define LMAC_PHY_LINK_DOWN_REASON_AN_TIMEOUT		0x3
#define LMAC_PHY_LINK_DOWN_REASON_UPDATE_LINK_INFO_FAIL	0x4
#define LMAC_PHY_LINK_DOWN_REASON_NOTIFY_LINK_INFO_FAIL	0x5
#define LMAC_PHY_LINK_DOWN_REASON_NOT_UP_YET		0x6
#define LMAC_PHY_LINK_DOWN_REASON_ALEADY_UP		0xFF

#define LMAC_PHY_POLL_LINK_INFO_PERIOD	(5 * rte_get_timer_hz())

#define LMAC_PHY_START_LINK_OR_AN_PERIOD	(5 * rte_get_timer_hz())
#define LMAC_PHY_START_LINK_OR_AN_PERIOD_RANDOM_DELTA	(1 * rte_get_timer_hz())

/* used when AN enabled */
#define LMAC_PHY_RETRY_WHOLE_SUBTASK_PERIOD		(30 * rte_get_timer_hz())
/* random delta */
#define LMAC_PHY_RETRY_WHOLE_SUBTASK_PERIOD_RANDOM_DELTA	(3 * rte_get_timer_hz())

/********** FEC **********/
#define FEC_NONE	0 /* consider as FEC_OFF most case */
#define FEC_RS		BIT(0)
#define FEC_BASER	BIT(1)
#define FEC_OFF		BIT(2)
#define FEC_AUTO	BIT(16) /* FEC auto switch logic for both set_link and start_an */

/*********** _media_types **********/
enum nse_media_type_bits {
	MEDIA_BASET_BIT = 0,
	MEDIA_FIBER_BIT,
	MEDIA_DAC_BIT,
	MEDIA_BACKPLANE_BIT,
	MEDIA_AUI_BIT,
};

#define MEDIA_UNKNOWN		0
#define MEDIA_BASET		BIT(MEDIA_BASET_BIT)
#define MEDIA_FIBER		BIT(MEDIA_FIBER_BIT)
#define MEDIA_DAC		BIT(MEDIA_DAC_BIT)
#define MEDIA_BACKPLANE		BIT(MEDIA_BACKPLANE_BIT)
#define MEDIA_AUI		BIT(MEDIA_AUI_BIT)

/*********** _link_ **********/
#define NSE_ETH_LINK_UP			BIT(0)	/* Link Status */
#define NSE_ETH_LINK_SPEED_UNKNOWN	0
#define NSE_ETH_LINK_SPEED_10MB		BIT(0)
#define NSE_ETH_LINK_SPEED_100MB	BIT(1)
#define NSE_ETH_LINK_SPEED_1000MB	BIT(2)
#define NSE_ETH_LINK_SPEED_2500MB	BIT(3)
#define NSE_ETH_LINK_SPEED_5GB		BIT(4)
#define NSE_ETH_LINK_SPEED_10GB		BIT(5)
#define NSE_ETH_LINK_SPEED_20GB		BIT(6)
#define NSE_ETH_LINK_SPEED_25GB		BIT(7)
#define NSE_ETH_LINK_SPEED_40GB		BIT(8)
#define NSE_ETH_LINK_SPEED_50GB		BIT(9)
#define NSE_ETH_LINK_SPEED_100GB	BIT(10)
#define NSE_ETH_LINK_SPEED_200GB	BIT(11)
#define NSE_ETH_LINK_SPEED_400GB	BIT(12)
#define NSE_ETH_LINK_SPEED_800GB	BIT(13)

enum nse_eth_link_types {
	NSE_ETH_LINK_TYPE_1GBASET_BIT = 0,	/* for pldm and fpga test */
	NSE_ETH_LINK_TYPE_10GBASER_BIT,		/* including -LR, -SR, -ER, -LRM */
	NSE_EHT_LINK_TYPE_10GBASEX_BIT,		/* 10GBASE-X, 10GbaseKX4, XAUI */
	NSE_ETH_LINK_TYPE_25GBASER_BIT,		/* SR, CR, KR */
	/*
	 * Also 25GbaseR, but defined separately because the AN73 / 73.6.4
	 * Technology Ability Field uses a separate bit A9 to represent it.
	 *
	 * A9: 25GBASE-KR-S or 25GBASE-CR-S
	 * A10: 25GBASE-KR or 25GBASE-CR
	 */
	NSE_ETH_LINK_TYPE_25GBASERS_BIT,
	NSE_ETH_LINK_TYPE_40GBASER4_BIT,
	NSE_ETH_LINK_TYPE_50GBASER2_BIT,
	NSE_ETH_LINK_TYPE_50GBASER1_BIT,
	NSE_ETH_LINK_TYPE_50GAUI2_BIT,
	NSE_ETH_LINK_TYPE_50GAUI1_BIT,
	NSE_ETH_LINK_TYPE_100GBASER4_BIT,	/* SR4, CR4, KR4 */
	NSE_ETH_LINK_TYPE_100GBASER2_BIT,	/* SR2, CR2, KR2 */
	NSE_ETH_LINK_TYPE_100GBASER1_BIT,	/* SR1, CR1, KR1 */
	NSE_ETH_LINK_TYPE_100GAUI4_BIT,
	NSE_ETH_LINK_TYPE_100GAUI2_BIT,
	NSE_ETH_LINK_TYPE_100GAUI1_BIT,
	NSE_ETH_LINK_TYPE_200GBASER4_BIT,
	NSE_ETH_LINK_TYPE_200GBASER2_BIT,
	NSE_ETH_LINK_TYPE_200GBASER1_BIT,
	NSE_ETH_LINK_TYPE_200GAUI2_BIT,
	NSE_ETH_LINK_TYPE_200GAUI4_BIT,
	NSE_ETH_LINK_TYPE_200GAUI8_BIT,
	NSE_ETH_LINK_TYPE_400GBASER4_BIT,
	NSE_ETH_LINK_TYPE_400GBASER8_BIT,
	NSE_ETH_LINK_TYPE_400GAUI4_BIT,
	NSE_ETH_LINK_TYPE_400GAUI8_BIT,
	NSE_ETH_LINK_TYPE_MAX,			/* should <= 64 */
};

#define NSE_ETH_LINK_TYPE_UNKNOWN	0
#define NSE_ETH_LINK_TYPE_1GBASET	BIT(NSE_ETH_LINK_TYPE_1GBASET_BIT)
#define NSE_ETH_LINK_TYPE_10GBASER	BIT(NSE_ETH_LINK_TYPE_10GBASER_BIT)
#define NSE_ETH_LINK_TYPE_10GBASEX	BIT(NSE_EHT_LINK_TYPE_10GBASEX_BIT)
#define NSE_ETH_LINK_TYPE_25GBASER	BIT(NSE_ETH_LINK_TYPE_25GBASER_BIT)
#define NSE_ETH_LINK_TYPE_25GBASERS	BIT(NSE_ETH_LINK_TYPE_25GBASERS_BIT)
#define NSE_ETH_LINK_TYPE_40GBASER4	BIT(NSE_ETH_LINK_TYPE_40GBASER4_BIT)
#define NSE_ETH_LINK_TYPE_50GBASER2	BIT(NSE_ETH_LINK_TYPE_50GBASER2_BIT)
#define NSE_ETH_LINK_TYPE_50GBASER1	BIT(NSE_ETH_LINK_TYPE_50GBASER1_BIT)
#define NSE_ETH_LINK_TYPE_50GAUI2	BIT(NSE_ETH_LINK_TYPE_50GAUI2_BIT)
#define NSE_ETH_LINK_TYPE_50GAUI1	BIT(NSE_ETH_LINK_TYPE_50GAUI1_BIT)
#define NSE_ETH_LINK_TYPE_100GBASER4	BIT(NSE_ETH_LINK_TYPE_100GBASER4_BIT)
#define NSE_ETH_LINK_TYPE_100GBASER2	BIT(NSE_ETH_LINK_TYPE_100GBASER2_BIT)
#define NSE_ETH_LINK_TYPE_100GBASER1	BIT(NSE_ETH_LINK_TYPE_100GBASER1_BIT)
#define NSE_ETH_LINK_TYPE_100GAUI4	BIT(NSE_ETH_LINK_TYPE_100GAUI4_BIT)
#define NSE_ETH_LINK_TYPE_100GAUI2	BIT(NSE_ETH_LINK_TYPE_100GAUI2_BIT)
#define NSE_ETH_LINK_TYPE_100GAUI1	BIT(NSE_ETH_LINK_TYPE_100GAUI1_BIT)
#define NSE_ETH_LINK_TYPE_200GBASER4	BIT(NSE_ETH_LINK_TYPE_200GBASER4_BIT)
#define NSE_ETH_LINK_TYPE_200GBASER2	BIT(NSE_ETH_LINK_TYPE_200GBASER2_BIT)
#define NSE_ETH_LINK_TYPE_200GBASER1	BIT(NSE_ETH_LINK_TYPE_200GBASER1_BIT)
#define NSE_ETH_LINK_TYPE_200GAUI2	BIT(NSE_ETH_LINK_TYPE_200GAUI2_BIT)
#define NSE_ETH_LINK_TYPE_200GAUI4	BIT(NSE_ETH_LINK_TYPE_200GAUI4_BIT)
#define NSE_ETH_LINK_TYPE_200GAUI8	BIT(NSE_ETH_LINK_TYPE_200GAUI8_BIT)
#define NSE_ETH_LINK_TYPE_400GBASER4	BIT(NSE_ETH_LINK_TYPE_400GBASER4_BIT)
#define NSE_ETH_LINK_TYPE_400GBASER8	BIT(NSE_ETH_LINK_TYPE_400GBASER8_BIT)
#define NSE_ETH_LINK_TYPE_400GAUI4	BIT(NSE_ETH_LINK_TYPE_400GAUI4_BIT)
#define NSE_ETH_LINK_TYPE_400GAUI8	BIT(NSE_ETH_LINK_TYPE_400GAUI8_BIT)

#endif /* _NSE_LMAC_PHY_H_ */
