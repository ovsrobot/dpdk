/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_LAN_TX_RX_H_
#define _NSE_LAN_TX_RX_H_

/* Max header size can be 2K - 64 bytes */
#define NSE_RX_HDR_BUF_SIZE		(2048 - 64)

/* Match the AQ context array length. */
#define NSE_LAN_RXQ_CTX_LEN_IN_DWORD_MAX	32
#define NSE_LAN_RXQ_CTX_LEN_IN_DWORD_AMBER	11
#define NSE_LAN_RXQ_CTX_LEN_IN_DWORD_MS		11
#define NSE_LAN_TXQ_CTX_LEN_IN_DWORD_MAX	32
#define NSE_LAN_TXQ_CTX_LEN_IN_DWORD_AMBER	15
#define NSE_LAN_TXQ_CTX_LEN_IN_DWORD_MS		11
#define NSE_LAN_TXCQ_CTX_LEN_IN_DWORD		5

union nse_32b_rx_desc {
	struct {
		__le64 pkt_addr; /* Packet buffer address */
		__le64 hdr_addr; /* Header buffer address */
				 /* bit 0 of hdr_addr is DD bit */
		__le64 rsvd1;
		__le64 rsvd2;
	} read;
	struct {
		/* Word 0 */
		u8 rxdid;
		u8 qsrc_sport_md01valid;
		__le16 l2tag1_nextp; /* Word 1 */
		__le16 md0; /* Word 2 */
		__le16 md1; /* Word 3 */
		__le16 status_error0; /* Word 4 */
		/* Word 5 */
		u8 ptype;
		u8 misc;
		__le16 pktlen_sph_reentry; /* Word 6 */
		__le16 hdrlen_rsccnt; /* Word 7 */
		/* Word 8 */
		u8 status_error1;
		u8 ts_low;

		__le16 md6; /* Word 9 */
		/* Word 10, 11*/
		__le16 l2tag2_1st;
		__le16 l2tag2_2nd;
		/* Word 12, 13 */
		__le16 md2;
		__le16 md3;
		/* Word 14, 15 */
		union {
			struct {
				__le16 md4;
				__le16 md5;
			};
			__le32 ts_high;
		};
	} wb; /* writeback */
};

/* Rx Flex Descriptor NIC Profile
 * RxDID Profile: NSE_RXDID_FLEX_NIC
 * FlexiMD.0: RSS hash lower 16-bits from POH-MDID
 * FlexiMD.1: RSS hash upper 16-bits from POH-MDID
 * FlexiMD.2: FDir fdir_hash_result 16-bits from POH-MDID
 * FlexiMD.3: FDir fdir_filter_id 16-bits from POH-MDID
 * FlexiMD.4: unused or ts_high word #0
 * FlexiMD.5: unused or ts_high word #0
 * FlexiMD.6: unused
 */
struct __rte_packed_begin nse_32b_rx_desc_nic {
	/* Word 0 */
	u8 rxdid;
	u8 qsrc_sport_md01valid;
	__le16 l2tag1_nextp; /* Word 1 */
	/* Word 2 - FlexMD.0: RSS hash lower 16-bits from POH-MDID
	 * Word 3 - FlexMD.1: RSS hash upper 16-bits from POH-MDID
	 */
	__le32 rss_hash;
	__le16 status_error0; /* Word 4 */
	/* Word 5 */
	u8 ptype;
	u8 misc;
	__le16 pktlen_sph_reentry; /* Word 6 */
	__le16 hdrlen_rsccnt; /* Word 7 */
	/* Word 8 */
	u8 status_error1;
	u8 ts_low;
	__le16 md6; /* Word 9 */
	/* Word 10, 11*/
	__le16 l2tag2_1st;
	__le16 l2tag2_2nd;
	/* Word 12 - FlexiMD.2: FDir fdir_hash_result 16-bits from POH-MDID
	 * Word 13 - FlexiMD.3: FDir fdir_filter_id 16-bits from POH-MDID
	 */
	__le16 fdir_hash_result;
	__le16 fdir_filter_id;
	/* Word 14, 15 */
	union {
		struct __rte_packed_begin {
			__le16 md4;
			__le16 md5;
		} __rte_packed_end;
		__le32 ts_high;
	};
} __rte_packed_end;

union nse_16b_rx_desc {
	struct {
		__le64 pkt_addr; /* Packet buffer address */
		__le64 hdr_addr; /* Header buffer address */
	} read;
	struct {
		/* Word 0 */
		u8 rxdid;
		u8 qsrc_sport_md01valid;
		__le16 l2tag1_nextp; /* Word 1 */
		__le16 md0; /* Word 2 */
		__le16 md1; /* Word 3 */
		__le16 status_error0; /* Word 4 */
		/* Word 5 */
		u8 ptype;
		u8 misc;
		__le16 pktlen_sph_reentry; /* Word 6 */
		__le16 hdrlen_rsccnt; /* Word 7 */
	} wb; /* writeback */
};

struct __rte_packed_begin nse_16b_rx_desc_nic {
	/* Word 0 */
	u8 rxdid;
	u8 qsrc_sport_md01valid;
	/* Word 1 */
	__le16 l2tag1_nextp;
	/* Word 2 - FlexMD.0: RSS hash lower 16-bits from POH-MDID
	 * Word 3 - FlexMD.1: RSS hash upper 16-bits from POH-MDID
	 */
	__le32 rss_hash;
	/* Word 4 */
	__le16 status_error0;
	/* Word 5 */
	u8 ptype;
	u8 misc;
	/* Word 6 */
	__le16 pktlen_sph_reentry;
	/* Word 7 */
	__le16 hdrlen_rsccnt;
} __rte_packed_end;

#define NSE_RXD_QSRC_S				0
#define NSE_RXD_QSRC_M				NSE_M(0x3, 0)
#define NSE_RXD_QSRC_SW				0x0
#define NSE_RXD_QSRC_ACL			0x1
#define NSE_RXD_QSRC_FD				0x2
#define NSE_RXD_QSRC_RSS			0x3

#define NSE_RXD_STATUS0_DD_M			BIT(0)
#define NSE_RXD_STATUS0_EOP_M			BIT(1)
#define NSE_RXD_STATUS0_XSUM_IPE_M		BIT(4)
#define NSE_RXD_STATUS0_XSUM_L4E_M		BIT(5)
#define NSE_RXD_STATUS0_XSUM_EIPE_M		BIT(6)
#define NSE_RXD_STATUS0_XSUM_EUDPE_M		BIT(7)
#define NSE_RXD_STATUS0_L2TAG1P_M		BIT(13)
#define NSE_RXD_STATUS1_L2TAG2P_M		BIT(2)

#define NSE_RXD_PKT_LEN_M			0x3FFF
#define NSE_RXD_HDR_LEN_M			0x3FF

/* in 128-byte units - common to amber and moostone */
#define NSE_LAN_RXQ_CTX_DBUFF_SHIFT		7

/* BASE is in 16-byte units -  common to amber and moostone */
#define NSE_LAN_RXQ_BASE_SHIFT			4

/*****************************************************************************
 * Rx Descriptor
 *****************************************************************************/
struct __rte_packed_begin nse_lan_rxq_ctx_amber {
	u32 data[NSE_LAN_RXQ_CTX_LEN_IN_DWORD_AMBER];
} __rte_packed_end;

/* @nse_lan_rxq_ctx_amber.data[0]: BASE_low */
#define AM_LAN_RXQ_BASE_SHIFT			4
#define AM_LAN_RXQ_CTX_BASE_LOW_M		NSE_M(0xFFFFFFFF, 0)
#define AM_LAN_RXQ_CTX_BASE_LOW_S(v)		NSE_S((v), 0xFFFFFFFF, 0)
/* @nse_lan_rxq_ctx_amber.data[1]: BASE_high, TPHRDesc, TPHWDesc, Desc_coalesc_en, Cause_en */
#define AM_LAN_RXQ_CTX_BASE_HIGH_M		NSE_M(0xFFFFFFF, 0)
#define AM_LAN_RXQ_CTX_BASE_HIGH_S(v)		NSE_S((v), 0xFFFFFFF, 0)
#define AM_LAN_RXQ_CTX_TPHRDESC			BIT(28)
#define AM_LAN_RXQ_CTX_TPHWDESC			BIT(29)
#define AM_LAN_RXQ_CTX_DESC_COALESC_EN		BIT(30)
#define AM_LAN_RXQ_CTX_CAUSE_EN			BIT(31)
/* @nse_lan_rxq_ctx_amber.data[2]: Msix_idx, DBUFF, HBUFF, CPUID, TS */
#define AM_LAN_RXQ_CTX_MSIX_IDX_S(v)		NSE_S((v), 0x3FF, 0)
#define AM_LAN_RXQ_CTX_MSIX_IDX_G(v)		NSE_G((v), 0x3FF, 0)
#define AM_LAN_RXQ_CTX_DBUFF_SHIFT		NSE_LAN_RXQ_CTX_DBUFF_SHIFT
#define AM_LAN_RXQ_CTX_DBUFF_S(v)		NSE_S((v), 0x7F, 10)
#define AM_LAN_RXQ_CTX_DBUFF_G(v)		NSE_G((v), 0x7F, 10)
#define AM_LAN_RXQ_CTX_HBUFF_SHIFT		6
#define AM_LAN_RXQ_CTX_HBUFF_S(v)		NSE_S((v), 0x1F, 17)
#define AM_LAN_RXQ_CTX_HBUFF_G(v)		NSE_G((v), 0x1F, 17)
#define AM_LAN_RXQ_CTX_CPUID_S(v)		NSE_S((v), 0xFF, 22)
#define AM_LAN_RXQ_CTX_CPUID_G(v)		NSE_G((v), 0xFF, 22)
#define AM_LAN_RXQ_CTX_TS			BIT(30)
/* @nse_lan_rxq_ctx_amber.data[3]:
 * QLEN, Rsc_en, Rsc_max_buf, Rsc_overflow, DTYPE, DSIZE, L2TSEL, L2TAG_STRIP_EN, TPHData,
 * TPHHead, LRXQTRESH, LL, Pf_num, Drop_ctrl, QTYPE(native or virtio)
 */
#define AM_LAN_RXQ_CTX_QLEN_S(v)		NSE_S((v), 0x1FFF, 0)
#define AM_LAN_RXQ_CTX_QLEN_G(v)		NSE_G((v), 0x1FFF, 0)
#define AM_LAN_RXQ_CTX_RSC_EN			BIT(13)
#define AM_LAN_RXQ_CTX_RSC_MAX_BUF_G(v)		NSE_G((v), 0x3, 14)
#define AM_LAN_RXQ_CTX_RSC_MAX_BUF_1_BUF	NSE_S(0x0, 0x3, 14)
#define AM_LAN_RXQ_CTX_RSC_MAX_BUF_4_BUF	NSE_S(0x1, 0x3, 14)
#define AM_LAN_RXQ_CTX_RSC_MAX_BUF_8_BUF	NSE_S(0x2, 0x3, 14)
#define AM_LAN_RXQ_CTX_RSC_MAX_BUF_16_BUF	NSE_S(0x3, 0x3, 14)
#define AM_LAN_RXQ_CTX_RSC_OVERFLOW		BIT(16)
#define AM_LAN_RXQ_CTX_DTYPE_G(v)		NSE_G((v), 0x1, 17)
#define AM_LAN_RXQ_CTX_DTYPE_SINGLE_BUF_DESC	NSE_S(0x0, 0x1, 17)
#define AM_LAN_RXQ_CTX_DTYPE_HEADER_SPLIT_DESC	NSE_S(0x1, 0x1, 17)
#define AM_LAN_RXQ_CTX_DSIZE_G(v)		NSE_G((v), 0x1, 18)
#define AM_LAN_RXQ_CTX_DSIZE_16B		NSE_S(0x0, 0x1, 18)
#define AM_LAN_RXQ_CTX_DSIZE_32B		NSE_S(0x1, 0x1, 18)
#define AM_LAN_RXQ_CTX_L2TSEL			BIT(19)
#define AM_LAN_RXQ_CTX_L2TAG_STRIP_EN		BIT(20)
#define AM_LAN_RXQ_CTX_TPHDATA			BIT(21)
#define AM_LAN_RXQ_CTX_TPHHEAD			BIT(22)
#define AM_LAN_RXQ_CTX_LRXQTRESH_S(v)		NSE_S((v), 0x7, 23)
#define AM_LAN_RXQ_CTX_LRXQTRESH_G(v)		NSE_G((v), 0x7, 23)
#define AM_LAN_RXQ_CTX_LL			BIT(26)
#define AM_LAN_RXQ_CTX_PF_NUM_S(v)		NSE_S((v), 0x3, 27)
#define AM_LAN_RXQ_CTX_PF_NUM_G(v)		NSE_G((v), 0x3, 27)
#define AM_LAN_RXQ_CTX_DROP_CTRL_G(v)		NSE_G((v), 0x3, 29)
#define AM_LAN_RXQ_CTX_DROP_CTRL_ALLOW_DROP	NSE_S(0x0, 0x3, 29)
#define AM_LAN_RXQ_CTX_DROP_CTRL_DROP_WAIT	NSE_S(0x1, 0x3, 29)
#define AM_LAN_RXQ_CTX_QTYPE_G(v)		NSE_G((v), 0x1, 31)
#define AM_LAN_RXQ_CTX_QTYPE_NATIVE		0
#define AM_LAN_RXQ_CTX_QTYPE_VIRTIO		BIT(31)
/* @nse_lan_rxq_ctx_amber.data[4]:
 * RXDID, HSPLIT_0, HSPLIT_1, VSI, Statistic_cnt_id, Statistic_en
 */
#define AM_LAN_RXQ_CTX_RXDID_S(v)		NSE_S((v), 0xF, 0)
#define AM_LAN_RXQ_CTX_RXDID_G(v)		NSE_G((v), 0xF, 0)
#define AM_LAN_RXQ_CTX_HSPLIT0_G(v)		NSE_G((v), 0xF, 4)
#define AM_LAN_RXQ_CTX_HSPLIT0_NO_SPLIT		NSE_S(0x0, 0xF, 4)
#define AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_L2		NSE_S(0x1, 0xF, 4)
#define AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_IP		NSE_S(0x2, 0xF, 4)
#define AM_LAN_RXQ_CTX_HSPLIT0_SPLIT_TCP_UDP	NSE_S(0x4, 0xF, 4)
#define AM_LAN_RXQ_CTX_HSPLIT1_G(v)		NSE_G((v), 0x3, 8)
#define AM_LAN_RXQ_CTX_HSPLIT1_NO_SPLIT		NSE_S(0x0, 0x3, 8)
#define AM_LAN_RXQ_CTX_HSPLIT1_SPLIT_L2		NSE_S(0x1, 0x3, 8)
#define AM_LAN_RXQ_CTX_HSPLIT1_SPLIT_ALWAYS	NSE_S(0x2, 0x3, 8)
#define AM_LAN_RXQ_CTX_VSI_S(v)			NSE_S((v), 0xFF, 10)
#define AM_LAN_RXQ_CTX_VSI_G(v)			NSE_G((v), 0xFF, 10)
#define AM_LAN_RXQ_CTX_STATS_CNT_ID_S(v)	NSE_S((v), 0xF, 18)
#define AM_LAN_RXQ_CTX_STATS_CNT_ID_G(v)	NSE_G((v), 0xF, 18)
#define AM_LAN_RXQ_CTX_STATS_EN			BIT(22)
/* @nse_lan_rxq_ctx_amber.data[5]: vis_addr_l */
/* @nse_lan_rxq_ctx_amber.data[6]: vis_addr_h */
#define AM_LAN_RXQ_CTX_VIS_ADDR_L_S(v)		NSE_S((v), 0xFFFFFFFF, 0)
#define AM_LAN_RXQ_CTX_VIS_ADDR_L_G(v)		NSE_G((v), 0xFFFFFFFF, 0)
#define AM_LAN_RXQ_CTX_VIS_ADDR_H_S(v)		NSE_S((v), 0xFFFFFFFF, 0)
#define AM_LAN_RXQ_CTX_VIS_ADDR_H_G(v)		NSE_G((v), 0xFFFFFFFF, 0)
/* @nse_lan_rxq_ctx_amber.data[7]: TAIL, TAIL_WRAP_CNT, HEAD, HEAD_WRAP_CNT */
#define AM_LAN_RXQ_CTX_HEAD_WRAP_CNT		BIT(31)
#define AM_LAN_RXQ_CTX_HEAD_S(v)		NSE_S((v), 0x1FFF, 16)
#define AM_LAN_RXQ_CTX_HEAD_G(v)		NSE_G((v), 0x1FFF, 16)
#define AM_LAN_RXQ_CTX_TAIL_WRAP_CNT		BIT(15)
#define AM_LAN_RXQ_CTX_TAIL_S(v)		NSE_S((v), 0x1FFF, 0)
#define AM_LAN_RXQ_CTX_TAIL_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_rxq_ctx_amber.data[8]: fetch, fetch_wrap_cnt, pre_used, pre_used_wrap_cnt */
#define AM_LAN_RXQ_CTX_PRE_USED_WRAP_CNT	BIT(29)
#define AM_LAN_RXQ_CTX_PRE_USED_S(v)		NSE_S((v), 0x1FFF, 16)
#define AM_LAN_RXQ_CTX_PRE_USED_G(v)		NSE_G((v), 0x1FFF, 16)
#define AM_LAN_RXQ_CTX_FETCH_WRAP_CNT		BIT(13)
#define AM_LAN_RXQ_CTX_FETCH_S(v)		NSE_S((v), 0x1FFF, 0)
#define AM_LAN_RXQ_CTX_FETCH_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_rxq_ctx_amber.data[9]: qmrd_cnt, real_cnt */
#define AM_LAN_RXQ_CTX_QMRD_CNT_S(v)		NSE_S((v), 0xFF, 16)
#define AM_LAN_RXQ_CTX_QMRD_CNT_G(v)		NSE_G((v), 0xFF, 16)
#define AM_LAN_RXQ_CTX_REAL_CNT_S(v)		NSE_S((v), 0x1FFF, 0)
#define AM_LAN_RXQ_CTX_REAL_CNT_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_rxq_ctx_amber.data[10]: virtio_desc_len, est_cnt */
#define AM_LAN_RXQ_CTX_VIRTIO_DESC_LEN_S(v)	NSE_S((v), 0x3FFF, 16)
#define AM_LAN_RXQ_CTX_VIRTIO_DESC_LEN_G(v)	NSE_G((v), 0x3FFF, 16)
#define AM_LAN_RXQ_CTX_EST_CNT_S(v)		NSE_S((v), 0x3FFF, 0)
#define AM_LAN_RXQ_CTX_EST_CNT_G(v)		NSE_G((v), 0x3FFF, 0)

struct __rte_packed_begin nse_lan_rxq_ctx_ms {
	u32 data[NSE_LAN_RXQ_CTX_LEN_IN_DWORD_MS];
} __rte_packed_end;

/* @nse_lan_rxq_ctx_ms.data[0] */
#define MS_LAN_RXQ_BASE_SHIFT			4
#define MS_LAN_RXQ_CTX_BASE_LOW_M		NSE_M(0xFFFFFFFF, 0)
#define MS_LAN_RXQ_CTX_BASE_LOW_S(v)		NSE_S((v), 0xFFFFFFFF, 0)
/* @nse_lan_rxq_ctx_ms.data[1] */
#define MS_LAN_RXQ_CTX_CAUSE_EN			BIT(31)
#define MS_LAN_RXQ_CTX_DESC_COALESC_EN		BIT(30)
#define MS_LAN_RXQ_CTX_TPHWDESC			BIT(29)
#define MS_LAN_RXQ_CTX_TPHRDESC			BIT(28)
#define MS_LAN_RXQ_CTX_BASE_HIGH_M		NSE_M(0xFFFFFFF, 0)
#define MS_LAN_RXQ_CTX_BASE_HIGH_S(v)		NSE_S((v), 0xFFFFFFF, 0)
/* @nse_lan_rxq_ctx_ms.data[2] */
#define MS_LAN_RXQ_CTX_TS			BIT(30)
#define MS_LAN_RXQ_CTX_CPUID_S(v)		NSE_S((v), 0xFF, 22)
#define MS_LAN_RXQ_CTX_CPUID_G(v)		NSE_G((v), 0xFF, 22)
#define MS_LAN_RXQ_CTX_DBUFF_SHIFT		NSE_LAN_RXQ_CTX_DBUFF_SHIFT
#define MS_LAN_RXQ_CTX_DBUFF_S(v)		NSE_S((v), 0x7F, 10)
#define MS_LAN_RXQ_CTX_DBUFF_G(v)		NSE_G((v), 0x7F, 10)
#define MS_LAN_RXQ_CTX_MSIX_IDX_S(v)		NSE_S((v), 0x3FF, 0)
#define MS_LAN_RXQ_CTX_MSIX_IDX_G(v)		NSE_G((v), 0x3FF, 0)
/* @nse_lan_rxq_ctx_ms.data[3] */
#define MS_LAN_RXQ_CTX_DROP_CTRL_G(v)		NSE_G((v), 0x3, 29)
#define MS_LAN_RXQ_CTX_DROP_CTRL_ALLOW_DROP	NSE_S(0x0, 0x3, 29)
#define MS_LAN_RXQ_CTX_DROP_CTRL_DROP_WAIT	NSE_S(0x1, 0x3, 29)
#define MS_LAN_RXQ_CTX_PF_NUM_S(v)		NSE_S((v), 0x3, 27)
#define MS_LAN_RXQ_CTX_PF_NUM_G(v)		NSE_G((v), 0x3, 27)
#define MS_LAN_RXQ_CTX_LRXQTRESH_S(v)		NSE_S((v), 0x7, 23)
#define MS_LAN_RXQ_CTX_LRXQTRESH_G(v)		NSE_G((v), 0x7, 23)
#define MS_LAN_RXQ_CTX_TPHDATA			BIT(21)
#define MS_LAN_RXQ_CTX_L2TAG_STRIP_EN		BIT(20)
#define MS_LAN_RXQ_CTX_L2TSEL			BIT(19)
#define MS_LAN_RXQ_CTX_DSIZE_G(v)		NSE_G((v), 0x1, 18)
#define MS_LAN_RXQ_CTX_DSIZE_16B		NSE_S(0x0, 0x1, 18)
#define MS_LAN_RXQ_CTX_DSIZE_32B		NSE_S(0x1, 0x1, 18)
#define MS_LAN_RXQ_CTX_QLEN_S(v)		NSE_S((v), 0x1FFF, 0)
#define MS_LAN_RXQ_CTX_QLEN_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_rxq_ctx_ms.data[4] */
#define MS_LAN_RXQ_CTX_VSI_S(v)			NSE_S((v), 0x7, 10)
#define MS_LAN_RXQ_CTX_VSI_G(v)			NSE_G((v), 0x7, 10)
/* @nse_lan_rxq_ctx_ms.data[5]: not used in ms */
/* @nse_lan_rxq_ctx_ms.data[6]: not used in ms */
/* @nse_lan_rxq_ctx_ms.data[7] */
#define MS_LAN_RXQ_CTX_HEAD_WRAP_CNT		BIT(31)
#define MS_LAN_RXQ_CTX_HEAD_S(v)		NSE_S((v), 0x1FFF, 16)
#define MS_LAN_RXQ_CTX_HEAD_G(v)		NSE_G((v), 0x1FFF, 16)
#define MS_LAN_RXQ_CTX_TAIL_WRAP_CNT		BIT(15)
#define MS_LAN_RXQ_CTX_TAIL_S(v)		NSE_S((v), 0x1FFF, 0)
#define MS_LAN_RXQ_CTX_TAIL_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_rxq_ctx_ms.data[8] */
#define MS_LAN_RXQ_CTX_PRE_USED_WRAP_CNT	BIT(29)
#define MS_LAN_RXQ_CTX_PRE_USED_S(v)		NSE_S((v), 0x1FFF, 16)
#define MS_LAN_RXQ_CTX_PRE_USED_G(v)		NSE_G((v), 0x1FFF, 16)
#define MS_LAN_RXQ_CTX_FETCH_WRAP_CNT		BIT(13)
#define MS_LAN_RXQ_CTX_FETCH_S(v)		NSE_S((v), 0x1FFF, 0)
#define MS_LAN_RXQ_CTX_FETCH_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_rxq_ctx_ms.data[9] */
#define MS_LAN_RXQ_CTX_QMRD_CNT_S(v)		NSE_S((v), 0xFF, 16)
#define MS_LAN_RXQ_CTX_QMRD_CNT_G(v)		NSE_G((v), 0xFF, 16)
#define MS_LAN_RXQ_CTX_REAL_CNT_S(v)		NSE_S((v), 0x1FFF, 0)
#define MS_LAN_RXQ_CTX_REAL_CNT_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_rxq_ctx_ms.data[10] */
#define MS_LAN_RXQ_CTX_EST_CNT_S(v)		NSE_S((v), 0x3FFF, 0)
#define MS_LAN_RXQ_CTX_EST_CNT_G(v)		NSE_G((v), 0x3FFF, 0)

/*****************************************************************************
 * LAN RXQ Context
 *****************************************************************************/
struct __rte_packed_begin nse_lan_rxq_ctx {
	union {
		u32 data[NSE_LAN_RXQ_CTX_LEN_IN_DWORD_MAX];
		struct nse_lan_rxq_ctx_amber amber;
		struct nse_lan_rxq_ctx_ms ms;
	};

	u32 ctx_data_len;
} __rte_packed_end;

/*****************************************************************************
 * Tx Descriptor
 *****************************************************************************/
struct __rte_packed_begin nse_tx_desc {
	__le64 buf_addr;
	__le64 cmd_type_offset_bsz;
} __rte_packed_end;

/* @nse_tx_desc.cmd_type_offset_bsz */
#define NSE_TXD_DD				BIT_ULL(0)
#define NSE_TXD_DTYPE_S				1
#define NSE_TXD_DTYPE_M				BIT_ULL(1)
#define NSE_TXD_L4TYPE_NONE			NSE_S(0x0ULL, 0x3ULL, 2)
#define NSE_TXD_L4TYPE_TCP			NSE_S(0x1ULL, 0x3ULL, 2)
#define NSE_TXD_L4TYPE_SCTP			NSE_S(0x2ULL, 0x3ULL, 2)
#define NSE_TXD_L4TYPE_UDP			NSE_S(0x3ULL, 0x3ULL, 2)
#define NSE_TXD_IIPT_NONE			NSE_S(0x0ULL, 0x3ULL, 4)
#define NSE_TXD_IIPT_IPV6			NSE_S(0x1ULL, 0x3ULL, 4)
#define NSE_TXD_IIPT_IPV4_NO_CSUM		NSE_S(0x2ULL, 0x3ULL, 4)
#define NSE_TXD_IIPT_IPV4_CSUM			NSE_S(0x3ULL, 0x3ULL, 4)
#define NSE_TXD_L4LEN(v)			NSE_S((v), 0xFULL, 6)
#define NSE_TXD_L4LEN_MAX_IN_DWORD		0xF
#define NSE_TXD_L4LEN_MAX_IN_BYTE		0x3C
#define NSE_TXD_EOP				BIT_ULL(10)
#define NSE_TXD_RS				BIT_ULL(11)
#define NSE_TXD_L4CSUM				BIT_ULL(12)
#define NSE_TXD_RSV_1				BIT_ULL(13)
#define NSE_TXD_LOCAL_DATA			BIT_ULL(14)
#define NSE_TXD_CC				BIT_ULL(15)
#define NSE_TXD_TLEN(v)				NSE_S((v), 0x3FFFFULL, 16)
#define NSE_TXD_MACLEN(v)			NSE_S((v), 0x7FULL, 34)
#define NSE_TXD_CTX_MACLEN_MAX_IN_WORD		0x7F
#define NSE_TXD_CTX_MACLEN_MAX_IN_BYTE		0xFE
#define NSE_TXD_IPLEN(v)			NSE_S((v), 0x7FULL, 41)
#define NSE_TXD_IPLEN_MAX_IN_DWORD		0x7F
#define NSE_TXD_IPLEN_MAX_IN_BYTE		0x1FC
#define NSE_TXD_RSV_2_S				48
#define NSE_TXD_RSV_2_M				NSE_M(0x3ULL, 48)
#define NSE_TXD_BSIZE(v)			NSE_S((v), 0x3FFFULL, 50)

/* Tx Context Descriptor */
struct __rte_packed_begin nse_tx_ctx_desc {
	__le32 tunneling_params;
	__le16 l2tag2;
	__le16 control;
	__le64 qw1;
} __rte_packed_end;

#define NSE_TXD_CTX_EIPT_NONE			NSE_S(0x0, 0x3, 0)
#define NSE_TXD_CTX_EIPT_IPV6			NSE_S(0x1, 0x3, 0)
#define NSE_TXD_CTX_EIPT_IPV4_NO_CSUM		NSE_S(0x2, 0x3, 0)
#define NSE_TXD_CTX_EIPT_IPV4_CSUM		NSE_S(0x3, 0x3, 0)
#define NSE_TXD_CTX_EIPLEN(v)			NSE_S((v), 0x7F, 2)
#define NSE_TXD_CTX_EIPLEN_MAX_IN_DWORD		0x7F
#define NSE_TXD_CTX_EIPLEN_MAX_IN_BYTE		0x1FC
#define NSE_TXD_CTX_L4TUNT_NONE			NSE_S(0x0, 0x3, 9)
#define NSE_TXD_CTX_L4TUNT_UDP			NSE_S(0x1, 0x3, 9)
#define NSE_TXD_CTX_L4TUNT_GRE			NSE_S(0x2, 0x3, 9)
#define NSE_TXD_CTX_L4TUNT_RSV			NSE_S(0x3, 0x3, 9)
#define NSE_TXD_CTX_L4TUNLE(v)			NSE_S((v), 0x7F, 12)
#define NSE_TXD_CTX_L4TUNLEN_MAX_IN_WORD	0x7F
#define NSE_TXD_CTX_L4TUNLEN_MAX_IN_BYTE	0xFE
#define NSE_TXD_CTX_DECTTL_S			19
#define NSE_TXD_CTX_DECTTL_M			NSE_M(0xF, 19)
#define NSE_TXD_CTX_L4T_CS_S			23
#define NSE_TXD_CTX_L4T_CS_M			BIT(23)
#define NSE_TXD_CTX_TSEC_S			0
#define NSE_TXD_CTX_TSEC_M			BIT(0)
#define NSE_TXD_CTX_PORTID_S			1
#define NSE_TXD_CTX_PORTID_M			NSE_M(0x3, 1)
#define NSE_TXD_CTX_CRCP_S			4
#define NSE_TXD_CTX_CRCP_M			BIT(4)
#define NSE_TXD_CTX_TLS_S			5
#define NSE_TXD_CTX_TLS_M			BIT(5)
#define NSE_TXD_CTX_TX_MD_S			6
#define NSE_TXD_CTX_TX_MD_M			NSE_M(0xF, 6)
#define NSE_TXD_CTX_TSYN_REG_S			10
#define NSE_TXD_CTX_TSYN_REG_M			NSE_M(0x3F, 10)
#define NSE_TXD_CTX_DTYPE_S			1
#define NSE_TXD_CTX_DTYPE_M			BIT_ULL(1)
#define NSE_TXQ_CTX_PORT_VLD_S			2
#define NSE_TXQ_CTX_PORT_VLD_M			BIT_ULL(2)
#define NSE_TXQ_CTX_PORT_LOCK_S			3
#define NSE_TXQ_CTX_PORT_LOCK_M			BIT_ULL(3)
#define NSE_TXD_CTX_TSO_S			4
#define NSE_TXD_CTX_TSO_M			BIT_ULL(4)
#define NSE_TXD_CTX_TSYN_S			5
#define NSE_TXD_CTX_TSYN_M			BIT_ULL(5)
#define NSE_TXD_CTX_IL2TAG2			BIT_ULL(6)
#define NSE_TXD_CTX_IL2TAG_IL2H_S		7
#define NSE_TXD_CTX_IL2TAG_IL2H_M		BIT_ULL(7)
#define NSE_TXD_CTX_SWITCH_NONE			NSE_S(0x0ULL, 0x3ULL, 8)
#define NSE_TXD_CTX_SWITCH_UPLINK		NSE_S(0x1ULL, 0x3ULL, 8)
#define NSE_TXD_CTX_SWITCH_LOCAL		NSE_S(0x2ULL, 0x3ULL, 8)
#define NSE_TXD_CTX_SWITCH_VSI			NSE_S(0x3ULL, 0x3ULL, 8)
#define NSE_TXD_CTX_DEST_QUEUE_VLD_S		10
#define NSE_TXD_CTX_DEST_QUEUE_VLD_M		BIT_ULL(10)
#define NSE_TXD_CTX_DEST_QUEUE_S		11
#define NSE_TXD_CTX_DEST_QUEUE_M		NSE_M(0x3FFULL, 11)
#define NSE_TXD_CTX_DEST_VSI_S			21
#define NSE_TXD_CTX_DEST_VSI_M			NSE_M(0xFFULL, 21)
#define NSE_TXD_CTX_L2TAG1(v)			NSE_S((v), 0xFFFFULL, 30)
#define NSE_TXD_CTX_IL2TAG1			BIT_ULL(46)
#define NSE_TXD_CTX_MSS(v)			NSE_S((v), 0x3FFFULL, 50)
#define NSE_TXD_CTX_MSS_MIN			88
#define NSE_TXD_CTX_MSS_MAX			8088

/* Values used with NSE_TXD_DTYPE_S or NSE_TXD_CTX_DTYPE_S. */
enum nse_tx_desc_dtype_value {
	NSE_TX_DESC_DTYPE_DATA		= 0x0ULL,
	NSE_TX_DESC_DTYPE_CTX		= 0x1ULL,
};

/*****************************************************************************
 * LAN TXQ Context
 *****************************************************************************/
struct __rte_packed_begin nse_lan_txq_ctx_amber {
	u32 data[NSE_LAN_TXQ_CTX_LEN_IN_DWORD_AMBER];
} __rte_packed_end;

/* @nse_lan_txq_ctx_amber.data[0]: BASE_low
 * BASE is in 16-byte units.
 */
#define AM_LAN_TXQ_BASE_SHIFT			4
#define AM_LAN_TXQ_CTX_BASE_LOW_M		NSE_M(0xFFFFFFFF, 0)
#define AM_LAN_TXQ_CTX_BASE_LOW_S(v)		NSE_S((v), 0xFFFFFFFF, 0)
/* @nse_lan_txq_ctx_amber.data[1]:
 * BASE_high, Port_id, Port_lock, Port_vld
 */
#define AM_LAN_TXQ_CTX_PORT_VLD			BIT(31)
#define AM_LAN_TXQ_CTX_PORT_LOCK		BIT(30)
#define AM_LAN_TXQ_CTX_PORT_ID_S(v)		NSE_S((v), 0x3, 28)
#define AM_LAN_TXQ_CTX_PORT_ID_G(v)		NSE_G((v), 0x3, 28)
#define AM_LAN_TXQ_CTX_BASE_HIGH_M		NSE_M(0xFFFFFFF, 0)
#define AM_LAN_TXQ_CTX_BASE_HIGH_S(v)		NSE_S((v), 0xFFFFFFF, 0)
/* @nse_lan_txq_ctx_amber.data[2]:
 * TC, SRC_VSI, TSYN_ENA, CPUID, WB_mode, TPHRDdesc, TPHRDdata, TPHWRdesc
 */
#define AM_LAN_TXQ_CTX_TPHWRDESC		BIT(27)
#define AM_LAN_TXQ_CTX_TPHRDDATA		BIT(26)
#define AM_LAN_TXQ_CTX_TPHRDDESC		BIT(25)
#define AM_LAN_TXQ_CTX_WB_MODE_DESCRIPTOR	NSE_S(0x0, 0x1, 24)
#define AM_LAN_TXQ_CTX_WB_MODE_CMPQ		NSE_S(0x1, 0x1, 24)
#define AM_LAN_TXQ_CTX_WB_MODE_G(v)		NSE_G((v), 0x1, 24)
#define AM_LAN_TXQ_CTX_CPUID_S(v)		NSE_S((v), 0xFF, 16)
#define AM_LAN_TXQ_CTX_CPUID_G(v)		NSE_G((v), 0xFF, 16)
#define AM_LAN_TXQ_CTX_TSYN_ENA			BIT(12)
#define AM_LAN_TXQ_CTX_SRC_VSI_S(v)		NSE_S((v), 0xFF, 4)
#define AM_LAN_TXQ_CTX_SRC_VSI_G(v)		NSE_G((v), 0xFF, 4)
#define AM_LAN_TXQ_CTX_TC_S(v)			NSE_S((v), 0x7, 0)
#define AM_LAN_TXQ_CTX_TC_G(v)			NSE_G((v), 0x7, 0)
/* @nse_lan_txq_ctx_amber.data[3]: CMPQ_ID, Qnum_in_func */
#define AM_LAN_TXQ_CTX_QNUM_IN_FUNC_S(v)	NSE_S((v), 0x3FF, 8)
#define AM_LAN_TXQ_CTX_QNUM_IN_FUNC_G(v)	NSE_G((v), 0x3FF, 8)
#define AM_LAN_TXQ_CTX_CMPQ_ID_S(v)		NSE_S((v), 0xFF, 0)
#define AM_LAN_TXQ_CTX_CMPQ_ID_G(v)		NSE_G((v), 0xFF, 0)
/* @nse_lan_txq_ctx_amber.data[4]:
 * Queue length, TSO_enabled_queue, Queue_type, LL
 */
#define AM_LAN_TXQ_CTX_LL			BIT(18)
#define AM_LAN_TXQ_CTX_QTYPE_NATIVE		NSE_S(0x0, 0x1, 17)
#define AM_LAN_TXQ_CTX_QTYPE_VIRTIO		NSE_S(0x1, 0x1, 17)
#define AM_LAN_TXQ_CTX_QTYPE_G(v)		NSE_G((v), 0x1, 17)
#define AM_LAN_TXQ_CTX_TSO_ENA_QUEUE		BIT(16)
#define AM_LAN_TXQ_CTX_QLEN_S(v)		NSE_S((v), 0x1FFF, 0)
#define AM_LAN_TXQ_CTX_QLEN_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_txq_ctx_amber.data[5]:
 * MSIx_idx, Cause_en, PF_NUM, Local_desc, desc_coalesce_en, statistic_en,
 * statistic_cnt_id
 */
#define AM_LAN_TXQ_CTX_STATS_CNT_ID_S(v)	NSE_S((v), 0xF, 18)
#define AM_LAN_TXQ_CTX_STATS_CNT_ID_G(v)	NSE_G((v), 0xF, 18)
#define AM_LAN_TXQ_CTX_STATS_EN			BIT(17)
#define AM_LAN_TXQ_CTX_DESC_COALESCE_EN		BIT(16)
#define AM_LAN_TXQ_CTX_LOCAL_DESC		BIT(14)
#define AM_LAN_TXQ_CTX_CAUSE_EN			BIT(12)
#define AM_LAN_TXQ_CTX_PF_ID_S(v)		NSE_S((v), 0x3, 10)
#define AM_LAN_TXQ_CTX_PF_ID_G(v)		NSE_G((v), 0x3, 10)
#define AM_LAN_TXQ_CTX_MSIX_IDX_S(v)		NSE_S((v), 0x3FF, 0)
#define AM_LAN_TXQ_CTX_MSIX_IDX_G(v)		NSE_G((v), 0x3FF, 0)
/* @nse_lan_txq_ctx_amber.data[8]:
 * wptr, driver_wrap_cnt, wbptr, device_wrap_cnt
 */
#define AM_LAN_TXQ_CTX_DEV_WRAP_CNT		BIT(31)
#define AM_LAN_TXQ_CTX_WBPTR_S(v)		NSE_S((v), 0x1FFF, 16)
#define AM_LAN_TXQ_CTX_WBPTR_G(v)		NSE_G((v), 0x1FFF, 16)
#define AM_LAN_TXQ_CTX_DRV_WRAP_CNT		BIT(15)
#define AM_LAN_TXQ_CTX_WPTR_S(v)		NSE_S((v), 0x1FFF, 0)
#define AM_LAN_TXQ_CTX_WPTR_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_txq_ctx_amber.data[9]: fptr, rptr */
#define AM_LAN_TXQ_CTX_RPTR_S(v)		NSE_S((v), 0x1FFF, 16)
#define AM_LAN_TXQ_CTX_RPTR_G(v)		NSE_G((v), 0x1FFF, 16)
#define AM_LAN_TXQ_CTX_FPTR_S(v)		NSE_S((v), 0x1FFF, 0)
#define AM_LAN_TXQ_CTX_FPTR_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_txq_ctx_amber.data[10] */
#define AM_LAN_TXQ_CTX_RCV_QUANTA_CNT_UNFL	BIT(31)
#define AM_LAN_TXQ_CTX_RCV_QUANTA_BYTE_S(v)	NSE_S((v), 0x1FFFFF, 0)
#define AM_LAN_TXQ_CTX_RCV_QUANTA_BYTE_G(v)	NSE_G((v), 0x1FFFFF, 0)
/* @nse_lan_txq_ctx_amber.data[11] */
#define AM_LAN_TXQ_CTX_ADJ_CNT_S(v)		NSE_S((v), 0x1FFFFF, 0)
#define AM_LAN_TXQ_CTX_ADJ_CNT_G(v)		NSE_G((v), 0x1FFFFF, 0)
/* @nse_lan_txq_ctx_amber.data[12] */
#define AM_LAN_TXQ_CTX_ACC_QUANTA_CONSUME_DESC_CNT_S(v)	NSE_S((v), 0x3FFF, 16)
#define AM_LAN_TXQ_CTX_ACC_QUANTA_CONSUME_DESC_CNT_G(v)	NSE_G((v), 0x3FFF, 16)
#define AM_LAN_TXQ_CTX_ACC_QUANTA_CNT_S(v)	NSE_S((v), 0x7F, 8)
#define AM_LAN_TXQ_CTX_ACC_QUANTA_CNT_G(v)	NSE_G((v), 0x7F, 8)
#define AM_LAN_TXQ_CTX_PREDICT_DESC_NUM_S(v)	NSE_S((v), 0xFF, 0)
#define AM_LAN_TXQ_CTX_PREDICT_DESC_NUM_G(v)	NSE_G((v), 0xFF, 0)
/* @nse_lan_txq_ctx_amber.data[13] */
#define AM_LAN_TXQ_CTX_SUM_DESC_BSIZE_S(v)	NSE_S((v), 0x3FFFF, 0)
#define AM_LAN_TXQ_CTX_SUM_DESC_BSIZE_G(v)	NSE_G((v), 0x3FFFF, 0)
/* @nse_lan_txq_ctx_amber.data[14] */
#define AM_LAN_TXQ_CTX_PENDING_BYTE_S(v)	NSE_S((v), 0x3FFFF, 0)
#define AM_LAN_TXQ_CTX_PENDING_BYTE_G(v)	NSE_G((v), 0x3FFFF, 0)

struct __rte_packed_begin nse_lan_txq_ctx_ms {
	u32 data[NSE_LAN_TXQ_CTX_LEN_IN_DWORD_MS];
} __rte_packed_end;

/* @nse_lan_txq_ctx_ms.data[0]: BASE_low
 * BASE is in 16-byte units.
 */
#define MS_LAN_TXQ_BASE_SHIFT			4
#define MS_LAN_TXQ_CTX_BASE_LOW_M		NSE_M(0xFFFFFFFF, 0)
#define MS_LAN_TXQ_CTX_BASE_LOW_S(v)		NSE_S((v), 0xFFFFFFFF, 0)
/* @nse_lan_txq_ctx_ms.data[1]: BASE_high */
#define MS_LAN_TXQ_CTX_BASE_HIGH_M		NSE_M(0xFFFFFFF, 0)
#define MS_LAN_TXQ_CTX_BASE_HIGH_S(v)		NSE_S((v), 0xFFFFFFF, 0)
#define MS_LAN_TXQ_CTX_BASE_HIGH_G(v)		NSE_G((v), 0xFFFFFFF, 0)
/* @nse_lan_txq_ctx_ms.data[2]:
 * TC, SRC_VSI, TSYN_ENA, CPUID, WB_mode, TPHRDdesc, TPHRDdata, TPHWRdesc
 */
#define MS_LAN_TXQ_CTX_TPHWRDESC		BIT(27)
#define MS_LAN_TXQ_CTX_TPHRDDATA		BIT(26)
#define MS_LAN_TXQ_CTX_TPHRDDESC		BIT(25)
#define MS_LAN_TXQ_CTX_WB_MODE_DESCRIPTOR	NSE_S(0x0, 0x1, 24)
#define MS_LAN_TXQ_CTX_WB_MODE_CMPQ		NSE_S(0x1, 0x1, 24)
#define MS_LAN_TXQ_CTX_WB_MODE_G(v)		NSE_G((v), 0x1, 24)
#define MS_LAN_TXQ_CTX_CPUID_S(v)		NSE_S((v), 0xFF, 16)
#define MS_LAN_TXQ_CTX_CPUID_G(v)		NSE_G((v), 0xFF, 16)
#define MS_LAN_TXQ_CTX_TSYN_ENA			BIT(12)
#define MS_LAN_TXQ_CTX_SRC_VSI_S(v)		NSE_S((v), 0x7, 4)
#define MS_LAN_TXQ_CTX_SRC_VSI_G(v)		NSE_G((v), 0x7, 4)
#define MS_LAN_TXQ_CTX_TC_S(v)			NSE_S((v), 0x7, 0)
#define MS_LAN_TXQ_CTX_TC_G(v)			NSE_G((v), 0x7, 0)
/* @nse_lan_txq_ctx_ms.data[3]: CMPQ_ID, Qnum_in_func */
#define MS_LAN_TXQ_CTX_QNUM_IN_FUNC_S(v)	NSE_S((v), 0x1F, 8)
#define MS_LAN_TXQ_CTX_QNUM_IN_FUNC_G(v)	NSE_G((v), 0x1F, 8)
#define MS_LAN_TXQ_CTX_CMPQ_ID_S(v)		NSE_S((v), 0xFF, 0)
#define MS_LAN_TXQ_CTX_CMPQ_ID_G(v)		NSE_G((v), 0xFF, 0)

/* @nse_lan_txq_ctx_ms.data[4]:
 * Queue length, TSO_enabled_queue, Queue_type, LL
 */
#define MS_LAN_TXQ_CTX_LL			BIT(18)
#define MS_LAN_TXQ_CTX_QTYPE_S(v)		NSE_S((v), 0x1, 17)
#define MS_LAN_TXQ_CTX_QTYPE_G(v)		NSE_G((v), 0x1, 17)
#define MS_LAN_TXQ_CTX_QTYPE_NATIVE		NSE_S(0x0, 0x1, 17)
#define MS_LAN_TXQ_CTX_QTYPE_VIRTIO		NSE_S(0x1, 0x1, 17)
#define MS_LAN_TXQ_CTX_TSO_ENA_QUEUE		BIT(16)
#define MS_LAN_TXQ_CTX_QLEN_S(v)		NSE_S((v), 0x1FFF, 0)
#define MS_LAN_TXQ_CTX_QLEN_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_txq_ctx_ms.data[5]:
 * MSIx_idx, Cause_en, PF_NUM, Local_desc, desc_coalesce_en, statistic_en,
 * statistic_cnt_id
 */
#define MS_LAN_TXQ_CTX_DESC_COALESCE_EN		BIT(16)
#define MS_LAN_TXQ_CTX_CAUSE_EN			BIT(12)
#define MS_LAN_TXQ_CTX_PF_ID_S(v)		NSE_S((v), 0x1, 10)
#define MS_LAN_TXQ_CTX_PF_ID_G(v)		NSE_G((v), 0x1, 10)
#define MS_LAN_TXQ_CTX_MSIX_IDX_S(v)		NSE_S((v), 0x3FF, 0)
#define MS_LAN_TXQ_CTX_MSIX_IDX_G(v)		NSE_G((v), 0x3FF, 0)
/* @nse_lan_txq_ctx_ms.data[8]:
 * wptr, driver_wrap_cnt, wbptr, device_wrap_cnt
 */
#define MS_LAN_TXQ_CTX_DEV_WRAP_CNT		BIT(31)
#define MS_LAN_TXQ_CTX_WBPTR_S(v)		NSE_S((v), 0x1FFF, 16)
#define MS_LAN_TXQ_CTX_WBPTR_G(v)		NSE_G((v), 0x1FFF, 16)
#define MS_LAN_TXQ_CTX_DRV_WRAP_CNT		BIT(15)
#define MS_LAN_TXQ_CTX_WPTR_S(v)		NSE_S((v), 0x1FFF, 0)
#define MS_LAN_TXQ_CTX_WPTR_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_txq_ctx_ms.data[9]: fptr, rptr */
#define MS_LAN_TXQ_CTX_RPTR_S(v)		NSE_S((v), 0x1FFF, 16)
#define MS_LAN_TXQ_CTX_RPTR_G(v)		NSE_G((v), 0x1FFF, 16)
#define MS_LAN_TXQ_CTX_FPTR_S(v)		NSE_S((v), 0x1FFF, 0)
#define MS_LAN_TXQ_CTX_FPTR_G(v)		NSE_G((v), 0x1FFF, 0)
/* @nse_lan_txq_ctx_ms.data[10] */
#define MS_LAN_TXQ_CTX_RCV_QUANTA_CNT_UNFL	BIT(31)
#define MS_LAN_TXQ_CTX_RCV_QUANTA_BYTE_S(v)	NSE_S((v), 0x1FFFFF, 0)
#define MS_LAN_TXQ_CTX_RCV_QUANTA_BYTE_G(v)	NSE_G((v), 0x1FFFFF, 0)

struct __rte_packed_begin nse_lan_txq_ctx {
	union {
		u32 data[NSE_LAN_TXQ_CTX_LEN_IN_DWORD_MAX];
		struct nse_lan_txq_ctx_amber amber;
		struct nse_lan_txq_ctx_ms ms;
	};
	u32 ctx_data_len;
} __rte_packed_end;

/*****************************************************************************
 * Tx CompletionQ Descriptor
 *****************************************************************************/
struct __rte_packed_begin nse_lan_txcq_desc {
	__le32 data;
} __rte_packed_end;

#define NSE_LAN_TXCQD_TXQ_ID(v)			NSE_G((v), 0x3FF, 0)
#define NSE_LAN_TXCQD_GENERATION(v)		NSE_G((v), 0x1, 15)
#define NSE_LAN_TXCQD_TX_HEAD(v)		NSE_G((v), 0x1FFF, 16)
#define NSE_LAN_TXCQD_COMPLETION_TYPE_S		29
#define NSE_LAN_TXCQD_COMPLETION_TYPE_M		NSE_M(0x7, 29)
#define NSE_LAN_TXCQD_COMPLETION_TYPE_ITR	0x0
#define NSE_LAN_TXCQD_COMPLETION_TYPE_RS	0x1


/*****************************************************************************
 * LAN TXCQ Context
 *****************************************************************************/
struct __rte_packed_begin nse_lan_txcq_ctx {
	u32 data[NSE_LAN_TXCQ_CTX_LEN_IN_DWORD];
} __rte_packed_end;

/* @nse_lan_txcq_ctx.data[0]: BASE_low
 * BASE is in 128-byte unit, unlike RXQ/TXQ which are 16-byte unit
 */
#define LAN_TXCQ_BASE_SHIFT			7
#define LAN_TXCQ_CTX_BASE_LOW_M			NSE_M(0xFFFFFFFF, 0)
#define LAN_TXCQ_CTX_BASE_LOW(v)		NSE_S((v), 0xFFFFFFFFU, 0)

/* @nse_lan_txcq_ctx.data[1]: BASE_high */
#define LAN_TXCQ_CTX_BASE_HIGH_M		NSE_M(0x1FFFFFF, 0)
#define LAN_TXCQ_CTX_BASE_HIGH(v)		NSE_S((v), 0x1FFFFFFU, 0)

/* @nse_lan_txcq_ctx.data[2]: Queue length
 * CQ length is in 16 desc unit, unlike RXQ/TXQ which are 1 desc unit
 */
#define LAN_TXCQ_QLEN_SHIFT			4
#define LAN_TXCQ_QLEN_MULTIPLE			16
#define LAN_TXCQ_CTX_QLEN_M			NSE_M(0x3FFFF, 0)
#define LAN_TXCQ_CTX_QLEN(v)			NSE_S((v), 0x3FFFFU, 0)

/* @nse_lan_txcq_ctx.data[3]:
 * src_vsi, desc_coalesce_en, cause_en, msix_idx, tphwr_desc, cpuid
 */
#define LAN_TXCQ_CTX_SRC_VSI_S(v)		NSE_S((v), 0xFFU, 24)
#define LAN_TXCQ_CTX_SRC_VSI_G(v)		NSE_G((v), 0xFFU, 24)
#define LAN_TXCQ_CTX_DESC_COALESCE_EN		BIT(23)
#define LAN_TXCQ_CTX_CAUSE_EN			BIT(22)
#define LAN_TXCQ_CTX_MSIX_IDX_S(v)		NSE_S((v), 0x3FFU, 12)
#define LAN_TXCQ_CTX_MSIX_IDX_G(v)		NSE_G((v), 0x3FFU, 12)
/* RSV: 3b */
#define LAN_TXCQ_CTX_TPHWRDESC			BIT(8)
#define LAN_TXCQ_CTX_CPUID_M			NSE_M(0xFF, 0)
#define LAN_TXCQ_CTX_CPUID(v)			NSE_S((v), 0xFFU, 0)

/* @nse_lan_txcq_ctx.data[4]: cq_wptr, generation */
#define LAN_TXCQ_CTX_WPTR_S(v)			NSE_S((v), 0x3FFFFFU, 1)
#define LAN_TXCQ_CTX_WPTR_G(v)			NSE_G((v), 0x3FFFFFU, 1)
#define LAN_TXCQ_CTX_GENERATION			BIT(0)

struct nse_ring;

int nse_disable_lan_rxq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix);
int nse_enable_lan_rxq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix);
int nse_disable_lan_txq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix);
int nse_enable_lan_txq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix);
int nse_disable_lan_txcq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix);
int nse_enable_lan_txcq(struct nse_ring *ring, u16 abs_id, u16 irqll_msix);
int nse_setup_lan_rxq_ctx(struct nse_ring *ring);
int nse_setup_lan_txq_ctx(struct nse_ring *ring);
int nse_setup_lan_txcq_ctx(struct nse_ring *ring);

#endif /* _NSE_LAN_TX_RX_H_ */
