/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_HW_REG_H_
#define _NSE_HW_REG_H_

#define NSE_REG_VALUE_RESET_MAGIC_1		0xDEADBEEF
#define NSE_REG_VALUE_RESET_MAGIC_2		0xDEADBEAF
#define NSE_REG_VALUE_RESET_MAGIC_3		0xFFFFFFFF

#define NSE_REG_AQM_BA_MAGIC_DEINIT		0xFEDCBA00

#define NSE_REG_RSP			0x4
#define NSE_REG_RSP_VLD_M		BIT(31)

#define NSE_REG_ST			0x8
#define NSE_REG_ST_MNG_INIT_DN		BIT(29)
#define NSE_REG_ST_MNG_INIT_FAIL	BIT(25)

#define NSE_REG_CTL			0xc
#define NSE_REG_CTL_SET_FRTRIG		BIT(8)
#define NSE_REG_CTL_FRTRIG_STATUS	BIT(0)

#define NSE_REG_RSP_BUF(_i)		(0x30 + ((_i) * 4))

/***************** PF BAR0 Registers *****************/
#define NSE_REG_PMBX_ATQBAH		0x700
#define NSE_REG_PMBX_ATQBAL		0x704
#define NSE_REG_PMBX_ATQLEN		0x708
#define NSE_REG_PMBX_ATQH		0x70c
#define NSE_REG_PMBX_ATQT		0x710

#define NSE_REG_PMBX_ARQBAH		0x714
#define NSE_REG_PMBX_ARQBAL		0x718
#define NSE_REG_PMBX_ARQLEN		0x71c
#define NSE_REG_PMBX_ARQH		0x720
#define NSE_REG_PMBX_ARQT		0x724

#define NSE_REG_PMBX_CTL		0x728
#define  NSE_REG_PMBX_CTL_MSIX_IDX(v)	NSE_S((v), 0x3FF, 13)
#define  NSE_REG_PMBX_CTL_CAUSE_EN	BIT(12)

#define NSE_REG_QTX_DBELL(_i)		(0x6000 + ((_i) * 8))
#define NSE_REG_QRX_TAIL(_i)		(0x6004 + ((_i) * 8))

/* AQM common fields */
#define NSE_REG_AQM_QLEN_STAT_Q_EN		NSE_S(0, 0x1, 17)
#define NSE_REG_AQM_QLEN_STAT_Q_PAUSE_N		NSE_S(1, 0x1, 17)
#define NSE_REG_AQM_QLEN_STAT_BIT_M		NSE_M(0x1, 17)
#define NSE_REG_AQM_QLEN_EXEC			BIT(16)
#define NSE_REG_AQM_QLEN_OP_SET			NSE_S(0, 0x1, 15)
#define NSE_REG_AQM_QLEN_OP_CLEAR		NSE_S(1, 0x1, 15)
#define NSE_REG_AQM_QLEN_OP_M			NSE_M(0x1, 15)
#define NSE_REG_AQM_QLEN_Q_PAUSE_N		BIT(14)
#define NSE_REG_AQM_QLEN_Q_EN			BIT(13)
#define NSE_REG_AQM_QLEN_CRIT			BIT(12)
#define NSE_REG_AQM_QLEN_LEN_M			NSE_M(0x3FF, 0)
#define NSE_REG_AQM_QHEAD_M			NSE_M(0x3FF, 0)

#endif	/* _NSE_HW_REG_H_ */
