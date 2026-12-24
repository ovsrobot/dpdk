/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_DEVIDS_H_
#define _NSE_DEVIDS_H_

/* Vendor ID */
#ifndef PCI_VENDOR_ID_WANGXUN
#define PCI_VENDOR_ID_WANGXUN                   0x8088
#endif

/* Amber Series */
#define NSE_DEV_ID_AMBER_FPGA                   0x4000
#define NSE_DEV_ID_AMBER_FDBTACXX               0x4103  /* 2 x 100G QSFP */
#define NSE_DEV_ID_AMBER_FDBTACRX               0x4101  /* 2 x 100G QSFP */
#define NSE_DEV_ID_AMBER_DDATACRX               0x4025  /* 2 x 25G SFP */
#define NSE_DEV_ID_AMBER_DDATAIRX               0x4125  /* 2 x 25G SFP */
#define NSE_DEV_ID_AMBER_FQATACRX               0x4425  /* 4 x 25G SFP */
#define NSE_DEV_ID_AMBER_DQATACXX               0x4010  /* 4 x 10G SFP */

/* Moonstone Series */
#define NSE_DEV_ID_MOONSTONE                    0x6000

#endif /* _NSE_DEVIDS_H_ */
