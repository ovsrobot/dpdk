/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_STATUS_H_
#define _NSE_STATUS_H_

/* Status Error Codes */
enum nse_status {
	NSE_SUCCESS				= 0,

	/* Generic codes : Range -1..-49 */
	NSE_ERR_PARAM				= -1,
	NSE_ERR_NOT_IMPL			= -2,
	NSE_ERR_NOT_READY			= -3,
	NSE_ERR_NOT_SUP				= -4,
	NSE_ERR_BAD_PTR				= -5,
	NSE_ERR_INVAL_SIZE			= -6,
	NSE_ERR_EPERM				= -7,
	NSE_ERR_DEV_NOT_SUP			= -8,
	NSE_ERR_RST_FAILED			= -9,
	NSE_ERR_FW_API_VER			= -10,
	NSE_ERR_NOMEM				= -11,
	NSE_ERR_CFG				= -12,
	NSE_ERR_RANGE				= -13,
	NSE_ERR_ALREADY_EXISTS			= -14,
	NSE_ERR_DOES_NOT_EXIST			= -15,
	NSE_ERR_IN_USE				= -16,
	NSE_ERR_MAX_LIMIT			= -17,
	NSE_ERR_HIGH_RST_ON			= -18,
	NSE_ERR_HW_TABLE			= -19,
	NSE_ERR_AGAIN				= -20,
	NSE_ERR_BUSY				= -21,
	NSE_ERR_IN_PROG				= -22,
	NSE_ERR_IO				= -23,
	NSE_ERR_SW_AGAIN			= -24,	/* like AGAIN, pure SW decision */

	/* special error codes related to FW: Range: -80, -99*/
	NSE_ERR_FW_IN_UPDATE			= -80,

	/* AQM SQ/RQ specific error codes. Range -100..-109 */
	NSE_ERR_AQ_ERROR			= -100,
	NSE_ERR_AQ_TIMEOUT			= -101,
	NSE_ERR_AQ_FULL				= -102,
	NSE_ERR_AQ_NO_WORK			= -103,
	NSE_ERR_AQ_EMPTY			= -104,
	NSE_ERR_AQ_FW_CRITICAL			= -105,
};

/**
 * nse_stat_str - convert status err code to a string
 * @stat_err: the status error code to convert
 */
static inline const char *nse_stat_str(int stat_err)
{
	switch (stat_err) {
	case NSE_SUCCESS:
		return "SUCCESS";
	case NSE_ERR_PARAM:
		return "ERR_PARAM";
	case NSE_ERR_NOT_IMPL:
		return "ERR_NOT_IMPL";
	case NSE_ERR_NOT_READY:
		return "ERR_NOT_READY";
	case NSE_ERR_NOT_SUP:
		return "ERR_NOT_SUPPORTED";
	case NSE_ERR_BAD_PTR:
		return "ERR_BAD_PTR";
	case NSE_ERR_INVAL_SIZE:
		return "ERR_INVAL_SIZE";
	case NSE_ERR_EPERM:
		return "ERR_EPERM";
	case NSE_ERR_DEV_NOT_SUP:
		return "ERR_DEVICE_NOT_SUPPORTED";
	case NSE_ERR_RST_FAILED:
		return "ERR_RESET_FAILED";
	case NSE_ERR_FW_API_VER:
		return "ERR_FW_API_VER";
	case NSE_ERR_NOMEM:
		return "ERR_NO_MEMORY";
	case NSE_ERR_CFG:
		return "ERR_CFG";
	case NSE_ERR_RANGE:
		return "ERR_OUT_OF_RANGE";
	case NSE_ERR_ALREADY_EXISTS:
		return "ERR_ALREADY_EXISTS";
	case NSE_ERR_DOES_NOT_EXIST:
		return "ERR_DOES_NOT_EXIST";
	case NSE_ERR_IN_USE:
		return "ERR_IN_USE";
	case NSE_ERR_MAX_LIMIT:
		return "ERR_MAX_LIMIT";
	case NSE_ERR_HIGH_RST_ON:
		return "ERR_HIGH_RESET_ONGOING";
	case NSE_ERR_HW_TABLE:
		return "ERR_HW_TABLE";
	case NSE_ERR_AGAIN:
		return "ERR_AGAIN";
	case NSE_ERR_BUSY:
		return "ERR_BUSY";
	case NSE_ERR_IN_PROG:
		return "ERR_IN_PROGRESS";
	case NSE_ERR_IO:
		return "ERR_IO";
	case NSE_ERR_SW_AGAIN:
		return "ERR_SW_AGAIN";
	case NSE_ERR_FW_IN_UPDATE:
		return "ERR_FW_IN_UPDATE";
	case NSE_ERR_AQ_ERROR:
		return "ERR_AQ_ERROR";
	case NSE_ERR_AQ_TIMEOUT:
		return "ERR_AQ_TIMEOUT";
	case NSE_ERR_AQ_FULL:
		return "ERR_AQ_FULL";
	case NSE_ERR_AQ_NO_WORK:
		return "ERR_AQ_NO_WORK";
	case NSE_ERR_AQ_EMPTY:
		return "ERR_AQ_EMPTY";
	case NSE_ERR_AQ_FW_CRITICAL:
		return "ERR_AQ_FW_CRITICAL";
	default:
		return "ERR_UNKNOWN";
	}
}

/* AdminQ Error Codes */
enum nse_aq_err {
	NSE_AQ_RC_OK			= 0,	/* Success */
	NSE_AQ_RC_EIO,				/* I/O error */
	NSE_AQ_RC_EINVAL,			/* Invalid argument */
	NSE_AQ_RC_ERANGE,			/* Parameter out of range */
	NSE_AQ_RC_EPERM,			/* Operation not permitted */
	NSE_AQ_RC_EFAULT,			/* Bad address */
	NSE_AQ_RC_ENOENT,			/* No such element */
	NSE_AQ_RC_EEXIST,			/* Object already exists */
	NSE_AQ_RC_EAGAIN,			/* Try again */
	NSE_AQ_RC_EBUSY,			/* Device or resource busy */
	NSE_AQ_RC_ETIMEOUT = NSE_AQ_RC_EBUSY,
	NSE_AQ_RC_EINPROGRESS,
	NSE_AQ_RC_ENOMEM,			/* Out of memory */
	NSE_AQ_RC_ENOSPC,			/* No space left or allocation failure */
	NSE_AQ_RC_ENOTSUPP,
	NSE_AQ_RC_EBADOP = NSE_AQ_RC_ENOTSUPP,

	/* The range [96 - 127] starts here. */
	NSE_AQ_RC_EACCES_FW_IN_UPDATE	= 127, /* FW live Update in progress */
};

/**
 * nse_aq_err_to_status - convert AdminQ error code to status error code
 * @aq_err: the AdminQ error code to convert
 */
static inline int nse_aq_err_to_status(int aq_err)
{
	switch (aq_err) {
	case NSE_AQ_RC_OK:
		return NSE_SUCCESS;
	case NSE_AQ_RC_EIO:
		return NSE_ERR_CFG;
	case NSE_AQ_RC_EINVAL:
		return NSE_ERR_PARAM;
	case NSE_AQ_RC_ERANGE:
		return NSE_ERR_RANGE;
	case NSE_AQ_RC_EPERM:
		return NSE_ERR_EPERM;
	case NSE_AQ_RC_EFAULT:
		return NSE_ERR_BAD_PTR;
	case NSE_AQ_RC_ENOENT:
		return NSE_ERR_DOES_NOT_EXIST;
	case NSE_AQ_RC_EEXIST:
		return NSE_ERR_ALREADY_EXISTS;
	case NSE_AQ_RC_EAGAIN:
		return NSE_ERR_AGAIN;
	case NSE_AQ_RC_EBUSY:
		return NSE_ERR_BUSY;
	case NSE_AQ_RC_EINPROGRESS:
		return NSE_ERR_IN_PROG;
	case NSE_AQ_RC_ENOMEM:
		return NSE_ERR_NOMEM;
	case NSE_AQ_RC_ENOSPC:
		return NSE_ERR_MAX_LIMIT;
	case NSE_AQ_RC_ENOTSUPP:
		return NSE_ERR_NOT_SUP;
	case NSE_AQ_RC_EACCES_FW_IN_UPDATE:
		return NSE_ERR_FW_IN_UPDATE;
	default:
		return NSE_ERR_CFG;
	}
}

/* debug masks - set these bits in hw->debug_mask to control output */
#define NSE_DBG_SYS			BIT_ULL(1)
#define NSE_DBG_MISC			BIT_ULL(2)
#define NSE_DBG_FW			BIT_ULL(3)
#define NSE_DBG_LMAC_PHY		BIT_ULL(4)
#define NSE_DBG_LAN			BIT_ULL(5)
#define NSE_DBG_DCB			BIT_ULL(6)
#define NSE_DBG_SCHED			BIT_ULL(7)
#define NSE_DBG_RCF			BIT_ULL(8)
#define NSE_DBG_PTP			BIT_ULL(9)
#define NSE_DBG_SW			BIT_ULL(10)
#define NSE_DBG_RDMA			BIT_ULL(11)
#define NSE_DBG_NVM			BIT_ULL(12)
#define NSE_DBG_SCHED_AQC		BIT_ULL(13)
#define NSE_DBG_SRIOV			BIT_ULL(14)
#define NSE_DBG_LMAC_PHY_DETAIL		BIT_ULL(15) /* for periodic logic */
#define NSE_DBG_MISC_DETAIL		BIT_ULL(16)
#define NSE_DBG_AQM_ERR			BIT_ULL(26)
#define NSE_DBG_AQM_MSG			BIT_ULL(27)
#define NSE_DBG_AQM_DESC		BIT_ULL(28)
#define NSE_DBG_AQM_BUF			BIT_ULL(29)
#define NSE_DBG_AQM_ALL			(NSE_DBG_AQM_ERR	| \
					 NSE_DBG_AQM_MSG	| \
					 NSE_DBG_AQM_DESC	| \
					 NSE_DBG_AQM_BUF)
#define NSE_DBG_USER			BIT_ULL(31)
#define NSE_DBG_ALL			0xFFFFFFFFFFFFFFFFULL

#endif /* _NSE_STATUS_H_ */
