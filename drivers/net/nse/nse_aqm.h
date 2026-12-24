/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_AQM_H_
#define _NSE_AQM_H_

#include "nse_osdep.h"
#include "nse_adminq.h"
#include "nse_mem.h"

#define NSE_AQM_CMD_TIMEOUT_BASE		200000  /* Count 200000 times */
#define NSE_AQM_CMD_USEC			10      /* Check every 10 usec */
#define NSE_AQM_ADMIN_INIT_TIMEOUT		10      /* Count 10 times */
#define NSE_AQM_ADMIN_INIT_MSEC_BASE		100     /* Check every 100msec */

enum nse_aqm_type {
	NSE_AQM_UNKNOWN = 0,
	NSE_AQM_ADMIN,
	NSE_AQM_UTIL,
};

struct nse_aqm_ring {
	void *dma_head;			/* Virtual address to DMA head */
	struct nse_dma_mem desc;	/* descriptor ring memory */
	struct nse_dma_mem *bi;		/* buffer info memory */
	u16 count;
	u16 buf_size;
	u16 next_to_use;
	u16 next_to_clean;
	u32 head;
	u32 tail;
	u32 len;
	u32 bah;
	u32 bal;
};

/* AQM structure */
struct nse_aqm {
	enum nse_aqm_type type;
	struct nse_aqm_ring rq;		/* receive queue */
	struct nse_aqm_ring sq;		/* send queue */
	u16 num_rq_entries;		/* receive queue depth */
	u16 num_sq_entries;		/* send queue depth */
	u16 rq_buf_size;		/* receive queue buffer size */
	u16 sq_buf_size;		/* send queue buffer size */
	int sq_last_status;	/* last status on send queue */
	struct nse_aq_desc sq_retry_desc_cpy;
	u8 *sq_retry_buf_cpy;
	struct nse_lock sq_lock;	/* send queue lock */
	struct nse_lock rq_lock;	/* receive queue lock */
};

/* rq event information */
struct nse_rq_event_info {
	struct nse_aq_desc desc;
	u16 msg_len;
	u16 buf_len;
	u8 *msg_buf;
};

void nse_fill_dflt_aq_desc(struct nse_aq_desc *desc,
			   u8 opc_category, u8 opc_subcode);
bool nse_is_regval_reset_magic(u32 regval);

#endif /* _NSE_AQM_H_ */
