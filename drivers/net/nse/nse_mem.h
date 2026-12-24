/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_MEM_H_
#define _NSE_MEM_H_

struct __rte_packed_begin nse_dma_mem {
	void *va;
	u64 pa;
	u32 size;
	const void *zone;
} __rte_packed_end;

int nse_alloc_dma_mem(struct nse_dma_mem *mem, u64 size);
void nse_free_dma_mem(struct nse_dma_mem *mem);

#endif /* _NSE_MEM_H_ */
