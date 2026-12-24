/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <inttypes.h>
#include <rte_common.h>
#include <rte_malloc.h>
#include <rte_memzone.h>

#include "nse_status.h"
#include "nse_osdep.h"
#include "nse_logs.h"
#include "nse_mem.h"

int
nse_alloc_dma_mem(struct nse_dma_mem *mem, u64 size)
{
	static RTE_ATOMIC(uint64_t)nse_dma_memzone_id;
	const struct rte_memzone *mz = NULL;
	char z_name[RTE_MEMZONE_NAMESIZE];

	if (!mem)
		return NSE_ERR_NOMEM;

	snprintf(z_name, sizeof(z_name), "nse_dma_%" PRIu64,
		rte_atomic_fetch_add_explicit(&nse_dma_memzone_id, 1,
					      rte_memory_order_relaxed));
	mz = rte_memzone_reserve_bounded(z_name, size, SOCKET_ID_ANY, 0,
					 RTE_CACHE_LINE_SIZE, RTE_PGSIZE_2M);
	if (!mz) {
		PMD_INIT_LOG(ERR, "FAIL: memzone_reserve_bounded(name=%s, size=%d)",
			     z_name, (unsigned int)size);
		return NSE_ERR_NOMEM;
	}

	mem->size = size;
	mem->va = mz->addr;
	mem->pa = mz->iova;
	mem->zone = (const void *)mz;

	return NSE_SUCCESS;
}

void
nse_free_dma_mem(struct nse_dma_mem *mem)
{
	rte_memzone_free((const struct rte_memzone *)mem->zone);
	mem->va = NULL;
	mem->pa = 0;
	mem->zone = NULL;
}
