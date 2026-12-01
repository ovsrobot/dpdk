/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#include <rte_thash_x86_gfni.h>

#include "thash_private.h"

#ifndef RTE_THASH_GFNI_DEFINED
#error "GFNI and required AVX512 extensions must be enabled to build this file"
#endif

uint32_t
thash_gfni_avx512_8B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return rte_thash_gfni(ctx->data.matrices, tuple, 8);
}

uint32_t
thash_gfni_avx512_12B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return rte_thash_gfni(ctx->data.matrices, tuple, 12);
}

uint32_t
thash_gfni_avx512_32B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return rte_thash_gfni(ctx->data.matrices, tuple, 32);
}

uint32_t
thash_gfni_avx512_36B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return rte_thash_gfni(ctx->data.matrices, tuple, 36);
}
