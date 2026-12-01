/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#include <stdalign.h>
#include <string.h>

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

uint32_t
thash_gfni_avx512_12B_split(const struct rte_thash_rss_ctx *ctx,
	const uint8_t *addresses, const uint8_t *ports)
{
	alignas(64) uint8_t tuple[64];
	uint32_t ports_value;

	memcpy(&ports_value, ports, sizeof(ports_value));
	__m512i value = _mm512_maskz_loadu_epi8(UINT64_C(0xff), addresses);
	value = _mm512_mask_set1_epi32(value, UINT16_C(1) << 2, ports_value);
	_mm512_store_si512(tuple, value);

	return rte_thash_gfni(ctx->data.matrices, tuple, 12);
}

uint32_t
thash_gfni_avx512_36B_split(const struct rte_thash_rss_ctx *ctx,
	const uint8_t *addresses, const uint8_t *ports)
{
	alignas(64) uint8_t tuple[64];
	uint32_t ports_value;

	memcpy(&ports_value, ports, sizeof(ports_value));
	__m512i value = _mm512_maskz_loadu_epi8(UINT64_C(0xffffffff), addresses);
	value = _mm512_mask_set1_epi32(value, UINT16_C(1) << 8, ports_value);
	_mm512_store_si512(tuple, value);

	return rte_thash_gfni(ctx->data.matrices, tuple, 36);
}
