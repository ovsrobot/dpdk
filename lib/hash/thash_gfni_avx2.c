/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#include <string.h>

#include <rte_vect.h>

#include "thash_private.h"

#if !defined(__AVX2__) || !defined(__GFNI__)
#error "AVX2 and GFNI must be enabled to build this file"
#endif

/*
 * Matrix k is applied to tuple bytes k - 3 .. k in the low dword of qword k % 4;
 * the high dword never reaches the 32-bit result, so it is left zero.
 */
#define WIN_IDX(start, valid, i) \
	((start) + (i) >= 0 && (start) + (i) < (valid) ? (start) + (i) : -1)
#define WIN_MASK(start, valid) _mm256_setr_epi8( \
	WIN_IDX(start, valid, 0), WIN_IDX(start, valid, 1), \
	WIN_IDX(start, valid, 2), WIN_IDX(start, valid, 3), -1, -1, -1, -1, \
	WIN_IDX(start, valid, 1), WIN_IDX(start, valid, 2), \
	WIN_IDX(start, valid, 3), WIN_IDX(start, valid, 4), -1, -1, -1, -1, \
	WIN_IDX(start, valid, 2), WIN_IDX(start, valid, 3), \
	WIN_IDX(start, valid, 4), WIN_IDX(start, valid, 5), -1, -1, -1, -1, \
	WIN_IDX(start, valid, 3), WIN_IDX(start, valid, 4), \
	WIN_IDX(start, valid, 5), WIN_IDX(start, valid, 6), -1, -1, -1, -1)

static inline __m256i
thash_gfni_avx2_group(__m256i xor_acc, __m256i src, __m256i mask, const uint64_t *mtrx)
{
	const __m256i matrixes = _mm256_loadu_si256((const __m256i *)mtrx);
	const __m256i tuple_bytes = _mm256_shuffle_epi8(src, mask);

	return _mm256_xor_si256(xor_acc,
		_mm256_gf2p8affine_epi64_epi8(tuple_bytes, matrixes, 0));
}

static inline uint32_t
thash_gfni_avx2_reduce(__m256i xor_acc)
{
	__m128i reduced = _mm_xor_si128(_mm256_castsi256_si128(xor_acc),
		_mm256_extracti128_si256(xor_acc, 1));

	reduced = _mm_xor_si128(reduced, _mm_srli_si128(reduced, 8));
	return (uint32_t)_mm_cvtsi128_si32(reduced);
}

/* Each 128-bit lane holds 8 bytes from first followed by 4 bytes from second. */
static inline __m256i
thash_gfni_avx2_load_8_4(const uint8_t *first, const uint8_t *second)
{
	uint32_t second_value;

	memcpy(&second_value, second, sizeof(second_value));
	return _mm256_blend_epi32(
		_mm256_broadcastq_epi64(_mm_loadl_epi64((const __m128i *)first)),
		_mm256_set1_epi32((int)second_value), 0x44);
}

static inline __m256i
thash_gfni_avx2_load_16(const uint8_t *src)
{
	return _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)src));
}

static inline uint32_t
thash_gfni_avx2_hash_12(const uint64_t *mtrx, const uint8_t *addresses, const uint8_t *ports)
{
	const __m256i src = thash_gfni_avx2_load_8_4(addresses, ports);
	__m256i xor_acc = _mm256_setzero_si256();

	xor_acc = thash_gfni_avx2_group(xor_acc, src, WIN_MASK(-3, 12), &mtrx[0]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src, WIN_MASK(1, 12), &mtrx[4]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src, WIN_MASK(5, 12), &mtrx[8]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src, WIN_MASK(9, 12), &mtrx[12]);

	return thash_gfni_avx2_reduce(xor_acc);
}

/* Matrices 0-27, covering tuple bytes 0-27 from the 32 address bytes. */
static inline __m256i
thash_gfni_avx2_hash_32_head(const uint64_t *mtrx, const uint8_t *addresses, __m256i *src_16)
{
	const __m256i src_0 = thash_gfni_avx2_load_16(addresses);
	const __m256i src_8 = thash_gfni_avx2_load_16(&addresses[8]);
	__m256i xor_acc = _mm256_setzero_si256();

	*src_16 = thash_gfni_avx2_load_16(&addresses[16]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_0, WIN_MASK(-3, 16), &mtrx[0]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_0, WIN_MASK(1, 16), &mtrx[4]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_0, WIN_MASK(5, 16), &mtrx[8]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_0, WIN_MASK(9, 16), &mtrx[12]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_8, WIN_MASK(5, 16), &mtrx[16]);
	xor_acc = thash_gfni_avx2_group(xor_acc, *src_16, WIN_MASK(1, 16), &mtrx[20]);
	return thash_gfni_avx2_group(xor_acc, *src_16, WIN_MASK(5, 16), &mtrx[24]);
}

uint32_t
thash_gfni_avx2_8B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	const uint64_t *mtrx = ctx->data.matrices;
	const __m256i src = _mm256_broadcastq_epi64(_mm_loadl_epi64((const __m128i *)tuple));
	__m256i xor_acc = _mm256_setzero_si256();

	xor_acc = thash_gfni_avx2_group(xor_acc, src, WIN_MASK(-3, 8), &mtrx[0]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src, WIN_MASK(1, 8), &mtrx[4]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src, WIN_MASK(5, 8), &mtrx[8]);

	return thash_gfni_avx2_reduce(xor_acc);
}

uint32_t
thash_gfni_avx2_12B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return thash_gfni_avx2_hash_12(ctx->data.matrices, tuple, &tuple[8]);
}

uint32_t
thash_gfni_avx2_32B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	const uint64_t *mtrx = ctx->data.matrices;
	__m256i src_16;
	__m256i xor_acc = thash_gfni_avx2_hash_32_head(mtrx, tuple, &src_16);

	xor_acc = thash_gfni_avx2_group(xor_acc, src_16, WIN_MASK(9, 16), &mtrx[28]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_16, WIN_MASK(13, 16), &mtrx[32]);

	return thash_gfni_avx2_reduce(xor_acc);
}

uint32_t
thash_gfni_avx2_36B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	const uint64_t *mtrx = ctx->data.matrices;
	const __m256i src_20 = thash_gfni_avx2_load_16(&tuple[20]);
	__m256i src_16;
	__m256i xor_acc = thash_gfni_avx2_hash_32_head(mtrx, tuple, &src_16);

	xor_acc = thash_gfni_avx2_group(xor_acc, src_20, WIN_MASK(5, 16), &mtrx[28]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_20, WIN_MASK(9, 16), &mtrx[32]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_20, WIN_MASK(13, 16), &mtrx[36]);

	return thash_gfni_avx2_reduce(xor_acc);
}

uint32_t
thash_gfni_avx2_12B_split(const struct rte_thash_rss_ctx *ctx,
	const uint8_t *addresses, const uint8_t *ports)
{
	return thash_gfni_avx2_hash_12(ctx->data.matrices, addresses, ports);
}

uint32_t
thash_gfni_avx2_36B_split(const struct rte_thash_rss_ctx *ctx,
	const uint8_t *addresses, const uint8_t *ports)
{
	const uint64_t *mtrx = ctx->data.matrices;
	const __m256i src_24 = thash_gfni_avx2_load_8_4(&addresses[24], ports);
	__m256i src_16;
	__m256i xor_acc = thash_gfni_avx2_hash_32_head(mtrx, addresses, &src_16);

	xor_acc = thash_gfni_avx2_group(xor_acc, src_24, WIN_MASK(1, 12), &mtrx[28]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_24, WIN_MASK(5, 12), &mtrx[32]);
	xor_acc = thash_gfni_avx2_group(xor_acc, src_24, WIN_MASK(9, 12), &mtrx[36]);

	return thash_gfni_avx2_reduce(xor_acc);
}
