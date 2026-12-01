/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#ifndef THASH_PRIVATE_H
#define THASH_PRIVATE_H

#include <stdbool.h>
#include <stdint.h>

#define THASH_RSS_KEY_LEN 40

struct rte_thash_rss_ctx;

typedef uint32_t (*thash_fn_t)(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);
typedef uint32_t (*thash_split_fn_t)(const struct rte_thash_rss_ctx *ctx,
	const uint8_t *addresses, const uint8_t *ports);

struct thash_rss_ops {
	thash_fn_t hash_8;
	thash_fn_t hash_12;
	thash_fn_t hash_32;
	thash_fn_t hash_36;
	thash_split_fn_t hash_12_split;
	thash_split_fn_t hash_36_split;
};

struct rte_thash_rss_ctx {
	union {
		uint32_t key[THASH_RSS_KEY_LEN / sizeof(uint32_t)];
		uint64_t matrices[THASH_RSS_KEY_LEN];
	} data;
	const struct thash_rss_ops *ops;
};

/**
 * Get a random polynomial of the specified degree.
 */
uint32_t
thash_get_rand_poly(uint32_t poly_degree);

uint32_t
thash_gfni_avx512_8B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_gfni_avx512_12B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_gfni_avx512_32B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_gfni_avx512_36B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_gfni_avx512_12B_split(const struct rte_thash_rss_ctx *ctx, const uint8_t *addresses,
		const uint8_t *ports);

uint32_t
thash_gfni_avx512_36B_split(const struct rte_thash_rss_ctx *ctx, const uint8_t *addresses,
		const uint8_t *ports);

uint32_t
thash_gfni_avx2_8B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_gfni_avx2_12B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_gfni_avx2_32B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_gfni_avx2_36B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_gfni_avx2_12B_split(const struct rte_thash_rss_ctx *ctx, const uint8_t *addresses,
		const uint8_t *ports);

uint32_t
thash_gfni_avx2_36B_split(const struct rte_thash_rss_ctx *ctx, const uint8_t *addresses,
		const uint8_t *ports);

uint32_t
thash_scalar_8B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_scalar_12B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_scalar_32B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_scalar_36B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple);

uint32_t
thash_scalar_12B_split(const struct rte_thash_rss_ctx *ctx, const uint8_t *addresses,
		const uint8_t *ports);

uint32_t
thash_scalar_36B_split(const struct rte_thash_rss_ctx *ctx, const uint8_t *addresses,
		const uint8_t *ports);

bool
thash_gfni_avx512_usable(void);

bool
thash_gfni_avx2_usable(void);

#endif /* THASH_PRIVATE_H */
