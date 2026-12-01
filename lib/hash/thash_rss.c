/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <eal_export.h>
#include <rte_byteorder.h>
#include <rte_errno.h>
#include <rte_thash.h>
#include <rte_thash_rss.h>

#include "thash_private.h"

static inline uint32_t
thash_scalar(const uint8_t *key, const uint8_t *tuple, uint32_t len)
{
	uint32_t input[RTE_THASH_V6_L4_LEN];

	for (uint32_t i = 0; i < len / sizeof(input[0]); i++) {
		uint32_t word;

		memcpy(&word, &tuple[i * sizeof(word)], sizeof(word));
		input[i] = rte_be_to_cpu_32(word);
	}

	return rte_softrss_be(input, len / sizeof(input[0]), key);
}

uint32_t
thash_scalar_8B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return thash_scalar((const uint8_t *)ctx->data.key, tuple, 8);
}

uint32_t
thash_scalar_12B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return thash_scalar((const uint8_t *)ctx->data.key, tuple, 12);
}

uint32_t
thash_scalar_32B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return thash_scalar((const uint8_t *)ctx->data.key, tuple, 32);
}

uint32_t
thash_scalar_36B(const struct rte_thash_rss_ctx *ctx, const uint8_t *tuple)
{
	return thash_scalar((const uint8_t *)ctx->data.key, tuple, 36);
}

uint32_t
thash_scalar_12B_split(const struct rte_thash_rss_ctx *ctx,
	const uint8_t *addresses, const uint8_t *ports)
{
	uint8_t tuple[12];

	memcpy(tuple, addresses, 8);
	memcpy(&tuple[8], ports, 4);
	return thash_scalar((const uint8_t *)ctx->data.key, tuple, 12);
}

uint32_t
thash_scalar_36B_split(const struct rte_thash_rss_ctx *ctx,
	const uint8_t *addresses, const uint8_t *ports)
{
	uint8_t tuple[36];

	memcpy(tuple, addresses, 32);
	memcpy(&tuple[32], ports, 4);
	return thash_scalar((const uint8_t *)ctx->data.key, tuple, 36);
}

static const struct thash_rss_ops scalar_ops = {
	.hash_8 = thash_scalar_8B,
	.hash_12 = thash_scalar_12B,
	.hash_32 = thash_scalar_32B,
	.hash_36 = thash_scalar_36B,
	.hash_12_split = thash_scalar_12B_split,
	.hash_36_split = thash_scalar_36B_split,
};

#ifdef CC_THASH_GFNI_AVX2_SUPPORT
static const struct thash_rss_ops gfni_avx2_ops = {
	.hash_8 = thash_gfni_avx2_8B,
	.hash_12 = thash_gfni_avx2_12B,
	.hash_32 = thash_gfni_avx2_32B,
	.hash_36 = thash_gfni_avx2_36B,
	.hash_12_split = thash_gfni_avx2_12B_split,
	.hash_36_split = thash_gfni_avx2_36B_split,
};
#endif

#ifdef CC_THASH_GFNI_AVX512_SUPPORT
static const struct thash_rss_ops gfni_avx512_ops = {
	.hash_8 = thash_gfni_avx512_8B,
	.hash_12 = thash_gfni_avx512_12B,
	.hash_32 = thash_gfni_avx512_32B,
	.hash_36 = thash_gfni_avx512_36B,
	.hash_12_split = thash_gfni_avx512_12B_split,
	.hash_36_split = thash_gfni_avx512_36B_split,
};
#endif

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_thash_rss_ctx_create, 27.03)
struct rte_thash_rss_ctx *
rte_thash_rss_ctx_create(const uint8_t *key, uint32_t key_len, uint64_t flags)
{
	if (key == NULL || key_len < THASH_RSS_KEY_LEN || flags != 0) {
		rte_errno = EINVAL;
		return NULL;
	}

	struct rte_thash_rss_ctx *ctx = malloc(sizeof(*ctx));
	if (ctx == NULL) {
		rte_errno = ENOMEM;
		return NULL;
	}

#ifdef CC_THASH_GFNI_AVX512_SUPPORT
	if (thash_gfni_avx512_usable()) {
		ctx->ops = &gfni_avx512_ops;
		rte_thash_complete_matrix(ctx->data.matrices, key, THASH_RSS_KEY_LEN);
		return ctx;
	}
#endif

#ifdef CC_THASH_GFNI_AVX2_SUPPORT
	if (thash_gfni_avx2_usable()) {
		ctx->ops = &gfni_avx2_ops;
		rte_thash_complete_matrix(ctx->data.matrices, key, THASH_RSS_KEY_LEN);
		return ctx;
	}
#endif

	ctx->ops = &scalar_ops;
	memcpy(ctx->data.key, key, THASH_RSS_KEY_LEN);
	rte_convert_rss_key(ctx->data.key, ctx->data.key, THASH_RSS_KEY_LEN);

	return ctx;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_thash_rss_ctx_free, 27.03)
void
rte_thash_rss_ctx_free(struct rte_thash_rss_ctx *ctx)
{
	free(ctx);
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_thash_rss_ipv4_l3, 27.03)
int
rte_thash_rss_ipv4_l3(const struct rte_thash_rss_ctx *ctx,
	const struct rte_ipv4_hdr *ip, uint32_t *hash)
{
	if (ctx == NULL || ip == NULL || hash == NULL)
		return -EINVAL;

	*hash = ctx->ops->hash_8(ctx, (const uint8_t *)&ip->src_addr);
	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_thash_rss_ipv6_l3, 27.03)
int
rte_thash_rss_ipv6_l3(const struct rte_thash_rss_ctx *ctx,
	const struct rte_ipv6_hdr *ip, uint32_t *hash)
{
	if (ctx == NULL || ip == NULL || hash == NULL)
		return -EINVAL;

	*hash = ctx->ops->hash_32(ctx, (const uint8_t *)&ip->src_addr);
	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_thash_rss_ipv4_l4, 27.03)
int
rte_thash_rss_ipv4_l4(const struct rte_thash_rss_ctx *ctx,
	const struct rte_ipv4_hdr *ip, const void *l4_hdr, uint32_t *hash)
{
	if (ctx == NULL || ip == NULL || l4_hdr == NULL || hash == NULL)
		return -EINVAL;

	if (l4_hdr == ip + 1)
		*hash = ctx->ops->hash_12(ctx, (const uint8_t *)&ip->src_addr);
	else
		*hash = ctx->ops->hash_12_split(ctx, (const uint8_t *)&ip->src_addr, l4_hdr);

	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_thash_rss_ipv6_l4, 27.03)
int
rte_thash_rss_ipv6_l4(const struct rte_thash_rss_ctx *ctx,
	const struct rte_ipv6_hdr *ip, const void *l4_hdr, uint32_t *hash)
{
	if (ctx == NULL || ip == NULL || l4_hdr == NULL || hash == NULL)
		return -EINVAL;

	if (l4_hdr == ip + 1)
		*hash = ctx->ops->hash_36(ctx, (const uint8_t *)&ip->src_addr);
	else
		*hash = ctx->ops->hash_36_split(ctx, (const uint8_t *)&ip->src_addr, l4_hdr);

	return 0;
}
