/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#ifndef RTE_THASH_RSS_H
#define RTE_THASH_RSS_H

/**
 * @file
 *
 * RSS hash calculation using the fastest implementation available.
 */

#include <stdint.h>

#include <rte_compat.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque context for RSS hash calculation. */
struct rte_thash_rss_ctx;

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Create an RSS hash context.
 *
 * The context selects the fastest available implementation,
 * subject to the maximum SIMD bitwidth configured in EAL.
 * A context is local to the process that creates it and must not be shared
 * with other processes.
 *
 * @param key
 *  Pointer to the RSS hash key, as programmed into the NIC.
 * @param key_len
 *  Length of the key in bytes. Must be at least 40 bytes.
 *  Bytes beyond the first 40 are ignored.
 * @param flags
 *  Reserved for future use; must be zero.
 * @return
 *  Pointer to the new context on success.
 *  NULL on error, with rte_errno set to EINVAL for invalid parameters
 *  or ENOMEM if memory allocation failed.
 */
__rte_experimental
struct rte_thash_rss_ctx *
rte_thash_rss_ctx_create(const uint8_t *key, uint32_t key_len, uint64_t flags);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Free an RSS hash context.
 *
 * @param ctx
 *  Context to free. If NULL, no operation is performed.
 */
__rte_experimental
void
rte_thash_rss_ctx_free(struct rte_thash_rss_ctx *ctx);

#ifdef __cplusplus
}
#endif

#endif /* RTE_THASH_RSS_H */
