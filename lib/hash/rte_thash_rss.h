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
#include <rte_ip.h>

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

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Calculate an RSS hash over the source and destination IPv4 addresses.
 *
 * @param ctx
 *  RSS hash context.
 * @param ip
 *  Pointer to a complete fixed IPv4 header structure.
 * @param hash
 *  Location to store the calculated hash.
 * @return
 *  0 on success, or -EINVAL for invalid parameters.
 */
__rte_experimental
int
rte_thash_rss_ipv4_l3(const struct rte_thash_rss_ctx *ctx,
	const struct rte_ipv4_hdr *ip, uint32_t *hash);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Calculate an RSS hash over the IPv4 addresses and TCP or UDP ports.
 *
 * @param ctx
 *  RSS hash context.
 * @param ip
 *  Pointer to a complete fixed IPv4 header structure.
 * @param l4_hdr
 *  Pointer to at least the first 4 bytes of the TCP or UDP header.
 *  The caller must ensure that L4 hashing is appropriate for the packet.
 * @param hash
 *  Location to store the calculated hash.
 * @return
 *  0 on success, or -EINVAL for invalid parameters.
 */
__rte_experimental
int
rte_thash_rss_ipv4_l4(const struct rte_thash_rss_ctx *ctx,
	const struct rte_ipv4_hdr *ip, const void *l4_hdr, uint32_t *hash);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Calculate an RSS hash over the source and destination IPv6 addresses.
 *
 * @param ctx
 *  RSS hash context.
 * @param ip
 *  Pointer to a complete IPv6 header structure.
 * @param hash
 *  Location to store the calculated hash.
 * @return
 *  0 on success, or -EINVAL for invalid parameters.
 */
__rte_experimental
int
rte_thash_rss_ipv6_l3(const struct rte_thash_rss_ctx *ctx,
	const struct rte_ipv6_hdr *ip, uint32_t *hash);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Calculate an RSS hash over the IPv6 addresses and TCP or UDP ports.
 *
 * @param ctx
 *  RSS hash context.
 * @param ip
 *  Pointer to a complete IPv6 header structure.
 * @param l4_hdr
 *  Pointer to at least the first 4 bytes of the TCP or UDP header.
 *  The caller must ensure that L4 hashing is appropriate for the packet.
 * @param hash
 *  Location to store the calculated hash.
 * @return
 *  0 on success, or -EINVAL for invalid parameters.
 */
__rte_experimental
int
rte_thash_rss_ipv6_l4(const struct rte_thash_rss_ctx *ctx,
	const struct rte_ipv6_hdr *ip, const void *l4_hdr, uint32_t *hash);

#ifdef __cplusplus
}
#endif

#endif /* RTE_THASH_RSS_H */
