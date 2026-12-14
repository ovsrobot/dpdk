/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016-2026 Alex Kiselev, alex at BisonRouter.com
 */

#ifndef _RTE_LPM6C_H_
#define _RTE_LPM6C_H_

/**
 * @file
 * RTE Longest Prefix Match for IPv6 with path compression (LPM6C).
 *
 * Implements a path-compressed DIR24-8(n) trie for IPv6 route lookup.
 */

#include <errno.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <rte_compat.h>
#include <rte_common.h>
#include <rte_byteorder.h>
#include <rte_branch_prediction.h>
#include <rte_memory.h>
#include <rte_vect.h>
#include <rte_ip6.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Max number of characters in LPM name. */
#define RTE_LPM6C_NAMESIZE                 32

#define RTE_LPM6C_ROOT_LEVEL_BITS                24
#define RTE_LPM6C_TBL24_NUM_ENTRIES        (1 << RTE_LPM6C_ROOT_LEVEL_BITS)
#define RTE_LPM6C_TBL8_GROUP_NUM_ENTRIES         256
#define RTE_LPM6C_TBL8_MAX_NUM_GROUPS      (1 << 21)

#define RTE_LPM6C_VALID_EXT_ENTRY_BITMASK 0xA0000000
#define RTE_LPM6C_LOOKUP_SUCCESS          0x20000000
#define RTE_LPM6C_TBL8_BITMASK            0x001FFFFF

#define RTE_LPM6C_DEPTH(x)      (((x) >> 21) & 0xFF)

#define RTE_LPM6C_ROOT_LEV_BYTES                  3
#define RTE_LPM6C_BYTE_SIZE                       8
#define RTE_LPM6C_BYTES2_SIZE                    16

#define RTE_LPM6C_UNDEF_NEXT_HOP         UINT32_MAX

/** Table entry structure shared by tbl24 and tbl8. */
struct rte_lpm6c_tbl_entry {
#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN
	/** Next hop, or tbl8 index if ext_entry is set. */
	uint32_t next_hop:	21;
	/** Rule depth, or target tbl8 level if ext_entry is set. */
	uint32_t depth	:8;
	/* Flags. */
	uint32_t valid     :1;   /**< Entry validity flag. */
	uint32_t valid_group :1; /**< Group validity flag. */
	uint32_t ext_entry :1;   /**< Set if entry points to a tbl8. */
#else
	/* Flags. */
	uint32_t ext_entry :1;   /**< Set if entry points to a tbl8. */
	uint32_t valid_group :1; /**< Group validity flag. */
	uint32_t valid     :1;   /**< Entry validity flag. */
	/** Rule depth, or target tbl8 level if ext_entry is set. */
	uint32_t depth	:8;
	/** Next hop, or tbl8 index if ext_entry is set. */
	uint32_t next_hop:	21;
#endif
};

/* Unpadded size and cache-line padding for struct rte_lpm6c_tbl8. */
#define RTE_LPM6C_TBL8_UNPADDED_SIZE \
	(RTE_IPV6_ADDR_SIZE + \
	sizeof(uint32_t) + \
	sizeof(struct rte_lpm6c_tbl_entry[RTE_LPM6C_TBL8_GROUP_NUM_ENTRIES]))

#define RTE_LPM6C_TBL8_PADDING ((RTE_CACHE_LINE_SIZE - \
	(RTE_LPM6C_TBL8_UNPADDED_SIZE % RTE_CACHE_LINE_SIZE)) % \
	RTE_CACHE_LINE_SIZE)

/** Single tbl8 node in the path-compressed trie. */
struct __rte_cache_aligned rte_lpm6c_tbl8 {
	/** Masked IPv6 prefix covered by this tbl8. */
	struct rte_ipv6_addr ip;
	/** Less-specific next hop, or RTE_LPM6C_UNDEF_NEXT_HOP. */
	uint32_t lsp_next_hop;
	/** Table entries indexed by one address byte. */
	struct rte_lpm6c_tbl_entry entries[RTE_LPM6C_TBL8_GROUP_NUM_ENTRIES];
	/** Padding to cache-line boundary. */
	uint8_t padding[RTE_LPM6C_TBL8_PADDING];
};

/** Rule entry structure. */
struct rte_lpm6c_rule {
	struct rte_ipv6_addr ip; /**< Rule IP address. */
	uint32_t next_hop; /**< Rule next hop. */
	uint8_t depth; /**< Rule depth. */
};

/** Rule hash table key. */
struct rte_lpm6c_rule_key {
	struct rte_ipv6_addr ip; /**< Rule IP address. */
	uint32_t depth; /**< Rule depth. */
};

/** Metadata header for a tbl8 node. */
struct __rte_cache_aligned rte_lpm6c_tbl8_hdr {
	/** Owner table: TBL24_IND for tbl24, else parent tbl8 index. */
	uint32_t owner_tbl_ind;
	/** Entry index in the owner table pointing to this tbl8. */
	uint32_t owner_entry_ind;

	uint32_t nb_rule; /**< Number of rules stored in this tbl8. */
	uint32_t nb_ext; /**< Number of external entries in this tbl8. */

	uint8_t depth; /**< Prefix length (bits) covered by this tbl8. */
	uint8_t lsp_depth; /**< Prefix length (bits) of less-specific rule. */
};

/**
 * LPM6C structure.
 *
 * @warning
 * @b EXPERIMENTAL: this structure is exposed in the public header to allow
 * inlining of lookup functions; its layout is not ABI-stable and may change
 * without prior notice while the API is experimental.
 */
struct rte_lpm6c {
	uint32_t max_rules;              /**< Max number of rules. */
	uint32_t used_rules;             /**< Used rules so far. */
	uint32_t number_tbl8s;           /**< Number of tbl8s to allocate. */

	uint32_t tbl8_pool_pos; /**< Current position in the free tbl8 pool. */

	/* LPM tables. */
	struct rte_hash *rules_tbl; /**< LPM rules hash table. */
	struct rte_lpm6c_tbl8_hdr *tbl8_hdrs; /**< Array of tbl8 headers. */
	uint32_t *tbl8_pool; /**< Pool of free tbl8 indexes. */

	/* LPM metadata. */
	char name[RTE_LPM6C_NAMESIZE];    /**< Name of the LPM object. */

	/** Root tbl24 table. */
	alignas(RTE_CACHE_LINE_SIZE) struct rte_lpm6c_tbl_entry
			  tbl24[RTE_LPM6C_TBL24_NUM_ENTRIES];

	alignas(RTE_CACHE_LINE_SIZE) struct rte_lpm6c_tbl8 tbl8[];
			  /**< Flexible array of tbl8 tables. */
};

/** LPM6C configuration structure. */
struct rte_lpm6c_config {
	uint32_t max_rules;      /**< Max number of rules. */
	uint32_t number_tbl8s;   /**< Number of tbl8s to allocate. */
	int flags;               /**< This field is currently unused. */
};

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Create an LPM object.
 *
 * @param name
 *   LPM object name.
 * @param socket_id
 *   NUMA socket ID for LPM table memory allocation.
 * @param config
 *   Structure containing the configuration.
 * @return
 *   Handle to LPM object on success, NULL otherwise with rte_errno set
 *   to an appropriate value. Possible rte_errno values include:
 *    - EINVAL - invalid parameter passed to function.
 *    - EEXIST - an LPM object with the same name already exists.
 *    - ENOMEM - insufficient memory to allocate the LPM object.
 */
__rte_experimental
struct rte_lpm6c *
rte_lpm6c_create(const char *name, int socket_id,
		const struct rte_lpm6c_config *config);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Find an existing LPM object and return a pointer to it.
 *
 * @param name
 *   Name of the LPM object as passed to rte_lpm6c_create().
 * @return
 *   Pointer to the LPM object, or NULL if not found with rte_errno
 *   set appropriately. Possible rte_errno values include:
 *    - ENOENT - required entry not available to return.
 */
__rte_experimental
struct rte_lpm6c *
rte_lpm6c_find_existing(const char *name);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Free an LPM object.
 *
 * @param lpm
 *   LPM object handle.
 *   If lpm is NULL, no operation is performed.
 */
__rte_experimental
void
rte_lpm6c_free(struct rte_lpm6c *lpm);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Add a rule to the LPM table.
 *
 * @param lpm
 *   LPM object handle.
 * @param ip
 *   IP of the rule to be added to the LPM table.
 * @param depth
 *   Depth of the rule to be added to the LPM table.
 * @param next_hop
 *   Next hop of the rule to be added to the LPM table (21-bit value,
 *   at most RTE_LPM6C_TBL8_BITMASK).
 * @return
 *   0 on success, negative value otherwise.
 */
__rte_experimental
int
rte_lpm6c_add(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		  uint8_t depth, uint32_t next_hop);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Check if a rule is present in the LPM table,
 * and provide its next hop if it is.
 *
 * @param lpm
 *   LPM object handle.
 * @param ip
 *   IP of the rule to be searched.
 * @param depth
 *   Depth of the rule to be searched.
 * @param next_hop
 *   Next hop of the rule (valid only if it is found).
 * @return
 *   1 if the rule exists, 0 if it does not, a negative value on failure.
 */
__rte_experimental
int
rte_lpm6c_is_rule_present(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip, uint8_t depth,
		uint32_t *next_hop);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Delete a rule from the LPM table.
 *
 * @param lpm
 *   LPM object handle.
 * @param ip
 *   IP of the rule to be deleted from the LPM table.
 * @param depth
 *   Depth of the rule to be deleted from the LPM table.
 * @return
 *   0 on success, negative value otherwise.
 */
__rte_experimental
int
rte_lpm6c_delete(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		  uint8_t depth);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Delete multiple rules from the LPM table.
 *
 * @param lpm
 *   LPM object handle.
 * @param ips
 *   Array of IPs to be deleted from the LPM table.
 * @param depths
 *   Array of depths of the rules to be deleted from the LPM table.
 * @param n
 *   Number of rules to be deleted from the LPM table.
 * @return
 *   0 on success, negative value otherwise.
 */
__rte_experimental
int
rte_lpm6c_delete_bulk_func(struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ips, const uint8_t *depths,
		unsigned int n);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Delete all rules from the LPM table.
 *
 * @param lpm
 *   LPM object handle.
 */
__rte_experimental
void
rte_lpm6c_delete_all(struct rte_lpm6c *lpm);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Return the number of free tbl8 tables.
 *
 * @param lpm
 *   LPM object handle.
 * @return
 *   Number of free tbl8 tables.
 */
__rte_experimental
uint32_t
rte_lpm6c_tbl8_available(const struct rte_lpm6c *lpm);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Return the number of tbl8 tables currently in use.
 *
 * @param lpm
 *   LPM object handle.
 * @return
 *   Number of tbl8 tables in use.
 */
__rte_experimental
uint32_t
rte_lpm6c_tbl8_in_use(const struct rte_lpm6c *lpm);

/**
 * Callback invoked for each rule by rte_lpm6c_rules_iterate_cb().
 *
 * @param cb_param
 *   Opaque user context pointer.
 * @param ip
 *   Masked IPv6 prefix of the rule.
 * @param depth
 *   Prefix length (in bits) of the rule.
 * @param next_hop
 *   Next hop associated with the rule.
 */
typedef void (*rte_lpm6c_iter_cb_t)(void *cb_param,
		const struct rte_ipv6_addr *ip, uint8_t depth,
		uint32_t next_hop);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Iterate over rules stored in the LPM table.
 *
 * @param lpm
 *   LPM object handle.
 * @param iter
 *   Iterator state; initialize to 0 before the first call.
 * @param ip
 *   Output pointer to the rule's masked IPv6 prefix.
 * @param depth
 *   Output prefix length (in bits) of the rule.
 * @param next_hop
 *   Output next hop of the rule.
 * @return
 *   Non-negative rule position on success, -ENOENT when no more rules
 *   remain, or negative error code on failure.
 */
__rte_experimental
int32_t
rte_lpm6c_rules_iterate(const struct rte_lpm6c *lpm, uint32_t *iter,
		  const struct rte_ipv6_addr **ip, uint8_t *depth, uint32_t *next_hop);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Iterate over all rules in the LPM table and invoke a callback for each.
 *
 * @param lpm
 *   LPM object handle.
 * @param cb
 *   Callback function invoked for each rule.
 * @param cb_param
 *   Opaque user context pointer passed to cb.
 */
__rte_experimental
void
rte_lpm6c_rules_iterate_cb(const struct rte_lpm6c *lpm,
		rte_lpm6c_iter_cb_t cb, void *cb_param);

/**
 * @internal
 * Read a table entry as a raw 32-bit unsigned integer.
 */
static __rte_always_inline uint32_t
__rte_lpm6c_entry(const struct rte_lpm6c_tbl_entry *entry)
{
	uint32_t entry_val;

	memcpy(&entry_val, entry, sizeof(entry_val));

	return entry_val;
}

/**
 * @internal
 * Read the root tbl24 entry indexed by the leading 3 bytes of ip.
 */
static __rte_always_inline uint32_t
__rte_lpm6c_tbl24(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip)
{
	uint32_t ind;

	memcpy(&ind, ip->a, sizeof(ind));
	ind = rte_be_to_cpu_32(ind) >> (32 - RTE_LPM6C_ROOT_LEVEL_BITS);

	return __rte_lpm6c_entry(&lpm->tbl24[ind]);
}

/**
 * @internal
 * Load 8 unaligned big-endian bytes into a host-order 64-bit integer.
 */
static __rte_always_inline uint64_t
__rte_lpm6c_ld_be64(const uint8_t *p)
{
	uint64_t v;

	memcpy(&v, p, sizeof(v));
	return rte_be_to_cpu_64(v);
}

/**
 * @internal
 * Compare the leading n bytes (1..15) of two IPv6 addresses split into
 * host-order 64-bit halves by __rte_lpm6c_ld_be64().
 *
 * @return
 *   Non-zero if the leading n bytes differ, 0 if they match.
 */
static __rte_always_inline uint64_t
__rte_lpm6c_prefix_diff(uint64_t a_hi, uint64_t a_lo, uint64_t b_hi,
		uint64_t b_lo, uint32_t n)
{
	uint64_t dh = a_hi ^ b_hi;	/* Differing bits in bytes 0..7. */

	if (n < 8)
		return dh >> (64 - 8 * n); /* Keep only the leading n bytes. */

	if (n == 8)
		return dh; /* Compare all of bytes 0..7. */

	/* Compare bytes 0..7 and the leading (n - 8) bytes of the low half. */
	return dh | ((a_lo ^ b_lo) >> (128 - 8 * n));
}

/**
 * @internal
 * Check whether the leading n bytes (1..15) of ip differ from a tbl8's
 * stored prefix (which is 16-byte aligned).
 *
 * @return
 *   true if the leading n bytes differ, false if they match.
 */
static __rte_always_inline bool
__rte_lpm6c_ip_differs(const struct rte_ipv6_addr *ip,
		const struct rte_lpm6c_tbl8 *tbl, uint32_t n)
{
#ifdef RTE_ARCH_X86
	__m128i a;
	__m128i b;
	uint32_t eq;

	static_assert(offsetof(struct rte_lpm6c_tbl8, ip) == 0 &&
			alignof(struct rte_lpm6c_tbl8) >= 16,
			"tbl8.ip must be 16-byte aligned");

	/* Compare all 16 bytes at once; bit i of eq is 1 if byte i matches. */
	a = _mm_loadu_si128((const __m128i *)(const void *)ip->a);
	b = _mm_load_si128((const __m128i *)(const void *)tbl->ip.a);
	eq = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(a, b));

	return (~eq & ((1U << n) - 1)) != 0;
#else
	return __rte_lpm6c_prefix_diff(
			__rte_lpm6c_ld_be64(&ip->a[0]),
			__rte_lpm6c_ld_be64(&ip->a[8]),
			__rte_lpm6c_ld_be64(&tbl->ip.a[0]),
			__rte_lpm6c_ld_be64(&tbl->ip.a[8]), n) != 0;
#endif
}

/**
 * @internal
 * Look up an IPv6 address in the LPM table (C implementation).
 *
 * @return
 *   -EINVAL for invalid arguments, -ENOENT on lookup miss, 0 on lookup hit.
 */
static __rte_always_inline int
__rte_lpm6c_lookup(const struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		uint32_t *next_hop)
{
	uint32_t entry_val, tbl_ind, byte_ind, level, byte;
	const struct rte_lpm6c_tbl8 *tbl;

	/* Check user input arguments. */
	if (unlikely(lpm == NULL) || (ip == NULL) || (next_hop == NULL))
		return -EINVAL;

	/* Start at the root tbl24 entry. */
	byte_ind = RTE_LPM6C_ROOT_LEV_BYTES;
	entry_val = __rte_lpm6c_tbl24(lpm, ip);

	for (;;) {
		tbl_ind = entry_val & RTE_LPM6C_TBL8_BITMASK;

		if ((entry_val & RTE_LPM6C_VALID_EXT_ENTRY_BITMASK) !=
				RTE_LPM6C_VALID_EXT_ENTRY_BITMASK) {
			*next_hop = tbl_ind;
			return (entry_val & RTE_LPM6C_LOOKUP_SUCCESS) ? 0 : -ENOENT;
		}

		/* Valid external entry: follow the link to the target tbl8. */
		level = RTE_LPM6C_DEPTH(entry_val) + RTE_LPM6C_ROOT_LEV_BYTES - 1;
		tbl = &lpm->tbl8[tbl_ind];

		if (likely(level == byte_ind)) {
			/*
			 * No levels were skipped. Index ip->a[] with byte_ind
			 * so the byte load does not depend on the entry load.
			 */
			byte = ip->a[byte_ind];
			byte_ind++;
		} else {
			/*
			 * Path compression skipped one or more levels: verify
			 * that the IP prefix matches the target tbl8 prefix.
			 * On mismatch, fall back to its less-specific rule.
			 */
			if (__rte_lpm6c_ip_differs(ip, tbl, level)) {
				if (tbl->lsp_next_hop == RTE_LPM6C_UNDEF_NEXT_HOP)
					return -ENOENT;
				*next_hop = tbl->lsp_next_hop;
				return 0;
			}
			byte = ip->a[level];
			/* Advance byte_ind past the byte indexing this tbl8. */
			byte_ind = level + 1;
		}

		/* Advance to the next table entry. */
		entry_val = __rte_lpm6c_entry(&tbl->entries[byte]);
	}
}

#if defined(RTE_ARCH_X86_64) && !defined(RTE_EXEC_ENV_WINDOWS)
/**
 * Defined when the x86-64 inline assembly lookups are enabled for this
 * target. Otherwise, rte_lpm6c_lookup() and rte_lpm6c_lookup_bulk() use
 * the C implementations.
 */
#define RTE_LPM6C_X86_64_ASM 1

/**
 * @internal
 * Bit tested on the inline assembly lookup's ent output to detect a hit.
 * Because a leaf entry is left directly in ent, this must match its valid bit.
 */
#define RTE_LPM6C_ASM_HIT                RTE_LPM6C_LOOKUP_SUCCESS

/**
 * @internal
 * Additional bitfield constants for struct rte_lpm6c_tbl_entry (as a 32-bit
 * word) needed by the inline assembly lookups: depth/level bit offset,
 * valid_group flag, and the combined flags of an external tbl8 entry.
 */
#define RTE_LPM6C_ASM_DEPTH_SHIFT        21
#define RTE_LPM6C_ASM_VALID_GROUP        0x40000000
#define RTE_LPM6C_ASM_EXT_FLAGS \
	(RTE_LPM6C_VALID_EXT_ENTRY_BITMASK | RTE_LPM6C_ASM_VALID_GROUP)

/**
 * @internal
 * Negated top 11 bits (flags and level) expected for an external entry
 * pointing to a tbl8 at the given level. Adding this to a 32-bit entry
 * yields the tbl8 index (<= RTE_LPM6C_TBL8_BITMASK) if and only if the
 * entry matches that level and has all external flags set; otherwise the
 * unsigned sum exceeds RTE_LPM6C_TBL8_BITMASK while preserving bits 0..20.
 */
#define RTE_LPM6C_ASM_NEG_TOP(level) \
	((int32_t)(0U - RTE_LPM6C_ASM_EXT_FLAGS - \
	((uint32_t)(level) << RTE_LPM6C_ASM_DEPTH_SHIFT)))

/* Internal macros for __rte_lpm6c_lookup_asm(); undefined below. */

/* Load IPv6 bytes 0..3 as a 32-bit big-endian integer (byte 0 in MSB). */
#ifdef __MOVBE__
#define __RTE_LPM6C_ASM_LOAD_IP32 \
	"movbe	(%[ip]), %k[ent]\n\t"
#else
#define __RTE_LPM6C_ASM_LOAD_IP32 \
	"mov	(%[ip]), %k[ent]\n\t" \
	"bswap	%k[ent]\n\t"
#endif

/*
 * LOAD_IP: load the 16-byte IPv6 address into an XMM register.
 * CMP_IP: compare it against tbl8.ip (ent holds lpm + tbl8_ind * tbl8_size)
 * and place a 16-bit equality mask in ind (bit i is 1 if byte i matches).
 * Uses VEX encoding when compiled with AVX enabled.
 */
#ifdef __AVX__
#define __RTE_LPM6C_ASM_LOAD_IP \
	"vmovdqu	(%[ip]), %[ipv]\n\t"
#define __RTE_LPM6C_ASM_CMP_IP \
	"vpcmpeqb	%c[tbl8_ip](%q[ent]), %[ipv], %[ipv]\n\t" \
	"vpmovmskb	%[ipv], %k[ind]\n\t"
#else
#define __RTE_LPM6C_ASM_LOAD_IP \
	"movdqu	(%[ip]), %[ipv]\n\t"
#define __RTE_LPM6C_ASM_CMP_IP \
	"pcmpeqb	%c[tbl8_ip](%q[ent]), %[ipv]\n\t" \
	"pmovmskb	%[ipv], %k[ind]\n\t"
#endif

/*
 * One unrolled trie hop to a tbl8 at level lvl using IPv6 address octet 'byte'.
 * Adds the negated expected top bits to ent: if ent targets level lvl, ind
 * receives the tbl8 index (<= ind_mask); otherwise ind exceeds ind_mask and
 * control jumps to label 8. Because byte is a constant offset, the byte load
 * does not depend on ent.
 */
#define __RTE_LPM6C_ASM_HOP(lvl, byte) \
	"lea	%c[top" #lvl "](%q[ent]), %k[ind]\n\t" \
	"cmp	%[ind_mask], %k[ind]\n\t" \
	"ja	8f\n\t" \
	"movzbl	" #byte "(%[ip]), %k[tmp]\n\t" \
	"imul	%[tbl8_size], %q[ind], %q[ind]\n\t" \
	"lea	%c[entries](%[lpm],%q[tmp],4), %q[tmp]\n\t" \
	"mov	(%q[tmp],%q[ind]), %k[ent]\n\t"
#endif /* RTE_LPM6C_X86_64_ASM */

/**
 * @internal
 * Look up an IPv6 address using x86-64 inline assembly (falling back to
 * __rte_lpm6c_lookup() on other targets).
 *
 * Matches __rte_lpm6c_lookup() on hits. On misses, *next_hop is always
 * overwritten with an unspecified value (0 where __rte_lpm6c_lookup() would
 * leave it unchanged).
 *
 * Optimizations over the compiled C lookup:
 *
 *   - Adding the negated expected top bits (see RTE_LPM6C_ASM_NEG_TOP()) and
 *     performing one unsigned compare checks whether an entry targets the
 *     immediate next tbl8 level while producing its tbl8 index.
 *
 *   - The first 4 levels are unrolled so expected top bits and IPv6 byte
 *     offsets are immediate constants with no loop counters.
 *
 *   - On skipped levels, the 16-byte prefix is compared directly against the
 *     aligned tbl8.ip memory operand with SSE and tzcnt/bsf, avoiding
 *     shift-mask construction.
 *
 *   - The asm block performs no memory writes and does not branch on leaf
 *     validity; ent and ind exit in registers and hit/miss status is decoded
 *     in C. This lets the compiler keep *next_hop in a register, fold the hit
 *     check into the caller's branch, and avoid branch mispredictions on mixed
 *     hit/miss traffic.
 *
 * Expands inline (~400 bytes per call site) using compiler-allocated
 * registers and C-derived struct offsets and bitmasks. Branch placement is
 * left to the compiler (no manual 32-byte alignment guards for the Intel JCC
 * erratum).
 *
 * @return
 *   -EINVAL for invalid arguments, -ENOENT on lookup miss, 0 on lookup hit.
 */
static __rte_always_inline int
__rte_lpm6c_lookup_asm(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip, uint32_t *next_hop)
{
	/* Check user input arguments. */
	if (unlikely(lpm == NULL) || (ip == NULL) || (next_hop == NULL))
		return -EINVAL;

#ifdef RTE_LPM6C_X86_64_ASM
	/*
	 * Register operands allocated by the compiler:
	 *   ent       current 32-bit entry (holds result flags on exit, where
	 *             RTE_LPM6C_ASM_HIT is the valid bit); during skipped-level
	 *             handling, holds lpm + tbl8_ind * tbl8_size
	 *   ind       entry minus expected top bits (tbl8 index/byte offset;
	 *             holds next_hop on exit)
	 *   top       negated expected top 11 bits for the next entry
	 *             (generic loop)
	 *   byte_ind  IPv6 byte index used for the current table (generic loop)
	 *   tmp       scratch
	 *   ipv       16-byte IPv6 address (skipped-level path only). Declared
	 *             as an output operand rather than an xmm0 clobber so the
	 *             compiler does not assume upper YMM bits were dirtied and
	 *             emit a spurious vzeroupper when compiled with AVX.
	 */
	uint64_t ent, ind, top, byte_ind, tmp;
	xmm_t ipv;

	/* tbl24 is indexed with the leading 3 bytes loaded as a 32-bit word. */
	static_assert(RTE_LPM6C_ROOT_LEVEL_BITS == 24 &&
			RTE_LPM6C_ROOT_LEV_BYTES == 3,
			"tbl24 root level must be 24 bits (3 bytes)");
	/* Table entries are 32-bit words, indexed with scale 4. */
	static_assert(sizeof(struct rte_lpm6c_tbl_entry) == 4,
			"rte_lpm6c_tbl_entry must be 4 bytes");
	/* External flags occupy the top 3 bits; ext_entry is the sign bit. */
	static_assert(RTE_LPM6C_ASM_EXT_FLAGS == 0xE0000000,
			"external flags must occupy top 3 bits");
	/* Depth/level sits below the flags and above the 21-bit index. */
	static_assert(RTE_LPM6C_DEPTH(0xFFU << RTE_LPM6C_ASM_DEPTH_SHIFT) ==
			0xFF,
			"depth shift must match RTE_LPM6C_DEPTH");
	static_assert(RTE_LPM6C_TBL8_BITMASK ==
			(1U << RTE_LPM6C_ASM_DEPTH_SHIFT) - 1,
			"tbl8 bitmask must cover low 21 bits");
	/* Leaf entries are returned in ent, so HIT must be the valid bit. */
	static_assert(RTE_LPM6C_ASM_HIT == RTE_LPM6C_LOOKUP_SUCCESS,
			"ASM hit mask must match RTE_LPM6C_LOOKUP_SUCCESS");
	static_assert(RTE_LPM6C_UNDEF_NEXT_HOP == UINT32_MAX,
			"undef next hop must be UINT32_MAX");
	/* IPv6 address fits in one XMM register; tbl8.ip is 16-byte aligned. */
	static_assert(sizeof(struct rte_ipv6_addr) == 16,
			"IPv6 address must be 16 bytes");
	static_assert((offsetof(struct rte_lpm6c, tbl8) +
			offsetof(struct rte_lpm6c_tbl8, ip)) % 16 == 0 &&
			sizeof(struct rte_lpm6c_tbl8) % 16 == 0 &&
			alignof(struct rte_lpm6c) >= 16,
			"tbl8.ip must be 16-byte aligned for SSE operands");

	asm volatile (
		/* Load the root tbl24 entry indexed by IPv6 bytes 0..2. */
		__RTE_LPM6C_ASM_LOAD_IP32
		"shr	$8, %k[ent]\n\t"
		"mov	%c[tbl24](%[lpm],%q[ent],4), %k[ent]\n\t"

		/* Unrolled hops for levels 1..4 (IPv6 bytes 3..6). */
		__RTE_LPM6C_ASM_HOP(1, 3)
		__RTE_LPM6C_ASM_HOP(2, 4)
		__RTE_LPM6C_ASM_HOP(3, 5)
		__RTE_LPM6C_ASM_HOP(4, 6)

		/* Deeper than 4 hops: continue in generic loop at level 5. */
		"mov	%[top5], %k[top]\n\t"
		"mov	$6, %k[bi]\n\t"
		"jmp	6f\n"

		/*
		 * 1: Skipped-level prefix mismatch: return the tbl8's
		 * less-specific next hop if defined, or a lookup miss.
		 */
		"1:\n\t"
		"mov	%c[tbl8_lsp](%q[ent]), %k[ind]\n\t"
		"mov	%[valid], %k[ent]\n\t"
		"cmp	$-1, %k[ind]\n\t"
		"jne	9f\n\t"
		"xor	%k[ent], %k[ent]\n\t"
		"xor	%k[ind], %k[ind]\n\t"
		"jmp	9f\n"

		/*
		 * 2: Slow path for ext_entry == 1 with valid or valid_group
		 * clear. The library never creates such entries, but we match
		 * __rte_lpm6c_lookup(): invalid entries return a leaf miss (3)
		 * and valid_group is ignored.
		 */
		"2:\n\t"
		"test	%[valid], %k[ent]\n\t"
		"jz	3f\n\t"
		"or	%[valid_group], %k[ent]\n\t"
		"jmp	5f\n"
		"3:\n\t"
		"and	%[ind_mask], %k[ind]\n\t"
		"xor	%k[ent], %k[ent]\n\t"
		"jmp	9f\n"

		/*
		 * 4: External entry whose target level != next expected level
		 * (levels were skipped). Verify that ip matches tbl8's prefix.
		 */
		"4:\n\t"
		"cmp	%[ext_flags], %k[ent]\n\t"
		"jb	2b\n"
		"5:\n\t"
		__RTE_LPM6C_ASM_LOAD_IP
		"mov	%k[ent], %k[top]\n\t"
		"and	%[ind_mask], %k[ent]\n\t"
		/* Extract flags + level (top 11 bits). */
		"shr	%[depth_shift], %k[top]\n\t"
		"imul	%[tbl8_size], %q[ent], %q[ent]\n\t"
		/* IPv6 byte index for this tbl8 (and prefix byte length). */
		"lea	%c[skip_adj](%q[top]), %k[bi]\n\t"
		/* Base (lpm + tbl8_ind * tbl8_size) for tbl8_* offsets. */
		"add	%[lpm], %q[ent]\n\t"
		/*
		 * Compare all 16 bytes at once. Inverting the 16-bit equality
		 * mask sets bits 16..31 (always non-zero), so tzcnt (bsf on
		 * pre-BMI1 CPUs) yields the first mismatching byte index (or
		 * 16 on full match).
		 */
		__RTE_LPM6C_ASM_CMP_IP
		"not	%k[ind]\n\t"
		"tzcnt	%k[ind], %k[ind]\n\t"
		"cmp	%k[bi], %k[ind]\n\t"
		"jb	1b\n\t"
		/*
		 * Address the IPv6 byte via top + skip_adj without waiting
		 * on bi.
		 */
		"movzbl	%c[skip_adj](%[ip],%q[top]), %k[tmp]\n\t"
		/* Negated expected top bits for level + 1: ~(top) << 21. */
		"not	%k[top]\n\t"
		"shl	%[depth_shift], %k[top]\n\t"
		"mov	%c[entries](%q[ent],%q[tmp],4), %k[ent]\n"

		/*
		 * 6, 7: Generic hop loop; same logic as the unrolled hops,
		 * keeping negated expected top bits in top and index in bi.
		 */
		"6:\n\t"
		"lea	(%q[ent],%q[top]), %k[ind]\n\t"
		"cmp	%[ind_mask], %k[ind]\n\t"
		"ja	8f\n"
		"7:\n\t"
		"movzbl	1(%[ip],%q[bi]), %k[tmp]\n\t"
		"imul	%[tbl8_size], %q[ind], %q[ind]\n\t"
		"inc	%k[bi]\n\t"
		"sub	%[level_one], %k[top]\n\t"
		"lea	%c[entries](%[lpm],%q[tmp],4), %q[tmp]\n\t"
		"mov	(%q[tmp],%q[ind]), %k[ent]\n\t"
		"lea	(%q[ent],%q[top]), %k[ind]\n\t"
		"cmp	%[ind_mask], %k[ind]\n\t"
		"jbe	7b\n"

		/*
		 * 8: Entry did not match the expected next level. If ext_entry
		 * (sign bit) is set, handle skipped levels at 4; otherwise it
		 * is a leaf with flags in ent and its 21-bit next hop in ind.
		 */
		"8:\n\t"
		"test	%k[ent], %k[ent]\n\t"
		"js	4b\n\t"
		"and	%[ind_mask], %k[ind]\n"
		"9:\n"
		: [ent] "=&r" (ent), [ind] "=&r" (ind), [top] "=&r" (top),
		  [bi] "=&r" (byte_ind), [tmp] "=&r" (tmp), [ipv] "=x" (ipv)
		: [lpm] "r" (lpm), [ip] "r" (ip),
		  [tbl24] "i" (offsetof(struct rte_lpm6c, tbl24)),
		  [entries] "i" (offsetof(struct rte_lpm6c, tbl8) +
				offsetof(struct rte_lpm6c_tbl8, entries)),
		  [tbl8_ip] "i" (offsetof(struct rte_lpm6c, tbl8) +
				offsetof(struct rte_lpm6c_tbl8, ip)),
		  [tbl8_lsp] "i" (offsetof(struct rte_lpm6c, tbl8) +
				offsetof(struct rte_lpm6c_tbl8, lsp_next_hop)),
		  [tbl8_size] "i" (sizeof(struct rte_lpm6c_tbl8)),
		  [ind_mask] "i" (RTE_LPM6C_TBL8_BITMASK),
		  [valid] "i" (RTE_LPM6C_LOOKUP_SUCCESS),
		  [valid_group] "i" (RTE_LPM6C_ASM_VALID_GROUP),
		  [ext_flags] "i" (RTE_LPM6C_ASM_EXT_FLAGS),
		  [depth_shift] "i" (RTE_LPM6C_ASM_DEPTH_SHIFT),
		  [level_one] "i" (1 << RTE_LPM6C_ASM_DEPTH_SHIFT),
		  /* Offset converting (flags | level) to IPv6 byte index. */
		  [skip_adj] "i" (RTE_LPM6C_ROOT_LEV_BYTES - 1 -
				(int32_t)(RTE_LPM6C_ASM_EXT_FLAGS >>
				RTE_LPM6C_ASM_DEPTH_SHIFT)),
		  [top1] "i" (RTE_LPM6C_ASM_NEG_TOP(1)),
		  [top2] "i" (RTE_LPM6C_ASM_NEG_TOP(2)),
		  [top3] "i" (RTE_LPM6C_ASM_NEG_TOP(3)),
		  [top4] "i" (RTE_LPM6C_ASM_NEG_TOP(4)),
		  [top5] "i" (RTE_LPM6C_ASM_NEG_TOP(5))
		/* Reads tables and IP only; no memory is modified. */
		: "cc", "memory");

	/* Silence unused-variable warnings for scratch output operands. */
	RTE_SET_USED(top);
	RTE_SET_USED(byte_ind);
	RTE_SET_USED(tmp);
	RTE_SET_USED(ipv);

	/*
	 * Store next_hop unconditionally and decode the hit bit in C so the
	 * compiler can avoid a conditional store and fold the check into the
	 * caller's branch.
	 */
	*next_hop = (uint32_t)ind;

	return (ent & RTE_LPM6C_ASM_HIT) ? 0 : -ENOENT;
#else
	return __rte_lpm6c_lookup(lpm, ip, next_hop);
#endif
}

#ifdef RTE_LPM6C_X86_64_ASM
#undef __RTE_LPM6C_ASM_LOAD_IP32
#undef __RTE_LPM6C_ASM_LOAD_IP
#undef __RTE_LPM6C_ASM_CMP_IP
#undef __RTE_LPM6C_ASM_HOP
#endif

/**
 * @internal
 * Bitfield helpers for __rte_lpm6c_lookup_bulk(), treating each table entry
 * as a raw 32-bit word: ext_entry is bit 31, valid external entries have all
 * three top flag bits set, and bits 21..31 ("top bits") hold (flags | level).
 */
#define RTE_LPM6C_BULK_EXT           0x80000000U
#define RTE_LPM6C_BULK_FLAGS         0xE0000000U
#define RTE_LPM6C_BULK_TOP_SHIFT     21
/** @internal Expected top 11 bits of an external entry targeting level. */
#define RTE_LPM6C_BULK_TOP(level) \
	((RTE_LPM6C_BULK_FLAGS >> RTE_LPM6C_BULK_TOP_SHIFT) + (level))
/**
 * @internal
 * Convert an entry's top 11 bits to the IPv6 byte index used to index its
 * target tbl8 (which also equals the tbl8's prefix length in bytes).
 */
#define RTE_LPM6C_BULK_BYTE_IND(top) \
	((top) - RTE_LPM6C_BULK_TOP(0) + RTE_LPM6C_ROOT_LEV_BYTES - 1)

/**
 * @internal
 * Follow an external entry (ext_entry == 1) to a tbl8 at any level for
 * __rte_lpm6c_lookup_bulk(), matching the behavior of __rte_lpm6c_lookup().
 *
 * @param lpm
 *   LPM object handle.
 * @param ip
 *   IPv6 address being looked up.
 * @param entry_val
 *   Current 32-bit table entry.
 * @param top
 *   On entry, the expected top 11 bits if no levels were skipped; updated on
 *   exit to the expected top bits for the following level.
 * @return
 *   Next 32-bit table entry. A leaf entry terminates this lane's walk,
 *   including synthetic leaves returned for invalid external entries (miss)
 *   or skipped-level prefix mismatches (less-specific next hop or miss).
 */
static __rte_always_inline uint32_t
__rte_lpm6c_bulk_hop(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip, uint32_t entry_val,
		uint32_t *top)
{
	const struct rte_lpm6c_tbl8 *tbl;
	uint32_t level, lsp_next_hop;

	/* Treat invalid external entries as leaf misses (as in C lookup). */
	if (unlikely((entry_val & RTE_LPM6C_LOOKUP_SUCCESS) == 0))
		return 0;

	level = RTE_LPM6C_DEPTH(entry_val) + RTE_LPM6C_ROOT_LEV_BYTES - 1;
	tbl = &lpm->tbl8[entry_val & RTE_LPM6C_TBL8_BITMASK];

	/*
	 * If path compression skipped levels, verify that the IP prefix
	 * matches the target tbl8's stored prefix.
	 */
	if (level != RTE_LPM6C_BULK_BYTE_IND(*top) &&
			__rte_lpm6c_ip_differs(ip, tbl, level)) {
		lsp_next_hop = tbl->lsp_next_hop;
		if (lsp_next_hop == RTE_LPM6C_UNDEF_NEXT_HOP)
			return 0;
		return lsp_next_hop | RTE_LPM6C_LOOKUP_SUCCESS;
	}

	/* Advance to the target tbl8 and update expected top bits. */
	*top = RTE_LPM6C_BULK_TOP(RTE_LPM6C_DEPTH(entry_val) + 1);

	return __rte_lpm6c_entry(&tbl->entries[ip->a[level]]);
}

/**
 * @internal
 * Fast-path step for __rte_lpm6c_lookup_bulk() when an external entry targets
 * the immediate next level; falls back to __rte_lpm6c_bulk_hop() otherwise.
 */
static __rte_always_inline uint32_t
__rte_lpm6c_bulk_step(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip, uint32_t entry_val,
		uint32_t *top)
{
	uint32_t byte;

	if (likely((entry_val >> RTE_LPM6C_BULK_TOP_SHIFT) == *top)) {
		/*
		 * No levels were skipped; no prefix check is needed. Derive
		 * the byte index from *top so the load does not depend on
		 * entry_val.
		 */
		byte = ip->a[RTE_LPM6C_BULK_BYTE_IND(*top)];
		(*top)++;

		return __rte_lpm6c_entry(&lpm->tbl8[entry_val &
				RTE_LPM6C_TBL8_BITMASK].entries[byte]);
	}

	return __rte_lpm6c_bulk_hop(lpm, ip, entry_val, top);
}

/**
 * @internal
 * Extract the next hop from a leaf entry for __rte_lpm6c_lookup_bulk(),
 * returning -1 on lookup miss.
 */
static __rte_always_inline int32_t
__rte_lpm6c_bulk_result(uint32_t entry_val)
{
	return (entry_val & RTE_LPM6C_LOOKUP_SUCCESS) ?
			(int32_t)(entry_val & RTE_LPM6C_TBL8_BITMASK) : -1;
}

/**
 * @internal
 * Look up multiple IPv6 addresses in an LPM table (C implementation).
 *
 * Processes four addresses in parallel, advancing all four one trie level
 * per step to overlap memory latencies. Any trailing addresses (when n is
 * not a multiple of four) are looked up individually.
 *
 * @return
 *   -EINVAL for invalid arguments, 0 otherwise.
 */
static inline int
__rte_lpm6c_lookup_bulk(const struct rte_lpm6c *lpm,
		  const struct rte_ipv6_addr *ips,
		  int32_t *next_hops, const unsigned int n)
{
	/* Current 32-bit table entries for the four active lanes. */
	uint32_t e0, e1, e2, e3;
	/* Expected top 11 bits for each lane's next non-skipping hop. */
	uint32_t t0, t1, t2, t3;
	uint32_t i0, i1, i2, i3;
	uint32_t next_hop;
	unsigned int i, n4;
	const struct rte_ipv6_addr *ip;
	/* End pointer for the 4-way interleaved loop. */
	const struct rte_ipv6_addr *end;
	int32_t *nh;

	/* Check user input arguments. */
	if (unlikely(lpm == NULL) || (ips == NULL) || (next_hops == NULL))
		return -EINVAL;

	n4 = n & ~3U;
	nh = next_hops;
	ip = ips;
	end = ips + n4;

	/* Verify bitfield layout assumptions used by RTE_LPM6C_BULK_*. */
	static_assert(sizeof(struct rte_lpm6c_tbl_entry) == sizeof(uint32_t),
			"rte_lpm6c_tbl_entry must be 32 bits");
	static_assert(RTE_LPM6C_VALID_EXT_ENTRY_BITMASK ==
			(RTE_LPM6C_BULK_EXT | RTE_LPM6C_LOOKUP_SUCCESS),
			"valid ext mask must match bulk ext and hit bits");
	static_assert((RTE_LPM6C_BULK_FLAGS &
			RTE_LPM6C_VALID_EXT_ENTRY_BITMASK) ==
			RTE_LPM6C_VALID_EXT_ENTRY_BITMASK,
			"bulk flags must cover valid and ext bits");
	static_assert(RTE_LPM6C_DEPTH(0xFFU << RTE_LPM6C_BULK_TOP_SHIFT) ==
			0xFF,
			"bulk top shift must match RTE_LPM6C_DEPTH");
	static_assert(RTE_LPM6C_TBL8_BITMASK ==
			(1U << RTE_LPM6C_BULK_TOP_SHIFT) - 1,
			"tbl8 bitmask must cover low 21 bits");

	for (; ip != end; ip += 4, nh += 4) {
		/* Load root tbl24 entries for all four addresses. */
		e0 = __rte_lpm6c_tbl24(lpm, &ip[0]);
		e1 = __rte_lpm6c_tbl24(lpm, &ip[1]);
		e2 = __rte_lpm6c_tbl24(lpm, &ip[2]);
		e3 = __rte_lpm6c_tbl24(lpm, &ip[3]);

		/* Without path compression, tbl24 leads to level 1 tbl8s. */
		t0 = t1 = t2 = t3 = RTE_LPM6C_BULK_TOP(1);

		/*
		 * Subtract the expected top bits of an external entry
		 * targeting level 1: matching entries yield their tbl8 index
		 * (<= BITMASK), while any other entry exceeds BITMASK.
		 */
		i0 = e0 - (RTE_LPM6C_BULK_TOP(1) << RTE_LPM6C_BULK_TOP_SHIFT);
		i1 = e1 - (RTE_LPM6C_BULK_TOP(1) << RTE_LPM6C_BULK_TOP_SHIFT);
		i2 = e2 - (RTE_LPM6C_BULK_TOP(1) << RTE_LPM6C_BULK_TOP_SHIFT);
		i3 = e3 - (RTE_LPM6C_BULK_TOP(1) << RTE_LPM6C_BULK_TOP_SHIFT);

		if ((i0 | i1 | i2 | i3) <= RTE_LPM6C_TBL8_BITMASK) {
			/*
			 * Fast path: all four lanes enter level 1 tbl8s with
			 * no skipped levels and no per-lane branches.
			 */
			e0 = __rte_lpm6c_entry(&lpm->tbl8[i0].entries[
					ip[0].a[RTE_LPM6C_ROOT_LEV_BYTES]]);
			e1 = __rte_lpm6c_entry(&lpm->tbl8[i1].entries[
					ip[1].a[RTE_LPM6C_ROOT_LEV_BYTES]]);
			e2 = __rte_lpm6c_entry(&lpm->tbl8[i2].entries[
					ip[2].a[RTE_LPM6C_ROOT_LEV_BYTES]]);
			e3 = __rte_lpm6c_entry(&lpm->tbl8[i3].entries[
					ip[3].a[RTE_LPM6C_ROOT_LEV_BYTES]]);
			t0 = t1 = t2 = t3 = RTE_LPM6C_BULK_TOP(2);
		} else if ((e0 | e1 | e2 | e3) & RTE_LPM6C_BULK_EXT) {
			/* Mixed case: follow external entries individually. */
			if (e0 & RTE_LPM6C_BULK_EXT)
				e0 = __rte_lpm6c_bulk_hop(lpm, &ip[0], e0, &t0);
			if (e1 & RTE_LPM6C_BULK_EXT)
				e1 = __rte_lpm6c_bulk_hop(lpm, &ip[1], e1, &t1);
			if (e2 & RTE_LPM6C_BULK_EXT)
				e2 = __rte_lpm6c_bulk_hop(lpm, &ip[2], e2, &t2);
			if (e3 & RTE_LPM6C_BULK_EXT)
				e3 = __rte_lpm6c_bulk_hop(lpm, &ip[3], e3, &t3);
		}

		/* Advance remaining external entries one level per step. */
		while ((e0 | e1 | e2 | e3) & RTE_LPM6C_BULK_EXT) {
			if (likely(e0 & RTE_LPM6C_BULK_EXT))
				e0 = __rte_lpm6c_bulk_step(lpm, &ip[0], e0, &t0);
			if (likely(e1 & RTE_LPM6C_BULK_EXT))
				e1 = __rte_lpm6c_bulk_step(lpm, &ip[1], e1, &t1);
			if (likely(e2 & RTE_LPM6C_BULK_EXT))
				e2 = __rte_lpm6c_bulk_step(lpm, &ip[2], e2, &t2);
			if (likely(e3 & RTE_LPM6C_BULK_EXT))
				e3 = __rte_lpm6c_bulk_step(lpm, &ip[3], e3, &t3);
		}

		nh[0] = __rte_lpm6c_bulk_result(e0);
		nh[1] = __rte_lpm6c_bulk_result(e1);
		nh[2] = __rte_lpm6c_bulk_result(e2);
		nh[3] = __rte_lpm6c_bulk_result(e3);
	}

	/* Look up the trailing 1..3 addresses individually. */
	for (i = n4; i < n; i++)
		next_hops[i] = __rte_lpm6c_lookup(lpm, &ips[i],
				&next_hop) == 0 ? (int32_t)next_hop : -1;

	return 0;
}

#ifdef RTE_LPM6C_X86_64_ASM
/*
 * Internal macros for __rte_lpm6c_lookup_bulk_asm(); undefined below.
 * Four lookups ("lanes", j = 0..3) advance together; each lane uses two
 * general-purpose registers:
 *   e  current 32-bit table entry; temporarily holds lpm + tbl8_ind * tbl8_size
 *      (base for tbl8_* displacements) during a skipped-level prefix check
 *   l  encoded level/flags metadata (LV) for the table e came from (see below)
 */

/*
 * LV encoding for an external entry targeting a tbl8:
 *   LV = ((entry + ((ROOT_LEV_BYTES - 1) << DEPTH_SHIFT)) >> DEPTH_SHIFT)
 *      = (flags << 8) + (level + ROOT_LEV_BYTES - 1)
 * Its low byte (%b[l]) is the IPv6 byte index used to index that tbl8 (and
 * also the tbl8's prefix length in bytes), incrementing by 1 per level.
 * __RTE_LPM6C_BULK_LV_MIN is LV for flags == EXT_FLAGS and level == 0; any
 * entry missing one of the three external flags produces a smaller value.
 */
#define __RTE_LPM6C_BULK_LV_ADD \
	((RTE_LPM6C_ROOT_LEV_BYTES - 1) << RTE_LPM6C_ASM_DEPTH_SHIFT)
#define __RTE_LPM6C_BULK_LV_MIN \
	((RTE_LPM6C_ASM_EXT_FLAGS >> RTE_LPM6C_ASM_DEPTH_SHIFT) + \
	RTE_LPM6C_ROOT_LEV_BYTES - 1)
#define __RTE_LPM6C_BULK_LV(e, dst) \
	"lea	%c[lv_add](%q[" #e "]), %k[" #dst "]\n\t" \
	"shr	$" RTE_STR(RTE_LPM6C_ASM_DEPTH_SHIFT) ", %k[" #dst "]\n\t"

/* Stage 0: load the root tbl24 entry indexed by IPv6 bytes 0..2. */
#ifdef __MOVBE__
#define __RTE_LPM6C_BULK_TBL24(j, e) \
	"movbe	" #j "*16(%[ip]), %k[" #e "]\n\t" \
	"shr	$8, %k[" #e "]\n\t" \
	"mov	%c[tbl24](%[lpm],%q[" #e "],4), %k[" #e "]\n\t"
#else
#define __RTE_LPM6C_BULK_TBL24(j, e) \
	"mov	" #j "*16(%[ip]), %k[" #e "]\n\t" \
	"bswap	%k[" #e "]\n\t" \
	"shr	$8, %k[" #e "]\n\t" \
	"mov	%c[tbl24](%[lpm],%q[" #e "],4), %k[" #e "]\n\t"
#endif

/*
 * Compare all 16 bytes of ip[j] against tbl8.ip (using VEX encoding under
 * AVX). Inverting the 16-bit equality mask sets bits 16..31 (non-zero), so
 * tzcnt (bsf on pre-BMI1 CPUs) puts the index of the first differing byte
 * (or 16 if all bytes match) into tmp.
 */
#ifdef __AVX__
#define __RTE_LPM6C_BULK_CMP_IP(j, e) \
	"vmovdqu	" #j "*16(%[ip]), %[ipv]\n\t" \
	"vpcmpeqb	%c[tbl8_ip](%q[" #e "]), %[ipv], %[ipv]\n\t" \
	"vpmovmskb	%[ipv], %k[tmp]\n\t" \
	"not	%k[tmp]\n\t" \
	"tzcnt	%k[tmp], %k[tmp]\n\t"
#else
#define __RTE_LPM6C_BULK_CMP_IP(j, e) \
	"movdqu	" #j "*16(%[ip]), %[ipv]\n\t" \
	"pcmpeqb	%c[tbl8_ip](%q[" #e "]), %[ipv]\n\t" \
	"pmovmskb	%[ipv], %k[tmp]\n\t" \
	"not	%k[tmp]\n\t" \
	"tzcnt	%k[tmp], %k[tmp]\n\t"
#endif

/*
 * Stage 1, fast path (line A): follow an external entry targeting level 1
 * using IPv6 byte 3 with no skipped-level check. Adding top1 yields the tbl8
 * index (<= ind_mask) on match; any other entry exceeds ind_mask and branches
 * to out to resume in the general path (line B).
 */
#define __RTE_LPM6C_BULK_A(j, e, l, out) \
	"lea	%c[top1](%q[" #e "]), %k[" #l "]\n\t" \
	"cmp	%[ind_mask], %k[" #l "]\n\t" \
	"ja	" out "\n\t" \
	"movzbl	" #j "*16+3(%[ip]), %k[tmp]\n\t" \
	"imul	%[tbl8_size], %q[" #l "], %q[" #l "]\n\t" \
	"lea	%c[entries](%[lpm],%q[tmp],4), %q[tmp]\n\t" \
	"mov	(%q[tmp],%q[" #l "]), %k[" #e "]\n\t"

/*
 * Stage 1, general path (line B, label 3j): follow an external entry to a
 * tbl8 at any level. Verifies the prefix whenever levels were skipped
 * (level != 1), falling back to the tbl8's less-specific rule at 12j on
 * mismatch. Entries with LV < lv_min branch to leaf unchanged (leaves are
 * already final; unusual external entries are handled in the main loop).
 */
#define __RTE_LPM6C_BULK_B(j, e, l, leaf) \
	"3" #j ":\n\t" \
	__RTE_LPM6C_BULK_LV(e, l) \
	"cmp	%[lv_min], %k[" #l "]\n\t" \
	"jb	" leaf "\n\t" \
	"and	%[ind_mask], %k[" #e "]\n\t" \
	"imul	%[tbl8_size], %q[" #e "], %q[" #e "]\n\t" \
	"add	%[lpm], %q[" #e "]\n\t" \
	"cmp	$%c[lv_min]+1, %k[" #l "]\n\t" \
	"je	11" #j "f\n\t" \
	__RTE_LPM6C_BULK_CMP_IP(j, e) \
	"cmp	%b[" #l "], %b[tmp]\n\t" \
	"jb	12" #j "f\n" \
	"11" #j ":\n\t" \
	"movzbl	%c[ip_adj]+" #j "*16(%[ip],%q[" #l "]), %k[tmp]\n\t" \
	"mov	%c[entries](%q[" #e "],%q[tmp],4), %k[" #e "]\n" \
	"1" #j ":\n\t"

/*
 * One lane step in the main loop: skip leaves (ext_entry == 0), follow an
 * external entry targeting the immediate next level inline, and divert
 * skipped levels or unusual flags out of line to 5j.
 */
#define __RTE_LPM6C_BULK_NEXT(j, e, l) \
	"test	%k[" #e "], %k[" #e "]\n\t" \
	"jns	2" #j "f\n\t" \
	"inc	%k[" #l "]\n\t" \
	__RTE_LPM6C_BULK_LV(e, tmp) \
	"cmp	%k[" #l "], %k[tmp]\n\t" \
	"jne	5" #j "f\n\t" \
	"and	%[ind_mask], %k[" #e "]\n\t" \
	"movzbl	%c[ip_adj]+" #j "*16(%[ip],%q[" #l "]), %k[tmp]\n\t" \
	"imul	%[tbl8_size], %q[" #e "], %q[" #e "]\n\t" \
	"lea	%c[entries](%[lpm],%q[tmp],4), %q[tmp]\n\t" \
	"mov	(%q[tmp],%q[" #e "]), %k[" #e "]\n" \
	"2" #j ":\n\t"

/*
 * Branchlessly decode a leaf entry and store it to nh[j]: masking keeps
 * (valid | next_hop), subtracting valid yields next_hop (>= 0) on hit or a
 * negative value on miss, and cmovs replaces negative results with -1.
 */
#define __RTE_LPM6C_BULK_RESULT(j, e) \
	"and	%[leaf_mask], %k[" #e "]\n\t" \
	"sub	%[valid], %k[" #e "]\n\t" \
	"cmovs	%k[miss], %k[" #e "]\n\t" \
	"mov	%k[" #e "], " #j "*4(%[nh])\n\t"

/* Advance to the next batch of four addresses, or exit at label 9. */
#define __RTE_LPM6C_BULK_ADVANCE \
	"add	$64, %[ip]\n\t" \
	"add	$16, %[nh]\n\t" \
	"cmp	%[end], %[ip]\n\t" \
	"jne	1b\n\t" \
	"jmp	9f\n"

/* Set the sign flag if any of the four lanes still holds an external entry. */
#define __RTE_LPM6C_BULK_ANY_EXT \
	"mov	%k[e0], %k[tmp]\n\t" \
	"or	%k[e1], %k[tmp]\n\t" \
	"or	%k[e2], %k[tmp]\n\t" \
	"or	%k[e3], %k[tmp]\n\t"

/*
 * Skipped-level prefix mismatch handler: load tbl8.lsp_next_hop and turn it
 * into a synthetic leaf (valid if <= RTE_LPM6C_TBL8_BITMASK, invalid/0 if
 * RTE_LPM6C_UNDEF_NEXT_HOP == UINT32_MAX), then resume at back##j. Valid next
 * hops have bit 31 clear while UNDEF_NEXT_HOP has bit 31 set, so ORing valid
 * (bit 29) sets SF iff lsp_next_hop is undefined.
 */
#define __RTE_LPM6C_BULK_LSP(lbl, j, e, back) \
	lbl #j ":\n\t" \
	"mov	%c[tbl8_lsp](%q[" #e "]), %k[" #e "]\n\t" \
	"xor	%k[tmp], %k[tmp]\n\t" \
	"or	%[valid], %k[" #e "]\n\t" \
	"cmovs	%k[tmp], %k[" #e "]\n\t" \
	"jmp	" back #j "b\n"

/*
 * Out-of-line slow paths for lane j (skipped levels, unusual flags, LSP):
 *  - 5j: loop slow path; tmp holds LV of an entry that did not match the next
 *    consecutive level: skipped levels (4j) or unusual external flags (7j).
 *  - 7j: slow path for ext_entry == 1 with valid or valid_group clear. The
 *    library never creates such entries, but we match the C lookup: invalid
 *    entries become leaf misses (15j); valid_group is ignored.
 */
#define __RTE_LPM6C_BULK_REST(j, e, l) \
	__RTE_LPM6C_BULK_LSP("12", j, e, "1") \
	"5" #j ":\n\t" \
	"cmp	%[lv_min], %k[tmp]\n\t" \
	"jb	7" #j "f\n\t" \
	"mov	%k[tmp], %k[" #l "]\n" \
	"4" #j ":\n\t" \
	"and	%[ind_mask], %k[" #e "]\n\t" \
	"imul	%[tbl8_size], %q[" #e "], %q[" #e "]\n\t" \
	"add	%[lpm], %q[" #e "]\n\t" \
	__RTE_LPM6C_BULK_CMP_IP(j, e) \
	"cmp	%b[" #l "], %b[tmp]\n\t" \
	"jb	8" #j "f\n\t" \
	"movzbl	%c[ip_adj]+" #j "*16(%[ip],%q[" #l "]), %k[tmp]\n\t" \
	"mov	%c[entries](%q[" #e "],%q[tmp],4), %k[" #e "]\n\t" \
	"jmp	2" #j "b\n" \
	"7" #j ":\n\t" \
	"test	%[valid], %k[" #e "]\n\t" \
	"jz	15" #j "f\n\t" \
	__RTE_LPM6C_BULK_LV(e, l) \
	"or	$%c[lv_min]-%c[lv_byte0], %k[" #l "]\n\t" \
	"jmp	4" #j "b\n" \
	"15" #j ":\n\t" \
	"xor	%k[" #e "], %k[" #e "]\n\t" \
	"jmp	2" #j "b\n" \
	__RTE_LPM6C_BULK_LSP("8", j, e, "2")
#endif /* RTE_LPM6C_X86_64_ASM */

/**
 * @internal
 * Look up multiple IPv6 addresses in an LPM table using inline assembly.
 *
 * Produces the same results as __rte_lpm6c_lookup_bulk(). On x86-64
 * non-Windows targets (when RTE_LPM6C_X86_64_ASM is defined), this
 * expands a 4-way interleaved inline assembly lookup (~2 KB of code) that
 * advances four addresses one trie level per stage so independent memory
 * loads overlap; individual lanes diverge only when their paths differ (such
 * as skipped levels or early leaves). On other targets it falls back to
 * __rte_lpm6c_lookup_bulk().
 *
 * @return
 *   -EINVAL for invalid arguments, 0 otherwise.
 */
static inline int
__rte_lpm6c_lookup_bulk_asm(const struct rte_lpm6c *lpm,
		  const struct rte_ipv6_addr *ips,
		  int32_t *next_hops, const unsigned int n)
{
#ifdef RTE_LPM6C_X86_64_ASM
	/*
	 * Register operands allocated by the compiler:
	 *   e0..e3, l0..l3  entry and LV state for the four active lanes
	 *   tmp             scratch
	 *   ipv             16-byte IPv6 address (skipped-level path only);
	 *                   declared as an operand rather than an xmm clobber
	 *                   to avoid spurious vzeroupper under AVX
	 *   ip, nh          current batch pointers
	 *   lpm, miss       LPM table base and -1 (miss sentinel)
	 * This uses 13 of the 15 general-purpose registers (excluding rsp);
	 * end is passed as a memory operand so compilation succeeds even when
	 * frame pointers are enabled (reserving rbp).
	 */
	const unsigned int n4 = n & ~3U;
	const struct rte_ipv6_addr *ip, *end;
	uint64_t e0, e1, e2, e3, l0, l1, l2, l3, tmp;
	uint32_t next_hop;
	int32_t *nh;
	unsigned int i;
	xmm_t ipv;

	/* Check user input arguments. */
	if (unlikely(lpm == NULL) || (ips == NULL) || (next_hops == NULL))
		return -EINVAL;

	/* tbl24 is indexed with the leading 3 bytes loaded as a 32-bit word. */
	static_assert(RTE_LPM6C_ROOT_LEVEL_BITS == 24 &&
			RTE_LPM6C_ROOT_LEV_BYTES == 3,
			"tbl24 root level must be 24 bits (3 bytes)");
	/* Table entries are 32-bit words, indexed with scale 4. */
	static_assert(sizeof(struct rte_lpm6c_tbl_entry) == 4,
			"rte_lpm6c_tbl_entry must be 4 bytes");
	/* External flags occupy the top 3 bits; ext_entry is the sign bit. */
	static_assert(RTE_LPM6C_ASM_EXT_FLAGS == 0xE0000000,
			"external flags must occupy top 3 bits");
	static_assert(RTE_LPM6C_LOOKUP_SUCCESS == 0x20000000,
			"lookup success bit must be 0x20000000");
	/* Depth/level sits below the flags and above the 21-bit index. */
	static_assert(RTE_LPM6C_DEPTH(0xFFU << RTE_LPM6C_ASM_DEPTH_SHIFT) ==
			0xFF,
			"depth shift must match RTE_LPM6C_DEPTH");
	static_assert(RTE_LPM6C_TBL8_BITMASK ==
			(1U << RTE_LPM6C_ASM_DEPTH_SHIFT) - 1,
			"tbl8 bitmask must cover low 21 bits");
	/* Low byte of LV must equal the IPv6 byte index for the table level. */
	static_assert((__RTE_LPM6C_BULK_LV_MIN & 0xFF) ==
			RTE_LPM6C_ROOT_LEV_BYTES - 1,
			"bulk LV min low byte must match root level bytes - 1");
	static_assert(RTE_LPM6C_UNDEF_NEXT_HOP == UINT32_MAX,
			"undef next hop must be UINT32_MAX");
	/* Batch strides are 4 * 16 B for ips and 4 * 4 B for next_hops. */
	static_assert(sizeof(struct rte_ipv6_addr) == 16 &&
			sizeof(*next_hops) == 4,
			"bulk strides must be 16 B for ips and 4 B for hops");
	/* tbl8.ip must be 16-byte aligned for SSE memory operands. */
	static_assert((offsetof(struct rte_lpm6c, tbl8) +
			offsetof(struct rte_lpm6c_tbl8, ip)) % 16 == 0 &&
			sizeof(struct rte_lpm6c_tbl8) % 16 == 0 &&
			alignof(struct rte_lpm6c) >= 16,
			"tbl8.ip must be 16-byte aligned for SSE operands");

	ip = ips;
	end = ips + n4;
	nh = next_hops;

	if (n4 != 0) {
		asm volatile (
			/* 1: Batch loop over four IPv6 addresses. */
			"1:\n\t"
			__RTE_LPM6C_BULK_TBL24(0, e0)
			__RTE_LPM6C_BULK_TBL24(1, e1)
			__RTE_LPM6C_BULK_TBL24(2, e2)
			__RTE_LPM6C_BULK_TBL24(3, e3)

			/*
			 * Stage 1, line A (fast path): assume all four lanes
			 * enter level 1 tbl8s. On the first lane that does
			 * not, initialize LV for earlier lanes (61..63) and
			 * hand off to line B (30..33).
			 */
			__RTE_LPM6C_BULK_A(0, e0, l0, "30f")
			__RTE_LPM6C_BULK_A(1, e1, l1, "61f")
			__RTE_LPM6C_BULK_A(2, e2, l2, "62f")
			__RTE_LPM6C_BULK_A(3, e3, l3, "63f")
			__RTE_LPM6C_BULK_ANY_EXT
			"js	5f\n"

			/* 3: All four lanes have reached leaf entries. */
			"3:\n\t"
			__RTE_LPM6C_BULK_RESULT(0, e0)
			__RTE_LPM6C_BULK_RESULT(1, e1)
			__RTE_LPM6C_BULK_RESULT(2, e2)
			__RTE_LPM6C_BULK_RESULT(3, e3)
			__RTE_LPM6C_BULK_ADVANCE

			/*
			 * 5, 61..63: Record level 1 LV for lanes that already
			 * completed line A before entering the loop (2) or
			 * line B (31..33).
			 */
			"5:\n\t"
			"mov	$%c[lv_min]+1, %k[l0]\n\t"
			"mov	$%c[lv_min]+1, %k[l1]\n\t"
			"mov	$%c[lv_min]+1, %k[l2]\n\t"
			"mov	$%c[lv_min]+1, %k[l3]\n\t"
			"jmp	2f\n"
			"61:\n\t"
			"mov	$%c[lv_min]+1, %k[l0]\n\t"
			"jmp	31f\n"
			"62:\n\t"
			"mov	$%c[lv_min]+1, %k[l0]\n\t"
			"mov	$%c[lv_min]+1, %k[l1]\n\t"
			"jmp	32f\n"
			"63:\n\t"
			"mov	$%c[lv_min]+1, %k[l0]\n\t"
			"mov	$%c[lv_min]+1, %k[l1]\n\t"
			"mov	$%c[lv_min]+1, %k[l2]\n\t"
			"jmp	33f\n"

			/*
			 * 60: Lane 0's tbl24 entry is not a normal external
			 * entry. If none of the four lanes has ext_entry set,
			 * all four are tbl24 leaves; jump straight to 3.
			 */
			"60:\n\t"
			__RTE_LPM6C_BULK_ANY_EXT
			"js	10f\n\t"
			"jmp	3b\n"

			/* Stage 1, line B (general path): any tbl8 level. */
			__RTE_LPM6C_BULK_B(0, e0, l0, "60b")
			__RTE_LPM6C_BULK_B(1, e1, l1, "11f")
			__RTE_LPM6C_BULK_B(2, e2, l2, "12f")
			__RTE_LPM6C_BULK_B(3, e3, l3, "13f")

			/* 2: Main loop, one level per stage until done. */
			"2:\n\t"
			__RTE_LPM6C_BULK_NEXT(0, e0, l0)
			__RTE_LPM6C_BULK_NEXT(1, e1, l1)
			__RTE_LPM6C_BULK_NEXT(2, e2, l2)
			__RTE_LPM6C_BULK_NEXT(3, e3, l3)
			__RTE_LPM6C_BULK_ANY_EXT
			"js	2b\n\t"
			__RTE_LPM6C_BULK_RESULT(0, e0)
			__RTE_LPM6C_BULK_RESULT(1, e1)
			__RTE_LPM6C_BULK_RESULT(2, e2)
			__RTE_LPM6C_BULK_RESULT(3, e3)
			__RTE_LPM6C_BULK_ADVANCE

			__RTE_LPM6C_BULK_REST(0, e0, l0)
			__RTE_LPM6C_BULK_REST(1, e1, l1)
			__RTE_LPM6C_BULK_REST(2, e2, l2)
			__RTE_LPM6C_BULK_REST(3, e3, l3)
			"9:\n"
			: [e0] "=&r" (e0), [e1] "=&r" (e1), [e2] "=&r" (e2),
			  [e3] "=&r" (e3), [l0] "=&r" (l0), [l1] "=&r" (l1),
			  [l2] "=&r" (l2), [l3] "=&r" (l3), [tmp] "=&r" (tmp),
			  [ipv] "=&x" (ipv), [ip] "+&r" (ip), [nh] "+&r" (nh)
			: [lpm] "r" (lpm), [end] "m" (end),
			  [miss] "r" (UINT32_MAX),
			  [tbl24] "i" (offsetof(struct rte_lpm6c, tbl24)),
			  [entries] "i" (offsetof(struct rte_lpm6c, tbl8) +
				offsetof(struct rte_lpm6c_tbl8, entries)),
			  [tbl8_ip] "i" (offsetof(struct rte_lpm6c, tbl8) +
				offsetof(struct rte_lpm6c_tbl8, ip)),
			  [tbl8_lsp] "i" (offsetof(struct rte_lpm6c, tbl8) +
				offsetof(struct rte_lpm6c_tbl8, lsp_next_hop)),
			  [tbl8_size] "i" (sizeof(struct rte_lpm6c_tbl8)),
			  [ind_mask] "i" (RTE_LPM6C_TBL8_BITMASK),
			  [leaf_mask] "i" (RTE_LPM6C_TBL8_BITMASK |
				RTE_LPM6C_LOOKUP_SUCCESS),
			  [valid] "i" (RTE_LPM6C_LOOKUP_SUCCESS),
			  [top1] "i" (RTE_LPM6C_ASM_NEG_TOP(1)),
			  [lv_add] "i" (__RTE_LPM6C_BULK_LV_ADD),
			  [lv_min] "i" (__RTE_LPM6C_BULK_LV_MIN),
			  [lv_byte0] "i" (RTE_LPM6C_ROOT_LEV_BYTES - 1),
			  /* Displacement converting LV to IPv6 byte index. */
			  [ip_adj] "i" (-(int32_t)(RTE_LPM6C_ASM_EXT_FLAGS >>
				RTE_LPM6C_ASM_DEPTH_SHIFT))
			/* Reads tables and ips; writes next_hops. */
			: "cc", "memory");

		/* Silence unused warnings for scratch output operands. */
		RTE_SET_USED(e0);
		RTE_SET_USED(e1);
		RTE_SET_USED(e2);
		RTE_SET_USED(e3);
		RTE_SET_USED(l0);
		RTE_SET_USED(l1);
		RTE_SET_USED(l2);
		RTE_SET_USED(l3);
		RTE_SET_USED(tmp);
		RTE_SET_USED(ipv);
		RTE_SET_USED(ip);
		RTE_SET_USED(nh);
	}

	/* Look up the trailing 1..3 addresses individually. */
	for (i = n4; i < n; i++)
		next_hops[i] = __rte_lpm6c_lookup_asm(lpm, &ips[i],
				&next_hop) == 0 ? (int32_t)next_hop : -1;

	return 0;
#else
	return __rte_lpm6c_lookup_bulk(lpm, ips, next_hops, n);
#endif
}

#ifdef RTE_LPM6C_X86_64_ASM
#undef __RTE_LPM6C_BULK_LV_ADD
#undef __RTE_LPM6C_BULK_LV_MIN
#undef __RTE_LPM6C_BULK_LV
#undef __RTE_LPM6C_BULK_TBL24
#undef __RTE_LPM6C_BULK_CMP_IP
#undef __RTE_LPM6C_BULK_A
#undef __RTE_LPM6C_BULK_B
#undef __RTE_LPM6C_BULK_NEXT
#undef __RTE_LPM6C_BULK_RESULT
#undef __RTE_LPM6C_BULK_ADVANCE
#undef __RTE_LPM6C_BULK_ANY_EXT
#undef __RTE_LPM6C_BULK_LSP
#undef __RTE_LPM6C_BULK_REST
#endif

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Return the number of rules currently stored in the LPM table.
 *
 * @param lpm
 *   LPM object handle.
 * @return
 *   Number of active rules.
 */
__rte_experimental
uint32_t
rte_lpm6c_used_rules(const struct rte_lpm6c *lpm);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Look up an IPv6 address in the LPM table.
 *
 * @param lpm
 *   LPM object handle.
 * @param ip
 *   IPv6 address to look up in the LPM table.
 * @param next_hop
 *   Next hop of the most specific matching rule (valid on lookup hit only;
 *   may be overwritten with an unspecified value on lookup miss).
 * @return
 *   -EINVAL for invalid arguments, -ENOENT on lookup miss, 0 on lookup hit.
 */
__rte_experimental
static inline int
rte_lpm6c_lookup(const struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		uint32_t *next_hop)
{
#ifdef RTE_LPM6C_X86_64_ASM
	return __rte_lpm6c_lookup_asm(lpm, ip, next_hop);
#else
	return __rte_lpm6c_lookup(lpm, ip, next_hop);
#endif
}

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Look up multiple IPv6 addresses in an LPM table.
 *
 * Processes four addresses in parallel, advancing all four one trie level
 * per step to overlap memory latencies. Any trailing addresses (when n is
 * not a multiple of four) are looked up individually.
 *
 * @param lpm
 *   LPM object handle.
 * @param ips
 *   Array of IPv6 addresses to look up in the LPM table.
 * @param next_hops
 *   Output array of 32-bit signed integers; each entry receives the next hop
 *   of the most specific matching rule on hit, or -1 on lookup miss.
 * @param n
 *   Number of elements in the ips and next_hops arrays.
 * @return
 *   -EINVAL for invalid arguments, 0 otherwise.
 */
__rte_experimental
static inline int
rte_lpm6c_lookup_bulk(const struct rte_lpm6c *lpm,
		  const struct rte_ipv6_addr *ips,
		  int32_t *next_hops, const unsigned int n)
{
#ifdef RTE_LPM6C_X86_64_ASM
	return __rte_lpm6c_lookup_bulk_asm(lpm, ips, next_hops, n);
#else
	return __rte_lpm6c_lookup_bulk(lpm, ips, next_hops, n);
#endif
}

#ifdef __cplusplus
}
#endif

#endif
