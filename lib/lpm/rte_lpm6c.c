/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016-2026 Alex Kiselev, alex at BisonRouter.com
 */

#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#include <sys/queue.h>

#include <eal_export.h>
#include <rte_log.h>
#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_debug.h>
#include <rte_memory.h>
#include <rte_malloc.h>
#include <rte_eal_memconfig.h>
#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_tailq.h>
#include <rte_ip6.h>
#include "lpm_log.h"
#include "rte_lpm6c.h"

#define RULE_HASH_TABLE_EXTRA_SPACE              64
#define TBL24_IND                        UINT32_MAX

#define RTE_LPM6C_ROOT_TBL_IND(ip) ( \
		((uint32_t)(ip)->a[0] << RTE_LPM6C_BYTES2_SIZE) | \
		((uint32_t)(ip)->a[1] << RTE_LPM6C_BYTE_SIZE) | (ip)->a[2])

#define lpm6_tbl8_ind next_hop

enum valid_flag {
	INVALID = 0,
	VALID
};

TAILQ_HEAD(rte_lpm6c_list, rte_tailq_entry);

static struct rte_tailq_elem rte_lpm6c_tailq = {
	.name = "RTE_LPM6C",
};
EAL_REGISTER_TAILQ(rte_lpm6c_tailq)

/*
 * Convert a bit depth (1..8) to a one-byte mask (e.g., 4 -> 0xF0).
 */
static uint8_t __rte_pure
depth_to_mask_1b(uint8_t depth)
{
	/*
	 * Start with the MSB set and arithmetic right-shift to fill the
	 * leading depth bits with 1s.
	 */
	return (signed char)0x80 >> (depth - 1);
}

/*
 * Hash function for the rte_hash table storing LPM6C rules.
 */
static inline uint32_t
rule_hash(const void *data, __rte_unused uint32_t data_len,
		  uint32_t init_val)
{
	return rte_jhash(data, sizeof(struct rte_lpm6c_rule_key), init_val);
}

/*
 * Initialize the pool of free tbl8 indexes.
 */
static void
tbl8_pool_init(struct rte_lpm6c *lpm)
{
	uint32_t i;

	/* Populate the pool with all tbl8 indexes. */
	for (i = 0; i < lpm->number_tbl8s; i++)
		lpm->tbl8_pool[i] = i;

	lpm->tbl8_pool_pos = 0;
}

/*
 * Allocate a free tbl8 index from the pool.
 */
static inline int
tbl8_get(struct rte_lpm6c *lpm, uint32_t *tbl8_ind)
{
	if (lpm->tbl8_pool_pos == lpm->number_tbl8s)
		/* No free tbl8 available. */
		return -ENOSPC;

	/* Pop the next free index. */
	*tbl8_ind = lpm->tbl8_pool[lpm->tbl8_pool_pos++];
	return 0;
}

/*
 * Return a tbl8 index to the free pool.
 */
static inline int
tbl8_put(struct rte_lpm6c *lpm, uint32_t tbl8_ind)
{
	if (lpm->tbl8_pool_pos == 0)
		/* Pool is already full. */
		return -ENOSPC;

	lpm->tbl8_pool[--lpm->tbl8_pool_pos] = tbl8_ind;
	return 0;
}

/*
 * Initialize a rule key. The caller must pass an already-masked IP address.
 */
static inline void
rule_key_init(struct rte_lpm6c_rule_key *key, const struct rte_ipv6_addr *ip,
		  uint8_t depth)
{
	key->ip = *ip;
	key->depth = depth;
}

/*
 * Allocate and initialize an LPM6C object.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_create, 27.03)
struct rte_lpm6c *
rte_lpm6c_create(const char *name, int socket_id,
		const struct rte_lpm6c_config *config)
{
	char mem_name[RTE_LPM6C_NAMESIZE + 4];
	char hash_name[RTE_HASH_NAMESIZE];
	struct rte_lpm6c *lpm;
	struct rte_lpm6c *existing;
	struct rte_tailq_entry *te;
	struct rte_tailq_entry *cur;
	uint64_t mem_size, hash_entries;
	size_t name_len;
	struct rte_lpm6c_list *lpm_list;
	struct rte_hash *rules_tbl;
	uint32_t *tbl8_pool;
	struct rte_lpm6c_tbl8_hdr *tbl8_hdrs;
	int ret;

	lpm = NULL;
	te = NULL;
	rules_tbl = NULL;
	tbl8_pool = NULL;
	tbl8_hdrs = NULL;
	lpm_list = RTE_TAILQ_CAST(rte_lpm6c_tailq.head, rte_lpm6c_list);

	static_assert(sizeof(struct rte_lpm6c_tbl_entry) == sizeof(uint32_t),
			"rte_lpm6c_tbl_entry must be 32 bits");

	/* Check user arguments. */
	if (name == NULL || (socket_id != SOCKET_ID_ANY && socket_id < 0) ||
			config == NULL || config->max_rules == 0 ||
			config->number_tbl8s == 0 ||
			config->number_tbl8s > RTE_LPM6C_TBL8_MAX_NUM_GROUPS) {
		rte_errno = EINVAL;
		return NULL;
	}

	name_len = strnlen(name, RTE_LPM6C_NAMESIZE);
	if (name_len >= RTE_LPM6C_NAMESIZE) {
		rte_errno = EINVAL;
		return NULL;
	}

	/* Compute hash table size in 64-bit integer math and bound check. */
	hash_entries = (uint64_t)config->max_rules +
			(uint64_t)config->max_rules / 5 +
			RULE_HASH_TABLE_EXTRA_SPACE;
	if (hash_entries > RTE_HASH_ENTRIES_MAX) {
		rte_errno = EINVAL;
		return NULL;
	}

	/* Fast duplicate-name check before performing heavy allocations. */
	rte_mcfg_tailq_read_lock();
	TAILQ_FOREACH(cur, lpm_list, next) {
		existing = (struct rte_lpm6c *)cur->data;
		if (strncmp(name, existing->name, RTE_LPM6C_NAMESIZE) == 0)
			break;
	}
	rte_mcfg_tailq_read_unlock();
	if (cur != NULL) {
		rte_errno = EEXIST;
		return NULL;
	}

	/* Allocate memory to store the LPM data structures. */
	ret = snprintf(mem_name, sizeof(mem_name), "LPM_%s", name);
	if (ret < 0 || (size_t)ret >= sizeof(mem_name)) {
		rte_errno = EINVAL;
		return NULL;
	}
	mem_size = sizeof(*lpm) +
			((uint64_t)sizeof(lpm->tbl8[0]) * config->number_tbl8s);
	lpm = rte_zmalloc_socket(mem_name, (size_t)mem_size,
			RTE_CACHE_LINE_SIZE, socket_id);
	if (lpm == NULL) {
		LPM_LOG(ERR, "LPM memory allocation failed");
		rte_errno = ENOMEM;
		goto fail;
	}

	/*
	 * Create rules hash table using the unique LPM pointer in its name so
	 * long LPM names (up to RTE_LPM6C_NAMESIZE - 1) never truncate or
	 * collide with other tables.
	 */
	ret = snprintf(hash_name, sizeof(hash_name), "LPM6C_H_%p", lpm);
	if (ret < 0 || (size_t)ret >= sizeof(hash_name)) {
		rte_errno = EINVAL;
		goto fail;
	}
	struct rte_hash_parameters rule_hash_tbl_params = {
		.entries = (uint32_t)hash_entries,
		.key_len = sizeof(struct rte_lpm6c_rule_key),
		.hash_func = rule_hash,
		.hash_func_init_val = 0,
		.name = hash_name,
		.reserved = 0,
		.socket_id = socket_id,
		.extra_flag = 0
	};

	rules_tbl = rte_hash_create(&rule_hash_tbl_params);
	if (rules_tbl == NULL) {
		LPM_LOG(ERR, "LPM rules hash table allocation failed: %s (%d)",
				rte_strerror(rte_errno), rte_errno);
		goto fail;
	}

	/* Allocate tbl8 index pool. */
	tbl8_pool = rte_malloc_socket(NULL,
			sizeof(uint32_t) * config->number_tbl8s,
			RTE_CACHE_LINE_SIZE, socket_id);
	if (tbl8_pool == NULL) {
		rte_errno = ENOMEM;
		LPM_LOG(ERR, "LPM tbl8 pool allocation failed: %s (%d)",
				rte_strerror(rte_errno), rte_errno);
		goto fail;
	}

	/* Allocate tbl8 headers. */
	tbl8_hdrs = rte_malloc_socket(NULL,
			sizeof(struct rte_lpm6c_tbl8_hdr) * config->number_tbl8s,
			RTE_CACHE_LINE_SIZE, socket_id);
	if (tbl8_hdrs == NULL) {
		rte_errno = ENOMEM;
		LPM_LOG(ERR, "LPM tbl8 headers allocation failed: %s (%d)",
				rte_strerror(rte_errno), rte_errno);
		goto fail;
	}

	/* Allocate tailq entry. */
	te = rte_zmalloc("LPM6C_TAILQ_ENTRY", sizeof(*te), 0);
	if (te == NULL) {
		LPM_LOG(ERR, "Failed to allocate tailq entry!");
		rte_errno = ENOMEM;
		goto fail;
	}

	/* Save user arguments. */
	lpm->max_rules = config->max_rules;
	lpm->number_tbl8s = config->number_tbl8s;
	memcpy(lpm->name, name, name_len + 1);
	lpm->rules_tbl = rules_tbl;
	lpm->tbl8_pool = tbl8_pool;
	lpm->tbl8_hdrs = tbl8_hdrs;

	/* Initialize the free tbl8 index pool. */
	tbl8_pool_init(lpm);

	te->data = (void *)lpm;

	/* Re-verify uniqueness under the write lock before inserting. */
	rte_mcfg_tailq_write_lock();
	TAILQ_FOREACH(cur, lpm_list, next) {
		existing = (struct rte_lpm6c *)cur->data;
		if (strncmp(name, existing->name, RTE_LPM6C_NAMESIZE) == 0)
			break;
	}
	if (cur != NULL) {
		rte_mcfg_tailq_write_unlock();
		rte_errno = EEXIST;
		goto fail;
	}
	TAILQ_INSERT_TAIL(lpm_list, te, next);
	rte_mcfg_tailq_write_unlock();

	return lpm;

fail:
	rte_free(te);
	rte_free(tbl8_hdrs);
	rte_free(tbl8_pool);
	rte_hash_free(rules_tbl);
	rte_free(lpm);

	return NULL;
}

/*
 * Find an existing LPM6C table by name and return a pointer to it.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_find_existing, 27.03)
struct rte_lpm6c *
rte_lpm6c_find_existing(const char *name)
{
	struct rte_lpm6c *l = NULL;
	struct rte_tailq_entry *te;
	struct rte_lpm6c_list *lpm_list;

	lpm_list = RTE_TAILQ_CAST(rte_lpm6c_tailq.head, rte_lpm6c_list);

	rte_mcfg_tailq_read_lock();
	TAILQ_FOREACH(te, lpm_list, next) {
		l = (struct rte_lpm6c *)te->data;
		if (strncmp(name, l->name, RTE_LPM6C_NAMESIZE) == 0)
			break;
	}
	rte_mcfg_tailq_read_unlock();

	if (te == NULL) {
		rte_errno = ENOENT;
		return NULL;
	}

	return l;
}

/*
 * Free memory allocated for an LPM6C table.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_free, 27.03)
void
rte_lpm6c_free(struct rte_lpm6c *lpm)
{
	struct rte_lpm6c_list *lpm_list;
	struct rte_tailq_entry *te;

	/* Check user arguments. */
	if (lpm == NULL)
		return;

	lpm_list = RTE_TAILQ_CAST(rte_lpm6c_tailq.head, rte_lpm6c_list);

	rte_mcfg_tailq_write_lock();

	/* Find our tailq entry. */
	TAILQ_FOREACH(te, lpm_list, next) {
		if (te->data == (void *)lpm)
			break;
	}

	if (te != NULL)
		TAILQ_REMOVE(lpm_list, te, next);

	rte_mcfg_tailq_write_unlock();

	rte_free(lpm->tbl8_hdrs);
	rte_free(lpm->tbl8_pool);
	rte_hash_free(lpm->rules_tbl);
	rte_free(lpm);
	rte_free(te);
}

/* Look up a rule by pre-initialized key. */
static inline bool
rule_find_with_key(const struct rte_lpm6c *lpm,
		  const struct rte_lpm6c_rule_key *rule_key,
		  uint32_t *next_hop)
{
	void *data;
	int ret;

	/* Look up the rule in the hash table. */
	ret = rte_hash_lookup_data(lpm->rules_tbl, rule_key, &data);
	if (ret >= 0) {
		*next_hop = (uint32_t)(uintptr_t)data;
		return true;
	}

	return false;
}

/* Look up a rule by masked IP and depth. */
static bool
rule_find(const struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		uint8_t depth, uint32_t *next_hop)
{
	struct rte_lpm6c_rule_key rule_key;

	/* Initialize rule key. */
	rule_key_init(&rule_key, ip, depth);

	return rule_find_with_key(lpm, &rule_key, next_hop);
}

/*
 * Check if a rule already exists in the rules table and update its next hop
 * if so; otherwise add a new rule if space is available.
 *
 * Returns:
 *    0 - next hop of existing rule was updated
 *    1 - new rule successfully added
 *   <0 - error
 */
static inline int
rule_add(struct rte_lpm6c *lpm, struct rte_ipv6_addr *ip, uint8_t depth,
		  uint32_t next_hop)
{
	int ret;
	bool rule_exist;
	struct rte_lpm6c_rule_key rule_key;
	uint32_t unused;

	/* Initialize rule key. */
	rule_key_init(&rule_key, ip, depth);

	/* Check whether the rule already exists in the hash table. */
	rule_exist = rule_find_with_key(lpm, &rule_key, &unused);

	/*
	 * If the rule does not exist, check whether space remains in the
	 * rules table.
	 */
	if (!rule_exist && lpm->used_rules == lpm->max_rules)
		return -ENOSPC;

	/* Add the rule or update its next hop. */
	ret = rte_hash_add_key_data(lpm->rules_tbl, &rule_key,
		(void *)(uintptr_t)next_hop);
	if (ret < 0)
		return ret;

	/* Increment the used rules counter for new rules. */
	if (!rule_exist) {
		lpm->used_rules++;
		return 1;
	}

	return 0;
}

/*
 * Find the most specific existing rule covering (ip, depth) with a smaller
 * depth.
 */
static bool
rule_find_less_specific(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		  uint8_t depth, struct rte_lpm6c_rule *rule)
{
	uint32_t next_hop;
	uint8_t mask;
	struct rte_lpm6c_rule_key rule_key;

	if (depth == 1)
		return false;

	rule_key_init(&rule_key, ip, depth);

	while (depth > 1) {
		depth--;

		/* Clear one more bit of the key on each iteration. */
		mask = depth & 7; /* depth % RTE_LPM6C_BYTE_SIZE */
		if (mask > 0)
			mask = depth_to_mask_1b(mask);

		rule_key.depth = depth;
		rule_key.ip.a[depth >> 3] &= mask;

		if (rule_find_with_key(lpm, &rule_key, &next_hop)) {
			rule->depth = depth;
			rule->ip = rule_key.ip;
			rule->next_hop = next_hop;
			return true;
		}
	}

	return false;
}

/*
 * Recursively propagate a rule (or its deletion when valid == INVALID) into
 * a child tbl8 subtree, updating lsp_next_hop and any leaf entries that are
 * invalid or have depth <= old_depth.
 */
static void
expand_rule(struct rte_lpm6c *lpm, uint32_t tbl8_ind, uint8_t old_depth,
		uint8_t new_depth, uint32_t next_hop, uint8_t valid)
{
	uint32_t j;
	struct rte_lpm6c_tbl8_hdr *tbl_hdr;
	struct rte_lpm6c_tbl8 *tbl;
	struct rte_lpm6c_tbl_entry *entries;

	tbl_hdr = &lpm->tbl8_hdrs[tbl8_ind];
	tbl = &lpm->tbl8[tbl8_ind];

	if (tbl_hdr->lsp_depth <= old_depth ||
			tbl->lsp_next_hop == RTE_LPM6C_UNDEF_NEXT_HOP) {
		if (valid) {
			tbl->lsp_next_hop = next_hop;
			tbl_hdr->lsp_depth = new_depth;
		} else {
			tbl->lsp_next_hop = RTE_LPM6C_UNDEF_NEXT_HOP;
			tbl_hdr->lsp_depth = 0;
		}
	}

	entries = lpm->tbl8[tbl8_ind].entries;

	struct rte_lpm6c_tbl_entry new_tbl8_entry = {
		.valid = valid,
		.valid_group = valid,
		.depth = new_depth,
		.next_hop = next_hop,
		.ext_entry = 0,
	};

	for (j = 0; j < RTE_LPM6C_TBL8_GROUP_NUM_ENTRIES; j++)
		if (!entries[j].valid || (entries[j].ext_entry == 0
				&& entries[j].depth <= old_depth)) {

			entries[j] = new_tbl8_entry;

		} else if (entries[j].ext_entry == 1) {

			expand_rule(lpm, entries[j].lpm6_tbl8_ind,
					  old_depth, new_depth, next_hop, valid);
		}
}

/*
 * Initialize a tbl8 header along with its masked prefix and fallback metadata.
 */
static inline void
init_tbl8_header(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		  uint8_t depth, uint32_t tbl_ind, uint32_t owner_tbl_ind,
		  uint32_t owner_entry_ind, uint32_t lsp_next_hop, uint8_t lsp_depth)
{
	struct rte_lpm6c_tbl8_hdr *tbl_hdr = &lpm->tbl8_hdrs[tbl_ind];
	struct rte_lpm6c_tbl8 *tbl = &lpm->tbl8[tbl_ind];

	tbl_hdr->owner_tbl_ind = owner_tbl_ind;
	tbl_hdr->owner_entry_ind = owner_entry_ind;

	tbl_hdr->nb_ext  = 0;
	tbl_hdr->nb_rule  = 0;

	tbl->ip = *ip;
	rte_ipv6_addr_mask(&tbl->ip, depth);
	tbl_hdr->depth = depth;

	tbl_hdr->lsp_depth = lsp_depth;
	tbl->lsp_next_hop = lsp_next_hop;
}

/*
 * Calculate the table index from 'bytes' IPv6 bytes starting at 1-based
 * 'first_byte'.
 */
static uint32_t
get_bitshift(const struct rte_ipv6_addr *ip, uint8_t first_byte, uint8_t bytes)
{
	uint32_t entry_ind, i;
	int8_t bitshift;

	entry_ind = 0;
	for (i = first_byte; i < (uint32_t)(first_byte + bytes); i++) {
		bitshift = (int8_t)((bytes - i) * RTE_LPM6C_BYTE_SIZE);

		if (bitshift < 0)
			bitshift = 0;
		entry_ind = entry_ind | ip->a[i - 1] << bitshift;
	}

	return entry_ind;
}

/*
 * Return the number of free tbl8 tables.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_tbl8_available, 27.03)
uint32_t
rte_lpm6c_tbl8_available(const struct rte_lpm6c *lpm)
{
	return lpm->number_tbl8s - lpm->tbl8_pool_pos;
}

/*
 * Return the number of tbl8 tables currently in use.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_tbl8_in_use, 27.03)
uint32_t
rte_lpm6c_tbl8_in_use(const struct rte_lpm6c *lpm)
{
	return lpm->tbl8_pool_pos;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_is_rule_present, 27.03)
int
rte_lpm6c_is_rule_present(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip, uint8_t depth,
		uint32_t *next_hop)
{
	struct rte_ipv6_addr masked_ip;

	/* Check user arguments. */
	if (lpm == NULL || next_hop == NULL || ip == NULL ||
			depth < 1 || depth > RTE_IPV6_MAX_DEPTH)
		return -EINVAL;

	/* Copy the IP and mask it to avoid modifying user's input data. */
	masked_ip = *ip;
	rte_ipv6_addr_mask(&masked_ip, depth);

	return rule_find(lpm, &masked_ip, depth, next_hop) ? 1 : 0;
}

static uint8_t
depth_to_level(uint8_t depth)
{
	if (depth <= RTE_LPM6C_ROOT_LEV_BYTES * RTE_LPM6C_BYTE_SIZE)
		return 0;
	return 1 + (depth - 1 - RTE_LPM6C_ROOT_LEV_BYTES * RTE_LPM6C_BYTE_SIZE) /
			  RTE_LPM6C_BYTE_SIZE;
}

static uint8_t
level_to_depth(uint8_t level)
{
	if (level == 0)
		return 0;
	return (RTE_LPM6C_ROOT_LEV_BYTES + level - 1) * RTE_LPM6C_BYTE_SIZE;
}

#define LPM6_TBL_NOT_FOUND 0
#define LPM6_DEST_TBL_FOUND 1
#define LPM6_INTRM_TBL_FOUND 2

static int
find_table(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip, uint8_t depth,
		  uint8_t *p_level, struct rte_lpm6c_tbl_entry **p_tbl,
		  uint32_t *p_tbl_ind, uint32_t *p_entry_ind)
{
	uint8_t bits, first_byte, bytes, level;
	struct rte_ipv6_addr masked_ip;
	uint32_t entry_ind, tbl_ind, ext_tbl_ind;
	int ret;
	struct rte_lpm6c_tbl_entry *entries;
	struct rte_lpm6c_tbl8_hdr *tbl_hdr;
	struct rte_lpm6c_tbl8 *tbl8;

	entries = *p_tbl;
	tbl_ind = *p_tbl_ind;
	level = *p_level;

	while (1) {
		if (level == 0) {
			first_byte = 1;
			bytes = RTE_LPM6C_ROOT_LEV_BYTES;
		} else {
			first_byte = RTE_LPM6C_ROOT_LEV_BYTES + level;
			bytes = 1;
		}

		/*
		 * Calculate the table index from the bytes inspected at this
		 * step.
		 */
		entry_ind = get_bitshift(ip, first_byte, bytes);
		/* Number of prefix bits covered through this step. */
		bits = (uint8_t)((bytes + first_byte - 1) * RTE_LPM6C_BYTE_SIZE);

		/*
		 * If depth fits within the bits covered so far, this is the
		 * destination (final) table.
		 */
		if (depth <= bits) {
			ret = LPM6_DEST_TBL_FOUND;
			break;
		}
		if (!entries[entry_ind].valid || entries[entry_ind].ext_entry == 0) {
			ret = LPM6_INTRM_TBL_FOUND;
			break;
		}

		/* Follow the external entry to the next level. */
		RTE_ASSERT(entries[entry_ind].ext_entry == 1);
		level = entries[entry_ind].depth;

		/* Ensure target level does not overshoot the rule depth. */
		if (depth < level_to_depth(level) + 1) {
			ret = LPM6_TBL_NOT_FOUND;
			break;
		}

		/* Check that the target tbl8 prefix matches the rule IP. */
		ext_tbl_ind = entries[entry_ind].lpm6_tbl8_ind;
		tbl_hdr = &lpm->tbl8_hdrs[ext_tbl_ind];
		tbl8 = &lpm->tbl8[ext_tbl_ind];
		masked_ip = *ip;
		rte_ipv6_addr_mask(&masked_ip, tbl_hdr->depth);
		if (!rte_ipv6_addr_eq(&tbl8->ip, &masked_ip)) {
			ret = LPM6_TBL_NOT_FOUND;
			break;
		}

		tbl_ind = ext_tbl_ind;
		entries = lpm->tbl8[tbl_ind].entries;
		*p_level = level;
	}

	*p_tbl = entries;
	*p_tbl_ind = tbl_ind;
	*p_entry_ind = entry_ind;
	return ret;
}

static void
fill_dst_tbl(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		  uint8_t depth, struct rte_lpm6c_tbl_entry *tbl, uint8_t level,
		  uint32_t tbl_ind, int is_new_rule, uint32_t next_hop)
{
	uint32_t entry_ind, tbl_range, i;
	uint8_t bits_covered, first_byte, bytes;

	if (level == 0) {
		first_byte = 1;
		bytes = RTE_LPM6C_ROOT_LEV_BYTES;
	} else {
		first_byte = RTE_LPM6C_ROOT_LEV_BYTES + level;
		bytes = 1;
	}

	/*
	 * Calculate the starting entry index from the bytes inspected at this
	 * step.
	 */
	entry_ind = get_bitshift(ip, first_byte, bytes);
	/* Number of prefix bits covered through this step. */
	bits_covered = (uint8_t)((bytes + first_byte - 1) * RTE_LPM6C_BYTE_SIZE);

	/*
	 * Expand the rule across all table entries covered by its prefix
	 * length.
	 */
	RTE_ASSERT(depth <= bits_covered);
	tbl_range = 1 << (bits_covered - depth);

	for (i = entry_ind; i < (entry_ind + tbl_range); i++) {
		if (!tbl[i].valid || (tbl[i].ext_entry == 0 &&
				tbl[i].depth <= depth)) {

			struct rte_lpm6c_tbl_entry new_tbl_entry = {
				.next_hop = next_hop,
				.depth = depth,
				.valid = VALID,
				.valid_group = VALID,
				.ext_entry = 0,
			};

			tbl[i] = new_tbl_entry;

		} else if (tbl[i].ext_entry == 1) {
			/*
			 * Entry points to a child tbl8; propagate the rule
			 * into its subtree.
			 */
			expand_rule(lpm, tbl[i].lpm6_tbl8_ind, depth, depth,
					  next_hop, VALID);
		}
	}

	/* Increment the rule count for this tbl8. */
	if (tbl_ind != TBL24_IND && is_new_rule)
		lpm->tbl8_hdrs[tbl_ind].nb_rule++;
}

static void
add_new_tbl(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		struct rte_lpm6c_tbl_entry *parent_tbl, uint32_t entry_ind,
		uint32_t parent_tbl_ind, uint8_t level,
		struct rte_lpm6c_tbl_entry **p_new_tbl,
		uint32_t *p_new_tbl_ind)
{
	bool lsp;
	uint8_t lsp_depth;
	int ret;
	uint32_t tbl8_gindex, child_ind;
	uint32_t lsp_next_hop;
	struct rte_lpm6c_tbl_entry *new_tbl;

	/* Allocate a new tbl8 index (caller verified pool availability). */
	tbl8_gindex = 0;
	ret = tbl8_get(lpm, &tbl8_gindex);
	RTE_ASSERT(ret == 0);
	RTE_SET_USED(ret);
	new_tbl = lpm->tbl8[tbl8_gindex].entries;

	lsp = false;
	lsp_next_hop = RTE_LPM6C_UNDEF_NEXT_HOP;
	lsp_depth = 0;

	if (parent_tbl[entry_ind].valid) {
		if (parent_tbl[entry_ind].ext_entry) {
			/*
			 * Inserting an intermediate tbl8 directly above an
			 * existing child: inherit the child's covering rule
			 * since no rules exist in the skipped gap.
			 */
			child_ind = parent_tbl[entry_ind].lpm6_tbl8_ind;
			if (lpm->tbl8[child_ind].lsp_next_hop !=
					RTE_LPM6C_UNDEF_NEXT_HOP) {
				lsp = true;
				lsp_next_hop = lpm->tbl8[child_ind].lsp_next_hop;
				lsp_depth = lpm->tbl8_hdrs[child_ind].lsp_depth;
			}
		} else {
			lsp = true;
			lsp_next_hop = parent_tbl[entry_ind].next_hop;
			lsp_depth = parent_tbl[entry_ind].depth;
		}
	}

	if (lsp) {
		/*
		 * Populate the new tbl8 with the covering less-specific rule
		 * so unmatched entries fall back to it.
		 */
		int i;

		struct rte_lpm6c_tbl_entry tbl_entry = {
			.next_hop = lsp_next_hop,
			.depth = lsp_depth,
			.valid = VALID,
			.valid_group = VALID,
			.ext_entry = 0
		};

		/* Fill all entries of the new tbl8 with the fallback rule. */
		for (i = 0; i < RTE_LPM6C_TBL8_GROUP_NUM_ENTRIES; i++)
			new_tbl[i] = tbl_entry;
	} else
		/* Invalidate all entries in the new tbl8. */
		memset(new_tbl, 0,
				RTE_LPM6C_TBL8_GROUP_NUM_ENTRIES *
				sizeof(struct rte_lpm6c_tbl_entry));

	/* Initialize the new tbl8 header and link it to its owner table. */
	init_tbl8_header(lpm, ip, level_to_depth(level),
			tbl8_gindex, parent_tbl_ind, entry_ind,
			lsp_next_hop, lsp_depth);

	/* Link the parent entry to the new tbl8. */
	struct rte_lpm6c_tbl_entry new_tbl_entry = {
		.lpm6_tbl8_ind = tbl8_gindex,
		.depth = level,
		.valid = VALID,
		.valid_group = VALID,
		.ext_entry = 1,
	};

	parent_tbl[entry_ind] = new_tbl_entry;

	/* Increment the external-entry count in the parent tbl8. */
	if (parent_tbl_ind != TBL24_IND)
		lpm->tbl8_hdrs[parent_tbl_ind].nb_ext++;

	*p_new_tbl = new_tbl;
	*p_new_tbl_ind = tbl8_gindex;
}

static uint8_t
intermediate_tbl_level(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip, uint8_t depth,
		const struct rte_lpm6c_tbl_entry *tbl, uint32_t entry_ind)
{
	uint32_t ext_tbl_ind;
	const struct rte_lpm6c_tbl8_hdr *ext_tbl_hdr;
	const struct rte_lpm6c_tbl8 *tbl8;
	int i, cnt;

	RTE_ASSERT(tbl[entry_ind].ext_entry == 1);
	ext_tbl_ind = tbl[entry_ind].lpm6_tbl8_ind;
	ext_tbl_hdr = &lpm->tbl8_hdrs[ext_tbl_ind];
	tbl8 = &lpm->tbl8[ext_tbl_ind];
	/* Existing tbl8 prefix and new rule must match at the root level. */
	RTE_ASSERT(memcmp(ip->a, tbl8->ip.a, RTE_LPM6C_ROOT_LEV_BYTES) == 0);

	cnt = RTE_MIN(depth_to_level(depth), depth_to_level(ext_tbl_hdr->depth));
	for (i = 1; i <= cnt; i++)
		if (ip->a[RTE_LPM6C_ROOT_LEV_BYTES + i - 1] !=
				tbl8->ip.a[RTE_LPM6C_ROOT_LEV_BYTES + i - 1])
			break;

	return (uint8_t)(i > cnt ? cnt : i);
}

static void
add_intermediate_tbl(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		struct rte_lpm6c_tbl_entry *tbl, uint32_t tbl_ind,
		uint32_t entry_ind, uint8_t level,
		struct rte_lpm6c_tbl_entry **p_interm_tbl,
		uint32_t *p_interm_tbl_ind)
{
	struct rte_lpm6c_tbl_entry ext_entry;
	uint32_t ext_tbl_ind, interm_tbl_ind;
	struct rte_lpm6c_tbl8_hdr *ext_tbl_hdr;
	struct rte_lpm6c_tbl8 *tbl8;
	struct rte_lpm6c_tbl_entry *interm_tbl;

	ext_entry = tbl[entry_ind];
	RTE_ASSERT(ext_entry.ext_entry == 1);
	ext_tbl_ind = ext_entry.lpm6_tbl8_ind;
	ext_tbl_hdr = &lpm->tbl8_hdrs[ext_tbl_ind];
	tbl8 = &lpm->tbl8[ext_tbl_ind];

	/* Allocate and link the new intermediate table. */
	add_new_tbl(lpm, ip, tbl, entry_ind, tbl_ind, level,
			&interm_tbl, &interm_tbl_ind);

	/* Move the existing external entry into the intermediate table. */
	entry_ind = tbl8->ip.a[RTE_LPM6C_ROOT_LEV_BYTES + level - 1];
	interm_tbl[entry_ind] = ext_entry;
	/* Update the existing tbl8 header to reference its new parent. */
	ext_tbl_hdr->owner_tbl_ind = interm_tbl_ind;
	ext_tbl_hdr->owner_entry_ind = entry_ind;

	if (tbl_ind != TBL24_IND) {
		RTE_ASSERT(lpm->tbl8_hdrs[tbl_ind].nb_ext > 0);
		lpm->tbl8_hdrs[tbl_ind].nb_ext--;
	}
	lpm->tbl8_hdrs[interm_tbl_ind].nb_ext++;

	*p_interm_tbl = interm_tbl;
	*p_interm_tbl_ind = interm_tbl_ind;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_add, 27.03)
int
rte_lpm6c_add(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		uint8_t depth, uint32_t next_hop)
{
	struct rte_lpm6c_tbl_entry *tbl;
	int ret, is_new_rule;
	uint32_t tbl_ind, entry_ind, req_tbl8s;
	uint8_t level, dst_level, interm_level;
	struct rte_ipv6_addr masked_ip;

	/* Check user arguments. */
	if (lpm == NULL || depth < 1 || depth > RTE_IPV6_MAX_DEPTH ||
			next_hop > RTE_LPM6C_TBL8_BITMASK)
		return -EINVAL;

	/* Copy the IP and mask it to avoid modifying user's input data. */
	masked_ip = *ip;
	rte_ipv6_addr_mask(&masked_ip, depth);

	/* Find insertion point and exact number of tbl8s needed (0, 1, or 2). */
	level = 0;
	interm_level = 0;
	tbl = lpm->tbl24;
	tbl_ind = TBL24_IND;
	dst_level = depth_to_level(depth);
	ret = find_table(lpm, &masked_ip, depth,
			&level, &tbl, &tbl_ind, &entry_ind);

	if (ret == LPM6_DEST_TBL_FOUND) {
		RTE_ASSERT(level == dst_level);
		req_tbl8s = 0;
	} else if (ret == LPM6_INTRM_TBL_FOUND) {
		req_tbl8s = 1;
	} else {
		interm_level = intermediate_tbl_level(lpm, &masked_ip, depth,
				tbl, entry_ind);
		req_tbl8s = (interm_level == dst_level) ? 1 : 2;
	}

	if (rte_lpm6c_tbl8_available(lpm) < req_tbl8s)
		return -ENOSPC;

	/* Add the rule to the rule table. */
	is_new_rule = rule_add(lpm, &masked_ip, depth, next_hop);
	if (is_new_rule < 0)
		return is_new_rule;

	/* Allocate any required tbl8s (pool space is already guaranteed). */
	if (ret == LPM6_TBL_NOT_FOUND) {
		add_intermediate_tbl(lpm, &masked_ip, tbl, tbl_ind,
				entry_ind, interm_level, &tbl, &tbl_ind);
		entry_ind = masked_ip.a[RTE_LPM6C_ROOT_LEV_BYTES +
				interm_level - 1];
	}
	if (req_tbl8s == 2 || ret == LPM6_INTRM_TBL_FOUND)
		add_new_tbl(lpm, &masked_ip, tbl, entry_ind, tbl_ind,
				dst_level, &tbl, &tbl_ind);

	/* Fill destination table and expand into child subtrees. */
	fill_dst_tbl(lpm, &masked_ip, depth, tbl, dst_level, tbl_ind,
			is_new_rule, next_hop);

	return 0;
}

/*
 * Delete a rule from the rules hash table (depth must be in 1..128).
 *
 * Returns:
 *   >= 0 - position of the deleted key on success
 *     <0 - error
 */
static inline int
rule_delete(struct rte_lpm6c *lpm, struct rte_ipv6_addr *ip, uint8_t depth)
{
	int ret;
	struct rte_lpm6c_rule_key rule_key;

	/* Initialize rule key. */
	rule_key_init(&rule_key, ip, depth);

	/* Delete the rule from the hash table. */
	ret = rte_hash_del_key(lpm->rules_tbl, (void *)&rule_key);
	if (ret >= 0)
		lpm->used_rules--;

	return ret;
}

/*
 * Delete a batch of rules.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_delete_bulk_func, 27.03)
int
rte_lpm6c_delete_bulk_func(struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ips, const uint8_t *depths,
		unsigned int n)
{
	unsigned int i;

	/* Check input arguments. */
	if (lpm == NULL || ips == NULL || depths == NULL)
		return -EINVAL;

	for (i = 0; i < n; i++)
		rte_lpm6c_delete(lpm, &ips[i], depths[i]);

	return 0;
}

/*
 * Delete all rules from the LPM table.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_delete_all, 27.03)
void
rte_lpm6c_delete_all(struct rte_lpm6c *lpm)
{
	/* Zero used rules counter. */
	lpm->used_rules = 0;

	/* Zero tbl24. */
	memset(lpm->tbl24, 0, sizeof(lpm->tbl24));

	/* Zero tbl8. */
	memset(lpm->tbl8, 0, sizeof(lpm->tbl8[0]) * lpm->number_tbl8s);

	/* Reinitialize the pool of free tbl8 indexes. */
	tbl8_pool_init(lpm);

	/* Delete all rules from the rules table. */
	rte_hash_reset(lpm->rules_tbl);
}

/*
 * Iterate over all rules and invoke the callback for each one.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_rules_iterate_cb, 27.03)
void
rte_lpm6c_rules_iterate_cb(const struct rte_lpm6c *lpm,
		rte_lpm6c_iter_cb_t cb, void *cb_param)
{
	const void *key;
	void *data;
	const struct rte_lpm6c_rule_key *rule_key;
	uint32_t iter;

	iter = 0;
	while (rte_hash_iterate(lpm->rules_tbl, &key, &data, &iter) >= 0) {
		rule_key = key;
		cb(cb_param, &rule_key->ip, rule_key->depth,
				(uint32_t)(uintptr_t)data);
	}
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_rules_iterate, 27.03)
int32_t
rte_lpm6c_rules_iterate(const struct rte_lpm6c *lpm, uint32_t *iter,
		  const struct rte_ipv6_addr **ip, uint8_t *depth, uint32_t *next_hop)
{
	const void *key;
	void *data;
	const struct rte_lpm6c_rule_key *rule_key;
	int32_t ret;

	ret = rte_hash_iterate(lpm->rules_tbl, &key, &data, iter);
	if (ret >= 0) {
		rule_key = key;
		*ip = &rule_key->ip;
		*depth = rule_key->depth;
		*next_hop = (uint32_t)(uintptr_t)data;
	}

	return ret;
}

/*
 * Collapse an intermediate tbl8 that has no rules and a single child table.
 */
static void
del_intermediate_tbl(struct rte_lpm6c *lpm, uint32_t tbl_ind,
		  struct rte_lpm6c_tbl8_hdr *tbl_hdr)
{
	unsigned int i;
	struct rte_lpm6c_tbl_entry *entry, *owner_entry;
	struct rte_lpm6c_tbl8_hdr *ext_tbl_hdr;

	RTE_ASSERT(tbl_hdr->nb_ext == 1);
	entry = lpm->tbl8[tbl_ind].entries;
	for (i = 0; i < RTE_LPM6C_TBL8_GROUP_NUM_ENTRIES; i++, entry++)
		if (entry->ext_entry == 1)
			break;
	RTE_ASSERT(i < RTE_LPM6C_TBL8_GROUP_NUM_ENTRIES);

	/* Move the single child external entry up into the parent table. */
	if (tbl_hdr->owner_tbl_ind == TBL24_IND)
		owner_entry = &lpm->tbl24[tbl_hdr->owner_entry_ind];
	else
		owner_entry = &lpm->tbl8[tbl_hdr->owner_tbl_ind].entries[
			tbl_hdr->owner_entry_ind];
	*owner_entry = *entry;

	/* Update the child tbl8 header to reference the parent table. */
	ext_tbl_hdr = &lpm->tbl8_hdrs[entry->lpm6_tbl8_ind];
	ext_tbl_hdr->owner_tbl_ind = tbl_hdr->owner_tbl_ind;
	ext_tbl_hdr->owner_entry_ind = tbl_hdr->owner_entry_ind;

	tbl8_put(lpm, tbl_ind);
}

/*
 * Remove an empty tbl8 from the LPM tree.
 */
static void
remove_tbl(struct rte_lpm6c *lpm, struct rte_lpm6c_tbl8_hdr *tbl_hdr,
		  uint32_t tbl_ind, struct rte_lpm6c_rule *lsp_rule)
{
	struct rte_lpm6c_tbl_entry *owner_entry;

	if (tbl_hdr->owner_tbl_ind == TBL24_IND) {
		owner_entry = &lpm->tbl24[tbl_hdr->owner_entry_ind];
		RTE_ASSERT(owner_entry->ext_entry == 1);
	} else {
		uint32_t owner_tbl_ind;
		struct rte_lpm6c_tbl8_hdr *owner_tbl_hdr;

		owner_tbl_ind = tbl_hdr->owner_tbl_ind;
		owner_entry = &lpm->tbl8[owner_tbl_ind].entries[
			tbl_hdr->owner_entry_ind];
		RTE_ASSERT(owner_entry->ext_entry == 1);

		owner_tbl_hdr = &lpm->tbl8_hdrs[owner_tbl_ind];
		owner_tbl_hdr->nb_ext--;
		if (owner_tbl_hdr->nb_ext == 1 && owner_tbl_hdr->nb_rule == 0) {
			/*
			 * Clear ext_entry on the entry being removed so
			 * del_intermediate_tbl() finds the remaining child.
			 */
			owner_entry->ext_entry = 0;
			del_intermediate_tbl(lpm, owner_tbl_ind, owner_tbl_hdr);
			tbl8_put(lpm, tbl_ind);
			return;
		}
	}

	/* Replace owner entry with less-specific rule or invalidate it. */
	if (lsp_rule != NULL) {
		struct rte_lpm6c_tbl_entry new_tbl_entry = {
			.next_hop = lsp_rule->next_hop,
			.depth = lsp_rule->depth,
			.valid = VALID,
			.valid_group = VALID,
			.ext_entry = 0
		};

		*owner_entry = new_tbl_entry;
	} else {
		struct rte_lpm6c_tbl_entry new_tbl_entry = {
			.next_hop = 0,
			.depth = 0,
			.valid = INVALID,
			.valid_group = INVALID,
			.ext_entry = 0
		};

		*owner_entry = new_tbl_entry;
	}

	/* Return the removed tbl8 to the free pool. */
	tbl8_put(lpm, tbl_ind);
}

/*
 * Find the range of table entries covered by a rule.
 */
static void
rule_find_range(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		  uint8_t depth, struct rte_lpm6c_tbl_entry **from,
		  struct rte_lpm6c_tbl_entry **to,
		  uint32_t *out_tbl_ind)
{
	uint32_t ind = 0;
	uint32_t first_3bytes = RTE_LPM6C_ROOT_TBL_IND(ip);

	if (depth <= RTE_LPM6C_ROOT_LEVEL_BITS) {
		/* Rule resides in tbl24. */
		ind = first_3bytes;
		*from = &lpm->tbl24[ind];
		ind += (1 << (24 - depth)) - 1;
		*to = &lpm->tbl24[ind];
		*out_tbl_ind = TBL24_IND;
	} else {
		int i;
		uint32_t level = 0;
		uint32_t tbl_ind = 0;
		struct rte_lpm6c_tbl_entry *entry;
		struct rte_lpm6c_tbl_entry *entries = NULL;

		/* Start at the root (tbl24) entry. */
		entry = &lpm->tbl24[first_3bytes];
		RTE_ASSERT(entry->ext_entry == 1);
		/* Walk compressed levels until reaching the rule's table. */
		do {
			if (level_to_depth(entry->depth) >= depth)
				break;
			level = entry->depth;
			tbl_ind = entry->lpm6_tbl8_ind;
			entries = lpm->tbl8[tbl_ind].entries;
			ind = ip->a[RTE_LPM6C_ROOT_LEV_BYTES + level - 1];
			entry = &entries[ind];
		} while (entry->ext_entry == 1);

		/* Compute the entry range in the destination tbl8. */
		*from = entry;
		RTE_ASSERT(depth > level_to_depth(level));
		i = depth - level_to_depth(level);
		RTE_ASSERT(i <= RTE_LPM6C_BYTE_SIZE);
		ind += (1 << (RTE_LPM6C_BYTE_SIZE - i)) - 1;
		RTE_ASSERT(entries != NULL);
		*to = &entries[ind];
		*out_tbl_ind = tbl_ind;
	}
}

/*
 * Delete a single rule from the LPM6C table.
 */
RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_delete, 27.03)
int
rte_lpm6c_delete(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		  uint8_t depth)
{
	struct rte_ipv6_addr masked_ip;
	struct rte_lpm6c_rule lsp_rule_obj;
	struct rte_lpm6c_rule *lsp_rule;
	int ret;
	uint32_t tbl_ind;
	struct rte_lpm6c_tbl_entry *from, *to;
	struct rte_lpm6c_tbl8_hdr *tbl_hdr;

	/* Check input arguments. */
	if (lpm == NULL || depth < 1 || depth > RTE_IPV6_MAX_DEPTH)
		return -EINVAL;

	tbl_hdr = NULL;

	/* Copy the IP and mask it to avoid modifying user's input data. */
	masked_ip = *ip;
	rte_ipv6_addr_mask(&masked_ip, depth);

	/* Delete the rule from the rule table. */
	ret = rule_delete(lpm, &masked_ip, depth);
	if (ret < 0)
		return -ENOENT;

	/* Locate the table entries covered by the deleted rule. */
	rule_find_range(lpm, &masked_ip, depth, &from, &to, &tbl_ind);

	/* Find the most specific covering rule with a smaller depth. */
	lsp_rule = rule_find_less_specific(lpm, &masked_ip, depth,
			&lsp_rule_obj) ? &lsp_rule_obj : NULL;

	/*
	 * Decrement the rule count for the tbl8 (tbl24 has no header) and
	 * remove the table if it is now completely empty.
	 */
	if (tbl_ind != TBL24_IND) {
		tbl_hdr = &lpm->tbl8_hdrs[tbl_ind];
		tbl_hdr->nb_rule--;
		if (tbl_hdr->nb_rule == 0 && tbl_hdr->nb_ext == 0) {
			/* Remove the empty tbl8. */
			remove_tbl(lpm, tbl_hdr, tbl_ind, lsp_rule);
			return 0;
		}
	}

	/* Update all table entries covered by the deleted rule. */
	for (; from <= to; from++)
		if (from->ext_entry == 1) {
			/*
			 * External entry pointing to a more specific subtree:
			 * update entries that belonged to the deleted rule.
			 */
			if (lsp_rule != NULL)
				expand_rule(lpm,
					from->lpm6_tbl8_ind,
					depth, lsp_rule->depth,
					lsp_rule->next_hop, VALID);
			else
				/*
				 * No less-specific covering rule exists;
				 * invalidate inherited entries in the subtree.
				 */
				expand_rule(lpm,
					from->lpm6_tbl8_ind,
					depth, 0, 0, INVALID);
		} else if (from->depth == depth) {
			/* Leaf entry belonging to the deleted rule. */
			if (lsp_rule != NULL) {
				struct rte_lpm6c_tbl_entry new_tbl_entry = {
					.next_hop = lsp_rule->next_hop,
					.depth = lsp_rule->depth,
					.valid = VALID,
					.valid_group = VALID,
					.ext_entry = 0
				};

				*from = new_tbl_entry;
			} else {
				struct rte_lpm6c_tbl_entry new_tbl_entry = {
					.next_hop = 0,
					.depth = 0,
					.valid = INVALID,
					.valid_group = INVALID,
					.ext_entry = 0
				};

				*from = new_tbl_entry;
			}
		}

	if (tbl_ind != TBL24_IND && tbl_hdr->nb_rule == 0 && tbl_hdr->nb_ext == 1)
		del_intermediate_tbl(lpm, tbl_ind, tbl_hdr);

	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_lpm6c_used_rules, 27.03)
uint32_t
rte_lpm6c_used_rules(const struct rte_lpm6c *lpm)
{
	return lpm->used_rules;
}
