/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016-2026 Alex Kiselev, alex at BisonRouter.com
 */

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_common.h>
#include <rte_ip6.h>
#include <rte_lpm6.h>
#include <rte_lpm6c.h>
#include <rte_memory.h>

#include "test.h"

#define STRESS_MAX_RULES            524288
#define STRESS_NUMBER_TBL8S         200000
#define STRESS_PREF_CAP             100000
#define STRESS_OPS                  100000
#define STRESS_FULL_VERIFY_INTERVAL 5000
#define STRESS_STORED_LOOKUPS       100
#define STRESS_EXTRA_RANDOM_LOOKUPS 100
#define STRESS_MIN_DEPTH            16
#define STRESS_MAX_DEPTH            42
#define STRESS_BULK_MIN             1
#define STRESS_BULK_MAX             7
#define STRESS_RNG_SEED             0x12345678u

struct stress_prefix {
	struct rte_ipv6_addr ip;
	uint32_t nh;
	uint8_t depth;
};

struct prefix_pool {
	struct stress_prefix *entries;
	uint32_t len;
	uint32_t cap;
};

static uint32_t
xorshift32(uint32_t *state)
{
	uint32_t x;

	x = *state;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*state = x;
	return x;
}

static void
random_ipv6(struct rte_ipv6_addr *ip, uint32_t *rng)
{
	uint32_t v;
	unsigned int i;

	for (i = 0; i < 4; i++) {
		v = xorshift32(rng);
		memcpy(&ip->a[i * 4], &v, sizeof(v));
	}
}

static void
random_prefix16_42(struct rte_ipv6_addr *ip, uint8_t *depth, uint32_t *rng)
{
	uint32_t span;

	span = STRESS_MAX_DEPTH - STRESS_MIN_DEPTH + 1;
	random_ipv6(ip, rng);
	*depth = (uint8_t)(STRESS_MIN_DEPTH + (xorshift32(rng) % span));
	rte_ipv6_addr_mask(ip, *depth);
}

static int
prefix_pool_init(struct prefix_pool *pool, uint32_t cap)
{
	pool->entries = calloc(cap, sizeof(struct stress_prefix));
	if (pool->entries == NULL)
		return -ENOMEM;

	pool->len = 0;
	pool->cap = cap;
	return 0;
}

static void
prefix_pool_free(struct prefix_pool *pool)
{
	free(pool->entries);
	pool->entries = NULL;
	pool->len = 0;
	pool->cap = 0;
}

static struct stress_prefix *
prefix_pool_add(struct prefix_pool *pool)
{
	struct stress_prefix *p;

	if (pool->len == pool->cap)
		return NULL;

	p = &pool->entries[pool->len];
	pool->len++;
	return p;
}

static int
prefix_pool_delete_at(struct prefix_pool *pool, uint32_t idx,
		struct rte_lpm6c *dut, struct rte_lpm6 *ref)
{
	struct stress_prefix *p;
	int ret1;
	int ret2;

	p = &pool->entries[idx];
	ret1 = rte_lpm6c_delete(dut, &p->ip, p->depth);
	ret2 = rte_lpm6_delete(ref, &p->ip, p->depth);
	if (ret1 != ret2 || (ret1 != 0 && ret1 != -ENOENT)) {
		printf("Delete mismatch for " RTE_IPV6_ADDR_FMT
				"/%u: dut=%d, ref=%d\n",
				RTE_IPV6_ADDR_SPLIT(&p->ip), p->depth,
				ret1, ret2);
		return -1;
	}

	pool->len--;
	if (idx != pool->len)
		pool->entries[idx] = pool->entries[pool->len];

	return 0;
}

static int
prefix_pool_delete_random(struct prefix_pool *pool, struct rte_lpm6c *dut,
		struct rte_lpm6 *ref, uint32_t *rng)
{
	uint32_t idx;

	if (pool->len == 0)
		return 0;

	idx = xorshift32(rng) % pool->len;
	return prefix_pool_delete_at(pool, idx, dut, ref);
}

static unsigned int
random_bulk_size(uint32_t *rng, uint32_t remaining)
{
	unsigned int span;
	unsigned int n;

	span = STRESS_BULK_MAX - STRESS_BULK_MIN + 1;
	n = STRESS_BULK_MIN + (xorshift32(rng) % span);
	if (n > remaining)
		n = remaining;
	return n;
}

static int
verify_lookup_batch(const struct rte_lpm6c *dut, const struct rte_lpm6 *ref,
		const struct rte_ipv6_addr *ips, unsigned int n,
		uint64_t op, const char *phase)
{
	int32_t exp_bulk[STRESS_BULK_MAX];
	int32_t bulk_c[STRESS_BULK_MAX + 1];
#ifdef RTE_LPM6C_X86_64_ASM
	int32_t bulk_asm[STRESS_BULK_MAX + 1];
	uint32_t nh_asm;
	int r_asm;
#endif
	uint32_t nh_ref;
	uint32_t nh_c;
	int r_ref;
	int r_c;
	int ret;
	unsigned int j;

	for (j = 0; j < n; j++) {
		nh_ref = 0;
		r_ref = rte_lpm6_lookup(ref, &ips[j], &nh_ref);
		exp_bulk[j] = r_ref == 0 ? (int32_t)nh_ref : -1;

		nh_c = 0;
		r_c = __rte_lpm6c_lookup(dut, &ips[j], &nh_c);
		if (r_c != r_ref || (r_ref == 0 && nh_c != nh_ref)) {
			printf("__rte_lpm6c_lookup mismatch (%s, op=%" PRIu64
					", lane=%u/%u) for " RTE_IPV6_ADDR_FMT
					": dut=(%d, %u), ref=(%d, %u)\n",
					phase, op, j, n,
					RTE_IPV6_ADDR_SPLIT(&ips[j]),
					r_c, nh_c, r_ref, nh_ref);
			return -1;
		}

#ifdef RTE_LPM6C_X86_64_ASM
		nh_asm = 0;
		r_asm = __rte_lpm6c_lookup_asm(dut, &ips[j], &nh_asm);
		if (r_asm != r_ref || (r_ref == 0 && nh_asm != nh_ref)) {
			printf("__rte_lpm6c_lookup_asm mismatch (%s, op=%"
					PRIu64 ", lane=%u/%u) for "
					RTE_IPV6_ADDR_FMT
					": dut=(%d, %u), ref=(%d, %u)\n",
					phase, op, j, n,
					RTE_IPV6_ADDR_SPLIT(&ips[j]),
					r_asm, nh_asm, r_ref, nh_ref);
			return -1;
		}
#endif
	}

	for (j = 0; j <= n; j++)
		bulk_c[j] = INT32_MIN;

	ret = __rte_lpm6c_lookup_bulk(dut, ips, bulk_c, n);
	if (ret != 0 || bulk_c[n] != INT32_MIN) {
		printf("__rte_lpm6c_lookup_bulk failed (%s, op=%" PRIu64
				", n=%u): ret=%d, sentinel=0x%x\n",
				phase, op, n, ret, (unsigned int)bulk_c[n]);
		return -1;
	}
	for (j = 0; j < n; j++) {
		if (bulk_c[j] != exp_bulk[j]) {
			printf("__rte_lpm6c_lookup_bulk mismatch (%s, op=%"
					PRIu64 ", lane=%u/%u) for "
					RTE_IPV6_ADDR_FMT
					": dut=%d, ref=%d\n",
					phase, op, j, n,
					RTE_IPV6_ADDR_SPLIT(&ips[j]),
					bulk_c[j], exp_bulk[j]);
			return -1;
		}
	}

#ifdef RTE_LPM6C_X86_64_ASM
	for (j = 0; j <= n; j++)
		bulk_asm[j] = INT32_MIN;

	ret = __rte_lpm6c_lookup_bulk_asm(dut, ips, bulk_asm, n);
	if (ret != 0 || bulk_asm[n] != INT32_MIN) {
		printf("__rte_lpm6c_lookup_bulk_asm failed (%s, op=%" PRIu64
				", n=%u): ret=%d, sentinel=0x%x\n",
				phase, op, n, ret, (unsigned int)bulk_asm[n]);
		return -1;
	}
	for (j = 0; j < n; j++) {
		if (bulk_asm[j] != exp_bulk[j]) {
			printf("__rte_lpm6c_lookup_bulk_asm mismatch (%s, op=%"
					PRIu64 ", lane=%u/%u) for "
					RTE_IPV6_ADDR_FMT
					": dut=%d, ref=%d\n",
					phase, op, j, n,
					RTE_IPV6_ADDR_SPLIT(&ips[j]),
					bulk_asm[j], exp_bulk[j]);
			return -1;
		}
	}
#endif

	return 0;
}

static int
verify_all_stored(const struct prefix_pool *pool, const struct rte_lpm6c *dut,
		const struct rte_lpm6 *ref, uint64_t op, uint32_t *rng)
{
	struct rte_ipv6_addr ips[STRESS_BULK_MAX];
	uint32_t j;
	unsigned int n;
	unsigned int lane;
	int ret;

	j = 0;
	while (j < pool->len) {
		n = random_bulk_size(rng, pool->len - j);
		for (lane = 0; lane < n; lane++)
			ips[lane] = pool->entries[j + lane].ip;

		ret = verify_lookup_batch(dut, ref, ips, n, op, "stored-all");
		if (ret != 0)
			return ret;

		j += n;
	}

	return 0;
}

static int
lpm6c_random_test(struct rte_lpm6c *dut, struct rte_lpm6 *ref, uint64_t ops)
{
	struct prefix_pool pool;
	struct stress_prefix *p;
	struct rte_ipv6_addr ips[STRESS_BULK_MAX];
	uint32_t rng;
	uint32_t idx;
	uint32_t done;
	uint32_t tbl8_used;
	unsigned int n;
	unsigned int lane;
	uint64_t i;
	int ret_dut;
	int ret_ref;
	int ret;

	rng = STRESS_RNG_SEED;
	ret = prefix_pool_init(&pool, STRESS_PREF_CAP);
	if (ret != 0) {
		printf("Failed to allocate prefix pool: %d\n", ret);
		return TEST_FAILED;
	}

	/* Generate initial prefixes */
	for (i = 0; i < STRESS_PREF_CAP; i++) {
		p = prefix_pool_add(&pool);
		if (p == NULL)
			break;

		random_prefix16_42(&p->ip, &p->depth, &rng);
		p->nh = xorshift32(&rng) & 0xFFFF;

		ret_dut = rte_lpm6c_add(dut, &p->ip, p->depth, p->nh);
		ret_ref = rte_lpm6_add(ref, &p->ip, p->depth, p->nh);
		if (ret_dut != 0 || ret_ref != 0) {
			printf("Initial add failed at %" PRIu64 " for "
					RTE_IPV6_ADDR_FMT
					"/%u: dut=%d, ref=%d\n",
					i, RTE_IPV6_ADDR_SPLIT(&p->ip),
					p->depth, ret_dut, ret_ref);
			goto fail;
		}
	}

	if (verify_all_stored(&pool, dut, ref, 0, &rng) != 0)
		goto fail;

	for (i = 0; i < ops; i++) {
		/* Maybe delete one */
		if ((xorshift32(&rng) & 1) && pool.len > 0) {
			if (prefix_pool_delete_random(&pool, dut, ref,
					&rng) != 0)
				goto fail;
		}

		/* Maybe add one */
		if (xorshift32(&rng) & 1) {
			p = prefix_pool_add(&pool);
			if (p != NULL) {
				random_prefix16_42(&p->ip, &p->depth, &rng);
				p->nh = xorshift32(&rng) & 0xFFFF;

				ret_dut = rte_lpm6c_add(dut, &p->ip, p->depth,
						p->nh);
				ret_ref = rte_lpm6_add(ref, &p->ip, p->depth,
						p->nh);
				if (ret_dut != 0 || ret_ref != 0) {
					printf("Add failed at op %" PRIu64
							" for "
							RTE_IPV6_ADDR_FMT
							"/%u: dut=%d, ref=%d\n",
							i,
							RTE_IPV6_ADDR_SPLIT(&p->ip),
							p->depth, ret_dut,
							ret_ref);
					goto fail;
				}
			}
		}

		/* Verify stored prefixes: full sweep periodically, sampled every op */
		if (((i + 1) % STRESS_FULL_VERIFY_INTERVAL) == 0 ||
				(i + 1) == ops) {
			if (verify_all_stored(&pool, dut, ref, i, &rng) != 0)
				goto fail;
		} else if (pool.len > 0) {
			done = 0;
			while (done < STRESS_STORED_LOOKUPS) {
				n = random_bulk_size(&rng,
						STRESS_STORED_LOOKUPS - done);
				for (lane = 0; lane < n; lane++) {
					idx = xorshift32(&rng) % pool.len;
					ips[lane] = pool.entries[idx].ip;
				}
				if (verify_lookup_batch(dut, ref, ips, n, i,
						"stored-sample") != 0)
					goto fail;
				done += n;
			}
		}

		/* Extra random IPv6 probes */
		done = 0;
		while (done < STRESS_EXTRA_RANDOM_LOOKUPS) {
			n = random_bulk_size(&rng,
					STRESS_EXTRA_RANDOM_LOOKUPS - done);
			for (lane = 0; lane < n; lane++)
				random_ipv6(&ips[lane], &rng);
			if (verify_lookup_batch(dut, ref, ips, n, i,
					"random") != 0)
				goto fail;
			done += n;
		}
	}

	/* Drain all remaining prefixes and verify no tbl8 leaks */
	while (pool.len > 0) {
		if (prefix_pool_delete_at(&pool, pool.len - 1, dut, ref) != 0)
			goto fail;
	}

	tbl8_used = rte_lpm6c_tbl8_in_use(dut);
	if (tbl8_used != 0) {
		printf("tbl8 leak after draining all rules: %u still in use\n",
				tbl8_used);
		goto fail;
	}

	prefix_pool_free(&pool);
	return TEST_SUCCESS;

fail:
	prefix_pool_free(&pool);
	return TEST_FAILED;
}

static int
test_lpm6c_stress(void)
{
	struct rte_lpm6_config ref_config;
	struct rte_lpm6c_config dut_config;
	struct rte_lpm6 *ref;
	struct rte_lpm6c *dut;
	int ret;

	ref = NULL;
	dut = NULL;

	ref_config = (struct rte_lpm6_config){
		.max_rules = STRESS_MAX_RULES,
		.number_tbl8s = STRESS_NUMBER_TBL8S,
	};

	dut_config = (struct rte_lpm6c_config){
		.max_rules = STRESS_MAX_RULES,
		.number_tbl8s = STRESS_NUMBER_TBL8S,
	};

	printf("Begin random IPv6 LPM6C stress test\n");

	ref = rte_lpm6_create("lpm6c_stress_ref", SOCKET_ID_ANY, &ref_config);
	if (ref == NULL) {
		printf("Failed to create reference rte_lpm6\n");
		return TEST_FAILED;
	}

	dut = rte_lpm6c_create("lpm6c_stress_dut", SOCKET_ID_ANY, &dut_config);
	if (dut == NULL) {
		printf("Failed to create rte_lpm6c\n");
		rte_lpm6_free(ref);
		return TEST_FAILED;
	}

	ret = lpm6c_random_test(dut, ref, STRESS_OPS);

	rte_lpm6c_free(dut);
	rte_lpm6_free(ref);

	printf("End random IPv6 LPM6C stress test (%s)\n",
			ret == TEST_SUCCESS ? "PASS" : "FAIL");
	return ret;
}

REGISTER_STRESS_TEST(lpm6c_stress_autotest, test_lpm6c_stress);
