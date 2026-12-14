/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016-2026 Alex Kiselev, alex at BisonRouter.com
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <arpa/inet.h>

#include <rte_cycles.h>
#include <rte_random.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_lpm6.h>
#include <rte_lpm6c.h>
#include <rte_fib6.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_prefetch.h>

#include "test.h"

static inline void
lpm6_test_addr_gen(uint64_t rnd, struct rte_ipv6_addr *ip, unsigned int offs)
{
	ip->a[offs] = (uint8_t)(rnd & 0xFF);
	ip->a[offs + 1] = (uint8_t)((rnd & 0xFF00) >> 8);
}

static void
lpm6_test_prefetch_test_data(unsigned int prefix_cnt,
		const struct rte_ipv6_addr *ips)
{
	volatile uint64_t sum = 0;

	for (unsigned int i = 0; i < prefix_cnt; i++) {
		rte_prefetch0(&ips[i]);
		sum += ips[i].a[RTE_IPV6_ADDR_SIZE - 1];
	}
}

/*
 * Convert a string to an ipv6 address
 */
static inline bool
ipv6_str_to_addr(const char *ip6str, uint8_t *ip6)
{
	return inet_pton(AF_INET6, ip6str, ip6) == 1;
}

static __rte_noinline int
rte_lpm6c_lookup_bulk_noinline_(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ips,
		int32_t *next_hops, const unsigned int n)
{
	return __rte_lpm6c_lookup_bulk(lpm, ips, next_hops, n);
}

static __rte_noinline int
rte_lpm6c_lookup_noinline_(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip,
		uint32_t *next_hop)
{
	return __rte_lpm6c_lookup(lpm, ip, next_hop);
}

#ifdef RTE_LPM6C_X86_64_ASM
static __rte_noinline int
rte_lpm6c_lookup_bulk_asm_noinline_(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ips,
		int32_t *next_hops, const unsigned int n)
{
	return __rte_lpm6c_lookup_bulk_asm(lpm, ips, next_hops, n);
}

static __rte_noinline int
rte_lpm6c_lookup_asm_noinline_(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip,
		uint32_t *next_hop)
{
	return __rte_lpm6c_lookup_asm(lpm, ip, next_hop);
}
#endif

#define LPM_LOOKUP_TEST_BULK_SIZE 32
#define LPM_LOOKUP_TEST_PREFIX_CNT (LPM_LOOKUP_TEST_BULK_SIZE * 2000)

static int
lpm6_prefix_test(unsigned int prefix_size)
{
	uint32_t max_rules = 524288;
	struct rte_lpm6_config lpm_config;
	struct rte_lpm6c_config lpmc_config;
	struct rte_lpm6 *lpm;
	struct rte_lpm6c *lpm_c;
	uint8_t depth;
	struct rte_ipv6_addr ip;

	const unsigned int test_rounds = 10000;
	const unsigned int prefix_cnt = LPM_LOOKUP_TEST_PREFIX_CNT;

	/* IPv6 addresses to look up, prepared before the timed loops */
	static struct rte_ipv6_addr ips[LPM_LOOKUP_TEST_PREFIX_CNT];
	uint32_t next_hop_r, next_hop_cr;
	int32_t next_hop_arr[LPM_LOOKUP_TEST_BULK_SIZE];
	uint64_t *rand_ints;

	uint64_t next_hop_fr;
	uint64_t next_hop_fr_arr[LPM_LOOKUP_TEST_BULK_SIZE];
	int ret, ret1, ret2, ret3;
	int status;
	volatile uint64_t cnt1, cnt2, cnt3, cnt4, cnt5;
	uint64_t t1, t2, tsum1, tsum2, tsum3, tsum4, tsum5;
#ifdef RTE_LPM6C_X86_64_ASM
	uint32_t next_hop_ir;
	int32_t next_hop_arr_asm[LPM_LOOKUP_TEST_BULK_SIZE];
	int ret4;
	volatile uint64_t cnt6, cnt7;
	uint64_t tsum6, tsum7;
#endif
	unsigned int base;
	unsigned int bulk_i;
	unsigned int bulk_k;
	struct rte_fib6 *fib6;
	struct rte_fib6_conf config;
	unsigned int socket_id;
	unsigned int ip_offs;
	bool warmup_run = true;
	struct rte_hash *uniq_addr_ht;

	static_assert(LPM_LOOKUP_TEST_PREFIX_CNT < UINT16_MAX,
			"LPM_LOOKUP_TEST_PREFIX_CNT must fit in 16 bits");

	status = TEST_FAILED;
	fib6 = NULL;
	lpm = NULL;
	lpm_c = NULL;
	uniq_addr_ht = NULL;
	rand_ints = NULL;

	printf("LPM6 prefix /%u tests\n", prefix_size);

	ip_offs = prefix_size / 8 - 2;

	/*
	 * Initialize LPM structures
	 */
	config.type = RTE_FIB6_TRIE;
	config.max_routes = (1 << 16) - 1;
	config.rib_ext_sz = 0;
	config.default_nh = 0;
	config.trie.nh_sz = RTE_FIB6_TRIE_4B;
	config.trie.num_tbl8 = (1 << 22);

	socket_id = SOCKET_ID_ANY;
	fib6 = rte_fib6_create("fib6", socket_id, &config);
	if (fib6 == NULL) {
		printf("Failed to create rte_fib6\n");
		goto out;
	}

	lpm_config = (struct rte_lpm6_config){
		.max_rules = max_rules,
		.number_tbl8s = 800000,
	};

	lpmc_config = (struct rte_lpm6c_config){
		.max_rules = max_rules,
		.number_tbl8s = 800000,
	};

	lpm = rte_lpm6_create("test", socket_id, &lpm_config);
	if (lpm == NULL) {
		printf("Failed to create rte_lpm6\n");
		goto out;
	}

	lpm_c = rte_lpm6c_create("test_c", socket_id, &lpmc_config);
	if (lpm_c == NULL) {
		printf("Failed to create rte_lpm6c\n");
		goto out;
	}

	/*
	 * Init prefixes
	 */
	ipv6_str_to_addr("2001::", ip.a);
	depth = prefix_size;

	const struct rte_hash_parameters hash_params = {
		.entries = prefix_cnt * 1.3,
		.key_len = sizeof(struct rte_ipv6_addr),
		.hash_func = rte_jhash,
		.hash_func_init_val = 0,
		.name = "lpm6_test_uniq_add_tb",
		.reserved = 0,
		.socket_id = socket_id,
		.extra_flag = 0,
	};

	uniq_addr_ht = rte_hash_create(&hash_params);
	if (uniq_addr_ht == NULL) {
		printf("Failed to create unique address hash table\n");
		goto out;
	}

	rand_ints = rte_malloc(NULL, sizeof(*rand_ints) * prefix_cnt,
			RTE_CACHE_LINE_SIZE);
	if (rand_ints == NULL) {
		printf("Failed to allocate rand_ints\n");
		goto out;
	}

	/*
	 * Populate LPMs
	 */
	for (unsigned int i = 0; i < prefix_cnt; i++) {
		/* generate unique IPv6 addresses */
		do {
			rand_ints[i] = (uint64_t)rte_rand();
			lpm6_test_addr_gen(rand_ints[i], &ip, ip_offs);
		} while (rte_hash_lookup(uniq_addr_ht,
				(const void *)ip.a) != -ENOENT);
		ret = rte_hash_add_key(uniq_addr_ht, (const void *)ip.a);
		if (ret < 0) {
			printf("rte_hash_add_key failed at %u: %d\n", i, ret);
			goto out;
		}
		ips[i] = ip;

		ret = rte_lpm6c_add(lpm_c, &ip, depth, i + 1);
		if (ret != 0) {
			printf("rte_lpm6c_add failed at %u: %d\n", i, ret);
			goto out;
		}
		ret = rte_lpm6_add(lpm, &ip, depth, i + 1);
		if (ret != 0) {
			printf("rte_lpm6_add failed at %u: %d\n", i, ret);
			goto out;
		}
		ret = rte_fib6_add(fib6, &ip, depth, i + 1);
		if (ret != 0) {
			printf("rte_fib6_add failed at %u: %d\n", i, ret);
			goto out;
		}
	}

	/* Test correctness */
	for (unsigned int i = 0; i < prefix_cnt; i++) {
		lpm6_test_addr_gen(rand_ints[i], &ip, ip_offs);

		ret1 = rte_lpm6_lookup(lpm, &ip, &next_hop_r);
		ret2 = rte_lpm6c_lookup_noinline_(lpm_c, &ip, &next_hop_cr);
		ret3 = rte_fib6_lookup_bulk(fib6, &ip, &next_hop_fr, 1);
#ifdef RTE_LPM6C_X86_64_ASM
		ret4 = rte_lpm6c_lookup_asm_noinline_(lpm_c, &ip,
				  &next_hop_ir);
#endif

		if (ret1 != ret2 || ret3 != 0) {
			printf("Lookup status mismatch at %u: "
					"lpm6=%d, lpm6c=%d, fib6=%d\n",
					i, ret1, ret2, ret3);
			goto out;
		}
#ifdef RTE_LPM6C_X86_64_ASM
		if (ret1 != ret4) {
			printf("ASM lookup status mismatch at %u: "
					"lpm6=%d, lpm6c_asm=%d\n",
					i, ret1, ret4);
			goto out;
		}
#endif
		if (ret1 == 0) {
			if (next_hop_r != next_hop_cr ||
					next_hop_r != next_hop_fr) {
				printf("Next hop mismatch at %u: "
						"lpm6=%u, lpm6c=%u, fib6=%" PRIu64 "\n",
						i, next_hop_r, next_hop_cr,
						next_hop_fr);
				goto out;
			}
#ifdef RTE_LPM6C_X86_64_ASM
			if (next_hop_r != next_hop_ir) {
				printf("ASM next hop mismatch at %u: "
						"lpm6=%u, lpm6c_asm=%u\n",
						i, next_hop_r, next_hop_ir);
				goto out;
			}
#endif
		}
	}

	/* Test bulk lookup correctness */
	for (bulk_k = 0; bulk_k < prefix_cnt / LPM_LOOKUP_TEST_BULK_SIZE;
			bulk_k++) {
		base = bulk_k * LPM_LOOKUP_TEST_BULK_SIZE;
		ret = rte_lpm6c_lookup_bulk_noinline_(lpm_c, &ips[base],
				next_hop_arr, LPM_LOOKUP_TEST_BULK_SIZE);
		if (ret != 0) {
			printf("rte_lpm6c_lookup_bulk failed at %u: %d\n",
					base, ret);
			goto out;
		}
#ifdef RTE_LPM6C_X86_64_ASM
		ret4 = rte_lpm6c_lookup_bulk_asm_noinline_(lpm_c, &ips[base],
				next_hop_arr_asm, LPM_LOOKUP_TEST_BULK_SIZE);
		if (ret4 != 0) {
			printf("rte_lpm6c_lookup_bulk_asm failed at %u: %d\n",
					base, ret4);
			goto out;
		}
#endif
		for (bulk_i = 0; bulk_i < LPM_LOOKUP_TEST_BULK_SIZE; bulk_i++) {
			ret1 = rte_lpm6_lookup(lpm, &ips[base + bulk_i],
					&next_hop_r);
			if (ret1 == 0) {
				if (next_hop_arr[bulk_i] !=
						(int32_t)next_hop_r) {
					printf("Bulk C next hop mismatch at %u: "
							"got %d, exp %u\n",
							base + bulk_i,
							next_hop_arr[bulk_i],
							next_hop_r);
					goto out;
				}
#ifdef RTE_LPM6C_X86_64_ASM
				if (next_hop_arr_asm[bulk_i] !=
						(int32_t)next_hop_r) {
					printf("Bulk ASM next hop mismatch at %u: "
							"got %d, exp %u\n",
							base + bulk_i,
							next_hop_arr_asm[bulk_i],
							next_hop_r);
					goto out;
				}
#endif
			} else {
				if (next_hop_arr[bulk_i] != -1) {
					printf("Bulk C miss mismatch at %u: "
							"got %d, exp -1\n",
							base + bulk_i,
							next_hop_arr[bulk_i]);
					goto out;
				}
#ifdef RTE_LPM6C_X86_64_ASM
				if (next_hop_arr_asm[bulk_i] != -1) {
					printf("Bulk ASM miss mismatch at %u: "
							"got %d, exp -1\n",
							base + bulk_i,
							next_hop_arr_asm[bulk_i]);
					goto out;
				}
#endif
			}
		}
	}

	/*
	 * Lookup performance tests
	 */
	tsum1 = 0;
	tsum2 = 0;
	tsum3 = 0;
	tsum4 = 0;
	tsum5 = 0;
#ifdef RTE_LPM6C_X86_64_ASM
	tsum6 = 0;
	tsum7 = 0;
#endif

	for (unsigned int j = 0; j < test_rounds; j++) {
		/*
		 * LPM6
		 */
		lpm6_test_prefetch_test_data(prefix_cnt, ips);
		cnt1 = 0;

		if (warmup_run) {
			for (unsigned int i = 0; i < prefix_cnt; i++) {
				next_hop_r = 0;
				rte_lpm6_lookup(lpm, &ips[i], &next_hop_r);
				cnt1 += next_hop_r;
			}
		}

		t1 = rte_rdtsc();
		for (unsigned int i = 0; i < prefix_cnt; i++) {
			next_hop_r = 0;
			rte_lpm6_lookup(lpm, &ips[i], &next_hop_r);
			cnt1 += next_hop_r;
		}
		t2 = rte_rdtsc();
		tsum1 += t2 - t1;

		/*
		 * LPM6 compressed
		 */
		lpm6_test_prefetch_test_data(prefix_cnt, ips);
		cnt2 = 0;

		if (warmup_run) {
			for (unsigned int i = 0; i < prefix_cnt; i++) {
				next_hop_r = 0;
				rte_lpm6c_lookup_noinline_(lpm_c, &ips[i], &next_hop_r);
				cnt2 += next_hop_r;
			}
		}

		t1 = rte_rdtsc();
		for (unsigned int i = 0; i < prefix_cnt; i++) {
			next_hop_r = 0;
			rte_lpm6c_lookup_noinline_(lpm_c, &ips[i], &next_hop_r);
			cnt2 += next_hop_r;
		}
		t2 = rte_rdtsc();
		tsum2 += t2 - t1;

#ifdef RTE_LPM6C_X86_64_ASM
		/*
		 * LPM6 compressed (inline assembly), called via a noinline
		 * wrapper to match the C lookup call boundary.
		 */
		lpm6_test_prefetch_test_data(prefix_cnt, ips);
		cnt6 = 0;

		if (warmup_run) {
			for (unsigned int i = 0; i < prefix_cnt; i++) {
				next_hop_r = 0;
				rte_lpm6c_lookup_asm_noinline_(lpm_c, &ips[i],
						  &next_hop_r);
				cnt6 += next_hop_r;
			}
		}

		t1 = rte_rdtsc();
		for (unsigned int i = 0; i < prefix_cnt; i++) {
			next_hop_r = 0;
			rte_lpm6c_lookup_asm_noinline_(lpm_c, &ips[i],
					  &next_hop_r);
			cnt6 += next_hop_r;
		}
		t2 = rte_rdtsc();
		tsum6 += t2 - t1;
#endif

		/*
		 * LPM6 compressed bulk
		 */
		lpm6_test_prefetch_test_data(prefix_cnt, ips);
		cnt5 = 0;

		if (warmup_run) {
			for (unsigned int k = 0; k < prefix_cnt / LPM_LOOKUP_TEST_BULK_SIZE; k++) {
				rte_lpm6c_lookup_bulk_noinline_(lpm_c,
						  &ips[k * LPM_LOOKUP_TEST_BULK_SIZE], next_hop_arr,
						  LPM_LOOKUP_TEST_BULK_SIZE);
				for (unsigned int i = 0; i < LPM_LOOKUP_TEST_BULK_SIZE; i++)
					cnt5 += next_hop_arr[i];
			}
		}

		t1 = rte_rdtsc();
		for (unsigned int k = 0; k < prefix_cnt / LPM_LOOKUP_TEST_BULK_SIZE; k++) {
			rte_lpm6c_lookup_bulk_noinline_(lpm_c,
					  &ips[k * LPM_LOOKUP_TEST_BULK_SIZE], next_hop_arr,
					  LPM_LOOKUP_TEST_BULK_SIZE);
			for (unsigned int i = 0; i < LPM_LOOKUP_TEST_BULK_SIZE; i++)
				cnt5 += next_hop_arr[i];
		}
		t2 = rte_rdtsc();
		tsum5 += t2 - t1;

#ifdef RTE_LPM6C_X86_64_ASM
		/*
		 * LPM6 compressed bulk (inline assembly).
		 */
		lpm6_test_prefetch_test_data(prefix_cnt, ips);
		cnt7 = 0;

		if (warmup_run) {
			for (unsigned int k = 0; k < prefix_cnt / LPM_LOOKUP_TEST_BULK_SIZE; k++) {
				rte_lpm6c_lookup_bulk_asm_noinline_(lpm_c,
						  &ips[k * LPM_LOOKUP_TEST_BULK_SIZE], next_hop_arr,
						  LPM_LOOKUP_TEST_BULK_SIZE);
				for (unsigned int i = 0; i < LPM_LOOKUP_TEST_BULK_SIZE; i++)
					cnt7 += next_hop_arr[i];
			}
		}

		t1 = rte_rdtsc();
		for (unsigned int k = 0; k < prefix_cnt / LPM_LOOKUP_TEST_BULK_SIZE; k++) {
			rte_lpm6c_lookup_bulk_asm_noinline_(lpm_c,
					  &ips[k * LPM_LOOKUP_TEST_BULK_SIZE], next_hop_arr,
					  LPM_LOOKUP_TEST_BULK_SIZE);
			for (unsigned int i = 0; i < LPM_LOOKUP_TEST_BULK_SIZE; i++)
				cnt7 += next_hop_arr[i];
		}
		t2 = rte_rdtsc();
		tsum7 += t2 - t1;
#endif

		/*
		 * FIB
		 */
		lpm6_test_prefetch_test_data(prefix_cnt, ips);
		cnt3 = 0;

		if (warmup_run) {
			for (unsigned int i = 0; i < prefix_cnt; i++) {
				next_hop_fr = 0;
				rte_fib6_lookup_bulk(fib6, &ips[i], &next_hop_fr, 1);
				cnt3 += next_hop_fr;
			}
		}

		t1 = rte_rdtsc();
		for (unsigned int i = 0; i < prefix_cnt; i++) {
			next_hop_fr = 0;
			rte_fib6_lookup_bulk(fib6, &ips[i], &next_hop_fr, 1);
			cnt3 += next_hop_fr;
		}
		t2 = rte_rdtsc();
		tsum3 += t2 - t1;

		/*
		 * FIB bulk
		 */
		lpm6_test_prefetch_test_data(prefix_cnt, ips);
		cnt4 = 0;

		if (warmup_run) {
			for (unsigned int k = 0;
					k < prefix_cnt / LPM_LOOKUP_TEST_BULK_SIZE;
					k++) {
				ret3 = rte_fib6_lookup_bulk(fib6,
						&ips[k * LPM_LOOKUP_TEST_BULK_SIZE],
						next_hop_fr_arr,
						LPM_LOOKUP_TEST_BULK_SIZE);
				for (unsigned int i = 0;
						i < LPM_LOOKUP_TEST_BULK_SIZE;
						i++)
					cnt4 += next_hop_fr_arr[i];
				if (unlikely(ret3 != 0)) {
					printf("FIB bulk warmup failed: %d\n",
							ret3);
					goto out;
				}
			}
		}

		t1 = rte_rdtsc();
		for (unsigned int k = 0;
				k < prefix_cnt / LPM_LOOKUP_TEST_BULK_SIZE;
				k++) {
			ret3 = rte_fib6_lookup_bulk(fib6,
					&ips[k * LPM_LOOKUP_TEST_BULK_SIZE],
					next_hop_fr_arr,
					LPM_LOOKUP_TEST_BULK_SIZE);
			for (unsigned int i = 0;
					i < LPM_LOOKUP_TEST_BULK_SIZE; i++)
				cnt4 += next_hop_fr_arr[i];
			if (unlikely(ret3 != 0)) {
				printf("FIB bulk lookup failed: %d\n", ret3);
				goto out;
			}
		}
		t2 = rte_rdtsc();
		tsum4 += t2 - t1;
	}

	if (cnt1 != cnt2 || cnt1 != cnt3 || cnt1 != cnt4 || cnt1 != cnt5) {
		printf("Benchmark checksum mismatch: "
				"lpm6=%" PRIu64 ", lpm6c=%" PRIu64
				", fib6=%" PRIu64 ", fib6_vec=%" PRIu64
				", lpm6c_vec=%" PRIu64 "\n",
				cnt1, cnt2, cnt3, cnt4, cnt5);
		goto out;
	}
#ifdef RTE_LPM6C_X86_64_ASM
	if (cnt1 != cnt6 || cnt1 != cnt7) {
		printf("ASM benchmark checksum mismatch: "
				"lpm6=%" PRIu64 ", lpm6c_asm=%" PRIu64
				", lpm6c_vec_asm=%" PRIu64 "\n",
				cnt1, cnt6, cnt7);
		goto out;
	}

	printf("Speedup vs LPM6: LPM6c %.3fx, "
			  "LPM6c ASM %.3fx, LPM6c VEC %.3fx, "
			  "LPM6c VEC ASM %.3fx, "
			  "FIB %.3fx, FIB VEC %.3fx\n",
			  (double)tsum1 / tsum2,
			  (double)tsum1 / tsum6,
			  (double)tsum1 / tsum5,
			  (double)tsum1 / tsum7,
			  (double)tsum1 / tsum3,
			  (double)tsum1 / tsum4);
	printf("Cycles per lookup: LPM6c %.2f, "
			  "LPM6c ASM %.2f, "
			  "ASM speedup vs LPM6c %.3fx\n",
			  (double)tsum2 / ((double)test_rounds * prefix_cnt),
			  (double)tsum6 / ((double)test_rounds * prefix_cnt),
			  (double)tsum2 / tsum6);
	printf("Cycles per bulk lookup: LPM6c VEC %.2f, LPM6c VEC ASM %.2f, "
			  "FIB VEC %.2f, VEC ASM speedup vs LPM6c VEC %.3fx\n",
			  (double)tsum5 / ((double)test_rounds * prefix_cnt),
			  (double)tsum7 / ((double)test_rounds * prefix_cnt),
			  (double)tsum4 / ((double)test_rounds * prefix_cnt),
			  (double)tsum5 / tsum7);
#else
	printf("Speedup vs LPM6: LPM6c %.3fx, LPM6c VEC %.3fx, "
			  "FIB %.3fx, FIB VEC %.3fx\n",
			  (double)tsum1 / tsum2,
			  (double)tsum1 / tsum5,
			  (double)tsum1 / tsum3,
			  (double)tsum1 / tsum4);
	printf("Cycles per lookup: LPM6c %.2f\n",
			  (double)tsum2 / ((double)test_rounds * prefix_cnt));
	printf("Cycles per bulk lookup: LPM6c VEC %.2f, FIB VEC %.2f\n",
			  (double)tsum5 / ((double)test_rounds * prefix_cnt),
			  (double)tsum4 / ((double)test_rounds * prefix_cnt));
#endif

	status = TEST_SUCCESS;

out:
	rte_free(rand_ints);
	rte_lpm6_free(lpm);
	rte_lpm6c_free(lpm_c);
	rte_fib6_free(fib6);
	rte_hash_free(uniq_addr_ht);

	return status;
}

static int
test_lpm6c_perf_cmp(void)
{
	static const unsigned int prefixes[] = { 32, 48, 64, 80, 128 };
	unsigned int cnt;
	unsigned int i;
	unsigned int p;

	cnt = 1;
	printf("Starting LPM6c performance comparison tests\n");

	for (p = 0; p < RTE_DIM(prefixes); p++) {
		for (i = 1; i <= cnt; i++) {
			printf("=== run %u/%u ===\n", i, prefixes[p]);
			if (lpm6_prefix_test(prefixes[p]) != TEST_SUCCESS)
				return TEST_FAILED;
		}
	}

	return TEST_SUCCESS;
}

REGISTER_PERF_TEST(lpm6c_perf_cmp_autotest, test_lpm6c_perf_cmp);
