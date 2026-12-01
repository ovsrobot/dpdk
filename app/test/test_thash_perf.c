/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2021 Intel Corporation
 */

#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#include <rte_cpuflags.h>
#include <rte_cycles.h>
#include <rte_malloc.h>
#include <rte_random.h>
#include <rte_thash.h>
#include <rte_thash_rss.h>
#include <rte_vect.h>

#include "test.h"

#define ITERATIONS	(1 << 15)
#define BATCH_SZ	(1 << 10)
#define RSS_ITERATIONS	(1 << 12)

#define IPV4_2_TUPLE_LEN	(8)
#define IPV4_4_TUPLE_LEN	(12)
#define IPV6_2_TUPLE_LEN	(32)
#define IPV6_4_TUPLE_LEN	(36)


static const uint8_t default_rss_key[] = {
	0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2,
	0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
	0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4,
	0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
	0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
};

enum test_rss_type {
	TEST_SOFTRSS,
	TEST_SOFTRSS_BE,
	TEST_RSS_GFNI
};

static inline uint64_t
run_rss_calc(uint32_t *tuples[BATCH_SZ], enum test_rss_type type, int len,
	const void *key)
{
	int i, j;
	uint64_t start_tsc, end_tsc;
	volatile uint32_t hash = 0;

	start_tsc = rte_rdtsc_precise();
	for (i = 0; i < ITERATIONS; i++) {
		for (j = 0; j < BATCH_SZ; j++) {
			if (type == TEST_SOFTRSS)
				hash ^= rte_softrss(tuples[j], len /
					sizeof(uint32_t), (const uint8_t *)key);
			else if (type == TEST_SOFTRSS_BE)
				hash ^= rte_softrss_be(tuples[j], len /
					sizeof(uint32_t), (const uint8_t *)key);
			else
				hash ^= rte_thash_gfni((const uint64_t *)key,
					(uint8_t *)tuples[j], len);
		}
	}
	end_tsc = rte_rdtsc_precise();

	/* To avoid compiler warnings set hash to used. */
	RTE_SET_USED(hash);

	return end_tsc - start_tsc;
}

static inline uint64_t
run_rss_calc_bulk(uint32_t *tuples[BATCH_SZ], int len, const void *key)
{
	int i;
	uint64_t start_tsc, end_tsc;
	uint32_t bulk_hash[BATCH_SZ] = { 0 };

	start_tsc = rte_rdtsc_precise();
	for (i = 0; i < ITERATIONS; i++)
		rte_thash_gfni_bulk((const uint64_t *)key, len,
			(uint8_t **)tuples, bulk_hash, BATCH_SZ);

	end_tsc = rte_rdtsc_precise();

	return end_tsc - start_tsc;
}

#define RUN_PACKET_BENCH(label, call) do { \
	volatile uint32_t accumulated = 0; \
	const uint64_t start = rte_rdtsc_precise(); \
	for (unsigned int i = 0; i < RSS_ITERATIONS; i++) { \
		for (unsigned int j = 0; j < BATCH_SZ; j++) { \
			uint32_t hash; \
			if ((call) != 0) \
				return -1; \
			accumulated ^= hash; \
		} \
	} \
	const uint64_t elapsed = rte_rdtsc_precise() - start; \
	printf("Average %-32s %.1f cycles (%s)\n", label, \
		(double)elapsed / (RSS_ITERATIONS * BATCH_SZ), mode); \
	RTE_SET_USED(accumulated); \
} while (0)

static int
run_rss_packet_perf(const struct rte_thash_rss_ctx *ctx, const char *mode)
{
	static struct {
		struct rte_ipv4_hdr ip;
		uint8_t ports[4];
	} v4[BATCH_SZ];
	static struct {
		struct rte_ipv6_hdr ip;
		uint8_t ports[4];
	} v6[BATCH_SZ];
	static uint8_t split_ports[BATCH_SZ][4];

	for (unsigned int i = 0; i < BATCH_SZ; i++) {
		const uint32_t ports = rte_rand();

		v4[i].ip.src_addr = rte_rand();
		v4[i].ip.dst_addr = rte_rand();
		for (unsigned int byte = 0; byte < sizeof(v6[i].ip.src_addr); byte++) {
			v6[i].ip.src_addr.a[byte] = rte_rand();
			v6[i].ip.dst_addr.a[byte] = rte_rand();
		}
		memcpy(v4[i].ports, &ports, sizeof(ports));
		memcpy(v6[i].ports, &ports, sizeof(ports));
		memcpy(split_ports[i], &ports, sizeof(ports));
	}

	printf("\nRSS packet hash (%s):\n", mode);
	RUN_PACKET_BENCH("rte_thash_rss_ipv4_l3", rte_thash_rss_ipv4_l3(ctx, &v4[j].ip, &hash));
	RUN_PACKET_BENCH("rte_thash_rss_ipv4_l4 direct",
		rte_thash_rss_ipv4_l4(ctx, &v4[j].ip, v4[j].ports, &hash));
	RUN_PACKET_BENCH("rte_thash_rss_ipv4_l4 split",
		rte_thash_rss_ipv4_l4(ctx, &v4[j].ip, split_ports[j], &hash));
	RUN_PACKET_BENCH("rte_thash_rss_ipv6_l3", rte_thash_rss_ipv6_l3(ctx, &v6[j].ip, &hash));
	RUN_PACKET_BENCH("rte_thash_rss_ipv6_l4 direct",
		rte_thash_rss_ipv6_l4(ctx, &v6[j].ip, v6[j].ports, &hash));
	RUN_PACKET_BENCH("rte_thash_rss_ipv6_l4 split",
		rte_thash_rss_ipv6_l4(ctx, &v6[j].ip, split_ports[j], &hash));

	return 0;
}
#undef RUN_PACKET_BENCH

static void
run_thash_test(unsigned int tuple_len)
{
	uint32_t *tuples[BATCH_SZ];
	unsigned int i, j;
	uint32_t len = RTE_ALIGN_CEIL(tuple_len, sizeof(uint32_t));
	uint64_t tsc_diff;

	/* with GFNI each length reports four results, so separate the groups */
	if (rte_thash_gfni_supported())
		printf("\n--- key len %u ---\n", len);

	for (i = 0; i < BATCH_SZ; i++) {
		tuples[i] = rte_zmalloc(NULL, len, 0);
		for (j = 0; j < len / sizeof(uint32_t); j++)
			tuples[i][j] = rte_rand();
	}

	tsc_diff = run_rss_calc(tuples, TEST_SOFTRSS, len, default_rss_key);
	printf("Average rte_softrss() takes \t\t%.1f cycles for key len %d\n",
		(double)(tsc_diff) / (double)(ITERATIONS * BATCH_SZ), len);

	tsc_diff = run_rss_calc(tuples, TEST_SOFTRSS_BE, len,
		default_rss_key);
	printf("Average rte_softrss_be() takes \t\t%.1f cycles for key len %d\n",
		(double)(tsc_diff) / (double)(ITERATIONS * BATCH_SZ), len);

	if (!rte_thash_gfni_supported())
		return;

	uint64_t rss_key_matrixes[RTE_DIM(default_rss_key)];

	rte_thash_complete_matrix(rss_key_matrixes, default_rss_key,
		RTE_DIM(default_rss_key));

	tsc_diff = run_rss_calc(tuples, TEST_RSS_GFNI, len, rss_key_matrixes);
	printf("Average rte_thash_gfni takes \t\t%.1f cycles for key len %d\n",
		(double)(tsc_diff) / (double)(ITERATIONS * BATCH_SZ), len);

	tsc_diff = run_rss_calc_bulk(tuples, len, rss_key_matrixes);
	printf("Average rte_thash_gfni_bulk takes \t%.1f cycles for key len %d\n",
		(double)(tsc_diff) / (double)(ITERATIONS * BATCH_SZ), len);
}

/*
 * The GFNI implementation is only used when 512-bit SIMD is permitted, which
 * is not the default on x86, so opt in to it where the CPU can support it.
 */
static void
enable_gfni_simd_bitwidth(void)
{
#ifdef RTE_ARCH_X86
	const uint16_t cur = rte_vect_get_max_simd_bitwidth();

	if (cur >= RTE_VECT_SIMD_512)
		return;

	if (!rte_cpu_get_flag_enabled(RTE_CPUFLAG_GFNI) ||
			!rte_cpu_get_flag_enabled(RTE_CPUFLAG_AVX512VBMI) ||
			!rte_cpu_get_flag_enabled(RTE_CPUFLAG_AVX512DQ) ||
			!rte_cpu_get_flag_enabled(RTE_CPUFLAG_AVX512VL))
		return;

	const int ret = rte_vect_set_max_simd_bitwidth(RTE_VECT_SIMD_512);
	if (ret != 0) {
		printf("WARNING: CPU supports GFNI, but max SIMD bitwidth is pinned at %u, "
			"so GFNI is not benchmarked\n",
			cur);
		return;
	}

	printf("WARNING: CPU supports GFNI, raising max SIMD bitwidth from %u to %u to benchmark it\n",
		cur, RTE_VECT_SIMD_512);
#endif
}

static int
test_thash_perf(void)
{
	const uint16_t original_bitwidth = rte_vect_get_max_simd_bitwidth();
	const bool scalar_selected =
		rte_vect_set_max_simd_bitwidth(RTE_VECT_SIMD_DISABLED) == 0;
	struct rte_thash_rss_ctx *scalar = rte_thash_rss_ctx_create(default_rss_key,
			sizeof(default_rss_key), 0);
	struct rte_thash_rss_ctx *simd = NULL;
	int ret;

	if (scalar_selected)
		rte_vect_set_max_simd_bitwidth(original_bitwidth);
	if (scalar == NULL)
		return -1;

	enable_gfni_simd_bitwidth();
	if (scalar_selected && rte_vect_get_max_simd_bitwidth() >= RTE_VECT_SIMD_512) {
		simd = rte_thash_rss_ctx_create(default_rss_key, sizeof(default_rss_key), 0);
		if (simd == NULL) {
			rte_thash_rss_ctx_free(scalar);
			return -1;
		}
	}

	run_thash_test(IPV4_2_TUPLE_LEN);
	run_thash_test(IPV4_4_TUPLE_LEN);
	run_thash_test(IPV6_2_TUPLE_LEN);
	run_thash_test(IPV6_4_TUPLE_LEN);

	ret = run_rss_packet_perf(scalar, scalar_selected ? "scalar" : "configured SIMD");
	if (ret == 0 && simd != NULL)
		ret = run_rss_packet_perf(simd, "512-bit limit");
	rte_thash_rss_ctx_free(scalar);
	rte_thash_rss_ctx_free(simd);

	return ret;
}

REGISTER_PERF_TEST(thash_perf_autotest, test_thash_perf);
