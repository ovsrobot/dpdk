/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016-2026 Alex Kiselev, alex at BisonRouter.com
 */

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_random.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_lpm6c.h>

#include "test.h"
#include "test_lpm6_data.h"

#define ITERATIONS (1 << 10)
#define BATCH_SIZE 100000
#define NUMBER_TBL8S (1 << 16)

static void
print_route_distribution(const struct rules_tbl_entry *table, uint32_t n)
{
	unsigned int i, j;

	printf("Route distribution per prefix width:\n");
	printf("DEPTH    QUANTITY (PERCENT)\n");
	printf("---------------------------\n");

	/* Count depths. */
	for (i = 1; i <= 128; i++) {
		unsigned int depth_counter = 0;
		double percent_hits;

		for (j = 0; j < n; j++)
			if (table[j].depth == (uint8_t)i)
				depth_counter++;

		percent_hits = ((double)depth_counter)/((double)n) * 100;
		printf("%.2u%15u (%.2f)\n", i, depth_counter, percent_hits);
	}
	printf("\n");
}

static int
test_lpm6c_perf(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr *ip_batch;
	int32_t *next_hops;
	uint64_t begin, total_time;
	unsigned int i, j;
	uint32_t next_hop_add = 0xAA, next_hop_return = 0;
	int status = 0;
	int64_t count = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = 1000000,
		.number_tbl8s = NUMBER_TBL8S,
	};

	printf("No. routes = %u\n", (unsigned int)NUM_ROUTE_ENTRIES);

	print_route_distribution(large_route_table, (uint32_t)NUM_ROUTE_ENTRIES);

	/* Only generate IPv6 address of each item in large IPS table,
	 * here next_hop is not needed.
	 */
	generate_large_ips_table(0);

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Failed to create rte_lpm6c");

	/* Measure add. */
	begin = rte_rdtsc();

	for (i = 0; i < NUM_ROUTE_ENTRIES; i++) {
		if (rte_lpm6c_add(lpm, &large_route_table[i].ip,
				large_route_table[i].depth, next_hop_add) == 0)
			status++;
	}
	/* End Timer. */
	total_time = rte_rdtsc() - begin;

	printf("Unique added entries = %d\n", status);
	printf("Average LPM Add: %g cycles\n",
			(double)total_time / NUM_ROUTE_ENTRIES);

	/* Measure single lookup (C). */
	total_time = 0;
	count = 0;

	for (i = 0; i < ITERATIONS; i++) {
		begin = rte_rdtsc();

		for (j = 0; j < NUM_IPS_ENTRIES; j++) {
			if (__rte_lpm6c_lookup(lpm, &large_ips_table[j].ip,
					&next_hop_return) != 0)
				count++;
		}

		total_time += rte_rdtsc() - begin;

	}
	printf("Average LPM Lookup: %.1f cycles (fails = %.1f%%)\n",
			(double)total_time / ((double)ITERATIONS * BATCH_SIZE),
			(count * 100.0) / (double)(ITERATIONS * BATCH_SIZE));

#ifdef RTE_LPM6C_X86_64_ASM
	/* Measure single lookup (inline assembly). */
	total_time = 0;
	count = 0;

	for (i = 0; i < ITERATIONS; i++) {
		begin = rte_rdtsc();

		for (j = 0; j < NUM_IPS_ENTRIES; j++) {
			if (__rte_lpm6c_lookup_asm(lpm,
					&large_ips_table[j].ip,
					&next_hop_return) != 0)
				count++;
		}

		total_time += rte_rdtsc() - begin;
	}
	printf("Average LPM Lookup ASM: %.1f cycles (fails = %.1f%%)\n",
			(double)total_time / ((double)ITERATIONS * BATCH_SIZE),
			(count * 100.0) / (double)(ITERATIONS * BATCH_SIZE));
#endif

	/* Measure bulk lookup (C). */
	total_time = 0;
	count = 0;

	ip_batch = rte_malloc(NULL, sizeof(*ip_batch) * NUM_IPS_ENTRIES,
			RTE_CACHE_LINE_SIZE);
	next_hops = rte_malloc(NULL, sizeof(*next_hops) * NUM_IPS_ENTRIES,
			RTE_CACHE_LINE_SIZE);
	if (ip_batch == NULL || next_hops == NULL) {
		rte_free(next_hops);
		rte_free(ip_batch);
		rte_lpm6c_free(lpm);
		printf("Failed to allocate bulk lookup arrays\n");
		return TEST_FAILED;
	}

	for (i = 0; i < NUM_IPS_ENTRIES; i++)
		ip_batch[i] = large_ips_table[i].ip;

	for (i = 0; i < ITERATIONS; i++) {

		/* Lookup per batch */
		begin = rte_rdtsc();
		__rte_lpm6c_lookup_bulk(lpm, ip_batch, next_hops,
				NUM_IPS_ENTRIES);
		total_time += rte_rdtsc() - begin;

		for (j = 0; j < NUM_IPS_ENTRIES; j++)
			if (next_hops[j] < 0)
				count++;
	}
	printf("BULK LPM Lookup: %.1f cycles (fails = %.1f%%)\n",
			(double)total_time / ((double)ITERATIONS * BATCH_SIZE),
			(count * 100.0) / (double)(ITERATIONS * BATCH_SIZE));

#ifdef RTE_LPM6C_X86_64_ASM
	/* Measure bulk lookup (inline assembly). */
	total_time = 0;
	count = 0;

	for (i = 0; i < ITERATIONS; i++) {

		/* Lookup per batch */
		begin = rte_rdtsc();
		__rte_lpm6c_lookup_bulk_asm(lpm, ip_batch, next_hops,
				NUM_IPS_ENTRIES);
		total_time += rte_rdtsc() - begin;

		for (j = 0; j < NUM_IPS_ENTRIES; j++)
			if (next_hops[j] < 0)
				count++;
	}
	printf("BULK LPM Lookup ASM: %.1f cycles (fails = %.1f%%)\n",
			(double)total_time / ((double)ITERATIONS * BATCH_SIZE),
			(count * 100.0) / (double)(ITERATIONS * BATCH_SIZE));
#endif

	/* Delete */
	status = 0;
	begin = rte_rdtsc();

	for (i = 0; i < NUM_ROUTE_ENTRIES; i++) {
		/* rte_lpm_delete(lpm, ip, depth) */
		status += rte_lpm6c_delete(lpm, &large_route_table[i].ip,
				large_route_table[i].depth);
	}

	total_time = rte_rdtsc() - begin;

	printf("Average LPM Delete: %g cycles\n",
			(double)total_time / NUM_ROUTE_ENTRIES);

	rte_free(next_hops);
	rte_free(ip_batch);
	rte_lpm6c_delete_all(lpm);
	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

REGISTER_PERF_TEST(lpm6c_perf_autotest, test_lpm6c_perf);
