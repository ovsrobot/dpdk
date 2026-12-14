/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016-2026 Alex Kiselev, alex at BisonRouter.com
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_errno.h>
#include <rte_lpm6c.h>
#include <rte_memory.h>
#include <rte_random.h>

#include "test.h"
#include "test_lpm6_data.h"

#define MAX_DEPTH       128
#define MAX_RULES       1000000
#define NUMBER_TBL8S    (1 << 16)
#define MAX_NUM_TBL8S   (1 << 21)

#define VERIFY_BULK_MAX 256
#define VERIFY_SINGLE_BULK_N 5

/*
 * Verify all available lookup variants (single C, single asm, bulk C,
 * bulk asm) on a vector of n IPv6 addresses.
 * exp_nh[i] holds the expected next hop on hit, or a negative value on miss.
 */
static int
lpm6c_verify_lookup_bulk(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ips,
		const int32_t *exp_nh, unsigned int n)
{
	int32_t res_c[VERIFY_BULK_MAX + 1];
#ifdef RTE_LPM6C_X86_64_ASM
	int32_t res_asm[VERIFY_BULK_MAX + 1];
	uint32_t nh_asm;
	int st_asm;
#endif
	uint32_t nh_c;
	int st_c;
	int exp_st;
	int32_t exp_bulk;
	unsigned int i;

	if (n > VERIFY_BULK_MAX) {
		printf("Batch size %u exceeds VERIFY_BULK_MAX %u\n",
				n, VERIFY_BULK_MAX);
		return -1;
	}

	for (i = 0; i < n; i++) {
		exp_st = exp_nh[i] < 0 ? -ENOENT : 0;

		nh_c = 0;
		st_c = __rte_lpm6c_lookup(lpm, &ips[i], &nh_c);
		if (st_c != exp_st ||
				(exp_st == 0 && nh_c != (uint32_t)exp_nh[i])) {
			printf("__rte_lpm6c_lookup mismatch at idx %u: "
					"got (%d, %u), exp (%d, %d)\n",
					i, st_c, nh_c, exp_st, exp_nh[i]);
			return -1;
		}

#ifdef RTE_LPM6C_X86_64_ASM
		nh_asm = 0;
		st_asm = __rte_lpm6c_lookup_asm(lpm, &ips[i], &nh_asm);
		if (st_asm != exp_st ||
				(exp_st == 0 &&
				nh_asm != (uint32_t)exp_nh[i])) {
			printf("__rte_lpm6c_lookup_asm mismatch at idx %u: "
					"got (%d, %u), exp (%d, %d)\n",
					i, st_asm, nh_asm, exp_st, exp_nh[i]);
			return -1;
		}
#endif
	}

	for (i = 0; i <= n; i++)
		res_c[i] = INT32_MIN;

	st_c = __rte_lpm6c_lookup_bulk(lpm, ips, res_c, n);
	if (st_c != 0 || res_c[n] != INT32_MIN) {
		printf("__rte_lpm6c_lookup_bulk failed for n=%u: "
				"status=%d, sentinel=0x%x\n",
				n, st_c, (unsigned int)res_c[n]);
		return -1;
	}

	for (i = 0; i < n; i++) {
		exp_bulk = exp_nh[i] < 0 ? -1 : exp_nh[i];
		if (res_c[i] != exp_bulk) {
			printf("__rte_lpm6c_lookup_bulk mismatch at idx %u/%u: "
					"got %d, exp %d\n",
					i, n, res_c[i], exp_bulk);
			return -1;
		}
	}

#ifdef RTE_LPM6C_X86_64_ASM
	for (i = 0; i <= n; i++)
		res_asm[i] = INT32_MIN;

	st_asm = __rte_lpm6c_lookup_bulk_asm(lpm, ips, res_asm, n);
	if (st_asm != 0 || res_asm[n] != INT32_MIN) {
		printf("__rte_lpm6c_lookup_bulk_asm failed for n=%u: "
				"status=%d, sentinel=0x%x\n",
				n, st_asm, (unsigned int)res_asm[n]);
		return -1;
	}

	for (i = 0; i < n; i++) {
		exp_bulk = exp_nh[i] < 0 ? -1 : exp_nh[i];
		if (res_asm[i] != exp_bulk) {
			printf("__rte_lpm6c_lookup_bulk_asm mismatch at "
					"idx %u/%u: got %d, exp %d\n",
					i, n, res_asm[i], exp_bulk);
			return -1;
		}
	}
#endif

	return 0;
}

/*
 * Verify all available lookup variants (single C, single asm, bulk C,
 * bulk asm) for a single IPv6 address. Bulk variants are called with
 * VERIFY_SINGLE_BULK_N (5) elements to exercise both the 4-way loop and
 * the scalar tail.
 */
static int
lpm6c_verify_lookup(const struct rte_lpm6c *lpm,
		const struct rte_ipv6_addr *ip,
		int exp_status, uint32_t exp_nh)
{
	struct rte_ipv6_addr ips[VERIFY_SINGLE_BULK_N];
	int32_t res_c[VERIFY_SINGLE_BULK_N + 1];
#ifdef RTE_LPM6C_X86_64_ASM
	int32_t res_asm[VERIFY_SINGLE_BULK_N + 1];
	uint32_t nh_asm;
	int st_asm;
#endif
	uint32_t nh_c;
	int32_t exp_bulk;
	int st_c;
	unsigned int i;

	nh_c = 0;
	st_c = __rte_lpm6c_lookup(lpm, ip, &nh_c);
	if (st_c != exp_status || (exp_status == 0 && nh_c != exp_nh)) {
		printf("__rte_lpm6c_lookup mismatch: got (%d, %u), "
				"exp (%d, %u)\n",
				st_c, nh_c, exp_status, exp_nh);
		return -1;
	}

#ifdef RTE_LPM6C_X86_64_ASM
	nh_asm = 0;
	st_asm = __rte_lpm6c_lookup_asm(lpm, ip, &nh_asm);
	if (st_asm != exp_status || (exp_status == 0 && nh_asm != exp_nh)) {
		printf("__rte_lpm6c_lookup_asm mismatch: got (%d, %u), "
				"exp (%d, %u)\n",
				st_asm, nh_asm, exp_status, exp_nh);
		return -1;
	}
#endif

	exp_bulk = exp_status == 0 ? (int32_t)exp_nh : -1;
	for (i = 0; i < VERIFY_SINGLE_BULK_N; i++) {
		ips[i] = *ip;
		res_c[i] = INT32_MIN;
	}
	res_c[VERIFY_SINGLE_BULK_N] = INT32_MIN;

	st_c = __rte_lpm6c_lookup_bulk(lpm, ips, res_c, VERIFY_SINGLE_BULK_N);
	if (st_c != 0 || res_c[VERIFY_SINGLE_BULK_N] != INT32_MIN) {
		printf("__rte_lpm6c_lookup_bulk failed: status=%d, "
				"sentinel=0x%x\n", st_c,
				(unsigned int)res_c[VERIFY_SINGLE_BULK_N]);
		return -1;
	}
	for (i = 0; i < VERIFY_SINGLE_BULK_N; i++) {
		if (res_c[i] != exp_bulk) {
			printf("__rte_lpm6c_lookup_bulk mismatch at lane %u: "
					"got %d, exp %d\n",
					i, res_c[i], exp_bulk);
			return -1;
		}
	}

#ifdef RTE_LPM6C_X86_64_ASM
	for (i = 0; i <= VERIFY_SINGLE_BULK_N; i++)
		res_asm[i] = INT32_MIN;

	st_asm = __rte_lpm6c_lookup_bulk_asm(lpm, ips, res_asm,
			VERIFY_SINGLE_BULK_N);
	if (st_asm != 0 || res_asm[VERIFY_SINGLE_BULK_N] != INT32_MIN) {
		printf("__rte_lpm6c_lookup_bulk_asm failed: status=%d, "
				"sentinel=0x%x\n", st_asm,
				(unsigned int)res_asm[VERIFY_SINGLE_BULK_N]);
		return -1;
	}
	for (i = 0; i < VERIFY_SINGLE_BULK_N; i++) {
		if (res_asm[i] != exp_bulk) {
			printf("__rte_lpm6c_lookup_bulk_asm mismatch at "
					"lane %u: got %d, exp %d\n",
					i, res_asm[i], exp_bulk);
			return -1;
		}
	}
#endif

	return 0;
}

/*
 * Check that rte_lpm6c_create fails gracefully for incorrect user input
 * arguments
 */
static int
test00_create_invalid(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* rte_lpm6c_create: lpm name == NULL */
	lpm = rte_lpm6c_create(NULL, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm == NULL, "Assertion failed: lpm == NULL");

	/* rte_lpm6c_create: max_rules = 0 */
	/* Note: __func__ inserts the function name, in this case "test00_create_invalid". */
	config.max_rules = 0;
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm == NULL, "Assertion failed: lpm == NULL");

	/* socket_id < -1 is invalid */
	config.max_rules = MAX_RULES;
	lpm = rte_lpm6c_create(__func__, -2, &config);
	TEST_ASSERT(lpm == NULL, "Assertion failed: lpm == NULL");

	/* rte_lpm6c_create: number_tbl8s = 0 */
	config.number_tbl8s = 0;
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm == NULL && rte_errno == EINVAL,
			"Assertion failed: lpm == NULL && rte_errno == EINVAL");

	/* rte_lpm6c_create: number_tbl8s is bigger than the maximum */
	config.number_tbl8s = MAX_NUM_TBL8S + 1;
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm == NULL && rte_errno == EINVAL,
			"Assertion failed: lpm == NULL && rte_errno == EINVAL");

	/* rte_lpm6c_create: max_rules exceeds hash table entry limit */
	config.number_tbl8s = NUMBER_TBL8S;
	config.max_rules = UINT32_MAX;
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm == NULL && rte_errno == EINVAL,
			"Assertion failed: lpm == NULL && rte_errno == EINVAL");

	/* rte_lpm6c_create: name length >= RTE_LPM6C_NAMESIZE */
	config.max_rules = MAX_RULES;
	lpm = rte_lpm6c_create("01234567890123456789012345678901",
			SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm == NULL && rte_errno == EINVAL,
			"Assertion failed: lpm == NULL && rte_errno == EINVAL");

	/* rte_lpm6c_create: config = NULL */
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, NULL);
	TEST_ASSERT(lpm == NULL && rte_errno == EINVAL,
			"Assertion failed: lpm == NULL && rte_errno == EINVAL");

	return TEST_SUCCESS;
}

/*
 * Creates two different LPM tables. Tries to create a third one with the same
 * name as the first one and expects the create function to return the same
 * pointer.
 */
static int
test01_create_multi(void)
{
	struct rte_lpm6c *lpm1 = NULL, *lpm2 = NULL, *lpm3 = NULL;
	struct rte_lpm6c_config config;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* rte_lpm6c_create: lpm name == LPM1 */
	lpm1 = rte_lpm6c_create("LPM1", SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm1 != NULL, "Assertion failed: lpm1 != NULL");

	/* rte_lpm6c_create: lpm name == LPM2 */
	lpm2 = rte_lpm6c_create("LPM2", SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm2 != NULL, "Assertion failed: lpm2 != NULL");

	/* rte_lpm6c_create: duplicate name fails with EEXIST */
	lpm3 = rte_lpm6c_create("LPM1", SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm3 == NULL && rte_errno == EEXIST,
			"Assertion failed: lpm3 == NULL && rte_errno == EEXIST");

	rte_lpm6c_free(lpm1);
	rte_lpm6c_free(lpm2);

	/* Two distinct 31-character names (max length) must not collide. */
	lpm1 = rte_lpm6c_create("long_lpm6c_name_prefix_0123456a",
			SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm1 != NULL, "Assertion failed: lpm1 != NULL");

	lpm2 = rte_lpm6c_create("long_lpm6c_name_prefix_0123456b",
			SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm2 != NULL, "Assertion failed: lpm2 != NULL");
	TEST_ASSERT(rte_lpm6c_find_existing(
			"long_lpm6c_name_prefix_0123456a") == lpm1,
			"rte_lpm6c_find_existing failed for first 31-char name");
	TEST_ASSERT(rte_lpm6c_find_existing(
			"long_lpm6c_name_prefix_0123456b") == lpm2,
			"rte_lpm6c_find_existing failed for second 31-char name");

	rte_lpm6c_free(lpm1);
	rte_lpm6c_free(lpm2);

	return TEST_SUCCESS;
}

/*
 * Create lpm table then delete lpm table 20 times
 * Use a slightly different rules size each time
 */
static int
test02_free_multi(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	int32_t i;

	config = (struct rte_lpm6c_config){
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* rte_lpm6c_free: Free NULL */
	for (i = 0; i < 20; i++) {
		config.max_rules = MAX_RULES - i;
		lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
		TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

		rte_lpm6c_free(lpm);
	}

	/* Can not test free so return success */
	return TEST_SUCCESS;
}

/*
 * Call rte_lpm6c_free for NULL pointer user input. Note: free has no return and
 * therefore it is impossible to check for failure but this test is added to
 * increase function coverage metrics and to validate that freeing null does
 * not crash.
 */
static int
test03_free_null(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	rte_lpm6c_free(lpm);
	rte_lpm6c_free(NULL);
	return TEST_SUCCESS;
}

/*
 * Check that rte_lpm6c_add fails gracefully for incorrect user input arguments
 */
static int
test04_add_invalid(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;

	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint8_t depth = 24, next_hop = 100;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* rte_lpm6c_add: lpm == NULL */
	status = rte_lpm6c_add(NULL, &ip, depth, next_hop);
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	/*Create valid lpm to use in rest of test. */
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	/* rte_lpm6c_add: depth < 1 */
	status = rte_lpm6c_add(lpm, &ip, 0, next_hop);
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	/* rte_lpm6c_add: depth > MAX_DEPTH */
	status = rte_lpm6c_add(lpm, &ip, (MAX_DEPTH + 1), next_hop);
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	/* rte_lpm6c_add: next_hop > RTE_LPM6C_TBL8_BITMASK */
	status = rte_lpm6c_add(lpm, &ip, depth, RTE_LPM6C_TBL8_BITMASK + 1);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	status = rte_lpm6c_add(lpm, &ip, depth, UINT32_MAX);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Check that rte_lpm6c_delete fails gracefully for incorrect user input
 * arguments
 */
static int
test05_delete_invalid(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint8_t depth = 24;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* rte_lpm_delete: lpm == NULL */
	status = rte_lpm6c_delete(NULL, &ip, depth);
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	/*Create valid lpm to use in rest of test. */
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	/* rte_lpm_delete: depth < 1 */
	status = rte_lpm6c_delete(lpm, &ip, 0);
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	/* rte_lpm_delete: depth > MAX_DEPTH */
	status = rte_lpm6c_delete(lpm, &ip, (MAX_DEPTH + 1));
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Check that single-address lookup entry points fail gracefully
 * for incorrect user input arguments.
 */
static int
test06_lookup_invalid(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint32_t next_hop_return = 0;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* rte_lpm6c_lookup: lpm == NULL */
	status = rte_lpm6c_lookup(NULL, &ip, &next_hop_return);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* __rte_lpm6c_lookup: lpm == NULL */
	status = __rte_lpm6c_lookup(NULL, &ip, &next_hop_return);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

#ifdef RTE_LPM6C_X86_64_ASM
	/* __rte_lpm6c_lookup_asm: lpm == NULL */
	status = __rte_lpm6c_lookup_asm(NULL, &ip, &next_hop_return);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");
#endif

	/* Create valid lpm to use in rest of test. */
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	/* rte_lpm6c_lookup: ip = NULL */
	status = rte_lpm6c_lookup(lpm, NULL, &next_hop_return);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* rte_lpm6c_lookup: next_hop = NULL */
	status = rte_lpm6c_lookup(lpm, &ip, NULL);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* __rte_lpm6c_lookup: ip = NULL */
	status = __rte_lpm6c_lookup(lpm, NULL, &next_hop_return);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* __rte_lpm6c_lookup: next_hop = NULL */
	status = __rte_lpm6c_lookup(lpm, &ip, NULL);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

#ifdef RTE_LPM6C_X86_64_ASM
	/* __rte_lpm6c_lookup_asm: ip = NULL */
	status = __rte_lpm6c_lookup_asm(lpm, NULL, &next_hop_return);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* __rte_lpm6c_lookup_asm: next_hop = NULL */
	status = __rte_lpm6c_lookup_asm(lpm, &ip, NULL);
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");
#endif

	/* Valid arguments on an empty table must return a lookup miss. */
	status = __rte_lpm6c_lookup(lpm, &ip, &next_hop_return);
	TEST_ASSERT(status == -ENOENT, "Assertion failed: status == -ENOENT");
#ifdef RTE_LPM6C_X86_64_ASM
	status = __rte_lpm6c_lookup_asm(lpm, &ip, &next_hop_return);
	TEST_ASSERT(status == -ENOENT, "Assertion failed: status == -ENOENT");
#endif

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Check that bulk lookup entry points fail gracefully
 * for incorrect user input arguments.
 */
static int
test07_lookup_bulk_invalid(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ips[10];
	int32_t next_hop_return[10];
	unsigned int i;
	int32_t status = 0;

	memset(ips, 0, sizeof(ips));

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* rte_lpm6c_lookup_bulk: lpm == NULL */
	status = rte_lpm6c_lookup_bulk(NULL, ips, next_hop_return, RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* __rte_lpm6c_lookup_bulk: lpm == NULL */
	status = __rte_lpm6c_lookup_bulk(NULL, ips, next_hop_return,
			RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

#ifdef RTE_LPM6C_X86_64_ASM
	/* __rte_lpm6c_lookup_bulk_asm: lpm == NULL */
	status = __rte_lpm6c_lookup_bulk_asm(NULL, ips, next_hop_return,
			RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");
#endif

	/* Create valid lpm to use in rest of test. */
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	/* rte_lpm6c_lookup_bulk: ip = NULL */
	status = rte_lpm6c_lookup_bulk(lpm, NULL, next_hop_return, RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* rte_lpm6c_lookup_bulk: next_hop = NULL */
	status = rte_lpm6c_lookup_bulk(lpm, ips, NULL, RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* __rte_lpm6c_lookup_bulk: ip = NULL */
	status = __rte_lpm6c_lookup_bulk(lpm, NULL, next_hop_return,
			RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* __rte_lpm6c_lookup_bulk: next_hop = NULL */
	status = __rte_lpm6c_lookup_bulk(lpm, ips, NULL, RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

#ifdef RTE_LPM6C_X86_64_ASM
	/* __rte_lpm6c_lookup_bulk_asm: ip = NULL */
	status = __rte_lpm6c_lookup_bulk_asm(lpm, NULL, next_hop_return,
			RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");

	/* __rte_lpm6c_lookup_bulk_asm: next_hop = NULL */
	status = __rte_lpm6c_lookup_bulk_asm(lpm, ips, NULL, RTE_DIM(ips));
	TEST_ASSERT(status == -EINVAL, "Assertion failed: status == -EINVAL");
#endif

	/* Valid arguments on an empty table must return misses, and n=0 is a no-op. */
	next_hop_return[0] = INT32_MIN;
	status = __rte_lpm6c_lookup_bulk(lpm, ips, next_hop_return, 0);
	TEST_ASSERT(status == 0 && next_hop_return[0] == INT32_MIN,
			"Assertion failed: status == 0 && next_hop_return[0] == INT32_MIN");
#ifdef RTE_LPM6C_X86_64_ASM
	next_hop_return[0] = INT32_MIN;
	status = __rte_lpm6c_lookup_bulk_asm(lpm, ips, next_hop_return, 0);
	TEST_ASSERT(status == 0 && next_hop_return[0] == INT32_MIN,
			"Assertion failed: status == 0 && next_hop_return[0] == INT32_MIN");
#endif
	memset(next_hop_return, 0, sizeof(next_hop_return));
	status = __rte_lpm6c_lookup_bulk(lpm, ips, next_hop_return,
			RTE_DIM(ips));
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	for (i = 0; i < RTE_DIM(ips); i++)
		TEST_ASSERT(next_hop_return[i] == -1, "Assertion failed: next_hop_return[i] == -1");
#ifdef RTE_LPM6C_X86_64_ASM
	memset(next_hop_return, 0, sizeof(next_hop_return));
	status = __rte_lpm6c_lookup_bulk_asm(lpm, ips, next_hop_return,
			RTE_DIM(ips));
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	for (i = 0; i < RTE_DIM(ips); i++)
		TEST_ASSERT(next_hop_return[i] == -1, "Assertion failed: next_hop_return[i] == -1");
#endif

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Checks that rte_lpm6c_delete_bulk_func fails gracefully for incorrect user
 * input arguments
 */
static int
test08_delete_bulk_invalid(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ips[10];
	uint8_t depth[10];
	int32_t status = 0;

	memset(ips, 0, sizeof(ips));
	memset(depth, 0, sizeof(depth));

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* rte_lpm6c_delete: lpm == NULL */
	status = rte_lpm6c_delete_bulk_func(NULL, ips, depth, RTE_DIM(ips));
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	/*Create valid lpm to use in rest of test. */
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	/* rte_lpm6c_delete: ip = NULL */
	status = rte_lpm6c_delete_bulk_func(lpm, NULL, depth, RTE_DIM(ips));
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	/* rte_lpm6c_delete: next_hop = NULL */
	status = rte_lpm6c_delete_bulk_func(lpm, ips, NULL, RTE_DIM(ips));
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Call add, lookup and delete for a single rule with depth < 24.
 * Check all the combinations for the first three bytes that result in a hit.
 * Delete the rule and check that the same test returns a miss.
 */
static int
test09_rule_depth_lt24(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	struct rte_ipv6_addr ip_batch[UINT8_MAX];
	int32_t exp_nh[UINT8_MAX];
	uint8_t depth = 16;
	uint32_t next_hop_add = 100;
	int32_t status = 0;
	uint8_t i;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	for (i = 0; i < UINT8_MAX; i++) {
		ip.a[2] = i;
		ip_batch[i] = ip;
		exp_nh[i] = (int32_t)next_hop_add;
	}
	status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, UINT8_MAX);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	for (i = 0; i < UINT8_MAX; i++)
		exp_nh[i] = -1;
	status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, UINT8_MAX);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Adds max_rules + 1 and expects a failure. Deletes a rule, then adds
 * another one and expects success.
 */
static int
test10_max_rules(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint8_t depth;
	uint32_t next_hop_add = 100;
	int32_t status = 0;
	int i;

	config = (struct rte_lpm6c_config){
		.max_rules = 127,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	for (i = 1; i < 128; i++) {
		depth = (uint8_t)i;
		status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	depth = 128;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == -ENOSPC, "Assertion failed: status == -ENOSPC");

	depth = 127;
	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 128;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Creates an LPM table with a small number of tbl8s and exhaust them in the
 * middle of the process of creating a rule.
 */
static int
test11_tbl8_exhaust(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint8_t depth;
	uint32_t next_hop_add = 100;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = 3,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	depth = 128;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip.a[0] = 1;
	depth = 25;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 33;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 41;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 49;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 64;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 80;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == -ENOSPC, "Assertion failed: status == -ENOSPC");
	TEST_ASSERT(rte_lpm6c_used_rules(lpm) == 3,
			"Assertion failed: rte_lpm6c_used_rules(lpm) == 3");
	TEST_ASSERT(rte_lpm6c_tbl8_in_use(lpm) == 3,
			"Assertion failed: rte_lpm6c_tbl8_in_use(lpm) == 3");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Creates an LPM table with a small number of tbl8s and exhaust them in the
 * middle of the process of adding a rule when there is already an existing rule
 * in that position and needs to be extended.
 */
static int
test12_tbl8_exhaust_split(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint8_t depth;
	uint32_t next_hop_add = 100;
	int32_t status = 0;

	struct rte_ipv6_addr split_a;
	struct rte_ipv6_addr split_b;
	struct rte_ipv6_addr root_ip;

	split_a = (struct rte_ipv6_addr)RTE_IPV6(0x0100, 0, 0x1122, 0x3344, 0, 0, 0, 0);
	split_b = (struct rte_ipv6_addr)RTE_IPV6(0x0100, 0, 0x1199, 0x5566, 0, 0, 0, 0);
	root_ip = (struct rte_ipv6_addr)RTE_IPV6(0x0200, 0, 0, 0, 0, 0, 0, 0);

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = 2,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	depth = 128;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip.a[0] = 1;
	depth = 41;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 49;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == -ENOSPC, "Assertion failed: status == -ENOSPC");

	/*
	 * Verify 2-tbl8 split fails cleanly with 1 tbl8 free, 1-tbl8 split
	 * succeeds, and 0-tbl8 operations (/24 add and rule update) still
	 * succeed once the pool is full.
	 */
	rte_lpm6c_delete_all(lpm);

	status = rte_lpm6c_add(lpm, &split_a, 64, 10);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	TEST_ASSERT(rte_lpm6c_tbl8_available(lpm) == 1,
			"Assertion failed: rte_lpm6c_tbl8_available(lpm) == 1");

	/* Diverges at byte 5: requires 2 tbl8s (intermediate + destination). */
	status = rte_lpm6c_add(lpm, &split_b, 64, 20);
	TEST_ASSERT(status == -ENOSPC, "Assertion failed: status == -ENOSPC");
	TEST_ASSERT(rte_lpm6c_used_rules(lpm) == 1,
			"Assertion failed: rte_lpm6c_used_rules(lpm) == 1");
	TEST_ASSERT(rte_lpm6c_tbl8_in_use(lpm) == 1,
			"Assertion failed: rte_lpm6c_tbl8_in_use(lpm) == 1");
	status = lpm6c_verify_lookup(lpm, &split_a, 0, 10);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	/* Intermediate table is the destination table: requires 1 tbl8. */
	status = rte_lpm6c_add(lpm, &split_a, 48, 30);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	TEST_ASSERT(rte_lpm6c_tbl8_available(lpm) == 0,
			"Assertion failed: rte_lpm6c_tbl8_available(lpm) == 0");

	/* Pool is now empty: updating an existing rule and adding /24 succeed. */
	status = rte_lpm6c_add(lpm, &split_a, 64, 40);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	status = lpm6c_verify_lookup(lpm, &split_a, 0, 40);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_add(lpm, &root_ip, 24, 50);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	status = lpm6c_verify_lookup(lpm, &root_ip, 0, 50);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Creates an LPM table with max_rules = 2 and tries to add 3 rules.
 * Delete one of the rules and tries to add the third one again.
 */
static int
test13_max_rules_small(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint8_t depth;
	uint32_t next_hop_add = 100;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = 2,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	depth = 1;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 2;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 3;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == -ENOSPC, "Assertion failed: status == -ENOSPC");

	depth = 2;
	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 3;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Add 2^12 routes with different first 12 bits and depth 25.
 * Add one more route with the same depth and check that results in a failure.
 * After that delete the last rule and create the one that was attempted to be
 * created. This checks tbl8 exhaustion.
 */
static int
test14_tbl8_exhaust_d25(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint8_t depth = 25;
	uint32_t next_hop_add = 100;
	int32_t status = 0;
	int i;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = 256,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	for (i = 0; i < 256; i++) {
		ip.a[0] = (uint8_t)i;
		status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	ip.a[0] = 255;
	ip.a[1] = 1;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == -ENOSPC, "Assertion failed: status == -ENOSPC");

	ip.a[0] = 255;
	ip.a[1] = 0;
	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip.a[0] = 255;
	ip.a[1] = 1;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Call add, lookup and delete for a single rule with depth = 24
 */
static int
test15_rule_depth_24(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6_ADDR_UNSPEC;
	uint8_t depth = 24;
	uint32_t next_hop_add = 100;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Call add, lookup and delete for a single rule with depth > 24
 */
static int
test16_rule_depth_gt24(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6(0x0c0c, 0x0100, 0, 0, 0, 0, 0, 0);
	uint8_t depth = 128;
	uint32_t next_hop_add = 100;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Use rte_lpm6c_add to add rules which effect only the second half of the lpm
 * table. Use all possible depths ranging from 1..32. Set the next hop = to the
 * depth. Check lookup hit for on every add and check for lookup miss on the
 * first half of the lpm table after each add. Finally delete all rules going
 * backwards (i.e. from depth = 32 ..1) and carry out a lookup after each
 * delete. The lookup should return the next_hop_add value related to the
 * previous depth value (i.e. depth -1).
 */
static int
test17_depth_1_to_16(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip1 =
		RTE_IPV6(0x7fff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff);
	struct rte_ipv6_addr ip2 = RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	uint8_t depth;
	uint32_t next_hop_add;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	/* Loop with rte_lpm6c_add. */
	for (depth = 1; depth <= 16; depth++) {
		/* Let the next_hop_add value = depth. Just for change. */
		next_hop_add = depth;

		status = rte_lpm6c_add(lpm, &ip2, depth, next_hop_add);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");

		/* Check IP in first half of tbl24 which should be empty. */
		status = lpm6c_verify_lookup(lpm, &ip1, -ENOENT, 0);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");

		status = lpm6c_verify_lookup(lpm, &ip2, 0, next_hop_add);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	/* Loop with rte_lpm6c_delete. */
	for (depth = 16; depth >= 1; depth--) {
		next_hop_add = (depth - 1);

		status = rte_lpm6c_delete(lpm, &ip2, depth);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");

		if (depth != 1)
			status = lpm6c_verify_lookup(lpm, &ip2, 0,
					next_hop_add);
		else
			status = lpm6c_verify_lookup(lpm, &ip2, -ENOENT, 0);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");

		status = lpm6c_verify_lookup(lpm, &ip1, -ENOENT, 0);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * - Add & lookup to hit invalid TBL24 entry
 * - Add & lookup to hit valid TBL24 entry not extended
 * - Add & lookup to hit valid extended TBL24 entry with invalid TBL8 entry
 * - Add & lookup to hit valid extended TBL24 entry with valid TBL8 entry
 */
static int
test18_tbl24_tbl8_hit(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip, ip_1, ip_2;
	uint8_t depth, depth_1, depth_2;
	uint32_t next_hop_add, next_hop_add_1, next_hop_add_2;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* Add & lookup to hit invalid TBL24 entry */
	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 24;
	next_hop_add = 100;

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	/* Add & lookup to hit valid TBL24 entry not extended */
	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 23;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 24;
	next_hop_add = 101;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 24;

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 23;

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	/* Add & lookup to hit valid extended TBL24 entry with invalid TBL8
	 * entry.
	 */
	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 32;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0x0005, 0, 0, 0, 0, 0, 0);
	depth = 32;
	next_hop_add = 101;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 32;
	next_hop_add = 100;

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	/* Add & lookup to hit valid extended TBL24 entry with valid TBL8
	 * entry
	 */
	ip_1 = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth_1 = 25;
	next_hop_add_1 = 101;

	ip_2 = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0x0005, 0, 0, 0, 0, 0, 0);
	depth_2 = 32;
	next_hop_add_2 = 102;

	status = rte_lpm6c_add(lpm, &ip_1, depth_1, next_hop_add_1);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_1, 0, next_hop_add_1);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_add(lpm, &ip_2, depth_2, next_hop_add_2);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_2, 0, next_hop_add_2);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip_2, depth_2);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_2, 0, next_hop_add_1);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip_1, depth_1);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_1, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * - Add rule that covers a TBL24 range previously invalid & lookup (& delete &
 *   lookup)
 * - Add rule that extends a TBL24 invalid entry & lookup (& delete & lookup)
 * - Add rule that extends a TBL24 valid entry & lookup for both rules (&
 *   delete & lookup)
 * - Add rule that updates the next hop in TBL24 & lookup (& delete & lookup)
 * - Add rule that updates the next hop in TBL8 & lookup (& delete & lookup)
 * - Delete a rule that is not present in the TBL24 & lookup
 * - Delete a rule that is not present in the TBL8 & lookup
 */
static int
test19_rule_update_del(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip;
	uint8_t depth;
	uint32_t next_hop_add;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* Add rule that covers a TBL24 range previously invalid & lookup
	 * (& delete & lookup)
	 */
	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 16;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 25;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	/*
	 * Add rule that extends a TBL24 valid entry & lookup for both rules
	 * (& delete & lookup)
	 */

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 24;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0x000a, 0, 0, 0, 0, 0, 0);
	depth = 32;
	next_hop_add = 101;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	next_hop_add = 100;

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 24;

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0x000a, 0, 0, 0, 0, 0, 0);
	depth = 32;

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	/*
	 * Add rule that updates the next hop in TBL24 & lookup
	 * (& delete & lookup)
	 */

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 24;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	next_hop_add = 101;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	/*
	 * Add rule that updates the next hop in TBL8 & lookup
	 * (& delete & lookup)
	 */

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 32;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	next_hop_add = 101;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	/* Delete a rule that is not present in the TBL24 & lookup */

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 24;

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_delete_all(lpm);

	/* Delete a rule that is not present in the TBL8 & lookup */

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 32;

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status < 0, "Assertion failed: status < 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Add two rules, lookup to hit the more specific one, lookup to hit the less
 * specific one delete the less specific rule and lookup previous values again;
 * add a more specific rule than the existing rule, lookup again
 */
static int
test20_specific_rules(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip;
	uint8_t depth;
	uint32_t next_hop_add;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 24;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0x000a);
	depth = 128;
	next_hop_add = 101;

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	next_hop_add = 100;

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 24;

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0x000a);
	depth = 128;

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Adds 3 rules and look them up through all lookup variants.
 * Includes in the lookup a fourth IP address that won't match
 * and checks that the result is as expected.
 */
static int
test21_lookup_bulk(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip_batch[4];
	int32_t exp_nh[4];
	uint8_t depth;
	uint32_t next_hop_add;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	ip_batch[0] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0001, 0, 0, 0, 0, 0);
	depth = 48;
	next_hop_add = 100;

	status = rte_lpm6c_add(lpm, &ip_batch[0], depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip_batch[1] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0002, 0, 0, 0, 0, 0);
	depth = 48;
	next_hop_add = 101;

	status = rte_lpm6c_add(lpm, &ip_batch[1], depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip_batch[2] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0003, 0, 0, 0, 0, 0);
	depth = 48;
	next_hop_add = 102;

	status = rte_lpm6c_add(lpm, &ip_batch[2], depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip_batch[3] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0004, 0, 0, 0, 0, 0);

	exp_nh[0] = 100;
	exp_nh[1] = 101;
	exp_nh[2] = 102;
	exp_nh[3] = -1;

	status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, 4);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Adds 5 rules and look them up.
 * Use the delete_bulk function to delete two of them. Lookup again.
 * Use the delete_bulk function to delete one more. Lookup again.
 * Use the delete_bulk function to delete two more, one invalid. Lookup again.
 * Use the delete_bulk function to delete the remaining one. Lookup again.
 */
static int
test22_delete_bulk(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip_batch[5];
	int32_t exp_nh[5];
	uint8_t depth[5];
	uint32_t next_hop_add;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	/* Adds 5 rules and look them up */

	ip_batch[0] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0001, 0, 0, 0, 0, 0);
	depth[0] = 48;
	next_hop_add = 101;

	status = rte_lpm6c_add(lpm, &ip_batch[0], depth[0], next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip_batch[1] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0002, 0, 0, 0, 0, 0);
	depth[1] = 48;
	next_hop_add = 102;

	status = rte_lpm6c_add(lpm, &ip_batch[1], depth[1], next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip_batch[2] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0003, 0, 0, 0, 0, 0);
	depth[2] = 48;
	next_hop_add = 103;

	status = rte_lpm6c_add(lpm, &ip_batch[2], depth[2], next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip_batch[3] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0004, 0, 0, 0, 0, 0);
	depth[3] = 48;
	next_hop_add = 104;

	status = rte_lpm6c_add(lpm, &ip_batch[3], depth[3], next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip_batch[4] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0005, 0, 0, 0, 0, 0);
	depth[4] = 48;
	next_hop_add = 105;

	status = rte_lpm6c_add(lpm, &ip_batch[4], depth[4], next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	exp_nh[0] = 101;
	exp_nh[1] = 102;
	exp_nh[2] = 103;
	exp_nh[3] = 104;
	exp_nh[4] = 105;
	status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, 5);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	/* Use the delete_bulk function to delete two of them. Lookup again */

	status = rte_lpm6c_delete_bulk_func(lpm, &ip_batch[0], depth, 2);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	exp_nh[0] = -1;
	exp_nh[1] = -1;
	status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, 5);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	/* Use the delete_bulk function to delete one more. Lookup again */

	status = rte_lpm6c_delete_bulk_func(lpm, &ip_batch[2], depth, 1);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	exp_nh[2] = -1;
	status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, 5);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	/* Use the delete_bulk function to delete two, one invalid. Lookup again */

	ip_batch[4] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0006, 0, 0, 0, 0, 0);
	status = rte_lpm6c_delete_bulk_func(lpm, &ip_batch[3], depth, 2);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	ip_batch[4] = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0x0005, 0, 0, 0, 0, 0);
	exp_nh[3] = -1;
	status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, 5);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	/* Use the delete_bulk function to delete the remaining one. Lookup again */

	status = rte_lpm6c_delete_bulk_func(lpm, &ip_batch[4], depth, 1);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	exp_nh[4] = -1;
	status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, 5);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Add an extended rule (i.e. depth greater than 24, lookup (hit), delete,
 * lookup (miss) in a for loop of 30 times. This will check tbl8 extension
 * and contraction.
 */
static int
test23_tbl8_reuse(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	uint32_t i;
	struct rte_ipv6_addr ip;
	uint8_t depth;
	uint32_t next_hop_add;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	ip = (struct rte_ipv6_addr)RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	depth = 128;
	next_hop_add = 100;

	for (i = 0; i < 30; i++) {
		status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");

		status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");

		status = rte_lpm6c_delete(lpm, &ip, depth);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");

		status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Sequence of operations for find existing lpm table
 *
 *  - create table
 *  - find existing table: hit
 *  - find non-existing table: miss
 */
static int
test24_find_existing(void)
{
	struct rte_lpm6c *lpm = NULL, *result = NULL;
	struct rte_lpm6c_config config;

	config = (struct rte_lpm6c_config){
		.max_rules = 256 * 32,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/* Create lpm  */
	lpm = rte_lpm6c_create("lpm_find_existing", SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	/* Try to find existing lpm */
	result = rte_lpm6c_find_existing("lpm_find_existing");
	TEST_ASSERT(result == lpm, "Assertion failed: result == lpm");

	/* Try to find non-existing lpm */
	result = rte_lpm6c_find_existing("lpm_find_non_existing");
	TEST_ASSERT(result == NULL, "Assertion failed: result == NULL");

	/* Cleanup. */
	rte_lpm6c_delete_all(lpm);
	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Add a set of random routes with random depths.
 * Lookup different IP addresses that match the routes previously added.
 * Checks that the next hop is the expected one.
 * The routes, IP addresses and expected result for every case have been
 * precalculated by using a python script and stored in a .h file.
 */
static int
test25_large_table(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip;
	struct rte_ipv6_addr ip_batch[7];
	int32_t exp_nh[7];
	uint32_t i;
	unsigned int batch;
	unsigned int k;
	uint8_t depth;
	uint32_t next_hop_add;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	for (i = 0; i < 1000; i++) {
		ip = large_route_table[i].ip;
		depth = large_route_table[i].depth;
		next_hop_add = large_route_table[i].next_hop;
		status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	/* generate large IPS table and expected next_hops */
	generate_large_ips_table(1);

	batch = 1;
	i = 0;
	while (i < 100000) {
		if (batch > 100000 - i)
			batch = 100000 - i;
		for (k = 0; k < batch; k++) {
			ip_batch[k] = large_ips_table[i + k].ip;
			exp_nh[k] = (int32_t)large_ips_table[i + k].next_hop;
		}
		status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, batch);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");

		i += batch;
		batch = (batch % 7) + 1;
	}

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Test for overwriting of tbl8:
 *  - add rule /32 and lookup
 *  - add new rule /24 and lookup
 *	- add third rule /25 and lookup
 *	- lookup /32 and /24 rule to ensure the table has not been overwritten.
 */
static int
test26_tbl8_no_overwrite(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip_10_32 = RTE_IPV6(0x0a0a, 0x0a02, 0, 0, 0, 0, 0, 0);
	struct rte_ipv6_addr ip_10_24 = RTE_IPV6(0x0a0a, 0x0a00, 0, 0, 0, 0, 0, 0);
	struct rte_ipv6_addr ip_20_25 = RTE_IPV6(0x0a0a, 0x1402, 0, 0, 0, 0, 0, 0);
	uint8_t d_ip_10_32 = 32;
	uint8_t	d_ip_10_24 = 24;
	uint8_t	d_ip_20_25 = 25;
	uint32_t next_hop_ip_10_32 = 100;
	uint32_t next_hop_ip_10_24 = 105;
	uint32_t next_hop_ip_20_25 = 111;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	status = rte_lpm6c_add(lpm, &ip_10_32, d_ip_10_32, next_hop_ip_10_32);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_10_32, 0, next_hop_ip_10_32);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_add(lpm, &ip_10_24, d_ip_10_24, next_hop_ip_10_24);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_10_24, 0, next_hop_ip_10_24);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_add(lpm, &ip_20_25, d_ip_20_25, next_hop_ip_20_25);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_20_25, 0, next_hop_ip_20_25);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_10_32, 0, next_hop_ip_10_32);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip_10_24, 0, next_hop_ip_10_24);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Add a rule that reaches the end of the tree.
 * Add a rule that is more generic than the first one.
 * Check every possible combination that produces a match for the second rule.
 * This tests tbl expansion.
 */
static int
test27_tbl_expansion(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip =
		RTE_IPV6(0x8080, 0x8080, 0x8080, 0x8080, 0x8080, 0x8080, 0x8080, 0);
	struct rte_ipv6_addr ip_batch[256];
	int32_t exp_nh[256];
	uint8_t depth = 128;
	uint32_t next_hop_add = 100;
	int32_t status = 0;
	int i, j;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	depth = 128;
	next_hop_add = 128;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	depth = 112;
	next_hop_add = 112;
	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	for (i = 0; i < 256; i++) {
		ip.a[14] = (uint8_t)i;
		for (j = 0; j < 256; j++) {
			ip.a[15] = (uint8_t)j;
			ip_batch[j] = ip;
			if (i == 0 && j == 0)
				exp_nh[j] = 128;
			else
				exp_nh[j] = 112;
		}
		status = lpm6c_verify_lookup_bulk(lpm, ip_batch, exp_nh, 256);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

/*
 * Call add, lookup and delete for a single rule with maximum 21bit next_hop
 * size.
 * Check that next_hop returned from lookup is equal to provisioned value.
 * Delete the rule and check that the same test returns a miss.
 */
static int
test28_max_next_hop(void)
{
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_ipv6_addr ip = RTE_IPV6(0, 0, 0, 0, 0, 0, 0, 0);
	uint8_t depth = 16;
	uint32_t next_hop_add = 0x001FFFFF;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	status = rte_lpm6c_add(lpm, &ip, depth, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, 0, next_hop_add);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = rte_lpm6c_delete(lpm, &ip, depth);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = lpm6c_verify_lookup(lpm, &ip, -ENOENT, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}

#ifdef RTE_LPM6C_X86_64_ASM
/*
 * The rules of test29, they are kept to make the addresses to look up of
 * them and to delete them.
 */
struct asm_test_rule {
	struct rte_ipv6_addr ip;
	uint8_t depth;
};

static struct asm_test_rule asm_test_rules[2048];
static unsigned int asm_test_nb_rules;

static int
asm_test_rule_add(struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		uint8_t depth, uint32_t next_hop)
{
	struct asm_test_rule *rule;

	if (asm_test_nb_rules == RTE_DIM(asm_test_rules))
		return -ENOSPC;

	rule = &asm_test_rules[asm_test_nb_rules++];
	rule->ip = *ip;
	rule->depth = depth;

	return rte_lpm6c_add(lpm, ip, depth, next_hop);
}

/* Invert a bit of the address, bit 0 is the most significant one. */
static inline void
asm_test_flip_bit(struct rte_ipv6_addr *ip, unsigned int bit)
{
	ip->a[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
}

/*
 * Addresses passed to asm_test_lookup() are also looked up in bursts:
 * __rte_lpm6c_lookup_bulk_asm() (the inline assembly burst lookup) must match
 * __rte_lpm6c_lookup_bulk() (the C burst lookup), and both must match the
 * next hop from __rte_lpm6c_lookup() or -1 on miss.
 *
 * Burst sizes cycle through 1..ASM_TEST_BURST_MAX to exercise both the 4-way
 * interleaved loop and the scalar tail across mixed address paths.
 */
#define ASM_TEST_BURST_MAX 67

static struct rte_ipv6_addr asm_test_burst_ips[ASM_TEST_BURST_MAX];
static int32_t asm_test_burst_exp[ASM_TEST_BURST_MAX];
static unsigned int asm_test_burst_nb;
static unsigned int asm_test_burst_size = 1;
static unsigned int asm_test_nb_bursts;

/* Look up buffered burst addresses and compare C vs. assembly bulk results. */
static int
asm_test_burst_flush(const struct rte_lpm6c *lpm)
{
	/* Extra sentinel element that must not be overwritten. */
	int32_t next_hops[ASM_TEST_BURST_MAX + 1];
	int32_t next_hops_asm[ASM_TEST_BURST_MAX + 1];
	const unsigned int n = asm_test_burst_nb;
	int status, status_asm;
	unsigned int i, j;

	asm_test_burst_nb = 0;
	/* Advance to the next burst size. */
	asm_test_burst_size = asm_test_burst_size % ASM_TEST_BURST_MAX + 1;
	if (n == 0)
		return 0;

	for (i = 0; i <= n; i++) {
		next_hops[i] = INT32_MIN;
		next_hops_asm[i] = INT32_MIN;
	}

	status = __rte_lpm6c_lookup_bulk(lpm, asm_test_burst_ips, next_hops, n);
	status_asm = __rte_lpm6c_lookup_bulk_asm(lpm, asm_test_burst_ips,
			next_hops_asm, n);
	asm_test_nb_bursts++;

	if (status != 0 || status_asm != 0 || next_hops[n] != INT32_MIN ||
			next_hops_asm[n] != INT32_MIN) {
		printf("Burst of %u addresses: bulk status %d, bulk asm "
				"status %d, sentinel element is "
				"0x%x and 0x%x\n", n, status, status_asm,
				(unsigned int)next_hops[n],
				(unsigned int)next_hops_asm[n]);
		return -1;
	}

	for (i = 0; i < n; i++) {
		if (next_hops[i] == asm_test_burst_exp[i] &&
				next_hops_asm[i] == asm_test_burst_exp[i])
			continue;

		printf("Burst of %u addresses, address %u ", n, i);
		for (j = 0; j < RTE_IPV6_ADDR_SIZE; j++)
			printf("%02x%s", asm_test_burst_ips[i].a[j],
					(j % 2 == 1 && j != 15) ? ":" : "");
		printf(": lookup %d, bulk %d, bulk asm %d\n",
				asm_test_burst_exp[i], next_hops[i],
				next_hops_asm[i]);
		return -1;
	}

	return 0;
}

/*
 * Compare the C single lookup (__rte_lpm6c_lookup) against the inline assembly
 * lookup (__rte_lpm6c_lookup_asm). Both must return the same status and next
 * hop on hits and misses.
 *
 * Pre-initialize next_hop variables to 0 because the C lookup leaves next_hop
 * untouched on skipped-level misses with no fallback rule, whereas the
 * assembly lookup writes 0.
 *
 * Also buffers each address for burst verification; call
 * asm_test_burst_flush() before modifying rules.
 */
static int
asm_test_lookup(const struct rte_lpm6c *lpm, const struct rte_ipv6_addr *ip,
		unsigned int *nb_lookups, unsigned int *nb_hits)
{
	uint32_t next_hop = 0, next_hop_inl = 0;
	int status, status_inl;
	unsigned int i;

	status = __rte_lpm6c_lookup(lpm, ip, &next_hop);
	status_inl = __rte_lpm6c_lookup_asm(lpm, ip, &next_hop_inl);

	(*nb_lookups)++;
	if (status == 0)
		(*nb_hits)++;

	if (status == status_inl && next_hop == next_hop_inl) {
		asm_test_burst_ips[asm_test_burst_nb] = *ip;
		asm_test_burst_exp[asm_test_burst_nb] =
				status == 0 ? (int32_t)next_hop : -1;
		if (++asm_test_burst_nb >= asm_test_burst_size)
			return asm_test_burst_flush(lpm);
		return 0;
	}

	printf("Lookup of ");
	for (i = 0; i < RTE_IPV6_ADDR_SIZE; i++)
		printf("%02x%s", ip->a[i], (i % 2 == 1 && i != 15) ? ":" : "");
	printf(": C status %d next hop 0x%x, "
			"inline asm status %d next hop 0x%x\n",
			status, next_hop, status_inl, next_hop_inl);

	return -1;
}

/*
 * Compare the lookups on the addresses that are inside of every rule,
 * at its borders and outside of it, on the addresses of the large ips table
 * and on random addresses.
 */
static int
asm_test_lookup_all(const struct rte_lpm6c *lpm, unsigned int *nb_lookups,
		unsigned int *nb_hits)
{
	struct rte_ipv6_addr ip;
	unsigned int i, j, k;

	*nb_lookups = 0;
	*nb_hits = 0;

	for (i = 0; i < asm_test_nb_rules; i++) {
		const struct asm_test_rule *rule = &asm_test_rules[i];

		/* the address of the rule */
		if (asm_test_lookup(lpm, &rule->ip, nb_lookups, nb_hits) < 0)
			return -1;

		for (k = 0; k < 2; k++) {
			/* inside of the rule: its prefix with a random tail */
			for (j = 0; j < RTE_IPV6_ADDR_SIZE; j++)
				ip.a[j] = (uint8_t)rte_rand();
			mask_ip6_prefix(ip.a, rule->ip.a, rule->depth);
			if (asm_test_lookup(lpm, &ip, nb_lookups, nb_hits) < 0)
				return -1;

			/* the first bit after the prefix is inverted */
			if (rule->depth < RTE_IPV6_MAX_DEPTH) {
				asm_test_flip_bit(&ip, rule->depth);
				if (asm_test_lookup(lpm, &ip, nb_lookups,
						nb_hits) < 0)
					return -1;
			}

			/* outside of the rule: its last bit is inverted */
			asm_test_flip_bit(&ip, rule->depth - 1);
			if (asm_test_lookup(lpm, &ip, nb_lookups, nb_hits) < 0)
				return -1;

			/* one more bit of the prefix, any of them */
			asm_test_flip_bit(&ip, rte_rand() % rule->depth);
			if (asm_test_lookup(lpm, &ip, nb_lookups, nb_hits) < 0)
				return -1;
		}
	}

	for (i = 0; i < NUM_IPS_ENTRIES; i++) {
		if (asm_test_lookup(lpm, &large_ips_table[i].ip, nb_lookups,
				nb_hits) < 0)
			return -1;
	}

	for (i = 0; i < 10000; i++) {
		for (j = 0; j < RTE_IPV6_ADDR_SIZE; j++)
			ip.a[j] = (uint8_t)rte_rand();
		if (asm_test_lookup(lpm, &ip, nb_lookups, nb_hits) < 0)
			return -1;
	}

	/* the addresses that are left, the rules may be changed after it */
	return asm_test_burst_flush(lpm);
}

/* next hop of the rule of the given depth, it has high and low bits set */
#define ASM_TEST_CHAIN_NH(depth) (((uint32_t)(depth) << 13) | (depth))

/*
 * Verify __rte_lpm6c_lookup_asm() against __rte_lpm6c_lookup(), and
 * __rte_lpm6c_lookup_bulk_asm() against __rte_lpm6c_lookup_bulk() (see
 * asm_test_burst_flush()).
 *
 * Exercises all trie path shapes: tbl24 rules, full depth chains without
 * skipped levels, and path-compressed jumps requiring prefix comparison and
 * less-specific fallback next hops.
 *
 * Verifies equivalence after adding rules, deleting half of them, covering
 * the entire address space, and deleting all rules.
 */
static int
test29_asm_lookup(void)
{
	static const struct rte_ipv6_addr chain_ip =
		RTE_IPV6(0x2001, 0x0db8, 0x1234, 0x5678,
			0x9abc, 0xdef0, 0x1357, 0x9bdf);
	static const struct {
		struct rte_ipv6_addr ip;
		uint8_t depth;
	} sparse[] = {
		/* levels are skipped on the way to these rules */
		{RTE_IPV6(0x2a02, 0x06b8, 0x0c0e, 0x0f11,
			0x2233, 0x4455, 0x6677, 0x8899), 36},
		{RTE_IPV6(0x2a02, 0x06b8, 0x0c0e, 0x0f11,
			0x2233, 0x4455, 0x6677, 0x8899), 70},
		{RTE_IPV6(0x2a02, 0x06b8, 0x0c0e, 0x0f11,
			0x2233, 0x4455, 0x6677, 0x8899), 127},
		/* they branch off the path above */
		{RTE_IPV6(0x2a02, 0x06b8, 0x0c0e, 0x0f11,
			0x2233, 0x4455, 0x6677, 0x0099), 128},
		{RTE_IPV6(0x2a02, 0x06b8, 0x0c0e, 0x0f11,
			0xffff, 0, 0, 0), 80},
		{RTE_IPV6(0x2a02, 0x06b8, 0x0c0e, 0xff00, 0, 0, 0, 0), 56},
		/* one jump from tbl24 to the last level */
		{RTE_IPV6(0x2c0f, 0xf000, 0, 0, 0, 0, 0, 0x0001), 128},
		{RTE_IPV6(0x2c0f, 0xf100, 0x0123, 0x4567,
			0x89ab, 0xcdef, 0x0123, 0x4567), 128},
		{RTE_IPV6(0x2c0f, 0xf100, 0x0123, 0x4567,
			0x89ab, 0xcdef, 0x0123, 0x45e7), 128},
		{RTE_IPV6(0x2c0f, 0xf200, 0x0123, 0x4567,
			0x89ab, 0xcdef, 0, 0), 96},
		/* rules that are kept in tbl24, and the ones next to them */
		{RTE_IPV6(0x2400, 0, 0, 0, 0, 0, 0, 0), 12},
		{RTE_IPV6(0x2600, 0x8000, 0, 0, 0, 0, 0, 0), 17},
		{RTE_IPV6(0x2800, 0x1200, 0, 0, 0, 0, 0, 0), 24},
		{RTE_IPV6(0x2800, 0x1400, 0, 0, 0, 0, 0, 0), 23},
		{RTE_IPV6(0x2800, 0x1280, 0, 0, 0, 0, 0, 0), 25},
		{RTE_IPV6(0x2800, 0x12c0, 0, 0, 0, 0, 0, 0), 32},
		{RTE_IPV6(0x2800, 0x12c0, 0x8000, 0, 0, 0, 0, 0), 33},
	};
	static const struct rte_ipv6_addr cluster_ip =
		RTE_IPV6(0x2001, 0, 0, 0, 0, 0, 0, 0);
	static const uint8_t cluster_depths[] = { 32, 48, 64, 80, 128 };
	static const struct rte_ipv6_addr half0 =
		RTE_IPV6(0, 0, 0, 0, 0, 0, 0, 0);
	static const struct rte_ipv6_addr half1 =
		RTE_IPV6(0x8000, 0, 0, 0, 0, 0, 0, 0);
	struct rte_lpm6c *lpm = NULL;
	struct rte_lpm6c_config config;
	struct rte_lpm6c_tbl_entry entry;
	struct rte_ipv6_addr ip;
	/* chain_ip with the bit i inverted, the last one is chain_ip */
	struct rte_ipv6_addr chain_ips[RTE_IPV6_MAX_DEPTH + 1];
	int32_t chain_hops[RTE_IPV6_MAX_DEPTH + 1];
	uint32_t next_hop_return = 0, entry_val;
	unsigned int i, k, depth, nb_lookups = 0, nb_hits = 0, nb_deleted;
	int32_t status = 0;

	config = (struct rte_lpm6c_config){
		.max_rules = MAX_RULES,
		.number_tbl8s = NUMBER_TBL8S,
	};

	/*
	 * The lookup takes a table entry as a 32 bits number, the bit fields
	 * must be where the lookup expects them to be.
	 */
	memset(&entry, 0, sizeof(entry));
	entry.next_hop = 0x1FFFFF;
	memcpy(&entry_val, &entry, sizeof(entry_val));
	TEST_ASSERT(entry_val == 0x001FFFFF, "Assertion failed: entry_val == 0x001FFFFF");

	memset(&entry, 0, sizeof(entry));
	entry.depth = 0xFF;
	memcpy(&entry_val, &entry, sizeof(entry_val));
	TEST_ASSERT(entry_val == 0x1FE00000, "Assertion failed: entry_val == 0x1FE00000");

	memset(&entry, 0, sizeof(entry));
	entry.valid = 1;
	memcpy(&entry_val, &entry, sizeof(entry_val));
	TEST_ASSERT(entry_val == 0x20000000, "Assertion failed: entry_val == 0x20000000");

	memset(&entry, 0, sizeof(entry));
	entry.valid_group = 1;
	memcpy(&entry_val, &entry, sizeof(entry_val));
	TEST_ASSERT(entry_val == 0x40000000, "Assertion failed: entry_val == 0x40000000");

	memset(&entry, 0, sizeof(entry));
	entry.ext_entry = 1;
	memcpy(&entry_val, &entry, sizeof(entry_val));
	TEST_ASSERT(entry_val == 0x80000000, "Assertion failed: entry_val == 0x80000000");

	lpm = rte_lpm6c_create(__func__, SOCKET_ID_ANY, &config);
	TEST_ASSERT(lpm != NULL, "Assertion failed: lpm != NULL");

	asm_test_nb_rules = 0;
	asm_test_burst_nb = 0;
	asm_test_burst_size = 1;
	asm_test_nb_bursts = 0;
	generate_large_ips_table(0);

	/*
	 * A rule of every depth along one address: there is a table at every
	 * level and no level is skipped. The longest prefix an address matches
	 * is known here, so the results are checked by their values.
	 */
	for (depth = 25; depth <= RTE_IPV6_MAX_DEPTH; depth++) {
		status = asm_test_rule_add(lpm, &chain_ip, depth,
				ASM_TEST_CHAIN_NH(depth));
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	status = __rte_lpm6c_lookup(lpm, &chain_ip, &next_hop_return);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	TEST_ASSERT(next_hop_return ==
			ASM_TEST_CHAIN_NH(RTE_IPV6_MAX_DEPTH),
			"Unexpected C next hop for chain_ip");

	next_hop_return = 0;
	status = __rte_lpm6c_lookup_asm(lpm, &chain_ip, &next_hop_return);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	TEST_ASSERT(next_hop_return ==
			ASM_TEST_CHAIN_NH(RTE_IPV6_MAX_DEPTH),
			"Unexpected asm next hop for chain_ip");

	for (i = 0; i < RTE_IPV6_MAX_DEPTH; i++) {
		/* the address differs in bit i, it matches the rule /i */
		ip = chain_ip;
		asm_test_flip_bit(&ip, i);

		next_hop_return = 0;
		status = __rte_lpm6c_lookup_asm(lpm, &ip, &next_hop_return);
		if (i < 25) {
			TEST_ASSERT(status == -ENOENT, "Assertion failed: status == -ENOENT");
		} else {
			TEST_ASSERT(status == 0, "Assertion failed: status == 0");
			TEST_ASSERT(next_hop_return ==
					ASM_TEST_CHAIN_NH(i),
					"Unexpected asm next hop for bit %u",
					i);
		}

		status = asm_test_lookup(lpm, &ip, &nb_lookups, &nb_hits);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}
	status = asm_test_burst_flush(lpm);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	/*
	 * The same addresses and chain_ip as one burst, the number of them is
	 * not a multiple of four. The results are checked by their values.
	 */
	for (i = 0; i <= RTE_IPV6_MAX_DEPTH; i++) {
		chain_ips[i] = chain_ip;
		if (i < RTE_IPV6_MAX_DEPTH)
			asm_test_flip_bit(&chain_ips[i], i);
	}
	status = __rte_lpm6c_lookup_bulk(lpm, chain_ips, chain_hops,
			RTE_DIM(chain_ips));
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	for (i = 0; i <= RTE_IPV6_MAX_DEPTH; i++) {
		if (i < 25)
			TEST_ASSERT(chain_hops[i] == -1, "Assertion failed: chain_hops[i] == -1");
		else
			TEST_ASSERT(chain_hops[i] ==
					(int32_t)ASM_TEST_CHAIN_NH(i),
					"Unexpected bulk C hop at %u", i);
	}

	status = __rte_lpm6c_lookup_bulk_asm(lpm, chain_ips, chain_hops,
			RTE_DIM(chain_ips));
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	for (i = 0; i <= RTE_IPV6_MAX_DEPTH; i++) {
		if (i < 25)
			TEST_ASSERT(chain_hops[i] == -1, "Assertion failed: chain_hops[i] == -1");
		else
			TEST_ASSERT(chain_hops[i] ==
					(int32_t)ASM_TEST_CHAIN_NH(i),
					"Unexpected bulk asm hop at %u", i);
	}

	/* a burst of no addresses, nothing is written */
	chain_hops[0] = INT32_MIN;
	status = __rte_lpm6c_lookup_bulk(lpm, chain_ips, chain_hops, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	TEST_ASSERT(chain_hops[0] == INT32_MIN, "Assertion failed: chain_hops[0] == INT32_MIN");

	chain_hops[0] = INT32_MIN;
	status = __rte_lpm6c_lookup_bulk_asm(lpm, chain_ips, chain_hops, 0);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	TEST_ASSERT(chain_hops[0] == INT32_MIN, "Assertion failed: chain_hops[0] == INT32_MIN");

	/* The rules that make the lookup skip levels, and the ones in tbl24. */
	for (i = 0; i < RTE_DIM(sparse); i++) {
		status = asm_test_rule_add(lpm, &sparse[i].ip, sparse[i].depth,
				0x100000 + i);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	/*
	 * The prefixes test_lpm6c_perf_cmp.c measures the lookups with: they
	 * differ in the last two bytes of the prefix only.
	 */
	for (k = 0; k < RTE_DIM(cluster_depths); k++) {
		for (i = 0; i < 64; i++) {
			const uint64_t rnd = rte_rand();

			depth = cluster_depths[k];
			ip = cluster_ip;
			ip.a[depth / 8 - 2] = (uint8_t)rnd;
			ip.a[depth / 8 - 1] = (uint8_t)(rnd >> 8);

			status = asm_test_rule_add(lpm, &ip, depth,
					(uint32_t)(rnd >> 16) & 0x1FFFFF);
			TEST_ASSERT(status == 0, "Assertion failed: status == 0");
		}
	}

	status = asm_test_lookup_all(lpm, &nb_lookups, &nb_hits);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	/* there must be both hits and misses */
	TEST_ASSERT(nb_hits > 0 && nb_hits < nb_lookups,
			"Assertion failed: nb_hits > 0 && nb_hits < nb_lookups");

	/* A large number of rules of different depths. */
	for (i = 0; i < NUM_ROUTE_ENTRIES; i++) {
		status = asm_test_rule_add(lpm, &large_route_table[i].ip,
				large_route_table[i].depth,
				large_route_table[i].next_hop);
		TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	}

	status = asm_test_lookup_all(lpm, &nb_lookups, &nb_hits);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	/* the large table has ::/1 and 8000::/1, every address matches a rule */
	TEST_ASSERT(nb_hits == nb_lookups, "Assertion failed: nb_hits == nb_lookups");

	/* Delete every second rule: tables are freed, entries are invalidated. */
	nb_deleted = 0;
	for (i = 0; i < asm_test_nb_rules; i += 2) {
		/* a rule may be in the list twice, so a failure is not an error */
		if (rte_lpm6c_delete(lpm, &asm_test_rules[i].ip,
				asm_test_rules[i].depth) == 0)
			nb_deleted++;
	}
	TEST_ASSERT(nb_deleted > asm_test_nb_rules / 4,
			"Assertion failed: nb_deleted > asm_test_nb_rules / 4");

	status = asm_test_lookup_all(lpm, &nb_lookups, &nb_hits);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	/* 8000::/1 is one of the deleted rules, so there are misses again */
	TEST_ASSERT(nb_hits > 0 && nb_hits < nb_lookups,
			"Assertion failed: nb_hits > 0 && nb_hits < nb_lookups");

	/*
	 * Two rules that cover the whole address space: every lookup is a hit,
	 * and every table has the next hop of a less specific rule.
	 */
	status = asm_test_rule_add(lpm, &half0, 1, 0x1F0000);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	status = asm_test_rule_add(lpm, &half1, 1, 0x1F0001);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");

	status = asm_test_lookup_all(lpm, &nb_lookups, &nb_hits);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	TEST_ASSERT(nb_hits == nb_lookups, "Assertion failed: nb_hits == nb_lookups");

	/* No rules: every lookup is a miss. */
	rte_lpm6c_delete_all(lpm);

	status = asm_test_lookup_all(lpm, &nb_lookups, &nb_hits);
	TEST_ASSERT(status == 0, "Assertion failed: status == 0");
	TEST_ASSERT(nb_hits == 0, "Assertion failed: nb_hits == 0");

	/* the bursts were of every size, more than once */
	TEST_ASSERT(asm_test_nb_bursts > 2 * ASM_TEST_BURST_MAX,
			"Assertion failed: asm_test_nb_bursts > 2 * ASM_TEST_BURST_MAX");

	rte_lpm6c_free(lpm);

	return TEST_SUCCESS;
}
#else
static int
test29_asm_lookup(void)
{
	printf("Skipping %s: inline assembly lookup not enabled\n", __func__);
	return TEST_SKIPPED;
}
#endif /* RTE_LPM6C_X86_64_ASM */

static struct unit_test_suite lpm6c_tests = {
	.suite_name = "lpm6c autotest",
	.setup = NULL,
	.teardown = NULL,
	.unit_test_cases = {
		TEST_CASE(test00_create_invalid),
		TEST_CASE(test01_create_multi),
		TEST_CASE(test02_free_multi),
		TEST_CASE(test03_free_null),
		TEST_CASE(test04_add_invalid),
		TEST_CASE(test05_delete_invalid),
		TEST_CASE(test06_lookup_invalid),
		TEST_CASE(test07_lookup_bulk_invalid),
		TEST_CASE(test08_delete_bulk_invalid),
		TEST_CASE(test09_rule_depth_lt24),
		TEST_CASE(test10_max_rules),
		TEST_CASE(test11_tbl8_exhaust),
		TEST_CASE(test12_tbl8_exhaust_split),
		TEST_CASE(test13_max_rules_small),
		TEST_CASE(test14_tbl8_exhaust_d25),
		TEST_CASE(test15_rule_depth_24),
		TEST_CASE(test16_rule_depth_gt24),
		TEST_CASE(test17_depth_1_to_16),
		TEST_CASE(test18_tbl24_tbl8_hit),
		TEST_CASE(test19_rule_update_del),
		TEST_CASE(test20_specific_rules),
		TEST_CASE(test21_lookup_bulk),
		TEST_CASE(test22_delete_bulk),
		TEST_CASE(test23_tbl8_reuse),
		TEST_CASE(test24_find_existing),
		TEST_CASE(test25_large_table),
		TEST_CASE(test26_tbl8_no_overwrite),
		TEST_CASE(test27_tbl_expansion),
		TEST_CASE(test28_max_next_hop),
		TEST_CASE(test29_asm_lookup),
		TEST_CASES_END()
	}
};

/*
 * Do all unit tests.
 */
static int
test_lpm6c(void)
{
	return unit_test_suite_runner(&lpm6c_tests);
}

REGISTER_FAST_TEST(lpm6c_autotest, NOHUGE_OK, ASAN_OK, test_lpm6c);
