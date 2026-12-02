/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdint.h>

#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_time.h>

#include "test.h"

/*
 * rte_delay_us_callback test
 *
 * - check if callback is correctly registered/unregistered
 *
 */

static unsigned int pattern;
static void my_rte_delay_us(unsigned int us)
{
	pattern += us;
}

static int
test_user_delay_us(void)
{
	pattern = 0;

	rte_delay_us(2);
	if (pattern != 0)
		return -1;

	/* register custom delay function */
	rte_delay_us_callback_register(my_rte_delay_us);

	rte_delay_us(2);
	if (pattern != 2)
		return -1;

	rte_delay_us(3);
	if (pattern != 5)
		return -1;

	/* restore original delay function */
	rte_delay_us_callback_register(rte_delay_us_block);

	rte_delay_us(3);
	if (pattern != 5)
		return -1;

	return 0;
}

REGISTER_FAST_TEST(user_delay_us, NOHUGE_OK, ASAN_OK, test_user_delay_us);

/*
 * Scaling a cycle count by NS_PER_S overflows past a few seconds worth
 * of cycles, so check that converting a TSC value well into the future
 * still advances by the expected amount.
 */
static int
test_tsc_to_ns(void)
{
	static const unsigned int offsets[] = { 1, 8, 3600, 10 * 86400 };
	uint64_t hz = rte_get_tsc_hz();
	uint64_t tsc = rte_get_tsc_cycles();
	uint64_t base = rte_tsc_to_ns(tsc);
	unsigned int i;

	TEST_ASSERT(hz != 0, "TSC frequency is zero");

	for (i = 0; i < RTE_DIM(offsets); i++) {
		uint64_t want = (uint64_t)offsets[i] * NS_PER_S;
		uint64_t got = rte_tsc_to_ns(tsc +
				(uint64_t)offsets[i] * hz) - base;

		/* Allow a nanosecond either way for the division. */
		TEST_ASSERT(got + 1 >= want && got <= want + 1,
			    "+%u s: got %"PRIu64" want %"PRIu64,
			    offsets[i], got, want);
	}

	return 0;
}

REGISTER_FAST_TEST(tsc_to_ns_autotest, NOHUGE_OK, ASAN_OK, test_tsc_to_ns);
