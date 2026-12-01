/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#include <string.h>

#include <rte_byteorder.h>
#include <rte_thash.h>

#include "thash_private.h"

static inline uint32_t
thash_scalar(const uint8_t *key, const uint8_t *tuple, uint32_t len)
{
	uint32_t input[RTE_THASH_V6_L4_LEN];

	for (uint32_t i = 0; i < len / sizeof(input[0]); i++) {
		uint32_t word;

		memcpy(&word, &tuple[i * sizeof(word)], sizeof(word));
		input[i] = rte_be_to_cpu_32(word);
	}

	return rte_softrss_be(input, len / sizeof(input[0]), key);
}

uint32_t
thash_scalar_8B(const uint8_t *key, const uint8_t *tuple)
{
	return thash_scalar(key, tuple, 8);
}

uint32_t
thash_scalar_12B(const uint8_t *key, const uint8_t *tuple)
{
	return thash_scalar(key, tuple, 12);
}

uint32_t
thash_scalar_32B(const uint8_t *key, const uint8_t *tuple)
{
	return thash_scalar(key, tuple, 32);
}

uint32_t
thash_scalar_36B(const uint8_t *key, const uint8_t *tuple)
{
	return thash_scalar(key, tuple, 36);
}
