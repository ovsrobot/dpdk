/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#ifndef THASH_PRIVATE_H
#define THASH_PRIVATE_H

#include <stdint.h>

/**
 * Get a random polynomial of the specified degree.
 */
uint32_t
thash_get_rand_poly(uint32_t poly_degree);

uint32_t
thash_gfni_avx512_8B(const uint64_t *mtrx, const uint8_t *tuple);

uint32_t
thash_gfni_avx512_12B(const uint64_t *mtrx, const uint8_t *tuple);

uint32_t
thash_gfni_avx512_32B(const uint64_t *mtrx, const uint8_t *tuple);

uint32_t
thash_gfni_avx512_36B(const uint64_t *mtrx, const uint8_t *tuple);

uint32_t
thash_scalar_8B(const uint8_t *key, const uint8_t *tuple);

uint32_t
thash_scalar_12B(const uint8_t *key, const uint8_t *tuple);

uint32_t
thash_scalar_32B(const uint8_t *key, const uint8_t *tuple);

uint32_t
thash_scalar_36B(const uint8_t *key, const uint8_t *tuple);

#endif /* THASH_PRIVATE_H */
