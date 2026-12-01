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

#endif /* THASH_PRIVATE_H */
