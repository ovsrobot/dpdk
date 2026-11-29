/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2025 Stephen Hemminger
 */

#ifndef _THASH_PRIVATE_H_
#define _THASH_PRIVATE_H_

#include <stdint.h>

/**
 * @internal
 * Generate a random polynomial of the given degree.
 */
uint32_t thash_get_rand_poly(uint32_t poly_degree);

#endif /* _THASH_PRIVATE_H_ */
