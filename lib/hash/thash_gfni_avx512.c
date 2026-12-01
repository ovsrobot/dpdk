/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Intel Corporation
 */

#include <rte_thash_x86_gfni.h>

#include "thash_private.h"

#ifndef RTE_THASH_GFNI_DEFINED
#error "GFNI and required AVX512 extensions must be enabled to build this file"
#endif

uint32_t
thash_gfni_avx512_8B(const uint64_t *mtrx, const uint8_t *tuple)
{
	return rte_thash_gfni(mtrx, tuple, 8);
}

uint32_t
thash_gfni_avx512_12B(const uint64_t *mtrx, const uint8_t *tuple)
{
	return rte_thash_gfni(mtrx, tuple, 12);
}

uint32_t
thash_gfni_avx512_32B(const uint64_t *mtrx, const uint8_t *tuple)
{
	return rte_thash_gfni(mtrx, tuple, 32);
}

uint32_t
thash_gfni_avx512_36B(const uint64_t *mtrx, const uint8_t *tuple)
{
	return rte_thash_gfni(mtrx, tuple, 36);
}
