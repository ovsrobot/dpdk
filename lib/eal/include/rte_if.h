/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026 NVIDIA Corporation & Affiliates
 */

#ifndef _RTE_IF_H_
#define _RTE_IF_H_

/**
 * @file
 *
 * Network interface helpers.
 */

#include <rte_compat.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Get the index of a kernel network interface, similar to POSIX if_nametoindex().
 *
 * @param name
 *   Network interface name.
 * @return
 *   Index of the network interface, non-zero, on success.
 *   0 on failure, with rte_errno set to the error reported by the OS,
 *   or to ENOTSUP if the platform does not support it.
 */
__rte_experimental
unsigned int
rte_if_nametoindex(const char *name);

#ifdef __cplusplus
}
#endif

#endif /* _RTE_IF_H_ */
