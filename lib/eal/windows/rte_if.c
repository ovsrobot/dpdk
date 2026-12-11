/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026 NVIDIA Corporation & Affiliates
 */

#include <errno.h>

#include <rte_common.h>
#include <rte_errno.h>
#include <rte_if.h>

unsigned int
rte_if_nametoindex(const char *name __rte_unused)
{
	rte_errno = ENOTSUP;
	return 0;
}
