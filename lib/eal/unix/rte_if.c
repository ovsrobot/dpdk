/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026 NVIDIA Corporation & Affiliates
 */

#include <errno.h>
#include <net/if.h>

#include <eal_export.h>
#include <rte_errno.h>
#include <rte_if.h>

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_if_nametoindex, 27.03)
unsigned int
rte_if_nametoindex(const char *name)
{
	unsigned int ifindex;

	ifindex = if_nametoindex(name);
	if (ifindex == 0)
		rte_errno = errno;
	return ifindex;
}
