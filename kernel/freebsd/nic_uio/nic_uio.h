/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Girish Kumar <2girishkumar@gmail.com>
 */

#ifndef _NIC_UIO_H_
#define _NIC_UIO_H_

/*
 * mmap(2) offset encoding for /dev/nic_uio devices.
 *
 * This header is shared by the nic_uio kernel module and the FreeBSD
 * PCI bus driver (drivers/bus/pci/bsd), and only uses definitions
 * available both in the kernel and in userspace.
 *
 * The BAR index is the mmap offset divided by PAGE_SIZE. Setting
 * NIC_UIO_MAP_WC_FLAG in the offset asks for a write-combining (WC)
 * mapping of that BAR. nic_uio grants it only for a prefetchable memory
 * BAR and fails the mmap with EINVAL otherwise. nic_uio versions that
 * predate this flag also fail such offsets with EINVAL, so the caller
 * must then retry with the plain NIC_UIO_MAP_OFFSET().
 */

#include <sys/param.h>	/* PAGE_SIZE */

#define NIC_UIO_MAP_WC_SHIFT	40
#define NIC_UIO_MAP_WC_FLAG	((uint64_t)1 << NIC_UIO_MAP_WC_SHIFT)

/* Offset of an uncached mapping of a BAR, unchanged from older nic_uio. */
#define NIC_UIO_MAP_OFFSET(bar)	((uint64_t)(bar) * PAGE_SIZE)

/* Offset of a write-combining mapping of a BAR. */
#define NIC_UIO_MAP_WC(bar)	(NIC_UIO_MAP_OFFSET(bar) | NIC_UIO_MAP_WC_FLAG)

/* Decode an mmap offset. */
#define NIC_UIO_MAP_IS_WC(off) \
	(((uint64_t)(off) & NIC_UIO_MAP_WC_FLAG) != 0)
#define NIC_UIO_MAP_BAR(off) \
	(((uint64_t)(off) & ~NIC_UIO_MAP_WC_FLAG) / PAGE_SIZE)

#endif /* _NIC_UIO_H_ */
