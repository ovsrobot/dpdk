/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright (c) 2015-2016 Freescale Semiconductor, Inc. All rights reserved.
 *   Copyright 2016,2019-2026 NXP
 *
 */

#ifndef _FSLMC_VFIO_H_
#define _FSLMC_VFIO_H_

#include <rte_compat.h>
#include <rte_interrupts.h>

/* Pathname of FSL-MC devices directory. */
#define SYSFS_FSL_MC_DEVICES	"/sys/bus/fsl-mc/devices"

#define SVR_LS1080A	0x87030000
#define SVR_LS2080A	0x87010000
#define SVR_LS2088A	0x87090000
#define SVR_LX2160A	0x87360000

__rte_internal
int rte_dpaa2_intr_enable(struct rte_intr_handle *intr_handle, int index);

__rte_internal
int rte_dpaa2_intr_disable(struct rte_intr_handle *intr_handle, int index);

/* Returns the selected IRQ index or a negative error; call once per handle. */
int rte_dpaa2_vfio_setup_intr(struct rte_intr_handle *intr_handle,
	int vfio_dev_fd, uint32_t num_irqs, uint32_t flag);

int fslmc_vfio_core_cluster_sdest(uint32_t cpu_id, uint32_t svr);

#endif /* _FSLMC_VFIO_H_ */
