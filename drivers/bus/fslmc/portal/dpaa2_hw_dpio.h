/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright (c) 2016 Freescale Semiconductor, Inc. All rights reserved.
 *   Copyright 2016-2023,2026 NXP
 *
 */

#ifndef _DPAA2_HW_DPIO_H_
#define _DPAA2_HW_DPIO_H_

#include <mc/fsl_dpio.h>
#include <mc/fsl_mc_sys.h>

#include <rte_compat.h>
#include <dpaa2_hw_pvt.h>

struct dpaa2_io_portal_t {
	struct dpaa2_dpio_dev *dpio_dev;
	struct dpaa2_dpio_dev *ethrx_dpio_dev;
};

/*! Global per thread DPIO portal */
RTE_DECLARE_PER_LCORE(struct dpaa2_io_portal_t, _dpaa2_io);

#define DPAA2_PER_LCORE_DPIO RTE_PER_LCORE(_dpaa2_io).dpio_dev
#define DPAA2_PER_LCORE_PORTAL DPAA2_PER_LCORE_DPIO->sw_portal

#define DPAA2_PER_LCORE_ETHRX_DPIO RTE_PER_LCORE(_dpaa2_io).ethrx_dpio_dev
#define DPAA2_PER_LCORE_ETHRX_PORTAL DPAA2_PER_LCORE_ETHRX_DPIO->sw_portal

#define DPAA2_PER_LCORE_DQRR_SIZE \
	RTE_PER_LCORE(_dpaa2_io).dpio_dev->dpaa2_held_bufs.dqrr_size
#define DPAA2_PER_LCORE_DQRR_HELD \
	RTE_PER_LCORE(_dpaa2_io).dpio_dev->dpaa2_held_bufs.dqrr_held
#define DPAA2_PER_LCORE_DQRR_MBUF(i) \
	RTE_PER_LCORE(_dpaa2_io).dpio_dev->dpaa2_held_bufs.mbuf[i]

/**
 * Count unallocated DPIOs created in this process.
 *
 * Call with DPIO creation and removal quiesced. This is a snapshot, not
 * a reservation; concurrent portal allocation can change availability.
 *
 * @return
 *   Number of created DPIOs with no owner.
 */
__rte_internal
uint32_t
dpaa2_dpio_get_available_count(void);

/**
 * Query hardware ring depths without acquiring or binding a DPIO.
 *
 * Call after DPIO discovery, with DPIO creation and removal quiesced.
 *
 * @param dpio
 *   DPIO to query, or NULL to use the first created DPIO. Portals on the
 *   same SoC have the same ring depths.
 * @param eqcr_size
 *   Output number of EQCR entries, not the available enqueue credits.
 * @param dqrr_size
 *   Output number of DQRR entries, not the maximum pull size.
 * @return
 *   0 on success, -EINVAL for NULL output pointers, or -ENODEV if no
 *   initialized DPIO is available. Outputs are unchanged on error.
 */
__rte_internal
int
dpaa2_dpio_get_ring_sizes(const struct dpaa2_dpio_dev *dpio,
	uint32_t *eqcr_size, uint32_t *dqrr_size);

/* Affine a DPIO portal to current processing thread */
__rte_internal
int dpaa2_affine_qbman_swp(void);

/* Affine additional DPIO portal to current crypto processing thread */
__rte_internal
int dpaa2_affine_qbman_ethrx_swp(void);

/* Lazily create the eventfd once per DPIO lifetime and arm its DQRI interrupt. */
__rte_internal
int dpaa2_dpio_intr_init(struct dpaa2_dpio_dev *dpio_dev, uint32_t threshold,
	uint32_t timeout, bool build_epoll);

/* Quiesce all portal users first. On error, retain the DPIO and retry. */
__rte_internal
int dpaa2_dpio_intr_deinit(struct dpaa2_dpio_dev *dpio_dev);

/* Pin a DPIO's MSI IRQ to the caller's physical CPU (rx-queue interrupt mode). */
__rte_internal
void dpaa2_dpio_affine_intr_to_core(struct dpaa2_dpio_dev *dpio_dev);

/* Bind stashing and IRQ affinity; caller must exclusively own the portal.
 * Requires a thread pinned to one physical CPU. Returns 0 or a negative error.
 */
__rte_internal
int dpaa2_dpio_bind_to_current_cpu(struct dpaa2_dpio_dev *dpio_dev);

/* Update stashing without changing the portal's interrupt affinity. */
__rte_internal
int dpaa2_dpio_stash_to_current_cpu(struct dpaa2_dpio_dev *dpio_dev);

/* Allocate FQ dequeue storage for the largest supported pull, before DPIO binding. */
__rte_internal
int
dpaa2_alloc_dq_storage(struct queue_storage_info_t *q_storage);

/* free memory for FQ- dq storage */
__rte_internal
void
dpaa2_free_dq_storage(struct queue_storage_info_t *q_storage);

/* free the enqueue response descriptors */
__rte_internal
uint32_t
dpaa2_free_eq_descriptors(void);

/**
 * Allocate a DPIO and configure its stashing destination before interrupts.
 *
 * @param interrupt
 *   Enable DQRI with a private epoll instance. Polling users must pass false;
 *   Ethernet Rx interrupt users initialize DQRI separately when arming queues.
 * @param threshold
 *   DQRR interrupt threshold, less than this portal's DQRR depth.
 *   Ignored when interrupt is false. Interrupt holdoff is zero.
 * @param cpu
 *   Physical CPU for stashing and optional IRQ affinity, or a negative value
 *   for non-affine access without IRQ pinning.
 * @return
 *   Owned DPIO, or NULL on failure with an error logged.
 */
__rte_internal
struct dpaa2_dpio_dev *
rte_dpaa2_alloc_dpio_device(bool interrupt, uint32_t threshold, int32_t cpu);

/**
 * Release a quiesced DPIO.
 * Returns zero on success or a negative error with ownership retained for retry.
 * Do not access the DPIO after a successful release.
 */
__rte_internal
int
rte_dpaa2_free_dpio_device(struct dpaa2_dpio_dev *dpio_dev);

/* Relinquish a quiesced portal, deferring failed cleanup to the bus. */
__rte_internal
int
dpaa2_dpio_free_or_defer(struct dpaa2_dpio_dev *dpio_dev);

#endif /* _DPAA2_HW_DPIO_H_ */
