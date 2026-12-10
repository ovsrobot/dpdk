/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2018-2026 NXP
 */

#ifndef _RTE_PMD_DPAA2_H
#define _RTE_PMD_DPAA2_H

/**
 * @file rte_pmd_dpaa2.h
 *
 * NXP dpaa2 PMD specific functions.
 */

#include <stdbool.h>

#include <rte_compat.h>
#include <rte_bitops.h>
#include <rte_flow.h>
#include <rte_mbuf.h>

/** Standalone DPCON Rx scheduling mode. */
enum rte_dpaa2_sch_mode {
	RTE_DPAA2_SCH_PULL = 0, /**< Pull without prefetch into per-lcore storage. */
	RTE_DPAA2_SCH_PREFETCH_PULL = 1, /**< Pull with prefetch into per-lcore storage. */
	RTE_DPAA2_SCH_PUSH = 2 /**< Push into a DPIO owned by the handle. */
};

/**
 * Allocate a standalone DPCON Rx scheduler (requires the DPAA2 event driver).
 *
 * Serialize all operations on a handle, including receive on different lcores.
 * Control operations run in the primary process; Rx runs on a registered EAL
 * lcore in the same process. Do not poll, reconfigure, release or close attached
 * ethdev queues until destruction succeeds. Stop their ports before destruction.
 *
 * Push reserves a dedicated DPIO in addition to its DPCON, without using a DPCI
 * or the lcore's ETHRX portal. All modes honor the requested packet count.
 *
 * @param sch_mode RTE_DPAA2_SCH_PULL, RTE_DPAA2_SCH_PREFETCH_PULL or
 *   RTE_DPAA2_SCH_PUSH.
 * @return A handle, or NULL with rte_errno set on failure.
 */
__rte_experimental
void *
rte_dpaa2_scheduler_init(enum rte_dpaa2_sch_mode sch_mode);

/**
 * Start a scheduler before or after adding its queues.
 *
 * Starting an empty or already started scheduler is allowed.
 * On failure, retry start or destroy the handle.
 *
 * @param sch_handle Handle returned by rte_dpaa2_scheduler_init().
 * @return Zero on success, negative error code on failure.
 */
__rte_experimental
int
rte_dpaa2_scheduler_start(void *sch_handle);

/**
 * Destroy a scheduler after stopping callers and attached ethdev ports.
 *
 * Drain hardware Rx queues without prefetch, restore queue destinations, and
 * free buffered packets and storage. On failure, retain the handle and retry
 * destroy only. Reaching the drain burst limit returns -EAGAIN; resources remain
 * owned until drain and detach succeed. On success, the handle is invalid.
 * Push also removes its static channel and releases its dedicated DPIO.
 *
 * @param sch_handle Handle returned by rte_dpaa2_scheduler_init().
 * @return Zero on success, negative error code on failure.
 */
__rte_experimental
int
rte_dpaa2_scheduler_destroy(void *sch_handle);

/**
 * Get the greatest accepted priority (zero is highest).
 * @param sch_handle Handle returned by rte_dpaa2_scheduler_init().
 * @return Inclusive maximum priority, or UINT16_MAX with rte_errno on error.
 */
__rte_experimental
uint16_t
rte_dpaa2_scheduler_max_prio(void *sch_handle);

/**
 * Attach a configured, otherwise unused DPAA2 Rx queue.
 *
 * Queues may be added before or after start. Serialize with all other handle
 * operations, including Rx. Failure leaves existing queues attached and does not
 * add the failed queue. Queues assigned to eventdev, another scheduler or Rx
 * interrupts are rejected. A scheduler can hold up to 64 queues.
 *
 * @param sch_handle Handle returned by rte_dpaa2_scheduler_init().
 * @param port_id DPAA2 ethdev port.
 * @param rxq_id Configured Rx queue index.
 * @param priority In [0, rte_dpaa2_scheduler_max_prio(handle)].
 * @return Zero on success, negative error code on failure.
 */
__rte_experimental
int
rte_dpaa2_scheduler_add(void *sch_handle,
	uint16_t port_id, uint16_t rxq_id, uint8_t priority);

/**
 * Receive packets from a started scheduler.
 * @param sch_handle Handle returned by rte_dpaa2_scheduler_init().
 * @param mbufs Output array with space for nb_pkts pointers.
 * @param nb_pkts Maximum packets to return; zero performs no dequeue.
 * @return Number of packets, now owned by the caller. Zero also indicates an
 *   error, reported through rte_errno and the driver log. A burst may be shorter
 *   than requested even when more packets are available. All modes honor
 *   nb_pkts; excess prefetched results are retained for later calls.
 */
__rte_experimental
uint16_t
rte_dpaa2_scheduler_rx(void *sch_handle,
	struct rte_mbuf **mbufs, uint16_t nb_pkts);

/**
 * Serialize DPAA2 event-port enqueue, dequeue and Tx adapter calls.
 * Set in rte_event_port_conf.event_port_cfg; disabled by default.
 * Blocking dequeue holds the lock until the call returns.
 * Atomic contexts remain on the originating process-local portal.
 * Serialization does not extend their lifetime past its next dequeue.
 */
#define RTE_DPAA2_EVENT_PORT_CFG_ATOMIC RTE_BIT32(31)

/**
 * Decode the DPAA2 flow-steering TC and flow ID when RX_FDIR is set.
 * if (m->ol_flags & RTE_MBUF_F_RX_FDIR) {
 * tc = (m->hash.fdir.hi >> RTE_DPAA2_MBUF_F_RX_FDIR_TC_OFFSET);
 * flow = m->hash.fdir.hi & RTE_DPAA2_MBUF_F_RX_FDIR_FLOW_MASK;
 * }
 */
#define RTE_DPAA2_MBUF_F_RX_FDIR_TC_OFFSET 16
#define RTE_DPAA2_MBUF_F_RX_FDIR_FLOW_MASK \
	((UINT32_C(1) << RTE_DPAA2_MBUF_F_RX_FDIR_TC_OFFSET) - 1)

/**
 * Create a flow rule to demultiplex ethernet traffic to separate network
 * interfaces.
 *
 * @param dpdmux_id
 *    ID of the DPDMUX MC object.
 * @param[in] pattern
 *    Pattern specification.
 * @param[in] actions
 *    Associated actions.
 *
 * @return
 *    0 in case of success,  otherwise failure.
 */
int
rte_pmd_dpaa2_mux_flow_create(uint32_t dpdmux_id,
	struct rte_flow_item pattern[],
	struct rte_flow_action actions[]);
int
rte_pmd_dpaa2_mux_flow_destroy(uint32_t dpdmux_id,
	uint16_t entry_index);
int
rte_pmd_dpaa2_mux_flow_l2(uint32_t dpdmux_id,
	uint8_t mac_addr[6], uint16_t vlan_id, int dest_if);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change, or be removed, without prior notice
 *
 * Dump demultiplex ethernet traffic counters
 *
 * @param f
 *    output stream
 * @param dpdmux_id
 *    ID of the DPDMUX MC object.
 * @param num_if
 *    number of interface in dpdmux object
 *
 */
__rte_experimental
void
rte_pmd_dpaa2_mux_dump_counter(FILE *f, uint32_t dpdmux_id, int num_if);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change, or be removed, without prior notice
 *
 * demultiplex interface max rx frame length configure
 *
 * @param dpdmux_id
 *    ID of the DPDMUX MC object.
 * @param max_rx_frame_len
 *    maximum receive frame length (will be checked to be minimux of all dpnis)
 *
 */
__rte_experimental
int
rte_pmd_dpaa2_mux_rx_frame_len(uint32_t dpdmux_id, uint16_t max_rx_frame_len);

/**
 * Create a custom hash key on basis of offset of start of packet and size.
 * for e.g. if we need GRE packets (non-vlan and without any extra headers)
 * to be hashed on basis of inner IP header, we will provide offset as:
 * 14 (eth) + 20 (IP) + 4 (GRE) + 12 (Inner Src offset) = 50 and size
 * as 8 bytes.
 *
 * @param port_id
 *    The port identifier of the Ethernet device.
 * @param offset
 *    Offset from the start of packet which needs to be included to
 *    calculate hash
 * @param size
 *    Size of the hash input key
 *
 * @return
 *   - 0 if successful.
 *   - Negative in case of failure.
 */
int
rte_pmd_dpaa2_set_custom_hash(uint16_t port_id,
			      uint16_t offset,
			      uint8_t size);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change, or be removed, without prior notice
 *
 * Do thread specific initialization
 */
__rte_experimental
void
rte_pmd_dpaa2_thread_init(void);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change, or be removed, without prior notice
 *
 * Generate the DPAA2 WRIOP based hash value
 *
 * @param key
 *    Array of key data
 * @param size
 *    Size of the hash input key in bytes
 *
 * @return
 *   - 0 if successful.
 *   - Negative in case of failure.
 */

__rte_experimental
uint32_t
rte_pmd_dpaa2_get_tlu_hash(uint8_t *key, int size);

__rte_experimental
int
rte_pmd_dpaa2_dev_is_dpaa2(uint32_t eth_id);
__rte_experimental
const char *
rte_pmd_dpaa2_ep_name(uint32_t eth_id);

/**
 * Configure DPAA2 one-step TX timestamp parsing parameters.
 *
 * When timesync is disabled, this only updates the parameters used by the
 * next rte_eth_timesync_enable() call. When timesync is enabled, the new
 * parameters are applied immediately.
 *
 * @param port_id
 *   The port identifier of the Ethernet device.
 * @param offset
 *   Offset of the PTP correction field from the frame start.
 * @param udp
 *   Nonzero for UDP-encapsulated PTP, zero for Ethernet PTP.
 * @return
 *   0 on success, negative error code on failure.
 */
__rte_experimental
int
rte_pmd_dpaa2_timesync_one_step_set(uint16_t port_id, uint16_t offset, int udp);

#endif /* _RTE_PMD_DPAA2_H */
