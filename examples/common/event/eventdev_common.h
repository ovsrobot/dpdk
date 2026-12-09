/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 NXP
 */

#ifndef _EXAMPLES_EVENTDEV_COMMON_H_
#define _EXAMPLES_EVENTDEV_COMMON_H_

#include <stdint.h>
#include <errno.h>

#include <rte_common.h>

#ifdef RTE_LIB_EVENTDEV
#include <rte_eventdev.h>
#include <rte_spinlock.h>

struct rte_mempool;

struct event_queues {
	uint8_t *event_q_id;
	uint8_t nb_queues;
};

struct event_ports {
	uint8_t *event_p_id;
	uint8_t nb_ports;
	uint8_t free_index;
	rte_spinlock_t lock;
};

struct event_rx_adptr {
	uint32_t service_id;
	uint8_t nb_rx_adptr;
	uint8_t *rx_adptr;
};

struct event_tx_adptr {
	uint32_t service_id;
	uint8_t nb_tx_adptr;
	uint8_t *tx_adptr;
};

/** Resource state embedded in each forwarding example, without copying live locks. */
struct eventdev_common {
	struct rte_event_port_conf def_p_conf;
	struct event_queues evq;
	struct event_ports evp;
	struct event_rx_adptr rx_adptr;
	struct event_tx_adptr tx_adptr;
	uint64_t dequeue_timeout_ticks; /**< PMD-specific worker timeout. */
	uint8_t event_d_id;
	uint8_t tx_mode_q;
	uint8_t deq_depth; /**< Actual configured worker-port dequeue depth. */
	uint8_t has_burst;
	uint8_t disable_implicit_release;
};

/** Borrowed vector settings and pools, needed only during adapter setup. */
struct eventdev_common_vector {
	struct rte_mempool **pools;
	uint64_t timeout_ns;
	uint16_t size;
	uint8_t enabled;
	uint8_t per_port_pool;
};

/**
 * Caller-owned setup policy, retaining the original application differences.
 *
 * num_workers keeps the application's main/service-core deductions.
 * L3 generic mode leaves vector.enabled clear, as in its original
 * setup. Defaults, count clamping, errors and lifecycle ordering are unchanged.
 */
struct eventdev_common_config {
	struct eventdev_common_vector vector;
	const char *adapter_alloc_error;
	uint32_t port_mask;
	uint32_t dequeue_timeout_ns; /**< Zero retains the device default. */
	uint16_t num_workers;
	uint8_t sched_type;
};

/**
 * Accumulate the original global Tx mode across all available Ethernet ports.
 *
 * Uses Eventdev 0, including ports outside the mask. failed_port identifies
 * the failing query so the caller retains its original panic or exit handling.
 * No mixed-mode or sparse-port checks are added.
 */
int eventdev_common_capability_setup(struct eventdev_common *rsrc,
	uint16_t *failed_port);

/** Parse decimal integer seconds into nanoseconds; callers report invalid input. */
int eventdev_common_parse_dequeue_timeout(const char *arg, uint32_t *timeout_ns);

static inline int
eventdev_common_get_free_event_port(struct event_ports *evp)
{
	int port_id;

	rte_spinlock_lock(&evp->lock);
	if (evp->free_index >= evp->nb_ports)
		return -ENOSPC;

	port_id = evp->event_p_id[evp->free_index];
	evp->free_index++;
	rte_spinlock_unlock(&evp->lock);

	return port_id;
}

/**
 * Run the original device/queue/port/adapter setup sequence, then start.
 *
 * Capability setup and caller-specific Ethernet setup must precede this call.
 * Returns the Eventdev start result; callers retain their original fatal
 * handling. No extra validation, retries or lifecycle changes are added.
 */
int eventdev_common_resource_setup(struct eventdev_common *rsrc,
	const struct eventdev_common_config *config);

/** Original least-loaded service-core mapping helper. */
int eventdev_common_service_enable(uint32_t service_id);

/** Original packet/vector port-flush callback; pools remain caller-owned. */
void eventdev_common_port_flush(uint8_t event_d_id, struct rte_event event,
	void *arg);

/** Original cleanup order and ignored enqueue result, without added retries. */
void eventdev_common_worker_cleanup(uint8_t event_d_id, uint8_t event_p_id,
	struct rte_event events[], uint16_t nb_enq, uint16_t nb_deq,
	uint8_t is_vector);

#endif /* RTE_LIB_EVENTDEV */
#endif /* _EXAMPLES_EVENTDEV_COMMON_H_ */
