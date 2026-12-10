/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2017,2026 NXP
 */

#ifndef __DPAA2_EVENTDEV_H__
#define __DPAA2_EVENTDEV_H__

#include <stdbool.h>
#include <sys/types.h>

#include <eventdev_pmd.h>
#include <eventdev_pmd_vdev.h>
#include <rte_atomic.h>
#include <rte_spinlock.h>
#include <mc/fsl_dpcon.h>
#include <mc/fsl_mc_sys.h>

#define EVENTDEV_NAME_DPAA2_PMD		event_dpaa2

#define DPAA2_EVENT_DEFAULT_DPCI_PRIO 0

#define DPAA2_EVENT_MAX_QUEUES			16
#define DPAA2_EVENT_MIN_DEQUEUE_TIMEOUT		1
#define DPAA2_EVENT_MAX_DEQUEUE_TIMEOUT		(UINT32_MAX - 1)
#define DPAA2_EVENT_PORT_DEQUEUE_TIMEOUT_NS	100UL
#define DPAA2_EVENT_MAX_QUEUE_FLOWS		2048
#define DPAA2_EVENT_MAX_QUEUE_PRIORITY_LEVELS	8
#define DPAA2_EVENT_MAX_EVENT_PRIORITY_LEVELS	0
#define DPAA2_EVENT_MAX_NUM_EVENTS		(INT32_MAX - 1)

#define DPAA2_EVENT_QUEUE_ATOMIC_FLOWS		2048
#define DPAA2_EVENT_QUEUE_ORDER_SEQUENCES	2048
#define DPAA2_DPCI_EVENT_POOL_SIZE		1024

enum {
	DPAA2_EVENT_DPCI_PARALLEL_QUEUE,
	DPAA2_EVENT_DPCI_ATOMIC_QUEUE,
	DPAA2_EVENT_DPCI_ORDERED_QUEUE,
	DPAA2_EVENT_DPCI_MAX_QUEUES
};

#define RTE_EVENT_ETH_RX_ADAPTER_DPAA2_CAP \
		(RTE_EVENT_ETH_RX_ADAPTER_CAP_INTERNAL_PORT | \
		RTE_EVENT_ETH_RX_ADAPTER_CAP_MULTI_EVENTQ | \
		RTE_EVENT_ETH_RX_ADAPTER_CAP_OVERRIDE_FLOW_ID | \
		RTE_EVENT_ETH_TX_ADAPTER_CAP_INTERNAL_PORT)

/**< Crypto Rx adapter cap to return If the packet transfers from
 * the cryptodev to eventdev with DPAA2 devices.
 */
#define RTE_EVENT_CRYPTO_ADAPTER_DPAA2_CAP \
		(RTE_EVENT_CRYPTO_ADAPTER_CAP_INTERNAL_PORT_OP_NEW | \
		RTE_EVENT_CRYPTO_ADAPTER_CAP_INTERNAL_PORT_QP_EV_BIND | \
		RTE_EVENT_CRYPTO_ADAPTER_CAP_SESSION_PRIVATE_DATA)

/**< Ethernet Rx adapter cap to return If the packet transfers from
 * the ethdev to eventdev with DPAA2 devices.
 */

#define DPAA2_EVENTQ_LINK_CONF_MAX 4 /** Max schedule type + 1.*/
struct dpaa2_eventq {
	int valid;
	/* DPcon device */
	struct dpaa2_dpcon_dev *dpcon;
	/* Attached DPCI device */
	struct dpaa2_dpci_dev *dpci;
	/* Configuration provided by the user */
	uint32_t event_queue_cfg;
	uint32_t event_queue_id;
	uint32_t native_bindings;
	struct dpaa2_queue *dpci_txqs[DPAA2_EVENTQ_LINK_CONF_MAX];
};

struct dpaa2_event_port {
	struct dpaa2_eventdev *priv;
	struct rte_eventdev_data *data;
	pid_t owner_pid;
	enum rte_proc_type_t owner_type;
	struct dpaa2_dpio_dev *dpio_dev;
	const struct qbman_result *pending_dq;
	bool is_config;
	bool port_atomic;
	bool cleanup_pending;
	bool push_enabled;
	bool worker_bound;
	uint64_t bind_retry_tsc;
	rte_spinlock_t port_lock;
	uint32_t channel_mask;
	uint32_t linked_queues;
	struct dpaa2_eventq *evq_info[DPAA2_EVENT_MAX_QUEUES];
	uint8_t channel_index[DPAA2_EVENT_MAX_QUEUES];
	uint8_t port_id;
	uint8_t num_linked_evq;
	uint64_t timeout_us;
};

struct dpaa2_eventdev {
	struct dpaa2_eventq evq_info[DPAA2_EVENT_MAX_QUEUES];
	uint16_t eth_rx_bindings[RTE_MAX_ETHPORTS];
	/* Slots are keyed by process owner and port_id, not by their array index. */
	struct dpaa2_event_port **ev_ports;
	uint16_t ports_capacity;
	rte_spinlock_t ports_lock;
	bool quiesced;
	bool needs_drain;
	bool drain_pending;
	struct dpaa2_dpio_dev *drain_dpio; /* Primary-only temporary drain portal. */

	RTE_ATOMIC(bool) multiprocess;
	uint32_t dequeue_timeout_ns;
	uint8_t max_event_queues;
	uint8_t nb_event_queues;
	uint8_t nb_event_ports;
	uint8_t resvd_1;
	uint32_t nb_event_queue_flows;
	uint32_t nb_event_port_dequeue_depth;
	uint32_t nb_event_port_enqueue_depth;
	uint32_t event_dev_cfg;
};

int test_eventdev_dpaa2(void);

#endif /* __DPAA2_EVENTDEV_H__ */
