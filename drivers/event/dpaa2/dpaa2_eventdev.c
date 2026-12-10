/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2017,2019-2022,2026 NXP
 */

#include <assert.h>
#include <stdio.h>
#include <stdbool.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <rte_atomic.h>
#include <rte_bitops.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <dev_driver.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_epoll.h>
#include <bus_fslmc_driver.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>
#include <rte_mempool.h>
#include <rte_memory.h>
#include <rte_pause.h>
#include <rte_pci.h>
#include <bus_vdev_driver.h>
#include <ethdev_driver.h>
#include <cryptodev_pmd.h>
#include <rte_event_crypto_adapter.h>
#include <rte_event_eth_rx_adapter.h>
#include <rte_event_eth_tx_adapter.h>

#include <fslmc_vfio.h>
#include <dpaa2_hw_pvt.h>
#include <dpaa2_hw_mempool.h>
#include <dpaa2_hw_dpio.h>
#include <dpaa2_ethdev.h>
#include <dpaa2_sec_event.h>
#include "dpaa2_eventdev.h"
#include "dpaa2_eventdev_logs.h"
#include <portal/dpaa2_hw_pvt.h>
#include <mc/fsl_dpci.h>

/* Clarifications
 * Evendev = SoC Instance
 * Eventport = DPIO Instance
 * Eventqueue = DPCON Instance
 * 1 Eventdev can have N Eventqueue
 * Soft Event Flow is DPCI Instance
 */

struct dpaa2_eventdev_dpci_qdesc {
	uint8_t sched_type;
	enum dpaa2_queue_order_type order_type;
	dpaa2_eventq_cb *rx_cb;
};

#define DPAA2_EV_TX_RETRY_COUNT 10000
#define DPAA2_EVENT_DRAIN_GRACE_MS 200ULL

/* Retain failed-probe resources independently of the vdev lifetime. */
static struct dpaa2_eventdev *dpaa2_pending_cleanup;

static int dpaa2_eventdev_remove_eth_bindings(const struct rte_eventdev *dev);

static bool
dpaa2_eventdev_is_multiprocess(const struct dpaa2_eventdev *priv)
{
	return rte_atomic_load_explicit(&priv->multiprocess, rte_memory_order_acquire);
}

static __rte_always_inline bool
dpaa2_eventdev_port_owned(const struct dpaa2_event_port *ev_port,
	enum rte_proc_type_t type, pid_t pid)
{
	/* There is only one primary in this shared EAL configuration. */
	return ev_port->owner_type == type &&
		(type == RTE_PROC_PRIMARY || ev_port->owner_pid == pid);
}

/* The caller holds ports_lock while growing or publishing the slot table. */
static struct dpaa2_event_port *
dpaa2_eventdev_port_alloc(struct rte_eventdev_data *data,
	uint8_t port_id, bool config, bool reserve)
{
	struct dpaa2_eventdev *priv = data->dev_private;
	struct dpaa2_event_port **ev_ports, *ev_port;
	uint16_t slot, capacity;

	for (slot = 0; slot < priv->ports_capacity; slot++)
		if (!priv->ev_ports[slot])
			break;
	if (slot == priv->ports_capacity) {
		if (priv->ports_capacity == RTE_EVENT_MAX_PORTS_PER_DEV) {
			DPAA2_EVENTDEV_ERR("No event runtime slots available for port%u", port_id);
			rte_errno = ENOSPC;
			return NULL;
		}
		capacity = priv->ports_capacity ? priv->ports_capacity * 2U :
			RTE_MAX(priv->nb_event_ports, 1U);
		capacity = RTE_MIN(capacity, (uint16_t)RTE_EVENT_MAX_PORTS_PER_DEV);
		ev_ports = rte_realloc(priv->ev_ports,
			capacity * sizeof(*ev_ports), RTE_CACHE_LINE_SIZE);
		if (!ev_ports) {
			DPAA2_EVENTDEV_ERR("Failed to grow event runtime table");
			rte_errno = ENOMEM;
			return NULL;
		}
		memset(&ev_ports[priv->ports_capacity], 0,
			(capacity - priv->ports_capacity) * sizeof(*ev_ports));
		priv->ev_ports = ev_ports;
		priv->ports_capacity = capacity;
	}
	ev_port = rte_zmalloc_socket(NULL, sizeof(struct dpaa2_event_port),
		RTE_CACHE_LINE_SIZE, rte_socket_id());
	if (!ev_port) {
		DPAA2_EVENTDEV_ERR("Failed to allocate event port%u", port_id);
		rte_errno = ENOMEM;
		return NULL;
	}
	ev_port->priv = priv;
	ev_port->data = data;
	ev_port->is_config = config;
	ev_port->owner_pid = getpid();
	ev_port->owner_type = rte_eal_process_type();
	ev_port->port_id = port_id;
	rte_spinlock_init(&ev_port->port_lock);
	if (reserve) {
		ev_port->dpio_dev = rte_dpaa2_alloc_dpio_device(true, 1, -1);
		if (!ev_port->dpio_dev) {
			DPAA2_EVENTDEV_ERR("No local DPIO for event port%u", port_id);
			rte_errno = ENODEV;
			rte_free(ev_port);
			return NULL;
		}
	}
	priv->ev_ports[slot] = ev_port;
	return ev_port;
}

static struct dpaa2_event_port *
dpaa2_eventdev_config_locked(struct dpaa2_eventdev *priv, uint8_t port_id)
{
	uint32_t slot;
	struct dpaa2_event_port *ev_port;

	for (slot = 0; slot < priv->ports_capacity; slot++) {
		ev_port = priv->ev_ports[slot];
		if (ev_port && ev_port->is_config && ev_port->port_id == port_id)
			return ev_port;
	}
	return NULL;
}

static struct dpaa2_event_port *
dpaa2_eventdev_port_next(struct dpaa2_eventdev *priv, uint32_t *index,
	bool local, bool configs)
{
	enum rte_proc_type_t type = rte_eal_process_type();
	pid_t pid = local && type != RTE_PROC_PRIMARY ? getpid() : 0;
	struct dpaa2_event_port *ev_port = NULL, *candidate;

	rte_spinlock_lock(&priv->ports_lock);
	while (*index < priv->ports_capacity) {
		candidate = priv->ev_ports[(*index)++];
		if (!candidate || (local && !dpaa2_eventdev_port_owned(candidate, type, pid)) ||
			(configs && !candidate->is_config))
			continue;
		ev_port = candidate;
		break;
	}
	rte_spinlock_unlock(&priv->ports_lock);
	return ev_port;
}

static int
dpaa2_eventdev_port_drop(struct dpaa2_event_port *ev_port)
{
	struct dpaa2_eventdev *priv = ev_port->priv;
	uint32_t slot, other;

	rte_spinlock_lock(&priv->ports_lock);
	for (slot = 0; slot < priv->ports_capacity; slot++)
		if (priv->ev_ports[slot] == ev_port)
			break;
	if (slot == priv->ports_capacity) {
		rte_spinlock_unlock(&priv->ports_lock);
		DPAA2_EVENTDEV_ERR("Event port%u is not registered", ev_port->port_id);
		return -ESTALE;
	}
	if (ev_port->is_config) {
		if (ev_port->dpio_dev) {
			rte_spinlock_unlock(&priv->ports_lock);
			return 0;
		}
		for (other = 0; other < priv->ports_capacity; other++)
			if (priv->ev_ports[other] && priv->ev_ports[other] != ev_port &&
				priv->ev_ports[other]->port_id == ev_port->port_id) {
				rte_spinlock_unlock(&priv->ports_lock);
				return 0;
			}
	}
	priv->ev_ports[slot] = NULL;
	if (ev_port->is_config && ev_port->port_id < ev_port->data->nb_ports &&
		ev_port->data->ports[ev_port->port_id] == ev_port)
		ev_port->data->ports[ev_port->port_id] = NULL;
	rte_spinlock_unlock(&priv->ports_lock);
	rte_free(ev_port);
	return 0;
}

static struct dpaa2_event_port *
dpaa2_eventdev_port_lookup(struct dpaa2_event_port *ev_port, bool create,
	enum rte_proc_type_t type, pid_t pid)
{
	struct dpaa2_eventdev *priv = ev_port->priv;
	struct dpaa2_event_port *runtime = NULL, *candidate;
	uint32_t slot;

	rte_spinlock_lock(&priv->ports_lock);
	for (slot = 0; slot < priv->ports_capacity; slot++) {
		candidate = priv->ev_ports[slot];
		if (candidate && dpaa2_eventdev_port_owned(candidate, type, pid) &&
			candidate->port_id == ev_port->port_id) {
			runtime = candidate;
			break;
		}
	}
	if (!runtime && create) {
		runtime = dpaa2_eventdev_port_alloc(ev_port->data,
			ev_port->port_id, false, true);
	} else if (runtime && !runtime->dpio_dev && create) {
		runtime->dpio_dev = rte_dpaa2_alloc_dpio_device(true, 1, -1);
		if (!runtime->dpio_dev) {
			DPAA2_EVENTDEV_ERR("No local DPIO for event port%u", ev_port->port_id);
			rte_errno = ENODEV;
		} else {
			runtime->worker_bound = false;
			runtime->bind_retry_tsc = 0;
		}
	}
	if (runtime && !runtime->dpio_dev)
		runtime = NULL;
	rte_spinlock_unlock(&priv->ports_lock);
	return runtime;
}

static __rte_always_inline struct dpaa2_event_port *
dpaa2_eventdev_port_runtime(struct dpaa2_event_port *ev_port, bool create)
{
	enum rte_proc_type_t type = rte_eal_process_type();
	pid_t pid = type == RTE_PROC_PRIMARY ? 0 : getpid();

	if (likely(dpaa2_eventdev_port_owned(ev_port, type, pid)) &&
		likely(ev_port->dpio_dev))
		return ev_port;
	return dpaa2_eventdev_port_lookup(ev_port, create, type, pid);
}

static __rte_always_inline struct dpaa2_dpio_dev *
dpaa2_eventdev_port_dpio(struct dpaa2_event_port *ev_port)
{
	struct dpaa2_event_port *runtime = dpaa2_eventdev_port_runtime(ev_port, true);

	return runtime ? runtime->dpio_dev : NULL;
}

static void
dpaa2_eventdev_runtime_push_set(struct dpaa2_event_port *runtime, bool enable)
{
	uint8_t queue;

	for (queue = 0; queue < DPAA2_EVENT_MAX_QUEUES; queue++) {
		if (runtime->channel_mask & RTE_BIT32(queue)) {
			qbman_swp_push_set(runtime->dpio_dev->sw_portal,
				runtime->channel_index[queue], enable);
		}
	}
	runtime->push_enabled = enable;
}

static int
dpaa2_eventdev_runtime_link(struct dpaa2_event_port *runtime, uint8_t queue)
{
	struct dpaa2_dpio_dev *dpio = runtime->dpio_dev;
	int ret;

	if (runtime->priv->quiesced && runtime->push_enabled)
		dpaa2_eventdev_runtime_push_set(runtime, false);
	if (runtime->channel_mask & RTE_BIT32(queue))
		return 0;
	ret = dpio_add_static_dequeue_channel(dpio->dpio, CMD_PRI_LOW, dpio->token,
		runtime->priv->evq_info[queue].dpcon->dpcon_id,
		&runtime->channel_index[queue]);
	if (ret) {
		DPAA2_EVENTDEV_ERR("Event port%u queue%u link failed: %d",
			runtime->port_id, queue, ret);
		rte_errno = ret < 0 ? -ret : EIO;
		return -rte_errno;
	}
	runtime->channel_mask |= RTE_BIT32(queue);
	qbman_swp_push_set(dpio->sw_portal, runtime->channel_index[queue],
		runtime->push_enabled && !runtime->priv->quiesced);
	return 0;
}

static int
dpaa2_eventdev_runtime_unlink(struct dpaa2_event_port *runtime,
	uint8_t queue, bool restore)
{
	struct dpaa2_dpio_dev *dpio = runtime->dpio_dev;
	int ret;

	if (runtime->priv->quiesced && runtime->push_enabled)
		dpaa2_eventdev_runtime_push_set(runtime, false);
	if (!(runtime->channel_mask & RTE_BIT32(queue)))
		return 0;
	qbman_swp_push_set(dpio->sw_portal, runtime->channel_index[queue], false);
	ret = dpio_remove_static_dequeue_channel(dpio->dpio, CMD_PRI_LOW, dpio->token,
		runtime->priv->evq_info[queue].dpcon->dpcon_id);
	if (ret) {
		if (restore)
			qbman_swp_push_set(dpio->sw_portal, runtime->channel_index[queue], true);
		DPAA2_EVENTDEV_ERR("Event port%u queue%u unlink failed: %d",
			runtime->port_id, queue, ret);
		rte_errno = ret < 0 ? -ret : EIO;
		return -rte_errno;
	}
	runtime->channel_mask &= ~RTE_BIT32(queue);
	return 0;
}

static int
dpaa2_eventdev_runtime_sync(struct dpaa2_event_port *runtime,
	const struct dpaa2_event_port *ev_port)
{
	uint8_t queue;
	int ret;

	if (runtime->channel_mask == ev_port->linked_queues)
		return 0;
	if (runtime->dpio_dev->dpaa2_held_bufs.dqrr_held) {
		dpaa2_dq_atomic_release(runtime->dpio_dev);
		qbman_swp_dqrr_consume(runtime->dpio_dev->sw_portal, NULL);
	}
	for (queue = 0; queue < DPAA2_EVENT_MAX_QUEUES; queue++) {
		if (!(ev_port->linked_queues & RTE_BIT32(queue)))
			ret = dpaa2_eventdev_runtime_unlink(runtime, queue,
				runtime->push_enabled && !ev_port->priv->quiesced);
		else
			ret = dpaa2_eventdev_runtime_link(runtime, queue);
		if (ret)
			return ret;
	}
	return 0;
}

static int
dpaa2_eventdev_runtime_cleanup(struct dpaa2_event_port *runtime)
{
	struct dpaa2_dpio_dev *dpio = runtime->dpio_dev;
	const struct qbman_result *dq;
	uint32_t consumed;
	uint8_t queue;
	int ret;

	dpaa2_eventdev_runtime_push_set(runtime, false);
	dpaa2_dq_atomic_release(dpio);
	qbman_swp_dqrr_consume(dpio->sw_portal, NULL);
	if (runtime->pending_dq) {
		DPAA2_EVENTDEV_ERR("Drain event port%u before releasing its DPIO",
			runtime->port_id);
		return -EBUSY;
	}
	for (consumed = 0; consumed <= DPAA2_PORTAL_DEQUEUE_DEPTH; consumed++) {
		dq = qbman_swp_dqrr_next(dpio->sw_portal);
		if (!dq)
			break;
		if (qbman_result_DQ_flags(dq) & QBMAN_DQ_STAT_VALIDFRAME) {
			/* dqrr_next advanced the cursor; do not lose the undrained result. */
			runtime->pending_dq = dq;
			DPAA2_EVENTDEV_ERR("Event port%u has undrained events; retaining its DPIO",
				runtime->port_id);
			return -EBUSY;
		}
		qbman_swp_dqrr_consume(dpio->sw_portal, dq);
	}
	qbman_swp_dqrr_consume(dpio->sw_portal, NULL);
	if (consumed > DPAA2_PORTAL_DEQUEUE_DEPTH) {
		DPAA2_EVENTDEV_ERR("Event port%u DQRR did not empty; retaining its DPIO",
			runtime->port_id);
		return -EBUSY;
	}
	for (queue = 0; queue < DPAA2_EVENT_MAX_QUEUES; queue++) {
		ret = dpaa2_eventdev_runtime_unlink(runtime, queue, false);
		if (ret)
			return ret;
	}
	ret = rte_dpaa2_free_dpio_device(dpio);
	if (ret)
		return ret;
	runtime->dpio_dev = NULL;
	runtime->worker_bound = false;
	runtime->bind_retry_tsc = 0;
	return 0;
}

static int
dpaa2_eventdev_process_cleanup(const struct rte_eventdev_data *data, int port_id)
{
	struct dpaa2_eventdev *priv = data->dev_private;
	struct dpaa2_event_port *ev_port;
	uint32_t slot = 0;
	int ret;

	if (priv->drain_pending) {
		DPAA2_EVENTDEV_ERR("Cannot release local portals after an incomplete drain");
		return -EBUSY;
	}
	while ((ev_port = dpaa2_eventdev_port_next(priv, &slot, true, false))) {
		if (port_id >= 0 && ev_port->port_id != port_id)
			continue;
		if (ev_port->dpio_dev) {
			if (!rte_fslmc_get_device_count(DPAA2_IO)) {
				DPAA2_EVENTDEV_WARN("FSLMC portals already removed; "
					"dropping process-local event port state");
				ev_port->dpio_dev = NULL;
				ev_port->pending_dq = NULL;
				ev_port->channel_mask = 0;
				ev_port->push_enabled = false;
				ev_port->worker_bound = false;
				ev_port->bind_retry_tsc = 0;
			} else {
				ret = dpaa2_eventdev_runtime_cleanup(ev_port);
				if (ret)
					return ret;
			}
		}
		if (!ev_port->is_config) {
			ret = dpaa2_eventdev_port_drop(ev_port);
			if (ret)
				return ret;
		}
	}
	return 0;
}

static void
dpaa2_eventdev_local_push_set(const struct rte_eventdev_data *data, bool enable)
{
	struct dpaa2_eventdev *priv = data->dev_private;
	struct dpaa2_event_port *ev_port;
	uint32_t slot = 0;

	while ((ev_port = dpaa2_eventdev_port_next(priv, &slot, true, false))) {
		if (ev_port->dpio_dev)
			dpaa2_eventdev_runtime_push_set(ev_port, enable);
	}
}

static __rte_always_inline int
dpaa2_eventdev_process_dq(struct dpaa2_dpio_dev *dpio,
	const struct qbman_result *dq, struct rte_event *ev)
{
	struct dpaa2_event_ctx *ctx = (void *)qbman_result_DQ_fqd_ctx(dq);

	if (unlikely(!ctx)) {
		qbman_swp_dqrr_consume(dpio->sw_portal, dq);
		DPAA2_EVENTDEV_ERR("Null event context received");
		return -EINVAL;
	}
	ev->impl_opaque = 0;
	ctx->cb(dpio, dq, ctx, ev);
	return 0;
}

static __rte_always_inline struct rte_mbuf *
dpaa2_eventdev_mbuf(const struct rte_event *ev)
{
	const struct rte_crypto_op *op;

	if (ev->event_type == RTE_EVENT_TYPE_CRYPTODEV) {
		op = ev->event_ptr;
		if (op->type == RTE_CRYPTO_OP_TYPE_SYMMETRIC)
			return op->sym->m_src;
		return NULL;
	}
	if (ev->event_type == RTE_EVENT_TYPE_ETHDEV)
		return ev->mbuf;
	return NULL;
}

static int
dpaa2_eventdev_port_unlink(struct rte_eventdev *dev, void *port,
	uint8_t queues[], uint16_t nb_unlinks)
{
	struct dpaa2_event_port *ev_port = port, *runtime;
	int i, ret;

	RTE_SET_USED(dev);
	if (ev_port->priv->drain_pending) {
		DPAA2_EVENTDEV_ERR("Cannot unlink a port after an incomplete drain");
		rte_errno = EBUSY;
		return 0;
	}
	rte_spinlock_lock(&ev_port->port_lock);
	runtime = dpaa2_eventdev_port_runtime(ev_port, false);
	for (i = 0; i < nb_unlinks; i++) {
		if (queues[i] >= DPAA2_EVENT_MAX_QUEUES) {
			DPAA2_EVENTDEV_ERR("Invalid event queue %u", queues[i]);
			rte_errno = EINVAL;
			break;
		}
		if (!ev_port->evq_info[queues[i]])
			continue;
		if (runtime) {
			ret = dpaa2_eventdev_runtime_unlink(runtime, queues[i],
				runtime->push_enabled && !ev_port->cleanup_pending &&
				!ev_port->priv->quiesced);
			if (ret)
				break;
		}
		ev_port->evq_info[queues[i]] = NULL;
		ev_port->num_linked_evq--;
		ev_port->linked_queues &= ~RTE_BIT32(queues[i]);
	}
	rte_spinlock_unlock(&ev_port->port_lock);
	return i;
}

static int
dpaa2_eventdev_port_cleanup(struct dpaa2_event_port *ev_port)
{
	struct dpaa2_event_port *runtime;
	uint8_t queue;
	int ret;

	ev_port->cleanup_pending = true;
	if (ev_port->priv->drain_pending) {
		DPAA2_EVENTDEV_ERR("Retaining event port%u after an incomplete drain",
			ev_port->port_id);
		return -EBUSY;
	}
	runtime = dpaa2_eventdev_port_runtime(ev_port, false);
	if (runtime)
		dpaa2_eventdev_runtime_push_set(runtime, false);
	for (queue = 0; queue < DPAA2_EVENT_MAX_QUEUES; queue++) {
		if (!ev_port->evq_info[queue])
			continue;
		if (ev_port->port_id < ev_port->data->nb_ports &&
			queue < ev_port->data->nb_queues &&
			ev_port->data->ports[ev_port->port_id] == ev_port) {
			ret = rte_event_port_unlink(ev_port->data->dev_id,
				ev_port->port_id, &queue, 1);
			if (!ret)
				ret = dpaa2_eventdev_port_unlink(NULL, ev_port, &queue, 1);
		} else {
			ret = dpaa2_eventdev_port_unlink(NULL, ev_port, &queue, 1);
		}
		if (ret != 1)
			return -EBUSY;
	}
	if (runtime) {
		ret = dpaa2_eventdev_runtime_cleanup(runtime);
		if (ret)
			return ret;
		if (!runtime->is_config) {
			ret = dpaa2_eventdev_port_drop(runtime);
			if (ret)
				return ret;
		}
	}
	return dpaa2_eventdev_port_drop(ev_port);
}

static int
dpaa2_eventdev_retry_cleanup(const struct rte_eventdev *dev)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *ev_port;
	uint32_t slot = 0;
	uint8_t port_id;
	bool pending;
	int ret;

	while ((ev_port = dpaa2_eventdev_port_next(priv, &slot, false, true))) {
		if (!ev_port->cleanup_pending)
			continue;
		port_id = ev_port->port_id;
		ret = dpaa2_eventdev_port_cleanup(ev_port);
		if (ret)
			return ret;
		rte_spinlock_lock(&priv->ports_lock);
		pending = dpaa2_eventdev_config_locked(priv, port_id) != NULL;
		rte_spinlock_unlock(&priv->ports_lock);
		if (pending) {
			DPAA2_EVENTDEV_ERR("Event port%u cleanup remains pending", port_id);
			return -EBUSY;
		}
	}
	return 0;
}

static __rte_always_inline uint8_t
dpaa2_eventdev_held_index(const struct dpaa2_dpio_dev *dpio, const struct rte_event *ev)
{
	uint8_t index;

	if (ev->op == RTE_EVENT_OP_NEW)
		return UINT8_MAX;
	index = ev->impl_opaque - 1;
	if (index < RTE_DIM(dpio->dpaa2_held_bufs.mbuf) &&
		(dpio->dpaa2_held_bufs.dqrr_held & (UINT64_C(1) << index)))
		return index;
	return UINT8_MAX;
}

static __rte_always_inline void
dpaa2_eventdev_release_context(struct dpaa2_dpio_dev *dpio, uint8_t index)
{
	struct dpaa2_portal_dqrr *held = &dpio->dpaa2_held_bufs;

	if (index == UINT8_MAX || !(held->dqrr_held & (UINT64_C(1) << index)))
		return;
	qbman_swp_dqrr_idx_consume(dpio->sw_portal, index);
	held->dqrr_held &= ~(UINT64_C(1) << index);
	held->dqrr_size--;
	held->mbuf[index] = NULL;
}

static __rte_always_inline void
dpaa2_eventdev_port_datapath_lock(struct dpaa2_event_port *ev_port)
{
	if (ev_port->port_atomic)
		rte_spinlock_lock(&ev_port->port_lock);
}

static __rte_always_inline void
dpaa2_eventdev_port_datapath_unlock(struct dpaa2_event_port *ev_port)
{
	if (ev_port->port_atomic)
		rte_spinlock_unlock(&ev_port->port_lock);
}

static uint16_t
dpaa2_eventdev_enqueue_burst(void *port, const struct rte_event ev[],
	uint16_t nb_events)
{
	struct dpaa2_event_port *ev_port = port;
	struct dpaa2_dpio_dev *dpio_dev;
	struct dpaa2_eventdev *priv = ev_port->priv;
	struct dpaa2_eventq *evq_info;
	uint32_t queue_id, retry_count, loop, frames_to_send;
	struct qbman_swp *swp;
	struct qbman_fd fd_arr[MAX_TX_RING_SLOTS];
	struct qbman_eq_desc eqdesc[MAX_TX_RING_SLOTS];
	uint16_t num_tx = 0, index, i;
	int ret;
	const struct rte_event *event;
	struct dpaa2_queue *dpci_txq[MAX_TX_RING_SLOTS];
	struct rte_event *ev_tx[MAX_TX_RING_SLOTS];
	struct rte_mbuf *mbufs[MAX_TX_RING_SLOTS], *mbuf;
	struct dpaa2_seq_t saved[MAX_TX_RING_SLOTS];
	uint32_t dca_flags[MAX_TX_RING_SLOTS], seqn;
	bool invalid_event = false;
	void *obj;

	if (unlikely(priv->quiesced)) {
		rte_errno = EBUSY;
		return 0;
	}
	dpaa2_eventdev_port_datapath_lock(ev_port);
	dpio_dev = dpaa2_eventdev_port_dpio(ev_port);
	if (!dpio_dev) {
		dpaa2_eventdev_port_datapath_unlock(ev_port);
		return 0;
	}
	swp = dpio_dev->sw_portal;

	while (nb_events) {
		event = &ev[num_tx];
		if (event->op == RTE_EVENT_OP_RELEASE) {
			dpaa2_eventdev_release_context(dpio_dev,
				dpaa2_eventdev_held_index(dpio_dev, event));
			num_tx++;
			nb_events--;
			continue;
		}
		frames_to_send = RTE_MIN(nb_events, dpio_dev->max_eqcr_size);

		for (loop = 0; loop < frames_to_send; loop++) {
			event = &ev[num_tx + loop];
			if (event->op == RTE_EVENT_OP_RELEASE)
				break;
			queue_id = event->queue_id;
			if (unlikely(queue_id >= DPAA2_EVENT_MAX_QUEUES ||
				queue_id >= priv->nb_event_queues ||
				!priv->evq_info[queue_id].valid)) {
				DPAA2_EVENTDEV_ERR("Event queue%d is not available",
					queue_id);
				invalid_event = true;
				goto send_partial;
			}
			evq_info = &priv->evq_info[queue_id];
			if (unlikely(event->sched_type >= DPAA2_EVENTQ_LINK_CONF_MAX ||
				!evq_info->dpci_txqs[event->sched_type])) {
				DPAA2_EVENTDEV_ERR("Event sched_type(%d) is not supported",
					event->sched_type);
				invalid_event = true;
				goto send_partial;
			}
			dpci_txq[loop] = evq_info->dpci_txqs[event->sched_type];

			/* Prepare enqueue descriptor */
			mbuf = dpaa2_eventdev_mbuf(event);
			seqn = mbuf ? *dpaa2_seqn(mbuf) : 0;
			mbufs[loop] = NULL;
			dca_flags[loop] = 0;
			if (event->op == RTE_EVENT_OP_FORWARD) {
				index = dpaa2_eventdev_held_index(dpio_dev, event);
				if (index != UINT8_MAX)
					dca_flags[loop] = QBMAN_ENQUEUE_FLAG_DCA | index;
			}
			/* Keep deferred ORP metadata unless this enqueue restores it. */
			if ((seqn & QBMAN_ENQUEUE_FLAG_DCA) &&
				!(seqn & DPAA2_ENQUEUE_FLAG_ORP))
				mbufs[loop] = mbuf;
			if (event->sched_type != RTE_SCHED_TYPE_ORDERED)
				seqn = 0;
			else if (seqn & DPAA2_ENQUEUE_FLAG_ORP) {
				mbufs[loop] = mbuf;
				/* Software injection restores upstream ORP in loose mode. */
				seqn &= ~DPAA2_EQCR_STRICT_MASK;
			}
			ret = dpaa2_set_enqueue_desc(dpci_txq[loop], seqn, &eqdesc[loop],
				dca_flags[loop], NULL);
			if (ret) {
				rte_errno = -ret;
				DPAA2_EVENTDEV_ERR("Failed(%d) to set eq descriptor", ret);
				invalid_event = true;
				goto send_partial;
			}

			memset(&fd_arr[loop], 0, sizeof(struct qbman_fd));

			ret = rte_mempool_get(dpci_txq[loop]->event_ctx.env_pool, &obj);
			if (ret) {
				rte_errno = -ret;
				DPAA2_EVENTDEV_ERR("Event object pool %s exhausted",
					dpci_txq[loop]->event_ctx.env_pool->name);
				invalid_event = true;
				goto send_partial;
			}
			ev_tx[loop] = obj;
			rte_memcpy(ev_tx[loop], event, sizeof(struct rte_event));
			DPAA2_SET_FD_ADDR((&fd_arr[loop]), (size_t)ev_tx[loop]);
			DPAA2_SET_FD_LEN((&fd_arr[loop]), sizeof(struct rte_event));
		}
send_partial:
		frames_to_send = loop;
		loop = 0;
		retry_count = 0;
		while (loop < frames_to_send) {
			dpaa2_eq_seq_prepare(&mbufs[loop], &saved[loop],
				frames_to_send - loop);
			ret = qbman_swp_enqueue_multiple_desc(swp,
					&eqdesc[loop], &fd_arr[loop],
					frames_to_send - loop);
			dpaa2_eq_seq_finish(dpio_dev, &mbufs[loop], &saved[loop],
				&dca_flags[loop], frames_to_send - loop, ret);
			if (unlikely(ret <= 0)) {
				retry_count++;
				if (retry_count > DPAA2_EV_TX_RETRY_COUNT) {
					num_tx += loop;
					nb_events -= loop;
					for (i = loop; i < frames_to_send; i++)
						rte_mempool_put(dpci_txq[i]->event_ctx.env_pool,
							ev_tx[i]);
					DPAA2_EVENTDEV_ERR("Event enqueue made no progress");
					goto quit;
				}
			} else {
				loop += ret;
				retry_count = 0;
			}
		}
		num_tx += loop;
		if (invalid_event)
			goto quit;
		nb_events -= loop;
	}

quit:
	qbman_swp_dqrr_consume(swp, NULL);
	dpaa2_eventdev_port_datapath_unlock(ev_port);
	return num_tx;
}

static uint64_t
dpaa2_eventdev_timeout_ns_to_ms(uint64_t ns)
{
	return ns / UINT64_C(1000000) + !!(ns % UINT64_C(1000000));
}

static void
dpaa2_eventdev_dequeue_wait(struct dpaa2_dpio_dev *dpio, uint64_t timeout_ms)
{
	struct rte_epoll_event epoll_ev;
	int ret;

	qbman_swp_interrupt_clear_status(dpio->sw_portal, QBMAN_SWP_INTERRUPT_DQRI);

	ret = rte_epoll_wait_interruptible(dpio->epoll_fd, &epoll_ev, 1,
		(int)RTE_MIN(timeout_ms, (uint64_t)INT_MAX));
	if (ret < 0 && errno != EINTR)
		DPAA2_EVENTDEV_ERR("Event wait failed: %s", strerror(errno));
}

static void
dpaa2_eventdev_rx_get_event(const struct qbman_fd *fd,
	const struct dpaa2_event_ctx *ctx, struct rte_event *ev)
{
	struct rte_event *event_obj = (void *)DPAA2_GET_FD_ADDR(fd);

	*ev = *event_obj;
	ev->impl_opaque = 0;
	rte_mempool_put(ctx->env_pool, event_obj);
}

static void
dpaa2_eventdev_process_parallel(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev)
{
	const struct qbman_fd *fd = qbman_result_DQ_fd(dq);
	struct qbman_swp *swp = dpio_dev->sw_portal;

	dpaa2_eventdev_rx_get_event(fd, ctx, ev);
	qbman_swp_dqrr_consume(swp, dq);
}

static void
dpaa2_eventdev_process_atomic(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev)
{
	const struct qbman_fd *fd = qbman_result_DQ_fd(dq);
	struct rte_mbuf *mbuf;

	dpaa2_eventdev_rx_get_event(fd, ctx, ev);
	mbuf = dpaa2_eventdev_mbuf(ev);
	if (mbuf && (*dpaa2_seqn(mbuf) & DPAA2_ENQUEUE_FLAG_ORP))
		mbuf = NULL;
	dpaa2_dq_atomic_save(dq, mbuf, dpio_dev);
	ev->impl_opaque = qbman_get_dqrr_idx(dq) + 1;
}

static void
dpaa2_eventdev_process_order(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev)
{
	const struct qbman_fd *fd = qbman_result_DQ_fd(dq);
	const struct dpaa2_event_ctx *event_ctx = ctx;
	struct rte_mbuf *mbuf;

	dpaa2_eventdev_rx_get_event(fd, event_ctx, ev);
	mbuf = dpaa2_eventdev_mbuf(ev);
	if (mbuf)
		dpaa2_dq_order_save(dq, mbuf, event_ctx->order_type);
	qbman_swp_dqrr_consume(dpio_dev->sw_portal, dq);
}

static void
dpaa2_eventdev_bind_worker(struct dpaa2_event_port *runtime)
{
	uint64_t now = rte_get_timer_cycles();
	int ret;

	if (now < runtime->bind_retry_tsc)
		return;
	ret = dpaa2_dpio_bind_to_current_cpu(runtime->dpio_dev);
	if (ret) {
		DPAA2_EVENTDEV_WARN("Event port%u worker binding failed: %d; will retry",
			runtime->port_id, ret);
		runtime->bind_retry_tsc = now + rte_get_timer_hz();
		return;
	}
	runtime->worker_bound = true;
}

static uint16_t
dpaa2_eventdev_dequeue_burst(void *port, struct rte_event ev[],
	uint16_t nb_events, uint64_t timeout_ms)
{
	const struct qbman_result *dq;
	struct dpaa2_dpio_dev *dpio_dev;
	struct dpaa2_event_port *ev_port = port, *runtime;
	struct qbman_swp *swp;
	uint16_t num_pkts = 0;
	uint64_t timeout_ns = ev_port->priv->dequeue_timeout_ns;

	if (unlikely(ev_port->priv->quiesced)) {
		rte_errno = EBUSY;
		return 0;
	}
	dpaa2_eventdev_port_datapath_lock(ev_port);
	runtime = dpaa2_eventdev_port_runtime(ev_port, true);
	if (!runtime) {
		dpaa2_eventdev_port_datapath_unlock(ev_port);
		return 0;
	}
	dpio_dev = runtime->dpio_dev;
	swp = dpio_dev->sw_portal;
	if (dpaa2_eventdev_runtime_sync(runtime, ev_port))
		goto flush;
	if (!runtime->push_enabled)
		dpaa2_eventdev_runtime_push_set(runtime, true);
	/* Check if there are atomic contexts to be released */
	if (dpio_dev->dpaa2_held_bufs.dqrr_held)
		dpaa2_dq_atomic_release(dpio_dev);
	if (!nb_events)
		goto flush;
	if (unlikely(!ev_port->port_atomic && !runtime->worker_bound))
		dpaa2_eventdev_bind_worker(runtime);

	do {
		dq = runtime->pending_dq;
		if (dq)
			runtime->pending_dq = NULL;
		else
			dq = qbman_swp_dqrr_next(swp);
		if (!dq) {
			if (!num_pkts && timeout_ms) {
				if (!(ev_port->priv->event_dev_cfg &
					RTE_EVENT_DEV_CFG_PER_DEQUEUE_TIMEOUT))
					timeout_ms = dpaa2_eventdev_timeout_ns_to_ms(timeout_ns);
				qbman_swp_dqrr_consume(swp, NULL);
				dpaa2_eventdev_dequeue_wait(dpio_dev, timeout_ms);
				timeout_ms = 0;
				continue;
			}
			break;
		}
		qbman_swp_prefetch_dqrr_next(swp);

		if (dpaa2_eventdev_process_dq(dpio_dev, dq, &ev[num_pkts]))
			break;

		num_pkts++;
	} while (num_pkts < nb_events);

flush:
	/* Flush pending consumes even when the burst limit ends polling. */
	qbman_swp_dqrr_consume(swp, NULL);
	dpaa2_eventdev_port_datapath_unlock(ev_port);
	return num_pkts;
}

static int
dpaa2_eventdev_drain_check_event(const struct dpaa2_event_ctx *ctx,
	const struct qbman_result *dq)
{
	const struct rte_event *event;
	struct rte_mbuf *mbuf;

	if (!ctx)
		return 0;
	if (ctx->cb == dpaa2_eventdev_process_parallel ||
		ctx->cb == dpaa2_eventdev_process_atomic ||
		ctx->cb == dpaa2_eventdev_process_order) {
		event = (const void *)DPAA2_GET_FD_ADDR(qbman_result_DQ_fd(dq));
		mbuf = dpaa2_eventdev_mbuf(event);
		if (!mbuf || (ctx->cb != dpaa2_eventdev_process_order &&
			!(*dpaa2_seqn(mbuf) & DPAA2_ENQUEUE_FLAG_ORP)))
			return 0;
	} else if (ctx->ev.sched_type != RTE_SCHED_TYPE_ORDERED) {
		return 0;
	}
	DPAA2_EVENTDEV_ERR("Ordered/ORP payload is outside drain scope; retaining its DQRR");
	return -EOPNOTSUPP;
}

static int
dpaa2_eventdev_flush_dq(const struct rte_eventdev *dev, struct dpaa2_dpio_dev *dpio,
	const struct qbman_result *dq)
{
	const struct dpaa2_event_ctx *ctx;
	struct rte_event event = {0};
	int ret;

	if (!(qbman_result_DQ_flags(dq) & QBMAN_DQ_STAT_VALIDFRAME)) {
		qbman_swp_dqrr_consume(dpio->sw_portal, dq);
		qbman_swp_dqrr_consume(dpio->sw_portal, NULL);
		return 0;
	}
	ctx = (const void *)qbman_result_DQ_fqd_ctx(dq);
	ret = dpaa2_eventdev_drain_check_event(ctx, dq);
	if (ret)
		return ret;
	ret = dpaa2_eventdev_process_dq(dpio, dq, &event);
	if (ret)
		return ret;
	dpaa2_dq_atomic_release(dpio);
	qbman_swp_dqrr_consume(dpio->sw_portal, NULL);
	if (dev->dev_ops->dev_stop_flush)
		dev->dev_ops->dev_stop_flush(dev->data->dev_id, event,
			dev->data->dev_stop_flush_arg);
	return 1;
}

static bool
dpaa2_eventdev_drain_expired(uint64_t start, uint64_t timeout)
{
	return rte_get_timer_cycles() - start >= timeout;
}

static int
dpaa2_eventdev_check_pending(const struct dpaa2_eventdev *priv)
{
	const struct dpaa2_dpci_dev *dpci;
	uint32_t i, j;

	for (i = 0; i < RTE_DIM(priv->evq_info); i++) {
		dpci = priv->evq_info[i].dpci;
		if (!dpci)
			continue;
		for (j = 0; j < dpci->rx_queue_num; j++) {
			if (dpci->rx_queue[j].event_ctx.env_pool &&
				rte_mempool_in_use_count(dpci->rx_queue[j].event_ctx.env_pool)) {
				DPAA2_EVENTDEV_ERR("DPCI.%u Rx queue%u still has pending events",
					dpci->dpci_id, j);
				return -EBUSY;
			}
		}
	}
	return 0;
}

static int
dpaa2_eventdev_drain_grace(const struct rte_eventdev *dev)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *runtime, *drain_port = NULL;
	struct dpaa2_dpio_dev *dpio = NULL;
	struct qbman_pull_desc pull;
	const struct qbman_result *dq;
	uint64_t start = rte_get_timer_cycles();
	uint64_t timeout = rte_get_timer_hz() * DPAA2_EVENT_DRAIN_GRACE_MS / 1000ULL;
	uint32_t slot, queue;
	bool progress, complete;
	int ret = 0, flushed;

	priv->drain_pending = true;
	slot = 0;
	while ((runtime = dpaa2_eventdev_port_next(priv, &slot, true, false))) {
		if (!runtime->dpio_dev)
			continue;
		dpio = runtime->dpio_dev;
		drain_port = runtime;
		dpaa2_eventdev_runtime_push_set(runtime, false);
		dpaa2_dq_atomic_release(dpio);
		qbman_swp_dqrr_consume(dpio->sw_portal, NULL);
	}
	if (!dpio) {
		priv->drain_dpio = rte_dpaa2_alloc_dpio_device(false, 0, -1);
		dpio = priv->drain_dpio;
		if (!dpio) {
			DPAA2_EVENTDEV_ERR("No local DPIO available for event drain");
			ret = -ENODEV;
			goto out;
		}
	}
	do {
		if (dpaa2_eventdev_drain_expired(start, timeout))
			goto timed_out;
		progress = false;
		slot = 0;
		while ((runtime = dpaa2_eventdev_port_next(priv, &slot, true, false))) {
			if (!runtime->dpio_dev)
				continue;
			while (true) {
				if (dpaa2_eventdev_drain_expired(start, timeout))
					goto timed_out;
				dq = runtime->pending_dq;
				runtime->pending_dq = NULL;
				if (!dq)
					dq = qbman_swp_dqrr_next(runtime->dpio_dev->sw_portal);
				if (!dq)
					break;
				flushed = dpaa2_eventdev_flush_dq(dev, runtime->dpio_dev, dq);
				if (flushed < 0) {
					if (flushed == -EOPNOTSUPP)
						runtime->pending_dq = dq;
					ret = flushed;
					goto out;
				}
				progress |= flushed != 0;
			}
		}
		for (queue = 0; queue < priv->max_event_queues; queue++) {
			if (!priv->evq_info[queue].valid)
				continue;
			qbman_pull_desc_clear(&pull);
			qbman_pull_desc_set_channel(&pull, priv->evq_info[queue].dpcon->qbman_ch_id,
				qbman_pull_type_active);
			qbman_pull_desc_set_numframes(&pull, 1);
			do {
				if (dpaa2_eventdev_drain_expired(start, timeout))
					goto timed_out;
				ret = qbman_swp_pull(dpio->sw_portal, &pull);
				if (ret == -EBUSY)
					rte_pause();
			} while (ret == -EBUSY);
			if (ret) {
				DPAA2_EVENTDEV_ERR("Event queue%u drain pull failed: %d",
					queue, ret);
				goto out;
			}
			do {
				if (dpaa2_eventdev_drain_expired(start, timeout))
					goto timed_out;
				dq = qbman_swp_dqrr_next(dpio->sw_portal);
				if (!dq) {
					rte_pause();
					continue;
				}
				complete = qbman_result_DQ_is_pull(dq) &&
					qbman_result_DQ_is_pull_complete(dq);
				flushed = dpaa2_eventdev_flush_dq(dev, dpio, dq);
				if (flushed < 0) {
					if (flushed == -EOPNOTSUPP && drain_port)
						drain_port->pending_dq = dq;
					ret = flushed;
					goto out;
				}
				progress |= !!flushed;
				if (complete)
					break;
			} while (true);
		}
	} while (progress);
	goto out;
timed_out:
	ret = -ETIMEDOUT;
out:
	priv->needs_drain = !!ret;
	if (!ret)
		ret = dpaa2_eventdev_check_pending(priv);
	if (!ret && priv->drain_dpio) {
		ret = rte_dpaa2_free_dpio_device(priv->drain_dpio);
		if (!ret)
			priv->drain_dpio = NULL;
	}
	priv->drain_pending = !!ret;
	return ret;
}

static int
dpaa2_eventdev_stop_eth_rx_ports(const struct rte_eventdev *dev)
{
	const struct dpaa2_eventdev *priv = dev->data->dev_private;
	uint16_t port;
	int ret;

	for (port = 0; port < RTE_DIM(priv->eth_rx_bindings); port++) {
		if (!priv->eth_rx_bindings[port])
			continue;
		ret = rte_eth_dev_stop(port);
		if (ret) {
			DPAA2_EVENTDEV_ERR("Ethernet port%u stop failed before drain: %d",
				port, ret);
			return ret;
		}
	}
	return 0;
}

static int
dpaa2_eventdev_quiesce(const struct rte_eventdev *dev)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	int ret;

	if (priv->drain_pending) {
		DPAA2_EVENTDEV_ERR("Cannot retry an incomplete event drain");
		return -EBUSY;
	}
	if (priv->quiesced && !priv->needs_drain)
		return 0;
	priv->quiesced = true;
	dpaa2_eventdev_local_push_set(dev->data, false);
	if (dpaa2_eventdev_is_multiprocess(priv)) {
		priv->needs_drain = false;
		return 0;
	}
	ret = dpaa2_eventdev_stop_eth_rx_ports(dev);
	if (!ret)
		ret = dpaa2_eventdev_drain_grace(dev);
	if (ret) {
		priv->drain_pending = true;
		DPAA2_EVENTDEV_ERR("Event quiesce incomplete; retaining resources: %d", ret);
	}
	return ret;
}

static void
dpaa2_eventdev_info_get(struct rte_eventdev *dev,
	struct rte_event_dev_info *dev_info)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	enum rte_proc_type_t type = rte_eal_process_type();
	pid_t pid = type == RTE_PROC_PRIMARY ? 0 : getpid();
	uint32_t eqcr_size, dqrr_size, num, i, used = 0, owned = 0;
	struct dpaa2_event_port *ev_port;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);

	memset(dev_info, 0, sizeof(struct rte_event_dev_info));
	if (dpaa2_dpio_get_ring_sizes(NULL, &eqcr_size, &dqrr_size))
		return;

	dev_info->min_dequeue_timeout_ns = DPAA2_EVENT_MIN_DEQUEUE_TIMEOUT;
	dev_info->max_dequeue_timeout_ns = DPAA2_EVENT_MAX_DEQUEUE_TIMEOUT;
	dev_info->dequeue_timeout_ns = DPAA2_EVENT_PORT_DEQUEUE_TIMEOUT_NS;
	dev_info->max_event_queues = priv->max_event_queues;
	dev_info->max_event_queue_flows = DPAA2_EVENT_MAX_QUEUE_FLOWS;
	dev_info->max_event_queue_priority_levels = DPAA2_EVENT_MAX_QUEUE_PRIORITY_LEVELS;
	dev_info->max_event_priority_levels = DPAA2_EVENT_MAX_EVENT_PRIORITY_LEVELS;
	num = dpaa2_dpio_get_available_count();
	rte_spinlock_lock(&priv->ports_lock);
	for (i = 0; i < priv->ports_capacity; i++) {
		ev_port = priv->ev_ports[i];
		if (!ev_port)
			continue;
		used++;
		if (dpaa2_eventdev_port_owned(ev_port, type, pid)) {
			owned++;
			if (ev_port->dpio_dev)
				num++;
		}
	}
	rte_spinlock_unlock(&priv->ports_lock);
	num = RTE_MIN(num, (uint32_t)RTE_EVENT_MAX_PORTS_PER_DEV - used + owned);
	dev_info->max_event_ports = RTE_MIN(num, rte_lcore_count());
	/* A dequeue drains the portal DQRR and an enqueue fills the EQCR, so
	 * the hardware ring sizes are the real limits.
	 */
	dev_info->max_event_port_dequeue_depth = dqrr_size;
	dev_info->max_event_port_enqueue_depth = eqcr_size;
	dev_info->max_num_events = DPAA2_EVENT_MAX_NUM_EVENTS;
	dev_info->event_dev_cap = RTE_EVENT_DEV_CAP_DISTRIBUTED_SCHED |
		RTE_EVENT_DEV_CAP_ATOMIC |
		RTE_EVENT_DEV_CAP_PARALLEL |
		RTE_EVENT_DEV_CAP_BURST_MODE|
		RTE_EVENT_DEV_CAP_RUNTIME_PORT_LINK |
		RTE_EVENT_DEV_CAP_MULTIPLE_QUEUE_PORT |
		RTE_EVENT_DEV_CAP_NONSEQ_MODE |
		RTE_EVENT_DEV_CAP_QUEUE_ALL_TYPES |
		RTE_EVENT_DEV_CAP_CARRY_FLOW_ID |
		RTE_EVENT_DEV_CAP_MAINTENANCE_FREE;
	dev_info->max_profiles_per_port = 1;
}

static int
dpaa2_eventdev_check_bindings(const struct dpaa2_eventdev *priv)
{
	unsigned int i;

	for (i = 0; i < RTE_DIM(priv->evq_info); i++) {
		if (priv->evq_info[i].native_bindings) {
			DPAA2_EVENTDEV_ERR("Detach %u native bindings from event queue%u first",
				priv->evq_info[i].native_bindings, i);
			return -EBUSY;
		}
	}
	for (i = 0; i < RTE_DIM(priv->eth_rx_bindings); i++) {
		if (priv->eth_rx_bindings[i]) {
			DPAA2_EVENTDEV_ERR("Detach Rx bindings from Ethernet port%u first", i);
			return -EBUSY;
		}
	}
	return 0;
}

static int
dpaa2_eventdev_configure(const struct rte_eventdev *dev)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct rte_event_dev_config *conf = &dev->data->dev_conf;
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	if (priv->drain_pending) {
		DPAA2_EVENTDEV_ERR("Cannot reconfigure after an incomplete drain");
		return -EBUSY;
	}
	ret = dpaa2_eventdev_check_bindings(priv);
	if (ret)
		return ret;
	ret = dpaa2_eventdev_retry_cleanup(dev);
	if (ret)
		return ret;

	priv->nb_event_queues = conf->nb_event_queues;
	priv->nb_event_ports = conf->nb_event_ports;
	priv->nb_event_queue_flows = conf->nb_event_queue_flows;
	priv->nb_event_port_dequeue_depth = conf->nb_event_port_dequeue_depth;
	priv->nb_event_port_enqueue_depth = conf->nb_event_port_enqueue_depth;
	priv->event_dev_cfg = conf->event_dev_cfg;

	/* Check dequeue timeout method is per dequeue or global */
	if (priv->event_dev_cfg & RTE_EVENT_DEV_CFG_PER_DEQUEUE_TIMEOUT) {
		/*
		 * Use timeout value as given in dequeue operation.
		 * So invalidating this timeout value.
		 */
		priv->dequeue_timeout_ns = 0;

	} else if (conf->dequeue_timeout_ns == 0) {
		priv->dequeue_timeout_ns = DPAA2_EVENT_PORT_DEQUEUE_TIMEOUT_NS;
	} else {
		priv->dequeue_timeout_ns = conf->dequeue_timeout_ns;
	}

	DPAA2_EVENTDEV_DEBUG("Configured eventdev devid=%d", dev->data->dev_id);
	return 0;
}

static int
dpaa2_eventdev_start(struct rte_eventdev *dev)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *ev_port;
	uint32_t i;
	int ret;

	if (priv->drain_pending) {
		DPAA2_EVENTDEV_ERR("Cannot restart after an incomplete drain");
		return -EBUSY;
	}
	ret = dpaa2_eventdev_retry_cleanup(dev);
	if (ret)
		return ret;
	for (i = 0; i < dev->data->nb_ports; i++) {
		ev_port = dev->data->ports[i];
		if (!ev_port || !ev_port->is_config || ev_port->priv != priv ||
			ev_port->port_id != i || ev_port->cleanup_pending) {
			DPAA2_EVENTDEV_ERR("Event port%u must be set up before start", i);
			return -ESTALE;
		}
	}
	if (!dev->data->nb_ports) {
		DPAA2_EVENTDEV_ERR("No event ports configured");
		return -ESTALE;
	}
	dpaa2_eventdev_local_push_set(dev->data, false);
	priv->quiesced = false;
	priv->needs_drain = true;
	return 0;
}

static void
dpaa2_eventdev_stop(struct rte_eventdev *dev)
{
	dpaa2_eventdev_quiesce(dev);
}

static int
dpaa2_eventdev_release_resources(struct dpaa2_eventdev *priv)
{
	struct dpaa2_eventq *evq;
	int ret;
	uint16_t i, j;
	uint8_t port_id;

	ret = dpaa2_eventdev_check_pending(priv);
	if (ret)
		return ret;

	if (priv->drain_pending || priv->drain_dpio) {
		DPAA2_EVENTDEV_ERR("Retaining event resources after an incomplete drain");
		return -EBUSY;
	}
	ret = dpaa2_eventdev_check_bindings(priv);
	if (ret)
		return ret;
	rte_spinlock_lock(&priv->ports_lock);
	for (i = 0; i < priv->ports_capacity; i++) {
		if (priv->ev_ports[i]) {
			port_id = priv->ev_ports[i]->port_id;
			rte_spinlock_unlock(&priv->ports_lock);
			DPAA2_EVENTDEV_ERR("Event port%u is still registered", port_id);
			return -EBUSY;
		}
	}
	rte_free(priv->ev_ports);
	priv->ev_ports = NULL;
	priv->ports_capacity = 0;
	rte_spinlock_unlock(&priv->ports_lock);

	/* Keep all destinations owned until every DPCI has been detached. */
	for (i = 0; i < DPAA2_EVENT_MAX_QUEUES; i++) {
		evq = &priv->evq_info[i];
		if (!evq->dpci)
			continue;
		ret = rte_dpaa2_dpci_link_detach(evq->dpci);
		if (ret)
			return ret;
	}

	for (i = 0; i < DPAA2_EVENT_MAX_QUEUES; i++) {
		evq = &priv->evq_info[i];
		if (evq->dpci) {
			for (j = 0; j < evq->dpci->rx_queue_num; j++) {
				rte_mempool_free(evq->dpci->rx_queue[j].event_ctx.env_pool);
				evq->dpci->rx_queue[j].event_ctx.env_pool = NULL;
			}
			rte_dpaa2_free_dpci_dev(evq->dpci);
		}
		if (evq->dpcon)
			rte_dpaa2_free_dpcon_dev(evq->dpcon);
		memset(evq, 0, sizeof(*evq));
	}
	priv->max_event_queues = 0;
	return 0;
}

static int
dpaa2_eventdev_close(struct rte_eventdev *dev)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *port;
	uint32_t slot = 0;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return dpaa2_eventdev_process_cleanup(dev->data, -1);
	if (priv->drain_pending || !priv->quiesced) {
		DPAA2_EVENTDEV_ERR("Complete event quiesce before closing it");
		return -EBUSY;
	}
	if (priv->needs_drain) {
		ret = dpaa2_eventdev_quiesce(dev);
		if (ret)
			return ret;
	}
	ret = dpaa2_eventdev_remove_eth_bindings(dev);
	if (ret)
		return ret;
	ret = dpaa2_eventdev_check_bindings(priv);
	if (ret)
		return ret;
	while ((port = dpaa2_eventdev_port_next(priv, &slot, false, true))) {
		ret = dpaa2_eventdev_port_cleanup(port);
		if (ret)
			return ret;
	}
	return dpaa2_eventdev_release_resources(dev->data->dev_private);
}

static void
dpaa2_eventdev_queue_def_conf(struct rte_eventdev *dev, uint8_t queue_id,
			      struct rte_event_queue_conf *queue_conf)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(queue_id);

	queue_conf->nb_atomic_flows = DPAA2_EVENT_QUEUE_ATOMIC_FLOWS;
	queue_conf->nb_atomic_order_sequences =
				DPAA2_EVENT_QUEUE_ORDER_SEQUENCES;
	queue_conf->schedule_type = RTE_SCHED_TYPE_PARALLEL;
	queue_conf->priority = RTE_EVENT_DEV_PRIORITY_NORMAL;
}

static uint16_t
dpaa2_eventdev_queue_link_count(struct dpaa2_eventdev *priv, uint8_t queue)
{
	const struct dpaa2_event_port *ev_port;
	uint16_t slot, count = 0;

	rte_spinlock_lock(&priv->ports_lock);
	for (slot = 0; slot < priv->ports_capacity; slot++) {
		ev_port = priv->ev_ports[slot];
		if (!ev_port || !ev_port->is_config || !ev_port->evq_info[queue])
			continue;
		count++;
	}
	rte_spinlock_unlock(&priv->ports_lock);
	return count;
}

static int
dpaa2_eventdev_queue_setup(struct rte_eventdev *dev, uint8_t queue_id,
			   const struct rte_event_queue_conf *queue_conf)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_eventq *evq_info = &priv->evq_info[queue_id];

	EVENTDEV_INIT_FUNC_TRACE();

	if (priv->drain_pending || evq_info->native_bindings) {
		DPAA2_EVENTDEV_ERR("Detach native bindings before reconfiguring event queue%u",
			queue_id);
		return -EBUSY;
	}
	switch (queue_conf->schedule_type) {
	case RTE_SCHED_TYPE_PARALLEL:
	case RTE_SCHED_TYPE_ATOMIC:
	case RTE_SCHED_TYPE_ORDERED:
		break;
	default:
		DPAA2_EVENTDEV_ERR("Schedule type is not supported.");
		return -1;
	}
	if ((queue_conf->event_queue_cfg & RTE_EVENT_QUEUE_CFG_SINGLE_LINK) &&
		dpaa2_eventdev_queue_link_count(priv, queue_id) > 1) {
		DPAA2_EVENTDEV_ERR("Queue%u was multi-linked", queue_id);
		return -EBUSY;
	}
	evq_info->event_queue_cfg = queue_conf->event_queue_cfg;
	evq_info->event_queue_id = queue_id;

	return 0;
}

static void
dpaa2_eventdev_queue_release(struct rte_eventdev *dev, uint8_t queue_id)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;

	EVENTDEV_INIT_FUNC_TRACE();

	if (priv->drain_pending) {
		DPAA2_EVENTDEV_ERR("Retaining event queue%u after an incomplete drain", queue_id);
		return;
	}
	if (priv->evq_info[queue_id].native_bindings)
		DPAA2_EVENTDEV_ERR("Detach native bindings before releasing event queue%u",
			queue_id);
}

static void
dpaa2_eventdev_port_def_conf(struct rte_eventdev *dev, uint8_t port_id,
			     struct rte_event_port_conf *port_conf)
{
	uint32_t eqcr_size, dqrr_size;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(port_id);

	port_conf->new_event_threshold = DPAA2_EVENT_MAX_NUM_EVENTS;
	port_conf->dequeue_depth = 0;
	port_conf->enqueue_depth = 0;
	port_conf->event_port_cfg = 0;
	if (dpaa2_dpio_get_ring_sizes(NULL, &eqcr_size, &dqrr_size))
		return;

	port_conf->dequeue_depth = dqrr_size;
	port_conf->enqueue_depth = eqcr_size;
}

static int
dpaa2_eventdev_port_setup(struct rte_eventdev *dev, uint8_t port_id,
	const struct rte_event_port_conf *port_conf)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *ev_port;
	bool allocated = false;
	int ret, cleanup_ret;

	if (priv->drain_pending) {
		DPAA2_EVENTDEV_ERR("Cannot set up a port after an incomplete drain");
		return -EBUSY;
	}
	rte_spinlock_lock(&priv->ports_lock);
	ev_port = dpaa2_eventdev_config_locked(priv, port_id);
	rte_spinlock_unlock(&priv->ports_lock);
	if (ev_port) {
		ret = dpaa2_eventdev_port_cleanup(ev_port);
		if (ret)
			return ret;
	}
	rte_spinlock_lock(&priv->ports_lock);
	ev_port = dpaa2_eventdev_config_locked(priv, port_id);
	if (!ev_port) {
		ev_port = dpaa2_eventdev_port_alloc(dev->data, port_id, true, false);
		allocated = ev_port != NULL;
	}
	rte_spinlock_unlock(&priv->ports_lock);
	if (!ev_port)
		return -rte_errno;
	if (rte_eal_process_type() == RTE_PROC_PRIMARY &&
		!dpaa2_eventdev_port_runtime(ev_port, true)) {
		ret = -rte_errno;
		if (allocated) {
			cleanup_ret = dpaa2_eventdev_port_drop(ev_port);
			if (cleanup_ret)
				return cleanup_ret;
		}
		return ret;
	}
	ev_port->cleanup_pending = false;
	ev_port->port_atomic = port_conf->event_port_cfg & RTE_DPAA2_EVENT_PORT_CFG_ATOMIC;
	ev_port->priv = priv;
	ev_port->data = dev->data;
	ev_port->port_id = port_id;
	dev->data->ports[port_id] = ev_port;
	return 0;
}

static void
dpaa2_eventdev_port_release(void *port)
{
	int ret;

	if (!port)
		return;
	ret = dpaa2_eventdev_port_cleanup(port);
	if (ret)
		DPAA2_EVENTDEV_ERR("Failed(%d) release event port", ret);
}

static int
dpaa2_eventdev_port_link(struct rte_eventdev *dev, void *port,
	const uint8_t queues[], const uint8_t priorities[],
	uint16_t nb_links)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *ev_port = port, *runtime;
	struct dpaa2_eventq *evq_info;
	uint16_t i;
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(priorities);

	if (priv->drain_pending || ev_port->cleanup_pending) {
		DPAA2_EVENTDEV_ERR("Cannot link a port with pending drain or cleanup");
		rte_errno = EBUSY;
		return 0;
	}
	rte_spinlock_lock(&ev_port->port_lock);
	runtime = dpaa2_eventdev_port_runtime(ev_port, false);
	for (i = 0; i < nb_links; i++) {
		if (queues[i] >= priv->nb_event_queues ||
			queues[i] >= DPAA2_EVENT_MAX_QUEUES ||
			!priv->evq_info[queues[i]].valid) {
			DPAA2_EVENTDEV_ERR("Invalid event queue %u", queues[i]);
			rte_errno = EINVAL;
			break;
		}
		if (ev_port->evq_info[queues[i]])
			continue;
		evq_info = &priv->evq_info[queues[i]];
		if ((evq_info->event_queue_cfg & RTE_EVENT_QUEUE_CFG_SINGLE_LINK) &&
			dpaa2_eventdev_queue_link_count(priv, queues[i])) {
			DPAA2_EVENTDEV_ERR("Single-link queue%u was linked", queues[i]);
			rte_errno = EDQUOT;
			break;
		}
		if (runtime) {
			ret = dpaa2_eventdev_runtime_link(runtime, queues[i]);
			if (ret)
				break;
		}
		ev_port->evq_info[queues[i]] = evq_info;
		ev_port->num_linked_evq++;
		ev_port->linked_queues |= RTE_BIT32(queues[i]);
	}
	rte_spinlock_unlock(&ev_port->port_lock);

	return i;
}


static int
dpaa2_eventdev_timeout_ticks(struct rte_eventdev *dev, uint64_t ns,
	uint64_t *timeout_ms)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	*timeout_ms = dpaa2_eventdev_timeout_ns_to_ms(ns);

	return 0;
}

static void
dpaa2_eventdev_dump(struct rte_eventdev *dev, FILE *f)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(f);
}

static int
dpaa2_eventdev_eth_caps_get(const struct rte_eventdev *dev,
	const struct rte_eth_dev *eth_dev, uint32_t *caps)
{
	const char *ethdev_driver = eth_dev->device->driver->name;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);

	if (!strcmp(ethdev_driver, "net_dpaa2"))
		*caps = RTE_EVENT_ETH_RX_ADAPTER_DPAA2_CAP;
	else
		*caps = RTE_EVENT_ETH_RX_ADAPTER_SW_CAP;

	return 0;
}

static int
dpaa2_eventdev_binding_queue(const struct rte_eventdev *dev,
	const struct rte_event *event, struct dpaa2_eventq **evq)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	uint8_t queue;

	if (priv->drain_pending || (priv->quiesced && dev->data->dev_started)) {
		DPAA2_EVENTDEV_ERR("Complete the public stop before adding native bindings");
		return -EBUSY;
	}
	if (!event) {
		DPAA2_EVENTDEV_ERR("Native binding has no event template");
		return -EINVAL;
	}
	queue = event->queue_id;
	if (queue >= priv->nb_event_queues || queue >= DPAA2_EVENT_MAX_QUEUES ||
		!priv->evq_info[queue].valid || !priv->evq_info[queue].dpcon) {
		DPAA2_EVENTDEV_ERR("Invalid native event queue %u", queue);
		return -EINVAL;
	}
	*evq = &priv->evq_info[queue];
	return 0;
}

static int
dpaa2_eventdev_binding_del_allowed(const struct rte_eventdev *dev, bool prepared)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;

	if (priv->drain_pending || !priv->quiesced ||
		(!prepared && dev->data->dev_started)) {
		DPAA2_EVENTDEV_ERR("Complete event stop before deleting bindings");
		return -EBUSY;
	}
	return 0;
}

static int
dpaa2_eventdev_binding_removed(struct dpaa2_eventdev *priv,
	const struct dpaa2_event_ctx *ctx)
{
	uint8_t queue;

	if (!ctx)
		return 0;
	queue = ctx->ev.queue_id;
	if (queue >= DPAA2_EVENT_MAX_QUEUES || !priv->evq_info[queue].native_bindings) {
		DPAA2_EVENTDEV_ERR("Detached native binding has stale event queue accounting");
		return -ESTALE;
	}
	priv->evq_info[queue].native_bindings--;
	if (priv->quiesced && !priv->drain_pending) {
		for (queue = 0; queue < RTE_DIM(priv->evq_info); queue++)
			if (priv->evq_info[queue].native_bindings)
				return 0;
		priv->needs_drain = false;
	}
	return 0;
}

static void
dpaa2_eventdev_binding_added(const struct rte_eventdev *dev, struct dpaa2_eventq *evq)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;

	evq->native_bindings++;
	priv->needs_drain = true;
}

static int
dpaa2_eventdev_eth_queue_add(const struct rte_eventdev *dev,
	const struct rte_eth_dev *eth_dev, int32_t rx_queue_id,
	const struct rte_event_eth_rx_adapter_queue_conf *queue_conf)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_eventq *evq;
	int32_t first, last, i;
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	if (!queue_conf || !eth_dev || !eth_dev->data ||
		eth_dev->data->port_id >= RTE_DIM(priv->eth_rx_bindings) || rx_queue_id < -1 ||
		rx_queue_id >= eth_dev->data->nb_rx_queues) {
		DPAA2_EVENTDEV_ERR("Invalid native Rx binding request %d", rx_queue_id);
		return -EINVAL;
	}
	ret = dpaa2_eventdev_binding_queue(dev, &queue_conf->ev, &evq);
	if (ret)
		return ret;
	first = rx_queue_id < 0 ? 0 : rx_queue_id;
	last = rx_queue_id < 0 ? eth_dev->data->nb_rx_queues : rx_queue_id + 1;
	if (last && !eth_dev->data->dev_private) {
		DPAA2_EVENTDEV_ERR("Ethernet device has no native queue state");
		return -ESTALE;
	}
	for (i = first; i < last; i++) {
		ret = dpaa2_eth_eventq_attach(eth_dev, i, evq->dpcon, queue_conf, dev->data);
		if (ret) {
			DPAA2_EVENTDEV_ERR("Failed(%d) to attach Rx queue %d", ret, i);
			return ret;
		}
		dpaa2_eventdev_binding_added(dev, evq);
		priv->eth_rx_bindings[eth_dev->data->port_id]++;
	}
	return 0;
}

static int
dpaa2_eventdev_eth_queue_del_internal(const struct rte_eventdev *dev,
	const struct rte_eth_dev *eth_dev, int32_t rx_queue_id, bool prepared)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_ctx *ctx;
	int32_t first, last, i;
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	ret = dpaa2_eventdev_binding_del_allowed(dev, prepared);
	if (ret)
		return ret;
	if (!eth_dev || !eth_dev->data ||
		eth_dev->data->port_id >= RTE_DIM(priv->eth_rx_bindings) || rx_queue_id < -1 ||
		rx_queue_id >= eth_dev->data->nb_rx_queues) {
		DPAA2_EVENTDEV_ERR("Invalid native Rx deletion request %d", rx_queue_id);
		return -EINVAL;
	}
	first = rx_queue_id < 0 ? 0 : rx_queue_id;
	last = rx_queue_id < 0 ? eth_dev->data->nb_rx_queues : rx_queue_id + 1;
	if (last && !eth_dev->data->dev_private) {
		DPAA2_EVENTDEV_ERR("Ethernet device has no native queue state");
		return -ESTALE;
	}
	for (i = first; i < last; i++) {
		ret = dpaa2_eth_eventq_detach(eth_dev, i, dev->data, &ctx);
		if (ret) {
			DPAA2_EVENTDEV_ERR("Rx queue %d detach failed: %d", i, ret);
			return ret;
		}
		if (ctx && !priv->eth_rx_bindings[eth_dev->data->port_id]) {
			DPAA2_EVENTDEV_ERR("Detached Rx binding has stale Ethernet port accounting");
			return -ESTALE;
		}
		ret = dpaa2_eventdev_binding_removed(priv, ctx);
		if (ret)
			return ret;
		if (ctx)
			priv->eth_rx_bindings[eth_dev->data->port_id]--;
	}
	if (rx_queue_id < 0 && priv->eth_rx_bindings[eth_dev->data->port_id]) {
		DPAA2_EVENTDEV_ERR("Ethernet port%u has stale Rx binding accounting after bulk detach",
			eth_dev->data->port_id);
		return -ESTALE;
	}
	return 0;
}

static int
dpaa2_eventdev_eth_queue_del(const struct rte_eventdev *dev,
	const struct rte_eth_dev *eth_dev, int32_t rx_queue_id)
{
	return dpaa2_eventdev_eth_queue_del_internal(dev, eth_dev, rx_queue_id, false);
}

static int
dpaa2_eventdev_remove_eth_bindings(const struct rte_eventdev *dev)
{
	const struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_dev_priv *eth_priv;
	struct rte_eth_dev *eth_dev;
	char name[RTE_ETH_NAME_MAX_LEN];
	uint16_t port;
	int ret;

	for (port = 0; port < RTE_DIM(priv->eth_rx_bindings); port++) {
		if (!priv->eth_rx_bindings[port])
			continue;
		ret = rte_eth_dev_get_name_by_port(port, name, sizeof(name));
		if (ret) {
			DPAA2_EVENTDEV_ERR("Ethernet port%u lookup failed before Rx detach: %d",
				port, ret);
			return ret;
		}
		eth_dev = rte_eth_dev_allocated(name);
		if (!eth_dev || !eth_dev->data || eth_dev->data->port_id != port) {
			DPAA2_EVENTDEV_ERR("Ethernet port%u has no matching local device",
				port);
			return -ESTALE;
		}
		eth_priv = eth_dev->data->dev_private;
		if (!eth_priv || eth_priv->nb_rx_queues > MAX_RX_QUEUES) {
			DPAA2_EVENTDEV_ERR("Ethernet port%u has stale binding state", port);
			return -ESTALE;
		}
		ret = dpaa2_eventdev_eth_queue_del_internal(dev, eth_dev, -1, false);
		if (ret)
			return ret;
	}
	return 0;
}

static int
dpaa2_eventdev_prepare_owner_eth_close(const void *owner,
	struct rte_eth_dev *eth_dev)
{
	const struct rte_eventdev_data *data = owner;
	struct rte_eventdev *dev;
	struct dpaa2_eventdev *priv;
	int ret;

	if (!data) {
		DPAA2_EVENTDEV_ERR("Ethernet binding has no event owner");
		return -ESTALE;
	}
	dev = rte_event_pmd_get_named_dev(data->name);
	if (!dev || dev->data != data || !dev->data->dev_private) {
		DPAA2_EVENTDEV_ERR("No local event device for Ethernet binding owner");
		return -ESTALE;
	}
	priv = dev->data->dev_private;
	if (dpaa2_eventdev_is_multiprocess(priv) && dev->data->dev_started) {
		DPAA2_EVENTDEV_ERR("Stop the multiprocess owner before Ethernet close");
		ret = -EBUSY;
		goto retain;
	}
	ret = dpaa2_eventdev_quiesce(dev);
	if (ret)
		goto retain;
	ret = dpaa2_eventdev_eth_queue_del_internal(dev, eth_dev, -1, true);
	if (!ret)
		return 0;
retain:
	priv->quiesced = true;
	priv->drain_pending = true;
	dpaa2_eventdev_local_push_set(dev->data, false);
	DPAA2_EVENTDEV_ERR("Ethernet port%u owner cleanup failed: %d; retaining resources",
		eth_dev->data->port_id, ret);
	return ret;
}

static int
dpaa2_eventdev_prepare_eth_close(struct rte_eth_dev *eth_dev)
{
	struct dpaa2_dev_priv *eth_priv;
	const struct dpaa2_queue *rxq;
	const void *owners[MAX_RX_QUEUES], *owner;
	uint16_t i, j, count = 0;
	int ret, first_error = 0;

	if (!eth_dev || !eth_dev->data || !eth_dev->data->dev_private) {
		DPAA2_EVENTDEV_ERR("Ethernet close has no native queue state");
		return -EINVAL;
	}
	eth_priv = eth_dev->data->dev_private;
	if (eth_priv->nb_rx_queues > MAX_RX_QUEUES) {
		DPAA2_EVENTDEV_ERR("Ethernet close has invalid native queue count");
		return -EINVAL;
	}
	for (i = 0; i < eth_priv->nb_rx_queues; i++) {
		rxq = eth_priv->rx_vq[i];
		if (!rxq || !rxq->event_ctx.attached || !rxq->event_ctx.event_owner)
			continue;
		owner = rxq->event_ctx.event_owner;
		for (j = 0; j < count; j++)
			if (owners[j] == owner)
				break;
		if (j != count)
			continue;
		owners[count++] = owner;
		ret = dpaa2_eventdev_prepare_owner_eth_close(owner, eth_dev);
		if (ret && !first_error)
			first_error = ret;
	}
	return first_error;
}

static int
dpaa2_eventdev_eth_start(const struct rte_eventdev *dev,
	const struct rte_eth_dev *eth_dev)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(eth_dev);

	return 0;
}

static int
dpaa2_eventdev_eth_stop(const struct rte_eventdev *dev,
	const struct rte_eth_dev *eth_dev)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(eth_dev);

	return 0;
}

static int
dpaa2_eventdev_crypto_caps_get(const struct rte_eventdev *dev,
	const struct rte_cryptodev *cdev, uint32_t *caps)
{
	const char *name = cdev->data->name;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);

	if (!strncmp(name, "dpsec-", 6))
		*caps = RTE_EVENT_CRYPTO_ADAPTER_DPAA2_CAP;
	else
		return -1;

	return 0;
}

static int
dpaa2_eventdev_crypto_queue_add(const struct rte_eventdev *dev,
	const struct rte_cryptodev *cryptodev, int32_t rx_queue_id,
	const struct rte_event_crypto_adapter_queue_conf *conf)
{
	struct dpaa2_eventq *evq;
	int32_t first, last, i;
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	if (!conf || !cryptodev || !cryptodev->data || rx_queue_id < -1 ||
		rx_queue_id >= cryptodev->data->nb_queue_pairs) {
		DPAA2_EVENTDEV_ERR("Invalid native crypto binding request %d", rx_queue_id);
		return -EINVAL;
	}
	ret = dpaa2_eventdev_binding_queue(dev, &conf->ev, &evq);
	if (ret)
		return ret;
	first = rx_queue_id < 0 ? 0 : rx_queue_id;
	last = rx_queue_id < 0 ? cryptodev->data->nb_queue_pairs : rx_queue_id + 1;
	if (last && !cryptodev->data->queue_pairs) {
		DPAA2_EVENTDEV_ERR("Crypto device has no queue-pair table");
		return -EINVAL;
	}
	for (i = first; i < last; i++) {
		ret = dpaa2_sec_eventq_attach(cryptodev, i, evq->dpcon, &conf->ev, dev->data);
		if (ret) {
			DPAA2_EVENTDEV_ERR("Failed(%d) to attach QP.%d", ret, i);
			return ret;
		}
		dpaa2_eventdev_binding_added(dev, evq);
	}
	return 0;
}

static int
dpaa2_eventdev_crypto_queue_del(const struct rte_eventdev *dev,
	const struct rte_cryptodev *cryptodev, int32_t rx_queue_id)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_ctx *ctx;
	int32_t first, last, i;
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	ret = dpaa2_eventdev_binding_del_allowed(dev, false);
	if (ret)
		return ret;
	if (!cryptodev || !cryptodev->data || rx_queue_id < -1 ||
		rx_queue_id >= cryptodev->data->nb_queue_pairs) {
		DPAA2_EVENTDEV_ERR("Invalid native crypto deletion request %d", rx_queue_id);
		return -EINVAL;
	}
	first = rx_queue_id < 0 ? 0 : rx_queue_id;
	last = rx_queue_id < 0 ? cryptodev->data->nb_queue_pairs : rx_queue_id + 1;
	if (last && !cryptodev->data->queue_pairs) {
		DPAA2_EVENTDEV_ERR("Crypto device has no queue-pair table");
		return -EINVAL;
	}
	for (i = first; i < last; i++) {
		ret = dpaa2_sec_eventq_detach(cryptodev, i, dev->data, &ctx);
		if (ret) {
			DPAA2_EVENTDEV_ERR("Queue pair %d detach failed: %d", i, ret);
			return ret;
		}
		ret = dpaa2_eventdev_binding_removed(priv, ctx);
		if (ret)
			return ret;
	}
	return 0;
}

static int
dpaa2_eventdev_crypto_start(const struct rte_eventdev *dev,
	const struct rte_cryptodev *cryptodev)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(cryptodev);

	return 0;
}

static int
dpaa2_eventdev_crypto_stop(const struct rte_eventdev *dev,
	const struct rte_cryptodev *cryptodev)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(cryptodev);

	return 0;
}

static int
dpaa2_eventdev_tx_adapter_create(uint8_t id,
	const struct rte_eventdev *dev)
{
	RTE_SET_USED(id);
	RTE_SET_USED(dev);

	/* Nothing to do. Simply return. */
	return 0;
}

static int
dpaa2_eventdev_tx_adapter_caps(const struct rte_eventdev *dev,
	const struct rte_eth_dev *eth_dev, uint32_t *caps)
{
	RTE_SET_USED(dev);
	RTE_SET_USED(eth_dev);

	*caps = RTE_EVENT_ETH_TX_ADAPTER_CAP_INTERNAL_PORT;
	return 0;
}

static uint16_t
dpaa2_eventdev_txa_enqueue_common(void *port,
	struct rte_event ev[], uint16_t nb_events, bool same_dest)
{
	struct dpaa2_event_port *ev_port = port;
	struct dpaa2_dpio_dev *dpio;
	void *txq[MAX_TX_RING_SLOTS];
	struct rte_mbuf *m[MAX_TX_RING_SLOTS];
	uint8_t held_index[MAX_TX_RING_SLOTS];
	struct rte_eth_fp_ops *fp_ops;
	uint16_t sent = 0, burst, i, done;
	uint8_t qid;
	bool same_queue;

	if (unlikely(ev_port->priv->quiesced)) {
		rte_errno = EBUSY;
		return 0;
	}
	dpaa2_eventdev_port_datapath_lock(ev_port);
	dpio = dpaa2_eventdev_port_dpio(ev_port);
	if (!dpio) {
		dpaa2_eventdev_port_datapath_unlock(ev_port);
		return 0;
	}
	while (sent < nb_events) {
		burst = RTE_MIN(nb_events - sent, (uint16_t)RTE_DIM(m));
		same_queue = true;
		for (i = 0; i < burst; i++) {
			m[i] = ev[sent + i].mbuf;
			if (!same_dest) {
				qid = rte_event_eth_tx_adapter_txq_get(m[i]);
				txq[i] = rte_eth_devices[m[i]->port].data->tx_queues[qid];
				if (txq[i] != txq[0])
					same_queue = false;
			}
			held_index[i] = dpaa2_eventdev_held_index(dpio, &ev[sent + i]);
		}
		if (same_dest || same_queue) {
			qid = rte_event_eth_tx_adapter_txq_get(m[0]);
			if (same_dest) {
				done = rte_eth_tx_burst(m[0]->port, qid, m, burst);
			} else {
				fp_ops = &rte_eth_fp_ops[m[0]->port];
				/* Tx callbacks may reorder mbufs without updating their events. */
				done = fp_ops->tx_pkt_burst(fp_ops->txq.data[qid], m, burst);
			}
		} else {
			done = dpaa2_dev_tx_multi_txq_ordered(txq, m, burst, false);
		}
		for (i = 0; i < done; i++)
			dpaa2_eventdev_release_context(dpio, held_index[i]);
		sent += done;
		if (done < burst)
			break;
	}
	qbman_swp_dqrr_consume(dpio->sw_portal, NULL);
	dpaa2_eventdev_port_datapath_unlock(ev_port);
	return sent;
}

static uint16_t
dpaa2_eventdev_txa_enqueue_same_dest(void *port, struct rte_event ev[], uint16_t nb_events)
{
	return dpaa2_eventdev_txa_enqueue_common(port, ev, nb_events, true);
}

static uint16_t
dpaa2_eventdev_txa_enqueue(void *port, struct rte_event ev[], uint16_t nb_events)
{
	return dpaa2_eventdev_txa_enqueue_common(port, ev, nb_events, false);
}

static struct eventdev_ops dpaa2_eventdev_ops = {
	.dev_infos_get    = dpaa2_eventdev_info_get,
	.dev_configure    = dpaa2_eventdev_configure,
	.dev_start        = dpaa2_eventdev_start,
	.dev_stop         = dpaa2_eventdev_stop,
	.dev_close        = dpaa2_eventdev_close,
	.queue_def_conf   = dpaa2_eventdev_queue_def_conf,
	.queue_setup      = dpaa2_eventdev_queue_setup,
	.queue_release    = dpaa2_eventdev_queue_release,
	.port_def_conf    = dpaa2_eventdev_port_def_conf,
	.port_setup       = dpaa2_eventdev_port_setup,
	.port_release     = dpaa2_eventdev_port_release,
	.port_link        = dpaa2_eventdev_port_link,
	.port_unlink      = dpaa2_eventdev_port_unlink,
	.timeout_ticks    = dpaa2_eventdev_timeout_ticks,
	.dump             = dpaa2_eventdev_dump,
	.dev_selftest     = test_eventdev_dpaa2,
	.eth_rx_adapter_caps_get	= dpaa2_eventdev_eth_caps_get,
	.eth_rx_adapter_queue_add	= dpaa2_eventdev_eth_queue_add,
	.eth_rx_adapter_queue_del	= dpaa2_eventdev_eth_queue_del,
	.eth_rx_adapter_start		= dpaa2_eventdev_eth_start,
	.eth_rx_adapter_stop		= dpaa2_eventdev_eth_stop,
	.eth_tx_adapter_caps_get	= dpaa2_eventdev_tx_adapter_caps,
	.eth_tx_adapter_create		= dpaa2_eventdev_tx_adapter_create,
	.crypto_adapter_caps_get	= dpaa2_eventdev_crypto_caps_get,
	.crypto_adapter_queue_pair_add	= dpaa2_eventdev_crypto_queue_add,
	.crypto_adapter_queue_pair_del	= dpaa2_eventdev_crypto_queue_del,
	.crypto_adapter_start		= dpaa2_eventdev_crypto_start,
	.crypto_adapter_stop		= dpaa2_eventdev_crypto_stop,
};

static const struct dpaa2_eventdev_dpci_qdesc s_dpaa2_eventdev_dpci_qdesc[] = {
	{ RTE_SCHED_TYPE_PARALLEL, DPAA2_QUEUE_NONE_ORDER, dpaa2_eventdev_process_parallel },
	{ RTE_SCHED_TYPE_ATOMIC, DPAA2_QUEUE_HOLD_ACTIVE_ORDER, dpaa2_eventdev_process_atomic },
	{ RTE_SCHED_TYPE_ORDERED, DPAA2_QUEUE_LOOSE_ORP_ORDER, dpaa2_eventdev_process_order },
};

static int
dpaa2_eventdev_create(const char *name, struct rte_vdev_device *vdev)
{
	struct rte_eventdev *eventdev;
	struct dpaa2_eventdev *priv;
	struct dpaa2_dpcon_dev *dpcon_dev = NULL;
	struct dpaa2_dpci_dev *dpci_dev = NULL;
	struct dpaa2_eventq *evq_info;
	struct dpaa2_event_port *ev_port;
	struct dpaa2_queue *rxq;
	char pool_name[RTE_MEMPOOL_NAMESIZE];
	uint32_t slot, i;
	uint16_t max_dpci_queues;
	int ret, cleanup_ret;
	const struct dpaa2_eventdev_dpci_qdesc *dpci_qdesc;

	if (rte_eal_process_type() == RTE_PROC_PRIMARY && dpaa2_pending_cleanup) {
		ret = dpaa2_eventdev_release_resources(dpaa2_pending_cleanup);
		if (ret) {
			DPAA2_EVENTDEV_ERR("Pending DPCI/DPCON cleanup failed: %d", ret);
			return ret;
		}
		rte_free(dpaa2_pending_cleanup);
		dpaa2_pending_cleanup = NULL;
	}

	eventdev = rte_event_pmd_vdev_init(name,
		sizeof(struct dpaa2_eventdev), rte_socket_id(), vdev);
	if (!eventdev) {
		DPAA2_EVENTDEV_ERR("Failed to create Event device %s", name);
		goto fail;
	}

	priv = eventdev->data->dev_private;
	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		memset(priv, 0, sizeof(*priv));
		rte_spinlock_init(&priv->ports_lock);
		priv->quiesced = true;
		rte_atomic_store_explicit(&priv->multiprocess, false, rte_memory_order_relaxed);
	} else {
		slot = 0;
		while ((ev_port = dpaa2_eventdev_port_next(priv, &slot, true, false))) {
			if (!ev_port->dpio_dev)
				continue;
			DPAA2_EVENTDEV_ERR("Event port%u has leftover runtime for this PID",
				ev_port->port_id);
			ret = -ESTALE;
			goto release;
		}
	}
	dpaa2_eth_eventq_cleanup_register(dpaa2_eventdev_prepare_eth_close);
	eventdev->dev_ops       = &dpaa2_eventdev_ops;
	eventdev->enqueue_burst = dpaa2_eventdev_enqueue_burst;
	eventdev->enqueue_new_burst = dpaa2_eventdev_enqueue_burst;
	eventdev->enqueue_forward_burst = dpaa2_eventdev_enqueue_burst;
	eventdev->dequeue_burst = dpaa2_eventdev_dequeue_burst;
	eventdev->txa_enqueue	= dpaa2_eventdev_txa_enqueue;
	eventdev->txa_enqueue_same_dest	= dpaa2_eventdev_txa_enqueue_same_dest;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		rte_atomic_store_explicit(&priv->multiprocess, true, rte_memory_order_release);
		goto done;
	}

	do {
		evq_info = &priv->evq_info[priv->max_event_queues];
		dpcon_dev = rte_dpaa2_alloc_dpcon_dev();
		if (!dpcon_dev)
			break;
		evq_info->dpcon = dpcon_dev;

		dpci_dev = rte_dpaa2_alloc_dpci_dev();
		if (!dpci_dev) {
			DPAA2_EVENTDEV_WARN("No DPCI available for event queue %u; native adapters only",
				priv->max_event_queues);
			goto queue_ready;
		}
		evq_info->dpci = dpci_dev;

		max_dpci_queues = RTE_MIN(dpci_dev->rx_queue_num, DPAA2_EVENT_DPCI_MAX_QUEUES);
		if (max_dpci_queues < DPAA2_EVENT_DPCI_MAX_QUEUES) {
			DPAA2_EVENTDEV_WARN("DPCI.%u supports %u software scheduling types",
				dpci_dev->dpci_id, max_dpci_queues);
		}
		for (i = 0; i < max_dpci_queues; i++) {
			rxq = &dpci_dev->rx_queue[i];
			snprintf(pool_name, sizeof(pool_name), "dpci%u_qid%u_env",
				dpci_dev->dpci_id, i);
			rxq->event_ctx.env_pool = rte_mempool_create(pool_name,
				DPAA2_DPCI_EVENT_POOL_SIZE,
				RTE_ALIGN(sizeof(struct rte_event), RTE_CACHE_LINE_SIZE),
				0, 0, NULL, NULL, NULL, NULL, SOCKET_ID_ANY, 0);
			if (!rxq->event_ctx.env_pool) {
				ret = -rte_errno;
				DPAA2_EVENTDEV_ERR("DPCI.%u Rx queue%u event pool creation failed: %d",
					dpci_dev->dpci_id, i, ret);
				goto cleanup;
			}
			dpci_qdesc = &s_dpaa2_eventdev_dpci_qdesc[i];
			ret = rte_dpaa2_dpci_link_attach(dpci_dev, DPCI_DEST_DPCON,
				dpcon_dev->dpcon_id, 0, dpci_qdesc->rx_cb, dpci_qdesc->order_type,
				&evq_info->dpci_txqs[dpci_qdesc->sched_type]);
			if (ret) {
				DPAA2_EVENTDEV_ERR("DPCI.%u Rx priority%u attach failed: %d",
					dpci_dev->dpci_id, i, ret);
				goto cleanup;
			}
		}

queue_ready:
		evq_info->valid = true;

		priv->max_event_queues++;
	} while (priv->max_event_queues < DPAA2_EVENT_MAX_QUEUES);

	if (!priv->max_event_queues) {
		DPAA2_EVENTDEV_ERR("No DPCON resources for event device %s", name);
		ret = -ENODEV;
		goto cleanup;
	}

	DPAA2_EVENTDEV_INFO("%s eventdev created", name);

done:
	event_dev_probing_finish(eventdev);
	return 0;
cleanup:
	cleanup_ret = dpaa2_eventdev_release_resources(priv);
	if (cleanup_ret) {
		DPAA2_EVENTDEV_ERR("Rollback failed (%d); retaining %s resources",
			cleanup_ret, name);
		dpaa2_pending_cleanup = priv;
		eventdev->data->dev_private = NULL;
		ret = cleanup_ret;
	}
	/* Probe has not exposed ports; only the eventdev registration remains. */
release:
	eventdev->device = NULL;
	cleanup_ret = rte_event_pmd_release(eventdev);
	if (cleanup_ret) {
		DPAA2_EVENTDEV_ERR("Failed to release event device %s: %d",
			name, cleanup_ret);
		return cleanup_ret;
	}
	return ret;
fail:
	return -EFAULT;
}

static int
dpaa2_eventdev_destroy(const char *name)
{
	struct rte_eventdev *eventdev;
	int ret;

	eventdev = rte_event_pmd_get_named_dev(name);
	if (!eventdev) {
		DPAA2_EVENTDEV_ERR("eventdev with name %s not allocated", name);
		return -ENODEV;
	}

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return dpaa2_eventdev_process_cleanup(eventdev->data, -1);

	if (eventdev->data->dev_started) {
		DPAA2_EVENTDEV_ERR("Stop event device %s before releasing resources", name);
		return -EBUSY;
	}

	ret = dpaa2_eventdev_close(eventdev);
	if (ret)
		return ret;

	DPAA2_EVENTDEV_INFO("%s eventdev cleaned", name);
	return 0;
}


static int
dpaa2_eventdev_probe(struct rte_vdev_device *vdev)
{
	const char *name;

	name = rte_vdev_device_name(vdev);
	DPAA2_EVENTDEV_INFO("Initializing %s", name);
	return dpaa2_eventdev_create(name, vdev);
}

static int
dpaa2_eventdev_remove(struct rte_vdev_device *vdev)
{
	const char *name;
	int ret;

	name = rte_vdev_device_name(vdev);
	DPAA2_EVENTDEV_INFO("Closing %s", name);

	ret = dpaa2_eventdev_destroy(name);
	if (ret)
		return ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return rte_event_pmd_release(rte_event_pmd_get_named_dev(name));
	return rte_event_pmd_vdev_uninit(name);
}

static struct rte_vdev_driver vdev_eventdev_dpaa2_pmd = {
	.probe = dpaa2_eventdev_probe,
	.remove = dpaa2_eventdev_remove
};

RTE_PMD_REGISTER_VDEV(EVENTDEV_NAME_DPAA2_PMD, vdev_eventdev_dpaa2_pmd);
RTE_LOG_REGISTER_DEFAULT(dpaa2_logtype_event, NOTICE);
