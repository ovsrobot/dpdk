/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2017,2019-2022,2026 NXP
 */

#include <assert.h>
#include <stdio.h>
#include <stdbool.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>

#include <rte_atomic.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_debug.h>
#include <dev_driver.h>
#include <rte_eal.h>
#include <bus_fslmc_driver.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>
#include <rte_memory.h>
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

#define DPAA2_EV_TX_RETRY_COUNT 10000

/* Retain failed-probe resources independently of the vdev lifetime. */
static struct dpaa2_eventdev *dpaa2_pending_cleanup;

static __rte_always_inline struct rte_mbuf *
dpaa2_eventdev_mbuf(const struct rte_event *ev)
{
	const struct rte_crypto_op *op;

	if (ev->event_type == RTE_EVENT_TYPE_CRYPTODEV) {
		op = ev->event_ptr;
		return op->sym->m_src;
	}
	return ev->mbuf;
}

static uint16_t
dpaa2_eventdev_enqueue_burst(void *port, const struct rte_event ev[],
	uint16_t nb_events)
{
	struct dpaa2_port *dpaa2_portal = port;
	struct dpaa2_dpio_dev *dpio_dev;
	struct dpaa2_eventdev *priv = dpaa2_portal->priv;
	struct dpaa2_eventq *evq_info;
	uint32_t queue_id, retry_count, loop, frames_to_send;
	struct qbman_swp *swp;
	struct qbman_fd fd_arr[MAX_TX_RING_SLOTS];
	struct qbman_eq_desc eqdesc[MAX_TX_RING_SLOTS];
	uint16_t num_tx = 0;
	int i, n, ret;
	uint8_t channel_index;
	const struct rte_event *event;
	struct dpaa2_queue *dpci_txq;
	struct rte_event *ev_tx[MAX_TX_RING_SLOTS];
	struct rte_mbuf *mbufs[MAX_TX_RING_SLOTS], *mbuf;
	struct dpaa2_seq_t saved[MAX_TX_RING_SLOTS];
	uint32_t dca_flags[MAX_TX_RING_SLOTS];
	bool invalid_event = false;

	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		/* Affine current thread context to a qman portal */
		ret = dpaa2_affine_qbman_swp();
		if (ret < 0) {
			DPAA2_EVENTDEV_ERR(
				"Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return 0;
		}
	}
	/* todo - dpaa2_portal shall have dpio_dev - no per thread variable */
	dpio_dev = DPAA2_PER_LCORE_DPIO;
	swp = DPAA2_PER_LCORE_PORTAL;

	if (likely(dpaa2_portal->is_port_linked))
		goto skip_linking;

	/* Create mapping between portal and channel to receive packets */
	for (i = 0; i < DPAA2_EVENT_MAX_QUEUES; i++) {
		evq_info = dpaa2_portal->evq_info[i];
		if (!evq_info)
			continue;

		ret = dpio_add_static_dequeue_channel(dpio_dev->dpio,
						      CMD_PRI_LOW,
						      dpio_dev->token,
						      evq_info->dpcon->dpcon_id,
						      &channel_index);
		if (ret < 0) {
			DPAA2_EVENTDEV_ERR(
				"Static dequeue config failed: err(%d)", ret);
			goto err;
		}

		qbman_swp_push_set(swp, channel_index, 1);
		evq_info->dpcon->channel_index = channel_index;
	}
	dpaa2_portal->is_port_linked = true;

skip_linking:
	while (nb_events) {
		frames_to_send = RTE_MIN(nb_events, dpio_dev->max_eqcr_size);

		for (loop = 0; loop < frames_to_send; loop++) {
			event = &ev[num_tx + loop];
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
			dpci_txq = evq_info->dpci_txqs[event->sched_type];

			/* Prepare enqueue descriptor */
			qbman_eq_desc_clear(&eqdesc[loop]);
			qbman_eq_desc_set_fq(&eqdesc[loop], dpci_txq->fqid);
			qbman_eq_desc_set_no_orp(&eqdesc[loop], 0);
			qbman_eq_desc_set_response(&eqdesc[loop], 0, 0);

			mbufs[loop] = NULL;
			dca_flags[loop] = 0;
			if (event->sched_type == RTE_SCHED_TYPE_ATOMIC) {
				mbuf = dpaa2_eventdev_mbuf(event);
				if ((*dpaa2_seqn(mbuf) & QBMAN_ENQUEUE_FLAG_DCA) &&
					!(*dpaa2_seqn(mbuf) & DPAA2_ENQUEUE_FLAG_ORP)) {
					mbufs[loop] = mbuf;
					dca_flags[loop] = dpaa2_eq_atomic_flags(mbuf,
						dpaa2_seq(mbuf), dpio_dev);
				}
			}
			if (dca_flags[loop]) {
				qbman_eq_desc_set_dca(&eqdesc[loop], 1,
					dca_flags[loop] & QBMAN_EQCR_DCA_IDXMASK, 0);
			}

			memset(&fd_arr[loop], 0, sizeof(struct qbman_fd));

			/*
			 * todo - need to align with hw context data
			 * to avoid copy
			 */
			struct rte_event *ev_temp = rte_malloc(NULL,
						sizeof(struct rte_event), 0);

			if (!ev_temp) {
				DPAA2_EVENTDEV_ERR(
					"Unable to allocate event object");
				invalid_event = true;
				goto send_partial;
			}
			ev_tx[loop] = ev_temp;
			rte_memcpy(ev_temp, event, sizeof(struct rte_event));
			DPAA2_SET_FD_ADDR((&fd_arr[loop]), (size_t)ev_temp);
			DPAA2_SET_FD_LEN((&fd_arr[loop]),
					 sizeof(struct rte_event));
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
					for (i = loop; i < (int)frames_to_send; i++)
						rte_free(ev_tx[i]);
					DPAA2_EVENTDEV_ERR("Event enqueue made no progress");
					return num_tx;
				}
			} else {
				loop += ret;
				retry_count = 0;
			}
		}
		num_tx += loop;
		if (invalid_event)
			return num_tx;
		nb_events -= loop;
	}

	return num_tx;
err:
	for (n = 0; n < i; n++) {
		evq_info = dpaa2_portal->evq_info[n];
		if (!evq_info)
			continue;
		qbman_swp_push_set(swp, evq_info->dpcon->channel_index, 0);
		dpio_remove_static_dequeue_channel(dpio_dev->dpio, 0,
						dpio_dev->token,
						evq_info->dpcon->dpcon_id);
	}
	return 0;

}

static void dpaa2_eventdev_dequeue_wait(uint64_t timeout_ticks)
{
	struct epoll_event epoll_ev;

	qbman_swp_interrupt_clear_status(DPAA2_PER_LCORE_PORTAL,
					 QBMAN_SWP_INTERRUPT_DQRI);

	epoll_wait(DPAA2_PER_LCORE_DPIO->epoll_fd,
			 &epoll_ev, 1, timeout_ticks);
}

static void
dpaa2_eventdev_process_parallel(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_fd *fd, const struct qbman_result *dq,
	struct dpaa2_queue *rxq, struct rte_event *ev)
{
	struct qbman_swp *swp = dpio_dev->sw_portal;
	struct rte_event *ev_temp =
		(struct rte_event *)(size_t)DPAA2_GET_FD_ADDR(fd);

	RTE_SET_USED(rxq);

	*ev = *ev_temp;
	rte_free(ev_temp);

	qbman_swp_dqrr_consume(swp, dq);
}

static void
dpaa2_eventdev_process_atomic(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_fd *fd, const struct qbman_result *dq,
	struct dpaa2_queue *rxq, struct rte_event *ev)
{
	struct rte_event *ev_temp =
		(struct rte_event *)(size_t)DPAA2_GET_FD_ADDR(fd);

	RTE_SET_USED(rxq);

	*ev = *ev_temp;
	rte_free(ev_temp);
	dpaa2_dq_atomic_save(dq, dpaa2_eventdev_mbuf(ev), dpio_dev);
}

static uint16_t
dpaa2_eventdev_dequeue_burst(void *port, struct rte_event ev[],
			     uint16_t nb_events, uint64_t timeout_ticks)
{
	const struct qbman_result *dq;
	struct dpaa2_dpio_dev *dpio_dev = NULL;
	struct dpaa2_port *dpaa2_portal = port;
	struct dpaa2_eventq *evq_info;
	struct qbman_swp *swp;
	const struct qbman_fd *fd;
	struct dpaa2_queue *rxq;
	int num_pkts = 0, ret, i = 0, n;
	uint8_t channel_index;

	if (unlikely(!DPAA2_PER_LCORE_DPIO)) {
		/* Affine current thread context to a qman portal */
		ret = dpaa2_affine_qbman_swp();
		if (ret < 0) {
			DPAA2_EVENTDEV_ERR(
				"Failed to allocate IO portal, tid: %d",
				rte_gettid());
			return 0;
		}
	}

	dpio_dev = DPAA2_PER_LCORE_DPIO;
	swp = DPAA2_PER_LCORE_PORTAL;

	if (likely(dpaa2_portal->is_port_linked))
		goto skip_linking;

	/* Create mapping between portal and channel to receive packets */
	for (i = 0; i < DPAA2_EVENT_MAX_QUEUES; i++) {
		evq_info = dpaa2_portal->evq_info[i];
		if (!evq_info)
			continue;

		ret = dpio_add_static_dequeue_channel(dpio_dev->dpio,
						      CMD_PRI_LOW,
						      dpio_dev->token,
						      evq_info->dpcon->dpcon_id,
						      &channel_index);
		if (ret < 0) {
			DPAA2_EVENTDEV_ERR(
				"Static dequeue config failed: err(%d)", ret);
			goto err;
		}

		qbman_swp_push_set(swp, channel_index, 1);
		evq_info->dpcon->channel_index = channel_index;
	}
	dpaa2_portal->is_port_linked = true;

skip_linking:
	/* Check if there are atomic contexts to be released */
	if (dpio_dev->dpaa2_held_bufs.dqrr_held)
		dpaa2_dq_atomic_release(dpio_dev);

	do {
		dq = qbman_swp_dqrr_next(swp);
		if (!dq) {
			if (!num_pkts && timeout_ticks) {
				qbman_swp_dqrr_consume(swp, NULL);
				dpaa2_eventdev_dequeue_wait(timeout_ticks);
				timeout_ticks = 0;
				continue;
			}
			break;
		}
		qbman_swp_prefetch_dqrr_next(swp);

		fd = qbman_result_DQ_fd(dq);
		rxq = (struct dpaa2_queue *)(size_t)qbman_result_DQ_fqd_ctx(dq);
		if (rxq) {
			rxq->cb(dpio_dev, fd, dq, rxq, &ev[num_pkts]);
		} else {
			qbman_swp_dqrr_consume(swp, dq);
			DPAA2_EVENTDEV_ERR("Null Return VQ received");
			qbman_swp_dqrr_consume(swp, NULL);
			return 0;
		}

		num_pkts++;
	} while (num_pkts < nb_events);

	/* Flush pending consumes even when the burst limit ends polling. */
	qbman_swp_dqrr_consume(swp, NULL);
	return num_pkts;
err:
	for (n = 0; n < i; n++) {
		evq_info = dpaa2_portal->evq_info[n];
		if (!evq_info)
			continue;

		qbman_swp_push_set(swp, evq_info->dpcon->channel_index, 0);
		dpio_remove_static_dequeue_channel(dpio_dev->dpio, 0,
							dpio_dev->token,
						evq_info->dpcon->dpcon_id);
	}
	return 0;
}

static void
dpaa2_eventdev_info_get(struct rte_eventdev *dev,
			struct rte_event_dev_info *dev_info)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	uint32_t eqcr_size, dqrr_size;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);

	memset(dev_info, 0, sizeof(struct rte_event_dev_info));
	if (dpaa2_dpio_get_ring_sizes(NULL, &eqcr_size, &dqrr_size))
		return;

	dev_info->min_dequeue_timeout_ns =
		DPAA2_EVENT_MIN_DEQUEUE_TIMEOUT;
	dev_info->max_dequeue_timeout_ns =
		DPAA2_EVENT_MAX_DEQUEUE_TIMEOUT;
	dev_info->dequeue_timeout_ns =
		DPAA2_EVENT_PORT_DEQUEUE_TIMEOUT_NS;
	dev_info->max_event_queues = priv->max_event_queues;
	dev_info->max_event_queue_flows =
		DPAA2_EVENT_MAX_QUEUE_FLOWS;
	dev_info->max_event_queue_priority_levels =
		DPAA2_EVENT_MAX_QUEUE_PRIORITY_LEVELS;
	dev_info->max_event_priority_levels =
		DPAA2_EVENT_MAX_EVENT_PRIORITY_LEVELS;
	dev_info->max_event_ports = rte_fslmc_get_device_count(DPAA2_IO);
	/* we only support dpio up to number of cores */
	if (dev_info->max_event_ports > rte_lcore_count())
		dev_info->max_event_ports = rte_lcore_count();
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
dpaa2_eventdev_configure(const struct rte_eventdev *dev)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct rte_event_dev_config *conf = &dev->data->dev_conf;

	EVENTDEV_INIT_FUNC_TRACE();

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

	DPAA2_EVENTDEV_DEBUG("Configured eventdev devid=%d",
			     dev->data->dev_id);
	return 0;
}

static int
dpaa2_eventdev_start(struct rte_eventdev *dev)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);

	return 0;
}

static void
dpaa2_eventdev_stop(struct rte_eventdev *dev)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
}

static int
dpaa2_eventdev_release_resources(struct dpaa2_eventdev *priv)
{
	struct dpaa2_eventq *evq;
	int ret;
	uint16_t i;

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
		if (evq->dpci)
			rte_dpaa2_free_dpci_dev(evq->dpci);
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
	EVENTDEV_INIT_FUNC_TRACE();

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

static int
dpaa2_eventdev_queue_setup(struct rte_eventdev *dev, uint8_t queue_id,
			   const struct rte_event_queue_conf *queue_conf)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_eventq *evq_info = &priv->evq_info[queue_id];

	EVENTDEV_INIT_FUNC_TRACE();

	switch (queue_conf->schedule_type) {
	case RTE_SCHED_TYPE_PARALLEL:
	case RTE_SCHED_TYPE_ATOMIC:
	case RTE_SCHED_TYPE_ORDERED:
		break;
	default:
		DPAA2_EVENTDEV_ERR("Schedule type is not supported.");
		return -1;
	}
	evq_info->event_queue_cfg = queue_conf->event_queue_cfg;
	evq_info->event_queue_id = queue_id;

	return 0;
}

static void
dpaa2_eventdev_queue_release(struct rte_eventdev *dev, uint8_t queue_id)
{
	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(queue_id);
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
	char event_port_name[32];
	struct dpaa2_port *portal;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(port_conf);

	sprintf(event_port_name, "event-port-%d", port_id);
	portal = rte_zmalloc(event_port_name, sizeof(struct dpaa2_port), 0);
	if (!portal) {
		DPAA2_EVENTDEV_ERR("Memory allocation failure");
		return -ENOMEM;
	}
	portal->priv = dev->data->dev_private;

	portal->port_id = port_id;
	dev->data->ports[port_id] = portal;
	return 0;
}

static void
dpaa2_eventdev_port_release(void *port)
{
	struct dpaa2_port *portal = port;

	EVENTDEV_INIT_FUNC_TRACE();

	if (portal == NULL)
		return;

	/* TODO: Cleanup is required when ports are in linked state. */
	if (portal->is_port_linked)
		DPAA2_EVENTDEV_WARN("Event port must be unlinked before release");

	rte_free(portal);
}

static int
dpaa2_eventdev_port_link(struct rte_eventdev *dev, void *port,
			 const uint8_t queues[], const uint8_t priorities[],
			uint16_t nb_links)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_port *dpaa2_portal = port;
	struct dpaa2_eventq *evq_info;
	uint16_t i;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(priorities);

	for (i = 0; i < nb_links; i++) {
		if (dpaa2_portal->evq_info[queues[i]])
			continue;
		evq_info = &priv->evq_info[queues[i]];
		dpaa2_portal->evq_info[queues[i]] = evq_info;
		dpaa2_portal->num_linked_evq++;
	}

	return (int)nb_links;
}

static int
dpaa2_eventdev_port_unlink(struct rte_eventdev *dev, void *port,
			   uint8_t queues[], uint16_t nb_unlinks)
{
	struct dpaa2_port *dpaa2_portal = port;
	int i;
	struct dpaa2_dpio_dev *dpio_dev = NULL;
	struct dpaa2_eventq *evq_info;
	struct qbman_swp *swp;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	RTE_SET_USED(queues);

	for (i = 0; i < nb_unlinks; i++) {
		evq_info = dpaa2_portal->evq_info[queues[i]];
		if (!evq_info)
			continue;

		if (DPAA2_PER_LCORE_DPIO && evq_info->dpcon) {
			/* todo dpaa2_portal shall have dpio_dev-no per lcore*/
			dpio_dev = DPAA2_PER_LCORE_DPIO;
			swp = DPAA2_PER_LCORE_PORTAL;

			qbman_swp_push_set(swp,
					evq_info->dpcon->channel_index, 0);
			dpio_remove_static_dequeue_channel(dpio_dev->dpio, 0,
						dpio_dev->token,
						evq_info->dpcon->dpcon_id);
		}
		dpaa2_portal->evq_info[queues[i]] = NULL;
		if (dpaa2_portal->num_linked_evq)
			dpaa2_portal->num_linked_evq--;
	}

	if (!dpaa2_portal->num_linked_evq)
		dpaa2_portal->is_port_linked = false;

	return (int)nb_unlinks;
}


static int
dpaa2_eventdev_timeout_ticks(struct rte_eventdev *dev, uint64_t ns,
			     uint64_t *timeout_ticks)
{
	uint32_t scale = 1000*1000;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);
	*timeout_ticks = ns / scale;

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
			    const struct rte_eth_dev *eth_dev,
			    uint32_t *caps)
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
dpaa2_eventdev_eth_queue_add_all(const struct rte_eventdev *dev,
		const struct rte_eth_dev *eth_dev,
		const struct rte_event_eth_rx_adapter_queue_conf *queue_conf)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	uint8_t ev_qid = queue_conf->ev.queue_id;
	struct dpaa2_dpcon_dev *dpcon = priv->evq_info[ev_qid].dpcon;
	int i, ret;

	EVENTDEV_INIT_FUNC_TRACE();

	for (i = 0; i < eth_dev->data->nb_rx_queues; i++) {
		ret = dpaa2_eth_eventq_attach(eth_dev, i,
					      dpcon, queue_conf);
		if (ret) {
			DPAA2_EVENTDEV_ERR(
				"Event queue attach failed: err(%d)", ret);
			goto fail;
		}
	}
	return 0;
fail:
	for (i = (i - 1); i >= 0 ; i--)
		dpaa2_eth_eventq_detach(eth_dev, i);

	return ret;
}

static int
dpaa2_eventdev_eth_queue_add(const struct rte_eventdev *dev,
		const struct rte_eth_dev *eth_dev,
		int32_t rx_queue_id,
		const struct rte_event_eth_rx_adapter_queue_conf *queue_conf)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	uint8_t ev_qid = queue_conf->ev.queue_id;
	struct dpaa2_dpcon_dev *dpcon = priv->evq_info[ev_qid].dpcon;
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	if (rx_queue_id == -1)
		return dpaa2_eventdev_eth_queue_add_all(dev,
				eth_dev, queue_conf);

	ret = dpaa2_eth_eventq_attach(eth_dev, rx_queue_id,
				      dpcon, queue_conf);
	if (ret) {
		DPAA2_EVENTDEV_ERR(
			"Event queue attach failed: err(%d)", ret);
		return ret;
	}
	return 0;
}

static int
dpaa2_eventdev_eth_queue_del_all(const struct rte_eventdev *dev,
			     const struct rte_eth_dev *eth_dev)
{
	int i, ret;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);

	for (i = 0; i < eth_dev->data->nb_rx_queues; i++) {
		ret = dpaa2_eth_eventq_detach(eth_dev, i);
		if (ret) {
			DPAA2_EVENTDEV_ERR(
				"Event queue detach failed: err(%d)", ret);
			return ret;
		}
	}

	return 0;
}

static int
dpaa2_eventdev_eth_queue_del(const struct rte_eventdev *dev,
			     const struct rte_eth_dev *eth_dev,
			     int32_t rx_queue_id)
{
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	if (rx_queue_id == -1)
		return dpaa2_eventdev_eth_queue_del_all(dev, eth_dev);

	ret = dpaa2_eth_eventq_detach(eth_dev, rx_queue_id);
	if (ret) {
		DPAA2_EVENTDEV_ERR(
			"Event queue detach failed: err(%d)", ret);
		return ret;
	}

	return 0;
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
			    const struct rte_cryptodev *cdev,
			    uint32_t *caps)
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
dpaa2_eventdev_crypto_queue_add_all(const struct rte_eventdev *dev,
		const struct rte_cryptodev *cryptodev,
		const struct rte_event *ev)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	uint8_t ev_qid = ev->queue_id;
	struct dpaa2_dpcon_dev *dpcon = priv->evq_info[ev_qid].dpcon;
	int i, ret;

	EVENTDEV_INIT_FUNC_TRACE();

	for (i = 0; i < cryptodev->data->nb_queue_pairs; i++) {
		ret = dpaa2_sec_eventq_attach(cryptodev, i, dpcon, ev);
		if (ret) {
			DPAA2_EVENTDEV_ERR("dpaa2_sec_eventq_attach failed: ret %d",
				    ret);
			goto fail;
		}
	}
	return 0;
fail:
	for (i = (i - 1); i >= 0 ; i--)
		dpaa2_sec_eventq_detach(cryptodev, i);

	return ret;
}

static int
dpaa2_eventdev_crypto_queue_add(const struct rte_eventdev *dev,
		const struct rte_cryptodev *cryptodev,
		int32_t rx_queue_id,
		const struct rte_event_crypto_adapter_queue_conf *conf)
{
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	uint8_t ev_qid = conf->ev.queue_id;
	struct dpaa2_dpcon_dev *dpcon = priv->evq_info[ev_qid].dpcon;
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	if (rx_queue_id == -1)
		return dpaa2_eventdev_crypto_queue_add_all(dev,
				cryptodev, &conf->ev);

	ret = dpaa2_sec_eventq_attach(cryptodev, rx_queue_id,
				      dpcon, &conf->ev);
	if (ret) {
		DPAA2_EVENTDEV_ERR(
			"dpaa2_sec_eventq_attach failed: ret: %d", ret);
		return ret;
	}
	return 0;
}

static int
dpaa2_eventdev_crypto_queue_del_all(const struct rte_eventdev *dev,
			     const struct rte_cryptodev *cdev)
{
	int i, ret;

	EVENTDEV_INIT_FUNC_TRACE();

	RTE_SET_USED(dev);

	for (i = 0; i < cdev->data->nb_queue_pairs; i++) {
		ret = dpaa2_sec_eventq_detach(cdev, i);
		if (ret) {
			DPAA2_EVENTDEV_ERR(
				"dpaa2_sec_eventq_detach failed:ret %d", ret);
			return ret;
		}
	}

	return 0;
}

static int
dpaa2_eventdev_crypto_queue_del(const struct rte_eventdev *dev,
			     const struct rte_cryptodev *cryptodev,
			     int32_t rx_queue_id)
{
	int ret;

	EVENTDEV_INIT_FUNC_TRACE();

	if (rx_queue_id == -1)
		return dpaa2_eventdev_crypto_queue_del_all(dev, cryptodev);

	ret = dpaa2_sec_eventq_detach(cryptodev, rx_queue_id);
	if (ret) {
		DPAA2_EVENTDEV_ERR(
			"dpaa2_sec_eventq_detach failed: ret: %d", ret);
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
			       const struct rte_eth_dev *eth_dev,
			       uint32_t *caps)
{
	RTE_SET_USED(dev);
	RTE_SET_USED(eth_dev);

	*caps = RTE_EVENT_ETH_TX_ADAPTER_CAP_INTERNAL_PORT;
	return 0;
}

static uint16_t
dpaa2_eventdev_txa_enqueue_same_dest(void *port,
				     struct rte_event ev[],
				     uint16_t nb_events)
{
	struct rte_mbuf *m[MAX_TX_RING_SLOTS], *m0;
	uint16_t sent = 0, burst, i, port_id;
	uint8_t qid;

	RTE_SET_USED(port);

	m0 = ev[0].mbuf;
	qid = rte_event_eth_tx_adapter_txq_get(m0);
	port_id = m0->port;

	/* The advertised enqueue depth is the EQCR size, which may exceed the
	 * on-stack burst array, so transmit in ring-sized chunks.
	 */
	while (sent < nb_events) {
		burst = RTE_MIN(nb_events - sent, (uint16_t)RTE_DIM(m));
		for (i = 0; i < burst; i++)
			m[i] = ev[sent + i].mbuf;

		i = rte_eth_tx_burst(port_id, qid, m, burst);
		sent += i;
		if (i < burst)
			break;
	}

	return sent;
}

static uint16_t
dpaa2_eventdev_txa_enqueue(void *port,
			   struct rte_event ev[],
			   uint16_t nb_events)
{
	void *txq[MAX_TX_RING_SLOTS];
	struct rte_mbuf *m[MAX_TX_RING_SLOTS];
	uint16_t sent = 0, burst, i;
	uint8_t qid;

	RTE_SET_USED(port);

	while (sent < nb_events) {
		burst = RTE_MIN(nb_events - sent, (uint16_t)RTE_DIM(m));
		for (i = 0; i < burst; i++) {
			m[i] = ev[sent + i].mbuf;
			qid = rte_event_eth_tx_adapter_txq_get(m[i]);
			txq[i] = rte_eth_devices[m[i]->port].data->tx_queues[qid];
		}

		i = dpaa2_dev_tx_multi_txq_ordered(txq, m, burst);
		sent += i;
		if (i < burst)
			break;
	}

	return sent;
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

static int
dpaa2_eventdev_create(const char *name, struct rte_vdev_device *vdev)
{
	struct rte_eventdev *eventdev;
	struct dpaa2_eventdev *priv;
	struct dpaa2_dpcon_dev *dpcon_dev = NULL;
	struct dpaa2_dpci_dev *dpci_dev = NULL;
	struct dpaa2_eventq *evq_info;
	int ret, cleanup_ret;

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

	eventdev->dev_ops       = &dpaa2_eventdev_ops;
	eventdev->enqueue_burst = dpaa2_eventdev_enqueue_burst;
	eventdev->enqueue_new_burst = dpaa2_eventdev_enqueue_burst;
	eventdev->enqueue_forward_burst = dpaa2_eventdev_enqueue_burst;
	eventdev->dequeue_burst = dpaa2_eventdev_dequeue_burst;
	eventdev->txa_enqueue	= dpaa2_eventdev_txa_enqueue;
	eventdev->txa_enqueue_same_dest	= dpaa2_eventdev_txa_enqueue_same_dest;

	/* For secondary processes, the primary has done all the work */
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		goto done;

	priv = eventdev->data->dev_private;
	memset(priv, 0, sizeof(struct dpaa2_eventdev));

	do {
		evq_info = &priv->evq_info[priv->max_event_queues];
		dpcon_dev = rte_dpaa2_alloc_dpcon_dev();
		if (!dpcon_dev)
			break;
		evq_info->dpcon = dpcon_dev;

		dpci_dev = rte_dpaa2_alloc_dpci_dev();
		if (!dpci_dev) {
			rte_dpaa2_free_dpcon_dev(dpcon_dev);
			evq_info->dpcon = NULL;
			break;
		}
		evq_info->dpci = dpci_dev;

		ret = rte_dpaa2_dpci_link_attach(dpci_dev, DPCI_DEST_DPCON,
			dpcon_dev->dpcon_id, 0,
			dpaa2_eventdev_process_parallel,
			&evq_info->dpci_txqs[RTE_SCHED_TYPE_PARALLEL]);
		if (ret) {
			DPAA2_EVENTDEV_ERR("DPCI attach parallel RX failed: err(%d)", ret);
			goto cleanup;
		}

		ret = rte_dpaa2_dpci_link_attach(dpci_dev, DPCI_DEST_DPCON,
			dpcon_dev->dpcon_id, 0,
			dpaa2_eventdev_process_atomic,
			&evq_info->dpci_txqs[RTE_SCHED_TYPE_ATOMIC]);
		if (ret) {
			DPAA2_EVENTDEV_ERR("DPCI attach atomic RX failed: err(%d)", ret);
			goto cleanup;
		}

		/* Preserve the existing ordered-event path through the parallel queue. */
		evq_info->dpci_txqs[RTE_SCHED_TYPE_ORDERED] =
			evq_info->dpci_txqs[RTE_SCHED_TYPE_PARALLEL];

		evq_info->valid = true;

		priv->max_event_queues++;
	} while (priv->max_event_queues < DPAA2_EVENT_MAX_QUEUES);

	if (!priv->max_event_queues) {
		DPAA2_EVENTDEV_ERR("No DPCI/DPCON resources for event device %s", name);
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
	if (eventdev == NULL) {
		DPAA2_EVENTDEV_ERR("eventdev with name %s not allocated", name);
		return -1;
	}

	/* For secondary processes, the primary has done all the work */
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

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

	return rte_event_pmd_vdev_uninit(name);
}

static struct rte_vdev_driver vdev_eventdev_dpaa2_pmd = {
	.probe = dpaa2_eventdev_probe,
	.remove = dpaa2_eventdev_remove
};

RTE_PMD_REGISTER_VDEV(EVENTDEV_NAME_DPAA2_PMD, vdev_eventdev_dpaa2_pmd);
RTE_LOG_REGISTER_DEFAULT(dpaa2_logtype_event, NOTICE);
