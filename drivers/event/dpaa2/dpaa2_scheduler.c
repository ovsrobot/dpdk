/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 NXP
 */

#include <errno.h>
#include <string.h>

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_pause.h>
#include <eal_export.h>
#include <ethdev_driver.h>
#include <rte_event_eth_rx_adapter.h>

#include <bus_fslmc_driver.h>
#include <portal/dpaa2_hw_pvt.h>
#include <dpaa2_hw_dpio.h>
#include "dpaa2_ethdev.h"
#include "dpaa2_eventdev_logs.h"
#include "rte_pmd_dpaa2.h"

#define DPAA2_SCH_PORT_QUEUE_MAX_NUM 64
#define DPAA2_SCH_DRAIN_MAX_BURSTS 1000
#define DPAA2_SCH_DRAIN_PULL_RETRIES 1000

struct dpaa2_sch_dev {
	struct dpaa2_dpcon_dev *dpcon_dev;
	struct dpaa2_dpio_dev *dpio_dev;
	enum rte_dpaa2_sch_mode sch_mode;
	uint8_t channel_index;
	bool linked;
	struct dpaa2_queue *port_queue[DPAA2_SCH_PORT_QUEUE_MAX_NUM];
	uint16_t port_queue_num;
	struct queue_storage_info_t q_storage[RTE_MAX_LCORE];
	uint16_t next_result[RTE_MAX_LCORE];
	uint32_t rx_lcore;
	bool prefetch;
	bool started;
	bool destroying;
};

#define dpaa2_scheduler_error(error, ...) \
({ \
	int scheduler_error_code = (error); \
	DPAA2_EVENTDEV_ERR(__VA_ARGS__); \
	rte_errno = scheduler_error_code; \
	-scheduler_error_code; \
})

static void
dpaa2_scheduler_pull(struct dpaa2_sch_dev *sch_dev,
	struct queue_storage_info_t *storage, uint16_t count)
{
	struct dpaa2_dpio_dev *dpio = DPAA2_PER_LCORE_ETHRX_DPIO;
	struct qbman_swp *swp = DPAA2_PER_LCORE_ETHRX_PORTAL;
	struct qbman_pull_desc desc;
	struct qbman_result *active;

	if (check_swp_active_dqs(dpio->index)) {
		active = get_swp_active_dqs(dpio->index);
		while (!qbman_check_command_complete(active))
			rte_pause();
		clear_swp_active_dqs(dpio->index);
	}
	storage->toggle ^= 1;
	active = storage->dq_storage[storage->toggle];
	qbman_pull_desc_clear(&desc);
	qbman_pull_desc_set_numframes(&desc, count);
	qbman_pull_desc_set_channel(&desc, sch_dev->dpcon_dev->qbman_ch_id,
		qbman_pull_type_prio);
	qbman_pull_desc_set_storage(&desc, active,
		storage->iova_dq_storage[storage->toggle], 1);
	while (qbman_swp_pull(swp, &desc))
		rte_pause();
	storage->active_dqs = active;
	storage->active_dpio_id = dpio->index;
	set_swp_active_dqs(dpio->index, active);
}

static __rte_always_inline uint16_t
dpaa2_scheduler_process_dq(const struct qbman_result *dq, struct rte_mbuf **mbuf)
{
	struct dpaa2_event_ctx *ev_ctx;
	struct dpaa2_queue *rxq;
	struct rte_mbuf *m;

	if (unlikely(!(qbman_result_DQ_flags(dq) & QBMAN_DQ_STAT_VALIDFRAME)))
		return 0;
	ev_ctx = (void *)qbman_result_DQ_fqd_ctx(dq);
	rxq = container_of(ev_ctx, struct dpaa2_queue, event_ctx);
	m = dpaa2_dev_rx_fd_to_mbuf(rxq, qbman_result_DQ_fd(dq));
	if (mbuf)
		*mbuf = m;
	else
		rte_pktmbuf_free(m);
	return 1;
}

static uint16_t
dpaa2_scheduler_consume(struct dpaa2_sch_dev *sch_dev, unsigned int lcore,
	struct rte_mbuf **mbufs, uint16_t count)
{
	struct queue_storage_info_t *storage = &sch_dev->q_storage[lcore];
	struct qbman_result *result = storage->active_dqs;
	uint16_t received = 0;
	bool complete;

	if (!result)
		return 0;
	if (!sch_dev->next_result[lcore]) {
		while (!qbman_check_command_complete(result))
			rte_pause();
		if (get_swp_active_dqs(storage->active_dpio_id) == result)
			clear_swp_active_dqs(storage->active_dpio_id);
	}
	result += sch_dev->next_result[lcore];
	do {
		while (!qbman_check_new_result(result))
			rte_pause();
		complete = qbman_result_DQ_is_pull_complete(result);
		received += dpaa2_scheduler_process_dq(result,
			mbufs ? &mbufs[received] : NULL);
		result++;
		sch_dev->next_result[lcore]++;
		if (complete) {
			storage->active_dqs = NULL;
			sch_dev->next_result[lcore] = 0;
		}
	} while (!complete && received < count);
	return received;
}

static uint16_t
dpaa2_scheduler_push_recv(struct dpaa2_sch_dev *sch_dev,
	struct rte_mbuf **mbufs, uint16_t count)
{
	struct qbman_swp *swp = sch_dev->dpio_dev->sw_portal;
	const struct qbman_result *dq;
	uint16_t received = 0;
	uint16_t i;

	for (i = 0; i < count; i++) {
		dq = qbman_swp_dqrr_next(swp);
		if (!dq)
			break;
		qbman_swp_prefetch_dqrr_next(swp);
		received += dpaa2_scheduler_process_dq(dq,
			mbufs ? &mbufs[received] : NULL);
		qbman_swp_dqrr_consume(swp, dq);
	}
	qbman_swp_dqrr_consume(swp, NULL);
	return received;
}

static int
dpaa2_scheduler_drain_pull(struct dpaa2_sch_dev *sch_dev,
	struct queue_storage_info_t *storage, struct dpaa2_dpio_dev *dpio)
{
	struct qbman_pull_desc desc;
	struct qbman_result *active;
	uint32_t retry;
	int ret;

	if (check_swp_active_dqs(dpio->index)) {
		active = get_swp_active_dqs(dpio->index);
		while (!qbman_check_command_complete(active))
			rte_pause();
		clear_swp_active_dqs(dpio->index);
	}
	storage->toggle ^= 1;
	active = storage->dq_storage[storage->toggle];
	qbman_pull_desc_clear(&desc);
	qbman_pull_desc_set_numframes(&desc, dpio->max_pull_size);
	qbman_pull_desc_set_channel(&desc, sch_dev->dpcon_dev->qbman_ch_id,
		qbman_pull_type_active);
	qbman_pull_desc_set_storage(&desc, active,
		storage->iova_dq_storage[storage->toggle], 1);
	for (retry = 0; retry < DPAA2_SCH_DRAIN_PULL_RETRIES; retry++) {
		ret = qbman_swp_pull(dpio->sw_portal, &desc);
		if (ret != -EBUSY)
			break;
		rte_pause();
	}
	if (ret) {
		return dpaa2_scheduler_error(ret < 0 ? -ret : EIO,
			"Failed(%d) to pull scheduler drain on DPIO %d",
			ret, dpio->hw_id);
	}
	storage->active_dqs = active;
	storage->active_dpio_id = dpio->index;
	set_swp_active_dqs(dpio->index, active);

	return 0;
}

static int
dpaa2_scheduler_drain(struct dpaa2_sch_dev *sch_dev)
{
	struct queue_storage_info_t *storage = &sch_dev->q_storage[0];
	struct dpaa2_dpio_dev *dpio = sch_dev->dpio_dev;
	uint32_t drained = 0, received, i;
	int ret;

	if (!sch_dev->port_queue_num)
		return 0;
	if (!dpio) {
		if (!DPAA2_PER_LCORE_ETHRX_DPIO) {
			ret = dpaa2_affine_qbman_ethrx_swp();
			if (ret) {
				return dpaa2_scheduler_error(ENODEV,
					"Failed(%d) to allocate scheduler drain portal", ret);
			}
		}
		dpio = DPAA2_PER_LCORE_ETHRX_DPIO;
	}
	if (!storage->dq_storage[0]) {
		ret = dpaa2_alloc_dq_storage(storage);
		if (ret) {
			return dpaa2_scheduler_error(ENOMEM,
				"Failed(%d) to allocate scheduler drain storage", ret);
		}
	}
	if (!sch_dev->started) {
		ret = rte_dpaa2_dpcon_start(sch_dev->dpcon_dev);
		if (ret)
			return ret;
		sch_dev->started = true;
	}

	for (i = 0; i < DPAA2_SCH_DRAIN_MAX_BURSTS; i++) {
		received = 0;
		if (sch_dev->dpio_dev)
			received = dpaa2_scheduler_push_recv(sch_dev, NULL, DPAA2_MAX_PULL_SIZE);
		ret = dpaa2_scheduler_drain_pull(sch_dev, storage, dpio);
		if (ret)
			return ret;
		received += dpaa2_scheduler_consume(sch_dev, 0, NULL, UINT16_MAX);
		drained += received;
		if (!received) {
			if (drained)
				DPAA2_EVENTDEV_WARN("Drained %u scheduler packets", drained);
			return 0;
		}
	}

	return dpaa2_scheduler_error(EAGAIN,
		"Scheduler drain reached %u bursts after freeing %u packets; retry destroy",
		DPAA2_SCH_DRAIN_MAX_BURSTS, drained);
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_dpaa2_scheduler_init, 26.11)
void *
rte_dpaa2_scheduler_init(enum rte_dpaa2_sch_mode sch_mode)
{
	struct dpaa2_sch_dev *sch_dev;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		dpaa2_scheduler_error(EPERM, "%s: requires primary process", __func__);
		return NULL;
	}
	if (sch_mode != RTE_DPAA2_SCH_PULL &&
		sch_mode != RTE_DPAA2_SCH_PREFETCH_PULL &&
		sch_mode != RTE_DPAA2_SCH_PUSH) {
		dpaa2_scheduler_error(EINVAL, "Invalid scheduler mode %d", sch_mode);
		return NULL;
	}
	sch_dev = rte_zmalloc(NULL, sizeof(struct dpaa2_sch_dev), RTE_CACHE_LINE_SIZE);
	if (!sch_dev) {
		dpaa2_scheduler_error(ENOMEM, "Failed to allocate scheduler");
		return NULL;
	}
	sch_dev->dpcon_dev = rte_dpaa2_alloc_dpcon_dev();
	if (!sch_dev->dpcon_dev) {
		dpaa2_scheduler_error(ENODEV, "No DPCON available for scheduler");
		rte_free(sch_dev);
		return NULL;
	}
	if (!sch_dev->dpcon_dev->num_priorities) {
		dpaa2_scheduler_error(EINVAL, "DPCON %u has no scheduling priorities",
			sch_dev->dpcon_dev->dpcon_id);
		rte_dpaa2_free_dpcon_dev(sch_dev->dpcon_dev);
		rte_free(sch_dev);
		return NULL;
	}
	if (sch_mode == RTE_DPAA2_SCH_PUSH) {
		sch_dev->dpio_dev = rte_dpaa2_alloc_dpio_device(false, 0, -1);
		if (!sch_dev->dpio_dev) {
			dpaa2_scheduler_error(ENODEV, "No DPIO available for push scheduler");
			rte_dpaa2_free_dpcon_dev(sch_dev->dpcon_dev);
			rte_free(sch_dev);
			return NULL;
		}
	}
	sch_dev->sch_mode = sch_mode;
	sch_dev->prefetch = sch_mode == RTE_DPAA2_SCH_PREFETCH_PULL;
	sch_dev->rx_lcore = LCORE_ID_ANY;
	return sch_dev;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_dpaa2_scheduler_start, 26.11)
int
rte_dpaa2_scheduler_start(void *sch_handle)
{
	struct dpaa2_sch_dev *sch_dev = sch_handle;
	struct dpaa2_dpio_dev *dpio;
	int ret;

	if (!sch_dev || sch_dev->destroying)
		return dpaa2_scheduler_error(EINVAL, "Invalid or destroying scheduler");
	if (sch_dev->started)
		return 0;
	dpio = sch_dev->dpio_dev;
	if (dpio && !sch_dev->linked) {
		ret = dpio_add_static_dequeue_channel(dpio->dpio, CMD_PRI_LOW,
			dpio->token, sch_dev->dpcon_dev->dpcon_id, &sch_dev->channel_index);
		if (ret) {
			return dpaa2_scheduler_error(ret < 0 ? -ret : EIO,
				"Failed(%d) to link scheduler DPCON %u to DPIO %d",
				ret, sch_dev->dpcon_dev->dpcon_id, dpio->hw_id);
		}
		sch_dev->linked = true;
	}
	ret = rte_dpaa2_dpcon_start(sch_dev->dpcon_dev);
	if (ret)
		return ret;
	if (dpio)
		qbman_swp_push_set(dpio->sw_portal, sch_dev->channel_index, 1);
	sch_dev->started = true;
	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_dpaa2_scheduler_add, 26.11)
int
rte_dpaa2_scheduler_add(void *sch_handle, uint16_t port_id,
	uint16_t rxq_id, uint8_t priority)
{
	struct dpaa2_sch_dev *sch_dev = sch_handle;
	struct rte_event_eth_rx_adapter_queue_conf queue_conf = {0};
	struct dpaa2_dev_priv *priv;
	struct dpaa2_queue *rxq;
	struct rte_eth_dev *dev;
	struct dpni_queue *cfg;
	int ret;

	if (!sch_dev || sch_dev->destroying)
		return dpaa2_scheduler_error(EINVAL, "Invalid or destroying scheduler");
	if (!rte_eth_dev_is_valid_port(port_id) || !rte_pmd_dpaa2_dev_is_dpaa2(port_id))
		return dpaa2_scheduler_error(ENODEV, "Port %u is not a DPAA2 port", port_id);
	if (priority >= sch_dev->dpcon_dev->num_priorities)
		return dpaa2_scheduler_error(EINVAL, "Scheduler priority %u exceeds maximum %u",
			priority, sch_dev->dpcon_dev->num_priorities - 1);
	if (sch_dev->port_queue_num == DPAA2_SCH_PORT_QUEUE_MAX_NUM) {
		return dpaa2_scheduler_error(ENOSPC, "Scheduler queue limit %u reached",
			DPAA2_SCH_PORT_QUEUE_MAX_NUM);
	}
	dev = &rte_eth_devices[port_id];
	priv = dev->data->dev_private;
	if (rxq_id >= dev->data->nb_rx_queues || !dev->data->rx_queues[rxq_id]) {
		return dpaa2_scheduler_error(EINVAL, "Port %u Rx queue %u is not configured",
			port_id, rxq_id);
	}
	rxq = priv->rx_vq[rxq_id];
	cfg = &priv->rx_queue_cfg[rxq_id];
	if (rxq->napi_dpcon || cfg->destination.type != DPNI_DEST_NONE) {
		return dpaa2_scheduler_error(EBUSY,
			"Port %u Rx queue %u already has a scheduling destination",
			port_id, rxq_id);
	}
	queue_conf.ev.priority = dpaa2_event_priority(priority,
		sch_dev->dpcon_dev->num_priorities, true);
	queue_conf.ev.sched_type = RTE_SCHED_TYPE_PARALLEL;
	ret = dpaa2_eth_scheduler_attach(dev, rxq_id, sch_dev->dpcon_dev, &queue_conf);
	if (ret)
		return ret;
	sch_dev->port_queue[sch_dev->port_queue_num] = rxq;
	sch_dev->port_queue_num++;
	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_dpaa2_scheduler_destroy, 26.11)
int
rte_dpaa2_scheduler_destroy(void *sch_handle)
{
	struct dpaa2_sch_dev *sch_dev = sch_handle;
	struct dpaa2_dpio_dev *dpio;
	uint32_t i;
	int ret;

	if (!sch_dev)
		return dpaa2_scheduler_error(EINVAL, "Invalid scheduler");
	sch_dev->destroying = true;
	for (i = 0; i < sch_dev->port_queue_num; i++) {
		if (sch_dev->port_queue[i]->eth_data->dev_started) {
			return dpaa2_scheduler_error(EBUSY, "Stop port %u before scheduler destroy",
				sch_dev->port_queue[i]->eth_data->port_id);
		}
	}
	dpio = sch_dev->dpio_dev;
	if (dpio && sch_dev->linked)
		qbman_swp_push_set(dpio->sw_portal, sch_dev->channel_index, 0);
	for (i = 0; i < RTE_MAX_LCORE; i++)
		dpaa2_scheduler_consume(sch_dev, i, NULL, UINT16_MAX);
	ret = dpaa2_scheduler_drain(sch_dev);
	if (ret)
		return ret;
	ret = rte_dpaa2_dpcon_stop(sch_dev->dpcon_dev);
	if (ret)
		return ret;
	sch_dev->started = false;
	if (dpio) {
		if (sch_dev->linked) {
			ret = dpio_remove_static_dequeue_channel(dpio->dpio, CMD_PRI_LOW,
				dpio->token, sch_dev->dpcon_dev->dpcon_id);
			if (ret) {
				return dpaa2_scheduler_error(ret < 0 ? -ret : EIO,
					"Failed(%d) to unlink scheduler DPCON %u from DPIO %d",
					ret, sch_dev->dpcon_dev->dpcon_id, dpio->hw_id);
			}
			sch_dev->linked = false;
		}
		dpaa2_scheduler_push_recv(sch_dev, NULL, UINT16_MAX);
	}
	for (i = 0; i < sch_dev->port_queue_num; i++) {
		if (!sch_dev->port_queue[i]->event_ctx.attached)
			continue;
		ret = dpaa2_eth_scheduler_detach(sch_dev->port_queue[i]);
		if (ret) {
			DPAA2_EVENTDEV_ERR("Failed(%d) to restore scheduler Rx queue", ret);
			return ret;
		}
	}
	if (dpio) {
		ret = rte_dpaa2_free_dpio_device(dpio);
		if (ret) {
			return dpaa2_scheduler_error(ret < 0 ? -ret : EIO,
				"Failed(%d) to release scheduler DPIO", ret);
		}
		sch_dev->dpio_dev = NULL;
	}
	for (i = 0; i < RTE_MAX_LCORE; i++)
		dpaa2_free_dq_storage(&sch_dev->q_storage[i]);
	rte_dpaa2_free_dpcon_dev(sch_dev->dpcon_dev);
	rte_free(sch_dev);
	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_dpaa2_scheduler_rx, 26.11)
uint16_t
rte_dpaa2_scheduler_rx(void *sch_handle, struct rte_mbuf **mbufs, uint16_t nb_pkts)
{
	struct dpaa2_sch_dev *sch_dev = sch_handle;
	struct queue_storage_info_t *storage;
	uint32_t lcore = rte_lcore_id(), count, received = 0;
	int ret;

	if (!sch_dev || !sch_dev->started || sch_dev->destroying ||
		lcore >= RTE_MAX_LCORE || (nb_pkts && !mbufs)) {
		dpaa2_scheduler_error(EINVAL,
			"Invalid scheduler Rx arguments or state: lcore %u, burst %u",
			lcore, nb_pkts);
		return 0;
	}
	if (!nb_pkts)
		return 0;
	if (sch_dev->sch_mode == RTE_DPAA2_SCH_PUSH)
		return dpaa2_scheduler_push_recv(sch_dev, mbufs, nb_pkts);
	storage = &sch_dev->q_storage[lcore];
	if (!storage->dq_storage[0]) {
		ret = dpaa2_alloc_dq_storage(storage);
		if (ret) {
			dpaa2_scheduler_error(ENOMEM,
				"Failed to allocate scheduler dequeue storage for lcore %u: %d",
				lcore, ret);
			return 0;
		}
	}
	if (!DPAA2_PER_LCORE_ETHRX_DPIO) {
		ret = dpaa2_affine_qbman_ethrx_swp();
		if (ret) {
			dpaa2_scheduler_error(-ret,
				"Failed to allocate scheduler Rx portal: %d", ret);
			return 0;
		}
	}
	count = RTE_MIN(nb_pkts, DPAA2_PER_LCORE_ETHRX_DPIO->max_pull_size);
	if (sch_dev->rx_lcore != LCORE_ID_ANY && sch_dev->rx_lcore != lcore) {
		received = dpaa2_scheduler_consume(sch_dev, sch_dev->rx_lcore, mbufs, count);
		if (sch_dev->q_storage[sch_dev->rx_lcore].active_dqs)
			return received;
	}
	sch_dev->rx_lcore = lcore;
	if (received < count) {
		if (!storage->active_dqs)
			dpaa2_scheduler_pull(sch_dev, storage, count - received);
		received += dpaa2_scheduler_consume(sch_dev, lcore, mbufs + received,
			count - received);
	}
	if (sch_dev->prefetch && !storage->active_dqs)
		dpaa2_scheduler_pull(sch_dev, storage, count);
	return received;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_dpaa2_scheduler_max_prio, 26.11)
uint16_t
rte_dpaa2_scheduler_max_prio(void *sch_handle)
{
	struct dpaa2_sch_dev *sch_dev = sch_handle;

	if (!sch_dev || sch_dev->destroying) {
		dpaa2_scheduler_error(EINVAL, "Invalid or destroying scheduler");
		return UINT16_MAX;
	}
	return sch_dev->dpcon_dev->num_priorities - 1;
}
