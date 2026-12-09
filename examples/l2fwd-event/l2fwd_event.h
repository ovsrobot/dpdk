/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(C) 2019 Marvell International Ltd.
 * Copyright 2026 NXP
 */

#ifndef __L2FWD_EVENT_H__
#define __L2FWD_EVENT_H__

#include <rte_common.h>
#include <rte_event_eth_rx_adapter.h>
#include <rte_event_eth_tx_adapter.h>
#include <rte_mbuf.h>
#include <rte_service.h>
#include <rte_spinlock.h>

#include "l2fwd_common.h"
#include "eventdev_common.h"

typedef void (*event_loop_cb)(struct l2fwd_resources *rsrc);

static inline struct eventdev_common_config
l2fwd_event_config(struct l2fwd_resources *rsrc)
{
	struct eventdev_common *evt = rsrc->evt_rsrc;

	return (struct eventdev_common_config) {
		.vector = {
			.pools = &rsrc->evt_vec_pool,
			.timeout_ns = rsrc->evt_vec.timeout_ns,
			.size = rsrc->evt_vec.size,
			.enabled = rsrc->evt_vec.enabled,
		},
		.port_mask = rsrc->enabled_port_mask,
		.dequeue_timeout_ns = rsrc->dequeue_timeout_ns,
		.adapter_alloc_error = "Failed to allocate memery for Rx adapter\n",
		.num_workers = rte_lcore_count() - 1 -
			(evt->tx_mode_q ? rte_service_lcore_count() : 0),
		.sched_type = rsrc->sched_type,
	};
}

void l2fwd_event_resource_setup(struct l2fwd_resources *rsrc);
void l2fwd_event_service_setup(struct l2fwd_resources *rsrc);

#endif /* __L2FWD_EVENT_H__ */
