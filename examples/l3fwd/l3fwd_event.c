/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(C) 2019 Marvell International Ltd.
 * Copyright 2026 NXP
 */

#ifdef RTE_LIB_EVENTDEV
#include <stdbool.h>
#include <getopt.h>

#include <rte_malloc.h>

#include "l3fwd.h"
#include "l3fwd_event.h"

struct l3fwd_event_resources *
l3fwd_get_eventdev_rsrc(void)
{
	static struct l3fwd_event_resources *rsrc;

	if (rsrc != NULL)
		return rsrc;

	rsrc = rte_zmalloc("l3fwd", sizeof(struct l3fwd_event_resources), 0);
	if (rsrc != NULL) {
		rsrc->sched_type = RTE_SCHED_TYPE_ATOMIC;
		rsrc->eth_rx_queues = 1;
		return rsrc;
	}

	rte_exit(EXIT_FAILURE, "Unable to allocate memory for eventdev cfg\n");

	return NULL;
}

static const main_loop_cb event_loop[L3FWD_LOOKUP_MAX][2][2][2] = {
	[L3FWD_LOOKUP_LPM][0][0][0] = lpm_event_main_loop_tx_d,
	[L3FWD_LOOKUP_LPM][0][0][1] = lpm_event_main_loop_tx_d_burst,
	[L3FWD_LOOKUP_LPM][0][1][0] = lpm_event_main_loop_tx_q,
	[L3FWD_LOOKUP_LPM][0][1][1] = lpm_event_main_loop_tx_q_burst,
	[L3FWD_LOOKUP_LPM][1][0][0] = lpm_event_main_loop_tx_d_vector,
	[L3FWD_LOOKUP_LPM][1][0][1] = lpm_event_main_loop_tx_d_burst_vector,
	[L3FWD_LOOKUP_LPM][1][1][0] = lpm_event_main_loop_tx_q_vector,
	[L3FWD_LOOKUP_LPM][1][1][1] = lpm_event_main_loop_tx_q_burst_vector,

	[L3FWD_LOOKUP_EM][0][0][0] = em_event_main_loop_tx_d,
	[L3FWD_LOOKUP_EM][0][0][1] = em_event_main_loop_tx_d_burst,
	[L3FWD_LOOKUP_EM][0][1][0] = em_event_main_loop_tx_q,
	[L3FWD_LOOKUP_EM][0][1][1] = em_event_main_loop_tx_q_burst,
	[L3FWD_LOOKUP_EM][1][0][0] = em_event_main_loop_tx_d_vector,
	[L3FWD_LOOKUP_EM][1][0][1] = em_event_main_loop_tx_d_burst_vector,
	[L3FWD_LOOKUP_EM][1][1][0] = em_event_main_loop_tx_q_vector,
	[L3FWD_LOOKUP_EM][1][1][1] = em_event_main_loop_tx_q_burst_vector,

	[L3FWD_LOOKUP_FIB][0][0][0] = fib_event_main_loop_tx_d,
	[L3FWD_LOOKUP_FIB][0][0][1] = fib_event_main_loop_tx_d_burst,
	[L3FWD_LOOKUP_FIB][0][1][0] = fib_event_main_loop_tx_q,
	[L3FWD_LOOKUP_FIB][0][1][1] = fib_event_main_loop_tx_q_burst,
	[L3FWD_LOOKUP_FIB][1][0][0] = fib_event_main_loop_tx_d_vector,
	[L3FWD_LOOKUP_FIB][1][0][1] = fib_event_main_loop_tx_d_burst_vector,
	[L3FWD_LOOKUP_FIB][1][1][0] = fib_event_main_loop_tx_q_vector,
	[L3FWD_LOOKUP_FIB][1][1][1] = fib_event_main_loop_tx_q_burst_vector,
};

void
l3fwd_event_resource_setup(struct rte_mempool **vector_pool,
	int per_port_pool, enum L3FWD_LOOKUP_MODE lookup_mode,
	main_loop_cb *main_loop)
{
	struct l3fwd_event_resources *evt_rsrc = l3fwd_get_eventdev_rsrc();
	struct eventdev_common_config config;
	uint8_t vector_en, tx_mode_q, has_burst;
	int ret;

	if (!evt_rsrc->enabled)
		return;

	memset(&config, 0, sizeof(struct eventdev_common_config));
	config.vector.pools = vector_pool;
	config.vector.timeout_ns = evt_rsrc->vector_tmo_ns;
	config.vector.size = evt_rsrc->vector_size;
	config.vector.enabled = evt_rsrc->vector_enabled && !evt_rsrc->common.tx_mode_q;
	config.vector.per_port_pool = per_port_pool;
	config.dequeue_timeout_ns = evt_rsrc->dequeue_timeout_ns;
	config.port_mask = enabled_port_mask,
	config.adapter_alloc_error = "Failed to allocate memory for Rx adapter\n",
	config.num_workers = rte_lcore_count() -
		(evt_rsrc->common.tx_mode_q ? rte_service_lcore_count() : 0),
	config.sched_type = evt_rsrc->sched_type,

	ret = eventdev_common_resource_setup(&evt_rsrc->common, &config);
	if (ret < 0)
		rte_exit(EXIT_FAILURE, "Error in starting eventdev");
	vector_en = evt_rsrc->vector_enabled;
	tx_mode_q = evt_rsrc->common.tx_mode_q;
	has_burst = evt_rsrc->common.has_burst;
	if (vector_en >= 2 || tx_mode_q >= 2 || has_burst >= 2 ||
		lookup_mode >= L3FWD_LOOKUP_MAX)
		rte_exit(EXIT_FAILURE, "Error in select main loop");

	*main_loop = event_loop[lookup_mode][vector_en][tx_mode_q][has_burst];
	if (!(*main_loop)) {
		rte_exit(EXIT_FAILURE, "event_loop[%d][%d][%d][%d] not defined",
			lookup_mode, vector_en, tx_mode_q, has_burst);
	}
}
#endif /* RTE_LIB_EVENTDEV */
