/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(C) 2019 Marvell International Ltd.
 * Copyright 2026 NXP
 */

#ifndef __L3FWD_EVENTDEV_H__
#define __L3FWD_EVENTDEV_H__

#include <rte_common.h>
#include <rte_lcore.h>
#include <rte_service.h>
#include <rte_spinlock.h>

#ifdef RTE_LIB_EVENTDEV
#include <rte_eventdev.h>
#include <rte_event_eth_rx_adapter.h>
#include <rte_event_eth_tx_adapter.h>

#include "l3fwd.h"
#include "eventdev_common.h"

#define L3FWD_EVENT_SINGLE     0x1
#define L3FWD_EVENT_BURST      0x2
#define L3FWD_EVENT_TX_DIRECT  0x4
#define L3FWD_EVENT_TX_ENQ     0x8

typedef int (*event_loop_cb)(void *);

struct l3fwd_event_resources {
	struct eventdev_common common;
	event_loop_cb lpm_event_loop;
	event_loop_cb em_event_loop;
	event_loop_cb fib_event_loop;
	struct rte_mempool *(*pkt_pool)[NB_SOCKETS];
	struct rte_mempool **vec_pool;
	uint32_t port_mask;
	uint8_t per_port_pool;
	uint8_t sched_type;
	uint8_t enabled;
	uint8_t vector_enabled;
	uint16_t eth_rx_queues;
	uint16_t vector_size;
	uint64_t vector_tmo_ns;
};

static inline struct eventdev_common_config
l3fwd_event_config(struct l3fwd_event_resources *rsrc)
{
	return (struct eventdev_common_config) {
		.vector = {
			.pools = rsrc->vec_pool,
			.timeout_ns = rsrc->vector_tmo_ns,
			.size = rsrc->vector_size,
			.enabled = rsrc->vector_enabled && !rsrc->common.tx_mode_q,
			.per_port_pool = rsrc->per_port_pool,
		},
		.port_mask = rsrc->port_mask,
		.adapter_alloc_error = "Failed to allocate memory for Rx adapter\n",
		.num_workers = rte_lcore_count() -
			(rsrc->common.tx_mode_q ? rte_service_lcore_count() : 0),
		.sched_type = rsrc->sched_type,
	};
}

#if defined(RTE_ARCH_X86)
#include "l3fwd_sse.h"
#elif defined __ARM_NEON
#include "l3fwd_neon.h"
#elif defined(RTE_ARCH_PPC_64)
#include "l3fwd_altivec.h"
#else
static inline uint16_t
process_dst_port(uint16_t *dst_ports, uint16_t nb_elem)
{
	int i;

	for (i = 0; i < nb_elem; i++) {
		if (dst_ports[i] != dst_ports[0])
			return BAD_PORT;
	}

	return dst_ports[0];
}
#endif

static inline uint16_t
filter_bad_packets(struct rte_mbuf **mbufs, uint16_t *dst_port,
		   uint16_t nb_pkts)
{
	uint16_t *des_pos, free = 0;
	struct rte_mbuf **pos;
	int i;

	/* Filter out and free bad packets */
	for (i = 0; i < nb_pkts; i++) {
		if (dst_port[i] == BAD_PORT) {
			rte_pktmbuf_free(mbufs[i]);
			if (!free) {
				pos = &mbufs[i];
				des_pos = &dst_port[i];
			}
			free++;
			continue;
		}

		if (free) {
			*pos = mbufs[i];
			pos++;
			*des_pos = dst_port[i];
			des_pos++;
		}
	}

	return nb_pkts - free;
}

static inline void
process_event_vector(struct rte_event_vector *vec, uint16_t *dst_port)
{
	uint16_t port, i;

	vec->nb_elem = filter_bad_packets(vec->mbufs, dst_port, vec->nb_elem);
	/* Verify destination array */
	port = process_dst_port(dst_port, vec->nb_elem);
	if (port == BAD_PORT) {
		vec->attr_valid = 0;
		for (i = 0; i < vec->nb_elem; i++) {
			vec->mbufs[i]->port = dst_port[i];
			rte_event_eth_tx_adapter_txq_set(vec->mbufs[i], 0);
		}
	} else {
		vec->attr_valid = 1;
		vec->port = port;
		vec->queue = 0;
	}
}

struct l3fwd_event_resources *l3fwd_get_eventdev_rsrc(void);
void l3fwd_event_resource_setup(struct rte_eth_conf *port_conf);
#endif /* RTE_LIB_EVENTDEV */
#endif /* __L3FWD_EVENTDEV_H__ */
