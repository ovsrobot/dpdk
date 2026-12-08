/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 Qualcomm Technologies, Inc.
 */

#ifndef _ETHQOS_H_
#define _ETHQOS_H_

#include <assert.h>
#include <stdint.h>

#include <rte_ether.h>
#include <rte_ethdev.h>
#include <ethdev_driver.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>

#include "ethqos_regs.h"

#define ETHQOS_MAX_Q			1

#define ETHQOS_DEFAULT_RING_SIZE	256
#define ETHQOS_MAX_RING_SIZE		1024	/* Linux DMA_MAX_RX/TX_SIZE */

/*
 * Descriptor overlay: raw 32-bit words, interpreted through the bit macros
 * in ethqos_regs.h, as the kernel driver does for the GMAC4 normal descriptor.
 * The hardware descriptor is 16 bytes. It is padded to a full cache line, and
 * the DMA is told to skip the padding with DSL, so that cache maintenance on
 * one descriptor never touches another.
 */
struct ethqos_desc {
	uint32_t des[4];
} __rte_aligned(ETHQOS_CACHE_LINE);

static_assert(sizeof(struct ethqos_desc) == ETHQOS_CACHE_LINE,
	      "one descriptor per cache line");

struct ethqos_tx_queue {
	struct ethqos_desc	*tx_ring;
	uint64_t		tx_ring_iova;
	struct rte_mbuf		**sw_ring;
	uint16_t		nb_desc;
	uint16_t		tx_tail;	/* next slot to fill */
	uint16_t		tx_free;	/* next slot to reclaim */
	uint16_t		port_id;
	void			*chan_base;	/* mac_base + DMA chan(0) offset */
	const struct rte_memzone *mz;
	uint64_t		tx_packets;
	uint64_t		tx_bytes;
	uint64_t		tx_errors;	/* TDES3 ES seen on reclaim */
};

struct ethqos_rx_queue {
	struct ethqos_desc	*rx_ring;
	uint64_t		rx_ring_iova;
	struct rte_mbuf		**sw_ring;
	uint16_t		nb_desc;
	uint16_t		rx_tail;	/* next slot to check */
	uint16_t		rx_refill;	/* next slot to refill */
	uint16_t		port_id;
	struct rte_eth_dev_data	*data;		/* rx_mbuf_alloc_failed */
	struct rte_mempool	*mb_pool;
	void			*chan_base;	/* mac_base + DMA chan(0) offset */
	const struct rte_memzone *mz;
	uint64_t		rx_packets;
	uint64_t		rx_bytes;
	uint64_t		rx_errors;
};

struct ethqos_priv {
	void			*mac_base;	/* resource[0]: MAC/MTL/DMA block */
	void			*rgmii_base;	/* resource[1]: RGMII IO macro (NULL if absent) */
	struct ethqos_chan_addrs chan_addrs;

	struct ethqos_tx_queue	*txq[ETHQOS_MAX_Q];
	struct ethqos_rx_queue	*rxq[ETHQOS_MAX_Q];

	struct rte_ether_addr	mac_addr;

	int			link_up;
	uint32_t		link_speed;
};

/* ethqos_rxtx.c */
uint16_t ethqos_rx_pkt_burst_nc(void *rxq, struct rte_mbuf **rx_pkts,
				uint16_t nb_pkts);
uint16_t ethqos_tx_pkt_burst_nc(void *txq, struct rte_mbuf **tx_pkts,
				uint16_t nb_pkts);

uint16_t ethqos_mdio_read(void *mac_base, uint16_t mdio_addr,
			  uint16_t phyreg);
void ethqos_mdio_write(void *mac_base, uint16_t mdio_addr,
		       uint16_t phyreg, uint16_t phydata);

#endif /* _ETHQOS_H_ */
