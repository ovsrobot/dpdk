/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#include <rte_eal.h>

#include "jmnd2.h"
#include "jmnd2_hwrm.h"
#include "jmnd2_stats.h"

#define JMND2_DEV_UMB_STATS_GROUP_CNT 512
#define JMND2_VALID_UMB_GROUP_ID(group_id)				\
	((group_id) < JMND2_DEV_UMB_STATS_GROUP_CNT)

/* UMB counters are read through the command channel, owned by the primary process. */
static inline bool
jmnd2_umb_stats_avail(const struct jmnd2_priv *hw)
{
	return rte_eal_process_type() == RTE_PROC_PRIMARY && hw->dev_umb_stats_enable &&
	       JMND2_VALID_UMB_GROUP_ID(hw->dev_umb_stats_group_id);
}

int
jmnd2_stats_get(struct rte_eth_dev *dev, struct rte_eth_stats *stats,
		struct eth_queue_stats *qstats)
{
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);
	unsigned int i;

	for (i = 0; i < dev->data->nb_tx_queues; i++) {
		struct jnet_queue *jq = dev->data->tx_queues[i];
		const struct jnet_tx *txq;

		if (jq == NULL)
			continue;
		txq = &jq->txq;

		stats->opackets += txq->stats.packets;
		stats->obytes += txq->stats.bytes;
		stats->oerrors += txq->stats.errors;

		if (qstats != NULL) {
			qstats[i].q_opackets = txq->stats.packets;
			qstats[i].q_obytes = txq->stats.bytes;
		}
	}

	for (i = 0; i < dev->data->nb_rx_queues; i++) {
		struct jnet_queue *jq = dev->data->rx_queues[i];
		const struct jnet_rx *rxq;

		if (jq == NULL)
			continue;
		rxq = &jq->rxq;

		stats->ipackets += rxq->stats.packets;
		stats->ibytes += rxq->stats.bytes;
		stats->ierrors += rxq->stats.errors;

		if (qstats != NULL) {
			qstats[i].q_ipackets = rxq->stats.packets;
			qstats[i].q_ibytes = rxq->stats.bytes;
		}
	}

	stats->rx_nombuf = dev->data->rx_mbuf_alloc_failed;

	if (jmnd2_umb_stats_avail(hw)) {
		struct jmnd_umb_stats umb_stats = { 0 };

		if (jmnd2_hwrm_get_port_umb_stats(hw, &umb_stats) == 0)
			stats->imissed = umb_stats.rx_drop_pkt;
	}

	return 0;
}

int
jmnd2_stats_reset(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *hw = JMND2_DEV_PRIVATE(dev->data->dev_private);
	uint16_t i;
	int ret = 0;

	for (i = 0; i < dev->data->nb_tx_queues; i++) {
		struct jnet_queue *jq = dev->data->tx_queues[i];
		struct jnet_tx *txq;

		if (jq == NULL)
			continue;
		txq = &jq->txq;
		txq->stats.packets = 0;
		txq->stats.bytes = 0;
		txq->stats.errors = 0;
	}

	for (i = 0; i < dev->data->nb_rx_queues; i++) {
		struct jnet_queue *jq = dev->data->rx_queues[i];
		struct jnet_rx *rxq;

		if (jq == NULL)
			continue;
		rxq = &jq->rxq;
		rxq->stats.packets = 0;
		rxq->stats.bytes = 0;
		rxq->stats.errors = 0;
	}

	if (jmnd2_umb_stats_avail(hw) &&
	    jmnd2_hwrm_clear_dev_umb_stats(hw) != 0)
		ret = -EIO;

	return ret;
}
