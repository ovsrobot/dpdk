/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_H_
#define _JMND2_H_

#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/queue.h>
#include <rte_bitops.h>
#include <rte_time.h>
#include <rte_pci.h>
#include <rte_io.h>
#include <ethdev_driver.h>

#include "jmnd2_cmd_api.h"
#include "jmnd2_common_core.h"
#include "jmnd2_common_priv.h"
#include "jmnd2_dev_cmds.h"
#include "jmnd2_rss.h"
#include "jmnd2_features.h"
#include "jmnd2_logs.h"
#include "jmnd2_common.h"

#define COMMON_CAP_TYPE 0x1
#define NET_CAP_TYPE 0x2
#define RDMA_CAP_TYPE 0x3
#define RESOURCE_CAP_TYPE 0x4

#define JMND2_MAX_UC_MAC_NUM 8
#define JMND2_MAX_MC_MAC_NUM 8

#define JMND2_SPEED_CAPA ( \
			 RTE_ETH_LINK_SPEED_200G | \
			 RTE_ETH_LINK_SPEED_100G | \
			 RTE_ETH_LINK_SPEED_25G)

#define JMND_FW_VERSION_LEN 32

#define JMND2_DEV_PRIVATE(priv) ((struct jmnd2_priv *)priv)

/* QSIZE: number of ring descs */
#define JMND2_MIN_QSIZE 64
#define JMND2_MAX_QSIZE 8192
#define JMND2_QSIZE_ALIGN 2

#define JMND2_NUM_VLANS 2
#define JMND2_PKT_OVERHEAD_MAX (RTE_ETHER_HDR_LEN + RTE_VLAN_HLEN * JMND2_NUM_VLANS)

#define JMND2_MRU_MAX 10240
#define JMND2_MRU(mtu)\
			((mtu) + JMND2_PKT_OVERHEAD_MAX)

#define JMND2_MTU_MAX (JMND2_MRU_MAX - JMND2_PKT_OVERHEAD_MAX)
#define JMND2_MAX_PKT_LEN JMND2_MRU_MAX
#define JMND2_MIN_RX_BUFSIZE 256
#define JMND2_MAX_SFI_NUM 4096

#define JMND2_STARTUP 0
#define JMND2_FEATURE_OK 1
#define JMND2_DEV_OK 2

union jnet_doorbell {
	uint32_t doorbell;
	struct {
		uint32_t index : 16;
		uint32_t vqn : 11;
		uint32_t debug_trace : 1;
		uint32_t type : 4;
	} field;
};

union jnet_evt_doorbell {
	uint16_t doorbell;
	struct {
		uint8_t credits;
		uint8_t qid;
	} field;
};

struct jnet_stats {
	uint64_t packets;
	uint64_t bytes;
	uint64_t errors;
	uint64_t multicast;
	uint64_t broadcast;
	uint64_t size_bins[8];
	uint64_t events;
	uint64_t err_events;
	uint64_t err_event_type;
	uint64_t drop_counter_stats;
	uint64_t max_drop_counter_stats;
	uint64_t cq_wrap_stats;
};

struct jnet_tx {
	uint8_t tx_deferred_start;
	uint16_t queue_id; /**< DPDK queue index. */
	uint16_t port_id; /**< Device port identifier. */
	uint16_t next_buf_id;
	uint16_t tx_free_thresh;
	uint64_t offloads;
	/* Statistics */
	struct jnet_stats stats;
	const struct rte_memzone *mz; /**< mem zone to populate TX ring. */
	const struct rte_memzone *mz_cq;
	rte_iova_t txq_ring_mem_iova;
	rte_iova_t cq_ring_mem_iova;
	void *txq_ring_addr;
	void *cq_ring_addr;
};

struct jnet_rx {
	struct rte_mempool *mpool; /**< mempool for mbuf allocation */
	uint8_t rx_deferred_start;
	uint8_t rx_offset_padding;
	uint16_t queue_id; /**< DPDK queue index. */
	uint16_t port_id; /**< Device port identifier. */
	uint16_t next_buf_id;
	uint16_t rx_free_thresh;
	struct rte_mbuf			fake_mbuf;
	/* reserve num for eq, installed buffer des equal to que_nentries subtract evt_rsv*/
	uint16_t evt_rsv;
	/* Statistics */
	struct jnet_stats stats;
	const struct rte_memzone *mz; /**< mem zone to populate RX ring. */
	const struct rte_memzone *mz_cq;
	rte_iova_t rxq_ring_mem_iova;
	rte_iova_t cq_ring_mem_iova;
	void *rxq_ring_addr;
	void *cq_ring_addr;
};

struct que_desc_extra {
	void *cookie;
};

struct jmnd2_priv;

#define JMND2_CQ_WRAP_CNT 1
struct __rte_cache_aligned jnet_queue {
	uint8_t swq_started;/*0: stopped, 1: started*/
	uint8_t last_evt_seq;
	uint16_t queue_index;
	uint16_t que_nentries;
	uint16_t cq_cons_idx;
	uint16_t cq_nentries;
	uint16_t que_free_cnt;
	uint16_t que_avail_idx;
	uint16_t que_ring_size;
	uint16_t cq_wrap_cnt;
	uint32_t que_ring_mem_size;
	uint32_t cq_ring_mem_size;
	uint32_t mbuf_addr_offset;
	uint16_t cq_doorbell_idx;
	uint16_t cq_cons_buf_idx;
	union {
		struct jnet_rx rxq;
		struct jnet_tx txq;
	};
	rte_iova_t que_ring_mem;
	uint32_t *doorbell_addr;
	struct jmnd2_priv *hw;
	alignas(RTE_CACHE_LINE_SIZE) struct que_desc_extra que_descx[];
};

struct jmnd2_cmd_transport_mem {
	void *cmd_in_mem;
	void *cmd_out_mem;
};

#define JMND2_VPORT_RX_PROMISC			RTE_BIT32(0)
#define JMND2_VPORT_RX_ALLMULTI			RTE_BIT32(1)
#define JMND2_VPORT_RX_BCAST			RTE_BIT32(2)
#define JMND2_VPORT_RX_UCAST			RTE_BIT32(3)
#define JMND2_VPORT_RX_MCAST			RTE_BIT32(4)
#define JMND2_VPORT_VF				RTE_BIT32(0)
#define JMND2_VPORT_TRUSTED_VF_EN		RTE_BIT32(1)

struct jmnd2_vport_info {
	uint16_t rx_flag;
	uint16_t attr_flag;
	uint32_t uc_num;
	uint32_t mc_num;
	struct rte_ether_addr *uc_addrs;

	struct rte_ether_addr *mc_addrs;
};

struct jmnd2_vport_mc_batch_data {
	uint32_t add_num;
	uint32_t del_num;
	uint32_t retain_num;
	struct rte_ether_addr *mc_retain;
	struct rte_ether_addr *mc_add;
	struct rte_ether_addr *mc_del;
};

struct jmnd2_cmd_chnl {
	struct jmnd_cmd_channel *adminq;
	struct jmnd_cmd_channel *cmdp;
	const struct rte_memzone *entry_base;
	uint8_t adminq_valid;
	uint8_t cmdp_valid;
};

struct jmnd2_init_info {
	struct jmnd_public_data *pub_data;
};

struct jmnd2_priv {
	struct {
		void *bar_addr[PCI_MAX_BAR_NUM];
		struct jmnd_p_cfg cfg;
		struct jmnd2_features features;
		struct jmnd2_cmd_chnl cmd_chnl;
		uint8_t dev_type;
		uint16_t device_id;
		uint16_t vendor_id;
		uint16_t fw_ver_major;
		uint16_t fw_ver_minor;
		uint16_t fw_revision;
		uint16_t max_queue_size;
		struct jmnd2_cmd_transport_mem cmd_mem;
		struct jmnd_public_data *pub_data;
		struct jmnd2_features fs_cap;
	};
	uint16_t subsystem_vendor_id;
	uint16_t subsystem_device_id;
	uint8_t revision_id;
	uint16_t max_queue_pairs;
	uint16_t started;
	/* Device properties. */
	uint8_t link_status;
	/* The configuration info of RSS */
	struct jmnd2_rss_info rss_info;
	struct jmnd2_vport_info vport_info;

	bool mtu_inited;
	uint16_t cur_mtu;
	bool dev_umb_stats_enable;
	uint16_t dev_umb_stats_group_id;
	uint8_t last_event_path_seq;
	uint8_t msix_en; /* MSI-X enable bit of the MSI-X capability */
	/*
	 * App management thread and jmnd2 interrupt handler thread
	 * both can change device state, this lock is meant to avoid
	 * such a contention.
	 */
	rte_spinlock_t state_lock;
	bool lsc_intr_enabled;
	uint32_t dev_port;			/* Device port number */
	uint32_t priv_port;			/* priv code for vnet or jmnd*/
	struct jmnd_dev_attr dev_attr;
};

#define JMND2_PF(vport)		(!((vport)->attr_flag & JMND2_VPORT_VF))
#define JMND2_VF(vport)		((vport)->attr_flag & JMND2_VPORT_VF)
#define JMND2_VF_IS_TRUSTED(vport)	((vport)->attr_flag & JMND2_VPORT_TRUSTED_VF_EN)

enum { JNET_RQ = 0, JNET_TQ = 1 };

static inline int
jnet_get_queue_type(uint16_t vq_idx)
{
	if (vq_idx % 2 == 0)
		return JNET_RQ;
	else
		return JNET_TQ;
}

static inline struct jnet_queue *
jmnd2_get_jnet_queue(const struct rte_eth_dev *dev, uint16_t queue_idx)
{
	if (queue_idx % 2 == 0)
		return dev->data->rx_queues[queue_idx / 2];
	else
		return dev->data->tx_queues[queue_idx / 2];
}

#define JNET_QUEUE_MAX_NAME_SZ 64
#define JNET_SQ_BD_SZ 16
#define JNET_SCQ_BD_SZ 16
#define JNET_RQ_BD_SZ 16
#define JNET_RCQ_BD_SZ 32
#define JNET_EQ_SIZE 8 /* must be even */
#define JNET_HW_BD_BASESIZE 16
#define JNET_QUEUE_ADDR_ALIGN 4096

#define JMND2_MBUF_ADDR(mbuf_addr, jq)   \
	((uint64_t)(*(uintptr_t *)((uintptr_t)(mbuf_addr) + (jq)->mbuf_addr_offset)))

#define JMND2_MBUF_DATA_DMA_ADDR(_mbuf, vq)  \
	({                                          \
		typeof(_mbuf) _tmp_mbuf = (_mbuf);      \
		JMND2_MBUF_ADDR(_tmp_mbuf, vq) + (_tmp_mbuf)->data_off; \
	})

#define jnet_rxq_to_que(rxq_p) container_of(rxq_p, struct jnet_queue, rxq)
#define jnet_txq_to_que(txq_p) container_of(txq_p, struct jnet_queue, txq)

#define JMND_TX_DIR 0
#define JMND_RX_DIR 1
#define JMND_DOORBELL_RQ 0
#define JMND_DOORBELL_SQ 1
#define JMND_DOORBELL_RX_CQ 2
#define JMND_DOORBELL_TX_CQ 3

static inline void
jnet_doorbell_rq(struct jnet_queue *jq)
{
	union jnet_doorbell db = {0};

	db.field.type = JMND_DOORBELL_RQ;
	db.field.index = jq->que_avail_idx;
	db.field.vqn = jq->queue_index;

	rte_write32(db.doorbell, jq->doorbell_addr);
}

static inline void
jnet_doorbell_sq(struct jnet_queue *jq)
{
	union jnet_doorbell db = {0};

	db.field.type = JMND_DOORBELL_SQ;
	db.field.index = jq->que_avail_idx;
	db.field.vqn = jq->queue_index;
	rte_write32(db.doorbell, jq->doorbell_addr);
}

static inline void
jnet_doorbell_evtq(struct jnet_queue *jq, const uint8_t credits)
{
	struct jmnd2_priv *hw = jq->hw;
	union jnet_evt_doorbell db;
	uint16_t *addr = &hw->cfg.p_common_cfg_space->event_credit_doorbell;

	db.field.qid = jq->queue_index;
	db.field.credits = credits;

	rte_write16(db.doorbell, addr);
}

static inline int
jnet_queue_full(const struct jnet_queue *jq)
{
	return jq->que_free_cnt == 0;
}

static inline bool
jmnd2_mru_is_invalid(struct rte_eth_dev *eth_dev, uint32_t mru)
{
	uint16_t i;
	struct jnet_queue *jq;

	for (i = 0; i < eth_dev->data->nb_rx_queues; i++) {
		jq = eth_dev->data->rx_queues[i];
		if (jq == NULL || jq->rxq.mpool == NULL)
			continue;

		if (mru > (uint32_t)(rte_pktmbuf_data_room_size(jq->rxq.mpool) -
				     RTE_PKTMBUF_HEADROOM))
			return true;
	}

	return false;
}

static inline void
jmnd2_stats_updated(struct jnet_stats *stats, struct rte_mbuf *mbuf)
{
	uint32_t s = mbuf->pkt_len;
	const struct rte_ether_addr *const ea =
		rte_pktmbuf_mtod(mbuf, const struct rte_ether_addr *);

	stats->bytes += s;

	if (s >= 1024)
		stats->size_bins[6 + (s > 1518)]++;
	else if (s <= 64)
		stats->size_bins[s >> 6]++;
	else
		stats->size_bins[32UL - rte_clz32(s) - 5]++;

	RTE_BUILD_BUG_ON(offsetof(struct jnet_stats, broadcast) !=
			 offsetof(struct jnet_stats, multicast) + sizeof(uint64_t));
	if (unlikely(rte_is_multicast_ether_addr(ea)))
		(&stats->multicast)[rte_is_broadcast_ether_addr(ea)]++;
}

#endif
