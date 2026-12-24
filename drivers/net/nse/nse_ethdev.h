/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_ETHDEV_H_
#define _NSE_ETHDEV_H_

#define NSE_BUF_SIZE_MIN		1024

#define NSE_MAX_INTR_QUEUE_NUM		256

#define NSE_MISC_VEC_ID			RTE_INTR_VEC_ZERO_OFFSET

#define NSE_ITR_INTERVAL_MAX_USEC	8190
#define NSE_ITR_INTERVAL_20K		50
#define NSE_ITR_INTERVAL_DEFAULT	NSE_ITR_INTERVAL_20K

static inline uint16_t
nse_calc_itr_interval(int16_t interval_in_us)
{
	if (interval_in_us > NSE_ITR_INTERVAL_MAX_USEC)
		interval_in_us = NSE_ITR_INTERVAL_DEFAULT;

	/* Convert to hardware count, as writing each 1 represents 2 us */
	return interval_in_us / 2;
}

#define NSE_DEFAULT_RX_FREE_THRESH	32
#define NSE_DEFAULT_RX_PTHRESH		8
#define NSE_DEFAULT_RX_HTHRESH		8
#define NSE_DEFAULT_RX_WTHRESH		0

#define NSE_DEFAULT_TX_FREE_THRESH	32
#define NSE_DEFAULT_TX_PTHRESH		32
#define NSE_DEFAULT_TX_HTHRESH		0
#define NSE_DEFAULT_TX_WTHRESH		0
#define NSE_DEFAULT_TX_RSBIT_THRESH	32

#define NSE_RSS_OFFLOAD_ALL ( \
	RTE_ETH_RSS_IPV4 | \
	RTE_ETH_RSS_FRAG_IPV4 | \
	RTE_ETH_RSS_NONFRAG_IPV4_TCP | \
	RTE_ETH_RSS_NONFRAG_IPV4_UDP | \
	RTE_ETH_RSS_NONFRAG_IPV4_SCTP | \
	RTE_ETH_RSS_NONFRAG_IPV4_OTHER | \
	RTE_ETH_RSS_IPV6 | \
	RTE_ETH_RSS_FRAG_IPV6 | \
	RTE_ETH_RSS_NONFRAG_IPV6_TCP | \
	RTE_ETH_RSS_NONFRAG_IPV6_UDP | \
	RTE_ETH_RSS_NONFRAG_IPV6_SCTP | \
	RTE_ETH_RSS_NONFRAG_IPV6_OTHER)

#define NSE_ETH_RSS_IPV4 ( \
	RTE_ETH_RSS_IPV4 | \
	RTE_ETH_RSS_FRAG_IPV4 | \
	RTE_ETH_RSS_NONFRAG_IPV4_OTHER)

#define NSE_ETH_RSS_IPV6 ( \
	RTE_ETH_RSS_IPV6 | \
	RTE_ETH_RSS_FRAG_IPV6 | \
	RTE_ETH_RSS_NONFRAG_IPV6_OTHER)

/* Maximum L2 overhead supported by the device, including two VLAN tags. */
#define NSE_ETH_OVERHEAD \
	(RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN + RTE_VLAN_HLEN * 2)

struct nse_adapter_init_param {
	bool in_probe_first;
};

/**
 * Structure to store private data for each PF/VF instance.
 */
struct nse_adapter {
	/* Common for both PF and VF */
	struct nse_hw hw;
	struct nse_pf pf;
	struct rte_eth_dev *eth_dev;
	struct rte_pci_device *pci_dev;

	bool rx_bulk_alloc_allowed;
	bool tx_simple_allowed;
};

static inline struct nse_adapter *
nse_dev_adapter(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = dev->data->dev_private;

	return ad;
}

static inline struct nse_pf *
nse_dev_pf(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct nse_pf *pf = &ad->pf;

	return pf;
}

static inline struct nse_hw *
nse_dev_hw(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = nse_dev_adapter(dev);
	struct nse_hw *hw = &ad->hw;

	return hw;
}

static inline struct nse_hw *
nse_pf_hw(struct nse_pf *pf)
{
	struct nse_adapter *ad = pf->adapter;
	struct nse_hw *hw = &ad->hw;

	return hw;
}

#define NSE_MAIN_VSI_NUM_MACADDR_MAX		64

void nse_set_no_poll(struct nse_hw *hw, bool link_change);

int nse_atomic_write_link_status(struct rte_eth_dev *dev,
				 struct rte_eth_link *link);

#define NSE_SERVICE_TIMER_PERIOD	2000000	/* usec, 2 sec */
#define NSE_SERVICE_TASK_PERIOD		10	/* 10 usec, very soon */

int nse_service_task_schedule(struct nse_pf *pf);
int nse_service_task_restart(struct nse_pf *pf);
void nse_service_task_stop(struct nse_pf *pf);

void nse_pf_enable_irq0(struct nse_pf *pf);
void nse_pf_disable_irq0(struct nse_pf *pf);

void nse_update_pf_stats(struct nse_pf *pf);

int nse_dev_configure(struct rte_eth_dev *dev);
int nse_dev_start(struct rte_eth_dev *dev);
int nse_dev_stop(struct rte_eth_dev *dev);

int nse_dev_event_handler_init(void);
void nse_dev_event_handler_fini(void);
void nse_dev_event_post(struct rte_eth_dev *dev,
			enum rte_eth_event_type event,
			void *param, size_t param_alloc_size);

static inline void
nse_stat_update(u64 new_data, u8 width, bool prev_stat_loaded,
		u64 *prev_stat, u64 *cur_stat)
{
	u64 mask = (width >= 64) ? UINT64_MAX : (BIT_ULL(width) - 1);

	new_data &= mask;

	if (!prev_stat_loaded) {
		*prev_stat = new_data;
		return;
	}

	/* Calculate the wrapped difference between the new and old values. */
	*cur_stat += (new_data - *prev_stat) & mask;

	/* Update the previously stored value to prepare for next read */
	*prev_stat = new_data;
}

#endif /* _NSE_ETHDEV_H_ */
