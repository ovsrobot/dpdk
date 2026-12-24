/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_ETHDEV_H_
#define _NSE_ETHDEV_H_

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
};

static inline struct nse_adapter *
nse_dev_adapter(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = dev->data->dev_private;

	return ad;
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

#endif /* _NSE_ETHDEV_H_ */
