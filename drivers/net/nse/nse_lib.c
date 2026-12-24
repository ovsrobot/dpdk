/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <ethdev_driver.h>

#include "nse_type.h"
#include "nse_ethdev.h"
#include "nse_logs.h"
#include "nse_lib.h"

int nse_init_vsi_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	nse_init_lock(&pf->vsi_tracker_mutex);

	pf->next_nonvf_vsi = 0;
	pf->nonvf_vsi_region_size = pf->vsi_space_size;

	pf->vsi_tracker = rte_zmalloc(NULL,
				      nse_struct_size(pf->vsi_tracker, list,
						      pf->vsi_space_size), 0);
	if (!pf->vsi_tracker)
		goto err;

	pf->vsi_tracker->num_entries = pf->vsi_space_size;
	pf->vsi_tracker->end = pf->vsi_space_size;

	pf->vsi = rte_zmalloc(NULL, pf->vsi_space_size * sizeof(*pf->vsi), 0);
	if (!pf->vsi)
		goto err;

	return 0;

err:
	nse_clear_vsi_scheme(pf);
	return -ENOMEM;
}

void nse_clear_vsi_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	if (pf->vsi_tracker) {
		rte_free(pf->vsi_tracker);
		pf->vsi_tracker = NULL;
	}

	if (pf->vsi) {
		rte_free(pf->vsi);
		pf->vsi = NULL;
	}
}

int nse_init_lanq_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	nse_init_lock(&pf->lan_rxq_tracker_mutex);
	nse_init_lock(&pf->lan_txq_tracker_mutex);
	nse_init_lock(&pf->lan_txcq_tracker_mutex);

	pf->lan_rxq_tracker = rte_zmalloc(NULL,
					  nse_struct_size(pf->lan_rxq_tracker,
							  list,
							  pf->lan_rxq_space_size),
					  0);
	pf->lan_txq_tracker = rte_zmalloc(NULL,
					  nse_struct_size(pf->lan_txq_tracker,
							  list,
							  pf->lan_txq_space_size),
					  0);

	if (!pf->lan_rxq_tracker || !pf->lan_txq_tracker)
		goto err;

	pf->lan_rxq_tracker->num_entries = pf->lan_rxq_space_size;
	pf->lan_rxq_tracker->end = pf->lan_rxq_space_size;
	pf->lan_txq_tracker->num_entries = pf->lan_txq_space_size;
	pf->lan_txq_tracker->end = pf->lan_txq_space_size;

	if (pf->lan_txcq_space_valid && pf->sw_conf.lan_tx_use_cq) {
		pf->lan_txcq_tracker = rte_zmalloc(NULL,
						   nse_struct_size(pf->lan_txcq_tracker,
								   list,
								   pf->lan_txcq_space_size),
						   0);
		if (!pf->lan_txcq_tracker)
			goto err;

		pf->lan_txcq_tracker->num_entries = pf->lan_txcq_space_size;
		pf->lan_txcq_tracker->end = pf->lan_txcq_space_size;
	}

	return 0;

err:
	nse_clear_lanq_scheme(pf);
	return -ENOMEM;
}

void nse_clear_lanq_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	if (pf->lan_rxq_tracker) {
		rte_free(pf->lan_rxq_tracker);
		pf->lan_rxq_tracker = NULL;
	}

	if (pf->lan_txq_tracker) {
		rte_free(pf->lan_txq_tracker);
		pf->lan_txq_tracker = NULL;
	}

	if (pf->lan_txcq_tracker) {
		rte_free(pf->lan_txcq_tracker);
		pf->lan_txcq_tracker = NULL;
	}
}

int nse_init_rss_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	nse_init_lock(&pf->rss_lut_tracker_mutex);

	pf->rss_lut_tracker = rte_zmalloc(NULL,
					  nse_struct_size(pf->rss_lut_tracker,
							  list,
							  pf->rss_lut_size),
					  0);
	if (!pf->rss_lut_tracker)
		return -ENOMEM;

	pf->rss_lut_tracker->num_entries = pf->rss_lut_size;
	pf->rss_lut_tracker->end = pf->rss_lut_size;

	return 0;
}

void nse_clear_rss_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	if (pf->rss_lut_tracker) {
		rte_free(pf->rss_lut_tracker);
		pf->rss_lut_tracker = NULL;
	}
}

int nse_init_interrupt_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	nse_init_lock(&pf->irq_tracker_self_region_mutex);

	pf->irq_tracker_self_region = rte_zmalloc(NULL,
			nse_struct_size(pf->irq_tracker_self_region, list,
					pf->irq_space_size), 0);
	if (!pf->irq_tracker_self_region)
		return -ENOMEM;

	pf->irq_tracker_self_region->num_entries = pf->irq_space_size;
	pf->irq_tracker_self_region->end = pf->irq_space_size;
	pf->irq_tracker_self_region_size = pf->irq_space_size;

	return 0;
}

void nse_clear_interrupt_scheme(struct nse_pf *pf)
{
	nse_ftrace(nse_pf_hw(pf), NSE_DBG_SYS);

	if (pf->irq_tracker_self_region) {
		rte_free(pf->irq_tracker_self_region);
		pf->irq_tracker_self_region = NULL;
	}
}
