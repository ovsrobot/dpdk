/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_LIB_H_
#define _NSE_LIB_H_

int nse_init_vsi_scheme(struct nse_pf *pf);
void nse_clear_vsi_scheme(struct nse_pf *pf);
int nse_init_lanq_scheme(struct nse_pf *pf);
void nse_clear_lanq_scheme(struct nse_pf *pf);
int nse_init_rss_scheme(struct nse_pf *pf);
void nse_clear_rss_scheme(struct nse_pf *pf);
int nse_init_interrupt_scheme(struct nse_pf *pf);
void nse_clear_interrupt_scheme(struct nse_pf *pf);

#endif /* !_NSE_LIB_H_ */
