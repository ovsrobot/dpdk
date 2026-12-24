/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_VSI_VLAN_H_
#define _NSE_VSI_VLAN_H_

struct nse_vsi;
struct nse_vlan;

struct nse_vsi_vlan_ops {
	int (*add_vlan)(struct nse_vsi *vsi, struct nse_vlan *vlan);
	int (*del_vlan)(struct nse_vsi *vsi, struct nse_vlan *vlan);
	int (*ena_stripping)(struct nse_vsi *vsi, const u16 tpid);
	int (*dis_stripping)(struct nse_vsi *vsi);
	int (*ena_insertion)(struct nse_vsi *vsi, const u16 tpid);
	int (*dis_insertion)(struct nse_vsi *vsi);
	int (*ena_rx_filtering)(struct nse_vsi *vsi);
	int (*dis_rx_filtering)(struct nse_vsi *vsi);
	int (*ena_tx_filtering)(struct nse_vsi *vsi);
	int (*dis_tx_filtering)(struct nse_vsi *vsi);
	int (*set_port_vlan)(struct nse_vsi *vsi, struct nse_vlan *vlan);
};

void nse_vsi_init_vlan_ops(struct nse_vsi *vsi);
struct nse_vsi_vlan_ops *nse_get_compat_vsi_vlan_ops(struct nse_vsi *vsi);

bool nse_validate_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan);

int nse_vsi_add_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan);
int nse_vsi_del_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan);

int nse_vsi_ena_inner_stripping(struct nse_vsi *vsi, u16 tpid);
int nse_vsi_dis_inner_stripping(struct nse_vsi *vsi);
int nse_vsi_ena_inner_insertion(struct nse_vsi *vsi, u16 tpid);
int nse_vsi_dis_inner_insertion(struct nse_vsi *vsi);

int nse_vsi_ena_rx_vlan_filtering(struct nse_vsi *vsi);
int nse_vsi_dis_rx_vlan_filtering(struct nse_vsi *vsi);
int nse_vsi_ena_tx_vlan_filtering(struct nse_vsi *vsi);
int nse_vsi_dis_tx_vlan_filtering(struct nse_vsi *vsi);

int nse_vsi_ena_outer_stripping(struct nse_vsi *vsi, u16 tpid);
int nse_vsi_dis_outer_stripping(struct nse_vsi *vsi);
int nse_vsi_ena_outer_insertion(struct nse_vsi *vsi, u16 tpid);
int nse_vsi_dis_outer_insertion(struct nse_vsi *vsi);
int nse_vsi_set_outer_port_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan);
int __nse_vsi_set_outer_port_vlan(struct nse_vsi *vsi, u16 vlan_info, u16 tpid);

#endif /* _NSE_VSI_VLAN_H_ */
