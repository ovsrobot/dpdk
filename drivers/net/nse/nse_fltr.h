/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_FLTR_H_
#define _NSE_FLTR_H_

int
nse_fltr_add_mac(struct nse_vsi *vsi, const u8 *mac,
		 enum nse_sw_fwd_act_type act_type);
int
nse_fltr_add_mac_and_broadcast(struct nse_vsi *vsi, const u8 *mac,
			       enum nse_sw_fwd_act_type act_type);
int
nse_fltr_add_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan);
int
nse_fltr_add_mac_vlan(struct nse_vsi *vsi, const u8 *mac, u16 vlan_id,
		      enum nse_sw_fwd_act_type act_type);
int
nse_fltr_remove_mac(struct nse_vsi *vsi, const u8 *mac,
		    enum nse_sw_fwd_act_type act_type);
int
nse_fltr_remove_vlan(struct nse_vsi *vsi, struct nse_vlan *vlan);
int
nse_fltr_remove_mac_vlan(struct nse_vsi *vsi, const u8 *mac, u16 vlan_id,
			 enum nse_sw_fwd_act_type act_type);
void
nse_fltr_cfg_sw_lldp(struct nse_vsi *vsi, bool tx, bool create);
void
nse_fltr_remove_all(struct nse_vsi *vsi);
int
nse_fltr_set_vsi_promisc(struct nse_vsi *vsi, u8 promisc_mask, u16 vid);
int
nse_fltr_clear_vsi_promisc(struct nse_vsi *vsi, u8 promisc_mask, u16 vid);

#endif /* _NSE_FLTR_H_ */
