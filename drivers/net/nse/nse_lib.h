/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_LIB_H_
#define _NSE_LIB_H_

#define NSE_INVAL_IRQ_ID	0xFFFF

#define NSE_RES_VALID_BIT	0x8000

#define NSE_VLAN_TX_FLAG_TAG_LOC_L2TAG1		BIT(0)
#define NSE_VLAN_TX_FLAG_TAG_LOC_L2TAG2		BIT(1)

#define NSE_VSI_RSS_CTL_EN			BIT(0)
#define NSE_VSI_RSS_CTL_RSSBIT(v)		NSE_S((v), 0xF, 4)
#define NSE_VSI_RSS_CTL_FIRST_LUT(v)		NSE_S((v), 0xFFF, 8)

#define NSE_VSI_RSS_CTL_ALG_S			24
#define NSE_VSI_RSS_CTL_ALG_M			NSE_M(0xFF, 24)

#define NSE_VSI_RSS_CTL_ALG_IPV4_TCP		BIT(24)
#define NSE_VSI_RSS_CTL_ALG_IPV4		BIT(25)
#define NSE_VSI_RSS_CTL_ALG_IPV4_SCTP		BIT(26)
#define NSE_VSI_RSS_CTL_ALG_IPV6_SCTP		BIT(27)
#define NSE_VSI_RSS_CTL_ALG_IPV6		BIT(28)
#define NSE_VSI_RSS_CTL_ALG_IPV6_TCP		BIT(29)
#define NSE_VSI_RSS_CTL_ALG_IPV4_UDP		BIT(30)
#define NSE_VSI_RSS_CTL_ALG_IPV6_UDP		BIT(31)

enum nse_res_irq_id {
	NSE_RES_IRQ_ID_MISC			= 0x0,
	NSE_RES_IRQ_ID_RDMA			= 0x1,
	NSE_RES_IRQ_ID_NONVF_VSI_BASE		= 0x100,
};

enum nse_res_vsi_id {
	NSE_RES_VSI_ID_PF			= 0x0,
	NSE_RES_VSI_ID_OFFLOAD_MACVLAN_BASE	= 0x100,
	NSE_RES_VSI_ID_SWITCHDEV_CTRL		= 0x200,
	NSE_RES_VSI_ID_LB			= 0x201,
	NSE_RES_VSI_ID_VF_BASE			= 0x400, /* max 256 per-PF */
};

enum nse_res_lan_rxq_id {
	NSE_RES_LAN_RXQ_ID_PF			= 0x0,
	NSE_RES_LAN_RXQ_ID_OFFLOAD_MACVLAN_BASE	= 0x100,
	NSE_RES_LAN_RXQ_ID_SWITCHDEV_CTRL	= 0x200,
	NSE_RES_LAN_RXQ_ID_LB			= 0x201,
	NSE_RES_LAN_RXQ_ID_FDIR_DROP_Q		= 0x202,
	NSE_RES_LAN_RXQ_ID_VF_BASE		= 0x400, /* max 256 per-PF */
};

enum nse_res_lan_txq_id {
	NSE_RES_LAN_TXQ_ID_PF			= 0x0, /* ID used for PF VSI's regular-txq */
	NSE_RES_LAN_TXQ_ID_PF_XDP		= 0x1, /* ID used for PF VSI's xdp-txq */
	NSE_RES_LAN_TXQ_ID_OFFLOAD_MACVLAN_BASE	= 0x100,
	NSE_RES_LAN_TXQ_ID_SWITCHDEV_CTRL	= 0x200,
	NSE_RES_LAN_TXQ_ID_LB			= 0x201,
	NSE_RES_LAN_TXQ_ID_FDIR_DROP_Q		= 0x202,
	NSE_RES_LAN_TXQ_ID_VF_BASE		= 0x400, /* max 256 per-PF */
};

enum nse_res_lan_txcq_id {
	NSE_RES_LAN_TXCQ_ID_NONVF_VSI_BASE	= 0x100,
	NSE_RES_LAN_TXCQ_ID_VF_BASE		= 0x200,
};

#define nse_for_each_vsi(pf, i) \
	for ((i) = 0; (i) < (pf)->vsi_space_size; (i)++)

const char *nse_vsi_type_str(enum nse_vsi_type vsi_type);
int nse_init_vsi_scheme(struct nse_pf *pf);
void nse_clear_vsi_scheme(struct nse_pf *pf);
int nse_init_lanq_scheme(struct nse_pf *pf);
void nse_clear_lanq_scheme(struct nse_pf *pf);
int nse_init_rss_scheme(struct nse_pf *pf);
void nse_clear_rss_scheme(struct nse_pf *pf);
int nse_init_interrupt_scheme(struct nse_pf *pf);
void nse_clear_interrupt_scheme(struct nse_pf *pf);
int nse_rss_set_hf(struct nse_vsi *vsi, u64 rss_hf);
int nse_rss_get_key(struct nse_vsi *vsi, u8 *seed);
int nse_rss_set_key(struct nse_vsi *vsi, u8 *seed);
int nse_rss_get_lut(struct nse_vsi *vsi, u16 *lut, u16 lut_size);
int nse_rss_set_lut(struct nse_vsi *vsi, u16 *lut, u16 lut_size);
int nse_rss_update_lut_with_enabled_rx_rings(struct nse_vsi *vsi);
int nse_init_rss_for_main_vsi(struct nse_pf *pf);
bool nse_is_vsi_valid(struct nse_hw *hw, u16 vsi_handle);
u16 nse_get_hw_vsi_num(struct nse_hw *hw, u16 vsi_handle);
struct nse_vsi_ctx *nse_get_vsi_ctx(struct nse_hw *hw, u16 vsi_handle);
int nse_vsi_cfg_rx_max(struct nse_vsi *vsi, u32 rxmax);
int nse_update_vsi(struct nse_hw *hw, u16 vsi_handle,
		   struct nse_vsi_ctx *vsi_ctx);
void nse_vsi_map_rings_to_vectors_default(struct nse_vsi *vsi);
void nse_vsi_release_all(struct nse_pf *pf);
void nse_vsi_dis_irq(struct nse_vsi *vsi);
void nse_vsi_reset_stats(struct nse_vsi *vsi);
void nse_pf_reset_stats(struct nse_pf *pf);
int nse_vsi_rebuild(struct nse_hw *hw, struct nse_vsi *vsi, bool init_vsi);
void nse_vsi_clear_q_irqll_status(struct nse_vsi *vsi);
int nse_down(struct nse_hw *hw, struct nse_vsi *vsi);
void nse_vsi_close(struct nse_hw *hw, struct nse_vsi *vsi);
void nse_dis_vsi_under_pf_drv(struct nse_hw *hw, struct nse_vsi *vsi);
int nse_get_res(struct nse_res_tracker *res, u16 needed, u16 id, u16 *index);
void nse_free_res(struct nse_res_tracker *res, u16 index, u16 id);
int nse_setup_pf_sw(struct nse_pf *pf);

int nse_vsi_update_switch(struct nse_vsi *vsi,
			  void (*fill)(struct nse_vsi_ctx *));
void nse_vsi_l2_ctrl_set_rx_upe(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_clear_rx_upe(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_set_rx_mpe(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_clear_rx_mpe(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_set_rx_bam(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_clear_rx_bam(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_set_rx_vaccept(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_clear_rx_vaccept(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_set_rx_aupe(struct nse_vsi_ctx *ctx);
void nse_vsi_l2_ctrl_clear_rx_aupe(struct nse_vsi_ctx *ctx);
void nse_vsi_ctx_set_vlan_antispoof(struct nse_vsi_ctx *ctx);
void nse_vsi_ctx_clear_vlan_antispoof(struct nse_vsi_ctx *ctx);
void nse_vsi_ctx_set_vlan_rx_filter(struct nse_vsi_ctx *ctx);
void nse_vsi_ctx_clear_vlan_rx_filter(struct nse_vsi_ctx *ctx);
int nse_vsi_add_vlan_zero(struct nse_vsi *vsi);
int nse_vsi_del_vlan_zero(struct nse_vsi *vsi);

#endif /* !_NSE_LIB_H_ */
