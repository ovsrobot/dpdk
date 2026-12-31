/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */

#ifndef JNET_CMD_STRUCT_H
#define JNET_CMD_STRUCT_H

#include <stdint.h>

#include <rte_common.h>

#include "jmnd2_cmd_api.h"

#define JMND_MAC_LEN				(6)
#define JMND_UC_MAC_MAX				(4)
#define JMND_MC_MAC_MAX				(8)
#define JMND_VLAN_RANGE_MAX			(4)

/* ==== Shared inner structs ==== */
struct jmnd_cmd_io_queue_result {
	uint16_t qid;
	uint8_t op_result;
	uint8_t state;
};

struct __rte_packed_begin jmnd_cmd_dev_feature_input {
	struct jmnd_cmd_input_header header;
	uint16_t sfi;
	uint16_t rsv;
} __rte_packed_end;

struct __rte_packed_begin jmnd_queue_umb_stats_input_para {
	uint16_t sfi;
	uint16_t qp_id;
} __rte_packed_end;

struct __rte_packed_begin jmnd_umb_stats {
	uint64_t rx_ucast_pkt;
	uint64_t rx_mcast_pkt;
	uint64_t rx_bcast_pkt;
	uint64_t rx_drop_pkt;
	uint64_t rx_ucast_byte;
	uint64_t rx_mcast_byte;
	uint64_t rx_bcast_byte;
	uint64_t tx_ucast_pkt;
	uint64_t tx_mcast_pkt;
	uint64_t tx_bcast_pkt;
	uint64_t tx_ucast_byte;
	uint64_t tx_mcast_byte;
	uint64_t tx_bcast_byte;
} __rte_packed_end;

struct __rte_packed_begin jmnd_cmd_unbind_agg_templ_input {
	struct jmnd_cmd_input_header header;
	uint16_t sfi;
	uint16_t rsv;
} __rte_packed_end;

struct __rte_packed_begin jmnd_rss_hash_mask {
	uint32_t non_frag_ipv4_udp : 4;
	uint32_t non_frag_ipv4_tcp : 4;
	uint32_t non_frag_ipv4_sctp : 4;
	uint32_t non_frag_ipv4_other : 4;
	uint32_t frag_ipv4 : 4;
	uint32_t non_frag_ipv6_udp : 4;
	uint32_t non_frag_ipv6_tcp : 4;
	uint32_t non_frag_ipv6_sctp : 4;
	uint32_t non_frag_ipv6_other : 4;
	uint32_t frag_ipv6 : 4;
	uint32_t l2_pkt : 4;
	uint32_t rsv2 : 20;
} __rte_packed_end;

/* DPDK RSS config info */
struct __rte_packed_begin jmnd_rss_info {
	uint16_t vport_id;
	uint16_t rsv;
	uint16_t reta_table_size;
	uint8_t key_len;
	uint8_t hash_alg : 2;
	uint8_t set_reta_flag : 1;
	uint8_t set_key_flag : 1;
	uint8_t ot_tunnel_num : 2;
	uint8_t it_tunnel_num : 1;
	uint8_t set_hash_mask_flag : 1;
	union {
		struct jmnd_rss_hash_mask detail;
		uint64_t hash_mask;
	};
	uint8_t key[40];
	uint8_t reta_table[512];
} __rte_packed_end;

struct __rte_packed_begin jmnd_input_dev_attr {
	struct jmnd_cmd_input_header header;
	uint16_t vnic_id;
} __rte_packed_end;

struct jmnd_l2_filter_reset_t {
	uint16_t svport_id;
	uint16_t eswitch_reset;
	uint32_t rsv;
};

struct jmnd_cmd_l2_filter_reset {
	struct jmnd_cmd_input_header header;
	struct jmnd_l2_filter_reset_t reset;
};

struct jmnd_mac {
	uint8_t mac[JMND_MAC_LEN];
};

struct jmnd_l2_filter_data {
	uint16_t svport_id;
	uint16_t destination;
	struct jmnd_mac mac;
	uint16_t rsvd1;
	uint32_t rsvd2;
};

struct jmnd_cmd_l2_filter {
	struct jmnd_cmd_input_header header;
	struct jmnd_l2_filter_data data;
};

struct jmnd_cmd_l2_filter_out {
	struct jmnd_cmd_output_header header;
};

struct jmnd_cmd_l2filter_rx_flag {
	uint16_t svport_id;
	uint16_t dvport_id;
	uint8_t bc_flag : 1;
	uint8_t allmulticast_flag : 1;
	uint8_t promisc_flag : 1;
	uint8_t bc_on : 1;
	uint8_t allmulticast_on : 1;
	uint8_t promisc_on : 1;
	uint8_t rsv : 2;
	uint8_t rsv1[3];
};

struct jmnd_cmd_traffic_en_set_info {
	uint16_t vport_id;
	uint16_t enable;
};

struct __rte_packed_begin jmnd_traffic_en_set_cmd_in {
	struct jmnd_cmd_input_header header;
	struct jmnd_cmd_traffic_en_set_info traffic_en_info;
} __rte_packed_end;

struct __rte_packed_begin jmnd_dev_umb_stats_output_para {
	uint16_t group_id;
	uint16_t rsv;
} __rte_packed_end;

struct jmnd_cmd_qp_num_set_info {
	uint16_t sfi;
	uint16_t rsv;
	uint32_t qp_num;
};

struct jmnd_input_get_permanet_mac {
	struct jmnd_cmd_input_header header;
};

struct jmnd_vlan_range {
	uint16_t start_vlan;
	uint16_t end_vlan;
};

struct jmnd_l2_filter_index_list {
	uint16_t priv_index_num;
	uint16_t priv_index_valid;
	uint16_t priv_index_list[8];
};

struct jmnd_cmd_vport_ctx_upd_info {
	uint16_t vport_id;
	uint8_t uc_chg_flag : 1;
	uint8_t mc_chg_flag : 1;
	uint8_t allmulticast_chg_flag : 1;
	uint8_t promisc_chg_flag : 1;
	uint8_t bc_chg_flag : 1;
	uint8_t allmulticast_on : 1;
	uint8_t promisc_on : 1;
	uint8_t bc_on : 1;
	uint8_t rsv;
	uint16_t uc_list_num;
	uint16_t mc_list_num;
	struct jmnd_mac mac_list[];
};

struct __rte_packed_begin jmnd_cmd_qp_capbility_result {
	uint8_t ctrl_queue_size;
	uint8_t max_qp_num;
	uint16_t max_queue_size;
	uint16_t rdma_vec;
	uint16_t rsv;
} __rte_packed_end;

struct __rte_packed_begin jmnd_cmd_io_q_context {
	uint16_t qid;
	uint16_t event_credit;
	uint16_t queue_size;
	uint16_t cq_size;
	uint16_t rsv;
	uint16_t queue_vec;
	uint64_t sq_base;
	uint64_t cq_base;
} __rte_packed_end;

struct jmnd_cmd_qid_set_info {
	uint16_t sfi;
	uint16_t rsv;
	uint32_t qid;
};

struct __rte_packed_begin jmnd_set_intr_agg_templ {
	uint16_t templ_id;
	uint16_t sfi;
	uint16_t intr_timer_min;
	uint16_t intr_timer_max;
	uint16_t coalesced_frames;
	uint16_t dir : 1;
	uint16_t rsv : 15;
} __rte_packed_end;

struct __rte_packed_begin jmnd_set_cqe_agg_templ {
	uint16_t templ_id;
	uint16_t sfi;
	uint16_t agg_timeout;
	uint16_t agg_count;
	uint32_t dir : 1;
	uint32_t rsv : 31;
} __rte_packed_end;

struct jmnd_rx_mode {
	uint16_t svport_id;
	uint16_t dvport_id;
	uint8_t mc_list_num;
	uint8_t uc_list_num;
	uint8_t multicast : 1;
	uint8_t rsv : 6;
	uint8_t vlan_insert : 1;
	uint8_t vst_flag : 1;
	uint8_t vlan_filter_mode : 2;
	uint8_t vlan_strip : 1;
	uint8_t vlan_filter : 1;
	uint8_t promiscuous : 1;
	uint8_t broadcast : 1;
	uint8_t all_multicast : 1;
	uint16_t vlan_tp_id;
	uint8_t rsvd2;
	uint8_t vlan_range_num;
	struct jmnd_mac uc_mac_list[JMND_UC_MAC_MAX];
	struct jmnd_mac mc_mac_list[JMND_MC_MAC_MAX];
	struct jmnd_vlan_range vlan_range_list[JMND_VLAN_RANGE_MAX];
};

struct jmnd_set_eswitch {
	uint16_t vport_id;
	uint16_t eswitch_mode;
};

struct __rte_packed_begin jmnd_dev_attr {
	uint16_t vnic_id;
	uint16_t flow_ver;
	uint32_t fw_uc_list_num : 8;
	uint32_t fw_vst_vlan_layer : 4;
	uint32_t fw_vgt_vlan_layer : 4;
	uint32_t fw_mtu_max_size : 16;
	uint32_t eswitch_uc_mac_num;
	uint32_t eswitch_mc_mac_num;
	uint32_t rsvd1[5];
	uint8_t default_mac[JMND_MAC_LEN];
	uint16_t is_pf : 1;
	uint16_t is_trust : 1;
	uint16_t mac_port_id : 3;
	uint16_t lag_id : 3;
	uint16_t lag_enable : 1;
	uint16_t link_state : 1;
	uint16_t is_sriov : 1;
	uint16_t is_vf0 : 1;
	uint16_t allmulticast_en : 1;
	uint16_t promisc_en : 1;
	uint16_t allmulticast_chg_flag : 1;
	uint16_t promisc_chg_flag : 1;
	uint32_t fw_mc_mac_list_num : 8;
	uint32_t rss_max_ind_tbl_len : 16;
	uint32_t rss_max_key_len : 8;
} __rte_packed_end;

struct jmnd_cmd_mtu_set_info {
	uint16_t svport_id;
	uint16_t dvport_id;
	uint32_t mtu;
};

struct jmnd_in_ctx_speed_duplex {
	uint16_t vport_id;
	uint16_t rsvd;
};

struct jmnd_out_ctx_speed_duplex {
	uint16_t speed;
	uint16_t duplex_mode;
	uint32_t duplex_cap;
	uint32_t speed_cap;
};

struct jmnd_cmd_speed_duplex_set_info {
	uint16_t vport_id;
	uint16_t auto_neg;
	uint16_t speed;
	uint16_t duplex_mode;
};

struct jmnd_get_permanet_mac {
	uint8_t mac[JMND_MAC_LEN];
	uint16_t rsv;
};

/* ==== Shared wrapper structs ==== */
struct jmnd_cmd_l2_filter_rx_flag {
	struct jmnd_cmd_input_header header;
	struct jmnd_cmd_l2filter_rx_flag data;
};

/* DPDK outer wrapper for RX_RSS_SET (0x50b) */
struct jmnd_input_rss {
	struct jmnd_cmd_input_header header;
	struct jmnd_rss_info rss;
};

struct jmnd_cmd_vport_ctx_upd {
	struct jmnd_cmd_input_header header;
	struct jmnd_cmd_vport_ctx_upd_info data;
};

struct __rte_packed_begin jmnd_cmd_dev_feature_output {
	struct jmnd_cmd_output_header header;
	uint16_t en;
	uint16_t rsv;
} __rte_packed_end;

struct __rte_packed_begin jmnd_cmd_set_intr_agg_templ_input {
	struct jmnd_cmd_input_header header;
	struct jmnd_set_intr_agg_templ intr_templ;
} __rte_packed_end;

struct __rte_packed_begin jmnd_cmd_set_cqe_agg_templ_input {
	struct jmnd_cmd_input_header header;
	struct jmnd_set_cqe_agg_templ cqe_templ;
} __rte_packed_end;

struct __rte_packed_begin jmnd_cmd_set_agg_templ_output {
	struct jmnd_cmd_output_header header;
	uint16_t templ_id;
	uint16_t rsv;
} __rte_packed_end;

struct jmnd_input_rx_mode {
	struct jmnd_cmd_input_header header;
	struct jmnd_rx_mode rx_mode;
};

struct jmnd_set_eswitch_mode_in {
	struct jmnd_cmd_input_header header;
	struct jmnd_set_eswitch set_eswitch;
};

struct __rte_packed_begin jmnd_output_dev_attr {
	struct jmnd_cmd_output_header header;
	struct jmnd_dev_attr output;
} __rte_packed_end;

struct __rte_packed_begin jmnd_mtu_set_cmd_in {
	struct jmnd_cmd_input_header header;
	struct jmnd_cmd_mtu_set_info mtu_info;
} __rte_packed_end;

struct __rte_packed_begin jmnd_speed_duplex_set_cmd_in {
	struct jmnd_cmd_input_header header;
	struct jmnd_cmd_speed_duplex_set_info speed_duplex_info;
} __rte_packed_end;

struct jmnd_output_get_permanet_mac {
	struct jmnd_cmd_output_header header;
	struct jmnd_get_permanet_mac get_mac;
};

/* ==== Per-command structs ==== */
/* 0x501 SET_ESWITCH_MODE - output */
struct jmnd_set_eswitch_mode_out {
	struct jmnd_cmd_output_header header;
};

/* 0x522 SET_L2_FILTER - output */
struct jmnd_cmd_l2_filter_rx_flag_out {
	struct jmnd_cmd_output_header header;
};

#endif /* JNET_CMD_STRUCT_H */
