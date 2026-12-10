/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright 2022-2026 NXP
 *
 */

#ifndef _DPAA2_PARSER_DECODE_H
#define _DPAA2_PARSER_DECODE_H

#include <rte_ether.h>

#include "dpaa2_pmd_logs.h"

#define ROCEV2_DEST_QP_SIZE	3

#define DPAA2_PSR_SUMMARY_NONIP 6
#define DPAA2_PSR_SUMMARY_ARP 3
#define DPAA2_PSR_SUMMARY_NONIP_PTP 4
#define DPAA2_PSR_SUMMARY_MPLS 6

#define DPAA2_PSR_SUMMARY_L2_MPLS 2

/* Parser Summary bits [9:8], LX2160A DPAA2 RM Table 9-1. */
#define DPAA2_PSR_SUMMARY_VLAN_NONE 0
#define DPAA2_PSR_SUMMARY_VLAN_SINGLE 1
#define DPAA2_PSR_SUMMARY_VLAN_DOUBLE 2
#define DPAA2_PSR_SUMMARY_L2_EXT_SELECTOR 3

#define DPAA2_PSR_SUMMARY_L4_EXT 2
#define DPAA2_PSR_SUMMARY_IPV4 0
#define DPAA2_PSR_SUMMARY_IPV6 1

#define DPAA2_PSR_SUMMARY_GRE_IPV4 0
#define DPAA2_PSR_SUMMARY_GRE_IPV4_UDP_TCP 1
#define DPAA2_PSR_SUMMARY_GRE_IPV6 2
#define DPAA2_PSR_SUMMARY_GRE_IPV6_UDP_TCP 3

#define DPAA2_PSR_SUMMARY_IP_FRAG 1
#define DPAA2_PSR_SUMMARY_IP_OPTION 2
#define DPAA2_PSR_SUMMARY_ICMP 3
#define DPAA2_PSR_SUMMARY_IPSEC_ESP 5
#define DPAA2_PSR_SUMMARY_TCP 14
#define DPAA2_PSR_SUMMARY_SCTP 15
#define DPAA2_PSR_SUMMARY_UDP 16
#define DPAA2_PSR_SUMMARY_PTP 18
#define DPAA2_PSR_SUMMARY_UDP_ESP_IKE 19
#define DPAA2_PSR_SUMMARY_GTPU 20
#define DPAA2_PSR_SUMMARY_GTPC 21
#define DPAA2_PSR_SUMMARY_VXLAN 27

#define DPAA2_PSR_SUMMARY_L4_BIT_SIZE 5
#define DPAA2_PSR_SUMMARY_L3_BIT_SIZE 2

#define DPAA2_PSR_SUMMARY_L4_EXT_BIT_SIZE 4
#define DPAA2_PSR_SUMMARY_L4_EXT_IP_BIT_SIZE 1
#define DPAA2_PSR_SUMMARY_L4_EXT_L3_BIT_SIZE 2

#define DPAA2_PSR_SUMMARY_NON_IP_L2_BIT_SIZE 4
#define DPAA2_PSR_SUMMARY_NON_IP_NON_IP_BIT_SIZE 3

union __rte_packed_begin dpaa2_psr_summary_l {
	struct {
		uint8_t l4:DPAA2_PSR_SUMMARY_L4_BIT_SIZE;
		uint8_t l3:DPAA2_PSR_SUMMARY_L3_BIT_SIZE;
		uint8_t fafe3:1;
	} l4;
	struct {
		uint8_t l4_ext:DPAA2_PSR_SUMMARY_L4_EXT_BIT_SIZE;
		uint8_t ip:DPAA2_PSR_SUMMARY_L4_EXT_IP_BIT_SIZE;
		uint8_t l3:DPAA2_PSR_SUMMARY_L4_EXT_L3_BIT_SIZE;
		uint8_t fafe3:1;
	} l4_ext;
	struct {
		uint8_t l2:DPAA2_PSR_SUMMARY_NON_IP_L2_BIT_SIZE;
		uint8_t non_ip:DPAA2_PSR_SUMMARY_NON_IP_NON_IP_BIT_SIZE;
		uint8_t fafe3:1;
	} non_ip;
} __rte_packed_end;

struct __rte_packed_begin dpaa2_psr_summary {
	union dpaa2_psr_summary_l sum_l;
	uint8_t vlan:2;
	uint8_t l2_l2_ext:2;
	uint8_t fafe2:1;
	uint8_t fafe1:1;
	uint8_t fafe0:1;
	uint8_t checksum_err:1;
} __rte_packed_end;

union __rte_packed_begin dpaa2_psr_sum_16b {
	uint16_t sum_16b;
	struct dpaa2_psr_summary sum;
} __rte_packed_end;

struct __rte_packed_begin dpaa2_ingress_frc {
	uint32_t rsv0:10;

	uint32_t faicfdv:1;
	uint32_t faswov:1;
	uint32_t faiadv:1;
	uint32_t faprv:1;
	uint32_t faeadv:1;
	uint32_t fasv:1;
	union dpaa2_psr_sum_16b psr_sum;
} __rte_packed_end;

/* Frame annotation status */
struct __rte_packed_begin dpaa2_fas_parse {
	uint32_t status:8;
	uint32_t ppid:6;
	uint32_t rsv4:2;
	uint32_t ifpid:12;
	uint32_t rsv3:4;
	uint32_t l4ce:1;
	uint32_t l4cv:1;
	uint32_t l3ce:1;
	uint32_t l3cv:1;
	uint32_t ble:1;
	uint32_t phe:1;
	uint32_t isp:1;
	uint32_t pte:1;
	uint32_t rsv2:4;
	uint32_t fpe:1;
	uint32_t fle:1;
	uint32_t piee:1;
	uint32_t tide:1;
	uint32_t mnle:1;
	uint32_t eofhe:1;
	uint32_t kse:1;
	uint32_t rsv1:6;
	uint32_t broadcast:1;
	uint32_t multicast:1;
	uint32_t ptp:1;
	uint32_t rsv0:2;
	uint32_t macsec:1;
	uint32_t discard:1;
} __rte_packed_end;

struct __rte_packed_begin dpaa2_sp_fafe_ecpri {
	uint8_t reserved:2;
	uint8_t msg_type_bit2:1;
	uint8_t msg_type_bit1:1;
	uint8_t msg_type_bit0:1;
	uint8_t non_used:2;
	uint8_t ecpri:1; /**Always 1, FRC FAFE0*/
} __rte_packed_end;

struct __rte_packed_begin dpaa2_sp_fafe_rocev2_tunnel {
	uint8_t in_vlan:1;
	uint8_t in_udp:1;
	uint8_t in_tcp:1;
	uint8_t in_ipv6:1;
	uint8_t in_ipv4:1; /**FRC FAFE3*/
	uint8_t geneve:1; /**FRC FAFE2*/
	uint8_t rocev2:1; /**FRC FAFE1*/
	uint8_t non_used:1;
} __rte_packed_end;

union __rte_packed_begin dpaa2_sp_fafe_parse {
	struct dpaa2_sp_fafe_ecpri ecpri;
	struct dpaa2_sp_fafe_rocev2_tunnel rocev2_tunnel;
	uint8_t fafe_8b;
} __rte_packed_end;

struct __rte_packed_begin dpaa2_faf_l_parse {
	uint32_t arp_err:1;
	uint32_t arp:1;
	uint32_t mpls_err:1;
	uint32_t mpls_n:1;
	uint32_t mpls_1:1;
	uint32_t pppoe_ppp_err:1;
	uint32_t pppoe_ppp:1;
	uint32_t vlan_err:1;

	uint32_t gre_eth:1;
	uint32_t vlan_n:1;
	uint32_t vlan_1:1;
	uint32_t llc_snap_err:1;
	uint32_t unknown_llc_oui:1;
	uint32_t llc_snap:1;
	uint32_t eth_err:1;
	uint32_t fip:1;

	uint32_t fcoe:1;
	uint32_t bpdu:1;
	uint32_t broadcast:1;
	uint32_t multicast:1;
	uint32_t unicast:1;
	uint32_t mac:1;
	uint32_t psr_err:1;
	uint32_t spsr_err:1;

	uint32_t ike:1;
	uint32_t eth_slow:1;
	uint32_t vxlan_err:1;
	uint32_t vxlan:1;
	uint32_t ptp:1;
	uint32_t vlan_prio:1;
	uint32_t gtp_prim:1;
	uint32_t i6_r_hdr2:1;
} __rte_packed_end;

struct __rte_packed_begin dpaa2_annot_word3_parse {
	struct dpaa2_faf_l_parse faf_l;
	uint8_t rsv;
	union dpaa2_sp_fafe_parse fafe;
	rte_be16_t nxthdr;
} __rte_packed_end;

struct __rte_packed_begin dpaa2_faf_l_parse_be {
	uint32_t ike:1;
	uint32_t eth_slow:1;
	uint32_t vxlan_err:1;
	uint32_t vxlan:1;
	uint32_t ptp:1;
	uint32_t vlan_prio:1;
	uint32_t gtp_prim:1;
	uint32_t i6_r_hdr2:1;

	uint32_t fcoe:1;
	uint32_t bpdu:1;
	uint32_t broadcast:1;
	uint32_t multicast:1;
	uint32_t unicast:1;
	uint32_t mac:1;
	uint32_t psr_err:1;
	uint32_t spsr_err:1;

	uint32_t gre_eth:1;
	uint32_t vlan_n:1;
	uint32_t vlan_1:1;
	uint32_t llc_snap_err:1;
	uint32_t unknown_llc_oui:1;
	uint32_t llc_snap:1;
	uint32_t eth_err:1;
	uint32_t fip:1;

	uint32_t arp_err:1;
	uint32_t arp:1;
	uint32_t mpls_err:1;
	uint32_t mpls_n:1;
	uint32_t mpls_1:1;
	uint32_t pppoe_ppp_err:1;
	uint32_t pppoe_ppp:1;
	uint32_t vlan_err:1;
} __rte_packed_end;

struct __rte_packed_begin dpaa2_faf_h_parse_be {
	uint32_t ipv4_n_unicast:1;
	uint32_t ipv4_n:1;
	uint32_t ipv4_1_broadcast:1;
	uint32_t ipv4_1_multicast:1;
	uint32_t ipv4_1_unicast:1;
	uint32_t ipv4_1:1;
	uint32_t l2_spsr_err:1;
	uint32_t l2_unknown:1;

	uint32_t ipv6_n_multicast:1;
	uint32_t ipv6_n_unicast:1;
	uint32_t ipv6_n:1;
	uint32_t ipv6_1_multicast:1;
	uint32_t ipv6_1_unicast:1;
	uint32_t ipv6_1:1;
	uint32_t ipv4_n_broadcast:1;
	uint32_t ipv4_n_multicast:1;

	uint32_t ip_n_frag:1;
	uint32_t ip_n_unknown:1;
	uint32_t ip_n_opt:1;
	uint32_t ip_1_err:1;
	uint32_t ip_1_init_frag:1;
	uint32_t ip_1_frag:1;
	uint32_t ip_1_unknown:1;
	uint32_t ip_1_opt:1;

	uint32_t min_encp_s:1;
	uint32_t min_encp:1;
	uint32_t ip_n_err:1;
	uint32_t udp_light:1;
	uint32_t icmp_v6:1;
	uint32_t igmp:1;
	uint32_t icmp:1;
	uint32_t ip_n_init_frag:1;

	uint32_t udp_err:1;
	uint32_t udp:1;
	uint32_t l3_spsr_err:1;
	uint32_t l3_unknown:1;
	uint32_t gre_err:1;
	uint32_t gre_k:1;
	uint32_t gre:1;
	uint32_t min_encp_err:1;

	uint32_t ipsec_ah:1;
	uint32_t ipsec_esp:1;
	uint32_t ipsec:1;
	uint32_t tcp_err:1;
	uint32_t tcp_3_5:1;
	uint32_t tcp_6_11:1;
	uint32_t tcp_opt:1;
	uint32_t tcp:1;

	uint32_t gtp:1;
	uint32_t l4_spsr_err:1;
	uint32_t l4_unknown:1;
	uint32_t dccp_err:1;
	uint32_t dccp:1;
	uint32_t sctp_err:1;
	uint32_t sctp:1;
	uint32_t ipsec_err:1;

	uint32_t i6_r_hdr1:1;
	uint32_t l5_spsr:1;
	uint32_t capwap_data:1;
	uint32_t capwap_ctl:1;
	uint32_t iscsi:1;
	uint32_t esp_err:1;
	uint32_t esp:1;
	uint32_t gtp_err:1;
} __rte_packed_end;

struct __rte_packed_begin dpaa2_ecpri_msg_rm_access {
#if RTE_BYTE_ORDER == RTE_LITTLE_ENDIAN
	uint32_t ele_id:16;		/**< Element ID */
	uint32_t rr:4;			/**< Req/Resp */
	uint32_t rw:4;			/**< Read/Write */
	uint32_t rma_id:8;		/**< Remote Memory Access ID */
#elif RTE_BYTE_ORDER == RTE_BIG_ENDIAN
	uint32_t rma_id:8;		/**< Remote Memory Access ID */
	uint32_t rw:4;			/**< Read/Write */
	uint32_t rr:4;			/**< Req/Resp */
	uint32_t ele_id:16;		/**< Element ID */
#endif
} __rte_packed_end;

union __rte_packed_begin dpaa2_sp_ecpri_msg {
	struct rte_ecpri_msg_iq_data type0;
	struct rte_ecpri_msg_bit_seq type1;
	struct rte_ecpri_msg_rtc_ctrl type2;
	struct rte_ecpri_msg_bit_seq type3;
	struct dpaa2_ecpri_msg_rm_access type4;
	struct rte_ecpri_msg_delay_measure type5;
	struct rte_ecpri_msg_remote_reset type6;
	struct rte_ecpri_msg_event_ind type7;
} __rte_packed_end;

#define DPAA2_SP_PSR_CTX_LEN 5

struct __rte_packed_begin dpaa2_sp_rocev2 {
	uint8_t opcode;
	uint8_t dest_qp[ROCEV2_DEST_QP_SIZE];
} __rte_packed_end;

struct __rte_packed_begin dpaa2_sp_geneve {
	rte_be16_t protocol;
	uint8_t geneve_vni[3];
} __rte_packed_end;

struct dpaa2_psr_result_word3 {
	rte_be16_t nxthdr;
	union dpaa2_sp_fafe_parse fafe;
	uint8_t rsv;
	struct dpaa2_faf_l_parse_be faf_l_be;
};

struct dpaa2_psr_result_word4 {
	struct dpaa2_faf_h_parse_be faf_h_be;
};

struct dpaa2_psr_result_word5 {
	union {
		struct {
			uint8_t shim_off1;
			uint8_t shim_off2;
		};
		rte_be16_t vxlan_vlan_tci;
	};
	uint8_t ip_1_pid_off;
	uint8_t eth_off;
	union {
		uint8_t llc_snap_off;
		uint8_t vxlan_in_daddr0;
	};
	uint8_t vlan_tci_1_off;
	union {
		uint8_t vlan_tci_n_off;
		uint8_t vxlan_in_daddr1;
	};
	uint8_t last_etype_off;
};

struct dpaa2_psr_result_word6 {
	union {
		uint8_t pppoe_off;
		uint8_t vxlan_in_daddr2;
	};
	union {
		uint8_t mpls_1_off;
		uint8_t vxlan_in_daddr3;
	};
	union {
		uint8_t mpls_n_off;
		uint8_t vxlan_in_daddr4;
	};
	uint8_t l3_off;
	union {
		uint8_t ip_n_off;
		uint8_t vxlan_in_daddr5;
	};
	union {
		uint8_t gre_off;
		uint8_t vxlan_in_saddr0;
	};
	uint8_t l4_off;
	uint8_t l5_off;
};

struct dpaa2_psr_result_word7 {
	union {
		uint8_t route_hdr1_off;
		uint8_t vxlan_in_saddr1;
	};
	union {
		uint8_t route_hdr2_off;
		uint8_t vxlan_in_saddr2;
	};
	uint8_t nxthdr_off;
	union {
		uint8_t ipv6_frag_off;
		uint8_t vxlan_in_saddr3;
	};
	rte_be16_t gross_running_sum;
	rte_be16_t running_sum;
};

struct dpaa2_psr_result_word8 {
	uint8_t psr_err;
	union {
		uint8_t nxthdr_frag_off;
		uint8_t vxlan_in_saddr4;
	};
	union {
		uint8_t ip_n_pid_off;
		uint8_t vxlan_in_saddr5;
	};
	union __rte_packed_begin {
		uint8_t sp_psr_ctx[DPAA2_SP_PSR_CTX_LEN];
		struct __rte_packed_begin {
			uint8_t vxlan_vni[3];
			rte_be16_t vxlan_eth_type;
		} __rte_packed_end;
		union dpaa2_sp_ecpri_msg ecpri_msg;
		struct dpaa2_sp_rocev2 rocev2;
		struct dpaa2_sp_geneve geneve;
	} __rte_packed_end;
};

struct __rte_packed_begin dpaa2_psr_result_parse {
	struct dpaa2_psr_result_word3 word3;
	struct dpaa2_psr_result_word4 word4;
	struct dpaa2_psr_result_word5 word5;
	struct dpaa2_psr_result_word6 word6;
	struct dpaa2_psr_result_word7 word7;
	struct dpaa2_psr_result_word8 word8;
} __rte_packed_end;

/* Set by SP for vxlan distribution start*/
#define DPAA2_VXLAN_IN_TCI_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word5.vxlan_vlan_tci)
#define DPAA2_VXLAN_IN_DADDR0_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word5.vxlan_in_daddr0)
#define DPAA2_VXLAN_IN_DADDR1_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word5.vxlan_in_daddr1)
#define DPAA2_VXLAN_IN_DADDR2_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word6.vxlan_in_daddr2)
#define DPAA2_VXLAN_IN_DADDR3_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word6.vxlan_in_daddr3)
#define DPAA2_VXLAN_IN_DADDR4_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word6.vxlan_in_daddr4)
#define DPAA2_VXLAN_IN_DADDR5_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word6.vxlan_in_daddr5)

#define DPAA2_VXLAN_IN_SADDR0_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word6.vxlan_in_saddr0)
#define DPAA2_VXLAN_IN_SADDR1_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word7.vxlan_in_saddr1)
#define DPAA2_VXLAN_IN_SADDR2_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word7.vxlan_in_saddr2)
#define DPAA2_VXLAN_IN_SADDR3_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word7.vxlan_in_saddr3)
#define DPAA2_VXLAN_IN_SADDR4_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word8.vxlan_in_saddr4)
#define DPAA2_VXLAN_IN_SADDR5_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word8.vxlan_in_saddr5)

#define DPAA2_VXLAN_VNI_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word8.vxlan_vni[0])
#define DPAA2_VXLAN_IN_TYPE_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word8.vxlan_eth_type)
/* Set by SP for vxlan distribution end*/

#define DPAA2_ECPRI_MSG_OFFSET \
	offsetof(struct dpaa2_psr_result_parse, word8.ecpri_msg)
#endif /* _DPAA2_PARSER_DECODE_H */
