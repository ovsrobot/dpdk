/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright 2022-2026 NXP
 *
 */

#ifndef _DPAA2_PARSE_DUMP_H
#define _DPAA2_PARSE_DUMP_H

#include "dpaa2_parser_decode.h"
#include "dpaa2_pmd_logs.h"

static inline void
dpaa2_print_rocev2_parse_result(const struct dpaa2_psr_result_parse *psr)
{
	int i;

	dpaa2_dump_print("ROCEv2 opcode: 0x%02x\r\n", psr->word8.rocev2.opcode);
	dpaa2_dump_print("ROCEv2 qp: ");
	for (i = 0; i < ROCEV2_DEST_QP_SIZE; i++)
		dpaa2_dump_print("0x%02x ", psr->word8.rocev2.dest_qp[i]);

	dpaa2_dump_print("\r\n");
}

static inline void
dpaa2_print_geneve_parse_result(const struct dpaa2_psr_result_parse *psr)
{
	dpaa2_dump_print("GENEVE protocol: 0x%04x\r\n",
		rte_be_to_cpu_16(psr->word8.geneve.protocol));
	dpaa2_dump_print("GENEVE vni: %02x %02x %02x\r\n",
		psr->word8.geneve.geneve_vni[0],
		psr->word8.geneve.geneve_vni[1],
		psr->word8.geneve.geneve_vni[2]);
}

static inline void
dpaa2_print_vxlan_parse_result(const struct dpaa2_psr_result_parse *psr)
{
	struct rte_ether_hdr vxlan_in_eth;
	uint16_t vxlan_vlan_tci, i;

	vxlan_in_eth.dst_addr.addr_bytes[0] = psr->word5.vxlan_in_daddr0;
	vxlan_in_eth.dst_addr.addr_bytes[1] = psr->word5.vxlan_in_daddr1;
	vxlan_in_eth.dst_addr.addr_bytes[2] = psr->word6.vxlan_in_daddr2;
	vxlan_in_eth.dst_addr.addr_bytes[3] = psr->word6.vxlan_in_daddr3;
	vxlan_in_eth.dst_addr.addr_bytes[4] = psr->word6.vxlan_in_daddr4;
	vxlan_in_eth.dst_addr.addr_bytes[5] = psr->word6.vxlan_in_daddr5;

	vxlan_in_eth.src_addr.addr_bytes[0] = psr->word6.vxlan_in_saddr0;
	vxlan_in_eth.src_addr.addr_bytes[1] = psr->word7.vxlan_in_saddr1;
	vxlan_in_eth.src_addr.addr_bytes[2] = psr->word7.vxlan_in_saddr2;
	vxlan_in_eth.src_addr.addr_bytes[3] = psr->word7.vxlan_in_saddr3;
	vxlan_in_eth.src_addr.addr_bytes[4] = psr->word8.vxlan_in_saddr4;
	vxlan_in_eth.src_addr.addr_bytes[5] = psr->word8.vxlan_in_saddr5;

	vxlan_in_eth.ether_type = psr->word8.vxlan_eth_type;
	vxlan_in_eth.ether_type = rte_be_to_cpu_16(vxlan_in_eth.ether_type);

	dpaa2_dump_print("VXLAN inner eth:\r\n");
	dpaa2_dump_print("dst addr: ");
	for (i = 0; i < RTE_ETHER_ADDR_LEN; i++) {
		if (i != 0)
			dpaa2_dump_print(":");
		dpaa2_dump_print("%02x", vxlan_in_eth.dst_addr.addr_bytes[i]);
	}
	dpaa2_dump_print("\r\n");
	dpaa2_dump_print("src addr: ");
	for (i = 0; i < RTE_ETHER_ADDR_LEN; i++) {
		if (i != 0)
			dpaa2_dump_print(":");
		dpaa2_dump_print("%02x", vxlan_in_eth.src_addr.addr_bytes[i]);
	}
	dpaa2_dump_print("\r\n");
	dpaa2_dump_print("type: 0x%04x\r\n", vxlan_in_eth.ether_type);
	if (vxlan_in_eth.ether_type == RTE_ETHER_TYPE_VLAN) {
		rte_memcpy(&vxlan_vlan_tci,
			&psr->word5.vxlan_vlan_tci, sizeof(uint16_t));
		vxlan_vlan_tci = rte_be_to_cpu_16(vxlan_vlan_tci);
		dpaa2_dump_print("vlan tci: 0x%04x\r\n", vxlan_vlan_tci);
	}
}

static inline void
dpaa2_print_ecpri_parse_result(const struct dpaa2_psr_result_parse *psr)
{
	const uint8_t *ctx = psr->word8.sp_psr_ctx;
	uint8_t msg_type;
	struct rte_ecpri_combined_msg_hdr ecpri_msg;
	struct dpaa2_ecpri_msg_rm_access type4;
	rte_be32_t wire_hdr;
	uint32_t host_hdr;

	msg_type = psr->word8.nxthdr_frag_off;
	if (msg_type > RTE_ECPRI_MSG_TYPE_IWF_DCTRL) {
		dpaa2_dump_print("Invalid ECPRI message type(0x%02x)\r\n", msg_type);
		return;
	}

	dpaa2_dump_print("ECPRI type %d present\r\n", msg_type);

	if (msg_type == RTE_ECPRI_MSG_TYPE_RM_ACC) {
		rte_memcpy(&wire_hdr, ctx, sizeof(wire_hdr));
		host_hdr = rte_be_to_cpu_32(wire_hdr);
		rte_memcpy(&type4, &host_hdr, sizeof(type4));

		dpaa2_dump_print("rma_id(0x%02x) rw(0x%02x)", type4.rma_id, type4.rw);
		dpaa2_dump_print(" rr(0x%02x) ele_id(0x%04x)\r\n", type4.rr, type4.ele_id);
		return;
	}

	rte_memcpy(ecpri_msg.dummy, ctx, DPAA2_SP_PSR_CTX_LEN);
	if (msg_type == RTE_ECPRI_MSG_TYPE_IQ_DATA ||
		msg_type == RTE_ECPRI_MSG_TYPE_BIT_SEQ) {
		dpaa2_dump_print("pc_id(0x%04x) seq_id(0x%04x)\r\n",
			rte_be_to_cpu_16(ecpri_msg.type0.pc_id),
			rte_be_to_cpu_16(ecpri_msg.type0.seq_id));
	} else if (msg_type == RTE_ECPRI_MSG_TYPE_RTC_CTRL) {
		dpaa2_dump_print("rtc_id(0x%04x) seq_id(0x%04x)\r\n",
			rte_be_to_cpu_16(ecpri_msg.type2.rtc_id),
			rte_be_to_cpu_16(ecpri_msg.type2.seq_id));
	} else if (msg_type == RTE_ECPRI_MSG_TYPE_GEN_DATA) {
		dpaa2_dump_print("ECPRI type3 extract not support\r\n");
	} else if (msg_type == RTE_ECPRI_MSG_TYPE_DLY_MSR) {
		dpaa2_dump_print("rma_id(0x%02x) rw(0x%02x)\r\n",
			ecpri_msg.type5.msr_id, ecpri_msg.type5.act_type);
	} else if (msg_type == RTE_ECPRI_MSG_TYPE_RMT_RST) {
		dpaa2_dump_print("rst_id(0x%04x) rst_op(0x%02x)\r\n",
			rte_be_to_cpu_16(ecpri_msg.type6.rst_id),
			ecpri_msg.type6.rst_op);
	} else if (msg_type == RTE_ECPRI_MSG_TYPE_EVT_IND) {
		dpaa2_dump_print("evt_id(0x%02x) evt_type(0x%02x)",
			ecpri_msg.type7.evt_id, ecpri_msg.type7.evt_type);
		dpaa2_dump_print(" seq(0x%02x) number(0x%02x)\r\n",
			ecpri_msg.type7.seq, ecpri_msg.type7.number);
	}
}

static inline void
dpaa2_print_fd_frc(const struct qbman_fd *fd)
{
	const struct dpaa2_ingress_frc *frc;
	const struct dpaa2_psr_summary *sum;
	const union dpaa2_psr_summary_l *sum_l;
	const char *l4_nm;

	frc = (const void *)&fd->simple.frc;
	dpaa2_dump_print("FRC faicfdv: %d\r\n", frc->faicfdv);
	dpaa2_dump_print("FRC faswov: %d\r\n", frc->faswov);
	dpaa2_dump_print("FRC faiadv: %d\r\n", frc->faiadv);
	dpaa2_dump_print("FRC faprv: %d\r\n", frc->faprv);
	dpaa2_dump_print("FRC faeadv: %d\r\n", frc->faeadv);
	dpaa2_dump_print("FRC fasv: %d\r\n", frc->fasv);

	sum = &frc->psr_sum.sum;
	sum_l = &sum->sum_l;
	dpaa2_dump_print("FRC Check sum err: %d\r\n", sum->checksum_err);
	dpaa2_dump_print("FRC vlan: %d\r\n", sum->vlan);
	if (sum_l->non_ip.non_ip == DPAA2_PSR_SUMMARY_NONIP) {
		dpaa2_dump_print("FRC NON IP %s detected, l2: %d\r\n",
			sum_l->non_ip.l2 == DPAA2_PSR_SUMMARY_ARP ?
			"arp" :
			sum_l->non_ip.l2 == DPAA2_PSR_SUMMARY_NONIP_PTP ?
			"ptp" : "",
			sum_l->non_ip.l2);
	} else if (sum_l->l4_ext.l3 == DPAA2_PSR_SUMMARY_L4_EXT) {
		dpaa2_dump_print("FRC L4 ext %s (%d) detected\r\n",
			sum_l->l4_ext.ip == DPAA2_PSR_SUMMARY_IPV4 ?
			"ipv4" : "ipv6", sum_l->l4_ext.l4_ext);
	} else {
		if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_IP_FRAG)
			l4_nm = "fragment";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_ICMP)
			l4_nm = "icmp";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_IPSEC_ESP)
			l4_nm = "IPSec ESP";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_TCP)
			l4_nm = "tcp";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_SCTP)
			l4_nm = "sctp";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_UDP)
			l4_nm = "udp";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_PTP)
			l4_nm = "ptp";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_UDP_ESP_IKE)
			l4_nm = "udp/esp/ike";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_GTPU)
			l4_nm = "gtpu";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_GTPC)
			l4_nm = "gtpc";
		else if (sum_l->l4.l4 == DPAA2_PSR_SUMMARY_VXLAN)
			l4_nm = "vxlan";
		else
			l4_nm = "";
		dpaa2_dump_print("FRC %s(%d) %s(%d) detected\r\n",
			sum_l->l4.l3 == DPAA2_PSR_SUMMARY_IPV4 ?
			"ipv4" : "ipv6", sum_l->l4.l3,
			l4_nm, sum_l->l4.l4);
	}

	dpaa2_dump_print("FRC FAFE bit0~3: %d%d%d%d\r\n",
		sum->fafe0, sum->fafe1, sum->fafe2, sum_l->l4.fafe3);
}

static inline void
dpaa2_print_parse_result(const struct dpaa2_annot_hdr *annotation,
	int is_sp)
{
	struct dpaa2_annot_hdr annot_convert;
	uint64_t annot_size = sizeof(struct dpaa2_annot_hdr), offset = 0;
	uint64_t *word;
	const struct dpaa2_psr_result_parse *psr;
	const struct dpaa2_fas_parse *fas;

	rte_memcpy(&annot_convert, annotation, sizeof(struct dpaa2_annot_hdr));
	while (annot_size) {
		word = (uint64_t *)&annot_convert + offset;
		*word = rte_cpu_to_be_64(*word);
		offset++;
		annot_size -= sizeof(uint64_t);
	}
	fas = (const void *)&annotation->word1;
	psr = (const void *)&annot_convert.word3;

	if (fas->discard)
		dpaa2_dump_print("FAS discard\r\n");
	if (fas->macsec)
		dpaa2_dump_print("FAS MACSEC present\r\n");
	if (fas->ptp)
		dpaa2_dump_print("FAS PTP present\r\n");
	if (fas->multicast)
		dpaa2_dump_print("FAS Multicast present\r\n");
	if (fas->broadcast)
		dpaa2_dump_print("FAS Broadcast present\r\n");
	if (fas->kse)
		dpaa2_dump_print("FAS Invalid key or key size error\r\n");
	if (fas->eofhe)
		dpaa2_dump_print("FAS extract out of frame header\r\n");
	if (fas->mnle)
		dpaa2_dump_print("FAS Max number of chained lookups reached\r\n");
	if (fas->tide)
		dpaa2_dump_print("FAS Invalid table ID\r\n");
	if (fas->piee)
		dpaa2_dump_print("FAS Policer Initialization Entry Error\r\n");
	if (fas->fle)
		dpaa2_dump_print("FAS Frame Length Error\r\n");
	if (fas->fpe)
		dpaa2_dump_print("FAS Frame physical Error\r\n");
	if (fas->pte)
		dpaa2_dump_print("FAS Parser terminate early\r\n");
	if (fas->isp)
		dpaa2_dump_print("FAS Invalid SP instruction is encountered\r\n");
	if (fas->phe)
		dpaa2_dump_print("FAS Error during parsing\r\n");
	if (fas->ble)
		dpaa2_dump_print("FAS block limit is exceeded\r\n");
	if (fas->l3cv)
		dpaa2_dump_print("FAS L3 checksum validation is performed\r\n");
	if (fas->l3ce)
		dpaa2_dump_print("FAS L3 checksum error detected\r\n");
	if (fas->l4cv)
		dpaa2_dump_print("FAS L4 checksum validation is performed\r\n");
	if (fas->l4ce)
		dpaa2_dump_print("FAS L4 checksum error detected\r\n");
	dpaa2_dump_print("FAS IFPID:%d PPID:%d, status:%02x\r\n",
		fas->ifpid, fas->ppid, fas->status);

	/** FAF error dump.*/
	if (psr->word3.faf_l_be.arp_err)
		dpaa2_dump_print("FAF ARP error detected\r\n");
	if (psr->word3.faf_l_be.mpls_err)
		dpaa2_dump_print("FAF MPLS error detected\r\n");
	if (psr->word3.faf_l_be.pppoe_ppp_err)
		dpaa2_dump_print("FAF PPPOE/PPP error detected\r\n");
	if (psr->word3.faf_l_be.vlan_err)
		dpaa2_dump_print("FAF vLAN error detected\r\n");
	if (psr->word3.faf_l_be.llc_snap_err)
		dpaa2_dump_print("FAF LLC/SNAP error detected\r\n");
	if (psr->word3.faf_l_be.eth_err)
		dpaa2_dump_print("FAF Ethernet error detected\r\n");
	if (psr->word3.faf_l_be.psr_err)
		dpaa2_dump_print("FAF Parser error detected\r\n");
	if (psr->word3.faf_l_be.spsr_err)
		dpaa2_dump_print("FAF Soft Parser error detected\r\n");
	if (psr->word3.faf_l_be.vxlan_err)
		dpaa2_dump_print("FAF VXLan error detected\r\n");
	if (psr->word4.faf_h_be.esp_err)
		dpaa2_dump_print("FAF ESP error detected\r\n");
	if (psr->word4.faf_h_be.gtp_err)
		dpaa2_dump_print("FAF GTP error detected\r\n");
	if (psr->word4.faf_h_be.l4_spsr_err)
		dpaa2_dump_print("FAF L4 soft Parser error detected\r\n");
	if (psr->word4.faf_h_be.sctp_err)
		dpaa2_dump_print("FAF SCTP error detected\r\n");
	if (psr->word4.faf_h_be.ipsec_err)
		dpaa2_dump_print("FAF IPSec error detected\r\n");
	if (psr->word4.faf_h_be.tcp_err)
		dpaa2_dump_print("FAF TCP error detected\r\n");
	if (psr->word4.faf_h_be.udp_err)
		dpaa2_dump_print("FAF UDP error detected\r\n");
	if (psr->word4.faf_h_be.l3_spsr_err)
		dpaa2_dump_print("FAF L3 soft Parser error detected\r\n");
	if (psr->word4.faf_h_be.gre_err)
		dpaa2_dump_print("FAF GRE error detected\r\n");
	if (psr->word4.faf_h_be.min_encp_err)
		dpaa2_dump_print("FAF Min.Encap error detected\r\n");
	if (psr->word4.faf_h_be.ip_n_err)
		dpaa2_dump_print("FAF IP.n error detected\r\n");
	if (psr->word4.faf_h_be.ip_1_err)
		dpaa2_dump_print("FAF IP.1 error detected\r\n");
	if (psr->word4.faf_h_be.l2_spsr_err)
		dpaa2_dump_print("FAF L2 soft parser error detected\r\n");

	dpaa2_dump_print("Next Header: %04x\r\n",
		rte_be_to_cpu_16(psr->word3.nxthdr));

	if (is_sp) {
		if (psr->word3.fafe.ecpri.ecpri) {
			dpaa2_dump_print("FAFE ECPRI present, msg: %d\r\n",
				psr->word8.nxthdr_frag_off);
		} else if (psr->word3.fafe.rocev2_tunnel.rocev2) {
			dpaa2_dump_print("FAFE ROCEV2 present\r\n");
		} else if (psr->word3.fafe.rocev2_tunnel.geneve) {
			dpaa2_dump_print("FAFE GENEVE present\r\n");
		} else {
			if (psr->word3.fafe.rocev2_tunnel.in_vlan)
				dpaa2_dump_print("FAFE TUNNEL vLAN present\r\n");
			if (psr->word3.fafe.rocev2_tunnel.in_ipv4)
				dpaa2_dump_print("FAFE TUNNEL IPv4 present\r\n");
			if (psr->word3.fafe.rocev2_tunnel.in_ipv6)
				dpaa2_dump_print("FAFE TUNNEL IPv6 present\r\n");
			if (psr->word3.fafe.rocev2_tunnel.in_udp)
				dpaa2_dump_print("FAFE TUNNEL UDP present\r\n");
			if (psr->word3.fafe.rocev2_tunnel.in_tcp)
				dpaa2_dump_print("FAFE TUNNEL TCP present\r\n");
		}
	} else {
		dpaa2_dump_print("FAFE: 0x%02x\r\n", psr->word3.fafe.fafe_8b);
	}

	/** FAF popular protocol dump.*/
	if (psr->word3.faf_l_be.arp)
		dpaa2_dump_print("FAF ARP Present\r\n");
	if (psr->word3.faf_l_be.mac)
		dpaa2_dump_print("FAF Ethernet MAC Present\r\n");
	if (psr->word3.faf_l_be.vxlan)
		dpaa2_dump_print("FAF VXLan Present\r\n");
	if (psr->word3.faf_l_be.ike)
		dpaa2_dump_print("FAF IKE Present\r\n");
	if (psr->word3.faf_l_be.ptp)
		dpaa2_dump_print("FAF PTP Present\r\n");
	if (psr->word4.faf_h_be.gtp)
		dpaa2_dump_print("FAF GTP Present\r\n");
	if (psr->word4.faf_h_be.sctp)
		dpaa2_dump_print("FAF SCTP Present\r\n");
	if (psr->word4.faf_h_be.ipsec)
		dpaa2_dump_print("FAF IPSec Present\r\n");
	if (psr->word4.faf_h_be.ipsec_esp)
		dpaa2_dump_print("FAF IPSec ESP Present\r\n");
	if (psr->word4.faf_h_be.ipsec_ah)
		dpaa2_dump_print("FAF IPSec AH Present\r\n");
	if (psr->word4.faf_h_be.gre)
		dpaa2_dump_print("FAF GRE Present\r\n");
	if (psr->word4.faf_h_be.icmp)
		dpaa2_dump_print("FAF ICMP Present\r\n");
	if (psr->word4.faf_h_be.ipv6_1)
		dpaa2_dump_print("FAF IPv6 Present\r\n");
	if (psr->word4.faf_h_be.ipv6_n)
		dpaa2_dump_print("FAF last IPv6 Present\r\n");
	if (psr->word4.faf_h_be.ipv4_1)
		dpaa2_dump_print("FAF IPv4 Present\r\n");
	if (psr->word4.faf_h_be.ipv4_n)
		dpaa2_dump_print("FAF last IPv4 Present\r\n");
	if (psr->word4.faf_h_be.ip_1_opt)
		dpaa2_dump_print("FAF IP Present\r\n");
	if (psr->word4.faf_h_be.ip_1_init_frag)
		dpaa2_dump_print("FAF IP first fragment Present\r\n");
	if (psr->word4.faf_h_be.ip_1_frag)
		dpaa2_dump_print("FAF IP fragment Present\r\n");
	if (psr->word4.faf_h_be.tcp)
		dpaa2_dump_print("FAF TCP Present\r\n");
	if (psr->word4.faf_h_be.udp)
		dpaa2_dump_print("FAF UDP Present\r\n");

	dpaa2_dump_print("Parser result eth header offset: %02x\r\n",
		psr->word5.eth_off);
	dpaa2_dump_print("Parser result TCI1 offset: %02x\r\n",
		psr->word5.vlan_tci_1_off);
	dpaa2_dump_print("Parser result last eth type offset: %02x\r\n",
		psr->word5.last_etype_off);
	dpaa2_dump_print("Parser result l3 header offset: %02x\r\n",
		psr->word6.l3_off);
	dpaa2_dump_print("Parser result l4 header offset: %02x\r\n",
		psr->word6.l4_off);
	dpaa2_dump_print("Parser result l5 header offset: %02x\r\n",
		psr->word6.l5_off);
	dpaa2_dump_print("Parser result next header offset: %02x\r\n",
		psr->word7.nxthdr_off);

	if (is_sp) {
		if (psr->word3.fafe.ecpri.ecpri)
			dpaa2_print_ecpri_parse_result(psr);
		else if (psr->word3.fafe.rocev2_tunnel.rocev2)
			dpaa2_print_rocev2_parse_result(psr);
		else if (psr->word3.fafe.rocev2_tunnel.geneve)
			dpaa2_print_geneve_parse_result(psr);
		else if (psr->word3.faf_l_be.vxlan)
			dpaa2_print_vxlan_parse_result(psr);
	}
}
#endif /* _DPAA2_PARSE_DUMP_H */
