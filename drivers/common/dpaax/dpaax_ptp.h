/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2025-2026 NXP
 */

#ifndef _DPAAX_PTP_H_
#define _DPAAX_PTP_H_
#include <stdlib.h>
#include <stdbool.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_udp.h>

#define UDP_PTP_EVENT_DST_PORT 319
#define UDP_PTP_GENERAL_DST_PORT 320

struct __rte_packed_begin rte_dpaax_ptp_header {
	uint8_t tsmt;  /* transportSpecific | messageType */
	uint8_t ver;   /* reserved          | versionPTP  */
	rte_be16_t msg_len;
	uint8_t domain_number;
	uint8_t rsv;
	uint8_t flags[2];
	rte_be64_t correction;
	uint8_t unused[];
} __rte_packed_end;

static inline bool
dpaax_timesync_ptp_parse(struct rte_mbuf *buf, uint16_t *ptp_offset,
	uint16_t *ts_offset, bool *is_udp)
{
	struct rte_ether_hdr eth_buf;
	const struct rte_ether_hdr *eth;
	rte_be16_t ether_type;
	struct rte_vlan_hdr vlan_buf;
	const struct rte_vlan_hdr *vlan;
	struct rte_ipv4_hdr ipv4_buf;
	const struct rte_ipv4_hdr *ipv4;
	struct rte_ipv6_hdr ipv6_buf;
	const struct rte_ipv6_hdr *ipv6;
	struct rte_udp_hdr udp_buf;
	const struct rte_udp_hdr *udp;
	struct rte_dpaax_ptp_header ptp_hdr_buf;
	uint32_t offset = sizeof(struct rte_ether_hdr), ihl;
	bool udp_ptp = false;

	if (is_udp)
		*is_udp = false;
	eth = rte_pktmbuf_read(buf, 0, sizeof(*eth), &eth_buf);
	if (!eth)
		return false;
	ether_type = eth->ether_type;
	while (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_VLAN) ||
		ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_QINQ)) {
		vlan = rte_pktmbuf_read(buf, offset, sizeof(*vlan), &vlan_buf);
		if (!vlan)
			return false;
		ether_type = vlan->eth_proto;
		offset += sizeof(*vlan);
	}
	if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_1588))
		goto ptp;
	if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4)) {
		ipv4 = rte_pktmbuf_read(buf, offset, sizeof(*ipv4), &ipv4_buf);
		if (!ipv4)
			return false;
		ihl = (ipv4->version_ihl & 0xf) * 4;
		if ((ipv4->version_ihl >> 4) != 4 || ihl < sizeof(*ipv4) ||
			(offset + ihl) > rte_pktmbuf_pkt_len(buf) ||
			ipv4->next_proto_id != IPPROTO_UDP ||
			(rte_be_to_cpu_16(ipv4->fragment_offset) &
			(RTE_IPV4_HDR_MF_FLAG | RTE_IPV4_HDR_OFFSET_MASK)))
			return false;
		offset += ihl;
	} else if (ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV6)) {
		ipv6 = rte_pktmbuf_read(buf, offset, sizeof(*ipv6), &ipv6_buf);
		if (!ipv6)
			return false;
		if ((rte_be_to_cpu_32(ipv6->vtc_flow) >> 28) != 6 ||
			ipv6->proto != IPPROTO_UDP)
			return false;
		offset += sizeof(*ipv6);
	} else {
		return false;
	}
	udp = rte_pktmbuf_read(buf, offset, sizeof(*udp), &udp_buf);
	if (!udp)
		return false;
	if (udp->dst_port != rte_cpu_to_be_16(UDP_PTP_EVENT_DST_PORT) &&
		udp->dst_port != rte_cpu_to_be_16(UDP_PTP_GENERAL_DST_PORT))
		return false;
	offset += sizeof(*udp);
	udp_ptp = true;
ptp:
	if (!rte_pktmbuf_read(buf, offset, sizeof(struct rte_dpaax_ptp_header),
		&ptp_hdr_buf))
		return false;
	if (ptp_offset)
		*ptp_offset = offset;
	if (ts_offset)
		*ts_offset = offset + offsetof(struct rte_dpaax_ptp_header, correction);
	if (is_udp)
		*is_udp = udp_ptp;

	return true;
}

static inline struct rte_dpaax_ptp_header *
dpaax_timesync_ptp_parse_header(struct rte_mbuf *buf,
	uint16_t *ts_offset, int *is_udp)
{
	uint16_t ptp_offset;
	bool udp_ptp;

	if (!dpaax_timesync_ptp_parse(buf, &ptp_offset, ts_offset, &udp_ptp))
		return NULL;
	if (is_udp)
		*is_udp = udp_ptp;
	if (ptp_offset + sizeof(struct rte_dpaax_ptp_header) >
		rte_pktmbuf_data_len(buf))
		return NULL;

	return rte_pktmbuf_mtod_offset(buf, struct rte_dpaax_ptp_header *, ptp_offset);
}
#endif /* _DPAAX_PTP_H_ */
