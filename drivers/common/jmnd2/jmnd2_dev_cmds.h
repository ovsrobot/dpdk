/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_DEV_CMDS_H_
#define _JMND2_DEV_CMDS_H_

#include <stdint.h>

#include <rte_compat.h>

#include "jmnd2_cmd_api.h"
#include "jnet_cmd_enum.h"
#include "jnet_cmd_struct.h"

#define JMND_FW_VERSION_LEN	32

#define JMND_RX_MODE_VLAN_RANGE_SET          RTE_BIT32(5)
#define JMND_RX_MODE_VLAN_FILTER_EN          RTE_BIT32(7)
#define JMND_RX_MODE_VLAN_STRIP_EN           RTE_BIT32(8)

#define JMND_DEV_CAP_MAX_LEN 128

enum jmnd_dev_cap_op {
	JMND_DEV_CAP_OP_GET = 1,
	JMND_DEV_CAP_OP_SET,
};

enum jmnd_dev_cap_type {
	JMND_DEV_CAP_COMMON = 0,
	JMND_DEV_CAP_OFFLOADS,
	JMND_DEV_CAP_ROCE,
	JMND_DEV_CAP_FLOW_TABLE,
	JMND_DEV_CAP_ESWTICH,
	JMND_DEV_CAP_QOS,
	JMND_DEV_CAP_IPSEC,
};

enum {
	JMND_QUEUE_OP_SUCCESS = 0, /* hw q is enabled and ready to send/recv packets */
	JMND_QUEUE_OP_FAILED, /* hw q is disabled and ready to reset */
	JMND_QUEUE_OP_NB_MAX,
};

struct __rte_packed_begin jmnd_cmd_dev_cap_get_info {
	uint16_t type_id;
	uint16_t rsv0;
	uint16_t sfi;
	uint16_t rsv1;
} __rte_packed_end;

struct __rte_packed_begin jmnd_dev_cap_get_cmd_in {
	struct jmnd_cmd_input_header header;
	struct jmnd_cmd_dev_cap_get_info info;
} __rte_packed_end;

struct __rte_packed_begin jmnd_dev_cap_get_cmd_out {
	struct jmnd_cmd_output_header header;
	uint16_t rsv0;
	uint16_t len;
	uint8_t cap[JMND_DEV_CAP_MAX_LEN];
} __rte_packed_end;

struct __rte_packed_begin jmnd_dev_common_cap {
	uint32_t rsv0;
	uint32_t link_force_down_supported : 1;
	uint32_t rsv1 : 31;
	uint32_t rsv2;
	uint32_t mru_frag_supported : 1;
	uint32_t rsv3 : 31;
	uint32_t rsv4[28];
} __rte_packed_end;

__rte_internal
int
jmnd2_cmd_get_dev_attr(struct jmnd_cmd_channel *cmd_channel, struct jmnd_input_dev_attr *cmd_in,
		struct jmnd_output_dev_attr *cmd_out);

__rte_internal
int
jmnd2_cmd_get_dev_cap(struct jmnd_cmd_channel *cmd_channel, enum jmnd_dev_cap_type type,
		uint16_t sfi, uint32_t cap_len, uint8_t *cap);

__rte_internal
int
jmnd2_cmd_get_dev_link_attr(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_input_dev_attr *cmd_in, struct jmnd_output_dev_attr *cmd_out);

__rte_internal
int
jmnd2_cmd_set_dev_data(struct jmnd_cmd_channel *cmd_channel, void *in_mem, void *out_mem,
		uint16_t cmd_id, uint16_t cmd_op, void *cmd_data, uint32_t cmd_len);

__rte_internal
int
jmnd2_cmd_get_dev_data(struct jmnd_cmd_channel *cmd_channel, void *in_mem, void *out_mem,
		uint16_t cmd_id, uint16_t cmd_op, uint32_t out_len, void *out_data);

__rte_internal
int
jmnd2_cmd_get_net_feature(struct jmnd_cmd_channel *cmd_channel, uint16_t sfi, uint16_t cmd_op,
		uint16_t *en);

__rte_internal
int
jmnd2_cmd_get_dev_val(struct jmnd_cmd_channel *cmd_channel, void *in_mem, void *out_mem,
		uint16_t cmd_id, uint16_t cmd_op, uint32_t *in_val, uint32_t *out_val);

__rte_internal
int
jmnd2_cmd_set_mtu(struct jmnd_cmd_channel *cmd_channel, struct jmnd_cmd_mtu_set_info *mtu_info);

__rte_internal
int
jmnd2_cmd_set_traffic_en(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_cmd_traffic_en_set_info *traffic_en_info);

__rte_internal
int
jmnd2_cmd_set_speed_duplex(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_cmd_speed_duplex_set_info *speed_duplex_info);

__rte_internal
int
jmnd2_cmd_get_speed_duplex(struct jmnd_cmd_channel *cmd_channel, void *in_mem, void *out_mem,
		struct jmnd_in_ctx_speed_duplex *in_info,
		struct jmnd_out_ctx_speed_duplex *out_info);

__rte_internal
int
jmnd2_cmd_fw_queue_enable(struct jmnd_cmd_channel *cmd_channel, void *in_mem, void *out_mem,
		uint16_t vnic_id, uint16_t qid, uint16_t enable);

__rte_internal
int
jmnd2_cmd_set_rss(struct jmnd_cmd_channel *cmd_channel, struct jmnd_rss_info *rss);

__rte_internal
int
jmnd2_cmd_set_rx_mode(struct jmnd_cmd_channel *cmd_channel, struct jmnd_rx_mode *rx_mode,
		uint16_t op);

__rte_internal
int
jmnd2_cmd_set_l2_filter(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_l2_filter_data *l2_filter);

__rte_internal
int
jmnd2_cmd_del_l2_filter(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_l2_filter_data *l2_filter);

__rte_internal
int
jmnd2_cmd_set_l2_filter_rx_flag(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_cmd_l2filter_rx_flag *l2_filter);

__rte_internal
int
jmnd2_cmd_reset_l2_filter(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_l2_filter_reset_t *l2_reset);

__rte_internal
int
jmnd2_cmd_set_vport_context(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_cmd_vport_ctx_upd *vport_ctx, uint32_t len);

__rte_internal
int
jmnd2_cmd_get_permanent_mac(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_input_get_permanet_mac *in, struct jmnd_output_get_permanet_mac *out);

__rte_internal
int
jmnd2_cmd_set_eswitch_mode(struct jmnd_cmd_channel *cmd_channel, struct jmnd_set_eswitch *in,
		struct jmnd_set_eswitch_mode_out *out, uint16_t op);

__rte_internal
int
jmnd2_cmd_set_dev_cqe_templ(struct jmnd_cmd_channel *cmd_channel, uint16_t cmd_op,
		struct jmnd_set_cqe_agg_templ *cqe_templ);

__rte_internal
int
jmnd2_cmd_set_dev_intr_templ(struct jmnd_cmd_channel *cmd_channel, uint16_t cmd_op,
		struct jmnd_set_intr_agg_templ *intr_templ);

__rte_internal
int
jmnd2_cmd_dev_unbind_templates(struct jmnd_cmd_channel *cmd_channel, uint16_t cmd_id,
		uint16_t cmd_op, uint16_t sfi);

__rte_internal
int
jmnd2_cmd_fw_qp_set(struct jmnd_cmd_channel *cmd_channel, void *in_mem, void *out_mem,
		uint16_t vnic_id, uint32_t qp_num);

__rte_internal
int
jmnd2_cmd_clean_vport_context(struct jmnd_cmd_channel *cmd_channel,
		struct jmnd_cmd_vport_ctx_upd *vport_ctx, uint32_t len);

#endif /* _JMND2_DEV_CMDS_H_ */
