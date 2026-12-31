/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_H_
#define _JMND2_H_

#include <stdint.h>
#include <unistd.h>
#include <sys/queue.h>
#include <rte_bitops.h>
#include <rte_time.h>
#include <rte_pci.h>
#include <rte_io.h>
#include <ethdev_driver.h>

#include "jmnd2_cmd_api.h"
#include "jmnd2_common_core.h"
#include "jmnd2_common_priv.h"
#include "jmnd2_dev_cmds.h"
#include "jmnd2_features.h"
#include "jmnd2_logs.h"
#include "jmnd2_common.h"

#define COMMON_CAP_TYPE 0x1
#define NET_CAP_TYPE 0x2
#define RDMA_CAP_TYPE 0x3
#define RESOURCE_CAP_TYPE 0x4

#define JMND2_MAX_UC_MAC_NUM 8
#define JMND2_MAX_MC_MAC_NUM 8

#define JMND2_SPEED_CAPA ( \
			 RTE_ETH_LINK_SPEED_200G | \
			 RTE_ETH_LINK_SPEED_100G | \
			 RTE_ETH_LINK_SPEED_25G)

#define JMND2_DEV_PRIVATE(priv) ((struct jmnd2_priv *)priv)

/* QSIZE: number of ring descs */
#define JMND2_MIN_QSIZE 64
#define JMND2_MAX_QSIZE 8192
#define JMND2_QSIZE_ALIGN 2

#define JMND2_NUM_VLANS 2
#define JMND2_PKT_OVERHEAD_MAX (RTE_ETHER_HDR_LEN + RTE_VLAN_HLEN * JMND2_NUM_VLANS)

#define JMND2_MRU_MAX 10240
#define JMND2_MRU(mtu)\
			((mtu) + JMND2_PKT_OVERHEAD_MAX)

#define JMND2_MTU_MAX (JMND2_MRU_MAX - JMND2_PKT_OVERHEAD_MAX)
#define JMND2_MAX_PKT_LEN JMND2_MRU_MAX
#define JMND2_MIN_RX_BUFSIZE 256
#define JMND2_MAX_SFI_NUM 4096

#define JMND2_STARTUP 0
#define JMND2_FEATURE_OK 1
#define JMND2_DEV_OK 2

struct jmnd2_cmd_transport_mem {
	void *cmd_in_mem;
	void *cmd_out_mem;
};

#define JMND2_VPORT_VF				RTE_BIT32(0)
#define JMND2_VPORT_TRUSTED_VF_EN		RTE_BIT32(1)

struct jmnd2_vport_info {
	uint16_t attr_flag;
	uint32_t uc_num;
	uint32_t mc_num;
	struct rte_ether_addr *uc_addrs;

	struct rte_ether_addr *mc_addrs;
};

struct jmnd2_cmd_chnl {
	struct jmnd_cmd_channel *adminq;
	struct jmnd_cmd_channel *cmdp;
	const struct rte_memzone *entry_base;
	uint8_t adminq_valid;
	uint8_t cmdp_valid;
};

struct jmnd2_init_info {
	struct jmnd_public_data *pub_data;
};

struct jmnd2_priv {
	struct {
		void *bar_addr[PCI_MAX_BAR_NUM];
		struct jmnd_p_cfg cfg;
		struct jmnd2_features features;
		struct jmnd2_cmd_chnl cmd_chnl;
		uint8_t dev_type;
		uint16_t device_id;
		uint16_t vendor_id;
		uint16_t fw_ver_major;
		uint16_t fw_ver_minor;
		uint16_t fw_revision;
		uint16_t max_queue_size;
		struct jmnd2_cmd_transport_mem cmd_mem;
		struct jmnd_public_data *pub_data;
		struct jmnd2_features fs_cap;
	};
	uint16_t subsystem_vendor_id;
	uint16_t subsystem_device_id;
	uint8_t revision_id;
	uint16_t max_queue_pairs;
	uint16_t started;
	/* Device properties. */
	uint8_t link_status;
	struct jmnd2_vport_info vport_info;

	uint32_t dev_port;			/* Device port number */
	uint32_t priv_port;			/* priv code for vnet or jmnd*/
	struct jmnd_dev_attr dev_attr;
};

#define JMND2_PF(vport)		(!((vport)->attr_flag & JMND2_VPORT_VF))
#define JMND2_VF(vport)		((vport)->attr_flag & JMND2_VPORT_VF)

#endif
