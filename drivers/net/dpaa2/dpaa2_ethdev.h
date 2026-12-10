/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright (c) 2015-2016 Freescale Semiconductor, Inc. All rights reserved.
 *   Copyright 2016-2026 NXP
 *
 */

#ifndef _DPAA2_ETHDEV_H
#define _DPAA2_ETHDEV_H

#include <rte_compat.h>
#include <rte_stdatomic.h>
#include <rte_spinlock.h>
#include <rte_time.h>
#include <rte_event_eth_rx_adapter.h>
#include <rte_pmd_dpaa2.h>

#include <bus_fslmc_driver.h>
#include <dpaa2_hw_pvt.h>
#include "dpaa2_tm.h"

#include <mc/fsl_dpni.h>
#include <mc/fsl_mc_sys.h>
#include <mc/fsl_dpmac.h>

#include "base/dpaa2_hw_dpni_annot.h"
#include "dpaa2_parser_decode.h"
#include "dpaa2_parse_dump.h"

#define DPAA2_RX_MBUF_MIN_HEADROOM \
	(sizeof(struct dpaa2_annot_hdr) + DPAA2_FD_PTA_SIZE)

static inline void
dpaa2_napi_lcore_set(struct dpaa2_queue_napi *napi, uint32_t lcore)
{
	napi->lcore = lcore;
	napi->stash_bound = false;
	napi->intr_bound = false;
	napi->stash_retry_tsc = 0;
	napi->intr_retry_tsc = 0;
}

static inline void
dpaa2_napi_pending_set(struct dpaa2_queue_napi *napi, uint32_t lcore)
{
	rte_bitset_set(napi->pending_lcores, lcore);
	napi->pending = true;
}

static inline void
dpaa2_napi_pending_clear(struct dpaa2_queue_napi *napi, uint32_t lcore)
{
	/* Refresh pending after all drained lcores have been cleared. */
	rte_bitset_clear(napi->pending_lcores, lcore);
}

static inline void
dpaa2_napi_pending_update(struct dpaa2_queue_napi *napi)
{
	napi->pending = rte_bitset_find_first_set(napi->pending_lcores,
		RTE_MAX_LCORE) >= 0;
}

static inline void
dpaa2_napi_pending_reset(struct dpaa2_queue_napi *napi)
{
	rte_bitset_init(napi->pending_lcores, RTE_MAX_LCORE);
	napi->pending = false;
}

static inline struct dpaa2_dpio_dev *
dpaa2_napi_sub_dpio_get(struct dpaa2_queue_napi *napi)
{
	return rte_atomic_load_explicit(&napi->sub_dpio, rte_memory_order_acquire);
}

static inline void
dpaa2_napi_sub_dpio_set(struct dpaa2_queue_napi *napi, struct dpaa2_dpio_dev *dpio)
{
	rte_atomic_store_explicit(&napi->sub_dpio, dpio, rte_memory_order_release);
}

#define DPAA2_MIN_RX_BUF_SIZE 512
#define DPAA2_MAX_RX_PKT_LEN  10240 /*WRIOP support*/
#define NET_DPAA2_PMD_DRIVER_NAME net_dpaa2

#define MAX_TCS			DPNI_MAX_TC
#define MAX_RX_QUEUES		128
#define MAX_TX_QUEUES		128
#define MAX_DPNI		8
#define DPAA2_MAX_CHANNELS	16

#define DPAA2_EXTRACT_PARAM_MAX_SIZE \
	RTE_ALIGN(sizeof(struct dpni_ext_set_rx_tc_dist), 256)

#define DPAA2_EXTRACT_ALLOC_KEY_MAX_SIZE 256

#define DPAA2_RX_DEFAULT_NBDESC 512

#define DPAA2_ETH_MAX_LEN (RTE_ETHER_MTU + \
			   RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN + \
			   VLAN_TAG_SIZE)

/*default tc to be used for ,congestion, distribution etc configuration. */
#define DPAA2_DEF_TC		0

/* Threshold for a Tx queue to *Enter* Congestion state.
 */
#define CONG_ENTER_TX_THRESHOLD   512

/* Threshold for a queue to *Exit* Congestion state.
 */
#define CONG_EXIT_TX_THRESHOLD    480

#define CONG_RETRY_COUNT 18000

/* RX queue tail drop threshold
 * currently considering 64 KB packets
 */
#define CONG_THRESHOLD_RX_BYTES_Q  (64 * 1024)
#define CONG_RX_OAL	128

/* Size of the input SMMU mapped memory required by MC */
#define DIST_PARAM_IOVA_SIZE DPAA2_EXTRACT_PARAM_MAX_SIZE

/* Enable TX Congestion control support
 * default is disable
 */
#define DPAA2_TX_CGR_OFF	RTE_BIT32(0)

/* Drop packets with parsing error in hw */
#define DPAA2_PARSE_ERR_DROP	RTE_BIT32(1)

/* Disable RX tail drop, default is enable */
#define DPAA2_RX_TAILDROP_OFF	RTE_BIT32(2)

/* Disable prefetch Rx mode to get exact requested packets */
#define DPAA2_NO_PREFETCH_RX	RTE_BIT32(3)

/* Driver level loop mode to simply transmit the ingress traffic */
#define DPAA2_RX_LOOPBACK_MODE	RTE_BIT32(4)

/* HW loopback the egress traffic to self ingress*/
#define DPAA2_TX_MAC_LOOPBACK_MODE	RTE_BIT32(5)

#define DPAA2_TX_SERDES_LOOPBACK_MODE	RTE_BIT32(6)

#define DPAA2_TX_DPNI_LOOPBACK_MODE	RTE_BIT32(7)

#define DPAA2_TX_CONF_ENABLE	RTE_BIT32(8)

#define DPAA2_TX_DYNAMIC_CONF_ENABLE	RTE_BIT32(9)

/* Disable data stashing (prefetch of packet data into CPU cache) */
#define DPAA2_RX_DATA_STASHING_OFF_FLAG		RTE_BIT32(10)

#define DPAA2_RX_ERROR_QUEUE_FLAG	RTE_BIT32(11)
#define DPAA2_RX_PRINT_PSR_RESULT_FLAG RTE_BIT32(12)
#define DPAA2_RX_RSS_HASH_FLAG RTE_BIT32(13)

/* DPDMUX index for DPMAC */
#define DPAA2_DPDMUX_DPMAC_IDX 0

#define DPAA2_TX_LOOPBACK_MODE \
	(DPAA2_TX_MAC_LOOPBACK_MODE | \
	DPAA2_TX_SERDES_LOOPBACK_MODE | \
	DPAA2_TX_DPNI_LOOPBACK_MODE)

#define DPAA2_RSS_OFFLOAD_ALL ( \
	RTE_ETH_RSS_L2_PAYLOAD | \
	RTE_ETH_RSS_IP | \
	RTE_ETH_RSS_UDP | \
	RTE_ETH_RSS_TCP | \
	RTE_ETH_RSS_SCTP | \
	RTE_ETH_RSS_MPLS | \
	RTE_ETH_RSS_C_VLAN | \
	RTE_ETH_RSS_S_VLAN | \
	RTE_ETH_RSS_ESP | \
	RTE_ETH_RSS_AH | \
	RTE_ETH_RSS_PPPOE)

/* LX2 FRC Parsed values (Little Endian) */
#define DPAA2_PKT_TYPE_ETHER \
	(DPAA2_PSR_SUMMARY_NONIP << DPAA2_PSR_SUMMARY_NON_IP_L2_BIT_SIZE)
#define DPAA2_PKT_TYPE_IPV4 \
	(DPAA2_PSR_SUMMARY_IPV4 << DPAA2_PSR_SUMMARY_L4_BIT_SIZE)
#define DPAA2_PKT_TYPE_IPV6 \
	(DPAA2_PSR_SUMMARY_IPV6 << DPAA2_PSR_SUMMARY_L4_BIT_SIZE)

#define DPAA2_PKT_TYPE_IPV4_FRAG \
	(DPAA2_PSR_SUMMARY_IP_FRAG | DPAA2_PKT_TYPE_IPV4)
#define DPAA2_PKT_TYPE_IPV6_FRAG \
	(DPAA2_PSR_SUMMARY_IP_FRAG | DPAA2_PKT_TYPE_IPV6)
#define DPAA2_PKT_TYPE_IPV4_EXT \
	(DPAA2_PSR_SUMMARY_IP_OPTION | DPAA2_PKT_TYPE_IPV4)
#define DPAA2_PKT_TYPE_IPV6_EXT \
	(DPAA2_PSR_SUMMARY_IP_OPTION | DPAA2_PKT_TYPE_IPV6)
#define DPAA2_PKT_TYPE_IPV4_TCP \
	(DPAA2_PSR_SUMMARY_TCP | DPAA2_PKT_TYPE_IPV4)
#define DPAA2_PKT_TYPE_IPV6_TCP \
	(DPAA2_PSR_SUMMARY_TCP | DPAA2_PKT_TYPE_IPV6)
#define DPAA2_PKT_TYPE_IPV4_UDP \
	(DPAA2_PSR_SUMMARY_UDP | DPAA2_PKT_TYPE_IPV4)
#define DPAA2_PKT_TYPE_IPV6_UDP \
	(DPAA2_PSR_SUMMARY_UDP | DPAA2_PKT_TYPE_IPV6)
#define DPAA2_PKT_TYPE_IPV4_ESP \
	(DPAA2_PSR_SUMMARY_IPSEC_ESP | DPAA2_PKT_TYPE_IPV4)
#define DPAA2_PKT_TYPE_IPV6_ESP \
	(DPAA2_PSR_SUMMARY_IPSEC_ESP | DPAA2_PKT_TYPE_IPV6)
#define DPAA2_PKT_TYPE_IPV4_GTPU \
	(DPAA2_PSR_SUMMARY_GTPU | DPAA2_PKT_TYPE_IPV4)
#define DPAA2_PKT_TYPE_IPV6_GTPU \
	(DPAA2_PSR_SUMMARY_GTPU | DPAA2_PKT_TYPE_IPV6)
#define DPAA2_PKT_TYPE_IPV4_GTPC \
	(DPAA2_PSR_SUMMARY_GTPC | DPAA2_PKT_TYPE_IPV4)
#define DPAA2_PKT_TYPE_IPV6_GTPC \
	(DPAA2_PSR_SUMMARY_GTPC | DPAA2_PKT_TYPE_IPV6)

#define DPAA2_PKT_TYPE_VLAN_1	0x0100
#define DPAA2_PKT_TYPE_VLAN_2	0x0200
#define DPAA2_PKT_TYPE_VLAN \
	(DPAA2_PKT_TYPE_VLAN_1 | DPAA2_PKT_TYPE_VLAN_2)

/* mac counters */
#define DPAA2_MAC_NUM_STATS            (DPMAC_CNT_EGR_CONTROL_FRAME + 1)
#define DPAA2_MAC_STATS_INDEX_DMA_SIZE (DPAA2_MAC_NUM_STATS * sizeof(uint32_t))
#define DPAA2_MAC_STATS_VALUE_DMA_SIZE (DPAA2_MAC_NUM_STATS * sizeof(uint64_t))

/* Maximum SG segments */
#define DPAA2_MAX_SGS 128
/* SG pool size */
#define DPAA2_POOL_SIZE 2048
/* SG pool cache size */
#define DPAA2_POOL_CACHE_SIZE 256

/* Externally defined */
extern const struct rte_flow_ops dpaa2_flow_ops;

extern const struct rte_tm_ops dpaa2_tm_ops;

#define DPAA2_FAPR_SIZE \
	(sizeof(struct dpaa2_annot_hdr) - \
	offsetof(struct dpaa2_annot_hdr, word3))

#define DPAA2_PR_NXTHDR_OFFSET 0

#define DPAA2_FAFE_PSR_OFFSET 2
#define DPAA2_FAFE_PSR_SIZE 2

#define DPAA2_FAF_PSR_OFFSET 4
#define DPAA2_FAF_PSR_SIZE 12

#define DPAA2_FAF_TOTAL_SIZE \
	(DPAA2_FAFE_PSR_SIZE + DPAA2_FAF_PSR_SIZE)

/* Just most popular Frame attribute flags (FAF) here.*/
enum dpaa2_rx_faf_offset {
	/* Set by SP start*/
	FAFE_VXLAN_IN_VLAN_FRAM = 7,
	FAFE_VXLAN_IN_IPV4_FRAM = 3,
	FAFE_VXLAN_IN_IPV6_FRAM = 4,
	FAFE_VXLAN_IN_UDP_FRAM = 6,
	FAFE_VXLAN_IN_TCP_FRAM = 5,

	FAFE_ECPRI_FRAM = 0,
	FAFE_ECPRI_MSG_TYPE_BIT0 = 3,
	FAFE_ECPRI_MSG_TYPE_BIT1 = 4,
	FAFE_ECPRI_MSG_TYPE_BIT2 = 5,
	/* Set by SP end*/

	FAF_GTP_PRIMED_FRAM = 1 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_PTP_FRAM = 3 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_VXLAN_FRAM = 4 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_ETH_FRAM = 10 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_LLC_SNAP_FRAM = 18 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_VLAN_FRAM = 21 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_PPPOE_PPP_FRAM = 25 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_MPLS_FRAM = 27 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_ARP_FRAM = 30 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_IPV4_FRAM = 34 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_IPV6_FRAM = 42 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_IP_FRAM = 48 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_IP_FRAG_FRAM = 50 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_ICMP_FRAM = 57 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_IGMP_FRAM = 58 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_GRE_FRAM = 65 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_UDP_FRAM = 70 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_TCP_FRAM = 72 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_IPSEC_FRAM = 77 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_IPSEC_ESP_FRAM = 78 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_IPSEC_AH_FRAM = 79 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_SCTP_FRAM = 81 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_DCCP_FRAM = 83 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_GTP_FRAM = 87 + DPAA2_FAFE_PSR_SIZE * 8,
	FAF_ESP_FRAM = 89 + DPAA2_FAFE_PSR_SIZE * 8,
};

/* FAF bit numbering is MSB-first within each byte. */
#define DPAA2_FAFE_BYTE_MASK(bit) RTE_BIT32(CHAR_BIT - 1 - (bit))

#define DPAA2_ECPRI_FAFE_PRESENT DPAA2_FAFE_BYTE_MASK(FAFE_ECPRI_FRAM)
#define DPAA2_ECPRI_FAFE_TYPE_BIT0 DPAA2_FAFE_BYTE_MASK(FAFE_ECPRI_MSG_TYPE_BIT0)
#define DPAA2_ECPRI_FAFE_TYPE_BIT1 DPAA2_FAFE_BYTE_MASK(FAFE_ECPRI_MSG_TYPE_BIT1)
#define DPAA2_ECPRI_FAFE_TYPE_BIT2 DPAA2_FAFE_BYTE_MASK(FAFE_ECPRI_MSG_TYPE_BIT2)

enum dpaa2_ecpri_fafe_type {
	ECPRI_FAFE_TYPE_0 = DPAA2_ECPRI_FAFE_PRESENT,
	ECPRI_FAFE_TYPE_1 = DPAA2_ECPRI_FAFE_PRESENT |
		DPAA2_ECPRI_FAFE_TYPE_BIT0,
	ECPRI_FAFE_TYPE_2 = DPAA2_ECPRI_FAFE_PRESENT |
		DPAA2_ECPRI_FAFE_TYPE_BIT1,
	ECPRI_FAFE_TYPE_3 = DPAA2_ECPRI_FAFE_PRESENT |
		DPAA2_ECPRI_FAFE_TYPE_BIT0 | DPAA2_ECPRI_FAFE_TYPE_BIT1,
	ECPRI_FAFE_TYPE_4 = DPAA2_ECPRI_FAFE_PRESENT |
		DPAA2_ECPRI_FAFE_TYPE_BIT2,
	ECPRI_FAFE_TYPE_5 = DPAA2_ECPRI_FAFE_PRESENT |
		DPAA2_ECPRI_FAFE_TYPE_BIT0 | DPAA2_ECPRI_FAFE_TYPE_BIT2,
	ECPRI_FAFE_TYPE_6 = DPAA2_ECPRI_FAFE_PRESENT |
		DPAA2_ECPRI_FAFE_TYPE_BIT1 | DPAA2_ECPRI_FAFE_TYPE_BIT2,
	ECPRI_FAFE_TYPE_7 = DPAA2_ECPRI_FAFE_PRESENT |
		DPAA2_ECPRI_FAFE_TYPE_BIT0 | DPAA2_ECPRI_FAFE_TYPE_BIT1 |
		DPAA2_ECPRI_FAFE_TYPE_BIT2
};

#define DPAA2_PR_ETH_OFF_OFFSET 19
#define DPAA2_PR_TCI_OFF_OFFSET 21
#define DPAA2_PR_LAST_ETYPE_OFFSET 23
#define DPAA2_PR_L3_OFF_OFFSET 27
#define DPAA2_PR_L4_OFF_OFFSET 30
#define DPAA2_PR_L5_OFF_OFFSET 31
#define DPAA2_PR_NXTHDR_OFF_OFFSET 34

#define DPAA2_FS_FLC_FS_MARK_OFFSET \
	(DPAA2_FLC_DATA_STASHING + DPAA2_FLC_STASHING_MAX_BIT_SIZE)

#define DPAA2_FS_FLC_TC_OFFSET \
	(DPAA2_FS_FLC_FS_MARK_OFFSET + DPAA2_FLC_STASHING_MAX_BIT_SIZE)

#define DPAA2_FS_FLC_TC_BIT_SIZE (sizeof(uint8_t) * 8)
#define DPAA2_FS_FLC_TC_MASK ((1 << DPAA2_FS_FLC_TC_BIT_SIZE) - 1)

#define DPAA2_FS_FLC_FLOW_OFFSET \
	(DPAA2_FS_FLC_TC_OFFSET + DPAA2_FS_FLC_TC_BIT_SIZE)

#define DPAA2_ECPRI_MAX_EXTRACT_NB 8

struct ipv4_sd_addr_extract_rule {
	uint32_t ipv4_src;
	uint32_t ipv4_dst;
};

struct ipv6_sd_addr_extract_rule {
	uint8_t ipv6_src[NH_FLD_IPV6_ADDR_SIZE];
	uint8_t ipv6_dst[NH_FLD_IPV6_ADDR_SIZE];
};

struct ipv4_ds_addr_extract_rule {
	uint32_t ipv4_dst;
	uint32_t ipv4_src;
};

struct ipv6_ds_addr_extract_rule {
	uint8_t ipv6_dst[NH_FLD_IPV6_ADDR_SIZE];
	uint8_t ipv6_src[NH_FLD_IPV6_ADDR_SIZE];
};

union ip_addr_extract_rule {
	struct ipv4_sd_addr_extract_rule ipv4_sd_addr;
	struct ipv6_sd_addr_extract_rule ipv6_sd_addr;
	struct ipv4_ds_addr_extract_rule ipv4_ds_addr;
	struct ipv6_ds_addr_extract_rule ipv6_ds_addr;
};

union ip_src_addr_extract_rule {
	uint32_t ipv4_src;
	uint8_t ipv6_src[NH_FLD_IPV6_ADDR_SIZE];
};

union ip_dst_addr_extract_rule {
	uint32_t ipv4_dst;
	uint8_t ipv6_dst[NH_FLD_IPV6_ADDR_SIZE];
};

enum ip_addr_extract_type {
	IP_NONE_ADDR_EXTRACT,
	IP_SRC_EXTRACT,
	IP_DST_EXTRACT,
	IP_SRC_DST_EXTRACT,
	IP_DST_SRC_EXTRACT
};

enum key_prot_type {
	/* HW extracts from standard protocol fields*/
	DPAA2_NET_PROT_KEY,
	/* HW extracts from FAF of PR*/
	DPAA2_FAF_KEY,
	/* HW extracts from PR other than FAF*/
	DPAA2_PR_KEY
};

struct key_prot_field {
	enum key_prot_type type;
	enum net_prot prot;
	uint32_t key_field;
};

struct dpaa2_raw_region {
	uint8_t raw_start;
	uint8_t raw_size;
};

struct dpaa2_key_profile {
	uint8_t num;
	uint8_t key_offset[DPKG_MAX_NUM_OF_EXTRACTS];
	uint8_t key_size[DPKG_MAX_NUM_OF_EXTRACTS];

	enum ip_addr_extract_type ip_addr_type;
	uint8_t ip_addr_extract_pos;
	uint8_t ip_addr_extract_off;

	uint8_t raw_extract_pos;
	uint8_t raw_extract_off;
	uint8_t raw_extract_num;

	uint8_t l4_src_port_present;
	uint8_t l4_src_port_pos;
	uint8_t l4_src_port_offset;
	uint8_t l4_dst_port_present;
	uint8_t l4_dst_port_pos;
	uint8_t l4_dst_port_offset;
	struct key_prot_field prot_field[DPKG_MAX_NUM_OF_EXTRACTS];
	uint16_t key_max_size;
	struct dpaa2_raw_region raw_region;
};

struct dpaa2_key_extract {
	struct dpkg_profile_cfg dpkg;
	struct dpaa2_key_profile key_profile;
};

struct extract_s {
	struct dpaa2_key_extract qos_key_extract;
	struct dpaa2_key_extract tc_key_extract[MAX_TCS];
	uint8_t *qos_extract_param;
	uint8_t *tc_extract_param[MAX_TCS];
};

struct dpaa2_rx_cg_desc {
	uint8_t cgid_in_use;
	uint32_t cg_nb_desc;
	bool cg_dirty;
};

enum dpaa2_rx_intr_dpio_mode {
	DPAA2_RX_INTR_DPIO_PER_LCORE = 0,
	DPAA2_RX_INTR_DPIO_PER_QUEUE = 1
};

enum dpaa2_tx_conf_type {
	DPAA2_TX_NO_CONF,
	DPAA2_TX_ABSOLUTE_CONF,
	DPAA2_TX_DYNAMIC_CONF
};

struct dpaa2_dev_tm_sync {
	bool rx_tm_en;
	bool tx_tm_en;
	bool debug_en;
	bool tx_tm_mismatch_warned;
	int rx_ts_offset;
	uint64_t rx_ts_flag;
	/* Stores correction offset for one step timestamping */
	RTE_ATOMIC(uint16_t) tx_tm_offset;
	RTE_ATOMIC(bool) tx_tm_udp;
	/* Latest unread PTP Rx timestamp; the lock also protects validity. */
	rte_spinlock_t rx_timestamp_lock;
	uint64_t rx_timestamp;
	bool rx_timestamp_valid;
	/* Pollers inspect validity only; publication and consumption take the lock. */
	rte_spinlock_t tx_timestamp_lock;
	uint64_t tx_timestamp;

	RTE_ATOMIC(bool) tx_timestamp_valid;
	RTE_ATOMIC(struct dpaa2_queue *) txq;
	rte_spinlock_t tx_conf_lock[MAX_TX_QUEUES];
};

struct dpaa2_dev_priv {
	void *hw;
	int32_t hw_id;
	int32_t qdid;
	int32_t mem_ops_index;
	uint16_t token;
	uint16_t port_id;
	uint8_t nb_tx_queues;
	uint8_t nb_rx_queues;
	uint32_t options;
	struct dpaa2_queue *q_base;
	void *rx_vq[MAX_RX_QUEUES];
	struct dpni_queue rx_queue_cfg[MAX_RX_QUEUES]; /* Last successful DPNI Rx configuration. */
	bool rx_queue_cfg_valid[MAX_RX_QUEUES];
	void *tx_vq[MAX_TX_QUEUES];
	struct rte_mempool *tx_sg_pool;
	bool tx_sg_pool_owned; /**< False when borrowing an application Rx pool */
	void *tx_conf_vq[MAX_TX_QUEUES];
	void *rx_err_vq;
	enum dpaa2_tx_conf_type tx_conf_type;
	bool tx_conf_requested;
	bool tx_dyn_conf_requested;

	RTE_ATOMIC(uint64_t) tx_conf_pending;
	uint32_t flags; /*dpaa2 config flags */
	uint8_t max_mac_filters;
	uint8_t max_vlan_filters;
	uint8_t num_rx_tc;
	uint8_t num_tx_tc;
	uint16_t qos_entries;
	uint16_t fs_entries;
	uint8_t dist_queues;
	uint8_t num_channels;
	uint8_t en_loose_ordered;
	uint8_t max_cgs;
	struct dpaa2_rx_cg_desc cg_desc[MAX_TCS];
	bool rx_release_pending[MAX_RX_QUEUES];
	uint16_t evq_attach_num;

	/* Current hash distribution size per RX TC, written by
	 * dpaa2_setup_flow_dist_size() and read by reta_query / reta_update.
	 * Zero means "use default" (= nb_rx_queues clamped to dist_queues).
	 */
	uint16_t dist_size_cur[MAX_TCS];

	uint16_t dpni_ver_major;
	uint16_t dpni_ver_minor;
	uint32_t speed_capa;

	enum rte_dpaa2_dev_type ep_dev_type;   /**< Endpoint Device Type */
	uint16_t ep_object_id;                 /**< Endpoint DPAA2 Object ID */
	char ep_name[RTE_DEV_NAME_MAX_LEN];

	struct extract_s extract;
	struct dpaa2_dev_tm_sync tm_sync;

	rte_spinlock_t lpbk_qp_lock;

	bool sp_protocol;
	bool tm_mapping_frozen;
	uint8_t channel_inuse;
	/* Rx-interrupt mode latched at the first dev_configure */
	uint8_t intr_mode;
	uint8_t intr_mode_set;
	enum dpaa2_rx_intr_dpio_mode rx_intr_dpio_mode;
	/* for mac counters */
	uint32_t *cnt_idx_dma_mem;
	uint64_t *cnt_values_dma_mem;
	uint64_t cnt_idx_iova, cnt_values_iova;
	struct mc_version mc_rev;
	uint32_t svr_family;
	struct dpaa2_dprtc_dev *rtc_handle;

	struct dpaa2_dev_flow *curr;
	LIST_HEAD(, dpaa2_dev_flow) flows;
	LIST_HEAD(nodes, dpaa2_tm_node) nodes;
	LIST_HEAD(shaper_profiles, dpaa2_tm_shaper_profile) shaper_profiles;
};

#define DPNI_GET_MAC_SUPPORTED_IFS_VER_MAJOR	8
#define DPNI_GET_MAC_SUPPORTED_IFS_VER_MINOR	6

static inline int dpaa2_dev_cmp_dpni_ver(struct dpaa2_dev_priv *priv,
					 uint16_t ver_major, uint16_t ver_minor)
{
	if (priv->dpni_ver_major == ver_major)
		return priv->dpni_ver_minor - ver_minor;
	return priv->dpni_ver_major - ver_major;
}

static inline void
dpaa2_dev_rx_print_parser_result(const struct dpaa2_dev_priv *priv,
	const struct qbman_fd *fd)
{
	size_t fd_addr;
	void *hw_annot_addr;

	if (likely(!(priv->flags & DPAA2_RX_PRINT_PSR_RESULT_FLAG)))
		return;

	if (priv->svr_family == SVR_LX2160A)
		dpaa2_print_fd_frc(fd);

	fd_addr = (size_t)DPAA2_IOVA_TO_VADDR(DPAA2_GET_FD_ADDR(fd));
	hw_annot_addr = (void *)(fd_addr + DPAA2_FD_PTA_SIZE);
	dpaa2_print_parse_result(hw_annot_addr, priv->sp_protocol);
}

static inline void
dpaa2_dev_rx_print_mbuf_result(const struct dpaa2_dev_priv *priv,
	const struct rte_mbuf *m, struct dpaa2_queue *rxq)
{
	uint32_t i;

	if (likely(!(priv->flags & DPAA2_RX_PRINT_PSR_RESULT_FLAG)))
		return;

	if (!(m->ol_flags & RTE_MBUF_F_RX_FDIR) &&
		(m->ol_flags & RTE_MBUF_F_RX_RSS_HASH)) {
		dpaa2_dump_print("Balanced with hash(0x%08x)\r\n", m->hash.rss);
	}

	if (rxq == priv->rx_err_vq) {
		dpaa2_dump_print("Received on error queue\r\n");
		return;
	}

	for (i = 0; i < priv->nb_rx_queues; i++) {
		if (rxq == priv->rx_vq[i])
			break;
	}
	if (i == priv->nb_rx_queues) {
		dpaa2_dump_print("Received on invalid rxq\r\n");
		return;
	}

	dpaa2_dump_print("Received on TC%d-flow%d(rxq%d)\r\n",
		rxq->tc_index, rxq->flow_id, i);
}

static inline void
dpaa2_timestamp_debug(const struct dpaa2_dev_tm_sync *tm_sync,
	const char *prefix, uint64_t timestamp)
{
	struct timespec ts;

	if (likely(!tm_sync->debug_en))
		return;

	ts = rte_ns_to_timespec(timestamp);
	dpaa2_dump_print("DPAA2 TS DBG: %s: ns(%" PRIu64 ")->%" PRId64
		" seconds/%" PRId64 " nanoseconds",
		prefix, timestamp, (int64_t)ts.tv_sec, (int64_t)ts.tv_nsec);
}

int dpaa2_distset_to_dpkg_profile_cfg(uint64_t req_dist_set,
				      struct dpkg_profile_cfg *kg_cfg);

int dpaa2_setup_flow_dist(struct rte_eth_dev *eth_dev,
		uint64_t req_dist_set, int tc_index);

int dpaa2_setup_flow_dist_size(struct rte_eth_dev *eth_dev,
		uint64_t req_dist_set, int tc_index, uint16_t dist_size);

int dpaa2_remove_flow_dist(struct rte_eth_dev *eth_dev,
			   uint8_t tc_index);

/* Program all configured Rx TC pools while the DPNI is disabled. */
int dpaa2_dev_set_rx_pools(struct rte_eth_dev *dev);

__rte_internal
struct rte_mbuf *
dpaa2_dev_rx_fd_to_mbuf(struct dpaa2_queue *rxq, const struct qbman_fd *fd);

/* Standalone queues have no eventdev owner and require strict detach. */
__rte_internal
int
dpaa2_eth_scheduler_attach(const struct rte_eth_dev *dev, int rx_queue_id,
	struct dpaa2_dpcon_dev *dpcon,
	const struct rte_event_eth_rx_adapter_queue_conf *queue_conf);

__rte_internal
int
dpaa2_eth_scheduler_detach(struct dpaa2_queue *rxq);

__rte_internal
int dpaa2_eth_eventq_attach(const struct rte_eth_dev *dev,
		int eth_rx_queue_id,
		struct dpaa2_dpcon_dev *dpcon,
		const struct rte_event_eth_rx_adapter_queue_conf *queue_conf,
		const void *event_owner);

/* event_ctx is NULL unless a matching owned binding was successfully removed. */
__rte_internal
int dpaa2_eth_eventq_detach(const struct rte_eth_dev *dev,
		int eth_rx_queue_id, const void *event_owner,
		struct dpaa2_event_ctx **event_ctx);

typedef int (*dpaa2_eth_eventq_cleanup_t)(struct rte_eth_dev *dev);

/**
 * Register a process-local callback that prepares all Rx event owners for close.
 * Return zero only after this Ethernet device's owned Rx bindings are removed.
 * Keep the callback valid until all native event bindings have been removed.
 */
__rte_internal
void dpaa2_eth_eventq_cleanup_register(dpaa2_eth_eventq_cleanup_t cb);

static __rte_always_inline void
dpaa2_dev_qbman_pull(struct qbman_pull_desc *pulldesc, uint32_t id,
	uint8_t numframes, struct qbman_result *v_storage, uint64_t p_storage,
	bool by_channel, enum qbman_pull_type_e dct)
{
	qbman_pull_desc_clear(pulldesc);
	qbman_pull_desc_set_numframes(pulldesc, numframes);
	if (by_channel)
		qbman_pull_desc_set_channel(pulldesc, id, dct);
	else
		qbman_pull_desc_set_fq(pulldesc, id);
	qbman_pull_desc_set_storage(pulldesc, v_storage, p_storage, 1);
}

__rte_internal
void
dpaa2_dev_rx_active_dq_storage(struct queue_storage_info_t *q_storage,
	struct dpaa2_dpio_dev *dpio, uint32_t id, uint8_t pull_size,
	bool by_channel, enum qbman_pull_type_e dct);

struct qbman_result *
dpaa2_dev_rx_wait_active_dq(struct queue_storage_info_t *q_storage,
	struct qbman_result *dq, struct dpaa2_dpio_dev *dpio, bool clear_active);

int
dpaa2_dev_rx_queue_bind(struct dpaa2_queue *rxq);

int
dpaa2_dev_rx_queue_drain(struct dpaa2_queue *rxq);

uint16_t
dpaa2_dev_rx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts);
uint16_t
dpaa2_dev_loopback_rx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts);
uint16_t
dpaa2_dev_prefetch_rx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts);
void dpaa2_dev_process_parallel_event(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev);
void dpaa2_dev_process_atomic_event(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev);
void dpaa2_dev_process_ordered_event(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev);
uint16_t dpaa2_dev_tx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts);
uint16_t dpaa2_dev_tx_ordered(void *queue, struct rte_mbuf **bufs,
			      uint16_t nb_pkts);
__rte_internal
uint16_t dpaa2_dev_tx_multi_txq_ordered(void **queue,
		struct rte_mbuf **bufs, uint16_t nb_pkts, bool same_q);

struct rte_mbuf *dpaa2_dev_eqresp_cb(const struct qbman_fd *fd, void *dpaa2_q);
void dpaa2_flow_clean(struct rte_eth_dev *dev);
uint16_t dpaa2_dev_tx_conf(void *txq, int drain);
int dpaa2_dev_tx_conf_drain(struct rte_eth_dev *dev);
int dpaa2_dev_tx_timestamp_poll(struct rte_eth_dev *dev);

int
dpaa2_timesync_enable(struct rte_eth_dev *dev);
int
dpaa2_timesync_disable(struct rte_eth_dev *dev);
int
dpaa2_timesync_read_time(struct rte_eth_dev *dev, struct timespec *timestamp);
int
dpaa2_timesync_write_time(struct rte_eth_dev *dev, const struct timespec *timestamp);
int
dpaa2_timesync_adjust_time(struct rte_eth_dev *dev, int64_t delta);
int
dpaa2_timesync_read_rx_timestamp(struct rte_eth_dev *dev,
	struct timespec *timestamp, uint32_t flags __rte_unused);
int
dpaa2_timesync_read_tx_timestamp(struct rte_eth_dev *dev,
	struct timespec *timestamp);

int dpaa2_dev_recycle_config(struct rte_eth_dev *eth_dev);
int dpaa2_dev_recycle_deconfig(struct rte_eth_dev *eth_dev);

void
dpaa2_dev_mac_setup_stats(struct rte_eth_dev *dev);

#endif /* _DPAA2_ETHDEV_H */
