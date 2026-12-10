/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright (c) 2016 Freescale Semiconductor, Inc. All rights reserved.
 *   Copyright 2016-2026 NXP
 *
 */

#ifndef _DPAA2_HW_PVT_H_
#define _DPAA2_HW_PVT_H_

#include <rte_compat.h>
#include <rte_bitset.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_pause.h>
#include <rte_ring.h>
#include <rte_stdatomic.h>
#include <rte_eventdev.h>
#include <dpaax_iova_table.h>

#include <mc/fsl_mc_sys.h>
#include <mc/fsl_dpci.h>
#include <fsl_qbman_portal.h>
#include <bus_fslmc_driver.h>

#ifndef false
#define false      0
#endif
#ifndef true
#define true       1
#endif
#define lower_32_bits(x) ((uint32_t)(x))
#define upper_32_bits(x) ((uint32_t)(((x) >> 16) >> 16))

#ifndef VLAN_TAG_SIZE
#define VLAN_TAG_SIZE   4 /** < Vlan Header Length */
#endif

/* Maximum number of slots available in TX ring */
#define MAX_TX_RING_SLOTS			32
#define DPAA2_EQRESP_MAX_ENTRIES		(MAX_TX_RING_SLOTS * 4)
#define DPAA2_EQRESP_NO_SLOT		UINT16_MAX
#define DPAA2_EQRESP_ENQUEUE_ERR_FMT	"DPAA2 EQRESP ring %s enqueue failed (%d)"

/* Maximum number of slots available in EQCR */
#define DPAA2_EQCR_RING_SIZE		8
/* Maximum number of slots available in EQCR on LX2 */
#define DPAA2_LX2_EQCR_RING_SIZE	32

/* Maximum frames per volatile dequeue command, not the portal DQRR depth */
#define DPAA2_DQRR_RING_SIZE		16
/* Maximum frames per volatile dequeue command on LX2 */
#define DPAA2_LX2_DQRR_RING_SIZE	32
#define DPAA2_MAX_PULL_SIZE \
	RTE_MAX(DPAA2_DQRR_RING_SIZE, DPAA2_LX2_DQRR_RING_SIZE)

/* EQCR shift to get EQCR size (2 >> 3) = 8 for LS2/LS2 */
#define DPAA2_EQCR_SHIFT		3
/* EQCR shift to get EQCR size for LX2 (2 >> 5) = 32 for LX2 */
#define DPAA2_LX2_EQCR_SHIFT		5

/* Flag to determine an ordered queue mbuf */
#define DPAA2_ENQUEUE_FLAG_ORP		(1ULL << 30)
#define DPAA2_EQCR_STRICT_SHIFT		29
#define DPAA2_EQCR_STRICT_MASK		(1U << DPAA2_EQCR_STRICT_SHIFT)
/* ORP ID shift and mask */
#define DPAA2_EQCR_OPRID_SHIFT		16
#define DPAA2_EQCR_OPRID_MASK		0x1FFF0000
/* Sequence number shift and mask */
#define DPAA2_EQCR_SEQNUM_SHIFT		0
#define DPAA2_EQCR_SEQNUM_MASK		0x0000FFFF

#define DPAA2_SWP_CENA_REGION		0
#define DPAA2_SWP_CINH_REGION		1
#define DPAA2_SWP_CENA_MEM_REGION	2

#define DPAA2_MAX_TX_RETRY_COUNT	10000

#define MC_PORTAL_INDEX		0
#define NUM_DPIO_REGIONS	2
#define NUM_DQS_PER_QUEUE       2

/* Maximum release/acquire from QBMAN */
#define DPAA2_MBUF_MAX_ACQ_REL	7

#define DPAA2_MEMPOOL_OPS_NAME		"dpaa2"

#define MAX_BPID 256
#define DPAA2_FD_PTA_SIZE		0

/* we will re-use the HEADROOM for annotation in RX */
#define DPAA2_HW_BUF_RESERVE	0
#define DPAA2_PACKET_LAYOUT_ALIGN	64 /*changing from 256 */

#define DPAA2_INVALID_FLOW_ID 0xffff
#define DPAA2_INVALID_FQ_ID ((uint32_t)(-1))
#define DPAA2_INVALID_CGID 0xff

#define SEC_FLC_DHR_OUTBOUND	(-114)
#define SEC_FLC_DHR_INBOUND	0

/** Consider aligning with 8 bytes to multiply point size with 2.*/
#define DPAA2_SEC_SIMPLE_FD_OB_MIN \
	((-SEC_FLC_DHR_OUTBOUND) + sizeof(void *) * 2)

#define DPAA2_SEC_SIMPLE_FD_IB_MIN \
	((-SEC_FLC_DHR_INBOUND) + sizeof(void *) * 2)

enum dpaa2_queue_order_type {
	DPAA2_QUEUE_NONE_ORDER,
	DPAA2_QUEUE_HOLD_ACTIVE_ORDER,
	DPAA2_QUEUE_LOOSE_ORP_ORDER,
	DPAA2_QUEUE_STRICT_ORP_ORDER,
};

static __rte_always_inline int
dpaa2_eventq_attach_plan(uint8_t sched_type, bool strict_orp, bool *hold_active,
	bool *enable_orp, enum dpaa2_queue_order_type *order_type)
{
	*hold_active = false;
	*enable_orp = false;
	*order_type = DPAA2_QUEUE_NONE_ORDER;

	if (sched_type == RTE_SCHED_TYPE_PARALLEL)
		return 0;
	if (sched_type == RTE_SCHED_TYPE_ATOMIC) {
		*hold_active = true;
		*order_type = DPAA2_QUEUE_HOLD_ACTIVE_ORDER;
		return 0;
	}
	if (sched_type == RTE_SCHED_TYPE_ORDERED) {
		*enable_orp = true;
		*order_type = strict_orp ?
			DPAA2_QUEUE_STRICT_ORP_ORDER : DPAA2_QUEUE_LOOSE_ORP_ORDER;
		return 0;
	}
	return -EINVAL;
}

static __rte_always_inline void
dpaa2_eventq_detach_plan(enum dpaa2_queue_order_type order_type,
	bool hold_active_cfg, bool *clear_hold_active, bool *retire_opr)
{
	*clear_hold_active = order_type == DPAA2_QUEUE_HOLD_ACTIVE_ORDER ||
		hold_active_cfg;
	*retire_opr = order_type == DPAA2_QUEUE_LOOSE_ORP_ORDER ||
		order_type == DPAA2_QUEUE_STRICT_ORP_ORDER;
}

static __rte_always_inline void
dpaa2_orp_config_helper(struct opr_cfg *ocfg, bool strict, uint32_t svr_family)
{
	memset(ocfg, 0, sizeof(*ocfg));
	/* Restoration window size = 256 frames */
	ocfg->oprrws = 3;
	/* Restoration window size = 512 frames for LX2 */
	if (svr_family == SVR_LX2160A)
		ocfg->oprrws = 4;
	/* Auto advance NESN window enabled */
	ocfg->oa = 1;
	/* Late arrival window size disabled */
	ocfg->olws = 0;
	/* ORL resource exhaustion advance NESN disabled */
	ocfg->oeane = 0;
	/* Strict ordering enabled (loose ordering disabled) */
	ocfg->oloe = strict ? 0 : 1;
}

#define DPAA2_PORTAL_DEQUEUE_DEPTH	32
struct dpaa2_portal_dqrr {
	struct rte_mbuf *mbuf[DPAA2_PORTAL_DEQUEUE_DEPTH];
	uint32_t generation[DPAA2_PORTAL_DEQUEUE_DEPTH];
	uint64_t dqrr_held;
	uint8_t dqrr_size;
};

struct dpaa2_dpio_dev {
	TAILQ_ENTRY(dpaa2_dpio_dev) next;
		/**< Pointer to Next device instance */
	uint16_t index; /**< Index of a instance in the list */
	RTE_ATOMIC(uint16_t) ref_count;
		/**< How many thread contexts are sharing this.*/
	struct fsl_mc_io *dpio; /** handle to DPIO portal object */
	uint16_t token;
	struct qbman_swp *sw_portal; /** SW portal object */
	struct qbman_result *active_dqs; /**< Active volatile dequeue storage */
	uint8_t max_pull_size; /**< Maximum frames per volatile dequeue command */
	uint8_t max_eqcr_size; /**< Maximum enqueue batch size */
	const struct qbman_result *dqrr[4];
		/**< DQRR Entry for this SW portal */
	void *mc_portal; /**< MC Portal for configuring this device */
	uintptr_t qbman_portal_ce_paddr;
		/**< Physical address of Cache Enabled Area */
	uintptr_t ce_size; /**< Size of the CE region */
	uintptr_t qbman_portal_ci_paddr;
		/**< Physical address of Cache Inhibit Area */
	uintptr_t ci_size; /**< Size of the CI region */
	struct rte_intr_handle *intr_handle; /* Interrupt related info */
	int32_t vfio_fd;
	uint32_t num_irqs;
	int32_t intr_index; /**< Selected IRQ index, or -1 before eventfd setup */
	int32_t	epoll_fd; /**< Owned private epoll fd, or -1; excludes application epoll */
	int32_t hw_id; /**< An unique ID of this DPIO device instance */
	uint8_t intr_enabled; /**< DQRI portal interrupt already set up */
	uint16_t ethrx_intr_refcnt; /**< rx queues currently armed on this portal */
	bool dqrr_vec_enable;
	struct dpaa2_portal_dqrr dpaa2_held_bufs;
};

static __rte_always_inline void
dpaa2_dq_atomic_save(const struct qbman_result *dq, struct rte_mbuf *mbuf,
	struct dpaa2_dpio_dev *dpio)
{
	struct dpaa2_portal_dqrr *held = &dpio->dpaa2_held_bufs;
	uint8_t index = qbman_get_dqrr_idx(dq);

	held->generation[index]++;
	if (mbuf) {
		dpaa2_seq(mbuf)->seqn = QBMAN_ENQUEUE_FLAG_DCA | index;
		dpaa2_seq(mbuf)->seq_dpio_dq = dpio;
		dpaa2_seq(mbuf)->generation = held->generation[index];
	}
	held->mbuf[index] = mbuf;
	held->dqrr_held |= UINT64_C(1) << index;
	held->dqrr_size++;
}

#define DPAA2_SEQN_SET_ORP(seqn, orpid, seqnum) do { \
	(seqn) = DPAA2_ENQUEUE_FLAG_ORP; \
	(seqn) |= (uint32_t)(orpid) << DPAA2_EQCR_OPRID_SHIFT; \
	(seqn) |= (uint32_t)(seqnum) << DPAA2_EQCR_SEQNUM_SHIFT; \
} while (0)

#define DPAA2_SEQN_GET_ORP(seqn, orpid, seqnum) do { \
	(orpid) = ((seqn) & DPAA2_EQCR_OPRID_MASK) >> DPAA2_EQCR_OPRID_SHIFT; \
	(seqnum) = ((seqn) & DPAA2_EQCR_SEQNUM_MASK) >> DPAA2_EQCR_SEQNUM_SHIFT; \
} while (0)

static __rte_always_inline void
dpaa2_mbuf_seq_order_set(struct rte_mbuf *mbuf, uint32_t orpid, uint32_t seqnum,
	bool strict)
{
	struct dpaa2_seq_t *seq = dpaa2_seq(mbuf);

	DPAA2_SEQN_SET_ORP(seq->seqn, orpid, seqnum);
	if (strict)
		seq->seqn |= DPAA2_EQCR_STRICT_MASK;
	seq->seq_dpio_dq = NULL;
	seq->generation = 0;
}

static __rte_always_inline void
dpaa2_dq_order_save(const struct qbman_result *dq, struct rte_mbuf *mbuf,
	enum dpaa2_queue_order_type order_type)
{
	dpaa2_mbuf_seq_order_set(mbuf, qbman_result_DQ_odpid(dq),
		qbman_result_DQ_seqnum(dq), order_type == DPAA2_QUEUE_STRICT_ORP_ORDER);
}

static __rte_always_inline uint32_t
dpaa2_eq_atomic_flags(const struct rte_mbuf *mbuf,
	const struct dpaa2_seq_t *seq, const struct dpaa2_dpio_dev *dpio)
{
	uint8_t index;
	const struct dpaa2_portal_dqrr *held = &dpio->dpaa2_held_bufs;

	index = seq->seqn & QBMAN_EQCR_DCA_IDXMASK;
	/* Never inspect the originating portal from a different thread. */
	if (!(seq->seqn & QBMAN_ENQUEUE_FLAG_DCA) ||
		(seq->seqn & DPAA2_ENQUEUE_FLAG_ORP) || seq->seq_dpio_dq != dpio ||
		index >= RTE_DIM(held->mbuf))
		return 0;
	if (!(held->dqrr_held & (UINT64_C(1) << index)) ||
		held->generation[index] != seq->generation || held->mbuf[index] != mbuf)
		return 0;
	return QBMAN_ENQUEUE_FLAG_DCA | index;
}

static __rte_always_inline void
dpaa2_dq_atomic_release(struct dpaa2_dpio_dev *dpio)
{
	struct dpaa2_portal_dqrr *held = &dpio->dpaa2_held_bufs;
	uint32_t i;

	for (i = 0; i < RTE_DIM(held->mbuf); i++) {
		if (!(held->dqrr_held & (UINT64_C(1) << i)))
			continue;
		qbman_swp_dqrr_idx_consume(dpio->sw_portal, i);
		/* The payload may already have been freed by another core. */
		held->mbuf[i] = NULL;
	}
	held->dqrr_held = 0;
	held->dqrr_size = 0;
}

static __rte_always_inline void
dpaa2_eq_seq_prepare(struct rte_mbuf **mbufs, struct dpaa2_seq_t *saved,
	uint32_t count)
{
	uint32_t i;

	for (i = 0; i < count; i++) {
		if (!mbufs[i])
			continue;
		if (!*dpaa2_seqn(mbufs[i])) {
			mbufs[i] = NULL;
			continue;
		}
		saved[i] = *dpaa2_seq(mbufs[i]);
		*dpaa2_seqn(mbufs[i]) = DPAA2_INVALID_MBUF_SEQN;
	}
}

static __rte_always_inline void
dpaa2_eq_seq_finish(struct dpaa2_dpio_dev *dpio, struct rte_mbuf **mbufs,
	const struct dpaa2_seq_t *saved, const uint32_t *dca_flags,
	uint32_t count, int sent)
{
	uint32_t i, accepted = sent > 0 ? sent : 0, index;
	struct dpaa2_portal_dqrr *held = &dpio->dpaa2_held_bufs;

	for (i = 0; i < accepted; i++) {
		if (dca_flags[i] & QBMAN_ENQUEUE_FLAG_DCA) {
			index = dca_flags[i] & QBMAN_EQCR_DCA_IDXMASK;
			held->dqrr_held &= ~(UINT64_C(1) << index);
			held->dqrr_size--;
			held->mbuf[index] = NULL;
		}
	}
	/* Accepted buffers may already be reclaimed; restore only the suffix. */
	for (; i < count; i++) {
		if (mbufs[i])
			*dpaa2_seq(mbufs[i]) = saved[i];
	}
}

struct dpaa2_dpbp_dev {
	TAILQ_ENTRY(dpaa2_dpbp_dev) next;
		/**< Pointer to Next device instance */
	struct fsl_mc_io dpbp;  /** handle to DPBP portal object */
	uint16_t token;
	RTE_ATOMIC(uint16_t) in_use;
	uint32_t dpbp_id; /*HW ID for DPBP object */
};

struct queue_storage_info_t {
	struct qbman_result *dq_storage[NUM_DQS_PER_QUEUE];
	uint64_t iova_dq_storage[NUM_DQS_PER_QUEUE];
	struct qbman_result *active_dqs;
	struct dpaa2_dpio_dev *active_dpio;
	uint8_t toggle;
	uint8_t last_num_pkts;
};

typedef struct rte_mbuf *dpaa2_eqresp_cb(const struct qbman_fd *fd, void *txq);

/* Supply the logger at the call site rather than storing it in shared queue state. */
typedef void dpaa2_eqresp_log_error_t(const char *ring_name, int ret);

struct dpaa2_queue_eq_resp {
	struct qbman_result *pool;
	uint16_t pool_len;
	struct rte_ring *free_ring;
	struct rte_ring *pending_ring;
	dpaa2_eqresp_cb *cb;
};

struct dpaa2_queue_napi {
	struct dpaa2_dpcon_dev *dpcon;		/*!< notif channel, NULL = napi off */
	struct dpaa2_dpio_dev *dpio;		/*!< dedicated Rx queue portal, if any */
	int32_t registration_fd;		/*!< owned registration eventfd/alias, or -1 */
	uint32_t lcore;
	uint64_t pending_lcores[RTE_BITSET_NUM_WORDS(RTE_MAX_LCORE)];
	uint64_t stash_retry_tsc;
	uint64_t intr_retry_tsc;
	bool stash_bound;
	bool intr_bound;
	bool pending;
	RTE_ATOMIC(struct dpaa2_dpio_dev *) sub_dpio;	/*!< subscribed portal or NULL */
	bool armed;				/*!< this queue requests DQRI wakeups */
};

typedef void (dpaa2_eventq_cb)(struct dpaa2_dpio_dev *dpio_dev,
	const struct qbman_result *dq, void *ctx, struct rte_event *ev);

struct dpaa2_event_ctx {
	const void *event_owner; /* Shared eventdev data, not a process-local handle. */
	dpaa2_eventq_cb *cb;
	struct rte_mempool *env_pool; /* Eventdev-managed Rx pool; peer Tx borrows it. */
	struct rte_event ev;
	enum dpaa2_queue_order_type order_type;
	bool attached;
};

static __rte_always_inline void
dpaa2_event_header_set_from_ctx(const struct dpaa2_event_ctx *ctx, struct rte_event *ev,
	uint8_t event_type)
{
	ev->flow_id = ctx->ev.flow_id;
	ev->sub_event_type = ctx->ev.sub_event_type;
	ev->event_type = event_type;
	ev->op = RTE_EVENT_OP_NEW;
	ev->sched_type = ctx->ev.sched_type;
	ev->queue_id = ctx->ev.queue_id;
	ev->priority = ctx->ev.priority;
}

static __rte_always_inline uint8_t
dpaa2_event_priority(uint8_t priority, uint8_t num_priorities,
	bool dpcon_to_ev)
{
	const uint32_t event_priorities = RTE_EVENT_DEV_PRIORITY_LOWEST + 1U;
	uint32_t scaled_priority, result;

	if (!dpcon_to_ev)
		return (uint32_t)priority * num_priorities / event_priorities;

	scaled_priority = (uint32_t)priority * event_priorities;
	result = scaled_priority / num_priorities;
	if (scaled_priority % num_priorities)
		result++;

	return result;
}

struct __rte_cache_aligned dpaa2_queue {
	struct rte_mempool *mb_pool; /**< mbuf pool to populate RX ring. */
	union {
		struct rte_eth_dev_data *eth_data;
		struct rte_cryptodev_data *crypto_data;
	};
	uint32_t fqid;		/*!< Unique ID of this queue */
	uint16_t flow_id;	/*!< To be used by DPAA2 framework */
	uint8_t tc_index;	/*!< traffic class identifier */
	uint8_t cgid;		/*! < Congestion Group id for this queue */
	uint64_t rx_pkts;
	uint64_t tx_pkts;
	uint64_t err_pkts;
	union {
		/**Ingress*/
		struct queue_storage_info_t *q_storage[RTE_MAX_LCORE];
		/**Egress*/
		struct qbman_result *cscn;
	};
	struct dpaa2_event_ctx event_ctx;
	struct dpaa2_queue_eq_resp eq_resp;
	struct dpaa2_bp_info *bp_array;
	/*to store tx_conf_queue corresponding to tx_queue*/
	struct dpaa2_queue *tx_conf_queue;
	int32_t eventfd;	/*!< Event Fd of this queue */
	uint16_t nb_desc;
	uint64_t offloads;
	uint64_t lpbk_cntx;
	uint8_t data_stashing_off;
	/* NAPI rx-interrupt: per-queue DPCON bound to this FQ at dev_start
	 * (DEST_DPCON, static); the polling worker points the channel's CDAN at
	 * its ethrx portal, arms the DQRI, and drains by channel volatile pull.
	 */
	struct dpaa2_queue_napi napi;
};

#define dpaa2_queue_storage_alloc(q, num) \
({ \
	int ret = 0, i; \
	\
	for (i = 0; i < (num); i++) { \
		(q)->q_storage[i] = rte_zmalloc(NULL, \
			sizeof(struct queue_storage_info_t), \
			RTE_CACHE_LINE_SIZE); \
		if (!(q)->q_storage[i]) { \
			ret = -ENOBUFS; \
			break; \
		} \
		ret = dpaa2_alloc_dq_storage((q)->q_storage[i]); \
		if (ret) \
			break; \
	} \
	ret; \
})

#define dpaa2_queue_storage_free(q, num) \
({ \
	if (q) { \
		int i; \
		\
		for (i = 0; i < (num); i++) { \
			if ((q)->q_storage[i]) { \
				dpaa2_free_dq_storage((q)->q_storage[i]); \
				rte_free((q)->q_storage[i]); \
				(q)->q_storage[i] = NULL; \
			} \
		} \
	} \
})

/**
 * A structure describing a DPAA2 container.
 */
struct dpaa2_dprc_dev {
	TAILQ_ENTRY(dpaa2_dprc_dev) next;
		/**< Pointer to Next device instance */
	const char *name;
	struct fsl_mc_io dprc;  /** handle to DPRC portal object */
	uint16_t token;
	uint32_t dprc_id; /*HW ID for DPRC object */
};

struct dpaa2_dpci_dev {
	TAILQ_ENTRY(dpaa2_dpci_dev) next;
	/**< Pointer to Next device instance */
	struct fsl_mc_io dpci;  /** handle to DPCI portal object */
	uint16_t token;
	RTE_ATOMIC(uint16_t) in_use;
	uint32_t dpci_id; /*HW ID for DPCI object */
	uint32_t peer_id;
	uint16_t rx_queue_num;
	uint16_t tx_queue_num;
	uint32_t opr_queue_mask;
	bool opr_restore_pending;
	uint32_t svr_family;
	struct dpaa2_queue *rx_queue;
	struct dpaa2_queue *tx_queue;
};

struct dpaa2_dpcon_dev {
	TAILQ_ENTRY(dpaa2_dpcon_dev) next;
	struct fsl_mc_io dpcon;
	uint16_t token;
	RTE_ATOMIC(uint16_t) in_use;
	uint32_t dpcon_id;
	uint16_t qbman_ch_id;
	uint8_t num_priorities;
	uint8_t channel_index;
};

struct dpaa2_dprtc_dev {
	TAILQ_ENTRY(dpaa2_dprtc_dev) next;
	struct fsl_mc_io dprtc;
	uint16_t token;
	uint32_t dprtc_id;

	RTE_ATOMIC(uint16_t) in_use;
};

/* DPCON channel pool, shared by the net rx-interrupt path and the event PMD */
__rte_internal
struct dpaa2_dpcon_dev *rte_dpaa2_alloc_dpcon_dev(void);
__rte_internal
void rte_dpaa2_free_dpcon_dev(struct dpaa2_dpcon_dev *dpcon);
__rte_internal
int32_t rte_dpaa2_dpcon_start(struct dpaa2_dpcon_dev *dpcon_dev);
__rte_internal
int32_t rte_dpaa2_dpcon_stop(struct dpaa2_dpcon_dev *dpcon_dev);

/* Refer to Table 7-3 in SEC BG */
#define QBMAN_FLE_WORD4_FMT_SBF 0x0    /* Single buffer frame */
#define QBMAN_FLE_WORD4_FMT_SGE 0x2 /* Scatter gather frame */

struct qbman_fle_word4 {
	uint32_t bpid:14; /* Frame buffer pool ID */
	uint32_t ivp:1; /* Invalid Pool ID. */
	uint32_t bmt:1; /* Bypass Memory Translation */
	uint32_t offset:12; /* Frame offset */
	uint32_t fmt:2; /* Frame Format */
	uint32_t sl:1; /* Short Length */
	uint32_t f:1; /* Final bit */
};

struct qbman_fle {
	uint32_t addr_lo;
	uint32_t addr_hi;
	uint32_t length;
	/* FMT must be 00, MSB is final bit  */
	union {
		uint32_t fin_bpid_offset;
		struct qbman_fle_word4 word4;
	};
	uint32_t frc;
	uint32_t reserved[3]; /* Not used currently */
};

struct qbman_sge {
	uint32_t addr_lo;
	uint32_t addr_hi;
	uint32_t length;
	uint32_t fin_bpid_offset;
};

/* There are three types of frames: Single, Scatter Gather and Frame Lists */
enum qbman_fd_format {
	qbman_fd_single = 0,
	qbman_fd_list,
	qbman_fd_sg
};
/*Macros to define operations on FD*/
#define DPAA2_SET_FD_ADDR(fd, addr) do {			\
	(fd)->simple.addr_lo = lower_32_bits((size_t)(addr));	\
	(fd)->simple.addr_hi = upper_32_bits((uint64_t)(addr));	\
} while (0)
#define DPAA2_SET_FD_LEN(fd, length)	((fd)->simple.len = length)
#define DPAA2_SET_FD_BPID(fd, bpid)	((fd)->simple.bpid_offset |= bpid)
#define DPAA2_SET_ONLY_FD_BPID(fd, bpid) \
	((fd)->simple.bpid_offset = bpid)
#define DPAA2_SET_FD_IVP(fd)   (((fd)->simple.bpid_offset |= 0x00004000))
#define DPAA2_SET_FD_OFFSET(fd, offset)	\
	(((fd)->simple.bpid_offset |= (uint32_t)(offset) << 16))
#define DPAA2_SET_FD_INTERNAL_JD(fd, len) \
	((fd)->simple.frc = (0x80000000 | (len)))
#define DPAA2_GET_FD_FRC_PARSE_SUM(fd)	\
			((uint16_t)(((fd)->simple.frc & 0xffff0000) >> 16))
#define DPAA2_RESET_FD_FRC(fd)		((fd)->simple.frc = 0)
#define DPAA2_SET_FD_FRC(fd, _frc)	((fd)->simple.frc = _frc)
#define DPAA2_RESET_FD_CTRL(fd)	 ((fd)->simple.ctrl = 0)

#define	DPAA2_SET_FD_ASAL(fd, asal)	((fd)->simple.ctrl |= (asal << 16))

#define DPAA2_RESET_FD_FLC(fd)	do {	\
	(fd)->simple.flc_lo = 0;	\
	(fd)->simple.flc_hi = 0;	\
} while (0)

#define DPAA2_SET_FD_FLC(fd, addr)	do { \
	(fd)->simple.flc_lo = lower_32_bits((size_t)(addr));	\
	(fd)->simple.flc_hi = upper_32_bits((uint64_t)(addr));	\
} while (0)
#define DPAA2_SET_FLE_INTERNAL_JD(fle, len) ((fle)->frc = (0x80000000 | (len)))
#define DPAA2_GET_FLE_ADDR(fle)					\
	(size_t)((((uint64_t)((fle)->addr_hi)) << 32) + (fle)->addr_lo)
#define DPAA2_SET_FLE_ADDR(fle, addr) do { \
	(fle)->addr_lo = lower_32_bits((size_t)addr);		\
	(fle)->addr_hi = upper_32_bits((uint64_t)addr);		\
} while (0)
#define DPAA2_GET_FLE_CTXT(fle)					\
	((((uint64_t)((fle)->reserved[1])) << 32) + (fle)->reserved[0])
#define DPAA2_FLE_SAVE_CTXT(fle, addr) do { \
	(fle)->reserved[0] = lower_32_bits((size_t)addr);	\
	(fle)->reserved[1] = upper_32_bits((uint64_t)addr);	\
} while (0)
#define DPAA2_SET_FLE_OFFSET(fle, offset) \
	((fle)->fin_bpid_offset |= (uint32_t)(offset) << 16)
#define DPAA2_SET_FLE_LEN(fle, len)    ((fle)->length = len)
#define DPAA2_SET_FLE_BPID(fle, bpid) ((fle)->fin_bpid_offset |= (size_t)bpid)
#define DPAA2_GET_FLE_BPID(fle) ((fle)->fin_bpid_offset & 0x000000ff)
#define DPAA2_SET_FLE_FIN(fle)	((fle)->fin_bpid_offset |= 1 << 31)
#define DPAA2_SET_FLE_IVP(fle)   (((fle)->fin_bpid_offset |= 0x00004000))
#define DPAA2_SET_FLE_BMT(fle)   (((fle)->fin_bpid_offset |= 0x00008000))
#define DPAA2_SET_FD_COMPOUND_FMT(fd)	\
	((fd)->simple.bpid_offset |= (uint32_t)1 << 28)
#define DPAA2_GET_FD_ADDR(fd)	\
(((((uint64_t)((fd)->simple.addr_hi)) << 32) + (fd)->simple.addr_lo))

#define DPAA2_GET_FD_LEN(fd)	((fd)->simple.len)
#define DPAA2_GET_FD_BPID(fd)	(((fd)->simple.bpid_offset & 0x00003FFF))
#define DPAA2_GET_FD_IVP(fd)   (((fd)->simple.bpid_offset & 0x00004000) >> 14)
#define DPAA2_GET_FD_OFFSET(fd)	(((fd)->simple.bpid_offset & 0x0FFF0000) >> 16)
#define DPAA2_GET_FD_DROPP(fd)  (((fd)->simple.ctrl & 0x07000000) >> 24)
#define DPAA2_GET_FD_FRC(fd)   ((fd)->simple.frc)
#define DPAA2_GET_FD_FLC(fd) \
	(((uint64_t)((fd)->simple.flc_hi) << 32) + (fd)->simple.flc_lo)
#define DPAA2_GET_FD_ERR(fd)   ((fd)->simple.ctrl & 0x000000FF)
#define DPAA2_GET_FD_FA_ERR(fd)   ((fd)->simple.ctrl & 0x00000040)
#define DPAA2_FLE_OFFSET_MASK 0xFFF
#define DPAA2_GET_FLE_OFFSET(fle) \
	(((fle)->fin_bpid_offset >> 16) & DPAA2_FLE_OFFSET_MASK)
#define DPAA2_SET_FLE_SG_EXT(fle) ((fle)->fin_bpid_offset |= (uint64_t)1 << 29)
#define DPAA2_IS_SET_FLE_SG_EXT(fle)	\
	(((fle)->fin_bpid_offset & ((uint64_t)1 << 29)) ? 1 : 0)

#define DPAA2_INLINE_MBUF_FROM_BUF(buf, meta_data_size) \
	((struct rte_mbuf *)((size_t)(buf) - (meta_data_size)))

#define DPAA2_FD_SET_FORMAT(fd, format)	do {				\
		(fd)->simple.bpid_offset &= 0xCFFFFFFF;			\
		(fd)->simple.bpid_offset |= (uint32_t)format << 28;	\
} while (0)
#define DPAA2_FD_GET_FORMAT(fd)	(((fd)->simple.bpid_offset >> 28) & 0x3)

#define DPAA2_SG_OFFSET_MASK 0xFFF
#define DPAA2_SG_SET_FORMAT(sg, format)	do {				\
		(sg)->fin_bpid_offset &= 0xCFFFFFFF;			\
		(sg)->fin_bpid_offset |= (uint32_t)format << 28;	\
} while (0)

#define DPAA2_SG_SET_FINAL(sg, fin)	do {				\
		(sg)->fin_bpid_offset &= 0x7FFFFFFF;			\
		(sg)->fin_bpid_offset |= (uint32_t)fin << 31;		\
} while (0)
#define DPAA2_SG_IS_FINAL(sg) (!!((sg)->fin_bpid_offset >> 31))
#define DPAA2_GET_SG_IVP(sg) \
	(((sg)->fin_bpid_offset & 0x00004000) >> 14)
/* Only Enqueue Error responses will be
 * pushed on FQID_ERR of Enqueue FQ
 */
#define DPAA2_EQ_RESP_ERR_FQ		0
/* All Enqueue responses will be pushed on address
 * set with qbman_eq_desc_set_response
 */
#define DPAA2_EQ_RESP_ALWAYS		1

static inline uint64_t
dpaa2_mem_va_to_iova(void *va)
{
	if (likely(rte_eal_iova_mode() == RTE_IOVA_VA))
		return (uint64_t)va;

	return rte_fslmc_mem_vaddr_to_iova(va);
}

static inline void *
dpaa2_mem_iova_to_va(uint64_t iova)
{
	if (likely(rte_eal_iova_mode() == RTE_IOVA_VA))
		return (void *)(uintptr_t)iova;

	return rte_fslmc_mem_iova_to_vaddr(iova);
}

#define DPAA2_MBUF_VADDR_TO_IOVA(mbuf) ((mbuf)->buf_iova)
#define DPAA2_VADDR_TO_IOVA(_vaddr) \
	dpaa2_mem_va_to_iova((void *)(uintptr_t)_vaddr)
#define DPAA2_IOVA_TO_VADDR(_iova) \
	dpaa2_mem_iova_to_va((uint64_t)_iova)
#define DPAA2_MODIFY_IOVA_TO_VADDR(_mem, _type) \
	{_mem = (_type)DPAA2_IOVA_TO_VADDR(_mem); }

#define DPAA2_VAMODE_VADDR_TO_IOVA(_vaddr) ((uint64_t)_vaddr)
#define DPAA2_VAMODE_IOVA_TO_VADDR(_iova) ((void *)_iova)
#define DPAA2_VAMODE_MODIFY_IOVA_TO_VADDR(_mem, _type) \
	{_mem = (_type)(_mem); }

#define DPAA2_PAMODE_VADDR_TO_IOVA(_vaddr) \
	rte_fslmc_mem_vaddr_to_iova((void *)_vaddr)
#define DPAA2_PAMODE_IOVA_TO_VADDR(_iova) \
	rte_fslmc_mem_iova_to_vaddr((uint64_t)_iova)
#define DPAA2_PAMODE_MODIFY_IOVA_TO_VADDR(_mem, _type) \
	{_mem = (_type)rte_fslmc_mem_iova_to_vaddr(_mem); }

static inline uint64_t
dpaa2_mem_va_to_iova_check(void *va, uint64_t size)
{
	uint64_t iova = rte_fslmc_cold_mem_vaddr_to_iova(va, size);

	if (iova == RTE_BAD_IOVA)
		return RTE_BAD_IOVA;

	/** Double check the iova is valid.*/
	if (iova != rte_mem_virt2iova(va))
		return RTE_BAD_IOVA;

	return iova;
}

#define DPAA2_VADDR_TO_IOVA_AND_CHECK(_vaddr, size) \
	dpaa2_mem_va_to_iova_check(_vaddr, size)
#define DPAA2_IOVA_TO_VADDR_AND_CHECK(_iova, size) \
	rte_fslmc_cold_mem_iova_to_vaddr(_iova, size)

static __rte_always_inline int
dpaa2_queue_eqresp_create(struct dpaa2_queue *queue, dpaa2_eqresp_cb *cb)
{
	struct dpaa2_queue_eq_resp *eq_resp = &queue->eq_resp;
	struct rte_ring *free_ring, *pending_ring;
	struct qbman_result *pool;
	ssize_t ring_size;
	size_t pool_size;
	uint16_t i;
	int ret;

	ring_size = rte_ring_get_memsize(DPAA2_EQRESP_MAX_ENTRIES);
	if (ring_size < 0)
		return (int)ring_size;
	pool_size = RTE_ALIGN_CEIL(DPAA2_EQRESP_MAX_ENTRIES * sizeof(*pool),
		RTE_CACHE_LINE_SIZE);
	pool = rte_zmalloc(NULL, pool_size + 2 * (size_t)ring_size, RTE_CACHE_LINE_SIZE);
	if (!pool)
		return -ENOMEM;
	free_ring = (void *)((char *)pool + pool_size);
	pending_ring = (void *)((char *)free_ring + ring_size);
	ret = rte_ring_init(free_ring, "dpaa2_eqresp_free", DPAA2_EQRESP_MAX_ENTRIES, 0);
	if (ret)
		goto err;
	ret = rte_ring_init(pending_ring, "dpaa2_eqresp_pending", DPAA2_EQRESP_MAX_ENTRIES, 0);
	if (ret)
		goto err;
	for (i = 0; i < rte_ring_get_capacity(free_ring); i++) {
		ret = rte_ring_enqueue(free_ring, &pool[i]);
		if (ret)
			goto err;
	}
	eq_resp->pool = pool;
	eq_resp->pool_len = DPAA2_EQRESP_MAX_ENTRIES;
	eq_resp->free_ring = free_ring;
	eq_resp->pending_ring = pending_ring;
	eq_resp->cb = cb;
	return 0;
err:
	rte_free(pool);
	return ret;
}

/* One locally owned slot leaves room in either ring. */
static __rte_always_inline void
dpaa2_eqresp_put(struct dpaa2_queue_eq_resp *eq_resp,
	struct qbman_result *eqresp, bool pending, dpaa2_eqresp_log_error_t *log_error)
{
	struct rte_ring *ring = pending ? eq_resp->pending_ring : eq_resp->free_ring;
	int ret;

	ret = rte_ring_enqueue(ring, eqresp);
	if (unlikely(ret && log_error))
		log_error(ring->name, ret);
}

/* Publish after the caller has finished its FD/mbuf bookkeeping. */
static __rte_always_inline void
dpaa2_eqresp_finish(struct dpaa2_queue *queue, uint16_t slot, bool submitted,
	dpaa2_eqresp_log_error_t *log_error)
{
	if (slot != DPAA2_EQRESP_NO_SLOT)
		dpaa2_eqresp_put(&queue->eq_resp, &queue->eq_resp.pool[slot], submitted, log_error);
}

static __rte_always_inline void
dpaa2_enq_rsp_process(struct dpaa2_queue *queue, uint16_t max_entries,
	dpaa2_eqresp_log_error_t *log_error)
{
	struct dpaa2_queue_eq_resp *eq_resp = &queue->eq_resp;
	struct qbman_result *eqresp;
	struct rte_mbuf *to_free[MAX_TX_RING_SLOTS], *m;
	struct qbman_fd fd;
	dpaa2_eqresp_cb *cb;
	uint16_t free_count = 0;
	void *entry;

	if (!eq_resp->pool_len)
		return;
	max_entries = RTE_MIN(max_entries, rte_ring_count(eq_resp->pending_ring));
	while (max_entries) {
		entry = NULL;
		if (rte_ring_dequeue(eq_resp->pending_ring, &entry) || !entry)
			break;
		eqresp = entry;
		max_entries--;
		if (!qbman_result_eqresp_rspid(eqresp)) {
			dpaa2_eqresp_put(eq_resp, eqresp, true, log_error);
			continue;
		}
		cb = NULL;
		if (qbman_result_eqresp_rc(eqresp) && eq_resp->cb) {
			fd = *qbman_result_eqresp_fd(eqresp);
			cb = eq_resp->cb;
		}
		qbman_result_eqresp_set_rspid(eqresp, 0);
		dpaa2_eqresp_put(eq_resp, eqresp, false, log_error);
		if (cb) {
			m = cb(&fd, queue);
			if (m) {
				to_free[free_count++] = m;
				if (free_count == MAX_TX_RING_SLOTS) {
					rte_pktmbuf_free_bulk(to_free, free_count);
					free_count = 0;
				}
			}
		}
	}
	if (free_count)
		rte_pktmbuf_free_bulk(to_free, free_count);
}

/* Producers must be quiesced; a timeout retains DMA-targeted storage. */
static __rte_always_inline int
dpaa2_queue_eqresp_free(struct dpaa2_queue *queue, dpaa2_eqresp_log_error_t *log_error)
{
	struct dpaa2_queue_eq_resp *eq_resp = &queue->eq_resp;
	uint32_t retry;

	if (!eq_resp->pool)
		return 0;
	for (retry = 0; retry < DPAA2_MAX_TX_RETRY_COUNT; retry++) {
		dpaa2_enq_rsp_process(queue, eq_resp->pool_len, log_error);
		if (rte_ring_count(eq_resp->free_ring) == eq_resp->pool_len - 1U) {
			rte_free(eq_resp->pool);
			eq_resp->pool = NULL;
			eq_resp->pool_len = 0;
			eq_resp->free_ring = NULL;
			eq_resp->pending_ring = NULL;
			return 0;
		}
		rte_pause();
	}
	return -ETIMEDOUT;
}

static __rte_always_inline int
dpaa2_eq_set_order_desc(struct dpaa2_queue *txq, uint32_t seqn,
	struct qbman_eq_desc *eqdesc, uint16_t *response_slot)
{
	struct dpaa2_queue_eq_resp *eq_resp = &txq->eq_resp;
	struct qbman_result *eqresp;
	uint16_t orpid, seqnum;
	bool strict = !!(seqn & DPAA2_EQCR_STRICT_MASK);
	void *entry;

	DPAA2_SEQN_GET_ORP(seqn, orpid, seqnum);
	qbman_eq_desc_set_fq(eqdesc, txq->fqid);
	qbman_eq_desc_set_orp(eqdesc, strict ? 1 : 0, orpid, seqnum, 0);
	if (!strict) {
		qbman_eq_desc_set_response(eqdesc, 0, 0);
		return 0;
	}
	if (!response_slot || !eq_resp->pool_len)
		return -EINVAL;
	if (rte_ring_dequeue(eq_resp->free_ring, &entry))
		return -EBUSY;
	eqresp = entry;
	*response_slot = eqresp - eq_resp->pool;
	qbman_eq_desc_set_response(eqdesc, DPAA2_VADDR_TO_IOVA(eqresp), 1);
	qbman_eq_desc_set_token(eqdesc, 1);
	return 0;
}

static __rte_always_inline int
dpaa2_set_enqueue_desc(struct dpaa2_queue *txq, uint32_t seqn,
	struct qbman_eq_desc *eqdesc, uint32_t dca_flags, uint16_t *response_slot)
{
	int ret;

	qbman_eq_desc_clear(eqdesc);
	if (response_slot)
		*response_slot = DPAA2_EQRESP_NO_SLOT;
	if (seqn & DPAA2_ENQUEUE_FLAG_ORP) {
		ret = dpaa2_eq_set_order_desc(txq, seqn, eqdesc, response_slot);
		if (ret)
			return ret;
	} else {
		qbman_eq_desc_set_no_orp(eqdesc, DPAA2_EQ_RESP_ERR_FQ);
		qbman_eq_desc_set_fq(eqdesc, txq->fqid);
	}
	if (dca_flags)
		qbman_eq_desc_set_dca(eqdesc, 1, dca_flags & QBMAN_EQCR_DCA_IDXMASK, 0);
	return 0;
}

static __rte_always_inline
bool check_swp_active_dqs(struct dpaa2_dpio_dev *dpio)
{
	if (dpio && dpio->active_dqs)
		return true;
	return false;
}

static __rte_always_inline
void clear_swp_active_dqs(struct dpaa2_dpio_dev *dpio)
{
	if (dpio)
		dpio->active_dqs = NULL;
}

static __rte_always_inline
struct qbman_result *get_swp_active_dqs(struct dpaa2_dpio_dev *dpio)
{
	return dpio ? dpio->active_dqs : NULL;
}

/* 00 00 00 - last 6 bit represent data, annotation,
 * context stashing setting 01 01 00 (0x14)
 * (in following order ->DS AS CS)
 * to enable 1 line data, 1 line annotation.
 * For LX2, this setting should be 01 00 00 (0x10)
 */
#define DPAA2_FLC_STASHING_MAX_BIT_SIZE 2
#define DPAA2_FLC_STASHING_MAX_CACHE_LINE \
	((1ULL << DPAA2_FLC_STASHING_MAX_BIT_SIZE) - 1)

enum dpaa2_flc_stashing_type {
	DPAA2_FLC_CNTX_STASHING = 0,
	DPAA2_FLC_ANNO_STASHING =
		DPAA2_FLC_CNTX_STASHING + DPAA2_FLC_STASHING_MAX_BIT_SIZE,
	DPAA2_FLC_DATA_STASHING =
		DPAA2_FLC_ANNO_STASHING + DPAA2_FLC_STASHING_MAX_BIT_SIZE,
	DPAA2_FLC_END_STASHING =
		DPAA2_FLC_DATA_STASHING + DPAA2_FLC_STASHING_MAX_BIT_SIZE
};

#define DPAA2_STASHING_ALIGN_SIZE (1 << DPAA2_FLC_END_STASHING)

static inline void
dpaa2_flc_stashing_set(enum dpaa2_flc_stashing_type type,
	uint8_t cache_line, uint64_t *flc)
{
	RTE_ASSERT(cache_line <= DPAA2_FLC_STASHING_MAX_CACHE_LINE);
	RTE_ASSERT(type == DPAA2_FLC_CNTX_STASHING ||
		type == DPAA2_FLC_ANNO_STASHING ||
		type == DPAA2_FLC_DATA_STASHING);

	(*flc) &= ~(DPAA2_FLC_STASHING_MAX_CACHE_LINE << type);
	(*flc) |= (cache_line << type);
}

static inline void
dpaa2_flc_stashing_clear_all(uint64_t *flc)
{
	dpaa2_flc_stashing_set(DPAA2_FLC_CNTX_STASHING, 0, flc);
	dpaa2_flc_stashing_set(DPAA2_FLC_ANNO_STASHING, 0, flc);
	dpaa2_flc_stashing_set(DPAA2_FLC_DATA_STASHING, 0, flc);
}

static inline
void set_swp_active_dqs(struct dpaa2_dpio_dev *dpio, struct qbman_result *dqs)
{
	if (dpio)
		dpio->active_dqs = dqs;
}

__rte_internal
struct dpaa2_dpbp_dev *dpaa2_alloc_dpbp_dev(void);

__rte_internal
void dpaa2_free_dpbp_dev(struct dpaa2_dpbp_dev *dpbp);

__rte_internal
int dpaa2_dpbp_supported(void);

/* RTC handles carry process-local MC mappings; non-primary calls return -ENOTSUP. */
__rte_internal
int rte_dpaa2_dprtc_get_time(struct dpaa2_dprtc_dev *dprtc, uint64_t *ns);
/* Primary process only, as for rte_dpaa2_dprtc_get_time(). */
__rte_internal
int rte_dpaa2_dprtc_set_time(struct dpaa2_dprtc_dev *dprtc, uint64_t ns);

__rte_internal
struct dpaa2_dpci_dev *rte_dpaa2_alloc_dpci_dev(void);

__rte_internal
void rte_dpaa2_free_dpci_dev(struct dpaa2_dpci_dev *dpci);

/**
 * Attach a free Rx queue with no ordering, hold-active, or loose/strict OPR.
 * The callback, order type and returned peer Tx queue are published on success.
 * After failure, detach before releasing the DPCI to finish pending OPR cleanup.
 */
__rte_internal
int rte_dpaa2_dpci_link_attach(struct dpaa2_dpci_dev *dpci_dev,
	enum dpci_dest dest_type, uint32_t dest_id, uint8_t priority,
	dpaa2_eventq_cb *rx_cb, enum dpaa2_queue_order_type order_type,
	struct dpaa2_queue **txq);

/**
 * Detach all attached Rx queues of an exclusively owned DPCI.
 * The caller must quiesce producers and drain pending dequeues first.
 * Queues are reusable after detachment and OPR cleanup succeed. On an MC
 * error, unresolved queue, OPR and device state is retained for retry.
 * Do not release the DPCI or its destinations until this returns zero.
 *
 * @return 0 on success, or the MC error code on failure.
 */
__rte_internal
int rte_dpaa2_dpci_link_detach(struct dpaa2_dpci_dev *dpci_dev);

/* Global MCP pointer */
__rte_internal
void *dpaa2_get_mcp_ptr(int portal_idx);

#endif
