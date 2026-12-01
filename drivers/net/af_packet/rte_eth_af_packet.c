/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2014 John W. Linville <linville@tuxdriver.com>
 * Originally based upon librte_pmd_pcap code:
 * Copyright(c) 2010-2015 Intel Corporation.
 * Copyright(c) 2014 6WIND S.A.
 * All rights reserved.
 */

#include <rte_common.h>
#include <rte_string_fns.h>
#include <rte_mbuf.h>
#include <rte_atomic.h>
#include <rte_ip.h>
#include <rte_net.h>
#include <rte_bitops.h>
#include <ethdev_driver.h>
#include <ethdev_vdev.h>
#include <rte_malloc.h>
#include <rte_kvargs.h>
#include <bus_vdev_driver.h>

#include <ctype.h>
#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
#include <liburing.h>
#endif

#include <errno.h>
#include <limits.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <poll.h>

/* Added in Linux 4.20. Older kernels reject it with ENOPROTOOPT. */
#ifndef PACKET_IGNORE_OUTGOING
#define PACKET_IGNORE_OUTGOING 23
#endif

/* Added in Linux 6.2. Older kernels ignore it. */
#ifndef PACKET_FANOUT_FLAG_IGNORE_OUTGOING
#define PACKET_FANOUT_FLAG_IGNORE_OUTGOING 0x4000
#endif

#define ETH_AF_PACKET_IFACE_ARG		"iface"
#define ETH_AF_PACKET_NUM_Q_ARG		"qpairs"
#define ETH_AF_PACKET_BLOCKSIZE_ARG	"blocksz"
#define ETH_AF_PACKET_FRAMESIZE_ARG	"framesz"
#define ETH_AF_PACKET_FRAMECOUNT_ARG	"framecnt"
#define ETH_AF_PACKET_QDISC_BYPASS_ARG	"qdisc_bypass"
#define ETH_AF_PACKET_FANOUT_MODE_ARG	"fanout_mode"
#define ETH_AF_PACKET_IGNORE_OUTGOING_ARG	"ignore_outgoing"
#define ETH_AF_PACKET_TX_POLL_NOT_READY_ARG	"txpollnotrdy"
#define ETH_AF_PACKET_TX_IO_URING_ENABLED_ARG	"tx_io_uring_enabled"
#define ETH_AF_PACKET_TX_IO_URING_SQ_SIZE_ARG	"tx_io_uring_sq_size"
#define ETH_AF_PACKET_TX_IO_URING_SQ_THREAD_IDLE_ARG	"tx_io_uring_sq_thread_idle"
#define ETH_AF_PACKET_TX_IO_URING_Q_CPU	"tx_io_uring_q_cpu"
#define ETH_AF_PACKET_TX_IO_URING_WQ_NUM	"tx_io_uring_wq_num"

#define DFLT_FRAME_SIZE		(1 << 11)
#define DFLT_FRAME_COUNT	(1 << 9)
#define DFLT_TX_POLL_NOT_RDY	1
#define DFLT_TX_IO_URING_ENABLED	false
#define DFLT_TX_IO_URING_SQ_SIZE	1024
#define ETH_AF_PACKET_URING_SQ_SIZE_MAX	32768
#define DFLT_TX_IO_URING_SQ_THREAD_IDLE_MS	500

/* io_uring registered file descriptor index for the socket fd */
#define ETH_AF_PACKET_URING_SOCKFD_INDEX	0

#define ETH_AF_PACKET_FRAME_OVERHEAD (TPACKET2_HDRLEN - sizeof(struct sockaddr_ll))

static uint64_t timestamp_dynflag;
static int timestamp_dynfield_offset = -1;

struct __rte_cache_aligned pkt_rx_queue {
	int sockfd;

	struct iovec *rd;
	uint8_t *map;
	unsigned int framecount;
	unsigned int framenum;

	struct rte_mempool *mb_pool;
	uint16_t in_port;
	uint8_t vlan_strip;
	uint8_t timestamp_offloading;
	uint8_t scatter_enabled;
	uint8_t ignore_outgoing;

	volatile unsigned long rx_pkts;
	volatile unsigned long rx_bytes;
	volatile unsigned long rx_nombuf;
	volatile unsigned long rx_dropped_pkts;
};

struct __rte_cache_aligned pkt_tx_queue {
	int sockfd;
	unsigned int frame_data_size;

	struct iovec *rd;
	uint8_t *map;
	unsigned int framecount;
	unsigned int framenum;

#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
	struct io_uring uring_ring;
	bool uring_enabled;
	uint32_t uring_sqe_since_cq_advance;
#endif

	bool txpollnotrdy;
	bool sw_cksum;

	volatile unsigned long tx_pkts;
	volatile unsigned long err_pkts;
	volatile unsigned long tx_bytes;
};

struct pmd_internals {
	unsigned int nb_queues;

	int if_index;
	char *if_name;
	struct rte_ether_addr eth_addr;

	struct tpacket_req req;

	struct pkt_rx_queue *rx_queue;
	struct pkt_tx_queue *tx_queue;
	uint8_t vlan_strip;
	uint8_t timestamp_offloading;
	bool tx_sw_cksum;

#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
	struct io_uring **shared_uring_rings;
	uint32_t shared_uring_count;
#endif
};

static const char *valid_arguments[] = {
	ETH_AF_PACKET_IFACE_ARG,
	ETH_AF_PACKET_NUM_Q_ARG,
	ETH_AF_PACKET_BLOCKSIZE_ARG,
	ETH_AF_PACKET_FRAMESIZE_ARG,
	ETH_AF_PACKET_FRAMECOUNT_ARG,
	ETH_AF_PACKET_QDISC_BYPASS_ARG,
	ETH_AF_PACKET_FANOUT_MODE_ARG,
	ETH_AF_PACKET_IGNORE_OUTGOING_ARG,
	ETH_AF_PACKET_TX_POLL_NOT_READY_ARG,
	ETH_AF_PACKET_TX_IO_URING_ENABLED_ARG,
	ETH_AF_PACKET_TX_IO_URING_SQ_SIZE_ARG,
	ETH_AF_PACKET_TX_IO_URING_SQ_THREAD_IDLE_ARG,
	ETH_AF_PACKET_TX_IO_URING_Q_CPU,
	ETH_AF_PACKET_TX_IO_URING_WQ_NUM,
	NULL
};

static struct rte_eth_link pmd_link = {
	.link_speed = RTE_ETH_SPEED_NUM_10G,
	.link_duplex = RTE_ETH_LINK_FULL_DUPLEX,
	.link_status = RTE_ETH_LINK_DOWN,
	.link_autoneg = RTE_ETH_LINK_FIXED,
};

RTE_LOG_REGISTER_DEFAULT(af_packet_logtype, NOTICE);
#define RTE_LOGTYPE_AFPACKET af_packet_logtype

#define PMD_LOG(level, ...) \
	RTE_LOG_LINE_PREFIX(level, AFPACKET, "%s(): ", __func__, __VA_ARGS__)

#define PMD_LOG_ERRNO(level, fmt, ...) \
	RTE_LOG_LINE(level, AFPACKET, "%s(): " fmt ":%s", __func__, \
		## __VA_ARGS__, strerror(errno))

/*
 * Copy packet data into chained mbufs when it exceeds single mbuf tailroom.
 * Returns 0 on success, -1 on mbuf allocation failure.
 */
static int
eth_af_packet_rx_scatter(struct rte_mempool *mb_pool, struct rte_mbuf *mbuf,
		const uint8_t *data, uint32_t data_len)
{
	uint16_t len = rte_pktmbuf_tailroom(mbuf);
	struct rte_mbuf *m = mbuf;

	memcpy(rte_pktmbuf_mtod(mbuf, void *), data, len);
	rte_pktmbuf_data_len(mbuf) = len;
	data_len -= len;
	data += len;

	while (data_len > 0) {
		m->next = rte_pktmbuf_alloc(mb_pool);
		if (unlikely(m->next == NULL))
			return -1;

		m = m->next;

		/* Headroom is not needed in chained mbufs */
		m->data_off = 0;

		len = RTE_MIN(rte_pktmbuf_tailroom(m), data_len);
		memcpy(rte_pktmbuf_mtod(m, void *), data, len);
		rte_pktmbuf_data_len(m) = len;

		mbuf->nb_segs++;
		data_len -= len;
		data += len;
	}

	return 0;
}

/**
 * Read tp_status from the packet mmap ring with acquire ordering, so frame
 * reads that follow cannot see data older than the status.
 */
static inline uint32_t
tpacket_read_status(const volatile void *tp_status)
{
	uint32_t status = *((const volatile unaligned_uint32_t *)tp_status);

	rte_atomic_thread_fence(rte_memory_order_acquire);
	return status;
}

/**
 * Write tp_status to the packet mmap ring with release ordering, so frame
 * accesses before it complete before the kernel can see the new status.
 */
static inline void
tpacket_write_status(volatile void *tp_status, uint32_t status)
{
	rte_atomic_thread_fence(rte_memory_order_release);
	*((volatile unaligned_uint32_t *)tp_status) = status;
}

#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
/*
 * Create a ring. The kernel rejects unsupported setup flags with -EINVAL before
 * creating anything, so optional flags are dropped one at a time and retried.
 */
static int
af_packet_io_uring_init(struct io_uring *ring, uint32_t entries,
			struct io_uring_params *params, unsigned int q)
{
	static const struct {
		uint32_t flag;
		const char *name;
	} optional[] = {
		{ IORING_SETUP_SINGLE_ISSUER, "IORING_SETUP_SINGLE_ISSUER" },
		{ IORING_SETUP_SQ_AFF, "IORING_SETUP_SQ_AFF (SQPOLL CPU pinning)" },
	};
	struct io_uring_params p = *params;
	unsigned int i;
	int rc;

	rc = io_uring_queue_init_params(entries, ring, &p);
	for (i = 0; rc == -EINVAL && i < RTE_DIM(optional); i++) {
		if ((params->flags & optional[i].flag) == 0)
			continue;
		params->flags &= ~optional[i].flag;
		PMD_LOG(NOTICE, "AF_PACKET PMD io_uring tx_queue=%u: %s rejected, retrying without it",
			q, optional[i].name);
		p = *params;
		rc = io_uring_queue_init_params(entries, ring, &p);
	}
	if (rc == 0)
		*params = p;
	return rc;
}
#endif /* RTE_NET_AF_PACKET_HAVE_LIBURING */

static void
af_packet_io_uring_share_uring_init(struct pmd_internals *internals,
				const unsigned int numa_node,
				const unsigned int nb_queues,
				const bool tx_io_uring_enabled,
				const uint32_t tx_io_uring_kq_cores_size,
				const uint32_t tx_io_uring_wq_num)
{
#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
	if (!tx_io_uring_enabled)
		return;

	if (tx_io_uring_wq_num <= 0)
		return;

	/* Rings attach to a queue's SQPOLL thread with IORING_SETUP_ATTACH_WQ. Support
	 * can't be probed without a ring to attach to, so failures are handled per queue.
	 */
	internals->shared_uring_rings =
		rte_calloc_socket("af_packet_shared_uring", tx_io_uring_wq_num,
			sizeof(*internals->shared_uring_rings), 0, numa_node);
	if (!internals->shared_uring_rings) {
		PMD_LOG(ERR, "Failed to allocate shared io_uring rings");
		return;
	}
	internals->shared_uring_count = tx_io_uring_wq_num;

	if (tx_io_uring_kq_cores_size > tx_io_uring_wq_num) {
		PMD_LOG(WARNING,
			"AF_PACKET PMD %s count=%" PRIu32 " > %s=%" PRIu32 ", "
			"extra CPU affinities will be ignored",
			ETH_AF_PACKET_TX_IO_URING_Q_CPU, tx_io_uring_kq_cores_size,
			ETH_AF_PACKET_TX_IO_URING_WQ_NUM, tx_io_uring_wq_num);
	}

	if (nb_queues % tx_io_uring_wq_num != 0) {
		PMD_LOG(INFO,
			"AF_PACKET PMD %s=%u not divisible by %s=%" PRIu32 ", "
			"SQPOLL thread work may be imbalanced",
			ETH_AF_PACKET_NUM_Q_ARG, nb_queues,
			ETH_AF_PACKET_TX_IO_URING_WQ_NUM, tx_io_uring_wq_num);
	}
#else
	if (tx_io_uring_enabled) {
		PMD_LOG(NOTICE,
			"AF_PACKET PMD %s enabled, but feature not enabled at compile time.",
			ETH_AF_PACKET_TX_IO_URING_ENABLED_ARG);
	}
	RTE_SET_USED(internals);
	RTE_SET_USED(numa_node);
	RTE_SET_USED(nb_queues);
	RTE_SET_USED(tx_io_uring_kq_cores_size);
	RTE_SET_USED(tx_io_uring_wq_num);
#endif /* RTE_NET_AF_PACKET_HAVE_LIBURING */
}

static void
af_packet_io_uring_tx_queue_init(struct pmd_internals *internals,
				const unsigned int q,
				const bool tx_io_uring_enabled,
				const uint32_t tx_io_uring_sq_size,
				const uint32_t tx_io_uring_sq_thread_idle_ms,
				const uint32_t *tx_io_uring_kq_cores,
				const uint32_t tx_io_uring_kq_cores_size)
{
#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
	if (!tx_io_uring_enabled)
		return;

	int rc;
	struct pkt_tx_queue *tx_queue = &internals->tx_queue[q];
	struct io_uring_params uring_params = {
		.sq_thread_idle = tx_io_uring_sq_thread_idle_ms,
		.flags = IORING_SETUP_SQPOLL,
	};

	/* Determine if attaching to existing ring or creating new one */
	uint32_t ring_idx = internals->shared_uring_rings ? q % internals->shared_uring_count : 0;
	bool attach_mode = internals->shared_uring_rings && ring_idx < q &&
			internals->shared_uring_rings[ring_idx];

	if (attach_mode) {
		/* Share the group's SQPOLL thread; the ring's memory and lifetime stay per queue */
		uring_params.flags |= IORING_SETUP_ATTACH_WQ;
		uring_params.wq_fd = internals->shared_uring_rings[ring_idx]->ring_fd;
	} else {
		/* Create new ring: add CPU affinity if configured */
		if (tx_io_uring_kq_cores_size > 0) {
			uint32_t cpu_idx = internals->shared_uring_rings ? ring_idx : q;
			if (cpu_idx < tx_io_uring_kq_cores_size) {
				uring_params.flags |= IORING_SETUP_SQ_AFF;
				uring_params.sq_thread_cpu = tx_io_uring_kq_cores[cpu_idx];
			} else {
				PMD_LOG(DEBUG,
					"AF_PACKET PMD io_uring tx_queue=%u > %s size=%" PRIu32 " "
					"and will not be CPU pinned", q,
					ETH_AF_PACKET_TX_IO_URING_Q_CPU,
					tx_io_uring_kq_cores_size);
			}
		}

		uring_params.flags |= IORING_SETUP_SINGLE_ISSUER;
	}

	rc = af_packet_io_uring_init(&tx_queue->uring_ring, tx_io_uring_sq_size,
			&uring_params, q);
	if (rc < 0 && attach_mode) {
		PMD_LOG(WARNING, "AF_PACKET PMD io_uring IORING_SETUP_ATTACH_WQ failed (error %d: %s), "
			"tx_queue=%u uses its own SQPOLL thread", -rc, strerror(-rc), q);
		attach_mode = false;
		uring_params.flags &= ~IORING_SETUP_ATTACH_WQ;
		uring_params.wq_fd = 0;
		rc = af_packet_io_uring_init(&tx_queue->uring_ring, tx_io_uring_sq_size,
				&uring_params, q);
	}
	if (rc < 0) {
		PMD_LOG(WARNING, "AF_PACKET PMD Failed io_uring_queue_init_params (error %d: %s), "
			"tx_queue=%u sq_size=%" PRIu32 " flags=0x%X sq_thread_cpu=%u "
			"sq_thread_idle=%u, falling back to synchronous sendto()",
			-rc, strerror(-rc), q, tx_io_uring_sq_size, uring_params.flags,
			uring_params.sq_thread_cpu, uring_params.sq_thread_idle);
		return;
	}

	/* Register the sockfd at index ETH_AF_PACKET_URING_SOCKFD_INDEX */
	rc = io_uring_register_files(&tx_queue->uring_ring, &tx_queue->sockfd, 1);
	if (rc < 0) {
		PMD_LOG(WARNING, "AF_PACKET PMD Failed io_uring_register_files (error %d: %s)",
				-rc, strerror(-rc));
		io_uring_queue_exit(&tx_queue->uring_ring);
		return;
	}

	tx_queue->uring_enabled = true;
	tx_queue->uring_sqe_since_cq_advance = 0;

	if (!attach_mode && internals->shared_uring_rings &&
	    !internals->shared_uring_rings[ring_idx])
		internals->shared_uring_rings[ring_idx] = &tx_queue->uring_ring;

	PMD_LOG(DEBUG, "AF_PACKET PMD io_uring SQPOLL%s enabled tx_queue=%u ring_idx=%u "
		"tx_io_uring_sq_size=%" PRIu32 " kthread_cpu=%u sq_thread_idle=%u flags=0x%X",
		attach_mode ? "+ATTACH_WQ" : "", q, ring_idx, tx_io_uring_sq_size,
		uring_params.sq_thread_cpu, uring_params.sq_thread_idle, uring_params.flags);

#else
	RTE_SET_USED(internals);
	RTE_SET_USED(q);
	RTE_SET_USED(tx_io_uring_enabled);
	RTE_SET_USED(tx_io_uring_sq_size);
	RTE_SET_USED(tx_io_uring_sq_thread_idle_ms);
	RTE_SET_USED(tx_io_uring_kq_cores);
	RTE_SET_USED(tx_io_uring_kq_cores_size);
#endif /* RTE_NET_AF_PACKET_HAVE_LIBURING */
}

static uint16_t
eth_af_packet_rx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	unsigned i;
	struct tpacket2_hdr *ppd;
	struct sockaddr_ll *sll;
	struct rte_mbuf *mbuf;
	uint8_t *pbuf;
	struct pkt_rx_queue *pkt_q = queue;
	uint16_t num_rx = 0;
	uint32_t num_rx_bytes = 0;
	uint32_t tp_status;
	unsigned int framecount, framenum;
	uint32_t pkt_len;

	/*
	 * Reads the given number of packets from the AF_PACKET socket one by
	 * one and copies the packet data into a newly allocated mbuf.
	 */
	framecount = pkt_q->framecount;
	framenum = pkt_q->framenum;
	for (i = 0; i < nb_pkts; i++) {
		/* point at the next incoming frame */
		ppd = (struct tpacket2_hdr *) pkt_q->rd[framenum].iov_base;
		tp_status = tpacket_read_status(&ppd->tp_status);
		if ((tp_status & TP_STATUS_USER) == 0)
			break;

		/* skip outgoing frames if ignore_outgoing is set */
		if (pkt_q->ignore_outgoing != 0) {
			sll = (struct sockaddr_ll *)((uint8_t *)ppd +
					TPACKET_ALIGN(sizeof(*ppd)));
			if (sll->sll_pkttype == PACKET_OUTGOING)
				goto release_frame;
		}

		/* allocate the next mbuf */
		mbuf = rte_pktmbuf_alloc(pkt_q->mb_pool);
		if (unlikely(mbuf == NULL)) {
			pkt_q->rx_nombuf++;
			break;
		}

		pkt_len = ppd->tp_snaplen;
		pbuf = (uint8_t *)ppd + ppd->tp_mac;

		if (pkt_len <= rte_pktmbuf_tailroom(mbuf)) {
			/* packet fits in a single mbuf */
			memcpy(rte_pktmbuf_mtod(mbuf, void *), pbuf, pkt_len);
			rte_pktmbuf_data_len(mbuf) = pkt_len;
		} else if (pkt_q->scatter_enabled) {
			/* scatter into chained mbufs */
			if (unlikely(eth_af_packet_rx_scatter(pkt_q->mb_pool,
					mbuf, pbuf, pkt_len) < 0)) {
				rte_pktmbuf_free(mbuf);
				pkt_q->rx_nombuf++;
				goto release_frame;
			}
		} else {
			/* oversized and no scatter - drop */
			rte_pktmbuf_free(mbuf);
			pkt_q->rx_dropped_pkts++;
			goto release_frame;
		}

		rte_pktmbuf_pkt_len(mbuf) = pkt_len;

		/* check for vlan info */
		if (tp_status & TP_STATUS_VLAN_VALID) {
			uint16_t tpid;

			mbuf->vlan_tci = ppd->tp_vlan_tci;
			mbuf->ol_flags |= RTE_MBUF_F_RX_VLAN;

			if (pkt_q->vlan_strip) {
				mbuf->ol_flags |= RTE_MBUF_F_RX_VLAN_STRIPPED;
			} else {
				tpid = (tp_status & TP_STATUS_VLAN_TPID_VALID) ?
					ppd->tp_vlan_tpid : RTE_ETHER_TYPE_VLAN;
				if (rte_vlan_insert_tpid(&mbuf, tpid) != 0) {
					PMD_LOG(ERR, "Failed to reinsert VLAN tag");
					mbuf->ol_flags |= RTE_MBUF_F_RX_VLAN_STRIPPED;
				}
			}
		}

		/* add kernel provided timestamp when offloading is enabled */
		if (pkt_q->timestamp_offloading) {
			/* since TPACKET_V2 timestamps are provided in nanoseconds resolution */
			*RTE_MBUF_DYNFIELD(mbuf, timestamp_dynfield_offset,
				rte_mbuf_timestamp_t *) =
					(uint64_t)ppd->tp_sec * 1000000000 + ppd->tp_nsec;

			mbuf->ol_flags |= timestamp_dynflag;
		}

		mbuf->port = pkt_q->in_port;

		/* account for the receive frame */
		bufs[num_rx] = mbuf;
		num_rx++;
		num_rx_bytes += mbuf->pkt_len;

release_frame:
		/* release incoming frame and advance ring buffer */
		tpacket_write_status(&ppd->tp_status, TP_STATUS_KERNEL);
		if (++framenum >= framecount)
			framenum = 0;
	}
	pkt_q->framenum = framenum;
	pkt_q->rx_pkts += num_rx;
	pkt_q->rx_bytes += num_rx_bytes;
	return num_rx;
}

/*
 * Check if there is an available frame in the ring
 */
static inline bool
tx_ring_status_available(uint32_t tp_status)
{
	/*
	 * We eliminate the timestamp status from the packet status.
	 * This should only matter if timestamping is enabled on the socket,
	 * but there is a bug in the kernel which is fixed in newer releases.
	 *
	 * See the following kernel commit for reference:
	 *     commit 171c3b151118a2fe0fc1e2a9d1b5a1570cfe82d2
	 *     net: packetmmap: fix only tx timestamp on request
	 */
	tp_status &= ~(TP_STATUS_TS_SOFTWARE | TP_STATUS_TS_RAW_HARDWARE);

	return tp_status == TP_STATUS_AVAILABLE;
}

/*
 * Kick the kernel to transmit packets in the ring.
 *
 * The sendto() call with NULL buffer is a notification to the kernel that
 * frames have been queued (marked TP_STATUS_SEND_REQUEST) in the ring.
 * The kernel will eventually process all queued frames regardless of whether
 * this kick succeeds or fails. We don't check for errors because:
 *
 * 1. Data is already in the ring - the PMD's work is complete
 * 2. ENOBUFS/EAGAIN just mean "try again later" - kernel will still process ring
 * 3. Fatal errors (EBADF) indicate socket is broken - subsequent ops will fail
 * 4. Consistent with io_uring path which doesn't check completion status
 */
static inline void
eth_af_packet_tx_kick(struct pkt_tx_queue *pkt_q)
{
#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
	if (pkt_q->uring_enabled) {
		/* Batch CQ advancement: only advance every sq_size submissions to amortize
		 * memory barrier cost (2 load_acquire + 1 store_release). With
		 * IOSQE_CQE_SKIP_SUCCESS, CQ is mostly empty (successes don't generate CQEs).
		 * This prevents rare failure CQEs from accumulating while minimizing overhead.
		 */
		if (++pkt_q->uring_sqe_since_cq_advance >= pkt_q->uring_ring.sq.ring_entries) {
			io_uring_cq_advance(&pkt_q->uring_ring,
					io_uring_cq_ready(&pkt_q->uring_ring));
			pkt_q->uring_sqe_since_cq_advance = 0;
		}

		struct io_uring_sqe *sqe = io_uring_get_sqe(&pkt_q->uring_ring);
		/* If no sqe available skip this notification and wait for kernel to catch up.
		 * Avoid fall back sendto() so we don't block the application thread and it is
		 * highly likely the kernel will process pending events and/or subsequent TX
		 * will generate new notification.
		 */
		if (unlikely(sqe == NULL))
			return;

		/* Use registered fd (see io_uring_register_files call during setup) */
		io_uring_prep_send(sqe, ETH_AF_PACKET_URING_SOCKFD_INDEX, NULL, 0, MSG_DONTWAIT);
		io_uring_sqe_set_flags(sqe, IOSQE_FIXED_FILE | IOSQE_CQE_SKIP_SUCCESS);
		io_uring_sqe_set_data(sqe, NULL);

		/* With SQPOLL this only enters the kernel to wake a sleeping SQ thread;
		 * its full barrier orders the tail store before the NEED_WAKEUP check.
		 */
		io_uring_submit(&pkt_q->uring_ring);
	} else {
		sendto(pkt_q->sockfd, NULL, 0, MSG_DONTWAIT, NULL, 0);
	}
#else
	sendto(pkt_q->sockfd, NULL, 0, MSG_DONTWAIT, NULL, 0);
#endif
}

/*
 * Callback to handle sending packets through a real NIC.
 */
static uint16_t
eth_af_packet_tx(void *queue, struct rte_mbuf **bufs, uint16_t nb_pkts)
{
	struct tpacket2_hdr *ppd;
	struct rte_mbuf *mbuf;
	struct rte_mbuf *seg;
	uint8_t *pbuf;
	unsigned int framecount, framenum;
	struct pollfd pfd;
	struct pkt_tx_queue *pkt_q = queue;
	uint16_t num_tx = 0;
	uint32_t num_tx_bytes = 0;
	uint16_t i;

	if (pkt_q->txpollnotrdy) {
		memset(&pfd, 0, sizeof(pfd));
		pfd.fd = pkt_q->sockfd;
		pfd.events = POLLOUT;
		pfd.revents = 0;
	}

	framecount = pkt_q->framecount;
	framenum = pkt_q->framenum;
	for (i = 0; i < nb_pkts; i++) {
		mbuf = bufs[i];

		/* Insert VLAN if necessary, then drop oversized packets */
		if (unlikely(((mbuf->ol_flags & RTE_MBUF_F_TX_VLAN) != 0 &&
			      rte_vlan_insert(&mbuf) != 0) ||
			     mbuf->pkt_len > pkt_q->frame_data_size))
			continue;

		ppd = (struct tpacket2_hdr *)pkt_q->rd[framenum].iov_base;
		/*
		 * poll() will almost always return POLLOUT, even if there
		 * are no extra buffers available
		 *
		 * This happens, because packet_poll() calls datagram_poll()
		 * which checks the space left in the socket buffer and,
		 * in the case of packet_mmap, the default socket buffer length
		 * doesn't match the requested size for the tx_ring.
		 * As such, there is almost always space left in socket buffer,
		 * which doesn't seem to be correlated to the requested size
		 * for the tx_ring in packet_mmap.
		 *
		 * This results in poll() returning POLLOUT.
		 */
		if (unlikely(!tx_ring_status_available(tpacket_read_status(&ppd->tp_status)) &&
			(!pkt_q->txpollnotrdy || poll(&pfd, 1, -1) < 0 ||
			(pfd.revents & POLLERR) != 0 ||
			!tx_ring_status_available(tpacket_read_status(&ppd->tp_status))))) {
			/* Ring is full, stop here. Don't process bufs[i]. */
			break;
		}

		pbuf = (uint8_t *)ppd + ETH_AF_PACKET_FRAME_OVERHEAD;

		if (pkt_q->sw_cksum) {
			seg = rte_net_ip_udptcp_cksum_mbuf(mbuf);
			if (!seg)
				continue;

			mbuf = seg;
			bufs[i] = seg;
		}

		ppd->tp_len = rte_pktmbuf_pkt_len(mbuf);
		ppd->tp_snaplen = rte_pktmbuf_pkt_len(mbuf);

		seg = mbuf;
		do {
			uint16_t data_len = rte_pktmbuf_data_len(seg);
			memcpy(pbuf, rte_pktmbuf_mtod(seg, void*), data_len);
			pbuf += data_len;
			seg = seg->next;
		} while (seg);

		/* release incoming frame and advance ring buffer */
		tpacket_write_status(&ppd->tp_status, TP_STATUS_SEND_REQUEST);
		if (++framenum >= framecount)
			framenum = 0;
		num_tx++;
		num_tx_bytes += rte_pktmbuf_pkt_len(mbuf);
	}

	rte_pktmbuf_free_bulk(&bufs[0], i);

	if (likely(num_tx > 0))
		eth_af_packet_tx_kick(pkt_q);

	pkt_q->framenum = framenum;
	pkt_q->tx_pkts += num_tx;
	pkt_q->err_pkts += i - num_tx;
	pkt_q->tx_bytes += num_tx_bytes;
	return i;
}

static int
eth_dev_start(struct rte_eth_dev *dev)
{
	struct pmd_internals *internals = dev->data->dev_private;
	uint16_t i;

	if (internals->timestamp_offloading) {
		/* Register mbuf field and flag for Rx timestamp */
		int rc = rte_mbuf_dyn_rx_timestamp_register(&timestamp_dynfield_offset,
				&timestamp_dynflag);
		if (rc) {
			PMD_LOG(ERR, "Cannot register mbuf field/flag for timestamp");
			return rc;
		}
	}

	dev->data->dev_link.link_status = RTE_ETH_LINK_UP;
	for (i = 0; i < internals->nb_queues; i++) {
		dev->data->rx_queue_state[i] = RTE_ETH_QUEUE_STATE_STARTED;
		dev->data->tx_queue_state[i] = RTE_ETH_QUEUE_STATE_STARTED;
	}
	return 0;
}

/*
 * This function gets called when the current port gets stopped.
 */
static int
eth_dev_stop(struct rte_eth_dev *dev)
{
	unsigned i;
	struct pmd_internals *internals = dev->data->dev_private;

	for (i = 0; i < internals->nb_queues; i++) {
		dev->data->rx_queue_state[i] = RTE_ETH_QUEUE_STATE_STOPPED;
		dev->data->tx_queue_state[i] = RTE_ETH_QUEUE_STATE_STOPPED;
	}
	dev->data->dev_link.link_status = RTE_ETH_LINK_DOWN;
	return 0;
}

static int
eth_dev_configure(struct rte_eth_dev *dev)
{
	struct rte_eth_conf *dev_conf = &dev->data->dev_conf;
	const struct rte_eth_rxmode *rxmode = &dev_conf->rxmode;
	const struct rte_eth_txmode *txmode = &dev_conf->txmode;
	struct pmd_internals *internals = dev->data->dev_private;

	internals->vlan_strip = !!(rxmode->offloads & RTE_ETH_RX_OFFLOAD_VLAN_STRIP);
	internals->timestamp_offloading = !!(rxmode->offloads & RTE_ETH_RX_OFFLOAD_TIMESTAMP);
	internals->tx_sw_cksum = !!(txmode->offloads & (RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
			RTE_ETH_TX_OFFLOAD_UDP_CKSUM | RTE_ETH_TX_OFFLOAD_TCP_CKSUM));
	return 0;
}

static int
eth_dev_info(struct rte_eth_dev *dev, struct rte_eth_dev_info *dev_info)
{
	struct pmd_internals *internals = dev->data->dev_private;

	dev_info->if_index = internals->if_index;
	dev_info->max_mac_addrs = 1;
	dev_info->max_rx_pktlen = internals->req.tp_frame_size -
		TPACKET2_HDRLEN + sizeof(struct sockaddr_ll);
	dev_info->max_mtu = dev_info->max_rx_pktlen -
		RTE_ETHER_HDR_LEN - RTE_ETHER_CRC_LEN;
	dev_info->max_rx_queues = (uint16_t)internals->nb_queues;
	dev_info->max_tx_queues = (uint16_t)internals->nb_queues;
	dev_info->min_rx_bufsize = 0;
	dev_info->tx_offload_capa = RTE_ETH_TX_OFFLOAD_MULTI_SEGS |
		RTE_ETH_TX_OFFLOAD_VLAN_INSERT |
		RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
		RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
		RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
	dev_info->rx_offload_capa = RTE_ETH_RX_OFFLOAD_VLAN_STRIP |
		RTE_ETH_RX_OFFLOAD_TIMESTAMP |
		RTE_ETH_RX_OFFLOAD_SCATTER;

	return 0;
}


/*
 * Query dropped packets counter from socket.
 * Reading drop count clears the value of the socket!
 */
static unsigned int
packet_drop_count(int sockfd)
{
	struct tpacket_stats pkt_stats;
	socklen_t pkt_stats_len = sizeof(struct tpacket_stats);

	if (sockfd == -1)
		return 0;

	if (getsockopt(sockfd, SOL_PACKET, PACKET_STATISTICS, &pkt_stats,
		&pkt_stats_len) < -1)
		return 0;

	return pkt_stats.tp_drops;
}

static int
eth_stats_get(struct rte_eth_dev *dev, struct rte_eth_stats *stats, struct eth_queue_stats *qstats)
{
	unsigned int i;
	unsigned long rx_total = 0, rx_dropped_total = 0, rx_nombuf_total = 0;
	unsigned long tx_total = 0, tx_err_total = 0;
	unsigned long rx_bytes_total = 0, tx_bytes_total = 0;
	const struct pmd_internals *internal = dev->data->dev_private;

	for (i = 0; i < internal->nb_queues; i++) {
		/* reading drop count clears the value, therefore keep total value */
		internal->rx_queue[i].rx_dropped_pkts +=
			packet_drop_count(internal->rx_queue[i].sockfd);

		rx_total += internal->rx_queue[i].rx_pkts;
		rx_bytes_total += internal->rx_queue[i].rx_bytes;
		rx_dropped_total += internal->rx_queue[i].rx_dropped_pkts;
		rx_nombuf_total += internal->rx_queue[i].rx_nombuf;

		tx_total += internal->tx_queue[i].tx_pkts;
		tx_err_total += internal->tx_queue[i].err_pkts;
		tx_bytes_total += internal->tx_queue[i].tx_bytes;

		if (qstats != NULL) {
			if (i < dev->data->nb_rx_queues) {
				qstats[i].q_ipackets = internal->rx_queue[i].rx_pkts;
				qstats[i].q_ibytes = internal->rx_queue[i].rx_bytes;
			}
			if (i < dev->data->nb_tx_queues) {
				qstats[i].q_opackets = internal->tx_queue[i].tx_pkts;
				qstats[i].q_obytes = internal->tx_queue[i].tx_bytes;
			}
		}
	}

	stats->ipackets = rx_total;
	stats->ibytes = rx_bytes_total;
	stats->imissed = rx_dropped_total;
	stats->rx_nombuf = rx_nombuf_total;
	stats->opackets = tx_total;
	stats->oerrors = tx_err_total;
	stats->obytes = tx_bytes_total;
	return 0;
}

static int
eth_stats_reset(struct rte_eth_dev *dev)
{
	unsigned i;
	struct pmd_internals *internal = dev->data->dev_private;

	for (i = 0; i < internal->nb_queues; i++) {
		/* clear socket counter */
		packet_drop_count(internal->rx_queue[i].sockfd);

		internal->rx_queue[i].rx_pkts = 0;
		internal->rx_queue[i].rx_bytes = 0;
		internal->rx_queue[i].rx_nombuf = 0;
		internal->rx_queue[i].rx_dropped_pkts = 0;

		internal->tx_queue[i].tx_pkts = 0;
		internal->tx_queue[i].err_pkts = 0;
		internal->tx_queue[i].tx_bytes = 0;
	}

	return 0;
}

static int
eth_dev_close(struct rte_eth_dev *dev)
{
	struct pmd_internals *internals;
	struct tpacket_req *req;
	unsigned int q;
	int sockfd;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	PMD_LOG(INFO, "Closing AF_PACKET ethdev on NUMA socket %u",
		rte_socket_id());

	internals = dev->data->dev_private;
	req = &internals->req;
	for (q = 0; q < internals->nb_queues; q++) {
		sockfd = internals->rx_queue[q].sockfd;
		if (sockfd != -1)
			close(sockfd);

		/* Prevent use after free in case tx fd == rx fd */
		if (sockfd != internals->tx_queue[q].sockfd) {
			sockfd = internals->tx_queue[q].sockfd;
			if (sockfd != -1)
				close(sockfd);
		}

		internals->rx_queue[q].sockfd = -1;
		internals->tx_queue[q].sockfd = -1;

#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
		if (internals->tx_queue[q].uring_enabled) {
			io_uring_unregister_files(&internals->tx_queue[q].uring_ring);
			io_uring_queue_exit(&internals->tx_queue[q].uring_ring);
			internals->tx_queue[q].uring_enabled = false;
		}
#endif

		munmap(internals->rx_queue[q].map,
			2 * req->tp_block_size * req->tp_block_nr);
		rte_free(internals->rx_queue[q].rd);
		rte_free(internals->tx_queue[q].rd);
	}
#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
	rte_free(internals->shared_uring_rings);
#endif
	rte_free(internals->if_name);
	rte_free(internals->rx_queue);
	rte_free(internals->tx_queue);

	/* mac_addrs must not be freed alone because part of dev_private */
	dev->data->mac_addrs = NULL;
	return 0;
}

static int
eth_link_update(struct rte_eth_dev *dev,
		int wait_to_complete __rte_unused)
{
	const struct pmd_internals *internals = dev->data->dev_private;
	struct rte_eth_link *dev_link = &dev->data->dev_link;
	int sockfd = internals->rx_queue[0].sockfd;
	struct ifreq ifr = { };

	if (sockfd == -1)
		return 0;

	strlcpy(ifr.ifr_name, internals->if_name, IFNAMSIZ);
	if (ioctl(sockfd, SIOCGIFFLAGS, &ifr) < 0)
		return -errno;
	dev_link->link_status = (ifr.ifr_flags & IFF_RUNNING) ?
		RTE_ETH_LINK_UP : RTE_ETH_LINK_DOWN;
	return 0;
}

static int
eth_rx_queue_setup(struct rte_eth_dev *dev,
		   uint16_t rx_queue_id,
		   uint16_t nb_rx_desc __rte_unused,
		   unsigned int socket_id __rte_unused,
		   const struct rte_eth_rxconf *rx_conf __rte_unused,
		   struct rte_mempool *mb_pool)
{
	struct pmd_internals *internals = dev->data->dev_private;
	struct pkt_rx_queue *pkt_q = &internals->rx_queue[rx_queue_id];
	unsigned int buf_size, data_size;
	bool scatter_enabled;

	pkt_q->mb_pool = mb_pool;

	buf_size = rte_pktmbuf_data_room_size(pkt_q->mb_pool) -
		RTE_PKTMBUF_HEADROOM;
	data_size = internals->req.tp_frame_size - ETH_AF_PACKET_FRAME_OVERHEAD;

	scatter_enabled = !!(dev->data->dev_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_SCATTER);

	if (!scatter_enabled && data_size > buf_size) {
		PMD_LOG(ERR,
			"%s: %d bytes will not fit in mbuf (%d bytes), enable scatter offload",
			dev->device->name, data_size, buf_size);
		return -EINVAL;
	}

	dev->data->rx_queues[rx_queue_id] = pkt_q;
	pkt_q->in_port = dev->data->port_id;
	pkt_q->vlan_strip = internals->vlan_strip;
	pkt_q->timestamp_offloading = internals->timestamp_offloading;
	pkt_q->scatter_enabled = scatter_enabled;

	return 0;
}

static int
eth_tx_queue_setup(struct rte_eth_dev *dev,
		   uint16_t tx_queue_id,
		   uint16_t nb_tx_desc __rte_unused,
		   unsigned int socket_id __rte_unused,
		   const struct rte_eth_txconf *tx_conf __rte_unused)
{

	struct pmd_internals *internals = dev->data->dev_private;
	internals->tx_queue[tx_queue_id].sw_cksum = internals->tx_sw_cksum;

	dev->data->tx_queues[tx_queue_id] = &internals->tx_queue[tx_queue_id];
	return 0;
}

static int
eth_dev_mtu_set(struct rte_eth_dev *dev, uint16_t mtu)
{
	struct pmd_internals *internals = dev->data->dev_private;
	struct ifreq ifr = { .ifr_mtu = mtu };
	int ret;
	int s;
	unsigned int data_size = internals->req.tp_frame_size -
				 ETH_AF_PACKET_FRAME_OVERHEAD;

	/* ethdev layer validates mtu <= max_mtu before calling this */
	RTE_ASSERT(mtu <= data_size);

	s = socket(PF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return -EINVAL;

	strlcpy(ifr.ifr_name, internals->if_name, IFNAMSIZ);
	ret = ioctl(s, SIOCSIFMTU, &ifr);
	close(s);

	if (ret < 0)
		return -EINVAL;

	return 0;
}

static int
eth_dev_macaddr_set(struct rte_eth_dev *dev, struct rte_ether_addr *addr)
{
	struct pmd_internals *internals = dev->data->dev_private;
	struct ifreq ifr = { };
	int sockfd = internals->rx_queue[0].sockfd;
	int ret;

	if (sockfd == -1) {
		PMD_LOG(ERR, "receive socket not found");
		return -EINVAL;
	}

	strlcpy(ifr.ifr_name, internals->if_name, IFNAMSIZ);
	ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
	memcpy(ifr.ifr_hwaddr.sa_data, addr, sizeof(*addr));
	ret = ioctl(sockfd, SIOCSIFHWADDR, &ifr);

	if (ret < 0) {
		PMD_LOG_ERRNO(ERR, "ioctl(SIOCSIFHWADDR) failed");
		return -EINVAL;
	}

	return 0;
}

static int
eth_dev_change_flags(char *if_name, uint32_t flags, uint32_t mask)
{
	struct ifreq ifr;
	int ret = 0;
	int s;

	s = socket(PF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return -errno;

	strlcpy(ifr.ifr_name, if_name, IFNAMSIZ);
	if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
		ret = -errno;
		goto out;
	}
	ifr.ifr_flags &= mask;
	ifr.ifr_flags |= flags;
	if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0) {
		ret = -errno;
		goto out;
	}
out:
	close(s);
	return ret;
}

static int
eth_dev_promiscuous_enable(struct rte_eth_dev *dev)
{
	struct pmd_internals *internals = dev->data->dev_private;

	return eth_dev_change_flags(internals->if_name, IFF_PROMISC, ~0);
}

static int
eth_dev_promiscuous_disable(struct rte_eth_dev *dev)
{
	struct pmd_internals *internals = dev->data->dev_private;

	return eth_dev_change_flags(internals->if_name, 0, ~IFF_PROMISC);
}

static const struct eth_dev_ops ops = {
	.dev_start = eth_dev_start,
	.dev_stop = eth_dev_stop,
	.dev_close = eth_dev_close,
	.dev_configure = eth_dev_configure,
	.dev_infos_get = eth_dev_info,
	.mac_addr_set = eth_dev_macaddr_set,
	.mtu_set = eth_dev_mtu_set,
	.promiscuous_enable = eth_dev_promiscuous_enable,
	.promiscuous_disable = eth_dev_promiscuous_disable,
	.rx_queue_setup = eth_rx_queue_setup,
	.tx_queue_setup = eth_tx_queue_setup,
	.link_update = eth_link_update,
	.stats_get = eth_stats_get,
	.stats_reset = eth_stats_reset,
};

/*
 * Opens an AF_PACKET socket
 */
static int
open_packet_iface(const char *key __rte_unused,
		  const char *value __rte_unused,
		  void *extra_args)
{
	int *sockfd = extra_args;

	/* Open an AF_PACKET socket... */
	*sockfd = socket(AF_PACKET, SOCK_RAW, 0);
	if (*sockfd == -1) {
		PMD_LOG(ERR, "Could not open AF_PACKET socket");
		return -1;
	}

	return 0;
}

#define PACKET_FANOUT_INVALID -1

static int
get_fanout_group_id(int if_index)
{
	return (getpid() ^ if_index) & 0xffff;
}

static int
get_fanout_mode(const char *fanout_mode)
{
	int load_balance = PACKET_FANOUT_FLAG_DEFRAG |
			   PACKET_FANOUT_FLAG_ROLLOVER;

	if (!fanout_mode) {
		/* Default */
		load_balance |= PACKET_FANOUT_HASH;
	} else if (!strcmp(fanout_mode, "hash")) {
		load_balance |= PACKET_FANOUT_HASH;
	} else if (!strcmp(fanout_mode, "lb")) {
		load_balance |= PACKET_FANOUT_LB;
	} else if (!strcmp(fanout_mode, "cpu")) {
		load_balance |= PACKET_FANOUT_CPU;
	} else if (!strcmp(fanout_mode, "rollover")) {
		/* setting both is rejected by kernel */
		load_balance &= ~PACKET_FANOUT_FLAG_ROLLOVER;
		load_balance |= PACKET_FANOUT_ROLLOVER;
	} else if (!strcmp(fanout_mode, "rnd")) {
		load_balance |= PACKET_FANOUT_RND;
	} else if (!strcmp(fanout_mode, "qm")) {
		load_balance |= PACKET_FANOUT_QM;
	} else {
		/* Invalid Fanout Mode */
		load_balance = PACKET_FANOUT_INVALID;
	}

	return load_balance;
}

static int
get_fanout(const char *fanout_mode, int if_index)
{
	int load_balance = get_fanout_mode(fanout_mode);
	if (load_balance != PACKET_FANOUT_INVALID)
		return get_fanout_group_id(if_index) | (load_balance << 16);
	else
		return PACKET_FANOUT_INVALID;
}

static int
rte_pmd_init_internals(struct rte_vdev_device *dev,
		       const int sockfd,
		       const unsigned int nb_queues,
		       unsigned int blocksize,
		       unsigned int blockcnt,
		       unsigned int framesize,
		       unsigned int framecnt,
		       unsigned int qdisc_bypass,
		       const char *fanout_mode,
		       unsigned int ignore_outgoing,
		       bool txpollnotrdy,
		       bool tx_io_uring_enabled,
		       uint32_t tx_io_uring_sq_size,
		       uint32_t tx_io_uring_sq_thread_idle_ms,
		       uint32_t *tx_io_uring_kq_cores,
		       uint32_t tx_io_uring_kq_cores_size,
		       uint32_t tx_io_uring_wq_num,
		       struct pmd_internals **internals,
		       struct rte_eth_dev **eth_dev,
		       struct rte_kvargs *kvlist)
{
	const char *name = rte_vdev_device_name(dev);
	const unsigned int numa_node = dev->device.numa_node;
	struct rte_eth_dev_data *data = NULL;
	struct rte_kvargs_pair *pair = NULL;
	struct ifreq ifr;
	size_t ifnamelen;
	unsigned k_idx;
	struct sockaddr_ll sockaddr;
	struct tpacket_req *req;
	struct pkt_rx_queue *rx_queue;
	struct pkt_tx_queue *tx_queue;
	int rc, tpver, discard;
	int qsockfd = -1;
	unsigned int i, q, rdsize;
	int fanout_arg;
	bool pmd_filter;

	for (k_idx = 0; k_idx < kvlist->count; k_idx++) {
		pair = &kvlist->pairs[k_idx];
		if (strstr(pair->key, ETH_AF_PACKET_IFACE_ARG) != NULL)
			break;
	}
	if (pair == NULL) {
		PMD_LOG(ERR,
			"%s: no interface specified for AF_PACKET ethdev",
			name);
		return -1;
	}

	PMD_LOG(INFO,
		"%s: creating AF_PACKET-backed ethdev on numa socket %u",
		name, numa_node);

	*internals = rte_zmalloc_socket(name, sizeof(**internals),
					0, numa_node);
	if (*internals == NULL)
		return -1;


	(*internals)->rx_queue = rte_calloc_socket("af_packet_rx",
						nb_queues,
						sizeof(struct pkt_rx_queue),
						0, numa_node);
	(*internals)->tx_queue = rte_calloc_socket("af_packet_tx",
						nb_queues,
						sizeof(struct pkt_tx_queue),
						0, numa_node);
	if (!(*internals)->rx_queue || !(*internals)->tx_queue) {
		goto free_internals;
	}

	for (q = 0; q < nb_queues; q++) {
		(*internals)->rx_queue[q].map = MAP_FAILED;
		(*internals)->tx_queue[q].map = MAP_FAILED;
		(*internals)->rx_queue[q].sockfd = -1;
		(*internals)->tx_queue[q].sockfd = -1;
	}

	req = &((*internals)->req);

	req->tp_block_size = blocksize;
	req->tp_block_nr = blockcnt;
	req->tp_frame_size = framesize;
	req->tp_frame_nr = framecnt;

	ifnamelen = strlen(pair->value);
	if (ifnamelen < sizeof(ifr.ifr_name)) {
		memcpy(ifr.ifr_name, pair->value, ifnamelen);
		ifr.ifr_name[ifnamelen] = '\0';
	} else {
		PMD_LOG(ERR,
			"%s: I/F name too long (%s)",
			name, pair->value);
		goto free_internals;
	}
	if (ioctl(sockfd, SIOCGIFINDEX, &ifr) == -1) {
		PMD_LOG_ERRNO(ERR, "%s: ioctl failed (SIOCGIFINDEX)", name);
		goto free_internals;
	}
	(*internals)->if_name = rte_malloc_socket(name, ifnamelen + 1, 0, numa_node);
	if ((*internals)->if_name == NULL)
		goto free_internals;
	strlcpy((*internals)->if_name, pair->value, ifnamelen + 1);
	(*internals)->if_index = ifr.ifr_ifindex;

	if (ioctl(sockfd, SIOCGIFHWADDR, &ifr) == -1) {
		PMD_LOG_ERRNO(ERR, "%s: ioctl failed (SIOCGIFHWADDR)", name);
		goto free_internals;
	}
	memcpy(&(*internals)->eth_addr, ifr.ifr_hwaddr.sa_data, ETH_ALEN);

	memset(&sockaddr, 0, sizeof(sockaddr));
	sockaddr.sll_family = AF_PACKET;
	sockaddr.sll_protocol = htons(ETH_P_ALL);
	sockaddr.sll_ifindex = (*internals)->if_index;

	fanout_arg = get_fanout(fanout_mode, (*internals)->if_index);
	if (fanout_arg == PACKET_FANOUT_INVALID) {
		PMD_LOG(ERR, "Invalid fanout mode: %s", fanout_mode);
		goto error;
	}

	/*
	 * Set the flag opportunistically if multiple queues are requested.
	 * It takes effect from Linux 6.2. Older kernels ignore it and the
	 * PMD filters instead.
	 */
	if (ignore_outgoing != 0 && nb_queues > 1)
		fanout_arg |= PACKET_FANOUT_FLAG_IGNORE_OUTGOING << 16;

	af_packet_io_uring_share_uring_init(*internals, numa_node, nb_queues,
			tx_io_uring_enabled, tx_io_uring_kq_cores_size, tx_io_uring_wq_num);

	for (q = 0; q < nb_queues; q++) {
		/* Open an AF_PACKET socket for this queue... */
		qsockfd = socket(AF_PACKET, SOCK_RAW, 0);
		if (qsockfd == -1) {
			PMD_LOG_ERRNO(ERR,
				"%s: could not open AF_PACKET socket",
				name);
			goto error;
		}

		tpver = TPACKET_V2;
		rc = setsockopt(qsockfd, SOL_PACKET, PACKET_VERSION,
				&tpver, sizeof(tpver));
		if (rc == -1) {
			PMD_LOG_ERRNO(ERR,
				"%s: could not set PACKET_VERSION on AF_PACKET socket for %s",
				name, pair->value);
			goto error;
		}

		discard = 1;
		rc = setsockopt(qsockfd, SOL_PACKET, PACKET_LOSS,
				&discard, sizeof(discard));
		if (rc == -1) {
			PMD_LOG_ERRNO(ERR,
				"%s: could not set PACKET_LOSS on AF_PACKET socket for %s",
				name, pair->value);
			goto error;
		}

		if (qdisc_bypass) {
#if defined(PACKET_QDISC_BYPASS)
			rc = setsockopt(qsockfd, SOL_PACKET, PACKET_QDISC_BYPASS,
					&qdisc_bypass, sizeof(qdisc_bypass));
			if (rc == -1) {
				PMD_LOG_ERRNO(ERR,
					"%s: could not set PACKET_QDISC_BYPASS on AF_PACKET socket for %s",
					name, pair->value);
				goto error;
			}
#endif
		}

		pmd_filter = ignore_outgoing != 0 && nb_queues > 1;
		if (ignore_outgoing != 0 && nb_queues == 1) {
			rc = setsockopt(qsockfd, SOL_PACKET, PACKET_IGNORE_OUTGOING,
					&ignore_outgoing, sizeof(ignore_outgoing));
			if (rc == -1 && errno == ENOPROTOOPT) {
				PMD_LOG(INFO,
					"%s: PACKET_IGNORE_OUTGOING not supported by kernel, filtering in PMD",
					name);
				pmd_filter = true;
			} else if (rc == -1) {
				PMD_LOG_ERRNO(ERR,
					"%s: could not set PACKET_IGNORE_OUTGOING "
					"on AF_PACKET socket for %s",
					name, pair->value);
				goto error;
			}
		}

		rc = setsockopt(qsockfd, SOL_PACKET, PACKET_RX_RING, req, sizeof(*req));
		if (rc == -1) {
			PMD_LOG_ERRNO(ERR,
				"%s: could not set PACKET_RX_RING on AF_PACKET socket for %s",
				name, pair->value);
			goto error;
		}

		rc = setsockopt(qsockfd, SOL_PACKET, PACKET_TX_RING, req, sizeof(*req));
		if (rc == -1) {
			PMD_LOG_ERRNO(ERR,
				"%s: could not set PACKET_TX_RING on AF_PACKET "
				"socket for %s", name, pair->value);
			goto error;
		}

		rx_queue = &((*internals)->rx_queue[q]);
		rx_queue->framecount = req->tp_frame_nr;
		rx_queue->ignore_outgoing = pmd_filter;

		rx_queue->map = mmap(NULL, 2 * req->tp_block_size * req->tp_block_nr,
				    PROT_READ | PROT_WRITE, MAP_SHARED | MAP_LOCKED,
				    qsockfd, 0);
		if (rx_queue->map == MAP_FAILED) {
			PMD_LOG_ERRNO(ERR,
				"%s: call to mmap failed on AF_PACKET socket for %s",
				name, pair->value);
			goto error;
		}

		/* rdsize is same for both Tx and Rx */
		rdsize = req->tp_frame_nr * sizeof(*(rx_queue->rd));

		rx_queue->rd = rte_zmalloc_socket(name, rdsize, 0, numa_node);
		if (rx_queue->rd == NULL)
			goto error;
		/* Frame addresses must match kernel's packet_lookup_frame():
		 * block_idx = position / frames_per_block
		 * frame_offset = position % frames_per_block
		 * address = block_start + (frame_offset * frame_size)
		 */
		const uint32_t frames_per_block = req->tp_block_size / req->tp_frame_size;
		for (i = 0; i < req->tp_frame_nr; ++i) {
			const uint32_t block_idx = i / frames_per_block;
			const uint32_t frame_in_block = i % frames_per_block;
			rx_queue->rd[i].iov_base = rx_queue->map +
				(block_idx * req->tp_block_size) +
				(frame_in_block * req->tp_frame_size);
			rx_queue->rd[i].iov_len = req->tp_frame_size;
		}
		rx_queue->sockfd = qsockfd;

		tx_queue = &((*internals)->tx_queue[q]);
		tx_queue->framecount = req->tp_frame_nr;
		tx_queue->frame_data_size = req->tp_frame_size - ETH_AF_PACKET_FRAME_OVERHEAD;

		tx_queue->map = rx_queue->map + req->tp_block_size * req->tp_block_nr;

		tx_queue->rd = rte_zmalloc_socket(name, rdsize, 0, numa_node);
		if (tx_queue->rd == NULL)
			goto error;
		/* See comment above rx_queue->rd initialization. */
		for (i = 0; i < req->tp_frame_nr; ++i) {
			const uint32_t block_idx = i / frames_per_block;
			const uint32_t frame_in_block = i % frames_per_block;
			tx_queue->rd[i].iov_base = tx_queue->map +
				(block_idx * req->tp_block_size) +
				(frame_in_block * req->tp_frame_size);
			tx_queue->rd[i].iov_len = req->tp_frame_size;
		}
		tx_queue->sockfd = qsockfd;
		tx_queue->txpollnotrdy = txpollnotrdy;

		rc = bind(qsockfd, (const struct sockaddr*)&sockaddr, sizeof(sockaddr));
		if (rc == -1) {
			PMD_LOG_ERRNO(ERR,
				"%s: could not bind AF_PACKET socket to %s",
				name, pair->value);
			goto error;
		}

		if (nb_queues > 1) {
			rc = setsockopt(qsockfd, SOL_PACKET, PACKET_FANOUT,
					&fanout_arg, sizeof(fanout_arg));
			if (rc == -1) {
				PMD_LOG_ERRNO(ERR,
					"%s: could not set PACKET_FANOUT "
					"on AF_PACKET socket for %s",
					name, pair->value);
				goto error;
			}
		}

		af_packet_io_uring_tx_queue_init(*internals, q, tx_io_uring_enabled,
			tx_io_uring_sq_size, tx_io_uring_sq_thread_idle_ms, tx_io_uring_kq_cores,
			tx_io_uring_kq_cores_size);
	}

	/* reserve an ethdev entry */
	*eth_dev = rte_eth_vdev_allocate(dev, 0);
	if (*eth_dev == NULL)
		goto error;

	/*
	 * now put it all together
	 * - store queue data in internals,
	 * - store numa_node in eth_dev
	 * - point eth_dev_data to internals
	 * - and point eth_dev structure to new eth_dev_data structure
	 */

	(*internals)->nb_queues = nb_queues;

	data = (*eth_dev)->data;
	data->dev_private = *internals;
	data->nb_rx_queues = (uint16_t)nb_queues;
	data->nb_tx_queues = (uint16_t)nb_queues;
	data->dev_link = pmd_link;
	data->mac_addrs = &(*internals)->eth_addr;
	data->dev_flags |= RTE_ETH_DEV_AUTOFILL_QUEUE_XSTATS;

	(*eth_dev)->dev_ops = &ops;

	return 0;

error:
	if (qsockfd != -1)
		close(qsockfd);
	for (q = 0; q < nb_queues; q++) {
#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
		if ((*internals)->tx_queue[q].uring_enabled) {
			io_uring_unregister_files(&(*internals)->tx_queue[q].uring_ring);
			io_uring_queue_exit(&(*internals)->tx_queue[q].uring_ring);
			(*internals)->tx_queue[q].uring_enabled = false;
		}
#endif
		if ((*internals)->rx_queue[q].map != MAP_FAILED)
			munmap((*internals)->rx_queue[q].map,
			       2 * req->tp_block_size * req->tp_block_nr);

		rte_free((*internals)->rx_queue[q].rd);
		rte_free((*internals)->tx_queue[q].rd);
		if (((*internals)->rx_queue[q].sockfd >= 0) &&
			((*internals)->rx_queue[q].sockfd != qsockfd))
			close((*internals)->rx_queue[q].sockfd);
	}
free_internals:
#ifdef RTE_NET_AF_PACKET_HAVE_LIBURING
	rte_free((*internals)->shared_uring_rings);
#endif
	rte_free((*internals)->rx_queue);
	rte_free((*internals)->tx_queue);
	rte_free((*internals)->if_name);
	rte_free(*internals);
	return -1;
}

/* Parse an unsigned integer device argument. */
static int
parse_uint(const char *key, const char *value,
	   unsigned int *out, unsigned long limit)
{
	unsigned long val;
	char *endptr;

	if (value == NULL) {
		PMD_LOG(ERR, "no value for argument \"%s\"", key);
		return -1;
	}

	/* Skip leading whitespace so a leading sign can be detected. */
	while (isspace((unsigned char)*value))
		value++;

	/* strtoul() silently accepts and negates a leading '-'. */
	if (*value == '\0' || *value == '-') {
		PMD_LOG(ERR, "invalid value \"%s\" for argument \"%s\"",
			value, key);
		return -1;
	}

	errno = 0;
	val = strtoul(value, &endptr, 10);
	if (errno != 0 || *endptr != '\0' || val > limit) {
		PMD_LOG(ERR, "invalid value \"%s\" for argument \"%s\"",
			value, key);
		return -1;
	}

	*out = (unsigned int)val;
	return 0;
}

static int
rte_eth_from_packet(struct rte_vdev_device *dev,
		    int const *sockfd,
		    struct rte_kvargs *kvlist)
{
	const char *name = rte_vdev_device_name(dev);
	struct pmd_internals *internals = NULL;
	struct rte_eth_dev *eth_dev = NULL;
	struct rte_kvargs_pair *pair = NULL;
	unsigned k_idx;
	unsigned int blockcount;
	const int pagesize = getpagesize();
	unsigned int blocksize = pagesize;
	unsigned int framesize = DFLT_FRAME_SIZE;
	unsigned int framecount = DFLT_FRAME_COUNT;
	unsigned int qpairs = 1;
	unsigned int qdisc_bypass = 1;
	const char *fanout_mode = NULL;
	unsigned int ignore_outgoing = 0;
	unsigned int txpollnotrdy = DFLT_TX_POLL_NOT_RDY;
	bool tx_io_uring_enabled = DFLT_TX_IO_URING_ENABLED;
	uint32_t tx_io_uring_sq_size = DFLT_TX_IO_URING_SQ_SIZE;
	uint32_t tx_io_uring_sq_thread_idle_ms = DFLT_TX_IO_URING_SQ_THREAD_IDLE_MS;
	uint32_t tx_io_uring_kq_cores[RTE_MAX_QUEUES_PER_PORT] = {};
	uint32_t tx_io_uring_kq_cores_size = 0;
	uint32_t tx_io_uring_wq_num = 0;
	unsigned int uval;

	/* do some parameter checking */
	if (*sockfd < 0)
		return -1;

	/*
	 * Walk arguments for configurable settings
	 */
	for (k_idx = 0; k_idx < kvlist->count; k_idx++) {
		pair = &kvlist->pairs[k_idx];
		if (strstr(pair->key, ETH_AF_PACKET_NUM_Q_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value,
				       &qpairs, RTE_MAX_QUEUES_PER_PORT) < 0)
				return -1;
			if (qpairs < 1) {
				PMD_LOG(ERR,
					"%s: invalid qpairs value",
					name);
				return -1;
			}
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_BLOCKSIZE_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &blocksize, UINT_MAX) < 0)
				return -1;
			if (!blocksize) {
				PMD_LOG(ERR,
					"%s: invalid blocksize value",
					name);
				return -1;
			}
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_FRAMESIZE_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &framesize, UINT_MAX) < 0)
				return -1;
			if (!framesize) {
				PMD_LOG(ERR,
					"%s: invalid framesize value",
					name);
				return -1;
			}
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_FRAMECOUNT_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &framecount, UINT_MAX) < 0)
				return -1;
			if (!framecount) {
				PMD_LOG(ERR,
					"%s: invalid framecount value",
					name);
				return -1;
			}
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_QDISC_BYPASS_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &qdisc_bypass, 1) < 0)
				return -1;
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_FANOUT_MODE_ARG) != NULL) {
			fanout_mode = pair->value;
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_IGNORE_OUTGOING_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &ignore_outgoing, 1) < 0)
				return -1;
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_TX_POLL_NOT_READY_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &txpollnotrdy, 1) < 0)
				return -1;
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_TX_IO_URING_ENABLED_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &uval, 1) < 0)
				return -1;
			tx_io_uring_enabled = uval != 0;
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_TX_IO_URING_SQ_SIZE_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &uval,
				       ETH_AF_PACKET_URING_SQ_SIZE_MAX) < 0)
				return -1;
			if (uval == 0) {
				PMD_LOG(ERR, "%s: %s must be > 0", name,
					ETH_AF_PACKET_TX_IO_URING_SQ_SIZE_ARG);
				return -1;
			}
			tx_io_uring_sq_size = uval;
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_TX_IO_URING_SQ_THREAD_IDLE_ARG) != NULL) {
			if (parse_uint(pair->key, pair->value, &uval, UINT32_MAX) < 0)
				return -1;
			tx_io_uring_sq_thread_idle_ms = uval;
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_TX_IO_URING_Q_CPU) != NULL) {
			if (parse_uint(pair->key, pair->value, &uval, UINT32_MAX) < 0)
				return -1;
			if (tx_io_uring_kq_cores_size >= RTE_MAX_QUEUES_PER_PORT) {
				PMD_LOG(ERR, "%s: too many %s args, max of %d", name,
					ETH_AF_PACKET_TX_IO_URING_Q_CPU, RTE_MAX_QUEUES_PER_PORT);
				return -1;
			}
			tx_io_uring_kq_cores[tx_io_uring_kq_cores_size++] = uval;
			continue;
		}
		if (strstr(pair->key, ETH_AF_PACKET_TX_IO_URING_WQ_NUM) != NULL) {
			if (parse_uint(pair->key, pair->value, &uval, RTE_MAX_QUEUES_PER_PORT) < 0)
				return -1;
			tx_io_uring_wq_num = uval;
			continue;
		}
	}

	if (framesize > blocksize) {
		PMD_LOG(ERR,
			"%s: AF_PACKET MMAP frame size exceeds block size!",
			name);
		return -1;
	}

	const unsigned int frames_per_block = blocksize / framesize;
	blockcount = framecount / frames_per_block;
	if (!blockcount) {
		PMD_LOG(ERR,
			"%s: invalid AF_PACKET MMAP parameters", name);
		return -1;
	}

	/*
	 * https://www.kernel.org/doc/Documentation/networking/packet_mmap.txt
	 * Check constraints that may be enforced by the kernel and cause failure
	 * to initialize the rings but explicit error messages aren't provided.
	 * See packet_set_ring in linux kernel for enforcement:
	 * https://github.com/torvalds/linux/blob/master/net/packet/af_packet.c
	 */
	if (blocksize % pagesize != 0) {
		/* tp_block_size must be a multiple of PAGE_SIZE */
		PMD_LOG(WARNING, "%s: %s=%u must be a multiple of PAGE_SIZE=%d",
			name, ETH_AF_PACKET_BLOCKSIZE_ARG, blocksize, pagesize);
	}
	if (framesize % TPACKET_ALIGNMENT != 0) {
		/* tp_frame_size must be a multiple of TPACKET_ALIGNMENT */
		PMD_LOG(WARNING, "%s: %s=%u must be a multiple of TPACKET_ALIGNMENT=%d",
			name, ETH_AF_PACKET_FRAMESIZE_ARG, framesize, TPACKET_ALIGNMENT);
	}
	if (frames_per_block == 0 || frames_per_block > UINT_MAX / blockcount ||
	    framecount != frames_per_block * blockcount) {
		/* tp_frame_nr must be exactly frames_per_block*tp_block_nr */
		PMD_LOG(WARNING, "%s: %s=%u must be exactly "
			"frames_per_block(%s/%s = %u/%u = %u) * blockcount(%u)",
			name, ETH_AF_PACKET_FRAMECOUNT_ARG, framecount,
			ETH_AF_PACKET_BLOCKSIZE_ARG, ETH_AF_PACKET_FRAMESIZE_ARG,
			blocksize, framesize, frames_per_block, blockcount);
	}

	/* Below conditions may not cause errors but provide hints to improve */
	if (blocksize % framesize != 0) {
		PMD_LOG(WARNING, "%s: %s=%u not evenly divisible by %s=%u, "
			"may waste memory", name,
			ETH_AF_PACKET_BLOCKSIZE_ARG, blocksize,
			ETH_AF_PACKET_FRAMESIZE_ARG, framesize);
	}
	if (!rte_is_power_of_2(blocksize)) {
		/* tp_block_size should be a power of two or there will be waste */
		PMD_LOG(WARNING, "%s: %s=%u should be a power of two "
			"or there will be a waste of memory",
			name, ETH_AF_PACKET_BLOCKSIZE_ARG, blocksize);
	}

	PMD_LOG(DEBUG, "%s: AF_PACKET MMAP parameters:", name);
	PMD_LOG(DEBUG, "%s:\tblock size %d", name, blocksize);
	PMD_LOG(DEBUG, "%s:\tblock count %d", name, blockcount);
	PMD_LOG(DEBUG, "%s:\tframe size %d", name, framesize);
	PMD_LOG(DEBUG, "%s:\tframe count %d", name, framecount);
	PMD_LOG(DEBUG, "%s:\tqdisc bypass %d", name, qdisc_bypass);
	if (fanout_mode)
		PMD_LOG(DEBUG, "%s:\tfanout mode %s", name, fanout_mode);
	else
		PMD_LOG(DEBUG, "%s:\tfanout mode %s", name, "default PACKET_FANOUT_HASH");
	PMD_LOG(DEBUG, "%s:\tignore outgoing %u", name, ignore_outgoing);
	PMD_LOG(DEBUG, "%s:\ttxpollnotrdy %u", name, txpollnotrdy);

	PMD_LOG(INFO, "%s:\t%s %d", name,
		ETH_AF_PACKET_TX_IO_URING_ENABLED_ARG, tx_io_uring_enabled ? 1 : 0);
	PMD_LOG(INFO, "%s:\t%s %" PRIu32, name,
		ETH_AF_PACKET_TX_IO_URING_SQ_SIZE_ARG, tx_io_uring_sq_size);
	PMD_LOG(INFO, "%s:\t%s %" PRIu32, name,
		ETH_AF_PACKET_TX_IO_URING_SQ_THREAD_IDLE_ARG, tx_io_uring_sq_thread_idle_ms);
	for (uint32_t cpu_i = 0; cpu_i < tx_io_uring_kq_cores_size; cpu_i++) {
		PMD_LOG(INFO, "%s:\t%s[%" PRIu32 "] %" PRIu32, name,
			ETH_AF_PACKET_TX_IO_URING_Q_CPU, cpu_i, tx_io_uring_kq_cores[cpu_i]);
	}
	PMD_LOG(INFO, "%s:\t%s %" PRIu32, name,
		ETH_AF_PACKET_TX_IO_URING_WQ_NUM, tx_io_uring_wq_num);

	if (rte_pmd_init_internals(dev, *sockfd, qpairs,
				   blocksize, blockcount,
				   framesize, framecount,
				   qdisc_bypass,
				   fanout_mode,
				   ignore_outgoing,
				   txpollnotrdy != 0,
				   tx_io_uring_enabled, tx_io_uring_sq_size,
				   tx_io_uring_sq_thread_idle_ms, tx_io_uring_kq_cores,
				   tx_io_uring_kq_cores_size, tx_io_uring_wq_num,
				   &internals, &eth_dev,
				   kvlist) < 0)
		return -1;

	eth_dev->rx_pkt_burst = eth_af_packet_rx;
	eth_dev->tx_pkt_burst = eth_af_packet_tx;

	rte_eth_dev_probing_finish(eth_dev);
	return 0;
}

static int
rte_pmd_af_packet_probe(struct rte_vdev_device *dev)
{
	int ret = 0;
	struct rte_kvargs *kvlist;
	int sockfd = -1;
	struct rte_eth_dev *eth_dev;
	const char *name = rte_vdev_device_name(dev);

	PMD_LOG(INFO, "Initializing pmd_af_packet for %s", name);

	if (rte_eal_process_type() == RTE_PROC_SECONDARY) {
		eth_dev = rte_eth_dev_attach_secondary(name);
		if (!eth_dev) {
			PMD_LOG(ERR, "Failed to probe %s", name);
			return -1;
		}
		/* TODO: request info from primary to set up Rx and Tx */
		eth_dev->dev_ops = &ops;
		eth_dev->device = &dev->device;
		rte_eth_dev_probing_finish(eth_dev);
		return 0;
	}

	kvlist = rte_kvargs_parse(rte_vdev_device_args(dev), valid_arguments);
	if (kvlist == NULL) {
		ret = -1;
		goto exit;
	}

	/*
	 * If iface argument is passed we open the NICs and use them for
	 * reading / writing
	 */
	if (rte_kvargs_count(kvlist, ETH_AF_PACKET_IFACE_ARG) == 1) {

		ret = rte_kvargs_process(kvlist, ETH_AF_PACKET_IFACE_ARG,
					 &open_packet_iface, &sockfd);
		if (ret < 0)
			goto exit;
	}

	if (dev->device.numa_node == SOCKET_ID_ANY)
		dev->device.numa_node = rte_socket_id();

	ret = rte_eth_from_packet(dev, &sockfd, kvlist);
	close(sockfd); /* no longer needed */

exit:
	rte_kvargs_free(kvlist);
	return ret;
}

static int
rte_pmd_af_packet_remove(struct rte_vdev_device *dev)
{
	struct rte_eth_dev *eth_dev;

	if (dev == NULL)
		return -1;

	/* find the ethdev entry */
	eth_dev = rte_eth_dev_allocated(rte_vdev_device_name(dev));
	if (eth_dev == NULL)
		return 0; /* port already released */

	eth_dev_close(eth_dev);
	rte_eth_dev_release_port(eth_dev);

	return 0;
}

static struct rte_vdev_driver pmd_af_packet_drv = {
	.driver.alias = "eth_af_packet",
	.probe = rte_pmd_af_packet_probe,
	.remove = rte_pmd_af_packet_remove,
};

RTE_PMD_REGISTER_VDEV(net_af_packet, pmd_af_packet_drv);
RTE_PMD_REGISTER_PARAM_STRING(net_af_packet,
	"iface=<string> "
	"qpairs=<int> "
	"blocksz=<int> "
	"framesz=<int> "
	"framecnt=<int> "
	"qdisc_bypass=<0|1> "
	"fanout_mode=<hash|lb|cpu|rollover|rnd|qm> "
	"ignore_outgoing=<0|1> "
	"txpollnotrdy=<0|1> "
	"tx_io_uring_enabled=<0|1> "
	"tx_io_uring_sq_size=<int> "
	"tx_io_uring_sq_thread_idle=<int> "
	"tx_io_uring_q_cpu=<int> "
	"tx_io_uring_wq_num=<int>");
