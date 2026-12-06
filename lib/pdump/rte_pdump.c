/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016-2018 Intel Corporation
 */

#include <stdlib.h>

#include <eal_export.h>
#include <rte_alarm.h>
#include <rte_mbuf.h>
#include <rte_ethdev.h>
#include <ethdev_driver.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_memzone.h>
#include <rte_errno.h>
#include <rte_string_fns.h>
#include <rte_pause.h>
#include <rte_pcapng.h>

#include "rte_pdump.h"

RTE_LOG_REGISTER_DEFAULT(pdump_logtype, NOTICE);
#define RTE_LOGTYPE_PDUMP pdump_logtype

#define PDUMP_LOG_LINE(level, ...) \
	RTE_LOG_LINE_PREFIX(level, PDUMP, "%s(): ", __func__, __VA_ARGS__)

/* Used for the multi-process communication */
#define PDUMP_MP	"mp_pdump"

#define PDUMP_BURST_SIZE	32u

/* Overly generous timeout for secondary to respond */
#define MP_TIMEOUT_S 5

enum pdump_operation {
	DISABLE = 1,
	ENABLE = 2
};

static const char *
pdump_opname(enum pdump_operation op)
{
	static char buf[32];

	if (op == DISABLE)
		return "disable";
	if (op == ENABLE)
		return "enable";

	snprintf(buf, sizeof(buf), "op%u", op);
	return buf;
}

/* Internal version number in request */
enum pdump_version {
	V1 = 1,		    /* no filtering or snap */
	V2 = 2,
};

struct pdump_request {
	uint16_t ver;
	uint16_t op;
	uint32_t flags;
	char device[RTE_DEV_NAME_MAX_LEN];
	uint16_t queue;
	struct rte_ring *ring;
	struct rte_mempool *mp;

	const struct rte_bpf_prm *prm;
	uint32_t snaplen;
};

struct pdump_response {
	uint16_t ver;
	uint16_t res_op;
	int32_t err_value;
};

struct pdump_bundle {
	struct rte_mp_msg msg;
	char peer[];
};

static struct pdump_rxtx_cbs {
	struct rte_ring *ring;
	struct rte_mempool *mp;
	const struct rte_eth_rxtx_callback *cb;
	const struct rte_bpf *filter;
	enum pdump_version ver;
	uint32_t snaplen;
	RTE_ATOMIC(uint32_t) use_count;
} rx_cbs[RTE_MAX_ETHPORTS][RTE_MAX_QUEUES_PER_PORT],
tx_cbs[RTE_MAX_ETHPORTS][RTE_MAX_QUEUES_PER_PORT];


/*
 * The packet capture statistics keep track of packets
 * accepted, filtered and dropped. These are per-queue
 * and in memory between primary and secondary processes.
 */
static const char MZ_RTE_PDUMP_STATS[] = "rte_pdump_stats";
static struct {
	struct rte_pdump_stats rx[RTE_MAX_ETHPORTS][RTE_MAX_QUEUES_PER_PORT];
	struct rte_pdump_stats tx[RTE_MAX_ETHPORTS][RTE_MAX_QUEUES_PER_PORT];
	const struct rte_memzone *mz;
} *pdump_stats;

static void
pdump_cb_wait(struct pdump_rxtx_cbs *cbs)
{
	/* make sure the data loads happens before the use count load */
	rte_atomic_thread_fence(rte_memory_order_acquire);

	/* wait until use_count is even (not in use) */
	RTE_WAIT_UNTIL_MASKED(&cbs->use_count, 1, ==, 0, rte_memory_order_relaxed);
}

static __rte_always_inline void
pdump_cb_hold(struct pdump_rxtx_cbs *cbs)
{
	uint32_t count = cbs->use_count + 1;

	rte_atomic_store_explicit(&cbs->use_count, count, rte_memory_order_relaxed);

	/* prevent stores after this from happening before the use_count update */
	rte_atomic_thread_fence(rte_memory_order_release);
}

static __rte_always_inline void
pdump_cb_release(struct pdump_rxtx_cbs *cbs)
{
	uint32_t count = cbs->use_count + 1;

	/* Synchronizes-with the load acquire in pdump_cb_wait */
	rte_atomic_store_explicit(&cbs->use_count, count, rte_memory_order_release);
}

/* Create a clone of mbuf to be placed into ring. */
static void
pdump_copy_burst(uint16_t port_id, uint16_t queue_id,
		 enum rte_pcapng_direction direction,
		 struct rte_mbuf **pkts, unsigned int nb_pkts,
		 const struct pdump_rxtx_cbs *cbs,
		 struct rte_pdump_stats *stats)
{
	unsigned int i, ring_enq, d_pkts = 0;
	struct rte_mbuf *dup_bufs[PDUMP_BURST_SIZE]; /* duplicated packets */
	struct rte_ring *ring;
	struct rte_mempool *mp;
	struct rte_mbuf *p;
	uint64_t rcs[PDUMP_BURST_SIZE];		     /* filter result */

	RTE_ASSERT(nb_pkts <= PDUMP_BURST_SIZE);

	if (cbs->filter)
		rte_bpf_exec_burst(cbs->filter, (void **)pkts, rcs, nb_pkts);

	ring = cbs->ring;
	mp = cbs->mp;
	for (i = 0; i < nb_pkts; i++) {
		/*
		 * This uses same BPF return value convention as socket filter
		 * and pcap_offline_filter.
		 * if program returns zero
		 * then packet doesn't match the filter (will be ignored).
		 */
		if (cbs->filter && rcs[i] == 0) {
			rte_atomic_fetch_add_explicit(&stats->filtered,
					   1, rte_memory_order_relaxed);
			continue;
		}

		/*
		 * If using pcapng then want to wrap packets
		 * otherwise a simple copy.
		 */
		if (cbs->ver == V2)
			p = rte_pcapng_copy(port_id, queue_id, pkts[i], mp, cbs->snaplen,
					    direction, NULL);
		else
			p = rte_pktmbuf_copy(pkts[i], mp, 0, cbs->snaplen);

		if (unlikely(p == NULL))
			rte_atomic_fetch_add_explicit(&stats->nombuf, 1, rte_memory_order_relaxed);
		else
			dup_bufs[d_pkts++] = p;
	}

	if (d_pkts == 0)
		return;

	rte_atomic_fetch_add_explicit(&stats->accepted, d_pkts, rte_memory_order_relaxed);

	ring_enq = rte_ring_enqueue_burst(ring, (void *)&dup_bufs[0], d_pkts, NULL);
	if (unlikely(ring_enq < d_pkts)) {
		unsigned int drops = d_pkts - ring_enq;

		rte_atomic_fetch_add_explicit(&stats->ringfull, drops, rte_memory_order_relaxed);
		rte_pktmbuf_free_bulk(&dup_bufs[ring_enq], drops);
	}
}

/* Create a clone of mbuf to be placed into ring. */
static void
pdump_copy(uint16_t port_id, uint16_t queue_id,
	   enum rte_pcapng_direction direction,
	   struct rte_mbuf **pkts, uint16_t nb_pkts,
	   const struct pdump_rxtx_cbs *cbs,
	   struct rte_pdump_stats *stats)
{
	unsigned int offs = 0;

	do {
		unsigned int n = RTE_MIN(nb_pkts - offs, PDUMP_BURST_SIZE);

		pdump_copy_burst(port_id, queue_id, direction, &pkts[offs], n, cbs, stats);
		offs += n;
	} while (offs < nb_pkts);
}

static uint16_t
pdump_rx(uint16_t port, uint16_t queue,
	struct rte_mbuf **pkts, uint16_t nb_pkts,
	uint16_t max_pkts __rte_unused, void *user_params)
{
	struct pdump_rxtx_cbs *cbs = user_params;
	struct rte_pdump_stats *stats = &pdump_stats->rx[port][queue];

	pdump_cb_hold(cbs);
	pdump_copy(port, queue, RTE_PCAPNG_DIRECTION_IN,
		   pkts, nb_pkts, cbs, stats);
	pdump_cb_release(cbs);

	return nb_pkts;
}

static uint16_t
pdump_tx(uint16_t port, uint16_t queue,
		struct rte_mbuf **pkts, uint16_t nb_pkts, void *user_params)
{
	struct pdump_rxtx_cbs *cbs = user_params;
	struct rte_pdump_stats *stats = &pdump_stats->tx[port][queue];

	pdump_cb_hold(cbs);
	pdump_copy(port, queue, RTE_PCAPNG_DIRECTION_OUT,
		   pkts, nb_pkts, cbs, stats);
	pdump_cb_release(cbs);

	return nb_pkts;
}


/*
 * Check all queues before changing any. Capturing all queues skips the
 * hairpin ones, since a port set up for hairpin still has normal queues
 * worth capturing. Asking for a hairpin queue by number is an error.
 *
 * Returns the number of queues to act on, so the caller can tell a
 * request that does nothing from one that works on a single direction.
 */
static int
pdump_check_queues(uint16_t port, uint16_t queue, uint16_t end_q,
		   bool rx, uint16_t operation, const struct rte_ring *ring)
{
	struct rte_eth_dev *dev = &rte_eth_devices[port];
	bool all = queue == RTE_PDUMP_ALL_QUEUES;
	const char *dir = rx ? "rx" : "tx";
	uint16_t qid, count = 0;

	qid = all ? 0 : queue;
	for (; qid < end_q; qid++) {
		const struct pdump_rxtx_cbs *cbs =
			rx ? &rx_cbs[port][qid] : &tx_cbs[port][qid];

		/* hairpin queues do not pass through rx/tx burst */
		if (rx ? rte_eth_dev_is_rx_hairpin_queue(dev, qid) :
			 rte_eth_dev_is_tx_hairpin_queue(dev, qid)) {
			if (all) {
				if (operation == ENABLE)
					PDUMP_LOG_LINE(NOTICE,
						"skipping hairpin %s queue port=%u queue=%u",
						dir, port, qid);
				continue;
			}
			PDUMP_LOG_LINE(ERR,
				"cannot capture on hairpin %s queue port=%u queue=%u",
				dir, port, qid);
			return -EINVAL;
		}

		/* a port can only be captured by one client at a time */
		if (operation == ENABLE && cbs->cb != NULL) {
			PDUMP_LOG_LINE(ERR,
				"%s callback for port=%u queue=%u, already exists",
				dir, port, qid);
			return -EEXIST;
		}
		if (operation == DISABLE && cbs->cb == NULL) {
			/*
			 * An undo carries the ring of the failed request and
			 * only has to remove what that request installed.
			 */
			if (all || ring != NULL)
				continue;
			PDUMP_LOG_LINE(ERR,
				"no existing %s callback for port=%u queue=%u",
				dir, port, qid);
			return -EINVAL;
		}
		++count;
	}

	return count;
}

static int
pdump_register_rx_callbacks(enum pdump_version ver,
			    uint16_t end_q, uint16_t port, uint16_t queue,
			    struct rte_ring *ring, struct rte_mempool *mp,
			    struct rte_bpf *filter,
			    uint16_t operation, uint32_t snaplen)
{
	struct rte_eth_dev *dev = &rte_eth_devices[port];
	uint16_t qid;

	qid = (queue == RTE_PDUMP_ALL_QUEUES) ? 0 : queue;
	for (; qid < end_q; qid++) {
		struct pdump_rxtx_cbs *cbs = &rx_cbs[port][qid];

		if (rte_eth_dev_is_rx_hairpin_queue(dev, qid))
			continue;

		if (operation == DISABLE && cbs->cb == NULL)
			continue;

		if (operation == ENABLE) {
			cbs->use_count = 0;
			cbs->ver = ver;
			cbs->ring = ring;
			cbs->mp = mp;
			cbs->snaplen = snaplen;
			cbs->filter = filter;

			cbs->cb = rte_eth_add_first_rx_callback(port, qid,
								pdump_rx, cbs);
			if (cbs->cb == NULL) {
				PDUMP_LOG_LINE(ERR,
					"failed to add rx callback port=%u queue=%u: %s",
					port, qid, rte_strerror(rte_errno));
				return -rte_errno;
			}

			memset(&pdump_stats->rx[port][qid], 0, sizeof(struct rte_pdump_stats));
		} else if (operation == DISABLE) {
			int ret;

			/*
			 * An undo passes the ring to remove only what the
			 * failed request installed. A client disable has no
			 * ring and removes whatever is there.
			 */
			if (ring != NULL && cbs->ring != ring)
				continue;

			ret = rte_eth_remove_rx_callback(port, qid, cbs->cb);
			if (ret < 0) {
				PDUMP_LOG_LINE(ERR,
					"failed to remove rx callback, errno=%d",
					-ret);
				return ret;
			}
			pdump_cb_wait(cbs);
			cbs->cb = NULL;
		}
	}

	return 0;
}

static int
pdump_register_tx_callbacks(enum pdump_version ver,
			    uint16_t end_q, uint16_t port, uint16_t queue,
			    struct rte_ring *ring, struct rte_mempool *mp,
			    struct rte_bpf *filter,
			    uint16_t operation, uint32_t snaplen)
{
	struct rte_eth_dev *dev = &rte_eth_devices[port];
	uint16_t qid;

	qid = (queue == RTE_PDUMP_ALL_QUEUES) ? 0 : queue;
	for (; qid < end_q; qid++) {
		struct pdump_rxtx_cbs *cbs = &tx_cbs[port][qid];

		if (rte_eth_dev_is_tx_hairpin_queue(dev, qid))
			continue;

		if (operation == DISABLE && cbs->cb == NULL)
			continue;

		if (operation == ENABLE) {
			cbs->use_count = 0;
			cbs->ver = ver;
			cbs->ring = ring;
			cbs->mp = mp;
			cbs->snaplen = snaplen;
			cbs->filter = filter;

			cbs->cb = rte_eth_add_tx_callback(port, qid, pdump_tx,
								cbs);
			if (cbs->cb == NULL) {
				PDUMP_LOG_LINE(ERR,
					"failed to add tx callback port=%u queue=%u: %s",
					port, qid, rte_strerror(rte_errno));
				return -rte_errno;
			}
			memset(&pdump_stats->tx[port][qid], 0, sizeof(struct rte_pdump_stats));
		} else if (operation == DISABLE) {
			int ret;

			/*
			 * An undo passes the ring to remove only what the
			 * failed request installed. A client disable has no
			 * ring and removes whatever is there.
			 */
			if (ring != NULL && cbs->ring != ring)
				continue;

			ret = rte_eth_remove_tx_callback(port, qid, cbs->cb);
			if (ret < 0) {
				PDUMP_LOG_LINE(ERR,
					"failed to remove tx callback, errno=%d",
					-ret);
				return ret;
			}

			pdump_cb_wait(cbs);
			cbs->cb = NULL;
		}
	}

	return 0;
}

static int
set_pdump_rxtx_cbs(const struct pdump_request *p)
{
	struct rte_eth_dev_info dev_info;
	uint16_t nb_rx_q, nb_tx_q, queue;
	uint16_t port;
	int nb_queues;
	int ret = 0;
	struct rte_bpf *filter = NULL;
	uint32_t flags;
	uint16_t operation;
	struct rte_ring *ring;
	struct rte_mempool *mp;

	/* Check for possible DPDK version mismatch */
	if (!(p->ver == V1 || p->ver == V2)) {
		PDUMP_LOG_LINE(ERR,
			  "incorrect client version %u", p->ver);
		return -EINVAL;
	}

	if (p->prm) {
		if (p->prm->prog_arg.type != RTE_BPF_ARG_PTR_MBUF) {
			PDUMP_LOG_LINE(ERR,
				  "invalid BPF program type: %u",
				  p->prm->prog_arg.type);
			return -EINVAL;
		}

		filter = rte_bpf_load(p->prm);
		if (filter == NULL) {
			PDUMP_LOG_LINE(ERR, "cannot load BPF filter: %s",
				  rte_strerror(rte_errno));
			return -rte_errno;
		}
	}

	flags = p->flags;
	operation = p->op;
	queue = p->queue;
	ring = p->ring;
	mp = p->mp;

	ret = rte_eth_dev_get_port_by_name(p->device, &port);
	if (ret < 0) {
		PDUMP_LOG_LINE(ERR,
			  "failed to get port id for device id=%s",
			  p->device);
		ret = -ENODEV;
		goto free_filter;
	}

	ret = rte_eth_dev_info_get(port, &dev_info);
	if (ret != 0) {
		PDUMP_LOG_LINE(ERR,
			"Error during getting device (port %u) info: %s",
			port, strerror(-ret));
		goto free_filter;
	}

	if (queue == RTE_PDUMP_ALL_QUEUES) {
		nb_rx_q = dev_info.nb_rx_queues;
		nb_tx_q = dev_info.nb_tx_queues;
		if (nb_rx_q == 0 && flags & RTE_PDUMP_FLAG_RX) {
			PDUMP_LOG_LINE(ERR,
				"number of rx queues cannot be 0");
			ret = -EINVAL;
			goto free_filter;
		}
		if (nb_tx_q == 0 && flags & RTE_PDUMP_FLAG_TX) {
			PDUMP_LOG_LINE(ERR,
				"number of tx queues cannot be 0");
			ret = -EINVAL;
			goto free_filter;
		}
		if ((nb_tx_q == 0 || nb_rx_q == 0) &&
			flags == RTE_PDUMP_FLAG_RXTX) {
			PDUMP_LOG_LINE(ERR,
				"both tx&rx queues must be non zero");
			ret = -EINVAL;
			goto free_filter;
		}
	} else {
		if (((flags & RTE_PDUMP_FLAG_RX) && queue >= dev_info.nb_rx_queues) ||
		    ((flags & RTE_PDUMP_FLAG_TX) && queue >= dev_info.nb_tx_queues)) {
			PDUMP_LOG_LINE(ERR,
				"invalid queue %u for port %u", queue, port);
			ret = -EINVAL;
			goto free_filter;
		}
		nb_rx_q = nb_tx_q = queue + 1;
	}

	/* check all queues before changing any */
	nb_queues = 0;
	if (flags & RTE_PDUMP_FLAG_RX) {
		ret = pdump_check_queues(port, queue, nb_rx_q, true, operation, ring);
		if (ret < 0)
			goto free_filter;
		nb_queues += ret;
	}
	if (flags & RTE_PDUMP_FLAG_TX) {
		ret = pdump_check_queues(port, queue, nb_tx_q, false, operation, ring);
		if (ret < 0)
			goto free_filter;
		nb_queues += ret;
	}

	/*
	 * A capture with no callbacks would never deliver a packet and the
	 * client would wait for traffic that cannot arrive. One direction
	 * being all hairpin is fine as long as the other has a queue.
	 */
	if (nb_queues == 0 && operation == ENABLE) {
		PDUMP_LOG_LINE(ERR, "no queue available to capture on port=%u",
			port);
		ret = -EINVAL;
		goto free_filter;
	}

	/* register RX callback */
	if (flags & RTE_PDUMP_FLAG_RX) {
		ret = pdump_register_rx_callbacks(p->ver, nb_rx_q, port, queue,
						  ring, mp, filter,
						  operation, p->snaplen);
		if (ret < 0)
			goto undo;
	}

	/* register TX callback */
	if (flags & RTE_PDUMP_FLAG_TX) {
		ret = pdump_register_tx_callbacks(p->ver, nb_tx_q, port, queue,
						  ring, mp, filter,
						  operation, p->snaplen);
		if (ret < 0)
			goto undo;
	}

	return 0;

undo:
	/*
	 * Remove the callbacks already installed, they reference a ring the
	 * client is about to free. Registration is called directly here
	 * because the checks above reject this half enabled state.
	 */
	if (operation == ENABLE) {
		if (flags & RTE_PDUMP_FLAG_RX)
			pdump_register_rx_callbacks(p->ver, nb_rx_q, port, queue,
						    ring, mp, filter,
						    DISABLE, p->snaplen);
		if (flags & RTE_PDUMP_FLAG_TX)
			pdump_register_tx_callbacks(p->ver, nb_tx_q, port, queue,
						    ring, mp, filter,
						    DISABLE, p->snaplen);
	}

free_filter:
	if (filter != NULL)
		rte_bpf_destroy(filter);

	return ret;
}

static int
pdump_request_to_secondary(const struct pdump_request *req)
{
	struct rte_mp_msg mp_req = { };
	struct rte_mp_reply mp_reply;
	struct timespec ts = {.tv_sec = MP_TIMEOUT_S, .tv_nsec = 0};
	int ret = 0, i;

	PDUMP_LOG_LINE(DEBUG, "forward req %s to secondary", pdump_opname(req->op));

	memcpy(mp_req.param, req, sizeof(*req));
	strlcpy(mp_req.name, PDUMP_MP, sizeof(mp_req.name));
	mp_req.len_param = sizeof(*req);

	if (rte_mp_request_sync(&mp_req, &mp_reply, &ts) != 0) {
		PDUMP_LOG_LINE(ERR, "rte_mp_request_sync failed: %s",
			       rte_strerror(rte_errno));
		return -rte_errno;
	}

	/*
	 * A secondary that failed has already undone its own callbacks.
	 * A process without pdump registered is skipped by the IPC layer
	 * rather than counted as a reply, so every reply here is from a
	 * process that ran the request.
	 */
	for (i = 0; i < mp_reply.nb_received; i++) {
		const struct pdump_response *resp =
			(const struct pdump_response *)mp_reply.msgs[i].param;

		if (resp->err_value != 0) {
			PDUMP_LOG_LINE(ERR, "secondary failed to %s: %s",
				       pdump_opname(req->op),
				       rte_strerror(-resp->err_value));
			if (ret == 0)
				ret = resp->err_value;
		}
	}

	free(mp_reply.msgs);

	return ret;
}

/* Allocate temporary storage for passing state to the alarm thread for deferred handling */
static struct pdump_bundle *
pdump_bundle_alloc(const struct rte_mp_msg *mp_msg, const char *peer)
{
	struct pdump_bundle *bundle;
	size_t peer_len = strlen(peer) + 1;

	/* peer is the unix domain socket path */
	bundle = malloc(sizeof(*bundle) + peer_len);
	if (bundle == NULL)
		return NULL;

	bundle->msg = *mp_msg;
	memcpy(bundle->peer, peer, peer_len);
	return bundle;
}

/* Send response to peer */
static int
pdump_send_response(const struct pdump_request *req, int result, const void *peer)
{
	struct rte_mp_msg mp_resp = { };
	struct pdump_response *resp = (struct pdump_response *)mp_resp.param;
	int ret;

	if (req) {
		resp->ver = req->ver;
		resp->res_op = req->op;
	}
	resp->err_value = result;

	rte_strscpy(mp_resp.name, PDUMP_MP, RTE_MP_MAX_NAME_LEN);
	mp_resp.len_param = sizeof(*resp);

	ret = rte_mp_reply(&mp_resp, peer);
	if (ret != 0)
		PDUMP_LOG_LINE(ERR, "failed to send response: %s",
			  strerror(rte_errno));
	return ret;
}

/* Callback from MP request handler in secondary process */
static int
pdump_handle_primary_request(const struct rte_mp_msg *mp_msg, const void *peer)
{
	const struct pdump_request *req = NULL;
	int ret;

	if (mp_msg->len_param != sizeof(*req)) {
		PDUMP_LOG_LINE(ERR, "invalid request from primary");
		ret = -EINVAL;
	} else {
		req = (const struct pdump_request *)mp_msg->param;
		PDUMP_LOG_LINE(DEBUG, "secondary pdump %s", pdump_opname(req->op));

		/* Can just do it now, no need for interrupt thread */
		ret = set_pdump_rxtx_cbs(req);

		/*
		 * Not every secondary owns every port. A process that does
		 * not have this one has nothing to install and must not fail
		 * the request for the processes that do.
		 */
		if (ret == -ENODEV) {
			PDUMP_LOG_LINE(DEBUG, "port %s not present, nothing to do",
				       req->device);
			ret = 0;
		}
	}

	return pdump_send_response(req, ret, peer);

}

/* Callback from the alarm handler (in interrupt thread) which does actual change */
static void
__pdump_request(void *param)
{
	struct pdump_bundle *bundle = param;
	struct rte_mp_msg *msg = &bundle->msg;
	const struct pdump_request *req =
		(const struct pdump_request *)msg->param;
	int ret;

	PDUMP_LOG_LINE(DEBUG, "primary pdump %s", pdump_opname(req->op));

	ret = set_pdump_rxtx_cbs(req);
	if (ret != 0)
		goto respond;

	/* Primary process is responsible for broadcasting request to all secondaries */
	ret = pdump_request_to_secondary(req);

	if (req->op != ENABLE) {
		/*
		 * The primary already removed its callbacks. A secondary
		 * started after the enable never had any, so its failure
		 * does not mean the capture is still live.
		 */
		ret = 0;
	} else if (ret != 0) {
		/* Undo the processes that did enable, the rest have nothing */
		struct pdump_request undo = *req;

		undo.op = DISABLE;
		undo.prm = NULL;	/* no filter needed to remove callbacks */
		set_pdump_rxtx_cbs(&undo);
		pdump_request_to_secondary(&undo);
	}

respond:

	pdump_send_response(req, ret, bundle->peer);
	free(bundle);
}

/* Callback from MP request handler in primary process */
static int
pdump_handle_secondary_request(const struct rte_mp_msg *mp_msg, const void *peer)
{
	struct pdump_bundle *bundle = NULL;
	const struct pdump_request *req = NULL;
	int ret;

	if (mp_msg->len_param != sizeof(*req)) {
		PDUMP_LOG_LINE(ERR, "invalid request from secondary");
		ret = -EINVAL;
		goto error;
	}

	req = (const struct pdump_request *)mp_msg->param;

	bundle = pdump_bundle_alloc(mp_msg, peer);
	if (bundle == NULL) {
		PDUMP_LOG_LINE(ERR, "not enough memory");
		ret = -ENOMEM;
		goto error;
	}

	/*
	 * We are in IPC callback thread, sync IPC is not possible
	 * since sending to secondary would cause livelock.
	 * Delegate the task to interrupt thread.
	 */
	ret = rte_eal_alarm_set(1, __pdump_request, bundle);
	if (ret != 0)
		goto error;
	return 0;

error:
	free(bundle);
	return pdump_send_response(req, ret, peer);
}

RTE_EXPORT_SYMBOL(rte_pdump_init)
int
rte_pdump_init(void)
{
	const struct rte_memzone *mz;
	int ret;

	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		ret = rte_mp_action_register(PDUMP_MP, pdump_handle_secondary_request);
		if (ret && rte_errno != ENOTSUP)
			return -1;

		mz = rte_memzone_reserve(MZ_RTE_PDUMP_STATS, sizeof(*pdump_stats),
					 SOCKET_ID_ANY, 0);
		if (mz == NULL) {
			PDUMP_LOG_LINE(ERR, "cannot allocate pdump statistics");
			rte_mp_action_unregister(PDUMP_MP);
			rte_errno = ENOMEM;
			return -1;
		}
	} else {
		ret = rte_mp_action_register(PDUMP_MP, pdump_handle_primary_request);
		if (ret && rte_errno != ENOTSUP)
			return -1;

		mz = rte_memzone_lookup(MZ_RTE_PDUMP_STATS);
		if (mz == NULL) {
			PDUMP_LOG_LINE(ERR, "cannot find pdump statistics");
			rte_mp_action_unregister(PDUMP_MP);
			rte_errno = ENOENT;
			return -1;
		}
	}

	pdump_stats = mz->addr;
	pdump_stats->mz = mz;

	return 0;
}

RTE_EXPORT_SYMBOL(rte_pdump_uninit)
int
rte_pdump_uninit(void)
{
	rte_mp_action_unregister(PDUMP_MP);

	if (rte_eal_process_type() == RTE_PROC_PRIMARY && pdump_stats != NULL) {
		rte_memzone_free(pdump_stats->mz);
		pdump_stats = NULL;
	}

	return 0;
}

static int
pdump_validate_ring_mp(struct rte_ring *ring, struct rte_mempool *mp)
{
	if (ring == NULL || mp == NULL) {
		PDUMP_LOG_LINE(ERR, "NULL ring or mempool");
		rte_errno = EINVAL;
		return -1;
	}
	if (mp->flags & RTE_MEMPOOL_F_SP_PUT ||
	    mp->flags & RTE_MEMPOOL_F_SC_GET) {
		PDUMP_LOG_LINE(ERR,
			  "mempool with SP or SC set not valid for pdump,"
			  "must have MP and MC set");
		rte_errno = EINVAL;
		return -1;
	}
	if (rte_ring_is_prod_single(ring) || rte_ring_is_cons_single(ring)) {
		PDUMP_LOG_LINE(ERR,
			  "ring with SP or SC set is not valid for pdump,"
			  "must have MP and MC set");
		rte_errno = EINVAL;
		return -1;
	}

	return 0;
}

static int
pdump_validate_flags(uint32_t flags)
{
	if ((flags & RTE_PDUMP_FLAG_RXTX) == 0) {
		PDUMP_LOG_LINE(ERR,
			"invalid flags, should be either rx/tx/rxtx");
		rte_errno = EINVAL;
		return -1;
	}

	/* mask off the flags we know about */
	if (flags & ~(RTE_PDUMP_FLAG_RXTX | RTE_PDUMP_FLAG_PCAPNG)) {
		PDUMP_LOG_LINE(ERR,
			  "unknown flags: %#x", flags);
		rte_errno = ENOTSUP;
		return -1;
	}

	return 0;
}

static int
pdump_validate_port(uint16_t port, char *name, size_t len)
{
	int ret = 0;

	if (port >= RTE_MAX_ETHPORTS) {
		PDUMP_LOG_LINE(ERR, "Invalid port id %u", port);
		rte_errno = EINVAL;
		return -1;
	}

	ret = rte_eth_dev_get_name_by_port(port, name, len);
	if (ret < 0) {
		PDUMP_LOG_LINE(ERR, "port %u to name mapping failed",
			  port);
		rte_errno = EINVAL;
		return -1;
	}

	return 0;
}

static int
pdump_prepare_client_request(const char *device, uint16_t queue,
			     uint32_t flags, uint32_t snaplen,
			     uint16_t operation,
			     struct rte_ring *ring,
			     struct rte_mempool *mp,
			     const struct rte_bpf_prm *prm)
{
	int ret = -1;
	struct rte_mp_msg mp_req, *mp_rep;
	struct rte_mp_reply mp_reply;
	/* the primary may broadcast an enable and then an undo */
	struct timespec ts = {.tv_sec = 2 * MP_TIMEOUT_S + 1, .tv_nsec = 0};
	struct pdump_request *req = (struct pdump_request *)mp_req.param;
	struct pdump_response *resp;

	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		/* FIXME */
		PDUMP_LOG_LINE(ERR,
			  "pdump enable/disable not allowed in primary process");
		return -EINVAL;
	}

	memset(req, 0, sizeof(*req));

	req->ver = (flags & RTE_PDUMP_FLAG_PCAPNG) ? V2 : V1;
	req->flags = flags & RTE_PDUMP_FLAG_RXTX;
	req->op = operation;
	req->queue = queue;
	rte_strscpy(req->device, device, sizeof(req->device));

	if ((operation & ENABLE) != 0) {
		req->ring = ring;
		req->mp = mp;
		req->prm = prm;
		req->snaplen = snaplen;
	}

	rte_strscpy(mp_req.name, PDUMP_MP, RTE_MP_MAX_NAME_LEN);
	mp_req.len_param = sizeof(*req);
	mp_req.num_fds = 0;
	if (rte_mp_request_sync(&mp_req, &mp_reply, &ts) == 0) {
		mp_rep = &mp_reply.msgs[0];
		resp = (struct pdump_response *)mp_rep->param;
		if (resp->err_value == 0)
			ret = 0;
		else
			rte_errno = -resp->err_value;
		free(mp_reply.msgs);
	}

	if (ret < 0)
		PDUMP_LOG_LINE(ERR,
			"client request for pdump enable/disable failed");
	return ret;
}

/*
 * There are two versions of this function, because although original API
 * left place holder for future filter, it never checked the value.
 * Therefore the API can't depend on application passing a non
 * bogus value.
 */
static int
pdump_enable(uint16_t port, uint16_t queue,
	     uint32_t flags, uint32_t snaplen,
	     struct rte_ring *ring, struct rte_mempool *mp,
	     const struct rte_bpf_prm *prm)
{
	int ret;
	char name[RTE_DEV_NAME_MAX_LEN];

	ret = pdump_validate_port(port, name, sizeof(name));
	if (ret < 0)
		return ret;
	ret = pdump_validate_ring_mp(ring, mp);
	if (ret < 0)
		return ret;
	ret = pdump_validate_flags(flags);
	if (ret < 0)
		return ret;

	if (snaplen == 0)
		snaplen = UINT32_MAX;

	return pdump_prepare_client_request(name, queue, flags, snaplen,
					    ENABLE, ring, mp, prm);
}

RTE_EXPORT_SYMBOL(rte_pdump_enable)
int
rte_pdump_enable(uint16_t port, uint16_t queue, uint32_t flags,
		 struct rte_ring *ring,
		 struct rte_mempool *mp,
		 void *filter __rte_unused)
{
	return pdump_enable(port, queue, flags, 0,
			    ring, mp, NULL);
}

RTE_EXPORT_SYMBOL(rte_pdump_enable_bpf)
int
rte_pdump_enable_bpf(uint16_t port, uint16_t queue,
		     uint32_t flags, uint32_t snaplen,
		     struct rte_ring *ring,
		     struct rte_mempool *mp,
		     const struct rte_bpf_prm *prm)
{
	return pdump_enable(port, queue, flags, snaplen,
			    ring, mp, prm);
}

static int
pdump_enable_by_deviceid(const char *device_id, uint16_t queue,
			 uint32_t flags, uint32_t snaplen,
			 struct rte_ring *ring,
			 struct rte_mempool *mp,
			 const struct rte_bpf_prm *prm)
{
	int ret;

	ret = pdump_validate_ring_mp(ring, mp);
	if (ret < 0)
		return ret;
	ret = pdump_validate_flags(flags);
	if (ret < 0)
		return ret;

	if (snaplen == 0)
		snaplen = UINT32_MAX;

	return pdump_prepare_client_request(device_id, queue, flags, snaplen,
					    ENABLE, ring, mp, prm);
}

RTE_EXPORT_SYMBOL(rte_pdump_enable_by_deviceid)
int
rte_pdump_enable_by_deviceid(char *device_id, uint16_t queue,
			     uint32_t flags,
			     struct rte_ring *ring,
			     struct rte_mempool *mp,
			     void *filter __rte_unused)
{
	return pdump_enable_by_deviceid(device_id, queue, flags, 0,
					ring, mp, NULL);
}

RTE_EXPORT_SYMBOL(rte_pdump_enable_bpf_by_deviceid)
int
rte_pdump_enable_bpf_by_deviceid(const char *device_id, uint16_t queue,
				 uint32_t flags, uint32_t snaplen,
				 struct rte_ring *ring,
				 struct rte_mempool *mp,
				 const struct rte_bpf_prm *prm)
{
	return pdump_enable_by_deviceid(device_id, queue, flags, snaplen,
					ring, mp, prm);
}

RTE_EXPORT_SYMBOL(rte_pdump_disable)
int
rte_pdump_disable(uint16_t port, uint16_t queue, uint32_t flags)
{
	int ret = 0;
	char name[RTE_DEV_NAME_MAX_LEN];

	ret = pdump_validate_port(port, name, sizeof(name));
	if (ret < 0)
		return ret;
	ret = pdump_validate_flags(flags);
	if (ret < 0)
		return ret;

	ret = pdump_prepare_client_request(name, queue, flags, 0,
					   DISABLE, NULL, NULL, NULL);

	return ret;
}

RTE_EXPORT_SYMBOL(rte_pdump_disable_by_deviceid)
int
rte_pdump_disable_by_deviceid(char *device_id, uint16_t queue,
				uint32_t flags)
{
	int ret = 0;

	ret = pdump_validate_flags(flags);
	if (ret < 0)
		return ret;

	ret = pdump_prepare_client_request(device_id, queue, flags, 0,
					   DISABLE, NULL, NULL, NULL);

	return ret;
}

static void
pdump_sum_stats(uint16_t port, uint16_t nq,
		struct rte_pdump_stats stats[RTE_MAX_ETHPORTS][RTE_MAX_QUEUES_PER_PORT],
		struct rte_pdump_stats *total)
{
	uint64_t *sum = (uint64_t *)total;
	unsigned int i;
	uint64_t val;
	uint16_t qid;

	for (qid = 0; qid < nq; qid++) {
		const RTE_ATOMIC(uint64_t) *perq = (const uint64_t __rte_atomic *)&stats[port][qid];

		for (i = 0; i < sizeof(*total) / sizeof(uint64_t); i++) {
			val = rte_atomic_load_explicit(&perq[i], rte_memory_order_relaxed);
			sum[i] += val;
		}
	}
}

RTE_EXPORT_SYMBOL(rte_pdump_stats)
int
rte_pdump_stats(uint16_t port, struct rte_pdump_stats *stats)
{
	struct rte_eth_dev_info dev_info;
	const struct rte_memzone *mz;
	int ret;

	memset(stats, 0, sizeof(*stats));
	ret = rte_eth_dev_info_get(port, &dev_info);
	if (ret != 0) {
		PDUMP_LOG_LINE(ERR,
			  "Error during getting device (port %u) info: %s",
			  port, strerror(-ret));
		return ret;
	}

	if (pdump_stats == NULL) {
		if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
			/* rte_pdump_init was not called */
			PDUMP_LOG_LINE(ERR, "pdump stats not initialized");
			rte_errno = EINVAL;
			return -1;
		}

		/* secondary process looks up the memzone */
		mz = rte_memzone_lookup(MZ_RTE_PDUMP_STATS);
		if (mz == NULL) {
			/* rte_pdump_init was not called in primary process?? */
			PDUMP_LOG_LINE(ERR, "can not find pdump stats");
			rte_errno = EINVAL;
			return -1;
		}
		pdump_stats = mz->addr;
	}

	pdump_sum_stats(port, dev_info.nb_rx_queues, pdump_stats->rx, stats);
	pdump_sum_stats(port, dev_info.nb_tx_queues, pdump_stats->tx, stats);
	return 0;
}
