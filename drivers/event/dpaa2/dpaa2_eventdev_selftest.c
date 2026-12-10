/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2018-2019, 2026 NXP
 */

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <rte_byteorder.h>
#include <rte_stdatomic.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_eventdev.h>
#include <rte_event_crypto_adapter.h>
#include <rte_event_eth_rx_adapter.h>
#include <rte_event_eth_tx_adapter.h>
#include <rte_hexdump.h>
#include <rte_kvargs.h>
#include <rte_mbuf.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_per_lcore.h>
#include <rte_pause.h>
#include <rte_random.h>
#include <bus_vdev_driver.h>
#include <rte_test.h>
#include <cryptodev_pmd.h>
#include <ethdev_driver.h>
#include <bus_fslmc_driver.h>
#include <dpaa2_hw_pvt.h>
#include <dpaa2_hw_dpio.h>
#include <dpaa2_ethdev.h>
#include <dpaa2_sec_priv.h>
#include <dpaa2_sec_event.h>
#include <rte_pmd_dpaa2.h>

#include "dpaa2_eventdev.h"
#include "dpaa2_eventdev_logs.h"

#define MAX_PORTS 4U
#define MAX_EVENTS  8
#define DPAA2_TEST_RUN(setup, teardown, test) \
	dpaa2_test_run(setup, teardown, test, #test)

static int total;
static int passed;
static int failed;
static int unsupported;
static char test_filter[128];
static bool mbuf_event_cleanup_pending;

static int evdev;
static struct rte_mempool *eventdev_test_mempool;

static int
test_atomic_seq_metadata(void)
{
	struct dpaa2_dpio_dev owner = {0}, other = {0};
	struct rte_mbuf packets[2] = {0};
	struct rte_mbuf *mbufs[] = {&packets[0], &packets[1]};
	struct dpaa2_seq_t saved[2];
	uint32_t flags[2], i;

	for (i = 0; i < RTE_DIM(mbufs); i++) {
		*dpaa2_seq(mbufs[i]) = (struct dpaa2_seq_t){
			.seqn = QBMAN_ENQUEUE_FLAG_DCA | i,
			.generation = 1,
			.seq_dpio_dq = &owner,
		};
		owner.dpaa2_held_bufs.mbuf[i] = mbufs[i];
		owner.dpaa2_held_bufs.generation[i] = 1;
		owner.dpaa2_held_bufs.dqrr_held |= UINT64_C(1) << i;
		owner.dpaa2_held_bufs.dqrr_size++;
		flags[i] = dpaa2_eq_atomic_flags(mbufs[i], dpaa2_seq(mbufs[i]), &owner);
		RTE_TEST_ASSERT_EQUAL(flags[i], QBMAN_ENQUEUE_FLAG_DCA | i,
			"Matching DPIO rejected DCA");
		RTE_TEST_ASSERT_EQUAL(dpaa2_eq_atomic_flags(mbufs[i],
			dpaa2_seq(mbufs[i]), &other), 0, "Cross-DPIO DCA accepted");
	}

	owner.dpaa2_held_bufs.generation[0]++;
	RTE_TEST_ASSERT_EQUAL(dpaa2_eq_atomic_flags(mbufs[0], dpaa2_seq(mbufs[0]),
		&owner), 0, "Stale DQRR generation accepted");
	owner.dpaa2_held_bufs.generation[0]--;
	dpaa2_eq_seq_prepare(mbufs, saved, RTE_DIM(mbufs));
	RTE_TEST_ASSERT_EQUAL(*dpaa2_seqn(mbufs[0]), 0, "Metadata not cleared");
	dpaa2_eq_seq_finish(&owner, mbufs, saved, flags, RTE_DIM(mbufs), -EBUSY);
	RTE_TEST_ASSERT_EQUAL(*dpaa2_seqn(mbufs[0]), flags[0],
		"Failed enqueue did not restore metadata");
	RTE_TEST_ASSERT_EQUAL(owner.dpaa2_held_bufs.dqrr_size, 2,
		"Failed enqueue released context");

	dpaa2_eq_seq_prepare(mbufs, saved, RTE_DIM(mbufs));
	mbufs[0] = NULL; /* Accepted payload must not be accessed after enqueue. */
	dpaa2_eq_seq_finish(&owner, mbufs, saved, flags, RTE_DIM(mbufs), 1);
	RTE_TEST_ASSERT_EQUAL(owner.dpaa2_held_bufs.dqrr_size, 1,
		"Partial enqueue released the wrong number of contexts");
	RTE_TEST_ASSERT_EQUAL(owner.dpaa2_held_bufs.dqrr_held, UINT64_C(2),
		"Unsent context was released");
	RTE_TEST_ASSERT_EQUAL(*dpaa2_seqn(mbufs[1]), flags[1],
		"Unsent metadata was not restored");

	*dpaa2_seqn(mbufs[1]) = DPAA2_ENQUEUE_FLAG_ORP | (3U << DPAA2_EQCR_OPRID_SHIFT) | 7;
	RTE_TEST_ASSERT_EQUAL(dpaa2_eq_atomic_flags(mbufs[1], dpaa2_seq(mbufs[1]),
		&owner), 0, "ORP treated as DCA");
	flags[1] = 0;
	dpaa2_eq_seq_prepare(&mbufs[1], &saved[1], 1);
	dpaa2_eq_seq_finish(&owner, &mbufs[1], &saved[1], &flags[1], 1, 0);
	RTE_TEST_ASSERT_EQUAL(*dpaa2_seqn(mbufs[1]), saved[1].seqn,
		"ORP retry lost sequence metadata");

	*dpaa2_seqn(mbufs[1]) = DPAA2_INVALID_MBUF_SEQN;
	mbufs[1]->ol_flags = RTE_MBUF_F_TX_IPV4;
	RTE_TEST_ASSERT_EQUAL(dpaa2_eq_atomic_flags(mbufs[1], dpaa2_seq(mbufs[1]),
		&owner), 0, "Zero sequence treated as DCA");
	dpaa2_eq_seq_prepare(&mbufs[1], &saved[1], 1);
	RTE_TEST_ASSERT_NULL(mbufs[1], "Ordinary mbuf entered metadata rollback");
	dpaa2_eq_seq_finish(&owner, &mbufs[1], &saved[1], &flags[1], 1, 0);
	RTE_TEST_ASSERT_EQUAL(packets[1].ol_flags, RTE_MBUF_F_TX_IPV4,
		"Ordinary mbuf offload flags changed after failed enqueue");
	RTE_TEST_ASSERT_EQUAL(*dpaa2_seqn(&packets[1]), DPAA2_INVALID_MBUF_SEQN,
		"Ordinary mbuf sequence changed after failed enqueue");
	return 0;
}

static int
test_event_queue_order_plans(void)
{
	enum dpaa2_queue_order_type order_type;
	bool hold_active, enable_orp, clear_hold_active, retire_opr;
	uint32_t strict;
	int ret;

	ret = dpaa2_eventq_attach_plan(RTE_SCHED_TYPE_ATOMIC, true,
		&hold_active, &enable_orp, &order_type);
	RTE_TEST_ASSERT_SUCCESS(ret, "Atomic attach plan failed");
	RTE_TEST_ASSERT(hold_active && !enable_orp &&
		order_type == DPAA2_QUEUE_HOLD_ACTIVE_ORDER, "Invalid atomic attach plan");
	dpaa2_eventq_detach_plan(order_type, false, &clear_hold_active, &retire_opr);
	RTE_TEST_ASSERT(clear_hold_active && !retire_opr, "Atomic detach does not clear hold");

	ret = dpaa2_eventq_attach_plan(RTE_SCHED_TYPE_PARALLEL, true,
		&hold_active, &enable_orp, &order_type);
	RTE_TEST_ASSERT_SUCCESS(ret, "Parallel attach plan failed");
	RTE_TEST_ASSERT(!hold_active && !enable_orp && order_type == DPAA2_QUEUE_NONE_ORDER,
		"Parallel attach retained the previous atomic plan");
	dpaa2_eventq_detach_plan(order_type, true, &clear_hold_active, &retire_opr);
	RTE_TEST_ASSERT(clear_hold_active && !retire_opr, "Cached hold-active was not cleared");

	for (strict = 0; strict < 2; strict++) {
		ret = dpaa2_eventq_attach_plan(RTE_SCHED_TYPE_ORDERED, strict,
			&hold_active, &enable_orp, &order_type);
		RTE_TEST_ASSERT_SUCCESS(ret, "Ordered attach plan failed");
		RTE_TEST_ASSERT(!hold_active && enable_orp &&
			order_type == (strict ? DPAA2_QUEUE_STRICT_ORP_ORDER :
				DPAA2_QUEUE_LOOSE_ORP_ORDER), "Invalid ordered attach plan");
		dpaa2_eventq_detach_plan(order_type, false, &clear_hold_active, &retire_opr);
		RTE_TEST_ASSERT(!clear_hold_active && retire_opr, "Ordered detach does not retire OPR");
	}
	ret = dpaa2_eventq_attach_plan(UINT8_MAX, false,
		&hold_active, &enable_orp, &order_type);
	RTE_TEST_ASSERT_EQUAL(ret, -EINVAL, "Unsupported scheduling type accepted");
	return 0;
}

static int
test_ordered_seq_metadata(void)
{
	const enum dpaa2_queue_order_type modes[] = {
		DPAA2_QUEUE_STRICT_ORP_ORDER,
		DPAA2_QUEUE_LOOSE_ORP_ORDER,
	};
	struct rte_mbuf packet = {0};
	struct qbman_result dq = {0};
	struct dpaa2_queue txq = {0};
	struct qbman_eq_desc desc;
	uint16_t orpid, seqnum, response_slot;
	uint32_t i, seqn;
	int ret;

	dq.dq.stat = QBMAN_DQ_STAT_VALIDFRAME | QBMAN_DQ_STAT_ODPVALID;
	dq.dq.oprid = rte_cpu_to_le_16(0x1FFF);
	dq.dq.seqnum = rte_cpu_to_le_16(UINT16_MAX);
	for (i = 0; i < RTE_DIM(modes); i++) {
		dpaa2_dq_order_save(&dq, &packet, modes[i]);
		seqn = *dpaa2_seqn(&packet);
		DPAA2_SEQN_GET_ORP(seqn, orpid, seqnum);
		RTE_TEST_ASSERT_EQUAL(orpid, 0x1FFF, "Strict mode corrupted the ORP ID");
		RTE_TEST_ASSERT_EQUAL(seqnum, UINT16_MAX, "Strict mode corrupted the sequence");
		RTE_TEST_ASSERT_EQUAL(!!(seqn & DPAA2_EQCR_STRICT_MASK),
			modes[i] == DPAA2_QUEUE_STRICT_ORP_ORDER, "Incorrect source ORP mode");
		qbman_eq_desc_clear(&desc);
		ret = dpaa2_eq_set_order_desc(&txq, seqn, &desc, &response_slot);
		RTE_TEST_ASSERT_EQUAL(ret,
			modes[i] == DPAA2_QUEUE_STRICT_ORP_ORDER ? -EINVAL : 0,
			"Response mode did not follow the source sequence");
		ret = dpaa2_set_enqueue_desc(&txq, seqn, &desc, 0, NULL);
		RTE_TEST_ASSERT_EQUAL(ret,
			modes[i] == DPAA2_QUEUE_STRICT_ORP_ORDER ? -EINVAL : 0,
			"Strict response ownership was accepted without a slot output");
	}
	return 0;
}

static void
dpaa2_eventdev_eqresp_log_error(const char *ring_name, int ret)
{
	DPAA2_EVENTDEV_ERR(DPAA2_EQRESP_ENQUEUE_ERR_FMT, ring_name, ret);
}

static int
test_ordered_response_slots(void)
{
	struct dpaa2_queue queue = {0};
	struct qbman_eq_desc desc;
	uint16_t slot;
	uint32_t seqn;
	int ret, result = 0;

	ret = dpaa2_queue_eqresp_create(&queue, NULL);
	RTE_TEST_ASSERT_SUCCESS(ret, "Response pool creation failed");
	DPAA2_SEQN_SET_ORP(seqn, 1, 7);
	seqn |= DPAA2_EQCR_STRICT_MASK;
	ret = dpaa2_set_enqueue_desc(&queue, seqn, &desc, 0, &slot);
	if (ret || slot >= queue.eq_resp.pool_len) {
		DPAA2_EVENTDEV_ERR("Response reservation failed: %d", ret);
		result = -1;
		goto out;
	}
	dpaa2_eqresp_finish(&queue, slot, false, dpaa2_eventdev_eqresp_log_error);
	if (rte_ring_count(queue.eq_resp.free_ring) != queue.eq_resp.pool_len - 1U) {
		DPAA2_EVENTDEV_ERR("Unsubmitted response slot was not returned");
		result = -1;
		goto out;
	}
	ret = dpaa2_set_enqueue_desc(&queue, seqn, &desc, 0, &slot);
	if (ret || slot >= queue.eq_resp.pool_len) {
		DPAA2_EVENTDEV_ERR("Second response reservation failed: %d", ret);
		result = -1;
		goto out;
	}
	dpaa2_eqresp_finish(&queue, slot, true, dpaa2_eventdev_eqresp_log_error);
	dpaa2_enq_rsp_process(&queue, 1, dpaa2_eventdev_eqresp_log_error);
	if (rte_ring_count(queue.eq_resp.pending_ring) != 1) {
		DPAA2_EVENTDEV_ERR("Incomplete response was not retained");
		result = -1;
	}
	qbman_result_eqresp_set_rspid(&queue.eq_resp.pool[slot], 1);
	dpaa2_enq_rsp_process(&queue, 1, dpaa2_eventdev_eqresp_log_error);
	if (rte_ring_count(queue.eq_resp.free_ring) != queue.eq_resp.pool_len - 1U) {
		DPAA2_EVENTDEV_ERR("Completed response slot was not recycled");
		result = -1;
	}
out:
	ret = dpaa2_queue_eqresp_free(&queue, dpaa2_eventdev_eqresp_log_error);
	if (ret) {
		DPAA2_EVENTDEV_ERR("Test response cleanup failed: %d", ret);
		/* This fixture never submits DMA to hardware. */
		rte_free(queue.eq_resp.pool);
		result = -1;
	}
	return result;
}

static int
test_event_priority_mapping(void)
{
	uint16_t priority;
	uint8_t levels, previous, mapped;

	for (levels = 1; levels <= 8; levels++) {
		previous = 0;
		for (priority = 0; priority <= RTE_EVENT_DEV_PRIORITY_LOWEST; priority++) {
			mapped = dpaa2_event_priority((uint8_t)priority, levels, false);
			RTE_TEST_ASSERT(mapped < levels,
				"Priority %u exceeds %u levels", priority, levels);
			RTE_TEST_ASSERT(mapped >= previous,
				"Priority mapping is not monotonic");
			previous = mapped;
		}
		RTE_TEST_ASSERT_EQUAL(dpaa2_event_priority(RTE_EVENT_DEV_PRIORITY_HIGHEST,
			levels, false), 0, "Highest priority mapped incorrectly");
		RTE_TEST_ASSERT_EQUAL(previous, levels - 1,
			"Lowest priority mapped incorrectly");
		for (priority = 0; priority < levels; priority++) {
			mapped = dpaa2_event_priority((uint8_t)priority, levels, true);
			RTE_TEST_ASSERT_EQUAL(dpaa2_event_priority(mapped, levels, false),
				priority, "Scheduler priority round trip failed");
		}
	}
	RTE_TEST_ASSERT_EQUAL(dpaa2_event_priority(31, 8, false), 0,
		"First priority bucket ended early");
	RTE_TEST_ASSERT_EQUAL(dpaa2_event_priority(32, 8, false), 1,
		"Second priority bucket started late");
	RTE_TEST_ASSERT_EQUAL(dpaa2_event_priority(RTE_EVENT_DEV_PRIORITY_NORMAL, 8, false), 4,
		"Normal priority mapped incorrectly");
	return 0;
}

static int
test_native_binding_guards(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct rte_eth_dev_data eth_data = {0};
	struct rte_eth_dev eth_dev = { .data = &eth_data };
	struct rte_cryptodev_data crypto_data = {0};
	struct rte_cryptodev crypto_dev = { .data = &crypto_data };
	struct rte_event_eth_rx_adapter_queue_conf rx_conf = {
		.ev = { .sched_type = RTE_SCHED_TYPE_PARALLEL },
	};
	struct rte_event_crypto_adapter_queue_conf crypto_conf = { .ev = rx_conf.ev };
	struct rte_event_queue_conf queue_conf = dev->data->queues_cfg[0];
	uint32_t saved_count = priv->evq_info[0].native_bindings;
	int ret, configure_ret, close_ret, queue_ret;

	RTE_TEST_ASSERT_EQUAL(saved_count, 0, "Binding fixture already has native queues");
	RTE_TEST_ASSERT_SUCCESS(dev->dev_ops->eth_rx_adapter_queue_add(dev, &eth_dev,
		-1, &rx_conf), "Empty bulk Rx binding failed");
	RTE_TEST_ASSERT_EQUAL(priv->eth_rx_bindings[0], 0,
		"Empty bulk Rx binding changed port accounting");
	eth_data.port_id = RTE_MAX_ETHPORTS;
	ret = dev->dev_ops->eth_rx_adapter_queue_add(dev, &eth_dev, -1, &rx_conf);
	eth_data.port_id = 0;
	RTE_TEST_ASSERT_EQUAL(ret, -EINVAL, "Rx binding accepted an invalid Ethernet port");
	RTE_TEST_ASSERT_SUCCESS(dev->dev_ops->crypto_adapter_queue_pair_add(dev,
		&crypto_dev, -1, &crypto_conf), "Empty bulk crypto binding failed");
	RTE_TEST_ASSERT_EQUAL(dev->dev_ops->eth_rx_adapter_queue_del(dev, &eth_dev, -1),
		-EBUSY, "Running event device allowed Rx deletion");
	RTE_TEST_ASSERT_EQUAL(dev->dev_ops->crypto_adapter_queue_pair_del(dev,
		&crypto_dev, -1), -EBUSY, "Running event device allowed crypto deletion");
	rx_conf.ev.queue_id = UINT8_MAX;
	crypto_conf.ev.queue_id = UINT8_MAX;
	RTE_TEST_ASSERT_EQUAL(dev->dev_ops->eth_rx_adapter_queue_add(dev, &eth_dev,
		-1, &rx_conf), -EINVAL, "Rx binding accepted an invalid event queue");
	RTE_TEST_ASSERT_EQUAL(dev->dev_ops->crypto_adapter_queue_pair_add(dev,
		&crypto_dev, -1, &crypto_conf), -EINVAL,
		"Crypto binding accepted an invalid event queue");
	RTE_TEST_ASSERT_EQUAL(dev->dev_ops->eth_rx_adapter_queue_add(dev, &eth_dev,
		-2, &rx_conf), -EINVAL, "Rx binding accepted an invalid queue selector");

	priv->evq_info[0].native_bindings = 1;
	configure_ret = dev->dev_ops->dev_configure(dev);
	rte_event_dev_stop(evdev);
	close_ret = rte_event_dev_close(evdev);
	queue_ret = rte_event_queue_setup(evdev, 0, &queue_conf);
	priv->evq_info[0].native_bindings = saved_count;
	RTE_TEST_ASSERT_EQUAL(configure_ret, -EBUSY, "Reconfigure bypassed native bindings");
	RTE_TEST_ASSERT_EQUAL(close_ret, -EBUSY, "Close released a bound destination");
	RTE_TEST_ASSERT_EQUAL(queue_ret, -EBUSY, "Queue setup bypassed native bindings");
	ret = dev->dev_ops->eth_rx_adapter_queue_del(dev, &eth_dev, -1);
	RTE_TEST_ASSERT_SUCCESS(ret, "Stopped device rejected empty Rx deletion");
	ret = dev->dev_ops->eth_rx_adapter_queue_del(dev, &eth_dev, -1);
	RTE_TEST_ASSERT_SUCCESS(ret, "Repeated empty Rx deletion failed");
	RTE_TEST_ASSERT_EQUAL(priv->eth_rx_bindings[0], 0,
		"Empty Rx deletion changed port accounting");
	ret = dev->dev_ops->crypto_adapter_queue_pair_del(dev, &crypto_dev, -1);
	RTE_TEST_ASSERT_SUCCESS(ret, "Stopped device rejected empty crypto deletion");
	return 0;
}

static int
test_native_binding_owners(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_dev_priv eth_priv = { .nb_rx_queues = 1, .evq_attach_num = 1 };
	struct dpaa2_sec_dev_private crypto_priv = {0};
	struct dpaa2_queue rxq = {0};
	struct dpaa2_sec_qp qp = {0};
	void *rx_queues[] = {&rxq}, *queue_pairs[] = {&qp};
	struct rte_eth_dev_data eth_data = {
		.nb_rx_queues = 1, .rx_queues = rx_queues, .dev_private = &eth_priv,
		.dev_started = 1,
	};
	struct rte_eth_dev eth_dev = { .data = &eth_data };
	struct rte_cryptodev_data crypto_data = {
		.nb_queue_pairs = 1, .queue_pairs = queue_pairs, .dev_private = &crypto_priv,
	};
	struct rte_cryptodev crypto_dev = { .data = &crypto_data };
	struct rte_event_eth_rx_adapter_queue_conf rx_conf = {
		.ev = { .sched_type = RTE_SCHED_TYPE_PARALLEL },
	};
	struct dpaa2_event_ctx *detached;
	uint64_t foreign_owner = 0;
	uint32_t saved_count, remaining;
	uint16_t saved_eth_count, eth_remaining;
	int ret;

	eth_priv.rx_vq[0] = &rxq;
	rxq.eth_data = &eth_data;
	rxq.event_ctx.attached = true;
	rxq.event_ctx.event_owner = &foreign_owner;
	qp.rx_vq.event_ctx.attached = true;
	qp.rx_vq.event_ctx.event_owner = &foreign_owner;
	rte_event_dev_stop(evdev);
	RTE_TEST_ASSERT_SUCCESS(dev->dev_ops->eth_rx_adapter_queue_del(dev, &eth_dev, -1),
		"Bulk Rx deletion touched another owner");
	RTE_TEST_ASSERT_SUCCESS(dev->dev_ops->crypto_adapter_queue_pair_del(dev,
		&crypto_dev, -1), "Bulk crypto deletion touched another owner");
	RTE_TEST_ASSERT(rxq.event_ctx.attached && qp.rx_vq.event_ctx.attached,
		"Foreign native bindings were removed");
	RTE_TEST_ASSERT_EQUAL(eth_priv.evq_attach_num, 1, "Foreign Rx count changed");
	RTE_TEST_ASSERT_EQUAL(priv->evq_info[0].native_bindings, 0,
		"Foreign deletion changed event queue accounting");
	RTE_TEST_ASSERT_EQUAL(priv->eth_rx_bindings[0], 0,
		"Foreign deletion changed Ethernet port accounting");
	saved_eth_count = priv->eth_rx_bindings[0];
	priv->eth_rx_bindings[0] = 1;
	ret = dev->dev_ops->eth_rx_adapter_queue_del(dev, &eth_dev, -1);
	eth_remaining = priv->eth_rx_bindings[0];
	priv->eth_rx_bindings[0] = saved_eth_count;
	RTE_TEST_ASSERT_EQUAL(ret, -ESTALE, "Bulk Rx deletion ignored stale port accounting");
	RTE_TEST_ASSERT_EQUAL(eth_remaining, 1, "Stale Rx deletion lost its port accounting");
	RTE_TEST_ASSERT_EQUAL(dpaa2_eth_eventq_attach(&eth_dev, 0, priv->evq_info[0].dpcon,
		&rx_conf, dev->data), -EBUSY, "Duplicate Rx destination was accepted");
	RTE_TEST_ASSERT_EQUAL(dpaa2_eth_scheduler_attach(&eth_dev, 0,
		priv->evq_info[0].dpcon, &rx_conf), -EBUSY,
		"Scheduler accepted an eventdev-owned Rx queue");
	RTE_TEST_ASSERT_EQUAL(dpaa2_eth_scheduler_detach(&rxq), -EINVAL,
		"Scheduler detached an eventdev-owned Rx queue");
	RTE_TEST_ASSERT_EQUAL(dpaa2_sec_eventq_attach(&crypto_dev, 0,
		priv->evq_info[0].dpcon, &rx_conf.ev, dev->data), -EBUSY,
		"Duplicate crypto destination was accepted");

	rxq.event_ctx.event_owner = dev->data;
	detached = &rxq.event_ctx;
	ret = dpaa2_eth_eventq_detach(&eth_dev, 0, dev->data, &detached);
	RTE_TEST_ASSERT_EQUAL(ret, -EBUSY, "Running Ethernet port allowed detach");
	RTE_TEST_ASSERT_NULL(detached, "Blocked detach reported a removed binding");
	eth_data.dev_started = 0;
	ret = dpaa2_eth_eventq_detach(&eth_dev, 0, dev->data, &detached);
	RTE_TEST_ASSERT_EQUAL(ret, -ESTALE, "Detach accepted a missing local MC portal");
	RTE_TEST_ASSERT_NULL(detached, "Failed Rx detach reported success");
	RTE_TEST_ASSERT(rxq.event_ctx.attached && rxq.event_ctx.event_owner == dev->data,
		"Failed Rx detach lost ownership");
	RTE_TEST_ASSERT_EQUAL(eth_priv.evq_attach_num, 1, "Failed detach changed Rx count");

	saved_count = priv->evq_info[0].native_bindings;
	saved_eth_count = priv->eth_rx_bindings[0];
	priv->evq_info[0].native_bindings = 1;
	priv->eth_rx_bindings[0] = 1;
	ret = dev->dev_ops->eth_rx_adapter_queue_del(dev, &eth_dev, 0);
	remaining = priv->evq_info[0].native_bindings;
	eth_remaining = priv->eth_rx_bindings[0];
	priv->evq_info[0].native_bindings = saved_count;
	priv->eth_rx_bindings[0] = saved_eth_count;
	RTE_TEST_ASSERT_EQUAL(ret, -ESTALE, "Rx deletion accepted a missing MC portal");
	RTE_TEST_ASSERT_EQUAL(remaining, 1, "Failed Rx deletion changed queue accounting");
	RTE_TEST_ASSERT_EQUAL(eth_remaining, 1, "Failed Rx deletion changed port accounting");

	qp.rx_vq.event_ctx.event_owner = dev->data;
	saved_count = priv->evq_info[0].native_bindings;
	priv->evq_info[0].native_bindings = 1;
	ret = dev->dev_ops->crypto_adapter_queue_pair_del(dev, &crypto_dev, 0);
	remaining = priv->evq_info[0].native_bindings;
	priv->evq_info[0].native_bindings = saved_count;
	RTE_TEST_ASSERT_EQUAL(ret, -ESTALE, "Crypto detach accepted a missing MC portal");
	RTE_TEST_ASSERT_EQUAL(remaining, 1, "Failed crypto detach changed binding count");
	RTE_TEST_ASSERT(qp.rx_vq.event_ctx.attached &&
		qp.rx_vq.event_ctx.event_owner == dev->data, "Failed crypto detach lost ownership");
	return 0;
}

struct event_attr {
	uint32_t flow_id;
	uint8_t event_type;
	uint8_t sub_event_type;
	uint8_t sched_type;
	uint8_t queue;
	uint8_t port;
	uint8_t seq;
};

struct test_core_param {
	__rte_atomic int32_t *total_events;
	__rte_atomic bool *stop;
	uint8_t port;
};

static int
testsuite_setup(void)
{
	const char *eventdev_name = "event_dpaa2";

	evdev = rte_event_dev_get_dev_id(eventdev_name);
	if (evdev < 0) {
		dpaa2_evdev_dbg("%d: Eventdev %s not found - creating.",
				__LINE__, eventdev_name);
		if (rte_vdev_init(eventdev_name, NULL) < 0) {
			dpaa2_evdev_err("Error creating eventdev %s",
					eventdev_name);
			return -1;
		}
		evdev = rte_event_dev_get_dev_id(eventdev_name);
		if (evdev < 0) {
			dpaa2_evdev_err("Error finding newly created eventdev");
			return -1;
		}
	}

	return 0;
}

static int
testsuite_teardown(void)
{
	int ret;

	if (failed || eventdev_test_mempool) {
		DPAA2_EVENTDEV_ERR("Selftest cleanup incomplete; retaining event resources");
		return -EBUSY;
	}
	ret = rte_event_dev_close(evdev);
	if (ret)
		DPAA2_EVENTDEV_ERR("Selftest event close failed: %d", ret);
	return ret;
}

static void
devconf_set_default_sane_values(struct rte_event_dev_config *dev_conf,
			struct rte_event_dev_info *info)
{
	memset(dev_conf, 0, sizeof(struct rte_event_dev_config));
	dev_conf->dequeue_timeout_ns = info->min_dequeue_timeout_ns;
	dev_conf->nb_event_ports = 1;
	dev_conf->nb_event_queues = info->max_event_queues;
	dev_conf->nb_event_queue_flows = info->max_event_queue_flows;
	dev_conf->nb_event_port_dequeue_depth =
			info->max_event_port_dequeue_depth;
	dev_conf->nb_event_port_enqueue_depth =
			info->max_event_port_enqueue_depth;
	dev_conf->nb_event_port_enqueue_depth =
			info->max_event_port_enqueue_depth;
	dev_conf->nb_events_limit =
			info->max_num_events;
}

enum {
	TEST_EVENTDEV_SETUP_DEFAULT = RTE_BIT32(0),
	TEST_EVENTDEV_SETUP_PRIORITY = RTE_BIT32(1),
	TEST_EVENTDEV_SETUP_DEQUEUE_TIMEOUT = RTE_BIT32(2),
	TEST_EVENTDEV_SETUP_REVERSE_PORTS = RTE_BIT32(3),
	TEST_EVENTDEV_SETUP_SERIALIZED_PORT = RTE_BIT32(4),
	TEST_EVENTDEV_SETUP_SINGLE_LINK_PAIR = RTE_BIT32(5),
};

static int
eventdev_link_consumers(uint32_t consumers)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	uint8_t queues[RTE_EVENT_MAX_QUEUES_PER_DEV];
	uint8_t priorities[RTE_EVENT_MAX_QUEUES_PER_DEV];
	uint32_t ports, queue_count, port;
	int links;

	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
		RTE_EVENT_DEV_ATTR_PORT_COUNT, &ports), "Port count get failed");
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
		RTE_EVENT_DEV_ATTR_QUEUE_COUNT, &queue_count), "Queue count get failed");
	RTE_TEST_ASSERT(consumers <= ports, "Too many consumer ports");
	for (port = 0; port < ports; port++) {
		if (!dev->data->ports[port])
			continue;
		links = rte_event_port_links_get(evdev, port, queues, priorities);
		RTE_TEST_ASSERT(links >= 0, "Failed to get port links");
		RTE_TEST_ASSERT_EQUAL(rte_event_port_unlink(evdev, port, NULL, 0),
			links, "Failed to unlink port %u", port);
	}
	for (port = 0; port < consumers; port++)
		RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, port, NULL, NULL, 0),
			(int)queue_count, "Failed to link consumer port %u", port);
	return 0;
}

static int
_eventdev_setup(int mode, uint32_t ports)
{
	int ret;
	struct rte_event_dev_config dev_conf;
	struct rte_event_queue_conf queue_conf, *qconf;
	struct rte_event_port_conf port_conf, *pconf;
	struct rte_event_dev_info info;
	const char *pool_name = "evdev_dpaa2_test_pool";
	uint32_t port_count, queue_count, step, i, port_id;

	/* Create and destroy pool for each test case to make it standalone */
	eventdev_test_mempool = rte_pktmbuf_pool_create(pool_name,
		RTE_MAX(MAX_EVENTS, DPAA2_EVENT_MAX_QUEUES), 0 /*MBUF_CACHE_SIZE*/,
		0, 512, /* Use very small mbufs */
		rte_socket_id());
	if (!eventdev_test_mempool) {
		dpaa2_evdev_err("ERROR creating mempool");
		return -ENOMEM;
	}

	ret = rte_event_dev_info_get(evdev, &info);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to get event dev info");
	RTE_TEST_ASSERT(info.max_num_events >= (int32_t)MAX_EVENTS,
			"ERROR max_num_events=%d < max_events=%d",
				info.max_num_events, MAX_EVENTS);

	devconf_set_default_sane_values(&dev_conf, &info);
	dev_conf.nb_event_ports = RTE_MIN(ports, info.max_event_ports);
	if (mode & (TEST_EVENTDEV_SETUP_REVERSE_PORTS |
		TEST_EVENTDEV_SETUP_SINGLE_LINK_PAIR)) {
		dev_conf.nb_event_queues = RTE_MIN((uint32_t)info.max_event_queues, 2U);
		if (dev_conf.nb_event_ports < 2 || dev_conf.nb_event_queues < 2) {
			DPAA2_EVENTDEV_WARN("Pair test requires two ports and queues");
			return -ENOTSUP;
		}
		if (mode & TEST_EVENTDEV_SETUP_SINGLE_LINK_PAIR)
			dev_conf.nb_single_link_event_port_queues = 1;
	}
	if (mode & TEST_EVENTDEV_SETUP_DEQUEUE_TIMEOUT)
		dev_conf.event_dev_cfg |= RTE_EVENT_DEV_CFG_PER_DEQUEUE_TIMEOUT;

	ret = rte_event_dev_configure(evdev, &dev_conf);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to configure eventdev");
	if (mode & TEST_EVENTDEV_SETUP_SINGLE_LINK_PAIR)
		RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(0),
			"Failed to unlink queues before single-link setup");

	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
		RTE_EVENT_DEV_ATTR_QUEUE_COUNT, &queue_count),
		"Queue count get failed");

	RTE_TEST_ASSERT(queue_count, "No event queues available");
	if (mode & TEST_EVENTDEV_SETUP_PRIORITY) {
		if (queue_count > info.max_event_queue_priority_levels) {
			dpaa2_evdev_err("test expects the unique priority per queue");
			return -ENOTSUP;
		}

		/* Configure event queues(0 to n) with
		 * RTE_EVENT_DEV_PRIORITY_HIGHEST to
		 * RTE_EVENT_DEV_PRIORITY_LOWEST
		 */
		step = (RTE_EVENT_DEV_PRIORITY_LOWEST + 1) / queue_count;
		for (i = 0; i < queue_count; i++) {
			ret = rte_event_queue_default_conf_get(evdev, i, &queue_conf);
			RTE_TEST_ASSERT_SUCCESS(ret, "Failed to get def_conf%d", i);
			queue_conf.priority = i * step;
			ret = rte_event_queue_setup(evdev, i, &queue_conf);
			RTE_TEST_ASSERT_SUCCESS(ret, "Failed to setup queue=%d", i);
		}

	} else {
		/* Configure event queues with default priority */
		for (i = 0; i < queue_count; i++) {
			qconf = NULL;
			if ((mode & TEST_EVENTDEV_SETUP_SINGLE_LINK_PAIR) && !i) {
				ret = rte_event_queue_default_conf_get(evdev, i, &queue_conf);
				RTE_TEST_ASSERT_SUCCESS(ret, "Failed to get single-link defaults");
				queue_conf.event_queue_cfg |= RTE_EVENT_QUEUE_CFG_SINGLE_LINK;
				qconf = &queue_conf;
			}
			ret = rte_event_queue_setup(evdev, i, qconf);
			RTE_TEST_ASSERT_SUCCESS(ret, "Failed to setup queue=%d", i);
		}
	}
	/* Configure event ports */
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
		RTE_EVENT_DEV_ATTR_PORT_COUNT, &port_count),
		"Port count get failed");
	for (i = 0; i < port_count; i++) {
		port_id = (mode & TEST_EVENTDEV_SETUP_REVERSE_PORTS) ?
			(port_count - i - 1) : i;

		pconf = NULL;
		if (mode & TEST_EVENTDEV_SETUP_SERIALIZED_PORT) {
			ret = rte_event_port_default_conf_get(evdev, port_id, &port_conf);
			RTE_TEST_ASSERT_SUCCESS(ret, "Failed to get port configuration");
			port_conf.event_port_cfg |= RTE_DPAA2_EVENT_PORT_CFG_ATOMIC;
			pconf = &port_conf;
		}
		ret = rte_event_port_setup(evdev, port_id, pconf);
		RTE_TEST_ASSERT_SUCCESS(ret, "Failed to setup port=%d", port_id);
	}

	ret = rte_event_dev_start(evdev);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to start device");

	return 0;
}

static int
eventdev_setup(void)
{
	return _eventdev_setup(TEST_EVENTDEV_SETUP_DEFAULT, 1);
}

static int
eventdev_setup_workers(void)
{
	uint32_t workers = RTE_MIN(MAX_PORTS, rte_lcore_count() - 1);

	return _eventdev_setup(TEST_EVENTDEV_SETUP_DEFAULT | TEST_EVENTDEV_SETUP_SERIALIZED_PORT,
		RTE_MAX(workers, 1U));
}

static int
eventdev_setup_ports(void)
{
	return _eventdev_setup(TEST_EVENTDEV_SETUP_DEFAULT, MAX_PORTS);
}

static int
eventdev_setup_pair(void)
{
	return _eventdev_setup(TEST_EVENTDEV_SETUP_REVERSE_PORTS, 2);
}

static int
eventdev_setup_single_link_pair(void)
{
	return _eventdev_setup(TEST_EVENTDEV_SETUP_SINGLE_LINK_PAIR, 2);
}

static int
test_single_link_queue_limit(void)
{
	struct dpaa2_eventdev *priv = rte_eventdevs[evdev].data->dev_private;
	struct dpaa2_dpcon_dev *dpcon = priv->evq_info[0].dpcon;
	uint8_t single = 0, regular = 1, links[] = {1, 0};
	uint8_t queues[DPAA2_EVENT_MAX_QUEUES], priorities[DPAA2_EVENT_MAX_QUEUES];
	uint32_t saved_id;
	int ret;

	RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, 0, &single, NULL, 1),
		1, "Failed to link single-link queue");
	RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, 0, &single, NULL, 1),
		1, "Repeated link to the same port failed");
	RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, 0, &regular, NULL, 1),
		1, "Failed to link regular queue");
	rte_errno = 0;
	ret = rte_event_port_link(evdev, 1, links, NULL, RTE_DIM(links));
	RTE_TEST_ASSERT_EQUAL(ret, 1, "Expected only the regular queue to link");
	RTE_TEST_ASSERT_EQUAL(rte_errno, EDQUOT, "Missing single-link quota error");
	ret = rte_event_port_links_get(evdev, 1, queues, priorities);
	RTE_TEST_ASSERT_EQUAL(ret, 1, "Failed link changed the accepted prefix");
	RTE_TEST_ASSERT_EQUAL(queues[0], regular, "Single-link queue leaked into port links");

	saved_id = dpcon->dpcon_id;
	dpcon->dpcon_id = UINT32_MAX;
	ret = rte_event_port_unlink(evdev, 0, &single, 1);
	dpcon->dpcon_id = saved_id;
	RTE_TEST_ASSERT_EQUAL(ret, 0, "Invalid DPCON unlink did not fail");
	rte_errno = 0;
	ret = rte_event_port_link(evdev, 1, &single, NULL, 1);
	RTE_TEST_ASSERT_EQUAL(ret, 0, "Failed unlink released single-link ownership");
	RTE_TEST_ASSERT_EQUAL(rte_errno, EDQUOT, "Failed unlink lost the quota error");

	RTE_TEST_ASSERT_EQUAL(rte_event_port_unlink(evdev, 0, &single, 1),
		1, "Failed to unlink original owner");
	RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, 1, &single, NULL, 1),
		1, "Failed to transfer single-link ownership");
	rte_event_dev_stop(evdev);
	RTE_TEST_ASSERT_SUCCESS(rte_event_port_setup(evdev, 1, NULL),
		"Failed to reconfigure the owning port");
	RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, 0, &single, NULL, 1),
		1, "Port reconfiguration retained single-link ownership");
	return 0;
}

static int
test_single_link_queue_reconfigure(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct rte_event_queue_conf saved = dev->data->queues_cfg[0], conf = saved;
	uint8_t queue = 0;
	int ret, restore_ret;

	RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, 0, &queue, NULL, 1),
		1, "Failed to link the first regular-queue owner");
	RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, 1, &queue, NULL, 1),
		1, "Regular queue rejected a second owner");
	rte_event_dev_stop(evdev);
	conf.event_queue_cfg |= RTE_EVENT_QUEUE_CFG_SINGLE_LINK;
	ret = rte_event_queue_setup(evdev, queue, &conf);
	restore_ret = rte_event_queue_setup(evdev, queue, &saved);
	RTE_TEST_ASSERT_SUCCESS(restore_ret, "Failed to restore regular queue configuration");
	RTE_TEST_ASSERT_EQUAL(ret, -EBUSY, "Single-link setup accepted multiple owners");

	RTE_TEST_ASSERT_EQUAL(rte_event_port_unlink(evdev, 1, &queue, 1),
		1, "Failed to remove the extra owner");
	RTE_TEST_ASSERT_SUCCESS(rte_event_queue_setup(evdev, queue, &conf),
		"Single-link setup rejected one existing owner");
	RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, 0, &queue, NULL, 1),
		1, "Repeated link failed after single-link setup");
	rte_errno = 0;
	ret = rte_event_port_link(evdev, 1, &queue, NULL, 1);
	RTE_TEST_ASSERT_EQUAL(ret, 0, "Reconfigured single-link queue accepted a second owner");
	RTE_TEST_ASSERT_EQUAL(rte_errno, EDQUOT, "Reconfigured queue lost the quota error");
	return 0;
}

static int
eventdev_setup_port_access(bool serialized)
{
	if (rte_lcore_count() < 2) {
		DPAA2_EVENTDEV_WARN("Port access test requires a worker lcore");
		return -ENOTSUP;
	}
	return _eventdev_setup(serialized ? TEST_EVENTDEV_SETUP_SERIALIZED_PORT :
		TEST_EVENTDEV_SETUP_DEFAULT, 1);
}

static int
eventdev_setup_serialized_port(void)
{
	return eventdev_setup_port_access(true);
}

static int
eventdev_setup_default_port(void)
{
	return eventdev_setup_port_access(false);
}

enum test_port_access_op {
	TEST_PORT_ACCESS_ENQUEUE,
	TEST_PORT_ACCESS_DEQUEUE,
	TEST_PORT_ACCESS_TX,
	TEST_PORT_ACCESS_TX_SAME_DEST,
	TEST_PORT_ACCESS_COUNT,
};

struct test_port_access_param {
	enum test_port_access_op operation;
	RTE_ATOMIC(bool) entered;
	RTE_ATOMIC(bool) done;
	uint16_t returned;
};

static int
port_access_worker(void *arg)
{
	struct test_port_access_param *param = arg;
	struct rte_event ev = {0};

	rte_atomic_store_explicit(&param->entered, true, rte_memory_order_release);
	switch (param->operation) {
	case TEST_PORT_ACCESS_ENQUEUE:
		param->returned = rte_event_enqueue_burst(evdev, 0, &ev, 0);
		break;
	case TEST_PORT_ACCESS_DEQUEUE:
		param->returned = rte_event_dequeue_burst(evdev, 0, &ev, 0, 0);
		break;
	case TEST_PORT_ACCESS_TX:
		param->returned = rte_event_eth_tx_adapter_enqueue(evdev, 0, &ev, 0, 0);
		break;
	case TEST_PORT_ACCESS_TX_SAME_DEST:
		param->returned = rte_event_eth_tx_adapter_enqueue(evdev, 0, &ev, 0,
			RTE_EVENT_ETH_TX_ADAPTER_ENQUEUE_SAME_DEST);
		break;
	default:
		DPAA2_EVENTDEV_ERR("Invalid port access test operation");
		rte_atomic_store_explicit(&param->done, true, rte_memory_order_release);
		return -EINVAL;
	}
	rte_atomic_store_explicit(&param->done, true, rte_memory_order_release);
	return 0;
}

static int
test_port_access(bool serialized)
{
	struct dpaa2_event_port *ev_port = rte_eventdevs[evdev].data->ports[0];
	unsigned int lcore = rte_get_next_lcore(-1, 1, 0);
	uint64_t start, wait;
	enum test_port_access_op operation;
	bool entered, completed;
	int ret;

	RTE_TEST_ASSERT(lcore < RTE_MAX_LCORE, "No worker lcore available");
	for (operation = TEST_PORT_ACCESS_ENQUEUE; operation < TEST_PORT_ACCESS_COUNT;
		operation++) {
		struct test_port_access_param param = { .operation = operation };

		rte_spinlock_lock(&ev_port->port_lock);
		ret = rte_eal_remote_launch(port_access_worker, &param, lcore);
		if (ret) {
			rte_spinlock_unlock(&ev_port->port_lock);
			DPAA2_EVENTDEV_ERR("Port access worker launch failed: %d", ret);
			return ret;
		}
		start = rte_get_timer_cycles();
		while (!rte_atomic_load_explicit(&param.entered, rte_memory_order_acquire) &&
			rte_get_timer_cycles() - start < rte_get_timer_hz())
			rte_pause();
		entered = rte_atomic_load_explicit(&param.entered, rte_memory_order_acquire);
		wait = serialized ? rte_get_timer_hz() / 100 : rte_get_timer_hz();
		start = rte_get_timer_cycles();
		while (entered &&
			!rte_atomic_load_explicit(&param.done, rte_memory_order_acquire) &&
			rte_get_timer_cycles() - start < wait)
			rte_pause();
		completed = rte_atomic_load_explicit(&param.done, rte_memory_order_acquire);
		rte_spinlock_unlock(&ev_port->port_lock);

		/* Release the lock and join before any assertion can leave param's scope. */
		ret = rte_eal_wait_lcore(lcore);
		if (ret) {
			DPAA2_EVENTDEV_ERR("Port access worker failed: %d", ret);
			return ret;
		}
		RTE_TEST_ASSERT(entered, "Port access worker did not start");
		RTE_TEST_ASSERT(completed != serialized,
			"Operation %u ignored its serialization mode", (unsigned int)operation);
		RTE_TEST_ASSERT_EQUAL(param.returned, 0, "Empty port operation returned events");
		RTE_TEST_ASSERT(rte_spinlock_trylock(&ev_port->port_lock),
			"Operation %u did not release the port lock", (unsigned int)operation);
		rte_spinlock_unlock(&ev_port->port_lock);
	}
	return 0;
}

static int
test_serialized_port_access(void)
{
	return test_port_access(true);
}

static int
test_default_port_access(void)
{
	return test_port_access(false);
}

static int
eventdev_setup_reconfigure(void)
{
	struct rte_event_dev_info info;
	int ret;

	ret = rte_event_dev_info_get(evdev, &info);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to get event port capacity");
	if (info.max_event_ports < 2) {
		DPAA2_EVENTDEV_WARN("Port reconfiguration test requires two local DPIOs");
		return -ENOTSUP;
	}
	return eventdev_setup();
}

static int
test_port_dpio_ownership(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct dpaa2_event_port *ev_port, *other;
	uint32_t ports, i, j;

	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
		RTE_EVENT_DEV_ATTR_PORT_COUNT, &ports), "Port count get failed");
	RTE_TEST_ASSERT_EQUAL(ports, 2, "Expected two event ports");
	for (i = 0; i < ports; i++) {
		ev_port = dev->data->ports[i];
		RTE_TEST_ASSERT_NOT_NULL(ev_port, "Missing event port %u", i);
		RTE_TEST_ASSERT_EQUAL(ev_port->port_id, i, "Logical port ID changed");
		RTE_TEST_ASSERT_EQUAL(ev_port->owner_type, RTE_PROC_PRIMARY,
			"Primary port has a foreign owner");
		RTE_TEST_ASSERT_NOT_NULL(ev_port->dpio_dev, "Port %u has no DPIO", i);
		for (j = 0; j < i; j++) {
			other = dev->data->ports[j];
			RTE_TEST_ASSERT(ev_port->dpio_dev != other->dpio_dev,
				"Ports %u and %u share a DPIO", i, j);
		}
	}
	return 0;
}

static int
test_reconfigure_unsetup_port(void)
{
	struct rte_event_dev_config conf = rte_eventdevs[evdev].data->dev_conf;
	int ret;

	rte_event_dev_stop(evdev);
	conf.nb_event_ports = 2;
	ret = rte_event_dev_configure(evdev, &conf);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to add an unconfigured port");
	conf.nb_event_ports = 1;
	ret = rte_event_dev_configure(evdev, &conf);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to release an unconfigured port");
	return 0;
}

static int
test_dequeue_timeout_conversion(void)
{
	static const struct {
		uint64_t ns;
		uint64_t ticks;
	} cases[] = {
		{0, 0},
		{1, 1},
		{999999, 1},
		{1000000, 1},
		{1000001, 2},
		{UINT64_MAX, UINT64_C(18446744073710)},
	};
	uint64_t ticks;
	uint32_t i;
	int ret;

	for (i = 0; i < RTE_DIM(cases); i++) {
		ret = rte_event_dequeue_timeout_ticks(evdev, cases[i].ns, &ticks);
		RTE_TEST_ASSERT_SUCCESS(ret, "Timeout conversion failed for case %u", i);
		RTE_TEST_ASSERT_EQUAL(ticks, cases[i].ticks,
			"Incorrect timeout rounding for case %u", i);
	}
	return 0;
}

static int
test_port_capacity(void)
{
	struct rte_event_dev_info info;
	uint32_t ports, capacity;

	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
		RTE_EVENT_DEV_ATTR_PORT_COUNT, &ports), "Port count get failed");
	capacity = dpaa2_dpio_get_available_count() + ports;
	capacity = RTE_MIN(capacity, (uint32_t)RTE_EVENT_MAX_PORTS_PER_DEV);
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_info_get(evdev, &info),
		"Failed to get event dev info");
	RTE_TEST_ASSERT_EQUAL(info.max_event_ports, RTE_MIN(capacity, rte_lcore_count()),
		"Port capacity includes unavailable DPIOs or excludes owned DPIOs");
	RTE_TEST_ASSERT_EQUAL(ports, 1, "Single-consumer setup reserved extra DPIOs");
	return 0;
}

static int
test_unlink_failure_preserves_push(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *ev_port = dev->data->ports[0];
	struct dpaa2_dpcon_dev *dpcon = priv->evq_info[0].dpcon;
	struct rte_event ev;
	uint32_t saved_id;
	uint16_t got;
	uint8_t queue = 0;
	bool saved_quiesced;
	int enabled, before, after, ret;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(1), "Failed to link test queues");
	for (enabled = 0; enabled < 2; enabled++) {
		if (enabled) {
			got = rte_event_dequeue_burst(evdev, 0, &ev, 1, 0);
			RTE_TEST_ASSERT_EQUAL(got, 0, "Unexpected event in unlink test");
		}
		qbman_swp_push_get(ev_port->dpio_dev->sw_portal,
			ev_port->channel_index[queue], &before);
		RTE_TEST_ASSERT_EQUAL(before, enabled, "Unexpected initial push state");
		/* Reject the MC command without altering the registered channel. */
		saved_id = dpcon->dpcon_id;
		dpcon->dpcon_id = UINT32_MAX;
		ret = rte_event_port_unlink(evdev, 0, &queue, 1);
		dpcon->dpcon_id = saved_id;
		qbman_swp_push_get(ev_port->dpio_dev->sw_portal,
			ev_port->channel_index[queue], &after);
		RTE_TEST_ASSERT_EQUAL(ret, 0, "Invalid DPCON unlink did not fail");
		RTE_TEST_ASSERT_EQUAL(after, before, "Failed unlink changed portal push state");
		RTE_TEST_ASSERT_EQUAL(ev_port->push_enabled, enabled,
			"Failed unlink changed the software push state");
	}
	/* A remote process may stop the device before this process changes links. */
	saved_quiesced = priv->quiesced;
	priv->quiesced = true;
	saved_id = dpcon->dpcon_id;
	dpcon->dpcon_id = UINT32_MAX;
	ret = rte_event_port_unlink(evdev, 0, &queue, 1);
	dpcon->dpcon_id = saved_id;
	priv->quiesced = saved_quiesced;
	qbman_swp_push_get(ev_port->dpio_dev->sw_portal,
		ev_port->channel_index[queue], &after);
	RTE_TEST_ASSERT_EQUAL(ret, 0, "Invalid stopped-device unlink did not fail");
	RTE_TEST_ASSERT_EQUAL(after, 0, "Stopped-device unlink re-enabled push");
	RTE_TEST_ASSERT(!ev_port->push_enabled, "Stopped-device push state is inconsistent");
	got = rte_event_dequeue_burst(evdev, 0, &ev, 1, 0);

	RTE_TEST_ASSERT_EQUAL(got, 0, "Unexpected event after unlink failure");
	qbman_swp_push_get(ev_port->dpio_dev->sw_portal,
		ev_port->channel_index[queue], &after);
	RTE_TEST_ASSERT_EQUAL(after, 1, "Dequeue did not re-enable the local portal");
	return 0;
}

static int
test_secondary_process_evports(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_dpio_dev *per_lcore, *config_dpio, *local_dpio, *reused_dpio;
	struct rte_event_dev_info info;
	struct dpaa2_event_port *ev_port, *runtime;
	pid_t pid = getpid();
	struct rte_event release = {
		.op = RTE_EVENT_OP_RELEASE,
		.sched_type = RTE_SCHED_TYPE_PARALLEL,
	};
	uint32_t ports, limit, checked = 0, slot, matches;
	uint8_t port_id;
	uint16_t accepted;
	bool configured, foreign;

	per_lcore = DPAA2_PER_LCORE_DPIO;

	if (!dev->data->dev_started || priv->quiesced) {
		DPAA2_EVENTDEV_WARN("Secondary ev_port selftest requires a started primary device");
		return -ENOTSUP;
	}
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
		RTE_EVENT_DEV_ATTR_PORT_COUNT, &ports), "Failed to get event port count");
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_info_get(evdev, &info),
		"Failed to get secondary event capabilities");
	limit = RTE_MIN((uint32_t)info.max_event_ports, 2U);
	for (port_id = 0; port_id < ports && checked < limit; port_id++) {
		ev_port = dev->data->ports[port_id];
		if (!ev_port)
			continue;
		local_dpio = NULL;
		reused_dpio = NULL;
		matches = 0;
		configured = false;
		config_dpio = ev_port->dpio_dev;
		foreign = ev_port->owner_type != RTE_PROC_SECONDARY || ev_port->owner_pid != pid;
		accepted = rte_event_enqueue_burst(evdev, port_id, &release, 1);
		if (!accepted && (rte_errno == ENODEV || rte_errno == ENOSPC))
			break;
		RTE_TEST_ASSERT_EQUAL(accepted, 1, "Process-local DPIO allocation failed");
		RTE_TEST_ASSERT(per_lcore == DPAA2_PER_LCORE_DPIO,
			"Event port changed the per-lcore DPIO");
		rte_spinlock_lock(&priv->ports_lock);
		for (slot = 0; slot < priv->ports_capacity; slot++) {
			runtime = priv->ev_ports[slot];
			if (runtime == ev_port)
				configured = true;
			if (runtime && runtime->port_id == port_id &&
				runtime->owner_type == RTE_PROC_SECONDARY &&
				runtime->owner_pid == pid) {
				matches++;
				local_dpio = runtime->dpio_dev;
			}
		}
		rte_spinlock_unlock(&priv->ports_lock);
		RTE_TEST_ASSERT(configured, "Logical port lost its shared configuration slot");
		RTE_TEST_ASSERT_EQUAL(matches, 1, "Expected exactly one local runtime slot");
		RTE_TEST_ASSERT_NOT_NULL(local_dpio, "Local event port has no DPIO");
		if (foreign) {
			RTE_TEST_ASSERT(ev_port->dpio_dev == config_dpio,
				"Secondary overwrote another process's DPIO");
			RTE_TEST_ASSERT(local_dpio != config_dpio,
				"Same port ID reused another process's DPIO");
		}
		accepted = rte_event_enqueue_burst(evdev, port_id, &release, 1);
		RTE_TEST_ASSERT_EQUAL(accepted, 1, "Cached process-local DPIO lookup failed");
		matches = 0;
		rte_spinlock_lock(&priv->ports_lock);
		for (slot = 0; slot < priv->ports_capacity; slot++) {
			runtime = priv->ev_ports[slot];
			if (runtime && runtime->port_id == port_id &&
				runtime->owner_type == RTE_PROC_SECONDARY &&
				runtime->owner_pid == pid) {
				matches++;
				reused_dpio = runtime->dpio_dev;
			}
		}
		rte_spinlock_unlock(&priv->ports_lock);
		RTE_TEST_ASSERT_EQUAL(matches, 1, "Repeated access changed the runtime count");
		RTE_TEST_ASSERT(reused_dpio == local_dpio,
			"Repeated access did not reuse the DPIO");
		checked++;
	}
	if (!checked) {
		DPAA2_EVENTDEV_WARN("No local DPIO available for secondary ev_port selftest");
		return -ENOTSUP;
	}
	DPAA2_EVENTDEV_INFO("Secondary ev_port selftest passed for %u ports", checked);
	return 0;
}

static void
eventdev_teardown(void)
{
	if (failed) {
		DPAA2_EVENTDEV_ERR("Selftest failed before drain completed");
		return;
	}
	rte_event_dev_stop(evdev);
	rte_mempool_free(eventdev_test_mempool);
	eventdev_test_mempool = NULL;
}

static void
update_event_and_validation_attr(struct rte_mbuf *m, struct rte_event *ev,
	uint32_t flow_id, uint8_t event_type,
	uint8_t sub_event_type, uint8_t sched_type,
	uint8_t queue, uint8_t port, uint8_t seq)
{
	struct event_attr *attr;

	/* Store the event attributes in mbuf for future reference */
	attr = rte_pktmbuf_mtod(m, struct event_attr *);
	attr->flow_id = flow_id;
	attr->event_type = event_type;
	attr->sub_event_type = sub_event_type;
	attr->sched_type = sched_type;
	attr->queue = queue;
	attr->port = port;
	attr->seq = seq;

	ev->flow_id = flow_id;
	ev->sub_event_type = sub_event_type;
	ev->event_type = event_type;
	/* Inject the new event */
	ev->op = RTE_EVENT_OP_NEW;
	ev->sched_type = sched_type;
	ev->queue_id = queue;
	ev->mbuf = m;
}

static int
inject_events(uint32_t flow_id, uint8_t event_type, uint8_t sub_event_type,
		uint8_t sched_type, uint8_t queue, uint8_t port,
		unsigned int events)
{
	struct rte_mbuf *m;
	unsigned int i;
	uint16_t eq;
	uint64_t start;

	for (i = 0; i < events; i++) {
		struct rte_event ev = {.event = 0, .u64 = 0};

		m = rte_pktmbuf_alloc(eventdev_test_mempool);
		RTE_TEST_ASSERT_NOT_NULL(m, "mempool alloc failed");

		update_event_and_validation_attr(m, &ev, flow_id, event_type,
			sub_event_type, sched_type, queue, port, i);
		start = rte_get_timer_cycles();
		do {
			eq = rte_event_enqueue_burst(evdev, port, &ev, 1);
			if (eq == 1)
				break;
			if (rte_get_timer_cycles() - start >= rte_get_timer_hz()) {
				rte_pktmbuf_free(m);
				dpaa2_evdev_err("Event enqueue timed out on port %u", port);
				return -ETIMEDOUT;
			}
			rte_pause();
		} while (1);
	}
	return 0;
}

static int
check_excess_events(uint8_t port)
{
	int i;
	uint16_t valid_event;
	struct rte_event ev;

	/* Check for excess events, try for a few times and exit */
	for (i = 0; i < 32; i++) {
		valid_event = rte_event_dequeue_burst(evdev, port, &ev, 1, 0);
		if (valid_event) {
			rte_pktmbuf_free(ev.mbuf);
			dpaa2_evdev_err("Unexpected event on port %u", port);
			return -EIO;
		}
	}
	return 0;
}

static int
generate_random_events(const uint32_t total_events,
	uint8_t port_ids[], uint32_t nr_ports)
{
	struct rte_event_dev_info info;
	uint32_t queue_count, i;
	int ret;

	RTE_TEST_ASSERT(nr_ports, "No enqueue ports provided");
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
			    RTE_EVENT_DEV_ATTR_QUEUE_COUNT,
			    &queue_count), "Queue count get failed");
	RTE_TEST_ASSERT(queue_count, "No event queues available");

	ret = rte_event_dev_info_get(evdev, &info);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to get event dev info");
	RTE_TEST_ASSERT(info.max_event_queue_flows, "No event flows available");
	for (i = 0; i < total_events; i++) {
		ret = inject_events(
			rte_rand() % info.max_event_queue_flows /*flow_id */,
			RTE_EVENT_TYPE_CPU /* event_type */,
			rte_rand() % 256 /* sub_event_type */,
			rte_rand() % (RTE_SCHED_TYPE_PARALLEL + 1),
			rte_rand() % queue_count /* queue */,
			port_ids[rte_rand() % nr_ports] /* port */,
			1 /* events */);
		if (ret)
			return ret;
	}
	return 0;
}

static int
test_atomic_cpu_context(void)
{
	struct dpaa2_event_port *ev_port = rte_eventdevs[evdev].data->ports[0];
	struct rte_event ev = {
		.event_type = RTE_EVENT_TYPE_CPU,
		.op = RTE_EVENT_OP_NEW,
		.sched_type = RTE_SCHED_TYPE_ATOMIC,
		.queue_id = 0,
		.u64 = UINT64_C(0x12345678),
	};
	struct rte_event new_event;
	uint64_t deadline;
	uint16_t received;
	uint8_t held_index;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(1),
		"Failed to configure the CPU event consumer");
	received = rte_event_enqueue_burst(evdev, 0, &ev, 1);
	RTE_TEST_ASSERT_EQUAL(received, 1, "Failed to inject a CPU event");
	deadline = rte_get_timer_cycles() + rte_get_timer_hz();
	do {
		received = rte_event_dequeue_burst(evdev, 0, &ev, 1, 0);
		if (received || rte_get_timer_cycles() >= deadline)
			break;
	} while (1);
	RTE_TEST_ASSERT_EQUAL(received, 1, "CPU event dequeue timed out");
	RTE_TEST_ASSERT_EQUAL(ev.u64, UINT64_C(0x12345678), "CPU event payload changed");
	RTE_TEST_ASSERT(ev.impl_opaque, "Missing atomic event context");
	ev.op = RTE_EVENT_OP_FORWARD;
	received = rte_event_enqueue_burst(evdev, 0, &ev, 1);
	RTE_TEST_ASSERT_EQUAL(received, 1, "CPU atomic forward failed");
	deadline = rte_get_timer_cycles() + rte_get_timer_hz();
	do {
		received = rte_event_dequeue_burst(evdev, 0, &ev, 1, 0);
		if (received || rte_get_timer_cycles() >= deadline)
			break;
	} while (1);
	RTE_TEST_ASSERT_EQUAL(received, 1, "Forwarded CPU event dequeue timed out");
	RTE_TEST_ASSERT_EQUAL(ev.u64, UINT64_C(0x12345678), "Forward changed the CPU payload");
	RTE_TEST_ASSERT(ev.impl_opaque, "Forwarded event has no atomic context");
	held_index = ev.impl_opaque - 1;
	RTE_TEST_ASSERT(held_index < RTE_DIM(ev_port->dpio_dev->dpaa2_held_bufs.mbuf),
		"Atomic event returned an invalid token");
	new_event = ev;
	new_event.op = RTE_EVENT_OP_NEW;
	new_event.sched_type = RTE_SCHED_TYPE_PARALLEL;
	received = rte_event_enqueue_burst(evdev, 0, &new_event, 1);
	RTE_TEST_ASSERT_EQUAL(received, 1, "Failed to inject NEW event with a context token");
	RTE_TEST_ASSERT(ev_port->dpio_dev->dpaa2_held_bufs.dqrr_held &
		(UINT64_C(1) << held_index), "NEW event released an existing atomic context");
	ev.op = RTE_EVENT_OP_RELEASE;
	ev.event_type = RTE_EVENT_TYPE_CRYPTODEV;
	ev.queue_id = UINT8_MAX;
	ev.sched_type = RTE_SCHED_TYPE_PARALLEL;
	ev.event_ptr = NULL;
	received = rte_event_enqueue_burst(evdev, 0, &ev, 1);
	RTE_TEST_ASSERT_EQUAL(received, 1, "Payload-independent release failed");
	RTE_TEST_ASSERT(!(ev_port->dpio_dev->dpaa2_held_bufs.dqrr_held &
		(UINT64_C(1) << held_index)), "Release did not retire the atomic context");
	deadline = rte_get_timer_cycles() + rte_get_timer_hz();
	do {
		received = rte_event_dequeue_burst(evdev, 0, &ev, 1, 0);
		if (received || rte_get_timer_cycles() >= deadline)
			break;
	} while (1);
	RTE_TEST_ASSERT_EQUAL(received, 1, "Parallel CPU event dequeue timed out");
	RTE_TEST_ASSERT_EQUAL(ev.u64, UINT64_C(0x12345678), "NEW event payload changed");
	RTE_TEST_ASSERT_EQUAL(ev.impl_opaque, 0, "Parallel event retained atomic context");
	return 0;
}


static int
validate_event(struct rte_event *ev)
{
	struct event_attr *attr;

	attr = rte_pktmbuf_mtod(ev->mbuf, struct event_attr *);
	RTE_TEST_ASSERT_EQUAL(attr->flow_id, ev->flow_id,
			"flow_id mismatch enq=%d deq =%d",
			attr->flow_id, ev->flow_id);
	RTE_TEST_ASSERT_EQUAL(attr->event_type, ev->event_type,
			"event_type mismatch enq=%d deq =%d",
			attr->event_type, ev->event_type);
	RTE_TEST_ASSERT_EQUAL(attr->sub_event_type, ev->sub_event_type,
			"sub_event_type mismatch enq=%d deq =%d",
			attr->sub_event_type, ev->sub_event_type);
	RTE_TEST_ASSERT_EQUAL(attr->sched_type, ev->sched_type,
			"sched_type mismatch enq=%d deq =%d",
			attr->sched_type, ev->sched_type);
	RTE_TEST_ASSERT_EQUAL(attr->queue, ev->queue_id,
			"queue mismatch enq=%d deq =%d",
			attr->queue, ev->queue_id);
	return 0;
}

typedef int (*validate_event_cb)(uint32_t index, uint8_t port,
				 struct rte_event *ev);

static int
consume_events(uint8_t port, const uint32_t total_events,
	uint32_t *dq_events, validate_event_cb fn)
{
	int ret;
	uint16_t valid_event;
	uint32_t events = 0;
	uint64_t progress = rte_get_timer_cycles();
	struct rte_event ev;

	if (dq_events)
		*dq_events = 0;
	while (events < total_events) {
		if (rte_get_timer_cycles() - progress >= rte_get_timer_hz()) {
			dpaa2_evdev_err("Event dequeue timed out on port %u", port);
			return -ETIMEDOUT;
		}

		valid_event = rte_event_dequeue_burst(evdev, port, &ev, 1, 0);
		if (!valid_event)
			continue;

		progress = rte_get_timer_cycles();
		ret = validate_event(&ev);
		if (!ret && fn)
			ret = fn(events, port, &ev);
		rte_pktmbuf_free(ev.mbuf);
		events++;
		if (dq_events)
			*dq_events = events;
		if (ret)
			return ret;
	}

	return check_excess_events(port);
}

static int
validate_simple_enqdeq(uint32_t index, uint8_t port, struct rte_event *ev)
{
	struct event_attr *attr;

	attr = rte_pktmbuf_mtod(ev->mbuf, struct event_attr *);

	RTE_SET_USED(port);
	RTE_TEST_ASSERT_EQUAL(index, attr->seq,
		"index=%d != seqn=%d", index, attr->seq);
	return 0;
}

static int
test_simple_enqdeq(uint8_t sched_type)
{
	int ret;
	uint32_t total_dq = 0;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(1),
		"Failed to configure the simple event consumer");
	ret = inject_events(0 /*flow_id */,
				RTE_EVENT_TYPE_CPU /* event_type */,
				0 /* sub_event_type */,
				sched_type,
				0 /* queue */,
				0 /* port */,
				MAX_EVENTS);
	if (ret)
		return ret;

	ret = consume_events(0 /* port */, MAX_EVENTS, &total_dq, validate_simple_enqdeq);
	if (ret)
		return ret;
	RTE_TEST_ASSERT(total_dq == MAX_EVENTS,
		"total_dq(%d) != MAX_EVENTS(8)", total_dq);

	return ret;
}

static int
test_simple_enqdeq_atomic(void)
{
	return test_simple_enqdeq(RTE_SCHED_TYPE_ATOMIC);
}

static int
test_simple_enqdeq_parallel(void)
{
	return test_simple_enqdeq(RTE_SCHED_TYPE_PARALLEL);
}

static int
test_dpci_order_type_guard(void)
{
	struct dpaa2_eventdev *priv = rte_eventdevs[evdev].data->dev_private;
	struct dpaa2_dpci_dev dpci = {0};
	struct dpaa2_queue *txq = priv->evq_info[0].dpci_txqs[RTE_SCHED_TYPE_PARALLEL];
	struct dpaa2_queue *saved_txq = txq;
	dpaa2_eventq_cb *cb;
	const enum dpaa2_queue_order_type invalid[] = {
		(enum dpaa2_queue_order_type)-1,
		(enum dpaa2_queue_order_type)(DPAA2_QUEUE_STRICT_ORP_ORDER + 1),
	};
	uint32_t i;
	int ret;

	if (!priv->evq_info[0].dpci || !txq) {
		DPAA2_EVENTDEV_INFO("DPCI order-type test requires a parallel software queue");
		return -ENOTSUP;
	}
	cb = priv->evq_info[0].dpci->rx_queue[0].event_ctx.cb;
	for (i = 0; i < RTE_DIM(invalid); i++) {
		ret = rte_dpaa2_dpci_link_attach(&dpci, DPCI_DEST_NONE, 0, 0,
			cb, invalid[i], &txq);
		RTE_TEST_ASSERT_EQUAL(ret, -EINVAL, "Invalid DPCI order type accepted");
		RTE_TEST_ASSERT_EQUAL(txq, saved_txq, "Failed attach changed the Tx queue output");
	}
	return 0;
}

static int
test_ordered_opr_config(void)
{
	struct dpaa2_eventdev *priv = rte_eventdevs[evdev].data->dev_private;
	struct dpaa2_dpci_dev *dpci = priv->evq_info[0].dpci;
	struct opr_cfg cfg;
	struct opr_qry qry;
	int ret;

	if (!priv->evq_info[0].dpci_txqs[RTE_SCHED_TYPE_ORDERED])
		return -ENOTSUP;

	ret = dpci_get_opr(&dpci->dpci, CMD_PRI_LOW, dpci->token,
		DPAA2_EVENT_DPCI_ORDERED_QUEUE, &cfg, &qry);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to query ordered DPCI OPR");
	RTE_TEST_ASSERT(qry.enable, "Ordered DPCI OPR is not enabled");
	RTE_TEST_ASSERT(cfg.oloe, "Ordered DPCI OPR is not configured for loose ordering");
	return 0;
}

static const uint8_t test_mbuf_event_order[MAX_EVENTS] = {7, 0, 6, 1, 5, 2, 4, 3};

struct test_mbuf_event_payload {
	uint32_t index;
	uint32_t original_seqn;
};

struct test_mbuf_event_state {
	struct rte_mbuf *mbufs[MAX_EVENTS];
	bool queued[MAX_EVENTS];
	uint32_t flushed;
	int error;
};

static int
test_mbuf_event_index(const struct test_mbuf_event_state *state, const struct rte_mbuf *mbuf)
{
	if (!mbuf)
		return -1;
	for (unsigned int i = 0; i < MAX_EVENTS; i++)
		if (state->mbufs[i] == mbuf)
			return i;
	return -1;
}

static int
test_mbuf_event_enqueue(struct test_mbuf_event_state *state,
	const struct rte_event events[], uint16_t count)
{
	uint8_t indices[MAX_EVENTS];
	uint16_t sent = 0, n, i;
	uint64_t start = rte_get_timer_cycles();
	int index;

	RTE_TEST_ASSERT(count <= MAX_EVENTS, "Too many mbuf-backed events");
	for (i = 0; i < count; i++) {
		index = test_mbuf_event_index(state, events[i].mbuf);
		RTE_TEST_ASSERT(index >= 0 && !state->queued[index],
			"Event enqueue does not own its payload");
		indices[i] = index;
	}
	while (sent < count) {
		n = rte_event_enqueue_burst(evdev, 0, &events[sent], count - sent);
		for (i = 0; i < n; i++)
			state->queued[indices[sent + i]] = true;
		sent += n;
		if (sent == count)
			return 0;
		if (rte_get_timer_cycles() - start >= rte_get_timer_hz()) {
			DPAA2_EVENTDEV_ERR("Mbuf event enqueue timed out after %u of %u events",
				sent, count);
			return -ETIMEDOUT;
		}
		rte_pause();
	}
	return 0;
}

static int
test_mbuf_event_inject(struct test_mbuf_event_state *state, struct rte_event events[],
	uint8_t sched_type, const uint8_t *order)
{
	struct test_mbuf_event_payload *payload;
	uint16_t i;

	for (i = 0; i < MAX_EVENTS; i++) {
		state->mbufs[i] = rte_pktmbuf_alloc(eventdev_test_mempool);
		RTE_TEST_ASSERT_NOT_NULL(state->mbufs[i], "Event mbuf allocation failed");
		*dpaa2_seqn(state->mbufs[i]) = DPAA2_INVALID_MBUF_SEQN;
		payload = (void *)rte_pktmbuf_append(state->mbufs[i], sizeof(*payload));
		RTE_TEST_ASSERT_NOT_NULL(payload, "Insufficient space for event test payload");
		*payload = (struct test_mbuf_event_payload) {.index = order ? order[i] : i};
		events[i] = (struct rte_event) {
			.event_type = RTE_EVENT_TYPE_ETHDEV,
			.op = RTE_EVENT_OP_NEW,
			.sched_type = sched_type,
			.queue_id = 0,
			.flow_id = 0,
			.mbuf = state->mbufs[i],
		};
	}
	return test_mbuf_event_enqueue(state, events, MAX_EVENTS);
}

static int
test_mbuf_event_dequeued(struct test_mbuf_event_state *state, const struct rte_event *event)
{
	int index;

	RTE_TEST_ASSERT(event->event_type == RTE_EVENT_TYPE_ETHDEV,
		"Dequeue returned a non-mbuf event");
	index = test_mbuf_event_index(state, event->mbuf);
	RTE_TEST_ASSERT(index >= 0 && state->queued[index], "Unexpected event payload");
	state->queued[index] = false;
	return 0;
}

static int
test_mbuf_event_dequeue(struct test_mbuf_event_state *state, struct rte_event *event,
	uint8_t sched_type, uint8_t *owner)
{
	uint64_t start = rte_get_timer_cycles();
	uint8_t ports = sched_type == RTE_SCHED_TYPE_ATOMIC ? 2 : 1, port;
	uint16_t n = 0;
	int ret;

	do {
		for (port = 0; port < ports; port++) {
			n = rte_event_dequeue_burst(evdev, port, event, 1, 0);
			if (n)
				break;
		}
		if (n)
			break;
		if ((rte_get_timer_cycles() - start) > rte_get_timer_hz())
			break;
		rte_pause();
	} while (1);
	if (!n) {
		DPAA2_EVENTDEV_ERR("Mbuf event dequeue timed out");
		return -ETIMEDOUT;
	}
	if (owner)
		*owner = port;
	ret = test_mbuf_event_dequeued(state, event);
	if (ret)
		return ret;
	RTE_TEST_ASSERT(event->sched_type == sched_type && event->queue_id == 0,
		"Event scheduling metadata changed");
	return 0;
}

static void
test_mbuf_event_stop_flush(uint8_t dev_id __rte_unused, struct rte_event event, void *arg)
{
	struct test_mbuf_event_state *state = arg;
	int index = event.event_type == RTE_EVENT_TYPE_ETHDEV ?
		test_mbuf_event_index(state, event.mbuf) : -1;

	if (index < 0 || !state->queued[index]) {
		DPAA2_EVENTDEV_ERR("Unexpected payload in mbuf event stop flush");
		state->error = -EIO;
		return;
	}
	state->queued[index] = false;
	if (*dpaa2_seqn(event.mbuf) & DPAA2_ENQUEUE_FLAG_ORP) {
		DPAA2_EVENTDEV_ERR("Mbuf event stop flush did not complete the ORP sequence");
		state->error = -EIO;
		return;
	}
	rte_pktmbuf_free(event.mbuf);
	state->mbufs[index] = NULL;
	state->flushed++;
}

static int
test_mbuf_event_cleanup(struct test_mbuf_event_state *state, bool ordered)
{
	struct dpaa2_eventdev *priv = rte_eventdevs[evdev].data->dev_private;
	int ret, stop_ret = 0, result = 0;
	uint16_t i;
	struct rte_event event;

	if (ordered) {
		ret = eventdev_link_consumers(0);
		if (ret)
			result = ret;
		for (i = 0; i < MAX_EVENTS; i++) {
			if (!state->mbufs[i] || state->queued[i] ||
				!(*dpaa2_seqn(state->mbufs[i]) & DPAA2_ENQUEUE_FLAG_ORP))
				continue;
			/* Parallel forwarding retains the tuple for the driver's stop drain. */
			event = (struct rte_event) {
				.event_type = RTE_EVENT_TYPE_ETHDEV,
				.op = RTE_EVENT_OP_FORWARD,
				.sched_type = RTE_SCHED_TYPE_PARALLEL,
				.queue_id = 0,
				.mbuf = state->mbufs[i],
			};
			ret = test_mbuf_event_enqueue(state, &event, 1);
			if (!result && ret)
				result = ret;
		}
	}
	rte_event_dev_stop(evdev);
	if (priv->drain_pending || state->error) {
		DPAA2_EVENTDEV_ERR("Mbuf event selftest stop/drain did not complete");
		stop_ret = state->error ? state->error : -EIO;
		mbuf_event_cleanup_pending = true;
	}
	ret = rte_event_dev_stop_flush_callback_register(evdev, NULL, NULL);
	if (ret) {
		DPAA2_EVENTDEV_ERR("Mbuf event flush callback removal failed: %d", ret);
		if (!stop_ret)
			stop_ret = ret;
		mbuf_event_cleanup_pending = true;
	}
	if (!result)
		result = stop_ret;
	for (i = 0; i < MAX_EVENTS; i++) {
		if (!stop_ret && state->mbufs[i] && !state->queued[i] &&
			!(*dpaa2_seqn(state->mbufs[i]) & DPAA2_ENQUEUE_FLAG_ORP)) {
			rte_pktmbuf_free(state->mbufs[i]);
			state->mbufs[i] = NULL;
		}
		if (state->mbufs[i]) {
			DPAA2_EVENTDEV_ERR("Retaining selftest after incomplete cleanup");
			mbuf_event_cleanup_pending = true;
			if (!result)
				result = -EIO;
		}
	}
	return result;
}

static int
test_dpci_orp_reorder_run(struct test_mbuf_event_state *state)
{
	struct rte_event source[MAX_EVENTS], shuffled[MAX_EVENTS], received;
	struct test_mbuf_event_payload *payload;
	uint32_t original_seqns[MAX_EVENTS];
	uint16_t base = 0, orpid = 0, id, sequence, i;
	int ret;

	ret = test_mbuf_event_inject(state, source, RTE_SCHED_TYPE_ORDERED, NULL);
	if (ret)
		return ret;
	for (i = 0; i < MAX_EVENTS; i++) {
		ret = test_mbuf_event_dequeue(state, &source[i], RTE_SCHED_TYPE_ORDERED, NULL);
		if (ret)
			return ret;
		payload = rte_pktmbuf_mtod(source[i].mbuf, struct test_mbuf_event_payload *);
		RTE_TEST_ASSERT_EQUAL(payload->index, i, "Source event order changed");
		original_seqns[i] = *dpaa2_seqn(source[i].mbuf);
		RTE_TEST_ASSERT(original_seqns[i] & DPAA2_ENQUEUE_FLAG_ORP,
			"Ordered dequeue did not save an OPR tuple in the mbuf");
		payload->original_seqn = original_seqns[i];
		DPAA2_SEQN_GET_ORP(original_seqns[i], id, sequence);
		if (!i) {
			base = sequence;
			orpid = id;
		}
		RTE_TEST_ASSERT(id == orpid && sequence == (base + i),
			"Source OPR sequence is not contiguous");
	}
	DPAA2_EVENTDEV_INFO("ORP %u: restoring %u sequences through event API in shuffled order",
		orpid, MAX_EVENTS);
	for (i = 0; i < MAX_EVENTS; i++) {
		shuffled[i] = source[test_mbuf_event_order[i]];
		shuffled[i].op = RTE_EVENT_OP_FORWARD;
	}
	ret = test_mbuf_event_enqueue(state, shuffled, MAX_EVENTS);
	if (ret)
		return ret;
	for (i = 0; i < MAX_EVENTS; i++) {
		ret = test_mbuf_event_dequeue(state, &received, RTE_SCHED_TYPE_ORDERED, NULL);
		if (ret)
			return ret;
		payload = rte_pktmbuf_mtod(received.mbuf, struct test_mbuf_event_payload *);
		RTE_TEST_ASSERT(payload->index == i && payload->original_seqn == original_seqns[i],
			"ORP output %u is not in original sequence order", i);
	}
	return 0;
}

static void
eventdev_mbuf_event_teardown(void)
{
	if (mbuf_event_cleanup_pending) {
		DPAA2_EVENTDEV_ERR("Retaining mbuf event test resources after incomplete cleanup");
		return;
	}
	eventdev_teardown();
}

static int
test_dpci_atomic_order_run(struct test_mbuf_event_state *state)
{
	struct rte_event events[MAX_EVENTS], received, competing;
	struct test_mbuf_event_payload *payload;
	uint32_t i;
	uint8_t owner = 0;
	uint64_t start;
	uint16_t n = 0;
	int ret, index;

	ret = test_mbuf_event_inject(state, events, RTE_SCHED_TYPE_ATOMIC, test_mbuf_event_order);
	if (ret)
		return ret;
	for (i = 0; i < MAX_EVENTS; i++) {
		ret = test_mbuf_event_dequeue(state, &received, RTE_SCHED_TYPE_ATOMIC, &owner);
		if (ret)
			return ret;
		payload = rte_pktmbuf_mtod(received.mbuf, struct test_mbuf_event_payload *);
		RTE_TEST_ASSERT(received.flow_id == 0 && payload->index == test_mbuf_event_order[i],
			"Atomic same-flow output changed the submission order at event %u", i);
		RTE_TEST_ASSERT(received.impl_opaque, "Atomic event has no held context");
		start = rte_get_timer_cycles();
		do {
			n = rte_event_dequeue_burst(evdev, owner ^ 1, &competing, 1, 0);
			if (n) {
				ret = test_mbuf_event_dequeued(state, &competing);
				if (ret)
					return ret;
				DPAA2_EVENTDEV_ERR("Atomic flow reached another port before context release");
				return -EIO;
			}
			if ((rte_get_timer_cycles() - start) > (rte_get_timer_hz() / 100))
				break;
			rte_pause();
		} while (1);
		received.op = RTE_EVENT_OP_RELEASE;
		RTE_TEST_ASSERT_EQUAL(rte_event_enqueue_burst(evdev, owner, &received, 1),
			1, "Atomic context release failed");
		index = test_mbuf_event_index(state, received.mbuf);
		rte_pktmbuf_free(received.mbuf);
		state->mbufs[index] = NULL;
	}
	return 0;
}

static int
test_dpci_mbuf_order(bool ordered)
{
	struct dpaa2_eventdev *priv = rte_eventdevs[evdev].data->dev_private;
	uint8_t sched_type = ordered ? RTE_SCHED_TYPE_ORDERED : RTE_SCHED_TYPE_ATOMIC;
	struct dpaa2_queue *txq = priv->evq_info[0].dpci_txqs[sched_type];
	struct dpaa2_queue *parallel = priv->evq_info[0].dpci_txqs[RTE_SCHED_TYPE_PARALLEL];
	/* Remain valid if an incomplete drain retains the registered callback. */
	static struct test_mbuf_event_state state;
	uint32_t ports, available, parallel_available = 0, mbuf_available;
	uint8_t required_ports = ordered ? 1 : 2, queue = 0;
	int ret, cleanup_ret;

	if (ordered) {
		DPAA2_EVENTDEV_INFO("ORP mbuf selftest requires unsupported software ORP stop recovery");
		return -ENOTSUP;
	}
	if (!txq || (ordered && !parallel)) {
		DPAA2_EVENTDEV_INFO("DPCI %s test requires %u Rx priorities on queue 0",
			ordered ? "ORP" : "atomic", ordered ? 3 : 2);
		return -ENOTSUP;
	}
	if (ordered) {
		ret = test_ordered_opr_config();
		if (ret)
			return ret;
	}
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
		RTE_EVENT_DEV_ATTR_PORT_COUNT, &ports), "Failed to query event ports");
	if (ports < required_ports)
		return -ENOTSUP;
	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(0), "Failed to unlink consumers");
	for (unsigned int i = 0; i < required_ports; i++)
		RTE_TEST_ASSERT_EQUAL(rte_event_port_link(evdev, i, &queue, NULL, 1),
			1, "Failed to link test queue to port %u", i);
	available = rte_mempool_avail_count(txq->event_ctx.env_pool);
	mbuf_available = rte_mempool_avail_count(eventdev_test_mempool);
	if (ordered)
		parallel_available = rte_mempool_avail_count(parallel->event_ctx.env_pool);
	memset(&state, 0, sizeof(state));
	ret = rte_event_dev_stop_flush_callback_register(evdev, test_mbuf_event_stop_flush, &state);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to register mbuf event cleanup callback");
	ret = ordered ? test_dpci_orp_reorder_run(&state) : test_dpci_atomic_order_run(&state);
	cleanup_ret = test_mbuf_event_cleanup(&state, ordered);
	if (!ret)
		ret = cleanup_ret;
	if (ret)
		return ret;
	RTE_TEST_ASSERT_EQUAL(rte_mempool_avail_count(txq->event_ctx.env_pool), available,
		"Test did not reclaim its event objects");
	RTE_TEST_ASSERT_EQUAL(rte_mempool_avail_count(eventdev_test_mempool), mbuf_available,
		"Test did not reclaim its mbufs");
	if (ordered) {
		RTE_TEST_ASSERT_EQUAL(state.flushed, MAX_EVENTS, "Stop did not reclaim all ORP payloads");
		RTE_TEST_ASSERT_EQUAL(rte_mempool_avail_count(parallel->event_ctx.env_pool),
			parallel_available, "ORP cleanup did not reclaim parallel event objects");
		return test_ordered_opr_config();
	}
	return 0;
}

static int
test_dpci_orp_reorder(void)
{
	return test_dpci_mbuf_order(true);
}

static int
test_dpci_atomic_order(void)
{
	return test_dpci_mbuf_order(false);
}

/*
 * Generate a prescribed number of events and spread them across available
 * queues. On dequeue, using single event port(port 0) verify the enqueued
 * event attributes
 */
static int
test_multi_queue_enq_single_port_deq(void)
{
	int ret;
	uint32_t dq_events;
	uint8_t port_id = 0;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(1),
		"Failed to configure the multi-queue consumer");
	ret = generate_random_events(MAX_EVENTS, &port_id, 1);
	if (ret)
		return ret;

	ret = consume_events(0 /* port */, MAX_EVENTS, &dq_events, NULL);
	if (ret)
		return ret;
	RTE_TEST_ASSERT_EQUAL(dq_events, MAX_EVENTS, "Single-port dequeue count mismatch");
	return 0;
}

static int
worker_multi_port_fn(void *arg)
{
	struct test_core_param *param = arg;
	struct rte_event ev;
	uint16_t valid_event;
	uint8_t port = param->port;
	uint64_t progress = rte_get_timer_cycles();
	int ret = 0;

	while (!rte_atomic_load_explicit(param->stop, rte_memory_order_relaxed) &&
		rte_atomic_load_explicit(param->total_events, rte_memory_order_relaxed) > 0) {
		if (rte_get_timer_cycles() - progress >= 10 * rte_get_timer_hz()) {
			dpaa2_evdev_err("Worker port %u dequeue timed out", port);
			ret = -ETIMEDOUT;
			break;
		}
		valid_event = rte_event_dequeue_burst(evdev, port, &ev, 1, 0);
		if (!valid_event)
			continue;

		progress = rte_get_timer_cycles();
		ret = validate_event(&ev);
		rte_pktmbuf_free(ev.mbuf);
		if (ret)
			break;
		if (rte_atomic_fetch_sub_explicit(param->total_events, 1,
			rte_memory_order_relaxed) <= 0) {
			dpaa2_evdev_err("Worker port %u received excess events", port);
			ret = -EIO;
			break;
		}
	}
	if (ret)
		rte_atomic_store_explicit(param->stop, true, rte_memory_order_relaxed);
	return ret;
}

static int
launch_workers_and_wait(uint32_t total_events, uint8_t nb_workers)
{
	struct test_core_param param[MAX_PORTS];
	unsigned int lcores[MAX_PORTS], lcore;
	uint8_t launched = 0, port;
	__rte_atomic int32_t remaining = total_events;
	__rte_atomic bool stop = false;
	int ret = 0, worker_ret;

	RTE_TEST_ASSERT(nb_workers && nb_workers <= MAX_PORTS,
		"Invalid worker count %u", nb_workers);
	RTE_LCORE_FOREACH_WORKER(lcore) {
		if (launched == nb_workers)
			break;
		param[launched] = (struct test_core_param){
			.total_events = &remaining,
			.stop = &stop,
			.port = launched,
		};
		ret = rte_eal_remote_launch(worker_multi_port_fn, &param[launched], lcore);
		if (ret) {
			dpaa2_evdev_err("Failed to launch worker %u: %d", lcore, ret);
			break;
		}
		lcores[launched++] = lcore;
	}
	if (!ret && launched != nb_workers) {
		dpaa2_evdev_err("Not enough worker lcores");
		ret = -ENODEV;
	}
	if (ret)
		rte_atomic_store_explicit(&stop, true, rte_memory_order_relaxed);
	/* Join every launched worker before its parameters leave scope. */
	for (port = 0; port < launched; port++) {
		worker_ret = rte_eal_wait_lcore(lcores[port]);
		if (!ret && worker_ret)
			ret = worker_ret;
	}
	if (ret)
		return ret;
	RTE_TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&remaining, rte_memory_order_relaxed),
		0, "Worker enqueue/dequeue count mismatch");
	for (port = 0; port < nb_workers; port++) {
		ret = check_excess_events(port);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * Generate a prescribed number of events and spread them across available
 * queues. Dequeue the events through multiple ports and verify the enqueued
 * event attributes
 */
static int
test_multi_queue_enq_multi_port_deq(void)
{
	const unsigned int total_events = MAX_EVENTS;
	uint32_t nr_ports, i;
	uint8_t port_ids[MAX_PORTS];
	int ret;

	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
				RTE_EVENT_DEV_ATTR_PORT_COUNT,
				&nr_ports), "Port count get failed");
	nr_ports = RTE_MIN(nr_ports, rte_lcore_count() - 1);

	if (!nr_ports) {
		dpaa2_evdev_err("%s: Not enough ports=%d or workers=%d",
				__func__, nr_ports, rte_lcore_count() - 1);
		return -ENOTSUP;
	}
	if (nr_ports > MAX_PORTS)
		nr_ports = MAX_PORTS;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(nr_ports),
		"Failed to configure worker ports");
	for (i = 0; i < nr_ports; i++)
		port_ids[i] = i;
	ret = generate_random_events(total_events, port_ids, nr_ports);
	if (ret)
		return ret;

	return launch_workers_and_wait(total_events, nr_ports);
}

static void
dpaa2_test_stop_flush_cb(uint8_t dev_id, struct rte_event event, void *arg)
{
	unsigned int *count = arg;

	RTE_SET_USED(dev_id);
	if (event.event_type == RTE_EVENT_TYPE_CPU)
		*count = *count + 1;
}

static int
test_event_object_pool(void)
{
	struct dpaa2_eventdev *priv = rte_eventdevs[evdev].data->dev_private;
	struct dpaa2_eventq *evq = &priv->evq_info[0];
	struct rte_mempool *pools[DPAA2_EVENT_DPCI_MAX_QUEUES];
	struct rte_event events[] = {
		{ .event_type = RTE_EVENT_TYPE_CPU, .op = RTE_EVENT_OP_NEW,
		  .sched_type = RTE_SCHED_TYPE_PARALLEL, .queue_id = 0 },
		{ .event_type = RTE_EVENT_TYPE_CPU, .op = RTE_EVENT_OP_NEW,
		  .sched_type = RTE_SCHED_TYPE_ATOMIC, .queue_id = 0 },
		{ .event_type = RTE_EVENT_TYPE_CPU, .op = RTE_EVENT_OP_NEW,
		  .sched_type = RTE_SCHED_TYPE_ORDERED, .queue_id = 0 },
	};
	struct rte_event received;
	static unsigned int count;
	uint64_t deadline;
	uint32_t i, j, round;
	uint16_t n;
	int ret;

	for (i = 0; i < RTE_DIM(events); i++) {
		if (!evq->dpci_txqs[events[i].sched_type]) {
			DPAA2_EVENTDEV_INFO("Pool selftest requires all three software scheduling types");
			return -ENOTSUP;
		}
		pools[i] = evq->dpci_txqs[events[i].sched_type]->event_ctx.env_pool;
		RTE_TEST_ASSERT_NOT_NULL(pools[i], "Missing event pool %u", i);
		RTE_TEST_ASSERT_EQUAL(pools[i], evq->dpci->rx_queue[i].event_ctx.env_pool,
			"Tx pool does not belong to destination Rx priority %u", i);
		for (j = 0; j < i; j++)
			RTE_TEST_ASSERT(pools[i] != pools[j], "Rx priorities share an event pool");
	}

	for (round = 0; round < 2; round++) {
		RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(0), "Failed to unlink queues");
		for (i = 0; i < RTE_DIM(pools); i++)
			RTE_TEST_ASSERT(rte_mempool_full(pools[i]), "Event pool was not reclaimed");
		for (i = 0; i < DPAA2_DPCI_EVENT_POOL_SIZE; i++) {
			for (j = 0; j < RTE_DIM(events); j++) {
				if (!j && i + 1 == DPAA2_DPCI_EVENT_POOL_SIZE)
					continue;
				RTE_TEST_ASSERT_EQUAL(rte_event_enqueue_burst(evdev, 0,
					&events[j], 1), 1, "Event injection failed for pool %u", j);
			}
		}
		RTE_TEST_ASSERT_EQUAL(rte_event_enqueue_burst(evdev, 0, events,
			RTE_DIM(events)), 1, "Pool exhaustion lost the accepted prefix");
		RTE_TEST_ASSERT_EQUAL(rte_event_enqueue_burst(evdev, 0, events, 1),
			0, "Enqueue exceeded pool capacity");

		RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(1), "Failed to relink queues");
		deadline = rte_get_timer_cycles() + rte_get_timer_hz();
		do {
			n = rte_event_dequeue_burst(evdev, 0, &received, 1, 0);
			if (n || rte_get_timer_cycles() >= deadline)
				break;
		} while (1);
		RTE_TEST_ASSERT_EQUAL(n, 1, "Pooled event dequeue timed out");
		RTE_TEST_ASSERT_EQUAL(rte_mempool_avail_count(pools[0]) +
			rte_mempool_avail_count(pools[1]) + rte_mempool_avail_count(pools[2]),
			1, "Dequeue did not return exactly one event object");
		received.op = RTE_EVENT_OP_RELEASE;
		RTE_TEST_ASSERT_EQUAL(rte_event_enqueue_burst(evdev, 0, &received, 1),
			1, "Pooled event release failed");

		count = 0;
		ret = rte_event_dev_stop_flush_callback_register(evdev,
			dpaa2_test_stop_flush_cb, &count);
		RTE_TEST_ASSERT_SUCCESS(ret, "Failed to register pool flush callback");
		rte_event_dev_stop(evdev);
		ret = rte_event_dev_stop_flush_callback_register(evdev, NULL, NULL);
		RTE_TEST_ASSERT_SUCCESS(ret, "Failed to unregister pool flush callback");
		RTE_TEST_ASSERT_EQUAL(count, 3U * DPAA2_DPCI_EVENT_POOL_SIZE - 1,
			"Stop lost pooled events");
		for (i = 0; i < RTE_DIM(pools); i++)
			RTE_TEST_ASSERT(rte_mempool_full(pools[i]), "Stop did not reclaim event pool");
		RTE_TEST_ASSERT_SUCCESS(rte_event_dev_start(evdev), "Pool restart failed");
	}
	return 0;
}

static int
test_multiprocess_stop_compat(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *ev_port = dev->data->ports[0];
	struct dpaa2_dpio_dev *dpio = ev_port->dpio_dev;
	struct rte_event event = {
		.event_type = RTE_EVENT_TYPE_CPU,
		.op = RTE_EVENT_OP_NEW,
		.sched_type = RTE_SCHED_TYPE_PARALLEL,
		.queue_id = 0,
		.u64 = UINT64_C(0x1234abcd),
	}, received = {0};
	uint64_t deadline;
	unsigned int count = 0;
	uint16_t got = 0;
	bool saved_multiprocess;
	int ret, cleanup_ret;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(1),
		"Failed to configure the restart consumer");
	got = rte_event_dequeue_burst(evdev, 0, &received, 1, 0);
	RTE_TEST_ASSERT_EQUAL(got, 0, "Unexpected event before stop/restart");
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_stop_flush_callback_register(evdev,
		dpaa2_test_stop_flush_cb, &count), "Failed to register restart callback");
	ret = rte_event_enqueue_burst(evdev, 0, &event, 1);
	if (ret != 1) {
		cleanup_ret = rte_event_dev_stop_flush_callback_register(evdev, NULL, NULL);
		RTE_TEST_ASSERT_SUCCESS(cleanup_ret, "Failed to unregister stop callback");
		RTE_TEST_ASSERT_EQUAL(ret, 1, "Failed to inject restart event");
	}
	saved_multiprocess = rte_atomic_exchange_explicit(&priv->multiprocess, true,
		rte_memory_order_acq_rel);
	rte_event_dev_stop(evdev);
	ret = rte_event_dev_start(evdev);
	if (!ret) {
		deadline = rte_get_timer_cycles() + rte_get_timer_hz();
		while (!got && rte_get_timer_cycles() < deadline)
			got = rte_event_dequeue_burst(evdev, 0, &received, 1, 0);
	}
	rte_atomic_store_explicit(&priv->multiprocess, saved_multiprocess,
		rte_memory_order_release);
	cleanup_ret = rte_event_dev_stop_flush_callback_register(evdev, NULL, NULL);
	RTE_TEST_ASSERT_SUCCESS(cleanup_ret, "Failed to unregister stop callback");
	RTE_TEST_ASSERT_SUCCESS(ret, "Event device restart failed");
	RTE_TEST_ASSERT_EQUAL(count, 0, "Stop invoked the registered callback");
	RTE_TEST_ASSERT_EQUAL(got, 1, "Stop/restart lost the queued event");
	RTE_TEST_ASSERT_EQUAL(received.u64, event.u64, "Restart payload changed");
	RTE_TEST_ASSERT_EQUAL(ev_port->dpio_dev, dpio, "Stop/restart changed the DPIO");
	return 0;
}

static void
dpaa2_test_stop_mbuf_cb(uint8_t dev_id, struct rte_event event, void *arg)
{
	unsigned int *count = arg;

	RTE_SET_USED(dev_id);
	rte_pktmbuf_free(event.mbuf);
	(*count)++;
}

static int
test_dev_stop_flush(void)
{
	unsigned int count = 0;
	uint8_t port_id = 0;
	int ret;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(1), "Failed to link flush consumer");
	ret = generate_random_events(MAX_EVENTS, &port_id, 1);
	if (ret)
		return ret;
	ret = rte_event_dev_stop_flush_callback_register(evdev, dpaa2_test_stop_mbuf_cb, &count);
	if (ret)
		return ret;
	rte_event_dev_stop(evdev);
	ret = rte_event_dev_stop_flush_callback_register(evdev, NULL, NULL);
	if (ret)
		return ret;
	RTE_TEST_ASSERT_EQUAL(count, MAX_EVENTS, "Stop flush lost queued events");
	RTE_TEST_ASSERT_EQUAL(rte_mempool_in_use_count(eventdev_test_mempool), 0,
		"Stop left mbufs checked out of the test pool");
	return 0;
}

static int
test_dev_stop_unlinked(void)
{
	struct rte_event event = {
		.event_type = RTE_EVENT_TYPE_CPU,
		.op = RTE_EVENT_OP_NEW,
		.queue_id = 0,
	};
	struct rte_event received;
	unsigned int count = 0, i;
	uint64_t deadline;
	uint16_t got;
	int ret, links;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(0), "Failed to unlink queues");
	for (i = 0; i < 32; i++) {
		event.sched_type = i & 1 ? RTE_SCHED_TYPE_ATOMIC : RTE_SCHED_TYPE_PARALLEL;
		event.u64 = i;
		RTE_TEST_ASSERT_EQUAL(rte_event_enqueue_burst(evdev, 0, &event, 1),
			1, "Unlinked queue injection failed");
	}
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_stop_flush_callback_register(evdev,
		dpaa2_test_stop_flush_cb, &count), "Failed to register unlinked flush callback");
	rte_event_dev_stop(evdev);
	ret = rte_event_dev_stop_flush_callback_register(evdev, NULL, NULL);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to unregister unlinked callback");
	RTE_TEST_ASSERT_EQUAL(count, 32, "Stop did not drain an unlinked channel");
	links = rte_event_port_link(evdev, 0, NULL, NULL, 0);
	RTE_TEST_ASSERT(links > 0, "Failed to relink after drain");
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_start(evdev), "Failed to restart after drain");
	deadline = rte_get_timer_cycles() + rte_get_timer_hz() / 100;
	do {
		got = rte_event_dequeue_burst(evdev, 0, &received, 1, 0);
		if (got || rte_get_timer_cycles() >= deadline)
			break;
	} while (1);
	RTE_TEST_ASSERT_EQUAL(got, 0, "Restart returned a stale drained event");
	return 0;
}

static int
test_dev_stop_after_quiesce(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct rte_event event = {
		.event_type = RTE_EVENT_TYPE_CPU,
		.op = RTE_EVENT_OP_NEW,
		.sched_type = RTE_SCHED_TYPE_PARALLEL,
		.queue_id = 0,
		.u64 = UINT64_C(0x12345678),
	}, received = {0};
	unsigned int count = 0, internal_count, public_count;
	bool core_started, quiesced, stopped, drained;
	uint16_t accepted, blocked_enq, blocked_deq, got;
	uint64_t deadline;
	int ret, enq_errno, deq_errno;

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(1), "Failed to link quiesce consumer");
	accepted = rte_event_enqueue_burst(evdev, 0, &event, 1);
	RTE_TEST_ASSERT_EQUAL(accepted, 1, "Failed to inject before internal quiesce");
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_stop_flush_callback_register(evdev,
		dpaa2_test_stop_flush_cb, &count), "Failed to register quiesce callback");
	dev->dev_ops->dev_stop(dev);
	internal_count = count;
	core_started = dev->data->dev_started;
	quiesced = priv->quiesced;
	drained = !priv->drain_pending && !priv->needs_drain;
	rte_errno = 0;
	blocked_enq = rte_event_enqueue_burst(evdev, 0, &event, 1);
	enq_errno = rte_errno;
	rte_errno = 0;
	blocked_deq = rte_event_dequeue_burst(evdev, 0, &received, 1, 0);
	deq_errno = rte_errno;
	rte_event_dev_stop(evdev);
	public_count = count;
	stopped = !dev->data->dev_started;
	ret = rte_event_dev_stop_flush_callback_register(evdev, NULL, NULL);
	RTE_TEST_ASSERT_SUCCESS(ret, "Failed to unregister quiesce callback");
	RTE_TEST_ASSERT(core_started && quiesced && drained, "Internal quiesce state is invalid");
	RTE_TEST_ASSERT(stopped, "Public stop did not complete the core transition");
	RTE_TEST_ASSERT_EQUAL(internal_count, 1, "Internal quiesce did not flush");
	RTE_TEST_ASSERT_EQUAL(public_count, internal_count, "Public stop repeated flush callbacks");
	RTE_TEST_ASSERT_EQUAL(blocked_enq, 0, "Internally quiesced device accepted an event");
	RTE_TEST_ASSERT_EQUAL(blocked_deq, 0, "Internally quiesced device dequeued an event");
	RTE_TEST_ASSERT_EQUAL(enq_errno, EBUSY, "Quiesced enqueue did not report EBUSY");
	RTE_TEST_ASSERT_EQUAL(deq_errno, EBUSY, "Quiesced dequeue did not report EBUSY");
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_start(evdev), "Restart after quiesce failed");
	RTE_TEST_ASSERT_EQUAL(rte_event_enqueue_burst(evdev, 0, &event, 1),
		1, "Restarted device did not accept an event");
	deadline = rte_get_timer_cycles() + rte_get_timer_hz();
	do {
		got = rte_event_dequeue_burst(evdev, 0, &received, 1, 0);
		if (got || rte_get_timer_cycles() >= deadline)
			break;
	} while (1);
	RTE_TEST_ASSERT_EQUAL(got, 1, "Restarted device did not dequeue an event");
	RTE_TEST_ASSERT_EQUAL(received.u64, event.u64, "Restart payload changed");
	return 0;
}

static int
test_dev_drain_failure_guards(void)
{
	struct rte_eventdev *dev = &rte_eventdevs[evdev];
	struct dpaa2_eventdev *priv = dev->data->dev_private;
	struct dpaa2_event_port *ev_port = dev->data->ports[0];
	struct dpaa2_dpio_dev *dpio = ev_port->dpio_dev;
	struct rte_event event = {0};
	struct rte_event_port_conf port_conf = dev->data->ports_cfg[0];
	struct rte_eth_dev_data eth_data = {0};
	struct rte_eth_dev eth_dev = { .data = &eth_data };
	bool saved_pending = priv->drain_pending;
	bool saved_needs = priv->needs_drain;
	bool saved_quiesced = priv->quiesced;
	uint16_t enqueued, dequeued;
	int enq_errno, deq_errno, start_ret, configure_ret, close_ret, port_ret, delete_ret;
	int restore_ret;

	priv->drain_pending = true;
	priv->needs_drain = true;
	priv->quiesced = true;
	rte_errno = 0;
	enqueued = rte_event_enqueue_burst(evdev, 0, &event, 1);
	enq_errno = rte_errno;
	rte_errno = 0;
	dequeued = rte_event_dequeue_burst(evdev, 0, &event, 1, 0);
	deq_errno = rte_errno;
	rte_event_dev_stop(evdev);
	start_ret = rte_event_dev_start(evdev);
	configure_ret = dev->dev_ops->dev_configure(dev);
	close_ret = rte_event_dev_close(evdev);
	port_ret = rte_event_port_setup(evdev, 0, &port_conf);
	delete_ret = dev->dev_ops->eth_rx_adapter_queue_del(dev, &eth_dev, -1);
	priv->drain_pending = saved_pending;
	priv->needs_drain = saved_needs;
	priv->quiesced = saved_quiesced;
	restore_ret = rte_event_dev_start(evdev);

	RTE_TEST_ASSERT_SUCCESS(restore_ret, "Failed to restore the simulated drain fixture");
	RTE_TEST_ASSERT_EQUAL(enqueued, 0, "Failed drain accepted an event");
	RTE_TEST_ASSERT_EQUAL(dequeued, 0, "Failed drain dequeued an event");
	RTE_TEST_ASSERT_EQUAL(enq_errno, EBUSY, "Failed-drain enqueue lost EBUSY");
	RTE_TEST_ASSERT_EQUAL(deq_errno, EBUSY, "Failed-drain dequeue lost EBUSY");
	RTE_TEST_ASSERT_EQUAL(start_ret, -EBUSY, "Failed drain allowed restart");
	RTE_TEST_ASSERT_EQUAL(configure_ret, -EBUSY, "Failed drain allowed configure");
	RTE_TEST_ASSERT_EQUAL(close_ret, -EBUSY, "Failed drain allowed close");
	RTE_TEST_ASSERT_EQUAL(port_ret, -EBUSY, "Failed drain allowed port setup");
	RTE_TEST_ASSERT_EQUAL(delete_ret, -EBUSY, "Failed drain allowed binding deletion");
	RTE_TEST_ASSERT(dev->data->ports[0] == ev_port && ev_port->dpio_dev == dpio,
		"Failed drain released the owned DPIO");
	return 0;
}

static int
validate_queue_to_port_single_link(uint32_t index, uint8_t port,
			struct rte_event *ev)
{
	RTE_SET_USED(index);
	RTE_TEST_ASSERT_EQUAL(port, ev->queue_id,
		"queue mismatch enq=%d deq =%d",
		port, ev->queue_id);
	return 0;
}

/*
 * Link queue x to port x and check correctness of link by checking
 * queue_id == x on dequeue on the specific port x
 */
static int
test_queue_to_port_single_link(void)
{
	int ret;
	uint32_t port_count, queue_count, nr_links, total_events, i;
	uint32_t dq_events, total_dqs = 0;
	uint8_t queue;

	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
				RTE_EVENT_DEV_ATTR_PORT_COUNT,
				&port_count), "Port count get failed");

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(0), "Failed to unlink queues");

	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
			    RTE_EVENT_DEV_ATTR_QUEUE_COUNT,
			    &queue_count), "Queue count get failed");

	nr_links = RTE_MIN(port_count, queue_count);
	RTE_TEST_ASSERT(nr_links, "No queue-to-port links available");
	total_events = RTE_MAX(1U, MAX_EVENTS / nr_links);

	for (i = 0; i < nr_links; i++) {
		queue = i;
		ret = rte_event_port_link(evdev, i, &queue, NULL, 1);
		RTE_TEST_ASSERT(ret == 1, "Failed to link queue to port %d", i);
	}

	/* Link queue x to port x and inject events to queue x through port x */
	for (i = 0; i < nr_links; i++) {
		queue = i;
		ret = inject_events(
			0x100 /*flow_id */,
			RTE_EVENT_TYPE_CPU /* event_type */,
			rte_rand() % 256 /* sub_event_type */,
			rte_rand() % (RTE_SCHED_TYPE_PARALLEL + 1),
			queue /* queue */,
			i /* port */,
			total_events /* events */);
		if (ret)
			return ret;
	}

	/* Verify the events generated from correct queue */
	for (i = 0; i < nr_links; i++) {
		ret = consume_events(i /* port */, total_events,
				&dq_events,
				validate_queue_to_port_single_link);
		if (ret)
			return ret;
		total_dqs += dq_events;
	}
	RTE_TEST_ASSERT_EQUAL(total_dqs, total_events * nr_links,
		"Queue-to-port dequeue count mismatch");

	return 0;
}

static int
validate_queue_to_port_multi_link(uint32_t index, uint8_t port,
			struct rte_event *ev)
{
	RTE_SET_USED(index);
	RTE_TEST_ASSERT_EQUAL(port, (ev->queue_id & 0x1),
		"queue mismatch enq=%d deq =%d",
		port, ev->queue_id);
	return 0;
}

/*
 * Link all even number of queues to port 0 and all odd number of queues to
 * port 1 and verify the link connection on dequeue
 */
static int
test_queue_to_port_multi_link(void)
{
	int ret;
	uint32_t nr_queues, nr_ports, queue, total_events, dq_events;
	uint32_t port0_events = 0, port1_events = 0;
	uint8_t port, even_count = 0, odd_count = 0;
	uint8_t even_queues[DPAA2_EVENT_MAX_QUEUES];
	uint8_t odd_queues[DPAA2_EVENT_MAX_QUEUES];

	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
				RTE_EVENT_DEV_ATTR_QUEUE_COUNT,
				&nr_queues), "Queue count get failed");
	RTE_TEST_ASSERT_SUCCESS(rte_event_dev_attr_get(evdev,
				RTE_EVENT_DEV_ATTR_PORT_COUNT,
				&nr_ports), "Port count get failed");

	if (nr_ports < 2 || nr_queues < 2) {
		dpaa2_evdev_err("%s: Need two ports and queues, ports=%u queues=%u",
			__func__, nr_ports, nr_queues);
		return -ENOTSUP;
	}
	RTE_TEST_ASSERT(nr_queues <= RTE_DIM(even_queues), "Too many event queues");

	RTE_TEST_ASSERT_SUCCESS(eventdev_link_consumers(0), "Failed to unlink queues");

	for (queue = 0; queue < nr_queues; queue++) {
		if (queue & 1)
			odd_queues[odd_count++] = queue;
		else
			even_queues[even_count++] = queue;
	}
	ret = rte_event_port_link(evdev, 0, even_queues, NULL, even_count);
	RTE_TEST_ASSERT_EQUAL(ret, even_count, "Failed to link all even queues");
	ret = rte_event_port_link(evdev, 1, odd_queues, NULL, odd_count);
	RTE_TEST_ASSERT_EQUAL(ret, odd_count, "Failed to link all odd queues");
	total_events = RTE_MAX(1U, MAX_EVENTS / nr_queues);

	/* Link all even number of queues to port0 and odd numbers to port 1*/
	for (queue = 0; queue < nr_queues; queue++) {
		port = queue & 0x1;
		ret = inject_events(
			0x100 /*flow_id */,
			RTE_EVENT_TYPE_CPU /* event_type */,
			rte_rand() % 256 /* sub_event_type */,
			rte_rand() % (RTE_SCHED_TYPE_PARALLEL + 1),
			queue /* queue */,
			port /* port */,
			total_events /* events */);
		if (ret)
			return ret;

		if (port == 0)
			port0_events += total_events;
		else
			port1_events += total_events;
	}

	dq_events = 0;
	ret = consume_events(0/* port */, port0_events, &dq_events,
			validate_queue_to_port_multi_link);
	if (ret)
		return ret;
	RTE_TEST_ASSERT(dq_events == port0_events,
		"dq_events(%d) != port0_events(%d)",
		dq_events, port0_events);

	dq_events = 0;
	ret = consume_events(1/* port */, port1_events, &dq_events,
			validate_queue_to_port_multi_link);
	if (ret)
		return ret;
	RTE_TEST_ASSERT(dq_events == port1_events,
		"dq_events(%d) != port1_events(%d)",
		dq_events, port1_events);

	return 0;
}

static void dpaa2_test_run(int (*setup)(void), void (*tdown)(void),
		int (*test)(void), const char *name)
{
	int ret;

	if (failed || mbuf_event_cleanup_pending)
		return;
	if (test_filter[0] && strcmp(test_filter, name))
		return;
	ret = setup();
	if (ret)
		DPAA2_EVENTDEV_INFO("Error setting up test %s: %d", name, ret);
	else
		ret = test();
	if (ret == -ENOTSUP) {
		unsupported++;
		DPAA2_EVENTDEV_INFO("%s Not supported", name);
	} else if (ret) {
		failed++;
		DPAA2_EVENTDEV_INFO("%s Failed: %d", name, ret);
	} else {
		passed++;
		DPAA2_EVENTDEV_INFO("%s Passed", name);
	}

	total++;
	tdown();
}

static int
test_filter_set(const char *key __rte_unused, const char *value, void *opaque __rte_unused)
{
	const char *name = value;
	size_t length;

	if (!value) {
		DPAA2_EVENTDEV_ERR("selftest requires all, orp, atomic, or an exact case name");
		return -EINVAL;
	}
	if (!strcmp(value, "orp"))
		name = "test_dpci_orp_reorder";
	else if (!strcmp(value, "atomic"))
		name = "test_dpci_atomic_order";
	else if (!strcmp(value, "all"))
		name = "";
	length = strlen(name);
	if (length >= sizeof(test_filter)) {
		DPAA2_EVENTDEV_ERR("Selftest case name is too long");
		return -EINVAL;
	}
	memcpy(test_filter, name, length + 1);
	return 0;
}

static int
test_filter_init(void)
{
	const struct rte_device *device = rte_eventdevs[evdev].device;
	struct rte_kvargs *kvargs;
	int ret;

	test_filter[0] = '\0';
	if (!device || !device->devargs || !device->devargs->args ||
		!device->devargs->args[0])
		return 0;
	kvargs = rte_kvargs_parse(device->devargs->args, NULL);
	if (!kvargs) {
		DPAA2_EVENTDEV_ERR("Cannot parse selftest arguments");
		return -EINVAL;
	}
	ret = rte_kvargs_process(kvargs, "selftest", test_filter_set, NULL);
	rte_kvargs_free(kvargs);
	return ret;
}

int
test_eventdev_dpaa2(void)
{
	struct dpaa2_eventdev *priv;
	uint32_t i;
	int ret, cleanup_ret;

	if (mbuf_event_cleanup_pending) {
		DPAA2_EVENTDEV_ERR("Previous mbuf event test cleanup failed; use a fresh process");
		return -EBUSY;
	}
	total = passed = failed = unsupported = 0;
	ret = testsuite_setup();
	if (ret)
		return ret;
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return test_secondary_process_evports();
	priv = rte_eventdevs[evdev].data->dev_private;
	if (rte_atomic_load_explicit(&priv->multiprocess, rte_memory_order_acquire)) {
		DPAA2_EVENTDEV_WARN("No primary instance without secondary users");
		return -ENOTSUP;
	}

	ret = test_filter_init();
	if (ret)
		goto cleanup;
	for (i = 0; i < priv->max_event_queues; i++) {
		if (!test_filter[0] &&
			(!priv->evq_info[i].dpci ||
			 !priv->evq_info[i].dpci_txqs[RTE_SCHED_TYPE_PARALLEL] ||
			 !priv->evq_info[i].dpci_txqs[RTE_SCHED_TYPE_ATOMIC] ||
			 !priv->evq_info[i].dpci_txqs[RTE_SCHED_TYPE_ORDERED])) {
			DPAA2_EVENTDEV_INFO("Full software selftests require all scheduling types on every queue");
			ret = -ENOTSUP;
			goto cleanup;
		}
	}

	DPAA2_TEST_RUN(eventdev_setup_pair, eventdev_mbuf_event_teardown,
			test_dpci_atomic_order);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_mbuf_event_teardown,
			test_dpci_orp_reorder);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_event_object_pool);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_port_capacity);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_dequeue_timeout_conversion);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_native_binding_guards);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_native_binding_owners);
	DPAA2_TEST_RUN(eventdev_setup_single_link_pair, eventdev_teardown,
			test_single_link_queue_limit);
	DPAA2_TEST_RUN(eventdev_setup_pair, eventdev_teardown,
			test_single_link_queue_reconfigure);
	DPAA2_TEST_RUN(eventdev_setup_serialized_port, eventdev_teardown,
			test_serialized_port_access);
	DPAA2_TEST_RUN(eventdev_setup_default_port, eventdev_teardown,
			test_default_port_access);
	DPAA2_TEST_RUN(eventdev_setup_pair, eventdev_teardown, test_port_dpio_ownership);
	DPAA2_TEST_RUN(eventdev_setup_reconfigure, eventdev_teardown,
			test_reconfigure_unsetup_port);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_unlink_failure_preserves_push);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_multiprocess_stop_compat);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_dev_stop_flush);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_dev_stop_unlinked);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_dev_stop_after_quiesce);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown, test_dev_drain_failure_guards);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_atomic_seq_metadata);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_event_queue_order_plans);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_ordered_seq_metadata);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_ordered_response_slots);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_event_priority_mapping);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_dpci_order_type_guard);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_ordered_opr_config);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_atomic_cpu_context);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_simple_enqdeq_atomic);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_simple_enqdeq_parallel);
	DPAA2_TEST_RUN(eventdev_setup_serialized_port, eventdev_teardown,
			test_simple_enqdeq_parallel);
	DPAA2_TEST_RUN(eventdev_setup, eventdev_teardown,
			test_multi_queue_enq_single_port_deq);
	DPAA2_TEST_RUN(eventdev_setup_workers, eventdev_teardown,
			test_multi_queue_enq_multi_port_deq);
	DPAA2_TEST_RUN(eventdev_setup_ports, eventdev_teardown,
			test_queue_to_port_single_link);
	DPAA2_TEST_RUN(eventdev_setup_pair, eventdev_teardown,
			test_queue_to_port_multi_link);

	DPAA2_EVENTDEV_INFO("Total tests   : %d", total);
	DPAA2_EVENTDEV_INFO("Passed        : %d", passed);
	DPAA2_EVENTDEV_INFO("Failed        : %d", failed);
	DPAA2_EVENTDEV_INFO("Not supported : %d", unsupported);

	ret = testsuite_teardown();

	if (failed)
		return -1;

	if (ret)
		return ret;
	if (!total) {
		DPAA2_EVENTDEV_ERR("No selftest matches '%s'", test_filter);
		return -EINVAL;
	}
	if (test_filter[0] && unsupported == total)
		return -ENOTSUP;
	return 0;

cleanup:
	cleanup_ret = testsuite_teardown();
	return cleanup_ret ? cleanup_ret : ret;
}
