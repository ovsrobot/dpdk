/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright 2017, 2020, 2023, 2026 NXP
 *
 */

#include <unistd.h>
#include <stdio.h>
#include <sys/types.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <errno.h>

#include <eal_export.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>
#include <rte_string_fns.h>
#include <rte_cycles.h>
#include <rte_kvargs.h>
#include <dev_driver.h>
#include <ethdev_driver.h>

#include <fslmc_logs.h>
#include <bus_fslmc_driver.h>
#include <mc/fsl_dpci.h>
#include "portal/dpaa2_hw_pvt.h"
#include "portal/dpaa2_hw_dpio.h"

TAILQ_HEAD(dpci_dev_list, dpaa2_dpci_dev);
static struct dpci_dev_list dpci_dev_list
	= TAILQ_HEAD_INITIALIZER(dpci_dev_list); /*!< DPCI device list */

static struct dpaa2_dpci_dev *get_dpci_from_id(uint32_t dpci_id)
{
	struct dpaa2_dpci_dev *dpci_dev = NULL;

	/* Get DPCI dev handle from list using index */
	TAILQ_FOREACH(dpci_dev, &dpci_dev_list, next) {
		if (dpci_dev->dpci_id == dpci_id)
			break;
	}

	return dpci_dev;
}

static int
dpaa2_create_dpci_device(int vdev_fd __rte_unused,
	struct vfio_device_info *obj_info __rte_unused,
	struct rte_dpaa2_device *obj)
{
	struct dpaa2_dpci_dev *dpci_node;
	struct dpci_attr attr;
	struct dpci_peer_attr peer_attr;
	struct dpci_rx_queue_cfg rx_queue_cfg;
	struct dpci_rx_queue_attr rx_attr;
	struct dpci_tx_queue_attr tx_attr;
	uint32_t tx_fqids[DPCI_PRIO_NUM];
	int ret, i, dpci_id = obj->object_id, err;
	struct dpaa2_queue *rxq;

	memset(&attr, 0, sizeof(struct dpci_attr));
	memset(&peer_attr, 0, sizeof(struct dpci_peer_attr));

	/* Allocate DPAA2 dpci handle */
	dpci_node = rte_zmalloc(NULL, sizeof(struct dpaa2_dpci_dev), 0);
	if (!dpci_node) {
		DPAA2_BUS_ERR("Memory allocation failed for DPCI Device");
		return -ENOMEM;
	}

	/* Open the dpci object */
	dpci_node->dpci.regs = dpaa2_get_mcp_ptr(MC_PORTAL_INDEX);
	ret = dpci_open(&dpci_node->dpci, CMD_PRI_LOW, dpci_id, &dpci_node->token);
	if (ret) {
		DPAA2_BUS_ERR("Resource alloc failure with err code: %d", ret);
		goto open_err;
	}

	/* Get the device attributes */
	ret = dpci_get_attributes(&dpci_node->dpci,
		CMD_PRI_LOW, dpci_node->token, &attr);
	if (ret) {
		DPAA2_BUS_ERR("Reading device failed with err code: %d", ret);
		goto open_err;
	} else {
		if (dpci_id != attr.id) {
			DPAA2_BUS_ERR("DPCI.%d returned unexpected ID %d", dpci_id, attr.id);
			ret = -EINVAL;
			goto open_err;
		}
		if (!attr.num_of_priorities || attr.num_of_priorities > DPCI_PRIO_NUM) {
			DPAA2_BUS_ERR("DPCI.%d invalid Rx priority count %u",
				dpci_id, attr.num_of_priorities);
			ret = -EINVAL;
			goto open_err;
		}
		dpci_node->dpci_id = attr.id;
		dpci_node->rx_queue_num = attr.num_of_priorities;
	}
	dpci_node->svr_family = rte_fslmc_get_svr_family(obj->bus_info->svr);

	if (dpci_node->rx_queue_num) {
		dpci_node->rx_queue = rte_zmalloc(NULL,
			sizeof(struct dpaa2_queue) * dpci_node->rx_queue_num, 0);
		if (!dpci_node->rx_queue) {
			DPAA2_BUS_ERR("DPCI.%d alloc rxq failed!", dpci_id);
			ret = -ENOMEM;
			goto open_err;
		}
	}

	for (i = 0; i < dpci_node->rx_queue_num; i++) {
		rxq = &dpci_node->rx_queue[i];
		ret = dpaa2_queue_storage_alloc(rxq, 1);
		if (ret) {
			DPAA2_BUS_ERR("DPCI.%d Rx queue%d storage allocation failed: %d",
				dpci_id, i, ret);
			goto queue_err;
		}

		memset(&rx_queue_cfg, 0, sizeof(struct dpci_rx_queue_cfg));
		rx_queue_cfg.options = DPCI_QUEUE_OPT_DEST | DPCI_QUEUE_OPT_USER_CTX;
		rx_queue_cfg.user_ctx = (uint64_t)&dpci_node->rx_queue[i];
		rx_queue_cfg.dest_cfg.dest_type = DPCI_DEST_NONE;
		ret = dpci_set_rx_queue(&dpci_node->dpci, CMD_PRI_LOW,
			dpci_node->token, i, &rx_queue_cfg);
		if (ret) {
			DPAA2_BUS_ERR("Setting Rx queue failed with err code: %d", ret);
			goto queue_err;
		}

		ret = dpci_get_rx_queue(&dpci_node->dpci, CMD_PRI_LOW,
			dpci_node->token, i, &rx_attr);
		if (ret) {
			DPAA2_BUS_ERR("Rx queue fetch failed with err code: %d", ret);
			goto queue_err;
		}
		dpci_node->rx_queue[i].fqid = rx_attr.fqid;
	}

	/* Enable the device */
	ret = dpci_enable(&dpci_node->dpci, CMD_PRI_LOW, dpci_node->token);
	if (ret) {
		DPAA2_BUS_ERR("Enabling device failed with err code: %d", ret);
		goto enable_err;
	}

	ret = dpci_get_peer_attributes(&dpci_node->dpci,
		CMD_PRI_LOW, dpci_node->token, &peer_attr);
	if (ret) {
		DPAA2_BUS_ERR("Getting peer failed with err code: %d", ret);
		goto enable_err;
	} else if (peer_attr.peer_id < 0) {
		DPAA2_BUS_INFO("DPCI.%d has no peer, self connected.", dpci_node->dpci_id);
		/** Connect to self.*/
		dpci_node->peer_id = dpci_node->dpci_id;
		dpci_node->tx_queue_num = dpci_node->rx_queue_num;
	} else {
		dpci_node->peer_id = peer_attr.peer_id;
		/* Some MC versions report the local priority count as the peer's. */
		for (i = 0; i < DPCI_PRIO_NUM; i++) {
			ret = dpci_get_tx_queue(&dpci_node->dpci, CMD_PRI_LOW,
				dpci_node->token, i, &tx_attr);
			if (ret) {
				DPAA2_BUS_ERR("DPCI.%d Tx queue%d fetch failed: %d",
					dpci_id, i, ret);
				goto enable_err;
			}
			if (tx_attr.fqid == DPCI_FQID_NOT_VALID)
				break;
			tx_fqids[i] = tx_attr.fqid;
			dpci_node->tx_queue_num++;
		}
		if (!dpci_node->tx_queue_num) {
			DPAA2_BUS_ERR("DPCI.%d peer %u has no usable Tx queues",
				dpci_id, dpci_node->peer_id);
			ret = -ENODEV;
			goto enable_err;
		}
	}

	if (dpci_node->tx_queue_num) {
		dpci_node->tx_queue = rte_zmalloc(NULL,
			sizeof(struct dpaa2_queue) * dpci_node->tx_queue_num, 0);
		if (!dpci_node->tx_queue) {
			DPAA2_BUS_ERR("DPCI.%d alloc txq failed!", dpci_id);
			ret = -ENOMEM;
			goto enable_err;
		}
	}

	for (i = 0; i < dpci_node->tx_queue_num; i++) {
		if (dpci_node->peer_id != dpci_node->dpci_id)
			dpci_node->tx_queue[i].fqid = tx_fqids[i];
		else
			dpci_node->tx_queue[i].fqid = dpci_node->rx_queue[i].fqid;
	}

	rte_atomic_store_explicit(&dpci_node->in_use, 0, rte_memory_order_relaxed);

	TAILQ_INSERT_TAIL(&dpci_dev_list, dpci_node, next);

	return 0;

enable_err:
	if (dpci_node->tx_queue)
		rte_free(dpci_node->tx_queue);
	err = dpci_disable(&dpci_node->dpci, CMD_PRI_LOW, dpci_node->token);
	if (err) {
		DPAA2_BUS_ERR("Failed(%d) to disable dpci.%d in error rollback",
			err, dpci_node->dpci_id);
	}
queue_err:
	for (i = 0; i < dpci_node->rx_queue_num; i++) {
		rxq = &dpci_node->rx_queue[i];
		dpaa2_queue_storage_free(rxq, 1);
	}
	if (dpci_node->rx_queue)
		rte_free(dpci_node->rx_queue);
open_err:
	err = dpci_close(&dpci_node->dpci, CMD_PRI_LOW, dpci_node->token);
	if (err) {
		DPAA2_BUS_ERR("Failed(%d) to close dpci.%d in error rollback",
			err, dpci_node->dpci_id);
	}

	rte_free(dpci_node);

	return ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_dpaa2_alloc_dpci_dev)
struct dpaa2_dpci_dev *rte_dpaa2_alloc_dpci_dev(void)
{
	struct dpaa2_dpci_dev *dpci_dev = NULL;
	uint16_t expected;

	/* Get DPCI dev handle from list using index */
	TAILQ_FOREACH(dpci_dev, &dpci_dev_list, next) {
		expected = 0;
		if (rte_atomic_compare_exchange_strong_explicit(&dpci_dev->in_use,
			&expected, 1, rte_memory_order_acquire,
			rte_memory_order_relaxed))
			break;
	}

	return dpci_dev;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_dpaa2_free_dpci_dev)
void rte_dpaa2_free_dpci_dev(struct dpaa2_dpci_dev *dpci)
{
	struct dpaa2_dpci_dev *dpci_dev = NULL;
	uint16_t i;

	/* Match DPCI handle and mark it free */
	TAILQ_FOREACH(dpci_dev, &dpci_dev_list, next) {
		if (dpci_dev != dpci)
			continue;
		if (dpci_dev->opr_queue_mask || dpci_dev->opr_restore_pending) {
			DPAA2_BUS_ERR("DPCI.%d OPR cleanup is still pending", dpci_dev->dpci_id);
			return;
		}
		for (i = 0; i < dpci_dev->rx_queue_num; i++) {
			if (dpci_dev->rx_queue[i].event_ctx.attached) {
				DPAA2_BUS_ERR("DPCI.%d Rx queue%d is still attached",
					dpci_dev->dpci_id, i);
				return;
			}
		}
		rte_atomic_fetch_sub_explicit(&dpci_dev->in_use, 1,
			rte_memory_order_acq_rel);
		return;
	}
}

static void
dpaa2_close_dpci_device(int object_id)
{
	struct dpaa2_dpci_dev *dpci_dev = NULL;
	struct dpaa2_queue *rxq;
	uint16_t i;
	int ret;

	dpci_dev = get_dpci_from_id((uint32_t)object_id);
	if (!dpci_dev) {
		DPAA2_BUS_ERR("dpci.%d was not created?", object_id);
		return;
	}

	if (rte_atomic_load_explicit(&dpci_dev->in_use, rte_memory_order_relaxed)) {
		DPAA2_BUS_ERR("DPCI.%u is still owned", dpci_dev->dpci_id);
		return;
	}
	ret = dpci_disable(&dpci_dev->dpci, CMD_PRI_LOW, dpci_dev->token);
	if (ret) {
		DPAA2_BUS_ERR("Failed(%d) to disable dpci.%d", ret, dpci_dev->dpci_id);
		return;
	}
	for (i = 0; i < dpci_dev->rx_queue_num; i++) {
		rxq = &dpci_dev->rx_queue[i];
		dpaa2_queue_storage_free(rxq, 1);
	}
	rte_free(dpci_dev->rx_queue);
	rte_free(dpci_dev->tx_queue);
	ret = dpci_close(&dpci_dev->dpci, CMD_PRI_LOW, dpci_dev->token);
	if (ret)
		DPAA2_BUS_ERR("Failed(%d) to close dpci.%d", ret, dpci_dev->dpci_id);
	TAILQ_REMOVE(&dpci_dev_list, dpci_dev, next);
	rte_free(dpci_dev);
}

static int
dpaa2_dpci_restore(struct dpaa2_dpci_dev *dpci_dev)
{
	int ret;

	if (!dpci_dev->opr_restore_pending)
		return 0;
	ret = dpci_enable(&dpci_dev->dpci, CMD_PRI_LOW, dpci_dev->token);
	if (ret) {
		DPAA2_BUS_ERR("DPCI.%d restore after OPR configuration failed: %d",
			dpci_dev->dpci_id, ret);
		return ret;
	}
	dpci_dev->opr_restore_pending = false;
	return 0;
}

static int
dpaa2_dpci_set_opr(struct dpaa2_dpci_dev *dpci_dev, uint16_t index,
	enum dpaa2_queue_order_type order_type)
{
	struct opr_cfg ocfg = {0};
	bool create = order_type == DPAA2_QUEUE_LOOSE_ORP_ORDER ||
		order_type == DPAA2_QUEUE_STRICT_ORP_ORDER;
	int ret, restore_ret;

	/* Failed MC disable/enable commands may still change the device state. */
	dpci_dev->opr_restore_pending = true;
	ret = dpci_disable(&dpci_dev->dpci, CMD_PRI_LOW, dpci_dev->token);
	if (ret) {
		DPAA2_BUS_ERR("DPCI.%d disable before OPR configuration failed: %d",
			dpci_dev->dpci_id, ret);
	} else {
		if (create) {
			dpaa2_orp_config_helper(&ocfg,
				order_type == DPAA2_QUEUE_STRICT_ORP_ORDER, dpci_dev->svr_family);
		}
		ret = dpci_set_opr(&dpci_dev->dpci, CMD_PRI_LOW, dpci_dev->token,
			index, create ? OPR_OPT_CREATE : OPR_OPT_RETIRE, &ocfg);
		if (ret) {
			DPAA2_BUS_ERR("DPCI.%d Rx queue%u OPR %s failed: %d",
				dpci_dev->dpci_id, index, create ? "create" : "retire", ret);
		} else if (create) {
			dpci_dev->opr_queue_mask |= RTE_BIT32(index);
		} else {
			dpci_dev->opr_queue_mask &= ~RTE_BIT32(index);
		}
	}
	restore_ret = dpaa2_dpci_restore(dpci_dev);
	return ret ? ret : restore_ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_dpaa2_dpci_link_attach)
int
rte_dpaa2_dpci_link_attach(struct dpaa2_dpci_dev *dpci_dev,
	enum dpci_dest dest_type, uint32_t dest_id, uint8_t priority,
	dpaa2_eventq_cb *rx_cb, enum dpaa2_queue_order_type order_type,
	struct dpaa2_queue **txq)
{
	struct dpci_rx_queue_cfg rx_queue_cfg;
	uint16_t i;
	int ret, cleanup_ret;
	struct dpaa2_dpci_dev *peer_dpci;
	struct dpaa2_event_ctx *event_ctx = NULL;
	bool orp = order_type == DPAA2_QUEUE_LOOSE_ORP_ORDER ||
		order_type == DPAA2_QUEUE_STRICT_ORP_ORDER;

	if ((unsigned int)order_type > DPAA2_QUEUE_STRICT_ORP_ORDER) {
		DPAA2_BUS_ERR("DPCI.%u invalid queue order type %u",
			dpci_dev->dpci_id, (unsigned int)order_type);
		return -EINVAL;
	}
	if (!rx_cb) {
		DPAA2_BUS_ERR("DPCI.%d attach requires an Rx callback",
			dpci_dev->dpci_id);
		return -EINVAL;
	}

	ret = dpaa2_dpci_restore(dpci_dev);
	if (ret)
		return ret;

	memset(&rx_queue_cfg, 0, sizeof(struct dpci_rx_queue_cfg));
	if (dpci_dev->dpci_id == dpci_dev->peer_id) {
		peer_dpci = dpci_dev;
	} else {
		peer_dpci = get_dpci_from_id(dpci_dev->peer_id);
		if (!peer_dpci) {
			DPAA2_BUS_ERR("Get peer of DPCI.%d failed", dpci_dev->dpci_id);
			return -ENODEV;
		}
		if (peer_dpci->peer_id != dpci_dev->dpci_id ||
			peer_dpci->tx_queue_num != dpci_dev->rx_queue_num) {
			DPAA2_BUS_ERR("DPCI.%d peer %u has inconsistent queue mapping",
				dpci_dev->dpci_id, peer_dpci->dpci_id);
			return -EINVAL;
		}
	}

	/*Do settings to get the frame on a DPCON object*/
	rx_queue_cfg.options = DPCI_QUEUE_OPT_DEST |
		  DPCI_QUEUE_OPT_USER_CTX;
	if (order_type == DPAA2_QUEUE_HOLD_ACTIVE_ORDER) {
		rx_queue_cfg.options |= DPCI_QUEUE_OPT_HOLD_ACTIVE;
		rx_queue_cfg.order_preservation_en = true;
	}
	rx_queue_cfg.dest_cfg.dest_type = dest_type;
	rx_queue_cfg.dest_cfg.dest_id = dest_id;
	rx_queue_cfg.dest_cfg.priority = priority;

	for (i = 0; i < dpci_dev->rx_queue_num; i++) {
		if (!dpci_dev->rx_queue[i].event_ctx.attached &&
			!(dpci_dev->opr_queue_mask & RTE_BIT32(i))) {
			event_ctx = &dpci_dev->rx_queue[i].event_ctx;
			break;
		}
	}
	if (i >= dpci_dev->rx_queue_num || i >= peer_dpci->tx_queue_num) {
		DPAA2_BUS_ERR("DPCI.%d No queue pair available!", dpci_dev->dpci_id);
		return -EBUSY;
	}

	if (orp) {
		ret = dpaa2_dpci_set_opr(dpci_dev, i, order_type);
		if (ret)
			goto err_opr;
	}
	rx_queue_cfg.user_ctx = (uint64_t)event_ctx;
	ret = dpci_set_rx_queue(&dpci_dev->dpci, CMD_PRI_LOW,
		dpci_dev->token, i, &rx_queue_cfg);
	if (ret) {
		DPAA2_BUS_ERR("DPCI.%d Rx queue%d setup failed: err(%d)",
			dpci_dev->dpci_id, i, ret);
		goto err_opr;
	}
	event_ctx->order_type = order_type;
	event_ctx->cb = rx_cb;
	event_ctx->attached = true;

	/* The peer's Tx queue targets the local Rx queue configured above. */
	peer_dpci->tx_queue[i].event_ctx.env_pool = event_ctx->env_pool;
	if (txq)
		*txq = &peer_dpci->tx_queue[i];

	return 0;

err_opr:
	if (orp && (dpci_dev->opr_queue_mask & RTE_BIT32(i))) {
		cleanup_ret = dpaa2_dpci_set_opr(dpci_dev, i, DPAA2_QUEUE_NONE_ORDER);
		if (cleanup_ret) {
			DPAA2_BUS_ERR("DPCI.%d Rx queue%u OPR rollback failed: %d",
				dpci_dev->dpci_id, i, cleanup_ret);
		}
	}
	return ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_dpaa2_dpci_link_detach)
int
rte_dpaa2_dpci_link_detach(struct dpaa2_dpci_dev *dpci_dev)
{
	struct dpaa2_dpci_dev *peer_dpci = get_dpci_from_id(dpci_dev->peer_id);
	struct dpci_rx_queue_cfg cfg = {
		.options = DPCI_QUEUE_OPT_DEST | DPCI_QUEUE_OPT_USER_CTX |
			DPCI_QUEUE_OPT_HOLD_ACTIVE,
		.dest_cfg = { .dest_type = DPCI_DEST_NONE },
		.order_preservation_en = false,
	};
	uint16_t i;
	int ret;

	for (i = 0; i < dpci_dev->rx_queue_num; i++) {
		if (dpci_dev->rx_queue[i].event_ctx.attached) {
			cfg.user_ctx = (uint64_t)&dpci_dev->rx_queue[i];
			ret = dpci_set_rx_queue(&dpci_dev->dpci, CMD_PRI_LOW,
				dpci_dev->token, i, &cfg);
			if (ret) {
				DPAA2_BUS_ERR("DPCI.%d Rx queue%d detach failed: %d",
					dpci_dev->dpci_id, i, ret);
				return ret;
			}
			dpci_dev->rx_queue[i].event_ctx.attached = false;
			dpci_dev->rx_queue[i].event_ctx.order_type = DPAA2_QUEUE_NONE_ORDER;
			if (peer_dpci)
				peer_dpci->tx_queue[i].event_ctx.env_pool = NULL;
		}
		if (dpci_dev->opr_queue_mask & RTE_BIT32(i)) {
			ret = dpaa2_dpci_set_opr(dpci_dev, i, DPAA2_QUEUE_NONE_ORDER);
			if (ret)
				return ret;
		}
	}

	return dpaa2_dpci_restore(dpci_dev);
}

static struct rte_dpaa2_object rte_dpaa2_dpci_obj = {
	.dev_type = DPAA2_CI,
	.create = dpaa2_create_dpci_device,
	.close = dpaa2_close_dpci_device,
};

RTE_PMD_REGISTER_DPAA2_OBJECT(dpci, rte_dpaa2_dpci_obj);
