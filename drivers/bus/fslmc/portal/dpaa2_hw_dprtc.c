/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright 2026 NXP
 *
 */

#include <unistd.h>
#include <stdio.h>
#include <sys/types.h>
#include <errno.h>

#include <eal_export.h>
#include <rte_eal.h>
#include <rte_malloc.h>
#include <dev_driver.h>

#include "private.h"
#include <fslmc_logs.h>
#include <mc/fsl_dprtc.h>
#include "portal/dpaa2_hw_pvt.h"

TAILQ_HEAD(dprtc_dev_list, dpaa2_dprtc_dev);
static struct dprtc_dev_list dprtc_dev_list
	= TAILQ_HEAD_INITIALIZER(dprtc_dev_list); /*!< DPRTC device list */

struct dpaa2_dprtc_dev *
dpaa2_alloc_dprtc_dev(void)
{
	struct dpaa2_dprtc_dev *dprtc_dev = NULL;
	uint16_t expected;

	/* Reserve an available DPRTC device. */
	TAILQ_FOREACH(dprtc_dev, &dprtc_dev_list, next) {
		expected = 0;
		if (rte_atomic_compare_exchange_strong_explicit(&dprtc_dev->in_use,
				&expected, 1, rte_memory_order_acquire,
				rte_memory_order_relaxed))
			break;
	}

	return dprtc_dev;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_dpaa2_dprtc_set_time)
int rte_dpaa2_dprtc_set_time(struct dpaa2_dprtc_dev *dprtc, uint64_t ns)
{
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		DPAA2_BUS_ERR("DPRTC time update is only supported in the primary process");
		return -ENOTSUP;
	}

	ret = dprtc_set_time(&dprtc->dprtc, CMD_PRI_LOW, dprtc->token, ns);
	if (ret)
		DPAA2_BUS_ERR("dprtc_set_time failed ret: %d", ret);

	return ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_dpaa2_dprtc_get_time)
int rte_dpaa2_dprtc_get_time(struct dpaa2_dprtc_dev *dprtc, uint64_t *ns)
{
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		DPAA2_BUS_ERR("DPRTC time read is only supported in the primary process");
		return -ENOTSUP;
	}

	ret = dprtc_get_time(&dprtc->dprtc, CMD_PRI_LOW, dprtc->token, ns);
	if (ret)
		DPAA2_BUS_ERR("dprtc_get_time failed ret: %d", ret);

	return ret;
}

void
dpaa2_free_dprtc_dev(struct dpaa2_dprtc_dev *dprtc)
{
	struct dpaa2_dprtc_dev *dprtc_dev = NULL;

	/* Release the DPRTC reservation without closing the device. */
	TAILQ_FOREACH(dprtc_dev, &dprtc_dev_list, next) {
		if (dprtc_dev == dprtc) {
			rte_atomic_store_explicit(&dprtc_dev->in_use, 0,
				rte_memory_order_release);
			return;
		}
	}
}

static int
dpaa2_create_dprtc_device(int vdev_fd __rte_unused,
	struct vfio_device_info *obj_info __rte_unused,
	struct rte_dpaa2_device *obj)
{
	struct dpaa2_dprtc_dev *dprtc_dev;
	struct dprtc_attr attr;
	int ret = 0, close_ret, dprtc_id = obj->object_id;

	/* Allocate DPAA2 dprtc handle */
	dprtc_dev = rte_zmalloc(NULL, sizeof(struct dpaa2_dprtc_dev), 0);
	if (!dprtc_dev) {
		DPAA2_BUS_ERR("Memory allocation failed for DPRTC Device");
		return -ENOMEM;
	}

	/* Open the dprtc object */
	dprtc_dev->dprtc.regs = dpaa2_get_mcp_ptr(MC_PORTAL_INDEX);
	ret = dprtc_open(&dprtc_dev->dprtc, CMD_PRI_LOW, dprtc_id,
			&dprtc_dev->token);
	if (ret) {
		DPAA2_BUS_ERR("Unable to open dprtc object: err(%d)", ret);
		goto init_err;
	}

	ret = dprtc_get_attributes(&dprtc_dev->dprtc, CMD_PRI_LOW,
			dprtc_dev->token, &attr);
	if (ret) {
		DPAA2_BUS_ERR("Unable to get dprtc attr: err(%d)", ret);
		goto close_dprtc;
	}

	dprtc_dev->dprtc_id = dprtc_id;

	TAILQ_INSERT_TAIL(&dprtc_dev_list, dprtc_dev, next);

	return 0;

close_dprtc:
	close_ret = dprtc_close(&dprtc_dev->dprtc, CMD_PRI_LOW, dprtc_dev->token);
	if (close_ret) {
		DPAA2_BUS_ERR("Unable to close dprtc object %d: err(%d)",
			dprtc_id, close_ret);
	}
init_err:
	rte_free(dprtc_dev);

	return ret;
}

static void
dpaa2_close_dprtc_device(int object_id)
{
	struct dpaa2_dprtc_dev *dprtc_dev;
	int ret;

	TAILQ_FOREACH(dprtc_dev, &dprtc_dev_list, next) {
		if (dprtc_dev->dprtc_id != (uint32_t)object_id)
			continue;

		ret = dprtc_close(&dprtc_dev->dprtc, CMD_PRI_LOW, dprtc_dev->token);
		if (ret) {
			DPAA2_BUS_ERR("Unable to close dprtc object %d: err(%d)",
				object_id, ret);
		}
		TAILQ_REMOVE(&dprtc_dev_list, dprtc_dev, next);
		rte_free(dprtc_dev);
		return;
	}
}

static struct rte_dpaa2_object rte_dpaa2_dprtc_obj = {
	.dev_type = DPAA2_DPRTC,
	.create = dpaa2_create_dprtc_device,
	.close = dpaa2_close_dprtc_device,
};

RTE_PMD_REGISTER_DPAA2_OBJECT(dprtc, rte_dpaa2_dprtc_obj);
