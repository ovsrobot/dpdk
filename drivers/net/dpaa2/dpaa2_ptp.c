/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2019, 2023-2026 NXP
 */

#include <sys/queue.h>
#include <stdio.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>

#include <ethdev_driver.h>
#include <rte_log.h>
#include <rte_eth_ctrl.h>
#include <rte_malloc.h>
#include <rte_time.h>

#include <bus_fslmc_driver.h>

#include <dpaa2_ethdev.h>
#include <dpaa2_pmd_logs.h>

int dpaa2_timesync_enable(struct rte_eth_dev *dev __rte_unused)
{
	return 0;
}

int dpaa2_timesync_disable(struct rte_eth_dev *dev __rte_unused)
{
	return 0;
}

int dpaa2_timesync_read_time(struct rte_eth_dev *dev,
	struct timespec *timestamp)
{
	uint64_t ns;
	int ret = 0;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	if (!priv->rtc_handle)
		return -ENODEV;

	ret = rte_dpaa2_dprtc_get_time(priv->rtc_handle, &ns);
	if (ret) {
		DPAA2_PMD_ERR("dprtc_get_time failed ret: %d", ret);
		return ret;
	}

	*timestamp = rte_ns_to_timespec(ns);

	return 0;
}

int dpaa2_timesync_write_time(struct rte_eth_dev *dev,
	const struct timespec *ts)
{
	uint64_t ns;
	int ret = 0;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	if (!priv->rtc_handle)
		return -ENODEV;

	ns = rte_timespec_to_ns(ts);
	ret = rte_dpaa2_dprtc_set_time(priv->rtc_handle, ns);
	if (ret) {
		DPAA2_PMD_ERR("Failed(%d) to set rtc", ret);
		return ret;
	}

	return 0;
}

int dpaa2_timesync_adjust_time(struct rte_eth_dev *dev, int64_t delta)
{
	uint64_t ns;
	int ret = 0;
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	if (!priv->rtc_handle)
		return -ENODEV;

	ret = rte_dpaa2_dprtc_get_time(priv->rtc_handle, &ns);
	if (ret) {
		DPAA2_PMD_ERR("Failed(%d) to get rtc", ret);
		return ret;
	}

	ns += delta;

	ret = rte_dpaa2_dprtc_set_time(priv->rtc_handle, ns);
	if (ret) {
		DPAA2_PMD_ERR("Failed(%d) to set rtc", ret);
		return ret;
	}

	return 0;
}

int dpaa2_timesync_read_tx_timestamp(struct rte_eth_dev *dev,
						struct timespec *timestamp)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;

	if (priv->next_tx_conf_queue) {
		while (!priv->tx_timestamp)
			dpaa2_dev_tx_conf(priv->next_tx_conf_queue);
	} else {
		return -1;
	}
	*timestamp = rte_ns_to_timespec(priv->tx_timestamp);

	return 0;
}

int dpaa2_timesync_read_rx_timestamp(struct rte_eth_dev *dev,
						struct timespec *timestamp,
						uint32_t flags __rte_unused)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	*timestamp = rte_ns_to_timespec(priv->rx_timestamp);
	return 0;
}
