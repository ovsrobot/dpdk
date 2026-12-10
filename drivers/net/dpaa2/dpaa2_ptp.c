/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2019, 2023-2026 NXP
 */

#include <sys/queue.h>
#include <stdio.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>

#include <eal_export.h>
#include <ethdev_driver.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_log.h>
#include <rte_eth_ctrl.h>
#include <rte_malloc.h>
#include <rte_mbuf_dyn.h>
#include <rte_time.h>
#include <rte_stdatomic.h>

#include <dpaa2_ethdev.h>
#include <dpaa2_pmd_logs.h>
#include <dpaax_ptp.h>

static int
dpaa2_timesync_one_step_set(struct rte_eth_dev *dev, uint16_t offset, bool udp,
	bool enable, bool force_hw)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct fsl_mc_io *dpni = dev->process_private;
	struct dpaa2_dev_tm_sync *tm_sync = &priv->tm_sync;
	struct dpni_single_step_cfg cfg;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		DPAA2_PMD_ERR("Tx timesync control requires the primary process");
		return -ENOTSUP;
	}
	if (enable && !tm_sync->tx_tm_en && !force_hw) {
		rte_atomic_store_explicit(&tm_sync->tx_tm_offset, offset,
			rte_memory_order_release);
		rte_atomic_store_explicit(&tm_sync->tx_tm_udp, udp,
			rte_memory_order_release);
		tm_sync->tx_tm_mismatch_warned = false;
		return 0;
	}
	if (force_hw || tm_sync->tx_tm_en) {
		ret = dpaa2_dev_tx_conf_drain(dev);
		if (ret)
			return ret;
	}

	memset(&cfg, 0, sizeof(struct dpni_single_step_cfg));
	cfg.en = enable;
	cfg.ch_update = udp;
	cfg.offset = offset;
	cfg.peer_delay = 0;

	ret = dpni_set_single_step_cfg(dpni, CMD_PRI_LOW, priv->token, &cfg);
	if (ret) {
		DPAA2_PMD_ERR("%s one step timesync set failed(%d)", dev->data->name, ret);
		return ret;
	}

	if (enable) {
		rte_atomic_store_explicit(&tm_sync->tx_tm_offset, offset,
			rte_memory_order_release);
		rte_atomic_store_explicit(&tm_sync->tx_tm_udp, udp,
			rte_memory_order_release);
		tm_sync->tx_tm_mismatch_warned = false;
	}

	return 0;
}

int dpaa2_timesync_enable(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_dev_tm_sync *tm_sync = &priv->tm_sync;
	int ret;
	uint16_t offset;
	bool udp;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		DPAA2_PMD_ERR("Tx timesync control requires the primary process");
		return -ENOTSUP;
	}
	if (tm_sync->tx_tm_en)
		return 0;

	if (priv->tx_conf_type == DPAA2_TX_NO_CONF) {
		DPAA2_PMD_ERR("%s Unable to read TX timestamp", dev->data->name);
		return -ENOTSUP;
	}

	ret = rte_mbuf_dyn_rx_timestamp_register(&tm_sync->rx_ts_offset,
		&tm_sync->rx_ts_flag);
	if (ret) {
		ret = -rte_errno;
		DPAA2_PMD_ERR("Error to register timestamp field/flag: %d", ret);
		return ret;
	}

	offset = rte_atomic_load_explicit(&tm_sync->tx_tm_offset,
		rte_memory_order_acquire);
	udp = rte_atomic_load_explicit(&tm_sync->tx_tm_udp,
		rte_memory_order_acquire);
	ret = dpaa2_timesync_one_step_set(dev, offset, udp, true, true);
	if (ret)
		return ret;
	tm_sync->tx_tm_mismatch_warned = false;
	rte_atomic_store_explicit(&tm_sync->txq, NULL, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&tm_sync->tx_timestamp_valid, false, rte_memory_order_relaxed);
	if (!tm_sync->rx_tm_en)
		tm_sync->rx_timestamp_valid = false;
	tm_sync->rx_tm_en = true;
	tm_sync->tx_tm_en = true;

	if (rte_log_get_level(dpaa2_logtype_pmd) == RTE_LOG_DEBUG)
		tm_sync->debug_en = true;

	return 0;
}

int dpaa2_timesync_disable(struct rte_eth_dev *dev)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_dev_tm_sync *tm_sync = &priv->tm_sync;
	int ret;

	if (tm_sync->tx_tm_en && rte_eal_process_type() != RTE_PROC_PRIMARY) {
		DPAA2_PMD_ERR("Tx timesync disable requires the primary process");
		return -ENOTSUP;
	}
	if (!tm_sync->tx_tm_en)
		return 0;

	ret = dpaa2_timesync_one_step_set(dev, 0, false, false, true);
	if (ret)
		return ret;

	tm_sync->tx_tm_en = false;
	tm_sync->tx_tm_mismatch_warned = false;
	tm_sync->rx_tm_en = !!(dev->data->dev_conf.rxmode.offloads &
		RTE_ETH_RX_OFFLOAD_TIMESTAMP);
	if (!tm_sync->rx_tm_en)
		tm_sync->rx_timestamp_valid = false;
	rte_atomic_store_explicit(&tm_sync->txq, NULL, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&tm_sync->tx_timestamp_valid, false, rte_memory_order_relaxed);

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
	dpaa2_timestamp_debug(&priv->tm_sync, __func__, ns);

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
	dpaa2_timestamp_debug(&priv->tm_sync, "adjust delata", delta);
	dpaa2_timestamp_debug(&priv->tm_sync, "adjust absolute", ns);

	return 0;
}

static bool
dpaa2_timesync_take_tx_timestamp(struct dpaa2_dev_tm_sync *tm_sync, uint64_t *ts)
{
	bool valid;

	rte_spinlock_lock(&tm_sync->tx_timestamp_lock);
	valid = rte_atomic_load_explicit(&tm_sync->tx_timestamp_valid,
		rte_memory_order_relaxed);
	if (valid) {
		*ts = tm_sync->tx_timestamp;
		rte_atomic_store_explicit(&tm_sync->tx_timestamp_valid, false,
			rte_memory_order_relaxed);
	}
	rte_spinlock_unlock(&tm_sync->tx_timestamp_lock);

	return valid;
}

int
dpaa2_timesync_read_tx_timestamp(struct rte_eth_dev *dev,
	struct timespec *timestamp)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_dev_tm_sync *tm_sync = &priv->tm_sync;
	uint64_t ts;
	int ret;

	if (!tm_sync->tx_tm_en)
		return -EINVAL;

	if (!dpaa2_timesync_take_tx_timestamp(tm_sync, &ts)) {
		ret = dpaa2_dev_tx_timestamp_poll(dev);
		if (ret && ret != -EAGAIN)
			return ret;
		if (!dpaa2_timesync_take_tx_timestamp(tm_sync, &ts))
			return -EINVAL;
	}

	*timestamp = rte_ns_to_timespec(ts);
	dpaa2_timestamp_debug(tm_sync, __func__, ts);

	return 0;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pmd_dpaa2_timesync_one_step_set, 27.03)
int
rte_pmd_dpaa2_timesync_one_step_set(uint16_t port_id, uint16_t offset, int udp)
{
	struct rte_eth_dev *dev;

	if (!rte_eth_dev_is_valid_port(port_id))
		return -ENODEV;

	dev = &rte_eth_devices[port_id];
	if (!rte_pmd_dpaa2_dev_is_dpaa2(port_id))
		return -ENODEV;

	return dpaa2_timesync_one_step_set(dev, offset, udp, true, false);
}

int dpaa2_timesync_read_rx_timestamp(struct rte_eth_dev *dev,
	struct timespec *timestamp, uint32_t flags __rte_unused)
{
	struct dpaa2_dev_priv *priv = dev->data->dev_private;
	struct dpaa2_dev_tm_sync *tm_sync = &priv->tm_sync;
	uint64_t ts;

	if (!tm_sync->rx_tm_en)
		return -EINVAL;

	rte_spinlock_lock(&tm_sync->rx_timestamp_lock);
	if (!tm_sync->rx_timestamp_valid) {
		rte_spinlock_unlock(&tm_sync->rx_timestamp_lock);
		return -EINVAL;
	}
	ts = tm_sync->rx_timestamp;
	tm_sync->rx_timestamp_valid = false;
	rte_spinlock_unlock(&tm_sync->rx_timestamp_lock);

	*timestamp = rte_ns_to_timespec(ts);
	dpaa2_timestamp_debug(tm_sync, __func__, ts);

	return 0;
}
