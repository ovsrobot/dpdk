/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright (c) 2016 Freescale Semiconductor, Inc. All rights reserved.
 *   Copyright 2016-2022,2026 NXP
 *
 */
#include <uapi/linux/vfio.h>

#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <inttypes.h>
#include <signal.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>

#include <eal_export.h>
#include <rte_mbuf.h>
#include <ethdev_driver.h>
#include <rte_malloc.h>
#include <rte_memcpy.h>
#include <rte_string_fns.h>
#include <rte_cycles.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_epoll.h>
#include <rte_errno.h>
#include <dpaax_devarg.h>
#include <dev_driver.h>

#include <fslmc_logs.h>
#include <bus_fslmc_driver.h>
#include "private.h"
#include "dpaa2_hw_pvt.h"
#include "dpaa2_hw_dpio.h"

#ifndef TAILQ_FOREACH_SAFE
#define	TAILQ_FOREACH_SAFE(var, head, field, tvar)			\
	for ((var) = TAILQ_FIRST((head));				\
	    (var) && ((tvar) = TAILQ_NEXT((var), field), 1);		\
	    (var) = (tvar))
#endif

#define NUM_HOST_CPUS RTE_MAX_LCORE

/* No external owner remains; allocation must retry interrupt cleanup. */
#define DPAA2_DPIO_CLEANUP_PENDING UINT16_MAX

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_io_portal)
struct dpaa2_io_portal_t dpaa2_io_portal[RTE_MAX_LCORE];
RTE_EXPORT_INTERNAL_SYMBOL(per_lcore__dpaa2_io)
RTE_DEFINE_PER_LCORE(struct dpaa2_io_portal_t, _dpaa2_io);

TAILQ_HEAD(dpio_dev_list, dpaa2_dpio_dev);
static struct dpio_dev_list dpio_dev_list
	= TAILQ_HEAD_INITIALIZER(dpio_dev_list); /*!< DPIO device list */
static uint32_t io_space_count;

/* Variable to hold the portal_key, once created.*/
static pthread_key_t dpaa2_portal_key;

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dpio_get_available_count)
uint32_t
dpaa2_dpio_get_available_count(void)
{
	struct dpaa2_dpio_dev *dpio;
	uint32_t count = 0;
	uint16_t state;

	TAILQ_FOREACH(dpio, &dpio_dev_list, next) {
		state = rte_atomic_load_explicit(&dpio->ref_count, rte_memory_order_relaxed);
		/* Keep orphan cleanup retry reachable through dynamic port setup. */
		if (!state || state == DPAA2_DPIO_CLEANUP_PENDING)
			count++;
	}
	return count;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dpio_get_ring_sizes)
int
dpaa2_dpio_get_ring_sizes(const struct dpaa2_dpio_dev *dpio,
	uint32_t *eqcr_size, uint32_t *dqrr_size)
{
	if (!eqcr_size || !dqrr_size) {
		DPAA2_BUS_ERR("Missing output for DPIO ring size query");
		return -EINVAL;
	}

	if (!dpio)
		dpio = TAILQ_FIRST(&dpio_dev_list);
	if (!dpio || !dpio->sw_portal) {
		DPAA2_BUS_ERR("No initialized DPIO for ring size query");
		return -ENODEV;
	}

	*eqcr_size = qbman_swp_portal_eqcr_size(dpio->sw_portal);
	*dqrr_size = qbman_swp_portal_dqrr_size(dpio->sw_portal);
	return 0;
}

static struct dpaa2_dpio_dev *get_dpio_dev_from_id(int32_t dpio_id)
{
	struct dpaa2_dpio_dev *dpio_dev = NULL;

	/* Get DPIO dev handle from list using index */
	TAILQ_FOREACH(dpio_dev, &dpio_dev_list, next) {
		if (dpio_dev->hw_id == dpio_id)
			break;
	}

	return dpio_dev;
}

static int
dpaa2_get_core_id(void)
{
	rte_cpuset_t cpuset;
	int i, ret, cpu_id = -1;

	ret = pthread_getaffinity_np(pthread_self(), sizeof(cpuset),
		&cpuset);
	if (ret) {
		DPAA2_BUS_ERR("pthread_getaffinity_np() failed");
		return -ret;
	}

	for (i = 0; i < CPU_SETSIZE; i++) {
		if (CPU_ISSET(i, &cpuset)) {
			if (cpu_id == -1)
				cpu_id = i;
			else
				/* Multiple cpus are affined */
				return -1;
		}
	}

	return cpu_id;
}

static int
dpaa2_dpio_irq_number(const char *line, const char *match)
{
	const char *p = line;
	char *end;
	size_t len = strlen(match);
	long irq;
	unsigned char before, after;

	while ((p = strstr(p, match))) {
		before = p == line ? ' ' : p[-1];
		after = p[len];
		if (!(isalnum(before) || before == '_' || before == '.' || before == '-') &&
			!(isalnum(after) || after == '_' || after == '.' || after == '-'))
			break;
		p += len;
	}
	if (!p)
		return -ENOENT;

	while (isspace((unsigned char)*line))
		line++;
	if (!isdigit((unsigned char)*line))
		return -EINVAL;
	errno = 0;
	irq = strtol(line, &end, 10);
	if (errno || *end != ':' || irq > INT_MAX)
		return -EINVAL;
	return irq;
}

static int
dpaa2_dpio_intr_affinity_set(struct dpaa2_dpio_dev *dpio_dev, int cpu_id)
{
	char *line = NULL, match[32], path[64];
	size_t capacity = 0;
	FILE *fp;
	int irq = -ENOENT, ret = 0;

	if (cpu_id < 0 || cpu_id >= CPU_SETSIZE) {
		DPAA2_BUS_ERR("Invalid physical CPU %d", cpu_id);
		return -EINVAL;
	}

	snprintf(match, sizeof(match), "dpio.%d", dpio_dev->hw_id);
	fp = fopen("/proc/interrupts", "r");
	if (!fp) {
		ret = -errno;
		DPAA2_BUS_ERR("Failed to open /proc/interrupts: %d", ret);
		return ret;
	}
	for (;;) {
		errno = 0;
		if (getline(&line, &capacity, fp) < 0) {
			if (!feof(fp))
				ret = errno ? -errno : -EIO;
			break;
		}
		irq = dpaa2_dpio_irq_number(line, match);
		if (irq != -ENOENT)
			break;
	}
	free(line);
	if (fclose(fp) && !ret)
		ret = -errno;
	if (!ret && irq < 0)
		ret = irq;
	if (ret) {
		DPAA2_BUS_ERR("Failed to find IRQ for %s: %d", match, ret);
		return ret;
	}

	snprintf(path, sizeof(path), "/proc/irq/%d/smp_affinity_list", irq);
	fp = fopen(path, "w");
	if (!fp) {
		ret = -errno;
		DPAA2_BUS_ERR("Failed to open %s: %d", path, ret);
		return ret;
	}
	if (fprintf(fp, "%d\n", cpu_id) < 0 || fflush(fp))
		ret = errno ? -errno : -EIO;
	if (fclose(fp) && !ret)
		ret = -errno;
	if (ret)
		DPAA2_BUS_ERR("Failed to write %s: %d", path, ret);
	else
		DPAA2_BUS_DEBUG("%s IRQ %d affined to CPU %d", match, irq, cpu_id);
	return ret;
}

/* Pin the dpio's MSI IRQ to the calling lcore's core (best-effort), so a
 * worker sleeping on this portal's eventfd is woken on its own core.
 */
RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dpio_affine_intr_to_core)
void
dpaa2_dpio_affine_intr_to_core(struct dpaa2_dpio_dev *dpio_dev)
{
	int cpu_id = dpaa2_get_core_id(), ret;

	if (cpu_id >= 0) {
		ret = dpaa2_dpio_intr_affinity_set(dpio_dev, cpu_id);
		if (ret)
			DPAA2_BUS_ERR("Failed(%d) to affinity interrupt on core.%d", ret, cpu_id);
	}
}

/* threshold: DQRR fill raising DQRI (< ring depth); timeout: holdoff in ITP units.
 * Per-mode values from the caller (eventdev vs rx-queue intr).
 * The DQRI config is portal-wide and this is idempotent: the first caller to
 * arm a portal wins, a later caller's values are ignored (a portal normally
 * serves a single mode).
 */
RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dpio_intr_init)
int dpaa2_dpio_intr_init(struct dpaa2_dpio_dev *dpio_dev, uint32_t threshold,
	uint32_t timeout, bool build_epoll)
{
	int eventfd, ret, cleanup_ret;
	struct rte_epoll_event *epoll_ev;

	if (threshold >= qbman_swp_portal_dqrr_size(dpio_dev->sw_portal)) {
		DPAA2_BUS_ERR("Invalid DPIO interrupt threshold %u", threshold);
		return -EINVAL;
	}
	if (dpio_dev->intr_enabled)
		return 0;
	if (dpio_dev->epoll_fd >= 0) {
		DPAA2_BUS_ERR("DPIO.%d has pending epoll cleanup", dpio_dev->hw_id);
		return -EBUSY;
	}
	if (dpio_dev->intr_index < 0) {
		ret = rte_dpaa2_vfio_setup_intr(dpio_dev->intr_handle,
			dpio_dev->vfio_fd, dpio_dev->num_irqs, VFIO_IRQ_INFO_EVENTFD);
		if (ret < 0)
			return ret;
		dpio_dev->intr_index = ret;
	}

	/* The event PMD dequeues by sleeping on a private epoll instance owned
	 * by the portal, so build it here. The net rx-queue-interrupt path
	 * exposes the raw eventfd through the generic ethdev API and waits on
	 * the application's own epoll instead, so it skips this.
	 */
	if (build_epoll) {
		eventfd = rte_intr_fd_get(dpio_dev->intr_handle);
		if (eventfd < 0) {
			DPAA2_BUS_ERR("DPIO.%d has no interrupt fd", dpio_dev->hw_id);
			return -EBADF;
		}
		epoll_ev = rte_intr_elist_index_get(dpio_dev->intr_handle, 0);
		if (!epoll_ev) {
			ret = -rte_errno;
			DPAA2_BUS_ERR("Failed to get DPIO epoll entry: %d", ret);
			return ret;
		}
		if (rte_atomic_load_explicit(&epoll_ev->status,
			rte_memory_order_acquire) != RTE_EPOLL_INVALID) {
			DPAA2_BUS_ERR("DPIO epoll entry is already registered");
			return -EEXIST;
		}
		dpio_dev->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
		if (dpio_dev->epoll_fd < 0) {
			ret = -errno;
			DPAA2_BUS_ERR("epoll_create failed: %d", ret);
			return ret;
		}

		epoll_ev->epdata = (struct rte_epoll_data) {
			.event = EPOLLIN | EPOLLPRI | EPOLLET,
		};
		ret = rte_epoll_ctl(dpio_dev->epoll_fd, EPOLL_CTL_ADD, eventfd, epoll_ev);
		if (ret < 0) {
			DPAA2_BUS_ERR("EAL epoll add failed: %d", ret);
			goto cleanup;
		}
	}

	ret = rte_dpaa2_intr_enable(dpio_dev->intr_handle, dpio_dev->intr_index);
	if (ret) {
		DPAA2_BUS_ERR("Failed(%d) to enable dpio interrupt", ret);
		goto cleanup;
	}

	qbman_swp_interrupt_set_trigger(dpio_dev->sw_portal, QBMAN_SWP_INTERRUPT_DQRI);
	qbman_swp_interrupt_clear_status(dpio_dev->sw_portal, QBMAN_SWP_INTERRUPT_ALL);
	qbman_swp_dqrr_thrshld_write(dpio_dev->sw_portal, threshold);
	qbman_swp_intr_timeout_write(dpio_dev->sw_portal, timeout);
	qbman_swp_interrupt_set_inhibit(dpio_dev->sw_portal, 0);
	dpio_dev->intr_enabled = 1;
	return 0;

cleanup:
	cleanup_ret = dpaa2_dpio_intr_deinit(dpio_dev);
	if (cleanup_ret)
		return cleanup_ret;
	return ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dpio_intr_deinit)
int dpaa2_dpio_intr_deinit(struct dpaa2_dpio_dev *dpio_dev)
{
	struct rte_epoll_event *epoll_ev;
	int ret;

	if (dpio_dev->intr_enabled) {
		qbman_swp_interrupt_set_inhibit(dpio_dev->sw_portal, 1);
		ret = rte_dpaa2_intr_disable(dpio_dev->intr_handle, dpio_dev->intr_index);
		if (ret) {
			DPAA2_BUS_ERR("DPIO interrupt disable failed: %d", ret);
			return ret;
		}
		dpio_dev->intr_enabled = 0;
	}

	if (dpio_dev->epoll_fd >= 0) {
		epoll_ev = rte_intr_elist_index_get(dpio_dev->intr_handle, 0);
		if (!epoll_ev) {
			ret = -rte_errno;
			DPAA2_BUS_ERR("Failed to get DPIO epoll entry for cleanup: %d", ret);
			return ret;
		}
		if (rte_atomic_load_explicit(&epoll_ev->status,
			rte_memory_order_acquire) != RTE_EPOLL_INVALID) {
			if (epoll_ev->epfd != dpio_dev->epoll_fd) {
				DPAA2_BUS_ERR("DPIO epoll entry belongs to another epoll instance");
				return -EBUSY;
			}
			ret = rte_epoll_ctl(dpio_dev->epoll_fd, EPOLL_CTL_DEL,
				epoll_ev->fd, epoll_ev);
			if (ret) {
				DPAA2_BUS_ERR("EAL epoll delete failed: %d", ret);
				return ret;
			}
		}
		ret = close(dpio_dev->epoll_fd);
		/* Linux releases the descriptor even when close reports an error. */
		dpio_dev->epoll_fd = -1;
		if (ret) {
			ret = -errno;
			DPAA2_BUS_ERR("Failed to close DPIO epoll fd: %d", ret);
			return ret;
		}
	}
	return 0;
}

static int
dpaa2_configure_stashing(struct dpaa2_dpio_dev *dpio_dev, int cpu_id)
{
	int sdest, ret;
	const struct qbman_swp_desc *desc = qbman_swp_get_desc(dpio_dev->sw_portal);

	sdest = fslmc_vfio_core_cluster_sdest(cpu_id, desc->soc_family);
	DPAA2_BUS_DEBUG("Portal= %d  CPU= %u SDEST= %d",
			dpio_dev->index, cpu_id, sdest);
	if (sdest < 0)
		return sdest;

	ret = dpio_set_stashing_destination(dpio_dev->dpio, CMD_PRI_LOW,
					    dpio_dev->token, sdest);
	if (ret) {
		DPAA2_BUS_ERR("%d ERROR in SDEST",  ret);
		return ret;
	}

	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dpio_stash_to_current_cpu)
int
dpaa2_dpio_stash_to_current_cpu(struct dpaa2_dpio_dev *dpio_dev)
{
	int cpu = dpaa2_get_core_id();

	if (cpu < 0) {
		DPAA2_BUS_WARN("DPIO.%d worker is not pinned to one physical CPU",
			dpio_dev->hw_id);
		return -EINVAL;
	}
	return dpaa2_configure_stashing(dpio_dev, cpu);
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dpio_bind_to_current_cpu)
int
dpaa2_dpio_bind_to_current_cpu(struct dpaa2_dpio_dev *dpio_dev)
{
	int cpu, ret;

	ret = dpaa2_dpio_stash_to_current_cpu(dpio_dev);
	if (ret)
		return ret;
	cpu = dpaa2_get_core_id();
	if (cpu < 0) {
		DPAA2_BUS_WARN("DPIO.%d worker is not pinned to one physical CPU",
			dpio_dev->hw_id);
		return -EINVAL;
	}
	return dpaa2_dpio_intr_affinity_set(dpio_dev, cpu);
}

static int dpaa2_put_qbman_swp(struct dpaa2_dpio_dev *dpio_dev, bool orphan)
{
	int ret;

	if (!dpio_dev)
		return 0;

	dpaa2_dq_atomic_release(dpio_dev);
	qbman_swp_dqrr_consume(dpio_dev->sw_portal, NULL);
	/* Also retry private epoll cleanup after an initialization failure. */
	ret = dpaa2_dpio_intr_deinit(dpio_dev);
	if (ret) {
		if (orphan)
			rte_atomic_store_explicit(&dpio_dev->ref_count,
				DPAA2_DPIO_CLEANUP_PENDING, rte_memory_order_release);
		return ret;
	}
	rte_atomic_store_explicit(&dpio_dev->ref_count, 0, rte_memory_order_release);
	return 0;
}

static struct dpaa2_dpio_dev *
dpaa2_reserve_qbman_swp(void)
{
	struct dpaa2_dpio_dev *dpio_dev = NULL;
	uint16_t expected;
	int ret;

	/* Get DPIO dev handle from list using index */
	TAILQ_FOREACH(dpio_dev, &dpio_dev_list, next) {
		expected = 0;
		if (rte_atomic_compare_exchange_strong_explicit(&dpio_dev->ref_count,
			&expected, 1, rte_memory_order_acquire, rte_memory_order_relaxed))
			break;
		if (expected != DPAA2_DPIO_CLEANUP_PENDING ||
			!rte_atomic_compare_exchange_strong_explicit(&dpio_dev->ref_count,
				&expected, 1, rte_memory_order_acquire, rte_memory_order_relaxed))
			continue;
		ret = dpaa2_dpio_intr_deinit(dpio_dev);
		if (!ret)
			break;
		rte_atomic_store_explicit(&dpio_dev->ref_count,
			DPAA2_DPIO_CLEANUP_PENDING, rte_memory_order_release);
	}
	if (!dpio_dev)
		DPAA2_BUS_ERR("No software portal resource left");
	else
		DPAA2_BUS_DEBUG("Reserved DPIO.%d", dpio_dev->index);

	return dpio_dev;
}

static struct dpaa2_dpio_dev *dpaa2_get_qbman_swp(void)
{
	struct dpaa2_dpio_dev *dpio_dev;
	int cpu_id = dpaa2_get_core_id();
	int ret;

	if (cpu_id < 0)
		DPAA2_BUS_WARN("Thread not affined to a single core");
	dpio_dev = rte_dpaa2_alloc_dpio_device(false, 0, cpu_id);
	if (!dpio_dev)
		return NULL;

	ret = pthread_setspecific(dpaa2_portal_key, (void *)dpio_dev);
	if (ret) {
		DPAA2_BUS_ERR("pthread_setspecific failed with ret: %d", ret);
		goto release;
	}

	return dpio_dev;

release:
	dpaa2_put_qbman_swp(dpio_dev, true);
	return NULL;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_affine_qbman_swp)
int
dpaa2_affine_qbman_swp(void)
{
	struct dpaa2_dpio_dev *dpio_dev;
	uint64_t tid = rte_gettid();

	/* Populate the dpaa2_io_portal structure */
	if (!RTE_PER_LCORE(_dpaa2_io).dpio_dev) {
		dpio_dev = dpaa2_get_qbman_swp();
		if (!dpio_dev) {
			DPAA2_BUS_ERR("Error in software portal allocation");
			return -1;
		}
		RTE_PER_LCORE(_dpaa2_io).dpio_dev = dpio_dev;

		DPAA2_BUS_DEBUG("Portal[%d] is affined to thread %" PRIu64,
			dpio_dev->index, tid);
	}
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_affine_qbman_ethrx_swp)
int
dpaa2_affine_qbman_ethrx_swp(void)
{
	struct dpaa2_dpio_dev *dpio_dev;
	uint64_t tid = rte_gettid();

	/* Populate the dpaa2_io_portal structure */
	if (!RTE_PER_LCORE(_dpaa2_io).ethrx_dpio_dev) {
		dpio_dev = dpaa2_get_qbman_swp();
		if (!dpio_dev) {
			DPAA2_BUS_ERR("Error in software portal allocation");
			return -1;
		}
		RTE_PER_LCORE(_dpaa2_io).ethrx_dpio_dev = dpio_dev;

		DPAA2_BUS_DEBUG("Portal_eth_rx[%d] is affined to thread %" PRIu64,
			dpio_dev->index, tid);
	}
	return 0;
}

static int
dpaa2_thread_portals_finish(void *arg __rte_unused)
{
	struct dpaa2_dpio_dev *portals[] = {
		DPAA2_PER_LCORE_DPIO,
		DPAA2_PER_LCORE_ETHRX_DPIO,
	};
	unsigned int i;
	int ret, first_error = 0;

	if (!portals[0] && !portals[1])
		return 0;

	/* Failed orphan releases remain quarantined, without a TLS owner. */
	DPAA2_PER_LCORE_DPIO = NULL;
	DPAA2_PER_LCORE_ETHRX_DPIO = NULL;
	ret = pthread_setspecific(dpaa2_portal_key, NULL);
	if (ret) {
		DPAA2_BUS_ERR("Failed to clear thread portal key: %d", ret);
		first_error = -ret;
	}

	for (i = 0; i < RTE_DIM(portals); i++) {
		if (!portals[i])
			continue;
		ret = dpaa2_put_qbman_swp(portals[i], true);
		if (ret) {
			DPAA2_BUS_ERR("DPIO.%d thread portal release failed: %d; cleanup pending",
				portals[i]->hw_id, ret);
			if (!first_error)
				first_error = ret;
		}
	}
	return first_error;
}

static void
dpaa2_portal_finish(void *arg)
{
	dpaa2_thread_portals_finish(arg);
}

int
dpaa2_dpio_cleanup_thread_portals(void)
{
	enum rte_lcore_role_t role;
	unsigned int lcore_id, main_lcore = rte_get_main_lcore();
	int ret, first_error = 0;

	if (TAILQ_EMPTY(&dpio_dev_list))
		return 0;
	if (rte_lcore_id() != main_lcore) {
		DPAA2_BUS_ERR("Thread DPIO portal cleanup requires the EAL main lcore");
		return -EPERM;
	}

	for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
		role = rte_eal_lcore_role(lcore_id);
		if (lcore_id == main_lcore ||
			(role != RTE_LCORE_ROLE_RTE && role != RTE_LCORE_ROLE_SERVICE))
			continue;
		ret = rte_eal_remote_launch(dpaa2_thread_portals_finish, NULL, lcore_id);
		if (ret) {
			DPAA2_BUS_ERR("Thread DPIO cleanup launch failed on lcore %u: %d",
				lcore_id, ret);
			if (!first_error)
				first_error = ret;
			continue;
		}
		ret = rte_eal_wait_lcore(lcore_id);
		if (ret && !first_error)
			first_error = ret;
	}

	ret = dpaa2_thread_portals_finish(NULL);
	if (!first_error)
		first_error = ret;
	return first_error;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_dpaa2_alloc_dpio_device)
struct dpaa2_dpio_dev *
rte_dpaa2_alloc_dpio_device(bool interrupt, uint32_t threshold, int32_t cpu)
{
	struct dpaa2_dpio_dev *dpio_dev;
	int ret;

	dpio_dev = dpaa2_reserve_qbman_swp();
	if (!dpio_dev)
		return NULL;

	if (cpu >= 0) {
		ret = dpaa2_configure_stashing(dpio_dev, cpu);
		if (ret) {
			DPAA2_BUS_ERR("DPIO.%d stashing setup failed: %d", dpio_dev->hw_id, ret);
			goto release;
		}
	} else if (qbman_swp_get_desc(dpio_dev->sw_portal)->soc_family != SVR_LX2160A) {
		ret = qbman_swp_update(dpio_dev->sw_portal, 1);
		if (ret) {
			DPAA2_BUS_ERR("DPIO.%d non-affine portal setup failed: %d",
				dpio_dev->hw_id, ret);
			goto release;
		}
	}

	if (interrupt) {
		if (threshold >= qbman_swp_portal_dqrr_size(dpio_dev->sw_portal)) {
			DPAA2_BUS_ERR("DPIO.%d invalid interrupt threshold %u",
				dpio_dev->hw_id, threshold);
			goto release;
		}
		ret = dpaa2_dpio_intr_init(dpio_dev, threshold, 0, true);
		if (ret) {
			DPAA2_BUS_ERR("DPIO.%d interrupt setup failed: %d", dpio_dev->hw_id, ret);
			goto release;
		}
		if (cpu >= 0) {
			ret = dpaa2_dpio_intr_affinity_set(dpio_dev, cpu);
			if (ret)
				goto release;
		}
	}

	return dpio_dev;

release:
	dpaa2_put_qbman_swp(dpio_dev, true);
	return NULL;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_dpaa2_free_dpio_device)
int rte_dpaa2_free_dpio_device(struct dpaa2_dpio_dev *dpio_dev)
{
	return dpaa2_put_qbman_swp(dpio_dev, false);
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_dpio_free_or_defer)
int
dpaa2_dpio_free_or_defer(struct dpaa2_dpio_dev *dpio_dev)
{
	return dpaa2_put_qbman_swp(dpio_dev, true);
}

static void
dpaa2_close_dpio_device(int object_id)
{
	struct dpaa2_dpio_dev *dpio_dev = NULL;
	uint16_t refs;

	dpio_dev = get_dpio_dev_from_id((int32_t)object_id);

	if (dpio_dev) {
		refs = rte_atomic_load_explicit(&dpio_dev->ref_count, rte_memory_order_acquire);
		if (refs == DPAA2_DPIO_CLEANUP_PENDING) {
			DPAA2_BUS_ERR("DPIO.%d interrupt cleanup is pending; skipping local teardown",
				dpio_dev->hw_id);
			return;
		}
		if (refs) {
			DPAA2_BUS_ERR("DPIO.%d is still owned (ref_count=%u); skipping local teardown",
				dpio_dev->hw_id, refs);
			return;
		}
		if (dpaa2_put_qbman_swp(dpio_dev, true))
			return;
		if (dpio_dev->dpio) {
			dpio_disable(dpio_dev->dpio, CMD_PRI_LOW,
				     dpio_dev->token);
			dpio_close(dpio_dev->dpio, CMD_PRI_LOW,
				   dpio_dev->token);
			rte_free(dpio_dev->dpio);
		}
		TAILQ_REMOVE(&dpio_dev_list, dpio_dev, next);
		if (dpio_dev->intr_index >= 0)
			rte_intr_fd_close(dpio_dev->intr_handle);
		/* dev_fd is closed by caller, clear reference here. */
		rte_intr_dev_fd_set(dpio_dev->intr_handle, -1);
		rte_intr_instance_free(dpio_dev->intr_handle);
		rte_free(dpio_dev);
	}
}

static void
dpaa2_dpio_set_dqrr_vec(void *vdev, const char *key, int val)
{
	struct dpaa2_dpio_dev *dpio_dev = vdev;

	RTE_SET_USED(key);
	dpio_dev->dqrr_vec_enable = !!val;
}

#define DPAA2_DPIO_DEVARGS(ENTRY) \
	ENTRY("drv_dqrr_vec", dpaa2_dpio_set_dqrr_vec, 0)

static const struct dpaax_devargs s_dpio_devargs[] = {
	DPAA2_DPIO_DEVARGS(DPAAX_DEVARG_TABLE_ENTRY)
};

static int
dpaa2_create_dpio_device(int vdev_fd,
	struct vfio_device_info *obj_info,
	struct rte_dpaa2_device *obj)
{
	struct dpaa2_dpio_dev *dpio_dev = NULL;
	struct dpaa2_dpio_dev *dpio_tmp;
	struct vfio_region_info reg_info = { .argsz = sizeof(reg_info)};
	struct qbman_swp_desc p_des;
	struct dpio_attr attr;
	int ret, object_id = obj->object_id;
	uint32_t soc_family = rte_fslmc_get_svr_family(obj->bus_info->svr);

	if (obj_info->num_regions < NUM_DPIO_REGIONS) {
		DPAA2_BUS_ERR("Not sufficient number of DPIO regions");
		return -1;
	}

	dpio_dev = rte_zmalloc(NULL, sizeof(struct dpaa2_dpio_dev),
			      RTE_CACHE_LINE_SIZE);
	if (!dpio_dev) {
		DPAA2_BUS_ERR("Memory allocation failed for DPIO Device");
		return -1;
	}
	dpio_dev->dqrr_vec_enable = true;
	dpaax_get_devargs_impl(s_dpio_devargs, RTE_DIM(s_dpio_devargs),
		&obj->device, dpio_dev, NULL, dpaa2_logtype_bus);

	dpio_dev->dpio = NULL;
	dpio_dev->epoll_fd = -1;
	dpio_dev->intr_index = -1;
	dpio_dev->vfio_fd = vdev_fd;
	dpio_dev->num_irqs = obj_info->num_irqs;
	dpio_dev->hw_id = object_id;
	if (soc_family == SVR_LX2160A) {
		dpio_dev->max_pull_size = DPAA2_LX2_DQRR_RING_SIZE;
		dpio_dev->max_eqcr_size = DPAA2_LX2_EQCR_RING_SIZE;
	} else {
		dpio_dev->max_pull_size = DPAA2_DQRR_RING_SIZE;
		dpio_dev->max_eqcr_size = DPAA2_EQCR_RING_SIZE;
	}
	rte_atomic_store_explicit(&dpio_dev->ref_count, 0, rte_memory_order_relaxed);
	/* Using single portal  for all devices */
	dpio_dev->mc_portal = dpaa2_get_mcp_ptr(MC_PORTAL_INDEX);

	/* Allocate interrupt instance */
	dpio_dev->intr_handle =
		rte_intr_instance_alloc(RTE_INTR_INSTANCE_F_SHARED);
	if (!dpio_dev->intr_handle) {
		DPAA2_BUS_ERR("Failed to allocate intr handle");
		goto err;
	}
	ret = rte_intr_fd_set(dpio_dev->intr_handle, -1);
	if (ret) {
		DPAA2_BUS_ERR("Failed to initialize DPIO interrupt fd: %d", ret);
		goto err;
	}

	dpio_dev->dpio = rte_zmalloc(NULL, sizeof(struct fsl_mc_io),
				     RTE_CACHE_LINE_SIZE);
	if (!dpio_dev->dpio) {
		DPAA2_BUS_ERR("Memory allocation failure");
		goto err;
	}

	dpio_dev->dpio->regs = dpio_dev->mc_portal;
	if (dpio_open(dpio_dev->dpio, CMD_PRI_LOW, dpio_dev->hw_id, &dpio_dev->token)) {
		DPAA2_BUS_ERR("Failed to allocate IO space");
		goto err;
	}

	if (dpio_reset(dpio_dev->dpio, CMD_PRI_LOW, dpio_dev->token)) {
		DPAA2_BUS_ERR("Failed to reset dpio");
		goto err;
	}

	if (dpio_enable(dpio_dev->dpio, CMD_PRI_LOW, dpio_dev->token)) {
		DPAA2_BUS_ERR("Failed to Enable dpio");
		goto err;
	}

	if (dpio_get_attributes(dpio_dev->dpio, CMD_PRI_LOW, dpio_dev->token, &attr)) {
		DPAA2_BUS_ERR("DPIO Get attribute failed");
		goto err;
	}

	if (soc_family == SVR_LX2160A)
		reg_info.index = DPAA2_SWP_CENA_MEM_REGION;
	else
		reg_info.index = DPAA2_SWP_CENA_REGION;

	if (ioctl(vdev_fd, VFIO_DEVICE_GET_REGION_INFO, &reg_info)) {
		DPAA2_BUS_ERR("vfio: error getting region info");
		goto err;
	}

	dpio_dev->ce_size = reg_info.size;
	dpio_dev->qbman_portal_ce_paddr = (size_t)mmap(NULL, reg_info.size,
		PROT_WRITE | PROT_READ, MAP_SHARED, vdev_fd, reg_info.offset);

	reg_info.index = DPAA2_SWP_CINH_REGION;
	if (ioctl(vdev_fd, VFIO_DEVICE_GET_REGION_INFO, &reg_info)) {
		DPAA2_BUS_ERR("vfio: error getting region info");
		goto err;
	}

	dpio_dev->ci_size = reg_info.size;
	dpio_dev->qbman_portal_ci_paddr = (size_t)mmap(NULL, reg_info.size,
		PROT_WRITE | PROT_READ, MAP_SHARED, vdev_fd, reg_info.offset);

	/* Configure & setup SW portal */
	p_des.block = NULL;
	p_des.idx = attr.qbman_portal_id;
	p_des.cena_bar = (void *)(dpio_dev->qbman_portal_ce_paddr);
	p_des.cinh_bar = (void *)(dpio_dev->qbman_portal_ci_paddr);
	p_des.irq = -1;
	p_des.qman_version = attr.qbman_version;
	p_des.soc_family = soc_family;
	p_des.eqcr_mode = qman_eqcr_vb_ring;
	p_des.cena_access_mode = qman_cena_fastest_access;
	p_des.dqrr_vec_enable = dpio_dev->dqrr_vec_enable;

	dpio_dev->sw_portal = qbman_swp_init(&p_des);
	if (dpio_dev->sw_portal == NULL) {
		DPAA2_BUS_ERR("QBMan SW Portal Init failed");
		goto err;
	}

	io_space_count++;
	dpio_dev->index = io_space_count;

	dpio_dev->eqresp = rte_zmalloc(NULL, MAX_EQ_RESP_ENTRIES *
				     (sizeof(struct qbman_result) +
				     sizeof(struct eqresp_metadata)),
				     RTE_CACHE_LINE_SIZE);
	if (!dpio_dev->eqresp) {
		DPAA2_BUS_ERR("Memory allocation failed for eqresp");
		goto err;
	}
	dpio_dev->eqresp_meta = (struct eqresp_metadata *)(dpio_dev->eqresp +
				MAX_EQ_RESP_ENTRIES);


	if (!dpaa2_portal_key) {
		/* create the key, supplying a function that'll be invoked
		 * when a portal affined thread will be deleted.
		 */
		ret = pthread_key_create(&dpaa2_portal_key,
					 dpaa2_portal_finish);
		if (ret) {
			DPAA2_BUS_DEBUG("Unable to create pthread key (%d)",
					ret);
			goto err;
		}
	}

	TAILQ_INSERT_TAIL(&dpio_dev_list, dpio_dev, next);
	return 0;

err:
	if (dpio_dev->dpio) {
		if (dpio_dev->token) {
			dpio_disable(dpio_dev->dpio, CMD_PRI_LOW,
				     dpio_dev->token);
			dpio_close(dpio_dev->dpio, CMD_PRI_LOW,
				   dpio_dev->token);
		}

		rte_free(dpio_dev->eqresp);
		rte_free(dpio_dev->dpio);
	}

	rte_intr_fd_close(dpio_dev->intr_handle);
	/* dev_fd is closed by caller, clear reference here. */
	rte_intr_dev_fd_set(dpio_dev->intr_handle, -1);
	rte_intr_instance_free(dpio_dev->intr_handle);
	rte_free(dpio_dev);

	/* For each element in the list, cleanup */
	TAILQ_FOREACH_SAFE(dpio_dev, &dpio_dev_list, next, dpio_tmp) {
		if (dpio_dev->dpio) {
			dpio_disable(dpio_dev->dpio, CMD_PRI_LOW,
				dpio_dev->token);
			dpio_close(dpio_dev->dpio, CMD_PRI_LOW,
				dpio_dev->token);
			rte_free(dpio_dev->dpio);
		}
		rte_intr_fd_close(dpio_dev->intr_handle);
		/* dev_fd is closed by caller, clear reference here. */
		rte_intr_dev_fd_set(dpio_dev->intr_handle, -1);
		rte_intr_instance_free(dpio_dev->intr_handle);
		rte_free(dpio_dev);
	}

	/* Preventing re-use of the list with old entries */
	TAILQ_INIT(&dpio_dev_list);

	return -1;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_free_dq_storage)
void
dpaa2_free_dq_storage(struct queue_storage_info_t *q_storage)
{
	int i = 0;

	for (i = 0; i < NUM_DQS_PER_QUEUE; i++) {
		rte_free(q_storage->dq_storage[i]);
		q_storage->dq_storage[i] = NULL;
	}
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_alloc_dq_storage)
int
dpaa2_alloc_dq_storage(struct queue_storage_info_t *q_storage)
{
	int i = 0;

	for (i = 0; i < NUM_DQS_PER_QUEUE; i++) {
		q_storage->dq_storage[i] = rte_zmalloc(NULL,
			DPAA2_MAX_PULL_SIZE * sizeof(struct qbman_result),
			RTE_CACHE_LINE_SIZE);
		if (!q_storage->dq_storage[i])
			goto fail;
		q_storage->iova_dq_storage[i] =
			DPAA2_VADDR_TO_IOVA(q_storage->dq_storage[i]);
	}
	return 0;
fail:
	while (--i >= 0) {
		rte_free(q_storage->dq_storage[i]);
		q_storage->dq_storage[i] = NULL;
	}

	return -1;
}

RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_free_eq_descriptors)
uint32_t
dpaa2_free_eq_descriptors(void)
{
	struct dpaa2_dpio_dev *dpio_dev = DPAA2_PER_LCORE_DPIO;
	struct qbman_result *eqresp;
	struct eqresp_metadata *eqresp_meta;
	struct dpaa2_queue *txq;

	while (dpio_dev->eqresp_ci != dpio_dev->eqresp_pi) {
		eqresp = &dpio_dev->eqresp[dpio_dev->eqresp_ci];
		eqresp_meta = &dpio_dev->eqresp_meta[dpio_dev->eqresp_ci];

		if (!qbman_result_eqresp_rspid(eqresp))
			break;

		if (qbman_result_eqresp_rc(eqresp)) {
			txq = eqresp_meta->dpaa2_q;
			txq->cb_eqresp_free(dpio_dev->eqresp_ci, txq);
		}
		qbman_result_eqresp_set_rspid(eqresp, 0);

		dpio_dev->eqresp_ci + 1 < MAX_EQ_RESP_ENTRIES ?
			dpio_dev->eqresp_ci++ : (dpio_dev->eqresp_ci = 0);
	}

	/* Return 1 less entry so that PI and CI are never same in a
	 * case there all the EQ responses are in use.
	 */
	if (dpio_dev->eqresp_ci > dpio_dev->eqresp_pi)
		return dpio_dev->eqresp_ci - dpio_dev->eqresp_pi - 1;
	else
		return dpio_dev->eqresp_ci - dpio_dev->eqresp_pi +
			MAX_EQ_RESP_ENTRIES - 1;
}

static struct rte_dpaa2_object rte_dpaa2_dpio_obj = {
	.dev_type = DPAA2_IO,
	.create = dpaa2_create_dpio_device,
	.close = dpaa2_close_dpio_device,
};

RTE_PMD_REGISTER_DPAA2_OBJECT(dpio, rte_dpaa2_dpio_obj);
RTE_PMD_REGISTER_PARAM_STRING(dpio,
	DPAA2_DPIO_DEVARGS(DPAAX_DEVARG_STRING_ENTRY)
);
