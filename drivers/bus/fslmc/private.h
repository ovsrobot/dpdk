/* SPDX-License-Identifier: BSD-3-Clause
 *   Copyright 2016,2021,2026 NXP
 */

#ifndef BUS_FSLMC_PRIVATE_H
#define BUS_FSLMC_PRIVATE_H

#include <bus_driver.h>

#include <bus_fslmc_driver.h>

extern struct rte_bus rte_fslmc_bus;

/* Reserve/release a shared RTC; final teardown belongs to the object close callback. */
struct dpaa2_dprtc_dev *dpaa2_alloc_dprtc_dev(void);
void dpaa2_free_dprtc_dev(struct dpaa2_dprtc_dev *dprtc);

/* Main-lcore bus teardown, after all portal users have quiesced. */
int dpaa2_dpio_cleanup_thread_portals(void);

int fslmc_vfio_setup_group(void);
int fslmc_vfio_process_mcp(struct rte_dpaa2_device *dev,
	struct rte_fslmc_bus_info *bus_info);
int fslmc_vfio_setup_device(const char *dev_addr, int *vfio_dev_fd,
	struct vfio_device_info *device_info);
int fslmc_vfio_release_device(const char *dev_addr);
int fslmc_vfio_clear_group(void);
int fslmc_vfio_get_container_group(const char *group_name, int *groupid);
int fslmc_vfio_dmamap(void);
int fslmc_vfio_dmaunmap(void);
int fslmc_vfio_dev_setup(struct rte_dpaa2_device *dev);
int fslmc_vfio_dev_close(struct rte_dpaa2_device *dev);

#endif /* BUS_FSLMC_PRIVATE_H */
