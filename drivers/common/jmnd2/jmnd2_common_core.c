/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 *
 * Small portions derived from code Copyright(c) 2010-2014 Intel Corporation
 * and Copyright 2013-2014 6WIND S.A.
 */
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include <bus_pci_driver.h>
#include <eal_export.h>
#include <rte_common.h>
#include <rte_errno.h>

#include "jmnd2_common_core.h"

static pthread_mutex_t devices_list_lock = PTHREAD_MUTEX_INITIALIZER;
static bool jmnd_common_initialized;

/* Head of list of drivers. */
static TAILQ_HEAD(jmnd_drivers, jmnd_class_driver) drivers_list =
				TAILQ_HEAD_INITIALIZER(drivers_list);

/* Head of devices. */
static TAILQ_HEAD(jmnd_devices, jmnd_common_device) devices_list =
				TAILQ_HEAD_INITIALIZER(devices_list);

/* Match the PCI Driver and Device using the ID Table */
static bool
jmnd_pci_match(const struct rte_pci_id *id_table_map,
	       const struct rte_pci_device *pci_dev)
{
	const struct rte_pci_id *id_table;

	for (id_table = id_table_map; id_table->vendor_id != 0;
	     id_table++) {
		/* check if device's identifiers match the driver's ones */
		if (id_table->vendor_id != pci_dev->id.vendor_id &&
		    id_table->vendor_id != RTE_PCI_ANY_ID)
			continue;
		if (id_table->device_id != pci_dev->id.device_id &&
		    id_table->device_id != RTE_PCI_ANY_ID)
			continue;
		if (id_table->subsystem_vendor_id !=
		    pci_dev->id.subsystem_vendor_id &&
		    id_table->subsystem_vendor_id != RTE_PCI_ANY_ID)
			continue;
		if (id_table->subsystem_device_id !=
		    pci_dev->id.subsystem_device_id &&
		    id_table->subsystem_device_id != RTE_PCI_ANY_ID)
			continue;
		if (id_table->class_id != pci_dev->id.class_id &&
		    id_table->class_id != RTE_CLASS_ANY_ID)
			continue;

		return true;
	}

	return false;
}

static bool
jmnd_cdev_match(struct jmnd_class_driver *driver, struct jmnd_common_device *cdev)
{
	struct rte_pci_device *pci_dev = NULL;

	if (jmnd2_dev_is_pci(cdev->dev) && driver->id_table) {
		pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
		return jmnd_pci_match(driver->id_table, pci_dev);
	}

	JMND2_COMMON_LOG(DEBUG, "device bus %s, driver name %s, not match",
			cdev->dev->bus->name,
			driver->name);
	if (jmnd2_dev_is_pci(cdev->dev)) {
		pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
		JMND2_COMMON_LOG(DEBUG, "pcie bdf %u:%u:%u", pci_dev->addr.bus,
				pci_dev->addr.devid, pci_dev->addr.function);
	}
	return false;
}

static struct jmnd_class_driver *
driver_get(struct jmnd_common_device *cdev, uint32_t class)
{
	struct jmnd_class_driver *driver;

	TAILQ_FOREACH(driver, &drivers_list, next) {
		if ((uint32_t)driver->drv_class == class) {
			if (jmnd_cdev_match(driver, cdev))
				return driver;
		}
	}
	return NULL;
}

static int
drivers_remove(struct jmnd_common_device *cdev, uint32_t enabled_classes)
{
	struct jmnd_class_driver *driver;
	int local_ret = -ENODEV;
	unsigned int i = 0;
	int ret = 0;

	while (enabled_classes) {
		if ((enabled_classes & RTE_BIT32(i)) != 0) {
			driver = driver_get(cdev, RTE_BIT32(i));
			if (driver != NULL) {
				local_ret = driver->remove(cdev);
				if (local_ret == 0)
					cdev->classes_loaded &= ~RTE_BIT32(i);
				else if (ret == 0)
					ret = local_ret;
			}
			enabled_classes &= ~RTE_BIT32(i);
		}
		i++;
	}
	if (local_ret != 0 && ret == 0)
		ret = local_ret;
	return ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_class_driver_register)
int
jmnd2_class_driver_register(struct jmnd_class_driver *driver)
{
	int ret;

	ret = jmnd2_common_driver_on_register_pci(driver);
	if (ret != 0)
		return ret;

	TAILQ_INSERT_TAIL(&drivers_list, driver, next);
	return 0;
}

static void
jmnd_common_driver_init(void)
{
	jmnd2_common_pci_init();
}

RTE_EXPORT_INTERNAL_SYMBOL(jmnd2_common_init)
void
jmnd2_common_init(void)
{
	if (jmnd_common_initialized)
		return;

	jmnd_common_driver_init();
	jmnd_common_initialized = true;
}

static int
drivers_probe(uint32_t user_classes, struct jmnd_common_device *cdev)
{
	struct jmnd_class_driver *driver;
	uint32_t enabled_classes = 0;
	int ret = -EINVAL;

	TAILQ_FOREACH(driver, &drivers_list, next) {
		if ((driver->drv_class & user_classes) == 0)
			continue;

		if (!jmnd_cdev_match(driver, cdev))
			continue;

		if ((cdev->classes_loaded & driver->drv_class) && !driver->probe_again) {
			JMND2_COMMON_LOG(ERR, "device %s is already probed by %s",
					cdev->dev->name, driver->name);
			ret = -EEXIST;
			goto probe_err;
		}

		ret = driver->probe(cdev);
		if (ret != 0) {
			JMND2_COMMON_LOG(ERR, "Failed to load driver %s",
					driver->name);
			goto probe_err;
		}
		enabled_classes |= driver->drv_class;
	}
	if (!ret) {
		cdev->classes_loaded |= enabled_classes;
		return 0;
	}

probe_err:
	enabled_classes &= ~cdev->classes_loaded;
	drivers_remove(cdev, enabled_classes);

	return ret;
}

static struct jmnd_common_device *
to_jmnd_device(struct rte_device *dev)
{
	struct jmnd_common_device *cdev;

	pthread_mutex_lock(&devices_list_lock);
	TAILQ_FOREACH(cdev, &devices_list, next) {
		if (dev == cdev->dev)
			break;
	}
	pthread_mutex_unlock(&devices_list_lock);
	return cdev;
}

static void
jmnd_common_dev_release(struct jmnd_common_device *cdev)
{
	if (cdev == NULL)
		return;

	pthread_mutex_lock(&devices_list_lock);
	TAILQ_REMOVE(&devices_list, cdev, next);
	pthread_mutex_unlock(&devices_list_lock);

	free(cdev);
}

int
jmnd2_common_dev_remove(struct rte_device *dev)
{
	int ret = -ENODEV;
	struct jmnd_common_device *cdev = to_jmnd_device(dev);

	if (cdev) {
		ret = drivers_remove(cdev, cdev->classes_loaded);
		if (ret == 0) {
			if (jmnd2_dev_is_pci(cdev->dev))
				rte_pci_unmap_device(RTE_BUS_DEVICE(cdev->dev,
						struct rte_pci_device));

			jmnd_common_dev_release(cdev);
		}
	}

	return ret;
}

static struct jmnd_common_device *
jmnd_common_dev_create(struct rte_device *dev)
{
	struct jmnd_common_device *cdev;

	cdev = calloc(1, sizeof(*cdev));
	if (!cdev) {
		JMND2_COMMON_LOG(ERR, "Device allocation failure.");
		rte_errno = ENOMEM;
		return NULL;
	}
	cdev->dev = dev;

	pthread_mutex_lock(&devices_list_lock);
	TAILQ_INSERT_HEAD(&devices_list, cdev, next);
	pthread_mutex_unlock(&devices_list_lock);
	return cdev;
}

int
jmnd2_common_dev_probe(struct rte_device *dev, uint32_t dev_class)
{
	uint32_t classes = dev_class;
	int ret = 0;
	struct jmnd_common_device *cdev = NULL;
	struct rte_pci_device *pci_dev = NULL;
	bool pci_dev_mapped = false;

	JMND2_COMMON_LOG(INFO, "probe device \"%s\".", dev->name);
	cdev = to_jmnd_device(dev);
	if (cdev != NULL) {
		/*
		 * Probe again: the device is already mapped and initialized,
		 * only let the class drivers probe again.
		 */
		if (classes & ~cdev->classes_loaded) {
			JMND2_COMMON_LOG(ERR, "cannot add classes 0x%x to probed device %s",
					classes & ~cdev->classes_loaded, dev->name);
			ret = -ENOTSUP;
		} else {
			ret = drivers_probe(classes, cdev);
		}
		return ret;
	}

	cdev = jmnd_common_dev_create(dev);
	if (!cdev) {
		JMND2_COMMON_LOG(ERR, "create jmnd dev err!");
		ret = -ENOMEM;
		goto class_err;
	}

	if (jmnd2_dev_is_pci(dev)) {
		pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
		ret = rte_pci_map_device(pci_dev);
		if (ret) {
			JMND2_COMMON_LOG(WARNING, "failed to map pci device, ret=%d!", ret);
			goto class_err;
		}
		pci_dev_mapped = true;
		cdev->pub_data.bar_addr[0] = (void *)pci_dev->mem_resource[0].addr;
		JMND2_COMMON_LOG(DEBUG, "bar0 mapped, len=%zu",
				 (size_t)pci_dev->mem_resource[0].len);
	}

	/* load the class drivers */
	ret = drivers_probe(classes, cdev);
	if (ret != 0) {
		JMND2_COMMON_LOG(ERR, "classes 0x%x, no matching driver loaded", classes);
		goto class_err;
	}

	return 0;
class_err:
	if (pci_dev_mapped && jmnd2_dev_is_pci(dev)) {
		pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
		rte_pci_unmap_device(pci_dev);
	}
	jmnd_common_dev_release(cdev);
	return ret;
}
