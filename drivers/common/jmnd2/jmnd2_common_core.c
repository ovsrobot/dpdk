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
#include <rte_cycles.h>
#include <rte_errno.h>
#include <rte_io.h>

#include "jmnd2_cmd_api.h"
#include "jmnd2_common_core.h"

static pthread_mutex_t devices_list_lock = PTHREAD_MUTEX_INITIALIZER;
static bool jmnd_common_initialized;

/* Head of list of drivers. */
static TAILQ_HEAD(jmnd_drivers, jmnd_class_driver) drivers_list =
				TAILQ_HEAD_INITIALIZER(drivers_list);

/* Head of devices. */
static TAILQ_HEAD(jmnd_devices, jmnd_common_device) devices_list =
				TAILQ_HEAD_INITIALIZER(devices_list);

/* Read a structure from the BAR with 32-bit accesses. */
static void
jmnd_bar_read(const void *addr, void *dst, size_t len)
{
	const uint8_t *src = addr;
	uint8_t *out = dst;
	uint32_t val;
	size_t i;

	for (i = 0; i + sizeof(val) <= len; i += sizeof(val)) {
		val = rte_read32(src + i);
		memcpy(out + i, &val, sizeof(val));
	}

	for (; i < len; i++)
		out[i] = rte_read8(src + i);
}

static void
jmnd_dev_status_set(struct jmnd_common_space *space, uint8_t status)
{
	rte_write8(rte_read8(&space->dev_status) | status, &space->dev_status);
}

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

static int
jmnd_cap_get(struct jmnd_public_data *pub_data, struct jmnd_desc_header *desc_header,
	     uint64_t bar0_len)
{
	uint8_t *p = NULL;
	struct jmnd_desc_body_type desc_body = { 0 };
	uint8_t *space_addr = NULL;
	uint64_t desc_end;
	uint64_t cap_offset;

	if (desc_header->magic_num != JMND_MAGIC_NUM) {
		JMND2_COMMON_LOG(ERR, "invalid desc!");
		return INIT_DESC_HEADER_ERR;
	}

	desc_end = (uint64_t)JMND_BAR0_FOR_VIRTIO + sizeof(struct jmnd_desc_header) +
		(uint64_t)desc_header->cap_cnt * JMND_CAP_DESC_LEN;
	if (desc_end > bar0_len) {
		JMND2_COMMON_LOG(ERR, "cap desc table (cnt %u) exceeds bar0!",
				desc_header->cap_cnt);
		return INIT_DESC_HEADER_ERR;
	}

	p = (uint8_t *)pub_data->bar_addr[0] +
		JMND_BAR0_FOR_VIRTIO + sizeof(struct jmnd_desc_header);
	for (uint16_t i = 0; i < desc_header->cap_cnt; i++) {
		jmnd_bar_read(p, &desc_body, sizeof(desc_body));
		JMND2_COMMON_LOG(DEBUG, "cap type %u, offset %u, len %u", desc_body.cap_type,
				desc_body.offset, desc_body.length);
		cap_offset = (uint64_t)desc_body.offset * 4096;
		if (cap_offset >= bar0_len) {
			JMND2_COMMON_LOG(ERR, "cap offset %u exceeds bar0!",
					desc_body.offset);
			return INIT_DESC_HEADER_ERR;
		}
		space_addr = (uint8_t *)pub_data->bar_addr[0] + cap_offset;
		if (desc_body.cap_type == JMND_NET_SPACE_TYPE) {
			if (sizeof(struct jmnd_net_cfg_space) > bar0_len - cap_offset) {
				JMND2_COMMON_LOG(ERR, "net cfg space exceeds bar0!");
				return INIT_DESC_HEADER_ERR;
			}
			pub_data->cfg.p_net_cfg_space =
				(struct jmnd_net_cfg_space *)space_addr;
		}
		p += JMND_CAP_DESC_LEN;
	}

	if (!pub_data->cfg.p_net_cfg_space) {
		JMND2_COMMON_LOG(ERR, "no net cfg space!");
		return INIT_NO_NET_CAP_ERR;
	}

	return INIT_NO_ERR;
}

static int
jmnd_event_path_setup(struct jmnd_public_data *pub_data)
{
	struct jmnd_common_space *p_com_space = pub_data->cfg.p_common_cfg_space;

	rte_write16(JMND_MSI_NO_VECTOR, &p_com_space->event_vector);

	return INIT_NO_ERR;
}

static int
jmnd_cmd_path_setup(struct jmnd_common_device *cdev)
{
	char name[JMND_CMD_CHANNEL_NAME_SIZE] = {0};
	char devname[PCI_PRI_STR_SIZE];
	struct rte_pci_device *pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
	struct jmnd_cmd_channel_param param = {};
	struct jmnd_public_data *pub_data = &cdev->pub_data;

	/* The name is used for memzones, it must be unique across PCI domains. */
	rte_pci_device_name(&pci_dev->addr, devname, sizeof(devname));
	snprintf(name, sizeof(name), "%s_cmdp", devname);
	param.channel_type = JMND_CMD_CHANNEL_CMD_PATH;
	param.param.adminq.cfg = pub_data->cfg.p_common_cfg_space;
	param.param.adminq.entry_num = 1;
	pub_data->cmd_channel = jmnd2_cmd_channel_create(name, &param);

	if (pub_data->cmd_channel == NULL)
		return -1;
	return 0;
}

static int
jmnd_cap_nego(struct jmnd_common_device *cdev, uint64_t bar0_len)
{
	uint8_t *p = NULL;
	struct jmnd_desc_header desc_header = { 0 };
	struct jmnd_common_space *space;
	uint32_t wait_times = 0;
	uint8_t dev_status;
	int ret;
	uint8_t ctrl_path_caps = 0;
	uint8_t ctrl_path_status = 0;
	struct jmnd_public_data *pub_data = &cdev->pub_data;
	uint64_t common_offset;

	if (pub_data->bar_addr[0] == NULL ||
	    bar0_len < JMND_BAR0_FOR_VIRTIO + sizeof(desc_header)) {
		JMND2_COMMON_LOG(ERR, "invalid bar0 addr or len!");
		return INIT_DESC_HEADER_ERR;
	}

	/* load the descriptor header */
	p = (uint8_t *)pub_data->bar_addr[0] + JMND_BAR0_FOR_VIRTIO;
	jmnd_bar_read(p, &desc_header, sizeof(desc_header));
	JMND2_COMMON_LOG(DEBUG, "desc header magic num 0x%x", desc_header.magic_num);
	JMND2_COMMON_LOG(DEBUG, "cap_count = %#x len = %#x offset = %#x",
			desc_header.cap_cnt, desc_header.config_len, desc_header.config_offset);

	if (desc_header.magic_num != JMND_MAGIC_NUM) {
		JMND2_COMMON_LOG(ERR, "invalid desc magic 0x%x!", desc_header.magic_num);
		return INIT_DESC_HEADER_ERR;
	}

	/* the offset is in units of 4 bytes */
	common_offset = (uint64_t)desc_header.config_offset * sizeof(uint32_t);
	if (common_offset >= bar0_len ||
	    sizeof(struct jmnd_common_space) > bar0_len - common_offset) {
		JMND2_COMMON_LOG(ERR, "common cfg space offset %u exceeds bar0!",
				desc_header.config_offset);
		return INIT_DESC_HEADER_ERR;
	}
	space = (struct jmnd_common_space *)((uint32_t *)pub_data->bar_addr[0] +
					     desc_header.config_offset);
	pub_data->cfg.p_common_cfg_space = space;

	/* reset the device and wait for dev_status to be cleared */
	rte_write8(JMND_DEV_RESET, &space->reset_dev);
	do {
		rte_delay_us_sleep(100);
		wait_times++;
		dev_status = rte_read8(&space->dev_status);
	} while (wait_times < JMND_WAIT_DEV_STATUS_TO_INIT_TIMES &&
		 dev_status != JMND_DEV_STATUS_INIT);

	if (dev_status != JMND_DEV_STATUS_INIT) {
		JMND2_COMMON_LOG(ERR, "device reset(%d) failed!", dev_status);
		jmnd_dev_status_set(space, JMND_DEV_STATUS_FAIL);
		return INIT_RESET_FAIL;
	}

	jmnd_dev_status_set(space, JMND_DEV_STATUS_ACK | JMND_DEV_STATUS_DRIVER);
	JMND2_COMMON_LOG(DEBUG, "set common config space dev status to ACK and DRIVER");
	ret = jmnd_cap_get(pub_data, &desc_header, bar0_len);
	if (ret < 0) {
		JMND2_COMMON_LOG(ERR, "get cap err! ret = %d", ret);
		return ret;
	}

	jmnd_dev_status_set(space, JMND_DEV_STATUS_CAPS_OK);
	JMND2_COMMON_LOG(DEBUG, "set common config space dev status to CAPS OK");

	/* read ctrl path caps and config path */
	ctrl_path_caps = rte_read8(&space->ctrl_path_caps);

	if (ctrl_path_caps & JMND_COMMAND_PATH) {
		JMND2_COMMON_LOG(DEBUG, "need init command path!");
		ret = jmnd_cmd_path_setup(cdev);
	} else {
		JMND2_COMMON_LOG(ERR, "need cap command path!");
		return -1;
	}

	if (ret < 0) {
		JMND2_COMMON_LOG(ERR, "cmd path setup err! ret = %d", ret);
		return ret;
	}

	if (ctrl_path_caps & JMND_EVENT_PATH) {
		ret = jmnd_event_path_setup(pub_data);
		if (ret < 0) {
			JMND2_COMMON_LOG(ERR, "event_path setup err! ret = %d", ret);
			return ret;
		}
	}

	ctrl_path_status = rte_read8(&space->ctrl_path_status);

	if (!(ctrl_path_status & JMND_COMMAND_PATH_OK) && !(ctrl_path_status & JMND_ADMIN_Q_OK)) {
		JMND2_COMMON_LOG(ERR, "ctrl path status err! (%d)", ctrl_path_status);
		jmnd_dev_status_set(space, JMND_DEV_STATUS_FAIL);
		return INIT_CTRL_PATH_ERR;
	}

	jmnd_dev_status_set(space, JMND_DEV_STATUS_CTRL_PATH_OK);
	JMND2_COMMON_LOG(DEBUG, "ctrl path(%d) init success!", ctrl_path_status);

	return INIT_NO_ERR;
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

	if (rte_eal_process_type() == RTE_PROC_PRIMARY && cdev->pub_data.cmd_channel != NULL)
		jmnd2_cmd_channel_destroy(cdev->pub_data.cmd_channel);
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
		/* The command channel is only used by the primary process. */
		if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
			ret = jmnd_cap_nego(cdev, pci_dev->mem_resource[0].len);
			if (ret < 0) {
				JMND2_COMMON_LOG(ERR, "cap nego or channel init failed");
				goto class_err;
			}
		}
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
