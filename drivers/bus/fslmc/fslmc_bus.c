/* SPDX-License-Identifier: BSD-3-Clause
 *
 *   Copyright 2016,2018-2026 NXP
 *
 */

#include <uapi/linux/vfio.h>

#include <string.h>
#include <dirent.h>
#include <stdalign.h>
#include <stdbool.h>
#include <sys/mman.h>

#include <eal_export.h>
#include <rte_log.h>
#include <bus_driver.h>
#include <rte_malloc.h>
#include <rte_devargs.h>
#include <rte_memcpy.h>
#include <ethdev_driver.h>
#include <rte_mbuf_dyn.h>
#include <dev_vfio.h>

#include "private.h"
#include <fslmc_vfio.h>
#include "fslmc_logs.h"

#include <dpaax_iova_table.h>

#define VFIO_IOMMU_GROUP_PATH "/sys/kernel/iommu_groups"

struct rte_bus rte_fslmc_bus;
static struct rte_fslmc_bus_info fslmc_bus_info;
static struct rte_dpaa2_object_list fslmc_control_handlers =
	TAILQ_HEAD_INITIALIZER(fslmc_control_handlers);

struct fslmc_dev_desc {
	uint32_t dev_count;
	const char *type_name;
};

static struct fslmc_dev_desc s_fslmc_dev_desc[DPAA2_DEVTYPE_MAX] = {
	[DPAA2_ETH] = {.type_name = "dpni"},
	[DPAA2_CRYPTO] = {.type_name = "dpseci"},
	[DPAA2_CON] = {.type_name = "dpcon"},
	[DPAA2_BPOOL] = {.type_name = "dpbp"},
	[DPAA2_IO] = {.type_name = "dpio"},
	[DPAA2_CI] = {.type_name = "dpci"},
	[DPAA2_MPORTAL] = {.type_name = "dpmcp"},
	[DPAA2_QDMA] = {.type_name = "dpdmai"},
	[DPAA2_MUX] = {.type_name = "dpdmux"},
	[DPAA2_SW] = {.type_name = "dpsw"},
	[DPAA2_DPRTC] = {.type_name = "dprtc"},
	[DPAA2_DPRC] = {.type_name = "dprc"},
	[DPAA2_MAC] = {.type_name = "dpmac"},
	[DPAA2_UNKNOWN] = {.type_name = "unknown"},
};

/*
 * Control devices (MPORTAL, IO, CON, CI, BPOOL, MUX, DPRC) are bus infrastructure,
 * not regular devices. They are initialized during scan/setup and don't participate
 * in normal probe/unplug. Keep them in a separate list to avoid interference with
 * generic bus operations.
 */
RTE_TAILQ_HEAD(fslmc_control_device_list, rte_device);
static struct fslmc_control_device_list fslmc_control_devices =
	TAILQ_HEAD_INITIALIZER(fslmc_control_devices);

#define DPAA2_SEQN_DYNFIELD_NAME "dpaa2_seqn_dynfield"
RTE_EXPORT_INTERNAL_SYMBOL(dpaa2_seqn_dynfield_offset)
int dpaa2_seqn_dynfield_offset = -1;

/** For LX2160A, LS2088A and LS1088A*/
#define WRIOP_CCSR_BASE 0x8b80000
#define WRIOP_CCSR_CTLU_OFFSET 0
#define WRIOP_CCSR_CTLU_PARSER_OFFSET 0
#define WRIOP_CCSR_CTLU_PARSER_INGRESS_OFFSET 0

#define WRIOP_INGRESS_PARSER_PHY \
	(WRIOP_CCSR_BASE + WRIOP_CCSR_CTLU_OFFSET + \
	WRIOP_CCSR_CTLU_PARSER_OFFSET + \
	WRIOP_CCSR_CTLU_PARSER_INGRESS_OFFSET)

struct __rte_packed_begin dpaa2_parser_ccsr {
	uint32_t psr_cfg;
	uint32_t psr_idle;
	uint32_t psr_pclm;
	uint8_t psr_ver_min;
	uint8_t psr_ver_maj;
	uint8_t psr_id1_l;
	uint8_t psr_id1_h;
	uint32_t psr_rev2;
	uint8_t rsv[0x2c];
	uint8_t sp_ins[4032];
} __rte_packed_end;

#define SP_PROTOCOL_MAGIC_DATA 0xabcd
#define SP_PROTOCOL_MAGIC_OFFSET 0x4

/** Number of soft parser firmware bytes reported for debugging. */
#define SP_PRINT_LEN 128
/** Firmware bytes logged per debug line. */
#define SP_DUMP_BYTES_PER_LINE 16

static void
fslmc_detect_soft_parser_protocol(void)
{
	int fd, i, pos = 0;
	void *map_addr = NULL;
	const struct dpaa2_parser_ccsr *parser_ccsr = NULL;
	const uint16_t *magic_num;
	char line[SP_DUMP_BYTES_PER_LINE * 3 + 1];

	fd = open("/dev/mem", O_RDONLY | O_SYNC);
	if (fd < 0) {
		DPAA2_BUS_DEBUG("open \"/dev/mem\" ERROR(%d)", fd);
		goto exit;
	}

	map_addr = mmap(NULL, sizeof(struct dpaa2_parser_ccsr),
		PROT_READ, MAP_SHARED, fd,
		WRIOP_INGRESS_PARSER_PHY);
	if (map_addr == MAP_FAILED) {
		DPAA2_BUS_DEBUG("Map 0x%" PRIx64 "(size=0x%zx) failed",
			(uint64_t)WRIOP_INGRESS_PARSER_PHY,
			sizeof(struct dpaa2_parser_ccsr));
		map_addr = NULL;
		goto exit;
	}
	parser_ccsr = map_addr;

	DPAA2_BUS_DEBUG("Soft ParserID:0x%02x%02x, Rev:maj(%02x), min(%02x)",
		parser_ccsr->psr_id1_h, parser_ccsr->psr_id1_l,
		parser_ccsr->psr_ver_maj, parser_ccsr->psr_ver_min);

	magic_num = (const void *)&parser_ccsr->sp_ins[SP_PROTOCOL_MAGIC_OFFSET];
	if (*magic_num == SP_PROTOCOL_MAGIC_DATA) {
		fslmc_bus_info.sp_protocol = true;
		DPAA2_BUS_DEBUG("Soft parser protocol support.");
		DPAA2_BUS_DEBUG("First %d bytes of sp protocol firmware:", SP_PRINT_LEN);
		for (i = 0; i < SP_PRINT_LEN; i++) {
			pos += snprintf(&line[pos], sizeof(line) - pos,
				"%02x ", parser_ccsr->sp_ins[i]);
			if ((i + 1) % SP_DUMP_BYTES_PER_LINE == 0) {
				DPAA2_BUS_DEBUG("%s", line);
				pos = 0;
			}
		}
		if (pos)
			DPAA2_BUS_DEBUG("%s", line);
	}

exit:
	if (map_addr)
		munmap(map_addr, sizeof(struct dpaa2_parser_ccsr));
	if (fd >= 0)
		close(fd);
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_fslmc_get_device_count)
uint32_t
rte_fslmc_get_device_count(enum rte_dpaa2_dev_type device_type)
{
	if (device_type >= DPAA2_DEVTYPE_MAX)
		return 0;
	return s_fslmc_dev_desc[device_type].dev_count;
}

static int
fslmc_dev_compare_id(enum rte_dpaa2_dev_type type1, uint16_t object_id1,
	enum rte_dpaa2_dev_type type2, uint16_t object_id2)
{
	uint32_t dev1_id, dev2_id;

	dev1_id = ((uint32_t)type1) << 16 | object_id1;
	dev2_id = ((uint32_t)type2) << 16 | object_id2;

	return (dev1_id > dev2_id) - (dev1_id < dev2_id);
}

static int
fslmc_dev_cmp_order(const struct rte_dpaa2_device *dev1,
	const struct rte_dpaa2_device *dev2)
{
	return fslmc_dev_compare_id(dev1->dev_type, dev1->object_id,
		dev2->dev_type, dev2->object_id);
}

static void
fslmc_insert_dev_in_list(struct rte_dpaa2_device *newdev)
{
	int comp, inserted = 0;
	struct rte_dpaa2_device *dev = NULL;

	RTE_BUS_FOREACH_DEV(dev, &rte_fslmc_bus) {
		comp = fslmc_dev_cmp_order(newdev, dev);
		if (comp < 0) {
			rte_bus_insert_device(&rte_fslmc_bus, &dev->device, &newdev->device);
			inserted = 1;
			break;
		}
	}

	if (!inserted)
		rte_bus_add_device(&rte_fslmc_bus, &newdev->device);

	if (newdev->dev_type < DPAA2_DEVTYPE_MAX)
		s_fslmc_dev_desc[newdev->dev_type].dev_count++;
}

static void
fslmc_dev_free_devargs(struct rte_dpaa2_device *dev)
{
	if (!dev->devargs_owned)
		return;

	rte_devargs_reset(dev->device.devargs);
	free(dev->device.devargs);
	dev->device.devargs = NULL;
	dev->devargs_owned = false;
}

static void
fslmc_bus_free_device(struct rte_device *rte_dev)
{
	struct rte_dpaa2_device *dev = RTE_BUS_DEVICE(rte_dev, *dev);

	if (dev->dev_type < DPAA2_DEVTYPE_MAX)
		s_fslmc_dev_desc[dev->dev_type].dev_count--;
	fslmc_dev_free_devargs(dev);
	free(dev);
}

static void
fslmc_bus_remove_device(struct rte_dpaa2_device *dev)
{
	rte_bus_remove_device(&rte_fslmc_bus, &dev->device);
	fslmc_bus_free_device(&dev->device);
}

static void
fslmc_insert_control_dev_in_list(struct rte_dpaa2_device *dev)
{
	struct rte_device *rte_dev;
	struct rte_device *prev;

	prev = NULL;
	TAILQ_FOREACH(rte_dev, &fslmc_control_devices, next) {
		if (fslmc_dev_cmp_order(dev, RTE_BUS_DEVICE(rte_dev, *dev)) < 0)
			break;
		prev = rte_dev;
	}

	if (prev != NULL)
		TAILQ_INSERT_AFTER(&fslmc_control_devices, prev, &dev->device, next);
	else
		TAILQ_INSERT_HEAD(&fslmc_control_devices, &dev->device, next);

	if (dev->dev_type < DPAA2_DEVTYPE_MAX)
		s_fslmc_dev_desc[dev->dev_type].dev_count++;
}

static void
fslmc_remove_control_device(struct rte_dpaa2_device *dev)
{
	TAILQ_REMOVE(&fslmc_control_devices, &dev->device, next);
	fslmc_bus_free_device(&dev->device);
}

static void
fslmc_dump_device_list(void)
{
	struct rte_dpaa2_device *dev;
	struct rte_device *rte_dev;

	/* Only if the log level has been set to Debugging, print list */
	if (rte_log_can_log(dpaa2_logtype_bus, RTE_LOG_DEBUG)) {
		DPAA2_BUS_LOG(DEBUG, "List of devices scanned on bus:");
		RTE_BUS_FOREACH_DEV(dev, &rte_fslmc_bus) {
			DPAA2_BUS_LOG(DEBUG, "\t\t%s", dev->device.name);
		}
		DPAA2_BUS_LOG(DEBUG, "List of control devices:");
		TAILQ_FOREACH(rte_dev, &fslmc_control_devices, next) {
			dev = RTE_BUS_DEVICE(rte_dev, struct rte_dpaa2_device);
			DPAA2_BUS_LOG(DEBUG, "\t\t%s", dev->device.name);
		}
	}
}

static int
fslmc_dev_get_type_by_name(const char *name, size_t len,
	enum rte_dpaa2_dev_type *dev_type)
{
	enum rte_dpaa2_dev_type i;
	const char *type_name;

	for (i = 0; i < DPAA2_DEVTYPE_MAX; i++) {
		type_name = s_fslmc_dev_desc[i].type_name;
		if (strlen(type_name) == len && !strncmp(type_name, name, len)) {
			*dev_type = i;
			return 0;
		}
	}

	return -EINVAL;
}

#define FSLMC_IS_BUS_OR_NAME_PREFIX(name, prefix_len, bus_name) \
	(((prefix_len) == strlen((bus_name)) && \
	!strncmp((name), (bus_name), strlen((bus_name)))) || \
	((prefix_len) == (sizeof("name") - 1) && \
	!strncmp((name), "name", sizeof("name") - 1)))

static int
fslmc_dev_parse_name(const char *name, const char **obj_name,
	enum rte_dpaa2_dev_type *dev_type, bool *has_object_id,
	uint16_t *object_id)
{
	size_t bus_len, type_len, prefix_len;
	const char *dev = name, *sep, *dot, *bus_name, *id;
	enum rte_dpaa2_dev_type parsed_dev_type;
	uint32_t parsed_object_id = 0;
	int ret;

	if (!name || !has_object_id)
		return -EINVAL;

	bus_name = rte_bus_name(&rte_fslmc_bus);
	bus_len = strlen(bus_name);
	sep = strchr(name, ':');
	if (sep) {
		prefix_len = sep - name;
		if (!FSLMC_IS_BUS_OR_NAME_PREFIX(name, prefix_len, bus_name))
			return -EINVAL;
		dev = sep + 1;
	} else {
		sep = strchr(name, '=');
		if (sep) {
			prefix_len = sep - name;
			if (!FSLMC_IS_BUS_OR_NAME_PREFIX(name, prefix_len, bus_name))
				return -EINVAL;
			dev = sep + 1;
		} else if (!strncmp(name, bus_name, bus_len) && name[bus_len] == '.') {
			dev = name + bus_len + 1;
		}
	}

	if (strnlen(dev, RTE_DEV_NAME_MAX_LEN) == RTE_DEV_NAME_MAX_LEN)
		return -EINVAL;

	dot = strchr(dev, '.');
	type_len = dot ? (size_t)(dot - dev) : strlen(dev);
	ret = fslmc_dev_get_type_by_name(dev, type_len, &parsed_dev_type);
	if (ret)
		return ret;

	if (!dot) {
		*has_object_id = false;
	} else {
		if (!dot[1])
			return -EINVAL;
		for (id = dot + 1; *id; id++) {
			if (*id < '0' || *id > '9')
				return -EINVAL;
			parsed_object_id = parsed_object_id * 10 + (*id - '0');
			if (parsed_object_id > UINT16_MAX)
				return -EINVAL;
		}
		*has_object_id = true;
		if (object_id)
			*object_id = parsed_object_id;
	}

	if (dev_type)
		*dev_type = parsed_dev_type;
	if (obj_name)
		*obj_name = dev;
	return 0;
}

static struct rte_devargs *
fslmc_dev_find_devargs(const char *name, bool *type_match)
{
	struct rte_devargs *devargs, *type_devargs = NULL;
	const char *bus_name;
	enum rte_dpaa2_dev_type dev_type, devargs_type;
	bool has_object_id, devargs_has_object_id;
	uint16_t object_id, devargs_object_id;
	int ret;

	*type_match = false;
	ret = fslmc_dev_parse_name(name, NULL, &dev_type, &has_object_id, &object_id);
	if (ret)
		return NULL;

	bus_name = rte_bus_name(&rte_fslmc_bus);
	RTE_EAL_DEVARGS_FOREACH(bus_name, devargs) {
		ret = fslmc_dev_parse_name(devargs->name, NULL, &devargs_type,
			&devargs_has_object_id, &devargs_object_id);
		if (ret || devargs_type != dev_type)
			continue;
		if (has_object_id && devargs_has_object_id &&
		    !fslmc_dev_compare_id(dev_type, object_id, devargs_type, devargs_object_id))
			return devargs;
		if (!devargs_has_object_id && !type_devargs)
			type_devargs = devargs;
	}

	*type_match = type_devargs != NULL;
	return type_devargs;
}

static int
fslmc_dev_update_devargs(struct rte_dpaa2_device *dev)
{
	struct rte_devargs *devargs, *copy = NULL;
	bool type_match;
	int ret;

	devargs = fslmc_dev_find_devargs(dev->device.name, &type_match);
	if (type_match) {
		copy = calloc(1, sizeof(*copy));
		if (!copy) {
			DPAA2_BUS_ERR("Unable to allocate devargs for %s", dev->device.name);
			return -ENOMEM;
		}

		/* Reparse so the device owns all backing strings, including layers. */
		if (devargs->bus_str) {
			ret = rte_devargs_parsef(copy, "%s%s%s%s%s",
				devargs->bus_str,
				devargs->cls_str ? "/" : "",
				devargs->cls_str ? devargs->cls_str : "",
				devargs->drv_str ? "/" : "",
				devargs->drv_str ? devargs->drv_str : "");
		} else {
			ret = rte_devargs_parsef(copy, "%s:%s,%s",
				rte_bus_name(&rte_fslmc_bus), dev->device.name,
				devargs->args ? devargs->args : "");
		}
		if (ret)
			goto error;
		/* Generic per-device cleanup must not remove the shared type template. */
		ret = rte_strscpy(copy->name, dev->device.name, sizeof(copy->name));
		if (ret < 0)
			goto error;
		copy->type = devargs->type;
		copy->policy = devargs->policy;
	}

	fslmc_dev_free_devargs(dev);
	dev->device.devargs = copy ? copy : devargs;
	dev->devargs_owned = type_match;
	return 0;

error:
	DPAA2_BUS_ERR("Unable to copy devargs for %s: %d", dev->device.name, ret);
	rte_devargs_reset(copy);
	free(copy);
	return ret;
}

static int
fslmc_scan_one_device(char *dev_name)
{
	enum rte_dpaa2_dev_type dev_type;
	struct rte_dpaa2_device *dev = NULL;
	struct rte_devargs *devargs;
	uint16_t object_id;
	bool has_object_id, type_match;
	int ret;

	if (!dev_name) {
		DPAA2_BUS_ERR("Device name is NULL");
		return -EINVAL;
	}
	ret = fslmc_dev_parse_name(dev_name, NULL, &dev_type, &has_object_id, &object_id);
	if (ret || !has_object_id) {
		DPAA2_BUS_DEBUG("Skipping non-object directory (%s)", dev_name);
		return 0;
	}

	/*
	 * DPAA2_MPORTAL and DPAA2_IO types are handled separately,
	 * see fslmc_filter_control_devices()
	 *
	 * Note: Only check for explicit blocklist (RTE_DEV_BLOCKED).
	 * Control objects (dpbp, dpcon, etc.) are required even in allowlist
	 * mode as they are initialized by fslmc_bus_process_ctrldevs(), not probed.
	 */
	if (dev_type != DPAA2_MPORTAL && dev_type != DPAA2_IO) {
		devargs = fslmc_dev_find_devargs(dev_name, &type_match);

		if (devargs && devargs->policy == RTE_DEV_BLOCKED) {
			DPAA2_BUS_DEBUG("Skipping blocklisted device (%s)", dev_name);
			return 0;
		}
	}

	/* For secondary processes, control objects are not needed */
	if (rte_eal_process_type() == RTE_PROC_SECONDARY) {
		switch (dev_type) {
		case DPAA2_ETH:
		case DPAA2_CRYPTO:
		case DPAA2_QDMA:
		case DPAA2_IO:
		case DPAA2_MPORTAL:
		case DPAA2_DPRC:
			break;
		default:
			DPAA2_BUS_DEBUG("Skipping device in secondary process (%s)", dev_name);
			return 0;
		}
	}

	dev = calloc(1, sizeof(struct rte_dpaa2_device));
	if (!dev) {
		DPAA2_BUS_ERR("Unable to allocate device object");
		return -ENOMEM;
	}

	dev->device.numa_node = SOCKET_ID_ANY;
	dev->dev_type = dev_type;
	dev->object_id = object_id;

	if (rte_strscpy(dev->name, dev_name, sizeof(dev->name)) < 0) {
		DPAA2_BUS_ERR("Unable to copy device name: %s", rte_strerror(rte_errno));
		ret = -rte_errno;
		goto cleanup;
	}
	dev->device.name = dev->name;
	ret = fslmc_dev_update_devargs(dev);
	if (ret)
		goto cleanup;
	dev->bus_info = &fslmc_bus_info;

	switch (dev_type) {
	case DPAA2_ETH:
	case DPAA2_CRYPTO:
	case DPAA2_QDMA:
		fslmc_insert_dev_in_list(dev);
		break;
	default:
		fslmc_insert_control_dev_in_list(dev);
		break;
	}

	return 0;
cleanup:
	fslmc_dev_free_devargs(dev);
	free(dev);
	return ret;
}

static int
fslmc_bus_parse(const char *name, void *addr)
{
	const char *obj_name;
	bool has_object_id;
	int ret;

	ret = fslmc_dev_parse_name(name, &obj_name, NULL, &has_object_id, NULL);
	if (ret) {
		DPAA2_BUS_DEBUG("Unknown or unsupported device (%s)", name);
		return ret;
	}

	if (addr) {
		ret = rte_strscpy(addr, obj_name, RTE_DEV_NAME_MAX_LEN);
		if (ret < 0)
			return ret;
	}
	return 0;
}

static int
fslmc_bus_dev_compare(const char *name1, const char *name2)
{
	enum rte_dpaa2_dev_type dev_type1, dev_type2;
	bool has_object_id1, has_object_id2, type_match;
	uint16_t object_id1, object_id2;
	int ret;

	ret = fslmc_dev_parse_name(name1, NULL, &dev_type1, &has_object_id1, &object_id1);
	if (ret)
		return ret;
	ret = fslmc_dev_parse_name(name2, NULL, &dev_type2, &has_object_id2, &object_id2);
	if (ret)
		return ret;
	if (dev_type1 != dev_type2)
		return fslmc_dev_compare_id(dev_type1, 0, dev_type2, 0);

	if (has_object_id1 && !has_object_id2) {
		/* Generic lookup must prefer an explicit object over its type template. */
		if (fslmc_dev_find_devargs(name1, &type_match) && !type_match)
			return 1;
	}
	if (!has_object_id1 || !has_object_id2)
		return 0;
	return fslmc_dev_compare_id(dev_type1, object_id1, dev_type2, object_id2);
}

static int
fslmc_filter_control_devices(void)
{
	bool is_dpmcp_in_blocklist = false, is_dpio_in_blocklist = false;
	int dpmcp_count = 0, dpio_count = 0;
	struct rte_dpaa2_device *dev;
	struct rte_device *rte_dev;
	struct rte_device *tmp_dev;

	/* Track MPORTAL/DPIO blocklists */
	RTE_TAILQ_FOREACH_SAFE(rte_dev, &fslmc_control_devices, next, tmp_dev) {
		dev = RTE_BUS_DEVICE(rte_dev, *dev);
		if (dev->dev_type != DPAA2_MPORTAL && dev->dev_type != DPAA2_IO)
			continue;
		/* Only check for explicit blocklist, not allowlist */
		if (dev->device.devargs && dev->device.devargs->policy == RTE_DEV_BLOCKED) {
			DPAA2_BUS_LOG(DEBUG, "%s Blocked, skipping", dev->device.name);
			if (dev->dev_type == DPAA2_MPORTAL)
				is_dpmcp_in_blocklist = true;
			else if (dev->dev_type == DPAA2_IO)
				is_dpio_in_blocklist = true;
			fslmc_remove_control_device(dev);
			continue;
		}
		if (dev->dev_type == DPAA2_MPORTAL)
			dpmcp_count++;
		else if (dev->dev_type == DPAA2_IO)
			dpio_count++;
	}

	if (dpmcp_count == 0) {
		DPAA2_BUS_ERR("No MC Portal device found");
		return -ENODEV;
	}

	/* Automatic MPORTAL split: primary keeps first, secondary keeps last */
	if (!is_dpmcp_in_blocklist) {
		int current_device = 0;
		int keep_index;

		/* Check MPORTAL availability for secondary */
		if (rte_eal_process_type() == RTE_PROC_SECONDARY && dpmcp_count < 2) {
			DPAA2_BUS_ERR("No MC Portal device found for secondary");
			return -ENODEV;
		}

		if (rte_eal_process_type() == RTE_PROC_PRIMARY)
			keep_index = 0;
		else
			keep_index = dpmcp_count - 1;

		RTE_TAILQ_FOREACH_SAFE(rte_dev, &fslmc_control_devices, next, tmp_dev) {
			dev = RTE_BUS_DEVICE(rte_dev, *dev);
			if (dev->dev_type != DPAA2_MPORTAL)
				continue;
			if (current_device != keep_index)
				fslmc_remove_control_device(dev);

			current_device++;
			if (current_device == dpmcp_count)
				break;
		}
	}

	/* Automatic DPIO split: secondary keeps last only, primary removes last */
	if (!is_dpio_in_blocklist && dpio_count > 1) {
		int last_index = dpio_count - 1;
		int current_device = 0;

		RTE_TAILQ_FOREACH_SAFE(rte_dev, &fslmc_control_devices, next, tmp_dev) {
			dev = RTE_BUS_DEVICE(rte_dev, *dev);
			if (dev->dev_type != DPAA2_IO)
				continue;

			if (rte_eal_process_type() == RTE_PROC_SECONDARY &&
					current_device != last_index) {
				fslmc_remove_control_device(dev);
			} else if (rte_eal_process_type() == RTE_PROC_PRIMARY &&
					current_device == last_index) {
				fslmc_remove_control_device(dev);
			}

			current_device++;
			if (current_device == dpio_count)
				break;
		}
	}

	if (rte_eal_process_type() == RTE_PROC_PRIMARY)
		fslmc_bus_info.rtc_handle = dpaa2_alloc_dprtc_dev();

	return 0;
}

static int
fslmc_bus_scan(void)
{
	struct rte_dpaa2_device *dev;
	int ret;
	char fslmc_dirpath[PATH_MAX];
	DIR *dir;
	struct dirent *entry;
	static int process_once;
	int groupid;
	char *group_name;
	bool has_object_id;

	if (process_once) {
		DPAA2_BUS_DEBUG("Fslmc bus already scanned. Not rescanning");
		RTE_BUS_FOREACH_DEV(dev, &rte_fslmc_bus) {
			ret = fslmc_dev_parse_name(dev->device.name, NULL, NULL,
				&has_object_id, NULL);
			if (!ret && !has_object_id)
				ret = -EINVAL;
			if (ret) {
				DPAA2_BUS_ERR("Invalid device found: (%s)", dev->device.name);
				goto scan_fail;
			}
			ret = fslmc_dev_update_devargs(dev);
			if (ret)
				goto scan_fail;
		}
		return 0;
	}

	/* Now we only support single group per process.*/
	group_name = getenv("DPRC");
	if (!group_name) {
		DPAA2_BUS_DEBUG("DPAA2: DPRC not available");
		ret = -EINVAL;
		goto scan_fail;
	}

	/* for container groups to work, VFIO must be in group mode */
	if (dev_vfio_get_mode() != DEV_VFIO_MODE_GROUP) {
		DPAA2_BUS_DEBUG("DPAA2: VFIO not in group mode");
		ret = -EINVAL;
		goto scan_fail;
	}

	ret = fslmc_vfio_get_container_group(group_name, &groupid);
	if (ret != 0)
		goto scan_fail;

	/* Scan devices on the group */
	sprintf(fslmc_dirpath, "%s/%s", SYSFS_FSL_MC_DEVICES, group_name);
	dir = opendir(fslmc_dirpath);
	if (!dir) {
		DPAA2_BUS_ERR("Unable to open VFIO group directory");
		goto scan_fail;
	}
	fslmc_detect_soft_parser_protocol();

	/* Scan the DPRC container object */
	ret = fslmc_scan_one_device(group_name);
	if (ret != 0) {
		/* Error in parsing directory - exit gracefully */
		goto scan_fail_cleanup;
	}

	while ((entry = readdir(dir)) != NULL) {
		if (entry->d_name[0] == '.' || entry->d_type != DT_DIR)
			continue;
		ret = fslmc_dev_parse_name(entry->d_name, NULL, NULL, &has_object_id, NULL);
		if (ret || !has_object_id)
			continue;

		ret = fslmc_scan_one_device(entry->d_name);
		if (ret != 0) {
			/* Error in parsing directory - exit gracefully */
			goto scan_fail_cleanup;
		}
	}

	closedir(dir);

	DPAA2_BUS_INFO("FSLMC Bus scan completed");
	/* If debugging is enabled, device list is dumped to log output */
	fslmc_dump_device_list();

	process_once = 1;

	return 0;

scan_fail_cleanup:
	closedir(dir);

	while (!TAILQ_EMPTY(&fslmc_control_devices)) {
		struct rte_device *rte_dev = TAILQ_FIRST(&fslmc_control_devices);

		dev = RTE_BUS_DEVICE(rte_dev, *dev);
		fslmc_remove_control_device(dev);
	}

	RTE_BUS_FOREACH_DEV(dev, &rte_fslmc_bus)
		fslmc_bus_remove_device(dev);
scan_fail:
	DPAA2_BUS_DEBUG("FSLMC Bus Not Available. Skipping (%d)", ret);
	/* Irrespective of failure, scan only return success */
	return 0;
}

static const struct rte_dpaa2_object *
fslmc_bus_find_control_handler(enum rte_dpaa2_dev_type dev_type)
{
	struct rte_dpaa2_object *object;

	TAILQ_FOREACH(object, &fslmc_control_handlers, next) {
		if (object->dev_type == dev_type)
			return object;
	}

	return NULL;
}

static int
fslmc_bus_process_ctrldev(struct rte_dpaa2_device *dev)
{
	struct vfio_device_info device_info = { .argsz = sizeof(device_info) };
	const struct rte_dpaa2_object *object;
	int dev_fd, ret, cleanup_ret;

	ret = fslmc_vfio_setup_device(dev->device.name, &dev_fd, &device_info);
	if (ret)
		return ret;

	object = fslmc_bus_find_control_handler(dev->dev_type);
	if (object) {
		ret = object->create(dev_fd, &device_info, dev);
		if (ret)
			goto error;
	}

	dev->control_initialized = true;
	DPAA2_BUS_DEBUG("Device (%s) initialized", dev->device.name);
	return 0;

error:
	DPAA2_BUS_ERR("Unable to create %s: %d", dev->device.name, ret);
	cleanup_ret = fslmc_vfio_release_device(dev->device.name);
	if (cleanup_ret)
		DPAA2_BUS_WARN("Unable to release %s after create failure: %d",
			dev->device.name, cleanup_ret);
	return ret;
}

static int
fslmc_bus_close_ctrldev(struct rte_dpaa2_device *dev)
{
	const struct rte_dpaa2_object *object;
	int ret;

	if (!dev->control_initialized)
		return 0;

	object = fslmc_bus_find_control_handler(dev->dev_type);
	if (object && object->close)
		object->close(dev->object_id);

	dev->control_initialized = false;
	ret = fslmc_vfio_release_device(dev->device.name);
	if (ret)
		return ret;
	DPAA2_BUS_DEBUG("Device (%s) closed", dev->device.name);
	return 0;
}

static int
fslmc_bus_process_ctrldevs(void)
{
	struct rte_dpaa2_device *dev;
	struct rte_device *rte_dev;
	struct rte_device *tmp_dev;
	int ret;

	/* Process MPORTAL before devices that use its MC portal. */
	RTE_TAILQ_FOREACH_SAFE(rte_dev, &fslmc_control_devices, next, tmp_dev) {
		dev = RTE_BUS_DEVICE(rte_dev, *dev);
		if (dev->dev_type != DPAA2_MPORTAL)
			continue;
		ret = fslmc_vfio_process_mcp(dev, &fslmc_bus_info);
		if (ret) {
			DPAA2_BUS_ERR("Unable to map MC Portal");
			return ret;
		}
		fslmc_remove_control_device(dev);
		break;
	}

	RTE_TAILQ_FOREACH_SAFE(rte_dev, &fslmc_control_devices, next, tmp_dev) {
		dev = RTE_BUS_DEVICE(rte_dev, *dev);
		if (dev->dev_type == DPAA2_MPORTAL)
			fslmc_remove_control_device(dev);
	}

	/* DPRC setup updates endpoints before the other devices are initialized. */
	RTE_TAILQ_FOREACH_SAFE(rte_dev, &fslmc_control_devices, next, tmp_dev) {
		dev = RTE_BUS_DEVICE(rte_dev, *dev);
		if (dev->dev_type != DPAA2_DPRC)
			continue;
		ret = fslmc_bus_process_ctrldev(dev);
		if (ret) {
			DPAA2_BUS_ERR("Unable to process dprc");
			return ret;
		}
		fslmc_remove_control_device(dev);
	}

	RTE_TAILQ_FOREACH_SAFE(rte_dev, &fslmc_control_devices, next, tmp_dev) {
		dev = RTE_BUS_DEVICE(rte_dev, *dev);
		switch (dev->dev_type) {
		case DPAA2_CON:
		case DPAA2_CI:
		case DPAA2_BPOOL:
		case DPAA2_DPRTC:
		case DPAA2_MUX:
		case DPAA2_IO:
			ret = fslmc_bus_process_ctrldev(dev);
			if (ret) {
				DPAA2_BUS_DEBUG("Dev (%s) init failed", dev->device.name);
				return ret;
			}
			break;
		default:
			DPAA2_BUS_DEBUG("Found unknown device (%s)", dev->device.name);
			fslmc_remove_control_device(dev);
			break;
		}
	}

	return 0;
}

static int
fslmc_bus_close_group(void)
{
	struct rte_dpaa2_device *dev;
	struct rte_device *rte_dev;
	int ret, first_error = 0;

	if (fslmc_bus_info.rtc_handle)
		dpaa2_free_dprtc_dev(fslmc_bus_info.rtc_handle);
	fslmc_bus_info.rtc_handle = NULL;

	TAILQ_FOREACH(rte_dev, &fslmc_control_devices, next) {
		dev = RTE_BUS_DEVICE(rte_dev, *dev);
		ret = fslmc_bus_close_ctrldev(dev);
		if (ret && !first_error)
			first_error = ret;
	}

	ret = fslmc_vfio_clear_group();
	if (ret && !first_error)
		first_error = ret;

	return first_error;
}

/* Bus initialization needs the DPDK heap and DMA mapping of the memory
 * segments, which EAL only sets up after the bus scan, so it is done here.
 */
static int
fslmc_bus_probe(struct rte_bus *bus)
{
	static const struct rte_mbuf_dynfield dpaa2_seqn_dynfield_desc = {
		.name = DPAA2_SEQN_DYNFIELD_NAME,
		.size = sizeof(struct dpaa2_seq_t),
		.align = alignof(struct dpaa2_seq_t),
	};
	int ret, cleanup_ret;

	if (TAILQ_EMPTY(&rte_fslmc_bus.device_list) && TAILQ_EMPTY(&fslmc_control_devices))
		return 0;

	dpaa2_seqn_dynfield_offset =
		rte_mbuf_dynfield_register(&dpaa2_seqn_dynfield_desc);
	if (dpaa2_seqn_dynfield_offset < 0) {
		DPAA2_BUS_ERR("Failed to register mbuf field for dpaa sequence number");
		return dpaa2_seqn_dynfield_offset;
	}

	ret = fslmc_vfio_setup_group();
	if (ret) {
		DPAA2_BUS_ERR("Unable to setup VFIO %d", ret);
		return ret;
	}

	/* Map existing segments as well as, in case of hotpluggable memory,
	 * install callback handler.
	 */
	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		ret = fslmc_vfio_dmamap();
		if (ret) {
			DPAA2_BUS_ERR("Unable to DMA map existing VAs: (%d)", ret);
			DPAA2_BUS_ERR("FSLMC VFIO Mapping failed");
			goto vfio_close_group;
		}
	}

	ret = fslmc_filter_control_devices();
	if (ret) {
		DPAA2_BUS_ERR("Unable to filter control devices %d", ret);
		goto vfio_dma_unmap;
	}

	ret = fslmc_bus_process_ctrldevs();
	if (ret) {
		DPAA2_BUS_ERR("Unable to setup devices %d", ret);
		goto vfio_dma_unmap;
	}

	return rte_bus_generic_probe(bus);

vfio_dma_unmap:
	fslmc_vfio_dmaunmap();
vfio_close_group:
	cleanup_ret = fslmc_bus_close_group();
	if (cleanup_ret)
		DPAA2_BUS_WARN("Failed(%d) to cleanup group", cleanup_ret);
	return ret;
}

static bool
fslmc_bus_match(const struct rte_driver *drv, const struct rte_device *dev)
{
	const struct rte_dpaa2_driver *dpaa2_drv = RTE_BUS_DRIVER(drv, *dpaa2_drv);
	const struct rte_dpaa2_device *dpaa2_dev = RTE_BUS_DEVICE(dev, *dpaa2_dev);

	if (dpaa2_drv->drv_type == dpaa2_dev->dev_type)
		return true;

	return false;
}

static int
fslmc_bus_cleanup(struct rte_bus *bus)
{
	struct rte_devargs *devargs, *next;
	bool has_object_id;
	int ret, portal_ret;

	ret = rte_bus_generic_cleanup(bus);
	if (ret)
		DPAA2_BUS_INFO("Unable to cleanup devices %d", ret);

	portal_ret = dpaa2_dpio_cleanup_thread_portals();
	if (portal_ret)
		DPAA2_BUS_ERR("Unable to cleanup thread DPIO portals: %d", portal_ret);

	ret = fslmc_bus_close_group();
	if (ret)
		DPAA2_BUS_INFO("Unable to close devices %d", ret);

	while (!TAILQ_EMPTY(&fslmc_control_devices)) {
		struct rte_device *rte_dev = TAILQ_FIRST(&fslmc_control_devices);
		struct rte_dpaa2_device *dev = RTE_BUS_DEVICE(rte_dev, *dev);

		fslmc_remove_control_device(dev);
	}

	/* Type-level templates outlive all device-owned copies. */
	for (devargs = rte_devargs_next(rte_bus_name(bus), NULL); devargs; devargs = next) {
		next = rte_devargs_next(rte_bus_name(bus), devargs);
		ret = fslmc_dev_parse_name(devargs->name, NULL, NULL, &has_object_id, NULL);
		if (ret || has_object_id)
			continue;
		ret = rte_devargs_remove(devargs);
		if (ret)
			DPAA2_BUS_ERR("Unable to remove type-level devargs: %d", ret);
	}

	return portal_ret;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_fslmc_object_register)
void
rte_fslmc_object_register(struct rte_dpaa2_object *object)
{
	RTE_VERIFY(object);
	RTE_VERIFY((unsigned int)object->dev_type < DPAA2_DEVTYPE_MAX);
	RTE_VERIFY(object->create);
	RTE_VERIFY(!fslmc_bus_find_control_handler(object->dev_type));

	TAILQ_INSERT_TAIL(&fslmc_control_handlers, object, next);
}

/*register a fslmc bus based dpaa2 driver */
RTE_EXPORT_INTERNAL_SYMBOL(rte_fslmc_driver_register)
void
rte_fslmc_driver_register(struct rte_dpaa2_driver *driver)
{
	RTE_VERIFY(driver);
	RTE_VERIFY(driver->probe != NULL);

	rte_bus_add_driver(&rte_fslmc_bus, &driver->driver);
}

/*un-register a fslmc bus based dpaa2 driver */
RTE_EXPORT_INTERNAL_SYMBOL(rte_fslmc_driver_unregister)
void
rte_fslmc_driver_unregister(struct rte_dpaa2_driver *driver)
{
	rte_bus_remove_driver(&rte_fslmc_bus, &driver->driver);
}

/*
 * All device has iova as va
 */
static inline int
fslmc_all_device_support_iova(void)
{
	struct rte_dpaa2_device *dev;
	struct rte_dpaa2_driver *drv;

	RTE_BUS_FOREACH_DEV(dev, &rte_fslmc_bus) {
		RTE_BUS_FOREACH_DRV(drv, &rte_fslmc_bus) {
			if (!fslmc_bus_match(&drv->driver, &dev->device))
				continue;
			/* if the driver is not supporting IOVA */
			if (!(drv->drv_flags & RTE_DPAA2_DRV_IOVA_AS_VA))
				return 0;
		}
	}
	return 1;
}

/*
 * Get iommu class of DPAA2 devices on the bus.
 */
static enum rte_iova_mode
fslmc_bus_get_iommu_class(void)
{
	if (rte_eal_iova_mode() == RTE_IOVA_PA)
		return RTE_IOVA_PA;

	if (TAILQ_EMPTY(&rte_fslmc_bus.device_list))
		return RTE_IOVA_DC;

	/* check if all devices on the bus support Virtual addressing or not */
	if (fslmc_all_device_support_iova() &&
		dev_vfio_get_iova_mode() == DEV_VFIO_IOVA_MODE_VA)
		return RTE_IOVA_VA;

	return RTE_IOVA_PA;
}

static int
fslmc_bus_probe_device(struct rte_driver *driver, struct rte_device *rte_dev)
{
	struct rte_dpaa2_device *dev = RTE_BUS_DEVICE(rte_dev, *dev);
	struct rte_dpaa2_driver *drv = RTE_BUS_DRIVER(driver, *drv);
	int ret = 0;

	/* Allocate interrupt instance */
	dev->intr_handle = rte_intr_instance_alloc(RTE_INTR_INSTANCE_F_PRIVATE);
	if (!dev->intr_handle) {
		DPAA2_BUS_ERR("Failed to allocate intr handle");
		return -ENOMEM;
	}

	ret = fslmc_vfio_dev_setup(dev);
	if (ret) {
		DPAA2_BUS_ERR("Dev (%s) VFIO setup failed", dev->device.name);
		goto release_intr;
	}

	ret = drv->probe(drv, dev);
	if (ret != 0) {
		DPAA2_BUS_ERR("Unable to probe");
		fslmc_vfio_dev_close(dev);
release_intr:
		rte_intr_instance_free(dev->intr_handle);
		dev->intr_handle = NULL;
	} else {
		DPAA2_BUS_INFO("%s Plugged",  dev->device.name);
	}

	return ret;
}

static int
fslmc_bus_unplug_device(struct rte_device *rte_dev)
{
	struct rte_dpaa2_device *dev = RTE_BUS_DEVICE(rte_dev, *dev);
	const struct rte_dpaa2_driver *drv = RTE_BUS_DRIVER(rte_dev->driver, *drv);
	int ret;

	if (drv->remove) {
		ret = drv->remove(dev);
		if (ret)
			return ret;
	}

	fslmc_vfio_dev_close(dev);
	rte_intr_instance_free(dev->intr_handle);
	dev->intr_handle = NULL;
	DPAA2_BUS_INFO("%s Un-Plugged",  dev->device.name);

	return 0;
}

struct rte_bus rte_fslmc_bus = {
	.scan = fslmc_bus_scan,
	.probe = fslmc_bus_probe,
	.free_device = fslmc_bus_free_device,
	.cleanup = fslmc_bus_cleanup,
	.parse = fslmc_bus_parse,
	.dev_compare = fslmc_bus_dev_compare,
	.find_device = rte_bus_generic_find_device,
	.get_iommu_class = fslmc_bus_get_iommu_class,
	.match = fslmc_bus_match,
	.probe_device = fslmc_bus_probe_device,
	.unplug_device = fslmc_bus_unplug_device,
	.dev_iterate = rte_bus_generic_dev_iterate,
};

RTE_REGISTER_BUS(fslmc, rte_fslmc_bus);
RTE_LOG_REGISTER_DEFAULT(dpaa2_logtype_bus, NOTICE);
