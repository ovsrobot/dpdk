/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 *
 * Small portions derived from code Copyright 2020 Mellanox Technologies Ltd.
 */

#include <stdlib.h>
#include <string.h>

#include <bus_pci_driver.h>
#include <rte_common.h>

#include "jmnd2_common_core.h"

static struct rte_pci_id *jmnd_pci_id_table;

static int
jmnd_common_pci_probe(struct rte_pci_driver *pci_drv __rte_unused,
		      struct rte_pci_device *pci_dev)
{
	return jmnd2_common_dev_probe(&pci_dev->device, JMND_CLASS_ETH);
}

static int
jmnd_common_pci_remove(struct rte_pci_device *pci_dev)
{
	return jmnd2_common_dev_remove(&pci_dev->device);
}

static struct rte_pci_driver jmnd_common_pci_driver = {
	.driver = {
		.name = "jmnd2_pci",
	},
	.probe = jmnd_common_pci_probe,
	.remove = jmnd_common_pci_remove,
	.drv_flags = RTE_PCI_DRV_INTR_LSC,
};

static int
pci_id_table_size_get(const struct rte_pci_id *id_table)
{
	int table_size = 0;

	for (; id_table->vendor_id != 0; id_table++)
		table_size++;
	return table_size;
}

static bool
pci_id_exists(const struct rte_pci_id *id, const struct rte_pci_id *table,
	      int next_idx)
{
	int i;

	for (i = 0; i < next_idx; i++) {
		if (id->device_id == table[i].device_id &&
		    id->vendor_id == table[i].vendor_id &&
		    id->subsystem_vendor_id == table[i].subsystem_vendor_id &&
		    id->subsystem_device_id == table[i].subsystem_device_id)
			return true;
	}
	return false;
}

static void
pci_id_insert(struct rte_pci_id *new_table, int *next_idx,
	      const struct rte_pci_id *id_table)
{
	/* Traverse the id_table, check if entry exists in new_table;
	 * Add non duplicate entries to new table.
	 */
	for (; id_table->vendor_id != 0; id_table++) {
		if (!pci_id_exists(id_table, new_table, *next_idx)) {
			/* New entry; add to the table. */
			new_table[*next_idx] = *id_table;
			(*next_idx)++;
		}
	}
}

bool
jmnd2_dev_is_pci(const struct rte_device *dev)
{
	return strcmp(dev->bus->name, "pci") == 0;
}

static int
pci_ids_table_update(const struct rte_pci_id *driver_id_table)
{
	const struct rte_pci_id *id_iter;
	struct rte_pci_id *updated_table;
	struct rte_pci_id *old_table;
	int num_ids = 0;
	int i = 0;

	old_table = jmnd_pci_id_table;
	if (old_table)
		num_ids = pci_id_table_size_get(old_table);
	num_ids += pci_id_table_size_get(driver_id_table);
	/* Increase size by one for the termination entry of vendor_id = 0. */
	num_ids += 1;
	updated_table = calloc(num_ids, sizeof(*updated_table));
	if (!updated_table)
		return -ENOMEM;
	if (old_table == NULL) {
		/* Copy the first driver's ID table. */
		for (id_iter = driver_id_table; id_iter->vendor_id != 0;
		     id_iter++, i++)
			updated_table[i] = *id_iter;
	} else {
		/* First copy existing table entries. */
		for (id_iter = old_table; id_iter->vendor_id != 0;
		     id_iter++, i++)
			updated_table[i] = *id_iter;
		/* New id to be added at the end of current ID table. */
		pci_id_insert(updated_table, &i, driver_id_table);
	}
	/* Terminate table with empty entry. */
	updated_table[i].vendor_id = 0;
	jmnd_common_pci_driver.id_table = updated_table;
	jmnd_pci_id_table = updated_table;
	free(old_table);
	return 0;
}

int
jmnd2_common_driver_on_register_pci(struct jmnd_class_driver *driver)
{
	int ret;

	if (driver->id_table != NULL) {
		ret = pci_ids_table_update(driver->id_table);
		if (ret != 0) {
			JMND2_COMMON_LOG(ERR, "failed to update PCI ID table for %s: %d",
					driver->name, ret);
			return ret;
		}
	}

	if (driver->probe_again)
		jmnd_common_pci_driver.drv_flags |= RTE_PCI_DRV_PROBE_AGAIN;
	if (driver->intr_lsc)
		jmnd_common_pci_driver.drv_flags |= RTE_PCI_DRV_INTR_LSC;
	if (driver->intr_rmv)
		jmnd_common_pci_driver.drv_flags |= RTE_PCI_DRV_INTR_RMV;

	return 0;
}

void
jmnd2_common_pci_init(void)
{
	const struct rte_pci_id empty_table[] = {
		{
			.vendor_id = 0
		},
	};

	/* All jmnd PMDs constructor runs at same priority. So any of the PMD
	 * including this one can register the PCI table first. If any other
	 * PMD(s) have registered the PCI ID table, No need to register an empty
	 * default one.
	 */
	if (jmnd_pci_id_table == NULL && pci_ids_table_update(empty_table))
		return;
	rte_pci_register(&jmnd_common_pci_driver);
}

RTE_FINI(jmnd_common_pci_finish)
{
	if (jmnd_pci_id_table != NULL) {
		/* Constructor doesn't register with PCI bus if it failed
		 * to build the table.
		 */
		rte_pci_unregister(&jmnd_common_pci_driver);
		free(jmnd_pci_id_table);
	}
}
