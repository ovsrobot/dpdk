/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <rte_common.h>
#include <rte_pci.h>
#include <rte_bus_pci.h>
#include <ethdev_driver.h>
#include <ethdev_pci.h>
#include <rte_eal.h>

#include "jmnd2.h"
#include "jmnd2_logs.h"
#include "jmnd2_common_core.h"

static const struct rte_pci_id pci_id_jmnd2_map[] = {
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_JMND, PCI_DEVICE_ID_JMND2_PF) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_JMND, PCI_DEVICE_ID_JMND2_VF) },
	{
		.vendor_id = 0,
	},
};

static int
jmnd2_dev_close(struct rte_eth_dev *dev)
{
	JMND2_DRV_LOG(DEBUG, "port %u dev close, process type %u", dev->data->port_id,
		      rte_eal_process_type());

	return 0;
}

static const struct eth_dev_ops jmnd2_eth_ops = {
	.dev_close = jmnd2_dev_close,
};

static int
jmnd2_dev_init(struct rte_eth_dev *eth_dev, void *params)
{
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(eth_dev, struct rte_pci_device);
	struct jmnd2_priv *priv = JMND2_DEV_PRIVATE(eth_dev->data->dev_private);
	struct jmnd2_init_info *dev_params = (struct jmnd2_init_info *)params;

	eth_dev->dev_ops = &jmnd2_eth_ops;

	if (rte_eal_process_type() == RTE_PROC_SECONDARY)
		return 0;

	rte_eth_copy_pci_info(eth_dev, pci_dev);

	priv->pub_data = dev_params->pub_data;

	return 0;
}

static int
jmnd2_dev_uninit(struct rte_eth_dev *eth_dev)
{
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	jmnd2_dev_close(eth_dev);

	return 0;
}

static int
jmnd2_pci_probe(struct jmnd_common_device *cdev)
{
	struct rte_pci_device *pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
	struct jmnd2_init_info dev_params;
	int ret;

	JMND2_INIT_LOG_RAW(INFO, "JMND2: %s enter into %s", pci_dev->device.name, __func__);

	dev_params.pub_data = &cdev->pub_data;
	ret = rte_eth_dev_create(&pci_dev->device, pci_dev->device.name,
				 sizeof(struct jmnd2_priv),
				 eth_dev_pci_specific_init, pci_dev,
				 jmnd2_dev_init, &dev_params);
	if (ret != 0)
		JMND2_INIT_LOG(ERR, "dev %s probe failed.", pci_dev->device.name);

	return ret;
}

static int
jmnd2_pci_remove(struct jmnd_common_device *cdev)
{
	struct rte_pci_device *pci_dev = RTE_BUS_DEVICE(cdev->dev, struct rte_pci_device);
	struct rte_eth_dev *eth_dev;

	eth_dev = rte_eth_dev_allocated(pci_dev->device.name);
	if (!eth_dev) {
		JMND2_INIT_LOG(DEBUG, "device %s has been removed", pci_dev->device.name);
		return 0;
	}

	return rte_eth_dev_destroy(eth_dev, jmnd2_dev_uninit);
}

static struct jmnd_class_driver jmnd2_net_driver = {
	.drv_class = JMND_CLASS_ETH,
	.name = "jmnd2_eth",
	.id_table = pci_id_jmnd2_map,
	.probe = jmnd2_pci_probe,
	.remove = jmnd2_pci_remove,
};

/**
 * Driver initialization routine.
 */
RTE_INIT(rte_jmnd2_pmd_init)
{
	int ret;

	jmnd2_common_init();

	ret = jmnd2_class_driver_register(&jmnd2_net_driver);
	if (ret != 0)
		JMND2_INIT_LOG(ERR, "failed to register jmnd2 net class driver: %d", ret);
}

RTE_PMD_EXPORT_NAME(net_jmnd2);
RTE_PMD_REGISTER_PCI_TABLE(net_jmnd2, pci_id_jmnd2_map);
RTE_PMD_REGISTER_KMOD_DEP(net_jmnd2, "* igb_uio | uio_pci_generic | vfio-pci");
