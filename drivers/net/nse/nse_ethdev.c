/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#include <errno.h>
#include <stdlib.h>
#include <ethdev_pci.h>
#include <rte_interrupts.h>
#include <rte_kvargs.h>
#include <rte_log.h>

#include "nse_osdep.h"
#include "nse_devids.h"
#include "nse_type.h"
#include "nse_logs.h"
#include "nse_common.h"
#include "nse_ethdev.h"
#include "nse_lib.h"

#define NSE_HW_DEBUG_MASK_ARG		"hw_debug_mask"
#define NSE_TIMEOUT_SCALE_ARG		"timeout_scale"
#define NSE_LOOPBACK_MODE_ARG		"loopback_mode"
#define NSE_LMAC_PHY_REQ_FEC_ARG	"req_fec"
#define NSE_LMAC_PHY_FORCE_EPHY_FTYPE	"force_ephy_ftype"
#define NSE_LAN_TX_USE_CQ_ARG		"lan_tx_use_cq"
#define NSE_LAN_TX_USE_CQ_FOR_VF_ARG	"lan_tx_use_cq_for_vf"
#define NSE_BYPASS_SCHED_ARG		"bypass_sched"
#define NSE_SCH_TREE_SCHEME_ARG		"sch_tree_scheme"

static const char * const nse_valid_devargs[] = {
	NSE_HW_DEBUG_MASK_ARG,
	NSE_TIMEOUT_SCALE_ARG,
	NSE_LOOPBACK_MODE_ARG,
	NSE_LMAC_PHY_REQ_FEC_ARG,
	NSE_LMAC_PHY_FORCE_EPHY_FTYPE,
	NSE_LAN_TX_USE_CQ_ARG,
	NSE_LAN_TX_USE_CQ_FOR_VF_ARG,
	NSE_BYPASS_SCHED_ARG,
	NSE_SCH_TREE_SCHEME_ARG,
	NULL
};

static const struct eth_dev_ops nse_eth_dev_ops;

static const struct rte_pci_id pci_id_nse_map[] = {
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_FPGA) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_FDBTACXX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_FDBTACRX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_DDATACRX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_DDATAIRX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_FQATACRX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_AMBER_DQATACXX) },
	{ RTE_PCI_DEVICE(PCI_VENDOR_ID_WANGXUN, NSE_DEV_ID_MOONSTONE) },
	{ .vendor_id = 0, /* sentinel */ },
};

static int
parse_u32_base10(__rte_unused const char *key, const char *value, void *args)
{
	uint32_t *num = args;
	unsigned long tmp;
	char *tailp;

	if (value == NULL || args == NULL)
		return -EINVAL;

	errno = 0;
	tmp = strtoul(value, &tailp, 10);
	if (*value == '\0' || *tailp != '\0')
		return -EINVAL;

	if (errno == ERANGE || tmp > UINT32_MAX)
		return -ERANGE;

	*num = (uint32_t)tmp;

	return 0;
}

static int
parse_u64_base16(__rte_unused const char *key, const char *value, void *args)
{
	uint64_t *num = args;
	unsigned long tmp;
	char *tailp;

	if (value == NULL || args == NULL)
		return -EINVAL;

	errno = 0;
	tmp = strtoul(value, &tailp, 16);
	if (*value == '\0' || *tailp != '\0')
		return -EINVAL;

	if (errno == ERANGE || tmp > UINT64_MAX)
		return -ERANGE;

	*num = (uint64_t)tmp;

	return 0;
}

static int
parse_bool(__rte_unused const char *key, const char *value, void *args)
{
	bool *enabled = args;
	unsigned long tmp;
	char *tailp;

	if (value == NULL || args == NULL)
		return -EINVAL;

	errno = 0;
	tmp = strtoul(value, &tailp, 10);
	if (*value == '\0' || *tailp != '\0')
		return -EINVAL;

	if (errno == ERANGE || (tmp != 0 && tmp != 1))
		return -EINVAL;

	*enabled = tmp != 0;

	return 0;
}

static int
nse_parse_devargs(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = (struct nse_adapter *)dev->data->dev_private;
	struct rte_devargs *devargs = dev->device->devargs;
	struct rte_kvargs *kvlist = NULL;
	struct nse_hw *hw = &ad->hw;
	int ret = 0, i = 0;

	const struct {
		const char *name;
		arg_handler_t handler;
		void *data;
	} tbl[] = {
		{ NSE_HW_DEBUG_MASK_ARG, parse_u64_base16, &hw->debug_mask },
		{ NSE_TIMEOUT_SCALE_ARG, parse_u32_base10, &hw->devargs.timeout_scale },
		{ NSE_LOOPBACK_MODE_ARG, parse_u32_base10, &hw->devargs.loopback_mode },
		{ NSE_LMAC_PHY_REQ_FEC_ARG, parse_u32_base10, &hw->devargs.req_fec_from_user },
		{ NSE_LMAC_PHY_FORCE_EPHY_FTYPE, parse_u32_base10, &hw->devargs.force_ephy_ftype },
		{ NSE_LAN_TX_USE_CQ_ARG, parse_bool, &hw->devargs.lan_tx_use_cq},
		{ NSE_LAN_TX_USE_CQ_FOR_VF_ARG, parse_bool, &hw->devargs.lan_tx_use_cq_for_vf},
		{ NSE_BYPASS_SCHED_ARG, parse_bool, &hw->devargs.bypass_sched},
		{ NSE_SCH_TREE_SCHEME_ARG, parse_u32_base10, &hw->devargs.sch_tree_scheme},
		{ NULL, NULL, NULL }
	};

	/* give some default values */
	hw->debug_mask = 0;
	hw->devargs.timeout_scale = 1;
	hw->devargs.loopback_mode = 0;
	hw->devargs.req_fec_from_user = 1;
	hw->devargs.force_ephy_ftype = 0;
	hw->devargs.lan_tx_use_cq = 1;
	hw->devargs.lan_tx_use_cq_for_vf = 0;
	hw->devargs.bypass_sched = 0;
	hw->devargs.sch_tree_scheme = NSE_SCH_TREE_SCHEME_10_LAYERS;

	if (devargs == NULL)
		return 0;

	kvlist = rte_kvargs_parse(devargs->args, nse_valid_devargs);
	if (kvlist == NULL) {
		PMD_INIT_LOG(ERR, "Invalid kvargs key");
		return -EINVAL;
	}

	for (i = 0; tbl[i].name; i++) {
		ret = rte_kvargs_process(kvlist, tbl[i].name,
			tbl[i].handler, tbl[i].data);
		if (ret) {
			PMD_INIT_LOG(ERR, "Invalid kvargs value for %s",
				     tbl[i].name);
			break;
		}
	}

	rte_kvargs_free(kvlist);
	return ret;
}

static int
nse_init_mac_address(struct rte_eth_dev *dev)
{
	struct nse_hw *hw = nse_dev_hw(dev);

	if (!rte_is_unicast_ether_addr((struct rte_ether_addr *)hw->port_info->mac.lan_addr)) {
		PMD_INIT_LOG(ERR, "Invalid MAC address");
		return -EINVAL;
	}

	rte_ether_addr_copy((struct rte_ether_addr *)hw->port_info->mac.lan_addr,
			    (struct rte_ether_addr *)hw->port_info->mac.perm_addr);

	dev->data->mac_addrs = rte_zmalloc(NULL,
					   sizeof(struct rte_ether_addr) *
					   NSE_MAIN_VSI_NUM_MACADDR_MAX, 0);
	if (!dev->data->mac_addrs) {
		PMD_INIT_LOG(ERR,
			     "Failed to allocate memory to store mac address");
		return -ENOMEM;
	}
	/* store it to dev data */
	rte_ether_addr_copy((struct rte_ether_addr *)hw->port_info->mac.lan_addr,
			    &dev->data->mac_addrs[0]);
	return 0;
}

static int
nse_dev_init(struct rte_eth_dev *dev, void *param)
{
	struct nse_adapter_init_param *init_param = (struct nse_adapter_init_param *)param;
	struct rte_pci_device *pci_dev = RTE_CLASS_TO_BUS_DEVICE(dev, *pci_dev);
	struct nse_adapter *ad = dev->data->dev_private;
	struct nse_hw *hw = &ad->hw;
	struct nse_pf *pf = &ad->pf;
	int ret = 0;

	dev->dev_ops = &nse_eth_dev_ops;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	hw->hw_addr = (uint8_t *)pci_dev->mem_resource[0].addr;
	hw->vendor_id = pci_dev->id.vendor_id;
	hw->device_id = pci_dev->id.device_id;
	hw->subsystem_vendor_id = pci_dev->id.subsystem_vendor_id;
	hw->subsystem_device_id = pci_dev->id.subsystem_device_id;
	hw->bus.bus_num = pci_dev->addr.bus;
	hw->bus.device = pci_dev->addr.devid;
	hw->bus.func = pci_dev->addr.function;

	if (init_param && init_param->in_probe_first)
		hw->probe_remove_state = NSE_PROBE_REMOVE_STATE_IN_PROBE;

	ret = nse_parse_devargs(dev);
	if (ret)
		return ret;

	if (dev->data->dev_conf.lpbk_mode)
		hw->devargs.loopback_mode = NSE_LOOPBACK_MODE_SWITCH;

	ret = nse_init_hw(hw);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_hw(), ret=%d", ret);
		return -EINVAL;
	}

	PMD_INIT_LOG(INFO, "FW %x.%x.%x.%x",
		     hw->fw_ver.major_ver,
		     hw->fw_ver.minor_ver,
		     hw->fw_ver.mini_ver,
		     hw->fw_ver.build_ver);

	pf->adapter = ad;
	ret = nse_init_pf(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_pf(), ret=%d", ret);
		ret = -EIO;
		goto err_deinit_pf;
	}

	ret = nse_init_vsi_scheme(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_vsi_scheme(), ret=%d", ret);
		goto err_deinit_pf;
	}

	ret = nse_init_lanq_scheme(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_lanq_scheme(), ret=%d", ret);
		goto err_clear_vsi;
	}

	ret = nse_init_rss_scheme(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_rss_scheme(), ret=%d", ret);
		goto err_clear_lanq;
	}

	ret = nse_init_interrupt_scheme(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_interrupt_scheme(), ret=%d", ret);
		goto err_clear_rss;
	}

	if (pf->irq_tracker_self_region_size > rte_intr_nb_intr_get(pci_dev->intr_handle)) {
		ret = rte_intr_event_list_update(pci_dev->intr_handle,
						 pf->irq_tracker_self_region_size);
		if (ret) {
			PMD_INIT_LOG(ERR, "FAIL: intr_event_list_update(), ret=%d", ret);
			goto err_clear_interrupt;
		}
	}

	ret = rte_intr_max_intr_set(pci_dev->intr_handle,
				   pf->irq_tracker_self_region_size);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: intr_max_intr_set(), ret=%d", ret);
		goto err_clear_interrupt;
	}

	ret = nse_init_mac_address(dev);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: init_mac_address(), ret=%d", ret);
		goto err_clear_interrupt;
	}

	ret = nse_setup_pf_sw(pf);
	if (ret) {
		PMD_INIT_LOG(ERR, "FAIL: setup_pf_sw(), ret=%d", ret);
		goto err_free_mac_addr;
	}

	hw->probe_remove_state = 0;

	return 0;

err_free_mac_addr:
	rte_free(dev->data->mac_addrs);
	dev->data->mac_addrs = NULL;
err_clear_interrupt:
	nse_clear_interrupt_scheme(pf);
err_clear_rss:
	nse_clear_rss_scheme(pf);
err_clear_lanq:
	nse_clear_lanq_scheme(pf);
err_clear_vsi:
	nse_clear_vsi_scheme(pf);
err_deinit_pf:
	nse_deinit_pf(pf);
	nse_deinit_hw(hw);

	return ret;
}

static int
nse_pci_probe_first(struct rte_pci_device *pci_dev)
{
	struct nse_adapter_init_param ad_init_param = {};

	PMD_INIT_FUNC_TRACE();

	ad_init_param.in_probe_first = true;

	return rte_eth_dev_create(&pci_dev->device, pci_dev->device.name,
				  sizeof(struct nse_adapter),
				  eth_dev_pci_specific_init, pci_dev,
				  nse_dev_init, &ad_init_param);
}

static int
__nse_dev_close(struct rte_eth_dev *dev)
{
	struct nse_adapter *ad = dev->data->dev_private;
	struct nse_hw *hw = &ad->hw;
	struct nse_pf *pf = &ad->pf;

	nse_vsi_release_all(pf);
	nse_clear_interrupt_scheme(pf);
	nse_clear_rss_scheme(pf);
	nse_clear_lanq_scheme(pf);
	nse_clear_vsi_scheme(pf);

	nse_deinit_pf(pf);
	nse_deinit_hw(hw);

	return 0;
}

static int
nse_dev_uninit(struct rte_eth_dev *dev)
{
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return 0;

	return __nse_dev_close(dev);
}

static int
nse_pci_probe(struct rte_pci_driver *pci_drv __rte_unused,
	      struct rte_pci_device *pci_dev)
{
	struct rte_eth_dev *ethdev;
	bool probe_again = false;
	int ret;

	PMD_INIT_FUNC_TRACE();

	ethdev = rte_eth_dev_allocated(pci_dev->device.name);
	if (ethdev)
		probe_again = true;

	if (!probe_again) {
		ret = nse_pci_probe_first(pci_dev);
		if (ret) {
			PMD_INIT_LOG(ERR, "[%s] FAIL: probe_first(), ret=%d", __func__, ret);
			return ret;
		}
	}

	return 0;
}

static int
nse_pci_remove(struct rte_pci_device *pci_dev)
{
	struct rte_eth_dev *ethdev;
	struct nse_adapter *ad;

	ethdev = rte_eth_dev_allocated(pci_dev->device.name);
	if (!ethdev)
		return 0;

	ad = (struct nse_adapter *)ethdev->data->dev_private;
	ad->hw.probe_remove_state = NSE_PROBE_REMOVE_STATE_IN_REMOVE;

	return rte_eth_dev_pci_generic_remove(pci_dev, nse_dev_uninit);
}

static struct rte_pci_driver rte_nse_pmd = {
	.id_table = pci_id_nse_map,
	.drv_flags = RTE_PCI_DRV_NEED_MAPPING | RTE_PCI_DRV_INTR_LSC | RTE_PCI_DRV_PROBE_AGAIN,
	.probe = nse_pci_probe,
	.remove = nse_pci_remove,
};

static const struct eth_dev_ops nse_eth_dev_ops = {
};

RTE_PMD_REGISTER_PCI(net_nse, rte_nse_pmd);
RTE_PMD_REGISTER_PCI_TABLE(net_nse, pci_id_nse_map);
RTE_PMD_REGISTER_KMOD_DEP(net_nse, "* igb_uio | uio_pci_generic | vfio-pci");
RTE_PMD_REGISTER_PARAM_STRING(net_nse,
			      NSE_HW_DEBUG_MASK_ARG "=0xXXXX"
			      NSE_TIMEOUT_SCALE_ARG "=<N>"
			      NSE_LOOPBACK_MODE_ARG "=<0|1|2|3>"
			      NSE_LMAC_PHY_REQ_FEC_ARG "=<0|1|2|3>"
			      NSE_LMAC_PHY_FORCE_EPHY_FTYPE "=<0|1>"
			      NSE_LAN_TX_USE_CQ_ARG "=<0|1>"
			      NSE_LAN_TX_USE_CQ_FOR_VF_ARG "=<0|1>"
			      NSE_BYPASS_SCHED_ARG "=<0|1>"
			      NSE_SCH_TREE_SCHEME_ARG "=<8|10>"
);
RTE_LOG_REGISTER_SUFFIX(nse_logtype_init, init, NOTICE);
RTE_LOG_REGISTER_SUFFIX(nse_logtype_driver, driver, NOTICE);
#ifdef RTE_ETHDEV_DEBUG_RX
	RTE_LOG_REGISTER_SUFFIX(nse_logtype_rx, rx, DEBUG);
#endif
#ifdef RTE_ETHDEV_DEBUG_TX
	RTE_LOG_REGISTER_SUFFIX(nse_logtype_tx, tx, DEBUG);
#endif
