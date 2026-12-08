/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 Qualcomm Technologies, Inc.
 *
 * DPDK poll-mode driver for the Synopsys DWC EQoS (GMAC4, "stmmac") MAC as
 * integrated on Qualcomm SoCs (RGMII IO macro, DP83867 PHY).
 *
 * Scope:
 *   - DMA channel 0 with one TX and one RX queue.
 *   - Polling only: the platform bus has no interrupt support, so TX and RX
 *     completion and link state are polled.
 *   - Single-segment mbufs only; no TSO, PTP, or secondary process support.
 *   - Link state from the DP83867 PHY (BMSR and PHYSTS), using generic
 *     IEEE 802.3 clause-22 MDIO.
 *   - The RGMII IO macro and the DP83867 RGMII delays are configured here.
 *     The kernel recovery driver handles the clocks and the PHY reset.
 */

#include <stdlib.h>
#include <string.h>

#include <bus_platform_driver.h>
#include <ethdev_driver.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_io.h>
#include <rte_malloc.h>
#include <rte_memory.h>

#include "ethqos.h"
#include "ethqos_regs.h"
#include "ethqos_logs.h"

RTE_LOG_REGISTER_DEFAULT(ethqos_logtype_pmd, NOTICE);

#define ETHQOS_DRIVER_NAME		net_qcom_ethqos

/* Shikra EVK PHY (DP83867) MDIO address */
#define ETHQOS_MDIO_ADDR	7

#define ETHQOS_DMA_RESET_POLL_US	1000
#define ETHQOS_DMA_RESET_POLLS		1000	/* 1 s in total, as dwmac4_dma_reset() */

#define ETHQOS_DMA_PBL			32
#define ETHQOS_DMA_PBL_SHIFT		16
#define ETHQOS_DMA_PBL_MASK		(0x3fu << ETHQOS_DMA_PBL_SHIFT)

/* MTL RX/TX queue FIFO size fields (see ethqos_mtl_init) */
#define ETHQOS_ACTIVE_QUEUES		1

/* Qualcomm RGMII IO macro and SDCC registers (offsets within the rgmii resource) */
#define RGMII_IO_MACRO_CONFIG		0x00
#define RGMII_IO_MACRO_CONFIG2		0x1c
#define SDCC_HC_REG_DLL_CONFIG		0x04
#define SDCC_USR_CTL			0x18

#define RGMII_CONFIG_FUNC_CLK_EN	RTE_BIT32(30)
#define RGMII_CFG_DDR_MODE		RTE_BIT32(0)
#define RGMII_CFG_PROG_SWAP		RTE_BIT32(1)
#define RGMII_CFG_LOOPBACK_EN		RTE_BIT32(2)
#define RGMII_CFG_BYPASS_TX_ID_EN	RTE_BIT32(3)
#define RGMII_CFG_POS_NEG_DATA_SEL	RTE_BIT32(23)
#define RGMII_CFG2_TX_TO_RX_LOOPBACK	RTE_BIT32(13)
#define RGMII_CFG2_RSVD_CONFIG15	(0x7fffu << 17)
#define RGMII_CFG2_RX_PROG_SWAP		RTE_BIT32(7)
#define RGMII_CFG2_DATA_DIV_CLK_SEL	RTE_BIT32(6)
#define RGMII_CFG2_TX_PHASE_SHIFT_EN	RTE_BIT32(5)
#define SDCC_DLL_CONFIG_PDN		RTE_BIT32(29)
#define SDCC_USR_CTL_DDR_BYPASS		RTE_BIT32(30)

/* DP83867 RGMII internal delays, set through the MMD indirect registers */
#define MII_PHYSID1			0x02
#define MII_PHYSID2			0x03
#define MII_REGCR			0x0d
#define MII_ADDAR			0x0e
#define MII_REGCR_ADDR			0x001f
#define MII_REGCR_DATA			0x401f
#define DP83867_RGMIICTL		0x0032
#define DP83867_RGMIIDCTL		0x0086
#define DP83867_RGMII_TX_CLK_DELAY_EN	RTE_BIT32(1)
#define DP83867_RGMII_RX_CLK_DELAY_EN	RTE_BIT32(0)
#define DP83867_RGMIIDCTL_2_00_NS	0x7
#define DP83867_PHYCTRL			0x10
#define DP83867_PHY_ID			0x2000a231

static uint64_t dev_rx_offloads_sup = RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
static uint64_t dev_tx_offloads_sup = RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
				      RTE_ETH_TX_OFFLOAD_TCP_CKSUM |
				      RTE_ETH_TX_OFFLOAD_UDP_CKSUM;

static int
ethqos_eth_configure(struct rte_eth_dev *dev)
{
	RTE_SET_USED(dev);
	return 0;
}

static int
ethqos_eth_close(struct rte_eth_dev *dev)
{
	RTE_SET_USED(dev);

	return 0;
}

/*
 * Link state. The DP83867 BMSR link bit is latched low, so BMSR is read twice
 * to clear the latch. The live link state and the speed and duplex come from
 * PHYSTS, which is not latched. BMSR is used only if PHYSTS does not respond.
 */
static int
ethqos_eth_link_update(struct rte_eth_dev *dev, int wait_to_complete)
{
	struct ethqos_priv *priv = dev->data->dev_private;
	struct rte_eth_link link;
	uint16_t bmsr, physts;

	RTE_SET_USED(wait_to_complete);

	memset(&link, 0, sizeof(link));

	/* the first read clears the latched link bit */
	(void)ethqos_mdio_read(priv->mac_base, ETHQOS_MDIO_ADDR, ETHQOS_MII_BMSR);
	bmsr = ethqos_mdio_read(priv->mac_base, ETHQOS_MDIO_ADDR, ETHQOS_MII_BMSR);
	physts = ethqos_mdio_read(priv->mac_base, ETHQOS_MDIO_ADDR, DP83867_PHYSTS);

	if (physts != 0xffff)
		priv->link_up = !!(physts & DP83867_PHYSTS_LINK_BIT);
	else
		priv->link_up = !!(bmsr & ETHQOS_MII_BMSR_LSTATUS);
	link.link_status = priv->link_up;

	if (physts != 0xffff && priv->link_up) {
		uint16_t spd = physts & DP83867_PHYSTS_SPEED_MASK;

		if (spd == DP83867_PHYSTS_SPEED_1G)
			link.link_speed = RTE_ETH_SPEED_NUM_1G;
		else if (spd == DP83867_PHYSTS_SPEED_100M)
			link.link_speed = RTE_ETH_SPEED_NUM_100M;
		else
			link.link_speed = RTE_ETH_SPEED_NUM_10M;

		link.link_duplex = (physts & DP83867_PHYSTS_DUPLEX_BIT) ?
			RTE_ETH_LINK_FULL_DUPLEX : RTE_ETH_LINK_HALF_DUPLEX;
	} else {
		link.link_speed = RTE_ETH_SPEED_NUM_1G;
		link.link_duplex = RTE_ETH_LINK_FULL_DUPLEX;
	}

	link.link_autoneg = RTE_ETH_LINK_AUTONEG;

	return rte_eth_linkstatus_set(dev, &link);
}

static int
ethqos_promiscuous_enable(struct rte_eth_dev *dev)
{
	struct ethqos_priv *priv = dev->data->dev_private;
	void *filter_reg = (uint8_t *)priv->mac_base + GMAC_PACKET_FILTER;

	rte_write32(rte_read32(filter_reg) | GMAC_PACKET_FILTER_PR, filter_reg);

	return 0;
}

static int
ethqos_promiscuous_disable(struct rte_eth_dev *dev)
{
	struct ethqos_priv *priv = dev->data->dev_private;
	void *filter_reg = (uint8_t *)priv->mac_base + GMAC_PACKET_FILTER;

	rte_write32(rte_read32(filter_reg) & ~GMAC_PACKET_FILTER_PR, filter_reg);

	return 0;
}

static int
ethqos_mac_addr_set(struct rte_eth_dev *dev, struct rte_ether_addr *addr)
{
	struct ethqos_priv *priv = dev->data->dev_private;

	rte_ether_addr_copy(addr, &priv->mac_addr);

	rte_write32(addr->addr_bytes[0] | (addr->addr_bytes[1] << 8) |
		    (addr->addr_bytes[2] << 16) | (addr->addr_bytes[3] << 24),
		    (uint8_t *)priv->mac_base + GMAC_ADDR_LOW(0));
	rte_write32(addr->addr_bytes[4] | (addr->addr_bytes[5] << 8),
		    (uint8_t *)priv->mac_base + GMAC_ADDR_HIGH(0));

	return 0;
}

static int
ethqos_dev_infos_get(struct rte_eth_dev *dev, struct rte_eth_dev_info *dev_info)
{
	RTE_SET_USED(dev);

	dev_info->max_rx_queues = ETHQOS_MAX_Q;
	dev_info->max_tx_queues = ETHQOS_MAX_Q;
	dev_info->min_rx_bufsize = RTE_ETHER_MIN_LEN;
	dev_info->max_rx_pktlen = RTE_ETHER_MAX_LEN;
	dev_info->rx_offload_capa = dev_rx_offloads_sup;
	dev_info->tx_offload_capa = dev_tx_offloads_sup;

	/*
	 * Ring sizes follow the Linux limits (64..1024). Sizes must be a
	 * multiple of 4, one descriptor cache line. One segment per packet.
	 */
	dev_info->rx_desc_lim = (struct rte_eth_desc_lim) {
		.nb_max = ETHQOS_MAX_RING_SIZE,
		.nb_min = 64,
		.nb_align = 4,
		.nb_seg_max = 1,
		.nb_mtu_seg_max = 1,
	};
	dev_info->tx_desc_lim = dev_info->rx_desc_lim;
	dev_info->default_rxportconf.ring_size = ETHQOS_MAX_RING_SIZE;
	dev_info->default_txportconf.ring_size = ETHQOS_MAX_RING_SIZE;

	return 0;
}

static const struct eth_dev_ops ethqos_eth_ops = {
	.dev_configure		= ethqos_eth_configure,
	.dev_close		= ethqos_eth_close,
	.link_update		= ethqos_eth_link_update,
	.promiscuous_enable	= ethqos_promiscuous_enable,
	.promiscuous_disable	= ethqos_promiscuous_disable,
	.mac_addr_set		= ethqos_mac_addr_set,
	.dev_infos_get		= ethqos_dev_infos_get,
};

/*
 * Address width the DMA can drive, from HW_FEATURE1 ADDR64. The descriptors
 * and the EAME bus setup carry the high address bits, but the device cannot
 * reach IOVAs wider than this. With vfio-platform in IOVA-as-VA mode the
 * IOVAs can be wider, so check the memory the EAL provides against it.
 */
static unsigned int
ethqos_dma_addr_bits(void *mac_base)
{
	uint32_t hwf1 = rte_read32((uint8_t *)mac_base + GMAC_HW_FEATURE1);

	switch ((hwf1 >> GMAC_HWF1_ADDR64_SHIFT) & GMAC_HWF1_ADDR64_MASK) {
	case 1:
		return 40;
	case 2:
		return 48;
	default:
		return 32;
	}
}

/*
 * Use the address firmware left in GMAC_ADDR_HIGH/LOW(0). If it is not a
 * valid unicast address, fall back to a random locally administered one so
 * that ports do not share an address.
 */
static void
ethqos_mac_addr_init(void *mac_base, struct rte_ether_addr *addr)
{
	uint32_t lo = rte_read32((uint8_t *)mac_base + GMAC_ADDR_LOW(0));
	uint32_t hi = rte_read32((uint8_t *)mac_base + GMAC_ADDR_HIGH(0));

	addr->addr_bytes[0] = lo & 0xff;
	addr->addr_bytes[1] = (lo >> 8) & 0xff;
	addr->addr_bytes[2] = (lo >> 16) & 0xff;
	addr->addr_bytes[3] = (lo >> 24) & 0xff;
	addr->addr_bytes[4] = hi & 0xff;
	addr->addr_bytes[5] = (hi >> 8) & 0xff;

	if (!rte_is_valid_assigned_ether_addr(addr)) {
		rte_eth_random_addr(addr->addr_bytes);
		ETHQOS_PMD_WARN("no valid MAC address set by firmware, using a random one");
	}
}

/*
 * Keep the RGMII IO macro clock enabled. Without FUNC_CLK_EN the DMA reset
 * can time out because the PHY clock is missing.
 */
static void
ethqos_rgmii_func_clk_en(struct ethqos_priv *priv)
{
	void *reg;

	if (priv->rgmii_base == NULL) {
		ETHQOS_PMD_WARN("RGMII region not mapped, FUNC_CLK_EN not set");
		return;
	}
	reg = (uint8_t *)priv->rgmii_base + RGMII_IO_MACRO_CONFIG;
	rte_write32(rte_read32(reg) | RGMII_CONFIG_FUNC_CLK_EN, reg);
}

static int
ethqos_platform_probe(struct rte_platform_device *pdev)
{
	struct rte_eth_dev *dev;
	struct ethqos_priv *priv;
	unsigned int dma_bits;

	if (pdev->num_resource < 1 || pdev->resource[0].mem.addr == NULL) {
		ETHQOS_PMD_ERR("probe failed: no MMIO resource[0] (MAC/DMA/MTL block)");
		return -EINVAL;
	}

	/* a secondary process cannot allocate the port: say so instead of -ENOMEM */
	if (rte_eal_process_type() != RTE_PROC_PRIMARY) {
		ETHQOS_PMD_ERR("probe failed: secondary processes are not supported");
		return -ENOTSUP;
	}

	dev = rte_eth_dev_allocate(pdev->device.name);
	if (dev == NULL) {
		ETHQOS_PMD_ERR("probe failed: rte_eth_dev_allocate() returned NULL for %s",
			       pdev->device.name);
		return -ENOMEM;
	}
	dev->device = &pdev->device;

	priv = rte_zmalloc_socket(NULL, sizeof(*priv), RTE_CACHE_LINE_SIZE,
				  dev->data->numa_node);
	if (priv == NULL) {
		ETHQOS_PMD_ERR("probe failed: unable to allocate ethqos_priv for %s",
			       pdev->device.name);
		rte_eth_dev_release_port(dev);
		return -ENOMEM;
	}
	dev->data->dev_private = priv;

	priv->mac_base = pdev->resource[0].mem.addr;
	/* DT reg-names = "stmmaceth", "rgmii": resource[1] is the RGMII IO macro */
	if (pdev->num_resource > 1)
		priv->rgmii_base = pdev->resource[1].mem.addr;

	/* the MAC registers need the RGMII clock */
	ethqos_rgmii_func_clk_en(priv);
	dma_bits = ethqos_dma_addr_bits(priv->mac_base);
	if (rte_mem_check_dma_mask(dma_bits) != 0) {
		ETHQOS_PMD_ERR("probe failed: memory is not addressable by the %u-bit DMA",
			       dma_bits);
		/* rte_eth_dev_release_port() frees dev_private */
		rte_eth_dev_release_port(dev);
		return -ENOTSUP;
	}

	/* DMA/MTL channel layout of the EMAC v4 (emac_v4_0_0_data in the Linux driver) */
	{
		struct ethqos_chan_addrs ge3 = ETHQOS_CHAN_ADDRS_EMAC_GE3_INIT;

		priv->chan_addrs = ge3;
	}

	dev->data->mac_addrs = rte_zmalloc(NULL, RTE_ETHER_ADDR_LEN, 0);
	if (dev->data->mac_addrs == NULL) {
		ETHQOS_PMD_ERR("probe failed: unable to allocate mac_addrs for %s",
			       pdev->device.name);
		rte_free(priv);
		rte_eth_dev_release_port(dev);
		return -ENOMEM;
	}
	ethqos_mac_addr_init(priv->mac_base, &dev->data->mac_addrs[0]);
	rte_ether_addr_copy(&dev->data->mac_addrs[0], &priv->mac_addr);

	dev->dev_ops = &ethqos_eth_ops;

	rte_eth_dev_probing_finish(dev);

	return 0;
}

static int
ethqos_platform_remove(struct rte_platform_device *pdev)
{
	struct rte_eth_dev *dev;

	dev = rte_eth_dev_allocated(pdev->device.name);
	if (dev == NULL)
		return 0;

	ethqos_eth_close(dev);
	rte_free(dev->data->dev_private);
	rte_eth_dev_release_port(dev);

	return 0;
}

static struct rte_platform_driver ethqos_platform_drv = {
	.probe = ethqos_platform_probe,
	.remove = ethqos_platform_remove,
};

RTE_PMD_REGISTER_PLATFORM(ETHQOS_DRIVER_NAME, ethqos_platform_drv);
RTE_PMD_REGISTER_KMOD_DEP(ETHQOS_DRIVER_NAME, "vfio-platform");
