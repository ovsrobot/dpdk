/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 Qualcomm Technologies, Inc.
 */

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_io.h>
#include <rte_mbuf.h>

#include "ethqos.h"
#include "ethqos_regs.h"
#include "ethqos_logs.h"

#define ETHQOS_RX_BUNDLE	32
#define ETHQOS_TX_BUNDLE	32

/* MDIO busy-poll bound, matching ethqos_mdio.c (10000 x 1 us) */
#define ETHQOS_MDIO_TIMEOUT_US		10000

/*
 * MDIO clause-22 read. Uses the GMAC4 opcode and the address/register field
 * layout from dwmac4_core.c. The CSR clock divider is left at zero.
 */
uint16_t
ethqos_mdio_read(void *mac_base, uint16_t mdio_addr, uint16_t phyreg)
{
	void *addr_reg = (uint8_t *)mac_base + GMAC_MDIO_ADDR;
	void *data_reg = (uint8_t *)mac_base + GMAC_MDIO_DATA;
	uint32_t value;
	unsigned int timeout = ETHQOS_MDIO_TIMEOUT_US;

	while ((rte_read32(addr_reg) & MII_BUSY) && timeout > 0) {
		rte_delay_us(1);
		timeout--;
	}
	if (timeout == 0) {
		ETHQOS_PMD_ERR("MDIO busy timeout before read");
		return 0xffff;
	}

	value = MII_GMAC4_READ | MII_BUSY;
	value |= ((uint32_t)mdio_addr << MII_ADDR_SHIFT) & MII_ADDR_MASK;
	value |= ((uint32_t)phyreg << MII_REG_SHIFT) & MII_REG_MASK;

	rte_write32(value, addr_reg);

	timeout = ETHQOS_MDIO_TIMEOUT_US;
	while ((rte_read32(addr_reg) & MII_BUSY) && timeout > 0) {
		rte_delay_us(1);
		timeout--;
	}
	if (timeout == 0) {
		ETHQOS_PMD_ERR("MDIO busy timeout after read");
		return 0xffff;
	}

	return (uint16_t)(rte_read32(data_reg) & MII_DATA_MASK);
}

void
ethqos_mdio_write(void *mac_base, uint16_t mdio_addr, uint16_t phyreg,
		  uint16_t phydata)
{
	void *addr_reg = (uint8_t *)mac_base + GMAC_MDIO_ADDR;
	void *data_reg = (uint8_t *)mac_base + GMAC_MDIO_DATA;
	uint32_t value;
	unsigned int timeout = ETHQOS_MDIO_TIMEOUT_US;

	while ((rte_read32(addr_reg) & MII_BUSY) && timeout > 0) {
		rte_delay_us(1);
		timeout--;
	}
	if (timeout == 0) {
		ETHQOS_PMD_ERR("MDIO busy timeout before write");
		return;
	}

	rte_write32(phydata, data_reg);

	value = MII_GMAC4_WRITE | MII_BUSY;
	value |= ((uint32_t)mdio_addr << MII_ADDR_SHIFT) & MII_ADDR_MASK;
	value |= ((uint32_t)phyreg << MII_REG_SHIFT) & MII_REG_MASK;

	rte_write32(value, addr_reg);

	timeout = ETHQOS_MDIO_TIMEOUT_US;
	while ((rte_read32(addr_reg) & MII_BUSY) && timeout > 0) {
		rte_delay_us(1);
		timeout--;
	}
	if (timeout == 0)
		ETHQOS_PMD_ERR("MDIO busy timeout after write");
}
