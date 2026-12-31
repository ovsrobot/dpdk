/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#include <rte_pci.h>
#include <bus_driver.h>
#include <bus_pci_driver.h>
#include "jmnd2_common.h"
#include "jmnd2_ethdev.h"
#include "jmnd2.h"

struct jmnd_cmd_channel *
jmnd2_get_cmd_channel(struct rte_eth_dev *dev)
{
	struct jmnd2_priv *priv = dev->data->dev_private;

	return priv->pub_data->cmd_channel;
}
