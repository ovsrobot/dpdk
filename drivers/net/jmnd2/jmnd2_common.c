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

int
jmnd2_set_eswitch_mode(struct rte_eth_dev *dev,
		       uint16_t eswitch_mode)
{
	int ret = -1;
	struct jmnd_set_eswitch in = {0};
	struct jmnd_set_eswitch_mode_out out = {0};
	struct jmnd_cmd_channel *cmd_channel = jmnd2_get_cmd_channel(dev);
	struct jmnd2_priv *hw = dev->data->dev_private;

	if (hw->dev_attr.is_pf || (hw->dev_attr.is_vf0 && hw->dev_attr.is_trust)) {
		in.vport_id = hw->dev_attr.vnic_id;
	} else {
		JMND2_DRV_LOG(DEBUG,
				"vnic(%d)have no permission to set eswitch mode",
				hw->dev_attr.vnic_id);
		return ret;
	}
	in.eswitch_mode = eswitch_mode;
	ret = jmnd2_cmd_set_eswitch_mode(cmd_channel, &in, &out, JMND_DPE_ESWTICH_MODE_SET);
	if (ret)
		JMND2_DRV_LOG(ERR, "set eswitch mode failed!");

	return ret;
}
