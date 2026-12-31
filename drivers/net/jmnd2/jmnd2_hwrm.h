/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_HWRM_H_
#define _JMND2_HWRM_H_

#include <inttypes.h>
#include <stdbool.h>
#include "jmnd2.h"

int jmnd2_hwrm_get_dev_sfi(struct rte_eth_dev *dev, uint16_t command_op, uint32_t value,
			   uint16_t *sfi);
int jmnd2_hwrm_queue_enable(struct jmnd2_priv *hw, uint16_t qid, uint16_t enable);
int jmnd2_hwrm_set_dev_status(struct jmnd2_priv *priv, uint32_t dev_status);
int jmnd2_hwrm_set_dev_qp_num(struct jmnd2_priv *hw, uint32_t qp_num);
int jmnd2_hwrm_set_dev_type(struct jmnd2_priv *hw, uint16_t dev_type);

int jmnd2_hwrm_enable_dev_umb_stats(struct jmnd2_priv *hw, uint16_t *group_id);
int jmnd2_hwrm_disable_dev_umb_stats(struct jmnd2_priv *hw);
int jmnd2_hwrm_clear_dev_umb_stats(struct jmnd2_priv *hw);
int jmnd2_hwrm_get_port_umb_stats(struct jmnd2_priv *hw, struct jmnd_umb_stats *umb_stats);

int jmnd2_hwrm_set_cacheline_size(struct jmnd2_priv *hw, uint16_t size);
#endif
