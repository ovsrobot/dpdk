/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
 * All rights reserved.
 */
#ifndef _JMND2_H_
#define _JMND2_H_

#include <stdint.h>
#include <ethdev_driver.h>

#include "jmnd2_common_core.h"
#include "jmnd2_common_priv.h"
#include "jmnd2_logs.h"

#define JMND2_DEV_PRIVATE(priv) ((struct jmnd2_priv *)priv)

struct jmnd2_init_info {
	struct jmnd_public_data *pub_data;
};

struct jmnd2_priv {
	struct jmnd_public_data *pub_data;
};

#endif
