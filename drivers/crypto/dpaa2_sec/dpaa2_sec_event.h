/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2018 NXP
 *
 */

#ifndef _DPAA2_SEC_EVENT_H_
#define _DPAA2_SEC_EVENT_H_

#include <rte_compat.h>

struct dpaa2_event_ctx;

__rte_internal
int dpaa2_sec_eventq_attach(const struct rte_cryptodev *dev,
		int qp_id,
		struct dpaa2_dpcon_dev *dpcon,
		const struct rte_event *event,
		const void *event_owner);

/* An absent binding for this owner is already detached; event_ctx stays NULL. */
__rte_internal
int dpaa2_sec_eventq_detach(const struct rte_cryptodev *dev,
		int qp_id, const void *event_owner,
		struct dpaa2_event_ctx **event_ctx);

#endif /* _DPAA2_SEC_EVENT_H_ */
