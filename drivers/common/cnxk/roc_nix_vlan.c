/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(C) 2021 Marvell.
 */

#include "roc_api.h"
#include "roc_priv.h"

int
nix_vlan_tpid_set(struct mbox *mbox, uint16_t pcifunc, uint32_t type, uint16_t tpid)
{
	struct nix_set_vlan_tpid *tpid_cfg;
	int rc = -ENOSPC;

	/* Configuring for PF */
	tpid_cfg = mbox_alloc_msg_nix_set_vlan_tpid(mbox_get(mbox));
	if (tpid_cfg == NULL)
		goto exit;
	tpid_cfg->tpid = tpid;
	tpid_cfg->hdr.pcifunc = pcifunc;

	if (type & ROC_NIX_VLAN_TYPE_OUTER)
		tpid_cfg->vlan_type = NIX_VLAN_TYPE_OUTER;
	else
		tpid_cfg->vlan_type = NIX_VLAN_TYPE_INNER;

	rc = mbox_process(mbox);
exit:
	mbox_put(mbox);
	return rc;
}
