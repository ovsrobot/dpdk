# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2015-2026 Beijing WangXun Technology Co., Ltd.

sources = files(
        'nse_ethdev.c',
        'nse_common.c',
        'nse_mem.c',
        'nse_aqm.c',
        'nse_fwmng.c',
        'nse_hw_conf.c',
        'nse_fw_conf.c',
        'nse_lmac_phy.c',
        'nse_switch.c',
        'nse_switch_legacy.c',
        'nse_sched.c',
        'nse_lib.c',
        'nse_fltr.c',
        'nse_rxtx.c',
        'nse_lan_tx_rx.c',
        'nse_vsi_vlan.c',
)

deps += ['hash', 'net']

if arch_subdir == 'x86'
    if is_windows and cc.get_id() != 'clang'
        cflags += ['-fno-asynchronous-unwind-tables']
    endif
endif

require_iova_in_mbuf = false
