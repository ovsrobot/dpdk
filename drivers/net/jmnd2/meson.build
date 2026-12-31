# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
# All rights reserved.

if not is_linux or not dpdk_conf.get('RTE_ARCH_64')
    build = false
    reason = 'only supported on 64-bit Linux'
    subdir_done()
endif

deps += 'common_jmnd2'
sources = files(
        'jmnd2_common.c',
        'jmnd2_ethdev.c',
        'jmnd2_features.c',
        'jmnd2_hwrm.c',
        'jmnd2_logs.c',
        'jmnd2_rss.c',
        'jmnd2_rxtx.c',
        'jmnd2_stats.c',
)
