# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
# All rights reserved.

if not is_linux
    build = false
    reason = 'only supported on Linux'
    subdir_done()
endif

deps += ['bus_pci', 'pci']
sources = files(
        'jmnd2_common_core.c',
        'jmnd2_common_logs.c',
        'jmnd2_common_pci.c',
)
