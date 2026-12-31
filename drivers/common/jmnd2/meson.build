# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
# All rights reserved.

if not is_linux
    build = false
    reason = 'only supported on Linux'
    subdir_done()
endif

includes += include_directories('jnet_channel', 'jnet_cmd')
deps += ['bus_pci', 'pci']
sources = files(
        'jnet_channel/jmnd2_cmd_api.c',
        'jnet_channel/jmnd2_cmdpath.c',
        'jmnd2_common_chl.c',
        'jmnd2_common_core.c',
        'jmnd2_common_logs.c',
        'jmnd2_common_pci.c',
        'jmnd2_dev_cmds.c',
)
