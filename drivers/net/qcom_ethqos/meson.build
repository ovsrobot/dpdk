# SPDX-License-Identifier: BSD-3-Clause
# Copyright 2026 Qualcomm Technologies, Inc.

if not is_linux or arch_subdir != 'arm' or not dpdk_conf.get('RTE_ARCH_64')
    build = false
    reason = 'only supported on Linux arm64'
    subdir_done()
endif

deps += ['bus_platform']

sources = files(
        'ethqos_ethdev.c',
        'ethqos_rxtx.c',
)
