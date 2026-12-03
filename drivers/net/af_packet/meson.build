# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2017 Intel Corporation

if not is_linux
    build = false
    reason = 'only supported on Linux'
endif

if dpdk_conf.has('RTE_HAS_LIBURING')
    ext_deps += iouring_dep
endif

sources = files('rte_eth_af_packet.c')
require_iova_in_mbuf = false
