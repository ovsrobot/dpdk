# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2017 Intel Corporation

if not is_linux
    build = false
    reason = 'only supported on Linux'
endif

deps += ['ethdev']

liburing_dep = dependency('liburing', required: false)
if not liburing_dep.found()
    message('AF_PACKET PMD: liburing not found, fallback to sendto()')
elif not liburing_dep.version().version_compare('>=2.4')
    message('AF_PACKET PMD: liburing version too old, need >= 2.4. fallback to sendto()')
else
    ext_deps += liburing_dep
    cflags += '-DRTE_NET_AF_PACKET_HAVE_LIBURING'
    message('AF_PACKET PMD: liburing @0@ support enabled'.format(liburing_dep.version()))
endif

sources = files('rte_eth_af_packet.c')
require_iova_in_mbuf = false
