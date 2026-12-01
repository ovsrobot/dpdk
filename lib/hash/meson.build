# SPDX-License-Identifier: BSD-3-Clause
# Copyright(c) 2017 Intel Corporation

headers = files(
        'rte_fbk_hash.h',
        'rte_hash_crc.h',
        'rte_hash.h',
        'rte_jhash.h',
        'rte_thash.h',
        'rte_thash_gfni.h',
        'rte_thash_rss.h',
)
indirect_headers += files(
        'rte_crc_arm64.h',
        'rte_crc_generic.h',
        'rte_crc_sw.h',
        'rte_crc_x86.h',
        'rte_thash_x86_gfni.h',
)

sources = files(
        'rte_cuckoo_hash.c',
        'rte_hash_crc.c',
        'rte_fbk_hash.c',
        'rte_thash.c',
        'rte_thash_gfni.c',
        'rte_thash_gf2_poly_math.c',
        'thash_rss.c',
)

deps += ['net']
deps += ['ring']
deps += ['rcu']

if dpdk_conf.has('RTE_ARCH_X86')
        thash_gfni_avx2_cflags = ['-mgfni']
        if cc.has_multi_arguments(thash_gfni_avx2_cflags)
                sources_avx2 += files('thash_gfni_avx2.c')
                cflags_avx2 += thash_gfni_avx2_cflags
                cflags += '-DCC_THASH_GFNI_AVX2_SUPPORT'
        endif
endif

if dpdk_conf.has('RTE_ARCH_X86') and cc_has_avx512
        thash_gfni_cflags = ['-mgfni', '-mavx512vbmi']
        if cc.has_multi_arguments(thash_gfni_cflags)
                sources_avx512 += files('thash_gfni_avx512.c')
                cflags_avx512 += thash_gfni_cflags
                cflags += '-DCC_THASH_GFNI_AVX512_SUPPORT'
        endif
endif
