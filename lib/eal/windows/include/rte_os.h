/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2019 Intel Corporation
 */

#ifndef _RTE_OS_H_
#define _RTE_OS_H_

/**
 * This header should contain any definition
 * which is not supported natively or named differently in Windows.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <malloc.h>

#include <sched.h>
/* Not used here, but included so that rte_queue.h wins the multiple
 * inclusion guard race against a system <sys/queue.h>. See rte_queue.h.
 */
#include <rte_queue.h>

/*
 * Compatibility wrappers, deprecated.
 *
 * These existed only because Windows had no <sys/queue.h>. Use the plain
 * macros from <rte_queue.h> instead; these are kept for out of tree code
 * and will be removed in DPDK 27.11.
 *
 * They are defined in terms of the plain TAILQ_ and STAILQ_ macros only,
 * never the extended ones, so that they keep working in a translation unit
 * that included a system <sys/queue.h> before any DPDK header, in which
 * case rte_queue.h is suppressed and only the subset the system provides
 * is defined. For the same reason RTE_TAILQ_FOREACH_SAFE stays open coded
 * in <rte_tailq.h>, where it has always been.
 */
#define RTE_TAILQ_HEAD(name, type) TAILQ_HEAD(name, type)
#define RTE_TAILQ_ENTRY(type) TAILQ_ENTRY(type)
#define RTE_TAILQ_FOREACH(var, head, field) TAILQ_FOREACH(var, head, field)
#define RTE_TAILQ_FIRST(head) TAILQ_FIRST(head)
#define RTE_TAILQ_NEXT(elem, field) TAILQ_NEXT(elem, field)
#define RTE_STAILQ_HEAD(name, type) STAILQ_HEAD(name, type)
#define RTE_STAILQ_ENTRY(type) STAILQ_ENTRY(type)

/* cpu_set macros implementation */
#define RTE_CPU_AND(dst, src1, src2) CPU_AND(dst, src1, src2)
#define RTE_CPU_OR(dst, src1, src2) CPU_OR(dst, src1, src2)
#define RTE_CPU_FILL(set) CPU_FILL(set)
#define RTE_CPU_NOT(dst, src) CPU_NOT(dst, src)

/* This is an exception without "rte_" prefix, because Windows does have
 * ssize_t, but it's defined in <windows.h> which we avoid to expose.
 * If ssize_t is defined in user code, it necessarily has the same type.
 */
typedef long long ssize_t;

#ifdef RTE_TOOLCHAIN_MSVC
#define __SIZEOF_LONG__ (sizeof(long))
#define __SIZEOF_LONG_LONG__ (sizeof(long long))
#endif

#endif /* _RTE_OS_H_ */
