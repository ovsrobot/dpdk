/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2016 Cavium, Inc
 */

#ifndef _RTE_IO_X86_H_
#define _RTE_IO_X86_H_

#include <stdint.h>
#include <rte_common.h>
#include <rte_compat.h>
#include "rte_cpuflags.h"

/*
 * Device registers may be emulated by a hypervisor which has to decode the
 * instruction that accesses them. Only a subset of the instruction set is
 * supported for that purpose (e.g. KVM injects #UD on andn and most of AVX).
 *
 * A volatile access does not prevent the compiler from merging it with another
 * operation into such an instruction. Force a plain mov instead.
 *
 * MSVC does not support inline assembly, use the generic implementation.
 */
#ifndef RTE_TOOLCHAIN_MSVC
#define RTE_NATIVE_IO_RELAXED

#ifdef __cplusplus
extern "C" {
#endif

static __rte_always_inline uint8_t
rte_read8_relaxed(const volatile void *addr)
{
	uint8_t val;

	asm volatile("movb %1, %0"
		: "=q" (val)
		: "m" (*(const volatile uint8_t *)addr));
	return val;
}

static __rte_always_inline uint16_t
rte_read16_relaxed(const volatile void *addr)
{
	uint16_t val;

	asm volatile("movw %1, %0"
		: "=r" (val)
		: "m" (*(const volatile uint16_t *)addr));
	return val;
}

static __rte_always_inline uint32_t
rte_read32_relaxed(const volatile void *addr)
{
	uint32_t val;

	asm volatile("movl %1, %0"
		: "=r" (val)
		: "m" (*(const volatile uint32_t *)addr));
	return val;
}

#ifdef RTE_ARCH_X86_64
static __rte_always_inline uint64_t
rte_read64_relaxed(const volatile void *addr)
{
	uint64_t val;

	asm volatile("movq %1, %0"
		: "=r" (val)
		: "m" (*(const volatile uint64_t *)addr));
	return val;
}
#else
/* No 64-bit general purpose registers. */
static __rte_always_inline uint64_t
rte_read64_relaxed(const volatile void *addr)
{
	return *(const volatile uint64_t *)addr;
}
#endif

static __rte_always_inline void
rte_write8_relaxed(uint8_t value, volatile void *addr)
{
	asm volatile("movb %1, %0"
		: "=m" (*(volatile uint8_t *)addr)
		: "q" (value));
}

static __rte_always_inline void
rte_write16_relaxed(uint16_t value, volatile void *addr)
{
	asm volatile("movw %1, %0"
		: "=m" (*(volatile uint16_t *)addr)
		: "r" (value));
}

static __rte_always_inline void
rte_write32_relaxed(uint32_t value, volatile void *addr)
{
	asm volatile("movl %1, %0"
		: "=m" (*(volatile uint32_t *)addr)
		: "r" (value));
}

#ifdef RTE_ARCH_X86_64
static __rte_always_inline void
rte_write64_relaxed(uint64_t value, volatile void *addr)
{
	asm volatile("movq %1, %0"
		: "=m" (*(volatile uint64_t *)addr)
		: "r" (value));
}
#else
static __rte_always_inline void
rte_write64_relaxed(uint64_t value, volatile void *addr)
{
	*(volatile uint64_t *)addr = value;
}
#endif

#ifdef __cplusplus
}
#endif

#endif /* RTE_TOOLCHAIN_MSVC */

#define RTE_NATIVE_WRITE32_WC
#include "generic/rte_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @internal
 * MOVDIRI wrapper.
 */
static __rte_always_inline void
__rte_x86_movdiri(uint32_t value, volatile void *addr)
{
#ifdef RTE_TOOLCHAIN_MSVC
	_directstoreu_u32((void *)(uintptr_t)addr, value);
#else
	asm volatile(
		/* MOVDIRI */
		".byte 0x0f, 0x38, 0xf9, 0x02"
		:
		: "a" (value), "d" (addr));
#endif
}

__rte_experimental
static __rte_always_inline void
rte_write32_wc_relaxed(uint32_t value, volatile void *addr)
{
	static int _x86_movdiri_flag = -1;

	if (_x86_movdiri_flag == 1) {
		__rte_x86_movdiri(value, addr);
	} else if (_x86_movdiri_flag == 0) {
		rte_write32_relaxed(value, addr);
	} else {
		_x86_movdiri_flag =
			(rte_cpu_get_flag_enabled(RTE_CPUFLAG_MOVDIRI) > 0);
		if (_x86_movdiri_flag == 1)
			__rte_x86_movdiri(value, addr);
		else
			rte_write32_relaxed(value, addr);
	}
}

__rte_experimental
static __rte_always_inline void
rte_write32_wc(uint32_t value, volatile void *addr)
{
	/* gcc complains about calling this experimental function even
	 * when not using it. Hide it with ALLOW_EXPERIMENTAL_API.
	 */
#ifdef ALLOW_EXPERIMENTAL_API
	rte_wmb();
	rte_write32_wc_relaxed(value, addr);
#else
	rte_write32(value, addr);
#endif
}

#ifdef __cplusplus
}
#endif

#endif /* _RTE_IO_X86_H_ */
