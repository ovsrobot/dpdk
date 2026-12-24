/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_OSDEP_H_
#define _NSE_OSDEP_H_

#include <string.h>
#include <stdint.h>
#include <stdio.h>

#include <rte_spinlock.h>
#include <rte_byteorder.h>
#include <rte_malloc.h>
#include <rte_ether.h>
#include <rte_io.h>

typedef uint8_t         u8;
typedef int8_t          s8;
typedef uint16_t        u16;
typedef int16_t         s16;
typedef uint32_t        u32;
typedef int32_t         s32;
typedef uint64_t        u64;
typedef int64_t         s64;

#ifndef __le16
#define __le16  u16
#define __le32  u32
#define __le64  u64
#endif
#ifndef __be16
#define __be16  u16
#define __be32  u32
#endif

#define cpu_to_le16(o) rte_cpu_to_le_16(o)
#define cpu_to_le32(s) rte_cpu_to_le_32(s)
#define cpu_to_le64(o) rte_cpu_to_le_64(o)
#define cpu_to_be64(h) rte_cpu_to_be_64(h)
#define le16_to_cpu(a) rte_le_to_cpu_16(a)
#define le32_to_cpu(c) rte_le_to_cpu_32(c)
#define le64_to_cpu(k) rte_le_to_cpu_64(k)

#define ETH_ALEN	RTE_ETHER_ADDR_LEN
#define ETHER_ADDR_PRT_FMT	RTE_ETHER_ADDR_PRT_FMT
#define ETHER_ADDR_BYTES(addr) \
	RTE_ETHER_ADDR_BYTES((const struct rte_ether_addr *)(addr))

#define ether_addr_copy(x, y) memcpy(x, y, RTE_ETHER_ADDR_LEN)
#define ether_addr_equal(x, y) rte_is_same_ether_addr((const struct rte_ether_addr *)x, \
						      (const struct rte_ether_addr *)y)
#define is_valid_ether_addr(x) rte_is_valid_assigned_ether_addr((const struct rte_ether_addr *)x)
#define is_zero_ether_addr(x) rte_is_zero_ether_addr((const struct rte_ether_addr *)x)
#define is_broadcast_ether_addr(x) rte_is_broadcast_ether_addr((const struct rte_ether_addr *)x)
#define is_unicast_ether_addr(x) rte_is_unicast_ether_addr((const struct rte_ether_addr *)x)
#define is_multicast_ether_addr(x) rte_is_multicast_ether_addr((const struct rte_ether_addr *)x)

static inline uint32_t
readl(volatile void *addr)
{
	return rte_le_to_cpu_32(rte_read32(addr));
}

static inline void
writel(uint32_t value, volatile void *addr)
{
	rte_write32(rte_cpu_to_le_32(value), addr);
}

static inline uint64_t
readq(volatile void *addr)
{
	return rte_le_to_cpu_64(rte_read64(addr));
}

static inline void
writeq(uint64_t value, volatile void *addr)
{
	rte_write64(rte_cpu_to_le_64(value), addr);
}

#define wr32(a, reg, value)     writel((value), (a)->hw_addr + (reg))
#define rd32(a, reg)            readl((a)->hw_addr + (reg))
#define wr64(a, reg, value)     writeq((value), (a)->hw_addr + (reg))
#define rd64(a, reg)            readq((a)->hw_addr + (reg))

#define nse_flush(a)            rd32((a), NSE_REG_ST)

#define BIT(a)                  (1UL << (a))
#define BIT_ULL(a)              (1ULL << (a))
#define HI_DWORD(x)             ((u32)((((x) >> 16) >> 16) & 0xFFFFFFFF))
#define LO_DWORD(x)             ((u32)((x) & 0xFFFFFFFF))
#define NSE_M(m, s)             ((m) << (s))
#define NSE_S(v, m, s)          (((v) & (m)) << (s)) /* value set in the field */
#define NSE_G(v, m, s)          (((v) >> (s)) & (m)) /* value get from the field */

#define min(a, b)               RTE_MIN(a, b)
#define MIN_T(_t, _a, _b)       RTE_MIN_T(_a, _b, _t)
#define DIV_ROUND_UP(n, d)      (((n) + (d) - 1) / (d))

#ifndef ETH_P_8021Q
#define ETH_P_8021Q      0x8100
#endif

#ifndef ETH_P_8021AD
#define ETH_P_8021AD     0x88A8
#endif

#define VLAN_PRIO_MASK		0xe000 /* Priority Code Point */
#define VLAN_PRIO_SHIFT		13
#define VLAN_CFI_MASK		0x1000 /* Canonical Format Indicator */
#define VLAN_VID_MASK		0x0fff /* VLAN Identifier */

#ifndef ETH_P_LLDP
#define ETH_P_LLDP       0x88CC
#endif

/* SW spinlock */
struct nse_lock {
	rte_spinlock_t spinlock;
};

#define nse_init_lock(sp)       rte_spinlock_init(&(sp)->spinlock)
#define nse_acquire_lock(sp)    rte_spinlock_lock(&(sp)->spinlock)
#define nse_release_lock(sp)    rte_spinlock_unlock(&(sp)->spinlock)

#define udelay(x)               rte_delay_us(x)
#define mdelay(x)               rte_delay_ms(x)

#define nse_calloc(a, b)        rte_calloc(NULL, a, b, 0)

#define nse_struct_size(ptr, field, num) \
	(sizeof(*(ptr)) + sizeof(*(ptr)->field) * (num))

#endif /* _NSE_OSDEP_H_ */
