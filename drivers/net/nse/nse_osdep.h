/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_OSDEP_H_
#define _NSE_OSDEP_H_

#include <string.h>
#include <stdint.h>
#include <stdio.h>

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
#endif
#ifndef __be16
#define __be16  u16
#define __be32  u32
#endif

#endif /* _NSE_OSDEP_H_ */
