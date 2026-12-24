/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2015 - 2026 Beijing WangXun Technology Co., Ltd. */

#ifndef _NSE_BITOPS_H_
#define _NSE_BITOPS_H_

#include <rte_bitops.h>

/* Define the size of the bitmap chunk */
typedef u32 nse_bitmap_t;

#define BITS_PER_BYTE		8
#define DIVIDE_AND_ROUND_UP(a, b) (((a) + (b) - 1) / (b))

/* Number of bits per bitmap chunk */
#define BITS_PER_CHUNK		(BITS_PER_BYTE * sizeof(nse_bitmap_t))
/* Determine which chunk a bit belongs in */
#define BIT_CHUNK(nr)		((nr) / BITS_PER_CHUNK)
/* How many chunks are required to store this many bits */
#define BITS_TO_CHUNKS(sz)	DIVIDE_AND_ROUND_UP((sz), BITS_PER_CHUNK)
/* Which bit inside a chunk this bit corresponds to */
#define BIT_IN_CHUNK(nr)	((nr) % BITS_PER_CHUNK)
/* How many bits are valid in the last chunk, assumes nr > 0 */
#define LAST_CHUNK_BITS(nr)	((((nr) - 1) % BITS_PER_CHUNK) + 1)
/* Generate a bitmask of valid bits in the last chunk, assumes nr > 0 */
#define LAST_CHUNK_MASK(nr)	(((nse_bitmap_t)~0) >> \
				 (BITS_PER_CHUNK - LAST_CHUNK_BITS(nr)))

#define nse_declare_bitmap(A, sz) \
	nse_bitmap_t A[BITS_TO_CHUNKS(sz)]

/*
 * These bitmaps are shared between control paths and interrupt/service
 * contexts, so all accesses go through the EAL atomic bit operations.
 * A bit taken as a guard uses acquire ordering, a bit being published or
 * released uses release ordering, and a plain flag read uses relaxed
 * ordering.
 */

/**
 * nse_is_bit_set - Check state of a bit in a bitmap
 * @nr: the bit to check
 * @bitmap: the bitmap to check
 *
 * Returns true if bit nr of bitmap is set. False otherwise. Assumes that nr
 * is less than the size of the bitmap.
 */
static inline bool nse_is_bit_set(u16 nr, const nse_bitmap_t *bitmap)
{
	return rte_bit_atomic_test(&bitmap[BIT_CHUNK(nr)], BIT_IN_CHUNK(nr),
				   rte_memory_order_relaxed);
}

/**
 * nse_clear_bit - Clear a bit in a bitmap
 * @bitmap: the bitmap to change
 * @nr: the bit to change
 *
 * Clears the bit nr in bitmap. Assumes that nr is less than the size of the
 * bitmap.
 */
static inline void nse_clear_bit(u16 nr, nse_bitmap_t *bitmap)
{
	rte_bit_atomic_clear(&bitmap[BIT_CHUNK(nr)], BIT_IN_CHUNK(nr),
			     rte_memory_order_release);
}

/**
 * nse_set_bit - Set a bit in a bitmap
 * @bitmap: the bitmap to change
 * @nr: the bit to change
 *
 * Sets the bit nr in bitmap. Assumes that nr is less than the size of the
 * bitmap.
 */
static inline void nse_set_bit(u16 nr, nse_bitmap_t *bitmap)
{
	rte_bit_atomic_set(&bitmap[BIT_CHUNK(nr)], BIT_IN_CHUNK(nr),
			   rte_memory_order_release);
}

/**
 * nse_test_and_clear_bit - Atomically clear a bit and return the old bit value
 * @nr: the bit to change
 * @bitmap: the bitmap to change
 *
 * Check and clear the bit nr in bitmap. Assumes that nr is less than the size
 * of the bitmap.
 */
static inline bool
nse_test_and_clear_bit(u16 nr, nse_bitmap_t *bitmap)
{
	return rte_bit_atomic_test_and_clear(&bitmap[BIT_CHUNK(nr)],
					     BIT_IN_CHUNK(nr),
					     rte_memory_order_acquire);
}

/**
 * nse_test_and_set_bit - Atomically set a bit and return the old bit value
 * @nr: the bit to change
 * @bitmap: the bitmap to change
 *
 * Check and set the bit nr in bitmap. Assumes that nr is less than the size of
 * the bitmap.
 */
static inline bool
nse_test_and_set_bit(u16 nr, nse_bitmap_t *bitmap)
{
	return rte_bit_atomic_test_and_set(&bitmap[BIT_CHUNK(nr)],
					   BIT_IN_CHUNK(nr),
					   rte_memory_order_acquire);
}

/* nse_zero_bitmap - set bits of bitmap to zero.
 * @bmp: bitmap to set zeros
 * @size: Size of the bitmaps in bits
 *
 * Set all of the bits in a bitmap to zero. Note that this function assumes it
 * operates on an nse_bitmap_t which was declared using nse_declare_bitmap. It
 * will zero every bit in the last chunk, even if those bits are beyond the
 * size.
 */
static inline void nse_zero_bitmap(nse_bitmap_t *bmp, u16 size)
{
	memset(bmp, 0, BITS_TO_CHUNKS(size) * sizeof(nse_bitmap_t));
}

/**
 * nse_and_bitmap - bitwise AND 2 bitmaps and store result in dst bitmap
 * @dst: Destination bitmap that receive the result of the operation
 * @bmp1: The first bitmap to intersect
 * @bmp2: The second bitmap to intersect wit the first
 * @size: Size of the bitmaps in bits
 *
 * This function performs a bitwise AND on two "source" bitmaps of the same size
 * and stores the result to "dst" bitmap. The "dst" bitmap must be of the same
 * size as the "source" bitmaps to avoid buffer overflows. This function returns
 * a non-zero value if at least one bit location from both "source" bitmaps is
 * non-zero.
 */
static inline int
nse_and_bitmap(nse_bitmap_t *dst, const nse_bitmap_t *bmp1,
	       const nse_bitmap_t *bmp2, u16 size)
{
	nse_bitmap_t res = 0, mask;
	u16 i;

	/* Handle all but the last chunk */
	for (i = 0; i < BITS_TO_CHUNKS(size) - 1; i++) {
		dst[i] = bmp1[i] & bmp2[i];
		res |= dst[i];
	}

	/* We want to take care not to modify any bits outside of the bitmap
	 * size, even in the destination bitmap. Thus, we won't directly
	 * assign the last bitmap, but instead use a bitmask to ensure we only
	 * modify bits which are within the size, and leave any bits above the
	 * size value alone.
	 */
	mask = LAST_CHUNK_MASK(size);
	dst[i] = (dst[i] & ~mask) | ((bmp1[i] & bmp2[i]) & mask);
	res |= dst[i] & mask;

	return res != 0;
}

/**
 * nse_or_bitmap - bitwise OR 2 bitmaps and store result in dst bitmap
 * @dst: Destination bitmap that receive the result of the operation
 * @bmp1: The first bitmap to intersect
 * @bmp2: The second bitmap to intersect wit the first
 * @size: Size of the bitmaps in bits
 *
 * This function performs a bitwise OR on two "source" bitmaps of the same size
 * and stores the result to "dst" bitmap. The "dst" bitmap must be of the same
 * size as the "source" bitmaps to avoid buffer overflows.
 */
static inline void
nse_or_bitmap(nse_bitmap_t *dst, const nse_bitmap_t *bmp1,
	      const nse_bitmap_t *bmp2, u16 size)
{
	nse_bitmap_t mask;
	u16 i;

	/* Handle all but last chunk */
	for (i = 0; i < BITS_TO_CHUNKS(size) - 1; i++)
		dst[i] = bmp1[i] | bmp2[i];

	/* We want to only OR bits within the size. Furthermore, we also do
	 * not want to modify destination bits which are beyond the specified
	 * size. Use a bitmask to ensure that we only modify the bits that are
	 * within the specified size.
	 */
	mask = LAST_CHUNK_MASK(size);
	dst[i] = (dst[i] & ~mask) | ((bmp1[i] | bmp2[i]) & mask);
}

/**
 * nse_xor_bitmap - bitwise XOR 2 bitmaps and store result in dst bitmap
 * @dst: Destination bitmap that receive the result of the operation
 * @bmp1: The first bitmap of XOR operation
 * @bmp2: The second bitmap to XOR with the first
 * @size: Size of the bitmaps in bits
 *
 * This function performs a bitwise XOR on two "source" bitmaps of the same size
 * and stores the result to "dst" bitmap. The "dst" bitmap must be of the same
 * size as the "source" bitmaps to avoid buffer overflows.
 */
static inline void
nse_xor_bitmap(nse_bitmap_t *dst, const nse_bitmap_t *bmp1,
	       const nse_bitmap_t *bmp2, u16 size)
{
	nse_bitmap_t mask;
	u16 i;

	/* Handle all but last chunk */
	for (i = 0; i < BITS_TO_CHUNKS(size) - 1; i++)
		dst[i] = bmp1[i] ^ bmp2[i];

	/* We want to only XOR bits within the size. Furthermore, we also do
	 * not want to modify destination bits which are beyond the specified
	 * size. Use a bitmask to ensure that we only modify the bits that are
	 * within the specified size.
	 */
	mask = LAST_CHUNK_MASK(size);
	dst[i] = (dst[i] & ~mask) | ((bmp1[i] ^ bmp2[i]) & mask);
}

/**
 * nse_find_next_bit - Find the index of the next set bit of a bitmap
 * @bitmap: the bitmap to scan
 * @size: the size in bits of the bitmap
 * @offset: the offset to start at
 *
 * Scans the bitmap and returns the index of the first set bit which is equal
 * to or after the specified offset. Will return size if no bits are set.
 */
static inline u16
nse_find_next_bit(const nse_bitmap_t *bitmap, u16 size, u16 offset)
{
	u32 bit;
	u16 i;

	if (offset >= size)
		return size;

	/* Handle the chunk holding the offset separately: drop the bits below
	 * the offset before looking for the first set one.
	 */
	i = BIT_CHUNK(offset);
	if (bitmap[i] != 0) {
		nse_bitmap_t word = bitmap[i] >> BIT_IN_CHUNK(offset);

		if (word != 0) {
			bit = (u32)i * BITS_PER_CHUNK + BIT_IN_CHUNK(offset) +
			      rte_bsf32(word);
			return (u16)RTE_MIN(bit, size);
		}
	}

	/* Now we handle the remaining chunks, if any */
	for (i++; i < BITS_TO_CHUNKS(size); i++) {
		if (bitmap[i] != 0) {
			bit = (u32)i * BITS_PER_CHUNK + rte_bsf32(bitmap[i]);
			return (u16)RTE_MIN(bit, size);
		}
	}
	return size;
}

/**
 * nse_find_first_bit - Find the index of the first set bit of a bitmap
 * @bitmap: the bitmap to scan
 * @size: the size in bits of the bitmap
 *
 * Scans the bitmap and returns the index of the first set bit. Will return
 * size if no bits are set.
 */
static inline u16 nse_find_first_bit(const nse_bitmap_t *bitmap, u16 size)
{
	return nse_find_next_bit(bitmap, size, 0);
}

#define nse_for_each_set_bit(_bitpos, _addr, _maxlen)	\
	for ((_bitpos) = nse_find_first_bit((_addr), (_maxlen)); \
	     (_bitpos) < (_maxlen); \
	     (_bitpos) = nse_find_next_bit((_addr), (_maxlen), (_bitpos) + 1))

/**
 * nse_is_any_bit_set - Return true of any bit in the bitmap is set
 * @bitmap: the bitmap to check
 * @size: the size of the bitmap
 *
 * Equivalent to checking if nse_find_first_bit returns a value less than the
 * bitmap size.
 */
static inline bool nse_is_any_bit_set(nse_bitmap_t *bitmap, u16 size)
{
	return nse_find_first_bit(bitmap, size) < size;
}

/**
 * nse_bitmap_set - set a number of bits in bitmap from a starting position
 * @dst: bitmap destination
 * @pos: first bit position to set
 * @num_bits: number of bits to set
 *
 * This function sets bits in a bitmap from pos to (pos + num_bits) - 1.
 * Note that this function assumes it is operating on a bitmap declared using
 * nse_declare_bitmap.
 */
static inline void
nse_bitmap_set(nse_bitmap_t *dst, u16 pos, u16 num_bits)
{
	u16 i;

	for (i = pos; i < pos + num_bits; i++)
		nse_set_bit(i, dst);
}

/**
 * nse_bitmap_hweight - hamming weight of bitmap
 * @bm: bitmap pointer
 * @size: size of bitmap (in bits)
 *
 * This function determines the number of set bits in a bitmap.
 * Note that this function assumes it is operating on a bitmap declared using
 * nse_declare_bitmap.
 */
static inline int
nse_bitmap_hweight(nse_bitmap_t *bm, u16 size)
{
	u16 i, chunks = BITS_TO_CHUNKS(size);
	int count = 0;

	for (i = 0; i < chunks; i++) {
		nse_bitmap_t word = bm[i];

		/* Bits beyond the bitmap size are never set by nse_set_bit(),
		 * but the last chunk may carry unused bits from a previous
		 * wider use, so mask them off.
		 */
		if (i == chunks - 1)
			word &= LAST_CHUNK_MASK(size);
		count += rte_popcount32(word);
	}

	return count;
}

#endif /* _NSE_BITOPS_H_ */
