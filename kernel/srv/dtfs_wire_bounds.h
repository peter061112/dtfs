/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Wrap-proof range predicate for wire-supplied record lengths.
 *
 * DTF1 record headers carry u32 length fields straight from the frame.  A
 * bounds test written as `at + len > plen` evaluates in 32-bit unsigned
 * arithmetic, so a frame-controlled len near U32_MAX wraps the addition,
 * the gate passes, and the parser then indexes past the payload buffer.
 * Every range test on wire lengths must use dtfs_wire_fits(): the addition
 * is widened to 64 bits, so `at` and `len` can never sum past 2^32 and the
 * comparison against plen is exact.
 *
 * Deliberately free of kernel headers so tests/kernel/journal_bounds_test.c
 * can compile the production predicate directly.
 */
#ifndef DTFS_WIRE_BOUNDS_H
#define DTFS_WIRE_BOUNDS_H

/* True when the byte range [at, at + len) lies inside [0, plen). */
static inline int dtfs_wire_fits(unsigned int at, unsigned int len,
				 unsigned int plen)
{
	return (unsigned long long)at + len <= plen;
}

#endif /* DTFS_WIRE_BOUNDS_H */
