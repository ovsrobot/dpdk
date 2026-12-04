/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2019 Intel Corporation
 */

#ifndef _UNISTD_H_
#define _UNISTD_H_
/**
 * This file provides the parts of unistd.h that are used by DPDK
 * but missing from Microsoft libc.
 */

#include <io.h>

#include <rte_cycles.h>

/*
 * Windows appears to be missing STD*_FILENO macros, so define here.
 * For simplicity, assume that if STDIN_FILENO is missing, all are,
 * rather than checking each individually.
 */
#ifndef STDIN_FILENO
#define STDIN_FILENO _fileno(stdin)
#define STDOUT_FILENO _fileno(stdout)
#define STDERR_FILENO _fileno(stderr)
#endif

/* Mode values for the _access() function.  */
#ifndef F_OK
#define	F_OK		0	/* test for existence of file */
#define	W_OK		0x02	/* test for write permission */
#define	R_OK		0x04	/* test for read permission */
#endif

/*
 * Microsoft libc has no sleep().  Nothing on Windows interrupts the
 * wait, so unlike POSIX this always sleeps the full time and returns 0
 * rather than the number of seconds left.  Loop a second at a time to
 * avoid overflowing the microsecond argument.
 */
static inline unsigned int
sleep(unsigned int seconds)
{
	while (seconds-- > 0)
		rte_delay_us_sleep(US_PER_S);

	return 0;
}

#endif /* _UNISTD_H_ */
