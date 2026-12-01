/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2019 Microsoft Corporation
 */

/**
 * @file
 * RTE pcapng
 *
 * Pcapng is an evolution from the pcap format, created to address some of
 * its deficiencies. Namely, the lack of extensibility and inability to store
 * additional information.
 *
 * For details about the file format see RFC:
 *   https://www.ietf.org/id/draft-tuexen-opsawg-pcapng-03.html
 *  and
 *    https://github.com/pcapng/pcapng/
 */

#ifndef _RTE_PCAPNG_H_
#define _RTE_PCAPNG_H_

#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#include <rte_mempool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Default link type for Ethernet traffic. */
#ifndef DLT_EN10MB
#define DLT_EN10MB 1
#endif

/* Opaque handle used for functions in this library. */
typedef struct rte_pcapng rte_pcapng_t;

/**
 * Write data to existing open file
 *
 * The stream is flushed after each write, so data is in the file
 * when the write call returns.
 *
 * @param fd
 *   file descriptor, closed by rte_pcapng_close().
 *   On failure it is left open and the caller must close it.
 * @param osname
 *   Optional description of the operating system.
 *   Examples: "Debian 11", "Windows Server 22"
 * @param hardware
 *   Optional description of the hardware used to create this file.
 *   Examples: "x86 Virtual Machine"
 * @param appname
 *   Optional: application name recorded in the pcapng file.
 *   Example: "dpdk-dumpcap 1.0 (DPDK 20.11)"
 * @param comment
 *   Optional comment to add to file header.
 * @return
 *   handle to library, or NULL in case of error (and rte_errno is set).
 */
rte_pcapng_t *
rte_pcapng_fdopen(int fd,
		  const char *osname, const char *hardware,
		  const char *appname, const char *comment);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Write data to existing open file
 *
 * @param f
 *   stdio file handle, closed by rte_pcapng_close().
 *   On failure it is left open and the caller must close it.
 * @param osname
 *   Optional description of the operating system.
 *   Examples: "Debian 11", "Windows Server 22"
 * @param hardware
 *   Optional description of the hardware used to create this file.
 *   Examples: "x86 Virtual Machine"
 * @param appname
 *   Optional: application name recorded in the pcapng file.
 *   Example: "dpdk-dumpcap 1.0 (DPDK 20.11)"
 * @param comment
 *   Optional comment to add to file header.
 * @return
 *   handle to library, or NULL in case of error (and rte_errno is set).
 */
__rte_experimental
rte_pcapng_t *
rte_pcapng_fopen(FILE *f,
		 const char *osname, const char *hardware,
		 const char *appname, const char *comment);

/**
 * Close capture file
 *
 * The stream is closed, which flushes anything still buffered.
 * Errors from that final flush are not reported, so an application
 * that needs to detect a full or failing device should call fflush()
 * on its own stream before closing.
 *
 * @param self
 *  handle to library
 */
void
rte_pcapng_close(rte_pcapng_t *self);

/**
 * Add interface information to the capture file
 *
 * @param self
 *  The handle to the packet capture file
 * @param port
 *  The Ethernet port to report stats on.
 * @param link_type
 *  The link type (e.g., DLT_EN10MB).
 * @param ifname (optional)
 *  Interface name to record in the file.
 *  If not specified, name will be constructed from port
 * @param ifdescr (optional)
 *  Interface description to record in the file.
 * @param filter
 *  Capture filter to record in the file.
 *
 * Interfaces must be added to the output file after opening
 * and before any packet record. All ports used in packet capture
 * must be added.
 *
 * @return
 *   number of bytes written to file, -1 on failure
 */
int
rte_pcapng_add_interface(rte_pcapng_t *self, uint16_t port, uint16_t link_type,
			 const char *ifname, const char *ifdescr,
			 const char *filter);

/**
 * Direction flag
 * These should match Enhanced Packet Block flag bits
 */
enum rte_pcapng_direction {
	RTE_PCAPNG_DIRECTION_UNKNOWN = 0,
	RTE_PCAPNG_DIRECTION_IN  = 1,
	RTE_PCAPNG_DIRECTION_OUT = 2,
};

/**
 * Format an mbuf for writing to file.
 *
 * @param port_id
 *   The Ethernet port on which packet was received
 *   or is going to be transmitted.
 * @param queue
 *   The queue on the Ethernet port where packet was received
 *   or is going to be transmitted.
 * @param mp
 *   The mempool from which the "clone" mbufs are allocated.
 * @param m
 *   The mbuf to copy
 * @param length
 *   The upper limit on bytes to copy.  Passing UINT32_MAX
 *   means all data (after offset).
 * @param direction
 *   The direction of the packer: receive, transmit or unknown.
 * @param comment
 *   Optional per packet comment.
 *   Truncated to UINT16_MAX characters.
 *
 * @return
 *   - The pointer to the new mbuf formatted for pcapng_write
 *   - NULL on error such as invalid port or out of memory.
 *
 * The packet is timestamped with the TSC at the time of the copy,
 * converted to epoch time.
 * Use rte_pcapng_copy_ts() to give the time of the packet directly.
 */
struct rte_mbuf *
rte_pcapng_copy(uint16_t port_id, uint32_t queue,
		const struct rte_mbuf *m, struct rte_mempool *mp,
		uint32_t length,
		enum rte_pcapng_direction direction,
		const char *comment);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Format an mbuf for writing to file, with the time of the packet.
 *
 * Same as rte_pcapng_copy(), except that the caller gives the time of
 * the packet instead of it being taken from the TSC at copy time.
 *
 * @param port_id
 *   The Ethernet port on which packet was received
 *   or is going to be transmitted.
 * @param queue
 *   The queue on the Ethernet port where packet was received
 *   or is going to be transmitted.
 * @param mp
 *   The mempool from which the "clone" mbufs are allocated.
 * @param m
 *   The mbuf to copy
 * @param length
 *   The upper limit on bytes to copy.  Passing UINT32_MAX
 *   means all data (after offset).
 * @param direction
 *   The direction of the packet: receive, transmit or unknown.
 * @param comment
 *   Optional per packet comment.
 *   Truncated to UINT16_MAX characters.
 * @param timestamp
 *   Time of the packet in nanoseconds since the Unix epoch,
 *   for example a hardware timestamp.
 *
 * @return
 *   - The pointer to the new mbuf formatted for pcapng_write
 *   - NULL on error such as invalid port or out of memory.
 */
__rte_experimental
struct rte_mbuf *
rte_pcapng_copy_ts(uint16_t port_id, uint32_t queue,
		   const struct rte_mbuf *m, struct rte_mempool *mp,
		   uint32_t length,
		   enum rte_pcapng_direction direction,
		   const char *comment, uint64_t timestamp);


/**
 * Determine optimum mbuf data size.
 *
 * @param length
 *   The largest packet that will be copied.
 * @return
 *   The minimum size of mbuf data to handle packet with length bytes.
 *   Accounting for required header and trailer fields
 */
uint32_t
rte_pcapng_mbuf_size(uint32_t length);

/**
 * Write packets to the capture file.
 *
 * Packets to be captured are copied by rte_pcapng_copy()
 * and then this function is called to write them to the file.
 *
 * @warning
 * Do not pass original mbufs from transmit or receive
 * or file will be invalid pcapng format.
 *
 * When opened with rte_pcapng_fdopen() the stream is flushed before
 * returning, so the data is in the file.
 * When opened with rte_pcapng_fopen() the stream's buffering is used,
 * and the application can call fflush() when the data needs to
 * be in the file, for example for a live reader.
 *
 * This function uses stdio locking, so multiple threads may write
 * packets to the same handle.
 *
 * @param self
 *  The handle to the packet capture file
 * @param pkts
 *  The address of an array of *nb_pkts* pointers to *rte_mbuf* structures
 *  which contain the output packets
 * @param nb_pkts
 *  The number of packets to write to the file.
 * @return
 *  The number of bytes written to file, -1 on failure to write file.
 *  The mbuf's in *pkts* are always freed.
 */
ssize_t
rte_pcapng_write_packets(rte_pcapng_t *self,
			 struct rte_mbuf *pkts[], uint16_t nb_pkts);

/**
 * Write an Interface statistics block.
 * For statistics, use 0 if don't know or care to report it.
 * Should be called before closing capture to report results.
 *
 * @param self
 *  The handle to the packet capture file
 * @param port
 *  The Ethernet port to report stats on.
 * @param ifrecv
 *  The number of packets received by capture.
 *  Optional: use UINT64_MAX if not known.
 * @param ifdrop
 *  The number of packets missed by the capture process.
 *  Optional: use UINT64_MAX if not known.
 * @param comment
 *  Optional comment to add to statistics.
 * @return
 *  On success number of bytes written to file,
 *   -1 on failure to write file (and errno is set)
 *   - (-EINVAL) if bad parameter.
 *   - (-ENOMEM) if unable to allocate resources.
 */
ssize_t
rte_pcapng_write_stats(rte_pcapng_t *self, uint16_t port,
		       uint64_t ifrecv, uint64_t ifdrop,
		       const char *comment);

#ifdef __cplusplus
}
#endif

#endif /* _RTE_PCAPNG_H_ */
