..  SPDX-License-Identifier: BSD-3-Clause
    Copyright(c) 2018 Intel Corporation.

AF_PACKET Poll Mode Driver
==========================

The AF_PACKET socket in Linux allows an application to receive and send raw
packets. This Linux-specific PMD binds to an AF_PACKET socket and allows
a DPDK application to send and receive raw packets through the Kernel.

In order to improve Rx and Tx performance this implementation makes use of
PACKET_MMAP, which provides a mmapped ring buffer, shared between user space
and kernel, that's used to send and receive packets. This helps reducing system
calls and the copies needed between user space and Kernel.

Options and inherent limitations
--------------------------------

The following options can be provided to set up an af_packet port in DPDK.
Some of these, in turn, will be used to configure the PACKET_MMAP settings.

*   ``iface`` - name of the Kernel interface to attach to (required);
*   ``qpairs`` - number of Rx and Tx queues (optional, default 1);
*   ``qdisc_bypass`` - set PACKET_QDISC_BYPASS option in AF_PACKET (optional,
    enabled by default);
*   ``fanout_mode`` - set fanout algorithm.
    Possible choices: hash, lb, cpu, rollover, rnd, qm (optional, default hash);
*   ``ignore_outgoing`` - ``rte_eth_rx_burst()`` returns only incoming packets
    (optional, disabled by default);
*   ``blocksz`` - PACKET_MMAP block size (optional, default page size; Note:
    multiple of page size, less than 2GB);
*   ``framesz`` - PACKET_MMAP frame size (optional, default 2048B; Note: multiple
    of 16B, at least 64B);
*   ``framecnt`` - PACKET_MMAP frame count (optional, default 512; Note: multiple
    of ``blocksz`` / ``framesz``);
*   ``tx_io_uring_enabled`` - Notify the kernel of Tx frames from an io_uring
    SQPOLL thread instead of the lcore. Needs DPDK built with liburing 2.4 or
    later; probe fails if io_uring can't be set up (optional, default 0);
*   ``tx_io_uring_sq_size`` - Number of entries for the io_uring ring (optional,
    default 1024);
*   ``tx_io_uring_sq_thread_idle`` - Idle time (in milliseconds) before an io_uring
    SQPOLL thread goes to sleep; 0 selects the kernel default of 1 second
    (optional, default 500);
*   ``tx_io_uring_q_cpu`` - CPU for an io_uring SQPOLL thread, repeated for each
    thread. Value i pins the thread of queue i, or with ``tx_io_uring_threads``
    thread i, shared by the queues whose index modulo ``tx_io_uring_threads`` is i
    (optional, default unpinned);
*   ``tx_io_uring_threads`` - Number of io_uring SQPOLL threads the queues share,
    at most ``qpairs``; 0 gives each queue its own thread (optional, default 0).

The other ``tx_io_uring_*`` arguments need ``tx_io_uring_enabled=1``, and there can
be no more ``tx_io_uring_q_cpu`` values than SQPOLL threads; otherwise probe fails.

For details regarding ``fanout_mode`` argument, you can consult the
`PACKET_FANOUT documentation <https://www.man7.org/linux/man-pages/man7/packet.7.html>`_.

As an example, when ``fanout_mode=cpu`` is selected, the PACKET_FANOUT_CPU mode
will be set on the sockets, so that on frame reception,
the socket will be selected based on the CPU on which the packet arrived.

Only one ``fanout_mode`` can be chosen.
If left unspecified, the default is to use the ``PACKET_FANOUT_HASH`` behavior
of AF_PACKET for frame reception.

When ``ignore_outgoing`` is set, ``PACKET_IGNORE_OUTGOING`` is set for single-queue ports,
which moves the filtering from the PMD to the kernel.
This option requires Linux 4.20; on older kernels the PMD does the filtering.
For multi-queue ports ``PACKET_FANOUT_FLAG_IGNORE_OUTGOING`` is set
to achieve the same but this only works from Linux 6.2.
For earlier Linux versions, the PMD does the filtering for multi-queue ports.

Because this implementation is based on PACKET_MMAP, and PACKET_MMAP has its
own pre-requisites, it should be noted that the inner workings of PACKET_MMAP
should be carefully considered before modifying some of these options (namely,
``blocksz``, ``framesz`` and ``framecnt`` above).

As an example, if one changes ``framesz`` to be 1024B, it is expected that
``blocksz`` is set to at least 1024B as well (although 2048B in this case would
allow two "frames" per "block").

This restriction happens because PACKET_MMAP expects each single "frame" to fit
inside of a "block". And although multiple "frames" can fit inside of a single
"block", a "frame" may not span across two "blocks".

For the full details behind PACKET_MMAP's structures and settings, consider
reading the `PACKET_MMAP documentation in the Kernel
<https://www.kernel.org/doc/Documentation/networking/packet_mmap.txt>`_.

Prerequisites
-------------

This is a Linux-specific PMD, thus the following prerequisites apply:

*  A Linux Kernel;
*  A Kernel bound interface to attach to (e.g. a tap interface).

Set up an af_packet interface
-----------------------------

The following example will set up an af_packet interface in DPDK with the
default options described above (blocksz=4096B, framesz=2048B and
framecnt=512):

.. code-block:: console

    --vdev=eth_af_packet0,iface=tap0,blocksz=4096,framesz=2048,framecnt=512,qpairs=1,qdisc_bypass=1,fanout_mode=hash

Features and Limitations
------------------------

*  The PMD will re-insert the VLAN tag transparently to the packet if the kernel
   strips it, as long as the ``RTE_ETH_RX_OFFLOAD_VLAN_STRIP`` is not enabled by the
   application.
*  The PMD will add the kernel packet timestamp with nanoseconds resolution and
   UNIX origo, i.e. time since 1-JAN-1970 UTC, if ``RTE_ETH_RX_OFFLOAD_TIMESTAMP`` is enabled.
*  With ``tx_io_uring_enabled``, each SQPOLL thread busy-polls for
   ``tx_io_uring_sq_thread_idle`` after every Tx burst, so under load each thread
   takes a CPU of its own. Pin the threads with ``tx_io_uring_q_cpu``, in
   particular when lcores run with real-time priority, which can starve them.
*  With io_uring, the kernel transmits from the SQPOLL thread. If XPS is
   configured, that thread's CPU selects the interface Tx queue, so an unpinned
   thread can reorder a queue's packets across interface Tx queues, and queues
   sharing a thread share an interface Tx queue.
*  io_uring kicks complete asynchronously. A failed kick adds one to the Tx error
   count, which then counts kicks rather than packets; its frames are sent by a
   later kick.
