..  SPDX-License-Identifier: BSD-3-Clause
    Copyright 2016,2020-2021, 2026 NXP


DPAA2 Poll Mode Driver
======================

The DPAA2 NIC PMD (**librte_net_dpaa2**) provides poll mode driver
support for the inbuilt NIC found in the **NXP DPAA2** SoC family.

More information can be found at `NXP Official Website
<http://www.nxp.com/products/microcontrollers-and-processors/arm-processors/qoriq-arm-processors:QORIQ-ARM>`_.

NXP DPAA2 (Data Path Acceleration Architecture Gen2)
----------------------------------------------------

This section provides an overview of the NXP DPAA2 architecture
and how it is integrated into the DPDK.

Contents summary

- DPAA2 overview
- Overview of DPAA2 objects
- DPAA2 driver architecture overview

.. _dpaa2_overview:

DPAA2 Overview
~~~~~~~~~~~~~~

Reference: `FSL MC BUS in Linux Kernel <https://www.kernel.org/doc/readme/drivers-staging-fsl-mc-README.txt>`_.

DPAA2 is a hardware architecture designed for high-speed network
packet processing.  DPAA2 consists of sophisticated mechanisms for
processing Ethernet packets, queue management, buffer management,
autonomous L2 switching, virtual Ethernet bridging, and accelerator
(e.g. crypto) sharing.

A DPAA2 hardware component called the Management Complex (or MC) manages the
DPAA2 hardware resources.  The MC provides an object-based abstraction for
software drivers to use the DPAA2 hardware.

The MC uses DPAA2 hardware resources such as queues, buffer pools, and
network ports to create functional objects/devices such as network
interfaces, an L2 switch, or accelerator instances.

The MC provides memory-mapped I/O command interfaces (MC portals)
which DPAA2 software drivers use to operate on DPAA2 objects:

The diagram below shows an overview of the DPAA2 resource management
architecture:

.. code-block:: console

  +--------------------------------------+
  |                  OS                  |
  |                        DPAA2 drivers |
  |                             |        |
  +-----------------------------|--------+
                                |
                                | (create,discover,connect
                                |  config,use,destroy)
                                |
                  DPAA2         |
  +------------------------| mc portal |-+
  |                             |        |
  |   +- - - - - - - - - - - - -V- - -+  |
  |   |                               |  |
  |   |   Management Complex (MC)     |  |
  |   |                               |  |
  |   +- - - - - - - - - - - - - - - -+  |
  |                                      |
  | Hardware                  Hardware   |
  | Resources                 Objects    |
  | ---------                 -------    |
  | -queues                   -DPRC      |
  | -buffer pools             -DPMCP     |
  | -Eth MACs/ports           -DPIO      |
  | -network interface        -DPNI      |
  |  profiles                 -DPMAC     |
  | -queue portals            -DPBP      |
  | -MC portals                ...       |
  |  ...                                 |
  |                                      |
  +--------------------------------------+

The MC mediates operations such as create, discover,
connect, configuration, and destroy.  Fast-path operations
on data, such as packet transmit/receive, are not mediated by
the MC and are done directly using memory mapped regions in
DPIO objects.

Overview of DPAA2 Objects
~~~~~~~~~~~~~~~~~~~~~~~~~

The section provides a brief overview of some key DPAA2 objects.
A simple scenario is described illustrating the objects involved
in creating a network interfaces.

DPRC (Datapath Resource Container)

 A DPRC is a container object that holds all the other
 types of DPAA2 objects.  In the example diagram below there
 are 8 objects of 5 types (DPMCP, DPIO, DPBP, DPNI, and DPMAC)
 in the container.

.. code-block:: console

    +---------------------------------------------------------+
    | DPRC                                                    |
    |                                                         |
    |  +-------+  +-------+  +-------+  +-------+  +-------+  |
    |  | DPMCP |  | DPIO  |  | DPBP  |  | DPNI  |  | DPMAC |  |
    |  +-------+  +-------+  +-------+  +---+---+  +---+---+  |
    |  | DPMCP |  | DPIO  |                                   |
    |  +-------+  +-------+                                   |
    |  | DPMCP |                                              |
    |  +-------+                                              |
    |                                                         |
    +---------------------------------------------------------+

From the point of view of an OS, a DPRC behaves similar to a plug and
play bus, like PCI.  DPRC commands can be used to enumerate the contents
of the DPRC, discover the hardware objects present (including mappable
regions and interrupts).

.. code-block:: console

    DPRC.1 (bus)
      |
      +--+--------+-------+-------+-------+
         |        |       |       |       |
       DPMCP.1  DPIO.1  DPBP.1  DPNI.1  DPMAC.1
       DPMCP.2  DPIO.2
       DPMCP.3

Hardware objects can be created and destroyed dynamically, providing
the ability to hot plug/unplug objects in and out of the DPRC.

A DPRC has a mappable MMIO region (an MC portal) that can be used
to send MC commands.  It has an interrupt for status events (like
hotplug).

All objects in a container share the same hardware "isolation context".
This means that with respect to an IOMMU the isolation granularity
is at the DPRC (container) level, not at the individual object
level.

DPRCs can be defined statically and populated with objects
via a config file passed to the MC when firmware starts
it.  There is also a Linux user space tool called "restool"
that can be used to create/destroy containers and objects
dynamically.

DPAA2 Objects for an Ethernet Network Interface
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A typical Ethernet NIC is monolithic-- the NIC device contains TX/RX
queuing mechanisms, configuration mechanisms, buffer management,
physical ports, and interrupts.  DPAA2 uses a more granular approach
utilizing multiple hardware objects.  Each object provides specialized
functions. Groups of these objects are used by software to provide
Ethernet network interface functionality.  This approach provides
efficient use of finite hardware resources, flexibility, and
performance advantages.

The diagram below shows the objects needed for a simple
network interface configuration on a system with 2 CPUs.

.. code-block:: console

    +---+---+ +---+---+
       CPU0     CPU1
    +---+---+ +---+---+
        |         |
    +---+---+ +---+---+
       DPIO     DPIO
    +---+---+ +---+---+
          \     /
           \   /
            \ /
         +---+---+
            DPNI  --- DPBP,DPMCP
         +---+---+
             |
             |
         +---+---+
           DPMAC
         +---+---+
             |
          port/PHY

Below the objects are described.  For each object a brief description
is provided along with a summary of the kinds of operations the object
supports and a summary of key resources of the object (MMIO regions
and IRQs).

DPMAC (Datapath Ethernet MAC): represents an Ethernet MAC, a
hardware device that connects to an Ethernet PHY and allows
physical transmission and reception of Ethernet frames.

- MMIO regions: none
- IRQs: DPNI link change
- commands: set link up/down, link config, get stats, IRQ config, enable, reset

DPNI (Datapath Network Interface): contains TX/RX queues,
network interface configuration, and RX buffer pool configuration
mechanisms.  The TX/RX queues are in memory and are identified by
queue number.

- MMIO regions: none
- IRQs: link state
- commands: port config, offload config, queue config, parse/classify config, IRQ config, enable, reset

DPIO (Datapath I/O): provides interfaces to enqueue and dequeue
packets and do hardware buffer pool management operations.  The DPAA2
architecture separates the mechanism to access queues (the DPIO object)
from the queues themselves.  The DPIO provides an MMIO interface to
enqueue/dequeue packets.  To enqueue something a descriptor is written
to the DPIO MMIO region, which includes the target queue number.
There will typically be one DPIO assigned to each CPU.  This allows all
CPUs to simultaneously perform enqueue/dequeued operations.  DPIOs are
expected to be shared by different DPAA2 drivers.

- MMIO regions: queue operations, buffer management
- IRQs: data availability, congestion notification, buffer pool depletion
- commands: IRQ config, enable, reset

DPBP (Datapath Buffer Pool): represents a hardware buffer
pool.

- MMIO regions: none
- IRQs: none
- commands: enable, reset

DPMCP (Datapath MC Portal): provides an MC command portal.
Used by drivers to send commands to the MC to manage
objects.

- MMIO regions: MC command portal
- IRQs: command completion
- commands: IRQ config, enable, reset

Object Connections
~~~~~~~~~~~~~~~~~~

Some objects have explicit relationships that must
be configured:

- DPNI <--> DPMAC
- DPNI <--> DPNI
- DPNI <--> L2-switch-port

A DPNI must be connected to something such as a DPMAC,
another DPNI, or L2 switch port.  The DPNI connection
is made via a DPRC command.

.. code-block:: console

    +-------+  +-------+
    | DPNI  |  | DPMAC |
    +---+---+  +---+---+
        |          |
        +==========+

- DPNI <--> DPBP

A network interface requires a 'buffer pool' (DPBP object) which provides
a list of pointers to memory where received Ethernet data is to be copied.
The Ethernet driver configures the DPBPs associated with the network
interface.

Interrupts
~~~~~~~~~~

All interrupts generated by DPAA2 objects are message
interrupts.  At the hardware level message interrupts
generated by devices will normally have 3 components--
1) a non-spoofable 'device-id' expressed on the hardware
bus, 2) an address, 3) a data value.

In the case of DPAA2 devices/objects, all objects in the
same container/DPRC share the same 'device-id'.
For ARM-based SoC this is the same as the stream ID.


DPAA2 DPDK - Poll Mode Driver Overview
--------------------------------------

This section provides an overview of the drivers for
DPAA2-- 1) the bus driver and associated "DPAA2 infrastructure"
drivers and 2) functional object drivers (such as Ethernet).

As described previously, a DPRC is a container that holds the other
types of DPAA2 objects.  It is functionally similar to a plug-and-play
bus controller.

Each object in the DPRC is a Linux "device" and is bound to a driver.
The diagram below shows the dpaa2 drivers involved in a networking
scenario and the objects bound to each driver.  A brief description
of each driver follows.

.. code-block:: console


                                       +------------+
                                       | DPDK DPAA2 |
                                       |     PMD    |
                                       +------------+       +------------+
                                       |  Ethernet  |.......|  Mempool   |
                    . . . . . . . . .  |   (DPNI)   |       |  (DPBP)    |
                   .                   +---+---+----+       +-----+------+
                  .                        ^   |                  .
                 .                         |   |<enqueue,         .
                .                          |   | dequeue>         .
               .                           |   |                  .
              .                        +---+---V----+             .
             .      . . . . . . . . . .| DPIO driver|             .
            .      .                   |  (DPIO)    |             .
           .      .                    +-----+------+             .
          .      .                     |  QBMAN     |             .
         .      .                      |  Driver    |             .
    +----+------+-------+              +-----+----- |             .
    |   dpaa2 bus       |                    |                    .
    |   VFIO fslmc-bus  |....................|.....................
    |                   |                    |
    |     /bus/fslmc    |                    |
    +-------------------+                    |
                                             |
    ========================== HARDWARE =====|=======================
                                           DPIO
                                             |
                                           DPNI---DPBP
                                             |
                                           DPMAC
                                             |
                                            PHY
    =========================================|========================


A brief description of each driver is provided below.

DPAA2 bus driver
~~~~~~~~~~~~~~~~

The DPAA2 bus driver is a rte_bus driver which scans the fsl-mc bus.
Key functions include:

- Reading the container and setting up vfio group
- Scanning and parsing the various MC objects and adding them to
  their respective device list.

Additionally, it also provides the object driver for generic MC objects.

DPIO driver
~~~~~~~~~~~

The DPIO driver is bound to DPIO objects and provides services that allow
other drivers such as the Ethernet driver to enqueue and dequeue data for
their respective objects.
Key services include:

- Data availability notifications
- Hardware queuing operations (enqueue and dequeue of data)
- Hardware buffer pool management

To transmit a packet the Ethernet driver puts data on a queue and
invokes a DPIO API.  For receive, the Ethernet driver registers
a data availability notification callback.  To dequeue a packet
a DPIO API is used.

There is typically one DPIO object per physical CPU for optimum
performance, allowing different CPUs to simultaneously enqueue
and dequeue data.

The DPIO driver operates on behalf of all DPAA2 drivers
active  --  Ethernet, crypto, compression, etc.

DPBP based Mempool driver
~~~~~~~~~~~~~~~~~~~~~~~~~

The DPBP driver is bound to a DPBP objects and provides services to
create a hardware offloaded packet buffer mempool.

DPAA2 NIC Driver
~~~~~~~~~~~~~~~~
The Ethernet driver is bound to a DPNI and implements the kernel
interfaces needed to connect the DPAA2 network interface to
the network stack.

Each DPNI corresponds to a DPDK network interface.

Features
^^^^^^^^

Features of the DPAA2 PMD are:

- Multiple queues for TX and RX
- Receive Side Scaling (RSS)
- MAC/VLAN filtering
- Packet type information
- Checksum offload
- Promiscuous mode
- Multicast mode
- Port hardware statistics
- Jumbo frames
- Link flow control
- Scattered and gather for TX and RX
- Rx queue interrupts
- :ref:`dpaa2_dptmapi`

Rx traffic-class mempools
^^^^^^^^^^^^^^^^^^^^^^^^

Rx queues in different hardware traffic classes (TCs) may use different
DPAA2 mempools. All queues in one TC must use the same mempool;
queue setup rejects conflicting pools. Multiple TCs may share a pool.
The existing queue-to-TC mapping is unchanged.

The driver programs the complete pool-to-TC mapping when starting the port.
Pool configuration errors are reported by port start.
Stop the port before changing pools, and keep each pool alive while any
configured Rx queue uses it. Tx copies from non-DPAA2 pools use the first
configured Rx queue's pool and reject packets that do not fit its buffers.

Tx VLAN insertion
^^^^^^^^^^^^^^^^

The DPAA2 Tx path does not support hardware VLAN insertion.
The former PMD implementation inserted VLAN headers in software, providing
no hardware acceleration while adding a per-packet VLAN flag check to the
Tx hot paths, even for packets that did not require insertion.
Moving insertion to applications removes this driver-side check and lets
applications perform the software work only where needed.

The PMD does not advertise ``RTE_ETH_TX_OFFLOAD_VLAN_INSERT`` and does not
insert VLAN tags on transmit. Applications must insert VLAN headers into
packet data before transmission, for example with ``rte_vlan_insert()``,
and handle any insertion failure. Do not enable the VLAN insertion offload
or submit packets with ``RTE_MBUF_F_TX_VLAN`` set.
Rx VLAN filtering remains supported.

Tx scatter-gather pool
^^^^^^^^^^^^^^^^^^^^^

At primary device start, the PMD checks Rx pools in queue-ID order and
borrows the first DPAA2 pool with room for 128 scatter-gather entries after
``RTE_PKTMBUF_HEADROOM``. Tx tables compete with Rx packets for buffers,
so size the pool accordingly. Borrowed pools remain application-owned and
must stay alive until device close, including after Rx queue reconfiguration.

If no suitable Rx pool exists, including for Tx-only devices, the PMD
creates a per-DPNI DPAA2 pool with 2048 objects and a cache size of 256.
Its data room includes headroom plus space for 128 entries, and it requires
an available DPBP. Dedicated pools are reused across stop/start and freed
only after a successful DPNI reset during close.
Secondary processes use the shared pool reference without creating or
destroying it; device start must be performed by the primary process.

The Tx fast path neither creates pools nor selects a fallback pool on
allocation failure; packets not accepted remain application-owned.


Supported DPAA2 SoCs
--------------------
- LX2160A
- LS2084A/LS2044A
- LS2088A/LS2048A
- LS1088A/LS1048A

Prerequisites
-------------

See :doc:`/platform/dpaa2` for setup information

- Follow the DPDK :doc:`/linux_gsg/index` to setup the basic DPDK environment.

.. note::

   Some part of fslmc bus code (mc flib - object library) routines are
   dual licensed (BSD & GPLv2), however they are used as BSD in DPDK in userspace.


Driver compilation and testing
------------------------------

Refer to the document :doc:`build_and_test` for details.

#. Running testpmd:

   Follow instructions available in the document :doc:`build_and_test` to run testpmd.

   Example output:

   .. code-block:: console

      ./dpdk-testpmd -l 0-7 -n 1 -- -i --portmask=0x3 --nb-cores=1 --no-flush-rx

      .....
      EAL: Registered [pci] bus.
      EAL: Registered [fslmc] bus.
      EAL: Detected 8 lcore(s)
      EAL: Probing VFIO support...
      EAL: VFIO support initialized
      .....
      PMD: DPAA2: Processing Container = dprc.2
      EAL: fslmc: DPRC contains = 51 devices
      EAL: fslmc: Bus scan completed
      .....
      Configuring Port 0 (socket 0)
      Port 0: 00:00:00:00:00:01
      Configuring Port 1 (socket 0)
      Port 1: 00:00:00:00:00:02
      .....
      Checking link statuses...
      Port 0 Link Up - speed 10000 Mbps - full-duplex
      Port 1 Link Up - speed 10000 Mbps - full-duplex
      Done
      testpmd>


FSLMC device arguments support both object-level and type-level matching:

``fslmc:<device>.N,...``
   Applies only to object ``<device>.N``.

``fslmc:<device>,...``
   Applies to all ``<device>.*`` objects, for example ``fslmc:dpni,...``.

When both are present, the complete object-level argument set takes precedence;
it is not merged with the type-level argument set.

DPIO consume mode
~~~~~~~~~~~~~~~~~

``drv_dqrr_vec`` is a per-DPIO switch: ``1`` (default) or any nonzero integer
batches DQRR consumption acknowledgments; ``0`` acknowledges entries immediately.
For example, ``fslmc:dpio.1,drv_dqrr_vec=0``.

Invalid values are warned about and ignored; the last valid repeated value wins.
If the argument list cannot be parsed, a warning is logged and defaults are retained.

The setting is fixed at DPIO creation and shared by all consumers of the portal.
Configure all relevant DPIOs to disable batching throughout the application.

DPNI device arguments
~~~~~~~~~~~~~~~~~~~~~

Unless stated otherwise, the device arguments below use zero to disable an option
and a nonzero value to enable it.
Invalid values produce a warning and leave the current setting unchanged.
If the entire devargs list cannot be parsed, a warning is logged and none
of its options are applied; existing settings, including defaults, are retained.
Repeated options are applied in command-line order,
so the last valid value takes precedence.

* Use dev arg option ``drv_loopback=1`` to loopback packets at
  driver level. Any packet received will be reflected back by the
  driver on same port. e.g. ``fslmc:dpni.1,drv_loopback=1``

* Use dev arg option ``drv_no_prefetch=1`` to disable prefetching
  of the packet pull command which is issued  in the previous cycle.
  e.g. ``fslmc:dpni.1,drv_no_prefetch=1``

* Use dev arg option  ``drv_tx_conf=1`` to enable absolute TX confirmation mode.
  In this mode every transmitted buffer is returned on a tx conf queue which
  needs to be polled to free the buffers.
  e.g. ``fslmc:dpni.1,drv_tx_conf=1``

  The driver loopback path also polls Tx confirmations in this mode.
  Loopback frames retain their Rx buffer-pool identifiers and are reclaimed
  from their frame descriptors, rather than treating the Rx FLC as an mbuf
  pointer. Outstanding loopback confirmations are included in the stop drain.

* Use dev arg option  ``drv_tx_dyn_conf=1`` to enable dynamic TX confirmation
  mode. In this mode only buffers that cannot be released directly by the
  hardware (for example indirect, external or shared buffers) are returned on
  a tx conf queue which needs to be polled to free the buffers.
  e.g. ``fslmc:dpni.1,drv_tx_dyn_conf=1``

  The two confirmation options are mutually exclusive: enabling both
  causes initialization to fail. Setting either option to zero disables
  only that option, not the other confirmation mode.

  PTP timesync requires either ``drv_tx_conf=1`` or ``drv_tx_dyn_conf=1``.
  Without either mode, ``rte_eth_timesync_enable()`` returns ``-ENOTSUP``.
  In dynamic confirmation mode, timestamp-requested packets also use
  Tx confirmations so the driver can retrieve their timestamps.

  While Tx timesync is enabled, packets requesting
  ``RTE_MBUF_F_TX_IEEE1588_TMST`` are accepted on the normal Tx data path.

  Copy fallback retains the original buffers until enqueue accepts the
  corresponding frames. A short Tx return leaves the unsent packets owned
  by the caller and releases their temporary copies and S/G tables.

  Stop all worker accesses to the port before stopping it.
  The driver reclaims prefetched confirmations from every lcore and waits
  for outstanding confirmations before taking the link down and disabling
  the device. It also consumes this port's per-Tx-queue ordered enqueue
  responses, reclaiming rejected frames without consuming responses
  belonging to other ports or devices.
  The drain has a shared one-second timeout, including enqueue-response
  and portal waits.
  If confirmations do not complete, port stop returns ``-ETIMEDOUT``
  without disabling the device or freeing its queues.
  Resolve the outstanding traffic and retry stop before closing the port.
  Close and device removal also check confirmations before resetting
  the device and releasing queue storage.

  Tx timestamp reads do not require another Tx burst after a timestamped
  packet is successfully enqueued. Reads and confirmation consumers may run
  on different lcores while Tx timesync is enabled.
  With Tx timesync disabled, packets are sent without requesting timestamps.
  Enabling Tx timesync drains outstanding confirmations first.
  If this drain fails, enabling returns the drain error and Tx timesync remains
  disabled; resolve the outstanding traffic before retrying.
  If no timestamp is available and no other error is reported,
  ``rte_eth_timesync_read_tx_timestamp()`` returns ``-EINVAL``;
  applications may retry while waiting for a requested timestamp.
  Timestamp polling requires a registered EAL lcore.
  The port exposes one Tx timestamp slot, not a per-packet timestamp FIFO;
  applications should read each requested timestamp before requesting the next.
  Stop timestamp readers as well as workers before stopping, closing, or
  reconfiguring the port.

  Tx timesync enable and disable operations require the primary process.
  Before enabling or disabling Tx timesync, quiesce all Rx, Tx, loopback,
  confirmation consumers and timestamp readers for the port.
  Resume those port accesses only after the mode-change call returns.
  Concurrent mode changes and data-path calls are not supported.
  Disable drains outstanding confirmations before disabling hardware timestamping.
  A drain or hardware-disable failure leaves Tx timesync enabled;
  resolve the error and retry disable before resuming timestamped Tx.
  A successful disable clears the recorded timestamp queue and cached Tx timestamp.
  Repeated enable while already enabled and repeated disable after successful
  disable are no-ops.
  A successful ``rte_eth_timesync_enable()`` also registers the Rx timestamp
  dynamic field and flag and enables Rx timestamp extraction, even without
  ``RTE_ETH_RX_OFFLOAD_TIMESTAMP``. A successful disable turns off Rx timestamp
  extraction and clears the cached Rx timestamp unless that offload is configured.
  When the offload is configured, Rx timestamp extraction remains enabled.
  ``rte_eth_timesync_read_rx_timestamp()`` now consumes the cached PTP timestamp
  on a successful read. If no unread timestamp is available, it returns
  ``-EINVAL`` instead of returning a zero or previously read value as success.

* Use dev arg option ``drv_rx_parse_drop=1`` to configure the system
  to start dropping the error packets in hardware (parse errors).
  e.g. ``fslmc:dpni.1,drv_rx_parse_drop=1``

* Use dev arg option ``drv_rx_print_parser_result=1`` to print hardware parser
  annotations for received packets on this port.
  Disabled by default; this is a debug option that reduces Rx performance.
  The legacy ``DPAA2_PRINT_RX_PARSER_RESULT`` environment variable remains supported.
  e.g. ``fslmc:dpni.1,drv_rx_print_parser_result=1``

* Use dev arg option  ``drv_err_queue=1`` to enable Packets in Error queue.
  DPAA2 hardware drops the error packet in hardware. This option enables the
  hardware to not drop the error packet and let the driver dump the error
  packets, so that user can check what is wrong with those packets.
  e.g. ``fslmc:dpni.1,drv_err_queue=1``

  When the error queue is polled, packet payloads are dumped directly to
  ``stderr`` through the common DPAA2 dump helper, preserving the original
  titles, offsets, hexadecimal bytes, and ASCII representation, independently
  of the DPDK log level and configured log stream.
  Error summaries remain at the ``ERR`` log level.

  Error-queue parser dumps remain enabled independently of
  ``drv_rx_print_parser_result``.

* Use dev arg option ``drv_strict_order=1`` to enable strict ordering.
  By default, loose ordering is set for ordered schedule type event.
  e.g. ``fslmc:dpni.1,drv_strict_order=1``

The presence of the legacy environment variables ``DPAA2_DATA_STASHING_OFF``,
``DPAA2_PRINT_RX_PARSER_RESULT`` and ``DPAA2_STRICT_ORDERING_ENABLE``
overrides the corresponding device
arguments, including an explicit zero.

``drv_rx_intr_dpio_mode``
   Select the Rx interrupt portal allocation mode for this DPNI:
   ``0`` (default) shares one Rx DPIO per lcore;
   ``1`` reserves a dedicated DPIO per Rx queue.
   No other values are accepted.
   For example, ``fslmc:dpni.1,drv_rx_intr_dpio_mode=1`` selects per-queue portals.
   This argument does not enable Rx interrupts: the application must also set
   ``intr_conf.rxq = 1`` in ``struct rte_eth_conf`` before configuring the port.
   With Rx interrupts disabled, no dedicated Rx portals are allocated.
   See :ref:`dpaa2_rx_queue_interrupts` for resource and application requirements.

RSS hash reporting
------------------

``drv_rx_rss_hash``
   Control extraction of the RSS hash from FD FLC into ``mbuf->hash.rss``.
   Enabled by default on LX2160A and disabled by default on other platforms.
   Zero disables reporting and a nonzero integer enables it on any platform,
   for example ``fslmc:dpni.1,drv_rx_rss_hash=1``.
   Repeated options use the last valid value; invalid values are warned about
   and ignored, following the common device argument rules.
   The driver configures ``DPNI_FLCTYPE_HASH`` to match this setting.
   On LS2, hash FLC mode disables data/annotation stashing for frames using
   that format; LX2160A does not have this limitation.

The port advertises ``RTE_ETH_RX_OFFLOAD_RSS_HASH`` only when reporting is
enabled. Requesting this offload when disabled fails ethdev configuration.
When enabled, reporting does not require an explicit offload request.
Flow-marked packets report TC/flow ID instead of RSS hash, independently of
this option. This option does not enable or disable FS forwarding or RSS
queue distribution. Secondary processes use the primary's per-port setting.

Enabling logs
-------------

For enabling logging for DPAA2 PMD, following log-level prefix can be used:

 .. code-block:: console

    <dpdk app> <EAL args> --log-level=bus.fslmc:<level> -- ...

Using ``bus.fslmc`` as log matching criteria, all FSLMC bus logs can be enabled
which are lower than logging ``level``.

 Or

 .. code-block:: console

    <dpdk app> <EAL args> --log-level=pmd.net.dpaa2:<level> -- ...

Using ``pmd.net.dpaa2`` as log matching criteria, all PMD logs can be enabled
which are lower than logging ``level``.

Flow-control dumps enabled by ``DPAA2_FLOW_CONTROL_LOG`` use the
``pmd.net.dpaa2`` log type at ``NOTICE`` level and the configured DPDK log stream.
Use ``--log-level=pmd.net.dpaa2:notice`` and ensure the global log level permits
``NOTICE`` messages to see these dumps.
Each extract is logged on a separate line; key and mask bytes are
logged in hexadecimal with up to 16 bytes per line.
Rx error packet payload dumps retain the direct ``stderr`` behavior described
above and are not filtered by this log level.

Allowing & Blocking
-------------------

For blocking a DPAA2 device, following commands can be used.

 .. code-block:: console

    <dpdk app> <EAL args> -b "fslmc:dpni.x" -- ...

Where x is the device object id as configured in resource container.

Running secondary debug app without blocklist
---------------------------------------------

dpaa2 hardware imposes limits on some H/W access devices like Management
Control Port and H/W portal. This causes issue in their shared usages in
case of multi-process applications. It can overcome by using
allowlist/blocklist in primary and secondary applications.

In order to ease usage of standard debugging apps like dpdk-procinfo, dpaa2
driver reserves extra Management Control Port and H/W portal which can be
used by debug application to debug any existing application without
blocking these devices in primary process.

Limitations
-----------

DPRTC clock access
~~~~~~~~~~~~~~~~~~

DPRTC clock read, write and adjustment are supported only in the primary
process. When a shared RTC handle is available, these operations return
``-ENOTSUP`` in a secondary process without accessing the MC portal.
The handle contains the primary process's MC mapping and must not be used
to issue commands from a secondary process. If no RTC handle is available,
the PMD returns ``-ENODEV``.

Platform Requirement
~~~~~~~~~~~~~~~~~~~~
DPAA2 drivers for DPDK can only work on NXP SoCs as listed in the
``Supported DPAA2 SoCs``.

Soft-parser protocol detection
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Soft-parser protocol support requires a compatible parser image installed
by boot firmware before the application starts. The PMD does not load a
soft-parser image at run time, and the ``DPAA2_ENABLE_SOFT_PARSER``
environment variable is no longer supported.

During bus scan, the FSLMC bus reads the WRIOP parser registers through
``/dev/mem``. The process must have permission to open this device and map
the parser register region; kernel access restrictions may also prevent
the mapping.

Protocol support is recognized only when the native-endian 16-bit value
at byte offset 4 of the soft-parser instruction area equals
``0xabcd``. On little-endian platforms, bytes 4 and 5 must therefore be
``cd ab``. This offset is relative to the instruction area, not the start
of the parser register block. An image without this signature does not
enable soft-parser protocol support.

The compatible image must use the FAFE layout expected by flow matching.
Bit positions within a byte are numbered from the most significant bit.
In the first FAFE byte, VXLAN inner VLAN, IPv4, IPv6, UDP and TCP presence
use positions 7, 3, 4, 6 and 5 respectively.
For eCPRI, presence uses position 0, and message type bits 0, 1 and 2 use
positions 3, 4 and 5 respectively. Thus eCPRI types 0 through 7 are encoded
as ``80 90 88 98 84 94 8c 9c`` in hexadecimal.

If opening or mapping the registers fails, or the signature does not match,
soft-parser protocol support remains disabled without aborting the bus scan.

Maximum packet length
~~~~~~~~~~~~~~~~~~~~~

The DPAA2 SoC family support a maximum of a 10240 jumbo frame. The value
is fixed and cannot be changed. So, even when the ``rxmode.mtu``
member of ``struct rte_eth_conf`` is set to a value lower than 10240, frames
up to 10240 bytes can still reach the host interface.

.. _dpaa2_rx_queue_interrupts:

Rx queue interrupts
~~~~~~~~~~~~~~~~~~~

Rx queue interrupts (``rte_eth_dev_rx_intr_*``) let a worker sleep on a queue
instead of busy-polling.
Enable them by setting ``intr_conf.rxq = 1`` before configuring the port.
The ``drv_rx_intr_dpio_mode`` device argument selects between two modes:

Per-lcore portals (``drv_rx_intr_dpio_mode=0``, default)
   Queues polled by the same lcore share one Rx DPIO and its interrupt source.
   Queue setup creates a registration eventfd, allowing the worker to call
   ``rte_eth_dev_rx_intr_ctl_q()`` before its first
   ``rte_eth_dev_rx_intr_enable()``. First enable replaces that registration
   with a queue-owned duplicate of the DPIO eventfd, preserving the epoll instance
   and application data, then closes the initial registration fd.
   Queue fd numbers are distinct, including across ports sharing the same DPIO;
   their underlying eventfd and interrupt source remain shared. A wakeup may
   therefore require polling any of that worker's queues.
   The duplicate is retained until rebinding or device close; the driver never
   closes the DPIO's original fd or the application's epoll instance.
   Failed binding restores the previous registration where possible and
   returns an error; if rollback also fails, re-register before retrying.
   Check enable errors and keep polling rather than sleeping on failure.
   Applications registering raw fds outside ``rte_eth_dev_rx_intr_ctl_q()``
   must still enable first, then obtain the actual DPIO fd.

Per-queue portals (``drv_rx_intr_dpio_mode=1``)
   Each Rx queue reserves its own DPIO at queue setup and uses that portal
   for both polling and interrupt notifications.
   The interrupt fd is available after successful queue setup, so it can be
   registered with ``rte_eth_dev_rx_intr_ctl_q()`` before the first arm.
   Queues have distinct fds even when polled by the same lcore.
   This mode requires the primary process; secondary processes cannot use
   interrupt-enabled ports configured with dedicated Rx portals.
   The DPRC must provide one DPIO per Rx queue in addition to those needed
   by Tx and other DPAA2 consumers. Queue setup fails with ``-ENODEV`` if
   no DPIO is available; it does not fall back to per-lcore portals.
   Dedicated portals are retained across port stop/start and released at close.

Common requirements and limitations:

- Each Rx queue needs its own DPCON (notification channel),
  drawn from the shared fslmc bus pool.
  The DPRC must provision at least as many DPCON objects
  as Rx queues in addition to those used by the event PMD and other consumers;
  queue setup fails with ``-ENODEV`` if the pool is exhausted.
- ``rte_eth_dev_rx_intr_enable()`` / ``rte_eth_dev_rx_intr_disable()``
  must be called from the lcore that polls the queue.
  Access to a queue must be serialized: before transferring it to another lcore,
  disable its interrupts, remove its epoll registration and stop queue accesses
  on the old worker. Enable on the new worker and register its actual fd.
  Dedicated mode preserves outstanding prefetched results for the new owner.
- Stop receive callers and interrupt waiters before queue release or port stop/close.
  The application must call ``rte_eth_dev_rx_intr_disable()`` on the polling lcore
  before handing the queue to the control thread for teardown.
  Dedicated queues drain outstanding dequeues during release and stop/close.
  Incomplete dequeue results can cause port stop/close to return ``-EAGAIN``;
  check the return value rather than assuming the queue has drained.
- The default per-lcore prefetch path requires the same ``nb_pkts`` across
  receive calls for a queue; use ``drv_no_prefetch=1`` for variable burst sizes.
  Dedicated mode honors the current burst limit even with prefetch enabled,
  retaining excess results for later calls.
- The Rx error queue (``drv_err_queue`` devarg) is not drained
  while a queue runs in interrupt mode.
- The DPIO MSI is pinned to the polling core as a best-effort latency optimisation
  (writes ``/proc/irq/<n>/smp_affinity``, needs privilege,
  and irqbalance may move it back);
  wakeups are delivered correctly regardless.

Other Limitations
~~~~~~~~~~~~~~~~~

- RSS hash key cannot be modified.
- RSS RETA cannot be configured.
- RSS hashes on both the outer and the inner IP header.
  Tunnelled flows that share the same inner IP but differ in their outer IP
  may therefore be steered to different Rx queues.

Receive queue mapping
---------------------

The DPNI ``num_queues`` attribute defines the Rx queue count per traffic
class (TC). The PMD exposes at most the first 128 Rx queues without changing
the hardware TC boundaries. For ``Q = num_queues``, Rx queue ``q`` maps to::

   tc   = q / Q
   flow = q % Q

Configuring fewer Rx queues uses a prefix of this mapping.
Flow steering uses the same hardware TC boundaries.

For four Rx TCs with 64 queues each, only queues 0 through 127 are exposed:
queues 0 through 63 belong to TC 0 and queues 64 through 127 belong to TC 1.
This Rx mapping is independent of the Tx channel/TC mapping.

Receive congestion groups
-------------------------

Rx queues in a TC share a custom congestion group when available.
Its frame-based taildrop threshold is the sum of descriptor counts of
successfully configured queues in that TC. Otherwise, per-queue byte-based
taildrop applies. Disabling Rx taildrop disables both forms.

Failed taildrop restoration or queue release is retried before queue setup,
release or device enable (start or link up). Enable fails if recovery cannot
complete. Event-bound queues must be detached before pending release can
finish, and cannot be reattached until release succeeds.

.. _dpaa2_standalone_rx_scheduler:

Standalone Rx scheduler
-----------------------

The experimental ``rte_dpaa2_scheduler_*`` APIs in ``rte_pmd_dpaa2.h``
aggregate up to 64 configured DPAA2 Rx queues onto a dedicated DPCON without
configuring an event device. The DPAA2 event driver must be built and linked
or loaded because it implements these APIs.

Initialize a handle with ``rte_dpaa2_scheduler_init(mode)`` using
``RTE_DPAA2_SCH_PULL`` for plain pull, ``RTE_DPAA2_SCH_PREFETCH_PULL`` for
prefetch pull, or ``RTE_DPAA2_SCH_PUSH``. Add queues with priorities from zero
(highest) through ``rte_dpaa2_scheduler_max_prio(handle)`` inclusive, before
or after start. Starting an empty scheduler is allowed; an add failure
leaves existing queues attached. Start before receiving, and retry start or
destroy the handle if start fails.

Push reserves one dedicated DPIO per handle, independent of the lcore's
ETHRX portal. All modes use one DPCON per handle and require no DPCI.

Serialize all calls on a handle. Control operations run in the primary process;
receive runs on a registered EAL lcore in that process. Attached queues must not
be polled directly, released, reconfigured or closed until destruction succeeds.
Queues assigned to eventdev, another scheduler or Rx interrupts cannot be added.

Stop receive callers and attached ethdev ports before destroying the handle.
Destroy frees buffered packets, drains hardware queues without prefetch, and
restores destinations before releasing resources. On failure, retain the handle
and retry destroy only; a drain burst-limit failure returns ``-EAGAIN``.
Push teardown also disables push, removes its static channel and drains
its DQRR before returning the DPIO.

All modes return at most the requested packet count. Excess prefetched results
are retained for later calls; a zero-sized request performs no dequeue.

Transmit queue mapping
----------------------

The PMD exposes one Tx queue per channel/traffic-class (TC) pair and always
uses sender flow zero. For ``C`` exposed channels and ``T`` Tx TCs per
channel, the maximum number of Tx queues is ``C * T``. The default mapping
for Tx queue ``q`` is::

   channel = q / T
   tc      = q % T
   flow    = 0

The division above is integer division. For two channels and four TCs,
the eight Tx queues are mapped as follows:

.. csv-table::
   :header: "Tx queue", "Channel", "TC", "Flow"

   0, 0, 0, 0
   1, 0, 1, 0
   2, 0, 2, 0
   3, 0, 3, 0
   4, 1, 0, 0
   5, 1, 1, 0
   6, 1, 2, 0
   7, 1, 3, 0

The PMD exposes at most 16 channels and 128 Tx queues. If needed, it reduces
the number of exposed channels so that every exposed channel retains all
its TCs. Configuring fewer Tx queues uses a prefix of the mapping.

This mapping applies both with and without ``DPNI_OPT_SINGLE_SENDER``.
Additional sender flows provided by the DPNI are not exposed as ethdev
Tx queues; ``num_queues`` still determines the Rx distribution resources.
Tx confirmation uses the same channel, TC and flow as the corresponding
Tx queue. Each Tx queue has its own congestion notification buffer.

.. _dpaa2_dptmapi:

Traffic Management API
----------------------

DPAA2 PMD supports generic DPDK Traffic Management API which allows to
configure the following features:

#. Hierarchical scheduling

#. Traffic shaping

Internally TM is represented by a three-level hierarchy:
the port (root), channels (non-leaf nodes), and Tx queues (leaf nodes).

Nodes hold following types of settings:

- for egress scheduler configuration: weight
- for egress rate limiter: private shaper

Construct the hierarchy from the root, adding channel nodes before their
Tx queue leaves. Each configured Tx queue must have exactly one leaf, whose
node ID is the Tx queue ID. Non-leaf IDs must be outside the configured
Tx queue ID range. Each channel supports at most one leaf per Tx TC.

Commit the complete hierarchy before the port is enabled for the first time.
Once enabled, the mapping remains frozen, including after a stop or a failure
in a later start step. Further hierarchy commits return ``EBUSY``.
Enabling the DPNI through link-up also freezes the mapping.
Stopping or reconfiguring the port does not unlock the mapping;
close and reprobe the device to build a new hierarchy.
TM replaces the default mapping: a leaf uses its parent channel, a TC assigned
in priority order, and sender flow zero. Channel IDs are allocated from the
lowest available ID when channel nodes are added. Tx confirmation and congestion
notifications follow the new mapping. Incomplete hierarchies are rejected
to prevent unmapped queues from sharing a remapped channel/TC.
Channels without a shaper profile have shaping disabled during commit,
so a reused channel does not inherit a previous node's rate limit.

For an additional description please refer to DPDK :doc:`/prog_guide/ethdev/traffic_management`.

Supported Features
~~~~~~~~~~~~~~~~~~

The following capabilities are supported:

- Level 0 (port), level 1 (channel) and level 2 (Tx queue) are supported.
- Private shaping is supported at port and channel levels, not per leaf.
- The channel and TC counts depend on the DPNI attributes and PMD limits.
  TM supports DPNIs with up to 8 Tx TCs per channel; larger TC configurations
  are not supported by this TM implementation.
- SP and WFQ scheduling mechanisms are supported between TCs in a channel.
- Congestion notification is supported. It means if there is congestion on
    the network, DPDK driver will not enqueue any packet (no taildrop or WRED)

  User can also check node, level capabilities using testpmd commands.

Application setup
~~~~~~~~~~~~~~~~~

For a detailed usage description please refer to :ref:`testpmd_traffic_management`.

#. Call ``rte_eth_dev_configure()`` and set up all configured Rx and Tx queues.
   Do not start the port or enable it through link-up yet.

#. Add any private shaper profiles with ``rte_tm_shaper_profile_add()``.

#. Use ``rte_tm_node_add()`` to add the root, its channels, and a leaf for
   every configured Tx queue. For four Tx queues on a DPNI with at least
   four TCs per channel, use root ID 8 at level 0, channel ID 9 at level 1,
   and leaf IDs 0 through 3 at level 2, all parented by node 9.
   Distinct leaf priorities select strict priority; equal priorities form
   a weighted group using the leaf weights.

#. Call ``rte_tm_hierarchy_commit()`` and check its return value.
   Do not start traffic after a failed commit; correct the hierarchy and
   successfully commit it before starting.

#. Call ``rte_eth_dev_start()`` and begin forwarding only after it succeeds.

The usual testpmd sequence of starting ports, stopping them, and then
committing TM is not supported by this driver. The application's setup must
provide a TM commit point between queue setup and the first hardware enable.
