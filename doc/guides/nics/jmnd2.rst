..  SPDX-License-Identifier: BSD-3-Clause
    Copyright(c) 2026 Shenzhen Yunbao Microsystems Co., Ltd.
    All rights reserved.

.. include:: <isonum.txt>

JMND2 Poll Mode Driver
======================

The JMND2 Ethernet poll mode driver library (``librte_net_jmnd2``)
provides support for the YunbaoFengchi\ |reg| 2.0 NIC series
of 25/100/200/400 Gb/s adapters,
as well as their virtual functions (VF) in SR-IOV context.
The series covers single-port and dual-port adapters
in PCIe (CEM) and OCP form factors.

More information about the adapters can be found on the
`official product page <https://www.jaguarmicro.com/en/products1-5.html>`_.

The PMD relies on the common library ``librte_common_jmnd2``,
which registers the PCI driver
and owns the firmware command channel.


Design
------

JMND2 is a pure user space PMD:
it does not depend on a vendor kernel module nor on a verbs library.
The data path programs the queues and rings their doorbells directly,
while the control path (link, MTU, filters, RSS, statistics
and firmware queries) is carried over a BAR based command channel
to the device firmware.

The driver is split into two parts:

``drivers/common/jmnd2``
   Registers the PCI driver ``jmnd2_pci``,
   negotiates capabilities with the firmware
   and provides the command channel.

``drivers/net/jmnd2``
   Registers the ``jmnd2_eth`` class driver
   which implements the ethdev operations.
   Every PCI function probed by ``jmnd2_pci`` is handed to it.

As the ethdev port is attached to the PCI device,
the driver name reported in ``rte_eth_dev_info.driver_name``
(``Driver name`` in testpmd ``show port info``) is ``jmnd2_pci``.

As the PMD is not a bifurcated driver,
the PF and the VF must be unbound from the vendor kernel driver
before the DPDK application starts,
and a given function cannot be shared with the Linux network stack.


Features
--------

Features of the JMND2 PMD are:

- Multiple Tx and Rx queues
- Queue start/stop
- Burst mode information
- Scattered Rx and multi-segment Tx
- Jumbo frames up to 10218 bytes of MTU
- MTU update
- Speed capabilities and link speed configuration
- Link state information and link status event
- Promiscuous and allmulticast mode
- Unicast and multicast MAC filter
- RSS hash on inner or outer headers, with a 40 bytes key
- RETA update
- CRC keeping
- Packet type parsing
- Rx/Tx descriptor status
- Basic statistics per queue
- Firmware version
- Multi-process, with the data path only in secondary processes
  (see :ref:`jmnd2_limitations`)


.. _jmnd2_limitations:

Limitations
-----------

- The PMD is not bifurcated.
  The PF and VF must be bound to ``vfio-pci``, ``igb_uio`` or ``uio_pci_generic``,
  see :ref:`linux_gsg_binding_kernel`.

- Multi-process:

  - In a secondary process, the device can receive and transmit packets
    and can be queried,
    but control operations return ``-E_RTE_SECONDARY``.

- Rx and Tx queues:

  - Runtime queue setup is not supported.
    Queues can only be configured while the port is stopped.
  - ``rx_deferred_start`` and ``tx_deferred_start`` are ignored:
    starting the port starts every configured queue.
  - The requested number of descriptors is clamped to the firmware limit
    and rounded up to a power of two.
    The effective value can be read back with ``rte_eth_rx_queue_info_get()``
    and ``rte_eth_tx_queue_info_get()``.

- MTU:

  - The maximum MTU is 10218 bytes.
  - The port must be stopped before updating the MTU,
    otherwise ``-EBUSY`` is returned.
  - A MTU larger than the mbuf data room is rejected with ``-ENOTSUP``
    unless the ``SCATTER`` Rx offload is enabled.
  - When the firmware does not report MRU fragmentation support,
    the new MRU is not pushed to the hardware
    and only the software value is updated.

- Link:

  - ``rte_eth_dev_set_link_up()`` and ``rte_eth_dev_set_link_down()``
    configure the hardware on the PF only,
    and the port must be started first.
  - The link speed is applied by ``rte_eth_dev_set_link_up()`` only;
    starting the port does not push ``dev_conf.link_speeds`` to the hardware.
  - Only a single fixed speed among 25G, 100G and 200G can be requested.
    Any other value is rejected with ``-EINVAL``.

- MAC addresses:

  - ``max_mac_addrs`` is 8 on a VF.
    On a PF it is the unicast filter count reported by the firmware,
    capped at ``RTE_ETH_NUM_RECEIVE_MAC_ADDR``.
    The multicast list is sized by the firmware as well.
  - The default MAC address occupies the first entry of the unicast list.
  - Adding a unicast MAC address returns ``-ENOTSUP`` on a VF that is not trusted.
  - Duplicate addresses and non unicast addresses are rejected with ``-EINVAL``.

- 32-bit architectures, FreeBSD and Windows are not supported.


Statistics
----------

Port statistics are queried with ``rte_eth_stats_get()``.
Packet and byte counters, as well as the error counters,
are accumulated per queue in software by the burst functions.
Byte counters accumulate ``mbuf->pkt_len`` and do not include the CRC.

The ``imissed`` counter is read from the firmware UMB statistics block of the port.
The block is allocated when the port starts and released when it stops,
so ``imissed`` restarts from zero after a stop and start cycle.
If the allocation fails, ``imissed`` is not reported.

``rte_eth_stats_reset()`` clears the per queue counters and,
in the primary process, the UMB block.


Configuration
-------------

Environment Configuration
~~~~~~~~~~~~~~~~~~~~~~~~~

The PMD has no specific environment requirement beyond the generic ones.
Both IOVA modes are supported,
so ``vfio-pci`` with or without IOMMU and ``igb_uio`` can be used.

Firmware Configuration
~~~~~~~~~~~~~~~~~~~~~~

There is no user visible firmware configuration step.
The capabilities are negotiated with the firmware when the device is probed:
the PMD keeps the intersection of the firmware capabilities
and what it implements, and reports the result through ``rte_eth_dev_info``.

Runtime Configuration
~~~~~~~~~~~~~~~~~~~~~

The PMD has no device argument.


Supported NICs
--------------

The following YunbaoFengchi\ |reg| 2.0 NIC series adapters
are supported by the same driver.

Single port adapters:

- YunbaoFengchi\ |reg| 2.0 NIC N1400 Series (1x400GbE)

Dual port adapters:

- YunbaoFengchi\ |reg| 2.0 NIC N2025 Series (2x25GbE)
- YunbaoFengchi\ |reg| 2.0 NIC N2100 Series (2x100GbE)
- YunbaoFengchi\ |reg| 2.0 NIC N2200 Series (2x200GbE)

Each PCI function is exposed as one ethdev port.
A port is identified by the vendor ID ``0x1f53``
and the device ID ``0x1b20`` for a PF or ``0x1b21`` for a VF.


Supported Firmware Versions
---------------------------

The PMD requires firmware version 10.1.27 or later.

The running firmware version can be queried with ``rte_eth_dev_fw_version_get()``
(or ``show port info`` in testpmd).


Supported Hardware Offloads
---------------------------

The advertised Rx offloads are the intersection of the firmware capabilities
and the offloads implemented by the PMD.

.. table:: Supported offloads

   +-------------------------------------+---------------------------------------+
   | Offload                             | Notes                                 |
   +=====================================+=======================================+
   | ``RTE_ETH_RX_OFFLOAD_SCATTER``      | mapped to the firmware Rx merge       |
   +-------------------------------------+---------------------------------------+
   | ``RTE_ETH_RX_OFFLOAD_KEEP_CRC``     |                                       |
   +-------------------------------------+---------------------------------------+
   | ``RTE_ETH_RX_OFFLOAD_RSS_HASH``     | Toeplitz, symmetric Toeplitz or       |
   |                                     | simple XOR                            |
   +-------------------------------------+---------------------------------------+
   | ``RTE_ETH_TX_OFFLOAD_MULTI_SEGS``   | always advertised                     |
   +-------------------------------------+---------------------------------------+


Notes for testpmd
-----------------

testpmd configures RSS for IPv4 only by default.
To enable RSS on the other protocols supported by the driver,
issue the following commands from the testpmd prompt:

.. code-block:: console

   testpmd> port stop all
   testpmd> port config all rss all
   testpmd> port start all


Usage Example
-------------

This section demonstrates how to launch testpmd
with a YunbaoFengchi\ |reg| 2.0 NIC adapter.

#. Bind the device to ``vfio-pci``::

      modprobe vfio-pci
      dpdk-devbind.py -b vfio-pci 0000:8a:00.1

#. Request huge pages if they are not configured yet::

      dpdk-hugepages.py --setup 2G

#. Start testpmd with the PCI address of the adapter::

      dpdk-testpmd -l 8-12 -a 0000:8a:00.1 -- \
          -i --rxq=4 --txq=4 --rxd=1024 --txd=1024 --nb-cores=4

#. Check that the port is probed by the JMND2 PMD::

      testpmd> show port summary all
      Number of available ports: 1
      Port MAC Address       Name         Driver         Status   Link
      0    56:48:4D:47:42:AD 0000:8a:00.1 jmnd2_pci      up       200 Gbps

#. Run the traffic and read the counters::

      testpmd> start
      testpmd> show port stats 0
      testpmd> stop
