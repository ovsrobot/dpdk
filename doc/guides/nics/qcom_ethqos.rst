..  SPDX-License-Identifier: BSD-3-Clause
    Copyright 2026 Qualcomm Technologies, Inc.

Qualcomm EthQoS Poll Mode Driver
================================

The qcom_ethqos PMD (**librte_net_qcom_ethqos**) provides poll mode driver
support for the Synopsys DesignWare Cores Enhanced Quality-of-Service
(DWC EQoS / GMAC4) Ethernet MAC present on Qualcomm SoCs such as the
IQ9075 (QCS9075) found on the Shikra EVK platform.

More information on the Qualcomm Shikra platform can be found at
`Qualcomm Developer Network <https://www.qualcomm.com/developer>`_.

Synopsys DWC EQoS (GMAC4, "stmmac")
-------------------------------------

This section provides an overview of the Synopsys DWC EQoS MAC
architecture and how it is integrated into DPDK.

Contents summary

- DWC EQoS overview
- Driver architecture overview
- Device configuration

.. _ethqos_overview:

DWC EQoS Overview
~~~~~~~~~~~~~~~~~~

The Synopsys DesignWare Cores Enhanced Quality-of-Service (DWC EQoS)
is a fully integrated 10/100/1000 Mb/s Ethernet MAC core. The "stmmac"
name follows the Linux kernel driver family
(``drivers/net/ethernet/stmicro/stmmac``).

The MAC core revision used on the Qualcomm Shikra EVK is GMAC4 v5.30a.

DWC EQoS includes:

- MAC core (GMAC4): frame transmission, reception, MDIO management,
  address filtering, and hardware checksum offload
- MTL (MAC Transaction Layer): configurable TX/RX FIFOs with
  store-and-forward mode; FIFO sizes are read from HW_FEATURE1 at probe
- DMA engine: AXI system bus with fixed burst, mixed burst, AAL and
  EAME (extended address mode for IOVAs above 4 GiB); per-channel burst (PBL 32, PBLx8, OSP)
- RGMII IO macro: Qualcomm-specific SerDes block for RGMII-ID timing

The Network and packet I/O component:

- One DMA channel (channel 0) with one TX queue and one RX queue.
  The PMD operates DMA channel 0 exclusively.
- The DMA is not cache-coherent on the Shikra platform. The PMD
  performs explicit DC CVAC/CIVAC cache maintenance on arm64 for both
  descriptor lines and packet payload. For this reason the PMD is built
  for 64-bit Arm Linux only; the build is skipped on other targets.
  Each 16-byte descriptor is placed in its own 64-byte cache line (using
  the DMA descriptor skip length) so that cache maintenance on one
  descriptor never touches a descriptor the DMA owns.

qcom_ethqos DPDK - Poll Mode Driver Overview
--------------------------------------------

This section provides an overview of the qcom_ethqos PMD for DPDK.

The PMD is probed by the DPDK platform bus and uses ``vfio-platform``
for MMIO access and DMA mapping. The kernel recovery driver must be
loaded first to perform clock enable and PHY reset; the PMD then takes
over and must not be unloaded while the PMD is running.

.. code-block:: console

                            +-------------------+
                            |  DPDK Application |
                            +--------+----------+
                                     |
                            +--------+----------+
                            |  qcom_ethqos PMD  |
                            |   (librte_net_    |
                            |   qcom_ethqos)    |
                            +----+----------+---+
                                 |          |
                       +---------+--+   +---+---------+
                       | TX Burst   |   | RX Burst    |
                       | (DMA ch 0) |   | (DMA ch 0)  |
                       +---------+--+   +---+---------+
                                 |          |
              ===================|==========|================ HARDWARE
                            +----+----------+---+
                            |  DWC EQoS (GMAC4) |
                            |  MAC / MTL / DMA   |
                            +--------+----------+
                                     |
                            +--------+----------+
                            |  RGMII IO Macro   |
                            +--------+----------+
                                     |
                            +--------+----------+
                            |  DP83867 PHY      |
                            +-------------------+

Platform Bus Driver
~~~~~~~~~~~~~~~~~~~

The qcom_ethqos PMD registers as an ``rte_platform_driver``. The platform bus
scans the kernel sysfs tree for a device whose driver alias matches
``vfio-platform``. Two MMIO resources are consumed:

- ``resource[0]``: MAC/MTL/DMA register block (``stmmaceth`` in DT)
- ``resource[1]``: RGMII IO macro register block (``rgmii`` in DT)

The kernel ``vfio-platform`` driver must be bound to the qcom_ethqos device
before launching a DPDK application.

qcom_ethqos NIC Driver (PMD)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The qcom_ethqos PMD implements the standard DPDK ethdev API for the DWC EQoS
MAC. It directly programs the MAC, MTL and DMA register blocks over
the MMIO mapping provided by vfio-platform.

- On probe, the PMD maps MMIO resources, sets RGMII IO
  macro timing, programs DP83867 RGMII internal delays via MMD indirect
  access, and registers the ethdev.
- On ``dev_start``, the PMD enables the RGMII functional clock,
  performs a DMA soft reset, programs AXI sysbus and per-channel burst
  settings, sets up TX and RX descriptor rings, initialises the MAC
  and MTL, and starts DMA.
- Link state is polled from the DP83867 PHY using IEEE 802.3 clause-22
  MDIO. BMSR is double-read to clear the latched link bit; live speed
  and duplex come from PHYSTS and are programmed into the MAC at start
  and on link change.

Features
^^^^^^^^

Features of the qcom_ethqos PMD are:

- Single TX queue and single RX queue on DMA channel 0
- IPv4, TCP and UDP hardware checksum offload (TX and RX)
- Promiscuous mode
- MAC address set; the initial address is read from the one programmed by
  firmware, with a random locally administered fallback
- Link state update via DP83867 PHY MDIO (clause-22)
- Per-queue packet and byte counters (stats_get / stats_reset)
- Configurable ring sizes (64..1024 descriptors, default 256)
- Non-coherent DMA support (arm64 DC CVAC/CIVAC cache maintenance)
- DMA addressing width taken from HW_FEATURE1 (ADDR64) and checked against
  the platform at probe with ``rte_mem_check_dma_mask()``

Allowing & Blocking
-------------------

To block a qcom_ethqos device from being used by DPDK, the following EAL
argument can be used:

.. code-block:: console

   <dpdk app> <EAL args> -b "platform:<device_name>" -- ...
   e.g. -b "platform:a000000.ethernet"

Supported Platforms
-------------------

- Qualcomm IQ9075 (QCS9075) — Shikra EVK (arm64)

Prerequisites
-------------

- Follow the DPDK :doc:`/linux_gsg/index` to set up the basic DPDK
  environment.
- An arm64 cross-compilation toolchain is required to build for the
  Shikra EVK target from an x86 host.
- The kernel ``vfio-platform`` and ``vfio_iommu_type1`` modules must be
  loaded on the target before launching a DPDK application.
- The Qualcomm recovery kernel driver must be loaded first to
  enable clocks and reset the PHY. The PMD does not perform these steps.
- The DMA/MTL register layout (EMAC v4) and the PHY MDIO address (7, the
  DP83867 on the Shikra EVK) are fixed in the driver and cannot be changed
  at run time.

.. note::

   The qcom_ethqos PMD is supported on Linux only. It requires the platform
   bus (``rte_bus_platform``) and ``vfio-platform`` kernel support.

Driver Compilation and Testing
-------------------------------

Refer to the document :doc:`build_and_test` for details.

#. Cross-compile for arm64 (from an x86 host):

   .. code-block:: console

      meson setup build-arm64 \
          --cross-file config/arm/arm64_armv8_linux_gcc \
          -Dplatform=generic
      ninja -C build-arm64

#. Bind the device to ``vfio-platform`` on the target:

   .. code-block:: console

      # Load required kernel modules
      modprobe vfio
      modprobe vfio-platform
      modprobe vfio_iommu_type1

      # Identify the device name from sysfs
      ls /sys/bus/platform/devices/ | grep ethernet
      # e.g. a000000.ethernet

      # Bind to vfio-platform
      echo vfio-platform > /sys/bus/platform/devices/a000000.ethernet/driver_override
      echo a000000.ethernet > /sys/bus/platform/drivers/vfio-platform/bind

      # Verify the bind succeeded
      ls /sys/bus/platform/devices/a000000.ethernet/driver
      # Should show: .../vfio-platform

#. Running testpmd on the Shikra EVK:

   .. code-block:: console

      ./<build_dir>/app/dpdk-testpmd \
          -l 0-3 -n 1 --vdev="" \
          -- -i --portmask=0x1 --nb-cores=1 --no-flush-rx
      .....
      EAL: Registered [platform] bus.
      EAL: Detected 8 lcore(s)
      .....
      Configuring Port 0 (socket 0)
      Port 0: 02:02:02:02:02:02
      .....
      Checking link statuses...
      Port 0 Link Up - speed 1000 Mbps - full-duplex
      Done
      testpmd>

Limitations
-----------

Single Queue
~~~~~~~~~~~~

The qcom_ethqos PMD supports one TX queue and one RX queue only (DMA
channel 0). Multi-queue configurations are not supported in this
release.

Single-segment Mbufs
~~~~~~~~~~~~~~~~~~~~~

Only single-segment mbufs are supported. Scatter-gather, TSO, jumbo
frames, and multi-segment packet transmission are not supported. The
application must ensure that ``nb_segs == 1`` for every transmitted
mbuf.

1 Gb/s Only
~~~~~~~~~~~

The MAC speed and duplex follow the PHY, but the RGMII IO macro and the
RGMII clock rate are set up for 1 Gb/s only. Only 1 Gb/s links are
supported. 10 and 100 Mb/s links are not, and the PMD logs a warning if the
PHY negotiates one.

No Interrupt Support
~~~~~~~~~~~~~~~~~~~~~

The PMD is polling-only. No interrupt-driven TX completion or RX
notification is supported. The platform bus does not expose an interrupt
to the PMD.

No Secondary Process Support
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Multi-process operation is not supported. Probing the device from a
secondary DPDK process fails with ``-ENOTSUP``.

Platform Requirement
~~~~~~~~~~~~~~~~~~~~~

The qcom_ethqos PMD is supported on Linux on arm64 only. It has been tested
on the Qualcomm Shikra EVK (IQ9075 / QCS9075 SoC). Operation on other
platforms is not guaranteed.
