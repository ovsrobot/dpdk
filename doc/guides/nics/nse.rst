.. SPDX-License-Identifier: BSD-3-Clause
   Copyright(c) 2015-2026 Beijing WangXun Technology Co., Ltd.

NSE Poll Mode Driver
====================

The NSE PMD (**librte_net_nse**) provides poll mode driver support
for Wangxun 200G/100G/25G/10G Ethernet NICs.

Features
--------

- Link speed capabilities
- Firmware version
- Multiple queues for Tx and Rx
- Buffer split on Rx
- Packet type information
- Scattered and gather for TX and RX
- Checksum offload
- TSO offload
- Interrupt mode for RX
- Link state information
- Link status change events
- MAC/VLAN filtering
- Promiscuous mode
- Multicast mode
- Port hardware statistics
- Extended statistics
- VLAN/QinQ stripping and inserting
- Receiver Side Scaling (RSS)
- UDP tunnel port offload
- Device reset support

Configuration
-------------

Dynamic Logging Parameters
~~~~~~~~~~~~~~~~~~~~~~~~~~

One may leverage EAL option "--log-level" to change default levels
for the log types supported by the driver. The option is used with
an argument typically consisting of two parts separated by a colon.

NSE PMD provides the following log types available for control:

- ``pmd.net.nse.driver`` (default level is **notice**)

  Affects driver-wide messages unrelated to any particular devices.

- ``pmd.net.nse.init`` (default level is **notice**)

  Extra logging of the messages during PMD initialization.

Runtime Configuration
~~~~~~~~~~~~~~~~~~~~~

The following ``devargs`` options can be enabled at runtime. They must
be passed as part of EAL arguments. For example,

.. code-block:: console

   dpdk-testpmd -a 01:00.0,hw_debug_mask=0x1 -- -i

- ``hw_debug_mask`` (default **0**)

  Bitmask of debug message categories to print. Value ``0`` disables
  driver debug messages.

- ``timeout_scale`` (default **1**)

  Multiplier applied to AdminQ command and reset wait timeouts.

- ``loopback_mode`` (default **0**)

  Select loopback mode for link testing: ``0`` disables loopback,
  ``1`` selects switch loopback, ``2`` selects LMAC loopback and
  ``3`` is reserved for PHY loopback.

- ``req_fec`` (default **1**)

  Requested Forward Error Correction mode: ``0`` disables FEC,
  ``1`` selects automatic FEC, ``2`` selects RS-FEC and ``3`` selects
  BASE-R FEC.

- ``force_ephy_ftype`` (default **0**)

  Force the EPHY FTYPE mode.

- ``lan_tx_use_cq`` (default **1**)

  Use LAN Tx completion queues for Tx descriptor writeback.

- ``lan_tx_use_cq_for_vf`` (default **0**)

  Use LAN Tx completion queues for VF traffic. Requires
  ``lan_tx_use_cq=1``.

- ``bypass_sched`` (default **0**)

  Bypass the hardware Tx scheduler and send packets directly to the port.

- ``sch_tree_scheme`` (default **10**)

  Number of layers in the Amber ASIC Tx scheduler tree. Supported values
  are ``8`` and ``10``.

- ``lan_desc_cache`` (default **2**)

  Bitmask of descriptor cache modes: ``1`` enables Tx descriptor caching,
  ``2`` enables Rx descriptor caching and ``3`` enables both.

- ``lan_tx_rs`` (default **1**)

  Enable Tx report status optimization. When disabled, the RS bit is set
  on the last descriptor of every packet.

- ``auto_reset`` (default **0**)

  Perform reset recovery automatically when a PF reset or high reset is
  detected. When disabled, the driver notifies the application with
  ``RTE_ETH_EVENT_INTR_RESET``.
