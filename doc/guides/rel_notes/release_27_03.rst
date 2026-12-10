.. SPDX-License-Identifier: BSD-3-Clause
   Copyright 2026 The DPDK contributors

.. include:: <isonum.txt>

DPDK Release 27.03
==================

.. **Read this first.**

   The text in the sections below explains how to update the release notes.

   Use proper spelling, capitalization and punctuation in all sections.

   Variable and config names should be quoted as fixed width text:
   ``LIKE_THIS``.

   Build the docs and view the output file to ensure the changes are correct::

      ninja -C build doc
      xdg-open build/doc/guides/html/rel_notes/release_27_03.html


New Features
------------

.. This section should contain new features added in this release.
   Sample format:

   * **Add a title in the past tense with a full stop.**

     Add a short 1-2 sentence description in the past tense.
     The description should be enough to allow someone scanning
     the release notes to understand the new feature.

     If the feature adds a lot of sub-features you can use a bullet list
     like this:

     * Added feature foo to do something.
     * Enhanced feature bar to do something else.

     Refer to the previous release notes for examples.

     Suggested order in release notes items:
     * Core libs (EAL, mempool, ring, mbuf, buses)
     * Device abstraction libs and PMDs (ordered alphabetically by vendor name)
       - ethdev (lib, PMDs)
       - cryptodev (lib, PMDs)
       - eventdev (lib, PMDs)
       - etc
     * Other libs
     * Apps, Examples, Tools (if significant)

     This section is a comment. Do not overwrite or remove it.
     Also, make sure to start the actual text at the margin.
     =======================================================


* **Updated NXP FSLMC bus.**

  Added type-level device argument matching, with object-level arguments
  taking precedence.

* **Updated NXP DPAA2 event driver.**

  Added experimental standalone DPCON Rx scheduling for up to 64 configured
  ethdev Rx queues without an event device, with per-handle plain pull,
  prefetch pull or push modes. Push reserves a dedicated DPIO per handle.
  Failed destruction retains the handle and resources for retry.
  See :ref:`dpaa2_standalone_rx_scheduler`.

  Added optional serialized event-port access through
  ``RTE_DPAA2_EVENT_PORT_CFG_ATOMIC`` for enqueue, dequeue and Tx adapter calls.
  Disabled by default; applications must otherwise serialize port access.

  Failed bulk native Rx or crypto adapter additions now retain the successful
  prefix instead of rolling it back. Applications must remove those bindings
  before releasing the affected queues.

  Without secondary attachments, event stop now stops whole Ethernet ports
  with owned Rx bindings and drains eligible events. Applications must restart
  Ethernet ports explicitly. Multiprocess draining remains application-managed.
  See :doc:`../eventdevs/dpaa2` for stop/close ordering and drain limitations.

* **Updated NXP DPAA2 Ethernet driver.**

  Added per-Rx-traffic-class mempool selection. Queues in the same traffic
  class must share a mempool; hardware pool configuration is applied at port start.

  Added dynamic Tx confirmation with ``drv_tx_dyn_conf=1``, mutually exclusive
  with absolute confirmation selected by ``drv_tx_conf=1``.
  For enabled confirmation modes, stop/close drain outstanding confirmations
  with a shared one-second timeout and return ``-ETIMEDOUT`` if drain cannot
  complete.

  Added runtime PTP timesync control with absolute or dynamic Tx confirmation.
  Tx timestamps can be polled without another Tx burst.
  Timesync transitions drain outstanding confirmations and report failures
  for application retry.

  Aligned Tx queue mapping with the DPNI channel/traffic-class topology,
  exposing one sender-flow-zero queue per pair, up to 16 channels and
  128 queues while retaining complete TC sets.
  Hierarchy commits are restricted to before the first hardware enable;
  stopping the port does not permit Tx remapping.

  Fixed Rx queue exposure to cap at 128 queues while preserving
  hardware traffic-class boundaries for queue mapping and flow steering.

  Changed Rx taildrop from per-queue limits to a shared per-TC budget when
  custom congestion groups are available.

  Removed the advertised ``RTE_ETH_TX_OFFLOAD_VLAN_INSERT`` capability
  and software VLAN insertion from the Tx paths.
  The implementation provided no hardware acceleration and added
  per-packet VLAN flag checks even for packets not requiring insertion.
  Removing it avoids this driver-side overhead. Applications must
  insert VLAN headers before transmission and stop requesting this offload.
  Rx VLAN filtering is unchanged.

  Added ``drv_rx_rss_hash`` to control RSS hash reporting in mbufs.
  It defaults to enabled on LX2160A and disabled on other platforms;
  zero disables reporting and a nonzero integer enables it.
  RSS hash capability follows this setting. Enabling hash FLC on LS2
  disables data/annotation stashing for hash FLC frames.
  FS TC/flow ID reporting and RSS queue distribution are unchanged.

  Added the per-port ``drv_rx_print_parser_result`` device argument.
  The legacy ``DPAA2_PRINT_RX_PARSER_RESULT`` environment variable remains
  supported and, when present, overrides an explicit zero device argument.

  Added ``drv_strict_order`` to select strict ordering for ordered event queues.

  Added ``drv_rx_intr_dpio_mode`` for interrupt-enabled Rx queues:
  ``0`` (default) retains per-lcore portals; ``1`` reserves one DPIO and a
  separate interrupt fd per queue. Per-queue mode requires the primary
  process and one additional DPIO per Rx queue.

  Updated integer switches: zero disables an option and nonzero enables it.
  Repeated options use the last valid value; invalid values are warned about
  and ignored without changing the setting.

  Removed runtime soft-parser image loading and support for the
  ``DPAA2_ENABLE_SOFT_PARSER`` environment variable.
  A compatible image must be installed by boot firmware instead.
  See :doc:`../nics/dpaa2` for details.


* **Updated NXP DPAA2 QDMA driver.**

  Changed ``fle_pre_populate``, ``desc_debug``, and ``short_fd`` to accept
  a nonzero value as enabled, rather than only the literal ``1``.
  Zero disables the option.
  Invalid numeric values are warned about and ignored.
  The last valid occurrence of a repeated argument takes precedence.


Removed Items
-------------

.. This section should contain removed items in this release. Sample format:

   * Add a short 1-2 sentence description of the removed item
     in the past tense.

   This section is a comment. Do not overwrite or remove it.
   Also, make sure to start the actual text at the margin.
   =======================================================

* net/dpaa2: Removed the experimental one-step PTP APIs
  ``rte_pmd_dpaa2_set_one_step_ts()`` and ``rte_pmd_dpaa2_get_one_step_ts()``.
  Use ``rte_pmd_dpaa2_timesync_one_step_set()`` instead.


API Changes
-----------

.. This section should contain API changes. Sample format:

   * sample: Add a short 1-2 sentence description of the API change
     which was announced in the previous releases and made in this release.
     Start with a scope label like "ethdev:".
     Use fixed width quotes for ``function_names`` or ``struct_names``.
     Use the past tense.

   This section is a comment. Do not overwrite or remove it.
   Also, make sure to start the actual text at the margin.
   =======================================================


ABI Changes
-----------

.. This section should contain ABI changes. Sample format:

   * sample: Add a short 1-2 sentence description of the ABI change
     which was announced in the previous releases and made in this release.
     Start with a scope label like "ethdev:".
     Use fixed width quotes for ``function_names`` or ``struct_names``.
     Use the past tense.

   This section is a comment. Do not overwrite or remove it.
   Also, make sure to start the actual text at the margin.
   =======================================================

* No ABI change that would break compatibility with 26.11.


Known Issues
------------

.. This section should contain new known issues in this release. Sample format:

   * **Add title in present tense with full stop.**

     Add a short 1-2 sentence description of the known issue
     in the present tense. Add information on any known workarounds.

   This section is a comment. Do not overwrite or remove it.
   Also, make sure to start the actual text at the margin.
   =======================================================


Tested Platforms
----------------

.. This section should contain a list of platforms that were tested
   with this release.

   The format is:

   * <vendor> platform with <vendor> <type of devices> combinations

     * List of CPU
     * List of OS
     * List of devices
     * Other relevant details...

   This section is a comment. Do not overwrite or remove it.
   Also, make sure to start the actual text at the margin.
   =======================================================
