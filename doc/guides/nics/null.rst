..  SPDX-License-Identifier: BSD-3-Clause
    Copyright(c) 2020 Intel Corporation.

NULL Poll Mode Driver
=====================

NULL PMD is a simple virtual driver mainly for testing. It always returns success for all packets for Rx/Tx.

On Rx it returns requested number of empty packets (all zero). On Tx it just frees all sent packets.

The driver implements the rte_flow validate, create, destroy and flush operations.
Only rules whose pattern and actions are all ``VOID`` are accepted.


Usage
-----

.. code-block:: console

   ./<build_dir>/app/dpdk-testpmd -l 0-3 --vdev net_null0 --vdev net_null1 -- -i


Runtime Configuration
---------------------

- ``copy`` [optional, default disabled]

 It copies data of the packet before Rx/Tx. For Rx it uses another empty dummy mbuf for this.

.. code-block:: console

   ./<build_dir>/app/dpdk-testpmd -l 0-3 --vdev "net_null0,copy=1" -- -i

- ``size`` [optional, default=64 bytes]

 Custom packet length value to use.r
 If ``copy`` is enabled, this is the length of copy operation.

.. code-block:: console

   ./<build_dir>/app/dpdk-testpmd -l 0-3 --vdev "net_null0,size=256" -- -i

- ``no-rx`` [optional, default disabled]

 Makes PMD more like ``/dev/null``. On Rx no packets received, on Tx all packets are freed.
 This option can't co-exist with ``copy`` option.
