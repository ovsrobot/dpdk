.. SPDX-License-Identifier: BSD-3-Clause
   Copyright(c) 2015-2026 Beijing WangXun Technology Co., Ltd.

NSE Poll Mode Driver
====================

The NSE PMD (**librte_net_nse**) provides poll mode driver support
for Wangxun 200G/100G/25G/10G Ethernet NICs.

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
