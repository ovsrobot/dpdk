..  SPDX-License-Identifier: BSD-3-Clause
    Copyright 2017, 2026 NXP


NXP DPAA2 Eventdev Driver
=========================

The dpaa2 eventdev is an implementation of the eventdev API, that provides a
wide range of the eventdev features. The eventdev relies on a dpaa2 hw to
perform event scheduling.

More information can be found at `NXP Official Website
<http://www.nxp.com/products/microcontrollers-and-processors/arm-processors/qoriq-arm-processors:QORIQ-ARM>`_.

Features
--------

The DPAA2 EVENTDEV implements many features in the eventdev API;

- Hardware based event scheduler
- 8 event ports
- 8 event queues
- Parallel flows
- Atomic flows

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
   dual licensed (BSD & GPLv2).


Initialization
--------------

The dpaa2 eventdev is exposed as a vdev device which consists of a set of dpcon
devices and dpci devices. On EAL initialization, dpcon and dpci devices will be
probed and then vdev device can be created from the application code by

* Invoking ``rte_vdev_init("event_dpaa2")`` from the application

* Using ``--vdev="event_dpaa2"`` in the EAL options, which will call
  rte_vdev_init() internally

Example:

.. code-block:: console

   ./your_eventdev_application --vdev="event_dpaa2"

DPCI resources and peer connections
-----------------------------------

Each event queue reserves one DPCON and one DPCI with at least two available
Rx priorities: one for parallel events and one for atomic events.
Additional priorities on that DPCI do not create additional event queues.
If resources are exhausted after complete event queues have been created,
the device exposes that reduced capacity. No available event queue, or a
failure to attach either Rx priority, causes device creation to fail.

An unconnected DPCI uses its own Rx FQIDs for local event injection.
For a connected DPCI, both endpoints must be visible to the process and
successfully initialized by the fslmc bus before the event device is created.
The driver binds the local Rx queues to the event queue's DPCON and uses
the peer's corresponding Tx queues to inject events into those local queues.
The endpoints may have different Rx priority counts; each endpoint used
for an event queue must still provide the two required Rx priorities.

Configure DPCI connections before EAL initialization and keep them unchanged
while the driver is using the devices. Runtime reconnection and peer removal
are not supported by this queue mapping. Stop producers and drain pending
events before destroying the event device so its Rx bindings can be detached
before the DPCI and DPCON resources are reused.

Parallel and atomic scheduling are supported. Ordered events retain the
legacy parallel-queue path; the driver does not advertise ordered scheduling
and does not provide ordered scheduling guarantees through that path.

Native queue detach
-------------------

When detaching an Ethernet Rx queue, a failed MC destination reset is logged
as a warning. Software attachment state is cleared and detach returns success,
but this does not confirm that the hardware destination was reset.
For crypto queue pairs, an MC detach error is returned and software attachment
state is retained.

Event sequence metadata
----------------------

DPAA2 uses the sequence dynfield to identify DCA and ORP metadata;
a zero sequence value indicates no event metadata.
Enqueue clears the sequence value before publishing an event mbuf and
restores the metadata only for an unaccepted mbuf.
Sequence metadata does not use a dynamic flag in ``ol_flags``.

Ethernet Tx checks sequence metadata while building frame descriptors.
On encountering DCA or ORP metadata, it submits the ordinary packet prefix
first, then routes the remaining packets through the shared DCA/ORP
transmit path only if that prefix was fully accepted.
ORP packets use Tx queue 0.
DCA and ordinary packets use the caller's Tx queue without ORP;
valid DCA packets additionally request consumption of their DQRR context.
Bursts without sequence metadata skip DCA validation and sequence
save/restore processing.

With IEEE1588 support enabled, the shared path updates frame timestamp
annotations and tracks the confirmation queue of the last accepted packet
requesting a Tx timestamp, using the queue selected for that packet.

Enabling logs
-------------

For enabling logs, use the following EAL parameter:

.. code-block:: console

   ./your_eventdev_application <EAL args> --log-level=pmd.event.dpaa2,<level>

Using ``eventdev.dpaa2`` as log matching criteria, all Event PMD logs can be
enabled which are lower than logging ``level``.

Limitations
-----------

Platform Requirement
~~~~~~~~~~~~~~~~~~~~

DPAA2 drivers for DPDK can only work on NXP SoCs as listed in the
``Supported DPAA2 SoCs``.

Port-core binding
~~~~~~~~~~~~~~~~~

DPAA2 EVENTDEV can support only one eventport per core.
