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
- Software ordered path (best effort)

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

Each event queue reserves one DPCON. When a DPCI is available, the queue also
reserves it and uses up to three available Rx priorities for parallel, atomic
and ordered software events, in that order.
Additional priorities on that DPCI do not create additional event queues.
DPCON availability determines the number of event queues.
If no DPCI is available, the driver warns and keeps the queue for Native
Ethernet and crypto adapters; software event injection to that queue is
unavailable. Fewer than three Rx priorities produce a warning, not a failure
solely due to the priority count. No available DPCON, or a failure to allocate
a pool or attach an available Rx priority on an allocated DPCI, causes device
creation to fail.

An unconnected DPCI uses its own Rx FQIDs for local event injection.
For a connected DPCI, both endpoints must be visible to the process and
successfully initialized by the fslmc bus before the event device is created.
The driver binds the local Rx queues to the event queue's DPCON and uses
the peer's corresponding Tx queues to inject events into those local queues.
The endpoints may have different Rx priority counts; each event queue uses
the priorities provided by its destination DPCI.

Configure DPCI connections before EAL initialization and keep them unchanged
while the driver is using the devices. Runtime reconnection and peer removal
are not supported by this queue mapping. Stop producers and drain pending
events before destroying the event device so its Rx bindings can be detached
before the DPCI and DPCON resources are reused.

Native Ethernet and crypto Rx scheduling is independent of DPCI priorities.
Software scheduling is best effort, without guaranteed atomicity or ordering;
ordered scheduling is not advertised. An unavailable software scheduling type
causes a short enqueue with an error log, not fallback to another type.

Software ordered events use a separate DPCI queue with a loose OPR.
For mbuf-backed events, enqueue restores upstream ORP metadata in loose mode
and dequeue records the destination OPR tuple. DPCI Tx queues have no EQRESP
pools. Parallel and atomic destinations preserve upstream ORP metadata for
later restoration. General ordered RELEASE and hole completion are unsupported.
Mbuf-backed software ordered events and deferred ORP payloads must be drained
and restored by the application before stop; automatic drain retains them.

DPCI OPR setup and retirement temporarily disable the device and restore it
afterwards. Failed restoration or retirement retains resources for cleanup retry.

Native queue detach
-------------------

When detaching an Ethernet Rx queue, a failed MC destination reset is logged
as a warning. Software attachment state is cleared and detach returns success,
but this does not confirm that the hardware destination was reset.
For crypto queue pairs, an MC detach error is returned and software attachment
state is retained.

Software event object pools
--------------------------

Each available parallel, atomic and ordered DPCI Rx priority has a separate
1024-object pool. Connected peer Tx queues use their destination Rx pools.

Enqueue copies events into pooled objects, returned on dequeue independently
of payload and atomic-context lifetime. RELEASE does not allocate objects.
Pool exhaustion or backpressure may cause a short enqueue: only the accepted
prefix transfers ownership; unsent events and payloads remain with the application.

Follow the stop and multiprocess drain requirements in `Portal lifetime`_.
Pools are released only after all objects are returned and DPCI Rx detach
succeeds; failed cleanup retains them.

Select selftests with ``--vdev=event_dpaa2,selftest=atomic``, ``orp``, ``all``,
or an exact case name. The ORP mbuf case reports ``ENOTSUP`` because the current
stop path does not restore remaining ORP payload contexts. Full software
selftests require all three software scheduling types on every event queue.

Dequeue timeouts
---------------

The driver uses millisecond timeout ticks for interrupt waits.
``rte_event_dequeue_timeout_ticks()`` rounds nonzero nanosecond requests up
to the next whole millisecond; zero remains zero.

A dequeue call with ``timeout_ticks == 0`` never waits.
For a nonzero argument, ``RTE_EVENT_DEV_CFG_PER_DEQUEUE_TIMEOUT`` selects
the supplied ticks. Otherwise, the driver uses the global
``dequeue_timeout_ns`` configured for the device, rounded up to milliseconds.
A global configuration of zero retains the 100 ns driver default, which
rounds up to a 1 ms wait.

Waiting occurs only when no event has been dequeued and the port is empty.
Each wait is capped at ``INT_MAX`` milliseconds to avoid a negative
``epoll_wait()`` timeout. Interrupts or signals may end the wait early,
and system scheduling can delay its completion.

Event ports and software portals
--------------------------------

Each process uses its own dedicated DPIO for an event port.
Primary port setup reserves a DPIO; other processes reserve a local DPIO
on their first datapath call. Repeated access reuses the same reservation.
Event operations do not use the calling thread's per-lcore portal.
The existing FSLMC process partitioning and Ethernet/crypto Tx portal
requirements are unchanged; leave sufficient DPIOs for those datapaths.
Concurrent processes must select non-overlapping DPIO pools.

Logical port configurations and process runtimes use a dynamically grown
shared slot table. Its total capacity across all processes is
``RTE_EVENT_MAX_PORTS_PER_DEV``; exhaustion reports ``ENOSPC``.
Slots are distinguished by process ownership and logical port ID.
A fresh secondary probe rejects leftover same-PID DPIO runtimes rather
than reusing their process-local handles.
Secondary close releases only that process's event DPIOs and mappings.
Detach secondary users before destroying or reconfiguring shared ports
and queues.

New local portals enable push on their first dequeue.
Start keeps the caller's portals disabled until used.
An unused primary portal therefore cannot take events intended for a
secondary worker. Enqueue can target any configured event queue, including
queues not linked to the sending port.
Each process reconciles its local dequeue channels with the logical links.
Serialize link, unlink and port configuration across the device, and
serialize link changes with datapath access to the affected port.

Event-port DPIOs use a private epoll instance, DQRR interrupt threshold one,
and zero holdoff. Polling/Tx portals and standalone push schedulers do not
enable interrupts during allocation. Ethernet Rx queue interrupts are
initialized on demand by the net driver and use the application's epoll.
DPIO eventfds are created on first interrupt initialization, not discovery.
The eventfd and selected VFIO IRQ index survive disable/re-enable and are
released only when the DPIO is destroyed.
``DPAA2_PORTAL_INTR_THRESHOLD`` and ``DPAA2_PORTAL_INTR_TIMEOUT`` are no
longer read.

Private registrations and interruptible waits use the EAL epoll API.
Cleanup never closes the application's epoll instance. Failed interrupt or
epoll cleanup retains the DPIO and its event-port or scheduler handle for retry.
Orphaned portals with failed cleanup remain isolated; later allocations retry
cleanup before reuse.

Queues configured with ``RTE_EVENT_QUEUE_CFG_SINGLE_LINK`` have one
logical event port owner. Repeated links to that port succeed.
Linking another port returns the accepted prefix and sets ``rte_errno``
to ``EDQUOT``. Successful unlink releases ownership; a failed unlink
keeps the original owner.
SINGLE_LINK counts logical queue-to-port links, not process-local
port runtimes or DPIOs.
Before enabling SINGLE_LINK on an already linked queue, unlink extra
ports; queue setup returns ``EBUSY`` if multiple logical owners remain.

By default, applications must serialize each event port's
datapath calls within a process.
Different processes use independent portal runtimes.

Setting ``RTE_DPAA2_EVENT_PORT_CFG_ATOMIC`` in
``rte_event_port_conf.event_port_cfg`` enables internal serialization of
enqueue, dequeue and both Tx adapter enqueue variants.
The lock belongs to the shared logical port configuration and serializes
calls from different processes as well as different threads.
A blocking dequeue holds this lock until the call returns.
Link changes and port configuration still require application serialization.

On the first nonzero dequeue request, a non-serialized port attempts to bind
its process-local DPIO's stashing and IRQ affinity to the worker's physical CPU.
Pin the worker to one CPU; an EAL lcore ID is not a physical CPU ID.
Failures are logged and retried at most once per second without stopping Rx.
Successful binding lasts until DPIO release; tear down and set up the port
before changing worker CPU. Serialized ports skip this binding.

Serialization applies to individual calls, not the entire event-processing
interval between dequeue and forward or release.
Atomic contexts remain local to their portal and do not extend across
the next dequeue.
Forward or release an event through the port and process that dequeued it.
Complete that operation before another dequeue on the same process-local port.
Atomic context release uses ``impl_opaque`` and does not access the payload.
NEW events ignore stale context tokens.
Software atomic queues retain existing ORP metadata for subsequent native Tx.

The maximum port count includes available local DPIOs and DPIOs already
owned by this event device, capped by the lcore count and shared slot capacity.
It is a snapshot, not a reservation.
The secondary selftest requires a configured, started primary device,
quiesced workers and local DPIOs available.
Run the full primary selftest on an unbound instance that has never had
a secondary attachment.
If a test fails before its events are reclaimed, remaining cases and
automatic resource destruction are skipped to keep queued payloads valid.
Quiesce workers and drain the instance before manual cleanup.

Native queue bindings
---------------------

Ethernet Rx queues and crypto queue pairs record the owning event device
using its shared data identity. A queue accepts one native event destination;
duplicate attachment returns ``EBUSY``. Rx interrupt destinations and native
event destinations are mutually exclusive.
The event device tracks successful native bindings for each event queue.

Bulk adapter-add failure retains the successfully configured prefix and
returns the original error, logging the retained queue IDs.
Quiesce producers and workers, complete the required event drain,
and remove that prefix through the adapter before releasing its queues.
An add error does not imply that no bindings remain.

Stop the event device and drain queued events before deleting bindings.
Rx deletion also requires a stopped Ethernet port; crypto deletion requires
completed outstanding crypto operations.
Bulk deletion affects only the requested device's bindings owned by the
requesting event device. Repeated deletion of an absent owned binding succeeds.
For crypto queue pairs, MC detach failure preserves the binding, owner and
counters for retry. Ethernet MC destination-reset failures remain warning-only,
as described in the Native queue detach section.

Detach native bindings before queue or device reconfiguration and release.
Bound event queues and devices reject reconfiguration with ``EBUSY``.
Crypto device close and queue-pair release return ``EBUSY`` until detached.
Event and Ethernet close follow the preparation described below.
An attached Rx queue retains its private state on release, but the ethdev core
can still clear the public queue pointer or retire port state after a PMD error.
Follow the binding-removal order; do not use these errors as a recovery mechanism.
Serialize adapter configuration with native queue/device control operations.

Portal lifetime
---------------

Quiesce software/crypto producers, outstanding crypto operations and workers
before event stop. Keep producers stopped until event start succeeds.

Without secondary attachments, stop first stops whole Ethernet ports with
owned Rx bindings, including all their Rx and Tx queues. It then drains local
DQRRs and all valid event channels, including unlinked queues. The drain has
one shared 200 ms polling budget after Ethernet stop; callback execution is
not bounded by that deadline.
Register a stop-flush callback to reclaim drained payloads and keep payload
pools valid through stop or Ethernet-close preparation. Keep callback userdata
valid until the call returns and the callback is unregistered.

Restart the event device before explicitly restarting its Ethernet ports;
event start does not restart them. After quiesce, event close detaches owned
Rx bindings before releasing portals. Remove crypto bindings explicitly.

Ethernet close prepares every owning event device before freeing Rx queue
state, including owners with bindings acquired before first start.
For primary-only instances, preparation quiesces and drains those owners and
may stop other Ethernet ports attached to them. It preserves the eventdev
core's started flag: call ``rte_event_dev_stop()`` before restart or event close.
Public stop does not repeat completed drains or flush callbacks.

Ordered native events and ORP payload contexts are outside automatic drain
scope; the event remains unconsumed and its DPIO is retained. Incomplete stop
or owner preparation retains resources and blocks restart, reconfiguration,
binding deletion and resource release with ``EBUSY``. It cannot be retried
or recovered in process. Keep retained payload pools valid; an Ethernet-close
error does not prevent the ethdev core from retiring public port state.

Once a secondary attaches, automatic Ethernet stop, drain and flush remain
disabled for the instance's lifetime. Applications must drain events, release
contexts and quiesce producers and workers in every process before stop,
binding deletion or resource release. Multiprocess owners must complete public
stop before Ethernet close.

Port cleanup removes local channel mappings and returns the DPIO after drain.
Do not rely on a failed release to preserve the core's public configuration.

Event sequence metadata
----------------------

DPAA2 uses the sequence dynfield to identify DCA and ORP metadata;
a zero sequence value indicates no event metadata.
Enqueue clears selected sequence values before publishing event mbufs and
restores the original metadata for unaccepted mbufs. Software enqueue to
parallel or atomic destinations preserves deferred upstream ORP metadata.
Sequence metadata does not use a dynamic flag in ``ol_flags``.

Ethernet Tx checks sequence metadata while building frame descriptors.
On encountering DCA or ORP metadata, it submits the ordinary packet prefix
first, then routes the remaining packets through the shared DCA/ORP
transmit path only if that prefix was fully accepted.
The source ordered queue's strict/loose configuration is carried in sequence
metadata and selects enqueue response handling; the destination Tx device's
setting does not override it.
ORP packets use the Tx queue selected by the caller.
Packets for the same ORP ID must use one Tx queue across bursts and lcores;
the application is responsible for maintaining this mapping.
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

Port resources
~~~~~~~~~~~~~~

Event ports use dedicated DPIOs rather than a fixed port-core binding.
The reported port count is capped by the lcore count and local DPIO availability.
