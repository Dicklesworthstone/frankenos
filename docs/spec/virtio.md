# Virtio: driver cores, split ring and PCI transport

## Scope

This specification fixes the first `DRV.02`/`DRV.03`/`DRV.04` lab increments (`fos-9yzc9`, `fos-bgtz6`, `fos-64e31`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§11.3, 11.4, 11.6 and 11.11, `DEC-59`, `FOS-INV-24` and the virtio 1.2 block and network device sections (§§5.1, 5.2). First gate: `G1`. The plan retains precedence.

* **Principal:** the virtio driver core (`fos-drv-virtio`), a `forbid(unsafe_code)` library linked into the `blockd` and `netd` driver hosts. Its callers are those hosts; its transport is whatever `DeviceEnv` grants. In guarded mode that is the Nucleus virtqueue guard (`NUC.19`), which owns the rings; in translated mode it is a driver-owned split ring. The core sees neither: it submits segment chains and reaps completions through a `Queue` trait.
* **Supported increment:**
  * Feature selection for a block device.
  * Configuration parsing.
  * Truthful durability reporting: write-cache mode, flush, FUA and atomic unit.
  * Request framing for read, write, flush and device identity.
  * Completion validation against each request's own status byte and written length.
  * A lab device model that serves the same requests with injected faults.
  * The driver-owned split ring for translated mode (item 5), with a byte-level device model that reads only device memory.
  * A single-pair virtio-net core (items 6–7): feature selection, configuration, receive-buffer posting, transmit framing and completion validation, exchanging frames with a lab test peer and surviving reset.
  * Single-port virtio-console and virtio-rng cores (items 8–9).
  * The modern virtio-pci transport that Nucleus runs (item 10): capability parsing, the §11.3 start sequence, queue setup, configuration snapshots, delegation checks and the facts the virtqueue guard takes.
* **Exclusions:** These are deferred to their own work items:
  * Nucleus runs the virtio-pci transport itself (item 10, `NUC.19`). Mapping its registers through Frame and granting it through `DeviceEnv` (`DRV.01`) are deferred;
  * `DeviceEnv`, typestate sessions and restart (`DRV.01`);
  * multiple queues, discard, write-zeroes and secure erase (later `DRV.03`);
  * writing the `writeback` configuration field (`CONFIG_WCE` is read, never written);
  * console multiport and emergency write (later `DRV.02`);
  * for virtio-net: the control queue and multiple queue pairs, which §11.3 requires to be qualified together; checksum and segmentation offloads; mergeable receive buffers; and steering (later `DRV.04`). Until then the device runs one pair with full checksums in every frame.

## Objects and transitions

1. **Feature selection (`select_features`).**
   * *Input:* the device's offered feature bits.
   * *Rule:* `VIRTIO_F_VERSION_1` must be offered, else `Unsupported`. The driver accepts `VERSION_1`, `ACCESS_PLATFORM` when offered, and the block bits `SIZE_MAX`, `SEG_MAX`, `RO`, `BLK_SIZE`, `FLUSH` and `CONFIG_WCE` when offered. Every other bit is masked, including indirect descriptors, event index, packed rings and multiple queues. The result is a subset of the offer.
   * *Owner:* the driver proposes; Nucleus writes the acknowledgement and checks the `FEATURES_OK` readback (§11.3).
2. **Device description (`Disk::new`).**
   * *Input:* negotiated features and the device configuration bytes (capacity at 0, `size_max` at 8, `seg_max` at 12, `blk_size` at 20, `writeback` at 32, all little-endian).
   * *Rule:* capacity is in 512-byte sectors. The logical block is `blk_size` when `BLK_SIZE` is negotiated, else 512; it must be a power of two from 512 to 64 KiB. Configuration shorter than a negotiated field needs is refused with `Config`.
   * *Durability report:*
     * The write cache is write-back when `CONFIG_WCE` is negotiated and `writeback` reads 1, or when `CONFIG_WCE` is absent and `FLUSH` is negotiated. Otherwise it is write-through (virtio 1.2 §5.2.6).
     * `flush` is available only with `FLUSH`. FUA is always false.
     * No atomic write unit is declared, so the storage stack must assume a write can tear at any sector (§11, durability primitives).
3. **Request (`Request`).**
   * *Slots:* each request owns one slot of a driver header buffer: a 16-byte header (type, reserved, sector) and one status byte. A slot is free, or in flight with a queue token.
   * *Framing:* the chain is the header (device-readable), then the data segments (device-readable for writes, device-writable for reads), then the status byte (device-writable). Read and write data are whole sectors, lie inside capacity and are at most `size_max` per segment and `seg_max` segments when those are negotiated. A flush carries sector 0 and no data. Identity carries one 20-byte device-writable segment.
   * *Preconditions:* a write on a read-only device is refused with `ReadOnly`; a flush without `FLUSH` is refused with `Unsupported`; no free slot is `Busy`. A refusal changes nothing.
   * *Linearization point:* the queue's accepted submission. The status byte is set to a sentinel (`0xFF`) before submission, so a completion that never wrote it is visible.
4. **Completion (`Disk::complete`).**
   * *Input:* a queue completion: token and device-written length.
   * *Rule:* the token must name a request in flight. The written length must cover the status byte, and for a successful read it must equal the read length plus one. The status byte must be `OK`, `IOERR` or `UNSUPP`. Then the slot is freed and the request's result is returned.
   * *Terminal state:* `Done(Ok)`, `Done(IoError)`, `Done(Unsupported)`, or a protocol anomaly: an unknown token, a short or long length, or a status byte the device never wrote or wrote out of range. An anomaly stops the disk (`Stopped`): every later request is refused until the owner resets the device (§11.1 quarantine). The anomalous request's buffers stay pinned.
   * *Recovery:* after a proven device reset (status read back as 0) the owner calls `reset`, which releases every slot and returns the abandoned requests. Their outcome is unknown, so writes among them must be treated as possibly torn.

5. **Split ring (`ring::SplitRing`, translated mode only; virtio 1.2 §2.7).**
   * *Owner:* the driver, when §11.3 path 1 qualified translation for the function. In guarded mode Nucleus owns the rings and this object is unused.
   * *Geometry:* the queue size is a power of two up to 256. The descriptor table (16 bytes each, 16-aligned), the available ring (2-aligned) and the used ring (4-aligned) must not overlap or wrap. Creation zeroes both rings' flags and indices before the queue is enabled.
   * *Private state:* the free descriptors, oldest first; each descriptor's `next` link; and each live chain's length, writable capacity and token. The ring never reads its own descriptors back from device-visible memory.
   * *Submission:* a chain is one to 32 descriptors, readable before writable, each nonzero and not wrapping. The ring takes descriptors from the front of the free list, writes them, writes one available entry, then release-stores `avail.idx`. That store is the linearization point. A refusal or memory failure publishes nothing and returns every descriptor to the front of the free list in order.
   * *Completion:* the ring acquire-loads `used.idx`. The advance must not exceed the chains in flight. Each element must name a live head, and its length must not exceed that chain's writable capacity. Only then are the chain's descriptors returned to the back of the free list.
   * *Reuse order:* oldest first, so a just-completed head is the last reused. The protocol returns only head ids, so a late duplicate naming a reused head cannot be told from a real completion. FIFO reuse makes the window as wide as the queue allows, and translation bounds what the device can reach.
   * *Terminal state:* any anomaly stops the queue. Every later submission and reap is refused, even if the device later rewrites a valid element. Nothing the anomaly named is freed. Recovery is a device reset and a new ring.
   * *Translated-mode queue (`RingQueue`):* maps each driver buffer to the device address its IOMMU mapping fixed. A buffer without one is refused.

6. **Network device description (`NicInfo::new`, virtio 1.2 §5.1).**
   * *Feature selection (`select_net_features`):* `VERSION_1` must be offered. The driver accepts `VERSION_1`, `ACCESS_PLATFORM`, `MAC`, `STATUS` and `MTU` when offered. Every offload, `MRG_RXBUF`, `CTRL_VQ`, `MQ` and every other bit is masked.
   * *Configuration:* `mac` at 0 (6 bytes), `status` at 6 and `mtu` at 10, each little-endian and read only when negotiated. Without `STATUS` the link is reported up. Without `MTU` the MTU is 1500. A negotiated MTU must be at least 68. Configuration shorter than the negotiated fields need is refused with `Config`.
   * *Header:* every frame is preceded by the 12-byte version 1 network header.
7. **Network queues (`Nic`).**
   * *Slots:* receive slots each hold one posted buffer, and transmit slots each hold one frame and one 16-byte header slot in the driver's header buffer. A slot is free, or in flight with a queue token.
   * *Receive posting:* a buffer must hold the header and a full frame, `12 + 14 + MTU` bytes. It is posted as one device-writable segment.
   * *Transmit:* a frame of 14 to `14 + MTU` bytes is preceded by an all-zero header: no checksum offload, no segmentation. It is sent as a readable chain, header then frame. Transmitting while the reported link is down is refused with `LinkDown`.
   * *Receive completion:* the token must name a posted buffer. The written length must cover the header and an Ethernet header, and must not exceed the buffer or `12 + 14 + MTU`. The header must report `num_buffers` 1, no segmentation and no flags, since no offload was negotiated. Then the slot is freed and the frame, the buffer past the header, goes to the caller.
   * *Transmit completion:* the token must name a frame in flight and the written length must be 0. Then the slot is freed.
   * *Terminal state and recovery:* an anomaly stops the device until reset, and the anomalous buffer stays held. `reset` releases every slot. Posted receive buffers return to the caller unused. Frames in flight have unknown outcome: they may or may not have been sent. Status updates come from the configuration-change path through `set_status`.

8. **Console (`console::Console`, virtio 1.2 §5.3).**
   * *Features:* `VERSION_1` is required; `VERSION_1`, `ACCESS_PLATFORM` and `SIZE` are accepted. `MULTIPORT` (control queues) and `EMERG_WRITE` (a configuration-space write) are masked. With `SIZE`, columns and rows are read from offsets 0 and 2.
   * *Queues:* port 0 receive and transmit. Bytes carry no header. A receive buffer is posted device-writable; a write is one readable segment of at least one byte.
   * *Completion:* a receive may fill from zero bytes up to its buffer and returns exactly those bytes. A transmit completion must write nothing.
9. **Entropy (`console::Entropy`, virtio 1.2 §5.4).**
   * *Features:* only `VERSION_1` and `ACCESS_PLATFORM`.
   * *Requests:* each posts one device-writable buffer. A completion may fill from zero bytes up to the buffer.
   * *Credit:* every harvest is marked uncredited. The pool mixes it in, but it never counts as independent entropy (§11.4); boot step 3 uses §6's independent seed.

   Console and entropy share the network core's rules: an unknown token, a length beyond the buffer or a transmit that claims written bytes stops the device until reset, the anomalous buffer stays held, and reset returns every posted buffer once and reports every write in flight.

10. **Modern PCI transport (`fos-nucleus-region` `virtio_pci`, virtio 1.2 §4.1).** Only Nucleus runs this. Drivers never see configuration space, the common configuration or any register that programs a queue.
   * *Parsing (`parse`):*
     * The vendor must be `0x1AF4`. A modern device ID (`0x1040` plus the type) needs revision 1 or later. A transitional ID (`0x1000`–`0x103F`) is driven only through its modern capabilities.
     * Block, network, console, entropy and GPU are covered; any other type is refused.
     * The capability walk is bounded by the configuration size. It refuses a loop and a pointer that is truncated or below the header; the two reserved low bits of each pointer are masked, as PCI requires. It refuses a vendor capability shorter than 16 bytes (20 for notify), a BAR index past 5, an I/O BAR, a window outside its BAR and a window shorter than its structure.
     * The first common, notify and ISR windows are required, and the device window is optional. Later control windows, the `PCI_CFG` capability, and the MSI-X table and PBA are recorded as protected.
   * *Start (`start`):*
     * Write status 0 and poll a bounded number of times until it reads 0. Then set `ACKNOWLEDGE`, then `DRIVER`.
     * Read both feature halves. Acknowledge exactly `offered ∩ requested ∩ verified(type)`. `verified` admits `VERSION_1`, `ACCESS_PLATFORM` and the per-type bits of items 1, 6, 8 and 9. It never admits indirect descriptors, packed rings or event index.
     * Read both halves back, then set `FEATURES_OK` and require it on readback.
     * A missing `VERSION_1`, a readback mismatch or a dropped `FEATURES_OK` writes `FAILED` and refuses.
   * *Queues (`setup_queue`):*
     * The index must be below `num_queues`, and the device's maximum size nonzero. The size must be a power of two no larger than that maximum. The queue must be disabled.
     * Ring addresses come from the guard and must be aligned to 16, 2 and 4 bytes.
     * The notify address, `notify_off × multiplier` into the notify window, must leave room for a 16-bit write. Then the queue is enabled.
   * *Running (`driver_ok`):* set `DRIVER_OK` after the last queue. `DEVICE_NEEDS_RESET` on readback refuses.
   * *Configuration (`read_config`):* named fields are read at their natural widths. The snapshot repeats until the generation is unchanged across it, a bounded number of times.
   * *Delegation (`delegable`):* a window may be mapped to a driver only if its span at the active granule (4 KiB or 16 KiB) overlaps no protected window.
   * *Guard facts (`Started::guard`):* the negotiated features and the `FEATURES_OK` readback pass to `VirtqueueGuard::negotiate`. `legacy_bar0_requested` is false, because the transport never touches a legacy BAR. A device without MSI-X is refused, because the guard must exclude its table.
   * *Refusals:* a refusal during start or queue setup writes `FAILED`, and every later call on that start is refused with `Failed`; the next start begins with reset. A configuration refusal changes nothing.
11. **Guarded ring publication (`fos-nucleus-region` `virtio_ring_io`, virtio 1.2 §2.7).** In guarded mode Nucleus writes the rings itself; the guard decides what exists.
   * *Memory (`RingMemory`):* byte reads and writes, a release store of a 16-bit index and an acquire load of one. Frame implements it over uncached ring frames; the lab implements it with a byte-level device.
   * *Initialization (`init_rings`):* before the queue is enabled, write the available ring's flags (`NO_INTERRUPT`, since the driver polls) and both rings' indices from the guard's counts.
   * *Publication (`publish`):* the guard validates the chain and takes its slots. Then each descriptor is written from the guard's own records: slot order from `chain_slots`, offset, length and direction from the live descriptor, and the base from the registered buffer. The available entry follows, and last the release store of the new available index. The caller then notifies.
   * *Completion (`reap`):* the acquire load of the used index, then the element at the guard's used count, then `reap_used_element`. An unchanged index is idle and changes nothing.
   * *Refusals:* a chain the guard refuses writes no byte. A hostile used element quarantines the queue in the guard, frees nothing and blocks later publication until verified reset.
   * *Probe session:* the first native use. For one function of the expected type, Nucleus starts it, builds the guard in guarded split mode (no IOMMU on this path, so descriptors carry physical addresses), registers the caller's three ring frames and one buffer frame, and sets up the probe's one queue with 8 entries; every other queue stays disabled. It initializes the rings and sets `DRIVER_OK`. Each exchange publishes one chain, notifies with the queue index and polls a bounded number of times. The session always resets the device before returning. A reset that is not confirmed returns `FramesPoisoned`, and the frames must never be reused.
   * *Entropy probe (`harvest_entropy`):* one device-writable request of 1 to 4096 bytes. It returns the bytes written, which are uncredited (item 9).
   * *Console probe (`write_console`):* 1 to 4096 bytes in one device-readable buffer on port 0's transmit queue (queue 1). The device writes nothing back, so the guard refuses any claimed length as overlong.
   * *Block probe (`read_sector`):* reads the 64-bit capacity as one configuration snapshot and refuses a sector at or past it before publishing. The buffer frame holds the data at offset 0, the header at 1024 and the status byte at 1040. The status starts as `0xFF` so that a device that never writes it cannot pass as OK. The chain is header (readable), data (writable), status (writable). Data counts only after an OK status. It returns the capacity.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-24` (driver side) | Requests name only the slot buffer and caller buffers; segments come from checked ranges | The device model refuses any segment outside the buffers it was given, and any chain not ordered as readable then writable |
| Durability truth (§11, §18) | `Disk::new` derives cache mode from negotiated bits only | Lab: the model's power cut loses only unflushed writes; a completed flush covers every write completed before it |
| Slot conservation | Every slot is free or holds exactly one in-flight token | `Disk::census`: free slots plus in-flight requests equal the slot count, tokens are unique |
| Status before use | A result is derived only from a completion that wrote the status byte | Seeded: a model that skips the status write is reported as an anomaly, never as success |
| Network slot conservation | Every receive and transmit slot is free or holds exactly one token | `Nic::census`: tokens are unique across both queues' slots; after reset, every posted buffer is returned exactly once |
| No unnegotiated offload | Receive headers with flags, segmentation or merged buffers are anomalies | Seeded peer faults for each field stop the device |
| Control surface stays with Nucleus (§11.3, guard rule 1) | `parse` records every control window and alias; `delegable` checks spans at the active granule | Lab: with co-resident common, ISR, device and notify windows, a 16 KiB notify mapping is refused and the 4 KiB one admitted; MSI-X pages are never admitted |
| Nucleus writes the feature acknowledgement (§11.3, guard rule 2) | `start` writes only `offered ∩ requested ∩ verified` and reads it back | The device model records the acknowledged bits. Seeded: a device that drops a bit, or refuses `FEATURES_OK`, ends `FAILED` |
| Publication order (virtio 1.2 §2.7.13) | `publish` writes descriptors and the available entry before the release store of the index; `reap` reads the element after the acquire load | Lab: an eager device consumes at the release store and checks every descriptor against the registered DMA windows. Seeded: an index stored before the entry, or descriptors written after the index, are caught |
| Descriptors come only from the guard (§11.3, guard rule 3) | `publish` copies the guard's slot order, live descriptors and buffer bases; it resolves no address itself | Lab: the device re-walks each chain from ring bytes and sees exactly the requested buffers, flags and links |
| Descriptor conservation (§11.3 live references) | Free-list and chain bookkeeping in `SplitRing` | `SplitRing::census`: every index is free exactly once or in exactly one live chain, and the in-flight count matches; the device model re-walks a live chain after later submissions and sees it unchanged |

## Failures

* **Refusal:** `Unsupported`, `Config`, `Range` (outside capacity, not whole sectors, empty or oversize), `ReadOnly`, `Busy`, `Stopped` and the queue's own refusal. Each changes nothing. The split ring refuses with `Geometry` at creation, and with `Full` or `Refused` at submission.
* **Network refusals and anomalies:** `Unsupported`, `Config`, `Range` (a short receive buffer or a frame outside 14 to `14 + MTU`), `LinkDown`, `Busy`, `Stopped` and the queue's refusal, each with no state change. The anomalies are `UnknownToken`, `ShortFrame`, `Overlong`, `MergedBuffers`, `Segmented`, `Flags`, `TxWritten` and `Memory`.
* **Transport refusals:**
  * Parsing: `NotVirtio`, `Uncovered`, `NotModern`, `NoCapabilities`, `CapabilityLoop`, `CapabilityTruncated`, `BadBar`, `IoBar`, `OutsideBar`, `ShortWindow`, `Missing` and `TooManyWindows`.
  * Starting: `ResetTimeout`, `MissingVersion1`, `FeatureReadback`, `FeaturesRejected` and `NeedsReset`.
  * Queue setup: `QueueUnavailable`, `QueueSize`, `Misaligned`, `QueueEnabled` and `NotifyOutsideWindow`; afterwards `Failed`.
  * Configuration and guard facts: `ConfigOutsideWindow`, `ConfigUnstable`, `NoMsix` and the guard's own refusal.
* **Ring publication refusals:** the guard's refusal, `NoQueue` and `ChainLost` (the guard accepted a chain it then could not describe; its slots stay taken until reset and the device never sees them).
* **Probe refusals:** `WrongDevice`, `Request` (an entropy request or console write that is empty or over 4096 bytes) and `Unaligned` touch no register. After start: the transport's refusal, the ring's refusal, `Timeout`, `Beyond` (a sector at or past capacity, before any publication) and `BlockStatus` (any status but OK, with no data copied). Each comes after a confirmed reset, or `FramesPoisoned` when reset is not confirmed.
* **Ring anomalies:** `IndexJump`, `BadId`, `NotHead` (free or interior index, or a duplicate), `Overlong` and `Memory`. Each stops the queue.
* **Cancellation:** a request cannot be withdrawn after submission; the virtio protocol has no abort. The owner cancels by resetting the device, which abandons every in-flight request with unknown outcome.
* **Interruption:** none in the core; it never waits. The owner polls or waits on the queue's notification.
* **Ambiguity:** a request abandoned by reset, or stopped by an anomaly, has unknown outcome. Writes are treated as possibly torn; reads as failed.
* **Retry:** a refused request may be retried unchanged. A completed `IoError` may be retried by the owner; the core never retries on its own.

## Nerve interface

None in this increment. `blockd` exposes the block class interface (§18.2), and `netd` the network class interface (§11.6), over this core in later work items. The core exposes no physical address, descriptor index or ring position to its caller; a request is named by a `ReqId`.

## Lab scenarios

Each runs against the lab device model, which parses every chain from the bytes the driver wrote, and is checked by an independent census.

1. **Feature selection:** an offer with every bit set yields exactly the accepted set; an offer without `VERSION_1` is refused. *Seeded fault:* a selection that keeps `RING_PACKED` is refused by the model's guard-mode check.
2. **Durability report:** the four combinations of `FLUSH` and `CONFIG_WCE` with `writeback` 0 and 1 give the cache mode above; flush is refused without `FLUSH`.
3. **Round trip:** writes then reads over several sectors and segment shapes return the written bytes; the model sees each chain as header, data, status in that order, with the right directions.
4. **Out-of-order completion:** with three requests in flight the model completes them in reverse; each result reaches its own `ReqId`, and slots are reused only after completion.
5. **Hostile completions:** a completion for an unknown token, a duplicate completion, a short written length, a read shorter than requested, an unwritten status byte and an out-of-range status each stop the disk with the matching anomaly. No later request is accepted until `reset`.
6. **Durability under power cut:** with write-back cache, writes completed before a completed flush survive a power cut; unflushed writes may be lost or torn at sector granularity, as the model's seeded tear chooses. *Seeded fault:* a model that acknowledges a flush without committing fails the durable-prefix oracle.
7. **Refusals:** reads and writes outside capacity, partial sectors, writes to a read-only disk, oversize segments and a full slot table are refused with no state change.

8. **Ring geometry and round trip:** bad sizes, misaligned, overlapping or wrapping areas are refused. Chains of one, two and four descriptors reach the device exactly as submitted and complete with their own token and length.
9. **Out-of-order completion:** A and B are in flight and B completes. The next three chains take never-used descriptors first, then B's, and never A's. A's chain, re-walked from device memory, is unchanged. *Seeded fault:* slots chosen by available index, as in the guard finding on `fos-udb3k`, change A's chain and are caught.
10. **Hostile used ring:** an index jump, an id outside the queue, an interior index, a free index, an overlong length and a duplicate each stop the queue with the matching anomaly. The stop holds after the device rewrites a valid element, and the census shows nothing was freed.
11. **Refusals publish nothing:** an empty chain, a zero-length descriptor, writable-before-readable, a wrapping address and an overlong chain are refused, and a chain larger than the free list is `Full`. In each case `avail.idx` is unchanged. A memory failure part way through a chain returns every descriptor. Kick suppression follows `used.flags`.
12. **Wraparound differential:** 200,000 random steps on an 8-entry queue, with random chain lengths and completion order, complete more than 65,536 chains. Each completion returns exactly the chain that was submitted, and the census holds at every step.
13. **End to end:** the block driver core runs over the split ring through `RingQueue`. A byte-level virtio-blk backend executes the write, flush and read from device memory, and the data read back equals the data written.

14. **Network features and configuration:** an offer with every bit set yields exactly the accepted set, and an offer without `VERSION_1` is refused. MAC, link status and MTU are read only when negotiated; MTU below 68 and short configuration are refused.
15. **Frame exchange with a test peer:** the driver posts receive buffers and transmits frames. The peer reads each transmit header and frame from memory, checks the header is zero, and echoes the frame with the addresses swapped into a posted buffer. The driver receives exactly the echoed frames, in the peer's order, each from its own buffer.
16. **Hostile peer:** a completion for an unknown token, a receive shorter than header plus Ethernet header, a receive longer than the buffer, `num_buffers` 2, a segmentation type, a checksum flag and a transmit completion that claims written bytes each stop the device with the matching anomaly. Nothing more is accepted until reset.
17. **Reset under the slot census:** with receive buffers posted and frames in flight, `reset` returns every posted buffer exactly once and reports every frame in flight. Exchange then resumes on fresh buffers.
18. **Network refusals:** a receive buffer shorter than `12 + 14 + MTU`, frames shorter than 14 or longer than `14 + MTU`, transmit while the link is down and full slot tables are refused with no state change.

19. **Console round trip:** writes reach the peer exactly as framed, in order. Input fills posted buffers in order, and each read returns exactly the bytes the peer wrote, including an empty read. With `SIZE` negotiated the console reports the peer's columns and rows.
20. **Entropy:** requests return exactly the bytes the device wrote, short fills included, and every harvest is uncredited.
21. **Hostile console and entropy peers:** an unknown token, an overlong fill and a transmit that claims written bytes stop the device with the matching anomaly; reset returns every buffer once.
22. **Console and entropy refusals:** empty buffers and writes, unnegotiated features and full slot tables are refused with no state change.

23. **Capability parsing:** QEMU's modern layout parses. Each hostile layout is refused: a capability loop, a pointer past configuration space, a short capability, BAR index 6, an I/O BAR, a window past its BAR, a missing common window, a modern ID with revision 0 and an uncovered type. A duplicate common window and a `PCI_CFG` capability are recorded as protected.
24. **Start order:** the device model checks each access against the order of virtio 1.2 §3.1.1 and natural alignment. A full start, queue setup and `DRIVER_OK` produce no violation, and the acknowledged features are exactly the intersection.
25. **Hostile device:** each case is refused, with `FAILED` written once the sequence has begun: reset never completes, `FEATURES_OK` is dropped, an acknowledged bit is dropped, `VERSION_1` is missing, a queue is already enabled or unavailable, a notify offset lies past the window, or `DEVICE_NEEDS_RESET` is set.
26. **Configuration generation:** a 64-bit capacity, read as two halves while the device changes it, is retried until consistent. A device that changes on every read is refused after the bound.
27. **Delegation at both granules:** with QEMU's layout the notify window is delegable at 4 KiB and refused at 16 KiB. MSI-X table and PBA pages are never delegable.
28. **Guard facts:** a started transport yields a guard in guarded split mode, or in translated mode when `ACCESS_PLATFORM` was negotiated and the backend enforces the domain. A device without MSI-X is refused.
29. **Entropy round trip:** 24 harvests through an 8-slot queue, alternating one- and two-descriptor chains so heads do not repeat with the ring's period. Each returns exactly the device's bytes, and the available index is released once per publication.
30. **Exact chain:** a block-shaped chain (readable header, writable data and status) reaches the device with the requested addresses, lengths, flags and links. Two chains completed in reverse order are both accepted, and a freed slot is reused safely.
31. **Hostile used ring through the guard:** an index jump, an id outside the queue, an interior id, an overlong length and a repeat of a freed head each quarantine the queue. Nothing is freed, and nothing is published afterwards.
32. **Refusals write nothing:** an empty chain, an extent outside its buffer, a write into a read-only buffer, a readable after a writable, an overlap, an unknown buffer, an unknown queue and a full ring are refused with no byte changed.
33. **Entropy probe end to end:** against one model of the modern registers and the ring device, the probe acknowledges only `VERSION_1` of an offer that includes event index and indirect descriptors. It notifies once, returns exactly the device's bytes (a short harvest leaves the rest of the buffer untouched) and leaves the device reset, with no unexpected register access.
34. **Entropy probe fails closed:** a device that never completes, an overlong completion, a refused `FEATURES_OK` and a missing MSI-X capability each return their refusal after the device is reset. A device that never confirms the final reset poisons the frames even after a good harvest. The wrong device type, an empty or oversized request and an unaligned frame touch no register.
35. **Block probe reads a sector:** with the modern (`0x1042`) and transitional (`0x1001`) IDs, sector 5 of an 8-sector disk arrives exactly. The device sees a readable 16-byte header, 512 writable data bytes and a writable status byte, linked in that order. The device is reset afterwards.
36. **Block probe fails closed:** a sector at capacity is refused with nothing published. An I/O error status, and a device that never writes the status, return `BlockStatus` with the caller's buffer untouched. A capacity past 2^32 sectors is read as both halves. The wrong device type touches no register.
37. **Console probe writes port 0:** with the modern (`0x1043`) and transitional (`0x1003`) IDs, the bytes reach the device exactly, through one readable buffer on queue 1, and the device is reset afterwards. A device that claims to have written into the transmit buffer is refused as overlong. A function with no transmit queue fails start, and an empty or oversized write or the wrong device type touches no register.

*Stopping rule:* every case runs once, deterministically, with fixed seeds. *Evidence boundary:* Simulated evidence about the driver cores, the transport, ring publication and their models only. It makes no claim about QEMU or hardware.

## Open questions

* **Slot count:** one request slot per three descriptors of the queue, at least one. *Owner:* `DRV.03`. *Safe default:* that count, refused with `Busy`.
* **Device model home:** the model lives in this crate's tests until `LAB.03` adopts a shared virtio model for the guard and the driver. *Owner:* `LAB.03`. *Safe default:* tests only, never shipped.
* **Atomic unit:** whether a device-declared atomic write size will be trusted. *Owner:* `STO.01`. *Safe default:* none declared; assume sector tearing.
