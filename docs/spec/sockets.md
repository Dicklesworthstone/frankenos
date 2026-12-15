# Native Socket Objects (`NET.03 G1`)

## Scope

This specification covers work item `NET.03` (`fos-owhsz`, first gate `G1`, decision `DEC-14`), specifying capability-bounded native socket objects, destination allowlist enforcement on unconnected datagrams, caller-region DMA pin retention across region close, loopback and native peer binary exchange with partial counts and charge settlement, and single-terminal cancellation racing data arrival (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§13.7–13.9).

* Implementation module: `crates/nucleus/fos-nucleus-region/src/socket_obj.rs`
* Integrated E2E harness: `scripts/test_net03_e2e.py`
* Frozen unit beads: `fos-8g0g`, `fos-j6mu`, `fos-kvub`, `fos-ztb4`, `fos-1pj3`

## Objects and transitions

* **`NativeSocket`:** Capability-gated socket `(socket_id, owner_region, kind: Stream|Datagram, rights_mask, allowed_peers, rx_queue, tx_bytes_charged, rx_bytes_charged, closed)`.
* **`DmaSendPin`:** Caller-owned send buffer pinned for hardware DMA `(dma_id, socket_id, owner_region, bytes, retired)` preventing region closure and charge release until trusted hardware retirement (`FOS-INV-04`, `FOS-INV-24`).
* **`SocketWaiter`:** Single-shot wait slot `(waiter_id, socket_id, state: Waiting | CompletedBytes(usize) | Cancelled)` guaranteeing at-most-one terminal completion when cancellation races data arrival (`fos-ztb4`).
* **`PeerObserver`:** Independent peer sink verifying zero unauthorized datagrams escape (`fos-8g0g`) and exact binary stream parity across loopback and native peer paths (`fos-kvub`).

## Invariants

* `FOS-INV-02` and `FOS-INV-10`: Sending an unconnected datagram to an unlisted destination is refused (`DestinationNotAuthorized`) before any packet reaches the observing peer.
* `FOS-INV-04` and `FOS-INV-24`: Closing a region with outstanding DMA retains every DMA pin and charge under supervision until trusted retirement completes; no pinned buffer is reused early.
* `FOS-INV-07` and `FOS-INV-19`: Loopback and native peer transfers preserve exact received bytes, bounded partial counts, and exact settled charges.
* Every waiting socket operation completes at most once (`Waiting -> CompletedBytes` or `Waiting -> Cancelled`) with any accepted byte count preserved and zero dangling waiters.

## Failures

* `DestinationNotAuthorized`: Unconnected datagram destination absent from the socket's capability allowlist fails closed with zero packets observed by peer.
* `MissingSocketRight`: Send or receive without the required capability right fails closed.
* `RegionClosingWithPendingDma`: Region closure transitions to `DrainingDmaPinned` rather than dropping active DMA pins.
* `WouldBlock`: Bounded queue full on send or empty on non-blocking receive without dropping bytes.
* `AlreadyCompleted`: Attempting a second completion or cancellation on a resolved waiter fails closed.

## Nerve interface

`NET.03` G1 readiness exposes capability-bounded socket operations, DMA pin supervision, loopback/peer transfers, and cancellation-race controls via `fos-nucleus-region net03 <case>` (`scripts/test_net03_e2e.py`), unlocking `GFT.07` BusyBox TCP echo and HTTP fetch.

## Lab scenarios

* `fos-8g0g`: Create an unconnected datagram socket authorized only for `10.0.0.2:9000`; send to unlisted `10.0.0.99:9000`, verify `DestinationNotAuthorized` and `peer.observed_count == 0`; send to listed `10.0.0.2:9000` and verify exact delivery.
* `fos-j6mu`: Submit a pinned DMA send from region `R`, close region `R` while DMA is in flight, verify `R` stays `DrainingDmaPinned` with pin count `1` and charge retained, then perform trusted DMA retirement and verify pin releases and `R` transitions cleanly to `Closed`.
* `fos-kvub`: Exchange binary payloads over both a loopback socket pair and a native peer socket, exercising bounded partial send/recv counts and verifying exact byte equality and settled byte charges.
* `fos-ztb4`: Register a socket waiter, race data arrival against cancellation in both orderings (data-then-cancel and cancel-then-data), verifying each waiter resolves exactly once, preserves accepted byte counts when data won, and leaves zero dangling waiters.

## Open questions

None at G1. POSIX `socket`/`connect`/`bind`/`listen`/`accept` ABI translation follows in `GFT.07`.
