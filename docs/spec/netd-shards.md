# Network Daemon Shards (`NET.02 G1`)

## Scope

This specification covers work item `NET.02` (`fos-s63p2`, first gate `G1`, decision `DEC-14`), specifying per-core `netd` shards, keyed RSS flow ownership, durable shard control generations, sequenced poll-to-interrupt arming, SNAT port spillover routing, isolated shard restart, and persistent `TIME-WAIT` tuple exclusion (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§13.3–13.6).

* Implementation module: `crates/nucleus/fos-nucleus-region/src/netd_shards.rs`
* Integrated E2E harness: `scripts/test_net02_e2e.py`
* Frozen unit beads: `fos-cx6p`, `fos-737q`, `fos-f25y`, `fos-4zuy`, `fos-q4e0`, `fos-qq65`

## Objects and transitions

* **`NetdShard`:** Per-core shard `(shard_id, control_gen, alive, poll_seq, interrupt_armed, local_port_start, local_port_end, active_streams, listeners, udp_sockets)`.
* **`FlowTuple`:** Canonical `(proto, local_ip, local_port, remote_ip, remote_port)` mapped deterministically to a primary owner shard under one shared `rss_key` whether hardware steering is disabled or enabled.
* **`SnatBinding`:** Translated local port `(nat_port, owner_shard, spilled_from_shard, tuple, reply_deliveries, icmp_deliveries)` routing replies and quoted ICMP errors strictly to `owner_shard` exactly once.
* **`TimeWaitRecord`:** Durable `(tuple, expires_ms)` surviving shard restart so excluded tuples cannot be reused before `expires_ms`.
* **`RxCompletion`:** Per-shard completion slot `(seq, slot_id, delivered)` consumed at most once across poll and sequenced interrupt arming.

## Invariants

* `FOS-INV-09`, with `DEC-37` for the reset: Identical flow tuples map to identical shard owners under one `rss_key` with steering disabled or enabled; stopping one shard resets only that shard's streams while preserving healthy peer shard transfers byte-exact.
* No plan invariant (§13.3): Every control-state mutation verifies exact `control_gen`, rejecting retired generations (`StaleControlGeneration`).
* No lost wakeups and no duplicate completion slot delivery when an arrival races between the final empty poll and interrupt arming.
* Every spilled SNAT binding delivers both replies and quoted ICMP errors to the new spillover owner exactly once.
* Durable `TIME-WAIT` tuples remain excluded across shard restarts until `now_ms >= expires_ms`.

## Failures

* `StaleControlGeneration`: Control update or stream registration presenting a retired shard `control_gen` fails closed.
* `TimeWaitExcluded`: Attempting to reuse a tuple whose `TIME-WAIT` deadline has not elapsed fails closed even after shard restart.
* `SnatPortsExhausted`: All local and spillover SNAT port pools full fails closed.
* `ShardStopped`: Submitting new work to a stopped shard fails closed until restart completes.
* `DuplicateSlotDelivery`: Re-delivering an already consumed RX completion slot triggers invariant violation.

## Nerve interface

`NET.02` G1 readiness exposes per-shard flow assignment, sequenced interrupt arming, SNAT spillover, isolated restart, and `TIME-WAIT` controls via `fos-nucleus-region net02 <case>` (`scripts/test_net02_e2e.py`), supplying the shard transport layer beneath `NET.03` sockets.

## Lab scenarios

* `fos-cx6p`: Replay identical flow tuples with steering disabled and enabled under one `rss_key`; verify identical shard ownership and reject retired `control_gen` mutations.
* `fos-737q`: Drain a shard's RX queue to empty (`observed_seq`), inject a completion before `arm_interrupt(shard, observed_seq)`, require `RecheckRequired` progress without a second arrival, and verify exact single delivery of the completion slot.
* `fos-f25y`: Exhaust shard 0's local SNAT port pool to force spillover onto shard 1; route both the returning reply and a quoted ICMP error through shard 1 exactly once.
* `fos-4zuy`: Stop shard 0 mid-transfer while shard 1 carries an active byte stream; verify only shard 0's streams reset, listeners and UDP sockets recreate on shard 0 restart, and shard 1's stream finishes byte-exact.
* `fos-q4e0`: Place a tuple into `TIME-WAIT`, restart its owning shard, confirm immediate reuse fails closed (`TimeWaitExcluded`), advance virtual clock past `expires_ms`, and confirm reuse succeeds cleanly.

## Open questions

None at G1. Hardware NIC RSS indirection table programming follows with native driver bring-up at G2/G3.
