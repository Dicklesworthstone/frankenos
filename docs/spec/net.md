# Sans-IO protocol cores: Ethernet through TCP

## Scope

Fixes the `NET.01 G1` contract (`fos-5cdmi`: `fos-2s1j`, `fos-ham0`, `fos-pk5s`, `fos-glut`, `fos-khii`, `fos-rfua`, `fos-5ep4`, `fos-p53q`, `fos-s9u8`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§13.2 and 13.12, `DEC-14` and `FOS-INV-09`.

* **Owner:** Sans-IO protocol cores (`fos-nucleus-region::net_proto`), strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates. Never reads wall clocks, never performs I/O, derives ISNs/cookies solely from caller-supplied deterministic entropy.
* **Supported G1 increment:** Single-owner bounded packet slot pool rejecting truncated/oversized wire lengths without reading past slice bounds and returning slots exactly once (`fos-2s1j`); Ethernet II and ARP codecs rejecting truncated ARP replies without installing neighbors or releasing queued payloads (`fos-ham0`); IPv4 and IPv6 fragment reassembly up to `MAX_REASSEMBLY_BYTES = 8192` (`MAX_REASSEMBLY_FRAGS = 32`), keying IPv4 on `(src, dst, ident, proto)` and IPv6 on `(src, dst, ident)` without protocol per RFC 8200 §4.5 and Plan §13.4, rejecting overlapping fragments in both families and reconciling all reassembly charges on expiry (`fos-pk5s`, `fos-gmu0o.10`); ICMP error demultiplexing delivering errors strictly to matching route and flow port owners (`fos-glut`); UDP codec with pseudo-header checksum dropping corrupted datagrams while keeping the next valid message boundary intact (`fos-khii`); RFC 9293 sans-IO TCP with deterministic virtual-clock RTO retransmission (`fos-rfua`), RFC 6582 NewReno congestion control (slow start, congestion avoidance, 3-dupack fast retransmit, partial-ACK fast recovery), RFC 9293 §3.5.3 / RFC 5961 §3.2 RST handling, out-of-order reassembly & duplicate suppression (`fos-5ep4`), deterministic RFC packet-script corpus (`tests/fixtures/net01/scripts/`), stored all-parser fuzz corpus (`tests/fixtures/net01/fuzz_corpus/seeds.txt`), and black-box comparison against an independent Linux kernel TCP peer (`fos-gmu0o.10`).
* **Exclusions:** Multi-core `netd` shard plumbing (`NET.02`), socket Nucleus objects (`NET.03`), VLAN tagging (`G4`), and model-based congestion control (`OQ-25`, `G4`).

## Objects and transitions

`PacketPool` lends one slot per live `PacketHandle`. Parsing consumes the
handle and returns the slot on both success and failure. A validated ARP
reply updates the neighbor table and releases queued payloads for that IP.
`ReassemblyTable` charges fragments until completion or expiry. A
`TcpEndpoint` processes segments and timer events in caller order and
returns segments for the caller to transmit.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-09` | Sans-IO pure state machines driven exclusively by explicit `(packet, now_ms, entropy_seed)`. | Double-run bit-identical replay of timer & packet traces in `scripts/test_net01_e2e.py`. |
| Slot conservation | `PacketPool` issues single-owner generation-checked `PacketHandle`s; refusal returns slot exactly once. | `PacketPool::verify_invariants()` + `fos-2s1j`. |
| Reassembly charge | `ReassemblyTable` tracks exact byte & slot charges; overlapping fragments reject immediately and expiry restores zero debt. | `ReassemblyTable::verify_invariants()` + `fos-pk5s`. |

## Failures

Report `PoolExhausted` when no slot is free. Reject an overlapping
fragment with `OverlappingFragment` and an excessive reassembly charge
with `ReassemblyBudgetExceeded`. A checksum failure must deliver no
payload. An ICMP error with no matching owner returns `NoMatchingFlow`.

## Nerve interface

These internal functions take packet bytes, state and explicit event inputs.
They expose no public Nerve method. Socket creation and network authority
belong to the later socket and service interfaces.

## Lab scenarios

`fos-s9u8` and `fos-gmu0o.10` run the frozen protocol, RFC packet-script, parser fuzzing, reassembly, NewReno, and independent Linux peer comparison cases in `scripts/test_net01_e2e.py`. Any run with our own code on both ends is refused as independent peer evidence.

## Open questions

`OQ-25` leaves model-based congestion control for G4. This increment
exercises deterministic retransmission under an explicit virtual clock.
