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

`TcpStream` (`fos-75pq`, `fos-zqnn7`) is one connection whose network card runs only
during a call. `run` does one of five things: complete the handshake, have bytes
acknowledged, receive, wait for room, or finish.

* The caller says how many quiet steps a call may take. One that ends without its
  result has lost nothing: made again, it goes on where it was. A peer can keep a
  call busy for at most 64 steps more. If the card fails after some bytes went out,
  the call returns how many, and the next one meets the failure.
* `quiet` counts the steps in which nothing came since the last frame of the peer,
  over all calls but those that receive. The caller gives up by that count. In the
  handshake it goes on whatever the peer sends, until the handshake does. A frame of
  somebody else takes a step and does not count, so on a busy network the caller
  waits longer (`fos-82bch`).
* Time is counted in steps, and passes also while frames come that get nothing
  forward. A segment without an answer is sent again after a time that doubles, up
  to 3.2 seconds on an open connection. A peer without room is asked at that pace
  and does not count as gone.
* `listen` waits for somebody who asks for a connection at a port, and answers ARP
  meanwhile. It returns who that is, and nothing has been answered yet. The caller
  decides whether to go on.
* After `hear_no_more` and the end of this side, a segment with new bytes ends the
  connection, and its sender gets a reset (RFC 9293, 3.10.7.1).
* `Finish` first takes in what the peer has said by then, at most 64 frames, and
  sends the end of the stream before it returns, whatever else comes meanwhile.
* `Reset` sends one, waits for nothing and ends the connection. The kernel uses it
  for a connection that a program closes with bytes it has not read, and for one that
  nobody accepted, as a peer must not take lost bytes for heard (RFC 1122, 4.2.2.13).
  It also ends a handshake. Whoever asked gets the reset then, and one that was asked
  and has not answered is told nothing (RFC 9293, 3.10.5).

`DatagramTable` (`fos-no9pa`) holds the datagram sockets of one machine and what
waits in them. It sends nothing. The owner of the network card gives it every
frame that arrives, whichever call is running, and `deliver` says one of three
things: the datagram waits in a socket now, it was for a socket here and is
dropped, or no socket here has that port and the frame is for somebody else. The
owner gives such a frame to the exchange that is running. If none is, it is lost.

* A frame counts only if its Ethernet and IPv4 destination are this machine's own
  and its checksums hold. Fragments are not put together: they are for somebody else.
  A datagram that says it comes from the loopback, from this machine itself or from
  an address that no machine has is dropped (RFC 1122, 3.2.1.3).
* A socket has an address and a port. With address 0.0.0.0 it receives on every
  address of the machine, else on that one alone: nothing from the network reaches
  a socket on 127.0.0.1. Two sockets can have one port only on two addresses.
  A `bind` that finds the port taken leaves the socket without an address.
* `pass` brings a datagram from one socket to another of the same machine. No frame
  leaves for it, so it needs no permit.
* A socket with a peer gets only what comes from that address and port; everything
  else for its port is dropped. What waited before a `connect` stays. A socket on
  every address takes the one that it sends from when it gets a peer, and gives it
  back when the peer is taken away.
* At most 8 datagrams wait in a socket and at most 32 KiB in all of them. A datagram
  that does not fit, or for which there is no memory, is dropped and the older ones
  stay. Strangers can send as much as they like, and the kernel's heap is small.
* An ICMP message that the peer's port is unreachable is kept for the socket whose
  own datagram it quotes, and told once, also after the socket got another peer. A
  socket without a peer is not told. `pass` says the same of a port of this machine.
* A socket that is not bound gets a port when it needs one. That port is given back
  when the peer is taken away; one that the program chose stays.

These rules are what Linux 6.12 answered to a program that asked, on its loopback
and with a network card. The limits and the refusal of fragments are ours.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-09` | Sans-IO pure state machines driven exclusively by explicit `(packet, now_ms, entropy_seed)`. | Double-run bit-identical replay of timer & packet traces in `scripts/test_net01_e2e.py`. |
| Slot conservation | `PacketPool` issues single-owner generation-checked `PacketHandle`s; refusal returns slot exactly once. | `PacketPool::verify_invariants()` + `fos-2s1j`. |
| A datagram reaches only its socket | `DatagramTable::deliver` is the only way into a socket. | `net01_datagrams_reach_only_their_socket` against a list of what each socket may get, over a link that loses, doubles and swaps frames. |
| A connection carries each byte once and in order | `TcpStream::run`, however short its calls are | `fos_zqnn7_two_streams_find_each_other_through_a_listener` and `fos_75pq_tcp_stream_survives_loss_windows_and_calls` (`tests/nuc02.rs`), over a link that loses frames. |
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
