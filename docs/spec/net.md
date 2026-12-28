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

An out-of-order FIN marks the end of the stream immediately after its
payload. A retransmission can fill the gap and repeat some or all of that
payload without repeating the FIN. Deliver each byte once and acknowledge
the FIN as soon as the last missing byte arrives. Stop there even if a
segment extends past the end or later bytes were queued first. The same
rule applies across sequence wrap and after local write shutdown.
Reject a decoded segment whose length exceeds its payload array before
acting on either the acknowledgement or the data. Larger wire payloads
still go through the normal segmentation path.

`TcpStream` (`fos-75pq`, `fos-zqnn7`, `fos-82bch`) can complete the handshake,
have bytes acknowledged, receive, wait for room, or finish.

* On an established stream check the segment's sequence space before
  applying its ACK or advertised window (RFC 9293 §3.10.7.4, table 6).
  Require the first or last sequence number inside the receive window,
  counting SYN and FIN. A segment that holds the next expected number
  is acceptable even with no room, also with bytes: the RFC asks to
  take a valid ACK while the window is closed, and a peer that probes
  it with a byte could otherwise never acknowledge a waiting write.
  The bytes without room stay outside. Accept a segment that holds no
  number up to two past the edge of the window. An ordinary ACK has
  the number after all that its sender has sent: the edge once the
  window is full, one more after a probe of one byte, two if a FIN
  followed that.
  Refusing those can leave two ends with full windows waiting for each
  other (RFC 9293 appendix A.2). Do not answer such a segment from
  ahead, or two ends that both miss bytes go on answering each other
  until one sends its bytes again. Answer an out-of-window segment with the
  current ACK. It cannot complete a write or a FIN, reset a retry
  timer or wake an edge-triggered reader. RST has its own checks.
* A shared card takes a monotone time in milliseconds from the caller. The
  simulator supplies virtual time and the guest supplies the instance clock.
  Polling again at the same time spends no time. Reject a backwards clock.
  The standalone packet scripts use a fixed 50 ms step and count quiet steps.
* While another process is ready, a turn looks at the card at most once
  without waiting. Pending closes, the current call and all sockets that
  close on exit share that look. They can still send replies and use their
  queued segments.
  An idle machine may wait once. If that wait sees nothing, send the
  window update without taking another frame. If it receives something,
  further looks do not wait. A nonblocking listener on an idle machine
  may look for the final ACK immediately after answering
  the SYN. Neither search waits. Each nonblocking search on the idle
  machine stops at a matching segment, an empty card or eight inspected
  frames, whichever comes first. Unrelated packets go to their own sockets.
  These bounds cover unrelated arrivals, listeners, ARP and the final
  drain too. A later turn resumes the call. A send whose caller will
  not process a reply, including a final
  retransmission, must leave both the card's receive queue and the socket's
  inbox intact. Preserve the number of bytes sent even on a subsequent error.
  A receive allocation refusal during the final drain is still an error.
  With no bytes sent, report it to the caller. Leave unaccepted bytes
  unacknowledged so the peer can send them again.
* A turn can open and close the receive window without advancing the
  acknowledgement. When the advertised window changes, the ACK is a
  window update. Count only duplicate ACKs with the same window toward
  fast retransmit (RFC 5681 §§2 and 3.2). Three genuine duplicates still
  retransmit the oldest outstanding data before the timer expires.
* Retry the oldest segment after 200 ms and double the pause on each loss,
  up to 3.2 seconds on an open connection. Start the passive timer when the
  answer goes out. A silent handshake, write or wait for room times out
  after 60 seconds. Foreign traffic cannot postpone it. A peer that answers
  but has no room stays connected. An idle read alone can wait indefinitely.
* `listen` waits for somebody who asks for a connection at a port, and answers ARP
  meanwhile. It returns who that is, and nothing has been answered yet. The caller
  decides whether to go on.
* `Finish` (shutdown) and `Close` (last close) first take in what the peer
  has said by then, at most 64 frames, and send the end of the stream before
  returning, whatever else comes meanwhile. Only `Close` keeps the window
  at zero on the FIN and its retries and omits any extra window update
  after the FIN. Acknowledge the peer's FIN in either case.
  `finish_acknowledged` requires our own FIN to have gone out and the
  cumulative ACK to cover its sequence number. It stays false on a
  reset. The peer can still have data to send after it acknowledges us.
* A write-side shutdown leaves the other direction open. Even after
  `SHUT_RDWR`, the file still exists. Let a peer that waits for our FIN send
  its reply. After `hear_no_more` and the end of this side, or on last close,
  a segment with new bytes ends the connection and its sender gets a reset
  (RFC 9293, 3.10.7.1).
* `Reset` sends one, waits for nothing and ends the connection. The kernel uses it
  for a connection that a program closes with bytes it has not read, and for one that
  nobody accepted, as a peer must not take lost bytes for heard (RFC 1122, 4.2.2.13).
  It also ends a handshake. Whoever asked gets the reset then, and one that was asked
  and has not answered is told nothing (RFC 9293, 3.10.5).

When several sockets share one receive queue (`fos-rhdgw`), the caller that
looks at the card need not own the next frame. Sort a checked TCP segment by
both addresses and ports before giving it to any caller. An exact connection
comes before a listener on the same local address and port. Each open file
owns its place across calls, including during a handshake. A duplicate file
descriptor gives no second place. At last close, including on process exit,
send the end without waiting. The instance retains an unacknowledged end
and its place for retransmission until acknowledged, reset, three seconds
have elapsed or the instance exits. Losing permission to send silences it
immediately. Exit releases all places without further waits. Reusing the
port starts empty.

The last receiver on the card, TCP or UDP, also ends the link. A failure
to stop it belongs to the machine. Preserve the first error, refuse further
use of the card and fail the loaded run with `reason=loaded_net_stop` if
no earlier failure ended it. A later cleanup with no link cannot clear that
error. This is independent of whether the peer acknowledged a FIN.

* At most four segments of at most one Ethernet frame (1514 bytes) wait in
  each place. Keep them in arrival order. If a fifth comes, or memory runs
  out, lose the newcomer. No socket can evict a segment from another.
* For edge-triggered polling (`fos-6ne5g`), a pending frame means the socket
  has work to do. It may contain only an acknowledgement. Compare the next
  expected TCP sequence number across that work to detect new contiguous
  bytes or a FIN even while earlier bytes remain unread. Taking bytes from
  the stream changes neither that number nor the arrival queue.
* A listener keeps only a request to open a connection. Taking that request
  sends nothing until the caller has permission to answer. The one-shot TCP
  exchanges of the boot probes and services keep their own four-tuples.
  Automatic TCP source-port assignment skips every port held by a listener
  or a connection on the card, even across a wrap of the port range.
* When allowed to answer, send one reset for a valid unicast segment for
  no connection or listener, and for an unexpected acknowledgement at a
  listener (RFC 9293 §§3.10.7.1–2). Use the incoming acknowledgement as
  the sequence number if present. Otherwise acknowledge the sequence
  number plus the payload length and one each for SYN and FIN, modulo
  2³². Never answer a reset, fragment, corrupt packet or foreign frame.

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
* Each socket counts arrivals modulo 2⁶⁴. Compare the count across a turn to
  notice a second datagram or refusal even when the first is still pending.
  Include empty datagrams. A drop, a read, or restoring a message after a
  failed copy leaves the count alone. Each new socket starts at zero.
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
