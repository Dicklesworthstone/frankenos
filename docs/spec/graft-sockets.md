# Graft G1 socket syscalls, half-close, and fragmented TCP/HTTP clients

## Scope

GFT.07 at G1 covers TCP stream calls and the BusyBox echo and HTTP clients
under DEC-14 and [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md)
§§13.5, 14.3 and 14.6. Each architecture has its own Linux reference and
FrankenOS guest. Keep this workload separate from the frozen Tier 0
syscall table. An applet can succeed through a fallback.

## Objects and transitions

A Linux descriptor names an open description in the process table.
The boot dispatcher uses paired stream queues for Unix socket pairs and
IPv4 loopback. External streams use the TCP service and its connection
state. A listener can close while an accepted description remains open.
The guest test sends two requests through the same accepted socket.

`SockAddrIn` holds the family in host order and the port and IPv4 address
in network order. The simulated peer in `graft_sockets.rs` supplies queued
data, room and FIN to `stream_calls::Connection`. Both that model and
the dispatcher consume generated errno, poll and shutdown constants.
The separate Linux observer identifies shutdown directions by the
outcome of reads and writes on a connected pair. It checks the low
signed 32 bits against the public socket interface and repeats the
calls with an upper register bit set (§32.7).

For `POLLIN | POLLOUT | POLLRDHUP` interest, the Linux stream fixture
has these transitions. `POLLHUP` needs no explicit interest.

| Operation | Returned bits | Next operation |
| --- | --- | --- |
| Peer queues `UNREAD_PAYLOAD` | IN, OUT | A peek leaves all 14 bytes queued |
| Local `SHUT_WR` | IN, OUT | A send with `MSG_NOSIGNAL` returns `EPIPE` immediately |
| Peer sees EOF and sends FIN | IN, OUT, RDHUP, HUP | Reads return `UNR`, `EAD_PAYLOAD`, then EOF |
| Queue drained after both FINs | IN, OUT, RDHUP, HUP | EOF remains readable |

For an external TCP connection an edge-triggered set can hear twice
while the same bits stay set. The first event is the local shutdown.
The second comes when the peer acknowledges the FIN. Even a set that
asks only for reads can then report unread bytes again. An ACK short
of the FIN, one beyond what was sent and a duplicate of the final ACK
give no such event. If both changes precede the wait they can share
one entry in the ready queue.

On a Unix pair `SHUT_RD` preserves queued bytes and adds RDHUP. Reads
return EOF after draining them. The reverse direction can still send.
`SHUT_RDWR` adds HUP as well and closes the write side. These stream
rules give no datagram EOF guarantee.

## Invariants

FOS-INV-02 and FOS-INV-10 require sufficient rights in the caller's table
and authority confined to the zone. Check the effective destination,
policy decision and resulting Witness records with the packet capture.
The queue bound in `GraftStreamSocket::verify_invariants` checks only
the simulated receive cursor. Authority and durable effect controls
remain separate obligations.

## Failures

Check the descriptor before the direction. An invalid descriptor gives
`EBADF`, a pipe gives `ENOTSOCK` and an invalid direction on a socket
gives `EINVAL` without changing either direction. A valid shutdown on a
fresh unconnected TCP socket gives `ENOTCONN`. Closed writes preserve
the receive queue. A denied destination must leave a denial record and
send no TCP packet. A premature HTTP EOF must reach the client as a
failure even when the peer already sent a successful status.

## Nerve interface

The caller is a Linux process inside the zone. Graft translates calls at
the syscall boundary. The Linux descriptor grants no additional native
authority. A read of readiness observes state, a consuming read changes
the queue, and an external send requires Warden authorization. Tests
use only local fixtures and confined peers. No workload grants production
egress or supplies evidence for hardware.

## Lab scenarios

Run from the root of an indexed snapshot with Python 3.11 or later on
a host that can run the worker's binary. The region crate has its own
workspace. Build it with the pinned toolchain in a fresh target directory.

```sh
out=$(mktemp -d "${RCH_TARGET_BASE:-${TMPDIR:-/tmp}}/gft07.XXXXXXXX")
CARGO_TARGET_DIR="$out" rch exec --require-remote -- cargo build \
  --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml \
  --bin fos-nucleus-region --locked --offline -j 1 \
  --config profile.dev.debug=0 --config unstable.build-dir-new-layout=false
python3 -IB scripts/test_gft07_e2e.py --bin "$out/debug/fos-nucleus-region"
```

The **Simulated** run invokes each case twice with a fresh canary.
`fos-75pq` checks the address, short reads, EOF and all four masks above.
`fos-p3cu` checks a six-fragment echo, seven-fragment HTTP response and
truncated input through Rust fixtures. The runner rejects a wrong type,
duplicate field, unexpected diagnostic, changed executable or leaked
canary on either invocation.

For **Native** runs, prepare the unmodified static binaries as described
in [the Tier 0 workload](graft-tier0.md#busybox-workload-fos-pi7oj).
Use QEMU, EDK2 with matching variable templates, OpenSSL, the development
signing route, `fos-image` and both verified EFI images from the selected
tree. Set `FOS_BUSYBOX_DIR` and choose an isolated `BIG_SCRATCH` with space
for the retained disks. Each case starts from a fresh signed image.
Run guest programs only in the guest.

```sh
python3 -IB scripts/test_gft07_e2e.py --image-tool "$FOS_IMAGE" \
    --efi-x86_64 "$EFI_X86_64" --efi-aarch64 "$EFI_AARCH64" --timeout 300
```

Supplying just one EFI selects one architecture. `fos-kfre` requires
the following six cases per requested architecture.

| Case | Independent check | Focused control |
| --- | --- | --- |
| `half-close` (`fos-75pq`) | Linux 6.12.121-0-virt, same ELF and ext4 input, 66 call results and 33 buffers including untouched suffixes, no external TCP | `fos_75pq_shutdown_keeps_pollout_and_drains_both_dispatchers` and `test_gft07_half_close_requires_the_linux_observation_on_both_isas` |
| `echo` (`fos-p3cu`) | `nc` uploads 70,001 bytes and ends its write side before the first reply. Check the echoed file and checksum | `test_gft07_accounts_for_each_stream_across_wrap_and_before_half_close` |
| `fetch` | `wget` receives a split header and all 65,665 body bytes on ext4 | `fos_p3cu_fragmented_download_keeps_its_reserved_tail` |
| `short` | The same declared length with only 65,536 bytes. Require the Linux diagnostic, failure status and exact prefix | `test_gft07_peer_waits_for_the_entire_upload_and_splits_the_response` |
| `deny` | Reject `10.0.2.99:7`, preserve the data volume and record one denial | `test_gft07_refusal_requires_one_eacces_and_no_other_writes` |
| `window` | Hold the upload at five bytes, keep credit closed for a probe, reopen and verify the complete reply | `fos_p3cu_a_queued_byte_probes_closed_credit_without_duplicate_delivery` and `test_gft07_zero_window_must_hold_bytes_until_the_probe` |

For the Linux half-close reference use `half_close_program` and
`ext4_volume(2210, PROGRAM_PATH, program.elf)`. Bring up only loopback
in the test VM. Mount a copy at `/data`, give UID 1000 write access to
its root and run `/data/bin/tier0` from `/` as UID and GID 1000 with empty
environment and only the three standard descriptors. Require exit zero
and `t0 done`. Read `/data/t0.out` before unmounting. Replay with a fresh
copy. Compare every return value and output buffer decoded by
`test_tier0_e2e.answers` as sorted compact JSON. Check the entire output
file independently. The sole variable input in that comparison is the
kernel's remaining time on the two-second `ppoll`. Require a normalized
timespec in the closed interval from zero to two seconds, then substitute
16 zero bytes at that location before computing SHA-256.

Verify the IPv4 and TCP checksums and both SYNs before counting data.
The HTTP peer must receive the complete request before it sends a
response. The echo peer must also see the client's FIN. For either
service require at least two reply segments that each contribute new
bytes. Count all data segments separately so retransmissions remain
visible. Reassemble by sequence number through wrap and require each
FIN at the end of a complete byte stream. The SYN-ACK must acknowledge
the guest SYN. A cumulative ACK may repeat or lag, but cannot cover
a hole or an unsent FIN. Require each reply to acknowledge the full
request and, for echo, the guest FIN. Require the guest to acknowledge
the peer FIN. Record both acknowledgements separately. The HTTP client
can exit after sending its own FIN without waiting for the peer to
acknowledge it, as specified for [last close](net.md).

For repeated appends to a regular output file, keep the old contents and
offset until the entire incoming slice has been copied. A copy fault
discards any new tail. When an append outgrows a two-block buffer and
would need four, first ask for the eight-block buffer that can also serve
as streaming storage after the first sync. This avoids having to hold
four blocks while allocating eight more. If that run is unavailable, a
separately charged four-block run can still serve the current write.
Never retry a refused budget. Keep the same heap size, small-file limit
and sync points. A reservation does not change the visible file size.

An echo client closes its write side before it reads the reply. A data
acknowledgement leaves storage for the FIN. Keep that segment available
for retransmission until its own acknowledgement. Then return the send
queue's storage to the heap without closing the receive side. Check
both orders of shutdown, including a lost FIN and sequence wrap, with
`fos_p3cu_the_final_ack_releases_the_upload_queue`.

Each Native attempt verifies the signed slot, program, process markers,
console, packet route, Witness entries and shutdown disk. Bind the terminal
to the architecture, case, executable and volume. Check the launch identity
and digest of the exact argument vector, with one trailing NUL per argument.
Require the BusyBox arguments observed by Linux before starting QEMU and
when judging the result. A different command cannot qualify a refusal. QEMU exits
after the test. Peers run for the connection or the enclosing attempt
only. Identify the builder and each selected EFI before the first case.
Each successful observation must match those inputs and the same source
tree at completion. Keep the redacted JSON with the matching source and
binary digests for replay. Retain `wire.pcap` beside the signed test disk in private
scratch outside the checkout. If the guest stops before either terminal
marker, keep a separate diagnostic with hashes and counts of the packets,
console, output file and audit records that can still be read. Report
the matching prefix length for file downloads. If Witness records a
discarded range of `t0.out`, report its offset, length and last sync
error only when the whole expected chain through that loss matches.
Zero means no previous sync error was recorded. A loss pair can bring
the record count to five even when the file is empty. Never include
arbitrary serial text, audit targets, packet bytes or local paths in
the diagnostic. Partial observations cannot satisfy a terminal check.
Exit 0 requires every selected case. Exit 1 reports a failed check,
including an undetected seeded fault, and exit 2 reports missing coverage.

## Open questions

G2 owns descriptor passing, truncation, cycle collection, `getifaddrs`
and `curl` through the egress broker (`fos-qpauz`).
