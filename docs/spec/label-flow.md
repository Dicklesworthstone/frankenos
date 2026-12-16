# Label Storage and Flow Checks Specification (`NUC.14`)

## Scope

- Work item: `NUC.14` (`fos-6mu60`: `fos-r79h`, `fos-o8z8`, `fos-dct8`)
- Decision: `DEC-18` (monotonic retained address-space confidentiality floors and serialized flow races)
- First gate: `G2` (`plan §22`)

This specification defines kernel label storage, retained address-space confidentiality floors,
and serialized transitive propagation/copy/egress race enforcement
(`crates/nucleus/fos-nucleus-region/src/label_flow.rs`, `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`).

## Objects and transitions

- `AddressSpaceLabels`: tracks `(as_id, retained_floor, live_threads, delivered_bytes)`.
- `QueuedEgress`: captures `(output_id, capture_seq, captured_label, sink_ceiling,
  payload_contains_private)` at queue time.
- `LabelFlowKernel`: serializes every floor raise, private delivery, thread exit, output queue,
  and output dispatch into a monotonic `FlowHistoryEvent` log verified by
  `verify_serialized_history()`.

## Invariants

- Retained floor before delivery (`fos-r79h`): delivering private bytes to a child sharing an
  address space raises `retained_floor` strictly BEFORE delivery completes and preserves the
  raised floor after the child exits, denying low-clearance egress from remaining threads.
- Serialized race enforcement (`fos-o8z8`): racing a private read against queued public output
  blocks un-isolated zero-copy output and any post-read output at public sinks with
  `public_sink_private_bytes == 0`.
- Structural safety (`C1`): `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external
  crates.

## Failures

- `FlowError::FloorExceedsSinkCeiling`: address space floor exceeds sink ceiling.
- `FlowError::PrivateDataBlockedAtPublicSink`: queued output tainted by capture or live floor.
- `FlowError::UnknownAddressSpace` / `UnknownThread`.

## Nerve interface

Exposed via Nucleus `Cx` label propagation and verified via `tests/nuc14.rs`.

## Lab scenarios

- `fos-r79h`: deliver private bytes to a child sharing memory, exit the child, verify retained
  floor stays `Private`, and deny `Public` egress from the parent.
- `fos-o8z8`: race a private read against both zero-copy and isolated-copy queued public
  outputs, confirming zero private bytes reach the public sink and full history validation.

## Open questions

- Hardware page-table copy-on-write snapshot isolation for live kernel buffers stays staged
  behind `NUC.05` / `FRM.05` native address-space wiring (default: enforce the exact monotonic
  floor and serialized copy/dispatch state machine in `fos-nucleus-region` first).
