# Egress Broker and Firewall Specification (`NET.06`)

## Scope

- Work item: `NET.06` (`fos-v4gkm`: `fos-bhb2`, `fos-ldab`, `fos-t0n0`, `fos-9hul`, `fos-9vb1`, `fos-59bq`)
- Decision: `DEC-76` (default-deny zone firewall and mediated HTTP egress broker)
- First gate: `G2` (`plan §13.7`, `§13.8`)

This specification defines the kernel-bound egress broker and default-deny zone firewall
(`crates/nucleus/fos-nucleus-region/src/egress_broker.rs`, `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`).

## Objects and transitions

- `OriginalDestMetadata`: kernel-bound original destination record `(zone_id, zone_generation,
  synthetic_ip, orig_dst_ip, orig_dst_port, bound_name)` verified on every flow dispatch.
- `EgressGrant` / `HttpEgressRequest` / `EgressReceipt`: per-zone default-deny grant table,
  body-digest-bound HTTP requests, and idempotent dispatch receipts.
- `EgressBroker`: tracks live zone generations, Warden online epoch, committed operation-key
  body digests, and independent upstream/credential/opaque-byte counters.

## Invariants

- `FOS-INV-49` (`fos-bhb2`, `fos-ldab`): a brokered flow acquires authority strictly from its
  kernel-bound zone generation and destination binding; substituting a zone generation or
  presenting mismatched SNI vs HTTP `:authority` fails closed before credential injection or
  upstream dispatch.
- Immutable effect units (`fos-t0n0`): retrying an operation key with a mutated body digest
  fails closed without a second budget spend; identical retries return idempotent receipts.
- Upgrade isolation (`fos-9hul`): unapproved protocol upgrades (`websocket`, `h2c`, `CONNECT`)
  fail closed forwarding zero opaque bytes.
- Fail-closed Warden recovery (`fos-9vb1`, `C8`): interrupting Warden refuses new flows with
  zero upstream dispatches and requires fresh authorization after recovery.

## Failures

- `EgressError::WardenUnavailableFailClosed`: Warden is offline/interrupted.
- `EgressError::ZoneGenerationMismatch`: original destination record carries a stale or
  substituted zone generation.
- `EgressError::SniAuthorityMismatch`: TLS SNI and HTTP `:authority` do not both match the
  kernel-bound hostname.
- `EgressError::UnapprovedUpgradeRefused`: unapproved protocol upgrade requested.
- `EgressError::ImmutableBodyMismatch`: body digest changed under an existing operation key.
- `EgressError::DefaultDenyNoGrant` / `BudgetExhausted` / `MetadataOrLoopbackBlocked`.

## Nerve interface

`net.egress_dispatch`, `net.egress_grant_install`, and `net.firewall_status` map onto
`EgressBroker` operations with deterministic receipts and audit accounting.

## Lab scenarios

- `fos-bhb2`: substitute a different zone generation in `OriginalDestMetadata` and verify
  rejection with zero upstream dispatches.
- `fos-ldab`: present two names sharing one backend IP with mismatched SNI and HTTP authority
  and verify refusal before credential injection.
- `fos-t0n0`: mutate request body under the same operation key and verify refusal without a
  second budget spend.
- `fos-9hul`: request an unapproved `websocket` upgrade and verify zero opaque bytes forwarded.
- `fos-9vb1`: interrupt Warden, verify fail-closed refusal, recover Warden, and verify fresh
  authorization succeeds.

## Open questions

- Full TLS wire termination and streaming HTTP/2 proxy framing stay staged behind `NET.07` pure
  Rust TLS/QUIC integration (default: enforce the exact generation, SNI/authority, immutable
  body, upgrade, and Warden-recovery state machine in `fos-nucleus-region` first).
