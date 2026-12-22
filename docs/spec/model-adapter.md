# Model-Provider Egress Adapter Specification (`NET.13`)

## Scope

- Work item: `NET.13` (`fos-hgu6q`: `fos-jgdi`, `fos-m5jx`, `fos-6647`)
- Decision: `DEC-56` (reserve-then-settle token metering and strict wire profiles in the egress broker)
- First gate: `G2` (`plan §13.8`, `§23`)

This specification defines the model-provider adapter in the egress broker
(`crates/nucleus/fos-nucleus-region/src/model_adapter.rs`, `#![no_std]` + `alloc`,
`#![forbid(unsafe_code)]`), enforcing reserve-then-settle token metering, retained reservations
on interrupted streams, prohibited server-state rejection, pinned wire profiles, and cross-scope
prompt-cache isolation.

## Objects and transitions

- `ProviderWireProfile`: pins `allowed_fields` and `prohibited_server_state_fields` (`store`,
  `previous_response_id`, `thread_id`, `assistant_id`).
- `ModelProviderAdapter`: manages per-scope `(available, reserved, spent)` token balances,
  `StreamStatus` (`InFlight -> Settled | UnresolvedInterrupted -> Settled`), and per-scope
  `cache_hint_owners`.

## Invariants

- Conservative interrupted-stream reservation (`fos-jgdi`): interrupting a metered stream before
  final usage arrives retains the full reservation in `UnresolvedInterrupted`, refusing any
  unfunded continuation BEFORE transmission (`transmitted_continuations == 0`) until final
  usage settles and refunds unused tokens.
- Prohibited server state & pinned wire profile (`fos-jgdi`, `fos-m5jx`): fields in
  `prohibited_server_state_fields` or absent from `allowed_fields` fail closed BEFORE
  transmission (`transmitted_requests == 0`).
- Cross-scope prompt-cache isolation (`fos-m5jx`): reusing a `prompt_cache_hint` owned by one
  scope from another scope fails closed (`CrossScopeCacheHintForbidden`).
- Structural safety (`C1`): `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external
  crates.

## Failures

- `ModelAdapterError::ProhibitedServerStateField` / `FieldAbsentFromWireProfile`.
- `ModelAdapterError::CrossScopeCacheHintForbidden`.
- `ModelAdapterError::InsufficientTokenBudget` / `UnfundedContinuationRefused`.
- `ModelAdapterError::UnknownStream` / `StreamAlreadyTerminal`.

## Nerve interface

`net.model_stream_start`, `net.model_stream_settle`, and `net.model_stream_continue` bind onto
`ModelProviderAdapter` inside the egress broker.

## Lab scenarios

- `fos-jgdi`: reject `store=true`, start an 800-token stream from a 1000-token scope, interrupt
  before usage, refuse an unfunded 500-token continuation before transmission, settle actual
  450 tokens (refunding 350), and succeed on funded continuation.
- `fos-m5jx`: reject unknown wire-profile field before transmission, bind a prompt-cache hint
  to `scope-alpha`, and refuse cross-scope reuse by `scope-beta`.

## Open questions

- Streaming SSE chunk parsing for specific vendor wire schemas stays staged behind `NET.07`
  TLS framing (default: enforce exact reserve-then-settle accounting, interruption fencing, wire
  profiles, and cache-hint isolation in `fos-nucleus-region` first).
