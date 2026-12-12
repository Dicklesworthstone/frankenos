# Nerve binding contract

## Scope

AGT.01, AGT.02 and LAB.14 implement §23.2, DEC-87 and Appendix D. Use the D.10 lease service as the first binding. The compiler and its runtime are separate from the G0 model runner.

## Objects and transitions

Bind the client and server contracts, adapters, code and initialization profile. Keep region and payer, visible memory, executable generation and effect authority independent. Resolve a scoped directory capability at acquisition. A keyed revoke under an admin grant advances the fence once. Old writers lose authority at that point. SyncPending can become Ready or Failed. Only a new acquisition can create successor authority.

## Invariants

FOS-INV-21 requires matching IPC, CLI and MCP semantics for results and refusals. FOS-INV-57 requires independent validation of each binding and its restart and cancellation paths. Preserve the complete client-visible history through generated adapters.

## Failures

Reject a stale fence, absent authority or reused key with a changed payload. Cancellation after the fence leaves the mount paying for pending sync. Reconcile a lost reply under the same key without a second fence advance. Unknown data cannot become absence.

## Nerve interface

Use D.10 as the source for acquire (R1), list and show (R0) and revoke (R2). Generate the Rust trait and stubs, MCP schema, command surface, reference, contract tests, fuzzer grammar, confused-deputy cases and manifest hash together. Use the same typed caller context on every transport.

## Lab scenarios

Run all four methods on the three surfaces with matching visibility, dry-run and retry keys. Drop a reply at the fence, retry, observe SyncPending and finally reacquire. Mutate both generated endpoints to equate pending with ready. An independent checker must still reject the binding. A clean control must progress.

## Open questions

AGT.01 owns the grammar and encoding details. Refuse unexpressed obligations until both the binding and an independent validator cover them.
