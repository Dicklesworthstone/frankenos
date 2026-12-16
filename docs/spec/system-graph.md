# System Graph Views Specification (`STA.09`)

## Scope

- Work item: `STA.09` (`fos-nw1th`: `fos-f2qz`, `fos-pe87`, `fos-07es`)
- Decision: `DEC-16` (Witness-derived queryable Atlas graph views with scoped non-interference)
- First gate: `G3` (`plan §20`, `§33`)

This specification defines scoped `graph_*` views (`SystemGraph`), independent authorized-row
reference traversal equivalence, and hidden-component non-interference for both query results
and caller resource charges (`crates/services/hosted-plane/src/graph.rs`).

## Objects and transitions

- `GraphNode` / `GraphEdge`: typed system entities and directed edges (`Delegates`,
  `OwnsRegion`, `HoldsCapability`, `MemberOfZone`) tagged with their authorization scope.
- `SystemGraph`: maintains authoritative raw tables alongside scope-partitioned adjacency
  indexes (`scoped_nodes`, `scoped_adj`) and monotonic `cut_generation`, with deterministic
  snapshot persistence and clean rebuild.
- `TraversalView` / `QueryCharge`: canonical reachable subgraph (`reachable_nodes`,
  `reachable_edges`, `digest`) paired with caller-billed resource accounting
  (`visible_nodes_scanned`, `visible_edges_scanned`, `fuel_units`).

## Invariants

- Authorized-row equivalence (`fos-f2qz`): traversing a delegation chain containing a hidden
  middle principal (`A -> HiddenMid -> C`) produces the exact same reachable nodes and edges as
  an independent reference BFS run over authorized rows only, both before and after clean
  snapshot rebuild.
- Hidden-component non-interference (`fos-pe87`): adding and removing nodes and edges inside
  hidden scopes preserves bit-identical visible traversal outputs (`reachable_nodes`,
  `reachable_edges`, `digest`) AND identical caller `QueryCharge` (`fuel_units`), whereas a
  leaky raw-table counter detects the hidden mutation as a negative control.
- Structural safety (`C1`): `#![forbid(unsafe_code)]`.

## Failures

- Invalid serialized edge kind on snapshot rebuild returns `PlaneError::InvalidInput`.
- Unauthorized root node returns an empty `TraversalView` with zero leaked hidden nodes or
  edges.

## Nerve interface

`fos graph query --root <node>` and `fos atlas query --view graph_edges` expose scoped graph
projections as typed Appendix D responses. Hosted execution is driven by
`hosted-plane sta09 --profile <dir>`.

## Lab scenarios

- `fos-f2qz`: traverse `A -> B -> D` alongside hidden-middle chain `A -> HiddenMid -> C`,
  confirming exact agreement with `reference_authorized_traversal` before and after snapshot
  rebuild.
- `fos-pe87`: add 60 hidden nodes/edges and remove 25 inside `zone-hidden`, verifying visible
  outputs, canonical digest, and caller `QueryCharge` remain bit-identical while
  `leaky_raw_charge` changes as the negative control.

## Open questions

- SQLite virtual-table / Atlas SQL view materialization over live FrankenSQLite runs remains
  staged behind `STA.03` FrankenSQLite qualification (default: prove exact scoped graph
  projection, reference equivalence, rebuild parity, and non-interference charges in
  `hosted-plane` first).
