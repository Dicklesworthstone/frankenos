# Registry checks

## Scope

GOV.02, G0, `fos-ei13f` ([§§29.7 and 32](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#326-registries-and-registry-check), DEC-69).
The development runner checks a finite set of normalized rows against requirements
fixed before reading the candidate. The development runner supplies live Cargo
edges alongside the in-memory controls. Target safety, model and invariant
bindings remain fixtures. This cannot certify compiled code or a proof.

## Objects and transitions

The runner owns both inputs. Keep the reviewed requirements separate from the
untrusted observations. A registry cannot grant itself permission by declaring
a new checker, adding a dependency or dropping a subject.

| Input | Key | Independent requirement |
| --- | --- | --- |
| Target | Package, Cargo target kind and target name | Every target in the safe scaffold forbids unsafe code. A test or binary cannot borrow a library's identity. |
| Invariant | Appendix C ID | Resolve its exact owner and checker against the independently supplied bindings. |
| Model | Model, subject task and due gate | Require the named owner for every due tuple. Later evidence cannot replace an earlier subject. |
| Edge | Source package, destination package and dependency kind | Allow only reviewed direct edges. The hosted seam's test dependency on the lab grants no production access. |

Visit those groups in order, then rows in input order. Reject duplicate keys.
For each group check individual rows before checking for omitted obligations in
requirement order. An allowed dependency can be unused. Target, invariant and
model inventories must be nonempty and complete. Success is a read-only result
after the last check.

## Invariants

FOS-INV-01 governs target safety. The fixture binds FOS-INV-03 and FOS-INV-04
to the lab's rights and quiescence observations for NUC.01 and NUC.02.
M2 and M1 respectively exercise subject accounting. These bindings describe
the modeled slice only. The separate `fos-reference` model takes no workspace
dependencies, including for tests and builds (§32.1).

## Cargo inventory (§§32.1 and 32.3)

Use locked offline Cargo metadata. For the scaffold, reconcile the package
IDs, paths and dependency kinds of the workspace with Cargo's resolved graph.
Check every declared dependency, including build, dev and inactive declarations.
Match by package identity even when the manifest renames a dependency. The
Rust checker owns the edge policy. Refuse an external source or a path outside
the member inventory even if its name matches a reviewed package.

For UCR-19, require one manifest, package and target. Combine repeated
`--features` lists as Cargo does. Match the package's Cargo tree to normal
edges by resolved ID, excluding host procedural macros. Cargo metadata can
unify features across unrelated workspace members and list mutually exclusive
platform predicates for the same package. Use Cargo's selected tree for
conditional edges. Independently require every unconditional normal dependency
that is mandatory or activated by the selected features, even when a different
parent reaches the same dependency. Match package name, version
and source against the locked packages. Record the selected features,
registry checksum and a route to each asupersync, external raptorq and
FrankenSQLite package. A lock checksum identifies the declared pin. It
does not verify installed bytes or qualify the storage engine. Count each ID
once even if two paths reach it. Report multiple runtime IDs, multiple external
codec IDs or an external codec alongside the runtime's built-in codec. Keep
same-version sources distinct. This static inventory exposes candidate conflicts.
It cannot infer which code is linked into an image, resolve dev-only packages
as production dependencies or certify a complete suite inventory.

The consumer probe emits one JSON record. Exit 0 means the inventory ran
without a detected conflict, 1 reports conflicting sources, and 2 means
the inventory could not be established. Absence of a runtime grants no
convergence credit. Suppress local paths and source URLs in the report.

## Failures

Return the first group, one-based row and reason. For a missing obligation the
row belongs to the required inventory. A missing owner, an unknown checker and
a forbidden edge are distinct failures. An interrupted or absent test run
provides no verdict. Replay from fresh inputs without combining attempts.

## Nerve interface

This is a private development library with no service endpoint. The caller
supplies memory and CPU. No device, network, filesystem or ambient authority
is needed to check the rows. Diagnostics exclude candidate payloads.

## Lab scenarios

Run `rch exec --require-remote --source-content-receipt -- cargo test --locked --offline -p registry-check --lib -- --nocapture`.
Pair the worker's source receipt with the named test results. Compare the
scaffold target fixture with `cargo metadata --locked --offline --no-deps --format-version 1`.
Feed `python3 -IB scripts/cargo_inventory.py --scaffold-edges` to the
development test and inject a forbidden edge into that live observation.
Start from the passing fixture and separately change a target's safety policy,
an invariant's checker, each model owner and one dependency kind. Require the
exact first fault. Also test omissions, duplicate keys and a wrong gate.
The tests must report nonzero counts and run every control.

## Open questions

Keep real registry loading and ABI provenance with `fos-wct`, compiled target
and site evidence with `fos-fn3`, and the remaining LAB.10 reconciliation
with `fos-7nn`. Suite inventory and image admission remain with GOV.03.
The default for an unimplemented check is **did not run**.
The complete GOV.02 landing cell stays pending.
