# Registry checks

## Scope

GOV.02, G0, `fos-ei13f` ([§§29.7 and 32](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#326-registries-and-registry-check), DEC-69).
The development runner checks a finite set of normalized rows against requirements
fixed before reading the candidate. This first increment exercises the checker
in memory. It cannot certify a compiled target, a proof or a complete workspace.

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
scaffold target and dependency fixture with `cargo metadata --locked --offline --no-deps --format-version 1`.
Start from the passing fixture and separately change a target's safety policy,
an invariant's checker, each model owner and one dependency kind. Require the
exact first fault. Also test omissions, duplicate keys and a wrong gate.
The tests must report nonzero counts and run every control. This is static
fixture evidence only.

## Open questions

Keep real registry loading and ABI provenance with `fos-wct`, compiled target
and site evidence with `fos-fn3`, and actual Cargo and LAB.10 reconciliation
with `fos-7nn`. The default for an unimplemented check is **did not run**.
The complete GOV.02 landing cell stays pending.
