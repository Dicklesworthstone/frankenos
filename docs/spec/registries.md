# Registry checks

## Scope

GOV.02, G0, `fos-ehbbr` / `fos-ei13f` ([§§29.7 and 32](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#326-registries-and-registry-check), DEC-69).
The library and CLI binary validate both the normalized scaffold rows and the
five active workspace registries (`registries/invariants.toml`,
`registries/unsafe-crates.toml`, `registries/unsafe_ledger.toml`,
`registries/proof_manifest.toml`, `registries/linux_abi.toml`) against
requirements fixed before reading the candidate. The CLI reads registries,
explicit Cargo target tuples from `cargo metadata` (never inferred from
directories) and locked Cargo edges from `scripts/cargo_inventory.py`. This
static checker cannot replace MIR macro-expansion analysis (`GOV.09`) or formal
model execution (`LAB.10`).

### TLC trace checks (§29.7, fos-czq)

The development tool row for TLC pins the Java archive by SHA-256.
The GenMC and proof compiler rows still require their LLVM versions.
An open tool row permits a development run only. The checker must match
the pinned bytes before launching Java and must never mark a pending
proof or a native implementation qualified.

For each supplied history, constrain the checked-in M1 and M2 actions
to that sequence. Use the independent 12-unit fixture with regions
0–2, two tickets, cleanup reserve 2, three slots, two objects and
generations 1–3. Region 2 is the external receiver in M2. The M1
projection checks the lifetime of child 1. Require every step, at
most two consecutive explicit scheduler yields, and a final close.
Check the earlier issued token against actual enabled access after
slot reuse and object revocation. Only the complete trace may loop at
its terminal state. A deadlock before then identifies the first
impossible event. Require one initial state, one new state per event,
all eight model invariants and an exhausted queue.

For the cost projection of the LAB.11 example, grant 5 of 12,
reject an 8-unit carve into an unused child and spend 2. Observe
free, spent and escrow balances independently. The root must have
10 free and 2 spent after the child closes. An observed refusal
requires the underlying action to be disabled for that reason.
Balance observations may follow close. They cannot advance the model.

This is a bounded trace query. The standalone model configurations
have different bounds and terminal conditions. Their search results
and implementation histories require separate evidence.

Keep standalone deadlock detection enabled. A fully spent root can
idle only when every child is absent or closed, every reservation is
settled and no guest remains. An empty handle table can idle only if
no fresh object or no reusable generation remains. In either case
require that no protocol transition is enabled. This makes the final
stutter explicit without introducing any new reachable state. A
disabled protocol with a live reservation or entry must still deadlock.
The transfer fixture for LAB.04 uses three objects for the original
and both replacements, and leaves the two-object LAB.10 bounds intact.

With Java and Python 3.11+ installed, set `FOS_TLC_JAR` to the local
archive pinned by `DEP-TOOL-TLC` in `registries/deps.toml`. Run
`python3 -IB scripts/fos_refine.py` for the hand-worked history or
`python3 -IB scripts/test_fos_refine.py -v` for the full trace suite.
Every completed query prints the directory containing its TLC log,
models and typed inputs. Replay the LAB.10 history with
`python3 -IB scripts/fos_refine.py --history "$directory/history.json"`.
Run `python3 -IB scripts/test_fos_refine.py Trace.test_exhaustion_is_distinct_from_stuck_work`
for the standalone terminal conditions. The LAB.10 runner's
`--lane full-external` checks the exact trace inventory and the expected
first failure for each corrupted history. In the same invocation run
both checked-in standalone configurations with seed 17, one worker
and deadlock detection enabled. Use `--search-seconds N` to set the
time budget per model. Keep partial logs on timeout. Require the full
bounds and invariant lists, a single initial state, nontrivial search
and an empty final queue for each model. A completed trace or a search
at reduced bounds cannot fill either position. The overall verdict
also requires the GenMC publication pair.
Compare the history, mapper and model hashes across runs. Each new
invocation gets its own run identifier. Exit 2 means missing coverage.

### Bounded readiness receipts (§29.7, fos-wa8)

Both the default landing check and `--static-only` run the bounded
LAB.10 inventory on the exported tree. Preserve the ordered case rows
and recheck the run, model inputs, expected faults and actual observations
during offline verification. A missing case cannot pass. Substituting
a clean run for a seeded failure must fail. This simulated readiness
result grants no credit for standalone TLC, GenMC or the integrated
NUC.01, NUC.02 and FRM.18 histories.

Check schema 1 against the same two pending subjects and invariant
sets required by GOV.02. The manifest cannot choose its own denominator.
Preserve the producer's model identity, model digest and checker digest
in each local receipt. Compare the digests with the actual files and
check the reported scope, exclusions and state count against a fresh
bounded replay. These Python checks exercise subject accounting. Only
the separate TLC runs execute the TLA+ specifications.

### Two-thread publication (§29.7, fos-lkr)

Read `models/weak_memory_pub.litmus` as the two-atomic message-passing
fixture. Both locations start at zero. The writer stores 42 to payload
with relaxed ordering, then publishes 1 to ready with release ordering.
The reader acquires ready and reads payload only when ready equals 1.
Reject other programs, reordered operations, extra participants and
changes to the forbidden outcome. For the negative control change
only the ready load to relaxed and retain both input digests.

Enumerate both possible sources of each executed load. The valid
fixture permits (0, unread) and (1, 42). The mutant additionally permits
(1, 0). In the witness, the ready load reads the release and the payload
load reads the initial write. Count the two initial writes as events
1 and 2. Event 5 changes ordering and event 6 first observes stale data.
Keep the reads-from edges and the event sequence with the verdict.
The fixed fixture excludes fences, read-modify-write, non-atomic
access, DMA, page walks and target-specific execution.

For the G0 external control, set `FOS_GENMC` to the development
executable in the GOV.09 kit. Before launching even the version
probe, verify the executable against the recorded development build
digest or the independently supplied `FOS_GENMC_SHA256` for a different
build of the same pinned revision. Run
`python3 -IB scripts/test_lab10_e2e.py --lane full-external`.
Translate this fixed program directly to LLVM input. Check the
version, commit, LLVM release, loaded instructions and each execution
graph. The clean run must finish both outcomes. The negative control
must stop on the stale assertion with the specified reads-from edges.
Require a fresh writer identity in every graph. Retain the input,
transcripts and replay command. This checks the architecture-independent
fixture only. Rust compiler output and MIR agreement remain separate
GOV.09 obligations.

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

## G0 workspace lint inheritance (§32.1, fos-u12)

Inspect every root workspace member discovered by locked offline Cargo
metadata. Require Rust 2024, the workspace licence, no publication,
inherited lint settings and the pinned nightly. In particular, deleting a
member's `[lints]` table must fail even if its library forbids unsafe code.

The remote workspace test creates two private copies of the same scaffold
with a new integration target under `fos-seam`. The target has no crate
lint attributes. Change only `pub fn` to `pub unsafe fn` between the two
inputs. Require a fresh Cargo artifact for the safe target and a primary
`unsafe_code` error for the unsafe declaration with the command-line
forbid setting. Reject unrelated compiler errors. Retain both target
identities, input hashes and observed results in the landing report.
The runner checks these observations again during offline replay.

Use `bash scripts/check.sh` for the workspace build and tests. The
`--static-only` option runs the local checks without compilation and
retains the same required inventory. Verify its saved report with
`bash scripts/check.sh --verify REPORT` on the same tree, adding
`--staged` first to both commands for an index preview. Missing builds
and a zero-test run remain unrun. The scaffold cannot qualify G0.

## Cumulative G1 checks (GOV.02, fos-im684)

Use `bash scripts/check.sh --g1-invariants` and replay its report with the
same selector and `--verify REPORT`. The eight G0 decisions come from the
existing execution check, including M1 and M2. For each of the next 24,
compare the class, first gate, owner and extensions against Appendix C in
the export. Keep the 25 later entries visible. An extension cannot stand
in for the first check. In particular the G1 filesystem and Witness cuts
remain independent of G3 boot-slot recovery.

A missing checker must name an open implementation or qualification issue
on a blocking path to G1 in the exported `.beads/issues.jsonl`. A closed
owner, a label alone, a related edge or an unrelated blocker fails this
check. Repair the reference when work moves. Preserve the closed record.

Compare the actual clean transition and the first observed refusal of
each planted fault with independent expectations. Bind them to the
original target, test, embedding, tree and run. Keep the worker's source
receipt and the caller's observations. Report an absent, timed-out or
empty experiment as unrun. An observed wrong result still fails when
another observation is absent. A test name, registry flag, successful
build or tracker entry supplies no experimental credit. A staged preview
cannot qualify a commit.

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

For a candidate image, compare at least two distinct consumers on the same
target in one invocation. Resolve each member separately so one member's
features cannot enable another's optional dependencies. Preserve command
order across `--member` and `--member-no-default-features`. The latter disables
defaults only for that member. `--no-default-features` disables them for all
members regardless of flag position. Report this request separately from
the features Cargo actually resolved. Identify a source
by package, version, source digest and locked checksum. Hash canonical local
manifest paths, since two workspaces can contain different crates at the
same relative path. Such identities are local to the selected checkouts.
Keep every member's position and dependency routes. Reject duplicate members
and recheck each lock before reporting. Report the first conflicting member
even if a later probe is unavailable. Without a selected runtime the image
comparison is incomplete.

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

Run `rch exec --require-remote --source-content-receipt -- cargo test --locked --offline -p registry-check --lib --test gov02_e2e -- --show-output`
with Python 3.11 or later. The integration target runs
`scripts/test_gov02_e2e.py` against Cargo's binary. It scans the exported source,
copies the registries into a fresh scratch directory for each mutation, and
retains the fixtures and redacted events there. Before that it checks the list of
unsafe sites against the ledger. No service teardown is needed.
Replay from the same revision with the same command. The landing report
retains the event rows and a separate summary for offline review.

| CLI cases | Focused controls in `gov02_tests` |
| --- | --- |
| Clean workspace scans, repeated clean control, missing input | `real_workspace_registries_and_sources_pass_gov02`, `toml_parser_rejects_duplicate_keys_and_tables` |
| `wct-*` | `wct_rejects_duplicate_id_missing_invariant_ref_and_bad_abi_source`, `g0_registry_rejects_changed_bindings_and_undeclared_facts` |
| `fn3-*` | `fn3_enforces_exact_target_allowlist_and_per_site_ledger`, `an_unsafe_site_has_the_item_that_encloses_or_follows_it`, `an_unsafe_site_takes_the_id_of_the_comment_right_before_it` |
| `7nn-*` | `layer_edges_and_proof_subjects_reject_violations_and_preserve_graft_cap_edge` |

The static G0 proof manifest records pending subjects only. Unknown models,
omitted required links and a claimed proof verdict without receipts fail.

The ledger names a site by its id, its file and its item: the function,
constant, implementation, module or `extern` block that the site is or that
holds it. The source gives the id in the comment right before the site:
`// SAFETY: SITE-X86-001: why it is sound`. No brace, end of a statement or line
that ends with a comma may stand between them, except for a `;` or `,` inside
round or square brackets that open after the comment. A ledger row stores no
line, so inserted lines change nothing. A site in a target that may not have
unsafe code fails, and the finding names the target. These cases fail too, and
the finding names the id or, without one, the file and line:

- a site without an id
- an id that a second site uses
- an id without a ledger row
- a ledger row without a site
- a site in another target, file or item than its row says
- a row that still stores a line

Two sites in one item can swap their ids and still pass. So can sites in two
items of one file that have the same path, such as two `extern` blocks, two
modules of one name for two architectures or two `impl From<…>` for one type.

`registry-check --root DIR --scan-targets-tsv FILE --list-unsafe-sites` prints
each site with its line, id, item and fault, and exits 1 if there is a fault. It
also reports rows that repeat an id, store a line or have no site. It does not
check a row's invariants, evidence, fallback and no-claim text, or whether the
target may have unsafe code.
Source scanning cannot prove module reachability or detect all macro expansions.

## Open questions

`fos-l2smu` connected the `GOV.02 registries and unsafe ledger` lane to
`scripts/landing_gate.py`, including compiled unsafe-site positive and
omitted-site negative controls and independent exact-tree offline verification.
MIR-level macro-expanded unsafe detection remains separately checked by `GOV.09`
(`fos-rasa7` / `fos-6tmq9`), actual model proof receipts remain with `LAB.10`,
and suite inventory and image admission remain with `GOV.03`. The default for
every unimplemented G0 check remains **did not run**.
