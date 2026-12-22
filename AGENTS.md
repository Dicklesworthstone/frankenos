# AGENTS.md — frankenos

## Standing Policy: DSR Only — Never GitHub Actions

GitHub Actions must NEVER be used for ANY purpose in this project, including CI,
tests, builds, releases, publishing, scheduled jobs, and automation. This prohibition
includes both GitHub-hosted runners and self-hosted runners registered with Actions.
We ONLY ever use `/dsr` ([dsr (Doodlestein Self-Releaser)](https://github.com/Dicklesworthstone/doodlestein_self_releaser))
directly instead. Do not enable, dispatch, rerun, fund, or rely on Actions, even as
a fallback. If DSR cannot run a required workload, report the exact blocker rather
than switching to Actions. Local workflow YAML executed by dsr/act is allowed;
preserve those definitions and their checks without invoking the GitHub Actions
service. This permanent policy overrides any older Actions guidance.

> Guidelines for AI coding agents working in this Rust codebase.

---

## RULE 0 — THE FUNDAMENTAL OVERRIDE PREROGATIVE

If I tell you to do something, even if it goes against what follows below, YOU MUST LISTEN TO ME. I AM IN CHARGE, NOT YOU.

---

## RULE 0.5 - SUITE-WIDE RULES LIVE IN /data/projects/AGENTS.md

The suite-wide rules in **`/data/projects/AGENTS.md`** bind you here too. Read it. (On a machine where the suite lives elsewhere, it is the `AGENTS.md` in the directory that contains this repository.) Two sections
are load-bearing and are NOT duplicated below, so they cannot drift out of sync:

- **`## Named Reward-Hacking Patterns (ALL FORBIDDEN)`** — the named patterns, several already
  observed in this suite: gate self-weakening (and the exact price of a legitimate gate fix),
  proof-class inflation, golden regeneration reflex, commit-stream pumping, tautological tests,
  easy-lever cherry-picking, close-pump abuse, scope-splitting, spec-editing as progress,
  conformance metastasis, dependency smuggling, bench-path hardcoding.
- **`### Work-Graph Discipline`** — JSONL is truth and `beads.db` is disposable, `br sync
  --import-only` after every pull, single-writer on graph structure, closure on cited evidence
  with blocker beads gated on their named probe, `br dep cycles` stays empty.

The three that most often decide whether a number here is real: a **self-speedup is
MAINTENANCE, not a win** — a win needs the incumbent live in the SAME invocation (for FrankenOS
the incumbent is almost always Linux on the same hardware, so on bare metal "the same invocation"
means a reboot-alternated ABBA campaign driven by the hardware harness, with at least six independent blocks per claim under plan §30.1). **Never
weaken a gate to land a change**, and if a gate is genuinely defective, meet the evidence
standard and publish the win/lose split of what the fix admits; and **reporting a loss is a
success** — one line, revert, next lever, no retraction narrative.

---

## RULE NUMBER 1: NO FILE DELETION

**YOU ARE NEVER ALLOWED TO DELETE A FILE WITHOUT EXPRESS PERMISSION.** Even a new file that you yourself created, such as a test code file. You have a horrible track record of deleting critically important files or otherwise throwing away tons of expensive work. As a result, you have permanently lost any and all rights to determine that a file or folder should be deleted.

**YOU MUST ALWAYS ASK AND RECEIVE CLEAR, WRITTEN PERMISSION BEFORE EVER DELETING A FILE OR FOLDER OF ANY KIND.**

---

## Irreversible Git & Filesystem Actions — DO NOT EVER BREAK GLASS

1. **Absolutely forbidden commands:** `git reset --hard`, `git clean -fd`, `rm -rf`, or any command that can delete or overwrite code/data must never be run unless the user explicitly provides the exact command and states, in the same message, that they understand and want the irreversible consequences.
2. **No guessing:** If there is any uncertainty about what a command might delete or overwrite, stop immediately and ask the user for specific approval. "I think it's safe" is never acceptable.
3. **Safer alternatives first:** When cleanup or rollbacks are needed, request permission to use non-destructive options (`git status`, `git diff`, `git stash`, copying to backups) before ever considering a destructive command.
4. **Mandatory explicit plan:** Even after explicit user authorization, restate the command verbatim, list exactly what will be affected, and wait for a confirmation that your understanding is correct. Only then may you execute it.
5. **Document the confirmation:** When running any approved destructive command, record (in the session notes / final response) the exact user text that authorized it, the command actually run, and the execution time.

**Operating-system work adds three things to this list.** Never write to a raw block device, a partition table, a boot entry or firmware variables on any real machine without the owner's explicit command; image and installer tests target QEMU disks and loop files only. Never flash, reboot or power-cycle the hardware-in-the-loop machine outside its harness. Never stop, restart or modify the services and data stores that the existing agent tool stack runs on a swarm host (mail, session search, issue tracker); the hosted service plane runs *beside* them (plan §31.6).

---

## Branch Policy

- Work only in the single shared checkout on `main`. Make all edits and commits there.
- **Never create or use a linked Git worktree for any reason**, including agent isolation,
  reviews, testing, builds, or recovery. This applies to automated tools and existing worktrees
  too. For isolated checks, use the exported Git snapshot from `scripts/check.sh`.
- Do not create other development branches or pull requests. When publishing, mirror the
  exact `main` commit to remote `master` without checking it out or developing on it.
- The deletion authorization rules above still apply to branches and worktrees.

---

## Current priority — boot through to userspace

**The owner approved moving from plan review to OS implementation on 2026-12-14 (§36.7).** Start now. The first milestone is a QEMU guest that enters the kernel, initializes memory and Nucleus, switches between two independently scheduled threads, then runs an unprivileged program that makes a system call and exits.

Keep that path working on **both QEMU guests**. The EFI image links Nucleus and a fixed integer program. After two kernel workers switch on timer checkpoints, require a real user-mode protection fault and `thread_yield` through the sealed ABI gateway. The user program must duplicate its mailbox handle with READ alone, replace the copy with no rights while both slots are occupied and receive `BAD_HANDLE` on the old copy. It must then close the replacement and original, receive `BAD_HANDLE` on retry and call `thread_exit`. Require `calls=8 dup=1 replace=1 closed=2 stale=2` and an idle scheduler on the `ready` line. Check with `bash scripts/check.sh --staged --frame-only`. This preview covers only the Frame lanes: the two EFI builds, the FRM.02 and FRM.03 QEMU matrices, the two NET.01 TCP/HTTP guests, the host `fos-image` build and the two REL.01 disk lanes. It exits 2 because every other lane did not run.

Run user code in its own funded child region and process handle table. Require `table=1` only when the worker handle goes stale while its identical value works in the user table, and both user entries are later gone. Require `retired=1` on both guests only after the thread exits, the child closes, the parent recovers its unused budget and the old authority stays stale.

Keep Nucleus allocations on real conventional RAM. Both guests must report `heap=64 slab=1 reclaimed=64` after draining the slab magazines, scrubbing the backing pages and restoring the free frame count.

**Keep the signed handoff working as you advance the guest.** On both QEMU architectures require `protected=4`, `elf=1`, `bootfs=1` and `file=1`. Verify a write fault on each read-only handoff page. Nucleus checks the protected ELF and archive and mounts STO.02. The linked user program must read the sealed `/etc/os-release` page and fault on a write. The public fixture key authorizes validation only. Never use it to execute an external payload.

**Next, connect production trust and the boot slot journal to kernel entry and sealed init.** In parallel, advance virtio storage, filesystem access, networking and a shell as their inputs become available. Preserve the distinction between a fixed program on the boot CPU and arbitrary userspace or multicore execution.

**Take G1 work first (owner decision, 2026-12-21).** Pick from `br ready --label G1` or `bv --robot-next --label G1`. The label marks the open work that the G1 gate waits on. Take a later gate's bead only when you can do none of the ready G1 beads, and say why on the bead you take.

Choose the next change by what the guest can do afterwards. Keep the simulator ahead of each mechanism and build the fault control that can disprove it. Start independent implementation once its real inputs are available. Work on broader qualification in parallel. Preserve every Beads dependency, safety check and gate criterion for closure and promotion. An unfinished benchmark, tracker conversion or unrelated checker need not stall independent implementation. Keep the detailed TODO and evidence on the relevant bead. Avoid another review or reporting cycle unless it resolves a concrete blocker.

Read [the specifications](docs/spec/README.md) and the local Beads queue. Keep Simulated, Hosted and Native observations separate. This decision authorizes implementation and grants no gate, release or hardware approval.

Sections below that describe checks, scripts and registries describe what this repository **will** enforce. Each names the plan task that creates it. Until that task lands, say that the check does not exist; never report it as passed.

---

## Project Mission

`frankenos` is a **new operating system in memory-safe Rust**: a new kernel, a capability-native service plane built on asupersync and FrankenSQLite, unmodified Linux applications running inside confined zones, and AI agents as first-class principals. It is the composition point of the whole FrankenSuite. It is not a Linux distribution and not a Linux clone.

The plan sets out eight bets (§0.3). Their acceptance tests and fallback decisions are in §§33–34. Memory safety and verification remain mandatory across all routes.

- **B1 — One lifetime model, kernel to application.** Regions, obligations, budgets and cancellation are kernel objects. At `Closed` no region-owned work survives. A separately funded broker can still owe a receipt for an earlier dispatch. Do not report closure as proof that the dispatch failed.
- **B2 — Memory-safe to the metal.** `unsafe` exists only in the small, ledgered **Frame** layer and in the enumerated boundary crates of Doctrine #1. The kernel above Frame, the Linux personality, the SSH daemon, the TLS stack, the filesystem and the network stack are safe Rust.
- **B3 — Linux compatibility as a contained personality.** **Graft** implements the Linux system-call interface per zone. Linux code can never hold authority its zone does not hold. A microVM (**Vessel**) runs whatever Graft cannot.
- **B4 — No ambient authority; effects are the unit of policy.** All authority is a capability. **Warden** decides consequential effects, with a durable intent before and a receipt after.
- **B5 — State is queryable, versioned and evidenced.** **Witness** is an append-only hash-chained log and the source of truth; **Atlas** is its SQL view on FrankenSQLite, rebuildable at any time.
- **B6 — Agent-native by construction.** Agents are kernel principals. One **Nerve** interface definition yields a typed IPC interface, an MCP tool and a `fos` command, all under one contract.
- **B7 — Built for 128 cores and NVMe from the first line.** No global kernel lock, per-core data paths, completion-based I/O, user-space drivers that poll.
- **B8 — Deterministic and verifiable by construction.** Exercise the whole system under `fos-lab` and retain a replay seed for every modeled failure. Preserve native counterexamples and report any observation the simulator cannot reproduce.

**The single source of truth for what we are building and why is [`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`](COMPREHENSIVE_PLAN_FOR_FRANKENOS.md).** Read Part I, the task you are working on in §33, and the section that owns it before writing anything.

### What we stand on (the closed dependency universe)

FrankenOS consumes suite projects at the exact states recorded in `constellation.lock` (plan §32.3). The load-bearing ones:

- **asupersync** — the semantic model of the kernel (regions, obligations, budgets, `Cx`), the runtime of every service, the lab runtime, ATP, QUIC, TLS, RaptorQ, supervision.
- **FrankenSQLite** — the engine under Atlas, behind a qualification gate (plan §20.2).
- **FrankenFS** — the filesystem engine inside the `ffsd` service (ext4 first).
- **FrankenLibC** — the memory-safe libc for Linux zones, chosen per binary as it qualifies (plan §15.5).
- **FrankenTUI** and **franken_markdown** — every text interface; fonts, shaping and documents.
- **franken_firmware** — the journal and update crates, and the hardware-abstraction patterns.
- **FrankenGit, FrankenEngine, pi_agent_rust, fastmcp_rust, toon_rust, flywheel_connectors** and the rest of the suite, each in the role and at the gate that plan §28 gives it.

The plan's audit (§3) records what each of these can and cannot do **today**. Several are not yet fit for their planned role; each such gap is an upstream change request (`UCR-nn`, plan §3.6) with a fallback. Do not assume a suite component does something because its README says so: check the audit, then check the source.

---

## Product Shape

- **Bootable images** for x86_64 and aarch64, first as virtual-machine guests (QEMU/KVM, Apple Virtualization.framework), then on the bare-metal reference machine.
- **Zones.** Linux software runs in Linux zones from ordinary container images. Native software uses FrankenOS interfaces directly.
- **`fos`**, the universal command, with a robot mode for agents and a human mode on FrankenTUI.
- **A hosted service plane** that runs the same services on Linux and macOS for early use and as a permanent parity lane. It is never the product (plan §31.6).

Three embeddings share one codebase: **lab** (the simulator), **hosted**, **native**. Every result is typed by the embedding that produced it; evidence from one is never reported as evidence from another.

---

## Spec-First Workflow

Implementation follows the plan, not ad-hoc invention. Read in this order:

1. [`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`](COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) — the thesis and bets (§0), constraints (§2), the foundation audit (§3), the architecture and decisions `DEC-01…` (§5), every subsystem (Parts II–VII), verification, performance, operations and the workspace (§29–§32), the task graph and gates (§33), risks and kill criteria (§34), open questions (§35).
2. **The invariant registry (Appendix C, later `registries/invariants.toml`)** — every load-bearing invariant `FOS-INV-nn` with its statement, its enforcement mechanism and its checker.
3. **The normative appendices** — the native ABI contract (A), the Linux ABI coverage tiers (B), the agent contract schemas (D).
4. **The subsystem's specification in `docs/spec/`** — written before its code (constraint C9; task `GOV.04` creates the template).

**Hard rule: no subsystem ships against an unenforced invariant.** A gate (G0–G5, plan §33.2) cannot pass while an invariant it depends on lacks a live checker.

**Hard rule: the simulator exists before the feature** (constraint C4). Nothing is implemented before it can run under `fos-lab` with fault injection and its oracles. The simulated block device exists before the first `fsync`; the simulated network before the first packet.

**Open questions are not yours to settle silently.** Plan §35 lists them with defaults. Questions marked **owner** are decided by the owner. For the rest, use the default and record that you did.

---

## The FrankenOS Engineering Doctrine (READ THIS BEFORE WRITING CODE)

These are the constitutional rules from plan §2.1. A violation is recorded in `docs/NEGATIVE_EVIDENCE.md`, whether the repair is a revert or a fix in place.

1. **Memory safety is structural (C1).** Workspace lint `unsafe_code = "forbid"`. `unsafe` lives only in the crates named in `registries/unsafe-crates.toml` (canonical bootstrap list in plan §32.1). No wildcard admission. The Frame facade and API, Nucleus, Graft, drivers and services forbid unsafe code. `fos-sys-mem` encapsulates volatile access, shared-memory protocols and DMA barriers. `fos-frame-unwind` is user-only. Admitted roots use `deny(unsafe_code)` with narrowly scoped `allow` sites. Every site has a ledger row: path, invariant relied on, evidence, safe or scalar fallback, no-claim boundary. An unledgered site fails the gate. C and C++ run only inside zones or at ledgered boundaries that carry an exit plan (plan §32.4).

2. **The dependency universe is closed and suite-first (C2).** Allowed without ceremony: `core`, `alloc`, `std`, the pinned nightly, and suite crates in `constellation.lock`. Any other crate needs an admission row. **Nothing from the Tokio ecosystem, anywhere, ever.** The kernel (`fos-frame-*`, `fos-nucleus-*`, `fos-graft-*`) admits **no** external crate at all.

3. **asupersync semantics everywhere (C3).** Every operation that performs I/O, blocks, takes a contended lock or consumes a budgeted resource takes a `Cx`. No detached task, thread or process: all work is owned by a region. Cancellation is a protocol (request, drain, finalize) with a bounded cleanup budget, never a silent drop.

4. **The simulator exists before the feature (C4).** See above.

5. **Status honesty is machinery (C5).** Claims carry evidence tags and live in `registries/claims.toml`. No performance measurement appears anywhere without a ledger row naming lane, fixture, incumbent, variance and commit. Design thresholds marked `[TARGET]` must identify the gate and comparison cell. They carry no measurement credit. Every gate has three states — passed, failed, **did not run** — and only the first is green.

6. **Correctness outranks speed (C6).** Every optimization carries an isomorphism note. Check deterministic results with sufficient resources, permitted outcomes under finite budgets and invariant preservation on every path (FOS-INV-20). A faster path that violates any of these is reverted and recorded with a do-not-retry predicate.

7. **Adaptivity is contracted (C7).** See the next section.

8. **Fail closed (C8).** Unknown input, unverifiable artifact, missing capability, exhausted budget or unreachable policy service yields a typed refusal and an audit record. Nothing proceeds on a best-effort guess.

9. **Spec first; no substitutes (C9).** Early code may implement a *subset* of the final abstraction. It may never ship a *different* abstraction "for now". **Prohibited by name:** a global kernel lock presented as interim; a single address-space lock in the virtual-memory system; synchronous-only I/O under the native ABI; ambient-authority shortcuts in native services; a non-durable mode reported as a benchmark result.

10. **The agent contract is mandatory (C10).** Every system interface is defined in the Nerve interface language and therefore has the standard envelope, exit codes, error taxonomy, dry-run mode and schema version (plan Appendix D). An interface without a contract test does not ship. Validate binding obligations independently of generated endpoints (FOS-INV-57, plan §§23.2 and 29.3.1). Keep the lifetime owner, memory compartment, execution manifest and effect authorization distinct.

11. **Reversible by default (C11).** Effects are classed R0 (read), R1 (reversible, or confined to the caller's region), R2 (compensable), R3 (irreversible or external). R1 is the cheap path; R3 needs policy.

12. **Compatibility never weakens native guarantees (C12).** Graft may emulate ambient authority *inside* a zone. No Linux interface may grant authority the zone does not hold.

13. **No ceremony (C13).** A process artifact exists only if running code or a release gate branches on it. A registry, ledger or certificate that nothing reads is removed, not maintained. Do not create status documents, plans or reports that no gate consumes.

14. **Licence and provenance (C14).** See the clean-room rule below.

### The placement rule (plan §5.3)

Nucleus holds mechanism and the kernel half of hot data paths. Anything with policy, protocol complexity, a storage format, or a `std` dependency runs as a service. Every placement of a data path is a measured decision with a named benchmark gate. Do not move code into the kernel to make a test pass, and do not move it out to avoid `no_std`.

### The dependency-edge rule (plan §32.1)

Kernel Frame crates depend only on `core`, `alloc` and each other. Nucleus consumes only the safe Frame interface. Graft uses `fos-nucleus-cap-api`, including its arena collections, and cannot name kernel internals. Drivers use the admitted user-side memory interfaces. Services may consume the SDK and locked suite crates. Only explicitly authorized hosts such as `blockd` link driver modules. Check plan §32.1 edges in Cargo metadata and expanded code.

---

## Clean-Room Rule for Linux Compatibility (plan §32.7)

FrankenOS reimplements the Linux system-call *interface*. It contains no Linux kernel code and no translation of it.

- **Do not read Linux kernel implementation source for any Graft, Nucleus or driver work.** Not to "check how Linux does it", not to resolve an ambiguity, not from memory of having read it. This binds AI agents exactly as it binds people.
- **Permitted sources of ABI facts:** published manual pages, POSIX and the System V ABI, architecture ABI supplements, C library documentation, the published behaviour of test suites, and observation of a running Linux system through probe programs and the trace recorder.
- **Every ABI fact carries its source** in `registries/linux_abi.toml`. Constant tables are generated from that registry, never written or pasted by hand.

- **Black-box layout probes** may use caller-owned sentinel buffers to record observable offsets and strides per architecture. Retain their traces. Keep Vessel boot references separate from Graft ABI sources (plan §32.7 and Appendix F).
- **When documentation is silent, probe real Linux and record the trace.** Behaviour is learned from the outside.
- Conformance suites under copyleft licences are fetched at test time and run as workloads. They are never vendored, linked or translated.
- Every row of `registries/linux_abi.toml` names a permitted source; `registry-check` rejects a row that does not. That is the machine-checked form of this rule.

If you believe you cannot do a task without breaking this rule, stop and say so.

---

## Adaptive-Decision Contract (decision records)

Every adaptive controller — scheduler placement, memory reclaim, readahead, I/O scheduling, cache sizing, polling, rollout stages — must declare its state space, its actions, its loss matrix, its calibration metric and a **deterministic conservative fallback**; must write an evidence record per decision (sampled on hot paths, plan §31.3); and must have a single off switch. Use the C6 comparison rule. A declared deadline can permit a timeout in one run and completion in another. A timeout cannot waive an authority, durability or safety check. Measure the real workload separately, including all timeouts, refusals and costs. A threshold with hysteresis is preferred whenever it meets the acceptance criteria. No adaptive controller ships without its fallback, and the lab replays the fallback bit-for-bit.

---

## Code Editing Discipline

### No Script-Based Changes
**NEVER** run a script that mass-edits code files. Brittle regex transforms create more problems than they solve. Make code changes manually (use parallel subagents for many simple changes; do subtle/complex changes methodically yourself).

### No File Proliferation
Revise existing files in place. **NEVER** create `schedV2.rs` / `vm_improved.rs` / `graft_enhanced.rs`. New files are reserved for genuinely new functionality; the bar is incredibly high.

### The plan is edited in place
`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` is one file. Revise it in place. Identifiers (`DEC-`, `FOS-INV-`, `UCR-`, `OQ-`, task ids) are never renumbered; additions take the next number. A changed decision records what was rejected and why.

---

## Backwards Compatibility

We are in early development with **no users**. Do things the **RIGHT** way with **NO TECH DEBT**. Never create compatibility shims or wrappers for deprecated APIs. Just fix the code directly. Two things are the exception and are versioned from their first byte: **durable on-disk formats** (Witness segments, the boot filesystem, the native filesystem format, Depot objects) and **the native ABI after each group freezes under DEC-54 (G2 core, G3 extensions)**.

The Linux ABI that Graft presents is not ours to change: there, compatibility is the whole point.

---

## Toolchain

- Rust 2024 edition. Pinned nightly (`rust-toolchain.toml`) — **required**: the kernel is built for the custom targets `x86_64-unknown-frankenos` and `aarch64-unknown-frankenos` with `-Zbuild-std`.
- `unsafe_code = "forbid"` at the workspace and `#![forbid(unsafe_code)]` at every ordinary crate root. `forbid` can never be lowered, so `unsafe` lives **only** in the separately named boundary crates described in Doctrine #1, each site with a `// SAFETY:` note and a ledger row.
- Cargo only. Heavy builds go through `rch`. The trusted build (kernel, loader, and every native service not listed in the C census of plan §32.4) uses the Rust toolchain and its bundled linker only: **no C compiler, no `cc` build script, no external assembler.** Assembly is written inside Frame with Rust's inline and global assembly.
- QEMU, TLA+ tooling, Lean, Kani, Miri, GenMC and herd7 are development tools. They never ship in an image.

---

## Mandatory Checks After Substantive Changes

> **Landing gate under construction.** Run `bash scripts/check.sh` for HEAD or `bash scripts/check.sh --staged` to preview the index. Both export the selected tree. Only a committed run can qualify for landing. The scaffold checks must report the outstanding G0 cells individually. Exit 1 means a failure and exit 2 means incomplete coverage. Recheck a saved report offline with the same tree selector and `--verify REPORT`. Development reports rely on the local runner's custody and carry no signature.

Once the landing script exists:

```bash
bash scripts/check.sh                   # the whole chain, including the non-Rust gates
```

or, piecemeal:

```bash
cargo fmt --all --check
rch exec -- cargo check --locked --workspace --all-targets
rch exec -- cargo clippy --locked --workspace --all-targets -- -D warnings
rch exec -- cargo test --locked --workspace
ubs --staged
```

If any check fails, fix root causes before handing off.

### Reading a gate — use the exit code, never a grep

**The gate script's exit code is the verdict.** Every gate script exits `0` only when every expected check executed and passed, and it checks target names and non-zero passed counts itself before returning. Read `$?`. Do not decide a gate is green by grepping its output, and do not treat the exit code of a bare build or test tool as a gate verdict.

**There are no pull requests and no hosted CI here.** The landing gate runs on an exported snapshot of your commit, keyed by its tree hash, so other agents' uncommitted edits in the shared checkout cannot change the result (plan §29.10). Run it before you push; a post-push job on the build host runs it again and records the verdict.

**Three states, not two:** *ran and passed*, *ran and failed*, and **did not run** — and only the first is green. A lane that was skipped, timed out, was refused by the build offloader, or reported zero tests **did not run**. A green verdict needs terminal output naming the target and a non-zero passed count. `ubs` on a file type it does not scan prints that nothing was checked and exits 0: that is "did not run", not a pass.

**Evidence is typed by embedding.** A result from `fos-lab` is `Simulated`, from the hosted plane `Hosted`, from QEMU or hardware `Native`. Never report one as another. A hardware claim needs a result from the hardware lane.

**Exact-tree proof.** A verdict counts only for the exact committed tree it ran against. A green run in a dirty tree is not a landing verdict.

---

## Testing Policy — the Verification Ladder (plan §29)

From cheapest to strongest. A higher rung never replaces a lower one, and weaker evidence never upgrades a stronger claim.

- **V0 Static.** Lints, the unsafe-ledger gate, the dependency-edge gate, `registry-check`.
- **V1 Unit and property tests.**
- **V2 Model differential.** Nucleus under `fos-lab` against the simple executable model `fos-reference`. A difference is either a defect or a registered divergence.
- **V3 Lab campaigns.** Whole-system simulation with virtual CPUs, virtual time, seeded scheduling, simulated devices and fault injection, with oracles for every invariant. Every failure is a crashpack that replays exactly. **An oracle counts only if it catches its seeded defect.**
- **V4 Formal models.** Require the proof manifest, named bounds, a failing negative control and current receipts. Use `fos-refine` to check recorded implementation histories. Pin Kani with its own driver and Miri with its supported toolchain. Miri coverage is limited to supported paths. Require separate architecture evidence for assembly, MMIO and hardware barriers, and bounded weak-memory checks across the full concurrent-site inventory (plan §29.7).
- **V5 Conformance.** Third-party suites against Graft, FrankenLibC, the network stack, the terminal and the runtimes, with pass lists that publish their denominators. A regression is a gate failure, never a list edit.
- **V6 Real execution.** QEMU on both architectures, judged by marker lines; the hardware-in-the-loop lane.
- **V7 Corpora and dogfooding.**

A fix for a concurrency defect is accepted only with its crashpack turned into a regression scenario and an old-red, new-green record. A flaky test is a defect in the simulator or in the code; it is fixed, never retried.

### Performance claims (plan §30)

Every performance claim needs an incumbent configured the way its own experts would, the same hardware, the same durability, at least six independent ABBA blocks with preregistered stopping and uncertainty rules, a variance gate, a ratio with an interval, and a ledger row. Scaling shape is checked before magnitude. Abandoned optimizations are recorded with a do-not-retry predicate. Identify unmeasured engineering thresholds as `[TARGET]` under C5.

---

## Agent Ergonomics Requirements

FrankenOS is meant to be the first operating system built for agents, so its own tools are held to the contract they define (plan §23.3, Appendix D): one envelope, a fixed exit-code dictionary, teaching errors (what happened, why, what to run next), dry-run, idempotency keys, explicit counts and truncation markers, deterministic output, schema versions, and the epistemic states that stop "absent" being read as "nothing happened". Robot mode never mixes human decoration into machine output. The system's own state is queryable in SQL through Atlas. Dogfood it.

---

## Session Completion ("Landing the Plane")

Before finishing a work session you MUST:
1. File beads issues for remaining work (anything needing follow-up).
2. Run quality gates (if code changed) — tests, clippy, fmt, `ubs`. If a gate does not exist yet or did not run, say so.
3. Update issue status — close finished work with cited evidence, update in-progress.
4. Export the beads JSONL for exactly the records you changed and stage `.beads/` with the code.
5. Hand off — summarize what changed, gates run + results, remaining risks/gaps, concrete next steps.

Commit and push only when the owner asks.

---

## MCP Agent Mail — Multi-Agent Coordination

A mail-like layer for agents to coordinate via MCP tools/resources: identities, inbox/outbox, searchable threads, advisory file reservations with human-auditable Git artifacts.

- **Register identity:** `ensure_project(project_key=<abs-path>)` → `register_agent(project_key, program, model)`.
- **Reserve files before editing:** `file_reservation_paths(project_key, agent_name, ["crates/nucleus/**"], ttl_seconds=3600, exclusive=true, reason="br-###")`.
- **Communicate with threads:** `send_message(..., thread_id="br-###")`, `fetch_inbox`, `acknowledge_message`.
- **Prefer macros:** `macro_start_session`, `macro_prepare_thread`, `macro_file_reservation_cycle`, `macro_contact_handshake`.
- Common pitfalls: `"from_agent not registered"` → `register_agent` in the right `project_key` first; `"FILE_RESERVATION_CONFLICT"` → adjust patterns / wait / use non-exclusive.

Never restart, stop, "repair" or kill the mail service or its processes. If it misbehaves, report it.

---

## Beads (br) — Dependency-Aware Issue Tracking

The local [beads_rust](https://github.com/Dicklesworthstone/beads_rust) queue spans the implementation gates. Confirm `br where` points inside this checkout. Use the existing subsystem IDs and preserve them as `GOV.08` completes the graph. Issues live in `.beads/` and are tracked in git. **`br` is non-invasive — it NEVER runs git.**

```bash
br ready                 # issues ready to work (no blockers)
br list --status=open
br show <id>             # full detail with dependencies
br create --title="..." --type=task|bug|feature|epic --priority=2   # 0=critical..4=backlog (NUMBERS)
br update <id> --status=in_progress
br close <id> [<id2> ...] [--reason "..."]
br dep add <issue> <depends-on>
br sync --flush-only     # export to JSONL at session completion, then stage .beads/
```

Conventions: use the bead ID as the Agent-Mail `thread_id` and prefix subjects with it; put the issue ID in the file-reservation `reason`; include it in commit messages. Beads map to the plan's workstreams (`GOV`, `LAB`, `FRM`, `NUC`, `DRV`, `STO`, `GFT`, `LBC`, `RTM`, `NET`, `STA`, `SEC`, `AGT`, `UIX`, `RUN`, `VMM`, `HST`, `REL`) and gates (G0–G5) from §33. An upstream change request is a bead in the *upstream* project's tracker, linked from the FrankenOS bead that consumes it.

---

## bv — Graph-Aware Triage

`bv` computes PageRank/betweenness/critical-path/cycles over `.beads/`. **Use ONLY `--robot-*` flags — bare `bv` launches a blocking TUI.** Start with `bv --robot-triage` (counts + top picks + quick wins + blockers). `bv --robot-plan` for parallel tracks; `bv --robot-insights` for full metrics (check `.Cycles` — must be empty).

---

## UBS — Ultimate Bug Scanner

`ubs <changed-files>` before every commit. Exit 0 = safe; exit >0 = fix & re-run.

```bash
ubs file.rs file2.rs                    # specific files (< 1s)
ubs $(git diff --name-only --cached)    # staged files — before commit
ubs --only=rust,toml crates/            # language filter
```
Parse `file:line:col` → location, 💡 → suggested fix. Fix root cause, not symptom. Critical (always fix): memory safety, UB, data races. Important: unwrap panics, resource leaks, overflow. In kernel crates a panic is not a style issue: a panic in core code is a machine reset (plan §7.9).

---

## RCH — Remote Compilation Helper

RCH offloads `cargo build/test/clippy` to remote workers to avoid local compilation storms. Usually transparent through the Claude Code hook. Manual: `rch exec -- cargo build --release`. Health: `rch doctor`, `rch status`. **Codex/GPT users:** no auto-hook — manually `rch exec -- <cmd>` for heavy builds.

A refusal by the offloader, an assignment without a terminal result, or a silent fallback means the subject command **did not run**. That is never a pass and never a product failure; report it as did-not-run and retry. Never delete a build target directory to free space; report disk pressure instead.

---

## ast-grep vs ripgrep vs warp_grep

- **`ast-grep`** when structure matters (policy checks, finding every call shape): `ast-grep run -l Rust -p '$X.unwrap()'`.
- **`ripgrep`** for raw text/literal hunts and pre-filtering.
- **`mcp__morph-mcp__warp_grep`** for exploratory "how does X work?" questions across a suite project. Don't use it to find a known symbol (use `rg`); don't use `rg` to understand architecture.

---

## cass — Cross-Agent Session Search

`cass` indexes prior agent conversations so we can reuse solved problems. **Never run bare `cass` (TUI)** — always `--robot` or `--json`.

```bash
cass search "region close quiescence oracle" --robot --limit 5
cass view /path/to/session.jsonl -n 42 --json
```
stdout is data-only, stderr diagnostics, exit 0 = success. The session data it indexes is never to be deleted, moved or modified.

---

## Note for Codex/GPT agents — unexpected working-tree changes

If `git status` shows edits you did not make (in `Cargo.toml`, `crates/**/*.rs`, etc.), those are from the **other agents working on this project concurrently** — a normal, frequent occurrence. **NEVER** stash, revert, or overwrite another agent's work. Treat those changes exactly as if you made them yourself. Do not stop to ask about them.

---

## Note on Built-in TODO Functionality

If I explicitly ask you to use your built-in TODO functionality, do so without complaining that you need to use beads. Always comply with such orders.

For any web requests you must make with curl or otherwise, identify yourself honestly: use a User-Agent that names this project, e.g. "frankenos-agent (+https://github.com/Dicklesworthstone/frankenos)". Never borrow another product's or company's crawler or client User-Agent, and never spoof a client to get past a block.
