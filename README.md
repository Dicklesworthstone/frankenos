# frankenos

<div align="center">

[![License: MIT + Rider](https://img.shields.io/badge/License-MIT_+_OpenAI/Anthropic_Rider-blue.svg)](./LICENSE)
[![Rust Edition](https://img.shields.io/badge/Rust-2024_Edition-orange.svg)](https://doc.rust-lang.org/edition-guide/rust-2024/)
[![toolchain: nightly](https://img.shields.io/badge/toolchain-nightly-purple.svg)](./rust-toolchain.toml)
[![unsafe: ledgered boundary crates only (design rule)](https://img.shields.io/badge/unsafe-ledgered_boundary_crates_only-informational.svg)](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md)
[![deps: closed universe](https://img.shields.io/badge/deps-closed_universe-black.svg)](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md)
[![QEMU: x86_64 and aarch64](https://img.shields.io/badge/QEMU-x86__64_%C2%B7_aarch64-blue.svg)](#what-boots-today)

**A new operating system in memory-safe Rust: a new kernel, a capability-native service plane built on asupersync and FrankenSQLite, unmodified Linux applications running inside confined zones, and AI agents as first-class principals. FrankenOS is where the whole FrankenSuite comes together.**

</div>

> **[Boot the guest console](#boot-the-guest-console)** · [What boots today](#what-boots-today) · [Run a lab experiment](#run-the-first-lab-experiment) · [Comprehensive plan](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) · [Agent rules](./AGENTS.md)

## What boots today

FrankenOS boots its own Rust kernel under QEMU on **x86_64 and aarch64**. UEFI hands off to the kernel, two workers take turns on timer interrupts, and a program enters user mode. On the way out, the kernel checks that the program's handles are stale and the parent recovered its unused budget.

The [guest console](#boot-the-guest-console) lets you run a program, replace a service and follow the effects through the journal in one boot. Three separate tests cover more of the system.

* **Run a Linux program without a Linux kernel.** The [disk test](./scripts/test_rel01_e2e.py) loads an ordinary [static Linux executable](./crates/frame/fos-boot/examples/linux_hello.rs) from ext4. It reads its own file, starts children, talks over pipes, sleeps while another process computes and transfers 300,000 bytes to a local TCP peer. The [development boot policy](./docs/spec/boot.md#a-pinned-linux-program-on-the-data-volume) requires an authorized slot that pins the program and its arguments.
* **Watch a service get a new lifetime.** In the [supervised boot test](./scripts/test_frm02_e2e.py), the guest stops the first instance at a yield, closes its region and waits before granting a fresh region to the replacement. Both architectures have produced the sequence `start → ready → fault → closed → grant → restart → ready → stop`.
* **Check both ends of a network request.** The [network test](./scripts/test_guest_nic_tcp_http.py) boots a guest, checks a TCP echo and serves a fresh response to `GET /os-release`. The host checks the request and the guest reports the response digest. A second boot checks refusal on a closed port.

These are development observations on virtual hardware. The default boot still runs a fixed program. The independent test workloads do not establish a general-purpose Linux environment, production signing, bare-metal support or a passed release gate. See [status](#status) for the scope of the kernel and QEMU tests.

## Boot the guest console

On a development machine with QEMU, EDK2, Python 3.11+, OpenSSL, the [authorized development root](./docs/spec/boot.md#a-pinned-linux-program-on-the-data-volume) and trusted builds in `$out`, run either command from the repository root. The public fixture only permits validation.

```sh
python3 -IB scripts/guest_console.py --artifacts "$out" --arch x86_64
python3 -IB scripts/guest_console.py --artifacts "$out" --arch aarch64 --tour
```

Both architectures support both modes. Without `--tour`, type commands at `fos>`. The host edits lines and colours the output. The [shell](./crates/tools/fos-sh/examples/guest.rs) runs inside the VM. A single pinned, static Linux executable supplies the shell, applications and workers. Each launch starts a new process under Graft.

| Type one command at a time | What to watch |
|---|---|
| `run primes 10000`, `run file` | One child counts 1,229 primes. Another reads its own executable on ext4 and totals the bytes. |
| `start`, `ping 42`, `restart`, `ping 42` | The service answers over pipes. The shell kills and waits for the first PID before accepting a reply from its replacement. |
| `tree`, `inspect` | Two more workers form a pipeline. Compare their reservations with the session budget, tool grants and Warden allowances from guest procfs. |
| `cancel`, `ping 7`, `stop`, `inspect` | The shell waits for both pipeline children and releases their 8,192 bytes of worker buffers. The service still answers until you stop it. Filesystem operations already spent stay charged. |
| `witness`, `atlas 2`, `witness atlas_query` | Find six directory checkpoints, ask what was visible at sequence 2, then find the query itself in the journal. |
| `quit` | Drain any remaining jobs and check the kernel's exit and resource-return markers. |

The [tour](./scripts/guest_console.py) drives the same prompt with a fresh numeric challenge. It checks both child results, PIDs and wait statuses, budget changes, Atlas replay and all seven Witness records against the disk. It also checks that the judge rejects damaged observations. The final line points to a private scratch directory with `report.json`, `console.log` and `serial.log`. Keep that directory private because the image builder also uses it for development signing material. A missing prerequisite exits 2, and so does a guest that is not ready in time. On a busy machine give it longer with `--timeout SECONDS`.

`--history-tour 0`, `45` or `441` starts on a journal that already has that many records. It asks Atlas about each side of the oldest record it still knows, restarts, asks again and compares every answer with the records on the disk. Atlas refuses a time whose records are gone and says which ones it can still answer for.

The job owns a fixed two-stage pipeline. Its reservations count application buffers. The kernel accounts for pages separately. Witness records the actual filesystem checkpoints and the Atlas query. The wait results establish which processes exited. This [bounded interface](./docs/spec/shell.md) exposes the guest's scoped Atlas view, with no arbitrary SQL or host command execution.

<details>
<summary>Build the three inputs for one architecture</summary>

Use a fresh output directory and the pinned nightly with Rust sources and the matching musl target on the build worker. The macOS host build also needs cargo-zigbuild on the worker. Repeat the two guest builds with `arch=aarch64` for the other guest.

```sh
out=$(mktemp -d "${BIG_SCRATCH:-${TMPDIR:-/tmp}}/fos-console.XXXXXXXX")
host=$(rustc -vV | awk '/^host:/{print $2}')
case "$host" in *-apple-darwin) build=zigbuild ;; *) build=build ;; esac
CARGO_TARGET_DIR="$out/target-rel01" rch exec --require-remote -- cargo "$build" \
  --manifest-path crates/tools/fos-image/Cargo.toml --locked --offline --bin fos-image \
  --target "$host" --config unstable.build-dir-new-layout=false

arch=x86_64
CARGO_TARGET_DIR="$out/target-frame-$arch" rch exec --require-remote -- cargo build \
  --manifest-path crates/frame/fos-boot/Cargo.toml --target "$arch-unknown-uefi" \
  --release -j 1 -Zbuild-std=core,alloc,compiler_builtins \
  -Zbuild-std-features=compiler-builtins-mem --config unstable.build-dir-new-layout=false

target="$arch-unknown-linux-musl"
CARGO_TARGET_DIR="$out/target-guest-$arch" rch exec --require-remote -- cargo build \
  --manifest-path crates/tools/fos-sh/Cargo.toml --locked --offline --example guest \
  --target "$target" --release -j 1 --config "target.$target.linker=\"rust-lld\"" \
  --config 'profile.release.strip=true' --config unstable.build-dir-new-layout=false \
  --config "target.$target.rustflags=[\"-Crelocation-model=static\",\"-Clink-arg=--image-base=0x400000\"]"
```

If the builds already live elsewhere, replace `--artifacts "$out"` with `--bin /path/to/fos-image --efi /path/to/fos-boot.efi --program /path/to/guest`. Supply only trusted inputs for this development machine and guest architecture.

</details>

> **How to read this.** The product tour below describes the target system. Its commands illustrate intended interfaces. G3 is the v1.0 target. G4 and G5 take it further. Performance remains unmeasured. All design thresholds below are `[TARGET]` values tied to the qualification cells in the plan.

---

## TL;DR

**The problem.** A coding agent needs enough authority to install packages, run unfamiliar code and build a project. Handing it a developer's whole account also gives downloaded code a chance to read credentials or publish changes. Killing the parent process tells you little about a delegated operation, a file being renamed or a push whose reply never arrived.

**The goal.** Give an agent root in its own zone. Bound what it can spend, prove where its authority went, reverse everything reversible and run the Linux tools it already knows. Enforce those guarantees from a memory-safe kernel through the services that act on the agent's behalf.

| | FrankenOS |
|---|---|
| Memory safety | The kernel above **Frame**, Graft, SSH, TLS, the filesystem and the network stack use safe Rust. The [canonical allowlist](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#321-repository-layout-and-the-crate-map) admits specific boundary crates. `fos-sys-mem` handles MMIO, DMA, shared rings and guest memory. `fos-frame-unwind` serves user programs only. Every site needs a ledger entry. |
| Lifetimes | Regions, obligations, budgets and cancellation are **kernel objects**. When close completes, no child, thread, guest running on the job's authority, outstanding operation, handle or mapping survives in that region. |
| Authority | Capabilities determine what a principal may do. A capability context (`Cx`) carries its budget, deadline, labels and delegation chain across calls. |
| Linux software | **Graft** runs unmodified binaries in confined zones. The same command gets [automatic microVM fallback](#automatic-microvm-fallback) through **Vessel** when it needs a real Linux kernel. |
| C code | Zones contain legacy applications. FrankenLibC replaces the image's libc as each binary qualifies. The trusted build tracks every temporary C or C++ dependency and its removal plan. |
| Policy | **Warden** decides effects such as publishing a branch. A broker records durable intent before dispatch, spends one permit and records the outcome. A lost reply triggers recovery. |
| State | **Witness** records what happened in append-only, hash-linked streams. **Atlas** lets you query any retained point in that history, capture live observations and subscribe to changes. |
| Agents | Kernel principals with budgets, mailboxes, enforced file leases and a workspace branch each. One interface definition yields an IPC interface, an MCP tool and a CLI command with one contract. |
| Decision memory | [Eidetic Engine](#pick-up-where-another-agent-left-off) remembers why a fix was rejected, links the original evidence and alerts the next agent when the reason changes. |
| Undo | [Undo an entire session](#complete-session-undo). Restore everything reversible to a checkpoint, run compensations across services and list irreversible effects by name. |
| Audit | [Prove what an agent did and did not do](#proof-of-use-and-non-use). Signed certificates can show that a build read its source and never touched the signing keys. |
| Terminal | [FrankenTerm](#take-over-a-live-terminal) keeps jobs alive across disconnects. Agents can follow the exact failing operation and tell whether input reached the terminal. |
| Experiments | [Run two fixes from the same checkpoint](#try-two-fixes-without-acting-twice), compare where their executions diverged and promote the verified result. |
| Missions | [Delegate a result](#four-moonshots-for-agent-work) with a spending limit, forbidden actions and independent checks. Continue on another machine after a failure. |
| Worker pool | [Turn spare machines into one computer](#one-computer-from-spare-machines). Pair them over Tailscale. RCH and RABS split eligible work, recover from sleeping workers and bring the job home when necessary. |
| Hardware | Built for many cores and NVMe: no global kernel lock, per-core data paths, completion-based I/O, polled user-space drivers. |
| Verification | A deterministic simulator replays failures from the seed and schedule. An independent reference model checks intermediate states as well as final answers. |
| Dependencies | The pinned toolchain, `core`, `alloc`, `std` where available, and locked suite crates form the default set. Other crates require explicit admission. The kernel admits no external crate, and Tokio is excluded everywhere. |

---

## A day on FrankenOS

```console
$ fos zone create dev --image debian:stable     # an ordinary container image
$ fos zone exec dev -- apt install build-essential
$ fos zone exec dev -- cargo build --release    # unmodified Linux binaries, through Graft

$ fos swarm start --repo https://example.org/project.git --agents 12 --budget team-day
# Each agent gets a zone, a workspace branch, a mailbox and a slice of the budget.

$ fos situation                                  # recorded state and timestamped live observations
$ fos memory why mem_17                          # evidence for a decision and what would change it
$ fos memory ask "Can we enable it?"            # cited answer, conflicting evidence or uncertainty
$ fos memory compare mem_17 --against current   # which premises still hold
$ fos atlas query "select id, resource, consumed from budgets order by consumed desc, id limit 10"

$ fos approve list                               # effects waiting for a human
$ fos session explain 7f3a                       # why the session is waiting
$ fos session replay 7f3a                        # walk its journal in order
$ fos audit session 7f3a                         # signed use and non-use certificates

$ fos session fork 7f3a --at build-42 --patch a  # first isolated attempt
$ fos session fork 7f3a --at build-42 --patch b  # second isolated attempt
$ fos session compare attempt-a attempt-b         # first divergent events and resulting trees
$ fos inspect comparison-42                       # open the same evidence in another view

$ fos mission plan migration.fos                  # compare routes and missing requirements
$ fos mission start plan-42                       # run under current authority and budget
$ fos mission show m42                            # see evidence, costs and unresolved actions
$ fos mission move m42 --to workstation           # resume from a verified checkpoint
$ fos mission verify m42                          # check the published tree and action history

$ fos session undo 7f3a --dry-run                # inspect restorations and compensations
$ fos session undo 7f3a                          # reverse everything reversible and account for the rest
$ fos swarm stop                                 # drain the swarm and reclaim its resources
```

The commands are illustrative of the design. Their exact arguments are fixed by the interface definitions when those are written (plan §23).

Consider an agent running `npm install` on an unfamiliar dependency tree. The install scripts can be root in a disposable execution zone. They cannot see the agent harness's memory, control sockets, tools or standing grants. The registry broker sends a scoped request to an isolated handler inside `secretd`. Only that handler applies the protected token to the approved upstream connection. Test redirects, reflected credentials and crash logs. Discard the private branch and scratch space. Retain the audit evidence of transfers, credential use and costs.

### Complete session undo

Choose a checkpoint and `fos session undo` follows the work through child agents and services. The dry run and the result use the same inventory. Each effect has its own test for successful reversal.

| What the session did | What undo does |
|---|---|
| Rewrote local Git history, deleted files or installed packages in a private image | Restore the affected branches, including `.git`, bit for bit. Check the branch and expected head first so a concurrent writer's work survives. |
| Promoted changes to a shared base or changed system configuration | Run recorded compensations in reverse dependency order. Check the original receipt and mutation generation before each step. Pass the new generation from that step to the next inverse on the same object. Resume after a crash without applying the same compensation twice. |
| Published a package or pushed a public branch | Identify the irreversible publication, destination and payload digest. |
| Sent a request to an approved model provider | Keep the disclosure and actual spend in the account even if all local files were restored. |

The distinction matters even for an operation classified R1. A private edit is reversible. A permitted disclosure to a declared destination can also be R1. Restoring a file cannot recall that disclosure. If someone changed B to C and back to B, restoring A by comparing only the value would overwrite their decision. Undo stops on that conflict and preserves a pre-undo safety snapshot. Unresolved, conflicted or withheld items remain distinct in the result. [Session and undo contract, §23.6](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#236-principals-and-sessions)

A job can finish closing while its files are still being saved. The system reserves space and a surviving owner for the frozen branch before accepting work. `FrozenPendingDurability` means the idea is preserved in memory and sealing can resume. Only `DurableSnapshot` can back a checkpoint, handoff or completed undo. A failed seal stays visible under the same ID.

### Proof of use and non-use

A build had permission to read a signing-key directory. **Did it actually read it?** `fos audit` can prove that it did not. The kernel keeps use counters and first-use records even when detailed tracing is off. The audit follows delegated work, duplicated handles and aliases. The host signs the exact claim, interval, mediation level and evidence together with the corresponding Witness sequence and chain hash.

`fos verify --proof` checks compact evidence against a signed Witness root. A Merkle mountain range can show that a record belongs to the log. Proving non-use also requires complete observation of the relevant authority throughout the interval. Signed session summaries preserve that distinction after compaction.

The verifier checks coverage as well as the signature. A gap in one interval makes that claim `Unknown`. Other fully covered claims can still be proved. An empty SQL result or a record hidden from the caller cannot prove non-use. [Audit and forensics, §22.12](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2212-audit-and-forensics)

### Try two fixes without acting twice

A build stalls after a dependency change. Give two agents the same checkpoint and let each try a patch. Each gets a private workspace, a new identity and a share of the remaining budget. Both can run real builds. Neither can call a live provider, push a branch or reuse an approval. The replay broker matches each recorded observation to its request and causal history. A missing input stops that path and tells the agent what it needs.

`fos session compare` shows the earliest differences, including simultaneous ones, alongside changes in files, test results, denied actions and cost. Independent work finishing in a different order should produce no false difference. The live merge queue rechecks the chosen tree under current policy. If the target moves, it tests the new combination before publishing the workspace and Git refs together. [Session forks and promotion, §23.8](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#238-workspaces)

**Four native experiments.** The replay profile gives four cargo, pytest or npm experiments the same virtual clock, stable process IDs, directory order and test randomness. It keeps live credentials and network access outside the experiment. If an unobserved race or hardware input might explain a difference, the comparison identifies that uncertainty. A test seed can never supply live security keys.

### Follow one failure across four views

With `fos inspect`, select the failing test in FrankenTUI and follow its dependency chain through a process, a service and a storage queue. Open the same selection in an accessible fmd document, scrub through time in a franken_threed scene, or give an agent the typed graph through Nerve. Each view distinguishes observed, inferred and simulated events. A reader without access to a subtree should see no change in counts, page boundaries or layout when it grows. Revoking access also invalidates pending redraws. [Live inspection, §25.7](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#257-native-3d-renderer)

A terminal restart restores both screens, parser state and cursor from a verified checkpoint and the exact sequence of later bytes and resizes. It suppresses repeated side effects. A gap stays visible until the state is known again. The tests interrupt UTF-8 characters and control sequences mid-byte stream.

## Take over a live terminal

**Which of my agents needs me?** Imagine twelve builds running. A test failed and scrolled away. Another job is waiting on a lease. A third printed a convincing green “PASSED” before it crashed. The [FrankenTerm mux](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#247-frankenterm-as-the-system-multiplexer) should take you straight to the job that needs a decision, with its last verified result and the evidence behind it.

| Planned command | What you get |
|---|---|
| `fos mux list --attention --limit 5` | Group repeated symptoms by cause. Show a blocked job, the lease it needs and who can release it |
| `fos pane observe p7 --since handoff --budget-bytes 4096` | The changes since handoff, a bounded excerpt on request, explicit gaps and a cursor for what happens next |
| `fos pane why p7` | Follow the compiler error to the exact RABS attempt, file revision and prior decision in Eidetic Engine |
| `fos pane await p7 --after c8 --until job.settled` | Wake on a job receipt. A fake success message cannot satisfy this condition |
| `fos pane rehearse p7 --span s3 --dry-run` | Preview a private rerun from verified inputs. If only a transcript survives, say what is missing |
| `fos pane compare p7 --span s3 --attempt a9` | Compare the attempts, find the first changed observation and check the result before proposing a fix |

**One job, many views.** Start on the console, leave SSH, reattach from a browser or check progress from a phone. Keep your own focus, zoom and scroll position. The current controller sets the terminal size. Use the keyboard or a screen reader to jump from a task to the first failing interval and back. Watching from a small screen cannot shrink the editor on another machine. A slow viewer gets a fresh frame while the job keeps running. A native task pane can follow a remote build that has no terminal at all.

**One keyboard at a time.** A human can take control from an agent. The system fences the old writer and checks the current job, terminal settings and pane generation before accepting input. A lost paste reply may mean no bytes, a precise prefix, all bytes or an unknown amount reached the terminal. Query the original operation. Never guess by pressing Enter or resending. A partial paste blocks further automation until the pending line is reconciled. Even a full write needs separate evidence of command success. For a group action, inspect each target's result.

**Keep the right things alive.** A session guardian holds the pseudo-terminal while FrankenTerm manages panes and attachments. A renderer crash can leave the job running. Restore both screens, cursor and modes, scroll regions and the parser's unfinished input from one versioned checkpoint, then replay the exact suffix. Test a crash halfway through a character or escape sequence. After machine loss, the screen is history until the system verifies a surviving job or starts an authorized replacement. A new agent receives the work and granted references. Taking over a task never silently grants the old shell's permissions.

**Choose what others can see.** Give a colleague one read-only interval, attach it to a task, or open it in an accessible document. Search, thumbnails and notifications use the same access rules. Private entry cuts off recording and sharing before sensitive input. Terminal content cannot grant approval. A quiet pane with missing telemetry has unknown status.

Existing workflows keep `tmux` and `screen`. The native `ft` client, `fos pane`, `fos mux`, MCP and the SDK use [one versioned contract](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#d14-frankenterm-mux-and-pane-contract). Test `ft robot state`, `dom`, `send`, `wait-for` and `await` against pinned upstream behavior and publish incompatible cases.

## Pick up where another agent left off

**Why did we disable that optimization?** Three agents say it broke a test. [Eidetic Engine](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2311-eidetic-engine) follows all three reports back to one failing run. The old compiler is gone. On the next `fos situation`, the successor sees the open task, the original failure and the changed compiler, with a link to the smallest check that could settle the question.

| What you do | What FrankenOS should show |
|---|---|
| Open the affected file or select a failing test | The decision, alternatives, evidence and rollback condition. A rename can preserve a verified link. An ambiguous match asks for review |
| Ask `fos memory why mem_17` | Which sources support it, which disagree, and what conclusion changes if you remove the one original experiment |
| Ask `fos memory ask "Can we enable it?"` | A cited answer for the old configuration and an explicit gap for today's tree. Follow a citation to the exact passage or run |
| Check the proof | See a matching result, join an eligible check already running or inspect what needs rerunning. A changed dirty file, target, toolchain or missing terminal result can disqualify a match |
| Try two fixes, undo one and hand off the other | Keep each branch's notes private. Publish just the reviewed lesson. The next agent receives the decision and its limits even if it uses a different harness |

**Use it where you work.** `memoryd` serves the same answers through Nerve, MCP, `fos memory` and a first-party `ee` command. The `ee` client preserves its versioned wire format at the edge, while native calls use the common OS envelope and exit codes. A shell can explain a failure, Pi can resume an interrupted task, and an application can attach a decision to a file, service or document. A watch reports a changed premise with the original evidence. It cannot run commands. Automatic orientation shows approved context only. An explicit read labels foreign text with its source. At G4 the terminal, accessible desktop, fmd document and 3D inspector follow the same references. At G5 the decision travels with a portable mission.

**Keep control of what sticks.** Working notes expire with their session unless checkpointed. Choose which events can become durable observations, reviewed claims, playbook rules or signed skills. Preview imports and their omissions. Scope search to the current workspace by default. Shared results need separate grants, including for metadata, bodies and embeddings. Pool workers receive only declared inputs. Withdrawing a source invalidates dependent answers and cached context. Blocking future intake is a separate choice that survives restore. The system reports any retained audit evidence, offline copies and disclosures it cannot undo.

**Verify the answer.** Witness records a revision and Depot holds its encrypted body. Atlas and search indexes can rebuild. A pack fits an exact byte budget and reports missing, stale or omitted evidence. Check permissions before ranking and again at delivery. Verify the complete reconstructed answer when applying a delta. Replaying a captured reply, recomputing it from frozen inputs and looking it up today are three different operations.
 The same rule covers all search clients. Restrict statistics, candidate selection, reranking and caches to the caller's readable corpus. Insert a higher-scoring document with the same label in a directory the caller cannot read. Scores, ranks, counts, suggestions and continuation tokens must stay unchanged.

**Advice stays advisory.** A memory can warn about a command, suggest a check or explain a past repair. It cannot authorize or suppress a command, sign off a mission or count one worker's result as two independent runs. A successful query can still contain stale evidence. [Memory interface and examples, D.13](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#d13-eidetic-engine-contract)

## Four moonshots for agent work

Suppose a library changes its public API. You want a hundred agents to migrate private repositories. You want outside expertise, but the provider must never learn which repositories you maintain, which fixes passed or even whether you used its advice. You start on a laptop and want the job to finish on a many-core workstation if the laptop disappears.

These are [design targets](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2320-four-moonshots-for-agent-work). Each must work independently, and the combined workflow has to preserve the same budget, permissions and audit history.

### 1. Give the system a result to achieve

Tell FrankenOS which paths may change, which public behavior must survive, which tests must pass and where data may go. `fos mission plan` searches a bounded set of reviewed operations. It can show a local route, explain why a cloud build is forbidden, or identify a missing input. If it runs out of search budget, it says the answer is unknown.

A plan grants no authority. Each step still goes through the normal checks. A separate verifier runs protected tests against the exact result and checks the history for forbidden actions, including writes later undone. An agent cannot pass by editing its own tests or claiming success. [Mission methods and recovery, Appendix D.11](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#d11-mission-contract-and-recovery)

**Run the alternatives together.** `fos session speculate` starts with four isolated worlds and targets a hundred. Freeze inputs across mounts, disable live egress, reserve each branch's maximum cost and test the cheapest predicates first. The verifier can observe open-ended edits independently. Quiesce every writer before signing the exact candidate. If the live destination changes before promotion, check again. Losing branches release resources as work retires. A budget-limited search returns its partial evidence and resume point.

### 2. Get outside help without exposing private outcomes

An independent public job asks a model to develop migration strategies using public releases and examples. It seals the complete kit locally and closes before any private repository enters the job. Private agents then specialize the advice, test it and propose their own fixes locally. The kit stays untrusted. Ordinary agents can use declared model providers. A private mission rules out even those providers if local inference runs out of memory. An absent dependency, failed test or request to try again cannot trigger outside contact.

Start with declarative syntax-tree rewrites at G4. Add local generative strategies at G5. Private imports have separate storage, quota and collection so private activity cannot keep a public object alive. A typed **membrane** lets a disposable child inspect untrusted content. Only a registered verifier can release a bounded result to a clean parent. Counts, errors and identifiers can leak information too.

The test gives the same kit to three repositories. Two require opposite changes and one has no valid fix. The private results must differ while the public observer sees the same sequence of messages, including future requests, retries and telemetry. The guarantee covers specified mediated channels. Physical side channels and a person's choice to disclose information remain separate risks. A single-host policy also forbids moving the job.

### 3. Compute the common part once

A hundred candidate branches often have the same source files, compiler inputs and prompt prefixes. Inside one authorized group, scan identical immutable content once, combine matching builds already in flight and reuse immutable local model state until the branches diverge. Keep each agent's private suffix, random choices, output, deadline and cancellation separate. Clean verification always runs independently.

Build shared artifacts at the same virtual `/build` path with normalized timestamps. Each late joiner covers the entire remaining maximum before sharing. Split each quantum once and refund unused reservations. A cancellation cannot strand the remaining participants.

The [hardware experiment](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#304-machines-and-environments) compares 1, 8, 32 and 100 branches at several levels of overlap. It measures NVMe traffic, memory, actual computations, interactive latency and joules per verified task. At 90% overlap the target is at least a twofold reduction in the selected physical work counter against independent runs. One branch is the control. Each multi-branch test also measures the cost of sharing when nothing overlaps. A competitive win requires beating tuned Linux on the preselected throughput or energy metric while preserving the other metric and interactive latency. No speedup has been measured.

**A shared prompt with private continuations.** [Local inference, §27.2](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#272-inferd) partitions work by confidentiality, clearance and authority before looking for a match. A Merkle chain binds structured roles and token boundaries. Shared attention caches require identical, authorized prefix data and provenance. Each agent keeps its own integrity, taint, private cache pages and output. Mixing distinct suffix labels requires independent isolation tests. On each qualified hardware and kernel combination, a fixed reduction order must reproduce isolated tokens and scores bit for bit across batch sizes and page layouts. A move to different arithmetic needs its own accuracy checks. Retired pages, including GPU scratch, require a verified scrub after device access ends. With 100 agents and an 80% common prefix the target is 5–10× faster first tokens against uncached runs. The competitive test includes Linux with a warm prefix cache.

### 4. Finish after losing a machine

`fos mission move` transfers verified work through ATP and reconstructs the next step under fresh local permissions, even across aarch64 and x86_64. Three admitted hosts keep an ordered record of who may commit. A disconnected worker can spend only its existing private allocation. It cannot give itself another budget or publish a competing result.

If a provider may already have accepted a request, the successor keeps the original operation ID and holds the outstanding charge. Independent work continues. An effect without a safe handoff waits for reconciliation. The test pauses a sender across takeover, drops a reply and brings back the old host. It requires one committed history and no duplicate external action. Losing a majority suspends new shared commitments.

**If the laptop disappears**, the destination determines what can move. A broker can take over a write when the destination atomically rejects stale authority. Metered stateless work can continue on a fresh quorum allocation while the disconnected allocation remains held. Unfenced irreversible actions stay with their original broker until reconciled. Witness preserves the consensus events across log repair. A clock outside its uncertainty bound cannot authorize new work.

[The qualification plan](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2320-four-moonshots-for-agent-work) pairs each capability with a bounded model, a failure scenario, an independent check and a comparison against existing tools. The first three build on local services. Only cross-host continuation requires the mesh. At G5 the combined drill runs a hundred candidates per private repository, moves the work during a partition, checks the results on both architectures and verifies that no work was shared across repositories. A missing journal segment must prevent any claim that depends on it.

---

## One computer from spare machines

Put FrankenOS on the desktop gathering dust in the spare room. Let an old laptop at another address help when it’s plugged in. Give a charging phone a few pages of OCR. Then type **`cargo test --workspace`** on your main machine. You still get one build, one set of diagnostics and one exit status.

### Pair once

Choose *Add worker* or run `fos pool invite --via tailscale` on the primary. Boot the [signed worker image](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#3181-add-a-worker-and-leave-it-alone) in trial mode or install a companion on an existing OS. Join the tailnet, scan a one-use code, confirm the device and choose when it may help. The first real job checks the route and measures what the machine can do. The goal is one confirmation per device once networking and policy are in place, with no SSH inventory, manual slot counts or toolchain setup.

The personal-device preset waits for idle time, external power and an unmetered connection. The owner sets heat, battery, disk and bandwidth limits and can stop sharing offline. Opening the laptop gives its owner priority immediately. Workers fetch signed tools, rotate credentials, drain for staged updates and roll back an unhealthy trial within the security policy. A failed check takes that worker out of rotation.

[Tailscale](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#1311-discovery-overlay-and-mesh) connects sites through direct or relayed paths. Existing clients, an isolated Linux adapter or a site gateway carry authenticated pool traffic. An outbound userspace client is also a qualification target for machines without nested virtualization. Pairing establishes separate machine identities. An operator explicitly declares which workers may receive which data. Each task still needs permission to send its inputs to that particular worker. A public-only donor cannot see a private repository, its filenames or its cache lookups.

When a laptop reboots, check boot health, authorization to rejoin and the first verified job separately. An older machine can boot with its vault locked and run diagnostics. If its worker identity needs unlocking, another machine or the primary takes the work. Unattended rejoin must pass with a qualified device identity.

### What happens when a machine disappears?

| During the job | What the pool does |
|---|---|
| The desktop has the right compiler and most of the inputs | Send just the missing verified chunks over ATP. Keep the memory-heavy link on the primary. An Arm worker can handle a different test target or a search partition. |
| You close the laptop mid-test | Recover any sealed output. Give an unfinished, repeatable shard to another eligible machine, preferably at a different site. |
| The next worker slows down | Start a separately funded copy when it helps. Reserve enough time, inputs and capacity to finish on the primary, even if the slow peer keeps reporting progress. |
| Two copies finish or a reply gets lost | Verify the output and publish one result against the current job, cancellation and workspace versions. Recover that decision by key. Count the cost of every attempt. |
| A real test fails | Preserve the failure. Racing copies cannot turn it green. An uncertain push or provider request goes to the broker for reconciliation. |
| The primary disappears | Ordinary jobs wait for their publishing authority to recover. A [portable mission](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#23204-continue-a-mission-on-whichever-machine-survives-wf-15-dec-75) can continue under majority control. |

**Can an old laptop supply code that runs on the primary?** Its results retain the worker's trust level. A returned Rust library from an untrusted donor cannot enter a trusted build on the strength of a matching download checksum. Proc macros run inside the compiler, so qualify the whole compiler environment and independently verify sensitive outputs. A sleeping donor must renew its authority before resuming work.

The [same pool](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2661-one-logical-machine-wf-16) handles builds, test shards, search, rendering, simulations and bounded model work. `fos pool status` shows capacity **for the work you have**. `fos pool explain JOB` shows which machines contributed, what waited on the network, which attempts cost energy and why a worker was skipped. A dry run estimates what adding a machine would change. Agents see the same [typed answers](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#d12-worker-pools) over MCP and Nerve.

Automatic fallback applies when the primary is eligible. A remote-only command stays remote. Incompatible executables, unsafe workloads and exhausted budgets produce explicit limits. A worker signature identifies the source of a result. Acceptance still requires the job's independent checks. A required independent rebuild must use a separate computation. A disconnected worker's cleanup remains visible until accounted for.

---

## The eight bets

The eight bets have explicit failure tests (plan §0.3, §34.3). When a design fails, its replacement must still meet the original capability, security and performance goals.

| | Bet | In one sentence |
|---|---|---|
| **B1** | One lifetime model, kernel to application | A process tree, an I/O operation, an IPC call and a resource grant are instances of one mechanism: regions with obligations and budgets. |
| **B2** | Memory-safe to the metal | Each build checks every unsafe site against the admitted crate list and its safety evidence. |
| **B3** | Linux compatibility as a contained personality | Graft and Vessel run Linux workloads within the authority and budget of their zone. |
| **B4** | No ambient authority; effects are the unit of policy | Capabilities everywhere; Warden decides consequential effects. |
| **B5** | State is queryable, versioned and evidenced | Witness is the truth; Atlas is a rebuildable SQL view of it. |
| **B6** | Agent-native by construction | Agents are principals. One contract connects tools, decision memory and evidence across sessions. |
| **B7** | Built for 128 cores and NVMe from the first line | Per-core everything; cores are spent to save cycles. |
| **B8** | Deterministic and verifiable by construction | The simulator comes before the feature, always. |

---

## How it works

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│ ZONES — each zone is a capability-confined region with a budget and labels         │
│                                                                                    │
│  agent zone (×N)        dev zone                 net-facing zone     system zone   │
│  ┌──────────────────┐   ┌─────────────────────┐  ┌───────────────┐  ┌───────────┐  │
│  │ agent harness    │   │ cargo git python    │  │ fos-sshd      │  │ native    │  │
│  │ tools, shells    │   │ node apt (ELF,      │  │               │  │ services  │  │
│  │ workspace branch │   │ unmodified)         │  │               │  │           │  │
│  └──────────────────┘   └─────────────────────┘  └───────────────┘  └───────────┘  │
│   Rung 0 native │ Rung 1 Linux ABI + FrankenLibC │ Rung 2 Linux ABI + image libc   │
│   Rung 3 real Linux kernel in a Vessel microVM                                     │
├────────────────────────────────────────────────────────────────────────────────────┤
│ SERVICE PLANE — asupersync programs, one principal and manifest each, Nerve bus    │
│  Warden  Witness  Atlas  Depot  ffsd  blockd  netd  termd  Vessel  memoryd  ...    │
├────────────────────────────────────────────────────────────────────────────────────┤
│ NUCLEUS — safe no_std Rust, one address space                                      │
│  objects + capabilities │ regions · obligations · budgets │ scheduler │ VM + page  │
│  cache + pager │ IPC + completion rings │ VFS core │ socket objects │ Graft        │
│  (Linux personality, one confined instance per Linux zone)                         │
├────────────────────────────────────────────────────────────────────────────────────┤
│ FRAME — the kernel's unsafe code, ledgered for boot, MMU, traps, context switch,   │
│  interrupts, timers, SMP, IOMMU and virtualization extensions                      │
└────────────────────────────────────────────────────────────────────────────────────┘
        x86_64 (UEFI, ACPI)         aarch64 (UEFI, ACPI or device tree)     fos-lab
```

**Four layers.** *Frame* turns hardware into safe typed interfaces. *Nucleus* implements objects, capabilities, regions, scheduling, memory and IPC. The *service plane* runs protocols, persistent formats and policy in restartable processes, each with its own principal and manifest. Applications live in *zones*.

**The placement rule.** The kernel holds mechanism and the kernel half of hot paths. Anything with policy, protocol complexity, a storage format or a `std` dependency is a service. Each data path has a benchmark gate that can change where it runs.

**Named subsystems**

| Name | What it is |
|---|---|
| **Frame** | The ledgered hardware layer |
| **Nucleus** | The safe kernel |
| **Graft** | The Linux personality, one confined instance per Linux zone |
| **Vessel** | The hypervisor and its small user-space monitor: microVMs for what Graft cannot run, and for drivers FrankenOS lacks |
| **Nerve** | The system bus and its interface language |
| **Witness** | The append-only, hash-chained record of what happened |
| **Atlas** | Queryable system state on FrankenSQLite |
| **Warden** | The policy service that authorizes effects for brokers to carry out |
| **Depot** | The content-addressed store for images, packages, sealed executables and models |
| **Eidetic Engine** | `memoryd` connects decisions, evidence, skills, review and session recovery across applications |
| **FrankenTerm** | The system mux in `termd`, the session guardian, typed pane control, remote attachments and the agent's live view of work |
| **Worker pool** | `poold` runs one verified graph of work on authorized machines through RCH and RABS |
| **Glass** | The compositor |

### Automatic microVM fallback

The launcher and loader choose a rung for the same command. Witness records which one ran and why.

| Rung | What runs | Isolation |
|---|---|---|
| 0 | Native FrankenOS programs | Capabilities |
| 1 | Linux binaries with FrankenLibC | Zone, plus libc's safety membrane |
| 2 | Linux binaries with their image's own libc | Zone |
| 3 | A real Linux kernel in a microVM | Virtual machine, which is itself a zone |

**Before execution**, an image that requires a Linux kernel goes straight to Vessel. Otherwise Graft selects FrankenLibC or the image's interpreter per binary. The loader can switch interpreters transparently until the first program-supplied resolver or initializer runs.

FrankenLibC checks the libraries and declared plug-ins a program can reach. Qualify each `dlopen` before binding and include loader environment, privilege mode and branch library changes in cached verdicts. A miss informs the next launch. A compatible extension can use a confined sibling through a typed adapter (Rung 1.5). High-assurance zones can require every loadable object in the image and branch to qualify. The VFS caches immutable whole-file digests by inode generation and write epoch so repeat test runs can reuse verification while writers get private pages.

**During execution**, a fatal Graft gap triggers one automatic Vessel retry for a safe launch. No flag or second command is needed. The launcher prepares a coordinated private checkpoint across the root and every eligible writable workspace, pins replayable inputs and can hold batch output until selection. It closes the first attempt, restores the starting state and runs a fresh attempt with the remaining budget, deadline and authority. Witness links both attempts. One recoverable decision publishes every selected root together with the attempt ID, child status and output manifest. `fos graft repro` turns the causal gap into a minimized, redacted regression probe. Ordinary test failures stay failures.

An optional feature probe never triggers a restart. If output has escaped, a broker may already have sent data, another writer would lose work or the evidence is incomplete, the launcher explains the gap and how to proceed. When FrankenOS runs as a guest, G3 acceleration requires nesting. G4 adds a same-architecture software Vessel for hosts without nesting. It must run the unmodified guest kernel and the same hard workloads, including the JIT that defeated Graft. [Selection and retry tests, §16.5](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#165-commands-rung-selection-and-safe-retry)

An authorized reader can resume the winning stream from its acknowledged offset. A lost receipt on a plain pipe leaves delivery uncertain. Inspect the selected result without repeating the write or launching again. If a child leaves a daemon running, keep its private mounts under the original budget, return its identity and defer publication until the writers have drained and the roots still match.

**Fast, independent guests.** [TARGET] Vessel targets p95 cold x86 PVH boot below 30 ms and [p95 safe warm clones below 10 ms](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#127-snapshot-restore-fast-clone). The [G4 comparison cells](./registries/claims.toml) are TGT-01 and TGT-02. The measurements include reseeding and isolation, and report the first successful command separately. A hundred guests in an authorized group should share one physical copy of each eligible sealed toolchain page through read-only virtio-fs DAX. Writes get private storage. Each clone starts from a pre-secret template, discards inherited sockets, receives a new VM generation ID and stays isolated until kernel and application randomness are fresh.

The direct-boot tests cover x86 ACPI, virtual IOAPIC, timer calibration, serial status and secondary CPU parking, plus Arm Image entry and PSCI multiprocessor startup. On Apple Silicon they probe both Virtualization.framework and QEMU with Hypervisor.framework for EL2 and interrupt delivery. Driver VMs require verified PCIe isolation, trapped MSI-X access, ordered direct storage I/O with flush and FUA, and Wi-Fi authentication that keeps passphrases out of Linux.

Migrating a virtual CPU means retiring the old processor's state, translations and interrupt routes. A clone starts in a restricted resume environment. A fresh generation ID, host entropy, synchronous reseed and new application random state precede the first workload. If the barrier fails, boot cold.

Guest code follows the host's write-or-execute rule down to physical frames, including device and monitor access. For a JIT that patches live code, Vessel can mediate instruction fetch from mutable source through an interpreter or separate immutable translations. The test checks both the guest's behavior and the host's actual permissions.

[CodeVault](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#93-mapping-rules) lets readers run an immutable version while writers prepare a fresh one. Frame tracks translation retirement separately from instruction publication. Check each alias, retire old writers and synchronize executing cores, including a core returning from idle. Guest instruction fetch and translated code follow the same physical-frame rule. A wake or one cache instruction alone cannot prove a complete patch. Test same-page stores and Linux code and data that share a 16 KiB page. Where required, use verified emulation or automatic Vessel rescue.

Read-only layers can contain private code. A local import keeps its confidentiality restrictions through the image, page cache and derived builds. Sharing requires compatible grants even for identical bytes. A VM without nesting still owes the full Graft tests. Exercise the software engine both enabled and unavailable on both architectures, and report the exact route. Emulation can supply functional evidence. Hardware isolation and accelerated performance require separate runs.

### How much Linux software runs?

The [application tests](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#1610-verification) go beyond toolchains and agent harnesses. G3 covers eight families, including terminal editors and shells, databases, web servers, scientific Python, media conversion, document production and backups. G4 adds browsers and desktop applications. A pass means finishing real work. PostgreSQL must recover a committed transaction. Firefox must navigate and download with its sandbox enabled. LibreOffice must save, reopen and export a document.

Each family has a required example and at least nine more projects drawn from a frozen public package inventory. The target on **each architecture** is at least 90% per family and every required example, both through Graft and with automatic selection. The report counts a Vessel rescue once in the automatic result and separately identifies the Graft miss. A missed run blocks qualification. A regression, data corruption or broken sandbox fails it even if the percentage is high. These are targets for the sampled applications. No compatibility results exist yet.

Graft tests staged and combined namespaces, synchronized seccomp filters, signal-based sandbox requests, Go preemption and Arm signal-frame unwinding. Firefox must keep its sandbox active. LibreOffice must support accessible navigation through the [Wayland and AT-SPI2 bridge](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#258-wayland-compatibility-server), alongside fractional scaling, activation, input methods and selection handling.

Pure Linux processes have no native syscall gateway. Graft checks raw seccomp inputs even for unknown syscall numbers. Hybrid services must start a clean Linux image for a Linux-only sandbox. Compatibility tests cover layered Landlock, restartable sequences, epoll after descriptor reuse, thread-group changes on exec, concurrent fork, anonymous page discard, allocator interposition and signal-driven runtimes. The trust layer supplies Java certificates without changing normal launcher output.

A file passed to another process can outlive its creator. Fund the shared description before a fork or transfer becomes visible. Its offset and open-file-description locks survive until the final reference, including transfers in flight. Traditional POSIX record locks belong to the process and have different close rules. Test failed funding, message cycles and a sender exiting mid-transfer. Each FrankenLibC repair also needs its own preservation test. Only a null input makes `realloc` an ordinary allocation. Growing a live allocation must preserve its old prefix and leave the original intact on failure.

The launch owns ordinary inherited descriptions. Shared IPC can have a zone lifetime. Transferring an object across launch lifetimes requires an authorized funded home. Synthetic `/proc` and `/sys` references stay in their zone. FrankenLibC tracks mapped pages through a sparse radix index and checks library layouts on each architecture.

### How hardware stays isolated

- **Processors.** Core leases cover SMT siblings together. The x86 path validates return addresses and interrupted GS transitions, routes legacy MSI only to APIC IDs 0–254, and tests Intel and AMD extended interrupt remapping with sparse IDs. Test nested watchdog entry, protected shadow-stack return and a second watchdog event on the same CPU. The AMD baseline uses a calibrated LAPIC timer. The main Arm profile requires Armv8.1-A with PAN and LSE and probes optional features. Firmware supplies early entropy and a clock sample. A virtual RNG can reseed later. Apple VF gets serial control before USB input.
- **Memory.** Compact frame records keep large mapping tables off ordinary pages. Revocation, relabelling, code sealing and JIT transitions fence writers, release the mapping-list lock before locking page tables and wait for invalidation. Multi-root edits commit atomically. Idle CPUs shed user page tables. Broadcast invalidation and low-power ring waits must pass hardware tests before replacing the fallback. Sealed executables exclude writable handles and DMA. Reclaim distinguishes a cold page from a stale TLB entry and handles Arm access faults. [VM concurrency, §9.5](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#95-concurrency-without-an-address-space-lock)
 Frame separates mapping changes from publishing new instructions to every CPU that could execute them.
- **Devices.** The [virtqueue guard](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#113-fos-inv-24-on-virtual-platforms) owns all three rings, validates transfer direction, mediates doorbells and excludes configuration aliases even on 16 KiB pages. GPU backing stays pinned until the resource releases it. Kernel polling targets zero syscalls per busy burst. The kernel must prove retirement, including outstanding transactions and cached translations, before reusing memory. A timeout keeps it quarantined. NVMe fills lose write access before verification.
 Native drivers and guest assignments share the same isolation and reset rules. Inseparable devices need a common owner or mediator, and quarantine covers the whole affected group.
 A driver VM must submit validated DMA mappings or use an enforced non-executable buffer window. Assignment cannot expose all guest RAM to the device. GPU backends must also initialize recycled memory and enforce execution limits through bounded programs, preemption or an isolated reset.
- **Networking.** Each NIC gets a separate DMA pool. Only a queue client without device grants may move into `netd`. Local plaintext stays outside it. TCP retains immutable payloads through acknowledgement and the last DMA completion, with new headers per transmission. Connections can borrow ports across shards. A translated guest flow's reply must reach its NAT owner. Fence a failed shard before deciding whether a whole device needs resetting. Queue owners wake on interrupt, forward work across shards and fence stale completions on restart. The [socket tests](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#135-the-socket-object-and-the-ring-protocol) cover RSS steering, keyed connection tables, bind and connect migration, fragment reassembly, IPv6 forwarding, multicast, loss recovery, pacing and UDP state restoration. G4 targets isolated SR-IOV functions at 25–100 GbE for authorized high-throughput jobs, measured against Linux on identical cards with equivalent isolation.

- **Graphics and inference.** Clear reused storage before any client can observe it. Admit hardware work only with enforceable execution limits and safe recovery. Check empty buffers, barrier uniformity, zeroed workgroup memory, stable glyph and grapheme references, client resize races and scoped Wayland DMA buffers. Compare Lumen compute rendering with the CPU oracle. TUI, document and 3D views scrub through one authorized history cut. Confined helpers decode media and `audiod` accepts PCM. Test a stalled shader and a second client looking for the first client's data.

### What happens when a job stops

**Request, drain, finalize.** The kernel reserves cleanup work before it admits a resource or a new guest. Even a fault that leaves zero user cleanup time cannot spend this reserve. At close, Nucleus recalls unused per-core allocations, charges actual spend once and returns the balance. Give a child 5 of 12 units, let it spend 2 and close it. The parent has 10 available and 2 spent. [Regions and budgets, §§7.3–7.5](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#73-regions)

**Custody during cleanup.** The kernel reserves completion capacity before starting work and assigns the slot when the result is ready. A slow request cannot leave a hole in front of the next result. Only consumption frees an occupied slot. An abandoned user reply still faults. If an operator hands off a session with 4 of 10 units tied up in an unresolved call, the successor gets at most 6. It can query the old operation under a scoped grant. It cannot send that operation again by reusing the old key. [Session handoff](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#236-principals-and-sessions)

One operation opens a region and funds its budget. Hybrid Rust services receive native cancellation on every thread through their control pages and completions. Hybrid waits wake on a cancellation event without an endless interrupted-call retry. Promote nested regions from the root down. Graft crosses a guarded stack boundary in both directions. Test per-zone hardware views against protection keys or overlays where supported. A fault inside Graft stops the instance, wakes waiting siblings and drains tracked kernel references before reclaiming its private arena. No kernel unwinder is necessary. User programs still have normal unwinding. [Component fault containment, §7.9](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#79-fault-containment-for-in-kernel-components)

- **IPC.** A server can suspend one request, poll another and return to the first without adopting either caller twice. Reply, timeout, cancellation and peer loss race for one result. The winner ends caller charging and invalidates outstanding reply tokens. Forced detachment leaves just enough authority to release registered local resources. A cancelled handler cannot resume with the server's privileges.
  A stuck handler loses its entire delegated chain. `DetachedCancelled` lets the caller finish closing while the handler has zero effect rights and a bounded cleanup allowance from its server. Only a validated return to the dispatcher can start independent work. Cancel a nested handler halfway through a locked mutation and verify another client can progress. Restart the affected worker or service instance if the handler cannot retire safely.
- **I/O.** A kernel operation ID prevents late cancellation or credits from affecting a reused application tag. Every consumed submission has room for one terminal result. Kernel counters and completions are protected from user writes. Reserve a whole linked chain before consuming its first entry. If a blocked chain strands cancellation behind it, the owner can use `ring_control` without a free submission or completion slot. Return receive buffers explicitly by generation after reading them. Polling needs a dedicated, isolated producer with a fixed authority ceiling. Recheck the queue before sleeping. A shared channel requires both live peers and generation-checked slots. A linked timeout reserves both terminal slots before the operation starts and arms before dispatch. Multishot operations use separate space and credits for progress, so even a paused timer with zero credits can finish on cancellation. [Completion rings and channels, §§10.3–10.4](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#103-completion-rings)
- **Files.** If a rename races cancellation, the kernel must know which won even when the filesystem server loses its reply. A winning cancellation prevents later publication. A published rename keeps its result. At G1 the real ext4 adapter must stage a private mutation, then publish or discard it exactly once. Freeze the redo and reply together. A single kernel-owned decision publishes them or records cancellation, without waiting for a stalled server. A server failure can still abort an unpublished reservation. The visible result and its reply must become available together. A remount fences stale attempts (`UCR-37`). At G3 a restarted server must also recover the recorded reply. Durability still requires the appropriate sync. [Filesystem protocol, §18.5](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#185-the-filesystem-server-protocol-sto04)
- **Audit capacity.** Ordinary audited work reserves space first. An independent exhaustion record keeps Warden informed when a zone uses its last audit byte. A bounded synchronous call returns `WOULD_BLOCK` if it cannot reserve. Each admitted zone has protected capacity so a noisy neighbour cannot take every slot. Teardown and revocation have separate capacity. Exhausting it records a gap and blocks new consequential permits while cleanup continues.
- **Leases.** An agent can reserve an existing subtree, a future filename or a bounded pattern under a directory handle. Protect ancestor directories against rename and reject writable hard-link escapes from frozen bases. Check overlapping subtree and pattern claims. Open mappings retain their ancestry. Leave a writable page mapped only while every possible writer in that address space holds the binding. Acquisition and revocation check retry keys. Changing the payload under the same key returns a conflict. Revocation fences writers before the token changes. Match the lease, boot and mount incarnation as well as the counter. The session keeps the unique holder after `fos lease acquire` exits and binds only the chosen launch. Closing the holder starts release. Replaying a receipt after expiry cannot recreate the lease. A forced revoke requires a separate administrative capability and a durable decision. Distinguish an advanced fence from completed sync. Sync delays the successor, never the old region's close. A default listing uses a system alias. Foreign paths and reasons stay out of conflicts. `fos lease show <id> --fields reason` checks clearance before delivering labelled text.

The native ABI defines typed calls for cost reservation and settlement, grants, suspension, sockets, evidence, permits, label changes, memory and buffer registration, device and VM control, debugging and Port receives. The ring layout freezes with the core at G2. Extension operations freeze with their owning group at G3. [Native ABI, Appendix A](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#appendix-a--native-abi-contract)

Revocation reaches persistent derivatives, including inherited mappings and registered buffers. Moving a handle does not move its bill. A new owner must authorize that transfer. Reserve the return path before committing effects that produce a handle. Snapshotting a process requires an explicit right and a quiescent cut. Check every alias of memory marked for wiping and start clones with fresh queues, secrets and control pages.

G2 also freezes the Hybrid gateway and libc-mode startup tags. Wait, wake and requeue distinguish private keys from shared keys, including at the same address. Graft enforces write and execute transitions across every alias by G2. The G3 extension gate retains the scaling work. Linux compatibility tests cover the base `no_new_privs` flag separately from sandbox composition, plus an empty `/proc/modules` and a missing unlisted path.

A `FrameSpan` can carry a frozen range straight from a file to a socket through `SPLICE`. A buffer remains charged through transport and device retirement. Bounce buffers cover incompatible labels, partial pages and transformations. Reserve resident service memory, IOMMU tables and writeback buffers before dirtying pages so even a completely full machine can flush them.

### When a push loses its reply

Suppose an agent wants to push a public branch. The broker resolves the repository, destination and exact reference changes. The credentials stay outside the zone.

A harness's execution manifest covers the runtime, entry script, code roots, loader settings, libraries and plugins. A replacement module fences old approvals and grants even if the interpreter is unchanged. Each ordinary address space retains the restrictions of data it has seen. Exiting a child context cannot clear bytes in registers or the shared heap. Before a private read completes, every reachable shared-memory reader must inherit the restriction or lose access. The kernel orders that change against outbound sends.

In broker-only zones, `dnsd` gives each admitted name a private synthetic address without sending the zone's query upstream. Graft and Vessel deliver the destination and caller authority as kernel metadata. For a VM, `netd` terminates TCP on the guest's virtual port. The broker checks the name against TLS and HTTP, resolves independently and rejects unsafe address changes. [Egress rules, §22.6](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#226-labels-and-information-flow)

Confidential package fetches follow an approved lockfile plan. Open documentation searches run in a clean helper. A private push needs sufficient integrity or a reviewed merge result. Approve a canonical set of Git objects and ref transitions. Different compression can preserve approval. Extra unreachable objects are refused. Standing authorization requires an operator-attested inert staging destination and a conditional inverse that can detect intervening changes, including deletion and recreation. A Git object ID alone cannot do that. Only the recovery broker can restore the recorded tips under a fresh decision and matching receipt. It checks deletion hooks too. Ordinary rewinds still need explicit approval. Proposed workflow changes, downstream automation and uncertain trigger settings require R3 review. Scoped policy generations keep unrelated approvals valid when another zone changes.

1. **Review.** Warden can issue a challenge. At installation the owner binds separate login, approval and offline recovery keys to the host in a one-time enrollment. The original connection can close while the operator reviews it. A workstation running `fos approve` verifies the summary over a dedicated SSH subsystem and uses a local presence key, by default FIDO2 with user verification. Approval keys stay off forwarded agents. At the console a keyboard chord can open the tray. An independently authenticated vote over the exact decision is still required. The operator signs the unique request, principal, authority generation, displayed summary, scope, limits, policy epoch, nonce and expiry. Test a keyboard that types the entire approval sequence, including during recovery. Critical operations need two distinct authorized approvers. Replaying a vote cannot increase the count.
2. **Dispatch.** An approval or standing grant allows a bounded reservation. The broker obtains separate evidence of the original grant and the current authorization, gets a one-use permit for this dispatch, records a durable Witness intent, then checks the destination, current authority and cancellation at the point of spending the permit. Revocation that wins the race stops the push.
3. **Recover.** If the push may have reached the host, the broker owns the outstanding result even after the agent exits. It checks the remote outcome and writes the receipt. A timeout alone cannot justify a second push.

Generated clients save an idempotency key before submitting recoverable work. Across IPC, CLI and MCP, a caller can query by key even if the entire reply was lost. Code `91` means approval is needed, `12` means work is pending, and `11` means the outcome is unknown. Code `11` takes precedence over a transport timeout. Query or probe without resending. A changed payload conflicts, and a dry run cannot authorize a live operation. Concurrent retries after approval can advance the operation only once. Replaying the result requires permission to see it now. [Warden, §22.5](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#225-warden-deciding-effects) · [Retry contract, Appendix D.2](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#d2-the-exit-code-dictionary)

**Child status is data.** If a compiler exits 91, a successful robot wait returns 0 and reports 91 inside the child result. Only a real approval challenge sets the command's approval code. Captured stdout travels separately so a child cannot forge a success envelope. Shell adapters still propagate ordinary exit status and signals.

Use quoted decimal strings for wide integers on JSON, TOON and MCP surfaces so neighbouring 64-bit fences stay distinct. Validate typed values before hashing, reject duplicate keys and distinguish an observed record from unavailable or withheld data. Automatic typo correction is restricted to public, local help and discovery.

The challenge belongs to that exact operation key and signed limits. A second key cannot spend it. For an unmodified tool the supervisor must bind the relaunch to the original operation. An identical request from a sibling process gets no such approval. Denial and expiry stop repeated prompts. `--min-anchor` requires a read at or beyond an authenticated write cut on the same history. `--as-of` asks for that exact cut. A higher sequence on a different history proves neither. Errors supply typed remedies, and a lease ID alone cannot revoke a lease.

A connector can lose a reply after the provider accepted the change. The broker first looks up the original operation. Automatic resubmission requires a verified provider guarantee for that key, destination and exact request, still in force, plus fresh authorization. An unresolved delivery stays visible in `fos situation` and blocks a proof of non-use for that action. [Connector recovery, §23.15](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2315-connectors)

**What if the bytes don't exist yet?** `FrozenEffect` commits to known bytes. `StreamAdmission` binds the producer, destination, allowed messages, label ceiling, cost, size, expiry and revocation terms. Each `StreamUnit` identifies its direction, sequence, immutable bytes and debit. Make each required commitment before release, batching where policy permits. Receipts distinguish exact bytes from a bounded future stream. Revoke between units, alter a duplicate and lose a reply. Compare the confirmed prefix, uncertain range and unsent suffix against an independent receiver.

### What survives a crash

**Witness and Atlas.** A batched append returns a provisional sequence. For a `Sync` acknowledgement, Witness first makes the entire preceding stream and the new group durable, then persists a separate commitment to the sequence and chain hash. That commitment lets recovery detect a missing final group even if the remaining log looks valid. Recovery needs a verified copy to repair lost bytes. Detecting a coordinated rollback by the block service also needs independent evidence of freshness.

The early boot image contains the journal owner. A double-buffered, multi-segment checkpoint on the raw Witness volume restores branch and authority state before the root filesystem and Depot are available. The vault can unlock an encrypted root from a separate authenticated area. On restart, reconcile interrupted console repairs before authorizing new consequential effects. Depot must recover live kernel pins before collecting unreferenced objects. [Boot order, §20.9](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#209-native-bring-up-and-availability-sta12)

Before serving after a crash, Atlas checks its applied position, schema and chain hash against recovered Witness history. It rebuilds a mismatched copy from a verified checkpoint and the remaining log. Before retiring history, the system also preserves outstanding intents, votes, allowances, spent permits, duplicate protection and referenced Depot objects. If Atlas loses the reply to a configuration change, it resolves that original operation in Witness before accepting a conflicting write. A restored broker must remember an already spent permit even when the caller never received its reply. [Witness recovery, §20.1](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#201-witness-records-segments-durability-sta01)

Finalized sessions retain signed summaries and reject retired retry keys as a group. Long-running sessions advance an authenticated retry cutoff. Outstanding effects and required proof material stay recoverable. SSH login checks the current identity owner and revocations even when Atlas is stale.

The core log contains enforceable balances, authorization decisions and accounting checkpoints. A separate stream holds diagnostic evidence, lifecycle events and detailed samples with explicit gaps. Losing old telemetry cannot change a reconstructed balance. An older reader that encounters an unknown required record stops before the entire group. Only known optional views can be skipped, and their answers show the gap.

**Workspaces.** Stable virtual inode numbers, explicit metadata-only copies and a persistent origin index keep hard links together across reboot. Rename and whiteout recover as one change, and a still-open unlinked file survives a branch freeze without resurrecting its name. Copy-up reserves actual space and fences existing mapped readers. Host-shared development mounts expose external mutation limits and disable DAX under the guard. The native format tracks shared extents across merges and deduplication, with separate encryption keys per confidentiality domain. [Branch storage, §19.2](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#192-stage-1-the-format-independent-overlay-sto08)

Closing a workspace freezes writers and leaves a funded owner responsible for sealing the same snapshot through an outage. Report pending, failure or durable completion explicitly. Writeback tracks which page versions and ranges each acknowledgement covers. A late reply cannot clean a newer write or skip a hole in the durable prefix. Depot pins the entire reachable set before publishing a root and serializes deletion against new pins. Test recovery from dishonest flushes using independently protected versions. A lone acknowledgement cannot establish what survived.

Order redo records against filesystem journal commits. Revoke direct block layouts and retire old device writes before a successor can reuse storage. Refresh Depot's collection fence on deduplication hits. Incremental directory hashes accelerate workspace comparisons. FFS-N targets 256 Merkle shards, domain-separated authenticated encryption and a durable commit marker after the data flush. Commit the authenticated branch map by root and changed paths. Compare a fixed write with 1, 100 and 10,000 live branches.

**System updates.** The loader boots a verified image in the inactive slot. Three total attempts are available. Each distinct healthy boot earns one credit toward a configurable threshold of one to three, defaulting to one. The journal commits the new slot only at that threshold. Duplicate health messages earn nothing. Even after commit, each writer must preserve readability across all eligible fallback images. Qualify a recovery reader and fence incompatible readers and writers before a format change. Recovery tests spend a grant, withdraw a memory and leave a delivery unresolved before switching back. No old image may revive the grant or memory or repeat the delivery. A wedged machine needs an independent reset path for unattended recovery. Without a TPM, the anti-rollback floor is advisory. [Update protocol, §21.3](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#213-system-image-slots-and-updates-sta08)

Increasing the minimum bootable version is a separately authorized, irreversible change. A security update commits the new slot with a launch fence. The loader must finish and verify the floor change before normal service resumes. Keep trial configuration isolated and delay incompatible migration until all eligible boot slots can read the format. If both journal copies are lost, a signature alone cannot promote a retired or failed slot. Enter verified recovery and establish current eligibility first.

A separate early-loader key authenticates the journal before slot selection. Protected freshness state prevents replay of an old journal. TPM-backed hosts check the signed release measurements and monotone rollback floor separately from host-local boot flags and policy measurements. Close the loader unseal phase immediately and pass the early journal owner a restricted capability. Keep changing policy epochs outside the hardware unlock measurements. A separately sealed checkpoint key supports restricted recovery. This lets signed updates open the vault without the release signer predicting each machine's configuration. [Boot integrity, §22.9](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#229-boot-integrity-and-executable-admission)

### Can an agent verify an answer later?

**Recorded history.** Each in-memory FrankenSQLite connection owns a separate database. Atlas builds each reader from a verified checkpoint, applies the ordered log on its own asupersync worker and verifies the sequence, hash and schema before serving it. A historical query uses the same point in history for every join and page. Its receipt binds the query, parameters, visible scope and ordering. `fos verify --rebuild` can independently reconstruct that answer if the reader still has access. [Atlas queries, §20.5](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#205-queries-visibility-as-of-anchors-sta03-sta10)

**Live observations.** CPU time can change while the log stays still. `fos situation` saves the exact live values, source generations, observation times and missing slices alongside the log position. Replaying that capture reproduces what the agent saw. An uncaptured past value stays `Unknown`. [Situation capsule, §23.10](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2310-the-situation-capsule)

**Subscriptions.** A dashboard shows `{a}`. The result changes to `{a,b}` and then `{b}` while it is offline. Sending only the last deletion would leave it empty. Atlas computes the change from the last acknowledged result or sends a complete replacement. The receiver stores the result and cursor together before acknowledging. After a crash between commit and acknowledgement, it acknowledges a matching replay without applying it twice so the next change can arrive. A change in authority fences queued output. In a small design exercise over 4,096 three-state histories of four keys, the last change alone gave 2,800 wrong results. Computing from the acknowledged base gave none. The planned restart tests and formal model M9 check the exact result as well as the version. [Standing queries, §20.6](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#206-standing-queries-sta06)

---

## The FrankenSuite, composed

FrankenOS is the amalgamation of the suite. The plan's audit (§3) records what each project can do today, and its suite map (§28) gives every project a role, including the honest answer "none".

The suite inventory accounts for nested projects, aliases and examples as well as libraries. Public sites and the animation explainer supply real build and rendering workloads. Each new project needs a role. Linking it into a trusted image also requires a pinned revision and dependency review.

| Project | Role in FrankenOS |
|---|---|
| **asupersync** | Nucleus implements its lifetime semantics in `no_std` Rust. Services and the lab use its runtime, with QUIC, TLS and RaptorQ. |
| **ATP** (from asupersync) | The default file transfer system (`fos transfer`). QUIC comes first. Direct fallback requires authenticated encryption of both UDP symbols and the TCP control stream (UCR-34). |
| **[RCH and RABS](https://github.com/Dicklesworthstone/remote_compilation_helper)** | Existing command hooks and build-action scheduling, leases, cache and delivery recovery. A versioned native integration connects them to `poold`, asupersync, Depot and Witness. The current Tokio client and bundled SQLite dependency stay outside the trusted build. |
| **[Eidetic Engine](https://github.com/Dicklesworthstone/eidetic_engine_cli)** | First-class decision memory with `cass` transcript import, `cm` playbooks and `ms` skills. A native library subset must qualify without the stock tool's `ring`, `zstd-sys`, host discovery, tokenizer dependency or model downloads. |
| **FrankenSQLite** | Atlas starts in memory, rebuilt from a checkpoint and Witness. The memory profile must pass SQL, reader consistency and interrupted recovery tests. Its durable database must pass [six qualification checks](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#202-frankensqlite-qualification-sta02). |
| **FrankenFS** | The filesystem engine inside the `ffsd` service |
| **FrankenLibC** | The memory-safe libc for Linux zones |
| **franken_firmware** | The boot journal, the update state machine, the hardware-abstraction patterns |
| **FrankenTUI** | Every text interface, including the system console |
| **[FrankenTerm](https://github.com/Dicklesworthstone/frankenterm)** | Extract the mux's topology, guardian state and delivery logic upstream. Graft supplies Linux job control. The small `fos-vt` emulator, FrankenTUI and Glass supply the native views |
| **franken_markdown (fmd)** | Fonts, shaping, document rendering and the display-list protocol, including bundled CM Typewriter and quadratic and cubic outlines with bounded conversion from franken_manim |
| **franken_threed** | The scene and GPU crates under the native 3D renderer |
| **FrankenGit** | The SSH server core, extended with external signing, channel multiplexing and forwarding alongside a new Rust SSH client; the default git as its client porcelain lands |
| **FrankenEngine / FrankenNode** | The sandboxed extension runtime first; the system JavaScript runtime when its gates pass |
| **FrankenGraphDB, frankensearch** | System graph views; session, code and document search, plus native embedding and `infer.rerank` drivers |
| **flywheel_connectors** | External connectors as packaged services in zones |
| **pi_agent_rust, fastmcp_rust, toon_rust** | The built-in agent, the MCP gateway, the default output format for agents |
| **Agent Mail, dcg, the session and swarm tools** | Their mechanisms become operating-system objects: mailboxes, enforced path leases, sessions, swarm control |
| **The inference engines** | One local inference service |

Suite components become defaults through a **rollout ladder** (`Shadow → Validated → Fallback → Primary → Sole`). A shadow gets a private copy and recorded responses. Only one implementation can act on the outside world. The selector routes unsupported invocations automatically to the confined incumbent before execution. A late failure never runs a hook, push or package script a second time. The incumbent remains available through `Primary`.

At G4 the default FrankenGit path must handle a whole developer workflow from clone through merge, rebase and push. A stock Git helper disqualifies a script from a native pass. The original denominator stays fixed. FrankenEngine hostcalls and FrankenNode package scripts face the same one-execution test. [Rollout and qualification, §26.1](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#261-the-rollout-ladder-applied)

[`constellation.lock`](./constellation.lock) distinguishes observed revisions from admitted ones. See [status](#status) for the current inventory. Each image must [converge](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#323-constellationlock-and-suite-convergence) on a single asupersync line and RaptorQ source (UCR-19). A crate declaring `no_std` still has to qualify for its role. If QUIC is blocked and direct UDP is unqualified, ATP requires a qualified encrypted path for network transfer or returns a typed refusal.

**Check a consumer today.** The [development check](docs/spec/registries.md) reads the locked workspace's direct dependencies during the Rust tests. To inspect a single consumer's runtime and codec sources, run the offline probe against a checkout with its Cargo cache populated. For example, compare these two profiles of a sibling `beads_rust` checkout.

```sh
python3 -IB scripts/cargo_inventory.py --manifest-path ../beads_rust/Cargo.toml --package beads_rust --target x86_64-unknown-linux-gnu
python3 -IB scripts/cargo_inventory.py --manifest-path ../beads_rust/Cargo.toml --package beads_rust --target x86_64-unknown-linux-gnu --features mcp
```

The JSON lists the selected features and a dependency route to each runtime and external codec. Exit 1 flags a conflict. Exit 2 means the inventory was unavailable. Exit 0 means no conflict was observed in that profile. Image qualification still requires linked artifacts and suite pins.

To find conflicts **between consumers**, select two or more members on one target. Each `--member` takes a manifest, a package and an optional comma-separated feature list. Use `--member-no-default-features` for a single reduced profile. `--no-default-features` still applies to all members. The report distinguishes the request for defaults from the resolved features.

```sh
python3 -IB scripts/cargo_inventory.py --target x86_64-unknown-linux-gnu \
  --member-no-default-features ../asupersync/Cargo.toml asupersync runtime-core \
  --member ../frankensqlite/Cargo.toml fsqlite \
  --member ../frankenfs/Cargo.toml ffs-fuse \
  --member ../beads_rust/Cargo.toml beads_rust mcp
```

`first_conflict` identifies the first member that introduced a second source, counting from one. Inspect its routes alongside earlier members. A known conflict still returns 1 when another member is unavailable. Without a conflict, missing members, repeated consumers or no runtime across the group return 2. A local path digest distinguishes checkouts on this machine. It cannot verify a revision on another machine.

**Transport and models.** Use asupersync's existing TLS provider hooks, HTTP/1.1, HTTP/2, HTTP/3 and SSE clients. Require a pure-Rust TLS path without `ring` at G2. G2 requires trusted wall time and interoperability between FrankenOS peers. Public HTTP/3 mediation qualifies at G4. ATP and the mesh converge on `ManagedQuicEndpoint` with multi-peer routing and validated roaming. The plan targets hybrid post-quantum key exchange for TLS, QUIC and SSH. SSH signing requires verified session binding or termination at the broker. [Transport design, §13.8](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#138-tls-and-quic)

A declared, authorized model request is R1 for both direct and service-selected routing. Versioned provider profiles admit streaming, reasoning and bounded caching while rejecting stored response chains, server tools and external connectors. Where supported the adapter forces `store: false`. A local-only mission always stays local.

The dependency checks trace actual target features and linked artifacts, including tokenizers' optional native edges and FrankenSQLite's stack helpers. Native router admission requires explicit registration. The [crate map](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#321-repository-layout-and-the-crate-map) includes `fos-suite`, `memoryd` and `fos-ee`. The suite integration map also assigns frankensonos's DNS codec to discovery.

`UCR-42` removes the native stack-growth build step from FrankenSQLite. Check Opus, tree-sitter, system math imports and the pure-Rust BLAKE3 feature per target. FrankenTTS's Rust `libm` dependency and a linked system math library have different admission requirements.

---

## How the design is tested

**Three embeddings, one codebase.** The evidence records where each result came from.

| Embedding | What runs there |
|---|---|
| `Simulated` | `fos-lab` runs the kernel and services with virtual time, seeded scheduling and fault injection. Each virtual CPU has a host thread. The scheduler lets one run at a time so failures can be replayed. |
| `Hosted` | Services run as ordinary processes on Linux and on macOS for development. They report the mediation the host actually supplies. On existing swarm hosts they run beside the current tools until the owner authorizes a migration. The Windows and mobile worker subsets have their own hosted evidence. |
| `Native` | QEMU boots both architectures under a host judge. Separate runs on the reference machine establish hardware claims. |

Every compact reply and refusal identifies the embedding and mediation for the affected families. Witness preserves original provenance when a hosted observation later appears on a native machine. If Witness cannot commit, a private write can still proceed where no durable record is required. A new lease or durable memory change must wait or fail.

**An independent answer.** [`fos-reference`](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#293-the-reference-model-and-the-oracle-suite) uses only `std` and its own types and transition rules. The harness compares both implementations after each step, including refusals, rights, obligations and budget balances. Hand-computed examples such as the 12-unit budget above run at both 4 KiB and 16 KiB page sizes. Each checker must accept the valid trace and catch its seeded defect.

**Across service boundaries.** Nerve generates typed adapters, transition models and adversarial tests. An independently written validator checks who pays, what memory the request can read, which code runs, what it can send and when its result becomes durable. A client requiring a durable snapshot must reject a service offering only a freeze. At G4, compare isolated requests inside one process with separate processes under the same workload, faults and security checks. Finer labels require demonstrated memory isolation.

**[One request across a reboot](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2931-one-request-across-cancellation-restart-and-rollback)** ties those checks together. An agent loads a module, reads private input, forks a Linux helper, edits a branch and opens an authorized stream. A request times out while holding a lock. Restart storage and boot the previous eligible image. The same history must account for every charge, lock, snapshot and delivered byte. A second client must still make progress. G1 checks bindings, G2 runs the first services against the candidate ABI before freezing it and G3 runs the full native recovery drill.

**From executable failure to regression.** Pin a supported QEMU recording configuration, replay from a checkpoint, shrink the workload while preserving the first failing transition and extract a lab regression where possible. Keep the executable test and the hardware campaign for races that require real parallelism.

**From a recorded run to a checked history.** `fos-vlab` runs pinned machine images. An authorized `ReplayCapsule` records boundary events and gaps. `fos-refine` checks real traces against the applicable models. Add nested interrupt injection, GenMC and herd7 checks, separate Kani and Miri evidence, and native machine tests where interpreters cannot run privileged instructions. `fos-mir-gate` checks expanded code, lock order, allocation and host access. A signed Build Witness links the running image to its exact sources, build and proof receipts.

**Recovery when services are down.** Rehearse repairs on a private branch and check the live generation before applying them. An authenticated local console can recover a failed control plane through a narrow, independently logged repair path. Crash records exclude secret pages, encrypt retained state and enforce clearance even for listing. Serial consoles get only fixed public status and an incident ID.

**Readiness and integration.** A harness can unlock development once it detects known faults on model inputs. The gate still requires it to test the actual implementation. For example, the QEMU judge first learns to distinguish good, malformed and missing markers. Both architectures must then boot. A guest that demonstrably misses its deadline fails. A runner that times out before judging it reports **did not run**.

At G1 a static syscall subset unlocks Hybrid and socket work. A supervisor fixture unlocks the drivers, and driver fixtures unlock storage and networking. The full gate still requires the x86_64 Tier 0 probes, Hybrid smoke tests, mounted ext4, native and BusyBox network tests and real service restarts. `fos situation` shows volatile audit status until native Witness arrives. The G2 Arm mux tests require aarch64 Tier 0 and the full Hybrid, terminal and SSH subset. G3 still requires full parity. Frame supplies timer and IOMMU fixtures independently of NVMe. The hardware runner exercises them after the driver is ready.

**Performance.** Run the incumbent and FrankenOS together in at least six independent four-run blocks per claim, alternating in ABBA order. On bare metal the harness drives four boots per block. Match durability and device preparation. Predeclare precision and stopping rules. Use whole independent blocks or clusters. Check the upper confidence limit for costs and the lower one for rates. Explicit numeric thresholds bind exactly. Verbal parity has a 5% non-inferiority margin. A flat scaling curve stays in the results. A self-speedup alone establishes no win over Linux. [Measurement rules, §30.1](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#301-rules-for-an-admissible-number)
Keep every attempt. Separate an independently verified harness fault, inadequate precision and product instability. Excess product variability fails the declared stability test. Compare deterministic answers with adequate resources and check safety on every schedule. Under finite budgets, measure all timeouts and refusals against the declared outcomes.

Both the syscall aggregate and each hot-call limit bind. Measure inference cost as single-stream time per decoded token and report aggregate throughput separately. In live agent comparisons keep failed tasks in the denominator, report their actual spend and charge the preset ceiling for efficiency to first correct action. Require no loss in success rate. Two zero repair counts are a tie.

**Hardware.** Trace a build under competing agent and NVMe traffic from one core through a dedicated 128-physical-core campaign. Measure interactive tail latency, cancellation delay, polling cost and queue placement across memory domains. Count SMT siblings separately. Apple M5 guest results and G5 native Apple Silicon results have separate rows. The native tests move work between core classes with 16 KiB pages. [Machine matrix, §30.4](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#304-machines-and-environments)

Compare both matched clocks and stock boost. Record cache-line contention with hardware counters. Match verified UEFI boot against verified Linux, put microVM startup in its own lane, and compare software rendering at G3 and accelerated rendering at G4. Check equal-weight scheduling against skewed thread placement, the cleanup service floor and cap, priority inheritance under CPU limits and delayed gang wakeups.

**Worker pool.** [WF-16](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2665-qualification-on-a-real-pool) compares verified completions against the primary alone and tuned same-fleet incumbents, including RCH and RABS. Count transfer, verification, retries, foreground disruption and energy. G4 targets 1.5× the primary’s throughput on a fixed mixed workload with at most 5% additional foreground latency at the 95th percentile on interactive donors. G5 calls for 32 physical participants across three sites, a separate 1,024-worker simulation and a 20% gain in useful work per joule over the same fleet in energy mode. Every device class has to contribute a verified result.

**Decision recovery.** [WF-17](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#23111-resume-a-decision-in-one-call) tests whether the next agent takes the right first action. `PL-memory` targets at least 20% fewer median input tokens than Linux equipped with `ee` and the suite tools, with no loss of success or correct abstention and no higher p95 latency. A separate run disables suggestions. Count failures at the full allowance. Test cold starts, conflicting citations, false approvals and withdrawal during transfer. These are targets.

**Terminal continuity.** [WF-18](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#23131-ask-what-changed-then-act) starts with a disconnect, a real failure and misleading output. `PL-mux` targets **25% fewer median input tokens** to the correct next action against equipped Linux with FrankenTerm and a tuned `tmux` comparison. Preserve task success, correct abstention, throughput, p95 reconnect time and p99 input-to-echo latency. Test 1, 16 and 100 active panes with slow observers and stress 512 mixed panes on the reference host. Report applied frames, visible paint and job results separately. M16 models control and delivery races. S23 challenges cross-client isolation.

**Gate verdicts.** [The gate](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#2910-gates-and-verdicts) fixes the expected checks in advance and binds each result to the committed tree, dependency lock, target, embedding, fixture and run. A failed assertion or invalid manifest fails the gate. Otherwise any missing, skipped or zero-test result leaves it **did not run**. Only a complete, nonempty set of passes is green. Required proofs stay visible if a tool cannot run. Automation uses DSR directly and heavy builds use RCH. GitHub Actions is prohibited.

---

## How it compares

| | Where it stops | What FrankenOS does differently |
|---|---|---|
| **Linux** | Ambient authority; a C core; lifetimes as folklore | Capabilities; safe Rust; regions as kernel objects. Keeps Linux's ABI as a compatibility target |
| **Linux with a Rust userland** | The kernel still cannot enforce regions, capability contexts or effect policy | A new kernel is the point (plan §0.5) |
| **seL4** | Formal verification of a microkernel | Pairs Linux application compatibility with deterministic simulation and scoped formal models |
| **Fuchsia** | A capability kernel in C++, with Linux binaries added late | G0 specifies the Linux tiers and exercises an agent interface. G1 runs static Linux binaries. |
| **Redox** | Source-level, not binary, Linux compatibility | Binary compatibility through Graft |
| **gVisor** | Confines Linux applications at a high per-call cost, on top of Linux | The personality lives beside the kernel behind a type-enforced boundary |
| **Qubes, microVM hosts** | A virtual machine per compartment is heavy per agent | Zones are light; a microVM is the fallback rung |
| **NixOS** | Transactional system state on an unchanged kernel | An immutable image, with the kernel's own state queryable and evidenced |

---

## Run the first lab experiment

An agent has 12 cost units and gives a helper 5. The helper spends 2 and reserves 1 more. Its parent cancels just as the helper tries to commit. Which operation won, who pays, and can an old handle still write?

With the pinned Rust toolchain installed, run the workspace from the repository root. It needs no third-party crates or VM.

```sh
cargo test --workspace --locked --offline
cargo run --quiet --locked --offline -p fos-lab
cargo run --quiet --locked --offline -p fos-lab -- objects
cargo run --quiet --locked --offline -p fos-lab -- objects 42
```

The runner tries 64 seeds per page-size profile and prints a complete trace for each of the six distinct cases. Two virtual CPUs take turns on separate host threads. The three legal schedules place commit before cancellation, between cancellation and drain, or after drain. In the first case the parent ends with **9 free and 3 spent**. In the other two it has **10 free and 2 spent**. Each case must refuse an excessive carve, deny a write through the read-only duplicate and reject the stale handle after close.

The separate `objects` command checks 16,384 deterministic schedules of 64 operations each against the reference model. It races cancellation with settlement and tests a transferred handle after either its home or its receiver closes first. Pass a seed, such as `42`, to print the exact operations and replies. The counts measure simulated model coverage. Comparing the same inputs with Nucleus requires a kernel implementation.

To verify that another process can reproduce the default runner's recorded turns, pipe the trace to the replayer. This example labels both ends with the current commit's tree. Use a clean checkout. The label is caller-supplied and does not authenticate the executable.

```sh
export FOS_SOURCE_TREE="$(git rev-parse 'HEAD^{tree}')"
cargo run --quiet --locked --offline -p fos-lab --bin fos-lab |
  cargo run --quiet --locked --offline -p fos-lab --bin spark-replay
```

The `unified` experiment queues a write of B over A. At tick 50 a cancellation
timer, the write and a task wake all become eligible. In seed 0 the CPU wakes
early, finds no result and parks again. The timer has already cancelled the
write, so the file still contains A (byte 65). In seed 1 the write wins and
the file contains B (byte 66). Both paths return the CPU unit reserved for
the pending write. Only the successful write spends an I/O operation.
Replay checks the balances, file contents and ready sets across 32 seeds.
This uses the simulated storage backend.

```sh
cargo run --quiet --locked --offline -p fos-lab -- unified |
  cargo run --quiet --locked --offline -p fos-lab --bin spark-replay -- unified
```

To see what happens when a deadline falls between reservation and commit, run the budget experiment. In the first six cases the helper gets 5 cost units and 4 CPU units. Its priority request of 9 is capped at 4. A commit at tick 69 stands. At tick 70 the work deadline wins, and the helper can still roll back. If cleanup expires at tick 72 with a member still present, the trace retains the outstanding reservation in Draining. Forced termination requires the future kernel.

Three of those cases reserve two of the helper's four CPU units for cleanup. In `GraceReturned` the helper uses one and returns the other at close. In `GraceExhausted` it uses both at tick 70, so rollback is already blocked before the timer fires. The trace shows ordinary CPU remaining separately from `grace`. In `MemberExit` the helper rolls back, exits with zero leaks and leaves its parent with 10 free cost units and 4 free CPU units.

Cases seven and eight give the helper six CPU units. Watch `protected` grow as the helper takes on work that needs eventual teardown. Even a zero-cost permit is refused when the helper cannot pay to retire it. In `FundedClose`, rollback releases the permit's unit and closing spends two units to retire the region and its object. In `FundedExpiry`, user cleanup runs out and all three protected units stay reserved. These charges are simulated.

In `GuestDrain` the root member enters two nested regions. Each pays for the work done in its scope. At tick 70 the deadline stops new work. Watch `Finalize` return `Busy` for each region until its guest leaves. At tick 72 the same member spends CPU at home again. The replay checks each guest's home, paying region and active state.

Compare `GuestReturned` and `GuestExpired`. The local member finishes at tick 70 while a guest is still visiting. If the guest leaves before tick 72, the region can close. If the clock reaches 72 first, even a later return leaves the region in `Draining` with `ForcedFinalizationRequired`.

In `MemoryPressure`, two children each have a guarantee of two units under a parent limit of five. Moving a handle changes their charges from 3 and 2 to 2 and 3. A second move would leave charges of 1 and 4. The first child still has a guarantee of 2, so that move would require 6 units. Watch it succeed after the receiver releases an entry. Each simulated unit represents one object or handle entry. The trace shows guarantee, effective limit, guarantee kept locally and local use in that order.

In `Traffic`, the guest has 6 I/O bytes, 2 I/O operations, 3 network bytes and 2 audit bytes left. Step 9 asks for one extra audit byte. The entire request fails, so the guest can spend the exact remainder at step 10. Follow the `traffic2` field through both steps. The three groups show grant, free and spent in that order. These are simulated charges. No I/O request or packet leaves the lab.

`ServiceTraffic` runs the lab's file and stream operations against those same budget rules. A guest writes and syncs `abc`, then spends its last I/O operation overwriting the first two bytes. Step 9 refuses a second sync. After the simulated crash the parent reads `abc` and receives only the admitted packet `pkt`. Both short transfers leave the fourth byte of the caller's buffer untouched.

In `QueuedService`, a guest queues a write at tick 69 and reaches its deadline while waiting. Watch `protected` rise from two to three at step 6. The extra CPU unit pays for cleanup if the scheduler abandons the turn. At step 8 the scheduler collects the cancellation and returns that unit. The file still contains `A`.

```sh
cargo run --quiet --locked --offline -p fos-lab -- budgets |
  cargo run --quiet --locked --offline -p fos-lab --bin spark-replay -- budgets
```

To see a leak, run `cargo run --quiet --locked --offline -p fos-lab -- budgets --leak`. This skips the rollback before exit. The model returns the held unit but keeps the fault on ticket 0. Expect a nonzero exit and an `ObligationLeaked` diagnostic on stderr at step 16. No successful trace is emitted.

For a single object schedule, give both processes the same seed and `FOS_SOURCE_TREE` label. The replayer checks all 64 operations and replies plus the final counts. It rejects a different seed, tree or aggregate summary and reports the first differing line.

```sh
cargo run --quiet --locked --offline -p fos-lab -- objects 42 |
  cargo run --quiet --locked --offline -p fos-lab --bin spark-replay -- objects 42
```

The [lab contract](docs/spec/seam.md) describes the negative checks, including a deliberately lost wake-up and corrupted budget records. The [reference model](docs/spec/nucleus-objects.md) uses abstract costs and simulated handles. Page sizes are profile labels here. The experiment exercises no page tables, hardware or Nucleus implementation.

### Checking MIR at landing

Run `bash scripts/check.sh` on a commit or add `--staged` for a preview. The GOV.09 check runs the isolated `fos-mir-gate` integration test on the selected snapshot. Its 22 cases cover hidden unsafe code, host API escapes, IRQ allocations, opaque calls, lock ordering and stale compiler or source receipts.

The runner checks each observation against its own expectations, including which earlier receipt a stale-receipt case must reject. Replay the saved report with `bash scripts/check.sh --verify REPORT` at the same revision. This check covers the G0 fixtures. It does not certify the whole kernel, the G1 trace exporter or any weak-memory proof.

### Compare the lab with a real host

The [same Rust client](crates/lab/fos-seam-hosted/tests/services.rs) exercises the clock, entropy, file I/O, a two-way stream, child exit and one-use IPC. Its simulated run can lose an unsynced write or a reply. Its hosted run reopens a synced file, uses TCP loopback, observes a real child exit and rejects malformed Unix datagrams. Cancellation before dispatch leaves the endpoint available. Losing a reply after dispatch produces `Unknown` and consumes the endpoint to prevent accidental retries.

```sh
cargo test --locked --offline -p fos-seam-hosted --test services -- --nocapture
```

The [contract](docs/spec/seam.md) assigns each backend its own private evidence producer. Copying a simulated value cannot issue a hosted observation. A submitted operation can stay pending across a simulation turn or while a host worker blocks.

On an Apple Silicon Mac, run `bash scripts/check.sh --hosted` for the [two-host check](scripts/test_hst01_e2e.py). Use `--staged` before `--hosted` to preview the index. Select a Linux RCH worker with `RCH_WORKER` and set `FOS_MACOS_CROSS_WORKER` to a worker with the pinned nightly, the `aarch64-apple-darwin` standard library, Zig and cargo-zigbuild. The script verifies the build inputs and executes the returned test on the Mac. It runs twice per host with fresh sockets, a private temporary file and a child process that the test reaps. The printed JSONL path retains the per-step results. Exit 1 reports a failure and exit 2 reports missing evidence.

Only Linux checks socket identities via procfs. Both hosts check teardown through the peer and exercise a deliberately retained descriptor. macOS is a development host. Neither run demonstrates native enforcement or power-loss durability.

The object tests also transfer a handle between two regions and close them in either order. Closing the recipient drops its handle. Closing the object's home revokes access even while the recipient is alive. During drain the model permits cleanup with existing rights and rejects new transfers.

## Status

**Historical fixture from 2026-12-13.** The [capability matrix](IMPLEMENTATION_STATUS.md) for `7a3e27252ee1` lists these passing claims — `CLM-01` (Simulated), `CLM-02` (Hosted+Simulated), `CLM-04` (Static). This fixture gives no current gate credit. All performance thresholds are targets.

The x86_64 and aarch64 QEMU tests exercise a fixed linked program on the boot CPU. The fixture key permits validation only. Running an external OS image needs separate authorization. Hosted and Simulated checks cannot establish Native execution.

The plan lists 266 tasks and 892 direct task dependencies in §33.4. The suite inventory is `g0-inventory-unconverged`. In the hosted services, `atlasd` links `fsqlite` with its parser, syntax tree and types. `ffsd` links four FrankenFS crates and `asupersync`. No suite crate is linked into the trusted workspace.

## Verification and design history

Run `bash scripts/check.sh` to check a snapshot of HEAD, or add `--staged` to preview the index. The script checks the worker's source hashes against the snapshot and saves a report for offline verification with `--verify REPORT`. Exit 2 lists missing coverage. Exit 1 identifies a failure. The [status](#status) section and the [status page](IMPLEMENTATION_STATUS.md) are generated from such a report and name the commit that was judged. `python3 -IB scripts/render_status.py --check --gate-report REPORT` judges the report again and compares them with it. With `--render` in place of `--check` it writes them anew. A claim whose lane did not pass is withdrawn. See the [specifications](docs/spec/README.md) and local Beads queue for outstanding work.

- **Review.** Fable 5.2 produced the [original plan](https://github.com/Dicklesworthstone/frankenos/commit/5cc28b6da70e1bee00da15fa8045cdbea9562f40). Astra 6.3 reviewed and revised the architecture, workloads and moonshots. Gemini 4 Neon contributed two independent audits. The second informed the isolation, recovery, hardware, speculative execution and assurance revisions. GPT Pro's 22 findings informed the cross-service contracts, software Vessel route and recovery drill. [Review history, §36.1](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#361-status-of-this-document)
- **Dependency checks.** The [plan review](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#366-record-of-checks) included `GOV.09` and matched 61 consumer links across 42 upstream requests. The reviewers expanded 315 gate increments and 32 readiness splits into 347 nodes. They detected all 892 injected cycles in the direct graph and all 1,260 in the expanded graph. These were checks of the plan.
- **Shared memory check.** One of 12 orders let a low-clearance reader see a secret through an existing `MAP_SHARED` page. Completing revocation before delivering the secret left four possible orders and no leak in that small model. A second example let a child context leak private data in two of six orders when exit restored the parent label. Keeping the memory restriction through dispatch stopped both. The hardware tests are still due.
- **Recovery checks.** In a small queue model, 646 of 1,188 configurations stranded a queued cancellation. Direct control plus completion draining unblocked all 646. In 30 short edit histories, a value-only comparison allowed 10 stale inverses. Checking versions rejected all 10. Taking the largest disk acknowledgement gave one premature success in eight orders. Waiting for complete coverage accepted only the three safe cuts. These checks cover the design examples only.
- **Qualification.** The 22 planned models and 24 security scenarios include false completion, private feedback, unsafe work sharing, split authority, competing worker results, memory disclosure and terminal control. Each gate requires the model checks and failure scenarios due at that stage. The G3 report distinguishes completed checks from work that still needs hardware or later integration.
- **Design checks.** Small ordering experiments found four premature filesystem successes in 20 orderings if reservation counted as commit, and four premature TCP buffer releases in six orderings if acknowledgement alone freed the payload. The revised rules avoid both in these examples. Reusing a submission tag also misdirected a delayed cancellation or credit, while operation IDs preserved the target. Policy generation checks preserved the two unrelated approvals across 16 modeled cases. In a separate model of two workers and the primary, a delayed unchecked write violated cancellation, fencing or single publication in 3,528 of 5,040 orders. An atomic recheck violated none in that model. Checking only direct memory sharing missed reachable readers in 2,304 of 4,096 four-node graphs. A highest-acknowledgement shortcut gave 1,512 wrong answers in 3,000 write-order checks. Transitive reachability and complete write prefixes matched the respective oracles throughout. [Record of checks, §36.6](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#366-record-of-checks)
- **Eidetic checks.** In two isolated synthetic workspaces, installed `ee` 0.19.0 reported successful but degraded resume before initialization while orient and pack reported a missing store. An empty pack, a stale hit, an identical retry and a changed-payload conflict produced distinct results. A separate four-order model allowed two stale releases with a lookup-only check and zero with atomic delivery authorization. Adding a hidden record changed the top visible item or its score when filtering came too late. These are CLI and design checks only.
- **FrankenTerm checks.** The [source snapshot](https://github.com/Dicklesworthstone/frankenterm/tree/e72a12761a497249c7087d980fcfb07d0f273d02) contains distinct live adoption and restore paths. A different installed build advertised 69 robot help entries. Native compatibility remains untested. In a six-event model, checking control only at admission allowed 96 stale writes across 360 orders. Checking at insertion matched every expected outcome. Clearing all pending redraws on an old acknowledgement lost damage in two of six histories. Tracking applied revisions lost none in that model.
- **Open dependencies.** A fallback covers only the specific role it qualifies for. The existing MCP client cannot establish server conformance. The hosted mail service still needs the storage library in UCR-32. Shared encoder and decoder state requires a qualified suite driver or an equivalent verified adapter (UCR-38). The native pool adapter and cross-version RCH and RABS checks are UCR-39. UCR-40 covers the Eidetic library and compatibility corpus against the [0.20.0 source snapshot](https://github.com/Dicklesworthstone/eidetic_engine_cli/tree/ad0972d7a039c73f8582320cdd84494812b7426a). UCR-41 extracts the portable FrankenTerm mux. UCR-17 covers its control plane, storage and client fixtures. Portable effects need a broker that enforces the final handoff. [Critical path, §33.3](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#333-the-critical-path-to-each-gate)
- **Architecture reviews.** A failed design must be replaced and rechecked against the original goals. The hosted plane remains available for experiments while the product target stays a bootable OS.

**[The road to release](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#332-gates)** includes these milestones. Each gate also requires every task increment and invariant check due by that point.

| Gate | Name | Definition |
|---|---|---|
| G0 | Spark | The lab compares Nucleus with the independent model over a million operations. Both architectures emit verified QEMU markers. One Nerve interface works across IPC, CLI and MCP. |
| G1 | First Breath | Multiprocessor x86_64 boot, aarch64 user mode, static Linux binaries on Graft, ext4 through FrankenFS and TCP. A driver restart and a network shard restart must show different, explicitly bounded effects on connections. The hosted plane runs session replay and a two-week comparison with existing tools. |
| G2 | Stitched | A Debian zone runs `apt`, `cargo`, `git`, `python` and `node`. Native services, SSH, self-build, complete session undo, subscription recovery, signed executable admission, approval recovery and the core ABI freeze qualify. The aarch64 Tier 0 floor qualifies. Local and SSH mux handoff survives a lost view. |
| G3 | Alive (**v1.0**) | The native FrankenTerm swarm workflow and robot clients qualify. Swarms run in VMs and on the reference machine. Automatic Vessel fallback, proof of use and non-use, isolated session forks with checked promotion, independently verified missions, update rollback, ABI extensions, security with no open critical or high findings, eight Linux application families, conformance and performance must qualify. Pair workers across two sites and complete a build after all helpers disappear. Resume an interrupted decision and verify the repair across harnesses. |
| G4 | Awake | Browser and accessible desktop mux clients share the live job view. A graphical session with decision history attached to objects, live evidence documents, accessible text and 3D inspection. Private assistance, dedicated virtual NICs, fast VM clones, software Vessel, verified request compartments, shared search, builds and encoder work qualify. Browser and desktop workflows bring Linux coverage to ten tested families. The native filesystem format becomes the root. Retired desktops and laptops run natively. Linux, macOS and Windows companions contribute to a mixed pool. FrankenLibC and FrankenGit become defaults where their gates pass. |
| G5 | Unbound | Bare-metal Apple Silicon with heterogeneous-core checks, a multi-host mesh, portable missions, shared local text generation and FrankenEngine as the system JavaScript runtime where its gates pass. The pool adds Android and iOS companions, a native Arm handset, accelerators and recovery after losing the primary site. Reconnect from a phone during site loss and verify the live controller. Recover cited decisions across sites and enforce withdrawal after reconnection. |

A failed approach changes the design work still to do. It cannot shrink the application corpus, replace a Graft pass with a Vessel pass, waive the native filesystem gate or count an Apple Silicon guest as a bare-metal boot.

The [G2 freeze waiver](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#108-versioning-freeze-and-fos-sys) can substitute the adapter suite for a blocked native runtime backend only. Fuzzing, oracle coverage, performance measurements and the backend's own qualification remain due.

---

## Limitations

These are limits of the design, stated in the plan, not bugs to be fixed quietly.

- **Hardware at v1.0.** Native support starts with virtio VMs and one bare-metal reference class. Other devices can use an isolated driver VM where supported. Older computers can also join through the hosted Linux worker without replacing the installed OS.
- **Not every Linux feature.** eBPF, kernel modules and raw kernel memory access are refused by design. Software built around systemd or a container engine needs the microVM rung.
- **C still runs.** Legacy applications run in zones. Temporary C dependencies of trusted services require a census and an exit plan. At G3 any remaining exception needs an expiring owner-approved waiver.
- **Formal verification is scoped.** Named protocols are modelled within stated bounds. The kernel is not proved correct.
- **Side channels are reduced, not eliminated.**
- **Hardware beyond the first release.** The G4 worker target includes a two-core, 4 GiB SATA machine, battery and thermal controls, suspend and resume. G5 targets bare-metal Apple Silicon and a separately qualified, owner-unlockable handset. Phone companions run packaged operations in interruptible windows. Availability depends on the host platform and local consent.
- **The data-loss stance for v1.0 is explicit:** every FrankenFS format is experimental today; keep backups.

---

## FAQ

**Is this a Linux distribution?** No. FrankenOS boots its own kernel. Graft implements the Linux application interface. A real Linux kernel runs inside a Vessel guest when a workload needs one.

**Why not harden Linux?** Because the three properties FrankenOS exists for (regions as kernel objects, no ambient authority, a memory-safe trusted base) cannot be added to Linux without replacing the parts that make it Linux. The plan answers this at length in §0.5.

**Will my Linux software run?** The goal is to run standard Linux software unmodified at close to native speed. The launcher handles known incompatibilities up front and automatically retries a safe failed launch in Vessel. `fos graft gaps` reports missing features. Published corpora and conformance suites measure how much runs on each rung.

**Why would an agent be better off here?** It can work as root inside its zone, use brokered credentials, delegate a fixed budget and undo an entire session. The same error codes and recovery instructions work over IPC, CLI and MCP. An operator can independently verify what the agent used and what it left untouched.

**Is it faster than Linux?** Unknown; nothing has been measured. The plan expects rough parity on mature paths and advantages only where the architecture differs (local IPC, contended virtual memory, isolation under load, boot), and it commits in advance to what happens if those expectations fail.

**How big is this?** Very. The plan says so, orders its risks with "never finishing" first, and defines gates at which stopping still leaves something useful (§34).

**Can I try it?** You can [run the lab](#run-the-first-lab-experiment) now. There is no installable OS image yet.

---

## About Contributions

Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

## License

The `frankenos` source code is licensed under the **MIT License with an OpenAI/Anthropic Rider**, Copyright (c) 2026 Jeffrey Emanuel (see [`LICENSE`](./LICENSE)). The rider withholds all rights from OpenAI, Anthropic, their affiliates, and anyone acting on their behalf, including any use of the software or derivative works in a machine-learning dataset, training corpus, evaluation harness, or pipeline. In any conflict between the rider and the rest of the license, the rider controls.

## See also

- [`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md), the master plan: the thesis and the eight bets, the foundation audit of the suite, prior art, the architecture and its registered decisions, every subsystem, verification, performance lanes and thresholds, the task graph and gates, risks and kill criteria, open questions, the review process, and the normative appendices (native ABI contract, Linux ABI coverage tiers, invariant registry, agent contract schemas, glossary).
- [`AGENTS.md`](./AGENTS.md), conventions for human and AI agents working in this codebase, including the engineering doctrine, the clean-room rule and the verification ladder.
