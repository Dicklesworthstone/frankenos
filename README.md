# frankenos

<div align="center">

[![License: MIT + Rider](https://img.shields.io/badge/License-MIT_+_OpenAI/Anthropic_Rider-blue.svg)](./LICENSE)
[![Rust Edition](https://img.shields.io/badge/Rust-2024_Edition-orange.svg)](https://doc.rust-lang.org/edition-guide/rust-2024/)
[![toolchain: nightly](https://img.shields.io/badge/toolchain-nightly-purple.svg)](./rust-toolchain.toml)
[![unsafe: ledgered boundary crates only (design rule)](https://img.shields.io/badge/unsafe-ledgered_boundary_crates_only-informational.svg)](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md)
[![deps: closed universe](https://img.shields.io/badge/deps-closed_universe-black.svg)](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md)
[![status: planning](https://img.shields.io/badge/status-planning-lightgrey.svg)](#status)

**A new operating system in memory-safe Rust: a new kernel, a capability-native service plane built on asupersync and FrankenSQLite, unmodified Linux applications running inside confined zones, and AI agents as first-class principals. FrankenOS is where the whole FrankenSuite comes together.**

</div>

> **Status: planning. No FrankenOS code exists yet.** This repository holds the design ([`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md), version 0.1, zero external review rounds so far), the agent rules ([`AGENTS.md`](./AGENTS.md)), the licence and the toolchain pin. Nothing below can be run today. See [Status](#status).

> **A note on tense (read this first).** Apart from the Status section, this README is written in the **present tense, as if the design in the plan were fully realized**: the v1.0 target state in which every gate is green. That is a deliberate choice, used across the FrankenSuite, so that the document describes the finished system and is trued-up in place as milestones land instead of being rewritten. It is not a claim that any of it works now. The [Status](#status) section is the only part that describes the present, and no performance figure appears anywhere in this file, because none has been measured.

---

## TL;DR

**The problem.** Every mainstream operating system was designed for a world that no longer exists.

- *The user was a person at a terminal.* Authority is ambient: a process can do anything its user can. Today the busiest "user" on a development host is an AI agent that runs for hours unattended, executes code it just downloaded, reads text written by strangers, and holds its owner's credentials. Linux offers nothing between "full authority" and "cannot work".
- *The system was written in C and trusted.* The kernel, libc, the SSH daemon, the TLS library and the package manager are memory-unsafe code on the path of every byte.
- *Concurrency was the application's problem.* Processes, threads, descriptors, signals, control groups, namespaces and sockets are separate mechanisms that grew at different times. Nothing guarantees that killing a job leaves no orphan process, half-written file or held lock.

Linux cannot be repaired on these axes from inside; its authority model, its lifetime model and its C core are load-bearing. The projects that fixed one axis each stalled on another: a proved microkernel with almost no software, a capability kernel that needed a decade to run Linux binaries, a Rust microkernel without binary compatibility, a sandbox that pays a large cost on every system call.

**The solution.** FrankenOS is a new kernel and a new system above it, in which:

| | FrankenOS |
|---|---|
| Memory safety | `unsafe` Rust exists only in **Frame**, a small ledgered hardware layer, and in a short enumerated list of boundary crates (SIMD kernels, the allocator, the syscall stubs, the C-ABI edge of libc). The kernel above Frame, the Linux personality, the SSH daemon, TLS, the filesystem and the network stack are safe Rust. |
| Lifetimes | Regions, obligations, budgets and cancellation are **kernel objects**, with asupersync's semantics. Closing a region ends everything it owned. "Kill the job and nothing is left" is a kernel guarantee. |
| Authority | No ambient authority. Everything is a capability, and a capability context (`Cx`) accompanies every system call and message. |
| Linux software | Unmodified Linux binaries run in **zones** through **Graft**, a Linux system-call personality. Root inside a zone is root of nothing else. Whatever Graft cannot run starts in a microVM with the same command. |
| C code | Still runs, because the world's software is written in it, but only inside a zone, where it can damage one discardable branch. FrankenLibC replaces a program's libc whenever that program qualifies. |
| Policy | Decided on **effects** ("publish this branch", "send to this host"), not on system calls. Each consequential effect has a durable intent before it and a receipt after it. |
| State | **Witness**, an append-only hash-chained log, is the truth. **Atlas** is its SQL view: query the whole system, as of any retained moment, and subscribe to changes. |
| Agents | Kernel principals with budgets, mailboxes, enforced file leases and a workspace branch each. One interface definition yields an IPC interface, an MCP tool and a CLI command with one contract. |
| Undo | An agent's workspace is a filesystem branch and its actions are journaled. A session can be replayed, explained and, for everything reversible, undone. |
| Hardware | Built for many cores and NVMe: no global kernel lock, per-core data paths, completion-based I/O, polled user-space drivers. |
| Verification | The whole system runs under a deterministic simulator. A concurrency failure in the kernel is a seed that replays exactly. |
| Dependencies | Closed universe: `core`, `alloc`, `std`, a pinned nightly, and the FrankenSuite. The kernel admits no external crate at all. |

---

## A day on FrankenOS

```console
$ fos zone create dev --image debian:stable     # an ordinary container image
$ fos run --zone dev -- apt install build-essential
$ fos run --zone dev -- cargo build --release    # unmodified Linux binaries, through Graft

$ fos swarm start --repo https://example.org/project.git --agents 12 --budget team-day
# Each agent gets a zone, a workspace branch, a mailbox and a slice of the budget.

$ fos situation                                  # one anchored summary of the system
$ fos atlas query "select id, resource, consumed from budgets order by consumed desc limit 10"

$ fos approve list                               # effects waiting for a human
$ fos audit session 7f3a                         # what it touched, and proof of what it did not

$ fos session undo 7f3a                          # revert everything reversible; list the rest by name
$ fos swarm stop                                 # close the region: nothing remains
```

The commands are illustrative of the design. Their exact arguments are fixed by the interface definitions when those are written (plan §23).

An agent that runs `npm install` on a dependency tree it has never seen runs the install scripts as zone-root. Network egress passes the egress broker; registry credentials are added by the broker and never enter the zone; files written outside the workspace branch do not exist. If the package is malicious, the damage is one discarded branch.

---

## The eight bets

FrankenOS is not one trick. It is the composition of eight bets, each with a kill criterion stated in advance (plan §0.3, §34.3).

| | Bet | In one sentence |
|---|---|---|
| **B1** | One lifetime model, kernel to application | A process tree, an I/O operation, an IPC call and a resource grant are instances of one mechanism: regions with obligations and budgets. |
| **B2** | Memory-safe to the metal | `unsafe` is confined to Frame and a short enumerated list of boundary crates, and every site is in a ledger that a gate checks. |
| **B3** | Linux compatibility as a contained personality | Graft runs Linux software inside zones; it can never hold authority the zone lacks. |
| **B4** | No ambient authority; effects are the unit of policy | Capabilities everywhere; Warden decides consequential effects. |
| **B5** | State is queryable, versioned and evidenced | Witness is the truth; Atlas is a rebuildable SQL view of it. |
| **B6** | Agent-native by construction | Agents are principals; every interface obeys one machine-first contract. |
| **B7** | Built for 128 cores and NVMe from the first line | Per-core everything; cores are spent to save cycles. |
| **B8** | Deterministic and verifiable by construction | The simulator comes before the feature, always. |

---

## How it works

```
┌────────────────────────────────────────────────────────────────────────────────────┐
│ ZONES — capability-confined environments; each is a region with a budget and labels │
│                                                                                    │
│  agent zone (×N)        dev zone                 net-facing zone     system zone   │
│  ┌──────────────────┐   ┌─────────────────────┐  ┌───────────────┐  ┌───────────┐  │
│  │ agent harness    │   │ cargo git python    │  │ fos-sshd      │  │ native    │  │
│  │ tools, shells    │   │ node apt (ELF,      │  │               │  │ services  │  │
│  │ workspace branch │   │ unmodified)         │  │               │  │           │  │
│  └──────────────────┘   └─────────────────────┘  └───────────────┘  └───────────┘  │
│   Rung 0 native │ Rung 1 Linux ABI + FrankenLibC │ Rung 2 Linux ABI + image libc    │
│   Rung 3 real Linux kernel in a Vessel microVM                                      │
├────────────────────────────────────────────────────────────────────────────────────┤
│ SERVICE PLANE — asupersync programs; one principal and one manifest each; Nerve bus │
│  Warden   Witness   Atlas   Depot   ffsd   blockd   netd   drivers   Vessel   ...   │
├────────────────────────────────────────────────────────────────────────────────────┤
│ NUCLEUS — safe no_std Rust, one address space                                       │
│  objects + capabilities │ regions · obligations · budgets │ scheduler │ VM + page   │
│  cache + pager │ IPC + completion rings │ VFS core │ socket objects │ Graft         │
│  (Linux personality, one confined instance per Linux zone)                          │
├────────────────────────────────────────────────────────────────────────────────────┤
│ FRAME — the kernel's unsafe code, ledgered: boot, MMU, traps, context switch,       │
│  interrupts, timers, SMP, IOMMU, virtualization extensions                          │
└────────────────────────────────────────────────────────────────────────────────────┘
        x86_64 (UEFI, ACPI)            aarch64 (UEFI, device tree)          fos-lab
```

**Four layers.** *Frame* turns hardware into safe typed interfaces and is the entire `unsafe` trusted base of the kernel. *Nucleus* is mechanism: objects, capabilities, regions, scheduling, memory, IPC. It holds no filesystem format, no network protocol and no policy. The *service plane* is where the suite's code runs: each service is a restartable process, a named principal with a least-authority manifest. *Zones* are where applications live.

**Ten named subsystems.**

| Name | What it is |
|---|---|
| **Frame** | The ledgered hardware layer |
| **Nucleus** | The safe kernel |
| **Graft** | The Linux personality, one confined instance per Linux zone |
| **Vessel** | The hypervisor and its small user-space monitor: microVMs for what Graft cannot run, and for drivers FrankenOS lacks |
| **Nerve** | The system bus and its interface language |
| **Witness** | The append-only, hash-chained record of what happened |
| **Atlas** | Queryable system state on FrankenSQLite |
| **Warden** | The policy and effect broker |
| **Depot** | The content-addressed store for images, packages, sealed executables and models |
| **Glass** | The compositor |

**The compatibility ladder.** A program runs on the highest rung it qualifies for, and the choice is recorded:

| Rung | What runs | Isolation |
|---|---|---|
| 0 | Native FrankenOS programs | Capabilities |
| 1 | Linux binaries with FrankenLibC | Zone, plus libc's safety membrane |
| 2 | Linux binaries with their image's own libc | Zone |
| 3 | A real Linux kernel in a microVM | Virtual machine, which is itself a zone |

**The placement rule.** The kernel holds mechanism and the kernel half of hot paths. Anything with policy, protocol complexity, a storage format or a `std` dependency is a service. Every placement of a data path is a measured decision with a named benchmark gate; a path that misses its gate moves.

**Three embeddings, one codebase.** The same kernel and service code runs under the deterministic simulator (`fos-lab`), hosted on Linux or macOS (the service plane only, for early use and as a permanent comparison), and natively. Every result is typed by where it came from.

---

## The FrankenSuite, composed

FrankenOS is the amalgamation of the suite. The plan's audit (§3) records what each project can do today, and its suite map (§28) gives every project a role, including the honest answer "none".

| Project | Role in FrankenOS |
|---|---|
| **asupersync** | The semantic model of the kernel; the runtime of every service; the lab runtime; QUIC, TLS, RaptorQ |
| **ATP** (from asupersync) | The default file transfer system (`fos transfer`) |
| **FrankenSQLite** | The engine under Atlas |
| **FrankenFS** | The filesystem engine inside the `ffsd` service |
| **FrankenLibC** | The memory-safe libc for Linux zones |
| **franken_firmware** | The boot journal, the update state machine, the hardware-abstraction patterns |
| **FrankenTUI** | Every text interface, including the system console |
| **franken_markdown (fmd)** | Fonts, shaping, document rendering and the display-list protocol |
| **franken_threed** | The scene and GPU crates under the native 3D renderer |
| **FrankenGit** | The SSH daemon's protocol core now; the default git as its client porcelain lands |
| **FrankenEngine / FrankenNode** | The sandboxed extension runtime first; the system JavaScript runtime when its gates pass |
| **FrankenGraphDB, frankensearch** | System graph views; session, code and document search |
| **flywheel_connectors** | External connectors as packaged services in zones |
| **pi_agent_rust, fastmcp_rust, toon_rust** | The built-in agent, the MCP gateway, the default output format for agents |
| **Agent Mail, dcg, the session and swarm tools** | Their mechanisms become operating-system objects: mailboxes, enforced path leases, sessions, swarm control |
| **The inference engines** | One local inference service |

Suite components replace incumbents through a **rollout ladder** (`Shadow → Validated → Fallback → Primary → Sole`), each stage with a measurable gate. Until a component reaches `Primary`, the incumbent (stock git, Node, the image's libc) keeps running inside a zone.

---

## How it compares

| | Where it stops | What FrankenOS does differently |
|---|---|---|
| **Linux** | Ambient authority; a C core; lifetimes as folklore | Capabilities; safe Rust; regions as kernel objects. Keeps Linux's ABI as a compatibility target |
| **Linux with a Rust userland** | The kernel still cannot enforce regions, capability contexts or effect policy | A new kernel is the point (plan §0.5) |
| **seL4** | Proved, with very little software | Runs Linux software from the start; verification is simulation-first with scoped formal models |
| **Fuchsia** | A capability kernel in C++, with Linux binaries added late | Linux compatibility and agents are first-class from the first gate |
| **Redox** | Source-level, not binary, Linux compatibility | Binary compatibility through Graft |
| **gVisor** | Confines Linux applications at a high per-call cost, on top of Linux | The personality lives beside the kernel behind a type-enforced boundary |
| **Qubes, microVM hosts** | A virtual machine per compartment is heavy per agent | Zones are light; a microVM is the fallback rung |
| **NixOS** | Transactional system state on an unchanged kernel | An immutable image, with the kernel's own state queryable and evidenced |

---

## Status

**Planning.** As of plan version 0.1:

- The plan exists. It has been cross-checked mechanically (dependency graph, identifiers, cross-references) and has had one internal review round: four agents that had not seen the drafting context returned 105 findings, which were integrated; the integrated text has not itself been reviewed (plan §36.6). It has had **no** external review rounds; the method calls for four or five before any code is written (plan §36).
- No workspace, crate, test or image exists.
- Every performance threshold in the plan is a target, not a measurement.
- Several suite components are not yet fit for their planned roles. The plan lists each gap as an upstream change request with a fallback (§3.6).

**The road** (plan §33.2). Gates, not dates:

| Gate | Name | Definition |
|---|---|---|
| G0 | Spark | The simulator runs the object and region model under oracles; both architectures print a boot marker in QEMU |
| G1 | First Breath | A multiprocessor kernel boots; static Linux binaries run on Graft; an ext4 root through FrankenFS; TCP works; the hosted service plane is in daily use |
| G2 | Stitched | A Debian zone runs `apt`, `cargo`, `git`, `python`, `node`; native state, policy and agent services; SSH in; FrankenOS builds itself inside a zone |
| G3 | Alive (**v1.0**) | An agent-swarm host on virtual machines and on the bare-metal reference machine, with performance, conformance and security gates met |
| G4 | Awake | A graphical session; the native filesystem format as root; FrankenLibC and FrankenGit as defaults where their gates pass |
| G5 | Unbound | Bare-metal Apple Silicon; multi-host mesh; FrankenEngine as the system JavaScript runtime where its gates pass |

---

## Limitations

These are limits of the design, stated in the plan, not bugs to be fixed quietly.

- **No general hardware support at v1.0.** Virtual machines through virtio, and one bare-metal reference class. Other hardware is reached through a driver virtual machine or not at all.
- **Not every Linux feature.** eBPF, kernel modules and raw kernel memory access are refused by design. Software built around systemd or a container engine needs the microVM rung.
- **C still runs.** Inside zones. The claim is containment and replacement over time, not that C is gone.
- **Formal verification is scoped.** Named protocols are modelled within stated bounds. The kernel is not proved correct.
- **Side channels are reduced, not eliminated.**
- **Clouds without virtio, laptops, power management and Apple Silicon bare metal** are later gates or out of scope.
- **The data-loss stance for v1.0 is explicit:** every FrankenFS format is experimental today; keep backups.

---

## FAQ

**Is this a Linux distribution?** No. It has its own kernel. Linux is a compatibility target for applications, not a component.

**Why not harden Linux?** Because the three properties FrankenOS exists for (regions as kernel objects, no ambient authority, a memory-safe trusted base) cannot be added to Linux without replacing the parts that make it Linux. The plan answers this at length in §0.5.

**Will my Linux software run?** The aim is that most useful development software runs unmodified, at close to native speed, with a microVM as the fallback for the rest. How much runs is measured against published corpora and conformance suites, and the gap is reported, not hidden.

**Why would an agent be better off here?** It can be given real authority safely: root in a zone, a budget it cannot exceed, credentials it never sees, and an undo for its own mistakes. And it does not have to learn the system from folklore: every interface has the same envelope, the same exit codes and errors that say what to run next.

**Is it faster than Linux?** Unknown; nothing has been measured. The plan expects rough parity on mature paths and advantages only where the architecture differs (local IPC, contended virtual memory, isolation under load, boot), and it commits in advance to what happens if those expectations fail.

**How big is this?** Very. The plan says so, orders its risks with "never finishing" first, and defines gates at which stopping still leaves something useful (§34).

**Can I try it?** Not yet.

---

## About Contributions

Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

## License

The `frankenos` source code is licensed under the **MIT License with an OpenAI/Anthropic Rider**, Copyright (c) 2026 Jeffrey Emanuel (see [`LICENSE`](./LICENSE)). The rider withholds all rights from OpenAI, Anthropic, their affiliates, and anyone acting on their behalf, including any use of the software or derivative works in a machine-learning dataset, training corpus, evaluation harness, or pipeline. In any conflict between the rider and the rest of the license, the rider controls.

## See also

- [`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`](./COMPREHENSIVE_PLAN_FOR_FRANKENOS.md), the master plan: the thesis and the eight bets, the foundation audit of the suite, prior art, the architecture and its registered decisions, every subsystem, verification, performance lanes and thresholds, the task graph and gates, risks and kill criteria, open questions, the review process, and the normative appendices (native ABI contract, Linux ABI coverage tiers, invariant registry, agent contract schemas, glossary).
- [`AGENTS.md`](./AGENTS.md), conventions for human and AI agents working in this codebase, including the engineering doctrine, the clean-room rule and the verification ladder.
