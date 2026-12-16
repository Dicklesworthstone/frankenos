# fos-lab

Run `fos-lab cpu | spark-replay cpu` with the same exported `FOS_SOURCE_TREE` for
both programs. The `cpu-v1` profile records the fixed waiter, publisher, timer and
four-CPU vectors. An injected lost wake must recur at the original suspension point.
Replay checks the choices against their seed before dispatch, then compares each
observed tick, runnable mask and boundary through the end of the input. This is
cooperative Simulated evidence only.

Run `fos-lab unified | spark-replay unified` with the same tree label.
The `unified-io-v2` profile interleaves each decision with its observation.
It covers the cancellation, queued write and wake race over seeds 0 to 31.
Replay derives each choice from its seed before dispatch. It checks the
outcome and observation before releasing the baton again. The older grouped
log lacks that ordering and requires a new capture. In the library, pass the
requested seed and complete `UnifiedRun` to `replay_unified`. The driver
associates each `note` with setup or the active virtual tick. Keep private
data out of notes. Mismatch diagnostics identify the position only.

Run `fos-lab nmi | spark-replay nmi` with the same tree label. Each program
runs eight disposable children of its own executable and waits for each
exit before judging the interrupt frame, destructor count and hold list.
The terminal NMI transfers control under a mask while the component stack
is parked. The controls catch re-entry and a duplicate retirement that
preserves the total count. To inspect a single child run `fos-lab nmi-abandon
--terminal-nmi 3`. Child modes are `--control-normal`, `--terminal-nmi`,
`--unwind-mutant` and `--duplicate-hold-mutant`. The last needs at least
two holds. All modes accept at most 4096. A child observation alone does
not qualify abandonment. This profile models one simulated component.

Run `fos-lab mmu | spark-replay mmu` with the same tree label. In `mmu-v1`,
seeds 0 and 2 choose opposite shootdown orders. CPU 1 buffers a write and
defers its interrupt. CPU 2 parks until publication. Four ten-turn runs
pair each order with an omitted fence. Replay must catch both stale reads
and the stale drain when the writer acknowledges last. The good runs require
the old store to reach the old generation before reuse. The checker models
single-owner frames and refuses overlapping claims. It gives no hardware
or instruction-cache evidence.

Run `fos-lab copy | spark-replay copy` with the same tree label. The
`copy-v1` profile schedules the hostile length write on a second virtual
CPU. Of eight placements only `DoubleFetch` seed 10 may exceed the limit.
Replay its three conflicting accesses from fresh bytes and check the two
observed lengths. The fixed two-actor reduction compares private read
histories and final bytes per object incarnation. It assumes sequential
consistency and fixed accesses. The live copy runs all placements, including
the early refusal, without using that assumption to prune a branch.

## Reproduce the integrated LAB.02 run

Use Python 3.10+ and one exported source tree. Set `TREE` to its Git tree
ID and `TARGET` to the worker's Rust target triple. From the exported tree
build the test and its binaries together.

```sh
rch exec --require-remote -- cargo test --locked -p fos-lab --test cpu \
    --no-run --target "$TARGET" --message-format=json
```

Use the executable from the `cpu` test artifact and the
matching `fos-lab` and `spark-replay` binaries. In a fresh directory put
them under the names `cpu-test`, `fos-lab` and `spark-replay`, respectively,
beside a copy of `scripts/test_lab02_e2e.py`. Run from that directory.

```sh
rch exec --require-remote --job -- python3 -IB test_lab02_e2e.py --tree "$TREE" --target "$TARGET"
```

Retain stdout as JSONL with the build receipt. The labels are supplied by
the operator. Compare the logged binary digests with the build artifacts.
Each attempt starts fresh processes and uses in-memory traces. The runner
waits for exit and needs no fixture cleanup. It prints the exact focused
test names for each case. The NMI case runs the disposable children
directly through the campaign. The IRQ case uses the CPU test executable
to inspect the interrupted stack. Exit 0 covers the seven Simulated cases,
1 indicates a discrepancy and 2 indicates missing coverage. This command
does not certify the full G0 gate.

## Replay a landing sample

The landing runner builds the host pair in the exported tree and records
their SHA-256 digests. It derives eight schedules from the tree and the
run UUID. To reproduce them with the same pair, use the same setup as
above and take `RUN` from the report manifest.

```sh
rch exec --require-remote --job -- python3 -IB test_lab02_e2e.py \
    --tree "$TREE" --target "$TARGET" --fresh-run "$RUN"
```

This mode uses only `fos-lab` and `spark-replay`. It records each seed
twice, replays each trace, changes the first grant and requests the
neighboring seed. The independent checker reconstructs all 64 operations
and replies per seed. A failure identifies the slot, attempt and first
divergent line when available. To inspect an individual recording run
`FOS_SOURCE_TREE="$TREE" ./fos-lab objects "$SEED"` beside the pair.
A rerun with the same UUID adds no fresh coverage. Use the original
`scripts/check.sh` tree selector with `--verify REPORT` for offline
verification. Standalone replay cannot establish build provenance.

## Seam and budget campaigns

This safe development tool runs the [seam campaign](../../../docs/spec/seam.md) using fos-reference and a simulated clock. The host operator owns its memory and CPU. The commands use standard streams for replay, results and errors. Only the NMI profile spawns disposable processes. No OS authority or external effects are modeled beyond the simulated account.

The cooperative CPU executor runs trusted callbacks on scoped host threads. Its channels carry the execution token, virtual time and turn completion. All modeled waits yield to the executor. No callback may wait for a physical peer, retain the execution token indefinitely or use a host clock for a decision. Invalid scripts stop the run and release parked workers.

Each CPU checks [guard order and wait eligibility](../../../docs/spec/locking.md) within its execution stack. A scheduling cut preserves ownership. A modeled sleep checks the live guards before parking. A callback or interrupt returning with a new guard stops the run. These observations cover simulated nesting only.

Freeze an input schedule, run each step and stop on the first contract violation. Test cancellation and cleanup as explicit operations. A fresh invocation starts from an empty world. Keep the emitted trace to replay. Simulated evidence covers selected FOS-INV-02 through -07 and -09 properties. It cannot qualify Nucleus, a backend or hardware.

The service scheduler holds a pending operation until a selected lab turn. Reading a ticket consumes no virtual time. The object oracle distinguishes entry owner from object home. A transfer moves rights once and leaves the original home liable. Test both close orders. Reject a changed home, a forged read, a lost write and a successful second release of the same handle.

Submission checks cancellation before publishing a job. A metered submission also [funds a scheduler ticket](../fos-reference/CONTRACT.md). A refusal completes immediately without running the callback. The driver can sample monotone virtual ticks while the job waits. Only the selected turn may dispatch. Check cancellation and scope again before entering the callback. Run a cancelled ticket to collect the refusal. Dropping an unfinished metered job or unwinding its callback records abandonment. After a caught unwind, polling returns `Unknown` once. Dropping a completed result never undoes a dispatch. Standalone tickets have no budget model.

Ticket numbers are local to a model. The scheduler retains the original model together with the ticket number until retirement. A callback may replace its mutable backend. That cannot redirect settlement or abandonment to a different model, even when both have a pending ticket with the same number. The driver observes pending work through an owned snapshot.

`fos-lab budgets` records fifteen fixed virtual timer scenarios. Seven meter user grace. The final nine protect CPU for teardown and independently check live resource counts. `GuestDrain` follows a member through nested guest scopes and checks both departures before retirement. `GuestReturned` and `GuestExpired` exchange the order of the last guest departure and the cleanup cutoff after local completion. `MemoryPressure` tests transfer at a shared limit and preserves the receiver's charge after home close.

`Traffic` charges the entered region for a guest's simulated I/O, network and audit usage. Check an overdraw of the last dimension before charging the exact remainder. Check the payer at every step and the return through two levels at close. Each `trafficN` group gives grant, free and spent in order. Within each tuple read I/O bytes, I/O operations, network bytes and audit bytes. These are virtual charges only.

`ServiceTraffic` binds the simulated services to the guest and then its home using `Services::metered`. The model supplies virtual time, lifetime checks and cumulative balances. The standalone `Services::new` fixture retains its independent clock and per-request ceiling. [Service admission](../../../docs/spec/nucleus-objects.md#service-admission-75-135-and-292) charges bytes transferred and one operation per file call, including sync. Check the actual balance change against the expected debit. A refused sync leaves the earlier durable bytes intact. After the crash, verify both short transfers and the untouched tail of each buffer.

The operation index follows any `service` and `result` fields. Crash and payload observations have no index. The `now` field is the sampled virtual tick. Read `cpu` as grant/free/spent, with remaining `grace` and `protected` units shown separately when modeled. For accounts with a memory guarantee or finite limit, `memN` records guarantee/limit/unassigned/local for region N. Unassigned includes local use and excludes child guarantees. `spark-replay budgets` reproduces the complete run and checks the caller-supplied tree label. The default replay still requires the original six schedules.

`QueuedService` queues an overwrite at tick 69. The guest has enough traffic to write. Its final free CPU unit stays protected until the scheduler collects the cancellation at tick 70. Check the ticket holder, guest balance and untouched file, then reject a second retirement. The parent sees only the first byte written before the deadline.

`fos-lab budgets --leak` omits the rollback from the member exit scenario. The same checker must reject the exit even after the account balances. Report the first abandoned ticket on stderr and exit unsuccessfully without a trace. Repeat the command with the same tree label to reproduce the diagnostic.

`spark-replay objects SEED` checks one complete `fos-lab objects SEED` trace against the requested seed and tree label. The corpus summary cannot satisfy this check. The label identifies the operator's selection and supplies no authentication.

## Contract metadata

- **Package:** `fos-lab`
- **Purpose:** Deterministic multi-CPU cooperative simulator, virtual clock, conservation/rights/quiescence/obligation-linearity oracles (`LAB.04`), schedule exploration, and cross-process trace replay (`fos-lab`, `spark-replay`, `LAB.01`, `LAB.02`, `LAB.05`).
- **Layer:** lab
- **Principal:** Caller-owned simulator library and CLI pair (`fos-lab` / `spark-replay`, invoked by developers and landing gates under host operator authority).
- **Provided Interfaces:** Cooperative multi-CPU executor, `oracle::Fault` checkers, `Services::metered` simulated seam driver, trace capture/replay (`cpu`, `unified`, `nmi`, `mmu`, `copy`, `budgets`, `objects`), QEMU TCG capture/minimization verifier (`qemu_capture`, `verify-qemu-capture`, `verify-qemu-minimization`), and `fos-lab`/`spark-replay` binaries (`src/lib.rs`, `src/main.rs`, `src/qemu_capture.rs`, `src/bin/spark-replay.rs`).
- **Consumed Interfaces:** `fos-reference`, `fos-seam`.
- **Grants:** Caller-directed stdin/stdout trace pipes and disposable self-child spawning strictly in the `nmi` profile (reason: deterministic cross-process replay and terminal-NMI abandonment verification without ambient OS writes).
- **Effects:** R0 (deterministic simulation, oracle checking, trace verification), R1 (in-memory virtual world transitions; disposable self-child execution in `nmi` mode only).
- **Payer:** Host operator CPU and memory budget.
- **Limits:** Bounded virtual ticks, step limits (`<= 4096` for NMI modes), fixed 4-CPU cooperative executor, explicit single-runner enforcement rejecting concurrent host participants.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-02`, `FOS-INV-03`, `FOS-INV-04`, `FOS-INV-05`, `FOS-INV-06`, `FOS-INV-07` (`src/oracle.rs` — independent conservation, authority, rights, ownership, obligation linearity, and quiescence oracles), `FOS-INV-09` (`src/replay.rs` — bit-for-bit deterministic replay across fresh processes rejecting dropped/reordered/foreign-seed events).
- **Refusal:** Fails closed on first invariant violation, replay divergence (identifying exact line), lock-order inversion, or abandoned metered permit without issuing a passing trace.
- **Cancellation:** Explicit cooperative cancellation preserves already-dispatched outcomes (`Unknown` on caught unwind) and tears down parked worker threads cleanly on invalid scripts.
- **Recovery:** Stateless per invocation; every trace replays byte-for-byte from `(tree, seed, input)` in a fresh `spark-replay` process.
- **Evidence Class:** Static, Simulated
- **Determinism:** Bit-for-bit deterministic virtual clock, scheduling choices, and trace digests across runs.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Supplies Simulated evidence for internal lab campaigns and verifies externally recorded QEMU TCG icount captures (`NativeQemuTcg`); never mints Native provenance from flags or generated bytes, and never certifies bare-metal hardware TLB/cache behavior, physical SMP timing, or host OS isolation.
