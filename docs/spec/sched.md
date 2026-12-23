# Threads and scheduling

## Scope

[NUC.03, G1](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (`fos-8jmrg`, `fos-7dr8`,
`fos-dej1`, `fos-htx4`, `fos-lwt2`, `fos-5gru`, `fos-2pri`, §§8.1–8.13, DEC-19,
DEC-33, DEC-55 and DEC-60) defines the per-CPU kernel scheduler (`fos-nucleus-sched`)
above [locking and preemption](locking.md) (`fos-frame-sync`) and
`fos-nucleus-collections`. It covers per-CPU run queues, lock-free cross-CPU wake
inboxes, finalizer floors and ceilings, effective priority with inheritance boost,
three-lane group dispatch (`Cancel`, `Timed`, `Ready`), capped-demand fair-share
rebalancing, CPU budget charging with donated-budget non-throttling, wake
placement, try-lock work stealing, tickless timer deadlines, direct-switch hooks,
and the G1 virtual-CPU concurrency-slot model.

Exclusions: bare-metal assembly context switching and trap frames live in `FRM.08`
(`fos-frame-x86_64`, `fos-frame-aarch64`); Linux `rseq` and full virtual-CPU slot
reporting live in `NUC.04` (G3); gang teams and core-lease controllers calibrate
under `PL-sched` (G3).

## Objects and transitions

On a voluntary yield, verify the caller is current on that CPU, relinquish
the remaining slice and run the ordinary dispatch path. A sole ready thread
may immediately run again. Yield creates no synthetic timer interrupt.
The switch identifies the yielding thread as its source, even on immediate
redispatch. A failed queue allocation leaves the caller running with its
slot, deadline and queue membership unchanged.
Select the next local thread as if the yielding or expired caller had
already returned to the queue. Commit that return and the next dispatch
under a single queue guard. If a finalizer wins, reserve its timer output
and debit first and report the actual caller as the switch source.
Looking for a candidate must not freeze a cancellation cohort on a
refused switch or while the incumbent continues.

Break ties by the time work became runnable in its lane. A returning
caller goes behind existing peers of equal rank, including equal deadlines
and equal cancellation severity. A blocked thread takes a fresh position
on the first successful wake. A duplicate wake or a failed post does not
change that position. Repeating cancellation can raise severity but keeps
the original FIFO position and membership of the current sweep.

Fixed constants for G1:

* `PRIORITY_LEVELS = 8` (`0..=7`, higher integer means higher priority).
* `CANCEL_STREAK_LIMIT = 16` consecutive cancel-lane dispatches before a group
  must serve an eligible `Timed` or `Ready` thread.
* `DEFAULT_TIMESLICE_NS = 4_000_000` (4 ms base quantum, normalized by core
  capacity where `1024 = 1.0x`).
* `BALANCE_INTERVAL_NS = 10_000_000` (10 ms group-weight rebalancing interval).
* Finalizer floor `1/10` (10%) of per-CPU service under saturation and contention
  ceiling `C_max = 6/10` (60%, leaving `R_crit >= 4/10` for critical system
  services such as `witnessd`, `blockd`, and `netd`).

Per-CPU run queues hold no global scheduler lock (DEC-19). Every per-CPU queue
mutation acquires `LockClass::RunQueue(cpu)` through `CpuLockState` and releases
it before touching any other CPU. In the multicore boot and lab coordinator
(`fos-nucleus-sched::smp::SmpScheduler`, `fos-gmu0o.3.2`), each CPU discovered
by `FRM.07` owns an independent `IrqSpinLock<LocalRunQueue>` (`SCHED_QUEUE_LOCK_BASE + cpu`)
plus a lock-free `StaticWakeInbox`; offline CPUs are tolerated and recorded
with zero dispatches, forced migration preserves 4-word register patterns across
CPUs, and per-object call/return stamps (`Channel`, `Port`, `HandleSlot`) are
verified independently for linearizability over the cross-CPU monotonic clock.

* **Remote wake (`enqueue_remote_wake`):** A waker increments the thread's
  `wake_gen` and posts a packed `(thread_id, wake_gen)` ticket into the target
  CPU's lock-free `MpscInbox` (`fos-frame-sync`) without taking the remote
  run-queue lock. The target drains its inbox before dispatching or entering idle
  and ignores stale or already-queued tickets so each thread has at most one
  runnable instance (`fos-7dr8`). A refused post preserves the preceding
  generation, blocked state and sleeping group's virtual runtime. A failed
  drain keeps the ticket ahead of newer posts until its next attempt.
  Respect a configured CPU lease at spawn, wake placement and dispatch.
  A CPU reserved for a group admits that group's threads only. A pinned
  thread stays on its assigned CPU. Refuse an incompatible explicit
  placement before posting a ticket or touching either queue or slot.
  The G1 topology models a fixed lease owner per CPU. Physical core and
  SMT lease management belong to NUC.04.
* **Dispatch order (DEC-55):**
  1. Drain the local `MpscInbox`.
  2. Admit due kernel finalizers at inherited priority when the guaranteed floor
     is owed or when no higher-priority work conflicts, respecting `C_max` under
     contention and sharing idle capacity freely. Debit each protected ticket
     exactly once (`fos-lwt2`).
     On one CPU, order the queue by descending inherited priority, then
     earliest deadline, then admission order. Before inserting, check the
     cumulative work through **each** finite deadline in that dispatch order
     against the floor available from the current clock. Work without a
     deadline still counts ahead of a lower-priority ticket. Refusal leaves
     all previously accepted tickets and their order intact.
  3. Select the highest non-empty effective priority level
     `min(base_priority, budget_ceiling).max(pi_boost)`.
  4. Within the level, pick the eligible `SchedulingGroup` whose clock on this
     CPU is furthest back (`fos-htx4`, see **Group clocks** below).
  5. Within the group turn, serve `Cancel` (frozen sweep cohort ordered by
     severity then FIFO, bounded by `CANCEL_STREAK_LIMIT`), then `Timed`
     (earliest deadline first), then `Ready` (round-robin on `slice_remaining_ns`).
     Count consecutive `Cancel` dispatches per group **and run queue**. An
     ordinary thread that runs on one CPU does nothing for an ordinary thread
     waiting on another, so it must not restart that queue's count. A stolen
     thread counts for the queue it was taken from.
     Inside a one-slot group, a PI-boosted lock holder outranks non-boosted
     cancel threads so the holder clears its lock while the frozen cancel cohort
     still drains (`fos-2pri`, `fos-dej1`).
  6. If the local CPU has no eligible work, steal via try-lock in topology order
     (cache sibling, home NUMA node, imbalanced remote node), taking `Cancel`,
     then `Timed`, then at most half the cold end of `Ready`, never stealing
     pinned, direct-switch, leased-core, or team threads.
     Choose the victim group at the highest stealable priority by that
     lane order. Apply the same one-slot holder, streak break, sweep,
     severity and FIFO rules as a local turn within the chosen group.
     If a one-slot group's winner cannot migrate, leave its slot free
     for the owner CPU and consider other groups on the same queue.
     A successful steal starts its cancellation sweep on the source
     queue. A failed try-lock or allocation does not start a sweep.
  7. Compute the tickless next deadline as the minimum of slice expiry, earliest
     timed deadline, earliest finalizer deadline and the local wheel's
     slack-coalesced shot. An idle CPU with an armed timer still has a deadline.
* **Group clocks (§8.3, DEC-33, `fos-htx4`).** Divide a group's weight among the
  CPUs by capped local demand `min(eligible_runnable, 1) * capacity`, normalized
  over the CPUs that may run it, preserving fractional credit. A group has one
  machine clock and one local clock per CPU. A dispatch compares their sum for
  its own CPU. A charge writes only its own CPU's local clock, with the
  nominal service over that CPU's part of the weight. Once per
  `BALANCE_INTERVAL_NS` a pass divides the weight anew, adds the service of all
  CPUs since the last pass to the machine clock, over the **whole** weight, and
  restarts the local clocks.
  Never add service over a divided weight to the machine clock. That counts
  the width of a group twice: groups that run on different numbers of CPUs
  settle away from their weighted share and drift from it without limit.
  Keep fractional virtual time with the local clock between passes and with
  the machine clock across them. At a fixed share, splitting a sample cannot
  change the clock or the next selection. When the share changes, convert the
  carry to the new denominator, rounding down.
  A group that is confined to few CPUs falls behind the others, which is what
  gives it those CPUs. Limit the credit it can take elsewhere later: at the
  pass, order the groups with eligible work by their clocks and shorten each
  distance between two neighbours to `room / weight` of the one behind, where
  `room` is what all CPUs can serve in one interval and two slices. The order
  never changes and no clock goes back. A group whose first thread wakes or
  spawns at a priority starts no further back than the furthest back of the
  groups that have work there.
* **Region timers (NUC.10, §§8.10 and 10.5).** At the deferred scheduler
  boundary each CPU owns a wheel and a port. Arm funds a binding for the
  timer's generation and region before publishing the handle. On a monotonic
  tick, publish one SIGNALLED packet per one-shot expiry in deadline then slot order.
  Cancellation invalidates a live generation. A late cancellation cannot
  withdraw a fired packet. Taking a packet retires its binding. Region teardown
  discards both armed timers and unread packets for that region. No timer work
  allocates inside the interrupt handler. User ABI bindings remain separate.
  A periodic timer has a nonzero interval and keeps its generation until
  cancellation or the final representable expiry. Its deadlines are the first
  deadline plus integer multiples of the interval, even after a late wake.
  Apply slack to the next deadline and count only expiries through the sample.
  Process due generations by first outstanding deadline then slot. Publish
  each generation's elapsed edges together, with one sequence number per
  expiry. An unread edge-triggered packet accumulates the exact count and
  takes the last sequence of the batch. A matching key alone never joins
  packets. Ordinary cancellation stops future edges and preserves unread
  ones. Reserve sequence space and all rearm storage before publishing time.
  Refuse sequence exhaustion without partial delivery. Never wrap a deadline.
  Cancellation frees a slot in constant time. Before growing a destination
  queue for an arm, promotion or renewal, reclaim its stale entries in place.
  A cancelled generation cannot require more storage when its replacement
  fits alongside the remaining live entries. Preserve deadline and slot order
  for all survivors, including after an allocation refusal.
  The scheduler borrows one NUC.02 runtime exclusively for timer ownership.
  While bound, process creation, handle transfer and handle operations must
  use that same tree. Process access cannot replace the tree, advance time
  or cancel a region outside scheduler reconciliation.
  Only open accounts can arm or receive, including when two accounts use
  identical keys on one CPU. Reject missing accounts and unbound requests.
  An explicit cancellation withdraws both armed and unread timers of the
  entire closing subtree on every CPU before returning. A grant deadline
  wins a tie with timer expiry. At a late sample, exclude every owner whose
  grant has elapsed before reserving promotion, delivery, sequence numbers
  and periodic renewal. Its timers cannot block the cancellation itself.
  If funding a surviving timer fails, leave all owners, clocks and unread
  signals unchanged so the caller can retry the sample.
  A pending cleanup deadline also wakes the
  coordinator even if no ordinary timer survives cancellation.
* **Clock progression.** CPU 0 covers the tree's next deadline while idle.
  Per-CPU samples are monotonic locally. The region clock observes their
  maximum. Advance the wheel on both a deferred tick and completion of a
  bounded finalizer. Fund timer output before preempting a thread or charging
  a finalizer ticket. Refusal leaves the work queued and both clocks unchanged.
* **One-shot port bindings.** Latch the first matching assertion, including
  the observed mask and sequence, until consumption. Later transitions can
  accumulate on an edge-triggered binding but cannot alter a latched one-shot.
* **Slot handoff (DEC-60, `fos-5gru`):** A concurrency-capped group assigns
  exclusive `(slot_id, generation)` tokens. Relinquishment enters a pending state
  and invalidates the prior generation; simultaneous dispatch into a relinquishing
  slot or a stale-generation handoff fails closed until relinquishment is
  acknowledged. Check authority before displacing a running thread. A
  rejected handoff preserves both CPU queues, the incumbent's slice and
  both slot generations. For a remote transfer (direct or stolen), fund
  the local queue lock before removing the source entry. Activate the
  selected thread once without an intermediate runnable copy.
  For ordinary local preemption, the slot held on this CPU can pass to
  an eligible sibling after release and acknowledgement. A boosted holder
  takes precedence over unboosted cancellation work at equal priority.
  No other CPU's slot is available by this rule. Explicit handoffs still
  require an already free slot and its exact generation.
* **Budget charging:** Elapsed execution normalized by core capacity debits the
  active `BudgetMode`. Under `BudgetMode::Own`, exhaustion throttles, cancels
  (`CostBudget`), or fails per policy at a safe preemption boundary. Under
  `BudgetMode::Donated`, caller exhaustion cancels the call with `CostBudget`,
  charges execution once to reserved server grace, and records admission debt on
  the caller without ever throttling the server thread.
  The slice and the active grant are in nominal work units. Program the
  first whole nanosecond at which either is spent, using this CPU's
  capacity. Carry fractions of a work unit with the thread across ticks,
  yields and migration. Finalizer shares compare elapsed wall time.
  A late interrupt contributes all observed service to group accounting,
  but `charged_ns` reports only the debit the grant and any server grace
  could fund. Saturate the reported sum at `u64::MAX` after both debits.
  Repeating the same sample cannot spend or cancel twice.
  If dispatch fails after charging, retry that tick to collect its pending
  exhaustion event before advancing the CPU clock.
  At exact caller exhaustion report `CostBudget` once and set the next
  boundary from the remaining server grace. Only execution beyond the
  caller grant draws grace and records debt. With no funds, relinquish
  the slot. Apply `Throttled` only for an own-budget throttle. Park a
  failed operation, unfunded cleanup or spent server activation in
  `Blocked` until funded. Reject an unfunded spawn or wake.
  `refill_thread` adds to an own budget. A throttled thread then becomes ready
  through the wake inbox, with a fresh position in its lane, like any other
  wake. If the post is refused the thread stays throttled and the grant is
  not added, so the pacer can repeat the refill. Refuse a refill while an
  exhaustion event of that thread is still undelivered.

## Invariants

* `FOS-INV-08` (bounded cancellation): cancel-lane threads use frozen cohorts and
  kernel finalizers carry admission-bounded liabilities so no cancelled region
  starves behind unbounded new cancels or ready work.
* DEC-19 (lock hierarchy) requires every run-queue transition to check
  `CpuLockState` and forbids holding two `LockClass::RunQueue` guards
  simultaneously. For `FOS-INV-09`, replay the same inputs and CPU turns
  in the lab and compare the dispatches, refusals and final state.
* `FOS-INV-25` (lane starvation bound): within an eligible scheduling group,
  `Cancel` work runs before `Timed` and `Ready` up to `CANCEL_STREAK_LIMIT`,
  finalizer floor guarantees minimum progress under saturation, and contention
  ceiling `C_max` protects critical services.
  The bound in group turns: let `C` be the largest number of cancel-lane threads
  of one group and priority that waited in a run queue while one of them, `T`,
  waited there. `T` runs within `2C + ceil(2C / CANCEL_STREAK_LIMIT)` dispatches
  that take a thread of that group and priority out of that queue. At most
  `C - 1` finish the sweep that `T` missed, at most `C - 1` go before it in its
  own, and the streak rule adds one ordinary turn at once and one for each
  full streak. Turns of a boosted holder of a one-slot group do not count
  here. Nothing in G1 limits how long such a holder may keep its boost;
  `NUC.04` bounds that debt.
* `FOS-INV-34` (no server throttling on donated budget): a thread running under
  `BudgetMode::Donated` is never moved to `Throttled`; caller exhaustion cancels
  the call and records caller debt.

* DEC-33 (group share): the reference is the weighted max-min share of the
  capacity of those CPUs on which a group has eligible work at one priority.
  While these sets stay the same, the service of a group over any window differs
  from the reference by at most
  `4 * cpus * (BALANCE_INTERVAL_NS + 2 * DEFAULT_TIMESLICE_NS)` nominal ns
  `[TARGET]`. The lab checks this number; `PL-sched` decides whether it is good
  enough on hardware (`OQ-58`).
* `FOS-INV-07` (CPU budgets): every nominal ns that a CPU ran under a thread is
  counted once. A thread's runtime is the work of its intervals, an own budget
  is what is left plus what was charged, a group's service is the sum over its
  threads, and a CPU's dispatched time is the time it was busy.

`SchedulerOracle::verify` checks one state for a single runnable instance per
thread, slot exclusivity, single protected-ticket debit, empty lock hold lists at
quiescent boundaries, and donated-budget non-throttling. Order, starvation, share
and conservation are properties of a history. `fos_fuzz::nuc03::Judge` checks
them from its own records of the inputs and the returned actions. It reads no
scheduler clock, streak, sweep or queue position.

## Failures

* Full remote `MpscInbox` returns `SchedError::InboxFull` without corrupting
  thread state; the caller retries or falls back to local placement.
* Fallible container growth failures under `AllocBudget` return
  `SchedError::OutOfMemory` with zero partial queue publication.
* Refuse a backward timer tick before charging a thread or publishing any
  signals. Retrying an already accounted tick cannot charge elapsed time twice.
* For the NUC.10 timer wheel and NUC.22 notification queues, an allocation
  refusal leaves the caller's output, clock, active handles, wait outcomes,
  keys, donations and packet sequence unchanged. Internal storage may grow
  and timers may change tiers. Each armed generation must remain queued once.
  Retrying at the same instant delivers the same ordered batch as an
  uninterrupted call. Requeued tickets follow existing destination waiters,
  including when both keys hash to one bucket.
* Simultaneous dispatch into an occupied or relinquishing virtual-CPU slot
  returns `SchedError::SlotBusy`; outdated handoff tokens return
  `SchedError::StaleSlotHandoff`.
* Attempting to acquire a second run-queue lock fails closed via `CpuLockState`
  (`SchedError::LockOrder`).
* Finalizer admission that would breach the CPU floor deadline window fails
  closed with `SchedError::FinalizerOvercommitted`, rejecting only the
  overcommitting group.

## Nerve interface

`fos-nucleus-sched` is an internal `#![no_std]` Nucleus mechanism crate with no
ambient authority and no direct external Nerve endpoint. Future R0 inspection
(`NUC.12`) requires `INSPECT` and clearance and exposes only bounded per-CPU
counts, group service deficits, and anonymous thread/region identifiers—never raw
kernel pointers or secrets.

## Lab scenarios

Run `rch exec --require-remote -- cargo test --manifest-path crates/nucleus/fos-nucleus-sched/Cargo.toml --locked --offline -j 1`
and `MIRIFLAGS="-Zmiri-preemption-rate=0.5 -Zmiri-seed=42" cargo +nightly miri test --manifest-path crates/nucleus/fos-nucleus-sched/Cargo.toml --locked --offline`.

Focused scenarios and seeded negative controls (Simulated evidence only; native
QEMU multiprocessor stress remains due under `NUC.03` integration):

* Two-thread timer-driven preemption: two independent ready threads alternate
  cleanly across `on_timer_tick` switches, conserving runtime and tickless
  deadlines.
* `fos-t7n8k` exercises allocation failure during overflow promotion, timer
  delivery, port binding, wake and requeue. Retry against a sorted timer list
  and independent expected waiter and packet sequences.
* `fos-7dr8`: race remote `MpscInbox` wake against queue removal and idle entry;
  require exactly one runnable instance and eventual dispatch, and verify the
  oracle catches a seeded duplicate instance.
* `fos-dej1`: queue a PI-boosted holder, cancel-lane thread, and two timed
  deadlines; verify effective priority, then `Cancel` -> `Timed` (EDF) -> `Ready`,
  and reject a seeded out-of-order dispatch.
* `fos-htx4`: run skewed thread counts `(97, 1, 1, 1)` vs `(1, 1, 1, 1)` across
  four CPUs for two equal-weight groups; verify machine-wide share lag stays
  within bound under capped-demand weight division. Repeat with pinned groups on
  different numbers of CPUs, where local demand alone gives the wrong split.
* `fos-8jmrg` campaign: seeded virtual CPUs run ticks, blocks, wakes, yields,
  exits, spawns, cancellations, boosts and refills against one scheduler, in
  phases of changing and of constant demand. Judge every step. Each of the four
  history oracles must catch its own planted defect: the scheduler is given a
  different deadline, lane, weight or grant than the judge.
* `fos-lwt2`: saturate a CPU with simultaneous closes alongside critical service
  threads; verify finalizer floor, contention ceiling `C_max`, and single debit
  per protected ticket, catching a seeded double debit.
* `fos-5gru`: delay virtual-CPU slot relinquishment; reject simultaneous direct
  dispatch and stale handoff generations before acknowledgment.
* `fos-2pri`: flood a one-slot group with cancels behind a PI-boosted lock holder;
  verify holder progress and bounded service of the original frozen cancel cohort.
* `FOS-INV-34`: exhaust a donated caller budget; verify call cancellation and
  caller debt without throttling the server, catching a seeded server throttle.

## Open questions

* `OQ-58` (owner, G3): if `PL-sched` on the 128-core reference machine misses the
  machine-wide group lag bound at `BALANCE_INTERVAL_NS = 10_000_000`, shorten the
  rebalance interval or restate DEC-33 as per-CPU fairness with published lag.
* `NUC.04` (G3) owns Linux `rseq` abort binding and real virtual-CPU slot
  enumeration; until then G1 reports physical CPU counts and returns `ENOSYS` for
  `rseq`.
