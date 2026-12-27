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
* `GROUP_WAIT_NS = 64 * BALANCE_INTERVAL_NS` (640 ms) and `CLOCK_TURN_LIMIT = 16`: when a
  group is overdue on a CPU, and how many turns the clocks give before it gets one.
* `SEND_AFTER_NS = 4 * BALANCE_INTERVAL_NS` (40 ms): how long a group has no turn on a
  CPU before one of its threads goes to a CPU where it has.
* Finalizer floor `1/10` (10%) of per-CPU service under saturation and contention
  ceiling `C_max = 6/10` (60%, leaving `R_crit >= 4/10` for critical system
  services such as `witnessd`, `blockd`, and `netd`).
* `FINALIZER_SLICE_NS = 500_000` (0.5 ms `[TARGET]`): the longest piece of cleanup before
  the CPU looks again. `MASKED_NS = 50_000` `[TARGET]`: how long a CPU may take no
  interrupt. `FINALIZER_DELAY_NS = 10 * FINALIZER_SLICE_NS + MASKED_NS` follows from both.
* `FINALIZER_WINDOWS_NS`: nine classes, 10 ms and each one twice the one before. A cleanup
  ends within its window after the close.
* `SYSTEM_PART = 4`: a quarter of the floor belongs to the kernel's own services.

### State and its owners

Several CPUs run one scheduler at the same time (`SchedCore`). There is no lock
over all of it (DEC-19). Every piece of state has one owner:

* **The port of a CPU** (`CpuPort`). Only that CPU has it, and a call that acts
  for a CPU proves so by passing it exclusively. It holds the record of the
  running thread, the clock of the CPU and its view of the group clocks.
  Charging the running thread takes no lock.
* **The run queue of a CPU**, behind its own `IrqSpinMutex` of class
  `RunQueue(cpu)`. It holds the records of the threads that are ready there, and
  per group the cancel streaks and its last turns. Only its CPU inserts. A thief may remove, with
  `try_lock`. Storage grows outside the lock.
* **The finalizer lane of a CPU** (`FinalizerLane`), behind its own leaf lock of class
  `IrqShared`. It holds the reservations for open regions, the closed regions that are not
  clean yet and the accounts of the groups. A word beside it says how many closed regions
  wait, so a dispatch without cleanup takes no lock for it.
* **The cell of a thread**, behind its own leaf lock of class `IrqShared`. It
  holds the record while the thread is blocked, throttled, exited or woken but
  not yet admitted, and the requests of other CPUs while it is not.
* **Shared words**: the slots of a group and the CPUs that wait for one, what a
  CPU runs, whose registers it still has, which CPUs are idle, and what a group
  has ready and has been served per CPU.

So the record of a thread is in one place at a time, and moving it is what
changes the thread's state. No path takes a lock while it holds another.

**Moves.** Each line is one linearization point.

| Move | Under | From | To |
|---|---|---|---|
| wake, refill | cell | blocked or throttled | woken, with a ticket in the inbox of the chosen CPU |
| admit | cell, then own queue | woken | ready |
| switch | own queue | ready, running | running, ready |
| steal | the other queue, then cell | ready there | running here |
| send | own queue, then cell | ready here | woken, with a ticket in the inbox of the other CPU |
| block, throttle, exit | cell | running | in the cell |

A thief removes the record, releases that queue and only then writes the new
place into the cell. Requests that arrive in between go to the old CPU, which
finds that the thread has left and drops the ticket. They are not lost: the thief
takes all requests out of the cell in the step that writes the place. A CPU that
sends a thread away does the same. If the inbox of the other CPU is full, the
thread goes back to its old place in the queue.

**Requests.** Boost, cancellation and refill of a thread that is ready or running
wait in its cell. One ticket in the inbox of its CPU announces them, however many
there are. The CPU applies them when it drains its inbox. A full inbox refuses
the request and changes nothing.

**No lost wake-up.** Each wake counts up the thread's `wake_gen`. A thread that
is about to block reads the count, then checks what it waits for, then blocks
with the count that it read. If the count has moved, `block` refuses with
`WakePending` and the thread keeps running.

**No start before the registers are saved.** A word per CPU names the thread whose
registers are still on it. The CPU writes it when it reports `switched`, after
it has saved them, with release order. Until then no thief takes the thread, a
wake sends it to the same CPU, and nobody frees its stack.

**No idle CPU with work in its inbox.** A CPU first publishes what it will run,
or that it is idle, then looks into its inbox again, with a full fence between
the two. A waker posts first and then reads what the CPU runs, with the same
fence. One of the two sees the other. An idle CPU also enters itself in the set
of idle CPUs and then tries once more to steal. Whoever leaves a thread ready
that others may take looks into that set afterwards and has the nearest idle CPU
interrupted (`CpuPort::take_kicks`). What an idle CPU itself has ready lacks a slot, so it
offers that to nobody: two of them would call each other for as long as the group is full.
Nobody is called for a thread on a leased CPU either, because nobody may take it.
One that has left the set in the meantime has
found something else to do, and then the next one is called. Whoever calls a CPU takes it
out of the set, so that nobody else counts on it. A CPU can have been woken for something
of its own before the call reaches it. So it remembers at its next dispatch that it was
called. If it then gets a thread or a slice of cleanup, and something still waits anywhere
that others may do, it calls the CPU without a thread that is nearest to that. The called
CPU looks everywhere, so one is enough for all that it may take. For a thread that waits
alone on a CPU of another node, a CPU near to that one is called as well. A CPU that
finds the queue of another one locked does not know what waits there. It does not sleep but
looks again. If it has no memory either, it reports that (**After an error**), and the
caller dispatches again after one time slice at the latest.

A waker claims its place in the inbox before it publishes the ticket there. In between, the
CPU sees neither that ticket nor those behind it, which can be more urgent. Their wakers
have interrupted it for nothing then. So a claimed place counts as work in the inbox, and
the CPU looks again at once.

**No forgotten waiter for a slot, and no unfair one.** A CPU that leaves a ready
thread aside because the group has no free slot enters itself at the group, then
looks for a free slot again, with a full fence between the two. Whoever gives a
slot back reserves it for the next waiting CPU, in the order of their numbers,
and has that CPU interrupted. A running thread whose turn is over does so as
well when another CPU waits. A CPU that no longer needs the slot reserved for it
passes it on in the same dispatch.

An idle CPU enters itself at the group too, as a helper, when only the missing slot
keeps it from taking a thread that waits on another CPU. If a slot is free after a
dispatch or after `ack_slot_relinquish` and no CPU waits for it, one helper is
interrupted. Without this a slot that goes only round CPUs with something more
urgent ends free, and nobody hears of it. The helper is taken out of the set of idle CPUs
as after any other call. So if it has got a thread of its own by then, it passes the call
on. The CPU that confirms a slot can itself be the one to look again.

**Balancing.** Each CPU publishes the service of a group as a count that only
grows. One CPU at a time runs the pass, by `try_lock`. It notes the counts that it
read, computes the machine clocks and shares and publishes all of them under one
version. A CPU takes them over at its next dispatch when the version is even and
did not change while it read. Service after the noted count stays in its local
clock, so none is lost or counted twice.

**After an error** the running thread keeps running. Tickets that could not be taken
in for want of memory stay in the inbox, in their order. The threads that did come in are
offered to others before the error goes back. A CPU without a thread, or whose
thread has just blocked or ended, has nobody to go back to. Without memory it chooses among
the threads that it already has and those that others have for it, and its next deadline is
now. If it finds none, it idles. A CPU that had no thread before then reports the error, and
the caller dispatches again. Until then the CPU counts as idle, so that others can still
call it, also for cleanup, which gives memory back.

**Direct switch (§8.6, `fos-5gru`).** `switch_to` is for a thread that calls another one and
waits for its answer. It wakes the other thread and blocks the caller. If the other one slept
on this CPU, it runs at once, without a choice and without the queue. It goes on with the rest
of the caller's turn, so two threads that call each other keep the CPU from the others for no
longer than one that never stops. If both are of one group, the slot goes from one to the other
in a new generation, and no other CPU sees it empty. If not, the caller's slot goes to whoever
waits for it, and the other thread needs a free one of its own group. If both are also of one
level, the other thread has the caller's turn with all that this turn has paid and waited for
(dispatch order, step 5): what could not cut the caller short cannot cut it short either, and
after a cut it goes on with the rest. Otherwise it begins a turn of its own with the rest of the
slice. That is the caller's time, so this turn counts for nobody and pays nothing. A caller of a
higher level can keep the threads of the lower level waiting through the threads that it calls,
as it could by running itself.

It takes the ordinary way instead, through the queue and the next dispatch, if the other thread
is awake or slept elsewhere, if its budget is spent, if the CPU is leased to another group, if
the turn or the budget of the caller is over, if its group has no slot for it, or if a thread
that is ready here would take the CPU from it at once. What is still in the inbox does not count;
then the next deadline is now. A refusal leaves the caller where it was. The turn counts once,
for the caller. The other thread is charged for its own time. The caller's budget goes along only
with `ADOPT_ON_RECEIVE` (NUC.07), and core tags and teams come with NUC.04.

`SchedCore` covers threads, groups, slots, their budgets and finalizers. It does not
have region timers (NUC.10) yet. `Scheduler` has them, for one
caller that owns all CPUs. Both use the same functions for the order of threads, the
wake placement, the charge, the group clocks and the finalizer lane. The boot image
runs its kernel threads on `SchedCore` (`fos-gmu0o.3.2`, [smp.md](smp.md)). The
boot's two workers and its user program still run on `Scheduler`, and
`SmpScheduler` still moves records between CPUs beside them.

In `Scheduler`, every queue mutation acquires `LockClass::RunQueue(cpu)` through `CpuLockState`
and releases it before touching any other CPU. In the multicore boot and lab
coordinator
(`fos-nucleus-sched::smp::SmpScheduler`, `fos-gmu0o.3.2`), each CPU discovered
by `FRM.07` owns an independent `IrqSpinLock<LocalRunQueue>` (`SCHED_QUEUE_LOCK_BASE + cpu`)
plus a lock-free `StaticWakeInbox`; offline CPUs are tolerated and recorded
with zero dispatches, forced migration preserves 4-word register patterns across
CPUs, and per-object call/return stamps (`Channel`, `Port`, `HandleSlot`) are
verified independently for linearizability over the cross-CPU monotonic clock.

* **Remote wake (`wake_remote`):** A waker increments the thread's
  `wake_gen` and posts a packed `(thread_id, wake_gen)` ticket into the target
  CPU's lock-free `MpscInbox` (`fos-frame-sync`) without taking the remote
  run-queue lock. `SchedCore` posts one only for a thread that sleeps. The target
  drains its inbox before dispatching or entering idle and ignores a ticket whose
  place in the ring the thread does not name, so each thread has at most one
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
  2. After the choice of a thread, ask for a slice of cleanup (`next_finalizer`), see
     **Finalizers** below. A CPU on its way to another thread asks when it has left the
     old one. It runs the slice on the stack and at the expense of nobody, in its idle
     thread ([smp.md](smp.md), "Kernel threads"), reports it (`finalizer_ran`) and
     dispatches again. The chosen thread stays where it is meanwhile and keeps its slice.
  3. Select the highest non-empty effective priority level
     `min(base_priority, budget_ceiling).max(pi_boost)`.
  4. Within the level, pick the eligible `SchedulingGroup` whose clock on this
     CPU is furthest back (`fos-htx4`, see **Group clocks** below). At the end of a
     turn an overdue group can come first, see **No group waits for ever**.
  5. Within the group turn, serve `Cancel` (frozen sweep cohort ordered by
     severity then FIFO, bounded by `CANCEL_STREAK_LIMIT`), then `Timed`
     (earliest deadline first), then `Ready` (round-robin on `slice_remaining_ns`).
     Count consecutive `Cancel` dispatches per group, priority level **and run
     queue**. An ordinary thread that runs on one CPU, or at another level, does
     nothing for an ordinary thread that waits here, so it must not restart this
     count. Thefts out of a queue have a count of their own, see step 6.
     A PI-boosted lock holder outranks the other threads of its group and level,
     cancellations too, so the holder clears its lock while the frozen cancel cohort
     still drains (`fos-2pri`, `fos-dej1`). Several such holders keep the order
     of the lanes among themselves.
     The debt of a boost is bounded. After `CANCEL_STREAK_LIMIT` turns of such
     holders, counted per group, level and run queue like the turns of the cancel
     lane, the others go first for one turn. Nobody of the group and level takes the
     CPU back within that turn. It starts the count again, and so does the next turn
     of a holder if nobody else is there to take it. While a holder sleeps the others
     run too, but it takes the CPU back when it wakes, and such a turn pays nothing.
     So a holder that sleeps for a moment in each of its turns owes as much as one that
     never does.
     Holders and the others count their cancellations in a row apart. With one count
     for both, the cancellations of a holder would use up the row of the others, and
     the turn that it owes them would always go to the same one of their lanes.

     *A turn that is cut short goes on later where it stopped*, as POSIX has it for
     `SCHED_RR`. It is cut short if the thread still has slice and budget when a
     stronger claim of its group or a higher level takes the CPU, or when its slot goes
     to the holder of a lock on another CPU. The turn stays open then and belongs to the
     thread, which keeps its place among its equals, the rest of its slice and the time
     since when it has been waiting:
     - When the level of the thread is served again, its open turn goes on before another
       one begins, unless the thread that the rules above choose could cut it short. Of
       several open turns the one goes on that is hardest to cut short, and among equals
       the one whose thread came first.
     - A turn counts once, when it begins: in the holders' count, among the cancellations
       in a row and in the waits below. Going on counts for nothing and starts no sweep.
     - While it waits, each dispatch of another thread of its group and level out of its
       queue is one that went first, and so is each slot of its CPU that goes to a claim as
       strong as itself. After `CANCEL_STREAK_LIMIT` of these nobody of the group and level
       goes before this turn or cuts it short. The count stays with the turn when another
       CPU takes the thread. There the thread has a new place, behind its equals.
     - It pays what is due when it goes on, at the level at which it began. If the holders
       have used up their count, the others get their one turn, and this is it. The
       cancellations in a row before each of its parts count together, so that it needs no
       second full row to be safe from the next one.
     - It never pays for the kind of thread that began it. A turn that has been counted as a
       cancellation, or as that of a holder, ends no long run of these, also if a direct switch
       has handed it to an ordinary thread. Otherwise the two could pay their own debt in each
       turn, and an ordinary thread that waits would never have one.
     - It is over if the slice or the budget is used up or if the thread yields, blocks or
       exits. After that the thread goes behind its equals. It is over too if the thread
       falls below the level at which the turn began, because nobody has chosen it there.
       Then the CPU chooses, and the thread keeps its place, its place in a sweep and the
       rest of its slice.
     Without this rule somebody who comes back at the right moment can take the same
     thread's turn away for ever: beside a holder that sleeps briefly in each of its turns,
     one of two threads that wait never had a whole turn. A first repair put all counts back
     to what they were before a turn that was cut short. Then newcomers went before a member
     of a sweep for ever, and a thread that two CPUs take from each other in turn was in no
     count at all (`fos-dej1`).
  6. If the local CPU has no eligible work, steal via try-lock in topology order
     (cache sibling, home NUMA node, imbalanced remote node), taking `Cancel`,
     then `Timed`, then the `Ready` thread that has waited longest. A theft takes
     one thread, where §8.5 allows a batch of up to half of what the victim can
     spare. Never steal a pinned thread or one of a leased core. The rule also
     covers direct-switch partners and teams, but nothing makes a thread one of
     these yet: a call runs at once or waits in the ordinary way, and teams come
     with `NUC.04`.
     Choose the victim group at the highest stealable priority by that
     lane order. Apply the same one-slot holder, streak break, sweep,
     severity and FIFO rules as a local turn within the chosen group.
     If a one-slot group's winner cannot migrate, leave its slot free
     for the owner CPU and consider other groups on the same queue.
     Some of the threads that wait there only the owner CPU may run. A
     theft brings them no closer to a turn, so it must not cost them their
     place (`FOS-INV-25`):
     - Consecutive `Cancel` thefts of a group and level have their own count
       per source queue. The turns of the owner neither raise nor restart it,
       and thefts do not touch the owner's count.
     - A theft starts a cancellation sweep on the source queue only when
       no member of the last one waits there at that level. If all that
       remain must stay, it takes the first arrival among the others,
       whatever its severity, and starts no sweep.
     - An open turn that waits there does not count a theft as one that went first.
     A sweep belongs to a level. A member that changes its level has no place in the sweep
     of the new one. It has its place again when it comes back.
     In a one-slot group a thief competes for the owner's only slot. It
     follows the owner's order there, pinned threads included, and its
     thefts count as turns of the owner.
     A failed try-lock or allocation counts nothing and starts no sweep.
  7. Compute the tickless next deadline as the minimum of slice expiry, earliest
     timed deadline, the next moment at which a waiting cleanup may run and the local
     wheel's slack-coalesced shot. An idle CPU with an armed timer still has a deadline.
* **Finalizers (§8.2, DEC-55, `fos-lwt2`).** Closing a region leaves bounded work for the
  kernel. Each CPU has a lane for it.
  - *Reserve at open.* Whoever opens a region reserves its cleanup first: the most work
    that it can take, the window in which it ends, and the group that pays. A close is
    never refused, because the refusal comes at the open. A region that needs no cleanup
    gives its place back.
  - *Admission.* Of each floor a quarter belongs to the kernel's own services, and the
    groups have the rest by their weights. For each window `w` the work of an account that
    could be due within `w`, if all its regions closed now, must fit into its part of
    `w - FINALIZER_DELAY_NS`. A group that asks for more is refused with
    `FinalizerOvercommitted`. Others are not affected, and neither is what was accepted. A
    new group makes the parts smaller, so it is refused if an accepted cleanup would no
    longer have its time.
  - *What an account has used.* A part pays for work as if it served its group alone. The
    floor serves the earliest deadline of all groups, so it can finish the work of one
    group before its part has paid. The rest stays on the account with its deadline until
    it is paid, because another group has waited for it. So a group gets the same answers
    whatever the others do.
    Time pays the parts also while the floor has nothing to do. Whoever cleans in its place
    leaves on the account what the floor would have done, or the same time would pay twice
    and the parts could promise more than the floor can do. So on a CPU without a thread a
    slice is one of the floor whenever that is due, and the rest of the time is free. A slice
    before the floor is due is free as well. Of a slice on another CPU a tenth of its length
    stays on the account.
  - *Floor.* While accepted work waits, a slice of it begins at the latest ten times the
    length of the last one after that one could begin. The floor serves the earliest
    deadline first and does not ask for priorities. Each accepted cleanup ends in its
    window: the parts alone would do it, and serving by deadline does it whenever anything
    does. `FINALIZER_DELAY_NS` is the rest after a slice that has just begun, and a late
    interrupt.
  - *Above the floor.* The highest inherited priority comes first, the maximum of region,
    closer and waiters. It runs before a thread of the same or a lower level.
  - *Ceiling.* On a CPU that has a thread, a slice of either kind is followed by a rest of
    two thirds of its length. Only the floor goes on in that time. The ceiling does not
    remember earlier time. The floor counts at most `MASKED_NS` of it, in case an
    interrupt came late. So a quiet hour allows no storm, and a CPU that was away for
    longer, for example because its host stopped it, does not catch up.
  - *Idle CPUs.* A CPU without a thread runs its own cleanup, then that of the nearest
    CPU that has some, except pinned work. Help makes no rest there longer. If it
    stops before the region is clean, it calls the CPU that has the place. Whoever has
    taken from a lane what it does now, and leaves more that others may do, calls the
    nearest CPU without a thread. So does a CPU at each dispatch whose own lane has such
    work that it may not do yet. Leased CPUs are not called. A CPU that is called in the
    middle of a slice cannot see to it. It takes in the threads that were woken for it, and if
    something waits anywhere that others may do, it calls the nearest CPU without a thread. A
    thread that has to run on the CPU of the slice waits for the end of the slice.
  - *Moves.* The place for an open region can move to another CPU. That one accepts it
    first, and only then the old one gives it up. Pinned work stays.
  - *One end.* A region that has a place closes only through its lane (`fos-gmu0o.3.11`).
    A slice cleans a bounded number of places (`clean_region`, see "Funded close" in
    [nucleus-objects.md](nucleus-objects.md)). `Close` in the tree does at once what the
    slices have left, so it must not come before the last of them. `Scheduler` holds the
    lanes and the tree. There `Close` answers `Busy` from the time the place is taken until
    the lane has heard that the region is clean. `SchedCore` does not know the tree and
    cannot refuse. There only the CPU whose slice has found the region clean closes it, and
    then it tells the lane.
  - *More than reserved.* A cleanup that is not done when its work is used up has no claim
    any more. It runs when no accepted work waits.
  - *Tickets.* A ticket names CPU, place and generation. It is spent when the region is
    clean, given back or moved. After that it is refused, and so is a second report of one
    slice.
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
  A local clock is the service since the last pass over the CPU's part of the
  weight, computed from the whole sum, so splitting a sample cannot change the
  clock or the next selection. The machine clock keeps its fraction across
  passes.
  A group that is confined to few CPUs falls behind the others, which is what
  gives it those CPUs. Limit the credit it can take elsewhere later: at the
  pass, order the groups with eligible work by their clocks and shorten each
  distance between two neighbours to `room` over the weight of the one behind plus
  `room` over the weight of the one in front, where `room` is what all CPUs can
  serve in one interval and two slices. That is what the first can have to come and
  what the second can owe. With the first part alone, a pass would forgive a light
  group most of the slice that it just had, which is worth many slices of a heavy
  one, and weights that are far apart would not hold even on one CPU. The order
  never changes and no clock goes back. A group that had no thread ready or
  running on any CPU starts, when one wakes or spawns, no further back than the
  furthest back of the groups that have work at that priority on that CPU.
* **No group waits for ever (§8.3, `fos-htx4`).** The clocks divide the machine and
  not each CPU. A group that gets its whole share on CPU 1 has nothing to come on
  CPU 0, so by the clocks alone its thread on CPU 0 would wait for as long as that
  lasts. Therefore the owner of a run queue notes when it last gave each group a turn
  at each level. A group is overdue there once a thread of it has been ready in this
  queue for `GROUP_WAIT_NS` and the group had no turn. When a turn ends and the
  clocks have given the last `CLOCK_TURN_LIMIT` turns of that CPU and level, the group
  that has been overdue for longest gets the next one. Within the group step 5
  decides. The turn is charged like any other. If it is cut short, it goes on by the same
  rule before the clocks choose. A preemption does not use this rule, and a theft neither
  uses it nor ends a wait.
  The price: these turns do not follow the weights. They are at most one in 17 of a
  CPU and level, however many groups wait, and one slice per `GROUP_WAIT_NS` for each
  group.
  This is a floor for threads that have to stay where they are. In `SchedCore` a
  thread that may move does not need it, as the next point says.
* **Threads move between busy CPUs (§8.3, `fos-htx4`).** Only an idle CPU steals, so
  on a machine without one the threads of a group would stay where they woke. That
  costs a group its share in two ways, and a busy CPU mends both. Once in a
  `BALANCE_INTERVAL_NS` it looks at one group, each in turn, and sends at most one
  thread to another CPU:
  - *Neglected.* The group had no turn here at the level that runs, for
    `SEND_AFTER_NS` and for two rounds among the groups that are present, because it
    gets its share elsewhere. The thread of it that has been ready for longest goes to
    the CPU that lately served the group most for each of its threads there or on
    their way, the new one counted. Service counts half as much with each pass. The CPU has to be better
    than this one, so a thread does not go to and fro between two that give nothing.
  - *Crowded.* The group has two or more threads here and more to come than the CPUs
    where it has threads can give it: the last pass had to shorten its distance to
    the group in front. The thread goes to the nearest CPU where the group has none and
    none is on its way.
    Its clock is far back, so it runs there soon.

  The other CPU has to admit the group and run work of the same level or a lower
  one. An idle CPU is left out, because it takes work itself. Pinned, direct-switch
  and team threads stay, and so does a thread whose registers are still on this CPU.
  A group whose slots are all taken is not crowded: more CPUs would not help it.
  The rule is a threshold with a fixed interval and reads no measured time. Without
  it the floor above remains. `Scheduler` does not have it: it runs on one CPU.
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
  Whoever has timers only for regions that it closes itself needs no tree here
  (`fos-twuo4`). It calls `cancel_region_timers` when it closes one, and arms no
  more for it. A tree can be bound only while no processor has a timer yet, so a
  timer never changes from the one rule to the other. The rest of this list is
  about a scheduler with a tree.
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
  maximum. Advance the wheel on both a deferred tick and the end of a slice of
  cleanup. Fund timer output before preempting a thread or reporting that slice.
  Refusal leaves the slice unreported and both clocks unchanged.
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
* **A slot for the holder of a lock (§8.3, `fos-dej1`), in `SchedCore`.** A CPU whose next
  thread is a boosted holder and finds no slot *claims* one:
  - It publishes how strong the holder is, by the rule that decides who takes a CPU within a
    slice: the level, then the boost, then `Cancel` before `Ready`. It enters itself among
    those that wait, looks for a free slot once more, and interrupts the CPU whose thread
    holds a slot of the group most weakly, if the claim is stronger.
  - That CPU gives the slot up at its next look, as at the end of a turn, and the slot is
    reserved for the CPU with the strongest claim. If its own thread has become stronger
    meanwhile, it keeps the slot and interrupts the one that is weakest now.
  - Each side publishes first and reads after a full fence: the claim before the seats, a new
    seat before the claims. So one of the two sees the other.
  - Only a thread that the CPU would run at once may claim. A holder that waits behind more
    urgent work of another group does not, because its CPU would hand the slot on unused.
    It waits for the end of a turn, like others.
  - The debt bounds claims as well. When it is used up, the CPU waits for the end of a turn,
    so that turn is a whole one. With the slot that it gets then, it may claim again.
  - A turn that loses its slot to a claim is still open (dispatch order, step 5). If another CPU
    gives a slot up and nobody claims it, it goes back to the CPU with the open turn before it
    goes to the next in turn. "In turn" means behind the CPU that last got a slot in this way.
    Behind the CPU that gives the slot back, two CPUs could use the claims of one to let the
    other come first again and again.
  - The debt alone does not bound claims. Another thread of the CPU can pay it while the CPU
    keeps the slot, and then no other CPU has had anything. So each CPU also counts the slots
    that it gets by claims at a level. After `CANCEL_STREAK_LIMIT` of them it claims no more at
    that level until it gets a slot in turn, or one that nobody else waits for. A slot that it
    gets back for an open turn does not start the count again: others have waited all the time.
  - So holders on several CPUs cannot keep a slot among themselves. Take a group with one slot
    and `n` CPUs, and a thread that waits alone on its CPU. Until its turn is over, each other
    CPU gets at most one slot in turn, and by claims at one level at most `CANCEL_STREAK_LIMIT`
    before that one and as many after it. Each claim cuts at most one turn short, and that CPU
    gets the slot back once. One turn may have been open before. So the others have the slot at
    most `(4 * CANCEL_STREAK_LIMIT + 2) * (n - 1)` times, if the holders stay at one level.
  A waiting thread without a boost never interrupts another CPU for a slot. If a thread of a
  higher level on the same CPU uses the slot that the CPU gets in turn, the others there wait
  for the next one. One wake of such a thread in each turn of the other CPUs is enough to keep
  them waiting for ever. A holder that may claim no more waits like the others, also for claims of
  lower levels. And a slot that comes in turn while an equal of another group runs is passed on at
  once. So a thread of a group with a cap can wait for ever beside an equal of another group, with
  a cap or without, if the slices end at different moments. Caps belong to `NUC.04` (`fos-hiw39`).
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
  `Blocked`. It may wait for something else as well, so new budget alone
  does not make it ready. Reject an unfunded spawn or wake, and forget the
  wake: who funds the thread wakes it afterwards. One case differs in
  `SchedCore`. If the thread's own policy is `Throttle`, the wake makes it
  `Throttled`, and the refill makes it ready.
  `refill_thread` adds to an own budget. A throttled thread then becomes ready
  through the wake inbox, with a fresh position in its lane, like any other
  wake. If the post is refused the thread stays throttled and the grant is
  not added, so the pacer can repeat the refill. Refuse a refill while an
  exhaustion event of that thread is still undelivered.

## Invariants

* `FOS-INV-08` (bounded cancellation): cancel-lane threads use frozen cohorts and
  each kernel finalizer has a place that was funded before its region opened, so no
  cancelled region starves behind unbounded new cancels or ready work. An accepted
  cleanup that takes no more than its reserved work ends in its window.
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
  waited there. `T` runs within `2C + ceil(2C / CANCEL_STREAK_LIMIT)` turns of threads
  of that group and priority that begin out of that queue. A turn that is cut short counts
  once, however many parts it has. Turns that were open already when `T` came, at most one of
  each other thread, go on besides. If `T` may not
  be stolen, only the turns of its own CPU count, and thefts cost it nothing.
  At most `C - 1` were there first and go before it, at most `C - 1` go before
  it in its own sweep, and each of the two streak counts adds one ordinary turn
  at once and one for each full streak. Turns of a boosted holder
  do not count here, and neither do its cancellations. At most `CANCEL_STREAK_LIMIT` of
  its turns come before the others have one that it cannot cut short, so they multiply
  the bound by `CANCEL_STREAK_LIMIT + 1` at the most. Each run queue has its own count.
  How long a thread may keep its boost is not limited, only what that costs the others.
  For each thread there is a second bound, on whole turns, in however many parts. While a
  thread without a deadline is ready and has not ended a turn, the others of its group and
  level end at most `M + 1` of theirs beside it, where `M` is the largest number of others
  there. Cancelled threads among them multiply this by
  `CANCEL_STREAK_LIMIT + 1`, and so do holders. This goes on when another CPU steals the
  thread. If a CPU sends it away within its turn, it can find one running each time, and
  that is one more. Time that another level lends with a call is that level's and does not count
  here (§8.6). A thread with a deadline can go first
  for ever, and beside one there is no such bound.
  Between groups: while a group has eligible work in a run queue, at the highest level
  there that has any, it gets a turn of that CPU within `GROUP_WAIT_NS` and
  `(CLOCK_TURN_LIMIT + 1) * G` further turns, where `G` is the largest number of groups
  that waited there meanwhile.
* `FOS-INV-34` (no server throttling on donated budget): a thread running under
  `BudgetMode::Donated` is never moved to `Throttled`; caller exhaustion cancels
  the call and records caller debt.

* DEC-33 (group share): the reference is the weighted max-min share of the
  capacity of those CPUs on which a group has eligible work at one priority.
  While these sets stay the same, the service of a group over any window differs
  from the reference by at most
  `4 * cpus * (BALANCE_INTERVAL_NS + 2 * DEFAULT_TIMESLICE_NS)` nominal ns
  `[TARGET]`, apart from the turns of overdue groups. The lab checks this number for groups
  without a cap; `PL-sched` decides whether it is good enough on hardware (`OQ-58`).
  These sets are not given when threads may move. In `SchedCore` a group whose threads
  may go to any CPU, and that has at least one for each, gets the share that it would
  have with work on all of them, wherever its threads began: within a tenth
  `[TARGET]`, over any window longer than a second that begins a second after they came.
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
* A reservation or a new group for which the floor has no time fails closed with
  `SchedError::FinalizerOvercommitted` and changes nothing. A ticket that was spent
  returns `SchedError::DuplicateTicketDebit`, a second report of a slice
  `SchedError::WrongState`.
* A close, a raise and a slice allocate nothing. The room for them comes with the place.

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
  oracle catches a seeded duplicate instance. A wake stays in the queue of the last CPU
  if the only idle CPU is neither near that one nor on the home node.
* `fos-dej1`: queue a PI-boosted holder, cancel-lane thread, and two timed
  deadlines; verify effective priority, then `Cancel` -> `Timed` (EDF) -> `Ready`,
  and reject a seeded out-of-order dispatch. Threads with a budget ceiling below their
  level, with and without a boost, take their turns by the same rules. For each pair of
  lanes at one level, only a cancellation takes the CPU before the slice is over, and only
  from a `Ready` thread. Time that a holder spends at a lent level costs its own budget and
  counts for its own group, and nothing of it falls on the thread that waits for the lock.
* `fos-htx4`: run skewed thread counts `(97, 1, 1, 1)` vs `(1, 1, 1, 1)` across
  four CPUs for two equal-weight groups; verify machine-wide share lag stays
  within bound under capped-demand weight division. Repeat with pinned groups on
  different numbers of CPUs, where local demand alone gives the wrong split. With
  weights up to 1 to 100 on one CPU each group gets its turns. A thread whose group has
  its share elsewhere still gets a turn in time, and twenty light groups that are all
  overdue take no more than one turn in 17 from a heavy one.
  The parts of the weight after a pass equal numbers worked out by hand, on CPUs of
  different capacity too, and 64 passes lose less than one unit for each CPU. With the
  skewed counts each CPU gives half of its turns to each group.
  On four busy CPUs a group whose four threads all begin on one of them ends up with half
  of the machine, and one with two threads with two CPUs. A thread that is neglected
  moves within `SEND_AFTER_NS` and a few turns, unless a higher level runs there.
* `fos-htx4` campaign `roam`: no CPU is ever idle, so no thread is stolen. The judge
  checks that a thread which is sent may move, was neglected or crowded, finds room
  and turns there, and does not go round without a turn. No thread that may move may
  wait for `GROUP_WAIT_NS`, and the group must get the share that it can reach. A
  thread that has to stay, given to the scheduler as one that may move, must be found.
* `fos-8jmrg` campaign: seeded virtual CPUs run ticks, blocks, wakes, yields,
  exits, spawns, cancellations, boosts and refills against one scheduler, in
  phases of changing and of constant demand. Judge every step. Each of the four
  history oracles must catch its own planted defect: the scheduler is given a
  different deadline, lane, weight or grant than the judge.
  In phases of constant demand one CPU can have up to 24 threads of a group, and in one
  seed the thread counts are those of `fos-htx4`. A scheduler for which a group counts once
  for each of its threads must be caught by its share alone. The machine clocks repair the
  totals of a division by runnable threads (§8.3), so the totals do not show that mistake.
  Where all groups have work on the same CPUs, the judge therefore also compares what each
  of these CPUs does for each group. It must catch a scheduler that gives every group its
  whole share on the wrong CPUs.
  One thread in six serves a call on the budget of a caller (`FOS-INV-34`). The judge keeps
  the caller's time, the server's reserve and the debt. It must catch a scheduler that takes
  the caller's time for the server's own and throttles the server.
  With `Scheduler` one group may use one slot in half of the seeds and two in the others. For
  a single slot the judge follows step 6 of the dispatch order: a thief takes the thread whose
  turn it would be there, leaves the slot if that one has to stay, and its theft counts as a
  turn of the owner. `SchedCore` hands slots round among the CPUs. The races judge its cap, the
  generations of a slot, sleeping CPUs and the wait in a crowd, but not the order of the round.
  In campaign `nap` one thread goes first, sleeps after a moment and comes back soon, so
  that it cuts the turns of the others short. The judge counts there, as in every campaign,
  how many whole turns the others have while a thread waits for one. This count knows
  nothing of lanes, places and streaks. It must catch cancelled threads that the scheduler
  was given as threads with a deadline.
* `fos-8jmrg` under Miri: host threads act as CPUs on one `SchedCore`, with the
  reorderings that Rust allows. One test stops a CPU right after it has said that a
  thread's registers are saved. The CPU that runs the thread next must read what was
  saved. It fails if that word is stored without `Release` ordering, and in one round the CPU
  gives its word before it saves anything, which the test must see. Another test
  lets two CPUs cross: one falls asleep while the other wakes a thread, or one waits
  for a slot while the other leaves it. Whoever comes second must see the first, and
  that fails without any one of the full fences between them. Without Miri these tests see no
  missing fence, and no gate lane runs Miri on this crate yet. In another a CPU falls asleep
  while a second one saves the registers of a thread that the first may take. Either the
  first takes it or the second calls it. That fails without the fence before either look, the
  one at the queues and the one at the set of idle CPUs. In another a thread leaves the only slot
  of its group, and the interrupts that follow come in every order: in none may the slot
  stay free beside an idle CPU. In others two CPUs want the last slot
  of a group and only one may get it, while both get one if there are two, a CPU passes on a
  slot that it does not use, and
  a thread that goes hides no other in the table. At the end of every run the counts
  that divide the weights are back at zero.
* `fos-8jmrg` race: two to four virtual CPUs are inside one `SchedCore` at once and
  change over at each point that it names. An observer checks that no two CPUs hold the
  registers of one thread, that no thread with an unread letter sleeps, that nothing
  waits while a CPU that could run it sleeps, that no more threads of a group run than
  its cap, that whoever comes after another thread in a slot has a later generation of it than
  the one with which that thread left,
  that a slot which was left once cannot be left again with the same token, that every
  granted ns is charged or left, that a ready thread waits a bounded
  number of dispatches in a crowd, that a closed region is not left waiting while its own
  CPU sleeps or while another one sleeps that may help, and that no CPU asks for two locks
  at once. For each thread it writes down every spawn, wake, refill, dispatch, count read, sleep,
  end and reap, with its answer, its CPU and the moments at which it began and ended, but not which
  CPU a call wants to have interrupted. At the end
  it looks for an order of these calls in which each takes effect between its two moments and
  has the right answer for a thread that is awake, runs, sleeps, has no CPU time left or has
  ended, and that was woken so many times. A thread that a dispatch stopped because its time was
  spent goes on only after a grant, and after a grant a sleeper is not refused for want of time. How
  much time a thread has is not counted here, only in the sum of all grants, so time that ends in the
  call with which a thread goes to sleep is not noticed. If there is no such order, it names the first
  call that does not fit, and what the thread could have been then. Of 31 pairs of short histories
  written by hand it has to accept the right one and to refuse the wrong one. It makes no claim about a
  thread of a
  one-slot group while another one waits
  there that has to stay on its CPU (dispatch order, step 6). Each rule
  must catch a planted mistake: a lost interrupt, one that is lost only while
  the CPU runs a thread, a switch reported before
  the save, a wake count read too late, a slot left too early, a lost grant, a call under
  another lock, a region left half clean without a word to its CPU, a call for help that
  nobody hears, a slot left without saying so, a generation read one too low for a new
  thread in a slot, a clock that stands still, a wake that the scheduler never hears of and one
  that it hears twice. The order of the calls has to show the last two.
* `fos-8jmrg`: at each lock that one CPU holds while it starts a thread, runs it, lets it
  sleep, wakes it, runs it again and ends it, another CPU wakes a thread of its own, runs it
  and lets it sleep, and never waits for a lock. The same holds while the first CPU steals a
  thread from a third one, takes out the thread that has ended and balances the groups. A thief
  holds the queue from which it takes: if that is the queue of the second CPU, this one has to
  wait then, and at no step before. When it also asks for the lock of the other
  thread, it has to wait, and the test must see that.
* `fos-lwt2`: groups open and close regions at random, all at once and one by one,
  beside threads that never stop. An observer keeps its own account of time and checks
  that each accepted cleanup ends in its window, that a refusal hits only the group that
  asks for too much, that no stretch of a CPU with a thread gives cleanup more than
  `C_max` and one slice, that an idle CPU never leaves cleanup waiting, that the thread
  pays nothing, and that each ticket counts once. Each rule must catch a planted mistake
  of the caller or of the lane. Help from an idle CPU makes the rest here no longer.
  In a second campaign every group takes all that it gets, for windows of any length. Then
  the CPU has no thread for a while, or others help it, and every group takes all once
  more. At the end only the floor is left, and all of it still has to end in its window.
  Regions that move to another CPU while they are open are in the race above, which judges
  that they get clean. When they do is judged in two campaigns with one to four CPUs, for a
  whole scheduler and for the loop of the kernel's threads. In a case worked out by hand three
  busy CPUs offer regions to a fourth: it takes as many as fit into its part, the next one stays
  where it was, and all that it took end in their window. A caller that asks it for a part of
  the work only must be found late.
* `fos-5gru`: delay virtual-CPU slot relinquishment; reject simultaneous direct
  dispatch and stale handoff generations before acknowledgment. A sibling that takes the
  slot over on the same CPU gets a new generation, and nobody can confirm that an occupied
  slot has been left. Let threads call each other, in one group and between two: they have one
  turn and one slot at a time, a thread that waits gets the CPU when that turn is over, and a
  group whose thread was called after a long sleep has no more than its share. Take the ordinary
  way for each reason that there is, and check after each refusal that nothing has changed. In
  the race above, half of the threads that block call another one.
* `fos-dej1`, claims: give the holder of a lock its slot from the weakest of the threads that
  have one on other CPUs, whatever lane that is in, and from nobody who is as strong. Change the
  strength of an occupant while the claim is on its way, and take both steps of each side in
  every order: no order may end with the holder waiting beside a weaker thread. Beside a holder
  that never gives its boost back, a thread on another CPU has its whole slice in each round of
  the debt, in as many parts as the holder makes of it.
  Beside one that never stops, or that sleeps for a moment in each turn, a cancelled thread and
  an ordinary one both have their turns, at places in the order that are worked out by hand.
  Cut turns short from within the group, from a higher level and from another CPU, with two and
  three threads that wait. Each has its slices in the order in which they came, in as many parts
  as it takes, and each turn counts once. After a theft the thread has a new place.
  Let new cancellations come while a member of a sweep is cut short, change its level in between,
  let two CPUs take the same thread from each other, and let holders on two CPUs ask for the only
  slot by turns while a third one waits. Each of these four took a thread's turn away for ever, or
  let newcomers go first for ever, under the first repair.
  Two more schedules kept the only slot from a thread for ever under a later one. In the first,
  claims leave a turn open again and again. In the second, one holder pays the debt of another
  while their CPU keeps the slot, beside a thread of a lower level. The thread that waits gets the
  slot after a bounded number of turns in both.
  Most conditions of the rule have a case, worked out by hand, in which they alone decide: a place in
  a sweep counts at its level, stays over a cut and ends with the next turn there; what a turn has
  paid protects it at its own level; a theft is no turn of another thread; a group whose turn was
  cut short still waits, and the parts of a turn count once. With one slot for four CPUs, the
  strongest claim goes first, then a CPU whose turn is still open, then the next in turn. The order
  among several open turns, and what a cut leaves of a place, are decided in the seeded campaign.
  In the seeded campaign somebody sleeps for a moment in each turn, on one CPU or on two between
  which the others are taken to and fro, and gives its lock back and takes it again. The judge
  keeps an account of open turns of its own.
  In a race of two to four CPUs with fewer slots than CPUs, only the locks change that threads
  hold. Whenever no CPU is inside the scheduler and no interrupt is on its way, no holder that
  could run at once waits for the slot of a weaker thread. The observer judges the turns before
  a debt can be used up.
* `fos-2pri`: flood a one-slot group with cancels behind a PI-boosted lock holder;
  verify holder progress and bounded service of the original frozen cancel cohort. A sweep
  at one level fixes nobody's place at another one. The judge must name the first wrong turn
  when a late cancellation gets into the running sweep, and when the holder lacks the level
  of the thread that waits for it.
* `FOS-INV-34`: exhaust a donated caller budget; verify call cancellation and
  caller debt without throttling the server, catching a seeded server throttle.

## Open questions

* `OQ-58` (owner, G3): if `PL-sched` on the 128-core reference machine misses the
  machine-wide group lag bound at `BALANCE_INTERVAL_NS = 10_000_000`, shorten the
  rebalance interval or restate DEC-33 as per-CPU fairness with published lag.
* `NUC.04` (G3) owns Linux `rseq` abort binding and real virtual-CPU slot
  enumeration. Until then G1 reports physical CPU counts, and `rseq` has the status
  `absent` in `registries/linux_abi.toml`, which means `ENOSYS`. The Tier 0 test of
  `fos-nucleus-region` asks for it by number on both architectures (`fos-2pri`).
