# Service seam and lab

## Scope

LAB.01, LAB.02 and HST.01 implement §29.2 across simulated, hosted and native environments. G0 begins with typed interfaces and a simulated logical clock for LAB.11. Virtual CPUs follow DEC-68: one host thread per virtual CPU, exactly one runnable at a time. A test of the clock cannot qualify the five other service families.

## Objects and transitions

Each backend fixes one evidence origin. Clock reads are monotone ticks in one clock domain. A trace step advances simulated time once. Other families accept a borrowed caller context and capabilities, returning a result with the backend origin. Distinguish exact entropy fills, partial storage transfers and sync, partial network transfers, process status and one framed IPC exchange. Bind observations to the caller's active operation. Never recover authority from a trace.

## Invariants

FOS-INV-09 requires byte equality for repeated lab runs with identical input and schedule. C5 requires different types for Simulated, Hosted and Native. Static typing prevents accidental mixing, and independent runtime admission must still establish the identity of an actual producer. FOS-INV-03, -04, -05, -06 and -07 have separate trace checks.

## Failures

A cancelled or refused operation reports an error under the same origin. A partial write does not imply durable sync. Preserve unknown IPC outcomes. Reject a replay with a mismatched header, sequence, state or trailing bytes. Stop at the first mismatch. The lab clock may never wrap.

## Nerve interface

The Rust seam sits under generated bindings. Future R0 trace inspection requires the reader's capability and clearance. The development runner emits simulated evidence only. No public effect or service endpoint is exposed.

## Lab scenarios

Run the [object vector](nucleus-objects.md) at both 4,096 and 16,384 bytes per page. For each profile enumerate seeds 0 through 63. Schedule a one-step commit actor against an ordered cancel and drain actor. Freeze the resulting actor order before execution. Require **all three** legal orders per profile, no unexpected result, and byte-identical replay. Repeated orders do not add coverage. Run the cancellation-first order as the hand-computed example. Count six distinct profile/order pairs. Page size tags the environment here. No page-table behavior is exercised.

Seed a widened duplicate, a second refund, a second settlement and an early Closed transition. Require the correct checker at the first corrupted boundary. Feed a valid run, a changed observation and a truncated run to the replayer. For LAB.01, the same clock vector checks monotonicity under each backend, and a compile-fail client attempts to use simulated evidence as native.

The separate `budgets-v1` trace uses the virtual CPU wake ticks 69, 70 and 72. Run the vector in [the object specification](nucleus-objects.md) three times. At 69 spend (2 cost, 1 CPU) and reserve 1 cost. Commit before tick 70 in one run. In the other two, race a commit at tick 70 against the work deadline, which takes precedence. Start a timed drain with one pending member and a cutoff of 72. Complete voluntarily after commit or rollback. In the remaining run, leave the member pending and require the sample at 72 alone to fence rollback. Check both grants, the first cancellation cause, transferred handle access, final balances and the outstanding reservation. Replay the complete trace including observed wake ticks, clock samples and both balances. A budget trace cannot substitute for the six default schedules.

Two further cases in the same recording meter user grace inside the CPU grant. At tick 70 spend one of two reserved CPU units. In one case roll back and retire, returning unused grace. In the other consume the second unit at the same tick. Require the fence before tick 72 and again after the timer sample. Record remaining grace separately from ordinary free CPU and check both totals and charge attribution.

In the sixth case observe member exit after rollback at tick 70. Expect zero leaks, a closed child, ten free cost units and four free CPU units at the root. Run the same input separately with `fos-lab budgets --leak` to omit only the rollback. Ticket zero, held by the sole member of region one, must fault at exit. The child moves from two free cost units and one in escrow to three free and zero in escrow. The command must exit unsuccessfully with a reproducible diagnostic and no successful trace on stdout.

Cases seven and eight use the funded profile. Start with nine CPU units and give the helper six, including two for user grace. After transferring its handle to the root, spending one ordinary unit and reserving one permit, the helper has zero ordinary units, two grace units, three protected units and one spent. Refuse even a second zero-cost permit. In `FundedClose`, spend one grace unit, roll back, exit and retire. After releasing the alias, the root has four free units, one protected unit and four spent. In `FundedExpiry`, exhaust grace at tick 70. Require all three protected units and the original escrow to survive the sample at 72. Reconstruct the liability count from objects, entries and permits at each step.

In the ninth case, `GuestDrain`, start with nine CPU units and nest grants of six and three. The root member enters each child in turn and spends one unit in each at tick 69. At their shared work deadline of 70 refuse new work. Attempt finalization first with the inner frame held, then with only the outer frame held. Both must return Busy. Leave and retire inside out, returning each unused guest unit and charging each region's fixed teardown once. At 72 spend one CPU unit at home. Expect three free, one protected and five spent. Replay the immutable identity and active state of each frame through the end.

In `GuestReturned` and `GuestExpired` give the root four CPU units and its child three, including one grace unit. The root enters at 69. The local member finishes at 70 with the guest still present. Require Busy and preserve the cutoff of 72. Swap only the return and the sample at 72. An early return permits close with two free, one protected and one spent at the root. A late return leaves the child Draining with one free, one grace and one protected. Require ForcedFinalizationRequired even after the guest is gone.

In `MemoryPressure` the root has guarantee four and limit five. Two children each get a guarantee of two. Cap the first limit at five and allow the second to request four. Start with three local units in the first and two in the second. Transfer one entry at full capacity. The next move would leave the first with just its object and the second with four units. Refuse because the first still holds a guarantee of two. Release a recipient entry and retry. Closing the home at 70 must leave revoked entries charged to the receiver. Closing the receiver at 72 restores all four guaranteed units.

### LAB.02 execution contract

At each turn release one scoped host thread for the named virtual CPU. The driver must observe its next yield or exit before releasing another. The current stack survives a yield. At the boundary advance logical time once, or to the CPU's requested wake tick if later. A script that skips an earlier ready timer, chooses a sleeping CPU while another is ready, resumes a finished CPU or ends early must fail. Missing workers must release all parked peers. Run trusted cooperative programs only.

At an interrupt injection site a higher-priority enabled request may interrupt the current frame. A mask suppresses ordinary requests. An NMI can interrupt a masked frame, blocks recursion and takes priority over every ordinary request. Retain deferred inputs at the injector. Restore the interrupted state on return. Limit nesting to eight frames. Require a same-thread reentrant lock violation to be observable, and a masked control to defer it.

### LAB.02 terminal interrupt and protected continuation

In a disposable process, arm a destructor on CPU 0 and keep it live over
one yield. At tick 1 deliver IRQ 5 unmasked or an NMI under a mask. Only
the active handler can transfer the baton, including its actual entry
frame, to the paired continuation. Refuse recursive NMI. Ordinary return
must restore the saved mask, release the component's own holds, and drop
the sentinel once. The terminal path must leave the component parked,
retire every hold in core, emit the observation, and exit without returning
through the component. The external supervisor waits for process exit.

The `nmi` profile exercises three and five holds, numbered from zero.
For each size pair both good paths with two defects. Resume the interrupted
stack after core retirement, or substitute a duplicate hold for the last
one without changing the count. Require detection of both. Reject more
than 4096 holds before spawning a carrier. This is a fixture budget, not
a limit on native arenas. Re-execute the fixed cases during replay. Check
the tree, every observation, the terminal counts and exact end of input
in order. This is a single-component Simulated check for FOS-INV-48.

### LAB.02 scheduling and replay

Run the two-CPU wake-up test over the same 64 seeds. CPU 0 samples readiness, yields, then queues a waiter. CPU 1 publishes readiness and wakes any queued waiter. Require all three orderings. The broken waiter must strand itself only when publication falls in the gap. For the repaired version recheck readiness before sleeping. Replay both versions in each recorded order. No host timing determines a verdict.

For automatic exploration, choose only eligible CPUs in index order using a deterministic generator. Stop on complete retirement or a bounded turn limit. Test four CPUs, each yielding, sleeping and exiting, over seeds 0 through 15. Require all twelve turns per run, identical repeats, exact replay including wake ticks and more than one distinct schedule. Eleven turns must be insufficient. Exhausting the tick counter must stop the run before another callback.

For the unified scheduler, record the ordered identities of every eligible
CPU, timer, I/O completion and task wake at each decision. Reject the first
different set before dispatch, even if the same event wins and the sets
coincide again on the next tick. A handle grants access only during its
holder's turn. A scoped host thread borrowing the CPU must not yield, sleep or
park on the carrier's behalf. Reject the request before publishing a boundary
and fail the run even if the caller discards the error.
On failure or unwind revoke the baton and drop undispatched
callbacks, including callbacks that captured a copy of the handle.

Bind each unified run to its initial seed. On replay require the requested
seed before setup. At every step draw again from the ordered ready set,
including singleton sets. A legal choice from a different schedule must
fail before it runs. Compare setup observations separately, then check
each boundary and its ordered observations before the next dispatch.
The scheduler supplies the tick. A caller cannot move a note to another
turn. Report the first differing step and observation index without
including observation contents. Reject missing and trailing events,
including at the final turn.

The `unified` campaign runs seeds 0 through 31. Queue a borrowed one-byte
write of B over A, then park CPU 0. At tick 50 make a cancellation timer,
the I/O turn and a task wake eligible together. Dispatch one per tick.
The CPU must recheck after a wake and park again if the result is pending.
Either wake can find a CPU already runnable. Cancellation before I/O must
leave A untouched and skip the write callback. Cancellation after I/O must
preserve the successful count and B, even if the CPU has yet to collect it.
Give the root two CPU units and three one-byte I/O operations. While the
scheduler holds service ticket 0, both teardown units must be protected.
Both outcomes must retire the ticket and refund exactly one unit. Including
setup and readback, charge two bytes and operations on cancellation, three
on success. Reject any mismatch in the owner, balances or storage clock.
Require both outcomes, a re-park and all six relative orders of the tied
events. Replay in another process, checking the tree, seed, ready identities
and choice before each dispatch, plus every boundary, log, readback and EOF.
In `unified-io-v2` each turn's log immediately follows its boundary so
an earlier observation mismatch takes precedence over a later bad choice.
This exercises `LabTurn` in the simulator.

`crates/lab/fos-lab-asupersync` binds asupersync's `LabRuntime` to the same
scheduler (`fos-tdc8x`). It is a workspace of its own, so that `fos-lab` and the
kernel crates keep a closure without external crates. The next timer, an I/O
event and a task that may run are entries in the one ready set, beside the
virtual CPUs. Each entry polls at most one task. A wake from a host thread that
does not hold the turn ends the run with `ForeignRunner`. One tick is one
millisecond of the runtime's clock, which stops just before a deadline until
that timer has had its turn. The case `tied` makes a timer, an I/O event and a
task wake due at tick 50. Require all six orders over seeds 0 through 63, a
replay of each in a fresh process, and the refusal of a planted wake from a
foreign thread.

The lab orders every step as long as no task starts another one through its own
`Cx` and none is cancelled. The runtime queues those two by itself. Such tasks
get turns too, but the runtime then picks among the ready ones, and a foreign
wake of a started task is not noticed.

### LAB.02 shared input and conflict histories

For fos-vh0, treat a byte range as half open, including a possible final byte
at address `u64::MAX`. Empty ranges share no bytes. Preserve program order,
unknown aliases, synchronization and external dependencies. For the bounded
two-actor comparison, keep separate storage for each object and incarnation.
Check both the final bytes and every actor's ordered reads against exhaustive
execution. Equal final bytes alone can hide a stale read. Compare representatives
with the order of conflicting access pairs at small bounds.

The `copy` profile of `fos-lab` uses the cooperative vCPU baton. CPU 0 reads
a four-byte little-endian length and a payload, with an eight-byte ceiling.
CPU 1 changes the low byte of the length from four to 32. From seeds 0
through 63 take the first seed for each writer placement, using the first
scheduler draw modulo the number of placements. Give the defective reader
three reads and one publication turn, the snapshot reader one read and one
publication turn. A write before the first read ends the copy at validation.
Require five and three placements respectively, 30 turns and 24 accesses.
Only a write between validation and refetch may make the defective subject
return 32 bytes. Require a three-access read/write/read witness. A single
private snapshot must give the original four bytes or refuse the request.
Reject a short header or short payload without panicking, including at the
largest caller ceiling. Record tree, fixture, order, vCPU turns, access
identities, ranges, ordering, witness steps and result without payload bytes.
Repeat from fresh state. Reject the first changed or missing line and any
trailing input on replay. This is bounded Simulated evidence for FOS-INV-09.
The runtime binding, weak memory and full LAB.05 campaign remain separate.

### LAB.05 guest capture inputs

For fos-l86dy, select the Git export before starting the drill. Observe
five separate remote builds in fresh private targets. Build the ordinary
Frame image and the image with only `lab-boot-order` for each ISA, plus
the host `fos-lab` verifier. Check each terminal worker receipt against
the exact command and every file of the export. Require Cargo's binary
artifact for the requested target, features and profile. Bind those bytes
immediately and bind the three verifier scripts to their Git blobs.
Admission compares the candidate with these independent observations.
Rewriting the tree, receipt and digest fields together must still name
the substituted role. A manifest alone can support local diagnosis only.
The development runner assumes local custody of the export and returned
files. It grants no release or hardware evidence.

The five builds wait for workers side by side. A build that the offloader
refused has started nothing, so it is asked for again, as often and with the
same pause as in the landing gate, and each try keeps its own log. A build
that ran and failed, or whose end was not confirmed, is not repeated.

Use a fresh file-backed disk, replay log and private QMP endpoints per
capture. Preserve existing captures on collision. Require the clean and
fault paths to replay through the same first transition on each ISA.
Keep an interrupted recording's original failure ahead of any playback
symptom, including when there is no manifest. Reconcile the simulated
regression and all fifteen cases per guest independently of wall time.

The offline reader decides what a kept run still proves (`fos-mtuui`). A
list of case names with `passed` beside them proves nothing about a replay.
For each case the reader has its own table of the evidence class, attempt,
expected outcome, observations and, for a capture, the results of its four
stages, its counts and its digests. A row that says `passed` and contradicts
the table fails the run. A row that leaves something out is unproven, and
the run did not run. Two keys with one name in an object are malformed.

| What the reader is given | Verdict of a flawless run | Eligible |
|---|---|---|
| `events.jsonl` alone | did not run: complete as an inventory | no |
| The kept set, without the receipt of its run | did not run: it could have been rewritten as a whole | no |
| The kept set and the receipt | passed | yes |

The driver keeps a set for each passing run before it retires the scratch
directory: the events, the producer records, the verifier, the three scripts
and four captures per guest (clean, original, decoy and minimized). An index
names every file with its length and SHA-256. The receipt is the SHA-256 of
the index, and the driver prints it. It has to be kept apart from the set,
because whoever can change a digest and its row can change the index too.

With the receipt the reader checks each file against the index, the producer
records against the files, and each row against the manifest of its capture.
It then has the verifier read all eight captures again, and compare each
original with its minimized capture, which must agree, and with its decoy,
which must not. The guest of every capture must be the one that its producer
record names. The controls on damaged copies are not kept. Their rows have
to name the refusal that belongs to each. The control for a gap that one
virtual CPU cannot model stays a gap and qualifies nothing.

A set is written beside the others, synced, read back and only then renamed
into place, and read back there. An older set is retired after that, so that
an interruption at any point leaves a set that can be used. At most two sets
of at most 1 GiB each are kept, for seven days as their manifests say. After
that a set can still be read, and the reader calls it expired. If no set can
be published, the run is not eligible and its scratch directory stays.

The reader prints a report without rows of the run and without paths: run,
tree, producers, passed and expected cases by guest and embedding, the first
divergence and the command that reads the set again. A list with more than
twenty entries is cut and has its length beside it.

### LAB.02 translation changes and delayed interrupts

In the single-owner frame model, initial installation acquires an unused
page and frame. A break reserves both until publication. The caller's CPU
list can add obligations but cannot omit a cached translation or pending
store. Only a targeted CPU may acknowledge, once, after draining stores and
invalidating its translation. A refused acknowledgement has no side effects.
Successful publication consumes the ticket. A stale ticket cannot release
another break's waiters or evict a newer mapping. A retry may use the same
frame or a free one. No pending store may forward into another incarnation.

Run the `mmu` profile on three cooperative CPUs. Two cache a writable mapping
and one buffers a store. Break with only CPU 0 listed. A fresh CPU must park
on the invalid descriptor. Exercise both acknowledgement orders, including
an interrupt deferred while masked on CPU 1. After the first acknowledgement
try to reuse the frame. Require an exact outstanding CPU on refusal, then
drain, publish and retry the parked access. In paired negative controls
omit the fence and require a stale access on the unacknowledged CPU, including
the buffered store when its owner was delayed. Check the first changed line
and exact end of the trace in a fresh process. This bounded FOS-INV-27 check
does not model shared aliases, architecture barriers or instruction caches.

### LAB.02 integrated replay

Run the five profiles above and the nested IRQ controls twice from clean
processes. Compare the complete traces, checking the pinned waiter and timer
schedules, interrupt frames, first stale access, copy witness and tied wake
order independently of the replay verdict. In a seventh case, insert a
foreign wake inside a valid trace. Also omit, repeat, reorder and splice
events separately. Each mutation must fail at its first differing line,
even if the rest of the trace and final balances agree.

Require one terminal observation per case per attempt. A missing executable,
timeout or empty selection leaves coverage incomplete. A wrong result,
unexpected acceptance, duplicate or foreign observation fails the run.
Keep only public fixture identifiers, digests, positions and verdicts in
the run log. These cases cover the cooperative Simulated model. They do
not qualify the asupersync binding, Nucleus or native interrupt handling.

### LAB.01 and HST.01 shared vectors

Only backend modules possess values of their concrete origin types. The public seam accepts a borrow of that producer to issue evidence. Neither a clock reading nor a copied payload exposes the producer. Compile-fail clients must try to construct the real producer, rewrap a simulated value as Hosted, and mix origins.

Submit an operation with its borrowed backend and request, retain the pending ticket when the result is unavailable and consume it exactly once on completion. The simulation runs at an explicit turn. The host may run on a scoped worker and must join before releasing resources. Check a blocked operation without blocking the submitter. Cancel before dispatch and observe a typed refusal. Dropping interest cannot rewind a dispatched effect. These tests cover a completion mechanism, with latency and native rings still subject to separate gates.

Run one generic client against a seeded in-memory backend and against the host on Linux and macOS. Check each origin at compile time, including errors. A borrowed request carries a per-operation byte ceiling and a sticky cancellation flag. Check cancellation before the ceiling, before any transfer, poll or consumption of a one-use endpoint. A concurrent cancellation after dispatch cannot retract work. The request bounds this call only. Authority still comes from the supplied resource.

1. Sample the clock eight times. Repeated values are valid. Require a complete 32-byte entropy fill. Check equal seeds reproduce bytes in the lab. No statistical entropy claim follows from this test.
2. On an empty file write eight bytes starting at offset two. Read back the zero gap, exact data and short count at EOF. Overwrite two interior bytes, sync, then compare against an independent reader. In the lab lose an unsynced overwrite on crash. A host sync acknowledgement establishes no power-cut guarantee.
3. Exchange a binary message over both directions of a connected stream. Accumulate partial counts, forbid a zero-progress loop and force a short read. Use a real TCP loopback pair on the host.
4. Poll a child waiting for a signal, release it, then observe the same exit code twice. The host owns and reaps its process even on test failure.
5. Exchange one 16-byte request and reply per endpoint. A refused call leaves the endpoint usable. Once sent, consume the endpoint even if the reply is lost or malformed. Return Unknown on an ambiguous exchange and reject a second dispatch. On the host use a connected Unix datagram pair with a deadline. In the lab inject reply loss after execution.
6. Cancel before each operation, including sync and poll. Refuse oversized requests before any effect. Check unchanged destinations and compare subsequent state. No real host operation can contribute Simulated or Native evidence.

For LAB.02, `cpu-v1` runs the existing cooperative CPU corpus through fresh processes.
For seeds 0 through 63 run the waiter and publisher with and without the readiness
recheck. Only order 010 may strand the faulty waiter, at step 2. Seed 0 must reproduce
that order. Next run the two timers at ticks 90 and 50, then the four-CPU yield and
sleep workload for seeds 0 through 15. Record the source tree, seed, ordered choices,
pre-dispatch runnable mask (bit N for CPU N), virtual tick, boundary and terminal
state. Require all 145 cases and 580 turns, the 22 seeded failures, and no loss with
the recheck. Replay the recorded choices in a fresh process. Reject a changed decision,
missing turn or extra byte at the first differing line.

For the hosted IPC vector use a fresh socket pair for each order. While a worker is
parked before its first primitive, poll pending, cancel, release it and require
Cancelled with no request. After the peer has observed the request, poll pending,
cancel and reply. Also send a valid reply immediately before cancelling and
polling to completion. Require the actual reply or Unknown for a malformed reply.
In each case consume one ticket and check the peer cannot send to any surviving
copy of the client socket at completion. An unsolicited frame already queued at
dispatch invalidates the endpoint. Refuse it without sending a request. This
checks socket freshness, not authentication of a live peer.

On Darwin a disconnected datagram pair can deliver a reset before reporting
an empty queue. After a reset require an empty nonblocking read, no connected
peer and a rejected send. A queued datagram, even an empty one, is an extra
request. Keep the surviving-descriptor control on both hosts. If the peer
reads the request and closes without a reply, return Unknown and deny reuse.
Run the identical service harness separately on each host. A missing host,
family or step stays visible in the fixed inventory. Only Linux also inspects
the live socket identity in procfs. Neither run establishes native mediation.

The six object schedules, cooperative CPU tests and service vectors have distinct denominators. None substitutes for a Nucleus comparison.

## Open questions

HST.01 defines how macOS reports each host limitation. Report each unexecuted family as “did not run” and preserve any observed failure. The native completion path belongs to the native ABI (§10.3, DEC-10). Only a Native producer can supply Native evidence.
