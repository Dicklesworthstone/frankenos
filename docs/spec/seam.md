# Service seam and lab

## Scope

LAB.01, LAB.02 and HST.01 implement §29.2 across simulated, hosted and native environments. G0 begins with typed interfaces and a simulated logical clock for LAB.11. A test of the clock cannot qualify the five other service families.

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

### LAB.02 execution contract

At each turn release one scoped host thread for the named virtual CPU. The driver must observe its next yield or exit before releasing another. The current stack survives a yield. At the boundary advance logical time once, or to the CPU's requested wake tick if later. A script that skips an earlier ready timer, chooses a sleeping CPU while another is ready, resumes a finished CPU or ends early must fail. Missing workers must release all parked peers. Run trusted cooperative programs only.

At an interrupt injection site a higher-priority enabled request may interrupt the current frame. A mask suppresses ordinary requests. An NMI can interrupt a masked frame, blocks recursion and takes priority over every ordinary request. Retain deferred inputs at the injector. Restore the interrupted state on return. Limit nesting to eight frames. Require a same-thread reentrant lock violation to be observable, and a masked control to defer it.

Run the two-CPU wake-up test over the same 64 seeds. CPU 0 samples readiness, yields, then queues a waiter. CPU 1 publishes readiness and wakes any queued waiter. Require all three orderings. The broken waiter must strand itself only when publication falls in the gap. For the repaired version recheck readiness before sleeping. Replay both versions in each recorded order. No host timing determines a verdict.

For automatic exploration, choose only eligible CPUs in index order using a deterministic generator. Stop on complete retirement or a bounded turn limit. Test four CPUs, each yielding, sleeping and exiting, over seeds 0 through 15. Require all twelve turns per run, identical repeats, exact replay including wake ticks and more than one distinct schedule. Eleven turns must be insufficient. Exhausting the tick counter must stop the run before another callback.

## Open questions

LAB.02 still owes CPU and interrupt delivery including the lost-wakeup campaign. Freeze its additional schedules separately before qualification. These six cases give no scheduler or Nucleus differential credit.
