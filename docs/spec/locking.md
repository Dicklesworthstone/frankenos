# Locking and preemption

## Scope

[FRM.18, G0](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (`fos-m6mvn`, §§7.9, 8.1,
9.5–9.6, DEC-19 and DEC-20) gives Frame and Nucleus one lock order. The
first observer is the [lab CPU](../../crates/lab/fos-lab/src/cpu/locking.rs).
It checks one execution stack per CPU, including interrupts. Cross-CPU
ownership, memory ordering, priority donation and the Frame implementation
still require their own evidence.

## Objects and transitions

Record each successful acquisition on the core-owned hold list at ownership
transfer. Pop exactly the last guard on release, in the same interrupt frame.
A refused acquisition has no linearization point and changes no state.
Use stable object keys for identity, never host pointer order.

* A thread may take one sleeping lock first. A blocked waiter publishes a
  cancellable wait node, donates priority and rechecks the owner and fault
  state before parking. Remove the node and donation exactly once on grant,
  fault or cancellation. The holder may sleep, including during ordinary I/O.
* Within the thread, a VM cursor takes page-table pages in increasing
  canonical range order, ancestors before descendants at the same address,
  then one object's mapping list. The lab key is the ordinal in this order.
  Reentry, even via a different path, is forbidden. No whole-space lock.
* Only opportunistic reclaim may start at a mapping list and try **one**
  table page. Skip a busy page. A successful try is terminal in the order,
  so release that page before any further lock. Mandatory walks instead
  fence entrants with an exclusive epoch, drain, snapshot pins under the
  list lock, drop it, lock in forward order and revalidate generations.
  Release all locks before waiting for invalidations. Repeat to a stable
  cut before publishing the generation. Keep the barrier closed on failure.
* A run queue stands alone. The owner may lock it, a thief may only try,
  a remote wake posts to the inbox. Never hold two queues. Interrupts defer
  queue work. A dedicated IRQ-shared spin lock (`fos_frame_sync::IrqSpinLock`,
  class `LockClass::IrqShared(lock_id)`) is a leaf. Every holder masks IRQs
  (`LockClass::MaskIrq`) before acquisition and restores the saved IRQ mask
  only after releasing the lock, including handlers. `IrqSpinLock` hands out
  tickets and serves them in the order of arrival. A host may not run the
  virtual processor whose turn it is, and the others must not wait for that
  one while the lock is free (`fos-ay93u`). So a waiter also takes a free lock
  after 2048 turns (`TURNS_PER_PLACE`) for each unfinished ticket in front of
  it. Nobody is passed before someone has waited that long, and each such wait
  lets every processor pass once at most. The holder can stand still too. Then
  everybody waits, so keep the work under the lock short. The lock records
  acquisition, contention and spin counts so locked cost can be audited
  directly. No handler takes VM, queue or sleeping locks. NMI takes no locks and
  never waits. Except for the caches of the allocators, the address spaces and
  the records of regions and objects below, never nest a second `IrqSpinLock`.
  Never take one beneath
  `RunQueue`, and never deliver an unmasked interrupt while an `IrqSpinLock` is
  held.
  The physical frame allocator (`fos-frame-mm::BootFrames`) places its shared
  free-frame bitmap and frame-state tables behind one dedicated
  `IrqSpinLock` (`FRAME_ALLOC_LOCK_ID`) and publishes the locked cost via
  `IrqSpinLock::stats()`. In front of it, and of the kernel's heap, lies a cache
  for each CPU with a lock of its own (`fos-gmu0o.20`, [memory.md](memory.md)).
  All page caches share the key `FRAME_CACHE_LOCK_ID` and all heap caches
  `HEAP_CACHE_LOCK_ID`, because no CPU ever holds two of them. A CPU may take one
  lock of a page cache beneath the allocator's lock, or one of a heap cache
  beneath the heap's lock. It takes no lock at all beneath a cache. A request
  that the own cache serves takes only that lock. Whoever counts the free pages
  holds the allocator's lock and reads the lengths of the caches without theirs.
  `IrqSpinLock` lends its state shared, so the state consists of atomics.
  `IrqSpinMutex` is the same lock around plain data and lends it exclusively
  (`fos-8jmrg`). Its guard stays on the CPU that took it. An `IrqSpinMutexSet`
  holds several of them, frees the last one first and takes 8 bytes for each.
  The cross-CPU monotonic clock check (`fos-i1e28`, [time-and-irq.md](time-and-irq.md))
  serializes clock read + watermark comparison behind one dedicated leaf
  `IrqSpinLock` (`CLOCK_AUDIT_LOCK_ID`, `LockClass::IrqShared`) with IRQs masked
  and never nests any other lock.
  The multicore per-CPU scheduler (`fos-nucleus-sched::smp::SmpScheduler`,
  `fos-gmu0o.3.2`, [sched.md](sched.md)) gives each configured CPU its own
  distinct `IrqSpinLock<LocalRunQueue>` (`SCHED_QUEUE_LOCK_BASE + cpu_id`,
  `LockClass::RunQueue`), never sharing a lock across two run queues. Remote
  wakes post to the target CPU's lock-free atomic `StaticWakeInbox` without
  acquiring the remote queue lock. Work stealing uses non-blocking `try_lock`
  on one victim queue while holding no local queue lock and drops the victim
  guard before touching local state (DEC-19). Per-object linearizability
  histories (`Channel`, `Port`, `HandleSlot`) use dedicated leaf locks
  (`OBJECT_LOG_LOCK_BASE + obj_id`, `LockClass::IrqShared`) acquired only when
  no run-queue lock is held.
  The scheduler that all CPUs share (`fos-nucleus-sched::shared::SchedCore`,
  `fos-8jmrg`) has a lock for the run queue of each CPU (`QUEUE_LOCK_BASE + cpu`),
  one for the cleanup that each CPU owes (`FINALIZER_LOCK_BASE + cpu`,
  `fos-lwt2`), one for each thread (`CELL_LOCK_BASE + place`), one for the list
  of threads and one for the balance pass. No CPU ever holds two of them. The
  race campaign of [sched.md](sched.md) checks that on every path that it takes.
  The address spaces that several CPUs change (`fos-nucleus-vm::shared::VmCore`,
  `fos-i2be`, [vm.md](vm.md)) are the second place where a CPU holds several of
  these locks, after the caches above. There is one for each root slot of a space
  (`ROOT_LOCK_BASE + 256 * place + slot`) and one for each object
  (`OBJECT_LOCK_BASE + place`). A CPU takes the root slots of one space in
  ascending order, at most eight, and then at most one object. It gives them
  back in the opposite order, because each guard restores the mask that it
  found. They are leaves for everything else: nothing is allocated or freed
  below them, the frame allocator's lock included, and no other lock is taken.

  Regions and objects that several CPUs use (`fos-twuo4`,
  [nucleus-objects.md](nucleus-objects.md)) are the third place. Each record of
  these two kinds has an `IrqSpinMutex` of its own, and a handle table lies in the
  record of its region. A CPU takes at most two objects (`RECORD_LOCK_BASE + place`)
  by ascending place, then regions (`REGION_LOCK_BASE + place`) by ascending place,
  at most 66. The upper bits of a region's place hold 31 minus its depth, so this
  means the deepest first, and each lock has a fixed position. The CPU gives them
  back in the opposite order. No handler takes one of them. For everything else
  these locks are leaves, as above. The order check has a class for each of the two
  kinds, `Object(place)` and `Region(place)`, and the lab gives it every lock that
  the campaign really takes. Each pool of records has one more lock for its free
  places (`POOL_LOCK_BASE + pool`), and there is a pool of regions for each depth.
  It is held for a few words, and never together with another lock. A list of free
  places for each CPU can come behind it when a measurement asks for one.

  Real kernel threads (`fos-gmu0o.3.2`) add two locks. Each CPU's own part of
  the scheduler (`CpuPort`) lies behind a lock (`PORT_LOCK_BASE + cpu`) that only this CPU takes, with
  IRQs masked and only by trying. Nobody ever waits for it, so the short locks
  of the scheduler may be taken beneath it, one at a time. To find it held is a
  fault: the CPU has come in twice. It is free again before the CPU switches
  stacks, sends an interrupt or goes to sleep. The boot heap has an
  `IrqSpinMutex` (`BOOT_HEAP_LOCK_ID`), so a CPU waits for another one's
  allocation instead of failing its own. Its holder takes no other lock but that
  of one heap cache, so it may be taken beneath another. An allocation that needs further pages
  ([memory.md](memory.md), `fos-7pojb`) gives the heap's lock back before it
  takes the frame allocator's, and gives that one back before it takes the
  heap's again. So the frame allocator's lock may also be taken beneath any
  lock beneath which memory is allocated, and its holder allocates nothing.
  The locks of the caches come after these two and are the innermost of all.
  Apart from all these, the address spaces and the records of regions and
  objects, no `IrqSpinLock` may be taken beneath another. The scheduler
  allocates only while it holds no lock but its port. So a dispatch that
  allocates can hold a chain of three: its port, the heap's lock or the frame
  allocator's, and one cache. The objects that the
  boot's threads share (`docs/spec/smp.md`) lie behind one `IrqSpinMutex` each
  and allocate while it is held. No two of them are ever held together. Their
  tree of regions has a lock for each record, as above.
  To transfer a ready thread, the destination CPU may try the source
  queue, reserve its own next hold and detach the entry. It releases the
  source before taking the local queue. An unavailable source or a failed
  reservation leaves the entry with the source. No wait or cancellation
  point intervenes between the two holds.
* Each spin lock and each explicit preemption guard pins the CPU until
  its own release. Nested IRQ guards save and restore the previous mask.
  A handler cannot release an interrupted guard. Keep read-side borrows
  inside bounded pinned sections. A lab scheduling cut may let another
  CPU run while the original stack stays pinned.

The CPU reports the effective IRQ mask, including held guards, to a nested
NMI. Each mask guard restores the explicit mask bit it saved at acquisition.
For a deferred IRQ, delivery begins at handler entry. Refusal at the nesting
limit leaves the pending queue intact. A handler error after entry cannot
requeue a delivered request. A nested drain must see only the remaining
requests.

## Invariants

The CPU checks order, release, wait and exit on every transition. The
integration tests compare exact rejected edges, outer depths and replayed
turns independently (FOS-INV-09). Bounded critical sections and donation
are prerequisites for FOS-INV-08 and -25. Never wait for an IPI with any
guard held. An allowed wait does not prove remote acknowledgement or
authorize reuse under FOS-INV-27.

A processor that waits for the others at boot counts time and not its own
turns (`fos_frame_sync::Patience`). It gives up after 20 seconds on Arm, or 40
billion counts of the time-stamp counter on x86_64, in which none of them got
anything done. The boot ends there with `boot_cpu_missing`. The missing one may
still take and free frames, so nothing counts the pool after that.

## Failures

Refuse waits in a handler, with IRQs masked, while pinned or under a spin
lock. Stop on the first leaked guard at interrupt return or thread exit.
On cancellation record the request immediately, complete or undo the
bounded mutation, unwind in reverse order and poll before new work.
Never cancel through a borrowed reference. Core owns unfinished cleanup
and must drain its hold list before retirement. [Object closure](nucleus-objects.md)
also requires settled obligations and retired children.

## Nerve interface

This is an internal observer with no grant or external effect. Release
guards before crossing a component boundary, parking at the [service
seam](seam.md) or calling a [Nerve binding](nerve.md). Preserve the caller's
context, payer and operation key. Cancellation after a fence leaves pending
sync with its owner. Future R0 inspection requires INSPECT and clearance.
Expose diagnostic aliases, CPU, attempted operation and first offending
edge only. A guard never conveys effect authority.

## Lab scenarios

Run `rch exec --require-remote -- cargo test --locked -p fos-lab --test locking`.
Freeze page keys 2 and 5 and list 7. Accept 2 → 5 → list, reject list → 2,
5 → 2 and 2 → 2. Reject an IPI wait until the last release. Check busy
and successful reclaim, a second queue, nested masks, interrupted release,
NMI entry and a leaked guard. Replay the same CPU schedule and compare
the entire turn sequence. Fail on the first unexpected result or depth.
Evidence is Simulated. No real interrupt, page table or shootdown runs.

Let several CPUs change plain data behind one `IrqSpinMutex`, some of them by
trying, with waiters that keep the order of arrival and with waiters that race.
Under Miri's weak-memory model the run is free of undefined behaviour. It must
end in a data race when the lock is freed or taken with a relaxed operation,
and in a race or a second exclusive borrow when it lets a second CPU in
(`scripts/test_frm18_e2e.py --lane miri`).

Queue priorities 1, 10 and 9 under a mask at interrupt depth eight. Unmask
and try to drain. Require a depth refusal before any handler runs. After
unwinding, repeat a drain under a mask, then unmask and yield. Let priority
10 fail after entry. Check that 9 and 1 run once in that order and no
request survives. Repeat from a fresh CPU.

Let four CPUs take the real `IrqSpinLock` while the host leaves some of them
standing, in their wait and while they hold it (`fos-fuzz`,
`tests/frm04_lab.rs`). Require one holder at a time, a bounded wait for a free
lock and no passing before someone has waited. With every CPU running, require
the order of arrival. Reject a strict queue and a lock that everybody may jump.

## Open questions

NUC.05 owns the concrete cursor key encoding. NUC.02 and NUC.03 own the
preemption and donation bounds. Until qualified, refuse unlisted nesting
and do not infer any time bound from the number of lab turns.
