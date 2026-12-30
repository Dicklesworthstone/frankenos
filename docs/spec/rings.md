# Completion rings

## Scope

[NUC.08, G1](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (`fos-9qmnm`, §10.3, Appendix A.5)
defines how a thread hands many operations to the kernel at once and gets one result for each
of them, without a call for each. `DEC-10` makes `ring_enter` one of the six calls that block.
Like the run queues of `DEC-19`, rings have no lock that all CPUs share.

Status: this page and its plain model (`fos_reference::ring`) come first. The kernel has
`fos_nucleus_region::ring::CompletionRing`, which serves one user at a time through `&mut self`.
No CPU can finish an operation there while another one submits. The ring of this page replaces it
and is not kept beside it.

`NUC.08` asks for more at G1 than this page describes, and is not done with it:

* the `IoOp` that a region owns for each accepted entry, and how a region that closes finds its
  entries (§7.4). Here an entry has a ticket for it, and the ring says when it is over;
* how handles, rights, labels and an explicit `Cx` are checked (§7.6). Here somebody else checks a
  unit between two steps and gives the ring the verdicts;
* the sources behind the operations: files, sockets, channels, timers, signals;
* buffers that are registered for single operations (`FIXED_BUFFER`). The `IoOp` holds them.

Other exclusions: the bytes of an entry and of a completion record, and the native calls
`ring_create`, `ring_enter` and `ring_control` (`NUC.17`); `SPLICE`; shared-memory channels
(`DEC-53`), which look alike but have a program at both ends. `io_uring` of Linux is in
[graft.md](graft.md).

## Objects and transitions

* **A ring** belongs to one thread, its *owner*. It has `S` places for entries and `C` places for
  records, both powers of two. Its *generation* is never used again.
* **An entry** describes one operation. The owner writes it into the submission queue, and moves
  `sq_tail` behind it. It has a *position*: the first entry of the ring has the number that the
  ring was made with, and each further one the next. Positions have 64 bits and do not wrap. An
  index in the shared pages is the low half of a position, and the kernel keeps the whole one.
* **The name** of an operation is `(generation, position)`. The owner knows it before the kernel
  has seen the entry. `user_data` is only given back and names nothing.
* **A unit** is what the kernel takes at once: one entry, or a chain. A member with `LINK` takes
  the next entry in. One with `TIMEOUT_PAIR` takes in the one behind it, which must be a
  `LINK_TIMEOUT`, and its own `LINK` says whether the chain goes on after that.
* **An operation** is an entry that was taken, until its last record.
* **A record** says what has happened. Each operation gets exactly one without `MORE`, its last.
  Only a multishot gets others before it.
* **A source** is whoever does the work of an operation: a timer, a signal, a channel, a device.
  `NOP`, `CANCEL` and `ADD_CREDITS` have none. The ring does them itself.
* **A pool** is a number of receive buffers that were registered with the ring. A ring has at most
  16 pools.

**What a program can write.** The entries, `sq_tail` and `cq_head`. The kernel has a copy of
everything else that counts and never reads it back. It reads each index once and
looks at the distance to its own copy. `sq_tail` can be at most `S` ahead, and `cq_head` can pass
only records that are there. If not, the call is refused, and nothing has changed. The kernel
copies a unit before it looks at it and never reads the entries again.

### Room for records

Each place of the completion queue is *unread*, *promised*, *kept* or free. An operation has one
promised place from the moment its unit is taken, so its last record needs no memory and waits for
nobody. A place is a number here and never an index. The index comes when the record is written,
so an operation that never ends leaves no hole before the ones behind it.

`unread + promised + kept` is never more than `C`. While a multishot lives, two places are not for
ordinary units: one for its next event and one for a control entry. So this is what each needs:

| Who | needs |
|---|---|
| a unit of `n`, without a multishot | `unread + promised + kept + n <= C` |
| a unit of `n`, if a multishot lives or is in it | `unread + promised + kept + n <= C - 1` and `promised + n <= C - 2` |
| one `CANCEL` or `ADD_CREDITS` alone | `unread + promised + kept + 1 <= C` |
| an event of a multishot | `unread + promised + kept + 1 <= C - 1`, and that place is then *kept* |

The second rule holds however many records are read. Operations that never end can therefore not
use up the place of an event. With a stalled owner, one control entry still finds room behind
all events.

Whoever makes a ring says whether it will have multishots. The ring answers with the *widest* unit
that it takes: the least of `S`, 32, and `C`, or `C - 2` with multishots. That one fits as soon as
everything else is over and read. A chain that would be longer makes the ring useless: where does
the next one begin? The call is refused with `LIMIT_EXCEEDED`, and the ring is closed as below.

### Taking a unit

Only one thread at a time takes entries, the owner in `ring_enter` or the poller. It goes in three
steps, because the check in the middle needs other locks:

1. **take**, under the lock of the ring. If the unit is wider than what the caller still wants to
   submit, or finds no room, nothing has changed. The answer says how wide it is. Otherwise all its
   members become operations at once. An operation keeps its memory until its `Over` below was given
   out. If too little is free because of that, the caller calls `next` first.
2. **Check**, without the lock. Whoever takes the unit checks the handles and rights of each member
   and gets its `IoOp`.
3. **accept**, under the lock, with one verdict for each member. The first one starts.

A chain whose end was not published, a pair without its timer, and a timer without its pair are
*malformed*. Each member gets `Err(INVALID_ARGUMENT)` in `take`, and nothing starts. If only one member
is refused, the ones before it still run. It gets its error when its turn comes, and
the rest of the chain ends with it. The same goes for a multishot in a ring that has none
(`UNSUPPORTED`), and with `INVALID_ARGUMENT` for credits on an operation that is no multishot and for
a pair whose operation has no source.

`ring_enter` takes units until it has as many entries as the caller has named. It comes back at
once if a unit does not fit, also if the caller wanted to wait. It says how many entries were
taken, how many of them were accepted, and what stopped it. `RING_FULL` is such an answer and
never a record.

### Who has the operation

| Stage | Meaning | A decision that comes now |
|---|---|---|
| *checked* | its unit was taken and not accepted yet | is noted |
| *linked* | the one before it is not over | ends it |
| *arming* | its timer is being set | ends it |
| *due* | it can start, and nobody has begun with it | ends it, and it never starts |
| *acting* | its source does something that counts | is noted |
| *resting* | its source waits for something | ends it |
| *holding* | a device uses its memory | is final, but its record waits for the source |

**One decision.** The first one counts, and everything here happens under the lock of the ring:

| What happens | Last record |
|---|---|
| the source is done | what the source says |
| `CANCEL` or `ring_control` names it | `Cancelled(User)` |
| its own `deadline` passes | `Err(TIMED_OUT)` |
| the timer of its pair fires | `Cancelled(Timeout)`, and the timer gets `Ok` before it |
| the one before it in the chain has not ended with `Ok` | `Cancelled(LinkedExit)` |
| its region is cancelled | `Cancelled` of that kind |
| the ring is closed | `Cancelled` of the kind that the closer names |

*Acting* is short. The source looks whether there is an event and takes it, and nobody decides over
its head meanwhile. It ends in one of three ways:

* `finish`: the operation is over with this outcome. A decision that was noted meanwhile came too late.
* `progress`: an event of a multishot. Its record is written, and a noted decision ends the
  operation right after it.
* `rest`: there was nothing. A noted decision ends the operation now.

So an event that was taken always has a record, and an operation that is over has taken none.

*Holding* can be long. A source says `hold` before a device gets the memory. It is refused if a
decision was noted, and otherwise the source is told to stop if one comes later. In either
case the last record is written when the source calls `finish`, because after that record the owner
may use the memory again. If a decision was there, it stays, and the record says how many bytes
were moved all the same.

**The record of a `CANCEL`** is its own. It comes after that of its target if the target ended in
the same step. `Ok` with the result 0 says that the target does not go on. With 1 it is *acting*,
and can still end with what its source is doing. The refusals are `NOT_FOUND` for an operation that
is over, `BAD_STATE` for one that was decided before, `STALE_TOKEN` for another generation,
`OUT_OF_RANGE` for an entry that was not published, and `INVALID_ARGUMENT` for the `CANCEL` itself.
A `CANCEL` or an `ADD_CREDITS` that is a unit by itself needs no check and is done in `take`.

**Before an entry is taken**, `CANCEL`, credits and `ring_control` reach it too. The ring has
a cell for each of its `S` positions. It reads `sq_tail` under its lock. If the target lies before
that, the cell notes the request, and the unit takes it over in `take`. An operation that was
cancelled before `accept` ends there with `Cancelled(User)`, also if it was refused, and never
starts. If the credits of the cell and of the entry together have no room in 32 bits, the entry is
refused with `LIMIT_EXCEEDED`.

**A chain** starts the next member when one has ended with `Ok`. Otherwise all others end with
`Cancelled(LinkedExit)` in that same step. A member that is cancelled while it is linked ends at
once and takes the rest along. The ones before it go on.

**A pair.** The timer is set before its operation starts. The operation becomes due only when the
source of the timer says `rest`. The timer is an entry with a name and a last record of its own:

* It fires first: `Ok`, and the operation is cancelled with the kind `Timeout`. If the operation is
  acting, that is noted, and the timer has no record until that is settled.
* The operation ends in another way: `Cancelled(RaceLost)`, after the record of the operation. If
  it ended because of the chain, the timer gets `Cancelled(LinkedExit)` too.
* Somebody cancels the timer: `Cancelled` of that kind. The operation goes on without it, and so does
  the chain.
* It cannot be set: `Err` with the reason. The operation does not start without its timer
  and gets `Cancelled(ResourceUnavailable)`.

### Events of a multishot

Before a source takes an event, it calls `begin`. That needs a credit, a place for the record and,
if the entry names a pool, a free buffer. `ADD_CREDITS` and `ring_control` give credits. A sum
that has no room in 32 bits is refused, and nothing is added.

If something is missing, the operation waits and the source leaves the event where it is. One that
lacks a place or a buffer gets in line. The ring lets the first one there go that has both, if it
needs both. One that still lacks something keeps its place and does not hold up the others. Whoever
is not in line gets behind those who could go. One without credits is in no line. When credits
come, it is the last. The last record needs none of the three.

**Buffers.** `begin` takes a buffer out of the pool, and the record names it with its generation. It
belongs to the owner until the owner gives it back, also when the operation is over and the
record was read. A return with another generation is refused with `STALE_TOKEN`, and each
return begins a new one. If the source finds no event, or the operation ends without `Ok`,
the buffer goes back by itself. The one that has been free for the longest time is used first.

### What is left to do

A step can have consequences outside the ring. The ring keeps them in a queue. **Whoever has
changed something calls `next` until nothing is left**, without the lock in between. Several
CPUs can do that at once, and it does not matter who gets what:

| Answer of `next` | What the caller does |
|---|---|
| `Start` | gives the operation to its source. It is *acting* now, so the source ends with one of the three calls above |
| `Stop` | tells the source of a *holding* operation to come to an end |
| `Over` | tells the source, if somebody else has ended the operation, and settles the `IoOp` |
| `Go` | tells a source that was in line that it can take its event. The operation is *acting* now |
| `Wake` | wakes the owner, or the poller if it has rested for want of a place and there is one now |

Each operation has at most one such task. If it ends before anybody has begun with `Start`, that
task becomes `Over`. Nothing is started that was cancelled before. `Start`, `Stop` and `Over` come in
the order in which they arose, then each `Go`, then `Wake`.

### Waiting

The owner waits in `ring_enter` until a number of records is unread. The ring notes that number,
and whoever writes the last missing record wakes the owner. More than `C` is refused before anything
is taken. If all that was accepted cannot give so many, the call comes back at once and says so. The
ring adds up `unread`, `promised` and the credits of the multishots, as far as they find room. If
the sum gets too small later, because a multishot has ended early, the owner is woken and comes back
too. While a poller is taking entries, more can come, so the sum only counts once it rests. A
deadline or a cancellation also ends the wait (§7.7), and the counts are returned all the same.

After the owner has moved `cq_head`, it looks at the flag `CQ_PENDING`. That one shows while somebody
only waits for a place. Then the owner has to call. On both sides the order is: write, a full
barrier, read what the other side writes. So one of the two sees the other.

### Polling

A leased core can take the entries instead of the owner. While it does, `NEED_ENTER` does not show and the
owner makes no call. To rest, the poller sets the flag, does a full barrier and reads `sq_tail`
again. If something came, it goes on. The owner writes `sq_tail`, does a full barrier and
reads the flag. If it shows, it calls, and that wakes the poller. A wake between the second look and
the sleep counts, because a thread does not sleep if it has got a wake since it looked
([sched.md](sched.md)).

The poller works for one activation, with the rights and the budget that were fixed then, and
never with its own. If that activation ends or changes, the ring is closed. Entries that nobody has
taken do not go to the next client. It needs a new ring with new pages.

### Closing a ring

`close` names a kind and stops everything new: no unit is taken, no event begins, and no request
is noted any more. A poller that rests is woken. After that `sweep` ends one operation after the
other that is not decided, each with its chain, until there is none. Each of these steps takes the
lock for itself. *Holding* operations are told to stop. When all operations are over and `next` finds
nothing more, the ring is *quiet*, and its pages and buffers can go.

Nobody waits for the owner to read. Each last record has its place, so all of them are written.
Entries that were not taken get no record. A region closes its rings before it is `Closed`. If the
ring closed itself because of a chain that is too long, the kind is `Shutdown`.

## Invariants

* **One end.** Each operation gets exactly one record without `MORE`, and nothing after it
  (FOS-INV-08). An entry that was not taken gets none.
* **Room.** `unread + promised + kept <= C`, always, and `promised <= C - 2` while a multishot lives.
  So no last record is ever refused.
* **No hole.** Records are written in the order of their indexes, whatever the order in which
  their operations began.
* **All or nothing.** A unit is taken as a whole or not at all.
* **Not after its end.** Nothing starts and no event is taken for an operation that is decided.
* **Memory comes back last.** The record that ends an operation is written after the last use of
  its memory by the kernel.
* **A name means one operation.** A request with an old name changes nothing.
* **One seed, one run** (FOS-INV-09).

## Failures

`ring_enter` returns these, and none of them is ever in a record:

* `RING_FULL` with the width of the unit that found no room. The counts are valid.
* `INVALID_ARGUMENT` if an index cannot be right, or for a wait for more than `C` records.
* `LIMIT_EXCEEDED` when a chain is too long. The ring is closed.
* `BAD_STATE` for a ring that is closed, `BUSY` if another thread is taking entries.

A source that names an operation that is over gets the answer that it is over. That is no
error, because a cancellation can always be quicker.

## Nerve interface

None. The native calls are kernel calls (plan, Appendix A.4). Diagnostics show positions, stages and
counts, and never `user_data` or the content of an entry.

## Lab scenarios

Now: `rch exec --require-remote -- cargo test --locked -p fos-reference ring`. These tests hold
the plain model against records that were worked out by hand from this page. The evidence is Simulated.

The bounded model M3 (`models/M3_rings.tla`, with an exact twin in `scripts/check_lab10_g1.py`) goes
through every order of the steps of one small ring: 4 or 5 places, a multishot with up to two events
and one buffer, a linked pair, the owner, the poller, and one channel call. It has no timer pairs, no
malformed chains, only one buffer, and an owner that waits for a single record. Its steps are
interleaved, so the order of an index and a flag in memory is not its subject. It runs through
`scripts/fos_refine.py --model M3` and `scripts/test_lab10_g1_e2e.py`, not in the landing gate.

Still to come with the ring itself, and none of it exists yet:

* **Calls.** One caller mixes all steps at random. After each one the answer, the records and the
  counts are compared with the model.
* **Races.** The owner, two to five CPUs with sources, and one that cancels. What a step does under the lock
  happens in the model at that moment.
* **Scenes** of the plan: the last credit of a timer is used up, the owner stalls, the ordinary places
  are full, and then somebody cancels; a timed wait that never comes true, across the wrap of the
  indexes, behind a split batch, with one free place; the timer and the operation of a pair in both orders.
* **Mistakes.** Each must be found: an index that is given out before the record is there, a poller
  that sleeps beside an entry, a cancellation that waits behind the head, an activation that goes on
  after an adoption, and a buffer that is used again while its reader has it.
* **Kani** for the arithmetic of the indexes.

## Open questions

* **How long the lock is held.** The entries are copied before it, because only one thread takes
  them. Under it, `take` makes up to 32 operations and an end can write 33 records, with interrupts
  masked. The plan wants the lock only for the slot write. What this costs is not measured.
* **`CQ_PENDING`.** Appendix A.5 says only "completions are waiting". This page reads that as
  "somebody waits for a place", so that the owner need not call after each record that it reads.
* **Which kinds.** The plan does not name the kind for the timer that loses (`RaceLost` here), for an
  operation whose timer cannot be set (`ResourceUnavailable`) and for a ring that has closed itself (`Shutdown`).
* **32 members and 16 pools** are a [TARGET] each. Nobody has asked for more yet. Finding the next
  one in line takes a look at each pool.
