# Write-back of changed pages

## Scope

[NUC.09, G1](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (`fos-a5k7`, `fos-ivw8`, §§9.7, 9.8, 9.10 and
18.6) defines how a change to a file in memory gets to the disk: who pays while it waits, which bytes
a write takes along, when `fsync` may return, and who hears of an error. `DEC-77` keeps two things
apart that this page keeps apart too: what the server has seen, and what the disk will still have
after a power cut.

Status: this page comes first. The kernel writes a file back in `fsync` and at the last `close`
(`fos-boot`). `fos_nucleus_region::page_cache` is a model for one caller. Neither uses this yet. The
first user is to be the boot volume (`fos-hs0yo.1`).

This is the bookkeeping only. It holds no page and no byte, and starts no write:

* The pages are in the contents of the file (`fos-gmu0o.3.12`). Nobody writes to a page there that
  has another holder. So whoever lends a page for a write has a stable image of it.
* The messages to a server and its own rules for names are in [fsproto.md](fsproto.md).
* The server keeps the order between a page and the inode that names its block. It never lets an inode
  name a block whose bytes it does not have yet. After a flush that has worked, the inode names the
  block of each page that was *written* before. The book cannot check that, and the lab here does not either.
* Which clean page goes when memory is short, readahead, and a program that maps the page cache
  belong to the other beads of `NUC.09`. A page that is owed here must not go.

## Objects and transitions

* **A volume** has one book. Everything below happens under the lock of that book, one step at a
  time, and all its memory is there from the start. So a write-back never needs memory.
* **A change** has a number. The volume counts them, and a call that changes several pages has one
  number for all of them. Numbers have 64 bits and do not wrap.
* **A debt** is a page with changes that are not durable yet. Its *age* is the number of the first
  of these changes. A file has one debt more for its *node*: size, times and what else the inode says.
* **A ticket** is the right and the duty to write. It names a file and up to 64 pages in a row, which
  lie in one group of 64, or the node. A page is in one ticket at most.
* **A flush** makes durable what the server has written before. There is one at a time for a volume.
* **A cut** takes away all pages of a file from a certain one on.
* **A loss** is the duty to write into the audit log that changes are given up. It names what a ticket
  would name.

### One page

A page can have several debts, one behind the other, because it can change again before it is
written:

| State | Meaning |
|---|---|
| *owed* | nobody writes it yet. Further changes join it and do not alter its age |
| *out* | a ticket or a loss has its image. A change now begins a new debt behind it |
| *written* | the server has it. It carries the number of the flush that will cover it: the next one to begin |
| *void* | a ticket or a loss still has its image, but the page was cut. It waits only for that one |

A page has at most one debt that is *owed*, one that is *out* or *void*, and two that are *written*,
one before the flush that is under way and one after it.

* `take` turns *owed* into *out*. If the page is changed again, the new debt cannot go out before the
  ticket is back. So an old image never overtakes a new one.
* The answer *written* turns *out* into *written*. If there is already one for the same flush, the
  two become one, with the age of the older and the blocks of the newer: between two flushes the
  journal needs a page only once.
* The answer *failed* turns it back into *owed*, and so does *not tried*. If there is a newer one,
  that takes over the age.
* A flush that succeeds ends all debts that carry its number. If it fails, nobody knows which bytes
  the disk has. All of these debts are *owed* again, or give their age to the next one of their page.
* A failed flush also takes back what came while it was under way. The server may have had such
  bytes before the flush, and the disk may have lost them with it, although the answer came later. So
  the debts with the next number are *owed* again too, and an answer to a ticket that was out at the end of
  the flush counts as *not tried*. That is no failure of their files.

**An image has every change up to the ticket, and perhaps newer ones.** Whoever changes a file puts
the bytes into the page first and only then calls `note`. Whoever has a ticket lends the pages after
`take`. A page of the contents that is not there is one of zeros, and is written like any other. `valid`
says for which pages the answer still counts, because a cut could have been quicker. The others need not
be written. Nothing depends on that: the cut waits for the ticket in any case.

### Room

Before a change there must be room for its debt. An amount has two numbers: pages, and blocks of the
journal. The caller says how many blocks a page or a node needs.

* **Accounts.** The volume has a limit, and so has each account below it, up to four deep: a zone, a
  principal, a writer. A debt counts in its own account and in all above it. An account that has
  ended still has its debts, and its place is free only after them. So nobody gets more room by
  opening and closing regions (§9.7). An account can end before or after those below it.
* **`ask` and `note` are two calls.** `ask` gets room, called a *grant*, before the caller locks the
  file. It is the only step that can wait. `note` uses the grant after the change. It cannot be
  refused for want of room. What is left goes back with `give`.
* **Who pays.** Whoever begins a debt pays for it. A page counts as long as an image of it has to
  stay: the one in the file or the one of a ticket. A *written* debt with a newer one behind it has
  none, and its page is free. Its blocks of the journal stay until it ends.
* **Waiting.** If an account is full, the caller gets in line. Room goes to the first in line who
  fits. An account in which somebody lacked room is closed to all behind them, also to those who only
  come now. So one with a large request gets it in the end, and one whose own account is full holds
  up nobody else. An amount that is over a limit by itself is refused at once. A wait ends with a
  cancellation too, and if room had come by then, it goes back.
* **Everything else that can refuse comes before the change too.** After `note` only the disk can fail.
  So the caller finds out before it changes a byte whether the policy allows this, whether the audit
  log has room for the record, whether the file may become so large, and whether the disk has blocks
  for pages that have none yet. A write that is refused later has been answered already, and perhaps
  nobody is left to hear of it.

### Truncation

A cut is a change of the node, and it takes the age of the oldest debt that it takes away. So whoever
waits for something that was cut away waits for the cut instead, and nobody waits for a cut that came
later and took away nothing of theirs.

* All debts behind the cut end, except those with a ticket. These are *void*.
* The node goes out with the cut only when no ticket with *void* pages is left. Otherwise an old
  write could put back what was cut away.
* What is changed behind the cut later goes out only when the cut is *durable*. Otherwise a cut that has to
  be repeated after a failed flush would take away the new bytes.
* Another cut that comes meanwhile waits until the first one is durable. If the first one fails, both
  become one, and the lower page counts.
* If the flush with a cut fails, the node is *owed* again with it, even if it went out once more
  meanwhile for something else. That other ticket does not have the cut.

The caller has the file locked during the call, and cuts the book before it cuts the contents. A cut of
many pages takes several steps, and so does `forget`. Until a cut is done, nobody can change, cut or
forget this file (`InUse`). Whoever wants to write its node finishes the cut first. So somebody who
cuts again and again cannot hold up a `sync`.

### What is written next

A thread of the kernel calls `take` until there is nothing left to do, and then rests. Several can do
that. An answer is a ticket, a flush or nothing. Nothing here adapts, all numbers are fixed (`[TARGET]`).

**A turn.** A file has a turn as long as it owes something that was called up and can go out. Whoever
calls a file up means all that it owes at that moment. What is changed later waits for the next time.
So a page that changes all the time does not make a turn endless. These call a file up:

* a `sync` for the file, and one for the volume calls up all files;
* the second `tick` after the file began to have something that can go out and no turn. The caller
  says `tick` every few seconds, so the book needs no clock;
* `take` itself, one file after the other, when half of the volume's pages are in use or somebody
  waits for room.

**The order.** Files with a `sync` that waits and all others take turns, and among the others those
that have a turn and those that `take` calls up. In each of these lines the first file gives one
ticket and goes to the end. In a file it is the turn of the page that was called up and has been in
line for the longest time. Its neighbours in the same group of 64 go along, called up or not.

**A flush** comes when something is written, there is nothing to write and no ticket is out. After
16 tickets it comes even if there is more to write, whatever became of these tickets. A volume that
needs a record in the audit log for each file that was written makes these records durable in the
flush. Until then the file is only *written*, and if the log refuses, the flush has failed.

After an error a page rests. It is in line again after a `sync` for the file or the volume, or after
the next `tick`. So a broken disk is not asked without end.

### Waiting for the disk

`sync` waits for one file or for the whole volume. It notes the number of the last change, and that
is its *cut-off*. It is over when no debt has an age up to there. So what others change meanwhile
does not hold it up. A page that changes all the time has to be written twice at most for it: once
with the ticket that may be out already, and once with the changes that this ticket did not have.

It ends early with an error if a write or a flush for the file fails, or if the server is lost.

**Who hears of an error.** The file counts its failures. Each open description knows how many it has
heard of, and one that is opened now knows all so far. A `sync` for a description fails if there are
more, and then it knows them too. So each description hears of each failure once. The bytes stay
owed, and the next `sync` tries again. If that fails, it is a new failure.

A `sync` without a description (`rename` needs one) fails only for what happens while it waits, and uses
up nobody's report. `close` answers whether there is a failure of which the description has not heard.
If it was the last one, or if a failure finds no open description, the caller hears of that too
(`Unheard`), and tells the audit log which file it was.

### Giving up

No byte is dropped because the disk refuses it (§18.6). It stays owed and counts, and each `tick` lets
the volume try again. But a disk that never takes a page would keep its room for good. So the caller
may give changes up, in two steps and only if nobody has the file open. A copy or a seal that is
still being made counts as a description.

1. `give_up` names a loss: up to 64 pages in a row or the node with its cut, and the number of the
   oldest change among them. It takes only what rests after an error. What still has an older image
   that is *written* waits for the flush first.
2. The caller writes that into the audit log and waits until the record is durable. Only then
   `end_loss` ends these debts and says which places are lost. The caller forgets these images, and
   whoever reads there later gets what the disk has.

Without a record they are owed again and rest. They also stay if somebody has opened the file
meanwhile, or has changed the page again. Then the log names more than what was lost, but never less.
A flush does not wait for a loss.

How often the disk has to refuse before the caller gives up is a number of the caller (`[TARGET]`). If the
log goes on refusing too, nobody may lose anything, and the caller lets the volume fail: no new
change is admitted, and what is owed stays.

If a cut is lost, the disk still has the old size and all blocks of the file. The pages that were changed
behind the cut need not wait for it any more.

### The end

* **A file** has its place while a description is open, a debt is left or a ticket is out. `close`
  never waits and hands nothing over, because the debts have been the volume's since the change
  (FOS-INV-04).
* **A file without a name** keeps its debts while it is open. After the last `close` the caller calls
  `forget`, and all of them end unwritten. Tickets that are out are *void*. The answer that ends the
  last one says that the file is *over*. Only then may its inode and its blocks go to somebody else.
* **A server that is lost.** All that was written and not flushed is owed again. An answer to an old ticket
  counts for nothing. Each `sync` that waits ends with an error, but it is no failure of a file: the
  bytes are still there. Only a flush that had failed before stays a failure, although its debts may
  come back through the loss of the server. While debts come back, here and after a failed flush,
  `take` gives nothing out.
* **A volume that has failed** gives no more room, and everybody who waits gets an error. What was not
  flushed is owed again, and an answer that comes now counts for nothing. The bytes stay and
  count, and whoever has a file open can still read them. `close` says that the file owes
  something. After the last one the caller gives up all of it, whether it rests or not. The end
  of the boot is a `sync` for the volume with a time limit, and after that the same.

## Invariants

* **Nothing is forgotten** (FOS-INV-31). A change is durable, or a debt of its page is at least as old, or
  it was cut or forgotten, or it was given up.
* **No loss without a record.** A debt that is given up ends only after its record is durable, and not
  while somebody has the file open.
* **No false sync** (FOS-INV-16). When `sync` succeeds, each change up to its cut-off is durable, or a
  later cut that is durable has taken it away.
* **Order.** A page is in one ticket at most. A cut and what it takes away are never under way
  together, and neither are a cut and what comes after it.
* **Conservation** (FOS-INV-07). In each account the use is the sum over the grants and debts below it, and
  never over the limit.
* **Stable images.** A page counts until the last ticket with an image of it is back.
* **No memory.** Only making a volume needs memory.
* **One seed, one run** (FOS-INV-09).

## Failures

* `Full`: there is no room now. `TooMuch`: there never will be.
* `Failed`: a write or a flush for this file has failed. `ServerLost`: it is not known what the disk has.
* `VolumeFailed`: nothing will be written any more.
* `Stale`: the file or the account is no more.
* `InUse`: a description is open, or a cut goes on.
* `Limit`: there is no place for another file, account, waiter, `sync` or ticket.
* `OutOfRange`: more than 64 pages in one call, or none. `OutOfMemory`: only when a volume is made.

## Nerve interface

None. These are calls inside the kernel. Diagnostics show counts, ages and states, and never the
name of a file or its bytes.

## Lab scenarios

The evidence will be Simulated. The first of these is a formal model, which runs through
`scripts/fos_refine.py --model M4` and `scripts/test_lab10_g1_e2e.py`, not in the landing gate. The
others are the lab. They come with the book itself, and none of them exists yet.

* **Every order.** `models/M4_pager.tla` goes through all orders of steps for one page that can be cut
  and its node: two changes, a flush that fails and a server that is lost at any moment, and a disk
  that may forget all that no flush has covered. Whatever `sync` may promise is there after a power
  cut, a cut goes out alone and is always owed, a failure stays until somebody hears of it, and while
  something is owed there is a step that brings it forward. Room, accounts, the order of the files and
  giving up are not in the model.
* **Calls.** One caller mixes all steps at random, and after each the answer and all sums are compared
  with a plain model. The model keeps every change of each page and every image, and works out
  from them what is durable.
* **Races.** Several CPUs write, cut, sync and close files, one or two carry out the tickets, and a
  disk with a volatile cache answers late, in any order, with errors, and loses its power. What a
  `sync` has promised must be there after that. Some give up what rests in files that are closed, and
  everything else must be there in the end.
* **Bounds.** `sync` ends although others never stop to write to the same pages. Everybody who waits
  for room gets it as long as the disk works. The disk stands still, and still no `close` waits and no
  limit is passed.
* **Scenes** of the plan (§9.8) and of `fos-hs0yo.1`: B2 is done before A1, A changes again, the file is
  cut, the server is lost, and then the old answer for A comes. An 8 KiB write is overtaken by one of
  its second half. A child region opens, changes and closes again and again.
* **Mistakes.** Each must be found: a debt that begins only at `close`, a debt that takes the age of
  its last change, an image that counts for changes after the ticket, a page that is free before its
  ticket is back, a flush that covers what was written after it began, a flush that has failed and
  counts all the same, or takes back only its own debts, a cut that does not wait for old tickets, new
  pages that do not wait for the
  cut, an account that forgets its debts when it ends, a line in which small requests pass the large
  one, an error that nobody hears, one that is heard twice, and a loss that ends without its record,
  in an open file, or together with a newer change.

## Open questions

* **One lock for a volume.** Each `note` takes it, for up to 64 pages at a time. Whether many
  processors with a fast disk need a book for each group of files is not measured.
* **A cut needs a flush of its own.** A program that empties a file, writes it anew and calls `fsync`
  waits for two flushes. They could be one if the server kept the order by itself, also when it has to
  repeat something.
* **Whose pages.** Somebody whose own account is full waits for the turn of their files. The plan wants
  them to wait for their own pages. Others may be written first here.
* **`SyncNode` for one node.** A flush covers the whole volume here. A server that can do it for one file
  needs a number for each.
* **A `sync` among many writes.** When the last page of a file is written, up to 16 tickets of other
  files can come before the flush. Whether it should come at once is not measured.
* **Numbers.** 64 pages, half of the volume, 16 tickets between two flushes, two ticks and four
  accounts deep are a `[TARGET]` each.
