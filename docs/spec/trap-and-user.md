# Context switch, user entry and trap boundary

## Scope

This specification fixes the `FRM.08` safe Frame contract for `UserContext`, kernel context switching, extended/debug register migration, gateway-site enforcement, and SMAP/SWAPGS/NMI trap-entry windows (`fos-7hnid`, `fos-zpsb`, `fos-10ij`, `fos-n1sn`, `fos-vggb`, `fos-yr6x`, `fos-91zi`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.2, 6.5, 6.6, 6.8, 7.9 and 10.1, `DEC-02`, `DEC-09` and `DEC-54`. First gate: `G1`.

* **Principal:** Kernel Frame (`fos-frame-api` safe state machine and validation contract; `fos-frame-x86_64` and `fos-frame-aarch64` hardware trap/switch trampolines), called by Nucleus scheduler ([sched.md](sched.md)) and native/Graft syscall dispatch.
* **Supported increment:** Architecture-parameterized `UserContext` validation before privilege transition (`fos-10ij`), eager vector/FPU and debug/watchpoint state save/restore with zero cross-thread residue on CPU migration (`fos-zpsb`), x86_64 `SWAPGS` instruction-window classification + `SMAP`/`CLAC` AC-bit sanitization + nested NMI two-frame landing/saved state machine (`fos-n1sn`), interrupted key-transition isolation (`fos-vggb`), architectural `IRETQ`/watchdog abandonment & re-arming without resuming abandoned stacks (`fos-yr6x`), and sealed native gateway address/generation verification (`§10.1`).
* **Exclusions:** Full CET shadow-stack hardware programming (`FRM.13`), AArch64 VHE EL2 hosting (`FRM.12`), and signals at any instruction but a Linux program's calls (`GFT.06`).

## Objects and transitions

Each guest first runs one linked, fixed image on the boot CPU, then the
loaded program below, also linked. The fixed image's user pages are the
program and sealed gateway (RX), a zeroed stack (RW, NX), a read-only
control page (NX) and, only with the verified boot archive, one sealed
file page (RO, NX). All are non-global. Arm also marks
them privileged execute-never. The root and mapping generation stay pinned until
shutdown. There is no external program input or user-controlled return PC.

First run a separate unprivileged read of the privileged BootInfo page. Require
a user read permission fault at the exact instruction and address, then
discard that context. On the signed path, enter at program offset 256 with
the file address in RAX or X0, two pages above the stack base. Compare
all 28 bytes of `/etc/os-release` from user mode. Only a match can reach
the attempted store at offset 320. Require a user write permission fault
at that site, the exact alias address, unchanged register and stack top,
and the same root and gateway. No system call is dispatched on either
fault. The file mapping cannot expose metadata, padding from another file,
the staged ELF or BootInfo.

Nucleus dispatches the first native thread in a funded child region before
either user fault. Allocate a separate two-slot table for the process.
Publish the process root and table together with a common, fresh process
identity. On failure leave the parent grant intact. Ordinary subregions
inherit the process identity. The supervisor is a lifetime ancestor but
cannot qualify as a same-process ancestor for entry rehoming. Move
the workers' mailbox into it with READ and DUPLICATE. The two fresh tables
assign identical slot and generation bits to their first entries. Require
the old value to be stale in the supervisor table and live in the user
table. The kernel selects the table with the running thread and its bound
address space. No operand can select a different table. Count entries in
every table when checking region ownership and quiescence. The program reads
its CPU number from the control page, saves the initial mailbox handle and
a check word on its own stack and calls
`thread_yield`. Validate the saved state and exact gateway instruction on a
kernel stack. Arm enters EL0t with `ERET` and accepts `SVC`. x86 enters ring 3
with `IRETQ` and accepts `SYSCALL`. Only after redispatch may Frame return
success at the sealed continuation via `ERET` or `SYSRET` respectively.
The program checks the result and its stack word, then calls `handle_duplicate`
with the mailbox and a READ mask in RDX or X1. Only this mask is admitted.
On success return zero status in RDX or X1 and the new handle in RAX or X0.
While both slots are occupied, pass the returned copy to `handle_replace`
with a zero rights mask. Advance the generation in place without another
charge. If the generation cannot advance and no fresh slot is available,
refuse with `LIMIT_EXCEEDED` and retain the old entry. Return the fresh
handle and zero status as for duplicate. Closing the old value must yield
`BAD_HANDLE` while the replacement is live. Require the same owner, object
and home, and a refused read of the replacement. Close the replacement
from a distinct stack frame and require the original to remain readable.
The program closes the original, checks success and repeats that close.
Only `Err(BAD_HANDLE)` on that second call permits `thread_exit`.
The fixed image takes its single opaque handle in RAX or X0 at entry.
For this v0 subset, the upper 32 bits carry the slot generation and the
lower 32 bits the slot. Refuse an unrepresentable value before launch.
The close stub takes the value in the same register and returns a class
in the high word (0 for Ok, 1 for Err) and the code in the low word.
Bind every trap to its expected grant and the process's live handle table.
Separate gateway admission from completion. A failed site, generation,
personality, argument or deadline check must never invoke the operation.
After admission debit the caller once before dispatching the selected
operation. Return its actual outcome, including the fresh duplicate value
and the stale close error. The linked program's expected sequence checks
those results independently. It cannot supply a result or select a table.
Both successful closes must remove exactly one entry. Each stale close must leave the
object census unchanged. Require an empty process table after retirement
before reporting `table=1`. Never print a handle.
Reject unexpected traps, operands, stack positions or call order. End with
the thread exited and no work runnable. Each accepted call costs one logical
child CPU unit, including both stale closes. Of the eleven units granted, the
entries return two on release and closing the region spends one for teardown.
Roll the nine spent units into the root once. These are logical charges,
independent of elapsed time. The program uses integer registers only.

Use the native ABI v0 gateway slots in `abi/native.toml`. Close is at
byte 16 (call 1), duplicate at byte 32 (call 2), replace at byte 48 (call 3),
yield at byte 160 (call 10)
and exit at byte 144 (call 9).
Frame reports the active translation root, the pinned identity-mapped
gateway page and the faulting or trapping instruction address. Bind the
native address space at the isolation fault. Nucleus checks all eight calls
against that binding through the NUC.17 dispatcher before changing the
thread's state. A changed root, a remapped page or a different slot must
refuse the call. No other slots are executable stubs in this image.

**Loaded program (`fos-jotdz`).** After the fixed image's process retires,
Nucleus runs a second process in a fresh funded child region: one static ELF
through the general loader path. Its bytes are linked into the loader image,
never read from the boot archive. The public fixture key authorizes no
execution, so an archive's `/sbin/init` stays unexecuted until production
trust exists (boot.md). Nucleus gives one step after the other (`LoadedStep`
in `fos-frame-api`). `Processes` in `fos-boot` answers them: it keeps the
program's memory in an address space of `VmCore` ([vm.md](vm.md), 16) and has
Frame enter it. The contract is `LoadedImage`:

* The program's memory lies in one range of its address space, its window
  (`LoadedWindow`, `fos-xm6wm`): `LOADED_BLOCKS` (8) blocks of 2 MiB. The last
  page is the sealed `RX` call gateway, and the image can name the other
  `LOADED_WINDOW` (4095). Each page is a frame of its own. It comes from the
  pool at the first use, all zero, and nothing is set aside at boot. The frame
  goes back when `munmap` gives the page up (`LoadedStep::Release`,
  `fos-yjloe`) or when the last process that has it ends. The region of the
  instance pays for each. If a program needs a frame and there is none, only
  that process ends (`LoadedStop::NoMemory`). If the first program cannot be
  loaded for want of memory, the boot fails (`reason=loaded_memory`).
* Nucleus validates the ELF with `load_static_elf64` for the boot ISA and
  4 KiB pages, with no interpreter and no executable stack, and the load
  bias at the window's base. The window's top `LOADED_STACK_PAGES` (32) are
  the stack and the page below it is left unmapped as its guard, so a
  program has at most 4062 image pages. Nucleus borrows the file, names the
  image (`LoadedStep::Plan`), then hands over each segment's bytes and the
  System V initial stack (`Stage`). It keeps no copy of the window, so a
  program's size is not limited by Nucleus's heap. It never holds an address
  that user code can map.
* `LoadedImage` names at most `LOADED_SPANS` (16) page-aligned spans, each
  `R`, `RX` or `RW` (never writable and executable), an `RW` stack span, all
  distinct and inside the window, and the call gateway. Refuse an entry
  outside an executable span, or an initial SP outside the stack or not
  16-byte aligned, before any mapping (`LoadedError`). A piece that reaches a
  page which the image does not name is refused, and so is one that comes
  before the image has been named or after the start.
* Under the Linux personality, every page between the program and the
  stack's guard is memory that the program can ask for, with `mmap` or `brk`.
  The program can use none of it until it is given out (`fos-1njuo`), and it
  takes no frame until the program does. The heap of `brk` starts at the
  pool's base and grows upwards, and `mmap` gives out the highest free pages
  unless the program names others. `graft_tier0::memory_calls` decides both, for
  the lab too (`graft.md`).
* `mprotect` gives pages of that memory any access but that to execute, or
  none at all (`fos-m9w0`). The program's own pages keep some access, and the
  stack the one it has. Its code never becomes writable, because the frames of
  code are sealed ([vm.md](vm.md), 16): that is `EACCES` too, and recorded.
  Nucleus composes the new spans, and they take effect (`LoadedStep::Remap`)
  only if the layout passes every check above, differs in nothing but its spans
  and has no executable page that was not one before (`LoadedImage::becomes`).
  Only the start needs a piece of the image and the page of the entry: a running
  program may give up both, and all its other code (`fos-2fzdm`). The bytes
  stay. Asking for an executable page is
  refused with `EACCES` and recorded in the Witness, and a program in more
  than `LOADED_SPANS` pieces with `ENOMEM`. So is a change for which there is no
  memory, and then nothing has changed. `munmap` takes the frames of the pages
  away. What `mmap` gives out there later is a new frame at its first use, so
  it is all zero.
* An open ext4 file of up to 32 KiB is in the heap, whole, and a sync writes
  all of it: to its own blocks if it still needs as many as it has, in one
  piece, and else to new ones. A larger one stays on the volume (`fos-tm82l`). A
  `read` copies it block by block, from where its blocks are by then. What a
  `write` gives waits in a buffer of 32 KiB and then goes to the file's own
  blocks, or to new ones that are written before the inode names them. A
  crash can therefore lose free blocks, and show part of a write that was not
  synced, but no other file's bytes. Each piece passes the write policy as it
  goes to the disk; the Witness gets one record for each sync.
* A file that is open more than once is in the heap once, whoever opened it
  (`fos-7ti9z`): what is written through one descriptor is read through any
  other at once, and `O_TRUNC` and `ftruncate` shorten it for all. Each opening
  has its own position and access. With `O_APPEND`, which `F_SETFL` also sets
  and clears, every write goes to the end the file has by then, `pwrite` too,
  as `pwrite(2)` says of Linux (`fos-0voak`).
* An open file goes by one name, and follows it when the file or a directory
  above it is renamed (`fos-m7k8q`). If that name goes and the file has others,
  it goes by one of them from then on. For any other path the kernel asks the
  disk which inode it leads to, and compares that with the open files. If the
  disk does not say, the call fails. It does not go by how many names a file
  counts: after a power cut a directory can have two names, and then each file
  in it has two paths and counts one name (`fos-hs0yo.3`). An open file that
  the disk does not have yet has no inode, so there the kernel compares the
  last part of the path and the inode of the directory. A directory does not move
  if the path of a file that is open below it would get longer than this kernel
  takes, or more parts: `EINVAL`.
* A file that loses its last name while somebody has it open stays until its
  last descriptor closes, as on Linux. That is so if it is removed, and if a
  rename puts another file in its place. (If a power cut has left a count that
  is too high, the kernel finds no other name for the file, and neither works
  while it is open: `EINVAL`.) Its inode then counts no name, and
  keeps its number and its blocks, so no other file gets them. The descriptors
  read, write, lengthen and cut it. What they change goes to the inode by its
  number, and the policy decides about it by the last name that the file had.
* Nobody could find such a file after a power cut. So one of up to 32 KiB stays
  in the heap, and goes to the disk only when it outgrows that. It gives its
  old blocks back first and then takes new ones for all its bytes. `fsync` writes
  nothing for any such file. It returns 0, unless a change that has failed cannot
  be taken back yet. The audit log gets no more `fsync` records about it, but what
  the policy denies it does get.
* A new file that the disk or the policy has refused until now has no inode.
  `unlink` takes its name away in the kernel alone and leaves no record, because
  nothing changes on the volume. Its bytes stay in the heap while it is open, and a
  write past 32 KiB fails with `EFBIG`. So do those of one whose name another
  file gets. To rename or link it is `ENOENT`, or `EACCES` if the policy refuses
  it. The disk does not know of such a file, so `getdents64` does not list it. The
  kernel does: `rmdir` of a directory that holds one is `ENOTEMPTY`, and so is a
  rename over that directory.
* The last `close` of a file without a name, or the end of the last process
  that has it open, frees the inode and the blocks. That asks no policy and
  leaves no record: a program whose label has risen since the name went must
  still be able to close. The disk's code takes only a number for it, and
  refuses that of a directory and of an inode that counts a name. If the disk
  refuses to free it, `close` returns 0 all the same. Each later call that takes
  a path tries again, and so do `sync`, `syncfs` and the end of the first
  process, also if that is killed. Until then the file keeps its place among the
  32 that can be open at once. If all are taken, an `open` of another file can take
  the place of this one, and the kernel gives this one up. If that `open` fails at
  once, this one is back. If it waits for the other end of a FIFO and is
  interrupted, this one stays given up. A FIFO that is gone when its waiting `open`
  is interrupted goes with the next of those calls.
* If the power goes while such a file is open, or the kernel has given up to free
  it, its inode and its blocks stay marked and nobody has them. ext4 keeps a list
  of such files in its superblock, by which the next mount can free them. This
  kernel does not keep that list yet.
* A file has at most four extents, the ones its inode holds, and one that
  needs a fifth gets `ENOSPC`. A file that cannot go on next to its last
  block goes on in the middle of the longest free run, so files that grow by
  turns do not use each other's up. `ftruncate` gives blocks back or leaves a
  hole. Place each extent at its logical block. Holes, unwritten extents and
  the rest of the last block read as zeros. Overlapping or out-of-order
  extents are refused, and a write into an unwritten one with `EIO`.
* What a program's operations read of the volume, six blocks of 4 KiB at most,
  stays in the heap for the next one (`fos-i2zcc`), so a path is not looked up
  on the disk again. Every write goes to the disk before the copy changes, and
  the read that checks it asks the disk. A block of the volume's tables or of a
  directory is written only in the sectors that change, in their order, each
  one durable before the next. A power cut can therefore leave only what it
  could leave if all eight were written. A block of a file's contents is always
  written in full, as one request with one flush and one read of what the disk
  then holds. A power cut can leave any of its eight sectors old and the others
  new. The record of a name can lie in two sectors. If a file or a link takes
  over a name and a cut comes between them, the name already leads to the new
  one, and a listing of the directory still gives the old kind of file. A path
  goes by the inode, and `e2fsck` puts the kind right. Once a read or write has
  failed, or the disk contradicts a copy, the copies are dropped and all eight
  sectors are written from then on: after a failed flush a disk may go on
  returning bytes that it has not stored and never will. One refusal raises no
  such doubt: that of a single sector of the tables which the disk then still
  shows as it was. And a change leaves out a sector even then if the disk has
  failed on it itself and shows what the change wants there.
* What a program does to the volume, to the network and against the policy goes
  into an audit log (`fos-2yv79`): the blocks of the WITNESS partition after
  its genesis record, or four blocks of the data partition on a disk without
  one. The blocks are a ring of 7 records each. Once all are full, the log goes
  on in the block with the oldest records, so it never runs out of room.
  SHA-256 chains each record to the one before, and each block names its first
  record and the hash before it, so what is left can be checked without what
  is gone. Nucleus checks the whole log before the first record of a boot and
  whenever `/proc/self/witness` is read, which shows the newest records that
  fit 3 KiB. After that it checks the block it appends to. A disk that has refused
  a record can still show it, and lose it when the power goes (`fos-v5cdz`). So if
  the next record begins a block, the one with the newest record is written once
  more before that. If the disk refuses it again, there is no record, and a call
  that asks for the log first changes nothing. A log that does not
  check is refused, and so is every call that has to record something.
* The Atlas view is built from the text of that log and keeps the records' own
  numbers. Two limits can take the oldest records from it, each without the
  other: the ring, which goes on over them, and the 3 KiB of the text. So every
  answer says what it is about (`fos-z2sjt`). `seq` is the newest record, `from`
  the oldest one the view has, and `history` is `complete` only if that is
  record 1. A query about the time after record `n` is

  | `n` | Answer |
  |---|---|
  | from `from` to `seq` | `OK`. With `history=partial`, the rows are those since `from`, and older ones are unknown |
  | 0, on a complete history | `OK` with no rows: nothing had happened yet |
  | below `from` on a partial history, `from - 1` too | `ERR atlas_history_lost`, with `from` and `seq` |
  | above `seq` | `ERR atlas_cut_ahead`, with `from` and `seq` |
  | not a number | `ERR atlas_bad_argument`. Without `n` the query is about now |

  `visible` counts the rows in the `scope` that the answer names, so 0 means
  none there, not that nothing happened. `from`, `seq` and `history` are about
  the log and are the same for every scope. A line of the text that cannot be
  read, a missing record between two others, or a newest record that is not the
  log's own newest gives `EIO` and no view.
* A program may change its own volume as often as it likes (`fos-bsitw`).
  Only that program can reach the volume, so by C11 a change to it is R1: what
  bounds it is the size of the volume, not a counted grant. Each `mkdir`,
  `rmdir`, `unlink`, `rename`, `chmod`, truncation and write to the disk still
  has to pass the label check, needs an audit log that works, and leaves a
  decision, a permit, an intent and a receipt. The policy keeps those only until
  the receipt is final and then just counts them, so its memory does not grow
  with their number. `/proc/self/warden` shows the counts. If a change fails,
  the kernel cannot ask the volume later how much of it was done, so the
  receipt says that this stays unknown. The program has the error. A change gets
  its record in the audit log once it is made. If the log does not take it, the
  call returns `EIO`, and from then on every change is refused with `EIO` until
  the log has taken a write again. The kernel tries that with the block where
  the next record goes, and leaves the block as it was. A disk without room for
  the log has no volume for programs.
* The signed `/etc/os-release` says what else a program may do (`fos-sqciw`,
  [SEC.03](security.md)). `FOS_WARDEN_NET_SINKS=10.0.2.2:443,:8080` names up to
  eight places: an address with its port, or a port of the program itself, for
  whoever connects to it. What goes there is R1 while the program has read
  nothing secret. All of them together get `FOS_WARDEN_NET_USES=n` connections,
  datagrams or callers, 32 if the line is missing, and 65536 bytes for each. A
  reply to a caller takes its bytes and no other use. An `accept` asks when
  somebody calls, so waiting costs nothing. What was asked for and then fails keeps
  its use and its bytes. Without the first line, or with a ninth place or one that cannot be
  read, no place is named. What a program prints goes to the operator of the
  machine and asks no policy. Everything else that leaves the machine is R3.
* The audit log gets one record for each connection, datagram, lookup and
  caller, also for a caller who then says nothing (`net_serve` with `EAGAIN`).
  What is sent on a connection leaves none. The record of a connection, a
  datagram or a lookup is on the disk before the first packet, and without it
  nothing is sent.
* `FOS_WARDEN_FS_USES=n` counts the changes to the volume, and makes them R2.
* `FOS_LABEL_SECRET_PREFIX=home/` and `FOS_LABEL_PROTECTED_PREFIX=etc/` name what
  the labels guard, `secret/` and `protected/` if the line is missing or empty. A
  program that reads something below the first has read something secret, and
  from then on sends nothing. One that has heard from the network changes nothing
  below the second. A name guards itself and all below it: `home` does not guard
  `homes`. A value that is no path of the volume, or longer than 32 bytes, guards
  the whole of it. A rename moves everything below a name, so it counts for both
  names, and it is refused if something secret would come to where it is not
  guarded. The label rises, and its `label_raise` record is on the disk, before
  the program gets the bytes. Without the record it gets `EIO`, and the next read
  tries again.
* Every line that begins with `FOS_` is part of this policy. If the kernel does
  not know its name, or finds it twice, the program changes nothing and sends
  nothing. The kernel reads the whole file, and does not start with one that is
  longer than a page of 4096 bytes.
* What the policy decides about is one operation, frozen: which bytes go to
  which place in which file, which name gets which mode, or what is sent how,
  from which port to which address and port. Its digest is in the intent. The
  code that drives the disk and the network compares the digest with what it is
  about to do, before it does anything. A program has no way in there without a
  ticket. The kernel itself changes files without one in two cases, and both only
  end what a ticket was for: it takes back a change that has failed, and it frees
  a file whose last name went while it was open. For a connection what is frozen
  is that it opens. What the program sends on it later passes the same checks and
  counts, but is in no intent.
* A native program asks the same policy through the kernel's services, and is one
  program for all of them. `BLK:WRITE`, `EXT4:WRITE`, `TCP`, `HTTP`, `UDP` and
  `DNS` answer `ERR:DENIED` where a Linux call returns `EACCES`, and
  `ERR:IO:witness` if the audit log took no record. A sector that it writes
  leaves a `blk_write` record (kind 18) with the sector's number.
* A service takes a request only if its answer has a place in the program's
  queue and the memory for it (`fos-gmu0o.19`). Otherwise nothing is done, and
  the program gets `RingFull` or `NoMemory`. So no lack of either can lose the
  answer to something that has been done.
* An R2 or R3 effect needs an intent that survives a crash (`FOS-INV-13`). In
  this guest intents are in memory only (`intent_log=audit-volatile`), so each
  is refused with `EACCES` before the disk or the network hears of it, and
  leaves a `policy_deny` record. That ends when a service keeps the intents
  (`STA.12`). A number that cannot be read is 0.
* A descriptor names an open file, and `dup`, `dup2`, `dup3` and `F_DUPFD`
  give the same file another number, so they share its position and its
  contents. Closing the last number writes back what was not synced and
  reports a failure to. The end of a process writes it back as well, whether it
  ends by `exit` or `exit_group`, a signal, a fault, or for want of memory. No
  call is left to report a failure then, so only the audit log has it. When the
  first process ends in one of these ways, or the kernel cannot go on with it,
  the files of all others are written back too.
  Before a call that takes a path every open file is written back, so the call
  finds what was written. A closed file leaves every epoll set.
* A program that fills the kernel's memory does not cost another one the bytes
  of its files (`fos-hs0yo.2`). The volume and its audit log have pages of their
  own ([memory.md](memory.md)), and the policy has its room from before. So a
  full heap refuses no write-back. The disk, its audit log and the policy can.
  So can a volume that has no blocks, no inode or no place for the name left, and
  one whose free blocks would leave the file in too many pieces.
* A call for which the kernel has no memory answers `ENOMEM`, also if it was the
  disk's driver that had none, and `ERR:NOMEM` to a native program. The audit log
  has no `policy_deny` for such a call. It has one, with the target `no_memory`,
  for a process that is ended for want of memory. `EIO` says that something is
  wrong with the disk or the log.
* A change of the volume that fails is taken back (`fos-hs0yo.2`), also if all of
  it was done and only the disk's driver did not end well. Bytes that need new
  blocks go into ones that nobody has. The bitmaps, the inodes, the free counts
  and the names are written one sector at a time, and the kernel notes what each
  of these sectors said before. If the change fails, they get that back, the last
  one first. A write that has failed is among them, because it may have reached
  the disk, unless the disk reports an error and still shows that sector as it
  was. So a refused change leaves no inode and no block marked that no file has,
  and the next try begins with the old tables.
* That frees the place again on which the disk has failed. The kernel remembers
  such places until the next boot: where a write was refused, or the disk then did
  not hold what was written, or a read was refused in the middle of a change. It
  has room for 16 stretches of the disk, and places that touch are one stretch. A
  change that needs a free inode, or free blocks in a row, takes these only if no
  others will do. So a bad block or inode that no file has costs one call after a
  boot, as long as the disk still shows there what it said before. A change meets
  one of them again if nothing else is free, or if there are more than 16
  stretches. A bad sector that a file or a directory has fails each change that
  has to write to it, also that of a new name: a directory looks for no other
  place for that.
* If the disk refuses the way back, the kernel keeps what is left of it, and no
  other change of the files begins before that is done, also if no file had
  anything in the sector that it waits for. Each change tries the way back first,
  and so does each Linux call that takes a path, and `fsync`, `fdatasync`, `sync`
  and `syncfs`. As long as the disk refuses it, a change gets the error of the
  way back. The tables that a reader finds are those from before the change, so no
  file is opened with a block that it is about to lose. Only what the disk can no
  longer read stays hidden until then. One such sector hides all the inodes of its
  block, and one of the superblock or the group descriptors hides the volume. The
  audit log goes on. The kernel tries for the last time when the last program has
  ended.
* If the disk refuses that as well, or the power goes before, the change may have
  been done in part. Each name leads to what it had or to what it was to get.
  Blocks and inodes can stay marked that no file has, and the counts of what is
  free and of a file's names can be wrong. But nothing that a file has is free,
  and nothing has two owners. A sector that the disk can no longer read stays so
  after a boot, and what it hid stays hidden: no change writes to a sector of the
  tables that it cannot read first.
* Contents have no way back. A file that is written in place can keep some of the
  new bytes, and zeros where the new contents were shorter. One that is cut stays
  cut if only the clearing of what lies past its new end has failed, and if a cut
  is taken back after that clearing, the bytes there are zeros.
* What the disk refuses stays in the heap while a number names the file, so
  the next `fsync` tries again (`fos-9xdjs.1`). One that returns 0 has put the
  bytes and their audit record on the disk. Bytes that are given up leave
  `write_lost` records (kind 17) in the audit log: the name of the file, 16
  bytes in each, then the range as `<first byte>+<count>`, all with the errno
  of the last try. That happens when the last number closes, when the program
  ends, and when its supervisor kills it; then nobody tries, and the errno is
  0. A run that can write neither the bytes nor these records has failed, with
  `reason=loaded_unsaved`. `fsync` on a directory syncs the new files in it;
  every other change to a directory is on the disk before its call returns.
* `fsync`, `fdatasync`, `syncfs` and `sync` first take back what is left of a
  change that has failed (`fos-hs0yo.2`). A power cut could otherwise cost the
  file they were asked about, although every program still finds it. While the
  disk refuses that, the first three answer with the error. `sync` has none to
  give.
* `open` honours the access modes and `O_CREAT`, `O_EXCL`, `O_TRUNC`,
  `O_APPEND`, `O_NONBLOCK`, `O_CLOEXEC`, `O_DIRECTORY`, `O_NOFOLLOW`,
  `O_NOCTTY`, `O_NOATIME`, `O_LARGEFILE`, `O_SYNC`, `O_DSYNC` and `O_PATH`
  (`fos-9xdjs.1`). `O_TMPFILE` is `EOPNOTSUPP`, and any other bit `EINVAL`,
  `O_DIRECT` too: `open(2)` has both for a file system without them. With
  `O_SYNC` or `O_DSYNC` a write returns once its bytes and their audit record
  are on the disk, so each one is a sync that the write policy counts. A
  descriptor from `O_PATH` serves only to manage descriptors, for `fstat` and
  `fchdir`, and where a call takes a directory. The kernel's tests make every
  call that `crates/frame/fos-boot/tests/linux_open_flags.txt` records of
  Linux, where each two flag values occur together.
* A socket has the options `SO_REUSEADDR`, `SO_TYPE`, `SO_ERROR` and, for TCP,
  `TCP_NODELAY`. Neither of the two that a program can set changes anything:
  an address is free as soon as its socket is gone, and a segment never waits
  for more to send. Every other option is `ENOPROTOOPT`. The first option and
  the first `open` flag that a program is refused each leave a `linux_gap`
  record that names it.
* A TCP socket that connects is one real connection (`TcpStream` in
  `net_proto.rs`, `fos-75pq`), and so is each that `accept` returns. What the
  calls answer, also after a reset or a refusal, is in [graft.md](graft.md).
  The card stays on for the connections and listeners of the instance.
  One receive queue serves all its processes. The [TCP table](net.md)
  holds at most four incoming segments for each connection or listener.
* `connect` waits for the handshake, `accept` for somebody who connects, `read` for
  some bytes, and `write` until the peer has acknowledged all of its bytes
  (`fos-zqnn7`). `poll` and `epoll_wait` go on with whatever brings an event nearer
  that the program asks for, and `SO_ERROR` with the handshake. If another
  process is ready, a step looks at the card at most once and never waits.
  Otherwise it may wait once. A nonblocking listener on an idle machine can
  look for the final ACK as soon as it answers a SYN. Other processes run
  and signals arrive between steps. Those that can go
  on have at most four turns in a row before one that listens. The task remembers
  how much of a `write` has left, so no byte leaves twice as a new one. A signal
  ends the `write` with that number, or with `EINTR` if it is none. A peer that is
  silent for 60 seconds on the instance clock, over however many calls, is `ETIMEDOUT` to a `connect`
  or a `write`, and so is one that does not complete the handshake in that time. A
  read and an `accept` wait as long as nobody says anything. A call
  that may not wait (`O_NONBLOCK`, `MSG_DONTWAIT`) returns after the first step.
* `shutdown` and the last `close` send the end of the stream. Whoever sends more to a
  program that has closed the connection, or shut it both ways, gets a reset. So does
  the peer of a connection that is closed with bytes the program has not read, and
  whoever was not accepted when the listener is closed or shut: after an ordinary end
  they would take lost bytes for heard. The connections of a program that a signal
  ends, or a refused call, are closed in the same way. The last close
  returns in the same turn. The instance can retry an outstanding end for
  up to three seconds, including after its sender exits. Loss of permission
  to send or the end of the instance stops those retries. One caller at a
  time goes through the handshake of a listening socket. Further requests
  can wait in its bounded queue.
* On the REL.01 disk named `dev-linux-udp`, the Linux program also opens
  two TCP connections to the gateway (`fos-rhdgw`). It writes to port 9
  first and reads from port 8 first. The peer waits for both requests,
  then sends a different eight-byte challenge on each connection, once,
  in the order 9, 8. The program must peek twice at the full challenge
  from port 8 and then read the same bytes normally (`fos-kd6q3`).
  Require `peeked=true` in addition to distinct challenges and both
  echoes coming back on their own connection.
  The harness compares the peer's record against the guest packets in
  QEMU's capture and keeps both pairs of digests in `tcp_echoes`. A
  printed answer alone cannot pass the check.
* When a connection begins, `connect` asks the Warden about the address, once, and
  the audit log has the answer before the first packet. A `connect` that is made
  again goes on with the same connection, its permit and its record, and a caller
  has one permit and one record however long the handshake takes. Processes that wait
  in `connect` on one socket wait for one connection. If it comes to nothing, one of
  them is told why, the others get `EPIPE`, and none of them begins another one. If a signal or the
  end of the program cuts that short, the receipt says that the outcome stays
  unknown. Every `write` asks whether what the program has read by then may leave it. From the moment that it has
  read something secret, each `write` is `EACCES` with a record, and nothing at
  all leaves on its connections: no acknowledgement, no end of the stream. A
  `read` returns what had come before and then `ECONNRESET`, and `poll` reports
  an error and a hangup.
* A datagram socket (`fos-no9pa`, [graft.md](graft.md)) hears from other machines
  from the call that gives it a port, which can be its first `sendto`, until its
  last number closes or its program ends. The network card stays on all that time,
  so an answer that comes between two calls is there at the next one. Once no socket
  can hear from another machine, the card goes off. Every call that can tell what
  has come looks at the card first: the reads, `poll`, `select`, `epoll_wait`,
  `FIONREAD` and `SO_ERROR`. One call takes at most 32 frames from it, whoever sends
  them. A read waits as it does on a connection, for one quiet step at a time, and
  other processes run in between. What another exchange finds on the card for a
  socket goes to that socket. This also holds for TCP traffic found during
  a datagram call. A full inbox drops only its own excess traffic.
* Each datagram to another machine asks the Warden anew, and its `net_udp` record
  is on the disk before it leaves. If the policy does not name the place, the call is
  `EACCES` with a `policy_deny` record and nothing leaves. One from another machine
  raises the program's label before the program sees it. From one socket of the
  machine to another nothing leaves, so that asks nobody, has no record and raises
  no label. A program that has read something secret sends no more datagrams, and the
  machine then answers no ARP request for its sockets.
* If the card fails, it goes off. The call is `EIO`, `poll` reports `POLLERR` for each
  socket that listens to other machines, and the next call starts the card anew.
  Without a card the other machines are `ENETUNREACH`, and the sockets of this one
  still reach each other. The machine has at most eight datagram sockets, and the
  next one is `ENFILE`.
* `/etc/resolv.conf` names 10.0.2.3, the name server of QEMU's user network, if the
  machine has a network, and is empty otherwise. There is no DHCP client yet. A
  program that looks names up needs `10.0.2.3:53` among the places of its policy.
  `/etc/hosts` says that `localhost` is 127.0.0.1, so that nobody outside is asked.
* A Linux program can start others (`fos-tak1`): `fork`, `vfork`, and the
  `clone` flags that make a process (`SIGCHLD` alone, or with `CLONE_VFORK`
  or both `CLONE_VM` and `CLONE_VFORK`). The thread combinations in
  [Graft](graft.md) use the same instance's CPU and grant. One context
  runs at a time. Each process has an address space of its own, with its window
  at the same addresses, and its threads share that. A waiting thread keeps only
  registers and private thread state. There are `LOADED_SPARES` (32) slots for
  those that wait. One stays free for `execve`, so at most 32 contexts, counting
  the one running, fit. The next creation gives `EAGAIN`. So does a `fork` in an
  instance of 64 processes, those included that have ended and that nobody has
  waited for, and lending with peers. A `fork` or a thread for which there is no
  memory gives `ENOMEM`: no pages, no room in the kernel's heap, or no units in
  the budget of the region. That budget guarantees 48 units and allows 100, three
  for each space. The root region guarantees the pages that the heap has from the
  start and allows those that it can grow to.
* On the REL.01 disk named `dev-linux-memory`, the program's children write to
  memory until less is free than one more of them needs (`fos-gmu0o.3.3`).
  The next child starts and ends by `SIGKILL` at the write that finds no page.
  The audit log then has one denial (kind 7, `no_memory`) with `ENOMEM`. The
  others wait for the end of their input. Then each of them finds in all its
  pages what it wrote there, and the program sees all of them exit. It does this
  twice: the second time as many children fit, and no less memory is free at the
  end. The limit that they reach is that of the programs' region. The pages that
  the kernel's heap may still need lie beyond it.
* `Thread` saves a child return on its own stack. `SwitchThread` exchanges
  registers with a peer of the same process, including the thread pointer
  and floating point state. The address space stays. A raw
  thread exit with peers consumes its register set. A whole group exit
  retires the other contexts, as does a successful `execve`. A failed
  `execve` restores the old group. No peer can be installed in a different
  process, even across a swap of the whole program.
* After retiring a Linux program, Frame reports the raw trap numbers it
  observed across that instance and all its processes (`fos-pi7oj`). The
  line is `FOS_GRAFT:calls arch=<isa> attempt=<id> total=<n> outside=<m>
  words=<hex> ok` on Frame's serial port. Each of eight consecutive words
  has 16 lower-case hex digits. Bit `i % 64` of word `i / 64` means an
  entry numbered `i` was seen. Count repetitions in `total` and numbers
  above 511 in both counts. Record neither arguments nor results. A tick
  or a kernel retry contributes nothing. A supervisor kill clears the
  record before restart. The table proves entry only. The applet lane
  checks the separate console, resulting volume and process exit as well.
* `LoadedStep::Swap` names the process that goes on. No memory is copied and
  no mapping changes: the next entry loads the root of that process's space,
  and its registers. `Fork` makes a second space with the same frames. Neither
  side can write to such a frame, and the first that tries gets a copy of the
  page ([vm.md](vm.md)). A `vfork` child runs first, in the space of its
  parent, while the parent waits. So the parent finds what the child has
  written, as `vfork(2)` allows. When the child starts a program or ends, it
  leaves that space, and nothing has to be copied back. With `CLONE_VFORK` and
  without `CLONE_VM` the parent waits as well, but the child has a copy, and its
  parent sees nothing of what it does there (`clone(2)`).
* The region of the instance owns the address spaces of its programs. Nucleus
  asks for the name of a new one (`LoadedStep::Space`) and attaches it to the
  region before a program runs there. When a program has ended, its space goes
  only by that name (`LoadedStep::EndSpace`) and with the region's claim to it,
  at the latest in the close of the region. `LoadedStep::Unload` then gives back
  what is left of the instance ([vm.md](vm.md), 16).
* A frame that a process gives up keeps its bytes until somebody takes it
  again, and then it is cleared first. Until then it is in no program's
  address space, so only the kernel could read it.
* A process runs until a call has to wait: a read of an empty pipe, a write to
  a full one, `poll` or `epoll_wait` with nothing ready, `wait4`, a sleep. Then
  the one that has waited longest, of those that can go on, takes its turn. So
  it does after 256 calls, at `sched_yield`, and when the process has computed
  for 10 ms without a call (`fos-3k4gv`).
* That last stop is a tick. Frame arms a one-shot timer just before it enters a
  Linux program and turns it off at every stop, so time in the kernel does not
  count, and a native program gets no tick. The program goes on at the very
  instruction (`LoadedStep::AfterTick`), with every register, the
  floating-point state and the flags that its own instructions compute with:
  CF, PF, AF, ZF, SF, OF and DF on x86_64, NZCV on aarch64. Its stack pointer
  may hold anything, as only the program uses it. Each tick costs the instance
  one call of its budget.
  * On x86_64 the x2APIC timer raises a vector of its own, so the boot's exact
    count of its other timer interrupts stays exact. Frame measures that timer
    against the PM timer first. A tick that comes late finds another stop and
    is only acknowledged, or ends a later turn early.
  * On aarch64 it is the EL1 physical timer. Its line is a level, so turning
    the timer off takes the interrupt back, and nothing can come late.
* A pipe holds 8192 bytes, and so does each direction of a socket pair. As
  `pipe(7)` says, a write of at most 4096 bytes, in one part or several, goes
  in whole: it waits until all of it fits, or fails with `EAGAIN` if it may not
  wait (`fos-v9b8e`). A longer one puts in what fits and waits for more room
  until all of it is in. If it may not wait, a signal comes or the last reader
  leaves, it returns what it wrote. In the last case a pipe sends `SIGPIPE` too
  and a socket does not, as observed on Linux. A poll reports room once 4096
  bytes fit.
* If every process waits, the machine waits too, until the soonest time at
  which a sleep, a poll or a `timerfd` ends. The processor spins meanwhile; it
  does not halt. A process that waits for the network makes its call again
  instead, since the network device runs only during a call. If no time ends
  any wait, the first process that waits for a file gets `EAGAIN`, or nothing
  from its poll. Linux would leave them all waiting for good.
* Programs read Frame's [clock](time-and-irq.md) (`LoadedStep::Clock`,
  `fos-mgrdz`). `CLOCK_MONOTONIC`, its raw and coarse forms and
  `CLOCK_BOOTTIME` all show that time. The date clocks add a fixed date to it,
  because nothing here knows the real one yet (`DRV.09`). `nanosleep` and
  `clock_nanosleep`, the timeouts of polls and `timerfd` follow it, with
  absolute times where Linux has them. A machine without a clock ends the
  first Linux program when its CPU accounting starts (`reason=no_clock`).
  Nucleus accepts a wait sample only if it reaches the requested deadline
  and is at least as recent as the last time it published. A bad sample
  leaves the time, alarms and timer readiness unchanged. A bad pair of
  CPU counters leaves the turn open and its usage unchanged. The boot
  failure distinguishes a counter that went backwards in Frame from an
  early or backwards reply to a wait, a wrong reply, or inconsistent CPU
  accounting. Diagnostics expose only fixed reason codes (`fos-p3cu`).
* A child starts with its parent's open files, working directory, signal mask
  and sandbox rules, and later changes to them are its own. A file closes when
  no process has a descriptor for it. `execve` closes the descriptors marked
  with `FD_CLOEXEC`. `wait4` returns each ended child once, then `ECHILD`. A
  fault ends only the child that made it, and its status says `SIGSEGV`,
  whatever the fault was. Each process keeps its own user and kernel times
  through a switch or an `execve`. `wait4` can return the child's times,
  including the children it reaped. It copies the status before the usage
  and consumes the child even if a copy fails (see [Graft](graft.md)).
  Nobody waits for a child whose parent has ended.
  When the first process ends, the instance ends, and every other
  process with it.
* `execve` starts only the file the instance was started from, checked against
  the same SHA-256, under any name on the data volume. That is enough for a
  program that is many commands in one file. Any other program is `EACCES`
  with an audit record, a file that is no ELF is `ENOEXEC`, and one without its
  owner's execute bit is `EACCES`. The new program gets a space of its own, and
  the caller keeps its own until the whole program is staged and its digest is
  right, so a refusal leaves it unchanged. Arguments and environment together
  are at most 12 KiB in 256 strings, else `E2BIG`. While nothing has written to
  the file since it was last checked, the start takes the [kept
  image](boot.md) and does not read the file again (`fos-atbv8`).
* `/dev` has Linux's memory devices (`fos-oq6gh`): `null`, `zero`, `full`,
  `random` and `urandom`, with Linux's device numbers and, for each call, the
  answer [observed](graft.md) there. The random ones draw from the instance's
  generator and fail with `EIO` without a boot seed.
* `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/fd/N` and
  `/proc/self/fd/N` open again what that descriptor names. A file starts from
  its beginning, with a place of its own. A pipe opens at either end, the
  console for reading or for writing, but neither for both. A directory, a
  socket and a file that was removed are `ENXIO`.
* `O_CREAT` with `O_EXCL` is `EEXIST` if the path names anything (`fos-50fe7`).
* A new file or directory gets the permissions its call asks for, less the
  process's `umask`, which starts as 022 (`fos-olofn`). `chmod`, `fchmod` and
  `fchmodat` change them, under the write policy and with a record in the
  Witness. Every file on the volume is the program's own user's, so `open`,
  `access` and `execve` go by the owner's bits. What a directory's bits allow
  is not looked at yet. All else is root's: `chmod` is `EPERM` for a device,
  and `EROFS` for what nobody can write.
* A `socketpair` of type `SOCK_DGRAM` or `SOCK_SEQPACKET` keeps messages
  apart: a `read` takes one and loses what does not fit. One message is at
  most 2,046 bytes, else `EMSGSIZE`.
* A signal acts on a process when that goes on after a call or a tick
  (`fos-m9w0`, `nucleus/signal.rs`). So a handler may find a program between
  any two of its instructions, and a program that makes no calls gets its
  signals too, within a tick. `kill`, `tkill` and `tgkill`
  send one to any process of the instance, a child's end and a write without a
  reader send `SIGCHLD` and `SIGPIPE`, and `alarm` and `setitimer` with
  `ITIMER_REAL` send `SIGALRM` by Frame's clock.
* A process that waits makes its call again when a signal comes that does
  something. Only if the call still finds nothing does the signal end the
  wait: with `EINTR`, or by making the call once more after the handler if its
  action has `SA_RESTART` and `signal(7)` lists the call as one that restarts.
  An interrupted sleep writes what was left of it. `rt_sigsuspend`, `ppoll`
  and `epoll_pwait` block what their mask says until they return.
* A handler starts with the frame that Linux builds on the same machine. Its
  places and sizes are [observed](graft.md), not written down here: the
  `siginfo_t`, every register, the floating-point state and the mask, below
  the red zone on x86_64, or on the stack of `sigaltstack`. `rt_sigreturn`
  takes them all back from there. Frame enters the program with them through
  `LoadedStep::ResumeAt`, which takes the flags a tick keeps, drops control bits of the
  floating-point unit that would fault or that programs may not set, and
  refuses an address that no program can have. Such a frame ends the process
  with `SIGSEGV`.
* On x86_64 an action must name its restorer with `SA_RESTORER`, as every
  x86_64 C library does; delivering a handler without it ends the process with
  `SIGSEGV`. On aarch64, where glibc installs handlers without `SA_RESTORER`
  (`fos-uspjr`), Nucleus maps one read-execute (non-writable) trampoline page
  below the stack guard holding `mov x8, #<rt_sigreturn>; svc #0; brk #3` and
  uses it as `x30` whenever `SA_RESTORER` is absent; an action with
  `SA_RESTORER` still uses its own restorer. There is still no vDSO.
* A signal whose default is to end a process ends it, and `wait4` says which.
  If that is the first process, the boot fails with `reason=loaded_signal`.
  No process can be stopped: sending a signal that would stop one is `ENOSYS`.
  A fault ends its process whatever handler `SIGSEGV` has. A parent that
  ignores `SIGCHLD`, or whose action has `SA_NOCLDWAIT`, has no ended children
  to wait for. `WUNTRACED` and `WCONTINUED` are taken and find nothing.
* `fork` copies the actions, the mask and the other stack. `execve` keeps the
  mask, what waits and what is ignored, and drops the handlers and the stack.
* A Linux program is funded for 2^40 calls and a native one for 512. The
  grant is charged per call, and a program that spends it is ended.
* The initial stack holds `argc` 1 and `argv[0]` `"init"`, or the path and
  the arguments of a [pinned
  program](boot.md#a-pinned-linux-program-on-the-data-volume), no environment
  and the auxiliary vector from `build_initial_stack`. The path is the one
  under which the program finds itself, `/data/bin/hello` for the pin's
  `bin/hello`, so that it can start itself again by it (`fos-6e1q9`).
  `/proc/self/exe` and `/proc/self/cmdline` say the same. One that `execve`
  starts gets its caller's strings.
* `AT_EXECFN` is the path by which the program was started, as the caller of
  `execve` wrote it, whatever `argv[0]` says. It lies right after the last
  string. `AT_UID`, `AT_EUID`, `AT_GID` and `AT_EGID` are the IDs that
  `getuid` and the others give. Linux 6.12.115 (aarch64), 6.12.123 and 7.3.9
  (x86_64) do both. `AT_PAGESZ` is 4096 and `AT_ENTRY` is the entry.
  `AT_SYSINFO_EHDR` is zero: there is no vDSO.
* `AT_RANDOM` names 16 bytes from the instance's own generator
  (`fos-4954o`), which Nucleus derives from a one-shot boot seed that it
  wipes on use. `getrandom` draws from the same generator. Without a boot
  seed it returns `EAGAIN`, also to a program that asks for no bytes; it never
  falls back to a predictable stream.
* An executable page is sealed before any program can run it. First the
  kernel's own entry for the frame becomes read-only, on every processor
  ([page-tables-and-seam.md](page-tables-and-seam.md), item 6). So no frame is
  writable through the kernel's mapping while a program can execute it
  (`DEC-25`). On Arm, sealing cleans the page from the data cache to the point
  of unification, and the flush after it invalidates the instruction caches.
  A program's root has the entry part and the program's own pages, and it is
  the only root on which the program ever runs.
* The kernel copies to and from a program through the frames, never through
  the program's addresses, and only where the program itself could do the same
  access (`VmCore::read` and `write`).
* *Rejected:* to look at every leaf again before each entry, as the first
  version did. It had one processor and one program in the window. Now another
  processor can change the tables right after the look. `Spaces` alone writes
  the tables and checks each change as it makes it, and the lab compares them
  with the reference while several processors change them.
* The call gateway holds stubs at the ABI v0 offsets: `thread_yield` at 160
  is `SYSCALL; RET` or `SVC #0; RET`, and `thread_exit` at 144 is
  `SYSCALL; UD2` or `SVC #0; BRK #3`, never resumed. Enter at the entry
  through checked `IRETQ` or `ERET`, with the gateway's base in RDI or X0 and
  every other integer register zero. A trap is accepted only at an exact stub
  in this page, under the bound root: on x86 a `SYSCALL` with no fault
  address and only arithmetic flags changed, on Arm an `SVC #0` from EL0t
  with only the condition flags and `BTYPE` changed (`BLR` to the stub sets
  `BTYPE` on a processor with BTI; the resume clears it). Only `thread_yield` and
  `thread_exit` are calls. Any other trap, site or fault stops the program
  before dispatch.
* Besides the integer registers, Frame keeps one `ThreadState` per loaded
  program (`fos-lsuqz`). On x86_64 it is the `FXSAVE64` area (x87, XMM and
  their control words) and FS base. On aarch64 it is TPIDR_EL0, FPCR, FPSR
  and Q0 to Q31. Frame loads all of it before every entry and stores it at
  every trap, so a program finds it unchanged after a call and nothing of it
  reaches EL1 code or the next program. Each start loads the same state:
  every register zero, with FCW 0x037F and MXCSR 0x1F80 on x86_64. A program
  has no other extended state: CR4 leaves OSXSAVE, PKE and FSGSBASE off, and
  CPACR_EL1 leaves SVE and SME trapping. Ring 3 cannot write FS base, so
  `arch_prctl(ARCH_SET_FS)` asks Frame, which takes only a canonical
  lower-half address; Graft returns `EPERM` for any other. DS, ES, FS and GS
  hold null selectors at every return on x86_64.
* Every fault that ring 3 can raise on x86_64 has a gate (`fos-yyv4z`): #DE,
  #DB, #UD, #NM, #NP, #SS, #GP, #PF, #MF, #AC and #XM. Each ends the program
  as a refused stop, as a synchronous exception from EL0 does on aarch64.
  An NMI has a gate and a stack of its own (`fos-n1sn`). #DF and #MC still
  have no gate.
* The call's argument and result are in RAX or X0. Frame saves every
  integer register at the trap. After `thread_yield` it restores them all
  and resumes at the `RET` after the trapping instruction, with the result
  zero. On x86, `SYSCALL` and `SYSRET` own RCX and R11. The selector that
  `SYSRET` starts from has privilege 3, because AMD processors do not add it
  to SS and the next interrupt could not return to the program (`fos-dvffv`).
  The resume uses the trapped SP. If no return to user mode takes that one, the
  call is a refused stop: it ends the program, not the boot (`fos-2fzdm`).
  `thread_exit` never returns, so it takes any SP. `SYSRET` and `ERET` still
  resume only at a sealed site; the program's own return address is used only
  by that `RET`, in user mode. `thread_exit` takes the status from RAX or X0,
  and the boot requires zero.
* What a trap was is decided once, when the program stops, with the image that it
  had then (`fos-2fzdm`). A Linux program can change its image in the call:
  `mprotect` can take the right to execute from the page of the call, and `munmap`
  the page itself. The call returns to the instruction after it all the same. The
  processor cannot fetch that one, and the program ends as by any other fault.
* A channel that a program makes has two ends, with one handle each. An end
  closes when no handle names it any more (`fos-7jp8h`). The messages that
  wait there go, with the handles that they carry, and that can close the
  end of another channel. The end of a service closes with the program's.
  What a closed end has sent can still be read at the other one, and the next
  receive there answers `PEER_CLOSED`. As long as the peer is open, a receive
  that finds no message answers `WOULD_BLOCK`. With both
  ends closed the channel's place serves again, in the next generation, and
  nothing of the old channel works there. A program has `MAX_LOADED_CHANNELS`
  (8) at a time and gets `LIMIT_EXCEEDED` for one more. Before its first
  yield, the linked program makes, uses and closes 32, one after the other.
  In each one it sends the sending end through the channel itself, receives it
  and sends it once more. Then it closes the other end, and with that the
  channel is gone.
* A refused `channel_send` or `channel_receive` takes nothing (`fos-skwl8`). The
  program still has the handle that it wanted to send, with all its rights.
  The message stays the first one at its end, with the handle that it
  carries. The same call succeeds once its cause is gone: with more memory, a
  longer buffer, an address that the program may write, or a free entry in its
  table. The bytes of the message may be in the buffer already. If the handle
  was revoked on its way, one `channel_receive` answers `REVOKED`, and the
  next one takes the message, with 0 for the handle. For each refused call that
  a handle goes with, Frame prints `FOS_IPC:refused arch=<isa>
  attempt=<attempt> region=<n> made=<n> call=<channel_send|channel_receive>
  error=<n> ok`. `made` is how many channels the program has made until then, and
  `error` is the number of the ABI error that it gets. The linked program has both
  calls refused in its last round, so its lines show all 32 rounds.
* A message can carry an end of a channel. While it waits, it may be the only
  one that names this end. If messages could carry each other's ends in a
  circle, nobody could ever read them, and no end of the circle would close.
  So a send is refused with `INVALID_ARGUMENT` if the end that it carries leads
  to the end where the message would wait: if it is that end, or if a message
  that waits at it carries one that leads there. This holds even if the
  program has another handle to one of them. So each end that no handle of the
  program names, and no message that it can still reach, is closed.
* At retirement Nucleus cancels, drains and finalizes the region, and that ends
  each space that it still owns. Before the last region of the instance closes,
  the loader gives back the program's objects and frames
  (`LoadedStep::Unload`). The boot fails if the pool then has not as many
  frames as before the first program (`reason=loaded_frames`). Then the region
  closes, and Nucleus refunds it and checks the tombstone: one CPU unit for
  the start, one per call, and one for each space that the program gave up
  before. If a run fails, `Processes` gives everything back by itself. The boot
  prints `FOS_PROC:exit
  arch=<isa> attempt=<attempt> pages=<n> yields=<n> status=<code> ok` before
  the ready line. It takes that from the record which `Processes` has of the
  steps (`LoadedRecord`), not from Nucleus. `pages` counts the
  image pages and the stack. Without a complete record (exit with a status,
  then retirement, with no refused stop), the ready line fails with
  `reason=loaded_missing`.
* Under `supervise=restart`, `init`'s supervisor (`InitSupervisor`, RTM.07)
  decides both starts (`fos-u1uu5`). The program is service 3 under a
  manifest bound to its ELF's digest. Each instance gets only the rights
  that manifest names. An instance is ready at its first yield, where the
  first one is faulted and killed. The supervisor hears of a closure only
  after the region's tombstone is checked and no handle the instance held
  still works. It refuses a replacement before that
  (`reason=loaded_supervise`), before the back-off has passed, and after one
  restart. The back-off is one 4 ms slice plus under a quarter of jitter,
  in logical time. One root one-shot and one real timer interrupt end it,
  on the idle CPU; Frame fails the boot (`reason=worker_irq_count`) unless a
  killed boot took exactly that one more.
* Each supervisor record is printed when it is made, as `FOS_SVC:<event>
  arch=<isa> attempt=<attempt> seq=<n> tick=<ns> service=<id>
  region=<n|none> pool=<ordinary|reserve> ok`. It holds metadata only. The
  supervised boot prints start, ready, fault, closed, grant, restart, ready
  and stop, in that order. No Witness drains these records yet, so they do
  not survive a reboot (`audit-volatile`).
* Under `service=` (`fos-nfxov`) the loaded program is a linked client, and
  a linked console service runs beside it as service 3, each in its own
  region with its own table, grant, thread and address space. Each
  `thread_yield` lets the other go on, and a stopped run is reaped while the
  client waits. A suspended run stays in its
  call however often the client yields, and is answered once it is resumed.
  The client's one handle is an endpoint whose other end Nucleus holds, so
  all it can reach is the service's route ([init.md](init.md)): Nucleus
  passes a request to the ready run's request endpoint or answers
  `ERR:NOT_READY` itself. The service's run gets that endpoint and a console
  endpoint. Only a run holding a received request may write to the console,
  and only its answer goes back.
  The supervisor starts each run with no back-off, so the boot keeps its
  four ticks; a run is ready when it sends `READY`. The client's exit line
  reads `pages=35`, and the service prints no `FOS_PROC` line. Whatever
  ends the pair, a status or a fault of either program, both spaces are gone
  before the boot says so. Each route
  event is printed when it is made, as `FOS_ROUTE:<event> arch=<isa>
  attempt=<attempt> seq=<n> generation=<n> region=<n|none>
  request=<n|none> ok`.

1. **Validated user execution context (`UserContext`, `UserReturnPlan`).**
   * *Owner:* Active thread record (entered by Frame `UserContext::enter()`).
   * *Precondition:* Before entering or returning to unprivileged mode:
     * **x86_64 (`§6.5`):** `rip` (and `rcx` for `SYSRET`) MUST be canonical for the active linear address width (`48`-bit or `57`-bit) AND below the user/kernel canonical boundary; `rsp` MUST be canonical user address; `cs`/`ss` MUST be exact ring-3 selectors (`RPL == 3`); `rflags` MUST have `IF=1`, `IOPL=0`, `NT=0`, `VM=0`, `TF`/`AC` sanitized (never returning with supervisor privileges or masked interrupts). Any modified context takes checked `IRETQ` with a fault fixup rather than `SYSRET` (`fos-10ij`).
     * **aarch64 (`§6.6`):** `elr_el1` and `sp_el0` MUST be valid user virtual addresses (upper TTBR0 range, non-kernel); `spsr_el1` MUST target `EL0t` (`M[3:0] == 0b0000`) with `DAIF` unmasked and no privileged mode bits set.
   * *Linearization point:* Validation completes on a trusted kernel stack BEFORE any privilege-lowering instruction (`SYSRET`/`IRETQ`/`ERET`).
   * *Terminal state:* Produces one typed `TrapOutcome` (`Syscall`, `PageFault`, `Exception`, `Interrupted`, `WatchdogAbandoned`) or fails closed BEFORE transition with `TrapError`.

2. **Gateway verification table (`GatewayDescriptor`, `Personality`).**
   * *Owner:* Address space (`Native`, `Hybrid`, `Linux`).
   * *Precondition:* Native and Hybrid address spaces pin one sealed, read-execute (`RX`, never `W`) gateway mapping with exact stub addresses and immutable generation (`§10.1`). Pure `Linux` address spaces carry `gateway = None`.
   * *Linearization point:* On `SYSCALL`/`SVC`, Frame captures the exact trapping instruction address (`trap_ip`) and validates `(personality, trap_ip, mapping_gen)`:
     * `Native` on exact registered stub & matching generation -> `SyscallRoute::Native(stub_id)`.
     * `Native` off-gateway or stale generation -> `SyscallRoute::FaultOffGateway` (never dispatched as a native call!).
     * `Hybrid` on exact registered stub -> `SyscallRoute::Native(stub_id)`; off-gateway -> `SyscallRoute::Graft`.
     * `Linux` -> always `SyscallRoute::Graft` (even if an address numerically matches a gateway offset).

3. **Thread register, vector/FPU, PAC key, and debug state (`SavedThreadState`, `ExtendedState`, `DebugState`).**
   * *Owner:* Single `ThreadId` (moved across CPUs on migration).
   * *Precondition:* `XSAVE`/NEON state is saved and restored **eagerly** on every context switch (§6.5, §6.6); lazy switching is forbidden. `DebugState` permits watchpoints/breakpoints only inside validated user address ranges, forbids kernel watches, and rejects a sticky `NO_DEBUG` target (§6.2).
   * *Linearization point:* Outgoing context save completes before incoming context load; on migration or detach, hardware debug registers are cleared before loading the next thread (`fos-zpsb`). Interrupted PAC/key transition commits atomically only at a safe reset boundary so the resumed thread retains only its own keys (`fos-vggb`).
   * *Keys as built (aarch64):* a program's five pointer keys are part of its `ThreadState`. Every entry to EL0 installs all ten words, whoever ran on that processor before, so the registers never decide whose keys a program has. A program that starts or replaces another draws new ones from a seed of this boot. A fork and a thread copy the state, and with it the keys that signed what is on their stack. Each processor lets EL0's signing instructions work (`SCTLR_EL1`) if its ID registers name both kinds of keys. The kernel does not sign its own pointers.

4. **x86_64 `SWAPGS`, `SMAP`, and nested NMI window machine (`NmiCpuState`, `TrapEntryWindow`).**
   * *Owner:* Per-CPU trap control block (accessed via trusted per-CPU base acquired independently of interrupted `GS`).
   * *Precondition:* `IA32_FMASK` clears `AC`, `TF`, `IF`, `DF` on `SYSCALL`; every IDT/IST entry executes `CLAC` immediately before general code (`fos-n1sn`). Supervisor-origin NMI classifies pre- vs post-`SWAPGS` strictly by verified linked instruction address ranges (`SwapgsWindowTable`) — NEVER by sign bit or user-selectable `GS` base!
   * *Linearization point:* Two disjoint NMI landing/saved frames with a per-CPU `reentry_latch`: live state moves off the landing frame before any nested `IRETQ`, pending NMIs coalesce cleanly, and interrupted `AC` is restored ONLY when returning to a validated `UserCopy` copy window.
   * *Watchdog abandonment (`fos-yr6x`):** Watchdog NMI exits through an architectural `IRETQ` retirement trampoline (never rewriting only saved RIP or abandoning a live stack token), marks the abandoned stack non-resumable, clears the reentry latch cleanly, and permits subsequent watchdogs to fire on a fresh context.
   * *As built:* each processor has a page for its NMIs. The CPU pushes every frame to the end of the stack there. The stub moves it down, sets the latch and runs the handler below it, so the next NMI has the landing to itself, sets a pending word and leaves. The handler then runs once more. After the stub's last look at that word, an NMI goes on with the frame of the one it interrupted. The stub uses no GS base and swaps none. The handler works out from the saved CS and the linked code which base must be live, and the probe checks the hardware against it.
   * *`AC` as built:* a program that an NMI interrupts goes on without `AC`, as after every other trap. Only the copy window gets it back.

5. **The kernel's root and the program's root (`EntryPart`, `fos-gmu0o.3.3`).**
   * *Owner:* Frame has the kernel's root. Each address space has a root of its own, and a processor in a program runs on that one.
   * *What each maps:* the kernel's root maps memory at its physical addresses and no page of a program. A program's root has the program in the lower half, all of which is the program's, and one small part of the kernel in the upper half, the entry part. The entry part is the same in both, page for page, at the same addresses. Both roots lead to the same tables for it, so a page of it cannot be in one of them alone.
   * *Levels:* the lower half has 48 bits of address and four levels on both architectures, so one library builds a program's tables for both (`docs/spec/page-tables-and-seam.md`). A program's part of it ends at `1 << 47`. On aarch64 `TCR_EL1.T0SZ` is 16 for every root that `TTBR0_EL1` ever holds, the kernel's and the component's too, because a change of it at an entry would be one more thing to synchronize. The kernel's root uses its first entry only. The upper half has 39 bits and three levels (`T1SZ` is 25), which is enough for the entry part.
   * *What the entry part holds:* the code that a processor runs before it has the kernel's root and after it has given it up, a page with the kernel's root and the addresses of the kernel's own handlers, and for each processor the stack on which the CPU puts the frame of an exception from a program, with three words behind it: the program's root, the kernel's stack pointer and, for a moment, the program's. On x86_64 also the IDT, and for each processor its GDT, its TSS and the stacks of `#DB`, `#DF` and NMI. All of it is for the kernel alone. Only the code executes, and only the stacks and the words behind them can be written. The descriptors of sixteen processors share one page, so a processor's part has those of its neighbours too: addresses of the entry part, and nothing that depends on a program. The page is read-only there. A processor loads its task register while its GDT is still named by the address that the kernel's root has for it, because that marks the TSS busy, and only then names the one in the entry part. The processor's own block is not in the entry part.
   * *Where it is (x86_64):* in the last entry of the top-level table. Each processor has a part of eight pages there, and the pages that all of them share are in each part. `SYSCALL` gives the kernel no stack and no free register, so its code finds the words of its processor by their distance from itself: each processor's `IA32_LSTAR` names the code in its own part. An exception finds them behind the stack that the CPU gave it.
   * *Where it is (aarch64):* in the first gigabyte that `TTBR1_EL1` translates. The code is one page with the vectors at its start, and `VBAR_EL1` names it by its address there, from the change of the root in the boot on, on each processor that has more to do than to park. The next page has the kernel's root and the addresses of the handlers. Behind it each processor has one page with its stack and its words, and an unmapped page before it. A processor leaves for a program with `SP_EL1` at the end of its stack there, so an exception from the program finds the words behind the stack. All other code of the kernel has its stacks in the lower half, so the sign of `SP_EL1` says whether an exception at EL1 came on the way to a program.
   * *Rule 1:* outside the entry part's code the kernel runs on its own root only. So the saved PC says which exceptions can come under a program's root: those from a program, and those from the entry part's code. On x86_64 the kernel is linked in the lower half, so the sign of the saved PC says it. A program can jump to any address, and an NMI can come before the page fault, so the saved CS is looked at first.
   * *Rule 2:* the entry part's code touches nothing but the entry part until it has loaded the kernel's root. It reaches the kernel's code only through the addresses in the shared page, never by their distance, because it runs at another address than it was linked for.
   * *Rule 3:* an exception from a program, or from the entry part's code, loads the kernel's root before anything else. An exception from other kernel code finds that root and does not touch it. The vectors that have a stack of their own (`#DB`, `#DF`, NMI) load it always, which changes nothing when it is there already. The frame of an exception from a program moves to the kernel's stack, and the kernel's handler finds there what the CPU pushed, with every register as it was.
   * *Rule 4:* a handler that goes back into the entry part's code gives back the root that it found, as its last step before the registers. One that goes on somewhere else in the kernel stays on the kernel's root. On x86_64 only an NMI goes back there. A `#DB` in the entry part is the one that a program leaves pending for the first instruction after its `SYSCALL`, and it ends the entry. Another fault there comes from the instruction that lowers the privilege, and it ends the entry too (`refuse_return`). On aarch64 nothing goes back there. Interrupts and SErrors are masked from the change of the stack to the `ERET`, so the one exception on the way is an `ERET` that the processor refuses. It comes at EL1 with the program's root and with the stack of the entry part, and the kernel's handler gets it as if it had come on the kernel's stack.
   * *A change of the root is over when the processor has synchronized (aarch64):* `TTBR0_EL1` may go on with its old value until the next `ISB`. So one stands behind each write of it, before anything that only the new root maps.
   * *The two GS bases (x86_64):* the entry part does not touch them. The kernel's code after it changes them to reach the processor's own block, and changes them back before any other code of the kernel runs, so everywhere else the program's base is the active one, as it was in ring 3. There are two such stretches, in a call and in a tick, and a turn that ends there swaps the bases back in one place for both. An NMI there finds the bases exchanged, reads neither, and leaves them so.
   * *The end of an interrupt:* every stub of an interrupt ends in one place (`fos_x86_return`). It returns to the kernel by `IRETQ`. To a program it goes by way of the entry part of the processor on which it is at that moment, because the thread may have moved since the interrupt came.
   * *Rule 5:* what the program had in its registers is stored in the processor's own block, which no program's root maps. In the entry part there is only what the CPU itself pushes, and the one or two registers that the code needs until it has the kernel's root.
   * *How the kernel reaches a program's memory:* through the frames, at the addresses that the kernel's root has for them, and never through the program's addresses. So it can read and write for a program that no processor runs. SMAP and PAN stay on throughout.
   * *W^X (`FOS-INV-11`)* holds for a frame, not for an address (`DEC-25`), and an address space of `VmCore` keeps it for each page: memory, which no program can execute and the kernel can write, sealed pages, which programs can execute and nobody can write, and the pages of code that the image has, which nobody can write either ([page-tables-and-seam.md](page-tables-and-seam.md), item 6).
   * *Changing the root:* on x86_64 no leaf is global, and a write of CR3 drops every translation, so nothing of one root outlives the change to the other. Process-context identifiers are not used yet. On aarch64 the entry part is what `TTBR1_EL1` translates, and that register never changes after the boot. `TTBR0_EL1` holds the kernel's root or the program's, each with its own address-space identifier, and one write changes both. The kernel's is 0, 1 is free, the component's of `FRM.16` is 2, and an address space of `VmCore` has the number of its place plus 3. Nothing is dropped at the change, so no leaf that `TTBR0_EL1` leads to may be global: a global one of the kernel's would hold for a program's address too. The leaves of the entry part are global. A change of either root's tables drops every translation on every processor.
   * *As built first:* the fixed image and the two tasks that move between processors stay on the kernel's root, whose tables have their pages, and the words of the processor name that root as the program's. All other programs run in address spaces of `VmCore`, each with a root of its own: the loaded ones on the boot processor, and the boot's own ([smp.md](smp.md)) on whatever processor their thread is.

### A program linked at a fixed address

Distributions link static programs such as BusyBox at 0x400000. Such a file
(`ET_EXEC`) can run nowhere else, so under the Linux personality it gets the
window of 16 MiB at 0x400000 (`LoadedWindow::FIXED`, `fos-2kcsk`). A file
whose segments do not all fit there, below the stack and its guard, is
refused (`reason=loaded_span`). So is a fixed file without that personality.
Everything else about the window, and every check on it, is the same.

* On x86_64, the program's root has the program's tables there, and Frame's
  identity map of the same addresses is in the kernel's root only
  (`fos-gmu0o.3.3`). So the window is like the other one, and what the memory
  at 0x400000 itself holds does not matter.
* On aarch64 it is the same. The low gigabyte holds device registers, and
  only the kernel's root maps them.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | All validation, state-machine, gateway, and migration logic lives in `#![forbid(unsafe_code)]` `fos-frame-api`; hardware register transfers live strictly in ledgered `fos-frame-x86_64`/`fos-frame-aarch64` `hw.rs`. | `registry-check` (`GOV.02`). |
| `FOS-INV-02` | Native syscalls are admitted only through verified sealed gateway stubs with explicit handle/Cx authorization; off-gateway native traps fault. | Off-gateway trap rejection tests (`fos-10ij`, `fos-91zi`). |
| `FOS-INV-08` | Timer preemption and watchdog abandonment guarantee bounded kernel/component progress and no unkillable context. | Watchdog re-arm and abandonment tests (`fos-yr6x`) plus [sched.md](sched.md) preemption tests. |
| `FOS-INV-11` | Gateway mappings are sealed `RX` (never writable) and debug watchpoints cannot target kernel space. | Gateway W^X and debug-range refusal tests. |
| `FOS-INV-12` | Eager extended-state save/restore and debug-register scrubbing prevent cross-thread register/vector/key leakage across switches and CPU migration. | Two-task migration residue check (`fos-zpsb`) and interrupted key-transition check (`fos-vggb`). |
| `FOS-INV-48` | Watchdog abandonment exits architecturally, releases frame/reentry latches cleanly, and never resumes an abandoned stack or double-releases instance storage. | Repeated watchdog firing oracle (`fos-yr6x`). |

## Failures

* **Noncanonical or privileged `UserContext` (`fos-10ij`):** Noncanonical `rip`/`rcx`/`rsp`, kernel-half address, ring-0 selector (`RPL != 3`), `IOPL != 0`, `IF == 0`, or non-`EL0t` `spsr_el1` fails closed BEFORE privilege transition with `TrapError::NonCanonicalAddress`, `TrapError::InvalidSelector`, `TrapError::InvalidFlags`, or `TrapError::KernelAddressInUserContext`.
* **Off-gateway native trap:** A `Native` address space issuing `SYSCALL`/`SVC` outside the pinned sealed gateway stubs or with a mismatched mapping generation is refused (`SyscallRoute::FaultOffGateway`), never routed to a native handler.
* **Malformed loaded image (`fos-jotdz`):** A writable and executable segment, a foreign machine, an interpreter, an executable stack, more than `LOADED_SPANS` spans, a span of no pages, overlapping, unaligned or out-of-window spans, a segment that reaches the stack's guard, a gateway other than Frame's, an entry outside an executable span, an initial SP outside the stack or misaligned, or staged bytes outside the named pages refuses before mapping (`LoadedError`, `reason=loaded_elf`, `loaded_span` or `loaded_layout`). A loaded program's trap at any other site, a call other than `thread_yield` or `thread_exit`, a fault or a nonzero exit status retires it and fails the boot (`reason=loaded_refused`, `loaded_call` or `loaded_status`). So does an entry that the processor finds where the program's image has nothing, a program whose space is not open, or a frame that is not back when the last space has gone (`reason=loaded_foreign_page`, `loaded_root` or `loaded_frames`).
* **Hostile user `GS` or pre-/post-`SWAPGS` NMI with `AC=1` (`fos-n1sn`):** A user-controlled negative/kernel-looking `GS` value NEVER tricks the NMI handler into skipping `SWAPGS` (origin is decided by `CS.RPL` and verified instruction ranges only); `AC` is cleared (`CLAC`) unconditionally on handler entry and restored ONLY on validated return to a `UserCopy` window.
* **Interrupted key transition (`fos-vggb`):** An interrupt arriving mid-key-rotation rolls back or isolates pending keys so neither the interrupted thread nor any scheduled successor observes mixed or foreign key material.
* **Second watchdog after abandonment (`fos-yr6x`):** Reentry latch and retirement trampoline ensure the abandoned stack is permanently retired and a second watchdog fires cleanly onto the active replacement context.

## Nerve interface

`FRM.08` is a low-level kernel trap and context-switch mechanism with no direct Nerve RPC surface.

* **Caller:** Nucleus scheduler ([sched.md](sched.md)), Nucleus native syscall dispatcher (`NUC.17`), and Frame hardware trap stubs (`fos-frame-x86_64`, `fos-frame-aarch64`).
* **Rights & effects:** Kernel-internal (`R1` confined to caller thread/region state); user code reaches it only through architectural trap instructions (`SYSCALL`/`SVC`), validated against the address space's sealed gateway and `Cx`.
* **Evidence & fields exposed:** Diagnostic markers (`FOS_BOOT:user ...`, `TrapEvent`) record ISA, granule, trap kind, validated route, and sanitized register classes — never raw user secrets, raw PAC keys, or untrusted raw payload buffers.

## Lab scenarios

1. **Migration register, vector, and watchpoint residue (`fos-zpsb`):** Create two tasks with distinct GPR, vector/SIMD, and user watchpoint patterns, switch and migrate them across CPUs repeatedly; assert zero residue across switches, refusal of kernel watchpoints and `NO_DEBUG` targets, and prove `TrapOracle` catches a seeded leaked vector lane or watchpoint register.
   * **Native, on every boot:** two user tasks share one page of code and have no memory to write. Everything a task knows is in its registers: the integer ones with the stack pointer, the vector ones and, on x86_64, the eight x87 ones hold one sequence of numbers each, the thread pointer leads to a word of its own, and the task has a watchpoint on another. The two differ in all of these and in their floating-point control words. A task checks every register, adds one to each and starts again, until its timer ends the turn.
   * In each turn both run at the same time on two processors. Then each moves to the next processor, so every processor runs both twice. A turn counts once the task has checked everything on that processor and its watchpoint has fired there. On one processor the two alternate.
   * Then, for each kind of register, two new tasks start and one of them gets that kind from the other, as if it had been left behind. It has to name the kind.
   * `FOS_TRAP:migrate arch=A attempt=T tasks=2 cpus=N turns=K expected_turns=K lost=none seeded=S caught=S retired=1 ok` reports it. `lost=vector:cpu2` with `turns=3` says that a vector register was wrong in the turn after the third, on the second processor to join the boot processor (0).
2. **Noncanonical return and privilege-transition rejection (`fos-10ij`):** Attempt `SYSRET` and `IRETQ` (`x86_64`, 48-bit & 57-bit) and `ERET` (`aarch64`) with canonical valid contexts (pass), noncanonical `rip`/`rcx`/`rsp`, ring-0 selectors, `IOPL != 0`, `IF == 0`, modified contexts forced onto checked `IRETQ`, and off-gateway native traps (all fail closed before transition).
   * **Native, on every boot:** the kernel gives its check one context after another, each a good one with a single wrong value: addresses past the program's half, misaligned ones on aarch64, selectors, and every flag or `SPSR_EL1` bit that has only one right value. The check has to refuse them all.
   * Then it goes round the check and hands the processor returns that the processor itself must refuse. On x86_64 these are ten broken frames, among them the stack selector of `fos-dvffv`. The fault at `IRETQ` comes from the kernel, and the handler finds it by its address (`lookup_fixup`), its stack and the entry in flight. On aarch64 they are six illegal `SPSR_EL1` values, each with an address that EL1 may run and with one that it may not. `ERET` stays at EL1 and sets `PSTATE.IL`, and the next instruction or its fetch faults. The handler finds that by `IL` and by the address the entry left in its frame. Each entry has to end as a typed trap that no program can cause (`refused_return`, `REFUSED_RETURN`). A program whose return is refused therefore ends, and the machine goes on.
   * `FOS_TRAP:return arch=A attempt=T checked=C refused=C tried=K caught=K first=none ok` reports it: 67 contexts and 10 frames on x86_64, 66 and 12 on aarch64. `first=return:6` names the seventh return as the first that was not caught. The two tasks of scenario 1 run after it, so the way to a program still works.
   * **The call gateway, on every boot (`fos-91zi`):** a program, started like any loaded one, makes a call from its own page, which is no gateway. `loaded_stop`, which decides for every native program, then judges this trap with the gateway laid at 4,098 places: the call comes from each byte of the gateway's page, from the byte before it and from the one after it. At the first byte of a stub it has to be the call of that stub, and at the 4,086 other places it has to be refused. `FOS_TRAP:call arch=A attempt=T strays=4086 refused=4086 stubs=12 called=12 first=none ok` reports it. That Nucleus ends a program whose call is refused has host tests only.
   * Not covered: a `SYSRET` to a noncanonical address, which some processors fault on with the program's stack in RSP. Only the check stands before it, and no probe tries it. Five-level paging has unit tests only.
3. **SMAP `AC=1`, hostile `GS`, and nested NMI across both sides of `SWAPGS` (`fos-n1sn`):** Inject interrupts and nested NMIs during `UserCopy` (`AC=1`) at user mode, pre-`SWAPGS` entry, post-`SWAPGS` kernel body, and pre-`SWAPGS` exit with hostile kernel-shaped user `GS` values; verify `CLAC` on every entry, exact `GS` restoration, selective `AC` restoration only to the matching `UserCopy` window, coalesced nested NMIs without landing-frame clobber, and oracle detection of a seeded `AC` leak or `GS` swap mismatch.
   * **Native, on x86_64 with `probe_nmi=N` in BOOT.CFG:** processor 1 enters a program again and again and copies from its page, once with its own GS base and once between two `SWAPGS`, while processor 0 sends it N NMIs. Then the two change places. The program has a kernel-shaped GS base. Each NMI checks the GS bases, that `AC` and `DF` are clear, and the interrupted registers. The interrupted code checks its registers and its copy afterwards.
   * `FOS_TRAP:nmi arch=x86_64 attempt=T ranges=ok cpu=C sent=K taken=K user=… entry=… swapped=… leave=… copy=… copy_swapped=… kernel=… nested=… last=… abandoned=2 fault=none ok` reports it, one line for each processor. K is N and two watchdogs. The fields after `taken` count the NMIs by the place they came to: the program, the stub before its `SWAPGS`, between the two, before `SYSRET`, the two copies and the rest of the kernel. `nested` ones came while another was handled, and `last` ones after the last look at the pending word. A count of zero fails the line, because that place was not tried.
   * Two images with a wrong stub have to fail: one leaves `AC` set (`fault=flags`), one does nothing for a `last` NMI (`fault=lost`).
   * QEMU's emulation takes an NMI only between blocks of code. With `one-insn-per-tb=on` every instruction is a block. Under KVM the instructions run on the host's processor, which can differ from the emulated one: this is how `fos-dvffv` was found.
   * Not covered: an NMI before a processor has its IDT, an NMI from a device, #MC, shadow stacks.
4. **Interrupted key transition (`fos-vggb`):** Inject an interrupt at every phase of key rotation/context switch; verify the resumed thread retains exclusively its own active keys and zero foreign key bytes survive.
   * **Native, on every aarch64 boot:** the two tasks of scenario 1 also hold what their five keys make of an address, and check it in every round. The kernel then ends the installation of one task's keys after 0 to 10 words and lets the other task go on until the timer interrupts it. That task has to find its own signature each time. Then one bit of each of its ten key words is changed in turn, and the task has to say `keys`.
   * `FOS_TRAP:keys arch=aarch64 attempt=T signs=1 cuts=22 kept=22 changed=10 caught=10 first=none ok` reports it. `first=cut:5:keys` would name the sixth resumption as the first with a foreign key. A processor without the keys prints `signs=0` and zeros.
   * Not covered: a new key for a running program, which no native interface asks for, so rotation has unit tests only. The kernel installs keys with interrupts masked, so the probe leaves the registers as a cut installation would, and does not interrupt it. The strength of the processor's algorithm is not tested.
5. **Loaded program on both guests (`fos-jotdz`):** Host tests refuse each malformed `LoadedImage` before mapping and accept only exact call-gateway sites on both ISAs. The lab loads images into page tables of either ISA and compares each leaf with the image after every step ([vm.md](vm.md), case 19). Both QEMU suites require one `FOS_PROC:exit arch=<isa> attempt=<attempt> pages=335 yields=2 status=0 ok` line on every passing boot and none on a refused one. The program checks its stack, auxiliary vector and data. It writes each of its 300 zero pages and the stack's lowest page with that page's own address and reads them all back, so a missing page, or one frame behind two pages, makes it exit 7 (`fos-xm6wm`). It then checks every register it must keep across each `thread_yield`, so a register clobber or a wrong resume site makes it exit with a nonzero status. Its vector registers, their control words and, on aarch64, the thread pointer must be clear when it starts (exit 11) and keep a pattern across each yield (exit 12, or 13 for the thread pointer, `fos-lsuqz`). Five native controls per guest (`fos-bx7y4`) set `probe_loaded` in BOOT.CFG, so the loader runs a defective copy of the program, each passing every stage before `ready` and failing there with its own reason. A writable code segment (`wx`) and an entry outside the code (`entry`) give `reason=loaded_elf` and no `FOS_PROC` line. An undefined first instruction (`trap`) gives `reason=loaded_refused` and no line. An inverted first data byte (`status`) gives `reason=loaded_status` after exactly `FOS_PROC:exit arch=<isa> attempt=<attempt> pages=335 yields=0 status=6 ok`. `kernel` reads the registers of the local APIC, or on aarch64 of the first serial port, a page that the kernel's root always has (`fos-gmu0o.3.3`). The page has to be missing for the program, which gives the same result as `trap`. If the processor finds it and refuses the access, the program was not on its own root, and Frame ends the boot with `reason=loaded_foreign_page`. On x86_64 a sixth control, `divide`, divides by zero at the entry and gives the same result as `trap` too (`fos-yyv4z`). **Killing and restarting it (`fos-lbmwn`):** Each loaded instance runs in its own process region, which holds one read-only copy of a fresh root handle. Under `supervise=restart` the supervisor kills the first instance when it makes its first `thread_yield`. The instance is never resumed. Nucleus cancels its region and ends its thread where it trapped, and the region drains, finalizes and closes. With that its space ends, and its pages go back to the pool. The tombstone must say the region was cancelled, charge exactly the call it made plus its teardown, and record no leak. The instance's handle must no longer read or authorize, while the root's own handle to the same object still reads. Nucleus then loads the image again into a fresh region with a fresh grant. Before that instance starts, the killed instance's handle must still be dead, and in a different table. The restart runs to the usual exit. Any failed check fails the boot at `ready`. Frame prints `FOS_PROC:kill arch=<isa> attempt=<attempt> pages=335 yields=1 ok` before the exit line. Frame's record accepts one kill, only of a live program that has yielded, and only then a fresh start. Each QEMU suite runs one supervised boot and requires both lines in that order and the usual ready record. It runs a second one with `personality=linux` (`fos-lsuqz`): the program has no gateway, so it makes its calls as `sched_yield` and `exit`, and on x86_64 it also has FS base set, sees an upper-half address refused with `EPERM` and reads through FS after each yield. The first instance is killed with a pattern in every vector register, which the second must find clear. Both lines then read `pages=335` on x86_64 and `pages=336` on aarch64, whose one more page holds the signal trampoline, because no page of the `mmap` pool is mapped until `mmap` gives it out (`fos-1njuo`), and end in `personality=linux ok`. Every other passing boot must report no kill line. A native seed whose grant the kill does not reach fails that boot at `ready` with `reason=loaded_kill`, after the kill line and with no restart.
6. **Second watchdog after abandonment (`fos-yr6x`):** Trigger a watchdog NMI that abandons a hung component/context through the architectural `IRETQ` retirement trampoline, switch to a fresh context, and trigger a second watchdog; verify the abandoned stack is never resumed and the second watchdog fires cleanly.
   * **Native:** the same probe then starts a component that never returns, on a stack of its own, and the other processor's NMI ends it: the handler makes the `IRETQ` return to the component's caller. A second one is ended in the same way, so the first left neither the latch nor NMI blocking behind (`abandoned=2`). The component is a loop in Frame. Finding a real one that hangs, and restarting it, is the work of its supervisor.

7. **Exceptions at every instruction of the entry part (`fos-gmu0o.3.3`):** The model reads the assembly text of the kernel's own source file and runs it, one instruction at a time, on a processor with registers, flags, root, GS bases and memory (`tests/two_roots.rs`, x86_64). Every address that an instruction uses belongs to the entry part, to the kernel or to a program, and an access that the root of that moment does not map is a finding, as is one to the words of another processor. The ways are a call, each vector of the text from a program, from the kernel and in place of the last `IRETQ`, the end of a turn, an interrupt after which the program goes on although another one ran in between, a `#DB` on the first instruction of a call, and a program that jumps into the NMI's own code. Before each instruction comes an NMI, inside it another one, and for each kind of interrupted code a third. Each has to give back the whole state that it found, and to leave the next one a way in. The test fails if an instruction of the text never ran, or ran with NMIs let in and never had one before it. Planted mistakes are changes of that same text, each of which the model has to find: among them an NMI that decides by the saved CS alone which root it has, one that does not give back the root, one that gives it back too early, one that takes a program's PC for its own, and an entry that uses the kernel's stack before it has the kernel's root. The model does not know speculation, so it says nothing about the `LFENCE` in the timer's stub. The model also asks the kernel's own check of an NMI (`NmiWindows`) at each of these places, and what it says about the root, the GS bases and the kind of code has to be the model's truth. That check is a list of address ranges, and a second test takes ranges away or moves an end by one instruction, and the comparison has to notice each change. The x86_64 guest's probe of scenario 3 uses the same check on the hardware's root, for which each of its two processors enters its program with a top-level table of its own.
   * **aarch64:** a model of its own runs the vectors, the way out and the handlers' stubs from the text of `hw/entry.rs` and `hw.rs`. Here nothing interrupts the entry part, so the ways are the exceptions themselves: a call, a fault and an interrupt from a program, a fault and an interrupt of the kernel's code on either stack pointer, the vectors that nobody expects, and an `ERET` that the processor refuses. The value of `TTBR0_EL1` changes for the model at the next `ISB`, and an access before that may meet either root, so it has to be right for both. The stack pointer has to be aligned whenever it is used, and the handlers put noise into every register that a call may change. The test fails if an instruction never ran. A second test leaves out one instruction at a time, all of them in turn, and the model has to notice each.

## Open questions

* **`OQ-TRAP-01` (default, owner: kernel):** Default x86_64 linear address width for `G1` bring-up. Default: 48-bit canonicality (`LA48`, bit 47 sign-extended), parameterized by `AddrWidth::{Bits48, Bits57}` so 5-level paging (`LA57`) validates with the same logic.
* **`OQ-TRAP-02` (default, owner: kernel):** Whether `G1` QEMU guest user-mode bring-up enters ring-3 / EL0 via `IRETQ`/`ERET` for first entry and returns via `SYSCALL`/`SVC`. Default: yes — first entry uses validated `IRETQ` (`x86_64`) / `ERET` (`aarch64`), and syscall entry uses `SYSCALL` (`x86_64`) / `SVC` (`aarch64`) with checked return.
