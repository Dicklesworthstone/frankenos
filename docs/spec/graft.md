# Graft compatibility evidence

## Scope

[GFT.01, G0](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (`fos-yrvoc`, §§14.2,
14.4–5, 14.12, 32.7 and Appendix B) covers a Linux process in a single zone.
Graft consumes the Nucleus capability interface, one confined instance per
zone (DEC-06). A zone-local descriptor,
PID or credential conveys no host authority. This increment checks the
inputs and output of the table generator and probes a Linux incumbent. It implements
no syscall or zone.

## Objects and transitions

Freeze a separate census per ISA and corpus, including binary identity,
calls, flags, ioctl requests and synthetic paths. Freeze the pass list
before running either side. Preserve each unsupported or unobserved case.
Only a reviewed change under B.8 may change membership.

| Tier | Workload and first gate | First positive path under /proc/self | Negative control |
| --- | --- | --- | --- |
| 0 | Static Rust and musl, BusyBox at G1 | status | fos-missing-status |
| 1 | Dynamic glibc, shell, package manager at G2 | limits | fos-missing-limits |
| 2 | Toolchains and language runtimes at G2 | statm | fos-missing-statm |
| 3 | Sandboxes at G2, namespaces, tracing and rings at G3 | uid_map | fos-missing-uid_map |
| 4 | Permanent refusals under B.3 | None | /dev/kvm hidden by zone policy |

The [probe registry](../../registries/linux_abi.toml) names the source
for each ISA. The first four tiers each require two observations per ISA,
16 in all. Tier 4 adds one policy refusal per ISA, never a successful
device access. Keep those two separate from the 16 incumbent observations.
The full workload denominators remain unknown until tracing. The path
samples cannot substitute for them.

The first flag group records the three named file access modes from
[open(2), File access mode](https://man7.org/linux/man-pages/man2/open.2.html#NOTES).
These are alternative encodings of the same field. Combining read-only
and write-only does not request read-write. Keep the unnamed special mode
outside this group. Each ISA needs its own value and source. The static
check compares both generated modules against the published encodings.
The Linux control reopens a private memory file in each generated mode,
checks reads and writes independently, and verifies the final byte.
Count the six operations per ISA separately from the path inventory.

The first number inventory covers 22 calls for identity, descriptors,
memory files and pipes. On Linux, `python3 -IB scripts/probe_linux_abi.py`
uses [strace -n](https://man7.org/linux/man-pages/man1/strace.1.html) on its
own child. The child checks visible data and return values. The tracer
keeps only the ordered names and numbers of successful calls between two
markers. A missing event, reordered operation, inconsistent repeat or
number collision invalidates the trace. Failure to run the observer gives
no evidence. Never retain paths, arguments, addresses, descriptor values
or process IDs.

Keep separate Linux observations for x86_64 and aarch64 in
`registries/linux_abi_observations.json`. Each source identifies this probe
version and its ISA. Check the registry and generated lookup against every
observed pair, including number zero. The initial rows are all absent in
Graft. Linux observations grant no implementation, decoder or tier credit.

The first layout is `struct stat` as the host C library's file-status call writes it
(`fstat` on musl, `newfstatat` with discovered `AT_EMPTY_PATH` on glibc). The two ISAs
diverge: the order of mode and link count differs, as does the stride.
`scripts/probe_linux_layouts.py` runs as root on Linux. The tracer first
discovers which call and number the host library uses for `os.fstat` (and, for
`newfstatat`, its raw flag argument). A parent then sets two
controlled variants of a private file: size, mode, link count, owner, group,
access and modification times. For each variant it runs CPython's `os.fstat`
plus raw `libc.syscall` into caller-owned buffers prefilled with two sentinel
bytes at four start alignments, and runs `scripts/probe_linux_stat_raw.c`
(which declares no composite type and includes only ISO C11 headers) compiled
independently with both `gcc` and `clang` against the same open descriptor and
discovered call. Every byte up to the stride must be written, nothing before
the start may change, every compiler's raw buffers must match Python's raw
buffers byte for byte and the record must repeat exactly. A field is admitted
only where the library's value for it appears in every raw result, at exactly
one position aligned to its span. A missing, duplicated, misaligned or
cross-compiler/cross-library diverging value rejects the whole record.
The trace must name the same discovered call and number for all 18 Python
events and all 16 events per compiled probe. The probe
keeps offsets, spans, stride, the derived alignment, library and compiler
identities, probe source digests, `byte_identical` status and the ordered call
names and numbers. It never keeps raw bytes, inode, device or clock values,
paths, addresses or descriptors.
`registries/linux_abi_layouts.json` retains the combined dual-library
(`musl 1.2.5` on Alpine 3.22 and `glibc 2.36` on Debian 12) and dual-compiler
(`gcc` and `clang`) observation per ISA, bound to the digests of both
`scripts/probe_linux_layouts.py` and `scripts/probe_linux_stat_raw.c`. Layout
rows in a registry that names its `reference` are admitted only as their own
ISA's retained observation (`probe:sentinel-v1-<isa>`). Each observed field
needs a row, and the generator recomputes every derivation and cross-library /
cross-compiler equality check. An untraceable offset, another probe version, a
missing library or compiler, a non-identical buffer flag, a cross-library or
cross-compiler mismatch, a missing row and a substituted ISA are each rejected.
Spans are lower bounds, not field widths. Inode, device, block and change-time
fields stay unobserved until a probe can control them. `registry-check` applies
the same binding and multi-library/multi-compiler verification to layouts and
constants, independently of the generator. It rechecks each retained
observation's own derivation: one traced call per library across Python and
both compilers, identical `stat` records across `musl` and `glibc` and across
`gcc` and `clang`, `byte_identical == true`, field alignment within the stride,
distinct values, and single bits for open and poll. An ISA-mismatched value or
another probe version is `UnsupportedAbiSource`. An observed fact without a row
is `MissingAbiSource`. A malformed or disagreeing observation is a `ParseError`
on `layout_reference` or `constant_reference`. `scripts/probe_linux_layouts.py` also sentinel-probes `struct epoll_event`
(packed 12-byte stride on x86_64, 16-byte stride on aarch64), `struct utsname`
(six 65-byte NUL-padded slots, stride 390, align 1), `struct iovec` (`iov_base`
and `iov_len`, stride 16, align 8) and the `pipe2` descriptor pair (`read_fd`
and `write_fd`, stride 8, align 4) across both C libraries and both ISAs, with
Tier 0 handlers consuming only generated layout and `O_ACCMODE` constants
(`fos-zfp6a`). These remain Hosted Linux observations and grant no Graft
implementation credit.

The G1 waiting calls also need a measured record for each buffer they
exchange with Linux (`fos-hk5ih`). Include `pollfd`, `timespec`, the two
`timespec` members of `itimerspec`, `timeval`, the kernel signal set, the
address and length passed to `pselect6`, and the counter shared by `eventfd`
and `timerfd`. Measure the kernel signal set independently of the C library's
signal set. Probe both ISAs even where only one uses a particular call.

Discover the waiting calls by tracing library operations. For the four
process queries, take the candidate numbers from the same ISA's retained
syscall census and confirm their names in a new trace before measuring.
Bind each library's call numbers to the registry. Vary the starting
address and fill byte, compare input and guard bytes after each call, and
reject missing, ambiguous or overlapping fields. Use pipes with different
readiness, two controlled file timestamps, a timer with a distinct interval
and first expiration, and a signal mask with both low and high bits. Check
the sizes with invalid lengths. A controlled counter must survive a short
read and use the same byte order on input and output. Check a real timer
expiration too. Compare Python with both compiled callers under each C
library. Retain each compiler's field positions and sizes. Require the
generator and the independent Rust check to agree with every retained
measurement. The guest and shared calls must use the generated constants.

Measure the word that `pselect6` writes and both members of the alarm's
`itimerval`. Use the same buffers for the other structure sizes consumed
by the shared clock and process calls. Check the two resource limits
against the C library and the capability header against successful and
rejected queries. For the old and current capability data and the time
zone, observe only the length of the bytes written. For the robust list,
use the length returned by `get_robust_list` without following the pointer.
These four records describe byte arrays. They make no claim about the
contents or alignment of the structures inside them.

Tier 0 consumes 27 more flag values and two more call numbers. These are 15
errno values, the create, truncate and close-on-exec open flags, three whence
values, four poll bits, two tty requests, and the thread exit and process exit
numbers. No manual page gives their numbers, so
`scripts/probe_linux_constants.py` learns each one from the outside, as root
on Linux. Each value needs a second witness before the probe keeps it:
- An errno value comes from the condition its manual page names, and the C
  library's own name for that value must agree.
- An open flag is the single bit, of 29 scanned, that creates, truncates or
  closes the descriptor on exec.
- A whence value is identified by where it moves an offset.
- A hang-up or error bit is reported when no events were requested. An input or
  output bit must be set exactly when its pipe end is ready.
- The trace recorder names the tty requests and the exit numbers. Raw requests
  must behave as `ioctl_tty(2)` says on a pseudo-terminal and fail with ENOTTY
  on a regular file.
- The process constants (`fos-tak1`) come from children the probe starts. The
  descriptor flag is what `F_GETFD` reports for a close-on-exec duplicate. The
  wait option is the one with which `wait4` returns at once while the child
  still runs. The C library's `posix_spawn` gives the process flags for
  `clone`. To identify thread flags, trace `CLONE_THREAD` with one bit at a
  time. None can supply both missing prerequisites. Compare the names with
  Python, the mask and pointers of a real thread with the decoded trace,
  and the two TID stores with what a child writes in shared memory.
  `CLONE_LIBC_EXTRA` names the one unnamed bit the measured musl thread
  passes. A separate child with that bit is still waitable and writes
  neither TID. The raw Tier 0 program checks the clear on exit. One
  signal is the one the parent receives when a child ends, and the other is in
  the wait status of a child that read an unmapped address.
- The socket types are what the C library passes for a pair or a socket it was
  asked for. On a pair of the third type, reads must return one message each,
  drop what does not fit, and find the end after the peer closed.

- The trace recorder names each signal, mask operation, handler and flag that
  a bare call passes (`fos-m9w0`). What a signal then does to a child that has
  said nothing must be what `signal(7)` says, and what an action's flag does,
  tried with and without it, what `sigaction(2)` says.
- The places in a handler's frame come from a short program for each ISA,
  `scripts/probe_signal_<isa>.s`. It faults with a known value in every
  register, and its handler keeps the frame. A place must be the only one that
  holds its register's value. After the handler changes the bytes there, the
  return must change that register and no other.

- The places in `statx`, `statfs`, `rusage` and `msghdr` (`fos-pi7oj`) are where
  the bytes read, for several files, mounts or children, as what the C library
  tells of each. For `msghdr` the trace recorder shows which field a changed
  word belongs to. A place must be the only one that fits, except that
  `statfs(2)` gives the order of two pairs whose numbers were equal here.
- For `getrusage` the trace recorder names each selector the C library
  supplies. All three write the same number of bytes. For `times`, compare
  the raw result and each word in a sentinel buffer with the C library's
  readings on either side. Make the children and then the caller spend time
  in the program and the kernel separately. Each field must have exactly
  one possible offset across those readings at the tick rate from `sysconf`.
- A futex operation is what it does to a second thread that waits, a kind of
  memory advice what it leaves in the page and in `/proc/self/smaps`, and a
  receive flag what it changes in the bytes that stay, the count or the
  descriptor. The trace recorder names each of them too.
- The commands and kinds of record locks (`fos-gmu0o.3.10`) are what two
  processes and two openings of one file may hold beside each other. The trace
  recorder names them and shows which field of the structure a changed word
  belongs to. The process that holds a lock is where the answer names it. No
  test can fill the lock table, so for `ENOLCK` the recorder puts that error in
  place of an answer: it shows the number, not when Linux gives it.
- A kind of access (`R_OK` and its like) is the one that a file with only that mode
  grants. `AT_EACCESS` is the flag that asks for the effective user. The flags of
  `renameat2` are what they do to two names. The trace recorder names each of them
  too. `EBUSY` is the answer to removing the root of a mounted file system.

In either case the C library's constant must name the same value.
`registries/linux_abi_constants.json` retains one observation per ISA, from two
runs on each of two boots. Rows sourced `probe:constants-v1-<isa>` must equal
their own ISA's retained value, and each observed value needs a row. The
values agree on both ISAs except the exit numbers, the frame of a signal
handler and the least size of its stack. The process-exit
calls stay absent.

The generator writes the per-architecture tables (`x86_64.rs` and `aarch64.rs`)
and the module Tier 0 and `fos-boot` consume,
`crates/nucleus/fos-nucleus-region/src/graft_tier0/linux_abi.rs`, from one
registry (`registries/linux_abi.toml`). The full per-ISA Linux `6.12.121`
syscall census is observed from the outside by `scripts/probe_linux_census.py`
via `strace -n` fault injection across `0..512`. First require the tracer to
recognize `removexattrat` and, on x86_64, `uretprobe`, without executing
either call. Knowing a name provides no evidence of a working handler.
Both discovery probes must
confine the scanning child before it accepts a start byte. A
[seccomp filter](https://man7.org/linux/man-pages/man2/seccomp.2.html)
allows only the three calls observed separately for synchronization and
exit. The scan skips those numbers. Before the tracer attaches, a harmless
query must fail with the filter's `EPERM`. Every other number needs a trace
row in order and a matching result in the child. Named calls must show an
injected `ENOSYS`. An unnamed hole must show the filter denial. Loss of the
tracer, a smaller census or a gap in either record invalidates the scan.
The constants probe also confines the child that traces the x86_64
`arch_prctl` options after the dynamic linker has set the thread pointer.
Run these probes in a disposable Linux guest. Only the census probe checks
the three unassigned tail numbers directly, outside the filtered scan.
The constants observation binds its own source and the census source
(`scanner_sha256`). The census is retained in
`registries/linux_abi_census.json` (`379` `x86_64` calls, `322` `aarch64` calls,
`57` `x86_64`-only calls citing `syscalls(2)` on `aarch64`). Every row carries
its Appendix B functional group (`30` groups), planned delivery tier (`target_tier`),
closed-vocabulary argument signature (`args`, `0..=6` `ArgKind` entries from
POSIX and manual pages), and live status: the `21` permanent Tier 4 policy
refusals of Appendix B.3 (`status = "refused"`, `tier = 4`, `refusal_errno` in
`{"EPERM", "ENOSYS"}`), and all other `358` calls kept `status = "absent"` at G0
until real handlers qualify. From that single registry, `scripts/gen_linux_abi.py`
emits per-ISA number lookup (`lookup_after_filter`), typed argument decoders
(`ArgKind`, `DecodedArg`, `DecodeOutcome`, `decode_after_filter`), `LAB.09`
fuzzing descriptors (`FUZZ_DESCRIPTIONS`), Appendix B coverage summaries
(`COVERAGE_TIERS`, `COVERAGE_GROUPS`), and the twelve §14.2 Nucleus interface
requirements (`NUCLEUS_INTERFACE_REQUIREMENTS`, `GFT-REQ-01`..`GFT-REQ-12`).
Each ISA gets a number-to-call lookup, and every flag is typed for the
Graft boundary. A flag sits in the shared module only while both ISAs observe
the same value. A divergent flag therefore stops compiling instead of borrowing
the other ISA's value. Tier 0 re-exports the generated names and defines no
ABI constant or numbered dispatch of its own. The GFT.01 suite regenerates the
module and requires it byte for byte. It rejects a hand edit, a lookup missing
one Arm row, a handwritten constant in Tier 0 and a changed call status.
`fos-boot` consumes the same generated `linux_abi` module (`fos-58ky4`,
enforced by `scripts/test_graft_spec.py`), with zero handwritten Linux ABI
constants, layouts or numbered dispatch tables. `registry-check` independently
verifies `registries/linux_abi_census.json` against `registries/linux_abi.toml`,
tier/refusal boundaries, argument kinds, and `FOS-INV-10` Graft dependency edges.

For GFT.03 a claim of `partial` or `implemented` also requires a verified
Native run for that syscall, architecture and source tree. Linux observations
establish ABI facts only. A handler path or a probe label supplied by the
candidate cannot attest execution. The static GOV.02 checker has no verified
per-call guest results as inputs. After checking provenance it rejects either
claim with `MissingGateResult`, even when both numbers match the census.
The live guest table reports progress independently of registry promotion.

Capture the raw entry including architecture, instruction pointer, call
number and six full-width arguments. Run the inherited filter stack first,
including after debugger substitution. Only on allowance look up the number,
decode, check the zone grant and dispatch. Linearize at the underlying
capability operation. A denied filter action performs no lookup or gap write.

The lab and the boot kernel decide these groups of calls with the same code
(`fos-gmu0o.3.7`), and neither decides a call of these groups itself:

- Time, identity and random bytes (`getrandom`): `graft_tier0::calls::answer`. Each
  embedding supplies its memory, clock, way to wait and source of random bytes
  through the `Caller` trait. `getrandom` gives all the bytes that it is asked for,
  in pieces of 256.
- The processors (`sched_getaffinity` and `sched_yield`): `graft_tier0::calls::answer`
  too. Every process of a zone may use all processors of the zone's grant, and the
  set has a word of 64 bits for each 64 that the machine lists. The lab has one. A
  Linux kernel built for more processors than it finds can write more words: x86_64
  6.12.123 gave 32 bytes for four processors, aarch64 6.12.115 gave eight. A
  child that ended is asked about like one that runs until it was waited for. The
  answer to `sched_yield` is always 0, and each embedding decides on its own who
  runs next.
- For [thread creation](https://man7.org/linux/man-pages/man2/clone.2.html)
  (`fos-tak1`), require VM, FS, FILES, SIGHAND and THREAD together. SYSVSEM
  shares the empty adjustment list. Recognize the measured library bit only
  in the library combination. A new TID shares its process ID, parent,
  address space, descriptor table, working directory, limits and signal
  dispositions. Reserve a bounded register slot before publishing the TID.
  The parent gets that TID and the new thread gets zero on its own stack.
  TLS and the child TID address exchange positions between x86_64 and arm64.
  Copy four bytes for a requested TID store, to the parent before returning
  and to the child before its first instruction. Neither store grants access
  to an otherwise inaccessible address. A fault on a TID store leaves the
  created thread alive. The Linux x86_64 probe with shared memory and both
  stores requested returned a new TID for every combination of writable and
  null addresses. Only the writable words changed.
- [`set_tid_address`](https://man7.org/linux/man-pages/man2/set_tid_address.2.html)
  replaces the caller's clear address. On `exit` with a sibling still alive,
  clear four writable bytes there and wake one shared futex waiter. Retire
  the caller's registers. Only the last thread or `exit_group` ends the
  process. The parent gets the low eight bits of the exit code. No individual
  thread is a child for `wait4`.
- Waiting for a child (`wait4`, `fos-v32sw`, `fos-1sq19`) goes through
  `graft_tier0::process_calls::wait4`. Each embedding supplies the caller's
  children through the `Parent` trait. The boot kernel asks `process_calls::find`
  again to learn whether a waiting parent can go on. Of several matching
  children that ended, the one made first comes first. Until one is reaped,
  neither output is touched. Reaping removes the child and adds its CPU time
  to the parent's account even if both output addresses are null or a copy
  fails. Copy the status first, then the 144 bytes of `rusage`, skipping null
  addresses. A bad status address leaves usage alone. A bad usage address
  leaves the status written. When the destinations overlap, usage wins.
- Each process keeps its own user and system time and a separate sum for the
  children it has reaped. Fork starts both at zero. Exec keeps both. A parent
  receives the sum of the two accounts of just the child it reaps. This
  includes descendants that child waited for. Add nanoseconds before
  truncating each time to seconds and microseconds in `ru_utime` and
  `ru_stime`. The fields we do not measure are zero. The lab charges a
  virtual nanosecond per instruction, charging the system call instruction
  to the handler. Advancing the lab clock during a wait costs no instructions.
  The guest uses the [boot CPU's clock](time-and-irq.md). The Tier 0 guest
  check also runs a single-threaded parent that prints its child's exit code
  and asks for the time of a sleeping child and one that loops until an alarm.
  Only this extra boot uses QEMU's single-CPU instruction clock, four virtual
  nanoseconds per instruction. A pause of the host cannot spend the child's
  alarm in a call. Require the full sleep outside the child's CPU time and
  at least the alarm interval inside the other child's CPU time. This tests
  accounting on the boot CPU and says nothing about hardware speed.
- `getrusage` reports the process's own times for `RUSAGE_SELF` and
  `RUSAGE_THREAD` (one thread), or the sum for children already reaped for
  `RUSAGE_CHILDREN`. An unknown selector fails with `EINVAL` before any
  copy. `times` reports the same four totals in whole clock ticks, truncating
  after summing, and returns elapsed ticks since the machine started. A null
  destination skips only the `times` copy. Both calls include the active
  turn and leave the accounts unchanged.
- Calls on open files (`read`, `write`, `pread64`, `pwrite64`, `readv`,
  `writev`, `preadv`, `pwritev`, `lseek`, `ftruncate`, `fsync`, `fdatasync`,
  `sync`, `syncfs`, `getcwd`, `pipe`, `pipe2` and `close`):
  `graft_tier0::file_calls::answer`. It decides what is refused and in
  which order. Each embedding supplies its files through the `Files` trait and
  moves the bytes. On an anonymous pipe or a FIFO, count all vectors of one
  write together. Up to 4096 bytes go in together or none do
  ([pipe(7)](https://man7.org/linux/man-pages/man7/pipe.7.html)). A reader sees
  only the bytes that were there at the start of this transfer. A fault in the
  second part of a short read may leave the first part in the caller's memory.
  It does not take those bytes from the queue or wake a writer. A write fault
  leaves no new bytes or wakeup. A transfer of zero bytes on a valid end
  succeeds even with no peer. Test both kinds of pipe with the same program
  on Linux, in the lab and against the boot handlers.
- Descriptors and their copies (`dup`, `dup2`, `dup3`, `close_range`, and `fcntl`
  with `F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL` and
  `F_SETFL`): the same function. A descriptor has its own mark for closing when
  another program starts. The place in the file and the flags that `F_GETFL`
  reports belong to the open file, so all copies share them and another opening
  does not. `F_SETFL` changes `O_APPEND`, `O_NONBLOCK` and `O_NOATIME`, and ignores
  the access mode and the flags that count only while opening. A write to a file
  that appends goes to its end, also one that names a place. With a descriptor
  for the path alone, only copying it and asking for its flags work.
- Files in memory (`memfd_create`, and `fcntl` with `F_ADD_SEALS` and `F_GET_SEALS`):
  the same function. Such a file never has a name in a directory, so no rule of
  Landlock is asked about it, also when it is opened once more through
  `/proc/self/fd/N`. The link there reads `/memfd:NAME (deleted)`, and a `linkat` of it
  is `EXDEV`. What refuses the call comes in this order: a flag that is none, or
  `MFD_EXEC` together with `MFD_NOEXEC_SEAL`; the name in memory; a name of more than
  249 bytes; no free descriptor. In the boot kernel its bytes come out of the zone's
  home, which `/dev/shm` shares ([memory filesystem](memfs.md)), and go back with the
  last descriptor. The lab gives one 256 bytes, and no right of the zone is asked for
  there either. Neither has huge pages, so `MFD_HUGETLB` is `EINVAL` with a record
  where Linux may have them. With more bits, which may say how large the pages are to
  be, that comes before the name. A file in memory is not the program that the
  instance was started from, so `execve` of one is `EACCES` with a record.
- Seals only grow, and `F_SEAL_SEAL` ends that. A file that was not made for sealing
  begins with it, and so does each named file in `/dev/shm`. Every descriptor and every
  opening of a file has the same seals. A write of no bytes passes any seal. A write
  that would cross the end of a file sealed against growing writes nothing, and the
  bytes in memory are looked at before the seal. Both are as in Linux 6.12. Linux 7.0
  writes the whole pages before the one with the end, and has the seal come first.
  `F_SEAL_EXEC` keeps the bits that let somebody run the file, and if one of them is
  there the content is sealed too. Opening with `O_TRUNC` empties a file that is sealed
  only against writing or growing, and is `EPERM` where the seals keep it from
  shrinking, unless it is empty. As no memory is shared, `F_SEAL_FUTURE_WRITE` does the
  same as `F_SEAL_WRITE`, and no mapping keeps a seal from being set. A shared mapping
  that could write to a file sealed against writing is `EPERM`, as on Linux.
- Opening a path (`openat`, `openat2`, and the older `open` and `creat`):
  `graft_tier0::name_calls::answer`, with `graft_tier0::file_calls::Opening` for the
  flags. What refuses the call comes in this order: the flags, the path in memory, an
  empty path, no free descriptor, the directory that the path starts at, the way, and
  what is there. So nothing is made or emptied for a program that has no descriptor
  left. `Opening` decides which flags count, whether the last name in the path may be
  a link, and what happens with what is there: open it, empty it, make it, or refuse.
  Each embedding says what it found and whether the program may read, write or add
  it, and then does what it is told. A policy of the zone or of Landlock is asked after
  that. A new file gets the mode without what the `umask` takes away.
  A file that a descriptor is open for can be opened once more through
  `/proc/self/fd/N`. A policy is asked about its path as for any other `open`, also for
  the console (`/dev/console`), so a program that may only read there gets no right to
  write by it. An anonymous pipe has no path. A FIFO has a name and the policies on
  that name apply.
  All names of a FIFO lead to one queue for that inode in the zone. Its last
  unlink releases the name. Its last open end releases the bytes. A descriptor
  for the path alone counts for neither reading nor writing. A blocking open for
  one direction waits for the other end, even if it closes before the caller
  runs again. During the wait a second thread that shares the table cannot use
  or close the number. Allocation skips it and `dup2` or `dup3` onto it returns
  `EBUSY` (the race in [dup(2)](https://man7.org/linux/man-pages/man2/dup.2.html)).
  A fork during the wait gives the child neither the number nor the opening.
  An interrupted open releases both. On success the waiting thread publishes the
  original number with its requested flags. Test with a writer that closes before
  the reader runs again, and a duplicate on each side of the wait.
  Opening for both directions never waits. A nonblocking writer
  without a reader gets `ENXIO`. A nonblocking reader can open alone. With no
  writer it reads to the end, but `poll` shows a hangup only if a writer has
  been there since this opening, independently for each reader. While a writer
  is present an empty read waits or gets `EAGAIN`. A copy of a descriptor shares
  its opening. File offsets, truncation and sync have no place on the queue.
  `Calls::fifos` asks Linux and both embeddings about the same calls.
  `openat2` first reads its `struct open_how`: fewer than 24 bytes are `EINVAL`, more
  than a page is `E2BIG`, and so is anything but zero after the 24 bytes, even if the
  memory ends behind it. It refuses a flag, a mode or a way that it does not know,
  every flag that `O_PATH` would set aside, `RESOLVE_BENEATH` together with
  `RESOLVE_IN_ROOT`, and with `EAGAIN` `RESOLVE_CACHED` where a file would be made or
  emptied. All else is as in `openat`.
- Following a path: `graft_tier0::name_calls::walk`, for every call that takes one,
  `openat` and `execve` too (`fos-4l01l`). It starts at the root of the zone, at the
  working directory or at the directory that the call's descriptor has open, and goes
  one name at a time. Each step, also one that is `.` or `..`, needs the right to search
  the directory that it starts from. `..` leads to the directory above the one that was
  reached, and at the root stays there, so no path leads out of the zone. A symbolic
  link on the way is always followed. One at the end is followed if the call follows
  links or a slash comes after it. What it says goes on from the directory that has it,
  or from the root. One path goes through at most 40 links, and the next one is
  `ELOOP`. A path and what a link says have at most 4,095 bytes, and a name 255; beyond
  that the answer is `ENAMETOOLONG`, but `ENOENT` under `/proc` and `/sys` and in a
  directory that was removed. Each embedding takes the single steps through the `Names`
  trait. A link under `/proc/<pid>/fd` leads to what is open and not to the path that
  the link shows. If a rule of Landlock binds a program and not the process `<pid>`,
  then these links, `exe`, and an `open` of `maps` or `auxv` there are `EACCES` with a
  record, whatever the rule is about (`landlock(7)`). `lstat` of a link and the other
  texts are not. A rule from before a `fork` binds both processes.
- `symlink` and `symlinkat` read what the link is to say before the path that it gets,
  and nobody looks for what it leads to. `link` and `linkat` find the file before they
  look at its new name. A symbolic link gets the second name for itself unless
  `AT_SYMLINK_FOLLOW` is there. What refuses them comes in this order: an unknown flag,
  the old path, the way to the new name, a name that something has, a slash after it, a
  read-only file system, another file system, a policy, the modes, a directory, and a
  file whose last name was removed. A file is on the volume until its last name is gone
  and nobody has it open. It has at most 65,000 names there, as on ext4 under Linux, and
  one more is `EMLINK`.
- `O_PATH` with `O_NOFOLLOW` opens a symbolic link itself. The descriptor says what the
  link says and what it is, also after a rename and after its last name is gone, and gives
  it another name with `AT_EMPTY_PATH`. There is nothing to read in it. The link under
  `/proc/<pid>/fd` that stands for it leads to it, and an `open` of that is `ELOOP`
  without `O_PATH`.
- The working directory and an open directory are the directory and not its name
  (`fos-66wle`). They follow a rename, also of a directory above, by whichever
  process. After its removal the program is still in it, or has it open: `.` is that
  directory, with a mode, times and no links, `..` is the one above, there is no name
  in it and none can be made, and `getcwd` answers `ENOENT`. Another directory that
  gets the same name is not it. A child starts in its parent's directory, and where
  one of them goes afterwards does not concern the other.
- Names in directories and modes (`mkdir`, `mknod`, `rmdir`, `unlink`, `rename`, `access`,
  `chmod`, their `at` forms, `renameat2`, `faccessat2`, `fchmod` and `umask`), and
  `chdir`, `fchdir`, `truncate`, `readlink` and `readlinkat`:
  `graft_tier0::name_calls::answer`.
  It takes a path apart into the way to a directory and the last name, and decides
  what is refused and in which order: unknown flags, the path, the way to the
  directory, a last name that is `.`, `..` or the root, another or a read-only file
  system, what is there, slashes after the name, a directory that would move into
  itself, a policy, the modes, and last what kinds of file meet. For `rename` the way
  of the old path comes before anything about the new one. Each embedding supplies
  its directories through the `Names` trait: it finds the directory and what is in
  it, says whether a policy (of the zone, or of Landlock) or a mode is in the way,
  and then makes the one change that it is told. Only the embedding knows whether a
  directory that is to go still has something in it. A file whose last name is
  removed stays as it is for whoever has it open. In the boot kernel the Warden
  decides on each change to the persistent volume and has a record of it.
  `mknod` and `mknodat` take a type and the mode before the umask. Without a type
  they make a regular file. They can also make a FIFO or a socket inode. The latter
  has no listener. A FIFO has no file data on disk. Each kind needs its own Landlock
  right to make the name, also to add a hard link or move the name to another
  directory. A directory request gets `EPERM` and any unknown type gets `EINVAL`
  before lookup. A final link, even a dangling one, occupies the name. An existing
  name gets `EEXIST` before the mode of the directory is checked. Section 18.8
  forbids creation of block and character devices on the volume. Refuse them with
  `EPERM` and record the refusal, including character device 0,0 which the Linux
  memory file system lets this user create. No device number grants authority.
  `Calls::nodes` checks the types, modes, times, names and refusals on both ISAs.
- A zone has its own `/dev/shm` (§§14.3, 16.2, 18.8). Its regular files live
  in the [memory filesystem](memfs.md). Like a pipe within the zone, they
  never leave the region (R1). No name leads to another mount by a hard
  link or rename. A copy out still needs the destination's authorization.
  Search, owner modes, the umask and Landlock apply here too, including
  through `/proc/self/fd`. No program can execute from this mount.
  The boot instance funds 16 names, 16 inodes and 512 KiB of file contents.
  Charge holes too. Refuse excess growth with `ENOSPC`. Compare the entire
  UTF-8 component. Refuse names that exceed the boot path buffer, even when
  their prefix names a file. Subdirectories, new symbolic links and special
  files on this mount are outside this increment, as are file mappings.
  A fork or a duplicate shares an opening and its position. Another open
  has its own position, even via the descriptor directory. All names and
  openings of an inode share its length, data, mode, times and locks.
  Renaming over a file detaches its old openings from that name. Exchanging
  two regular files swaps the names in one step, including in a full mount.
  An unlink and a new file at the same name cannot redirect a live opening.
  `fsync` has no disk work. At zone exit, close the remaining openings and
  retire the mount with no allocation. Require its home to close at zero.
- Path lookup and access checks continue through `name_calls`.
  `chdir` and `fchdir` need the right to search the directory each time, whoever
  opened it. `truncate` refuses in this order: a length below zero, the path, a
  directory, anything else that is no regular file, a read-only file system, a missing
  right to write. A Landlock rule set that handles `LANDLOCK_ACCESS_FS_TRUNCATE` is
  asked for that right by `truncate`, and by `ftruncate` as it was when the file was
  opened. `readlink` looks at the size first, which is an `int` above zero, then finds
  the file, refuses what is no link (`EINVAL`), and only then looks at the buffer. The
  text ends where the buffer does, without a NUL. An empty path means the link that the
  descriptor was opened for with `O_PATH` and `O_NOFOLLOW`, and is `ENOENT` for any
  other file.
- What a file is, and its times (`stat`, `lstat`, `fstat`, `newfstatat`, `statx`,
  `utimensat`, `utime`, `utimes` and `futimesat`, `fos-k2d41`):
  `graft_tier0::stat_calls::answer`. It finds the file as the calls on names do,
  through the same `Names` trait, and asks the embedding through the `Stats` trait
  what it is. The structures are written here, with every field from the generated
  tables. Two files have two inode numbers, a file keeps its number, and `fstat` and
  `stat` say the same of it: a new file that is not on the volume yet goes there
  before anybody is told its number. A call that sets times is refused in this
  order: times that cannot be read, an unknown flag, the path, nanoseconds that are
  no part of a second, a read-only file system, and a file of somebody else. Nobody
  but the owner sets a time of choice. Who may write the file may set both to now.
  If both times are to stay (`UTIME_OMIT`), nothing else is looked at.
  `statfs` and `fstatfs` are there too. They find the file, then ask the embedding
  what its file system holds, and look at the buffer last. The volume counts its data
  blocks. All others say 0 for every count, as Linux does of `/proc`, `/sys`, pipes,
  sockets and what has no name. On Linux `/dev` has a limit and tells it; here nothing
  is kept there. The boot image is of a kind that Linux does not have, so its number is
  the eight bytes that it begins with. No file system here has a number of its own
  (`f_fsid` is 0), and `fstatfs` takes a descriptor from `O_PATH`.
- When the times change is the embedding's part, and the rows hold both to it. A
  write of at least a byte, a new length and `O_TRUNC` change the modification and
  the change time of the file, also if it is the same afterwards. A new, a removed
  and a renamed name change both times of the directory that it is in. A new mode, a
  new or lost name and a call that sets times change the change time. A new file has
  the same moment for all of its times, and that is its time of birth for `statx`.
  A time is taken when the program makes the call, not when the bytes go to the disk.
- Memory (`mmap`, `munmap`, `mprotect`, `madvise` and `brk`):
  `graft_tier0::memory_calls::answer`. It decides what is refused and in which
  order, where a mapping goes, how far the heap reaches, and which bytes of a file
  a mapping gets. Each embedding supplies its pages through the `Memory` trait:
  which ones the program has, and how to give, take or protect a run of them. A
  mapping without a usable hint goes to the highest free place. A private mapping
  of a file is a copy of the file as it is at the call. `mprotect` over a hole
  changes the pages before it and answers `ENOMEM`. `madvise` with `MADV_DONTNEED`
  over a hole empties the pages on both sides and answers `ENOMEM`; `MADV_FREE`
  and the advice about reading ahead change nothing. No page becomes executable
  that is not so already (`FOS-INV-11`): the program is told `EACCES`, and the
  boot kernel records it in the Witness, the lab as a gap.
- File locks (`flock` and the six lock commands of `fcntl`, `fos-gmu0o.3.10`):
  `graft_tier0::lock_calls::answer`. One table, `Locks`, holds the record locks of
  processes, the byte ranges of open files (`F_OFD_*`) and the locks of `flock`.
  The first two exclude each other, `flock` meets only itself. The table decides
  what is in the way, how a new range splits or joins the owner's others, and
  what a close ends: any descriptor of a file that a process closes ends the
  process's record locks on it, unless the descriptor is for the path alone, and
  the last descriptor of an opening ends the locks of that opening. Each embedding
  says through the `Locking` trait which file and which opening a descriptor has,
  and tells the table about each close. A call that has to wait gives
  `Outcome::Wait` with the lock it wants. The boot kernel parks the process until
  nothing is in the way, a signal comes or it is told of a deadlock.
- Datagram sockets over IPv4 (`bind`, `connect`, `getsockname`, `getpeername`,
  `shutdown`, `sendto`, `recvfrom`, `sendmsg` and `recvmsg`, and `read`, `write`,
  `readv` and `writev` on one, `fos-no9pa`): `graft_tier0::datagram_calls`. The
  sockets and what waits in them are in NET.01's `DatagramTable` ([net.md](net.md)).
  The module decides what is refused and in which order, how an address and the
  parts of a message are read and written, what happens to a datagram that does not
  fit, and what `poll` reports. Each embedding supplies through the `Datagrams`
  trait the address of the card, a port that nobody can guess, and the ways to send
  to another machine and to hear from it. The embedding is told where a datagram
  came from before the program sees it, so that a label can rise first; one that the
  program may not see waits on. A datagram for a socket of the same machine never
  reaches the embedding. What Linux would do and nothing here does is a typed
  refusal with a gap record.
- Sockets for connections over IPv4 (`fos-zqnn7`): `graft_tier0::stream_calls`. A
  `Connection` remembers what the socket has been through: whether it listens, asks
  or is connected, what `shutdown` has ended, and which error nobody has been told
  yet. It decides what `connect`, `listen`, `read`, `write`, `shutdown`,
  `getpeername`, `SO_ERROR` and `poll` answer, and in which order it is told that a
  connection was refused or reset. The embedding has the connection itself. It says
  when the peer has answered or gone, how many bytes wait and whether there is room
  for more, and it waits where a call has no answer yet.
- Local streams (`fos-8sgz`, plan §14.6 and Appendix B.2) live in one zone.
  For both `socket` and `socketpair` distinguish an invalid type field,
  an unsupported protocol and an unsupported type. On Linux 6.12.121 a
  stray flag prevents any write to the pair array. Otherwise the call
  writes the two proposed numbers even on a later type or protocol
  error, leaving both free. Probe that order with an inaccessible array
  too. A fault on the second number leaves the first one in memory.
  If only one descriptor is available, expect `EMFILE` before either
  write. In this family `SOCK_RAW` names a datagram.
  Use `stream_calls::local` before a connection and the two ends of
  `socket_pairs` once there is one. Even an unaccepted connection owns both
  ends. Its caller can send, shut down or close before the listener accepts.
  Reserve room for the entire connection before anyone can see it.
  A nonblocking caller on a full queue may try again. A blocking caller
  walks the path again when woken. On Linux 6.12.121 after a rename, one
  accept woke one blocked caller. A backlog increase or the last close
  woke both. This held even when a queue stayed full after its backlog
  had been reduced. Neither the rename alone, shutdown nor repeating the
  backlog woke a caller. Check the wakeup after refilling the queue and
  after reusing the listener's open file slot for a full, unlinked socket.
  Closing the last descriptor for a listener resets each caller still
  waiting for acceptance. After an
  `accept` fault copying the peer name the call has taken the connection
  and closed its end. Check the next accept and the caller's next two reads.
  An exhausted descriptor table leaves the connection queued.
  A pathname binding creates a socket on the zone's writable volume under
  the caller's umask, directory and Landlock rights and the Warden. Only
  bind the descriptor after the audit write. A failed receipt after the
  disk change leaves an unreachable node and returns `EIO`. As for other
  volume changes, refuse the next one until the log accepts writes. Check
  write permission on the resolved node when connecting. Only a listener in
  this zone bound to that inode can answer. An unlink, replacement or reuse
  of an inode must never route a new call to the old listener.
  Reuse the number of a watched listener while a duplicate keeps the
  original open. Only the original sends news under its registration.
  Close its last descriptor, reuse its open file slot for another listener
  and require silence until the new listener has a watch of its own.
- Waiting for files, and the files that are made to be waited for (`poll`, `ppoll`,
  `select`, `pselect6`, `epoll_create`, `epoll_create1`, `epoll_ctl`, `epoll_wait`,
  `epoll_pwait`, `epoll_pwait2`, `eventfd`, `eventfd2`, `timerfd_create`,
  `timerfd_settime` and `timerfd_gettime`, `fos-6ne5g`): `graft_tier0::wait_calls`.
  A `Counter` and a `Timer` say themselves what a read, a write or a new time does to
  them. `Sets` holds the entries of every `epoll` set. An embedding supplies through
  the `Waiting` trait what each of its open files shows now, and it parks the process
  until one of the files a call names shows something, a time comes or a signal does.

  An entry belongs to an open file under one number, as `epoll(7)` has it. Another
  number of the same file can have an entry of its own, the entry stays when that
  number is closed and the file is still open under another one, and it goes with the
  last of them. After a fork both processes have the same set.

  What a file *shows* and what is *news* about it are two things. An edge-triggered
  entry is given once for each piece of news, and a file that shows the same as before
  can have news: more bytes in a pipe that nobody has read are news. So whatever
  changes a file says with which bits the change is news. News reaches an entry if the
  entry asks for one of those bits; `POLLERR` and `POLLHUP` always count as asked for.
  The entry then stands in the queue of its set. When the set is asked, each entry of
  the queue is given with the bits that its file shows *then*, or leaves the queue if
  there are none. A level-triggered entry goes to the back of the queue after it was
  given, an edge-triggered one leaves it, and a one-shot entry also gets no more news
  until `EPOLL_CTL_MOD`. News for an entry is news, `POLLIN`, for each set that has
  the entry's set as a file.

  | File | News, and its bits |
  |---|---|
  | end of a pipe to read from | a write that put bytes in: `POLLIN`; the last writer closed: `POLLHUP` |
  | end of a pipe to write to | a read that gave room to a full pipe: `POLLOUT`; the last reader closed: `POLLERR`, `POLLOUT` |
  | counter | an add, also of 0: `POLLIN`; a read that took something: `POLLOUT` |
  | timer | the first expiry since it was read or set: `POLLIN` |
  | socket of a stream | bytes arrived: `POLLIN`, for TCP also after `shutdown(SHUT_RD)`; the peer has read all that waited for it: `POLLOUT`, but not for TCP; each `shutdown`, one's own or the peer's, and the peer's close: every bit. For TCP the peer's `shutdown(SHUT_RD)` is none, nor is its second `shutdown(SHUT_WR)`. The first acknowledgement of one's own FIN and a reset in answer to a send are news with every bit |
  | socket of datagrams | one arrived: `POLLIN`; the peer of a pair read one: `POLLOUT`; one's own send over UDP, or one's own `shutdown(SHUT_WR)`: `POLLOUT`; any other `shutdown` of one's own: every bit |
  | socket that listens | a connection came: `POLLIN` |
  | set | news for one of its entries, or a new or changed entry whose file shows something: `POLLIN` |

  `POLLRDNORM` goes with `POLLIN`, and `POLLWRNORM` and `POLLWRBAND` with `POLLOUT`,
  for the files that show them. An end that has given up its writing hears of its peer as
  before, also that the peer has read all it had been sent.

  Whatever changes a file tells the sets at once, where it changes it. A timer has nobody
  who does that, so an embedding looks which timers have expired whenever it reads the
  clock for one of these calls. A process that waits for a set is woken when the set has
  something to give, not when a file in it shows something.
- Signals and the timers of a process (`rt_sigaction`, `rt_sigprocmask`, `rt_sigpending`,
  `rt_sigsuspend`, `rt_sigreturn`, `sigaltstack`, `kill`, `tkill`, `tgkill`, `getitimer`,
  `setitimer` and `alarm`, `fos-guanf`): `graft_tier0::signal_calls`. `ZoneSignals` holds
  what each process does with each signal and which ones wait, with their origins.
  `Signals` holds the rest of one process: what it blocks, its other stack and its timers.
  An embedding supplies through the `Signalled` trait who runs, whom a number names, the
  stack pointer and the clocks. It hands over the registers when a program goes on, and
  the module writes the frame of a handler into the program's memory or takes one back.

  A signal acts when its process goes on after a call or after its turn, and before its next
  call. A timer may have run out since, so an embedding looks at the timers then: the handler
  runs first and returns to the call, which is made after that. The first call after a handler
  returned is made at once, or a timer that is always due would keep a program from its calls.
  A wait looks at the timers by the program's own time once, when it begins, as that stands
  meanwhile. Of
  several that wait, `SIGKILL` is taken first, then what a faulty instruction sends (4, 5,
  7, 8, 11 and 31), and then the lowest. The handler of each is put on top of the one
  before, so the last one taken runs first unless a mask keeps it back. A signal below 32
  waits once. One from 32 up waits as often as it was sent. What `tkill` and `tgkill` send,
  and the signal of a broken pipe, waits for the thread. All else waits for the process,
  beside that, and is taken after all that waits for the thread. One that stops a process and
  `SIGCONT` push each other out of what waits, whatever the new one does. A signal that is
  ignored is gone at once if it is not blocked, and otherwise when it could act. A child
  whose parent ignores `SIGCHLD` never sends one.

  The signals with which a terminal stops a process (`SIGTSTP`, `SIGTTIN` and `SIGTTOU`) do
  nothing by default. They stop nobody in an orphaned process group (POSIX.1-2017, XSH
  2.4.3), and the one group of an instance is that: nobody else is in its session. They wait
  while they are blocked, and a handler gets them, as probes on Linux 6.12 showed.

  Which calls are made again after a handler with `SA_RESTART` is as signal(7) lists it. A
  wait for a futex is made again only if it has no time, which that page does not say. An
  x86_64 frame whose address of the floating-point registers was set to 0 gives a program
  the ones it started with, and one that is not a multiple of 16 ends it with `SIGSEGV`.

  A zone makes the room for signals that wait before a process starts, so that `kill` never
  fails for want of memory. Once `RLIMIT_SIGPENDING` of the receiver is reached, `tkill` of
  a signal from 32 up is `EAGAIN`. `tkill` of a lower one and `kill` of one from 32 up leave
  it waiting once and without its origin. `kill` of a lower one keeps the origin.

`graft_tier0/linux_calls.rs` holds the calls at their edges with the answers of
a running Linux. The lab, the boot kernel's host tests and the Linux host that
runs the tests of these modules are all held to those rows. The lab has no
devices or sockets, so only the boot kernel and the Linux host answer the rows about
those. What Linux answers about datagrams depends
on the calls before, so `tests/linux_datagrams.txt` holds whole sequences of calls
with the answers of a running Linux, and `datagram_calls` is held to those.
`tests/linux_connections.txt` does the same for connections and `stream_calls`.

For local streams retain the original address independently of the path
that currently leads to the inode (`unix(7)`). A hard link or rename reaches
the same listener. The accepted socket reports its address even after the
listener closes. A late client bind changes what the other end sees.
An unnamed end reports only the family. A pathname ends at the first zero
or the supplied length. Include its final zero in the reported size even
for a full name and a shortened result. Refuse automatic and abstract
binding and abstract connections with a gap. Local datagrams made with
`socket` and rights passing remain outside this increment.

For stream messages (`fos-kd6q3`), replay `tests/linux_stream_flags.txt` from
`scripts/probe_linux_connections.py --flags` against `stream_calls::messages`.
On TCP and AF_UNIX a peek exposes the same bytes and raises the same label
as an ordinary read. It frees no space. A blocking `MSG_WAITALL` read can
span turns. Keep its returned prefix across a signal, end or reset. Respect
both the descriptor's nonblocking mode and `MSG_DONTWAIT` on an individual
call. A TCP peek that would have to wait for more than the whole receive
window cannot make progress. Refuse it before exposing data. An AF_UNIX
peek returns what is there even with `MSG_WAITALL`.

TCP `MSG_TRUNC` counts the bytes without copying them. AF_UNIX copies them.
For one arrival, a fault in a later receive vector leaves the stream queued
and reports `EFAULT` even if an earlier vector was filled. Keep any completed
turn of `MSG_WAITALL`. Test the copy fault with `recvmsg` and make `readv`
one stream read as well.

The same probe's `--readv` cases also exercise the shared copy routine on a
message-preserving AF_UNIX pair and on event and timer descriptors. These
consume the message or count on a fault. Only a timer returns the length
of a nonempty copied prefix. This says nothing about invalid vector tables,
which fail before a read begins.

Only the stream operation that encounters a pending error can take it. A
short AF_UNIX `MSG_WAITALL` ending at a reset takes the error. A short TCP
read leaves it for the next read. A write with `MSG_NOSIGNAL` still reports
`EPIPE`. Urgent data, the error queue, corking and unknown flags require a
typed refusal and a gap record before the message can affect the stream.

On a connection within the zone, distinguish a shutdown from the last close
(`fos-uuabw`). The receive pipe carries the state of that end across duplicates
and forks. A close with unread bytes tells the sender of the loss. Bytes already
sent the other way come first, once, then a read reports `ECONNRESET` once,
then end of stream. A listener that closes or stops accepting resets a caller
still in its queue. Shutting both ways alone gives an ordinary end. When a TCP
FIN already announced the end, a later loss leaves `EPIPE` in `SO_ERROR`.
A TCP write can take the reset. An AF_UNIX write returns `EPIPE` and leaves
the reset for a read or `SO_ERROR`. Poll reports the pending error without
taking it. `tests/linux_socket_pairs.txt` records the call order, returned
bytes and masks observed on both Linux architectures by
`scripts/probe_linux_connections.py`. Replay each sequence on a fresh
`socket_pairs::StreamEnd` and through the boot kernel's Linux calls.

These differences from Linux remain. The CPU-time, alarm and TAI clocks are
refused with `EINVAL`, because the registry has no value for them; `SEEK_DATA`
and `SEEK_HOLE` likewise. Where a program can reach only the first bytes of its
buffer, Linux moves those and returns their number, and both embeddings return
`EFAULT`; `getrandom` gives all bytes before the first one that cannot be reached,
where Linux may stop a few bytes earlier. How large a file may get, and so where
`EFBIG` starts and which offsets `lseek` accepts, depends on the filesystem on
Linux too; the rows leave it out.

The `pwritev` probe in `Calls::open_files` writes two pairs of bytes and then
asks for one byte at an inaccessible address. At offset 3, the four bytes
change `017895678901` to `017458978901` and the file position stays zero.
Require this result in the lab, in the boot kernel and on Linux tmpfs on
each architecture (`fos-wav07`). The Linux test also runs the full program
on its original working filesystem. On Btrfs the same call on Linux
7.0.0-56-generic x86_64 returned `EFAULT` before writing anything. Require
that result and the original bytes there, with the same check on position.
Other filesystems still have to give the four bytes. Determine the mount
from the open directory before any call under test. Neither answer admits
the other, and a missing tmpfs leaves the reference check unsatisfied.

Linux 6.12 takes the count of `preadv` and `pwritev` as a whole word and Linux
7.0 as an `int`. The count of `readv` is an `int` in Linux 6.12 and a whole word in
7.3. Both embeddings do as 6.12, and no row asks. In the first and the last second that
an ext4 inode can hold, Linux 6.12 keeps the nanoseconds and Linux 7.0 drops them. Both
embeddings keep them. The rows ask, so the Linux host asks a file system that has room for
later times. `syncfs` writes back every file of the zone, whichever file system its
descriptor is from. If no descriptor is free, an `open` with an empty path or one in no
memory is refused for its path, as in Linux 6.12; 7.0 says `EMFILE`.
The boot kernel cannot open a link of `/proc` itself with `O_PATH` and `O_NOFOLLOW`,
which is a gap with `EINVAL`.
If the directory above a removed one was removed as well, `..` leads to
that one on Linux and in the lab, and the boot kernel answers `ENOENT`. It also has
no `/proc/self/cwd` and no `/proc/self/root`, and a directory whose path becomes
longer than 69 bytes through a rename counts as removed. On Linux a write, `truncate`
and `ftruncate` by a user take the set-user-ID and set-group-ID bits from a file, and
here they stay; no program here gets another user through them.
A symbolic link of the lab says at most 256 bytes; a longer text is a gap with
`ENAMETOOLONG`.
`renameat2` with `RENAME_EXCHANGE` or `RENAME_WHITEOUT` is a gap
with `EINVAL`. So is making a file whose path, once the links are followed, is longer than
69 bytes in the boot kernel, or whose name is longer than 64 in the lab, and
in the boot kernel one on the volume with other characters in its name than letters, digits,
`.`, `_` and `-`, or one that is more than four names deep. If Linux has put such a file on
the volume, every call that finds it is refused in the same way; if nothing has the name,
a call that only looks for it says `ENOENT`, as Linux does. `fchmod` on a pipe or a
socket changes its mode on Linux and is a gap with `EINVAL` here. A zone has one
user, so no row asks who may remove what in a directory with the sticky bit.
Times come from the date clock that `clock_gettime` shows, which starts at one fixed
date with each start of the machine until `DRV.09` reads the real one, so a file can
be younger than the present. Reading a file or listing a directory leaves its access
time alone, as on a Linux file system that is mounted with `noatime`, and `statfs`
says so. What is not on the volume (devices, anonymous pipes, `/proc`, the boot image) shows
the start of the machine for all of its times, and to set them is a gap with
`EINVAL`. The three streams that a program starts with in the lab have no `stat`,
which is a gap too. A write of a whole file by a native program gives it one moment
for all three times. The volume
keeps what ext4 keeps: from 2^31 seconds before 1970 to 15,032,385,535 after it, and
an earlier or later time becomes the nearest of these. An inode without room for the
rest of its times keeps whole seconds, the same range up to 2038 only, and no time of
birth. `truncate` of an empty file to nothing changes the times on ext4 and here, and
not on tmpfs.
`statx` always gives the fields that `stat` has and the mount, as Linux 6.12 does;
7.3 leaves out the times that nobody asked for. A path of `NULL` counts as an empty
one if the call allows that and names a descriptor.
A connection to the zone's own loopback address is a pair of pipes in the boot
kernel. `connect` opens it or refuses it at once, where Linux answers `EINPROGRESS`
to a socket that does not wait. A `write` to another machine returns once the peer
has acknowledged the bytes, and Linux returns once it has taken them.
An `open` with `O_DIRECT`, `O_ASYNC` or the bit that makes `O_SYNC` out of `O_DSYNC`
alone is a gap with `EINVAL`, and so is any bit that nobody knows, which `openat`
ignores on Linux. `O_TMPFILE` with the right to write is one with `EOPNOTSUPP`, and each way
to follow a path that `openat2` can ask for is one with `EINVAL`. Flags that Linux refuses
itself, such as `O_TMPFILE` that only reads, are no gap.
`F_SETFL` that newly asks for `O_DIRECT` or `O_ASYNC`, and any other command of
`fcntl`, is a gap with `EINVAL` (`F_GETOWN`, `F_GETPIPE_SZ`, `F_GET_SEALS` and the
leases among them). The boot kernel carries no control bytes in `sendmsg`
(descriptors, credentials): that is a gap (`EOPNOTSUPP`). The lab runs one
program at a time. A test makes its children first, and a program that would
have to wait for one stops with a fault. The lab has no handlers for the socket group, so there is
nothing to share there yet.

About waiting for files these remain. `timerfd_create` refuses the two alarm clocks with
`EINVAL`, and Linux tells a user without the privilege for them `EPERM`. The sets of a
zone have 64 entries together, and one more is `ENOSPC`. `EPOLLEXCLUSIVE` is taken as
Linux takes it, but wakes all who wait. A pipe holds 8192 bytes. It reports room
for writing once 4096 bytes are free. Linux accounts in pages, so even when
the count of free bytes agrees, room for a particular write and the point at
which a writer wakes may differ. For a read spanning several pages that faults
after one of them, Linux can give the pages read whole. Here the queue keeps
the entire transfer on a fault. A sender on a stream pair hears
that it can write again when its peer has read all there is, or when a full pair has room;
on Linux it does for each of its writes that was read whole. A `writev` to a counter
returns after the first number that has to wait, with what it has added so far, and Linux
waits for each. A read of a timer counts only the pieces that it could fill whole; Linux
also counts some or all of the bytes at the start of one that runs into memory that is
not there. A set takes no file of `/proc`, and `poll` says of all of them that they
can be read and written. On Linux some of them can be in a set, `/proc/meminfo` and
`/proc/self/mounts` among them, and `poll` finds the second only readable. A read of the
console gives nothing at once if nothing was typed, so `poll` always finds it readable.
The guest does not tell the two kinds of socket pair apart that keep messages apart.
Both end as `SOCK_SEQPACKET` does on Linux: who has a peer that closed or stopped writing
hears of it. With `SOCK_DGRAM` Linux says nothing there. On such a pair
`shutdown(SHUT_RD)` changes nothing here, a message without bytes is not sent, and
`poll` shows no `POLLERR` if the peer closed before it read all that was sent to it. A
message has at most 8,190 bytes, and it can be written for as long as one of that length
would fit beside those not read yet, 16 KiB in all; Linux takes longer ones and more. The
lab has no `stat` for counters, timers and sets, which is a gap.
`epoll_pwait` and `epoll_pwait2` refuse room for no event before they look at the set, as
Linux 6.12 does; 7.0 looks at the set first. The two pipes of a loopback connection
here have no separate acknowledgement of the end after `shutdown(SHUT_WR)`. On Linux
a set can hear of that acknowledgement on loopback too.

About signals these remain. No process can be stopped: to send `SIGSTOP` is a gap with
`ENOSYS`, and nobody gets it. A fault of a program ends it with that signal,
whatever handler it has. `rt_sigtimedwait`, `rt_sigqueueinfo` and the timers of
`timer_create` are missing. A timer that has run out when a program makes the call that
ends it is not noticed by the boot kernel, and the program ends with its own code. When
nothing in an instance can end a `pause` or `rt_sigsuspend` any more, the boot kernel
answers `EINTR` though no handler ran, and the lab stops the program with a fault. Linux
waits for ever. The times of a child in the `siginfo` of `SIGCHLD` are 0. A frame on x86_64
has 0 for the segment selectors, the error code, the trap number and the old mask, and no
room for registers beyond the first
512 bytes, so `uc_flags` is 0 there and Linux says 7. Linux leaves whatever was there in
the four unused bytes of `uc_stack`, and here they are 0. A timer of 2^62 seconds shows as
the most that fits, where Linux shows a negative time for `ITIMER_VIRTUAL` and
`ITIMER_PROF`. The lab's clock stands while a program computes, so its alarm rings only
in a call that waits, and its frames hold no floating-point registers.

About file locks these remain. Linux tells a process of a deadlock only if it asks
for a record lock. Both embeddings do the same and look at every ring that its wait
would close, also at those that Linux 6.12 lets pass. Processes that wait for each
other with `F_OFD_SETLKW` alone wait for ever on Linux; the boot kernel gives one of
them `EDEADLK` once nothing in the instance can end any wait. `flock` refuses an
operation with an unknown bit, and Linux ignores the bit 32. The two ends of a pipe
are one file, as on Linux. Two openings of a file that is neither on the volume nor a
memory device, such as one of `/proc`, do not see each other's locks; on Linux they do.
A zone holds at most 512 locks, and
the next one gets `ENOLCK`.
The lab runs one program at a time, so one that would have to wait for a lock stops
with a fault.

About datagram sockets these remain. A program may bind a port below 1024. Nobody
has port 0, so a `connect` to it is `EINVAL`. No datagram is gathered from several
calls (`MSG_MORE`: `EOPNOTSUPP`), and none is cut into fragments: more than 1,472
bytes to another machine are `EMSGSIZE`, and so are more than 32 KiB within this one.
The machine does not know the broadcast address of its network and belongs to no
group. An address of either kind cannot be bound (`EADDRNOTAVAIL`), a datagram to
10.0.2.255 leaves as one to any other host does, and one to a group is
`ENETUNREACH`. If a connected socket fails to connect elsewhere, what it sends still
goes to its old peer; Linux 6.12 then loses it and says nothing.

About memory these remain. A shared mapping is refused with `EINVAL`, for a file
and without one, and both embeddings record a gap. One that Linux refuses for the
file, how it is open or its seals gets Linux's error and no record. Linux
gives executable memory; here only the program's own code is executable, and code
that `mprotect` made otherwise does not become so again. A whole page past the end
of a mapped file raises `SIGSEGV`, where Linux raises `SIGBUS`; through a system
call both answer `EFAULT`. Linux takes the `mprotect` bits 8 and 16, and both
embeddings refuse them with `EINVAL`. `MAP_FIXED` works only between the program's
image and its stack. The boot kernel keeps a program in one window of 16 MiB, so
`ENOMEM` comes sooner there, also when the program's memory would be in more than
`LOADED_SPANS` pieces. It does not take away the program's stack or the page that
its signal handlers return through (`munmap`: `EINVAL`), and the program's own
pages keep some access: `mprotect` to none, or any other access for those two, is a
gap with `EACCES`. So is write access to the program's own code, which could never
run again after that. A program gets a page when it first uses one. If the kernel has
none left then, a child ends as by `SIGKILL`, with a record in the audit log. If it is
the zone's first program, the boot ends (`reason=loaded_memory`), as it does after a
fault of that one. The kernel's own store of a thread's TID counts as such a use. A
system call that finds no page for the program's buffer answers `ENOMEM`. After `MADV_DONTNEED` a page of a file has the
file's bytes again on Linux. Both embeddings refuse that with `EINVAL`, record a
gap and change no page, for a mapping of a file and for the program's image and
stack; `MADV_FREE` of the image and the stack likewise, without a record. Linux
takes more advice than the six kinds here, which answer `EINVAL` for the others.
In the boot kernel `/proc/self/maps` shows a mapping of a file as anonymous memory.

### Synthetic files and controls of Tier 0

One resolver in `crates/frame/fos-boot/src/nucleus/zone_files.rs` says what a
path under `/proc`, `/sys` or `/dev` names (`fos-9xdjs.2`). `open`, `stat`,
`access`, `readlink`, `chdir`, `execve` and directory listings all use it, so
they cannot disagree. One generator writes each text. GFT.06 adds nodes to the
same tree.

- The tree holds the paths of Appendix B.4. `/proc/<pid>` and
  `/proc/<pid>/task/<tid>` exist for the instance's own processes only. Another
  number gives `ENOENT` and no gap record, since asking for it is no missing
  feature.
- `/proc/thread-self` follows the calling thread to `<pid>/task/<tid>`.
  Each living peer has its own directory in that group, including while it
  waits. A thread created by `clone` has its caller's name until it sets its
  own. A fork takes the caller's name too. The process files use the leader's
  name. The task files use that thread's name, number and blocked signals.
  `Tgid` and `NStgid` stay those of the process. Both `status` and field 20 of
  `stat` count the group. See Linux `proc_pid_task(5)`, `proc_pid_status(5)`,
  `proc_pid_stat(5)`, `proc_pid_comm(5)` and `PR_SET_NAME(2const)`.
- If the leader exits first, keep its zombie entry and its exit code in
  `stat` while a peer survives. Both still count in `Threads`. Only group
  termination creates a waitable child. A Linux x86_64 probe with the
  leader exiting 17 and the last peer exiting 23 sees 23 in the parent.
- An open file keeps the text of its first read. A read at offset 0 makes it
  again. A listing is made again when its offset returns to 0.
- `comm` can be written by a thread of the same process. `PR_SET_NAME` sets
  the caller's `comm`. Fifteen bytes remain. `status` escapes a newline and a backslash in it,
  `stat` and `comm` do not.
- `maps` lists what the program maps, by ascending address. The program's own
  file, the heap and the stack are named. A file that the program maps itself is
  not: its pages are a copy, and `maps` shows them without a name, where Linux
  names the file.
- `/proc/cpuinfo` and the `/sys` lists describe the machine, and the affinity
  set and `Cpus_allowed` the zone's grant. A feature that Frame does not save
  for a program, such as AVX, is not listed.
- A value that nothing counts is 0, as Linux writes it. A line whose 0 would be
  a false claim is left out: `VmPeak`, `VmHWM`, `VmPTE`, `SigQ`, `THP_enabled`,
  `untag_mask` and the speculation lines.
- An unlisted name gives `ENOENT`, an unlisted `ioctl` `ENOTTY` and an unlisted
  `prctl` option `EINVAL`. Each leaves one gap record per instance and name. The
  table holds 32 names, and the last one stands for all that follow.

The two Tier 0 terminal reads (`fos-pi9y`, Appendix B.3) follow the open
file through duplication and inheritance. Reusing a descriptor for a regular
file must give `ENOTTY` even with a bad pointer. An invalid descriptor gives
`EBADF`. An inaccessible output on the console gives `EFAULT`. An unknown
control still goes through the gap log.

Measure `TCGETS` itself. Its wire record differs from the C library's
`termios` object (Linux `TCGETS(2const)`, `termios(3)`). In a private PTY,
change the input, output, control and local flags and the control characters.
Check `TIOCGWINSZ` against both a fresh line and a controlled size including
pixel dimensions (`TIOCGWINSZ(2const)`). Compare the complete records and
the guards on each ISA. The boot console has no known screen dimensions and
reports zeroes. Its read-only starting settings match the QEMU Linux 6.12.121
serial lines, 9600 on x86_64 and 38400 on aarch64. The layout probe configures
the private PTY to match each line. Keep the control characters of that fresh
line only. These reads grant no terminal control, PTY creation or job control.

The frozen Tier 0 programs also return the two output buffers for fd 1.
The general Linux record masks these buffers because the recording may
have used a different terminal. Before applying that mask in the guest,
compare both full buffers with the serial profile for this architecture,
including the zeroed space beyond each record. Bind their digests to the
landing result. A different local flag, a nonzero column count, or a
store beyond either record must fail the run even if the calls succeed.
The page and guard tests above check writes of zeroes to nonzero memory.

`sysinfo` (`fos-kz7jx`) takes its memory figures from the same place as
`/proc/meminfo`, in bytes. It gives the time since the start, where a second that
has begun counts, and the number of processes with those that ended and that
nobody waited for. Load averages, swap and high memory are 0. `sysinfo(2)` gives
the order and the types of the fields. A Linux 6.12 guest on each ISA and Linux
7.0 on x86_64 showed the rest: 112 bytes written, the units, the rounding, what
counts as a process, and `EFAULT` if one byte does not fit.

`getrlimit`, `setrlimit` and `prlimit64` (`fos-pi7oj`) report what the kernel
keeps to. `RLIMIT_NOFILE` starts at 256, and no new descriptor reaches the soft
limit. `RLIMIT_CORE` can be lowered too, since no core file is ever written. The
stack and the number of processes have the size that the kernel is built for, and
the rest are unlimited or 0. A program that lowers one of those gets `EPERM`. Linux
would allow it, but here nothing would keep to the new limit.

A process can hold 256 descriptors. A zone funds 32 open file descriptions at
launch, shared by all its processes. This includes the three console openings.
Each end of a pipe costs one opening. A duplicate or an inherited descriptor
shares its opening until the last close. The launch fails if the budget cannot
cover both the openings and the table of files on disk. At the zone limit,
an operation that needs another opening gets `ENFILE` without changing any
existing opening or watch. A duplicate may still succeed. Running out of
descriptor numbers in the calling process gives `EMFILE`. The separate
reservation for connections that must finish closing remains limited to 16.

`capget` reports no capability. A process may register a list of robust locks
and read its address back. Exit does not walk the list.

The formats come from a Linux 6.12 guest on each ISA that printed its own files.
The errors, modes, owners, sizes and positions come from small programs run on
Linux 7.0. The host tests `fos_9xdjs_2_*` hold the recorded lines.

## Invariants

FOS-INV-10 requires the dependency-edge check and a separate authorization
trace. The static check rejects a missing source, a substituted ISA,
an unregistered subject or a claimed layout. A probe definition identifies
a procedure. Only a terminal result on its own ISA supplies an observation.
Use published manuals, POSIX, System V, architecture supplements, library
documentation, published test behaviour or retained black-box Linux traces.
Never consult kernel implementation source. Generate constants from reviewed
rows only. For layouts require caller-owned sentinel buffers, varied alignment,
stride, padding, compiler, library, architecture and retained traces before
admission. A path observation cannot establish a layout.
Every probe identifier for a numeric fact must bind exactly one ISA as a hyphen-delimited
component. All fields of a record agree on its stride and record alignment
within that ISA. Implemented calls name a handler and a per-ISA probe.
Absent calls have no tier, even when they have a registered number.
Tier 4 is reserved for refusals. Number lookup is for use after filtering
and distinguishes an unregistered number from a registered absent call.

## Failures

After filtering, unknown numbers return `ENOSYS` and have no tier. Missing
synthetic paths return `ENOENT`. Keep permanent refusals distinct from
absent features even for equal errors. Record the first gap immediately
per executable and feature, then aggregate repetitions with the zone and
launch region. Preserve cancellation and unknown completion. Retry only a
fresh read. Never credit a timeout, interrupted run or absent witness.

## Nerve interface

Future R0 coverage and gap readers need scoped inspection authority and
clearance. Return the tier, architecture, expected and observed counts,
status and source. Keep raw arguments, host identifiers and file contents
out of the report. The development probes expose no service binding.

## Lab scenarios

Run `python3 -B scripts/test_graft_spec.py -v` for static controls.
On each Linux ISA with Python 3.11+ and strace supporting syscall numbers,
run `python3 -IB scripts/test_graft_spec.py --probe-syscalls`. Compare
the fresh trace with the generated constants, lookup indices and absent
entries. The generator resolves `reference = "graft-v1"` against the paired
observations in its checkout. A missing reference file is unavailable.
An omitted call, swapped source, stale probe digest or wrong number fails.
The trace workload uses a private memory file and an anonymous pipe. It
requires access to its own procfs entries. An observer that cannot trace
its own child supplies zero evidence.
On each Linux ISA, as root, run `python3 -IB scripts/test_graft_spec.py --probe-layouts`.
It observes `struct stat` afresh and compares it with the generated offsets and
the retained observation. The report names the first differing key. An
unprivileged or non-Linux host exits 2.
On each Linux ISA, as root with devpts mounted, run
`python3 -IB scripts/test_graft_spec.py --probe-constants`. It observes every
consumed constant afresh. It compares them with the retained observation and
with the generated consumer module, and names the first differing key or the
stale module. A host without a pseudo-terminal, strace or root exits 2.
On each Linux ISA, as root with strace installed, run
`python3 -IB scripts/test_graft_spec.py --probe-census`. It runs the full
fault-injected `0..512` syscall census afresh, checks unassigned tail numbers
for `ENOSYS`, and compares every observed number with `registries/linux_abi_census.json`
and the generated per-ISA tables.
Run `python3 -IB scripts/test_gft01_e2e.py` (`fos-2zrp`) for the integrated
GFT.01 end-to-end suite joining the `fos-bju3` and `fos-sa9y` rows, dual-arch
`rustc -D warnings` compilation, live decoder/refusal/absent/unknown execution,
`FOS-INV-10` forbidden Graft dependency-edge rejection, and clean replay.
On each Linux ISA run `python3 -IB scripts/test_graft_spec.py --probe-open-modes`.
The probe reports only the ISA, source and registry digests, case, operation, expected
and observed result, and counts. Unsupported hosts exit 2.
Run `rch exec --require-remote --source-content-receipt -- cargo test --locked --offline -p registry-check --test graft -- --nocapture`
on Linux. Each test reads one byte from its positive path, then attempts
one nonexistent sibling. Require one byte and a not-found error respectively.
Close both descriptors by scope exit. Keep only architecture, public case,
step, outcome and errno. A mismatch stops that pair. Never open the Tier 4
device. Repeat on the other ISA separately. Hosted Linux observations
give no Graft or Native credit.

## Open questions

The owner retains the §32.7 header-licensing decision. Admit no header
constants. GFT.01 delivers the clean-room specification, full two-ISA syscall
census, generated tables, argument decoders, LAB.09 fuzzing descriptors,
Appendix B coverage summaries, §14.2 interface requirements and `FOS-INV-10`
edge checks; all non-refused calls remain `absent` until real handlers qualify
at G1+. LAB.07 and LAB.13 own workload and trace comparison.
