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
  still runs. The clone flags are those of the C library's `posix_spawn`. One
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
via `strace -n` fault-injected scanning across `0..512` (zero kernel handlers
executed, plus direct unassigned-tail `ENOSYS` confirmation) and retained in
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

Capture the raw entry including architecture, instruction pointer, call
number and six full-width arguments. Run the inherited filter stack first,
including after debugger substitution. Only on allowance look up the number,
decode, check the zone grant and dispatch. Linearize at the underlying
capability operation. A denied filter action performs no lookup or gap write.

The lab and the boot kernel decide five groups of calls with the same code
(`fos-gmu0o.3.7`), and neither decides a call of these groups itself:

- Time and identity: `graft_tier0::calls::answer`. Each embedding supplies its
  memory, clock and way to wait through the `Caller` trait.
- The end of a process (`exit` and `exit_group`): `graft_tier0::calls::exit_code`.
  The parent is told the low eight bits of the argument.
- Waiting for a child (`wait4`, `fos-v32sw`): `graft_tier0::process_calls::wait4`.
  It decides which child is meant and in which order wrong arguments are found.
  Each embedding supplies the caller's children through the `Parent` trait and
  forgets the one it is told to. The boot kernel asks `process_calls::find` again
  to learn whether a waiting parent can go on. Of several children that ended,
  the one made first comes first. A child is gone once a `wait4` found it, even
  if the address for its status is bad.
- Calls on open files (`read`, `write`, `pread64`, `pwrite64`, `readv`,
  `writev`, `lseek`, `ftruncate`, `fsync`, `fdatasync`, `getcwd`, `pipe`, `pipe2`
  and `close`): `graft_tier0::file_calls::answer`. It decides what is refused and
  in which order. Each embedding supplies its files through the `Files` trait and
  moves the bytes.
- Opening a path (`openat`, and the older `open` and `creat` where the boot kernel
  has them): `graft_tier0::file_calls::Opening`. It decides which flags count,
  whether the last name in the path may be a link, and what happens with what is
  there: open it, empty it, make it, or refuse. Each embedding resolves the path,
  says what it found and whether the program may read, write or add it, and then
  does what it is told. A policy of the zone or of Landlock is asked after that.
- A relative path starts at the working directory, or at the directory that the
  call's descriptor has open. The boot kernel has one function for this,
  `linux_start_of_path`, and every call that takes a path goes through it. The
  open directory follows a rename. After its removal nothing is in it.

`graft_tier0/linux_calls.rs` holds the calls at their edges with the answers of
a running Linux. The lab, the boot kernel's host tests and the Linux host that
runs the tests of these two modules are all held to those rows. The lab has no
devices, counters, timers, `epoll` or sockets, and no calls that make, rename or
remove a directory, so only the boot kernel and the Linux host answer the rows
about those.

These differences from Linux remain. The CPU-time, alarm and TAI clocks are
refused with `EINVAL`, because the registry has no value for them; `SEEK_DATA`
and `SEEK_HOLE` likewise. Where a program can reach only the first bytes of its
buffer, Linux moves those and returns their number, and both embeddings return
`EFAULT`. How large a file may get, and so where `EFBIG` starts and which offsets
`lseek` accepts, depends on the filesystem on Linux too; the rows leave it out.
An `openat` that creates through a link to nothing makes the target on Linux and
answers `EEXIST` in the lab. The boot kernel does not follow a symbolic link on
its volume and answers `EIO`; only the lab and the Linux host answer the rows
about links. In the lab an open directory is a capability, so `..` does not leave
it (`EPERM`); on Linux and in the boot kernel it does. On Linux `.` and `..` of an
open directory that was removed can still be opened, and the boot kernel answers
`ENOENT`. Nothing measures what a child used, so a `wait4` that finds an ended
child and asks for its usage answers `ENOSYS`, and the child can still be waited
for without that. Linux also takes the `wait4` options `__WNOTHREAD`, `__WALL` and
`__WCLONE`; both embeddings refuse them with `EINVAL`, because the registry has no
value for them. The lab runs one program at a time, so its programs make no
children: a test makes them first, and a program that would have to wait for one
stops with a fault. The lab has no handlers for the memory and socket groups, so
there is nothing to share there yet.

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
