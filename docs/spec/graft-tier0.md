# Graft Tier 0 Linux System-Call Personality (`GFT.03 G1`)

## Scope

This specification covers work item `GFT.03` (`fos-lu7j1`, first gate `G1`, decision `DEC-06`), specifying clean-room Tier 0 Linux trap dispatch, unsupported-call gap reporting, launch leader exit and descriptor lifetimes, FD-reuse readiness isolation, private anonymous discard, minimal `fork`/`exec`/`wait4`, signal frames and interrupted waits, console `TCGETS`/`TIOCGWINSZ`, Hybrid-only gateway entry, and producer exit with inherited locks and nested readiness (`COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` §§14.1–14.8, 32.7, Appendix B).

* Implementation module: `crates/nucleus/fos-nucleus-region/src/graft_tier0.rs`
* Integrated E2E harness: `scripts/test_gft03_e2e.py`
* Clean-room ABI registry: `registries/linux_abi.toml` and `registries/linux_abi_observations.json`
* Frozen unit beads: `fos-kbxa`, `fos-6nzp`, `fos-8sgz`, `fos-onbj`, `fos-tak1`, `fos-m9w0`, `fos-pi9y`, `fos-0wt7`, `fos-5tj1`

## Objects and transitions

* **`GraftProcess`:** Per-zone Linux or Hybrid process (`ProcessPersona::PureLinux` or `ProcessPersona::Hybrid`) with `pid`, `ppid`, `isa` (`X86_64` / `Aarch64`), FD table (`fd -> ofd_id, cloexec`), private anonymous page table, signal mask, saved signal frame, and exit state (`Running` → `Zombie(code)` → `Reaped`).
* **`GraftOfd`:** Open file description (`PipeRead`, `PipeWrite`, `RegularFile`, `ConsoleTty`, `EpollInstance`) with exact `ref_count`, `ofd_gen`, and peer linkage so closing one descriptor never invalidates surviving duplicates or child holders.
* A console carries a window size and local flags. The lab and guest use `graft_tier0::console` for the two read requests, with the probed record layouts and the serial profile in [the Graft specification](graft.md). Exercise nonzero dimensions in the lab and the unknown dimensions of the serial line in the guest.
* **`WatchEntry`:** Epoll/poll readiness watch bound to `(epoll_ofd_id, watched_fd, target_ofd_id, target_ofd_gen)` supporting nested epoll propagation (`inner_epoll` watched by `outer_epoll`) while severing stale readiness on FD close/reuse.
* **`Locks`:** The one table of `graft_tier0::lock_calls` that the boot kernel uses too. A record lock belongs to a process and ends when that process closes any descriptor of the file. A lock of an OFD outlives duplicate closes and ends with the final OFD reference. One that conflicts is refused with `EAGAIN`.
* **`UnsupportedCallGapRecord`:** Append-only telemetry row recording `(isa, syscall_nr, pid)` on every unfiltered unsupported syscall returning `-ENOSYS`.

## Invariants

* `FOS-INV-10`, with `DEC-35` for the gateway: Graft runs inside a confined zone with zero ambient host authority; `PureLinux` processes are unconditionally denied native gateway entry at the sealed gateway address, whereas authorized `Hybrid` processes are admitted at the exact same address.
* No plan invariant (§14.12): Every unfiltered syscall outside all supported tiers returns `-ENOSYS` and appends an `UnsupportedCallGapRecord` naming its architecture and syscall number.
* The lab charges descriptor numbers to the receiving process and
  checks its current soft limit. A pipe needs two vacant numbers.
  Reserve the space for both ends, or for every slot a child inherits,
  before publishing any of them. A refusal leaves the sender's references,
  pipe data, lock owners and pending events unchanged.
* The slot returns on close, the open description on its last reference
  and the pipe on loss of both ends. Identity stays with the open
  description while slots move. Repeating the same sequence of opens,
  transfers and closes after its peak fits the existing table storage.
  The caller pays separately for the events it receives.
* No plan invariant (§14.9): Private anonymous discard (`MADV_DONTNEED`) zeroes only the targeted page on refault while leaving neighboring pages byte-for-byte untouched.
* Reusing a closed descriptor number never inherits readiness events from the retired endpoint.
* The simulated `epoll_wait` builds a result vector for the whole batch.
  A refused allocation reports no events and leaves every registration
  and queue position intact, including edge-triggered and one-shot entries.
  A wait that observes no events needs no result allocation. Guest calls
  write directly into the caller's buffer and report any delivered prefix.
* Every child exit status is reaped via `wait4` at most once (zero double reap, zero zombie leak).

## Failures

* `-ENOSYS` (`38`): Unfiltered syscall number outside supported tiers; gap record emitted.
* `-EINTR` (`4`): Timed wait interrupted by a signal; signal frame saved and exact remaining duration returned.
* `-EBADF` (`9`): Closed or unknown file descriptor.
* `-ECHILD` (`10`): `wait4` when no un-reaped child exists (including after single reap).
* `-EPERM` (`1`): `PureLinux` process attempting native gateway entry.
* `-ENOTTY` (`25`): Console ioctl (`TCGETS` / `TIOCGWINSZ`) issued on a non-console descriptor.

## Nerve interface

`GFT.03` G1 readiness exposes the static Tier 0 syscall controls via `fos-nucleus-region gft03 <case>` (`scripts/test_gft03_e2e.py`) and records unsupported-syscall gap rows for the ranking pipeline in §14.8.

## Lab scenarios

* `fos-kbxa`: Dispatch an unfiltered syscall outside every tier on both `x86_64` and `aarch64`; require `-ENOSYS` and a gap record naming `(isa, syscall_nr)`.
* `fos-6nzp`: Exit a launch leader while its forked child holds a pipe endpoint; report the surviving child and verify the pipe description stays usable until final close.
* `fos-8sgz`: Close a watched endpoint at descriptor number `fd`, reuse the same `fd` for a fresh endpoint, trigger readiness on the old peer, and confirm zero stale readiness attaches to the replacement.
* `fos-onbj`: Dirty private anonymous page `A` and neighbor page `B`, discard page `A` (`MADV_DONTNEED`), and confirm refaulted `A` reads all zeroes while `B` is untouched.
* `fos-tak1`: Run a two-stage shell pipeline through `fork`, `exec`, and `wait4`; require each child's exit status to be reaped exactly once and subsequent `wait4` to fail with `-ECHILD`.
* `fos-m9w0`: Interrupt a timed wait with a signal; verify `-EINTR`, exact remaining virtual clock time, saved signal frame, and clean `rt_sigreturn` restoration.
* `fos-pi9y`: Read `TCGETS` and `TIOCGWINSZ` on a console descriptor (and refuse non-TTY with `-ENOTTY`); test identical sealed gateway address under `PureLinux` (refused `-EPERM`) vs `Hybrid` (admitted).
* `fos-0wt7`: Pass a locked descriptor from producer to consumer and close duplicate / exit producer; verify POSIX vs OFD lock survival matrix and nested `POLLHUP` readiness propagation from inner epoll to outer epoll.

## Running the descriptor and readiness checks

Use a clean source tree, Python 3.11 or later and the pinned Rust
toolchain. Each simulated case runs twice against the same binary.
The checker compares the fields and types of both answers, including
the failure paths in the scenarios above. An unexpected diagnostic,
duplicate key or leaked canary fails the case. The report identifies
the tree, binary, fixture, commands and first difference without
printing the child's output. Exit 2 means a prerequisite or result
was missing. Exit 1 takes precedence if another case failed.

```bash
out="${RCH_TARGET_BASE:-$BIG_SCRATCH}/region-gft03"
CARGO_TARGET_DIR="$out" rch exec --require-remote -- cargo build --locked \
  --manifest-path crates/nucleus/fos-nucleus-region/Cargo.toml --bin fos-nucleus-region
python3 -IB scripts/test_gft03_e2e.py --bin "$out/debug/fos-nucleus-region"
python3 -B scripts/test_landing_gate.py -k gft03
```

The additional Native check for `fos-0wt7` uses REL.01's signed
`dev-linux` route with its development root, fresh firmware variables
and the verified EFI for each selected architecture. Supply both
images to exercise both guests. Each run owns its disks and starts
with a new data volume. Wait for guest shutdown and the second image
verification. Keep the JSON output for replay. This probe contributes
no rows to the Tier 0 denominator.

```bash
python3 -IB scripts/test_gft03_e2e.py --image-tool "$FOS_IMAGE" \
  --efi-x86_64 "$EFI_X86_64" --efi-aarch64 "$EFI_AARCH64" --timeout 300
```

For an independent comparison, build the ELF with `lifetime_program`
and the initial ext4 volume with `test_rel01_e2e.ext4_volume(2210,
"bin/tier0", program.elf)`. In a network-isolated Linux 6.12.121-0-virt
QEMU guest, mount the volume at `/data` and a fresh tmpfs at
`/dev/shm`. Give uid and gid 1000 ownership of `/data`. Run
`/data/bin/tier0` from `/` as that user and group with no other groups,
an empty environment, umask 022 and only descriptors 0 through 2 open.
Require exit 0 and read `/data/t0.out`. Repeat from the original volume.

The producer holds a POSIX record lock, an OFD record lock and a
whole-file lock across fork. A second opening tests conflicts before
and after the producer closes its duplicate. Another record lock tests
exit separately. EOF on one pipe cannot order the close of another.
The supervisor reaps the producer before releasing the reader. The
reader checks nested readiness, the one-shot data and hangup event,
the byte followed by EOF, and close with outstanding registrations.
Only the last close of the inherited opening releases the OFD and
whole-file locks.

Compare all 64 returns and 56 buffers, including untouched bytes.
Check that the same valid child PID came back from clone and wait4.
Normalize just those two words to 1 before comparing the entire table.
The Linux hashes in `LINUX_LIFETIME` bind the ELF, initial volume,
two raw outputs, decoded results and normalized table separately.
Require exactly the output file and its sync audit, with the expected
boot journal and no other file changes.

## BusyBox workload (fos-pi7oj)

Keep a call table and a separate probe table for each architecture.
Pin the sorted Tier 0 names as well as the count. Each call needs its
own probe and every variant, including the ioctl controls. Any mismatch
fails that call. A missing result leaves it `did-not-run` unless a
failure was already observed. Paths keep their own results and do not
increase the syscall denominator. Preserve the tables on missing input.
On a passing run the landing reader checks both tables against the
committed probes and Linux observations.

For a probe that expects an earlier result again, compare the raw
words before normalizing. This includes the parent PID sent through
the pipe, the return from `wait4` and the program break. A successful
comparison is recorded as 1. A value of 1 is valid only if the earlier
result was also 1. Reject a reference with missing or extra words,
noninteger returns, malformed buffers or a failed equality check.
Require a positive return or a nonzero buffer field wherever the
probe says `set`. The reference stores 1 in those positions and 0
in ignored buffer fields. Check the full field, including high bytes,
before comparing a guest with this record.

The static and timed programs write their call records to `t0.out`.
In each 80-byte record only the eight-byte result at offset 56 can
change. Before judging any answer or child usage, compare the number,
six arguments, load mask and branch target with the launched ELF.
Include child tables and the calls that write the output itself.
Reject the first changed record even if the decoded answers agree.
Apply the same check when recording a Linux table.

Alongside the static table and the child CPU test, each Tier 0 lane
boots a fresh signed REL.01 disk with the verified EFI and `fos-image`.
Use the owner's development signing route for `dev-linux`. Only the
program on the data volume is external. Never run it on the host. A
missing program, signing key or guest is **did not run**. A different
program, changed input or failed check fails the lane.

Provision the unmodified static musl binary from the official
`busybox:1.37.0-musl` image under `FOS_BUSYBOX_DIR` as `bb137-x86_64`
and `bb137-aarch64`. The image index digest is
`sha256:ab3c17bffe320906cb217e1ef8d840a2c188a4a133b53216f6f10acb6360981d`.
Use its linux/amd64 and linux/arm64 images respectively. Read the file
behind `bin/busybox` inside each layer. Keep third-party bytes outside
the checkout. The runner checks length and SHA-256 before signing and
checks the file that went onto the volume.

The shell sorts and counts lines through pipes, stores the counts on
`/dev/shm`, converts case into a file on ext4, appends the input size
and prints the file. Require the exact console payload and ext4 bytes
from Linux, a single matching zero exit from Frame and a verified disk
after shutdown. Accept firmware output before the header. Reject an
earlier FrankenOS marker, even from a different attempt. Require an
integer exit code. A shell marker by itself earns no credit.

Load the Linux reference, layouts and constants as UTF-8 JSON. Require one
record per architecture, distinct keys throughout and integer numbers.
A later duplicate cannot replace an earlier observation. An absent
reference leaves every requested target unmeasured. A malformed
reference fails the run before boot. Preserve the full call and probe
denominators in either case.
Require nonblank kernel and tracer identities and the recorded
BusyBox output as text. The launch uid and gid must be JSON integers
in both the Linux input and the closing row, including on offline replay.

Bind the source tree, image builder and each selected EFI before the
first disk. The primary table, child and BusyBox disks must agree
on those inputs. Check the files again at completion.

For the table and child disks require one ready marker for this boot,
the verified slot and program hash, one Linux exit with status zero
and an ordinary zero exit from QEMU. The table calls `sched_yield`
once and prints each probe name in order. The timed child test never
calls it and prints `child exit=9`. Require these complete transcripts
through the final `t0 done` line, even when the disk bytes agree.

Read `t0.out` from the original data partition. Require a single
regular file of that name in the root directory. Its extents and
the directory's must cover the bytes read, stay inside the one-group
volume and never assign a block twice. Reject malformed output on
that disk and keep reporting the other requested observations.

A host command that times out leaves that disk unmeasured. A command
that reports failure fails the disk. Keep both requested architectures
and their denominators in the report. Neither a missing input nor a
later success clears an earlier failure. Keep the private scratch path
and command arguments out of the report, including on early returns.

Use the same ext4 image before either mount and record its SHA-256.
On Linux, mount a fresh copy at `/data`, give uid and gid 1000 ownership
of that directory and mount a fresh tmpfs at `/dev/shm`. Start the shell
as uid and gid 1000 in `/` with an empty environment, as at signed launch.
Trace twice. With these inputs the shell calls `getcwd` once. As a control,
give the shell only `PWD=/`. It then checks the directory with two more
stat calls and skips `getcwd`. Both launches print the same output.
Only the empty environment supplies the comparison trace.

Keep the raw entry numbers in [Frame](trap-and-user.md) independent
of dispatch. Compare them with the calls seen by `strace -f` on Linux
for the same binary and arguments. Omit only the tracer's initial
`execve` that loads the shell, which the signed launch replaces. Count
child entries, include failed attempts, and count a resumed line only
at its original entry. Record the exact argument vector, kernel, tracer
version, raw trace digest, ordered syscall names and frequencies in
`registries/linux_tier0.json`. Each trace line holds up to twelve entries
in order. Omit process IDs and syscall arguments. Scheduling can change
order and repetition counts. Compare sets, report the guest total and
show both the calls outside Tier 0 and the Tier 0 calls missing from
the Linux trace. The frozen table alone judges the return
values and buffers of its probes. A working applet may have taken a
fallback and cannot confer syscall implementation status.

## Open questions

None at G1. Real socket Tier 0 integration follows in `GFT.07` and Hybrid runtime integration follows in `RTM.01`.
