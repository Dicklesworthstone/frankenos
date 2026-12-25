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
* No plan invariant (§14.9): Private anonymous discard (`MADV_DONTNEED`) zeroes only the targeted page on refault while leaving neighboring pages byte-for-byte untouched.
* Reusing a closed descriptor number never inherits readiness events from the retired endpoint.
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

## Open questions

None at G1. Real socket Tier 0 integration follows in `GFT.07` and Hybrid runtime integration follows in `RTM.01`.
