# Change notification (`STO.07`)

## Scope

* **Work item:** `STO.07` (`fos-h6yqt`: `fos-926s`, `fos-du26`, `fos-jzeq`)
* **Decision:** `DEC-12` (VFS core is the sole authoritative source of change notifications and per-mount sequenced change journals; zero silent loss via explicit rescan signaling)
* **First gate:** `G2`
* **Plan references:** [§18.9 Change notification (STO.07)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#189-change-notification-sto07)
* **Principal:** `ffsd` change-notification engine (`crates/services/ffsd/src/change_notify.rs`).
* **Supported increment:**
  1. Publication-only delivery (`fos-926s`): two-phase namespace publication (`prepare` -> `commit` or `abort`) emits events strictly on committed mutations and zero events on aborted mutations. Cross-directory `Renamed` events always carry both `old_path` and `new_path`, stable `inode`, `mount_generation`, and strictly monotonic `seq`.
  2. Bounded watches and sequenced mount change journal with zero silent loss (`fos-du26`): supports recursive subtree watches, direct watches, server-originated `ServerChanged` events, and journal tailers. Overrunning either a per-watcher bounded queue or the mount change journal ring latches `Overflowed` and emits an explicit `RescanRequired { from_seq, current_head_seq }` signal; rebuilding the watcher view from an authoritative cut restores exact parity with the live namespace and resumes incremental delivery at `cut_seq + 1`.
  3. Sustained `PL-build` workload (`fos-jzeq`): realistic multi-phase build stream (source edits, temp writes, atomic cross-directory renames, artifact unlinks) tailed by a journal consumer with zero overflow signals and exact incremental state convergence against the authoritative tree.
* **Exclusions:** Linux `inotify` syscall translation inside Graft (`GFT.02`/`GFT.06`) and kernel-mode page-cache invalidation bridges.

## Objects and transitions

* **`NamespaceChangeHub`:** Authoritative mount namespace (`BTreeMap<String, FileEntry>`), monotonic `next_seq`, bounded `ChangeJournal` ring, and per-watcher `WatchQueue` map.
* **`PendingMutation`:** Uncommitted prepare token (`Create`, `Write`, `AttrChange`, `Unlink`, `Rename`); calling `abort()` discards it with zero emitted events while `commit()` updates the namespace and publishes one ordered `ChangeEvent` atomically.
* **`ChangeEvent`:** `{ seq, mount_generation, inode, kind: Created | Modified | AttrChanged | Removed | Renamed { old_path, new_path } | ServerChanged { path, reason } }`.
* **`DeliveryBatch`:** Either ordered `Events(Vec<ChangeEvent>)` or explicit `RescanRequired { from_seq, current_head_seq, dropped_count }` requiring `rebuild_watcher_from_cut()` before incremental delivery resumes.

## Invariants

* **No plan invariant (§18.9):** Change notifications reflect only committed namespace publications; aborted mutations emit zero events and never perturb watcher views (`fos-926s`).
* **No plan invariant (§18.9):** Zero silent loss: any queue or ring overrun forces an explicit `RescanRequired` signal carrying the exact sequence cut; incremental delivery cannot silently skip dropped events (`fos-du26`).

## Failures

* **Aborted cross-directory rename (`fos-926s`):** Leaves namespace unchanged and delivers zero events to all watchers and journal tailers.
* **Watcher queue overrun during renames (`fos-du26`):** Latches overflow, refuses silent event skipping, delivers `RescanRequired`, and rebuilds a view identical to the authoritative namespace cut.
* **Slow journal tailer evicted from ring (`fos-du26`):** Tailer polling a cursor older than `ring.oldest_seq` receives `RescanRequired` instead of truncated history.

## Nerve interface

* **Callers:** `ffsd sto07`, `fos watch` / Atlas standing-query journal tailer, and `scripts/test_sto07_e2e.py`.
* **Operations:** `notify.watch_add`, `notify.watch_poll`, `notify.watch_rebuild`, `notify.journal_tail`.

## Lab scenarios

1. `fos_926s_publication_only_and_dual_name_rename`: Commits a cross-directory rename and aborts a second rename; verifies both names arrive once for the committed rename and zero events arrive for the abort.
2. `fos_du26_queue_and_journal_overflow_force_rescan_and_coherent_rebuild`: Overruns both a bounded watcher queue and a journal ring tailer during renames, asserts explicit `RescanRequired` signaling, rebuilds from an authoritative cut, and proves exact tree equality with the authoritative namespace.
3. `fos_jzeq_pl_build_workload_zero_overflow_and_exact_convergence`: Runs a 1,200-operation `PL-build` workload with an actively tailing consumer, verifying zero overflow signals and exact incremental state convergence.

## Open questions

* **Default per-mount journal ring sizing (owner: storage lead):** Safe default: bounded power-of-two ring sized for sustained `PL-build` traffic (`>= 128` entries in lab fixtures, tunable per mount without ever allowing silent event drops).
