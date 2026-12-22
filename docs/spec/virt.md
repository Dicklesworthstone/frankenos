# Virtualization extensions (`Vcpu` and `GuestPageTable`)

## Scope

This specification fixes the `FRM.12` virtualization extensions contract (`fos-2r6f2`: `fos-n6iz`, `fos-dzz6`, `fos-mh4p`, `fos-f5t6`, `fos-e4yk`, `fos-vuev`) under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) §§6.2, 6.6, 6.16, and 12.1 (`DEC-02`, `DEC-13`, `DEC-25`, `OQ-11`), guarding `FOS-INV-01`, `FOS-INV-11`, and `FOS-INV-27`. First gate: `G3`.

* **Principal:** Kernel Frame (`fos-frame-api::virt`) and its `fos-lab` simulator backend. Nucleus VM/vCPU objects and `vesseld` (`VMM.01`) consume only the safe `#![no_std]` `#![forbid(unsafe_code)]` interface in `fos-frame-api`.
* **Supported increment:**
  * **Qualified VM capabilities & single-owner state (`fos-n6iz`):** Models `VirtArch` across AMD SVM (reference machine primary), Intel VMX, and Arm `OQ-11` (`ArmEl2Vhe` default with `ArmEl1El2Stub` fallback; masked/inaccessible EL2 disables hosting regardless of architecture level). Enforces save-state-coupled feature admission (`VmCapabilitySet::offer_feature`): offering any VM feature without its required host save-state support fails closed (`MissingRequiredSaveState`) and preserves the prior capability set bit-for-bit.
  * **Default-deny CPUID, MSR, SysReg, and I/O port filtering (`fos-dzz6`):** Enforces masked CPUID bits (`CpuidZeroed`) and default-deny MSR/SysReg/port allowlists (`InjectGeneralProtectionFault` / `InjectUndefinedInstruction`), preserving host register/MSR state bit-for-bit on every guest request.
  * **Arm EL2 entry and exception return (`fos-mh4p`):** Implements EL2 guest entry and exception exit isolation (`El2GuestContext`), rejecting illegal guest return modes (`EL2`/`EL3`), saving/restoring exact per-vCPU `(elr_el2, spsr_el2, sp_el1, sctlr_el1, tpidr_el1, gprs)` across guest exceptions and vCPU switches without importing any register or status field from a prior vCPU context.
  * **Second-stage translation retirement & interrupt bindings (`fos-f5t6`):** Enforces compile-time W^X `Stage2Perm` (`None`, `Read`, `ReadWrite`, `ReadExec` — mutable RAM starts non-executable; enabling exec requires writer exclusion), validated `Stage2MemType` (`NormalWb`, `DeviceUc` default for BARs, `PrefetchableWc` only for authorized alias-compatible apertures), architecture-specific synchronous stage-2 invalidation (`VmxInveptAndVpid`, `SvmAsidTlbControlOrRollover` rejecting `SvmInvlpgaOnly`, and Arm ordered `ArmIpas2ThenVmalle1Is`) across every possibly caching CPU before frame reuse, and epoch-bound `vm_bind_irq` retiring stale interrupt bindings.
  * **VMX and SVM context save, migration, and restore (`fos-e4yk`):** Fences the sole running owner and drains pending injections before migration; rejects offline target CPUs and unanswered migration IPIs; enforces Intel VMX `VMCLEAR` acknowledgement on the source CPU with `vmcs_launched` reset and CPU-local host state refresh; enforces AMD SVM GIF discipline, `VMSAVE`/`VMLOAD` auxiliary state, fresh local ASID binding, and conservative VMCB clean-bit clearing (`0`); records §22.11 RSB/VERW mitigations; and verifies bit-identical restored guest state against the preemption snapshot.
* **Exclusions:** Real hardware `VMRUN`/`VMLAUNCH`/`VMRESUME`/`VMCLEAR`/`ERET` instruction execution in `fos-frame-x86_64` and `fos-frame-aarch64`, nested-virtualization QEMU guest execution (`-cpu host` / nested SVM/VMX/EL2), and `VMM.01` `vesseld` monitor bring-up (explicitly marked `did-not-run` in `scripts/test_frm12_e2e.py`; Simulated/Static verification never claims Nested-QEMU or bare-metal virtualization execution).

## Objects and transitions

1. **Qualified capability set & architecture host (`VirtController`, `VmCapabilitySet`, `VirtArch`).**
   * *Owner:* Frame virtualization seam (`fos-frame-api::virt`).
   * *Precondition:* Hardware virtualization host capabilities probed (`el2_accessible` required for Arm hosting per §6.6 and `OQ-11`). Each optional `VmFeature` names its required `SaveStateMask`.
   * *Linearization point:* `offer_feature(feature, available_save_state)` admits `feature` into `VmCapabilitySet` if and only if architecture compatibility holds and `(available_save_state & required) == required`.
   * *Terminal state:* Immutable admitted capability mask bound to newly created VMs.
   * *Recovery path:* Missing save state or unsupported architecture returns `VirtError::MissingRequiredSaveState` / `VirtError::UnsupportedFeatureForArch` with zero mutation of `VmCapabilitySet`.

2. **Guest feature & register filter (`CpuFeaturePolicy`, `GuestFeatureRequest`).**
   * *Owner:* Per-VM capability policy inside `VirtController`.
   * *Precondition:* Default-deny MSR, SysReg, and I/O port allowlists configured before vCPU execution.
   * *Linearization point:* `handle_guest_feature_request` evaluates CPUID mask or MSR/SysReg/port allowlist against immutable host state.
   * *Terminal state:* Defined guest response (`Allowed`, `CpuidZeroed`, `InjectGeneralProtectionFault`, or `InjectUndefinedInstruction`) with invariant `host_state_digest`.
   * *Recovery path:* Masked CPUID bits zero cleanly; disallowed MSR/SysReg/port accesses trap into the guest without altering any host register or policy entry.

3. **Arm EL2 vCPU context (`El2GuestContext`).**
   * *Owner:* Single vCPU slot inside `VirtController` (`ArmEl2Vhe` or `ArmEl1El2Stub`).
   * *Precondition:* `el2_accessible == true`; `spsr_el2` targets guest EL0/EL1 mode only (never host EL2/EL3).
   * *Linearization point:* `el2_enter_and_exit` loads the target vCPU's exact context, processes an exit during a guest exception, saves the updated PC/SPSR/registers back into that vCPU alone, and clears transient scratch state before switching or returning.
   * *Terminal state:* Next vCPU entry or exception return observes strictly its own PC, SPSR, SP, and system registers with zero cross-vCPU contamination.
   * *Recovery path:* Illegal return SPSR or inaccessible EL2 fails closed (`IllegalGuestReturnState` / `El2Unavailable`) before entering guest mode.

4. **Second-stage page table & interrupt bindings (`Stage2Mapping`, `Stage2RetirementToken`, `VmIrqBinding`).**
   * *Owner:* Per-VM `GuestPageTable` inside `VirtController`.
   * *Precondition:* Page-aligned GPA/HPA, valid `Stage2Perm` (W+X inexpressible; mutable RAM starts non-executable; `ReadExec` requires `writers_excluded == true`), valid `Stage2MemType` (`PrefetchableWc` requires `authorized_prefetchable_aperture && alias_compatible`).
   * *Linearization point:* `begin_unmap_stage2` removes translation visibility and issues a single-use `Stage2RetirementToken` capturing `caching_cpus_mask` and bound IRQ state. `complete_stage2_invalidation` validates the architecture-specific invalidation kind and clears acknowledged CPUs. `retire_stage2_frame` releases the frame only once `caching_cpus_mask == 0` and dependent interrupt bindings have retired.
   * *Terminal state:* Retired host physical frame returned cleanly; stale `vm_bind_irq` tokens rejected.
   * *Recovery path:* `SvmInvlpgaOnly`, out-of-order Arm TLBI, remaining unacknowledged CPUs, or active interrupt bindings fail closed (`InsufficientInvalidationScope`, `PendingStage2Invalidation`, `PendingInterruptRetirement`) without recycling the frame.

5. **vCPU world-switch & cross-CPU migration (`VcpuState`, `VcpuSnapshot`, `MigrationHandshake`).**
   * *Owner:* Sole running CPU / vCPU thread inside `VirtController`.
   * *Precondition:* vCPU stopped (`!running`), pending interrupt injection drained (`pending_irq == None`), target CPU online (`(offline_cpu_mask & (1 << target_cpu)) == 0`), migration IPI acknowledged, and architecture-specific detach complete (`VMCLEAR` acknowledged on old CPU for Intel VMX; GIF discipline + `VMSAVE` + fresh local ASID + zeroed VMCB clean bits for AMD SVM).
   * *Linearization point:* `migrate_vcpu` atomically transfers ownership from `old_cpu` to `target_cpu`, refreshes CPU-local host state and interrupt routing, resets VMX `vmcs_launched = false` (or assigns fresh SVM ASID and zeroes clean bits), and verifies restored register/control state matches the preemption snapshot.
   * *Terminal state:* vCPU loaded on `target_cpu` with bit-identical architectural state and zero stale state on `old_cpu`.
   * *Recovery path:* Running vCPU, undrained injection, offline target, unanswered migration IPI, or missing `VMCLEAR` fails closed with the vCPU preserved on `old_cpu`.

## Invariants

| ID | Enforcement site | Independent check |
|---|---|---|
| `FOS-INV-01` | `crates/frame/fos-frame-api/src/virt.rs` is `#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::let_underscore_must_use)]`, zero external dependencies. | `registry-check` (`GOV.02`) and MIR unsafe gate (`GOV.09`). |
| `FOS-INV-11` | `Stage2Perm` excludes writable-and-executable mappings; mutable guest RAM begins non-executable; enabling `ReadExec` requires `writers_excluded == true`; BARs default to `DeviceUc`. | Focused unit & negative controls in `crates/frame/fos-frame-api/tests/frm12_virt.rs` (gated in `scripts/landing_gate.py`). |
| `FOS-INV-27` | `Stage2RetirementToken`, `VirtController::verify_invariants()`, and `MigrationHandshake` forbid frame reuse before scoped `INVEPT`/VPID, SVM ASID TLB control/rollover, or ordered Arm `IPAS2E1IS`+`VMALLE1IS` retirement across all caching CPUs and forbid VMX migration without source-CPU `VMCLEAR`. | Seeded-defect negative controls (`SeededVirtDefect`) in `tests/frm12_virt.rs` and `scripts/test_frm12_e2e.py`. |

## Failures

* **Feature offered without required save state (`fos-n6iz`):** Fails closed with `MissingRequiredSaveState` leaving `VmCapabilitySet` bit-for-bit unchanged; Arm hosting with masked EL2 fails with `El2Unavailable`.
* **Masked CPUID or disallowed MSR/SysReg/port (`fos-dzz6`):** Returns defined guest response (`CpuidZeroed` / `InjectGeneralProtectionFault` / `InjectUndefinedInstruction`) with unchanged `host_state_digest`.
* **Illegal EL2 return or cross-vCPU contamination (`fos-mh4p`):** Illegal host-privilege SPSR refused (`IllegalGuestReturnState`); exception exit saves and restores exact per-vCPU PC/status without importing prior vCPU context.
* **Premature stage-2 frame reuse or insufficient invalidation (`fos-f5t6`):** `SvmInvlpgaOnly` refused (`InsufficientInvalidationScope`); reuse with unacknowledged caching CPUs or live interrupt bindings refused (`PendingStage2Invalidation`, `PendingInterruptRetirement`); stale IRQ posts refused (`StaleInterruptBinding`).
* **Unsafe migration (`fos-e4yk`):** Running vCPU, undrained injection, offline target CPU, unanswered migration IPI, missing VMX `VMCLEAR`, or missing SVM `VMSAVE`/GIF discipline each fail closed without mutating ownership.

## Nerve interface

`FRM.12` is a kernel Frame interface with no external Nerve RPC endpoint.

* **Caller:** Kernel Nucleus VM/vCPU objects, `vesseld` via Nucleus (`VMM.01`), and lab/gate harnesses (`scripts/test_frm12_e2e.py`).
* **Rights & effects:** Kernel-internal only (`R0` capability/snapshot inspection; `R1` bounded in-memory vCPU, stage-2 page-table, and migration state transitions).
* **Evidence & fields exposed:** Machine-readable JSONL events carry `run_id`, `attempt`, `case_id`, `step`, `embedding` (`Simulated` vs `Native`), `arch` (`AmdSvm`/`IntelVmx`/`ArmEl2Vhe`), `expected`, `observed`, `first_divergence`, and redacted replay commands. No guest memory contents or host secrets appear in diagnostics.

## Lab scenarios

1. **`fos-n6iz` (Qualified VM capabilities & save-state coupling):** Offer VM features (`XsaveAvx512`, `CetShadowStack`, `ArmPac`, `Lbr`) without required save state and verify refusal + bit-identical preserved capability set; verify masked Arm EL2 disables hosting; verify `SeededVirtDefect::AdmitFeatureWithoutSaveState` is caught by `verify_invariants()`.
2. **`fos-dzz6` (Masked CPUID & disallowed MSR/port filtering):** Request masked CPUID bits and disallowed MSRs/SysRegs/I/O ports; verify defined guest fault/zero responses and unchanged `host_state_digest`; verify `SeededVirtDefect::AllowDisallowedMsr` is caught.
3. **`fos-mh4p` (Arm EL2 entry & exception return):** Run two vCPUs under `ArmEl2Vhe` and `ArmEl1El2Stub`, trigger an EL2 exit during a guest exception on vCPU 0, switch to vCPU 1, return to vCPU 0, and prove exact guest PC/SPSR/SP/TPIDR restoration with zero prior-vCPU context leakage; reject illegal EL2/EL3 return SPSR; verify `SeededVirtDefect::LeakPriorVcpuContextOnEl2Return` is caught.
4. **`fos-f5t6` (Stage-2 translation & interrupt retirement):** Validate `DeviceUc` BAR default vs authorized `PrefetchableWc` and `ReadExec` writer-exclusion; unmap a frame cached on CPUs 0 and 1 with a bound IRQ; refuse `SvmInvlpgaOnly` and out-of-order Arm TLBI; block frame reuse until all caching CPUs acknowledge valid invalidation AND interrupt bindings retire; reject stale IRQ posts; verify `SeededVirtDefect::AllowEarlyStage2Reuse` is caught.
5. **`fos-e4yk` (VMX & SVM context save, migration, and restore):** Migrate stopped vCPUs across eligible online cores on both `IntelVmx` (requiring source-CPU `VMCLEAR` + migration IPI ACK + `vmcs_launched` reset) and `AmdSvm` (requiring GIF discipline + `VMSAVE`/`VMLOAD` + fresh local ASID + zeroed VMCB clean bits); refuse running vCPU, undrained injection, offline target CPU, and unanswered IPI; prove bit-identical restored state against preemption snapshot; verify `SeededVirtDefect::SkipVmclearOnVmxMigration` is caught by `verify_invariants()`.
6. **`fos-vuev` (Integrated contract runner):** `scripts/test_frm12_e2e.py` joins all five unit rows by executing the compiled `fos-frame-api` `frm12_virt` test binary across two clean attempts plus missing-binary exit-2 negative control, explicitly reporting nested-QEMU hardware execution as `did_not_run`.

## Open questions

* **`OQ-11` (decided default for G2/G3, owner: kernel):** Use Arm `EL2` with Virtualization Host Extensions (`ArmEl2Vhe`) where exposed and qualified, retaining the `ArmEl1El2Stub` path under test and disabling Vessel hosting whenever `EL2` is masked or absent (§6.6, §35).
