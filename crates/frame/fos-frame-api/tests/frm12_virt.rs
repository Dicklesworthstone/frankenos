//! `FRM.12 G3` (`fos-2r6f2`: `fos-n6iz`, `fos-dzz6`, `fos-mh4p`, `fos-f5t6`, `fos-e4yk`)
//! — Safe `#![no_std]` virtualization extensions (`Vcpu`, `GuestPageTable`) across
//! AMD SVM, Intel VMX, and Arm EL2/VHE (`OQ-11`).

use fos_frame_api::Provenance;
use fos_frame_api::mmu::Granule;
use fos_frame_api::virt::{
    ARM64_GUEST_SPSR_EL0T, ARM64_GUEST_SPSR_EL1H, ARM64_HOST_SPSR_EL2H, CpuFeaturePolicy,
    El2ExitReason, El2GuestContext, GuestFeatureRequest, GuestResponse, MigrationHandshake,
    SAVE_ARM_PAC, SAVE_BASE_GPRS, SAVE_CET_SSP, SAVE_DEBUG_REGS, SAVE_LBR, SAVE_XSAVE_AVX,
    SAVE_XSAVE_AVX512, SeededVirtDefect, Stage2InvalidationKind, Stage2MemType, Stage2Perm,
    VcpuSnapshot, VirtArch, VirtController, VirtError, VirtHostCaps, VmCapabilitySet, VmFeature,
};

#[test]
fn fos_n6iz_qualified_vm_capabilities_save_state_coupling_and_el2_gating() {
    // Arm hosting MUST be disabled when EL2 is masked regardless of architecture level (§6.6, OQ-11).
    let arm_no_el2 = VirtHostCaps::new(
        VirtArch::ArmEl2Vhe,
        Provenance::Simulated,
        false,
        true,
        SAVE_BASE_GPRS | SAVE_ARM_PAC,
        256,
        4,
    );
    assert_eq!(
        VirtController::new(arm_no_el2).err(),
        Some(VirtError::El2Unavailable)
    );
    let arm_stub_no_el2 = VirtHostCaps::new(
        VirtArch::ArmEl1El2Stub,
        Provenance::Simulated,
        false,
        false,
        SAVE_BASE_GPRS,
        256,
        4,
    );
    assert_eq!(
        VirtController::new(arm_stub_no_el2).err(),
        Some(VirtError::El2Unavailable)
    );
    let arm_no_vhe = VirtHostCaps::new(
        VirtArch::ArmEl2Vhe,
        Provenance::Simulated,
        true,
        false,
        SAVE_BASE_GPRS,
        256,
        4,
    );
    assert_eq!(
        VirtController::new(arm_no_vhe).err(),
        Some(VirtError::VheUnavailable)
    );

    // AMD SVM host with base GPRS + AVX + DebugRegs save state (lacking AVX-512, LBR, CET save state).
    let host_save = SAVE_BASE_GPRS | SAVE_XSAVE_AVX | SAVE_DEBUG_REGS;
    let host = VirtHostCaps::new(
        VirtArch::AmdSvm,
        Provenance::Simulated,
        false,
        false,
        host_save,
        1024,
        8,
    );
    let mut ctrl = VirtController::new(host).unwrap();
    let mut caps = VmCapabilitySet::new(VirtArch::AmdSvm, host_save);
    caps.offer_feature(VmFeature::NestedPaging, host_save)
        .unwrap();
    caps.offer_feature(VmFeature::XsaveAvx, host_save).unwrap();
    let before = caps;

    // Core fos-n6iz requirement: offer VM features WITHOUT their required save state ->
    // reject each feature and preserve the previous capability set bit-for-bit!
    assert_eq!(
        caps.offer_feature(VmFeature::XsaveAvx512, host_save),
        Err(VirtError::MissingRequiredSaveState)
    );
    assert_eq!(
        caps.offer_feature(VmFeature::CetShadowStack, host_save),
        Err(VirtError::MissingRequiredSaveState)
    );
    assert_eq!(
        caps.offer_feature(VmFeature::Lbr, host_save),
        Err(VirtError::MissingRequiredSaveState)
    );
    // Architecture-incompatible feature also refused with unchanged set.
    assert_eq!(
        caps.offer_feature(VmFeature::ArmPac, host_save | SAVE_ARM_PAC),
        Err(VirtError::UnsupportedFeatureForArch)
    );
    assert_eq!(caps, before);

    let vm = ctrl
        .create_vm(caps, CpuFeaturePolicy::default_deny(0x00FF))
        .unwrap();
    assert_eq!(
        ctrl.offer_vm_feature(vm, VmFeature::CetShadowStack, host_save),
        Err(VirtError::MissingRequiredSaveState)
    );
    assert_eq!(ctrl.vm_capabilities(vm), Some(before));
    // Valid feature whose save state IS present succeeds.
    ctrl.offer_vm_feature(vm, VmFeature::DebugRegs, host_save)
        .unwrap();
    assert!(
        ctrl.vm_capabilities(vm)
            .unwrap()
            .contains(VmFeature::DebugRegs)
    );
    ctrl.verify_invariants().unwrap();

    // Seeded negative control: admitting a feature without save state MUST be caught by verify_invariants()!
    let mut broken =
        VirtController::with_seeded_defect(host, SeededVirtDefect::AdmitFeatureWithoutSaveState)
            .unwrap();
    let bvm = broken
        .create_vm(before, CpuFeaturePolicy::default_deny(0x00FF))
        .unwrap();
    broken
        .offer_vm_feature(bvm, VmFeature::XsaveAvx512, host_save)
        .expect("seeded defect admitted AVX-512 without save state");
    assert!(
        broken
            .vm_capabilities(bvm)
            .unwrap()
            .contains(VmFeature::XsaveAvx512)
    );
    assert_eq!(
        broken.verify_invariants(),
        Err("VM admitted feature without required host save state")
    );
    let _ = (SAVE_XSAVE_AVX512, SAVE_LBR, SAVE_CET_SSP);
}

#[test]
fn fos_dzz6_deny_masked_cpu_features_and_disallowed_msrs_preserving_host_state() {
    let host_save = SAVE_BASE_GPRS | SAVE_XSAVE_AVX;
    let host = VirtHostCaps::new(
        VirtArch::AmdSvm,
        Provenance::Simulated,
        false,
        false,
        host_save,
        512,
        4,
    );
    let mut ctrl = VirtController::new(host).unwrap();
    let caps = VmCapabilitySet::new(VirtArch::AmdSvm, host_save);
    // Expose only CPUID bits 0 and 5; allow only MSR 0x1B (APIC_BASE) and serial port 0x3F8.
    let mut policy = CpuFeaturePolicy::default_deny((1u64 << 0) | (1u64 << 5));
    policy.allow_msr(0x0000_001B).unwrap();
    policy.allow_port(0x03F8).unwrap();

    let vm = ctrl.create_vm(caps, policy).unwrap();
    let vcpu = ctrl.create_vcpu(vm, 0).unwrap();
    let host_digest_before = ctrl.host_state_digest();

    // Positive controls: exposed CPUID bits, allow-listed MSR, allow-listed port succeed.
    assert_eq!(
        ctrl.handle_guest_feature_request(vcpu, GuestFeatureRequest::CpuidLeaf1Bit(5)),
        Ok(GuestResponse::CpuidExposed)
    );
    assert_eq!(
        ctrl.handle_guest_feature_request(vcpu, GuestFeatureRequest::MsrRead(0x1B)),
        Ok(GuestResponse::Allowed)
    );
    assert_eq!(
        ctrl.handle_guest_feature_request(
            vcpu,
            GuestFeatureRequest::IoPortOut {
                port: 0x3F8,
                value: b'A' as u32
            }
        ),
        Ok(GuestResponse::Allowed)
    );

    // Core fos-dzz6 requirement: masked CPU feature and disallowed registers yield defined
    // guest responses with ZERO host state mutation!
    assert_eq!(
        ctrl.handle_guest_feature_request(vcpu, GuestFeatureRequest::CpuidLeaf1Bit(28)),
        Ok(GuestResponse::CpuidZeroed)
    );
    assert_eq!(
        ctrl.handle_guest_feature_request(vcpu, GuestFeatureRequest::MsrRead(0xC000_0082)),
        Ok(GuestResponse::InjectGeneralProtectionFault)
    );
    assert_eq!(
        ctrl.handle_guest_feature_request(
            vcpu,
            GuestFeatureRequest::MsrWrite {
                msr: 0xC000_0082,
                value: 0xDEAD_BEEF
            }
        ),
        Ok(GuestResponse::InjectGeneralProtectionFault)
    );
    assert_eq!(
        ctrl.handle_guest_feature_request(vcpu, GuestFeatureRequest::IoPortIn(0xCF8)),
        Ok(GuestResponse::InjectGeneralProtectionFault)
    );
    assert_eq!(ctrl.host_state_digest(), host_digest_before);
    ctrl.verify_invariants().unwrap();

    // Arm EL2 disallowed SysReg injects UndefinedInstruction with unchanged host state.
    let arm_host = VirtHostCaps::new(
        VirtArch::ArmEl2Vhe,
        Provenance::Simulated,
        true,
        true,
        SAVE_BASE_GPRS,
        256,
        4,
    );
    let mut arm_ctrl = VirtController::new(arm_host).unwrap();
    let arm_vm = arm_ctrl
        .create_vm(
            VmCapabilitySet::new(VirtArch::ArmEl2Vhe, SAVE_BASE_GPRS),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    let arm_vcpu = arm_ctrl.create_vcpu(arm_vm, 0).unwrap();
    let arm_digest = arm_ctrl.host_state_digest();
    assert_eq!(
        arm_ctrl.handle_guest_feature_request(arm_vcpu, GuestFeatureRequest::SysRegAccess(0x3800)),
        Ok(GuestResponse::InjectUndefinedInstruction)
    );
    assert_eq!(arm_ctrl.host_state_digest(), arm_digest);

    // Seeded negative control: allowing a disallowed MSR mutates host_state_digest!
    let mut broken =
        VirtController::with_seeded_defect(host, SeededVirtDefect::AllowDisallowedMsr).unwrap();
    let bvm = broken.create_vm(caps, policy).unwrap();
    let bvcpu = broken.create_vcpu(bvm, 0).unwrap();
    let b_before = broken.host_state_digest();
    assert_eq!(
        broken.handle_guest_feature_request(
            bvcpu,
            GuestFeatureRequest::MsrWrite {
                msr: 0xC000_0082,
                value: 0xDEAD_BEEF
            }
        ),
        Ok(GuestResponse::Allowed)
    );
    assert_ne!(broken.host_state_digest(), b_before);
}

#[test]
fn fos_mh4p_arm_el2_entry_exception_return_and_cross_vcpu_isolation() {
    for (arch, vhe) in [
        (VirtArch::ArmEl2Vhe, true),
        (VirtArch::ArmEl1El2Stub, false),
    ] {
        let host = VirtHostCaps::new(
            arch,
            Provenance::Simulated,
            true,
            vhe,
            SAVE_BASE_GPRS | SAVE_ARM_PAC,
            256,
            4,
        );
        let mut ctrl = VirtController::new(host).unwrap();
        let vm = ctrl
            .create_vm(
                VmCapabilitySet::new(arch, SAVE_BASE_GPRS | SAVE_ARM_PAC),
                CpuFeaturePolicy::default_deny(0),
            )
            .unwrap();
        let v0 = ctrl.create_vcpu(vm, 0).unwrap();
        let v1 = ctrl.create_vcpu(vm, 0).unwrap();

        // Illegal return into host EL2 mode MUST be refused!
        let bad_ctx = El2GuestContext {
            elr_el2: 0xFFFF_0000_0000_1000,
            spsr_el2: ARM64_HOST_SPSR_EL2H,
            sp_el1: 0x4000_0000,
            sctlr_el1: 0x1,
            tpidr_el1: 0x1111,
            gprs: [1; 8],
        };
        assert_eq!(
            ctrl.set_el2_context(v0, bad_ctx),
            Err(VirtError::IllegalGuestReturnState)
        );

        let ctx0 = El2GuestContext {
            elr_el2: 0x4008_0000,
            spsr_el2: ARM64_GUEST_SPSR_EL1H,
            sp_el1: 0x4010_0000,
            sctlr_el1: 0x30D0_1825,
            tpidr_el1: 0xAAAA_0000_0000_0001,
            gprs: [10, 11, 12, 13, 14, 15, 16, 17],
        };
        let ctx1 = El2GuestContext {
            elr_el2: 0x5008_0000,
            spsr_el2: ARM64_GUEST_SPSR_EL0T,
            sp_el1: 0x5010_0000,
            sctlr_el1: 0x30D0_1821,
            tpidr_el1: 0xBBBB_0000_0000_0002,
            gprs: [20, 21, 22, 23, 24, 25, 26, 27],
        };
        ctrl.set_el2_context(v0, ctx0).unwrap();
        ctrl.set_el2_context(v1, ctx1).unwrap();

        // Run v1 first (leaves v1 as prior EL2 context), then trigger an EL2 exit during a
        // guest synchronous exception on v0 -> v0 MUST restore its exact updated PC/SPSR/TPIDR
        // WITHOUT importing anything from v1!
        let out1 = ctrl.el2_enter_and_exit(v1, El2ExitReason::WfiTrap).unwrap();
        assert_eq!(out1, ctx1);

        let out0 = ctrl
            .el2_enter_and_exit(
                v0,
                El2ExitReason::GuestSynchronousException {
                    ec: 0x24,
                    iss: 0x4,
                    next_pc: 0x4008_0200,
                },
            )
            .unwrap();
        assert_eq!(out0.elr_el2, 0x4008_0200);
        assert_eq!(out0.spsr_el2, ARM64_GUEST_SPSR_EL1H);
        assert_eq!(out0.tpidr_el1, ctx0.tpidr_el1);
        assert_eq!(out0.gprs, ctx0.gprs);
        assert_eq!(ctrl.el2_context(v1), Some(ctx1));
        ctrl.verify_invariants().unwrap();
    }

    // Seeded negative control: leaking prior vCPU context on EL2 exit MUST break exact PC/SPSR!
    let host = VirtHostCaps::new(
        VirtArch::ArmEl2Vhe,
        Provenance::Simulated,
        true,
        true,
        SAVE_BASE_GPRS,
        256,
        4,
    );
    let mut broken =
        VirtController::with_seeded_defect(host, SeededVirtDefect::LeakPriorVcpuContextOnEl2Return)
            .unwrap();
    let vm = broken
        .create_vm(
            VmCapabilitySet::new(VirtArch::ArmEl2Vhe, SAVE_BASE_GPRS),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    let v0 = broken.create_vcpu(vm, 0).unwrap();
    let v1 = broken.create_vcpu(vm, 0).unwrap();
    broken
        .set_el2_context(
            v0,
            El2GuestContext {
                elr_el2: 0x4008_0000,
                spsr_el2: ARM64_GUEST_SPSR_EL1H,
                sp_el1: 0x4010_0000,
                sctlr_el1: 1,
                tpidr_el1: 0x1111,
                gprs: [1; 8],
            },
        )
        .unwrap();
    broken
        .set_el2_context(
            v1,
            El2GuestContext {
                elr_el2: 0x5008_0000,
                spsr_el2: ARM64_GUEST_SPSR_EL0T,
                sp_el1: 0x5010_0000,
                sctlr_el1: 2,
                tpidr_el1: 0x2222,
                gprs: [2; 8],
            },
        )
        .unwrap();
    let _ = broken
        .el2_enter_and_exit(v1, El2ExitReason::WfiTrap)
        .unwrap();
    let contaminated = broken
        .el2_enter_and_exit(
            v0,
            El2ExitReason::GuestSynchronousException {
                ec: 0x24,
                iss: 0x4,
                next_pc: 0x4008_0200,
            },
        )
        .unwrap();
    assert_ne!(contaminated.elr_el2, 0x4008_0200);
    assert_eq!(contaminated.elr_el2, 0x5008_0000);
    assert_eq!(contaminated.spsr_el2, ARM64_GUEST_SPSR_EL0T);
}

#[test]
fn fos_f5t6_retire_stale_stage2_translations_and_interrupt_bindings() {
    let host = VirtHostCaps::new(
        VirtArch::AmdSvm,
        Provenance::Simulated,
        false,
        false,
        SAVE_BASE_GPRS,
        1024,
        4,
    );
    let mut ctrl = VirtController::new(host).unwrap();
    let vm = ctrl
        .create_vm(
            VmCapabilitySet::new(VirtArch::AmdSvm, SAVE_BASE_GPRS),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    let v0 = ctrl.create_vcpu(vm, 0).unwrap();

    // §12.1 memory-type and W^X enforcement:
    // PrefetchableWc without authorization or alias compatibility MUST refuse!
    assert_eq!(
        ctrl.vm_map_guest(
            vm,
            0xE000_0000,
            0xFE00_0000,
            4096,
            Stage2Perm::ReadWrite,
            Stage2MemType::PrefetchableWc,
            Granule::Page4K,
            false,
            false,
            true,
        ),
        Err(VirtError::IncompatibleMemoryType)
    );
    // ReadExec without writer exclusion MUST refuse (FOS-INV-11)!
    assert_eq!(
        ctrl.vm_map_guest(
            vm,
            0x1000_0000,
            0x8000_0000,
            4096,
            Stage2Perm::ReadExec,
            Stage2MemType::NormalWb,
            Granule::Page4K,
            false,
            false,
            false,
        ),
        Err(VirtError::ExecutableRequiresWriterExclusion)
    );
    // Valid DeviceUc BAR and ReadWrite guest RAM succeed.
    ctrl.vm_map_guest(
        vm,
        0xE000_0000,
        0xFE00_0000,
        4096,
        Stage2Perm::ReadWrite,
        Stage2MemType::DeviceUc,
        Granule::Page4K,
        false,
        false,
        false,
    )
    .unwrap();
    let hpa = 0x8000_0000u64;
    ctrl.vm_map_guest(
        vm,
        0x1000_0000,
        hpa,
        4096,
        Stage2Perm::ReadWrite,
        Stage2MemType::NormalWb,
        Granule::Page4K,
        false,
        false,
        false,
    )
    .unwrap();

    // CPUs 0 and 1 both cache the translation, AND an interrupt binding references the frame!
    ctrl.record_stage2_tlb_fill(vm, 0x1000_0000, 0).unwrap();
    ctrl.record_stage2_tlb_fill(vm, 0x1000_0000, 1).unwrap();
    let irq = ctrl.vm_bind_irq(0, vm, v0, 0x45, Some(hpa)).unwrap();
    ctrl.post_vm_irq(irq).unwrap();

    let tok = ctrl.begin_unmap_stage2(vm, 0x1000_0000).unwrap();

    // SVM INVLPGA alone is explicitly INSUFFICIENT (§12.1)!
    assert_eq!(
        ctrl.complete_stage2_invalidation(&tok, 0, Stage2InvalidationKind::SvmInvlpgaOnly),
        Err(VirtError::InsufficientInvalidationScope)
    );
    // Arm IPAS2-only / VMX invalidation wrong on SVM too.
    assert_eq!(
        ctrl.complete_stage2_invalidation(&tok, 0, Stage2InvalidationKind::VmxInveptAndVpid),
        Err(VirtError::InsufficientInvalidationScope)
    );

    // Core fos-f5t6 requirement: block reuse while live IRQ binding OR stale stage-2 TLB remains!
    assert_eq!(
        ctrl.retire_stage2_frame(tok),
        Err(VirtError::PendingInterruptRetirement)
    );
    ctrl.retire_vm_irq(irq).unwrap();
    // Stale IRQ post after retirement MUST fail!
    assert_eq!(ctrl.post_vm_irq(irq), Err(VirtError::StaleInterruptBinding));

    // Only CPU 0 invalidated -> CPU 1 still holds stale translation -> STILL blocked!
    ctrl.complete_stage2_invalidation(&tok, 0, Stage2InvalidationKind::SvmAsidTlbControlOrRollover)
        .unwrap();
    assert_eq!(
        ctrl.retire_stage2_frame(tok),
        Err(VirtError::PendingStage2Invalidation)
    );

    // Once CPU 1 also completes qualified SVM ASID invalidation, single-use token retires frame!
    ctrl.complete_stage2_invalidation(&tok, 1, Stage2InvalidationKind::SvmAsidTlbControlOrRollover)
        .unwrap();
    assert_eq!(ctrl.retire_stage2_frame(tok), Ok(hpa));
    assert_eq!(
        ctrl.retire_stage2_frame(tok),
        Err(VirtError::StaleRetirementToken)
    );
    ctrl.verify_invariants().unwrap();

    // Arm EL2 ordered TLBI check: ArmIpas2Only refused; ArmIpas2ThenVmalle1Is accepted.
    let arm_host = VirtHostCaps::new(
        VirtArch::ArmEl2Vhe,
        Provenance::Simulated,
        true,
        true,
        SAVE_BASE_GPRS,
        256,
        2,
    );
    let mut arm = VirtController::new(arm_host).unwrap();
    let avm = arm
        .create_vm(
            VmCapabilitySet::new(VirtArch::ArmEl2Vhe, SAVE_BASE_GPRS),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    arm.vm_map_guest(
        avm,
        0x2000_0000,
        0x9000_0000,
        4096,
        Stage2Perm::ReadWrite,
        Stage2MemType::NormalWb,
        Granule::Page4K,
        false,
        false,
        false,
    )
    .unwrap();
    arm.record_stage2_tlb_fill(avm, 0x2000_0000, 0).unwrap();
    let atok = arm.begin_unmap_stage2(avm, 0x2000_0000).unwrap();
    assert_eq!(
        arm.complete_stage2_invalidation(&atok, 0, Stage2InvalidationKind::ArmIpas2Only),
        Err(VirtError::InsufficientInvalidationScope)
    );
    arm.complete_stage2_invalidation(&atok, 0, Stage2InvalidationKind::ArmIpas2ThenVmalle1Is)
        .unwrap();
    assert_eq!(arm.retire_stage2_frame(atok), Ok(0x9000_0000));

    // Seeded negative control: AllowEarlyStage2Reuse recycles frame while CPU 1 still caches it ->
    // caught by verify_invariants()!
    let mut broken =
        VirtController::with_seeded_defect(host, SeededVirtDefect::AllowEarlyStage2Reuse).unwrap();
    let bvm = broken
        .create_vm(
            VmCapabilitySet::new(VirtArch::AmdSvm, SAVE_BASE_GPRS),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    broken
        .vm_map_guest(
            bvm,
            0x1000_0000,
            hpa,
            4096,
            Stage2Perm::ReadWrite,
            Stage2MemType::NormalWb,
            Granule::Page4K,
            false,
            false,
            false,
        )
        .unwrap();
    broken.record_stage2_tlb_fill(bvm, 0x1000_0000, 1).unwrap();
    let btok = broken.begin_unmap_stage2(bvm, 0x1000_0000).unwrap();
    assert_eq!(broken.retire_stage2_frame(btok), Ok(hpa));
    assert_eq!(
        broken.verify_invariants(),
        Err("retired stage-2 frame still has unacknowledged caching CPUs")
    );
}

#[test]
fn fos_e4yk_save_migrate_and_restore_vmx_and_svm_contexts() {
    let snap = VcpuSnapshot {
        rip: 0xFFFF_FFFF_8010_4200,
        rsp: 0xFFFF_8880_001F_F000,
        rflags: 0x0000_0246,
        cr0: 0x8005_0033,
        cr3: 0x0000_0000_0020_0000,
        cr4: 0x0000_06F0,
        efer: 0x0000_0D01,
        fs_base: 0x0000_7F00_1234_0000,
        gs_base: 0xFFFF_8880_0004_0000,
        gprs: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
    };

    // 1. Intel VMX migration: enforce stopped owner, drained injection, online target,
    //    answered migration IPI, source-CPU VMCLEAR, host-state refresh, and bit-identical state!
    let vmx_host = VirtHostCaps::new(
        VirtArch::IntelVmx,
        Provenance::Simulated,
        false,
        false,
        SAVE_BASE_GPRS | SAVE_XSAVE_AVX,
        256,
        4,
    );
    let mut vmx = VirtController::new(vmx_host).unwrap();
    vmx.set_cpu_offline(3, true).unwrap();
    let vmx_vm = vmx
        .create_vm(
            VmCapabilitySet::new(VirtArch::IntelVmx, SAVE_BASE_GPRS | SAVE_XSAVE_AVX),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    let vmx_vcpu = vmx.create_vcpu(vmx_vm, 0).unwrap();

    // Running vCPU or undrained injection MUST refuse migration!
    vmx.save_vcpu_snapshot(vmx_vcpu, snap, true, None).unwrap();
    let good_vmx_hs = MigrationHandshake {
        target_cpu: 2,
        migration_ipi_acked: true,
        vmx_vmclear_acked_on_source: true,
        svm_gif_disciplined: false,
        svm_vmsave_vmload_done: false,
        rsb_stuffed: true,
        verw_cleared: true,
    };
    assert_eq!(
        vmx.migrate_vcpu(vmx_vcpu, good_vmx_hs),
        Err(VirtError::VcpuStillRunning)
    );
    vmx.save_vcpu_snapshot(vmx_vcpu, snap, false, Some(0x30))
        .unwrap();
    assert_eq!(
        vmx.migrate_vcpu(vmx_vcpu, good_vmx_hs),
        Err(VirtError::PendingInjectionUndrained)
    );
    vmx.save_vcpu_snapshot(vmx_vcpu, snap, false, None).unwrap();

    // Offline target CPU, unanswered migration IPI, and missing source VMCLEAR each fail closed!
    assert_eq!(
        vmx.migrate_vcpu(
            vmx_vcpu,
            MigrationHandshake {
                target_cpu: 3,
                ..good_vmx_hs
            }
        ),
        Err(VirtError::TargetCpuOffline)
    );
    assert_eq!(
        vmx.migrate_vcpu(
            vmx_vcpu,
            MigrationHandshake {
                migration_ipi_acked: false,
                ..good_vmx_hs
            }
        ),
        Err(VirtError::UnansweredMigrationIpi)
    );
    assert_eq!(
        vmx.migrate_vcpu(
            vmx_vcpu,
            MigrationHandshake {
                vmx_vmclear_acked_on_source: false,
                ..good_vmx_hs
            }
        ),
        Err(VirtError::MissingVmclearOnSourceCpu)
    );

    // Valid VMX migration succeeds, resets vmcs_launched, refreshes host_state_cpu, preserves snap!
    let restored_vmx = vmx.migrate_vcpu(vmx_vcpu, good_vmx_hs).unwrap();
    assert_eq!(restored_vmx, snap);
    assert_eq!(vmx.read_vcpu_snapshot(vmx_vcpu), Some(snap));
    let st_vmx = vmx.vcpu_status(vmx_vcpu).unwrap();
    assert_eq!(st_vmx.loaded_cpu, 2);
    assert_eq!(st_vmx.host_state_cpu, 2);
    assert!(!st_vmx.vmcs_launched);
    assert!(st_vmx.vmx_vmclear_clean);
    assert_eq!(st_vmx.migrations, 1);
    vmx.verify_invariants().unwrap();

    // 2. AMD SVM migration: enforce GIF discipline, VMSAVE/VMLOAD, fresh local ASID, zeroed clean bits!
    let svm_host = VirtHostCaps::new(
        VirtArch::AmdSvm,
        Provenance::Simulated,
        false,
        false,
        SAVE_BASE_GPRS | SAVE_XSAVE_AVX,
        256,
        4,
    );
    let mut svm = VirtController::new(svm_host).unwrap();
    let svm_vm = svm
        .create_vm(
            VmCapabilitySet::new(VirtArch::AmdSvm, SAVE_BASE_GPRS | SAVE_XSAVE_AVX),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    let svm_vcpu = svm.create_vcpu(svm_vm, 0).unwrap();
    svm.save_vcpu_snapshot(svm_vcpu, snap, false, None).unwrap();
    let old_asid = svm.vcpu_status(svm_vcpu).unwrap().svm_asid;

    let bad_svm_hs = MigrationHandshake {
        target_cpu: 1,
        migration_ipi_acked: true,
        vmx_vmclear_acked_on_source: false,
        svm_gif_disciplined: false,
        svm_vmsave_vmload_done: true,
        rsb_stuffed: true,
        verw_cleared: true,
    };
    assert_eq!(
        svm.migrate_vcpu(svm_vcpu, bad_svm_hs),
        Err(VirtError::InvalidSvmWorldSwitch)
    );
    let good_svm_hs = MigrationHandshake {
        svm_gif_disciplined: true,
        ..bad_svm_hs
    };
    let restored_svm = svm.migrate_vcpu(svm_vcpu, good_svm_hs).unwrap();
    assert_eq!(restored_svm, snap);
    let st_svm = svm.vcpu_status(svm_vcpu).unwrap();
    assert_eq!(st_svm.loaded_cpu, 1);
    assert_eq!(st_svm.host_state_cpu, 1);
    assert_eq!(st_svm.svm_vmcb_clean_bits, 0);
    assert_ne!(st_svm.svm_asid, old_asid);
    svm.verify_invariants().unwrap();

    // Seeded negative control: skipping VMCLEAR on VMX migration MUST be caught by verify_invariants()!
    let mut broken =
        VirtController::with_seeded_defect(vmx_host, SeededVirtDefect::SkipVmclearOnVmxMigration)
            .unwrap();
    let bvm = broken
        .create_vm(
            VmCapabilitySet::new(VirtArch::IntelVmx, SAVE_BASE_GPRS | SAVE_XSAVE_AVX),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    let bvcpu = broken.create_vcpu(bvm, 0).unwrap();
    broken.save_vcpu_snapshot(bvcpu, snap, false, None).unwrap();
    let _ = broken
        .migrate_vcpu(
            bvcpu,
            MigrationHandshake {
                vmx_vmclear_acked_on_source: false,
                ..good_vmx_hs
            },
        )
        .expect("seeded defect migrated VMX without VMCLEAR");
    assert_eq!(
        broken.verify_invariants(),
        Err("VMX vCPU migrated without VMCLEAR on source CPU")
    );

    assert_virt_hardening_regressions();
}

fn assert_virt_hardening_regressions() {
    // 1. AArch32 M[4]=1 SPSR_EL2 (0x10) must be rejected as an illegal guest return state.
    let mut aarch32_ctx = El2GuestContext::empty();
    aarch32_ctx.spsr_el2 = 0x10;
    assert!(!aarch32_ctx.is_valid_guest_spsr());
    let arm_host = VirtHostCaps::new(
        VirtArch::ArmEl2Vhe,
        Provenance::Simulated,
        true,
        true,
        SAVE_BASE_GPRS,
        2,
        2,
    );
    let mut arm = VirtController::new(arm_host).unwrap();
    let vm1 = arm
        .create_vm(
            VmCapabilitySet::new(VirtArch::ArmEl2Vhe, SAVE_BASE_GPRS),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    // 2. VMID exhaustion (max_asid_or_vmid=2 only permits VMID 1) must fail closed instead of colliding.
    assert_eq!(
        arm.create_vm(
            VmCapabilitySet::new(VirtArch::ArmEl2Vhe, SAVE_BASE_GPRS),
            CpuFeaturePolicy::default_deny(0),
        ),
        Err(VirtError::CapacityExceeded)
    );
    // 3. offer_vm_feature cannot bypass host.supported_save_state via an overstated caller mask.
    assert_eq!(
        arm.offer_vm_feature(vm1, VmFeature::ArmPac, SAVE_BASE_GPRS | SAVE_ARM_PAC),
        Err(VirtError::MissingRequiredSaveState)
    );
    let v0 = arm.create_vcpu(vm1, 0).unwrap();
    assert_eq!(
        arm.set_el2_context(v0, aarch32_ctx),
        Err(VirtError::IllegalGuestReturnState)
    );

    // 4. Cross-mapping same HPA with RW+RX or incompatible memtypes must fail closed.
    arm.vm_map_guest(
        vm1,
        0x1000_0000,
        0x8000_0000,
        4096,
        Stage2Perm::ReadExec,
        Stage2MemType::NormalWb,
        Granule::Page4K,
        true,
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        arm.vm_map_guest(
            vm1,
            0x2000_0000,
            0x8000_0000,
            4096,
            Stage2Perm::ReadWrite,
            Stage2MemType::NormalWb,
            Granule::Page4K,
            false,
            false,
            false,
        ),
        Err(VirtError::ExecutableRequiresWriterExclusion)
    );
    assert_eq!(
        arm.vm_map_guest(
            vm1,
            0x2000_0000,
            0x8000_0000,
            4096,
            Stage2Perm::Read,
            Stage2MemType::DeviceUc,
            Granule::Page4K,
            false,
            false,
            false,
        ),
        Err(VirtError::IncompatibleMemoryType)
    );

    // 5. Failed SVM migration must not mutate target CPU ASID sequence, and offlining a CPU with a
    //    running vCPU must fail closed.
    let svm_host = VirtHostCaps::new(
        VirtArch::AmdSvm,
        Provenance::Simulated,
        false,
        false,
        SAVE_BASE_GPRS,
        8,
        2,
    );
    let mut svm = VirtController::new(svm_host).unwrap();
    let svm_vm = svm
        .create_vm(
            VmCapabilitySet::new(VirtArch::AmdSvm, SAVE_BASE_GPRS),
            CpuFeaturePolicy::default_deny(0),
        )
        .unwrap();
    let svm_vcpu = svm.create_vcpu(svm_vm, 0).unwrap();
    svm.save_vcpu_snapshot(svm_vcpu, VcpuSnapshot::empty(), true, None)
        .unwrap();
    assert_eq!(
        svm.set_cpu_offline(0, true),
        Err(VirtError::VcpuStillRunning)
    );
    let hs = MigrationHandshake {
        target_cpu: 1,
        migration_ipi_acked: true,
        vmx_vmclear_acked_on_source: false,
        svm_gif_disciplined: true,
        svm_vmsave_vmload_done: true,
        rsb_stuffed: true,
        verw_cleared: true,
    };
    // Running vCPU fails before touching target ASID sequence (so first good migration still gets ASID 2).
    assert_eq!(
        svm.migrate_vcpu(svm_vcpu, hs),
        Err(VirtError::VcpuStillRunning)
    );
    svm.save_vcpu_snapshot(svm_vcpu, VcpuSnapshot::empty(), false, None)
        .unwrap();
    svm.migrate_vcpu(svm_vcpu, hs).unwrap();
    assert_eq!(svm.vcpu_status(svm_vcpu).unwrap().svm_asid, 2);
    svm.verify_invariants().unwrap();
}
