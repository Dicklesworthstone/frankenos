//! `GFT.06 G2` integration tests (`fos-41s5b`: `fos-8on5`, `fos-0vjs`, `fos-3w5y`, `fos-u9oa`, `fos-3zpg`).
#![forbid(unsafe_code)]

use fos_nucleus_region::proc_sys_dev::{
    ProcError, ProcGeneratorCap, ProcNodeKind, SyntheticProcFs,
};

#[test]
fn fos_8on5_pid_recycling_rejects_old_synthetic_node_reference() {
    let mut procfs = SyntheticProcFs::new();
    let gen1 = procfs.spawn_process(1, 42, "/bin/old_worker");
    let old_status = procfs
        .open_proc_node(1, 42, ProcNodeKind::Status)
        .expect("open gen 1 status");
    assert!(
        procfs
            .read_proc_node(&old_status)
            .unwrap()
            .contains("old_worker")
    );

    // Exit PID 42 and recycle exact same PID 42 for a new process!
    assert!(procfs.exit_process(1, 42));
    let gen2 = procfs.spawn_process(1, 42, "/bin/new_victim");
    assert_eq!(gen2, gen1 + 1);

    // Old reference MUST fail closed with StalePidGeneration, NEVER targeting new_victim!
    assert_eq!(
        procfs.read_proc_node(&old_status).unwrap_err(),
        ProcError::StalePidGeneration {
            pid: 42,
            handle_generation: gen1,
            live_generation: gen2,
        }
    );
    // Fresh open sees new_victim cleanly
    let fresh = procfs.open_proc_node(1, 42, ProcNodeKind::Status).unwrap();
    assert!(
        procfs
            .read_proc_node(&fresh)
            .unwrap()
            .contains("new_victim")
    );
}

#[test]
fn fos_0vjs_exec_invalidates_pre_exec_mem_handle_while_fresh_view_reflects_replacement() {
    let mut procfs = SyntheticProcFs::new();
    procfs.spawn_process(1, 77, "/bin/launcher");
    let pre_exec_mem = procfs
        .open_proc_node(1, 77, ProcNodeKind::Mem)
        .expect("open pre-exec /proc/77/mem");
    assert!(
        procfs
            .read_proc_node(&pre_exec_mem)
            .unwrap()
            .contains("launcher")
    );

    // Process calls exec("/bin/setuid_replacement") -> bumps exec_incarnation
    let inc2 = procfs
        .exec_replace(1, 77, "/bin/replacement")
        .expect("exec");
    assert_eq!(inc2, 2);

    // Pre-exec mem descriptor MUST fail closed!
    assert_eq!(
        procfs.read_proc_node(&pre_exec_mem).unwrap_err(),
        ProcError::StaleExecIncarnation {
            pid: 77,
            handle_incarnation: 1,
            live_incarnation: 2,
        }
    );

    // Fresh view describes the replacement executable
    let post_maps = procfs.open_proc_node(1, 77, ProcNodeKind::Maps).unwrap();
    assert!(
        procfs
            .read_proc_node(&post_maps)
            .unwrap()
            .contains("/bin/replacement")
    );
}

#[test]
fn fos_3w5y_fos_u9oa_cross_zone_isolation_and_object_identity_magic_links() {
    let mut procfs = SyntheticProcFs::new();
    procfs.spawn_process(1, 10, "/bin/zone1_app");
    procfs.spawn_process(2, 20, "/bin/zone2_secret");

    // fos-3w5y: enumeration excludes foreign processes and cross-zone generator transfer fails closed!
    assert_eq!(procfs.enumerate_pids(1), vec![10]);
    assert_eq!(procfs.enumerate_pids(2), vec![20]);
    let cap_z1 = ProcGeneratorCap { owner_zone_id: 1 };
    assert_eq!(
        procfs.transfer_proc_generator(&cap_z1, 2).unwrap_err(),
        ProcError::CrossZoneProcTransferForbidden {
            owner_zone: 1,
            target_zone: 2,
        }
    );

    // fos-u9oa: open O1 at /tmp/target, unlink /tmp/target, recreate O2 at /tmp/target!
    let o1 = procfs.create_file(1, "/tmp/target", b"ORIGINAL_SECRET_BYTES");
    procfs.open_fd_for_path(1, 10, 3, "/tmp/target").unwrap();
    let fd3_handle = procfs
        .open_proc_node(1, 10, ProcNodeKind::FdMagicLink(3))
        .unwrap();

    assert!(procfs.unlink_path(1, "/tmp/target"));
    let o2 = procfs.create_file(1, "/tmp/target", b"SUBSTITUTED_DECOY_BYTES");
    assert_ne!(o1, o2);

    // Magic link resolves strictly to ORIGINAL object O1 (NOT decoy O2!)
    let resolved = procfs
        .resolve_fd_magic_link(&fd3_handle, false)
        .expect("resolve magic link by object identity");
    assert_eq!(resolved.object_id, o1);
    assert_eq!(resolved.contents, b"ORIGINAL_SECRET_BYTES");
    assert!(resolved.unlinked);

    // RESOLVE_NO_MAGICLINKS fails closed with ELOOP!
    assert_eq!(
        procfs.resolve_fd_magic_link(&fd3_handle, true).unwrap_err(),
        ProcError::MagicLinkBlockedEloop
    );

    // Regression: direct overwrite via create_file marks the displaced object unlinked!
    procfs.open_fd_for_path(1, 10, 4, "/tmp/target").unwrap();
    let fd4_handle = procfs
        .open_proc_node(1, 10, ProcNodeKind::FdMagicLink(4))
        .unwrap();
    let o3 = procfs.create_file(1, "/tmp/target", b"REPLACED_DIRECTLY");
    assert_ne!(o3, o2);
    let displaced = procfs.resolve_fd_magic_link(&fd4_handle, false).unwrap();
    assert_eq!(displaced.object_id, o2);
    assert!(displaced.unlinked);
    assert_eq!(
        procfs.read_proc_node(&fd4_handle).unwrap(),
        "/tmp/target (deleted)"
    );

    // Regression (vfs): lookup_cached rejects nonexistent/file/unlinked parents and invalid names
    // without polluting the name cache.
    {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_region::vfs::{NodeKey, NodeKind, ProbeState, VfsError, VfsRuntime};

        let mut alloc = AllocBudget::unlimited();
        let mut vfs = VfsRuntime::new();
        let root = vfs.mount_zone_root(1, 1, &mut alloc).unwrap();
        let dir = vfs
            .create_entry(
                root,
                "sub",
                10,
                NodeKind::Directory,
                None,
                0,
                0,
                0o755,
                0,
                &mut alloc,
            )
            .unwrap();
        let file = vfs
            .create_entry(
                root,
                "plain",
                11,
                NodeKind::File,
                None,
                0,
                0,
                0o644,
                0,
                &mut alloc,
            )
            .unwrap();
        let bogus_parent = NodeKey {
            mount_id: root.mount_id,
            mount_gen: root.mount_gen,
            inode_id: 9999,
            inode_gen: 1,
        };
        assert_eq!(
            vfs.lookup_cached(bogus_parent, "ghost", false, &mut alloc),
            Err(VfsError::InvalidNode)
        );
        assert_eq!(
            vfs.lookup_cached(file, "child", false, &mut alloc),
            Err(VfsError::NotDirectory)
        );
        for bad in [".", "..", "a/b"] {
            assert_eq!(
                vfs.lookup_cached(dir, bad, false, &mut alloc),
                Err(VfsError::InvalidName)
            );
        }
        assert_eq!(
            vfs.lookup_cached(dir, "missing", false, &mut alloc),
            Ok(ProbeState::ProvenAbsent)
        );
        vfs.unlink(root, "sub").unwrap();
        assert_eq!(
            vfs.lookup_cached(dir, "missing", false, &mut alloc),
            Err(VfsError::NotDirectory)
        );
    }

    // Regression (elf_loader): build_initial_stack rejects kernel-half stack_top and guard-page SP;
    // TlsThreadRuntime::spawn_thread_tls rejects corrupt file_size > mem_size and page-0 TLS base.
    {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_region::elf_loader::{
            DEFAULT_PIE_LOAD_BIAS, ET_EXEC, ElfError, LoaderResourceLedger, PF_R, PF_X,
            ProgramStart, TargetIsa, TlsTemplate, TlsThreadRuntime, build_initial_stack,
            build_minimal_elf64_image, load_static_elf64, release_staged_elf,
        };

        let mut alloc = AllocBudget::unlimited();
        let mut ledger = LoaderResourceLedger::default();
        let img = build_minimal_elf64_image(
            TargetIsa::X86_64,
            ET_EXEC,
            0x40_0000,
            0x1000,
            &[0x90; 16],
            PF_R | PF_X,
            false,
            false,
            None,
            &mut alloc,
        )
        .unwrap();
        let staged = load_static_elf64(
            img.as_slice(),
            TargetIsa::X86_64,
            4096,
            DEFAULT_PIE_LOAD_BIAS,
            false,
            &mut ledger,
            &mut alloc,
        )
        .unwrap();
        let start = ProgramStart {
            argv: &["/bin/sh"],
            envp: &[],
            name: b"/bin/sh",
            uid: 1000,
            gid: 1000,
        };
        // Kernel-half stack_top must be refused.
        assert_eq!(
            build_initial_stack(
                &staged,
                0xFFFF_8000_0000_0000,
                start,
                0x0000_7FFF_E000_0000,
                [0xAA; 16],
                &mut alloc,
            )
            .err(),
            Some(ElfError::StackOverflow)
        );
        // Stack top right at 4096 overflows into the page-0 guard page and must be refused.
        assert_eq!(
            build_initial_stack(
                &staged,
                4096,
                start,
                0x0000_7FFF_E000_0000,
                [0xAA; 16],
                &mut alloc,
            )
            .err(),
            Some(ElfError::StackOverflow)
        );
        release_staged_elf(staged, &mut ledger);

        let mut bad_base_rt = TlsThreadRuntime::new(TargetIsa::Aarch64, 0);
        assert_eq!(
            bad_base_rt.spawn_thread_tls(
                1,
                TlsTemplate {
                    file_offset: 0,
                    file_size: 8,
                    mem_size: 16,
                    align: 16,
                },
                1,
                &mut alloc,
            ),
            Err(ElfError::InvalidTlsTemplate)
        );
        let mut ok_base_rt = TlsThreadRuntime::new(TargetIsa::X86_64, 0x0000_7000_0000_0000);
        assert_eq!(
            ok_base_rt.spawn_thread_tls(
                1,
                TlsTemplate {
                    file_offset: 0,
                    file_size: 32,
                    mem_size: 16,
                    align: 16,
                },
                1,
                &mut alloc,
            ),
            Err(ElfError::InvalidTlsTemplate)
        );

        // Regression N35 (elf_loader 1.1 & 1.2):
        // (1) e_entry in pre-segment page prefix or post-filesz BSS/padding of an RX PT_LOAD
        //     must be refused (only exact file-backed `[seg_va, seg_va + file_size)` is executable).
        let prefix_img = build_minimal_elf64_image(
            TargetIsa::X86_64,
            ET_EXEC,
            0x40_0000,
            0x1000,
            &[0x90; 16],
            PF_R | PF_X,
            false,
            false,
            None,
            &mut alloc,
        )
        .unwrap();
        // Shift PT_LOAD to non-page-aligned p_offset=0x800, p_vaddr=0x400800, filesz=0x100, memsz=0x200
        let mut raw = prefix_img.as_slice().to_vec();
        let p0 = 64usize;
        raw[p0 + 8..p0 + 16].copy_from_slice(&0x800u64.to_le_bytes()); // p_offset
        raw[p0 + 16..p0 + 24].copy_from_slice(&0x40_0800u64.to_le_bytes()); // p_vaddr
        raw[p0 + 24..p0 + 32].copy_from_slice(&0x40_0800u64.to_le_bytes()); // p_paddr
        raw[p0 + 32..p0 + 40].copy_from_slice(&0x100u64.to_le_bytes()); // p_filesz
        raw[p0 + 40..p0 + 48].copy_from_slice(&0x200u64.to_le_bytes()); // p_memsz
        // Pre-segment page prefix (0x40_0000 < 0x40_0800) must be rejected.
        raw[24..32].copy_from_slice(&0x40_0000u64.to_le_bytes());
        assert_eq!(
            load_static_elf64(
                &raw,
                TargetIsa::X86_64,
                4096,
                DEFAULT_PIE_LOAD_BIAS,
                false,
                &mut ledger,
                &mut alloc,
            )
            .err(),
            Some(ElfError::InvalidSegmentBounds)
        );
        // Zero-filled BSS tail (0x40_0900 >= 0x40_0800 + 0x100) must also be rejected.
        raw[24..32].copy_from_slice(&0x40_0900u64.to_le_bytes());
        assert_eq!(
            load_static_elf64(
                &raw,
                TargetIsa::X86_64,
                4096,
                DEFAULT_PIE_LOAD_BIAS,
                false,
                &mut ledger,
                &mut alloc,
            )
            .err(),
            Some(ElfError::InvalidSegmentBounds)
        );
        // Valid entry inside file-backed `[0x40_0800, 0x40_0900)` succeeds AND since
        // `[e_phoff=64, 120)` is NOT covered by PT_LOAD (`p_offset=0x800`), `phdr_va`
        // must be 0 rather than a fabricated `va_start + e_phoff`!
        raw[24..32].copy_from_slice(&0x40_0800u64.to_le_bytes());
        let staged_unmapped_phdr = load_static_elf64(
            &raw,
            TargetIsa::X86_64,
            4096,
            DEFAULT_PIE_LOAD_BIAS,
            false,
            &mut ledger,
            &mut alloc,
        )
        .unwrap();
        assert_eq!(staged_unmapped_phdr.phdr_va, 0);
        release_staged_elf(staged_unmapped_phdr, &mut ledger);
    }
}
