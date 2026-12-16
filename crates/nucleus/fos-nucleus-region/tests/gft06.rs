//! `GFT.06 G2` integration tests (`fos-41s5b`: `fos-8on5`, `fos-0vjs`, `fos-3w5y`, `fos-u9oa`, `fos-3zpg`).
#![forbid(unsafe_code)]

use fos_nucleus_region::proc_sys_dev::{ProcError, ProcGeneratorCap, ProcNodeKind, SyntheticProcFs};

#[test]
fn fos_8on5_pid_recycling_rejects_old_synthetic_node_reference() {
    let mut procfs = SyntheticProcFs::new();
    let gen1 = procfs.spawn_process(1, 42, "/bin/old_worker");
    let old_status = procfs
        .open_proc_node(1, 42, ProcNodeKind::Status)
        .expect("open gen 1 status");
    assert!(procfs.read_proc_node(&old_status).unwrap().contains("old_worker"));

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
    assert!(procfs.read_proc_node(&fresh).unwrap().contains("new_victim"));
}

#[test]
fn fos_0vjs_exec_invalidates_pre_exec_mem_handle_while_fresh_view_reflects_replacement() {
    let mut procfs = SyntheticProcFs::new();
    procfs.spawn_process(1, 77, "/bin/launcher");
    let pre_exec_mem = procfs
        .open_proc_node(1, 77, ProcNodeKind::Mem)
        .expect("open pre-exec /proc/77/mem");
    assert!(procfs.read_proc_node(&pre_exec_mem).unwrap().contains("launcher"));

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
    assert!(procfs.read_proc_node(&post_maps).unwrap().contains("/bin/replacement"));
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
}
