//! `GFT.17 G2` integration tests (`fos-0j4t2`: `fos-6byw`, `fos-099m`, `fos-0yil`, `fos-jqt8`, `fos-w6yn`, `fos-7rum`).
#![forbid(unsafe_code)]

use fos_nucleus_region::seccomp_landlock::{
    BPF_JMP_JA, BPF_JMP_JEQ_K, BPF_JMP_JGT_K, BPF_LD_W_ABS, BPF_MAXINSNS, BPF_RET_K, FilterError,
    FilteredThread, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_TRAP, SeccompData,
    SigSysMetadata, SockFilter, SyscallDispatchOutcome, ThreadGroupSeccomp, VerifiedBpfProgram,
    compose_seccomp_actions, make_landlock_layer,
};
use std::collections::BTreeSet;

fn filter_for_nr(id: u64, target_nr: u32, action: u32) -> VerifiedBpfProgram {
    VerifiedBpfProgram::verify(
        id,
        vec![
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0, // offsetof(seccomp_data, nr)
            },
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 1,
                k: target_nr,
            },
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: action,
            },
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ],
    )
    .expect("valid cBPF program")
}

#[test]
fn fos_6byw_fos_099m_cbpf_limits_stacking_and_pre_decode_unknown_syscall() {
    // Over-limit cBPF program (> 4096 instructions) MUST be rejected!
    let mut too_big = vec![
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        };
        BPF_MAXINSNS
    ];
    too_big.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    assert_eq!(
        VerifiedBpfProgram::verify(1, too_big).unwrap_err(),
        FilterError::ExceedsMaxInstructions {
            len: BPF_MAXINSNS + 1,
            max: BPF_MAXINSNS
        }
    );

    // `fos-gmu0o.7`: a jump may reach the last instruction and none behind it.
    // Instruction 0 of 3 jumps by 1 (allowed) and by 2 (just past the end).
    let ret = SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    for (code, jt, jf, k) in [
        (BPF_JMP_JA, 0, 0, 1),
        (BPF_JMP_JEQ_K, 1, 0, 0),
        (BPF_JMP_JEQ_K, 0, 1, 0),
        (BPF_JMP_JGT_K, 1, 0, 0),
        (BPF_JMP_JGT_K, 0, 1, 0),
    ] {
        let to_last = SockFilter { code, jt, jf, k };
        assert!(VerifiedBpfProgram::verify(2, vec![to_last, ret, ret]).is_ok());
        assert_eq!(
            VerifiedBpfProgram::verify(2, vec![to_last, ret]).unwrap_err(),
            FilterError::JumpOutOfBounds { pc: 0, target: 2 }
        );
    }

    // Stack two valid filters: ERRNO(13) vs ERRNO(1) -> most-restrictive (EPERM = 1) wins!
    assert_eq!(
        compose_seccomp_actions(SECCOMP_RET_ERRNO | 13, SECCOMP_RET_ERRNO | 1),
        SECCOMP_RET_ERRNO | 1
    );
    assert_eq!(
        compose_seccomp_actions(SECCOMP_RET_ERRNO | 1, SECCOMP_RET_TRAP | 7),
        SECCOMP_RET_TRAP | 7
    );

    let mut t = FilteredThread::new(100);
    // Installing without no_new_privs fails closed!
    let f1 = filter_for_nr(10, 9999, SECCOMP_RET_ERRNO | 13);
    assert_eq!(t.install_filter(f1.clone()), Err(FilterError::NoNewPrivsRequired));
    t.set_no_new_privs();
    t.install_filter(f1).expect("install filter 1");
    t.install_filter(filter_for_nr(11, 9999, SECCOMP_RET_ERRNO | 1))
        .expect("install filter 2");

    // fos-099m: unknown raw syscall nr=9999 MUST return configured filter ERRNO(1) BEFORE generic ENOSYS!
    let known: BTreeSet<u32> = [0, 1, 60].into_iter().collect();
    let data = SeccompData {
        nr: 9999,
        arch: 0xc000_003e,
        instruction_pointer: 0x401000,
        args: [0; 6],
    };
    assert_eq!(
        t.dispatch_linux_trap(&data, &known),
        SyscallDispatchOutcome::Errno(1)
    );
    // Unfiltered unknown syscall nr=8888 falls through to ENOSYS
    let data_unfiltered = SeccompData { nr: 8888, ..data };
    assert_eq!(
        t.dispatch_linux_trap(&data_unfiltered, &known),
        SyscallDispatchOutcome::UnknownSyscallEnosys { nr: 8888 }
    );
}

#[test]
fn fos_0yil_tsync_incompatible_sibling_atomic_rollback_and_sigsys_metadata() {
    let mut tg = ThreadGroupSeccomp::default();
    let base = filter_for_nr(1, 59, SECCOMP_RET_ERRNO | 1);
    let divergent = filter_for_nr(99, 60, SECCOMP_RET_ERRNO | 13);
    let trap_new = filter_for_nr(2, 41, SECCOMP_RET_TRAP | 42);

    let mut t1 = FilteredThread::new(1001);
    t1.set_no_new_privs();
    t1.install_filter(base.clone()).unwrap();

    let mut t2 = FilteredThread::new(1002);
    t2.set_no_new_privs();
    t2.install_filter(base.clone()).unwrap();

    // Sibling 1003 has an incompatible divergent filter -> TSYNC MUST fail naming TID 1003 and mutate NOTHING!
    let mut t3 = FilteredThread::new(1003);
    t3.set_no_new_privs();
    t3.install_filter(divergent).unwrap();

    tg.add_thread(t1);
    tg.add_thread(t2);
    tg.add_thread(t3);

    assert_eq!(
        tg.install_with_tsync(1001, trap_new.clone()),
        Err(FilterError::TsyncIncompatibleSibling { tid: 1003 })
    );
    assert_eq!(tg.threads[&1001].filters.len(), 1);
    assert_eq!(tg.threads[&1002].filters.len(), 1);
    assert_eq!(tg.threads[&1003].filters.len(), 1);

    // Regression: same caller-supplied filter ID with a DIFFERENT filter body on sibling 1003
    // MUST still be rejected so TSYNC can never weaken a sibling's policy via ID collision!
    let mut t3_same_id_diff_body = FilteredThread::new(1003);
    t3_same_id_diff_body.set_no_new_privs();
    t3_same_id_diff_body
        .install_filter(filter_for_nr(1, 60, SECCOMP_RET_ERRNO | 13))
        .unwrap();
    tg.add_thread(t3_same_id_diff_body);
    assert_eq!(
        tg.install_with_tsync(1001, trap_new.clone()),
        Err(FilterError::TsyncIncompatibleSibling { tid: 1003 })
    );

    // Replace incompatible sibling with compatible one -> TSYNC succeeds atomically!
    let mut t3_ok = FilteredThread::new(1003);
    t3_ok.set_no_new_privs();
    t3_ok.install_filter(base).unwrap();
    tg.add_thread(t3_ok);
    // One without a filter could still gain privileges until now.
    tg.add_thread(FilteredThread::new(1004));
    tg.install_with_tsync(1001, trap_new)
        .expect("compatible TSYNC succeeds");
    assert_eq!(tg.threads[&1001].filters.len(), 2);
    assert_eq!(tg.threads[&1002].filters.len(), 2);
    assert_eq!(tg.threads[&1003].filters.len(), 2);
    assert_eq!(tg.threads[&1004].filters.len(), 2);
    assert!(tg.threads.values().all(|thread| thread.no_new_privs));

    // Verify exact SIGSYS metadata on a trapped call in synced sibling 1002!
    let known: BTreeSet<u32> = [41].into_iter().collect();
    let call = SeccompData {
        nr: 41,
        arch: 0xc000_003e,
        instruction_pointer: 0x7fff_1234_5678,
        args: [2, 1, 0, 0, 0, 0],
    };
    assert_eq!(
        tg.threads.get_mut(&1002).unwrap().dispatch_linux_trap(&call, &known),
        SyscallDispatchOutcome::TrapSigSys(SigSysMetadata {
            call_addr: 0x7fff_1234_5678,
            syscall_nr: 41,
            arch: 0xc000_003e,
            trap_data: 42,
        })
    );
}

#[test]
fn fos_jqt8_fos_w6yn_landlock_intersection_and_zero_native_gateway_dispatches() {
    let mut t = FilteredThread::new(2001);
    t.set_no_new_privs();
    // Layer 1 allows /work and /tmp, ports 443 & 8443
    t.add_landlock_layer(make_landlock_layer(&["/work", "/tmp"], &[8080], &[443, 8443]))
        .unwrap();
    // Layer 2 narrows to /work/repo (and attempts to mention /etc, which MUST NOT widen!) and port 443 only
    t.add_landlock_layer(make_landlock_layer(
        &["/work/repo", "/etc"],
        &[8080, 9090],
        &[443],
    ))
    .unwrap();

    let zone_bind: BTreeSet<u16> = [8080].into_iter().collect();
    let zone_connect: BTreeSet<u16> = [443, 8443].into_iter().collect();

    assert!(t.landlock_allows_path("/work", "/work/repo/main.rs"));
    assert!(t.landlock_allows_path("/work/", "/work/repo/main.rs"));
    assert!(!t.landlock_allows_path("/work", "/tmp/file")); // blocked by layer 2
    assert!(!t.landlock_allows_path("/work", "/etc/shadow")); // blocked by layer 1 AND zone root!
    // Regression: path traversal (`..`), NUL byte, and relative paths MUST fail closed!
    assert!(!t.landlock_allows_path("/work", "/work/repo/../../etc/shadow"));
    assert!(!t.landlock_allows_path("/work", "/work/repo/../secret"));
    assert!(!t.landlock_allows_path("/work", "/work/repo/main.rs\0/etc/shadow"));
    assert!(!t.landlock_allows_path("/work", "work/repo/main.rs"));
    assert!(t.landlock_allows_tcp_bind(&zone_bind, 8080));
    assert!(!t.landlock_allows_tcp_bind(&zone_bind, 9090)); // blocked by layer 1 & zone!
    assert!(t.landlock_allows_tcp_connect(&zone_connect, 443));
    assert!(!t.landlock_allows_tcp_connect(&zone_connect, 8443)); // blocked by layer 2

    // fos-w6yn: copied native gateway syscall number (e.g., 0x1000) under filtered Linux
    // runs strictly through Linux seccomp and triggers ZERO native gateway dispatches!
    t.install_filter(filter_for_nr(77, 0x1000, SECCOMP_RET_ERRNO | 1))
        .unwrap();
    let known: BTreeSet<u32> = [0, 1].into_iter().collect();
    let copied_gw = SeccompData {
        nr: 0x1000,
        arch: 0xc000_003e,
        instruction_pointer: 0x5555_0040,
        args: [0; 6],
    };
    assert_eq!(
        t.dispatch_linux_trap(&copied_gw, &known),
        SyscallDispatchOutcome::Errno(1)
    );
    assert_eq!(
        t.native_gateway_dispatches, 0,
        "copied gateway instruction under filtered Linux must trigger zero native dispatches"
    );
}
