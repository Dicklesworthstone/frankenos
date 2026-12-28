//! FRM.16 compact unwinding in an unprivileged test process.
#![forbid(unsafe_code)]

use fos_frame_unwind::{
    DestructorResult, MAX_UNWIND_ENTRIES, UNWIND_ENTRY_BYTES, UNWIND_HEADER_BYTES, UnwindEntry,
    UnwindError, UnwindFrameKind, UnwindOutcome, UserStackFrame, UserUnwindTable, UserUnwinder,
};

#[test]
fn fos_c288_user_unwind_stops_at_protected_boundary_and_rejects_corrupt_tables() {
    let entries = [
        UnwindEntry {
            pc_start: 0x0010_0000,
            pc_end: 0x0010_0100,
            cfa_offset: 32,
            destructor_id: 101,
            kind: UnwindFrameKind::User,
        },
        UnwindEntry {
            pc_start: 0x0010_0100,
            pc_end: 0x0010_0200,
            cfa_offset: 48,
            destructor_id: 202,
            kind: UnwindFrameKind::User,
        },
        UnwindEntry {
            pc_start: 0x0010_0200,
            pc_end: 0x0010_0300,
            cfa_offset: 64,
            destructor_id: 999, // Must NEVER execute at ProtectedBoundary!
            kind: UnwindFrameKind::ProtectedBoundary,
        },
    ];
    let mut buf = [0u8; UNWIND_HEADER_BYTES + 3 * UNWIND_ENTRY_BYTES];
    let len = UserUnwindTable::encode(&entries, &mut buf).expect("encode");
    assert_eq!(len, buf.len());
    let table = UserUnwindTable::parse(&buf).expect("parse clean table");

    let frames = [
        UserStackFrame {
            pc: 0x0010_0120,
            sp: 0x7000_0000,
        },
        UserStackFrame {
            pc: 0x0010_0040,
            sp: 0x7000_0030,
        },
        UserStackFrame {
            pc: 0x0010_0210,
            sp: 0x7000_0050,
        },
    ];

    // 1. Privileged unwinding is unconditionally forbidden.
    let mut ran = [0u16; 4];
    let mut ran_n = 0usize;
    assert_eq!(
        UserUnwinder::unwind(&table, &frames, true, |id| {
            ran[ran_n] = id;
            ran_n += 1;
            DestructorResult::Completed
        }),
        Err(UnwindError::PrivilegedUnwindForbidden)
    );
    assert_eq!(ran_n, 0);

    // 2. Clean user unwind through two user frames stops at ProtectedBoundary with exact destructor count.
    let outcome = UserUnwinder::unwind(&table, &frames, false, |id| {
        ran[ran_n] = id;
        ran_n += 1;
        DestructorResult::Completed
    })
    .expect("clean unwind");
    assert_eq!(
        outcome,
        UnwindOutcome::StoppedAtProtectedBoundary {
            unwound_frames: 2,
            destructors_run: 2,
            boundary_pc: 0x0010_0210,
        }
    );
    assert_eq!(&ran[..ran_n], &[202, 101]);

    // 3. Double panic inside first destructor aborts immediately without running second destructor.
    let mut ran2 = [0u16; 4];
    let mut ran2_n = 0usize;
    let double = UserUnwinder::unwind(&table, &frames, false, |id| {
        ran2[ran2_n] = id;
        ran2_n += 1;
        DestructorResult::Panicked
    })
    .expect("double panic abort");
    assert_eq!(
        double,
        UnwindOutcome::AbortedDoublePanic {
            unwound_frames: 1,
            destructors_run: 1,
            panicking_destructor_id: 202,
        }
    );
    assert_eq!(&ran2[..ran2_n], &[202]);

    // 4. Cyclic/non-monotone stack chain rejected before running any destructor.
    let cyclic = [
        UserStackFrame {
            pc: 0x0010_0120,
            sp: 0x7000_0050,
        },
        UserStackFrame {
            pc: 0x0010_0040,
            sp: 0x7000_0050,
        },
    ];
    let mut ran3 = 0usize;
    assert_eq!(
        UserUnwinder::unwind(&table, &cyclic, false, |_| {
            ran3 += 1;
            DestructorResult::Completed
        }),
        Err(UnwindError::CyclicOrTooDeepChain)
    );
    assert_eq!(ran3, 0);

    // 5. Corrupt-table negative controls: bad magic, truncated bytes, overlapping PCs, bad kind, bad CFA.
    let mut bad_magic = buf;
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        UserUnwindTable::parse(&bad_magic).err(),
        Some(UnwindError::CorruptTableMagic)
    );
    assert_eq!(
        UserUnwindTable::parse(&buf[..buf.len() - 1]).err(),
        Some(UnwindError::CorruptTableLength)
    );
    let mut bad_kind = buf;
    bad_kind[UNWIND_HEADER_BYTES + 22] = 9;
    assert_eq!(
        UserUnwindTable::parse(&bad_kind).err(),
        Some(UnwindError::CorruptFrameKind)
    );
    let mut bad_cfa = buf;
    bad_cfa[UNWIND_HEADER_BYTES + 16..UNWIND_HEADER_BYTES + 20]
        .copy_from_slice(&7u32.to_le_bytes());
    assert_eq!(
        UserUnwindTable::parse(&bad_cfa).err(),
        Some(UnwindError::CorruptCfaOffset)
    );
    let overlap_entries = [
        entries[0],
        UnwindEntry {
            pc_start: 0x0010_0080, // overlaps entry 0!
            pc_end: 0x0010_0200,
            cfa_offset: 48,
            destructor_id: 202,
            kind: UnwindFrameKind::User,
        },
    ];
    let mut overlap_buf = [0u8; UNWIND_HEADER_BYTES + 2 * UNWIND_ENTRY_BYTES];
    UserUnwindTable::encode(&overlap_entries, &mut overlap_buf).unwrap();
    assert_eq!(
        UserUnwindTable::parse(&overlap_buf).err(),
        Some(UnwindError::CorruptEntryOrderOrOverlap)
    );
}

// One half-open range [16, 32), CFA = SP + 16, destructor 0x0201.
const ONE: [u8; 32] = [
    0x31, 0x57, 0x4e, 0x55, 1, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0,
    0, 1, 2, 0, 0,
];

#[test]
fn fos_c288_independent_wire_image_checks_every_cut_and_range_edge() {
    let table = UserUnwindTable::parse(&ONE).unwrap();
    let expected = UnwindEntry {
        pc_start: 16,
        pc_end: 32,
        cfa_offset: 16,
        destructor_id: 513,
        kind: UnwindFrameKind::User,
    };
    assert_eq!(table.lookup(15), None);
    assert_eq!(table.lookup(16), Some(expected));
    assert_eq!(table.lookup(31), Some(expected));
    assert_eq!(table.lookup(32), None);
    let mut encoded = [0xff; 32];
    assert_eq!(UserUnwindTable::encode(&[expected], &mut encoded), Ok(32));
    assert_eq!(encoded, ONE);
    for cut in 0..ONE.len() {
        assert_eq!(
            UserUnwindTable::parse(&ONE[..cut]).err(),
            Some(UnwindError::CorruptTableLength),
            "cut {cut}"
        );
    }
    let mut trailing = ONE.to_vec();
    trailing.push(0);
    assert_eq!(
        UserUnwindTable::parse(&trailing).err(),
        Some(UnwindError::CorruptTableLength)
    );
    for (at, value, error) in [
        (4, 0, UnwindError::CorruptTableLength),
        (4, 33, UnwindError::CorruptTableLength),
        (8, 32, UnwindError::CorruptEntryOrderOrOverlap),
        (16, 15, UnwindError::CorruptEntryOrderOrOverlap),
        (24, 0, UnwindError::CorruptCfaOffset),
        (31, 1, UnwindError::CorruptFrameKind),
    ] {
        let mut bad = ONE;
        bad[at] = value;
        assert_eq!(UserUnwindTable::parse(&bad).err(), Some(error));
    }
}

fn frame(pc: u64, sp: u64) -> UserStackFrame {
    UserStackFrame { pc, sp }
}

#[test]
fn fos_c288_invalid_late_frame_never_runs_an_earlier_destructor() {
    let table = UserUnwindTable::parse(&ONE).unwrap();
    let mut frames = [frame(16, 64), frame(17, 80), frame(31, 96)];
    for (last, error) in [
        (frame(32, 96), UnwindError::UnmappedPc(32)),
        (frame(31, 80), UnwindError::CyclicOrTooDeepChain),
        (frame(31, 88), UnwindError::CorruptCfaOffset),
        (frame(31, 104), UnwindError::CorruptCfaOffset),
    ] {
        frames[2] = last;
        assert_eq!(
            UserUnwinder::unwind(&table, &frames, false, |_| panic!("partial cleanup")),
            Err(error)
        );
    }
    for sp in [0, 7, u64::MAX - 15, u64::MAX - 7] {
        assert_eq!(
            UserUnwinder::unwind(&table, &[frame(16, sp)], false, |_| panic!("invalid CFA")),
            Err(UnwindError::CorruptCfaOffset)
        );
    }
    // Null stack pointer on a multi-frame capture must also fail closed before running destructors.
    assert_eq!(
        UserUnwinder::unwind(&table, &[frame(16, 0), frame(16, 16)], false, |_| panic!(
            "null sp must never run destructors"
        )),
        Err(UnwindError::CorruptCfaOffset)
    );
    // Max-aligned cfa_offset (0xFFFF_FFF8) overflowing sp + cfa_offset and high u64::MAX PC edge.
    let high_entries = [UnwindEntry {
        pc_start: u64::MAX - 16,
        pc_end: u64::MAX,
        cfa_offset: 0xFFFF_FFF8,
        destructor_id: 77,
        kind: UnwindFrameKind::User,
    }];
    let mut high_buf = [0u8; UNWIND_HEADER_BYTES + UNWIND_ENTRY_BYTES];
    UserUnwindTable::encode(&high_entries, &mut high_buf).unwrap();
    let high_table = UserUnwindTable::parse(&high_buf).unwrap();
    assert_eq!(high_table.lookup(u64::MAX - 1), Some(high_entries[0]));
    assert_eq!(high_table.lookup(u64::MAX), None);
    assert_eq!(
        UserUnwinder::unwind(
            &high_table,
            &[frame(u64::MAX - 1, u64::MAX - 0xFFFF_FFF0)],
            false,
            |_| panic!("cfa overflow"),
        ),
        Err(UnwindError::CorruptCfaOffset)
    );
}

#[test]
fn fos_c288_the_protected_suffix_cannot_affect_cleanup() {
    let mut wire = ONE.to_vec();
    wire[4] = 2;
    wire.extend_from_slice(&ONE[8..]);
    wire[32] = 32;
    wire[40] = 48;
    wire[54] = 1;
    let table = UserUnwindTable::parse(&wire).unwrap();
    for tail in [frame(0, 0), frame(16, 80), frame(u64::MAX, 1)] {
        let frames = [frame(31, 64), frame(32, 80), tail];
        let mut calls = Vec::new();
        let result = UserUnwinder::unwind(&table, &frames, false, |id| {
            calls.push(id);
            DestructorResult::Completed
        });
        assert_eq!(calls, [513]);
        assert_eq!(
            result,
            Ok(UnwindOutcome::StoppedAtProtectedBoundary {
                unwound_frames: 1,
                destructors_run: 1,
                boundary_pc: 32,
            })
        );
    }
    assert_eq!(
        UserUnwinder::unwind(&table, &[frame(47, u64::MAX - 7)], false, |_| panic!()),
        Ok(UnwindOutcome::StoppedAtProtectedBoundary {
            unwound_frames: 0,
            destructors_run: 0,
            boundary_pc: 47,
        })
    );
}

#[test]
fn fos_c288_recursion_is_bounded_and_double_panic_stops_at_the_failing_frame() {
    let table = UserUnwindTable::parse(&ONE).unwrap();
    let frames: [_; 33] = core::array::from_fn(|i| frame(17, 64 + i as u64 * 16));
    assert_eq!(MAX_UNWIND_ENTRIES, 32);
    assert_eq!(
        UserUnwinder::unwind(&table, &frames, false, |_| panic!("overlong capture")),
        Err(UnwindError::CyclicOrTooDeepChain)
    );
    for depth in [0, 1, 32] {
        let mut calls = 0;
        let result = UserUnwinder::unwind(&table, &frames[..depth], false, |id| {
            assert_eq!(id, 513);
            calls += 1;
            DestructorResult::Completed
        });
        assert_eq!(calls, depth);
        assert_eq!(
            result,
            Ok(UnwindOutcome::StoppedAtRoot {
                unwound_frames: depth,
                destructors_run: depth,
            })
        );
    }
    let mut calls = 0;
    let result = UserUnwinder::unwind(&table, &frames[..32], false, |_| {
        calls += 1;
        if calls == 2 {
            DestructorResult::Panicked
        } else {
            DestructorResult::Completed
        }
    });
    assert_eq!(calls, 2);
    assert_eq!(
        result,
        Ok(UnwindOutcome::AbortedDoublePanic {
            unwound_frames: 2,
            destructors_run: 2,
            panicking_destructor_id: 513,
        })
    );
    let mut no_cleanup = ONE;
    no_cleanup[28..30].fill(0);
    let quiet = UserUnwindTable::parse(&no_cleanup).unwrap();
    assert_eq!(
        UserUnwinder::unwind(&quiet, &frames[..2], false, |_| panic!("zero ID")),
        Ok(UnwindOutcome::StoppedAtRoot {
            unwound_frames: 2,
            destructors_run: 0,
        })
    );
    // Mixed zero-destructor frame followed by a panicking destructor reports exact frame vs callback counts.
    let mixed_entries = [
        UnwindEntry {
            pc_start: 0x1000,
            pc_end: 0x1100,
            cfa_offset: 16,
            destructor_id: 0,
            kind: UnwindFrameKind::User,
        },
        UnwindEntry {
            pc_start: 0x1100,
            pc_end: 0x1200,
            cfa_offset: 16,
            destructor_id: 303,
            kind: UnwindFrameKind::User,
        },
        UnwindEntry {
            pc_start: 0x1200,
            pc_end: 0x1300,
            cfa_offset: 16,
            destructor_id: 404,
            kind: UnwindFrameKind::User,
        },
    ];
    let mut mixed_buf = [0u8; UNWIND_HEADER_BYTES + 3 * UNWIND_ENTRY_BYTES];
    UserUnwindTable::encode(&mixed_entries, &mut mixed_buf).unwrap();
    let mixed_table = UserUnwindTable::parse(&mixed_buf).unwrap();
    let mut seen = Vec::new();
    let mixed_res = UserUnwinder::unwind(
        &mixed_table,
        &[frame(0x1010, 64), frame(0x1110, 80), frame(0x1210, 96)],
        false,
        |id| {
            seen.push(id);
            DestructorResult::Panicked
        },
    );
    assert_eq!(seen, [303]);
    assert_eq!(
        mixed_res,
        Ok(UnwindOutcome::AbortedDoublePanic {
            unwound_frames: 2,
            destructors_run: 1,
            panicking_destructor_id: 303,
        })
    );
}
