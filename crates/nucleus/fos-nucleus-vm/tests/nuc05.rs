//! `NUC.05` first increment (`fos-ovzy`): the lab scenarios of `docs/spec/vm.md`.
//! Each scenario checks the expected answer, then shows a seeded wrong model
//! fails an independent check. Simulated evidence about the model only.

use fos_frame_sync::AllocBudget;
use fos_nucleus_vm::{
    AREA_BYTES, Access, AreaId, AreaRights, CensusFault, FaultEvent, FrameId, Granule, LockKind,
    LockOracle, LockViolation, MAPPING_BYTES, MAX_AREAS, MAX_RECORDED_LOCKS, MAX_REGION_MAPPINGS,
    MAX_SPACE_MAPPINGS, MapRequest, Mapping, ObjectHandle, ObjectId, ObjectKind, PAGE, Perm,
    RegionId, Resolved, ReverseAction, ReverseStepOutcome, Rights, Seed, Sharing, SpaceId,
    Translation, Vm, VmError,
};

const BASE: u64 = 0x1000_0000;
const TOP: u64 = 0x2000_0000;
const MIB: u64 = 0x10_0000;

fn alloc() -> AllocBudget {
    AllocBudget::unlimited()
}

struct World {
    vm: Vm,
    home: RegionId,
    owner: RegionId,
    space: SpaceId,
    root: AreaId,
    anon: ObjectHandle,
}

fn world() -> World {
    let mut vm = Vm::new();
    let home = vm.region_open(1 << 20, &mut alloc()).unwrap();
    let owner = vm.region_open(1 << 20, &mut alloc()).unwrap();
    let (space, root) = vm.space_create(home, BASE, TOP, &mut alloc()).unwrap();
    let anon = vm
        .vmo_create(home, 64, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    World {
        vm,
        home,
        owner,
        space,
        root,
        anon,
    }
}

fn req(start: u64, pages: u64, perm: Perm, region: RegionId) -> MapRequest {
    MapRequest {
        start,
        len: pages * PAGE,
        offset: 0,
        perm,
        sharing: Sharing::Private,
        region,
    }
}

/// Everything an operation may change, for "refused with no state change".
fn snapshot(vm: &Vm, regions: &[RegionId]) -> String {
    let maps: Vec<_> = vm.mappings().map(|(id, m)| (id, *m)).collect();
    let areas: Vec<_> = vm.areas().map(|(id, a)| (id, *a)).collect();
    let charges: Vec<_> = regions
        .iter()
        .map(|&r| {
            (
                vm.region_charged(r),
                vm.region_mappings(r).map(<[_]>::to_vec),
            )
        })
        .collect();
    format!("{maps:?}{areas:?}{charges:?}")
}

#[test]
fn nuc05_tree_attenuation_and_destroy() {
    let mut w = world();
    let child =
        w.vm.area_create(
            w.root,
            BASE,
            MIB,
            AreaRights::MAP.union(AreaRights::UNMAP),
            &mut alloc(),
        )
        .unwrap();
    let before = snapshot(&w.vm, &[w.home, w.owner]);
    // A grandchild cannot gain PROTECT, and a child without SUBDIVIDE cannot divide.
    assert_eq!(
        w.vm.area_create(child, BASE, PAGE, AreaRights::PROTECT, &mut alloc()),
        Err(VmError::Rights)
    );
    assert_eq!(
        w.vm.area_create(child, BASE, PAGE, AreaRights::MAP, &mut alloc()),
        Err(VmError::Rights)
    );
    // Sibling overlap and ranges outside the parent are refused.
    assert_eq!(
        w.vm.area_create(
            w.root,
            BASE + MIB - PAGE,
            2 * PAGE,
            AreaRights::MAP,
            &mut alloc()
        ),
        Err(VmError::Overlap)
    );
    assert_eq!(
        w.vm.area_create(w.root, TOP - PAGE, 2 * PAGE, AreaRights::MAP, &mut alloc()),
        Err(VmError::Range)
    );
    assert_eq!(snapshot(&w.vm, &[w.home, w.owner]), before);

    // Destroying an area removes its mappings and refunds every record.
    let m =
        w.vm.vm_map(child, w.anon, req(BASE, 4, Perm::RW, w.owner), &mut alloc())
            .unwrap();
    assert_eq!(w.vm.region_charged(w.owner), Some(MAPPING_BYTES));
    // Two areas, plus the root and three tables for an unaligned 4-page range.
    assert_eq!(w.vm.region_charged(w.home), Some(2 * AREA_BYTES + 4 * PAGE));
    assert_eq!(w.vm.census(), Ok(()));
    assert_eq!(w.vm.area_destroy(w.root, child), Ok(()));
    assert_eq!(w.vm.mapping(m), None);
    assert_eq!(w.vm.region_charged(w.owner), Some(0));
    assert_eq!(w.vm.region_charged(w.home), Some(AREA_BYTES + PAGE));
    assert_eq!(w.vm.region_mappings(w.owner), Some(&[][..]));
    assert_eq!(w.vm.area_destroy(w.root, child), Err(VmError::Stale));
    assert_eq!(w.vm.census(), Ok(()));

    // Seeded: skipping the subset check grants PROTECT; the shape census fails.
    let mut s = world();
    let child =
        s.vm.area_create(
            s.root,
            BASE,
            MIB,
            AreaRights::MAP.union(AreaRights::SUBDIVIDE),
            &mut alloc(),
        )
        .unwrap();
    s.vm.seed(Seed::SkipSubset);
    let grand =
        s.vm.area_create(child, BASE, PAGE, AreaRights::PROTECT, &mut alloc())
            .unwrap();
    assert_eq!(s.vm.census(), Err(CensusFault::Shape(grand)));
}

#[test]
fn nuc05_map_checks_refuse_without_state_change() {
    let mut w = world();
    let first =
        w.vm.vm_map(
            w.root,
            w.anon,
            req(BASE, 4, Perm::RW, w.owner),
            &mut alloc(),
        )
        .unwrap();
    let before = snapshot(&w.vm, &[w.home, w.owner]);
    let read_only = ObjectHandle {
        rights: Rights::MAP_READ,
        ..w.anon
    };
    let cases = [
        (
            w.anon,
            req(BASE + 3 * PAGE, 2, Perm::R, w.owner),
            VmError::Overlap,
        ),
        (w.anon, req(TOP - PAGE, 2, Perm::R, w.owner), VmError::Range),
        (
            w.anon,
            MapRequest {
                len: PAGE + 1,
                ..req(BASE + MIB, 1, Perm::R, w.owner)
            },
            VmError::Range,
        ),
        (
            w.anon,
            MapRequest {
                offset: 63 * PAGE,
                ..req(BASE + MIB, 2, Perm::R, w.owner)
            },
            VmError::Range,
        ),
        (
            w.anon,
            MapRequest {
                offset: u64::MAX - PAGE + 1,
                ..req(BASE + MIB, 2, Perm::R, w.owner)
            },
            VmError::Range,
        ),
        (
            read_only,
            req(BASE + MIB, 1, Perm::RW, w.owner),
            VmError::Rights,
        ),
        (w.anon, req(BASE + MIB, 1, Perm::R, 99), VmError::Stale),
    ];
    for (handle, request, expected) in cases {
        assert_eq!(
            w.vm.vm_map(w.root, handle, request, &mut alloc()),
            Err(expected),
            "{request:x?}"
        );
        assert_eq!(snapshot(&w.vm, &[w.home, w.owner]), before);
    }
    // A duplicate retry at a fixed address creates no second mapping.
    assert_eq!(
        w.vm.vm_map(
            w.root,
            w.anon,
            req(BASE, 4, Perm::RW, w.owner),
            &mut alloc()
        ),
        Err(VmError::Overlap)
    );
    assert_eq!(w.vm.region_mappings(w.owner), Some(&[first][..]));
    assert_eq!(w.vm.census(), Ok(()));

    // Seeded: an accepted overlap fails the census and the reference model.
    w.vm.seed(Seed::AcceptOverlap);
    let dup =
        w.vm.vm_map(
            w.root,
            w.anon,
            req(BASE + PAGE, 1, Perm::R, w.owner),
            &mut alloc(),
        )
        .unwrap();
    assert_eq!(w.vm.census(), Err(CensusFault::MappingShape(first)));
    assert!(!Reference::default().accepts(&w.vm, dup));
}

#[test]
fn nuc05_wx_rules_and_per_page_census() {
    let mut w = world();
    let home = w.home;
    let physical =
        w.vm.vmo_create(home, 4, ObjectKind::Physical, false, &mut alloc())
            .unwrap();
    let code = w.vm.vmo_seal(w.anon, true, &mut alloc()).unwrap();
    let data = w.vm.vmo_seal(w.anon, false, &mut alloc()).unwrap();
    assert!(code.rights.contains(Rights::EXECUTE));
    assert!(!data.rights.contains(Rights::EXECUTE));
    assert!(!code.rights.contains(Rights::MAP_WRITE));
    let forged_exec = ObjectHandle {
        rights: w.anon.rights.union(Rights::EXECUTE),
        ..w.anon
    };
    let forged_write = ObjectHandle {
        rights: code.rights.union(Rights::MAP_WRITE),
        ..code
    };
    let forged_phys = ObjectHandle {
        rights: physical.rights.union(Rights::EXECUTE),
        ..physical
    };
    let before = snapshot(&w.vm, &[w.home, w.owner]);
    for (handle, perm, expected) in [
        (forged_exec, Perm::RX, VmError::Rule), // rule 1: anonymous never RX
        (forged_write, Perm::RW, VmError::Rule), // rule 2: sealed never RW
        (forged_phys, Perm::RX, VmError::Rule), // rule 4: physical never RX
        (data, Perm::RX, VmError::Rights),      // no EXECUTE without admission
        (w.anon, Perm::RX, VmError::Rights),
    ] {
        assert_eq!(
            w.vm.vm_map(w.root, handle, req(BASE, 1, perm, w.owner), &mut alloc()),
            Err(expected),
            "{handle:?} {perm:?}"
        );
        assert_eq!(snapshot(&w.vm, &[w.home, w.owner]), before);
    }
    assert_eq!(
        w.vm.vmo_seal(physical, false, &mut alloc()),
        Err(VmError::Rights)
    );

    // The same sealed object RX in two spaces and R in a third passes.
    let mut spaces = vec![(w.space, w.root)];
    for _ in 0..2 {
        spaces.push(w.vm.space_create(w.home, BASE, TOP, &mut alloc()).unwrap());
    }
    for (i, &(_, root)) in spaces.iter().enumerate() {
        let perm = if i < 2 { Perm::RX } else { Perm::R };
        w.vm.vm_map(root, code, req(BASE, 4, perm, w.owner), &mut alloc())
            .unwrap();
    }
    let rw =
        w.vm.vm_map(
            w.root,
            w.anon,
            req(BASE + MIB, 4, Perm::RW, w.owner),
            &mut alloc(),
        )
        .unwrap();
    assert_eq!(w.vm.census(), Ok(()));

    // protect cannot produce RX from anonymous memory, nor RW from sealed.
    let r_anon =
        w.vm.vm_map(
            spaces[1].1,
            w.anon,
            req(BASE + MIB, 4, Perm::R, w.owner),
            &mut alloc(),
        )
        .unwrap();
    assert_eq!(
        w.vm.vm_protect(spaces[1].1, BASE + MIB, 4 * PAGE, Perm::RX, &mut alloc()),
        Err(VmError::Rights)
    );
    assert_eq!(
        w.vm.vm_protect(w.root, BASE, 4 * PAGE, Perm::RW, &mut alloc()),
        Err(VmError::Rights)
    );
    assert_eq!(
        w.vm.vm_protect(w.root, BASE, 2 * PAGE, Perm::R, &mut alloc()),
        Ok(1)
    );
    assert_eq!(
        w.vm.vm_protect(w.root, BASE, 4 * PAGE, Perm::R, &mut alloc()),
        Ok(2)
    );
    assert_eq!(
        w.vm.vm_protect(w.root, BASE, 4 * PAGE, Perm::RX, &mut alloc()),
        Ok(1)
    );
    let check = |case: &str, result| {
        if let Ok(run) = std::env::var("FOS_G1_RUN") {
            let (step, observed) = match &result {
                Ok(()) => (0, "clean"),
                Err(CensusFault::WritableExecutable { page, .. }) => {
                    (page + 1, "WritableExecutable")
                }
                Err(_) => (0, "other"),
            };
            println!(
                "row=g1-observation {run} wx-{case} {} {step} {observed}",
                spaces.len()
            );
        }
        result
    };
    assert_eq!(check("sealed", w.vm.census()), Ok(()));

    // Seeded: protect yields RX on anonymous pages also mapped RW elsewhere.
    w.vm.seed(Seed::ProtectAllowsRx);
    assert_eq!(
        w.vm.vm_protect(spaces[1].1, BASE + MIB, 4 * PAGE, Perm::RX, &mut alloc()),
        Ok(1)
    );
    assert_eq!(
        check("alias", w.vm.census()),
        Err(CensusFault::WritableExecutable {
            object: w.anon.object,
            page: 0
        })
    );
    let _ = (rw, r_anon);

    fos_bjud_separate_execute_publication_from_mapping_permission();
}

#[test]
fn nuc05_region_close_removes_exactly_its_mappings() {
    let mut w = world();
    let other = w.vm.region_open(1 << 20, &mut alloc()).unwrap();
    let (_, root2) = w.vm.space_create(w.home, BASE, TOP, &mut alloc()).unwrap();
    let mut kept = Vec::new();
    for (i, root) in [w.root, root2].into_iter().enumerate() {
        let at = BASE + i as u64 * MIB;
        w.vm.vm_map(root, w.anon, req(at, 1, Perm::R, w.owner), &mut alloc())
            .unwrap();
        kept.push(
            w.vm.vm_map(
                root,
                w.anon,
                req(at + 8 * PAGE, 1, Perm::R, other),
                &mut alloc(),
            )
            .unwrap(),
        );
    }
    assert_eq!(w.vm.region_close(w.home), Err(VmError::Busy));
    assert_eq!(w.vm.region_close(w.owner), Ok(2));
    let left: Vec<_> = w.vm.mappings().map(|(id, _)| id).collect();
    assert_eq!(left, kept);
    assert_eq!(w.vm.region_charged(other), Some(2 * MAPPING_BYTES));
    assert_eq!(w.vm.region_charged(w.owner), None);
    assert_eq!(w.vm.census(), Ok(()));
    assert_eq!(
        w.vm.vm_map(
            w.root,
            w.anon,
            req(TOP - PAGE, 1, Perm::R, w.owner),
            &mut alloc()
        ),
        Err(VmError::Stale)
    );

    // Seeded: forgetting the unlink leaves list entries for dead mappings.
    let mut s = world();
    let id =
        s.vm.vm_map(s.root, s.anon, req(BASE, 1, Perm::R, s.owner), &mut alloc())
            .unwrap();
    s.vm.seed(Seed::ForgetUnlink);
    s.vm.vm_unmap(s.root, BASE, PAGE, &mut alloc()).unwrap();
    assert_eq!(s.vm.mapping(id), None);
    assert_eq!(s.vm.census(), Err(CensusFault::RegionEntry(s.owner)));

    fos_5z37_reverse_walks_outside_mapping_locks_and_generation_revalidation();
}

#[test]
fn nuc05_limits_budget_and_allocation_failure() {
    let mut w = world();
    for i in 0..MAX_SPACE_MAPPINGS as u64 {
        w.vm.vm_map(
            w.root,
            w.anon,
            req(BASE + i * PAGE, 1, Perm::R, w.owner),
            &mut alloc(),
        )
        .unwrap();
    }
    let before = snapshot(&w.vm, &[w.home, w.owner]);
    assert_eq!(
        w.vm.vm_map(
            w.root,
            w.anon,
            req(TOP - PAGE, 1, Perm::R, w.owner),
            &mut alloc()
        ),
        Err(VmError::Limit)
    );
    assert_eq!(snapshot(&w.vm, &[w.home, w.owner]), before);
    assert_eq!(w.vm.census(), Ok(()));

    // The spaces of a region share its mappings. A space that has room gets no more of them, but it does
    // from another region.
    let mut w = world();
    for space in 0..=MAX_REGION_MAPPINGS / MAX_SPACE_MAPPINGS {
        let made = w.vm.space_create(w.home, BASE, TOP, &mut alloc());
        let (_, root) = made.unwrap();
        let mut map = |at: usize, region| {
            let start = BASE + at as u64 * PAGE;
            let request = req(start, 1, Perm::R, region);
            w.vm.vm_map(root, w.anon, request, &mut alloc())
        };
        if space * MAX_SPACE_MAPPINGS == MAX_REGION_MAPPINGS {
            assert_eq!(map(0, w.owner), Err(VmError::Limit));
            assert!(map(0, w.home).is_ok());
        } else {
            assert!((0..MAX_SPACE_MAPPINGS).all(|at| map(at, w.owner).is_ok()));
        }
    }
    assert_eq!(w.vm.census(), Ok(()));

    // A region whose budget cannot pay one more record.
    let mut b = world();
    let poor = b.vm.region_open(MAPPING_BYTES, &mut alloc()).unwrap();
    b.vm.vm_map(b.root, b.anon, req(BASE, 1, Perm::R, poor), &mut alloc())
        .unwrap();
    assert_eq!(
        b.vm.vm_map(
            b.root,
            b.anon,
            req(BASE + PAGE, 1, Perm::R, poor),
            &mut alloc()
        ),
        Err(VmError::NoMemory)
    );
    // A split by unmap needs a record too, and is refused before any change.
    let wide =
        b.vm.vm_map(
            b.root,
            b.anon,
            req(BASE + MIB, 4, Perm::R, b.owner),
            &mut alloc(),
        )
        .unwrap();
    let mut b2 = world();
    let one = b2.vm.region_open(MAPPING_BYTES, &mut alloc()).unwrap();
    b2.vm
        .vm_map(b2.root, b2.anon, req(BASE, 4, Perm::R, one), &mut alloc())
        .unwrap();
    let before = snapshot(&b2.vm, &[b2.home, one]);
    assert_eq!(
        b2.vm.vm_unmap(b2.root, BASE + PAGE, PAGE, &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert_eq!(snapshot(&b2.vm, &[b2.home, one]), before);
    assert_eq!(
        b.vm.vm_unmap(b.root, BASE + MIB + PAGE, PAGE, &mut alloc()),
        Ok(())
    );
    let halves: Vec<Mapping> =
        b.vm.mappings()
            .filter(|(_, m)| m.region == b.owner)
            .map(|(_, m)| *m)
            .collect();
    assert_eq!(halves.len(), 2);
    assert_eq!(
        (halves[0].start, halves[0].end, halves[0].offset),
        (BASE + MIB, BASE + MIB + PAGE, 0)
    );
    assert_eq!(
        (halves[1].start, halves[1].end, halves[1].offset),
        (BASE + MIB + 2 * PAGE, BASE + MIB + 4 * PAGE, 2 * PAGE)
    );
    assert!(b.vm.mapping(wide).is_some());
    assert_eq!(b.vm.census(), Ok(()));

    // Fail each growth site in turn (page tables, the mapping, the region
    // link) until the map succeeds. Every failure leaves no partial state.
    let mut failed = 0;
    for nth in 1..=16 {
        let mut f = world();
        let before = snapshot(&f.vm, &[f.home, f.owner]);
        let got = f.vm.vm_map(
            f.root,
            f.anon,
            req(BASE, 1, Perm::R, f.owner),
            &mut AllocBudget::fail_on(nth),
        );
        assert_eq!(f.vm.census(), Ok(()), "failure at growth {nth}");
        if got.is_ok() {
            break;
        }
        assert_eq!(got, Err(VmError::NoMemory), "failure at growth {nth}");
        assert_eq!(snapshot(&f.vm, &[f.home, f.owner]), before);
        failed += 1;
    }
    assert!((3..16).contains(&failed), "{failed} growth sites");

    // Regression: when `req.region == space.home`, `vm_map` MUST NOT exceed
    // `home`'s budget after charging the page tables it creates, and MUST roll
    // back every split table cleanly on refusal!
    let mut same = Vm::new();
    // Exact room for root area + root table + 3 tables for a 1-page mapping,
    // leaving 0 bytes for MAPPING_BYTES.
    let tight_home = same
        .region_open(AREA_BYTES + 4 * PAGE, &mut alloc())
        .unwrap();
    let (sp, rt) = same
        .space_create(tight_home, BASE, TOP, &mut alloc())
        .unwrap();
    let obj = same
        .vmo_create(tight_home, 512, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    let before = (
        snapshot(&same, &[tight_home]),
        [1, 2, 3].map(|l| same.tables_at(sp, l)),
    );
    assert_eq!(
        same.vm_map(rt, obj, req(BASE, 1, Perm::R, tight_home), &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert_eq!(
        (
            snapshot(&same, &[tight_home]),
            [1, 2, 3].map(|l| same.tables_at(sp, l)),
        ),
        before
    );
    assert_eq!(same.census(), Ok(()));

    // Regression: splitting a 2 MiB-aligned mapping owned by `space.home` where
    // `home` can pay the split leaf table (PAGE) but NOT `PAGE + MAPPING_BYTES`
    // MUST fail closed and unsplit the newly allocated uniform L1 table!
    let mut same_unmap = Vm::new();
    // Room for root area + root table + L3 + L2 + 1 mapping + 1 leaf table,
    // short of the 2nd MAPPING_BYTES for the split right-hand mapping.
    let home_u = same_unmap
        .region_open(AREA_BYTES + 4 * PAGE + MAPPING_BYTES, &mut alloc())
        .unwrap();
    let (sp_u, rt_u) = same_unmap
        .space_create(home_u, BASE, TOP, &mut alloc())
        .unwrap();
    let big_u = same_unmap
        .vmo_create(home_u, 512, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    same_unmap
        .vm_map(rt_u, big_u, req(BASE, 512, Perm::R, home_u), &mut alloc())
        .unwrap();
    let before_u = (
        snapshot(&same_unmap, &[home_u]),
        [1, 2, 3].map(|l| same_unmap.tables_at(sp_u, l)),
    );
    assert_eq!(before_u.1, [0, 1, 1]);
    assert_eq!(
        same_unmap.vm_unmap(rt_u, BASE + PAGE, PAGE, &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert_eq!(
        (
            snapshot(&same_unmap, &[home_u]),
            [1, 2, 3].map(|l| same_unmap.tables_at(sp_u, l)),
        ),
        before_u
    );
    assert_eq!(same_unmap.census(), Ok(()));

    // Regression: allocation failure at every growth site during a split
    // `vm_unmap` of a 2 MiB-aligned reservation MUST roll back the newly split
    // non-empty leaf table and refund its charge!
    let mut unmap_failed = 0;
    for nth in 1..=8 {
        let mut fu = world();
        // Fill `tables`, `mappings`, and `owner.list` to exact power-of-two
        // capacity (4) so every split allocation triggers a real growth!
        let _ = fu
            .vm
            .space_create(fu.home, BASE, TOP, &mut alloc())
            .unwrap();
        let big = fu
            .vm
            .vmo_create(fu.home, 512, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
        for i in 0..4u64 {
            fu.vm
                .vm_map(
                    fu.root,
                    big,
                    req(BASE + i * 2 * MIB, 512, Perm::R, fu.owner),
                    &mut alloc(),
                )
                .unwrap();
        }
        let before_fu = (
            snapshot(&fu.vm, &[fu.home, fu.owner]),
            [1, 2, 3].map(|l| fu.vm.tables_at(fu.space, l)),
        );
        assert_eq!(before_fu.1, [0, 1, 1]);
        let got = fu
            .vm
            .vm_unmap(fu.root, BASE + PAGE, PAGE, &mut AllocBudget::fail_on(nth));
        assert_eq!(
            fu.vm.census(),
            Ok(()),
            "unmap split failure at growth {nth}"
        );
        if got.is_ok() {
            break;
        }
        assert_eq!(got, Err(VmError::NoMemory));
        assert_eq!(
            (
                snapshot(&fu.vm, &[fu.home, fu.owner]),
                [1, 2, 3].map(|l| fu.vm.tables_at(fu.space, l)),
            ),
            before_fu
        );
        unmap_failed += 1;
    }
    assert!(
        (3..8).contains(&unmap_failed),
        "{unmap_failed} unmap growth sites"
    );

    // `fos-ovzy`: Exceed the mapping limit with a foreign VMO (homed in another region).
    // Refuse publication without adding reverse entries or changing home charges.
    {
        let mut w = world();
        let foreign_home = w.vm.region_open(1 << 20, &mut alloc()).unwrap();
        let foreign_vmo =
            w.vm.vmo_create(foreign_home, 4, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
        for i in 0..MAX_SPACE_MAPPINGS as u64 {
            w.vm.vm_map(
                w.root,
                w.anon,
                req(BASE + i * PAGE, 1, Perm::R, w.owner),
                &mut alloc(),
            )
            .unwrap();
        }
        let before_ovzy = (
            snapshot(&w.vm, &[w.home, w.owner, foreign_home]),
            w.vm.object_reverse_entries(foreign_vmo.object)
                .unwrap()
                .len(),
        );
        assert_eq!(
            w.vm.vm_map(
                w.root,
                foreign_vmo,
                req(
                    BASE + (MAX_SPACE_MAPPINGS as u64) * PAGE,
                    1,
                    Perm::RW,
                    w.owner
                ),
                &mut alloc(),
            ),
            Err(VmError::Limit)
        );
        assert_eq!(
            (
                snapshot(&w.vm, &[w.home, w.owner, foreign_home]),
                w.vm.object_reverse_entries(foreign_vmo.object)
                    .unwrap()
                    .len(),
            ),
            before_ovzy
        );
        assert_eq!(w.vm.region_charged(foreign_home), Some(0));
        assert_eq!(w.vm.census(), Ok(()));
    }

    // Exhaustive OOM rollback sweep across every allocation site of `vmo_clone`
    // (mixed stabilized pinned + unpinned pages) must leak zero frames, zero committed
    // entries, and zero region charge.
    for nth in 1..=14 {
        let mut c = world();
        let child_home = c.vm.region_open(PAGE * 64, &mut alloc()).unwrap();
        let src =
            c.vm.vmo_create(c.home, 2, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
        c.vm.vm_map(c.root, src, req(BASE, 2, Perm::RW, c.owner), &mut alloc())
            .unwrap();
        c.vm.fault(c.space, BASE, Access::Write, &mut alloc())
            .unwrap();
        c.vm.fault(c.space, BASE + PAGE, Access::Write, &mut alloc())
            .unwrap();
        let _pinned = c.vm.frame_pin(src.object, 0, &mut alloc()).unwrap();
        let mut fail = AllocBudget::fail_on(nth);
        let res = c.vm.vmo_clone(src, child_home, &mut fail);
        assert_eq!(
            c.vm.census(),
            Ok(()),
            "vmo_clone census failed at fail_on({nth})"
        );
        if res.is_err() {
            assert_eq!(res, Err(VmError::NoMemory));
            assert_eq!(c.vm.region_charged(child_home), Some(0));
            // A clean retry after rollback must succeed and keep census green.
            let _ok = c.vm.vmo_clone(src, child_home, &mut alloc()).unwrap();
            assert_eq!(c.vm.census(), Ok(()));
        }
    }

    // `vmo_clone` must pre-check MAX_PENDING_CPUS before mutating state so exceeding
    // the freeze CPU tracking cap fails closed with `VmError::Limit` and zero leaks.
    {
        let mut lim = world();
        let child_home = lim.vm.region_open(PAGE * 64, &mut alloc()).unwrap();
        let src = lim
            .vm
            .vmo_create(lim.home, 1, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
        lim.vm
            .vm_map(
                lim.root,
                src,
                req(BASE, 1, Perm::RW, lim.owner),
                &mut alloc(),
            )
            .unwrap();
        for cpu in 0u16..9 {
            lim.vm
                .fault_on_cpu(cpu, lim.space, BASE, Access::Write, &mut alloc())
                .unwrap();
        }
        assert_eq!(
            lim.vm.vmo_clone(src, child_home, &mut alloc()),
            Err(VmError::Limit)
        );
        assert_eq!(lim.vm.region_charged(child_home), Some(0));
        assert_eq!(lim.vm.census(), Ok(()));
    }

    // `as_clone` failing midway on OOM must leave parent frames `Mutable` and parent
    // translations completely intact (zero premature COW freeze).
    for nth in 1..=20 {
        let mut c = world();
        let child_home = c.vm.region_open(PAGE * 64, &mut alloc()).unwrap();
        let obj_a =
            c.vm.vmo_create(c.home, 1, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
        let obj_b =
            c.vm.vmo_create(c.home, 1, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
        c.vm.vm_map(c.root, obj_a, req(BASE, 1, Perm::RW, c.owner), &mut alloc())
            .unwrap();
        c.vm.vm_map(
            c.root,
            obj_b,
            req(BASE + 2 * PAGE, 1, Perm::RW, c.owner),
            &mut alloc(),
        )
        .unwrap();
        let fos_nucleus_vm::Resolved::Mapped { frame: fa, .. } =
            c.vm.fault_on_cpu(0, c.space, BASE, Access::Write, &mut alloc())
                .unwrap()
        else {
            panic!("expected fa");
        };
        let _ =
            c.vm.fault_on_cpu(0, c.space, BASE + 2 * PAGE, Access::Write, &mut alloc())
                .unwrap();
        let mut fail = AllocBudget::fail_on(nth);
        let res = c.vm.as_clone(c.space, child_home, &mut fail);
        assert_eq!(c.vm.census(), Ok(()), "as_clone census at fail_on({nth})");
        if res.is_err() {
            assert_eq!(res, Err(VmError::NoMemory));
            assert_eq!(c.vm.region_charged(child_home), Some(0));
            assert!(
                matches!(
                    c.vm.frame_meta(fa).unwrap().epoch,
                    fos_nucleus_vm::FrameEpoch::Mutable { .. }
                ),
                "failed as_clone must not freeze parent frame at fail_on({nth})"
            );
            assert!(
                c.vm.translation(c.space, BASE).is_some(),
                "failed as_clone must not invalidate parent translation at fail_on({nth})"
            );
        }
    }

    // Pinning a Frozen COW frame must keep that frame alive if every mapping breaks COW,
    // and `frame_unpin` must reclaim and refund it once the last pin drops.
    {
        let mut p = world();
        let child_home = p.vm.region_open(PAGE * 64, &mut alloc()).unwrap();
        let src =
            p.vm.vmo_create(p.home, 1, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
        p.vm.vm_map(p.root, src, req(BASE, 1, Perm::RW, p.owner), &mut alloc())
            .unwrap();
        let fos_nucleus_vm::Resolved::Mapped { frame: f0, .. } =
            p.vm.fault(p.space, BASE, Access::Write, &mut alloc())
                .unwrap()
        else {
            panic!("expected f0");
        };
        let (child_space, _) = p.vm.as_clone(p.space, child_home, &mut alloc()).unwrap();
        assert_eq!(p.vm.frame_pin(src.object, 0, &mut alloc()), Ok(f0));
        // Both child and parent break COW away from `f0`.
        let fos_nucleus_vm::Resolved::Mapped { frame: fc, .. } =
            p.vm.fault(child_space, BASE, Access::Write, &mut alloc())
                .unwrap()
        else {
            panic!("expected child COW break");
        };
        let fos_nucleus_vm::Resolved::Mapped { frame: fp, .. } =
            p.vm.fault(p.space, BASE, Access::Write, &mut alloc())
                .unwrap()
        else {
            panic!("expected parent COW break");
        };
        assert_ne!(fc, f0);
        assert_ne!(fp, f0);
        // `f0` must remain alive while pinned and pass census.
        assert_eq!(p.vm.frame_meta(f0).map(|m| m.pin_count), Some(1));
        assert_eq!(p.vm.census(), Ok(()));
        let charged_before_unpin = p.vm.region_charged(p.home).unwrap();
        assert_eq!(p.vm.frame_unpin(f0), Ok(()));
        assert!(p.vm.frame_meta(f0).is_none());
        assert_eq!(
            p.vm.region_charged(p.home),
            Some(charged_before_unpin - PAGE)
        );
        assert_eq!(p.vm.census(), Ok(()));
    }

    // `vmo_seal` must refuse with `Busy` while a committed frame is `Freezing` (stale remote TLB writer).
    {
        let mut s = world();
        let child_home = s.vm.region_open(PAGE * 64, &mut alloc()).unwrap();
        let src =
            s.vm.vmo_create(s.home, 1, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
        s.vm.vm_map(s.root, src, req(BASE, 1, Perm::RW, s.owner), &mut alloc())
            .unwrap();
        let _ =
            s.vm.fault_on_cpu(1, s.space, BASE, Access::Write, &mut alloc())
                .unwrap();
        let _ = s.vm.vmo_clone(src, child_home, &mut alloc()).unwrap();
        assert_eq!(s.vm.vmo_seal(src, true, &mut alloc()), Err(VmError::Busy));
        assert_eq!(s.vm.census(), Ok(()));
    }

    fos_r0w8_multi_root_atomicity_and_lock_disjointness();
}

/// An independent sequential reference: a flat list of ranges per space.
/// It knows nothing of areas, regions or charges.
#[derive(Default)]
struct Reference {
    ranges: Vec<(SpaceId, u64, u64)>,
}

impl Reference {
    /// Would the reference admit `id` given every other live mapping?
    fn accepts(&mut self, vm: &Vm, id: fos_nucleus_vm::MappingId) -> bool {
        self.ranges = vm
            .mappings()
            .filter(|&(other, _)| other != id)
            .map(|(_, m)| (m.space, m.start, m.end))
            .collect();
        let m = vm.mapping(id).unwrap();
        !self
            .ranges
            .iter()
            .any(|&(s, a, b)| s == m.space && a < m.end && m.start < b)
    }
}

#[test]
fn nuc05_sequential_reference_differential() {
    // A fixed pseudo-random sequence of map and unmap calls. After each one
    // the model and the reference agree on the set of mapped pages.
    let mut w = world();
    let mut pages = std::collections::BTreeSet::new();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..400 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let page = x % 64;
        let len = 1 + (x >> 8) % 4;
        let start = BASE + page * PAGE;
        if x & 1 == 0 {
            let free = (page..page + len).all(|p| !pages.contains(&p));
            let got = w.vm.vm_map(
                w.root,
                w.anon,
                req(start, len, Perm::R, w.owner),
                &mut alloc(),
            );
            assert_eq!(got.is_ok(), free, "map {page} {len}");
            if free {
                pages.extend(page..page + len);
            }
        } else {
            let got = w.vm.vm_unmap(w.root, start, len * PAGE, &mut alloc());
            assert_eq!(got, Ok(()), "unmap {page} {len}");
            for p in page..page + len {
                pages.remove(&p);
            }
        }
        let mut model = std::collections::BTreeSet::new();
        for (_, m) in w.vm.mappings() {
            model.extend((m.start - BASE) / PAGE..(m.end - BASE) / PAGE);
        }
        assert_eq!(model, pages);
        assert_eq!(w.vm.census(), Ok(()));
    }

    fos_71g2_interleaved_protect_unmap_and_close_at_both_granules();
}

#[test]
fn nuc05_fault_commits_on_first_touch_and_invalidates_on_change() {
    use fos_nucleus_vm::{Access, FaultEvent, Resolved};
    let mut w = world();
    let (space2, root2) = w.vm.space_create(w.home, BASE, TOP, &mut alloc()).unwrap();
    // A sparse 64-page reservation costs one record and no committed page.
    w.vm.vm_map(
        w.root,
        w.anon,
        req(BASE, 64, Perm::RW, w.owner),
        &mut alloc(),
    )
    .unwrap();
    w.vm.vm_map(root2, w.anon, req(BASE, 64, Perm::R, w.owner), &mut alloc())
        .unwrap();
    let home_before = w.vm.region_charged(w.home).unwrap();

    // First touch commits and charges the object's home region one page.
    let first =
        w.vm.fault(w.space, BASE + 5 * PAGE + 17, Access::Write, &mut alloc());
    let Ok(Resolved::Mapped {
        frame,
        committed: true,
    }) = first
    else {
        panic!("{first:?}");
    };
    assert_eq!(w.vm.region_charged(w.home), Some(home_before + PAGE));
    // The other space sees the same object page: same frame, no new charge.
    assert_eq!(
        w.vm.fault(space2, BASE + 5 * PAGE, Access::Read, &mut alloc()),
        Ok(Resolved::Mapped {
            frame,
            committed: false
        })
    );
    assert_eq!(w.vm.region_charged(w.home), Some(home_before + PAGE));
    // An alias at another address and object offset reaches the same page.
    w.vm.vm_map(
        root2,
        w.anon,
        MapRequest {
            offset: 5 * PAGE,
            ..req(BASE + MIB, 1, Perm::R, w.owner)
        },
        &mut alloc(),
    )
    .unwrap();
    assert_eq!(
        w.vm.fault(space2, BASE + MIB, Access::Read, &mut alloc()),
        Ok(Resolved::Mapped {
            frame,
            committed: false
        })
    );
    assert_eq!(w.vm.census(), Ok(()));

    // Permission and no-mapping faults are events and change nothing.
    let before = snapshot(&w.vm, &[w.home, w.owner]);
    for (space, addr, access, event) in [
        (space2, BASE, Access::Write, FaultEvent::Permission),
        (w.space, BASE, Access::Execute, FaultEvent::Permission),
        (w.space, BASE + 2 * MIB, Access::Read, FaultEvent::NoMapping),
        (w.space, BASE - PAGE, Access::Read, FaultEvent::NoMapping),
    ] {
        assert_eq!(
            w.vm.fault(space, addr, access, &mut alloc()),
            Ok(Resolved::Event(event)),
            "{addr:#x} {access:?}"
        );
        assert_eq!(snapshot(&w.vm, &[w.home, w.owner]), before);
        assert_eq!(w.vm.translation(space, addr), None);
    }

    // protect drops translations; the next write is a permission event.
    assert_eq!(
        w.vm.vm_protect(w.root, BASE, 64 * PAGE, Perm::R, &mut alloc()),
        Ok(1)
    );
    assert_eq!(w.vm.translation(w.space, BASE + 5 * PAGE), None);
    assert_eq!(
        w.vm.fault(w.space, BASE + 5 * PAGE, Access::Write, &mut alloc()),
        Ok(Resolved::Event(FaultEvent::Permission))
    );
    // Unmap removes the translation but the page stays committed to its object.
    assert!(w.vm.translation(space2, BASE + 5 * PAGE).is_some());
    w.vm.vm_unmap(root2, BASE + 4 * PAGE, 4 * PAGE, &mut alloc())
        .unwrap();
    assert_eq!(w.vm.translation(space2, BASE + 5 * PAGE), None);
    assert_eq!(
        w.vm.fault(space2, BASE + 5 * PAGE, Access::Read, &mut alloc()),
        Ok(Resolved::Event(FaultEvent::NoMapping))
    );
    assert_eq!(
        w.vm.fault(w.space, BASE + 5 * PAGE, Access::Read, &mut alloc()),
        Ok(Resolved::Mapped {
            frame,
            committed: false
        })
    );
    assert_eq!(w.vm.region_charged(w.home), Some(home_before + PAGE));
    assert_eq!(w.vm.census(), Ok(()));

    // Budget exhaustion at commit refuses with no state change.
    let mut p = world();
    // Room for the root area, the root table and three more tables, not a page.
    let tight =
        p.vm.region_open(AREA_BYTES + 4 * PAGE, &mut alloc())
            .unwrap();
    let (s, r) = p.vm.space_create(tight, BASE, TOP, &mut alloc()).unwrap();
    let poor =
        p.vm.vmo_create(tight, 4, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
    p.vm.vm_map(r, poor, req(BASE, 4, Perm::RW, p.owner), &mut alloc())
        .unwrap();
    let before = snapshot(&p.vm, &[tight, p.owner]);
    assert_eq!(
        p.vm.fault(s, BASE, Access::Write, &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert_eq!(snapshot(&p.vm, &[tight, p.owner]), before);
    assert_eq!(p.vm.translation(s, BASE), None);
    // Allocation failure at either insertion leaves no translation or commit.
    for nth in 1..=2 {
        let mut f = world();
        f.vm.vm_map(f.root, f.anon, req(BASE, 1, Perm::R, f.owner), &mut alloc())
            .unwrap();
        let charged = f.vm.region_charged(f.home);
        assert_eq!(
            f.vm.fault(f.space, BASE, Access::Read, &mut AllocBudget::fail_on(nth)),
            Err(VmError::NoMemory)
        );
        assert_eq!(f.vm.translation(f.space, BASE), None);
        assert_eq!(f.vm.region_charged(f.home), charged);
        assert_eq!(f.vm.census(), Ok(()));
    }

    // Seeded: unmap that keeps translations leaves a stale one.
    let mut k = world();
    k.vm.vm_map(k.root, k.anon, req(BASE, 2, Perm::R, k.owner), &mut alloc())
        .unwrap();
    k.vm.fault(k.space, BASE, Access::Read, &mut alloc())
        .unwrap();
    k.vm.seed(Seed::KeepTranslations);
    k.vm.vm_unmap(k.root, BASE, PAGE, &mut alloc()).unwrap();
    assert_eq!(
        k.vm.census(),
        Err(CensusFault::StaleTranslation {
            space: k.space,
            page: BASE
        })
    );

    // COW break on one mapping of an object must invalidate sibling read-only
    // translations of the same object page so they never read the stale pre-COW frame
    // or trip `CensusFault::StaleTranslation`.
    {
        let mut cow_sib = world();
        let clone_home = cow_sib.vm.region_open(PAGE * 64, &mut alloc()).unwrap();
        cow_sib
            .vm
            .vm_map(
                cow_sib.root,
                cow_sib.anon,
                req(BASE, 1, Perm::RW, cow_sib.owner),
                &mut alloc(),
            )
            .unwrap();
        cow_sib
            .vm
            .vm_map(
                cow_sib.root,
                cow_sib.anon,
                req(BASE + PAGE, 1, Perm::R, cow_sib.owner),
                &mut alloc(),
            )
            .unwrap();
        let Resolved::Mapped { frame: f0, .. } = cow_sib
            .vm
            .fault(cow_sib.space, BASE, Access::Read, &mut alloc())
            .unwrap()
        else {
            panic!("expected read mapping");
        };
        let Resolved::Mapped { frame: f0_sib, .. } = cow_sib
            .vm
            .fault(cow_sib.space, BASE + PAGE, Access::Read, &mut alloc())
            .unwrap()
        else {
            panic!("expected sibling read mapping");
        };
        assert_eq!(f0, f0_sib);
        let child = cow_sib
            .vm
            .vmo_clone(cow_sib.anon, clone_home, &mut alloc())
            .unwrap();
        // Write fault on `BASE` triggers COW break to a fresh frame `f1`.
        let Resolved::Mapped { frame: f1, .. } = cow_sib
            .vm
            .fault(cow_sib.space, BASE, Access::Write, &mut alloc())
            .unwrap()
        else {
            panic!("expected COW write mapping");
        };
        assert_ne!(f1, f0);
        assert_eq!(cow_sib.vm.translation(cow_sib.space, BASE + PAGE), None);
        assert_eq!(cow_sib.vm.committed_frame(child.object, 0), Some(f0));
        assert_eq!(cow_sib.vm.census(), Ok(()));
        // Re-faulting the sibling mapping now observes `f1` cleanly.
        let Resolved::Mapped { frame: f1_sib, .. } = cow_sib
            .vm
            .fault(cow_sib.space, BASE + PAGE, Access::Read, &mut alloc())
            .unwrap()
        else {
            panic!("expected refreshed sibling mapping");
        };
        assert_eq!(f1_sib, f1);
        assert_eq!(cow_sib.vm.census(), Ok(()));
    }

    fos_molk_delay_writer_shootdown_through_cow_and_frame_freeze();
}

#[test]
fn nuc05_sparse_companions_split_only_on_fault() {
    use fos_nucleus_vm::{Access, Resolved};
    const TWO_MIB: u64 = 0x20_0000;
    let mut w = world();
    let big =
        w.vm.vmo_create(w.home, 1024, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
    // BASE is 2 MiB aligned, so a 4 MiB reservation fills two level-2 slots.
    w.vm.vm_map(
        w.root,
        big,
        req(BASE, 1024, Perm::RW, w.owner),
        &mut alloc(),
    )
    .unwrap();
    let count = |vm: &Vm| [1, 2, 3].map(|level| vm.tables_at(w.space, level));
    assert_eq!(
        count(&w.vm),
        [0, 1, 1],
        "no leaf table for a sparse reservation"
    );
    assert_eq!(w.vm.census(), Ok(()));

    // The first fault splits one level-2 slot into a leaf table.
    let got = w.vm.fault(
        w.space,
        BASE + TWO_MIB + 5 * PAGE,
        Access::Write,
        &mut alloc(),
    );
    assert!(
        matches!(
            got,
            Ok(Resolved::Mapped {
                committed: true,
                ..
            })
        ),
        "{got:?}"
    );
    assert_eq!(count(&w.vm), [1, 1, 1]);
    w.vm.fault(
        w.space,
        BASE + TWO_MIB + 6 * PAGE,
        Access::Read,
        &mut alloc(),
    )
    .unwrap();
    assert_eq!(count(&w.vm), [1, 1, 1]);
    assert_eq!(w.vm.census(), Ok(()));

    // An unaligned page needs a leaf table at once; unmapping it releases it.
    w.vm.vm_map(
        w.root,
        w.anon,
        req(BASE + 8 * MIB + PAGE, 1, Perm::R, w.owner),
        &mut alloc(),
    )
    .unwrap();
    // Same 1 GiB entry, so the level-2 table is shared.
    assert_eq!(count(&w.vm), [2, 1, 1]);
    w.vm.vm_unmap(w.root, BASE + 8 * MIB, 2 * MIB, &mut alloc())
        .unwrap();
    assert_eq!(count(&w.vm), [1, 1, 1]);

    // Splitting the reservation keeps every page owned exactly once.
    w.vm.vm_unmap(w.root, BASE + MIB, PAGE, &mut alloc())
        .unwrap();
    assert_eq!(w.vm.census(), Ok(()));
    // Removing everything releases every table below the root.
    w.vm.vm_unmap(w.root, BASE, 4 * MIB, &mut alloc()).unwrap();
    assert_eq!(count(&w.vm), [0, 0, 0]);
    assert_eq!(w.vm.census(), Ok(()));

    // A failure while creating tables leaves no table and no mapping.
    for nth in 1..=3 {
        let mut f = world();
        let before = (snapshot(&f.vm, &[f.home, f.owner]), count(&f.vm));
        assert_eq!(
            f.vm.vm_map(
                f.root,
                f.anon,
                req(BASE + PAGE, 1, Perm::R, f.owner),
                &mut AllocBudget::fail_on(nth)
            ),
            Err(VmError::NoMemory)
        );
        assert_eq!((snapshot(&f.vm, &[f.home, f.owner]), count(&f.vm)), before);
        assert_eq!(f.vm.census(), Ok(()));
    }

    // A fault that installs nothing leaves no table and no charge, even when
    // it had to split a whole-entry owner to reach the page.
    const GIB: u64 = 0x4000_0000;
    let tables_of = |vm: &Vm, space: SpaceId| [1, 2, 3].map(|level| vm.tables_at(space, level));
    let reserve = |w: &mut World, home: RegionId, perm: Perm| {
        let big =
            w.vm.vmo_create(home, 512, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
        w.vm.vm_map(w.root, big, req(BASE, 512, perm, w.owner), &mut alloc())
            .unwrap();
    };
    // A permission event.
    let mut e = world();
    let home = e.home;
    reserve(&mut e, home, Perm::R);
    let before = (
        snapshot(&e.vm, &[e.home, e.owner]),
        tables_of(&e.vm, e.space),
    );
    let got = e.vm.fault(e.space, BASE, Access::Write, &mut alloc());
    assert!(
        matches!(
            got,
            Ok(Resolved::Event(fos_nucleus_vm::FaultEvent::Permission))
        ),
        "{got:?}"
    );
    assert_eq!(
        (
            snapshot(&e.vm, &[e.home, e.owner]),
            tables_of(&e.vm, e.space)
        ),
        before
    );
    // A commit the home region cannot pay once the leaf table is charged.
    let mut t = world();
    let tight =
        t.vm.region_open(AREA_BYTES + 4 * PAGE, &mut alloc())
            .unwrap();
    let (ts, troot) = t.vm.space_create(tight, BASE, TOP, &mut alloc()).unwrap();
    (t.space, t.root) = (ts, troot);
    reserve(&mut t, tight, Perm::RW);
    let before = (snapshot(&t.vm, &[tight, t.owner]), tables_of(&t.vm, ts));
    assert_eq!(before.1, [0, 1, 1]);
    assert_eq!(
        t.vm.fault(ts, BASE, Access::Write, &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert_eq!(
        (snapshot(&t.vm, &[tight, t.owner]), tables_of(&t.vm, ts)),
        before
    );
    assert_eq!(t.vm.census(), Ok(()));
    // An allocation failure at each growth site in turn, until the fault succeeds.
    let mut failed = 0;
    for nth in 1..=8 {
        let mut f = world();
        let home = f.home;
        reserve(&mut f, home, Perm::RW);
        let before = (
            snapshot(&f.vm, &[f.home, f.owner]),
            tables_of(&f.vm, f.space),
        );
        let got =
            f.vm.fault(f.space, BASE, Access::Read, &mut AllocBudget::fail_on(nth));
        assert_eq!(f.vm.census(), Ok(()), "failure at growth {nth}");
        if got.is_ok() {
            assert_eq!(tables_of(&f.vm, f.space), [1, 1, 1]);
            break;
        }
        assert_eq!(got, Err(VmError::NoMemory), "failure at growth {nth}");
        assert_eq!(
            (
                snapshot(&f.vm, &[f.home, f.owner]),
                tables_of(&f.vm, f.space)
            ),
            before
        );
        assert_eq!(f.vm.translation(f.space, BASE), None);
        failed += 1;
    }
    assert!((1..8).contains(&failed), "{failed} growth sites");
    // A 1 GiB owner needs two new tables. With room for one, the split stops
    // part way and undoes itself; with room for both, the refused commit
    // undoes both.
    for (tables, object_budget) in [(1, 1 << 20), (2, PAGE - 1)] {
        let mut g = world();
        let home =
            g.vm.region_open(AREA_BYTES + (2 + tables) * PAGE, &mut alloc())
                .unwrap();
        let broke = g.vm.region_open(object_budget, &mut alloc()).unwrap();
        let (gs, groot) = g.vm.space_create(home, GIB, 3 * GIB, &mut alloc()).unwrap();
        let gig =
            g.vm.vmo_create(
                broke,
                GIB / PAGE,
                ObjectKind::Anonymous,
                false,
                &mut alloc(),
            )
            .unwrap();
        g.vm.vm_map(
            groot,
            gig,
            MapRequest {
                start: GIB,
                len: GIB,
                ..req(0, 0, Perm::RW, g.owner)
            },
            &mut alloc(),
        )
        .unwrap();
        let before = (
            snapshot(&g.vm, &[home, broke, g.owner]),
            tables_of(&g.vm, gs),
        );
        assert_eq!(before.1, [0, 0, 1]);
        assert_eq!(
            g.vm.fault(gs, GIB + 5 * PAGE, Access::Write, &mut alloc()),
            Err(VmError::NoMemory),
            "room for {tables} tables"
        );
        assert_eq!(
            (
                snapshot(&g.vm, &[home, broke, g.owner]),
                tables_of(&g.vm, gs)
            ),
            before,
            "room for {tables} tables"
        );
        assert_eq!(g.vm.census(), Ok(()));
    }

    // Seeded: a removal that leaves its slots behind fails the table census.
    let mut s = world();
    s.vm.vm_map(s.root, s.anon, req(BASE, 4, Perm::R, s.owner), &mut alloc())
        .unwrap();
    s.vm.seed(Seed::SkipTableClear);
    s.vm.area_destroy(s.root, s.root).unwrap_err();
    let child =
        s.vm.area_create(s.root, BASE + MIB, MIB, AreaRights::MAP, &mut alloc())
            .unwrap();
    s.vm.vm_map(
        child,
        s.anon,
        req(BASE + MIB, 1, Perm::R, s.owner),
        &mut alloc(),
    )
    .unwrap();
    s.vm.area_destroy(s.root, child).unwrap();
    assert!(
        matches!(s.vm.census(), Err(CensusFault::Table(_))),
        "{:?}",
        s.vm.census()
    );
}

#[test]
fn nuc05_pinned_backing_models_the_boot_user_image() {
    use fos_nucleus_vm::{Access, FaultEvent, FrameId, Resolved};
    // The x86_64 boot user image is identity mapped: the linked program and
    // gateway pages, a two-page stack (writable, then read-only) and the boot
    // information page. Frame installs program RX, gateway RX, stack RW,
    // stack + 4 KiB R and info R (`fos-frame-x86_64` `user_leaves`).
    const PROGRAM: u64 = BASE + 0x40_000;
    const GATEWAY: u64 = BASE + 0x42_000;
    const STACK: u64 = BASE + 0x80_000;
    const INFO: u64 = BASE + 0x90_000;
    let mut w = world();
    let pin = |vm: &mut Vm, home, pages, kind, base, admitted| {
        vm.vmo_pin(home, pages, kind, base, admitted, &mut alloc())
    };
    let program = pin(&mut w.vm, w.home, 1, ObjectKind::Sealed, PROGRAM, true).unwrap();
    let gateway = pin(&mut w.vm, w.home, 1, ObjectKind::Sealed, GATEWAY, true).unwrap();
    let stack = pin(&mut w.vm, w.home, 2, ObjectKind::Physical, STACK, false).unwrap();
    let info = pin(&mut w.vm, w.home, 1, ObjectKind::Sealed, INFO, false).unwrap();

    // A pinned handle never carries the rights for a forbidden permission:
    // a sealed page is never writable, physical memory never executes and
    // unadmitted bytes never run. The mapping rule stands behind each.
    for (handle, perm) in [(program, Perm::RW), (stack, Perm::RX), (info, Perm::RX)] {
        let at = BASE + 0xA0_000;
        let got =
            w.vm.vm_map(w.root, handle, req(at, 1, perm, w.owner), &mut alloc());
        assert_eq!(got, Err(VmError::Rights));
    }
    // Each physical frame belongs to one object: no writable alias of code.
    let before = snapshot(&w.vm, &[w.home, w.owner]);
    for (pages, base) in [(1, PROGRAM), (2, PROGRAM - PAGE), (4, STACK - PAGE)] {
        let got = pin(&mut w.vm, w.home, pages, ObjectKind::Physical, base, false);
        assert_eq!(got.unwrap_err(), VmError::Overlap);
    }
    for (pages, base) in [(0, BASE), (1, PROGRAM + 8), (2, u64::MAX - PAGE + 1)] {
        let got = pin(&mut w.vm, w.home, pages, ObjectKind::Physical, base, false);
        assert_eq!(got.unwrap_err(), VmError::Range);
    }
    let anonymous = pin(&mut w.vm, w.home, 1, ObjectKind::Anonymous, BASE, false);
    assert_eq!(anonymous.unwrap_err(), VmError::Rule);
    // Sealing a pinned object would put two objects on its frames.
    assert_eq!(
        w.vm.vmo_seal(info, true, &mut alloc()).unwrap_err(),
        VmError::Rule
    );
    assert_eq!(snapshot(&w.vm, &[w.home, w.owner]), before);

    let map = |vm: &mut Vm, handle, start, offset, perm| {
        let r = MapRequest {
            offset,
            ..req(start, 1, perm, w.owner)
        };
        vm.vm_map(w.root, handle, r, &mut alloc()).unwrap();
    };
    map(&mut w.vm, program, PROGRAM, 0, Perm::RX);
    map(&mut w.vm, gateway, GATEWAY, 0, Perm::RX);
    map(&mut w.vm, stack, STACK, 0, Perm::RW);
    map(&mut w.vm, stack, STACK + PAGE, PAGE, Perm::R);
    map(&mut w.vm, info, INFO, 0, Perm::R);
    let charged = w.vm.region_charged(w.home);

    // Each fault installs exactly the frame and permission Frame installs.
    let expected = [
        (PROGRAM, Access::Execute, Perm::RX),
        (GATEWAY, Access::Execute, Perm::RX),
        (STACK, Access::Write, Perm::RW),
        (STACK + PAGE, Access::Read, Perm::R),
        (INFO, Access::Read, Perm::R),
    ];
    for (va, access, perm) in expected {
        let got = w.vm.fault(w.space, va + 0x18, access, &mut alloc());
        let frame = FrameId::Physical(va);
        assert_eq!(
            got,
            Ok(Resolved::Mapped {
                frame,
                committed: false
            }),
            "{va:#x}"
        );
        let t = w.vm.translation(w.space, va).unwrap();
        assert_eq!((t.frame, t.perm), (frame, perm));
    }
    // Pinned frames are never allocated or charged on fault.
    assert_eq!(w.vm.region_charged(w.home), charged);
    // The probes the ring-3 checks make are refused here too.
    for (va, access) in [
        (STACK + PAGE, Access::Write),
        (STACK, Access::Execute),
        (INFO, Access::Write),
        (PROGRAM, Access::Write),
        (INFO + PAGE, Access::Read),
    ] {
        let got = w.vm.fault(w.space, va, access, &mut alloc());
        assert!(matches!(
            got,
            Ok(Resolved::Event(
                FaultEvent::Permission | FaultEvent::NoMapping
            ))
        ));
    }
    assert_eq!(w.vm.census(), Ok(()));

    // Seeded: accepting an overlapping pin gives code a writable alias, and
    // the census names the two objects.
    w.vm.seed(Seed::AcceptPinnedOverlap);
    let alias = pin(&mut w.vm, w.home, 1, ObjectKind::Physical, PROGRAM, false).unwrap();
    assert_eq!(
        w.vm.census(),
        Err(CensusFault::PinnedAlias(program.object, alias.object))
    );

    // Seeded: a kept translation with the right permission but the old frame.
    // The stack's second page replaces its first at the same address, RW.
    w.vm.seed(Seed::KeepTranslations);
    w.vm.vm_unmap(w.root, STACK, PAGE, &mut alloc()).unwrap();
    map(&mut w.vm, stack, STACK, PAGE, Perm::RW);
    let stale = CensusFault::StaleTranslation {
        space: w.space,
        page: STACK,
    };
    assert_eq!(w.vm.census(), Err(stale));

    fos_urkl_clone_pinned_and_unpinned_memory_safely();
}

/// `fos-r0w8`: Multi-root range operations across a 512 GiB root-slot boundary
/// are atomic (failure on the last slot preserves the first slot and every
/// reverse index) and operations in distinct root slots take disjoint table locks.
fn fos_r0w8_multi_root_atomicity_and_lock_disjointness() {
    use fos_nucleus_vm::{Access, LockKind, LockOracle, Resolved, slot_span};
    const ROOT_SPAN: u64 = slot_span(4); // 512 GiB on 4 KiB granule
    const TWO_ROOTS: u64 = ROOT_SPAN * 2; // 1 TiB

    let mut vm = Vm::new();
    let home = vm.region_open(1 << 24, &mut alloc()).unwrap();
    let owner = vm.region_open(1 << 20, &mut alloc()).unwrap();
    let (space, root) = vm
        .space_create(home, BASE, TWO_ROOTS, &mut alloc())
        .unwrap();
    let obj0 = vm
        .vmo_create(home, 16, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    let obj1 = vm
        .vmo_create(home, 16, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();

    // 1. Disjoint root slots take strictly disjoint RootSlot locks (no whole-space lock).
    vm.vm_map(root, obj0, req(BASE, 1, Perm::RW, owner), &mut alloc())
        .unwrap();
    let (locks0, len0) = vm.last_lock_set();
    vm.vm_map(
        root,
        obj1,
        req(ROOT_SPAN + BASE, 1, Perm::RW, owner),
        &mut alloc(),
    )
    .unwrap();
    let (locks1, len1) = vm.last_lock_set();
    assert!(LockOracle::root_slots_disjoint(
        &locks0, len0, &locks1, len1
    ));
    assert!(locks0[..len0].contains(&Some(LockKind::RootSlot { space, slot: 0 })));
    assert!(locks1[..len1].contains(&Some(LockKind::RootSlot { space, slot: 1 })));
    assert_eq!(vm.lock_violation(), None);
    assert_eq!(vm.census(), Ok(()));

    // 2. Cross-root 512 GiB boundary map:
    // (a) Deterministic region-budget exhaustion on the EXACT last slot: allow
    //     only root_table + 3 tables (slot 0's L3/L2/L1), so slot 0 materializes
    //     and slot 1 fails NoMemory — slot 0's 3 tables MUST roll back completely.
    let cross_start = ROOT_SPAN - PAGE;
    {
        let mut tvm = Vm::new();
        let tight_home = tvm
            .region_open(AREA_BYTES + 4 * PAGE, &mut alloc())
            .unwrap();
        let tight_owner = tvm.region_open(1 << 20, &mut alloc()).unwrap();
        let (ts, tr) = tvm
            .space_create(tight_home, BASE, TWO_ROOTS, &mut alloc())
            .unwrap();
        let tobj = tvm
            .vmo_create(tight_home, 4, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
        assert_eq!(
            tvm.vm_map(
                tr,
                tobj,
                req(cross_start, 2, Perm::RW, tight_owner),
                &mut alloc()
            ),
            Err(VmError::NoMemory)
        );
        assert_eq!([1, 2, 3].map(|l| tvm.tables_at(ts, l)), [0, 0, 0]);
        assert_eq!(tvm.object_reverse_entries(tobj.object).unwrap().len(), 0);
        assert_eq!(tvm.region_charged(tight_home), Some(AREA_BYTES + PAGE));
        assert_eq!(tvm.census(), Ok(()));
    }

    // (b) Sweep EVERY fallible allocation site on a cross-root map.
    let cross_obj = vm
        .vmo_create(home, 4, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    let before = (
        snapshot(&vm, &[home, owner]),
        [1, 2, 3].map(|l| vm.tables_at(space, l)),
        vm.object_reverse_entries(cross_obj.object).unwrap().len(),
    );
    let mut failed_sites = 0usize;
    for nth in 1..64 {
        let mut a = AllocBudget::fail_on(nth);
        match vm.vm_map(
            root,
            cross_obj,
            req(cross_start, 2, Perm::RW, owner),
            &mut a,
        ) {
            Ok(_) => break,
            Err(VmError::NoMemory) => {
                assert_eq!(
                    (
                        snapshot(&vm, &[home, owner]),
                        [1, 2, 3].map(|l| vm.tables_at(space, l)),
                        vm.object_reverse_entries(cross_obj.object).unwrap().len(),
                    ),
                    before,
                    "cross-root map alloc failure #{nth} leaked partial state"
                );
                assert_eq!(vm.census(), Ok(()));
                failed_sites += 1;
            }
            Err(other) => panic!("unexpected error on alloc fail #{nth}: {other:?}"),
        }
    }
    assert!(
        failed_sites >= 2,
        "expected >=2 cross-root growth sites, saw {failed_sites}"
    );
    let (cross_locks, cross_len) = vm.last_lock_set();
    assert_eq!(cross_locks[0], Some(LockKind::RootSlot { space, slot: 0 }));
    assert_eq!(cross_locks[1], Some(LockKind::RootSlot { space, slot: 1 }));
    assert!(cross_len >= 2);
    assert_eq!(
        vm.object_reverse_entries(cross_obj.object).unwrap().len(),
        1
    );
    assert!(matches!(
        vm.fault(space, cross_start, Access::Write, &mut alloc()),
        Ok(Resolved::Mapped {
            committed: true,
            ..
        })
    ));
    assert!(matches!(
        vm.fault(space, ROOT_SPAN, Access::Write, &mut alloc()),
        Ok(Resolved::Mapped {
            committed: true,
            ..
        })
    ));
    assert_eq!(vm.census(), Ok(()));

    // 3. Cross-root atomic vm_move: test BOTH deterministic home-budget exhaustion
    // on the destination boundary AND `AllocBudget::fail_on(nth)` growth refusal on
    // a fresh power-of-2 boundary, verifying source slot 0 and reverse index stay intact.
    let mv_src = BASE + 0x40_0000;
    let mv_dst = ROOT_SPAN + 0x80_0000;
    {
        // Tight home budget: fits root + 3 tables for mv_src (slot 0), short of slot 1's L3 table.
        let mut mvm = Vm::new();
        let mhome = mvm
            .region_open(AREA_BYTES + 4 * PAGE, &mut alloc())
            .unwrap();
        let mowner = mvm.region_open(1 << 20, &mut alloc()).unwrap();
        let (ms, mr) = mvm
            .space_create(mhome, BASE, TWO_ROOTS, &mut alloc())
            .unwrap();
        let mobj = mvm
            .vmo_create(mhome, 2, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
        mvm.vm_map(mr, mobj, req(mv_src, 2, Perm::RW, mowner), &mut alloc())
            .unwrap();
        let before_m = (
            snapshot(&mvm, &[mhome, mowner]),
            [1, 2, 3].map(|l| mvm.tables_at(ms, l)),
            mvm.object_reverse_entries(mobj.object).unwrap().to_vec(),
        );
        // Budget refusal on destination boundary preallocation:
        assert_eq!(
            mvm.vm_move(mr, mv_src, mr, mv_dst, 2 * PAGE, &mut alloc()),
            Err(VmError::NoMemory)
        );
        assert_eq!(
            (
                snapshot(&mvm, &[mhome, mowner]),
                [1, 2, 3].map(|l| mvm.tables_at(ms, l)),
                mvm.object_reverse_entries(mobj.object).unwrap().to_vec(),
            ),
            before_m
        );
        assert_eq!(mvm.census(), Ok(()));
    }
    {
        // Fresh Vm has `tables.len() == 4` (exact power-of-2 cap) after mapping `mv_src`,
        // so moving to `mv_dst` (slot 1, needing 3 new tables) hits real `FallibleVec` growth!
        let mut mvm = Vm::new();
        let mhome = mvm.region_open(1 << 24, &mut alloc()).unwrap();
        let mowner = mvm.region_open(1 << 20, &mut alloc()).unwrap();
        let (_, mr) = mvm
            .space_create(mhome, BASE, TWO_ROOTS, &mut alloc())
            .unwrap();
        let mobj = mvm
            .vmo_create(mhome, 2, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
        let mvid = mvm
            .vm_map(mr, mobj, req(mv_src, 2, Perm::RW, mowner), &mut alloc())
            .unwrap();
        let before_mv = (
            snapshot(&mvm, &[mhome, mowner]),
            mvm.object_reverse_entries(mobj.object).unwrap().to_vec(),
        );
        let mut mv_fails = 0usize;
        for nth in 1..32 {
            let mut a = AllocBudget::fail_on(nth);
            match mvm.vm_move(mr, mv_src, mr, mv_dst, 2 * PAGE, &mut a) {
                Ok(id) => {
                    assert_eq!(id, mvid);
                    break;
                }
                Err(VmError::NoMemory) => {
                    assert_eq!(
                        (
                            snapshot(&mvm, &[mhome, mowner]),
                            mvm.object_reverse_entries(mobj.object).unwrap().to_vec(),
                        ),
                        before_mv,
                        "vm_move alloc failure #{nth} mutated source or reverse index"
                    );
                    assert_eq!(mvm.census(), Ok(()));
                    mv_fails += 1;
                }
                Err(other) => panic!("unexpected vm_move error: {other:?}"),
            }
        }
        assert!(
            mv_fails >= 1,
            "expected vm_move alloc failure sites, saw {mv_fails}"
        );
        let rev = mvm.object_reverse_entries(mobj.object).unwrap();
        assert_eq!(rev.len(), 1);
        assert_eq!((rev[0].start, rev[0].end), (mv_dst, mv_dst + 2 * PAGE));
        assert_eq!(mvm.census(), Ok(()));
    }

    let mv_obj = vm
        .vmo_create(home, 2, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    let mv_id = vm
        .vm_map(root, mv_obj, req(mv_src, 2, Perm::RW, owner), &mut alloc())
        .unwrap();
    assert_eq!(
        vm.vm_move(root, mv_src, root, mv_dst, 2 * PAGE, &mut alloc()),
        Ok(mv_id)
    );
    let rev = vm.object_reverse_entries(mv_obj.object).unwrap();
    assert_eq!(rev.len(), 1);
    assert_eq!((rev[0].start, rev[0].end), (mv_dst, mv_dst + 2 * PAGE));
    assert_eq!(vm.census(), Ok(()));

    // 3b. Same-L1-leaf non-overlapping move & overlapping 2 MiB-aligned/unaligned moves
    // must preserve shared leaf tables and pass full table/coverage census.
    let same_leaf_dst = mv_dst + 4 * PAGE;
    vm.vm_move(root, mv_dst, root, same_leaf_dst, 2 * PAGE, &mut alloc())
        .unwrap();
    assert_eq!(vm.census(), Ok(()));

    let span_2m = 512 * PAGE;
    let big_obj = vm
        .vmo_create(home, 512, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    let big_base = ROOT_SPAN + 0x2000_0000;
    vm.vm_map(
        root,
        big_obj,
        req(big_base, 512, Perm::RW, owner),
        &mut alloc(),
    )
    .unwrap();
    // Overlapping shift right: 2 MiB whole-slot -> unaligned!
    vm.vm_move(root, big_base, root, big_base + PAGE, span_2m, &mut alloc())
        .unwrap();
    assert_eq!(vm.census(), Ok(()));
    // Overlapping shift left: unaligned -> 2 MiB whole-slot!
    vm.vm_move(root, big_base + PAGE, root, big_base, span_2m, &mut alloc())
        .unwrap();
    assert_eq!(vm.census(), Ok(()));

    // 4. Seeded defect: PartialMultiRootCommit leaks slot 0 tables when slot 1 fails!
    // Home budget fits root + 3 tables (slot 0's L3/L2/L1), so slot 1 deterministically
    // fails inside `boundaries()` and the seeded defect skips `unsplit(s0)`!
    let mut bad = Vm::new();
    let bh = bad
        .region_open(AREA_BYTES + 4 * PAGE, &mut alloc())
        .unwrap();
    let bo = bad.region_open(1 << 20, &mut alloc()).unwrap();
    let (_, broot) = bad.space_create(bh, BASE, TWO_ROOTS, &mut alloc()).unwrap();
    let bobj = bad
        .vmo_create(bh, 4, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    bad.seed(Seed::PartialMultiRootCommit);
    assert_eq!(
        bad.vm_map(broot, bobj, req(cross_start, 2, Perm::R, bo), &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert!(
        matches!(bad.census(), Err(CensusFault::Table(_))),
        "seeded PartialMultiRootCommit must be caught by table census: {:?}",
        bad.census()
    );

    // 5. Large multi-root (>64 root slots) lock tracking must coalesce contiguous RootSlot
    // ranges without dropping slot >= 64 or ObjectReverse, preserving disjointness & inversion checks.
    {
        use fos_nucleus_vm::{LockViolation, ObjectId, SpaceId};
        let mut oracle = LockOracle::default();
        oracle.begin_op();
        let sp = SpaceId(7);
        for slot in 0..=64u16 {
            oracle.acquire(LockKind::RootSlot { space: sp, slot });
        }
        oracle.acquire(LockKind::ObjectReverse(ObjectId(9)));
        assert_eq!(oracle.violation(), None);
        assert!(oracle.is_holding(LockKind::RootSlot {
            space: sp,
            slot: 64
        }));
        assert!(oracle.is_holding(LockKind::ObjectReverse(ObjectId(9))));
        let snap65 = oracle.last_op_snapshot();
        assert!(!snap65.overflowed());
        assert!(snap65.contains(LockKind::RootSlot {
            space: sp,
            slot: 64
        }));
        // Acquiring a rank-1 lock while ObjectReverse is held past 64 slots MUST report Inversion.
        oracle.acquire(LockKind::RootSlot {
            space: sp,
            slot: 65,
        });
        assert!(matches!(
            oracle.violation(),
            Some(LockViolation::Inversion { .. })
        ));

        let mut probe_oracle = LockOracle::default();
        probe_oracle.begin_op();
        probe_oracle.acquire(LockKind::RootSlot {
            space: sp,
            slot: 64,
        });
        assert!(
            !snap65.root_slots_disjoint(&probe_oracle.last_op_snapshot()),
            "overlap at root slot 64 must not be dropped by 64-entry truncation"
        );
        probe_oracle.begin_op();
        probe_oracle.acquire(LockKind::RootSlot {
            space: sp,
            slot: 65,
        });
        assert!(snap65.root_slots_disjoint(&probe_oracle.last_op_snapshot()));

        // End-to-end 65-root-slot sparse mapping on 4 KiB granule (root slots 0..=64).
        let mut big_vm = Vm::new();
        let kh = big_vm.region_open(1 << 24, &mut alloc()).unwrap();
        let ko = big_vm.region_open(1 << 24, &mut alloc()).unwrap();
        let span65 = ROOT_SPAN * 65;
        let (ksp, kroot) = big_vm
            .space_create(kh, BASE, span65 + ROOT_SPAN, &mut alloc())
            .unwrap();
        let kobj = big_vm
            .vmo_create(
                kh,
                span65 / PAGE,
                ObjectKind::Anonymous,
                false,
                &mut alloc(),
            )
            .unwrap();
        big_vm
            .vm_map(
                kroot,
                kobj,
                MapRequest {
                    start: BASE,
                    len: span65,
                    offset: 0,
                    perm: Perm::R,
                    sharing: Sharing::Private,
                    region: ko,
                },
                &mut alloc(),
            )
            .unwrap();
        let map_snap = big_vm.last_lock_snapshot();
        assert!(!map_snap.overflowed());
        assert!(map_snap.contains(LockKind::RootSlot {
            space: ksp,
            slot: 64
        }));
        assert!(matches!(
            big_vm.fault(ksp, ROOT_SPAN * 64, Access::Read, &mut alloc()),
            Ok(Resolved::Mapped { .. })
        ));
        assert!(
            !map_snap.root_slots_disjoint(&big_vm.last_lock_snapshot()),
            "fault at root slot 64 must overlap the 65-slot map's lock snapshot"
        );
        assert_eq!(big_vm.lock_violation(), None);
        assert_eq!(big_vm.census(), Ok(()));
    }
}

/// `fos-5z37`: Reverse walks release `ObjectReverse` BEFORE acquiring any
/// `RootSlot` mapping lock, revalidate generations on same-address replacements,
/// and preserve replacements without lock inversion.
fn fos_5z37_reverse_walks_outside_mapping_locks_and_generation_revalidation() {
    use fos_nucleus_vm::{Access, LockViolation, Resolved, ReverseAction, ReverseStepOutcome};
    let mut w = world();
    let obj_a =
        w.vm.vmo_create(w.home, 4, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
    let obj_b =
        w.vm.vmo_create(w.home, 4, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
    let (space2, root2) =
        w.vm.space_create(w.home, BASE, BASE + 0x100_0000, &mut alloc())
            .unwrap();

    // Map obj_a in two spaces.
    let m1 =
        w.vm.vm_map(w.root, obj_a, req(BASE, 1, Perm::RW, w.owner), &mut alloc())
            .unwrap();
    let m2 =
        w.vm.vm_map(root2, obj_a, req(BASE, 1, Perm::RW, w.owner), &mut alloc())
            .unwrap();
    assert_eq!(w.vm.object_reverse_entries(obj_a.object).unwrap().len(), 2);
    assert_eq!(w.vm.census(), Ok(()));

    // Begin reverse walk on obj_a (releases ObjectReverse before returning).
    let mut walk = w.vm.reverse_walk_begin(obj_a.object, &mut alloc()).unwrap();
    assert_eq!(walk.remaining(), 2);

    // Race: unmap m1 at BASE in w.space and install a brand-new mapping of obj_b
    // at the EXACT SAME ADDRESS BASE before the walk reaches it!
    w.vm.vm_unmap(w.root, BASE, PAGE, &mut alloc()).unwrap();
    let replacement =
        w.vm.vm_map(w.root, obj_b, req(BASE, 1, Perm::RW, w.owner), &mut alloc())
            .unwrap();
    assert_ne!(w.vm.mapping(replacement).unwrap().generation, 0);

    // Step 1: snapshotted m1 is stale -> skipped, preserving `replacement` untouched!
    let step1 =
        w.vm.reverse_walk_step(&mut walk, ReverseAction::Unmap)
            .unwrap();
    assert_eq!(
        step1,
        ReverseStepOutcome::SkippedStale {
            mapping: m1,
            space: w.space,
            start: BASE,
        }
    );
    assert!(w.vm.mapping(replacement).is_some());
    assert_eq!(w.vm.mapping(replacement).unwrap().object, obj_b.object);

    // Step 2: snapshotted m2 in space2 is still valid -> unmapped cleanly!
    let step2 =
        w.vm.reverse_walk_step(&mut walk, ReverseAction::Unmap)
            .unwrap();
    assert_eq!(
        step2,
        ReverseStepOutcome::Applied {
            mapping: m2,
            space: space2,
            start: BASE,
        }
    );
    assert!(w.vm.mapping(m2).is_none());
    assert_eq!(
        w.vm.reverse_walk_step(&mut walk, ReverseAction::Unmap)
            .unwrap(),
        ReverseStepOutcome::Done
    );
    assert_eq!(w.vm.lock_violation(), None);
    assert_eq!(w.vm.census(), Ok(()));
    assert!(matches!(
        w.vm.fault(w.space, BASE, Access::Write, &mut alloc()),
        Ok(Resolved::Mapped { .. })
    ));

    // Seeded defect 1: ReverseWalkLockInversion holds ObjectReverse while acquiring RootSlot!
    let mut inv = world();
    let inv_obj = inv
        .vm
        .vmo_create(inv.home, 1, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    inv.vm
        .vm_map(
            inv.root,
            inv_obj,
            req(BASE, 1, Perm::R, inv.owner),
            &mut alloc(),
        )
        .unwrap();
    inv.vm.seed(Seed::ReverseWalkLockInversion);
    let mut inv_walk = inv
        .vm
        .reverse_walk_begin(inv_obj.object, &mut alloc())
        .unwrap();
    let _ = inv
        .vm
        .reverse_walk_step(&mut inv_walk, ReverseAction::InvalidateTranslations)
        .unwrap();
    assert!(
        matches!(
            inv.vm.census(),
            Err(CensusFault::LockOrder(LockViolation::Inversion { .. }))
        ),
        "seeded lock inversion must fail LockOrder oracle: {:?}",
        inv.vm.census()
    );

    // Seeded defect 2: SkipReverseGenerationCheck clobbers the same-address replacement!
    let mut bad = world();
    let ba = bad
        .vm
        .vmo_create(bad.home, 1, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    let bb = bad
        .vm
        .vmo_create(bad.home, 1, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    bad.vm
        .vm_map(
            bad.root,
            ba,
            req(BASE, 1, Perm::RW, bad.owner),
            &mut alloc(),
        )
        .unwrap();
    let mut bwalk = bad.vm.reverse_walk_begin(ba.object, &mut alloc()).unwrap();
    bad.vm.vm_unmap(bad.root, BASE, PAGE, &mut alloc()).unwrap();
    let brepl = bad
        .vm
        .vm_map(
            bad.root,
            bb,
            req(BASE, 1, Perm::RW, bad.owner),
            &mut alloc(),
        )
        .unwrap();
    bad.vm.seed(Seed::SkipReverseGenerationCheck);
    let clobbered = bad
        .vm
        .reverse_walk_step(&mut bwalk, ReverseAction::Unmap)
        .unwrap();
    assert_eq!(
        clobbered,
        ReverseStepOutcome::Applied {
            mapping: brepl,
            space: bad.space,
            start: BASE,
        }
    );
    assert!(bad.vm.mapping(brepl).is_none());

    // Fresh-eyes regression: a concurrent partial `vm_unmap` that trims a multi-page
    // mapping (keeping the same MappingId and generation) must NOT allow surviving
    // pages to escape ReverseAction::Unmap or ReverseAction::WriteProtect!
    let mut trim = world();
    let trim_obj = trim
        .vm
        .vmo_create(trim.home, 4, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    let trim_mid = trim
        .vm
        .vm_map(
            trim.root,
            trim_obj,
            req(BASE, 2, Perm::RW, trim.owner),
            &mut alloc(),
        )
        .unwrap();
    let mut trim_walk = trim
        .vm
        .reverse_walk_begin(trim_obj.object, &mut alloc())
        .unwrap();
    // Trim right half [BASE + PAGE, BASE + 2*PAGE), leaving [BASE, BASE + PAGE) live.
    trim.vm
        .vm_unmap(trim.root, BASE + PAGE, PAGE, &mut alloc())
        .unwrap();
    let trim_step = trim
        .vm
        .reverse_walk_step(&mut trim_walk, ReverseAction::WriteProtect)
        .unwrap();
    assert_eq!(
        trim_step,
        ReverseStepOutcome::Applied {
            mapping: trim_mid,
            space: trim.space,
            start: BASE,
        }
    );
    assert_eq!(trim.vm.mapping(trim_mid).unwrap().perm, Perm::R);
    // Trim left half on a second walk with ReverseAction::Unmap -> surviving page unmapped!
    let trim_mid2 = trim
        .vm
        .vm_map(
            trim.root,
            trim_obj,
            req(BASE + 4 * PAGE, 2, Perm::RW, trim.owner),
            &mut alloc(),
        )
        .unwrap();
    let mut trim_walk2 = trim
        .vm
        .reverse_walk_begin(trim_obj.object, &mut alloc())
        .unwrap();
    trim.vm
        .vm_unmap(trim.root, BASE + 4 * PAGE, PAGE, &mut alloc())
        .unwrap();
    let mut unmapped_mid2 = false;
    loop {
        match trim
            .vm
            .reverse_walk_step(&mut trim_walk2, ReverseAction::Unmap)
            .unwrap()
        {
            ReverseStepOutcome::Applied { mapping, start, .. } if mapping == trim_mid2 => {
                assert_eq!(start, BASE + 5 * PAGE);
                unmapped_mid2 = true;
            }
            ReverseStepOutcome::Done => break,
            _ => {}
        }
    }
    assert!(unmapped_mid2);
    assert!(trim.vm.mapping(trim_mid2).is_none());
    assert_eq!(trim.vm.census(), Ok(()));

    // Regression (Finding 3): middle-split `vm_unmap` during an in-flight reverse walk
    // must NOT let the surviving right half escape `WriteProtect` or `Unmap`!
    {
        let mut spl = world();
        let spl_obj = spl
            .vm
            .vmo_create(spl.home, 6, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
        let spl_m = spl
            .vm
            .vm_map(
                spl.root,
                spl_obj,
                req(BASE, 3, Perm::RW, spl.owner),
                &mut alloc(),
            )
            .unwrap();
        assert!(matches!(
            spl.vm.fault_on_cpu(
                0,
                spl.space,
                BASE + 2 * PAGE,
                fos_nucleus_vm::Access::Write,
                &mut alloc()
            ),
            Ok(fos_nucleus_vm::Resolved::Mapped { .. })
        ));
        let mut walk_wp = spl
            .vm
            .reverse_walk_begin(spl_obj.object, &mut alloc())
            .unwrap();
        // Middle-split [BASE, BASE + 3*PAGE) -> left [BASE, BASE+PAGE) + right [BASE+2*PAGE, BASE+3*PAGE).
        spl.vm
            .vm_unmap(spl.root, BASE + PAGE, PAGE, &mut alloc())
            .unwrap();
        assert_eq!(
            spl.vm.object_reverse_entries(spl_obj.object).unwrap().len(),
            2
        );
        let step_wp = spl
            .vm
            .reverse_walk_step(&mut walk_wp, ReverseAction::WriteProtect)
            .unwrap();
        assert!(matches!(step_wp, ReverseStepOutcome::Applied { mapping, .. } if mapping == spl_m));
        assert_eq!(
            spl.vm
                .reverse_walk_step(&mut walk_wp, ReverseAction::WriteProtect)
                .unwrap(),
            ReverseStepOutcome::Done
        );
        // BOTH surviving halves must now be `Perm::R` and right-half translation invalidated!
        for rev in spl.vm.object_reverse_entries(spl_obj.object).unwrap() {
            assert_eq!(spl.vm.mapping(rev.mapping).unwrap().perm, Perm::R);
        }
        assert_eq!(spl.vm.translation(spl.space, BASE + 2 * PAGE), None);
        assert_eq!(spl.vm.census(), Ok(()));

        // Second middle-split walk with `ReverseAction::Unmap` must unmap BOTH halves!
        spl.vm
            .vm_map(
                spl.root,
                spl_obj,
                req(BASE + 4 * PAGE, 3, Perm::RW, spl.owner),
                &mut alloc(),
            )
            .unwrap();
        let mut walk_u = spl
            .vm
            .reverse_walk_begin(spl_obj.object, &mut alloc())
            .unwrap();
        spl.vm
            .vm_unmap(spl.root, BASE + 5 * PAGE, PAGE, &mut alloc())
            .unwrap();
        loop {
            if spl
                .vm
                .reverse_walk_step(&mut walk_u, ReverseAction::Unmap)
                .unwrap()
                == ReverseStepOutcome::Done
            {
                break;
            }
        }
        assert!(
            spl.vm
                .object_reverse_entries(spl_obj.object)
                .unwrap()
                .is_empty(),
            "middle-split right half must not escape ReverseAction::Unmap"
        );
        assert_eq!(spl.vm.census(), Ok(()));
    }
}

/// `fos-bjud`: Separate execute publication from mapping permission.
/// Delaying instruction sync blocks execution on the unsynchronized CPU until
/// the exact generation publishes on that CPU; parked CPUs require re-entry
/// barriers and PTE changes invalidate stale sync proofs.
fn fos_bjud_separate_execute_publication_from_mapping_permission() {
    use fos_nucleus_vm::{Access, FaultEvent, Resolved};
    let mut w = world();
    let code = w.vm.vmo_seal(w.anon, true, &mut alloc()).unwrap();
    w.vm.vm_map(w.root, code, req(BASE, 1, Perm::RX, w.owner), &mut alloc())
        .unwrap();

    // 1. Delay instruction synchronization after PTE install: CPU 0 MUST be blocked!
    let blocked0 =
        w.vm.fault_on_cpu(0, w.space, BASE, Access::Execute, &mut alloc())
            .unwrap();
    let required_gen = match blocked0 {
        Resolved::Event(FaultEvent::ExecNotPublished { required_gen }) => required_gen,
        other => panic!("expected ExecNotPublished on unsynced CPU 0, got {other:?}"),
    };
    assert!(required_gen > 0);
    assert_eq!(w.vm.cpu_synced_exec_gen(0, w.space, BASE), None);

    // 2. Local sync on CPU 0 certifies ONLY CPU 0, NEVER CPU 1!
    let synced_gen =
        w.vm.sync_icache_for_exec(w.space, BASE, 0, &mut alloc())
            .unwrap();
    assert_eq!(synced_gen, required_gen);
    assert!(matches!(
        w.vm.fault_on_cpu(0, w.space, BASE, Access::Execute, &mut alloc()),
        Ok(Resolved::Mapped { .. })
    ));
    assert_eq!(
        w.vm.fault_on_cpu(1, w.space, BASE, Access::Execute, &mut alloc()),
        Ok(Resolved::Event(FaultEvent::ExecNotPublished {
            required_gen
        }))
    );

    // 3. Sync CPU 1 -> CPU 1 can now execute; park CPU 1 -> excluded until re-entry + re-sync!
    w.vm.sync_icache_for_exec(w.space, BASE, 1, &mut alloc())
        .unwrap();
    assert!(matches!(
        w.vm.fault_on_cpu(1, w.space, BASE, Access::Execute, &mut alloc()),
        Ok(Resolved::Mapped { .. })
    ));
    w.vm.cpu_park(1, &mut alloc()).unwrap();
    assert_eq!(
        w.vm.sync_icache_for_exec(w.space, BASE, 1, &mut alloc()),
        Err(VmError::Busy)
    );
    w.vm.cpu_reenter(1);
    assert_eq!(
        w.vm.fault_on_cpu(1, w.space, BASE, Access::Execute, &mut alloc()),
        Ok(Resolved::Event(FaultEvent::ExecNotPublished {
            required_gen
        }))
    );
    w.vm.sync_icache_for_exec(w.space, BASE, 1, &mut alloc())
        .unwrap();
    assert!(matches!(
        w.vm.fault_on_cpu(1, w.space, BASE, Access::Execute, &mut alloc()),
        Ok(Resolved::Mapped { .. })
    ));

    // 4. PTE change (protect R -> RX) advances exec_gen and invalidates both CPUs!
    w.vm.vm_protect(w.root, BASE, PAGE, Perm::R, &mut alloc())
        .unwrap();
    w.vm.vm_protect(w.root, BASE, PAGE, Perm::RX, &mut alloc())
        .unwrap();
    let post_change =
        w.vm.fault_on_cpu(0, w.space, BASE, Access::Execute, &mut alloc())
            .unwrap();
    let new_gen = match post_change {
        Resolved::Event(FaultEvent::ExecNotPublished { required_gen: g }) => g,
        other => panic!("expected new ExecNotPublished after PTE change, got {other:?}"),
    };
    assert!(new_gen > required_gen);
    assert_eq!(w.vm.census(), Ok(()));

    // 4a. Pinned sealed executable frames MUST refuse external DMA writes (`DEC-25` /
    // `FOS-INV-11`) while still permitting read-only pin + execute publication.
    {
        let pinned_code =
            w.vm.vmo_pin(
                w.home,
                1,
                ObjectKind::Sealed,
                0x9000_0000,
                true,
                &mut alloc(),
            )
            .unwrap();
        let pin_va = BASE + 16 * PAGE;
        w.vm.vm_map(
            w.root,
            pinned_code,
            req(pin_va, 1, Perm::RX, w.owner),
            &mut alloc(),
        )
        .unwrap();
        let pin_frame = w.vm.frame_pin(pinned_code.object, 0, &mut alloc()).unwrap();
        assert_eq!(w.vm.external_writer_begin(pin_frame), Err(VmError::Rule));
        // Regression (Finding 4): `write_frame_content` must also refuse `Sealed`/`Perm::RX` frames!
        assert_eq!(
            w.vm.write_frame_content(pin_frame, 0xBAD_C0DE),
            Err(VmError::Rule)
        );
        assert!(
            w.vm.sync_icache_for_exec(w.space, pin_va, 0, &mut alloc())
                .is_ok()
        );
        let Ok(Resolved::Mapped {
            frame: sealed_exec_frame,
            ..
        }) =
            w.vm.fault_on_cpu(0, w.space, pin_va, Access::Execute, &mut alloc())
        else {
            panic!("expected execute fault on synced pinned sealed code");
        };
        assert_eq!(
            w.vm.write_frame_content(sealed_exec_frame, 0xBAD_C0DE),
            Err(VmError::Rule)
        );
        assert_eq!(w.vm.census(), Ok(()));
        w.vm.frame_unpin(pin_frame).unwrap();
    }

    // 4b. Non-canonical / out-of-range addresses fail closed (no OOB panic) on both granules.
    for bad_addr in [fos_nucleus_vm::USER_END, 1u64 << 48, u64::MAX] {
        assert_eq!(
            w.vm.sync_icache_for_exec(w.space, bad_addr, 0, &mut alloc()),
            Err(VmError::Stale)
        );
    }

    // 4c. Splitting an RX mapping via vm_unmap invalidates stale exec_pub proofs on the
    // newly-minted right half (`right_gen != m.generation`) and keeps `census()` clean.
    let split_base = BASE + 4 * PAGE;
    w.vm.vm_map(
        w.root,
        code,
        req(split_base, 3, Perm::RX, w.owner),
        &mut alloc(),
    )
    .unwrap();
    let left_page = split_base;
    let mid_page = split_base + PAGE;
    let right_page = split_base + 2 * PAGE;
    w.vm.sync_icache_for_exec(w.space, left_page, 0, &mut alloc())
        .unwrap();
    let pre_split_right_gen =
        w.vm.sync_icache_for_exec(w.space, right_page, 0, &mut alloc())
            .unwrap();
    assert!(matches!(
        w.vm.fault_on_cpu(0, w.space, right_page, Access::Execute, &mut alloc()),
        Ok(Resolved::Mapped { .. })
    ));
    w.vm.vm_unmap(w.root, mid_page, PAGE, &mut alloc()).unwrap();
    assert_eq!(w.vm.census(), Ok(()));
    assert!(w.vm.cpu_synced_exec_gen(0, w.space, left_page).is_some());
    assert_eq!(w.vm.cpu_synced_exec_gen(0, w.space, right_page), None);
    let post_split =
        w.vm.fault_on_cpu(0, w.space, right_page, Access::Execute, &mut alloc())
            .unwrap();
    match post_split {
        Resolved::Event(FaultEvent::ExecNotPublished { required_gen: g }) => {
            assert!(g > pre_split_right_gen);
        }
        other => panic!("expected ExecNotPublished on split right half, got {other:?}"),
    }
    assert_eq!(w.vm.census(), Ok(()));

    // 4d. Cross-root split via vm_unmap acquires every root slot up to `m.end` (including
    // root slot 1 when unmapping inside root slot 0) and refuses non-canonical 16K sync_icache.
    {
        use fos_nucleus_vm::{Granule, LockKind, PAGE_16K, slot_span_for};
        let root_span = slot_span_for(Granule::K16, Granule::K16.levels());
        let mut xvm = Vm::new();
        let xhome = xvm.region_open(1 << 24, &mut alloc()).unwrap();
        let xowner = xvm.region_open(1 << 20, &mut alloc()).unwrap();
        let (xspace, xroot) = xvm
            .space_create_with_granule(xhome, PAGE_16K, root_span * 2, Granule::K16, &mut alloc())
            .unwrap();
        assert_eq!(
            xvm.sync_icache_for_exec(xspace, fos_nucleus_vm::USER_END, 0, &mut alloc()),
            Err(VmError::Stale)
        );
        let xanon = xvm
            .vmo_create_granule(
                xhome,
                4,
                ObjectKind::Anonymous,
                false,
                Granule::K16,
                &mut alloc(),
            )
            .unwrap();
        let xstart = root_span - 2 * PAGE_16K;
        xvm.vm_map(
            xroot,
            xanon,
            MapRequest {
                start: xstart,
                len: 3 * PAGE_16K,
                offset: 0,
                perm: Perm::RW,
                sharing: Sharing::Private,
                region: xowner,
            },
            &mut alloc(),
        )
        .unwrap();
        xvm.vm_unmap(xroot, root_span - PAGE_16K, PAGE_16K, &mut alloc())
            .unwrap();
        let (locks, len) = xvm.last_lock_set();
        assert_eq!(
            &locks[..len],
            &[
                Some(LockKind::RootSlot {
                    space: xspace,
                    slot: 0
                }),
                Some(LockKind::RootSlot {
                    space: xspace,
                    slot: 1
                }),
                Some(LockKind::ObjectReverse(xanon.object)),
            ]
        );
        assert_eq!(xvm.census(), Ok(()));

        // Regression (Finding 5): cross-root left-trim (unmapping inside slot 0) AND
        // cross-root split inside slot 1 must BOTH lock slots 0 and 1!
        let mut xvm2 = Vm::new();
        let xh2 = xvm2.region_open(1 << 24, &mut alloc()).unwrap();
        let xo2 = xvm2.region_open(1 << 20, &mut alloc()).unwrap();
        let (xs2, xr2) = xvm2
            .space_create_with_granule(xh2, PAGE_16K, root_span * 2, Granule::K16, &mut alloc())
            .unwrap();
        let xa2 = xvm2
            .vmo_create_granule(
                xh2,
                6,
                ObjectKind::Anonymous,
                false,
                Granule::K16,
                &mut alloc(),
            )
            .unwrap();
        // Left-trim test: mapping spans [root_span - PAGE_16K, root_span + 2*PAGE_16K).
        xvm2.vm_map(
            xr2,
            xa2,
            MapRequest {
                start: root_span - PAGE_16K,
                len: 3 * PAGE_16K,
                offset: 0,
                perm: Perm::RW,
                sharing: Sharing::Private,
                region: xo2,
            },
            &mut alloc(),
        )
        .unwrap();
        xvm2.vm_unmap(xr2, root_span - PAGE_16K, PAGE_16K, &mut alloc())
            .unwrap();
        let left_trim_snap = xvm2.last_lock_snapshot();
        xvm2.fault(xs2, root_span, Access::Read, &mut alloc())
            .unwrap();
        let slot1_fault_snap = xvm2.last_lock_snapshot();
        assert!(
            !left_trim_snap.root_slots_disjoint(&slot1_fault_snap),
            "cross-root left-trim mutating slot-1 mapping must lock slot 1"
        );
        // Clean up and test split-in-slot-1 on [root_span - PAGE_16K, root_span + 2*PAGE_16K).
        xvm2.vm_unmap(xr2, root_span, 2 * PAGE_16K, &mut alloc())
            .unwrap();
        xvm2.vm_map(
            xr2,
            xa2,
            MapRequest {
                start: root_span - PAGE_16K,
                len: 3 * PAGE_16K,
                offset: 0,
                perm: Perm::RW,
                sharing: Sharing::Private,
                region: xo2,
            },
            &mut alloc(),
        )
        .unwrap();
        xvm2.vm_unmap(xr2, root_span, PAGE_16K, &mut alloc())
            .unwrap();
        let split_slot1_snap = xvm2.last_lock_snapshot();
        xvm2.fault(xs2, root_span - PAGE_16K, Access::Read, &mut alloc())
            .unwrap();
        let slot0_fault_snap = xvm2.last_lock_snapshot();
        assert!(
            !split_slot1_snap.root_slots_disjoint(&slot0_fault_snap),
            "cross-root split in slot 1 mutating slot-0 left half must lock slot 0"
        );
        assert_eq!(xvm2.census(), Ok(()));
    }

    // 4e. OOM inside `record_exec_pte_install` must not leak `next_exec_gen` or partial state.
    {
        let mut oom_vm = Vm::new();
        let ohome = oom_vm.region_open(1 << 20, &mut alloc()).unwrap();
        let oowner = oom_vm.region_open(1 << 20, &mut alloc()).unwrap();
        let (ospace, oroot) = oom_vm.space_create(ohome, BASE, TOP, &mut alloc()).unwrap();
        let oanon = oom_vm
            .vmo_create(ohome, 1, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
        let osealed = oom_vm.vmo_seal(oanon, true, &mut alloc()).unwrap();
        oom_vm
            .vm_map(oroot, osealed, req(BASE, 1, Perm::RX, oowner), &mut alloc())
            .unwrap();
        // Pre-populate leaf table, backing frame, and translation via a read fault so the
        // first allocation in the subsequent execute fault is `exec_pub.try_insert`.
        assert!(matches!(
            oom_vm.fault_on_cpu(0, ospace, BASE, Access::Read, &mut alloc()),
            Ok(Resolved::Mapped { .. })
        ));
        let mut fail_first = AllocBudget::fail_on(1);
        assert_eq!(
            oom_vm.fault_on_cpu(0, ospace, BASE, Access::Execute, &mut fail_first),
            Err(VmError::NoMemory)
        );
        assert!(oom_vm.exec_pub_state(ospace, BASE).is_none());
        assert_eq!(oom_vm.census(), Ok(()));
        // Next successful execute fault must receive exec_gen == 1 (no leaked increment).
        assert_eq!(
            oom_vm.fault_on_cpu(0, ospace, BASE, Access::Execute, &mut alloc()),
            Ok(Resolved::Event(FaultEvent::ExecNotPublished {
                required_gen: 1
            }))
        );
        assert_eq!(oom_vm.census(), Ok(()));
    }

    // 5. Seeded defect: SkipExecSyncCheck permits execution on unsynchronized CPU 2!
    w.vm.seed(Seed::SkipExecSyncCheck);
    assert!(matches!(
        w.vm.fault_on_cpu(2, w.space, BASE, Access::Execute, &mut alloc()),
        Ok(Resolved::Mapped { .. })
    ));
}

/// `fos-urkl`: Cloning pinned private frames under active external writes
/// returns `BUSY` until stabilized; once stabilized, clones eagerly into a
/// private copy while the parent keeps its pinned device frame. Also verifies
/// `WIPE_ON_CLONE`, `Sharing::Shared` preservation, and monotone `NO_DUMP`.
fn fos_urkl_clone_pinned_and_unpinned_memory_safely() {
    use fos_nucleus_vm::{Access, Resolved};
    let mut w = world();
    let child_home = w.vm.region_open(1 << 20, &mut alloc()).unwrap();

    // 1. Pin a shared zero anonymous page (no_dump=true) -> materializes private zeroed frame!
    let secret_obj =
        w.vm.vmo_create(w.home, 2, ObjectKind::Anonymous, true, &mut alloc())
            .unwrap();
    let wipe_obj =
        w.vm.vmo_create(w.home, 1, ObjectKind::Anonymous, true, &mut alloc())
            .unwrap();
    let shared_obj =
        w.vm.vmo_create(w.home, 1, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();

    let pinned_frame = w.vm.frame_pin(secret_obj.object, 0, &mut alloc()).unwrap();
    assert_eq!(w.vm.frame_meta(pinned_frame).unwrap().pin_count, 1);
    assert!(w.vm.frame_meta(pinned_frame).unwrap().no_dump);
    w.vm.write_frame_content(pinned_frame, 0x1111).unwrap();

    // Sealing a pinned object must fail with Busy (`Plan §9.3`).
    assert_eq!(
        w.vm.vmo_seal(secret_obj, false, &mut alloc()),
        Err(VmError::Busy)
    );

    w.vm.vm_map(
        w.root,
        secret_obj,
        req(BASE, 2, Perm::RW, w.owner),
        &mut alloc(),
    )
    .unwrap();
    w.vm.vm_map_wipe_on_clone(
        w.root,
        wipe_obj,
        req(BASE + 4 * PAGE, 1, Perm::RW, w.owner),
        &mut alloc(),
    )
    .unwrap();
    w.vm.vm_map(
        w.root,
        shared_obj,
        MapRequest {
            sharing: Sharing::Shared,
            ..req(BASE + 8 * PAGE, 1, Perm::RW, w.owner)
        },
        &mut alloc(),
    )
    .unwrap();
    // Commit secret data in wipe_obj and shared_obj.
    let Ok(Resolved::Mapped {
        frame: wipe_frame, ..
    }) =
        w.vm.fault(w.space, BASE + 4 * PAGE, Access::Write, &mut alloc())
    else {
        panic!("expected wipe_obj commit");
    };
    w.vm.write_frame_content(wipe_frame, 0xDEAD_BEEF).unwrap();
    let Ok(Resolved::Mapped {
        frame: sh_frame, ..
    }) =
        w.vm.fault(w.space, BASE + 8 * PAGE, Access::Write, &mut alloc())
    else {
        panic!("expected shared_obj commit");
    };
    w.vm.write_frame_content(sh_frame, 0x5555).unwrap();

    // 2. Start an external DMA write on the pinned private frame -> vmo_clone & as_clone MUST return BUSY!
    w.vm.external_writer_begin(pinned_frame).unwrap();
    let before = snapshot(&w.vm, &[w.home, w.owner, child_home]);
    assert_eq!(
        w.vm.vmo_clone(secret_obj, child_home, &mut alloc()),
        Err(VmError::Busy)
    );
    assert_eq!(
        w.vm.as_clone(w.space, child_home, &mut alloc()),
        Err(VmError::Busy)
    );
    assert_eq!(snapshot(&w.vm, &[w.home, w.owner, child_home]), before);
    assert_eq!(w.vm.census(), Ok(()));

    // 3. Stabilize external write (delivers 0x2222) -> as_clone succeeds with eager private copy!
    w.vm.external_writer_drain(pinned_frame, Some(0x2222))
        .unwrap();
    let (child_space, _) = w.vm.as_clone(w.space, child_home, &mut alloc()).unwrap();
    assert_eq!(w.vm.census(), Ok(()));

    // Parent kept its EXACT pinned frame; child received a distinct private copy with 0x2222 & no_dump!
    assert_eq!(
        w.vm.committed_frame(secret_obj.object, 0),
        Some(pinned_frame)
    );
    let Ok(Resolved::Mapped {
        frame: child_priv, ..
    }) = w.vm.fault(child_space, BASE, Access::Read, &mut alloc())
    else {
        panic!("expected child pinned-copy read");
    };
    assert_ne!(child_priv, pinned_frame);
    assert_eq!(w.vm.frame_content(child_priv), Some(0x2222));
    assert!(w.vm.frame_meta(child_priv).unwrap().no_dump);

    // Later external DMA write to parent's pinned frame reaches parent ONLY, never child!
    w.vm.external_writer_begin(pinned_frame).unwrap();
    w.vm.external_writer_drain(pinned_frame, Some(0x3333))
        .unwrap();
    assert_eq!(w.vm.frame_content(pinned_frame), Some(0x3333));
    assert_eq!(w.vm.frame_content(child_priv), Some(0x2222));

    // WIPE_ON_CLONE mapping in child starts zeroed (0 != 0xDEAD_BEEF) and preserves no_dump!
    let Ok(Resolved::Mapped {
        frame: child_wipe, ..
    }) =
        w.vm.fault(child_space, BASE + 4 * PAGE, Access::Read, &mut alloc())
    else {
        panic!("expected child wipe_on_clone read");
    };
    assert_ne!(child_wipe, wipe_frame);
    assert_eq!(w.vm.frame_content(child_wipe), Some(0));
    assert!(w.vm.frame_meta(child_wipe).unwrap().no_dump);

    // Sharing::Shared mapping stays shared with the exact same frame!
    let Ok(Resolved::Mapped {
        frame: child_sh, ..
    }) =
        w.vm.fault(child_space, BASE + 8 * PAGE, Access::Read, &mut alloc())
    else {
        panic!("expected child shared read");
    };
    assert_eq!(child_sh, sh_frame);
    assert_eq!(w.vm.census(), Ok(()));

    // 4. Seeded defect A: AllowUnstabilizedPinnedClone accepts clone during external write!
    w.vm.external_writer_begin(pinned_frame).unwrap();
    w.vm.seed(Seed::AllowUnstabilizedPinnedClone);
    assert!(w.vm.vmo_clone(secret_obj, child_home, &mut alloc()).is_ok());
    w.vm.clear_seed();
    w.vm.external_writer_drain(pinned_frame, None).unwrap();

    // 5. Seeded defect B: RedirectParentPinnedFrame steals parent's pinned device frame!
    w.vm.seed(Seed::RedirectParentPinnedFrame);
    let _ =
        w.vm.vmo_clone(secret_obj, child_home, &mut alloc())
            .unwrap();
    assert_ne!(
        w.vm.committed_frame(secret_obj.object, 0),
        Some(pinned_frame),
        "seeded RedirectParentPinnedFrame must visibly redirect parent away from pinned frame"
    );

    // Fresh-eyes regressions:
    // 1. Cloning a pinned Sealed object must not charge anonymous frame budget to child_home.
    // 2. begin_cow_freeze must refuse FrameId::Physical backing with VmError::Rule.
    let mut reg = world();
    let sealed = reg.vm.vmo_seal(reg.anon, false, &mut alloc()).unwrap();
    let _sealed_frame = reg.vm.frame_pin(sealed.object, 0, &mut alloc()).unwrap();
    let zero_budget_region = reg.vm.region_open(0, &mut alloc()).unwrap();
    let cloned_sealed = reg
        .vm
        .vmo_clone(sealed, zero_budget_region, &mut alloc())
        .unwrap();
    assert_eq!(reg.vm.region_charged(zero_budget_region), Some(0));
    let cloned_frame = reg.vm.committed_frame(cloned_sealed.object, 0).unwrap();
    assert_eq!(reg.vm.frame_meta(cloned_frame).unwrap().payer, None);
    let phys_obj = reg
        .vm
        .vmo_pin(
            reg.home,
            1,
            ObjectKind::Physical,
            0x20_0000,
            false,
            &mut alloc(),
        )
        .unwrap();
    let phys_frame = reg.vm.frame_pin(phys_obj.object, 0, &mut alloc()).unwrap();
    assert_eq!(reg.vm.begin_cow_freeze(phys_frame), Err(VmError::Rule));
    assert_eq!(reg.vm.census(), Ok(()));
}

/// `fos-molk`: Delay writer shootdown during COW, park competing faults,
/// capture CPU 1's late store in the frozen image, reject stale-generation ACKs,
/// and prove CPU 2's COW successor receives the late store while the frozen
/// parent preserves it.
fn fos_molk_delay_writer_shootdown_through_cow_and_frame_freeze() {
    use fos_nucleus_vm::{Access, FrameEpoch, Resolved};
    let mut w = world();
    let child_home = w.vm.region_open(1 << 20, &mut alloc()).unwrap();
    w.vm.vm_map(
        w.root,
        w.anon,
        req(BASE, 1, Perm::RW, w.owner),
        &mut alloc(),
    )
    .unwrap();

    // CPU 1 faults writable and writes initial value 0xAAAA.
    let Ok(Resolved::Mapped {
        frame: orig,
        committed: true,
    }) =
        w.vm.fault_on_cpu(1, w.space, BASE, Access::Write, &mut alloc())
    else {
        panic!("expected CPU 1 writable fault");
    };
    w.vm.write_frame_content(orig, 0xAAAA).unwrap();

    // Clone parent -> unpinned frame enters FrameEpoch::Freezing waiting on CPU 1 shootdown ACK!
    let (child_space, _) = w.vm.as_clone(w.space, child_home, &mut alloc()).unwrap();
    let freeze_gen = match w.vm.frame_meta(orig).unwrap().epoch {
        FrameEpoch::Freezing {
            generation,
            pending_len: 1,
            enumeration_sealed: true,
            ..
        } => generation,
        other => panic!("expected Freezing with 1 pending CPU, got {other:?}"),
    };

    // Competing COW write fault on CPU 2 MUST park rather than copying an unstable frame!
    let parked =
        w.vm.fault_on_cpu(2, child_space, BASE, Access::Write, &mut alloc())
            .unwrap();
    assert_eq!(
        parked,
        Resolved::Parked {
            frame: orig,
            freeze_gen,
        }
    );

    // A read fault on a writable (`Perm::RW`) COW mapping while the shared frame is
    // `Freezing` MUST downgrade the hardware translation to `Perm::R` (never `Perm::RW`),
    // so the reader cannot silently mutate the freezing frame!
    assert!(matches!(
        w.vm.fault_on_cpu(2, child_space, BASE, Access::Read, &mut alloc()),
        Ok(Resolved::Mapped {
            frame,
            committed: false
        }) if frame == orig
    ));
    assert_eq!(
        w.vm.translation(child_space, BASE),
        Some(Translation {
            frame: orig,
            perm: Perm::R,
        })
    );
    assert_eq!(w.vm.census(), Ok(()));

    // Stale-generation ACK MUST be refused!
    assert_eq!(
        w.vm.ack_shootdown(orig, 1, freeze_gen + 7),
        Err(VmError::Stale)
    );

    // CPU 1 performs a late store (0xBBBB) through its stale writable TLB BEFORE ACKing!
    assert_eq!(
        w.vm.late_store_via_stale_tlb(1, w.space, BASE, 0xBBBB),
        Ok(orig)
    );
    // Still parked before ACK!
    assert_eq!(
        w.vm.fault_on_cpu(2, child_space, BASE, Access::Write, &mut alloc())
            .unwrap(),
        Resolved::Parked {
            frame: orig,
            freeze_gen,
        }
    );

    // CPU 1 sends its matching-generation ACK -> frame seals as Frozen with 0xBBBB!
    assert_eq!(w.vm.ack_shootdown(orig, 1, freeze_gen), Ok(true));
    assert_eq!(
        w.vm.frame_meta(orig).unwrap().epoch,
        FrameEpoch::Frozen {
            generation: freeze_gen,
            frozen_content: 0xBBBB,
        }
    );
    // Late store AFTER ACK must be refused!
    assert_eq!(
        w.vm.late_store_via_stale_tlb(1, w.space, BASE, 0xFFFF),
        Err(VmError::Stale)
    );

    // A read fault on a writable (`Perm::RW`) mapping backed by a `Frozen` COW frame MUST
    // install a read-only (`Perm::R`) hardware translation rather than `Perm::RW`!
    assert!(matches!(
        w.vm.fault_on_cpu(1, w.space, BASE, Access::Read, &mut alloc()),
        Ok(Resolved::Mapped {
            frame,
            committed: false
        }) if frame == orig
    ));
    assert_eq!(
        w.vm.translation(w.space, BASE),
        Some(Translation {
            frame: orig,
            perm: Perm::R,
        })
    );
    assert_eq!(w.vm.census(), Ok(()));

    // Now CPU 2 wakes, retries COW write fault -> successor frame starts with 0xBBBB (late store)!
    let Ok(Resolved::Mapped {
        frame: child_frame,
        committed: true,
    }) =
        w.vm.fault_on_cpu(2, child_space, BASE, Access::Write, &mut alloc())
    else {
        panic!("expected CPU 2 COW break after freeze");
    };
    assert_ne!(child_frame, orig);
    assert_eq!(w.vm.frame_content(child_frame), Some(0xBBBB));
    assert_eq!(
        w.vm.frame_meta(child_frame).unwrap().epoch,
        FrameEpoch::Mutable {
            generation: freeze_gen + 1,
        }
    );
    // CPU 2 writes 0xCCCC to its private successor -> frozen parent still holds 0xBBBB!
    w.vm.write_frame_content(child_frame, 0xCCCC).unwrap();
    assert_eq!(w.vm.frame_content(orig), Some(0xBBBB));
    assert_eq!(w.vm.frame_content(child_frame), Some(0xCCCC));
    assert_eq!(w.vm.census(), Ok(()));

    // Parent also breaks COW -> old frozen `orig` has zero remaining references and is
    // reclaimed + refunded immediately with zero frame leak!
    let home_before_parent_cow = w.vm.region_charged(w.home).unwrap();
    let Ok(Resolved::Mapped {
        frame: parent_new,
        committed: true,
    }) =
        w.vm.fault_on_cpu(1, w.space, BASE, Access::Write, &mut alloc())
    else {
        panic!("expected parent COW break");
    };
    assert_ne!(parent_new, orig);
    assert_ne!(parent_new, child_frame);
    assert_eq!(w.vm.frame_content(parent_new), Some(0xBBBB));
    assert_eq!(
        w.vm.frame_meta(orig),
        None,
        "unreferenced frozen frame must be reclaimed"
    );
    assert_eq!(w.vm.region_charged(w.home), Some(home_before_parent_cow));
    assert_eq!(
        w.vm.translation(w.space, BASE),
        Some(Translation {
            frame: parent_new,
            perm: Perm::RW,
        })
    );
    assert_eq!(w.vm.census(), Ok(()));

    // Seeded defect: SkipFreezeFence lets CPU 2 copy BEFORE CPU 1's late store lands,
    // losing 0xBBBB and leaving child with stale 0xAAAA!
    let mut bad = world();
    let bh = bad.vm.region_open(1 << 20, &mut alloc()).unwrap();
    bad.vm
        .vm_map(
            bad.root,
            bad.anon,
            req(BASE, 1, Perm::RW, bad.owner),
            &mut alloc(),
        )
        .unwrap();
    let Ok(Resolved::Mapped { frame: borig, .. }) =
        bad.vm
            .fault_on_cpu(1, bad.space, BASE, Access::Write, &mut alloc())
    else {
        panic!("expected seeded CPU 1 fault");
    };
    bad.vm.write_frame_content(borig, 0xAAAA).unwrap();
    let (bchild, _) = bad.vm.as_clone(bad.space, bh, &mut alloc()).unwrap();
    bad.vm.seed(Seed::SkipFreezeFence);
    let Ok(Resolved::Mapped {
        frame: early_copy, ..
    }) = bad
        .vm
        .fault_on_cpu(2, bchild, BASE, Access::Write, &mut alloc())
    else {
        panic!("seeded SkipFreezeFence should bypass parking");
    };
    bad.vm
        .late_store_via_stale_tlb(1, bad.space, BASE, 0xBBBB)
        .unwrap();
    assert_eq!(bad.vm.frame_content(early_copy), Some(0xAAAA));
    assert_ne!(
        bad.vm.frame_content(early_copy),
        bad.vm.frame_content(borig)
    );

    // Regression (Finding 1): unmapping a Freezing parent mapping BEFORE CPU 1's
    // `ack_shootdown` retires CPU 1's TLB from `pending_cpus` and promotes the frame
    // to `Frozen` instead of permanently stranding child COW faults in `Parked`!
    {
        let mut unm = world();
        let uh = unm.vm.region_open(1 << 20, &mut alloc()).unwrap();
        unm.vm
            .vm_map(
                unm.root,
                unm.anon,
                req(BASE, 1, Perm::RW, unm.owner),
                &mut alloc(),
            )
            .unwrap();
        let Ok(Resolved::Mapped { frame: uf0, .. }) =
            unm.vm
                .fault_on_cpu(1, unm.space, BASE, Access::Write, &mut alloc())
        else {
            panic!("expected CPU 1 write fault");
        };
        unm.vm.write_frame_content(uf0, 0x1234).unwrap();
        let (uchild, _) = unm.vm.as_clone(unm.space, uh, &mut alloc()).unwrap();
        assert!(unm.vm.frame_meta(uf0).unwrap().epoch.is_freezing());
        unm.vm.vm_unmap(unm.root, BASE, PAGE, &mut alloc()).unwrap();
        assert!(
            matches!(
                unm.vm.frame_meta(uf0).unwrap().epoch,
                FrameEpoch::Frozen {
                    frozen_content: 0x1234,
                    ..
                }
            ),
            "unmap retiring last pending CPU TLB must promote Freezing -> Frozen"
        );
        assert_eq!(unm.vm.census(), Ok(()));
        let Ok(Resolved::Mapped {
            frame: uchild_f,
            committed: true,
        }) = unm
            .vm
            .fault_on_cpu(2, uchild, BASE, Access::Write, &mut alloc())
        else {
            panic!("child COW write fault must succeed after parent unmap retired pending TLB");
        };
        assert_eq!(unm.vm.frame_content(uchild_f), Some(0x1234));
        assert_eq!(unm.vm.census(), Ok(()));
    }

    // Regression (Finding 2): `vmo_clone` and `as_clone` must refuse `VmError::Busy`
    // on a pinned frame that is currently `FrameEpoch::Freezing` (pending shootdown),
    // and only copy after CPU 1's late store + shootdown ACK completes!
    {
        let mut pf = world();
        let ph = pf.vm.region_open(1 << 20, &mut alloc()).unwrap();
        pf.vm
            .vm_map(
                pf.root,
                pf.anon,
                req(BASE, 1, Perm::RW, pf.owner),
                &mut alloc(),
            )
            .unwrap();
        let Ok(Resolved::Mapped { frame: pf0, .. }) =
            pf.vm
                .fault_on_cpu(1, pf.space, BASE, Access::Write, &mut alloc())
        else {
            panic!("expected CPU 1 write fault");
        };
        pf.vm.write_frame_content(pf0, 0xAAAA).unwrap();
        let pinned = pf.vm.frame_pin(pf.anon.object, 0, &mut alloc()).unwrap();
        assert_eq!(pinned, pf0);
        let fgen = pf.vm.begin_cow_freeze(pf0).unwrap();
        assert!(pf.vm.frame_meta(pf0).unwrap().epoch.is_freezing());
        assert_eq!(
            pf.vm.vmo_clone(pf.anon, ph, &mut alloc()),
            Err(VmError::Busy)
        );
        assert_eq!(
            pf.vm.as_clone(pf.space, ph, &mut alloc()),
            Err(VmError::Busy)
        );
        pf.vm
            .late_store_via_stale_tlb(1, pf.space, BASE, 0xBBBB)
            .unwrap();
        assert_eq!(pf.vm.ack_shootdown(pf0, 1, fgen), Ok(true));
        let (pchild_space, _) = pf.vm.as_clone(pf.space, ph, &mut alloc()).unwrap();
        let Ok(Resolved::Mapped {
            frame: pc_frame, ..
        }) = pf
            .vm
            .fault_on_cpu(2, pchild_space, BASE, Access::Read, &mut alloc())
        else {
            panic!("expected child read fault after freeze completed");
        };
        assert_eq!(pf.vm.frame_content(pc_frame), Some(0xBBBB));
        pf.vm.frame_unpin(pf0).unwrap();
        assert_eq!(pf.vm.census(), Ok(()));
    }
}

/// `fos-71g2`: Interleave protect, unmap, move, fault, and close at BOTH
/// 4 KiB and 16 KiB granules, verifying a legal history against an independent
/// flat reference and zero surviving translations/tables/charges on teardown.
fn fos_71g2_interleaved_protect_unmap_and_close_at_both_granules() {
    use fos_nucleus_vm::{Access, Granule, PAGE_16K, Resolved, slot_span_for};

    for granule in [Granule::K4, Granule::K16] {
        let psize = granule.page_size();
        let root_span = slot_span_for(granule, granule.levels());
        let base = psize * 16; // aligned to both 4 KiB and 16 KiB
        let end = root_span * 2;

        let mut vm = Vm::new();
        let home = vm.region_open(1 << 24, &mut alloc()).unwrap();
        let reg_a = vm.region_open(1 << 20, &mut alloc()).unwrap();
        let reg_b = vm.region_open(1 << 20, &mut alloc()).unwrap();
        let (space, root) = vm
            .space_create_with_granule(home, base, end, granule, &mut alloc())
            .unwrap();
        assert_eq!(vm.space_granule(space), Some(granule));

        let obj_a = vm
            .vmo_create_granule(
                home,
                4096,
                ObjectKind::Anonymous,
                false,
                granule,
                &mut alloc(),
            )
            .unwrap();
        let obj_b = vm
            .vmo_create_granule(
                home,
                64,
                ObjectKind::Anonymous,
                false,
                granule,
                &mut alloc(),
            )
            .unwrap();

        if granule == Granule::K16 {
            // 16 KiB space refuses 4 KiB-only alignment and 4 KiB objects (no permission unioning!).
            let obj_4k = vm
                .vmo_create(home, 4, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
            assert_eq!(
                vm.vm_map(
                    root,
                    obj_4k,
                    MapRequest {
                        start: base,
                        len: PAGE_16K,
                        offset: 0,
                        perm: Perm::RW,
                        sharing: Sharing::Private,
                        region: reg_a,
                    },
                    &mut alloc(),
                ),
                Err(VmError::Range)
            );
            assert_eq!(
                vm.vm_map(
                    root,
                    obj_a,
                    MapRequest {
                        start: base + PAGE,
                        len: PAGE_16K,
                        offset: 0,
                        perm: Perm::RW,
                        sharing: Sharing::Private,
                        region: reg_a,
                    },
                    &mut alloc(),
                ),
                Err(VmError::Range)
            );

            // Sparse 32 MiB-aligned (L2 slot) reservation on 16 KiB granule allocates ZERO leaf tables!
            let l2_span = slot_span_for(Granule::K16, 2); // 32 MiB
            vm.vm_map(
                root,
                obj_a,
                MapRequest {
                    start: l2_span,
                    len: l2_span,
                    offset: 0,
                    perm: Perm::R,
                    sharing: Sharing::Private,
                    region: reg_a,
                },
                &mut alloc(),
            )
            .unwrap();
            assert_eq!(vm.tables_at(space, 1), 0);
            assert!(matches!(
                vm.fault(space, l2_span, Access::Read, &mut alloc()),
                Ok(Resolved::Mapped {
                    committed: true,
                    ..
                })
            ));
            assert_eq!(vm.tables_at(space, 1), 1);
            vm.vm_unmap(root, l2_span, l2_span, &mut alloc()).unwrap();
            assert_eq!(vm.tables_at(space, 1), 0);
        }

        // Independent flat page reference model: page_va -> (region, perm)
        let mut model: std::collections::BTreeMap<u64, (RegionId, Perm)> =
            std::collections::BTreeMap::new();
        let assert_agrees = |vm: &Vm, model: &std::collections::BTreeMap<u64, (RegionId, Perm)>| {
            let mut actual = std::collections::BTreeMap::new();
            for (_, m) in vm.mappings() {
                if m.space != space {
                    continue;
                }
                let mut va = m.start;
                while va < m.end {
                    assert!(actual.insert(va, (m.region, m.perm)).is_none());
                    va += psize;
                }
            }
            assert_eq!(&actual, model, "granule={granule:?} reference mismatch");
            assert_eq!(vm.census(), Ok(()), "granule={granule:?} census failed");
        };

        // Interleave map, fault on 2 CPUs, protect, partial split unmap, cross-root move,
        // region_close, and space_destroy.
        let r0 = base + 8 * psize;
        let r1 = root_span - psize; // crosses root-slot boundary (512 GiB on K4, 64 GiB on K16)
        vm.vm_map(
            root,
            obj_a,
            MapRequest {
                start: r0,
                len: 4 * psize,
                offset: 0,
                perm: Perm::RW,
                sharing: Sharing::Private,
                region: reg_a,
            },
            &mut alloc(),
        )
        .unwrap();
        for i in 0..4 {
            model.insert(r0 + i * psize, (reg_a, Perm::RW));
        }
        assert_agrees(&vm, &model);

        vm.vm_map(
            root,
            obj_b,
            MapRequest {
                start: r1,
                len: 2 * psize,
                offset: 0,
                perm: Perm::RW,
                sharing: Sharing::Private,
                region: reg_b,
            },
            &mut alloc(),
        )
        .unwrap();
        for i in 0..2 {
            model.insert(r1 + i * psize, (reg_b, Perm::RW));
        }
        assert_agrees(&vm, &model);

        // Fault both mappings across CPU 0 and CPU 1.
        assert!(matches!(
            vm.fault_on_cpu(0, space, r0, Access::Write, &mut alloc()),
            Ok(Resolved::Mapped { .. })
        ));
        assert!(matches!(
            vm.fault_on_cpu(1, space, r0 + 2 * psize, Access::Write, &mut alloc()),
            Ok(Resolved::Mapped { .. })
        ));
        assert!(matches!(
            vm.fault_on_cpu(0, space, r1, Access::Write, &mut alloc()),
            Ok(Resolved::Mapped { .. })
        ));
        assert!(matches!(
            vm.fault_on_cpu(1, space, r1 + psize, Access::Write, &mut alloc()),
            Ok(Resolved::Mapped { .. })
        ));

        // Interleave protect RW -> R on cross-root mapping r1.
        assert_eq!(
            vm.vm_protect(root, r1, 2 * psize, Perm::R, &mut alloc()),
            Ok(1)
        );
        for i in 0..2 {
            model.insert(r1 + i * psize, (reg_b, Perm::R));
        }
        assert_eq!(vm.translation(space, r1), None);
        assert_eq!(vm.translation(space, r1 + psize), None);
        assert_agrees(&vm, &model);

        // Interleave split unmap of middle page of r0.
        vm.vm_unmap(root, r0 + psize, psize, &mut alloc()).unwrap();
        model.remove(&(r0 + psize));
        assert_eq!(vm.translation(space, r0 + psize), None);
        assert_agrees(&vm, &model);

        // Close reg_a: removes BOTH split halves of r0 while keeping reg_b's r1 intact!
        assert_eq!(vm.region_close(reg_a), Ok(2));
        model.retain(|_, (r, _)| *r != reg_a);
        assert_eq!(vm.translation(space, r0), None);
        assert_eq!(vm.translation(space, r0 + 2 * psize), None);
        assert_agrees(&vm, &model);

        // Re-fault r1 Read, then close reg_b -> zero mappings and zero translations survive!
        assert!(matches!(
            vm.fault_on_cpu(0, space, r1, Access::Read, &mut alloc()),
            Ok(Resolved::Mapped { .. })
        ));
        assert_eq!(vm.region_close(reg_b), Ok(1));
        model.clear();
        assert_eq!(vm.translation(space, r1), None);
        assert_eq!(vm.translation(space, r1 + psize), None);
        assert_agrees(&vm, &model);

        // Destroy address space: zero tables remain, zero lock violations, clean census!
        vm.space_destroy(space).unwrap();
        for lvl in 1..=granule.levels() {
            assert_eq!(vm.tables_at(space, lvl), 0);
        }
        assert_eq!(vm.lock_violation(), None);
        assert_eq!(vm.census(), Ok(()));
    }
}

// The tests below were written because planted defects went unnoticed (`fos-gmu0o.7`): each one
// fails for defects that every older test let through.

/// The whole model as text, without the record of locks taken.
fn exact_state(vm: &Vm) -> String {
    let text = format!("{vm:?}");
    let (records, rest) = text.split_once(", locks: LockOracle").unwrap();
    let (_, counters) = rest.split_once(", next_frame: ").unwrap();
    format!("{records}, next_frame: {counters}")
}

/// The same without what a refused operation may use up: ids, whose slots stay empty at the end
/// of a table, and the numbers of frames and generations, which are never given out twice.
fn kept_state(vm: &Vm) -> String {
    let text = exact_state(vm);
    let (records, _) = text.split_once(", next_frame: ").unwrap();
    let mut kept = String::new();
    for part in records.split_inclusive(']') {
        let list = part.trim_end_matches(']').trim_end_matches(", None");
        kept.push_str(
            list.strip_suffix("[None")
                .map_or(list, |_| &list[..list.len() - 4]),
        );
        if part.ends_with(']') {
            kept.push(']');
        }
    }
    kept
}

/// Refuse the first, then the second, … allocation of `op`, each time in a new world, until it
/// succeeds. Every refusal must leave the model as it was. Returns the refusals tried.
fn refuse_each_allocation(
    name: &str,
    build: &dyn Fn() -> World,
    op: &dyn Fn(&mut World, &mut AllocBudget) -> Result<(), VmError>,
) -> usize {
    for nth in 1..=400 {
        let mut w = build();
        assert_eq!(w.vm.census(), Ok(()), "{name}");
        let before = kept_state(&w.vm);
        let done = op(&mut w, &mut AllocBudget::fail_on(nth));
        assert_eq!(w.vm.census(), Ok(()), "{name}, allocation {nth}");
        if done.is_ok() {
            return nth - 1;
        }
        assert_eq!(done, Err(VmError::NoMemory), "{name}, allocation {nth}");
        assert!(
            kept_state(&w.vm) == before,
            "{name}: refusing allocation {nth} left a trace"
        );
    }
    panic!("{name} never succeeded");
}

/// A frame of `object` that CPU `cpu` can write, faulted in at `addr`.
fn written(w: &mut World, cpu: u16, addr: u64) -> FrameId {
    match w
        .vm
        .fault_on_cpu(cpu, w.space, addr, Access::Write, &mut alloc())
    {
        Ok(Resolved::Mapped { frame, .. }) => frame,
        other => panic!("no writable page at {addr:#x}: {other:?}"),
    }
}

/// `pages` pages of a new object of the home region, mapped at `start` in `area`.
fn mapped(w: &mut World, area: AreaId, start: u64, pages: u64, sharing: Sharing) -> ObjectHandle {
    let object =
        w.vm.vmo_create(w.home, pages, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
    let request = MapRequest {
        sharing,
        ..req(start, pages, Perm::RW, w.owner)
    };
    w.vm.vm_map(area, object, request, &mut alloc()).unwrap();
    object
}

/// A world with `spare` further spaces and objects, each object with a written page. Every table is
/// full after a different number of entries, so one of these worlds makes it grow at each point of
/// an operation, also between the first change and the last.
fn crowded(spare: usize) -> World {
    let mut w = world();
    let root = w.root;
    for at in (0..spare as u64).map(|n| BASE + 128 * MIB + n * PAGE) {
        mapped(&mut w, root, at, 1, Sharing::Private);
        written(&mut w, 2, at);
        w.vm.space_create(w.home, BASE, TOP, &mut alloc()).unwrap();
    }
    w
}

/// One space with everything `as_clone` treats differently: nested areas, a shared mapping, one
/// that is wiped, a page shared by copy-on-write and a pinned page that must be copied.
fn busy_world(spare: usize) -> World {
    let mut w = crowded(spare);
    let outer =
        w.vm.area_create(w.root, BASE + MIB, MIB, AreaRights::ALL, &mut alloc())
            .unwrap();
    let inner_rights = AreaRights::MAP.union(AreaRights::UNMAP);
    let inner =
        w.vm.area_create(outer, BASE + MIB, 16 * PAGE, inner_rights, &mut alloc())
            .unwrap();
    let (root, home) = (w.root, w.home);
    mapped(&mut w, root, BASE, 2, Sharing::Private);
    mapped(&mut w, root, BASE + 4 * PAGE, 1, Sharing::Shared);
    let pinned = mapped(&mut w, inner, BASE + MIB, 2, Sharing::Private);
    let wiped =
        w.vm.vmo_create(home, 1, ObjectKind::Anonymous, true, &mut alloc())
            .unwrap();
    let request = req(BASE + 8 * PAGE, 1, Perm::RW, w.owner);
    w.vm.vm_map_wipe_on_clone(root, wiped, request, &mut alloc())
        .unwrap();
    // A second mapping of the same object shares the new one of the first in a copy.
    let request = req(BASE + 10 * PAGE, 1, Perm::R, w.owner);
    w.vm.vm_map_wipe_on_clone(root, wiped, request, &mut alloc())
        .unwrap();
    for addr in [BASE, BASE + 4 * PAGE, BASE + 8 * PAGE, BASE + MIB + PAGE] {
        w.vm.fault(w.space, addr, Access::Write, &mut alloc())
            .unwrap();
    }
    w.vm.frame_pin(pinned.object, 0, &mut alloc()).unwrap();
    w
}

#[test]
fn nuc05_a_refused_allocation_leaves_no_trace() {
    type Build<'a> = &'a dyn Fn() -> World;
    type Op<'a> = &'a dyn Fn(&mut World, &mut AllocBudget) -> Result<(), VmError>;
    let mut tried = std::collections::BTreeMap::new();
    let mut refuse = |name: &'static str, build: Build<'_>, op: Op<'_>| {
        *tried.entry(name).or_insert(0) += refuse_each_allocation(name, build, op);
    };
    for spare in 0..9 {
        let build = || busy_world(spare);
        refuse("as_clone", &build, &|w, budget| {
            w.vm.as_clone(w.space, w.home, budget).map(|_| ())
        });
        refuse("vmo_clone", &build, &|w, budget| {
            // The object with a pinned and an unpinned page.
            let object = w.vm.mappings().find(|(_, m)| m.start == BASE + MIB);
            let source = ObjectHandle {
                object: object.unwrap().1.object,
                rights: Rights::READ,
            };
            w.vm.vmo_clone(source, w.home, budget).map(|_| ())
        });

        let plain = || crowded(spare);
        refuse("vmo_create", &plain, &|w, budget| {
            w.vm.vmo_create(w.home, 1, ObjectKind::Anonymous, false, budget)
                .map(|_| ())
        });
        refuse("seal", &plain, &|w, budget| {
            w.vm.vmo_seal(w.anon, true, budget).map(|_| ())
        });
        refuse("pinned object", &plain, &|w, budget| {
            w.vm.vmo_pin(w.home, 1, ObjectKind::Physical, 0x8000, false, budget)
                .map(|_| ())
        });
        refuse("4 KiB space", &plain, &|w, budget| {
            w.vm.space_create(w.home, BASE, TOP, budget).map(|_| ())
        });
        refuse("16 KiB space", &plain, &|w, budget| {
            w.vm.space_create_with_granule(w.home, BASE, TOP, Granule::K16, budget)
                .map(|_| ())
        });

        // Sixteen MiB at a 2 MiB boundary need no leaf table until a page of them is used.
        let sealed = || {
            let mut w = crowded(spare);
            let source =
                w.vm.vmo_create(w.home, 4096, ObjectKind::Anonymous, false, &mut alloc())
                    .unwrap();
            let code = w.vm.vmo_seal(source, true, &mut alloc()).unwrap();
            w.vm.vm_map(
                w.root,
                code,
                req(BASE, 4096, Perm::RX, w.owner),
                &mut alloc(),
            )
            .unwrap();
            w
        };
        refuse("execute fault", &sealed, &|w, budget| {
            w.vm.fault_on_cpu(1, w.space, BASE + 5 * PAGE, Access::Execute, budget)
                .map(|_| ())
        });
        refuse("instruction sync", &sealed, &|w, budget| {
            w.vm.sync_icache_for_exec(w.space, BASE, 1, budget)
                .map(|_| ())
        });

        let data = || {
            let mut w = crowded(spare);
            let root = w.root;
            mapped(&mut w, root, BASE, 4096, Sharing::Private);
            w
        };
        refuse("write fault", &data, &|w, budget| {
            w.vm.fault_on_cpu(1, w.space, BASE + 5 * PAGE, Access::Write, budget)
                .map(|_| ())
        });
        refuse("pin", &data, &|w, budget| {
            w.vm.frame_pin(w.anon.object, 3, budget).map(|_| ())
        });
        refuse("split", &data, &|w, budget| {
            w.vm.vm_unmap(w.root, BASE + 5 * PAGE, PAGE, budget)
        });
        refuse("protect", &data, &|w, budget| {
            w.vm.vm_protect(w.root, BASE + 5 * PAGE, PAGE, Perm::R, budget)
                .map(|_| ())
        });
        // The proof that a CPU can run a page stays too if the second split is refused.
        let proven = || {
            let mut w = sealed();
            let page = BASE + 9 * PAGE;
            w.vm.sync_icache_for_exec(w.space, page, 1, &mut alloc())
                .unwrap();
            assert!(w.vm.cpu_synced_exec_gen(1, w.space, page).is_some());
            w
        };
        refuse("protect code", &proven, &|w, budget| {
            w.vm.vm_protect(w.root, BASE + 5 * PAGE, PAGE, Perm::R, budget)
                .map(|_| ())
        });
        refuse("move", &data, &|w, budget| {
            let to = BASE + 32 * MIB + 3 * PAGE;
            w.vm.vm_move(w.root, BASE, w.root, to, 4096 * PAGE, budget)
                .map(|_| ())
        });

        let frozen = || {
            let mut w = data();
            w.vm.fault(w.space, BASE, Access::Write, &mut alloc())
                .unwrap();
            w.vm.as_clone(w.space, w.home, &mut alloc()).unwrap();
            w
        };
        refuse("copy on write", &frozen, &|w, budget| {
            w.vm.fault_on_cpu(1, w.space, BASE, Access::Write, budget)
                .map(|_| ())
        });
    }
    assert!(tried.values().all(|refusals| *refusals > 0), "{tried:?}");

    // Control: a table that stays split after a refusal is a trace.
    let mut w = world();
    let request = req(BASE + PAGE, 2 * 512, Perm::RW, w.owner);
    let big =
        w.vm.vmo_create(w.home, 1024, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
    let before = kept_state(&w.vm);
    w.vm.seed(Seed::PartialMultiRootCommit);
    let traced = (1..40).any(|nth| {
        let refused =
            w.vm.vm_map(w.root, big, request, &mut AllocBudget::fail_on(nth));
        refused.is_err() && kept_state(&w.vm) != before
    });
    assert!(traced);
}

#[test]
fn nuc05_a_refused_request_changes_nothing() {
    /// `op` is refused with `expected` and leaves the model exactly as it was.
    fn refused<T: std::fmt::Debug + PartialEq>(
        w: &mut World,
        expected: VmError,
        op: impl FnOnce(&mut Vm) -> Result<T, VmError>,
    ) {
        let before = exact_state(&w.vm);
        assert_eq!(op(&mut w.vm), Err(expected));
        assert!(exact_state(&w.vm) == before, "{expected:?} left a trace");
        assert_eq!(w.vm.census(), Ok(()));
    }

    let mut w = world();
    let (root, home) = (w.root, w.home);
    let (_, elsewhere) = w.vm.space_create(home, BASE, TOP, &mut alloc()).unwrap();
    mapped(&mut w, root, BASE, 1, Sharing::Private);
    let mut area = |at: u64, rights| {
        w.vm.area_create(root, BASE + at * MIB, MIB, rights, &mut alloc())
            .unwrap()
    };
    let map_only = area(1, AreaRights::MAP);
    let unmap_only = area(2, AreaRights::UNMAP);
    let divided = area(3, AreaRights::MAP.union(AreaRights::SUBDIVIDE));
    let child =
        w.vm.area_create(divided, BASE + 3 * MIB, PAGE, AreaRights::MAP, &mut alloc())
            .unwrap();
    let map_only_page = BASE + MIB;
    mapped(&mut w, map_only, map_only_page, 1, Sharing::Private);

    // A move stays inside its space, and needs UNMAP where it starts and MAP where it ends.
    refused(&mut w, VmError::Rule, |vm| {
        vm.vm_move(root, BASE, elsewhere, BASE, PAGE, &mut alloc())
    });
    refused(&mut w, VmError::Rights, |vm| {
        vm.vm_move(
            map_only,
            map_only_page,
            root,
            BASE + PAGE,
            PAGE,
            &mut alloc(),
        )
    });
    refused(&mut w, VmError::Rights, |vm| {
        vm.vm_move(root, BASE, unmap_only, BASE + 2 * MIB, PAGE, &mut alloc())
    });
    // A move to where the mapping already is does nothing.
    let before = exact_state(&w.vm);
    w.vm.vm_move(root, BASE, root, BASE, PAGE, &mut alloc())
        .unwrap();
    assert!(exact_state(&w.vm) == before);

    // Only the parent of an area may destroy it, and only with UNMAP.
    refused(&mut w, VmError::Stale, |vm| vm.area_destroy(root, child));
    refused(&mut w, VmError::Rights, |vm| {
        vm.area_destroy(divided, child)
    });
    // The range of a child area belongs to the child.
    refused(&mut w, VmError::Overlap, |vm| {
        vm.vm_unmap(root, BASE, 2 * MIB, &mut alloc())
    });

    // An object has at least one page, and a size that can be written down.
    for pages in [0, u64::MAX / PAGE + 1] {
        refused(&mut w, VmError::Range, |vm| {
            vm.vmo_create(home, pages, ObjectKind::Anonymous, false, &mut alloc())
        });
    }

    // The 65th area of a space.
    let mut w = world();
    let root = w.root;
    for n in 1..MAX_AREAS as u64 {
        w.vm.area_create(root, BASE + n * PAGE, PAGE, AreaRights::MAP, &mut alloc())
            .unwrap();
    }
    refused(&mut w, VmError::Limit, |vm| {
        vm.area_create(root, BASE, PAGE, AreaRights::MAP, &mut alloc())
    });

    // At the limit of mappings a hole in the middle of one would make another. Its end is fine.
    let mut w = world();
    let root = w.root;
    mapped(&mut w, root, BASE, 3, Sharing::Private);
    for n in 1..MAX_SPACE_MAPPINGS as u64 {
        let request = req(BASE + 2 * (n + 1) * PAGE, 1, Perm::RW, w.owner);
        w.vm.vm_map(root, w.anon, request, &mut alloc()).unwrap();
    }
    refused(&mut w, VmError::Limit, |vm| {
        vm.vm_unmap(root, BASE + PAGE, PAGE, &mut alloc())
    });
    w.vm.vm_unmap(root, BASE + 2 * PAGE, PAGE, &mut alloc())
        .unwrap();
    assert_eq!(w.vm.census(), Ok(()));
}

#[test]
fn nuc05_clones_pins_and_copies_are_paid_for_first() {
    // A region that is gone can own nothing.
    let mut w = busy_world(0);
    let gone = w.vm.region_open(1 << 20, &mut alloc()).unwrap();
    w.vm.region_close(gone).unwrap();
    let before = exact_state(&w.vm);
    let plain = w.vm.mappings().next().unwrap().1.object;
    let plain = ObjectHandle {
        object: plain,
        rights: Rights::READ,
    };
    assert_eq!(
        w.vm.vmo_clone(plain, gone, &mut alloc()),
        Err(VmError::Stale)
    );
    assert_eq!(
        w.vm.as_clone(w.space, gone, &mut alloc()),
        Err(VmError::Stale)
    );
    assert_eq!(
        w.vm.vmo_create(gone, 1, ObjectKind::Anonymous, false, &mut alloc()),
        Err(VmError::Stale)
    );
    let boot = 0x4000_0000;
    assert_eq!(
        w.vm.vmo_pin(gone, 1, ObjectKind::Physical, boot, false, &mut alloc()),
        Err(VmError::Stale)
    );
    assert_eq!(w.vm.region_close(gone), Err(VmError::Stale));
    // A handle that cannot read cannot clone.
    let blind = ObjectHandle {
        rights: Rights::MAP_READ,
        ..plain
    };
    assert_eq!(
        w.vm.vmo_clone(blind, w.home, &mut alloc()),
        Err(VmError::Rights)
    );
    assert_eq!(exact_state(&w.vm), before);
    let pinned =
        w.vm.vmo_pin(w.home, 1, ObjectKind::Physical, boot, false, &mut alloc())
            .unwrap();
    assert!(!w.vm.object(pinned.object).unwrap().no_dump);

    // A space costs its top table and its root area, and each further area is paid for too.
    let mut w = world();
    for limit in [AREA_BYTES + PAGE - 1, 2 * AREA_BYTES + PAGE - 1] {
        let poor = w.vm.region_open(limit, &mut alloc()).unwrap();
        let before = exact_state(&w.vm);
        let made = w.vm.space_create(poor, BASE, TOP, &mut alloc());
        if limit < AREA_BYTES + PAGE {
            assert_eq!(made, Err(VmError::NoMemory));
            assert_eq!(exact_state(&w.vm), before);
            continue;
        }
        let (_, root) = made.unwrap();
        let before = exact_state(&w.vm);
        assert_eq!(
            w.vm.area_create(root, BASE, MIB, AreaRights::ALL, &mut alloc()),
            Err(VmError::NoMemory)
        );
        assert_eq!(exact_state(&w.vm), before);
    }

    // The copy of a pinned page is paid for by the clone's home.
    let mut w = world();
    let past_the_end = w.vm.frame_pin(w.anon.object, 64, &mut alloc());
    assert_eq!(past_the_end, Err(VmError::Range));
    let frame = w.vm.frame_pin(w.anon.object, 0, &mut alloc()).unwrap();
    let poor = w.vm.region_open(PAGE - 1, &mut alloc()).unwrap();
    let before = exact_state(&w.vm);
    assert_eq!(
        w.vm.vmo_clone(w.anon, poor, &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert_eq!(exact_state(&w.vm), before);
    // So is the first page of an object, here brought in by a pin.
    let small =
        w.vm.vmo_create(poor, 1, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
    let before = exact_state(&w.vm);
    assert_eq!(
        w.vm.frame_pin(small.object, 0, &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert_eq!(exact_state(&w.vm), before);
    let enough = w.vm.region_open(PAGE, &mut alloc()).unwrap();
    let copy = w.vm.vmo_clone(w.anon, enough, &mut alloc()).unwrap();
    assert_ne!(w.vm.committed_frame(copy.object, 0), Some(frame));
    assert_eq!(w.vm.region_charged(enough), Some(PAGE));

    // So is the page a write to a shared frozen page needs.
    let mut w = world();
    let root = w.root;
    let parent = mapped(&mut w, root, BASE, 1, Sharing::Private);
    let shared = written(&mut w, 1, BASE);
    w.vm.vm_protect(w.root, BASE, PAGE, Perm::RW, &mut alloc())
        .unwrap();
    let poor = w.vm.region_open(PAGE - 1, &mut alloc()).unwrap();
    let copy = w.vm.vmo_clone(parent, poor, &mut alloc()).unwrap();
    let request = req(BASE + MIB, 1, Perm::RW, w.owner);
    w.vm.vm_map(w.root, copy, request, &mut alloc()).unwrap();
    // The first read builds the page tables, which the space's home pays for.
    w.vm.fault(w.space, BASE + MIB, Access::Read, &mut alloc())
        .unwrap();
    let before = exact_state(&w.vm);
    assert_eq!(
        w.vm.fault(w.space, BASE + MIB, Access::Write, &mut alloc()),
        Err(VmError::NoMemory)
    );
    assert_eq!(exact_state(&w.vm), before);
    assert_eq!(w.vm.committed_frame(copy.object, 0), Some(shared));
    assert_eq!(w.vm.census(), Ok(()));
}

#[test]
fn nuc05_a_refused_clone_changes_nothing_at_all() {
    // A device still writes to a pinned page.
    let mut w = world();
    let root = w.root;
    let object = mapped(&mut w, root, BASE, 1, Sharing::Private);
    let frame = w.vm.frame_pin(object.object, 0, &mut alloc()).unwrap();
    w.vm.external_writer_begin(frame).unwrap();
    let before = exact_state(&w.vm);
    let clone = w.vm.as_clone(w.space, w.home, &mut alloc());
    assert_eq!(clone, Err(VmError::Busy));
    assert_eq!(exact_state(&w.vm), before);

    // Device memory cannot be cloned.
    let mut w = world();
    let device =
        w.vm.vmo_create(w.home, 1, ObjectKind::Physical, false, &mut alloc())
            .unwrap();
    w.vm.vm_map(
        w.root,
        device,
        req(BASE, 1, Perm::RW, w.owner),
        &mut alloc(),
    )
    .unwrap();
    let before = exact_state(&w.vm);
    let clone = w.vm.as_clone(w.space, w.home, &mut alloc());
    assert_eq!(clone, Err(VmError::Rule));
    let readable = ObjectHandle {
        rights: Rights::READ,
        ..device
    };
    assert_eq!(
        w.vm.vmo_clone(readable, w.home, &mut alloc()),
        Err(VmError::Rule)
    );
    assert_eq!(exact_state(&w.vm), before);

    // A freeze can wait for eight processors. A ninth writer is refused, not forgotten.
    let mut w = world();
    let root = w.root;
    let object = mapped(&mut w, root, BASE, 1, Sharing::Private);
    let frame = written(&mut w, 0, BASE);
    for cpu in 1..9 {
        assert_eq!(written(&mut w, cpu, BASE), frame);
    }
    let before = exact_state(&w.vm);
    assert_eq!(w.vm.begin_cow_freeze(frame), Err(VmError::Limit));
    assert_eq!(
        w.vm.vmo_clone(object, w.home, &mut alloc()),
        Err(VmError::Limit)
    );
    let clone = w.vm.as_clone(w.space, w.home, &mut alloc());
    assert_eq!(clone, Err(VmError::Limit));
    assert_eq!(exact_state(&w.vm), before);
    // Refusals keep no lock: the next operation and the census still work.
    let nowhere = FrameId::Model(999);
    assert_eq!(w.vm.begin_cow_freeze(nowhere), Err(VmError::Stale));
    assert_eq!(w.vm.ack_shootdown(nowhere, 0, 1), Err(VmError::Stale));
    assert_eq!(w.vm.ack_shootdown(frame, 0, 1), Err(VmError::Stale));
    w.vm.vm_unmap(w.root, BASE, PAGE, &mut alloc()).unwrap();
    assert_eq!(w.vm.census(), Ok(()));

    // Eight are fine, and an answer from a processor that was not asked counts for nothing.
    let mut w = world();
    let root = w.root;
    mapped(&mut w, root, BASE, 1, Sharing::Private);
    let frame = written(&mut w, 0, BASE);
    for cpu in 1..8 {
        written(&mut w, cpu, BASE);
    }
    let generation = w.vm.begin_cow_freeze(frame).unwrap();
    assert_eq!(
        w.vm.ack_shootdown(frame, 20, generation),
        Err(VmError::Stale)
    );
    for cpu in 0..8 {
        let last = cpu == 7;
        assert_eq!(w.vm.ack_shootdown(frame, cpu, generation), Ok(last));
    }
    // Freezing it again is the same freeze, and keeps no lock.
    assert_eq!(w.vm.begin_cow_freeze(frame), Ok(generation));
    assert_eq!(w.vm.begin_cow_freeze(frame), Ok(generation));
    assert_eq!(w.vm.census(), Ok(()));
}

#[test]
fn nuc05_a_clone_has_the_same_areas_and_a_move_changes_its_area() {
    /// Every area of `space` as its range, its rights and the range of its parent.
    fn tree(vm: &Vm, space: SpaceId) -> Vec<String> {
        vm.areas()
            .filter(|(_, a)| a.space == space)
            .map(|(_, a)| {
                let parent = a.parent.and_then(|p| vm.area(p)).map(|p| (p.start, p.end));
                format!("{:x}..{:x} {:?} in {parent:x?}", a.start, a.end, a.rights)
            })
            .collect()
    }
    let mut w = busy_world(0);
    let (child, _) = w.vm.as_clone(w.space, w.home, &mut alloc()).unwrap();
    assert_eq!(tree(&w.vm, w.space).len(), 3);
    assert_eq!(tree(&w.vm, child), tree(&w.vm, w.space));
    // The mapping of the innermost area is in the clone's innermost area, with its rights.
    let (_, copy) =
        w.vm.mappings()
            .find(|(_, m)| m.space == child && m.start == BASE + MIB)
            .unwrap();
    let area = copy.area;
    assert_eq!(w.vm.area(area).unwrap().space, child);
    assert_eq!(
        w.vm.vm_protect(area, BASE + MIB, 2 * PAGE, Perm::R, &mut alloc()),
        Err(VmError::Rights)
    );

    // A moved mapping belongs to the area it moved to, and goes when that area goes.
    let mut w = world();
    let from =
        w.vm.area_create(w.root, BASE, MIB, AreaRights::ALL, &mut alloc())
            .unwrap();
    let to =
        w.vm.area_create(w.root, BASE + MIB, MIB, AreaRights::ALL, &mut alloc())
            .unwrap();
    mapped(&mut w, from, BASE, 2, Sharing::Private);
    let frame = written(&mut w, 1, BASE);
    let id =
        w.vm.vm_move(from, BASE, to, BASE + MIB, 2 * PAGE, &mut alloc())
            .unwrap();
    assert_eq!(w.vm.mapping(id).unwrap().area, to);
    // The old address no longer leads to the page. The new one does.
    assert_eq!(w.vm.translation(w.space, BASE), None);
    assert_eq!(written(&mut w, 1, BASE + MIB), frame);
    assert_eq!(w.vm.census(), Ok(()));
    w.vm.area_destroy(w.root, from).unwrap();
    assert!(w.vm.mapping(id).is_some());
    w.vm.area_destroy(w.root, to).unwrap();
    assert!(w.vm.mapping(id).is_none());
    assert_eq!(w.vm.census(), Ok(()));
}

#[test]
fn nuc05_each_operation_takes_exactly_its_locks() {
    const FAR: u64 = 5 << 39;
    let mut w = world();
    let (space, root) =
        w.vm.space_create(w.home, BASE, 3 << 39, &mut alloc())
            .unwrap();
    let (object, owner) = (w.anon, w.owner);
    let slot = |slot| LockKind::RootSlot { space, slot };
    let reverse = LockKind::ObjectReverse(object.object);
    /// Run `op` after a fault that finds nothing in slot 5, and return the locks on record. An
    /// operation that starts a record of its own does not show slot 5.
    fn locks<T>(w: &mut World, space: SpaceId, op: impl FnOnce(&mut Vm) -> T) -> Vec<LockKind> {
        w.vm.fault(space, FAR, Access::Read, &mut alloc()).unwrap();
        op(&mut w.vm);
        let (all, len) = w.vm.last_lock_set();
        all[..len].iter().flatten().copied().collect()
    }
    let request = req(BASE, 4, Perm::RW, owner);
    let taken = locks(&mut w, space, |vm| {
        vm.vm_map(root, object, request, &mut alloc()).unwrap()
    });
    assert_eq!(taken, [slot(0), reverse], "vm_map");
    let mut frame = FrameId::Model(0);
    let taken = locks(&mut w, space, |vm| {
        let fault = vm.fault_on_cpu(1, space, BASE, Access::Write, &mut alloc());
        let Ok(Resolved::Mapped { frame: got, .. }) = fault else {
            panic!("{fault:?}");
        };
        frame = got;
    });
    assert_eq!(taken, [slot(0)], "fault");
    let guard = [slot(5), LockKind::FrameGuard(frame)];
    let taken = locks(&mut w, space, |vm| {
        vm.write_frame_content(frame, 7).unwrap()
    });
    assert_eq!(taken, guard, "write_frame_content");
    let pin = |vm: &mut Vm| vm.frame_pin(object.object, 0, &mut alloc()).unwrap();
    assert_eq!(locks(&mut w, space, pin), guard, "frame_pin");
    let taken = locks(&mut w, space, |vm| vm.external_writer_begin(frame).unwrap());
    assert_eq!(taken, guard, "external_writer_begin");
    let taken = locks(&mut w, space, |vm| {
        vm.external_writer_drain(frame, None).unwrap()
    });
    assert_eq!(taken, guard, "external_writer_drain");
    let taken = locks(&mut w, space, |vm| vm.frame_unpin(frame).unwrap());
    assert_eq!(taken, guard, "frame_unpin");
    let taken = locks(&mut w, space, |vm| vm.begin_cow_freeze(frame).unwrap());
    assert_eq!(taken, guard, "begin_cow_freeze");
    let taken = locks(&mut w, space, |vm| {
        vm.late_store_via_stale_tlb(1, space, BASE, 9).unwrap()
    });
    assert_eq!(taken, guard, "late_store_via_stale_tlb");
    // The write protection takes the last writer away, which ends the freeze.
    let taken = locks(&mut w, space, |vm| {
        vm.vm_protect(root, BASE, 4 * PAGE, Perm::R, &mut alloc())
            .unwrap()
    });
    assert_eq!(taken, [slot(0), LockKind::FrameGuard(frame)], "vm_protect");
    assert!(w.vm.frame_meta(frame).unwrap().epoch.is_frozen());
    w.vm.vm_protect(root, BASE, 4 * PAGE, Perm::RW, &mut alloc())
        .unwrap();
    let fault =
        w.vm.fault_on_cpu(1, space, BASE + PAGE, Access::Write, &mut alloc());
    let Ok(Resolved::Mapped { frame: second, .. }) = fault else {
        panic!("{fault:?}");
    };
    let generation = w.vm.begin_cow_freeze(second).unwrap();
    let taken = locks(&mut w, space, |vm| {
        vm.ack_shootdown(second, 1, generation).unwrap()
    });
    let guard = [slot(5), LockKind::FrameGuard(second)];
    assert_eq!(taken, guard, "ack_shootdown");

    let taken = locks(&mut w, space, |vm| {
        vm.vm_unmap(root, BASE + 3 * PAGE, PAGE, &mut alloc())
            .unwrap()
    });
    assert_eq!(taken, [slot(0), reverse], "vm_unmap at the end");
    let far = 2 << 39;
    let taken = locks(&mut w, space, |vm| {
        vm.vm_move(root, BASE, root, far, 3 * PAGE, &mut alloc())
            .unwrap()
    });
    assert_eq!(taken, [slot(0), slot(2), reverse], "vm_move");
    let mut walk = None;
    let taken = locks(&mut w, space, |vm| {
        walk = Some(vm.reverse_walk_begin(object.object, &mut alloc()).unwrap());
    });
    assert_eq!(taken, [reverse], "reverse_walk_begin");
    let mut walk = walk.unwrap();
    let taken = locks(&mut w, space, |vm| {
        vm.reverse_walk_step(&mut walk, ReverseAction::InvalidateTranslations)
            .unwrap()
    });
    assert_eq!(taken, [slot(2)], "reverse_walk_step");
    let taken = locks(&mut w, space, |vm| {
        vm.vm_unmap(root, far, 3 * PAGE, &mut alloc()).unwrap()
    });
    assert_eq!(taken, [slot(2), reverse], "vm_unmap of everything");
    let start = (1 << 39) - PAGE;
    let request = MapRequest {
        sharing: Sharing::Private,
        ..req(start, 2, Perm::RW, owner)
    };
    w.vm.vm_map(root, object, request, &mut alloc()).unwrap();
    let taken = locks(&mut w, space, |vm| {
        vm.vm_discard(root, start, 2 * PAGE).unwrap()
    });
    assert_eq!(taken, [slot(0), slot(1)], "vm_discard over a border");
    assert_eq!(w.vm.census(), Ok(()));
}

#[test]
fn nuc05_the_lock_record_says_when_it_is_full() {
    let guard = |n| LockKind::FrameGuard(FrameId::Model(n));
    let mut locks = LockOracle::default();
    for n in 0..MAX_RECORDED_LOCKS {
        locks.acquire(guard(n));
    }
    assert_eq!(locks.violation(), None);
    assert!(!locks.last_op_snapshot().overflowed());
    // One more is taken: neither the record nor the list of held locks may lose it silently.
    let extra = guard(MAX_RECORDED_LOCKS);
    locks.acquire(extra);
    assert!(locks.last_op_snapshot().overflowed());
    assert_eq!(locks.last_op_len(), MAX_RECORDED_LOCKS);
    assert_eq!(
        locks.violation(),
        Some(LockViolation::CapacityExceeded { requested: extra })
    );
    locks.release_all_held();
    assert!((0..=MAX_RECORDED_LOCKS).all(|n| !locks.is_holding(guard(n))));
    // Nothing is held now, so there is room for as many again.
    locks.begin_op();
    for n in 0..MAX_RECORDED_LOCKS {
        locks.acquire(guard(n));
    }
    assert!((0..MAX_RECORDED_LOCKS).all(|n| locks.is_holding(guard(n))));

    // Giving back the middle of a range keeps both ends.
    let mut locks = LockOracle::default();
    let slot = |slot| LockKind::RootSlot {
        space: SpaceId(0),
        slot,
    };
    for n in 3..=7 {
        locks.acquire(slot(n));
    }
    locks.release(slot(5));
    assert_eq!(
        [3, 4, 5, 6, 7].map(|n| locks.is_holding(slot(n))),
        [true, true, false, true, true]
    );
    assert_eq!(locks.violation(), None);
}

#[test]
fn nuc05_generations_never_repeat_and_a_parked_cpu_proves_nothing() {
    let mut w = world();
    let root = w.root;
    // Map, map, move and split: every new mapping state has a number of its own.
    let mut seen = Vec::new();
    for page in [0, 8] {
        mapped(&mut w, root, BASE + page * PAGE, 4, Sharing::Private);
        seen.push(w.vm.mappings().last().unwrap().1.generation);
    }
    let id =
        w.vm.vm_move(root, BASE, root, BASE + 16 * PAGE, 4 * PAGE, &mut alloc())
            .unwrap();
    seen.push(w.vm.mapping(id).unwrap().generation);
    w.vm.vm_unmap(root, BASE + 17 * PAGE, PAGE, &mut alloc())
        .unwrap();
    seen.push(w.vm.mappings().last().unwrap().1.generation);
    mapped(&mut w, root, BASE + 32 * PAGE, 1, Sharing::Private);
    seen.push(w.vm.mappings().last().unwrap().1.generation);
    assert!(seen.windows(2).all(|pair| pair[0] < pair[1]), "{seen:?}");

    let code = w.vm.vmo_seal(w.anon, true, &mut alloc()).unwrap();
    let at = BASE + MIB;
    w.vm.vm_map(root, code, req(at, 4, Perm::RX, w.owner), &mut alloc())
        .unwrap();
    // Two pages published by a fault and two by the sync itself.
    let mut seen = Vec::new();
    for page in 0..2 {
        let addr = at + page * PAGE;
        w.vm.fault_on_cpu(1, w.space, addr, Access::Execute, &mut alloc())
            .unwrap();
        seen.push(w.vm.exec_pub_state(w.space, addr).unwrap().exec_gen);
    }
    for page in 2..4 {
        let addr = at + page * PAGE;
        let generation = w.vm.sync_icache_for_exec(w.space, addr, 1, &mut alloc());
        seen.push(generation.unwrap());
    }
    assert!(seen.windows(2).all(|pair| pair[0] < pair[1]), "{seen:?}");

    // The sync answers only for a mapped, executable page.
    let sync = |vm: &mut Vm, addr| vm.sync_icache_for_exec(w.space, addr, 1, &mut alloc());
    assert_eq!(sync(&mut w.vm, at + 64 * PAGE), Err(VmError::Stale));
    assert_eq!(sync(&mut w.vm, BASE + 8 * PAGE), Err(VmError::Rule));

    // A proof is gone once the processor parks, and once it comes back, parked before or not.
    let proof = at + 2 * PAGE;
    assert!(w.vm.cpu_synced_exec_gen(1, w.space, proof).is_some());
    w.vm.cpu_park(1, &mut alloc()).unwrap();
    assert_eq!(w.vm.cpu_synced_exec_gen(1, w.space, proof), None);
    assert_eq!(sync(&mut w.vm, proof), Err(VmError::Busy));
    w.vm.cpu_reenter(1);
    sync(&mut w.vm, proof).unwrap();
    w.vm.cpu_reenter(1);
    assert_eq!(w.vm.cpu_synced_exec_gen(1, w.space, proof), None);
    let fetch =
        w.vm.fault_on_cpu(1, w.space, proof, Access::Execute, &mut alloc());
    assert!(matches!(
        fetch,
        Ok(Resolved::Event(FaultEvent::ExecNotPublished { .. }))
    ));
    assert_eq!(w.vm.census(), Ok(()));
}

#[test]
fn nuc05_a_reverse_walk_takes_translations_away() {
    for action in [
        ReverseAction::WriteProtect,
        ReverseAction::InvalidateTranslations,
    ] {
        let mut w = world();
        let root = w.root;
        let object = mapped(&mut w, root, BASE, 1, Sharing::Private);
        written(&mut w, 1, BASE);
        assert!(w.vm.translation(w.space, BASE).is_some());
        let mut walk =
            w.vm.reverse_walk_begin(object.object, &mut alloc())
                .unwrap();
        let step = w.vm.reverse_walk_step(&mut walk, action).unwrap();
        assert!(matches!(step, ReverseStepOutcome::Applied { .. }));
        assert_eq!(w.vm.translation(w.space, BASE), None, "{action:?}");
        let done = w.vm.reverse_walk_step(&mut walk, action);
        assert_eq!(done, Ok(ReverseStepOutcome::Done));
        assert_eq!(w.vm.census(), Ok(()));
    }
    let mut w = world();
    let nothing = w.vm.reverse_walk_begin(ObjectId(999), &mut alloc());
    assert_eq!(nothing.map(|_| ()), Err(VmError::Stale));

    // Each balance of the census has a defect that only it can see.
    for (seed, fault) in [
        (Seed::ForgetMappingCount, CensusFault::Count(SpaceId(0))),
        (
            Seed::ForgetReverseUnlink,
            CensusFault::ReverseIndex(ObjectId(1)),
        ),
    ] {
        let mut w = world();
        let root = w.root;
        mapped(&mut w, root, BASE, 1, Sharing::Private);
        mapped(&mut w, root, BASE + MIB, 1, Sharing::Private);
        w.vm.seed(seed);
        w.vm.clear_seed();
        w.vm.vm_unmap(root, BASE + MIB, PAGE, &mut alloc()).unwrap();
        assert_eq!(w.vm.census(), Ok(()));
        w.vm.seed(seed);
        w.vm.vm_unmap(root, BASE, PAGE, &mut alloc()).unwrap();
        assert_eq!(w.vm.census(), Err(fault));
    }
    // So does the balance of what each processor may execute: a proof that outlives its page.
    let mut w = world();
    let code = w.vm.vmo_seal(w.anon, true, &mut alloc()).unwrap();
    let request = req(BASE, 1, Perm::RX, w.owner);
    w.vm.vm_map(w.root, code, request, &mut alloc()).unwrap();
    w.vm.sync_icache_for_exec(w.space, BASE, 1, &mut alloc())
        .unwrap();
    assert_eq!(w.vm.census(), Ok(()));
    w.vm.seed(Seed::KeepTranslations);
    w.vm.vm_unmap(w.root, BASE, PAGE, &mut alloc()).unwrap();
    let fault = CensusFault::ExecPublication {
        cpu: 1,
        space: w.space,
        page: BASE,
    };
    assert_eq!(w.vm.census(), Err(fault));
}

/// What a space pays for its tables does not depend on whether a fault or a split came first.
#[test]
fn fos_i2be_a_split_keeps_the_tables_of_the_pages_that_stay() {
    const TWO_MIB: u64 = 512 * PAGE;
    let paid = [false, true].map(|split_first| {
        let mut w = world();
        let object =
            w.vm.vmo_create(w.home, 1536, ObjectKind::Anonymous, false, &mut alloc())
                .unwrap();
        let request = req(BASE, 1536, Perm::RW, w.owner);
        w.vm.vm_map(w.root, object, request, &mut alloc()).unwrap();
        let touch = |vm: &mut Vm, part: u64| {
            let page = BASE + part * TWO_MIB;
            vm.fault(w.space, page, Access::Write, &mut alloc())
                .unwrap();
        };
        touch(&mut w.vm, 0);
        touch(&mut w.vm, 1);
        if !split_first {
            touch(&mut w.vm, 2);
        }
        w.vm.vm_unmap(w.root, BASE + TWO_MIB, TWO_MIB, &mut alloc())
            .unwrap();
        if split_first {
            touch(&mut w.vm, 2);
        }
        assert_eq!(w.vm.tables_at(w.space, 1), 2, "split first: {split_first}");
        assert_eq!(w.vm.census(), Ok(()));
        w.vm.region_charged(w.home)
    });
    assert_eq!(paid[0], paid[1]);
}

/// Every mapping as its first page, the page after its last one, the first page of the object
/// that it shows, and its permission. Pages count from `from`.
fn parts(w: &World, from: u64) -> Vec<(u64, u64, u64, Perm)> {
    let page = |addr: u64| (addr - from) / PAGE;
    let all = w.vm.mappings();
    let mut all: Vec<_> = all
        .map(|(_, m)| (page(m.start), page(m.end), m.offset / PAGE, m.perm))
        .collect();
    all.sort_by_key(|part| part.0);
    all
}

fn protect(w: &mut World, first: u64, pages: u64, perm: Perm) -> Result<usize, VmError> {
    let start = BASE + first * PAGE;
    let met =
        w.vm.vm_protect(w.root, start, pages * PAGE, perm, &mut alloc());
    assert_eq!(w.vm.census(), Ok(()));
    met
}

#[test]
fn fos_gmu0o_3_3_protect_splits_a_mapping_and_joins_its_parts() {
    use Perm::{R, RW};
    let mut w = world();
    let root = w.root;
    let object = mapped(&mut w, root, BASE, 8, Sharing::Private);
    let frame = written(&mut w, 1, BASE + 3 * PAGE);
    assert_eq!(protect(&mut w, 2, 3, R), Ok(1));
    assert_eq!(
        parts(&w, BASE),
        [(0, 2, 0, RW), (2, 5, 2, R), (5, 8, 5, RW)]
    );
    assert_eq!(w.vm.region_charged(w.owner), Some(3 * MAPPING_BYTES));
    // Only the middle refuses a write now, and what it shows has stayed.
    let write = |w: &mut World, page: u64| {
        let addr = BASE + page * PAGE;
        w.vm.fault(w.space, addr, Access::Write, &mut alloc())
    };
    assert!(matches!(write(&mut w, 3), Ok(Resolved::Event(_))));
    for page in [1, 5] {
        assert!(matches!(write(&mut w, page), Ok(Resolved::Mapped { .. })));
    }
    // A part that has the permission already needs no split.
    assert_eq!(protect(&mut w, 3, 1, R), Ok(1));
    assert_eq!(parts(&w, BASE).len(), 3);
    // The border moves: one page goes from the middle to the lower part.
    assert_eq!(protect(&mut w, 2, 1, RW), Ok(1));
    assert_eq!(
        parts(&w, BASE),
        [(0, 3, 0, RW), (3, 5, 3, R), (5, 8, 5, RW)]
    );
    assert_eq!(protect(&mut w, 0, 8, RW), Ok(3));
    assert_eq!(parts(&w, BASE), [(0, 8, 0, RW)]);
    assert_eq!(w.vm.region_charged(w.owner), Some(MAPPING_BYTES));
    assert_eq!(written(&mut w, 1, BASE + 3 * PAGE), frame);

    // Another map of the pages that follow is another mapping, however much it looks alike.
    let request = |first: u64, perm| MapRequest {
        offset: first * PAGE,
        ..req(BASE + MIB + first * PAGE, 4, perm, w.owner)
    };
    let [low, high] = [request(0, RW), request(4, R)];
    for request in [low, high] {
        w.vm.vm_map(root, object, request, &mut alloc()).unwrap();
    }
    assert_eq!(protect(&mut w, MIB / PAGE, 8, R), Ok(2));
    assert_eq!(parts(&w, BASE).len(), 3);

    // The parts of one map are that in a copy of the space too, and each space joins its own.
    let mut w = world();
    let root = w.root;
    mapped(&mut w, root, BASE, 8, Sharing::Private);
    assert_eq!(protect(&mut w, 2, 3, R), Ok(1));
    let (copy, there) = w.vm.as_clone(w.space, w.home, &mut alloc()).unwrap();
    let count = |w: &World| {
        [w.space, copy].map(|space| w.vm.mappings().filter(|(_, m)| m.space == space).count())
    };
    assert_eq!(count(&w), [3, 3]);
    let middle = (BASE + 2 * PAGE, 3 * PAGE);
    let met = w.vm.vm_protect(there, middle.0, middle.1, RW, &mut alloc());
    assert_eq!((met, count(&w)), (Ok(1), [3, 1]));
    assert_eq!(protect(&mut w, 2, 3, RW), Ok(1));
    assert_eq!(count(&w), [1, 1]);

    // That holds for pages that begin with zeros in a copy as well.
    let mut w = world();
    let request = req(BASE, 8, RW, w.owner);
    w.vm.vm_map_wipe_on_clone(w.root, w.anon, request, &mut alloc())
        .unwrap();
    written(&mut w, 1, BASE + 3 * PAGE);
    assert_eq!(protect(&mut w, 2, 3, R), Ok(1));
    let (copy, there) = w.vm.as_clone(w.space, w.home, &mut alloc()).unwrap();
    let copies = |w: &World| {
        let mut all: Vec<_> = w.vm.mappings().filter(|(_, m)| m.space == copy).collect();
        all.dedup_by_key(|(_, m)| m.object);
        (
            w.vm.mappings().filter(|(_, m)| m.space == copy).count(),
            all.len(),
        )
    };
    assert_eq!(copies(&w), (3, 1));
    let met = w.vm.vm_protect(there, middle.0, middle.1, RW, &mut alloc());
    assert_eq!((met, copies(&w)), (Ok(1), (1, 1)));
    // The page that was written in the parent is a new one here.
    let first =
        w.vm.fault(copy, BASE + 3 * PAGE, Access::Read, &mut alloc());
    assert!(matches!(
        first,
        Ok(Resolved::Mapped {
            committed: true,
            ..
        })
    ));
    assert_eq!(w.vm.census(), Ok(()));

    // The proof that a CPU can run a page names its mapping, and what joins another mapping
    // gets another name.
    let mut w = world();
    let code = w.vm.vmo_seal(w.anon, true, &mut alloc()).unwrap();
    let request = req(BASE, 12, Perm::RX, w.owner);
    w.vm.vm_map(w.root, code, request, &mut alloc()).unwrap();
    assert_eq!(protect(&mut w, 4, 4, R), Ok(1));
    let last = BASE + 9 * PAGE;
    w.vm.sync_icache_for_exec(w.space, last, 1, &mut alloc())
        .unwrap();
    assert_eq!(protect(&mut w, 4, 4, Perm::RX), Ok(1));
    assert_eq!(parts(&w, BASE), [(0, 12, 0, Perm::RX)]);
    assert_eq!(w.vm.cpu_synced_exec_gen(1, w.space, last), None);
}

/// An allocator makes a large area usable page by page, and that must not use up the mappings.
#[test]
fn fos_gmu0o_3_3_an_area_that_grows_by_protect_stays_two_mappings() {
    let mut w = world();
    let pages = 2 * MAX_SPACE_MAPPINGS as u64;
    let object =
        w.vm.vmo_create(w.home, pages, ObjectKind::Anonymous, false, &mut alloc())
            .unwrap();
    let request = req(BASE, pages, Perm::None, w.owner);
    w.vm.vm_map(w.root, object, request, &mut alloc()).unwrap();
    for page in 0..pages {
        assert_eq!(protect(&mut w, page, 1, Perm::RW), Ok(1));
        let usable = (0, page + 1, 0, Perm::RW);
        let rest = (page + 1, pages, page + 1, Perm::None);
        let both = [usable, rest];
        let there = if page + 1 == pages { 1 } else { 2 };
        assert_eq!(parts(&w, BASE), both[..there]);
    }
}

#[test]
fn fos_gmu0o_3_3_a_refused_protect_changes_nothing() {
    let middle = |w: &mut World| protect(w, 1, 1, Perm::R);
    // There is room for one more mapping, and a cut in the middle needs two.
    let mut w = world();
    let root = w.root;
    for n in 0..MAX_SPACE_MAPPINGS as u64 - 1 {
        let request = req(BASE + 4 * n * PAGE, 3, Perm::RW, w.owner);
        w.vm.vm_map(root, w.anon, request, &mut alloc()).unwrap();
    }
    let before = kept_state(&w.vm);
    assert_eq!(middle(&mut w), Err(VmError::Limit));
    assert_eq!(kept_state(&w.vm), before);
    assert_eq!(protect(&mut w, 0, 1, Perm::R), Ok(1));
    assert_eq!(protect(&mut w, 4, 1, Perm::R), Err(VmError::Limit));
    // Where nothing changes, nothing is split.
    assert_eq!(protect(&mut w, 4, 1, Perm::RW), Ok(1));

    // The region of the mapping can pay for one more, and not for two.
    let mut w = world();
    let poor = w.vm.region_open(2 * MAPPING_BYTES, &mut alloc()).unwrap();
    let request = req(BASE, 3, Perm::RW, poor);
    w.vm.vm_map(w.root, w.anon, request, &mut alloc()).unwrap();
    let before = kept_state(&w.vm);
    assert_eq!(middle(&mut w), Err(VmError::NoMemory));
    assert_eq!(kept_state(&w.vm), before);
    assert_eq!(protect(&mut w, 0, 1, Perm::R), Ok(1));
    assert_eq!(w.vm.region_charged(poor), Some(2 * MAPPING_BYTES));
}

/// A walk that began before a split or a join finds all pages that it has seen.
#[test]
fn fos_gmu0o_3_3_a_reverse_walk_finds_what_was_split_or_joined() {
    const BORDER: u64 = 1 << 39;
    let mut w = world();
    let (space, root) =
        w.vm.space_create(w.home, BASE, 3 << 39, &mut alloc())
            .unwrap();
    let from = BORDER - 4 * PAGE;
    let set = |w: &mut World, first: u64, pages: u64, perm| {
        let start = from + first * PAGE;
        let met =
            w.vm.vm_protect(root, start, pages * PAGE, perm, &mut alloc());
        assert_eq!(w.vm.census(), Ok(()));
        met.unwrap()
    };
    let walk = |w: &mut World| {
        w.vm.reverse_walk_begin(w.anon.object, &mut alloc())
            .unwrap()
    };
    let request = req(from, 8, Perm::RW, w.owner);

    // Split after the walk began.
    w.vm.vm_map(root, w.anon, request, &mut alloc()).unwrap();
    let mut seen = walk(&mut w);
    assert_eq!(set(&mut w, 2, 4, Perm::R), 1);
    assert_eq!(parts(&w, from).len(), 3);
    let step = w.vm.reverse_walk_step(&mut seen, ReverseAction::Unmap);
    assert!(matches!(step, Ok(ReverseStepOutcome::Applied { .. })));
    assert_eq!(parts(&w, from), []);

    // What reaches into a root slot that the protect does not lock stays apart.
    w.vm.vm_map(root, w.anon, request, &mut alloc()).unwrap();
    assert_eq!(set(&mut w, 4, 4, Perm::R), 1);
    assert_eq!(set(&mut w, 4, 4, Perm::RW), 1);
    let halves = [(0, 4, 0, Perm::RW), (4, 8, 4, Perm::RW)];
    assert_eq!(parts(&w, from), halves);

    // Joined after the walk began. The first entry was in one root slot, and what has its
    // pages now is in two, so the step needs both locks.
    let mut seen = walk(&mut w);
    assert_eq!(set(&mut w, 0, 8, Perm::RW), 2);
    assert_eq!(parts(&w, from), [(0, 8, 0, Perm::RW)]);
    let step = w.vm.reverse_walk_step(&mut seen, ReverseAction::Unmap);
    assert!(matches!(step, Ok(ReverseStepOutcome::Applied { .. })));
    let (all, len) = w.vm.last_lock_set();
    for slot in [0, 1] {
        let lock = Some(LockKind::RootSlot { space, slot });
        assert!(all[..len].contains(&lock), "{slot}");
    }
    assert_eq!(parts(&w, from), []);
    let step = w.vm.reverse_walk_step(&mut seen, ReverseAction::Unmap);
    assert!(matches!(step, Ok(ReverseStepOutcome::SkippedStale { .. })));
    assert_eq!(w.vm.census(), Ok(()));

    // Moved across root slots (and split) AFTER reverse_walk_begin MUST NOT escape revocation!
    let far = (2 << 39) + 4 * PAGE;
    w.vm.vm_map(root, w.anon, req(from, 4, Perm::RW, w.owner), &mut alloc())
        .unwrap();
    let mut moved_walk = walk(&mut w);
    w.vm.vm_move(root, from, root, far, 4 * PAGE, &mut alloc())
        .unwrap();
    w.vm.vm_protect(root, far + 2 * PAGE, 2 * PAGE, Perm::R, &mut alloc())
        .unwrap();
    let step =
        w.vm.reverse_walk_step(&mut moved_walk, ReverseAction::Unmap);
    assert!(matches!(step, Ok(ReverseStepOutcome::Applied { .. })));
    assert!(
        w.vm.object_reverse_entries(w.anon.object)
            .unwrap()
            .is_empty(),
        "vm_move + split must not escape in-flight reverse_walk Unmap"
    );
    assert_eq!(w.vm.census(), Ok(()));
}

fn discard(w: &mut World, first: u64, pages: u64) -> Result<usize, VmError> {
    let gone = w.vm.vm_discard(w.root, BASE + first * PAGE, pages * PAGE);
    assert_eq!(w.vm.census(), Ok(()));
    gone
}

/// What a program reads there, and whether its object has the page only since then.
fn read(w: &mut World, space: SpaceId, page: u64) -> (u64, bool) {
    let addr = BASE + page * PAGE;
    match w.vm.fault(space, addr, Access::Read, &mut alloc()) {
        Ok(Resolved::Mapped { frame, committed }) => {
            (w.vm.frame_content(frame).unwrap(), committed)
        }
        other => panic!("no page at {addr:#x}: {other:?}"),
    }
}

/// Store the number of the page plus 10 in it.
fn store(w: &mut World, page: u64) {
    let addr = BASE + page * PAGE;
    let got = w.vm.fault(w.space, addr, Access::Write, &mut alloc());
    let Ok(Resolved::Mapped { frame, .. }) = got else {
        panic!("no writable page at {addr:#x}: {got:?}");
    };
    w.vm.write_frame_content(frame, 10 + page).unwrap();
}

#[test]
fn fos_gmu0o_3_3_a_discarded_page_is_zero_and_the_others_stay() {
    let mut w = world();
    let (root, space) = (w.root, w.space);
    let low = mapped(&mut w, root, BASE, 3, Sharing::Private);
    mapped(&mut w, root, BASE + 4 * PAGE, 2, Sharing::Private);
    let paid = |w: &World| w.vm.region_charged(w.home).unwrap();
    for page in [0, 1, 2, 4] {
        store(&mut w, page);
    }
    // It begins and ends in the middle of a mapping. Page 3 has none, and page 5 no frame.
    let before = paid(&w);
    assert_eq!(discard(&mut w, 1, 5), Ok(3));
    assert_eq!(paid(&w), before - 3 * PAGE);
    let (all, len) = w.vm.last_lock_set();
    assert_eq!(all[..len], [Some(LockKind::RootSlot { space, slot: 0 })]);
    assert_eq!(parts(&w, BASE).len(), 2);
    assert_eq!(read(&mut w, space, 0), (10, false));
    for page in [1, 2, 4, 5] {
        assert_eq!(read(&mut w, space, page), (0, true), "{page}");
    }
    // The permission does not matter, because the program could change it.
    assert_eq!(protect(&mut w, 0, 3, Perm::None), Ok(1));
    assert_eq!(discard(&mut w, 0, 1), Ok(1));
    assert_eq!(discard(&mut w, 0, 1), Ok(0));
    assert_eq!(protect(&mut w, 0, 3, Perm::RW), Ok(1));
    assert_eq!(read(&mut w, space, 0), (0, true));

    // The same by the object, through whatever mappings.
    store(&mut w, 1);
    store(&mut w, 2);
    assert_eq!(w.vm.vmo_discard(low.object, 2, 1), Ok(1));
    assert_eq!(w.vm.census(), Ok(()));
    assert_eq!(read(&mut w, space, 1), (11, false));
    assert_eq!(read(&mut w, space, 2), (0, true));

    // A frame that a child has too goes with the last one that has it.
    store(&mut w, 0);
    let home = w.home;
    let (child, child_root) = w.vm.as_clone(space, home, &mut alloc()).unwrap();
    let before = paid(&w);
    assert_eq!(discard(&mut w, 0, 2), Ok(2));
    assert_eq!(paid(&w), before);
    assert_eq!(read(&mut w, child, 0), (10, false));
    assert_eq!(read(&mut w, child, 1), (11, false));
    assert_eq!(w.vm.vm_discard(child_root, BASE, 2 * PAGE), Ok(2));
    assert_eq!(paid(&w), before - 2 * PAGE);
    assert_eq!(w.vm.census(), Ok(()));
    assert_eq!(read(&mut w, space, 0), (0, true));
}

#[test]
fn fos_gmu0o_3_3_a_refused_discard_changes_nothing() {
    /// Pages 0 to 3 are private memory with something in it. `spoil` changes one thing, for
    /// which a discard of pages 0 to 7 is refused.
    fn refused(name: &str, error: VmError, spoil: impl FnOnce(&mut World)) {
        let mut w = world();
        let root = w.root;
        mapped(&mut w, root, BASE, 4, Sharing::Private);
        for page in 0..4 {
            store(&mut w, page);
        }
        spoil(&mut w);
        let before = kept_state(&w.vm);
        assert_eq!(discard(&mut w, 0, 8), Err(error), "{name}");
        assert_eq!(kept_state(&w.vm), before, "{name}");
    }
    /// The object of pages 0 to 3, and the frame of the last one.
    fn last(w: &World) -> (ObjectId, FrameId) {
        let (_, m) = w.vm.mappings().find(|(_, m)| m.start == BASE).unwrap();
        (m.object, w.vm.committed_frame(m.object, 3).unwrap())
    }
    let next = BASE + 4 * PAGE;
    refused("a shared mapping", VmError::Rule, |w| {
        let root = w.root;
        mapped(w, root, next, 2, Sharing::Shared);
    });
    refused("a second mapping of a page", VmError::Rule, |w| {
        let handle = ObjectHandle {
            object: last(w).0,
            rights: w.anon.rights,
        };
        let request = MapRequest {
            offset: 3 * PAGE,
            ..req(BASE + MIB, 1, Perm::R, w.owner)
        };
        w.vm.vm_map(w.root, handle, request, &mut alloc()).unwrap();
    });
    refused("a sealed object", VmError::Rights, |w| {
        let code = w.vm.vmo_seal(w.anon, true, &mut alloc()).unwrap();
        let request = req(next, 1, Perm::RX, w.owner);
        w.vm.vm_map(w.root, code, request, &mut alloc()).unwrap();
    });
    refused("memory of a device", VmError::Rule, |w| {
        let kind = ObjectKind::Physical;
        let pinned =
            w.vm.vmo_pin(w.home, 1, kind, 0x9000_0000, false, &mut alloc())
                .unwrap();
        let request = req(next, 1, Perm::RW, w.owner);
        w.vm.vm_map(w.root, pinned, request, &mut alloc()).unwrap();
    });
    refused("a pinned page", VmError::Busy, |w| {
        w.vm.frame_pin(last(w).0, 3, &mut alloc()).unwrap();
    });
    refused("a page that a CPU can still write", VmError::Busy, |w| {
        written(w, 1, BASE + 3 * PAGE);
        w.vm.begin_cow_freeze(last(w).1).unwrap();
    });
    refused("an area below", VmError::Overlap, |w| {
        w.vm.area_create(w.root, next, PAGE, AreaRights::ALL, &mut alloc())
            .unwrap();
    });

    let mut w = world();
    let rights = AreaRights::MAP.union(AreaRights::PROTECT);
    let area =
        w.vm.area_create(w.root, BASE, 4 * PAGE, rights, &mut alloc())
            .unwrap();
    let object = mapped(&mut w, area, BASE, 4, Sharing::Private).object;
    store(&mut w, 0);
    let before = kept_state(&w.vm);
    let got = w.vm.vm_discard(area, BASE, PAGE);
    assert_eq!(got, Err(VmError::Rights));
    for (start, len) in [(BASE + 1, PAGE), (BASE, PAGE - 1), (BASE, 0), (TOP, PAGE)] {
        let got = w.vm.vm_discard(w.root, start, len);
        assert_eq!(got, Err(VmError::Range), "{start:#x} {len:#x}");
    }
    for (first, pages) in [(0, 0), (0, 5), (4, 1), (u64::MAX, 2)] {
        let got = w.vm.vmo_discard(object, first, pages);
        assert_eq!(got, Err(VmError::Range), "{first} {pages}");
    }
    assert_eq!(kept_state(&w.vm), before);
    // A second mapping of other pages of the object is nobody's business.
    let handle = w.anon;
    for (start, offset) in [(BASE + MIB, 0), (BASE + 2 * MIB, 2 * PAGE)] {
        let request = MapRequest {
            offset,
            ..req(start, 2, Perm::RW, w.owner)
        };
        w.vm.vm_map(w.root, handle, request, &mut alloc()).unwrap();
    }
    let second = 2 * MIB / PAGE;
    for page in [MIB / PAGE + 1, second, second + 1] {
        store(&mut w, page);
    }
    assert_eq!(discard(&mut w, MIB / PAGE, 2), Ok(1));
    assert_eq!(discard(&mut w, second, 1), Ok(1));
    let space = w.space;
    assert_eq!(read(&mut w, space, second + 1), (11 + second, false));
}

#[test]
fn vmo_discard_bytes_overflow_still_invalidates_translation() {
    let mut w = world();
    let max_pages = u64::MAX / PAGE;
    let huge =
        w.vm.vmo_create(
            w.home,
            max_pages,
            ObjectKind::Anonymous,
            false,
            &mut alloc(),
        )
        .unwrap();
    w.vm.vm_map(w.root, huge, req(BASE, 1, Perm::RW, w.owner), &mut alloc())
        .unwrap();
    assert!(matches!(
        w.vm.fault_on_cpu(1, w.space, BASE, Access::Write, &mut alloc()),
        Ok(Resolved::Mapped { .. })
    ));
    // Discarding the full max_pages span must clamp to the mapping end without u64 wrap
    // and invalidate the live TLB translation before dropping the frame.
    assert_eq!(w.vm.vmo_discard(huge.object, 0, max_pages), Ok(1));
    assert_eq!(w.vm.census(), Ok(()));
}

#[test]
fn region_close_refuses_while_paying_for_cow_or_pinned_frames() {
    let mut vm = Vm::new();
    let r_space = vm.region_open(1 << 20, &mut alloc()).unwrap();
    let r_parent = vm.region_open(1 << 20, &mut alloc()).unwrap();
    let r_child = vm.region_open(1 << 20, &mut alloc()).unwrap();
    let (space, root) = vm.space_create(r_space, BASE, TOP, &mut alloc()).unwrap();
    let o1 = vm
        .vmo_create(r_parent, 1, ObjectKind::Anonymous, false, &mut alloc())
        .unwrap();
    vm.vm_map(root, o1, req(BASE, 1, Perm::RW, r_space), &mut alloc())
        .unwrap();
    assert!(matches!(
        vm.fault_on_cpu(1, space, BASE, Access::Write, &mut alloc()),
        Ok(Resolved::Mapped { .. })
    ));
    let o2 = vm.vmo_clone(o1, r_child, &mut alloc()).unwrap();
    vm.vm_unmap(root, BASE, PAGE, &mut alloc()).unwrap();
    vm.vmo_destroy(o1.object).unwrap();
    // r_parent still pays for the COW-shared frame retained by o2.
    assert_eq!(vm.region_close(r_parent), Err(VmError::Busy));
    assert_eq!(vm.census(), Ok(()));
    // Once o2 releases the shared frame, r_parent closes cleanly.
    vm.vmo_destroy(o2.object).unwrap();
    assert_eq!(vm.region_close(r_parent), Ok(0));
    assert_eq!(vm.census(), Ok(()));
}

#[test]
fn vmo_destroy_refuses_dma_pinned_physical_object() {
    let mut w = world();
    let phys_base = 0x10_0000;
    let o_phys =
        w.vm.vmo_pin(
            w.home,
            1,
            ObjectKind::Physical,
            phys_base,
            false,
            &mut alloc(),
        )
        .unwrap();
    let f = w.vm.frame_pin(o_phys.object, 0, &mut alloc()).unwrap();
    w.vm.external_writer_begin(f).unwrap();
    assert_eq!(w.vm.vmo_destroy(o_phys.object), Err(VmError::Busy));
    // Re-pinning the same physical frame as executable while DMA is active stays blocked.
    assert_eq!(
        w.vm.vmo_pin(w.home, 1, ObjectKind::Sealed, phys_base, true, &mut alloc()),
        Err(VmError::Overlap)
    );
    w.vm.external_writer_drain(f, None).unwrap();
    w.vm.frame_unpin(f).unwrap();
    assert_eq!(w.vm.vmo_destroy(o_phys.object), Ok(()));
    assert_eq!(w.vm.census(), Ok(()));
}
