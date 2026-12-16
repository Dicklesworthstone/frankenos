//! `NUC.05` first increment (`fos-ovzy`): the lab scenarios of `docs/spec/vm.md`.
//! Each scenario checks the expected answer, then shows a seeded wrong model
//! fails an independent check. Simulated evidence about the model only.

use fos_frame_sync::AllocBudget;
use fos_nucleus_vm::{
    AREA_BYTES, AreaId, AreaRights, CensusFault, MAPPING_BYTES, MAX_SPACE_MAPPINGS, MapRequest,
    Mapping, ObjectHandle, ObjectKind, PAGE, Perm, RegionId, Rights, Seed, Sharing, SpaceId, Vm,
    VmError,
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
        w.vm.vm_protect(spaces[1].1, BASE + MIB, 4 * PAGE, Perm::RX),
        Err(VmError::Rights)
    );
    assert_eq!(
        w.vm.vm_protect(w.root, BASE, 4 * PAGE, Perm::RW),
        Err(VmError::Rights)
    );
    assert_eq!(
        w.vm.vm_protect(w.root, BASE, 2 * PAGE, Perm::R),
        Err(VmError::Range)
    );
    assert_eq!(w.vm.vm_protect(w.root, BASE, 4 * PAGE, Perm::R), Ok(1));
    assert_eq!(w.vm.vm_protect(w.root, BASE, 4 * PAGE, Perm::RX), Ok(1));
    assert_eq!(w.vm.census(), Ok(()));

    // Seeded: protect yields RX on anonymous pages also mapped RW elsewhere.
    w.vm.seed(Seed::ProtectAllowsRx);
    assert_eq!(
        w.vm.vm_protect(spaces[1].1, BASE + MIB, 4 * PAGE, Perm::RX),
        Ok(1)
    );
    assert_eq!(
        w.vm.census(),
        Err(CensusFault::WritableExecutable {
            object: w.anon.object,
            page: 0
        })
    );
    let _ = (rw, r_anon);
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
        let _ = fu.vm.space_create(fu.home, BASE, TOP, &mut alloc()).unwrap();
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
        assert_eq!(fu.vm.census(), Ok(()), "unmap split failure at growth {nth}");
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
    assert!((3..8).contains(&unmap_failed), "{unmap_failed} unmap growth sites");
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
    assert_eq!(w.vm.vm_protect(w.root, BASE, 64 * PAGE, Perm::R), Ok(1));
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
}
