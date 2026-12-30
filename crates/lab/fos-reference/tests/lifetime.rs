use fos_reference::{
    Budget, CancelKind, Cleanup, Decision, Handle, Model, Op::*, Phase, ROOT, Refusal, Reply,
    Rights, Traffic,
};

fn rejected(world: &mut Model, op: fos_reference::Op, reason: Refusal) {
    let before = world.state().clone();
    assert_eq!(world.step(op), Err(reason));
    assert_eq!(*world.state(), before, "{op:?} mutated state on refusal");
}

fn handle(result: Result<Reply, Refusal>) -> Handle {
    match result {
        Ok(Reply::Handle(h)) => h,
        other => panic!("expected handle, got {other:?}"),
    }
}

#[test]
fn fos_twuo4_a_member_that_is_away_does_not_hold_up_the_others() {
    use fos_reference::several::Member;

    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    let mut m = Model::with_funded_close(grant(40)).unwrap();
    let mut carve = || match m.step(CarveWithGrace(ROOT, grant(10), 2)) {
        Ok(Reply::Child(region)) => region,
        other => panic!("expected a region, got {other:?}"),
    };
    let (home, other) = (carve(), carve());
    let away = Member::first(home);
    let here = m.join(home).unwrap();
    m.enter(away, other).unwrap();

    assert_eq!(m.queue_turn(away), Err(Refusal::Busy));
    m.queue_turn(here).unwrap();
    assert_eq!(m.spend_cleanup(away, 1), Err(Refusal::Busy));
    assert_eq!(m.spend_cleanup(here, 1), Err(Refusal::WrongPhase));
    m.step(Cancel(home)).unwrap();
    m.drain(home, Some(9)).unwrap();
    assert_eq!(m.spend_cleanup(away, 1), Err(Refusal::Busy));
    m.spend_cleanup(here, 1).unwrap();
    assert_eq!(m.state().accounts[home].cpu_spent, 1);
}

#[test]
fn fos_twuo4_a_member_that_exits_does_not_count_as_one_that_stays() {
    use fos_reference::several::Member;

    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    let mut m = Model::with_funded_close(grant(40)).unwrap();
    let home = match m.step(CarveBudget(ROOT, grant(10))) {
        Ok(Reply::Child(region)) => region,
        other => panic!("expected a region, got {other:?}"),
    };
    let one = Member::first(home);
    let two = m.join(home).unwrap();
    let three = m.join(home).unwrap();
    m.exit(one).unwrap();
    m.exit(two).unwrap();
    // Both are still on the list, but nobody would stay.
    assert_eq!(m.exit(three), Err(Refusal::WrongPhase));
    assert_eq!(m.finish(three), Err(Refusal::WrongPhase));
    m.exited(one).unwrap();
    m.step(Cancel(home)).unwrap();
    m.drain(home, None).unwrap();
    assert_eq!(m.finalize(home), Err(Refusal::Busy));
    m.exited(two).unwrap();
    m.finalize(home).unwrap();
}

#[test]
fn traffic_shortfalls_never_publish_partial_carves_or_charges() {
    let units = Traffic {
        io_bytes: 7,
        io_ops: 3,
        network_bytes: 11,
        audit_bytes: 5,
    };
    let root = Budget {
        cpu: 8,
        traffic: units,
        memory_guarantee: 2,
        ..Budget::cost(10)
    };
    let mut m = Model::with_funded_close(root).unwrap();
    let child = Budget { cpu: 5, ..root };
    for traffic in [
        Traffic {
            io_bytes: 8,
            ..units
        },
        Traffic { io_ops: 4, ..units },
        Traffic {
            network_bytes: 12,
            ..units
        },
        Traffic {
            audit_bytes: 6,
            ..units
        },
    ] {
        rejected(
            &mut m,
            CarveWithGrace(ROOT, Budget { traffic, ..child }, 1),
            Refusal::Exhausted,
        );
        rejected(&mut m, Charge(ROOT, traffic), Refusal::Exhausted);
    }
    // The vector fits, but the CPU debit would consume the root's close reserve.
    rejected(&mut m, CarveBudget(ROOT, root), Refusal::Exhausted);
    assert_eq!(m.step(CarveWithGrace(ROOT, child, 1)), Ok(Reply::Child(1)));
    assert_eq!(m.state().accounts[ROOT].traffic_free, Traffic::ZERO);
    assert_eq!(m.step(Charge(1, units)), Ok(Reply::Done));
    rejected(&mut m, Charge(1, units), Refusal::Exhausted);
    assert_eq!(m.step(Cancel(1)), Ok(Reply::Done));
    assert_eq!(m.step(DrainUntil(1, 9)), Ok(Reply::Done));
    rejected(&mut m, Charge(1, Traffic::ZERO), Refusal::Closing);
    for op in [FinishCleanup(1), Finalize(1), Close(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, Close(1), Refusal::WrongPhase);
    for account in &m.state().accounts {
        assert_eq!(account.traffic_spent, units);
        assert_eq!(account.traffic_free, Traffic::ZERO);
    }
}

#[test]
fn nested_guests_charge_only_the_current_scope_up_to_u64_max() {
    use fos_reference::GuestId;
    let maximum = Traffic {
        io_bytes: u64::MAX,
        io_ops: u64::MAX,
        network_bytes: u64::MAX,
        audit_bytes: u64::MAX,
    };
    let grant = |cpu| Budget {
        cpu,
        traffic: maximum,
        ..Budget::cost(0)
    };
    let mut m = Model::with_funded_close(grant(5)).unwrap();
    for id in [1, 2] {
        assert_eq!(
            m.step(CarveBudget(id - 1, grant(if id == 1 { 4 } else { 2 }))),
            Ok(Reply::Child(id))
        );
        assert_eq!(
            m.step(EnterGuest {
                home: ROOT,
                region: id
            }),
            Ok(Reply::Entered(GuestId(id - 1)))
        );
    }
    let inner = GuestId(1);
    let one = Traffic {
        io_bytes: 1,
        ..Traffic::ZERO
    };
    rejected(&mut m, ChargeGuest(GuestId(0), one), Refusal::Busy);
    rejected(&mut m, Charge(ROOT, one), Refusal::Busy);
    assert_eq!(
        m.step(ChargeGuest(
            inner,
            Traffic {
                io_bytes: u64::MAX - 1,
                ..maximum
            }
        )),
        Ok(Reply::Done)
    );
    assert_eq!(m.state().accounts[2].traffic_free, one);
    assert_eq!(m.step(ChargeGuest(inner, one)), Ok(Reply::Done));
    rejected(&mut m, ChargeGuest(inner, one), Refusal::Exhausted);
    for id in [2, 1] {
        let scope = GuestId(id - 1);
        assert_eq!(m.step(LeaveGuest(scope)), Ok(Reply::Done));
        rejected(&mut m, ChargeGuest(scope, one), Refusal::Stale);
        for op in [Cancel(id), Drain(id), Finalize(id), Close(id)] {
            assert_eq!(m.step(op), Ok(Reply::Done));
        }
        assert_eq!(m.state().accounts[id - 1].traffic_spent, maximum);
    }
    rejected(&mut m, Charge(ROOT, one), Refusal::Exhausted);
}

#[test]
fn memory_guarantees_are_carved_once_and_limits_are_inherited() {
    use Refusal::Exhausted;
    let budget = |guarantee, limit| Budget {
        memory_guarantee: guarantee,
        memory_limit: limit,
        ..Budget::cost(0)
    };
    assert!(matches!(Model::with_budget(budget(2, 1)), Err(Exhausted)));
    let mut m = Model::with_budget(budget(5, 6)).unwrap();
    rejected(&mut m, CarveBudget(ROOT, budget(3, 2)), Exhausted);
    assert_eq!(m.step(CarveBudget(ROOT, budget(4, 5))), Ok(Reply::Child(1)));
    // The limit is shared. This second request would overdraw a carved guarantee.
    rejected(&mut m, CarveBudget(ROOT, budget(2, 6)), Exhausted);
    assert_eq!(m.step(CarveBudget(ROOT, budget(1, 6))), Ok(Reply::Child(2)));
    assert_eq!(m.step(CarveBudget(1, budget(1, 9))), Ok(Reply::Child(3)));
    assert_eq!(m.state().accounts[3].grant.memory_limit, 5);
    assert_eq!(m.step(Carve(3, 0)), Ok(Reply::Child(4)));
    assert_eq!(m.state().accounts[4].grant.memory_limit, 5);
    let first = handle(m.step(Create(4, 99)));
    for _ in 0..3 {
        handle(m.step(Duplicate(first, Rights::READ)));
    }
    // The unused guarantee of region 2 still occupies the sixth unit.
    rejected(&mut m, Create(2, 1), Exhausted);
    rejected(&mut m, Duplicate(first, Rights::ALL), Exhausted);
    assert_eq!(m.step(Cancel(1)), Ok(Reply::Done));
    for id in [4, 3, 1] {
        for op in [Drain(id), Finalize(id), Close(id)] {
            assert_eq!(m.step(op), Ok(Reply::Done));
        }
        rejected(&mut m, Close(id), Refusal::WrongPhase);
        assert_eq!(m.state().accounts[id].memory_unassigned, 0);
        assert_eq!(m.state().accounts[id].memory_local, 0);
    }
    assert_eq!(m.state().accounts[ROOT].memory_unassigned, 4);
    handle(m.step(Create(2, 1)));
}

#[test]
fn memory_pressure_never_publishes_partial_debits_or_wraps() {
    use Refusal::Exhausted;
    let budget = |guarantee, limit| Budget {
        memory_guarantee: guarantee,
        memory_limit: limit,
        cpu: 4,
        ..Budget::cost(2)
    };
    let mut m = Model::with_funded_close(Budget {
        cpu: 12,
        cost: 6,
        ..budget(u64::MAX, u64::MAX)
    })
    .unwrap();
    let original = handle(m.step(Create(ROOT, 8)));
    rejected(
        &mut m,
        CarveWithGrace(ROOT, budget(u64::MAX - 1, u64::MAX), 1),
        Exhausted,
    );
    // With the last entry the object is gone too, and the guarantee can take the whole range.
    assert_eq!(m.step(Release(original)), Ok(Reply::Done));
    assert_eq!(
        m.step(CarveWithGrace(ROOT, budget(u64::MAX, u64::MAX), 1)),
        Ok(Reply::Child(1))
    );
    rejected(&mut m, Create(ROOT, 10), Exhausted);
    rejected(&mut m, Release(original), Refusal::Stale);
    assert_eq!(m.step(CarveBudget(ROOT, budget(0, 1))), Ok(Reply::Child(2)));
    rejected(&mut m, Create(2, 11), Exhausted);
    let h = handle(m.step(Create(1, 12)));
    rejected(&mut m, Transfer(h, 2), Exhausted);
    assert_eq!(m.step(Read(h)), Ok(Reply::Value(12)));
    assert_eq!(m.step(Revoke(h)), Ok(Reply::Done));
    assert_eq!(m.state().accounts[1].memory_local, 2);
    assert_eq!(m.step(Release(h)), Ok(Reply::Done));
    assert_eq!(m.state().accounts[1].memory_local, 0);
}

#[test]
fn late_guest_return_cannot_erase_the_drain_cutoff() {
    use fos_reference::GuestId;
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    for finish in [FinishCleanup(1), ExitMember(1)] {
        for tick in [5, 6, u64::MAX] {
            let mut m = Model::with_funded_close(grant(4)).unwrap();
            assert_eq!(
                m.step(CarveWithGrace(ROOT, grant(3), 1)),
                Ok(Reply::Child(1))
            );
            let enter = EnterGuest {
                home: ROOT,
                region: 1,
            };
            assert_eq!(m.step(enter), Ok(Reply::Entered(GuestId(0))));
            for op in [Cancel(1), DrainUntil(1, 5), AdvanceTo(4)] {
                assert_eq!(m.step(op), Ok(Reply::Done));
            }
            m.step(finish).unwrap();
            rejected(&mut m, Finalize(1), Refusal::Busy);
            assert_eq!(m.step(AdvanceTo(tick)), Ok(Reply::Done));
            assert!(m.state().guests[0].active);
            assert_eq!(m.step(LeaveGuest(GuestId(0))), Ok(Reply::Done));
            rejected(&mut m, Finalize(1), Refusal::ForcedFinalizationRequired);
            assert_eq!(m.state().accounts[1].cleanup, Cleanup::Expired);
        }
    }
}

#[test]
fn guest_entry_is_funded_and_return_is_per_home_and_single_use() {
    use Refusal::{Busy, Closing, Denied, Exhausted, NoRegion, Stale};
    use fos_reference::GuestId;
    let enter = |home, region| EnterGuest { home, region };
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    let mut unfunded = Model::with_budget(grant(8)).unwrap();
    unfunded.step(CarveBudget(ROOT, grant(4))).unwrap();
    rejected(&mut unfunded, enter(ROOT, 1), Denied);

    let mut m = Model::with_funded_close(grant(10)).unwrap();
    for (id, parent, cpu) in [(1, ROOT, 6), (2, 1, 3), (3, ROOT, 1), (4, ROOT, 1)] {
        assert_eq!(
            m.step(CarveBudget(parent, grant(cpu))),
            Ok(Reply::Child(id))
        );
    }
    rejected(&mut m, enter(ROOT, 99), NoRegion);
    rejected(&mut m, enter(1, 1), Denied);
    rejected(&mut m, enter(ROOT, 3), Exhausted);
    rejected(&mut m, LeaveGuest(GuestId(usize::MAX)), Stale);
    for (n, home, region) in [(0, ROOT, 1), (1, ROOT, 2), (2, 3, 1)] {
        assert_eq!(m.step(enter(home, region)), Ok(Reply::Entered(GuestId(n))));
    }
    rejected(&mut m, enter(ROOT, 1), Denied);
    rejected(&mut m, enter(4, 1), Exhausted);
    rejected(&mut m, SpendGuestCpu(GuestId(0), 0), Busy);
    rejected(&mut m, LeaveGuest(GuestId(0)), Busy);
    rejected(&mut m, SpendCpu(ROOT, 1), Busy);
    assert_eq!(m.step(LeaveGuest(GuestId(1))), Ok(Reply::Done));
    rejected(&mut m, LeaveGuest(GuestId(1)), Stale);
    assert_eq!(m.step(enter(ROOT, 2)), Ok(Reply::Entered(GuestId(3))));
    rejected(&mut m, SpendGuestCpu(GuestId(1), 0), Stale);
    assert_eq!(m.step(Cancel(1)), Ok(Reply::Done));
    rejected(&mut m, enter(4, 1), Closing);
    rejected(&mut m, SpendGuestCpu(GuestId(3), 1), Closing);
    for op in [
        Drain(1),
        Drain(2),
        LeaveGuest(GuestId(3)),
        Finalize(2),
        Close(2),
    ] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    // A different home's more recent scope cannot prevent this return.
    assert_eq!(m.step(LeaveGuest(GuestId(0))), Ok(Reply::Done));
    rejected(&mut m, Finalize(1), Busy);
    assert_eq!(m.step(LeaveGuest(GuestId(2))), Ok(Reply::Done));
    for op in [Finalize(1), Close(1), SpendCpu(ROOT, 1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    assert_eq!(m.state().accounts[ROOT].cpu_spent, 3);
    assert!(m.state().guests.iter().all(|g| !g.active));
    assert_eq!(m.state().accounts[3].phase, Phase::Open);
}

#[test]
fn guest_blocks_home_authority_and_cannot_erase_expiry() {
    use Refusal::{Busy, Closing, ForcedFinalizationRequired};
    use fos_reference::GuestId;
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    for expired in [1, 2] {
        let mut m = Model::with_funded_close(grant(10)).unwrap();
        m.step(CarveWithGrace(ROOT, grant(6), 1)).unwrap();
        m.step(CarveWithGrace(ROOT, grant(3), 1)).unwrap();
        let h = handle(m.step(Create(1, 5)));
        m.step(Reserve(1, 0)).unwrap();
        assert_eq!(
            m.step(EnterGuest { home: 1, region: 2 }),
            Ok(Reply::Entered(GuestId(0)))
        );
        for op in [
            Read(h),
            Write(h, 1),
            Revoke(h),
            Release(h),
            Duplicate(h, Rights::READ),
            Transfer(h, ROOT),
            Create(1, 0),
            Spend(1, 0),
            SpendCpu(1, 1),
            CarveBudget(1, grant(1)),
            Reserve(1, 0),
            Abort(0),
            Commit(0),
        ] {
            rejected(&mut m, op, Busy);
        }
        m.step(Cancel(expired)).unwrap();
        m.step(DrainUntil(expired, 5)).unwrap();
        if expired == 1 {
            rejected(&mut m, SpendCleanup(1, 1), Busy);
            rejected(&mut m, FinishCleanup(1), Busy);
        }
        m.step(AdvanceTo(5)).unwrap();
        rejected(&mut m, SpendGuestCpu(GuestId(0), 0), Closing);
        if expired == 1 {
            rejected(&mut m, LeaveGuest(GuestId(0)), Closing);
            assert!(m.state().guests[0].active);
        } else {
            m.step(LeaveGuest(GuestId(0))).unwrap();
            assert_eq!(m.step(Read(h)), Ok(Reply::Value(5)));
            assert_eq!(m.step(Abort(0)), Ok(Reply::Done));
        }
        rejected(&mut m, Finalize(expired), ForcedFinalizationRequired);
    }
}

#[test]
fn fixed_close_funding_precedes_publication_and_rolls_up_once() {
    use Refusal::{Busy, Closing, Exhausted};
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(1)
    };
    assert!(matches!(Model::with_funded_close(grant(0)), Err(Exhausted)));
    let mut m = Model::with_funded_close(grant(5)).unwrap();
    rejected(&mut m, Carve(ROOT, 1), Exhausted);
    rejected(&mut m, CarveBudget(ROOT, grant(5)), Exhausted);
    rejected(&mut m, CarveWithGrace(ROOT, grant(4), 4), Exhausted);
    rejected(
        &mut m,
        CarveWithGrace(ROOT, grant(u64::MAX), u64::MAX),
        Exhausted,
    );
    assert_eq!(
        m.step(CarveWithGrace(ROOT, grant(4), 1)),
        Ok(Reply::Child(1))
    );
    assert_eq!(m.step(CarveWithGrace(1, grant(2), 1)), Ok(Reply::Child(2)));
    for id in [ROOT, 1, 2] {
        let a = &m.state().accounts[id];
        assert_eq!((a.cpu_free, a.cpu_protected), (0, Some(1)));
        rejected(&mut m, SpendCpu(id, 1), Exhausted);
    }
    assert_eq!(m.step(Cancel(1)), Ok(Reply::Done));
    rejected(&mut m, CarveBudget(1, grant(1)), Closing);
    for op in [DrainUntil(1, 3), DrainUntil(2, 3), FinishCleanup(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, Finalize(1), Busy);
    for op in [
        FinishCleanup(2),
        Finalize(2),
        Close(2),
        Finalize(1),
        Close(1),
    ] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    for id in [1, 2] {
        let a = &m.state().accounts[id];
        assert_eq!((a.phase, a.cpu_protected), (Phase::Closed, Some(0)));
        rejected(&mut m, Close(id), Refusal::WrongPhase);
    }
    let root = &m.state().accounts[ROOT];
    assert_eq!(
        (root.free, root.cpu_free, root.cpu_protected, root.cpu_spent),
        (1, 2, Some(1), 2)
    );
}

#[test]
fn entry_funding_moves_atomically_without_moving_the_object() {
    use Refusal::Exhausted;
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    let mut m = Model::with_funded_close(grant(7)).unwrap();
    assert_eq!(m.step(CarveBudget(ROOT, grant(1))), Ok(Reply::Child(1)));
    assert_eq!(m.step(CarveBudget(ROOT, grant(2))), Ok(Reply::Child(2)));
    rejected(&mut m, Create(2, 0), Exhausted);
    let h = handle(m.step(Create(ROOT, 9)));
    let copy = handle(m.step(Duplicate(h, Rights::ALL)));
    rejected(&mut m, Duplicate(h, Rights::READ), Exhausted);
    rejected(&mut m, Transfer(h, 1), Exhausted);
    assert_eq!(m.step(Read(h)), Ok(Reply::Value(9)));
    // A same-owner move reuses the liability even with no ordinary CPU left.
    let moved = handle(m.step(Transfer(h, ROOT)));
    let foreign = handle(m.step(Transfer(moved, 2)));
    assert_eq!(m.state().objects[0].home, ROOT);
    assert_eq!(m.state().accounts[ROOT].cpu_protected, Some(3));
    assert_eq!(m.state().accounts[2].cpu_protected, Some(2));
    assert_eq!(m.step(Revoke(copy)), Ok(Reply::Done));
    rejected(&mut m, Duplicate(foreign, Rights::READ), Refusal::Revoked);
    assert_eq!(m.step(Release(copy)), Ok(Reply::Done));
    assert_eq!(m.state().accounts[ROOT].cpu_protected, Some(2));
    for op in [Cancel(2), Drain(2), Finalize(2), Close(2)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, Release(foreign), Refusal::Stale);
    // The other region had the last entry, so the root has the object's unit back.
    let a = &m.state().accounts[ROOT];
    assert_eq!((a.cpu_free, a.cpu_protected, a.cpu_spent), (3, Some(1), 2));
}

#[test]
fn funded_permits_refund_on_settlement_and_survive_expiry() {
    let grant = Budget {
        cpu: u64::MAX,
        ..Budget::cost(1)
    };
    let mut m = Model::with_funded_close(grant).unwrap();
    let child = Budget {
        cpu: u64::MAX - 1,
        ..grant
    };
    assert_eq!(m.step(CarveWithGrace(ROOT, child, 0)), Ok(Reply::Child(1)));
    assert_eq!(m.step(SpendCpu(1, u64::MAX - 3)), Ok(Reply::Done));
    for (ticket, op) in [(0, Commit(0)), (1, Abort(1))] {
        assert_eq!(m.step(Reserve(1, 0)), Ok(Reply::Permit(ticket)));
        rejected(&mut m, Reserve(1, 1), Refusal::Exhausted);
        assert_eq!(m.step(op), Ok(Reply::Done));
        rejected(&mut m, op, Refusal::Settled);
        assert_eq!(m.state().accounts[1].cpu_free, 1);
    }
    assert_eq!(m.step(Reserve(1, 1)), Ok(Reply::Permit(2)));
    for op in [Cancel(1), DrainUntil(1, 10), AdvanceTo(10)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, Finalize(1), Refusal::ForcedFinalizationRequired);
    let child = &m.state().accounts[1];
    assert_eq!(
        (child.cpu_free, child.cpu_protected, child.escrow),
        (0, Some(2), 1)
    );
}

#[test]
fn exit_reclaims_only_this_members_unsettled_permits_once() {
    use fos_reference::{Holder, ObligationKind};
    let mut m = Model::new(12);
    assert_eq!(m.step(Carve(ROOT, 8)), Ok(Reply::Child(1)));
    assert_eq!(m.step(Carve(ROOT, 4)), Ok(Reply::Child(2)));
    for (i, (r, n)) in [(2, 4), (1, 2), (1, 0), (1, 1), (1, 3), (1, 2)]
        .into_iter()
        .enumerate()
    {
        assert_eq!(m.step(Reserve(r, n)), Ok(Reply::Permit(i)));
    }
    rejected(&mut m, ExitMember(1), Refusal::WrongPhase);
    for op in [Commit(1), Abort(3), Cancel(1), DrainUntil(1, 7)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, FinishCleanup(1), Refusal::Busy);
    let a = &m.state().accounts[1];
    assert_eq!((a.free, a.escrow, a.spent), (1, 5, 2));
    assert_eq!(m.step(ExitMember(1)), Ok(Reply::Exited { leaked: 3 }));
    let a = &m.state().accounts[1];
    assert_eq!((a.free, a.escrow, a.spent), (6, 0, 2));
    assert_eq!(a.cleanup, Cleanup::Finished);
    assert_eq!(m.state().accounts[2].escrow, 4);
    assert_eq!(m.state().tickets[0].decision, Decision::Reserved);
    assert_eq!(m.state().tickets[1].decision, Decision::Committed);
    assert_eq!(m.state().tickets[3].decision, Decision::Aborted);
    for (ticket, amount) in [(2, 0), (4, 3), (5, 2)] {
        let t = &m.state().tickets[ticket];
        assert_eq!(
            (t.owner, t.holder, t.amount),
            (1, Holder::SoleMember(1), amount)
        );
        assert_eq!(t.kind, ObligationKind::SemaphorePermit);
        assert_eq!(t.decision, Decision::Leaked);
        rejected(&mut m, Abort(ticket), Refusal::Settled);
        rejected(&mut m, Commit(ticket), Refusal::Settled);
    }
    rejected(&mut m, ExitMember(1), Refusal::WrongPhase);
    rejected(&mut m, FinishCleanup(1), Refusal::WrongPhase);
    let history = m.state().tickets.clone();
    for op in [AdvanceTo(7), Finalize(1), Close(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    assert_eq!(m.state().tickets, history);
    assert_eq!(
        (
            m.state().accounts[ROOT].free,
            m.state().accounts[ROOT].spent
        ),
        (6, 2)
    );
    assert_eq!(m.step(Commit(0)), Ok(Reply::Done));
}

#[test]
fn exit_and_timer_have_distinct_first_winners() {
    for expired in [false, true] {
        let mut m = Model::new(u64::MAX);
        assert_eq!(m.step(Carve(ROOT, u64::MAX)), Ok(Reply::Child(1)));
        assert_eq!(m.step(Reserve(1, u64::MAX)), Ok(Reply::Permit(0)));
        for op in [Cancel(1), DrainUntil(1, 6), AdvanceTo(5)] {
            assert_eq!(m.step(op), Ok(Reply::Done));
        }
        if expired {
            assert_eq!(m.step(AdvanceTo(6)), Ok(Reply::Done));
            rejected(&mut m, ExitMember(1), Refusal::WrongPhase);
            assert_eq!(m.state().tickets[0].decision, Decision::Reserved);
            assert_eq!(m.state().accounts[1].escrow, u64::MAX);
            rejected(&mut m, Finalize(1), Refusal::ForcedFinalizationRequired);
        } else {
            assert_eq!(m.step(ExitMember(1)), Ok(Reply::Exited { leaked: 1 }));
            for op in [AdvanceTo(6), Finalize(1), Close(1)] {
                assert_eq!(m.step(op), Ok(Reply::Done));
            }
            assert_eq!(m.state().accounts[ROOT].free, u64::MAX);
            assert_eq!(m.state().tickets[0].decision, Decision::Leaked);
        }
    }
}

#[test]
fn cleanup_cpu_is_reserved_before_publication_and_returned_once() {
    use Refusal::{Closing, Exhausted, WrongPhase};
    let grant = Budget {
        cpu: 6,
        ..Budget::cost(5)
    };
    let mut m = Model::with_budget(grant).unwrap();
    rejected(&mut m, CarveWithGrace(ROOT, grant, 7), Exhausted);
    assert_eq!(m.step(CarveWithGrace(ROOT, grant, 2)), Ok(Reply::Child(1)));
    let nested = Budget { cpu: 4, ..grant };
    rejected(&mut m, CarveBudget(1, grant), Exhausted);
    rejected(&mut m, CarveWithGrace(1, grant, 2), Exhausted);
    rejected(&mut m, SpendCpu(1, 5), Exhausted);
    rejected(&mut m, SpendCleanup(1, 1), WrongPhase);
    assert_eq!(m.step(CarveWithGrace(1, nested, 3)), Ok(Reply::Child(2)));
    assert_eq!(m.step(SpendCpu(2, 1)), Ok(Reply::Done));
    rejected(&mut m, SpendCpu(2, 1), Exhausted);
    let h = handle(m.step(Create(2, 7)));
    assert_eq!(m.step(Reserve(2, 2)), Ok(Reply::Permit(0)));
    assert_eq!(m.step(Cancel(1)), Ok(Reply::Done));
    rejected(&mut m, Abort(0), Closing);
    rejected(&mut m, Release(h), Closing);
    rejected(&mut m, Drain(2), WrongPhase);
    for op in [
        DrainUntil(1, 9),
        DrainUntil(2, 8),
        SpendCleanup(1, 1),
        FinishCleanup(1),
    ] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, SpendCleanup(1, 1), WrongPhase);
    rejected(&mut m, Finalize(1), Refusal::Busy);
    rejected(&mut m, ExpireDrain(2), WrongPhase);
    // Plan §7.7: ParentCancelled (severity 4) shortened child 2's grace from 3 to 1,
    // returning the trimmed 2 units to cpu_free (conserving CPU).
    assert_eq!(m.state().accounts[2].cpu_grace, Some(1));
    assert_eq!(m.state().accounts[2].cpu_free, 2);
    rejected(&mut m, SpendCleanup(2, 2), Exhausted);
    for op in [
        Abort(0),
        Release(h),
        FinishCleanup(2),
        Finalize(2),
        Close(2),
    ] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    let a = &m.state().accounts[1];
    assert_eq!((a.cpu_free, a.cpu_grace, a.cpu_spent), (3, Some(1), 2));
    for op in [AdvanceTo(10), Finalize(1), Close(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, Close(1), WrongPhase);
    let root = &m.state().accounts[ROOT];
    assert_eq!((root.free, root.cpu_free, root.cpu_spent), (5, 4, 2));
    for child in &m.state().accounts[1..] {
        assert_eq!((child.cpu_free, child.cpu_grace), (0, None));
    }
}

#[test]
fn cleanup_stops_at_the_first_exhausted_resource() {
    use Refusal::{Closing, ForcedFinalizationRequired, WrongPhase};
    for (grace, used, at) in [(0, 0, 0), (2, 2, 0), (3, 1, 8), (u64::MAX, u64::MAX, 0)] {
        let grant = Budget {
            cpu: u64::MAX,
            ..Budget::cost(1)
        };
        let mut m = Model::with_budget(grant).unwrap();
        assert_eq!(
            m.step(CarveWithGrace(ROOT, grant, grace)),
            Ok(Reply::Child(1))
        );
        assert_eq!(m.step(Reserve(1, 1)), Ok(Reply::Permit(0)));
        let h = handle(m.step(Create(1, 7)));
        let alias = handle(m.step(Transfer(h, ROOT)));
        for op in [Cancel(1), DrainUntil(1, 8)] {
            assert_eq!(m.step(op), Ok(Reply::Done));
        }
        if grace > 0 {
            assert_eq!(m.step(SpendCleanup(1, 0)), Ok(Reply::Done));
            assert_eq!(m.step(Read(alias)), Ok(Reply::Value(7)));
            assert_eq!(m.step(SpendCleanup(1, used)), Ok(Reply::Done));
        }
        if at > 0 {
            assert_eq!(m.state().accounts[1].cleanup, Cleanup::PendingUntil(8));
            assert_eq!(m.step(AdvanceTo(at)), Ok(Reply::Done));
        }
        let a = &m.state().accounts[1];
        assert_eq!(a.cleanup, Cleanup::Expired);
        assert_eq!(
            (a.cpu_free, a.cpu_grace, a.cpu_spent),
            (u64::MAX - grace, Some(grace - used), used)
        );
        rejected(&mut m, SpendCleanup(1, 1), WrongPhase);
        rejected(&mut m, FinishCleanup(1), WrongPhase);
        rejected(&mut m, ExitMember(1), WrongPhase);
        rejected(&mut m, Abort(0), Closing);
        rejected(&mut m, Read(alias), Closing);
        rejected(&mut m, Finalize(1), ForcedFinalizationRequired);
        assert_eq!(m.step(Release(alias)), Ok(Reply::Done));
        assert_eq!(m.state().accounts[ROOT].cpu_free, 0);
        assert_eq!(m.state().tickets[0].decision, Decision::Reserved);
    }
}

#[test]
fn timed_cleanup_fences_at_the_cutoff_without_a_second_signal() {
    for (start, deadline, sample) in [
        (7, 7, 7),
        (7, 6, 7),
        (7, 10, 10),
        (7, 10, 90),
        (u64::MAX - 1, u64::MAX, u64::MAX),
    ] {
        let mut m = Model::new(3);
        assert_eq!(m.step(Carve(ROOT, 3)), Ok(Reply::Child(1)));
        let h = handle(m.step(Create(1, 17)));
        assert_eq!(m.step(Reserve(1, 1)), Ok(Reply::Permit(0)));
        for op in [AdvanceTo(start), Cancel(1), DrainUntil(1, deadline)] {
            assert_eq!(m.step(op), Ok(Reply::Done));
        }
        rejected(&mut m, DrainUntil(1, u64::MAX), Refusal::WrongPhase);
        if deadline > start {
            assert_eq!(m.step(AdvanceTo(deadline - 1)), Ok(Reply::Done));
            assert_eq!(m.step(Read(h)), Ok(Reply::Value(17)));
            rejected(&mut m, FinishCleanup(1), Refusal::Busy);
            assert_eq!(m.step(AdvanceTo(sample)), Ok(Reply::Done));
        }
        let a = &m.state().accounts[1];
        assert_eq!((a.phase, a.cleanup), (Phase::Draining, Cleanup::Expired));
        let expected_cancel = if sample >= a.grant.deadline {
            CancelKind::Deadline
        } else {
            CancelKind::User
        };
        assert_eq!(
            (a.first_cancel, a.escrow, a.free),
            (Some(expected_cancel), 1, 2)
        );
        for op in [Read(h), Release(h), Abort(0)] {
            rejected(&mut m, op, Refusal::Closing);
        }
        rejected(&mut m, FinishCleanup(1), Refusal::WrongPhase);
        rejected(&mut m, ExpireDrain(1), Refusal::WrongPhase);
        rejected(&mut m, Finalize(1), Refusal::ForcedFinalizationRequired);
    }
}

#[test]
fn completed_cleanup_cannot_expire_while_waiting_for_a_child() {
    let mut m = Model::new(3);
    assert_eq!(m.step(Carve(ROOT, 3)), Ok(Reply::Child(1)));
    assert_eq!(m.step(Carve(1, 1)), Ok(Reply::Child(2)));
    assert_eq!(m.step(Reserve(1, 0)), Ok(Reply::Permit(0)));
    let h = handle(m.step(Create(1, 5)));
    for op in [Cancel(1), DrainUntil(1, 2), DrainUntil(2, 5), AdvanceTo(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, FinishCleanup(1), Refusal::Busy);
    assert_eq!(m.step(Abort(0)), Ok(Reply::Done));
    assert_eq!(m.step(FinishCleanup(1)), Ok(Reply::Done));
    rejected(&mut m, FinishCleanup(1), Refusal::WrongPhase);
    rejected(&mut m, Finalize(1), Refusal::Busy);
    rejected(&mut m, Finalize(2), Refusal::Busy);
    assert_eq!(m.step(AdvanceTo(3)), Ok(Reply::Done));
    assert_eq!(m.state().accounts[1].cleanup, Cleanup::Finished);
    assert_eq!(m.state().accounts[2].cleanup, Cleanup::PendingUntil(5));
    rejected(&mut m, ExpireDrain(1), Refusal::WrongPhase);
    rejected(&mut m, Read(h), Refusal::Closing);
    rejected(&mut m, Release(h), Refusal::Closing);
    for op in [
        FinishCleanup(2),
        Finalize(2),
        Close(2),
        Finalize(1),
        Close(1),
    ] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    assert_eq!(m.state().accounts[ROOT].free, 3);
}

#[test]
fn deadline_cancels_only_due_work_and_preserves_first_causes() {
    let mut m = Model::new(12);
    let grant = Budget {
        deadline: 8,
        ..Budget::cost(6)
    };
    assert_eq!(m.step(CarveBudget(ROOT, grant)), Ok(Reply::Child(1)));
    assert_eq!(m.step(Carve(1, 3)), Ok(Reply::Child(2)));
    assert_eq!(m.step(Carve(ROOT, 6)), Ok(Reply::Child(3)));
    assert_eq!(m.step(Carve(1, 0)), Ok(Reply::Child(4)));
    assert_eq!(m.step(Carve(4, 0)), Ok(Reply::Child(5)));
    assert_eq!(m.step(AdvanceTo(7)), Ok(Reply::Done));
    assert_eq!(m.step(Reserve(2, 2)), Ok(Reply::Permit(0)));
    assert_eq!(m.step(Cancel(4)), Ok(Reply::Done));
    assert_eq!(m.step(Drain(4)), Ok(Reply::Done));
    assert_eq!(m.step(AdvanceTo(8)), Ok(Reply::Done));
    for id in [1, 2] {
        let a = &m.state().accounts[id];
        assert_eq!(
            (a.phase, a.first_cancel),
            (Phase::Closing, Some(CancelKind::Deadline))
        );
    }
    assert_eq!(m.state().accounts[4].phase, Phase::Draining);
    // Plan §7.7: Deadline (severity 1) strengthens earlier User (severity 0) without restarting drain,
    // while ParentCancelled (severity 4) on child 5 outranks Deadline (severity 1).
    assert_eq!(
        m.state().accounts[4].first_cancel,
        Some(CancelKind::Deadline)
    );
    assert_eq!(
        m.state().accounts[5].first_cancel,
        Some(CancelKind::ParentCancelled)
    );
    rejected(&mut m, Commit(0), Refusal::Closing);
    rejected(&mut m, CarveBudget(1, grant), Refusal::Closing);
    rejected(&mut m, CarveBudget(3, grant), Refusal::DeadlineElapsed);
    rejected(&mut m, AdvanceTo(7), Refusal::ClockRegression);
    assert_eq!(m.step(Spend(3, 6)), Ok(Reply::Done));
    assert_eq!(m.step(Drain(2)), Ok(Reply::Done));
    assert_eq!(m.step(AdvanceTo(40)), Ok(Reply::Done));
    assert_eq!(m.step(Abort(0)), Ok(Reply::Done));
    let stable = m.state().clone();
    assert_eq!(m.step(AdvanceTo(40)), Ok(Reply::Done));
    assert_eq!(m.state(), &stable);
}

#[test]
fn clock_boundaries_never_open_expired_work_or_wrap() {
    let mut zero = Model::with_budget(Budget {
        deadline: 0,
        ..Budget::cost(1)
    })
    .unwrap();
    assert_eq!(
        zero.state().accounts[ROOT].first_cancel,
        Some(CancelKind::Deadline)
    );
    rejected(&mut zero, Spend(ROOT, 1), Refusal::Closing);
    let mut m = Model::new(1);
    assert_eq!(m.step(AdvanceTo(u64::MAX - 1)), Ok(Reply::Done));
    assert_eq!(m.step(Carve(ROOT, 1)), Ok(Reply::Child(1)));
    assert_eq!(m.step(AdvanceTo(u64::MAX)), Ok(Reply::Done));
    rejected(&mut m, AdvanceTo(0), Refusal::ClockRegression);
    rejected(&mut m, Reserve(1, 1), Refusal::Closing);
    for op in [Drain(ROOT), Drain(1), Finalize(1), Close(1), Finalize(ROOT)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, Close(ROOT), Refusal::Denied);
    assert_eq!(m.state().accounts[ROOT].free, 1);
}

#[test]
fn vector_carve_is_atomic_and_returns_only_unused_units() {
    let root = Budget {
        cpu: 6,
        priority_ceiling: 4,
        deadline: 90,
        ..Budget::cost(12)
    };
    let mut m = Model::with_budget(root).unwrap();
    let request = Budget {
        cpu: 4,
        priority_ceiling: 9,
        deadline: 70,
        ..Budget::cost(5)
    };
    assert_eq!(m.step(CarveBudget(ROOT, request)), Ok(Reply::Child(1)));
    let parent = &m.state().accounts[ROOT];
    assert_eq!((parent.free, parent.cpu_free), (7, 2));
    assert_eq!(
        m.state().accounts[1].grant,
        Budget {
            priority_ceiling: 4,
            ..request
        }
    );
    for (cost, cpu) in [(8, 1), (1, 3)] {
        rejected(
            &mut m,
            CarveBudget(
                ROOT,
                Budget {
                    cost,
                    cpu,
                    ..request
                },
            ),
            Refusal::Exhausted,
        );
    }
    rejected(&mut m, SpendCpu(1, 5), Refusal::Exhausted);
    for op in [Spend(1, 2), SpendCpu(1, 1), Cancel(1), Drain(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, SpendCpu(1, 0), Refusal::Closing);
    let child = &m.state().accounts[1];
    assert_eq!((child.free, child.cpu_free), (3, 3));
    for op in [Finalize(1), Close(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, Close(1), Refusal::WrongPhase);
    let parent = &m.state().accounts[ROOT];
    assert_eq!(
        (parent.free, parent.cpu_free, parent.spent, parent.cpu_spent),
        (10, 5, 2, 1)
    );
}

#[test]
fn nested_carves_cannot_restore_an_ancestor_ceiling_or_deadline() {
    let mut m = Model::with_budget(Budget {
        cpu: u64::MAX,
        ..Budget::cost(1)
    })
    .unwrap();
    let cap = Budget {
        cpu: u64::MAX,
        priority_ceiling: 2,
        deadline: 13,
        ..Budget::cost(1)
    };
    let raise = Budget {
        priority_ceiling: 8,
        deadline: 14,
        ..cap
    };
    assert_eq!(m.step(CarveBudget(0, cap)), Ok(Reply::Child(1)));
    assert_eq!(m.step(CarveBudget(1, raise)), Ok(Reply::Child(2)));
    assert_eq!(m.state().accounts[2].grant, cap);
    assert_eq!(m.step(Carve(2, 1)), Ok(Reply::Child(3)));
    assert_eq!(m.state().accounts[3].grant, Budget { cpu: 0, ..cap });
    for op in [
        SpendCpu(2, u64::MAX),
        Cancel(1),
        Drain(1),
        Drain(2),
        Drain(3),
        Finalize(3),
        Close(3),
        Finalize(2),
        Close(2),
        Finalize(1),
        Close(1),
    ] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    let root = &m.state().accounts[ROOT];
    assert_eq!((root.free, root.cpu_free, root.cpu_spent), (1, 0, u64::MAX));
}

#[test]
fn expired_drain_never_fabricates_settlement_or_retirement() {
    let mut m = Model::new(5);
    assert_eq!(m.step(Carve(ROOT, 5)), Ok(Reply::Child(1)));
    let h = handle(m.step(Create(1, 31)));
    assert_eq!(m.step(Reserve(1, 1)), Ok(Reply::Permit(0)));
    rejected(&mut m, ExpireDrain(1), Refusal::WrongPhase);
    assert_eq!(m.step(Cancel(1)), Ok(Reply::Done));
    assert_eq!(m.step(Drain(1)), Ok(Reply::Done));
    assert_eq!(m.step(Read(h)), Ok(Reply::Value(31)));
    assert_eq!(m.step(ExpireDrain(1)), Ok(Reply::Done));
    rejected(&mut m, ExpireDrain(1), Refusal::WrongPhase);
    for op in [
        Read(h),
        Write(h, 99),
        Revoke(h),
        Release(h),
        Abort(0),
        Commit(0),
    ] {
        rejected(&mut m, op, Refusal::Closing);
    }
    rejected(&mut m, Finalize(1), Refusal::ForcedFinalizationRequired);
    rejected(&mut m, Close(1), Refusal::WrongPhase);
    let a = &m.state().accounts[1];
    assert_eq!(a.cleanup, Cleanup::Expired);
    assert_eq!(
        (a.phase, a.free, a.escrow, a.spent),
        (Phase::Draining, 4, 1, 0)
    );
    assert_eq!(m.state().tickets[0].decision, Decision::Reserved);
    assert_eq!(m.state().accounts[ROOT].free, 0);
}

#[test]
fn twelve_units_and_an_aborted_reservation() {
    let mut m = Model::new(12);
    assert_eq!(m.step(Carve(ROOT, 5)), Ok(Reply::Child(1)));
    rejected(&mut m, Carve(ROOT, 8), Refusal::Exhausted);
    assert_eq!(m.step(Spend(1, 2)), Ok(Reply::Done));
    let original = handle(m.step(Create(1, 17)));
    let alias = handle(m.step(Duplicate(original, Rights::READ)));
    rejected(&mut m, Write(alias, 44), Refusal::Denied);
    assert_eq!(m.step(Read(alias)), Ok(Reply::Value(17)));
    assert_eq!(m.step(Reserve(1, 1)), Ok(Reply::Permit(0)));
    let child = &m.state().accounts[1];
    assert_eq!((child.free, child.spent, child.escrow), (2, 2, 1));
    assert_eq!(m.step(Cancel(1)), Ok(Reply::Done));
    rejected(&mut m, Commit(0), Refusal::Closing);
    assert_eq!(m.step(Drain(1)), Ok(Reply::Done));
    rejected(&mut m, Finalize(1), Refusal::Busy);
    assert_eq!(m.step(Abort(0)), Ok(Reply::Done));
    rejected(&mut m, Abort(0), Refusal::Settled);
    assert_eq!(m.step(Finalize(1)), Ok(Reply::Done));
    assert_eq!(m.step(Close(1)), Ok(Reply::Done));
    rejected(&mut m, Close(1), Refusal::WrongPhase);
    rejected(&mut m, Read(original), Refusal::Stale);
    rejected(&mut m, Read(alias), Refusal::Stale);
    let state = m.state();
    assert_eq!((state.accounts[0].free, state.accounts[0].spent), (10, 2));
    assert_eq!(state.accounts[1].phase, Phase::Closed);
    assert_eq!(state.tickets[0].decision, Decision::Aborted);
    assert!(state.entries.is_empty());
    assert!(state.objects[0].revoked);
}

#[test]
fn slot_reuse_and_revocation_do_not_resurrect_rights() {
    let mut m = Model::new(1);
    let first = handle(m.step(Create(ROOT, 1)));
    let limited = handle(m.step(Duplicate(first, Rights::READ.with(Rights::DUPLICATE))));
    let clone = handle(m.step(Duplicate(limited, Rights::ALL)));
    rejected(&mut m, Write(clone, 8), Refusal::Denied);
    rejected(&mut m, Revoke(limited), Refusal::Denied);
    assert_eq!(m.step(Write(first, 8)), Ok(Reply::Done));
    assert_eq!(m.step(Read(clone)), Ok(Reply::Value(8)));
    assert_eq!(m.step(Release(clone)), Ok(Reply::Done));
    let fresh = handle(m.step(Create(ROOT, 4)));
    assert_eq!(fresh.slot, clone.slot);
    assert!(fresh.generation > clone.generation);
    rejected(&mut m, Release(clone), Refusal::Stale);
    assert_eq!(m.step(Revoke(first)), Ok(Reply::Done));
    rejected(&mut m, Read(limited), Refusal::Revoked);
    assert_eq!(m.step(Read(fresh)), Ok(Reply::Value(4)));

    // Rehome moves object home, memory_local, and teardown reserve without changing holder/rights;
    // refuses missing REHOME right, unfunded destination, closing region, and revoked objects.
    let mut rm = Model::with_funded_close(Budget {
        cost: 12,
        cpu: 12,
        memory_guarantee: 4,
        memory_limit: 8,
        ..Budget::cost(12)
    })
    .unwrap();
    assert_eq!(
        rm.step(CarveBudget(
            ROOT,
            Budget {
                cost: 4,
                cpu: 4,
                memory_guarantee: 2,
                memory_limit: 4,
                ..Budget::cost(4)
            }
        )),
        Ok(Reply::Child(1))
    );
    assert_eq!(
        rm.step(CarveBudget(
            ROOT,
            Budget {
                cost: 4,
                cpu: 4,
                memory_guarantee: 1,
                memory_limit: 3,
                ..Budget::cost(4)
            }
        )),
        Ok(Reply::Child(2))
    );
    assert_eq!(
        rm.step(CarveBudget(
            ROOT,
            Budget {
                cost: 2,
                cpu: 2,
                memory_guarantee: 0,
                memory_limit: 1,
                ..Budget::cost(2)
            }
        )),
        Ok(Reply::Child(3))
    );
    let obj_h = handle(rm.step(Create(1, 99)));
    let no_rehome = handle(rm.step(Duplicate(obj_h, Rights::READ.with(Rights::TRANSFER))));
    let can_rehome = handle(rm.step(Transfer(obj_h, 2)));
    let moved_no_rehome = handle(rm.step(Transfer(no_rehome, 3)));
    rejected(&mut rm, Rehome(moved_no_rehome), Refusal::Denied);
    let before_entry = rm.state().entries[&can_rehome.slot];
    assert_eq!(rm.step(Rehome(can_rehome)), Ok(Reply::Done));
    assert_eq!(rm.state().objects[0].home, 2);
    assert_eq!(rm.state().entries[&can_rehome.slot], before_entry);
    assert_eq!(
        (
            rm.state().accounts[1].memory_local,
            rm.state().accounts[2].memory_local
        ),
        (0, 2)
    );
    assert_eq!(
        (
            rm.state().accounts[1].cpu_protected,
            rm.state().accounts[2].cpu_protected
        ),
        (Some(1), Some(3))
    );
    // Same-home rehome is an idempotent no-op.
    assert_eq!(rm.step(Rehome(can_rehome)), Ok(Reply::Done));
    // Unfunded destination (region 3 has memory_limit = 1, already used by the entry) refuses Exhausted.
    assert_eq!(rm.step(Release(moved_no_rehome)), Ok(Reply::Done));
    let in_poor = handle(rm.step(Transfer(can_rehome, 3)));
    rejected(&mut rm, Rehome(in_poor), Refusal::Exhausted);
    // Closing target refuses Closing.
    assert_eq!(rm.step(Cancel(3)), Ok(Reply::Done));
    rejected(&mut rm, Rehome(in_poor), Refusal::Closing);
}

#[test]
fn committed_cost_rolls_up_once_and_cancel_stays_in_its_subtree() {
    let mut m = Model::new(u64::MAX);
    for (p, amount, id) in [(0, u64::MAX - 5, 1), (0, 5, 2), (1, 13, 3)] {
        assert_eq!(m.step(Carve(p, amount)), Ok(Reply::Child(id)));
    }
    assert_eq!(m.step(Reserve(3, 13)), Ok(Reply::Permit(0)));
    rejected(&mut m, Spend(3, 1), Refusal::Exhausted);
    assert_eq!(m.step(Commit(0)), Ok(Reply::Done));
    rejected(&mut m, Abort(0), Refusal::Settled);
    assert_eq!(m.step(Cancel(1)), Ok(Reply::Done));
    assert_eq!(m.step(Drain(1)), Ok(Reply::Done));
    rejected(&mut m, Finalize(1), Refusal::Busy);
    rejected(&mut m, Carve(3, 0), Refusal::Closing);
    assert_eq!(m.step(Spend(2, 1)), Ok(Reply::Done));
    for op in [Drain(3), Finalize(3), Close(3), Finalize(1), Close(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    let root = &m.state().accounts[ROOT];
    assert_eq!((root.free, root.spent), (u64::MAX - 18, 13));
    assert_eq!(m.state().accounts[2].phase, Phase::Open);
}

#[test]
fn even_a_zero_cost_reservation_blocks_retirement() {
    let mut m = Model::new(0);
    assert_eq!(m.step(Carve(0, 0)), Ok(Reply::Child(1)));
    assert_eq!(m.step(Reserve(1, 0)), Ok(Reply::Permit(0)));
    for op in [Cancel(1), Drain(1)] {
        assert_eq!(m.step(op), Ok(Reply::Done));
    }
    rejected(&mut m, Finalize(1), Refusal::Busy);
    rejected(&mut m, Abort(1), Refusal::NoTicket);
    rejected(&mut m, Cancel(ROOT), Refusal::Denied);
    rejected(&mut m, Create(100, 0), Refusal::NoRegion);
}

/// UCR-21: the upstream kernel-profile fixture (asupersync_v4_formal_semantics.md §12, copied
/// byte for byte from asupersync tests/fixtures/kernel_profile). Every operation must give the
/// hand-computed result, every refusal must leave the state unchanged (K2), and conservation (K6)
/// and attribute monotonicity (K7) must hold on this model after every step.
#[test]
fn upstream_kernel_profile_fixture_replays_on_the_reference_model() {
    const FIXTURE: &str = include_str!("fixtures/ucr21_cases.txt");
    let (mut rules, mut cited) = (Vec::new(), std::collections::BTreeSet::new());
    let (mut cases, mut ops, mut refusals, mut expects) = (0, 0, 0, 0);
    let mut handles = std::collections::BTreeMap::<String, Handle>::new();
    let (mut case, mut world) = (String::new(), None::<Model>);
    for (index, raw) in FIXTURE.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = format!("{case} line {}", index + 1);
        let words: Vec<&str> = line.split_whitespace().collect();
        let (op, want) = match words.iter().position(|w| *w == "=>") {
            Some(i) => (&words[..i], &words[i + 1..]),
            None => (&words[..], &[][..]),
        };
        let int = |w: &str| -> u64 { kp_number(w, &at) };
        match op[0] {
            "rules" => rules = op[1..].to_vec(),
            "case" => {
                (case, world) = (op[1].to_owned(), None);
                cited.extend(op[2..].iter().copied());
                handles.clear();
                cases += 1;
            }
            "root" => world = Some(Model::with_budget(kp_budget(&op[1..], &at)).expect(&at)),
            "expect" => {
                kp_expect(world.as_ref().expect(&at).state(), &op[1..], &at);
                expects += 1;
            }
            name => {
                let m = world
                    .as_mut()
                    .unwrap_or_else(|| panic!("{at}: op before root"));
                let r = || int(op[1]) as usize;
                let step = match (name, op.get(2).copied()) {
                    ("carve", _) => match kp_key(&op[2..], "grace", &at) {
                        Some(g) => CarveWithGrace(r(), kp_budget(&op[2..], &at), g),
                        None => CarveBudget(r(), kp_budget(&op[2..], &at)),
                    },
                    ("spend", Some("cost")) => Spend(r(), int(op[3])),
                    ("spend", Some("cpu")) => SpendCpu(r(), int(op[3])),
                    ("reserve", _) => Reserve(r(), int(op[2])),
                    ("cancel", _) => Cancel(r()),
                    ("drain", _) => Drain(r()),
                    ("drain_pending", _) => DrainUntil(r(), u64::MAX),
                    ("spend_cleanup", _) => SpendCleanup(r(), int(op[2])),
                    ("exit_member", _) => ExitMember(r()),
                    ("finalize", _) => Finalize(r()),
                    ("close", _) => Close(r()),
                    ("create", _) => Create(r(), int(op[2])),
                    ("transfer", _) => Transfer(handles[op[1]], int(op[2]) as usize),
                    ("read", _) => Read(handles[op[1]]),
                    _ => panic!("{at}: unknown operation {line}"),
                };
                let before = m.state().clone();
                let got = m.step(step);
                let n = || int(want[1]);
                match (want[0], got) {
                    ("ok", Ok(Reply::Done)) => {}
                    ("child", Ok(Reply::Child(c))) if c as u64 == n() => {}
                    ("permit", Ok(Reply::Permit(t))) if t as u64 == n() => {}
                    ("exited", Ok(Reply::Exited { leaked })) if leaked as u64 == n() => {}
                    ("value", Ok(Reply::Value(v))) if v == n() => {}
                    ("handle", Ok(Reply::Handle(h))) => {
                        handles.insert(want[1].to_owned(), h);
                    }
                    ("refused", Err(e)) if e == kp_refusal(want[1], &at) => {
                        assert_eq!(*m.state(), before, "{at}: refusal changed the state");
                        refusals += 1;
                    }
                    (_, got) => panic!("{at}: {line} gave {got:?}"),
                }
                kp_invariants(m.state(), &at);
                ops += 1;
            }
        }
    }
    let rules: std::collections::BTreeSet<&str> = rules.into_iter().collect();
    assert_eq!(rules.len(), 11, "the annex names K1-K11");
    assert_eq!(cited, rules, "every annex rule needs a replayed case");
    assert_eq!(
        (cases, ops, refusals, expects),
        (6, 46, 12, 21),
        "missing or extra fixture lines"
    );
}

fn kp_number(word: &str, at: &str) -> u64 {
    if word == "inf" {
        return u64::MAX;
    }
    word.parse()
        .unwrap_or_else(|_| panic!("{at}: not a number: {word}"))
}

fn kp_key(args: &[&str], key: &str, at: &str) -> Option<u64> {
    args.iter().find_map(|a| {
        let (k, v) = a
            .split_once('=')
            .unwrap_or_else(|| panic!("{at}: not key=value: {a}"));
        (k == key).then(|| kp_number(v, at))
    })
}

fn kp_budget(args: &[&str], at: &str) -> Budget {
    let mut grant = Budget::cost(kp_key(args, "cost", at).expect(at));
    grant.cpu = kp_key(args, "cpu", at).expect(at);
    if let Some(ceiling) = kp_key(args, "ceiling", at) {
        grant.priority_ceiling = u8::try_from(ceiling).expect(at);
    }
    if let Some(deadline) = kp_key(args, "deadline", at) {
        grant.deadline = deadline;
    }
    grant
}

fn kp_refusal(code: &str, at: &str) -> Refusal {
    match code {
        "exhausted" => Refusal::Exhausted,
        "closing" => Refusal::Closing,
        "busy" => Refusal::Busy,
        "wrong_phase" => Refusal::WrongPhase,
        "forced_finalization_required" => Refusal::ForcedFinalizationRequired,
        "stale" => Refusal::Stale,
        "revoked" => Refusal::Revoked,
        _ => panic!("{at}: unknown refusal {code}"),
    }
}

fn kp_expect(state: &fos_reference::State, args: &[&str], at: &str) {
    let r: usize = args[0].parse().expect(at);
    let a = &state.accounts[r];
    for check in &args[1..] {
        let (field, want) = check.split_once('=').expect(at);
        let got = match field {
            "phase" => {
                let phase = match a.phase {
                    Phase::Open => "open",
                    Phase::Closing => "closing",
                    Phase::Draining => "draining",
                    Phase::Finalizing => "finalizing",
                    Phase::Closed => "closed",
                };
                assert_eq!(phase, want, "{at}: region {r} phase");
                continue;
            }
            "free.cost" => a.free,
            "free.cpu" => a.cpu_free,
            "spent.cost" => a.spent,
            "spent.cpu" => a.cpu_spent,
            "escrow.cost" => a.escrow,
            "ceiling" => u64::from(a.grant.priority_ceiling),
            "deadline" => a.grant.deadline,
            _ => panic!("{at}: unknown field {field}"),
        };
        assert_eq!(got, kp_number(want, at), "{at}: region {r} {field}");
    }
}

/// K6 and K7 over live regions, computed from this model's own accounts.
fn kp_invariants(state: &fos_reference::State, at: &str) {
    for (r, a) in state.accounts.iter().enumerate() {
        if a.phase == Phase::Closed {
            continue;
        }
        let children = state
            .accounts
            .iter()
            .filter(|c| c.parent == Some(r) && c.phase != Phase::Closed);
        let (cost, cpu) = children.fold((0, 0), |(x, y), c| (x + c.grant.cost, y + c.grant.cpu));
        let held_cpu = a.cpu_free + a.cpu_grace.unwrap_or(0) + a.cpu_protected.unwrap_or(0);
        assert_eq!(
            a.grant.cost,
            a.free + a.escrow + a.spent + cost,
            "{at}: K6 cost in {r}"
        );
        assert_eq!(
            a.grant.cpu,
            held_cpu + a.cpu_spent + cpu,
            "{at}: K6 cpu in {r}"
        );
        if let Some(p) = a.parent {
            let parent = &state.accounts[p].grant;
            assert!(
                a.grant.priority_ceiling <= parent.priority_ceiling,
                "{at}: K7 ceiling in {r}"
            );
            assert!(
                a.grant.deadline <= parent.deadline,
                "{at}: K7 deadline in {r}"
            );
        }
    }
}

#[test]
fn fos_gmu0o_9_reference_eleven_kinds_severity_commutativity_and_grace() {
    use fos_reference::{CancelRequest, CancelSubReason, PLAN_7_7_CANCEL_TABLE, grace_cap};

    assert_eq!(CancelKind::ALL.len(), 11);
    assert_eq!(PLAN_7_7_CANCEL_TABLE.len(), 11);

    let all_subs = [
        None,
        Some(CancelSubReason::Revoked),
        Some(CancelSubReason::OutOfMemory),
        Some(CancelSubReason::ComponentFault),
    ];
    let mut pool = Vec::new();
    for k in CancelKind::ALL {
        for s in all_subs {
            pool.push(CancelRequest::new(k, s));
        }
    }
    for &a in &pool {
        assert_eq!(a.strengthen(a), a);
        for &b in &pool {
            assert_eq!(a.strengthen(b), b.strengthen(a));
        }
    }

    let mut rng = 0xF059_0009_ABCD_EF01u64;
    for _ in 0..128 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let grace = 8 + (rng % 49);
        let len = 2 + (rng as usize % 4);
        let mut set = Vec::with_capacity(len);
        for _ in 0..len {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            set.push(pool[(rng as usize) % pool.len()]);
        }
        let run = |seq: &[CancelRequest]| {
            let root = Budget {
                cpu: grace + 16,
                ..Budget::cost(8)
            };
            let child = Budget {
                cpu: grace + 4,
                ..Budget::cost(4)
            };
            let mut m = Model::with_funded_close(root).unwrap();
            assert_eq!(
                m.step(CarveWithGrace(ROOT, child, grace)),
                Ok(Reply::Child(1))
            );
            let reserve = m.state().accounts[1].cpu_protected;
            for &r in seq {
                assert_eq!(
                    m.step(CancelWith {
                        region: 1,
                        kind: r.kind,
                        sub_reason: r.sub_reason,
                    }),
                    Ok(Reply::Done)
                );
                assert_eq!(m.state().accounts[1].cpu_protected, reserve);
                kp_invariants(m.state(), "fos_gmu0o_9");
            }
            let a = &m.state().accounts[1];
            (
                a.first_cancel,
                a.cancel_sub_reason,
                a.cpu_grace,
                a.cpu_protected,
            )
        };
        let fwd = run(&set);
        let mut rev = set.clone();
        rev.reverse();
        let bwd = run(&rev);
        let mut dup = set.clone();
        dup.push(set[0]);
        let rep = run(&dup);
        assert_eq!(fwd, bwd);
        assert_eq!(fwd, rep);
    }

    // Negative control: first-request-wins diverges on [User, Shutdown] vs [Shutdown, User].
    let u = CancelRequest::of(CancelKind::User);
    let s = CancelRequest::new(CancelKind::Shutdown, Some(CancelSubReason::OutOfMemory));
    assert_eq!(u.strengthen(s), s.strengthen(u));
    assert_ne!(grace_cap(16, u), grace_cap(16, s));

    consumer_device_resumes_oob_returns_stale_and_installed_requires_installing_stage();
    a_use_stays_with_its_region();
}

/// A device that works keeps the region that pays for it from closing. So only that region lets one
/// go on, and only by a handle to the same part of the object.
fn a_use_stays_with_its_region() {
    use fos_reference::several::Member;
    use fos_reference::several::objects::{Condition, Kind, Marks, Thing};

    let grant = |cost| Budget {
        cpu: 64 * cost,
        ..Budget::cost(cost)
    };
    let mut m = Model::with_funded_close(grant(2)).expect("funded root");
    let who = Member::first(ROOT);
    let table = m.make_table(ROOT, 16, 8).expect("table");
    let below = m.open_below(who, grant(1), None).expect("child");
    let thing = Thing {
        kind: Kind::Memory,
        home: ROOT,
        label: 0,
        value: 0,
        pages: 0,
        pinned: false,
        custody: false,
        condition: Condition::Live,
        behind: None,
        region: None,
    };
    let all = Rights::READ
        .with(Rights::DMA)
        .with(Rights::DUPLICATE)
        .with(Rights::DERIVE);
    let accepts = all.with(Rights::ACCEPT_ENTRY);
    let made = m.make(who, table, thing, accepts, Marks::default());
    assert_eq!(made, Err(Refusal::Denied), "only a region takes entries");
    let (_, plain) = m
        .make(who, table, thing, all, Marks::default())
        .expect("object");
    let (_, derived, _) = m.derive((who, table, plain), all, true).expect("cell");

    let mut uses = |handle, needs, region| {
        let id = m.register((who, table, handle), needs, region, false);
        let id = id.expect("use");
        assert_eq!(m.installed(id), Ok(false));
        id
    };
    let own = uses(plain, Rights::DMA, ROOT);
    let other = uses(plain, Rights::DMA, below);
    let buffer = uses(plain, Rights::READ, ROOT);
    let behind = uses(derived, Rights::DMA, ROOT);
    for (handle, id, want) in [
        (plain, other, Err(Refusal::Denied)),
        (plain, buffer, Err(Refusal::WrongKind)),
        (plain, behind, Err(Refusal::Denied)),
        (derived, own, Err(Refusal::Denied)),
        (plain, own, Ok(())),
        (derived, behind, Ok(())),
    ] {
        assert_eq!(m.device_resumes((who, table, handle), id), want);
    }

    // What is bound to its owner is for no other region, and a handle that is good for one call
    // leaves no use behind.
    let free = Marks::default();
    #[rustfmt::skip]
    let cases = [
        (Marks { borrowed: true, ..free }, false, true),
        (Marks { per_activation: true, ..free }, false, true),
        (Marks { custody: true, ..free }, false, true),
        (Marks { nondelegable: true, ..free }, false, true),
        (free, true, true),
        (Marks { once: true, ..free }, false, false),
    ];
    for (marks, custody, own) in cases {
        let thing = Thing { custody, ..thing };
        let (_, handle) = m
            .make(who, table, thing, Rights::READ, marks)
            .expect("object");
        let mut register = |region| m.register((who, table, handle), Rights::READ, region, false);
        assert_eq!(register(below), Err(Refusal::Denied), "{marks:?}");
        assert_eq!(register(ROOT).is_ok(), own, "{marks:?}");
    }
}

fn consumer_device_resumes_oob_returns_stale_and_installed_requires_installing_stage() {
    use fos_reference::several::Member;
    use fos_reference::several::consumers::Stage;
    use fos_reference::several::objects::{Condition, Kind, Marks, Thing};

    let grant = Budget {
        cpu: 32,
        memory_guarantee: 16,
        memory_limit: 16,
        ..Budget::cost(16)
    };
    let mut m = Model::with_funded_close(grant).expect("funded root");
    let who = Member::first(ROOT);
    let table = m.make_table(ROOT, 8, 8).expect("table");
    let dma_rights = Rights::READ.with(Rights::DMA).with(Rights::REVOKE);
    let mem_thing = Thing {
        kind: Kind::Memory,
        home: ROOT,
        label: 0,
        value: 0,
        pages: 1,
        pinned: false,
        custody: false,
        condition: Condition::Live,
        behind: None,
        region: None,
    };
    let (_, h1) = m
        .make(who, table, mem_thing, dma_rights, Marks::default())
        .expect("make obj1");
    let (_, h2) = m
        .make(who, table, mem_thing, dma_rights, Marks::default())
        .expect("make obj2");

    // Planted negative 1: out-of-bounds consumer id returns Err(Stale) instead of panicking.
    assert_eq!(m.device_resumes((who, table, h1), 0), Err(Refusal::Stale));
    assert_eq!(m.device_resumes((who, table, h1), 99), Err(Refusal::Stale));

    // Positive control: Installing -> Installed -> device_resumes -> device_done -> Claimed -> Ended.
    let cid = m
        .register((who, table, h1), Rights::DMA, ROOT, false)
        .expect("register consumer");
    assert_eq!(m.consumers()[cid].stage, Stage::Installing);
    assert_eq!(m.installed(cid), Ok(false));
    assert_eq!(m.consumers()[cid].stage, Stage::Installed);

    // Planted negative 2: repeat installed() on Installed must fail with WrongPhase.
    assert_eq!(m.installed(cid), Err(Refusal::WrongPhase));
    assert_eq!(m.consumers()[cid].stage, Stage::Installed);

    // Wrong-object handle still returns Denied before Stale.
    assert_eq!(
        m.device_resumes((who, table, h2), cid),
        Err(Refusal::Denied)
    );
    assert_eq!(m.device_resumes((who, table, h1), cid), Ok(()));
    assert!(m.consumers()[cid].device);
    assert_eq!(m.device_done(cid), Ok(()));
    assert!(!m.consumers()[cid].device);

    // Planted negative 3: once Claimed, calling installed() again must fail with WrongPhase
    // and must NOT revert Stage::Claimed back to Stage::Installed (preserving single-claim teardown).
    assert_eq!(m.claim(cid), Ok(()));
    assert_eq!(m.consumers()[cid].stage, Stage::Claimed);
    assert_eq!(m.installed(cid), Err(Refusal::WrongPhase));
    assert_eq!(m.consumers()[cid].stage, Stage::Claimed);
    assert_eq!(m.claim(cid), Err(Refusal::Busy));

    assert_eq!(m.end_use(cid), Ok(()));
    assert_eq!(m.consumers()[cid].stage, Stage::Ended);
    assert_eq!(
        m.device_resumes((who, table, h2), cid),
        Err(Refusal::Denied)
    );
    assert_eq!(m.device_resumes((who, table, h1), cid), Err(Refusal::Stale));
    check_monotonic_rejects_regressed_label_epoch_and_forged_interned_id();
}

fn check_monotonic_rejects_regressed_label_epoch_and_forged_interned_id() {
    use fos_reference::cx::{RefCxLimits, RefEffects, RefLabelSet, RefMode, check_monotonic};

    let parent = RefCxLimits {
        effects: RefEffects(0x1f),
        deadline: 1000,
        priority: 5,
        budget_cost: 100,
        budget_cpu: 500,
        labels: RefLabelSet::new(2, 8, 0x01, 5),
        mode: RefMode::Strict,
    };
    let valid_child = RefCxLimits {
        labels: parent.labels.join(RefLabelSet::new(3, 6, 0x04, 7)),
        ..parent
    };
    assert_eq!(check_monotonic(&parent, &valid_child), Ok(()));

    // Planted negative 1: label epoch regressed below parent (4 < 5) must fail.
    let regressed_epoch = RefCxLimits {
        labels: RefLabelSet::new(3, 6, 0x05, 4),
        ..parent
    };
    assert!(check_monotonic(&parent, &regressed_epoch).is_err());

    // Planted negative 2: forged interned_id must fail even when (C, I, T, epoch) dominate.
    let mut forged_id = valid_child;
    forged_id.labels.interned_id ^= 1;
    assert!(check_monotonic(&parent, &forged_id).is_err());
}
