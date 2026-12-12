use fos_reference::{Decision, Handle, Model, Op::*, Phase, ROOT, Refusal, Reply, Rights};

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
