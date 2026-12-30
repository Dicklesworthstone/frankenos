use fos_lab::oracle::{Fault, check};
use fos_lab::services::{File, Payer, Services, Stream};
use fos_reference::{Budget, Model, Op, Phase, ROOT, Reply, Rights, State, Traffic};
use fos_seam::{Failure, Network, Request, Storage};

fn observed(m: &mut Model, op: Op, expected: Result<Reply, fos_reference::Refusal>) {
    let before = m.state().clone();
    let reply = m.step(op);
    assert_eq!(reply, expected, "{op:?}");
    assert_eq!(check(&before, op, reply, m.state()), Ok(()), "{op:?}");
}

#[test]
fn transferred_alias_follows_home_revocation_but_receiver_owns_entry() {
    use fos_reference::Refusal::{Closing, Denied, Revoked, Stale};
    for closing in [1, 2] {
        let mut m = Model::new(10);
        for id in [1, 2] {
            observed(&mut m, Op::Carve(0, 5), Ok(Reply::Child(id)));
        }
        let Reply::Handle(src) = m.step(Op::Create(1, 12)).unwrap() else {
            panic!()
        };
        let Reply::Handle(reader) = m.step(Op::Duplicate(src, Rights::READ)).unwrap() else {
            panic!()
        };
        observed(&mut m, Op::Transfer(reader, 2), Err(Denied));
        let Reply::Handle(moved) = control(&mut m, Op::Transfer(src, 2), Fault::Ownership, |s| {
            s.objects[0].home = 2;
        }) else {
            panic!()
        };
        observed(&mut m, Op::Read(src), Err(Stale));
        observed(&mut m, Op::Write(moved, 19), Ok(Reply::Done));
        observed(&mut m, Op::Read(reader), Ok(Reply::Value(19)));
        observed(&mut m, Op::Cancel(closing), Ok(Reply::Done));
        observed(&mut m, Op::Drain(closing), Ok(Reply::Done));
        observed(&mut m, Op::Transfer(moved, 0), Err(Closing));
        observed(&mut m, Op::Finalize(closing), Ok(Reply::Done));
        observed(&mut m, Op::Read(moved), Err(Closing));
        observed(&mut m, Op::Close(closing), Ok(Reply::Done));
        if closing == 1 {
            observed(&mut m, Op::Read(moved), Err(Revoked));
            observed(&mut m, Op::Release(moved), Ok(Reply::Done));
        } else {
            observed(&mut m, Op::Read(moved), Err(Stale));
            observed(&mut m, Op::Read(reader), Ok(Reply::Value(19)));
        }
    }
}

#[test]
fn draining_preserves_existing_cleanup_rights_only() {
    use fos_reference::Refusal::{Closing, Denied, Revoked};
    let mut m = Model::new(5);
    m.step(Op::Carve(0, 4)).unwrap();
    let Reply::Handle(src) = m.step(Op::Create(1, 7)).unwrap() else {
        panic!()
    };
    let Reply::Handle(read) = m.step(Op::Duplicate(src, Rights::READ)).unwrap() else {
        panic!()
    };
    observed(&mut m, Op::Cancel(1), Ok(Reply::Done));
    observed(&mut m, Op::Drain(1), Ok(Reply::Done));
    observed(&mut m, Op::Read(read), Ok(Reply::Value(7)));
    observed(&mut m, Op::Write(read, 8), Err(Denied));
    observed(&mut m, Op::Write(src, 8), Ok(Reply::Done));
    observed(&mut m, Op::Read(read), Ok(Reply::Value(8)));
    observed(&mut m, Op::Duplicate(src, Rights::ALL), Err(Closing));
    observed(&mut m, Op::Reserve(1, 1), Err(Closing));
    observed(&mut m, Op::Revoke(src), Ok(Reply::Done));
    observed(&mut m, Op::Read(read), Err(Revoked));
}

#[test]
fn reject_forged_read_lost_write_and_stale_release() {
    let mut m = Model::new(1);
    let Ok(Reply::Handle(h)) = m.step(Op::Create(0, 7)) else {
        panic!("fixture must create a live handle")
    };
    let unchanged = m.state();
    for (op, reply) in [
        (Op::Read(h), Reply::Value(8)),
        (Op::Write(h, 8), Reply::Done),
    ] {
        assert_eq!(
            check(unchanged, op, Ok(reply), unchanged),
            Err(Fault::UnexpectedReply)
        );
    }
    observed(&mut m, Op::Release(h), Ok(Reply::Done));
    assert_eq!(
        check(m.state(), Op::Release(h), Ok(Reply::Done), m.state()),
        Err(Fault::Authority)
    );
}

/// Corrupt only the observer's copy, leaving the real model and oracle unchanged.
fn control(m: &mut Model, op: Op, fault: Fault, corrupt: impl FnOnce(&mut State)) -> Reply {
    let before = m.state().clone();
    let reply = m.step(op);
    assert_eq!(check(&before, op, reply, m.state()), Ok(()));
    let mut damaged = m.state().clone();
    corrupt(&mut damaged);
    assert_eq!(check(&before, op, reply, &damaged), Err(fault));
    reply.expect("control requires a valid operation")
}

fn service_model(traffic: Traffic) -> Model {
    Model::with_funded_close(Budget {
        cpu: 3,
        traffic,
        ..Budget::cost(0)
    })
    .unwrap()
}

#[test]
fn scheduler_custody_survives_member_exit_and_blocks_early_close() {
    use fos_reference::{Decision, GuestId, Holder, ObligationKind, Op::*, Refusal::*};
    let queue = QueueService(Payer::Member(ROOT));
    observed(&mut Model::new(7), queue, Err(Denied));
    let mut m = Model::with_funded_close(Budget {
        cpu: 5,
        ..Budget::cost(0)
    })
    .unwrap();
    let done = Ok(Reply::Done);
    let grant = Budget {
        cpu: 4,
        ..Budget::cost(0)
    };
    observed(&mut m, CarveBudget(ROOT, grant), Ok(Reply::Child(1)));
    observed(&mut m, Reserve(1, 0), Ok(Reply::Permit(0)));
    observed(&mut m, FinishService(0), Err(Denied));
    observed(&mut m, AbandonService(0), Err(Denied));
    let frame = GuestId(0);
    observed(
        &mut m,
        EnterGuest {
            home: ROOT,
            region: 1,
        },
        Ok(Reply::Entered(frame)),
    );
    observed(&mut m, queue, Err(Busy));
    let guest = Payer::Guest(frame);
    let queued = QueueService(guest);
    let before = m.state().clone();
    let reply = control(&mut m, queued, Fault::Settlement, |s| {
        s.tickets[1].holder = Holder::Scheduler(Payer::Member(1));
    });
    assert_eq!(reply, Reply::Queued(1));
    let mut corrupt = m.state().clone();
    corrupt.accounts[1].cpu_free += 1;
    corrupt.accounts[1].cpu_protected = Some(3);
    assert_eq!(
        check(&before, queued, Ok(reply), &corrupt),
        Err(Fault::Budget)
    );
    let t = &m.state().tickets[1];
    assert_eq!(
        (t.owner, t.holder, t.kind),
        (1, Holder::Scheduler(guest), ObligationKind::ServiceTurn)
    );
    observed(&mut m, queued, Err(Exhausted));
    observed(&mut m, SpendGuestCpu(frame, 1), Err(Exhausted));
    observed(&mut m, Commit(1), Err(Denied));
    observed(&mut m, Abort(1), Err(Denied));
    observed(&mut m, LeaveGuest(frame), done);
    observed(&mut m, queued, Err(Stale));
    observed(&mut m, Abort(0), done);
    observed(&mut m, Cancel(1), done);
    observed(&mut m, DrainUntil(1, 10), done);
    observed(&mut m, ExitMember(1), Ok(Reply::Exited { leaked: 0 }));
    assert_eq!(m.state().tickets[1].decision, Decision::Reserved);
    observed(&mut m, Finalize(1), Err(Busy));
    control(&mut m, FinishService(1), Fault::Settlement, |s| {
        s.tickets[1].decision = Decision::Aborted
    });
    observed(&mut m, FinishService(1), Err(Settled));
    observed(&mut m, AbandonService(1), Err(Settled));
    observed(&mut m, Finalize(1), done);
    observed(&mut m, Close(1), done);
    let root = &m.state().accounts[ROOT];
    assert_eq!(
        (root.cpu_free, root.cpu_protected, root.cpu_spent),
        (3, Some(1), 1)
    );

    // Wave 11 (W11-P3): oracle must refuse guest QueueService when target region lacks
    // cpu_protected, and enforce parent.grant.deadline <= now on CarveBudget and Carve.
    let mut unfunded = Model::new(7);
    observed(&mut unfunded, Carve(ROOT, 0), Ok(Reply::Child(1)));
    observed(
        &mut unfunded,
        EnterGuest {
            home: ROOT,
            region: 1,
        },
        Err(Denied),
    );
    let mut unfunded_with_guest = unfunded.state().clone();
    unfunded_with_guest.guests.push(fos_reference::Guest {
        home: ROOT,
        region: 1,
        active: true,
    });
    assert_eq!(
        check(
            &unfunded_with_guest,
            QueueService(Payer::Guest(GuestId(0))),
            Err(Denied),
            &unfunded_with_guest,
        ),
        Ok(())
    );
    assert_eq!(
        check(
            &unfunded_with_guest,
            QueueService(Payer::Guest(GuestId(0))),
            Ok(Reply::Queued(0)),
            &unfunded_with_guest,
        ),
        Err(Fault::Authority)
    );
    let mut expired_parent = before;
    expired_parent.accounts[1].grant.deadline = 10;
    expired_parent.now = 10;
    assert_eq!(
        check(
            &expired_parent,
            CarveBudget(
                1,
                Budget {
                    cpu: 2,
                    deadline: 100,
                    ..Budget::cost(0)
                }
            ),
            Err(DeadlineElapsed),
            &expired_parent,
        ),
        Ok(())
    );
    assert_eq!(
        check(
            &expired_parent,
            Carve(1, 0),
            Err(DeadlineElapsed),
            &expired_parent,
        ),
        Ok(())
    );
}

#[test]
fn queued_service_samples_the_deadline_before_dispatch() {
    use fos_lab::services::LabTurn;
    use fos_reference::{Decision, Op::*, Refusal};
    use fos_seam::{Pending, Submit};
    let payer = Payer::Member(ROOT);
    for tick in [69, 70, 71] {
        let file = File::default();
        let grant = Budget {
            cpu: 2,
            deadline: 70,
            traffic: Traffic {
                io_bytes: 1,
                io_ops: 1,
                ..Traffic::ZERO
            },
            ..Budget::cost(0)
        };
        let mut m = Model::with_funded_close(grant).unwrap();
        observed(&mut m, AdvanceTo(68), Ok(Reply::Done));
        let start = m.state().clone();
        let mut service = Services::metered(0, &mut m, payer);
        let cx = Request::new(1);
        let called = std::cell::Cell::new(false);
        let ticket = LabTurn.submit(&mut service, &cx, |s, cx| {
            called.set(true);
            s.write_at(cx, &file, 0, b"x")
        });
        let mut pending = ticket.try_complete().err().unwrap();
        let queued = pending.pending_state().unwrap();
        assert_eq!(
            check(&start, QueueService(payer), Ok(Reply::Queued(0)), &queued),
            Ok(())
        );
        assert_eq!(queued.accounts[ROOT].cpu_free, 0);
        assert_eq!(pending.advance_to(67), Err(Failure::Denied));
        assert_eq!(
            check(
                &queued,
                AdvanceTo(67),
                Err(Refusal::ClockRegression),
                &pending.pending_state().unwrap()
            ),
            Ok(())
        );
        assert_eq!(pending.advance_to(tick), Ok(()));
        let due = pending.pending_state().unwrap();
        assert_eq!(
            check(&queued, AdvanceTo(tick), Ok(Reply::Done), &due),
            Ok(())
        );
        pending.run();
        pending.run();
        assert_eq!(pending.advance_to(90), Err(Failure::Denied));
        let result = pending.try_complete().ok().unwrap();
        drop(service);
        assert_eq!(called.get(), tick < 70, "callback entry at tick {tick}");
        let state = m.state();
        assert_eq!(state.tickets[0].decision, Decision::Retired);
        assert_eq!(state.accounts[ROOT].cpu_free, 1);
        assert_eq!(state.accounts[ROOT].cpu_protected, Some(1));
        if tick < 70 {
            assert_eq!(result.value(), &Ok(1));
            assert_eq!(state.accounts[ROOT].traffic_spent, grant.traffic);
        } else {
            assert_eq!(result.value(), &Err(Failure::Cancelled));
            assert_eq!(
                check(&due, FinishService(0), Ok(Reply::Done), state),
                Ok(())
            );
        }
        let mut dst = [0];
        let count = Services::new(0).read_at(&cx, &file, 0, &mut dst);
        assert_eq!(count.value(), &Ok(usize::from(tick < 70)));
        assert_eq!(dst, [if tick < 70 { b'x' } else { 0 }]);
    }
}

#[test]
fn unfunded_or_cancelled_submissions_never_publish_a_job() {
    use fos_lab::services::LabTurn;
    use fos_seam::{Pending, Submit};
    let mut m = Model::with_funded_close(Budget {
        cpu: 1,
        ..Budget::cost(0)
    })
    .unwrap();
    let before = m.state().clone();
    let cx = Request::new(0);
    for expected in [Failure::Exhausted, Failure::Cancelled] {
        let mut service = Services::metered(0, &mut m, Payer::Member(ROOT));
        let ticket = LabTurn.submit(&mut service, &cx, |s, cx| s.sync(cx, &File::default()));
        let result = ticket.try_complete().ok().unwrap();
        drop(service);
        assert_eq!(result.value(), &Err(expected));
        assert_eq!(m.state(), &before);
        cx.cancel();
    }
    let mut standalone = Services::new(0);
    let refused = LabTurn.submit(&mut standalone, &cx, |s, cx| s.sync(cx, &File::default()));
    let result = refused.try_complete().ok().expect("immediate refusal");
    assert_eq!(result.value(), &Err(Failure::Cancelled));
}

#[test]
fn abandoned_service_preserves_effects_and_records_one_cleanup_fault() {
    use fos_lab::services::LabTurn;
    use fos_reference::{Decision, Holder, ObligationKind, Op::*, Refusal};
    use fos_seam::{Pending, Submit};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let grant = Traffic {
        io_ops: 1,
        io_bytes: 1,
        ..Traffic::ZERO
    };
    for unwind in [false, true] {
        let mut m = service_model(grant);
        let payer = Payer::Member(ROOT);
        let mut service = Services::metered(0, &mut m, payer);
        let file = File::default();
        let cx = Request::new(1);
        let mut pending = LabTurn.submit(&mut service, &cx, |s, cx| {
            let result = s.write_at(cx, &file, 0, b"x");
            assert!(!unwind, "seeded callback failure");
            result
        });
        let queued = pending.pending_state().unwrap();
        if unwind {
            assert!(catch_unwind(AssertUnwindSafe(|| pending.run())).is_err());
            pending.run();
            let completion = pending.try_complete().ok().unwrap();
            assert_eq!(completion.value(), &Err(Failure::Unknown));
        } else {
            drop(pending);
        }
        drop(service);
        let state = m.state();
        let root = &state.accounts[ROOT];
        assert_eq!(state.tickets[0].decision, Decision::Leaked);
        assert_eq!(
            (root.cpu_free, root.cpu_protected, root.cpu_spent),
            (1, Some(1), 1)
        );
        let mut dst = [0];
        let n = Services::new(0).read_at(&cx, &file, 0, &mut dst);
        if unwind {
            assert_eq!(root.traffic_spent, grant);
            assert_eq!(n.value(), &Ok(1));
            assert_eq!(dst, [b'x']);
        } else {
            assert_eq!(n.value(), &Ok(0));
            let leak = Fault::ObligationLeaked {
                ticket: 0,
                kind: ObligationKind::ServiceTurn,
                holder: Holder::Scheduler(payer),
                region: ROOT,
                amount: 0,
            };
            assert_eq!(
                check(&queued, AbandonService(0), Ok(Reply::Done), state),
                Err(leak)
            );
            let mut corrupt = state.clone();
            corrupt.accounts[ROOT].cpu_free += 1;
            corrupt.accounts[ROOT].cpu_spent -= 1;
            assert_eq!(
                check(&queued, AbandonService(0), Ok(Reply::Done), &corrupt),
                Err(Fault::Budget)
            );
        }
        assert_eq!(m.step(AbandonService(0)), Err(Refusal::Settled));
    }
}

#[test]
fn scheduled_cleanup_stays_with_the_original_model_if_callback_replaces_backend() {
    use fos_lab::services::LabTurn;
    use fos_reference::{Decision, Op::*};
    use fos_seam::{Pending, Submit};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let payer = Payer::Member(ROOT);
    let grant = Traffic {
        io_ops: 1,
        io_bytes: 1,
        ..Traffic::ZERO
    };
    for unwind in [false, true] {
        for metered in [true, false] {
            let mut original = service_model(grant);
            let mut other = service_model(grant);
            // Ticket numbers are local. Both models have a live ticket zero.
            observed(&mut other, QueueService(payer), Ok(Reply::Queued(0)));
            let untouched = other.state().clone();
            let cx = Request::new(1);
            let file = File::default();
            let mut backend = Services::metered(1, &mut original, payer);
            let replacement = if metered {
                Services::metered(2, &mut other, payer)
            } else {
                Services::new(3)
            };
            let mut job = LabTurn.submit(&mut backend, &cx, |s, cx| {
                let result = s.write_at(cx, &file, 0, b"x");
                *s = replacement;
                assert!(!unwind, "injected panic after backend replacement");
                result
            });
            assert_eq!(
                catch_unwind(AssertUnwindSafe(|| job.run())).is_err(),
                unwind
            );
            job.run();
            let result = job.try_complete().ok().unwrap();
            drop(backend);
            assert_eq!(other.state(), &untouched, "settled another model's ticket");
            let state = original.state();
            let account = &state.accounts[ROOT];
            assert_eq!(account.traffic_spent, grant);
            assert_eq!(account.cpu_protected, Some(1));
            assert_eq!(account.cpu_spent, u64::from(unwind));
            if unwind {
                assert_eq!(result.value(), &Err(Failure::Unknown));
                assert_eq!(state.tickets[0].decision, Decision::Leaked);
            } else {
                assert_eq!(result.value(), &Ok(1));
                assert_eq!(state.tickets[0].decision, Decision::Retired);
            }
            let mut dst = [0];
            let read = Services::new(0).read_at(&cx, &file, 0, &mut dst);
            assert_eq!(read.value(), &Ok(1));
            assert_eq!(dst, [b'x']);
            observed(&mut other, FinishService(0), Ok(Reply::Done));
        }
    }
}

#[test]
fn selective_flush_loss_keeps_old_sectors_despite_a_successful_reply() {
    use fos_lab::devices::{BlockFaultPlan, DeviceError, FlushOutcome, SimulatedBlockDevice};

    for reorder in [false, true] {
        let plan = BlockFaultPlan {
            reorder_unflushed_writes: reorder,
            ..BlockFaultPlan::default()
        };
        let mut dev = SimulatedBlockDevice::new(3, 128, plan);
        let payload = |value| vec![value; 100];
        dev.write_block(0, &payload(1)).unwrap();
        dev.flush().unwrap();
        dev.write_block(0, &payload(2)).unwrap();
        dev.write_block(1, &payload(3)).unwrap();
        dev.write_block(2, &payload(4)).unwrap();
        dev.write_block(0, &payload(5)).unwrap();
        assert_eq!(
            dev.flush_losing_writes_to(&[1, 3]),
            Err(DeviceError::OutOfBoundsLba(3))
        );
        let mut honest = dev.clone();
        let success = honest.flush().unwrap();
        assert_eq!(success, FlushOutcome::Committed { epoch: 2 });
        assert_eq!(dev.flush_losing_writes_to(&[0, 2]), Ok(success));
        assert_ne!(dev.raw_sector(0), honest.raw_sector(0));
        assert_eq!(dev.raw_sector(1), honest.raw_sector(1));
        assert_ne!(dev.raw_sector(2), honest.raw_sector(2));
        dev.flush().unwrap();
        assert!(dev.inject_power_loss().is_empty());
        let old = dev.raw_read_verified(0).unwrap().unwrap();
        assert_eq!((old.epoch, old.payload), (1, payload(1).as_slice()));
        let new = dev.raw_read_verified(1).unwrap().unwrap();
        assert_eq!((new.epoch, new.payload), (2, payload(3).as_slice()));
        assert_eq!(dev.raw_read_verified(2), Ok(None));
        assert!(dev.dropped_flush_epochs.is_empty());
        let recovered = dev.recover_durable_prefix().unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[&0], payload(1));
        assert_eq!(recovered[&1], payload(3));
    }
}

#[test]
fn metered_storage_charges_once_at_dispatch_and_preserves_the_sync_point() {
    use fos_lab::services::LabTurn;
    use fos_seam::{Pending, Submit};
    let grant = Traffic {
        io_bytes: 8,
        io_ops: 6,
        ..Traffic::ZERO
    };
    let mut model = service_model(grant);
    let file = File::default();
    let mut service = Services::metered(0, &mut model, Payer::Member(ROOT));
    let short = Request::new(2);
    assert_eq!(
        service.write_at(&short, &file, 0, b"abc").value(),
        &Err(Failure::Exhausted)
    );
    assert_eq!(
        service.write_at(&short, &file, u64::MAX, b"x").value(),
        &Err(Failure::Exhausted)
    );
    for cancelled in [true, false] {
        let cx = Request::new(3);
        let called = std::cell::Cell::new(false);
        let ticket = LabTurn.submit(&mut service, &cx, |s, cx| {
            called.set(true);
            s.write_at(cx, &file, 0, b"abc")
        });
        let mut pending = ticket.try_complete().err().unwrap();
        if cancelled {
            cx.cancel();
        }
        pending.run();
        cx.cancel();
        pending.run();
        let result = pending.try_complete().ok().unwrap();
        assert_eq!(
            called.get(),
            !cancelled,
            "callback entry after cancellation"
        );
        assert_eq!(
            result.value(),
            &if cancelled {
                Err(Failure::Cancelled)
            } else {
                Ok(3)
            }
        );
    }
    let cx = Request::new(4);
    assert_eq!(service.sync(&cx, &file).value(), &Ok(()));
    let mut dst = [0xcc; 4];
    assert_eq!(service.read_at(&cx, &file, 0, &mut dst).value(), &Ok(3));
    assert_eq!(&dst, b"abc\xcc");
    assert_eq!(service.read_at(&cx, &file, 3, &mut dst).value(), &Ok(0));
    assert_eq!(service.write_at(&cx, &file, 0, b"").value(), &Ok(0));
    dst.fill(0xcc);
    assert_eq!(
        service.read_at(&cx, &file, 0, &mut dst).value(),
        &Err(Failure::Exhausted)
    );
    assert_eq!(dst, [0xcc; 4]);
    assert_eq!(
        service.write_at(&cx, &file, 0, b"XYZ").value(),
        &Err(Failure::Exhausted)
    );
    assert_eq!(service.write_at(&cx, &file, 0, b"XY").value(), &Ok(2));
    assert_eq!(service.sync(&cx, &file).value(), &Err(Failure::Exhausted));
    drop(service);
    assert_eq!(model.state().accounts[ROOT].traffic_spent, grant);
    let mut probe = Services::new(0);
    assert_eq!(probe.read_at(&cx, &file, 0, &mut dst).value(), &Ok(3));
    assert_eq!(&dst, b"XYc\xcc");
    file.crash();
    assert_eq!(probe.read_at(&cx, &file, 0, &mut dst).value(), &Ok(3));
    assert_eq!(&dst, b"abc\xcc");

    // `fos-mmz` (LAB.03 G1): Tear the last unflushed block, reorder unflushed writes, drop
    // completion, inject bit-flip & device disappearance, and compare recovery against the
    // independent `DurablePrefixOracle` (plus seeded negative control).
    use fos_lab::devices::{
        BlockFaultPlan, DeviceError, DurablePrefixOracle, FlushOutcome, SimulatedBlockDevice,
    };
    let plan = BlockFaultPlan {
        tear_last_unflushed_at: Some(40),
        reorder_unflushed_writes: true,
        drop_next_flush_completion: false,
        bit_flip: Some((0, 32, 0x01)),
        disappear_after_writes: None,
    };
    let mut dev = SimulatedBlockDevice::new(4, 128, plan);
    let mut oracle = DurablePrefixOracle::new();
    let cap = dev.payload_capacity();

    let b0_v1 = vec![0x11u8; cap];
    let b1_v1 = vec![0x22u8; cap];
    dev.write_block(0, &b0_v1).unwrap();
    oracle.record_write(0, &b0_v1);
    dev.write_block(1, &b1_v1).unwrap();
    oracle.record_write(1, &b1_v1);
    assert_eq!(dev.flush(), Ok(FlushOutcome::Committed { epoch: 1 }));
    oracle.record_flush_committed();

    // Stage two unflushed writes; then drop a flush completion and inject power loss!
    let b1_unflushed = vec![0xAAu8; cap];
    let b2_unflushed = vec![0xBBu8; cap];
    dev.write_block(1, &b1_unflushed).unwrap();
    let last_seq = dev.write_block(2, &b2_unflushed).unwrap();
    dev.fault_plan.drop_next_flush_completion = true;
    assert_eq!(
        dev.flush(),
        Ok(FlushOutcome::CompletionLost { epoch_attempted: 2 })
    );

    let torn = dev.inject_power_loss();
    assert!(!torn.is_empty());
    assert!(dev.dropped_completions.contains(&last_seq));
    assert_eq!(dev.dropped_flush_epochs, vec![2]);
    // Raw verified read detects BOTH the torn block (LBA 2) and bit-flipped durable media (LBA 0),
    // while observing the reordered uncommitted block on LBA 1 at epoch 2 (> committed epoch 1)!
    assert_eq!(
        dev.raw_read_verified(0),
        Err(DeviceError::CorruptedBlockChecksum { lba: 0 })
    );
    assert_eq!(
        dev.raw_read_verified(2),
        Err(DeviceError::CorruptedBlockChecksum { lba: 2 })
    );
    let lba1 = dev.raw_read_verified(1).unwrap().unwrap();
    assert_eq!(lba1.epoch, 2);
    let recovered = dev.recover_durable_prefix().unwrap();
    oracle.verify_recovery(&recovered).unwrap();

    // Seeded negative control: exposing an uncommitted torn block or missing a flushed block fails oracle!
    let mut forged = recovered.clone();
    forged.insert(2, b2_unflushed);
    assert!(oracle.verify_recovery(&forged).is_err());
    let mut missing_committed = recovered;
    missing_committed.remove(&0);
    assert!(oracle.verify_recovery(&missing_committed).is_err());

    // Reordered flush with multiple writes to the same LBA must preserve the newest write,
    // and flushing an unrelated LBA after a media bit-flip must not corrupt untouched LBAs'
    // durable backup snapshot.
    let mut same_lba = SimulatedBlockDevice::new(
        4,
        128,
        BlockFaultPlan {
            reorder_unflushed_writes: true,
            bit_flip: Some((0, 32, 0x01)),
            ..BlockFaultPlan::default()
        },
    );
    let mut same_oracle = DurablePrefixOracle::new();
    let cap2 = same_lba.payload_capacity();
    let v_old = vec![0x31u8; cap2];
    let v_new = vec![0x32u8; cap2];
    let v_other = vec![0x44u8; cap2];
    same_lba.write_block(0, &v_old).unwrap();
    same_oracle.record_write(0, &v_old);
    same_lba.write_block(0, &v_new).unwrap();
    same_oracle.record_write(0, &v_new);
    assert_eq!(same_lba.flush(), Ok(FlushOutcome::Committed { epoch: 1 }));
    same_oracle.record_flush_committed();
    let _ = same_lba.inject_power_loss();
    assert_eq!(
        same_lba.raw_read_verified(0),
        Err(DeviceError::CorruptedBlockChecksum { lba: 0 })
    );
    // Flushing LBA 1 afterwards must NOT overwrite LBA 0's intact durable backup!
    same_lba.write_block(1, &v_other).unwrap();
    same_oracle.record_write(1, &v_other);
    assert_eq!(same_lba.flush(), Ok(FlushOutcome::Committed { epoch: 2 }));
    same_oracle.record_flush_committed();
    let recovered_after_flip = same_lba.recover_durable_prefix().unwrap();
    same_oracle.verify_recovery(&recovered_after_flip).unwrap();

    // Device disappearance fails closed on subsequent writes and flushes.
    let mut vanishing = SimulatedBlockDevice::new(
        2,
        128,
        BlockFaultPlan {
            disappear_after_writes: Some(1),
            ..BlockFaultPlan::default()
        },
    );
    vanishing.write_block(0, &b0_v1).unwrap();
    assert_eq!(
        vanishing.write_block(1, &b1_v1),
        Err(DeviceError::DeviceDisappeared)
    );
    assert_eq!(vanishing.flush(), Err(DeviceError::DeviceDisappeared));
    assert_eq!(vanishing.raw_sector(0), Err(DeviceError::DeviceDisappeared));
    assert_eq!(
        vanishing.raw_read_verified(0),
        Err(DeviceError::DeviceDisappeared)
    );
    assert_eq!(
        vanishing.recover_durable_prefix(),
        Err(DeviceError::DeviceDisappeared)
    );

    // Zero-length tear and zero-mask bit-flip must not falsely report torn sectors.
    let mut zero_fault = SimulatedBlockDevice::new(
        2,
        128,
        BlockFaultPlan {
            tear_last_unflushed_at: Some(0),
            bit_flip: Some((0, 16, 0x00)),
            ..BlockFaultPlan::default()
        },
    );
    let zcap = zero_fault.payload_capacity();
    zero_fault.write_block(0, &vec![0x55u8; zcap]).unwrap();
    assert!(zero_fault.inject_power_loss().is_empty());
    assert_eq!(zero_fault.raw_read_verified(0), Ok(None));

    // LAB-1 & LAB-2: crashed uncommitted reordered write must never resurrect after a
    // post-crash flush on another LBA, and InvalidBlockSize must not advance next_seq.
    let mut post_crash = SimulatedBlockDevice::new(
        4,
        128,
        BlockFaultPlan {
            reorder_unflushed_writes: true,
            tear_last_unflushed_at: Some(40),
            ..BlockFaultPlan::default()
        },
    );
    let mut pc_oracle = DurablePrefixOracle::new();
    let pcap = post_crash.payload_capacity();
    let p_v1 = vec![0x11u8; pcap];
    let p_lost = vec![0xEEu8; pcap];
    let p_v3 = vec![0x33u8; pcap];
    assert_eq!(post_crash.write_block(1, &p_v1), Ok(1));
    pc_oracle.record_write(1, &p_v1);
    assert_eq!(post_crash.flush(), Ok(FlushOutcome::Committed { epoch: 1 }));
    pc_oracle.record_flush_committed();
    // InvalidBlockSize must NOT consume seq 2!
    assert_eq!(
        post_crash.write_block(1, &[0u8; 3]),
        Err(DeviceError::InvalidBlockSize {
            expected: pcap,
            got: 3
        })
    );
    assert_eq!(post_crash.write_block(1, &p_lost), Ok(2));
    assert_eq!(post_crash.write_block(2, &p_lost), Ok(3));
    let _ = post_crash.inject_power_loss();
    // LBA 1 holds crashed uncommitted epoch-2 write on media; post-crash flush on LBA 3
    // must commit epoch 3 (burning crashed epoch 2) and keep LBA 1 rolled back to p_v1.
    assert_eq!(post_crash.write_block(3, &p_v3), Ok(4));
    pc_oracle.record_write(3, &p_v3);
    assert_eq!(post_crash.flush(), Ok(FlushOutcome::Committed { epoch: 3 }));
    pc_oracle.record_flush_committed();
    let pc_rec = post_crash.recover_durable_prefix().unwrap();
    pc_oracle.verify_recovery(&pc_rec).unwrap();
    assert_eq!(pc_rec.get(&1), Some(&p_v1));
    assert_eq!(pc_rec.get(&3), Some(&p_v3));

    // LAB-3: SimulatedNetLink::send near u64::MAX must saturate without overflow panic.
    let mut net = fos_lab::devices::SimulatedNetLink::new(
        1,
        fos_lab::devices::NetFaultPlan {
            reorder_pair: Some((1, 2)),
            duplicate_seq: Some(1),
            delay_irq_for_seq: Some((2, u64::MAX)),
            ..fos_lab::devices::NetFaultPlan::default()
        },
    );
    assert_eq!(net.send(1, u64::MAX, b"first".to_vec()), Ok(()));
    assert_eq!(net.send(2, u64::MAX, b"second".to_vec()), Ok(()));
    assert_eq!(net.drain_all().len(), 3);

    // W11-D1: `inject_power_loss` must report `torn_lbas` honestly when:
    // (a) a reordered write to the same LBA replaces the torn sector with a valid frame,
    // (b) a prefix tear <= 4 bytes only rewrites identical `FOSB` magic on a written sector,
    // (c) a second `bit_flip` XORs a bit back to a valid frame, or
    // (d) the device has already disappeared.
    let mut same_lba_tear = SimulatedBlockDevice::new(
        2,
        128,
        BlockFaultPlan {
            tear_last_unflushed_at: Some(40),
            reorder_unflushed_writes: true,
            ..BlockFaultPlan::default()
        },
    );
    let sl_cap = same_lba_tear.payload_capacity();
    let sl_v1 = vec![0x10u8; sl_cap];
    let sl_v2 = vec![0x20u8; sl_cap];
    let sl_v3 = vec![0x30u8; sl_cap];
    same_lba_tear.write_block(0, &sl_v1).unwrap();
    same_lba_tear.flush().unwrap();
    same_lba_tear.write_block(0, &sl_v2).unwrap();
    same_lba_tear.write_block(0, &sl_v3).unwrap();
    assert!(same_lba_tear.inject_power_loss().is_empty());
    assert_eq!(
        same_lba_tear.raw_read_verified(0).unwrap().unwrap().epoch,
        2
    );
    assert_eq!(
        same_lba_tear.recover_durable_prefix().unwrap().get(&0),
        Some(&sl_v1)
    );

    let mut magic_tear = SimulatedBlockDevice::new(
        2,
        128,
        BlockFaultPlan {
            tear_last_unflushed_at: Some(4),
            ..BlockFaultPlan::default()
        },
    );
    magic_tear.write_block(0, &sl_v1).unwrap();
    magic_tear.flush().unwrap();
    magic_tear.write_block(0, &sl_v2).unwrap();
    assert!(magic_tear.inject_power_loss().is_empty());
    assert_eq!(magic_tear.raw_read_verified(0).unwrap().unwrap().epoch, 1);

    let mut unflip = SimulatedBlockDevice::new(
        2,
        128,
        BlockFaultPlan {
            bit_flip: Some((0, 32, 0x01)),
            ..BlockFaultPlan::default()
        },
    );
    unflip.write_block(0, &sl_v1).unwrap();
    unflip.flush().unwrap();
    assert_eq!(unflip.inject_power_loss(), vec![0]);
    assert!(unflip.inject_power_loss().is_empty());
    assert_eq!(unflip.raw_read_verified(0).unwrap().unwrap().epoch, 1);

    assert!(vanishing.inject_power_loss().is_empty());

    // W11-C1..C4: Crashpack raw-byte tamper classification, strict canonical manifest parsing,
    // rejected `ValidateHeader` clearing stale state, and lexical `shrink_crashpack` overwrite guard.
    {
        use fos_lab::crashpack::{
            CrashpackEmbedding, CrashpackError, CrashpackManifest, CrashpackSpec, EventKind,
            RaceOracleVerdict, ScheduleEvent, build_padded_three_step_race, evaluate_schedule,
            replay_crashpack, serialize_schedule, shrink_crashpack, verify_crashpack_before_exec,
            write_crashpack,
        };

        // W11-C3: a subsequent rejecting ValidateHeader must clear stale validated_bound.
        let rejected_then_refetch = [
            ScheduleEvent {
                actor: 0,
                kind: EventKind::ValidateHeader { max_len: 8 },
            },
            ScheduleEvent {
                actor: 1,
                kind: EventKind::HostileMutateHeader { new_len: 32 },
            },
            ScheduleEvent {
                actor: 0,
                kind: EventKind::ValidateHeader { max_len: 8 },
            },
            ScheduleEvent {
                actor: 0,
                kind: EventKind::RefetchAndCopy,
            },
        ];
        assert_eq!(
            evaluate_schedule(&rejected_then_refetch),
            RaceOracleVerdict::Clean
        );

        let tmp = std::env::temp_dir().join(format!("fos-lab-w11-ctrl-{}", std::process::id()));
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).unwrap();
        }
        let cp_dir = tmp.join("cp");
        let events = build_padded_three_step_race(4);
        let sched = serialize_schedule(&events);
        let manifest = write_crashpack(
            &cp_dir,
            &CrashpackSpec {
                embedding: CrashpackEmbedding::Simulated,
                build_id: "unbound",
                seed: 11,
                oracle_fired: "double_fetch_length_oracle_v1",
                first_bad_transition: "DoubleFetchLengthOverflow",
                config: "c=1\n",
                schedule_text: &sched,
                fault_plan: "f=1\n",
                trace: "t=1\n",
            },
        )
        .unwrap();
        assert!(replay_crashpack(&cp_dir).is_ok());

        // W11-C2: reject trailing spaces, control chars, and CR/CRLF in manifest fields/text.
        assert!(matches!(
            write_crashpack(
                &tmp.join("ws_build_id"),
                &CrashpackSpec {
                    embedding: CrashpackEmbedding::Simulated,
                    build_id: "unbound ",
                    seed: 11,
                    oracle_fired: "o",
                    first_bad_transition: "t",
                    config: "c\n",
                    schedule_text: "0:noop:0\n",
                    fault_plan: "f\n",
                    trace: "t\n",
                },
            ),
            Err(CrashpackError::MalformedManifest(_))
        ));
        let canon = manifest.to_canonical_text();
        assert!(
            CrashpackManifest::from_canonical_text(
                &canon.replace("build_id=unbound", "build_id=unbound\x0b")
            )
            .is_err()
        );
        assert!(CrashpackManifest::from_canonical_text(&canon.replace('\n', "\r\n")).is_err());
        assert!(
            CrashpackManifest::from_canonical_text(
                &canon.replace("build_id=unbound", "build_id=unbound ")
            )
            .is_err()
        );

        // W11-C4: `in_dir/missing/..` must not bypass the in-place overwrite refusal.
        let alias_out = cp_dir.join("missing_sub").join("..");
        assert!(matches!(
            shrink_crashpack(&cp_dir, &alias_out),
            Err(CrashpackError::Io(_))
        ));
        assert!(!cp_dir.join("missing_sub").exists());
        assert!(replay_crashpack(&cp_dir).is_ok());

        // W11-C1: bit-7 flip producing invalid UTF-8 must report DigestMismatch (not Io),
        // and non-UTF-8 bytes beside a secret must report UnredactedSecret (not Io).
        let mut sched_bytes = std::fs::read(cp_dir.join("schedule.txt")).unwrap();
        sched_bytes[0] ^= 0x80;
        std::fs::write(cp_dir.join("schedule.txt"), &sched_bytes).unwrap();
        assert!(matches!(
            verify_crashpack_before_exec(&cp_dir),
            Err(CrashpackError::DigestMismatch {
                file: "schedule.txt",
                ..
            })
        ));
        sched_bytes[0] ^= 0x80;
        std::fs::write(cp_dir.join("schedule.txt"), &sched_bytes).unwrap();
        std::fs::write(cp_dir.join("trace.txt"), b"CANARY_BIN\xff\n").unwrap();
        assert_eq!(
            verify_crashpack_before_exec(&cp_dir),
            Err(CrashpackError::UnredactedSecret { file: "trace.txt" })
        );

        if tmp.exists() {
            std::fs::remove_dir_all(&tmp).unwrap();
        }
    }
}

#[test]
fn metered_streams_charge_short_transfers_and_preserve_refused_bytes() {
    let grant = Traffic {
        network_bytes: 3,
        ..Traffic::ZERO
    };
    let mut model = service_model(grant);
    let (tx, rx) = Stream::pair();
    let cx = Request::new(4096);
    let mut probe = Services::new(0);
    assert_eq!(probe.send(&cx, &tx, &[7; 4095]).value(), &Ok(4095));
    let mut service = Services::metered(0, &mut model, Payer::Member(ROOT));
    assert_eq!(service.send(&cx, &tx, b"xy").value(), &Ok(1));
    assert_eq!(
        service.send(&cx, &tx, b"y").value(),
        &Err(Failure::Exhausted)
    );
    let mut dst = [0xcc; 3];
    assert_eq!(
        service.receive(&cx, &rx, &mut dst).value(),
        &Err(Failure::Exhausted)
    );
    assert_eq!(dst, [0xcc; 3]);
    assert_eq!(service.receive(&cx, &rx, &mut dst[..2]).value(), &Ok(2));
    assert_eq!(dst, [7, 7, 0xcc]);
    assert_eq!(
        service.send(&cx, &tx, b"z").value(),
        &Err(Failure::Exhausted)
    );
    drop(service);
    assert_eq!(model.state().accounts[ROOT].traffic_spent, grant);
    let mut remaining = [0; 4096];
    assert_eq!(probe.receive(&cx, &rx, &mut remaining).value(), &Ok(4094));
    assert_eq!(&remaining[4093..], &[b'x', 0, 0]);

    // `fos-uwx` (LAB.03 G1): Reorder two packets, delay the associated IRQ, inject drop,
    // duplicate, corruption, and link flap; require identical peer observations and delivery
    // order on deterministic replay (plus seeded divergence control).
    use fos_lab::devices::{DeviceError, NetFaultPlan, SimulatedNetLink, verify_net_replay_parity};
    let run_net = |seed: u64| {
        let plan = NetFaultPlan {
            drop_seq: Some(3),
            duplicate_seq: Some(4),
            reorder_pair: Some((1, 2)),
            corrupt_seq: Some((5, 0, 0xFF)),
            delay_irq_for_seq: Some((2, 6)),
            link_flap_window: Some((20, 25)),
        };
        let mut link = SimulatedNetLink::new(seed, plan);
        link.send(1, 10, b"pkt-one".to_vec()).unwrap();
        link.send(2, 10, b"pkt-two".to_vec()).unwrap();
        link.send(3, 11, b"pkt-dropped".to_vec()).unwrap();
        link.send(4, 12, b"pkt-dup".to_vec()).unwrap();
        link.send(5, 13, b"pkt-corrupt".to_vec()).unwrap();
        assert_eq!(
            link.send(6, 22, b"during-flap".to_vec()),
            Err(DeviceError::LinkDown)
        );
        link.drain_all().to_vec()
    };
    let obs_a = run_net(0x5EED_1031);
    let obs_b = run_net(0x5EED_1031);
    verify_net_replay_parity(&obs_a, &obs_b).unwrap();

    // Packet 2 had delayed IRQ (+6 -> irq_tick=17) while reordered packet 1 arrived at tick 14!
    let p1 = obs_a.iter().find(|o| o.seq == 1).unwrap();
    let p2 = obs_a.iter().find(|o| o.seq == 2).unwrap();
    assert!(p2.deliver_tick < p1.deliver_tick); // reordered on wire!
    assert!(p2.irq_tick > p1.irq_tick); // delayed IRQ shifts observation order cleanly!
    assert!(obs_a.iter().all(|o| o.seq != 3)); // dropped!
    assert_eq!(obs_a.iter().filter(|o| o.seq == 4).count(), 2); // duplicated!
    assert!(!obs_a.iter().find(|o| o.seq == 5).unwrap().accepted); // corruption detected!

    // Seeded negative control: swapping delivery order fails replay parity!
    let mut mutated = obs_b;
    mutated.swap(0, 1);
    assert!(verify_net_replay_parity(&obs_a, &mutated).is_err());

    // Reverse-order send under reorder_pair still delivers `second` strictly before `first`.
    let mut rev_link = SimulatedNetLink::new(
        7,
        NetFaultPlan {
            reorder_pair: Some((1, 2)),
            ..NetFaultPlan::default()
        },
    );
    rev_link.send(2, 20, b"second-first".to_vec()).unwrap();
    rev_link.send(1, 10, b"first-later".to_vec()).unwrap();
    let rev_obs = rev_link.drain_all().to_vec();
    let rp1 = rev_obs.iter().find(|o| o.seq == 1).unwrap();
    let rp2 = rev_obs.iter().find(|o| o.seq == 2).unwrap();
    assert!(rp2.deliver_tick < rp1.deliver_tick);

    // W11-D2: `reorder_pair` must preserve duplicate spacing on `first` and keep `first`
    // strictly after both copies when `second` is duplicated.
    let mut dup_first = SimulatedNetLink::new(
        8,
        NetFaultPlan {
            reorder_pair: Some((1, 2)),
            duplicate_seq: Some(1),
            ..NetFaultPlan::default()
        },
    );
    dup_first.send(1, 10, b"first".to_vec()).unwrap();
    dup_first.send(2, 20, b"second".to_vec()).unwrap();
    let df_obs = dup_first.drain_all().to_vec();
    let df_s = df_obs.iter().find(|o| o.seq == 2).unwrap();
    let df_f: Vec<_> = df_obs.iter().filter(|o| o.seq == 1).collect();
    assert_eq!(df_f.len(), 2);
    assert!(df_s.deliver_tick < df_f[0].deliver_tick);
    assert!(df_f[0].deliver_tick < df_f[1].deliver_tick);

    let mut dup_second = SimulatedNetLink::new(
        9,
        NetFaultPlan {
            reorder_pair: Some((1, 2)),
            duplicate_seq: Some(2),
            ..NetFaultPlan::default()
        },
    );
    dup_second.send(1, 10, b"first".to_vec()).unwrap();
    dup_second.send(2, 12, b"second".to_vec()).unwrap();
    let ds_obs = dup_second.drain_all().to_vec();
    let ds_f = ds_obs.iter().find(|o| o.seq == 1).unwrap();
    let ds_s_max = ds_obs
        .iter()
        .filter(|o| o.seq == 2)
        .map(|o| o.deliver_tick)
        .max()
        .unwrap();
    assert!(ds_s_max < ds_f.deliver_tick);
}

#[test]
fn metered_deadlines_and_stale_guests_fence_service_dispatch() {
    use fos_lab::services::{Child, Endpoint};
    use fos_reference::GuestId;
    use fos_seam::{Clock, Entropy, Ipc, Process};
    let mut model = service_model(Traffic::ZERO);
    let child = Budget {
        cpu: 2,
        deadline: 70,
        ..Budget::cost(0)
    };
    observed(
        &mut model,
        Op::CarveBudget(ROOT, child),
        Ok(Reply::Child(1)),
    );
    let frame = GuestId(0);
    observed(
        &mut model,
        Op::EnterGuest {
            home: ROOT,
            region: 1,
        },
        Ok(Reply::Entered(frame)),
    );
    observed(&mut model, Op::AdvanceTo(69), Ok(Reply::Done));
    let cx = Request::new(16);
    let file = File::default();
    let (_tx, rx) = Stream::pair();
    let endpoint = Endpoint::new(Some);
    let mut home = Services::metered(0, &mut model, Payer::Member(ROOT));
    assert_eq!(
        home.call(&cx, &endpoint, [1; 16]).value(),
        &Err(Failure::Denied)
    );
    drop(home);
    let mut guest = Services::metered(0, &mut model, Payer::Guest(frame));
    assert_eq!(*guest.now().value(), 69);
    assert_eq!(guest.advance(), Ok(()));
    assert_eq!(*guest.now().value(), 70);
    let mut dst = [0xcc; 1];
    assert_eq!(guest.fill(&cx, &mut dst).value(), &Err(Failure::Cancelled));
    assert_eq!(
        guest.poll_exit(&cx, &Child::default()).value(),
        &Err(Failure::Cancelled)
    );
    assert_eq!(
        guest.write_at(&cx, &file, 0, b"a").value(),
        &Err(Failure::Cancelled)
    );
    assert_eq!(
        guest.receive(&cx, &rx, &mut dst).value(),
        &Err(Failure::Cancelled)
    );
    assert_eq!(
        guest.call(&cx, &endpoint, [2; 16]).value(),
        &Err(Failure::Cancelled)
    );
    drop(guest);
    observed(&mut model, Op::LeaveGuest(frame), Ok(Reply::Done));
    let mut stale = Services::metered(0, &mut model, Payer::Guest(frame));
    assert_eq!(
        stale.receive(&cx, &rx, &mut dst).value(),
        &Err(Failure::Denied)
    );
    assert_eq!(
        stale.write_at(&cx, &file, u64::MAX, b"a").value(),
        &Err(Failure::Denied)
    );
    let cancelled = Request::new(0);
    cancelled.cancel();
    assert_eq!(
        stale.receive(&cancelled, &rx, &mut dst).value(),
        &Err(Failure::Cancelled)
    );
    assert_eq!(dst, [0xcc]);
    drop(stale);
    let mut home = Services::metered(0, &mut model, Payer::Member(ROOT));
    assert_eq!(home.call(&cx, &endpoint, [3; 16]).value(), &Ok([3; 16]));
    drop(home);
    observed(&mut model, Op::AdvanceTo(u64::MAX), Ok(Reply::Done));
    let mut at_limit = Services::metered(0, &mut model, Payer::Member(ROOT));
    assert_eq!(at_limit.advance(), Err(Failure::Exhausted));
    assert_eq!(*at_limit.now().value(), u64::MAX);
}

#[test]
fn traffic_oracle_rejects_balanced_wrong_payers_and_double_retirement() {
    use fos_reference::{GuestId, Op::*, Refusal};
    let grant = |cpu, amount| Budget {
        cpu,
        traffic: Traffic {
            io_bytes: amount,
            io_ops: amount,
            network_bytes: amount,
            audit_bytes: amount,
        },
        ..Budget::cost(0)
    };
    let mut m = Model::with_funded_close(grant(4, 20)).unwrap();
    let done = Ok(Reply::Done);
    control(&mut m, CarveBudget(0, grant(3, 10)), Fault::Budget, |s| {
        // Keep both accounts balanced, but quietly enlarge the child's grant.
        s.accounts[0].traffic_free.network_bytes -= 1;
        s.accounts[1].grant.traffic.network_bytes += 1;
        s.accounts[1].traffic_free.network_bytes += 1;
    });
    let guest = GuestId(0);
    observed(
        &mut m,
        EnterGuest { home: 0, region: 1 },
        Ok(Reply::Entered(guest)),
    );
    let amount = Traffic {
        io_bytes: 4,
        io_ops: 1,
        network_bytes: 3,
        audit_bytes: 2,
    };
    let op = ChargeGuest(guest, amount);
    assert_eq!(
        check(m.state(), op, Err(Refusal::Exhausted), m.state()),
        Err(Fault::UnexpectedReply)
    );
    control(&mut m, op, Fault::Budget, |s| {
        s.accounts[1].traffic_spent.network_bytes -= 1;
        s.accounts[1].traffic_free.network_bytes += 1;
        s.accounts[0].traffic_spent.network_bytes += 1;
        s.accounts[0].traffic_free.network_bytes -= 1;
    });
    observed(&mut m, LeaveGuest(guest), done);
    control(&mut m, Charge(1, amount), Fault::Budget, |s| {
        let a = &mut s.accounts[1];
        std::mem::swap(&mut a.traffic_free.io_ops, &mut a.traffic_free.audit_bytes);
        std::mem::swap(
            &mut a.traffic_spent.io_ops,
            &mut a.traffic_spent.audit_bytes,
        );
    });
    let overdrawn = Charge(
        1,
        Traffic {
            audit_bytes: 7,
            ..Traffic::ZERO
        },
    );
    observed(&mut m, overdrawn, Err(Refusal::Exhausted));
    assert_eq!(
        check(m.state(), overdrawn, done, m.state()),
        Err(Fault::Budget)
    );
    for op in [Cancel(1), Drain(1), Finalize(1)] {
        observed(&mut m, op, done);
    }
    control(&mut m, Close(1), Fault::Budget, |s| {
        s.accounts[0].traffic_free.io_bytes -= 8;
        s.accounts[0].traffic_spent.io_bytes += 8;
    });
    control(&mut m, AdvanceTo(1), Fault::Budget, |s| {
        s.accounts[0].traffic_free.audit_bytes += 1;
    });
}

#[test]
fn memory_oracle_rejects_reassigned_charges_and_early_refunds() {
    use fos_reference::{Handle, Op::*, Refusal};
    let budget = |guarantee, limit| Budget {
        memory_guarantee: guarantee,
        memory_limit: limit,
        ..Budget::cost(0)
    };
    let mut m = Model::with_budget(budget(3, 4)).unwrap();
    control(&mut m, CarveBudget(0, budget(2, 9)), Fault::Budget, |s| {
        s.accounts[1].grant.memory_limit = 9;
    });
    control(&mut m, CarveBudget(0, budget(1, 3)), Fault::Budget, |s| {
        s.accounts[0].memory_unassigned += 1;
    });
    let h = |slot| Handle {
        slot,
        generation: 1,
    };
    observed(&mut m, Create(1, 10), Ok(Reply::Handle(h(0))));
    observed(&mut m, Create(2, 20), Ok(Reply::Handle(h(1))));
    let transfer = Transfer(h(0), 2);
    // Both endpoints have room, but the source guarantee remains reserved.
    observed(&mut m, transfer, Err(Refusal::Exhausted));
    assert_eq!(
        check(m.state(), transfer, Ok(Reply::Handle(h(2))), m.state()),
        Err(Fault::Budget)
    );
    observed(&mut m, Release(h(1)), Ok(Reply::Done));
    control(&mut m, transfer, Fault::Budget, |s| {
        s.accounts[1].memory_local += 1;
        s.accounts[2].memory_local -= 1;
    });
    observed(&mut m, Cancel(1), Ok(Reply::Done));
    observed(&mut m, DrainUntil(1, 9), Ok(Reply::Done));
    control(&mut m, FinishCleanup(1), Fault::Budget, |s| {
        s.accounts[1].memory_local = 0;
    });
    control(&mut m, Finalize(1), Fault::Budget, |s| {
        s.accounts[0].memory_unassigned += 2;
    });
    control(&mut m, Close(1), Fault::Budget, |s| {
        s.accounts[2].memory_local -= 1;
    });
    assert_eq!(m.state().accounts[0].memory_unassigned, 2);
    assert_eq!(m.state().accounts[2].memory_local, 1);
    observed(
        &mut m,
        Read(Handle {
            slot: 1,
            generation: 2,
        }),
        Err(Refusal::Revoked),
    );
}

#[test]
fn memory_limit_sweep_distinguishes_guaranteed_and_shared_capacity() {
    use fos_reference::{Handle, Op::*, Refusal};
    let mut outcomes = [0; 2];
    // Two objects and two entries move from a 2/2 split to 1/3. Vary
    // guarantees and shared headroom independently of the implementation.
    for limit in 4..=6 {
        for source in 0..=2 {
            for dest in 0..=2 {
                let grant = |memory_guarantee| Budget {
                    memory_guarantee,
                    memory_limit: limit,
                    ..Budget::cost(0)
                };
                let mut m = Model::with_budget(grant(limit)).unwrap();
                observed(&mut m, CarveBudget(0, grant(source)), Ok(Reply::Child(1)));
                observed(&mut m, CarveBudget(0, grant(dest)), Ok(Reply::Child(2)));
                let h = |slot| Handle {
                    slot,
                    generation: 1,
                };
                observed(&mut m, Create(1, 1), Ok(Reply::Handle(h(0))));
                observed(&mut m, Create(2, 2), Ok(Reply::Handle(h(1))));
                let fits = source < 2 || limit > 4;
                let expected = if fits {
                    Ok(Reply::Handle(h(2)))
                } else {
                    Err(Refusal::Exhausted)
                };
                observed(&mut m, Transfer(h(0), 2), expected);
                observed(
                    &mut m,
                    Read(if fits { h(2) } else { h(0) }),
                    Ok(Reply::Value(1)),
                );
                outcomes[usize::from(fits)] += 1;
            }
        }
    }
    assert_eq!(outcomes, [3, 24]);
}

#[test]
fn guest_cutoff_races_cover_local_completion_return_and_home_exit() {
    use fos_reference::{Cleanup, GuestId, Op::*, Refusal};
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    let setup = || {
        let mut base = Model::with_funded_close(grant(8)).unwrap();
        observed(
            &mut base,
            CarveWithGrace(0, grant(5), 1),
            Ok(Reply::Child(1)),
        );
        observed(
            &mut base,
            CarveWithGrace(0, grant(2), 1),
            Ok(Reply::Child(2)),
        );
        for (id, home) in [(0, 0), (1, 2)] {
            observed(
                &mut base,
                EnterGuest { home, region: 1 },
                Ok(Reply::Entered(GuestId(id))),
            );
        }
        for op in [
            Cancel(1),
            DrainUntil(1, 5),
            Cancel(2),
            DrainUntil(2, 6),
            AdvanceTo(4),
        ] {
            observed(&mut base, op, Ok(Reply::Done));
        }
        base
    };
    // Permute all four events. Only a sample in last place permits close.
    // The second guest's home can exit throughout, even after tick five.
    for finish in [FinishCleanup(1), ExitMember(1)] {
        let mut closed = 0;
        let mut expired = 0;
        for first in 0..2 {
            for local in 0..3 {
                for sample in 0..4 {
                    let mut ops = vec![LeaveGuest(GuestId(0))];
                    ops.insert(first, ExitMember(2));
                    ops.insert(local, finish);
                    ops.insert(sample, AdvanceTo(5));
                    let mut m = setup();
                    for (index, &op) in ops.iter().enumerate() {
                        let expected = match op {
                            _ if op == finish && index > sample => Err(Refusal::WrongPhase),
                            ExitMember(_) => Ok(Reply::Exited { leaked: 0 }),
                            _ => Ok(Reply::Done),
                        };
                        observed(&mut m, op, expected);
                        if local <= index && index < sample && index < 2 {
                            assert_eq!(
                                m.state().accounts[1].cleanup,
                                Cleanup::GuestsUntil(5),
                                "{ops:?}"
                            );
                            for retry in [
                                FinishCleanup(1),
                                ExitMember(1),
                                SpendCleanup(1, 1),
                                ExpireDrain(1),
                            ] {
                                observed(&mut m, retry, Err(Refusal::WrongPhase));
                            }
                            observed(&mut m, Finalize(1), Err(Refusal::Busy));
                        }
                    }
                    let child = &m.state().accounts[1];
                    assert_eq!(
                        (
                            child.cpu_free,
                            child.cpu_protected,
                            child.cpu_spent,
                            child.cpu_grace
                        ),
                        (2, Some(1), 1, Some(1)),
                        "{ops:?}"
                    );
                    assert!(m.state().guests.iter().all(|g| !g.active));
                    if sample == 3 {
                        assert_eq!(child.cleanup, Cleanup::Finished, "{ops:?}");
                        observed(&mut m, Finalize(1), Ok(Reply::Done));
                        observed(&mut m, Close(1), Ok(Reply::Done));
                        closed += 1;
                    } else {
                        assert_eq!(child.cleanup, Cleanup::Expired, "{ops:?}");
                        observed(
                            &mut m,
                            Finalize(1),
                            Err(Refusal::ForcedFinalizationRequired),
                        );
                        expired += 1;
                    }
                }
            }
        }
        assert_eq!((closed, expired), (6, 18));
    }
}

#[test]
fn guest_cutoff_rejects_erasure_rearming_and_late_recovery() {
    use fos_reference::{Cleanup, GuestId, Op::*, Refusal};
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    for expiry in [AdvanceTo(5), AdvanceTo(u64::MAX), ExpireDrain(1)] {
        let mut m = Model::with_funded_close(grant(3)).unwrap();
        observed(&mut m, CarveBudget(0, grant(2)), Ok(Reply::Child(1)));
        observed(
            &mut m,
            EnterGuest { home: 0, region: 1 },
            Ok(Reply::Entered(GuestId(0))),
        );
        observed(&mut m, Cancel(1), Ok(Reply::Done));
        observed(&mut m, DrainUntil(1, 5), Ok(Reply::Done));
        control(&mut m, FinishCleanup(1), Fault::Phase, |s| {
            s.accounts[1].cleanup = Cleanup::Finished
        });
        assert_eq!(m.state().accounts[1].cleanup, Cleanup::GuestsUntil(5));
        control(&mut m, AdvanceTo(4), Fault::Phase, |s| {
            s.accounts[1].cleanup = Cleanup::GuestsUntil(6)
        });
        control(&mut m, expiry, Fault::Phase, |s| {
            s.accounts[1].cleanup = Cleanup::GuestsUntil(5)
        });
        observed(
            &mut m,
            Finalize(1),
            Err(Refusal::ForcedFinalizationRequired),
        );
        control(&mut m, LeaveGuest(GuestId(0)), Fault::Phase, |s| {
            s.accounts[1].cleanup = Cleanup::Finished
        });
        observed(
            &mut m,
            Finalize(1),
            Err(Refusal::ForcedFinalizationRequired),
        );
    }
}

#[test]
fn guest_census_rejects_early_zero_and_balanced_home_charges() {
    use fos_reference::{GuestId, Op::*, Refusal};
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    let mut m = Model::with_funded_close(grant(8)).unwrap();
    observed(&mut m, CarveBudget(0, grant(4)), Ok(Reply::Child(1)));
    let enter = EnterGuest { home: 0, region: 1 };
    let reply = control(&mut m, enter, Fault::Ownership, |s| s.guests[0].home = 1);
    assert_eq!(reply, Reply::Entered(GuestId(0)));
    observed(&mut m, SpendCpu(0, 1), Err(Refusal::Busy));
    control(&mut m, SpendGuestCpu(GuestId(0), 1), Fault::Budget, |s| {
        s.accounts[1].cpu_free += 1;
        s.accounts[1].cpu_spent -= 1;
        s.accounts[0].cpu_free -= 1;
        s.accounts[0].cpu_spent += 1;
    });
    control(&mut m, Cancel(1), Fault::Quiescence, |s| {
        // A forged early return can balance the entire ledger.
        s.guests[0].active = false;
        s.accounts[1].cpu_free += 1;
        s.accounts[1].cpu_protected = Some(1);
    });
    observed(&mut m, enter, Err(Refusal::Closing));
    observed(&mut m, DrainUntil(1, 5), Ok(Reply::Done));
    observed(&mut m, FinishCleanup(1), Ok(Reply::Done));
    observed(&mut m, Finalize(1), Err(Refusal::Busy));
    let mut premature = m.state().clone();
    premature.accounts[1].phase = Phase::Finalizing;
    assert_eq!(
        check(m.state(), Finalize(1), Ok(Reply::Done), &premature),
        Err(Fault::Quiescence)
    );
    control(&mut m, LeaveGuest(GuestId(0)), Fault::Budget, |s| {
        s.accounts[1].cpu_spent += 1;
        s.accounts[1].cpu_free -= 1;
    });
    observed(&mut m, LeaveGuest(GuestId(0)), Err(Refusal::Stale));
    control(&mut m, Finalize(1), Fault::Quiescence, |s| {
        s.guests[0].active = true
    });
    observed(&mut m, Close(1), Ok(Reply::Done));
}

#[test]
fn home_exit_unwinds_only_outbound_guests_and_preserves_permit_faults() {
    use fos_reference::{GuestId, Holder, ObligationKind, Op::*, Refusal};
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    for leaked in [false, true] {
        let mut m = Model::with_funded_close(grant(12)).unwrap();
        observed(&mut m, CarveWithGrace(0, grant(4), 1), Ok(Reply::Child(1)));
        observed(&mut m, CarveBudget(0, grant(5)), Ok(Reply::Child(2)));
        observed(&mut m, CarveBudget(2, grant(2)), Ok(Reply::Child(3)));
        if leaked {
            observed(&mut m, Reserve(1, 0), Ok(Reply::Permit(0)));
        }
        for (id, home, region) in [(0, 1, 2), (1, 0, 1), (2, 1, 3)] {
            observed(
                &mut m,
                EnterGuest { home, region },
                Ok(Reply::Entered(GuestId(id))),
            );
        }
        observed(&mut m, Cancel(1), Ok(Reply::Done));
        observed(&mut m, DrainUntil(1, 5), Ok(Reply::Done));
        observed(&mut m, FinishCleanup(1), Err(Refusal::Busy));
        let before = m.state().clone();
        let result = m.step(ExitMember(1));
        assert_eq!(
            result,
            Ok(Reply::Exited {
                leaked: usize::from(leaked)
            })
        );
        let expected = if leaked {
            Err(Fault::ObligationLeaked {
                ticket: 0,
                kind: ObligationKind::SemaphorePermit,
                holder: Holder::SoleMember(1),
                region: 1,
                amount: 0,
            })
        } else {
            Ok(())
        };
        assert_eq!(check(&before, ExitMember(1), result, m.state()), expected);
        let s = m.state();
        assert!(!s.guests[0].active && s.guests[1].active && !s.guests[2].active);
        for id in [2, 3] {
            assert_eq!(
                (s.accounts[id].cpu_protected, s.accounts[id].cpu_spent),
                (Some(1), 1)
            );
        }
        let mut hidden = s.clone();
        hidden.accounts[2].cpu_spent = 0;
        hidden.accounts[2].cpu_free += 1;
        assert_eq!(
            check(&before, ExitMember(1), result, &hidden),
            Err(Fault::Budget)
        );
        if !leaked {
            observed(&mut m, LeaveGuest(GuestId(2)), Err(Refusal::Stale));
            observed(&mut m, Finalize(1), Err(Refusal::Busy));
            for op in [LeaveGuest(GuestId(1)), Finalize(1), Close(1)] {
                observed(&mut m, op, Ok(Reply::Done));
            }
        }
    }
}

#[test]
fn protected_balance_follows_the_live_census_not_just_the_total() {
    use fos_reference::{Op::*, Refusal};
    let grant = |cpu| Budget {
        cpu,
        ..Budget::cost(0)
    };
    let mut m = Model::with_funded_close(grant(7)).unwrap();
    observed(&mut m, Carve(0, 0), Err(Refusal::Exhausted));
    observed(
        &mut m,
        CarveWithGrace(0, grant(4), 4),
        Err(Refusal::Exhausted),
    );
    control(&mut m, CarveWithGrace(0, grant(4), 1), Fault::Budget, |s| {
        s.accounts[1].cpu_protected = None;
        s.accounts[1].cpu_free += 1;
    });
    let Reply::Handle(h) = control(&mut m, Create(1, 7), Fault::Budget, |s| {
        s.accounts[1].cpu_free += 1;
        s.accounts[1].cpu_protected = Some(2);
    }) else {
        panic!()
    };
    for op in [Reserve(1, 0), Create(1, 0), Duplicate(h, Rights::ALL)] {
        observed(&mut m, op, Err(Refusal::Exhausted));
    }
    let Reply::Handle(alias) = control(&mut m, Transfer(h, 0), Fault::Budget, |s| {
        // Keep both per-account sums correct but leave the entry bill at home.
        s.accounts[1].cpu_free -= 1;
        s.accounts[1].cpu_protected = Some(3);
        s.accounts[0].cpu_free += 1;
        s.accounts[0].cpu_protected = Some(1);
    }) else {
        panic!()
    };
    for op in [Cancel(1), DrainUntil(1, 5), FinishCleanup(1), Finalize(1)] {
        observed(&mut m, op, Ok(Reply::Done));
    }
    let before = m.state().clone();
    control(&mut m, Close(1), Fault::Budget, |s| {
        s.accounts[0].cpu_spent -= 1;
        s.accounts[0].cpu_free += 1;
    });
    let mut hidden = m.state().clone();
    hidden.accounts[1].cpu_spent -= 1;
    assert_eq!(
        check(&before, Close(1), Ok(Reply::Done), &hidden),
        Err(Fault::Budget)
    );
    observed(&mut m, Read(alias), Err(Refusal::Revoked));
    control(&mut m, Release(alias), Fault::Budget, |s| {
        s.accounts[0].cpu_free -= 1;
        s.accounts[0].cpu_spent += 1;
    });
    let root = &m.state().accounts[0];
    assert_eq!(
        (root.cpu_free, root.cpu_protected, root.cpu_spent),
        (4, Some(1), 2)
    );
}

#[test]
fn abandoned_permits_spend_only_their_own_teardown_units() {
    use fos_reference::{Holder, ObligationKind, Op::*, Refusal};
    let mut m = Model::with_funded_close(Budget {
        cpu: 5,
        ..Budget::cost(2)
    })
    .unwrap();
    let grant = Budget {
        cpu: 4,
        ..Budget::cost(2)
    };
    observed(&mut m, CarveWithGrace(0, grant, 1), Ok(Reply::Child(1)));
    observed(&mut m, Reserve(1, 2), Ok(Reply::Permit(0)));
    observed(&mut m, Reserve(1, 0), Ok(Reply::Permit(1)));
    observed(&mut m, Reserve(1, 0), Err(Refusal::Exhausted));
    observed(&mut m, Cancel(1), Ok(Reply::Done));
    observed(&mut m, DrainUntil(1, 7), Ok(Reply::Done));
    let before = m.state().clone();
    let result = m.step(ExitMember(1));
    assert_eq!(result, Ok(Reply::Exited { leaked: 2 }));
    let leak = Fault::ObligationLeaked {
        ticket: 0,
        kind: ObligationKind::SemaphorePermit,
        holder: Holder::SoleMember(1),
        region: 1,
        amount: 2,
    };
    assert_eq!(check(&before, ExitMember(1), result, m.state()), Err(leak));
    let a = &m.state().accounts[1];
    assert_eq!(
        (
            a.free,
            a.cpu_free,
            a.cpu_grace,
            a.cpu_protected,
            a.cpu_spent
        ),
        (2, 0, Some(1), Some(1), 2)
    );
    let mut forged = m.state().clone();
    forged.accounts[1].cpu_spent = 0;
    forged.accounts[1].cpu_free = 2;
    assert_eq!(
        check(&before, ExitMember(1), result, &forged),
        Err(Fault::Budget)
    );
    for op in [Finalize(1), Close(1)] {
        let before = m.state().clone();
        let reply = m.step(op);
        assert_eq!(reply, Ok(Reply::Done));
        assert_eq!(check(&before, op, reply, m.state()), Err(leak));
    }
    let root = &m.state().accounts[0];
    assert_eq!(
        (root.cpu_free, root.cpu_protected, root.cpu_spent),
        (1, Some(1), 3)
    );
}

#[test]
fn member_exit_exposes_leaks_even_after_recovery_and_retirement() {
    use fos_reference::{Decision, Holder, ObligationKind, Refusal};
    let mut m = Model::new(7);
    observed(&mut m, Op::Carve(0, 5), Ok(Reply::Child(1)));
    observed(&mut m, Op::Reserve(0, 2), Ok(Reply::Permit(0)));
    control(&mut m, Op::Reserve(1, 0), Fault::Settlement, |s| {
        s.tickets[1].holder = Holder::SoleMember(0);
    });
    observed(&mut m, Op::Reserve(1, 3), Ok(Reply::Permit(2)));
    observed(&mut m, Op::Cancel(1), Ok(Reply::Done));
    observed(&mut m, Op::DrainUntil(1, 10), Ok(Reply::Done));
    observed(&mut m, Op::FinishCleanup(1), Err(Refusal::Busy));
    let before = m.state().clone();
    let exit = Op::ExitMember(1);
    let result = m.step(exit);
    assert_eq!(result, Ok(Reply::Exited { leaked: 2 }));
    let after = m.state();
    let leak = Fault::ObligationLeaked {
        ticket: 1,
        kind: ObligationKind::SemaphorePermit,
        holder: Holder::SoleMember(1),
        region: 1,
        amount: 0,
    };
    assert_eq!(check(&before, exit, result, after), Err(leak));
    assert_eq!(
        check(&before, exit, Err(Refusal::Busy), &before),
        Err(Fault::UnexpectedReply)
    );
    assert_eq!(
        check(&before, exit, Ok(Reply::Exited { leaked: 1 }), after),
        Err(Fault::Settlement)
    );
    for id in [1, 2] {
        let mut silent = after.clone();
        silent.tickets[id].decision = Decision::Aborted;
        assert_eq!(
            check(&before, exit, result, &silent),
            Err(Fault::Settlement)
        );
    }
    let mut foreign = after.clone();
    foreign.tickets[0].decision = Decision::Leaked;
    foreign.accounts[0].escrow = 0;
    foreign.accounts[0].free = 2;
    assert_eq!(
        check(&before, exit, result, &foreign),
        Err(Fault::Settlement)
    );
    for free in [2, 6] {
        let mut wrong = after.clone();
        wrong.accounts[1].free = free;
        assert_eq!(check(&before, exit, result, &wrong), Err(Fault::Budget));
    }
    for op in [Op::Finalize(1), Op::Close(1)] {
        let prior = m.state().clone();
        let reply = m.step(op);
        assert_eq!(reply, Ok(Reply::Done));
        assert_eq!(check(&prior, op, reply, m.state()), Err(leak));
    }
}

#[test]
fn metered_permit_races_cover_every_order_around_drain() {
    use fos_reference::{Cleanup, Decision, Holder, ObligationKind, Op::*};

    // Compute the winner from positions alone, before seeing any reply.
    fn race(ops: &[Op]) -> Decision {
        let at = |op| ops.iter().position(|&x| x == op).unwrap();
        let (commit, abort, cancel) = (at(Commit(0)), at(Abort(0)), at(Cancel(1)));
        let (drain, exit) = (at(DrainUntil(1, 3)), at(ExitMember(1)));
        let cutoff = at(AdvanceTo(3));
        let expected = if commit < cancel.min(abort) {
            Decision::Committed
        } else if abort < cancel || (drain < abort && abort < exit.min(cutoff)) {
            Decision::Aborted
        } else if exit < cutoff {
            Decision::Leaked
        } else {
            Decision::Reserved
        };
        let grant = Budget {
            cpu: 1,
            ..Budget::cost(1)
        };
        let mut m = Model::with_budget(grant).unwrap();
        observed(&mut m, CarveWithGrace(0, grant, 1), Ok(Reply::Child(1)));
        observed(&mut m, Reserve(1, 1), Ok(Reply::Permit(0)));
        for (step, &op) in ops.iter().enumerate() {
            let before = m.state().clone();
            let reply = m.step(op);
            let verdict = if expected == Decision::Leaked && step >= exit {
                Err(Fault::ObligationLeaked {
                    ticket: 0,
                    kind: ObligationKind::SemaphorePermit,
                    holder: Holder::SoleMember(1),
                    region: 1,
                    amount: 1,
                })
            } else {
                Ok(())
            };
            assert_eq!(
                check(&before, op, reply, m.state()),
                verdict,
                "{ops:?} at {op:?}"
            );
        }
        let cleanup = if exit < cutoff {
            Cleanup::Finished
        } else {
            Cleanup::Expired
        };
        assert_eq!(m.state().accounts[1].cleanup, cleanup, "{ops:?}");
        let actual = m.state().tickets[0].decision;
        assert_eq!(actual, expected, "{ops:?}");
        actual
    }

    // Each insertion is reversible, so every order occurs once.
    let (mut commits, mut aborts, mut leaks, mut pending) = (0, 0, 0, 0);
    for i in 0..4 {
        for j in 0..5 {
            for k in 0..6 {
                let mut ops = vec![Cancel(1), DrainUntil(1, 3), ExitMember(1)];
                ops.insert(i, Commit(0));
                ops.insert(j, Abort(0));
                ops.insert(k, AdvanceTo(3));
                match race(&ops) {
                    Decision::Committed => commits += 1,
                    Decision::Aborted => aborts += 1,
                    Decision::Leaked => leaks += 1,
                    Decision::Reserved => pending += 1,
                    Decision::Retired => panic!("a member permit retired as scheduler work"),
                }
            }
        }
    }
    assert_eq!((commits, aborts, leaks, pending), (24, 34, 15, 47));
}

#[test]
fn an_exit_after_settlement_is_clean_and_cannot_invent_a_leak() {
    use fos_reference::{Decision, Refusal};
    for winner in [Op::Commit(0), Op::Abort(0)] {
        let mut m = Model::new(3);
        observed(&mut m, Op::Carve(0, 3), Ok(Reply::Child(1)));
        observed(&mut m, Op::Reserve(1, 3), Ok(Reply::Permit(0)));
        observed(&mut m, winner, Ok(Reply::Done));
        for op in [Op::Abort(0), Op::Commit(0)] {
            observed(&mut m, op, Err(Refusal::Settled));
        }
        observed(&mut m, Op::Cancel(1), Ok(Reply::Done));
        observed(&mut m, Op::DrainUntil(1, 3), Ok(Reply::Done));
        let exited = control(&mut m, Op::ExitMember(1), Fault::Settlement, |s| {
            s.tickets[0].decision = Decision::Leaked;
        });
        assert_eq!(exited, Reply::Exited { leaked: 0 });
        observed(&mut m, Op::ExitMember(1), Err(Refusal::WrongPhase));
        for op in [Op::AdvanceTo(3), Op::Finalize(1), Op::Close(1)] {
            observed(&mut m, op, Ok(Reply::Done));
        }
        let root = &m.state().accounts[0];
        let expected = if winner == Op::Commit(0) {
            (0, 3)
        } else {
            (3, 0)
        };
        assert_eq!((root.free, root.spent), expected);
    }
}

#[test]
fn distinguish_cleanup_charges_from_balanced_ordinary_spend() {
    use fos_reference::{Cleanup, Refusal};
    let grant = Budget {
        cpu: 4,
        ..Budget::cost(5)
    };
    let mut m = Model::with_budget(grant).unwrap();
    observed(
        &mut m,
        Op::CarveWithGrace(0, grant, 5),
        Err(Refusal::Exhausted),
    );
    control(
        &mut m,
        Op::CarveWithGrace(0, grant, 2),
        Fault::Budget,
        |s| {
            s.accounts[1].cpu_free += 1;
            s.accounts[1].cpu_grace = Some(1);
        },
    );
    observed(&mut m, Op::SpendCpu(1, 3), Err(Refusal::Exhausted));
    observed(&mut m, Op::SpendCleanup(1, 1), Err(Refusal::WrongPhase));
    control(&mut m, Op::SpendCpu(1, 1), Fault::Budget, |s| {
        s.accounts[1].cpu_free += 1;
        s.accounts[1].cpu_grace = Some(1);
    });
    observed(&mut m, Op::Reserve(1, 1), Ok(Reply::Permit(0)));
    observed(&mut m, Op::Cancel(1), Ok(Reply::Done));
    observed(&mut m, Op::Abort(0), Err(Refusal::Closing));
    observed(&mut m, Op::Drain(1), Err(Refusal::WrongPhase));
    observed(&mut m, Op::DrainUntil(1, 10), Ok(Reply::Done));
    observed(&mut m, Op::ExpireDrain(1), Err(Refusal::WrongPhase));
    observed(&mut m, Op::SpendCleanup(1, 3), Err(Refusal::Exhausted));
    control(&mut m, Op::SpendCleanup(1, 1), Fault::Budget, |s| {
        s.accounts[1].cpu_free -= 1;
        s.accounts[1].cpu_grace = Some(2);
    });
    control(&mut m, Op::AdvanceTo(9), Fault::Phase, |s| {
        s.accounts[1].cleanup = Cleanup::Expired;
    });
    observed(&mut m, Op::Abort(0), Ok(Reply::Done));
    control(&mut m, Op::FinishCleanup(1), Fault::Budget, |s| {
        s.accounts[1].cpu_free += 1;
        s.accounts[1].cpu_grace = None;
    });
    observed(&mut m, Op::Finalize(1), Ok(Reply::Done));
    control(&mut m, Op::Close(1), Fault::Budget, |s| {
        // Charge unconsumed grace as if it had been spent.
        s.accounts[0].cpu_free -= 1;
        s.accounts[0].cpu_spent += 1;
    });
    let root = &m.state().accounts[0];
    assert_eq!((root.cpu_free, root.cpu_spent), (2, 2));
}

#[test]
fn detect_missed_grace_expiry_and_forged_refunds() {
    use fos_reference::{Cleanup, Refusal};
    let grant = Budget {
        cpu: 3,
        ..Budget::cost(0)
    };
    for grace in [0, 2] {
        let mut m = Model::with_budget(grant).unwrap();
        observed(
            &mut m,
            Op::CarveWithGrace(0, grant, grace),
            Ok(Reply::Child(1)),
        );
        observed(&mut m, Op::Cancel(1), Ok(Reply::Done));
        let mut cutoff = Op::DrainUntil(1, 7);
        if grace > 0 {
            observed(&mut m, cutoff, Ok(Reply::Done));
            cutoff = Op::SpendCleanup(1, grace);
        }
        control(&mut m, cutoff, Fault::Phase, |s| {
            s.accounts[1].cleanup = Cleanup::PendingUntil(7);
        });
        observed(&mut m, Op::SpendCleanup(1, 0), Err(Refusal::WrongPhase));
        control(&mut m, Op::AdvanceTo(7), Fault::Budget, |s| {
            s.accounts[1].cpu_grace = Some(1);
            s.accounts[1].cpu_free -= 1;
        });
        observed(
            &mut m,
            Op::Finalize(1),
            Err(Refusal::ForcedFinalizationRequired),
        );
    }
}

#[test]
fn detect_missed_early_and_reset_cleanup_cutoffs() {
    use fos_reference::{Cleanup, Refusal};
    let mut m = Model::new(0);
    for id in 1..=4 {
        observed(&mut m, Op::Carve(0, 0), Ok(Reply::Child(id)));
        observed(&mut m, Op::Cancel(id), Ok(Reply::Done));
    }
    control(&mut m, Op::DrainUntil(1, 5), Fault::Phase, |s| {
        s.accounts[1].cleanup = Cleanup::PendingUntil(6)
    });
    observed(&mut m, Op::DrainUntil(1, 9), Err(Refusal::WrongPhase));
    observed(&mut m, Op::DrainUntil(2, 6), Ok(Reply::Done));
    observed(&mut m, Op::DrainUntil(3, 6), Ok(Reply::Done));
    observed(&mut m, Op::DrainUntil(4, 0), Ok(Reply::Done));
    observed(
        &mut m,
        Op::Finalize(4),
        Err(Refusal::ForcedFinalizationRequired),
    );
    control(&mut m, Op::AdvanceTo(4), Fault::Phase, |s| {
        s.accounts[1].cleanup = Cleanup::Expired
    });
    observed(&mut m, Op::Finalize(1), Err(Refusal::Busy));
    assert_eq!(
        check(m.state(), Op::Finalize(1), Ok(Reply::Done), m.state()),
        Err(Fault::Quiescence)
    );
    control(&mut m, Op::FinishCleanup(2), Fault::Phase, |s| {
        s.accounts[2].cleanup = Cleanup::PendingUntil(6)
    });
    observed(&mut m, Op::ExpireDrain(3), Ok(Reply::Done));
    control(&mut m, Op::AdvanceTo(5), Fault::Phase, |s| {
        s.accounts[1].cleanup = Cleanup::PendingUntil(5)
    });
    observed(&mut m, Op::FinishCleanup(1), Err(Refusal::WrongPhase));
    control(&mut m, Op::AdvanceTo(8), Fault::Phase, |s| {
        s.accounts[2].cleanup = Cleanup::Expired
    });
    observed(&mut m, Op::Finalize(2), Ok(Reply::Done));
    observed(&mut m, Op::Close(2), Ok(Reply::Done));
    for id in [1, 3] {
        observed(
            &mut m,
            Op::Finalize(id),
            Err(Refusal::ForcedFinalizationRequired),
        );
    }
}

#[test]
fn finalizing_owner_cannot_release_but_foreign_owner_can() {
    use fos_reference::Refusal::{Closing, Stale};
    let mut m = Model::new(1);
    observed(&mut m, Op::Carve(0, 1), Ok(Reply::Child(1)));
    let owned = fos_reference::Handle {
        slot: 0,
        generation: 1,
    };
    let copy = fos_reference::Handle {
        slot: 1,
        generation: 1,
    };
    let foreign = fos_reference::Handle {
        slot: 2,
        generation: 1,
    };
    observed(&mut m, Op::Create(1, 4), Ok(Reply::Handle(owned)));
    observed(
        &mut m,
        Op::Duplicate(owned, Rights::ALL),
        Ok(Reply::Handle(copy)),
    );
    observed(&mut m, Op::Transfer(copy, 0), Ok(Reply::Handle(foreign)));
    for op in [Op::Cancel(1), Op::Drain(1), Op::Finalize(1)] {
        observed(&mut m, op, Ok(Reply::Done));
    }
    let mut early = m.state().clone();
    early.entries.remove(&owned.slot);
    assert_eq!(
        check(m.state(), Op::Release(owned), Ok(Reply::Done), &early),
        Err(Fault::Phase)
    );
    observed(&mut m, Op::Release(owned), Err(Closing));
    observed(&mut m, Op::Release(foreign), Ok(Reply::Done));
    observed(&mut m, Op::Close(1), Ok(Reply::Done));
    observed(&mut m, Op::Release(owned), Err(Stale));
}

#[test]
fn deadline_oracle_rejects_clock_drift_and_wrong_subtree() {
    use fos_reference::{CancelKind, Refusal};
    let mut m = Model::new(2);
    let timed = Budget {
        deadline: 9,
        ..Budget::cost(1)
    };
    observed(&mut m, Op::CarveBudget(0, timed), Ok(Reply::Child(1)));
    observed(&mut m, Op::Carve(1, 1), Ok(Reply::Child(2)));
    control(&mut m, Op::AdvanceTo(8), Fault::Clock, |s| s.now = 9);
    control(&mut m, Op::Reserve(2, 1), Fault::Clock, |s| s.now = 7);
    let before = m.state().clone();
    let op = Op::AdvanceTo(9);
    let reply = m.step(op);
    assert_eq!(reply, Ok(Reply::Done));
    assert_eq!(check(&before, op, reply, m.state()), Ok(()));
    for id in [0, 1, 2] {
        let mut bad = m.state().clone();
        if id == 0 {
            bad.accounts[id].phase = Phase::Closing;
            bad.accounts[id].first_cancel = Some(CancelKind::Deadline);
        } else {
            bad.accounts[id] = before.accounts[id].clone();
        }
        assert_eq!(check(&before, op, reply, &bad), Err(Fault::Phase));
    }
    observed(&mut m, Op::AdvanceTo(8), Err(Refusal::ClockRegression));
    observed(
        &mut m,
        Op::CarveBudget(0, timed),
        Err(Refusal::DeadlineElapsed),
    );
    observed(&mut m, Op::Commit(0), Err(Refusal::Closing));
    control(&mut m, Op::Drain(2), Fault::Phase, |s| {
        s.accounts[2].first_cancel = Some(CancelKind::User)
    });
    observed(&mut m, Op::ExpireDrain(2), Ok(Reply::Done));
    observed(&mut m, Op::Abort(0), Err(Refusal::Closing));
    observed(&mut m, Op::AdvanceTo(u64::MAX), Ok(Reply::Done));
    observed(
        &mut m,
        Op::Finalize(2),
        Err(Refusal::ForcedFinalizationRequired),
    );
    let mut root = Model::new(0);
    for op in [Op::AdvanceTo(u64::MAX), Op::Drain(0), Op::Finalize(0)] {
        observed(&mut root, op, Ok(Reply::Done));
    }
    observed(&mut root, Op::Close(0), Err(Refusal::Denied));
}

#[test]
fn reject_priority_gain_late_deadline_and_balanced_cpu_mischarges() {
    use fos_reference::Refusal::Exhausted;
    let root = Budget {
        cpu: 6,
        priority_ceiling: 4,
        deadline: 90,
        ..Budget::cost(12)
    };
    let child = Budget {
        cpu: 4,
        priority_ceiling: 9,
        deadline: 70,
        ..Budget::cost(5)
    };
    let mut m = Model::with_budget(root).unwrap();
    control(&mut m, Op::CarveBudget(0, child), Fault::Budget, |s| {
        s.accounts[1].grant.priority_ceiling = 9;
    });
    for (cost, cpu) in [(8, 1), (1, 3)] {
        let op = Op::CarveBudget(0, Budget { cost, cpu, ..child });
        observed(&mut m, op, Err(Exhausted));
        let mut partial = m.state().clone();
        partial.accounts[0].free -= 1;
        assert_eq!(
            check(m.state(), op, Err(Exhausted), &partial),
            Err(Fault::RefusalMutated)
        );
        assert_eq!(
            check(m.state(), op, Ok(Reply::Child(2)), m.state()),
            Err(Fault::Budget)
        );
    }
    control(&mut m, Op::Carve(1, 0), Fault::Budget, |s| {
        s.accounts[2].grant.deadline = 90;
    });
    observed(&mut m, Op::Spend(1, 2), Ok(Reply::Done));
    observed(&mut m, Op::SpendCpu(1, 5), Err(Exhausted));
    control(&mut m, Op::SpendCpu(1, 1), Fault::Budget, |s| {
        s.accounts[1].cpu_free += 1;
        s.accounts[1].cpu_spent -= 1;
        s.accounts[0].cpu_free -= 1;
        s.accounts[0].cpu_spent += 1;
    });
    for op in [
        Op::Cancel(1),
        Op::Drain(1),
        Op::Drain(2),
        Op::Finalize(2),
        Op::Close(2),
        Op::Finalize(1),
    ] {
        observed(&mut m, op, Ok(Reply::Done));
    }
    control(&mut m, Op::Close(1), Fault::Budget, |s| {
        s.accounts[0].cpu_free += 1;
    });
    let p = &m.state().accounts[0];
    assert_eq!((p.free, p.cpu_free, p.spent, p.cpu_spent), (10, 5, 2, 1));
}

#[test]
fn expired_owner_or_home_fences_access_without_implying_quiescence() {
    use fos_reference::Refusal::{Closing, ForcedFinalizationRequired, WrongPhase};
    for expired in [1, 2] {
        let mut m = Model::new(2);
        for id in [1, 2] {
            observed(&mut m, Op::Carve(0, 1), Ok(Reply::Child(id)));
        }
        let Reply::Handle(src) = m.step(Op::Create(1, 17)).unwrap() else {
            panic!()
        };
        let Reply::Handle(alias) = m.step(Op::Transfer(src, 2)).unwrap() else {
            panic!()
        };
        observed(&mut m, Op::Cancel(expired), Ok(Reply::Done));
        observed(&mut m, Op::ExpireDrain(expired), Err(WrongPhase));
        observed(&mut m, Op::Drain(expired), Ok(Reply::Done));
        observed(&mut m, Op::Read(alias), Ok(Reply::Value(17)));
        control(&mut m, Op::ExpireDrain(expired), Fault::Phase, |s| {
            s.accounts[expired].cleanup = fos_reference::Cleanup::Untimed;
        });
        observed(&mut m, Op::ExpireDrain(expired), Err(WrongPhase));
        observed(&mut m, Op::Read(alias), Err(Closing));
        observed(&mut m, Op::Write(alias, 18), Err(Closing));
        observed(&mut m, Op::Revoke(alias), Err(Closing));
        observed(
            &mut m,
            Op::Finalize(expired),
            Err(ForcedFinalizationRequired),
        );
        assert_eq!(
            check(m.state(), Op::Finalize(expired), Ok(Reply::Done), m.state()),
            Err(Fault::Quiescence)
        );
        assert_eq!(
            check(m.state(), Op::Read(alias), Ok(Reply::Value(17)), m.state()),
            Err(Fault::Phase)
        );
        let release = if expired == 1 {
            Ok(Reply::Done)
        } else {
            Err(Closing)
        };
        observed(&mut m, Op::Release(alias), release);
    }
}

#[test]
fn missing_escrow_and_double_refund_fail_on_the_bad_step() {
    let mut m = Model::new(7);
    control(&mut m, Op::Reserve(0, 3), Fault::Budget, |s| {
        s.accounts[0].escrow = 0
    });
    control(&mut m, Op::Abort(0), Fault::Budget, |s| {
        s.accounts[0].free += 3
    });
    // Even a second "success" with no change in balance is a linearity violation.
    assert_eq!(
        check(m.state(), Op::Abort(0), Ok(Reply::Done), m.state()),
        Err(Fault::Settlement)
    );
}

#[test]
fn balanced_charge_to_the_wrong_account_is_still_wrong() {
    let mut m = Model::new(7);
    m.step(Op::Carve(0, 3)).unwrap();
    control(&mut m, Op::Spend(1, 1), Fault::Budget, |s| {
        s.accounts[1].spent -= 1;
        s.accounts[1].free += 1;
        s.accounts[0].spent += 1;
        s.accounts[0].free -= 1;
    });
}

#[test]
fn early_close_cannot_hide_a_zero_cost_obligation() {
    let mut m = Model::new(7);
    m.step(Op::Carve(0, 0)).unwrap();
    m.step(Op::Reserve(1, 0)).unwrap();
    m.step(Op::Cancel(1)).unwrap();
    control(&mut m, Op::Drain(1), Fault::Quiescence, |s| {
        s.accounts[1].phase = Phase::Closed
    });
}

#[test]
fn cancel_must_reach_each_descendant_and_no_sibling() {
    let mut m = Model::new(8);
    for (parent, amount) in [(0, 4), (0, 4), (1, 3), (3, 2)] {
        m.step(Op::Carve(parent, amount)).unwrap();
    }
    let before = m.state().clone();
    let op = Op::Cancel(1);
    let reply = m.step(op);
    assert_eq!(reply, Ok(Reply::Done));
    assert_eq!(check(&before, op, reply, m.state()), Ok(()));
    for id in [1, 2, 3, 4] {
        let mut wrong = m.state().clone();
        wrong.accounts[id].phase = if id == 2 { Phase::Closing } else { Phase::Open };
        assert_eq!(check(&before, op, reply, &wrong), Err(Fault::Phase));
    }
}

#[test]
fn empty_cost_is_not_permission_to_skip_an_obligation() {
    let mut m = Model::new(0);
    m.step(Op::Carve(0, 0)).unwrap();
    m.step(Op::Reserve(1, 0)).unwrap();
    m.step(Op::Cancel(1)).unwrap();
    m.step(Op::Drain(1)).unwrap();
    let mut premature = m.state().clone();
    premature.accounts[1].phase = Phase::Finalizing;
    assert_eq!(
        check(m.state(), Op::Finalize(1), Ok(Reply::Done), &premature),
        Err(Fault::Quiescence)
    );
}

#[test]
fn release_must_preserve_the_retired_generation() {
    let mut m = Model::new(0);
    let Ok(Reply::Handle(h)) = m.step(Op::Create(0, 1)) else {
        panic!("create")
    };
    control(&mut m, Op::Release(h), Fault::Authority, |s| {
        s.generations[h.slot] = 0;
    });
}

#[test]
fn invented_refusals_and_foreign_replies_are_observable() {
    use fos_reference::Refusal;
    let m = Model::new(3);
    let state = m.state();
    for (op, reply) in [
        (Op::Spend(0, 1), Err(Refusal::Exhausted)),
        (Op::Reserve(0, 4), Err(Refusal::Closing)),
        (Op::Commit(3), Err(Refusal::Settled)),
        (Op::Spend(0, 0), Ok(Reply::Value(0))),
    ] {
        assert_eq!(check(state, op, reply, state), Err(Fault::UnexpectedReply));
    }
}

#[test]
fn catch_restored_rights_and_a_mutating_refusal() {
    let mut m = Model::new(10);
    let Reply::Handle(src) = m.step(Op::Create(0, 88)).unwrap() else {
        panic!()
    };
    let dup = Op::Duplicate(src, Rights::READ);
    let Reply::Handle(dst) = control(&mut m, dup, Fault::Rights, |s| {
        s.entries.get_mut(&1).unwrap().rights = Rights::ALL;
    }) else {
        panic!()
    };
    let write = Op::Write(dst, 99);
    let before = m.state().clone();
    let actual = m.step(write);
    assert_eq!(check(&before, write, actual, m.state()), Ok(()));
    let mut corrupt = m.state().clone();
    corrupt.objects[0].value = 99;
    assert_eq!(
        check(&before, write, actual, &corrupt),
        Err(Fault::RefusalMutated)
    );
    assert_eq!(
        check(&before, write, Ok(Reply::Done), &corrupt),
        Err(Fault::Authority)
    );
}

#[test]
fn fos_gmu0o_9_oracle_catches_first_wins_grace_lengthening_and_reserve_cut() {
    use fos_reference::{CancelKind, CancelSubReason, Cleanup};
    let root = Budget {
        cpu: 40,
        ..Budget::cost(10)
    };
    let child = Budget {
        cpu: 28,
        ..Budget::cost(4)
    };
    let mut m = Model::with_funded_close(root).unwrap();
    observed(
        &mut m,
        Op::CarveWithGrace(0, child, 20),
        Ok(Reply::Child(1)),
    );
    observed(
        &mut m,
        Op::CancelWith {
            region: 1,
            kind: CancelKind::User,
            sub_reason: None,
        },
        Ok(Reply::Done),
    );
    observed(&mut m, Op::DrainUntil(1, 50), Ok(Reply::Done));
    observed(&mut m, Op::SpendCleanup(1, 2), Ok(Reply::Done));

    let escalate = Op::CancelWith {
        region: 1,
        kind: CancelKind::CostBudget,
        sub_reason: Some(CancelSubReason::Revoked),
    };
    // Step `escalate` ONCE from `User(grace=18, sub_reason=None)` to `CostBudget(grace=12,
    // sub_reason=Some(Revoked))`, then apply all four planted corruptions to clones of that
    // single transition so none of them degrades into a no-op repeat check (`H-01`).
    let before_esc = m.state().clone();
    let esc_reply = m.step(escalate);
    assert_eq!(esc_reply, Ok(Reply::Done));
    assert_eq!(check(&before_esc, escalate, esc_reply, m.state()), Ok(()));
    assert_eq!(m.state().accounts[1].cpu_grace, Some(12));
    // Corrupt: restoring first-request-wins (keeping User) fails oracle with Fault::Phase!
    let mut d1 = m.state().clone();
    d1.accounts[1].first_cancel = Some(CancelKind::User);
    assert_eq!(
        check(&before_esc, escalate, esc_reply, &d1),
        Err(Fault::Phase)
    );
    // Corrupt: dropping the sub-reason fails oracle with Fault::Phase!
    let mut d2 = m.state().clone();
    d2.accounts[1].cancel_sub_reason = None;
    assert_eq!(
        check(&before_esc, escalate, esc_reply, &d2),
        Err(Fault::Phase)
    );
    // Corrupt: failing to shorten grace (keeping 18 instead of 12) fails oracle with Fault::Budget!
    let mut d3 = m.state().clone();
    d3.accounts[1].cpu_grace = Some(18);
    d3.accounts[1].cpu_free -= 6;
    assert_eq!(
        check(&before_esc, escalate, esc_reply, &d3),
        Err(Fault::Budget)
    );
    // Corrupt: reducing finalizer reserve (cpu_protected) fails oracle with Fault::Budget!
    let mut d4 = m.state().clone();
    d4.accounts[1].cpu_protected = Some(0);
    d4.accounts[1].cpu_free += 1;
    assert_eq!(
        check(&before_esc, escalate, esc_reply, &d4),
        Err(Fault::Budget)
    );

    // Milder request changes nothing; lengthening grace back to 16 fails oracle!
    let milder = Op::CancelWith {
        region: 1,
        kind: CancelKind::Deadline,
        sub_reason: None,
    };
    control(&mut m, milder, Fault::Budget, |s| {
        s.accounts[1].cpu_grace = Some(16);
        s.accounts[1].cpu_free -= 4;
    });
    observed(&mut m, milder, Ok(Reply::Done));

    // Shutdown during active user cancel drops grace to 0, expires cleanup, preserves reserve!
    let shutdown = Op::CancelWith {
        region: 1,
        kind: CancelKind::Shutdown,
        sub_reason: Some(CancelSubReason::OutOfMemory),
    };
    control(&mut m, shutdown, Fault::Phase, |s| {
        s.accounts[1].cleanup = Cleanup::PendingUntil(50);
    });
    observed(&mut m, shutdown, Ok(Reply::Done));
    assert_eq!(m.state().accounts[1].cpu_grace, Some(0));
    assert_eq!(m.state().accounts[1].cleanup, Cleanup::Expired);
    assert_eq!(m.state().accounts[1].cpu_protected, Some(1));
}
