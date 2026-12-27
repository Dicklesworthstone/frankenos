//! Focused `NUC.02` unit tests (`fos-yvfi6`), one per work unit. Expected values
//! follow from the funding rules in `docs/spec/nucleus-objects.md` rather than from
//! running the code: a funded region withholds 1 CPU unit of its own grant as its
//! close reserve, a carve takes the child's whole grant from the parent, and each
//! closure consumes its region's reserve once.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{CreateOptions, HandleValue, RegionPhase, Rights};
use fos_nucleus_region::{
    Budget, CancelKind, GuestId, InvariantViolation, ObligationDecision, ObligationHolder,
    ObligationKind, ObligationLeakRecord, Payer, ROOT_REGION, RegionAccount, RegionError, RegionOp,
    RegionReply, RegionRuntime, Traffic,
};

fn traffic(io_bytes: u64, io_ops: u64) -> Traffic {
    Traffic {
        io_bytes,
        io_ops,
        network_bytes: 0,
        audit_bytes: 0,
    }
}

fn grant(cost: u64, cpu: u64, memory_guarantee: u64) -> Budget {
    Budget {
        cost,
        cpu,
        traffic: traffic(10, 1),
        memory_guarantee,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    }
}

/// The next channel takes the record of one with both ends closed. Nothing of the old one reaches
/// it: no message, no place in a queue, no permit and no reference, however many channels had the
/// record since (`fos-7jp8h`).
#[test]
fn fos_7jp8h_a_closed_channel_gives_its_record_back() {
    use fos_nucleus_region::channel::{ChannelError, EndpointRef, IpcRuntime, ThreadConfig};
    use fos_nucleus_region::cx::{LabelSet, PrincipalRef};
    const PLACES: usize = 3;
    let b = &mut AllocBudget::unlimited();
    let mut ipc = IpcRuntime::new(1);
    let config = |home_region| ThreadConfig {
        principal: PrincipalRef::default(),
        home_region,
        cpu_id: 0,
        affinity_mask: 1,
        security_tag: 1,
        smt_sibling_tag: None,
        team_id: 0,
        lease_epoch: 1,
        priority: 4,
        budget_cost: 0,
        budget_cpu: 0,
        label: LabelSet::new(0, 0, 0, 1),
        dispatcher: None,
    };
    let one = ipc.spawn_thread(config(1), b).unwrap();
    let two = ipc.spawn_thread(config(2), b).unwrap();
    let gone = |ipc: &mut IpcRuntime, end: EndpointRef| {
        let b = &mut AllocBudget::unlimited();
        let stale = ChannelError::StaleEndpoint;
        assert_eq!(ipc.first_message(end), Err(stale));
        assert_eq!(ipc.channel_receive(end, b).err(), Some(stale));
        assert_eq!(ipc.reserve_send_permit(end, b), Err(stale));
        let sent = ipc.channel_send_one_way(None, end, b"old", &[], b);
        assert_eq!(sent, Err(stale));
        assert_eq!(ipc.close_endpoint(end, false), Err(stale));
    };
    let sends = |ipc: &mut IpcRuntime, permit, end| {
        ipc.channel_send_one_way(
            Some(permit),
            end,
            b"old",
            &[],
            &mut AllocBudget::unlimited(),
        )
    };
    let used = ChannelError::PermitAlreadyUsed;
    let mut old: Vec<([EndpointRef; 2], _)> = Vec::new();
    for round in 0..if cfg!(miri) { 40 } else { 10_000 } {
        let (from, to) = ipc.create_channel(one, two, PLACES, 16, 1, b).unwrap();
        assert_eq!(ipc.channel_census(), (1, 0), "round {round}");
        let [send, back, keep] = [(); PLACES].map(|()| ipc.reserve_send_permit(from, b).unwrap());
        if let Some(&(ends, permit)) = old.last() {
            for end in ends {
                gone(&mut ipc, end);
            }
            // It is still good, but not for this channel, and its own one is gone.
            assert_eq!(sends(&mut ipc, permit, from), Err(used));
            assert_eq!(sends(&mut ipc, permit, to), Err(used));
            let stale = Err(ChannelError::StaleEndpoint);
            assert_eq!(sends(&mut ipc, permit, ends[0]), stale);
            ipc.verify_invariants().unwrap();
            // Its place was in the old queue. The new one stays full.
            assert_eq!(ipc.abort_send_permit(permit), Ok(()));
            assert_eq!(ipc.channel_census(), (1, 0));
            ipc.verify_invariants().unwrap();
        }
        assert_eq!(
            ipc.reserve_send_permit(from, b),
            Err(ChannelError::QueueFull)
        );
        // One message is read, one is not, and one permit outlives the channel.
        let text = [round as u8, 1];
        assert_eq!(ipc.first_message(to), Ok(None));
        let sent = ipc.channel_send_one_way(Some(send), from, &text, &[], b);
        assert_eq!(sent, Ok(1));
        // A permit is good for one message.
        assert_eq!(sends(&mut ipc, send, from), Err(used));
        ipc.verify_invariants().unwrap();
        // Who looks at it first can still refuse it. To take it then needs no memory.
        for _ in 0..2 {
            assert_eq!(ipc.first_message(to), Ok(Some((1, &text[..]))));
        }
        let none = &mut AllocBudget::fail_from(1);
        let got = ipc.channel_receive(to, none).unwrap().unwrap();
        assert_eq!((got.payload.as_slice(), got.meta.seq), (&text[..], 1));
        assert_eq!(ipc.abort_send_permit(back), Ok(()));
        let sent = ipc.channel_send_one_way(None, from, &text, &[], b);
        assert_eq!(sent, Ok(2));
        assert_eq!(ipc.channel_census(), (1, 1));
        let order = if round % 2 == 0 {
            [from, to]
        } else {
            [to, from]
        };
        for end in order {
            ipc.close_endpoint(end, round % 3 == 0).unwrap();
        }
        assert_eq!(ipc.channel_census(), (1, 0), "round {round}");
        ipc.verify_invariants().unwrap();
        old.push(([from, to], keep));
    }

    // Nothing of any round reaches the channel that has the record now. Its permits have the
    // records of theirs.
    let (from, to) = ipc.create_channel(one, two, PLACES, 16, 1, b).unwrap();
    let (_, last) = old[old.len() - 1];
    assert_eq!(ipc.abort_send_permit(last), Ok(()));
    let now = [(); PLACES].map(|()| ipc.reserve_send_permit(from, b).unwrap());
    for &(ends, permit) in &old {
        for end in ends {
            gone(&mut ipc, end);
        }
        for end in [from, to, ends[0]] {
            assert_eq!(sends(&mut ipc, permit, end), Err(used));
        }
        assert_eq!(ipc.abort_send_permit(permit), Err(used));
    }
    assert_eq!(ipc.channel_census(), (1, 0));
    ipc.verify_invariants().unwrap();
    for permit in now {
        sends(&mut ipc, permit, from).unwrap();
    }
    assert_eq!(ipc.channel_census(), (1, PLACES));
    for end in [from, to] {
        ipc.close_endpoint(end, false).unwrap();
    }

    // One open end keeps the record, and still gets what the other one has sent.
    let (from, to) = ipc.create_channel(one, two, PLACES, 16, 1, b).unwrap();
    ipc.channel_send_one_way(None, from, b"last", &[], b)
        .unwrap();
    ipc.close_endpoint(from, false).unwrap();
    let other = ipc.create_channel(one, two, PLACES, 16, 1, b).unwrap();
    assert_eq!(ipc.channel_census(), (2, 1));
    let got = ipc.channel_receive(to, b).unwrap().unwrap();
    assert_eq!(got.payload.as_slice(), b"last");
    // Nothing more can come here, but a message can still come to an end with an open peer.
    let ended = ChannelError::PeerClosed;
    assert_eq!(ipc.first_message(to), Err(ended));
    assert_eq!(ipc.channel_receive(to, b).err(), Some(ended));
    assert!(ipc.channel_receive(other.1, b).unwrap().is_none());
}

fn child(reply: Result<RegionReply, RegionError>) -> usize {
    match reply {
        Ok(RegionReply::Child(id)) => id,
        other => panic!("expected a child, got {other:?}"),
    }
}

/// (phase, free, cpu_free, cpu_protected, memory_unassigned, traffic_free)
fn balances(a: &RegionAccount) -> (RegionPhase, u64, u64, Option<u64>, u64, Traffic) {
    (
        a.phase,
        a.free,
        a.cpu_free,
        a.cpu_protected,
        a.memory_unassigned,
        a.traffic_free,
    )
}

/// `fos-7t7q`: a child is published only after its close reserve is set aside.
/// With the parent's CPU gone but ordinary funds left, every carve is refused
/// and the tree is unchanged: no child, no moved grant, no detached budget. A
/// parent that has begun closing publishes nothing. An accepted child keeps its
/// parent from finalizing until the child itself is closed.
#[test]
fn fos_7t7q_close_reserve_precedes_publication_and_children_count_until_closed() {
    let mut b = AllocBudget::unlimited();
    let root = Budget {
        cost: 12,
        cpu: 6,
        traffic: traffic(100, 10),
        memory_guarantee: 8,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(root, true, 4096, &mut b).unwrap();
    let open = RegionPhase::Open;
    assert_eq!(
        balances(&rt.accounts()[ROOT_REGION]),
        (open, 12, 6 - 1, Some(1), 8, traffic(100, 10))
    );

    let p = child(rt.step(RegionOp::CarveBudget(ROOT_REGION, grant(6, 5, 2)), &mut b));
    assert_eq!(
        balances(&rt.accounts()[ROOT_REGION]),
        (open, 12 - 6, 5 - 5, Some(1), 8 - 2, traffic(90, 9))
    );
    assert_eq!(
        balances(&rt.accounts()[p]),
        (open, 6, 5 - 1, Some(1), 2, traffic(10, 1))
    );
    let c = child(rt.step(RegionOp::CarveBudget(p, grant(1, 4, 0)), &mut b));
    assert_eq!(
        balances(&rt.accounts()[p]),
        (open, 6 - 1, 4 - 4, Some(1), 2, traffic(0, 0))
    );
    assert_eq!(
        balances(&rt.accounts()[c]),
        (open, 1, 4 - 1, Some(1), 0, traffic(10, 1))
    );

    // `p` keeps 5 ordinary units but no CPU: the parent cannot pay a child's
    // CPU, and a child granted none cannot set aside its own close reserve.
    let tree = rt.accounts().to_vec();
    let mut no_traffic = grant(1, 0, 0);
    no_traffic.traffic = Traffic::ZERO;
    for refused in [
        RegionOp::CarveBudget(p, grant(1, 1, 0)),
        RegionOp::CarveBudget(p, no_traffic),
        RegionOp::CarveBudget(
            p,
            Budget {
                memory_guarantee: 1,
                ..no_traffic
            },
        ),
        RegionOp::CarveWithGrace(p, no_traffic, 0),
        RegionOp::Carve(p, 1),
    ] {
        assert_eq!(
            rt.step(refused, &mut b),
            Err(RegionError::Exhausted),
            "{refused:?}"
        );
        assert_eq!(rt.accounts(), &tree[..], "{refused:?} changed the tree");
    }

    // A parent that has begun closing publishes no child.
    rt.step(RegionOp::Cancel(p), &mut b).unwrap();
    assert_eq!(rt.accounts()[p].first_cancel, Some(CancelKind::User));
    assert_eq!(
        rt.accounts()[c].first_cancel,
        Some(CancelKind::ParentCancelled)
    );
    let closing = rt.accounts().to_vec();
    assert_eq!(
        rt.step(RegionOp::CarveBudget(c, grant(1, 1, 0)), &mut b),
        Err(RegionError::Closing)
    );
    assert_eq!(
        rt.step(RegionOp::CarveBudget(p, grant(1, 1, 0)), &mut b),
        Err(RegionError::Closing)
    );
    assert_eq!(rt.accounts(), &closing[..]);

    // The accepted child counts against `p` through every phase of its own
    // closure, and only its Close lets `p` finalize.
    rt.step(RegionOp::Drain(p), &mut b).unwrap();
    assert_eq!(
        rt.step(RegionOp::Finalize(p), &mut b),
        Err(RegionError::Busy)
    );
    rt.step(RegionOp::Drain(c), &mut b).unwrap();
    assert_eq!(
        rt.step(RegionOp::Finalize(p), &mut b),
        Err(RegionError::Busy)
    );
    rt.step(RegionOp::Finalize(c), &mut b).unwrap();
    assert_eq!(
        rt.step(RegionOp::Finalize(p), &mut b),
        Err(RegionError::Busy)
    );
    rt.step(RegionOp::Close(c), &mut b).unwrap();
    rt.step(RegionOp::Finalize(p), &mut b).unwrap();
    rt.step(RegionOp::Close(p), &mut b).unwrap();

    // Everything returns to the root except one reserve unit per closed region.
    assert_eq!(
        balances(&rt.accounts()[ROOT_REGION]),
        (open, 12, 5 - 2, Some(1), 8, traffic(100, 10))
    );
    for id in [p, c] {
        let a = &rt.accounts()[id];
        assert_eq!(
            balances(a),
            (RegionPhase::Closed, 0, 0, Some(0), 0, Traffic::ZERO)
        );
    }
    rt.verify_invariants().unwrap();
}

/// (free, escrow, spent, carved to children that are not yet closed)
fn terms(rt: &RegionRuntime, id: usize) -> (u64, u64, u64, u64) {
    let carved = rt
        .accounts()
        .iter()
        .filter(|c| c.parent == Some(id) && c.phase != RegionPhase::Closed)
        .map(|c| c.grant.cost)
        .sum();
    let a = &rt.accounts()[id];
    (a.free, a.escrow, a.spent, carved)
}

fn permit(reply: Result<RegionReply, RegionError>) -> fos_nucleus_region::TicketId {
    match reply {
        Ok(RegionReply::Permit(t)) => t,
        other => panic!("expected a permit, got {other:?}"),
    }
}

/// `fos-u2qg`: carved, reserved, free and spent stay separate terms, and an open
/// region's grant always equals their sum. A refusal changes no term, a ticket is
/// settled once (a second abort or commit is refused), exact exhaustion is
/// allowed and one more unit is not, and cancelling after a partial spend
/// returns only the unspent remainder to the parent.
#[test]
fn fos_u2qg_terms_stay_separate_and_each_ticket_settles_once() {
    let mut b = AllocBudget::unlimited();
    let mut rt = RegionRuntime::new_cost(12, 4096, &mut b).unwrap();
    let ok = Ok(RegionReply::Done);
    let conserved = |rt: &RegionRuntime, id: usize| {
        let (free, escrow, spent, carved) = terms(rt, id);
        assert_eq!(
            free + escrow + spent + carved,
            rt.accounts()[id].grant.cost,
            "{id}"
        );
    };
    assert_eq!(terms(&rt, ROOT_REGION), (12, 0, 0, 0));

    // Carve five of twelve, then request eight: refused, nothing moves.
    let c = child(rt.step(RegionOp::Carve(ROOT_REGION, 5), &mut b));
    assert_eq!(terms(&rt, ROOT_REGION), (12 - 5, 0, 0, 5));
    assert_eq!(
        rt.step(RegionOp::Carve(ROOT_REGION, 8), &mut b),
        Err(RegionError::Exhausted)
    );
    assert_eq!(terms(&rt, ROOT_REGION), (7, 0, 0, 5));
    let g = child(rt.step(RegionOp::Carve(c, 2), &mut b));
    assert_eq!(terms(&rt, c), (5 - 2, 0, 0, 2));
    assert_eq!(terms(&rt, g), (2, 0, 0, 0));

    // A failed reservation changes nothing; an abort refunds once.
    let t0 = permit(rt.step(RegionOp::Reserve(c, 2), &mut b));
    assert_eq!(terms(&rt, c), (3 - 2, 2, 0, 2));
    assert_eq!(
        rt.step(RegionOp::Reserve(c, 2), &mut b),
        Err(RegionError::Exhausted)
    );
    assert_eq!(terms(&rt, c), (1, 2, 0, 2));
    assert_eq!(rt.step(RegionOp::Abort(t0), &mut b), ok);
    assert_eq!(terms(&rt, c), (3, 0, 0, 2));
    for again in [RegionOp::Abort(t0), RegionOp::Commit(t0)] {
        assert_eq!(rt.step(again, &mut b), Err(RegionError::Settled));
        assert_eq!(terms(&rt, c), (3, 0, 0, 2));
    }

    // A commit consumes once.
    let t1 = permit(rt.step(RegionOp::Reserve(c, 1), &mut b));
    assert_eq!(rt.step(RegionOp::Commit(t1), &mut b), ok);
    assert_eq!(terms(&rt, c), (3 - 1, 0, 1, 2));
    for again in [RegionOp::Commit(t1), RegionOp::Abort(t1)] {
        assert_eq!(rt.step(again, &mut b), Err(RegionError::Settled));
        assert_eq!(terms(&rt, c), (2, 0, 1, 2));
    }

    // Exact exhaustion is allowed; one more unit is not.
    assert_eq!(rt.step(RegionOp::Spend(c, 1), &mut b), ok);
    assert_eq!(
        rt.step(RegionOp::Spend(c, 2), &mut b),
        Err(RegionError::Exhausted)
    );
    assert_eq!(rt.step(RegionOp::Spend(c, 1), &mut b), ok);
    assert_eq!(terms(&rt, c), (0, 0, 1 + 1 + 1, 2));
    assert_eq!(
        rt.step(RegionOp::Spend(c, 1), &mut b),
        Err(RegionError::Exhausted)
    );
    for id in [ROOT_REGION, c, g] {
        conserved(&rt, id);
    }

    // Cancel after a partial spend: g holds a live ticket and has spent 1.
    let t2 = permit(rt.step(RegionOp::Reserve(g, 1), &mut b));
    assert_eq!(rt.step(RegionOp::Spend(g, 1), &mut b), ok);
    assert_eq!(terms(&rt, g), (0, 1, 1, 0));
    assert_eq!(rt.step(RegionOp::Cancel(c), &mut b), ok);
    assert_eq!(
        rt.accounts()[g].first_cancel,
        Some(CancelKind::ParentCancelled)
    );
    assert_eq!(rt.step(RegionOp::Drain(g), &mut b), ok);
    assert_eq!(
        rt.step(RegionOp::Finalize(g), &mut b),
        Err(RegionError::Busy)
    );
    assert_eq!(rt.step(RegionOp::Abort(t2), &mut b), ok);
    assert_eq!(terms(&rt, g), (1, 0, 1, 0));
    for op in [RegionOp::Finalize(g), RegionOp::Close(g)] {
        assert_eq!(rt.step(op, &mut b), ok);
    }
    // g's unspent unit returns to c, and its spend is reported in c's total.
    assert_eq!(terms(&rt, c), (1, 0, 3 + 1, 0));
    for op in [
        RegionOp::Drain(c),
        RegionOp::Finalize(c),
        RegionOp::Close(c),
    ] {
        assert_eq!(rt.step(op, &mut b), ok);
    }
    assert_eq!(
        rt.step(RegionOp::Abort(t2), &mut b),
        Err(RegionError::Settled)
    );
    // Root: 7 free + the 1 unit c never spent; the 4 spent stay spent.
    assert_eq!(terms(&rt, ROOT_REGION), (7 + 1, 0, 4, 0));
    conserved(&rt, ROOT_REGION);
    rt.verify_invariants().unwrap();
}

fn handle(reply: Result<RegionReply, RegionError>) -> HandleValue {
    match reply {
        Ok(RegionReply::Handle(h)) => h,
        other => panic!("expected a handle, got {other:?}"),
    }
}

/// `fos-5f7m`: a ticket left live at member exit is reported as a leak in the reply,
/// the census and the tombstone, and an object homed in the closing region is revoked
/// for its other holder. After the close, stale handles, late admissions, double
/// settlement and a transfer into the closed region are refused with no accounting
/// change, and the transfer's source keeps its handle.
#[test]
fn fos_5f7m_leaks_are_reported_and_a_closed_region_stays_closed() {
    let mut b = AllocBudget::unlimited();
    let mut rt = RegionRuntime::new_cost(30, 4096, &mut b).unwrap();
    let a = child(rt.step(RegionOp::Carve(ROOT_REGION, 6), &mut b));
    let t = permit(rt.step(RegionOp::Reserve(a, 2), &mut b));
    let h = handle(rt.step(RegionOp::Create(a, 5), &mut b));
    let x = handle(rt.step(RegionOp::Create(a, 7), &mut b));
    let held = handle(rt.step(RegionOp::Transfer(x, ROOT_REGION), &mut b));
    assert_eq!(rt.step(RegionOp::Read(x), &mut b), Err(RegionError::Stale));
    assert_eq!(
        rt.step(RegionOp::Read(held), &mut b),
        Ok(RegionReply::Value(7))
    );
    let root_obj = handle(rt.step(RegionOp::Create(ROOT_REGION, 9), &mut b));

    rt.step(RegionOp::Cancel(a), &mut b).unwrap();
    rt.step(RegionOp::DrainUntil(a, 10), &mut b).unwrap();
    assert_eq!(
        rt.step(RegionOp::FinishCleanup(a), &mut b),
        Err(RegionError::Busy)
    );
    assert_eq!(
        rt.step(RegionOp::ExitMember(a), &mut b),
        Ok(RegionReply::Exited { leaked: 1 })
    );
    rt.step(RegionOp::Finalize(a), &mut b).unwrap();
    rt.step(RegionOp::Close(a), &mut b).unwrap();
    let tomb = rt.accounts()[a].tombstone.unwrap();
    assert_eq!(tomb.leaked_obligations, 1);
    assert_eq!(tomb.final_cost_spent, 0);
    let census = rt.census();
    assert_eq!(
        (
            census.leaked_obligations,
            census.reserved_obligations,
            census.live_handles
        ),
        (1, 0, 2)
    );
    assert_eq!(
        rt.step(RegionOp::Read(held), &mut b),
        Err(RegionError::Revoked)
    );

    let tree = rt.accounts().to_vec();
    for (op, refusal) in [
        (RegionOp::Read(h), RegionError::Stale),
        (RegionOp::Write(h, 1), RegionError::Stale),
        (RegionOp::Abort(t), RegionError::Settled),
        (RegionOp::Commit(t), RegionError::Settled),
        (RegionOp::Carve(a, 1), RegionError::Closing),
        (RegionOp::Reserve(a, 1), RegionError::Closing),
        (RegionOp::Spend(a, 1), RegionError::Closing),
        (RegionOp::Create(a, 3), RegionError::Closing),
        (
            RegionOp::EnterGuest {
                home: ROOT_REGION,
                region: a,
            },
            RegionError::Closing,
        ),
        (RegionOp::Cancel(a), RegionError::Closing),
        (RegionOp::Drain(a), RegionError::WrongPhase),
        (RegionOp::Close(a), RegionError::WrongPhase),
        (RegionOp::Transfer(root_obj, a), RegionError::Closing),
    ] {
        assert_eq!(rt.step(op, &mut b), Err(refusal), "{op:?}");
        assert_eq!(rt.accounts(), &tree[..], "{op:?} changed the tree");
        assert_eq!(rt.census(), census, "{op:?} changed the census");
    }
    assert_eq!(
        rt.step(RegionOp::Read(root_obj), &mut b),
        Ok(RegionReply::Value(9))
    );
    // a spent nothing and the leaked ticket's 2 came back at exit: root has all 30.
    assert_eq!(terms(&rt, ROOT_REGION), (30, 0, 0, 0));
    rt.verify_invariants().unwrap();
}

/// `fos-r8g6`: abort and commit race on a ticket in both orders and the first
/// settlement wins; the totals balance; a member exiting with a reservation
/// outstanding is reported as a leak naming the ticket, its custodian, its region
/// and its amount, and the leaked ticket cannot then be settled.
#[test]
fn fos_r8g6_first_settlement_wins_and_an_exit_leak_names_its_custodian() {
    let mut b = AllocBudget::unlimited();
    let mut rt = RegionRuntime::new_cost(12, 4096, &mut b).unwrap();
    let a = child(rt.step(RegionOp::Carve(ROOT_REGION, 6), &mut b));
    let t0 = permit(rt.step(RegionOp::Reserve(a, 2), &mut b));
    let t1 = permit(rt.step(RegionOp::Reserve(a, 3), &mut b));
    assert_eq!(terms(&rt, a), (1, 5, 0, 0));
    for (first, second) in [
        (RegionOp::Abort(t0), RegionOp::Commit(t0)),
        (RegionOp::Commit(t1), RegionOp::Abort(t1)),
    ] {
        assert_eq!(rt.step(first, &mut b), Ok(RegionReply::Done));
        let settled = terms(&rt, a);
        assert_eq!(rt.step(second, &mut b), Err(RegionError::Settled));
        assert_eq!(terms(&rt, a), settled, "{second:?} moved funds");
    }
    // t0's 2 returned to free and t1's 3 moved to spent: still 6 in all.
    assert_eq!(terms(&rt, a), (3, 0, 3, 0));
    assert_eq!(rt.obligations()[t0].decision, ObligationDecision::Aborted);
    assert_eq!(rt.obligations()[t1].decision, ObligationDecision::Committed);

    let t2 = permit(rt.step(RegionOp::Reserve(a, 1), &mut b));
    rt.step(RegionOp::Cancel(a), &mut b).unwrap();
    rt.step(RegionOp::DrainUntil(a, 10), &mut b).unwrap();
    assert_eq!(
        rt.step(RegionOp::ExitMember(a), &mut b),
        Ok(RegionReply::Exited { leaked: 1 })
    );
    assert_eq!(
        rt.leak_faults(),
        [ObligationLeakRecord {
            ticket: t2,
            kind: ObligationKind::SemaphorePermit,
            holder: ObligationHolder::SoleMember(a),
            region: a,
            amount: 1,
        }]
    );
    assert_eq!(rt.obligations()[t2].decision, ObligationDecision::Leaked);
    assert_eq!(
        rt.step(RegionOp::Abort(t2), &mut b),
        Err(RegionError::Settled)
    );
    assert_eq!(
        rt.step(RegionOp::Commit(t2), &mut b),
        Err(RegionError::Settled)
    );
    assert_eq!(terms(&rt, a), (3, 0, 3, 0));
    rt.step(RegionOp::Finalize(a), &mut b).unwrap();
    rt.step(RegionOp::Close(a), &mut b).unwrap();
    assert_eq!(terms(&rt, ROOT_REGION), (9, 0, 3, 0));
    rt.verify_invariants().unwrap();
}

fn entered(reply: Result<RegionReply, RegionError>) -> GuestId {
    match reply {
        Ok(RegionReply::Entered(g)) => g,
        other => panic!("expected a guest, got {other:?}"),
    }
}

/// `fos-we21`: home membership, guest presence and custody stay separate. A nested
/// guest may only enter a child of the region it is in, a member away cannot spend at
/// home, closing a region refuses new guests but keeps every existing guest's way
/// out (innermost first, each exactly once), and closing it leaves the members of
/// unrelated regions at home.
#[test]
fn fos_we21_closing_refuses_new_guests_and_keeps_each_way_out() {
    let mut b = AllocBudget::unlimited();
    let root = Budget {
        cost: 30,
        cpu: 30,
        traffic: traffic(100, 10),
        memory_guarantee: 8,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(root, true, 4096, &mut b).unwrap();
    let a = child(rt.step(RegionOp::CarveBudget(ROOT_REGION, grant(4, 6, 0)), &mut b));
    let r = child(rt.step(RegionOp::CarveBudget(ROOT_REGION, grant(8, 12, 0)), &mut b));
    let c = child(rt.step(RegionOp::CarveBudget(r, grant(4, 6, 0)), &mut b));
    let u = child(rt.step(RegionOp::CarveBudget(ROOT_REGION, grant(4, 6, 0)), &mut b));
    let enter = |home, region| RegionOp::EnterGuest { home, region };

    let outer = entered(rt.step(enter(a, r), &mut b));
    assert_eq!(rt.step(enter(a, u), &mut b), Err(RegionError::Denied));
    let inner = entered(rt.step(enter(a, c), &mut b));
    let visitor = entered(rt.step(enter(u, r), &mut b));
    assert_eq!(
        rt.step(RegionOp::Spend(a, 1), &mut b),
        Err(RegionError::Busy)
    );
    assert_eq!(rt.census().active_guests, 3);

    rt.step(RegionOp::Cancel(r), &mut b).unwrap();
    assert_eq!(
        rt.accounts()[c].first_cancel,
        Some(CancelKind::ParentCancelled)
    );
    assert_eq!(rt.step(enter(u, c), &mut b), Err(RegionError::Closing));
    assert_eq!(
        rt.step(enter(ROOT_REGION, r), &mut b),
        Err(RegionError::Closing)
    );
    rt.step(RegionOp::DrainUntil(c, 10), &mut b).unwrap();
    // c's last member leaves; a stays as an adopted guest and still blocks finalization.
    assert_eq!(
        rt.step(RegionOp::ExitMember(c), &mut b),
        Ok(RegionReply::Exited { leaked: 0 })
    );
    assert_eq!(
        rt.step(RegionOp::Finalize(c), &mut b),
        Err(RegionError::Busy)
    );
    assert_eq!(
        rt.step(RegionOp::LeaveGuest(outer), &mut b),
        Err(RegionError::Busy)
    );
    for g in [inner, outer, visitor] {
        assert_eq!(
            rt.step(RegionOp::LeaveGuest(g), &mut b),
            Ok(RegionReply::Done)
        );
        assert_eq!(
            rt.step(RegionOp::LeaveGuest(g), &mut b),
            Err(RegionError::Stale)
        );
    }
    assert_eq!(rt.census().active_guests, 0);
    for home in [a, u] {
        assert_eq!(
            rt.step(RegionOp::Spend(home, 1), &mut b),
            Ok(RegionReply::Done)
        );
    }
    for op in [
        RegionOp::Finalize(c),
        RegionOp::Close(c),
        RegionOp::Drain(r),
        RegionOp::Finalize(r),
        RegionOp::Close(r),
    ] {
        assert_eq!(rt.step(op, &mut b), Ok(RegionReply::Done), "{op:?}");
    }
    for home in [a, u] {
        assert_eq!(rt.accounts()[home].phase, RegionPhase::Open);
        assert_eq!(terms(&rt, home), (3, 0, 1, 0));
    }
    rt.verify_invariants().unwrap();

    // Regression: ZoneManager::verify_invariants MUST allow parent attenuation after child closes!
    {
        use fos_nucleus_object::Rights;
        use fos_nucleus_region::cx::LabelSet;
        use fos_nucleus_region::gateway::Personality;
        use fos_nucleus_region::zone::{
            ChildZoneSpec, NetworkCapKind, ZoneCapGrant, ZoneId, ZoneLimitUpdate, ZoneManager,
            ZoneRole,
        };
        let parent_caps = [ZoneCapGrant {
            object_id: 10,
            rights: Rights::READ.union(Rights::WRITE),
            path_hash: 0x1111,
            standing_grant: false,
            network: NetworkCapKind::None,
        }];
        let mut zm = ZoneManager::try_new_root(
            ROOT_REGION,
            1,
            &parent_caps,
            Budget {
                cost: 100,
                cpu: 100,
                traffic: traffic(100, 10),
                memory_guarantee: 16,
                memory_limit: 32,
                priority_ceiling: 2,
                deadline: 1000,
            },
            LabelSet::new(0xFF, 0x00, 0xFF, 0xFF),
            LabelSet::new(0x01, 0x10, 0x01, 0x01),
            &mut b,
        )
        .unwrap();
        let child_id = zm
            .create_child_zone(
                ZoneId(0),
                &ChildZoneSpec {
                    name_hash: 0x2222,
                    template_hash: 0x3333,
                    owner_principal: 2,
                    personality: Personality::Native,
                    role: ZoneRole::Helper,
                    depot_image_digest: 0x4444,
                    capabilities: &parent_caps,
                    budget: Budget {
                        cost: 20,
                        cpu: 20,
                        traffic: traffic(10, 1),
                        memory_guarantee: 4,
                        memory_limit: 32,
                        priority_ceiling: 2,
                        deadline: 1000,
                    },
                    clearance: LabelSet::new(0xFF, 0x00, 0xFF, 0xFF),
                    initial_label: LabelSet::new(0x01, 0x10, 0x01, 0x01),
                    allow_zone_create: false,
                    allow_egress: true,
                    mediation_level: 1,
                },
                &mut b,
            )
            .unwrap();
        zm.close_zone(child_id, &mut b).unwrap();
        let narrowed_caps = [ZoneCapGrant {
            object_id: 10,
            rights: Rights::READ,
            path_hash: 0x1111,
            standing_grant: false,
            network: NetworkCapKind::None,
        }];
        zm.apply_limit_update(
            ZoneId(0),
            &ZoneLimitUpdate {
                new_epoch: 2,
                max_descriptors: None,
                max_children: None,
                memory_limit: Some(16),
                clearance: Some(LabelSet::new(0x0F, 0x08, 0x0F, 0x0F)),
                capabilities: Some(&narrowed_caps),
                executable_policy: None,
                autonomy_grades: None,
                domain_split: None,
                allow_egress: None,
            },
            &mut b,
        )
        .unwrap();
        zm.verify_invariants().unwrap();
    }

    // Regression: AtlasTransactor idempotent retry MUST reject mutated (key, value) even with matching digest!
    {
        use fos_nucleus_region::atlas::{AtlasError, AtlasTransactor};
        let mut tx = AtlasTransactor::new(1);
        assert_eq!(
            tx.submit_conditional_batch(1, 500, 0xCAFE, 1, 11, 22, false, &mut b),
            Ok(2)
        );
        assert_eq!(
            tx.submit_conditional_batch(1, 500, 0xCAFE, 1, 11, 22, false, &mut b),
            Ok(2)
        );
        assert_eq!(
            tx.submit_conditional_batch(1, 500, 0xCAFE, 1, 11, 99, false, &mut b),
            Err(AtlasError::ConflictingPayload)
        );
        assert_eq!(
            tx.submit_conditional_batch(1, 500, 0xCAFE, 1, 12, 22, false, &mut b),
            Err(AtlasError::ConflictingPayload)
        );
    }

    // Regression: NetdCluster::arm_shard_interrupt MUST require recheck while undelivered completions exist!
    {
        use fos_nucleus_region::netd_shards::{ArmOutcome, NetdCluster};
        let mut cl = NetdCluster::try_new([0x5A; 16], 2, 8, &mut b).unwrap();
        let seq = cl.inject_rx_completion(0, 42, &mut b).unwrap();
        assert_eq!(
            cl.arm_shard_interrupt(0, seq).unwrap(),
            ArmOutcome::RecheckRequired { pending_seq: seq }
        );
        let (polled_seq, count) = cl.poll_shard_rx(0).unwrap();
        assert_eq!((polled_seq, count), (seq, 1));
        assert_eq!(
            cl.arm_shard_interrupt(0, polled_seq).unwrap(),
            ArmOutcome::Armed
        );
    }

    // Regression: ContainmentRuntime::lock_acquire_or_wait MUST reject threads already blocked on a lock!
    {
        use fos_nucleus_region::containment::{ContainmentError, ContainmentRuntime};
        let mut ct = ContainmentRuntime::new(64);
        let inst = ct
            .create_instance(1, 1, 0x1000_0000, 8, 1000, &mut b)
            .unwrap();
        ct.register_thread(1, inst, 0xA001, &mut b).unwrap();
        ct.register_thread(2, inst, 0xA002, &mut b).unwrap();
        ct.create_lock(10, inst, &mut b).unwrap();
        ct.create_lock(20, inst, &mut b).unwrap();
        assert_eq!(ct.lock_acquire_or_wait(10, 1, 5), Ok(true));
        assert_eq!(ct.lock_acquire_or_wait(10, 2, 2), Ok(false));
        assert_eq!(
            ct.lock_acquire_or_wait(20, 2, 1),
            Err(ContainmentError::InvalidLock)
        );
        assert_eq!(ct.lock(20).unwrap().owner_thread, None);
        assert_eq!(ct.thread(2).unwrap().waiting_on_lock, Some(10));
    }
}

#[test]
fn fos_gmu0o_9_eleven_cancel_kinds_severity_lattice_grace_and_evidence() {
    use fos_nucleus_region::{
        CancelKind, CancelRequest, CancelSubReason, CleanupState, PLAN_7_7_CANCEL_TABLE,
        RegionOutcome, grace_cap,
    };

    // 1. All 11 kinds exist in Plan §7.7 order and match PLAN_7_7_CANCEL_TABLE.
    assert_eq!(CancelKind::ALL.len(), 11);
    assert_eq!(PLAN_7_7_CANCEL_TABLE.len(), 11);
    let expected_tiers: [(CancelKind, u8); 11] = [
        (CancelKind::User, 0),
        (CancelKind::Timeout, 1),
        (CancelKind::Deadline, 1),
        (CancelKind::PollQuota, 2),
        (CancelKind::CostBudget, 2),
        (CancelKind::FailFast, 3),
        (CancelKind::RaceLost, 3),
        (CancelKind::LinkedExit, 3),
        (CancelKind::ParentCancelled, 4),
        (CancelKind::ResourceUnavailable, 4),
        (CancelKind::Shutdown, 5),
    ];
    for (idx, (kind, tier)) in expected_tiers.into_iter().enumerate() {
        assert_eq!(CancelKind::ALL[idx], kind);
        assert_eq!(PLAN_7_7_CANCEL_TABLE[idx], (kind, tier, idx as u8));
        assert_eq!(kind.severity(), tier);
    }

    // Strictly decreasing grace across all 6 tiers for initial_grace = 20, and 0 for ComponentFault.
    let tier_caps: [u64; 6] = [
        grace_cap(20, CancelRequest::of(CancelKind::User)),
        grace_cap(20, CancelRequest::of(CancelKind::Deadline)),
        grace_cap(20, CancelRequest::of(CancelKind::CostBudget)),
        grace_cap(20, CancelRequest::of(CancelKind::LinkedExit)),
        grace_cap(20, CancelRequest::of(CancelKind::ParentCancelled)),
        grace_cap(20, CancelRequest::of(CancelKind::Shutdown)),
    ];
    assert_eq!(tier_caps, [20, 16, 12, 8, 4, 0]);
    assert_eq!(
        grace_cap(
            20,
            CancelRequest::new(CancelKind::User, Some(CancelSubReason::ComponentFault))
        ),
        0
    );

    // 2. Exhaustive pair commutativity, idempotence, and associativity across all 11 kinds & sub-reasons!
    let all_subs = [
        None,
        Some(CancelSubReason::Revoked),
        Some(CancelSubReason::OutOfMemory),
        Some(CancelSubReason::ComponentFault),
    ];
    let mut all_reqs = Vec::new();
    for k in CancelKind::ALL {
        for s in all_subs {
            all_reqs.push(CancelRequest::new(k, s));
        }
    }
    for &a in &all_reqs {
        assert_eq!(a.strengthen(a), a, "idempotence failed for {a:?}");
        for &b in &all_reqs {
            assert_eq!(
                a.strengthen(b),
                b.strengthen(a),
                "commutativity failed for ({a:?}, {b:?})"
            );
            if a.kind.severity() < b.kind.severity() {
                assert_eq!(a.strengthen(b), b);
            }
        }
    }

    // 3. Property test on live RegionRuntime: for any set of requests, every order and repetition
    // produces identical winning (kind, sub_reason, cpu_grace, cpu_free, cpu_protected), and
    // restoring first-request-wins MUST fail the property!
    let check_order_independence =
        |reqs: &[CancelRequest], initial_grace: u64, first_wins_bug: bool| -> Result<(), String> {
            let run_seq = |seq: &[CancelRequest]| -> (
                Option<CancelKind>,
                Option<CancelSubReason>,
                Option<u64>,
                Option<u64>,
            ) {
                if first_wins_bug {
                    let first = seq[0];
                    return (
                        Some(first.kind),
                        first.sub_reason,
                        Some(grace_cap(initial_grace, first)),
                        Some(1),
                    );
                }
                let mut b = AllocBudget::unlimited();
                let root = Budget {
                    cpu: initial_grace + 16,
                    ..Budget::cost(10)
                };
                let child = Budget {
                    cpu: initial_grace + 4,
                    ..Budget::cost(4)
                };
                let mut rt = RegionRuntime::with_budget(root, true, 4096, &mut b).unwrap();
                let RegionReply::Child(c) = rt
                    .step(
                        RegionOp::CarveWithGrace(ROOT_REGION, child, initial_grace),
                        &mut b,
                    )
                    .unwrap()
                else {
                    panic!()
                };
                let reserve_before = rt.accounts()[c].cpu_protected;
                for &r in seq {
                    rt.step(
                        RegionOp::CancelWith {
                            region: c,
                            kind: r.kind,
                            sub_reason: r.sub_reason,
                        },
                        &mut b,
                    )
                    .unwrap();
                    assert_eq!(rt.accounts()[c].cpu_protected, reserve_before);
                }
                let a = &rt.accounts()[c];
                (
                    a.first_cancel,
                    a.cancel_sub_reason,
                    a.cpu_grace,
                    a.cpu_protected,
                )
            };
            let forward = run_seq(reqs);
            let mut rev = reqs.to_vec();
            rev.reverse();
            let backward = run_seq(&rev);
            let mut dup = reqs.to_vec();
            dup.push(reqs[0]);
            dup.push(reqs[reqs.len() - 1]);
            let repeated = run_seq(&dup);
            if forward != backward || forward != repeated {
                return Err(format!(
                    "order/repetition diverged: fwd={forward:?} bwd={backward:?} dup={repeated:?}"
                ));
            }
            Ok(())
        };

    // Seeded 128-set property campaign across all 11 kinds & 3 sub-reasons!
    let mut rng = 0x51A7_7709_1234_5678u64;
    for _ in 0..128 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let len = 2 + (rng as usize % 4);
        let grace = 8 + (rng % 49);
        let mut set = Vec::with_capacity(len);
        for _ in 0..len {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            set.push(all_reqs[(rng as usize) % all_reqs.len()]);
        }
        check_order_independence(&set, grace, false).unwrap();
    }

    // Negative control: restoring first-request-wins MUST fail the exact property!
    let pair_control = [
        CancelRequest::of(CancelKind::User),
        CancelRequest::new(CancelKind::Shutdown, Some(CancelSubReason::OutOfMemory)),
    ];
    assert!(check_order_independence(&pair_control, 16, false).is_ok());
    assert!(
        check_order_independence(&pair_control, 16, true).is_err(),
        "first-request-wins control must fail the commutativity/severity property"
    );

    // 4. More severe shortens grace; milder changes nothing; finalizer reserve intact;
    // kind + sub-reason survive on closed RegionTombstone and RegionCancelEvidence!
    let mut b = AllocBudget::unlimited();
    let root = Budget {
        cpu: 40,
        ..Budget::cost(10)
    };
    let child = Budget {
        cpu: 26,
        ..Budget::cost(4)
    };
    let mut rt = RegionRuntime::with_budget(root, true, 4096, &mut b).unwrap();
    let RegionReply::Child(c) = rt
        .step(RegionOp::CarveWithGrace(ROOT_REGION, child, 20), &mut b)
        .unwrap()
    else {
        panic!()
    };
    let reserve = rt.accounts()[c].cpu_protected;
    assert_eq!(reserve, Some(1));
    rt.step(
        RegionOp::CancelWith {
            region: c,
            kind: CancelKind::User,
            sub_reason: None,
        },
        &mut b,
    )
    .unwrap();
    assert_eq!(rt.accounts()[c].cpu_grace, Some(20));
    rt.step(RegionOp::DrainUntil(c, 50), &mut b).unwrap();
    rt.step(RegionOp::SpendCleanup(c, 2), &mut b).unwrap();
    assert_eq!(rt.accounts()[c].cpu_grace, Some(18));
    // Escalate to ResourceUnavailable(Revoked) -> grace cap = 20 / 5 = 4 (< 18)!
    rt.step(
        RegionOp::CancelWith {
            region: c,
            kind: CancelKind::ResourceUnavailable,
            sub_reason: Some(CancelSubReason::Revoked),
        },
        &mut b,
    )
    .unwrap();
    assert_eq!(
        rt.accounts()[c].first_cancel,
        Some(CancelKind::ResourceUnavailable)
    );
    assert_eq!(
        rt.accounts()[c].cancel_sub_reason,
        Some(CancelSubReason::Revoked)
    );
    assert_eq!(rt.accounts()[c].cpu_grace, Some(4));
    assert_eq!(rt.accounts()[c].cpu_protected, reserve);
    // Milder Deadline request changes NOTHING (never lengthens grace, never weakens kind)!
    rt.step(
        RegionOp::CancelWith {
            region: c,
            kind: CancelKind::Deadline,
            sub_reason: None,
        },
        &mut b,
    )
    .unwrap();
    assert_eq!(
        rt.accounts()[c].first_cancel,
        Some(CancelKind::ResourceUnavailable)
    );
    assert_eq!(
        rt.accounts()[c].cancel_sub_reason,
        Some(CancelSubReason::Revoked)
    );
    assert_eq!(rt.accounts()[c].cpu_grace, Some(4));
    assert_eq!(rt.accounts()[c].cpu_protected, reserve);
    // Close cleanly and verify BOTH kind and sub-reason survive on tombstone AND evidence log!
    rt.step(RegionOp::SpendCleanup(c, 1), &mut b).unwrap();
    rt.step(RegionOp::FinishCleanup(c), &mut b).unwrap();
    rt.step(RegionOp::Finalize(c), &mut b).unwrap();
    rt.step(RegionOp::Close(c), &mut b).unwrap();
    let tomb = rt.accounts()[c].tombstone.expect("closed tombstone");
    assert_eq!(
        tomb.outcome,
        RegionOutcome::Cancelled(CancelKind::ResourceUnavailable)
    );
    assert_eq!(tomb.first_cancel, Some(CancelKind::ResourceUnavailable));
    assert_eq!(tomb.cancel_sub_reason, Some(CancelSubReason::Revoked));
    let ev = rt.cancel_evidence().last().expect("cancel evidence record");
    assert_eq!(ev.region, c);
    assert_eq!(
        ev.outcome,
        RegionOutcome::Cancelled(CancelKind::ResourceUnavailable)
    );
    assert_eq!(ev.cancel_kind, Some(CancelKind::ResourceUnavailable));
    assert_eq!(ev.cancel_sub_reason, Some(CancelSubReason::Revoked));

    // Separate child: Shutdown during active User drain expires cleanup immediately while keeping reserve intact!
    let RegionReply::Child(c2) = rt
        .step(RegionOp::CarveWithGrace(ROOT_REGION, child, 16), &mut b)
        .unwrap()
    else {
        panic!()
    };
    let r2_reserve = rt.accounts()[c2].cpu_protected;
    rt.step(RegionOp::Cancel(c2), &mut b).unwrap();
    rt.step(RegionOp::DrainUntil(c2, 50), &mut b).unwrap();
    rt.step(
        RegionOp::CancelWith {
            region: c2,
            kind: CancelKind::Shutdown,
            sub_reason: Some(CancelSubReason::OutOfMemory),
        },
        &mut b,
    )
    .unwrap();
    assert_eq!(rt.accounts()[c2].first_cancel, Some(CancelKind::Shutdown));
    assert_eq!(
        rt.accounts()[c2].cancel_sub_reason,
        Some(CancelSubReason::OutOfMemory)
    );
    assert_eq!(rt.accounts()[c2].cpu_grace, Some(0));
    assert_eq!(rt.accounts()[c2].cleanup, CleanupState::Expired);
    assert_eq!(rt.accounts()[c2].cpu_protected, r2_reserve);
}

#[test]
fn fos_gmu0o_13_backend_page_size_4k_and_16k_memory_charging_and_aliases() {
    use fos_frame_sync::{PAGE_SIZE, PAGE_SIZE_4K, PAGE_SIZE_16K};
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::containment::{ContainmentError, ContainmentRuntime};
    use fos_nucleus_region::graft_tier0::{PagePerm, ProcessPersona, UserAddressSpace};
    use fos_nucleus_region::hybrid_rtm::HybridRuntime;
    use fos_nucleus_region::virtqueue_guard::{
        GuardError, MsixWindow, VIRTIO_F_VERSION_1, VirtioDeviceClass, VirtqueueGuard,
    };

    let mut b = AllocBudget::unlimited();

    // 1. Backend PAGE_SIZE tracks the selected compile-time granule feature (`4096` vs `16384`).
    let expected_default = if cfg!(feature = "page-16k") {
        PAGE_SIZE_16K
    } else {
        PAGE_SIZE_4K
    };
    assert_eq!(PAGE_SIZE, expected_default);

    // 2. ContainmentRuntime charges held memory and computes arena overlap using the active
    //    page size (`4 KiB` AND `16 KiB`) — never a hardcoded 4096 literal!
    //    Under `lab-seed-4096-charge` at 16 KiB, this assertion AND `verify_invariants()` MUST FAIL!
    let mut ct_default = ContainmentRuntime::new(128);
    assert_eq!(ct_default.page_size(), expected_default);
    let inst_def = ct_default
        .create_instance(1, 1, 0x1000_0000, 4, 1000, &mut b)
        .unwrap();
    ct_default
        .acquire_hold(inst_def, 1, 6, true, &mut b)
        .unwrap();
    assert_eq!(
        ct_default.instance(inst_def).unwrap().heap_bytes_allocated,
        6 * expected_default,
        "ContainmentRuntime::new charged wrong bytes for active page_size={expected_default}"
    );
    ct_default.verify_invariants().unwrap();

    // Explicit dual-granule check (4 KiB AND 16 KiB side by side):
    for granule in [PAGE_SIZE_4K, PAGE_SIZE_16K] {
        let mut ct = ContainmentRuntime::with_page_size(128, granule);
        let a = ct
            .create_instance(1, 1, 0x2000_0000, 4, 1000, &mut b)
            .unwrap();
        // Arena A spans `[0x2000_0000, 0x2000_0000 + 4 * granule)`:
        // placing Arena B at `0x2000_0000 + 4 * PAGE_SIZE_4K` is disjoint at 4 KiB,
        // BUT overlaps Arena A at 16 KiB (`0x2000_4000 < 0x2001_0000`)!
        let b_res = ct.create_instance(2, 2, 0x2000_0000 + 4 * PAGE_SIZE_4K, 2, 1000, &mut b);
        if granule == PAGE_SIZE_16K {
            assert_eq!(b_res, Err(ContainmentError::CrossArenaAccessDenied));
        } else {
            assert!(b_res.is_ok());
        }
        ct.acquire_hold(a, 10, 5, true, &mut b).unwrap();
        assert_eq!(
            ct.instance(a).unwrap().heap_bytes_allocated,
            5 * granule,
            "ContainmentRuntime::with_page_size({granule}) charged wrong bytes"
        );
        ct.verify_invariants().unwrap();
    }

    // 3. VirtqueueGuard enforces active page granule for PFN->PA and MSI-X alias checks:
    //    MSI-X table at `0xFEB0_2000` (len 4 KiB) lies in 16 KiB frame `0xFEB0_0000..0xFEB0_4000`,
    //    so PFN `0xFEB0_0000 / 16384` MUST be refused at 16 KiB while disjoint at 4 KiB!
    let msix = MsixWindow {
        table_pa: 0xFEB0_2000,
        table_len: PAGE_SIZE_4K,
        pba_pa: 0xFEB0_3000,
        pba_len: PAGE_SIZE_4K,
    };
    let rw = Rights::READ.union(Rights::WRITE);
    let mut vg4 = VirtqueueGuard::negotiate(
        VirtioDeviceClass::Block,
        false,
        VIRTIO_F_VERSION_1,
        true,
        false,
        msix,
        1,
    )
    .unwrap()
    .with_page_size(PAGE_SIZE_4K)
    .unwrap();
    assert!(
        vg4.register_buffer(
            1,
            0xFEB0_0000 / PAGE_SIZE_4K,
            PAGE_SIZE_4K,
            rw,
            false,
            false,
            &mut b
        )
        .is_ok()
    );
    let mut vg16 = VirtqueueGuard::negotiate(
        VirtioDeviceClass::Block,
        false,
        VIRTIO_F_VERSION_1,
        true,
        false,
        msix,
        1,
    )
    .unwrap()
    .with_page_size(PAGE_SIZE_16K)
    .unwrap();
    assert_eq!(
        vg16.register_buffer(
            1,
            0xFEB0_0000 / PAGE_SIZE_16K,
            PAGE_SIZE_4K,
            rw,
            false,
            false,
            &mut b
        ),
        Err(GuardError::MsixAliasOrWriteDenied)
    );

    // 4. HybridRuntime advances per-thread TLS TP by active page size (4 KiB vs 16 KiB).
    let mut hyb16 = HybridRuntime::with_page_size(PAGE_SIZE_16K);
    let w1 = hyb16
        .spawn_worker(1, 1, ProcessPersona::Hybrid, 0xAA, &mut b)
        .unwrap();
    let w2 = hyb16
        .spawn_worker(2, 1, ProcessPersona::Hybrid, 0xBB, &mut b)
        .unwrap();
    assert_eq!(w2.tls_tp - w1.tls_tp, PAGE_SIZE_16K);

    // 5. UserAddressSpace honors 16 KiB alignment and rejects 4 KiB-only unaligned VAs at 16 KiB.
    let mut uas16 = UserAddressSpace::with_page_size(PAGE_SIZE_16K);
    let rw_perm = PagePerm {
        read: true,
        write: true,
        exec: false,
    };
    assert!(uas16.map_page(0x0040_1000, rw_perm, &mut b).is_err());
    assert!(uas16.map_page(0x0040_4000, rw_perm, &mut b).is_ok());
}

#[test]
fn fos_gmu0o_19_oom_audit_and_evidence_gap_accounting() {
    use fos_frame_sync::{AllocBudget, PAGE_SIZE_4K};
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::bootfs::{
        BOOTFS_PAGE_SIZE, BootfsArchive, BootfsError, BootfsInput, MODE_EXEC, MODE_READ,
        build_bootfs,
    };
    use fos_nucleus_region::init_supervisor::{
        InitError, InitSupervisor, RestartPolicy, ServiceManifest, SupervisorMode,
    };
    use fos_nucleus_region::labels::{
        CAT_PUBLIC, CAT_REPO_FIRST_PARTY, CAT_SECRET_CRED, Clearance, EndorsementReceipt,
        InfoLabel, Integrity, LabelError, LabelPolicyEngine, SinkPolicy, TAINT_EXTERNAL_TEXT,
        TAINT_NONE,
    };
    use fos_nucleus_region::virtqueue_guard::{
        GuardError, MsixWindow, VIRTIO_F_VERSION_1, VirtioDeviceClass, VirtqueueGuard,
    };

    let mut alloc = AllocBudget::unlimited();

    // 1. LabelPolicyEngine: exhaust AllocBudget at every allowed & refused audit decision.
    let mut eng = LabelPolicyEngine::new(9);
    let pub_lbl = InfoLabel::new(CAT_PUBLIC, Integrity::Agent, TAINT_NONE);
    let wide = Clearance {
        max_conf: CAT_REPO_FIRST_PARTY | CAT_SECRET_CRED,
        min_integrity: Integrity::Untrusted,
        allowed_taint: TAINT_EXTERNAL_TEXT,
    };
    let narrow = Clearance {
        max_conf: CAT_PUBLIC,
        min_integrity: Integrity::Agent,
        allowed_taint: TAINT_NONE,
    };
    eng.add_node(1, pub_lbl, wide, &mut alloc).unwrap();
    eng.add_node(2, pub_lbl, narrow, &mut alloc).unwrap();
    eng.add_sink(
        SinkPolicy {
            sink_id: 7,
            max_conf: CAT_PUBLIC,
            min_integrity: Integrity::Agent,
            forbidden_taint: TAINT_EXTERNAL_TEXT,
            allows_endorsement: true,
        },
        &mut alloc,
    )
    .unwrap();
    eng.issue_endorsement(
        EndorsementReceipt {
            receipt_id: 42,
            sink_id: 7,
            artifact_digest: 0xABCD,
            policy_revision: 9,
            clears_taint: TAINT_EXTERNAL_TEXT,
            endorses_to_integrity: Integrity::Agent,
            releases_conf: CAT_SECRET_CRED,
            remaining_uses: 1,
        },
        &mut alloc,
    )
    .unwrap();

    let secret = InfoLabel::new(CAT_SECRET_CRED, Integrity::Operator, TAINT_NONE);
    // Refused propagation under OOM -> still refuses + raises refused_propagation + advances seq!
    assert_eq!(
        eng.private_read_and_propagate(2, secret, &mut AllocBudget::fail_on(1)),
        Err(LabelError::FlowDeniedByClearance)
    );
    // Allowed propagation under OOM -> raises label + raises allowed_propagation + advances seq!
    let rep = eng
        .private_read_and_propagate(1, secret, &mut AllocBudget::fail_on(1))
        .unwrap();
    assert_eq!(rep.nodes_raised, 1);
    // Refused sink under OOM -> still refuses + 0 outputs + raises refused_sink + advances seq!
    assert_eq!(
        eng.evaluate_sink(1, 7, 0xABCD, None, &mut AllocBudget::fail_on(1)),
        Err(LabelError::SinkDeniedConfidentiality)
    );
    assert_eq!(eng.sink_outputs_emitted(), 0);
    // Allowed sink under OOM (without pre-reserved slot) -> fails closed (C8), receipt NOT burned,
    // 0 outputs, raises refused_sink + advances seq!
    assert_eq!(
        eng.evaluate_sink(1, 7, 0xABCD, Some(42), &mut AllocBudget::fail_on(1)),
        Err(LabelError::OutOfMemory)
    );
    assert_eq!(eng.sink_outputs_emitted(), 0);
    assert_eq!(eng.audit_log().len(), 0);
    assert_eq!(eng.lost_audit_counts().refused_propagation, 1);
    assert_eq!(eng.lost_audit_counts().allowed_propagation, 1);
    assert_eq!(eng.lost_audit_counts().refused_sink, 2);
    assert_eq!(eng.next_audit_seq(), 5);
    eng.verify_invariants().unwrap();

    // Pre-reserve 1 audit slot, then run allowed sink under zero runtime budget -> succeeds & logs seq==5!
    eng.try_reserve_audit(1, &mut alloc).unwrap();
    eng.evaluate_sink(1, 7, 0xABCD, Some(42), &mut AllocBudget::fail_on(1))
        .unwrap();
    assert_eq!(eng.sink_outputs_emitted(), 1);
    assert_eq!(eng.audit_log().len(), 1);
    assert_eq!(eng.audit_log()[0].seq, 5);
    eng.verify_invariants().unwrap();

    // 2. BootfsArchive: exhaust AllocBudget at FileHashMismatch, PageHashMismatch, and trailing padding!
    let body = vec![0x33u8; BOOTFS_PAGE_SIZE + 17];
    let inputs = [BootfsInput {
        path: "/sbin/test",
        mode: MODE_READ | MODE_EXEC,
        body: &body,
    }];
    let built = build_bootfs(&inputs, &mut alloc).unwrap();
    let mut archive =
        BootfsArchive::mount(built.image.as_slice(), Some(built.root_digest), &mut alloc).unwrap();
    let obj = archive.open_sealed("/sbin/test", &mut alloc).unwrap();
    let mut p0 = archive
        .fault_page_from_image(&obj, 0, built.image.as_slice(), &mut alloc)
        .unwrap();
    p0[0] ^= 0xFF;
    assert_eq!(
        archive.verify_and_fault_page(&obj, 0, &p0, &mut AllocBudget::fail_on(1)),
        Err(BootfsError::PageHashMismatch)
    );
    assert_eq!(archive.evidence().len(), 0);
    assert_eq!(archive.lost_evidence_counts().page_hash_mismatch, 1);
    assert_eq!(archive.next_evidence_seq(), 2);
    archive.verify_wx_audit().unwrap();

    // Corrupted file_hash in manifest (without pinned root) -> open_sealed fails under OOM and counts loss!
    let mut bad_file_hash_img = built.image.as_slice().to_vec();
    // Entry 0 starts at byte 64; file_hash is at +28..+60 (bytes 92..124).
    bad_file_hash_img[92] ^= 0x01;
    let mut bad_archive = BootfsArchive::mount(&bad_file_hash_img, None, &mut alloc).unwrap();
    assert_eq!(
        bad_archive.open_sealed("/sbin/test", &mut AllocBudget::fail_on(1)),
        Err(BootfsError::FileHashMismatch)
    );
    assert_eq!(bad_archive.evidence().len(), 0);
    assert_eq!(bad_archive.lost_evidence_counts().file_hash_mismatch, 1);
    assert_eq!(bad_archive.next_evidence_seq(), 2);
    bad_archive.verify_wx_audit().unwrap();

    // Restore budget on `archive` -> next mismatch writes seq==2, exposing the 1-record gap!
    assert_eq!(
        archive.verify_and_fault_page(&obj, 0, &p0, &mut alloc),
        Err(BootfsError::PageHashMismatch)
    );
    assert_eq!(archive.evidence().len(), 1);
    assert_eq!(archive.evidence()[0].seq, 2);
    archive.verify_wx_audit().unwrap();

    // 3. VirtqueueGuard: refusal under OOM still refuses, increments lost_refusals & advances seq!
    let msix = MsixWindow {
        table_pa: 0xFEB0_0000,
        table_len: PAGE_SIZE_4K,
        pba_pa: 0xFEB0_1000,
        pba_len: PAGE_SIZE_4K,
    };
    let mut vg = VirtqueueGuard::negotiate(
        VirtioDeviceClass::Block,
        false,
        VIRTIO_F_VERSION_1,
        true,
        false,
        msix,
        1,
    )
    .unwrap();
    assert_eq!(
        vg.check_register_window(
            0xFEB0_0000,
            PAGE_SIZE_4K,
            PAGE_SIZE_4K,
            &mut AllocBudget::fail_on(1),
        ),
        Err(GuardError::MsixAliasOrWriteDenied)
    );
    assert_eq!(vg.refusals().len(), 0);
    assert_eq!(vg.lost_refusals(), 1);
    assert_eq!(vg.next_refusal_seq(), 2);
    assert_eq!(
        vg.check_register_window(0xFEB0_0000, PAGE_SIZE_4K, PAGE_SIZE_4K, &mut alloc),
        Err(GuardError::MsixAliasOrWriteDenied)
    );
    assert_eq!(vg.refusals().len(), 1);
    assert_eq!(vg.refusals()[0].seq, 2);

    // 4. InitSupervisor: a RecoveryModeEntered record without audit room advances seq &
    // lost_audit_records, and the lack of room does not hide the mode! Memory cannot run short
    // here, the plan reserves the ring. Room is for the four records before it.
    let mut sup = InitSupervisor::new(Rights::READ.bits(), 1, None, 4, 0);
    let m = ServiceManifest::new(
        1,
        b"svc-1",
        Rights::READ.bits(),
        &[],
        &[],
        RestartPolicy::Permanent,
        0,
        1000,
        1,
        10,
        true,
        true,
    )
    .unwrap();
    sup.register_manifest(m, &mut alloc).unwrap();
    sup.validate_and_plan_boot_order(&mut alloc).unwrap();
    sup.start_service(1, 10, &mut alloc).unwrap();
    sup.signal_ready(1, 11, &mut alloc).unwrap();
    let old_reg = sup.fault_service(1, 12, &mut alloc).unwrap();
    let earliest = sup
        .complete_region_closure(1, old_reg, 13, &mut alloc)
        .unwrap();
    let seq_before = sup.next_audit_seq();
    assert_eq!(
        sup.spawn_replacement(1, earliest, &mut AllocBudget::fail_on(1)),
        Err(InitError::RestartIntensityExceeded { service_id: 1 })
    );
    assert_eq!(sup.mode(), SupervisorMode::RecoveryMode);
    assert_eq!(sup.lost_audit_records(), 1);
    assert_eq!(sup.next_audit_seq(), seq_before + 1);
}

/// `fos-gmu0o.19`, plan §7.5 "Paying for close": opening a region and taking a
/// permit reserve the room of every record that closing writes. So once memory
/// has run out, each open region still reports its leaks, closes and gives its
/// parent the whole grant back. An opening that finds no room changes nothing.
#[test]
fn fos_gmu0o_19_a_full_heap_keeps_no_region_open() {
    let mut b = AllocBudget::unlimited();
    // Memory grows in steps, so only some numbers of regions show that room was not reserved.
    // What reserves last also covers what forgot to, so permit and turn each get to be the last.
    for regions in [1, 2, 3, 4, 5, 6, 12] {
        for turn_first in [false, true] {
            close_with_a_full_heap(regions, turn_first, &mut b);
        }
    }

    // Opening is where the room is paid for, so that is where it is refused.
    let mut refused = 0;
    for nth in 1.. {
        for mut out in [AllocBudget::fail_on(nth), AllocBudget::fail_from(nth)] {
            let mut fresh = RegionRuntime::new_cost(20, 4096, &mut b).unwrap();
            let before = fresh.accounts().to_vec();
            match fresh.carve_process(ROOT_REGION, Budget::cost(1), 2, 9, &mut out) {
                Err(error) => {
                    assert_eq!(error, RegionError::OutOfMemory);
                    assert_eq!(fresh.accounts(), before, "allocation {nth}");
                    refused += 1;
                }
                Ok((id, _)) => {
                    assert!(out.allocations < nth);
                    for op in [
                        RegionOp::Cancel(id),
                        RegionOp::Drain(id),
                        RegionOp::Finalize(id),
                        RegionOp::Close(id),
                    ] {
                        fresh.step(op, &mut AllocBudget::fail_from(1)).unwrap();
                    }
                }
            }
            fresh.verify_invariants().unwrap();
        }
        if refused < 2 * nth {
            break;
        }
    }
    // At least the two records of the close, each refused in both ways.
    assert!(refused >= 4, "{refused}");
}

fn close_with_a_full_heap(regions: usize, turn_first: bool, b: &mut AllocBudget) {
    const COST: u64 = 6;
    let mut all = grant(400, 400, 128);
    all.memory_limit = 128;
    let mut rt = RegionRuntime::with_budget(all, true, 4096, b).unwrap();
    let start = balances(&rt.accounts()[ROOT_REGION]);

    let mut open = Vec::new();
    for at in 0..regions {
        let mut wants = grant(COST, 8, 0);
        wants.traffic = traffic(0, 0);
        let id = child(rt.step(RegionOp::CarveBudget(ROOT_REGION, wants), b));
        handle(rt.step(RegionOp::Create(id, at as u64), b));
        // Two permits and a queued turn that nobody settles.
        let mut turn = None;
        for step in 0..3 {
            if step == if turn_first { 0 } else { 2 } {
                let Ok(RegionReply::Queued(queued)) =
                    rt.step(RegionOp::QueueService(Payer::Member(id)), b)
                else {
                    panic!("queue");
                };
                turn = Some(queued);
            } else {
                permit(rt.step(RegionOp::Reserve(id, 1), b));
            }
        }
        rt.verify_invariants().unwrap();
        open.push((id, turn.unwrap()));
    }

    let mut none = AllocBudget::fail_from(1);
    for (done, &(id, turn)) in open.iter().enumerate() {
        assert_eq!(
            rt.step(RegionOp::Cancel(id), &mut none),
            Ok(RegionReply::Done)
        );
        assert_eq!(
            rt.step(RegionOp::DrainUntil(id, 10), &mut none),
            Ok(RegionReply::Done)
        );
        assert_eq!(
            rt.step(RegionOp::ExitMember(id), &mut none),
            Ok(RegionReply::Exited { leaked: 2 }),
            "region {id} of {regions}, turn first: {turn_first}"
        );
        assert_eq!(
            rt.step(RegionOp::AbandonService(turn), &mut none),
            Ok(RegionReply::Done)
        );
        for op in [RegionOp::Finalize(id), RegionOp::Close(id)] {
            assert_eq!(rt.step(op, &mut none), Ok(RegionReply::Done), "{op:?}");
        }
        assert_eq!(rt.closed_events().len(), done + 1);
        assert_eq!(rt.cancel_evidence().len(), done + 1);
        assert_eq!(rt.leak_faults().len(), 3 * (done + 1));
        rt.verify_invariants().unwrap();
    }
    assert_eq!(none.allocations, 0, "closing asked for memory");
    let end = &rt.accounts()[ROOT_REGION];
    assert_eq!((end.free, end.memory_unassigned), (start.1, start.4));
}

/// `fos-gmu0o.19`, plan §7.5: making a zone or a descriptor also reserves the room of the
/// record of its end. So once memory has run out, each descriptor is released and each zone
/// closes and gives its parent the grant back, however many refusals were recorded before.
/// An opening that finds no room changes nothing.
#[test]
fn fos_gmu0o_19_a_full_heap_keeps_no_zone_open() {
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::gateway::Personality;
    use fos_nucleus_region::zone::{
        ChildZoneSpec, DescriptorTransferRequest, NativeZonePlane, NetworkCapKind, ZoneCapGrant,
        ZoneError, ZoneEventKind, ZoneId, ZoneLimits, ZoneRole, ZoneTemplate, ZoneTemplateKind,
    };
    const ROOT: ZoneId = ZoneId(0);
    let rights = Rights::READ.union(Rights::TRANSFER);
    let caps = [ZoneCapGrant {
        object_id: 10,
        rights,
        path_hash: 0x1111,
        standing_grant: false,
        network: NetworkCapKind::None,
    }];
    let clearance = LabelSet::new(0x0F, 0xFF, 0x0F, 0x0F);
    let label = LabelSet::new(0x01, 0xFF, 0x01, 0x01);
    let share = |cost: u64, memory_guarantee: u64| Budget {
        cost,
        cpu: 10 * cost,
        traffic: Traffic::ZERO,
        memory_guarantee,
        memory_limit: 64,
        priority_ceiling: 2,
        deadline: 10_000,
    };
    let root = |out: &mut AllocBudget| {
        let limits = ZoneLimits::default_root();
        let all = share(1000, 64);
        NativeZonePlane::try_new_root(0, 1, &caps, all, clearance, label, limits, out).unwrap()
    };
    let open = |plane: &mut NativeZonePlane, out: &mut AllocBudget| {
        let spec = ChildZoneSpec {
            name_hash: 0x2222,
            template_hash: 0x3333,
            owner_principal: 2,
            personality: Personality::Native,
            role: ZoneRole::Helper,
            depot_image_digest: 0x4444,
            capabilities: &caps,
            budget: share(20, 4),
            clearance,
            initial_label: label,
            allow_zone_create: false,
            allow_egress: false,
            mediation_level: 1,
        };
        plane.create_child_zone(ROOT, &spec, ZoneLimits::default_root(), out)
    };
    let hold = |plane: &mut NativeZonePlane, zone: ZoneId, out: &mut AllocBudget| {
        plane.create_zone_descriptor(zone, 10, 0x1111, rights, label, false, 7, out)
    };
    let pair = |plane: &mut NativeZonePlane, out: &mut AllocBudget| {
        let harness = ZoneTemplate::standard(ZoneTemplateKind::AgentDefault, 1);
        let exec = ZoneTemplate::standard(ZoneTemplateKind::AgentExec, 1);
        let each = share(20, 4);
        plane.create_session_pair(
            ROOT, &harness, &exec, 5, 6, 70, 71, &caps, &caps, each, each, out,
        )
    };
    // A refusal leaves one record, or a count when there is no room for one.
    let refuse = |plane: &mut NativeZonePlane, zone: ZoneId, out: &mut AllocBudget| {
        let egress = NetworkCapKind::Connect;
        assert_eq!(
            plane.create_zone_descriptor_with_network(
                zone, 10, 0x1111, rights, label, false, egress, 0, out,
            ),
            Err(ZoneError::EgressForbidden)
        );
        plane.verify_invariants().unwrap();
    };
    let send = |src: ZoneId, dst: ZoneId, src_handle: HandleValue| DescriptorTransferRequest {
        src,
        dst,
        src_handle,
        requested_rights: Rights::READ,
        standing_grant: false,
        transfer_cost: 1,
        transfer_cpu: 1,
    };
    // Everything ends without memory, the root zone last.
    let end = |plane: &mut NativeZonePlane, zones: &[(ZoneId, Vec<HandleValue>)]| {
        let mut none = AllocBudget::fail_from(1);
        for (zone, held) in zones {
            for &handle in held {
                assert_eq!(
                    plane.release_zone_descriptor(*zone, handle, &mut none),
                    Ok(()),
                    "{zone:?} {handle:?}"
                );
                plane.verify_invariants().unwrap();
            }
            assert_eq!(plane.close_zone(*zone, &mut none), Ok(()), "{zone:?}");
            plane.verify_invariants().unwrap();
        }
        let all = plane.zones().zone(ROOT).unwrap();
        assert_eq!(all.free_cost + all.spent_cost, 1000);
        assert_eq!(all.free_mem_guarantee, 64);
        assert_eq!(plane.close_zone(ROOT, &mut none), Ok(()));
        plane.verify_invariants().unwrap();
        let log = plane.zones().witness_log();
        let count = |kind| log.iter().filter(|event| event.event_kind == kind).count();
        assert_eq!(count(ZoneEventKind::Closed), zones.len() + 1);
        assert_eq!(
            count(ZoneEventKind::DescriptorReleased),
            zones.iter().map(|(_, held)| held.len()).sum::<usize>()
        );
    };

    let mut b = AllocBudget::unlimited();
    let mut plane = root(&mut b);
    let mut zones = Vec::new();
    for _ in 0..6 {
        let zone = open(&mut plane, &mut b).unwrap();
        let held = vec![
            hold(&mut plane, zone, &mut b).unwrap(),
            hold(&mut plane, zone, &mut b).unwrap(),
        ];
        zones.push((zone, held));
    }
    // A descriptor that moved is released where it is now.
    let gone = zones[0].1.remove(0);
    let moving = plane
        .begin_descriptor_transfer(&send(zones[0].0, zones[1].0, gone), &mut b)
        .unwrap();
    let moved = plane.commit_descriptor_transfer(moving, &mut b).unwrap();
    zones[1].1.push(moved);
    let ids = pair(&mut plane, &mut b).unwrap();
    zones.extend([(ids.harness, vec![]), (ids.exec, vec![])]);
    // Memory runs out. Refusals fill the log and then count, without the room of the ends.
    let mut none = AllocBudget::fail_from(1);
    for _ in 0..100 {
        refuse(&mut plane, zones[0].0, &mut none);
    }
    assert!(plane.zones().lost_witness_counts().egress_refused > 0);
    end(&mut plane, &zones);

    // Opening is where the room is paid for, so that is where it is refused.
    let state = |plane: &NativeZonePlane| {
        let all = plane.zones().zone(ROOT).unwrap();
        (
            plane.zones().zone_count(),
            (0..).position(|table| plane.objects().table(table).is_err()),
            plane.zones().witness_log().len(),
            (all.free_cost, all.free_cpu, all.free_mem_guarantee),
        )
    };
    // A zone or a descriptor takes two places in the log, its record and the one it owes, so
    // their number alone never leaves the log one place short. Refusals take one place each.
    let mut refused = [0; 4];
    let fills = (2..8)
        .map(|made| (made, 0))
        .chain((1..8).map(|said| (2, said)));
    for (made, said) in fills {
        for (what, refused) in refused.iter_mut().enumerate() {
            for nth in 1.. {
                let before_nth = *refused;
                for mut out in [AllocBudget::fail_on(nth), AllocBudget::fail_from(nth)] {
                    let mut plane = root(&mut b);
                    let mut zones = Vec::new();
                    for _ in 0..made {
                        let zone = open(&mut plane, &mut b).unwrap();
                        zones.push((zone, vec![hold(&mut plane, zone, &mut b).unwrap()]));
                    }
                    let (from, to, handle) = (zones[0].0, zones[1].0, zones[0].1[0]);
                    for _ in 0..said {
                        refuse(&mut plane, from, &mut b);
                    }
                    let moving = (what == 3).then(|| {
                        plane
                            .begin_descriptor_transfer(&send(from, to, handle), &mut b)
                            .unwrap()
                    });
                    let before = state(&plane);
                    let result = match moving {
                        None if what == 0 => {
                            open(&mut plane, &mut out).map(|zone| zones.push((zone, vec![])))
                        }
                        None if what == 1 => {
                            hold(&mut plane, from, &mut out).map(|more| zones[0].1.push(more))
                        }
                        None => pair(&mut plane, &mut out).map(|ids| {
                            zones.extend([(ids.harness, vec![]), (ids.exec, vec![])]);
                        }),
                        Some(moving) => {
                            plane
                                .commit_descriptor_transfer(moving, &mut out)
                                .map(|moved| {
                                    zones[0].1.clear();
                                    zones[1].1.push(moved);
                                })
                        }
                    };
                    if let Err(error) = result {
                        assert_eq!(error, ZoneError::OutOfMemory);
                        let place = format!("{what} {made} {said} allocation {nth}");
                        assert_eq!(state(&plane), before, "{place}");
                        *refused += 1;
                    }
                    plane.verify_invariants().unwrap();
                    end(&mut plane, &zones);
                }
                if *refused == before_nth {
                    break;
                }
            }
        }
    }
    assert!(refused.iter().all(|&times| times > 0), "{refused:?}");
}

/// `fos-gmu0o.19`: a service launch that runs out of memory leaves nothing
/// behind but the service's root mailbox, whichever of its allocations is refused
/// and whether or not memory comes back for the undo. The same launch then
/// succeeds, and the root region owes no more than after a launch at first try.
#[test]
fn fos_gmu0o_19_a_failed_launch_leaves_nothing_behind() {
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::bootfs::{
        BootfsArchive, BootfsInput, MODE_EXEC, MODE_READ, build_bootfs,
    };
    use fos_nucleus_region::elf_loader::{
        DEFAULT_PIE_LOAD_BIAS, ET_DYN, PF_R, PF_X, TargetIsa, build_minimal_elf64_image,
    };
    use fos_nucleus_region::init_supervisor::{
        KernelServiceLaunchSpec, KernelServiceSupervisor, RestartPolicy, ServiceLifecycle,
        ServiceManifest,
    };
    use fos_nucleus_region::process::ProcessManager;

    let mut b = AllocBudget::unlimited();
    let elf = build_minimal_elf64_image(
        TargetIsa::X86_64,
        ET_DYN,
        0x0,
        0x1000,
        b"\x48\xc7\xc0\x3c\x00\x00\x00\x0f\x05",
        PF_R | PF_X,
        true,
        false,
        None,
        &mut b,
    )
    .unwrap();
    let built = build_bootfs(
        &[BootfsInput {
            path: "/bin/svc",
            mode: MODE_READ | MODE_EXEC,
            body: elf.as_slice(),
        }],
        &mut b,
    )
    .unwrap();
    let launch = KernelServiceLaunchSpec {
        service_id: 77,
        bootfs_path: "/bin/svc",
        isa: TargetIsa::X86_64,
        pie_load_bias: DEFAULT_PIE_LOAD_BIAS,
        region_grant: grant(10, 16, 4),
        max_handle_slots: 8,
        argv: &["/bin/svc"],
        envp: &[],
        stack_top: 0x0000_7FFF_F000_0000,
        vdso_base: 0x0000_7FFF_E000_0000,
        random_bytes: [1u8; 16],
        service_mailbox_initial: 1,
    };

    let mut refused = 0;
    'sweep: for nth in 1.. {
        for (lasting, mut out) in [
            (false, AllocBudget::fail_on(nth)),
            (true, AllocBudget::fail_from(nth)),
        ] {
            let mut bootfs =
                BootfsArchive::mount(built.image.as_slice(), Some(built.root_digest), &mut b)
                    .unwrap();
            let sealed = bootfs.open_sealed("/bin/svc", &mut b).unwrap();
            let mut ksup = KernelServiceSupervisor::new(Rights::READ.bits(), 1, None, 8, 0);
            let manifest = ServiceManifest::new(
                77,
                b"svc",
                Rights::READ.bits(),
                &[],
                &[],
                RestartPolicy::Permanent,
                2,
                100,
                5,
                20,
                false,
                false,
            )
            .unwrap()
            .with_artifact_digest(sealed.file_hash);
            ksup.register_manifest(manifest, &mut b).unwrap();
            ksup.validate_and_plan_boot_order(&mut b).unwrap();
            let mut regions =
                RegionRuntime::with_budget(grant(100, 128, 8), true, 4096, &mut b).unwrap();
            let mut processes = ProcessManager::try_new(ROOT_REGION, &mut b).unwrap();
            let root = regions.accounts()[ROOT_REGION].clone();
            let owes = |regions: &RegionRuntime| {
                let root = &regions.accounts()[ROOT_REGION];
                (root.free, root.memory_unassigned, root.memory_local)
            };
            let mut go = |starts_with: u64,
                          out: &mut AllocBudget,
                          ksup: &mut KernelServiceSupervisor,
                          regions: &mut RegionRuntime,
                          processes: &mut ProcessManager| {
                let launch = KernelServiceLaunchSpec {
                    service_mailbox_initial: starts_with,
                    ..launch
                };
                ksup.launch_service(
                    &launch,
                    &mut bootfs,
                    built.image.as_slice(),
                    regions,
                    processes,
                    1,
                    out,
                )
            };
            // The root mailbox is one object and one handle to it.
            let launched = (root.free - 10, root.memory_unassigned - 4, 2);
            if go(1, &mut out, &mut ksup, &mut regions, &mut processes).is_ok() {
                assert!(out.allocations < nth);
                assert_eq!(owes(&regions), launched);
                break 'sweep;
            }
            refused += 1;
            let at = format!("allocation {nth}, lasting {lasting}");
            // The parent has its grant back. It may keep the mailbox for the next launch.
            let mailbox = regions.accounts()[ROOT_REGION].memory_local;
            assert!([0, 2].contains(&mailbox), "{at}: {mailbox}");
            assert_eq!(
                owes(&regions),
                (root.free, root.memory_unassigned, mailbox),
                "{at}"
            );
            for (id, account) in regions.accounts().iter().enumerate().skip(1) {
                assert_eq!(account.phase, RegionPhase::Closed, "{at}: region {id}");
            }
            for (id, _) in regions.accounts().iter().enumerate() {
                let kept = if id == ROOT_REGION { mailbox / 2 } else { 0 };
                assert_eq!(
                    regions.objects.owned_entry_count(id) as u64,
                    kept,
                    "{at}: region {id}"
                );
            }
            for pid in 0..processes.process_count() {
                let left = processes
                    .process(fos_nucleus_region::process::ProcessId(pid))
                    .unwrap();
                assert!(left.exit_result.is_some(), "{at}: process {pid}");
            }
            assert_eq!(processes.open_region_count(), 1, "{at}");
            assert_eq!(ksup.loader_ledger().live_images, 0, "{at}");
            assert_eq!(ksup.loader_ledger().live_staged_pages, 0, "{at}");
            assert!(ksup.active_instance(77).is_none(), "{at}");
            let slot = ksup.supervisor().service_slot(77).unwrap();
            assert_eq!(slot.active_instances, 0, "{at}");
            assert_ne!(slot.state, ServiceLifecycle::Starting, "{at}");
            ksup.verify_all_invariants(&regions, &processes).unwrap();

            // The mailbox starts with what the launch that succeeds says.
            let live = go(2, &mut b, &mut ksup, &mut regions, &mut processes).unwrap();
            assert_eq!(live.generation, 1, "{at}");
            assert_eq!(
                regions.objects.read_value(
                    &regions.core,
                    live.handle_table,
                    live.service_mailbox_handle
                ),
                Ok(2),
                "{at}"
            );
            assert_eq!(owes(&regions), launched, "{at}");
            ksup.verify_all_invariants(&regions, &processes).unwrap();

            // Without memory the service still ends on record and its grant comes back.
            let mut none = AllocBudget::fail_from(1);
            ksup.fault_service(77, &mut regions, 3, &mut none).unwrap();
            ksup.complete_service_retirement(77, &mut regions, &mut processes, 4, &mut none)
                .unwrap();
            assert_eq!(
                owes(&regions),
                (root.free, root.memory_unassigned, 2),
                "{at}"
            );
            ksup.verify_all_invariants(&regions, &processes).unwrap();
        }
    }
    assert!(refused >= 20, "{refused} refusals");
}

/// `fos-gmu0o.19`, plan §7.5: planning the boot order reserves the whole audit ring. After that
/// services start, fault, close, restart and stop on record without asking for memory. A plan
/// that finds no room for the ring starts nothing.
#[test]
fn fos_gmu0o_19_a_full_heap_stops_every_service() {
    use fos_nucleus_region::init_supervisor::{
        AuditEventKind, InitError, InitSupervisor, RestartPolicy, SERIAL_AUDIT_RING_CAP,
        ServiceLifecycle, ServiceManifest,
    };
    let mut b = AllocBudget::unlimited();
    let mut plan = |out: &mut AllocBudget| {
        let mut sup = InitSupervisor::new(1, 1, None, SERIAL_AUDIT_RING_CAP, 0);
        for (id, requires) in [(1, &[][..]), (2, &[1][..])] {
            let policy = RestartPolicy::Permanent;
            let manifest = ServiceManifest::new(
                id,
                b"svc",
                1,
                requires,
                &[],
                policy,
                1000,
                1,
                1,
                1,
                true,
                true,
            )
            .unwrap();
            sup.register_manifest(manifest, &mut b).unwrap();
        }
        let planned = sup.validate_and_plan_boot_order(out);
        (sup, planned)
    };
    let mut refused = 0;
    for nth in 1.. {
        for mut out in [AllocBudget::fail_on(nth), AllocBudget::fail_from(nth)] {
            let (mut sup, planned) = plan(&mut out);
            if let Err(error) = planned {
                assert_eq!(error, InitError::OutOfMemory);
                assert!(sup.start_service(1, 0, &mut out).is_err());
                refused += 1;
            }
        }
        if refused < 2 * nth {
            break;
        }
    }
    // The two tables of the plan, the ring and the order, each refused in both ways.
    assert_eq!(refused, 8);

    let (mut sup, planned) = plan(&mut AllocBudget::unlimited());
    assert_eq!(planned, Ok(2));
    let mut none = AllocBudget::fail_from(1);
    for id in [1, 2] {
        sup.start_service(id, 0, &mut none).unwrap();
        sup.signal_ready(id, 0, &mut none).unwrap();
    }
    // Once around the ring and on. The lines go out in time, so nothing but memory is short.
    let mut now = 0;
    for _ in 0..SERIAL_AUDIT_RING_CAP / 2 {
        let old = sup.fault_service(2, now, &mut none).unwrap();
        now = sup.complete_region_closure(2, old, now, &mut none).unwrap() + 2;
        sup.spawn_replacement(2, now, &mut none).unwrap();
        sup.signal_ready(2, now, &mut none).unwrap();
        sup.drain_to_serial_sink();
    }
    assert_eq!(sup.shutdown_in_reverse_order(now, &mut none), Ok(2));
    assert_eq!(none.allocations, 0, "a running service asked for memory");
    for id in [1, 2] {
        assert_eq!(
            sup.service_slot(id).unwrap().state,
            ServiceLifecycle::Stopped
        );
    }
    let lines = sup.audit_ring();
    assert_eq!(lines.len(), SERIAL_AUDIT_RING_CAP);
    assert!(lines.windows(2).all(|pair| pair[1].seq == pair[0].seq + 1));
    let last: Vec<_> = lines[lines.len() - 2..]
        .iter()
        .map(|line| (line.service_id, line.event_kind))
        .collect();
    let stop = AuditEventKind::ServiceShutdown;
    assert_eq!(last, [(2, stop), (1, stop)]);
    assert_eq!(sup.lost_audit_records(), 0);
    sup.verify_invariants().unwrap();
}

#[test]
fn fos_b62dp_template_allow_egress_enforcement_all_seven_templates() {
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::gateway::Personality;
    use fos_nucleus_region::zone::{
        AutonomyGrades, ChildZoneSpec, DescriptorTransferRequest, DomainIsolationMask,
        ExecutablePolicy, NativeZonePlane, NetworkCapKind, RaceOrder, ZoneCapGrant, ZoneError,
        ZoneEventKind, ZoneId, ZoneLimitUpdate, ZoneLimits, ZoneManager, ZoneRole, ZoneTemplate,
        ZoneTemplateKind,
    };

    let mut alloc = AllocBudget::unlimited();
    let rw_transfer = Rights::READ.union(Rights::TRANSFER);
    let non_net_cap = ZoneCapGrant {
        object_id: 1,
        rights: rw_transfer,
        path_hash: 0x1001,
        standing_grant: false,
        network: NetworkCapKind::None,
    };
    let loopback_cap = ZoneCapGrant {
        object_id: 2,
        rights: rw_transfer,
        path_hash: 0x1002,
        standing_grant: false,
        network: NetworkCapKind::Loopback,
    };
    let listen_cap = ZoneCapGrant {
        object_id: 3,
        rights: rw_transfer,
        path_hash: 0x1003,
        standing_grant: false,
        network: NetworkCapKind::Listen,
    };
    let broker_cap = ZoneCapGrant {
        object_id: 4,
        rights: rw_transfer,
        path_hash: 0x1004,
        standing_grant: false,
        network: NetworkCapKind::Broker,
    };
    let connect_cap = ZoneCapGrant {
        object_id: 5,
        rights: rw_transfer,
        path_hash: 0x1005,
        standing_grant: false,
        network: NetworkCapKind::Connect,
    };
    let raw_cap = ZoneCapGrant {
        object_id: 6,
        rights: rw_transfer,
        path_hash: 0x1006,
        standing_grant: false,
        network: NetworkCapKind::Raw,
    };
    let root_caps = [
        non_net_cap,
        loopback_cap,
        listen_cap,
        broker_cap,
        connect_cap,
        raw_cap,
    ];
    let egress_caps = [listen_cap, broker_cap, connect_cap, raw_cap];
    let root_budget = Budget {
        cost: 20_000,
        cpu: 40_000,
        traffic: traffic(1000, 100),
        memory_guarantee: 128,
        memory_limit: 512,
        priority_ceiling: 1,
        deadline: 50_000,
    };
    let zone_budget = Budget {
        cost: 100,
        cpu: 200,
        traffic: traffic(50, 10),
        memory_guarantee: 2,
        memory_limit: 16,
        priority_ceiling: 2,
        deadline: 20_000,
    };
    let clr = LabelSet::new(0x000F, 0x00FF, 0x000F, 0x000F);
    let init = LabelSet::new(0x0001, 0x00FF, 0x0001, 0x0001);

    let mut plane = NativeZonePlane::try_new_root(
        ROOT_REGION,
        1,
        &root_caps,
        root_budget,
        clr,
        init,
        ZoneLimits::default_root(),
        &mut alloc,
    )
    .unwrap();

    // Helper: verify a refusal returned EgressForbidden AND appended an EgressRefused Witness event.
    let assert_egress_refused =
        |plane: &NativeZonePlane, witness_before: usize, expected_zone: ZoneId| {
            let log = plane.zones().witness_log();
            assert_eq!(
                log.len(),
                witness_before + 1,
                "every egress refusal must emit a Witness record"
            );
            let ev = log.last().unwrap();
            assert_eq!(ev.event_kind, ZoneEventKind::EgressRefused);
            assert_eq!(ev.zone_id, expected_zone);
            plane.verify_invariants().unwrap();
        };

    // 1. ALL SEVEN standard templates (`AgentDefault`, `AgentReadonly`, `DevDefault`,
    //    `BuildHermetic`, `ConnectorStrict`, `AgentExec`, `NetFacing`):
    //    - Tampering `allow_egress` without re-signing MUST fail `template.verify()`.
    //    - `None` and `Loopback` succeed on ALL 7 templates.
    //    - Every off-machine capability (`Listen`, `Broker`, `Connect`, `Raw`) is refused on
    //      `AgentReadonly` and `BuildHermetic` (`allow_egress = false`) with `EgressForbidden`
    //      + Witness `EgressRefused`, and SUCCEEDS on all 5 `allow_egress = true` templates!
    let all_templates = [
        (ZoneTemplateKind::AgentDefault, true),
        (ZoneTemplateKind::AgentReadonly, false),
        (ZoneTemplateKind::DevDefault, true),
        (ZoneTemplateKind::BuildHermetic, false),
        (ZoneTemplateKind::ConnectorStrict, true),
        (ZoneTemplateKind::AgentExec, true),
        (ZoneTemplateKind::NetFacing, true),
    ];
    for (idx, (kind, expected_allow_egress)) in all_templates.iter().enumerate() {
        let tpl = ZoneTemplate::standard(*kind, 1);
        assert_eq!(tpl.allow_egress, *expected_allow_egress);
        tpl.verify().unwrap();

        let mut tampered_egress = tpl;
        tampered_egress.allow_egress = !tpl.allow_egress;
        assert_eq!(tampered_egress.verify(), Err(ZoneError::InvalidTemplate));

        // Loopback + non-network capability MUST succeed on EVERY standard template.
        let z_local = plane
            .create_zone_from_template(
                ZoneId(0),
                &tpl,
                0x1000 + idx as u64,
                100 + idx as u64,
                &[non_net_cap, loopback_cap],
                zone_budget,
                &mut alloc,
            )
            .unwrap();
        assert_eq!(
            plane.zones().zone(z_local).unwrap().allow_egress,
            *expected_allow_egress
        );
        let h_lo = plane
            .create_zone_descriptor_with_network(
                z_local,
                loopback_cap.object_id,
                loopback_cap.path_hash,
                Rights::READ,
                init,
                false,
                NetworkCapKind::Loopback,
                0x100B,
                &mut alloc,
            )
            .unwrap();
        plane
            .release_zone_descriptor(z_local, h_lo, &mut alloc)
            .unwrap();
        plane.close_zone(z_local, &mut alloc).unwrap();

        // Off-machine capabilities (`Listen`, `Broker`, `Connect`, `Raw`) at creation:
        for (c_idx, cap) in egress_caps.iter().enumerate() {
            let zones_before = plane.zones().zone_count();
            let root_cost_before = plane.zones().zone(ZoneId(0)).unwrap().free_cost;
            let witness_before = plane.zones().witness_log().len();
            let res = plane.create_zone_from_template(
                ZoneId(0),
                &tpl,
                0x2000 + (idx as u64) * 16 + c_idx as u64,
                200 + (idx as u64) * 16 + c_idx as u64,
                &[*cap],
                zone_budget,
                &mut alloc,
            );
            if *expected_allow_egress {
                let zid = res.unwrap();
                let h = plane
                    .create_zone_descriptor_with_network(
                        zid,
                        cap.object_id,
                        cap.path_hash,
                        Rights::READ,
                        init,
                        false,
                        cap.network,
                        0xE600 + c_idx as u64,
                        &mut alloc,
                    )
                    .unwrap();
                let obs = plane.observe_zone_sink(zid).unwrap();
                assert_eq!(obs.occupied_handles, 1);
                assert!(!obs.any_handle_exceeds_policy);
                plane.release_zone_descriptor(zid, h, &mut alloc).unwrap();
                plane.close_zone(zid, &mut alloc).unwrap();
                plane.verify_invariants().unwrap();
            } else {
                assert_eq!(res, Err(ZoneError::EgressForbidden));
                assert_eq!(plane.zones().zone_count(), zones_before);
                assert_eq!(
                    plane.zones().zone(ZoneId(0)).unwrap().free_cost,
                    root_cost_before
                );
                assert_egress_refused(&plane, witness_before, ZoneId(0));
            }
        }
    }

    // 2. NOT FROM ITS PARENT LATER + NOT VIA CAPABILITY/LIMIT UPDATE + NOT THROUGH A CHILD ZONE:
    //    Create live parent handles for Loopback and all 4 off-machine NetworkCapKinds.
    let parent_lo = plane
        .create_zone_descriptor_with_network(
            ZoneId(0),
            loopback_cap.object_id,
            loopback_cap.path_hash,
            rw_transfer,
            init,
            false,
            NetworkCapKind::Loopback,
            0x2001,
            &mut alloc,
        )
        .unwrap();
    let parent_egress_handles: [(ZoneCapGrant, _); 4] = [
        (listen_cap, 0x3001u64),
        (broker_cap, 0x3002u64),
        (connect_cap, 0x3003u64),
        (raw_cap, 0x3004u64),
    ]
    .map(|(cap, val)| {
        let h = plane
            .create_zone_descriptor_with_network(
                ZoneId(0),
                cap.object_id,
                cap.path_hash,
                rw_transfer,
                init,
                false,
                cap.network,
                val,
                &mut alloc,
            )
            .unwrap();
        (cap, h)
    });

    for (idx, kind) in [
        ZoneTemplateKind::AgentReadonly,
        ZoneTemplateKind::BuildHermetic,
    ]
    .iter()
    .enumerate()
    {
        let tpl = ZoneTemplate::standard(*kind, 1);
        let z = plane
            .create_zone_from_template(
                ZoneId(0),
                &tpl,
                0x4000 + idx as u64,
                400 + idx as u64,
                &[non_net_cap, loopback_cap],
                zone_budget,
                &mut alloc,
            )
            .unwrap();

        // 2a. Smuggling attempt: parent holds `broker_cap` (object_id=4, network=Broker);
        //     trying to request object_id=4 as `NetworkCapKind::None` MUST fail!
        let smuggled_cap = ZoneCapGrant {
            network: NetworkCapKind::None,
            ..broker_cap
        };
        assert_eq!(
            plane.create_zone_from_template(
                ZoneId(0),
                &tpl,
                0x4050 + idx as u64,
                450 + idx as u64,
                &[smuggled_cap],
                zone_budget,
                &mut alloc,
            ),
            Err(ZoneError::CapabilityExceedsParent)
        );

        // 2b. Direct egress descriptor creation inside `z` -> EgressForbidden + Witness!
        for (cap, _) in &parent_egress_handles {
            let wb = plane.zones().witness_log().len();
            assert_eq!(
                plane.create_zone_descriptor_with_network(
                    z,
                    cap.object_id,
                    cap.path_hash,
                    Rights::READ,
                    init,
                    false,
                    cap.network,
                    0x4100,
                    &mut alloc,
                ),
                Err(ZoneError::EgressForbidden)
            );
            assert_egress_refused(&plane, wb, z);
        }

        // 2c. Parent later attempts to transfer live egress handles into `z` -> EgressForbidden + Witness!
        for (_, h_parent) in &parent_egress_handles {
            let wb = plane.zones().witness_log().len();
            assert_eq!(
                plane.begin_descriptor_transfer(
                    &DescriptorTransferRequest {
                        src: ZoneId(0),
                        dst: z,
                        src_handle: *h_parent,
                        requested_rights: Rights::READ,
                        standing_grant: false,
                        transfer_cost: 5,
                        transfer_cpu: 5,
                    },
                    &mut alloc,
                ),
                Err(ZoneError::EgressForbidden)
            );
            assert_egress_refused(&plane, wb, z);
            assert_eq!(plane.observe_zone_sink(z).unwrap().occupied_handles, 0);
            assert_eq!(plane.pending_transfer_count(), 0);
        }

        // 2d. Limit update trying to widen `allow_egress: false -> true` OR inject an egress cap -> EgressForbidden + Witness!
        let wb = plane.zones().witness_log().len();
        assert_eq!(
            plane.apply_limit_update(
                z,
                &ZoneLimitUpdate {
                    new_epoch: 2,
                    max_descriptors: None,
                    max_children: None,
                    memory_limit: None,
                    clearance: None,
                    capabilities: None,
                    executable_policy: None,
                    autonomy_grades: None,
                    domain_split: None,
                    allow_egress: Some(true),
                },
                &mut alloc,
            ),
            Err(ZoneError::EgressForbidden)
        );
        assert_egress_refused(&plane, wb, z);

        let wb2 = plane.zones().witness_log().len();
        assert_eq!(
            plane.apply_limit_update(
                z,
                &ZoneLimitUpdate {
                    new_epoch: 2,
                    max_descriptors: None,
                    max_children: None,
                    memory_limit: None,
                    clearance: None,
                    capabilities: Some(&[broker_cap]),
                    executable_policy: None,
                    autonomy_grades: None,
                    domain_split: None,
                    allow_egress: None,
                },
                &mut alloc,
            ),
            Err(ZoneError::EgressForbidden)
        );
        assert_egress_refused(&plane, wb2, z);

        // 2e. Attempting to spawn a child with `allow_egress = true` or egress cap from `z` -> EgressForbidden + Witness!
        let wb3 = plane.zones().witness_log().len();
        assert_eq!(
            plane.create_child_zone(
                z,
                &ChildZoneSpec {
                    name_hash: 0x4200 + idx as u64,
                    template_hash: 0x7200,
                    owner_principal: 420 + idx as u64,
                    personality: Personality::Native,
                    role: ZoneRole::Helper,
                    depot_image_digest: 1,
                    capabilities: &[non_net_cap],
                    budget: Budget {
                        cost: 10,
                        cpu: 20,
                        traffic: traffic(5, 1),
                        memory_guarantee: 0,
                        memory_limit: 8,
                        priority_ceiling: 3,
                        deadline: 10_000,
                    },
                    clearance: init,
                    initial_label: init,
                    allow_zone_create: false,
                    allow_egress: true,
                    mediation_level: 1,
                },
                ZoneLimits {
                    max_descriptors: 2,
                    max_children: 0,
                    executable_policy: ExecutablePolicy::SealedOnly,
                    autonomy_grades: AutonomyGrades::READONLY,
                    domain_split: DomainIsolationMask::ALL,
                },
                &mut alloc,
            ),
            Err(ZoneError::EgressForbidden)
        );
        assert_egress_refused(&plane, wb3, z);

        plane.close_zone(z, &mut alloc).unwrap();
    }

    // 3. Matched permitted controls:
    //    - Parent transfers Loopback handle into `AgentReadonly` -> SUCCEEDS!
    //    - Parent transfers Broker handle into `AgentDefault` (`allow_egress = true`) -> SUCCEEDS!
    let z_ro = plane
        .create_zone_from_template(
            ZoneId(0),
            &ZoneTemplate::standard(ZoneTemplateKind::AgentReadonly, 1),
            0x5001,
            501,
            &[loopback_cap],
            zone_budget,
            &mut alloc,
        )
        .unwrap();
    let rid_lo = plane
        .begin_descriptor_transfer(
            &DescriptorTransferRequest {
                src: ZoneId(0),
                dst: z_ro,
                src_handle: parent_lo,
                requested_rights: Rights::READ,
                standing_grant: false,
                transfer_cost: 5,
                transfer_cpu: 5,
            },
            &mut alloc,
        )
        .unwrap();
    let h_ro_lo = plane
        .commit_descriptor_transfer(rid_lo, &mut alloc)
        .unwrap();
    assert_eq!(plane.observe_zone_sink(z_ro).unwrap().occupied_handles, 1);
    plane
        .release_zone_descriptor(z_ro, h_ro_lo, &mut alloc)
        .unwrap();
    plane.close_zone(z_ro, &mut alloc).unwrap();

    let z_agent = plane
        .create_zone_from_template(
            ZoneId(0),
            &ZoneTemplate::standard(ZoneTemplateKind::AgentDefault, 1),
            0x5002,
            502,
            &[non_net_cap, loopback_cap, broker_cap],
            Budget {
                cost: 400,
                cpu: 800,
                ..zone_budget
            },
            &mut alloc,
        )
        .unwrap();
    let broker_parent_h = parent_egress_handles[1].1;
    let rid_brk = plane
        .begin_descriptor_transfer(
            &DescriptorTransferRequest {
                src: ZoneId(0),
                dst: z_agent,
                src_handle: broker_parent_h,
                requested_rights: rw_transfer,
                standing_grant: false,
                transfer_cost: 5,
                transfer_cpu: 5,
            },
            &mut alloc,
        )
        .unwrap();
    let h_agent_brk = plane
        .commit_descriptor_transfer(rid_brk, &mut alloc)
        .unwrap();
    assert_eq!(
        plane.observe_zone_sink(z_agent).unwrap().occupied_handles,
        1
    );

    // 4. Cannot tighten `allow_egress: true -> false` while holding a live egress handle OR an
    //    open `allow_egress = true` child zone!
    let wb_live = plane.zones().witness_log().len();
    assert_eq!(
        plane.apply_limit_update(
            z_agent,
            &ZoneLimitUpdate {
                new_epoch: 2,
                max_descriptors: None,
                max_children: None,
                memory_limit: None,
                clearance: None,
                capabilities: Some(&[non_net_cap, loopback_cap]),
                executable_policy: None,
                autonomy_grades: None,
                domain_split: None,
                allow_egress: Some(false),
            },
            &mut alloc,
        ),
        Err(ZoneError::EgressForbidden)
    );
    assert_egress_refused(&plane, wb_live, z_agent);

    // Spawn an `allow_egress = true` child under `z_agent` (`AgentDefault` has `allow_zone_create = true`),
    // release `h_agent_brk`, then verify `z_agent` STILL cannot set `allow_egress = false` while child allows egress!
    let z_grandchild = plane
        .create_zone_from_template(
            z_agent,
            &ZoneTemplate::standard(ZoneTemplateKind::AgentExec, 1),
            0x5003,
            503,
            &[non_net_cap, broker_cap],
            zone_budget,
            &mut alloc,
        )
        .unwrap();
    plane
        .release_zone_descriptor(z_agent, h_agent_brk, &mut alloc)
        .unwrap();
    let wb_child = plane.zones().witness_log().len();
    assert_eq!(
        plane.apply_limit_update(
            z_agent,
            &ZoneLimitUpdate {
                new_epoch: 2,
                max_descriptors: None,
                max_children: None,
                memory_limit: None,
                clearance: None,
                capabilities: Some(&[non_net_cap, loopback_cap]),
                executable_policy: None,
                autonomy_grades: None,
                domain_split: None,
                allow_egress: Some(false),
            },
            &mut alloc,
        ),
        Err(ZoneError::EgressForbidden)
    );
    assert_egress_refused(&plane, wb_child, z_agent);
    plane.close_zone(z_grandchild, &mut alloc).unwrap();

    // 5. Race: parent begins transferring a `Connect` handle into `z_agent` while `z_agent` is still
    //    `allow_egress = true` (give `z_agent` `connect_cap` via fresh child), then limit update
    //    tightens `allow_egress -> false` BEFORE transfer commit -> commit MUST fail with
    //    `EgressForbidden` + Witness `EgressRefused` + 0 handles + 100% reservation release!
    let z_race = plane
        .create_zone_from_template(
            ZoneId(0),
            &ZoneTemplate::standard(ZoneTemplateKind::AgentDefault, 1),
            0x5004,
            504,
            &[non_net_cap, loopback_cap, connect_cap],
            zone_budget,
            &mut alloc,
        )
        .unwrap();
    let connect_parent_h = parent_egress_handles[2].1;
    let wb_race = plane.zones().witness_log().len();
    let race = plane
        .race_transfer_and_limit_change(
            &DescriptorTransferRequest {
                src: ZoneId(0),
                dst: z_race,
                src_handle: connect_parent_h,
                requested_rights: Rights::READ,
                standing_grant: false,
                transfer_cost: 10,
                transfer_cpu: 10,
            },
            &ZoneLimitUpdate {
                new_epoch: 2,
                max_descriptors: None,
                max_children: None,
                memory_limit: None,
                clearance: None,
                capabilities: Some(&[non_net_cap, loopback_cap]),
                executable_policy: None,
                autonomy_grades: None,
                domain_split: None,
                allow_egress: Some(false),
            },
            RaceOrder::LimitChangeBeforeTransferCommit,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(race.limit_result, Ok(()));
    assert_eq!(race.transfer_result, Err(ZoneError::EgressForbidden));
    assert_eq!(race.sink_after.occupied_handles, 0);
    assert_eq!(race.sink_after.reserved_descriptors, 0);
    assert!(!plane.zones().zone(z_race).unwrap().allow_egress);
    assert!(
        plane.zones().witness_log()[wb_race..]
            .iter()
            .any(|ev| ev.event_kind == ZoneEventKind::EgressRefused && ev.zone_id == z_race)
    );
    plane.verify_invariants().unwrap();

    // 6. Now `z_race` has `allow_zone_create = true` AND `allow_egress = false`:
    //    - Spawning a child from `AgentDefault` (`allow_egress = true`) MUST fail with EgressForbidden + Witness!
    //    - Spawning a session pair where harness/exec allows egress MUST fail with EgressForbidden + Witness!
    //    - Spawning a child from `BuildHermetic` (`allow_egress = false`, loopback only) MUST SUCCEED!
    let wb_sub1 = plane.zones().witness_log().len();
    assert_eq!(
        plane.create_zone_from_template(
            z_race,
            &ZoneTemplate::standard(ZoneTemplateKind::AgentDefault, 1),
            0x5010,
            510,
            &[non_net_cap],
            Budget {
                cost: 20,
                cpu: 40,
                memory_guarantee: 1,
                ..zone_budget
            },
            &mut alloc,
        ),
        Err(ZoneError::EgressForbidden)
    );
    assert_egress_refused(&plane, wb_sub1, z_race);

    let wb_pair = plane.zones().witness_log().len();
    let zones_before_pair = plane.zones().zone_count();
    assert_eq!(
        plane.create_session_pair(
            z_race,
            &ZoneTemplate::standard(ZoneTemplateKind::AgentDefault, 1),
            &ZoneTemplate::standard(ZoneTemplateKind::BuildHermetic, 1),
            0x5011,
            0x5012,
            511,
            512,
            &[non_net_cap],
            &[non_net_cap],
            Budget {
                cost: 20,
                cpu: 40,
                memory_guarantee: 1,
                ..zone_budget
            },
            Budget {
                cost: 20,
                cpu: 40,
                memory_guarantee: 1,
                ..zone_budget
            },
            &mut alloc,
        ),
        Err(ZoneError::EgressForbidden)
    );
    assert_eq!(plane.zones().zone_count(), zones_before_pair);
    assert_egress_refused(&plane, wb_pair, z_race);

    let z_sub_hermetic = plane
        .create_zone_from_template(
            z_race,
            &ZoneTemplate::standard(ZoneTemplateKind::BuildHermetic, 1),
            0x5013,
            513,
            &[loopback_cap],
            Budget {
                cost: 20,
                cpu: 40,
                memory_guarantee: 1,
                ..zone_budget
            },
            &mut alloc,
        )
        .unwrap();
    assert!(!plane.zones().zone(z_sub_hermetic).unwrap().allow_egress);

    // 7. ZoneManager::attenuate_zone_capabilities refuses egress cap on allow_egress = false zone with Witness!
    let mut zm = ZoneManager::try_new_root(
        ROOT_REGION,
        1,
        &root_caps,
        root_budget,
        clr,
        init,
        &mut alloc,
    )
    .unwrap();
    let zm_no_egress = zm
        .create_child_zone(
            ZoneId(0),
            &ChildZoneSpec {
                name_hash: 0x6001,
                template_hash: 0x7001,
                owner_principal: 601,
                personality: Personality::Native,
                role: ZoneRole::Helper,
                depot_image_digest: 1,
                capabilities: &[non_net_cap, loopback_cap],
                budget: zone_budget,
                clearance: init,
                initial_label: init,
                allow_zone_create: true,
                allow_egress: false,
                mediation_level: 1,
            },
            &mut alloc,
        )
        .unwrap();
    let zm_wb = zm.witness_log().len();
    assert_eq!(
        zm.attenuate_zone_capabilities(zm_no_egress, &[broker_cap], 2, &mut alloc),
        Err(ZoneError::EgressForbidden)
    );
    assert_eq!(zm.witness_log().len(), zm_wb + 1);
    assert_eq!(
        zm.witness_log().last().unwrap().event_kind,
        ZoneEventKind::EgressRefused
    );
    // OOM during egress refusal still refuses AND accounts for the dropped Witness record!
    // `zm.witness_log` (`FallibleVec`) may already hold spare capacity from earlier pushes,
    // so iterate bounded pushes under `AllocBudget::fail_on(1)` until the next capacity
    // growth trips OOM and records an explicit `egress_refused` lost-witness gap.
    let mut oom_recorded = false;
    for _ in 0..64 {
        let seq_pre_oom = zm.next_witness_seq();
        assert_eq!(
            zm.attenuate_zone_capabilities(
                zm_no_egress,
                &[connect_cap],
                2,
                &mut AllocBudget::fail_on(1),
            ),
            Err(ZoneError::EgressForbidden)
        );
        assert_eq!(zm.next_witness_seq(), seq_pre_oom + 1);
        if zm.lost_witness_counts().egress_refused == 1 {
            oom_recorded = true;
            break;
        }
    }
    assert!(
        oom_recorded,
        "expected Witness FallibleVec growth to hit AllocBudget::fail_on(1) within 64 pushes"
    );
    assert_eq!(zm.lost_witness_counts().egress_refused, 1);
    zm.verify_invariants().unwrap();

    // 8. Seeded negative controls: bypassing `allow_egress` MUST be caught by BOTH
    //    `observe_zone_sink()` and `verify_invariants()`!
    // 8a. Parent with `allow_egress = false` cannot have a child with `allow_egress = true`:
    plane
        .corrupt_zone_egress_for_test(z_sub_hermetic, true)
        .unwrap();
    assert_eq!(
        plane.verify_invariants(),
        Err(ZoneError::InvariantViolation(
            "child zone allows egress under parent with allow_egress=false",
        ))
    );
    plane
        .corrupt_zone_egress_for_test(z_sub_hermetic, false)
        .unwrap();
    plane.verify_invariants().unwrap();

    // 8b. Open zone holding a live `Broker` handle whose `allow_egress` flips to `false`:
    let h_live_brk = plane
        .create_zone_descriptor_with_network(
            z_agent,
            broker_cap.object_id,
            broker_cap.path_hash,
            Rights::READ,
            init,
            false,
            NetworkCapKind::Broker,
            0x7777,
            &mut alloc,
        )
        .unwrap();
    plane.corrupt_zone_egress_for_test(z_agent, false).unwrap();
    assert!(
        plane
            .observe_zone_sink(z_agent)
            .unwrap()
            .any_handle_exceeds_policy
    );
    assert_eq!(
        plane.verify_invariants(),
        Err(ZoneError::InvariantViolation(
            "zone with allow_egress=false holds egress capability",
        ))
    );
    plane.corrupt_zone_egress_for_test(z_agent, true).unwrap();

    // Clean teardown verifies 100% conservation after all tests!
    plane
        .release_zone_descriptor(z_agent, h_live_brk, &mut alloc)
        .unwrap();
    for &(_, h) in &[
        parent_egress_handles[0],
        parent_egress_handles[2],
        parent_egress_handles[3],
    ] {
        plane
            .release_zone_descriptor(ZoneId(0), h, &mut alloc)
            .unwrap();
    }
    plane.close_zone(z_sub_hermetic, &mut alloc).unwrap();
    plane.close_zone(z_race, &mut alloc).unwrap();
    plane.close_zone(z_agent, &mut alloc).unwrap();
    plane.verify_invariants().unwrap();
}

/// `fos-1zh46`: a region that can pay for one object with two handles makes objects for as long
/// as it lives. It pays for one that nobody can reach neither with memory nor with time.
#[test]
fn fos_1zh46_a_small_region_makes_objects_for_ever() {
    let b = &mut AllocBudget::unlimited();
    let rounds = if cfg!(miri) { 30 } else { 10_000 };
    for funded in [false, true] {
        let mut rt = RegionRuntime::with_budget(grant(10, 10, 8), funded, 4096, b).unwrap();
        // The object and each handle cost one unit, and one unit of time is for the region's end.
        let mut wants = grant(1, 4, 3);
        wants.traffic = traffic(0, 0);
        wants.memory_limit = 3;
        let id = child(rt.step(RegionOp::CarveBudget(ROOT_REGION, wants), b));
        let before = rt.accounts().to_vec();
        for round in 0..rounds {
            let first = handle(rt.step(RegionOp::Create(id, round), b));
            let second = handle(rt.step(RegionOp::Duplicate(first, Rights::READ), b));
            let more = rt.step(RegionOp::Duplicate(first, Rights::READ), b);
            assert_eq!(more, Err(RegionError::Exhausted), "round {round}");
            for handle in [first, second] {
                let released = rt.step(RegionOp::Release(handle), b);
                assert_eq!(released, Ok(RegionReply::Done), "round {round}");
            }
            assert_eq!(rt.accounts(), before, "round {round}");
            if round % (rounds / 10) == 0 {
                rt.verify_invariants().unwrap();
            }
        }
        rt.verify_invariants().unwrap();
    }
}

/// `fos-1zh46`: region 1 makes an object and gives its only handle to region 2. Whoever closes
/// first, everything is settled once: an object that ends in an open region costs no time, and
/// one that ends with its home costs the home one unit.
#[test]
fn fos_1zh46_two_regions_settle_an_object_once_in_any_order() {
    let b = &mut AllocBudget::unlimited();
    let ending = |id| {
        [
            RegionOp::Cancel(id),
            RegionOp::Drain(id),
            RegionOp::Finalize(id),
        ]
    };
    // Per case: what is done after the handle has moved, and what the root has spent in the end.
    // Each region costs one unit for itself and region 2 one for the handle if it ends with it.
    let mut cases = Vec::new();
    let mut one_after_the_other = |first, second, spent| {
        let mut ops = Vec::new();
        for id in [first, second] {
            ops.extend(ending(id));
            ops.push(RegionOp::Close(id));
        }
        cases.push((ops, spent));
    };
    one_after_the_other(2, 1, 3);
    one_after_the_other(1, 2, 4);
    for [first, second] in [[1, 2], [2, 1]] {
        let mut ops = [ending(1), ending(2)].concat();
        ops.extend([RegionOp::Close(first), RegionOp::Close(second)]);
        cases.push((ops, 4));
    }
    for (ops, spent) in cases {
        let mut rt = RegionRuntime::with_budget(grant(10, 20, 8), true, 4096, b).unwrap();
        let mut wants = grant(1, 5, 2);
        wants.traffic = traffic(0, 0);
        for id in [1, 2] {
            let carved = rt.step(RegionOp::CarveBudget(ROOT_REGION, wants), b);
            assert_eq!(child(carved), id);
        }
        let made = handle(rt.step(RegionOp::Create(1, 7), b));
        handle(rt.step(RegionOp::Transfer(made, 2), b));
        for op in &ops {
            assert_eq!(rt.step(*op, b), Ok(RegionReply::Done), "{op:?} of {ops:?}");
            rt.verify_invariants().unwrap();
        }
        let root = &rt.accounts()[ROOT_REGION];
        assert_eq!(root.cpu_spent, spent, "{ops:?}");
        assert_eq!(
            (root.memory_local, root.memory_unassigned, root.cpu_free),
            (0, 8, 20 - 1 - spent),
            "{ops:?}"
        );
    }
}

/// `fos-gmu0o.3.11`: a region that ends can be cleaned in slices. Nothing is cleaned before
/// Finalizing or after Closed. With a device at work both the slices and Close say `Busy`, and
/// the region stays. In the end it does not matter how it was cleaned, and a full heap does not
/// stop it.
#[test]
fn fos_gmu0o_3_11_slices_and_one_close_end_alike() {
    for steps in [1, 2, 3, 1_000] {
        for full in [false, true] {
            let (mut at_once, id) = region_with_a_device();
            let (mut sliced, _) = region_with_a_device();
            let mut b = if full {
                AllocBudget::fail_from(1)
            } else {
                AllocBudget::unlimited()
            };
            for op in [
                RegionOp::Cancel(id),
                RegionOp::Drain(id),
                RegionOp::Finalize(id),
            ] {
                let before = sliced.accounts().to_vec();
                assert_eq!(sliced.clean(id, 1, &mut b), Err(RegionError::WrongPhase));
                assert_eq!(sliced.accounts(), before, "before {op:?}");
                for rt in [&mut at_once, &mut sliced] {
                    assert_eq!(rt.step(op, &mut b), Ok(RegionReply::Done));
                }
            }
            assert_eq!(sliced.clean(id, 0, &mut b), Ok(false), "no step, no work");

            let mut slices = 0;
            for expected in [Err(RegionError::Busy), Ok(true)] {
                let end = loop {
                    slices += 1;
                    let end = sliced.clean(id, steps, &mut b);
                    sliced.verify_invariants().unwrap();
                    if end != Ok(false) {
                        break end;
                    }
                    assert!(slices < 100, "it never ends");
                };
                assert_eq!(end, expected, "{steps} steps");
                if expected == Ok(true) {
                    break;
                }
                for rt in [&mut at_once, &mut sliced] {
                    assert_eq!(rt.step(RegionOp::Close(id), &mut b), Err(RegionError::Busy));
                    assert_eq!(rt.accounts()[id].phase, RegionPhase::Finalizing);
                    rt.verify_invariants().unwrap();
                    rt.objects.quiesce_consumer_dma(0).unwrap();
                }
            }
            assert!(slices >= if steps == 1 { 8 } else { 2 }, "{slices} slices");
            assert_eq!(sliced.clean(id, steps, &mut b), Ok(true), "still clean");

            for rt in [&mut at_once, &mut sliced] {
                assert_eq!(rt.step(RegionOp::Close(id), &mut b), Ok(RegionReply::Done));
                assert_eq!(rt.clean(id, steps, &mut b), Err(RegionError::WrongPhase));
                rt.verify_invariants().unwrap();
            }
            assert_eq!(sliced.accounts(), at_once.accounts());
            assert_eq!(sliced.closed_events(), at_once.closed_events());
            assert_eq!(sliced.census(), at_once.census());
        }
    }

    // What a clean region gets behind its back is found. The tree that allows it knows the
    // region as an open one.
    let b = &mut AllocBudget::unlimited();
    let (mut rt, id) = region_with_a_device();
    for op in [
        RegionOp::Cancel(id),
        RegionOp::Drain(id),
        RegionOp::Finalize(id),
    ] {
        assert_eq!(rt.step(op, b), Ok(RegionReply::Done));
    }
    rt.objects.quiesce_consumer_dma(0).unwrap();
    assert_eq!(rt.clean(id, usize::MAX, b), Ok(true));
    rt.verify_invariants().unwrap();
    let mut all = grant(400, 400, 128);
    all.memory_limit = 128;
    let mut open = RegionRuntime::with_budget(all, true, 4096, b).unwrap();
    let wants = RegionOp::CarveBudget(ROOT_REGION, grant(40, 40, 0));
    assert_eq!(child(open.step(wants, b)), id);
    let object = CreateOptions::memory_object(1, 0);
    let left = rt
        .objects
        .create_object(&mut open.core, rt.table_id, id, object, None, b);
    left.unwrap();
    let missed = InvariantViolation::CleanupMissed(id);
    assert_eq!(rt.verify_invariants(), Err(missed));
}

/// A region with three objects. Another region has a handle to the second one, and a device
/// that works on the third.
fn region_with_a_device() -> (RegionRuntime, usize) {
    use fos_nucleus_object::{ConsumerKind, ConsumerSpec};

    let b = &mut AllocBudget::unlimited();
    let mut all = grant(400, 400, 128);
    all.memory_limit = 128;
    let mut rt = RegionRuntime::with_budget(all, true, 4096, b).unwrap();
    let mut wants = grant(6, 20, 0);
    wants.traffic = traffic(0, 0);
    let [id, other] =
        [(); 2].map(|()| child(rt.step(RegionOp::CarveBudget(ROOT_REGION, wants), b)));
    let made = [1, 2, 3].map(|value| handle(rt.step(RegionOp::Create(id, value), b)));
    handle(rt.step(RegionOp::Transfer(made[1], other), b));
    let device = ConsumerSpec {
        table_id: rt.table_id,
        handle: made[2],
        consumer_region: other,
        kind: ConsumerKind::IoBuffer,
        dma_stalled: true,
    };
    let consumer = rt.objects.register_consumer(&mut rt.core, device, b);
    assert_eq!(consumer, Ok(0));
    rt.verify_invariants().unwrap();
    (rt, id)
}

fn messaging_thread(slot: u32, dispatcher: bool) -> fos_nucleus_region::channel::ThreadConfig {
    use fos_nucleus_region::channel::{SealedDispatcherProfile, ThreadConfig};
    use fos_nucleus_region::cx::{LabelSet, PrincipalRef};
    ThreadConfig {
        principal: PrincipalRef {
            slot,
            generation: 1,
            stable_id: 7000 + u64::from(slot),
        },
        home_region: 1 + slot as usize,
        cpu_id: 0,
        affinity_mask: 0xF,
        security_tag: 10,
        smt_sibling_tag: Some(10),
        team_id: 1,
        lease_epoch: 1,
        priority: 4,
        budget_cost: 100,
        budget_cpu: 1000,
        label: LabelSet::new(1, 8, 0, 1),
        dispatcher: dispatcher.then_some(SealedDispatcherProfile {
            adopt_on_receive: true,
            recovery_unit_id: 1,
            supervisor_continuation: 0x1111,
            reserved_grace_cpu: 10,
            supervisory_grace_window: 50,
        }),
    }
}

/// `fos-gmu0o.7`: a message carries exactly as many handles as the channel
/// allows, and a handle that was passed on can be passed on again. Passing the
/// duty to reply to another thread ends the first thread's token: only the new
/// holder with the new token can answer. A thread inside a cancelled activation
/// can start no further one.
#[test]
fn fos_gmu0o_7_handles_and_reply_duties_move_to_one_holder() {
    use fos_nucleus_object::{ObjectKind, Rights};
    use fos_nucleus_region::channel::{ChannelError, HandleTransferItem, IpcRuntime};
    use fos_nucleus_region::cx::LabelSet;
    let mut b = AllocBudget::unlimited();
    let mut ipc = IpcRuntime::new(1);
    let client = ipc
        .spawn_thread(messaging_thread(0, false), &mut b)
        .unwrap();
    let server = ipc.spawn_thread(messaging_thread(1, true), &mut b).unwrap();
    let helper = ipc.spawn_thread(messaging_thread(2, true), &mut b).unwrap();
    let (client_ep, server_ep) = ipc
        .create_channel(client, server, 8, 256, 2, &mut b)
        .unwrap();

    // Two handles fit into a message of this channel and three do not.
    let rights = Rights::READ.union(Rights::TRANSFER);
    let mut file = || {
        let handle = ipc
            .insert_handle(
                client,
                ObjectKind::File,
                rights,
                LabelSet::new(1, 8, 0, 1),
                &mut b,
            )
            .unwrap();
        HandleTransferItem {
            handle,
            requested_rights: rights,
        }
    };
    let files = [file(), file(), file()];
    assert_eq!(
        ipc.channel_send_one_way(None, client_ep, b"three", &files, &mut b),
        Err(ChannelError::TooManyHandles)
    );
    ipc.channel_send_one_way(None, client_ep, b"two", &files[..2], &mut b)
        .unwrap();
    let got = ipc.channel_receive(server_ep, &mut b).unwrap().unwrap();
    assert_eq!(got.handles.len(), 2);
    let back = HandleTransferItem {
        handle: got.handles.as_slice()[0],
        requested_rights: rights,
    };
    ipc.channel_send_one_way(None, server_ep, b"back", &[back], &mut b)
        .unwrap();
    let returned = ipc.channel_receive(client_ep, &mut b).unwrap().unwrap();
    assert_eq!(returned.handles.len(), 1);

    // The duty to reply moves from the server to the helper.
    ipc.channel_call(client_ep, b"question", &[], 1000, &mut b)
        .unwrap();
    let asked = ipc.channel_receive(server_ep, &mut b).unwrap().unwrap();
    let old = asked.reply_token.unwrap();
    let new = ipc.transfer_reply_token(server, helper, old).unwrap();
    for (replier, token, refusal) in [
        (server, old, ChannelError::StaleToken),
        (helper, old, ChannelError::StaleToken),
        (server, new, ChannelError::ReplyTokenNotOwned),
    ] {
        assert_eq!(
            ipc.channel_reply(replier, token, b"answer", &[], &mut b),
            Err(refusal)
        );
    }
    ipc.channel_reply(helper, new, b"answer", &[], &mut b)
        .unwrap();
    assert_eq!(
        ipc.channel_reply(helper, new, b"again", &[], &mut b),
        Err(ChannelError::StaleToken)
    );

    // Both messages are received before the first call is cancelled.
    let (cancelled, _) = ipc
        .channel_call(client_ep, b"first", &[], 1000, &mut b)
        .unwrap();
    let first = ipc.channel_receive(server_ep, &mut b).unwrap().unwrap();
    ipc.channel_call(client_ep, b"second", &[], 1000, &mut b)
        .unwrap();
    let second = ipc.channel_receive(server_ep, &mut b).unwrap().unwrap();
    ipc.adopt_received_message(server, &first, &mut b).unwrap();
    ipc.cancel_call(cancelled, CancelKind::User).unwrap();
    assert_eq!(
        ipc.adopt_received_message(server, &second, &mut b),
        Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
    );
    let fenced = ipc.current_activation(server).unwrap().unwrap();
    ipc.cx_exit_finish(server, fenced).unwrap();
    ipc.adopt_received_message(server, &second, &mut b).unwrap();
    ipc.verify_invariants().unwrap();
}

/// `fos-gmu0o.7`: every lease and every forced revocation takes the next fence
/// number, so whatever the old holder still has is refused. A principal's slot
/// that is used again describes the new principal alone.
#[test]
fn fos_gmu0o_7_revoked_leases_and_reused_principals_leave_no_authority() {
    use fos_nucleus_region::cx::{CxError, CxManager, PrincipalKind};
    use fos_nucleus_region::mail_leases::{MailLeaseError, MailLeaseRuntime, MediationLevel};
    let mut b = AllocBudget::unlimited();
    let mut rt = MailLeaseRuntime::new(MediationLevel::CooperativeGate);
    rt.bind_path_alias(0xA, 10, &mut b).unwrap();
    rt.bind_path_alias(0xB, 11, &mut b).unwrap();
    let first = rt.acquire_lease(1, 1, 0xA, 0x1, 100, &mut b).unwrap();
    let other = rt.acquire_lease(1, 1, 0xB, 0x1, 100, &mut b).unwrap();
    assert_ne!(first.lease_id, other.lease_id);
    assert!(other.fence_token > first.fence_token);
    assert_eq!(rt.validate_mutation(1, 0xA, Some(first)), Ok(()));

    let fence = rt.force_revoke_lease(0xA).unwrap();
    assert_eq!(
        (fence.object_id, fence.revoked_lease_id),
        (10, first.lease_id)
    );
    assert!(fence.new_fence_floor > other.fence_token);
    assert_eq!(
        rt.validate_mutation(1, 0xA, Some(first)),
        Err(MailLeaseError::StaleLeaseToken)
    );
    assert_eq!(
        rt.force_revoke_lease(0xA),
        Err(MailLeaseError::StaleLeaseToken)
    );
    let next = rt.acquire_lease(2, 1, 0xA, 0x2, 100, &mut b).unwrap();
    assert!(next.fence_token > fence.new_fence_floor);
    assert_eq!(rt.validate_mutation(1, 0xA, Some(next)), Ok(()));
    assert!(matches!(
        rt.validate_mutation(1, 0xA, Some(first)),
        Err(MailLeaseError::LeaseHeld(_))
    ));
    // The other object's lease was never touched.
    assert_eq!(rt.validate_mutation(1, 0xB, Some(other)), Ok(()));
    rt.verify_invariants().unwrap();

    let mut mgr = CxManager::try_new(1);
    let agent = mgr
        .create_principal(PrincipalKind::Agent, 501, 0x1234, None, &mut b)
        .unwrap();
    mgr.retire_principal(agent).unwrap();
    let service = mgr
        .create_principal(PrincipalKind::Service, 601, 0x5678, None, &mut b)
        .unwrap();
    assert_eq!(
        (service.slot, service.generation),
        (agent.slot, agent.generation + 1)
    );
    assert_eq!(
        mgr.principal_metadata(service),
        Ok((PrincipalKind::Service, 0x5678))
    );
    assert_eq!(
        mgr.principal_metadata(agent),
        Err(CxError::StalePrincipalGeneration)
    );
}

/// `fos-gmu0o.7`: a fault inside core code marks the shared state as touched and
/// leaves no thread of the component inside it; a fault outside core code
/// retires the component and names the fault. The last free page can be held.
#[test]
fn fos_gmu0o_7_component_faults_leave_no_thread_in_core() {
    use fos_nucleus_region::containment::{
        ComponentFaultKind, ContainmentError, ContainmentRuntime,
    };
    let mut b = AllocBudget::unlimited();
    let mut rt = ContainmentRuntime::new(32);
    assert!(!rt.core_state_dirty());
    let mut component = |rt: &mut ContainmentRuntime, n: u64| {
        let id = rt
            .create_instance(n as usize, n as u16, n * 0x1000_0000, 8, 500, &mut b)
            .unwrap();
        rt.register_thread(n * 10, id, 0xA000, &mut b).unwrap();
        rt.register_thread(n * 10 + 1, id, 0xB000, &mut b).unwrap();
        id
    };
    let faulting = component(&mut rt, 1);
    let expiring = component(&mut rt, 2);
    let retired = component(&mut rt, 3);

    let mut b = AllocBudget::unlimited();
    rt.enter_core_mutation(10).unwrap();
    assert!(rt.core_state_dirty());
    assert_eq!(
        rt.inject_component_fault(faulting, 11, ComponentFaultKind::Panic, &mut b),
        Err(ContainmentError::CoreFaultEscalated)
    );
    assert_eq!(rt.thread(10).unwrap().core_depth, 0);
    assert!(!rt.core_state_dirty());

    rt.enter_core_mutation(20).unwrap();
    assert!(rt.core_state_dirty());
    assert_eq!(
        rt.expire_nested_handler_during_core(20, false, &mut b),
        Err(ContainmentError::CoreFaultEscalated)
    );
    assert_eq!(rt.thread(20).unwrap().core_depth, 0);
    assert!(!rt.core_state_dirty());

    // 32 pages, three components of 8: exactly 8 are free.
    assert_eq!(rt.current_free_frames(), 8);
    rt.acquire_hold(expiring, 1, 8, true, &mut b).unwrap();
    assert_eq!(rt.current_free_frames(), 0);
    assert_eq!(
        rt.acquire_hold(expiring, 2, 1, true, &mut b),
        Err(ContainmentError::OutOfMemory)
    );

    rt.inject_component_fault(retired, 30, ComponentFaultKind::WatchdogExpiry, &mut b)
        .unwrap();
    assert_eq!(
        rt.instance(retired).unwrap().fault_kind,
        Some(ComponentFaultKind::WatchdogExpiry)
    );
    assert_eq!(rt.current_free_frames(), 8);
    rt.verify_invariants().unwrap();
}

/// `fos-gmu0o.7`: a withdrawn grant starts nothing, not even for a caller who
/// guesses its next generation, and a spawn from a template keeps to its
/// deadline to the nanosecond.
#[test]
fn fos_gmu0o_7_withdrawn_grants_and_late_templates_start_no_process() {
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::gateway::Personality;
    use fos_nucleus_region::process::{
        ProcessError, ProcessManager, SpawnHandleEntry, SpawnParent, SpawnSpec,
    };
    let mut b = AllocBudget::unlimited();
    let label = LabelSet::new(1, 0xFF, 1, 1);
    let mut pm = ProcessManager::try_new(ROOT_REGION, &mut b).unwrap();
    let (grant_id, generation) = pm.register_grant(50, Rights::READ, label, &mut b).unwrap();
    let handle = |expected_gen| {
        [SpawnHandleEntry {
            target_slot: 0,
            grant_id,
            expected_gen,
            requested_rights: Rights::READ,
        }]
    };
    let current = handle(generation);
    let guessed = handle(generation + 1);
    let spec = SpawnSpec {
        executable_digest: 0x55,
        executable_sealed: true,
        depot_admitted: true,
        personality: Personality::Native,
        isolation_domain: 1,
        parent: SpawnParent::CallerRegion(ROOT_REGION),
        spawner_label: label,
        derived_cx_label: label,
        args_label: label,
        handles: &current,
        mappings: &[],
        deadline_ns: 100,
        cancelled: false,
    };
    let source = pm.process_spawn(&spec, &mut b).unwrap();
    let template = pm.template_create(source, true, &mut b).unwrap();
    pm.revoke_grant(grant_id).unwrap();
    let processes = pm.process_count();
    for handles in [&current, &guessed] {
        let spec = SpawnSpec {
            handles,
            ..spec.clone()
        };
        assert_eq!(
            pm.process_spawn(&spec, &mut b),
            Err(ProcessError::StaleGrant)
        );
        assert_eq!(
            pm.template_spawn(template, &spec, false, &mut b),
            Err(ProcessError::StaleGrant)
        );
    }

    pm.advance_clock(100);
    let bare = SpawnSpec {
        handles: &[],
        ..spec
    };
    assert_eq!(
        pm.template_spawn(template, &bare, false, &mut b),
        Err(ProcessError::SpawnTimedOut)
    );
    assert_eq!(pm.process_count(), processes);
    let in_time = SpawnSpec {
        deadline_ns: 101,
        ..bare
    };
    pm.template_spawn(template, &in_time, false, &mut b)
        .unwrap();
}

/// `fos-gmu0o.7`: only a change of a file's size ends the leases on its
/// attributes, and only a shorter file ends the mappings of its tail. Pages cut
/// off a file are free again at once.
#[test]
fn fos_gmu0o_7_same_size_keeps_leases_and_mappings_and_a_cut_frees_pages() {
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::page_cache::{PageCacheRuntime, VmoKind};
    use fos_nucleus_region::vfs::{NodeKind, VfsError, VfsRuntime};
    let mut b = AllocBudget::unlimited();
    let mut vfs = VfsRuntime::new();
    let root = vfs.mount_zone_root(1, 1, &mut b).unwrap();
    let file = vfs
        .create_entry(
            root,
            "data",
            2,
            NodeKind::File,
            None,
            0,
            0,
            0o644,
            0,
            &mut b,
        )
        .unwrap();
    let handle = vfs
        .open_node(
            1,
            1,
            file,
            Rights::READ.union(Rights::WRITE),
            0,
            None,
            &mut b,
        )
        .unwrap();
    vfs.write_file(handle, 0, b"abcdefgh").unwrap();
    let generation = vfs.mount(1).unwrap().mount_gen;
    let lease = vfs.grant_attribute_lease(file, generation, &mut b).unwrap();
    let map = vfs.map_tail(handle, 4, 2, &mut b).unwrap();
    vfs.write_file(handle, 4, b"EFGH").unwrap();
    vfs.truncate_file(handle, 8).unwrap();
    assert_eq!(vfs.read_leased_attr(lease).unwrap().cached_size, 8);
    let mut tail = [0; 2];
    assert_eq!(vfs.read_mapped_tail(map, &mut tail), Ok(2));
    assert_eq!(&tail, b"EF");
    vfs.truncate_file(handle, 7).unwrap();
    assert_eq!(vfs.read_leased_attr(lease), Err(VfsError::LeaseInvalidated));
    assert_eq!(
        vfs.read_mapped_tail(map, &mut tail),
        Err(VfsError::TruncatedTailInvalidated)
    );

    let mut pc = PageCacheRuntime::try_new(4, 1, &mut b).unwrap();
    pc.register_zone(1, 4, 4, &mut b).unwrap();
    let kind = VmoKind::PagerBacked {
        mount_id: 1,
        mount_gen: pc.register_mount(1, 4, &mut b).unwrap(),
        inode_id: 10,
    };
    let vmo = pc.create_vmo(kind, 10, 4, 1, 1, false, &mut b).unwrap();
    let writer = pc.open_handle(vmo, true, false, false, &mut b).unwrap();
    for page in 0..3 {
        pc.write_via_handle(writer, page, 0, b"page", &mut b)
            .unwrap();
    }
    assert_eq!(pc.free_frame_count(), 1);
    assert_eq!(pc.truncate_via_handle(writer, 1), Ok(0));
    assert_eq!(pc.free_frame_count(), 3);
    pc.verify_invariants().unwrap();
}

/// `fos-gmu0o.7`: a stopped queue records each attempt to use it, no two
/// submissions share a generation, a thread's block may end exactly at the
/// limit of user addresses, and the read-only agent template allows nothing
/// that lasts or leaves the zone.
#[test]
fn fos_gmu0o_7_stopped_queues_address_limit_and_read_only_zone() {
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::elf_loader::{
        ElfError, TargetIsa, TlsTemplate, TlsThreadRuntime, USER_VA_LIMIT,
    };
    use fos_nucleus_region::virtqueue_guard::{
        DmaDirection, GuardDescRequest, GuardError, MsixWindow, VIRTIO_F_VERSION_1,
        VirtioDeviceClass, VirtqueueGuard,
    };
    use fos_nucleus_region::zone::{ZoneTemplate, ZoneTemplateKind};
    let mut b = AllocBudget::unlimited();
    let msix = MsixWindow {
        table_pa: 0xFEB0_2000,
        table_len: 0x1000,
        pba_pa: 0xFEB0_3000,
        pba_len: 0x1000,
    };
    let mut guard = VirtqueueGuard::negotiate(
        VirtioDeviceClass::Block,
        false,
        VIRTIO_F_VERSION_1,
        true,
        false,
        msix,
        1,
    )
    .unwrap();
    let rights = Rights::READ.union(Rights::WRITE);
    for (handle, frame) in [(1, 0x100), (2, 0x101), (3, 0x102), (4, 0x200), (5, 0x201)] {
        guard
            .register_buffer(handle, frame, 4096, rights, false, false, &mut b)
            .unwrap();
    }
    guard.create_guarded_queue(0, 4, 1, 2, 3, &mut b).unwrap();
    let request = |buf_handle| {
        [GuardDescRequest {
            buf_handle,
            offset: 0,
            len: 64,
            direction: DmaDirection::DeviceWrite,
        }]
    };
    let (_, first) = guard.poll_submit_chain(0, &request(4), &mut b).unwrap();
    let (head, second) = guard.poll_submit_chain(0, &request(5), &mut b).unwrap();
    assert!(second > first);
    // Two submissions are open and the device claims three.
    assert_eq!(
        guard.reap_used_element(0, 3, u32::from(head), 64, None, &mut b),
        Err(GuardError::UsedIndexJump)
    );
    let recorded = guard.refusals().len();
    assert_eq!(
        guard.poll_submit_chain(0, &request(4), &mut b),
        Err(GuardError::QueueQuarantined)
    );
    assert_eq!(guard.refusals().len(), recorded + 1);
    let refusal = guard.refusals()[recorded];
    assert_eq!(
        (refusal.seq, refusal.error, refusal.detail),
        (recorded as u64 + 1, GuardError::QueueQuarantined, 0)
    );

    // 64 bytes of data, 64 for the control block and 64 behind it.
    let template = TlsTemplate {
        file_offset: 0,
        file_size: 0,
        mem_size: 64,
        align: 16,
    };
    let last = USER_VA_LIMIT - 192;
    for (base, fits) in [(last, true), (last + 16, false)] {
        let mut threads = TlsThreadRuntime::new(TargetIsa::X86_64, base);
        let block = threads.spawn_thread_tls(1, template, 0x5A, &mut b);
        if fits {
            assert_eq!(block.unwrap().thread_pointer, last + 64);
        } else {
            assert_eq!(block, Err(ElfError::InvalidTlsTemplate));
        }
    }

    let reader = ZoneTemplate::standard(ZoneTemplateKind::AgentReadonly, 1);
    assert_eq!(
        (
            reader.allow_zone_create,
            reader.allow_standing_grants,
            reader.allow_egress
        ),
        (false, false, false)
    );
}

/// `fos-gmu0o.7`: the audit log takes a payload of exactly the largest size,
/// gives a region its quota back for records lost with the power, drops the
/// nodes a truncation says it dropped, and refuses a checkpoint that could not
/// list every open intent.
#[test]
fn fos_gmu0o_7_audit_log_limits_hold_at_their_edges() {
    use fos_nucleus_region::witness::{
        CHECKPOINT_INTENT_CAP, DurabilityClass, MmrPeak, WITNESS_PAYLOAD_MAX, WitnessError,
        WitnessKind, WitnessStore, mmr_compute_frontier_and_root,
    };
    let mut b = AllocBudget::unlimited();
    let mut append = |ws: &mut WitnessStore, region, kind, payload: &[u8], flush| {
        ws.append_framed(
            42,
            42,
            1,
            region,
            0,
            DurabilityClass::Sync,
            kind,
            payload,
            flush,
            &mut b,
        )
    };
    let mut ws = WitnessStore::new(42, 32, 8);
    let largest = [0x5A; WITNESS_PAYLOAD_MAX];
    assert_eq!(
        append(&mut ws, 1, WitnessKind::Ordinary, &largest, true),
        Ok(1)
    );
    let larger = [0x5A; WITNESS_PAYLOAD_MAX + 1];
    assert_eq!(
        append(&mut ws, 1, WitnessKind::Ordinary, &larger, true),
        Err(WitnessError::InvalidConfig)
    );

    // Region 7 may keep two ordinary records. The second one is never flushed.
    let mut ws = WitnessStore::new(42, 32, 8);
    ws.register_region_quota(7, 2, &mut AllocBudget::unlimited())
        .unwrap();
    assert_eq!(append(&mut ws, 7, WitnessKind::Ordinary, b"1", true), Ok(1));
    ws.publish_commit_slot(true).unwrap();
    assert_eq!(
        append(&mut ws, 7, WitnessKind::Ordinary, b"2", false),
        Ok(2)
    );
    assert_eq!(
        append(&mut ws, 7, WitnessKind::Ordinary, b"3", false),
        Err(WitnessError::RegionBudgetExhausted)
    );
    assert_eq!(ws.recover_after_power_loss().unwrap().recovered_seq, 1);
    assert_eq!(append(&mut ws, 7, WitnessKind::Ordinary, b"2", true), Ok(2));

    // One open intent more than a checkpoint can list.
    let mut ws = WitnessStore::new(42, 32, 8);
    let cap = CHECKPOINT_INTENT_CAP as u64;
    for id in 1..=cap + 1 {
        let kind = WitnessKind::EffectIntent(id);
        assert_eq!(append(&mut ws, 1, kind, b"intent", true), Ok(id));
    }
    ws.publish_commit_slot(true).unwrap();
    assert_eq!(ws.rotate_checkpoint(cap, false), Ok(CHECKPOINT_INTENT_CAP));
    assert_eq!(
        ws.rotate_checkpoint(cap + 1, false),
        Err(WitnessError::CheckpointCapacityExceeded)
    );
    // There are two commitment slots.
    assert_eq!(
        ws.inject_damage_peer_slot_and_lose_tail(2),
        Err(WitnessError::InvalidConfig)
    );

    // A peak of height 64 would span more leaves than a count can hold.
    let peak = MmrPeak {
        height: 64,
        hash: [0; 32],
    };
    assert_eq!(
        mmr_compute_frontier_and_root(1, 1, &[peak]),
        Err(WitnessError::InvalidMmrHeight)
    );
}

/// A driver's doorbell keeps the last value, a vector is masked from the start and whenever it is
/// refused, and nothing of the time before a reset counts after it.
#[test]
fn fos_gmu0o_7_a_driver_starts_over_after_a_reset() {
    use fos_nucleus_region::drv_framework::{DriverFramework, DrvError};
    let mut alloc = AllocBudget::unlimited();
    let mut fw = DriverFramework::new();
    fw.discover_function(1, 1, 1, 1, true, 3, &mut alloc)
        .unwrap();
    assert!(!fw.function(1).unwrap().bus_mastering);
    let topology = fw.topology_gen();
    fw.admit_isolation_group(&[1], topology).unwrap();
    assert!(fw.function(1).unwrap().bus_mastering);

    fw.issue_register_grant(
        1,
        0xFEB0_0000,
        0x4000,
        0,
        0x1000,
        0x2000,
        4,
        4096,
        &mut alloc,
    )
    .unwrap();
    for value in [7, 9] {
        fw.mediated_mmio_write(1, 0x2000, 4, value).unwrap();
    }
    let grant = fw.register_grant(1).unwrap();
    let doorbell = (grant.mediated_doorbell_writes, grant.last_doorbell_value);
    assert_eq!(doorbell, (2, 9));

    fw.bind_irq(5, 1, &mut alloc).unwrap();
    assert!(fw.irq(5).unwrap().masked);
    assert_eq!(fw.deliver_irq_edge(5, true), Ok(1));
    assert!(fw.irq(5).unwrap().port_overflow_pending);
    fw.crash_and_quarantine(1, &mut alloc).unwrap();
    // Something unmasks the vector of a stopped driver. Its next request masks it again.
    fw.interrupt_arm_unconditional_mutant(5).unwrap();
    assert!(!fw.irq(5).unwrap().masked);
    assert_eq!(fw.interrupt_arm(5, 1), Err(DrvError::RetirementNotProven));
    assert!(fw.irq(5).unwrap().masked);

    fw.trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc)
        .unwrap();
    assert_eq!(fw.interrupt_arm(5, 0), Ok(()));
    fw.on_topology_change();
    let device = fw.function(1).unwrap();
    assert!(!device.bus_mastering);
    assert_eq!(device.domain_id, None);
}

/// What a private read did to the graph is in the node, in the report and in the log, and a
/// receipt releases what it says it releases, once.
#[test]
fn fos_gmu0o_7_a_private_read_and_a_release_leave_their_marks() {
    use fos_nucleus_region::labels::{
        CAT_PUBLIC, CAT_SECRET_CRED, Clearance, EndorsementReceipt, InfoLabel, Integrity,
        LabelError, LabelPolicyEngine, SinkPolicy, TAINT_NONE, TAINT_PII,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut eng = LabelPolicyEngine::new(3);
    let public = InfoLabel::new(CAT_PUBLIC, Integrity::Operator, TAINT_NONE);
    for (node, max_conf, allowed_taint) in
        [(1, CAT_SECRET_CRED, TAINT_PII), (2, CAT_PUBLIC, TAINT_NONE)]
    {
        let clearance = Clearance {
            max_conf,
            min_integrity: Integrity::Untrusted,
            allowed_taint,
        };
        eng.add_node(node, public, clearance, &mut alloc).unwrap();
    }
    let edge = eng.add_edge(1, 2, false, &mut alloc).unwrap();
    let before = eng.node(1).unwrap().transition_epoch;
    let records = eng.audit_log().len();

    let read = InfoLabel::new(CAT_SECRET_CRED, Integrity::Operator, TAINT_NONE);
    let report = eng.private_read_and_propagate(1, read, &mut alloc).unwrap();
    assert_eq!((report.nodes_raised, report.edges_cut), (1, 1));
    assert!(!eng.edge(edge).unwrap().active);
    let node = eng.node(1).unwrap();
    assert_eq!(node.effective_label.conf, CAT_SECRET_CRED);
    assert_eq!(node.transition_epoch, before + 1);
    assert_eq!(eng.audit_log().len(), records + 1);
    let last = eng.audit_log().last().unwrap();
    assert_eq!((last.node_id, last.sink_id), (1, 0));
    assert_eq!((last.allowed, last.error), (true, None));
    assert_eq!(last.edges_revoked, 1);

    let sink = SinkPolicy {
        sink_id: 1,
        max_conf: CAT_PUBLIC,
        min_integrity: Integrity::Untrusted,
        forbidden_taint: TAINT_NONE,
        allows_endorsement: true,
    };
    eng.add_sink(sink, &mut alloc).unwrap();
    let receipt = EndorsementReceipt {
        receipt_id: 1,
        sink_id: 1,
        artifact_digest: 42,
        policy_revision: 3,
        clears_taint: TAINT_NONE,
        endorses_to_integrity: Integrity::Untrusted,
        releases_conf: CAT_SECRET_CRED,
        remaining_uses: 1,
    };
    eng.issue_endorsement(receipt, &mut alloc).unwrap();
    for (receipt, want) in [
        (None, Err(LabelError::SinkDeniedConfidentiality)),
        (Some(1), Ok(())),
        (Some(1), Err(LabelError::EndorsementBudgetExhausted)),
    ] {
        assert_eq!(eng.evaluate_sink(1, 1, 42, receipt, &mut alloc), want);
    }
    assert_eq!(eng.sink_outputs_emitted(), 1);
    eng.verify_invariants().unwrap();
}

/// The history of a shared address space holds what happened, in order, and no more.
#[test]
fn fos_gmu0o_7_the_label_history_is_what_happened() {
    use fos_nucleus_region::label_flow::{
        ConfidentialityLevel::{Private, Public},
        FlowHistoryEvent, LabelFlowKernel,
    };
    let mut k = LabelFlowKernel::new();
    // Nothing is raised by starting at the bottom.
    k.create_address_space(1, Public);
    assert_eq!(k.history(), []);
    k.attach_thread(10, 1).unwrap();
    for id in [7, 8] {
        k.queue_output(id, 10, Public, Public, false, 48).unwrap();
    }
    assert_eq!(k.dispatch_output(7, true), Ok(48));
    k.deliver_read(10, Private, 16).unwrap();
    k.dispatch_output(8, false).unwrap_err();
    assert_eq!(k.exit_thread(10), Ok(Private));

    let queued = |seq, output_id| FlowHistoryEvent::QueueOutput {
        seq,
        output_id,
        as_id: 1,
        captured_label: Public,
        sink_ceiling: Public,
    };
    let dispatched = |seq, output_id, admitted, effective_label| FlowHistoryEvent::DispatchOutput {
        seq,
        output_id,
        admitted,
        effective_label,
    };
    let want = [
        queued(1, 7),
        queued(2, 8),
        dispatched(3, 7, true, Public),
        FlowHistoryEvent::RaiseFloor {
            seq: 4,
            as_id: 1,
            new_floor: Private,
        },
        FlowHistoryEvent::DeliverPrivateRead {
            seq: 5,
            thread_id: 10,
            as_id: 1,
            data_label: Private,
        },
        dispatched(6, 8, false, Private),
        FlowHistoryEvent::ThreadExit {
            seq: 7,
            thread_id: 10,
            as_id: 1,
            retained_floor: Private,
        },
    ];
    assert_eq!(k.history(), want);
    k.verify_serialized_history().unwrap();
}

/// A view that skipped nothing is complete, a write that was answered is in the local copy, a
/// file ends with its last page, and an escrow can be drawn to its last unit.
#[test]
fn fos_gmu0o_7_views_files_and_escrows_end_where_they_end() {
    use fos_nucleus_region::CancelKind;
    use fos_nucleus_region::atlas::{
        AtlasError, AtlasLogRecord, AtlasRecordKind, AtlasReplica, AtlasTransactor,
        SUPPORTED_SCHEMA_VERSION,
    };
    use fos_nucleus_region::bootfs::{
        BOOTFS_PAGE_SIZE, BootfsArchive, BootfsError, BootfsInput, MODE_READ, build_bootfs,
    };
    use fos_nucleus_region::finalizer::{FinalizerError, FinalizerRuntime, PerCpuEscrow};
    let mut alloc = AllocBudget::unlimited();

    let mut view = AtlasReplica::new();
    let row = AtlasLogRecord {
        seq: 1,
        schema_ver: SUPPORTED_SCHEMA_VERSION,
        kind: AtlasRecordKind::RowUpsert,
        optional_hint: false,
        row_id: 1,
        zone_id: 1,
        principal_id: 1,
        label_level: 1,
        join_key: 1,
        value: 100,
        poison_predicate: false,
    };
    assert_eq!(view.apply_batch_with_cut(&[row], None, &mut alloc), Ok(1));
    assert_eq!((view.meta_skips(), view.is_incomplete()), (0, false));

    let mut store = AtlasTransactor::new(1);
    let written = store.submit_conditional_batch(1, 500, 0xCAFE, 1, 11, 22, false, &mut alloc);
    assert_eq!(written, Ok(2));
    assert_eq!(store.local_get(11), Some(22));
    let lost = store.submit_conditional_batch(1, 501, 0xCAFF, 2, 11, 33, true, &mut alloc);
    assert_eq!(lost, Err(AtlasError::SyncReplyLost));
    assert_eq!(store.local_get(11), Some(22));

    let body = [0x33; BOOTFS_PAGE_SIZE + 17];
    let input = BootfsInput {
        path: "/sbin/test",
        mode: MODE_READ,
        body: &body,
    };
    let built = build_bootfs(&[input], &mut alloc).unwrap();
    let root = Some(built.root_digest);
    let mut archive = BootfsArchive::mount(built.image.as_slice(), root, &mut alloc).unwrap();
    let file = archive.open_sealed("/sbin/test", &mut alloc).unwrap();
    assert_eq!(file.page_count, 2);
    assert_eq!(
        archive.verify_and_fault_page(&file, 2, &[0; BOOTFS_PAGE_SIZE], &mut alloc),
        Err(BootfsError::PageOutOfRange)
    );

    let mut escrow = PerCpuEscrow::new(2, 100).unwrap();
    assert_eq!(escrow.draw(0, 100), Ok(()));
    assert_eq!(escrow.draw(1, 1), Err(FinalizerError::InsufficientEscrow));
    escrow.verify_conservation().unwrap();

    // A region keeps the most severe reason it was cancelled for.
    let mut closing = FinalizerRuntime::new();
    let region = closing.create_region(100, 10, &mut alloc).unwrap();
    for (kind, kept) in [
        (CancelKind::User, CancelKind::User),
        (CancelKind::Shutdown, CancelKind::Shutdown),
        (CancelKind::Timeout, CancelKind::Shutdown),
    ] {
        closing.cancel_region(region, kind).unwrap();
        assert_eq!(closing.region(region).unwrap().cancel_kind, Some(kept));
    }
}

/// A new manifest drops the planned order until it is planned again, a started
/// service records one instance at most, and a drained audit line is not
/// drained again.
#[test]
fn fos_gmu0o_7_init_replans_after_a_new_manifest_counts_instances_and_drains_once() {
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::init_supervisor::{InitSupervisor, RestartPolicy, ServiceManifest};
    let mut alloc = AllocBudget::unlimited();
    let manifest = |id: u64, requires: &[u64]| {
        ServiceManifest::new(
            id,
            b"svc",
            Rights::READ.bits(),
            requires,
            &[],
            RestartPolicy::Permanent,
            0,
            1000,
            1,
            10,
            false,
            false,
        )
        .unwrap()
    };
    let mut sup = InitSupervisor::new(Rights::READ.bits(), 1, None, 8, 8);
    sup.register_manifest(manifest(1, &[]), &mut alloc).unwrap();
    assert_eq!(sup.validate_and_plan_boot_order(&mut alloc), Ok(1));
    assert_eq!(sup.topo_order(), [1]);
    sup.register_manifest(manifest(2, &[1]), &mut alloc)
        .unwrap();
    assert!(sup.topo_order().is_empty(), "a new manifest drops the plan");
    assert_eq!(sup.validate_and_plan_boot_order(&mut alloc), Ok(2));
    assert_eq!(sup.topo_order(), [1, 2]);

    sup.start_service(1, 10, &mut alloc).unwrap();
    let slot = sup.service_slot(1).unwrap();
    assert_eq!(
        (slot.active_instances, slot.max_concurrent_instances),
        (1, 1)
    );

    let first = sup.drain_to_serial_sink();
    assert!(first >= 1, "the start left an audit line");
    assert_eq!(
        sup.drain_to_serial_sink(),
        0,
        "a drained line stays drained"
    );
    assert_eq!(sup.situation_slice().drained_serial_lines, first as u64);
}
