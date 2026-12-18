//! FRM.18 G0 (`fos-xvq`): the shared structures of `fos-frame-sync` under
//! `fos-lab` schedules. Every declared yield point in the real code becomes a
//! lab scheduling point, so the lab picks the interleaving. Each recorded
//! history must linearize against a sequential model (Wing and Gong search)
//! over a fixed seed campaign, and no reader pinned before a retire may see the
//! node reclaimed or reused. Memory-ordering defects are out of scope here: the
//! lab runs one CPU at a time, so Miri and GenMC judge those (`fos-lmq`, `fos-3s1`).
#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fos_frame_sync::{
    AllocBudget, EpochDomain, MpscInbox, PubCell, ReclaimQueue, SyncError, YieldHook,
};
use fos_lab::cpu::{self, Cpu, Stop};

const SEEDS: u64 = 256;
const MAX_TURNS: usize = 512;
/// A campaign that explores fewer distinct schedules than this is too narrow to count.
const MIN_SCHEDULES: usize = 32;

/// The lab CPU behind every yield point of the structure under test.
struct LabYield<'a> {
    cpu: RefCell<&'a mut Cpu>,
    stop: Cell<Option<Stop>>,
}

impl<'a> LabYield<'a> {
    fn new(cpu: &'a mut Cpu) -> Self {
        Self {
            cpu: RefCell::new(cpu),
            stop: Cell::new(None),
        }
    }

    fn id(&self) -> usize {
        self.cpu.borrow().id()
    }

    fn finish(&self) -> Result<(), Stop> {
        self.stop.get().map_or(Ok(()), Err)
    }
}

impl YieldHook for LabYield<'_> {
    fn yield_at(&self, _point: &'static str) {
        if self.stop.get().is_none()
            && let Err(stop) = self.cpu.borrow_mut().yield_now()
        {
            self.stop.set(Some(stop));
        }
    }
}

/// One completed operation, stamped when it was invoked and when it returned.
#[derive(Clone, Copy, Debug)]
struct Op<C, R> {
    call: C,
    ret: R,
    start: usize,
    end: usize,
}

struct History<C, R> {
    clock: AtomicUsize,
    ops: Mutex<Vec<Op<C, R>>>,
}

impl<C: Copy, R: Copy> History<C, R> {
    fn new() -> Self {
        Self {
            clock: AtomicUsize::new(0),
            ops: Mutex::new(Vec::new()),
        }
    }

    fn now(&self) -> usize {
        self.clock.fetch_add(1, Ordering::SeqCst)
    }

    /// Only one lab CPU runs at a time, so the stamps order invocations and
    /// responses in real time.
    fn record(&self, call: C, run: impl FnOnce() -> R) -> R {
        let start = self.now();
        let ret = run();
        let end = self.now();
        self.ops.lock().expect("history").push(Op {
            call,
            ret,
            start,
            end,
        });
        ret
    }

    fn take(&self) -> Vec<Op<C, R>> {
        std::mem::take(&mut *self.ops.lock().expect("history"))
    }
}

/// Wing and Gong: some order of the operations, consistent with real time,
/// replays every result on the sequential model. `step` applies one call and
/// says whether the model admits the observed result.
fn linearizable<S: Clone, C: Copy, R: Copy>(
    state: &S,
    ops: &[Op<C, R>],
    remaining: u64,
    step: &impl Fn(&mut S, C, R) -> bool,
) -> bool {
    if remaining == 0 {
        return true;
    }
    let live = |i: usize| remaining & (1 << i) != 0;
    (0..ops.len()).filter(|&i| live(i)).any(|i| {
        let minimal = (0..ops.len()).all(|j| !live(j) || ops[j].end > ops[i].start);
        let mut next = state.clone();
        minimal
            && step(&mut next, ops[i].call, ops[i].ret)
            && linearizable(&next, ops, remaining & !(1 << i), step)
    })
}

fn linearizes<S: Clone, C: Copy, R: Copy>(
    init: &S,
    ops: &[Op<C, R>],
    step: impl Fn(&mut S, C, R) -> bool,
) -> bool {
    assert!(ops.len() < 64, "history too long");
    linearizable(init, ops, (1u64 << ops.len()) - 1, &step)
}

/// Runs the campaign and returns the number of distinct schedules it explored.
fn campaign(
    name: &str,
    cpus: usize,
    mut run_seed: impl FnMut(u64) -> Result<Vec<cpu::Turn>, Stop>,
) -> usize {
    let mut schedules = BTreeSet::new();
    for seed in 0..SEEDS {
        let turns = run_seed(seed).unwrap_or_else(|stop| panic!("{name} seed {seed}: {stop:?}"));
        assert!(turns.iter().all(|t| t.cpu < cpus));
        schedules.insert(turns.iter().map(|t| t.cpu).collect::<Vec<_>>());
    }
    assert!(
        schedules.len() >= MIN_SCHEDULES,
        "{name}: only {} distinct schedules over {SEEDS} seeds",
        schedules.len()
    );
    schedules.len()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum CellCall {
    Publish(u64, u64),
    Consume,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum CellRet {
    Published(Result<(), SyncError>),
    Consumed(Option<(u64, u64)>),
}

/// Two publishers race for one `PubCell` while two readers poll it. A loser
/// reports `AlreadyPublished` only once the value is visible, so no later read
/// can find the cell empty; `PublishInProgress` leaves the cell unpublished and
/// must overlap the winning publish.
#[test]
fn fos_xvq_pubcell_histories_linearize_under_lab_schedules() {
    let in_progress = AtomicUsize::new(0);
    let explored = campaign("PubCell", 4, |seed| {
        let cell = PubCell::new();
        let history = History::new();
        let turns = cpu::explore(4, seed, MAX_TURNS, |cpu| {
            let hook = LabYield::new(cpu);
            match hook.id() {
                id @ (0 | 1) => {
                    let pair = (11 + 10 * id as u64, 12 + 10 * id as u64);
                    history.record(CellCall::Publish(pair.0, pair.1), || {
                        CellRet::Published(cell.publish(pair.0, pair.1, &hook))
                    });
                }
                _ => {
                    for _ in 0..3 {
                        history.record(CellCall::Consume, || {
                            CellRet::Consumed(cell.try_consume(&hook))
                        });
                        hook.yield_at("reader_between_polls");
                    }
                }
            }
            hook.finish()
        })?;
        let ops = history.take();
        let ok = linearizes(&None, &ops, |state, call, ret| match (call, ret) {
            (CellCall::Publish(payload, tag), CellRet::Published(Ok(()))) if state.is_none() => {
                *state = Some((payload, tag));
                true
            }
            (CellCall::Publish(..), CellRet::Published(Err(SyncError::AlreadyPublished))) => {
                state.is_some()
            }
            (CellCall::Publish(..), CellRet::Published(Err(SyncError::PublishInProgress))) => {
                state.is_none()
            }
            (CellCall::Consume, CellRet::Consumed(seen)) => seen == *state,
            _ => false,
        });
        assert!(
            ok,
            "PubCell seed {seed}: history does not linearize: {ops:?}"
        );
        let winner = ops
            .iter()
            .find(|op| op.ret == CellRet::Published(Ok(())))
            .expect("one publisher wins");
        for op in &ops {
            if op.ret == CellRet::Published(Err(SyncError::PublishInProgress)) {
                assert!(
                    op.start < winner.end && winner.start < op.end,
                    "PubCell seed {seed}: in-progress refusal outside the winner: {ops:?}"
                );
                in_progress.fetch_add(1, Ordering::SeqCst);
            }
        }
        Ok(turns)
    });
    let in_progress = in_progress.load(Ordering::SeqCst);
    // Some schedule must catch the winner between its claim and its release.
    assert!(
        in_progress > 0,
        "no schedule reached a claimed, unreleased cell"
    );
    eprintln!(
        "fos-xvq PubCell: {SEEDS} seeds, {explored} distinct schedules, \
         all linearizable, {in_progress} in-progress refusals"
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum InboxCall {
    Post(u64),
    Pop,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum InboxRet {
    Posted(Result<usize, SyncError>),
    Popped(Option<u64>),
}

const INBOX_CAPACITY: usize = 2;

/// The inbox's own contract, which strict FIFO linearizability is not: a post
/// takes the next ring position when it claims, and the single consumer pops
/// positions in order, stopping at a claimed position until its producer commits.
fn claim_order_fifo(seed: u64, ops: &[Op<InboxCall, InboxRet>]) {
    let posted: Vec<_> = ops
        .iter()
        .filter_map(|op| match (op.call, op.ret) {
            (InboxCall::Post(ticket), InboxRet::Posted(Ok(pos))) => Some((pos, ticket, op)),
            (InboxCall::Post(_), InboxRet::Posted(Err(SyncError::InboxFull))) => None,
            (InboxCall::Post(_), InboxRet::Posted(Err(e))) => panic!("seed {seed}: post {e:?}"),
            _ => None,
        })
        .collect();
    let mut by_pos = posted.clone();
    by_pos.sort_by_key(|(pos, ..)| *pos);
    assert!(
        by_pos.iter().enumerate().all(|(i, (pos, ..))| *pos == i),
        "seed {seed}: posts did not claim positions 0..n once each: {ops:?}"
    );
    let mut pops: Vec<_> = ops.iter().filter(|op| op.call == InboxCall::Pop).collect();
    pops.sort_by_key(|op| op.start);
    let mut head = 0;
    for pop in &pops {
        match pop.ret {
            InboxRet::Popped(Some(ticket)) => {
                let (pos, posted_ticket, post) = by_pos.get(head).copied().unwrap_or_else(|| {
                    panic!("seed {seed}: popped {ticket:#x} past every claim: {ops:?}")
                });
                assert!(
                    ticket == posted_ticket && pos == head && post.start < pop.end,
                    "seed {seed}: pop at head {head} returned {ticket:#x}: {ops:?}"
                );
                head += 1;
            }
            InboxRet::Popped(None) => assert!(
                by_pos
                    .get(head)
                    .is_none_or(|(_, _, post)| post.end > pop.start),
                "seed {seed}: empty pop while head {head} was committed: {ops:?}"
            ),
            InboxRet::Posted(_) => unreachable!(),
        }
    }
    for op in ops {
        if op.ret == InboxRet::Posted(Err(SyncError::InboxFull)) {
            // At most the claims begun by the end, less the pops finished before the start.
            let claims = posted.iter().filter(|(_, _, p)| p.start < op.end).count();
            let freed = pops
                .iter()
                .filter(|p| p.end < op.start && p.ret != InboxRet::Popped(None))
                .count();
            assert!(
                claims - freed.min(claims) >= INBOX_CAPACITY,
                "seed {seed}: full with at most {} occupied: {ops:?}",
                claims - freed.min(claims)
            );
        }
    }
}

/// Some empty pop met a head position that a producer had claimed but not yet
/// committed: the claim counts toward capacity yet the consumer cannot see it.
fn empty_pop_met_pending_head(ops: &[Op<InboxCall, InboxRet>]) -> bool {
    let mut pops: Vec<_> = ops.iter().filter(|op| op.call == InboxCall::Pop).collect();
    pops.sort_by_key(|op| op.start);
    let mut head = 0;
    pops.iter().any(|pop| {
        if pop.ret != InboxRet::Popped(None) {
            head += 1;
            return false;
        }
        ops.iter()
            .any(|op| op.ret == InboxRet::Posted(Ok(head)) && op.end > pop.start)
    })
}

/// Two producers fill a two-slot `MpscInbox` past capacity while one consumer
/// drains it. Every history meets the claim-order contract. Strict FIFO
/// linearizability fails only where an empty pop met a claimed, uncommitted
/// head, and the campaign must reach that window.
#[test]
fn fos_xvq_mpsc_inbox_histories_meet_claim_order_fifo_under_lab_schedules() {
    let mut strict_misses = 0;
    let explored = campaign("MpscInbox", 3, |seed| {
        let inbox = MpscInbox::try_new(INBOX_CAPACITY).expect("inbox");
        let history = History::new();
        let turns = cpu::explore(3, seed, MAX_TURNS, |cpu| {
            let hook = LabYield::new(cpu);
            match hook.id() {
                id @ (0 | 1) => {
                    for n in 0..3 {
                        let ticket = (id as u64) << 8 | n;
                        history.record(InboxCall::Post(ticket), || {
                            InboxRet::Posted(inbox.post(ticket, &hook))
                        });
                    }
                }
                _ => {
                    for _ in 0..5 {
                        history.record(InboxCall::Pop, || InboxRet::Popped(inbox.pop(&hook)));
                        hook.yield_at("consumer_between_pops");
                    }
                }
            }
            hook.finish()
        })?;
        let ops = history.take();
        claim_order_fifo(seed, &ops);
        // The sequential model the inbox meets: a bounded FIFO that a post
        // enters at its claim, whose pop may report empty. The claim-order
        // check above bounds when such an empty pop is allowed.
        let weak = linearizes(&VecDeque::new(), &ops, |queue, call, ret| {
            match (call, ret) {
                (InboxCall::Post(ticket), InboxRet::Posted(Ok(_)))
                    if queue.len() < INBOX_CAPACITY =>
                {
                    queue.push_back(ticket);
                    true
                }
                (InboxCall::Post(_), InboxRet::Posted(Err(SyncError::InboxFull))) => {
                    queue.len() == INBOX_CAPACITY
                }
                (InboxCall::Pop, InboxRet::Popped(Some(ticket))) => {
                    queue.pop_front() == Some(ticket)
                }
                (InboxCall::Pop, InboxRet::Popped(None)) => true,
                _ => false,
            }
        });
        assert!(
            weak,
            "seed {seed}: not linearizable to a FIFO with a may-be-empty pop: {ops:?}"
        );
        let strict = linearizes(&VecDeque::new(), &ops, |queue, call, ret| {
            match (call, ret) {
                (InboxCall::Post(ticket), InboxRet::Posted(Ok(_)))
                    if queue.len() < INBOX_CAPACITY =>
                {
                    queue.push_back(ticket);
                    true
                }
                (InboxCall::Post(_), InboxRet::Posted(Err(SyncError::InboxFull))) => {
                    queue.len() == INBOX_CAPACITY
                }
                (InboxCall::Pop, InboxRet::Popped(seen)) => queue.pop_front() == seen,
                _ => false,
            }
        });
        assert!(
            strict || empty_pop_met_pending_head(&ops),
            "seed {seed}: strict FIFO missed without a pending head: {ops:?}"
        );
        strict_misses += usize::from(!strict);
        Ok(turns)
    });
    assert!(
        strict_misses > 0,
        "no schedule preempted a producer between its claim and its commit"
    );
    eprintln!(
        "fos-xvq MpscInbox: {SEEDS} seeds, {explored} distinct schedules, \
         claim-order FIFO and may-be-empty FIFO linearizable in all, \
         strict FIFO missed in {strict_misses}"
    );
}

/// Reclamation oracle: two readers pin and read slot 0 twice while a writer
/// retires it and keeps trying to reclaim and reuse it. A reader whose pin
/// completed before the retire began must read the original payload every
/// time; any reader that gets a payload for the old token gets the original;
/// and the node is reused at most once, only after reclamation.
#[test]
fn fos_xvq_epoch_readers_never_observe_a_reclaimed_node_under_lab_schedules() {
    const ORIGINAL: u64 = 0xCAFE_0001;
    const REUSED: u64 = 0xCAFE_0002;
    let reuses = AtomicUsize::new(0);
    let explored = campaign("EpochDomain", 3, |seed| {
        let domain = EpochDomain::try_new(2, 1).expect("domain");
        let token = domain
            .publish_slot(0, ORIGINAL, &fos_frame_sync::NoopYield)
            .expect("publish");
        let clock = AtomicUsize::new(0);
        let retire_start = AtomicUsize::new(usize::MAX);
        let reads = Mutex::new(Vec::new());
        let turns = cpu::explore(3, seed, MAX_TURNS, |cpu| {
            let hook = LabYield::new(cpu);
            match hook.id() {
                reader @ (0 | 1) => {
                    let guard = domain.pin(reader, &hook).expect("pin");
                    let pinned = clock.fetch_add(1, Ordering::SeqCst);
                    for _ in 0..2 {
                        let read = guard.read_slot(0, token);
                        reads.lock().expect("reads").push((pinned, read));
                        hook.yield_at("reader_between_reads");
                    }
                    drop(guard);
                }
                _ => {
                    let mut rq = ReclaimQueue::new();
                    let mut budget = AllocBudget::unlimited();
                    retire_start.store(clock.fetch_add(1, Ordering::SeqCst), Ordering::SeqCst);
                    rq.retire(&domain, 0, token, &mut budget, &hook)
                        .expect("retire");
                    let mut reused = false;
                    for _ in 0..6 {
                        let freed = rq.try_reclaim(&domain, &hook);
                        let reuse = domain.publish_slot(0, REUSED, &hook);
                        assert!(
                            reuse.is_err() || (freed == 1 && !reused),
                            "seed {seed}: reuse {reuse:?} without a fresh reclaim"
                        );
                        reused |= reuse.is_ok();
                        hook.yield_at("writer_between_attempts");
                    }
                    if reused {
                        reuses.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            hook.finish()
        })?;
        let retired_at = retire_start.load(Ordering::SeqCst);
        for (pinned, read) in reads.into_inner().expect("reads") {
            if pinned < retired_at {
                assert_eq!(
                    read,
                    Ok(ORIGINAL),
                    "seed {seed}: pre-retire reader saw {read:?}"
                );
            } else {
                assert!(
                    matches!(
                        read,
                        Ok(ORIGINAL)
                            | Err(SyncError::UseAfterReclaim { .. })
                            | Err(SyncError::StaleGeneration { .. })
                    ),
                    "seed {seed}: post-retire reader saw {read:?}"
                );
            }
        }
        Ok(turns)
    });
    let reuses = reuses.load(Ordering::SeqCst);
    // The campaign must reach reuse in some schedules, or the oracle checked nothing.
    assert!(
        reuses > 0 && reuses < SEEDS as usize,
        "reuse in {reuses} of {SEEDS} schedules"
    );
    eprintln!(
        "fos-xvq EpochDomain: {SEEDS} seeds, {explored} distinct schedules, reuse in {reuses}"
    );
}
