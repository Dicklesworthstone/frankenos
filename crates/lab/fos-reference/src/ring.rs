//! What a ring makes of its entries (`NUC.08`, `fos-9qmnm`, `docs/spec/rings.md`).
//!
//! An operation is known by the position of its entry. There are no indexes, no places and no
//! locks, and nothing here comes from Nucleus. Each function happens at once. The queue of the
//! owner is part of the model, so the owner cannot write a wrong index here.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

use crate::CancelKind;

/// No unit is wider than this.
pub const REF_WIDEST: usize = 32;
/// No ring has more pools than this.
pub const REF_POOLS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefName {
    pub generation: u64,
    pub position: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefKind {
    Nop,
    Cancel(RefName),
    AddCredits(RefName, u32),
    LinkTimeout,
    /// Whatever has a source.
    Work,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefEntry {
    pub kind: RefKind,
    pub link: bool,
    pub pair: bool,
    pub multishot: bool,
    /// The pool from which each event takes a buffer.
    pub pool: Option<usize>,
    pub credits: u32,
    pub user_data: u64,
}

impl RefEntry {
    pub const fn new(kind: RefKind, user_data: u64) -> Self {
        Self {
            kind,
            link: false,
            pair: false,
            multishot: false,
            pool: None,
            credits: 0,
            user_data,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefCode {
    InvalidArgument,
    OutOfRange,
    Unsupported,
    NotFound,
    BadState,
    Busy,
    StaleToken,
    LimitExceeded,
    TimedOut,
    /// A code of whoever checks a unit, or of a source.
    Other(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefEnd {
    Ok,
    Err(RefCode),
    Cancelled(CancelKind),
    Panicked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefBuffer {
    pub pool: usize,
    pub index: usize,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefRecord {
    pub position: u64,
    pub user_data: u64,
    pub end: RefEnd,
    pub result: u64,
    pub more: bool,
    pub buffer: Option<RefBuffer>,
}

/// What `take` has found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefTaken {
    Empty,
    /// The next unit has so many members, and the caller wanted fewer.
    Wide(usize),
    /// There is no room for the next unit, which has so many members.
    Full(usize),
    /// So many entries were taken, and nobody has to check them.
    Done {
        members: usize,
        accepted: usize,
    },
    /// These members wait for `accept`.
    Unit {
        first: u64,
        members: usize,
    },
}

/// What is left to do outside the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefTask {
    Start(u64),
    Stop(u64),
    /// `tell` if its source does not know it yet.
    Over {
        position: u64,
        tell: bool,
    },
    Go(u64, Option<RefBuffer>),
    /// There is room for the unit that the poller could not take.
    WakePoller,
    /// The owner.
    Wake,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefBegun {
    Go(Option<RefBuffer>),
    /// The operation is in line, and `Go` comes later.
    Later,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefWait {
    Enough,
    Sleep,
    /// Nothing that was accepted can give so many records.
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Checked,
    Linked,
    Arming,
    Due,
    Acting,
    Resting,
    Holding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    End(RefEnd),
    /// The timer of the pair has fired.
    Timer,
    /// The one before it in the chain has not ended with `Ok`.
    Cut,
}

#[derive(Clone, Copy, Debug)]
struct Op {
    entry: RefEntry,
    stage: Stage,
    refusal: Option<RefCode>,
    decision: Option<Decision>,
    credits: u32,
    /// Of the event that the source takes now.
    keeps_room: bool,
    buffer: Option<RefBuffer>,
    /// The timer of the pair, while it has no last record.
    timer: Option<u64>,
    /// For a timer, its operation, while that has no last record.
    paired: Option<u64>,
    /// For a timer: it has fired, and its operation is not settled yet.
    fired: bool,
    next: Option<u64>,
    /// The source has the operation and does not know of its end.
    at_source: bool,
    /// There was an event and no credit for it.
    lacks_credit: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holder {
    Pool,
    Source,
    Owner,
}

#[derive(Clone, Copy, Debug)]
struct Buffer {
    generation: u64,
    holder: Holder,
}

#[derive(Clone, Debug)]
struct Pool {
    buffers: Vec<Buffer>,
    /// The one that has been free for the longest time is the first.
    free: VecDeque<usize>,
}

impl Pool {
    fn free(&mut self, index: usize) {
        self.buffers[index].holder = Holder::Pool;
        self.free.push_back(index);
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Cell {
    cancelled: bool,
    credits: u32,
}

/// The first unit in the queue.
#[derive(Clone, Copy, Debug)]
struct Unit {
    members: usize,
    is_well_formed: bool,
}

#[derive(Clone, Debug)]
pub struct RefRing {
    generation: u64,
    entries: usize,
    records: usize,
    multishots: bool,
    /// Written by the owner and not taken yet.
    queue: VecDeque<RefEntry>,
    /// The position of the first of them.
    head: u64,
    cells: BTreeMap<u64, Cell>,
    live: BTreeMap<u64, Op>,
    taking: Vec<u64>,
    unread: VecDeque<RefRecord>,
    tasks: VecDeque<RefTask>,
    line: VecDeque<u64>,
    pools: Vec<Pool>,
    waits_for: Option<usize>,
    owes_wake: bool,
    closed: Option<CancelKind>,
    /// If the ring has a poller, whether that one rests.
    poller_rests: Option<bool>,
    /// It rests because there was no room for this one. Nobody takes it meanwhile, but the owner
    /// can write more behind it.
    poller_lacks: Option<Unit>,
}

impl RefRing {
    /// `pools` says how many buffers each pool has. The first entry has the position `first`.
    pub fn new(
        name: RefName,
        entries: usize,
        records: usize,
        multishots: bool,
        pools: &[usize],
    ) -> Result<Self, RefCode> {
        let is_size = |size: usize| size.is_power_of_two();
        if !is_size(entries) || !is_size(records) || (multishots && records < 4) {
            return Err(RefCode::InvalidArgument);
        }
        if pools.len() > REF_POOLS {
            return Err(RefCode::LimitExceeded);
        }
        let buffer = Buffer {
            generation: 1,
            holder: Holder::Pool,
        };
        let pool = |&many: &usize| Pool {
            buffers: vec![buffer; many],
            free: (0..many).collect(),
        };
        Ok(Self {
            generation: name.generation,
            entries,
            records,
            multishots,
            queue: VecDeque::new(),
            head: name.position,
            cells: BTreeMap::new(),
            live: BTreeMap::new(),
            taking: Vec::new(),
            unread: VecDeque::new(),
            tasks: VecDeque::new(),
            line: VecDeque::new(),
            pools: pools.iter().map(pool).collect(),
            waits_for: None,
            owes_wake: false,
            closed: None,
            poller_rests: None,
            poller_lacks: None,
        })
    }

    pub fn widest(&self) -> usize {
        let protected = if self.multishots { 2 } else { 0 };
        self.entries.min(self.records - protected).min(REF_WIDEST)
    }

    /// The owner writes an entry and moves its tail.
    pub fn publish(&mut self, entry: RefEntry) -> RefName {
        self.queue.push_back(entry);
        RefName {
            generation: self.generation,
            position: self.head + self.queue.len() as u64 - 1,
        }
    }

    /// The kernel sees that the owner has read so many records more.
    pub fn read(&mut self, many: usize) -> Result<Vec<RefRecord>, RefCode> {
        if many > self.unread.len() {
            return Err(RefCode::InvalidArgument);
        }
        Ok(self.unread.drain(..many).collect())
    }

    pub fn unread(&self) -> usize {
        self.unread.len()
    }

    pub fn promised(&self) -> usize {
        self.live.len()
    }

    pub fn kept(&self) -> usize {
        self.live.values().filter(|op| op.keeps_room).count()
    }

    fn used(&self) -> usize {
        self.unread() + self.promised() + self.kept()
    }

    /// Nothing can happen here any more.
    pub fn is_quiet(&self) -> bool {
        self.live.is_empty()
    }

    fn has_multishot(&self) -> bool {
        self.multishots && self.live.values().any(|op| op.entry.multishot)
    }

    /// The first unit, or `None` if it is too wide. Not for an empty queue.
    fn first_unit(&self) -> Option<Unit> {
        let mut members = 0;
        let mut is_well_formed = true;
        loop {
            if members == self.widest() {
                return None;
            }
            let Some(entry) = self.queue.get(members) else {
                is_well_formed = false;
                break;
            };
            members += 1;
            is_well_formed &= entry.kind != RefKind::LinkTimeout;
            if entry.pair {
                if members == self.widest() {
                    return None;
                }
                let Some(timer) = self.queue.get(members) else {
                    is_well_formed = false;
                    break;
                };
                members += 1;
                is_well_formed &= timer.kind == RefKind::LinkTimeout;
                is_well_formed &= !timer.link && !timer.pair && !timer.multishot;
            }
            if !entry.link {
                break;
            }
        }
        Some(Unit {
            members,
            is_well_formed,
        })
    }

    fn is_control(&self, unit: Unit) -> bool {
        let controls =
            |entry: &RefEntry| matches!(entry.kind, RefKind::Cancel(_) | RefKind::AddCredits(_, _));
        unit.members == 1 && unit.is_well_formed && self.queue.front().is_some_and(controls)
    }

    fn has_room(&self, unit: Unit) -> bool {
        let new = unit.members;
        if self.is_control(unit) {
            return self.used() < self.records;
        }
        let brings_multishot = self.queue.iter().take(new).any(|entry| entry.multishot);
        if self.has_multishot() || (self.multishots && brings_multishot) {
            self.used() + new < self.records && self.promised() + new + 2 <= self.records
        } else {
            self.used() + new <= self.records
        }
    }

    /// Why the ring itself refuses this entry.
    fn refuses(&self, entry: &RefEntry, cell: Cell) -> Option<RefCode> {
        if entry.multishot && !self.multishots {
            return Some(RefCode::Unsupported);
        }
        let has_source = matches!(entry.kind, RefKind::Work);
        if (!entry.multishot && entry.credits != 0)
            || (!has_source && (entry.multishot || entry.pair || entry.pool.is_some()))
        {
            return Some(RefCode::InvalidArgument);
        }
        if entry.pool.is_some_and(|pool| pool >= self.pools.len()) {
            return Some(RefCode::OutOfRange);
        }
        let has_sum = entry.credits.checked_add(cell.credits).is_some();
        (entry.multishot && !has_sum).then_some(RefCode::LimitExceeded)
    }

    /// Take the first unit, if it has at most `limit` members.
    pub fn take(&mut self, limit: usize) -> Result<RefTaken, RefCode> {
        if self.closed.is_some() {
            return Err(RefCode::BadState);
        }
        if !self.taking.is_empty() {
            return Err(RefCode::Busy);
        }
        if self.queue.len() > self.entries {
            return Err(RefCode::InvalidArgument);
        }
        if self.queue.is_empty() {
            return Ok(RefTaken::Empty);
        }
        let Some(unit) = self.first_unit() else {
            self.closed = Some(CancelKind::Shutdown);
            return Err(RefCode::LimitExceeded);
        };
        let members = unit.members;
        if members > limit {
            return Ok(RefTaken::Wide(members));
        }
        if !self.has_room(unit) {
            return Ok(RefTaken::Full(members));
        }
        let is_control = self.is_control(unit);
        let first = self.head;
        let mut taken = Vec::new();
        for position in first..first + members as u64 {
            let cell = self.cells.remove(&position).unwrap_or_default();
            taken.extend(self.queue.pop_front().map(|entry| (position, entry, cell)));
        }
        self.head += members as u64;
        if !unit.is_well_formed {
            for (position, entry, _) in taken {
                let end = RefEnd::Err(RefCode::InvalidArgument);
                self.write_last(position, entry.user_data, end, 0, None);
            }
            let accepted = 0;
            return Ok(RefTaken::Done { members, accepted });
        }
        if is_control {
            let mut accepted = 0;
            for (position, entry, cell) in taken {
                let refusal = self.refuses(&entry, cell);
                accepted += usize::from(refusal.is_none());
                let (end, result) = match refusal {
                    _ if cell.cancelled => (RefEnd::Cancelled(CancelKind::User), 0),
                    Some(code) => (RefEnd::Err(code), 0),
                    None => self.control(position, entry.kind),
                };
                self.write_last(position, entry.user_data, end, result, None);
            }
            return Ok(RefTaken::Done { members, accepted });
        }
        for &(position, entry, cell) in &taken {
            let user = Decision::End(RefEnd::Cancelled(CancelKind::User));
            let op = Op {
                entry,
                stage: Stage::Checked,
                refusal: self.refuses(&entry, cell),
                decision: cell.cancelled.then_some(user),
                credits: if entry.multishot {
                    entry.credits.saturating_add(cell.credits)
                } else {
                    0
                },
                keeps_room: false,
                buffer: None,
                timer: None,
                paired: None,
                fired: false,
                next: None,
                at_source: false,
                lacks_credit: false,
            };
            self.live.insert(position, op);
            self.taking.push(position);
        }
        self.tie();
        Ok(RefTaken::Unit { first, members })
    }

    /// Say of each member of the unit what comes after it.
    fn tie(&mut self) {
        let mut before: Option<u64> = None;
        for position in self.taking.clone() {
            let is_timer = self.live[&position].entry.kind == RefKind::LinkTimeout;
            if let Some(last) = before
                && let Some(op) = self.live.get_mut(&last)
            {
                if is_timer {
                    op.timer = Some(position);
                } else {
                    op.next = Some(position);
                }
            }
            if is_timer {
                if let Some(timer) = self.live.get_mut(&position) {
                    timer.paired = before;
                }
            } else {
                before = Some(position);
            }
        }
    }

    /// The members of the unit were checked, and these are refused. The answer is how many of
    /// them are accepted.
    pub fn accept(&mut self, verdicts: &[Option<RefCode>]) -> Result<usize, RefCode> {
        if self.taking.is_empty() || verdicts.len() != self.taking.len() {
            return Err(RefCode::BadState);
        }
        let unit = std::mem::take(&mut self.taking);
        let mut accepted = 0;
        for (position, &verdict) in unit.iter().zip(verdicts) {
            if let Some(op) = self.live.get_mut(position) {
                op.stage = Stage::Linked;
                op.refusal = op.refusal.or(verdict);
                accepted += usize::from(op.refusal.is_none());
            }
        }
        for &position in &unit {
            let noted = self.live.get(&position).and_then(|op| op.decision);
            if let Some(decision) = noted {
                self.settle(position, decision, 0);
            }
        }
        if self.live.contains_key(&unit[0]) {
            self.start(unit[0]);
        }
        Ok(accepted)
    }

    /// It is the turn of this operation.
    fn start(&mut self, position: u64) {
        let Some(&op) = self.live.get(&position) else {
            return;
        };
        if let Some(kind) = self.closed {
            return self.settle(position, Decision::End(RefEnd::Cancelled(kind)), 0);
        }
        if let Some(code) = op.refusal {
            return self.settle(position, Decision::End(RefEnd::Err(code)), 0);
        }
        let Some(timer) = op.timer else {
            return self.run(position);
        };
        self.set_stage(position, Stage::Arming);
        match self.live.get(&timer).and_then(|timer| timer.refusal) {
            Some(code) => self.lose_timer(position, timer, code),
            None => self.make_due(timer),
        }
    }

    /// Nothing is in the way of this operation any more.
    fn run(&mut self, position: u64) {
        let Some(&op) = self.live.get(&position) else {
            return;
        };
        if let Some(kind) = self.closed {
            return self.settle(position, Decision::End(RefEnd::Cancelled(kind)), 0);
        }
        match op.entry.kind {
            RefKind::Work | RefKind::LinkTimeout => self.make_due(position),
            RefKind::Nop => self.settle(position, Decision::End(RefEnd::Ok), 0),
            kind => {
                let (end, result) = self.control(position, kind);
                self.settle(position, Decision::End(end), result);
            }
        }
    }

    fn make_due(&mut self, position: u64) {
        self.set_stage(position, Stage::Due);
        self.tasks.push_back(RefTask::Start(position));
    }

    fn set_stage(&mut self, position: u64, stage: Stage) {
        if let Some(op) = self.live.get_mut(&position) {
            op.stage = stage;
        }
    }

    /// The timer cannot be set, so its operation does not start.
    fn lose_timer(&mut self, position: u64, timer: u64, code: RefCode) {
        if let Some(op) = self.live.get_mut(&timer) {
            op.paired = None;
        }
        if let Some(op) = self.live.get_mut(&position) {
            op.timer = None;
        }
        self.settle(timer, Decision::End(RefEnd::Err(code)), 0);
        let end = RefEnd::Cancelled(CancelKind::ResourceUnavailable);
        self.settle(position, Decision::End(end), 0);
    }

    /// Do what a control entry asks for. The answer is what its record says.
    fn control(&mut self, own: u64, kind: RefKind) -> (RefEnd, u64) {
        let answer = match kind {
            RefKind::Cancel(name) | RefKind::AddCredits(name, _)
                if name.generation == self.generation && name.position == own =>
            {
                Err(RefCode::InvalidArgument)
            }
            RefKind::Cancel(name) => self.cancel(name),
            RefKind::AddCredits(name, credits) => self.add_credits(name, credits).map(|()| 0),
            RefKind::Nop | RefKind::LinkTimeout | RefKind::Work => Ok(0),
        };
        match answer {
            Ok(result) => (RefEnd::Ok, result),
            Err(code) => (RefEnd::Err(code), 0),
        }
    }

    /// Whether the operation with this name lives. If not, its entry is still in the queue.
    fn is_live(&self, name: RefName) -> Result<bool, RefCode> {
        if self.closed.is_some() {
            return Err(RefCode::BadState);
        }
        if name.generation != self.generation {
            return Err(RefCode::StaleToken);
        }
        if self.live.contains_key(&name.position) {
            return Ok(true);
        }
        if self.queue.len() > self.entries {
            return Err(RefCode::InvalidArgument);
        }
        match name.position.checked_sub(self.head) {
            None => Err(RefCode::NotFound),
            Some(ahead) if ahead < self.queue.len() as u64 => Ok(false),
            Some(_) => Err(RefCode::OutOfRange),
        }
    }

    /// The owner cancels an operation. The answer is 1 if that one can still end with what its
    /// source is doing.
    pub fn cancel(&mut self, name: RefName) -> Result<u64, RefCode> {
        if self.is_live(name)? {
            let end = RefEnd::Cancelled(CancelKind::User);
            return self.decide(name.position, Decision::End(end));
        }
        let cell = self.cells.entry(name.position).or_default();
        if cell.cancelled {
            return Err(RefCode::BadState);
        }
        cell.cancelled = true;
        Ok(0)
    }

    pub fn add_credits(&mut self, name: RefName, credits: u32) -> Result<(), RefCode> {
        let sum = |old: u32| old.checked_add(credits).ok_or(RefCode::LimitExceeded);
        if self.is_live(name)? {
            let Some(op) = self.live.get_mut(&name.position) else {
                return Err(RefCode::NotFound);
            };
            if !op.entry.multishot {
                return Err(RefCode::InvalidArgument);
            }
            if op.decision.is_some() {
                return Err(RefCode::BadState);
            }
            op.credits = sum(op.credits)?;
            if op.lacks_credit && op.credits != 0 {
                op.lacks_credit = false;
                self.line.push_back(name.position);
            }
            return Ok(());
        }
        let cell = self.cells.entry(name.position).or_default();
        if cell.cancelled {
            return Err(RefCode::BadState);
        }
        cell.credits = sum(cell.credits)?;
        Ok(())
    }

    /// The region of the operation is cancelled.
    pub fn cancel_for_region(&mut self, position: u64, kind: CancelKind) -> Result<u64, RefCode> {
        self.decide(position, Decision::End(RefEnd::Cancelled(kind)))
    }

    /// The `deadline` of the operation has passed.
    pub fn expire(&mut self, position: u64) -> Result<u64, RefCode> {
        let is_timer = |op: &Op| op.entry.kind == RefKind::LinkTimeout;
        if self.live.get(&position).is_some_and(is_timer) {
            return Err(RefCode::BadState);
        }
        let end = RefEnd::Err(RefCode::TimedOut);
        self.decide(position, Decision::End(end))
    }

    /// Somebody other than its source wants the operation to end.
    fn decide(&mut self, position: u64, decision: Decision) -> Result<u64, RefCode> {
        let op = self.live.get_mut(&position).ok_or(RefCode::NotFound)?;
        if op.decision.is_some() || op.fired {
            return Err(RefCode::BadState);
        }
        match op.stage {
            Stage::Checked => op.decision = Some(decision),
            Stage::Acting => {
                op.decision = Some(decision);
                return Ok(1);
            }
            Stage::Holding => {
                op.decision = Some(decision);
                self.tasks.push_back(RefTask::Stop(position));
            }
            Stage::Linked | Stage::Arming | Stage::Due | Stage::Resting => {
                self.settle(position, decision, 0);
            }
        }
        Ok(0)
    }

    /// The operation is over. Its last record is written, and those that hang on it follow.
    fn settle(&mut self, position: u64, decision: Decision, result: u64) {
        let Some(op) = self.live.remove(&position) else {
            return;
        };
        self.line.retain(|&waiting| waiting != position);
        let end = match decision {
            Decision::End(end) => end,
            Decision::Timer => RefEnd::Cancelled(CancelKind::Timeout),
            Decision::Cut => RefEnd::Cancelled(CancelKind::LinkedExit),
        };
        // Whoever has caused the end is told of first.
        if decision == Decision::Timer
            && let Some(timer) = op.timer
        {
            self.settle(timer, Decision::End(RefEnd::Ok), 0);
        }
        let is_ok = end == RefEnd::Ok;
        let buffer = op.buffer.filter(|_| is_ok);
        if let Some(own) = op.buffer {
            let pool = &mut self.pools[own.pool];
            if is_ok {
                pool.buffers[own.index].holder = Holder::Owner;
            } else {
                pool.free(own.index);
            }
        }
        self.write_last(position, op.entry.user_data, end, result, buffer);
        self.leave_task(position, &op);
        if let Some(paired) = op.paired {
            // This was a timer. If its operation has waited for it, that one goes on.
            if let Some(partner) = self.live.get_mut(&paired) {
                partner.timer = None;
                if partner.stage == Stage::Arming {
                    self.run(paired);
                }
            }
            return;
        }
        if decision != Decision::Timer
            && let Some(timer) = op.timer
        {
            let lost = match decision {
                Decision::Cut => CancelKind::LinkedExit,
                Decision::End(_) | Decision::Timer => CancelKind::RaceLost,
            };
            self.drop_timer(timer, lost);
        }
        match op.next.filter(|next| self.live.contains_key(next)) {
            Some(next) if is_ok => self.start(next),
            Some(next) => self.settle(next, Decision::Cut, 0),
            None => {}
        }
    }

    /// The operation of this timer is over.
    fn drop_timer(&mut self, timer: u64, kind: CancelKind) {
        let end = Decision::End(RefEnd::Cancelled(kind));
        let Some(op) = self.live.get_mut(&timer) else {
            return;
        };
        op.paired = None;
        if op.stage == Stage::Acting {
            op.decision = Some(end);
        } else {
            self.settle(timer, end, 0);
        }
    }

    fn write(&mut self, record: RefRecord) {
        self.unread.push_back(record);
        if self.waits_for.is_some_and(|many| self.unread.len() >= many) {
            self.waits_for = None;
            self.owes_wake = true;
        }
    }

    fn write_last(
        &mut self,
        position: u64,
        user_data: u64,
        end: RefEnd,
        result: u64,
        buffer: Option<RefBuffer>,
    ) {
        self.write(RefRecord {
            position,
            user_data,
            end,
            result,
            more: false,
            buffer,
        });
    }

    /// Somebody has to settle what the region has with this operation, if it was accepted.
    fn leave_task(&mut self, position: u64, op: &Op) {
        if op.refusal.is_some() {
            return;
        }
        let over = |tell| RefTask::Over { position, tell };
        let own = [RefTask::Start(position), RefTask::Stop(position)];
        match self.tasks.iter_mut().find(|task| own.contains(task)) {
            Some(task) => *task = over(false),
            None => self.tasks.push_back(over(op.at_source)),
        }
    }

    /// What somebody has to do outside the ring now.
    pub fn next_task(&mut self) -> Option<RefTask> {
        if let Some(kind) = self.closed {
            // Nothing starts any more.
            while let Some(&RefTask::Start(position)) = self.tasks.front() {
                self.settle(position, Decision::End(RefEnd::Cancelled(kind)), 0);
            }
        }
        if let Some(task) = self.tasks.pop_front() {
            if let RefTask::Start(position) = task
                && let Some(op) = self.live.get_mut(&position)
            {
                op.stage = Stage::Acting;
                op.at_source = true;
            }
            return Some(task);
        }
        if let Some(position) = self.first_in_line() {
            self.line.retain(|&waiting| waiting != position);
            return Some(RefTask::Go(position, self.let_go(position)));
        }
        if self.poller_lacks.is_some_and(|unit| self.has_room(unit)) {
            self.call_poller();
            return Some(RefTask::WakePoller);
        }
        if self.waits_for.is_some_and(|many| !self.can_reach(many)) {
            self.waits_for = None;
            self.owes_wake = true;
        }
        std::mem::take(&mut self.owes_wake).then_some(RefTask::Wake)
    }

    /// The first one in line that can take an event.
    fn first_in_line(&self) -> Option<u64> {
        let mut line = self.line.iter().copied();
        line.find(|&position| self.can_go(position) && self.has_place(position))
    }

    /// Whether the operation has a credit and a buffer, if it needs them.
    fn can_go(&self, position: u64) -> bool {
        let has_buffer = |pool: usize| !self.pools[pool].free.is_empty();
        self.closed.is_none()
            && self
                .live
                .get(&position)
                .is_some_and(|op| !op.lacks_credit && op.entry.pool.is_none_or(has_buffer))
    }

    fn has_place(&self, position: u64) -> bool {
        let needs_one = |op: &Op| op.entry.multishot;
        let needs_one = self.live.get(&position).is_some_and(needs_one);
        !needs_one || self.used() + 2 <= self.records
    }

    /// The source takes an event now. It gets the buffer that has been free for the longest time.
    fn let_go(&mut self, position: u64) -> Option<RefBuffer> {
        let pool = self.live.get(&position)?.entry.pool;
        let buffer = pool.and_then(|pool| {
            let own = &mut self.pools[pool];
            let index = own.free.pop_front()?;
            own.buffers[index].holder = Holder::Source;
            Some(RefBuffer {
                pool,
                index,
                generation: own.buffers[index].generation,
            })
        });
        let op = self.live.get_mut(&position)?;
        op.stage = Stage::Acting;
        op.keeps_room = op.entry.multishot;
        op.buffer = buffer;
        buffer
    }

    /// The operation, if it is in one of these stages. A source can come too late.
    fn sourced(&mut self, position: u64, stages: &[Stage]) -> Result<&mut Op, RefCode> {
        let op = self.live.get_mut(&position).ok_or(RefCode::NotFound)?;
        if !op.at_source || !stages.contains(&op.stage) {
            return Err(RefCode::BadState);
        }
        Ok(op)
    }

    /// The source sees an event and wants to take it.
    pub fn begin(&mut self, position: u64) -> Result<RefBegun, RefCode> {
        let is_closed = self.closed.is_some();
        let op = self.sourced(position, &[Stage::Resting])?;
        if is_closed {
            return Err(RefCode::BadState);
        }
        if !op.entry.multishot && op.entry.pool.is_none() {
            op.stage = Stage::Acting;
            return Ok(RefBegun::Go(None));
        }
        if op.entry.multishot && op.credits == 0 {
            // Credits put it in line.
            op.lacks_credit = true;
            return Ok(RefBegun::Later);
        }
        if self.line.contains(&position) {
            return Ok(RefBegun::Later);
        }
        let others = self.first_in_line().is_some();
        if others || !self.can_go(position) || !self.has_place(position) {
            self.line.push_back(position);
            return Ok(RefBegun::Later);
        }
        Ok(RefBegun::Go(self.let_go(position)))
    }

    /// The source has taken an event of a multishot. The answer is whether the operation goes on.
    pub fn progress(&mut self, position: u64, result: u64) -> Result<bool, RefCode> {
        let op = self.sourced(position, &[Stage::Acting])?;
        if !op.keeps_room {
            return Err(RefCode::BadState);
        }
        op.keeps_room = false;
        op.credits -= 1;
        let buffer = op.buffer.take();
        let user_data = op.entry.user_data;
        if let Some(own) = buffer {
            self.pools[own.pool].buffers[own.index].holder = Holder::Owner;
        }
        self.write(RefRecord {
            position,
            user_data,
            end: RefEnd::Ok,
            result,
            more: true,
            buffer,
        });
        Ok(self.go_on(position))
    }

    /// There was nothing to take, or the source is ready to wait. The answer is whether the
    /// operation goes on.
    pub fn rest(&mut self, position: u64) -> Result<bool, RefCode> {
        let op = self.sourced(position, &[Stage::Acting])?;
        op.keeps_room = false;
        if let Some(own) = op.buffer.take() {
            self.pools[own.pool].free(own.index);
        }
        Ok(self.go_on(position))
    }

    /// The source is done for now. If something was decided meanwhile, the operation ends.
    fn go_on(&mut self, position: u64) -> bool {
        let Some(op) = self.live.get_mut(&position) else {
            return false;
        };
        if let Some(decision) = op.decision {
            op.at_source = false;
            self.settle(position, decision, 0);
            return false;
        }
        op.stage = Stage::Resting;
        // If this was a timer that is set now, its operation can start.
        if let Some(paired) = op.paired
            && self.live[&paired].stage == Stage::Arming
        {
            self.run(paired);
        }
        true
    }

    /// A device uses the memory of the operation from now on, until the source calls `finish`.
    pub fn hold(&mut self, position: u64) -> Result<(), RefCode> {
        let op = self.sourced(position, &[Stage::Acting])?;
        if op.decision.is_some() || op.entry.multishot || op.entry.kind != RefKind::Work {
            return Err(RefCode::BadState);
        }
        op.stage = Stage::Holding;
        Ok(())
    }

    /// The source is done with the operation. For a timer, `Ok` says that it has fired.
    pub fn finish(&mut self, position: u64, end: RefEnd, result: u64) -> Result<(), RefCode> {
        let stages = [Stage::Acting, Stage::Resting, Stage::Holding];
        let op = self.sourced(position, &stages)?;
        if op.entry.kind == RefKind::LinkTimeout {
            return self.finish_timer(position, end);
        }
        let decided = op.decision.filter(|_| op.stage == Stage::Holding);
        op.at_source = false;
        self.settle(position, decided.unwrap_or(Decision::End(end)), result);
        Ok(())
    }

    fn finish_timer(&mut self, timer: u64, end: RefEnd) -> Result<(), RefCode> {
        let Some(&op) = self.live.get(&timer) else {
            return Err(RefCode::NotFound);
        };
        let Some(paired) = op.paired else {
            // Its operation was quicker.
            self.leave_source(timer);
            let quicker = Decision::End(RefEnd::Cancelled(CancelKind::RaceLost));
            let decision = op.decision.unwrap_or(quicker);
            self.settle(timer, decision, 0);
            return Ok(());
        };
        let is_arming = self.live[&paired].stage == Stage::Arming;
        match end {
            RefEnd::Ok => {
                // Whatever was noted for the timer came too late.
                let fired = Op {
                    at_source: false,
                    decision: None,
                    fired: true,
                    stage: Stage::Resting,
                    ..op
                };
                self.live.insert(timer, fired);
            }
            RefEnd::Err(code) if is_arming => {
                self.leave_source(timer);
                self.lose_timer(paired, timer, code);
                return Ok(());
            }
            _ => return Err(RefCode::BadState),
        }
        let Some(partner) = self.live.get_mut(&paired) else {
            return Ok(());
        };
        match partner.stage {
            // It may lose against an event that the source takes now.
            Stage::Acting => partner.decision = partner.decision.or(Some(Decision::Timer)),
            Stage::Holding if partner.decision.is_none() => {
                partner.decision = Some(Decision::Timer);
                self.tasks.push_back(RefTask::Stop(paired));
                self.settle(timer, Decision::End(RefEnd::Ok), 0);
            }
            Stage::Holding => {}
            _ => self.settle(paired, Decision::Timer, 0),
        }
        Ok(())
    }

    fn leave_source(&mut self, position: u64) {
        if let Some(op) = self.live.get_mut(&position) {
            op.at_source = false;
        }
    }

    /// The owner gives a buffer back.
    pub fn give_back(&mut self, buffer: RefBuffer) -> Result<(), RefCode> {
        let pool = self.pools.get_mut(buffer.pool);
        let pool = pool.ok_or(RefCode::OutOfRange)?;
        let own = pool.buffers.get_mut(buffer.index);
        let own = own.ok_or(RefCode::OutOfRange)?;
        if own.holder != Holder::Owner || own.generation != buffer.generation {
            return Err(RefCode::StaleToken);
        }
        own.generation += 1;
        pool.free(buffer.index);
        Ok(())
    }

    /// The owner wants to sleep until so many records are unread.
    pub fn wait(&mut self, many: usize) -> Result<RefWait, RefCode> {
        if many > self.records {
            return Err(RefCode::InvalidArgument);
        }
        if self.unread() >= many {
            return Ok(RefWait::Enough);
        }
        if !self.can_reach(many) {
            return Ok(RefWait::Never);
        }
        self.waits_for = Some(many);
        Ok(RefWait::Sleep)
    }

    /// Whether so many records can still be there while the owner sleeps.
    fn can_reach(&self, many: usize) -> bool {
        let takes_entries = self.poller_rests == Some(false) && self.closed.is_none();
        takes_entries || self.most_records() >= many
    }

    /// So many records can be unread if the owner reads none and nobody takes an entry.
    fn most_records(&self) -> usize {
        let last = self.unread() + self.promised();
        let credits = |op: &Op| match (op.decision, op.refusal) {
            (None, None) => u64::from(op.credits),
            _ => 0,
        };
        let events: u64 = self.live.values().map(credits).sum();
        let places = (self.records - 1).saturating_sub(last);
        last + places.min(usize::try_from(events).unwrap_or(usize::MAX))
    }

    /// The owner does not sleep any more.
    pub fn stop_waiting(&mut self) {
        self.waits_for = None;
        self.owes_wake = false;
    }

    /// The flag `CQ_PENDING`: the owner has to call after it has read records.
    pub fn is_short_of_places(&self) -> bool {
        let waits = |&position: &u64| self.can_go(position) && !self.has_place(position);
        let is_full = self.poller_lacks.is_some_and(|unit| !self.has_room(unit));
        (is_full && self.closed.is_none()) || self.line.iter().any(waits)
    }

    /// From now on a poller takes the entries.
    pub fn poll(&mut self) {
        self.poller_rests = Some(false);
        self.poller_lacks = None;
    }

    /// The flag `NEED_ENTER`: the owner has to call after it has written entries.
    pub fn needs_a_call(&self) -> bool {
        self.poller_rests != Some(false)
    }

    /// The poller wants to sleep. The answer is whether it may.
    pub fn rest_poller(&mut self) -> bool {
        let is_empty = self.queue.is_empty();
        let unit = self.first_unit().filter(|_| !is_empty);
        // One that is too wide has to be refused.
        let has_work = !is_empty && unit.is_none_or(|unit| self.has_room(unit));
        let may = self.closed.is_none() && !has_work && self.queue.len() <= self.entries;
        self.poller_rests = Some(may);
        self.poller_lacks = unit.filter(|_| may);
        may
    }

    /// The owner calls. The answer is whether the poller has to be woken.
    pub fn call_poller(&mut self) -> bool {
        let rests = self.poller_rests == Some(true);
        if rests {
            self.poller_rests = Some(false);
        }
        self.poller_lacks = None;
        rests
    }

    /// Nothing new from now on. The first one who says why counts. The answer is whether the
    /// poller has to be woken.
    pub fn close(&mut self, kind: CancelKind) -> bool {
        self.closed.get_or_insert(kind);
        self.call_poller()
    }

    /// End the oldest operation of a closed ring that nobody has decided. The answer is whether
    /// there was one.
    pub fn sweep(&mut self) -> Result<bool, RefCode> {
        let kind = self.closed.ok_or(RefCode::BadState)?;
        let mut live = self.live.iter();
        let oldest = live.find(|(_, op)| op.decision.is_none() && !op.fired);
        let Some(position) = oldest.map(|(&position, _)| position) else {
            return Ok(false);
        };
        let end = RefEnd::Cancelled(kind);
        self.decide(position, Decision::End(end)).map(|_| true)
    }

    /// What must hold after each step.
    pub fn check(&self) -> Result<(), String> {
        if self.used() > self.records {
            return Err(format!("{} of {} places", self.used(), self.records));
        }
        if self.has_multishot() && self.promised() + 2 > self.records {
            return Err(format!("{} places are promised", self.promised()));
        }
        for (position, op) in &self.live {
            let is_one_of = |stages: &[Stage]| stages.contains(&op.stage);
            let is_in_line = self.line.contains(position);
            let may_be_decided = [Stage::Checked, Stage::Acting, Stage::Holding];
            if ((is_in_line || op.lacks_credit) && !is_one_of(&[Stage::Resting]))
                || (is_in_line && op.lacks_credit)
                || (op.keeps_room && !is_one_of(&[Stage::Acting]))
                || (op.decision.is_some() && !is_one_of(&may_be_decided))
                || op
                    .timer
                    .is_some_and(|timer| !self.live.contains_key(&timer))
                || op.paired.is_some_and(|own| !self.live.contains_key(&own))
            {
                return Err(format!("{position}: {op:?}"));
            }
        }
        Ok(())
    }
}

/// The expected records are worked out by hand from `docs/spec/rings.md`.
#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: RefName = RefName {
        generation: 7,
        position: 100,
    };
    const OK: RefEnd = RefEnd::Ok;

    fn cancelled(kind: CancelKind) -> RefEnd {
        RefEnd::Cancelled(kind)
    }

    fn name(position: u64) -> RefName {
        RefName { position, ..FIRST }
    }

    fn ring(records: usize, multishots: bool, pools: &[usize]) -> RefRing {
        RefRing::new(FIRST, 8, records, multishots, pools).unwrap()
    }

    fn entry(kind: RefKind) -> RefEntry {
        RefEntry::new(kind, 0)
    }

    fn linked(kind: RefKind) -> RefEntry {
        RefEntry {
            link: true,
            ..entry(kind)
        }
    }

    fn multishot(credits: u32) -> RefEntry {
        RefEntry {
            multishot: true,
            credits,
            ..entry(RefKind::Work)
        }
    }

    /// Submit all that fits, without a refusal.
    fn enter(ring: &mut RefRing) -> RefTaken {
        loop {
            match ring.take(REF_WIDEST).unwrap() {
                RefTaken::Unit { members, .. } => {
                    assert_eq!(ring.accept(&vec![None; members]), Ok(members));
                }
                RefTaken::Done { .. } => {}
                stop => return stop,
            }
            ring.check().unwrap();
        }
    }

    fn tasks(ring: &mut RefRing) -> Vec<RefTask> {
        let all = std::iter::from_fn(|| ring.next_task()).collect();
        ring.check().unwrap();
        all
    }

    /// Submit it, give all that starts to its source, and let that wait.
    fn enter_and_rest(ring: &mut RefRing) {
        assert_eq!(enter(ring), RefTaken::Empty);
        while let Some(task) = ring.next_task() {
            if let RefTask::Start(position) = task {
                assert_eq!(ring.rest(position), Ok(true));
            }
        }
    }

    /// The owner reads all records.
    fn read(ring: &mut RefRing) -> Vec<(u64, RefEnd, u64)> {
        ring.check().unwrap();
        let records = ring.read(ring.unread()).unwrap();
        let short = |record: RefRecord| (record.position, record.end, record.result);
        records.into_iter().map(short).collect()
    }

    fn over(position: u64, tell: bool) -> RefTask {
        RefTask::Over { position, tell }
    }

    #[test]
    fn fos_9qmnm_a_chain_goes_on_only_after_ok() {
        let mut ring = ring(8, false, &[]);
        ring.publish(linked(RefKind::Work));
        ring.publish(linked(RefKind::Work));
        ring.publish(entry(RefKind::Nop));
        let unit = RefTaken::Unit {
            first: 100,
            members: 3,
        };
        assert_eq!(ring.take(8), Ok(unit));
        let refused = RefCode::Other(13);
        assert_eq!(ring.accept(&[None, Some(refused), None]), Ok(2));
        assert_eq!(tasks(&mut ring), [RefTask::Start(100)]);
        assert_eq!(ring.rest(100), Ok(true));
        assert_eq!(read(&mut ring), [], "the refusal has to wait for its turn");
        ring.finish(100, OK, 5).unwrap();
        let exit = cancelled(CancelKind::LinkedExit);
        let expected = [(100, OK, 5), (101, RefEnd::Err(refused), 0), (102, exit, 0)];
        assert_eq!(read(&mut ring), expected);
        assert_eq!(tasks(&mut ring), [over(100, false), over(102, false)]);
        assert!(ring.is_quiet());
    }

    #[test]
    fn fos_hfgw_a_request_reaches_an_entry_that_nobody_has_taken() {
        let mut ring = ring(8, true, &[]);
        ring.publish(linked(RefKind::Work));
        ring.publish(entry(RefKind::Nop));
        let given = ring.publish(multishot(2));
        assert_eq!(ring.add_credits(given, 3), Ok(()));
        let too_many = Err(RefCode::LimitExceeded);
        assert_eq!(ring.add_credits(given, u32::MAX - 2), too_many);
        assert_eq!(ring.cancel(name(100)), Ok(0));
        assert_eq!(ring.cancel(name(100)), Err(RefCode::BadState));
        assert_eq!(ring.cancel(name(103)), Err(RefCode::OutOfRange));
        let foreign = RefName {
            generation: 6,
            ..name(100)
        };
        assert_eq!(ring.cancel(foreign), Err(RefCode::StaleToken));
        assert_eq!(enter(&mut ring), RefTaken::Empty);
        let exit = cancelled(CancelKind::LinkedExit);
        let user = cancelled(CancelKind::User);
        assert_eq!(read(&mut ring), [(100, user, 0), (101, exit, 0)]);
        let left = [over(100, false), over(101, false), RefTask::Start(102)];
        assert_eq!(tasks(&mut ring), left, "it must not start");
        assert_eq!(ring.cancel(name(100)), Err(RefCode::NotFound));
        ring.rest(102).unwrap();
        for event in 0..5 {
            assert_eq!(ring.begin(102), Ok(RefBegun::Go(None)));
            assert_eq!(ring.progress(102, event), Ok(true));
            read(&mut ring);
        }
        assert_eq!(ring.begin(102), Ok(RefBegun::Later), "2 and 3 credits");
    }

    /// A timer with its operation, and one more entry behind them.
    fn pair() -> RefRing {
        let mut ring = ring(8, false, &[]);
        ring.publish(RefEntry {
            pair: true,
            ..linked(RefKind::Work)
        });
        ring.publish(entry(RefKind::LinkTimeout));
        ring.publish(entry(RefKind::Nop));
        assert_eq!(enter(&mut ring), RefTaken::Empty);
        assert_eq!(tasks(&mut ring), [RefTask::Start(101)], "the timer first");
        assert_eq!(ring.rest(101), Ok(true));
        assert_eq!(tasks(&mut ring), [RefTask::Start(100)]);
        assert_eq!(ring.rest(100), Ok(true));
        ring
    }

    #[test]
    fn fos_ks0q_a_pair_has_one_winner() {
        let timeout = [
            (101, OK, 0),
            (100, cancelled(CancelKind::Timeout), 0),
            (102, cancelled(CancelKind::LinkedExit), 0),
        ];
        let in_time = [
            (100, OK, 9),
            (101, cancelled(CancelKind::RaceLost), 0),
            (102, OK, 0),
        ];

        let mut ring = pair();
        ring.finish(101, OK, 0).unwrap();
        assert_eq!(read(&mut ring), timeout);
        let left = [over(101, false), over(100, true), over(102, false)];
        assert_eq!(tasks(&mut ring), left);

        let mut ring = pair();
        ring.finish(100, OK, 9).unwrap();
        assert_eq!(read(&mut ring), in_time);
        let left = [over(100, false), over(101, true), over(102, false)];
        assert_eq!(tasks(&mut ring), left);

        // The timer fires while the source looks for an event. That one decides.
        for finds_one in [true, false] {
            let mut ring = pair();
            assert_eq!(ring.begin(100), Ok(RefBegun::Go(None)));
            ring.finish(101, OK, 0).unwrap();
            assert_eq!(read(&mut ring), []);
            assert_eq!(ring.cancel(name(101)), Err(RefCode::BadState));
            if finds_one {
                ring.finish(100, OK, 9).unwrap();
                assert_eq!(read(&mut ring), in_time);
            } else {
                assert_eq!(ring.rest(100), Ok(false));
                assert_eq!(read(&mut ring), timeout);
            }
        }

        // Without its timer the operation goes on.
        let mut ring = pair();
        assert_eq!(ring.cancel(name(101)), Ok(0));
        ring.finish(100, OK, 9).unwrap();
        let user = cancelled(CancelKind::User);
        assert_eq!(
            read(&mut ring),
            [(101, user, 0), (100, OK, 9), (102, OK, 0)]
        );
    }

    #[test]
    fn fos_ks0q_nothing_starts_before_its_timer() {
        for case in 0..3 {
            let mut ring = ring(8, false, &[]);
            ring.publish(RefEntry {
                pair: true,
                ..entry(RefKind::Work)
            });
            ring.publish(entry(RefKind::LinkTimeout));
            enter(&mut ring);
            assert_eq!(tasks(&mut ring), [RefTask::Start(101)]);
            let user = cancelled(CancelKind::User);
            match case {
                0 => {
                    let no_memory = RefEnd::Err(RefCode::Other(48));
                    ring.finish(101, no_memory, 0).unwrap();
                    let lost = cancelled(CancelKind::ResourceUnavailable);
                    assert_eq!(read(&mut ring), [(101, no_memory, 0), (100, lost, 0)]);
                }
                1 => {
                    // The timer is cancelled while somebody sets it.
                    assert_eq!(ring.cancel(name(101)), Ok(1));
                    assert_eq!(ring.rest(101), Ok(false));
                    assert_eq!(read(&mut ring), [(101, user, 0)]);
                    assert_eq!(tasks(&mut ring), [over(101, false), RefTask::Start(100)]);
                }
                _ => {
                    // The operation is cancelled then, and the timer comes too late.
                    assert_eq!(ring.cancel(name(100)), Ok(0));
                    ring.finish(101, OK, 0).unwrap();
                    let lost = cancelled(CancelKind::RaceLost);
                    assert_eq!(read(&mut ring), [(100, user, 0), (101, lost, 0)]);
                }
            }
        }
    }

    #[test]
    fn fos_mw0o_memory_comes_back_with_the_last_record() {
        let mut ring = ring(8, false, &[]);
        ring.publish(entry(RefKind::Work));
        enter(&mut ring);
        assert_eq!(tasks(&mut ring), [RefTask::Start(100)]);
        ring.hold(100).unwrap();
        assert_eq!(ring.cancel(name(100)), Ok(0));
        assert_eq!(ring.expire(100), Err(RefCode::BadState));
        assert_eq!(read(&mut ring), [], "the device still has the memory");
        assert_eq!(tasks(&mut ring), [RefTask::Stop(100)]);
        ring.finish(100, OK, 512).unwrap();
        let user = cancelled(CancelKind::User);
        assert_eq!(read(&mut ring), [(100, user, 512)]);
        assert_eq!(tasks(&mut ring), [over(100, false)]);
        assert_eq!(ring.finish(100, OK, 512), Err(RefCode::NotFound));
    }

    /// The last credit of a timer is used up, the owner stalls, the ordinary places are full,
    /// and then somebody cancels.
    #[test]
    fn fos_9qmnm_a_full_ring_still_takes_a_cancel() {
        let mut ring = ring(8, true, &[]);
        ring.publish(multishot(1));
        for _ in 0..5 {
            ring.publish(entry(RefKind::Work));
        }
        enter_and_rest(&mut ring);
        assert_eq!(ring.begin(100), Ok(RefBegun::Go(None)));
        assert_eq!(ring.progress(100, 1), Ok(true));
        assert_eq!(ring.begin(100), Ok(RefBegun::Later), "no credit");
        assert_eq!(tasks(&mut ring), []);
        ring.publish(entry(RefKind::Cancel(name(100))));
        let done = RefTaken::Done {
            members: 1,
            accepted: 1,
        };
        assert_eq!(ring.take(8), Ok(done));
        ring.publish(entry(RefKind::Nop));
        assert_eq!(ring.take(8), Ok(RefTaken::Full(1)));
        assert_eq!((ring.unread(), ring.promised()), (3, 5));
        let user = cancelled(CancelKind::User);
        let expected = [(100, OK, 1), (100, user, 0), (106, OK, 0)];
        assert_eq!(read(&mut ring), expected);
        assert_eq!(enter(&mut ring), RefTaken::Empty);
    }

    #[test]
    fn fos_mw0o_each_multishot_gets_its_turn() {
        let mut ring = ring(8, true, &[]);
        ring.publish(multishot(9));
        ring.publish(multishot(9));
        enter_and_rest(&mut ring);
        for event in 0..5 {
            assert_eq!(ring.begin(100), Ok(RefBegun::Go(None)));
            assert_eq!(ring.progress(100, event), Ok(true));
        }
        // Two places are promised, five are unread, and the last one is for a control entry.
        assert_eq!(ring.begin(100), Ok(RefBegun::Later));
        assert_eq!(ring.begin(101), Ok(RefBegun::Later));
        assert_eq!(tasks(&mut ring), []);
        assert!(ring.is_short_of_places());
        for next in [100, 101, 100, 101] {
            ring.read(1).unwrap();
            assert_eq!(tasks(&mut ring), [RefTask::Go(next, None)]);
            assert_eq!(ring.progress(next, 0), Ok(true));
            assert_eq!(ring.begin(next), Ok(RefBegun::Later));
        }
    }

    #[test]
    fn fos_mw0o_new_credits_do_not_overtake_anybody() {
        let mut ring = ring(8, true, &[]);
        ring.publish(multishot(1));
        ring.publish(multishot(9));
        enter_and_rest(&mut ring);
        for position in [100, 101, 101, 101, 101] {
            assert_eq!(ring.begin(position), Ok(RefBegun::Go(None)));
            assert_eq!(ring.progress(position, 0), Ok(true));
        }
        assert_eq!(ring.begin(100), Ok(RefBegun::Later), "no credit");
        assert_eq!(ring.begin(101), Ok(RefBegun::Later), "no place");
        ring.add_credits(name(100), 0).unwrap();
        ring.read(1).unwrap();
        assert_eq!(tasks(&mut ring), [RefTask::Go(101, None)]);
        assert_eq!(ring.progress(101, 0), Ok(true));
        assert_eq!(ring.begin(101), Ok(RefBegun::Later));
        ring.add_credits(name(100), 2).unwrap();
        for next in [101, 100] {
            ring.read(1).unwrap();
            assert_eq!(tasks(&mut ring), [RefTask::Go(next, None)]);
            assert_eq!(ring.progress(next, 0), Ok(true));
        }
    }

    #[test]
    fn fos_71r7_a_buffer_serves_again_only_when_it_is_given_back() {
        let mut ring = ring(8, true, &[1]);
        ring.publish(RefEntry {
            pool: Some(0),
            ..multishot(9)
        });
        enter_and_rest(&mut ring);
        let buffer = |generation| RefBuffer {
            pool: 0,
            index: 0,
            generation,
        };
        assert_eq!(ring.begin(100), Ok(RefBegun::Go(Some(buffer(1)))));
        assert_eq!(ring.rest(100), Ok(true), "there was nothing");
        assert_eq!(ring.begin(100), Ok(RefBegun::Go(Some(buffer(1)))));
        assert_eq!(ring.give_back(buffer(1)), Err(RefCode::StaleToken));
        assert_eq!(ring.progress(100, 64), Ok(true));
        assert_eq!(ring.read(1).unwrap()[0].buffer, Some(buffer(1)));
        assert_eq!(ring.begin(100), Ok(RefBegun::Later), "its reader has it");
        assert!(!ring.is_short_of_places());
        assert_eq!(ring.give_back(buffer(2)), Err(RefCode::StaleToken));
        assert_eq!(ring.give_back(buffer(1)), Ok(()));
        assert_eq!(ring.give_back(buffer(1)), Err(RefCode::StaleToken));
        assert_eq!(tasks(&mut ring), [RefTask::Go(100, Some(buffer(2)))]);
        assert_eq!(ring.progress(100, 64), Ok(true));
        assert_eq!(ring.cancel(name(100)), Ok(0));
        assert_eq!(ring.give_back(buffer(2)), Ok(()), "also after the end");
    }

    #[test]
    fn fos_ks0q_a_unit_is_taken_as_a_whole_or_not_at_all() {
        let mut ring = ring(4, false, &[]);
        ring.publish(linked(RefKind::Work));
        ring.publish(linked(RefKind::Work));
        ring.publish(entry(RefKind::Work));
        assert_eq!(ring.take(2), Ok(RefTaken::Wide(3)));
        enter(&mut ring);
        ring.publish(linked(RefKind::Nop));
        let refused = RefTaken::Done {
            members: 1,
            accepted: 0,
        };
        assert_eq!(ring.take(8), Ok(refused), "its end is missing");
        let bad = RefEnd::Err(RefCode::InvalidArgument);
        assert_eq!(read(&mut ring), [(103, bad, 0)]);
        ring.publish(linked(RefKind::Nop));
        ring.publish(entry(RefKind::Nop));
        assert_eq!(ring.take(8), Ok(RefTaken::Full(2)));
        assert_eq!((ring.unread(), ring.promised()), (0, 3));
        ring.cancel(name(100)).unwrap();
        read(&mut ring);
        assert_eq!(enter(&mut ring), RefTaken::Empty);
        assert_eq!(read(&mut ring), [(104, OK, 0), (105, OK, 0)]);

        // A timer without its operation, and an operation without its timer.
        let paired = |kind| RefEntry {
            pair: true,
            ..entry(kind)
        };
        let nop = entry(RefKind::Nop);
        let timer = entry(RefKind::LinkTimeout);
        let lost = cancelled(CancelKind::RaceLost);
        for (first, second, ends) in [
            (timer, nop, [bad, OK]),
            (paired(RefKind::Work), nop, [bad, bad]),
        ] {
            ring.publish(first);
            ring.publish(second);
            assert_eq!(enter(&mut ring), RefTaken::Empty);
            let found: Vec<_> = read(&mut ring).iter().map(|record| record.1).collect();
            assert_eq!(found, ends);
        }

        // A pair in which nothing can take long is a whole unit, and its first member is refused.
        ring.publish(paired(RefKind::Nop));
        ring.publish(timer);
        let unit = RefTaken::Unit {
            first: 110,
            members: 2,
        };
        assert_eq!(ring.take(8), Ok(unit));
        assert_eq!(ring.accept(&[None; 2]), Ok(1));
        assert_eq!(read(&mut ring), [(110, bad, 0), (111, lost, 0)]);
    }

    #[test]
    fn fos_ks0q_a_chain_that_is_too_long_ends_the_ring() {
        let mut ring = ring(4, false, &[]);
        ring.publish(entry(RefKind::Work));
        enter_and_rest(&mut ring);
        for _ in 0..5 {
            ring.publish(linked(RefKind::Nop));
        }
        assert_eq!(ring.take(8), Err(RefCode::LimitExceeded));
        assert_eq!(ring.take(8), Err(RefCode::BadState));
        assert_eq!(ring.sweep(), Ok(true));
        assert_eq!(ring.sweep(), Ok(false));
        let shutdown = cancelled(CancelKind::Shutdown);
        assert_eq!(read(&mut ring), [(100, shutdown, 0)]);
        assert!(ring.is_quiet());
    }

    #[test]
    fn fos_mw0o_nobody_waits_for_records_that_cannot_come() {
        let mut ring = ring(8, true, &[]);
        ring.publish(multishot(3));
        enter_and_rest(&mut ring);
        assert_eq!(ring.wait(9), Err(RefCode::InvalidArgument));
        assert_eq!(ring.wait(0), Ok(RefWait::Enough));
        assert_eq!(ring.wait(5), Ok(RefWait::Never), "three events and the end");
        assert_eq!(ring.wait(4), Ok(RefWait::Sleep));
        assert_eq!(tasks(&mut ring), []);
        ring.finish(100, OK, 0).unwrap();
        assert_eq!(tasks(&mut ring), [over(100, false), RefTask::Wake]);
        assert_eq!(ring.wait(1), Ok(RefWait::Enough));

        ring.publish(entry(RefKind::Work));
        enter_and_rest(&mut ring);
        assert_eq!(ring.wait(2), Ok(RefWait::Sleep));
        ring.finish(101, OK, 0).unwrap();
        assert_eq!(tasks(&mut ring), [over(101, false), RefTask::Wake]);
        assert_eq!(tasks(&mut ring), [], "one wake for one wait");
    }

    #[test]
    fn fos_mw0o_a_closed_ring_ends_all_that_it_has_taken() {
        let mut ring = ring(8, false, &[]);
        ring.publish(entry(RefKind::Work));
        ring.publish(linked(RefKind::Work));
        ring.publish(entry(RefKind::Work));
        ring.publish(entry(RefKind::Work));
        enter(&mut ring);
        assert_eq!(ring.next_task(), Some(RefTask::Start(100)));
        ring.hold(100).unwrap();
        ring.publish(entry(RefKind::Nop));
        ring.close(CancelKind::ParentCancelled);
        assert_eq!(ring.cancel(name(100)), Err(RefCode::BadState));
        let left = [over(101, false), over(103, false), over(102, false)];
        assert_eq!(tasks(&mut ring), left, "nothing starts any more");
        assert_eq!(ring.sweep(), Ok(true));
        assert_eq!(ring.sweep(), Ok(false));
        assert!(!ring.is_quiet());
        assert_eq!(tasks(&mut ring), [RefTask::Stop(100)]);
        ring.finish(100, OK, 7).unwrap();
        assert!(ring.is_quiet());
        let parent = cancelled(CancelKind::ParentCancelled);
        let exit = cancelled(CancelKind::LinkedExit);
        let expected = [
            (101, parent, 0),
            (102, exit, 0),
            (103, parent, 0),
            (100, parent, 7),
        ];
        assert_eq!(read(&mut ring), expected);
    }

    #[test]
    fn fos_hfgw_a_poller_does_not_sleep_beside_an_entry() {
        let mut ring = ring(4, false, &[]);
        assert!(ring.needs_a_call());
        ring.poll();
        assert!(!ring.needs_a_call());
        ring.publish(entry(RefKind::Work));
        assert!(!ring.rest_poller(), "there is an entry");
        enter_and_rest(&mut ring);
        assert!(ring.rest_poller());
        assert!(ring.needs_a_call());
        assert!(ring.call_poller());
        assert!(!ring.call_poller(), "it needs one wake");

        // It may sleep if only the owner can make room.
        for _ in 0..3 {
            ring.publish(entry(RefKind::Nop));
        }
        enter(&mut ring);
        ring.publish(entry(RefKind::Nop));
        assert_eq!(ring.take(8), Ok(RefTaken::Full(1)));
        assert!(ring.rest_poller());
        assert!(ring.is_short_of_places());
        let left = [over(101, false), over(102, false), over(103, false)];
        assert_eq!(tasks(&mut ring), left);
        ring.read(1).unwrap();
        assert!(!ring.is_short_of_places());
        // Whoever sees the room tells it, because nothing shows that it has rested for that.
        assert_eq!(tasks(&mut ring), [RefTask::WakePoller]);
        assert_eq!(tasks(&mut ring), []);
        assert!(!ring.needs_a_call());
        assert!(!ring.rest_poller());
        enter(&mut ring);
        assert!(ring.rest_poller());
        assert!(ring.close(CancelKind::User), "it has to see that");
        assert!(!ring.rest_poller());
    }
}
