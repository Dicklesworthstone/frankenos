//! `NUC.02` G1 (`fos-twuo4`): several CPUs use the same regions, and `fos-reference` takes each of
//! their steps at the moment when it takes effect (`docs/spec/nucleus-objects.md`, "Several
//! processors").
//!
//! A step holds all of its locks at that moment, so the order in which the lab hears of the steps is
//! the order in which they happened. Every answer has to be the one that the model gave then.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::mem;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Mutex, MutexGuard, PoisonError};

use fos_frame_sync::{AllocBudget, AtomicIrqMask, CpuLockState, LockClass, NoopYield, YieldHook};
use fos_lab::cpu::{self, ScheduleMode};
use fos_nucleus_region::shared::{
    At, Claim, Cleaned, ConsumerKey, ConsumerKind, CountTables, CreateOptions, Derive, Destination,
    EntryFlags, Evidence, Found, GuestKey, HandleValue, Host, MAX_REGION_DEPTH, MemberKey,
    ObjectKey, ObjectKind, Opening, Payer, PermitKey, RegionKey, RegionPhase, RegionResult,
    RegionTree, RegionView, Registration, Revoked, Rights, Step, TableKey, Taken, Use,
};
use fos_nucleus_region::{
    Budget, CancelKind, CancelRequest, CancelSubReason, CleanupState, ObligationKind, RegionError,
    RegionOutcome, Traffic,
};
use fos_reference::several::consumers::{Left, Part, Stage};
use fos_reference::several::objects::{Condition, Goal, Kind, Marks, Name, Thing};
use fos_reference::several::{Life, Member, Told};
use fos_reference::{self as model, GuestId, Model, Op, Phase, Refusal};

use crate::frm04::LabYield;
use crate::minimize::DetRng;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub tally: BTreeMap<&'static str, u64>,
    pub fault: Option<String>,
}

#[derive(Clone, Copy, Debug)]
enum What {
    Open(MemberKey, u64, Budget, Option<u64>),
    OpenWithHandle(MemberKey, Opening, Destination),
    GiveUp(RegionKey),
    Join(RegionKey, u64),
    Spend(MemberKey, u64, u64, Traffic),
    SpendAsGuest(GuestKey, u64, Traffic),
    SpendCleanup(MemberKey, u64),
    Enter(MemberKey, RegionKey),
    Leave(GuestKey),
    /// The kernel ends the stay, because the time of the region is up.
    CutShort(GuestKey),
    Reserve(MemberKey, ObligationKind, u64),
    Settle(PermitKey, bool),
    Queue(Payer),
    EndTurn(PermitKey, bool),
    Cancel(RegionKey, CancelRequest),
    /// The thread that cancels is ended before it has told anybody.
    BeginCancel(RegionKey, CancelRequest),
    /// Somebody else goes on with the walk.
    Tell(RegionKey, usize),
    Drain(RegionKey, Option<u64>),
    /// The thread that lets a region drain is ended before it has told anybody that there is no
    /// time.
    BeginDrain(RegionKey, Option<u64>),
    Expire(RegionKey),
    Finish(MemberKey),
    Exit(MemberKey),
    Finalize(RegionKey),
    Clean(RegionKey, usize),
    Close(RegionKey),
    Look(RegionKey),
    NextLook(RegionKey),
    /// With so many slots, and so many generations in each.
    MakeTable(RegionKey, u32, u32),
    Create(MemberKey, TableKey, RegionKey, CreateOptions),
    Use(MemberKey, TableKey, HandleValue, Deed),
    Installed(ConsumerKey),
    DeviceDone(ConsumerKey),
    GiveBack(MemberKey, ConsumerKey),
    Take(Revoked),
    End(ConsumerKey),
}

/// What a member does with a handle.
#[derive(Clone, Copy, Debug)]
enum Deed {
    Find(Option<ObjectKind>, Rights),
    Write(u64),
    Duplicate(Rights),
    Replace(Rights),
    Transfer(Destination),
    DuplicateTo(Destination),
    Rehome(RegionKey),
    Derive(Derive),
    IsRetired,
    Register(Use),
    Resume(ConsumerKey),
    Revoke,
    Release,
    /// To the region that this other handle names.
    Promote(HandleValue),
    /// These want a handle to a region.
    Cancel(CancelRequest),
    BeginCancel(CancelRequest),
    Result,
}

impl What {
    const fn class(&self) -> &'static str {
        match self {
            Self::Open(..) => "open",
            Self::OpenWithHandle(..) => "open with a handle",
            Self::GiveUp(_) => "give up",
            Self::Join(..) => "join",
            Self::Spend(..) => "spend",
            Self::SpendAsGuest(..) => "spend as a guest",
            Self::SpendCleanup(..) => "spend cleanup",
            Self::Enter(..) => "enter",
            Self::Leave(_) => "leave",
            Self::CutShort(_) => "cut a stay short",
            Self::Reserve(..) => "reserve",
            Self::Settle(..) => "settle",
            Self::Queue(_) => "queue a turn",
            Self::EndTurn(..) => "end a turn",
            Self::Cancel(..) => "cancel",
            Self::BeginCancel(..) => "begin to cancel",
            Self::Tell(..) => "go on with a cancel",
            Self::Drain(..) => "drain",
            Self::BeginDrain(..) => "begin to drain",
            Self::Expire(_) => "expire",
            Self::Finish(_) => "finish",
            Self::Exit(_) => "exit",
            Self::Finalize(_) => "finalize",
            Self::Clean(..) => "clean",
            Self::Close(_) => "close",
            Self::Look(_) => "look",
            Self::NextLook(_) => "when to look next",
            Self::MakeTable(..) => "make a table",
            Self::Create(..) => "create",
            Self::Use(.., deed) => match deed {
                Deed::Find(..) => "find",
                Deed::Write(_) => "write",
                Deed::Duplicate(_) => "duplicate",
                Deed::Replace(_) => "replace",
                Deed::Transfer(_) => "transfer",
                Deed::DuplicateTo(_) => "duplicate to",
                Deed::Rehome(_) => "re-home",
                Deed::Derive(_) => "derive",
                Deed::IsRetired => "ask a revoker",
                Deed::Register(_) => "register",
                Deed::Resume(_) => "resume a device",
                Deed::Revoke => "revoke",
                Deed::Release => "release",
                Deed::Promote(_) => "promote",
                Deed::Cancel(_) => "cancel by a handle",
                Deed::BeginCancel(_) => "begin to cancel by a handle",
                Deed::Result => "result by a handle",
            },
            Self::Installed(_) => "installed",
            Self::DeviceDone(_) => "a device is done",
            Self::GiveBack(..) => "give back a use",
            Self::Take(_) => "take what was revoked",
            Self::End(_) => "end a use",
        }
    }
}

/// What a call gives back, as far as the model knows it.
#[derive(Clone, Debug, PartialEq)]
enum Got {
    Done,
    Leaked(u64),
    Closed(RegionResult),
    View(Box<RegionView>),
    Region(RegionKey),
    Opened(RegionKey, HandleValue),
    Member(MemberKey),
    Guest(GuestKey),
    Permit(PermitKey),
    Table(TableKey),
    Handle(HandleValue),
    Found(Box<Found>),
    /// The new handle and its revoker.
    Derived(HandleValue, HandleValue),
    Consumer(ConsumerKey),
    /// Whether it was revoked in the meantime.
    Installed(bool),
    /// With the value of its object.
    Claimed(ConsumerKey, u64),
    InUse,
    Nothing,
    Retired(bool),
    /// Whether the object went with the handle.
    Ended(bool),
    Revoked(Revoked),
    /// Whether nothing is left. If something is, all of it can be in use.
    Clean(bool),
    /// Whether a walk has come to its end.
    Told(bool),
    NextLook(Option<u64>),
}

type Answer = Result<Got, RegionError>;

struct Call {
    what: What,
    /// What the model said when the call took effect.
    answer: Option<Answer>,
    /// The name that the model gave to a new thing.
    made: usize,
    /// What the model has revoked.
    part: Option<Part>,
    leaked: u64,
    /// It has found the region that is to own a handle in its place.
    seen: bool,
    /// The number of events before it.
    began: u64,
}

struct Working {
    key: ConsumerKey,
    id: usize,
    /// What it stands for is there.
    works: bool,
}

struct World {
    model: Model,
    clock: u64,
    rng: DetRng,
    regions: BTreeMap<u64, usize>,
    members: Vec<(MemberKey, Member, u64)>,
    guests: Vec<(GuestKey, GuestId)>,
    permits: Vec<(PermitKey, usize)>,
    tables: Vec<(TableKey, usize)>,
    objects: Vec<(ObjectKey, usize)>,
    consumers: Vec<Working>,
    parts: Vec<(Revoked, Part)>,
    calls: Vec<Option<Call>>,
    done: Vec<bool>,
    /// What each CPU has locked, by the rules of `docs/spec/locking.md`.
    locks: Vec<CpuLockState>,
    /// The record that the last step of each CPU has to leave.
    owed: Vec<Option<Evidence>>,
    /// The campaign is over, and nobody else is there.
    alone: bool,
    /// Cancels whose walk nobody has finished yet, and when they began.
    walks: Vec<(RegionKey, Told, u64)>,
    /// What each region has been told, and when.
    history: BTreeMap<usize, Vec<(u64, Told)>>,
    /// What each region has to pass on to those below it. Its own deadline is not among that.
    passed_on: BTreeMap<usize, Told>,
    woken: BTreeMap<u64, u64>,
    /// The same for those that have to enter the kernel, because the time of a region is up.
    called_up: BTreeMap<u64, u64>,
    /// Those that were in a region when its time was up. The kernel calls up nobody else.
    out_of_time: BTreeSet<u64>,
    /// Regions that had heard that there is no time before they began to drain, as long as nobody
    /// has finished their walk.
    began_late: BTreeSet<usize>,
    events: u64,
    tally: BTreeMap<&'static str, u64>,
    fault: Option<String>,
}

const fn error(refusal: Refusal) -> RegionError {
    match refusal {
        Refusal::Exhausted => RegionError::Exhausted,
        Refusal::DeadlineElapsed => RegionError::DeadlineElapsed,
        Refusal::ClockRegression => RegionError::ClockRegression,
        Refusal::Closing => RegionError::Closing,
        Refusal::Busy => RegionError::Busy,
        Refusal::ForcedFinalizationRequired => RegionError::ForcedFinalizationRequired,
        Refusal::WrongPhase => RegionError::WrongPhase,
        Refusal::NoRegion => RegionError::NoRegion,
        Refusal::NoTicket => RegionError::NoTicket,
        Refusal::Settled => RegionError::Settled,
        Refusal::Stale => RegionError::Stale,
        Refusal::Revoked => RegionError::Revoked,
        Refusal::Denied => RegionError::Denied,
        Refusal::NoTable => RegionError::NoTable,
        Refusal::NoSlot => RegionError::NoSlot,
        Refusal::WrongKind => RegionError::WrongKind,
        Refusal::TooDeep => RegionError::TooDeep,
    }
}

const MODEL_KINDS: [model::CancelKind; 11] = [
    model::CancelKind::User,
    model::CancelKind::Timeout,
    model::CancelKind::Deadline,
    model::CancelKind::PollQuota,
    model::CancelKind::CostBudget,
    model::CancelKind::FailFast,
    model::CancelKind::RaceLost,
    model::CancelKind::LinkedExit,
    model::CancelKind::ParentCancelled,
    model::CancelKind::ResourceUnavailable,
    model::CancelKind::Shutdown,
];

fn to_model(request: CancelRequest) -> model::CancelRequest {
    model::CancelRequest {
        kind: MODEL_KINDS[usize::from(request.kind.canonical_rank())],
        sub_reason: request.sub_reason.map(|sub| match sub {
            CancelSubReason::Revoked => model::CancelSubReason::Revoked,
            CancelSubReason::OutOfMemory => model::CancelSubReason::OutOfMemory,
            CancelSubReason::ComponentFault => model::CancelSubReason::ComponentFault,
        }),
    }
}

fn from_model(request: model::CancelRequest) -> CancelRequest {
    CancelRequest {
        kind: CancelKind::ALL[usize::from(request.kind.canonical_rank())],
        sub_reason: request.sub_reason.map(|sub| match sub {
            model::CancelSubReason::Revoked => CancelSubReason::Revoked,
            model::CancelSubReason::OutOfMemory => CancelSubReason::OutOfMemory,
            model::CancelSubReason::ComponentFault => CancelSubReason::ComponentFault,
        }),
    }
}

const fn traffic(of: Traffic) -> model::Traffic {
    model::Traffic {
        io_bytes: of.io_bytes,
        io_ops: of.io_ops,
        network_bytes: of.network_bytes,
        audit_bytes: of.audit_bytes,
    }
}

const fn traffic_back(of: model::Traffic) -> Traffic {
    Traffic {
        io_bytes: of.io_bytes,
        io_ops: of.io_ops,
        network_bytes: of.network_bytes,
        audit_bytes: of.audit_bytes,
    }
}

const fn budget(of: Budget) -> model::Budget {
    model::Budget {
        cost: of.cost,
        cpu: of.cpu,
        traffic: traffic(of.traffic),
        memory_guarantee: of.memory_guarantee,
        memory_limit: of.memory_limit,
        priority_ceiling: of.priority_ceiling,
        deadline: of.deadline,
    }
}

/// The kinds that the model knows.
const KINDS: [(ObjectKind, Kind); 6] = [
    (ObjectKind::MemoryObject, Kind::Memory),
    (ObjectKind::ValueCell, Kind::Value),
    (ObjectKind::ReplyToken, Kind::Reply),
    (ObjectKind::Lease, Kind::Lease),
    (ObjectKind::Revoker, Kind::Revoker),
    (ObjectKind::Region, Kind::Region),
];

const RIGHTS: [(Rights, model::Rights); 12] = [
    (Rights::READ, model::Rights::READ),
    (Rights::WRITE, model::Rights::WRITE),
    (Rights::DUPLICATE, model::Rights::DUPLICATE),
    (Rights::REVOKE, model::Rights::REVOKE),
    (Rights::TRANSFER, model::Rights::TRANSFER),
    (Rights::REHOME, model::Rights::REHOME),
    (Rights::DERIVE_REVOCABLE, model::Rights::DERIVE),
    (Rights::INSPECT, model::Rights::INSPECT),
    (Rights::WAIT, model::Rights::WAIT),
    (Rights::MAP_READ, model::Rights::MAP),
    (Rights::DMA_READ, model::Rights::DMA),
    (Rights::ACCEPT_ENTRY, model::Rights::ACCEPT_ENTRY),
];

const fn needed(kind: ConsumerKind) -> model::Rights {
    match kind {
        ConsumerKind::Mapping => model::Rights::MAP,
        ConsumerKind::IoBuffer => model::Rights::READ,
        ConsumerKind::DeviceDma => model::Rights::DMA,
    }
}

fn model_kind(kind: ObjectKind) -> Kind {
    let found = KINDS.iter().find(|(real, _)| *real == kind);
    found.expect("the scripts use no other kind").1
}

fn model_rights(rights: Rights) -> model::Rights {
    let has = RIGHTS.iter().filter(|(real, _)| rights.contains(*real));
    has.fold(model::Rights::NONE, |all, (_, one)| all.with(*one))
}

fn rights_back(rights: model::Rights) -> Rights {
    let has = RIGHTS.iter().filter(|(_, one)| rights.has(*one));
    has.fold(Rights::NONE, |all, (real, _)| all.union(*real))
}

const fn model_marks(flags: EntryFlags) -> Marks {
    Marks {
        borrowed: flags.borrowed,
        per_activation: flags.per_activation,
        once: flags.one_shot,
        registered: flags.registered,
        custody: flags.custody_bound,
        nondelegable: flags.nondelegable,
    }
}

const fn flags_back(marks: Marks) -> EntryFlags {
    EntryFlags {
        borrowed: marks.borrowed,
        per_activation: marks.per_activation,
        one_shot: marks.once,
        registered: marks.registered,
        custody_bound: marks.custody,
        nondelegable: marks.nondelegable,
    }
}

const fn model_handle(handle: HandleValue) -> model::Handle {
    model::Handle {
        slot: handle.slot,
        generation: handle.generation.0,
    }
}

const fn handle_back(handle: model::Handle) -> Got {
    Got::Handle(HandleValue::new(handle.slot, handle.generation))
}

impl World {
    fn blame(&mut self, detail: impl FnOnce() -> String) {
        if self.fault.is_none() {
            self.fault = Some(detail());
        }
    }

    fn count(&mut self, class: &'static str) {
        *self.tally.entry(class).or_default() += 1;
    }

    fn region(&self, key: RegionKey) -> Result<usize, Refusal> {
        let id = self.regions.get(&key.pack());
        id.copied().ok_or(Refusal::NoRegion)
    }

    fn member(&self, key: MemberKey) -> Result<Member, Refusal> {
        self.region(key.region)?;
        let mut members = self.members.iter();
        let found = members.find(|(other, ..)| *other == key);
        found.map(|(_, who, _)| *who).ok_or(Refusal::Stale)
    }

    fn guest(&self, key: GuestKey) -> Result<GuestId, Refusal> {
        let mut guests = self.guests.iter();
        let found = guests.find(|(other, _)| *other == key);
        found.map(|(_, id)| *id).ok_or(Refusal::Stale)
    }

    fn permit(&self, key: PermitKey) -> Result<usize, Refusal> {
        let mut permits = self.permits.iter();
        let found = permits.find(|(other, _)| *other == key);
        found.map(|(_, id)| *id).ok_or(Refusal::Settled)
    }

    fn table(&self, key: TableKey) -> usize {
        let found = self.tables.iter().find(|(other, _)| *other == key);
        found.expect("the scripts use tables that were made").1
    }

    fn object(&self, key: ObjectKey) -> Result<usize, Refusal> {
        let found = self.objects.iter().find(|(other, _)| *other == key);
        found.map(|(_, id)| *id).ok_or(Refusal::Stale)
    }

    fn consumer(&self, key: ConsumerKey) -> Result<usize, Refusal> {
        let found = self.consumers.iter().find(|one| one.key == key);
        found.map(|one| one.id).ok_or(Refusal::Stale)
    }

    fn part(&self, revoked: Revoked) -> Part {
        let found = self.parts.iter().find(|(other, _)| *other == revoked);
        found.expect("the scripts take what was revoked").1
    }

    /// The claim to this consumer says what its object holds now.
    fn claim_to(&self, key: ConsumerKey) -> Result<Got, Refusal> {
        let object = self.model.consumers()[self.consumer(key)?].object;
        Ok(Got::Claimed(key, self.model.things()[object].value))
    }

    /// Somebody takes down what a consumer stands for.
    fn take_down(&mut self, cpu: usize, key: ConsumerKey) {
        if self.locks[cpu].hold_count() != 0 {
            self.blame(|| format!("CPU {cpu} takes {key:?} down beneath a lock"));
        }
        let stages = self.model.consumers();
        let mut found = self.consumers.iter_mut().filter(|one| one.key == key);
        let claimed = found.next().is_some_and(|one| {
            let stage = stages[one.id];
            let claimed = stage.stage == Stage::Claimed && one.works;
            one.works = false;
            claimed
        });
        if !claimed {
            self.blame(|| format!("CPU {cpu} takes {key:?} down and has no claim to it"));
        }
    }

    fn end_use(&mut self, key: ConsumerKey) -> Result<(), Refusal> {
        if self.consumers.iter().any(|one| one.key == key && one.works) {
            self.blame(|| format!("{key:?} ends and is still there"));
        }
        self.model.end_use(self.consumer(key)?)
    }

    /// Whether this region still has something that its cleanup takes away.
    fn has_left(&self, id: usize) -> bool {
        let held = self.model.holdings(id);
        let children = self.model.state().accounts.iter().enumerate();
        let mut children = children.filter(|(_, child)| child.parent == Some(id));
        held.names + held.things + held.consumers != 0
            || children.any(|(child, _)| self.model.is_kept(child))
    }

    /// The consumers that the cleanup of this region takes down.
    fn to_clean(&self, id: usize) -> Vec<usize> {
        let things = self.model.things();
        let all = self.model.consumers().iter().enumerate();
        let some = all.filter(|(_, one)| {
            one.stage != Stage::Ended && (one.region == id || things[one.object].home == id)
        });
        some.map(|(consumer, _)| consumer).collect()
    }

    /// Whether everything that this region still has waits for a device or for a claim.
    fn all_in_use(&self, id: usize) -> bool {
        let users = self.to_clean(id);
        let consumers = self.model.consumers();
        let mut things = self.model.things().iter().enumerate();
        let unused = things.any(|(thing, one)| {
            let there = one.home == id && one.condition != Condition::Gone;
            there && self.model.users((thing, None)).is_empty()
        });
        !unused
            && !users.is_empty()
            && self.model.holdings(id).names == 0
            && !users.iter().any(|&user| consumers[user].can_be_claimed())
    }

    /// Whether the way up from this region leads to that other one.
    fn lies_below(&self, region: RegionKey, above: RegionKey) -> bool {
        let (Ok(mut id), Ok(above)) = (self.region(region), self.region(above)) else {
            return false;
        };
        while let Some(parent) = self.model.state().accounts[id].parent {
            if parent == above {
                return true;
            }
            id = parent;
        }
        false
    }

    fn key(&self, region: usize) -> RegionKey {
        let found = self.regions.iter().find(|(_, id)| **id == region);
        RegionKey::unpack(*found.expect("the model has no other regions").0)
    }

    fn found(&self, name: Name, thing: Thing) -> Found {
        let object = self.objects.iter().find(|(_, id)| *id == name.object);
        let kind = KINDS.iter().find(|(_, kind)| *kind == thing.kind);
        Found {
            object: object.expect("the model has no other objects").0,
            kind: kind.expect("the model has no other kinds").0,
            home: self.key(thing.home),
            owner: self.key(name.owner),
            rights: rights_back(name.rights),
            flags: flags_back(name.marks),
            label: thing.label,
            value: thing.value,
            page_charge: thing.pages,
            sealed_executable: false,
            region: thing.region.map(|id| self.key(id)),
        }
    }

    fn goal(&self, to: Destination) -> Result<Goal, Refusal> {
        Ok(Goal {
            table: self.table(to.table),
            owner: self.region(to.owner)?,
            mask: model_rights(to.mask),
        })
    }

    fn cancel(&mut self, id: usize, request: CancelRequest) -> Result<(), Refusal> {
        let request = to_model(request);
        self.model.cancel_one(id, request)?;
        self.heard(id, Told::new(request));
        Ok(())
    }

    /// The numbers of what it has made and revoked go to `made` and `part`.
    fn use_handle(
        &mut self,
        (made, part, seen): (&mut usize, &mut Option<Part>, bool),
        who: MemberKey,
        table: TableKey,
        handle: HandleValue,
        deed: Deed,
    ) -> Result<Got, Refusal> {
        let by = (self.member(who)?, self.table(table), model_handle(handle));
        let named = |world: &Self, rights| {
            let (_, thing) = world.model.find(by, Some(Kind::Region), rights)?;
            Ok(thing.region.expect("a Region object stands for a region"))
        };
        match deed {
            Deed::Find(kind, rights) => {
                let kind = kind.map(model_kind);
                let (name, thing) = self.model.find(by, kind, model_rights(rights))?;
                return Ok(Got::Found(Box::new(self.found(name, thing))));
            }
            Deed::Write(value) => self.model.write_value(by, value)?,
            Deed::Duplicate(mask) => {
                return self.model.copy(by, model_rights(mask)).map(handle_back);
            }
            Deed::Replace(mask) => {
                return self.model.narrow(by, model_rights(mask)).map(handle_back);
            }
            Deed::Transfer(to) => {
                let to = self.goal(to)?;
                return self.model.pass(by, to, false, seen).map(handle_back);
            }
            Deed::DuplicateTo(to) => {
                let to = self.goal(to)?;
                return self.model.pass(by, to, true, seen).map(handle_back);
            }
            Deed::Rehome(to) => {
                let to = self.region(to)?;
                self.model.move_home(by, to)?;
            }
            Deed::Derive(new) => {
                let mask = model_rights(new.mask);
                let (revoker, derived, power) = self.model.derive(by, mask, new.unmaps)?;
                *made = revoker;
                let real = |h: model::Handle| HandleValue::new(h.slot, h.generation);
                return Ok(Got::Derived(real(derived), real(power)));
            }
            Deed::IsRetired => return self.model.is_retired(by).map(Got::Retired),
            Deed::Register(new) => {
                let region = self.region(new.region)?;
                let needs = needed(new.kind);
                *made = self.model.register(by, needs, region, new.device)?;
            }
            Deed::Resume(key) => {
                let id = self.consumers.iter().find(|one| one.key == key);
                let id = id.expect("the scripts name consumers that were made").id;
                self.model.device_resumes(by, id)?;
            }
            Deed::Revoke => {
                let revoked = self.model.revoke(by)?;
                *part = Some(revoked);
                return Ok(Got::Retired(self.model.users(revoked).is_empty()));
            }
            Deed::Release => return self.model.release(by).map(Got::Ended),
            Deed::Promote(to) => self.model.promote(by, model_handle(to))?,
            Deed::Cancel(request) => {
                *made = named(self, model::Rights::WRITE)?;
                self.cancel(*made, request)?;
            }
            Deed::BeginCancel(request) => {
                let id = named(self, model::Rights::WRITE)?;
                self.cancel(id, request)?;
                return Ok(Got::Region(self.key(id)));
            }
            Deed::Result => {
                let id = named(self, model::Rights::READ)?;
                if self.model.state().accounts[id].phase != Phase::Closed {
                    return Err(Refusal::WrongPhase);
                }
                return Ok(Got::Closed(self.result(id)));
            }
        }
        Ok(Got::Done)
    }

    fn result(&self, id: usize) -> RegionResult {
        let account = &self.model.state().accounts[id];
        let leaked = self.model.leaked(id) as u64;
        let below = self.model.state().accounts.iter().enumerate();
        let below = below.filter(|(_, a)| a.parent == Some(id) && a.phase == Phase::Closed);
        let below = below.map(|(child, _)| {
            let result = self.result(child);
            result.leaked + result.leaked_below
        });
        RegionResult {
            outcome: match account.first_cancel {
                Some(kind) => {
                    RegionOutcome::Cancelled(from_model(model::CancelRequest::of(kind)).kind)
                }
                None if leaked > 0 => RegionOutcome::Faulted,
                None => RegionOutcome::Ok,
            },
            cause: account.active_cancel().map(from_model),
            spent: account.spent,
            cpu_spent: account.cpu_spent,
            traffic_spent: traffic_back(account.traffic_spent),
            leaked,
            leaked_below: below.sum(),
            forced: self.model.forced(id),
        }
    }

    fn view(&self, id: usize) -> RegionView {
        let state = self.model.state();
        let account = &state.accounts[id];
        let grant = account.grant;
        let held = self.model.holdings(id);
        RegionView {
            phase: match account.phase {
                Phase::Open => RegionPhase::Open,
                Phase::Closing => RegionPhase::Closing,
                Phase::Draining => RegionPhase::Draining,
                Phase::Finalizing => RegionPhase::Finalizing,
                Phase::Closed => RegionPhase::Closed,
            },
            cause: account.active_cancel().map(from_model),
            cleanup: match account.cleanup {
                model::Cleanup::Untimed => CleanupState::Untimed,
                model::Cleanup::PendingUntil(until) => CleanupState::PendingUntil(until),
                model::Cleanup::GuestsUntil(until) => CleanupState::GuestsUntil(until),
                model::Cleanup::Finished => CleanupState::Finished,
                model::Cleanup::Expired => CleanupState::Expired,
            },
            grant: Budget {
                cost: grant.cost,
                cpu: grant.cpu,
                traffic: traffic_back(grant.traffic),
                memory_guarantee: grant.memory_guarantee,
                memory_limit: grant.memory_limit,
                priority_ceiling: grant.priority_ceiling,
                deadline: grant.deadline,
            },
            free: account.free,
            spent: account.spent,
            escrow: account.escrow,
            memory_unassigned: account.memory_unassigned,
            memory_local: account.memory_local,
            load: self.model.load(id),
            cpu_free: account.cpu_free,
            cpu_grace: account.cpu_grace,
            cpu_protected: account.cpu_protected,
            cpu_spent: account.cpu_spent,
            traffic_free: traffic_back(account.traffic_free),
            traffic_spent: traffic_back(account.traffic_spent),
            children: self.model.children(id).len(),
            members: self.model.members(id).len(),
            visitors: {
                let guests = state.guests.iter();
                guests.filter(|g| g.active && g.region == id).count()
            },
            unsettled: self.model.unsettled(id),
            leaked: self.model.leaked(id) as u64,
            names: self.model.names(id) as u32,
            tables: held.tables,
            owns: held.names,
            objects: held.things,
            consumers: held.consumers,
        }
    }

    /// The model does what a CPU has asked for.
    fn ask_model(&mut self, cpu: usize, what: What) -> Result<Got, Refusal> {
        let mut made = 0;
        let mut part = None;
        let seen = self.calls[cpu].as_ref().is_some_and(|call| call.seen);
        let got = match what {
            What::Open(who, _, grant, grace) => {
                made = self
                    .model
                    .open_below(self.member(who)?, budget(grant), grace)?;
                Got::Done
            }
            What::OpenWithHandle(who, new, to) => {
                let (who, to) = (self.member(who)?, self.goal(to)?);
                let grant = budget(new.grant);
                let opened = self
                    .model
                    .open_with_handle(who, grant, new.grace, to, seen)?;
                made = opened.0;
                handle_back(opened.2)
            }
            What::GiveUp(region) => {
                self.model.give_up(self.region(region)?)?;
                Got::Done
            }
            What::Join(region, _) => {
                made = self.model.join(self.region(region)?)?.index;
                Got::Done
            }
            What::Spend(who, cost, cpu, amount) => {
                let who = self.member(who)?;
                self.model.spend(who, cost, cpu, traffic(amount))?;
                Got::Done
            }
            What::SpendAsGuest(guest, cpu, amount) => {
                let guest = self.guest(guest)?;
                self.model.spend_as_guest(guest, cpu, traffic(amount))?;
                Got::Done
            }
            What::SpendCleanup(who, cpu) => {
                self.model.spend_cleanup(self.member(who)?, cpu)?;
                Got::Done
            }
            What::Enter(who, region) => {
                let who = self.member(who)?;
                made = match self.region(region) {
                    Ok(region) => self.model.enter(who, region)?.0,
                    // The home comes first.
                    Err(gone) => {
                        self.model.enter(who, usize::MAX)?;
                        return Err(gone);
                    }
                };
                Got::Done
            }
            What::Leave(guest) => {
                self.model.leave(self.guest(guest)?)?;
                Got::Done
            }
            What::CutShort(guest) => {
                self.model.cut_short(self.guest(guest)?)?;
                self.owe_forced(cpu, guest.region, guest.home, Some(guest));
                Got::Done
            }
            What::Reserve(who, kind, amount) => {
                if kind == ObligationKind::ServiceTurn {
                    return Err(Refusal::Denied);
                }
                made = self.model.reserve(self.member(who)?, amount)?;
                Got::Done
            }
            What::Settle(permit, commit) => {
                let permit = self.permit(permit)?;
                let settle = if commit { Op::Commit } else { Op::Abort };
                self.model.step(settle(permit))?;
                Got::Done
            }
            What::Queue(Payer::Member(who)) => {
                made = self.model.queue_turn(self.member(who)?)?;
                Got::Done
            }
            What::Queue(Payer::Guest(guest)) => {
                let payer = model::Payer::Guest(self.guest(guest)?);
                let model::Reply::Queued(turn) = self.model.step(Op::QueueService(payer))? else {
                    unreachable!("a queued turn has a ticket")
                };
                made = turn;
                Got::Done
            }
            What::EndTurn(turn, abandoned) => {
                let turn = self.permit(turn)?;
                let end = if abandoned {
                    Op::AbandonService
                } else {
                    Op::FinishService
                };
                self.model.step(end(turn))?;
                if abandoned {
                    self.owe_leak(cpu, turn);
                }
                Got::Done
            }
            What::Cancel(region, request) | What::BeginCancel(region, request) => {
                self.cancel(self.region(region)?, request)?;
                Got::Done
            }
            What::Drain(region, until) => {
                self.model.drain(self.region(region)?, until)?;
                Got::Done
            }
            What::BeginDrain(region, until) => {
                let id = self.region(region)?;
                self.model.drain(id, until)?;
                Got::Told(!self.model.is_over(id))
            }
            What::Expire(region) => {
                let id = self.region(region)?;
                if self.model.is_gone(id) {
                    return Err(Refusal::NoRegion);
                }
                self.model.expire(id)?;
                Got::Done
            }
            What::Finish(who) => {
                self.model.finish(self.member(who)?)?;
                Got::Done
            }
            What::Exit(who) => {
                let member = self.member(who)?;
                self.model.exit(member)?;
                if self.model.is_over(member.region) {
                    self.owe_forced(cpu, who.region, who, None);
                }
                Got::Leaked(0)
            }
            What::Finalize(region) => {
                self.model.finalize(self.region(region)?)?;
                Got::Done
            }
            What::Clean(..) | What::Tell(..) => Got::Done,
            What::NextLook(region) => {
                let id = self.region(region)?;
                if self.model.is_gone(id) {
                    return Err(Refusal::NoRegion);
                }
                let deadline = self.model.state().accounts[id].grant.deadline;
                let ends = [Some(deadline), self.model.cutoff(id)];
                let ends = ends.into_iter().flatten().filter(|&end| end != u64::MAX);
                let next = ends.filter(|&end| self.model.turns_at(id, end)).min();
                Got::NextLook(next)
            }
            What::Close(region) => {
                let id = self.region(region)?;
                self.model.close(id)?;
                let result = self.result(id);
                let parent = self.model.state().accounts[id].parent;
                self.owed[cpu] = Some(Evidence::Closed {
                    region,
                    parent: self.key(parent.expect("nobody closes the root")),
                    result,
                });
                Got::Closed(result)
            }
            What::Look(region) => {
                let id = self.region(region)?;
                if self.model.is_gone(id) {
                    return Err(Refusal::NoRegion);
                }
                Got::View(Box::new(self.view(id)))
            }
            What::MakeTable(region, slots, generations) => {
                let region = self.region(region)?;
                made = self.model.make_table(region, slots, generations)?;
                Got::Done
            }
            What::Create(who, table, owner, options) => {
                let (who, table) = (self.member(who)?, self.table(table));
                let thing = Thing {
                    kind: model_kind(options.kind),
                    home: self.region(owner)?,
                    label: options.label,
                    value: options.initial_value,
                    pages: options.page_charge,
                    pinned: options.pinned,
                    custody: options.custody_bound,
                    condition: Condition::Live,
                    behind: None,
                    region: None,
                };
                let rights = model_rights(options.initial_rights);
                let marks = model_marks(options.entry_flags);
                let (object, handle) = self.model.make(who, table, thing, rights, marks)?;
                made = object;
                handle_back(handle)
            }
            What::Use(who, table, handle, deed) => {
                self.use_handle((&mut made, &mut part, seen), who, table, handle, deed)?
            }
            What::Installed(key) => Got::Installed(self.model.installed(self.consumer(key)?)?),
            What::DeviceDone(key) => {
                self.model.device_done(self.consumer(key)?)?;
                Got::Done
            }
            What::GiveBack(who, key) => {
                let id = self.consumer(key)?;
                self.model.claim_own(self.member(who)?, id)?;
                self.claim_to(key)?
            }
            What::Take(revoked) => match self.model.left_in(self.part(revoked)) {
                Left::Nothing => Got::Nothing,
                Left::InUse => Got::InUse,
                // The step says which one it is.
                Left::Claimable => Got::Done,
            },
            What::End(key) => {
                self.end_use(key)?;
                Got::Done
            }
        };
        if let Some(call) = &mut self.calls[cpu] {
            call.made = made;
            call.part = part;
        }
        Ok(got)
    }

    /// The model has just counted this ticket of `cpu` as a leak.
    fn owe_leak(&mut self, cpu: usize, ticket: usize) {
        let permit = self.permits.iter().find(|(_, id)| *id == ticket);
        self.owed[cpu] = permit.map(|&(permit, _)| Evidence::Leaked {
            permit,
            amount: self.model.state().tickets[ticket].amount,
        });
        if self.owed[cpu].is_none() {
            self.blame(|| format!("CPU {cpu}: a leak of a permit that nobody got"));
        }
    }

    /// The model has just ended this thread, or its stay, because the time of `region` is up.
    fn owe_forced(
        &mut self,
        cpu: usize,
        region: RegionKey,
        who: MemberKey,
        stay: Option<GuestKey>,
    ) {
        let member = self.members.iter().find(|(key, ..)| *key == who);
        self.owed[cpu] = member.map(|&(_, _, thread)| Evidence::Forced {
            region,
            thread,
            stay,
        });
        if self.owed[cpu].is_none() {
            self.blame(|| format!("CPU {cpu}: a forced end of a thread that nobody knows"));
        }
    }

    /// A step of `cpu` has left a record.
    fn record(&mut self, cpu: usize, evidence: &Evidence) {
        if self.locks[cpu].hold_count() != 0 {
            self.blame(|| format!("CPU {cpu} records {evidence:?} beneath a lock"));
        }
        let owed = self.owed[cpu].take();
        if owed != Some(*evidence) {
            self.blame(|| format!("CPU {cpu} records {evidence:?} and not {owed:?}"));
        }
        self.count(match evidence {
            Evidence::Leaked { .. } => "a leak on record",
            Evidence::Forced { stay: None, .. } => "a thread ended by force on record",
            Evidence::Forced { stay: Some(_), .. } => "a stay cut short on record",
            Evidence::Closed { .. } => "a close on record",
        });
    }

    /// `cpu` goes on, so its last step has left what it had to.
    fn nothing_owed(&mut self, cpu: usize) {
        if let Some(owed) = self.owed[cpu].take() {
            self.blame(|| format!("CPU {cpu} goes on without a record of {owed:?}"));
        }
    }

    /// A region hears of a cancel, and all below it have to hear of that, too. That the time is
    /// up concerns its own threads only when it drains ([`Self::hear_the_time`]).
    fn heard(&mut self, id: usize, told: Told) {
        self.knows(
            id,
            Told {
                over: false,
                ..told
            },
        );
        self.pass_on(id, told);
    }

    fn pass_on(&mut self, id: usize, told: Told) {
        let below = told.below();
        let passed_on = self.passed_on.entry(id).or_insert(below);
        *passed_on = passed_on.join(below);
    }

    fn knows(&mut self, id: usize, told: Told) {
        self.events += 1;
        let history = self.history.entry(id).or_default();
        let joined = history.last().map_or(told, |(_, before)| before.join(told));
        history.push((self.events, joined));
    }

    /// A deadline cancels its region without a call. A weaker cancel after that is no news
    /// to a thread that was woken for the deadline. Each region below has a deadline of its own,
    /// which is never later.
    fn hear_deadlines(&mut self) {
        let late = Told::new(model::CancelRequest::of(model::CancelKind::Deadline));
        let state = self.model.state();
        let mut due = Vec::new();
        for (id, account) in state.accounts.iter().enumerate() {
            let heard = self.history.get(&id).and_then(|history| history.last());
            if account.grant.deadline <= state.now
                && account.phase != Phase::Closed
                && heard.is_none_or(|&(_, heard)| heard.join(late) != heard)
            {
                due.push(id);
            }
        }
        for id in due {
            self.count("a deadline cancels a region");
            self.knows(id, late);
        }
    }

    /// The threads that are in a region, its own and those of others. The call that has brought one
    /// there may still be on its way back.
    fn threads_in(&self, id: usize, counts: impl Fn(Life) -> bool) -> Vec<u64> {
        let calls = || {
            let calls = self.calls.iter().flatten();
            calls.filter(|call| matches!(call.answer, Some(Ok(_))))
        };
        let joined = calls().filter_map(|call| match call.what {
            What::Join(region, thread) => {
                let region = self.region(region).ok()?;
                let index = call.made;
                Some((Member { region, index }, thread))
            }
            _ => None,
        });
        let own = self.members.iter().map(|&(_, who, thread)| (who, thread));
        let own = own.chain(joined);
        let own = own.filter(|(who, _)| who.region == id && counts(self.model.life(*who)));
        let mut threads = own.map(|(_, thread)| thread).collect::<Vec<_>>();

        let entered = calls().filter_map(|call| match call.what {
            What::Enter(home, _) => Some((home, GuestId(call.made))),
            _ => None,
        });
        let guests = self.guests.iter().map(|&(key, guest)| (key.home, guest));
        for (home, guest) in guests.chain(entered) {
            let guest = self.model.state().guests[guest.0];
            if guest.active && guest.region == id {
                let home = self.members.iter().find(|(who, ..)| *who == home);
                threads.extend(home.map(|(.., thread)| *thread));
            }
        }
        threads
    }

    /// The time of some regions is up now, or the cutoff has passed of one whose own threads have
    /// all gone. Everybody there and below has to hear of it. If no walk has brought the news,
    /// somebody has to begin one.
    fn hear_the_time(&mut self, by_a_walk: bool) {
        for id in 0..self.model.state().accounts.len() {
            let heard = self.history.get(&id).and_then(|history| history.last());
            let over = self.model.is_over(id);
            let below = self.model.is_late(id) && !self.model.children(id).is_empty();
            if !(over || below) || heard.is_some_and(|(_, heard)| heard.over) {
                continue;
            }
            let cause = self.model.state().accounts[id].active_cancel();
            let Some(cause) = cause else {
                return self.blame(|| format!("region {id} drains, and nobody has cancelled it"));
            };
            let told = Told {
                over: true,
                ..Told::new(cause)
            };
            if over {
                self.count("the time of a region is up");
                let threads = self.threads_in(id, |life| life != Life::Gone);
                self.out_of_time.extend(threads);
            } else {
                self.count("a cutoff counts only for those below");
            }
            self.knows(id, told);
            self.pass_on(id, told);
            if !by_a_walk {
                self.walks.push((self.key(id), told, self.events));
            }
        }
    }

    fn effect(&mut self, cpu: usize, now: u64, step: Step, done: Result<(), RegionError>) {
        self.nothing_owed(cpu);
        if let Err(refusal) = self.model.step(Op::AdvanceTo(now)) {
            return self.blame(|| format!("the clock went back: {refusal:?}"));
        }
        self.hear_deadlines();
        self.hear_the_time(false);
        if self.alone && self.calls[cpu].is_none() {
            return;
        }
        let Some(what) = self.calls[cpu].as_ref().map(|call| call.what) else {
            return self.blame(|| format!("CPU {cpu}: {step:?} without a call"));
        };
        let expected = match step {
            Step::Quiet => {
                // These begin with a step for each region from the new owner up to the table.
                if let What::OpenWithHandle(..)
                | What::Use(.., Deed::Transfer(_) | Deed::DuplicateTo(_)) = what
                    && let Some(call) = &mut self.calls[cpu]
                {
                    call.seen = true;
                }
                return;
            }
            Step::Call | Step::Opened(..) | Step::Created(_) | Step::Registered(_) => {
                let answer = self.ask_model(cpu, what).map_err(error);
                if let Step::Opened(key, object) = step
                    && let What::Open(_, thread, ..)
                    | What::OpenWithHandle(_, Opening { thread, .. }, _) = what
                    && answer.is_ok()
                {
                    if let Some(object) = object {
                        self.name_object(cpu, object, self.model.things().len() - 1);
                    }
                    let id = self.calls[cpu].as_ref().map_or(0, |call| call.made);
                    if self.regions.insert(key.pack(), id).is_some() {
                        return self.blame(|| format!("CPU {cpu}: {key:?} names two regions"));
                    }
                    let first = (MemberKey::first(key), Member::first(id), thread);
                    self.members.push(first);
                }
                if let Step::Created(key) = step
                    && answer.is_ok()
                {
                    let id = self.calls[cpu].as_ref().map_or(0, |call| call.made);
                    self.name_object(cpu, key, id);
                }
                if let Step::Registered(key) = step
                    && answer.is_ok()
                {
                    if self.consumers.iter().any(|one| one.key == key) {
                        return self.blame(|| format!("CPU {cpu}: {key:?} names two consumers"));
                    }
                    let id = self.calls[cpu].as_ref().map_or(0, |call| call.made);
                    self.consumers.push(Working {
                        key,
                        id,
                        works: true,
                    });
                }
                if let What::Drain(region, _) | What::BeginDrain(region, _) = what
                    && done.is_ok()
                    && let Ok(id) = self.region(region)
                    && let Some(&(_, told)) = self.history.get(&id).and_then(|told| told.last())
                {
                    if self.model.told(id).is_some_and(|told| told.over) {
                        self.count("a drain without any time");
                        self.began_late.insert(id);
                        if matches!(what, What::BeginDrain(..)) {
                            self.count("a drain without any time is left to others");
                        }
                    }
                    // Whoever may still act there knows of the latest cancel.
                    self.check_here(id, told);
                    if let Some(&passed_on) = self.passed_on.get(&id) {
                        for child in self.model.children(id) {
                            self.check_told(child, passed_on);
                        }
                    }
                }
                let kept = answer.as_ref().map(|_| ()).map_err(|&error| error);
                if let Some(call) = &mut self.calls[cpu] {
                    if call.answer.is_some() {
                        return self.blame(|| format!("CPU {cpu}: {what:?} took effect twice"));
                    }
                    call.answer = Some(answer);
                }
                kept
            }
            Step::Heard(region) => {
                self.count("a child is told");
                let told = self.region(region).and_then(|id| {
                    self.model.tell(id)?;
                    Ok(id)
                });
                if let Ok(id) = told
                    && let Some(told) = self.model.told(id)
                {
                    self.heard(id, told);
                }
                told.map(drop).map_err(error)
            }
            Step::Returned(who) => {
                self.count("a stay ends by force");
                let ended = self.member(who).and_then(|who| self.model.returned(who));
                ended.map_err(error)
            }
            Step::Leaked(who) => {
                self.count("a leak");
                if let Some(call) = &mut self.calls[cpu] {
                    call.leaked += 1;
                }
                let leaked = self.member(who).and_then(|who| self.model.leak(who));
                if let Ok(ticket) = leaked {
                    self.owe_leak(cpu, ticket);
                }
                leaked.map(drop).map_err(error)
            }
            Step::Left(who) => {
                let left = self.member(who).and_then(|who| self.model.exited(who));
                left.map_err(error)
            }
            Step::GaveUp(region) => {
                self.count("a name given up by the cleanup");
                let gave = self.region(region).and_then(|id| self.model.give_up(id));
                gave.map_err(error)
            }
            Step::Dropped(table, handle) => {
                self.count("a handle released by the cleanup");
                let (table, handle) = (self.table(table), model_handle(handle));
                self.model.sweep_name(table, handle).map_err(error)
            }
            Step::Voided(object) => {
                self.count("an object revoked by the cleanup");
                let voided = self.object(object).and_then(|id| self.model.void(id));
                voided.map_err(error)
            }
            Step::GaveBack(object) => {
                self.count("an object given back by the cleanup");
                let gave = self.object(object);
                let gave = gave.and_then(|id| self.model.give_back(id));
                gave.map_err(error)
            }
            Step::Claimed(key) => {
                let claimed = self.consumer(key).and_then(|id| match what {
                    What::Take(revoked) => self.model.claim_part(self.part(revoked), id),
                    What::GiveBack(who, asked) if asked == key => {
                        self.model.claim_own(self.member(who)?, id)
                    }
                    What::Clean(region, _) => self.model.claim_in_cleanup(self.region(region)?, id),
                    _ => Err(Refusal::Denied),
                });
                let claimed = claimed.and_then(|()| self.claim_to(key)).map_err(error);
                if matches!(what, What::Clean(..)) {
                    self.count("a consumer claimed by the cleanup");
                }
                let done = claimed.as_ref().map(|_| ()).map_err(|error| *error);
                if let Some(call) = &mut self.calls[cpu] {
                    call.answer = Some(claimed);
                }
                done
            }
        };
        self.hear_the_time(matches!(step, Step::Heard(_)));
        if let (Step::Call, What::Drain(..), Some(call)) = (step, what, &mut self.calls[cpu]) {
            // Up to here everybody has been told. If there is no time, the drain tells them now.
            call.began = self.events;
        }
        if expected != done {
            self.blame(|| {
                format!("CPU {cpu}: {what:?}, {step:?} gave {done:?} and not {expected:?}")
            });
        }
    }

    fn name_object(&mut self, cpu: usize, key: ObjectKey, id: usize) {
        if self.object(key).is_ok() {
            self.blame(|| format!("CPU {cpu}: {key:?} names two objects"));
        }
        self.objects.push((key, id));
    }

    /// Everybody in this region and below has heard of the request, and was woken after that.
    fn check_told(&mut self, id: usize, told: Told) {
        self.check_here(id, told);
        if self.model.state().accounts[id].phase != Phase::Closed {
            for child in self.model.children(id) {
                self.check_told(child, told.below());
            }
        }
    }

    /// The same, but only in this region.
    fn check_here(&mut self, id: usize, told: Told) {
        let account = &self.model.state().accounts[id];
        if account.phase == Phase::Closed {
            return;
        }
        // The threads of a region that is still Closing hear of the time when it drains. Whoever
        // has finished before needs no time any more.
        let has_time = match account.phase {
            Phase::Closing => self.model.told(id).is_none_or(|told| !told.over),
            Phase::Draining => !matches!(
                account.cleanup,
                model::Cleanup::Finished | model::Cleanup::Expired
            ),
            _ => account.phase == Phase::Open,
        };
        if told.over && has_time {
            return self.blame(|| format!("the time above is up, and region {id} has some left"));
        }
        // If a region has heard of it before its drain, that has a walk of its own.
        let told = Told {
            over: told.over && self.model.is_over(id) && !self.began_late.contains(&id),
            ..told
        };
        let history = self.history.get(&id);
        let mut history = history.into_iter().flatten();
        let first = history.find(|(_, heard)| heard.join(told) == *heard);
        let Some(&(since, _)) = first else {
            return self.blame(|| format!("a cancel returns, and region {id} never heard of it"));
        };
        for thread in self.threads_in(id, |life| life == Life::Here) {
            let calls = if told.over {
                &self.called_up
            } else {
                &self.woken
            };
            let woken = calls.get(&thread).copied();
            if woken.is_none_or(|at| at < since) {
                let state = self.model.state();
                let (now, due) = (state.now, state.accounts[id].grant.deadline);
                self.blame(|| {
                    format!(
                        "a cancel returns, and thread {thread} in region {id} was not woken: \
                         told {told:?} at {since}, woken {woken:?}, now {now}, deadline {due}"
                    )
                });
            }
        }
    }

    /// A slice that began at `began` has found nobody below this region who is left to be
    /// told. A cancel that came later can still have its walk before it. The answer is whether
    /// somebody waited for that.
    fn walk_is_over(&mut self, region: RegionKey, began: u64) -> bool {
        let mut over = Vec::new();
        self.walks.retain(|&(top, told, since)| {
            let done = top == region && since <= began;
            if done {
                over.push(told);
            }
            !done
        });
        let waited = !over.is_empty();
        if let Ok(id) = self.region(region) {
            if over.iter().any(|told| told.over) {
                self.began_late.remove(&id);
            }
            for told in over {
                self.check_told(id, told);
            }
        }
        waited
    }

    /// The call of `cpu` has returned with `got`.
    fn end(&mut self, cpu: usize, got: &Answer) {
        self.nothing_owed(cpu);
        let Some(call) = self.calls[cpu].take() else {
            return self.blame(|| format!("CPU {cpu} returns from no call"));
        };
        let what = call.what;
        let Some(answer) = call.answer else {
            match got {
                Err(RegionError::OutOfMemory) => self.count("no memory"),
                Ok(Got::InUse) if matches!(what, What::Clean(..)) => {
                    self.count("a cleanup that has to wait");
                }
                Ok(Got::Clean(all)) => {
                    // Nothing comes to a region in Finalizing, so this stays true.
                    if let What::Clean(region, _) = what
                        && *all
                        && self.region(region).is_ok_and(|id| self.has_left(id))
                    {
                        self.blame(|| format!("CPU {cpu}: {region:?} is not clean"));
                    }
                }
                Ok(Got::Told(done)) => {
                    self.count(what.class());
                    if let What::Tell(region, _) = what
                        && *done
                        && self.walk_is_over(region, call.began)
                    {
                        self.count("a walk that somebody else finished");
                    }
                }
                _ if matches!(what, What::Clean(..)) => {}
                _ => self.blame(|| format!("CPU {cpu}: {what:?} gave {got:?} and did nothing")),
            }
            return;
        };
        let expected = match (answer, got) {
            (Ok(Got::Leaked(_)), _) => Ok(Got::Leaked(call.leaked)),
            (Ok(Got::Done), Ok(Got::Region(key))) => Ok(Got::Region(*key)),
            (Ok(Got::Handle(handle)), Ok(Got::Opened(key, got))) if handle == *got => {
                Ok(Got::Opened(*key, *got))
            }
            (Ok(Got::Done), Ok(Got::Member(key))) => {
                let region = self.region(key.region).unwrap_or(usize::MAX);
                let who = Member {
                    region,
                    index: call.made,
                };
                if let What::Join(_, thread) = what {
                    self.members.push((*key, who, thread));
                }
                Ok(Got::Member(*key))
            }
            (Ok(Got::Done), Ok(Got::Guest(key))) => {
                self.guests.push((*key, GuestId(call.made)));
                Ok(Got::Guest(*key))
            }
            (Ok(Got::Done), Ok(Got::Permit(key))) => {
                self.permits.push((*key, call.made));
                Ok(Got::Permit(*key))
            }
            (Ok(Got::Done), Ok(Got::Table(key))) => {
                self.tables.push((*key, call.made));
                Ok(Got::Table(*key))
            }
            (Ok(Got::Done), Ok(Got::Consumer(key))) => Ok(Got::Consumer(*key)),
            (Ok(Got::Retired(retired)), Ok(Got::Revoked(revoked)))
                if retired == revoked.retired =>
            {
                if let Some(part) = call.part {
                    self.parts.push((*revoked, part));
                }
                Ok(Got::Revoked(*revoked))
            }
            (answer, _) => answer,
        };
        if expected != *got {
            return self.blame(|| {
                format!("CPU {cpu}: {what:?} gave {got:?}, the model says {expected:?}")
            });
        }
        self.count(match got {
            Ok(_) => what.class(),
            Err(error) => error.reason(),
        });
        match (what, got) {
            (What::Cancel(region, request), Ok(_)) => {
                if let Ok(id) = self.region(region) {
                    self.check_told(id, Told::new(to_model(request)));
                }
            }
            (What::Use(.., Deed::Cancel(request)), Ok(_)) => {
                self.check_told(call.made, Told::new(to_model(request)));
            }
            (What::BeginCancel(region, request), Ok(_))
            | (What::Use(.., Deed::BeginCancel(request)), &Ok(Got::Region(region))) => {
                let told = Told::new(to_model(request));
                self.walks.push((region, told, self.events));
            }
            (What::Drain(region, _), Ok(_)) => {
                self.walk_is_over(region, call.began);
            }
            _ => {}
        }
    }
}

pub struct Board(Mutex<World>);

impl Board {
    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().expect("no CPU stops in the middle")
    }
}

impl Host for Board {
    type Mask = AtomicIrqMask;

    fn now(&self, _cpu: usize) -> u64 {
        let mut world = self.world();
        let leap = world.rng.next_u64();
        world.clock += if leap.is_multiple_of(64) {
            40
        } else {
            leap % 3
        };
        world.clock
    }

    fn wake(&self, _cpu: usize, thread: u64) {
        let mut world = self.world();
        world.events += 1;
        let at = world.events;
        world.woken.insert(thread, at);
        world.count("a thread is woken");
    }

    fn time_is_up(&self, cpu: usize, thread: u64) {
        self.wake(cpu, thread);
        let mut world = self.world();
        let at = world.events;
        world.called_up.insert(thread, at);
        world.count("a thread is called up");
        if !world.out_of_time.contains(&thread) {
            world.blame(|| format!("thread {thread} is called up, and it has time"));
        }
    }

    fn record(&self, cpu: usize, evidence: &Evidence) {
        self.world().record(cpu, evidence);
    }

    fn took_effect(&self, cpu: usize, now: u64, step: Step, done: Result<(), RegionError>) {
        self.world().effect(cpu, now, step, done);
    }

    fn locked(&self, cpu: usize, lock: LockClass) {
        let mut world = self.world();
        let budget = &mut AllocBudget::unlimited();
        let held = &mut world.locks[cpu];
        let masked = held.acquire(LockClass::MaskIrq, budget, &NoopYield);
        let taken = masked.and_then(|()| held.acquire(lock, budget, &NoopYield));
        if let Err(error) = taken {
            world.blame(|| format!("CPU {cpu} locks out of order: {error:?}"));
        }
    }

    fn unlocks(&self, cpu: usize, lock: LockClass) {
        let mut world = self.world();
        let held = &mut world.locks[cpu];
        let given = held.release(lock, &NoopYield);
        let given = given.and_then(|()| held.release(LockClass::MaskIrq, &NoopYield));
        if let Err(error) = given {
            world.blame(|| format!("CPU {cpu} unlocks out of order: {error:?}"));
        }
    }
}

/// Between two steps of this CPU others run.
struct Hook<'a> {
    lab: LabYield<'a>,
    board: &'a Board,
}

impl YieldHook for Hook<'_> {
    fn yield_at(&self, point: &'static str) {
        if std::thread::panicking() {
            return;
        }
        if point == "irq_spin_wait" {
            self.board.world().count("wait for a lock");
        }
        self.lab.yield_at(point);
        if self.lab.finish().is_err() {
            let mut world = self.board.world();
            world.blame(|| format!("the schedule ended at {point}"));
            drop(world);
            // What runs in circles goes on without the schedule, so it has to be stopped here.
            resume_unwind(Box::new(point));
        }
    }
}

/// A member and what it holds. One CPU has it at a time, as a thread is on one CPU.
struct Worker {
    who: MemberKey,
    guests: Vec<GuestKey>,
    permits: Vec<PermitKey>,
}

/// A handle, and the region that owns it.
type Owned = (TableKey, RegionKey, HandleValue);

/// What the scripts name. Some of it can be gone.
struct Slots {
    regions: Vec<RegionKey>,
    workers: Vec<Worker>,
    turns: Vec<PermitKey>,
    tables: Vec<TableKey>,
    handles: Vec<Owned>,
    /// Those of them that stand for a region.
    names: Vec<(Owned, RegionKey)>,
    consumers: Vec<ConsumerKey>,
    revoked: Vec<Revoked>,
    threads: u64,
}

impl Slots {
    fn new() -> Self {
        Self {
            regions: vec![RegionKey::ROOT],
            workers: vec![Worker {
                who: MemberKey::first(RegionKey::ROOT),
                guests: Vec::new(),
                permits: Vec::new(),
            }],
            turns: Vec::new(),
            tables: Vec::new(),
            handles: Vec::new(),
            names: Vec::new(),
            consumers: Vec::new(),
            revoked: Vec::new(),
            threads: 0,
        }
    }
}

/// What a CPU has to finish before it does something else.
#[derive(Default)]
struct Hand {
    new: Option<Registration>,
    claim: Option<Claim>,
}

impl Hand {
    fn take(&mut self, claim: Claim) -> Got {
        let got = Got::Claimed(claim.key(), claim.value());
        self.claim = Some(claim);
        got
    }
}

struct Script<'a> {
    tree: &'a RegionTree,
    slots: &'a Mutex<Slots>,
    at: At<'a, Board>,
    rng: DetRng,
    hand: Hand,
    /// No other CPU is at work, so everything is counted again after each call.
    counts: bool,
    /// Now and then there is no memory.
    short: bool,
    /// Regions stay open for longer and may have more, so more happens to what is in them.
    calm: bool,
}

/// How many regions and members the scripts remember.
const REGIONS: usize = 7;
const WORKERS: usize = 9;
const TABLES: usize = 6;
const HANDLES: usize = 20;
const NAMES: usize = 8;
const CONSUMERS: usize = 10;
const REVOKED: usize = 4;

/// Remember one more, in the place of any other when there are many.
fn remember<T>(list: &mut Vec<T>, most: usize, pick: u64, one: T) {
    if list.len() < most {
        list.push(one);
    } else {
        list[pick as usize % most] = one;
    }
}

impl<'a> Script<'a> {
    /// A CPU that makes only the calls that it is told to, and has all the memory that it wants.
    fn led(tree: &'a RegionTree, slots: &'a Mutex<Slots>, at: At<'a, Board>) -> Self {
        Self {
            tree,
            slots,
            at,
            rng: DetRng::new(1),
            hand: Hand::default(),
            counts: false,
            short: false,
            calm: false,
        }
    }

    /// Finish what the last call has left to do.
    fn empty_hand(&mut self) {
        if let Some(key) = self.hand.new.as_ref().map(Registration::key) {
            self.install(key);
        }
        if let Some(key) = self.hand.claim.as_ref().map(Claim::key) {
            self.take_down(key);
        }
    }
}

impl Script<'_> {
    fn below(&mut self, limit: u64) -> u64 {
        self.rng.next_u64() % limit
    }

    fn one_in(&mut self, count: u64) -> bool {
        self.below(count) == 0
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.at.host.world()
    }

    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().expect("no CPU stops in the middle")
    }

    fn call(&mut self, what: What) -> Answer {
        {
            let mut world = self.world();
            let began = world.events;
            world.calls[self.at.cpu] = Some(Call {
                what,
                answer: None,
                made: 0,
                part: None,
                leaked: 0,
                seen: false,
                began,
            });
        }
        let alloc = &mut if self.short && self.one_in(8) {
            AllocBudget::fail_on(1 + self.below(6) as usize)
        } else {
            AllocBudget::unlimited()
        };
        let (tree, at, hand) = (self.tree, &self.at, &mut self.hand);
        let done = |done: Result<(), RegionError>| done.map(|()| Got::Done);
        let got = match what {
            What::Open(who, thread, grant, grace) => tree
                .open(at, who, thread, grant, grace, alloc)
                .map(Got::Region),
            What::OpenWithHandle(who, new, to) => {
                let opened = tree.open_with_handle(at, who, new, to, alloc);
                opened.map(|(region, handle)| Got::Opened(region, handle))
            }
            What::GiveUp(region) => done(tree.give_up(at, region)),
            What::Join(region, thread) => tree.join(at, region, thread, alloc).map(Got::Member),
            What::Spend(who, cost, cpu, traffic) => done(tree.spend(at, who, cost, cpu, traffic)),
            What::SpendAsGuest(guest, cpu, traffic) => {
                done(tree.spend_as_guest(at, guest, cpu, traffic))
            }
            What::SpendCleanup(who, cpu) => done(tree.spend_cleanup(at, who, cpu)),
            What::Enter(who, region) => tree.enter(at, who, region, alloc).map(Got::Guest),
            What::Leave(guest) => done(tree.leave(at, guest)),
            What::CutShort(guest) => done(tree.cut_short(at, guest)),
            What::Reserve(who, kind, amount) => {
                tree.reserve(at, who, kind, amount, alloc).map(Got::Permit)
            }
            What::Settle(permit, commit) => done(tree.settle(at, permit, commit)),
            What::Queue(payer) => tree.queue_turn(at, payer, alloc).map(Got::Permit),
            What::EndTurn(turn, abandoned) => done(tree.end_turn(at, turn, abandoned)),
            What::Cancel(region, request) => done(tree.cancel(at, region, request)),
            What::BeginCancel(region, request) => done(tree.begin_cancel(at, region, request)),
            What::Tell(region, most) => Ok(Got::Told(tree.tell(at, region, most))),
            What::NextLook(region) => tree.next_look(at, region).map(Got::NextLook),
            What::Drain(region, until) => done(tree.drain(at, region, until)),
            What::BeginDrain(region, until) => tree.begin_drain(at, region, until).map(Got::Told),
            What::Expire(region) => done(tree.expire_drain(at, region)),
            What::Finish(who) => done(tree.finish(at, who)),
            What::Exit(who) => tree.exit(at, who).map(Got::Leaked),
            What::Finalize(region) => done(tree.finalize(at, region)),
            What::Clean(region, steps) => tree.clean(at, region, steps).map(|done| match done {
                Cleaned::All => Got::Clean(true),
                Cleaned::More => Got::Clean(false),
                Cleaned::Claimed(claim) => hand.take(claim),
                Cleaned::InUse => Got::InUse,
            }),
            What::Close(region) => tree.close(at, region).map(Got::Closed),
            What::Look(region) => {
                let view = tree.look(at, region);
                view.map(|view| Got::View(Box::new(view)))
            }
            What::MakeTable(region, slots, generations) => tree
                .make_table(at, region, slots, generations, alloc)
                .map(Got::Table),
            What::Create(who, table, owner, options) => tree
                .create(at, who, table, owner, &options, alloc)
                .map(Got::Handle),
            What::Use(who, table, handle, deed) => match deed {
                Deed::Find(kind, rights) => {
                    let found = tree.find(at, who, table, handle, kind, rights);
                    found.map(|found| Got::Found(Box::new(found)))
                }
                Deed::Write(value) => done(tree.write(at, who, table, handle, value)),
                Deed::Duplicate(mask) => tree
                    .duplicate(at, who, table, handle, mask, alloc)
                    .map(Got::Handle),
                Deed::Replace(mask) => tree
                    .replace(at, who, table, handle, mask, alloc)
                    .map(Got::Handle),
                Deed::Transfer(to) => tree
                    .transfer(at, who, table, handle, to, alloc)
                    .map(Got::Handle),
                Deed::DuplicateTo(to) => tree
                    .duplicate_to(at, who, table, handle, to, alloc)
                    .map(Got::Handle),
                Deed::Rehome(to) => done(tree.rehome(at, who, table, handle, to, alloc)),
                Deed::Derive(new) => {
                    let made = tree.derive(at, who, table, handle, new, alloc);
                    made.map(|(derived, revoker)| Got::Derived(derived, revoker))
                }
                Deed::IsRetired => tree.is_retired(at, who, table, handle).map(Got::Retired),
                Deed::Register(new) => {
                    let made = tree.register(at, who, table, handle, new, alloc);
                    made.map(|new| Got::Consumer(hand.new.insert(new).key()))
                }
                Deed::Resume(key) => done(tree.resume(at, who, table, handle, key)),
                Deed::Revoke => tree.revoke(at, who, table, handle).map(Got::Revoked),
                Deed::Release => tree.release(at, who, table, handle).map(Got::Ended),
                Deed::Promote(to) => done(tree.promote(at, who, table, handle, to, alloc)),
                Deed::Cancel(request) => done(tree.cancel_by(at, who, table, handle, request)),
                Deed::BeginCancel(request) => {
                    let begun = tree.begin_cancel_by(at, who, table, handle, request);
                    begun.map(Got::Region)
                }
                Deed::Result => tree.result_by(at, who, table, handle).map(Got::Closed),
            },
            What::Installed(_) => {
                let new = hand.new.take().expect("it was registered");
                tree.installed(at, new).map(|claim| {
                    hand.claim = claim;
                    Got::Installed(hand.claim.is_some())
                })
            }
            What::DeviceDone(key) => done(tree.done(at, key)),
            What::GiveBack(who, key) => tree.give_back(at, who, key).map(|claim| hand.take(claim)),
            What::Take(revoked) => tree.take(at, revoked).map(|taken| match taken {
                Taken::Claim(claim) => hand.take(claim),
                Taken::InUse => Got::InUse,
                Taken::Nothing => Got::Nothing,
            }),
            What::End(_) => {
                let claim = hand.claim.take().expect("it was claimed");
                done(tree.end(at, claim))
            }
        };
        // Reserving a turn is refused before any lock.
        if let What::Reserve(_, ObligationKind::ServiceTurn, _) = what {
            self.world().calls[self.at.cpu] = None;
            assert_eq!(got, Err(RegionError::Denied));
        } else {
            self.world().end(self.at.cpu, &got);
        }
        if self.counts && self.world().fault.is_none() {
            count_again(self.tree, &self.at, Some(what));
        }
        got
    }

    /// Mostly what the region above can give and still have as much again. Otherwise few regions
    /// would have others below them.
    fn grant(&mut self, above: RegionKey) -> Budget {
        let drawn = self.any_grant();
        if self.one_in(4) {
            return drawn;
        }
        let world = self.world();
        let Ok(id) = world.region(above) else {
            return drawn;
        };
        let left = &world.model.state().accounts[id];
        let traffic = left.traffic_free;
        Budget {
            cost: drawn.cost.min(left.free / 2),
            cpu: drawn.cpu.min(left.cpu_free / 2).max(2),
            traffic: Traffic {
                io_bytes: drawn.traffic.io_bytes.min(traffic.io_bytes / 2),
                io_ops: drawn.traffic.io_ops.min(traffic.io_ops / 2),
                network_bytes: drawn.traffic.network_bytes.min(traffic.network_bytes / 2),
                audit_bytes: drawn.traffic.audit_bytes.min(traffic.audit_bytes / 2),
            },
            memory_guarantee: drawn.memory_guarantee.min(left.memory_unassigned / 2),
            memory_limit: drawn.memory_limit.min(left.grant.memory_limit),
            priority_ceiling: drawn.priority_ceiling.min(left.grant.priority_ceiling),
            deadline: drawn.deadline.min(left.grant.deadline),
        }
    }

    fn any_grant(&mut self) -> Budget {
        let now = self.world().clock;
        Budget {
            cost: self.below(40),
            cpu: 2 + self.below(30),
            traffic: Traffic {
                io_bytes: self.below(6),
                io_ops: self.below(6),
                network_bytes: self.below(6),
                audit_bytes: self.below(6),
            },
            memory_guarantee: self.below(8),
            memory_limit: 1 + self.below(if self.calm { 80 } else { 20 }),
            priority_ceiling: self.below(256) as u8,
            deadline: if self.one_in(5) {
                now + self.below(400)
            } else {
                u64::MAX
            },
        }
    }

    fn traffic(&mut self) -> Traffic {
        Traffic {
            io_bytes: self.below(3),
            io_ops: self.below(3),
            network_bytes: self.below(3),
            audit_bytes: self.below(3),
        }
    }

    fn request(&mut self) -> CancelRequest {
        let kind = CancelKind::ALL[self.below(11) as usize];
        let sub = match self.below(6) {
            0 => Some(CancelSubReason::ComponentFault),
            1 => Some(CancelSubReason::OutOfMemory),
            2 => Some(CancelSubReason::Revoked),
            _ => None,
        };
        CancelRequest::new(kind, sub)
    }

    fn new_thread(&self) -> u64 {
        let mut slots = self.slots();
        slots.threads += 1;
        slots.threads
    }

    fn put_worker(&self, worker: Worker) {
        let mut slots = self.slots();
        if slots.workers.len() == WORKERS {
            slots.workers.remove(1);
        }
        slots.workers.push(worker);
    }

    fn act(&mut self) {
        if self.one_in(2) || self.calm && !self.one_in(3) {
            let mut slots = self.slots();
            let count = slots.workers.len();
            if count != 0 {
                drop(slots);
                let pick = self.below(count as u64) as usize;
                slots = self.slots();
                if pick < slots.workers.len() {
                    let mut worker = slots.workers.remove(pick);
                    drop(slots);
                    if self.work(&mut worker) {
                        self.put_worker(worker);
                    }
                }
                return;
            }
        }
        if self.one_in(4) {
            self.finish_a_walk();
        }
        self.look_after_regions();
    }

    /// A thread does something. The answer is whether it still exists.
    fn work(&mut self, worker: &mut Worker) -> bool {
        let who = worker.who;
        // Often it is the kernel that acts, because the time of a region is up.
        let (home, stay) = {
            let world = self.world();
            let over = |key| world.region(key).is_ok_and(|id| world.model.is_over(id));
            let stay = worker.guests.last().copied();
            (over(who.region), stay.filter(|stay| over(stay.region)))
        };
        if (home || stay.is_some()) && self.one_in(2) {
            if let Some(stay) = stay.filter(|_| !home || self.one_in(4)) {
                if self.call(What::CutShort(stay)).is_ok() && !self.one_in(4) {
                    worker.guests.pop();
                }
                return true;
            }
            return self.call(What::Exit(who)).is_err() || self.one_in(4);
        }
        if self.one_in(2) || self.calm && self.one_in(2) {
            self.use_objects(who);
            return true;
        }
        match self.below(16) {
            0..=2 => self.open_region(who),
            3 | 4 => {
                let (cost, cpu, traffic) = (self.below(4), self.below(4), self.traffic());
                match worker.guests.last() {
                    Some(&guest) if !self.one_in(4) => {
                        self.call(What::SpendAsGuest(guest, cpu, traffic)).ok();
                    }
                    _ => {
                        self.call(What::Spend(who, cost, cpu, traffic)).ok();
                    }
                }
            }
            5 | 6 => {
                let kind = if self.one_in(16) {
                    ObligationKind::ServiceTurn
                } else {
                    ObligationKind::Lease
                };
                let amount = self.below(5);
                if let Ok(Got::Permit(permit)) = self.call(What::Reserve(who, kind, amount)) {
                    worker.permits.push(permit);
                }
            }
            7 | 8 => {
                if !worker.permits.is_empty() {
                    let pick = self.below(worker.permits.len() as u64) as usize;
                    let commit = self.one_in(2);
                    let settled = self.call(What::Settle(worker.permits[pick], commit));
                    if settled.is_ok() && !self.one_in(4) {
                        worker.permits.remove(pick);
                    }
                }
            }
            9 | 10 => {
                let region = self.a_region();
                if let Ok(Got::Guest(guest)) = self.call(What::Enter(who, region)) {
                    worker.guests.push(guest);
                }
            }
            11 | 12 => {
                if let Some(&guest) = worker.guests.last() {
                    let outer = worker.guests[0];
                    let guest = if self.one_in(6) { outer } else { guest };
                    let what = if self.one_in(6) {
                        What::CutShort(guest)
                    } else {
                        What::Leave(guest)
                    };
                    if self.call(what).is_ok() && !self.one_in(4) {
                        worker.guests.pop();
                    }
                }
            }
            13 => {
                let payer = match worker.guests.last() {
                    Some(&guest) if self.one_in(2) => Payer::Guest(guest),
                    _ => Payer::Member(who),
                };
                if let Ok(Got::Permit(turn)) = self.call(What::Queue(payer)) {
                    self.slots().turns.push(turn);
                }
            }
            14 => {
                let cpu = self.below(5);
                self.call(What::SpendCleanup(who, cpu)).ok();
            }
            _ => {
                let gone = if self.one_in(2) {
                    self.call(What::Finish(who))
                } else {
                    self.call(What::Exit(who))
                };
                // Now and then somebody uses the name of a member that has left.
                return gone.is_err() || self.one_in(4);
            }
        }
        true
    }

    fn open_region(&mut self, who: MemberKey) {
        let new = Opening {
            thread: self.new_thread(),
            grant: self.grant(who.region),
            grace: self.one_in(3).then(|| self.below(8)),
        };
        let own = who.region;
        // Its own table or one of a region above.
        let table = self.any(
            |slots| &slots.tables,
            |table| table.region.depth() <= own.depth(),
        );
        let got = if let Some(table) = table.filter(|_| self.one_in(2)) {
            let mut mask = self.rights();
            if !self.one_in(8) {
                mask = mask.without(Rights::REHOME);
            }
            let owner = if self.one_in(6) { self.a_region() } else { own };
            let to = Destination { table, owner, mask };
            let got = self.call(What::OpenWithHandle(who, new, to));
            if let Ok(Got::Opened(region, handle)) = got {
                let pick = self.below(1 << 20);
                let mut slots = self.slots();
                let handle = (table, owner, handle);
                remember(&mut slots.handles, HANDLES, pick, handle);
                remember(&mut slots.names, NAMES, pick, (handle, region));
            }
            got
        } else {
            self.call(What::Open(who, new.thread, new.grant, new.grace))
        };
        let (Ok(Got::Region(region)) | Ok(Got::Opened(region, _))) = got else {
            return;
        };
        self.put_worker(Worker {
            who: MemberKey::first(region),
            guests: Vec::new(),
            permits: Vec::new(),
        });
        let pick = self.below(REGIONS as u64 - 1) as usize + 1;
        let mut slots = self.slots();
        if slots.regions.len() < REGIONS {
            slots.regions.push(region);
        } else {
            slots.regions[pick] = region;
        }
        drop(slots);
        // By chance alone hardly a region with a name would get one below it, and then no handle
        // could move up to it.
        if let Ok(Got::Opened(_, name)) = got
            && let Some(table) = table.filter(|table| table.region == own)
            && self.one_in(3)
        {
            self.open_region(MemberKey::first(region));
            self.promote(who, table, name, region);
        }
    }

    /// Somebody uses a handle to a region.
    fn use_region_handle(&mut self, who: MemberKey) {
        let own = who.region;
        let named = self.any(
            |slots| &slots.names,
            |((table, owner, _), _)| table.region == own || *owner == own,
        );
        let Some(named) = named else {
            return;
        };
        let ((table, _, handle), _) = named;
        let deed = match self.below(12) {
            0 => Deed::Cancel(self.request()),
            1 => Deed::BeginCancel(self.request()),
            2..=4 => Deed::Result,
            _ => {
                // Only a thread that works where the table is can move an entry up between two
                // other regions.
                let mut names = self.slots().names.clone();
                names.retain(|((table, ..), region)| {
                    table.region == own && !self.below_it(*region).is_empty()
                });
                let pick = self.below(names.len().max(1) as u64) as usize;
                let best = names.get(pick).filter(|_| !self.one_in(8));
                let ((table, _, name), region) = *best.unwrap_or(&named);
                return self.promote(who, table, name, region);
            }
        };
        self.call(What::Use(who, table, handle, deed)).ok();
    }

    /// The regions below this one that the scripts remember.
    fn below_it(&self, region: RegionKey) -> Vec<RegionKey> {
        let mut below = self.slots().regions.clone();
        below.retain(|one| self.world().lies_below(*one, region));
        below
    }

    /// A handle gets an owner further up, the region that this name stands for. When no handle
    /// belongs to a region below that one, a new one does.
    fn promote(&mut self, who: MemberKey, table: TableKey, name: HandleValue, region: RegionKey) {
        let below = self.below_it(region);
        let moved = self.any(
            |slots| &slots.handles,
            |(other, owner, _)| *other == table && below.contains(owner),
        );
        let fits = moved.filter(|(_, owner, _)| below.contains(owner) || self.one_in(4));
        let (from, owner, moved) = match fits {
            Some(moved) => moved,
            None if below.is_empty() => return,
            None => {
                let owner = below[self.below(below.len() as u64) as usize];
                let options = CreateOptions::value_cell(self.below(1000));
                let made = self.call(What::Create(who, table, owner, options));
                let Ok(Got::Handle(new)) = made else {
                    return;
                };
                let pick = self.below(1 << 20);
                let new = (table, owner, new);
                remember(&mut self.slots().handles, HANDLES, pick, new);
                new
            }
        };
        let promoted = What::Use(who, from, moved, Deed::Promote(name));
        if self.call(promoted).is_ok() {
            let mut slots = self.slots();
            let same = |one: &&mut Owned| **one == (from, owner, moved);
            if let Some(one) = slots.handles.iter_mut().find(same) {
                one.1 = region;
            }
        }
    }

    /// Something that is in this list now, best such that `fits`.
    fn any<T: Copy>(
        &mut self,
        list: fn(&Slots) -> &Vec<T>,
        fits: impl Fn(&T) -> bool,
    ) -> Option<T> {
        let all = list(&self.slots()).clone();
        let some: Vec<T> = all.iter().copied().filter(fits).collect();
        let from = if some.is_empty() || self.one_in(8) {
            all
        } else {
            some
        };
        let pick = self.below(from.len().max(1) as u64) as usize;
        from.get(pick).copied()
    }

    fn rights(&mut self) -> Rights {
        let mut rights = Rights::NONE;
        for (right, _) in RIGHTS {
            if !self.one_in(5) {
                rights = rights.union(right);
            }
        }
        rights
    }

    /// The work for a new consumer. If it was revoked in the meantime, that is taken back.
    fn install(&mut self, key: ConsumerKey) {
        self.at.hook.yield_at("the work for a consumer");
        match self.call(What::Installed(key)) {
            Ok(Got::Installed(false)) => {
                let pick = self.below(1 << 20);
                remember(&mut self.slots().consumers, CONSUMERS, pick, key);
            }
            Ok(_) => self.take_down(key),
            Err(_) => {}
        }
    }

    /// This CPU has claimed a consumer.
    fn take_down(&mut self, key: ConsumerKey) {
        self.at.hook.yield_at("the work for a consumer");
        self.world().take_down(self.at.cpu, key);
        self.at.hook.yield_at("the work for a consumer");
        self.call(What::End(key)).ok();
    }

    fn take_some(&mut self, revoked: Revoked) {
        for _ in 0..=self.below(3) {
            let Ok(Got::Claimed(key, _)) = self.call(What::Take(revoked)) else {
                return;
            };
            self.take_down(key);
        }
    }

    fn use_consumers(&mut self, who: MemberKey) {
        let revoked = self.any(|slots| &slots.revoked, |_| true);
        if let Some(revoked) = revoked.filter(|_| self.one_in(3)) {
            return self.take_some(revoked);
        }
        let own = who.region;
        let key = self.any(|slots| &slots.consumers, |key| key.region == own);
        let Some(key) = key else {
            return;
        };
        if self.one_in(3) {
            self.call(What::DeviceDone(key)).ok();
        } else if let Ok(Got::Claimed(key, _)) = self.call(What::GiveBack(who, key)) {
            self.take_down(key);
        }
    }

    fn use_objects(&mut self, who: MemberKey) {
        if self.one_in(5) {
            return self.use_consumers(who);
        }
        if self.one_in(5) {
            return self.use_region_handle(who);
        }
        let own = who.region;
        let known = self.slots().handles.len() as u64;
        let handle = self.any(
            |slots| &slots.handles,
            |(table, owner, _)| table.region == own || *owner == own,
        );
        let Some((table, owner, handle)) = handle.filter(|_| self.below(8) < known) else {
            return self.make_object(own, who);
        };
        let to = Destination {
            table: self.any(|slots| &slots.tables, |_| true).unwrap_or(table),
            owner: self.a_region(),
            mask: self.rights(),
        };
        let to = match self.below(4) {
            0 => Destination {
                owner: to.table.region,
                ..to
            },
            1 => Destination { owner: own, ..to },
            2 => Destination { table, ..to },
            _ => to,
        };
        let old = self.any(|slots| &slots.consumers, |_| true);
        let deed = match self.below(28) {
            0..=3 => {
                let kind = KINDS[self.below(KINDS.len() as u64) as usize].0;
                let right = RIGHTS[self.below(RIGHTS.len() as u64) as usize].0;
                Deed::Find(self.one_in(3).then_some(kind), right)
            }
            4 | 5 => Deed::Write(self.below(1000)),
            6 | 7 => Deed::Duplicate(to.mask),
            8 => Deed::Replace(to.mask),
            9 | 10 => Deed::Transfer(to),
            11 => Deed::DuplicateTo(to),
            12 | 13 => Deed::Rehome(self.a_region()),
            14 | 15 => Deed::Revoke,
            16..=18 => Deed::Derive(self.derive()),
            19..=22 => {
                let kinds = [
                    ConsumerKind::Mapping,
                    ConsumerKind::IoBuffer,
                    ConsumerKind::DeviceDma,
                ];
                Deed::Register(Use {
                    region: if self.one_in(3) { to.owner } else { own },
                    kind: kinds[self.below(3) as usize],
                    device: self.one_in(3),
                })
            }
            23 => Deed::IsRetired,
            24 if old.is_some() => old.map_or(Deed::Release, Deed::Resume),
            _ => Deed::Release,
        };
        let got = self.call(What::Use(who, table, handle, deed));
        let new = match (deed, &got) {
            (Deed::Transfer(to) | Deed::DuplicateTo(to), Ok(Got::Handle(new))) => {
                Some((to.table, to.owner, *new))
            }
            (_, Ok(Got::Handle(new))) => Some((table, owner, *new)),
            _ => None,
        };
        let over = matches!(deed, Deed::Replace(_) | Deed::Transfer(_) | Deed::Release);
        let forget = over && got.is_ok() && !self.one_in(5);
        let pick = self.below(1 << 20);
        let mut slots = self.slots();
        if forget {
            slots.handles.retain(|one| *one != (table, owner, handle));
        }
        if let Some(new) = new {
            remember(&mut slots.handles, HANDLES, pick, new);
        }
        match got {
            Ok(Got::Derived(derived, revoker)) => {
                let handles = &mut slots.handles;
                remember(handles, HANDLES, pick, (table, owner, derived));
                remember(handles, HANDLES, pick + 1, (table, owner, revoker));
                drop(slots);
                if self.one_in(2) {
                    self.derive_on(who, (table, owner), [handle, revoker], derived);
                }
            }
            Ok(Got::Consumer(key)) => {
                drop(slots);
                self.install(key);
                // By chance alone hardly any handle fits to a use with which a device can go on.
                if self.one_in(2) {
                    let again = Deed::Resume(key);
                    self.call(What::Use(who, table, handle, again)).ok();
                }
            }
            Ok(Got::Revoked(revoked)) => {
                remember(&mut slots.revoked, REVOKED, pick, revoked);
                drop(slots);
                if self.one_in(2) {
                    self.take_some(revoked);
                }
            }
            _ => {}
        }
    }

    /// Mostly with what it takes to derive the next one from it, and with no other right: a
    /// handle cannot give what it does not have.
    fn derive(&mut self) -> Derive {
        let mask = self.rights();
        Derive {
            mask: if self.one_in(4) {
                mask
            } else {
                Rights::DUPLICATE.union(Rights::DERIVE_REVOCABLE)
            },
            unmaps: !self.one_in(4),
        }
    }

    /// Each handle comes from the one before, until that is refused. By chance alone no chain
    /// would become too deep. Mostly the handles behind it go, or they fill the table first.
    fn derive_on(
        &mut self,
        who: MemberKey,
        (table, owner): (TableKey, RegionKey),
        mut behind: [HandleValue; 2],
        mut last: HandleValue,
    ) {
        for _ in 0..8 {
            if !self.one_in(4) {
                for old in behind {
                    self.call(What::Use(who, table, old, Deed::Release)).ok();
                }
            }
            let deed = Deed::Derive(self.derive());
            let Ok(Got::Derived(next, revoker)) = self.call(What::Use(who, table, last, deed))
            else {
                return;
            };
            for new in [next, revoker] {
                let pick = self.below(1 << 20);
                remember(
                    &mut self.slots().handles,
                    HANDLES,
                    pick,
                    (table, owner, new),
                );
            }
            behind = [last, revoker];
            last = next;
        }
    }

    fn make_object(&mut self, own: RegionKey, who: MemberKey) {
        let table = self.any(|slots| &slots.tables, |table| table.region == own);
        let new = table.is_none_or(|table| table.region != own) || self.one_in(8);
        let pick = self.below(1 << 20);
        let Some(table) = table.filter(|_| !new || self.one_in(3)) else {
            let (slots, generations) = (self.below(7) as u32, self.below(5) as u32);
            let made = self.call(What::MakeTable(own, slots, generations));
            if let Ok(Got::Table(table)) = made {
                remember(&mut self.slots().tables, TABLES, pick, table);
            }
            return;
        };
        let kind = KINDS[[0, 0, 0, 0, 0, 1, 1, 1, 2, 3, 4, 5][self.below(12) as usize]].0;
        let mut rights = self.rights();
        if !self.one_in(8) {
            for (right, allowed) in [
                (Rights::REHOME, kind == ObjectKind::MemoryObject),
                (Rights::DUPLICATE, kind.allows_duplicate()),
                (Rights::DERIVE_REVOCABLE, kind.allows_derive_revocable()),
                (Rights::TRANSFER, kind.allows_transfer()),
                (Rights::ACCEPT_ENTRY, kind == ObjectKind::Region),
            ] {
                if !allowed {
                    rights = rights.without(right);
                }
            }
        }
        let owner = match self.below(6) {
            0 => table.region,
            1 => self.a_region(),
            _ => own,
        };
        let options = CreateOptions {
            kind,
            initial_rights: rights,
            initial_value: self.below(1000),
            page_charge: self.below(3),
            label: self.below(4),
            pinned: self.one_in(12),
            custody_bound: self.one_in(12),
            sealed_executable: false,
            entry_flags: EntryFlags {
                borrowed: self.one_in(12),
                per_activation: self.one_in(12),
                one_shot: self.one_in(12),
                registered: self.one_in(12),
                custody_bound: self.one_in(12),
                nondelegable: self.one_in(12),
            },
        };
        if let Ok(Got::Handle(handle)) = self.call(What::Create(who, table, owner, options)) {
            remember(
                &mut self.slots().handles,
                HANDLES,
                pick,
                (table, owner, handle),
            );
        }
    }

    fn a_region(&mut self) -> RegionKey {
        let count = self.slots().regions.len() as u64;
        let pick = self.below(count) as usize;
        self.slots().regions[pick]
    }

    fn look_after_regions(&mut self) {
        let region = self.a_region();
        let phase = {
            let world = self.world();
            let id = world.region(region);
            id.ok().map(|id| world.model.state().accounts[id].phase)
        };
        let pick = if self.one_in(3) {
            self.below(12)
        } else {
            match phase {
                Some(Phase::Open) if region == RegionKey::ROOT => 7,
                Some(Phase::Open) => [0, 1, 7, 8][self.below(4) as usize],
                Some(Phase::Closing) => 2,
                Some(Phase::Draining) => [3, 7, 9, 10][self.below(4) as usize],
                Some(Phase::Finalizing) => [4, 5][self.below(2) as usize],
                Some(Phase::Closed) => 6,
                None => 7,
            }
        };
        match pick {
            0 | 8 => {
                let thread = self.new_thread();
                if let Ok(Got::Member(who)) = self.call(What::Join(region, thread)) {
                    self.put_worker(Worker {
                        who,
                        guests: Vec::new(),
                        permits: Vec::new(),
                    });
                }
            }
            1 => {
                let request = self.request();
                let stays = self.calm && !self.one_in(4);
                if !stays && region != RegionKey::ROOT || self.one_in(60) {
                    if self.one_in(3) {
                        self.call(What::BeginCancel(region, request)).ok();
                    } else {
                        self.call(What::Cancel(region, request)).ok();
                    }
                }
            }
            2 => {
                let now = self.world().clock;
                let until = (!self.one_in(4)).then(|| now + self.below(300));
                if self.one_in(3) {
                    self.call(What::BeginDrain(region, until)).ok();
                } else {
                    self.call(What::Drain(region, until)).ok();
                }
            }
            3 => {
                self.call(What::Finalize(region)).ok();
            }
            4 => {
                let steps = 1 + self.below(3) as usize;
                if let Ok(Got::Claimed(key, _)) = self.call(What::Clean(region, steps)) {
                    self.take_down(key);
                }
            }
            5 => {
                self.call(What::Close(region)).ok();
            }
            6 => {
                self.call(What::GiveUp(region)).ok();
            }
            9 => {
                if self.one_in(12) {
                    self.call(What::Expire(region)).ok();
                }
            }
            10 | 11 => {
                let turn = self.slots().turns.pop();
                if let Some(turn) = turn {
                    let abandoned = self.one_in(3);
                    self.call(What::EndTurn(turn, abandoned)).ok();
                    if self.one_in(4) {
                        self.slots().turns.push(turn);
                    }
                }
            }
            _ if self.one_in(3) => {
                self.call(What::NextLook(region)).ok();
            }
            _ => {
                self.call(What::Look(region)).ok();
            }
        }
    }

    /// The finalizer lane has the walks of threads that were ended.
    fn finish_a_walk(&mut self) {
        let walks = self.world().walks.len() as u64;
        if walks == 0 {
            return;
        }
        let pick = self.below(walks) as usize;
        let top = self.world().walks.get(pick).map(|(top, ..)| *top);
        let most = self.below(3) as usize;
        if let Some(top) = top {
            self.call(What::Tell(top, most)).ok();
        }
    }

    /// Every walk goes on in the smallest slices, and that has to come to an end.
    fn end_walks(&mut self) -> bool {
        let walks = self.world().walks.clone();
        for (top, ..) in walks {
            let mut slices = 0;
            while self.call(What::Tell(top, 1)) == Ok(Got::Told(false)) {
                slices += 1;
                if slices == 1_000 {
                    let mut world = self.world();
                    world.blame(|| format!("the walk below {top:?} comes to no end"));
                    return false;
                }
            }
        }
        true
    }

    /// All regions end, on one CPU. What does not go by itself has no time any more in the second
    /// round, and then the kernel ends it.
    fn wind_down(&mut self) {
        let (mut regions, members, guests) = {
            let world = self.world();
            let regions = world.regions.iter();
            let regions = regions.map(|(&key, &id)| (id, RegionKey::unpack(key)));
            let members = world.members.iter().map(|(who, ..)| *who);
            let guests = world.guests.iter().map(|(guest, _)| *guest);
            (
                regions.collect::<Vec<_>>(),
                members.collect::<Vec<_>>(),
                guests.collect::<Vec<_>>(),
            )
        };
        regions.sort_unstable_by_key(|(id, _)| *id);
        regions.remove(model::ROOT);
        if !self.end_walks() {
            return;
        }
        for &guest in guests.iter().rev() {
            if self.one_in(2) {
                self.call(What::CutShort(guest)).ok();
            }
            self.call(What::Leave(guest)).ok();
        }
        // Also those that no script has kept.
        let turns = {
            let world = self.world();
            let tickets = &world.model.state().tickets;
            let turns = world.permits.iter().filter(|(turn, id)| {
                turn.kind == ObligationKind::ServiceTurn
                    && tickets[*id].decision == model::Decision::Reserved
            });
            turns.map(|(turn, _)| *turn).collect::<Vec<_>>()
        };
        for turn in turns {
            self.call(What::EndTurn(turn, true)).ok();
        }
        for &(_, region) in &regions {
            let request = CancelRequest::of(CancelKind::User);
            self.call(What::Cancel(region, request)).ok();
            self.call(What::Drain(region, Some(u64::MAX))).ok();
        }
        for &who in &members {
            if who.region != RegionKey::ROOT {
                self.call(What::Exit(who)).ok();
            }
        }
        for by_force in [false, true] {
            // Who belongs to the root cannot go back there when its time is up.
            if by_force && self.world().model.is_over(model::ROOT) {
                for &who in members.iter().filter(|who| who.region == RegionKey::ROOT) {
                    self.call(What::Exit(who)).ok();
                }
            }
            for &(id, region) in regions.iter().rev() {
                if self.world().model.state().accounts[id].phase == Phase::Closed {
                    continue;
                }
                if by_force {
                    self.call(What::Expire(region)).ok();
                    for &guest in guests.iter().rev().filter(|guest| guest.region == region) {
                        self.call(What::CutShort(guest)).ok();
                    }
                    for &who in members.iter().filter(|who| who.region == region) {
                        self.call(What::Exit(who)).ok();
                    }
                }
                self.call(What::Finalize(region)).ok();
                self.clean_up(id, region);
                if self.call(What::Close(region)).is_ok() {
                    self.world().count(if by_force {
                        "a region closed by force at the end"
                    } else {
                        "a region closed at the end"
                    });
                }
                if self.one_in(2) {
                    self.call(What::GiveUp(region)).ok();
                }
            }
        }
        // Nobody can keep a region open.
        let mut world = self.world();
        let accounts = world.model.state().accounts.iter().enumerate().skip(1);
        let open = accounts.filter(|(_, account)| account.phase != Phase::Closed);
        let open = open.map(|(id, _)| id).collect::<Vec<_>>();
        if world.fault.is_none() && !open.is_empty() {
            world.blame(|| format!("regions {open:?} never close"));
        }
    }

    fn clean_up(&mut self, id: usize, region: RegionKey) {
        // At first it can be in the middle of a round that another CPU has begun.
        let mut begins = false;
        for _ in 0..10_000 {
            match self.call(What::Clean(region, 3)) {
                Ok(Got::Clean(false)) => {}
                Ok(Got::Claimed(key, _)) => self.take_down(key),
                Ok(Got::InUse) => {
                    if !mem::replace(&mut begins, true) {
                        continue;
                    }
                    let mut world = self.world();
                    if !world.all_in_use(id) {
                        world.blame(|| format!("{region:?} waits for nobody"));
                        return;
                    }
                    let known = world.consumers.iter();
                    let known = known.map(|one| one.key).collect::<Vec<_>>();
                    drop(world);
                    for key in known {
                        self.call(What::DeviceDone(key)).ok();
                    }
                }
                _ => return,
            }
        }
        let mut world = self.world();
        world.blame(|| format!("the cleanup of {region:?} comes to no end"));
    }
}

fn machine(cpus: usize, seed: u64, grant: Budget) -> Result<Board, String> {
    let model = Model::with_funded_close(budget(grant));
    let model = model.map_err(|refusal| format!("no model: {refusal:?}"))?;
    let root = MemberKey::first(RegionKey::ROOT);
    // Two ways up and three regions more, and before each lock its CPU masks interrupts.
    let most = 2 * (2 * MAX_REGION_DEPTH as usize + 4);
    let locks = (0..cpus).map(|cpu| CpuLockState::try_new(cpu, most, 1));
    let locks = locks.collect::<Result<_, _>>();
    let locks = locks.map_err(|error| format!("no check of the locks: {error:?}"))?;
    Ok(Board(Mutex::new(World {
        model,
        clock: 0,
        rng: DetRng::new(seed.wrapping_mul(0xd6e8_feb8_6659_fd93) | 1),
        regions: BTreeMap::from([(RegionKey::ROOT.pack(), model::ROOT)]),
        members: vec![(root, Member::first(model::ROOT), 0)],
        guests: Vec::new(),
        permits: Vec::new(),
        tables: Vec::new(),
        objects: Vec::new(),
        consumers: Vec::new(),
        parts: Vec::new(),
        calls: (0..cpus).map(|_| None).collect(),
        done: vec![false; cpus],
        locks,
        owed: vec![None; cpus],
        alone: true,
        walks: Vec::new(),
        history: BTreeMap::new(),
        passed_on: BTreeMap::new(),
        woken: BTreeMap::new(),
        called_up: BTreeMap::new(),
        out_of_time: BTreeSet::new(),
        began_late: BTreeSet::new(),
        events: 0,
        tally: BTreeMap::new(),
        fault: None,
    })))
}

/// What the root has in these runs.
const ROOT_GRANT: Budget = Budget {
    cost: 400,
    cpu: 400,
    traffic: Traffic {
        io_bytes: 60,
        io_ops: 60,
        network_bytes: 60,
        audit_bytes: 60,
    },
    memory_guarantee: 60,
    memory_limit: 80,
    priority_ceiling: 200,
    deadline: u64::MAX,
};

/// CPUs use the same few regions. `Err` says that the run itself did not come to its end.
pub fn run(cpus: usize, seed: u64, steps: usize) -> Result<Outcome, String> {
    let board = machine(cpus, seed, ROOT_GRANT)?;
    let tree = RegionTree::try_new(0, ROOT_GRANT, true, &mut AllocBudget::unlimited());
    let tree = tree.map_err(|error| format!("no regions: {error:?}"))?;
    let slots = Mutex::new(Slots::new());
    board.world().alone = false;
    let on_cpu = |vcpu: &mut cpu::Cpu| {
        let id = vcpu.id();
        let mask = AtomicIrqMask::new(false);
        let hook = Hook {
            lab: LabYield::new(vcpu),
            board: &board,
        };
        let mut script = Script {
            tree: &tree,
            slots: &slots,
            at: At {
                cpu: id,
                host: &board,
                mask: &mask,
                hook: &hook,
            },
            rng: DetRng::new(
                (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ ((id as u64 + 1) << 32),
            ),
            hand: Hand::default(),
            counts: cpus == 1,
            short: true,
            // Beside each number of CPUs and each kind of schedule.
            calm: seed / 6 % 2 == 1,
        };
        for _ in 0..steps {
            if script.world().fault.is_some() {
                break;
            }
            script.act();
        }
        script.world().done[id] = true;
        hook.lab.finish()
    };
    let mode = if seed.is_multiple_of(2) {
        ScheduleMode::Uniform
    } else {
        ScheduleMode::pct(2, 1 << 13).map_err(|error| format!("PCT mode: {error:?}"))?
    };
    let explore = || cpu::explore_with_mode(cpus, mode, seed, 1 << 18, on_cpu);
    let Ok(ran) = catch_unwind(AssertUnwindSafe(explore)) else {
        let world = board.0.lock();
        let mut world = world.unwrap_or_else(PoisonError::into_inner);
        world.blame(|| "a virtual CPU panicked".to_owned());
        return Ok(world.outcome());
    };
    if ran.is_err() && board.world().fault.is_none() {
        return Err(format!("fos-lab stopped: {:?}", ran.err()));
    }
    board.world().all_unlocked();
    if board.world().fault.is_none() {
        compare(&tree, &board);
    }
    if board.world().fault.is_none() {
        board.world().alone = false;
        let mut script = Script {
            tree: &tree,
            slots: &slots,
            at: At {
                cpu: 0,
                host: &board,
                mask: &AtomicIrqMask::new(false),
                hook: &NoopYield,
            },
            rng: DetRng::new(seed.wrapping_mul(0xa076_1d64_78bd_642f) | 1),
            hand: Hand::default(),
            counts: true,
            short: true,
            calm: false,
        };
        script.wind_down();
    }
    board.world().all_unlocked();
    if board.world().fault.is_none() {
        compare(&tree, &board);
    }
    let outcome = board.world().outcome();
    Ok(outcome)
}

impl World {
    fn all_unlocked(&mut self) {
        let held = self
            .locks
            .iter()
            .map(CpuLockState::hold_count)
            .sum::<usize>();
        if held != 0 {
            self.blame(|| format!("{held} guards are left when all is quiet"));
        }
    }

    fn outcome(&mut self) -> Outcome {
        Outcome {
            tally: self.tally.clone(),
            fault: self.fault.clone(),
        }
    }
}

/// The records agree with each other, and there are as many regions as in the model.
fn count_again(tree: &RegionTree, at: &At<'_, Board>, after: Option<What>) {
    let tables = &mut CountTables::default();
    let counted = tree.recount(at, tables, &mut AllocBudget::unlimited());
    let mut world = at.host.world();
    let regions = world.regions.values();
    let regions = regions.filter(|&&id| !world.model.is_gone(id)).count();
    match counted {
        Ok(census)
            if census.live + census.closed == regions
                && (census.untold == 0 || !world.walks.is_empty()) => {}
        _ => world.blame(|| format!("{regions} regions after {after:?}, counted {counted:x?}")),
    }
    world.count("everything counted again");
}

/// Now that all is quiet, every region is what the model says.
fn compare(tree: &RegionTree, board: &Board) {
    let mask = AtomicIrqMask::new(false);
    let at = At {
        cpu: 0,
        host: board,
        mask: &mask,
        hook: &NoopYield,
    };
    let known: Vec<(RegionKey, usize)> = {
        let mut world = board.world();
        world.alone = true;
        let regions = world.regions.iter();
        regions
            .map(|(&key, &id)| (RegionKey::unpack(key), id))
            .collect()
    };
    count_again(tree, &at, None);
    for (key, id) in known {
        let view = tree.look(&at, key);
        let mut world = board.world();
        let expected = if world.model.is_gone(id) {
            Err(RegionError::NoRegion)
        } else {
            Ok(world.view(id))
        };
        if view != expected {
            world.blame(|| format!("at rest region {id} is {view:?}, the model says {expected:?}"));
        }
        world.count("region compared at rest");
    }
}

/// Lets CPU 1 act once, at one of the moments at which CPU 0 is in the middle of a call and holds
/// no lock.
struct Between<'a> {
    board: &'a Board,
    /// So many such moments pass before that. Afterwards it is [`ACTED`].
    left: Cell<usize>,
    act: &'a dyn Fn(),
}

const ACTED: usize = usize::MAX;

impl YieldHook for Between<'_> {
    fn yield_at(&self, point: &'static str) {
        assert_ne!(
            point, "irq_spin_wait",
            "a CPU holds a lock between two steps"
        );
        let left = self.left.get();
        if left == ACTED || self.board.world().locks[0].hold_count() != 0 {
            return;
        }
        if left == 0 {
            self.left.set(ACTED);
            (self.act)();
        } else {
            self.left.set(left - 1);
        }
    }
}

/// What the pairs of calls name.
struct Cast {
    region: RegionKey,
    /// Below `region`. It has a grace for its cleanup.
    child: RegionKey,
    /// Below `child`.
    low: RegionKey,
    /// Below `region`, too. Its time ends first.
    side: RegionKey,
    /// Of `region`.
    first: MemberKey,
    /// It holds two permits.
    here: MemberKey,
    /// It is a guest in `side`.
    away: MemberKey,
    guest: GuestKey,
    /// Of `child`.
    inner: MemberKey,
    /// It holds a permit.
    busy: MemberKey,
    /// Of `low`. It holds a permit.
    deep: MemberKey,
    /// Of `side`.
    aside: MemberKey,
    permit: PermitKey,
    /// `child` pays for it.
    turn: PermitKey,
    /// Of `region` and of `child`.
    table: TableKey,
    lower: TableKey,
    handles: Vec<HandleValue>,
    /// It stands for `child`.
    name: HandleValue,
    /// So does this, and it takes no entries.
    plain: HandleValue,
    /// The table of the root, and a handle in it that stands for `region`.
    over: TableKey,
    top: HandleValue,
    /// Two handles in the table of `child`: to an object, and one that stands for `region`.
    inside: HandleValue,
    above: HandleValue,
    /// A device can go on with it.
    resting: ConsumerKey,
    device: ConsumerKey,
    /// Its cell is revoked.
    dma: ConsumerKey,
    revoked: Revoked,
    /// A revoked cell that is gone.
    stale: Revoked,
}

/// What this call has to give for the pairs to have a start.
macro_rules! made {
    ($script:expr, $kind:ident, $what:expr) => {
        match $script.call($what) {
            Ok(Got::$kind(made)) => made,
            got => return Err(format!("the cast is not complete: {got:?}")),
        }
    };
}

/// All the rights that the model knows.
fn every_right() -> Rights {
    let all = RIGHTS.iter();
    all.fold(Rights::NONE, |all, (right, _)| all.union(*right))
}

/// Those of them that an object can have that stands for no region.
fn every_plain_right() -> Rights {
    every_right().without(Rights::ACCEPT_ENTRY)
}

/// When the time of `side` ends, and that of `region` ends twice as late.
const LATE: u64 = 1_000_000;

/// How far the regions have come before the two calls.
pub const STAGES: usize = 19;

impl Cast {
    fn new(script: &mut Script<'_>) -> Result<Self, String> {
        let root = MemberKey::first(RegionKey::ROOT);
        let grant = |cost, memory, deadline| Budget {
            cost,
            cpu: 2 * cost,
            memory_guarantee: memory,
            memory_limit: 2 * memory,
            deadline,
            ..SMALL
        };
        let all = every_right();
        let to = |table, owner| Destination {
            table,
            owner,
            mask: all,
        };
        let over = made!(script, Table, What::MakeTable(RegionKey::ROOT, 4, 3));
        let new = Opening {
            thread: 1,
            grant: grant(150, 45, 2 * LATE),
            grace: None,
        };
        let named = Destination {
            mask: all.without(Rights::REHOME),
            ..to(over, RegionKey::ROOT)
        };
        let opened = script.call(What::OpenWithHandle(root, new, named));
        let Ok(Got::Opened(region, top)) = opened else {
            return Err(format!("the cast is not complete: {opened:?}"));
        };
        let first = MemberKey::first(region);
        let here = made!(script, Member, What::Join(region, 2));
        let away = made!(script, Member, What::Join(region, 3));
        let table = made!(script, Table, What::MakeTable(region, 24, 3));

        let new = Opening {
            thread: 4,
            grant: grant(20, 8, u64::MAX),
            grace: Some(5),
        };
        let named = Destination {
            mask: all.without(Rights::REHOME),
            ..to(table, region)
        };
        let opened = script.call(What::OpenWithHandle(first, new, named));
        let Ok(Got::Opened(child, name)) = opened else {
            return Err(format!("the cast is not complete: {opened:?}"));
        };
        let inner = MemberKey::first(child);
        let busy = made!(script, Member, What::Join(child, 5));
        // One name and one use, and its memory is full.
        let below = grant(6, 1, u64::MAX);
        let low = made!(script, Region, What::Open(inner, 6, below, None));
        let deep = MemberKey::first(low);
        let beside = grant(20, 6, LATE);
        let side = made!(script, Region, What::Open(first, 7, beside, None));
        let guest = made!(script, Guest, What::Enter(away, side));

        let lease = |who, amount| What::Reserve(who, ObligationKind::Lease, amount);
        let permit = made!(script, Permit, lease(here, 3));
        made!(script, Permit, lease(here, 2));
        made!(script, Permit, lease(busy, 1));
        made!(script, Permit, lease(deep, 1));
        let turn = made!(script, Permit, What::Queue(Payer::Member(inner)));
        script.slots().turns.push(turn);

        // Two objects of `region`, and one of `child` that `region` has a handle to.
        let lower = made!(script, Table, What::MakeTable(child, 8, 3));
        let memory = CreateOptions {
            initial_rights: every_plain_right(),
            ..CreateOptions::memory_object(7, 1)
        };
        let own = made!(script, Handle, What::Create(here, table, region, memory));
        let once = CreateOptions {
            entry_flags: EntryFlags {
                nondelegable: true,
                ..EntryFlags::ordinary()
            },
            initial_rights: every_plain_right().without(Rights::REHOME),
            ..CreateOptions::value_cell(8)
        };
        let once = made!(script, Handle, What::Create(here, table, region, once));
        let far = made!(script, Handle, What::Create(here, table, child, memory));
        let more = made!(script, Handle, What::Create(here, table, child, memory));
        let by = |handle, deed| What::Use(here, table, handle, deed);
        let given = Deed::DuplicateTo(to(table, region));
        let given = made!(script, Handle, by(far, given));
        let down = made!(script, Handle, by(own, Deed::DuplicateTo(to(table, child))));
        let deepest = made!(script, Handle, by(own, Deed::DuplicateTo(to(table, low))));
        let inside = made!(script, Handle, by(own, Deed::DuplicateTo(to(lower, child))));
        let spare = made!(script, Handle, by(own, Deed::Duplicate(all)));
        let plain = Deed::Duplicate(all.without(Rights::ACCEPT_ENTRY));
        let plain = made!(script, Handle, by(name, plain));
        let above = Deed::DuplicateTo(to(lower, child));
        let above = made!(script, Handle, What::Use(root, over, top, above));
        // The root keeps a handle to an object of `region` and one that stands for `child`.
        let kept = made!(script, Handle, What::Create(here, table, region, memory));
        for handle in [kept, name] {
            let up = Deed::DuplicateTo(to(over, RegionKey::ROOT));
            made!(script, Handle, by(handle, up));
        }

        // Four cells, one below the other, and one that is revoked, and what uses them. That
        // one lies where another revoked one was before.
        let part = |unmaps| Derive { mask: all, unmaps };
        let mut derive = |handle, unmaps| {
            let made = script.call(by(handle, Deed::Derive(part(unmaps))));
            let Ok(Got::Derived(derived, revoker)) = made else {
                return Err(format!("the cast is not complete: {made:?}"));
            };
            Ok((derived, revoker))
        };
        let (derived, revoker) = derive(own, true)?;
        let (second, last) = derive(derived, true)?;
        let (loose, quiet) = derive(second, false)?;
        let (fourth, base) = derive(loose, true)?;
        let (short, old) = derive(spare, true)?;
        let stale = made!(script, Revoked, by(old, Deed::Revoke));
        for gone in [short, old] {
            made!(script, Ended, by(gone, Deed::Release));
        }
        let derived_again = script.call(by(spare, Deed::Derive(part(true))));
        let Ok(Got::Derived(third, cut)) = derived_again else {
            return Err(format!("the cast is not complete: {derived_again:?}"));
        };
        let mut register = |handle, region, kind, device| {
            let new = Deed::Register(Use {
                region,
                kind,
                device,
            });
            let key = made!(script, Consumer, by(handle, new));
            script.install(key);
            Ok(key)
        };
        let resting = register(second, region, ConsumerKind::DeviceDma, false)?;
        let device = register(second, side, ConsumerKind::IoBuffer, true)?;
        let dma = register(third, region, ConsumerKind::DeviceDma, false)?;
        register(given, side, ConsumerKind::IoBuffer, true)?;
        register(own, low, ConsumerKind::Mapping, false)?;
        let revoked = made!(script, Revoked, by(cut, Deed::Revoke));
        Ok(Self {
            region,
            child,
            low,
            side,
            first,
            here,
            away,
            guest,
            inner,
            busy,
            deep,
            aside: MemberKey::first(side),
            permit,
            turn,
            table,
            lower,
            handles: vec![
                own, once, far, more, given, down, deepest, derived, second, loose, fourth, third,
                revoker, last, quiet, base, cut, name,
            ],
            name,
            plain,
            over,
            top,
            inside,
            above,
            resting,
            device,
            dma,
            revoked,
            stale,
        })
    }

    fn go_to(&self, script: &mut Script<'_>, stage: usize) {
        let user = CancelRequest::of(CancelKind::User);
        let all = [self.region, self.child, self.low, self.side];
        match stage {
            0 => {}
            1 => {
                script.call(What::Cancel(self.child, user)).ok();
            }
            2 => {
                script.call(What::BeginCancel(self.region, user)).ok();
            }
            3 | 4 => {
                script.call(What::Cancel(self.region, user)).ok();
                for region in all {
                    let until = (stage == 3).then_some(u64::MAX);
                    script.call(What::Drain(region, until)).ok();
                }
            }
            5 => script.world().clock = LATE,
            6 => script.world().clock = 2 * LATE,
            // Only `child` drains, and what lies below it.
            11 => {
                script.call(What::Cancel(self.child, user)).ok();
                for region in [self.child, self.low] {
                    script.call(What::Drain(region, Some(u64::MAX))).ok();
                }
            }
            // The time of `region` is up. First only that region knows it, and then all do.
            14 | 15 => {
                script.call(What::Cancel(self.region, user)).ok();
                for region in all {
                    script.call(What::Drain(region, Some(u64::MAX))).ok();
                }
                script.call(What::Expire(self.region)).ok();
                if stage == 15 {
                    script.call(What::Tell(self.region, usize::MAX)).ok();
                }
            }
            // The same, and what lies below it does not drain yet.
            16 => {
                script.call(What::Cancel(self.region, user)).ok();
                script.call(What::Drain(self.region, Some(u64::MAX))).ok();
                script.call(What::Expire(self.region)).ok();
                script.call(What::Tell(self.region, usize::MAX)).ok();
            }
            // The threads of `region` have all gone in time, and those below have more of it. The
            // cutoff of `region` comes with the next steps, or all know that it has passed.
            17 | 18 => {
                script.call(What::Leave(self.guest)).ok();
                script.call(What::Cancel(self.region, user)).ok();
                script.call(What::Drain(self.region, Some(LATE / 2))).ok();
                for region in [self.child, self.side] {
                    script.call(What::Drain(region, Some(u64::MAX))).ok();
                }
                for who in [self.first, self.here, self.away] {
                    script.call(What::Exit(who)).ok();
                }
                if stage == 17 {
                    script.world().clock = LATE / 2 - 2;
                } else {
                    script.world().clock = LATE / 2;
                    script.call(What::Tell(self.region, usize::MAX)).ok();
                }
            }
            _ => {
                script.call(What::Leave(self.guest)).ok();
                script.call(What::Cancel(self.region, user)).ok();
                for region in all {
                    script.call(What::Drain(region, Some(u64::MAX))).ok();
                }
                for who in [
                    self.first, self.here, self.away, self.inner, self.busy, self.deep, self.aside,
                ] {
                    script.call(What::Exit(who)).ok();
                }
                if stage > 7 {
                    self.end(script, self.low, stage > 8);
                }
                if stage > 8 {
                    script.call(What::EndTurn(self.turn, false)).ok();
                    self.end(script, self.child, stage > 9);
                    self.end(script, self.side, stage > 9);
                }
                if stage > 9 {
                    script.call(What::Finalize(self.region)).ok();
                }
                if stage > 11 {
                    self.drop_handles(script, stage > 12);
                }
            }
        }
    }

    /// The cleanup of `region` goes on until it has no handles any more, and if `void` is set
    /// until all of its objects are revoked, too.
    fn drop_handles(&self, script: &mut Script<'_>, void: bool) {
        let Ok(id) = script.world().region(self.region) else {
            return;
        };
        for _ in 0..100 {
            let goes_on = {
                let world = script.world();
                let mut things = world.model.things().iter();
                let live = things.any(|one| one.home == id && one.condition == Condition::Live);
                world.model.holdings(id).names != 0 || (void && live)
            };
            if !goes_on {
                return;
            }
            script.call(What::Clean(self.region, 1)).ok();
        }
    }

    /// The cleanup of a region, and whether it closes after that.
    fn end(&self, script: &mut Script<'_>, region: RegionKey, closes: bool) {
        script.call(What::Finalize(region)).ok();
        if !closes {
            return;
        }
        let id = script.world().region(region);
        script.clean_up(id.unwrap_or(usize::MAX), region);
        script.call(What::Close(region)).ok();
    }

    /// Each call with each of the names that it can have here.
    fn calls(&self) -> Vec<What> {
        let user = CancelRequest::of(CancelKind::User);
        let fault = CancelSubReason::ComponentFault;
        let fault = CancelRequest::new(CancelKind::FailFast, Some(fault));
        let shutdown = CancelRequest::of(CancelKind::Shutdown);
        let mut calls = Vec::new();
        for region in [self.region, self.child, self.low, self.side] {
            calls.extend([
                What::Cancel(region, user),
                What::Cancel(region, fault),
                What::BeginCancel(region, shutdown),
                What::Tell(region, 1),
                What::Drain(region, None),
                What::Drain(region, Some(u64::MAX)),
                What::Expire(region),
                What::Finalize(region),
                What::Clean(region, 1),
                What::Clean(region, 4),
                What::Close(region),
                What::GiveUp(region),
                What::Look(region),
                What::NextLook(region),
                What::Join(region, 90),
            ]);
        }
        for who in [
            self.first, self.here, self.away, self.inner, self.busy, self.deep, self.aside,
        ] {
            calls.extend([
                What::Finish(who),
                What::Exit(who),
                What::Spend(who, 1, 1, Traffic::ZERO),
                What::SpendCleanup(who, 1),
                What::Reserve(who, ObligationKind::Lease, 1),
                What::Enter(who, self.child),
                What::Enter(who, self.side),
                What::Queue(Payer::Member(who)),
            ]);
        }
        let small = Budget {
            cost: 1,
            cpu: 4,
            memory_guarantee: 1,
            memory_limit: 2,
            ..SMALL
        };
        calls.extend([
            What::Open(self.here, 91, small, None),
            What::Open(self.inner, 92, small, Some(1)),
            What::Leave(self.guest),
            What::CutShort(self.guest),
            What::SpendAsGuest(self.guest, 1, Traffic::ZERO),
            What::Queue(Payer::Guest(self.guest)),
            What::Settle(self.permit, true),
            What::Settle(self.permit, false),
            What::EndTurn(self.turn, true),
            What::EndTurn(self.turn, false),
            What::MakeTable(self.region, 4, 2),
            What::Create(
                self.here,
                self.table,
                self.region,
                CreateOptions {
                    initial_rights: every_plain_right(),
                    ..CreateOptions::memory_object(1, 1)
                },
            ),
            What::Create(
                self.here,
                self.table,
                self.side,
                CreateOptions {
                    initial_rights: every_plain_right(),
                    ..CreateOptions::memory_object(2, 0)
                },
            ),
            What::OpenWithHandle(
                self.here,
                Opening {
                    thread: 93,
                    grant: small,
                    grace: None,
                },
                Destination {
                    table: self.table,
                    owner: self.side,
                    mask: every_right().without(Rights::REHOME),
                },
            ),
            What::DeviceDone(self.device),
            What::GiveBack(self.here, self.resting),
            What::GiveBack(self.aside, self.device),
            What::Take(self.revoked),
            What::Take(self.stale),
            What::Use(
                self.inner,
                self.lower,
                self.inside,
                Deed::Promote(self.above),
            ),
            What::Use(self.inner, self.lower, self.above, Deed::Cancel(user)),
        ]);
        let root = MemberKey::first(RegionKey::ROOT);
        for (who, table, name) in [
            (self.here, self.table, self.name),
            (root, self.over, self.top),
        ] {
            let by = |deed| What::Use(who, table, name, deed);
            calls.extend([
                by(Deed::Cancel(fault)),
                by(Deed::BeginCancel(shutdown)),
                by(Deed::Result),
                by(Deed::Release),
            ]);
        }
        let all = every_right();
        let to = |table, owner| Destination {
            table,
            owner,
            mask: all,
        };
        for &handle in &self.handles {
            let deeds = [
                Deed::Find(None, Rights::READ),
                Deed::Write(5),
                Deed::Duplicate(Rights::READ),
                Deed::Replace(all),
                Deed::Transfer(to(self.lower, self.child)),
                Deed::DuplicateTo(to(self.table, self.side)),
                Deed::DuplicateTo(to(self.table, self.low)),
                Deed::Rehome(self.child),
                Deed::Rehome(self.side),
                Deed::Derive(Derive {
                    mask: Rights::READ,
                    unmaps: false,
                }),
                Deed::Register(Use {
                    region: self.side,
                    kind: ConsumerKind::Mapping,
                    device: false,
                }),
                Deed::Register(Use {
                    region: self.low,
                    kind: ConsumerKind::Mapping,
                    device: false,
                }),
                Deed::Register(Use {
                    region: self.region,
                    kind: ConsumerKind::IoBuffer,
                    device: false,
                }),
                Deed::Resume(self.resting),
                Deed::Resume(self.device),
                Deed::Resume(self.dma),
                Deed::IsRetired,
                Deed::Revoke,
                Deed::Release,
                Deed::Promote(self.name),
                Deed::Promote(self.plain),
            ];
            let by = |who, deed| What::Use(who, self.table, handle, deed);
            calls.extend(deeds.map(|deed| by(self.here, deed)));
            calls.push(by(self.inner, Deed::Find(None, Rights::READ)));
        }
        calls
    }

    /// What a new handle is good for.
    fn look_at(&self, script: &mut Script<'_>, what: What, got: &Answer) {
        let (table, new) = match (what, got) {
            (
                What::Use(_, _, _, Deed::Transfer(to) | Deed::DuplicateTo(to)),
                Ok(Got::Handle(new)),
            ) => (to.table, [Some(*new), None]),
            (What::Create(_, table, ..) | What::Use(_, table, ..), Ok(Got::Handle(new))) => {
                (table, [Some(*new), None])
            }
            (What::Use(_, table, ..), Ok(Got::Derived(derived, revoker))) => {
                (table, [Some(*derived), Some(*revoker)])
            }
            _ => return,
        };
        let who = if table == self.lower {
            self.inner
        } else {
            self.here
        };
        for handle in new.into_iter().flatten() {
            let find = Deed::Find(None, Rights::NONE);
            script.call(What::Use(who, table, handle, find)).ok();
        }
    }

    /// CPU 1 makes one of the calls, or it takes several steps of a cancel.
    fn others(&self) -> Vec<Vec<What>> {
        let shutdown = CancelRequest::of(CancelKind::Shutdown);
        let mut others: Vec<Vec<What>> = self.calls().into_iter().map(|one| vec![one]).collect();
        others.extend((1..=6).map(|most| {
            vec![
                What::Tell(self.region, usize::MAX),
                What::BeginCancel(self.region, shutdown),
                What::Tell(self.region, most),
            ]
        }));
        // The same when the time is up, and a child that begins to drain only then.
        others.extend((1..=6).map(|most| {
            vec![
                What::Expire(self.region),
                What::Tell(self.region, most),
                What::Drain(self.child, Some(u64::MAX)),
            ]
        }));
        // Nobody goes on for a thread that lets the child drain and is ended.
        others.push(vec![
            What::Expire(self.region),
            What::Tell(self.region, usize::MAX),
            What::BeginDrain(self.child, Some(u64::MAX)),
            What::Tell(self.region, usize::MAX),
        ]);
        others
    }
}

/// One start, and CPU 1 does `other` at the moment `when` of the call `one`. The answer is how
/// many such moments there were if it did nothing, and what the model did not allow.
fn pair(
    stage: usize,
    one: usize,
    other: Option<(usize, usize)>,
) -> Result<(usize, Outcome), String> {
    let board = machine(2, 1, ROOT_GRANT)?;
    let tree = RegionTree::try_new(0, ROOT_GRANT, true, &mut AllocBudget::unlimited());
    let tree = tree.map_err(|error| format!("no regions: {error:?}"))?;
    let slots = Mutex::new(Slots::new());
    board.world().alone = false;
    let masks = [const { AtomicIrqMask::new(false) }; 2];
    let at = |cpu: usize| At {
        cpu,
        host: &board,
        mask: &masks[cpu],
        hook: &NoWait,
    };
    let mut start = Script::led(&tree, &slots, at(0));
    let cast = Cast::new(&mut start)?;
    cast.go_to(&mut start, stage);

    let second = RefCell::new(Script::led(&tree, &slots, at(1)));
    let (which, when) = other.unwrap_or((0, ACTED - 1));
    let others = cast.others();
    let made = RefCell::new(Vec::new());
    let act = || {
        for &what in &others[which] {
            let got = second.borrow_mut().call(what);
            made.borrow_mut().push((what, got));
        }
    };
    let between = Between {
        board: &board,
        left: Cell::new(when),
        act: &act,
    };
    let within = At {
        hook: &between,
        ..at(0)
    };
    let mut first = Script::led(&tree, &slots, within);
    let what = cast.calls()[one];
    let got = first.call(what);
    let moments = when - between.left.replace(ACTED).min(when);
    made.borrow_mut().push((what, got));
    first.empty_hand();
    second.borrow_mut().empty_hand();
    for (what, got) in made.take() {
        cast.look_at(&mut start, what, &got);
    }
    start.end_walks();
    board.world().all_unlocked();
    if board.world().fault.is_none() {
        compare(&tree, &board);
    }
    // Then all of it ends, so that nothing stays behind unnoticed.
    if board.world().fault.is_none() {
        board.world().alone = false;
        start.wind_down();
    }
    if board.world().fault.is_none() {
        compare(&tree, &board);
    }
    let outcome = board.world().outcome();
    Ok((moments, outcome))
}

/// The pairs that a run of [`pairs`] has tried, and the first that the model did not allow.
#[derive(Debug, Default)]
pub struct Pairs {
    pub calls: usize,
    pub runs: u64,
    pub in_the_middle: u64,
    pub tally: BTreeMap<&'static str, u64>,
    pub fault: Option<String>,
}

/// CPU 1 makes each call at each moment of each other call at which that one holds no lock, and the
/// model judges both. Of all these runs it takes one in `share`, beginning with `from`.
pub fn pairs(stages: Range<usize>, from: u64, share: u64) -> Result<Pairs, String> {
    let mut done = Pairs::default();
    let mut number = 0;
    let (calls, others) = {
        let board = machine(1, 1, ROOT_GRANT)?;
        let tree = RegionTree::try_new(0, ROOT_GRANT, true, &mut AllocBudget::unlimited());
        let tree = tree.map_err(|error| format!("no regions: {error:?}"))?;
        let slots = Mutex::new(Slots::new());
        board.world().alone = false;
        let at = At {
            cpu: 0,
            host: &board,
            mask: &AtomicIrqMask::new(false),
            hook: &NoWait,
        };
        let cast = Cast::new(&mut Script::led(&tree, &slots, at))?;
        (cast.calls(), cast.others())
    };
    done.calls = calls.len();
    let mut take = |stage, one, other: Option<(usize, usize)>| {
        let ran = catch_unwind(AssertUnwindSafe(|| pair(stage, one, other)));
        let (moments, fault) = match ran {
            Ok(Ok((moments, outcome))) => {
                for (class, count) in outcome.tally {
                    *done.tally.entry(class).or_default() += count;
                }
                (moments, outcome.fault)
            }
            Ok(Err(fault)) => (0, Some(fault)),
            Err(point) => (0, Some(said(point.as_ref()))),
        };
        done.runs += 1;
        done.in_the_middle += u64::from(other.is_some_and(|(_, when)| when > 0));
        done.fault = fault.map(|fault| {
            let other = other.map(|(which, when)| format!("at {when} {:?}", others[which]));
            format!("stage {stage}, {:?}, {other:?}: {fault}", calls[one])
        });
        (moments, done.fault.is_some())
    };
    for stage in stages {
        for one in 0..calls.len() {
            // The last moment is after the call, and that pair comes in the other order, too.
            let (moments, failed) = take(stage, one, None);
            if failed {
                return Ok(done);
            }
            for when in 0..moments.saturating_sub(1).max(1) {
                for which in 0..others.len() {
                    number += 1;
                    if number % share == from && take(stage, one, Some((which, when))).1 {
                        return Ok(done);
                    }
                }
            }
        }
    }
    Ok(done)
}

/// What a panic said.
fn said(point: &(dyn Any + Send)) -> String {
    let text = point.downcast_ref::<String>().cloned();
    let text = text.or_else(|| point.downcast_ref::<&str>().map(ToString::to_string));
    text.unwrap_or_else(|| "a CPU panicked".to_owned())
}

/// Runs a whole life on CPU 1 whenever CPU 0 holds the locks of a step.
struct Beside {
    tree: RegionTree,
    /// The member whose region CPU 1 uses. It does nothing without one.
    who: Cell<Option<MemberKey>>,
    clock: Cell<u64>,
    lives: Cell<u64>,
    /// Locks taken so far.
    locks: Cell<u64>,
    /// Those that CPU 0 has now.
    held: Cell<u32>,
}

impl Host for Beside {
    type Mask = AtomicIrqMask;

    fn now(&self, _cpu: usize) -> u64 {
        self.clock.replace(self.clock.get() + 1)
    }

    fn wake(&self, _cpu: usize, _thread: u64) {}

    // Neither who waits for whom nor what a life leaves behind depends on this.
    fn record(&self, _cpu: usize, _evidence: &Evidence) {}

    fn locked(&self, cpu: usize, _lock: LockClass) {
        self.locks.set(self.locks.get() + 1);
        self.held.set(self.held.get() + u32::from(cpu == 0));
    }

    fn unlocks(&self, cpu: usize, _lock: LockClass) {
        self.held.set(self.held.get() - u32::from(cpu == 0));
    }

    fn took_effect(&self, cpu: usize, _now: u64, _step: Step, _done: Result<(), RegionError>) {
        if cpu != 0 {
            return;
        }
        // CPU 1 comes here again, so nothing of this may stay locked.
        if let Some(who) = self.who.get() {
            let alloc = &mut AllocBudget::unlimited();
            assert_eq!(whole_life(self, 1, who, alloc), Ok(()), "CPU 1 was refused");
            self.lives.set(self.lives.get() + 1);
        }
    }
}

/// Nobody can give the lock back while this CPU waits for it.
struct NoWait;

pub const WAITS: &str = "a CPU waits for the lock of a region that it does not use";

impl YieldHook for NoWait {
    fn yield_at(&self, point: &'static str) {
        assert_ne!(point, "irq_spin_wait", "{WAITS}");
    }
}

const SMALL: Budget = Budget {
    cost: 20,
    cpu: 40,
    traffic: Traffic::ZERO,
    memory_guarantee: 10,
    memory_limit: 20,
    priority_ceiling: 200,
    deadline: u64::MAX,
};

/// A thread works in its region, and a region below that one opens, is used and closes.
fn whole_life(
    host: &Beside,
    cpu: usize,
    who: MemberKey,
    alloc: &mut AllocBudget,
) -> Result<(), RegionError> {
    let tree = &host.tree;
    let mask = AtomicIrqMask::new(false);
    let at = &At {
        cpu,
        host,
        mask: &mask,
        hook: &NoWait,
    };
    let request = CancelRequest::of(CancelKind::User);

    let more = tree.join(at, who.region, 7, alloc)?;
    tree.spend(at, more, 1, 1, Traffic::ZERO)?;
    let permit = tree.reserve(at, more, ObligationKind::Lease, 2, alloc)?;
    tree.settle(at, permit, false)?;
    let turn = tree.queue_turn(at, Payer::Member(who), alloc)?;
    tree.end_turn(at, turn, false)?;

    let grant = Budget {
        cost: 1,
        cpu: 16,
        memory_guarantee: 2,
        ..SMALL
    };
    let child = tree.open(at, who, 8, grant, None, alloc)?;
    let guest = tree.enter(at, more, child, alloc)?;
    tree.spend_as_guest(at, guest, 1, Traffic::ZERO)?;
    tree.leave(at, guest)?;
    tree.look(at, child)?;
    use_objects_below(tree, at, who, child, alloc)?;
    tree.cancel(at, child, request)?;
    tree.drain(at, child, Some(u64::MAX))?;
    tree.exit(at, MemberKey::first(child))?;
    tree.finalize(at, child)?;
    clean_all(tree, at, child)?;
    tree.close(at, child)?;
    tree.give_up(at, child)?;
    tree.exit(at, more)?;
    Ok(())
}

/// Objects of a region and of the one below it. What the child has is left for its cleanup.
fn use_objects_below(
    tree: &RegionTree,
    at: &At<'_, Beside>,
    who: MemberKey,
    child: RegionKey,
    alloc: &mut AllocBudget,
) -> Result<(), RegionError> {
    let first = MemberKey::first(child);
    let above = tree.make_table(at, who.region, 8, 100, alloc)?;
    let below = tree.make_table(at, child, 8, 100, alloc)?;
    let memory = CreateOptions::memory_object(1, 1);
    let one = tree.create(at, who, above, who.region, &memory, alloc)?;
    let two = tree.duplicate(at, who, above, one, Rights::READ, alloc)?;
    let two = tree.replace(at, who, above, two, Rights::READ, alloc)?;
    tree.write(at, who, above, one, 2)?;
    let found = tree.find(at, who, above, two, None, Rights::READ)?;
    assert_eq!(found.value, 2);
    let part = Derive {
        mask: Rights::DEFAULT_REHOMEABLE,
        unmaps: true,
    };
    let (derived, revoker) = tree.derive(at, who, above, one, part, alloc)?;
    let new = Use {
        region: child,
        kind: ConsumerKind::Mapping,
        device: false,
    };
    let new = tree.register(at, who, above, derived, new, alloc)?;
    assert!(tree.installed(at, new)?.is_none());
    let revoked = tree.revoke(at, who, above, revoker)?;
    assert!(!revoked.retired);
    let Taken::Claim(claim) = tree.take(at, revoked)? else {
        return Err(RegionError::Busy);
    };
    tree.end(at, claim)?;
    assert!(tree.is_retired(at, who, above, revoker)?);
    tree.release(at, who, above, derived)?;
    tree.release(at, who, above, revoker)?;
    let to = Destination {
        table: below,
        owner: child,
        mask: Rights::DEFAULT_REHOMEABLE,
    };
    let given = tree.duplicate_to(at, who, above, one, to, alloc)?;
    tree.rehome(at, first, below, given, child, alloc)?;
    tree.release(at, who, above, two)?;
    tree.transfer(at, who, above, one, to, alloc)?;
    let left = tree.create(
        at,
        first,
        below,
        child,
        &CreateOptions::value_cell(3),
        alloc,
    )?;
    let new = Use {
        region: child,
        kind: ConsumerKind::IoBuffer,
        device: true,
    };
    let new = tree.register(at, first, below, left, new, alloc)?;
    let key = new.key();
    assert!(tree.installed(at, new)?.is_none());
    let revoked = tree.revoke(at, first, below, left)?;
    assert!(matches!(tree.take(at, revoked)?, Taken::InUse));
    // A key that names another region reaches nothing, neither there nor here.
    let mut wrong = key;
    wrong.region = who.region;
    assert_eq!(tree.done(at, wrong), Err(RegionError::Stale));
    tree.done(at, key)
}

fn beside(spare: u64) -> Result<Beside, RegionError> {
    let grant = Budget {
        cost: 100_000 + spare,
        cpu: 100_000 + spare,
        memory_guarantee: 1_000,
        memory_limit: 1_000,
        ..SMALL
    };
    Ok(Beside {
        tree: RegionTree::try_new(0, grant, true, &mut AllocBudget::unlimited())?,
        who: Cell::new(None),
        clock: Cell::new(0),
        lives: Cell::new(0),
        locks: Cell::new(0),
        held: Cell::new(0),
    })
}

/// Devices use three objects of a region, and its cleanup gets one step at a time.
pub fn slices_of_one_step() -> Result<(), RegionError> {
    let host = beside(0)?;
    let tree = &host.tree;
    let alloc = &mut AllocBudget::unlimited();
    let mask = AtomicIrqMask::new(false);
    let at = &At {
        cpu: 0,
        host: &host,
        mask: &mask,
        hook: &NoWait,
    };
    let root = MemberKey::first(RegionKey::ROOT);
    let wide = Budget {
        cost: 1_000,
        cpu: 1_000,
        ..SMALL
    };
    let mine = MemberKey::first(tree.open(at, root, 1, wide, None, alloc)?);
    let table = tree.make_table(at, mine.region, 8, 100, alloc)?;
    let above = tree.make_table(at, root.region, 8, 100, alloc)?;
    let mut use_new = |who: MemberKey, table, region, device| {
        let cell = CreateOptions::value_cell(1);
        let one = tree.create(at, who, table, who.region, &cell, alloc)?;
        let new = Use {
            region,
            kind: ConsumerKind::IoBuffer,
            device,
        };
        let new = tree.register(at, who, table, one, new, alloc)?;
        let key = new.key();
        assert!(tree.installed(at, new)?.is_none());
        Ok::<_, RegionError>(key)
    };
    let mut busy = Vec::new();
    for _ in 0..3 {
        busy.push(use_new(mine, table, root.region, true)?);
    }
    use_new(root, above, mine.region, false)?;
    tree.cancel(at, mine.region, CancelRequest::of(CancelKind::User))?;
    tree.drain(at, mine.region, Some(u64::MAX))?;
    tree.finish(at, mine)?;
    tree.finalize(at, mine.region)?;
    let claimed = Cell::new(0);
    let comes_to = || {
        let mut slices = (0..40).map(|_| match tree.clean(at, mine.region, 1)? {
            Cleaned::Claimed(claim) => {
                claimed.set(claimed.get() + 1);
                tree.end(at, claim).map(|()| Cleaned::More)
            }
            cleaned => Ok(cleaned),
        });
        slices.find(|cleaned| *cleaned != Ok(Cleaned::More))
    };
    assert_eq!(comes_to(), Some(Ok(Cleaned::InUse)));
    // It got past the three to the use that the region itself had.
    assert_eq!(tree.look(at, mine.region)?.consumers, 0);
    assert_eq!(claimed.get(), 1);
    // The device that finishes first does not have the first object.
    tree.done(at, busy[1])?;
    assert_eq!(comes_to(), Some(Ok(Cleaned::InUse)));
    assert_eq!(claimed.get(), 2);
    for key in [busy[0], busy[2]] {
        tree.done(at, key)?;
    }
    assert_eq!(comes_to(), Some(Ok(Cleaned::All)));
    assert_eq!(claimed.get(), 4);
    tree.close(at, mine.region)?;
    Ok(())
}

/// CPU 1 acts once, when CPU 0 is about to take a lock and holds none. `left` such moments pass
/// before that.
struct Gap<'a> {
    host: &'a Beside,
    left: Cell<usize>,
    act: &'a dyn Fn(),
}

impl YieldHook for Gap<'_> {
    fn yield_at(&self, point: &'static str) {
        assert_ne!(point, "irq_spin_wait", "{WAITS}");
        let left = self.left.get();
        if left == ACTED || self.host.held.get() != 0 {
            return;
        }
        self.left.set(left.checked_sub(1).unwrap_or(ACTED));
        if left == 0 {
            (self.act)();
        }
    }
}

/// CPU 0 makes one call and CPU 1 another one, in each gap of the first. `new` sets up what they
/// name, and `judge` gets both answers. The answer is how many gaps there were.
fn in_each_gap<T: Copy, A, B>(
    host: &Beside,
    mut new: impl FnMut(&At<'_, Beside>) -> Result<T, RegionError>,
    first: impl Fn(&At<'_, Beside>, T) -> A,
    second: impl Fn(&At<'_, Beside>, T) -> B,
    judge: impl Fn(&At<'_, Beside>, T, A, B) -> Result<(), RegionError>,
) -> Result<usize, RegionError> {
    let masks = [(); 2].map(|()| AtomicIrqMask::new(false));
    let cpu = |cpu: usize| At {
        cpu,
        host,
        mask: &masks[cpu],
        hook: &NoWait,
    };
    for gap in 0.. {
        let names = new(&cpu(0))?;
        let other = Cell::new(None);
        let act = || other.set(Some(second(&cpu(1), names)));
        let hook = Gap {
            host,
            left: Cell::new(gap),
            act: &act,
        };
        let at = At {
            hook: &hook,
            ..cpu(0)
        };
        let answer = first(&at, names);
        let Some(other) = other.take() else {
            return Ok(gap);
        };
        judge(&cpu(0), names, answer, other)?;
    }
    unreachable!("a call has an end")
}

/// Situations that the pairs of calls do not reach or whose mistakes the model would share: what
/// each call answers and what it costs whom is worked out by hand from the rules of
/// `docs/spec/nucleus-objects.md`.
pub fn worked_out_by_hand() -> Result<(), RegionError> {
    let host = beside(0)?;
    let mask = AtomicIrqMask::new(false);
    let at = &At {
        cpu: 0,
        host: &host,
        mask: &mask,
        hook: &NoWait,
    };
    names_and_their_owners(&host.tree, at)?;
    a_limit_above_the_owner(&host.tree, at)?;
    a_home_that_closes(&host.tree, at)?;
    an_heir_that_closes(&host.tree, at)?;
    two_that_leave(&host)?;
    a_handle_that_goes_meanwhile(&host)?;
    an_entry_that_two_move_up(&host)?;
    two_that_clean(&host)
}

/// A kernel whose threads never leave by themselves. It counts what the end by force takes.
#[derive(Default)]
struct Enders {
    steps: Cell<u64>,
    /// How often each thread was called up.
    called: RefCell<BTreeMap<u64, u64>>,
    /// Forced ends on record.
    forced: Cell<u64>,
}

impl Host for Enders {
    type Mask = AtomicIrqMask;

    fn now(&self, _cpu: usize) -> u64 {
        0
    }

    fn wake(&self, _cpu: usize, _thread: u64) {}

    fn time_is_up(&self, _cpu: usize, thread: u64) {
        *self.called.borrow_mut().entry(thread).or_default() += 1;
    }

    fn record(&self, _cpu: usize, evidence: &Evidence) {
        let forced = matches!(evidence, Evidence::Forced { .. });
        self.forced.set(self.forced.get() + u64::from(forced));
    }

    fn took_effect(&self, _cpu: usize, _now: u64, _step: Step, _done: Result<(), RegionError>) {
        self.steps.set(self.steps.get() + 1);
    }
}

/// `levels` regions lie one below the other. Each has so many threads with so many permits, and
/// each thread is a guest in up to two regions below its own. One more thread of each region is a
/// guest in a region beside them, and a thread of the root is a guest in each region. The time of
/// the highest one is up, and nobody leaves. All of them have to close, in no more steps than
/// `docs/spec/nucleus-objects.md` allows ("When the time is up"). The answer is how many it were.
pub fn ended_by_force(levels: usize, threads: u64, permits: u64) -> Result<u64, RegionError> {
    let alloc = &mut AllocBudget::unlimited();
    let host = Enders::default();
    let mask = AtomicIrqMask::new(false);
    let at = &At {
        cpu: 0,
        host: &host,
        mask: &mask,
        hook: &NoWait,
    };
    let size = |level: usize| {
        let left = (levels + 1 - level) as u64;
        Budget {
            cost: 10_000 * left,
            cpu: 10_000 * left,
            memory_guarantee: 10 * left,
            memory_limit: 10_000,
            ..SMALL
        }
    };
    let tree = &RegionTree::try_new(0, size(0), true, alloc)?;
    let mut last = 0;
    let mut thread = || {
        last += 1;
        last
    };
    let mut regions = Vec::new();
    let mut members = Vec::new();
    let mut above = MemberKey::first(RegionKey::ROOT);
    for level in 1..=levels {
        let region = tree.open(at, above, thread(), size(level), None, alloc)?;
        regions.push(region);
        above = MemberKey::first(region);
        members.push((level, above));
        for _ in 1..threads {
            members.push((level, tree.join(at, region, thread(), alloc)?));
        }
    }
    let mut stays = 0;
    for &(level, who) in &members {
        for _ in 0..permits {
            tree.reserve(at, who, ObligationKind::Lease, 1, alloc)?;
        }
        for &below in regions.iter().skip(level).take(2) {
            tree.enter(at, who, below, alloc)?;
            stays += 1;
        }
    }
    let mut guests = Vec::new();
    for &region in &regions {
        let who = tree.join(at, RegionKey::ROOT, thread(), alloc)?;
        guests.push(tree.enter(at, who, region, alloc)?);
    }
    let grant = Budget {
        cost: 100,
        cpu: 100,
        memory_guarantee: 0,
        memory_limit: 10_000,
        ..SMALL
    };
    let first = MemberKey::first(RegionKey::ROOT);
    let beside = tree.open(at, first, thread(), grant, None, alloc)?;
    let mut away = Vec::new();
    for &region in &regions {
        let who = tree.join(at, region, thread(), alloc)?;
        tree.enter(at, who, beside, alloc)?;
        away.push(who);
    }
    let top = regions[0];
    tree.cancel(at, top, CancelRequest::of(CancelKind::User))?;
    for &region in &regions {
        tree.drain(at, region, Some(u64::MAX))?;
    }
    // As long as there is time, the kernel ends nobody.
    for &guest in &guests {
        assert_eq!(tree.cut_short(at, guest), Err(RegionError::WrongPhase));
    }
    assert_eq!(tree.finalize(at, top), Err(RegionError::Busy));
    assert_eq!((host.called.borrow().len(), host.forced.get()), (0, 0));

    let begin = host.steps.get();
    tree.expire_drain(at, top)?;
    let steps = |from: &mut u64| {
        let now = host.steps.get();
        now - mem::replace(from, now)
    };
    let from = &mut host.steps.get();
    assert!(tree.tell(at, top, usize::MAX));
    let (busy, elsewhere) = (members.len() as u64, away.len() as u64);
    let (inside, outside) = (busy + elsewhere, guests.len() as u64);
    let told = inside + stays + outside;
    let most = 2 * told + 4 * (levels as u64 - 1) + 1;
    // Up from the lowest region the walk still knows the way, so it saves one step there.
    let walk = most - u64::from(levels != 1);
    assert_eq!(steps(from), walk, "walk");
    assert_eq!(host.called.borrow().values().sum::<u64>(), told);
    assert_eq!(host.called.borrow().len() as u64, inside + outside);

    let forced = Err(RegionError::ForcedFinalizationRequired);
    for &region in &regions {
        assert_eq!(tree.finalize(at, region), forced);
    }
    for &(_, who) in &members {
        assert_eq!(tree.finish(at, who), Err(RegionError::WrongPhase));
    }
    steps(from);
    for &guest in &guests {
        tree.cut_short(at, guest)?;
    }
    for &(_, who) in &members {
        assert_eq!(tree.exit(at, who), Ok(permits));
    }
    for who in away {
        assert_eq!(tree.exit(at, who), Ok(0));
    }
    let ends = 2 * inside + permits * busy + (stays + outside) + elsewhere;
    assert_eq!(steps(from), ends, "ends");
    assert_eq!(host.forced.get(), inside + outside);
    for &region in regions.iter().rev() {
        tree.finalize(at, region)?;
        assert_eq!(tree.clean(at, region, 2), Ok(Cleaned::All));
        let result = tree.close(at, region)?;
        let gone = (result.forced, result.leaked);
        assert_eq!(gone, (threads + 2, threads * permits));
    }
    tree.give_up(at, top)?;
    let ends = host.steps.get() - begin;
    tree.cancel(at, beside, CancelRequest::of(CancelKind::User))?;
    tree.drain(at, beside, Some(u64::MAX))?;
    tree.exit(at, MemberKey::first(beside))?;
    tree.finalize(at, beside)?;
    assert_eq!(tree.clean(at, beside, 2), Ok(Cleaned::All));
    assert_eq!(tree.close(at, beside)?.forced, 0);
    tree.give_up(at, beside)?;
    let census = tree.recount(at, &mut CountTables::default(), alloc);
    let census = census.expect("the books add up");
    assert_eq!((census.live, census.closed, census.visitors), (1, 0, 0));
    Ok(ends)
}

/// The threads of a region with a grace have gone in time, and a guest stays. It cannot spend the
/// grace, so three others can end its time: whoever measures it from outside, a Shutdown and a
/// component fault.
pub fn guests_who_stay_alone() -> Result<(), RegionError> {
    let alloc = &mut AllocBudget::unlimited();
    let host = Enders::default();
    let mask = AtomicIrqMask::new(false);
    let at = &At {
        cpu: 0,
        host: &host,
        mask: &mask,
        hook: &NoWait,
    };
    let limits = Budget {
        cost: 1_000,
        cpu: 1_000,
        memory_limit: 1_000,
        ..SMALL
    };
    let tree = &RegionTree::try_new(0, limits, true, alloc)?;
    let user = CancelRequest::of(CancelKind::User);
    let fault = CancelRequest::new(CancelKind::User, Some(CancelSubReason::ComponentFault));
    let shutdown = CancelRequest::of(CancelKind::Shutdown);
    let ends: [&dyn Fn(RegionKey) -> Result<(), RegionError>; 3] = [
        &|region| tree.expire_drain(at, region),
        &|region| tree.cancel(at, region, shutdown),
        &|region| tree.cancel(at, region, fault),
    ];
    for (thread, end) in (1..).zip(ends) {
        let first = MemberKey::first(RegionKey::ROOT);
        let region = tree.open(at, first, 10 * thread, SMALL, Some(4), alloc)?;
        let visitor = tree.join(at, RegionKey::ROOT, thread, alloc)?;
        let guest = tree.enter(at, visitor, region, alloc)?;
        tree.cancel(at, region, user)?;
        tree.drain(at, region, Some(u64::MAX))?;
        let early = Err(RegionError::WrongPhase);
        assert_eq!(tree.expire_drain(at, region), early, "its threads have it");
        tree.exit(at, MemberKey::first(region))?;
        assert_eq!(tree.finalize(at, region), Err(RegionError::Busy));
        assert_eq!(tree.cut_short(at, guest), early);
        end(region)?;
        while !tree.tell(at, region, usize::MAX) {}
        assert_eq!(host.called.borrow().get(&thread), Some(&1));
        tree.cut_short(at, guest)?;
        tree.finalize(at, region)?;
        assert_eq!(tree.clean(at, region, 2), Ok(Cleaned::All));
        assert_eq!(tree.close(at, region)?.forced, 1);
        tree.give_up(at, region)?;
        tree.exit(at, visitor)?;
    }
    Ok(())
}

const MANY: u32 = 64;

/// A handle to a region cannot have `REHOME`.
fn all_to(table: TableKey, owner: RegionKey) -> Destination {
    Destination {
        table,
        owner,
        mask: every_right().without(Rights::REHOME),
    }
}

/// Without memory of its own, so that all it has counts for its parent too.
const TINY: Budget = Budget {
    cost: 2,
    cpu: 8,
    memory_guarantee: 0,
    ..SMALL
};

/// The owner of a region's handle pays two units and two teardowns, one of each for the handle
/// and for the region's name. When it has been cleaned up, nobody names the region any more, even
/// if somebody else had the handle by then.
fn names_and_their_owners(tree: &RegionTree, at: &At<'_, Beside>) -> Result<(), RegionError> {
    let alloc = &mut AllocBudget::unlimited();
    let root = MemberKey::first(RegionKey::ROOT);
    let table = tree.make_table(at, root.region, MANY, MANY, alloc)?;
    let owner = tree.open(at, root, 1, SMALL, None, alloc)?;
    let next = tree.open(at, root, 2, SMALL, None, alloc)?;
    let new = Opening {
        thread: 3,
        grant: SMALL,
        grace: None,
    };
    let before = tree.look(at, owner)?;
    let (named, handle) = tree.open_with_handle(at, root, new, all_to(table, owner), alloc)?;
    let after = tree.look(at, owner)?;
    let costs = (
        after.memory_local - before.memory_local,
        before.cpu_free - after.cpu_free,
    );
    assert_eq!(costs, (2, 2));
    assert_eq!(tree.look(at, named)?.names, 1);
    tree.transfer(at, root, table, handle, all_to(table, next), alloc)?;
    whole_end(tree, at, MemberKey::first(owner))?;
    assert_eq!(tree.look(at, named)?.names, 0);
    Ok(())
}

/// The new owner of a handle has room, but the region above it has none.
fn a_limit_above_the_owner(tree: &RegionTree, at: &At<'_, Beside>) -> Result<(), RegionError> {
    let alloc = &mut AllocBudget::unlimited();
    let root = MemberKey::first(RegionKey::ROOT);
    let above = MemberKey::first(tree.open(at, root, 1, SMALL, None, alloc)?);
    let owner = tree.open(at, above, 2, TINY, None, alloc)?;
    let table = tree.make_table(at, above.region, MANY, MANY, alloc)?;
    let cell = CreateOptions::value_cell(1);
    let one = tree.create(at, above, table, above.region, &cell, alloc)?;
    let mut last = one;
    while tree.look(at, above.region)?.load < SMALL.memory_limit {
        last = tree.duplicate(at, above, table, one, every_right(), alloc)?;
    }
    let books = || Ok::<_, RegionError>([tree.look(at, above.region)?, tree.look(at, owner)?]);
    let full = books()?;
    let to = all_to(table, owner);
    let refused = tree.duplicate_to(at, above, table, one, to, alloc);
    assert_eq!(refused, Err(RegionError::Exhausted));
    assert_eq!(books()?, full);
    // With one unit less it fits.
    tree.release(at, above, table, last)?;
    tree.duplicate_to(at, above, table, one, to, alloc)?;
    let [above, owner] = books()?;
    assert_eq!((above.load, owner.load), (SMALL.memory_limit, 1));
    Ok(())
}

/// A handle in an open region leads to an object whose home drains. Reading is still allowed there,
/// a new use is not.
fn a_home_that_closes(tree: &RegionTree, at: &At<'_, Beside>) -> Result<(), RegionError> {
    let alloc = &mut AllocBudget::unlimited();
    let root = MemberKey::first(RegionKey::ROOT);
    let table = tree.make_table(at, root.region, MANY, MANY, alloc)?;
    let home = tree.open(at, root, 1, SMALL, None, alloc)?;
    let user = tree.open(at, root, 2, SMALL, None, alloc)?;
    let cell = CreateOptions::value_cell(1);
    let first = tree.create(at, root, table, home, &cell, alloc)?;
    let handle = tree.duplicate_to(at, root, table, first, all_to(table, user), alloc)?;
    let buffer = Use {
        region: user,
        kind: ConsumerKind::IoBuffer,
        device: false,
    };
    let used = tree.register(at, root, table, handle, buffer, alloc)?;
    assert!(tree.installed(at, used)?.is_none());
    tree.cancel(at, home, CancelRequest::of(CancelKind::User))?;
    tree.drain(at, home, Some(u64::MAX))?;
    let found = tree.find(at, root, table, handle, None, Rights::READ);
    assert!(found.is_ok(), "{found:?}");
    let refused = tree.register(at, root, table, handle, buffer, alloc);
    assert_eq!(refused.err(), Some(RegionError::Closing));
    assert_eq!(tree.look(at, user)?.consumers, 1);
    Ok(())
}

/// A region with a handle, one below it that owns an entry, and that entry.
type Heir = (TableKey, RegionKey, RegionKey, HandleValue, HandleValue);

/// The object has a second handle, so it stays when the entry goes.
fn heir(tree: &RegionTree, at: &At<'_, Beside>) -> Result<Heir, RegionError> {
    let alloc = &mut AllocBudget::unlimited();
    let root = MemberKey::first(RegionKey::ROOT);
    let table = tree.make_table(at, root.region, MANY, MANY, alloc)?;
    let new = Opening {
        thread: 1,
        grant: SMALL,
        grace: None,
    };
    let to = all_to(table, root.region);
    let (heir, name) = tree.open_with_handle(at, root, new, to, alloc)?;
    let owner = tree.open(at, MemberKey::first(heir), 2, TINY, None, alloc)?;
    let cell = CreateOptions::value_cell(1);
    let first = tree.create(at, root, table, root.region, &cell, alloc)?;
    let entry = tree.duplicate_to(at, root, table, first, all_to(table, owner), alloc)?;
    Ok((table, heir, owner, name, entry))
}

/// An entry goes up to an open region, and not to one that has been cancelled, even if those below
/// that one have not been told yet.
fn an_heir_that_closes(tree: &RegionTree, at: &At<'_, Beside>) -> Result<(), RegionError> {
    let alloc = &mut AllocBudget::unlimited();
    let root = MemberKey::first(RegionKey::ROOT);
    let owns = |names: &[RegionKey; 2]| {
        let [heir, owner] = names.map(|region| tree.look(at, region));
        Ok::<_, RegionError>((heir?.owns, owner?.owns))
    };
    let (table, heir, owner, name, entry) = self::heir(tree, at)?;
    tree.promote(at, root, table, entry, name, alloc)?;
    assert_eq!(owns(&[heir, owner])?, (1, 0));

    let (table, heir, owner, name, entry) = self::heir(tree, at)?;
    tree.begin_cancel(at, heir, CancelRequest::of(CancelKind::User))?;
    assert_eq!(tree.look(at, owner)?.phase, RegionPhase::Open);
    let refused = tree.promote(at, root, table, entry, name, alloc);
    assert_eq!(refused, Err(RegionError::Closing));
    assert_eq!(owns(&[heir, owner])?, (0, 1));
    Ok(())
}

/// Both members of an open region leave at once. One of them is the last then and has to stay.
fn two_that_leave(host: &Beside) -> Result<(), RegionError> {
    let tree = &host.tree;
    let root = MemberKey::first(RegionKey::ROOT);
    let gaps = in_each_gap(
        host,
        |at| {
            let alloc = &mut AllocBudget::unlimited();
            let region = tree.open(at, root, 1, SMALL, None, alloc)?;
            Ok([MemberKey::first(region), tree.join(at, region, 2, alloc)?])
        },
        |at, [first, _]| tree.exit(at, first),
        |at, [_, second]| tree.exit(at, second),
        |at, [first, _], one, other| {
            let stays = Err(RegionError::WrongPhase);
            let both = [one, other];
            assert!(both == [Ok(0), stays] || both == [stays, Ok(0)], "{both:?}");
            assert_eq!(tree.look(at, first.region)?.members, 1);
            Ok(())
        },
    )?;
    assert!(gaps > 1, "{gaps}");
    Ok(())
}

/// Somebody gives a handle back while another CPU moves its entry up. Afterwards nobody has it.
fn a_handle_that_goes_meanwhile(host: &Beside) -> Result<(), RegionError> {
    let tree = &host.tree;
    let root = MemberKey::first(RegionKey::ROOT);
    let gaps = in_each_gap(
        host,
        |at| heir(tree, at),
        |at, (table, _, _, name, entry)| {
            let alloc = &mut AllocBudget::unlimited();
            tree.promote(at, root, table, entry, name, alloc)
        },
        |at, (table, _, _, _, entry)| tree.release(at, root, table, entry),
        |at, (table, heir, owner, _, entry), moved, gone| {
            assert_eq!(gone, Ok(false), "the other handle keeps the object");
            let found = tree.find(at, root, table, entry, None, Rights::READ);
            assert!(found.is_err(), "{moved:?}, {found:?}");
            let owns = [heir, owner].map(|region| tree.look(at, region).map(|view| view.owns));
            assert_eq!(owns, [Ok(0), Ok(0)], "{moved:?}");
            Ok(())
        },
    )?;
    assert!(gaps > 2, "{gaps}");
    Ok(())
}

/// Two CPUs move one entry up to the same region. One does it, and the other finds it there.
fn an_entry_that_two_move_up(host: &Beside) -> Result<(), RegionError> {
    let tree = &host.tree;
    let root = MemberKey::first(RegionKey::ROOT);
    let up = |at: &At<'_, Beside>, (table, _, _, name, entry): Heir| {
        let alloc = &mut AllocBudget::unlimited();
        tree.promote(at, root, table, entry, name, alloc)
    };
    let gaps = in_each_gap(
        host,
        |at| heir(tree, at),
        up,
        up,
        |at, (_, heir, owner, ..), one, other| {
            assert_ne!(one.is_ok(), other.is_ok());
            assert_eq!(one.and(other), Err(RegionError::Denied));
            let owns = [heir, owner].map(|region| tree.look(at, region).map(|view| view.owns));
            assert_eq!(owns, [Ok(1), Ok(0)]);
            Ok(())
        },
    )?;
    assert!(gaps > 2, "{gaps}");
    Ok(())
}

/// Two CPUs clean one region, in which a device uses one object and nobody hinders the end of the
/// use of another. A round that finds only what is in use has ended that one.
fn two_that_clean(host: &Beside) -> Result<(), RegionError> {
    let tree = &host.tree;
    let root = MemberKey::first(RegionKey::ROOT);
    let slice = |at: &At<'_, Beside>, region| match tree.clean(at, region, 1)? {
        Cleaned::Claimed(claim) => tree.end(at, claim).map(|()| Some(1)),
        Cleaned::More => Ok(Some(0)),
        Cleaned::InUse => Ok(None),
        Cleaned::All => Err(RegionError::Stale),
    };
    let gaps = in_each_gap(
        host,
        |at| {
            let alloc = &mut AllocBudget::unlimited();
            let mine = MemberKey::first(tree.open(at, root, 1, SMALL, None, alloc)?);
            let table = tree.make_table(at, mine.region, MANY, MANY, alloc)?;
            for device in [true, false] {
                let cell = CreateOptions::value_cell(1);
                let one = tree.create(at, mine, table, mine.region, &cell, alloc)?;
                let buffer = Use {
                    region: root.region,
                    kind: ConsumerKind::IoBuffer,
                    device,
                };
                let used = tree.register(at, mine, table, one, buffer, alloc)?;
                assert!(tree.installed(at, used)?.is_none());
            }
            tree.cancel(at, mine.region, CancelRequest::of(CancelKind::User))?;
            tree.drain(at, mine.region, Some(u64::MAX))?;
            tree.finish(at, mine)?;
            tree.finalize(at, mine.region)?;
            // Both handles go, and then both objects are revoked.
            for _ in 0..4 {
                assert_eq!(tree.clean(at, mine.region, 1)?, Cleaned::More);
            }
            Ok(mine.region)
        },
        slice,
        slice,
        |at, region, one, other| {
            let mut ended = one?.unwrap_or(0) + other?.unwrap_or(0);
            while let Some(more) = slice(at, region)? {
                ended += more;
            }
            assert_eq!((ended, tree.look(at, region)?.objects), (1, 1));
            Ok(())
        },
    )?;
    assert!(gaps > 1, "{gaps}");
    Ok(())
}

/// CPU 0 takes a region through its life, and in each step of it CPU 1 does the same in a region
/// beside it, or in the `same` one. The answer is how often CPU 1 did so.
pub fn side_by_side(same: bool) -> Result<u64, RegionError> {
    let host = beside(0)?;
    let tree = &host.tree;
    let alloc = &mut AllocBudget::unlimited();
    let mask = AtomicIrqMask::new(false);
    let at = &At {
        cpu: 0,
        host: &host,
        mask: &mask,
        hook: &NoWait,
    };
    let root = MemberKey::first(RegionKey::ROOT);
    let wide = Budget {
        cost: 10_000,
        cpu: 10_000,
        ..SMALL
    };
    let mine = MemberKey::first(tree.open(at, root, 1, wide, None, alloc)?);
    let other = MemberKey::first(tree.open(at, root, 2, wide, None, alloc)?);
    host.who.set(Some(if same { mine } else { other }));
    whole_life(&host, 0, mine, alloc)?;
    // It gives its budget back to the root.
    whole_end(tree, at, mine)?;
    Ok(host.lives.get())
}

/// The whole cleanup of a region, one step at a time. No work belongs to its consumers, and
/// no device uses one.
fn clean_all(tree: &RegionTree, at: &At<'_, Beside>, region: RegionKey) -> Result<(), RegionError> {
    loop {
        match tree.clean(at, region, 1)? {
            Cleaned::All => return Ok(()),
            Cleaned::Claimed(claim) => tree.end(at, claim)?,
            Cleaned::More => {}
            Cleaned::InUse => return Err(RegionError::Busy),
        }
    }
}

/// The last thread of a region ends it, and nobody names it afterwards.
fn whole_end(tree: &RegionTree, at: &At<'_, Beside>, last: MemberKey) -> Result<(), RegionError> {
    let region = last.region;
    tree.cancel(at, region, CancelRequest::of(CancelKind::User))?;
    tree.drain(at, region, Some(u64::MAX))?;
    tree.finish(at, last)?;
    tree.finalize(at, region)?;
    clean_all(tree, at, region)?;
    tree.close(at, region)?;
    tree.give_up(at, region)
}

/// One name of each kind. All but the region lie in one that stays.
#[derive(Clone, Copy)]
struct Names {
    region: RegionKey,
    member: MemberKey,
    guest: GuestKey,
    permit: PermitKey,
    handle: HandleValue,
    consumer: ConsumerKey,
}

/// What stays: a thread, the table of its region and a handle there.
#[derive(Clone, Copy)]
struct Stays {
    who: MemberKey,
    table: TableKey,
    handle: HandleValue,
}

/// A region opens and closes, and leaves nothing behind at the object that stays. Meanwhile the
/// names of the one `before` lead nowhere, although others have their places now.
fn next_life(
    host: &Beside,
    at: &At<'_, Beside>,
    stays: Stays,
    before: Option<Names>,
    alloc: &mut AllocBudget,
) -> Result<(Names, u64), RegionError> {
    let (tree, Stays { who, table, handle }) = (&host.tree, stays);
    let grant = Budget {
        cost: 50,
        cpu: 200,
        memory_limit: 40,
        ..SMALL
    };
    let region = tree.open(at, who, 1, grant, None, alloc)?;
    let member = tree.join(at, who.region, 7, alloc)?;
    let new = Use {
        region,
        kind: ConsumerKind::IoBuffer,
        device: true,
    };
    let new = tree.register(at, who, table, handle, new, alloc)?;
    let names = Names {
        region,
        member,
        guest: tree.enter(at, member, region, alloc)?,
        permit: tree.reserve(at, who, ObligationKind::Lease, 1, alloc)?,
        handle: tree.duplicate(at, who, table, handle, Rights::READ, alloc)?,
        consumer: new.key(),
    };
    assert!(tree.installed(at, new)?.is_none());
    if let Some(old) = before {
        let place = |region: RegionKey| region.pack() as u32;
        assert_eq!(place(old.region), place(region), "a new place");
        assert_eq!(old.handle.slot, names.handle.slot, "a new slot");
        let refused = [
            tree.look(at, old.region).is_err(),
            tree.spend(at, old.member, 1, 0, Traffic::ZERO).is_err(),
            tree.spend_as_guest(at, old.guest, 1, Traffic::ZERO)
                .is_err(),
            tree.settle(at, old.permit, false).is_err(),
            tree.find(at, who, table, old.handle, None, Rights::READ)
                .is_err(),
            tree.done(at, old.consumer).is_err(),
        ];
        assert_eq!(refused, [true; 6], "an old name leads somewhere");
    }

    // One use ends with the revocation of its cell, and another one is left for the cleanup.
    let part = Derive {
        mask: Rights::DEFAULT_REHOMEABLE,
        unmaps: true,
    };
    let (derived, revoker) = tree.derive(at, who, table, handle, part, alloc)?;
    for handle in [derived, handle] {
        let new = Use {
            region,
            kind: ConsumerKind::Mapping,
            device: false,
        };
        let new = tree.register(at, who, table, handle, new, alloc)?;
        assert!(tree.installed(at, new)?.is_none());
    }
    let revoked = tree.revoke(at, who, table, revoker)?;
    let Taken::Claim(claim) = tree.take(at, revoked)? else {
        return Err(RegionError::Busy);
    };
    tree.end(at, claim)?;
    for handle in [derived, revoker, names.handle] {
        tree.release(at, who, table, handle)?;
    }
    tree.settle(at, names.permit, false)?;
    tree.leave(at, names.guest)?;
    tree.exit(at, member)?;
    tree.done(at, names.consumer)?;

    let first = MemberKey::first(region);
    whole_life(host, 0, first, alloc)?;
    let locks = host.locks.get();
    whole_end(tree, at, first)?;
    Ok((names, host.locks.get() - locks))
}

/// A region opens with a handle and ends through it. An opening that is refused comes first and
/// leaves nothing. An entry of a region inside it moves up to it and outlives that one.
fn named_life(
    tree: &RegionTree,
    at: &At<'_, Beside>,
    stays: Stays,
    before: Option<(RegionKey, HandleValue)>,
    alloc: &mut AllocBudget,
) -> Result<(RegionKey, HandleValue), RegionError> {
    let Stays { who, table, handle } = stays;
    let to = Destination {
        table,
        owner: who.region,
        mask: Rights::READ
            .union(Rights::WRITE)
            .union(Rights::ACCEPT_ENTRY),
    };
    let new = Opening {
        thread: 2,
        grant: SMALL,
        grace: None,
    };
    let mut too_much = new;
    too_much.grant.cost = u64::MAX;
    let refused = tree.open_with_handle(at, who, too_much, to, alloc);
    assert_eq!(refused, Err(RegionError::Exhausted));

    let (region, name) = tree.open_with_handle(at, who, new, to, alloc)?;
    if let Some((old, old_name)) = before {
        assert_eq!(old.pack() as u32, region.pack() as u32, "a new place");
        assert_eq!(old_name.slot, name.slot, "a new slot");
        let old = [
            tree.look(at, old).is_err(),
            tree.result_by(at, who, table, old_name).is_err(),
        ];
        assert_eq!(old, [true; 2], "an old name leads somewhere");
    }

    let grant = Budget {
        cost: 1,
        cpu: 8,
        memory_guarantee: 2,
        ..SMALL
    };
    let first = MemberKey::first(region);
    let inner = tree.open(at, first, 3, grant, None, alloc)?;
    let below = Destination {
        table,
        owner: inner,
        mask: Rights::READ.union(Rights::TRANSFER),
    };
    let moved = tree.duplicate_to(at, who, table, handle, below, alloc)?;
    tree.promote(at, who, table, moved, name, alloc)?;
    whole_end(tree, at, MemberKey::first(inner))?;
    tree.find(at, who, table, moved, None, Rights::READ)?;

    let request = CancelRequest::of(CancelKind::User);
    tree.cancel_by(at, who, table, name, request)?;
    tree.drain(at, region, Some(u64::MAX))?;
    tree.finish(at, first)?;
    tree.finalize(at, region)?;
    clean_all(tree, at, region)?;
    tree.close(at, region)?;
    let gone = tree.find(at, who, table, moved, None, Rights::READ);
    assert!(gone.is_err(), "it belonged to the region that is closed");
    tree.result_by(at, who, table, name)?;
    tree.release(at, who, table, name)?;
    assert!(tree.look(at, region).is_err(), "nobody names it any more");
    Ok((region, name))
}

/// So many regions live and close one after the other, beside `others` that stay. The answer is
/// how many allocations each of them made and how many locks its end took, always as many as
/// the first one that found all places made. A list that keeps something of each would have to
/// grow, and that is an allocation more.
pub fn life_after_life(rounds: u64, others: usize) -> Result<(usize, u64), RegionError> {
    let host = beside(400 * rounds)?;
    let tree = &host.tree;
    let mask = AtomicIrqMask::new(false);
    let at = &At {
        cpu: 0,
        host: &host,
        mask: &mask,
        hook: &NoWait,
    };
    let alloc = &mut AllocBudget::unlimited();
    let root = MemberKey::first(RegionKey::ROOT);
    let memory = CreateOptions::memory_object(1, 1);
    let mut stay = |more: u64| {
        let grant = Budget {
            cost: 100 + more,
            cpu: 300 + more,
            memory_guarantee: 20 + 60 * u64::from(more != 0),
            memory_limit: 100,
            ..SMALL
        };
        let who = MemberKey::first(tree.open(at, root, 1, grant, None, alloc)?);
        let table = tree.make_table(at, who.region, 8, u32::MAX, alloc)?;
        let handle = tree.create(at, who, table, who.region, &memory, alloc)?;
        Ok::<_, RegionError>(Stays { who, table, handle })
    };
    for _ in 0..others {
        stay(0)?;
    }
    let stays = stay(200 * rounds)?;

    let (mut before, mut named, mut first) = (None, None, None);
    for round in 0..rounds {
        let made = alloc.allocations;
        let (names, locks) = next_life(&host, at, stays, before, alloc)?;
        named = Some(named_life(tree, at, stays, named, alloc)?);
        let cost = (alloc.allocations - made, locks);
        // The first one makes the places.
        if round != 0 {
            assert_eq!(cost, *first.get_or_insert(cost), "round {round}");
        }
        before = Some(names);
    }
    let alone = tree.look(at, stays.who.region)?;
    assert_eq!((alone.consumers, alone.members), (0, 1));
    first.ok_or(RegionError::NoRegion)
}
