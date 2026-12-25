//! Kernel threads on every CPU (`fos-gmu0o.3.2`, `docs/spec/smp.md`, "Kernel
//! threads"): what the kernel does between Frame's stacks and Nucleus's
//! scheduler, and the work with which a boot shows that it holds.
//!
//! The guest and the lab run this same code. Only the [`Platform`] differs.

use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use fos_frame_api::threads::{Hooks, Next, SwitchError};
use fos_frame_sync::{AllocBudget, IrqMask, IrqSpinMutex};
use fos_nucleus_object::{
    CreateOptions, HandleValue, ObjectError, ObjectManager, Rights, SimpleRegionLedger,
    SlotGeneration, TableId,
};
use fos_nucleus_region::ROOT_REGION;
use fos_nucleus_region::channel::{ChannelError, EndpointRef, IpcRuntime, ThreadConfig};
use fos_nucleus_region::cx::{LabelSet, PrincipalRef};
use fos_nucleus_sched::port::{PortTable, Signals, SyncPrimError, TriggerMode};
use fos_nucleus_sched::shared::{At, CpuSet, SchedCore};
use fos_nucleus_sched::threads::{KernelThreads, Machine, Turn};
use fos_nucleus_sched::{
    BudgetMode, CpuId, CpuTopology, DEFAULT_TIMESLICE_NS, DispatchAction, ExhaustionPolicy,
    LaneKind, SchedError, ThreadId, ThreadRecord, ThreadSpec, TickOutcome,
};

/// What Frame gives. In the lab a model of it.
pub trait Platform: Sync {
    type Mask: IrqMask;

    /// The CPU that this runs on, its interrupt mask and the lab's hook.
    fn at(&self) -> At<'_, Self::Mask>;
    fn now_ns(&self) -> u64;
    /// What a dispatch may allocate.
    fn budget(&self) -> AllocBudget;
    /// Raise the look vector on this CPU, which may be the caller's own.
    fn interrupt(&self, cpu: CpuId);
    /// Raise it here at this time, at once if that is over, or no more.
    fn look_at(&self, deadline_ns: Option<u64>);
    /// Lay a thread on stack `n` that begins in [`Kernel::main`].
    fn spawn(&self, n: usize) -> Result<(), SwitchError>;
    /// Go to another stack, with interrupts masked. It calls
    /// [`Kernel::arrived`] there and returns once someone comes back to this one.
    fn switch_to(&self, next: Next) -> Result<(), SwitchError>;
    /// Enable interrupts and wait for one in a single step, then mask them.
    fn wait(&self);
    /// Fill the registers from `pattern`, compute with them for a while and
    /// compare. Interrupts are on.
    fn hold(&self, pattern: u64) -> bool;
    /// Fill the registers that a call keeps, do `between`, perhaps on two CPUs, and
    /// compare.
    fn keep(&self, pattern: u64, between: &dyn Fn()) -> bool;
    /// Nothing may go on after this.
    fn stop(&self, why: Stop) -> !;
    /// What worker `me` does after its rounds. It says with [`Kernel::stamp`] that it
    /// gets on, and waits with [`Kernel::pause`].
    fn work(&self, _kernel: &Kernel<Self>, _me: usize)
    where
        Self: Sized,
    {
    }
}

/// Why the kernel stops.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Scheduler(SchedError),
    /// Frame refused the stack that the scheduler named.
    Switch(SwitchError),
    /// A letter could not be sent or received.
    Channel(ChannelError),
    /// A thread of the work got something that it cannot have got.
    Work(&'static str),
}

/// Not derived, because what `core` calls for the `Debug` of a `str` or of a plain name can
/// call itself. The check of the boot stack (`FRM.03`) refuses an image with such a call.
impl fmt::Debug for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scheduler(error) => write!(f, "Scheduler({})", error.reason()),
            Self::Switch(error) => write!(f, "Switch({})", error.reason()),
            Self::Channel(error) => write!(f, "Channel({})", name_of(*error)),
            Self::Work(what) => write!(f, "Work(\"{what}\")"),
        }
    }
}

/// What sending or receiving a letter can answer.
const fn name_of(error: ChannelError) -> &'static str {
    match error {
        ChannelError::OutOfMemory => "OutOfMemory",
        ChannelError::InvalidEndpoint => "InvalidEndpoint",
        ChannelError::StaleEndpoint => "StaleEndpoint",
        ChannelError::PeerClosed => "PeerClosed",
        ChannelError::QueueFull => "QueueFull",
        ChannelError::PayloadTooLarge => "PayloadTooLarge",
        ChannelError::LabelFlowDenied => "LabelFlowDenied",
        ChannelError::BudgetExhausted => "BudgetExhausted",
        _ => "another",
    }
}

/// A mistake on purpose, for a run that has to notice it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slip {
    None,
    /// Once every worker has been moved, no interrupt from another CPU arrives.
    Interrupt,
    /// None ever arrives at the last CPU.
    Deaf,
    /// The shared count goes up without its lock.
    Count,
    /// A CPU goes to the thread that another one runs.
    Twice,
    /// One letter counts as read and is lost.
    Letter,
    /// Threads go on with interrupts off after they have slept.
    Mask,
    /// The call in the middle of an object's history leaves no record.
    Record,
    /// A thread uses more stack than it has, by many calls.
    Deep,
    /// The same in one call.
    Wide,
}

/// The work of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    /// In BOOT.CFG none: they follow from the CPUs.
    pub workers: usize,
    pub rounds: u64,
    pub seed: u64,
    pub slip: Slip,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            workers: 0,
            rounds: 8,
            seed: 1,
            slip: Slip::None,
        }
    }
}

impl Plan {
    /// `SEED:ROUNDS`, perhaps with `:MISTAKE`, as BOOT.CFG has it.
    pub fn parse(text: &str) -> Option<Self> {
        let mut words = text.split(':');
        let mut number = |most: u64| {
            let word = words.next()?.parse::<u64>().ok();
            word.filter(|word| (1..=most).contains(word))
        };
        let (seed, rounds) = (number((1 << 24) - 1)?, number(32)?);
        let slip = match words.next() {
            None => Slip::None,
            Some("call") => Slip::Interrupt,
            Some("deaf") => Slip::Deaf,
            Some("count") => Slip::Count,
            Some("twice") => Slip::Twice,
            Some("letter") => Slip::Letter,
            Some("mask") => Slip::Mask,
            Some("record") => Slip::Record,
            Some("deep") => Slip::Deep,
            Some("wide") => Slip::Wide,
            Some(_) => return None,
        };
        words.next().is_none().then_some(Self {
            workers: 0,
            rounds,
            seed,
            slip,
        })
    }
}

/// Fill nearly a page of the stack, and have `inner` go on below it. Five of them in
/// one another are more than a thread's four pages.
#[inline(never)]
fn page(inner: impl FnOnce()) {
    let mut words = [0_u64; 480];
    core::hint::black_box(&mut words);
    inner();
    core::hint::black_box(&words);
}

/// As much as a thread has, in one frame.
#[inline(never)]
fn wide() {
    core::hint::black_box(&mut [0_u64; 4 * 512]);
}

/// The thread group of the kernel.
const GROUP: u64 = 1;
const LINK_LOCK_BASE: u64 = 0x4E55_4330_3314_0000;
const COUNT_LOCK: u64 = 0x4E55_4330_3313_0000;
const PORT_LOCK: u64 = 0x4E55_4330_3313_0001;
const HANDLE_LOCK: u64 = 0x4E55_4330_3313_0002;
/// Makes a pattern for the registers out of small numbers.
const MIX: u64 = 0x9E37_79B9_7F4A_7C15;
/// How long the workers compute at the start until another CPU has come for them.
const MOVE_WAIT_NS: u64 = 2_500 * DEFAULT_TIMESLICE_NS;
/// How often a CPU compares the progress of all threads. It has to be woken at least
/// that often, also when it has nothing to do.
pub const COMPARE_NS: u64 = 250 * DEFAULT_TIMESLICE_NS;
/// How many times in a row there may be none, on a host that has other work too.
const QUIET: u64 = 20;

/// Something that was asked of an object, and what came back.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// Stamps from before the lock was asked for and after it was free.
    pub call: u64,
    pub back: u64,
    pub asked: u64,
    pub got: u64,
}

/// Where a history first differs from what one caller at a time would see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Divergence {
    pub object: usize,
    pub place: usize,
    pub entry: Entry,
    /// What the model says, or `None` if the entry comes too late in the order.
    pub expected: Option<u64>,
}

/// A real object of Nucleus behind its own lock, with the calls that it had. The
/// place in the history is taken under the lock, so it is the order in which the
/// object saw them.
struct Object<T> {
    state: IrqSpinMutex<(T, usize)>,
    history: Vec<[AtomicU64; 4]>,
}

impl<T> Object<T> {
    fn try_new(lock: u64, state: T, calls: usize) -> Option<Self> {
        let mut history = Vec::new();
        history.try_reserve_exact(calls).ok()?;
        history.resize_with(calls, Default::default);
        Some(Self {
            state: IrqSpinMutex::new(lock, (state, 0)),
            history,
        })
    }

    /// Compare all `calls` that the object had with `model`, in the order in which it
    /// saw them. That order has to respect who had returned before whom was called. One
    /// without a record never returned, so it is too late for any order.
    fn check(
        &self,
        object: usize,
        calls: usize,
        mut model: impl FnMut(u64) -> u64,
    ) -> Result<usize, Divergence> {
        let mut latest_call = 0;
        for place in 0..calls {
            let entry = self.history.get(place).map_or(Entry::default(), |words| {
                let [call, back, asked, got] =
                    words.each_ref().map(|word| word.load(Ordering::Acquire));
                Entry {
                    call,
                    back,
                    asked,
                    got,
                }
            });
            let expected = (entry.back > latest_call).then(|| model(entry.asked));
            if expected != Some(entry.got) {
                return Err(Divergence {
                    object,
                    place,
                    entry,
                    expected,
                });
            }
            latest_call = latest_call.max(entry.call);
        }
        Ok(calls)
    }
}

/// Channels, each from one worker to the next. Two under one lock, because they
/// take no more memory than one.
struct Links {
    ipc: IpcRuntime,
    /// Where each begins and where it ends.
    ends: [Option<(EndpointRef, EndpointRef)>; SHARED],
}

/// A port with one bound event.
struct Bell {
    port: PortTable,
    event: (u32, u64),
}

/// A table with one handle that stays and one slot that everybody wants.
struct Slots {
    manager: ObjectManager,
    ledger: SimpleRegionLedger,
    table: TableId,
    root: HandleValue,
}

// What was asked, in the top byte. The rest is the argument.
const SEND: u64 = 1 << 56;
const RECEIVE: u64 = 2 << 56;
const RAISE: u64 = 3 << 56;
const LOWER: u64 = 4 << 56;
const WAIT: u64 = 5 << 56;
const DUPLICATE: u64 = 6 << 56;
const RELEASE: u64 = 7 << 56;
const ARGUMENT: u64 = (1 << 56) - 1;

/// How many letters a channel holds. A worker waits only for the one before it, so
/// with more workers than this it can get that far ahead of the next one.
const LETTERS: usize = 4;
/// How many channels share an object. Those of neighbours do not.
const SHARED: usize = 2;

// What came back. Everything else is a value.
const NOTHING: u64 = u64::MAX;
const DONE: u64 = u64::MAX - 1;
const REFUSED: u64 = u64::MAX - 2;
/// An error that none of these calls may give.
const WRONG: u64 = u64::MAX - 3;

/// The objects that the workers use in their rounds.
struct Shared {
    links: Vec<Object<Links>>,
    bell: Object<Bell>,
    slots: Object<Slots>,
}

/// What the workers share.
struct Work {
    plan: Plan,
    /// None in a run without rounds.
    shared: Option<Shared>,
    count: IrqSpinMutex<u64>,
    /// The same count for a run that leaves the lock out, and how far its first two workers are.
    bare_count: AtomicU64,
    met: AtomicU64,
    stamps: AtomicU64,
    /// Rounds that each CPU has worked, by its own word and not the scheduler's.
    worked: Vec<AtomicU64>,
    /// Workers that have begun, and those that are done with the first part.
    begun: AtomicUsize,
    passed: AtomicUsize,
    /// How often registers went to another CPU in the middle of a computation.
    moved: AtomicU64,
    done: AtomicU64,
}

/// What a run showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub cpus: usize,
    pub workers: usize,
    /// Rounds asked for, rounds that ended, and the shared count.
    pub asked: u64,
    pub done: u64,
    pub count: u64,
    pub moved: u64,
    /// The least that a CPU which took part has dispatched and worked.
    pub least_dispatched: u64,
    pub least_worked: u64,
    pub objects: usize,
    pub calls: usize,
    pub first: Option<Divergence>,
    /// The least that a CPU looked because another one had called.
    pub least_reached: u64,
    /// How often one looked because a slice was over, and nobody had called.
    pub timed: u64,
}

impl Report {
    pub fn passed(&self) -> bool {
        self.done == self.asked
            && self.count == self.asked
            && self.first.is_none()
            && self.least_dispatched != 0
            && self.least_worked != 0
            && (self.cpus == 1 || self.moved != 0 && self.least_reached != 0 && self.timed != 0)
    }
}

/// The threads of the kernel. Stack `c` is the one on which CPU `c` waits for
/// work. The workers have those behind them.
pub struct Kernel<P: Platform> {
    pub platform: P,
    threads: KernelThreads,
    online: CpuSet,
    cpus: usize,
    work: Work,
    dispatched: Vec<AtomicU64>,
    live: AtomicUsize,
    over: AtomicBool,
    /// Looks of each CPU that the interrupt of another one has brought.
    reached: Vec<AtomicU64>,
    timed: AtomicU64,
    looks: Vec<Looks>,
    /// With [`Slip::Twice`], the thread that others go to although a CPU has it.
    wanted: AtomicUsize,
}

/// No thread.
const NOBODY: usize = usize::MAX;
/// No time.
const NEVER: u64 = u64::MAX;

/// Why a CPU has to look. An interrupt without a reason does not count as one: if
/// it did, a CPU that wakes up now and then would hide that a call was lost.
#[derive(Default)]
struct Looks {
    /// Somebody has called, perhaps the CPU itself.
    called: AtomicBool,
    // The rest is for the CPU itself.
    /// The time that the scheduler has set, or [`NEVER`].
    due_ns: AtomicU64,
    /// When it last compared the progress of all threads, what that was, and how
    /// many times in a row it has not changed.
    compared_ns: AtomicU64,
    progress: AtomicU64,
    quiet: AtomicU64,
}

/// The kernel as the scheduler's loop sees it.
struct Here<'a, P: Platform>(&'a Kernel<P>);

impl<P: Platform> Machine for Here<'_, P> {
    type Mask = P::Mask;

    fn at(&self) -> At<'_, P::Mask> {
        self.0.platform.at()
    }

    fn now_ns(&self) -> u64 {
        self.0.platform.now_ns()
    }

    fn budget(&self) -> AllocBudget {
        self.0.platform.budget()
    }

    fn interrupt(&self, cpu: CpuId) {
        let (own, work) = (cpu == self.0.platform.at().cpu, &self.0.work);
        let spread = work.passed.load(Ordering::Acquire) == work.plan.workers;
        if work.plan.slip == Slip::Interrupt && !own && spread {
            return;
        }
        if let Some(looks) = self.0.looks.get(cpu) {
            // Not a store: whoever takes the call has to see what all callers have posted.
            looks.called.fetch_or(true, Ordering::Release);
        }
        if work.plan.slip == Slip::Deaf && !own && self.0.online_cpus().last() == Some(cpu) {
            return;
        }
        self.0.platform.interrupt(cpu);
    }

    fn look_at(&self, deadline_ns: Option<u64>) {
        self.0.look_at(deadline_ns);
    }

    fn told(&self, outcome: &TickOutcome) {
        if let DispatchAction::Switch { .. } = outcome.action
            && let Some(count) = self.0.dispatched.get(self.0.platform.at().cpu)
        {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn gone(&self, _thread: ThreadRecord) {
        if self.0.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.over.store(true, Ordering::Release);
            for cpu in self.0.online_cpus() {
                self.0.platform.interrupt(cpu);
            }
        }
    }
}

impl<P: Platform> Hooks for Kernel<P> {
    fn take_part(&self) {
        self.masked(|| self.go(self.threads.come_in(&Here(self))));
    }

    fn arrived(&self) {
        self.sure(self.threads.arrived(&Here(self)));
    }

    fn look(&self, other: bool) {
        // The last interrupt can come after the CPU has left.
        if self.over.load(Ordering::Acquire) {
            return;
        }
        let cpu = self.platform.at().cpu;
        let looks = &self.looks[cpu];
        let now = self.platform.now_ns();
        self.watch(looks, now);
        // Whoever calls has posted first. Later posts bring a call of their own.
        let called = looks.called.swap(false, Ordering::AcqRel);
        let due = looks.due_ns.load(Ordering::Relaxed);
        if other {
            self.reached[cpu].fetch_add(1, Ordering::Relaxed);
            // The answer of [`Kernel::is_shown`].
            self.call(|cpu| !self.is_reached(cpu));
        } else if !called && due <= now && now - due < COMPARE_NS / 2 {
            self.timed.fetch_add(1, Ordering::Relaxed);
        }
        if called || due != NEVER {
            self.go(self.threads.look(&Here(self)));
        } else {
            self.look_at(None);
        }
    }

    fn main(&self, stack: usize) {
        if stack < self.cpus {
            self.wait_for_work();
        } else {
            self.run(stack - self.cpus);
        }
    }

    fn ended(&self, stack: usize) -> Next {
        if stack < self.cpus {
            self.sure(self.threads.go_out(&Here(self)));
            return Next::Home;
        }
        match self.sure(self.threads.end(&Here(self))) {
            Turn::Thread(thread) => Next::Thread(thread as usize),
            Turn::Idle | Turn::Stay => Next::Thread(self.platform.at().cpu),
        }
    }
}

fn filled<T: Default>(count: usize) -> Option<Vec<T>> {
    let mut all = Vec::new();
    all.try_reserve_exact(count).ok()?;
    all.resize_with(count, T::default);
    Some(all)
}

impl Links {
    fn try_new(count: usize, budget: &mut AllocBudget) -> Option<Self> {
        let mut ipc = IpcRuntime::new(1);
        let thread = |ipc: &mut IpcRuntime, budget: &mut AllocBudget| {
            let config = ThreadConfig {
                principal: PrincipalRef::default(),
                home_region: ROOT_REGION,
                cpu_id: 0,
                affinity_mask: 1,
                security_tag: 1,
                smt_sibling_tag: None,
                team_id: 0,
                lease_epoch: 1,
                priority: 4,
                budget_cost: 0,
                budget_cpu: 1,
                label: LabelSet::new(0, 0, 0, 1),
                dispatcher: None,
            };
            ipc.spawn_thread(config, budget).ok()
        };
        let mut ends = [None; SHARED];
        for ends in ends.iter_mut().take(count) {
            let (from, to) = (thread(&mut ipc, budget)?, thread(&mut ipc, budget)?);
            let made = ipc.create_channel(from, to, LETTERS, 64, 1, budget);
            *ends = Some(made.ok()?);
        }
        Some(Self { ipc, ends })
    }

    fn send(
        &mut self,
        channel: usize,
        letter: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, ChannelError> {
        let (send, _) = self.ends[channel].ok_or(ChannelError::InvalidEndpoint)?;
        let bytes = letter.to_le_bytes();
        match self
            .ipc
            .channel_send_one_way(None, send, &bytes, &[], budget)
        {
            Ok(_) => Ok(DONE),
            Err(ChannelError::QueueFull) => Ok(REFUSED),
            Err(error) => Err(error),
        }
    }

    fn receive(&mut self, channel: usize, budget: &mut AllocBudget) -> Result<u64, ChannelError> {
        let (_, receive) = self.ends[channel].ok_or(ChannelError::InvalidEndpoint)?;
        Ok(match self.ipc.channel_receive(receive, budget)? {
            None => NOTHING,
            Some(message) => {
                let bytes = <[u8; 8]>::try_from(message.payload.as_slice());
                bytes.map_or(WRONG, u64::from_le_bytes)
            }
        })
    }

    /// The same calls on plain queues. `objects` is how many share all channels.
    fn model(objects: usize) -> impl FnMut(u64) -> u64 {
        let mut queues = [(); SHARED].map(|()| link_model());
        move |asked| queues[sender(asked) / objects](asked)
    }
}

impl Bell {
    fn try_new(budget: &mut AllocBudget) -> Option<Self> {
        let mut port = PortTable::new();
        let event = port.create_event(budget).ok()?;
        let (mask, edge) = (Signals::READABLE, TriggerMode::EdgeTriggered);
        port.bind(event.0, event.1, 1, mask, edge, budget).ok()?;
        Some(Self { port, event })
    }

    fn ask(&mut self, asked: u64) -> u64 {
        let (slot, generation) = self.event;
        let (set, clear) = match asked {
            RAISE => (Signals::READABLE, Signals::NONE),
            LOWER => (Signals::NONE, Signals::READABLE),
            _ => {
                return match self.port.port_wait() {
                    Ok(packet) => packet.edge_count,
                    Err(SyncPrimError::WouldBlock) => NOTHING,
                    Err(_) => WRONG,
                };
            }
        };
        let set = self.port.update_signals(slot, generation, set, clear);
        set.map_or(WRONG, |_| DONE)
    }

    /// The same calls on two plain numbers.
    fn model() -> impl FnMut(u64) -> u64 {
        let (mut up, mut edges) = (false, 0);
        move |asked| match asked {
            RAISE => {
                edges += u64::from(!up);
                up = true;
                DONE
            }
            LOWER => {
                up = false;
                DONE
            }
            _ if edges == 0 => NOTHING,
            _ => core::mem::take(&mut edges),
        }
    }
}

impl Slots {
    fn try_new(budget: &mut AllocBudget) -> Option<Self> {
        let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, false, budget).ok()?;
        let mut manager = ObjectManager::new(false);
        let table = manager.create_table(1, 2, u64::MAX, budget).ok()?;
        let options = CreateOptions::value_cell(0);
        let root = manager.create_object(&mut ledger, table, 0, options, None, budget);
        Some(Self {
            manager,
            ledger,
            table,
            root: root.ok()?,
        })
    }

    /// A second handle to the object. The answer is its generation.
    fn duplicate(&mut self, budget: &mut AllocBudget) -> u64 {
        let (ledger, table) = (&mut self.ledger, self.table);
        let rights = Rights::READ;
        match self
            .manager
            .duplicate(ledger, table, self.root, rights, budget)
        {
            Ok(handle) if handle.slot != self.root.slot => handle.generation.0,
            Err(ObjectError::SlotsExhausted) => REFUSED,
            _ => WRONG,
        }
    }

    fn release(&mut self, generation: u64, budget: &mut AllocBudget) -> u64 {
        let handle = HandleValue {
            slot: 1 - self.root.slot,
            generation: SlotGeneration(generation),
        };
        let (ledger, table) = (&mut self.ledger, self.table);
        match self.manager.release(ledger, table, handle, budget) {
            Ok(()) => DONE,
            Err(ObjectError::StaleHandle) => REFUSED,
            Err(_) => WRONG,
        }
    }

    /// One slot whose generation goes up with each new handle.
    fn model() -> impl FnMut(u64) -> u64 {
        let (mut last, mut taken) = (0, false);
        move |asked| {
            if asked == DUPLICATE {
                if taken {
                    return REFUSED;
                }
                (last, taken) = (last + 1, true);
                return last;
            }
            if !taken || asked & ARGUMENT != last {
                return REFUSED;
            }
            taken = false;
            DONE
        }
    }
}

/// Who sends the letter that is asked for or given.
fn sender(asked: u64) -> usize {
    (asked >> 24 & 0xFF) as usize
}

/// A channel, as a plain queue. A full one refuses.
fn link_model() -> impl FnMut(u64) -> u64 {
    let (mut letters, mut first, mut count) = ([0; LETTERS], 0, 0);
    move |asked| {
        if asked >= RECEIVE {
            if count == 0 {
                return NOTHING;
            }
            let letter = letters[first];
            (first, count) = ((first + 1) % LETTERS, count - 1);
            return letter;
        }
        if count == LETTERS {
            return REFUSED;
        }
        letters[(first + count) % LETTERS] = asked & ARGUMENT;
        count += 1;
        DONE
    }
}

impl Shared {
    fn try_new(plan: &Plan, budget: &mut AllocBudget) -> Option<Self> {
        // A worker is woken at most twice in a round: for the letter it gets, and for
        // the one that was taken from it. So at most two of its looks at a full or an
        // empty channel are in vain. A call that finds no place here fails the check.
        let rounds = usize::try_from(plan.rounds).ok()?;
        let shared = rounds.checked_mul(3)?.checked_mul(plan.workers)?;
        let objects = plan.workers.div_ceil(SHARED);
        let mut links = Vec::new();
        links.try_reserve_exact(objects).ok()?;
        for object in 0..objects {
            let lock = LINK_LOCK_BASE + object as u64;
            let count = (object..plan.workers).step_by(objects).count();
            let calls = rounds.checked_mul(6)?.checked_mul(count)?;
            links.push(Object::try_new(
                lock,
                Links::try_new(count, budget)?,
                calls,
            )?);
        }
        Some(Self {
            links,
            bell: Object::try_new(PORT_LOCK, Bell::try_new(budget)?, shared)?,
            slots: Object::try_new(HANDLE_LOCK, Slots::try_new(budget)?, shared)?,
        })
    }
}

impl Work {
    fn try_new(plan: Plan, cpus: usize, budget: &mut AllocBudget) -> Option<Self> {
        let shared = match plan.rounds {
            0 => None,
            _ => Some(Shared::try_new(&plan, budget)?),
        };
        Some(Self {
            plan,
            shared,
            count: IrqSpinMutex::new(COUNT_LOCK, 0),
            bare_count: AtomicU64::new(0),
            met: AtomicU64::new(0),
            stamps: AtomicU64::new(1),
            worked: filled(cpus)?,
            begun: AtomicUsize::new(0),
            passed: AtomicUsize::new(0),
            moved: AtomicU64::new(0),
            done: AtomicU64::new(0),
        })
    }

    /// What worker `from` writes in a round. No two letters of a run are the same.
    fn letter(&self, from: usize, round: u64) -> u64 {
        (self.plan.seed << 32 | (from as u64) << 24 | round) & ARGUMENT
    }
}

impl<P: Platform> Kernel<P> {
    /// How many stacks a run needs.
    pub const fn stacks(cpus: usize, plan: &Plan) -> usize {
        cpus + plan.workers
    }

    /// `cpus` are the CPUs that the firmware lists, and `online` those that have
    /// started. All workers begin on the first one, so the others have to come
    /// for them.
    pub fn try_new(
        platform: P,
        cpus: &[CpuTopology],
        online: CpuSet,
        plan: Plan,
        budget: &mut AllocBudget,
    ) -> Result<Self, SchedError> {
        const MEMORY: SchedError = SchedError::OutOfMemory;
        if online & 1 == 0 || plan.workers == 0 || plan.workers > 256 || plan.rounds >> 24 != 0 {
            return Err(SchedError::InvalidCapacity);
        }
        // Each thread has one ticket at a time. Those that are out of date stay
        // until their CPU looks. A waker that finds no room lets others go first.
        let inbox = (2 * plan.workers).next_power_of_two();
        let mut core = SchedCore::try_new(cpus, inbox, plan.workers, budget)?;
        core.add_group(GROUP, 100, None, budget)?;
        let now = platform.now_ns();
        let threads = KernelThreads::try_new(core, cpus.len(), online, now, budget)?;
        Ok(Self {
            threads,
            online,
            cpus: cpus.len(),
            work: Work::try_new(plan, cpus.len(), budget).ok_or(MEMORY)?,
            dispatched: filled(cpus.len()).ok_or(MEMORY)?,
            live: AtomicUsize::new(plan.workers),
            over: AtomicBool::new(false),
            reached: filled(cpus.len()).ok_or(MEMORY)?,
            timed: AtomicU64::new(0),
            looks: filled(cpus.len()).ok_or(MEMORY)?,
            wanted: AtomicUsize::new(NOBODY),
            platform,
        })
    }

    fn online_cpus(&self) -> impl Iterator<Item = CpuId> + use<P> {
        let online = self.online;
        (0..self.cpus).filter(move |cpu| online >> cpu & 1 != 0)
    }

    // Between Frame and the scheduler. Interrupts are masked.

    /// Make all threads. The first CPU does this before any other comes in.
    pub fn prepare(&self) {
        for cpu in self.online_cpus() {
            self.lay(cpu);
        }
        self.masked(|| {
            for worker in 0..self.work.plan.workers {
                self.lay(self.cpus + worker);
                let spec = ThreadSpec {
                    id: (self.cpus + worker) as ThreadId,
                    home_region: ROOT_REGION,
                    group: GROUP,
                    base_priority: 4,
                    budget_ceiling: 4,
                    lane: LaneKind::Ready,
                    deadline_ns: None,
                    cancel_severity: 0,
                    initial_cpu: 0,
                    home_node: 0,
                    pinned: false,
                    budget: BudgetMode::Own {
                        remaining_ns: u64::MAX >> 1,
                        exhaustion: ExhaustionPolicy::Throttle,
                    },
                };
                self.sure(self.threads.spawn(&Here(self), &spec));
            }
        });
    }

    fn lay(&self, stack: usize) {
        if let Err(error) = self.platform.spawn(stack) {
            self.platform.stop(Stop::Switch(error));
        }
    }

    fn sure<T>(&self, got: Result<T, SchedError>) -> T {
        match got {
            Ok(value) => value,
            Err(error) => self.platform.stop(Stop::Scheduler(error)),
        }
    }

    /// Have this CPU look at that time, and never later than the next comparison of
    /// the progress.
    fn look_at(&self, deadline_ns: Option<u64>) {
        let looks = &self.looks[self.platform.at().cpu];
        let due = deadline_ns.unwrap_or(NEVER);
        looks.due_ns.store(due, Ordering::Relaxed);
        self.platform.look_at(deadline_ns);
    }

    /// The answer of the scheduler, carried out.
    fn go(&self, turn: Result<Turn, SchedError>) {
        let next = match self.sure(turn) {
            Turn::Stay => return,
            Turn::Thread(thread) => thread as usize,
            Turn::Idle => self.platform.at().cpu,
        };
        let next = match self.wanted.load(Ordering::Acquire) {
            NOBODY => next,
            wanted => wanted,
        };
        if let Err(error) = self.platform.switch_to(Next::Thread(next)) {
            self.platform.stop(Stop::Switch(error));
        }
    }

    fn wait_for_work(&self) {
        self.masked(|| {
            // The CPU has come in, and nobody has called it yet.
            if !self.over.load(Ordering::Acquire) {
                self.go(self.threads.look(&Here(self)));
            }
            while !self.over.load(Ordering::Acquire) {
                self.platform.wait();
            }
        });
    }

    /// Stop if no thread has got anything done for [`QUIET`] times [`COMPARE_NS`].
    /// Then something was lost, and nobody would ever call the CPUs that wait. A leap
    /// of the clock counts once, because then the host held all of them up.
    fn watch(&self, looks: &Looks, now: u64) {
        let since = now.saturating_sub(looks.compared_ns.load(Ordering::Relaxed));
        if since < COMPARE_NS {
            return;
        }
        looks.compared_ns.store(now, Ordering::Relaxed);
        let progress = self.progress();
        let same = looks.progress.swap(progress, Ordering::Relaxed) == progress;
        let quiet = if same {
            looks.quiet.load(Ordering::Relaxed) + 1
        } else {
            0
        };
        looks.quiet.store(quiet, Ordering::Relaxed);
        if quiet >= QUIET {
            self.platform.stop(Stop::Work("stands still"));
        }
    }

    // For the threads. Interrupts are on.

    /// Do this without an interrupt, so on one CPU, unless it switches itself.
    fn masked<T>(&self, what: impl FnOnce() -> T) -> T {
        let was = self.platform.at().mask.save_and_mask();
        let done = what();
        // Perhaps another CPU than before.
        self.platform.at().mask.restore(was);
        done
    }

    /// Stop if interrupts are off, because a thread that keeps them off cannot be fetched
    /// away and hears no call.
    fn is_open(&self) {
        if self.platform.at().mask.is_masked() {
            self.platform.stop(Stop::Work("interrupts off"));
        }
    }

    fn wakes_of(&self, thread: usize) -> u64 {
        self.masked(|| self.sure(self.threads.wakes_of(&Here(self), thread as ThreadId)))
    }

    /// Worker `me` sleeps, unless a wake came since `seen`. What a call keeps has to
    /// be in its registers afterwards, perhaps on another CPU.
    fn sleep(&self, me: usize, seen: u64) {
        let pattern = ((me as u64) << 32 ^ seen).wrapping_mul(MIX);
        let sleep = || {
            self.masked(|| self.go(self.threads.sleep(&Here(self), seen)));
            if self.work.plan.slip == Slip::Mask {
                self.platform.at().mask.save_and_mask();
            }
        };
        if !self.platform.keep(pattern, &sleep) {
            self.platform.stop(Stop::Work("kept registers"));
        }
        self.is_open();
    }

    fn wake(&self, thread: usize) {
        loop {
            match self.masked(|| self.threads.wake(&Here(self), thread as ThreadId)) {
                Err(SchedError::InboxFull) => {
                    self.masked(|| self.go(self.threads.give_way(&Here(self))));
                }
                // A thread that has ended has got all that it waited for.
                Ok(()) | Err(SchedError::WrongState | SchedError::InvalidThread) => return,
                Err(error) => self.platform.stop(Stop::Scheduler(error)),
            }
        }
    }

    // The work.

    pub fn stamp(&self) -> u64 {
        self.work.stamps.fetch_add(1, Ordering::AcqRel)
    }

    /// Ask something of an object, under its lock and with stamps around it.
    fn ask<T>(&self, object: &Object<T>, asked: u64, act: impl FnOnce(&mut T) -> u64) -> u64 {
        let call = self.stamp();
        let (place, got) = self.masked(|| {
            let at = self.platform.at();
            let mut state = object.state.lock(at.cpu, at.mask, at.hook);
            let place = state.1;
            state.1 += 1;
            (place, act(&mut state.0))
        });
        let back = self.stamp();
        // The port gets as many calls as it has places, so it does lose one.
        if self.work.plan.slip == Slip::Record && place == object.history.len() / 2 {
            return got;
        }
        if let Some([w_call, w_back, w_asked, w_got]) = object.history.get(place) {
            w_call.store(call, Ordering::Relaxed);
            w_asked.store(asked, Ordering::Relaxed);
            w_got.store(got, Ordering::Relaxed);
            w_back.store(back, Ordering::Release);
        }
        got
    }

    /// How many calls an object has had.
    fn calls_of<T>(&self, object: &Object<T>) -> usize {
        self.masked(|| {
            let at = self.platform.at();
            object.state.lock(at.cpu, at.mask, at.hook).1
        })
    }

    /// Hold registers for a while. The answer is whether the CPU changed.
    fn hold(&self, pattern: u64) -> bool {
        let cpu = || self.masked(|| self.platform.at().cpu);
        let before = cpu();
        if !self.platform.hold(pattern) {
            self.platform.stop(Stop::Work("registers"));
        }
        self.is_open();
        let after = cpu();
        if let Some(worked) = self.work.worked.get(after) {
            worked.fetch_add(1, Ordering::Relaxed);
        }
        let moved = before != after;
        self.work
            .moved
            .fetch_add(u64::from(moved), Ordering::Relaxed);
        moved
    }

    fn count(&self, me: usize, round: u64) {
        let work = &self.work;
        if work.plan.slip == Slip::Count {
            // The second worker counts while the first one is in the middle of it, so each run
            // loses at least that one.
            let meets = |worker| (me, round) == (worker, 0);
            let wait_for = |step| {
                while work.met.load(Ordering::Acquire) != step {
                    self.hold(step);
                    self.masked(|| self.platform.at().hook.yield_at("irq_spin_wait"));
                }
            };
            if meets(1) {
                wait_for(1);
            }
            let count = work.bare_count.load(Ordering::Relaxed);
            if meets(0) {
                work.met.store(1, Ordering::Release);
                wait_for(2);
            }
            self.hold(count);
            work.bare_count.store(count + 1, Ordering::Relaxed);
            if meets(1) {
                work.met.store(2, Ordering::Release);
            }
            return;
        }
        self.masked(|| {
            let at = self.platform.at();
            *self.work.count.lock(at.cpu, at.mask, at.hook) += 1;
        });
    }

    /// The body of a worker.
    fn run(&self, me: usize) {
        let plan = &self.work.plan;
        self.spread(self.pattern(me, u64::MAX));
        if plan.slip == Slip::Twice && me == 0 {
            self.be_wanted(me);
        }
        if me == 0 && matches!(plan.slip, Slip::Deep | Slip::Wide) {
            if plan.slip == Slip::Wide {
                wide();
            } else {
                page(|| page(|| page(|| page(|| page(|| {})))));
            }
            self.platform.stop(Stop::Work("no guard"));
        }
        if let Some(shared) = &self.work.shared {
            self.rounds(shared, me);
        }
        self.platform.work(self, me);
    }

    /// What worker `me` has in its registers in this round.
    fn pattern(&self, me: usize, round: u64) -> u64 {
        (self.work.plan.seed ^ (me as u64) << 48 ^ round).wrapping_mul(MIX)
    }

    /// A worker's letters go to the next one.
    fn rounds(&self, shared: &Shared, me: usize) {
        let work = &self.work;
        let (workers, plan) = (work.plan.workers, work.plan);
        let (next, before) = ((me + 1) % workers, (me + workers - 1) % workers);
        let Shared { links, bell, slots } = shared;
        for round in 0..plan.rounds {
            self.hold(self.pattern(me, round));
            self.count(me, round);
            self.send_letter(links, work.letter(me, round), me);
            self.wake(self.cpus + next);

            self.ask(bell, RAISE, |bell| bell.ask(RAISE));
            self.ask(bell, WAIT, |bell| bell.ask(WAIT));
            self.ask(bell, LOWER, |bell| bell.ask(LOWER));
            let handle = self.ask(slots, DUPLICATE, |slots| {
                slots.duplicate(&mut AllocBudget::unlimited())
            });
            if handle < WRONG {
                // The second time the handle is out of date.
                for _ in 0..2 {
                    self.ask(slots, RELEASE | handle, |slots| {
                        slots.release(handle, &mut AllocBudget::unlimited())
                    });
                }
            }

            if plan.slip == Slip::Letter && (me, round) == (0, plan.rounds / 2) {
                self.take_letter(links, before, me);
            }
            if self.take_letter(links, before, me) != work.letter(before, round) {
                self.platform.stop(Stop::Work("another letter"));
            }
            work.done.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Whether only the first CPU takes part.
    pub fn is_alone(&self) -> bool {
        self.online == 1
    }

    /// Worker `me` sleeps until it is so. Whoever makes it so wakes it
    /// ([`Self::wake_worker`]).
    pub fn sleep_until(&self, me: usize, done: impl Fn() -> bool) {
        loop {
            let seen = self.wakes_of(self.cpus + me);
            if done() {
                return;
            }
            self.sleep(me, seen);
        }
    }

    pub fn wake_worker(&self, worker: usize) {
        self.wake(self.cpus + worker);
    }

    /// A thread that asks again and again takes its interrupts and gives this CPU to
    /// others in between.
    pub fn pause(&self) {
        self.platform.at().hook.yield_at("irq_spin_wait");
        self.masked(|| self.go(self.threads.give_way(&Here(self))));
    }

    fn is_reached(&self, cpu: CpuId) -> bool {
        self.reached[cpu].load(Ordering::Relaxed) != 0
    }

    /// Call the other CPUs that `which` names, as the scheduler does.
    fn call(&self, which: impl Fn(CpuId) -> bool) {
        let own = self.platform.at().cpu;
        for cpu in self.online_cpus().filter(|&cpu| cpu != own && which(cpu)) {
            Here(self).interrupt(cpu);
        }
    }

    /// Whether the call of another CPU has reached each one, and a slice has ended. It
    /// would go unnoticed if calls did not get to one of them, because each looks now
    /// and then anyway. As long as one is missing, this calls all others. They answer,
    /// because the caller may be the one that is missing.
    fn is_shown(&self) -> bool {
        let reached = self.online_cpus().all(|cpu| self.is_reached(cpu));
        if !reached {
            self.masked(|| self.call(|_| true));
        }
        reached && self.timed.load(Ordering::Relaxed) != 0
    }

    /// Compute until another CPU has fetched this thread out of the middle of it.
    /// All workers begin on the first CPU. Once everybody computes, those that are
    /// elsewhere go on and soon sleep. Their CPUs have nothing to do then and come
    /// for the interrupted threads of the first one, until it has only one left.
    /// Nobody goes on before it is shown that calls and slices work. There are more
    /// workers than CPUs, so slices do end.
    fn spread(&self, pattern: u64) {
        let work = &self.work;
        work.begun.fetch_add(1, Ordering::AcqRel);
        let until = self.platform.now_ns().saturating_add(MOVE_WAIT_NS);
        let alone = self.online_cpus().count() == 1;
        let mut moved = false;
        loop {
            moved |= self.hold(pattern);
            if alone || self.platform.now_ns() >= until {
                break;
            }
            let all = work.begun.load(Ordering::Acquire) == work.plan.workers;
            let last = work.passed.load(Ordering::Acquire) + 1 >= work.plan.workers;
            let away = all && self.masked(|| self.platform.at().cpu) != 0;
            if self.is_shown() && (moved || last || away) {
                break;
            }
            // It waits for another CPU, and the lab lets that one go first. An interrupt
            // comes in the middle of the computing only, because that move is the test.
            self.masked(|| self.platform.at().hook.yield_at("irq_spin_wait"));
        }
        work.passed.fetch_add(1, Ordering::AcqRel);
    }

    /// For [`Slip::Twice`]: keep this CPU, and have the others go to its thread. They
    /// are called for each worker, so that they do go to one.
    fn be_wanted(&self, me: usize) {
        self.masked(|| {
            self.wanted.store(self.cpus + me, Ordering::Release);
            for other in (0..self.work.plan.workers).filter(|&other| other != me) {
                self.wake(self.cpus + other);
            }
            let until = self.platform.now_ns().saturating_add(MOVE_WAIT_NS);
            while self.platform.now_ns() < until {
                self.platform.at().hook.yield_at("irq_spin_wait");
            }
            self.wanted.store(NOBODY, Ordering::Release);
        });
    }

    /// Give a letter to the next worker. Sleeps while its channel is full.
    fn send_letter(&self, links: &[Object<Links>], letter: u64, me: usize) {
        let objects = links.len();
        let mut result = Ok(DONE);
        loop {
            let seen = self.wakes_of(self.cpus + me);
            self.ask(&links[me % objects], SEND | letter, |links| {
                result = links.send(me / objects, letter, &mut AllocBudget::unlimited());
                result.unwrap_or(WRONG)
            });
            match result {
                Ok(REFUSED) => self.sleep(me, seen),
                Ok(_) => return,
                Err(error) => self.platform.stop(Stop::Channel(error)),
            }
        }
    }

    /// The next letter from worker `from`. Sleeps until there is one.
    fn take_letter(&self, links: &[Object<Links>], from: usize, me: usize) -> u64 {
        let objects = links.len();
        let mut result = Ok(NOTHING);
        loop {
            let seen = self.wakes_of(self.cpus + me);
            let asked = RECEIVE | (from as u64) << 24;
            let got = self.ask(&links[from % objects], asked, |links| {
                result = links.receive(from / objects, &mut AllocBudget::unlimited());
                result.unwrap_or(WRONG)
            });
            if let Err(error) = result {
                self.platform.stop(Stop::Channel(error));
            }
            if got != NOTHING {
                // It may sleep because there was no room.
                self.wake(self.cpus + from);
                return got;
            }
            self.sleep(me, seen);
        }
    }

    /// Whether all threads have ended, with the CPUs on their way back.
    pub fn is_over(&self) -> bool {
        self.over.load(Ordering::Acquire)
    }

    /// Changes with everything that a thread gets done.
    fn progress(&self) -> u64 {
        let computed = self
            .work
            .worked
            .iter()
            .map(|one| one.load(Ordering::Relaxed));
        self.work.stamps.load(Ordering::Relaxed) + computed.sum::<u64>()
    }

    /// What the run showed, as the words of its line (`docs/spec/smp.md`).
    pub fn tell(&self, report: &Report, out: &mut dyn Write) -> fmt::Result {
        let plan = &self.work.plan;
        write!(
            out,
            "cpus={} online={:#x} workers={} rounds={} seed={} done={}/{} count={} moved={}",
            self.cpus,
            self.online,
            report.workers,
            plan.rounds,
            plan.seed,
            report.done,
            report.asked,
            report.count,
            report.moved,
        )?;
        let (timed, objects, calls) = (report.timed, report.objects, report.calls);
        write!(out, " timed={timed} objects={objects} calls={calls} first=")?;
        match report.first {
            None => out.write_str("none")?,
            Some(first) => {
                let (entry, place) = (first.entry, first.place);
                write!(out, "{}/{place}", first.object)?;
                write!(out, "/{:#x}/{:#x}/", entry.asked, entry.got)?;
                match first.expected {
                    None => out.write_str("late")?,
                    Some(expected) => write!(out, "{expected:#x}")?,
                }
            }
        }
        let lists = [
            ("reached", &self.reached),
            ("dispatched", &self.dispatched),
            ("worked", &self.work.worked),
        ];
        for (name, counts) in lists {
            write!(out, " {name}")?;
            for (cpu, count) in counts.iter().enumerate() {
                let before = if cpu == 0 { '=' } else { ',' };
                write!(out, "{before}{}", count.load(Ordering::Relaxed))?;
            }
        }
        Ok(())
    }

    /// What the run showed. Everybody is back.
    pub fn report(&self) -> Report {
        let work = &self.work;
        let least = |counts: &[AtomicU64]| {
            let online = self.online_cpus().filter_map(|cpu| counts.get(cpu));
            let least = online.map(|count| count.load(Ordering::Relaxed)).min();
            least.unwrap_or(0)
        };
        let (mut calls, mut first) = (0, None);
        let mut add = |checked: Result<usize, Divergence>| match checked {
            Ok(count) => calls += count,
            Err(divergence) => first = first.or(Some(divergence)),
        };
        let mut objects = 0;
        if let Some(Shared { links, bell, slots }) = &work.shared {
            objects = 2 + links.len();
            add(bell.check(0, self.calls_of(bell), Bell::model()));
            add(slots.check(1, self.calls_of(slots), Slots::model()));
            for (link, object) in links.iter().enumerate() {
                let model = Links::model(links.len());
                add(object.check(2 + link, self.calls_of(object), model));
            }
        }
        let counted = self.masked(|| {
            let at = self.platform.at();
            *work.count.lock(at.cpu, at.mask, at.hook)
        });
        Report {
            cpus: self.online_cpus().count(),
            workers: work.plan.workers,
            asked: work.plan.workers as u64 * work.plan.rounds,
            done: work.done.load(Ordering::Relaxed),
            count: counted + work.bare_count.load(Ordering::Relaxed),
            moved: work.moved.load(Ordering::Relaxed),
            least_dispatched: least(&self.dispatched),
            least_worked: least(&work.worked),
            objects,
            calls,
            first,
            least_reached: least(&self.reached),
            timed: self.timed.load(Ordering::Relaxed),
        }
    }
}

/// No more CPUs than the boot heap can carry (`docs/spec/smp.md`).
const MOST_CPUS: usize = 12;

/// More than there are CPUs, and no more than the boot heap can carry on many.
pub const fn workers(cpus: usize) -> usize {
    cpus + if cpus < 4 { cpus } else { 4 }
}

/// How many CPUs a run is for, and which of them take part, on a machine that lists
/// `listed` of which `online` are there. Frame numbers those that are listed, also one that
/// does not start, and no other. So there can be gaps, and a number beyond them is wrong.
pub fn seats(listed: usize, online: CpuSet) -> Option<(usize, CpuSet)> {
    let beyond = online.checked_shr(listed as u32).unwrap_or(0);
    let cpus = listed.min(MOST_CPUS);
    (beyond == 0).then_some((cpus, online & ((1 << cpus) - 1)))
}

/// The guest itself: Frame's threads as the [`Platform`], and the run at boot.
#[cfg(target_os = "uefi")]
pub mod guest {
    use super::*;
    use crate::programs::{Play, guest::Frame};

    #[cfg(target_arch = "aarch64")]
    use fos_frame_aarch64::{
        hw::{pl011_write_str as print, threads as frame},
        markers::MarkerBuf,
    };
    use fos_frame_sync::NoopYield;
    #[cfg(target_arch = "x86_64")]
    use fos_frame_x86_64::{
        hw::{com1_write_str as print, threads as frame},
        markers::MarkerBuf,
    };

    pub(crate) const ARCH: &str = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    const _: () = assert!(2 * MOST_CPUS + 4 <= frame::STACKS);

    /// The CPUs that the firmware lists, and how many others have started.
    static LISTED: AtomicUsize = AtomicUsize::new(1);
    static STARTED: AtomicUsize = AtomicUsize::new(0);

    /// What the start of the other CPUs has found (`FRM.07`).
    pub fn found(listed: usize, started: usize) {
        LISTED.store(listed, Ordering::Release);
        STARTED.store(started, Ordering::Release);
    }

    pub(crate) struct Guest<'a> {
        pub attempt: &'a str,
        /// What the workers do after their rounds.
        pub programs: Option<&'a Play<Frame>>,
    }

    impl Platform for Guest<'_> {
        type Mask = frame::Interrupts;

        fn at(&self) -> At<'_, frame::Interrupts> {
            At {
                cpu: frame::cpu(),
                mask: &frame::Interrupts,
                hook: &NoopYield,
            }
        }

        fn now_ns(&self) -> u64 {
            frame::now_ns()
        }

        fn budget(&self) -> AllocBudget {
            AllocBudget::unlimited()
        }

        fn interrupt(&self, cpu: CpuId) {
            frame::interrupt(cpu);
        }

        fn look_at(&self, deadline_ns: Option<u64>) {
            let due = deadline_ns.map_or(COMPARE_NS, |at| at.saturating_sub(self.now_ns()));
            frame::look_in(Some(due.min(COMPARE_NS)));
        }

        fn spawn(&self, n: usize) -> Result<(), SwitchError> {
            frame::spawn(n)
        }

        fn switch_to(&self, next: Next) -> Result<(), SwitchError> {
            frame::switch_to(next)
        }

        fn wait(&self) {
            frame::wait();
        }

        fn hold(&self, pattern: u64) -> bool {
            frame::hold(pattern)
        }

        fn keep(&self, pattern: u64, between: &dyn Fn()) -> bool {
            frame::keep(pattern, between)
        }

        fn stop(&self, why: Stop) -> ! {
            frame::stop(format_args!("attempt={} reason={why:?}", self.attempt))
        }

        fn work(&self, kernel: &Kernel<Self>, me: usize) {
            if let Some(play) = self.programs {
                play.act(kernel, me);
            }
        }
    }

    /// How many CPUs there are, and which of them have come.
    pub(crate) fn machine() -> Result<(usize, CpuSet), &'static str> {
        if !frame::has_clock() {
            return Err("clock");
        }
        let online = frame::online(STARTED.load(Ordering::Acquire));
        seats(LISTED.load(Ordering::Acquire), online).ok_or("number")
    }

    /// Run the plan on these CPUs, and let `told` ask the kernel what came of it. When this
    /// returns, no other CPU uses the heap, and all that the kernel had of it is free again.
    pub(crate) fn go<T>(
        guest: Guest<'_>,
        plan: Plan,
        (cpus, online): (usize, CpuSet),
        told: impl FnOnce(&Kernel<Guest<'_>>) -> T,
    ) -> Result<T, &'static str> {
        let mut topologies = Vec::new();
        topologies.try_reserve_exact(cpus).map_err(|_| "memory")?;
        topologies.extend((0..cpus).map(|cpu| CpuTopology::uniform(cpu, 0, 0)));
        let mut budget = AllocBudget::unlimited();
        let kernel = Kernel::try_new(guest, &topologies, online, plan, &mut budget);
        let kernel = kernel.map_err(|error| match error {
            SchedError::OutOfMemory => "memory",
            _ => "plan",
        })?;
        kernel.prepare();
        frame::run(&kernel, online);
        Ok(told(&kernel))
    }

    /// Run the plan on every CPU that is there, and print what came of it. `spare` says how
    /// many pages of the heap have been free at the least.
    #[inline(never)]
    pub fn run(attempt: &str, plan: Plan, spare: fn() -> usize) -> Result<(), &'static str> {
        let listed = LISTED.load(Ordering::Acquire);
        let mut line = MarkerBuf::<1024>::sized();
        let begun = write!(
            line,
            "FOS_SCHED:threads arch={ARCH} attempt={attempt} listed={listed} "
        );
        let ran = begun.map_err(|_| "line").and_then(|()| {
            let machine = machine()?;
            let plan = Plan {
                workers: workers(machine.0),
                ..plan
            };
            let guest = Guest {
                attempt,
                programs: None,
            };
            let (told, passed) = go(guest, plan, machine, |kernel| {
                let report = kernel.report();
                (kernel.tell(&report, &mut line), report.passed())
            })?;
            told.and_then(|()| write!(line, " spare={}", spare()))
                .map_err(|_| "line")?;
            Ok(passed)
        });
        let ended = match ran {
            Ok(true) => line.write_str(" ok\n"),
            Ok(false) => line.write_str(" fail\n"),
            Err(reason) => writeln!(line, "reason={reason} fail"),
        };
        print(line.as_str());
        if ended.is_err() || ran != Ok(true) {
            return Err("reason=kernel_threads");
        }
        Ok(())
    }
}
