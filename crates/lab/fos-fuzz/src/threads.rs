//! `fos-gmu0o.3.2`: the threads of the kernel on virtual CPUs.
//!
//! The code of [`fos_boot::threads`] runs here as it does in the guest. Each of
//! its threads is a host thread, so it has a stack of its own and goes on where
//! it stopped, on whatever virtual CPU comes for it. One host thread at a time
//! acts for a virtual CPU, and `fos-lab` lets one virtual CPU go on at a time.
//! They change over at every point that the code names. A virtual CPU's own host
//! thread only carries out what the acting one orders, because it alone has the
//! handle of `fos-lab`.
//!
//! The evidence is Simulated: no register, no page table and no controller.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread;

use fos_boot::programs::Play;
use fos_boot::threads::{COMPARE_NS, Kernel, Plan, Platform, Report, Stop, topology};
use fos_frame_api::smp::CpuPlace;
use fos_frame_api::threads::{Hooks, Next, Processor, Saved, SwitchError};
use fos_frame_sync::{AllocBudget, IrqMask, YieldHook};
use fos_lab::cpu::{self, Cpu, ScheduleMode};
use fos_nucleus_sched::DEFAULT_TIMESLICE_NS;
use fos_nucleus_sched::shared::{At, CpuSet};

use crate::minimize::DetRng;
use crate::programs::Virtual;

const NEVER: u64 = u64::MAX;

thread_local! {
    /// The virtual CPU that this host thread acts for.
    static CPU: Cell<Option<usize>> = const { Cell::new(None) };
}

/// The interrupt mask of a virtual CPU.
struct Mask(AtomicBool);

impl IrqMask for Mask {
    fn save_and_mask(&self) -> bool {
        self.0.swap(true, Ordering::Relaxed)
    }

    fn restore(&self, prev_masked: bool) {
        self.0.store(prev_masked, Ordering::Relaxed);
    }

    fn is_masked(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// A box for one message at a time.
struct Post<T>(SyncSender<T>, Mutex<Receiver<T>>);

impl<T> Post<T> {
    fn new() -> Self {
        let (send, receive) = sync_channel(1);
        Self(send, Mutex::new(receive))
    }

    fn put(&self, message: T) {
        // Both ends live as long as the run.
        self.0.send(message).expect("the run has both ends");
    }

    fn take(&self) -> T {
        let receive = self.1.lock().unwrap_or_else(|error| error.into_inner());
        receive.recv().expect("the run has both ends")
    }
}

/// What the acting host thread wants from the virtual CPU's own.
enum Order {
    Step {
        spins: bool,
    },
    /// Nobody acts for this CPU any more.
    Over,
}

/// Someone comes to a stack.
enum Arrival {
    Processor {
        cpu: usize,
        /// The stack that it has left, and what that one's word gets.
        left: Option<(usize, u64)>,
    },
    /// The run is over. Leave the stack as it is.
    Halt,
}

struct LabCpu {
    processor: Processor,
    mask: Mask,
    /// The CPU has raised its own interrupt, or its timer has.
    raised: AtomicBool,
    /// Another CPU has raised the one for that.
    called: AtomicBool,
    deadline: AtomicU64,
    /// It waits for an interrupt, or it never started.
    waits: AtomicBool,
    orders: Post<Order>,
    done: Post<Result<(), cpu::Stop>>,
}

/// The host thread of a stack.
struct Host {
    arrivals: Post<Arrival>,
    /// The thread's registers are on its stack, and nobody uses either.
    saved: AtomicBool,
}

/// Ends a host thread from inside the kernel's code. This is not a failure.
struct Halted;

/// The machine that the kernel's threads run on.
pub(crate) struct Lab {
    cpus: Vec<LabCpu>,
    /// One word for each thread. The boot stacks have theirs in the processors.
    stacks: Vec<Saved>,
    /// The hosts of the threads, then those of the boot stacks.
    hosts: Vec<Host>,
    clock: AtomicU64,
    rng: Mutex<DetRng>,
    kernel: OnceLock<Weak<Kernel<Lab>>>,
    fault: Mutex<Option<String>>,
    halted: AtomicBool,
    kind: Kind,
    /// What the workers do after their rounds.
    programs: Option<Play<Virtual>>,
}

/// Which machine the lab is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Only a call or its own time wakes a CPU, so a lost call leaves it standing.
    Strict,
    /// Each CPU looks once a second at least, as a guest's does. A lost call is only slow
    /// here, and the report has to tell.
    Guest,
    /// [`Self::Strict`], and the word of a stack does not say that a processor is on it. That
    /// alone does no harm, because the scheduler gives a thread to one CPU at a time. It
    /// takes away what stops a CPU when the scheduler is wrong ([`Slip::Twice`]).
    Unmarked,
}

/// A stack pointer for the thread on this stack. The word only has to be even
/// and not zero.
fn sp_of(stack: usize) -> u64 {
    0x4000 * (stack as u64 + 1)
}

impl Lab {
    fn new(
        cpus: usize,
        online: CpuSet,
        stacks: usize,
        seed: u64,
        kind: Kind,
        programs: Option<Play<Virtual>>,
    ) -> Self {
        let cpu = |cpu| LabCpu {
            processor: Processor::new(),
            mask: Mask(AtomicBool::new(true)),
            raised: AtomicBool::new(false),
            called: AtomicBool::new(false),
            deadline: AtomicU64::new(NEVER),
            waits: AtomicBool::new(online >> cpu & 1 == 0),
            orders: Post::new(),
            done: Post::new(),
        };
        let host = |_| Host {
            arrivals: Post::new(),
            saved: AtomicBool::new(true),
        };
        Self {
            cpus: (0..cpus).map(cpu).collect(),
            stacks: (0..stacks).map(|_| Saved::empty()).collect(),
            hosts: (0..stacks + cpus).map(host).collect(),
            clock: AtomicU64::new(1),
            rng: Mutex::new(DetRng::new((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))),
            kernel: OnceLock::new(),
            fault: Mutex::new(None),
            halted: AtomicBool::new(false),
            kind,
            programs,
        }
    }

    pub(crate) fn below(&self, limit: u64) -> u64 {
        let mut rng = self.rng.lock().unwrap_or_else(|error| error.into_inner());
        (rng.next_u64() >> 16) % limit
    }

    /// The CPU that this host thread acts for.
    pub(crate) fn this_cpu() -> usize {
        CPU.get().expect("only the host of a stack acts for a CPU")
    }

    pub(crate) fn is_on_cpu() -> bool {
        CPU.get().is_some()
    }

    fn cpu(&self) -> usize {
        Self::this_cpu()
    }

    /// Do something with interrupts masked, so it stays on this CPU. Those that wait come then.
    pub(crate) fn masked<R>(&self, run: impl FnOnce(usize) -> R) -> R {
        let mask = &self.here().mask;
        let masked = mask.save_and_mask();
        let done = run(self.cpu());
        mask.restore(masked);
        self.deliver();
        done
    }

    /// Some time goes by, less than this.
    pub(crate) fn pass(&self, limit_ns: u64) {
        self.clock
            .fetch_add(self.below(limit_ns), Ordering::Relaxed);
    }

    fn here(&self) -> &LabCpu {
        &self.cpus[self.cpu()]
    }

    fn kernel(&self) -> Arc<Kernel<Lab>> {
        let kernel = self.kernel.get().and_then(Weak::upgrade);
        kernel.expect("the run has the kernel")
    }

    fn blame(&self, fault: String) {
        let mut first = self.fault.lock().unwrap_or_else(|error| error.into_inner());
        first.get_or_insert(fault);
        self.halted.store(true, Ordering::Relaxed);
    }

    pub(crate) fn fail(&self, fault: String) -> ! {
        self.blame(fault);
        resume_unwind(Box::new(Halted));
    }

    /// The others can go on here.
    fn step(&self, spins: bool) {
        let here = self.here();
        here.orders.put(Order::Step { spins });
        match here.done.take() {
            Ok(()) => {}
            // The explorer has given up. It says itself why.
            Err(cpu::Stop::Disconnected) => self.halted.store(true, Ordering::Relaxed),
            Err(stop) => self.blame(format!("fos-lab stopped: {stop:?}")),
        }
        if self.halted.load(Ordering::Relaxed) {
            resume_unwind(Box::new(Halted));
        }
    }

    fn own_mask(&self) -> &Mask {
        // Before the run its own thread makes the threads, as the first CPU.
        &self.cpus[CPU.get().unwrap_or(0)].mask
    }

    /// Whether the time that this CPU has set is over.
    fn is_due(&self) -> bool {
        self.here().deadline.load(Ordering::Relaxed) <= self.clock.load(Ordering::Relaxed)
    }

    /// Whether an interrupt is raised here, or its time has come.
    pub(crate) fn is_raised(&self) -> bool {
        let here = self.here();
        here.raised.load(Ordering::Relaxed) || here.called.load(Ordering::Relaxed) || self.is_due()
    }

    /// Take the interrupts that are raised. Afterwards the thread can be on
    /// another CPU.
    fn deliver(&self) {
        while !self.here().mask.is_masked() && self.is_raised() {
            let here = self.here();
            let own = here.raised.load(Ordering::Relaxed) || self.is_due();
            // If both are raised, either can come first.
            let other = here.called.load(Ordering::Relaxed) && !(own && self.below(2) == 0);
            if other {
                here.called.store(false, Ordering::Relaxed);
            } else {
                here.raised.store(false, Ordering::Relaxed);
                if self.is_due() {
                    here.deadline.store(NEVER, Ordering::Relaxed);
                }
            }
            here.mask.save_and_mask();
            self.kernel().look(other);
            // It wants to look again at once, so it waits for what another CPU does. With programs
            // the scheduler's own steps are none, and that CPU would never come to do it.
            if self.programs.is_some() && self.is_due() {
                self.step(true);
            }
            self.here().mask.restore(false);
        }
    }

    /// Leave this stack and go to the other. The one who arrives there writes the
    /// old word, because this one may not touch it any more.
    fn hand_over(&self, next: Next, ends: bool) -> Result<(), SwitchError> {
        let (cpu, here) = (self.cpu(), self.here());
        let from = here.processor.thread();
        let masked = here.mask.is_masked();
        let switch = here.processor.leave(&self.stacks, next, ends, masked)?;
        if let (Kind::Unmarked, Next::Thread(stack)) = (self.kind, next) {
            self.stacks[stack].publish(switch.sp);
        }
        let left = from.map(|stack| (stack, switch.left_at(sp_of(stack))));
        if left.is_none() {
            // Nobody else ever goes to a boot stack.
            switch.leaves.publish(sp_of(self.stacks.len() + cpu));
        }
        let to = match next {
            Next::Thread(stack) => stack,
            Next::Home => self.stacks.len() + cpu,
        };
        if switch.sp != sp_of(to) {
            self.fail(format!("CPU {cpu} found {:#x} for stack {to}", switch.sp));
        }
        if !self.hosts[to].saved.swap(false, Ordering::Relaxed) {
            self.fail(format!("CPU {cpu} came to stack {to}, which is in use"));
        }
        let own = from.unwrap_or(self.stacks.len() + cpu);
        self.hosts[own].saved.store(true, Ordering::Relaxed);
        CPU.set(None);
        self.hosts[to]
            .arrivals
            .put(Arrival::Processor { cpu, left });
        Ok(())
    }

    /// Wait until a processor comes to this stack.
    fn arrive(&self, stack: usize) {
        match self.hosts[stack].arrivals.take() {
            Arrival::Halt => resume_unwind(Box::new(Halted)),
            Arrival::Processor { cpu, left } => {
                CPU.set(Some(cpu));
                self.step(false);
                if let Some((stack, word)) = left {
                    self.stacks[stack].word().store(word, Ordering::Release);
                }
                self.step(false);
            }
        }
    }

    /// The life of a stack's host.
    fn host(&self, kernel: &Kernel<Lab>, stack: usize) {
        let lived = catch_unwind(AssertUnwindSafe(|| {
            loop {
                self.arrive(stack);
                if stack >= self.stacks.len() {
                    // The boot stack of a CPU, which has just started.
                    kernel.take_part();
                    self.here().orders.put(Order::Over);
                    CPU.set(None);
                    self.hosts[stack].saved.store(true, Ordering::Relaxed);
                    continue;
                }
                kernel.arrived();
                self.here().mask.restore(false);
                kernel.main(stack);
                self.here().mask.save_and_mask();
                let next = kernel.ended(stack);
                if let Err(error) = self.hand_over(next, true) {
                    self.fail(format!("stack {stack} ended, and then {error:?}"));
                }
            }
        }));
        if let Err(cause) = lived
            && !cause.is::<Halted>()
        {
            let text = cause.downcast_ref::<String>().cloned();
            let text = text.or_else(|| cause.downcast_ref::<&str>().map(|text| text.to_string()));
            self.blame(format!("stack {stack} panicked: {text:?}"));
        }
        if let Some(cpu) = CPU.take() {
            self.cpus[cpu].orders.put(Order::Over);
        }
    }

    /// The virtual CPU's own host thread.
    fn serve(&self, vcpu: &mut Cpu) -> Result<(), cpu::Stop> {
        let cpu = vcpu.id();
        let boot = self.stacks.len() + cpu;
        // The run calls each CPU that has started.
        let seat = &self.cpus[cpu].processor.seat;
        seat.wait();
        seat.call();
        self.hosts[boot].saved.store(false, Ordering::Relaxed);
        self.hosts[boot]
            .arrivals
            .put(Arrival::Processor { cpu, left: None });
        let mut stopped = Ok(());
        while let Order::Step { spins } = self.cpus[cpu].orders.take() {
            stopped = if spins {
                vcpu.spin_yield()
            } else {
                vcpu.yield_now()
            };
            self.cpus[cpu].done.put(stopped);
        }
        seat.leave();
        stopped
    }
}

impl YieldHook for Lab {
    fn yield_at(&self, point: &'static str) {
        // The runs without programs explore the scheduler's own steps. Here they would leave few
        // schedules in which something happens to an address space.
        let known = point.starts_with("sched_") || point == "threads_hold";
        if !(known && self.programs.is_some()) {
            self.step(matches!(point, "irq_spin_wait" | "vm_shootdown"));
        }
        self.deliver();
    }
}

/// The mask of the CPU that asks, wherever the thread has got this from. With the mask of one
/// certain CPU, a thread that has gone on elsewhere would change the interrupts of the first.
impl IrqMask for Lab {
    fn save_and_mask(&self) -> bool {
        self.own_mask().save_and_mask()
    }

    fn restore(&self, prev_masked: bool) {
        self.own_mask().restore(prev_masked);
    }

    fn is_masked(&self) -> bool {
        self.own_mask().is_masked()
    }
}

impl Platform for Lab {
    type Mask = Self;

    fn at(&self) -> At<'_, Self> {
        // Before the run its own thread makes the threads, as the first CPU.
        let cpu = CPU.get().unwrap_or(0);
        At {
            cpu,
            mask: self,
            hook: if CPU.get().is_some() {
                self
            } else {
                &fos_frame_sync::NoopYield
            },
        }
    }

    fn now_ns(&self) -> u64 {
        // The scheduler's own runs want many slices. A program needs one that is long enough for
        // others to change its space meanwhile.
        let part = if self.programs.is_some() { 64 } else { 4 };
        let step = 1 + self.below(DEFAULT_TIMESLICE_NS / part);
        let now = self.clock.fetch_add(step, Ordering::Relaxed) + step;
        // An interrupt comes wherever it may, and not only while a thread computes.
        if CPU.get().is_some() {
            self.deliver();
        }
        now
    }

    fn budget(&self) -> AllocBudget {
        if self.below(8) == 0 {
            AllocBudget::fail_on(1)
        } else {
            AllocBudget::unlimited()
        }
    }

    fn interrupt(&self, cpu: usize) {
        let to = &self.cpus[cpu];
        let own = cpu == self.at().cpu;
        let line = if own { &to.raised } else { &to.called };
        line.store(true, Ordering::Relaxed);
    }

    fn look_at(&self, deadline_ns: Option<u64>) {
        // The timer has raised its interrupt if its time was over. A local APIC keeps
        // that, whatever comes next, and another controller may not.
        if self.is_due() && self.below(2) == 0 {
            self.here().raised.store(true, Ordering::Relaxed);
        }
        let mut deadline = deadline_ns.unwrap_or(NEVER);
        if self.kind == Kind::Guest {
            deadline = deadline.min(self.clock.load(Ordering::Relaxed) + COMPARE_NS);
        }
        self.here().deadline.store(deadline, Ordering::Relaxed);
    }

    fn spawn(&self, n: usize) -> Result<(), SwitchError> {
        let stack = self.stacks.get(n).ok_or(SwitchError::NoThread)?;
        stack.claim()?;
        stack.publish(sp_of(n));
        Ok(())
    }

    fn switch_to(&self, next: Next) -> Result<(), SwitchError> {
        let stack = self.here().processor.thread();
        let stack = stack.unwrap_or(self.stacks.len() + self.cpu());
        self.hand_over(next, false)?;
        self.arrive(stack);
        self.kernel().arrived();
        Ok(())
    }

    fn wait(&self) {
        let here = self.here();
        here.waits.store(true, Ordering::Relaxed);
        while !self.is_raised() {
            // If all CPUs wait, nothing happens before the first of their times.
            let next = self.cpus.iter().map(|cpu| {
                let waits = cpu.waits.load(Ordering::Relaxed)
                    && !cpu.raised.load(Ordering::Relaxed)
                    && !cpu.called.load(Ordering::Relaxed);
                if waits {
                    cpu.deadline.load(Ordering::Relaxed)
                } else {
                    0
                }
            });
            let next = next.min().unwrap_or(NEVER);
            if next == NEVER {
                self.fail("every CPU waits, and no interrupt is on its way".into());
            }
            self.clock.fetch_max(next, Ordering::Relaxed);
            self.clock
                .fetch_add(DEFAULT_TIMESLICE_NS / 64, Ordering::Relaxed);
            self.step(true);
        }
        here.waits.store(false, Ordering::Relaxed);
        here.mask.restore(false);
        self.deliver();
        self.here().mask.save_and_mask();
    }

    fn hold(&self, pattern: u64) -> bool {
        // The host's stack and registers keep these, whatever happens in between.
        let turns = 1 + self.below(6) as u32;
        let mut held = [pattern, !pattern, pattern.rotate_left(17)];
        self.own_mask().restore(false);
        for _ in 0..turns {
            self.yield_at("threads_hold");
            held = held.map(|word| word.rotate_left(1));
        }
        self.own_mask().save_and_mask();
        held.map(|word| word.rotate_right(turns)) == [pattern, !pattern, pattern.rotate_left(17)]
    }

    fn keep(&self, _pattern: u64, between: &dyn Fn()) -> bool {
        // The host's stack keeps what a call keeps.
        between();
        true
    }

    fn stop(&self, why: Stop) -> ! {
        self.fail(format!("{why:?}"));
    }

    fn work(&self, kernel: &Kernel<Self>, me: usize) {
        if let Some(play) = &self.programs {
            play.act(kernel, me);
        }
    }
}

/// How a run on virtual CPUs ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// What the kernel itself reports, unless it stopped.
    pub report: Option<Report>,
    pub fault: Option<String>,
    /// How often the virtual CPUs changed over.
    pub turns: usize,
}

impl Outcome {
    pub fn passed(&self) -> bool {
        self.fault.is_none() && self.report.is_some_and(|report| report.passed())
    }
}

/// The kernel's threads on `cpus` virtual CPUs, of which those in `online` have
/// started. Two each are in one cluster. With one half of the seeds each cluster is a
/// node of its own.
pub fn run(
    seed: u64,
    cpus: usize,
    online: CpuSet,
    plan: Plan,
    kind: Kind,
) -> Result<Outcome, String> {
    explore(seed, cpus, online, plan, kind, None).map(|ran| ran.0)
}

/// Such a run, in which the workers go on with the programs. Those come back.
pub(crate) fn explore(
    seed: u64,
    cpus: usize,
    online: CpuSet,
    plan: Plan,
    kind: Kind,
    programs: Option<Play<Virtual>>,
) -> Result<(Outcome, Option<Play<Virtual>>), String> {
    let stacks = Kernel::<Lab>::stacks(cpus, &plan);
    let lab = Lab::new(cpus, online, stacks, seed, kind, programs);
    let apart = !(seed / 3).is_multiple_of(2);
    let places = topology(cpus, |cpu| {
        let cluster = cpu as u32 / 2;
        let node = if apart { cluster } else { 0 };
        Some(CpuPlace { cluster, node })
    });
    let places = places.ok_or("no memory")?;
    let mut budget = AllocBudget::unlimited();
    let kernel = Kernel::try_new(lab, &places, online, plan, &mut budget)
        .map(Arc::new)
        .map_err(|error| format!("{error:?}"))?;
    let lab = &kernel.platform;
    lab.kernel
        .set(Arc::downgrade(&kernel))
        .map_err(|_| "the lab has a kernel")?;
    if let Some(play) = &lab.programs {
        play.runner().meet(Arc::downgrade(&kernel))?;
    }
    kernel.prepare();
    // A CPU that waits for its turn makes no progress under PCT.
    let mode = if seed.is_multiple_of(2) {
        ScheduleMode::Uniform
    } else {
        ScheduleMode::pct(2, 1 << 13).map_err(|error| format!("PCT mode: {error:?}"))?
    };
    let explored = thread::scope(|scope| {
        for stack in 0..lab.hosts.len() {
            let kernel = &kernel;
            scope.spawn(move || lab.host(kernel, stack));
        }
        let explored = cpu::explore_with_mode(cpus, mode, seed, 1 << 20, |vcpu| {
            if online >> vcpu.id() & 1 == 0 {
                return Ok(());
            }
            lab.serve(vcpu)
        });
        lab.halted.store(true, Ordering::Relaxed);
        for host in &lab.hosts {
            host.arrivals.put(Arrival::Halt);
        }
        explored
    });
    let turns = explored.as_ref().map_or(0, |run| run.turns.len());
    let fault = lab.fault.lock().map_err(|error| error.to_string())?.clone();
    let left = (0..stacks).find(|&stack| {
        let word = lab.stacks[stack].word().load(Ordering::Relaxed);
        word != Saved::EMPTY && (stack >= cpus || online >> stack & 1 != 0)
    });
    let fault = fault
        .or_else(|| explored.err().map(|stop| format!("{stop:?}")))
        .or_else(|| left.map(|stack| format!("stack {stack} is still in use")))
        .or_else(|| (!kernel.is_over()).then(|| "threads are left".into()));
    let outcome = Outcome {
        report: fault.is_none().then(|| kernel.report()),
        fault,
        turns,
    };
    let kernel = Arc::into_inner(kernel).ok_or("somebody still has the kernel")?;
    Ok((outcome, kernel.platform.programs))
}
