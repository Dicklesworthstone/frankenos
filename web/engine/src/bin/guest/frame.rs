//! The computer that the kernel's loader runs programs on. Its processor is an interpreter: it runs
//! the live program behind the page tables of its address space until it stops, and says why, as the
//! hardware does.
//!
//! The kernel decides everything else. Its own loader and address spaces are under it here
//! ([`fos_boot::processes`]), the same as on a real machine.
use crate::cpu::{Cpu, Trap};
use crate::memory::{Memory, PAGE, Port, Ram};
use crate::trace;
use fos_boot::processes::{Entry, Processes, Ran, Runner};
use fos_frame_aarch64::vectors::{
    EC_DATA_ABORT_LOWER_EL, EC_INSTRUCTION_ABORT_LOWER_EL, LoadedArm, SVC_SYNDROME, TICK_SYNDROME,
    ThreadState, UserTrap,
};
use fos_frame_api::space::{Access, Space, Spaces};
use fos_frame_api::trap::{
    LOADED_SPARES, LoadedImage, LoadedStep, LoadedStop, LoadedWindow, Machine, TICK_NS,
};
use fos_frame_sync::{AllocBudget, AtomicIrqMask, NoopYield, YieldHook};
use std::rc::Rc;
use std::time::Instant;

/// Where a program runs that names no address of its own. These are all linked at
/// [`LoadedWindow::FIXED`], where Linux programs usually are.
pub use fos_frame_aarch64::mmu::LOADED as WINDOW;

/// Instructions in a whole turn. The kernel sees the end of a turn as a timer tick.
const TURN: u64 = 2_000_000;
/// More address spaces than the loader has programs.
const SPACES: usize = 64;

struct Host {
    ram: Rc<Ram>,
    mask: AtomicIrqMask,
    began: Instant,
    /// How far sleeps have moved the clock on.
    skipped: u64,
    /// Instructions since the machine was switched on.
    ran: u64,
    /// The address that the last program came back for.
    fault: u64,
}

impl Runner for Host {
    type Isa = LoadedArm;
    type Hardware = Spaces<Port, Vec<Space>>;
    type Mask = AtomicIrqMask;
    const WINDOW: LoadedWindow = WINDOW;
    /// There is none, so a native program does not start here.
    const GATEWAY: u64 = 0;

    fn cpu(&self) -> usize {
        0
    }

    fn mask(&self) -> &AtomicIrqMask {
        &self.mask
    }

    fn hook(&self) -> &dyn YieldHook {
        &NoopYield
    }

    /// This processor signs no pointers, so nobody needs keys of its own.
    fn thread(&mut self) -> Result<ThreadState, &'static str> {
        Ok(ThreadState::FRESH)
    }

    fn enter(
        &mut self,
        hardware: &Self::Hardware,
        place: usize,
        (plan, regs, thread): Entry<'_, LoadedArm>,
        time: Option<u64>,
        is_open: &dyn Fn() -> bool,
    ) -> Option<Result<Ran<LoadedArm>, &'static str>> {
        hardware.stay(0, place, is_open, |root| {
            let mut memory = Memory::new(&self.ram, root).ok_or("reason=loaded_root")?;
            let mut cpu = Cpu {
                x: *regs,
                sp: plan.sp,
                pc: plan.pc,
                flags: (plan.flags >> 28) as u8 & 15,
                thread: thread.thread_pointer(),
                count: self.ran,
                ..Cpu::default()
            };
            let fp = thread.fp();
            for (v, from) in cpu.v.iter_mut().zip(fp.as_chunks().0) {
                *v = u128::from_le_bytes(*from);
            }
            let word = |i: usize| u32::from_le_bytes([fp[i], fp[i + 1], fp[i + 2], fp[i + 3]]);
            (cpu.fpsr, cpu.fpcr) = (word(512), word(516));

            // A program that comes back for a page still gets the rest of its turn.
            let fuel = time.map_or(u64::MAX, |ns| ns / (TICK_NS / TURN));
            let start = Instant::now();
            let trap = cpu.run(&mut memory, fuel.max(1));
            let ns = start.elapsed().as_nanos() as u64;
            trace::ran(cpu.count - self.ran);
            self.ran = cpu.count;

            let mut fp = fp;
            for (to, v) in fp.as_chunks_mut().0.iter_mut().zip(cpu.v) {
                *to = v.to_le_bytes();
            }
            fp[512..516].copy_from_slice(&cpu.fpsr.to_le_bytes());
            fp[516..].copy_from_slice(&cpu.fpcr.to_le_bytes());
            thread.set_fp(&fp);
            thread.set_thread_pointer(cpu.thread);
            let trap = report(&cpu, trap);
            self.fault = trap.far;
            Ok(Ran { trap, root, ns })
        })
    }

    fn now(&mut self) -> Result<u64, &'static str> {
        Ok(self.began.elapsed().as_nanos() as u64 + self.skipped)
    }

    fn machine(&self, _: &Self::Hardware) -> Machine {
        Machine {
            listed: 1,
            online: 1,
            pages: self.ram.total(),
            free: self.ram.free(),
            ..Machine::default()
        }
    }

    fn in_use(&self, hardware: &Self::Hardware) -> u64 {
        let census = hardware.census();
        u64::from(census.tables + census.memory + census.going)
    }
}

/// What an Arm processor leaves for the kernel when a program stops.
fn report(cpu: &Cpu, trap: Option<Trap>) -> UserTrap {
    /// Every instruction has 32 bits.
    const LONG: u64 = 1 << 25;
    const WRITE: u64 = 1 << 6;
    // At the last level of the tables.
    const TRANSLATION: u64 = 0b000111;
    const PERMISSION: u64 = 0b001111;
    let (syndrome, far) = match trap {
        None => (TICK_SYNDROME, 0),
        Some(Trap::Call) => (SVC_SYNDROME, 0),
        Some(Trap::Undefined) => (LONG, 0),
        Some(Trap::Memory { at, access, found }) => {
            let (class, how) = match access {
                Access::Read => (EC_DATA_ABORT_LOWER_EL, 0),
                Access::Write => (EC_DATA_ABORT_LOWER_EL, WRITE),
                Access::Execute => (EC_INSTRUCTION_ABORT_LOWER_EL, 0),
            };
            let status = if found { PERMISSION } else { TRANSLATION };
            (u64::from(class) << 26 | LONG | how | status, at)
        }
    };
    UserTrap {
        pc: cpu.pc,
        sp: cpu.sp,
        status: u64::from(cpu.flags) << 28,
        syndrome,
        far,
        value: cpu.x[0],
        mask: cpu.x[1],
        regs: cpu.x,
    }
}

/// A program as the trace tells of it. Its other threads have entries of their own with the same number.
#[derive(Clone, Copy)]
struct Program {
    /// Counts the programs this machine has held.
    id: u32,
    image: LoadedImage,
    /// The call it stopped at and its arguments, until the kernel answers.
    call: Option<(u64, [u64; 6])>,
}

pub struct Frame {
    programs: Processes<Host>,
    live: Option<Program>,
    spares: [Option<Program>; LOADED_SPARES],
    /// The next program to start takes over from this one.
    replaces: Option<u32>,
    count: u32,
}

impl Frame {
    pub fn new() -> Result<Self, &'static str> {
        let ram = Rc::new(Ram::new());
        let spaces = (0..SPACES).map(|_| Space::empty()).collect();
        let hardware = Spaces::new(Port(ram.clone()), spaces);
        let limit = u64::from(ram.total()) * PAGE;
        let host = Host {
            ram,
            mask: AtomicIrqMask::new(false),
            began: Instant::now(),
            skipped: 0,
            ran: 0,
            fault: 0,
        };
        let programs = Processes::try_new(host, hardware, limit, &mut AllocBudget::unlimited());
        Ok(Self {
            programs: programs.ok_or("reason=loaded_memory")?,
            live: None,
            spares: [None; LOADED_SPARES],
            replaces: None,
            count: 0,
        })
    }

    /// The pages that programs can still get. The root region has as many units of memory, and a
    /// program's region cannot have a higher limit than the root.
    pub fn free(&mut self) -> usize {
        self.programs.runner().ram.free() as usize
    }

    /// The loader answers the kernel. The trace says what it did.
    pub fn step(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        enum Pending {
            None,
            Clock { prev_skipped: u64 },
            Start(LoadedImage),
            Answered(Option<u64>),
            Fork(usize),
            Thread(usize),
            SwitchThread { slot: usize, ending: bool },
            EndThreads,
            Remap(LoadedImage),
            Swap(usize),
            Replace(usize),
            Discard(usize),
            Gone,
        }

        let pending = match &step {
            LoadedStep::Clock { until } => {
                // Nothing runs while a program sleeps, so its sleep takes no time here.
                let host = self.programs.runner();
                let prev_skipped = host.skipped;
                host.skipped = host
                    .skipped
                    .saturating_add(until.saturating_sub(host.now()?));
                Pending::Clock { prev_skipped }
            }
            LoadedStep::Start(image) => Pending::Start(**image),
            LoadedStep::AfterLinuxSyscall(value) => Pending::Answered(Some(*value)),
            LoadedStep::ResumeAt(_) => Pending::Answered(None),
            LoadedStep::Fork { slot, .. } => Pending::Fork(*slot),
            LoadedStep::Thread { slot, .. } => Pending::Thread(*slot),
            LoadedStep::SwitchThread { slot, ending } => Pending::SwitchThread {
                slot: *slot,
                ending: *ending,
            },
            LoadedStep::EndThreads => Pending::EndThreads,
            LoadedStep::Remap(image) => Pending::Remap(**image),
            LoadedStep::Swap { slot } => Pending::Swap(*slot),
            LoadedStep::Replace { slot } => Pending::Replace(*slot),
            LoadedStep::Discard { slot } => Pending::Discard(*slot),
            LoadedStep::Reap | LoadedStep::Retire | LoadedStep::Kill => Pending::Gone,
            _ => Pending::None,
        };
        let stop = match self.programs.step(step) {
            Ok(stop) => stop,
            Err(err) => {
                if let Pending::Clock { prev_skipped } = pending {
                    self.programs.runner().skipped = prev_skipped;
                }
                return Err(err);
            }
        };
        let (mut forks, mut threads, mut maps) = (None, None, None);
        match pending {
            Pending::None | Pending::Clock { .. } => {}
            Pending::Start(image) => {
                let id = self.replaces.take().unwrap_or_else(|| self.next());
                self.live = Some(Program {
                    id,
                    image,
                    call: None,
                });
                trace::start(id);
            }
            Pending::Answered(value) => self.answered(value),
            Pending::Fork(slot) => forks = Some(slot),
            Pending::Thread(slot) => threads = Some(slot),
            Pending::SwitchThread { slot, ending } => {
                if let (Some(old), Some(new)) = (self.live, self.take(slot)) {
                    self.live = Some(Program {
                        image: old.image,
                        ..new
                    });
                    self.spares[slot] = (!ending).then_some(old);
                }
            }
            Pending::EndThreads => self.forget(self.live),
            Pending::Remap(image) => maps = Some(image),
            Pending::Swap(slot) => {
                if let Some(spare) = self.spares.get_mut(slot) {
                    std::mem::swap(&mut self.live, spare);
                }
                if let Some(p) = &self.live {
                    trace::switch(p.id);
                }
            }
            Pending::Replace(slot) => {
                let old = self.take(slot);
                self.forget(old);
                self.replaces = old.map(|p| p.id);
            }
            Pending::Discard(slot) => {
                let old = self.take(slot);
                self.gone(old);
            }
            Pending::Gone => {
                let old = self.live.take();
                self.gone(old);
            }
        }
        match stop {
            LoadedStop::MemoryOk(_) => {
                if let (Some(slot), Some(p)) = (forks, self.live) {
                    let id = self.next();
                    trace::fork(p.id, id);
                    if let Some(spare) = self.spares.get_mut(slot) {
                        *spare = Some(Program { id, ..p });
                    }
                }
                if let (Some(slot), Some(p)) = (threads, self.live)
                    && let Some(spare) = self.spares.get_mut(slot)
                {
                    *spare = Some(Program { call: None, ..p });
                }
                if let (Some(image), Some(p)) = (maps, &mut self.live) {
                    p.image = image;
                }
            }
            LoadedStop::LinuxSyscall {
                nr,
                args,
                exit_status,
                ..
            } => {
                if let Some(p) = &mut self.live {
                    p.call = Some((nr, args));
                }
                if exit_status.is_some() {
                    self.answered(None);
                }
            }
            LoadedStop::Refused { pc, syndrome } => {
                // An exception of class 0 is an instruction that the processor does not know.
                let at = (syndrome >> 26 != 0).then_some(self.programs.runner().fault);
                if let Some(p) = &self.live {
                    trace::fault(p.id, pc, &p.image, at);
                }
            }
            _ => {}
        }
        Ok(stop)
    }

    fn next(&mut self) -> u32 {
        self.count += 1;
        self.count
    }

    fn take(&mut self, slot: usize) -> Option<Program> {
        self.spares.get_mut(slot).and_then(Option::take)
    }

    /// The other threads of this program are no more.
    fn forget(&mut self, program: Option<Program>) {
        for spare in &mut self.spares {
            if spare.is_some_and(|thread| program.is_some_and(|p| p.id == thread.id)) {
                *spare = None;
            }
        }
    }

    /// Neither is the program.
    fn gone(&mut self, program: Option<Program>) {
        self.forget(program);
        if let Some(p) = program {
            trace::gone(p.id);
        }
    }

    fn answered(&mut self, value: Option<u64>) {
        if let Some(p) = &mut self.live
            && let Some(call) = p.call.take()
        {
            trace::call(p.id, call, value);
        }
    }
}
