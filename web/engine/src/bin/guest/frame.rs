//! What Frame does for the kernel on real hardware, done here by an interpreter: it holds each
//! program's memory and registers, runs the one in the window until it stops, and says why.
//!
//! The kernel decides everything else. It asks for each of these steps the same way it asks Frame
//! on a real machine, and this module refuses what Frame refuses.
use crate::cpu::{BLOCK, Cpu, EXEC, Memory, PAGE, READ, Trap, WRITE};
use crate::trace;
use fos_frame_api::trap::{
    Isa, LOADED_BLOCKS, LOADED_SPARES, LoadedContext, LoadedImage, LoadedStep, LoadedStop,
    LoadedWindow, Machine, PageAccess, linux_exit_status, linux_is_yield,
};
use std::time::Instant;

/// Where a program that names no address of its own would run. These are all linked at
/// [`LoadedWindow::FIXED`], where Linux programs usually are.
pub const WINDOW: LoadedWindow = LoadedWindow {
    base: 0x4020_0000,
    gateway: 0x4010_0000,
};
/// Instructions in one turn. The kernel sees the end of a turn as a timer tick.
const TURN: u64 = 2_000_000;
/// The page tables of the one window, which every program runs in when its turn comes.
const ROOT: u64 = 0x4300_0000;
const ORDER: &str = "reason=loaded_order";

struct Program {
    /// Counts the programs this machine has held, for the trace.
    id: u32,
    image: LoadedImage,
    memory: Memory,
    cpu: Cpu,
    child: bool,
    /// The call it stopped at and its arguments, until the kernel answers.
    call: Option<(u64, [u64; 6])>,
}

/// A thread that waits: registers of its own on the memory of the program `of`.
struct Thread {
    of: u32,
    cpu: Cpu,
    call: Option<(u64, [u64; 6])>,
}

pub struct Frame {
    live: Option<Program>,
    staged: Option<Memory>,
    /// The next program to start takes over from a waiting one.
    replaces: Option<(u32, bool)>,
    spares: [Option<Program>; LOADED_SPARES],
    /// The kernel numbers waiting threads and waiting programs together, so a slot holds one of them.
    threads: [Option<Thread>; LOADED_SPARES],
    programs: u32,
    began: Instant,
    /// How far sleeps have moved the clock on.
    skipped: u64,
    /// Only the intervals spent in the interpreter, across all images.
    user_ns: u64,
}

impl Frame {
    pub fn new() -> Self {
        Self {
            live: None,
            staged: None,
            replaces: None,
            spares: Default::default(),
            threads: Default::default(),
            programs: 0,
            began: Instant::now(),
            skipped: 0,
            user_ns: 0,
        }
    }

    fn live(&mut self) -> Result<&mut Program, &'static str> {
        self.live.as_mut().ok_or(ORDER)
    }

    fn is_free(&self, slot: usize) -> Result<(), &'static str> {
        let program = self.spares.get(slot).ok_or(ORDER)?;
        let free = program.is_none() && self.threads[slot].is_none();
        free.then_some(()).ok_or(ORDER)
    }

    fn end_threads(&mut self, of: u32) {
        for thread in &mut self.threads {
            thread.take_if(|thread| thread.of == of);
        }
    }

    pub fn step(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        let done = Ok(LoadedStop::MemoryOk(0));
        match step {
            LoadedStep::CpuClock => Ok(LoadedStop::CpuClock {
                now: self.began.elapsed().as_nanos() as u64 + self.skipped,
                user: self.user_ns,
            }),
            // One processor, and memory for the window of each program.
            LoadedStep::Machine(to) => {
                *to = Machine {
                    listed: 1,
                    online: 1,
                    runs: (LOADED_BLOCKS * (LOADED_SPARES + 1)) as u16,
                    ..Machine::default()
                };
                done
            }
            LoadedStep::Clock { until } => {
                let now = self.began.elapsed().as_nanos() as u64 + self.skipped;
                // Nothing runs while a program sleeps, so its sleep takes no time here.
                self.skipped += until.saturating_sub(now);
                Ok(LoadedStop::Time(now.max(until)))
            }
            LoadedStep::ReadUser { va, dst } => {
                let p = self.live()?;
                let Some(at) = p.image.user_slice_offset(WINDOW, va, dst.len(), false) else {
                    return Ok(LoadedStop::MemoryDenied);
                };
                p.memory.peek(at, dst);
                Ok(LoadedStop::MemoryOk(dst.len()))
            }
            LoadedStep::WriteUser { va, src } => {
                let p = self.live()?;
                let Some(at) = p.image.user_slice_offset(WINDOW, va, src.len(), true) else {
                    return Ok(LoadedStop::MemoryDenied);
                };
                p.memory.poke(at, src);
                Ok(LoadedStop::MemoryOk(src.len()))
            }
            LoadedStep::Stage { va, src } => {
                if self.live.is_some() {
                    return Err(ORDER);
                }
                let window = WINDOW.at(va);
                let at = window.offset(va, src.len()).ok_or("reason=loaded_layout")?;
                let memory = self.staged.get_or_insert_with(|| Memory::new(window.base));
                memory.poke(at, src);
                Ok(LoadedStop::MemoryOk(src.len()))
            }
            LoadedStep::Start(image) => {
                let mut memory = self.staged.take().ok_or(ORDER)?;
                let empty = vec![0; BLOCK];
                for (i, block) in memory.blocks.iter().enumerate() {
                    let bytes = block.as_deref().unwrap_or(&empty);
                    WINDOW
                        .accepts_block(image, i, bytes)
                        .map_err(|_| "reason=loaded_layout")?;
                }
                // A Linux program has no native gateway and is handed no capability.
                if !image.is_linux() || image.gateway != 0 || image.initial_handle != 0 {
                    return Err("reason=loaded_layout");
                }
                map(&mut memory, image);
                let (id, child) = self.replaces.take().unwrap_or_else(|| {
                    self.programs += 1;
                    (self.programs, false)
                });
                trace::start(id);
                self.live = Some(Program {
                    id,
                    image: *image,
                    memory,
                    cpu: Cpu {
                        pc: image.entry,
                        sp: image.sp,
                        ..Cpu::default()
                    },
                    child,
                    call: None,
                });
                self.run()
            }
            LoadedStep::AfterLinuxSyscall(value) => {
                let p = self.live()?;
                let call = p.call.take().ok_or(ORDER)?;
                trace::call(p.id, call, Some(value));
                p.cpu.x[0] = value;
                self.run()
            }
            LoadedStep::AfterTick => self.run(),
            LoadedStep::Context(to) => {
                *to = context(&self.live()?.cpu);
                done
            }
            LoadedStep::ResumeAt(at) => {
                let p = self.live()?;
                if let Some(call) = p.call.take() {
                    trace::call(p.id, call, None);
                }
                if at.pc % 4 != 0 || at.sp % 16 != 0 {
                    return Ok(LoadedStop::MemoryDenied);
                }
                resume(&mut p.cpu, at);
                self.run()
            }
            LoadedStep::Remap(image) => {
                let p = self.live()?;
                if !p.image.becomes(image) || !WINDOW.holds(image) {
                    return Ok(LoadedStop::MemoryDenied);
                }
                p.image = *image;
                map(&mut p.memory, image);
                done
            }
            LoadedStep::Release(blocks) => {
                let p = self.live()?;
                if blocks >> LOADED_BLOCKS != 0 || blocks & p.image.blocks(WINDOW) != 0 {
                    return Err(ORDER);
                }
                for (i, block) in p.memory.blocks.iter_mut().enumerate() {
                    if blocks & 1 << i != 0 {
                        *block = None;
                    }
                }
                done
            }
            LoadedStep::Fork { slot, stack } => {
                self.is_free(slot)?;
                self.programs += 1;
                let id = self.programs;
                let p = self.live.as_ref().ok_or(ORDER)?;
                let mut cpu = p.cpu.clone();
                if stack != 0 {
                    cpu.sp = stack;
                }
                trace::fork(p.id, id);
                self.spares[slot] = Some(Program {
                    id,
                    image: p.image,
                    memory: p.memory.clone(),
                    cpu,
                    child: true,
                    call: p.call,
                });
                done
            }
            LoadedStep::Thread { slot, stack, tls } => {
                self.is_free(slot)?;
                let p = self.live.as_ref().ok_or(ORDER)?;
                let room = stack
                    .checked_sub(16)
                    .and_then(|at| p.image.user_slice_offset(WINDOW, at, 16, true));
                if stack % 16 != 0 || room.is_none() {
                    return Ok(LoadedStop::MemoryDenied);
                }
                let mut cpu = p.cpu.clone();
                cpu.sp = stack;
                if let Some(address) = tls {
                    cpu.thread = address;
                }
                self.threads[slot] = Some(Thread {
                    of: p.id,
                    cpu,
                    call: p.call,
                });
                done
            }
            LoadedStep::SwitchThread { slot, ending } => {
                let p = self.live.as_mut().ok_or(ORDER)?;
                let waiting = self.threads.get_mut(slot).ok_or(ORDER)?;
                let mut other = waiting.take_if(|other| other.of == p.id).ok_or(ORDER)?;
                std::mem::swap(&mut p.cpu, &mut other.cpu);
                std::mem::swap(&mut p.call, &mut other.call);
                // The other thread may have changed the word and changed it back.
                p.cpu.exclusive = None;
                if !ending {
                    *waiting = Some(other);
                }
                done
            }
            LoadedStep::EndThreads => {
                let of = self.live()?.id;
                self.end_threads(of);
                done
            }
            LoadedStep::Share { slot } => {
                let p = self.live.as_ref().ok_or(ORDER)?;
                let lender = self
                    .spares
                    .get_mut(slot)
                    .and_then(Option::as_mut)
                    .ok_or(ORDER)?;
                if !lender.image.becomes(&p.image) {
                    return Err(ORDER);
                }
                lender.image = p.image;
                lender.memory = p.memory.clone();
                done
            }
            LoadedStep::Swap { slot } => {
                let spare = self.spares.get_mut(slot).ok_or(ORDER)?;
                if self.threads[slot].is_some() {
                    return Err(ORDER);
                }
                self.staged = None;
                std::mem::swap(&mut self.live, spare);
                if let Some(p) = &self.live {
                    trace::switch(p.id);
                }
                done
            }
            LoadedStep::Replace { slot } => {
                if self.live.is_some() || self.staged.is_none() {
                    return Err(ORDER);
                }
                let old = self
                    .spares
                    .get_mut(slot)
                    .and_then(Option::take)
                    .ok_or(ORDER)?;
                self.end_threads(old.id);
                self.replaces = Some((old.id, old.child));
                done
            }
            LoadedStep::Discard { slot } => {
                let old = self
                    .spares
                    .get_mut(slot)
                    .and_then(Option::take)
                    .ok_or(ORDER)?;
                self.end_threads(old.id);
                trace::gone(old.id);
                done
            }
            LoadedStep::Reap => {
                let old = self.live.take().filter(|p| p.child).ok_or(ORDER)?;
                self.end_threads(old.id);
                trace::gone(old.id);
                Ok(LoadedStop::Retired)
            }
            LoadedStep::Retire | LoadedStep::Kill => {
                if self.spares.iter().any(Option::is_some)
                    || self.threads.iter().any(Option::is_some)
                {
                    return Err(ORDER);
                }
                if let Some(old) = self.live.take() {
                    trace::gone(old.id);
                }
                Ok(LoadedStop::Retired)
            }
            // There is no room for a copy of an image, so the kernel reads its file again.
            LoadedStep::Keep | LoadedStep::Kept => Ok(LoadedStop::MemoryDenied),
            // Those of native programs, and of x86.
            LoadedStep::AfterYield
            | LoadedStep::AfterCall(..)
            | LoadedStep::SetThreadPointer(_)
            | LoadedStep::SetGsBase(_) => Err(ORDER),
        }
    }

    /// Runs the live program until it stops.
    fn run(&mut self) -> Result<LoadedStop, &'static str> {
        let p = self.live.as_mut().ok_or(ORDER)?;
        let before = p.cpu.count;
        let start = Instant::now();
        let trap = p.cpu.run(&mut p.memory, TURN);
        self.user_ns = self
            .user_ns
            .saturating_add(start.elapsed().as_nanos() as u64);
        trace::ran(p.cpu.count - before);
        let pc = p.cpu.pc;
        Ok(match trap {
            None => LoadedStop::Tick,
            Some(Trap::Call) => {
                let (nr, args) = (p.cpu.x[8], arguments(&p.cpu));
                let exit_status = linux_exit_status(Isa::Aarch64, nr, args[0]);
                if exit_status.is_some() {
                    trace::call(p.id, (nr, args), None);
                } else {
                    p.call = Some((nr, args));
                }
                LoadedStop::LinuxSyscall {
                    root: ROOT,
                    instruction: pc - 4,
                    nr,
                    args,
                    exit_status,
                    is_yield: linux_is_yield(Isa::Aarch64, nr),
                }
            }
            // The exception classes hardware reports: undefined, fetch abort, data abort.
            Some(Trap::Undefined) => {
                trace::fault(p.id, pc, &p.memory, None);
                LoadedStop::Refused {
                    pc,
                    syndrome: 1 << 25,
                }
            }
            Some(Trap::Memory(va)) => {
                trace::fault(p.id, pc, &p.memory, Some(va));
                let class = if va == pc { 0x20 } else { 0x24 };
                LoadedStop::Refused {
                    pc,
                    syndrome: class << 26 | 1 << 25 | 0xF,
                }
            }
        })
    }
}

fn arguments(cpu: &Cpu) -> [u64; 6] {
    std::array::from_fn(|i| cpu.x[i])
}

/// Gives each page the access the kernel's image names, and none to the rest.
fn map(memory: &mut Memory, image: &LoadedImage) {
    memory.access.fill(0);
    for span in image.all_spans() {
        let access = match span.access {
            PageAccess::Read => READ,
            PageAccess::ReadExecute => READ | EXEC,
            PageAccess::ReadWrite => READ | WRITE,
        };
        let first = (span.base - memory.base) as usize / PAGE;
        memory.access[first..first + span.pages].fill(access);
    }
    let blocks = image.blocks(WINDOW);
    for (i, block) in memory.blocks.iter_mut().enumerate() {
        if blocks & 1 << i != 0 {
            block.get_or_insert_with(|| vec![0; BLOCK]);
        }
    }
}

fn context(cpu: &Cpu) -> LoadedContext {
    let mut to = LoadedContext {
        pc: cpu.pc,
        sp: cpu.sp,
        flags: u64::from(cpu.flags) << 28,
        regs: cpu.x,
        ..LoadedContext::ZERO
    };
    for (to, v) in to.fp.as_chunks_mut().0.iter_mut().zip(cpu.v) {
        *to = v.to_le_bytes();
    }
    to.fp[512..516].copy_from_slice(&cpu.fpsr.to_le_bytes());
    to.fp[516..].copy_from_slice(&cpu.fpcr.to_le_bytes());
    to
}

fn resume(cpu: &mut Cpu, at: &LoadedContext) {
    cpu.pc = at.pc;
    cpu.sp = at.sp;
    cpu.flags = (at.flags >> 28) as u8 & 15;
    cpu.x = at.regs;
    let (vectors, _) = at.fp.as_chunks::<16>();
    for (v, from) in cpu.v.iter_mut().zip(vectors) {
        *v = u128::from_le_bytes(*from);
    }
    let word = |i: usize| u32::from_le_bytes([at.fp[i], at.fp[i + 1], at.fp[i + 2], at.fp[i + 3]]);
    cpu.fpsr = word(512);
    cpu.fpcr = word(516);
}
