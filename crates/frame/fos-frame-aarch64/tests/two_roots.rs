//! `fos-gmu0o.3.3`, `docs/spec/trap-and-user.md`, lab scenario 7: the way into a program
//! and out of it on aarch64, one instruction at a time. The text of `src/hw/entry.rs` and
//! of the stubs in `src/hw.rs` itself runs here, on a processor that knows what each root
//! maps and stops at the first access that its root does not have, or that comes between
//! a change of the root and its ISB. A program and each function that is called leave
//! values of their own in every register that is theirs to change.
#![forbid(unsafe_code)]

use fos_frame_aarch64::entry::{self, BASE, Behind, EntryFrames, EntryShared, EntryTables};
use fos_frame_aarch64::mmu::{KERNEL_SPACE, MmuError, PROGRAM_SPACE, translation_base};
use fos_frame_aarch64::vectors::{BROKEN_RETURNS, REFUSED_RETURN, TICK_SYNDROME};
use std::collections::{BTreeMap, BTreeSet};
use std::mem::offset_of;

const KERNEL_ROOT: u64 = translation_base(0x4100_0000, KERNEL_SPACE);
const PROGRAM_ROOT: u64 = translation_base(0x4100_a000, PROGRAM_SPACE);
/// This processor. The words of the others are not its own.
const ME: usize = 1;

/// The kernel's memory, at its physical addresses.
const KERNEL: std::ops::Range<u64> = 0x4000_0000..0x8000_0000;
const LINKED: u64 = 0x4200_0000;
const EXCEPTIONS: u64 = 0x4300_0000;
const PROGRAMS: u64 = 0x4310_0000;
const SYNC_HANDLER: u64 = 0x4400_0000;
const IRQ_HANDLER: u64 = 0x4400_1000;
const UNHANDLED: u64 = 0x4400_2000;
/// Where `fos_el0_enter` was called from.
const CALLER: u64 = 0x4500_0000;
/// Where the kernel is when an exception of its own comes.
const SPOT: u64 = 0x4600_0000;
const STACK: u64 = 0x4700_8000;
const THREAD_STACK: u64 = 0x4710_8000;
/// The page below a thread's stack, which nothing maps.
const GUARD: std::ops::Range<u64> = 0x4710_3000..0x4710_4000;
const REGS: u64 = 0x4800_0000;
const THREAD: u64 = 0x4800_1000;

const PROGRAM_PC: u64 = 0x7f_8000_1000;
const PROGRAM_SP: u64 = 0x7f_8000_8000;

const NZCV: u64 = 0xF000_0000;
const PAN: u64 = 1 << 22;
const IL: u64 = 1 << 20;
const DAIF: u64 = 0x3C0;

/// The system registers that the code names, but for `SP_EL0`.
const SYSTEM: [&str; 8] = [
    "elr_el1",
    "spsr_el1",
    "esr_el1",
    "far_el1",
    "ttbr0_el1",
    "tpidr_el0",
    "fpcr",
    "fpsr",
];
const ELR: usize = 0;
const SPSR: usize = 1;
const ESR: usize = 2;
const FAR: usize = 3;
const TTBR0: usize = 4;
const TPIDR: usize = 5;
const FPCR: usize = 6;
const FPSR: usize = 7;

/// An exception, an interrupt and the two that nobody expects, in the vectors' order.
const SYNC: u64 = 0;
const IRQ: u64 = 1;
const FIQ: u64 = 2;
const SERROR: u64 = 3;

fn number(text: &str) -> Option<u64> {
    let text = text.trim().trim_start_matches('#');
    match text.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Whether a number, or the difference of two, is not zero.
fn holds(condition: &str) -> bool {
    let (left, right) = condition.split_once('-').unwrap_or((condition, "0"));
    number(left).expect(condition) != number(right).expect(condition)
}

/// What `.irp`, `.rept` and `.if` leave of the lines.
fn expand(lines: &[String], out: &mut Vec<String>) {
    let mut at = 0;
    while at < lines.len() {
        let line = &lines[at];
        let opens = |line: &str| {
            [".irp ", ".rept ", ".if "]
                .iter()
                .any(|open| line.starts_with(open))
        };
        if !opens(line) {
            out.push(line.clone());
            at += 1;
            continue;
        }
        let mut depth = 0;
        let end = (at..lines.len())
            .find(|&at| {
                depth += i32::from(opens(&lines[at]));
                depth -= i32::from([".endr", ".endif"].contains(&lines[at].as_str()));
                depth == 0
            })
            .unwrap_or_else(|| panic!("{line} without an end"));
        let body = &lines[at + 1..end];
        let (name, rest) = line.split_once(' ').expect("an argument");
        match name {
            ".irp" => {
                let (name, values) = rest.split_once(',').expect(".irp");
                for value in values.split(',') {
                    let with = |line: &String| line.replace(&format!("\\\\{name}"), value.trim());
                    expand(&body.iter().map(with).collect::<Vec<_>>(), out);
                }
            }
            ".rept" => (0..number(rest).expect(".rept")).for_each(|_| expand(body, out)),
            _ if holds(rest) => expand(body, out),
            _ => {}
        }
        at = end + 1;
    }
}

/// One block of assembly text, at the address where it runs. What `.balign` leaves free
/// is no instruction.
#[derive(Clone)]
struct Code {
    base: u64,
    ops: Vec<String>,
    labels: Vec<(String, u64)>,
}

const NOTHING: &str = "udf #0";

impl Code {
    /// The block after `start`, up to `end`.
    fn read(source: &str, [start, end]: [&str; 2], base: u64, operands: &[(&str, u64)]) -> Self {
        let body = source.split_once(start).expect(start).1;
        let body = body.split_once(end).expect(end).0;
        let mut lines = Vec::new();
        for line in body.lines().map(str::trim) {
            let text = line.strip_prefix('"').and_then(|line| line.split_once('"'));
            for part in text.into_iter().flat_map(|(text, _)| text.split(';')) {
                let mut part = part.trim().to_string();
                for (name, value) in operands {
                    part = part.replace(&format!("{{{name}}}"), &value.to_string());
                }
                assert!(!part.contains('{'), "{part}");
                lines.push(part);
            }
        }
        let mut out = Vec::new();
        expand(&lines, &mut out);
        let mut code = Self {
            base,
            ops: Vec::new(),
            labels: Vec::new(),
        };
        for line in out {
            let here = base + 4 * code.ops.len() as u64;
            if let Some(rest) = line.strip_prefix(".balign ") {
                let to = number(rest.split(',').next().unwrap_or(rest)).expect(".balign");
                while !(code.ops.len() as u64 * 4).is_multiple_of(to) {
                    code.ops.push(NOTHING.to_string());
                }
            } else if let Some(rest) = line.strip_prefix(".set ") {
                let (name, value) = rest.split_once(',').expect(".set");
                let value = code.value(value, here);
                code.labels.push((name.to_string(), value));
            } else if let Some(name) = line.strip_suffix(':') {
                code.labels.push((name.to_string(), here));
            } else if !line.starts_with('.') {
                code.ops.push(line);
            }
        }
        code
    }

    fn label(&self, name: &str) -> Option<u64> {
        let found = self.labels.iter().find(|(label, _)| label == name);
        found.map(|&(_, at)| at)
    }

    /// The value of a sum of products of numbers and labels, for the instruction at `pc`.
    fn value(&self, text: &str, pc: u64) -> u64 {
        let factor = |text: &str| {
            let text = text.trim();
            let next = || {
                let name = text
                    .strip_suffix('f')
                    .filter(|name| number(name).is_some())?;
                let mut after = self.labels.iter().filter(|&&(_, at)| at > pc);
                after.find(|(label, _)| label == name).map(|&(_, at)| at)
            };
            (number(text).or_else(|| self.label(text)).or_else(next))
                .unwrap_or_else(|| panic!("what is {text:?}"))
        };
        let product = |text: &str| text.split('*').map(factor).product::<u64>();
        text.split('+').map(product).sum()
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Cpu {
    x: [u64; 31],
    q: [[u64; 2]; 32],
    /// `SP_EL0` and `SP_EL1`, and which one the kernel uses.
    sp: [u64; 2],
    selected: usize,
    kernel: bool,
    masked: bool,
    /// The condition flags, PAN and IL, where `SPSR_EL1` has them.
    flags: u64,
    pc: u64,
    system: [u64; 8],
}

/// A different number each time.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed ^ (mixed >> 27)
    }

    fn cpu(&mut self) -> Cpu {
        Cpu {
            x: std::array::from_fn(|_| self.next()),
            q: std::array::from_fn(|_| [self.next(), self.next()]),
            sp: [THREAD_STACK, STACK],
            selected: 1,
            kernel: true,
            masked: true,
            flags: self.next() & NZCV | PAN,
            pc: SPOT,
            system: std::array::from_fn(|at| match at {
                TTBR0 => KERNEL_ROOT,
                _ => self.next(),
            }),
        }
    }
}

struct Machine<'a> {
    code: &'a [Code; 3],
    cpu: Cpu,
    memory: BTreeMap<u64, u64>,
    /// The root changed and no ISB came yet.
    pending: bool,
    noise: Noise,
    reached: BTreeSet<u64>,
    /// How often each of the two handlers was called.
    calls: [usize; 2],
}

type Outcome<T = ()> = Result<T, String>;

fn same<T: PartialEq + std::fmt::Debug>(what: &str, got: T, want: T) -> Outcome {
    if got == want {
        return Ok(());
    }
    Err(format!("{what}: {got:x?} for {want:x?}"))
}

/// Parts of `stp x0, x1, [sp, #-16]!`: the names, and what is in brackets or behind them.
fn arguments(text: &str) -> Vec<&str> {
    let mut depth = 0;
    let split = |c: char| {
        depth += i32::from(c == '[') - i32::from(c == ']');
        c == ',' && depth == 0
    };
    text.split(split).map(str::trim).collect()
}

impl<'a> Machine<'a> {
    fn new(code: &'a [Code; 3], seed: u64) -> Self {
        let mut noise = Noise(seed);
        let cpu = noise.cpu();
        let mut machine = Self {
            code,
            cpu,
            memory: BTreeMap::new(),
            pending: false,
            noise,
            reached: BTreeSet::new(),
            calls: [0; 2],
        };
        let shared = BASE + 4096;
        for (word, value) in [
            (offset_of!(EntryShared, kernel_root), KERNEL_ROOT),
            (
                offset_of!(EntryShared, sync),
                code[1].label("fos_aarch64_sync_spx").unwrap(),
            ),
            (
                offset_of!(EntryShared, irq),
                code[1].label("fos_aarch64_irq_spx").unwrap(),
            ),
            (
                offset_of!(EntryShared, program_sync),
                code[2].label("fos_el0_sync").unwrap(),
            ),
            (
                offset_of!(EntryShared, program_irq),
                code[2].label("fos_el0_irq").unwrap(),
            ),
            (offset_of!(EntryShared, unhandled), UNHANDLED),
        ] {
            machine.memory.insert(shared + word as u64, value);
        }
        // What callers have on their stacks, and what is behind the words that are read.
        for start in [STACK, THREAD_STACK, REGS + 31 * 8, THREAD + 32 + 512] {
            for word in 0..8 {
                let value = machine.noise.next();
                machine.memory.insert(start + word * 8, value);
            }
        }
        let words = EntryFrames::top(ME);
        machine.memory.insert(words, PROGRAM_ROOT);
        machine.memory.insert(words + Self::KERNEL_SP, 0x1D);
        machine
    }

    const KERNEL_SP: u64 =
        (offset_of!(EntryFrames, kernel_sp) - offset_of!(EntryFrames, program_root)) as u64;

    /// Whether this address can be used now, by the kernel.
    fn check(&self, address: u64, write: bool) -> Outcome {
        if !address.is_multiple_of(8) {
            return Err(format!("{address:#x} is not aligned"));
        }
        if address >> 63 == 1 {
            let page = address.wrapping_sub(BASE) / 4096;
            let own = (EntryFrames::top(ME) - BASE) / 4096;
            return match page {
                1 if !write => Ok(()),
                _ if page == own => Ok(()),
                _ => Err(format!("page {page} of the entry part")),
            };
        }
        self.kernels(address)
    }

    /// Whether the kernel's own memory is there.
    fn kernels(&self, address: u64) -> Outcome {
        if self.pending {
            return Err(format!("{address:#x} before the ISB"));
        }
        same(
            "the root for the kernel's memory",
            self.cpu.system[TTBR0],
            KERNEL_ROOT,
        )?;
        if !KERNEL.contains(&address) {
            return Err(format!("nothing is at {address:#x}"));
        }
        if GUARD.contains(&address) {
            return Err(format!("the guard is at {address:#x}"));
        }
        Ok(())
    }

    fn load(&self, address: u64) -> Outcome<u64> {
        self.check(address, false)?;
        let word = self.memory.get(&address);
        word.copied()
            .ok_or_else(|| format!("nobody wrote to {address:#x}"))
    }

    fn store(&mut self, address: u64, value: u64) -> Outcome {
        self.check(address, true)?;
        self.memory.insert(address, value);
        Ok(())
    }

    fn get(&self, name: &str) -> u64 {
        match name {
            "sp" => self.cpu.sp[self.cpu.selected],
            "xzr" => 0,
            _ => match name.strip_prefix('x') {
                Some(at) => self.cpu.x[at.parse::<usize>().expect(name)],
                None => number(name).unwrap_or_else(|| panic!("what is {name}")),
            },
        }
    }

    fn set(&mut self, name: &str, value: u64) {
        match name {
            "sp" => self.cpu.sp[self.cpu.selected] = value,
            _ => {
                let at = name.strip_prefix('x').expect(name);
                self.cpu.x[at.parse::<usize>().expect(name)] = value;
            }
        }
    }

    /// `LDR`, `LDP`, `STR` and `STP`.
    fn transfer(&mut self, name: &str, args: &[&str], code: &Code, pc: u64) -> Outcome {
        let load = name.starts_with("ld");
        let count = if name.ends_with('p') { 2 } else { 1 };
        let (registers, place) = args.split_at(count);
        let mut address = if let Some(inside) = place[0].strip_prefix('[') {
            let before = inside.ends_with("]!");
            let inside = inside.trim_end_matches('!').trim_end_matches(']');
            let (base, offset) = inside.split_once(',').unwrap_or((inside, "#0"));
            let from = self.get(base);
            if base == "sp" && !from.is_multiple_of(16) {
                return Err(format!("SP is {from:#x}"));
            }
            let signed = |text: &str| match text.trim().strip_prefix("#-") {
                Some(rest) => number(rest).expect(rest).wrapping_neg(),
                None => number(text).expect(text),
            };
            let at = from.wrapping_add(signed(offset));
            if before {
                self.set(base, at);
            } else if let Some(after) = place.get(1) {
                self.set(base, from.wrapping_add(signed(after)));
            }
            at
        } else {
            code.value(place[0], pc)
        };
        for register in registers {
            if let Some(at) = register.strip_prefix('q') {
                for half in 0..2 {
                    let at = (at.parse::<usize>().expect(register), half);
                    if load {
                        self.cpu.q[at.0][at.1] = self.load(address)?;
                    } else {
                        self.store(address, self.cpu.q[at.0][at.1])?;
                    }
                    address += 8;
                }
            } else {
                if load {
                    let value = self.load(address)?;
                    self.set(register, value);
                } else {
                    self.store(address, self.get(register))?;
                }
                address += 8;
            }
        }
        Ok(())
    }

    fn step(&mut self) -> Outcome {
        let pc = self.cpu.pc;
        let block = self.code.iter().find(|code| {
            let end = code.base + 4 * code.ops.len() as u64;
            (code.base..end).contains(&pc)
        });
        let code = block.ok_or_else(|| format!("no code at {pc:#x}"))?;
        if pc >> 63 == 0 {
            self.kernels(pc)?;
        }
        let op = code.ops[(pc - code.base) as usize / 4].as_str();
        self.reached.insert(pc);
        self.cpu.pc = pc + 4;
        let (name, rest) = op.split_once(' ').unwrap_or((op, ""));
        let args = arguments(rest);
        let system = |name: &str| SYSTEM.iter().position(|&register| register == name);
        match name {
            "nop" => {}
            "ldr" | "ldp" | "str" | "stp" => self.transfer(name, &args, code, pc)?,
            "mov" => self.set(args[0], self.get(args[1])),
            "movk" => {
                same("the shift of MOVK", args[2], "lsl #16")?;
                let kept = self.get(args[0]) & !0xFFFF_0000;
                self.set(args[0], kept | self.get(args[1]) << 16);
            }
            "add" => self.set(args[0], self.get(args[1]).wrapping_add(self.get(args[2]))),
            "sub" => self.set(args[0], self.get(args[1]).wrapping_sub(self.get(args[2]))),
            "and" => self.set(args[0], self.get(args[1]) & self.get(args[2])),
            "orr" => self.set(args[0], self.get(args[1]) | self.get(args[2])),
            "isb" => self.pending = false,
            "msr" if args[0] == "spsel" => self.cpu.selected = self.get(args[1]) as usize,
            "mrs" if args[1] == "spsel" => self.set(args[0], self.cpu.selected as u64),
            "msr" if args[0] == "daifset" => self.cpu.masked = true,
            "msr" | "mrs" => {
                let (register, other) = if name == "msr" {
                    (args[0], args[1])
                } else {
                    (args[1], args[0])
                };
                let place = if register == "sp_el0" {
                    same("the stack pointer in use", self.cpu.selected, 1)?;
                    &mut self.cpu.sp[0]
                } else {
                    let at = system(register).ok_or_else(|| format!("{op}?"))?;
                    if [ELR, SPSR].contains(&at) && !self.cpu.masked {
                        return Err(format!("an interrupt can come before {op}"));
                    }
                    &mut self.cpu.system[at]
                };
                if name == "mrs" {
                    let value = *place;
                    self.set(other, value);
                } else {
                    let value = match other {
                        "xzr" => 0,
                        _ => self.cpu.x[other[1..].parse::<usize>().expect(op)],
                    };
                    *place = value;
                    self.pending |= register == "ttbr0_el1";
                }
            }
            "tbz" | "tbnz" => {
                let set = self.get(args[0]) >> self.get(args[1]) & 1 == 1;
                if set == (name == "tbnz") {
                    self.cpu.pc = code.value(args[2], pc);
                }
            }
            "b" => self.cpu.pc = code.value(args[0], pc),
            "bl" => {
                self.cpu.x[30] = pc + 4;
                self.cpu.pc = code.value(args[0], pc);
            }
            "br" => self.cpu.pc = self.get(args[0]),
            "ret" => self.cpu.pc = self.cpu.x[30],
            "eret" => self.eret()?,
            _ => return Err(format!("{op} at {pc:#x}")),
        }
        Ok(())
    }

    fn status(&self) -> u64 {
        let mode = if self.cpu.kernel {
            4 | self.cpu.selected as u64
        } else {
            0
        };
        self.cpu.flags | mode | if self.cpu.masked { DAIF } else { 0 }
    }

    fn eret(&mut self) -> Outcome {
        if self.pending {
            return Err("ERET before the ISB".into());
        }
        let status = self.cpu.system[SPSR];
        self.cpu.pc = self.cpu.system[ELR];
        self.cpu.flags = status & (NZCV | PAN);
        self.cpu.masked = status & DAIF != 0;
        match status & 0x1F {
            0 => self.cpu.kernel = false,
            mode @ (4 | 5) => self.cpu.selected = mode as usize & 1,
            // The processor stays where it is, and the next instruction is refused.
            _ => {
                self.cpu.flags |= IL;
                self.exception(SYNC, 0x0E << 26);
            }
        }
        Ok(())
    }

    fn exception(&mut self, kind: u64, syndrome: u64) {
        let from = match (self.cpu.kernel, self.cpu.selected) {
            (true, from) => from as u64,
            (false, _) => 2,
        };
        self.vector(4 * from + kind, syndrome);
    }

    fn vector(&mut self, vector: u64, syndrome: u64) {
        self.cpu.system[SPSR] = self.status();
        self.cpu.system[ELR] = self.cpu.pc;
        if vector % 4 == SYNC {
            self.cpu.system[ESR] = syndrome;
            self.cpu.system[FAR] = self.noise.next();
        }
        (self.cpu.kernel, self.cpu.selected, self.cpu.masked) = (true, 1, true);
        self.cpu.flags = self.cpu.flags & NZCV | PAN;
        self.cpu.pc = entry::VECTORS + 128 * vector;
    }

    /// What a called function leaves in the registers that are not its caller's, and in
    /// those that the stubs keep all the same.
    fn return_from_call(&mut self, value: u64) {
        let new = self.noise.cpu();
        self.cpu.pc = self.cpu.x[30];
        self.cpu.x[..19].copy_from_slice(&new.x[..19]);
        self.cpu.x[30] = new.x[30];
        for (at, (old, new)) in self.cpu.q.iter_mut().zip(new.q).enumerate() {
            let kept = (8..16).contains(&at);
            *old = [if kept { old[0] } else { new[0] }, new[1]];
        }
        for at in [FPCR, FPSR, ESR, FAR] {
            self.cpu.system[at] = new.system[at];
        }
        self.cpu.x[0] = value;
    }

    /// Run the code until a program runs, or the kernel is somewhere else.
    fn run(&mut self) -> Outcome {
        for _ in 0..1000 {
            if !self.cpu.kernel {
                return Ok(());
            }
            match self.cpu.pc {
                CALLER | UNHANDLED => return self.kernels(self.get("sp")),
                pc if pc & !4 == SPOT => return Ok(()),
                SYNC_HANDLER => {
                    self.calls[0] += 1;
                    let [syndrome, from, far, stack] = [0, 1, 2, 3].map(|at| self.cpu.x[at]);
                    self.kernels(self.get("sp"))?;
                    same("the frame", stack, self.get("sp"))?;
                    same("the syndrome", syndrome, self.cpu.system[ESR])?;
                    same("the address", far, self.cpu.system[FAR])?;
                    // `return_refused`
                    let program = self.memory.get(&(stack + 704 + 144));
                    let refused = self.cpu.system[SPSR] & IL != 0 && program == Some(&from);
                    let mut to = from + 4;
                    if refused {
                        self.cpu.system[SPSR] = PAN | DAIF | 5;
                        to = self.code[2].label("fos_el0_refused").unwrap();
                    }
                    self.return_from_call(to);
                }
                IRQ_HANDLER => {
                    self.calls[1] += 1;
                    self.kernels(self.get("sp"))?;
                    self.return_from_call(0);
                    // Other interrupts came inside it, and can still come.
                    self.cpu.system[ELR] = self.noise.next();
                    self.cpu.system[SPSR] = self.noise.next();
                    self.cpu.masked = false;
                }
                _ => {
                    let (pc, selected) = (self.cpu.pc, self.cpu.selected);
                    self.step()
                        .map_err(|error| format!("{error}, at {pc:#x} on SP_EL{selected}"))?;
                }
            }
        }
        Err("it goes on and on".into())
    }

    /// All memory but the part of a stack that is free, and what `free` names.
    fn kept(&self, stack: u64, free: impl Fn(u64) -> bool) -> BTreeMap<u64, u64> {
        let below = stack - 1024..stack;
        let kept = |&(&at, _): &(&u64, &u64)| {
            !below.contains(&at)
                && !free(at)
                && at & !4095 != EntryFrames::top(ME) & !4095
        };
        self.memory
            .iter()
            .filter(kept)
            .map(|(&at, &word)| (at, word))
            .collect()
    }

    /// The words at `at`.
    fn words(&self, at: u64, count: u64) -> Vec<u64> {
        let word = |n| self.memory.get(&(at + 8 * n)).copied().unwrap_or(0);
        (0..count).map(word).collect()
    }

    /// Enter a program with `status`, from the boot stack or, with `SP_EL0` selected, from a
    /// thread. If the program runs, it changes all that it can, and then `kind` ends its turn.
    fn turn(&mut self, selected: usize, status: u64, kind: u64) -> Outcome {
        self.cpu.selected = selected;
        let stack = self.cpu.sp[selected];
        let mut program = self.noise.cpu();
        for (at, &value) in program.x.iter().enumerate() {
            self.memory.insert(REGS + 8 * at as u64, value);
        }
        let mut thread = vec![TPIDR, FPCR, FPSR]
            .into_iter()
            .map(|at| program.system[at])
            .collect::<Vec<_>>();
        thread.push(self.noise.next());
        thread.extend(program.q.as_flattened());
        for (at, &value) in thread.iter().enumerate() {
            self.memory.insert(THREAD + 8 * at as u64, value);
        }
        let mut before = self.cpu.clone();
        before.pc = self.code[2].label("fos_el0_enter").unwrap();
        for (at, value) in [
            (0, REGS),
            (1, PROGRAM_PC),
            (2, PROGRAM_SP),
            (3, THREAD),
            (4, status),
            (7, EntryFrames::top(ME)),
            (30, CALLER),
        ] {
            before.x[at] = value;
        }
        self.cpu = before.clone();
        // The frame is on the boot stack. A thread's own stack has only the way back.
        let frame = self.cpu.sp[1];
        let own = |at: u64| {
            (REGS..REGS + 31 * 8).contains(&at)
                || (THREAD..THREAD + 544).contains(&at)
                || (stack - 16..stack).contains(&at)
        };
        let memory = self.kept(frame, own);
        self.run()?;

        let mut syndrome = REFUSED_RETURN;
        let mut far = 0;
        (program.pc, program.sp[0]) = (PROGRAM_PC, PROGRAM_SP);
        let mut left = PAN | DAIF | 5;
        if !self.cpu.kernel {
            same("the program's root", self.cpu.system[TTBR0], PROGRAM_ROOT)?;
            same(
                "the program's place",
                [self.cpu.pc, self.cpu.sp[0]],
                [PROGRAM_PC, PROGRAM_SP],
            )?;
            same("the program's flags", self.status(), status)?;
            same("the program's registers", self.cpu.x, program.x)?;
            same("the program's vector registers", self.cpu.q, program.q)?;
            for at in [TPIDR, FPCR, FPSR] {
                same(SYSTEM[at], self.cpu.system[at], program.system[at])?;
            }
            same(
                "the stack for its exceptions",
                self.cpu.sp[1],
                EntryFrames::top(ME),
            )?;
            // It runs.
            program = self.noise.cpu();
            program.sp[0] = self.noise.next();
            program.pc = PROGRAM_PC + 64;
            program.flags &= NZCV;
            for at in [TPIDR, FPCR, FPSR] {
                self.cpu.system[at] = program.system[at];
            }
            (self.cpu.x, self.cpu.q) = (program.x, program.q);
            (self.cpu.pc, self.cpu.sp[0], self.cpu.flags) =
                (program.pc, program.sp[0], program.flags);
            left = self.status();
            syndrome = 0x15 << 26 | 1 << 25;
            self.exception(kind, syndrome);
            far = self.cpu.system[FAR];
            if kind == IRQ {
                (syndrome, far) = (TICK_SYNDROME, 0);
            }
            self.run()?;
        }
        if kind > IRQ {
            // What `fos_el0_enter` keeps is still there.
            return self.is_unhandled(frame - 160);
        }

        same("the end", self.cpu.pc, CALLER)?;
        same("the kernel's stack pointers", self.cpu.sp, before.sp)?;
        let mode = 4 | selected as u64;
        same("the kernel's status", self.status(), PAN | DAIF | mode)?;
        same(
            "the caller's registers",
            &self.cpu.x[18..30],
            &before.x[18..30],
        )?;
        for at in [TTBR0, TPIDR, FPCR] {
            same(SYSTEM[at], self.cpu.system[at], before.system[at])?;
        }
        let trap = [0, 1, 2, 3, 4, 5, 8].map(|at| self.cpu.x[at]);
        let (value, mask) = (program.x[0], program.x[1]);
        let want = [value, program.pc, program.sp[0], left, syndrome, far, mask];
        same("the trap", trap, want)?;
        same(
            "the registers that it left",
            self.words(REGS, 31),
            program.x.to_vec(),
        )?;
        let unused = thread[3];
        let mut thread = vec![TPIDR, FPCR, FPSR]
            .into_iter()
            .map(|at| program.system[at])
            .collect::<Vec<_>>();
        thread.push(unused);
        thread.extend(program.q.as_flattened());
        same("its other registers", self.words(THREAD, 68), thread)?;
        same("the kernel's memory", self.kept(frame, own), memory)
    }

    /// A thread with `room` left on its stack enters a program. With less than it needs it
    /// comes to the guard, and that has to be while it is on `SP_EL0`, with nothing on the
    /// boot stack, where the fault is told.
    fn full(&mut self, room: u64) -> Outcome {
        self.cpu.sp[0] = GUARD.end + room;
        match self.turn(0, 0, SYNC) {
            Err(error) if error.contains("the guard") => {
                same("the stack for the fault", self.cpu.selected, 0)?;
                same("the place for it", self.cpu.sp[1], STACK)
            }
            other => other,
        }
    }

    fn is_unhandled(&self, stack: u64) -> Outcome {
        same("the end", self.cpu.pc, UNHANDLED)?;
        same("the stack", self.get("sp"), stack)
    }

    /// An exception of the kernel's own, while it uses `SP_EL0` or `SP_EL1`.
    fn own(&mut self, selected: usize, kind: u64) -> Outcome {
        self.cpu.selected = selected;
        self.cpu.masked = false;
        let mut before = self.cpu.clone();
        let stack = if kind == IRQ {
            before.sp[selected]
        } else {
            STACK
        };
        let memory = self.kept(stack, |_| false);
        self.exception(kind, 0x3C << 26);
        self.run()?;
        if kind > IRQ {
            return self.is_unhandled(STACK);
        }
        same("the calls", self.calls, [1 - kind as usize, kind as usize])?;
        before.pc += if kind == SYNC { 4 } else { 0 };
        for at in [ELR, SPSR, ESR, FAR] {
            before.system[at] = self.cpu.system[at];
        }
        same("the kernel's state", &self.cpu, &before)?;
        same("the kernel's memory", self.kept(stack, |_| false), memory)
    }

    /// Something that nobody expects in the entry part itself, with either root, or from
    /// a program of the other kind (AArch32).
    fn unhandled(&mut self, vector: u64, root: u64) -> Outcome {
        self.cpu.system[TTBR0] = root;
        self.cpu.sp[1] = EntryFrames::top(ME) - 16;
        self.memory
            .insert(EntryFrames::top(ME) + Self::KERNEL_SP, STACK);
        self.vector(vector, 0);
        self.run()?;
        self.is_unhandled(STACK)
    }
}

/// What the blocks are to be told.
type Operands = Vec<(&'static str, u64)>;

fn operands() -> Operands {
    vec![
        ("shared", 4096),
        ("kernel_root", offset_of!(EntryShared, kernel_root) as u64),
        ("sync", offset_of!(EntryShared, sync) as u64),
        ("irq", offset_of!(EntryShared, irq) as u64),
        ("program", offset_of!(EntryShared, program_sync) as u64),
        ("unhandled", offset_of!(EntryShared, unhandled) as u64),
        ("sync_handler", SYNC_HANDLER),
        ("irq_handler", IRQ_HANDLER),
        ("tick", TICK_SYNDROME),
        ("refused", REFUSED_RETURN),
    ]
}

/// The source files, `src/hw/entry.rs` and `src/hw.rs`.
const SOURCES: [&str; 2] = [
    include_str!("../src/hw/entry.rs"),
    include_str!("../src/hw.rs"),
];

fn blocks([part, kernel]: [&str; 2], operands: &Operands) -> [Code; 3] {
    let with = |value: usize| {
        let mut operands = operands.clone();
        operands.push(("kernel_sp", value as u64));
        operands
    };
    let of_page = with(offset_of!(EntryFrames, kernel_sp));
    let of_words = with(Machine::KERNEL_SP as usize);
    let end = "\n    );";
    let exceptions = kernel.split_once("mod asm_stubs {").expect("the stubs").1;
    let programs = kernel.split_once("mod user_stubs {").expect("the stubs").1;
    let start = "global_asm!(";
    [
        Code::read(part, [start, end], BASE, &of_page),
        Code::read(exceptions, [start, end], EXCEPTIONS, &of_page),
        Code::read(programs, [start, "\".balign 4096\""], PROGRAMS, &of_words),
    ]
}

/// Every way through the code. The answer says which instructions ran.
fn all_ways(code: &[Code; 3]) -> Outcome<BTreeSet<u64>> {
    let mut reached = BTreeSet::new();
    let mut seed = 0;
    let mut way = |name: &str, go: &dyn Fn(&mut Machine<'_>) -> Outcome| {
        seed += 1;
        let mut machine = Machine::new(code, seed);
        go(&mut machine).map_err(|error| format!("{name}: {error}"))?;
        reached.append(&mut machine.reached);
        Ok::<(), String>(())
    };
    for kind in [SYNC, IRQ, FIQ, SERROR] {
        for selected in 0..2 {
            let name = format!("a program from SP_EL{selected} and {kind}");
            way(&name, &|machine| machine.turn(selected, NZCV, kind))?;
            let name = format!("the kernel on SP_EL{selected} and {kind}");
            way(&name, &|machine| machine.own(selected, kind))?;
        }
        let name = format!("AArch32 and {kind}");
        way(&name, &|machine| machine.unhandled(12 + kind, PROGRAM_ROOT))?;
    }
    for status in BROKEN_RETURNS {
        for selected in 0..2 {
            let name = format!("a refused return with {status:#x} on SP_EL{selected}");
            way(&name, &|machine| machine.turn(selected, status, SYNC))?;
        }
    }
    for root in [KERNEL_ROOT, PROGRAM_ROOT] {
        way(&format!("the entry part with {root:#x}"), &|machine| {
            machine.unhandled(4 + SERROR, root)
        })?;
    }
    // Up to more than the way in and out needs, and on both sides of a page.
    for room in (0..256).step_by(16).chain([4080, 4096, 8192]) {
        way(&format!("a thread with {room} bytes"), &|machine| {
            machine.full(room)
        })?;
    }
    // Turns, one after the other, and then the interrupt that ended the second one.
    for selected in 0..2 {
        way("two turns", &|machine| {
            machine.turn(selected, 0, SYNC)?;
            machine.turn(selected, 0, IRQ)?;
            machine.cpu.pc = SPOT;
            machine.own(selected, IRQ)
        })?;
    }
    Ok(reached)
}

#[test]
fn fos_gmu0o_3_3_a_program_and_the_kernel_get_back_all_that_was_theirs() {
    let code = blocks(SOURCES, &operands());
    let label = |name: &str| code[0].label(name).unwrap();
    assert_eq!(label("fos_aarch64_entry_text"), entry::VECTORS);
    assert_eq!(label("fos_aarch64_entry_leave"), entry::LEAVE);
    assert_eq!(label("fos_aarch64_entry_text_end"), BASE + 4096);
    assert_eq!(code[0].ops.len(), 1024);
    let reached = all_ways(&code).unwrap_or_else(|error| panic!("{error}"));
    let mut count = 0;
    for block in &code {
        for (at, op) in block
            .ops
            .iter()
            .enumerate()
            .filter(|(_, op)| *op != NOTHING)
        {
            count += 1;
            let at = block.base + 4 * at as u64;
            assert!(reached.contains(&at), "nothing came to {op} at {at:#x}");
        }
    }
    println!("Simulated: {count} instructions, each of them ran");
}

/// No instruction can go without somebody losing something.
#[test]
fn fos_gmu0o_3_3_the_model_misses_each_instruction_that_is_left_out() {
    let code = blocks(SOURCES, &operands());
    all_ways(&code).unwrap();
    let mut unnoticed = Vec::new();
    let mut count = 0;
    for block in 0..code.len() {
        for at in 0..code[block].ops.len() {
            let op = &code[block].ops[at];
            if op == NOTHING {
                continue;
            }
            count += 1;
            let mut without = code.clone();
            without[block].ops[at] = "nop".into();
            if all_ways(&without).is_ok() {
                unnoticed.push(format!("{op} at {:#x}", code[block].base + 4 * at as u64));
            }
        }
    }
    println!("Simulated control: {count} instructions left out");
    assert_eq!(unnoticed, [""; 0], "of {count}");
}

#[test]
fn fos_gmu0o_3_3_the_model_finds_each_planted_mistake_of_the_entry_part() {
    let find = |name: &str, code: [Code; 3], words: &str| {
        let found = all_ways(&code).expect_err(name);
        println!("Simulated control: {name}: {found:.200}");
        assert!(found.contains(words), "{name}: {found}");
    };
    // In the entry part, or in the kernel's own stubs. The test above has all mistakes
    // that are an instruction less.
    for (source, name, old, new, words) in [
        (
            0,
            "the kernel's stack is used before the ISB",
            "\"str x1, [x0, #-8]\",\n        \"ldr x1, [sp]\",",
            "\"msr ttbr0_el1, x9\",\n        \"str x1, [x0, #-8]\",\n        \"ldr x1, [sp]\",",
            "before the ISB",
        ),
        (
            0,
            "X1 comes back twice",
            "\"ldr x1, [sp]\",\n        \"str x1, [x0, #-16]!\",",
            "\"ldr x1, [sp, #8]\",\n        \"str x1, [x0, #-16]!\",",
            "the trap",
        ),
        (
            1,
            "the program sees a register of the kernel",
            "\"stp x5, x6, [x1]\",",
            "\"stp x5, x1, [x1]\",",
            "the program's registers",
        ),
        (
            0,
            "the wrong word is the program's root",
            "\"ldr x0, [x0, #16]\",",
            "\"ldr x0, [x0, #24]\",",
            "the program's root",
        ),
        (
            1,
            "the kernel leaves by the linked address",
            "\"orr x1, xzr, #0xffffff8000000000\",",
            "\"orr x1, xzr, #0x42000000\",",
            "no code at",
        ),
    ] {
        assert_eq!(SOURCES[source].matches(old).count(), 1, "{name}");
        let changed = SOURCES[source].replacen(old, new, 1);
        let mut sources = SOURCES;
        sources[source] = &changed;
        find(name, blocks(sources, &operands()), words);
    }
    for (operand, value, name, words) in [
        (
            "program",
            offset_of!(EntryShared, program_irq),
            "an exception of a program goes where its interrupts do",
            "the trap",
        ),
        (
            "shared",
            0,
            "the words are looked for in the code",
            "page 0",
        ),
        (
            "kernel_root",
            offset_of!(EntryShared, sync),
            "another word is the kernel's root",
            "the root for",
        ),
    ] {
        let mut operands = operands();
        let place = operands.iter_mut().find(|(name, _)| *name == operand);
        place.expect(operand).1 = value as u64;
        find(name, blocks(SOURCES, &operands), words);
    }
}

/// What the processor reads in the tables for the upper half: each page, its frame, the
/// access bits `AP[2:1]`, and whether EL1 and EL0 may not execute it and it is only for
/// one address space.
type Page = (u64, u64, u64, [bool; 3]);

fn walk(tables: &EntryTables, at: u64, root: u64) -> Vec<Page> {
    const FRAME: u64 = 0x0000_FFFF_FFFF_F000;
    let table = |address: u64| {
        let all = [&tables.upper, &tables.middle, &tables.leaves];
        let found = (0..3).find(|&n| at + 4096 * n as u64 == address);
        &all[found.expect("a table of these")].entries
    };
    let mut pages = Vec::new();
    let next = |entry: u64| {
        assert_eq!(entry & !FRAME, 0b11, "a table without limits");
        table(entry & FRAME)
    };
    for (one, &upper) in table(root).iter().enumerate().filter(|(_, e)| **e & 1 != 0) {
        for (two, &middle) in next(upper).iter().enumerate().filter(|(_, e)| **e & 1 != 0) {
            for (three, &leaf) in next(middle)
                .iter()
                .enumerate()
                .filter(|(_, e)| **e & 1 != 0)
            {
                // A page of normal memory, inner shareable, with its access flag.
                assert_eq!(leaf & 0x71F, 0b111_0000_0111, "{leaf:#x}");
                let index = (one << 30 | two << 21 | three << 12) as u64;
                let bit = |n: u32| leaf >> n & 1 == 1;
                pages.push((
                    BASE + index,
                    leaf & FRAME,
                    leaf >> 6 & 3,
                    [53, 54, 11].map(bit),
                ));
            }
        }
    }
    pages
}

#[test]
fn fos_gmu0o_3_3_the_tables_map_the_entry_part_and_nothing_else() {
    const TABLES: u64 = 0x5000_0000;
    const SHARED: u64 = 0x4900_0000;
    const FRAMES: u64 = 0x4a00_0000;
    let frames = |cpu: usize| (cpu < 3).then_some(FRAMES + 4096 * cpu as u64);
    let behind = Behind {
        text: LINKED,
        shared: SHARED,
        frames: &frames,
    };
    let mut tables = Box::new(EntryTables::EMPTY);
    tables.build(TABLES, &behind).unwrap();
    assert!(tables.maps(TABLES, &behind));

    // Read-only code that only EL1 executes, read-only words, and a stack for each
    // processor with nothing before it and nothing behind it.
    let (read, write) = (0b10, 0b00);
    let mut want = vec![
        (BASE, LINKED, read, [false, true, false]),
        (BASE + 4096, SHARED, read, [true, true, false]),
    ];
    for cpu in 0..3 {
        let page = EntryFrames::top(cpu) - EntryFrames::TOP;
        want.push((page, frames(cpu).unwrap(), write, [true, true, false]));
    }
    assert_eq!(walk(&tables, TABLES, EntryTables::root(TABLES)), want);
    for pair in want[1..].windows(2) {
        assert_eq!(pair[1].0 - pair[0].0, 8192);
    }
    assert!(EntryFrames::top(entry::CPUS - 1) < BASE + (1 << 21));

    // Any other word anywhere is a difference.
    for at in 0..3 * 512 {
        for bit in [0, 7, 11, 12, 53, 54] {
            let all = [&mut tables.upper, &mut tables.middle, &mut tables.leaves];
            all.into_iter().nth(at / 512).unwrap().entries[at % 512] ^= 1 << bit;
            assert!(!tables.maps(TABLES, &behind), "{at} {bit}");
            let all = [&mut tables.upper, &mut tables.middle, &mut tables.leaves];
            all.into_iter().nth(at / 512).unwrap().entries[at % 512] ^= 1 << bit;
        }
    }
    assert!(tables.maps(TABLES, &behind) && !tables.maps(TABLES + 4096, &behind));
    let odd = Behind {
        text: LINKED + 8,
        ..behind
    };
    assert_eq!(tables.build(TABLES, &odd), Err(MmuError::MisalignedAddress));
    let refused = tables.build(TABLES + 8, &behind);
    assert_eq!(refused, Err(MmuError::MisalignedAddress));
}
