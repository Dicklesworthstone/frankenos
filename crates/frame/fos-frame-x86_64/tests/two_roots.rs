//! `fos-gmu0o.3.3`, `docs/spec/trap-and-user.md`, lab scenario 7: the way into a program
//! and out of it on x86_64, one instruction at a time. The text of `src/hw/entry.rs`
//! and of the kernel's stubs behind it runs here, on a processor that knows what each root maps and stops at the first
//! access that its root does not have. An NMI comes before every instruction, and inside
//! each NMI another one, and each has to give back the whole state that it found.
#![forbid(unsafe_code)]

use fos_frame_api::trap::CodeRange;
use fos_frame_x86_64::entry::{
    self, BASE, Behind, CPUS, EntryFrames, EntryShared, EntryTables, PART_BYTES, PART_PAGES,
    PartPage,
};
use fos_frame_x86_64::nmi::{EntryLabels, NmiFrame, NmiPlace, NmiWindows};
use fos_frame_x86_64::paging::PagingError;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::mem::offset_of;

/// The two blocks of the entry part, then the other stubs that it leads to.
fn source() -> String {
    let stubs = include_str!("../src/hw.rs").split("global_asm!(").nth(1);
    [include_str!("../src/hw/entry.rs"), stubs.expect("block")].join("global_asm!(")
}

const NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const SHORT: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RBX: usize = 3;
const RSP: usize = 4;
const RBP: usize = 5;
const RSI: usize = 6;
const RDI: usize = 7;
const R11: usize = 11;
/// What a call may change.
const SCRATCH: [usize; 9] = [RAX, RCX, RDX, RSI, RDI, 8, 9, 10, R11];

const KERNEL_ROOT: u64 = 0x11_0000;
const PROGRAM_ROOT: u64 = 0x22_0000;
/// This processor. The words of the others are not its own.
const ME: usize = 1;

/// The kernel's memory, at its physical addresses.
const LINKED: u64 = 0x1000_0000;
const KERNEL_CODE: u64 = 0x1100_0000;
/// Above 4 GiB, so that both halves of its address count.
const BLOCK: u64 = 0x21_0000_0000;
const PLAN: u64 = 0x1300_0000;
const KERNEL_STACK: u64 = 0x1400_0000;
/// The handler of NMIs is at this address and 2. A stub without a text is at this address
/// and its vector.
const STUBS: u64 = 0x1500_0000;
/// What the stubs with a text call.
const HANDLERS: u64 = STUBS + 256;
/// CR2.
const FAULT_AT: u64 = 0xC2C2_0000;
/// Where `fos_x86_user_enter` was called from.
const CALLER: u64 = 0x1600_0000;
/// Where the kernel is when an exception of its own comes.
const SPOT: u64 = 0x1700_0000;
const KERNEL: std::ops::Range<u64> = LINKED..0x40_0000_0000;

const PROGRAM_PC: u64 = 0x7F80_0000_1000;
const PROGRAM_SP: u64 = 0x7F80_0000_8008;
const PROGRAM_FLAGS: u64 = 0x202 | DF | AC | ZF;
/// Those of the kernel when an exception of its own comes. A handler may not have them.
const SPOT_FLAGS: u64 = 0x2 | DF | AC;
const PROGRAM_GS: u64 = 0xB0B0;
const USER_CS: u64 = 0x23;
const USER_SS: u64 = 0x1B;
const KERNEL_CS: u64 = 0x08;

const KERNEL_SS: u64 = 0x10;

const DF: u64 = 1 << 10;
const AC: u64 = 1 << 18;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const CF: u64 = 1;

/// The block of the processor. Only the code itself has to agree on these.
const KERNEL_RSP: u64 = 0;
const TICKING: u64 = 8;
const WORDS: u64 = 16;
const TRAP: u64 = 32;
const T_PC: u64 = 0;
const T_SP: u64 = 8;
const T_STATUS: u64 = 16;
const T_SYNDROME: u64 = 24;
const T_FAR: u64 = 32;
const T_VALUE: u64 = 40;
const T_MASK: u64 = 48;
const T_REGS: u64 = 56;

const EOI: u64 = 0x80B;
const KERNEL_GS: u64 = 0xC000_0102;
const SYSCALL: u64 = 0x100 << 32;
const TICK: u64 = 0x101 << 32;
/// What somebody else left in a word.
const OLD: u64 = 0x01D;
/// The words behind the stack for NMIs.
const LANDING: u64 = 4096 - 32;

type Operands = BTreeMap<&'static str, u64>;

fn operands() -> Operands {
    let frames = PartPage::Frames as u64 * 4096;
    let shared = PartPage::Shared as u64 * 4096;
    BTreeMap::from([
        (
            "program_sp",
            frames + offset_of!(EntryFrames, program_sp) as u64,
        ),
        ("frames_sp", offset_of!(EntryFrames, kernel_sp) as u64),
        ("frames_bytes", size_of::<EntryFrames>() as u64),
        (
            "kernel_root",
            shared + offset_of!(EntryShared, kernel_root) as u64,
        ),
        ("to", shared + offset_of!(EntryShared, to) as u64),
        ("keep_ac", 0),
        ("forget_last", 0),
        ("frame", 64),
        ("rip", 24),
        ("cs", 32),
        ("latch", 0),
        ("pending", 8),
        ("last", 16),
        ("leave", entry::LEAVE),
        ("sysret", entry::SYSRET),
        ("words", WORDS),
        ("program_root", 0),
        ("kernel_rsp", KERNEL_RSP),
        ("trap", TRAP),
        ("ticking", TICKING),
        ("t_pc", T_PC),
        ("t_sp", T_SP),
        ("t_status", T_STATUS),
        ("t_syndrome", T_SYNDROME),
        ("t_far", T_FAR),
        ("t_value", T_VALUE),
        ("t_mask", T_MASK),
        ("t_regs", T_REGS),
        ("udata", USER_SS),
        ("ucode", USER_CS),
        ("kdata", 0x10),
        ("eoi", EOI),
        ("kernel_gs", KERNEL_GS),
        ("tick", TICK),
        ("bp_handler", HANDLERS + 3),
        ("fault_handler", HANDLERS + 13),
        ("pf_handler", HANDLERS + 14),
        ("timer_handler", HANDLERS + 32),
        ("look", HANDLERS + 34),
        ("msix_handler", HANDLERS + 64),
    ])
}

/// The operands whose name has another value in each of the two blocks.
fn of_block(block: usize) -> [(&'static str, u64); 2] {
    let sp = offset_of!(EntryFrames, kernel_sp) as u64;
    if block == 0 {
        let shared = PartPage::Shared as u64 * 4096;
        [
            ("kernel_sp", PartPage::Frames as u64 * 4096 + sp),
            ("syscall", shared + offset_of!(EntryShared, syscall) as u64),
        ]
    } else {
        [("kernel_sp", sp - EntryFrames::TOP), ("syscall", SYSCALL)]
    }
}

/// What an instruction reads or writes, and how many bytes of it.
#[derive(Clone, Debug, PartialEq)]
enum Arg {
    Reg(usize, u64),
    Cr2,
    Cr3,
    Ss,
    Imm(u64),
    Mem {
        base: Option<usize>,
        index: Option<(usize, u64)>,
        /// The distance from the start of the block's own code.
        near: Option<u64>,
        gs: bool,
        offset: u64,
        bytes: u64,
    },
}
use Arg::{Imm, Mem, Reg};

#[derive(Clone, Debug, PartialEq)]
struct Op {
    name: String,
    args: Vec<Arg>,
    /// Where a jump inside the block leads.
    to: Option<u64>,
}

/// One block, with a byte for each instruction. What `.balign` leaves free is a trap.
#[derive(Default)]
struct Code {
    ops: Vec<Op>,
    labels: BTreeMap<String, u64>,
}

/// The value of a sum of products of numbers.
fn sum(text: &str) -> u64 {
    let spaced = text.replace('-', "+ -").replace('*', " * ");
    spaced.split('+').fold(0u64, |total, product| {
        let product = product.trim();
        if product.is_empty() {
            return total;
        }
        let (sign, product) = match product.strip_prefix('-') {
            Some(rest) => (u64::MAX, rest),
            None => (1, product),
        };
        let value = product.split('*').fold(1u64, |value, factor| {
            let factor = factor.trim();
            value.wrapping_mul(
                factor
                    .parse()
                    .unwrap_or_else(|_| panic!("number {factor:?}")),
            )
        });
        total.wrapping_add(value.wrapping_mul(sign))
    })
}

/// The instructions of `.irp` and `.if` as they come out.
fn expand(lines: &[String], out: &mut Vec<String>) {
    let mut at = 0;
    while at < lines.len() {
        let line = &lines[at];
        let end = |open: &str, close: &str| {
            let mut depth = 0;
            (at..lines.len())
                .find(|&at| {
                    depth += i32::from(lines[at].starts_with(open));
                    depth -= i32::from(lines[at] == close);
                    depth == 0
                })
                .unwrap_or_else(|| panic!("{line} without {close}"))
        };
        if let Some(rest) = line.strip_prefix(".irp ") {
            let end = end(".irp ", ".endr");
            let (name, values) = rest.split_once(',').expect(".irp");
            for value in values.split(',') {
                let body: Vec<String> = (lines[at + 1..end].iter())
                    .map(|line| line.replace(&format!("\\{name}"), value.trim()))
                    .collect();
                expand(&body, out);
            }
            at = end + 1;
        } else if let Some(condition) = line.strip_prefix(".if ") {
            let end = end(".if ", ".endif");
            let holds = match condition.split_once("==") {
                Some((a, b)) => sum(a) == sum(b),
                None => sum(condition) != 0,
            };
            if holds {
                expand(&lines[at + 1..end], out);
            }
            at = end + 1;
        } else {
            out.push(line.clone());
            at += 1;
        }
    }
}

fn register(text: &str) -> Option<Arg> {
    let long = NAMES.iter().position(|&name| name == text);
    let short = SHORT.iter().position(|&name| name == text);
    (long.map(|at| Reg(at, 8))).or(short.map(|at| Reg(at, 4)))
}

fn argument(text: &str, labels: &BTreeMap<String, u64>) -> Arg {
    let text = text.trim();
    let (bytes, text) = match text.split_once(" ptr ") {
        Some(("byte", rest)) => (1, rest),
        Some(("qword", rest)) => (8, rest),
        Some((other, _)) => panic!("size {other}"),
        None => (8, text),
    };
    let (gs, text) = match text.strip_prefix("gs:") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let Some(inside) = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
    else {
        return match text {
            "cr2" => Arg::Cr2,
            "cr3" => Arg::Cr3,
            "ss" => Arg::Ss,
            _ => register(text).unwrap_or_else(|| Imm(sum(text))),
        };
    };
    let (mut base, mut index, mut near, mut pc) = (None, None, None, false);
    let mut numbers = String::from("0");
    for term in inside.replace('-', "+ -").split('+').map(str::trim) {
        if term == "rip" {
            pc = true;
        } else if let Some(Reg(reg, _)) = register(term) {
            assert_eq!(base.replace(reg), None, "{inside}");
        } else if let Some((reg, scale)) = term.split_once('*')
            && let Some(Reg(reg, _)) = register(reg.trim())
        {
            index = Some((reg, sum(scale)));
        } else if let Some(&label) = labels.get(term) {
            near = Some(label);
        } else {
            numbers.push('+');
            numbers.push_str(term);
        }
    }
    assert_eq!(pc, near.is_some(), "{inside}: only labels are relative");
    Mem {
        base,
        index,
        near,
        gs,
        offset: sum(&numbers),
        bytes,
    }
}

impl Code {
    fn read(source: &str, block: usize, operands: &Operands) -> Self {
        let blocks = source.split("global_asm!(").skip(1 + block);
        let bodies = blocks.take(if block == 0 { 1 } else { usize::MAX });
        let bodies = bodies.map(|body| body.split("\n    );").next().unwrap_or(body));
        let mut values: Vec<_> = operands
            .iter()
            .map(|(&name, &value)| (name, value))
            .collect();
        values.extend(of_block(block));
        let mut lines = Vec::new();
        for line in bodies.flat_map(str::lines).map(str::trim) {
            let Some((text, _)) = line.strip_prefix('"').and_then(|line| line.split_once('"'))
            else {
                continue;
            };
            let mut text = text.replace("\\\\", "\\");
            for (name, value) in &values {
                text = text.replace(&format!("{{{name}}}"), &value.to_string());
            }
            assert!(!text.contains('{'), "operand in {text}");
            lines.push(text);
        }
        let mut expanded = Vec::new();
        expand(&lines, &mut expanded);

        let mut code = Self::default();
        let mut numbered: Vec<(String, u64)> = Vec::new();
        let mut texts = Vec::new();
        for line in &expanded {
            if let Some(size) = line.strip_prefix(".balign ") {
                let size = sum(size.split(',').next().unwrap_or(size)) as usize;
                texts.resize(texts.len().next_multiple_of(size), String::from("int3"));
            } else if let Some(label) = line.strip_suffix(':') {
                let at = texts.len() as u64;
                if label.parse::<u8>().is_ok() {
                    numbered.push((label.to_owned(), at));
                } else {
                    let twice = code.labels.insert(label.to_owned(), at);
                    assert_eq!(twice, None, "{label} is there twice");
                }
            } else if !line.starts_with('.') {
                texts.push(line.clone());
            }
        }
        for (at, text) in texts.iter().enumerate() {
            let at = at as u64;
            let (name, rest) = text.split_once(' ').unwrap_or((text, ""));
            let direct = name.starts_with('j') && !rest.contains('[');
            let to = direct.then(|| {
                let (number, way) = rest.split_at(rest.len() - 1);
                let mut places = numbered.iter().filter(|(label, _)| label == number);
                let place = match way {
                    "f" => places.find(|(_, to)| *to > at),
                    "b" => places.rfind(|(_, to)| *to <= at),
                    _ => None,
                };
                (place.map(|(_, to)| *to))
                    .or(code.labels.get(rest).copied())
                    .unwrap_or_else(|| panic!("no {rest} for {text}"))
            });
            let args = if direct || rest.is_empty() {
                Vec::new()
            } else {
                (rest.split(',').map(|arg| argument(arg, &code.labels))).collect()
            };
            code.ops.push(Op {
                name: name.to_owned(),
                args,
                to,
            });
        }
        code
    }

    fn label(&self, name: &str) -> u64 {
        *(self.labels.get(name)).unwrap_or_else(|| panic!("label {name}"))
    }
}

/// What the program meets, one after the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Call,
    /// A fault, with an error code if its vector has one.
    Fault(u64),
    /// An interrupt after which the program goes on.
    Interrupt(u64),
    /// One of [`TURNS`] ends its turn.
    Turn(u64),
    /// Its call, and a debug exception at the first instruction of the kernel.
    CallDebugged,
    /// It jumps into the part of the NMI stub that an NMI may not interrupt. Until the
    /// page fault its RIP is there.
    Jump,
    /// No program: an exception of the kernel, which then goes on.
    Kernel(u64),
}

/// The vectors of the text. One that has no way here leaves instructions that never ran.
const FAULTS: [u64; 14] = [0, 1, 3, 6, 7, 8, 11, 12, 13, 14, 16, 17, 19, 2];
const INTERRUPTS: [u64; 6] = [32, 33, 34, 35, 64, 255];
/// The timer, the look of the processor's own scheduler, and the call of another one.
const TURNS: [u64; 3] = [33, 34, 35];

fn has_error(vector: u64) -> bool {
    matches!(vector, 8 | 11..=14 | 17)
}

#[derive(Clone, Debug)]
struct Way {
    sysret: bool,
    /// The exception that comes instead of the first IRETQ.
    refused: Option<u64>,
    events: Vec<Event>,
}

fn ways() -> Vec<Way> {
    let ends = [
        Event::Call,
        Event::Fault(14),
        Event::Fault(6),
        Event::Fault(1),
        Event::Turn(33),
        Event::Turn(34),
        Event::Turn(35),
        Event::CallDebugged,
    ];
    let mut ways = Vec::new();
    for sysret in [false, true] {
        for end in ends {
            ways.push(Way {
                sysret,
                refused: None,
                events: vec![end],
            });
        }
        ways.push(Way {
            sysret,
            refused: None,
            events: vec![Event::Interrupt(64), Event::Interrupt(33), Event::Call],
        });
    }
    // Only #GP, #SS and #NP can come there. The others show that each gate would know.
    for vector in FAULTS.into_iter().chain(INTERRUPTS) {
        if !matches!(vector, 1 | 2 | 8) {
            ways.push(Way {
                sysret: false,
                refused: Some(vector),
                events: Vec::new(),
            });
        }
    }
    let faults = FAULTS.into_iter().filter(|&vector| vector != 2);
    let mut one = |events| {
        ways.push(Way {
            sysret: false,
            refused: None,
            events,
        });
    };
    one(vec![Event::Jump, Event::Fault(14)]);
    for vector in faults {
        one(vec![Event::Fault(vector)]);
        one(vec![Event::Kernel(vector)]);
    }
    for vector in INTERRUPTS {
        one(vec![Event::Interrupt(vector), Event::Call]);
        one(vec![Event::Kernel(vector)]);
    }
    ways
}

/// Everything that an NMI may not change.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State {
    regs: [u64; 16],
    pc: u64,
    cs: u64,
    ss: u64,
    flags: u64,
    root: u64,
    /// How often the kernel told the APIC that an interrupt is over.
    eoi: usize,
    /// How many handlers of the kernel's stubs ran.
    calls: usize,
    /// The live base, and the one that SWAPGS brings.
    gs: [u64; 2],
    mem: BTreeMap<u64, u64>,
    /// The events that are over.
    past: usize,
}

/// What happened to an instruction: it ran, it ran while NMIs could come, one came
/// before it.
const RAN: u8 = 1;
const OPEN: u8 = 2;
const HIT: u8 = 4;

#[derive(Clone)]
struct Machine<'a> {
    code: [&'a Code; 2],
    seen: &'a [Vec<Cell<u8>>; 2],
    way: &'a Way,
    lab: &'a Lab,
    plan: [u64; 16],
    s: State,
    /// NMIs stay out from one until an IRETQ.
    blocked: bool,
    /// The handler ran since the last one came.
    handled: bool,
}

/// How a step ended.
#[derive(PartialEq, Eq)]
enum Step {
    Next,
    /// The kernel has what it called `fos_x86_user_enter` for.
    Over,
}

type Finding = String;

impl<'a> Machine<'a> {
    fn new(lab: &'a Lab, way: &'a Way) -> Self {
        let code = [&lab.code[0], &lab.code[1]];
        let plan = std::array::from_fn(|reg| 0x5555_0000 + reg as u64);
        let shared = entry::at(0, PartPage::Shared);
        let to = shared + offset_of!(EntryShared, to) as u64;
        let words = EntryFrames::top(ME);
        let mut mem = BTreeMap::from([
            (
                shared + offset_of!(EntryShared, kernel_root) as u64,
                KERNEL_ROOT,
            ),
            (
                shared + offset_of!(EntryShared, syscall) as u64,
                KERNEL_CODE + code[1].label("fos_x86_syscall_entry"),
            ),
            (words, PROGRAM_ROOT),
            (BLOCK + WORDS, words),
            (
                BLOCK + TICKING,
                u64::from(way.events.iter().any(|event| match event {
                    Event::Turn(_) => true,
                    Event::Kernel(vector) => TURNS.contains(vector),
                    _ => false,
                })),
            ),
            (KERNEL_STACK - 8, CALLER),
        ]);
        let own = way.events.iter().filter_map(|event| match event {
            Event::Fault(vector)
            | Event::Interrupt(vector)
            | Event::Kernel(vector)
            | Event::Turn(vector) => Some(*vector),
            _ => None,
        });
        for vector in own.chain([1, 2, 13]).chain(way.refused) {
            // No interrupt comes instead of IRETQ, and no gate takes a breakpoint of a
            // program, so the text has no way on from there.
            let text = match vector {
                2 => false,
                3 => way.events == [Event::Kernel(3)],
                _ => vector < 32 || way.refused != Some(vector),
            };
            let stub = if text {
                lab.stub(vector)
            } else {
                STUBS + vector
            };
            mem.insert(to + 8 * vector, stub);
        }
        for (reg, value) in plan.into_iter().enumerate() {
            mem.insert(PLAN + 8 * reg as u64, value);
        }
        // What an earlier entry left in the block.
        for at in (0..T_REGS + 128).step_by(8) {
            mem.insert(BLOCK + TRAP + at, OLD);
        }
        let mut regs = std::array::from_fn(|reg| 0xCA11_0000 + reg as u64);
        regs[RSP] = KERNEL_STACK - 8;
        regs[RDI] = PLAN;
        regs[RSI] = PROGRAM_PC;
        regs[RDX] = PROGRAM_SP;
        regs[RCX] = u64::from(way.sysret);
        regs[8] = PROGRAM_FLAGS;
        regs[9] = BLOCK;
        let pc = match way.events.first() {
            Some(Event::Kernel(_)) => SPOT,
            _ => KERNEL_CODE + code[1].label("fos_x86_user_enter"),
        };
        Self {
            code,
            seen: &lab.seen,
            way,
            lab,
            plan,
            s: State {
                regs,
                pc,
                cs: KERNEL_CS,
                ss: KERNEL_SS,
                flags: if pc == SPOT { SPOT_FLAGS } else { 0x2 },
                root: KERNEL_ROOT,
                eoi: 0,
                calls: 0,
                gs: [PROGRAM_GS, BLOCK],
                mem,
                past: 0,
            },
            blocked: false,
            handled: true,
        }
    }

    fn finding<T>(&self, what: &str) -> Result<T, Finding> {
        Err(format!(
            "{what}, at {:#x} with root {:#x}",
            self.s.pc, self.s.root
        ))
    }

    /// The block that the next instruction is in, and its place there.
    fn place(&self) -> Option<(usize, usize)> {
        let block = usize::from((KERNEL_CODE..BASE).contains(&self.s.pc));
        let at = self.s.pc.checked_sub(self.start())? as usize;
        (self.s.cs == KERNEL_CS && at < self.code[block].ops.len()).then_some((block, at))
    }

    fn note(&self, what: u8) {
        if let Some((block, at)) = self.place() {
            let seen = &self.seen[block][at];
            seen.set(seen.get() | what);
        }
    }

    /// The kernel's root has the kernel, a program's has the program, and both have the
    /// entry part.
    fn check(&self, at: u64, write: bool) -> Result<u64, Finding> {
        if !at.is_multiple_of(8) {
            return self.finding(&format!("{at:#x} is not aligned"));
        }
        if let Some(cpu) = entry::processor_at(at) {
            let (page, offset) = ((at % PART_BYTES) as usize / 4096, at % 4096);
            let Some(page) = PartPage::ALL.get(page) else {
                return self.finding(&format!("{at:#x} is mapped nowhere"));
            };
            if write && !page.access().0 {
                return self.finding(&format!("a write to {page:?}"));
            }
            return match page {
                PartPage::Text | PartPage::Shared | PartPage::Gates => {
                    Ok(entry::at(0, *page) + offset)
                }
                _ if cpu == ME => Ok(at),
                _ => self.finding(&format!("the {page:?} of processor {cpu}")),
            };
        }
        if KERNEL.contains(&at) {
            if self.s.root == KERNEL_ROOT {
                return Ok(at);
            }
            return self.finding(&format!("no kernel memory at {at:#x}"));
        }
        self.finding(&format!("{at:#x} is not the kernel's"))
    }

    fn load(&self, at: u64) -> Result<u64, Finding> {
        let at = self.check(at, false)?;
        Ok(self.s.mem.get(&at).copied().unwrap_or(0))
    }

    fn store(&mut self, at: u64, value: u64) -> Result<(), Finding> {
        let at = self.check(at, true)?;
        self.s.mem.insert(at, value);
        Ok(())
    }

    fn address(&self, arg: &Arg) -> Result<u64, Finding> {
        let Mem {
            base,
            index,
            near,
            gs,
            offset,
            ..
        } = arg
        else {
            return self.finding(&format!("{arg:?} has no address"));
        };
        let mut at = *offset;
        if let Some(base) = base {
            at = at.wrapping_add(self.s.regs[*base]);
        }
        if let Some((index, scale)) = index {
            at = at.wrapping_add(self.s.regs[*index].wrapping_mul(*scale));
        }
        if let Some(near) = near {
            at = at.wrapping_add(self.start()).wrapping_add(*near);
        }
        if *gs {
            at = at.wrapping_add(self.s.gs[0]);
        }
        Ok(at)
    }

    /// Where the code that runs begins: the entry part's is in every part and also where
    /// it was linked.
    fn start(&self) -> u64 {
        match self.s.pc {
            pc if pc >= BASE => pc & !4095,
            pc if pc < KERNEL_CODE => LINKED,
            _ => KERNEL_CODE,
        }
    }

    fn get(&self, arg: &Arg) -> Result<u64, Finding> {
        Ok(match arg {
            Reg(reg, 8) => self.s.regs[*reg],
            Reg(reg, _) => self.s.regs[*reg] & 0xFFFF_FFFF,
            Arg::Cr2 => FAULT_AT,
            Arg::Cr3 => self.s.root,
            Arg::Ss => self.s.ss,
            Imm(value) => *value,
            Mem { bytes: 1, .. } => self.load(self.address(arg)?)? & 0xFF,
            Mem { .. } => self.load(self.address(arg)?)?,
        })
    }

    fn set(&mut self, arg: &Arg, value: u64) -> Result<(), Finding> {
        match arg {
            Reg(reg, 8) => self.s.regs[*reg] = value,
            // A write of the lower half clears the upper one.
            Reg(reg, _) => self.s.regs[*reg] = value & 0xFFFF_FFFF,
            Arg::Cr3 if value == KERNEL_ROOT || value == PROGRAM_ROOT => self.s.root = value,
            Arg::Cr3 => return self.finding(&format!("{value:#x} is no root")),
            Arg::Ss => self.s.ss = value,
            Imm(_) | Arg::Cr2 => return self.finding("a write to a number"),
            Mem { bytes: 1, .. } => return self.finding("a write of one byte"),
            Mem { .. } => {
                let at = self.address(arg)?;
                self.store(at, value)?;
            }
        }
        Ok(())
    }

    fn push(&mut self, value: u64) -> Result<(), Finding> {
        let at = self.s.regs[RSP].wrapping_sub(8);
        self.store(at, value)?;
        self.s.regs[RSP] = at;
        Ok(())
    }

    fn pop(&mut self) -> Result<u64, Finding> {
        let value = self.load(self.s.regs[RSP])?;
        self.s.regs[RSP] += 8;
        Ok(value)
    }

    /// What the CPU does at an exception. The gates lead to the first part's code.
    fn raise(&mut self, vector: u64) -> Result<(), Finding> {
        let faults = entry::at(ME, PartPage::Faults);
        let sp = self.s.regs[RSP];
        let program = self.s.cs == USER_CS;
        let stack = match vector {
            1 => faults + 2048,
            2 => entry::at(ME, PartPage::Nmi) + LANDING,
            8 => faults + 4096,
            _ if program => EntryFrames::top(ME),
            _ => sp,
        };
        self.s.regs[RSP] = stack & !15;
        for word in [self.s.ss, sp, self.s.flags, self.s.cs, self.s.pc] {
            self.push(word)?;
        }
        if program {
            self.s.ss = 0;
        }
        if has_error(vector) {
            self.push(0xE0 + vector)?;
        }
        let gate = format!("fos_x86_entry_{vector}");
        self.s.pc = entry::at(0, PartPage::Text) + self.code[0].label(&gate);
        self.s.cs = KERNEL_CS;
        Ok(())
    }

    fn program_pc(&self) -> u64 {
        if self.way.events[..self.s.past].contains(&Event::Jump) {
            entry::at(0, PartPage::Text) + self.code[0].label("fos_x86_nmi_last")
        } else {
            PROGRAM_PC
        }
    }

    /// The program is the one that the kernel asked for. SYSCALL and SYSRET take two of
    /// its registers.
    fn check_program(&self) -> Result<(), Finding> {
        if self.s.root != PROGRAM_ROOT || self.s.gs != [PROGRAM_GS, BLOCK] {
            return self.finding(&format!("a program runs with GS {:x?}", self.s.gs));
        }
        let mut want = self.plan;
        want[RSP] = PROGRAM_SP;
        if self.way.sysret {
            (want[RCX], want[R11]) = (PROGRAM_PC, PROGRAM_FLAGS);
        }
        let state = (self.s.flags, self.s.pc, self.s.ss);
        if self.s.regs != want || state != (PROGRAM_FLAGS, self.program_pc(), USER_SS) {
            return self.finding(&format!("the program has {:x?}", self.s.regs));
        }
        Ok(())
    }

    fn program(&mut self) -> Result<(), Finding> {
        self.check_program()?;
        let event = self.way.events[self.s.past];
        self.s.past += 1;
        match event {
            Event::Call | Event::CallDebugged => {
                self.s.regs[RCX] = PROGRAM_PC + 2;
                self.s.regs[R11] = self.s.flags;
                self.s.flags = 0x2;
                (self.s.cs, self.s.ss) = (KERNEL_CS, KERNEL_SS);
                self.s.pc = entry::at(self.lab.lstar, PartPage::Text)
                    + self.code[0].label("fos_x86_entry_syscall");
                if event == Event::CallDebugged {
                    self.raise(1)?;
                }
                Ok(())
            }
            Event::Fault(vector) | Event::Interrupt(vector) | Event::Turn(vector) => {
                self.raise(vector)
            }
            Event::Jump => {
                self.s.pc = self.program_pc();
                Ok(())
            }
            Event::Kernel(_) => self.finding("a program runs before the kernel lets it"),
        }
    }

    /// The machine as it was before anything ran.
    fn first(&self) -> Self {
        Self::new(self.lab, self.way)
    }

    /// The event that the kernel has to do with now.
    fn event(&self) -> Option<Event> {
        self.s.past.checked_sub(1).map(|at| self.way.events[at])
    }

    /// What an exception interrupted: the frame and the registers that the kernel has to
    /// find. RSP is not among them.
    fn interrupted(&self) -> ([u64; 5], [u64; 16]) {
        let program = [
            self.program_pc(),
            USER_CS,
            PROGRAM_FLAGS,
            PROGRAM_SP,
            USER_SS,
        ];
        let mut regs = self.plan;
        let event = self.event();
        let frame = match event {
            None => [
                entry::LEAVE + self.code[0].label("fos_x86_entry_iretq"),
                KERNEL_CS,
                0x2,
                EntryFrames::top(ME) - 40,
                KERNEL_SS,
            ],
            Some(Event::CallDebugged) => {
                (regs[RCX], regs[R11]) = (PROGRAM_PC + 2, PROGRAM_FLAGS);
                let entry = entry::at(self.lab.lstar, PartPage::Text);
                let at = entry + self.code[0].label("fos_x86_entry_syscall");
                [at, KERNEL_CS, 0x2, PROGRAM_SP, KERNEL_SS]
            }
            Some(Event::Kernel(_)) => {
                regs = self.first().s.regs;
                [SPOT, KERNEL_CS, SPOT_FLAGS, KERNEL_STACK - 8, KERNEL_SS]
            }
            _ => program,
        };
        if self.way.sysret && event != Some(Event::CallDebugged) {
            (regs[RCX], regs[R11]) = (PROGRAM_PC, PROGRAM_FLAGS);
        }
        (frame, regs)
    }

    /// The frame at `at`.
    fn frame(&self, at: u64) -> Result<[u64; 5], Finding> {
        let mut frame = [0; 5];
        for (word, at) in frame.iter_mut().zip((at..).step_by(8)) {
            *word = self.load(at)?;
        }
        if self.way.refused.is_some() {
            // The arithmetic flags are whatever the last comparison left.
            frame[2] &= !(ZF | SF | CF);
        }
        Ok(frame)
    }

    /// The entry part has brought an exception to the kernel's stub.
    fn arrive(&self, vector: u64) -> Result<(), Finding> {
        if self.s.root != KERNEL_ROOT {
            return self.finding(&format!("the kernel's stub {vector}"));
        }
        let has_error = has_error(vector);
        let at = self.s.regs[RSP] + if has_error { 8 } else { 0 };
        let faults = entry::at(ME, PartPage::Faults);
        let end = match (vector, self.way.events.first()) {
            (1, _) => faults + 2048,
            (8, _) => faults + 4096,
            (_, Some(Event::Kernel(_))) => KERNEL_STACK - 8,
            _ => self.load(BLOCK + KERNEL_RSP)?,
        };
        if at != (end & !15) - 40 {
            return self.finding(&format!("stub {vector} has its frame at {at:#x}"));
        }
        let frame = self.frame(at)?;
        let error = (has_error).then(|| self.load(at - 8)).transpose()?;
        let (want, mut regs) = self.interrupted();
        regs[RSP] = self.s.regs[RSP];
        if frame != want || error.is_some_and(|error| error != 0xE0 + vector) {
            return self.finding(&format!("stub {vector} has frame {frame:x?} {error:x?}"));
        }
        if self.s.regs != regs {
            return self.finding(&format!("stub {vector} has {:x?}", self.s.regs));
        }
        Ok(())
    }

    /// The kernel goes on where it entered the program.
    fn resume(&mut self) -> Result<(), Finding> {
        self.s.pc = KERNEL_CODE + self.code[1].label("fos_x86_user_resume");
        self.s.regs[RSP] = self.load(BLOCK + KERNEL_RSP)?;
        (self.s.flags, self.s.ss) = (0x2, KERNEL_SS);
        Ok(())
    }

    /// The handler that a stub calls. It changes what a call may change, and that of a
    /// fault changes the frame, so that the kernel goes on where it entered the program
    /// (`end_entry`).
    fn called(&mut self, handler: u64) -> Result<(), Finding> {
        let event = self.event();
        let vector = match event {
            None => self.way.refused.unwrap_or(0),
            Some(Event::Fault(vector) | Event::Interrupt(vector) | Event::Kernel(vector)) => vector,
            Some(Event::CallDebugged) => 1,
            Some(_) => return self.finding("a handler that nothing asked for"),
        };
        let aligned = self.s.regs[RSP] % 16 == 8;
        if self.s.root != KERNEL_ROOT || !aligned || self.s.flags & (DF | AC) != 0 {
            let flags = self.s.flags;
            return self.finding(&format!(
                "the handler of {vector} has flags {flags:#x}, aligned {aligned}"
            ));
        }
        let (first, second) = (self.s.regs[RDI], self.s.regs[RSI]);
        let (right, fault) = match vector {
            3 => (handler == 3 && first == SPOT, false),
            14 => (handler == 14 && second == FAULT_AT, true),
            33..=35 => (handler == 34 && first == vector, false),
            32 | 64 => (handler == vector, false),
            _ => (handler == 13 && second == vector, true),
        };
        if !right {
            return self.finding(&format!(
                "the handler of {vector} is {handler} with {first:#x} and {second:#x}"
            ));
        }
        if fault {
            let (want, regs) = self.interrupted();
            for (reg, at) in [15, 14, 13, 12, 5, 3, R11, 10, 9, 8, RDI, RSI, RDX, RCX, RAX]
                .into_iter()
                .zip((first..).step_by(8))
            {
                if self.load(at)? != regs[reg] {
                    let name = NAMES[reg];
                    return self.finding(&format!("the handler of {vector} has another {name}"));
                }
            }
            let error = if has_error(vector) { 0xE0 + vector } else { 0 };
            let frame = first + 128;
            if self.load(frame - 8)? != error || self.frame(frame)? != want {
                return self.finding(&format!("the handler of {vector} has another frame"));
            }
            if !matches!(event, Some(Event::Kernel(_))) {
                let resume = KERNEL_CODE + self.code[1].label("fos_x86_user_resume");
                let sp = self.load(BLOCK + KERNEL_RSP)?;
                for (word, at) in [resume, KERNEL_CS, 0x2, sp, KERNEL_SS]
                    .into_iter()
                    .zip((frame..).step_by(8))
                {
                    self.store(at, word)?;
                }
            }
        } else {
            // Another program ran on this processor before the kernel returns.
            for word in 1..=16 {
                self.store(EntryFrames::top(ME) - 8 * word, OLD)?;
            }
        }
        for reg in SCRATCH {
            self.s.regs[reg] = 0xBAD;
        }
        self.s.calls += 1;
        self.s.pc = self.pop()?;
        Ok(())
    }

    /// The handler of NMIs: it uses the kernel's memory, changes what a call may change,
    /// and takes a breakpoint, whose IRETQ lets the next NMI in.
    fn handler(&mut self, found: u64) -> Result<(), Finding> {
        let frame = self.s.regs[RDI];
        if self.s.root != KERNEL_ROOT || self.s.regs[RSI] != found {
            return self.finding("the handler of an NMI has another root");
        }
        if !frame.is_multiple_of(16) || self.s.regs[RSP] % 16 != 8 {
            return self.finding("the handler's stack is not aligned");
        }
        if self.s.flags & (DF | AC) != 0 {
            return self.finding("the handler of an NMI has the program's flags");
        }
        let mut words = [0; 8];
        for (word, at) in words.iter_mut().zip((frame..).step_by(8)) {
            *word = self.load(at)?;
        }
        let [rdx, rcx, rax, rip, cs, rflags, rsp, ss] = words;
        let interrupted = NmiFrame {
            rdx,
            rcx,
            rax,
            rip,
            cs,
            rflags,
            rsp,
            ss,
        };
        if let Some(windows) = &self.lab.windows {
            let place = windows.place(&interrupted);
            let [live, saved] = self.s.gs;
            if !windows.has_root(&interrupted, found, KERNEL_ROOT, PROGRAM_ROOT) {
                let what = format!("{place:?} at {rip:x} cannot have the root {found:x}");
                return self.finding(&what);
            }
            if !place.has_bases(live, saved, BLOCK, PROGRAM_GS) {
                let what = format!("{place:?} at {rip:x} cannot have these GS bases");
                return self.finding(&what);
            }
            self.lab.places.borrow_mut().insert(place.name());
        }
        for reg in SCRATCH {
            self.s.regs[reg] = 0xBAD;
        }
        let pending = entry::at(ME, PartPage::Nmi) + LANDING + 8;
        self.store(pending, 0)?;
        self.handled = true;
        self.blocked = false;
        self.s.pc = self.pop()?;
        Ok(())
    }

    fn compare(&mut self, a: u64, b: u64) {
        let less = a.wrapping_sub(b);
        self.s.flags &= !(ZF | SF | CF);
        self.s.flags |= if a == b { ZF } else { 0 };
        self.s.flags |= if a < b { CF } else { 0 };
        self.s.flags |= if less >> 63 != 0 { SF } else { 0 };
    }

    /// One instruction. `found` is the root that the innermost NMI interrupted.
    fn step(&mut self, found: u64) -> Result<Step, Finding> {
        if self.s.cs == USER_CS {
            return self.program().map(|()| Step::Next);
        }
        let pc = self.s.pc;
        if pc == CALLER || pc == SPOT && self.s.past == 1 {
            return Ok(Step::Over);
        }
        if let (SPOT, Some(&Event::Kernel(vector))) = (pc, self.way.events.first()) {
            self.s.past = 1;
            return self.raise(vector).map(|()| Step::Next);
        }
        if (STUBS..STUBS + 512).contains(&pc) {
            return match pc - STUBS {
                2 => self.handler(found),
                vector @ ..256 => self.arrive(vector).and_then(|()| self.resume()),
                handler => self.called(handler - 256),
            }
            .map(|()| Step::Next);
        }
        if let Some(&vector) = self.lab.stubs.get(&pc) {
            self.arrive(vector)?;
        }
        if pc < BASE && self.s.root != KERNEL_ROOT {
            return self.finding("no kernel code");
        }
        let code = self.code[usize::from((KERNEL_CODE..BASE).contains(&pc))];
        let start = self.start();
        let Some(op) = code.ops.get((pc - start) as usize) else {
            return self.finding("no code");
        };
        self.note(RAN | if self.blocked { 0 } else { OPEN });
        let mut next = pc + 1;
        let (zero, sign, carry) = (
            self.s.flags & ZF != 0,
            self.s.flags & SF != 0,
            self.s.flags & CF != 0,
        );
        match (op.name.as_str(), op.args.as_slice()) {
            ("mov" | "movabs", [into, from]) => {
                let value = self.get(from)?;
                self.set(into, value)?;
            }
            ("push", [from]) => {
                let value = self.get(from)?;
                self.push(value)?;
            }
            ("pop", [into]) => {
                let value = self.pop()?;
                self.set(into, value)?;
            }
            ("lea", [into, from]) => {
                let at = self.address(from)?;
                self.set(into, at)?;
            }
            ("or" | "and" | "xor" | "add" | "sub" | "shl", [into, with]) => {
                let (a, b) = (self.get(into)?, self.get(with)?);
                let value = match op.name.as_str() {
                    "or" => a | b,
                    "and" => a & b,
                    "xor" => a ^ b,
                    "add" => a.wrapping_add(b),
                    "sub" => a.wrapping_sub(b),
                    _ => a << b,
                };
                self.set(into, value)?;
            }
            ("xchg", [Reg(reg, 8), with]) => {
                let (a, b) = (self.s.regs[*reg], self.get(with)?);
                self.set(with, a)?;
                self.s.regs[*reg] = b;
            }
            ("inc", [into]) => {
                let value = self.get(into)?;
                self.set(into, value + 1)?;
            }
            ("cmp", [a, b]) => {
                let (a, b) = (self.get(a)?, self.get(b)?);
                self.compare(a, b);
            }
            ("test", [a, b]) => {
                let both = self.get(a)? & self.get(b)?;
                self.compare(both, 0);
            }
            ("call", [to]) => {
                let to = self.get(to)?;
                self.push(next)?;
                next = to;
            }
            ("jmp", [to]) => next = self.get(to)?,
            (jump, []) if op.to.is_some() => {
                let taken = match jump {
                    "jmp" => true,
                    "je" | "jz" => zero,
                    "jne" | "jnz" => !zero,
                    "jb" => carry,
                    "jae" => !carry,
                    "js" => sign,
                    other => return self.finding(&format!("jump {other}")),
                };
                if taken {
                    next = start + op.to.unwrap_or(0);
                }
            }
            ("ret", []) => next = self.pop()?,
            ("swapgs", []) => self.s.gs.swap(0, 1),
            ("rdmsr", []) if self.s.regs[RCX] == KERNEL_GS => {
                self.s.regs[RAX] = self.s.gs[1] & 0xFFFF_FFFF;
                self.s.regs[RDX] = self.s.gs[1] >> 32;
            }
            ("wrmsr", []) if [RCX, RAX, RDX].map(|reg| self.s.regs[reg]) == [EOI, 0, 0] => {
                self.s.eoi += 1;
            }
            ("cld", []) => self.s.flags &= !DF,
            ("clac", []) => self.s.flags &= !AC,
            ("lfence", []) => {}
            ("sysretq", []) => {
                (next, self.s.cs) = (self.s.regs[RCX], USER_CS);
                (self.s.flags, self.s.ss) = (self.s.regs[R11], USER_SS);
            }
            ("iretq", []) => {
                let refused = entry::LEAVE + self.code[0].label("fos_x86_entry_iretq");
                if let Some(vector) = self.way.refused
                    && pc == refused
                {
                    // The CPU has not changed RSP yet.
                    return self.raise(vector).map(|()| Step::Next);
                }
                self.blocked = false;
                let mut words = [0; 5];
                for word in &mut words {
                    *word = self.pop()?;
                }
                (next, self.s.cs, self.s.flags) = (words[0], words[1], words[2]);
                (self.s.regs[RSP], self.s.ss) = (words[3], words[4]);
            }
            _ => return self.finding(&format!("instruction {op:?}")),
        }
        self.s.pc = next;
        Ok(Step::Next)
    }

    /// What the kernel has to find once the program has stopped.
    fn check_end(&self) -> Result<(), Finding> {
        if self.s.root != KERNEL_ROOT || self.s.gs != [PROGRAM_GS, BLOCK] {
            return self.finding(&format!("the end has GS {:x?}", self.s.gs));
        }
        // The handlers finish the others.
        let turns = (self.way.events.iter()).filter(|event| matches!(event, Event::Turn(_)));
        // The end of a turn and a spurious interrupt have no handler, and the breakpoint of a
        // program has no text.
        let called = self.way.events.iter().filter(|event| match event {
            Event::Fault(vector) => *vector != 3,
            Event::Interrupt(vector) | Event::Kernel(vector) => *vector != 255,
            Event::CallDebugged => true,
            Event::Call | Event::Turn(_) | Event::Jump => false,
        });
        let refused = self
            .way
            .refused
            .filter(|&vector| vector != 3 && vector < 32);
        let called = called.count() + refused.iter().len();
        if self.s.calls != called {
            let calls = self.s.calls;
            return self.finding(&format!("{calls} handlers ran, not {called}"));
        }
        let flags = match self.way.events.first() {
            Some(Event::Kernel(_)) => SPOT_FLAGS & (DF | AC),
            _ => 0,
        };
        if (self.s.eoi, self.s.ss, self.s.flags & (DF | AC)) != (turns.count(), KERNEL_SS, flags) {
            let (eoi, ss, flags) = (self.s.eoi, self.s.ss, self.s.flags);
            return self.finding(&format!(
                "the end has EOI {eoi} SS {ss:#x} flags {flags:#x}"
            ));
        }
        if let Some(Event::Kernel(_)) = self.way.events.first() {
            let first = self.first().s;
            if (self.s.regs, self.s.flags) != (first.regs, first.flags) {
                return self.finding(&format!("the kernel has {:x?}", self.s.regs));
            }
            return Ok(());
        }
        let kept = [RBX, RBP, 12, 13, 14, 15];
        if kept
            .iter()
            .any(|&reg| self.s.regs[reg] != 0xCA11_0000 + reg as u64)
            || self.s.regs[RSP] != KERNEL_STACK
        {
            return self.finding(&format!("the kernel has {:x?}", self.s.regs));
        }
        let mut want = self.plan;
        // `T_SP` has it, so its place in the list stays as it was.
        want[RSP] = OLD;
        if self.way.sysret {
            (want[RCX], want[R11]) = (PROGRAM_PC, PROGRAM_FLAGS);
        }
        let (pc, syndrome, far) = match self.way.events.last() {
            Some(Event::Call) => {
                (want[RCX], want[R11]) = (PROGRAM_PC + 2, PROGRAM_FLAGS);
                (PROGRAM_PC + 2, SYSCALL, 0)
            }
            // The kernel has to know which one it was.
            Some(Event::Turn(vector)) => (PROGRAM_PC, TICK, *vector),
            // The kernel's stub has stored it, and `stub` has checked the frame.
            _ => return Ok(()),
        };
        let word = |at: u64| self.load(BLOCK + TRAP + at);
        for (reg, want) in want.into_iter().enumerate() {
            if word(T_REGS + 8 * reg as u64)? != want {
                return self.finding(&format!("register {} is lost", NAMES[reg]));
            }
        }
        for (at, want) in [
            (T_PC, pc),
            (T_SP, PROGRAM_SP),
            (T_STATUS, PROGRAM_FLAGS),
            (T_SYNDROME, syndrome),
            (T_FAR, far),
            (T_VALUE, want[RAX]),
            (T_MASK, want[RDX]),
        ] {
            if word(at)? != want {
                return self.finding(&format!("the word at {at} of the trap is lost"));
            }
        }
        Ok(())
    }

    /// An NMI comes now. True if it does, false if the CPU holds it back.
    fn interrupt(&mut self) -> Result<bool, Finding> {
        if self.blocked {
            return Ok(false);
        }
        self.note(HIT);
        self.blocked = true;
        self.handled = false;
        self.raise(2)?;
        Ok(true)
    }

    fn snapshot(&self) -> State {
        let mut state = self.s.clone();
        // The NMIs' own stack is the one place that they may leave changed.
        let own = entry::at(ME, PartPage::Nmi);
        state.mem.retain(|&at, _| !(own..own + 4096).contains(&at));
        state
    }
}

/// The longest that an NMI may take, in instructions.
const LIMIT: usize = 1000;

struct Lab {
    code: [Code; 2],
    seen: [Vec<Cell<u8>>; 2],
    /// The part whose code SYSCALL uses.
    lstar: usize,
    /// The vector of each of the kernel's stubs.
    stubs: BTreeMap<u64, u64>,
    /// What the kernel says about the code that an NMI interrupts, and what it found.
    windows: Option<NmiWindows>,
    places: RefCell<BTreeSet<&'static str>>,
}

impl Lab {
    fn new(source: &str, operands: &Operands, lstar: usize) -> Self {
        let code = [0, 1].map(|block| Code::read(source, block, operands));
        assert_eq!(code[0].label("fos_x86_entry_leave"), 0);
        assert_eq!(
            entry::LEAVE + code[0].label("fos_x86_entry_sysret"),
            entry::SYSRET
        );
        assert!(code[0].ops.len() <= 4096);
        let seen = [0, 1].map(|block: usize| vec![Cell::new(0); code[block].ops.len()]);
        let part = |name: &str| BASE + code[0].label(name);
        let linked = |name: &str| KERNEL_CODE + code[1].label(name);
        let labels = EntryLabels {
            leave: part("fos_x86_entry_leave"),
            left: part("fos_x86_entry_left"),
            sysret: part("fos_x86_entry_sysret"),
            sysret_left: part("fos_x86_entry_sysret_left"),
            syscall: part("fos_x86_entry_syscall"),
            called: part("fos_x86_entry_called"),
            gates: part("fos_x86_entry_gates"),
            text_end: part("fos_x86_entry_text_end"),
            syscall_entry: linked("fos_x86_syscall_entry"),
            syscall_swapped: linked("fos_x86_syscall_swapped"),
            user_resume: linked("fos_x86_user_resume"),
            turn_swapped: linked("fos_x86_turn_swapped"),
            turn_kept: linked("fos_x86_turn_kept"),
        };
        // The probe's copy is not in this text.
        let elsewhere = |start| CodeRange {
            start,
            end: start + 1,
        };
        let windows = NmiWindows::new(&labels, elsewhere(1), elsewhere(2));
        assert!(windows.valid(), "{windows:x?}");
        let stubs = (FAULTS.into_iter().chain(INTERRUPTS)).map(|vector| {
            let name = match vector {
                3 => "fos_x86_bp_stub",
                6 => "fos_x86_ud_stub",
                13 => "fos_x86_gp_stub",
                14 => "fos_x86_pf_stub",
                32 => "fos_x86_timer_stub",
                33 => "fos_x86_turn_33",
                34 => "fos_x86_turn_34",
                35 => "fos_x86_turn_35",
                64 => "fos_x86_msix_stub",
                255 => "fos_x86_spurious_stub",
                _ => return (linked(&format!("fos_x86_fault{vector}")), vector),
            };
            (linked(name), vector)
        });
        let stubs = stubs.collect();
        Self {
            code,
            seen,
            lstar,
            stubs,
            windows: Some(windows),
            places: RefCell::default(),
        }
    }

    fn stub(&self, vector: u64) -> u64 {
        let found = self.stubs.iter().find(|(_, of)| **of == vector);
        *found.expect("stub").0
    }

    /// Go on with an NMI until the interrupted code is back as it was. `more` says before
    /// which of the instructions from here others come. The answer is how many
    /// instructions there were, or none if the CPU held one of the others back.
    fn nmi(machine: &mut Machine<'_>, more: [Option<usize>; 2]) -> Result<Option<usize>, Finding> {
        let before = machine.snapshot();
        machine.interrupt()?;
        for step in 0..LIMIT {
            if machine.s.pc == before.pc && machine.s.cs == before.cs {
                if !machine.handled {
                    return machine.finding("nobody handled an NMI");
                }
                let after = machine.snapshot();
                if after != before {
                    return machine.finding(&format!("an NMI left {:x?}", after.regs));
                }
                let latch = entry::at(ME, PartPage::Nmi) + LANDING;
                if (machine.load(latch)?, machine.load(latch + 8)?) != (0, 0) {
                    return machine.finding("an NMI left its latch, so the next one is lost");
                }
                return Ok(Some(step));
            }
            if more.contains(&Some(step)) && !machine.interrupt()? {
                return Ok(None);
            }
            // Whoever handles it, and however often, it is this root that was found.
            machine.step(before.root)?;
        }
        machine.finding("an NMI never ends")
    }

    /// Every way, with one and with two NMIs at every place. The first time that the
    /// interrupted code has another root, privilege or half of the addresses, a third one
    /// comes too. The answer is how many different runs there were.
    fn run(&self) -> Result<u64, Finding> {
        let (mut runs, mut known, mut kinds) = (0, HashSet::new(), BTreeSet::new());
        for way in ways() {
            let mut machine = Machine::new(self, &way);
            for step in 0..=LIMIT {
                let named = |more: [Option<usize>; 2], finding: Finding| {
                    format!("{way:?} step {step} more {more:?}: {finding}")
                };
                if step == LIMIT {
                    return Err(named([None; 2], "it never ends".to_owned()));
                }
                let mut fork = |more| {
                    let length = Self::nmi(&mut machine.clone(), more)
                        .map_err(|finding| named(more, finding))?;
                    runs += u64::from(length.is_some());
                    Ok::<_, Finding>(length.unwrap_or(0))
                };
                // The ways begin alike. An NMI does the same to the same state.
                if known.insert(machine.s.clone()) {
                    let s = &machine.s;
                    let third = kinds.insert((s.root, s.cs, s.pc >= BASE));
                    for second in 0..fork([None; 2])? {
                        let length = fork([Some(second), None])?;
                        for third in (second + 1..length).filter(|_| third) {
                            fork([Some(second), Some(third)])?;
                        }
                    }
                }
                let end = machine
                    .step(KERNEL_ROOT)
                    .map_err(|finding| named([None; 2], finding))?;
                if end == Step::Over {
                    machine
                        .check_end()
                        .map_err(|finding| named([None; 2], finding))?;
                    break;
                }
            }
            if machine.s.past != way.events.len() {
                return Err(format!("{way:?}: only {} events", machine.s.past));
            }
        }
        Ok(runs)
    }

    /// Instructions of the text for which `wrong` holds, with their block and place.
    fn list(&self, wrong: impl Fn(usize, usize, u8) -> bool) -> Vec<String> {
        let mut found = Vec::new();
        for (block, code) in self.code.iter().enumerate() {
            for (at, op) in code.ops.iter().enumerate() {
                if op.name != "int3" && wrong(block, at, self.seen[block][at].get()) {
                    found.push(format!("block {block} place {at}: {op:?}"));
                }
            }
        }
        found
    }
}

#[test]
fn fos_gmu0o_3_3_an_nmi_at_any_instruction_of_the_entry_part_leaves_no_trace() {
    let lab = Lab::new(&source(), &operands(), ME);
    let runs = lab.run().unwrap();
    let count = lab.list(|_, _, _| true).len();
    let open = lab.list(|_, _, seen| seen & OPEN != 0).len();
    println!("Simulated entry part arch=x86_64 runs={runs} instructions={count} open={open}");
    // The kernel's own stub for NMIs is only for the time before there is an entry part.
    let early = lab.code[1].label("fos_x86_fault2")..lab.code[1].label("fos_x86_fault7");
    let never = lab
        .list(|block, at, seen| seen & RAN == 0 && !(block == 1 && early.contains(&(at as u64))));
    assert!(never.is_empty(), "never ran: {never:#?}");
    let missed = lab.list(|_, _, seen| seen & (OPEN | HIT) == OPEN);
    assert!(missed.is_empty(), "no NMI came before: {missed:#?}");
    // Only the way in and out of an NMI itself runs with the next one held back.
    let own = lab.code[0].label("fos_x86_entry_2")..lab.code[0].label("fos_x86_entry_text_end");
    let shut = lab.list(|block, at, seen| {
        seen & (RAN | OPEN) == RAN && !(block == 0 && own.contains(&(at as u64)))
    });
    assert!(shut.is_empty(), "NMIs were held back at: {shut:#?}");
    // The kernel's own check of the interrupted code has seen each place that is in here.
    let copies = [NmiPlace::Copy, NmiPlace::CopySwapped];
    let places = (NmiPlace::ALL.iter()).filter(|place| !copies.contains(place));
    assert_eq!(
        *lab.places.borrow(),
        places.map(|place| place.name()).collect()
    );
}

#[test]
fn fos_gmu0o_3_3_the_check_of_an_nmi_misses_none_of_its_ranges() {
    let nowhere = CodeRange { start: 3, end: 4 };
    let mut mistakes: Vec<(&str, NmiWindows, &str)> = Vec::new();
    let source = source();
    let good = Lab::new(&source, &operands(), ME).windows.unwrap();
    let mut with = |name, words, change: &dyn Fn(&mut NmiWindows)| {
        let mut windows = good;
        change(&mut windows);
        mistakes.push((name, windows, words));
    };
    with("gates", "the root", &|windows| windows.gates = nowhere);
    for (at, name) in ["a call", "a turn"].into_iter().enumerate() {
        with(name, "these GS", &|windows| windows.swapped[at] = nowhere);
        // One instruction more has the program's base.
        with(name, "these GS", &|windows| windows.swapped[at].end += 1);
    }
    with("a turn before SWAPGS", "these GS", &|windows| {
        windows.swapped[1].start -= 1;
    });
    for (at, name) in ["IRETQ", "SYSRETQ", "SYSCALL"].into_iter().enumerate() {
        with(name, "the root", &|windows| {
            windows.on_program_root[at] = nowhere;
        });
        // One instruction more is on the kernel's root, before or after.
        with(name, "the root", &|windows| {
            let range = &mut windows.on_program_root[at];
            if name == "SYSCALL" {
                range.end += 1;
            } else {
                range.start -= 1;
            }
        });
    }
    with("the call before SWAPGS", "these GS", &|windows| {
        windows.entry[1].end += 1;
    });
    for (name, windows, words) in mistakes {
        let mut lab = Lab::new(&source, &operands(), ME);
        lab.windows = Some(windows);
        let found = lab.run().expect_err(name);
        println!("Simulated control: {name}: {found:.200}");
        assert!(found.contains(words), "{name}: {found}");
    }
}

/// Mistakes in the text itself: what they replace, by what, and words of the finding.
const MISTAKES: [(&str, &str, &str, &str); 26] = [
    (
        "an NMI takes a RIP of the program for its own",
        "\"test byte ptr [rsp + {cs}], 3\",\n        \"jnz 2f\",\n        \"mov rax, [rsp + {rip}]\",",
        "\"mov rax, [rsp + {rip}]\",",
        "events: [Jump",
    ),
    (
        "an NMI leaves its latch set",
        "\"mov qword ptr [rsp + 2 * {frame} - {rip} + {latch}], 0\",",
        "",
        "an NMI left its latch",
    ),
    (
        "an interrupt returns with the frame of another program",
        "\"mov [rcx - 40 + \\\\at], rax\",",
        "",
        "events: [Interrupt(64)",
    ),
    (
        "an NMI decides by the saved CS alone which root it has",
        "\"mov cr3, rax\",\n        \"lea rdi, [rsp + 64]\",",
        "\"test byte ptr [rsp + 64 + {cs}], 3\",\n\"jz 7f\",\n\"mov cr3, rax\",\n\"7:\",\n\"lea rdi, [rsp + 64]\",",
        "the handler of an NMI has another root",
    ),
    (
        "an NMI keeps the kernel's root",
        "\"mov cr3, rax\",\n        \"pop r11\",",
        "\"pop r11\",",
        "an NMI left",
    ),
    (
        "an NMI gives the root back too early",
        "\"lea rdi, [rsp + 64]\",",
        "\"lea rdi, [rsp + 64]\",\n\"mov cr3, rsi\",",
        "the handler of an NMI has another root",
    ),
    (
        "an NMI takes its frame from the landing without the latch",
        "\"mov qword ptr [rsp + {frame} + {latch}], 1\",\n        \".irp at",
        "\".irp at",
        "an NMI",
    ),
    (
        "a call uses the kernel's stack before it has the kernel's root",
        "\"mov cr3, rsp\",",
        "",
        "no kernel memory",
    ),
    (
        "a frame moves before the kernel's root is there",
        "\"mov cr3, rcx\",",
        "",
        "no kernel memory",
    ),
    (
        "a debug exception keeps the root",
        "\"mov cr3, rax\",\n        \"pop rax\",\n        \"jmp qword",
        "\"pop rax\",\n        \"jmp qword",
        "the kernel's stub 1",
    ),
    (
        "a fault in the entry part counts as the kernel's own",
        "\"cmp qword ptr [rsp + 8], 0\",\n        \"js 2f\",",
        "",
        "the kernel's stub",
    ),
    (
        "a frame loses its error code",
        "\".if \\\\e\",",
        "\".if 0\",",
        "stub 14 has frame",
    ),
    (
        "a moved frame loses RAX",
        "\"mov rax, [rsp + 8]\",\n        \"lea rsp, [rcx - 56 - \\\\e]\",",
        "\"lea rsp, [rcx - 56 - \\\\e]\",",
        "stub 14 has",
    ),
    (
        "an interrupt goes back to the program by itself",
        "\"jnz 2f\",\n        \"iretq\",\n        \"2:\",\n        \"push rax\",",
        "\"iretq\",\n        \"2:\",\n        \"push rax\",",
        "a program runs",
    ),
    (
        "SYSRETQ leaves without the program's root",
        "\"mov cr3, rax\",\n        \".global fos_x86_entry_sysret_left\",",
        "\".global fos_x86_entry_sysret_left\",",
        "a program runs",
    ),
    (
        "IRETQ leaves without the program's root",
        "\"mov cr3, rax\",\n        \".global fos_x86_entry_left\",",
        "\".global fos_x86_entry_left\",",
        "a program runs",
    ),
    (
        "the end of a turn leaves GS swapped",
        "\"fos_x86_user_over:\",\n        \"swapgs\",",
        "\"fos_x86_user_over:\",",
        "the end has GS",
    ),
    (
        "a look leaves RDI on the stack",
        "\"pop rdi\",\n        \".global fos_x86_return\",",
        "\".global fos_x86_return\",",
        "Interrupt(33)",
    ),
    (
        "nobody knows whose look it is",
        "\"xchg rdi, [rsp]\",",
        "\"push rdi\",\n\"mov edi, 34\",\n\"add rsp, 8\",",
        "the handler of 33",
    ),
    (
        "a turn does not say what ended it",
        "\"pop qword ptr gs:[{trap} + {t_far}]\",",
        "\"pop rax\",\n\"mov qword ptr gs:[{trap} + {t_far}], 33\",",
        "events: [Turn(33)",
    ),
    (
        "a look in the kernel ends a turn",
        "\"test byte ptr [rsp + 16], 3\",\n        \"jz 2f\",\n        \"swapgs\",",
        "\"swapgs\",",
        "Kernel(33)",
    ),
    (
        "a turn ends although nobody gave one",
        "\"cmp byte ptr gs:[{ticking}], 0\",\n        \"je 3f\",",
        "",
        "Interrupt(33)",
    ),
    (
        "an undefined instruction has a frame without the word for the error code",
        "\"push 0\",\n        \"push rax\",\n        \"mov eax, 6\",",
        "\"push rax\",\n        \"mov eax, 6\",",
        "the handler of 6",
    ),
    (
        "the disk's interrupt returns by itself",
        "\"call {msix_handler}\",\n        \"pop r11\",",
        "\"call {msix_handler}\",\n\"add rsp, 72\",\n\"iretq\",\n\"pop r11\",",
        "Interrupt(64)",
    ),
    (
        "nobody hears of the timer",
        "\"call {timer_handler}\",",
        "",
        "0 handlers ran",
    ),
    (
        "a breakpoint's handler has the flags that it interrupted",
        "\"fos_x86_bp_stub:\",\n        \"cld\",",
        "\"fos_x86_bp_stub:\",",
        "the handler of 3 has flags",
    ),
];

#[test]
fn fos_gmu0o_3_3_the_model_finds_each_planted_mistake_of_the_entry_part() {
    let text = source();
    let find = |name: &str, mut lab: Lab, words: &str| {
        // Without the kernel's own check, which sees some of them first.
        lab.windows = None;
        let found = lab.run().expect_err(name);
        println!("Simulated control: {name}: {found:.200}");
        assert!(found.contains(words), "{name}: {found}");
    };
    for (name, old, new, words) in MISTAKES {
        assert_eq!(text.matches(old).count(), 1, "{name}");
        let source = text.replacen(old, new, 1);
        find(name, Lab::new(&source, &operands(), ME), words);
    }
    let with = |operand: &'static str, value: u64| {
        let mut operands = operands();
        operands.insert(operand, value);
        Lab::new(&text, &operands, ME)
    };
    let name = "an NMI after the last look at `pending` is only noted";
    find(name, with("forget_last", 1), "an NMI");
    let name = "the kernel leaves by the linked address";
    find(name, with("leave", LINKED), "no kernel code");
    let name = "calls use the code of another processor's part";
    find(
        name,
        Lab::new(&text, &operands(), 0),
        "the Frames of processor 0",
    );
}

/// Where a processor's pages are: any that no two processors share.
fn behind(cpu: usize) -> Option<[u64; PartPage::ALL.len()]> {
    let own = 0x4000_0000 + cpu as u64 * 0x1_0000;
    (cpu < 3).then_some([
        LINKED,
        own,
        0x3000_0000,
        own + 0x1000,
        0x3000_1000,
        own + 0x2000,
        0x3000_2000,
    ])
}

#[test]
fn fos_gmu0o_3_3_the_tables_map_the_entry_part_and_nothing_else() {
    const TABLES: u64 = 0x5000_0000;
    let mut tables = Box::new(EntryTables::EMPTY);
    tables.build(TABLES, &behind).unwrap();
    assert!(tables.maps(TABLES, &behind));

    let words = size_of::<EntryTables>() / 8;
    assert_eq!(words % 512, 0);
    assert!(!tables.maps(TABLES + 0x1000, &behind));
    // Another processor, another page, a page that is not aligned.
    let more: Behind<'_> = &|cpu| behind(cpu).or((cpu == 3).then_some([LINKED; 7]));
    let other: Behind<'_> = &|cpu| behind(cpu).map(|pages| [pages[0]; 7]);
    assert!(!tables.maps(TABLES, more) && !tables.maps(TABLES, other));
    let odd: Behind<'_> = &|cpu| behind(cpu).map(|pages| pages.map(|page| page + 8));
    assert_eq!(
        tables.build(TABLES, odd),
        Err(PagingError::MisalignedAddress)
    );
    assert_eq!(
        tables.build(TABLES + 8, &behind),
        Err(PagingError::MisalignedAddress)
    );

    // The parts, the text and the two ways out are where the code expects them.
    assert_eq!(entry::at(0, PartPage::Text), BASE);
    assert_eq!(entry::LEAVE % 4096, 0);
    assert!(CPUS as u64 * PART_BYTES < 1 << 30 && PART_PAGES > PartPage::ALL.len());
    assert_eq!(entry::processor_at(entry::at(5, PartPage::Nmi)), Some(5));
    assert_eq!(entry::processor_at(BASE - 1), None);
    assert_eq!(entry::processor_at(entry::at(CPUS, PartPage::Text)), None);
}
