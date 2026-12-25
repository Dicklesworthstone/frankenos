//! Where an NMI comes in and what its handler hands back (`FRM.08`,
//! `fos-n1sn`, `fos-yr6x`, §6.5). 100% safe Rust. The entry stub, its stacks
//! and the probe's interrupts are in `hw`.
//!
//! An NMI comes at any instruction, also while an entry stub has the program's
//! stack pointer or has just swapped GS. The stub therefore uses neither: the
//! CPU puts it on a stack of its own, and from there it finds this processor's
//! block. Nothing here decides which GS base is live. [`NmiWindows`] says it
//! afterwards, from the saved CS and the linked code, so that the probe can
//! hold the hardware against it.

use crate::entry;
use crate::user::{
    self, AC, ARITHMETIC, DF, EntryPlan, R11, RCX, RSP, SYSCALL_SYNDROME, USER_RFLAGS, UserTrap,
};
use fos_frame_api::trap::{AddrWidth, CodeRange, UserReturnPlan};

/// Flags that the interrupted code may have set and the handler must not have.
/// The CPU leaves both as they are when it takes an NMI.
pub const CLEARED: u64 = AC | DF;

/// What the entry stub saved, then the frame that the CPU pushed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct NmiFrame {
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// What an NMI interrupted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NmiPlace {
    /// Ring 3, by the saved CS alone.
    User,
    /// The kernel on the program's stack pointer, before its SWAPGS.
    Entry,
    /// An entry stub between its two SWAPGS.
    Swapped,
    /// The kernel on the program's stack pointer again, before SYSRET.
    Leave,
    /// A copy from a program's page, with AC set on purpose.
    Copy,
    /// The same copy between two SWAPGS.
    CopySwapped,
    /// The kernel anywhere else.
    Kernel,
}

impl NmiPlace {
    pub const ALL: [Self; 7] = [
        Self::User,
        Self::Entry,
        Self::Swapped,
        Self::Leave,
        Self::Copy,
        Self::CopySwapped,
        Self::Kernel,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Entry => "entry",
            Self::Swapped => "swapped",
            Self::Leave => "leave",
            Self::Copy => "copy",
            Self::CopySwapped => "copy_swapped",
            Self::Kernel => "kernel",
        }
    }

    /// Whether `live` and `saved`, that is `IA32_GS_BASE` and
    /// `IA32_KERNEL_GS_BASE`, are what they have to be here, with `block` for
    /// this processor's block and `program` for the program's base. Where
    /// nothing is special the live one belongs to nobody.
    pub const fn has_bases(self, live: u64, saved: u64, block: u64, program: u64) -> bool {
        match self {
            Self::Swapped | Self::CopySwapped => live == block && saved == program,
            Self::User | Self::Entry | Self::Leave | Self::Copy => {
                live == program && saved == block
            }
            Self::Kernel => saved == block,
        }
    }
}

/// Where the labels `fos_x86_entry_*` of the entry part are, in its first copy, and
/// then where the kernel has the others.
#[derive(Clone, Copy, Debug)]
pub struct EntryLabels {
    pub leave: u64,
    pub left: u64,
    pub sysret: u64,
    pub sysret_left: u64,
    pub syscall: u64,
    pub called: u64,
    pub gates: u64,
    pub text_end: u64,
    pub syscall_entry: u64,
    pub syscall_swapped: u64,
    pub user_resume: u64,
    pub tick_swapped: u64,
    pub tick_kept: u64,
}

/// The linked code in which the kernel is not in its usual state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NmiWindows {
    /// In the entry part, and then where the kernel is linked.
    pub entry: [CodeRange; 2],
    /// In a call, and in the end of a turn.
    pub swapped: [CodeRange; 2],
    pub leave: CodeRange,
    pub copy: CodeRange,
    pub copy_swapped: CodeRange,
    /// The parts of `leave` and `entry` that run on the program's root.
    pub on_program_root: [CodeRange; 3],
    /// The entry part's code for exceptions. It has the root of what they interrupted
    /// until it loads the kernel's.
    pub gates: CodeRange,
}

impl NmiWindows {
    pub const fn new(at: &EntryLabels, copy: CodeRange, copy_swapped: CodeRange) -> Self {
        const fn code(start: u64, end: u64) -> CodeRange {
            CodeRange { start, end }
        }
        Self {
            entry: [
                code(at.syscall, at.gates),
                code(at.syscall_entry, at.syscall_swapped),
            ],
            swapped: [
                code(at.syscall_swapped, at.user_resume),
                code(at.tick_swapped, at.tick_kept),
            ],
            leave: code(at.leave, at.syscall),
            copy,
            copy_swapped,
            on_program_root: [
                code(at.left, at.sysret),
                code(at.sysret_left, at.syscall),
                code(at.syscall, at.called),
            ],
            gates: code(at.gates, at.text_end),
        }
    }

    /// Whether each window has code and no two share any.
    pub fn valid(&self) -> bool {
        let [part, linked] = self.entry;
        let [call, tick] = self.swapped;
        let all = [
            part,
            linked,
            call,
            tick,
            self.leave,
            self.copy,
            self.copy_swapped,
            self.gates,
        ];
        let apart = |windows: &[CodeRange]| {
            windows.iter().enumerate().all(|(at, window)| {
                window.is_valid() && !windows[..at].iter().any(|other| other.overlaps(*window))
            })
        };
        apart(&all) && apart(&self.on_program_root)
    }

    /// Whether `found` is the root that the interrupted code has, with `kernel` and
    /// `program` for the two that this processor uses.
    pub fn has_root(&self, frame: &NmiFrame, found: u64, kernel: u64, program: u64) -> bool {
        let rip = entry::in_first(frame.rip);
        if frame.cs & 3 != 0 || self.on_program_root.iter().any(|part| part.contains(rip)) {
            found == program
        } else {
            found == kernel || self.gates.contains(rip) && found == program
        }
    }

    /// What `frame` interrupted. A program can hold a window's address in RIP,
    /// just before the fault that this gives it, so CS comes first.
    pub fn place(&self, frame: &NmiFrame) -> NmiPlace {
        if frame.cs & 3 != 0 {
            return NmiPlace::User;
        }
        // The entry part's code is at another address for each processor.
        let rip = entry::in_first(frame.rip);
        [
            (self.entry[0], NmiPlace::Entry),
            (self.entry[1], NmiPlace::Entry),
            (self.swapped[0], NmiPlace::Swapped),
            (self.swapped[1], NmiPlace::Swapped),
            (self.leave, NmiPlace::Leave),
            (self.copy, NmiPlace::Copy),
            (self.copy_swapped, NmiPlace::CopySwapped),
        ]
        .into_iter()
        .find(|(window, _)| window.contains(rip))
        .map_or(NmiPlace::Kernel, |(_, place)| place)
    }

    /// The flags that the handler returns with. AC survives only inside the
    /// copy that set it: nowhere else may the kernel reach a program's page,
    /// and a program goes on without it, as after the end of its turn.
    pub fn flags(&self, frame: &NmiFrame) -> u64 {
        match self.place(frame) {
            NmiPlace::Copy | NmiPlace::CopySwapped => frame.rflags,
            _ => frame.rflags & !AC,
        }
    }
}

/// The interrupted program's flags: with the two that the kernel must never run
/// with, so that an entry which leaves one of them shows. Nothing here turns
/// alignment checks on, so AC does nothing in ring 3.
const CALL_FLAGS: u64 = USER_RFLAGS | CLEARED;

/// Enter the program that counts down and makes one call, by `SYSRET` or by
/// `IRETQ`. It never uses its stack, so `sp` may lead nowhere: then an entry
/// that uses it faults.
pub fn call_plan(pc: u64, sp: u64, sysret: bool) -> Option<EntryPlan> {
    let transfer = user::context(pc, sp, !sysret)
        .validate(AddrWidth::Bits48)
        .ok()?;
    ((transfer == UserReturnPlan::Sysret) == sysret).then_some(EntryPlan {
        transfer,
        pc,
        sp,
        value: 0,
        flags: CALL_FLAGS,
    })
}

/// Its registers in `round`, each with a value of its own.
pub fn call_regs(round: u64) -> [u64; 16] {
    core::array::from_fn(|at| (at as u64 + 1) << 56 | round)
}

/// What NMIs changed for the program that began with `regs` and `sp` and ended
/// with `trap`. Its call returns to `after`. AC is gone if one came.
pub fn call_lost(trap: &UserTrap, regs: &[u64; 16], sp: u64, after: u64) -> Option<NmiFault> {
    if trap.syndrome != SYSCALL_SYNDROME || trap.pc != after {
        return Some(NmiFault::Trap);
    }
    let mut want = *regs;
    want[RCX] = after;
    want[R11] = trap.status;
    want[RSP] = 0; // it has a word of its own
    let flags = trap.status & !ARITHMETIC | AC;
    let kept = trap.regs == want && trap.sp == sp && flags == CALL_FLAGS;
    (!kept).then_some(NmiFault::Registers)
}

/// What went wrong under the probe's NMIs. The first one is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NmiFault {
    /// The handler ran with AC or DF set.
    Flags = 1,
    /// A GS base was not what the interrupted code has there.
    GsBase = 2,
    /// The program's registers came back changed.
    Registers = 3,
    /// The copy brought something else than it did undisturbed.
    Copy = 4,
    /// An NMI never came.
    Lost = 5,
    /// The program stopped for another reason than its call.
    Trap = 6,
    /// An abandoned stack was used, or its code ran on.
    Abandoned = 7,
    /// The root was not the one that the interrupted code has there.
    Root = 8,
}

impl NmiFault {
    const ALL: [Self; 8] = [
        Self::Flags,
        Self::GsBase,
        Self::Registers,
        Self::Copy,
        Self::Lost,
        Self::Trap,
        Self::Abandoned,
        Self::Root,
    ];

    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|&fault| fault as u32 == code)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Flags => "flags",
            Self::GsBase => "gs_base",
            Self::Registers => "registers",
            Self::Copy => "copy",
            Self::Lost => "lost",
            Self::Trap => "trap",
            Self::Abandoned => "abandoned",
            Self::Root => "root",
        }
    }
}

/// Hung components that the probe has a watchdog's NMI end, one after the other.
pub const WATCHDOGS: u32 = 2;

/// What the probe saw on one processor that another one sent NMIs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NmiReport {
    pub cpu: u32,
    pub sent: u32,
    pub taken: u32,
    /// How many came in at each [`NmiPlace`], in the order of its `ALL`.
    pub places: [u32; NmiPlace::ALL.len()],
    /// How many came while another was handled, and how many of an NMI's last
    /// instructions one interrupted, when its frame is the only copy left.
    pub nested: u32,
    pub last: u32,
    pub fault: Option<NmiFault>,
    /// Hung components that a watchdog's NMI ended.
    pub abandoned: u32,
}

impl NmiReport {
    /// Whether NMIs came in everywhere they can do harm. `Kernel` is left out:
    /// that is where nothing is special.
    pub fn covered(&self) -> bool {
        let [places @ .., _kernel] = &self.places;
        places.iter().all(|&count| count > 0) && self.nested > 0 && self.last > 0
    }

    pub fn passed(&self) -> bool {
        self.covered()
            && self.taken == self.sent
            && self.fault.is_none()
            && self.abandoned == WATCHDOGS
    }
}

impl core::fmt::Display for NmiReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "cpu={} sent={} taken={}",
            self.cpu, self.sent, self.taken
        )?;
        for (place, count) in NmiPlace::ALL.into_iter().zip(self.places) {
            write!(f, " {}={count}", place.name())?;
        }
        write!(
            f,
            " nested={} last={} abandoned={} fault={} {}",
            self.nested,
            self.last,
            self.abandoned,
            self.fault.map_or("none", NmiFault::name),
            if self.passed() { "ok" } else { "fail" }
        )
    }
}

/// The pauses between the probe's NMIs: mostly short and now and then long, so
/// that they reach the few instructions of a window as well as a whole round
/// of the interrupted loop. The same seed gives the same pauses.
#[derive(Clone, Copy, Debug)]
pub struct Pauses(u32);

impl Pauses {
    /// Turns that no pause reaches.
    pub const LIMIT: u32 = 1 << 12;

    pub const fn new(seed: u32) -> Self {
        // Xorshift never leaves zero.
        Self(seed | 1)
    }

    pub fn turns(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        (x >> 4) & ((1 << (x % 13)) - 1)
    }
}
