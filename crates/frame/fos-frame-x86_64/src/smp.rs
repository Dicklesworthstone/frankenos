//! `FRM.07` secondary start on x86_64 (plan §6.7, `docs/spec/smp.md`): which
//! processors the boot processor starts, the page their startup code runs
//! from, the INIT and startup IPI sequence, and its report. The privileged
//! steps are in `hw`; everything here is safe and runs on the host too.

use core::fmt::{self, Write as _};

use crate::acpi::PmTimer;
use crate::markers::{MarkerBuf, is_valid_attempt};
use crate::topology::{Numa, Topology};
pub use fos_frame_api::smp::{CpuPlace, SmpReport, Wait, slot};

/// Other processors one boot can start.
pub const MAX_APS: usize = 127;
/// Each secondary's stack is the upper page of two, and its two fault stacks
/// share the lower one (`fos-zpsb`).
pub const STACK_SHIFT: u32 = 13;
pub const STACK_BYTES: u64 = 1 << STACK_SHIFT;
/// The ACPI PM timer's rate, in ticks per second.
pub const PM_HZ: u64 = 3_579_545;
/// INIT, then 10 ms; a startup IPI, then 200 µs; then up to 500 ms, and more
/// out of the start's reserve.
pub const INIT_WAIT: u64 = PM_HZ / 100;
pub const SIPI_WAIT: u64 = PM_HZ / 5_000;
pub const ANSWER_WAIT: Wait = Wait::reports(PM_HZ);
/// The startup page lies wholly below the legacy video hole.
pub const PAGE_LIMIT: u64 = 0xA_0000;
/// The early tables map RAM writable below 3 GiB.
pub const STACK_LIMIT: u64 = 3 << 30;
const PAGE: u64 = 4096;

/// Offsets in the startup page, shared with the assembly in `hw`.
pub mod layout {
    pub const STUB_MAX: usize = 0x100;
    pub const GDT: usize = 0x100;
    pub const GDTR: usize = 0x120;
    pub const IDTR: usize = 0x128;
    pub const FAR32: usize = 0x130;
    pub const CR3: usize = 0x138;
    pub const FAR64: usize = 0x140;
    pub const COUNT: usize = 0x148;
    pub const STACKS: usize = 0x150;
    pub const ENTRY: usize = 0x158;
    /// The start's generation, a `u16` the 64-bit entry passes on.
    pub const GENERATION: usize = 0x160;
    pub const IDS: usize = 0x200;
    pub const CODE32: u16 = 0x08;
    pub const DATA32: u16 = 0x10;
    pub const CODE64: u16 = 0x18;
    /// Flat 4 GiB descriptors: 32-bit code, 32-bit data, 64-bit code.
    pub const GDT_ENTRIES: [u64; 4] = [
        0,
        0x00CF_9A00_0000_FFFF,
        0x00CF_9200_0000_FFFF,
        0x00AF_9A00_0000_FFFF,
    ];
}

/// Why no processor was started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpRefusal {
    NoTopology,
    NoClock,
    /// The number of processors listed, the reader included.
    OverLimit(usize),
    NoPage,
    Above4g,
    StubSize,
}

impl SmpRefusal {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NoTopology => "no_topology",
            Self::NoClock => "no_clock",
            Self::OverLimit(_) => "over_limit",
            Self::NoPage => "no_page",
            Self::Above4g => "above_4g",
            Self::StubSize => "stub_size",
        }
    }
}

/// The processors to start and what starting them needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApPlan {
    ids: [u32; MAX_APS],
    count: usize,
    clock: Option<(u16, u8)>,
    page: u64,
    stacks: u64,
}

impl ApPlan {
    /// The enabled processors other than the reader, in MADT order. With
    /// any, the PM timer must be in I/O space.
    pub fn new(topology: &Topology<'_>, timer: Option<PmTimer>) -> Result<Self, SmpRefusal> {
        let reader = topology.layout().reader();
        let mut ids = [0; MAX_APS];
        let mut count = 0;
        let mut others = 0;
        for cpu in topology.cpus().filter(|c| c.online && c.apic_id != reader) {
            if let Some(slot) = ids.get_mut(others) {
                *slot = cpu.apic_id;
                count += 1;
            }
            others += 1;
        }
        if others > MAX_APS {
            return Err(SmpRefusal::OverLimit(others + 1));
        }
        let clock = match timer {
            Some(PmTimer {
                space: 1,
                address,
                bits,
            }) => u16::try_from(address).ok().map(|port| (port, bits)),
            _ => None,
        };
        if count > 0 && clock.is_none() {
            return Err(SmpRefusal::NoClock);
        }
        Ok(Self {
            ids,
            count,
            clock,
            page: 0,
            stacks: 0,
        })
    }

    pub fn ids(&self) -> &[u32] {
        &self.ids[..self.count]
    }

    /// Processors the MADT lists as enabled, the reader included.
    pub const fn listed(&self) -> usize {
        self.count + 1
    }

    /// Where the processor with Frame's `number` sits. The reader is 0, and the others
    /// count from 1 in the order of their slots. Without nodes all are in one.
    pub fn place(
        &self,
        number: usize,
        topology: &Topology<'_>,
        numa: Option<&Numa<'_>>,
    ) -> Option<CpuPlace> {
        let id = match number.checked_sub(1) {
            None => topology.layout().reader(),
            Some(slot) => *self.ids().get(slot)?,
        };
        let (cluster, ..) = topology.layout().place(id);
        let node = match numa {
            None => 0,
            Some(numa) => numa.node(id)?,
        };
        Some(CpuPlace { cluster, node })
    }

    /// The PM timer's port and width.
    pub const fn clock(&self) -> Option<(u16, u8)> {
        self.clock
    }

    pub const fn page(&self) -> u64 {
        self.page
    }

    pub const fn stacks(&self) -> u64 {
        self.stacks
    }

    pub const fn stack_bytes(&self) -> u64 {
        self.count as u64 * STACK_BYTES
    }

    /// The tops of the two fault stacks of the processor in `slot`, for its
    /// TSS's IST1 and IST2.
    pub fn fault_stacks(stacks: u64, slot: usize) -> [u64; 2] {
        let lower = stacks + slot as u64 * STACK_BYTES;
        [lower + PAGE / 2, lower + PAGE]
    }

    /// Reserve the startup page and the stacks with `allocate(pages, below)`,
    /// which returns the base of `pages` pages ending at or below `below`.
    /// Nothing is reserved when there is no other processor.
    pub fn reserve(
        mut self,
        mut allocate: impl FnMut(usize, u64) -> Option<u64>,
    ) -> Result<Self, SmpRefusal> {
        if self.count == 0 {
            return Ok(self);
        }
        let below = |base: u64, bytes: u64, limit: u64| {
            base.is_multiple_of(PAGE)
                && base >= PAGE
                && base.checked_add(bytes).is_some_and(|end| end <= limit)
        };
        let page = allocate(1, PAGE_LIMIT)
            .filter(|&p| below(p, PAGE, PAGE_LIMIT))
            .ok_or(SmpRefusal::NoPage)?;
        let stack_bytes = self.stack_bytes();
        let stacks = allocate((stack_bytes / PAGE) as usize, STACK_LIMIT)
            .filter(|&s| below(s, stack_bytes, STACK_LIMIT))
            .ok_or(SmpRefusal::NoPage)?;
        if page < stacks + stack_bytes && stacks < page + PAGE {
            return Err(SmpRefusal::NoPage);
        }
        self.page = page;
        self.stacks = stacks;
        Ok(self)
    }

    /// Whether `mapped(start, len)` holds for the page and the stacks.
    pub fn memory_mapped(&self, mapped: impl Fn(u64, u64) -> bool) -> bool {
        self.count == 0 || (mapped(self.page, PAGE) && mapped(self.stacks, self.stack_bytes()))
    }
}

/// Where a secondary goes once it leaves the startup page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entries {
    pub entry32: u64,
    pub entry64: u64,
    pub root: u64,
    pub rust: u64,
}

/// Write the startup page for `plan` and start `generation`; the startup
/// vector is its page number.
pub fn fill_page(
    page: &mut [u8; 4096],
    plan: &ApPlan,
    stub: &[u8],
    to: Entries,
    generation: u16,
) -> Result<u8, SmpRefusal> {
    use layout::*;
    let vector = u8::try_from(plan.page >> 12)
        .ok()
        .filter(|&v| v != 0 && plan.page.is_multiple_of(PAGE))
        .ok_or(SmpRefusal::NoPage)?;
    if stub.len() > STUB_MAX {
        return Err(SmpRefusal::StubSize);
    }
    let low = |addr: u64| u32::try_from(addr).map_err(|_| SmpRefusal::Above4g);
    let (entry32, entry64, root) = (low(to.entry32)?, low(to.entry64)?, low(to.root)?);
    let gdt = plan.page as u32 + GDT as u32;
    let mut put = |at: usize, bytes: &[u8]| page[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &[0; 4096]);
    put(0, stub);
    for (i, entry) in GDT_ENTRIES.iter().enumerate() {
        put(GDT + 8 * i, &entry.to_le_bytes());
    }
    put(GDTR, &(8 * GDT_ENTRIES.len() as u16 - 1).to_le_bytes());
    put(GDTR + 2, &gdt.to_le_bytes());
    put(FAR32, &entry32.to_le_bytes());
    put(FAR32 + 4, &CODE32.to_le_bytes());
    put(CR3, &root.to_le_bytes());
    put(FAR64, &entry64.to_le_bytes());
    put(FAR64 + 4, &CODE64.to_le_bytes());
    put(COUNT, &(plan.count as u32).to_le_bytes());
    put(STACKS, &plan.stacks.to_le_bytes());
    put(ENTRY, &to.rust.to_le_bytes());
    put(GENERATION, &generation.to_le_bytes());
    for (i, id) in plan.ids().iter().enumerate() {
        put(IDS + 4 * i, &id.to_le_bytes());
    }
    Ok(vector)
}

/// What the start sequence drives: the local APIC's interrupt command
/// register, the PM timer and the report words.
pub trait Machine {
    fn init(&mut self, apic: u32);
    fn startup(&mut self, apic: u32, vector: u8);
    /// The PM timer's raw count.
    fn count(&mut self) -> u32;
    /// Store `word` in `slot`'s report word.
    fn open(&mut self, slot: usize, word: u64);
    /// `slot`'s report word.
    fn read(&mut self, slot: usize) -> u64;
    /// Swap `slot`'s word from `from` to `to`; on failure, the word found.
    fn close(&mut self, slot: usize, from: u64, to: u64) -> Result<u64, u64>;
}

/// The PM timer's count, extended past its wrap. Reads come far less than a
/// wrap (4.7 s at 24 bits) apart.
struct Clock {
    mask: u32,
    last: u32,
    ticks: u64,
}

impl Clock {
    fn now(&mut self, raw: u32) -> u64 {
        self.ticks += u64::from(raw.wrapping_sub(self.last) & self.mask);
        self.last = raw;
        self.ticks
    }
}

/// Start each listed processor in turn as `generation` and wait for its
/// report. A processor joins only by reporting inside its own window.
pub fn start(plan: &ApPlan, vector: u8, generation: u16, m: &mut impl Machine) -> SmpReport {
    let mut report = SmpReport::new(plan.listed());
    let Some((_, bits)) = plan.clock.filter(|_| plan.count > 0) else {
        return report;
    };
    let mask = if bits >= 32 { u32::MAX } else { (1 << 24) - 1 };
    let mut clock = Clock {
        mask,
        last: m.count() & mask,
        ticks: 0,
    };
    let (open, mut reports) = (slot::open(generation), ANSWER_WAIT);
    let just = |window| Wait { window, reserve: 0 };
    for (at, &apic) in plan.ids().iter().enumerate() {
        m.open(at, open);
        m.init(apic);
        wait(m, &mut clock, &mut just(INIT_WAIT), None);
        m.startup(apic, vector);
        let slot = Some((at, generation));
        let mut answer = wait(m, &mut clock, &mut just(SIPI_WAIT), slot);
        if answer.is_none() {
            m.startup(apic, vector);
            answer = wait(m, &mut clock, &mut reports, slot);
        }
        // Close the window. If the report won the race, it counts.
        let close = || m.close(at, open, slot::closed(generation));
        report.count(apic, slot::settle(answer, close, generation));
    }
    report
}

/// Wait, returning early once the slot reports for the generation.
fn wait(
    m: &mut impl Machine,
    clock: &mut Clock,
    wait: &mut Wait,
    slot: Option<(usize, u16)>,
) -> Option<u32> {
    let (start, mut ticks) = (clock.now(m.count()), 0);
    let report = loop {
        let report = slot.and_then(|(at, generation)| slot::id(m.read(at), generation));
        if report.is_some() {
            break report;
        }
        ticks = clock.now(m.count()) - start;
        if wait.is_over(ticks) {
            break None;
        }
    };
    wait.took(ticks);
    report
}

/// The `FOS_SMP:start` line.
pub fn smp_line(
    attempt: &str,
    result: &Result<SmpReport, SmpRefusal>,
) -> Result<MarkerBuf, fmt::Error> {
    if !is_valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    let mut out = MarkerBuf::new();
    write!(out, "FOS_SMP:start arch=x86_64 attempt={attempt} ")?;
    match result {
        Ok(r) => {
            r.write_counts(&mut out)?;
            writeln!(out, " {}", if r.complete() { "ok" } else { "fail" })?;
        }
        Err(e) => {
            write!(out, "reason={}", e.reason())?;
            if let SmpRefusal::OverLimit(listed) = e {
                write!(out, " listed={listed}")?;
            }
            writeln!(out, " fail")?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn reserve_rejects_overlapping_trampoline_and_stacks() {
        let plan = ApPlan {
            ids: [0; MAX_APS],
            count: 1,
            clock: None,
            page: 0,
            stacks: 0,
        };
        // Return the exact same address for the startup page and the AP stack block.
        let mut calls = 0usize;
        let res = plan.reserve(|_pages, _below| {
            calls += 1;
            Some(0x8000)
        });
        assert_eq!(res, Err(SmpRefusal::NoPage));
        assert_eq!(calls, 2);
    }
}
