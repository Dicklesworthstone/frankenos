//! Simulated per-core TLB, bounded store buffers, and Break-Before-Make MMU
//! checking interpreter for LAB.02 (`fos-dji`, FOS-INV-27).
//!
//! Every simulated user-space read and write goes through per-core cached
//! translations and bounded store buffers. Stale translations are detected AT
//! THE ACCESS (not later), and Break-Before-Make distinguishes remote
//! shootdown acknowledgement, invalid intermediate descriptors, and
//! publication of replacement mappings.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use super::{CpuTrace, Interrupt, Stop};

pub const FRAME_BYTES: usize = 64;
pub const MAX_STORE_BUFFER: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct PhysFrame(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct VirtPage(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Asid(pub u16);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Perms {
    pub const RO: Self = Self {
        read: true,
        write: false,
        exec: false,
    };
    pub const RW: Self = Self {
        read: true,
        write: true,
        exec: false,
    };
    pub const RX: Self = Self {
        read: true,
        write: false,
        exec: true,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pub frame: PhysFrame,
    pub perms: Perms,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PteState {
    Invalid,
    Valid(Mapping),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MmuError {
    InvalidCore(usize),
    OffsetOutOfBounds(usize),
    StoreBufferFull {
        core: usize,
    },
    WriteExecuteViolation {
        asid: Asid,
        page: VirtPage,
    },
    /// Competing fault cleanly parked on an Invalid Break-Before-Make descriptor.
    ParkedOnInvalidDescriptor {
        core: usize,
        asid: Asid,
        page: VirtPage,
    },
    PermissionFault {
        core: usize,
        asid: Asid,
        page: VirtPage,
    },
    /// FOS-INV-27: stale cached translation or buffered write detected AT THE ACCESS.
    StaleTranslationAccess {
        core: usize,
        asid: Asid,
        page: VirtPage,
        frame: PhysFrame,
        cached_gen: u64,
        live_gen: u64,
    },
    /// Break-Before-Make attempted to publish replacement or reuse old frame
    /// before all remote cores acknowledged TLB shootdown + store-buffer drain.
    PrematurePublication {
        ticket_id: u64,
        unacked_cores: Vec<usize>,
    },
    UnknownShootdown(u64),
    UnexpectedAck {
        ticket_id: u64,
        core: usize,
    },
    PageAlreadyMapped {
        asid: Asid,
        page: VirtPage,
    },
    FrameInUse(PhysFrame),
    GenerationExhausted,
    ActiveBreakInProgress {
        asid: Asid,
        page: VirtPage,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FrameState {
    // Zero denotes a retired frame. A break retains the old generation
    // until every holder has acknowledged, even with an invalid descriptor.
    owner_gen: u64,
    bytes: [u8; FRAME_BYTES],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BufferedWrite {
    asid: Asid,
    page: VirtPage,
    frame: PhysFrame,
    offset: usize,
    value: u8,
    mapping_gen: u64,
}

impl BufferedWrite {
    fn stale(self, core: usize, live_gen: u64) -> MmuError {
        MmuError::StaleTranslationAccess {
            core,
            asid: self.asid,
            page: self.page,
            frame: self.frame,
            cached_gen: self.mapping_gen,
            live_gen,
        }
    }
}

#[derive(Default)]
struct CoreState {
    tlb: BTreeMap<(Asid, VirtPage), Mapping>,
    store_buffer: VecDeque<BufferedWrite>,
    parked_faults: Vec<(Asid, VirtPage)>,
}

struct ShootdownTicket {
    asid: Asid,
    page: VirtPage,
    old_mapping: Option<Mapping>,
    pending: BTreeSet<usize>,
}

pub struct MmuModel {
    cores: Vec<CoreState>,
    page_tables: BTreeMap<(Asid, VirtPage), PteState>,
    frames: BTreeMap<PhysFrame, FrameState>,
    next_gen: u64,
    next_ticket: u64,
    shootdowns: BTreeMap<u64, ShootdownTicket>,
}

impl MmuModel {
    pub fn new(core_count: usize) -> Self {
        let mut cores = Vec::with_capacity(core_count);
        for _ in 0..core_count {
            cores.push(CoreState::default());
        }
        Self {
            cores,
            page_tables: BTreeMap::new(),
            frames: BTreeMap::new(),
            next_gen: 1,
            next_ticket: 1,
            shootdowns: BTreeMap::new(),
        }
    }

    /// Install an initial valid mapping (enforcing W^X).
    pub fn map_initial(
        &mut self,
        asid: Asid,
        page: VirtPage,
        frame: PhysFrame,
        perms: Perms,
    ) -> Result<u64, MmuError> {
        if perms.write && perms.exec {
            return Err(MmuError::WriteExecuteViolation { asid, page });
        }
        match self.page_tables.get(&(asid, page)) {
            Some(PteState::Valid(_)) => return Err(MmuError::PageAlreadyMapped { asid, page }),
            Some(PteState::Invalid) => return Err(MmuError::ActiveBreakInProgress { asid, page }),
            None => {}
        }
        self.install(asid, page, frame, perms, None)
    }

    fn install(
        &mut self,
        asid: Asid,
        page: VirtPage,
        frame: PhysFrame,
        perms: Perms,
        retiring: Option<Mapping>,
    ) -> Result<u64, MmuError> {
        if self.frames.get(&frame).is_some_and(|f| f.owner_gen != 0)
            && retiring.is_none_or(|old| old.frame != frame)
        {
            return Err(MmuError::FrameInUse(frame));
        }
        let generation = self.next_gen;
        self.next_gen = generation
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        if let Some(old) = retiring
            && let Some(previous) = self.frames.get_mut(&old.frame)
        {
            previous.owner_gen = 0;
        }
        self.frames.insert(
            frame,
            FrameState {
                owner_gen: generation,
                bytes: [0; FRAME_BYTES],
            },
        );
        self.page_tables.insert(
            (asid, page),
            PteState::Valid(Mapping {
                frame,
                perms,
                generation,
            }),
        );
        for core in &mut self.cores {
            core.parked_faults.retain(|&fault| fault != (asid, page));
        }
        Ok(generation)
    }

    fn resolve_for_core(
        &mut self,
        core: usize,
        asid: Asid,
        page: VirtPage,
    ) -> Result<Mapping, MmuError> {
        if core >= self.cores.len() {
            return Err(MmuError::InvalidCore(core));
        }
        if let Some(&cached) = self.cores[core].tlb.get(&(asid, page)) {
            let live_gen = self.frames.get(&cached.frame).map_or(0, |f| f.owner_gen);
            if cached.generation != live_gen {
                return Err(MmuError::StaleTranslationAccess {
                    core,
                    asid,
                    page,
                    frame: cached.frame,
                    cached_gen: cached.generation,
                    live_gen,
                });
            }
            return Ok(cached);
        }
        match self
            .page_tables
            .get(&(asid, page))
            .copied()
            .unwrap_or(PteState::Invalid)
        {
            PteState::Invalid => {
                self.cores[core].parked_faults.push((asid, page));
                Err(MmuError::ParkedOnInvalidDescriptor { core, asid, page })
            }
            PteState::Valid(mapping) => {
                self.cores[core].tlb.insert((asid, page), mapping);
                Ok(mapping)
            }
        }
    }

    /// Simulated user read through per-core TLB + store-buffer forwarding.
    pub fn read_user(
        &mut self,
        core: usize,
        asid: Asid,
        page: VirtPage,
        offset: usize,
    ) -> Result<u8, MmuError> {
        if offset >= FRAME_BYTES {
            return Err(MmuError::OffsetOutOfBounds(offset));
        }
        let mapping = self.resolve_for_core(core, asid, page)?;
        if !mapping.perms.read {
            return Err(MmuError::PermissionFault { core, asid, page });
        }
        // Any older stale-generation write targeting this physical frame must fault
        // immediately at access time (FOS-INV-27), never be masked by a newer write
        // or skipped on a different byte offset within the reclaimed frame.
        if let Some(stale) = self.cores[core]
            .store_buffer
            .iter()
            .find(|w| w.frame == mapping.frame && w.mapping_gen != mapping.generation)
        {
            return Err(stale.stale(core, mapping.generation));
        }
        // Same-core store-buffer forwarding (models TSO/weak per-core visibility).
        if let Some(buffered) = self.cores[core]
            .store_buffer
            .iter()
            .rev()
            .find(|w| w.frame == mapping.frame && w.offset == offset)
        {
            return Ok(buffered.value);
        }
        Ok(self.frames[&mapping.frame].bytes[offset])
    }

    /// Simulated user write enqueued in the core's bounded store buffer.
    pub fn write_user(
        &mut self,
        core: usize,
        asid: Asid,
        page: VirtPage,
        offset: usize,
        value: u8,
    ) -> Result<(), MmuError> {
        if offset >= FRAME_BYTES {
            return Err(MmuError::OffsetOutOfBounds(offset));
        }
        let mapping = self.resolve_for_core(core, asid, page)?;
        if !mapping.perms.write {
            return Err(MmuError::PermissionFault { core, asid, page });
        }
        if let Some(stale) = self.cores[core]
            .store_buffer
            .iter()
            .find(|w| w.frame == mapping.frame && w.mapping_gen != mapping.generation)
        {
            return Err(stale.stale(core, mapping.generation));
        }
        if self.cores[core].store_buffer.len() >= MAX_STORE_BUFFER {
            return Err(MmuError::StoreBufferFull { core });
        }
        self.cores[core].store_buffer.push_back(BufferedWrite {
            asid,
            page,
            frame: mapping.frame,
            offset,
            value,
            mapping_gen: mapping.generation,
        });
        Ok(())
    }

    /// Drain one pending write from `core`'s store buffer into physical memory,
    /// re-checking frame ownership generation at visibility time (FOS-INV-27).
    pub fn drain_one_store(&mut self, core: usize) -> Result<bool, MmuError> {
        self.drain_prefix(core, 1).map(|n| n != 0)
    }

    pub fn drain_store_buffer(&mut self, core: usize) -> Result<usize, MmuError> {
        self.drain_prefix(core, MAX_STORE_BUFFER)
    }

    fn drain_prefix(&mut self, core: usize, limit: usize) -> Result<usize, MmuError> {
        let state = self
            .cores
            .get_mut(core)
            .ok_or(MmuError::InvalidCore(core))?;
        let buffer = &mut state.store_buffer;
        let count = limit.min(buffer.len());
        // A refused acknowledgement cannot publish even the valid prefix.
        // The whole drain is one interpreter step with exclusive frame access.
        for write in buffer.iter().take(count) {
            let live_gen = self.frames.get(&write.frame).map_or(0, |f| f.owner_gen);
            if write.mapping_gen != live_gen {
                return Err(write.stale(core, live_gen));
            }
        }
        for write in buffer.drain(..count) {
            if let Some(frame) = self.frames.get_mut(&write.frame) {
                frame.bytes[write.offset] = write.value;
            }
        }
        Ok(count)
    }

    pub fn pending_stores(&self, core: usize) -> usize {
        self.cores.get(core).map_or(0, |c| c.store_buffer.len())
    }

    pub fn parked_faults(&self, core: usize) -> &[(Asid, VirtPage)] {
        self.cores
            .get(core)
            .map_or(&[], |c| c.parked_faults.as_slice())
    }

    pub fn read_phys(&self, frame: PhysFrame, offset: usize) -> Option<u8> {
        self.frames
            .get(&frame)
            .and_then(|f| f.bytes.get(offset).copied())
    }

    /// Break-Before-Make Phase 1 (Break): write Invalid descriptor into page table
    /// and require remote TLB shootdown + store-buffer drain from every live core.
    pub fn bbm_begin(
        &mut self,
        asid: Asid,
        page: VirtPage,
        target_cores: &[usize],
    ) -> Result<u64, MmuError> {
        let old_frame = match self.page_tables.get(&(asid, page)) {
            Some(PteState::Invalid) => {
                return Err(MmuError::ActiveBreakInProgress { asid, page });
            }
            Some(PteState::Valid(m)) => Some(m.frame),
            None => None,
        };
        let mut pending = BTreeSet::new();
        for &c in target_cores {
            if c >= self.cores.len() {
                return Err(MmuError::InvalidCore(c));
            }
            pending.insert(c);
        }
        // A caller may name additional participants. The interpreter can
        // see the actual holders, so an incomplete mask cannot waive a fence.
        for (id, core) in self.cores.iter().enumerate() {
            if core.tlb.contains_key(&(asid, page))
                || core
                    .store_buffer
                    .iter()
                    .any(|w| (w.asid, w.page) == (asid, page) || old_frame == Some(w.frame))
            {
                pending.insert(id);
            }
        }
        let id = self.next_ticket;
        self.next_ticket = id.checked_add(1).ok_or(MmuError::GenerationExhausted)?;
        let old_mapping = match self.page_tables.insert((asid, page), PteState::Invalid) {
            Some(PteState::Valid(m)) => Some(m),
            _ => None,
        };
        self.shootdowns.insert(
            id,
            ShootdownTicket {
                asid,
                page,
                old_mapping,
                pending,
            },
        );
        Ok(id)
    }

    /// Break-Before-Make Phase 2 (Remote Shootdown Ack): core drains buffered writes,
    /// invalidates its cached TLB entry, and sends its remote acknowledgement.
    pub fn ack_shootdown(&mut self, core: usize, ticket_id: u64) -> Result<(), MmuError> {
        if core >= self.cores.len() {
            return Err(MmuError::InvalidCore(core));
        }
        let (asid, page) = {
            let t = self
                .shootdowns
                .get(&ticket_id)
                .ok_or(MmuError::UnknownShootdown(ticket_id))?;
            if !t.pending.contains(&core) {
                return Err(MmuError::UnexpectedAck { ticket_id, core });
            }
            (t.asid, t.page)
        };
        self.drain_store_buffer(core)?;
        self.cores[core].tlb.remove(&(asid, page));
        if let Some(t) = self.shootdowns.get_mut(&ticket_id) {
            t.pending.remove(&core);
        }
        Ok(())
    }

    /// Break-Before-Make phase 3 (make): publish the replacement mapping.
    /// Fenced until every targeted core has drained its stores and dropped its
    /// cached translation. Retires the old frame generation and releases every
    /// fault parked on the invalid descriptor so it can retry.
    pub fn bbm_publish_replacement(
        &mut self,
        ticket_id: u64,
        replacement_frame: PhysFrame,
        replacement_perms: Perms,
    ) -> Result<u64, MmuError> {
        self.publish(ticket_id, replacement_frame, replacement_perms, true)
    }

    /// Seeded defect: the same publication with the acknowledgement fence
    /// removed. A core still holding the old translation or a buffered write
    /// must then trip `StaleTranslationAccess` at its next access (FOS-INV-27).
    pub fn premature_publish_mutant(
        &mut self,
        ticket_id: u64,
        replacement_frame: PhysFrame,
        replacement_perms: Perms,
    ) -> Result<u64, MmuError> {
        self.publish(ticket_id, replacement_frame, replacement_perms, false)
    }

    fn publish(
        &mut self,
        ticket_id: u64,
        replacement_frame: PhysFrame,
        replacement_perms: Perms,
        fenced: bool,
    ) -> Result<u64, MmuError> {
        let ticket = self
            .shootdowns
            .get(&ticket_id)
            .ok_or(MmuError::UnknownShootdown(ticket_id))?;
        if replacement_perms.write && replacement_perms.exec {
            return Err(MmuError::WriteExecuteViolation {
                asid: ticket.asid,
                page: ticket.page,
            });
        }
        if fenced && !ticket.pending.is_empty() {
            return Err(MmuError::PrematurePublication {
                ticket_id,
                unacked_cores: ticket.pending.iter().copied().collect(),
            });
        }

        let new_gen = self.install(
            ticket.asid,
            ticket.page,
            replacement_frame,
            replacement_perms,
            ticket.old_mapping,
        )?;
        self.shootdowns.remove(&ticket_id);
        Ok(new_gen)
    }
}

pub fn campaign(tree: &str) -> Result<fos_seam::Evidence<crate::Simulated, String>, String> {
    corpus(tree, None).map(crate::simulated)
}

pub fn replay(record: &str, tree: &str) -> Result<(), String> {
    corpus(tree, Some(record)).map(drop)
}

fn corpus(tree: &str, record: Option<&str>) -> Result<String, String> {
    crate::validate_tree(tree)?;
    let mut trace = CpuTrace {
        input: record.map(|r| r.split_inclusive('\n')),
        output: String::new(),
        line: 0,
        cases: 0,
        turns: 0,
    };
    trace.emit(format!(
        "mmu-v1 Simulated tree={tree} asid=3 page=6 frame=7 offset=3"
    ))?;
    let mut first_acks = BTreeSet::new();
    for seed in [0, 2] {
        let mut state = seed;
        let first = (super::draw(&mut state) & 1) as usize;
        first_acks.insert(first);
        for mutant in [false, true] {
            shootdown_case(&mut trace, seed, first, mutant)?;
        }
    }
    if (first_acks.len(), trace.cases, trace.turns) != (2, 4, 40) {
        return Err("incomplete MMU corpus".into());
    }
    trace.emit(format!("end cases={} turns={}", trace.cases, trace.turns))?;
    if trace.input.is_some_and(|mut lines| lines.next().is_some()) {
        return Err(format!("mmu replay diverged at line {}", trace.line + 1));
    }
    Ok(trace.output)
}

fn observation<T: PartialEq + std::fmt::Debug>(
    name: &str,
    actual: T,
    expected: T,
) -> Result<String, String> {
    if actual != expected {
        return Err(format!("{name} expected {expected:?} observed {actual:?}"));
    }
    Ok(format!("{name}={actual:?}"))
}

// Both paths use the same vCPU turns and real interrupt delivery. The
// negative control removes only the publication fence at turn six.
fn shootdown_case(
    trace: &mut CpuTrace<'_>,
    seed: u64,
    first: usize,
    mutant: bool,
) -> Result<(), String> {
    let case = format!("shootdown seed={seed} mutant={mutant}");
    let last = 1 - first;
    let order = [0, 1, 0, 1, 2, first, 0, last, 0, 2];
    let (asid, page, frame) = (Asid(3), VirtPage(6), PhysFrame(7));
    let mut model = MmuModel::new(3);
    let original = model
        .map_initial(asid, page, frame, Perms::RW)
        .map_err(|e| format!("{case} map: {e:?}"))?;
    let shared = Mutex::new((model, 0, Vec::new()));
    trace.run(&case, 3, &order, |cpu| {
        let core = cpu.id();
        let mut turns = order
            .iter()
            .enumerate()
            .filter(|&(_, &id)| id == core)
            .peekable();
        while let Some((step, _)) = turns.next() {
            {
                let mut guard = shared.lock().map_err(|_| Stop::Disconnected)?;
                let (m, ticket, events) = &mut *guard;
                let event = match step {
                    0 => observation("warm", m.read_user(core, asid, page, 3), Ok(0)),
                    1 => {
                        let write = m.write_user(core, asid, page, 3, 91);
                        let local = m.read_user(core, asid, page, 3);
                        observation(
                            "buffer",
                            (write, local, m.read_phys(frame, 3)),
                            (Ok(()), Ok(91), Some(0)),
                        )
                    }
                    2 => {
                        // Deliberately omit the writer from the caller's list.
                        let issued = m.bbm_begin(asid, page, &[0]);
                        if let Ok(id) = issued {
                            *ticket = id;
                        }
                        observation("break", issued, Ok(1))
                    }
                    3 => {
                        cpu.mask(true);
                        let delivered = cpu.post_irq(Interrupt::Irq(5), |_| Ok(()))?;
                        observation(
                            "deferred",
                            (delivered, cpu.deferred_irqs()),
                            (false, &[5][..]),
                        )
                    }
                    4 => observation(
                        "park",
                        m.read_user(core, asid, page, 3),
                        Err(MmuError::ParkedOnInvalidDescriptor { core, asid, page }),
                    ),
                    5 | 7 => {
                        let late = mutant && step == 7;
                        if late {
                            let stale = MmuError::StaleTranslationAccess {
                                core,
                                asid,
                                page,
                                frame,
                                cached_gen: original,
                                live_gen: 2,
                            };
                            events.push((
                                step,
                                core,
                                observation(
                                    "stale-read",
                                    m.read_user(core, asid, page, 3),
                                    Err(stale.clone()),
                                ),
                            ));
                            if core == 1 {
                                events.push((
                                    step,
                                    core,
                                    observation("stale-drain", m.drain_one_store(core), Err(stale)),
                                ));
                            }
                        }
                        let mut ack = None;
                        let mut handler = |cpu: &mut super::Cpu| {
                            ack = Some(m.ack_shootdown(cpu.id(), *ticket));
                            Ok(())
                        };
                        let delivered = if core == 1 {
                            cpu.mask(false);
                            cpu.drain_deferred(|cpu, _| handler(cpu))?
                        } else {
                            usize::from(cpu.post_irq(Interrupt::Irq(5), handler)?)
                        };
                        let expected = if late {
                            Err(MmuError::UnknownShootdown(*ticket))
                        } else {
                            Ok(())
                        };
                        observation(
                            "ack",
                            (delivered, ack, cpu.deferred_irqs()),
                            (1, Some(expected), &[][..]),
                        )
                    }
                    6 => {
                        let visible = if first == 1 { 91 } else { 0 };
                        events.push((
                            step,
                            core,
                            observation(
                                "before-reuse",
                                (
                                    m.read_phys(frame, 3),
                                    m.pending_stores(1),
                                    m.parked_faults(2).to_vec(),
                                ),
                                (Some(visible), last, vec![(asid, page)]),
                            ),
                        ));
                        if mutant {
                            observation(
                                "unfenced",
                                m.premature_publish_mutant(*ticket, frame, Perms::RO),
                                Ok(2),
                            )
                        } else {
                            observation(
                                "fenced",
                                m.bbm_publish_replacement(*ticket, frame, Perms::RO),
                                Err(MmuError::PrematurePublication {
                                    ticket_id: *ticket,
                                    unacked_cores: vec![last],
                                }),
                            )
                        }
                    }
                    8 => {
                        if !mutant {
                            events.push((
                                step,
                                core,
                                observation(
                                    "drained",
                                    (m.read_phys(frame, 3), m.pending_stores(1)),
                                    (Some(91), 0),
                                ),
                            ));
                        }
                        let expected = if mutant {
                            Err(MmuError::UnknownShootdown(*ticket))
                        } else {
                            Ok(2)
                        };
                        observation(
                            "publish",
                            m.bbm_publish_replacement(*ticket, frame, Perms::RO),
                            expected,
                        )
                    }
                    9 => {
                        let read = m.read_user(core, asid, page, 3);
                        let write = m.write_user(core, asid, page, 3, 42);
                        observation(
                            "retry",
                            (m.parked_faults(core).len(), read, write),
                            (
                                0,
                                Ok(0),
                                Err(MmuError::PermissionFault { core, asid, page }),
                            ),
                        )
                    }
                    _ => return Err(Stop::TurnLimit),
                };
                events.push((step, core, event));
            }
            if turns.peek().is_some() {
                cpu.yield_now()?;
            }
        }
        Ok(())
    })?;
    let (_, _, events) = shared.into_inner().map_err(|_| "poisoned MMU fixture")?;
    for (step, core, event) in events {
        let outcome = event.map_err(|e| format!("{case} turn {step} cpu={core} {e}"))?;
        trace.emit(format!("access={step} cpu={core} {outcome}"))?;
    }
    Ok(())
}
