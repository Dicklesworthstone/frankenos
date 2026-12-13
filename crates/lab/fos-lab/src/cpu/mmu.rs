//! Simulated per-core TLB, bounded store buffers, and Break-Before-Make MMU
//! checking interpreter for LAB.02 (`fos-dji`, FOS-INV-27).
//!
//! Every simulated user-space read and write goes through per-core cached
//! translations and bounded store buffers. Stale translations are detected AT
//! THE ACCESS (not later), and Break-Before-Make distinguishes remote
//! shootdown acknowledgement, invalid intermediate descriptors, and
//! publication of replacement mappings.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    ActiveBreakInProgress {
        asid: Asid,
        page: VirtPage,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FrameState {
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

#[derive(Default)]
struct CoreState {
    tlb: BTreeMap<(Asid, VirtPage), Mapping>,
    store_buffer: VecDeque<BufferedWrite>,
    parked_faults: Vec<(Asid, VirtPage)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShootdownTicket {
    pub id: u64,
    pub asid: Asid,
    pub page: VirtPage,
    pub old_mapping: Option<Mapping>,
    pub required_acks: BTreeSet<usize>,
    pub acked_cores: BTreeSet<usize>,
    pub published: bool,
}

pub struct MmuModel {
    cores: Vec<CoreState>,
    page_tables: BTreeMap<(Asid, VirtPage), PteState>,
    frames: BTreeMap<PhysFrame, FrameState>,
    next_gen: u64,
    next_ticket: u64,
    shootdowns: BTreeMap<u64, ShootdownTicket>,
    active_breaks: BTreeSet<(Asid, VirtPage)>,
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
            active_breaks: BTreeSet::new(),
        }
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen += 1;
        g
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
        let generation = self.alloc_gen();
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
        if core >= self.cores.len() {
            return Err(MmuError::InvalidCore(core));
        }
        let Some(write) = self.cores[core].store_buffer.pop_front() else {
            return Ok(false);
        };
        let live_gen = self.frames.get(&write.frame).map_or(0, |f| f.owner_gen);
        if write.mapping_gen != live_gen {
            return Err(MmuError::StaleTranslationAccess {
                core,
                asid: write.asid,
                page: write.page,
                frame: write.frame,
                cached_gen: write.mapping_gen,
                live_gen,
            });
        }
        if let Some(frame) = self.frames.get_mut(&write.frame) {
            frame.bytes[write.offset] = write.value;
        }
        Ok(true)
    }

    pub fn drain_store_buffer(&mut self, core: usize) -> Result<usize, MmuError> {
        let mut drained = 0;
        while self.drain_one_store(core)? {
            drained += 1;
        }
        Ok(drained)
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
        if self.active_breaks.contains(&(asid, page)) {
            return Err(MmuError::ActiveBreakInProgress { asid, page });
        }
        let mut required_acks = BTreeSet::new();
        for &c in target_cores {
            if c >= self.cores.len() {
                return Err(MmuError::InvalidCore(c));
            }
            required_acks.insert(c);
        }
        let old_mapping = match self.page_tables.insert((asid, page), PteState::Invalid) {
            Some(PteState::Valid(m)) => Some(m),
            _ => None,
        };
        let id = self.next_ticket;
        self.next_ticket += 1;
        self.active_breaks.insert((asid, page));
        self.shootdowns.insert(
            id,
            ShootdownTicket {
                id,
                asid,
                page,
                old_mapping,
                required_acks,
                acked_cores: BTreeSet::new(),
                published: false,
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
            (t.asid, t.page)
        };
        self.drain_store_buffer(core)?;
        self.cores[core].tlb.remove(&(asid, page));
        if let Some(t) = self.shootdowns.get_mut(&ticket_id) {
            t.acked_cores.insert(core);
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
            .ok_or(MmuError::UnknownShootdown(ticket_id))?
            .clone();
        if replacement_perms.write && replacement_perms.exec {
            return Err(MmuError::WriteExecuteViolation {
                asid: ticket.asid,
                page: ticket.page,
            });
        }
        let unacked: Vec<usize> = ticket
            .required_acks
            .difference(&ticket.acked_cores)
            .copied()
            .collect();
        if fenced && !unacked.is_empty() {
            return Err(MmuError::PrematurePublication {
                ticket_id,
                unacked_cores: unacked,
            });
        }

        if let Some(old) = ticket.old_mapping {
            let retired_gen = self.alloc_gen();
            if let Some(f) = self.frames.get_mut(&old.frame) {
                f.owner_gen = retired_gen;
            }
        }
        let new_gen = self.alloc_gen();
        self.frames.insert(
            replacement_frame,
            FrameState {
                owner_gen: new_gen,
                bytes: [0; FRAME_BYTES],
            },
        );
        let key = (ticket.asid, ticket.page);
        self.page_tables.insert(
            key,
            PteState::Valid(Mapping {
                frame: replacement_frame,
                perms: replacement_perms,
                generation: new_gen,
            }),
        );
        self.active_breaks.remove(&key);
        for core in &mut self.cores {
            core.parked_faults.retain(|&fault| fault != key);
        }
        if let Some(t) = self.shootdowns.get_mut(&ticket_id) {
            t.published = true;
        }
        Ok(new_gen)
    }
}
