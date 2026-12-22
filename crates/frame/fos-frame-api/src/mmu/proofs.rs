//! Kani proofs of the typed page-table transitions (`FRM.05`, `fos-zyju8`).
//!
//! A proof takes any state that keeps the rule, makes one step with any
//! arguments and shows that the rule still holds. With [`PageTable::new`] and
//! its like as the start, it holds after every number of steps. The rules are
//! stated here in their own words and not with the helpers of the code.
//!
//! A `refute_` harness leaves out one check. Its rule must break, or the proof
//! next to it says nothing. `cover` shows that both outcomes are in reach.
//!
//! These are proofs about the model that the lab and both backends share. The
//! tables a guest runs on, the processors' own caches and memory order are not
//! in them.
use super::*;

fn any_granule() -> Granule {
    if kani::any() {
        Granule::Page4K
    } else {
        Granule::Page16K
    }
}

fn any_perm() -> Perm {
    match kani::any::<u8>() {
        0 => Perm::None,
        1 => Perm::Read,
        2 => Perm::ReadWrite,
        _ => Perm::ReadExec,
    }
}

fn any_kind() -> MappingFrameKind {
    match kani::any::<u8>() {
        0 => MappingFrameKind::UserAnon,
        1 => MappingFrameKind::UserSealed,
        2 => MappingFrameKind::UserDevice,
        3 => MappingFrameKind::KernelPrivate,
        _ => MappingFrameKind::PageTable,
    }
}

fn any_below(end: usize) -> usize {
    let index = kani::any();
    kani::assume(index < end);
    index
}

// ---------------------------------------------------------------------------
// Mappings and frames
// ---------------------------------------------------------------------------

fn any_table() -> PageTable {
    let granule = any_granule();
    let root = RootId(kani::any());
    kani::assume(root != KERNEL_ONLY_ROOT);
    PageTable {
        root,
        granule,
        root_gen: kani::any(),
        next_mapping_gen: kani::any(),
        slots: core::array::from_fn(|_| {
            let entry = TableEntry {
                paddr: kani::any(),
                perm: any_perm(),
                granule,
                huge: kani::any(),
                kind: any_kind(),
                mapping_gen: kani::any(),
                exec_gen: kani::any(),
            };
            let state = if kani::any() {
                SlotState::Valid(entry)
            } else {
                SlotState::Breaking(entry)
            };
            let va = kani::any();
            kani::any::<bool>().then_some(TableSlot { va, state })
        }),
    }
}

fn entry(slot: &TableSlot) -> TableEntry {
    match slot.state {
        SlotState::Valid(entry) | SlotState::Breaking(entry) => entry,
    }
}

/// Each is a power of two.
fn length(entry: &TableEntry) -> u64 {
    match (entry.granule, entry.huge) {
        (Granule::Page4K, false) => 4 << 10,
        (Granule::Page4K, true) => 2 << 20,
        (Granule::Page16K, false) => 16 << 10,
        (Granule::Page16K, true) => 32 << 20,
    }
}

/// The rule for one slot.
fn sound(table: &PageTable, at: usize) -> bool {
    table.slots[at].is_none_or(|slot| {
        let entry = entry(&slot);
        let length = length(&entry);
        slot.va <= (1 << 47) - length
            && (slot.va | entry.paddr) & (length - 1) == 0
            && entry.perm != Perm::None
            && !matches!(
                entry.kind,
                MappingFrameKind::KernelPrivate | MappingFrameKind::PageTable
            )
            && !(entry.kind == MappingFrameKind::UserDevice && entry.perm == Perm::ReadExec)
            && entry.mapping_gen < table.next_mapping_gen
    })
}

/// The rule for two slots: no address, no frame and no generation in common.
fn apart(table: &PageTable, a: usize, b: usize) -> bool {
    let (Some(a), Some(b)) = (table.slots[a], table.slots[b]) else {
        return true;
    };
    let (one, two) = (entry(&a), entry(&b));
    let clear = |a: u64, b: u64| {
        if a <= b {
            b - a >= length(&one)
        } else {
            a - b >= length(&two)
        }
    };
    clear(a.va, b.va) && clear(one.paddr, two.paddr) && one.mapping_gen != two.mapping_gen
}

/// Any table in which the rule holds for these two slots. The others are free
/// to break it, and no step needs them to keep it.
fn any_sound_table() -> (PageTable, usize, usize) {
    let table = any_table();
    let (a, b) = (any_below(MAX_TABLE_SLOTS), any_below(MAX_TABLE_SLOTS));
    kani::assume(a != b);
    kani::assume(sound(&table, a) && sound(&table, b) && apart(&table, a, b));
    (table, a, b)
}

#[kani::proof]
#[kani::unwind(6)]
fn mappings_never_share_an_address_or_a_frame() {
    let (mut table, a, b) = any_sound_table();
    let before = (table.slots[a], table.root_gen, table.next_mapping_gen);
    let mapped = table.map_new(
        kani::any(),
        kani::any(),
        any_perm(),
        any_kind(),
        kani::any(),
    );
    assert!(sound(&table, a) && sound(&table, b) && apart(&table, a, b));
    let after = (table.slots[a], table.root_gen, table.next_mapping_gen);
    if mapped.is_err() {
        assert!(before == after);
    } else {
        // A mapping that was there is still there, and unchanged.
        assert!(before.0.is_none() || before.0 == after.0);
    }
    kani::cover!(mapped.is_ok() && before.0.is_none() && after.0.is_some());
    kani::cover!(mapped == Err(MmuError::BreakBeforeMakeRequired));
    kani::cover!(mapped == Err(MmuError::FrameAlreadyMapped));
}

/// What [`PageTable::map_new`] did until 2026-12-22: it compared only where
/// mappings start.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(6)]
fn refute_comparing_only_the_starts() {
    let (mut table, a, b) = any_sound_table();
    let new = any_table();
    if let (None, Some(old), Some(slot)) = (table.slots[a], table.slots[b], new.slots[a])
        && slot.va != old.va
        && entry(&slot).paddr != entry(&old).paddr
        && entry(&slot).mapping_gen != entry(&old).mapping_gen
    {
        table.slots[a] = Some(slot);
        kani::assume(new.granule == table.granule && sound(&table, a));
    }
    assert!(apart(&table, a, b));
}

/// Breaking a mapping keeps its frame. The frame leaves the table only by the
/// token of that very mapping, and only once no processor owes an answer
/// (`FOS-INV-27`).
#[kani::proof]
#[kani::unwind(6)]
fn a_frame_leaves_only_by_its_own_token() {
    let (mut table, a, b) = any_sound_table();
    let before = table.slots[a];
    if kani::any() {
        let va = kani::any();
        let broken = table.break_entry(va);
        assert!(sound(&table, a) && sound(&table, b) && apart(&table, a, b));
        let (Some(old), Some(new)) = (before, table.slots[a]) else {
            assert!(before.is_none() && table.slots[a].is_none());
            return;
        };
        assert!(old.va == new.va && entry(&old) == entry(&new));
        if old != new {
            assert!(old.va == va && matches!(old.state, SlotState::Valid(_)));
            let token = broken.unwrap();
            assert!(token.root == table.root && token.paddr == entry(&old).paddr);
            assert!(token.mapping_gen == entry(&old).mapping_gen);
        }
        kani::cover!(old != new);
    } else {
        let token = RetirementToken {
            root: RootId(kani::any()),
            va: kani::any(),
            paddr: kani::any(),
            mapping_gen: kani::any(),
            kind: any_kind(),
        };
        let owed = kani::any();
        let retired = table.retire_token(&token, owed);
        assert!(sound(&table, a) && sound(&table, b) && apart(&table, a, b));
        if table.slots[a] != before {
            assert!(table.slots[a].is_none() && owed == 0 && token.root == table.root);
            let old = before.unwrap();
            assert!(matches!(old.state, SlotState::Breaking(_)));
            assert!(entry(&old).mapping_gen == token.mapping_gen);
            assert!(retired == Ok(entry(&old).paddr));
        }
        kani::cover!(table.slots[a] != before);
        kani::cover!(matches!(
            retired,
            Err(MmuError::StaleRetirementToken { .. })
        ));
    }
}

// ---------------------------------------------------------------------------
// Translation tags: a tag never shows one root what another cached
// ---------------------------------------------------------------------------

fn any_cached(tag: u16) -> TlbSentinel {
    TlbSentinel {
        tag,
        va: kani::any(),
        owner_root: RootId(kani::any()),
        value: kani::any(),
    }
}

/// The tags a processor has in these proofs. More make the proof slow and give
/// a step nothing new to do: one is in use, one is given up, one is neither.
const TAGS: u16 = 3;

/// Any [`PcidSpace`], filled in for one processor. Each has numbers, a root and
/// cached translations of its own, and a step touches only its own.
fn any_pcids(cpu: usize) -> PcidSpace {
    let max_pcid = TAGS;
    let mut space = PcidSpace {
        cpu_count: MAX_CPUS,
        max_pcid,
        use_seq: kani::any(),
        active: [(0, KERNEL_ONLY_ROOT, 0); MAX_CPUS],
        lru: [[None; MAX_PCID_SLOTS]; MAX_CPUS],
        tlb: [[None; MAX_TLB_ENTRIES]; MAX_CPUS],
        flushes: 0,
    };
    space.active[cpu] = (kani::any(), RootId(kani::any()), kani::any());
    for bound in &mut space.lru[cpu][..TAGS as usize] {
        *bound = kani::any::<bool>().then_some(PcidBinding {
            pcid: kani::any(),
            root: RootId(kani::any()),
            root_gen: kani::any(),
            last_use: kani::any(),
        });
    }
    space
}

/// Whom a number of this processor belongs to.
fn pcid_root(space: &PcidSpace, cpu: usize, pcid: u16) -> Option<RootId> {
    match pcid {
        0 => Some(KERNEL_ONLY_ROOT),
        _ if pcid > space.max_pcid => None,
        _ => space.lru[cpu][pcid as usize - 1].map(|bound| bound.root),
    }
}

fn pcids_sound(space: &PcidSpace, cpu: usize) -> bool {
    let (pcid, root, _) = space.active[cpu];
    pcid_root(space, cpu, pcid) == Some(root)
        && (0..TAGS as usize).all(|at| {
            space.lru[cpu][at].is_none_or(|bound| {
                bound.pcid as usize == at + 1
                    && bound.root != KERNEL_ONLY_ROOT
                    && bound.last_use <= space.use_seq
            })
        })
}

fn pcid_step(omit_flush: bool) {
    // One processor and one cached translation, at any place, stand for all.
    let (cpu, at) = (0, 0);
    let mut space = any_pcids(cpu);
    kani::assume(pcids_sound(&space, cpu));
    let cached = any_cached(kani::any());
    kani::assume(pcid_root(&space, cpu, cached.tag) == Some(cached.owner_root));
    space.tlb[cpu][at] = Some(cached);

    let root = RootId(kani::any());
    let switched = space.switch_root(cpu, root, kani::any(), omit_flush);
    assert!(pcids_sound(&space, cpu));
    if let Ok(report) = switched {
        assert!(space.active[cpu].1 == root && space.active[cpu].0 == report.pcid);
        kani::cover!(report.evicted_root.is_some());
        kani::cover!(report.reused_cached);
    }
    if let Some(cached) = space.tlb[cpu][at] {
        assert!(pcid_root(&space, cpu, cached.tag) == Some(cached.owner_root));
    }
    // What the processor would read by it.
    let (_, root, _) = space.active[cpu];
    let read = space.probe_sentinel(cpu, cached.va, root, kani::any());
    assert!(read.is_ok());
}

#[kani::proof]
#[kani::unwind(6)]
fn a_pcid_never_shows_another_root() {
    pcid_step(false);
}

#[kani::proof]
#[kani::should_panic]
#[kani::unwind(6)]
fn refute_recycling_a_pcid_without_a_flush() {
    pcid_step(true);
}

/// Any [`AsidSpace`] of three processors. It must have more tags than that.
const CPUS: usize = 3;

fn any_asids() -> AsidSpace {
    let asid_gen = kani::any();
    kani::assume(asid_gen > 0);
    let mut space = AsidSpace {
        cpu_count: CPUS,
        max_asid: CPUS as u16 + 1,
        asid_gen,
        next_asid: kani::any(),
        active: [(0, KERNEL_ONLY_ROOT, 0); MAX_CPUS],
        bindings: [None; MAX_ASID_SLOTS],
        tlb: [[None; MAX_TLB_ENTRIES]; MAX_CPUS],
        rollovers: asid_gen - 1,
        global_flushes: 0,
    };
    for active in &mut space.active[..CPUS] {
        *active = (kani::any(), RootId(kani::any()), kani::any());
    }
    for bound in &mut space.bindings[..=CPUS] {
        *bound = kani::any::<bool>().then_some(AsidBinding {
            asid: kani::any(),
            root: RootId(kani::any()),
            asid_gen: kani::any(),
        });
    }
    space
}

fn asid_root(space: &AsidSpace, asid: u16) -> Option<RootId> {
    match asid {
        0 => Some(KERNEL_ONLY_ROOT),
        _ if asid > space.max_asid => None,
        _ => space.bindings[asid as usize - 1].map(|bound| bound.root),
    }
}

fn asids_sound(space: &AsidSpace) -> bool {
    (1..=space.max_asid + 1).contains(&space.next_asid)
        && space.rollovers == space.asid_gen - 1
        && (0..=CPUS).all(|at| match space.bindings[at] {
            None => at + 1 >= space.next_asid as usize,
            Some(bound) => {
                at + 1 < space.next_asid as usize
                    && bound.asid as usize == at + 1
                    && bound.root != KERNEL_ONLY_ROOT
                    && bound.asid_gen == space.asid_gen
            }
        })
        && (0..CPUS).all(|cpu| {
            let (asid, root, _) = space.active[cpu];
            asid_root(space, asid) == Some(root)
        })
}

fn asid_step(omit_flush: bool) {
    let mut space = any_asids();
    kani::assume(asids_sound(&space));
    // One cached translation on any processor, also another than the one that switches.
    let (cpu, at) = (any_below(CPUS), 0);
    let cached = any_cached(kani::any());
    kani::assume(asid_root(&space, cached.tag) == Some(cached.owner_root));
    space.tlb[cpu][at] = Some(cached);

    let (switching, root) = (any_below(CPUS), RootId(kani::any()));
    let exhausted = space.asid_gen == u64::MAX;
    let switched = space.switch_root(switching, root, omit_flush);
    assert!(asids_sound(&space));
    match switched {
        Ok(report) => {
            assert!(space.active[switching].1 == root);
            assert!(space.active[switching].0 == report.asid);
            kani::cover!(report.rollover_occurred && report.pinned_active_cpus > 1);
        }
        // There is always a number for each processor and one more.
        Err(error) => assert!(exhausted && error == MmuError::GenerationExhausted),
    }
    let (asid, root, _) = space.active[cpu];
    if let Some(cached) = space.tlb[cpu][at] {
        assert!(asid_root(&space, cached.tag) == Some(cached.owner_root));
        // So what this processor reads by it is its own.
        assert!(cached.tag != asid || cached.owner_root == root);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn an_asid_never_shows_another_root() {
    asid_step(false);
}

#[kani::proof]
#[kani::should_panic]
#[kani::unwind(6)]
fn refute_rolling_over_without_a_flush() {
    asid_step(true);
}

// ---------------------------------------------------------------------------
// Shootdown, instruction publication and the huge-page split
// ---------------------------------------------------------------------------

fn any_domain() -> ShootdownDomain {
    let cpu_count = kani::any();
    kani::assume((1..=MAX_CPUS).contains(&cpu_count));
    let root = RootId(kani::any());
    kani::assume(root != KERNEL_ONLY_ROOT);
    ShootdownDomain {
        cpu_count,
        root,
        root_gen: kani::any(),
        cpus: core::array::from_fn(|_| match kani::any::<u8>() {
            0 => CpuLifecycle::Active {
                root,
                cached_gen: kani::any(),
            },
            1 => CpuLifecycle::ParkedIdle {
                safe_root_installed: true,
                barrier_done: true,
                last_root: root,
                last_gen: kani::any(),
            },
            _ => CpuLifecycle::Offline,
        }),
        pending_shootdown_mask: kani::any(),
        data_va: kani::any(),
        data_value: kani::any(),
        code_va: kani::any(),
        code_word: kani::any(),
        code_gen: kani::any(),
        exec_gen: kani::any(),
        writer_retired: kani::any(),
        writable_alias_active: kani::any(),
        icache_synced_gen: core::array::from_fn(|_| kani::any()),
        next_split_gen: kani::any(),
        split: HugeSplitState::Inactive,
        wake_flushes: 0,
    }
}

/// A processor that runs on an old translation still owes an answer. So when no
/// answer is owed, nobody can use what was unmapped.
fn owes_or_is_current(domain: &ShootdownDomain, cpu: usize) -> bool {
    match domain.cpus[cpu] {
        CpuLifecycle::Active { cached_gen, .. } => {
            cached_gen == domain.root_gen
                || cached_gen < domain.root_gen && domain.pending_shootdown_mask >> cpu & 1 == 1
        }
        CpuLifecycle::ParkedIdle { last_gen, .. } => last_gen <= domain.root_gen,
        CpuLifecycle::Offline => true,
    }
}

fn shootdown_step(omit_flush: bool) {
    let mut domain = any_domain();
    let cpu = any_below(domain.cpu_count);
    // An address space starts at generation 1.
    kani::assume(domain.root_gen > 0 && owes_or_is_current(&domain, cpu));
    let other = any_below(domain.cpu_count);
    let done = match kani::any::<u8>() {
        0 => domain.park_cpu(other).is_ok(),
        1 => domain.offline_cpu(other).is_ok(),
        2 => domain.invalidate_data(kani::any()).is_ok(),
        3 => domain.ack_data_shootdown(other).is_ok(),
        _ => domain.wake_cpu(other, omit_flush).is_ok(),
    };
    kani::cover!(done);
    assert!(owes_or_is_current(&domain, cpu));
    if domain.pending_shootdown_mask == 0 && matches!(domain.cpus[cpu], CpuLifecycle::Active { .. })
    {
        assert!(domain.access_data(cpu, domain.data_va) == Ok(domain.data_value));
        kani::cover!(done);
    }
}

#[kani::proof]
#[kani::unwind(9)]
fn no_answer_owed_means_no_stale_translation() {
    shootdown_step(false);
}

#[kani::proof]
#[kani::should_panic]
#[kani::unwind(9)]
fn refute_waking_without_a_flush() {
    shootdown_step(true);
}

/// `published` is the word that was in memory when this processor last
/// synchronised its instruction stream. It never runs any other.
#[kani::proof]
#[kani::unwind(9)]
fn a_processor_runs_only_code_it_synchronised_with() {
    let mut domain = any_domain();
    let cpu = any_below(domain.cpu_count);
    let mut published: u64 = kani::any();
    let holds = |domain: &ShootdownDomain, published: u64| {
        let synced = domain.icache_synced_gen[cpu];
        synced <= domain.exec_gen
            && (domain.writable_alias_active
                || synced == 0
                || synced < domain.exec_gen
                || published == domain.code_word)
            && domain.writable_alias_active != domain.writer_retired
    };
    kani::assume(holds(&domain, published));
    let other = any_below(domain.cpu_count);
    let va = domain.code_va;
    match kani::any::<u8>() {
        0 => {
            let _ = domain.write_code_on_cpu(other, va, kani::any());
        }
        1 => {
            let _ = domain.retire_code_writer(other, va);
        }
        2 => domain.park_cpu(other).unwrap(),
        3 => domain.offline_cpu(other).unwrap(),
        4 => {
            let _ = domain.wake_cpu(other, false);
        }
        _ => {
            let evidence = WriterRetirementEvidence {
                root: RootId(kani::any()),
                va: kani::any(),
                code_gen: kani::any(),
                exec_gen: kani::any(),
            };
            let synced = domain.sync_icache_for_exec(other, evidence);
            if synced.is_ok() && other == cpu {
                published = domain.code_word;
            }
            kani::cover!(synced.is_ok() && other == cpu);
        }
    }
    assert!(holds(&domain, published));
    let fetched = domain.fetch_instruction(cpu, va);
    assert!(fetched.is_err() || fetched == Ok(published));
    kani::cover!(fetched.is_ok());
}

/// The small pages of a split appear only after every processor that could
/// hold the huge one has answered for this very split, with its fence done. A
/// reader meanwhile waits and never finds a hole. Any four steps in any order.
#[kani::proof]
#[kani::unwind(9)]
fn a_split_waits_for_every_answer() {
    let mut domain = any_domain();
    let (huge_va, locked) = (kani::any(), kani::any());
    let begun = domain.begin_huge_split(huge_va, any_granule(), locked, kani::any());
    let Ok((split, targets)) = begun else {
        assert!(domain.split == HugeSplitState::Inactive);
        return;
    };
    assert!(!locked);
    let mut answered = 0_u8;
    for _ in 0..4 {
        let (cpu, named) = (any_below(domain.cpu_count), kani::any());
        match kani::any::<u8>() {
            0 => {
                let fenced = kani::any();
                if domain.ack_huge_split(cpu, named, fenced).is_ok() {
                    assert!(fenced && named == split && targets >> cpu & 1 == 1);
                    answered |= 1 << cpu;
                }
            }
            1 => domain.mark_split_requester_dead().unwrap(),
            2 => {
                let at = kani::any();
                let read = domain.read_split_subpage(cpu, huge_va, at);
                assert!(
                    read == Ok(SubpageRead::ParkedOnSplitting { split_gen: split })
                        || read == Err(MmuError::InvalidSubpageIndex) && at >= 512
                );
            }
            _ => {
                let finished = domain.finish_huge_split(named, kani::any());
                assert!(finished.is_ok() == (named == split && answered == targets));
                kani::cover!(finished.is_ok() && targets.count_ones() == 3);
                if finished.is_ok() {
                    return;
                }
            }
        }
    }
}
