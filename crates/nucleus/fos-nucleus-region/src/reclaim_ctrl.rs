//! `NUC.15 G2` (`fos-ep73i`: `fos-ijbq`, `fos-wvnr`, `fos-qur2`, `fos-dz8i`, `fos-s5kz`):
//! Memory accounting and adaptive S3-FIFO reclaim controller with Doctrine C7
//! single off-switch & deterministic fixed fallback, foreign-mapping home charging
//! preserving mapped-sealed floors, zero-allocation reserved dirty-page writeback
//! progress under maximum pressure, and cross-ISA (`x86_64` hardware A-bit vs
//! `aarch64` software AF-fault) accessed-bit sampling (`plan §8`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageClass {
    Anonymous,
    SealedCache,
    CleanFile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3Queue {
    Small,
    Main,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReclaimAction {
    ReclaimSmallClean,
    PromoteToMain,
    ReclaimMainClean,
    FlushDirtyWithReserve,
    NoneEligible,
}

/// Doctrine C7 evidence record emitted per reclaim decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimDecisionRecord {
    pub step: u64,
    pub adaptation_enabled: bool,
    pub free_pages_before: usize,
    pub clean_eligible_before: usize,
    pub action: ReclaimAction,
    pub page_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedPage {
    pub page_id: u64,
    pub home_region_id: u64,
    pub class: PageClass,
    pub queue: S3Queue,
    pub dirty: bool,
    pub pinned: bool,
    pub touched_freq: u8,
    pub home_charged: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionMemoryLedger {
    pub region_id: u64,
    pub anonymous_pages_charged: usize,
    pub sealed_mapped_pages: usize,
    pub sealed_floor_pages: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReclaimError {
    UnknownPage(u64),
    UnknownRegion(u64),
    WritebackReserveExhausted,
}

/// Memory accountant + S3-FIFO reclaim controller (`NUC.15 G2`, Doctrine C7).
#[derive(Clone, Debug)]
pub struct ReclaimController {
    pub adaptation_enabled: bool,
    pub free_pages: usize,
    pub ordinary_alloc_credits: usize,
    /// Pre-reserved writeback slots so dirty pages flush with ZERO fresh allocations
    /// and ZERO lazy faults even when `free_pages == 0` and `ordinary_alloc_credits == 0` (`fos-qur2`)!
    pub writeback_reserve_slots: usize,
    pub fresh_allocations_during_writeback: usize,
    pub lazy_faults_during_writeback: usize,
    pub dirty_pages_flushed: usize,
    regions: BTreeMap<u64, RegionMemoryLedger>,
    pages: BTreeMap<u64, TrackedPage>,
    small_queue: VecDeque<u64>,
    main_queue: VecDeque<u64>,
    ghost_evicted: VecDeque<u64>,
    decision_log: Vec<ReclaimDecisionRecord>,
    step_counter: u64,
}

impl ReclaimController {
    pub fn new(initial_free_pages: usize, writeback_reserve_slots: usize) -> Self {
        Self {
            adaptation_enabled: true,
            free_pages: initial_free_pages,
            ordinary_alloc_credits: initial_free_pages,
            writeback_reserve_slots,
            fresh_allocations_during_writeback: 0,
            lazy_faults_during_writeback: 0,
            dirty_pages_flushed: 0,
            regions: BTreeMap::new(),
            pages: BTreeMap::new(),
            small_queue: VecDeque::new(),
            main_queue: VecDeque::new(),
            ghost_evicted: VecDeque::new(),
            decision_log: Vec::new(),
            step_counter: 0,
        }
    }

    pub fn register_region(&mut self, region_id: u64, sealed_floor_pages: usize) {
        self.regions
            .entry(region_id)
            .and_modify(|ledger| {
                ledger.sealed_floor_pages = sealed_floor_pages;
            })
            .or_insert(RegionMemoryLedger {
                region_id,
                anonymous_pages_charged: 0,
                sealed_mapped_pages: 0,
                sealed_floor_pages,
            });
    }

    pub fn insert_page(
        &mut self,
        page_id: u64,
        home_region_id: u64,
        class: PageClass,
        queue: S3Queue,
        dirty: bool,
        pinned: bool,
    ) -> Result<(), ReclaimError> {
        if !self.regions.contains_key(&home_region_id) {
            return Err(ReclaimError::UnknownRegion(home_region_id));
        }
        // Replacing an already-tracked page_id must first unwind its prior region charge and
        // deduplicate queue entries so ledgers and S3-FIFO queues never drift.
        if let Some(old) = self.pages.remove(&page_id) {
            if let Some(old_ledger) = self.regions.get_mut(&old.home_region_id) {
                if old.class == PageClass::SealedCache {
                    old_ledger.sealed_mapped_pages =
                        old_ledger.sealed_mapped_pages.saturating_sub(1);
                } else if old.class == PageClass::Anonymous && old.home_charged {
                    old_ledger.anonymous_pages_charged =
                        old_ledger.anonymous_pages_charged.saturating_sub(1);
                }
            }
            self.small_queue.retain(|&id| id != page_id);
            self.main_queue.retain(|&id| id != page_id);
        }
        let ledger = self
            .regions
            .get_mut(&home_region_id)
            .ok_or(ReclaimError::UnknownRegion(home_region_id))?;
        let home_charged = match class {
            PageClass::SealedCache => {
                ledger.sealed_mapped_pages += 1;
                true
            }
            PageClass::Anonymous => false, // charged once on first touch!
            PageClass::CleanFile => true,
        };
        let page = TrackedPage {
            page_id,
            home_region_id,
            class,
            queue,
            dirty,
            pinned,
            touched_freq: 0,
            home_charged,
        };
        self.pages.insert(page_id, page);
        match queue {
            S3Queue::Small => self.small_queue.push_back(page_id),
            S3Queue::Main => self.main_queue.push_back(page_id),
        }
        Ok(())
    }

    /// Touch an anonymous page through ANY mapping (including a foreign region's mapping!).
    /// Charges the page's `home_region_id` ONCE and NEVER charges `accessor_region_id` (`fos-ijbq`).
    pub fn touch_page_via_mapping(
        &mut self,
        page_id: u64,
        _accessor_region_id: u64,
    ) -> Result<u64, ReclaimError> {
        let (home_region_id, need_charge) = {
            let p = self
                .pages
                .get_mut(&page_id)
                .ok_or(ReclaimError::UnknownPage(page_id))?;
            p.touched_freq = p.touched_freq.saturating_add(1).min(3);
            let need = p.class == PageClass::Anonymous && !p.home_charged;
            if need {
                p.home_charged = true;
            }
            (p.home_region_id, need)
        };
        if need_charge {
            let ledger = self
                .regions
                .get_mut(&home_region_id)
                .ok_or(ReclaimError::UnknownRegion(home_region_id))?;
            ledger.anonymous_pages_charged += 1;
        }
        Ok(home_region_id)
    }

    fn is_reclaimable_clean(&self, page_id: u64) -> bool {
        let Some(p) = self.pages.get(&page_id) else {
            return false;
        };
        if p.pinned || p.dirty {
            return false;
        }
        if p.class == PageClass::SealedCache {
            let Some(ledger) = self.regions.get(&p.home_region_id) else {
                return false;
            };
            // NEVER drop mapped sealed cache below the region's mapped-sealed floor (`fos-ijbq`)!
            if ledger.sealed_mapped_pages <= ledger.sealed_floor_pages {
                return false;
            }
        }
        true
    }

    fn count_clean_eligible(&self) -> usize {
        self.pages
            .keys()
            .filter(|&&pid| self.is_reclaimable_clean(pid))
            .count()
    }

    fn evict_clean_page(&mut self, page_id: u64) {
        if let Some(p) = self.pages.remove(&page_id) {
            if let Some(ledger) = self.regions.get_mut(&p.home_region_id) {
                if p.class == PageClass::SealedCache {
                    ledger.sealed_mapped_pages = ledger.sealed_mapped_pages.saturating_sub(1);
                } else if p.class == PageClass::Anonymous && p.home_charged {
                    ledger.anonymous_pages_charged =
                        ledger.anonymous_pages_charged.saturating_sub(1);
                }
            }
            self.free_pages += 1;
            self.ghost_evicted.push_back(page_id);
        }
    }

    /// Reclaim up to `target_pages` clean eligible pages.
    /// - When `adaptation_enabled == false` (Doctrine C7 off switch, `fos-wvnr`), executes
    ///   strict fixed fallback order: FIFO eligible clean pages in Small queue first, then
    ///   FIFO eligible clean pages in Main queue — skipping promotions and producing a
    ///   bit-for-bit reproducible eviction sequence!
    /// - When `adaptation_enabled == true`, uses S3-FIFO promotion for hot Small pages
    ///   (`touched_freq >= 1`) before reclaiming clean cold pages.
    pub fn reclaim_clean(&mut self, target_pages: usize) -> Vec<u64> {
        let mut reclaimed = Vec::new();
        while reclaimed.len() < target_pages {
            let clean_before = self.count_clean_eligible();
            if clean_before == 0 {
                self.step_counter += 1;
                self.decision_log.push(ReclaimDecisionRecord {
                    step: self.step_counter,
                    adaptation_enabled: self.adaptation_enabled,
                    free_pages_before: self.free_pages,
                    clean_eligible_before: 0,
                    action: ReclaimAction::NoneEligible,
                    page_id: None,
                });
                break;
            }

            let mut progressed = false;
            // Scan Small queue first
            let small_len = self.small_queue.len();
            for _ in 0..small_len {
                let Some(pid) = self.small_queue.pop_front() else {
                    break;
                };
                if !self.pages.contains_key(&pid) {
                    continue;
                }
                if !self.is_reclaimable_clean(pid) {
                    self.small_queue.push_back(pid);
                    continue;
                }
                let freq = self.pages.get(&pid).map_or(0, |p| p.touched_freq);
                if self.adaptation_enabled && freq > 0 {
                    if let Some(p) = self.pages.get_mut(&pid) {
                        p.queue = S3Queue::Main;
                        p.touched_freq = p.touched_freq.saturating_sub(1);
                    }
                    self.main_queue.push_back(pid);
                    self.step_counter += 1;
                    self.decision_log.push(ReclaimDecisionRecord {
                        step: self.step_counter,
                        adaptation_enabled: true,
                        free_pages_before: self.free_pages,
                        clean_eligible_before: clean_before,
                        action: ReclaimAction::PromoteToMain,
                        page_id: Some(pid),
                    });
                    progressed = true;
                    break;
                }
                let free_before = self.free_pages;
                self.evict_clean_page(pid);
                self.step_counter += 1;
                self.decision_log.push(ReclaimDecisionRecord {
                    step: self.step_counter,
                    adaptation_enabled: self.adaptation_enabled,
                    free_pages_before: free_before,
                    clean_eligible_before: clean_before,
                    action: ReclaimAction::ReclaimSmallClean,
                    page_id: Some(pid),
                });
                reclaimed.push(pid);
                progressed = true;
                break;
            }
            if progressed {
                continue;
            }

            // Scan Main queue
            let main_len = self.main_queue.len();
            for _ in 0..main_len {
                let Some(pid) = self.main_queue.pop_front() else {
                    break;
                };
                if !self.pages.contains_key(&pid) {
                    continue;
                }
                if !self.is_reclaimable_clean(pid) {
                    self.main_queue.push_back(pid);
                    continue;
                }
                let free_before = self.free_pages;
                self.evict_clean_page(pid);
                self.step_counter += 1;
                self.decision_log.push(ReclaimDecisionRecord {
                    step: self.step_counter,
                    adaptation_enabled: self.adaptation_enabled,
                    free_pages_before: free_before,
                    clean_eligible_before: clean_before,
                    action: ReclaimAction::ReclaimMainClean,
                    page_id: Some(pid),
                });
                reclaimed.push(pid);
                progressed = true;
                break;
            }
            if !progressed {
                break;
            }
        }
        reclaimed
    }

    /// Flush dirty pages strictly through pre-reserved writeback slots when ordinary free
    /// pages and ordinary allocation credits are completely exhausted (`fos-qur2`)!
    /// Guarantees ZERO fresh allocations and ZERO lazy faults during writeback.
    pub fn flush_dirty_with_reserve(&mut self, max_pages: usize) -> Result<Vec<u64>, ReclaimError> {
        if self.writeback_reserve_slots == 0 {
            return Err(ReclaimError::WritebackReserveExhausted);
        }
        let dirty_ids: Vec<u64> = self
            .pages
            .values()
            .filter(|p| p.dirty && !p.pinned)
            .map(|p| p.page_id)
            .take(max_pages.min(self.writeback_reserve_slots))
            .collect();

        let mut flushed = Vec::new();
        for pid in dirty_ids {
            // Borrow 1 pre-reserved writeback slot, flush deterministically without touching
            // ordinary_alloc_credits, then return the slot immediately on completion!
            self.writeback_reserve_slots -= 1;
            if let Some(p) = self.pages.get_mut(&pid) {
                p.dirty = false;
            }
            self.dirty_pages_flushed += 1;
            self.writeback_reserve_slots += 1;
            self.step_counter += 1;
            self.decision_log.push(ReclaimDecisionRecord {
                step: self.step_counter,
                adaptation_enabled: self.adaptation_enabled,
                free_pages_before: self.free_pages,
                clean_eligible_before: self.count_clean_eligible(),
                action: ReclaimAction::FlushDirtyWithReserve,
                page_id: Some(pid),
            });
            flushed.push(pid);
        }
        Ok(flushed)
    }

    pub fn region_ledger(&self, region_id: u64) -> Option<&RegionMemoryLedger> {
        self.regions.get(&region_id)
    }

    pub fn decision_log(&self) -> &[ReclaimDecisionRecord] {
        &self.decision_log
    }
}

/// Cross-ISA accessed-bit sampling (`fos-dz8i`) modeling `x86_64` hardware PTE A-bit
/// vs `aarch64` software access-flag (`AF=0`) fault-and-rearm sampling!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsaSamplingMode {
    X86HardwarePteA,
    Aarch64SoftwareAfFault,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PteSampleEntry {
    pub page_id: u64,
    pub accessed_flag: bool,
    pub af_trap_count: u64,
}

#[derive(Clone, Debug)]
pub struct AccessedBitSampler {
    pub mode: IsaSamplingMode,
    entries: BTreeMap<u64, PteSampleEntry>,
}

impl AccessedBitSampler {
    pub fn new(mode: IsaSamplingMode, page_ids: &[u64]) -> Self {
        let mut entries = BTreeMap::new();
        for &pid in page_ids {
            entries.insert(
                pid,
                PteSampleEntry {
                    page_id: pid,
                    accessed_flag: false,
                    af_trap_count: 0,
                },
            );
        }
        Self { mode, entries }
    }

    pub fn simulate_memory_touch(&mut self, page_id: u64) -> bool {
        let Some(e) = self.entries.get_mut(&page_id) else {
            return false;
        };
        match self.mode {
            IsaSamplingMode::X86HardwarePteA => {
                // Hardware MMU sets PTE A-bit directly with zero software fault
                e.accessed_flag = true;
            }
            IsaSamplingMode::Aarch64SoftwareAfFault => {
                // When AF=0, first touch triggers one lightweight AF fault that sets AF=1
                if !e.accessed_flag {
                    e.af_trap_count += 1;
                    e.accessed_flag = true;
                }
            }
        }
        true
    }

    /// Sample all pages whose accessed flag is set, then rearm EVERY entry (`AF=0` / `A=0`)!
    pub fn sample_and_rearm(&mut self) -> Vec<u64> {
        let mut observed = Vec::new();
        for e in self.entries.values_mut() {
            if e.accessed_flag {
                observed.push(e.page_id);
                e.accessed_flag = false;
            }
        }
        observed
    }

    pub fn af_traps_for(&self, page_id: u64) -> u64 {
        self.entries.get(&page_id).map_or(0, |e| e.af_trap_count)
    }
}
