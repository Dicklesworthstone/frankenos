//! `LAB.04 G1 readiness` (`fos-qpdoa`: `fos-xrf8`, `fos-1t1z`, `fos-8mqw`):
//! Independent transition oracles for G1 runtime, synchronization, storage, and
//! driver boundaries (`plan §29.3`, `§9.8`, `FOS-INV-08`, `FOS-INV-25`, `FOS-INV-31`):
//!   - `fos-xrf8`: Driver IRQ arm/recheck + DMA buffer retirement handoff oracle
//!     (valid immediate poll & coalesced IRQ controls; seeded missed wake and
//!     pre-retirement DMA buffer recycle faults caught at first invalid transition).
//!   - `fos-1t1z`: Dirty-page census (`FOS-INV-31`), pager epoch order (`§9.8`),
//!     and cancel-bound / cancel-lane starvation (`FOS-INV-08`, `-25`) oracles
//!     (valid hand-worked traces + seeded faults caught at first invalid transition).
#![forbid(unsafe_code)]

use crate::VALID_PAGE_SIZES;
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G1OracleReport {
    pub unit: &'static str,
    pub case_id: &'static str,
    pub page_size: u32,
    pub expects_fault: bool,
    pub passed: bool,
    pub failing_step: Option<usize>,
    pub expected_fault: Option<&'static str>,
    pub observed_fault: Option<String>,
    pub expected_state: String,
    pub observed_state: String,
    pub step_count: usize,
    pub trace_sha256: String,
}

fn validate_page_size(page_size: u32) -> Result<(), String> {
    if VALID_PAGE_SIZES.contains(&page_size) {
        Ok(())
    } else {
        Err(format!(
            "unsupported page_size {page_size} (expected 4096 or 16384)"
        ))
    }
}

// ===========================================================================
// 1. `fos-xrf8` — Driver IRQ / Wake & DMA Ownership Handoff Oracle (§29.3)
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DmaBufState {
    HostOwned,
    DeviceOwned { desc_id: u64 },
    Retired { desc_id: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverEvent {
    SubmitDma { buf_id: u32, desc_id: u64 },
    DeviceComplete { buf_id: u32, desc_id: u64 },
    PollDrain { buf_id: u32, desc_id: u64 },
    ArmIrq { recheck_empty: bool },
    DeliverIrqWake { coalesced_count: u32 },
    WaitForIrq { woke: bool },
    RecycleBuffer { buf_id: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleViolation {
    pub step: usize,
    pub fault: &'static str,
    pub expected_state: String,
    pub observed_state: String,
}

pub fn check_driver_trace(events: &[DriverEvent]) -> Result<(), OracleViolation> {
    let mut bufs: BTreeMap<u32, DmaBufState> = BTreeMap::new();
    let mut completed_unpolled: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut irq_armed = false;
    let mut irq_pending = false;

    for (idx, ev) in events.iter().enumerate() {
        let step = idx + 1;
        match *ev {
            DriverEvent::SubmitDma { buf_id, desc_id } => {
                let st = bufs.get(&buf_id).copied().unwrap_or(DmaBufState::HostOwned);
                if matches!(st, DmaBufState::DeviceOwned { .. }) {
                    return Err(OracleViolation {
                        step,
                        fault: "DmaOwnershipViolation",
                        expected_state: format!("buf {buf_id} HostOwned/Retired before submit"),
                        observed_state: format!("buf {buf_id} already {st:?}"),
                    });
                }
                if let Some((&other_buf, _)) = bufs.iter().find(|&(&id, &state)| {
                    id != buf_id && state == DmaBufState::DeviceOwned { desc_id }
                }) {
                    return Err(OracleViolation {
                        step,
                        fault: "DmaOwnershipViolation",
                        expected_state: format!(
                            "active desc_id {desc_id} owned by at most one buffer"
                        ),
                        observed_state: format!(
                            "buf {buf_id} aliased active desc_id {desc_id} already owned by buf {other_buf}"
                        ),
                    });
                }
                bufs.insert(buf_id, DmaBufState::DeviceOwned { desc_id });
            }
            DriverEvent::DeviceComplete { buf_id, desc_id } => {
                let st = bufs.get(&buf_id).copied();
                if st != Some(DmaBufState::DeviceOwned { desc_id }) {
                    return Err(OracleViolation {
                        step,
                        fault: "DmaOwnershipViolation",
                        expected_state: format!("buf {buf_id} DeviceOwned(desc={desc_id})"),
                        observed_state: format!("buf {buf_id} state {st:?}"),
                    });
                }
                if !completed_unpolled.insert((buf_id, desc_id)) {
                    return Err(OracleViolation {
                        step,
                        fault: "DmaOwnershipViolation",
                        expected_state: format!(
                            "descriptor ({buf_id}, {desc_id}) completed at most once"
                        ),
                        observed_state: format!(
                            "duplicate DeviceComplete for ({buf_id}, {desc_id})"
                        ),
                    });
                }
                if irq_armed {
                    // Hardware delivers interrupt and disarms armed edge.
                    irq_pending = true;
                    irq_armed = false;
                }
            }
            DriverEvent::PollDrain { buf_id, desc_id } => {
                if !completed_unpolled.remove(&(buf_id, desc_id)) {
                    return Err(OracleViolation {
                        step,
                        fault: "DmaOwnershipViolation",
                        expected_state: format!("completed descriptor ({buf_id}, {desc_id})"),
                        observed_state: "descriptor not completed by device".to_string(),
                    });
                }
                bufs.insert(buf_id, DmaBufState::Retired { desc_id });
            }
            DriverEvent::ArmIrq { recheck_empty } => {
                if irq_pending {
                    return Err(OracleViolation {
                        step,
                        fault: "MissedProgress",
                        expected_state: "prior irq_pending drained before rearm".to_string(),
                        observed_state: "irq_pending still true on ArmIrq".to_string(),
                    });
                }
                if recheck_empty {
                    // Driver properly rechecked the completion queue after arming:
                    // if anything is already completed, driver sees it immediately rather than sleeping.
                    irq_armed = completed_unpolled.is_empty();
                } else {
                    // Driver armed without rechecking the queue (classic race window).
                    irq_armed = true;
                }
            }
            DriverEvent::DeliverIrqWake { coalesced_count } => {
                if !irq_pending {
                    return Err(OracleViolation {
                        step,
                        fault: "MissedProgress",
                        expected_state: "irq_pending=true before DeliverIrqWake".to_string(),
                        observed_state: format!(
                            "spurious wake with irq_pending=false and {} unpolled completion(s)",
                            completed_unpolled.len()
                        ),
                    });
                }
                if coalesced_count == 0
                    || usize::try_from(coalesced_count).unwrap_or(usize::MAX)
                        > completed_unpolled.len()
                {
                    return Err(OracleViolation {
                        step,
                        fault: "MissedProgress",
                        expected_state: format!(
                            "1 <= coalesced_count <= {}",
                            completed_unpolled.len()
                        ),
                        observed_state: format!("coalesced_count={coalesced_count}"),
                    });
                }
                irq_pending = false;
            }
            DriverEvent::WaitForIrq { woke } => {
                // Waiting while a completion is already queued and no wake arrives, or sleeping
                // with IRQs disarmed while DMA is in flight, is a missed-progress defect!
                if woke {
                    if !irq_pending {
                        return Err(OracleViolation {
                            step,
                            fault: "MissedProgress",
                            expected_state: "irq_pending=true when WaitForIrq reports woke=true"
                                .to_string(),
                            observed_state: "woke=true with irq_pending=false".to_string(),
                        });
                    }
                    irq_pending = false;
                } else {
                    let has_in_flight = bufs
                        .values()
                        .any(|s| matches!(s, DmaBufState::DeviceOwned { .. }));
                    if !completed_unpolled.is_empty()
                        || irq_pending
                        || (!irq_armed && has_in_flight)
                    {
                        return Err(OracleViolation {
                            step,
                            fault: "MissedProgress",
                            expected_state: "woke=true when completions/irq_pending exist, or irq_armed=true while DMA is in flight"
                                .to_string(),
                            observed_state: format!(
                                "woke=false with {} unpolled completion(s), irq_pending={irq_pending}, irq_armed={irq_armed}, in_flight={has_in_flight}",
                                completed_unpolled.len()
                            ),
                        });
                    }
                }
            }
            DriverEvent::RecycleBuffer { buf_id } => {
                let st = bufs.get(&buf_id).copied().unwrap_or(DmaBufState::HostOwned);
                match st {
                    DmaBufState::Retired { .. } | DmaBufState::HostOwned => {
                        bufs.insert(buf_id, DmaBufState::HostOwned);
                    }
                    DmaBufState::DeviceOwned { desc_id } => {
                        return Err(OracleViolation {
                            step,
                            fault: "DmaOwnershipViolation",
                            expected_state: format!("buf {buf_id} retired before host recycle"),
                            observed_state: format!(
                                "buf {buf_id} still DeviceOwned(desc={desc_id})"
                            ),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

// ===========================================================================
// 2. `fos-1t1z` — Dirty-Page Census Oracle (`FOS-INV-31`, §29.3)
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct PageRecord {
    dirty_gen: u64,
    retained_charge_bytes: u64,
    settled_gen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirtyEvent {
    MarkDirty {
        page_id: u64,
        new_gen: u64,
    },
    IssueTicket {
        page_id: u64,
        ticket_gen: u64,
    },
    CompleteWriteback {
        page_id: u64,
        ticket_gen: u64,
        clears_dirty: bool,
    },
    SyncRange {
        pages: Vec<u64>,
        claims_durable: bool,
    },
    DropRetainedCharge {
        page_id: u64,
        protected_settled: bool,
        loss_recorded: bool,
    },
}

pub fn check_dirty_page_census_trace(
    page_size: u32,
    events: &[DirtyEvent],
) -> Result<(), OracleViolation> {
    if !VALID_PAGE_SIZES.contains(&page_size) {
        return Err(OracleViolation {
            step: 0,
            fault: "DirtyPageCensus",
            expected_state: "page_size in [4096, 16384]".to_string(),
            observed_state: format!("unsupported page_size {page_size}"),
        });
    }
    let mut pages: BTreeMap<u64, PageRecord> = BTreeMap::new();
    let mut issued_tickets: BTreeSet<(u64, u64)> = BTreeSet::new();
    let page_bytes = u64::from(page_size);

    for (idx, ev) in events.iter().enumerate() {
        let step = idx + 1;
        match ev {
            DirtyEvent::MarkDirty { page_id, new_gen } => {
                let rec = pages.entry(*page_id).or_insert(PageRecord {
                    dirty_gen: 0,
                    retained_charge_bytes: 0,
                    settled_gen: 0,
                });
                if *new_gen <= rec.dirty_gen {
                    return Err(OracleViolation {
                        step,
                        fault: "DirtyPageCensus",
                        expected_state: format!("new_gen > {}", rec.dirty_gen),
                        observed_state: format!("new_gen={new_gen}"),
                    });
                }
                rec.dirty_gen = *new_gen;
                rec.retained_charge_bytes = page_bytes;
            }
            DirtyEvent::IssueTicket {
                page_id,
                ticket_gen,
            } => {
                let (cur, settled) = pages
                    .get(page_id)
                    .map_or((0, 0), |r| (r.dirty_gen, r.settled_gen));
                if cur == 0 || *ticket_gen == 0 || *ticket_gen <= settled || *ticket_gen > cur {
                    return Err(OracleViolation {
                        step,
                        fault: "DirtyPageCensus",
                        expected_state: format!(
                            "dirty page {page_id} with {settled} < ticket_gen <= {cur}"
                        ),
                        observed_state: format!(
                            "ticket_gen={ticket_gen} with settled_gen={settled}, dirty_gen={cur}"
                        ),
                    });
                }
                if !issued_tickets.insert((*page_id, *ticket_gen)) {
                    return Err(OracleViolation {
                        step,
                        fault: "DirtyPageCensus",
                        expected_state: format!(
                            "unique writeback ticket ({page_id}, {ticket_gen})"
                        ),
                        observed_state: format!(
                            "duplicate issued writeback ticket ({page_id}, {ticket_gen})"
                        ),
                    });
                }
            }
            DirtyEvent::CompleteWriteback {
                page_id,
                ticket_gen,
                clears_dirty,
            } => {
                if !issued_tickets.remove(&(*page_id, *ticket_gen)) {
                    return Err(OracleViolation {
                        step,
                        fault: "DirtyPageCensus",
                        expected_state: format!("issued ticket ({page_id}, {ticket_gen})"),
                        observed_state: "unissued or duplicate writeback ticket".to_string(),
                    });
                }
                let rec = pages.get_mut(page_id).ok_or_else(|| OracleViolation {
                    step,
                    fault: "DirtyPageCensus",
                    expected_state: format!("tracked page {page_id}"),
                    observed_state: "unknown page".to_string(),
                })?;
                if *clears_dirty {
                    // FOS-INV-31: a stale ticket MUST NEVER clear a newer dirty generation!
                    if *ticket_gen < rec.dirty_gen {
                        return Err(OracleViolation {
                            step,
                            fault: "DirtyPageCensus",
                            expected_state: format!(
                                "stale ticket gen {} refuses to clear newer dirty gen {}",
                                ticket_gen, rec.dirty_gen
                            ),
                            observed_state: format!(
                                "stale ticket gen {} cleared dirty gen {}",
                                ticket_gen, rec.dirty_gen
                            ),
                        });
                    }
                    rec.settled_gen = rec.dirty_gen;
                    rec.retained_charge_bytes = 0;
                } else {
                    // Stale ticket leaves retained charge intact iff a newer dirty generation
                    // remains unsettled; if the newer generation already settled out-of-order,
                    // retained charge is legitimately 0.
                    let expected_charge = if rec.settled_gen < rec.dirty_gen {
                        page_bytes
                    } else {
                        0
                    };
                    if rec.retained_charge_bytes != expected_charge {
                        return Err(OracleViolation {
                            step,
                            fault: "DirtyPageCensus",
                            expected_state: format!("retained_charge_bytes={expected_charge}"),
                            observed_state: format!(
                                "retained_charge_bytes={}",
                                rec.retained_charge_bytes
                            ),
                        });
                    }
                }
            }
            DirtyEvent::SyncRange {
                pages: range_pages,
                claims_durable,
            } => {
                if *claims_durable {
                    for pid in range_pages {
                        let Some(rec) = pages.get(pid) else {
                            return Err(OracleViolation {
                                step,
                                fault: "DirtyPageCensus",
                                expected_state: format!("page {pid} covered and settled"),
                                observed_state: format!("coverage gap on unrecorded page {pid}"),
                            });
                        };
                        if rec.settled_gen < rec.dirty_gen || rec.retained_charge_bytes != 0 {
                            return Err(OracleViolation {
                                step,
                                fault: "DirtyPageCensus",
                                expected_state: format!(
                                    "page {pid} settled_gen == dirty_gen ({})",
                                    rec.dirty_gen
                                ),
                                observed_state: format!(
                                    "coverage gap: page {pid} settled_gen={} < dirty_gen={} retained_bytes={}",
                                    rec.settled_gen, rec.dirty_gen, rec.retained_charge_bytes
                                ),
                            });
                        }
                    }
                }
            }
            DirtyEvent::DropRetainedCharge {
                page_id,
                protected_settled,
                loss_recorded,
            } => {
                let rec = pages.get_mut(page_id).ok_or_else(|| OracleViolation {
                    step,
                    fault: "DirtyPageCensus",
                    expected_state: format!("tracked page {page_id}"),
                    observed_state: "unknown page".to_string(),
                })?;
                let actually_settled = rec.settled_gen >= rec.dirty_gen;
                if (*protected_settled && !actually_settled)
                    || (rec.retained_charge_bytes > 0 && !actually_settled && !*loss_recorded)
                {
                    return Err(OracleViolation {
                        step,
                        fault: "DirtyPageCensus",
                        expected_state:
                            "settled_gen >= dirty_gen (protected_settled) or loss_recorded=true before dropping charge"
                                .to_string(),
                        observed_state: format!(
                            "page {page_id} dropped {} retained bytes with settled_gen={} < dirty_gen={}, protected_settled={}, loss_recorded={}",
                            rec.retained_charge_bytes,
                            rec.settled_gen,
                            rec.dirty_gen,
                            protected_settled,
                            loss_recorded
                        ),
                    });
                }
                rec.retained_charge_bytes = 0;
            }
        }
    }
    Ok(())
}

// ===========================================================================
// 3. `fos-1t1z` — Pager Epoch Order Oracle (`§9.8`, §29.3)
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochObs {
    pub staged: u64,
    pub visible: u64,
    pub durable: u64,
}

pub fn check_epoch_order_trace(observations: &[EpochObs]) -> Result<(), OracleViolation> {
    let mut prev = EpochObs {
        staged: 0,
        visible: 0,
        durable: 0,
    };
    for (idx, obs) in observations.iter().enumerate() {
        let step = idx + 1;
        if !(obs.staged >= obs.visible && obs.visible >= obs.durable) {
            return Err(OracleViolation {
                step,
                fault: "EpochOrder",
                expected_state: "staged >= visible >= durable".to_string(),
                observed_state: format!(
                    "staged={} visible={} durable={}",
                    obs.staged, obs.visible, obs.durable
                ),
            });
        }
        if obs.staged < prev.staged || obs.visible < prev.visible || obs.durable < prev.durable {
            return Err(OracleViolation {
                step,
                fault: "EpochOrder",
                expected_state: format!(
                    "monotonic >= ({}, {}, {})",
                    prev.staged, prev.visible, prev.durable
                ),
                observed_state: format!(
                    "regressed to ({}, {}, {})",
                    obs.staged, obs.visible, obs.durable
                ),
            });
        }
        prev = *obs;
    }
    Ok(())
}

// ===========================================================================
// 4. `fos-1t1z` — Cancel-Bound & Cancel-Lane Starvation Oracle (`FOS-INV-08`, `-25`)
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelEvent {
    RequestCancel {
        cleanup_budget: u64,
        starvation_bound: u32,
    },
    DispatchLane {
        is_cancel_lane: bool,
        cleanup_cost: u64,
    },
    ForcedFinalize,
    CleanFinalize,
}

pub fn check_cancel_bound_trace(events: &[CancelEvent]) -> Result<(), OracleViolation> {
    let mut cancel_active = false;
    let mut cleanup_budget = 0u64;
    let mut cleanup_spent = 0u128;
    let mut starvation_bound = 0u32;
    let mut consecutive_non_cancel = 0u64;
    let mut closed = false;

    for (idx, ev) in events.iter().enumerate() {
        let step = idx + 1;
        match *ev {
            CancelEvent::RequestCancel {
                cleanup_budget: cb,
                starvation_bound: sb,
            } => {
                if cancel_active {
                    return Err(OracleViolation {
                        step,
                        fault: "CancelBound",
                        expected_state: "prior cancellation finalized before new RequestCancel"
                            .to_string(),
                        observed_state: format!(
                            "overlapping RequestCancel while cancel_active=true (cleanup_spent={cleanup_spent}, consecutive_non_cancel={consecutive_non_cancel})"
                        ),
                    });
                }
                cancel_active = true;
                cleanup_budget = cb;
                cleanup_spent = 0;
                starvation_bound = sb;
                consecutive_non_cancel = 0;
                closed = false;
            }
            CancelEvent::DispatchLane {
                is_cancel_lane,
                cleanup_cost,
            } => {
                if closed {
                    return Err(OracleViolation {
                        step,
                        fault: "CancelBound",
                        expected_state: "no dispatch after closed".to_string(),
                        observed_state: "dispatched after finalization".to_string(),
                    });
                }
                if is_cancel_lane {
                    if !cancel_active {
                        return Err(OracleViolation {
                            step,
                            fault: "CancelBound",
                            expected_state: "active cancellation before cancel-lane dispatch"
                                .to_string(),
                            observed_state: format!(
                                "cancel-lane dispatch with cancel_active=false (cleanup_cost={cleanup_cost})"
                            ),
                        });
                    }
                    consecutive_non_cancel = 0;
                    cleanup_spent = cleanup_spent.saturating_add(u128::from(cleanup_cost));
                    if cleanup_spent > u128::from(cleanup_budget) {
                        return Err(OracleViolation {
                            step,
                            fault: "CancelBound",
                            expected_state: format!(
                                "cleanup_spent <= {cleanup_budget} or ForcedFinalize triggered"
                            ),
                            observed_state: format!(
                                "cleanup_spent={cleanup_spent} exceeded budget {cleanup_budget} without forced finalization"
                            ),
                        });
                    }
                } else {
                    if cleanup_cost != 0 {
                        return Err(OracleViolation {
                            step,
                            fault: "CancelBound",
                            expected_state: "cleanup_cost == 0 on non-cancel lane".to_string(),
                            observed_state: format!(
                                "non-cancel lane billed cleanup_cost={cleanup_cost}"
                            ),
                        });
                    }
                    if cancel_active {
                        consecutive_non_cancel = consecutive_non_cancel.saturating_add(1);
                        if consecutive_non_cancel > u64::from(starvation_bound) {
                            return Err(OracleViolation {
                                step,
                                fault: "CancelBound",
                                expected_state: format!(
                                    "cancel lane dispatched within starvation_bound={starvation_bound}"
                                ),
                                observed_state: format!(
                                    "cancel lane starved for {consecutive_non_cancel} consecutive non-cancel dispatches"
                                ),
                            });
                        }
                    }
                }
            }
            CancelEvent::ForcedFinalize => {
                if !cancel_active {
                    return Err(OracleViolation {
                        step,
                        fault: "CancelBound",
                        expected_state: "active cancellation before ForcedFinalize".to_string(),
                        observed_state: format!(
                            "ForcedFinalize with cancel_active=false (closed={closed})"
                        ),
                    });
                }
                cancel_active = false;
                closed = true;
            }
            CancelEvent::CleanFinalize => {
                if !cancel_active {
                    return Err(OracleViolation {
                        step,
                        fault: "CancelBound",
                        expected_state: "active cancellation before CleanFinalize".to_string(),
                        observed_state: format!(
                            "CleanFinalize with cancel_active=false (closed={closed})"
                        ),
                    });
                }
                if cleanup_spent > u128::from(cleanup_budget) {
                    return Err(OracleViolation {
                        step,
                        fault: "CancelBound",
                        expected_state: format!("cleanup_spent <= {cleanup_budget}"),
                        observed_state: format!(
                            "clean finalize attempted with cleanup_spent={cleanup_spent}"
                        ),
                    });
                }
                cancel_active = false;
                closed = true;
            }
        }
    }
    if cancel_active {
        return Err(OracleViolation {
            step: events.len(),
            fault: "CancelBound",
            expected_state: "cancellation finalized by CleanFinalize or ForcedFinalize".to_string(),
            observed_state: format!(
                "trace ended with cancel_active=true (cleanup_spent={cleanup_spent}, closed={closed})"
            ),
        });
    }
    Ok(())
}

// ===========================================================================
// Frozen Hand-Worked Cases (`fos-8mqw` joins `fos-xrf8` and `fos-1t1z`)
// ===========================================================================

pub const FROZEN_G1_CASE_IDS: &[&str] = &[
    "fos-xrf8-valid-immediate-poll",
    "fos-xrf8-valid-coalesced-irq",
    "fos-xrf8-fault-missed-irq-wake",
    "fos-xrf8-fault-stale-dma-recycle",
    "fos-1t1z-valid-dirty-census-4k",
    "fos-1t1z-valid-dirty-census-16k",
    "fos-1t1z-fault-stale-ticket-clears-new-gen-4k",
    "fos-1t1z-fault-stale-ticket-clears-new-gen-16k",
    "fos-1t1z-fault-sync-crosses-coverage-gap",
    "fos-1t1z-fault-retained-charge-lost",
    "fos-1t1z-valid-epoch-order",
    "fos-1t1z-fault-epoch-order-violation",
    "fos-1t1z-valid-cancel-bound",
    "fos-1t1z-fault-cancel-budget-overrun",
    "fos-1t1z-fault-cancel-lane-starved",
];

fn report_from_result(
    unit: &'static str,
    case_id: &'static str,
    page_size: u32,
    expected_fault: Option<&'static str>,
    expected_step: Option<usize>,
    step_count: usize,
    res: Result<(), OracleViolation>,
) -> G1OracleReport {
    let expects_fault = expected_fault.is_some();
    let (passed, failing_step, observed_fault, expected_state, observed_state) = match res {
        Ok(()) => (
            !expects_fault,
            None,
            None,
            if expects_fault {
                format!(
                    "expected fault {:?} at step {:?}",
                    expected_fault, expected_step
                )
            } else {
                "clean trace passes".to_string()
            },
            "clean trace passed".to_string(),
        ),
        Err(v) => {
            let fault_match = expected_fault == Some(v.fault);
            let step_match = expected_step.is_none_or(|s| s == v.step);
            (
                expects_fault && fault_match && step_match,
                Some(v.step),
                Some(v.fault.to_string()),
                v.expected_state,
                v.observed_state,
            )
        }
    };
    let digest_input = format!(
        "lab04-g1|{unit}|{case_id}|page={page_size}|steps={step_count}|fail_step={failing_step:?}|obs={observed_fault:?}"
    );
    G1OracleReport {
        unit,
        case_id,
        page_size,
        expects_fault,
        passed,
        failing_step,
        expected_fault,
        observed_fault,
        expected_state,
        observed_state,
        step_count,
        trace_sha256: sha256_hex(digest_input.as_bytes()),
    }
}

pub fn run_g1_case(case_id: &str) -> Result<G1OracleReport, String> {
    match case_id {
        "fos-xrf8-valid-immediate-poll" => {
            let trace = [
                DriverEvent::SubmitDma {
                    buf_id: 1,
                    desc_id: 10,
                },
                DriverEvent::DeviceComplete {
                    buf_id: 1,
                    desc_id: 10,
                },
                DriverEvent::PollDrain {
                    buf_id: 1,
                    desc_id: 10,
                },
                DriverEvent::RecycleBuffer { buf_id: 1 },
            ];
            Ok(report_from_result(
                "fos-xrf8",
                "fos-xrf8-valid-immediate-poll",
                4096,
                None,
                None,
                trace.len(),
                check_driver_trace(&trace),
            ))
        }
        "fos-xrf8-valid-coalesced-irq" => {
            let trace = [
                DriverEvent::SubmitDma {
                    buf_id: 1,
                    desc_id: 11,
                },
                DriverEvent::SubmitDma {
                    buf_id: 2,
                    desc_id: 12,
                },
                DriverEvent::ArmIrq {
                    recheck_empty: true,
                },
                DriverEvent::DeviceComplete {
                    buf_id: 1,
                    desc_id: 11,
                },
                DriverEvent::DeviceComplete {
                    buf_id: 2,
                    desc_id: 12,
                },
                DriverEvent::DeliverIrqWake { coalesced_count: 2 },
                DriverEvent::PollDrain {
                    buf_id: 1,
                    desc_id: 11,
                },
                DriverEvent::PollDrain {
                    buf_id: 2,
                    desc_id: 12,
                },
                DriverEvent::RecycleBuffer { buf_id: 1 },
                DriverEvent::RecycleBuffer { buf_id: 2 },
            ];
            Ok(report_from_result(
                "fos-xrf8",
                "fos-xrf8-valid-coalesced-irq",
                4096,
                None,
                None,
                trace.len(),
                check_driver_trace(&trace),
            ))
        }
        "fos-xrf8-fault-missed-irq-wake" => {
            // Completion arrives before ArmIrq without recheck; WaitForIrq sleeps forever -> step 4!
            let trace = [
                DriverEvent::SubmitDma {
                    buf_id: 1,
                    desc_id: 20,
                },
                DriverEvent::DeviceComplete {
                    buf_id: 1,
                    desc_id: 20,
                },
                DriverEvent::ArmIrq {
                    recheck_empty: false,
                },
                DriverEvent::WaitForIrq { woke: false },
            ];
            Ok(report_from_result(
                "fos-xrf8",
                "fos-xrf8-fault-missed-irq-wake",
                4096,
                Some("MissedProgress"),
                Some(4),
                trace.len(),
                check_driver_trace(&trace),
            ))
        }
        "fos-xrf8-fault-stale-dma-recycle" => {
            // Buffer recycled while device still owns descriptor -> step 2!
            let trace = [
                DriverEvent::SubmitDma {
                    buf_id: 7,
                    desc_id: 30,
                },
                DriverEvent::RecycleBuffer { buf_id: 7 },
                DriverEvent::DeviceComplete {
                    buf_id: 7,
                    desc_id: 30,
                },
            ];
            Ok(report_from_result(
                "fos-xrf8",
                "fos-xrf8-fault-stale-dma-recycle",
                4096,
                Some("DmaOwnershipViolation"),
                Some(2),
                trace.len(),
                check_driver_trace(&trace),
            ))
        }
        "fos-1t1z-valid-dirty-census-4k" | "fos-1t1z-valid-dirty-census-16k" => {
            let page_size = if case_id.ends_with("16k") {
                16384
            } else {
                4096
            };
            validate_page_size(page_size)?;
            let trace = [
                DirtyEvent::MarkDirty {
                    page_id: 0,
                    new_gen: 1,
                },
                DirtyEvent::IssueTicket {
                    page_id: 0,
                    ticket_gen: 1,
                },
                DirtyEvent::MarkDirty {
                    page_id: 0,
                    new_gen: 2,
                },
                // Stale ticket refuses to clear gen 2
                DirtyEvent::CompleteWriteback {
                    page_id: 0,
                    ticket_gen: 1,
                    clears_dirty: false,
                },
                DirtyEvent::IssueTicket {
                    page_id: 0,
                    ticket_gen: 2,
                },
                DirtyEvent::CompleteWriteback {
                    page_id: 0,
                    ticket_gen: 2,
                    clears_dirty: true,
                },
                DirtyEvent::SyncRange {
                    pages: vec![0],
                    claims_durable: true,
                },
            ];
            let id = if page_size == 16384 {
                "fos-1t1z-valid-dirty-census-16k"
            } else {
                "fos-1t1z-valid-dirty-census-4k"
            };
            Ok(report_from_result(
                "fos-1t1z",
                id,
                page_size,
                None,
                None,
                trace.len(),
                check_dirty_page_census_trace(page_size, &trace),
            ))
        }
        "fos-1t1z-fault-stale-ticket-clears-new-gen-4k"
        | "fos-1t1z-fault-stale-ticket-clears-new-gen-16k" => {
            let page_size = if case_id.ends_with("16k") {
                16384
            } else {
                4096
            };
            validate_page_size(page_size)?;
            let trace = [
                DirtyEvent::MarkDirty {
                    page_id: 0,
                    new_gen: 1,
                },
                DirtyEvent::IssueTicket {
                    page_id: 0,
                    ticket_gen: 1,
                },
                DirtyEvent::MarkDirty {
                    page_id: 0,
                    new_gen: 2,
                },
                // Seeded defect: stale ticket gen 1 clears gen 2 at step 4!
                DirtyEvent::CompleteWriteback {
                    page_id: 0,
                    ticket_gen: 1,
                    clears_dirty: true,
                },
            ];
            let id = if page_size == 16384 {
                "fos-1t1z-fault-stale-ticket-clears-new-gen-16k"
            } else {
                "fos-1t1z-fault-stale-ticket-clears-new-gen-4k"
            };
            Ok(report_from_result(
                "fos-1t1z",
                id,
                page_size,
                Some("DirtyPageCensus"),
                Some(4),
                trace.len(),
                check_dirty_page_census_trace(page_size, &trace),
            ))
        }
        "fos-1t1z-fault-sync-crosses-coverage-gap" => {
            let trace = [
                DirtyEvent::MarkDirty {
                    page_id: 0,
                    new_gen: 1,
                },
                DirtyEvent::MarkDirty {
                    page_id: 1,
                    new_gen: 1,
                },
                DirtyEvent::IssueTicket {
                    page_id: 0,
                    ticket_gen: 1,
                },
                DirtyEvent::CompleteWriteback {
                    page_id: 0,
                    ticket_gen: 1,
                    clears_dirty: true,
                },
                // Seeded defect: sync claims durable across unsettled page 1 at step 5!
                DirtyEvent::SyncRange {
                    pages: vec![0, 1],
                    claims_durable: true,
                },
            ];
            Ok(report_from_result(
                "fos-1t1z",
                "fos-1t1z-fault-sync-crosses-coverage-gap",
                4096,
                Some("DirtyPageCensus"),
                Some(5),
                trace.len(),
                check_dirty_page_census_trace(4096, &trace),
            ))
        }
        "fos-1t1z-fault-retained-charge-lost" => {
            let trace = [
                DirtyEvent::MarkDirty {
                    page_id: 3,
                    new_gen: 1,
                },
                // Seeded defect: drops retained charge without settlement or recorded loss at step 2!
                DirtyEvent::DropRetainedCharge {
                    page_id: 3,
                    protected_settled: false,
                    loss_recorded: false,
                },
            ];
            Ok(report_from_result(
                "fos-1t1z",
                "fos-1t1z-fault-retained-charge-lost",
                4096,
                Some("DirtyPageCensus"),
                Some(2),
                trace.len(),
                check_dirty_page_census_trace(4096, &trace),
            ))
        }
        "fos-1t1z-valid-epoch-order" => {
            let trace = [
                EpochObs {
                    staged: 1,
                    visible: 0,
                    durable: 0,
                },
                EpochObs {
                    staged: 2,
                    visible: 2,
                    durable: 0,
                },
                EpochObs {
                    staged: 3,
                    visible: 2,
                    durable: 1,
                },
                EpochObs {
                    staged: 3,
                    visible: 3,
                    durable: 3,
                },
            ];
            Ok(report_from_result(
                "fos-1t1z",
                "fos-1t1z-valid-epoch-order",
                4096,
                None,
                None,
                trace.len(),
                check_epoch_order_trace(&trace),
            ))
        }
        "fos-1t1z-fault-epoch-order-violation" => {
            let trace = [
                EpochObs {
                    staged: 2,
                    visible: 1,
                    durable: 0,
                },
                EpochObs {
                    staged: 2,
                    visible: 2,
                    durable: 1,
                },
                // Seeded defect: durable=3 > visible=2 at step 3!
                EpochObs {
                    staged: 3,
                    visible: 2,
                    durable: 3,
                },
            ];
            Ok(report_from_result(
                "fos-1t1z",
                "fos-1t1z-fault-epoch-order-violation",
                4096,
                Some("EpochOrder"),
                Some(3),
                trace.len(),
                check_epoch_order_trace(&trace),
            ))
        }
        "fos-1t1z-valid-cancel-bound" => {
            let trace = [
                CancelEvent::RequestCancel {
                    cleanup_budget: 5,
                    starvation_bound: 2,
                },
                CancelEvent::DispatchLane {
                    is_cancel_lane: false,
                    cleanup_cost: 0,
                },
                CancelEvent::DispatchLane {
                    is_cancel_lane: true,
                    cleanup_cost: 3,
                },
                CancelEvent::DispatchLane {
                    is_cancel_lane: true,
                    cleanup_cost: 2,
                },
                CancelEvent::CleanFinalize,
                // Second cancellation exercising bounded ForcedFinalize path
                CancelEvent::RequestCancel {
                    cleanup_budget: 4,
                    starvation_bound: 1,
                },
                CancelEvent::DispatchLane {
                    is_cancel_lane: true,
                    cleanup_cost: 4,
                },
                CancelEvent::ForcedFinalize,
            ];
            Ok(report_from_result(
                "fos-1t1z",
                "fos-1t1z-valid-cancel-bound",
                4096,
                None,
                None,
                trace.len(),
                check_cancel_bound_trace(&trace),
            ))
        }
        "fos-1t1z-fault-cancel-budget-overrun" => {
            let trace = [
                CancelEvent::RequestCancel {
                    cleanup_budget: 4,
                    starvation_bound: 2,
                },
                CancelEvent::DispatchLane {
                    is_cancel_lane: true,
                    cleanup_cost: 3,
                },
                // Seeded defect: spent=6 > budget=4 without ForcedFinalize at step 3!
                CancelEvent::DispatchLane {
                    is_cancel_lane: true,
                    cleanup_cost: 3,
                },
            ];
            Ok(report_from_result(
                "fos-1t1z",
                "fos-1t1z-fault-cancel-budget-overrun",
                4096,
                Some("CancelBound"),
                Some(3),
                trace.len(),
                check_cancel_bound_trace(&trace),
            ))
        }
        "fos-1t1z-fault-cancel-lane-starved" => {
            let trace = [
                CancelEvent::RequestCancel {
                    cleanup_budget: 5,
                    starvation_bound: 2,
                },
                CancelEvent::DispatchLane {
                    is_cancel_lane: false,
                    cleanup_cost: 0,
                },
                CancelEvent::DispatchLane {
                    is_cancel_lane: false,
                    cleanup_cost: 0,
                },
                // Seeded defect: 3rd consecutive non-cancel dispatch exceeds starvation_bound=2 at step 4!
                CancelEvent::DispatchLane {
                    is_cancel_lane: false,
                    cleanup_cost: 0,
                },
            ];
            Ok(report_from_result(
                "fos-1t1z",
                "fos-1t1z-fault-cancel-lane-starved",
                4096,
                Some("CancelBound"),
                Some(4),
                trace.len(),
                check_cancel_bound_trace(&trace),
            ))
        }
        other => Err(format!("unknown LAB.04 G1 readiness case `{other}`")),
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn check_cancel_bound_rejects_unfinalized_active_cancellation() {
        let hung = [
            CancelEvent::RequestCancel {
                cleanup_budget: 5,
                starvation_bound: 2,
            },
            CancelEvent::DispatchLane {
                is_cancel_lane: true,
                cleanup_cost: 2,
            },
        ];
        let err = check_cancel_bound_trace(&hung).expect_err("hung cancel must fail FOS-INV-08");
        assert_eq!(err.fault, "CancelBound");
        assert_eq!(err.step, hung.len());
    }
}
