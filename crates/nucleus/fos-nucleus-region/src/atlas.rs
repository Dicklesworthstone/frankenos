//! `STA.03 G1` (`fos-c0vum`: `fos-0n0w`, `fos-75i1`, `fos-8m3d`, `fos-ac8w`,
//! `fos-gcl9`, `fos-ho0r`, `fos-nwc7`, `fos-fmnk`):
//! Atlas service, deterministic projector, single-appender transactor, and
//! compiled scope-first query execution (`§20.3`, `§20.5`, `DEC-42`,
//! `FOS-INV-14`, `FOS-INV-15`, `FOS-INV-32`):
//! - Atomic Witness batch projection with mid-batch crash/cancel rollback and
//!   clean-replay canonical digest equality (`fos-0n0w`, `fos-8m3d`, `fos-gcl9`).
//! - Authoritative transactor validating strictly against its own reconciled
//!   in-memory copy (never lagging projections), guaranteeing at most one
//!   conflicting conditional commit across lost Sync reply and appender
//!   takeover (`fos-75i1`).
//! - Never-skippable authority schema-version enforcement halting before
//!   advancing `applied_seq` even when tagged with a forged optional hint
//!   (`fos-ac8w`).
//! - Physical scope-first partitioning (`ZonePartition`) compiling caller
//!   visibility BEFORE join, aggregate, predicate evaluation, and budget
//!   counting so hidden rows and poisoned hidden payloads NEVER leak into
//!   counts, joins, errors, or resource costs (`fos-ho0r`, `fos-nwc7`), plus
//!   unconditional refusal of non-`SELECT` statements.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

pub const SUPPORTED_SCHEMA_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtlasError {
    OutOfMemory,
    InvalidConfig,
    SequenceGap,
    /// The query is about a time that the replica's log no longer covers.
    HistoryLost,
    BatchAborted,
    ProjectorHalted,
    NeverSkippableUnknownVersion,
    NonSelectStatementRefused,
    QueryBudgetExceeded,
    PredicateTrapTriggered,
    FencedAppender,
    StaleOwnerGeneration,
    ConflictingPayload,
    SyncReplyLost,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtlasRecordKind {
    RowUpsert,
    RowDelete,
    Intent,
    Permit,
    Receipt,
    PolicyChange,
    PrincipalChange,
    ApprovalChange,
    ContainmentChange,
    LeaseChange,
    SchemaMigration,
    OptionalTelemetry,
}

impl AtlasRecordKind {
    /// Authority records, migrations, and row mutations are NEVER skippable (`§20.3`, `fos-ac8w`)!
    pub const fn is_never_skippable(self) -> bool {
        !matches!(self, Self::OptionalTelemetry)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtlasLogRecord {
    pub seq: u64,
    pub schema_ver: u16,
    pub kind: AtlasRecordKind,
    pub optional_hint: bool,
    pub row_id: u64,
    pub zone_id: u32,
    pub principal_id: u32,
    pub label_level: u8,
    pub join_key: u64,
    pub value: u64,
    pub poison_predicate: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtlasRow {
    pub row_id: u64,
    pub zone_id: u32,
    pub principal_id: u32,
    pub label_level: u8,
    pub join_key: u64,
    pub value: u64,
    pub valid_from_seq: u64,
    pub valid_to_seq: Option<u64>,
    pub poison_predicate: bool,
}

/// Physical scope partition keyed by `zone_id` (`FOS-INV-32`): unauthorized zones are never scanned!
struct ZonePartition {
    zone_id: u32,
    rows: FallibleVec<AtlasRow>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementKind {
    Select,
    Insert,
    Update,
    Delete,
    Pragma,
    Attach,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerScope {
    pub allowed_zone: u32,
    pub max_label: u8,
    pub budget_rows: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryResult {
    pub visible_count: usize,
    pub join_match_count: usize,
    pub value_sum: u64,
    pub scanned_cost: usize,
    pub cut_seq: u64,
    /// The oldest record that the replica could have known, 1 in a whole log.
    pub first_seq: u64,
    /// Records are missing from the replica, whatever the caller may see: the
    /// answer is about those from `first_seq` to `cut_seq`, and no others.
    pub incomplete: bool,
}

fn mix_u64(mut acc: u64, v: u64) -> u64 {
    acc ^= v.wrapping_add(0x9E37_79B9_7F4A_7C15);
    acc = acc.rotate_left(29).wrapping_mul(0x94D0_49BB_1331_11EB);
    acc ^ (acc >> 31)
}

fn hash_record(prev_hash: u64, rec: &AtlasLogRecord) -> u64 {
    let mut h = mix_u64(prev_hash, rec.seq);
    h = mix_u64(h, u64::from(rec.schema_ver));
    h = mix_u64(h, rec.kind as u64);
    h = mix_u64(h, rec.row_id);
    h = mix_u64(h, u64::from(rec.zone_id));
    h = mix_u64(h, u64::from(rec.label_level));
    h = mix_u64(h, rec.join_key);
    mix_u64(h, rec.value)
}

/// Deterministic Atlas projector and physically scope-partitioned read replica (`STA.03`).
pub struct AtlasReplica {
    /// The records up to this one were gone before the replica was built.
    base_seq: u64,
    applied_seq: u64,
    chain_hash: u64,
    halted: bool,
    meta_skips: u64,
    incomplete: bool,
    partitions: FallibleVec<ZonePartition>,
}

impl AtlasReplica {
    pub const fn new() -> Self {
        Self::after(0)
    }

    /// A replica of a log that keeps only its newest records, all those after
    /// `base_seq`. It is incomplete, and refuses a query about a time before
    /// the first of them. The time right after `base_seq` is such a time: what
    /// was there then is gone as well (`fos-z2sjt`).
    pub const fn after(base_seq: u64) -> Self {
        Self {
            base_seq,
            applied_seq: base_seq,
            chain_hash: 0xA71A_5000_0000_0001,
            halted: false,
            meta_skips: 0,
            incomplete: base_seq > 0,
            partitions: FallibleVec::new(),
        }
    }

    pub const fn applied_seq(&self) -> u64 {
        self.applied_seq
    }

    /// The oldest record that the replica can have, 1 in a whole log.
    pub const fn first_seq(&self) -> u64 {
        self.base_seq + 1
    }

    pub const fn chain_hash(&self) -> u64 {
        self.chain_hash
    }

    pub const fn is_halted(&self) -> bool {
        self.halted
    }

    pub const fn meta_skips(&self) -> u64 {
        self.meta_skips
    }

    pub const fn is_incomplete(&self) -> bool {
        self.incomplete
    }

    pub const fn lag(&self, witness_head_seq: u64) -> u64 {
        witness_head_seq.saturating_sub(self.applied_seq)
    }

    /// Apply a Witness batch atomically (`fos-0n0w`, `fos-8m3d`, `fos-ac8w`, `fos-gcl9`).
    /// - If `cut_at_step == Some(k)` (simulated mid-batch crash or cancellation), rolls back cleanly
    ///   leaving `applied_seq` untouched and ZERO partial rows exposed!
    /// - If any never-skippable record carries an unknown `schema_ver > SUPPORTED_SCHEMA_VERSION`
    ///   (even with a forged `optional_hint == true`), halts the projector BEFORE advancing
    ///   `applied_seq`!
    pub fn apply_batch_with_cut(
        &mut self,
        batch: &[AtlasLogRecord],
        cut_at_step: Option<usize>,
        budget: &mut AllocBudget,
    ) -> Result<u64, AtlasError> {
        if self.halted {
            return Err(AtlasError::ProjectorHalted);
        }
        if batch.is_empty() {
            return Ok(self.applied_seq);
        }
        // Phase 1: Validate entire batch into private staged buffer BEFORE mutating live state!
        let mut expected_seq = self.applied_seq + 1;
        let mut next_hash = self.chain_hash;
        let mut skips_delta = 0u64;
        let mut staged: FallibleVec<AtlasLogRecord> =
            FallibleVec::try_with_capacity(batch.len(), budget)
                .map_err(|_| AtlasError::OutOfMemory)?;

        for (idx, rec) in batch.iter().enumerate() {
            if let Some(cut) = cut_at_step
                && idx == cut
            {
                // Mid-batch crash or cancellation: discard staged buffer, leave applied_seq intact!
                return Err(AtlasError::BatchAborted);
            }
            if rec.seq != expected_seq {
                return Err(AtlasError::SequenceGap);
            }
            if rec.schema_ver > SUPPORTED_SCHEMA_VERSION {
                if rec.kind.is_never_skippable() {
                    // Never-skippable authority record (ignores forged optional_hint!): HALT!
                    self.halted = true;
                    return Err(AtlasError::NeverSkippableUnknownVersion);
                }
                // Whitelisted optional telemetry view record: count skip & mark incomplete.
                skips_delta += 1;
                next_hash = hash_record(next_hash, rec);
                expected_seq += 1;
                continue;
            }
            staged
                .try_push(*rec, budget)
                .map_err(|_| AtlasError::OutOfMemory)?;
            next_hash = hash_record(next_hash, rec);
            expected_seq += 1;
        }

        // Phase 2: Pre-create any missing zone partitions BEFORE applying so Phase 3 cannot OOM!
        for rec in staged.as_slice() {
            if matches!(
                rec.kind,
                AtlasRecordKind::RowUpsert | AtlasRecordKind::RowDelete
            ) && !self
                .partitions
                .as_slice()
                .iter()
                .any(|p| p.zone_id == rec.zone_id)
            {
                self.partitions
                    .try_push(
                        ZonePartition {
                            zone_id: rec.zone_id,
                            rows: FallibleVec::new(),
                        },
                        budget,
                    )
                    .map_err(|_| AtlasError::OutOfMemory)?;
            }
        }

        // Phase 3: Apply all staged records atomically and advance `applied_seq` + `chain_hash`!
        let mut pushed_counts: FallibleVec<(usize, usize)> =
            FallibleVec::try_with_capacity(self.partitions.len(), budget)
                .map_err(|_| AtlasError::OutOfMemory)?;
        for i in 0..self.partitions.len() {
            pushed_counts
                .try_push((i, self.partitions.as_slice()[i].rows.len()), budget)
                .map_err(|_| AtlasError::OutOfMemory)?;
        }

        for rec in staged.as_slice() {
            match rec.kind {
                AtlasRecordKind::RowUpsert => {
                    if let Some(pidx) = self
                        .partitions
                        .as_slice()
                        .iter()
                        .position(|p| p.zone_id == rec.zone_id)
                        && let Some(pm) = self.partitions.get_mut(pidx)
                    {
                        // Close previous live version of `row_id` if present (`§20.5` as-of).
                        for i in 0..pm.rows.len() {
                            let r = pm.rows.as_slice()[i];
                            if r.row_id == rec.row_id
                                && r.valid_to_seq.is_none()
                                && let Some(rm) = pm.rows.get_mut(i)
                            {
                                rm.valid_to_seq = Some(rec.seq);
                            }
                        }
                        if pm
                            .rows
                            .try_push(
                                AtlasRow {
                                    row_id: rec.row_id,
                                    zone_id: rec.zone_id,
                                    principal_id: rec.principal_id,
                                    label_level: rec.label_level,
                                    join_key: rec.join_key,
                                    value: rec.value,
                                    valid_from_seq: rec.seq,
                                    valid_to_seq: None,
                                    poison_predicate: rec.poison_predicate,
                                },
                                budget,
                            )
                            .is_err()
                        {
                            // Roll back newly pushed rows on OOM!
                            for &(pi, old_len) in pushed_counts.as_slice() {
                                if let Some(part) = self.partitions.get_mut(pi) {
                                    while part.rows.len() > old_len {
                                        let _ = part.rows.pop();
                                    }
                                    for j in 0..part.rows.len() {
                                        if let Some(rm) = part.rows.get_mut(j)
                                            && rm.valid_to_seq
                                                .is_some_and(|t| t > self.applied_seq)
                                        {
                                            rm.valid_to_seq = None;
                                        }
                                    }
                                }
                            }
                            return Err(AtlasError::OutOfMemory);
                        }
                    }
                }
                AtlasRecordKind::RowDelete => {
                    if let Some(pidx) = self
                        .partitions
                        .as_slice()
                        .iter()
                        .position(|p| p.zone_id == rec.zone_id)
                        && let Some(pm) = self.partitions.get_mut(pidx)
                    {
                        for i in 0..pm.rows.len() {
                            let r = pm.rows.as_slice()[i];
                            if r.row_id == rec.row_id
                                && r.valid_to_seq.is_none()
                                && let Some(rm) = pm.rows.get_mut(i)
                            {
                                rm.valid_to_seq = Some(rec.seq);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        self.applied_seq = expected_seq - 1;
        self.chain_hash = next_hash;
        if skips_delta > 0 {
            self.meta_skips = self.meta_skips.saturating_add(skips_delta);
            self.incomplete = true;
        }
        Ok(self.applied_seq)
    }

    /// Deterministic order-independent canonical digest across all partitions (`FOS-INV-14/15`).
    pub fn canonical_digest(&self) -> u64 {
        let mut h = mix_u64(self.applied_seq, self.chain_hash);
        h = mix_u64(h, self.meta_skips);
        // XOR+sum order-independent multiset commitment over every row so partition insertion
        // ordering never alters the digest!
        let mut xor_acc = 0u64;
        let mut sum_acc = 0u64;
        for p in self.partitions.as_slice() {
            for r in p.rows.as_slice() {
                let mut rh = mix_u64(r.row_id, u64::from(r.zone_id));
                rh = mix_u64(rh, u64::from(r.label_level));
                rh = mix_u64(rh, r.join_key);
                rh = mix_u64(rh, r.value);
                rh = mix_u64(rh, r.valid_from_seq);
                rh = mix_u64(rh, r.valid_to_seq.unwrap_or(u64::MAX));
                xor_acc ^= rh;
                sum_acc = sum_acc.wrapping_add(rh);
            }
        }
        mix_u64(mix_u64(h, xor_acc), sum_acc)
    }

    /// `FOS-INV-32` (`fos-ho0r`, `fos-nwc7`): Compiled scope-first query execution!
    /// 1. Refuses non-`SELECT` statements BEFORE touching any data.
    /// 2. Scans ONLY the caller's authorized `ZonePartition` (`allowed_zone`) and pre-filters by
    ///    `(label_level <= max_label, as-of cut)` BEFORE charging budget, evaluating user
    ///    expressions (`poison_predicate`), joining on `join_key`, or aggregating!
    pub fn execute_scoped_query(
        &self,
        stmt: StatementKind,
        scope: CallerScope,
        target_join_key: Option<u64>,
        as_of_seq: Option<u64>,
        budget: &mut AllocBudget,
    ) -> Result<QueryResult, AtlasError> {
        if stmt != StatementKind::Select {
            return Err(AtlasError::NonSelectStatementRefused);
        }
        let cut = as_of_seq.unwrap_or(self.applied_seq);
        if cut > self.applied_seq {
            return Err(AtlasError::SequenceGap);
        }
        // Only a whole log is known to have been empty before its first record.
        if self.base_seq > 0 && cut < self.first_seq() {
            return Err(AtlasError::HistoryLost);
        }
        // Step 1: Physical scope-first partition lookup — hidden zones are NEVER even visited!
        let mut authorized_rows: FallibleVec<AtlasRow> = FallibleVec::new();
        if let Some(part) = self
            .partitions
            .as_slice()
            .iter()
            .find(|p| p.zone_id == scope.allowed_zone)
        {
            for &r in part.rows.as_slice() {
                let live_at_cut =
                    r.valid_from_seq <= cut && r.valid_to_seq.is_none_or(|end| cut < end);
                if live_at_cut && r.label_level <= scope.max_label {
                    authorized_rows
                        .try_push(r, budget)
                        .map_err(|_| AtlasError::OutOfMemory)?;
                }
            }
        }
        // Step 2: Evaluate user expressions, budget charging, join, and aggregate STRICTLY over
        // `authorized_rows` so hidden rows contribute ZERO cost, ZERO join pairs, and ZERO errors!
        let mut scanned_cost = 0usize;
        let mut visible_count = 0usize;
        let mut join_match_count = 0usize;
        let mut value_sum = 0u64;
        for &r in authorized_rows.as_slice() {
            scanned_cost += 1;
            if scanned_cost > scope.budget_rows {
                return Err(AtlasError::QueryBudgetExceeded);
            }
            if r.poison_predicate {
                return Err(AtlasError::PredicateTrapTriggered);
            }
            visible_count += 1;
            value_sum = value_sum.wrapping_add(r.value);
            if let Some(jk) = target_join_key
                && r.join_key == jk
            {
                // Self-join within authorized slice only!
                for &other in authorized_rows.as_slice() {
                    if other.join_key == jk {
                        join_match_count += 1;
                    }
                }
            }
        }
        Ok(QueryResult {
            visible_count,
            join_match_count,
            value_sum,
            scanned_cost,
            cut_seq: cut,
            first_seq: self.first_seq(),
            incomplete: self.incomplete,
        })
    }

    /// Negative control (`fos-ho0r`): unsafe post-filtering mutant that joins across ALL zones
    /// BEFORE checking caller visibility — proves hidden duplicates corrupt join counts!
    pub fn unsafe_postfilter_join_mutant(
        &self,
        scope: CallerScope,
        target_join_key: u64,
    ) -> usize {
        let mut leaked_pairs = 0usize;
        let cut = self.applied_seq;
        for p1 in self.partitions.as_slice() {
            for &r1 in p1.rows.as_slice() {
                let live1 = r1.valid_from_seq <= cut && r1.valid_to_seq.is_none_or(|e| cut < e);
                if live1
                    && r1.zone_id == scope.allowed_zone
                    && r1.label_level <= scope.max_label
                    && r1.join_key == target_join_key
                {
                    for p2 in self.partitions.as_slice() {
                        for &r2 in p2.rows.as_slice() {
                            let live2 =
                                r2.valid_from_seq <= cut && r2.valid_to_seq.is_none_or(|e| cut < e);
                            if live2 && r2.join_key == target_join_key {
                                leaked_pairs += 1;
                            }
                        }
                    }
                }
            }
        }
        leaked_pairs
    }

    pub fn verify_invariants(&self) -> Result<(), AtlasError> {
        for p in self.partitions.as_slice() {
            for r in p.rows.as_slice() {
                if r.zone_id != p.zone_id {
                    return Err(AtlasError::InvariantViolation(
                        "row stored in wrong physical zone partition (FOS-INV-32)",
                    ));
                }
                if r.valid_from_seq > self.applied_seq {
                    return Err(AtlasError::InvariantViolation(
                        "row visible past applied_seq (partial batch leak)",
                    ));
                }
                if let Some(end) = r.valid_to_seq
                    && end < r.valid_from_seq
                {
                    return Err(AtlasError::InvariantViolation(
                        "row valid_to_seq precedes valid_from_seq",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Default for AtlasReplica {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Single-Appender Authoritative Transactor (`DEC-42`, `FOS-INV-15`, `fos-75i1`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactorCommit {
    pub op_id: u64,
    pub request_digest: u64,
    pub owner_gen: u64,
    pub key: u64,
    pub value: u64,
}

pub struct AtlasTransactor {
    active_appender_id: u64,
    local_owner_gen: u64,
    local_kv: FallibleVec<(u64, u64)>,
    durable_log: FallibleVec<TransactorCommit>,
}

impl AtlasTransactor {
    pub const fn new(initial_appender_id: u64) -> Self {
        Self {
            active_appender_id: initial_appender_id,
            local_owner_gen: 1,
            local_kv: FallibleVec::new(),
            durable_log: FallibleVec::new(),
        }
    }

    pub const fn active_appender_id(&self) -> u64 {
        self.active_appender_id
    }

    pub const fn local_owner_gen(&self) -> u64 {
        self.local_owner_gen
    }

    pub fn durable_commits(&self) -> &[TransactorCommit] {
        self.durable_log.as_slice()
    }

    pub fn local_get(&self, key: u64) -> Option<u64> {
        self.local_kv
            .as_slice()
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    }

    fn apply_kv(&mut self, key: u64, value: u64, budget: &mut AllocBudget) -> Result<(), AtlasError> {
        if let Some(pos) = self.local_kv.as_slice().iter().position(|(k, _)| *k == key) {
            if let Some(slot) = self.local_kv.get_mut(pos) {
                slot.1 = value;
            }
        } else {
            self.local_kv
                .try_push((key, value), budget)
                .map_err(|_| AtlasError::OutOfMemory)?;
        }
        Ok(())
    }

    /// Reconcile local authoritative copy from `durable_log` before deciding any new write!
    fn reconcile_from_durable_log(&mut self, budget: &mut AllocBudget) -> Result<(), AtlasError> {
        let len = self.durable_log.len();
        for i in 0..len {
            let c = self.durable_log.as_slice()[i];
            if c.owner_gen > self.local_owner_gen {
                self.apply_kv(c.key, c.value, budget)?;
                self.local_owner_gen = c.owner_gen;
            }
        }
        Ok(())
    }

    /// `fos-75i1`: Submit a conditional transactor batch at `expected_owner_gen` (validated strictly
    /// against authoritative state, NEVER against a stalled projection!).
    #[allow(clippy::too_many_arguments)]
    pub fn submit_conditional_batch(
        &mut self,
        appender_id: u64,
        op_id: u64,
        request_digest: u64,
        expected_owner_gen: u64,
        key: u64,
        value: u64,
        drop_sync_reply: bool,
        budget: &mut AllocBudget,
    ) -> Result<u64, AtlasError> {
        if appender_id != self.active_appender_id {
            return Err(AtlasError::FencedAppender);
        }
        // Always resolve any pending durable appends from a lost Sync reply BEFORE deciding!
        self.reconcile_from_durable_log(budget)?;

        // Idempotent retry recovery for the same `op_id`; reject changed payload!
        if let Some(existing) = self
            .durable_log
            .as_slice()
            .iter()
            .find(|c| c.op_id == op_id)
            .copied()
        {
            if existing.request_digest == request_digest
                && existing.key == key
                && existing.value == value
            {
                return Ok(existing.owner_gen);
            }
            return Err(AtlasError::ConflictingPayload);
        }

        if expected_owner_gen != self.local_owner_gen {
            return Err(AtlasError::StaleOwnerGeneration);
        }
        let next_gen = self
            .local_owner_gen
            .checked_add(1)
            .ok_or(AtlasError::InvalidConfig)?;
        self.durable_log
            .try_push(
                TransactorCommit {
                    op_id,
                    request_digest,
                    owner_gen: next_gen,
                    key,
                    value,
                },
                budget,
            )
            .map_err(|_| AtlasError::OutOfMemory)?;

        if drop_sync_reply {
            // Durable append succeeded, but reply was lost before local copy advanced!
            return Err(AtlasError::SyncReplyLost);
        }
        self.apply_kv(key, value, budget)?;
        self.local_owner_gen = next_gen;
        Ok(next_gen)
    }

    /// `fos-75i1`: Fence the previous appender and take over by reconstructing authoritative state
    /// from the complete durable Witness suffix BEFORE admitting new conditional writes!
    pub fn takeover_appender(
        &mut self,
        new_appender_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, AtlasError> {
        if new_appender_id == 0 || new_appender_id == self.active_appender_id {
            return Err(AtlasError::InvalidConfig);
        }
        self.active_appender_id = new_appender_id;
        self.reconcile_from_durable_log(budget)?;
        Ok(self.local_owner_gen)
    }

    pub fn verify_invariants(&self) -> Result<(), AtlasError> {
        // Durable log owner generations must be strictly increasing from 2 without duplicate generations!
        let mut prev = 1u64;
        for c in self.durable_log.as_slice() {
            if c.owner_gen != prev + 1 {
                return Err(AtlasError::InvariantViolation(
                    "transactor durable log had duplicate or skipped owner_gen",
                ));
            }
            prev = c.owner_gen;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    const OPEN: CallerScope = CallerScope {
        allowed_zone: 1,
        max_label: 0,
        budget_rows: 100,
    };
    const SECRET: CallerScope = CallerScope {
        allowed_zone: 2,
        max_label: 2,
        budget_rows: 100,
    };

    /// The records with these numbers. Each third one is a secret, and each
    /// ends the row of the one 15 before it.
    fn log(numbers: impl IntoIterator<Item = u64>) -> Vec<AtlasLogRecord> {
        let record = |seq: u64| {
            let secret = seq.is_multiple_of(3);
            AtlasLogRecord {
                seq,
                schema_ver: SUPPORTED_SCHEMA_VERSION,
                kind: AtlasRecordKind::RowUpsert,
                optional_hint: false,
                row_id: seq % 15,
                zone_id: if secret { 2 } else { 1 },
                principal_id: 1,
                label_level: if secret { 2 } else { 0 },
                join_key: 7,
                value: 1 << seq,
                poison_predicate: false,
            }
        };
        numbers.into_iter().map(record).collect()
    }

    fn replica(first: u64, last: u64) -> AtlasReplica {
        let mut replica = AtlasReplica::after(first - 1);
        let budget = &mut AllocBudget::unlimited();
        let applied = replica.apply_batch_with_cut(&log(first..=last), None, budget);
        assert_eq!(applied, Ok(last));
        replica
    }

    fn ask(
        replica: &AtlasReplica,
        scope: CallerScope,
        cut: Option<u64>,
    ) -> Result<QueryResult, AtlasError> {
        let budget = &mut AllocBudget::unlimited();
        replica.execute_scoped_query(StatementKind::Select, scope, None, cut, budget)
    }

    /// The values of the rows in `scope` that live after record `cut`, worked
    /// out from the records alone: each number stands for one bit.
    fn rows(scope: CallerScope, first: u64, cut: u64) -> u64 {
        let of_scope = |seq: &u64| seq.is_multiple_of(3) == (scope.allowed_zone == 2);
        let newest = |seq: &u64| seq + 15 > cut;
        let live = (first..=cut).filter(of_scope).filter(newest);
        live.map(|seq| 1 << seq).sum()
    }

    #[test]
    fn fos_z2sjt_a_lost_past_is_refused_and_a_known_one_answered() {
        for first in 1..=12 {
            for last in first..=first + 25 {
                let replica = replica(first, last);
                assert_eq!((replica.first_seq(), replica.applied_seq()), (first, last));
                assert_eq!(replica.is_incomplete(), first > 1);
                for scope in [OPEN, SECRET] {
                    for cut in 0..=last + 2 {
                        let want = if cut > last {
                            Err(AtlasError::SequenceGap)
                        } else if first > 1 && cut < first {
                            Err(AtlasError::HistoryLost)
                        } else {
                            let value_sum = rows(scope, first, cut);
                            let visible_count = value_sum.count_ones() as usize;
                            Ok(QueryResult {
                                visible_count,
                                join_match_count: 0,
                                value_sum,
                                scanned_cost: visible_count,
                                cut_seq: cut,
                                first_seq: first,
                                incomplete: first > 1,
                            })
                        };
                        let got = ask(&replica, scope, Some(cut));
                        assert_eq!(got, want, "{first} to {last}, after {cut}, {scope:?}");
                    }
                    let now = ask(&replica, scope, Some(last));
                    assert_eq!(ask(&replica, scope, None), now);
                }
            }
        }
    }

    #[test]
    fn fos_z2sjt_nothing_seen_is_not_nothing_kept() {
        // Records 4 and 5 are open ones. For the other scope that interval is
        // empty, and the answer is about it, not about the lost records.
        let replica = replica(4, 5);
        let secret = ask(&replica, SECRET, None).unwrap();
        assert_eq!((secret.visible_count, secret.scanned_cost), (0, 0));
        assert_eq!((secret.first_seq, secret.incomplete), (4, true));
        // Before the first record of a whole log there was nothing, and that
        // is known. After a lost one it is not, for no scope, even if no
        // record is left.
        let whole = AtlasReplica::new();
        let empty = ask(&whole, OPEN, Some(0)).unwrap();
        assert_eq!((empty.visible_count, empty.incomplete), (0, false));
        let gone = AtlasReplica::after(3);
        for scope in [OPEN, SECRET] {
            for cut in [None, Some(0), Some(3)] {
                assert_eq!(ask(&gone, scope, cut), Err(AtlasError::HistoryLost));
            }
            assert_eq!(ask(&gone, scope, Some(4)), Err(AtlasError::SequenceGap));
        }
    }

    #[test]
    fn fos_z2sjt_a_hole_inside_the_log_is_never_a_lost_prefix() {
        let budget = &mut AllocBudget::unlimited();
        for numbers in [&[4, 6][..], &[5, 6], &[3, 4], &[4, 4], &[4, 5, 7]] {
            let mut replica = AtlasReplica::after(3);
            let got = replica.apply_batch_with_cut(&log(numbers.iter().copied()), None, budget);
            assert_eq!(got, Err(AtlasError::SequenceGap), "{numbers:?}");
            assert_eq!(replica.applied_seq(), 3);
            assert_eq!(ask(&replica, OPEN, None), Err(AtlasError::HistoryLost));
        }
    }
}
