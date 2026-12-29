//! `SEC.04 G1` (`fos-97wyz`: `fos-ifso`, `fos-yevt`, `fos-t0tp`):
//! §22.6 Label model, lattice algebra `(C, I, T)`, monotone accessible-memory
//! floor, DEC-61 fixed-point transitive propagation across writable aliases &
//! readable mappings (three-thread S1 alias race + synchronous edge cut when
//! clearance is exceeded!), sink policy table, and scoped sanitizer/endorsement
//! receipts bound to exact artifact digests & policy revisions (`FOS-INV-12`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// Confidentiality category bitflags (`§22.6`): union on combine!
pub const CAT_PUBLIC: u64 = 0;
pub const CAT_REPO_FIRST_PARTY: u64 = 1 << 0;
pub const CAT_SECRET_CRED: u64 = 1 << 1;
pub const CAT_USER_PRIVATE: u64 = 1 << 2;
pub const CAT_ZONE_INTERNAL: u64 = 1 << 3;

/// Taint bitflags (`§22.6`): union on combine; cleared ONLY by a valid sanitizer receipt!
pub const TAINT_NONE: u32 = 0;
pub const TAINT_EXTERNAL_TEXT: u32 = 1 << 0;
pub const TAINT_NET_RAW: u32 = 1 << 1;
pub const TAINT_PII: u32 = 1 << 2;
pub const TAINT_PHI: u32 = 1 << 3;
pub const TAINT_FINANCIAL: u32 = 1 << 4;
pub const TAINT_QUARANTINED: u32 = 1 << 5;

/// Total-ordered integrity level (`§22.6`): `System > Operator > Agent > Vetted > Untrusted`.
/// Minimum on combine!
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Integrity {
    Untrusted = 0,
    Vetted = 1,
    Agent = 2,
    Operator = 3,
    System = 4,
}

/// §22.6 Triple `(C, I, T)` provenance label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InfoLabel {
    pub conf: u64,
    pub integrity: Integrity,
    pub taint: u32,
}

impl InfoLabel {
    pub const fn new(conf: u64, integrity: Integrity, taint: u32) -> Self {
        Self {
            conf,
            integrity,
            taint,
        }
    }

    /// Lattice join `a ⊔ b`: union confidentiality, minimum integrity, union taint (`§22.6`).
    pub const fn join(self, other: Self) -> Self {
        let integrity = if (self.integrity as u8) <= (other.integrity as u8) {
            self.integrity
        } else {
            other.integrity
        };
        Self {
            conf: self.conf | other.conf,
            integrity,
            taint: self.taint | other.taint,
        }
    }

    /// `self ⊑ dst`: data may flow from `self` to `dst` when `C(self) ⊆ C(dst)`,
    /// `I(self) ≥ I(dst)`, and `T(self) ⊆ T(dst)` (`§22.6`, `FOS-INV-12`).
    pub const fn flows_to(self, dst: Self) -> bool {
        (self.conf & !dst.conf) == 0
            && (self.integrity as u8) >= (dst.integrity as u8)
            && (self.taint & !dst.taint) == 0
    }

    /// Clearance ceiling check: confidentiality within allowed mask, integrity above minimum,
    /// and no forbidden taint flags!
    pub const fn within_clearance(self, clearance: Clearance) -> bool {
        (self.conf & !clearance.max_conf) == 0
            && (self.integrity as u8) >= (clearance.min_integrity as u8)
            && (self.taint & !clearance.allowed_taint) == 0
    }
}

/// Upper-bound clearance policy for a domain or sink (`§22.6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clearance {
    pub max_conf: u64,
    pub min_integrity: Integrity,
    pub allowed_taint: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelError {
    OutOfMemory,
    InvalidNode,
    InvalidEdge,
    FlowDeniedByClearance,
    SinkDeniedUntrustedAncestry,
    SinkDeniedConfidentiality,
    SinkDeniedTaint,
    EndorsementArtifactMismatch,
    EndorsementPolicyStale,
    EndorsementScopeDenied,
    EndorsementBudgetExhausted,
    InvariantViolation(&'static str),
}

/// A domain (address space / region) or kernel object participating in DEC-61 flow closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowNode {
    pub node_id: u64,
    pub effective_label: InfoLabel,
    pub clearance: Clearance,
    pub transition_epoch: u64,
}

/// Mapping / alias / channel edge between two flow nodes (`DEC-61`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowEdge {
    pub edge_id: u64,
    pub from_node: u64,
    pub to_node: u64,
    pub writable_alias: bool,
    pub active: bool,
}

/// Consequential sink policy row (`fos-yevt`, `§22.6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkPolicy {
    pub sink_id: u64,
    pub max_conf: u64,
    pub min_integrity: Integrity,
    pub forbidden_taint: u32,
    pub allows_endorsement: bool,
}

/// Scoped sanitizer / endorsement receipt bound to an exact artifact digest & policy revision!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndorsementReceipt {
    pub receipt_id: u64,
    pub sink_id: u64,
    pub artifact_digest: u64,
    pub policy_revision: u64,
    pub clears_taint: u32,
    pub endorses_to_integrity: Integrity,
    pub releases_conf: u64,
    pub remaining_uses: u32,
}

/// Audit observation emitted on every sink decision (allowed or refused) and edge revocation!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyAuditRecord {
    pub seq: u64,
    pub node_id: u64,
    pub sink_id: u64,
    pub allowed: bool,
    pub error: Option<LabelError>,
    pub policy_revision: u64,
    pub edges_revoked: u32,
}

/// Result of a DEC-61 transitive fixed-point propagation (`fos-ifso`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PropagationReport {
    pub nodes_raised: u32,
    pub edges_cut: u32,
    pub iterations: u32,
}

/// Count of label-policy audit records lost under memory exhaustion, grouped by decision kind
/// (`fos-gmu0o.19`, plan §7.10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LabelAuditLostCounts {
    pub allowed_propagation: u64,
    pub refused_propagation: u64,
    pub allowed_sink: u64,
    pub refused_sink: u64,
}

impl LabelAuditLostCounts {
    pub const fn total(&self) -> u64 {
        self.allowed_propagation
            + self.refused_propagation
            + self.allowed_sink
            + self.refused_sink
    }
}

/// `SEC.04 G1` Label Lattice, DEC-61 Transitive Closure & Sink Policy Engine (`FOS-INV-12`).
pub struct LabelPolicyEngine {
    policy_revision: u64,
    next_edge_id: u64,
    next_audit_seq: u64,
    lost_audit: LabelAuditLostCounts,
    nodes: FallibleVec<FlowNode>,
    edges: FallibleVec<FlowEdge>,
    sinks: FallibleVec<SinkPolicy>,
    receipts: FallibleVec<EndorsementReceipt>,
    audit_log: FallibleVec<PolicyAuditRecord>,
    /// How many records `clear_audit_log` has dropped.
    audit_cleared: u64,
    sink_outputs_emitted: u64,
}

impl LabelPolicyEngine {
    pub fn new(policy_revision: u64) -> Self {
        Self {
            policy_revision,
            next_edge_id: 1,
            next_audit_seq: 1,
            lost_audit: LabelAuditLostCounts::default(),
            nodes: FallibleVec::new(),
            edges: FallibleVec::new(),
            sinks: FallibleVec::new(),
            receipts: FallibleVec::new(),
            audit_log: FallibleVec::new(),
            audit_cleared: 0,
            sink_outputs_emitted: 0,
        }
    }

    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    pub const fn sink_outputs_emitted(&self) -> u64 {
        self.sink_outputs_emitted
    }

    pub fn audit_log(&self) -> &[PolicyAuditRecord] {
        self.audit_log.as_slice()
    }

    /// Next monotonic audit sequence number; advances even when a record is lost to OOM so gaps
    /// are always observable (`fos-gmu0o.19`, plan §7.10).
    pub const fn next_audit_seq(&self) -> u64 {
        self.next_audit_seq
    }

    /// Count of audit records lost under memory exhaustion, grouped by decision kind.
    pub const fn lost_audit_counts(&self) -> LabelAuditLostCounts {
        self.lost_audit
    }

    /// Pre-reserve space in the audit log before entering a memory-constrained decision path.
    pub fn try_reserve_audit(
        &mut self,
        additional: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), LabelError> {
        self.audit_log
            .try_reserve(additional, budget)
            .map_err(|_| LabelError::OutOfMemory)
    }

    /// Drop the records of this log, for a caller that keeps its own. The next
    /// record goes on with the next number.
    pub fn clear_audit_log(&mut self) {
        self.audit_cleared = self
            .audit_cleared
            .saturating_add(self.audit_log.len() as u64);
        self.audit_log.clear();
    }

    pub fn node(&self, node_id: u64) -> Result<FlowNode, LabelError> {
        self.nodes
            .as_slice()
            .iter()
            .find(|n| n.node_id == node_id)
            .copied()
            .ok_or(LabelError::InvalidNode)
    }

    pub fn edge(&self, edge_id: u64) -> Result<FlowEdge, LabelError> {
        self.edges
            .as_slice()
            .iter()
            .find(|e| e.edge_id == edge_id)
            .copied()
            .ok_or(LabelError::InvalidEdge)
    }

    pub fn add_node(
        &mut self,
        node_id: u64,
        effective_label: InfoLabel,
        clearance: Clearance,
        budget: &mut AllocBudget,
    ) -> Result<(), LabelError> {
        if !effective_label.within_clearance(clearance) {
            return Err(LabelError::FlowDeniedByClearance);
        }
        if self.nodes.as_slice().iter().any(|n| n.node_id == node_id) {
            return Err(LabelError::InvalidNode);
        }
        self.nodes
            .try_push(
                FlowNode {
                    node_id,
                    effective_label,
                    clearance,
                    transition_epoch: 1,
                },
                budget,
            )
            .map_err(|_| LabelError::OutOfMemory)
    }

    /// Create a flow edge while enforcing DEC-61 (`FOS-INV-12`) AT EDGE CREATION TIME!
    /// If the edge immediately requires raising destination (or source for writable aliases) beyond
    /// its clearance, refuses cleanly WITHOUT publishing a broken active edge!
    pub fn add_edge(
        &mut self,
        from_node: u64,
        to_node: u64,
        writable_alias: bool,
        budget: &mut AllocBudget,
    ) -> Result<u64, LabelError> {
        let src = self.node(from_node)?;
        let dst = self.node(to_node)?;
        // Validate clearance compatibility up front before activating the edge!
        if !src.effective_label.flows_to(dst.effective_label) {
            let need_dst = dst.effective_label.join(src.effective_label);
            if !need_dst.within_clearance(dst.clearance) {
                return Err(LabelError::FlowDeniedByClearance);
            }
        }
        if writable_alias && !dst.effective_label.flows_to(src.effective_label) {
            let need_src = src.effective_label.join(dst.effective_label);
            if !need_src.within_clearance(src.clearance) {
                return Err(LabelError::FlowDeniedByClearance);
            }
        }
        let eid = self.next_edge_id;
        self.edges
            .try_push(
                FlowEdge {
                    edge_id: eid,
                    from_node,
                    to_node,
                    writable_alias,
                    active: true,
                },
                budget,
            )
            .map_err(|_| LabelError::OutOfMemory)?;
        self.next_edge_id += 1;
        // Bring full graph into DEC-61 closure if labels differed at creation!
        let joined_src = src.effective_label;
        let _report = self.private_read_and_propagate(from_node, joined_src, budget)?;
        Ok(eid)
    }

    pub fn add_sink(
        &mut self,
        sink: SinkPolicy,
        budget: &mut AllocBudget,
    ) -> Result<(), LabelError> {
        if sink.sink_id == 0
            || self
                .sinks
                .as_slice()
                .iter()
                .any(|s| s.sink_id == sink.sink_id)
        {
            return Err(LabelError::InvalidNode);
        }
        self.sinks
            .try_push(sink, budget)
            .map_err(|_| LabelError::OutOfMemory)
    }

    pub fn issue_endorsement(
        &mut self,
        receipt: EndorsementReceipt,
        budget: &mut AllocBudget,
    ) -> Result<(), LabelError> {
        if receipt.remaining_uses == 0
            || self
                .receipts
                .as_slice()
                .iter()
                .any(|r| r.receipt_id == receipt.receipt_id)
        {
            return Err(LabelError::EndorsementScopeDenied);
        }
        self.receipts
            .try_push(receipt, budget)
            .map_err(|_| LabelError::OutOfMemory)
    }

    fn record_audit(
        &mut self,
        node_id: u64,
        sink_id: u64,
        allowed: bool,
        error: Option<LabelError>,
        edges_revoked: u32,
        budget: &mut AllocBudget,
    ) {
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        if self
            .audit_log
            .try_push(
                PolicyAuditRecord {
                    seq,
                    node_id,
                    sink_id,
                    allowed,
                    error,
                    policy_revision: self.policy_revision,
                    edges_revoked,
                },
                budget,
            )
            .is_err()
        {
            match (sink_id == 0, allowed) {
                (true, true) => {
                    self.lost_audit.allowed_propagation =
                        self.lost_audit.allowed_propagation.saturating_add(1);
                }
                (true, false) => {
                    self.lost_audit.refused_propagation =
                        self.lost_audit.refused_propagation.saturating_add(1);
                }
                (false, true) => {
                    self.lost_audit.allowed_sink = self.lost_audit.allowed_sink.saturating_add(1);
                }
                (false, false) => {
                    self.lost_audit.refused_sink = self.lost_audit.refused_sink.saturating_add(1);
                }
            }
        }
    }

    /// `fos-ifso` (`DEC-61`, `FOS-INV-12`): Raise `reader_node`'s effective label (e.g. via a
    /// private read of a confidential/tainted source) and propagate to a fixed point across ALL
    /// active outgoing edges AND bidirectional writable aliases BEFORE any new publication!
    /// If any reachable neighbour cannot accommodate the raised label within its clearance, that
    /// edge is SYNCHRONOUSLY REVOKED (`active = false`) so NO newly forbidden publication can occur!
    pub fn private_read_and_propagate(
        &mut self,
        reader_node: u64,
        incoming_label: InfoLabel,
        budget: &mut AllocBudget,
    ) -> Result<PropagationReport, LabelError> {
        let rpos = self
            .nodes
            .as_slice()
            .iter()
            .position(|n| n.node_id == reader_node)
            .ok_or(LabelError::InvalidNode)?;
        let raised = self.nodes.as_slice()[rpos]
            .effective_label
            .join(incoming_label);
        if !raised.within_clearance(self.nodes.as_slice()[rpos].clearance) {
            self.record_audit(
                reader_node,
                0,
                false,
                Some(LabelError::FlowDeniedByClearance),
                0,
                budget,
            );
            return Err(LabelError::FlowDeniedByClearance);
        }
        let mut nodes_raised = 0u32;
        if raised != self.nodes.as_slice()[rpos].effective_label {
            if let Some(nm) = self.nodes.get_mut(rpos) {
                nm.effective_label = raised;
                nm.transition_epoch += 1;
            }
            nodes_raised += 1;
        }

        // Fixed-point propagation across every active edge (and reverse direction for writable aliases)!
        let mut edges_cut = 0u32;
        let mut iterations = 0u32;
        let max_iters = (self.nodes.len() as u32).saturating_add(4);
        loop {
            iterations += 1;
            let mut changed = false;
            for ei in 0..self.edges.len() {
                let e = self.edges.as_slice()[ei];
                if !e.active {
                    continue;
                }
                let dirs: [Option<(u64, u64)>; 2] = [
                    Some((e.from_node, e.to_node)),
                    e.writable_alias.then_some((e.to_node, e.from_node)),
                ];
                for dir in dirs {
                    let Some((src_id, dst_id)) = dir else {
                        continue;
                    };
                    let src = self.node(src_id)?;
                    let dpos = self
                        .nodes
                        .as_slice()
                        .iter()
                        .position(|n| n.node_id == dst_id)
                        .ok_or(LabelError::InvalidNode)?;
                    let dst = self.nodes.as_slice()[dpos];
                    if src.effective_label.flows_to(dst.effective_label) {
                        continue;
                    }
                    let next_lbl = dst.effective_label.join(src.effective_label);
                    if next_lbl.within_clearance(dst.clearance) {
                        if let Some(dm) = self.nodes.get_mut(dpos) {
                            dm.effective_label = next_lbl;
                            dm.transition_epoch += 1;
                        }
                        nodes_raised += 1;
                        changed = true;
                    } else {
                        // Neighbour clearance cannot absorb the raise -> SYNCHRONOUSLY CUT EDGE!
                        if let Some(em) = self.edges.get_mut(ei) {
                            em.active = false;
                        }
                        edges_cut += 1;
                        changed = true;
                        break;
                    }
                }
            }
            if !changed {
                break;
            }
            if iterations >= max_iters {
                // DEC-61 fail-closed: deny on incomplete closure!
                self.record_audit(
                    reader_node,
                    0,
                    false,
                    Some(LabelError::FlowDeniedByClearance),
                    edges_cut,
                    budget,
                );
                return Err(LabelError::FlowDeniedByClearance);
            }
        }
        self.record_audit(reader_node, 0, true, None, edges_cut, budget);
        Ok(PropagationReport {
            nodes_raised,
            edges_cut,
            iterations,
        })
    }

    /// Attempt to publish through a previously established edge (e.g. a concurrent writer on a
    /// shared writable alias!): fails closed if DEC-61 synchronously revoked the edge!
    pub fn attempt_publish_on_edge(&self, edge_id: u64) -> Result<(), LabelError> {
        let e = self.edge(edge_id)?;
        if !e.active {
            return Err(LabelError::FlowDeniedByClearance);
        }
        let src = self.node(e.from_node)?;
        let dst = self.node(e.to_node)?;
        if !src.effective_label.flows_to(dst.effective_label)
            || (e.writable_alias && !dst.effective_label.flows_to(src.effective_label))
        {
            return Err(LabelError::FlowDeniedByClearance);
        }
        Ok(())
    }

    /// `fos-yevt`: Evaluate a consequential sink submission from `node_id` for `artifact_digest`,
    /// optionally accompanied by a scoped `EndorsementReceipt`!
    /// Refuses untrusted ancestry, forbidden confidentiality, or un-cleared taint without emitting
    /// any sink output; rejects stale policy revisions or mismatched artifact digests!
    pub fn evaluate_sink(
        &mut self,
        node_id: u64,
        sink_id: u64,
        artifact_digest: u64,
        receipt_id: Option<u64>,
        budget: &mut AllocBudget,
    ) -> Result<(), LabelError> {
        let node = self.node(node_id)?;
        let sink = self
            .sinks
            .as_slice()
            .iter()
            .find(|s| s.sink_id == sink_id)
            .copied()
            .ok_or(LabelError::InvalidNode)?;

        let mut eff = node.effective_label;
        let mut rpos_used: Option<usize> = None;

        if let Some(rid) = receipt_id {
            if !sink.allows_endorsement {
                self.record_audit(
                    node_id,
                    sink_id,
                    false,
                    Some(LabelError::EndorsementScopeDenied),
                    0,
                    budget,
                );
                return Err(LabelError::EndorsementScopeDenied);
            }
            let rpos = match self
                .receipts
                .as_slice()
                .iter()
                .position(|r| r.receipt_id == rid)
            {
                Some(p) => p,
                None => {
                    self.record_audit(
                        node_id,
                        sink_id,
                        false,
                        Some(LabelError::EndorsementScopeDenied),
                        0,
                        budget,
                    );
                    return Err(LabelError::EndorsementScopeDenied);
                }
            };
            let rec = self.receipts.as_slice()[rpos];
            if rec.sink_id != sink_id {
                self.record_audit(
                    node_id,
                    sink_id,
                    false,
                    Some(LabelError::EndorsementScopeDenied),
                    0,
                    budget,
                );
                return Err(LabelError::EndorsementScopeDenied);
            }
            if rec.policy_revision != self.policy_revision {
                self.record_audit(
                    node_id,
                    sink_id,
                    false,
                    Some(LabelError::EndorsementPolicyStale),
                    0,
                    budget,
                );
                return Err(LabelError::EndorsementPolicyStale);
            }
            if rec.artifact_digest != artifact_digest {
                self.record_audit(
                    node_id,
                    sink_id,
                    false,
                    Some(LabelError::EndorsementArtifactMismatch),
                    0,
                    budget,
                );
                return Err(LabelError::EndorsementArtifactMismatch);
            }
            if rec.remaining_uses == 0 {
                self.record_audit(
                    node_id,
                    sink_id,
                    false,
                    Some(LabelError::EndorsementBudgetExhausted),
                    0,
                    budget,
                );
                return Err(LabelError::EndorsementBudgetExhausted);
            }
            eff.conf &= !rec.releases_conf;
            eff.taint &= !rec.clears_taint;
            if (rec.endorses_to_integrity as u8) > (eff.integrity as u8) {
                eff.integrity = rec.endorses_to_integrity;
            }
            rpos_used = Some(rpos);
        }

        if (eff.conf & !sink.max_conf) != 0 {
            self.record_audit(
                node_id,
                sink_id,
                false,
                Some(LabelError::SinkDeniedConfidentiality),
                0,
                budget,
            );
            return Err(LabelError::SinkDeniedConfidentiality);
        }
        if (eff.integrity as u8) < (sink.min_integrity as u8) {
            self.record_audit(
                node_id,
                sink_id,
                false,
                Some(LabelError::SinkDeniedUntrustedAncestry),
                0,
                budget,
            );
            return Err(LabelError::SinkDeniedUntrustedAncestry);
        }
        if (eff.taint & sink.forbidden_taint) != 0 {
            self.record_audit(
                node_id,
                sink_id,
                false,
                Some(LabelError::SinkDeniedTaint),
                0,
                budget,
            );
            return Err(LabelError::SinkDeniedTaint);
        }

        // Fail closed per Doctrine C8: reserve audit slot BEFORE consuming receipt uses or
        // emitting sink output so an audit-log OOM can never authorize an unaudited emission.
        if self.audit_log.try_reserve(1, budget).is_err() {
            // Advance sequence and record the lost refused-sink audit so the OOM refusal leaves
            // an explicit gap and counter increment (`fos-gmu0o.19`, plan §7.10).
            self.next_audit_seq = self.next_audit_seq.saturating_add(1);
            self.lost_audit.refused_sink = self.lost_audit.refused_sink.saturating_add(1);
            return Err(LabelError::OutOfMemory);
        }

        if let Some(rp) = rpos_used
            && let Some(rm) = self.receipts.get_mut(rp)
        {
            rm.remaining_uses -= 1;
        }
        self.sink_outputs_emitted += 1;
        self.record_audit(node_id, sink_id, true, None, 0, budget);
        Ok(())
    }

    /// Independent `FOS-INV-12` + `DEC-61` closure oracle:
    /// verifies EVERY active edge satisfies `label(from) ⊑ label(to)` (and symmetric equality on
    /// active writable aliases!), EVERY node remains within its clearance, and every audit
    /// decision is accounted for by either a stored record or an explicit lost-record counter!
    pub fn verify_invariants(&self) -> Result<(), LabelError> {
        let mut prev_seq = 0u64;
        for rec in self.audit_log.as_slice() {
            if rec.seq <= prev_seq || rec.seq >= self.next_audit_seq {
                return Err(LabelError::InvariantViolation(
                    "audit log sequence numbers are non-monotonic or out of bounds",
                ));
            }
            prev_seq = rec.seq;
        }
        let accounted = self
            .audit_cleared
            .saturating_add(self.audit_log.len() as u64)
            .saturating_add(self.lost_audit.total());
        if accounted != self.next_audit_seq.saturating_sub(1) {
            return Err(LabelError::InvariantViolation(
                "audit log records plus lost counters do not match sequence counter",
            ));
        }
        for n in self.nodes.as_slice() {
            if !n.effective_label.within_clearance(n.clearance) {
                return Err(LabelError::InvariantViolation(
                    "node effective_label exceeds clearance",
                ));
            }
        }
        for e in self.edges.as_slice() {
            if !e.active {
                continue;
            }
            let src = self.node(e.from_node)?;
            let dst = self.node(e.to_node)?;
            if !src.effective_label.flows_to(dst.effective_label) {
                return Err(LabelError::InvariantViolation(
                    "active edge violates FOS-INV-12 flow closure",
                ));
            }
            if e.writable_alias && !dst.effective_label.flows_to(src.effective_label) {
                return Err(LabelError::InvariantViolation(
                    "active writable alias diverged from symmetric label closure",
                ));
            }
        }
        Ok(())
    }
}
