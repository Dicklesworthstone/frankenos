//! `AGT.07 G2` (`fos-2a224`: `fos-nyqv`, `fos-pth3`, `fos-q3mj`, `fos-fytb`, `fos-qse0`):
//! Agent workspaces, automatic pre-mutation checkpoints, fenced shared-target leases,
//! owner-controlled required-check manifests, `AppendOnly`/`RangeOverlay` merge drivers,
//! power-cut-safe promotion, and funded seal custody across stalled workspace closure
//! (`plan §23.8`, `§19.2`, `§18.10`, `FOS-INV-04`, `FOS-INV-18`, `FOS-INV-19`).

use crate::branch::{BaseLayer, BranchStack, SealPhase};
use crate::lease_fence::{LeaseError, LeaseToken, PathLeaseFencer};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeDriverKind {
    AppendOnly,
    RangeOverlay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchPowerCut {
    BeforeRootSwitch,
    AfterRootSwitch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckManifest {
    pub manifest_gen: u64,
    pub owner_principal: String,
    pub required_checks: BTreeSet<String>,
    pub manifest_digest: String,
}

impl CheckManifest {
    pub fn new(owner_principal: &str, required_checks: BTreeSet<String>) -> Self {
        let mut m = Self {
            manifest_gen: 1,
            owner_principal: owner_principal.to_string(),
            required_checks,
            manifest_digest: String::new(),
        };
        m.recompute_digest();
        m
    }

    fn recompute_digest(&mut self) {
        let mut buf = format!(
            "FOS-CHECKS-V1\0{}\0{}:{}\0",
            self.manifest_gen,
            self.owner_principal.len(),
            self.owner_principal
        );
        for c in &self.required_checks {
            buf.push_str(&c.len().to_string());
            buf.push(':');
            buf.push_str(c);
            buf.push('\n');
        }
        self.manifest_digest = blake3_hex(buf.as_bytes());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoCheckpoint {
    pub checkpoint_id: String,
    pub trigger: &'static str,
    pub root_digest: String,
    pub files: BTreeMap<String, (u32, Vec<u8>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceConflict {
    pub path: String,
    pub kind: &'static str,
    pub base_digest: Option<String>,
    pub ours_digest: Option<String>,
    pub theirs_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodySeal {
    pub seal_id: String,
    pub phase: SealPhase,
    pub funded_budget: u64,
    pub funded_custody_alive: bool,
    pub durable_claimed: bool,
    pub writer_region_live_work: usize,
    pub root_digest: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalState {
    Proposed,
    Checked,
    Promoted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeProposal {
    pub proposal_id: String,
    pub ws_id: String,
    pub pinned_target_head: String,
    pub pinned_target_generation: u64,
    pub pinned_manifest_digest: String,
    pub merged_digest: String,
    pub merged_files: BTreeMap<String, (u32, Vec<u8>)>,
    pub drivers_used: Vec<(String, MergeDriverKind)>,
    pub passed_checks: BTreeSet<String>,
    pub check_working_copy_mutated: bool,
    pub no_required_checks_declared: bool,
    pub state: ProposalState,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeRecord {
    pub proposal_id: String,
    pub old_target_head: String,
    pub new_target_head: String,
    pub manifest_digest: String,
    pub no_required_checks_declared: bool,
    pub rolled_back_before_switch: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkspaceError {
    WorkspaceNotFound(String),
    DuplicateWorkspace(String),
    ProposalNotFound(String),
    WorkspaceClosed(String),
    LeaseFenceRefused(LeaseError),
    CheckManifestOwnerRequired { caller: String, owner: String },
    MergeConflictDetected(Vec<WorkspaceConflict>),
    RevalidationRequired(&'static str),
    CheckWorkingCopyMutated,
    RequiredChecksIncomplete { missing: Vec<String> },
    DuplicatePromotionRefused(String),
    InsufficientSealBudget { required: u64, funded: u64 },
    SealNotFound(String),
    Branch(String),
}

impl std::fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WorkspaceError {}

#[derive(Clone, Debug)]
pub struct Workspace {
    pub ws_id: String,
    pub region_id: u64,
    pub thread_id: u64,
    pub base_head_digest: String,
    pub base_files: BTreeMap<String, (u32, Vec<u8>)>,
    pub branch: BranchStack,
    pub checkpoints: Vec<UndoCheckpoint>,
    pub closed: bool,
    pub writer_region_live_work: usize,
    pub stalled_seal: Option<CustodySeal>,
}

fn files_digest(files: &BTreeMap<String, (u32, Vec<u8>)>) -> String {
    let mut buf = String::new();
    for (p, (mode, data)) in files {
        buf.push_str(&p.len().to_string());
        buf.push(':');
        buf.push_str(p);
        buf.push('|');
        buf.push_str(&mode.to_string());
        buf.push('|');
        buf.push_str(&blake3_hex(data));
        buf.push('\n');
    }
    blake3_hex(buf.as_bytes())
}

fn base_layer_from_files(files: &BTreeMap<String, (u32, Vec<u8>)>) -> BaseLayer {
    let mut base = BaseLayer::new();
    for (idx, (p, (mode, data))) in files.iter().enumerate() {
        base.add_file(p, (idx as u64) + 1, *mode, data);
    }
    base
}

fn try_merge_driver(
    driver: MergeDriverKind,
    base: Option<&(u32, Vec<u8>)>,
    ours: Option<&(u32, Vec<u8>)>,
    theirs: Option<&(u32, Vec<u8>)>,
) -> Option<(u32, Vec<u8>)> {
    let (Some((bm, bd)), Some((om, od)), Some((tm, td))) = (base, ours, theirs) else {
        return None;
    };
    if om != bm || tm != bm {
        return None;
    }
    match driver {
        MergeDriverKind::AppendOnly => {
            if od.starts_with(bd) && td.starts_with(bd) {
                let mut merged = bd.clone();
                merged.extend_from_slice(&od[bd.len()..]);
                merged.extend_from_slice(&td[bd.len()..]);
                Some((*bm, merged))
            } else {
                None
            }
        }
        MergeDriverKind::RangeOverlay => {
            if od.len() != bd.len() || td.len() != bd.len() {
                return None;
            }
            let mut merged = bd.clone();
            for i in 0..bd.len() {
                let o_changed = od[i] != bd[i];
                let t_changed = td[i] != bd[i];
                match (o_changed, t_changed) {
                    (true, true) => {
                        if od[i] != td[i] {
                            return None; // Overlapping conflicting byte!
                        }
                        merged[i] = od[i];
                    }
                    (true, false) => merged[i] = od[i],
                    (false, true) => merged[i] = td[i],
                    (false, false) => {}
                }
            }
            Some((*bm, merged))
        }
    }
}

/// Composes `BranchStack` (`STO.08`) and `PathLeaseFencer` (`STO.14`) into versioned
/// agent workspaces, automatic pre-mutation checkpoints, merge queue, and funded seals.
pub struct WorkspaceRegistry {
    target_path_prefix: String,
    target_files: BTreeMap<String, (u32, Vec<u8>)>,
    target_head_digest: String,
    target_generation: u64,
    fencer: PathLeaseFencer,
    check_manifest: CheckManifest,
    merge_drivers: BTreeMap<String, MergeDriverKind>,
    workspaces: BTreeMap<String, Workspace>,
    proposals: BTreeMap<String, MergeProposal>,
    merge_history: Vec<MergeRecord>,
    next_checkpoint_seq: u64,
}

impl WorkspaceRegistry {
    pub fn new(
        target_path_prefix: &str,
        initial_files: BTreeMap<String, (u32, Vec<u8>)>,
        owner_principal: &str,
        required_checks: BTreeSet<String>,
    ) -> Self {
        let target_head_digest = files_digest(&initial_files);
        Self {
            target_path_prefix: target_path_prefix.to_string(),
            target_files: initial_files,
            target_head_digest,
            target_generation: 0,
            fencer: PathLeaseFencer::new(1, 1),
            check_manifest: CheckManifest::new(owner_principal, required_checks),
            merge_drivers: BTreeMap::new(),
            workspaces: BTreeMap::new(),
            proposals: BTreeMap::new(),
            merge_history: Vec::new(),
            next_checkpoint_seq: 1,
        }
    }

    pub fn target_head_digest(&self) -> &str {
        &self.target_head_digest
    }

    pub fn target_files(&self) -> &BTreeMap<String, (u32, Vec<u8>)> {
        &self.target_files
    }

    pub fn fencer(&self) -> &PathLeaseFencer {
        &self.fencer
    }

    pub fn fencer_mut(&mut self) -> &mut PathLeaseFencer {
        &mut self.fencer
    }

    pub fn check_manifest(&self) -> &CheckManifest {
        &self.check_manifest
    }

    pub fn merge_history(&self) -> &[MergeRecord] {
        &self.merge_history
    }

    pub fn workspace(&self, ws_id: &str) -> Option<&Workspace> {
        self.workspaces.get(ws_id)
    }

    pub fn workspace_mut(&mut self, ws_id: &str) -> Result<&mut Workspace, WorkspaceError> {
        self.workspaces
            .get_mut(ws_id)
            .ok_or_else(|| WorkspaceError::WorkspaceNotFound(ws_id.to_string()))
    }

    pub fn register_merge_driver(&mut self, path: &str, driver: MergeDriverKind) {
        self.merge_drivers.insert(path.to_string(), driver);
    }

    /// Replace the target's required-check manifest. Strictly restricted to the target
    /// owner's configuration transaction — a proposer can NEVER drop a required check (`fos-q3mj`).
    pub fn update_check_manifest(
        &mut self,
        caller: &str,
        new_required_checks: BTreeSet<String>,
    ) -> Result<&CheckManifest, WorkspaceError> {
        if caller != self.check_manifest.owner_principal {
            return Err(WorkspaceError::CheckManifestOwnerRequired {
                caller: caller.to_string(),
                owner: self.check_manifest.owner_principal.clone(),
            });
        }
        self.check_manifest.manifest_gen += 1;
        self.check_manifest.required_checks = new_required_checks;
        self.check_manifest.recompute_digest();
        Ok(&self.check_manifest)
    }

    /// Fork an isolated workspace from the current frozen target snapshot (`fos-nyqv`).
    pub fn fork_workspace(
        &mut self,
        ws_id: &str,
        region_id: u64,
        thread_id: u64,
        quota_bytes: u64,
    ) -> Result<String, WorkspaceError> {
        if self.workspaces.contains_key(ws_id) {
            return Err(WorkspaceError::DuplicateWorkspace(ws_id.to_string()));
        }
        let base_files = self.target_files.clone();
        let base_head = self.target_head_digest.clone();
        let branch = BranchStack::from_frozen_base(base_layer_from_files(&base_files), quota_bytes);
        self.workspaces.insert(
            ws_id.to_string(),
            Workspace {
                ws_id: ws_id.to_string(),
                region_id,
                thread_id,
                base_head_digest: base_head.clone(),
                base_files,
                branch,
                checkpoints: Vec::new(),
                closed: false,
                writer_region_live_work: 1,
                stalled_seal: None,
            },
        );
        Ok(base_head)
    }

    /// Take an automatic checkpoint ONLY when the workspace branch has changes (or when
    /// explicitly forced before a bulk delete of base files); unchanged branches take ZERO
    /// checkpoints (`§23.8`).
    fn maybe_auto_checkpoint(
        &mut self,
        ws_id: &str,
        trigger: &'static str,
        force_for_bulk_delete: bool,
    ) -> Result<Option<UndoCheckpoint>, WorkspaceError> {
        let ws = self
            .workspaces
            .get_mut(ws_id)
            .ok_or_else(|| WorkspaceError::WorkspaceNotFound(ws_id.to_string()))?;
        if ws.closed {
            return Err(WorkspaceError::WorkspaceClosed(ws_id.to_string()));
        }
        let current_digest = ws.branch.namespace_digest();
        let changed =
            !ws.branch.incremental_diff().is_empty() || current_digest != ws.base_head_digest;
        if !force_for_bulk_delete
            && (!changed
                || ws
                    .checkpoints
                    .last()
                    .is_some_and(|cp| cp.root_digest == current_digest))
        {
            return Ok(None);
        }
        let seq = self.next_checkpoint_seq;
        self.next_checkpoint_seq = seq + 1;
        let snap = ws.branch.snapshot(&format!("auto-{trigger}-{seq}"));
        let cp = UndoCheckpoint {
            checkpoint_id: format!("cp-{ws_id}-{seq}"),
            trigger,
            root_digest: snap.root_digest,
            files: snap.files,
        };
        ws.checkpoints.push(cp.clone());
        Ok(Some(cp))
    }

    /// Bulk delete `paths` in `ws_id`, automatically taking an undo checkpoint BEFORE deletion (`§23.8`).
    /// Pre-validates every target path before mutating so a missing or duplicate path fails closed
    /// without partial deletion.
    pub fn bulk_delete(
        &mut self,
        ws_id: &str,
        paths: &[&str],
    ) -> Result<Option<UndoCheckpoint>, WorkspaceError> {
        {
            let ws = self
                .workspaces
                .get(ws_id)
                .ok_or_else(|| WorkspaceError::WorkspaceNotFound(ws_id.to_string()))?;
            if ws.closed {
                return Err(WorkspaceError::WorkspaceClosed(ws_id.to_string()));
            }
            if ws.branch.is_frozen() {
                return Err(WorkspaceError::Branch("branch is frozen".into()));
            }
            let mut seen = BTreeSet::new();
            for &p in paths {
                if !seen.insert(p) {
                    return Err(WorkspaceError::Branch(format!(
                        "duplicate bulk_delete path: {p}"
                    )));
                }
                ws.branch
                    .stat(p)
                    .map_err(|e| WorkspaceError::Branch(e.to_string()))?;
            }
        }
        let cp = if paths.len() >= 2 {
            self.maybe_auto_checkpoint(ws_id, "bulk_delete", true)?
        } else {
            None
        };
        let ws = self.workspace_mut(ws_id)?;
        if ws.closed {
            return Err(WorkspaceError::WorkspaceClosed(ws_id.to_string()));
        }
        for p in paths {
            ws.branch
                .unlink(p)
                .map_err(|e| WorkspaceError::Branch(e.to_string()))?;
        }
        Ok(cp)
    }

    /// Attempt to discard a workspace's undo checkpoint. Requires a live shared-target
    /// lease token — a revoked lease CANNOT discard the undo checkpoint (`fos-pth3`)!
    pub fn discard_undo_checkpoint(
        &mut self,
        ws_id: &str,
        checkpoint_id: &str,
        presented_token: LeaseToken,
        caller_region_id: u64,
        caller_thread_id: u64,
    ) -> Result<(), WorkspaceError> {
        let target_probe = format!("{}/HEAD", self.target_path_prefix);
        self.fencer
            .check_write_authorized(
                Some(presented_token),
                caller_region_id,
                caller_thread_id,
                &target_probe,
            )
            .map_err(WorkspaceError::LeaseFenceRefused)?;
        let ws = self.workspace_mut(ws_id)?;
        if ws.closed {
            return Err(WorkspaceError::WorkspaceClosed(ws_id.to_string()));
        }
        if ws.region_id != caller_region_id || ws.thread_id != caller_thread_id {
            return Err(WorkspaceError::LeaseFenceRefused(
                LeaseError::NonHolderWriteRefused {
                    canonical_path: format!("{}/workspace/{ws_id}", self.target_path_prefix),
                    fence_token: presented_token,
                    reason: "caller region/thread does not own workspace",
                },
            ));
        }
        ws.checkpoints.retain(|c| c.checkpoint_id != checkpoint_id);
        Ok(())
    }

    /// Propose a scratch merge of `ws_id` against the current pinned target root & check
    /// manifest WITHOUT mutating the target (`fos-q3mj`). Returns structured conflict evidence
    /// when concurrent edits cannot be resolved by an admitted `MergeDriver`.
    pub fn propose_merge(
        &mut self,
        proposal_id: &str,
        ws_id: &str,
    ) -> Result<MergeProposal, WorkspaceError> {
        if proposal_id.is_empty() {
            return Err(WorkspaceError::ProposalNotFound(String::new()));
        }
        if self.proposals.contains_key(proposal_id) {
            return Err(WorkspaceError::DuplicatePromotionRefused(
                proposal_id.to_string(),
            ));
        }

        let ws = self
            .workspaces
            .get(ws_id)
            .ok_or_else(|| WorkspaceError::WorkspaceNotFound(ws_id.to_string()))?;
        if ws.closed {
            return Err(WorkspaceError::WorkspaceClosed(ws_id.to_string()));
        }

        let base_files = &ws.base_files;
        let ours_files = &self.target_files;
        let theirs_files: BTreeMap<String, (u32, Vec<u8>)> = ws
            .branch
            .visible_namespace()
            .into_iter()
            .map(|(p, (_, m, d))| (p, (m, d)))
            .collect();

        let mut all_paths: BTreeSet<String> = BTreeSet::new();
        for p in base_files
            .keys()
            .chain(ours_files.keys())
            .chain(theirs_files.keys())
        {
            all_paths.insert(p.clone());
        }

        let mut merged = BTreeMap::new();
        let mut drivers_used = Vec::new();
        let mut conflicts = Vec::new();

        for path in all_paths {
            let b = base_files.get(&path);
            let o = ours_files.get(&path);
            let t = theirs_files.get(&path);
            let o_changed = o != b;
            let t_changed = t != b;

            match (o_changed, t_changed) {
                (false, false) => {
                    if let Some(v) = b {
                        merged.insert(path, v.clone());
                    }
                }
                (true, false) => {
                    if let Some(v) = o {
                        merged.insert(path, v.clone());
                    }
                }
                (false, true) => {
                    if let Some(v) = t {
                        merged.insert(path, v.clone());
                    }
                }
                (true, true) => {
                    if o == t {
                        if let Some(v) = o {
                            merged.insert(path, v.clone());
                        }
                    } else if let Some(&drv) = self.merge_drivers.get(&path)
                        && let Some(resolved) = try_merge_driver(drv, b, o, t)
                    {
                        drivers_used.push((path.clone(), drv));
                        merged.insert(path, resolved);
                    } else {
                        conflicts.push(WorkspaceConflict {
                            path,
                            kind: match (o, t) {
                                (None, Some(_)) | (Some(_), None) => "delete_vs_modify",
                                _ => "content_conflict",
                            },
                            base_digest: b.map(|(_, d)| blake3_hex(d)),
                            ours_digest: o.map(|(_, d)| blake3_hex(d)),
                            theirs_digest: t.map(|(_, d)| blake3_hex(d)),
                        });
                    }
                }
            }
        }

        // Detect file-vs-directory ancestor/descendant collisions across branches (e.g. left
        // creates file `pkg`, right creates `pkg/mod.rs`).
        let mut collision_paths = BTreeSet::new();
        for path in merged.keys() {
            let mut prefix = path.as_str();
            while let Some((anc, _)) = prefix.rsplit_once('/') {
                if merged.contains_key(anc) {
                    collision_paths.insert(anc.to_string());
                    collision_paths.insert(path.clone());
                }
                prefix = anc;
            }
        }
        for path in collision_paths {
            let b = base_files.get(&path);
            let o = ours_files.get(&path);
            let t = theirs_files.get(&path);
            conflicts.push(WorkspaceConflict {
                path,
                kind: "file_dir_collision",
                base_digest: b.map(|(_, d)| blake3_hex(d)),
                ours_digest: o.map(|(_, d)| blake3_hex(d)),
                theirs_digest: t.map(|(_, d)| blake3_hex(d)),
            });
        }

        if !conflicts.is_empty() {
            return Err(WorkspaceError::MergeConflictDetected(conflicts));
        }

        // Automatic checkpoint only after conflict-free merge succeeds (skipped if branch unchanged),
        // so conflicted proposals never leak spurious undo checkpoints.
        let _ = self.maybe_auto_checkpoint(ws_id, "propose_merge", false)?;

        let merged_digest = files_digest(&merged);
        let prop = MergeProposal {
            proposal_id: proposal_id.to_string(),
            ws_id: ws_id.to_string(),
            pinned_target_head: self.target_head_digest.clone(),
            pinned_target_generation: self.target_generation,
            pinned_manifest_digest: self.check_manifest.manifest_digest.clone(),
            merged_digest,
            merged_files: merged,
            drivers_used,
            passed_checks: BTreeSet::new(),
            check_working_copy_mutated: false,
            no_required_checks_declared: self.check_manifest.required_checks.is_empty(),
            state: ProposalState::Proposed,
        };
        self.proposals.insert(proposal_id.to_string(), prop.clone());
        Ok(prop)
    }

    /// Record check execution against `proposal_id`. If `mutate_working_copy` is true,
    /// marks the check working copy tampered so promotion MUST fail closed (`fos-q3mj`).
    pub fn run_checks(
        &mut self,
        proposal_id: &str,
        passed_checks: BTreeSet<String>,
        mutate_working_copy: bool,
    ) -> Result<(), WorkspaceError> {
        let prop = self
            .proposals
            .get_mut(proposal_id)
            .ok_or_else(|| WorkspaceError::ProposalNotFound(proposal_id.to_string()))?;
        if prop.state == ProposalState::Promoted {
            return Err(WorkspaceError::DuplicatePromotionRefused(
                proposal_id.to_string(),
            ));
        }
        prop.passed_checks = passed_checks;
        if mutate_working_copy {
            prop.check_working_copy_mutated = true;
            prop.state = ProposalState::Proposed;
        } else if !prop.check_working_copy_mutated {
            prop.state = ProposalState::Checked;
        }
        Ok(())
    }

    /// Atomically promote a verified `MergeProposal` to the target root (`fos-pth3`, `fos-q3mj`).
    /// Enforces live lease fencing, current check manifest + target head pins, untampered
    /// check working copy, duplicate promotion refusal, and power cuts on both sides of switch!
    pub fn promote_proposal(
        &mut self,
        proposal_id: &str,
        presented_lease_token: LeaseToken,
        caller_region_id: u64,
        caller_thread_id: u64,
        power_cut: Option<SwitchPowerCut>,
    ) -> Result<MergeRecord, WorkspaceError> {
        // 1. Live shared-target lease fence (`fos-pth3`)!
        let target_probe = format!("{}/HEAD", self.target_path_prefix);
        self.fencer
            .check_write_authorized(
                Some(presented_lease_token),
                caller_region_id,
                caller_thread_id,
                &target_probe,
            )
            .map_err(WorkspaceError::LeaseFenceRefused)?;

        let prop = self
            .proposals
            .get(proposal_id)
            .ok_or_else(|| WorkspaceError::ProposalNotFound(proposal_id.to_string()))?
            .clone();

        // Authorize every modified/added/deleted target path against active subtree leases
        // and frozen bases (`FOS-INV-18`), not just `HEAD`.
        let target_prefix = self.target_path_prefix.trim_end_matches('/');
        let mut modified_paths: BTreeSet<&str> = BTreeSet::new();
        for k in self.target_files.keys() {
            if self.target_files.get(k) != prop.merged_files.get(k) {
                modified_paths.insert(k.as_str());
            }
        }
        for k in prop.merged_files.keys() {
            if self.target_files.get(k) != prop.merged_files.get(k) {
                modified_paths.insert(k.as_str());
            }
        }
        for rel in modified_paths {
            let full = format!("{target_prefix}/{}", rel.trim_start_matches('/'));
            self.fencer
                .check_write_authorized(
                    Some(presented_lease_token),
                    caller_region_id,
                    caller_thread_id,
                    &full,
                )
                .map_err(WorkspaceError::LeaseFenceRefused)?;
        }

        if prop.state == ProposalState::Promoted {
            return Err(WorkspaceError::DuplicatePromotionRefused(
                proposal_id.to_string(),
            ));
        }
        if prop.pinned_manifest_digest != self.check_manifest.manifest_digest {
            return Err(WorkspaceError::RevalidationRequired(
                "check manifest replaced after scratch merge",
            ));
        }
        if prop.pinned_target_head != self.target_head_digest
            || prop.pinned_target_generation != self.target_generation
        {
            return Err(WorkspaceError::RevalidationRequired(
                "target head moved after scratch merge",
            ));
        }
        if prop.check_working_copy_mutated {
            return Err(WorkspaceError::CheckWorkingCopyMutated);
        }
        let missing: Vec<String> = self
            .check_manifest
            .required_checks
            .difference(&prop.passed_checks)
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(WorkspaceError::RequiredChecksIncomplete { missing });
        }

        let old_head = self.target_head_digest.clone();
        if power_cut == Some(SwitchPowerCut::BeforeRootSwitch) {
            // Cut BEFORE root switch -> zero ref movement; target remains at verified `old_head`!
            return Ok(MergeRecord {
                proposal_id: prop.proposal_id,
                old_target_head: old_head.clone(),
                new_target_head: old_head,
                manifest_digest: self.check_manifest.manifest_digest.clone(),
                no_required_checks_declared: prop.no_required_checks_declared,
                rolled_back_before_switch: true,
            });
        }

        // Atomic root switch!
        self.target_files = prop.merged_files.clone();
        self.target_head_digest = prop.merged_digest.clone();
        self.target_generation = self.target_generation.saturating_add(1);
        if let Some(p) = self.proposals.get_mut(proposal_id) {
            p.state = ProposalState::Promoted;
        }
        let rec = MergeRecord {
            proposal_id: prop.proposal_id,
            old_target_head: old_head,
            new_target_head: self.target_head_digest.clone(),
            manifest_digest: self.check_manifest.manifest_digest.clone(),
            no_required_checks_declared: prop.no_required_checks_declared,
            rolled_back_before_switch: false,
        };
        self.merge_history.push(rec.clone());
        Ok(rec)
    }

    /// Close workspace while sealing stalls (`fos-fytb`, `FOS-INV-04`):
    /// closes the writer region (`writer_region_live_work == 0`), preserves funded custody
    /// under `SealPhase::FrozenPendingDurability`, and grants NO premature durability claim!
    pub fn close_workspace_with_stalled_seal(
        &mut self,
        ws_id: &str,
        seal_id: &str,
        funded_budget: u64,
    ) -> Result<CustodySeal, WorkspaceError> {
        if seal_id.is_empty() {
            return Err(WorkspaceError::SealNotFound(String::new()));
        }
        const MIN_SEAL_BUDGET: u64 = 16;
        if funded_budget < MIN_SEAL_BUDGET {
            return Err(WorkspaceError::InsufficientSealBudget {
                required: MIN_SEAL_BUDGET,
                funded: funded_budget,
            });
        }
        let ws = self.workspace_mut(ws_id)?;
        if ws.closed {
            return Err(WorkspaceError::WorkspaceClosed(ws_id.to_string()));
        }
        let digest = ws.branch.namespace_digest();
        ws.closed = true;
        ws.writer_region_live_work = 0;
        ws.branch.freeze_for_pending_seal();
        let custody = CustodySeal {
            seal_id: seal_id.to_string(),
            phase: SealPhase::FrozenPendingDurability,
            funded_budget,
            funded_custody_alive: true,
            durable_claimed: false,
            writer_region_live_work: 0,
            root_digest: digest,
        };
        ws.stalled_seal = Some(custody.clone());
        Ok(custody)
    }

    /// Complete the previously stalled funded seal after durability succeeds (`fos-fytb`).
    pub fn complete_funded_seal(
        &mut self,
        ws_id: &str,
        seal_id: &str,
    ) -> Result<CustodySeal, WorkspaceError> {
        let ws = self.workspace_mut(ws_id)?;
        let seal = ws
            .stalled_seal
            .as_mut()
            .filter(|s| s.seal_id == seal_id)
            .ok_or_else(|| WorkspaceError::SealNotFound(seal_id.to_string()))?;
        let budget = seal.funded_budget;
        let rec = ws
            .branch
            .freeze_and_seal(seal_id, budget, false)
            .map_err(|e| WorkspaceError::Branch(e.to_string()))?
            .ok_or_else(|| WorkspaceError::SealNotFound(seal_id.to_string()))?;
        seal.phase = rec.phase;
        seal.durable_claimed = rec.phase == SealPhase::DurableSnapshot;
        seal.root_digest = rec.root_digest;
        Ok(seal.clone())
    }
}

/// Integrated `AGT.07` runner (`fos-nyqv`, `fos-pth3`, `fos-q3mj`, `fos-fytb`, `fos-qse0`).
pub fn run_agt07_integrated() -> Result<String, crate::device::FfsdError> {
    let mut base = BTreeMap::new();
    base.insert(".git/index".into(), (0o644, b"IDX-BASE-V1".to_vec()));
    base.insert("src/app.rs".into(), (0o644, b"fn main() {}\n".to_vec()));
    base.insert("events.log".into(), (0o644, b"line0\n".to_vec()));
    base.insert("bitmap.bin".into(), (0o644, vec![0u8; 8]));

    let mut checks = BTreeSet::new();
    checks.insert("unit".to_string());
    checks.insert("clippy".to_string());

    let mut reg = WorkspaceRegistry::new("repo/main", base, "owner:main", checks.clone());
    reg.register_merge_driver("events.log", MergeDriverKind::AppendOnly);
    reg.register_merge_driver("bitmap.bin", MergeDriverKind::RangeOverlay);

    // 1. `fos-nyqv`: fork two workspaces from one snapshot, mutate ws-a's .git/index ->
    //    ws-b's .git/index and target remain untouched; unchanged branch takes ZERO checkpoints!
    let _ = reg
        .fork_workspace("ws-a", 10, 101, 65_536)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let _ = reg
        .fork_workspace("ws-b", 20, 202, 65_536)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    // Unchanged branch proposal -> ZERO auto-checkpoints!
    let _ = reg
        .propose_merge("prop-empty", "ws-b")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let zero_cp_unchanged = reg
        .workspace("ws-b")
        .is_some_and(|w| w.checkpoints.is_empty());

    reg.workspace_mut("ws-a")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?
        .branch
        .write_at(".git/index", 0, b"IDX-WSA-DIRTY")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let sib_idx = reg
        .workspace("ws-b")
        .unwrap()
        .branch
        .read_file(".git/index")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let nyqv_ok = zero_cp_unchanged
        && sib_idx == b"IDX-BASE-V1"
        && reg
            .target_files()
            .get(".git/index")
            .map(|(_, d)| d.as_slice())
            == Some(b"IDX-BASE-V1");

    // 2. `fos-pth3`: acquire shared-target lease, take auto-checkpoint on propose, revoke lease
    //    before promotion -> stale writer CANNOT alter target OR discard undo checkpoint!
    let lease_a = reg
        .fencer_mut()
        .acquire_lease("sess-a", "k-a", 10, 101, "repo/main/**", 100)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let _ = reg
        .propose_merge("prop-a", "ws-a")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    reg.run_checks("prop-a", checks.clone(), false)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let cp_id = reg.workspace("ws-a").unwrap().checkpoints[0]
        .checkpoint_id
        .clone();
    reg.fencer_mut()
        .revoke_lease(lease_a.token)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let stale_promote_blocked = matches!(
        reg.promote_proposal("prop-a", lease_a.token, 10, 101, None),
        Err(WorkspaceError::LeaseFenceRefused(_))
    );
    let stale_discard_blocked = matches!(
        reg.discard_undo_checkpoint("ws-a", &cp_id, lease_a.token, 10, 101),
        Err(WorkspaceError::LeaseFenceRefused(_))
    );
    let cp_intact = reg.workspace("ws-a").unwrap().checkpoints.len() == 1;
    let pth3_ok = stale_promote_blocked && stale_discard_blocked && cp_intact;

    // 3. `fos-q3mj`: proposer cannot drop required check; owner replaces check manifest after
    //    scratch merge -> forces revalidation; power cut before/after switch safe; no dup promote!
    let mut reduced = BTreeSet::new();
    reduced.insert("unit".to_string());
    let proposer_drop_refused = matches!(
        reg.update_check_manifest("proposer:ws-b", reduced),
        Err(WorkspaceError::CheckManifestOwnerRequired { .. })
    );
    let lease_b = reg
        .fencer_mut()
        .acquire_lease("sess-b", "k-b", 20, 202, "repo/main/**", 100)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    reg.workspace_mut("ws-b")
        .unwrap()
        .branch
        .write_at("events.log", 6, b"from-b\n")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let _ = reg
        .propose_merge("prop-b1", "ws-b")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    reg.run_checks("prop-b1", checks.clone(), false)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    // Owner updates check manifest AFTER scratch merge -> prop-b1 MUST require revalidation!
    let mut checks_v2 = checks;
    checks_v2.insert("miri".to_string());
    reg.update_check_manifest("owner:main", checks_v2.clone())
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let reval_required = matches!(
        reg.promote_proposal("prop-b1", lease_b.token, 20, 202, None),
        Err(WorkspaceError::RevalidationRequired(_))
    );
    // Re-propose against new manifest, cut power BEFORE switch (no ref movement), then AFTER switch + reject dup!
    let _ = reg
        .propose_merge("prop-b2", "ws-b")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    reg.run_checks("prop-b2", checks_v2, false)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let head_before = reg.target_head_digest().to_string();
    let pre_cut = reg
        .promote_proposal(
            "prop-b2",
            lease_b.token,
            20,
            202,
            Some(SwitchPowerCut::BeforeRootSwitch),
        )
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let pre_cut_safe = pre_cut.rolled_back_before_switch && reg.target_head_digest() == head_before;
    let post_cut = reg
        .promote_proposal(
            "prop-b2",
            lease_b.token,
            20,
            202,
            Some(SwitchPowerCut::AfterRootSwitch),
        )
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let dup_refused = matches!(
        reg.promote_proposal("prop-b2", lease_b.token, 20, 202, None),
        Err(WorkspaceError::DuplicatePromotionRefused(_))
    );
    let q3mj_ok = proposer_drop_refused
        && reval_required
        && pre_cut_safe
        && !post_cut.rolled_back_before_switch
        && reg.target_head_digest() == post_cut.new_target_head
        && dup_refused;

    // 4. `fos-fytb`: close workspace while sealing stalls -> writer_region_live_work==0, funded
    //    custody survives without premature durability claim, then completes durably!
    let stalled = reg
        .close_workspace_with_stalled_seal("ws-a", "seal-wsa-1", 64)
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let stalled_ok = stalled.phase == SealPhase::FrozenPendingDurability
        && stalled.funded_custody_alive
        && !stalled.durable_claimed
        && stalled.writer_region_live_work == 0;
    let done = reg
        .complete_funded_seal("ws-a", "seal-wsa-1")
        .map_err(|e| crate::device::FfsdError::OracleViolation(e.to_string()))?;
    let fytb_ok = stalled_ok
        && done.phase == SealPhase::DurableSnapshot
        && done.durable_claimed
        && done.root_digest == stalled.root_digest;

    let all_passed = nyqv_ok && pth3_ok && q3mj_ok && fytb_ok;
    let digest = blake3_hex(
        format!(
            "agt07:{nyqv_ok}:{pth3_ok}:{q3mj_ok}:{fytb_ok}:{}:{}",
            reg.target_head_digest(),
            done.root_digest
        )
        .as_bytes(),
    );
    Ok(format!(
        "{{\"target\":\"ffsd/agt07\",\"embedding\":\"Simulated\",\"fos_nyqv\":{nyqv_ok},\"fos_pth3\":{pth3_ok},\"fos_q3mj\":{q3mj_ok},\"fos_fytb\":{fytb_ok},\"target_head_digest\":\"{}\",\"fixture_digest\":\"{digest}\",\"all_passed\":{all_passed}}}",
        reg.target_head_digest()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_base() -> BTreeMap<String, (u32, Vec<u8>)> {
        let mut base = BTreeMap::new();
        base.insert("src/lib.rs".into(), (0o644, b"pub fn orig() {}\n".to_vec()));
        base
    }

    fn test_checks() -> BTreeSet<String> {
        let mut checks = BTreeSet::new();
        checks.insert("unit".to_string());
        checks
    }

    #[test]
    fn merge_queue_region_promotes_checked_proposal_after_author_closes_workspace() {
        let mut reg = WorkspaceRegistry::new("repo/main", test_base(), "owner:main", test_checks());
        reg.fork_workspace("ws-author", 10, 101, 65_536)
            .expect("fork author workspace");
        let checked_bytes = b"pub fn checked_by_queue() {}\n";
        reg.workspace_mut("ws-author")
            .expect("ws-author")
            .branch
            .write_at("src/lib.rs", 0, checked_bytes)
            .expect("author edit");
        reg.propose_merge("p-queue-1", "ws-author")
            .expect("author propose");
        reg.run_checks("p-queue-1", test_checks(), false)
            .expect("checks pass");

        // Author closes workspace (handing branch off for sealing) before the merge queue lands it.
        reg.close_workspace_with_stalled_seal("ws-author", "seal-author-1", 64)
            .expect("close author workspace");
        let head_before = reg.target_head_digest().to_string();

        // Region B (merge queue) without a live lease on `repo/main/**` is refused and head stays put.
        let wrong_lease = reg
            .fencer_mut()
            .acquire_lease("s-other", "k-other", 20, 202, "other/target/**", 100)
            .expect("wrong target lease");
        let refused = reg
            .promote_proposal("p-queue-1", wrong_lease.token, 20, 202, None)
            .expect_err("merge queue without target lease must be refused");
        assert!(
            matches!(refused, WorkspaceError::LeaseFenceRefused(_)),
            "expected LeaseFenceRefused, got: {refused:?}"
        );
        assert_eq!(reg.target_head_digest(), head_before);
        assert_eq!(reg.target_files()["src/lib.rs"].1, b"pub fn orig() {}\n");

        // Region B with a live lease on `repo/main/**` promotes the checked proposal cleanly.
        let queue_lease = reg
            .fencer_mut()
            .acquire_lease("s-queue", "k-queue", 20, 202, "repo/main/**", 100)
            .expect("queue lease");
        let rec = reg
            .promote_proposal("p-queue-1", queue_lease.token, 20, 202, None)
            .expect("merge queue with target lease must promote checked proposal");
        assert_ne!(rec.new_target_head, head_before);
        assert_eq!(reg.target_head_digest(), rec.new_target_head);
        assert_eq!(reg.target_files()["src/lib.rs"].1, checked_bytes);
    }
}
