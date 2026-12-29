//! `STA.08 G3` (`fos-3uook`: `fos-uwmif`, `fos-g6uik`, `fos-hgl71`, `fos-sj7rg`,
//! `fos-0c1ty`, `fos-sulbf`, `fos-jtrdg`): Simulated A/B update protocol,
//! cold vs warm journal separation, crash-cut enumeration across thresholds 1–3,
//! `FloorPending` monotonic rollback-floor recovery, spent-authority persistence
//! across rollback, generation-fenced post-commit migrations, and dual-corrupt-
//! journal authenticated recovery (`§21.3`, `UCR-36`, `FOS-INV-17/26/29`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use fos_kernel_crypto::ed25519::verify as verify_ed25519;
use fos_kernel_crypto::sha256::{HmacSha256, ct_eq, sha256};

use crate::bootfs::hex_encode;
use crate::ed25519_sign::{G0_FIXTURE_TEST_PUBLIC_KEY, public_key_from_seed, sign as sign_ed25519};
use crate::journal::{ColdUpdateJournal, DebitOutcome, JournalError, JournalState, SlotId};

pub const CHANNEL_INDEX_DOMAIN: &[u8] = b"FOS-CHANNEL-INDEX-V1\0";
pub const SLOT_MANIFEST_DOMAIN: &[u8] = b"FOS-SLOT-MANIFEST-V1\0";
pub const WARM_HEALTH_DOMAIN: &[u8] = b"FOS-WARM-UPDATE-V1\0";
pub const FLOOR_AUTH_DOMAIN: &[u8] = b"FOS-FLOOR-AUTH-V2\0";
pub const MAX_ORDINARY_COLD_PUBLICATIONS: u64 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatTable {
    pub witness_read_min: u16,
    pub witness_read_max: u16,
    pub witness_write_ver: u16,
    pub fs_read_min: u16,
    pub fs_read_max: u16,
    pub fs_write_ver: u16,
    pub journal_ver: u16,
}

impl FormatTable {
    pub fn v1() -> Self {
        Self {
            witness_read_min: 1,
            witness_read_max: 1,
            witness_write_ver: 1,
            fs_read_min: 1,
            fs_read_max: 1,
            fs_write_ver: 1,
            journal_ver: 1,
        }
    }

    pub fn dual_reader_v1_v2(write_ver: u16) -> Self {
        Self {
            witness_read_min: 1,
            witness_read_max: 2,
            witness_write_ver: write_ver,
            fs_read_min: 1,
            fs_read_max: 2,
            fs_write_ver: write_ver,
            journal_ver: 1,
        }
    }

    /// True if `self` can read every Witness and FS version written by `other`.
    pub fn can_read_written_by(&self, other: &Self) -> bool {
        other.witness_write_ver >= self.witness_read_min
            && other.witness_write_ver <= self.witness_read_max
            && other.fs_write_ver >= self.fs_read_min
            && other.fs_write_ver <= self.fs_read_max
            && self.journal_ver == other.journal_ver
    }

    pub fn encode(&self) -> [u8; 14] {
        let mut out = [0u8; 14];
        out[0..2].copy_from_slice(&self.witness_read_min.to_le_bytes());
        out[2..4].copy_from_slice(&self.witness_read_max.to_le_bytes());
        out[4..6].copy_from_slice(&self.witness_write_ver.to_le_bytes());
        out[6..8].copy_from_slice(&self.fs_read_min.to_le_bytes());
        out[8..10].copy_from_slice(&self.fs_read_max.to_le_bytes());
        out[10..12].copy_from_slice(&self.fs_write_ver.to_le_bytes());
        out[12..14].copy_from_slice(&self.journal_ver.to_le_bytes());
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSlotManifest {
    pub version: String,
    pub build_id: String,
    pub payload_digest: [u8; 32],
    pub payload_len: u64,
    pub rollback_counter: u64,
    pub security_release: bool,
    pub formats: FormatTable,
    pub signature: [u8; 64],
}

impl SignedSlotManifest {
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(128);
        msg.extend_from_slice(SLOT_MANIFEST_DOMAIN);
        msg.extend_from_slice(&(self.version.len() as u32).to_le_bytes());
        msg.extend_from_slice(self.version.as_bytes());
        msg.extend_from_slice(&(self.build_id.len() as u32).to_le_bytes());
        msg.extend_from_slice(self.build_id.as_bytes());
        msg.extend_from_slice(&self.payload_digest);
        msg.extend_from_slice(&self.payload_len.to_le_bytes());
        msg.extend_from_slice(&self.rollback_counter.to_le_bytes());
        msg.push(u8::from(self.security_release));
        msg.extend_from_slice(&self.formats.encode());
        msg
    }

    pub fn manifest_digest(&self) -> [u8; 32] {
        sha256(&self.signing_message())
    }

    pub fn create_signed(
        version: &str,
        build_id: &str,
        payload: &[u8],
        rollback_counter: u64,
        security_release: bool,
        formats: FormatTable,
        signing_seed: &[u8; 32],
    ) -> Self {
        let mut m = Self {
            version: version.to_string(),
            build_id: build_id.to_string(),
            payload_digest: sha256(payload),
            payload_len: payload.len() as u64,
            rollback_counter,
            security_release,
            formats,
            signature: [0u8; 64],
        };
        let msg = m.signing_message();
        m.signature = sign_ed25519(signing_seed, &msg);
        m
    }

    pub fn verify_signature(&self, root_pubkey: &[u8; 32]) -> bool {
        if ct_eq(root_pubkey, &G0_FIXTURE_TEST_PUBLIC_KEY) {
            return false;
        }
        let msg = self.signing_message();
        verify_ed25519(root_pubkey, &msg, &self.signature).is_ok()
    }

    fn verify_payload(&self, bytes: &[u8]) -> Result<(), UpdateError> {
        if bytes.is_empty() {
            return Err(UpdateError::EmptySlotPayload);
        }
        if bytes.len() as u64 != self.payload_len || sha256(bytes) != self.payload_digest {
            return Err(UpdateError::PayloadDigestMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedChannelIndex {
    pub channel_id: String,
    pub latest_manifest_digest: [u8; 32],
    pub issued_at_secs: u64,
    pub expires_at_secs: u64,
    pub signature: [u8; 64],
}

impl SignedChannelIndex {
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(96);
        msg.extend_from_slice(CHANNEL_INDEX_DOMAIN);
        msg.extend_from_slice(&(self.channel_id.len() as u32).to_le_bytes());
        msg.extend_from_slice(self.channel_id.as_bytes());
        msg.extend_from_slice(&self.latest_manifest_digest);
        msg.extend_from_slice(&self.issued_at_secs.to_le_bytes());
        msg.extend_from_slice(&self.expires_at_secs.to_le_bytes());
        msg
    }

    pub fn create_signed(
        channel_id: &str,
        manifest: &SignedSlotManifest,
        issued_at_secs: u64,
        expires_at_secs: u64,
        signing_seed: &[u8; 32],
    ) -> Self {
        let mut idx = Self {
            channel_id: channel_id.to_string(),
            latest_manifest_digest: manifest.manifest_digest(),
            issued_at_secs,
            expires_at_secs,
            signature: [0u8; 64],
        };
        let msg = idx.signing_message();
        idx.signature = sign_ed25519(signing_seed, &msg);
        idx
    }

    pub fn verify(&self, root_pubkey: &[u8; 32], now_secs: u64) -> Result<(), UpdateError> {
        if ct_eq(root_pubkey, &G0_FIXTURE_TEST_PUBLIC_KEY) {
            return Err(UpdateError::InvalidChannelSignature);
        }
        let msg = self.signing_message();
        if verify_ed25519(root_pubkey, &msg, &self.signature).is_err() {
            return Err(UpdateError::InvalidChannelSignature);
        }
        if self.expires_at_secs < self.issued_at_secs || now_secs > self.expires_at_secs {
            return Err(UpdateError::ChannelIndexExpired {
                now_secs,
                expires_at_secs: self.expires_at_secs,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmHealthDeclaration {
    pub trial_id: u64,
    pub boot_id: u64,
    pub slot: SlotId,
    pub booted_digest: [u8; 32],
    pub declared_at_tick: u64,
    pub mac: [u8; 32],
}

impl WarmHealthDeclaration {
    fn compute_mac(
        warm_key: &[u8; 32],
        trial_id: u64,
        boot_id: u64,
        slot: SlotId,
        booted_digest: &[u8; 32],
        declared_at_tick: u64,
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(80);
        msg.extend_from_slice(WARM_HEALTH_DOMAIN);
        msg.extend_from_slice(&trial_id.to_le_bytes());
        msg.extend_from_slice(&boot_id.to_le_bytes());
        msg.push(slot as u8);
        msg.extend_from_slice(booted_digest);
        msg.extend_from_slice(&declared_at_tick.to_le_bytes());
        let mut mac = HmacSha256::new(warm_key);
        mac.update(&msg);
        mac.finalize()
    }

    pub fn create(
        warm_key: &[u8; 32],
        trial_id: u64,
        boot_id: u64,
        slot: SlotId,
        booted_digest: [u8; 32],
        declared_at_tick: u64,
    ) -> Self {
        let mac = Self::compute_mac(
            warm_key,
            trial_id,
            boot_id,
            slot,
            &booted_digest,
            declared_at_tick,
        );
        Self {
            trial_id,
            boot_id,
            slot,
            booted_digest,
            declared_at_tick,
            mac,
        }
    }

    pub fn verify_mac(&self, warm_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            warm_key,
            self.trial_id,
            self.boot_id,
            self.slot,
            &self.booted_digest,
            self.declared_at_tick,
        );
        ct_eq(&expected, &self.mac)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmWitnessRecord {
    pub seq: u64,
    pub format_version: u16,
    pub kind: String,
    pub trial_id: u64,
    pub boot_id: u64,
    pub payload_digest: [u8; 32],
    pub prev_hash: [u8; 32],
    pub record_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackPolicy {
    Preserve { manifest_digest: [u8; 32] },
    AllowLoss,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorTransitionAuth {
    pub auth_id: u64,
    pub host_id: String,
    pub old_floor: u64,
    pub target_floor: u64,
    pub release_digest: [u8; 32],
    pub manifest_digest: [u8; 32],
    pub trial_id: Option<u64>,
    pub fallback: FallbackPolicy,
    pub expires_at_secs: u64,
    pub signature: [u8; 64],
}

impl FloorTransitionAuth {
    fn matches_release(&self, release: &SignedSlotManifest) -> bool {
        ct_eq(&self.release_digest, &release.payload_digest)
            && ct_eq(&self.manifest_digest, &release.manifest_digest())
    }

    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(176);
        msg.extend_from_slice(FLOOR_AUTH_DOMAIN);
        msg.extend_from_slice(&self.auth_id.to_le_bytes());
        msg.extend_from_slice(&(self.host_id.len() as u32).to_le_bytes());
        msg.extend_from_slice(self.host_id.as_bytes());
        msg.extend_from_slice(&self.old_floor.to_le_bytes());
        msg.extend_from_slice(&self.target_floor.to_le_bytes());
        msg.extend_from_slice(&self.release_digest);
        msg.extend_from_slice(&self.manifest_digest);
        msg.push(u8::from(self.trial_id.is_some()));
        if let Some(id) = self.trial_id {
            msg.extend_from_slice(&id.to_le_bytes());
        }
        match self.fallback {
            FallbackPolicy::Preserve { manifest_digest } => {
                msg.push(0);
                msg.extend_from_slice(&manifest_digest);
            }
            FallbackPolicy::AllowLoss => msg.push(1),
        }
        msg.extend_from_slice(&self.expires_at_secs.to_le_bytes());
        msg
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        auth_id: u64,
        host_id: &str,
        old_floor: u64,
        target_floor: u64,
        release: &SignedSlotManifest,
        trial_id: Option<u64>,
        fallback: FallbackPolicy,
        expires_at_secs: u64,
        admin_seed: &[u8; 32],
    ) -> Self {
        let mut a = Self {
            auth_id,
            host_id: host_id.to_string(),
            old_floor,
            target_floor,
            release_digest: release.payload_digest,
            manifest_digest: release.manifest_digest(),
            trial_id,
            fallback,
            expires_at_secs,
            signature: [0u8; 64],
        };
        let msg = a.signing_message();
        a.signature = sign_ed25519(admin_seed, &msg);
        a
    }

    pub fn verify(
        &self,
        admin_pubkey: &[u8; 32],
        host_id: &str,
        now_secs: u64,
    ) -> Result<(), UpdateError> {
        if ct_eq(admin_pubkey, &G0_FIXTURE_TEST_PUBLIC_KEY) {
            return Err(UpdateError::InvalidFloorAuthorization);
        }
        let msg = self.signing_message();
        if verify_ed25519(admin_pubkey, &msg, &self.signature).is_err() {
            return Err(UpdateError::InvalidFloorAuthorization);
        }
        if self.host_id != host_id
            || self.auth_id == 0
            || self.trial_id == Some(0)
            || self.old_floor == self.target_floor
        {
            return Err(UpdateError::InvalidFloorAuthorization);
        }
        if now_secs > self.expires_at_secs {
            return Err(UpdateError::FloorAuthorizationExpired);
        }
        if self.target_floor < self.old_floor {
            return Err(UpdateError::FloorDecreaseForbidden {
                current: self.old_floor,
                requested: self.target_floor,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionPhase {
    PreSeparatorLoader,
    PostSeparatorService,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorPendingFence {
    pub authorization: FloorTransitionAuth,
    pub committed_slot: SlotId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonotonicNvCounter {
    actual_value: u64,
    physical_writes: u64,
}

impl MonotonicNvCounter {
    pub fn new(initial: u64) -> Self {
        Self {
            actual_value: initial,
            physical_writes: 0,
        }
    }

    pub fn read(&self) -> u64 {
        self.actual_value
    }

    pub fn physical_writes(&self) -> u64 {
        self.physical_writes
    }

    /// Increment strictly by +1. If `drop_reply` is true, the physical NV
    /// increment succeeds before returning `LostCounterReply` so recovery must
    /// reread the counter rather than double-incrementing (`fos-sj7rg`).
    pub fn increment_once(&mut self, drop_reply: bool) -> Result<u64, UpdateError> {
        self.actual_value = self.actual_value.saturating_add(1);
        self.physical_writes = self.physical_writes.saturating_add(1);
        if drop_reply {
            return Err(UpdateError::LostCounterReply);
        }
        Ok(self.actual_value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotStatus {
    Committed,
    Fallback,
    Staged,
    Trial,
    Retired,
    FailedTrial,
    Unverified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotRecord {
    pub slot: SlotId,
    // Freeze the entire verified release, including its format and
    // security policy, independently of the mutable simulated slot.
    admitted_manifest_digest: [u8; 32],
    pub manifest: SignedSlotManifest,
    pub payload: Vec<u8>,
    pub status: SlotStatus,
    pub trial_settings: BTreeMap<String, String>,
}

impl SlotRecord {
    pub(crate) fn verify(&self, root: &[u8; 32]) -> Result<(), UpdateError> {
        if !self.manifest.verify_signature(root) {
            return Err(UpdateError::InvalidManifestSignature);
        }
        if !ct_eq(
            &self.manifest.manifest_digest(),
            &self.admitted_manifest_digest,
        ) {
            return Err(UpdateError::SlotSelectionMismatch);
        }
        self.manifest.verify_payload(&self.payload)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReader {
    pub reader_id: String,
    pub formats: FormatTable,
    pub pinned_on_recovery_medium: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationIntent {
    pub floor_auth_id: u64,
    pub target_format_ver: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MigrationFence {
    write_generation: u64,
    oldest: FormatTable,
    active: FormatTable,
    recovery_readers: BTreeMap<String, RecoveryReader>,
    finalized_floor: Option<FloorTransitionAuth>,
    pending: Option<MigrationIntent>,
    published: Option<MigrationIntent>,
}

impl MigrationFence {
    // Read ranges are contiguous and both writer versions only increase.
    // Checking both endpoints covers intermediate versions still in the log.
    fn readable_by(&self, formats: &FormatTable) -> bool {
        formats.can_read_written_by(&self.oldest) && formats.can_read_written_by(&self.active)
    }

    fn check_reader(
        &self,
        target: &FormatTable,
        excluding: Option<&str>,
        replacement: Option<&RecoveryReader>,
    ) -> Result<(), UpdateError> {
        let mut readers = self
            .recovery_readers
            .values()
            .filter(|r| Some(r.reader_id.as_str()) != excluding)
            .chain(replacement);
        if !readers.any(|r| {
            r.pinned_on_recovery_medium
                && self.readable_by(&r.formats)
                && r.formats.can_read_written_by(target)
        }) {
            return Err(UpdateError::MissingCompatibleRecoveryReader {
                required_old_ver: self.oldest.witness_write_ver,
                target_new_ver: target.witness_write_ver,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthCut {
    AfterWarmWrite,
    BeforeWitness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthCreditOutcome {
    InterruptedAfterWarmWrite { boot_id: u64 },
    CreditedPendingMore { credits: u8, required: u8 },
    Committed { slot: SlotId, floor_pending: bool },
    DuplicateIgnored { boot_id: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootResult {
    LaunchedCommitted {
        slot: SlotId,
        boot_id: u64,
    },
    InterruptedBeforeLaunch {
        slot: SlotId,
        trial_id: u64,
        boot_id: u64,
        remaining_attempts: u8,
    },
    AwaitingFloor {
        slot: SlotId,
    },
    LaunchedTrial {
        slot: SlotId,
        trial_id: u64,
        boot_id: u64,
        remaining_attempts: u8,
    },
    RolledBackToCommitted {
        slot: SlotId,
        excluded_trial_id: u64,
        boot_id: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateError {
    Journal(JournalError),
    BootIdExhausted,
    CommitWitnessMismatch,
    InvalidChannelSignature,
    ChannelIndexExpired {
        now_secs: u64,
        expires_at_secs: u64,
    },
    ChannelManifestDigestMismatch,
    InvalidManifestSignature,
    EmptySlotPayload,
    PayloadDigestMismatch,
    SlotSelectionMismatch,
    TrialMatchesCommittedPayload,
    RollbackBelowFloor {
        candidate: u64,
        floor: u64,
    },
    IncompatibleFormatTable,
    StagingInterrupted {
        written_chunks: usize,
        total_chunks: usize,
    },
    InvalidStagingCut {
        requested: usize,
        total_chunks: usize,
    },
    NotStaged,
    FloorPendingBlocksOperation,
    SecurityReleaseRequiresFloorAuth,
    InvalidFloorAuthorization,
    FallbackUnavailable,
    FloorAuthorizationExpired,
    FloorDecreaseForbidden {
        current: u64,
        requested: u64,
    },
    FloorAuthAlreadyConsumed(u64),
    PostSeparatorFloorIncrementForbidden,
    LostCounterReply,
    FloorOutOfRange {
        observed: u64,
        old: u64,
        target: u64,
    },
    NoFloorPending,
    StaleOrForeignHealthDeclaration,
    InvalidWarmMac,
    HealthDeadlineMissed {
        declared_at: u64,
        deadline: u64,
    },
    GrantAlreadySpent(String),
    MigrationForbiddenDuringTrial,
    MigrationRequiresFinalizedFloor,
    MigrationPending,
    MigrationIntentMismatch,
    WriterGenerationExhausted,
    MissingCompatibleRecoveryReader {
        required_old_ver: u16,
        target_new_ver: u16,
    },
    StaleWriterGenerationFenced {
        writer_gen: u64,
        active_gen: u64,
    },
    TrialLogUndecodableByCommitted {
        seq: u64,
        format_ver: u16,
    },
    NoRecoverableCommittedSlot,
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl From<JournalError> for UpdateError {
    fn from(err: JournalError) -> Self {
        Self::Journal(err)
    }
}

#[derive(Clone, Debug)]
pub struct UpdateEngine {
    pub host_id: String,
    pub root_pubkey: [u8; 32],
    pub admin_pubkey: [u8; 32],
    pub cold_key: [u8; 32],
    pub warm_key: [u8; 32],
    pub esp_a: Vec<u8>,
    pub esp_b: Vec<u8>,
    pub esp_writes: u64,
    pub slot_a: Option<SlotRecord>,
    pub slot_b: Option<SlotRecord>,
    pub cold_partition: Vec<u8>,
    pub cold_selector_generation: u64,
    pub cold_selector_digest: [u8; 32],
    pub cold_publications: u64,
    pub nv_floor: MonotonicNvCounter,
    floor_pending: Option<FloorPendingFence>,
    authorization_time_secs: u64,
    pub consumed_floor_auths: BTreeSet<u64>,
    pub next_boot_id: u64,
    pub active_boot_id: Option<u64>,
    pub active_boot_deadline: u64,
    // Bind duplicate detection to the entire authenticated declaration.
    pub credited_boots: BTreeMap<u64, [u8; 32]>,
    pub pending_warm_health: Option<WarmHealthDeclaration>,
    // Simulated protected state retained across the commit-to-Witness cut.
    pending_commit_witness: Option<(SlotId, WarmWitnessRecord)>,
    pub witness_records: Vec<WarmWitnessRecord>,
    pub committed_early_config: BTreeMap<String, String>,
    pub trial_early_config: Option<BTreeMap<String, String>>,
    pub spent_grants: BTreeSet<String>,
    pub retired_digests: BTreeSet<[u8; 32]>,
    // The sector records the last rollback only. The simulated owner keeps
    // earlier failures so reconstruction cannot silently re-admit them.
    failed_trials: BTreeMap<[u8; 32], u64>,
    migration_fence: MigrationFence,
    pub pending_security_floor_auth: Option<FloorTransitionAuth>,
}

impl UpdateEngine {
    pub fn bootstrap(
        host_id: &str,
        root_pubkey: [u8; 32],
        admin_pubkey: [u8; 32],
        cold_key: [u8; 32],
        warm_key: [u8; 32],
        initial_manifest: SignedSlotManifest,
        initial_payload: Vec<u8>,
    ) -> Result<Self, UpdateError> {
        if ct_eq(&admin_pubkey, &G0_FIXTURE_TEST_PUBLIC_KEY) {
            return Err(UpdateError::InvalidFloorAuthorization);
        }
        if !initial_manifest.verify_signature(&root_pubkey) {
            return Err(UpdateError::InvalidManifestSignature);
        }
        initial_manifest.verify_payload(&initial_payload)?;
        let initial_floor = initial_manifest.rollback_counter;
        let cold = ColdUpdateJournal::new_idle(
            SlotId::SlotA,
            initial_manifest.payload_digest,
            initial_floor,
        );
        let mut cold_partition = vec![0u8; 16384];
        let initial_digest = cold.sector_digest(&cold_key);
        cold.write_to_partition(&mut cold_partition, &cold_key)?;
        let verified = ColdUpdateJournal::recover_selected_from_partition(
            &cold_partition,
            &cold_key,
            cold.generation,
            initial_digest,
            initial_floor,
        )?;
        if verified.journal != cold {
            return Err(UpdateError::Journal(JournalError::CorruptSegment(
                "bootstrap cold journal readback mismatch".into(),
            )));
        }

        let mut early = BTreeMap::new();
        early.insert("witnessd.mode".to_string(), "strict".to_string());
        early.insert("blockd.flush".to_string(), "fua".to_string());

        let mut readers = BTreeMap::new();
        readers.insert(
            "recovery-reader-v1".to_string(),
            RecoveryReader {
                reader_id: "recovery-reader-v1".to_string(),
                formats: initial_manifest.formats.clone(),
                pinned_on_recovery_medium: true,
            },
        );

        let active = initial_manifest.formats.clone();
        if !active.can_read_written_by(&active) {
            return Err(UpdateError::IncompatibleFormatTable);
        }
        Ok(Self {
            host_id: host_id.to_string(),
            root_pubkey,
            admin_pubkey,
            cold_key,
            warm_key,
            esp_a: b"FOS-ESP-A-STAGE0-FROZEN-V1".to_vec(),
            esp_b: b"FOS-ESP-B-STAGE0-FROZEN-V1".to_vec(),
            esp_writes: 0,
            slot_a: Some(SlotRecord {
                slot: SlotId::SlotA,
                admitted_manifest_digest: initial_manifest.manifest_digest(),
                manifest: initial_manifest,
                payload: initial_payload,
                status: SlotStatus::Committed,
                trial_settings: BTreeMap::new(),
            }),
            slot_b: None,
            cold_partition,
            cold_selector_generation: cold.generation,
            cold_selector_digest: initial_digest,
            cold_publications: 0,
            nv_floor: MonotonicNvCounter::new(initial_floor),
            floor_pending: None,
            authorization_time_secs: 0,
            consumed_floor_auths: BTreeSet::new(),
            next_boot_id: 1,
            active_boot_id: None,
            active_boot_deadline: 0,
            credited_boots: BTreeMap::new(),
            pending_warm_health: None,
            pending_commit_witness: None,
            witness_records: Vec::new(),
            committed_early_config: early,
            trial_early_config: None,
            spent_grants: BTreeSet::new(),
            retired_digests: BTreeSet::new(),
            failed_trials: BTreeMap::new(),
            migration_fence: MigrationFence {
                write_generation: 1,
                oldest: active.clone(),
                active,
                recovery_readers: readers,
                finalized_floor: None,
                pending: None,
                published: None,
            },
            pending_security_floor_auth: None,
        })
    }

    pub fn cold_selector(&self) -> (u64, [u8; 32]) {
        (self.cold_selector_generation, self.cold_selector_digest)
    }

    pub fn floor_pending(&self) -> Option<&FloorPendingFence> {
        self.floor_pending.as_ref()
    }

    /// The lab advances policy time explicitly, independently of the
    /// per-boot ticks used to judge the health deadline.
    pub fn advance_authorization_time(&mut self, now_secs: u64) {
        self.authorization_time_secs = self.authorization_time_secs.max(now_secs);
    }

    fn check_fallback(
        &self,
        auth: &FloorTransitionAuth,
        selected: &SlotRecord,
    ) -> Result<(), UpdateError> {
        let FallbackPolicy::Preserve { manifest_digest } = auth.fallback else {
            return Ok(());
        };
        let other = selected.slot.other();
        let alt = self.slot(other).ok_or(UpdateError::FallbackUnavailable)?;
        // Before a security commit the alternate is still the committed
        // image. Afterwards only a former committed image is eligible.
        let expected = match selected.status {
            SlotStatus::Committed => SlotStatus::Fallback,
            SlotStatus::Staged | SlotStatus::Trial => SlotStatus::Committed,
            _ => return Err(UpdateError::SlotSelectionMismatch),
        };
        if alt.slot != other
            || alt.status != expected
            || !ct_eq(&alt.admitted_manifest_digest, &manifest_digest)
            || alt.manifest.rollback_counter < auth.target_floor
            || !self.migration_fence.readable_by(&alt.manifest.formats)
            || !alt
                .manifest
                .formats
                .can_read_written_by(&selected.manifest.formats)
            || alt.verify(&self.root_pubkey).is_err()
            || self.retired_digests.contains(&alt.manifest.payload_digest)
            || self
                .failed_trials
                .contains_key(&alt.manifest.payload_digest)
        {
            return Err(UpdateError::FallbackUnavailable);
        }
        Ok(())
    }

    fn check_floor_decision(
        &self,
        auth: &FloorTransitionAuth,
        selected: &SlotRecord,
        trial_id: Option<u64>,
        now_secs: u64,
    ) -> Result<(), UpdateError> {
        auth.verify(
            &self.admin_pubkey,
            &self.host_id,
            self.authorization_time_secs.max(now_secs),
        )?;
        if self.consumed_floor_auths.contains(&auth.auth_id) {
            return Err(UpdateError::FloorAuthAlreadyConsumed(auth.auth_id));
        }
        if auth.trial_id != trial_id
            || auth.old_floor != self.nv_floor.read()
            || !auth.matches_release(&selected.manifest)
            || (trial_id.is_some() && auth.target_floor != selected.manifest.rollback_counter)
        {
            return Err(UpdateError::InvalidFloorAuthorization);
        }
        if selected.manifest.rollback_counter < auth.target_floor {
            return Err(UpdateError::RollbackBelowFloor {
                candidate: selected.manifest.rollback_counter,
                floor: auth.target_floor,
            });
        }
        self.check_fallback(auth, selected)
    }

    fn check_trial_decision(
        &self,
        candidate: &SlotRecord,
        trial_id: u64,
        auth: Option<&FloorTransitionAuth>,
        now_secs: u64,
    ) -> Result<(), UpdateError> {
        match (candidate.manifest.security_release, auth) {
            (true, Some(auth)) => {
                self.check_floor_decision(auth, candidate, Some(trial_id), now_secs)
            }
            (true, None) => Err(UpdateError::SecurityReleaseRequiresFloorAuth),
            (false, Some(_)) => Err(UpdateError::InvalidFloorAuthorization),
            (false, None) => Ok(()),
        }
    }

    pub fn recover_cold(&self) -> Result<ColdUpdateJournal, UpdateError> {
        let min_floor = self.nv_floor.read();
        let rec = ColdUpdateJournal::recover_selected_from_partition(
            &self.cold_partition,
            &self.cold_key,
            self.cold_selector_generation,
            self.cold_selector_digest,
            min_floor,
        )?;
        Ok(rec.journal)
    }

    fn publish_cold(&mut self, j: &ColdUpdateJournal) -> Result<(), UpdateError> {
        let next = self
            .cold_selector_generation
            .checked_add(1)
            .ok_or(JournalError::GenerationExhausted)?;
        if j.generation != next {
            return Err(UpdateError::Journal(JournalError::CorruptSegment(format!(
                "non-consecutive cold publication generation {} after {}",
                j.generation, self.cold_selector_generation
            ))));
        }
        // Compare the readback to the intended record before publication.
        let digest = j.sector_digest(&self.cold_key);
        j.write_to_partition(&mut self.cold_partition, &self.cold_key)?;
        let rec = ColdUpdateJournal::recover_selected_from_partition(
            &self.cold_partition,
            &self.cold_key,
            j.generation,
            digest,
            j.anti_rollback_floor,
        )?;
        if rec.journal != *j {
            return Err(UpdateError::Journal(JournalError::CorruptSegment(
                "cold journal spare readback mismatch".into(),
            )));
        }
        self.cold_selector_generation = j.generation;
        self.cold_selector_digest = digest;
        self.cold_publications = self.cold_publications.saturating_add(1);
        Ok(())
    }

    pub fn slot(&self, id: SlotId) -> Option<&SlotRecord> {
        match id {
            SlotId::SlotA => self.slot_a.as_ref(),
            SlotId::SlotB => self.slot_b.as_ref(),
        }
    }

    fn slot_mut(&mut self, id: SlotId) -> &mut Option<SlotRecord> {
        match id {
            SlotId::SlotA => &mut self.slot_a,
            SlotId::SlotB => &mut self.slot_b,
        }
    }

    pub fn esp_digests(&self) -> ([u8; 32], [u8; 32]) {
        (sha256(&self.esp_a), sha256(&self.esp_b))
    }

    pub fn writer_generation(&self) -> u64 {
        self.migration_fence.write_generation
    }

    pub fn append_witness_record(
        &mut self,
        writer_gen: u64,
        format_version: u16,
        kind: &str,
        trial_id: u64,
        boot_id: u64,
        payload_digest: [u8; 32],
    ) -> Result<WarmWitnessRecord, UpdateError> {
        if self.floor_pending.is_some() {
            return Err(UpdateError::FloorPendingBlocksOperation);
        }
        self.check_writer_generation(writer_gen)?;
        if format_version != self.migration_fence.active.witness_write_ver {
            return Err(UpdateError::IncompatibleFormatTable);
        }
        let rec = self.next_witness_record(format_version, kind, trial_id, boot_id, payload_digest);
        self.witness_records.push(rec.clone());
        Ok(rec)
    }

    fn next_witness_record(
        &self,
        format_version: u16,
        kind: &str,
        trial_id: u64,
        boot_id: u64,
        payload_digest: [u8; 32],
    ) -> WarmWitnessRecord {
        let prev_hash = self
            .witness_records
            .last()
            .map_or([0u8; 32], |r| r.record_hash);
        let seq = (self.witness_records.len() as u64) + 1;
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(&format_version.to_le_bytes());
        buf.extend_from_slice(kind.as_bytes());
        buf.extend_from_slice(&trial_id.to_le_bytes());
        buf.extend_from_slice(&boot_id.to_le_bytes());
        buf.extend_from_slice(&payload_digest);
        buf.extend_from_slice(&prev_hash);
        WarmWitnessRecord {
            seq,
            format_version,
            kind: kind.to_string(),
            trial_id,
            boot_id,
            payload_digest,
            prev_hash,
            record_hash: sha256(&buf),
        }
    }

    /// §21.3 step 1 (*Stage*): validate signed channel index & expiry, manifest
    /// signature, anti-rollback floor, and format compatibility, then stream
    /// chunks strictly to the inactive slot with ZERO FAT/ESP writes and ZERO
    /// cold-journal publications (`fos-uwmif`).
    pub fn stage_inactive_slot(
        &mut self,
        channel_index: &SignedChannelIndex,
        manifest: SignedSlotManifest,
        payload: &[u8],
        now_secs: u64,
        chunk_count: usize,
        interrupt_after_chunks: Option<usize>,
    ) -> Result<SlotId, UpdateError> {
        if self.floor_pending.is_some() {
            return Err(UpdateError::FloorPendingBlocksOperation);
        }
        if self.migration_fence.pending.is_some() {
            return Err(UpdateError::MigrationPending);
        }
        channel_index.verify(&self.root_pubkey, now_secs)?;
        if channel_index.latest_manifest_digest != manifest.manifest_digest() {
            return Err(UpdateError::ChannelManifestDigestMismatch);
        }
        if !manifest.verify_signature(&self.root_pubkey) {
            return Err(UpdateError::InvalidManifestSignature);
        }
        manifest.verify_payload(payload)?;
        let cold = self.recover_cold()?;
        if cold.state == JournalState::Trial {
            return Err(UpdateError::Journal(JournalError::TrialAlreadyActive(
                cold.trial_id,
            )));
        }
        let effective_floor = cold.anti_rollback_floor.max(self.nv_floor.read());
        if manifest.rollback_counter < effective_floor {
            return Err(UpdateError::RollbackBelowFloor {
                candidate: manifest.rollback_counter,
                floor: effective_floor,
            });
        }
        let committed = self.verify_slot_bootable(cold.committed_slot, &cold)?;
        if !self.migration_fence.readable_by(&manifest.formats)
            || !manifest.formats.can_read_written_by(&manifest.formats)
            || !manifest
                .formats
                .can_read_written_by(&committed.manifest.formats)
        {
            return Err(UpdateError::IncompatibleFormatTable);
        }
        let total_chunks = chunk_count.clamp(1, payload.len());
        if let Some(requested) = interrupt_after_chunks
            && requested > total_chunks
        {
            return Err(UpdateError::InvalidStagingCut {
                requested,
                total_chunks,
            });
        }
        self.reconcile_commit_witness(&cold)?;
        if interrupt_after_chunks == Some(0) {
            return Err(UpdateError::StagingInterrupted {
                written_chunks: 0,
                total_chunks,
            });
        }

        let target_slot = cold.committed_slot.other();
        let root = self.root_pubkey;
        let staged = self.slot_mut(target_slot).insert(SlotRecord {
            slot: target_slot,
            admitted_manifest_digest: manifest.manifest_digest(),
            manifest,
            payload: Vec::with_capacity(payload.len()),
            status: SlotStatus::Unverified,
            trial_settings: BTreeMap::new(),
        });
        let chunk_size = payload.len() / total_chunks;
        let extra = payload.len() % total_chunks;
        for idx in 0..total_chunks {
            let start = staged.payload.len();
            let end = start + chunk_size + usize::from(idx < extra);
            staged.payload.extend_from_slice(&payload[start..end]);
            if interrupt_after_chunks == Some(idx + 1) {
                return Err(UpdateError::StagingInterrupted {
                    written_chunks: idx + 1,
                    total_chunks,
                });
            }
        }

        staged.verify(&root)?;
        staged.status = SlotStatus::Staged;
        Ok(target_slot)
    }

    /// §21.3 step 2 (*Arm*): freeze trial ID, verified candidate digest,
    /// required healthy boot threshold `k in 1..=3`, and isolated trial config
    /// copy in one cold publication. Security releases require conditional floor
    /// authorization BEFORE arming.
    pub fn arm_trial(
        &mut self,
        trial_id: u64,
        required_healthy_boots: u8,
        trial_settings: BTreeMap<String, String>,
        security_floor_auth: Option<FloorTransitionAuth>,
        now_secs: u64,
    ) -> Result<SlotId, UpdateError> {
        if self.floor_pending.is_some() {
            return Err(UpdateError::FloorPendingBlocksOperation);
        }
        if self.migration_fence.pending.is_some() {
            return Err(UpdateError::MigrationPending);
        }
        let mut cold = self.recover_cold()?;
        let target_slot = cold.committed_slot.other();
        let staged = self.slot(target_slot).ok_or(UpdateError::NotStaged)?;
        if staged.slot != target_slot || staged.status != SlotStatus::Staged {
            return Err(UpdateError::NotStaged);
        }
        staged.verify(&self.root_pubkey)?;
        let committed = self.verify_slot_bootable(cold.committed_slot, &cold)?;
        // Recovery excludes failed and retired images by payload digest.
        // Sharing that digest across a trial and its fallback would make
        // rollback (or floor advancement) disqualify the surviving slot.
        if staged.manifest.payload_digest == cold.committed_digest {
            return Err(UpdateError::TrialMatchesCommittedPayload);
        }
        // During trial, writes must remain readable by the prior committed image.
        if !self.migration_fence.readable_by(&staged.manifest.formats)
            || !committed
                .manifest
                .formats
                .can_read_written_by(&staged.manifest.formats)
        {
            return Err(UpdateError::IncompatibleFormatTable);
        }
        self.check_trial_decision(staged, trial_id, security_floor_auth.as_ref(), now_secs)?;
        if let Some(ref auth) = security_floor_auth
            && cold.anti_rollback_floor != auth.old_floor
        {
            return Err(UpdateError::SlotSelectionMismatch);
        }

        let cand_digest = staged.manifest.payload_digest;
        let cand_rollback = staged.manifest.rollback_counter;
        if let Some(&failed_id) = self.failed_trials.get(&cand_digest) {
            return Err(JournalError::ExcludedFailedTrial(failed_id).into());
        }
        if self.failed_trials.values().any(|&id| id == trial_id) {
            return Err(JournalError::ExcludedFailedTrial(trial_id).into());
        }
        if self.retired_digests.contains(&cand_digest) {
            return Err(UpdateError::RollbackBelowFloor {
                candidate: cand_rollback,
                floor: self.nv_floor.read(),
            });
        }
        cold.arm_trial(
            trial_id,
            target_slot,
            cand_digest,
            cand_rollback,
            required_healthy_boots,
        )?;
        self.publish_cold(&cold)?;
        self.trial_early_config = Some(trial_settings.clone());
        if let Some(slot_rec) = self.slot_mut(target_slot).as_mut() {
            slot_rec.status = SlotStatus::Trial;
            slot_rec.trial_settings = trial_settings;
        }
        self.pending_security_floor_auth = security_floor_auth;
        self.advance_authorization_time(now_secs);
        Ok(target_slot)
    }

    /// §21.3 step 3 (*Boot*): reconcile any pending warm health credit into the
    /// cold publication together with the next attempt debit or terminal commit,
    /// verify the selected slot manifest signature and floor before launch, and
    /// persist the debit BEFORE transferring control (`fos-hgl71`).
    pub fn loader_select_and_boot(
        &mut self,
        health_deadline_tick: u64,
        cut_after_debit_before_launch: bool,
    ) -> Result<BootResult, UpdateError> {
        if self.floor_pending.is_some() {
            return Err(UpdateError::FloorPendingBlocksOperation);
        }
        let mut cold = self.recover_cold()?;
        // Preflight before reconciling any credit or publishing a debit.
        // Zero is reserved for events without an associated boot.
        let boot_id = self.next_boot_id;
        let next_boot_id = boot_id
            .checked_add(1)
            .filter(|_| boot_id != 0)
            .ok_or(UpdateError::BootIdExhausted)?;
        let base_gen = cold.generation;

        // Revalidate recovered evidence against the previous launch, including
        // its original deadline. Never discard evidence on a failed step.
        if let Some(warm) = self.pending_warm_health.clone() {
            if !warm.verify_mac(&self.warm_key) {
                return Err(UpdateError::InvalidWarmMac);
            }
            self.verify_outstanding_health(&cold, &warm)?;
            if cold.credit_healthy_boot(warm.trial_id, warm.booted_digest)? {
                if self.publish_trial_commit(&cold, warm, false)? {
                    self.active_boot_id = None;
                    self.active_boot_deadline = 0;
                    return Ok(BootResult::AwaitingFloor {
                        slot: cold.committed_slot,
                    });
                }
            } else {
                // The credit has not been published. Fold it into the next
                // debit, which advances the generation once for both changes.
                cold.generation = base_gen;
            }
        }

        let result = match cold.debit_attempt_before_launch()? {
            DebitOutcome::BootCommitted { slot } => {
                self.verify_slot_bootable(slot, &cold)?;
                self.reconcile_commit_witness(&cold)?;
                BootResult::LaunchedCommitted { slot, boot_id }
            }
            DebitOutcome::LaunchTrial {
                slot,
                trial_id,
                remaining_attempts,
            } => {
                self.verify_slot_bootable(slot, &cold)?;
                self.publish_cold(&cold)?;
                if cut_after_debit_before_launch {
                    BootResult::InterruptedBeforeLaunch {
                        slot,
                        trial_id,
                        boot_id,
                        remaining_attempts,
                    }
                } else {
                    BootResult::LaunchedTrial {
                        slot,
                        trial_id,
                        boot_id,
                        remaining_attempts,
                    }
                }
            }
            DebitOutcome::FellBackToCommitted {
                slot,
                excluded_trial_id,
            } => {
                self.verify_slot_bootable(slot, &cold)?;
                self.publish_cold(&cold)?;
                self.failed_trials
                    .insert(cold.excluded_digest, excluded_trial_id);
                self.trial_early_config = None;
                let failed_slot = slot.other();
                if let Some(rec) = self.slot_mut(failed_slot).as_mut() {
                    rec.status = SlotStatus::FailedTrial;
                    rec.trial_settings.clear();
                }
                self.pending_security_floor_auth = None;
                self.append_witness_record(
                    self.writer_generation(),
                    self.migration_fence.active.witness_write_ver,
                    "StateChange.TrialRollback",
                    excluded_trial_id,
                    boot_id,
                    cold.committed_digest,
                )?;
                BootResult::RolledBackToCommitted {
                    slot,
                    excluded_trial_id,
                    boot_id,
                }
            }
        };
        if let Some(credit) = self.pending_warm_health.take() {
            self.credited_boots.insert(credit.boot_id, credit.mac);
        }
        // The simulated selector owner retains the spent ID even if power
        // fails before transfer. Only a real launch can subsequently report.
        self.next_boot_id = next_boot_id;
        self.active_boot_id = match result {
            BootResult::InterruptedBeforeLaunch { .. } => None,
            _ => Some(boot_id),
        };
        self.active_boot_deadline = match result {
            BootResult::LaunchedTrial { .. } => health_deadline_tick,
            _ => 0,
        };
        Ok(result)
    }

    pub(crate) fn verify_slot_bootable(
        &self,
        slot: SlotId,
        cold: &ColdUpdateJournal,
    ) -> Result<&SlotRecord, UpdateError> {
        let rec = self
            .slot(slot)
            .ok_or(UpdateError::NoRecoverableCommittedSlot)?;
        rec.verify(&self.root_pubkey)?;
        // A signed payload can still belong to a different publication.
        // Match the selected record before consuming an attempt or credit.
        let selected = if slot == cold.committed_slot {
            rec.status == SlotStatus::Committed
                && rec.manifest.payload_digest == cold.committed_digest
        } else {
            cold.state == JournalState::Trial
                && slot == cold.candidate_slot
                && rec.status == SlotStatus::Trial
                && rec.manifest.payload_digest == cold.candidate_digest
                && rec.manifest.rollback_counter == cold.candidate_rollback
        };
        if rec.slot != slot || !selected {
            return Err(UpdateError::SlotSelectionMismatch);
        }
        if !self.migration_fence.readable_by(&rec.manifest.formats) {
            return Err(UpdateError::IncompatibleFormatTable);
        }
        let effective_floor = cold.anti_rollback_floor.max(self.nv_floor.read());
        if rec.manifest.rollback_counter < effective_floor {
            return Err(UpdateError::RollbackBelowFloor {
                candidate: rec.manifest.rollback_counter,
                floor: effective_floor,
            });
        }
        Ok(rec)
    }

    fn verify_outstanding_health(
        &self,
        cold: &ColdUpdateJournal,
        decl: &WarmHealthDeclaration,
    ) -> Result<(), UpdateError> {
        if cold.state != JournalState::Trial
            || !cold.outstanding_boot
            || self.active_boot_id != Some(decl.boot_id)
            || self.credited_boots.contains_key(&decl.boot_id)
            || decl.trial_id != cold.trial_id
            || decl.slot != cold.candidate_slot
            || decl.booted_digest != cold.candidate_digest
        {
            return Err(UpdateError::StaleOrForeignHealthDeclaration);
        }
        if decl.declared_at_tick > self.active_boot_deadline {
            return Err(UpdateError::HealthDeadlineMissed {
                declared_at: decl.declared_at_tick,
                deadline: self.active_boot_deadline,
            });
        }
        let candidate = self.verify_slot_bootable(cold.candidate_slot, cold)?;
        let committed = self.verify_slot_bootable(cold.committed_slot, cold)?;
        self.check_witness_formats(&committed.manifest.formats)?;
        self.check_trial_decision(
            candidate,
            cold.trial_id,
            self.pending_security_floor_auth.as_ref(),
            self.authorization_time_secs,
        )
    }

    fn publish_trial_commit(
        &mut self,
        cold: &ColdUpdateJournal,
        decl: WarmHealthDeclaration,
        cut_before_witness_record: bool,
    ) -> Result<bool, UpdateError> {
        if self.pending_security_floor_auth.is_some() {
            cold.next_generation()?;
        }
        self.publish_cold(cold)?;
        self.migration_fence.finalized_floor = None;
        self.pending_warm_health = None;
        self.credited_boots.insert(decl.boot_id, decl.mac);
        let record = self.next_witness_record(
            self.migration_fence.active.witness_write_ver,
            "StateChange.TrialCommit",
            decl.trial_id,
            decl.boot_id,
            decl.booted_digest,
        );
        self.pending_commit_witness = Some((decl.slot, record));
        let new_slot = cold.committed_slot;
        let old_slot = new_slot.other();
        let taken_trial_cfg = self.trial_early_config.take();
        if let Some(rec) = self.slot_mut(new_slot).as_mut() {
            rec.status = SlotStatus::Committed;
            rec.trial_settings.clear();
        }
        if let Some(trial_cfg) = taken_trial_cfg {
            self.committed_early_config = trial_cfg;
        }
        if let Some(old_rec) = self.slot_mut(old_slot).as_mut() {
            old_rec.status = SlotStatus::Fallback;
        }
        let mut floor_pending = false;
        if let Some(auth) = self.pending_security_floor_auth.take() {
            self.consumed_floor_auths.insert(auth.auth_id);
            self.floor_pending = Some(FloorPendingFence {
                authorization: auth,
                committed_slot: new_slot,
            });
            floor_pending = true;
        }
        if cut_before_witness_record {
            self.active_boot_id = None;
            self.active_boot_deadline = 0;
        } else {
            self.reconcile_commit_witness(cold)?;
        }
        Ok(floor_pending)
    }

    // The selector is authoritative. Complete the append without replaying
    // a credit, republishing cold state, or counting a new boot.
    fn reconcile_commit_witness(&mut self, cold: &ColdUpdateJournal) -> Result<(), UpdateError> {
        let Some((slot, expected)) = &self.pending_commit_witness else {
            return Ok(());
        };
        if cold.state != JournalState::Idle
            || *slot != cold.committed_slot
            || expected.payload_digest != cold.committed_digest
            || !self.credited_boots.contains_key(&expected.boot_id)
        {
            return Err(UpdateError::CommitWitnessMismatch);
        }
        // The selector owner saved the exact next record, including its
        // chain link. A lost acknowledgement must match that position.
        let index = usize::try_from(expected.seq)
            .ok()
            .and_then(|seq| seq.checked_sub(1))
            .ok_or(UpdateError::CommitWitnessMismatch)?;
        let prefix = self
            .witness_records
            .get(..index)
            .ok_or(UpdateError::CommitWitnessMismatch)?;
        if prefix.last().map_or([0; 32], |r| r.record_hash) != expected.prev_hash {
            return Err(UpdateError::CommitWitnessMismatch);
        }
        match self.witness_records.get(index) {
            None => self.witness_records.push(expected.clone()),
            Some(record) if record == expected => {}
            Some(_) => return Err(UpdateError::CommitWitnessMismatch),
        }
        self.pending_commit_witness = None;
        Ok(())
    }

    /// §21.3 step 4 (*Credit health and commit*): accept one authenticated warm
    /// health declaration for the outstanding `(trial_id, boot_id, digest)`.
    /// Duplicates are ignored idempotently; stale/foreign/late declarations are
    /// rejected without mutating cold selector state (`fos-g6uik`, `fos-hgl71`).
    pub fn submit_health_declaration(
        &mut self,
        decl: WarmHealthDeclaration,
        cut: Option<HealthCut>,
    ) -> Result<HealthCreditOutcome, UpdateError> {
        if !decl.verify_mac(&self.warm_key) {
            return Err(UpdateError::InvalidWarmMac);
        }
        // The MAC covers the slot, trial, boot, payload and declaration tick.
        // A different declaration reusing the same ID is not a duplicate.
        let known = self.credited_boots.get(&decl.boot_id).or_else(|| {
            self.pending_warm_health
                .as_ref()
                .filter(|p| p.boot_id == decl.boot_id)
                .map(|p| &p.mac)
        });
        if let Some(mac) = known {
            if !ct_eq(mac, &decl.mac) {
                return Err(UpdateError::StaleOrForeignHealthDeclaration);
            }
            return Ok(HealthCreditOutcome::DuplicateIgnored {
                boot_id: decl.boot_id,
            });
        }

        let mut cold = self.recover_cold()?;
        self.verify_outstanding_health(&cold, &decl)?;
        // Save the exact evidence only when a warm credit is retained or committed.
        // A failing terminal publication must leave `pending_warm_health` untouched
        // so retries continue to fail closed rather than returning DuplicateIgnored.
        if cut == Some(HealthCut::AfterWarmWrite) {
            let boot_id = decl.boot_id;
            self.pending_warm_health = Some(decl);
            return Ok(HealthCreditOutcome::InterruptedAfterWarmWrite { boot_id });
        }
        if !cold.credit_healthy_boot(decl.trial_id, decl.booted_digest)? {
            self.pending_warm_health = Some(decl);
            return Ok(HealthCreditOutcome::CreditedPendingMore {
                credits: cold.healthy_credits,
                required: cold.required_healthy_boots,
            });
        }
        let floor_pending =
            self.publish_trial_commit(&cold, decl, cut == Some(HealthCut::BeforeWitness))?;
        Ok(HealthCreditOutcome::Committed {
            slot: cold.committed_slot,
            floor_pending,
        })
    }

    /// Reconcile any timely declaration first. A reset with no declaration
    /// consumes the attempt without credit and retries or rolls back.
    pub fn watchdog_deadline_expired(&mut self) -> Result<BootResult, UpdateError> {
        self.loader_select_and_boot(self.active_boot_deadline.saturating_add(100), false)
    }

    /// §21.3 step 5 (*Raise the floor*): separate R3 transition installing a
    /// `FloorPending` launch fence (`fos-sj7rg`).
    pub fn initiate_floor_raise(
        &mut self,
        auth: FloorTransitionAuth,
        now_secs: u64,
    ) -> Result<(), UpdateError> {
        if self.floor_pending.is_some() {
            return Err(UpdateError::FloorPendingBlocksOperation);
        }
        if self.migration_fence.pending.is_some() {
            return Err(UpdateError::MigrationPending);
        }
        let cold = self.recover_cold()?;
        if cold.state != JournalState::Idle {
            return Err(UpdateError::Journal(JournalError::TrialAlreadyActive(
                cold.trial_id,
            )));
        }
        let committed = self.verify_slot_bootable(cold.committed_slot, &cold)?;
        self.check_floor_decision(&auth, committed, None, now_secs)?;
        if cold.anti_rollback_floor != auth.old_floor {
            return Err(UpdateError::SlotSelectionMismatch);
        }
        cold.next_generation()?;
        self.reconcile_commit_witness(&cold)?;
        self.advance_authorization_time(now_secs);
        self.consumed_floor_auths.insert(auth.auth_id);
        self.floor_pending = Some(FloorPendingFence {
            authorization: auth,
            committed_slot: cold.committed_slot,
        });
        Ok(())
    }

    /// Pre-separator loader-only floor step (`fos-sj7rg`): rejects any
    /// post-separator service call; rereads actual NV value so a lost counter
    /// reply reconciles without double-advancing; finalizes `FloorPending` once
    /// `actual == target_floor`.
    pub fn step_floor_pending(
        &mut self,
        phase: ExecutionPhase,
        drop_counter_reply: bool,
    ) -> Result<bool, UpdateError> {
        if phase != ExecutionPhase::PreSeparatorLoader {
            return Err(UpdateError::PostSeparatorFloorIncrementForbidden);
        }
        let fence = self
            .floor_pending
            .clone()
            .ok_or(UpdateError::NoFloorPending)?;
        // Publication consumed the decision. Finish that exact transition
        // even if the original admission window has since closed.
        let auth = &fence.authorization;
        let (old, target) = (auth.old_floor, auth.target_floor);
        if !self.consumed_floor_auths.contains(&auth.auth_id) {
            return Err(UpdateError::InvalidFloorAuthorization);
        }
        let observed = self.nv_floor.read();
        if !(old..=target).contains(&observed) {
            return Err(UpdateError::FloorOutOfRange {
                observed,
                old,
                target,
            });
        }
        // Check the selected bytes before every irreversible increment, even
        // when resuming a lost reply. Cold carries `old` until the final cold
        // publication raises it to `target` (which may already have landed
        // before a crash prior to clearing `floor_pending`).
        let mut cold = ColdUpdateJournal::recover_selected_from_partition(
            &self.cold_partition,
            &self.cold_key,
            self.cold_selector_generation,
            self.cold_selector_digest,
            old,
        )?
        .journal;
        let cold_already_raised = cold.anti_rollback_floor == target && observed == target;
        if cold.state != JournalState::Idle
            || cold.committed_slot != fence.committed_slot
            || !ct_eq(&cold.committed_digest, &auth.release_digest)
            || (cold.anti_rollback_floor != old && !cold_already_raised)
        {
            return Err(UpdateError::SlotSelectionMismatch);
        }
        let committed = self.verify_slot_bootable(cold.committed_slot, &cold)?;
        if !auth.matches_release(&committed.manifest) {
            return Err(UpdateError::SlotSelectionMismatch);
        }
        self.check_fallback(auth, committed)?;
        if committed.manifest.rollback_counter < target {
            return Err(UpdateError::RollbackBelowFloor {
                candidate: committed.manifest.rollback_counter,
                floor: target,
            });
        }
        self.reconcile_commit_witness(&cold)?;
        if observed == target {
            if !cold_already_raised {
                let next = cold.next_generation()?;
                cold.anti_rollback_floor = target;
                cold.generation = next;
                self.publish_cold(&cold)?;
            }
            // Retire any alternate slot below the new floor.
            let alt = fence.committed_slot.other();
            let mut retired_digest: Option<[u8; 32]> = None;
            if let Some(rec) = self.slot_mut(alt).as_mut()
                && rec.manifest.rollback_counter < target
                && !ct_eq(&rec.manifest.payload_digest, &auth.release_digest)
            {
                retired_digest = Some(rec.manifest.payload_digest);
                rec.status = SlotStatus::Retired;
            }
            if let Some(dig) = retired_digest {
                self.retired_digests.insert(dig);
            }
            let already_recorded = self.witness_records.iter().any(|rec| {
                rec.kind == "StateChange.FloorAdvanced"
                    && rec.trial_id == auth.auth_id
                    && ct_eq(&rec.payload_digest, &auth.release_digest)
            });
            if !already_recorded {
                let rec = self.next_witness_record(
                    self.migration_fence.active.witness_write_ver,
                    "StateChange.FloorAdvanced",
                    auth.auth_id,
                    self.active_boot_id.unwrap_or(0),
                    auth.release_digest,
                );
                self.witness_records.push(rec);
            }
            self.migration_fence.finalized_floor = Some(fence.authorization);
            self.floor_pending = None;
            return Ok(true);
        }
        // observed < target_floor: verify a generation slot exists for the final
        // cold publication before performing an irreversible NV counter increment.
        let _ = cold.next_generation()?;
        // Increment once; if reply is dropped, caller restarts and rereads
        // `observed` without double-incrementing!
        let _new_val = self.nv_floor.increment_once(drop_counter_reply)?;
        if self.nv_floor.read() == target {
            return self.step_floor_pending(phase, false);
        }
        Ok(false)
    }

    /// §21.3 / `fos-0c1ty`: Spend a single-use grant in the independent
    /// monotonic spent-authority store. Persists across trial rollback!
    pub fn spend_single_use_grant(&mut self, grant_id: &str) -> Result<(), UpdateError> {
        if self.floor_pending.is_some() {
            return Err(UpdateError::FloorPendingBlocksOperation);
        }
        if !self.spent_grants.insert(grant_id.to_string()) {
            return Err(UpdateError::GrantAlreadySpent(grant_id.to_string()));
        }
        Ok(())
    }

    /// §21.3 / `fos-sulbf`: Register or withdraw a pinned recovery reader.
    pub fn register_recovery_reader(&mut self, reader: RecoveryReader) -> Result<(), UpdateError> {
        let fence = &self.migration_fence;
        if fence.published.is_some() {
            fence.check_reader(&fence.active, Some(&reader.reader_id), Some(&reader))?;
        }
        self.migration_fence
            .recovery_readers
            .insert(reader.reader_id.clone(), reader);
        Ok(())
    }

    pub fn withdraw_recovery_reader(&mut self, reader_id: &str) -> Result<bool, UpdateError> {
        let fence = &self.migration_fence;
        if fence.published.is_some() {
            fence.check_reader(&fence.active, Some(reader_id), None)?;
        }
        Ok(self
            .migration_fence
            .recovery_readers
            .remove(reader_id)
            .is_some())
    }

    fn check_migration(
        &self,
        target_format_ver: u16,
    ) -> Result<(MigrationIntent, FormatTable, u64), UpdateError> {
        if self.floor_pending.is_some() {
            return Err(UpdateError::FloorPendingBlocksOperation);
        }
        let cold = self.recover_cold()?;
        if cold.state != JournalState::Idle {
            return Err(UpdateError::MigrationForbiddenDuringTrial);
        }
        let fence = &self.migration_fence;
        let committed = self.verify_slot_bootable(cold.committed_slot, &cold)?;
        let target = FormatTable {
            witness_write_ver: target_format_ver,
            fs_write_ver: target_format_ver,
            ..fence.active.clone()
        };
        if target_format_ver <= fence.active.witness_write_ver
            || target_format_ver <= fence.active.fs_write_ver
            || !committed.manifest.formats.can_read_written_by(&target)
        {
            return Err(UpdateError::IncompatibleFormatTable);
        }
        self.check_witness_formats(&committed.manifest.formats)?;
        fence.check_reader(&target, None, None)?;
        let other = cold.committed_slot.other();
        if let Some(alt) = self.slot(other)
            && alt.status == SlotStatus::Fallback
            && (alt.slot != other
                || alt.verify(&self.root_pubkey).is_err()
                || !fence.readable_by(&alt.manifest.formats)
                || !alt.manifest.formats.can_read_written_by(&target))
        {
            return Err(UpdateError::FallbackUnavailable);
        }
        let receipt = fence
            .finalized_floor
            .as_ref()
            .filter(|auth| {
                auth.matches_release(&committed.manifest)
                    && auth.target_floor == cold.anti_rollback_floor
                    && auth.target_floor == self.nv_floor.read()
                    && self.consumed_floor_auths.contains(&auth.auth_id)
            })
            .ok_or(UpdateError::MigrationRequiresFinalizedFloor)?;
        // Staging can replace the alternate after the floor is finalized.
        // A decision to preserve it never authorizes losing it this way.
        self.check_fallback(receipt, committed)?;
        let next = fence
            .write_generation
            .checked_add(1)
            .ok_or(UpdateError::WriterGenerationExhausted)?;
        let intent = MigrationIntent {
            floor_auth_id: receipt.auth_id,
            target_format_ver,
        };
        Ok((intent, target, next))
    }

    /// Retain the exact decision across a simulated reset. The old writer
    /// remains authoritative until publication rechecks all readers.
    pub fn prepare_irreversible_migration(
        &mut self,
        target_format_ver: u16,
    ) -> Result<MigrationIntent, UpdateError> {
        if let Some(intent) = self.pending_migration() {
            return if intent.target_format_ver == target_format_ver {
                Ok(intent)
            } else {
                Err(UpdateError::MigrationPending)
            };
        }
        let (intent, _, _) = self.check_migration(target_format_ver)?;
        self.migration_fence.pending = Some(intent);
        Ok(intent)
    }

    pub fn pending_migration(&self) -> Option<MigrationIntent> {
        self.migration_fence.pending
    }

    pub fn publish_irreversible_migration(
        &mut self,
        intent: MigrationIntent,
    ) -> Result<u64, UpdateError> {
        if self.migration_fence.published == Some(intent) {
            return Ok(self.writer_generation());
        }
        if self.pending_migration() != Some(intent) {
            return Err(UpdateError::MigrationIntentMismatch);
        }
        let (verified, target, next) = self.check_migration(intent.target_format_ver)?;
        if verified != intent {
            return Err(UpdateError::MigrationIntentMismatch);
        }
        let fence = &mut self.migration_fence;
        fence.active = target;
        fence.write_generation = next;
        fence.finalized_floor = None;
        fence.pending = None;
        fence.published = Some(intent);
        Ok(next)
    }

    /// §21.3 / `fos-sulbf`: Any writer carrying a stale write generation is
    /// fenced before crossing the generation boundary.
    pub fn check_writer_generation(&self, writer_gen: u64) -> Result<(), UpdateError> {
        if writer_gen != self.migration_fence.write_generation {
            return Err(UpdateError::StaleWriterGenerationFenced {
                writer_gen,
                active_gen: self.migration_fence.write_generation,
            });
        }
        Ok(())
    }

    /// §21.3: Verify every Witness record produced during a trial decodes under
    /// the prior committed slot's decoders.
    pub fn verify_trial_log_decodable_by_committed(&self) -> Result<usize, UpdateError> {
        let cold = self.recover_cold()?;
        let committed = self.verify_slot_bootable(cold.committed_slot, &cold)?;
        self.check_witness_formats(&committed.manifest.formats)
    }

    fn check_witness_formats(&self, f: &FormatTable) -> Result<usize, UpdateError> {
        for rec in &self.witness_records {
            if rec.format_version < f.witness_read_min || rec.format_version > f.witness_read_max {
                return Err(UpdateError::TrialLogUndecodableByCommitted {
                    seq: rec.seq,
                    format_ver: rec.format_version,
                });
            }
        }
        Ok(self.witness_records.len())
    }

    /// §21.3 / `fos-sulbf`: Authenticated recovery when BOTH cold-journal
    /// segments are corrupted. Inspects both slots, rejects unsigned/tampered
    /// manifests, below-floor images, retired images, staged images, and
    /// failed-trial images, discards trial settings, rebuilds the cold journal
    /// around the sole valid committed slot, and preserves spent grants + floor!
    pub fn authenticated_recover_dual_corrupt_journal(&mut self) -> Result<SlotId, UpdateError> {
        // Confirm operational cold recovery indeed refuses!
        let min_floor = self.nv_floor.read();
        let check_floor = self
            .floor_pending
            .as_ref()
            .map_or(min_floor, |f| f.authorization.old_floor.min(min_floor));
        if let Ok(rec) = ColdUpdateJournal::recover_selected_from_partition(
            &self.cold_partition,
            &self.cold_key,
            self.cold_selector_generation,
            self.cold_selector_digest,
            check_floor,
        ) {
            self.verify_slot_bootable(rec.journal.committed_slot, &rec.journal)?;
            return Ok(rec.journal.committed_slot);
        }

        let required_floor = self
            .floor_pending
            .as_ref()
            .map_or(min_floor, |f| min_floor.max(f.authorization.target_floor));
        let mut eligible: Vec<(SlotId, [u8; 32])> = Vec::new();
        for id in [SlotId::SlotA, SlotId::SlotB] {
            let Some(rec) = self.slot(id) else { continue };
            if rec.slot != id || rec.status != SlotStatus::Committed {
                continue;
            }
            if let Some(ref fence) = self.floor_pending
                && (rec.slot != fence.committed_slot
                    || !fence.authorization.matches_release(&rec.manifest))
            {
                continue;
            }
            if rec.verify(&self.root_pubkey).is_err() {
                continue;
            }
            if rec.manifest.rollback_counter < required_floor
                || !self.migration_fence.readable_by(&rec.manifest.formats)
            {
                continue;
            }
            if self.retired_digests.contains(&rec.manifest.payload_digest)
                || self
                    .failed_trials
                    .contains_key(&rec.manifest.payload_digest)
            {
                continue;
            }
            eligible.push((rec.slot, rec.manifest.payload_digest));
        }

        if eligible.len() > 1 {
            return Err(UpdateError::SlotSelectionMismatch);
        }
        let (chosen_slot, chosen_digest) = eligible
            .into_iter()
            .next()
            .ok_or(UpdateError::NoRecoverableCommittedSlot)?;

        let rebuilt_floor = self
            .floor_pending
            .as_ref()
            .map_or(min_floor, |f| f.authorization.old_floor.min(min_floor));
        let mut rebuilt = ColdUpdateJournal::new_idle(chosen_slot, chosen_digest, rebuilt_floor);
        rebuilt.generation = self
            .cold_selector_generation
            .checked_add(1)
            .ok_or(JournalError::GenerationExhausted)?;
        if self.floor_pending.is_some() {
            // Leave room to publish the reconciled floor.
            rebuilt.next_generation()?;
        }
        self.publish_cold(&rebuilt)?;
        // Only discard the trial configuration after successful publication.
        self.active_boot_id = None;
        self.active_boot_deadline = 0;
        self.trial_early_config = None;
        self.pending_warm_health = None;
        self.pending_security_floor_auth = None;
        if let Some(other) = self.slot_mut(chosen_slot.other()).as_mut() {
            if other.status == SlotStatus::Trial {
                other.status = SlotStatus::Unverified;
            }
            other.trial_settings.clear();
        }
        Ok(chosen_slot)
    }
}

// ---------------------------------------------------------------------------
// Comprehensive executable STA.08 verification suite (called by `fos-image sta08`)
// ---------------------------------------------------------------------------

const ROOT_SEED: [u8; 32] = [0x11; 32];
const ADMIN_SEED: [u8; 32] = [0x22; 32];
const COLD_KEY: [u8; 32] = [0x33; 32];
const WARM_KEY: [u8; 32] = [0x44; 32];

fn make_engine_v1() -> Result<(UpdateEngine, SignedSlotManifest, Vec<u8>), String> {
    let root_pub = public_key_from_seed(&ROOT_SEED);
    let admin_pub = public_key_from_seed(&ADMIN_SEED);
    let payload_a = b"FRANKENOS-SLOT-A-V1-IMAGE-PAYLOAD".to_vec();
    let man_a = SignedSlotManifest::create_signed(
        "1.0.0",
        "build-100",
        &payload_a,
        1,
        false,
        FormatTable::v1(),
        &ROOT_SEED,
    );
    let eng = UpdateEngine::bootstrap(
        "host-alpha",
        root_pub,
        admin_pub,
        COLD_KEY,
        WARM_KEY,
        man_a.clone(),
        payload_a.clone(),
    )
    .map_err(|e| e.to_string())?;
    Ok((eng, man_a, payload_a))
}

fn make_candidate_v2(
    rollback: u64,
    security: bool,
    formats: FormatTable,
    tag: &str,
) -> (SignedChannelIndex, SignedSlotManifest, Vec<u8>) {
    let payload = format!("FRANKENOS-SLOT-B-{tag}-RB{rollback}").into_bytes();
    let man = SignedSlotManifest::create_signed(
        &format!("1.{rollback}.0"),
        &format!("build-{tag}-{rollback}"),
        &payload,
        rollback,
        security,
        formats,
        &ROOT_SEED,
    );
    let idx = SignedChannelIndex::create_signed("stable", &man, 1000, 2000, &ROOT_SEED);
    (idx, man, payload)
}

fn check_staging_cuts(original: &UpdateEngine) -> Result<usize, String> {
    let bytes = b"abcde";
    let manifest = SignedSlotManifest::create_signed(
        "1.3.0",
        "uneven",
        bytes,
        3,
        false,
        FormatTable::v1(),
        &ROOT_SEED,
    );
    let index = SignedChannelIndex::create_signed("stable", &manifest, 1000, 2000, &ROOT_SEED);
    let mut invalid = original.clone();
    if invalid.stage_inactive_slot(&index, manifest.clone(), bytes, 1500, 3, Some(4))
        != Err(UpdateError::InvalidStagingCut {
            requested: 4,
            total_chunks: 3,
        })
        || invalid.slot_b != original.slot_b
    {
        return Err("out-of-range cut was accepted or wrote the slot".into());
    }
    let empty = SignedSlotManifest::create_signed(
        "1.3.0",
        "empty",
        b"",
        3,
        false,
        FormatTable::v1(),
        &ROOT_SEED,
    );
    let empty_index = SignedChannelIndex::create_signed("stable", &empty, 1000, 2000, &ROOT_SEED);
    if invalid.stage_inactive_slot(&empty_index, empty, b"", 1500, 1, None)
        != Err(UpdateError::EmptySlotPayload)
        || invalid.slot_b != original.slot_b
    {
        return Err("empty slot was accepted or wrote the slot".into());
    }
    let mut verified = 0;
    for (requested, lengths) in [
        (3, &[0, 2, 4, 5][..]),
        (usize::MAX, &[0, 1, 2, 3, 4, 5]),
        (0, &[0, 5]),
    ] {
        for (cut, &len) in lengths.iter().enumerate() {
            let mut eng = original.clone();
            let result = eng.stage_inactive_slot(
                &index,
                manifest.clone(),
                bytes,
                1500,
                requested,
                Some(cut),
            );
            if result
                != Err(UpdateError::StagingInterrupted {
                    written_chunks: cut,
                    total_chunks: lengths.len() - 1,
                })
                || eng.slot_a != original.slot_a
                || eng.esp_digests() != original.esp_digests()
                || eng.esp_writes != 0
                || eng.cold_selector() != original.cold_selector()
                || eng.cold_partition != original.cold_partition
            {
                return Err(format!("bad staging cut {cut} of {requested}: {result:?}"));
            }
            if cut == 0 {
                if eng.slot_b != original.slot_b {
                    return Err("cut before first write replaced the inactive slot".into());
                }
            } else if !eng.slot_b.as_ref().is_some_and(|slot| {
                slot.status == SlotStatus::Unverified && slot.payload == bytes[..len]
            }) || eng.arm_trial(5, 1, BTreeMap::new(), None, 1500)
                != Err(UpdateError::NotStaged)
            {
                return Err(format!("incorrect or armable slot after write {cut}"));
            }
            verified += 1;
        }
    }
    Ok(verified)
}

pub fn run_sta08_case(case_id: &str) -> Result<String, String> {
    match case_id {
        "fos-uwmif" => {
            let (mut eng, man_a, payload_a) = make_engine_v1()?;
            let esp_before = eng.esp_digests();

            // 1. Expired channel index stages NOTHING!
            let (idx_v2, man_v2, pay_v2) = make_candidate_v2(2, false, FormatTable::v1(), "v2");
            let exp_res = eng.stage_inactive_slot(&idx_v2, man_v2.clone(), &pay_v2, 2500, 4, None);
            if !matches!(exp_res, Err(UpdateError::ChannelIndexExpired { .. })) {
                return Err(format!("expired channel index not refused: {exp_res:?}"));
            }
            if eng.slot_b.is_some() || eng.esp_writes != 0 {
                return Err("expired channel mutated slot or ESP".into());
            }

            // 2. Tampered manifest signature stages NOTHING!
            let mut bad_man = man_v2.clone();
            bad_man.signature[0] ^= 0x80;
            let bad_idx =
                SignedChannelIndex::create_signed("stable", &bad_man, 1000, 2000, &ROOT_SEED);
            let sig_res = eng.stage_inactive_slot(&bad_idx, bad_man, &pay_v2, 1500, 4, None);
            if !matches!(sig_res, Err(UpdateError::InvalidManifestSignature)) {
                return Err(format!("bad manifest signature not refused: {sig_res:?}"));
            }

            // 3. Interrupt routine staging midway through inactive slot -> committed intact & BOTH FATs byte-identical!
            let cut_res =
                eng.stage_inactive_slot(&idx_v2, man_v2.clone(), &pay_v2, 1500, 4, Some(2));
            if !matches!(
                cut_res,
                Err(UpdateError::StagingInterrupted {
                    written_chunks: 2,
                    total_chunks: 4
                })
            ) {
                return Err(format!("expected mid-staging interrupt, got {cut_res:?}"));
            }
            // Arming an interrupted partial slot MUST fail!
            let arm_partial = eng.arm_trial(1, 1, BTreeMap::new(), None, 1500);
            if !matches!(arm_partial, Err(UpdateError::NotStaged)) {
                return Err(format!(
                    "arming corrupt partial slot succeeded: {arm_partial:?}"
                ));
            }
            // Committed Slot A & BOTH FAT ESPs byte-identical, 0 ESP writes, 0 cold writes!
            let esp_after_cut = eng.esp_digests();
            let boot = eng
                .loader_select_and_boot(100, false)
                .map_err(|e| e.to_string())?;
            let slot_a_ok = eng
                .slot_a
                .as_ref()
                .is_some_and(|s| s.payload == payload_a && s.manifest == man_a);
            if esp_before != esp_after_cut || eng.esp_writes != 0 || !slot_a_ok {
                return Err("mid-staging cut altered ESP or committed Slot A".into());
            }
            if !matches!(
                boot,
                BootResult::LaunchedCommitted {
                    slot: SlotId::SlotA,
                    ..
                }
            ) {
                return Err(format!(
                    "expected SlotA committed boot after cut, got {boot:?}"
                ));
            }

            // 4. Clean staging still issues ZERO FAT writes and ZERO cold publications!
            let staged_slot = eng
                .stage_inactive_slot(&idx_v2, man_v2, &pay_v2, 1500, 4, None)
                .map_err(|e| e.to_string())?;
            if staged_slot != SlotId::SlotB
                || eng.esp_writes != 0
                || eng.esp_digests() != esp_before
                || eng.cold_publications != 0
            {
                return Err("clean staging wrote ESP or cold journal".into());
            }

            let cuts = check_staging_cuts(&eng)?;
            Ok(format!(
                "{{\"status\":\"passed\",\"unit\":\"fos-uwmif\",\"staging_cuts_verified\":{cuts},\"esp_writes\":{},\"cold_publications\":{},\"esp_a_sha256\":\"{}\",\"esp_b_sha256\":\"{}\",\"expired_index_refused\":true,\"bad_sig_refused\":true,\"mid_stage_cut_preserved_committed\":true}}",
                eng.esp_writes,
                eng.cold_publications,
                hex_encode(&esp_before.0),
                hex_encode(&esp_before.1),
            ))
        }

        "fos-g6uik" => {
            let (mut eng, _, _) = make_engine_v1()?;
            let (idx_v2, man_v2, pay_v2) =
                make_candidate_v2(2, false, FormatTable::v1(), "g6uik-a");
            eng.stage_inactive_slot(&idx_v2, man_v2.clone(), &pay_v2, 1500, 2, None)
                .map_err(|e| e.to_string())?;
            eng.arm_trial(10, 1, BTreeMap::new(), None, 1500)
                .map_err(|e| e.to_string())?;
            let b1 = eng
                .loader_select_and_boot(500, false)
                .map_err(|e| e.to_string())?;
            let BootResult::LaunchedTrial {
                boot_id: old_boot_id,
                ..
            } = b1
            else {
                return Err(format!("expected LaunchTrial, got {b1:?}"));
            };
            // Craft an authentic warm health declaration for boot 1 of trial 10,
            // then simulate a reboot into attempt 2 (new boot_id) WITHOUT submitting boot 1's declaration.
            let old_warm = WarmHealthDeclaration::create(
                &WARM_KEY,
                10,
                old_boot_id,
                SlotId::SlotB,
                man_v2.payload_digest,
                100,
            );
            let b2 = eng
                .loader_select_and_boot(600, false)
                .map_err(|e| e.to_string())?;
            let BootResult::LaunchedTrial {
                boot_id: new_boot_id,
                remaining_attempts: 1,
                ..
            } = b2
            else {
                return Err(format!("expected second trial boot, got {b2:?}"));
            };
            let cold_before = eng.recover_cold().map_err(|e| e.to_string())?;
            let pubs_before = eng.cold_publications;

            // Replay old warm health declaration against new cold boot_id -> MUST reject with zero selector change!
            let replay_res = eng.submit_health_declaration(old_warm, None);
            if !matches!(
                replay_res,
                Err(UpdateError::StaleOrForeignHealthDeclaration)
            ) {
                return Err(format!(
                    "replayed warm declaration accepted: {replay_res:?}"
                ));
            }
            // Forged warm declaration signed with cold key instead of warm key -> domain separation MUST reject!
            let cross_domain = WarmHealthDeclaration::create(
                &COLD_KEY,
                10,
                new_boot_id,
                SlotId::SlotB,
                man_v2.payload_digest,
                150,
            );
            if !matches!(
                eng.submit_health_declaration(cross_domain, None),
                Err(UpdateError::InvalidWarmMac)
            ) {
                return Err("cross-domain warm MAC not rejected".into());
            }
            let cold_after = eng.recover_cold().map_err(|e| e.to_string())?;
            if cold_before != cold_after || eng.cold_publications != pubs_before {
                return Err("rejected warm declaration mutated cold selector".into());
            }

            // §21.3 endurance: 10,000 Witness segment seals produce ZERO cold writes!
            let pubs_pre_witness = eng.cold_publications;
            for i in 0..10_000u64 {
                eng.append_witness_record(
                    1,
                    1,
                    "Witness.Seal",
                    10,
                    new_boot_id,
                    sha256(&i.to_le_bytes()),
                )
                .map_err(|e| e.to_string())?;
            }
            if eng.cold_publications != pubs_pre_witness {
                return Err("Witness segment seals triggered cold writes".into());
            }

            Ok(format!(
                "{{\"status\":\"passed\",\"unit\":\"fos-g6uik\",\"stale_warm_rejected\":true,\"cross_domain_mac_rejected\":true,\"selector_unchanged\":true,\"witness_seals\":10000,\"cold_writes_during_seals\":0,\"old_boot_id\":{old_boot_id},\"new_boot_id\":{new_boot_id}}}"
            ))
        }

        "fos-hgl71" => {
            let mut thresholds_verified = 0u32;
            let mut cuts_verified = 0u32;
            let mut refused_interrupted_credits = 0u32;

            // Exercise thresholds k = 1, 2, 3 with duplicates, stale declarations,
            // power cuts, commit on last attempt, and zero 4th attempt!
            for k in 1u8..=3 {
                // Case A: Exact k distinct healthy boots with duplicate declarations + cut after debit on k<3
                let (mut eng, _, _) = make_engine_v1()?;
                let (idx, man, pay) =
                    make_candidate_v2(2, false, FormatTable::v1(), &format!("k{k}"));
                eng.stage_inactive_slot(&idx, man.clone(), &pay, 1500, 2, None)
                    .map_err(|e| e.to_string())?;
                eng.arm_trial(100 + u64::from(k), k, BTreeMap::new(), None, 1500)
                    .map_err(|e| e.to_string())?;

                // For k=1,2, lose 1 boot after debit (power cut), then succeed on remaining boots (including last attempt for k=2)!
                // For k=3, all 3 attempts must be distinct healthy boots, committing on the 3rd attempt!
                let lose_first = k < 3;
                if lose_first {
                    let lost = eng
                        .loader_select_and_boot(200, true)
                        .map_err(|e| e.to_string())?;
                    let BootResult::InterruptedBeforeLaunch {
                        boot_id,
                        trial_id,
                        slot,
                        remaining_attempts: 2,
                    } = lost
                    else {
                        return Err(format!("expected debit to 2 attempts, got {lost:?}"));
                    };
                    let spent = eng.cold_selector();
                    let phantom = WarmHealthDeclaration::create(
                        &WARM_KEY,
                        trial_id,
                        boot_id,
                        slot,
                        man.payload_digest,
                        150,
                    );
                    if eng.active_boot_id.is_some()
                        || eng.submit_health_declaration(phantom, None)
                            != Err(UpdateError::StaleOrForeignHealthDeclaration)
                        || eng.cold_selector() != spent
                        || eng.next_boot_id <= boot_id
                    {
                        return Err(format!(
                            "k={k}: interrupted boot {boot_id} remained eligible"
                        ));
                    }
                    refused_interrupted_credits += 1;
                    cuts_verified += 1;
                }

                let mut committed = false;
                for step in 1..=k {
                    let boot = eng
                        .loader_select_and_boot(500 + u64::from(step) * 100, false)
                        .map_err(|e| e.to_string())?;
                    let BootResult::LaunchedTrial {
                        trial_id,
                        boot_id,
                        slot,
                        ..
                    } = boot
                    else {
                        return Err(format!(
                            "k={k} step={step}: expected trial launch, got {boot:?}"
                        ));
                    };
                    let decl = WarmHealthDeclaration::create(
                        &WARM_KEY,
                        trial_id,
                        boot_id,
                        slot,
                        man.payload_digest,
                        400 + u64::from(step) * 100,
                    );
                    let debited = eng.cold_selector();
                    let cut = (k == 3 && step == k).then(|| eng.clone());
                    let first = eng
                        .submit_health_declaration(decl.clone(), None)
                        .map_err(|e| e.to_string())?;
                    if let Some(mut restart) = cut {
                        let interrupted = restart
                            .submit_health_declaration(
                                decl.clone(),
                                Some(HealthCut::AfterWarmWrite),
                            )
                            .map_err(|e| e.to_string())?;
                        if interrupted
                            != (HealthCreditOutcome::InterruptedAfterWarmWrite { boot_id })
                            || restart.cold_selector() != debited
                            || restart.cold_publications != 4
                        {
                            return Err("warm write changed the final debit".into());
                        }
                        let resumed = restart
                            .loader_select_and_boot(900, false)
                            .map_err(|e| e.to_string())?;
                        if !matches!(
                            resumed,
                            BootResult::LaunchedCommitted {
                                slot: SlotId::SlotB,
                                ..
                            }
                        ) || restart.cold_selector() != eng.cold_selector()
                            || restart.witness_records != eng.witness_records
                            || restart.credited_boots != eng.credited_boots
                            || restart.cold_publications != 5
                        {
                            return Err("last warm credit did not recover the same commit".into());
                        }
                        cuts_verified += 1;
                    }
                    // Inject duplicate declaration immediately -> MUST be ignored with zero extra credit!
                    let dup = eng
                        .submit_health_declaration(decl, None)
                        .map_err(|e| e.to_string())?;
                    if !matches!(dup, HealthCreditOutcome::DuplicateIgnored { .. }) {
                        return Err(format!("k={k}: duplicate declaration not ignored: {dup:?}"));
                    }
                    if step < k {
                        if !matches!(first, HealthCreditOutcome::CreditedPendingMore { .. })
                            || eng.cold_selector() != debited
                        {
                            return Err(format!(
                                "k={k}: premature commit at step {step}: {first:?}"
                            ));
                        }
                    } else if matches!(
                        first,
                        HealthCreditOutcome::Committed {
                            slot: SlotId::SlotB,
                            ..
                        }
                    ) {
                        committed = true;
                    } else {
                        return Err(format!("k={k}: did not commit at threshold: {first:?}"));
                    }
                }
                let expected = 2 + u64::from(k) + u64::from(lose_first);
                if !committed
                    || eng.cold_publications != expected
                    || eng.cold_publications > MAX_ORDINARY_COLD_PUBLICATIONS
                {
                    return Err(format!(
                        "k={k}: committed={committed} cold_pubs={}",
                        eng.cold_publications
                    ));
                }
                thresholds_verified += 1;
            }

            // Case B: Duplicate first declaration + lose second boot after debit + miss watchdog on third boot
            // -> MUST NOT allow a 4th trial boot and MUST roll back to Slot A!
            let (mut eng, _, _) = make_engine_v1()?;
            let (idx, man, pay) = make_candidate_v2(2, false, FormatTable::v1(), "no4th");
            eng.stage_inactive_slot(&idx, man.clone(), &pay, 1500, 2, None)
                .map_err(|e| e.to_string())?;
            eng.arm_trial(77, 2, BTreeMap::new(), None, 1500)
                .map_err(|e| e.to_string())?;

            // Boot 1: healthy + duplicate (counts strictly once: 1/2 credits, 2 attempts left)
            let BootResult::LaunchedTrial { boot_id: b1, .. } = eng
                .loader_select_and_boot(100, false)
                .map_err(|e| e.to_string())?
            else {
                return Err("expected boot 1 trial".into());
            };
            let d1 = WarmHealthDeclaration::create(
                &WARM_KEY,
                77,
                b1,
                SlotId::SlotB,
                man.payload_digest,
                50,
            );
            eng.submit_health_declaration(d1.clone(), None)
                .map_err(|e| e.to_string())?;
            let dup1 = eng
                .submit_health_declaration(d1, None)
                .map_err(|e| e.to_string())?;
            if !matches!(dup1, HealthCreditOutcome::DuplicateIgnored { .. }) {
                return Err("duplicate boot 1 health credited twice".into());
            }

            // Boot 2: power cut after debit (1 attempt left)
            let BootResult::InterruptedBeforeLaunch {
                remaining_attempts: 1,
                boot_id: spent,
                ..
            } = eng
                .loader_select_and_boot(200, true)
                .map_err(|e| e.to_string())?
            else {
                return Err("expected boot 2 with 1 remaining".into());
            };
            let cold = eng.recover_cold().map_err(|e| e.to_string())?;
            if eng.active_boot_id.is_some() || spent <= b1 || cold.healthy_credits != 1 {
                return Err(
                    "cut lost the preceding credit or activated the interrupted boot".into(),
                );
            }
            cuts_verified += 1;

            // Boot 3: late declaration past watchdog deadline -> rejected, watchdog expires -> rolls back!
            let BootResult::LaunchedTrial {
                boot_id: b3,
                remaining_attempts: 0,
                ..
            } = eng
                .loader_select_and_boot(300, false)
                .map_err(|e| e.to_string())?
            else {
                return Err("expected boot 3 with 0 remaining".into());
            };
            if b3 <= spent {
                return Err("reused the interrupted boot ID".into());
            }
            let late = WarmHealthDeclaration::create(
                &WARM_KEY,
                77,
                b3,
                SlotId::SlotB,
                man.payload_digest,
                350,
            );
            if !matches!(
                eng.submit_health_declaration(late, None),
                Err(UpdateError::HealthDeadlineMissed { .. })
            ) {
                return Err("late health declaration past deadline was accepted".into());
            }
            let rb = eng.watchdog_deadline_expired().map_err(|e| e.to_string())?;
            if !matches!(
                rb,
                BootResult::RolledBackToCommitted {
                    slot: SlotId::SlotA,
                    excluded_trial_id: 77,
                    ..
                }
            ) {
                return Err(format!("expected rollback without 4th attempt, got {rb:?}"));
            }
            // Re-arming excluded failed digest MUST be refused!
            eng.stage_inactive_slot(&idx, man, &pay, 1500, 2, None)
                .map_err(|e| e.to_string())?;
            if !matches!(
                eng.arm_trial(78, 1, BTreeMap::new(), None, 1500),
                Err(UpdateError::Journal(JournalError::ExcludedFailedTrial(77)))
            ) {
                return Err("excluded failed trial was allowed to re-arm".into());
            }

            // Case C: Cut between cold commit and Witness write still preserves committed Slot B!
            let (mut eng_cut, _, _) = make_engine_v1()?;
            let (idx_c, man_c, pay_c) = make_candidate_v2(2, false, FormatTable::v1(), "wcut");
            eng_cut
                .stage_inactive_slot(&idx_c, man_c.clone(), &pay_c, 1500, 2, None)
                .map_err(|e| e.to_string())?;
            eng_cut
                .arm_trial(99, 1, BTreeMap::new(), None, 1500)
                .map_err(|e| e.to_string())?;
            let BootResult::LaunchedTrial { boot_id: bc, .. } = eng_cut
                .loader_select_and_boot(100, false)
                .map_err(|e| e.to_string())?
            else {
                return Err("expected cut trial boot".into());
            };
            let dc = WarmHealthDeclaration::create(
                &WARM_KEY,
                99,
                bc,
                SlotId::SlotB,
                man_c.payload_digest,
                80,
            );
            eng_cut
                .submit_health_declaration(dc, Some(HealthCut::BeforeWitness))
                .map_err(|e| e.to_string())?;
            cuts_verified += 1;
            let committed = eng_cut.cold_selector();
            let commits = |engine: &UpdateEngine| {
                engine
                    .witness_records
                    .iter()
                    .filter(|r| r.kind == "StateChange.TrialCommit")
                    .count()
            };
            if commits(&eng_cut) != 0 {
                return Err("cut failed to interrupt the Witness append".into());
            }
            let after_cut = eng_cut
                .loader_select_and_boot(200, false)
                .map_err(|e| e.to_string())?;
            if !matches!(
                after_cut,
                BootResult::LaunchedCommitted {
                    slot: SlotId::SlotB,
                    ..
                }
            ) {
                return Err(format!(
                    "cold commit did not survive witness cut: {after_cut:?}"
                ));
            }
            if !eng_cut.witness_records.last().is_some_and(|r| {
                r.kind == "StateChange.TrialCommit"
                    && r.boot_id == bc
                    && r.trial_id == 99
                    && r.payload_digest == man_c.payload_digest
            }) {
                return Err("missing or misattributed trial commit after recovery".into());
            }
            eng_cut
                .loader_select_and_boot(300, false)
                .map_err(|e| e.to_string())?;
            let commit_records = commits(&eng_cut);
            if commit_records != 1 || eng_cut.cold_selector() != committed {
                return Err("recovery repeated the commit or its Witness append".into());
            }

            Ok(format!(
                "{{\"status\":\"passed\",\"unit\":\"fos-hgl71\",\"thresholds_verified\":{thresholds_verified},\"crash_cuts_verified\":{cuts_verified},\"interrupted_credits_refused\":{refused_interrupted_credits},\"recovered_commit_records\":{commit_records},\"fourth_trial_boot_prohibited\":true,\"duplicate_credit_prevented\":true,\"watchdog_rollback_verified\":true,\"max_cold_publications\":{MAX_ORDINARY_COLD_PUBLICATIONS}}}"
            ))
        }

        "fos-sj7rg" => {
            let (mut eng, prior, _) = make_engine_v1()?;
            // Commit a security release raising rollback floor from 1 -> 3!
            let (idx, man, pay) = make_candidate_v2(3, true, FormatTable::v1(), "sec-rb3");
            eng.stage_inactive_slot(&idx, man.clone(), &pay, 1500, 2, None)
                .map_err(|e| e.to_string())?;

            // Security release without conditional floor auth MUST fail before arming!
            if !matches!(
                eng.arm_trial(200, 1, BTreeMap::new(), None, 1500),
                Err(UpdateError::SecurityReleaseRequiresFloorAuth)
            ) {
                return Err("security release armed without floor auth".into());
            }

            let preserve = FloorTransitionAuth::create_signed(
                500,
                "host-alpha",
                1,
                3,
                &man,
                Some(200),
                FallbackPolicy::Preserve {
                    manifest_digest: prior.manifest_digest(),
                },
                2500,
                &ADMIN_SEED,
            );
            let before = eng.cold_selector();
            if eng.arm_trial(200, 1, BTreeMap::new(), Some(preserve), 1500)
                != Err(UpdateError::FallbackUnavailable)
                || eng.cold_selector() != before
                || !eng.consumed_floor_auths.is_empty()
                || eng.floor_pending.is_some()
            {
                return Err("trial would retire the required fallback".into());
            }
            let auth = FloorTransitionAuth::create_signed(
                501,
                "host-alpha",
                1,
                3,
                &man,
                Some(200),
                FallbackPolicy::AllowLoss,
                2500,
                &ADMIN_SEED,
            );
            eng.arm_trial(200, 1, BTreeMap::new(), Some(auth), 1500)
                .map_err(|e| e.to_string())?;
            let BootResult::LaunchedTrial { boot_id, .. } = eng
                .loader_select_and_boot(100, false)
                .map_err(|e| e.to_string())?
            else {
                return Err("expected security trial launch".into());
            };
            let decl = WarmHealthDeclaration::create(
                &WARM_KEY,
                200,
                boot_id,
                SlotId::SlotB,
                man.payload_digest,
                50,
            );
            let commit_res = eng
                .submit_health_declaration(decl, None)
                .map_err(|e| e.to_string())?;
            if !matches!(
                commit_res,
                HealthCreditOutcome::Committed {
                    slot: SlotId::SlotB,
                    floor_pending: true
                }
            ) {
                return Err(format!(
                    "expected commit with floor_pending=true, got {commit_res:?}"
                ));
            }

            // While FloorPending is active: normal launches and staging MUST be blocked!
            if !matches!(
                eng.loader_select_and_boot(200, false),
                Err(UpdateError::FloorPendingBlocksOperation)
            ) {
                return Err("normal boot bypassed FloorPending".into());
            }
            // Post-separator service CANNOT increment NV counter!
            if !matches!(
                eng.step_floor_pending(ExecutionPhase::PostSeparatorService, false),
                Err(UpdateError::PostSeparatorFloorIncrementForbidden)
            ) {
                return Err("post-separator floor increment was allowed".into());
            }

            // Step 1: Pre-separator loader increments 1 -> 2, BUT reply is LOST!
            let lost = eng.step_floor_pending(ExecutionPhase::PreSeparatorLoader, true);
            if !matches!(lost, Err(UpdateError::LostCounterReply)) {
                return Err(format!("expected LostCounterReply, got {lost:?}"));
            }
            if eng.nv_floor.read() != 2 || eng.floor_pending.is_none() {
                return Err("partial floor step state corrupt".into());
            }

            // At equality a reboot only finalizes. Reconstruct the journal
            // while the same transition is still pending and already spent.
            let mut at_target = eng.clone();
            at_target.advance_authorization_time(2501);
            if at_target.step_floor_pending(ExecutionPhase::PreSeparatorLoader, true)
                != Err(UpdateError::LostCounterReply)
                || at_target.nv_floor.read() != 3
                || at_target.floor_pending != eng.floor_pending
                || at_target.cold_selector() != eng.cold_selector()
            {
                return Err("lost final reply changed the pending decision".into());
            }
            at_target.cold_partition.fill(0x55);
            if at_target.authenticated_recover_dual_corrupt_journal() != Ok(SlotId::SlotB)
                || at_target.loader_select_and_boot(200, false)
                    != Err(UpdateError::FloorPendingBlocksOperation)
                || at_target.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false)
                    != Ok(true)
                || at_target.floor_pending.is_some()
                || at_target.nv_floor.physical_writes() != 2
                || at_target.recover_cold().map(|c| c.anti_rollback_floor) != Ok(3)
            {
                return Err("lost final reply failed exact floor reconciliation".into());
            }

            // Restart loader: rereads actual=2 (< target=3), advances strictly once (2 -> 3) and finalizes fence!
            let done = eng
                .step_floor_pending(ExecutionPhase::PreSeparatorLoader, false)
                .map_err(|e| e.to_string())?;
            if !done
                || eng.nv_floor.read() != 3
                || eng.nv_floor.physical_writes() != 2
                || eng.floor_pending.is_some()
            {
                return Err(format!(
                    "floor reconciliation failed: done={done} val={} writes={}",
                    eng.nv_floor.read(),
                    eng.nv_floor.physical_writes()
                ));
            }

            // Lowering the floor MUST be strictly forbidden!
            let bad_lower = FloorTransitionAuth::create_signed(
                502,
                "host-alpha",
                3,
                2,
                &man,
                None,
                FallbackPolicy::AllowLoss,
                2500,
                &ADMIN_SEED,
            );
            if !matches!(
                eng.initiate_floor_raise(bad_lower, 1600),
                Err(UpdateError::FloorDecreaseForbidden {
                    current: 3,
                    requested: 2
                })
            ) {
                return Err("floor decrease was not rejected".into());
            }

            // Staging an older image below floor=3 MUST be refused!
            let (idx_old, man_old, pay_old) =
                make_candidate_v2(2, false, FormatTable::v1(), "below-floor");
            if !matches!(
                eng.stage_inactive_slot(&idx_old, man_old, &pay_old, 1500, 2, None),
                Err(UpdateError::RollbackBelowFloor {
                    candidate: 2,
                    floor: 3
                })
            ) {
                return Err("image below floor 3 was admitted".into());
            }

            Ok(format!(
                "{{\"status\":\"passed\",\"unit\":\"fos-sj7rg\",\"final_floor\":{},\"physical_nv_writes\":{},\"required_fallback_loss_refused\":true,\"final_reply_recovery_writes\":{},\"post_separator_denied\":true,\"lost_reply_reconciled_without_double_advance\":true,\"floor_decrease_forbidden\":true,\"below_floor_image_rejected\":true}}",
                eng.nv_floor.read(),
                eng.nv_floor.physical_writes(),
                at_target.nv_floor.physical_writes(),
            ))
        }

        "fos-0c1ty" => {
            let (mut eng, _, _) = make_engine_v1()?;
            let (idx, man, pay) = make_candidate_v2(2, false, FormatTable::v1(), "grant-rb");
            eng.stage_inactive_slot(&idx, man, &pay, 1500, 2, None)
                .map_err(|e| e.to_string())?;
            eng.arm_trial(301, 1, BTreeMap::new(), None, 1500)
                .map_err(|e| e.to_string())?;

            // Boot Slot B trial, spend a single-use grant, then fail all 3 attempts -> roll back to Slot A!
            let _ = eng
                .loader_select_and_boot(100, false)
                .map_err(|e| e.to_string())?;
            eng.spend_single_use_grant("oneshot-grant-42")
                .map_err(|e| e.to_string())?;
            let _ = eng
                .loader_select_and_boot(200, true)
                .map_err(|e| e.to_string())?;
            let _ = eng
                .loader_select_and_boot(300, true)
                .map_err(|e| e.to_string())?;
            let rb = eng
                .loader_select_and_boot(400, false)
                .map_err(|e| e.to_string())?;
            if !matches!(
                rb,
                BootResult::RolledBackToCommitted {
                    slot: SlotId::SlotA,
                    ..
                }
            ) {
                return Err(format!("expected rollback to SlotA, got {rb:?}"));
            }

            // Under recovered Slot A, reusing "oneshot-grant-42" MUST be strictly refused!
            let reuse = eng.spend_single_use_grant("oneshot-grant-42");
            if !matches!(reuse, Err(UpdateError::GrantAlreadySpent(ref g)) if g == "oneshot-grant-42")
            {
                return Err(format!(
                    "spent grant was replayed after rollback: {reuse:?}"
                ));
            }

            Ok("{\"status\":\"passed\",\"unit\":\"fos-0c1ty\",\"rolled_back_to\":\"SLOT-A\",\"spent_grant_refused_after_rollback\":true}".into())
        }

        "fos-sulbf" => {
            let (mut eng, _, _) = make_engine_v1()?;
            let (idx, man, pay) =
                make_candidate_v2(2, false, FormatTable::dual_reader_v1_v2(1), "dual-mig");
            eng.stage_inactive_slot(&idx, man.clone(), &pay, 1500, 2, None)
                .map_err(|e| e.to_string())?;
            let mut trial_cfg = BTreeMap::new();
            trial_cfg.insert("witnessd.mode".to_string(), "trial-candidate".to_string());
            eng.arm_trial(401, 1, trial_cfg, None, 1500)
                .map_err(|e| e.to_string())?;

            let BootResult::LaunchedTrial { boot_id, .. } = eng
                .loader_select_and_boot(100, false)
                .map_err(|e| e.to_string())?
            else {
                return Err("expected trial launch".into());
            };
            // Trial writes v1 record readable by committed Slot A decoder!
            eng.append_witness_record(1, 1, "Trial.Check", 401, boot_id, man.payload_digest)
                .map_err(|e| e.to_string())?;
            let decoded_count = eng
                .verify_trial_log_decodable_by_committed()
                .map_err(|e| e.to_string())?;

            // Cannot publish irreversible migration while still in Trial!
            if !matches!(
                eng.prepare_irreversible_migration(2),
                Err(UpdateError::MigrationForbiddenDuringTrial)
            ) {
                return Err("migration allowed during Trial".into());
            }

            // Commit Slot B!
            let decl = WarmHealthDeclaration::create(
                &WARM_KEY,
                401,
                boot_id,
                SlotId::SlotB,
                man.payload_digest,
                50,
            );
            eng.submit_health_declaration(decl, None)
                .map_err(|e| e.to_string())?;

            let reader = RecoveryReader {
                reader_id: "dual-v1-v2".to_string(),
                formats: FormatTable::dual_reader_v1_v2(2),
                pinned_on_recovery_medium: true,
            };
            eng.register_recovery_reader(reader.clone())
                .map_err(|e| e.to_string())?;
            if eng.prepare_irreversible_migration(2) != Err(UpdateError::FallbackUnavailable) {
                return Err("migration would strand the v1 fallback".into());
            }
            let auth = FloorTransitionAuth::create_signed(
                402,
                "host-alpha",
                1,
                2,
                &man,
                None,
                FallbackPolicy::AllowLoss,
                2500,
                &ADMIN_SEED,
            );
            eng.initiate_floor_raise(auth, 1500)
                .map_err(|e| e.to_string())?;
            if eng.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false) != Ok(true) {
                return Err("could not retire the v1 fallback".into());
            }
            eng.withdraw_recovery_reader(&reader.reader_id)
                .map_err(|e| e.to_string())?;
            if !matches!(
                eng.prepare_irreversible_migration(2),
                Err(UpdateError::MissingCompatibleRecoveryReader {
                    required_old_ver: 1,
                    target_new_ver: 2
                })
            ) {
                return Err(
                    "migration allowed after withdrawing last compatible recovery reader".into(),
                );
            }

            eng.register_recovery_reader(reader.clone())
                .map_err(|e| e.to_string())?;
            let old_writer_gen = eng.writer_generation();
            let mut exhausted = eng.clone();
            exhausted.migration_fence.write_generation = u64::MAX;
            if exhausted.prepare_irreversible_migration(2)
                != Err(UpdateError::WriterGenerationExhausted)
                || exhausted.pending_migration().is_some()
            {
                return Err("writer generation saturated instead of refusing migration".into());
            }
            let intent = eng
                .prepare_irreversible_migration(2)
                .map_err(|e| e.to_string())?;
            // Lose the reader between intent and publication. Recovery must
            // still use the old generation and the original decision ID.
            eng.withdraw_recovery_reader(&reader.reader_id)
                .map_err(|e| e.to_string())?;
            if !matches!(
                eng.publish_irreversible_migration(intent),
                Err(UpdateError::MissingCompatibleRecoveryReader { .. })
            ) || eng.writer_generation() != old_writer_gen
                || eng.pending_migration() != Some(intent)
            {
                return Err("reader disappeared across migration intent".into());
            }
            eng.register_recovery_reader(reader.clone())
                .map_err(|e| e.to_string())?;
            let new_gen = eng
                .publish_irreversible_migration(intent)
                .map_err(|e| e.to_string())?;
            if new_gen != 2 || eng.publish_irreversible_migration(intent) != Ok(new_gen) {
                return Err("lost migration reply advanced the generation twice".into());
            }
            if !matches!(
                eng.withdraw_recovery_reader(&reader.reader_id),
                Err(UpdateError::MissingCompatibleRecoveryReader { .. })
            ) {
                return Err("withdrew the last published recovery reader".into());
            }
            let count = eng.witness_records.len();
            let stale = eng.append_witness_record(
                old_writer_gen,
                2,
                "Stale",
                401,
                boot_id,
                man.payload_digest,
            );
            if !matches!(
                stale,
                Err(UpdateError::StaleWriterGenerationFenced {
                    writer_gen: 1,
                    active_gen: 2
                })
            ) || eng.witness_records.len() != count
            {
                return Err("stale writer crossed generation fence".into());
            }

            // An otherwise valid higher-counter v1 image cannot read live data.
            let (old_idx, old_man, old_pay) = make_candidate_v2(5, false, FormatTable::v1(), "old");
            if eng.stage_inactive_slot(&old_idx, old_man, &old_pay, 1500, 2, None)
                != Err(UpdateError::IncompatibleFormatTable)
            {
                return Err("staged a release unable to read the migrated format".into());
            }
            // Keep a newer staged image in Slot A during authenticated recovery.
            eng.spend_single_use_grant("post-commit-grant-7")
                .map_err(|e| e.to_string())?;
            let (idx_bad, man_bad, pay_bad) =
                make_candidate_v2(5, false, FormatTable::dual_reader_v1_v2(2), "failed-newer");
            eng.stage_inactive_slot(&idx_bad, man_bad, &pay_bad, 1500, 2, None)
                .map_err(|e| e.to_string())?;
            // Corrupt BOTH cold-journal segments!
            eng.cold_partition[0..512].fill(0xAA);
            eng.cold_partition[8192..8704].fill(0xBB);
            if !matches!(
                eng.recover_cold(),
                Err(UpdateError::Journal(
                    JournalError::RecoveryEnvironmentRequired
                ))
            ) {
                return Err("dual-corrupt journal did not require authenticated recovery".into());
            }
            let recovered = eng
                .authenticated_recover_dual_corrupt_journal()
                .map_err(|e| e.to_string())?;
            if recovered != SlotId::SlotB {
                return Err(format!(
                    "dual-corrupt recovery chose wrong slot {recovered:?}"
                ));
            }
            let resumed = eng
                .append_witness_record(new_gen, 2, "Recovered", 401, boot_id, man.payload_digest)
                .map_err(|e| e.to_string())?;
            let decoded = eng
                .verify_trial_log_decodable_by_committed()
                .map_err(|e| e.to_string())?;
            if !matches!(
                eng.spend_single_use_grant("post-commit-grant-7"),
                Err(UpdateError::GrantAlreadySpent(_))
            ) {
                return Err("dual-corrupt recovery lost spent grant".into());
            }

            Ok(format!(
                "{{\"status\":\"passed\",\"unit\":\"fos-sulbf\",\"trial_records_decoded_by_committed\":{decoded_count},\"missing_reader_blocked\":true,\"stale_writer_fenced\":true,\"active_write_generation\":{new_gen},\"floor_decision_id\":{},\"incompatible_fallback_refused\":true,\"reader_loss_at_publish_refused\":true,\"last_reader_pinned\":true,\"old_image_refused\":true,\"recovered_write_format\":{},\"decoded_after_recovery\":{decoded},\"dual_corrupt_recovered_slot\":\"{}\",\"spent_grant_preserved\":true}}",
                intent.floor_auth_id,
                resumed.format_version,
                recovered.partition_name()
            ))
        }

        "all" | "self-test" => {
            let mut results = Vec::new();
            for sub in [
                "fos-uwmif",
                "fos-g6uik",
                "fos-hgl71",
                "fos-sj7rg",
                "fos-0c1ty",
                "fos-sulbf",
            ] {
                let row = run_sta08_case(sub)?;
                results.push(row);
            }
            Ok(format!(
                "{{\"status\":\"passed\",\"suite\":\"sta08\",\"cases_passed\":{},\"rows\":[{}]}}",
                results.len(),
                results.join(",")
            ))
        }

        other => Err(format!("unknown sta08 case: {other}")),
    }
}
