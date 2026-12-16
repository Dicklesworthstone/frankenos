//! Two-segment authenticated Cold Update Journal (`§21.3`, `OQ-38`, `FOS-INV-26`).
//!
//! Alternates writes across two independent 512-byte segments inside the
//! `COLD-JOURNAL` raw partition (at byte offsets `0` and `8192`) with monotonic
//! generation counters and domain-separated `HmacSha256` authentication.

use fos_kernel_crypto::sha256::{HmacSha256, ct_eq, sha256};

pub const JOURNAL_MAGIC: [u8; 8] = *b"FOSJRNL1";
pub const JOURNAL_SEGMENT_BYTES: usize = 512;
pub const JOURNAL_SEG0_OFFSET: usize = 0;
pub const JOURNAL_SEG1_OFFSET: usize = 8192;
pub const JOURNAL_MAC_DOMAIN: &[u8] = b"FOS-COLD-JOURNAL-V1\0";
pub const DEFAULT_TRIAL_ATTEMPTS: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotId {
    SlotA = 1,
    SlotB = 2,
}

impl SlotId {
    pub fn from_u8(v: u8) -> Result<Self, JournalError> {
        match v {
            1 => Ok(Self::SlotA),
            2 => Ok(Self::SlotB),
            other => Err(JournalError::CorruptSegment(format!("invalid slot id {other}"))),
        }
    }

    pub fn other(self) -> Self {
        match self {
            Self::SlotA => Self::SlotB,
            Self::SlotB => Self::SlotA,
        }
    }

    pub fn partition_name(self) -> &'static str {
        match self {
            Self::SlotA => "SLOT-A",
            Self::SlotB => "SLOT-B",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum JournalState {
    Idle = 0,
    Staged = 1,
    Trial = 2,
}

impl JournalState {
    fn from_u8(v: u8) -> Result<Self, JournalError> {
        match v {
            0 => Ok(Self::Idle),
            1 => Ok(Self::Staged),
            2 => Ok(Self::Trial),
            other => Err(JournalError::CorruptSegment(format!("invalid journal state {other}"))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdUpdateJournal {
    pub generation: u64,
    pub anti_rollback_floor: u64,
    pub committed_slot: SlotId,
    pub committed_digest: [u8; 32],
    pub state: JournalState,
    pub trial_id: u64,
    pub candidate_slot: SlotId,
    pub candidate_digest: [u8; 32],
    pub candidate_rollback: u64,
    pub previous_slot: SlotId,
    pub previous_digest: [u8; 32],
    pub required_healthy_boots: u8,
    pub remaining_attempts: u8,
    pub healthy_credits: u8,
    pub outstanding_boot: bool,
    pub excluded_trial_id: u64,
    pub excluded_digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebitOutcome {
    BootCommitted {
        slot: SlotId,
    },
    LaunchTrial {
        slot: SlotId,
        trial_id: u64,
        remaining_attempts: u8,
    },
    FellBackToCommitted {
        slot: SlotId,
        excluded_trial_id: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredJournal {
    pub journal: ColdUpdateJournal,
    pub active_segment: u8,
    pub degraded_single_segment: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalError {
    InvalidRequiredBoots(u8),
    CannotOverwriteCommittedSlot(SlotId),
    TrialAlreadyActive(u64),
    RollbackBelowFloor { candidate: u64, floor: u64 },
    ExcludedFailedTrial(u64),
    NoOutstandingTrialBoot,
    TrialIdentityMismatch,
    PartitionTooSmall(usize),
    CorruptSegment(String),
    ConflictingGeneration(u64),
    StaleFloorRejected { observed: u64, known_min: u64 },
    RecoveryEnvironmentRequired,
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRequiredBoots(k) => {
                write!(f, "required healthy boots k={k} outside valid range 1..=3")
            }
            Self::CannotOverwriteCommittedSlot(s) => {
                write!(f, "cannot stage or arm trial onto committed slot {}", s.partition_name())
            }
            Self::TrialAlreadyActive(id) => write!(f, "trial {id} is already active"),
            Self::RollbackBelowFloor { candidate, floor } => {
                write!(f, "candidate rollback {candidate} below anti-rollback floor {floor}")
            }
            Self::ExcludedFailedTrial(id) => {
                write!(f, "candidate matches failed excluded trial {id}")
            }
            Self::NoOutstandingTrialBoot => write!(f, "no outstanding debited trial boot to credit"),
            Self::TrialIdentityMismatch => {
                write!(f, "credit trial_id or digest does not match active trial")
            }
            Self::PartitionTooSmall(n) => write!(f, "cold journal partition too small ({n} bytes)"),
            Self::CorruptSegment(msg) => write!(f, "corrupt journal segment: {msg}"),
            Self::ConflictingGeneration(g) => {
                write!(f, "both journal segments claim generation {g} with different payloads")
            }
            Self::StaleFloorRejected { observed, known_min } => write!(
                f,
                "surviving journal segment floor {observed} below known minimum floor {known_min}"
            ),
            Self::RecoveryEnvironmentRequired => write!(
                f,
                "both cold update journal segments are corrupt; verified recovery environment required"
            ),
        }
    }
}

impl ColdUpdateJournal {
    pub fn new_idle(
        committed_slot: SlotId,
        committed_digest: [u8; 32],
        anti_rollback_floor: u64,
    ) -> Self {
        Self {
            generation: 1,
            anti_rollback_floor,
            committed_slot,
            committed_digest,
            state: JournalState::Idle,
            trial_id: 0,
            candidate_slot: committed_slot.other(),
            candidate_digest: [0u8; 32],
            candidate_rollback: anti_rollback_floor,
            previous_slot: committed_slot,
            previous_digest: committed_digest,
            required_healthy_boots: 0,
            remaining_attempts: 0,
            healthy_credits: 0,
            outstanding_boot: false,
            excluded_trial_id: 0,
            excluded_digest: [0u8; 32],
        }
    }

    /// §21.3 step 2 (*Arm*): freeze trial identity, verified candidate digest,
    /// previous committed slot/digest, and required healthy boots `k` in `1..=3`
    /// with 3 total attempts, no outstanding boot, and zero credits.
    pub fn arm_trial(
        &mut self,
        trial_id: u64,
        candidate_slot: SlotId,
        candidate_digest: [u8; 32],
        candidate_rollback: u64,
        required_healthy_boots: u8,
    ) -> Result<(), JournalError> {
        if !(1..=3).contains(&required_healthy_boots) {
            return Err(JournalError::InvalidRequiredBoots(required_healthy_boots));
        }
        if self.state == JournalState::Trial {
            return Err(JournalError::TrialAlreadyActive(self.trial_id));
        }
        if candidate_slot == self.committed_slot {
            return Err(JournalError::CannotOverwriteCommittedSlot(candidate_slot));
        }
        if candidate_rollback < self.anti_rollback_floor {
            return Err(JournalError::RollbackBelowFloor {
                candidate: candidate_rollback,
                floor: self.anti_rollback_floor,
            });
        }
        if self.excluded_digest != [0u8; 32] && self.excluded_digest == candidate_digest {
            return Err(JournalError::ExcludedFailedTrial(self.excluded_trial_id));
        }

        self.state = JournalState::Trial;
        self.trial_id = trial_id;
        self.candidate_slot = candidate_slot;
        self.candidate_digest = candidate_digest;
        self.candidate_rollback = candidate_rollback;
        self.previous_slot = self.committed_slot;
        self.previous_digest = self.committed_digest;
        self.required_healthy_boots = required_healthy_boots;
        self.remaining_attempts = DEFAULT_TRIAL_ATTEMPTS;
        self.healthy_credits = 0;
        self.outstanding_boot = false;
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }

    /// Persist attempt debit BEFORE launching the trial image (`§21.3`, `OQ-38`).
    /// If all attempts are exhausted without reaching `k` healthy credits, falls
    /// back to `previous_slot` and records the failed trial exclusion.
    pub fn debit_attempt_before_launch(&mut self) -> DebitOutcome {
        if self.state != JournalState::Trial {
            return DebitOutcome::BootCommitted {
                slot: self.committed_slot,
            };
        }
        if self.remaining_attempts == 0 {
            let failed_id = self.trial_id;
            let failed_digest = self.candidate_digest;
            let fallback_slot = self.previous_slot;
            self.committed_slot = self.previous_slot;
            self.committed_digest = self.previous_digest;
            self.state = JournalState::Idle;
            self.trial_id = 0;
            self.required_healthy_boots = 0;
            self.remaining_attempts = 0;
            self.healthy_credits = 0;
            self.outstanding_boot = false;
            self.excluded_trial_id = failed_id;
            self.excluded_digest = failed_digest;
            self.generation = self.generation.saturating_add(1);
            return DebitOutcome::FellBackToCommitted {
                slot: fallback_slot,
                excluded_trial_id: failed_id,
            };
        }

        self.remaining_attempts -= 1;
        self.outstanding_boot = true;
        self.generation = self.generation.saturating_add(1);
        DebitOutcome::LaunchTrial {
            slot: self.candidate_slot,
            trial_id: self.trial_id,
            remaining_attempts: self.remaining_attempts,
        }
    }

    /// Credit one verified healthy boot of the active trial. Commits the candidate
    /// slot ONLY once `healthy_credits == required_healthy_boots` (`FOS-INV-26`).
    pub fn credit_healthy_boot(
        &mut self,
        trial_id: u64,
        booted_digest: [u8; 32],
        raise_floor: bool,
    ) -> Result<bool, JournalError> {
        if self.state != JournalState::Trial || !self.outstanding_boot {
            return Err(JournalError::NoOutstandingTrialBoot);
        }
        if trial_id != self.trial_id || booted_digest != self.candidate_digest {
            return Err(JournalError::TrialIdentityMismatch);
        }

        self.outstanding_boot = false;
        self.healthy_credits += 1;
        let committed = if self.healthy_credits >= self.required_healthy_boots {
            self.committed_slot = self.candidate_slot;
            self.committed_digest = self.candidate_digest;
            if raise_floor {
                self.anti_rollback_floor = self.anti_rollback_floor.max(self.candidate_rollback);
            }
            self.state = JournalState::Idle;
            self.trial_id = 0;
            self.required_healthy_boots = 0;
            self.remaining_attempts = 0;
            self.healthy_credits = 0;
            true
        } else {
            false
        };
        self.generation = self.generation.saturating_add(1);
        Ok(committed)
    }

    pub fn encode_segment(&self, journal_key: &[u8; 32]) -> [u8; JOURNAL_SEGMENT_BYTES] {
        let mut buf = [0u8; JOURNAL_SEGMENT_BYTES];
        buf[0..8].copy_from_slice(&JOURNAL_MAGIC);
        buf[8..16].copy_from_slice(&self.generation.to_le_bytes());
        buf[16..24].copy_from_slice(&self.anti_rollback_floor.to_le_bytes());
        buf[24] = self.committed_slot as u8;
        buf[25] = self.state as u8;
        buf[26] = self.candidate_slot as u8;
        buf[27] = self.previous_slot as u8;
        buf[28] = self.required_healthy_boots;
        buf[29] = self.remaining_attempts;
        buf[30] = self.healthy_credits;
        buf[31] = u8::from(self.outstanding_boot);
        buf[32..64].copy_from_slice(&self.committed_digest);
        buf[64..72].copy_from_slice(&self.trial_id.to_le_bytes());
        buf[72..104].copy_from_slice(&self.candidate_digest);
        buf[104..112].copy_from_slice(&self.candidate_rollback.to_le_bytes());
        buf[112..144].copy_from_slice(&self.previous_digest);
        buf[144..152].copy_from_slice(&self.excluded_trial_id.to_le_bytes());
        buf[152..184].copy_from_slice(&self.excluded_digest);

        let mut mac = HmacSha256::new(journal_key);
        mac.update(JOURNAL_MAC_DOMAIN);
        mac.update(&buf[..480]);
        let tag = mac.finalize();
        buf[480..512].copy_from_slice(&tag);
        buf
    }

    pub fn decode_segment(
        raw: &[u8],
        journal_key: &[u8; 32],
    ) -> Result<Self, JournalError> {
        if raw.len() < JOURNAL_SEGMENT_BYTES {
            return Err(JournalError::CorruptSegment("truncated segment".into()));
        }
        if raw[0..8] != JOURNAL_MAGIC {
            return Err(JournalError::CorruptSegment("bad magic".into()));
        }
        let mut mac = HmacSha256::new(journal_key);
        mac.update(JOURNAL_MAC_DOMAIN);
        mac.update(&raw[..480]);
        let expected_tag = mac.finalize();
        if !ct_eq(&expected_tag, &raw[480..512]) {
            return Err(JournalError::CorruptSegment("MAC verification failed".into()));
        }

        let generation = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
        let anti_rollback_floor = u64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8]));
        let committed_slot = SlotId::from_u8(raw[24])?;
        let state = JournalState::from_u8(raw[25])?;
        let candidate_slot = SlotId::from_u8(raw[26])?;
        let previous_slot = SlotId::from_u8(raw[27])?;
        let required_healthy_boots = raw[28];
        let remaining_attempts = raw[29];
        let healthy_credits = raw[30];
        let outstanding_boot = match raw[31] {
            0 => false,
            1 => true,
            other => {
                return Err(JournalError::CorruptSegment(format!(
                    "invalid outstanding_boot flag {other}"
                )));
            }
        };

        let mut committed_digest = [0u8; 32];
        committed_digest.copy_from_slice(&raw[32..64]);
        let trial_id = u64::from_le_bytes(raw[64..72].try_into().unwrap_or([0; 8]));
        let mut candidate_digest = [0u8; 32];
        candidate_digest.copy_from_slice(&raw[72..104]);
        let candidate_rollback = u64::from_le_bytes(raw[104..112].try_into().unwrap_or([0; 8]));
        let mut previous_digest = [0u8; 32];
        previous_digest.copy_from_slice(&raw[112..144]);
        let excluded_trial_id = u64::from_le_bytes(raw[144..152].try_into().unwrap_or([0; 8]));
        let mut excluded_digest = [0u8; 32];
        excluded_digest.copy_from_slice(&raw[152..184]);

        if generation == 0 {
            return Err(JournalError::CorruptSegment("zero generation".into()));
        }
        if raw[184..480].iter().any(|&b| b != 0) {
            return Err(JournalError::CorruptSegment(
                "non-zero reserved bytes".into(),
            ));
        }
        if state == JournalState::Trial {
            if !(1..=3).contains(&required_healthy_boots) {
                return Err(JournalError::InvalidRequiredBoots(required_healthy_boots));
            }
            if remaining_attempts > DEFAULT_TRIAL_ATTEMPTS
                || healthy_credits >= required_healthy_boots
            {
                return Err(JournalError::CorruptSegment(
                    "trial counters out of valid bounds".into(),
                ));
            }
            if candidate_slot == committed_slot {
                return Err(JournalError::CannotOverwriteCommittedSlot(candidate_slot));
            }
            if previous_slot != committed_slot {
                return Err(JournalError::CorruptSegment(
                    "trial previous_slot diverges from committed_slot".into(),
                ));
            }
            if candidate_rollback < anti_rollback_floor {
                return Err(JournalError::RollbackBelowFloor {
                    candidate: candidate_rollback,
                    floor: anti_rollback_floor,
                });
            }
        } else if remaining_attempts != 0 || healthy_credits != 0 || outstanding_boot {
            return Err(JournalError::CorruptSegment(
                "non-trial journal state carries active trial counters".into(),
            ));
        }

        Ok(Self {
            generation,
            anti_rollback_floor,
            committed_slot,
            committed_digest,
            state,
            trial_id,
            candidate_slot,
            candidate_digest,
            candidate_rollback,
            previous_slot,
            previous_digest,
            required_healthy_boots,
            remaining_attempts,
            healthy_credits,
            outstanding_boot,
            excluded_trial_id,
            excluded_digest,
        })
    }

    /// Persist this journal record into the alternating segment (`generation % 2`)
    /// of the `COLD-JOURNAL` raw partition.
    pub fn write_to_partition(
        &self,
        partition_bytes: &mut [u8],
        journal_key: &[u8; 32],
    ) -> Result<u8, JournalError> {
        let min_len = JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES;
        if partition_bytes.len() < min_len {
            return Err(JournalError::PartitionTooSmall(partition_bytes.len()));
        }
        let seg = (self.generation % 2) as u8;
        let off = if seg == 0 {
            JOURNAL_SEG0_OFFSET
        } else {
            JOURNAL_SEG1_OFFSET
        };
        let encoded = self.encode_segment(journal_key);
        partition_bytes[off..off + JOURNAL_SEGMENT_BYTES].copy_from_slice(&encoded);
        Ok(seg)
    }

    /// Recover the newest valid authenticated journal segment from the two-segment
    /// `COLD-JOURNAL` partition. Never restores spent attempts from an older segment;
    /// fails closed to `RecoveryEnvironmentRequired` if both segments are corrupt.
    pub fn recover_from_partition(
        partition_bytes: &[u8],
        journal_key: &[u8; 32],
        known_min_floor: u64,
    ) -> Result<RecoveredJournal, JournalError> {
        let min_len = JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES;
        if partition_bytes.len() < min_len {
            return Err(JournalError::PartitionTooSmall(partition_bytes.len()));
        }
        let r0 = Self::decode_segment(
            &partition_bytes[JOURNAL_SEG0_OFFSET..JOURNAL_SEG0_OFFSET + JOURNAL_SEGMENT_BYTES],
            journal_key,
        );
        let r1 = Self::decode_segment(
            &partition_bytes[JOURNAL_SEG1_OFFSET..JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES],
            journal_key,
        );

        let (chosen, active_segment, degraded_single_segment) = match (r0, r1) {
            (Ok(j0), Ok(j1)) => {
                if j0.generation == j1.generation {
                    if j0 != j1 {
                        return Err(JournalError::ConflictingGeneration(j0.generation));
                    }
                    (j0, 0, false)
                } else if j1.generation > j0.generation {
                    (j1, 1, false)
                } else {
                    (j0, 0, false)
                }
            }
            (Ok(j0), Err(_)) => (j0, 0, true),
            (Err(_), Ok(j1)) => (j1, 1, true),
            (Err(_), Err(_)) => return Err(JournalError::RecoveryEnvironmentRequired),
        };

        if chosen.anti_rollback_floor < known_min_floor {
            return Err(JournalError::StaleFloorRejected {
                observed: chosen.anti_rollback_floor,
                known_min: known_min_floor,
            });
        }
        Ok(RecoveredJournal {
            journal: chosen,
            active_segment,
            degraded_single_segment,
        })
    }

    /// Compute the SHA-256 digest of the complete 512-byte encoded sector (including its MAC).
    pub fn sector_digest(&self, journal_key: &[u8; 32]) -> [u8; 32] {
        sha256(&self.encode_segment(journal_key))
    }

    /// Recover strictly the externally selected `(expected_generation, expected_digest)` sector
    /// (`UCR-20`, `fos-8anmv`, `docs/spec/boot.md` §Cold selector recovery).
    ///
    /// Even generations live at offset `0`; odd generations live at offset `8192`.
    /// Never falls back to an older surviving sector when the selected sector is missing or torn,
    /// and never lets an unpublished newer spare supersede the published selector.
    pub fn recover_selected_from_partition(
        partition_bytes: &[u8],
        journal_key: &[u8; 32],
        expected_generation: u64,
        expected_digest: [u8; 32],
        known_min_floor: u64,
    ) -> Result<RecoveredJournal, JournalError> {
        if expected_generation == 0 {
            return Err(JournalError::CorruptSegment("zero generation".into()));
        }
        let min_len = JOURNAL_SEG1_OFFSET + JOURNAL_SEGMENT_BYTES;
        if partition_bytes.len() < min_len {
            return Err(JournalError::PartitionTooSmall(partition_bytes.len()));
        }
        let active_segment = (expected_generation % 2) as u8;
        let sel_off = if active_segment == 0 {
            JOURNAL_SEG0_OFFSET
        } else {
            JOURNAL_SEG1_OFFSET
        };
        let spare_off = if active_segment == 0 {
            JOURNAL_SEG1_OFFSET
        } else {
            JOURNAL_SEG0_OFFSET
        };
        let sel_raw = &partition_bytes[sel_off..sel_off + JOURNAL_SEGMENT_BYTES];
        let spare_raw = &partition_bytes[spare_off..spare_off + JOURNAL_SEGMENT_BYTES];

        if !ct_eq(&sha256(sel_raw), &expected_digest) {
            return Err(JournalError::RecoveryEnvironmentRequired);
        }
        let chosen = Self::decode_segment(sel_raw, journal_key)
            .map_err(|_| JournalError::RecoveryEnvironmentRequired)?;
        if chosen.generation != expected_generation {
            return Err(JournalError::RecoveryEnvironmentRequired);
        }
        if chosen.anti_rollback_floor < known_min_floor {
            return Err(JournalError::StaleFloorRejected {
                observed: chosen.anti_rollback_floor,
                known_min: known_min_floor,
            });
        }

        // Check spare sector for a conflicting authenticated record at the same generation.
        let spare_has_valid_mac = spare_raw[0..8] == JOURNAL_MAGIC && {
            let mut mac = HmacSha256::new(journal_key);
            mac.update(JOURNAL_MAC_DOMAIN);
            mac.update(&spare_raw[..480]);
            ct_eq(&mac.finalize(), &spare_raw[480..512])
        };
        if spare_has_valid_mac {
            let spare_gen = u64::from_le_bytes(spare_raw[8..16].try_into().unwrap_or([0; 8]));
            if spare_gen == expected_generation && !ct_eq(spare_raw, sel_raw) {
                return Err(JournalError::ConflictingGeneration(expected_generation));
            }
        }
        let degraded_single_segment = Self::decode_segment(spare_raw, journal_key).is_err();

        Ok(RecoveredJournal {
            journal: chosen,
            active_segment,
            degraded_single_segment,
        })
    }
}
