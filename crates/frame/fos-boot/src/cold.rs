//! Allocation-free `FOSJRNL1` cold-selector recovery (`UCR-20`, `fos-8anmv`,
//! `docs/spec/boot.md` §Cold selector recovery).
//!
//! The selector `(generation, expected_digest)` always comes from outside the
//! mutable journal partition. Neither a torn spare nor a newer spare sector
//! supersedes the published selector; losing the selected sector fails closed
//! even when an older sector still authenticates.
#![forbid(unsafe_code)]

use crate::boot_info::PROBE_KEY;
use crate::kernel::{Architecture, KernelImage};
use fos_kernel_crypto::ed25519;
use fos_kernel_crypto::sha256::{HmacSha256, Sha256, ct_eq, sha256};

pub const SEGMENT_BYTES: usize = 512;
pub const SEG0_OFFSET: usize = 0;
pub const SEG1_OFFSET: usize = 8192;
pub const PARTITION_MIN_BYTES: usize = SEG1_OFFSET + SEGMENT_BYTES;
pub const MAGIC: &[u8; 8] = b"FOSJRNL1";
pub const MAC_DOMAIN: &[u8] = b"FOS-COLD-JOURNAL-V1\0";
const DEFAULT_TRIAL_ATTEMPTS: u8 = 3;

fn read_u64(sector: &[u8; SEGMENT_BYTES], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&sector[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

fn write_u64(sector: &mut [u8; SEGMENT_BYTES], offset: usize, value: u64) {
    sector[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[inline(never)]
fn sign_sector(mut sector: [u8; SEGMENT_BYTES], journal_key: &[u8; 32]) -> JournalUpdate {
    let generation = read_u64(&sector, 8);
    let mut mac = HmacSha256::new(journal_key);
    mac.update(MAC_DOMAIN);
    mac.update(&sector[..480]);
    sector[480..512].copy_from_slice(&mac.finalize());
    let sector_digest = sha256(&sector);
    let segment_offset = if generation.is_multiple_of(2) {
        SEG0_OFFSET
    } else {
        SEG1_OFFSET
    };
    JournalUpdate {
        generation,
        segment_offset,
        sector,
        sector_digest,
    }
}

fn verify_mac(sector: &[u8; SEGMENT_BYTES], journal_key: &[u8; 32]) -> bool {
    if &sector[0..8] != MAGIC {
        return false;
    }
    let mut mac = HmacSha256::new(journal_key);
    mac.update(MAC_DOMAIN);
    mac.update(&sector[..480]);
    ct_eq(&mac.finalize(), &sector[480..512])
}

fn sector_at(partition: &[u8], offset: usize) -> Option<&[u8; SEGMENT_BYTES]> {
    partition
        .get(offset..offset + SEGMENT_BYTES)
        .and_then(|s| s.try_into().ok())
}

fn validate_sector(
    selected: &[u8; SEGMENT_BYTES],
    known_min_floor: u64,
) -> Result<(), &'static str> {
    let anti_rollback_floor = read_u64(selected, 16);
    if anti_rollback_floor < known_min_floor {
        return Err("reason=journal_floor");
    }

    let committed_slot = selected[24];
    let state = selected[25];
    let candidate_slot = selected[26];
    let previous_slot = selected[27];
    let required_healthy_boots = selected[28];
    let remaining_attempts = selected[29];
    let healthy_credits = selected[30];
    let outstanding_boot = selected[31];

    if !matches!(committed_slot, 1 | 2)
        || !matches!(state, 0..=2)
        || !matches!(candidate_slot, 1 | 2)
        || !matches!(previous_slot, 1 | 2)
        || !matches!(outstanding_boot, 0 | 1)
        || selected[184..480].iter().any(|&b| b != 0)
    {
        return Err("reason=journal_framing");
    }

    let trial_id = read_u64(selected, 64);
    let excluded_id = read_u64(selected, 144);
    let excluded_digest = &selected[152..184];
    if excluded_id == 0 && excluded_digest != [0; 32] {
        return Err("reason=journal_state");
    }
    if state == 2 {
        if trial_id == 0
            || trial_id == excluded_id
            || (excluded_id != 0 && &selected[72..104] == excluded_digest)
            || !(1..=DEFAULT_TRIAL_ATTEMPTS).contains(&required_healthy_boots)
            || remaining_attempts > DEFAULT_TRIAL_ATTEMPTS
            || healthy_credits >= required_healthy_boots
            || candidate_slot == committed_slot
            || previous_slot != committed_slot
            || selected[112..144] != selected[32..64]
            || read_u64(selected, 104) < anti_rollback_floor
        {
            return Err("reason=journal_state");
        }
        // A debit opens one outstanding boot. Only a credit closes it
        // without ending the trial. Never count the same debit twice.
        let spent = DEFAULT_TRIAL_ATTEMPTS - remaining_attempts;
        if healthy_credits + outstanding_boot > spent
            || (spent != 0 && outstanding_boot == 0 && healthy_credits == 0)
        {
            return Err("reason=journal_state");
        }
    } else if trial_id != 0
        || required_healthy_boots != 0
        || remaining_attempts != 0
        || healthy_credits != 0
        || outstanding_boot != 0
    {
        return Err("reason=journal_state");
    }
    Ok(())
}

/// Recover the externally selected 512-byte `FOSJRNL1` sector from `partition`.
///
/// Even generations live at offset `0`; odd generations live at offset `8192`.
/// Validates framing, domain-separated HMAC-SHA256, exact 512-byte sector
/// SHA-256 digest, generation match, anti-rollback floor, trial-state bounds,
/// and absence of a conflicting authenticated same-generation spare sector.
pub fn recover<'a>(
    partition: &'a [u8],
    journal_key: &[u8; 32],
    generation: u64,
    expected_digest: [u8; 32],
    known_min_floor: u64,
) -> Result<&'a [u8; SEGMENT_BYTES], &'static str> {
    if generation == 0 {
        return Err("reason=journal_generation");
    }
    if partition.len() < PARTITION_MIN_BYTES {
        return Err("reason=journal_framing");
    }

    let selected_off = if generation.is_multiple_of(2) {
        SEG0_OFFSET
    } else {
        SEG1_OFFSET
    };
    let spare_off = SEG1_OFFSET - selected_off;

    let selected = sector_at(partition, selected_off).ok_or("reason=journal_framing")?;
    let spare = sector_at(partition, spare_off).ok_or("reason=journal_framing")?;

    if !verify_mac(selected, journal_key) {
        return Err("reason=journal_mac");
    }
    if !ct_eq(&sha256(selected), &expected_digest) {
        return Err("reason=journal_selector");
    }

    let rec_generation = read_u64(selected, 8);
    if rec_generation != generation {
        return Err("reason=journal_generation");
    }
    validate_sector(selected, known_min_floor)?;

    // A different authenticated body at the same generation in the spare is a conflict.
    if verify_mac(spare, journal_key) && read_u64(spare, 8) == generation && !ct_eq(spare, selected)
    {
        return Err("reason=journal_conflict");
    }

    Ok(selected)
}

/// Inputs from the selector owner and release admission, never from the
/// mutable GPT. Verification alone does not authorize transfer of control.
#[derive(Clone, Copy)]
pub struct CommittedSelection {
    pub generation: u64,
    pub sector_digest: [u8; 32],
    pub min_floor: u64,
    pub floor_pending: bool,
    pub arch: Architecture,
    pub layout: [u8; 32],
    pub envelope_digest: [u8; 32],
    pub release_key: [u8; 32],
}

#[derive(Debug)]
pub struct CommittedSlot<'a> {
    /// One-based REL.01 slot number.
    pub slot: u8,
    pub rollback_counter: u64,
    pub security_release: bool,
    pub kernel: &'a [u8],
    pub bootfs: &'a [u8],
    pub sidecar: &'a [u8],
}

/// One authenticated `FOSJRNL1` 512-byte sector ready to persist into the
/// alternating segment of `COLD-JOURNAL` before control transfers (`FOS-INV-26`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalUpdate {
    pub generation: u64,
    pub segment_offset: usize,
    pub sector: [u8; SEGMENT_BYTES],
    pub sector_digest: [u8; 32],
}

/// Which transition the loader took on an A/B boot (`UCR-20`, `STA.08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMode {
    Committed,
    Trial {
        trial_id: u64,
        remaining_attempts: u8,
    },
    RolledBack {
        excluded_trial_id: u64,
        reason: &'static str,
    },
}

/// Verified cold-journal boot plan computed before reading either 128 KiB slot
/// partition so the BSP heap holds at most one slot buffer at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotPlan {
    Committed {
        slot: u8,
        generation: u64,
        anti_rollback_floor: u64,
        committed_digest: [u8; 32],
    },
    Trial {
        candidate_slot: u8,
        candidate_digest: [u8; 32],
        candidate_rollback: u64,
        previous_slot: u8,
        previous_digest: [u8; 32],
        trial_id: u64,
        anti_rollback_floor: u64,
        remaining_after_debit: u8,
        debit_write: JournalUpdate,
        rollback_write: JournalUpdate,
    },
    ExhaustedRollback {
        previous_slot: u8,
        previous_digest: [u8; 32],
        excluded_trial_id: u64,
        anti_rollback_floor: u64,
        rollback_write: JournalUpdate,
    },
}

/// Summary of the raw slot the loader verified (and any journal transition
/// persisted before entering Nucleus / sealed init).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedSlotSummary {
    pub slot: u8,
    pub generation: u64,
    pub mode: BootMode,
    pub ab_mode: bool,
}

/// Authenticated `FOSJRNL1` health-credit or commit transition derived from an
/// active trial boot's persisted debit sector (`UCR-20`, `STA.08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialCredit {
    pub slot: u8,
    pub generation: u64,
    pub committed: bool,
    pub healthy_credits: u8,
    pub required_boots: u8,
    pub update: JournalUpdate,
}

/// Read-only validation inputs from the QEMU variable store. These fixtures
/// can check a freshly built disk but cannot confer execution authority.
pub const QEMU_SELECTOR_BYTES: usize = 136;
/// A selector that names a release key with the dev root's certificate:
/// the fixture form, then the key and the root's Ed25519 signature.
pub const QEMU_DEV_SELECTOR_BYTES: usize = QEMU_SELECTOR_BYTES + 32 + 64;
/// A/B cold-journal selector (`FOSRAW03`): magic (8), generation (8),
/// min_floor (8), sector_digest (32), committed_envelope (32),
/// candidate_envelope (32), layout (32), partition_map (32).
pub const QEMU_AB_SELECTOR_BYTES: usize = 8 + 8 + 8 + 32 * 5;
/// `FOSRAW03` plus dev-root-certified release key (32) and signature (64).
pub const QEMU_AB_DEV_SELECTOR_BYTES: usize = QEMU_AB_SELECTOR_BYTES + 32 + 64;
/// Largest selector `FosRel01` may hold.
pub const QEMU_MAX_SELECTOR_BYTES: usize = QEMU_AB_DEV_SELECTOR_BYTES;

/// The owner's local QEMU dev root (channel `qemu-dev`, §22.9, DEC-66): the
/// public half of the Ed25519 key held outside the repository at
/// `~/.config/frankenos/qemu-dev-root.pem` (created 2026-12-17). Only a
/// release key it certifies lets a QEMU image run its sealed init.
pub const QEMU_DEV_ROOT: Option<[u8; 32]> = Some([
    0x18, 0x66, 0x85, 0xe6, 0x59, 0xc7, 0x24, 0xf2, 0x93, 0x24, 0x3f, 0xbc, 0x86, 0x93, 0x76, 0x45,
    0x61, 0xcd, 0x32, 0xa6, 0x98, 0x80, 0xb1, 0xcc, 0x3e, 0x3b, 0x71, 0x2b, 0xfc, 0xbb, 0x1e, 0x22,
]);

/// Domain of the dev root's statement that a release key may sign QEMU
/// images for one architecture.
pub const DEV_CERT_DOMAIN: &[u8; 24] = b"FOS-QEMU-DEV-RELEASE-V1\0";
pub const DEV_CERT_BYTES: usize = DEV_CERT_DOMAIN.len() + 2 + 32;

/// What a verified selection permits (`fos-n2tl3`, `fos-bx7y4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// The public fixtures: check the disk, run nothing from its bootfs.
    Validate,
    /// A release key the dev root certified for this architecture: Nucleus
    /// may run the sealed `/sbin/init`.
    Execute,
}

/// The bytes the dev root signs: the domain, the ISA (1 x86_64, 2 aarch64)
/// and the release key.
pub fn dev_certificate_message(arch: Architecture, release_key: &[u8; 32]) -> [u8; DEV_CERT_BYTES] {
    let mut message = [0; DEV_CERT_BYTES];
    let isa: u16 = match arch {
        Architecture::X86_64 => 1,
        Architecture::Aarch64 => 2,
    };
    message[..24].copy_from_slice(DEV_CERT_DOMAIN);
    message[24..26].copy_from_slice(&isa.to_le_bytes());
    message[26..].copy_from_slice(release_key);
    message
}

pub struct QemuSelection {
    pub(crate) committed: CommittedSelection,
    pub(crate) partition_map: [u8; 32],
    candidate_envelope: Option<[u8; 32]>,
    ab_mode: bool,
    authority: Authority,
}

// Public REL.01 disposable-image fixtures, pinned independently of the disk.
const QEMU_RELEASE: [u8; 32] = [
    0x2f, 0xce, 0x1a, 0x16, 0x69, 0x4e, 0x31, 0xb7, 0x5e, 0x9e, 0xd1, 0x43, 0x96, 0xd2, 0x6c, 0x5d,
    0x40, 0x45, 0xab, 0x5c, 0xf8, 0x84, 0xbd, 0xf9, 0xc4, 0xc5, 0xde, 0x9b, 0x97, 0x80, 0xee, 0x9f,
];
const QEMU_JOURNAL: [u8; 32] = [
    0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x80,
    0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
];

fn verify_dev_grant(
    grant: &[u8],
    arch: Architecture,
    root: Option<[u8; 32]>,
) -> Result<[u8; 32], &'static str> {
    let Some((release_key, signature)) = grant.split_first_chunk::<32>() else {
        return Err("reason=raw_selector");
    };
    let signature = <&[u8; 64]>::try_from(signature).map_err(|_| "reason=raw_selector")?;
    let fixture = |key: &[u8; 32]| *key == QEMU_RELEASE || *key == PROBE_KEY;
    let Some(root) = root.filter(|root| !fixture(root)) else {
        return Err("reason=raw_authority");
    };
    if fixture(release_key)
        || ed25519::verify(
            &root,
            &dev_certificate_message(arch, release_key),
            signature,
        )
        .is_err()
    {
        return Err("reason=raw_authority");
    }
    Ok(*release_key)
}

impl QemuSelection {
    /// Parse the selector under the dev root built into this loader.
    pub fn parse(raw: &[u8], arch: Architecture) -> Result<Self, &'static str> {
        Self::parse_with_root(raw, arch, QEMU_DEV_ROOT)
    }

    /// `FOSRAW01` names the public fixture release key and grants
    /// [`Authority::Validate`]. `FOSRAW02` names another release key and
    /// grants [`Authority::Execute`] only with `root`'s certificate for this
    /// architecture. `FOSRAW03` generalizes both to arbitrary A/B committed,
    /// trial, and rollback generations. Without a root, or for a fixture key
    /// or root, Execute is refused (`reason=raw_authority`), never downgraded.
    pub fn parse_with_root(
        raw: &[u8],
        arch: Architecture,
        root: Option<[u8; 32]>,
    ) -> Result<Self, &'static str> {
        if let Some(rest) = raw.strip_prefix(b"FOSRAW03") {
            let fixed = QEMU_AB_SELECTOR_BYTES - 8;
            let (body, release_key, authority) = if rest.len() == fixed {
                (rest, QEMU_RELEASE, Authority::Validate)
            } else if rest.len() == fixed + 96 {
                let (body, grant) = rest.split_at(fixed);
                let key = verify_dev_grant(grant, arch, root)?;
                (body, key, Authority::Execute)
            } else {
                return Err("reason=raw_selector");
            };
            let generation = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let min_floor = u64::from_le_bytes(body[8..16].try_into().unwrap());
            if generation == 0 || min_floor == 0 {
                return Err("reason=raw_selector");
            }
            let ([sector, committed_env, candidate_env, layout, map], []) =
                body[16..].as_chunks::<32>()
            else {
                return Err("reason=raw_selector");
            };
            let candidate_envelope = (*candidate_env != [0u8; 32]).then_some(*candidate_env);
            return Ok(Self {
                committed: CommittedSelection {
                    generation,
                    sector_digest: *sector,
                    min_floor,
                    floor_pending: false,
                    arch,
                    layout: *layout,
                    envelope_digest: *committed_env,
                    release_key,
                },
                partition_map: *map,
                candidate_envelope,
                ab_mode: true,
                authority,
            });
        }
        let (body, release_key, authority) = if let Some(body) = raw.strip_prefix(b"FOSRAW01") {
            (body, QEMU_RELEASE, Authority::Validate)
        } else if let Some(rest) = raw.strip_prefix(b"FOSRAW02") {
            let Some((body, grant)) = rest.split_at_checked(128) else {
                return Err("reason=raw_selector");
            };
            let key = verify_dev_grant(grant, arch, root)?;
            (body, key, Authority::Execute)
        } else {
            return Err("reason=raw_selector");
        };
        let ([sector, envelope, layout, map], []) = body.as_chunks::<32>() else {
            return Err("reason=raw_selector");
        };
        Ok(Self {
            committed: CommittedSelection {
                generation: 1,
                sector_digest: *sector,
                min_floor: 1,
                floor_pending: false,
                arch,
                layout: *layout,
                envelope_digest: *envelope,
                release_key,
            },
            partition_map: *map,
            candidate_envelope: None,
            ab_mode: false,
            authority,
        })
    }

    pub fn authority(&self) -> Authority {
        self.authority
    }

    pub fn arch(&self) -> Architecture {
        self.committed.arch
    }

    pub fn is_ab(&self) -> bool {
        self.ab_mode
    }

    pub fn has_candidate_envelope(&self) -> bool {
        self.candidate_envelope.is_some()
    }

    #[inline(never)]
    pub fn plan_ab(&self, journal: &[u8]) -> Result<SlotPlan, &'static str> {
        self.committed.plan_boot(journal, &QEMU_JOURNAL)
    }

    #[inline(never)]
    pub fn verify_ab_slot<'a>(
        &self,
        raw: &'a [u8],
        slot: u8,
        is_candidate: bool,
        expected_payload: &[u8; 32],
        min_rollback: u64,
    ) -> Result<CommittedSlot<'a>, &'static str> {
        if is_candidate {
            let expected_envelope = self.candidate_envelope.as_ref().ok_or("slot_selection")?;
            let verified = self.committed.verify_slot_bytes(
                raw,
                slot,
                expected_envelope,
                expected_payload,
                min_rollback,
            )?;
            // The Trial record freezes the exact counter. FOSRAW03 has no
            // conditional R3 decision or protected FloorPending publication.
            if verified.rollback_counter != min_rollback || verified.security_release {
                return Err("slot_selection");
            }
            return Ok(verified);
        }
        let verified = match self.committed.verify_slot_bytes(
            raw,
            slot,
            &self.committed.envelope_digest,
            expected_payload,
            min_rollback,
        ) {
            Ok(verified) => Ok(verified),
            Err("slot_selection") if self.ab_mode => {
                let candidate = self.candidate_envelope.as_ref().ok_or("slot_selection")?;
                self.committed.verify_slot_bytes(
                    raw,
                    slot,
                    candidate,
                    expected_payload,
                    min_rollback,
                )
            }
            Err(e) => Err(e),
        }?;
        if verified.security_release && verified.rollback_counter > min_rollback {
            return Err("slot_selection");
        }
        Ok(verified)
    }

    /// Build the authenticated `FOSJRNL1` healthy-boot credit (and final commit
    /// when `healthy_credits + 1 >= required_healthy_boots`) from the exact
    /// persisted debit of this boot. Recheck both records before overwriting
    /// the selected predecessor. Ordinary credit never advances the floor.
    #[inline(never)]
    pub fn credit_trial_boot(
        &self,
        journal: &[u8],
        launched_debit: [u8; 32],
    ) -> Result<TrialCredit, &'static str> {
        if !self.ab_mode || self.authority != Authority::Execute || !self.has_candidate_envelope() {
            return Err("not_trial");
        }
        let SlotPlan::Trial { debit_write, .. } = self.plan_ab(journal)? else {
            return Err("not_trial");
        };
        let sector = sector_at(journal, debit_write.segment_offset).ok_or("trial_debit")?;
        if !ct_eq(&launched_debit, &debit_write.sector_digest)
            || !ct_eq(sector, &debit_write.sector)
        {
            return Err("trial_debit");
        }
        let next_gen = debit_write
            .generation
            .checked_add(1)
            .ok_or("journal_generation")?;
        let candidate_slot = sector[26];
        let required_boots = sector[28];
        // plan_ab validates credits < threshold <= 3 before deriving the debit.
        let next_credits = sector[30] + 1;
        let mut next = *sector;
        write_u64(&mut next, 8, next_gen);
        next[31] = 0; // outstanding_boot = false
        next[30] = next_credits;
        let committed = if next_credits >= required_boots {
            next[24] = candidate_slot;
            next[25] = 0; // JournalState::Idle (Committed)
            next[28] = 0;
            next[29] = 0;
            next[30] = 0;
            next[32..64].copy_from_slice(&sector[72..104]);
            write_u64(&mut next, 64, 0); // trial_id = 0
            true
        } else {
            false
        };
        let update = sign_sector(next, &QEMU_JOURNAL);
        Ok(TrialCredit {
            slot: candidate_slot,
            generation: next_gen,
            committed,
            healthy_credits: next_credits,
            required_boots,
            update,
        })
    }

    #[inline(never)]
    pub(crate) fn verify_fresh<'a>(
        &self,
        journal: &[u8],
        slot_a: &'a [u8],
    ) -> Result<CommittedSlot<'a>, &'static str> {
        // An inactive slot is never a recovery source for this publication.
        let selected = self
            .committed
            .verify(journal, &QEMU_JOURNAL, [slot_a, &[]])?;
        if selected.slot != 1 || journal[..SEGMENT_BYTES] != [0; SEGMENT_BYTES] {
            return Err("slot_initial");
        }
        Ok(selected)
    }
}

fn packed_file(bytes: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let (length, rest) = bytes.split_first_chunk::<4>().ok_or("slot_payload")?;
    let len = u32::from_le_bytes(*length) as usize;
    if len == 0 {
        return Err("slot_payload");
    }
    rest.split_at_checked(len).ok_or("slot_payload")
}

impl CommittedSelection {
    /// Authenticate the externally selected `FOSJRNL1` sector and compute the
    /// boot/debit/rollback plan before touching either slot partition (`UCR-20`,
    /// `STA.08`, `FOS-INV-26`).
    #[inline(never)]
    pub fn plan_boot(
        &self,
        partition: &[u8],
        journal_key: &[u8; 32],
    ) -> Result<SlotPlan, &'static str> {
        if self.floor_pending {
            return Err("floor_pending");
        }
        let sector = recover(
            partition,
            journal_key,
            self.generation,
            self.sector_digest,
            self.min_floor,
        )?;
        let generation = read_u64(sector, 8);
        let anti_rollback_floor = read_u64(sector, 16);
        let committed_slot = sector[24];
        let state = sector[25];
        let mut committed_digest = [0u8; 32];
        committed_digest.copy_from_slice(&sector[32..64]);

        if state != 2 {
            return Ok(SlotPlan::Committed {
                slot: committed_slot,
                generation,
                anti_rollback_floor,
                committed_digest,
            });
        }

        let next_gen = generation
            .checked_add(1)
            .ok_or("reason=journal_generation")?;
        let candidate_slot = sector[26];
        let previous_slot = sector[27];
        let remaining_attempts = sector[29];
        let trial_id = read_u64(sector, 64);
        let mut candidate_digest = [0u8; 32];
        candidate_digest.copy_from_slice(&sector[72..104]);
        let candidate_rollback = read_u64(sector, 104);
        let mut previous_digest = [0u8; 32];
        previous_digest.copy_from_slice(&sector[112..144]);

        // Bit-for-bit match to `fos-image::journal::ColdUpdateJournal::debit_attempt_before_launch`
        // fallback record: Idle on `previous_slot`, failed trial excluded.
        let mut rollback = *sector;
        write_u64(&mut rollback, 8, next_gen);
        rollback[24] = previous_slot;
        rollback[25] = 0;
        rollback[28] = 0;
        rollback[29] = 0;
        rollback[30] = 0;
        rollback[31] = 0;
        rollback[32..64].copy_from_slice(&previous_digest);
        write_u64(&mut rollback, 64, 0);
        write_u64(&mut rollback, 144, trial_id);
        rollback[152..184].copy_from_slice(&candidate_digest);
        let rollback_write = sign_sector(rollback, journal_key);

        if remaining_attempts == 0 {
            return Ok(SlotPlan::ExhaustedRollback {
                previous_slot,
                previous_digest,
                excluded_trial_id: trial_id,
                anti_rollback_floor,
                rollback_write,
            });
        }

        let mut debit = *sector;
        write_u64(&mut debit, 8, next_gen);
        debit[29] = remaining_attempts - 1;
        debit[31] = 1;
        let debit_write = sign_sector(debit, journal_key);

        Ok(SlotPlan::Trial {
            candidate_slot,
            candidate_digest,
            candidate_rollback,
            previous_slot,
            previous_digest,
            trial_id,
            anti_rollback_floor,
            remaining_after_debit: remaining_attempts - 1,
            debit_write,
            rollback_write,
        })
    }

    /// Authenticate one REL.01 slot partition against an expected signed
    /// envelope, payload digest, layout identity, and anti-rollback floor.
    #[inline(never)]
    pub fn verify_slot_bytes<'a>(
        &self,
        raw: &'a [u8],
        slot: u8,
        expected_envelope: &[u8; 32],
        expected_payload: &[u8; 32],
        min_rollback: u64,
    ) -> Result<CommittedSlot<'a>, &'static str> {
        if !matches!(slot, 1 | 2) {
            return Err("slot_number");
        }
        let header = raw.first_chunk::<512>().ok_or("slot_header")?;
        let isa = match self.arch {
            Architecture::X86_64 => 1u16,
            Architecture::Aarch64 => 2u16,
        };
        if &header[..16] != b"FOS-SLOT-ENV-V1\0"
            || header[16..18] != isa.to_le_bytes()
            || header[18] > 1
            || header[19] != 1
            || header[20..24] != [0; 4]
            || header[296..304] != [0; 8]
        {
            return Err("slot_header");
        }
        if self.release_key == PROBE_KEY || header[264..296] != self.release_key {
            return Err("slot_signer");
        }
        let signature = header[304..368].try_into().map_err(|_| "slot_signature")?;
        ed25519::verify(&self.release_key, &header[..304], signature)
            .map_err(|_| "slot_signature")?;
        if !ct_eq(&sha256(&header[..368]), expected_envelope)
            || header[72..104] != self.layout
            || !ct_eq(&header[104..136], expected_payload)
            || read_u64(header, 32) < min_rollback
        {
            return Err("slot_selection");
        }
        let extent = |at| {
            let offset = usize::try_from(read_u64(header, at)).map_err(|_| "slot_bounds")?;
            let length = usize::try_from(read_u64(header, at + 8)).map_err(|_| "slot_bounds")?;
            let end = offset.checked_add(length).ok_or("slot_bounds")?;
            if offset < header.len() || length == 0 || end > raw.len() {
                return Err("slot_bounds");
            }
            Ok(offset..end)
        };
        let payload = extent(40)?;
        let sidecar = extent(56)?;
        if payload.start < sidecar.end && sidecar.start < payload.end {
            return Err("slot_bounds");
        }
        let payload = &raw[payload];
        let sidecar = &raw[sidecar];
        if !ct_eq(&sha256(payload), expected_payload) || !ct_eq(&sha256(sidecar), &header[136..168])
        {
            return Err("slot_digest");
        }
        if sidecar.len() < 220
            || !sidecar.starts_with(b"FOSSIDE2\x02\0\0\0")
            || sidecar.get(12..15) != Some(&header[16..19])
            || sidecar.get(15) != Some(&0)
            || sidecar.get(16..24) != Some(&header[32..40])
            || sidecar.windows(32).any(|w| ct_eq(w, expected_envelope))
            || !ct_eq(&sidecar[88..120], &header[168..200])
            || !ct_eq(&sidecar[120..152], &header[200..232])
            || !ct_eq(&sidecar[152..184], &header[232..264])
        {
            return Err("slot_sidecar");
        }
        let vlen = u16::from_le_bytes([sidecar[216], sidecar[217]]) as usize;
        let v_end = 218usize.checked_add(vlen).ok_or("slot_sidecar")?;
        if v_end.checked_add(2).is_none_or(|e| e > sidecar.len())
            || core::str::from_utf8(&sidecar[218..v_end]).is_err()
        {
            return Err("slot_sidecar");
        }
        let blen = u16::from_le_bytes([sidecar[v_end], sidecar[v_end + 1]]) as usize;
        let b_start = v_end + 2;
        let b_end = b_start.checked_add(blen).ok_or("slot_sidecar")?;
        if b_end != sidecar.len() || core::str::from_utf8(&sidecar[b_start..b_end]).is_err() {
            return Err("slot_sidecar");
        }
        let (kernel, rest) = packed_file(payload)?;
        let (bootfs, tail) = packed_file(rest)?;
        if !tail.is_empty() || !ct_eq(&sha256(bootfs), &header[168..200]) {
            return Err("slot_payload");
        }
        let kernel_sha = sha256(kernel);
        if !ct_eq(&kernel_sha, &sidecar[56..88]) {
            return Err("slot_sidecar");
        }
        let mut expected_dag = Sha256::new();
        expected_dag.update(b"FOS-BUILD-WITNESS-DAG-V1\0");
        expected_dag.update(&kernel_sha);
        expected_dag.update(&header[168..200]);
        expected_dag.update(&header[200..232]);
        expected_dag.update(&header[232..264]);
        if !ct_eq(&expected_dag.finalize(), &sidecar[24..56]) {
            return Err("slot_sidecar");
        }
        KernelImage::parse(kernel, self.arch)?;
        Ok(CommittedSlot {
            slot,
            rollback_counter: read_u64(header, 32),
            security_release: header[18] == 1,
            kernel,
            bootfs,
            sidecar,
        })
    }

    /// Check REL.01 slot bytes against a previously admitted signed envelope
    /// and the selected Idle publication. The caller supplies GPT-validated
    /// partitions in A, B order. Never try the other slot on failure.
    pub fn verify<'a>(
        &self,
        partition: &[u8],
        journal_key: &[u8; 32],
        slots: [&'a [u8]; 2],
    ) -> Result<CommittedSlot<'a>, &'static str> {
        if self.floor_pending {
            return Err("floor_pending");
        }
        let sector = recover(
            partition,
            journal_key,
            self.generation,
            self.sector_digest,
            self.min_floor,
        )?;
        if sector[25] != 0 {
            return Err("journal_not_idle");
        }
        let slot = sector[24];
        let raw = match slot {
            1 => slots[0],
            2 => slots[1],
            _ => return Err("slot_number"),
        };
        let mut expected_payload = [0u8; 32];
        expected_payload.copy_from_slice(&sector[32..64]);
        let sector_floor = read_u64(sector, 16);
        let verified = self.verify_slot_bytes(
            raw,
            slot,
            &self.envelope_digest,
            &expected_payload,
            sector_floor,
        )?;
        if verified.security_release && verified.rollback_counter > sector_floor {
            return Err("slot_selection");
        }
        Ok(verified)
    }
}
