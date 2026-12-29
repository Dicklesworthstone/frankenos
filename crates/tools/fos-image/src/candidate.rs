//! Deterministic guest image assembly, detached Ed25519-signed slot sidecars
//! (`§21.3`, `§21.5`, `§32.9`), Witness genesis anchoring, and fail-closed
//! candidate verification (`REL.01`: `fos-p3h`, `fos-01nn`, `fos-m521`).

use fos_kernel_crypto::ed25519;
use fos_kernel_crypto::sha256::{Sha256, ct_eq, sha256};

use crate::bootfs::{
    BootfsEntry, INIT_PATH, InitArtifact, MAX_INIT_BYTES, PROGRAM_PATH, ProgramPin,
    SERVICE_MANIFEST_PATH, SERVICE_PATH, SlotLimits, decode_bootfs, default_bootfs_entries,
    encode_bootfs, init_manifest, metadata_root, service_entries, service_manifest,
};
use crate::ed25519_sign::{G0_FIXTURE_TEST_PUBLIC_KEY, public_key_from_seed, sign};
use crate::gpt::{
    DEFAULT_IMAGE_SECTORS, LayoutError, MAX_RELEASE_EFI_BYTES, QEMU_IMAGE_SECTORS, SECTOR_SIZE,
    ValidatedGpt, default_partition_specs, format_minimal_esp, format_release_esp, qemu_loader,
    qemu_partition_specs, read_release_esp_loader, validate_gpt_image, write_gpt_tables,
};
use crate::journal::{
    ColdUpdateJournal, JOURNAL_SEGMENT_BYTES, JournalError, JournalState, SlotId,
};
use crate::update::{FormatTable, SignedSlotManifest, SlotStatus, UpdateEngine, UpdateError};

pub const ENVELOPE_MAGIC: [u8; 16] = *b"FOS-SLOT-ENV-V1\0";
pub const ENVELOPE_BODY_BYTES: usize = 304;
pub const ENVELOPE_TOTAL_BYTES: usize = 368; // 304 body + 64 Ed25519 signature
pub const ENVELOPE_RESERVED_BYTES: usize = 512;
pub const DEFAULT_PAYLOAD_OFFSET: u64 = 4096;
pub const DEFAULT_SIDECAR_OFFSET: u64 = 65536;
/// How much of a slot the guest reads.
pub const GUEST_SLOT_BYTES: usize = 128 * 1024;
pub const SIDECAR_MAGIC: [u8; 8] = *b"FOSSIDE2";
pub const SIDECAR_VERSION: u32 = 2;
pub const WITNESS_GENESIS_MAGIC: [u8; 8] = *b"FOSWITG1";
pub const WITNESS_GENESIS_BYTES: usize = 160;
pub const SIGNER_ROLE_CHANNEL_RELEASE: u8 = 1;
/// Public REL.01 validation channel seed; strictly refused by release mode.
pub const DEFAULT_CHANNEL_SEED: [u8; 32] = [
    0x46, 0x4f, 0x53, 0x2d, 0x52, 0x45, 0x4c, 0x30, 0x31, 0x2d, 0x43, 0x48, 0x41, 0x4e, 0x4e, 0x45,
    0x4c, 0x2d, 0x53, 0x45, 0x45, 0x44, 0x2d, 0x56, 0x31, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Arch {
    X86_64 = 1,
    Aarch64 = 2,
}

impl Arch {
    pub fn from_u16(v: u16) -> Result<Self, VerifyError> {
        match v {
            1 => Ok(Self::X86_64),
            2 => Ok(Self::Aarch64),
            other => Err(VerifyError::UnknownArch(other)),
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "x86_64" | "amd64" => Some(Self::X86_64),
            "aarch64" | "arm64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    pub fn elf_machine(self) -> u16 {
        match self {
            Self::X86_64 => 62,   // EM_X86_64
            Self::Aarch64 => 183, // EM_AARCH64
        }
    }

    pub fn pe_machine(self) -> u16 {
        match self {
            Self::X86_64 => 0x8664,
            Self::Aarch64 => 0xaa64,
        }
    }

    pub fn uefi_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-uefi",
            Self::Aarch64 => "aarch64-unknown-uefi",
        }
    }

    pub fn efi_boot_filename_83(self) -> &'static [u8; 11] {
        match self {
            Self::X86_64 => b"BOOTX64 EFI",
            Self::Aarch64 => b"BOOTAA64EFI",
        }
    }

    pub fn efi_boot_path(self) -> &'static str {
        match self {
            Self::X86_64 => "EFI/BOOT/BOOTX64.EFI",
            Self::Aarch64 => "EFI/BOOT/BOOTAA64.EFI",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageBuildSpec {
    pub arch: Arch,
    pub init_elf: Option<Vec<u8>>,
    /// The console service that `init_elf` is a client of. Never without it.
    pub service_elf: Option<Vec<u8>>,
    /// The program the slot runs from the data volume. Never with `init_elf`.
    pub program: Option<ProgramPin>,
    /// What the slot lets its programs do.
    pub limits: SlotLimits,
    pub version: String,
    pub build_id: String,
    pub slot_generation: u64,
    pub rollback_counter: u64,
    pub security_release: bool,
    pub constellation_lock_sha256: [u8; 32],
    pub format_table_sha256: [u8; 32],
    pub signing_seed: [u8; 32],
    pub journal_key: [u8; 32],
    pub disk_guid: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltImage {
    pub arch: Arch,
    pub image_bytes: Vec<u8>,
    pub bootfs_root_blake3: [u8; 32],
    pub layout_identity: [u8; 32],
    pub payload_sha256: [u8; 32],
    pub sidecar_sha256: [u8; 32],
    pub envelope_sha256: [u8; 32],
    pub image_sha256: [u8; 32],
    pub public_key: [u8; 32],
    /// SHA-256 of the unexecuted slot-framing placeholder ELF packed in `SLOT-A`.
    pub slot_elf_sha256: [u8; 32],
    /// SHA-256 of the real UEFI PE32+ EFI kernel written to `ESP-A` and `ESP-B` in release mode.
    pub release_efi_sha256: Option<[u8; 32]>,
    pub esp_a_sha256: Option<[u8; 32]>,
    pub esp_b_sha256: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetachedSidecar {
    pub arch: Arch,
    pub security_release: bool,
    pub rollback_counter: u64,
    pub build_witness_dag_root: [u8; 32],
    pub kernel_sha256: [u8; 32],
    pub bootfs_sha256: [u8; 32],
    pub bootfs_root_blake3: [u8; 32],
    pub constellation_lock_sha256: [u8; 32],
    pub format_table_sha256: [u8; 32],
    pub version: String,
    pub build_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCandidate {
    pub arch: Arch,
    pub layout_identity: [u8; 32],
    pub slot_generation: u64,
    pub rollback_counter: u64,
    pub security_release: bool,
    pub payload_offset: u64,
    pub payload_len: u64,
    pub payload_sha256: [u8; 32],
    pub sidecar_offset: u64,
    pub sidecar_len: u64,
    pub sidecar_sha256: [u8; 32],
    pub envelope_sha256: [u8; 32],
    pub constellation_lock_sha256: [u8; 32],
    pub signer_public_key: [u8; 32],
    pub bootfs_entry_count: usize,
    pub init: Option<InitArtifact>,
    pub service: Option<InitArtifact>,
    pub program: Option<ProgramPin>,
    pub qemu_esp_sha256: Option<[u8; 32]>,
    pub release_efi_sha256: Option<[u8; 32]>,
    pub sidecar: DetachedSidecar,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    Layout(LayoutError),
    FixtureTestKeyRejected,
    UntrustedSignerKey,
    BadEnvelopeMagic,
    BadSignerRole(u8),
    UnknownArch(u16),
    SignatureInvalid(String),
    LayoutIdentityMismatch {
        expected: [u8; 32],
        observed: [u8; 32],
    },
    EnvelopeLayoutMismatch {
        envelope: [u8; 32],
        gpt: [u8; 32],
    },
    ArchMismatch {
        expected: Arch,
        observed: Arch,
    },
    ElfInvalid(String),
    ElfArchMismatch {
        expected: Arch,
        observed_machine: u16,
    },
    RollbackBelowFloor {
        candidate: u64,
        min_floor: u64,
    },
    InvalidSlotBounds(&'static str),
    OverlappingPayloadAndSidecar,
    PayloadDigestMismatch,
    SidecarDigestMismatch,
    SelfReferentialSidecar,
    BadSidecar(String),
    BadPayloadStructure(String),
    BadBootfs(String),
    InitMismatch,
    ProgramMismatch,
    EspMismatch,
    BootfsDigestMismatch,
    SidecarFieldMismatch(&'static str),
    WitnessGenesisInvalid(&'static str),
    InitialJournal(JournalError),
    InstalledJournal(JournalError),
    InstalledUpdate(UpdateError),
    InstalledSelectionMismatch,
    NonIdleJournal,
    BuildError(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Layout(e) => write!(f, "layout error: {e}"),
            Self::FixtureTestKeyRejected => {
                write!(
                    f,
                    "G0 fixture test key is rejected for candidate authorization"
                )
            }
            Self::UntrustedSignerKey => write!(f, "envelope signer public key is not trusted"),
            Self::BadEnvelopeMagic => write!(f, "invalid slot envelope magic"),
            Self::BadSignerRole(r) => write!(f, "invalid signer role {r}"),
            Self::UnknownArch(a) => write!(f, "unknown architecture id {a}"),
            Self::SignatureInvalid(e) => write!(f, "Ed25519 signature invalid: {e}"),
            Self::LayoutIdentityMismatch { .. } => {
                write!(
                    f,
                    "candidate layout_identity does not match expected layout identity"
                )
            }
            Self::EnvelopeLayoutMismatch { .. } => {
                write!(
                    f,
                    "signed envelope layout_identity does not match disk GPT layout_identity"
                )
            }
            Self::ArchMismatch { expected, observed } => write!(
                f,
                "architecture mismatch: expected {}, envelope has {}",
                expected.as_str(),
                observed.as_str()
            ),
            Self::ElfInvalid(msg) => write!(f, "invalid ELF64 payload: {msg}"),
            Self::ElfArchMismatch {
                expected,
                observed_machine,
            } => write!(
                f,
                "ELF64 payload e_machine={observed_machine} does not match expected {} ({})",
                expected.as_str(),
                expected.elf_machine()
            ),
            Self::RollbackBelowFloor {
                candidate,
                min_floor,
            } => write!(f, "candidate rollback {candidate} below floor {min_floor}"),
            Self::InvalidSlotBounds(msg) => write!(f, "invalid slot bounds: {msg}"),
            Self::OverlappingPayloadAndSidecar => {
                write!(f, "slot payload and detached sidecar extents overlap")
            }
            Self::PayloadDigestMismatch => write!(f, "slot payload SHA-256 mismatch"),
            Self::SidecarDigestMismatch => write!(f, "detached sidecar SHA-256 mismatch"),
            Self::SelfReferentialSidecar => {
                write!(
                    f,
                    "detached sidecar illegally contains its enclosing envelope digest"
                )
            }
            Self::BadSidecar(msg) => write!(f, "invalid detached sidecar: {msg}"),
            Self::BadPayloadStructure(msg) => write!(f, "invalid slot payload structure: {msg}"),
            Self::BadBootfs(msg) => write!(f, "invalid bootfs archive: {msg}"),
            Self::ProgramMismatch => {
                write!(
                    f,
                    "sealed program pin is malformed or shares the slot with an init"
                )
            }
            Self::InitMismatch => {
                write!(f, "sealed /sbin/init does not match the expected artifact")
            }
            Self::EspMismatch => write!(f, "QEMU ESP layout, loader or digest mismatch"),
            Self::BootfsDigestMismatch => write!(f, "bootfs SHA-256 mismatch"),
            Self::SidecarFieldMismatch(field) => {
                write!(f, "detached sidecar field mismatch: {field}")
            }
            Self::WitnessGenesisInvalid(reason) => {
                write!(f, "Witness partition genesis check failed: {reason}")
            }
            Self::InitialJournal(error) => write!(f, "initial cold journal check failed: {error}"),
            Self::InstalledJournal(error) => write!(f, "installed journal check failed: {error}"),
            Self::InstalledUpdate(error) => write!(f, "installed update refused: {error}"),
            Self::InstalledSelectionMismatch => write!(f, "slot differs from admitted release"),
            Self::NonIdleJournal => write!(f, "committed verification requires an idle journal"),
            Self::BuildError(msg) => write!(f, "image build error: {msg}"),
        }
    }
}

/// Build the unexecuted slot-framing placeholder ELF64 (`ET_DYN`) required by
/// the current slot parser (`cold.rs`). `fos-boot` never stages or starts this
/// payload; in release mode the real kernel is `fos-boot.efi` on the ESP, and
/// this placeholder is strictly for unit tests and slot framing.
pub fn build_unexecuted_slot_placeholder_elf64(arch: Arch, version: &str) -> Vec<u8> {
    let mut code = Vec::new();
    match arch {
        Arch::X86_64 => {
            // `xor eax, eax; ret`
            code.extend_from_slice(&[0x31, 0xc0, 0xc3, 0x90]);
        }
        Arch::Aarch64 => {
            // `mov x0, #0; ret` (little-endian AArch64 instructions)
            code.extend_from_slice(&[0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]);
        }
    }
    code.extend_from_slice(b"FRANKENOS-KERNEL-");
    code.extend_from_slice(arch.as_str().as_bytes());
    code.push(b'-');
    code.extend_from_slice(version.as_bytes());

    let code_off = 128u64;
    let load_len = code_off + code.len() as u64;
    let mut elf = vec![0u8; code_off as usize];

    // ELF64 Header (64 bytes).
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&arch.elf_machine().to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&code_off.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program Header 0: PT_LOAD (56 bytes at offset 64..120).
    let ph = 64usize;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    // Map from file offset zero at relative address zero, including the
    // headers. The entry points past both headers into the RX file bytes.
    elf[ph + 32..ph + 40].copy_from_slice(&load_len.to_le_bytes());
    elf[ph + 40..ph + 48].copy_from_slice(&load_len.to_le_bytes());
    elf[ph + 48..ph + 56].copy_from_slice(&4096u64.to_le_bytes());

    elf.extend_from_slice(&code);
    elf
}

/// Detect the synthetic slot placeholder ELF64 so release mode never accepts it
/// as `--efi`, `--init`, or `--service`.
pub fn is_slot_placeholder_elf(bytes: &[u8]) -> bool {
    const MARKER: &[u8] = b"FRANKENOS-KERNEL-";
    if bytes.len() < 128 + 4 + MARKER.len() || &bytes[0..4] != b"\x7fELF" {
        return false;
    }
    let prefix = &bytes[128..bytes.len().min(256)];
    prefix.windows(MARKER.len()).any(|w| w == MARKER)
}

#[derive(Clone, Copy)]
enum ElfRole {
    Kernel,
    Init,
}

/// Strictly validate an ELF64 kernel payload and verify its `e_machine` matches `expected`.
pub fn validate_elf64_for_arch(bytes: &[u8], expected: Arch) -> Result<(), VerifyError> {
    validate_static_pie(bytes, expected, ElfRole::Kernel)
}

/// Strictly validate a static-PIE userspace init or service ELF64 for `expected`.
pub fn validate_init_elf_for_arch(bytes: &[u8], expected: Arch) -> Result<(), VerifyError> {
    validate_static_pie(bytes, expected, ElfRole::Init)
}

fn validate_static_pie(bytes: &[u8], expected: Arch, role: ElfRole) -> Result<(), VerifyError> {
    // Keep the offline verifier inside the 512 MiB Frame bootstrap window.
    const WINDOW: u64 = 512 << 20;
    if matches!(role, ElfRole::Init) && bytes.len() > MAX_INIT_BYTES {
        return Err(VerifyError::ElfInvalid("init exceeds slot capacity".into()));
    }
    if bytes.len() < 64 || bytes.len() as u64 > WINDOW {
        return Err(VerifyError::ElfInvalid("invalid ELF64 file length".into()));
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err(VerifyError::ElfInvalid("bad ELF magic".into()));
    }
    if bytes[4..7] != [2, 1, 1]
        || bytes[7..16] != [0; 9]
        || bytes[20..24] != 1u32.to_le_bytes()
        || bytes[48..52] != [0; 4]
        || bytes[52..54] != 64u16.to_le_bytes()
    {
        return Err(VerifyError::ElfInvalid(
            "expected 64-bit little-endian ELF v1".into(),
        ));
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    if e_type != 3 {
        return Err(VerifyError::ElfInvalid(format!(
            "unsupported e_type {e_type}"
        )));
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != expected.elf_machine() {
        return Err(VerifyError::ElfArchMismatch {
            expected,
            observed_machine: e_machine,
        });
    }
    let phoff = usize::try_from(u64::from_le_bytes(
        bytes[32..40].try_into().unwrap_or([0; 8]),
    ))
    .map_err(|_| VerifyError::ElfInvalid("phoff overflow".into()))?;
    let phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    let phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    let max_phdrs = match role {
        ElfRole::Kernel => 64,
        ElfRole::Init => 32,
    };
    if phentsize != 56
        || !(1..=max_phdrs).contains(&phnum)
        || phoff < 64
        || !phoff.is_multiple_of(8)
    {
        return Err(VerifyError::ElfInvalid("invalid ELF program table".into()));
    }
    let ph_span = phentsize
        .checked_mul(phnum)
        .ok_or_else(|| VerifyError::ElfInvalid("phoff overflow".into()))?;
    let ph_end = phoff
        .checked_add(ph_span)
        .ok_or_else(|| VerifyError::ElfInvalid("phoff overflow".into()))?;
    if ph_end > bytes.len() {
        return Err(VerifyError::ElfInvalid(
            "program headers out of bounds".into(),
        ));
    }
    let entry = u64::from_le_bytes(bytes[24..32].try_into().unwrap_or([0; 8]));
    let width = match expected {
        Arch::X86_64 => 1,
        Arch::Aarch64 => 4,
    };
    let mut executable_entry = false;
    let mut span = 0;
    let mut has_phdr = false;
    let mut has_stack = false;
    for idx in 0..phnum {
        let off = phoff + idx * phentsize;
        let p_type =
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        if p_type == 0 {
            continue;
        }
        let p_flags = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        let p_offset = usize::try_from(u64::from_le_bytes(
            bytes[off + 8..off + 16].try_into().unwrap_or([0; 8]),
        ))
        .map_err(|_| VerifyError::ElfInvalid("PT_LOAD offset overflow".into()))?;
        let p_vaddr = u64::from_le_bytes(bytes[off + 16..off + 24].try_into().unwrap_or([0; 8]));
        let p_filesz = usize::try_from(u64::from_le_bytes(
            bytes[off + 32..off + 40].try_into().unwrap_or([0; 8]),
        ))
        .map_err(|_| VerifyError::ElfInvalid("PT_LOAD filesz overflow".into()))?;
        let p_memsz = u64::from_le_bytes(bytes[off + 40..off + 48].try_into().unwrap_or([0; 8]));
        let align = u64::from_le_bytes(bytes[off + 48..off + 56].try_into().unwrap_or([0; 8]));
        match p_type {
            1 if matches!(p_flags, 4..=6) => {} // PT_LOAD, only R, RX or RW.
            6 if !has_phdr
                && span == 0
                && p_flags == 4
                && p_offset == phoff
                && p_vaddr == phoff as u64
                && p_filesz == ph_span
                && p_memsz == ph_span as u64 =>
            {
                has_phdr = true;
                continue;
            }
            0x6474_e551 if !has_stack && matches!(p_flags, 4 | 6) && p_filesz == 0 => {
                has_stack = true;
                continue;
            }
            _ => {
                return Err(VerifyError::ElfInvalid(
                    "unsupported ELF segment or permissions".into(),
                ));
            }
        }
        // Nucleus publishes AT_PHDR on the initial user stack. Require
        // the actual table in the first mapping even without PT_PHDR.
        let needs_headers = has_phdr || matches!(role, ElfRole::Init);
        if (span == 0 && (p_vaddr != 0 || (needs_headers && (p_offset != 0 || p_filesz < ph_end))))
            || !(4096..=WINDOW).contains(&align)
            || !align.is_power_of_two()
            || p_vaddr % align != p_offset as u64 % align
        {
            return Err(VerifyError::ElfInvalid(
                "invalid PT_LOAD base or alignment".into(),
            ));
        }
        if p_vaddr < span
            || p_memsz == 0
            || (p_filesz as u64) > p_memsz
            || p_offset
                .checked_add(p_filesz)
                .is_none_or(|e| e > bytes.len())
        {
            return Err(VerifyError::ElfInvalid(
                "PT_LOAD extent out of bounds".into(),
            ));
        }
        span = p_vaddr
            .checked_add(p_memsz)
            .and_then(|end| end.checked_next_multiple_of(4096))
            .filter(|&end| end <= WINDOW)
            .ok_or_else(|| VerifyError::ElfInvalid("PT_LOAD exceeds bootstrap window".into()))?;
        if p_flags == 5
            && entry.is_multiple_of(width)
            && let Some(relative) = entry.checked_sub(p_vaddr)
            && relative
                .checked_add(width)
                .is_some_and(|end| end <= p_filesz as u64)
        {
            let source = p_offset + relative as usize;
            executable_entry |=
                source >= 64 && (source + width as usize <= phoff || source >= ph_end);
        }
    }
    if span == 0 {
        return Err(VerifyError::ElfInvalid("missing PT_LOAD segment".into()));
    }
    if !executable_entry {
        return Err(VerifyError::ElfInvalid(
            "entry outside executable code".into(),
        ));
    }
    Ok(())
}

fn verify_init(entries: &[BootfsEntry], arch: Arch) -> Result<Option<InitArtifact>, VerifyError> {
    let init = match entries.iter().find(|entry| entry.path == INIT_PATH) {
        Some(entry) => {
            if entry.mode != 0o555 {
                return Err(VerifyError::InitMismatch);
            }
            validate_static_pie(&entry.bytes, arch, ElfRole::Init)?;
            Some(
                InitArtifact::from_bytes(&entry.bytes)
                    .map_err(|e| VerifyError::BadBootfs(e.to_string()))?,
            )
        }
        None => None,
    };
    // decode_bootfs has already rejected duplicate paths. Compare the
    // entire descriptor, including the no-executable case and file mode.
    if !entries.contains(&init_manifest(arch.as_str(), init)) {
        return Err(VerifyError::InitMismatch);
    }
    Ok(init)
}

/// A sealed service sits beside the init that is its client, and has a
/// descriptor. An archive holds the executable and the descriptor, or neither.
fn verify_service(
    entries: &[BootfsEntry],
    arch: Arch,
    init: Option<InitArtifact>,
) -> Result<Option<InitArtifact>, VerifyError> {
    let find = |path| entries.iter().find(|entry| entry.path == path);
    let (entry, descriptor) = match (find(SERVICE_PATH), find(SERVICE_MANIFEST_PATH)) {
        (None, None) => return Ok(None),
        (Some(entry), Some(descriptor)) if init.is_some() && entry.mode == 0o555 => {
            (entry, descriptor)
        }
        _ => return Err(VerifyError::InitMismatch),
    };
    validate_static_pie(&entry.bytes, arch, ElfRole::Init)?;
    let service = InitArtifact::from_bytes(&entry.bytes)
        .map_err(|e| VerifyError::BadBootfs(e.to_string()))?;
    if *descriptor != service_manifest(arch.as_str(), service) {
        return Err(VerifyError::InitMismatch);
    }
    Ok(Some(service))
}

/// A slot runs one thing: the pin must parse, and no init may sit beside it.
fn verify_program(
    entries: &[BootfsEntry],
    init: Option<InitArtifact>,
) -> Result<Option<ProgramPin>, VerifyError> {
    let Some(entry) = entries.iter().find(|entry| entry.path == PROGRAM_PATH) else {
        return Ok(None);
    };
    match ProgramPin::from_entry(entry) {
        Some(pin) if init.is_none() => Ok(Some(pin)),
        _ => Err(VerifyError::ProgramMismatch),
    }
}

impl DetachedSidecar {
    pub fn encode(&self) -> Result<Vec<u8>, VerifyError> {
        let mut out = Vec::new();
        out.extend_from_slice(&SIDECAR_MAGIC);
        out.extend_from_slice(&SIDECAR_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.arch as u16).to_le_bytes());
        out.push(u8::from(self.security_release));
        out.push(0); // padding
        out.extend_from_slice(&self.rollback_counter.to_le_bytes());
        out.extend_from_slice(&self.build_witness_dag_root);
        out.extend_from_slice(&self.kernel_sha256);
        out.extend_from_slice(&self.bootfs_sha256);
        out.extend_from_slice(&self.constellation_lock_sha256);
        out.extend_from_slice(&self.format_table_sha256);
        out.extend_from_slice(&self.bootfs_root_blake3);
        for field in [&self.version, &self.build_id] {
            let len = u16::try_from(field.len())
                .map_err(|_| VerifyError::BuildError("sidecar string exceeds u16 length".into()))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, VerifyError> {
        if raw.len() < 220 {
            return Err(VerifyError::BadSidecar("truncated sidecar".into()));
        }
        if raw[..8] != SIDECAR_MAGIC {
            return Err(VerifyError::BadSidecar("bad sidecar magic".into()));
        }
        let ver = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if ver != SIDECAR_VERSION {
            return Err(VerifyError::BadSidecar(format!(
                "unsupported version {ver}"
            )));
        }
        let arch = Arch::from_u16(u16::from_le_bytes([raw[12], raw[13]]))?;
        let security_release = match raw[14] {
            0 => false,
            1 => true,
            other => {
                return Err(VerifyError::BadSidecar(format!(
                    "bad security_release {other}"
                )));
            }
        };
        if raw[15] != 0 {
            return Err(VerifyError::BadSidecar(
                "non-zero sidecar padding byte".into(),
            ));
        }
        let rollback_counter = u64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8]));
        let mut build_witness_dag_root = [0u8; 32];
        let mut kernel_sha256 = [0u8; 32];
        let mut bootfs_sha256 = [0u8; 32];
        let mut constellation_lock_sha256 = [0u8; 32];
        let mut format_table_sha256 = [0u8; 32];
        build_witness_dag_root.copy_from_slice(&raw[24..56]);
        kernel_sha256.copy_from_slice(&raw[56..88]);
        bootfs_sha256.copy_from_slice(&raw[88..120]);
        constellation_lock_sha256.copy_from_slice(&raw[120..152]);
        format_table_sha256.copy_from_slice(&raw[152..184]);
        let mut bootfs_root_blake3 = [0u8; 32];
        bootfs_root_blake3.copy_from_slice(&raw[184..216]);

        let mut pos = 216usize;
        let vlen = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        let v_end = pos
            .checked_add(vlen)
            .ok_or_else(|| VerifyError::BadSidecar("version length overflow".into()))?;
        if v_end.checked_add(2).is_none_or(|e| e > raw.len()) {
            return Err(VerifyError::BadSidecar("truncated version string".into()));
        }
        let version = std::str::from_utf8(&raw[pos..v_end])
            .map_err(|_| VerifyError::BadSidecar("invalid utf-8 version".into()))?
            .to_string();
        pos = v_end;

        let blen = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        let b_end = pos
            .checked_add(blen)
            .ok_or_else(|| VerifyError::BadSidecar("build_id length overflow".into()))?;
        if b_end != raw.len() {
            return Err(VerifyError::BadSidecar(
                "truncated or trailing build_id".into(),
            ));
        }
        let build_id = std::str::from_utf8(&raw[pos..b_end])
            .map_err(|_| VerifyError::BadSidecar("invalid utf-8 build_id".into()))?
            .to_string();

        Ok(Self {
            arch,
            security_release,
            rollback_counter,
            build_witness_dag_root,
            kernel_sha256,
            bootfs_sha256,
            bootfs_root_blake3,
            constellation_lock_sha256,
            format_table_sha256,
            version,
            build_id,
        })
    }
}

fn encode_witness_genesis(
    payload_sha256: &[u8; 32],
    constellation_lock_sha256: &[u8; 32],
    trust_root_pubkey: &[u8; 32],
    layout_identity: &[u8; 32],
) -> [u8; WITNESS_GENESIS_BYTES] {
    let mut out = [0u8; WITNESS_GENESIS_BYTES];
    out[0..8].copy_from_slice(&WITNESS_GENESIS_MAGIC);
    out[8..16].copy_from_slice(&1u64.to_le_bytes()); // seq = 1 (genesis)
    out[16..48].copy_from_slice(payload_sha256);
    out[48..80].copy_from_slice(constellation_lock_sha256);
    out[80..112].copy_from_slice(trust_root_pubkey);
    out[112..144].copy_from_slice(layout_identity);
    let mut h = Sha256::new();
    h.update(b"FOS-WITNESS-GENESIS-V1\0");
    h.update(&out[..144]);
    let root = h.finalize();
    out[144..160].copy_from_slice(&root[..16]);
    out
}

fn verify_witness_genesis(
    witness_part: &[u8],
    payload_sha256: &[u8; 32],
    constellation_lock_sha256: &[u8; 32],
    trust_root_pubkey: &[u8; 32],
    layout_identity: &[u8; 32],
) -> Result<(), VerifyError> {
    if witness_part.len() < WITNESS_GENESIS_BYTES {
        return Err(VerifyError::WitnessGenesisInvalid("partition too small"));
    }
    let rec = &witness_part[..WITNESS_GENESIS_BYTES];
    if rec[0..8] != WITNESS_GENESIS_MAGIC {
        return Err(VerifyError::WitnessGenesisInvalid("bad genesis magic"));
    }
    let expected = encode_witness_genesis(
        payload_sha256,
        constellation_lock_sha256,
        trust_root_pubkey,
        layout_identity,
    );
    if !ct_eq(rec, &expected) {
        return Err(VerifyError::WitnessGenesisInvalid(
            "genesis record does not match image payload, lock, trust root or layout",
        ));
    }
    Ok(())
}

/// Assemble a complete, deterministic disposable guest disk image (`REL.01 G1+G2`).
pub fn build_guest_image(spec: &ImageBuildSpec) -> Result<BuiltImage, VerifyError> {
    assemble_guest_image(spec, EspPayload::Minimal).map(|(built, _)| built)
}

const ESP_BINDING: &str = "boot/qemu-esp.sha256";
const RELEASE_EFI_BINDING: &str = "boot/release-efi.sha256";

enum EspPayload<'a> {
    Minimal,
    QemuEsp { esp: &'a [u8], expected: [u8; 32] },
    ReleaseEfi { efi: &'a [u8], expected: [u8; 32] },
}

/// Inspect a UEFI PE32+ application binary (`fos-boot.efi`) for `arch`.
pub fn validate_efi_pe32_plus(file: &[u8], arch: Arch) -> Result<(), String> {
    if file.is_empty() || file.len() > MAX_RELEASE_EFI_BYTES {
        return Err(format!(
            "EFI length {} outside 1..={MAX_RELEASE_EFI_BYTES} bytes",
            file.len()
        ));
    }
    if file.len() >= 4 && &file[0..4] == b"\x7fELF" {
        return Err(format!(
            "input is an ELF binary (placeholder or userspace image), expected UEFI PE32+ binary for {}",
            arch.as_str()
        ));
    }
    let dos = file
        .first_chunk::<64>()
        .ok_or_else(|| "truncated DOS header in EFI binary".to_string())?;
    if &dos[..2] != b"MZ" {
        return Err("missing MZ signature in EFI binary".to_string());
    }
    let at = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as usize;
    if at < dos.len() {
        return Err("invalid e_lfanew offset in EFI binary".to_string());
    }
    let pe = file
        .get(at..)
        .and_then(|bytes| bytes.first_chunk::<94>())
        .ok_or_else(|| "truncated PE header in EFI binary".to_string())?;
    if &pe[..4] != b"PE\0\0" {
        return Err("missing PE signature in EFI binary".to_string());
    }
    let observed_machine = u16::from_le_bytes([pe[4], pe[5]]);
    let expected_machine = arch.pe_machine();
    if observed_machine != expected_machine {
        return Err(format!(
            "PE machine 0x{observed_machine:04x} does not match expected {} (0x{expected_machine:04x})",
            arch.as_str()
        ));
    }
    let sections = usize::from(u16::from_le_bytes([pe[6], pe[7]]));
    let opt_size = usize::from(u16::from_le_bytes([pe[20], pe[21]]));
    if sections == 0 || opt_size < 112 {
        return Err("invalid COFF section count or PE32+ optional header size".to_string());
    }
    let headers_end = at
        .checked_add(24)
        .and_then(|v| v.checked_add(opt_size))
        .and_then(|v| v.checked_add(sections.checked_mul(40)?))
        .ok_or_else(|| "PE section table offset overflow".to_string())?;
    if headers_end > file.len() {
        return Err("PE section headers extend past end of EFI binary".to_string());
    }
    let opt_magic = u16::from_le_bytes([pe[24], pe[25]]);
    if opt_magic != 0x20b {
        return Err(format!(
            "unsupported PE optional header magic 0x{opt_magic:04x} (expected PE32+ 0x020b)"
        ));
    }
    let subsystem = u16::from_le_bytes([pe[92], pe[93]]);
    if subsystem != 10 {
        return Err(format!(
            "unsupported PE subsystem {subsystem} (expected 10 UEFI application)"
        ));
    }
    let sec_start = at + 24 + opt_size;
    for idx in 0..sections {
        let off = sec_start + idx * 40;
        let raw_size = u32::from_le_bytes([
            file[off + 16],
            file[off + 17],
            file[off + 18],
            file[off + 19],
        ]) as usize;
        let raw_ptr = u32::from_le_bytes([
            file[off + 20],
            file[off + 21],
            file[off + 22],
            file[off + 23],
        ]) as usize;
        if raw_size > 0
            && raw_ptr
                .checked_add(raw_size)
                .is_none_or(|end| end > file.len())
        {
            return Err("PE section raw data extends past end of EFI binary".to_string());
        }
    }
    Ok(())
}

/// The firmware application is a pinned build input. Inspect its PE machine,
/// format and subsystem before assembly. The guest checks the probe signatures.
fn check_loader(esp: &[u8], arch: Arch) -> Result<(), VerifyError> {
    let file = qemu_loader(esp, arch.efi_boot_filename_83()).ok_or(VerifyError::EspMismatch)?;
    validate_efi_pe32_plus(file, arch).map_err(|_| VerifyError::EspMismatch)
}

/// Build the G1 validation guest. The public probe cannot launch an external init.
pub fn build_qemu_image(
    spec: &ImageBuildSpec,
    esp: &[u8],
    expected: [u8; 32],
) -> Result<BuiltImage, VerifyError> {
    assemble_guest_image(spec, EspPayload::QemuEsp { esp, expected }).map(|(built, _)| built)
}

/// Build a release disk image containing the real monolithic UEFI PE32+ kernel
/// (`fos-boot.efi`) formatted onto both `ESP-A` and `ESP-B` and verified by
/// read-back from the finished image bytes.
pub fn build_release_image(
    spec: &ImageBuildSpec,
    efi_bytes: &[u8],
    expected_efi: [u8; 32],
) -> Result<BuiltImage, VerifyError> {
    let (built, _) = assemble_guest_image(
        spec,
        EspPayload::ReleaseEfi {
            efi: efi_bytes,
            expected: expected_efi,
        },
    )?;
    // Read back the EFI loader from BOTH ESP-A and ESP-B of the finished image.
    let gpt = validate_gpt_image(&built.image_bytes).map_err(VerifyError::Layout)?;
    for part_name in ["ESP-A", "ESP-B"] {
        let part = gpt.partition(part_name).ok_or(VerifyError::Layout(
            LayoutError::MissingRequiredPartition(part_name),
        ))?;
        let slice = &built.image_bytes[part.byte_offset()..part.byte_offset() + part.byte_len()];
        let extracted = read_release_esp_loader(
            slice,
            part.first_lba as u32,
            spec.arch.efi_boot_filename_83(),
        )
        .ok_or(VerifyError::EspMismatch)?;
        if !ct_eq(&sha256(extracted), &expected_efi) || extracted != efi_bytes {
            return Err(VerifyError::EspMismatch);
        }
    }
    Ok(built)
}

fn assemble_guest_image(
    spec: &ImageBuildSpec,
    esp_payload: EspPayload<'_>,
) -> Result<(BuiltImage, Vec<u8>), VerifyError> {
    if spec.version.len() > u16::MAX as usize || spec.build_id.len() > u16::MAX as usize {
        return Err(VerifyError::BuildError(
            "sidecar string exceeds u16 length".into(),
        ));
    }
    let pub_key = public_key_from_seed(&spec.signing_seed);
    if pub_key == G0_FIXTURE_TEST_PUBLIC_KEY {
        return Err(VerifyError::FixtureTestKeyRejected);
    }

    // 1. Establish the final geometry before signing the slot.
    let (sectors, partitions) = match esp_payload {
        EspPayload::Minimal => (
            DEFAULT_IMAGE_SECTORS,
            default_partition_specs(spec.disk_guid),
        ),
        EspPayload::QemuEsp { esp, expected } => {
            if esp.len() != crate::gpt::QEMU_ESP_BYTES || !ct_eq(&sha256(esp), &expected) {
                return Err(VerifyError::EspMismatch);
            }
            check_loader(esp, spec.arch)?;
            (QEMU_IMAGE_SECTORS, qemu_partition_specs(spec.disk_guid))
        }
        EspPayload::ReleaseEfi { efi, expected } => {
            if !ct_eq(&sha256(efi), &expected) {
                return Err(VerifyError::EspMismatch);
            }
            validate_efi_pe32_plus(efi, spec.arch).map_err(|_| VerifyError::EspMismatch)?;
            (QEMU_IMAGE_SECTORS, qemu_partition_specs(spec.disk_guid))
        }
    };
    let mut image = vec![0u8; sectors as usize * SECTOR_SIZE];
    write_gpt_tables(&mut image, spec.disk_guid, &partitions).map_err(VerifyError::Layout)?;

    let mut esp_digests = Vec::new();
    let mut esp_a_sha256 = None;
    let mut esp_b_sha256 = None;
    let mut release_efi_sha256 = None;
    for (name, label) in [("ESP-A", "FOS_ESPA"), ("ESP-B", "FOS_ESPB")] {
        let p = partitions
            .iter()
            .find(|p| p.name == name)
            .ok_or(VerifyError::Layout(LayoutError::MissingRequiredPartition(
                name,
            )))?;
        let off = p.byte_offset();
        let len = p.byte_len();
        let volume = &mut image[off..off + len];
        match esp_payload {
            EspPayload::Minimal => format_minimal_esp(volume, label),
            EspPayload::QemuEsp { esp, .. } => {
                volume.copy_from_slice(esp);
                volume[28..32].copy_from_slice(&(p.first_lba as u32).to_le_bytes());
                let vol_sha = sha256(volume);
                esp_digests.extend_from_slice(&vol_sha);
                if name == "ESP-A" {
                    esp_a_sha256 = Some(vol_sha);
                } else {
                    esp_b_sha256 = Some(vol_sha);
                }
            }
            EspPayload::ReleaseEfi { efi, expected } => {
                format_release_esp(
                    volume,
                    p.first_lba as u32,
                    spec.arch.efi_boot_filename_83(),
                    efi,
                )
                .map_err(VerifyError::Layout)?;
                let vol_sha = sha256(volume);
                if name == "ESP-A" {
                    esp_digests.extend_from_slice(&expected);
                    esp_a_sha256 = Some(vol_sha);
                    release_efi_sha256 = Some(expected);
                } else {
                    esp_b_sha256 = Some(vol_sha);
                }
                esp_digests.extend_from_slice(&vol_sha);
            }
        }
    }

    let validated = validate_gpt_image(&image).map_err(VerifyError::Layout)?;
    let layout_identity = validated.layout_identity;

    // 2. Pack the unexecuted slot-framing placeholder ELF64 + sorted timestamp-free bootfs archive.
    let slot_placeholder_elf = build_unexecuted_slot_placeholder_elf64(spec.arch, &spec.version);
    let slot_elf_sha256 = sha256(&slot_placeholder_elf);
    if let Some(init) = &spec.init_elf {
        validate_static_pie(init, spec.arch, ElfRole::Init)?;
        if spec.program.is_some() {
            return Err(VerifyError::ProgramMismatch);
        }
    }
    if let Some(service) = &spec.service_elf {
        validate_static_pie(service, spec.arch, ElfRole::Init)?;
        if spec.init_elf.is_none() {
            return Err(VerifyError::InitMismatch);
        }
    }
    let mut bootfs_entries = default_bootfs_entries(
        spec.arch.as_str(),
        &spec.version,
        &spec.constellation_lock_sha256,
        &pub_key,
        spec.init_elf.as_deref(),
        &spec.limits,
    )
    .map_err(|e| VerifyError::BuildError(e.to_string()))?;
    bootfs_entries.extend(spec.program.as_ref().map(ProgramPin::entry));
    if let Some(service) = &spec.service_elf {
        bootfs_entries.extend(
            service_entries(spec.arch.as_str(), service)
                .map_err(|e| VerifyError::BuildError(e.to_string()))?,
        );
    }
    match esp_payload {
        EspPayload::Minimal => {}
        EspPayload::QemuEsp { .. } => {
            bootfs_entries.push(BootfsEntry {
                path: ESP_BINDING.into(),
                mode: 0o444,
                bytes: esp_digests,
            });
        }
        EspPayload::ReleaseEfi { .. } => {
            bootfs_entries.push(BootfsEntry {
                path: RELEASE_EFI_BINDING.into(),
                mode: 0o444,
                bytes: esp_digests,
            });
        }
    }
    let bootfs_bytes =
        encode_bootfs(&bootfs_entries).map_err(|e| VerifyError::BuildError(e.to_string()))?;
    let bootfs_sha256 = sha256(&bootfs_bytes);
    let bootfs_root_blake3 =
        metadata_root(&bootfs_bytes).map_err(|e| VerifyError::BuildError(e.to_string()))?;

    // Pack slot raw payload: [slot_elf_len: u32 | slot_placeholder_elf | bootfs_len: u32 | bootfs_bytes].
    let k_u32 = u32::try_from(slot_placeholder_elf.len())
        .map_err(|_| VerifyError::BuildError("slot_placeholder_elf exceeds u32 length".into()))?;
    let b_u32 = u32::try_from(bootfs_bytes.len())
        .map_err(|_| VerifyError::BuildError("bootfs_bytes exceeds u32 length".into()))?;
    let mut payload = Vec::with_capacity(8 + slot_placeholder_elf.len() + bootfs_bytes.len());
    payload.extend_from_slice(&k_u32.to_le_bytes());
    payload.extend_from_slice(&slot_placeholder_elf);
    payload.extend_from_slice(&b_u32.to_le_bytes());
    payload.extend_from_slice(&bootfs_bytes);
    let payload_sha256 = sha256(&payload);

    // 3. Build detached sidecar strictly OUTSIDE measured payload digest (`§32.9`).
    let mut dag_h = Sha256::new();
    dag_h.update(b"FOS-BUILD-WITNESS-DAG-V1\0");
    dag_h.update(&slot_elf_sha256);
    dag_h.update(&bootfs_sha256);
    dag_h.update(&spec.constellation_lock_sha256);
    dag_h.update(&spec.format_table_sha256);
    let build_witness_dag_root = dag_h.finalize();

    let sidecar = DetachedSidecar {
        arch: spec.arch,
        security_release: spec.security_release,
        rollback_counter: spec.rollback_counter,
        build_witness_dag_root,
        kernel_sha256: slot_elf_sha256,
        bootfs_sha256,
        bootfs_root_blake3,
        constellation_lock_sha256: spec.constellation_lock_sha256,
        format_table_sha256: spec.format_table_sha256,
        version: spec.version.clone(),
        build_id: spec.build_id.clone(),
    };
    let sidecar_bytes = sidecar.encode()?;
    let sidecar_sha256 = sha256(&sidecar_bytes);

    // 4. Construct and Ed25519-sign outer slot envelope binding all offsets, digests & layout_identity.
    let payload_offset = DEFAULT_PAYLOAD_OFFSET;
    let payload_len = payload.len() as u64;
    // A payload that would run into the usual place moves the sidecar along.
    let sidecar_offset = payload_offset
        .checked_add(payload_len)
        .and_then(|end| end.checked_next_multiple_of(4096))
        .map(|aligned| DEFAULT_SIDECAR_OFFSET.max(aligned))
        .ok_or_else(|| VerifyError::BuildError("payload offset overflow".into()))?;
    let sidecar_len = sidecar_bytes.len() as u64;

    let mut env_buf = [0u8; ENVELOPE_TOTAL_BYTES];
    env_buf[0..16].copy_from_slice(&ENVELOPE_MAGIC);
    env_buf[16..18].copy_from_slice(&(spec.arch as u16).to_le_bytes());
    env_buf[18] = u8::from(spec.security_release);
    env_buf[19] = SIGNER_ROLE_CHANNEL_RELEASE;
    env_buf[24..32].copy_from_slice(&spec.slot_generation.to_le_bytes());
    env_buf[32..40].copy_from_slice(&spec.rollback_counter.to_le_bytes());
    env_buf[40..48].copy_from_slice(&payload_offset.to_le_bytes());
    env_buf[48..56].copy_from_slice(&payload_len.to_le_bytes());
    env_buf[56..64].copy_from_slice(&sidecar_offset.to_le_bytes());
    env_buf[64..72].copy_from_slice(&sidecar_len.to_le_bytes());
    env_buf[72..104].copy_from_slice(&layout_identity);
    env_buf[104..136].copy_from_slice(&payload_sha256);
    env_buf[136..168].copy_from_slice(&sidecar_sha256);
    env_buf[168..200].copy_from_slice(&bootfs_sha256);
    env_buf[200..232].copy_from_slice(&spec.constellation_lock_sha256);
    env_buf[232..264].copy_from_slice(&spec.format_table_sha256);
    env_buf[264..296].copy_from_slice(&pub_key);

    let sig = sign(&spec.signing_seed, &env_buf[..ENVELOPE_BODY_BYTES]);
    env_buf[ENVELOPE_BODY_BYTES..ENVELOPE_TOTAL_BYTES].copy_from_slice(&sig);
    let envelope_sha256 = sha256(&env_buf);

    // 5. Write envelope, payload, and detached sidecar into SLOT-A.
    let slot_a = validated.partition("SLOT-A").ok_or(VerifyError::Layout(
        LayoutError::MissingRequiredPartition("SLOT-A"),
    ))?;
    let slot_off = slot_a.byte_offset();
    let slot_len = slot_a.byte_len();
    let sidecar_end = sidecar_offset
        .checked_add(sidecar_len)
        .and_then(|end| usize::try_from(end).ok())
        .ok_or_else(|| VerifyError::BuildError("sidecar end overflow".into()))?;
    if sidecar_end > slot_len.min(GUEST_SLOT_BYTES) {
        return Err(VerifyError::BuildError(
            "payload or sidecar exceeds SLOT-A capacity".into(),
        ));
    }
    image[slot_off..slot_off + ENVELOPE_TOTAL_BYTES].copy_from_slice(&env_buf);
    image[slot_off + payload_offset as usize..slot_off + (payload_offset + payload_len) as usize]
        .copy_from_slice(&payload);
    image[slot_off + sidecar_offset as usize..slot_off + (sidecar_offset + sidecar_len) as usize]
        .copy_from_slice(&sidecar_bytes);

    // 6. Initialize Cold Update Journal at Idle on SlotA.
    let journal = ColdUpdateJournal::new_idle(SlotId::SlotA, payload_sha256, spec.rollback_counter);
    let cold_part = validated
        .partition("COLD-JOURNAL")
        .ok_or(VerifyError::Layout(LayoutError::MissingRequiredPartition(
            "COLD-JOURNAL",
        )))?;
    let c_off = cold_part.byte_offset();
    let c_len = cold_part.byte_len();
    journal
        .write_to_partition(&mut image[c_off..c_off + c_len], &spec.journal_key)
        .map_err(|e| VerifyError::BuildError(e.to_string()))?;

    // 7. Write Witness genesis record binding payload, constellation.lock, trust root & layout.
    let witness_part = validated.partition("WITNESS").ok_or(VerifyError::Layout(
        LayoutError::MissingRequiredPartition("WITNESS"),
    ))?;
    let w_off = witness_part.byte_offset();
    let genesis = encode_witness_genesis(
        &payload_sha256,
        &spec.constellation_lock_sha256,
        &pub_key,
        &layout_identity,
    );
    image[w_off..w_off + WITNESS_GENESIS_BYTES].copy_from_slice(&genesis);

    let image_sha256 = sha256(&image);
    let built = BuiltImage {
        arch: spec.arch,
        image_bytes: image,
        bootfs_root_blake3,
        layout_identity,
        payload_sha256,
        sidecar_sha256,
        envelope_sha256,
        image_sha256,
        public_key: pub_key,
        slot_elf_sha256,
        release_efi_sha256,
        esp_a_sha256,
        esp_b_sha256,
    };
    Ok((built, payload))
}

/// Check a freshly built REL.01 image, including the initial cold selector.
/// After installation the selector must come from protected state instead.
pub fn verify_candidate_image(
    image: &[u8],
    expected_arch: Arch,
    expected_layout_identity: Option<[u8; 32]>,
    trusted_pubkeys: &[[u8; 32]],
    min_floor: u64,
    journal_key: &[u8; 32],
) -> Result<VerifiedCandidate, VerifyError> {
    let gpt = validate_gpt_image(image).map_err(VerifyError::Layout)?;
    let candidate = verify_slot_in_gpt(
        image,
        &gpt,
        SlotId::SlotA,
        expected_arch,
        expected_layout_identity,
        trusted_pubkeys,
        min_floor,
    )?;
    let cold = gpt.partition("COLD-JOURNAL").ok_or(VerifyError::Layout(
        LayoutError::MissingRequiredPartition("COLD-JOURNAL"),
    ))?;
    let start = cold.byte_offset();
    let partition = &image[start..start + cold.byte_len()];
    // Derive the selector from the signed payload and floor, independently
    // of either sector. Slot generation and journal generation are distinct.
    let initial = ColdUpdateJournal::new_idle(
        SlotId::SlotA,
        candidate.payload_sha256,
        candidate.rollback_counter,
    );
    ColdUpdateJournal::recover_selected_from_partition(
        partition,
        journal_key,
        initial.generation,
        initial.sector_digest(journal_key),
        min_floor,
    )
    .map_err(VerifyError::InitialJournal)?;
    // Recovery above checked that both sectors fit. Only a fresh image
    // requires an empty spare. A live journal may have publications in flight.
    if partition[..JOURNAL_SEGMENT_BYTES].iter().any(|&b| b != 0) {
        return Err(VerifyError::InitialJournal(JournalError::CorruptSegment(
            "nonempty initial spare".into(),
        )));
    }
    Ok(candidate)
}

/// Verify a staged A/B slot independently of journal selection.
/// Validates GPT geometry, `layout_identity`, Ed25519
/// signature via `fos_kernel_crypto::ed25519::verify`, target architecture +
/// ELF64 `e_machine`, bounded non-overlapping payload/sidecar extents,
/// non-self-referential sidecar, Build Witness DAG root, deterministic `bootfs`,
/// rollback floor, and Witness genesis record.
pub fn verify_candidate_slot(
    image: &[u8],
    slot_id: SlotId,
    expected_arch: Arch,
    expected_layout_identity: Option<[u8; 32]>,
    trusted_pubkeys: &[[u8; 32]],
    min_floor: u64,
) -> Result<VerifiedCandidate, VerifyError> {
    // 1. Validate GPT, Backup GPT, non-overlapping extents, and all 10 §21.3 raw areas.
    let gpt = validate_gpt_image(image).map_err(VerifyError::Layout)?;
    verify_slot_in_gpt(
        image,
        &gpt,
        slot_id,
        expected_arch,
        expected_layout_identity,
        trusted_pubkeys,
        min_floor,
    )
}

/// Verify a staged A/B slot's GPT geometry, signed envelope, ELF64, sidecar,
/// bootfs, and rollback floor without requiring the immutable Witness genesis
/// (which remains anchored to the initial installation in SLOT-A) to match it.
pub fn verify_signed_slot_in_image(
    image: &[u8],
    slot_id: SlotId,
    expected_arch: Arch,
    expected_layout_identity: Option<[u8; 32]>,
    trusted_pubkeys: &[[u8; 32]],
    min_floor: u64,
) -> Result<VerifiedCandidate, VerifyError> {
    let gpt = validate_gpt_image(image).map_err(VerifyError::Layout)?;
    verify_signed_slot(
        image,
        &gpt,
        slot_id,
        expected_arch,
        expected_layout_identity,
        trusted_pubkeys,
        min_floor,
    )
}

fn verify_slot_in_gpt(
    image: &[u8],
    gpt: &ValidatedGpt,
    slot_id: SlotId,
    expected_arch: Arch,
    expected_layout_identity: Option<[u8; 32]>,
    trusted_pubkeys: &[[u8; 32]],
    min_floor: u64,
) -> Result<VerifiedCandidate, VerifyError> {
    let candidate = verify_signed_slot(
        image,
        gpt,
        slot_id,
        expected_arch,
        expected_layout_identity,
        trusted_pubkeys,
        min_floor,
    )?;
    check_genesis(image, gpt, &candidate)?;
    Ok(candidate)
}

fn verify_signed_slot(
    image: &[u8],
    gpt: &ValidatedGpt,
    slot_id: SlotId,
    expected_arch: Arch,
    expected_layout_identity: Option<[u8; 32]>,
    trusted_pubkeys: &[[u8; 32]],
    min_floor: u64,
) -> Result<VerifiedCandidate, VerifyError> {
    // 2. Check expected layout identity BEFORE boot selection (`fos-m521`).
    if let Some(exp_layout) = expected_layout_identity
        && !ct_eq(&exp_layout, &gpt.layout_identity)
    {
        return Err(VerifyError::LayoutIdentityMismatch {
            expected: exp_layout,
            observed: gpt.layout_identity,
        });
    }

    // 3. Parse outer signed slot envelope from the selected A/B slot.
    let slot_name = slot_id.partition_name();
    let slot_part = gpt.partition(slot_name).ok_or(VerifyError::Layout(
        LayoutError::MissingRequiredPartition(slot_name),
    ))?;
    let slot_off = slot_part.byte_offset();
    let slot_len = slot_part.byte_len();
    if slot_len < ENVELOPE_RESERVED_BYTES {
        return Err(VerifyError::InvalidSlotBounds("slot smaller than envelope"));
    }
    let slot = &image[slot_off..slot_off + slot_len];
    let env_buf = &slot[..ENVELOPE_TOTAL_BYTES];
    if env_buf[0..16] != ENVELOPE_MAGIC {
        return Err(VerifyError::BadEnvelopeMagic);
    }
    if env_buf[20..24] != [0u8; 4] || env_buf[296..304] != [0u8; 8] {
        return Err(VerifyError::InvalidSlotBounds(
            "non-zero reserved envelope bytes",
        ));
    }
    let env_arch = Arch::from_u16(u16::from_le_bytes([env_buf[16], env_buf[17]]))?;
    let security_release = match env_buf[18] {
        0 => false,
        1 => true,
        _ => return Err(VerifyError::InvalidSlotBounds("bad security_release byte")),
    };
    if env_buf[19] != SIGNER_ROLE_CHANNEL_RELEASE {
        return Err(VerifyError::BadSignerRole(env_buf[19]));
    }

    let slot_generation = u64::from_le_bytes(env_buf[24..32].try_into().unwrap_or([0; 8]));
    let rollback_counter = u64::from_le_bytes(env_buf[32..40].try_into().unwrap_or([0; 8]));
    let payload_offset = u64::from_le_bytes(env_buf[40..48].try_into().unwrap_or([0; 8]));
    let payload_len = u64::from_le_bytes(env_buf[48..56].try_into().unwrap_or([0; 8]));
    let sidecar_offset = u64::from_le_bytes(env_buf[56..64].try_into().unwrap_or([0; 8]));
    let sidecar_len = u64::from_le_bytes(env_buf[64..72].try_into().unwrap_or([0; 8]));

    let mut env_layout_id = [0u8; 32];
    let mut payload_sha256 = [0u8; 32];
    let mut sidecar_sha256 = [0u8; 32];
    let mut bootfs_sha256 = [0u8; 32];
    let mut constellation_lock_sha256 = [0u8; 32];
    let mut format_table_sha256 = [0u8; 32];
    let mut pub_key = [0u8; 32];
    let mut sig = [0u8; 64];

    env_layout_id.copy_from_slice(&env_buf[72..104]);
    payload_sha256.copy_from_slice(&env_buf[104..136]);
    sidecar_sha256.copy_from_slice(&env_buf[136..168]);
    bootfs_sha256.copy_from_slice(&env_buf[168..200]);
    constellation_lock_sha256.copy_from_slice(&env_buf[200..232]);
    format_table_sha256.copy_from_slice(&env_buf[232..264]);
    pub_key.copy_from_slice(&env_buf[264..296]);
    sig.copy_from_slice(&env_buf[ENVELOPE_BODY_BYTES..ENVELOPE_TOTAL_BYTES]);

    // 4. Reject G0 fixture key and verify signer key is in trusted root set.
    if ct_eq(&pub_key, &G0_FIXTURE_TEST_PUBLIC_KEY) {
        return Err(VerifyError::FixtureTestKeyRejected);
    }
    if !trusted_pubkeys.iter().any(|k| ct_eq(k, &pub_key)) {
        return Err(VerifyError::UntrustedSignerKey);
    }

    // 5. Independently verify RFC 8032 Ed25519 signature using `fos_kernel_crypto::ed25519::verify`.
    ed25519::verify(&pub_key, &env_buf[..ENVELOPE_BODY_BYTES], &sig)
        .map_err(|e| VerifyError::SignatureInvalid(e.to_string()))?;

    // 6. Bind envelope layout_identity to live GPT layout_identity (`fos-m521`).
    if !ct_eq(&env_layout_id, &gpt.layout_identity) {
        return Err(VerifyError::EnvelopeLayoutMismatch {
            envelope: env_layout_id,
            gpt: gpt.layout_identity,
        });
    }

    // 7. Enforce target architecture and rollback floor.
    if env_arch != expected_arch {
        return Err(VerifyError::ArchMismatch {
            expected: expected_arch,
            observed: env_arch,
        });
    }
    if rollback_counter < min_floor {
        return Err(VerifyError::RollbackBelowFloor {
            candidate: rollback_counter,
            min_floor,
        });
    }

    // 8. Verify bounded, non-overlapping payload and sidecar regions in this slot.
    let p_start = usize::try_from(payload_offset)
        .map_err(|_| VerifyError::InvalidSlotBounds("payload_offset overflow"))?;
    let p_len = usize::try_from(payload_len)
        .map_err(|_| VerifyError::InvalidSlotBounds("payload_len overflow"))?;
    let p_end = p_start
        .checked_add(p_len)
        .ok_or(VerifyError::InvalidSlotBounds("payload end overflow"))?;

    let s_start = usize::try_from(sidecar_offset)
        .map_err(|_| VerifyError::InvalidSlotBounds("sidecar_offset overflow"))?;
    let s_len = usize::try_from(sidecar_len)
        .map_err(|_| VerifyError::InvalidSlotBounds("sidecar_len overflow"))?;
    let s_end = s_start
        .checked_add(s_len)
        .ok_or(VerifyError::InvalidSlotBounds("sidecar end overflow"))?;

    if p_start < ENVELOPE_RESERVED_BYTES
        || s_start < ENVELOPE_RESERVED_BYTES
        || p_len == 0
        || s_len == 0
        || p_end > slot_len
        || s_end > slot_len
    {
        return Err(VerifyError::InvalidSlotBounds(
            "payload or sidecar outside slot bounds",
        ));
    }
    if p_start < s_end && s_start < p_end {
        return Err(VerifyError::OverlappingPayloadAndSidecar);
    }

    let payload_slice = &slot[p_start..p_end];
    let sidecar_slice = &slot[s_start..s_end];

    if !ct_eq(&sha256(payload_slice), &payload_sha256) {
        return Err(VerifyError::PayloadDigestMismatch);
    }
    if !ct_eq(&sha256(sidecar_slice), &sidecar_sha256) {
        return Err(VerifyError::SidecarDigestMismatch);
    }

    // 9. §32.9: No sidecar may contain its own enclosing envelope digest.
    let envelope_sha256 = sha256(env_buf);
    if sidecar_slice
        .windows(32)
        .any(|w| ct_eq(w, &envelope_sha256))
    {
        return Err(VerifyError::SelfReferentialSidecar);
    }

    // 10. Decode & cross-check detached sidecar against envelope fields.
    let sidecar = DetachedSidecar::decode(sidecar_slice)?;
    if sidecar.arch != expected_arch {
        return Err(VerifyError::SidecarFieldMismatch("arch"));
    }
    if sidecar.security_release != security_release {
        return Err(VerifyError::SidecarFieldMismatch("security_release"));
    }
    if sidecar.rollback_counter != rollback_counter {
        return Err(VerifyError::SidecarFieldMismatch("rollback_counter"));
    }
    if !ct_eq(&sidecar.bootfs_sha256, &bootfs_sha256) {
        return Err(VerifyError::SidecarFieldMismatch("bootfs_sha256"));
    }
    if !ct_eq(
        &sidecar.constellation_lock_sha256,
        &constellation_lock_sha256,
    ) {
        return Err(VerifyError::SidecarFieldMismatch(
            "constellation_lock_sha256",
        ));
    }
    if !ct_eq(&sidecar.format_table_sha256, &format_table_sha256) {
        return Err(VerifyError::SidecarFieldMismatch("format_table_sha256"));
    }

    // 11. Unpack payload, validate ELF64 architecture (`fos-p3h`), and decode deterministic bootfs.
    if payload_slice.len() < 8 {
        return Err(VerifyError::BadPayloadStructure(
            "truncated payload header".into(),
        ));
    }
    let k_len = u32::from_le_bytes([
        payload_slice[0],
        payload_slice[1],
        payload_slice[2],
        payload_slice[3],
    ]) as usize;
    let k_end = 4usize
        .checked_add(k_len)
        .ok_or_else(|| VerifyError::BadPayloadStructure("kernel length overflow".into()))?;
    let b_start = k_end
        .checked_add(4)
        .ok_or_else(|| VerifyError::BadPayloadStructure("kernel length overflow".into()))?;
    if b_start > payload_slice.len() {
        return Err(VerifyError::BadPayloadStructure(
            "truncated kernel segment".into(),
        ));
    }
    let kernel_bytes = &payload_slice[4..k_end];
    validate_elf64_for_arch(kernel_bytes, expected_arch)?;
    let actual_kernel_sha = sha256(kernel_bytes);
    if !ct_eq(&actual_kernel_sha, &sidecar.kernel_sha256) {
        return Err(VerifyError::SidecarFieldMismatch("kernel_sha256"));
    }

    let mut expected_dag = Sha256::new();
    expected_dag.update(b"FOS-BUILD-WITNESS-DAG-V1\0");
    expected_dag.update(&actual_kernel_sha);
    expected_dag.update(&bootfs_sha256);
    expected_dag.update(&constellation_lock_sha256);
    expected_dag.update(&format_table_sha256);
    if !ct_eq(&expected_dag.finalize(), &sidecar.build_witness_dag_root) {
        return Err(VerifyError::SidecarFieldMismatch("build_witness_dag_root"));
    }

    let b_len = u32::from_le_bytes([
        payload_slice[k_end],
        payload_slice[k_end + 1],
        payload_slice[k_end + 2],
        payload_slice[k_end + 3],
    ]) as usize;
    let b_end = b_start
        .checked_add(b_len)
        .ok_or_else(|| VerifyError::BadPayloadStructure("bootfs length overflow".into()))?;
    if b_end != payload_slice.len() {
        return Err(VerifyError::BadPayloadStructure(
            "bootfs length does not match exact payload tail".into(),
        ));
    }
    let bootfs_bytes = &payload_slice[b_start..b_end];
    if !ct_eq(&sha256(bootfs_bytes), &bootfs_sha256) {
        return Err(VerifyError::BootfsDigestMismatch);
    }
    let bootfs_entries =
        decode_bootfs(bootfs_bytes).map_err(|e| VerifyError::BadBootfs(e.to_string()))?;
    let root = metadata_root(bootfs_bytes).map_err(|e| VerifyError::BadBootfs(e.to_string()))?;
    if !ct_eq(&root, &sidecar.bootfs_root_blake3) {
        return Err(VerifyError::SidecarFieldMismatch("bootfs_root_blake3"));
    }
    let init = verify_init(&bootfs_entries, expected_arch)?;
    let service = verify_service(&bootfs_entries, expected_arch, init)?;
    let program = verify_program(&bootfs_entries, init)?;
    let binding = bootfs_entries
        .iter()
        .find(|entry| entry.path == ESP_BINDING);
    let release_binding = bootfs_entries
        .iter()
        .find(|entry| entry.path == RELEASE_EFI_BINDING);
    let (qemu_esp_sha256, release_efi_sha256) = match (binding, release_binding) {
        (Some(_), Some(_)) => return Err(VerifyError::EspMismatch),
        (Some(binding), None) => {
            if binding.mode != 0o444
                || gpt.total_sectors != QEMU_IMAGE_SECTORS
                || gpt.partitions != qemu_partition_specs(gpt.disk_guid)
            {
                return Err(VerifyError::EspMismatch);
            }
            let first = &image[partition_range(gpt, "ESP-A")?];
            let place = partition_range(gpt, "ESP-B")?;
            // The second volume differs from the first only in the sector where it begins.
            let begins = (place.start / SECTOR_SIZE) as u32;
            let second = &image[place];
            if first.len() < 32 || second.len() < 32 || binding.bytes.len() != 64 {
                return Err(VerifyError::EspMismatch);
            }
            let pin = sha256(first);
            if !ct_eq(&binding.bytes[..32], &pin)
                || !ct_eq(&binding.bytes[32..64], &sha256(second))
                || first[..28] != second[..28]
                || second[28..32] != begins.to_le_bytes()
                || first[32..] != second[32..]
            {
                return Err(VerifyError::EspMismatch);
            }
            check_loader(first, expected_arch)?;
            (Some(pin), None)
        }
        (None, Some(binding)) => {
            if binding.mode != 0o444
                || binding.bytes.len() != 96
                || gpt.total_sectors != QEMU_IMAGE_SECTORS
                || gpt.partitions != qemu_partition_specs(gpt.disk_guid)
            {
                return Err(VerifyError::EspMismatch);
            }
            let place_a = partition_range(gpt, "ESP-A")?;
            let place_b = partition_range(gpt, "ESP-B")?;
            let lba_a = (place_a.start / SECTOR_SIZE) as u32;
            let lba_b = (place_b.start / SECTOR_SIZE) as u32;
            let first = &image[place_a];
            let second = &image[place_b];
            if first[..28] != second[..28]
                || first[28..32] != lba_a.to_le_bytes()
                || second[28..32] != lba_b.to_le_bytes()
                || first[32..] != second[32..]
            {
                return Err(VerifyError::EspMismatch);
            }
            let name = expected_arch.efi_boot_filename_83();
            let loader_a =
                read_release_esp_loader(first, lba_a, name).ok_or(VerifyError::EspMismatch)?;
            let loader_b =
                read_release_esp_loader(second, lba_b, name).ok_or(VerifyError::EspMismatch)?;
            if loader_a != loader_b {
                return Err(VerifyError::EspMismatch);
            }
            validate_efi_pe32_plus(loader_a, expected_arch)
                .map_err(|_| VerifyError::EspMismatch)?;
            let efi_pin = sha256(loader_a);
            let esp_a_pin = sha256(first);
            let esp_b_pin = sha256(second);
            if !ct_eq(&efi_pin, &binding.bytes[0..32])
                || !ct_eq(&esp_a_pin, &binding.bytes[32..64])
                || !ct_eq(&esp_b_pin, &binding.bytes[64..96])
            {
                return Err(VerifyError::EspMismatch);
            }
            (None, Some(efi_pin))
        }
        (None, None) => {
            if gpt.partitions == qemu_partition_specs(gpt.disk_guid) {
                return Err(VerifyError::EspMismatch);
            }
            (None, None)
        }
    };

    Ok(VerifiedCandidate {
        arch: env_arch,
        layout_identity: gpt.layout_identity,
        slot_generation,
        rollback_counter,
        security_release,
        payload_offset,
        payload_len,
        payload_sha256,
        sidecar_offset,
        sidecar_len,
        sidecar_sha256,
        envelope_sha256,
        constellation_lock_sha256,
        signer_public_key: pub_key,
        bootfs_entry_count: bootfs_entries.len(),
        init,
        service,
        program,
        qemu_esp_sha256,
        release_efi_sha256,
        sidecar,
    })
}

fn partition_range(
    gpt: &ValidatedGpt,
    name: &'static str,
) -> Result<core::ops::Range<usize>, VerifyError> {
    let part =
        gpt.partition(name)
            .ok_or(VerifyError::Layout(LayoutError::MissingRequiredPartition(
                name,
            )))?;
    Ok(part.byte_offset()..part.byte_offset() + part.byte_len())
}

fn check_genesis(
    image: &[u8],
    gpt: &ValidatedGpt,
    original: &VerifiedCandidate,
) -> Result<(), VerifyError> {
    verify_witness_genesis(
        &image[partition_range(gpt, "WITNESS")?],
        &original.payload_sha256,
        &original.constellation_lock_sha256,
        &original.signer_public_key,
        &original.layout_identity,
    )
}

fn check_release(
    candidate: &VerifiedCandidate,
    manifest: &SignedSlotManifest,
    expected_envelope: [u8; 32],
) -> Result<(), VerifyError> {
    if candidate.envelope_sha256 != expected_envelope
        || candidate.payload_sha256 != manifest.payload_digest
        || candidate.payload_len != manifest.payload_len
        || candidate.rollback_counter != manifest.rollback_counter
        || candidate.security_release != manifest.security_release
        || candidate.sidecar.version != manifest.version
        || candidate.sidecar.build_id != manifest.build_id
        || candidate.sidecar.format_table_sha256 != sha256(&manifest.formats.encode())
    {
        return Err(VerifyError::InstalledSelectionMismatch);
    }
    Ok(())
}

/// Build the distribution and the updater's signed manifest over the same
/// packed kernel and bootfs. Pin the format table and, for a QEMU disk,
/// supply its original validation volume and expected SHA-256.
pub fn build_update(
    spec: &ImageBuildSpec,
    formats: FormatTable,
    qemu_esp: Option<(&[u8], [u8; 32])>,
) -> Result<(BuiltImage, SignedSlotManifest, Vec<u8>), VerifyError> {
    if sha256(&formats.encode()) != spec.format_table_sha256 {
        return Err(VerifyError::InstalledSelectionMismatch);
    }
    let esp_payload = match qemu_esp {
        Some((esp, expected)) => EspPayload::QemuEsp { esp, expected },
        None => EspPayload::Minimal,
    };
    let (built, payload) = assemble_guest_image(spec, esp_payload)?;
    let manifest = SignedSlotManifest::create_signed(
        &spec.version,
        &spec.build_id,
        &payload,
        spec.rollback_counter,
        spec.security_release,
        formats,
        &spec.signing_seed,
    );
    Ok((built, manifest, payload))
}

/// State retained by the simulated owner outside the mutable disk. Genesis
/// always names the installation, even after both slots have been replaced.
#[derive(Clone, Debug)]
pub struct Installation {
    original: VerifiedCandidate,
    envelopes: [Option<[u8; 32]>; 2],
}

impl Installation {
    pub fn from_fresh(
        image: &[u8],
        arch: Arch,
        layout: [u8; 32],
        envelope: [u8; 32],
        owner: &UpdateEngine,
    ) -> Result<Self, VerifyError> {
        let original = verify_candidate_image(
            image,
            arch,
            Some(layout),
            &[owner.root_pubkey],
            owner.nv_floor.read(),
            &owner.cold_key,
        )?;
        let installed = Self {
            original,
            envelopes: [Some(envelope), None],
        };
        installed.verify_committed(image, owner)?;
        Ok(installed)
    }

    /// Validate the actual on-disk publication. The retained generation
    /// and digest are inputs, never reconstructed from either disk sector.
    pub fn verify_committed(
        &self,
        image: &[u8],
        owner: &UpdateEngine,
    ) -> Result<(SlotId, VerifiedCandidate), VerifyError> {
        if owner.floor_pending().is_some() {
            return Err(VerifyError::InstalledUpdate(
                UpdateError::FloorPendingBlocksOperation,
            ));
        }
        let gpt = validate_gpt_image(image).map_err(VerifyError::Layout)?;
        let (generation, digest) = owner.cold_selector();
        let journal = ColdUpdateJournal::recover_selected_from_partition(
            &image[partition_range(&gpt, "COLD-JOURNAL")?],
            &owner.cold_key,
            generation,
            digest,
            owner.nv_floor.read().max(self.original.rollback_counter),
        )
        .map_err(VerifyError::InstalledJournal)?
        .journal;
        if journal.state != JournalState::Idle {
            return Err(VerifyError::NonIdleJournal);
        }
        let slot = journal.committed_slot;
        let admitted = owner
            .verify_slot_bootable(slot, &journal)
            .map_err(VerifyError::InstalledUpdate)?;
        let envelope =
            self.envelopes[slot as usize - 1].ok_or(VerifyError::InstalledSelectionMismatch)?;
        let candidate = verify_signed_slot(
            image,
            &gpt,
            slot,
            self.original.arch,
            Some(self.original.layout_identity),
            &[owner.root_pubkey],
            journal.anti_rollback_floor,
        )?;
        check_release(&candidate, &admitted.manifest, envelope)?;
        check_genesis(image, &gpt, &self.original)?;
        Ok((slot, candidate))
    }

    /// Copy only a release already admitted through the signed channel.
    /// Verify both the source distribution and the destination readback.
    pub fn write_staged_slot(
        &mut self,
        image: &mut [u8],
        owner: &UpdateEngine,
        distribution: &[u8],
        expected_envelope: [u8; 32],
    ) -> Result<SlotId, VerifyError> {
        if owner.pending_migration().is_some() {
            return Err(VerifyError::InstalledUpdate(UpdateError::MigrationPending));
        }
        let (committed, active) = self.verify_committed(image, owner)?;
        let target = committed.other();
        let staged = owner
            .slot(target)
            .filter(|r| r.slot == target && r.status == SlotStatus::Staged)
            .ok_or(VerifyError::InstalledUpdate(UpdateError::NotStaged))?;
        staged
            .verify(&owner.root_pubkey)
            .map_err(VerifyError::InstalledUpdate)?;
        let source = validate_gpt_image(distribution).map_err(VerifyError::Layout)?;
        let candidate = verify_slot_in_gpt(
            distribution,
            &source,
            SlotId::SlotA,
            self.original.arch,
            Some(self.original.layout_identity),
            &[owner.root_pubkey],
            owner.nv_floor.read(),
        )?;
        check_release(&candidate, &staged.manifest, expected_envelope)?;
        // The slot copy cannot change the installed firmware volumes.
        if candidate.qemu_esp_sha256 != active.qemu_esp_sha256
            || candidate.release_efi_sha256 != active.release_efi_sha256
        {
            return Err(VerifyError::EspMismatch);
        }
        let gpt = validate_gpt_image(image).map_err(VerifyError::Layout)?;
        let from = partition_range(&source, "SLOT-A")?;
        let to = partition_range(&gpt, target.partition_name())?;
        if from.len() != to.len() {
            return Err(VerifyError::InvalidSlotBounds("slot capacities differ"));
        }
        // Never transport unsigned padding or residue from a previous slot.
        // The signed-slot check bounded all three ranges within this capacity.
        let dst = &mut image[to];
        let src = &distribution[from];
        dst.fill(0);
        for (offset, len) in [
            (0, ENVELOPE_TOTAL_BYTES as u64),
            (candidate.payload_offset, candidate.payload_len),
            (candidate.sidecar_offset, candidate.sidecar_len),
        ] {
            let range = offset as usize..(offset + len) as usize;
            dst[range.clone()].copy_from_slice(&src[range]);
        }
        let copied = verify_signed_slot(
            image,
            &gpt,
            target,
            self.original.arch,
            Some(self.original.layout_identity),
            &[owner.root_pubkey],
            owner.nv_floor.read(),
        )?;
        if copied != candidate {
            return Err(VerifyError::InstalledSelectionMismatch);
        }
        self.envelopes[target as usize - 1] = Some(expected_envelope);
        Ok(target)
    }
}
