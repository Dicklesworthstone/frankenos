//! GOV.02 workspace registry, unsafe-boundary, Cargo-layer, and proof-subject validators.
//! Pure `std`, zero I/O, fail-closed, deterministic first-finding diagnostics without raw payload echo.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::json;
use crate::toml::{self, Document, Table};
use crate::{Invariant, Reason, check_binding};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryGroup {
    Invariants,
    UnsafeCrates,
    UnsafeLedger,
    ProofManifest,
    LinuxAbi,
    Claims,
    PerfLedger,
    Deps,
    Targets,
    Edges,
}

impl fmt::Display for RegistryGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invariants => "Invariants",
            Self::UnsafeCrates => "UnsafeCrates",
            Self::UnsafeLedger => "UnsafeLedger",
            Self::ProofManifest => "ProofManifest",
            Self::LinuxAbi => "LinuxAbi",
            Self::Claims => "Claims",
            Self::PerfLedger => "PerfLedger",
            Self::Deps => "Deps",
            Self::Targets => "Targets",
            Self::Edges => "Edges",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryReason {
    MissingFile,
    ParseError,
    UnsupportedSchema,
    DuplicateId,
    InvalidStage,
    WrongOwner,
    UnknownChecker,
    WrongChecker,
    MissingRequiredInvariant,
    MissingInvariantRef,
    MissingAbiSource,
    UnsupportedAbiSource,
    ForbiddenAllowlistEntry,
    IncompleteLedgerRow,
    OrphanLedgerRow,
    StaleLedgerRow,
    DisallowedUnsafeTarget,
    UnledgeredUnsafeSite,
    MissingModelSubject,
    MissingModelOwner,
    WrongModelOwner,
    LateGateReceipt,
    ForbiddenCargoEdge,
    MissingGateResult,
    EmbeddingMismatch,
    StaleCommit,
    UnledgeredMeasurement,
    InvalidTargetClaim,
    InvalidPerfLedgerRow,
    MissingRequiredArea,
    UnknownArea,
    MissingReviewer,
    MissingOpenMetadata,
    ForbiddenTokioCrate,
    KernelExternalCrate,
    ForbiddenNativeC,
    UnreviewedTransitiveDep,
    InvalidClosureSpec,
    InvalidToolRow,
    UnledgeredDevTool,
    UnreviewedDevTool,
}

impl fmt::Display for RegistryReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingFile => "MissingFile",
            Self::ParseError => "ParseError",
            Self::UnsupportedSchema => "UnsupportedSchema",
            Self::DuplicateId => "DuplicateId",
            Self::InvalidStage => "InvalidStage",
            Self::WrongOwner => "WrongOwner",
            Self::UnknownChecker => "UnknownChecker",
            Self::WrongChecker => "WrongChecker",
            Self::MissingRequiredInvariant => "MissingRequiredInvariant",
            Self::MissingInvariantRef => "MissingInvariantRef",
            Self::MissingAbiSource => "MissingAbiSource",
            Self::UnsupportedAbiSource => "UnsupportedAbiSource",
            Self::ForbiddenAllowlistEntry => "ForbiddenAllowlistEntry",
            Self::IncompleteLedgerRow => "IncompleteLedgerRow",
            Self::OrphanLedgerRow => "OrphanLedgerRow",
            Self::StaleLedgerRow => "StaleLedgerRow",
            Self::DisallowedUnsafeTarget => "DisallowedUnsafeTarget",
            Self::UnledgeredUnsafeSite => "UnledgeredUnsafeSite",
            Self::MissingModelSubject => "MissingModelSubject",
            Self::MissingModelOwner => "MissingModelOwner",
            Self::WrongModelOwner => "WrongModelOwner",
            Self::LateGateReceipt => "LateGateReceipt",
            Self::ForbiddenCargoEdge => "ForbiddenCargoEdge",
            Self::MissingGateResult => "MissingGateResult",
            Self::EmbeddingMismatch => "EmbeddingMismatch",
            Self::StaleCommit => "StaleCommit",
            Self::UnledgeredMeasurement => "UnledgeredMeasurement",
            Self::InvalidTargetClaim => "InvalidTargetClaim",
            Self::InvalidPerfLedgerRow => "InvalidPerfLedgerRow",
            Self::MissingRequiredArea => "MissingRequiredArea",
            Self::UnknownArea => "UnknownArea",
            Self::MissingReviewer => "MissingReviewer",
            Self::MissingOpenMetadata => "MissingOpenMetadata",
            Self::ForbiddenTokioCrate => "ForbiddenTokioCrate",
            Self::KernelExternalCrate => "KernelExternalCrate",
            Self::ForbiddenNativeC => "ForbiddenNativeC",
            Self::UnreviewedTransitiveDep => "UnreviewedTransitiveDep",
            Self::InvalidClosureSpec => "InvalidClosureSpec",
            Self::InvalidToolRow => "InvalidToolRow",
            Self::UnledgeredDevTool => "UnledgeredDevTool",
            Self::UnreviewedDevTool => "UnreviewedDevTool",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryFinding {
    pub group: RegistryGroup,
    pub row: usize,
    pub key: String,
    pub reason: RegistryReason,
}

impl fmt::Display for RegistryFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key = if self.key.len() <= 96
            && self
                .key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:/>".contains(&b))
        {
            self.key.as_str()
        } else {
            "<redacted>"
        };
        write!(
            f,
            "group={} row={} key={} reason={}",
            self.group, self.row, key, self.reason
        )
    }
}

/// Raw UTF-8 text of the five GOV.02 registries and their Linux observation input.
#[derive(Clone, Copy, Debug)]
pub struct RegistryTexts<'a> {
    pub invariants: &'a str,
    pub unsafe_crates: &'a str,
    pub unsafe_ledger: &'a str,
    pub proof_manifest: &'a str,
    pub linux_abi: &'a str,
    pub linux_observations: &'a str,
    pub linux_layouts: &'a str,
    pub linux_constants: &'a str,
    pub linux_census: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsafeSiteObservation {
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
    pub path: String,
    pub line: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CargoEdgeObservation {
    pub from: String,
    pub to: String,
    pub kind: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspaceReport {
    pub invariants: usize,
    pub allowlist: usize,
    pub ledger_sites: usize,
    pub models: usize,
    pub abi_paths: usize,
    pub unsafe_sites: usize,
    pub edges: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GateLaneObservation {
    pub lane: String,
    pub verdict: String,
    pub embedding: String,
    pub commit: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClaimsReport {
    pub claims: usize,
    pub targets: usize,
    pub unrun: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfLedgerReport {
    pub rows: usize,
    pub hosted: usize,
    pub native: usize,
}

/// Independent G0 Appendix C invariants required before G0 exit.
const REQUIRED_G0_INVARIANTS: &[Invariant<'static>] = &[
    Invariant {
        id: "FOS-INV-01",
        owner: "GOV.02",
        checker: "registry_check::registries::check_registry_texts",
    },
    Invariant {
        id: "FOS-INV-02",
        owner: "NUC.01",
        checker: "fos_lab::oracle::Fault::Authority",
    },
    Invariant {
        id: "FOS-INV-03",
        owner: "NUC.01",
        checker: "fos_lab::oracle::Fault::Rights",
    },
    Invariant {
        id: "FOS-INV-04",
        owner: "NUC.02",
        checker: "fos_lab::oracle::Fault::Quiescence",
    },
    Invariant {
        id: "FOS-INV-05",
        owner: "NUC.02",
        checker: "fos_lab::oracle::Fault::Ownership",
    },
    Invariant {
        id: "FOS-INV-06",
        owner: "NUC.02",
        checker: "fos_lab::oracle::Fault::ObligationLeaked",
    },
    Invariant {
        id: "FOS-INV-07",
        owner: "NUC.02",
        checker: "fos_lab::oracle::Fault::Budget",
    },
    Invariant {
        id: "FOS-INV-09",
        owner: "LAB.02",
        checker: "fos_lab::replay",
    },
];

/// Independent G0 LAB.10 model subjects (model, task, due_gate, owner).
pub const REQUIRED_G0_MODELS: &[(&str, &str, &str, &str)] = &[
    ("M1", "NUC.02", "G0", "NUC.02"),
    ("M2", "NUC.01", "G0", "NUC.01"),
];

/// Closed bootstrap list (plan §32.1). Only the named default target is admitted.
const BOUNDARIES: &[(&str, &str, &str)] = &[
    ("fos-frame-mm", "lib", "privileged"),
    ("fos-frame-x86_64", "lib", "privileged"),
    ("fos-frame-aarch64", "lib", "privileged"),
    ("fos-frame-simd", "lib", "privileged"),
    ("fos-frame-sync", "lib", "privileged"),
    ("fos-boot", "bin", "privileged"),
    ("fos-graft-unsafe-vdso", "lib", "native-user"),
    ("fos-sys", "lib", "native-user"),
    ("fos-sys-mem", "lib", "native-user"),
    ("fos-alloc", "lib", "native-user"),
    ("fos-kernels", "lib", "native-user"),
    ("fos-frame-unwind", "lib", "native-user"),
    ("fos-seam-hosted-ffi", "lib", "hosted-dev"),
    ("fos-vlab-ptrace", "lib", "hosted-dev"),
    ("fos-mir-gate", "bin", "dev-compiler"),
    ("fos-vessel-exec", "lib", "vessel-translator"),
];

/// Authorized user-space driver hosts permitted to link `fos-drv-*` driver modules (plan §32.1).
pub(crate) const AUTHORIZED_DRIVER_HOSTS: &[&str] = &[
    "blockd",
    "netd",
    "gpud",
    "fos-blockd",
    "fos-netd",
    "fos-gpud",
];

const VALID_STAGES: &[&str] = &["G0", "G1", "G2", "G3", "G4", "G5"];

fn finding(
    group: RegistryGroup,
    row: usize,
    key: impl Into<String>,
    reason: RegistryReason,
) -> RegistryFinding {
    RegistryFinding {
        group,
        row,
        key: key.into(),
        reason,
    }
}

fn parse_registry(
    text: &str,
    file: &str,
    group: RegistryGroup,
) -> Result<Document, RegistryFinding> {
    let doc = toml::parse(text)
        .map_err(|err| finding(group, err.line, file, RegistryReason::ParseError))?;
    if doc.root.get_int("schema") != Some(1) {
        return Err(finding(
            group,
            1,
            "schema",
            RegistryReason::UnsupportedSchema,
        ));
    }
    Ok(doc)
}

fn req_non_empty<'a>(
    table: &'a Table,
    field: &str,
    group: RegistryGroup,
    row: usize,
    reason: RegistryReason,
) -> Result<&'a str, RegistryFinding> {
    match table.get_str(field) {
        Some(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(finding(group, row, field, reason)),
    }
}

const PROC_SOURCE: &str = "crates/tools/registry-check/tests/graft.rs#proc_";
const PROC_TIERS: &[(&str, u64)] = &[("status", 0), ("limits", 1), ("statm", 2), ("uid_map", 3)];
const ABI_ARCHES: [&str; 2] = ["x86_64", "aarch64"];

// The v1 probe's public operations are fixed independently of its observations.
// Numbers come only from Linux, including on calls with no Graft implementation.
const GRAFT_STEPS: [&str; 26] = [
    "getpid",
    "getppid",
    "getuid",
    "getgid",
    "geteuid",
    "getegid",
    "uname",
    "getcwd",
    "memfd_create",
    "write",
    "pwrite64",
    "pread64",
    "lseek",
    "read",
    "ftruncate",
    "fsync",
    "fdatasync",
    "openat",
    "read",
    "close",
    "close",
    "pipe2",
    "writev",
    "readv",
    "close",
    "close",
];

fn check_linux_observations(doc: &Document, text: &str) -> Result<(), RegistryFinding> {
    let invalid = || {
        finding(
            RegistryGroup::LinuxAbi,
            1,
            "reference",
            RegistryReason::ParseError,
        )
    };
    let observations = json::parse_object(text).map_err(|_| invalid())?;
    let calls = doc.arrays.get("syscalls").ok_or_else(invalid)?;
    if observations.len() != ABI_ARCHES.len() {
        return Err(invalid());
    }
    let mut observer = None;
    for arch in ABI_ARCHES {
        let record = observations
            .get(arch)
            .and_then(json::Value::as_obj)
            .ok_or_else(invalid)?;
        let field = |key: &str| record.get(key).and_then(json::Value::as_str);
        let digest = field("observer_sha256")
            .filter(|s| is_valid_hex64(s))
            .ok_or_else(invalid)?;
        let events = record
            .get("events")
            .and_then(json::Value::as_arr)
            .ok_or_else(invalid)?;
        let source = format!("probe:graft-v1-{arch}");
        if field("isa") != Some(arch)
            || field("source") != Some(source.as_str())
            || field("embedding") != Some("Hosted")
            || record.len() != 5
            || observer
                .replace(digest)
                .is_some_and(|other| other != digest)
            || events.len() != GRAFT_STEPS.len()
        {
            return Err(invalid());
        }
        let nr_key = format!("{arch}_nr");
        let src_key = format!("{arch}_source");
        for (step, (event, name)) in events.iter().zip(GRAFT_STEPS).enumerate() {
            let Some([label, number]) = event.as_arr() else {
                return Err(invalid());
            };
            let nr = number.as_u64().ok_or_else(invalid)?;
            if label.as_str() != Some(name) {
                return Err(invalid());
            }
            let Some(call) = calls.iter().find(|row| row.get_str("name") == Some(name)) else {
                return Err(finding(
                    RegistryGroup::LinuxAbi,
                    step + 1,
                    format!("{name}:{arch}"),
                    RegistryReason::MissingAbiSource,
                ));
            };
            if call.get_int(&nr_key) != Some(nr) || call.get_str(&src_key) != Some(source.as_str())
            {
                return Err(finding(
                    RegistryGroup::LinuxAbi,
                    step + 1,
                    format!("{name}:{arch}"),
                    RegistryReason::UnsupportedAbiSource,
                ));
            }
        }
    }
    Ok(())
}

/// `scripts/probe_linux_layouts.py` (`probe:sentinel-v1`), frozen here independently of it:
/// four buffer alignments, two sentinel bytes, two controlled variants, two C libraries
/// (`musl` and `glibc`), and two independent compilers (`gcc` and `clang`) on a struct-free C probe.
const SENTINEL_CALLS: [&str; 2] = ["fstat", "newfstatat"];
const SENTINEL_LIBCS: [&str; 2] = ["musl", "glibc"];
const SENTINEL_COMPILERS: [&str; 2] = ["gcc", "clang"];
const SENTINEL_ALIGNMENTS: [u64; 4] = [0, 1, 3, 8];
const SENTINEL_BYTES: [u64; 2] = [0xA5, 0x5A];
const SENTINEL_VARIANTS: u64 = 2;
const SENTINEL_FIELDS: [&str; 9] = [
    "st_size",
    "st_mode",
    "st_nlink",
    "st_uid",
    "st_gid",
    "st_atime",
    "st_atime_nsec",
    "st_mtime",
    "st_mtime_nsec",
];
const SENTINEL_EPOLL_FIELDS: [&str; 2] = ["events", "data"];
const SENTINEL_UTSNAME_FIELDS: [&str; 6] = [
    "sysname",
    "nodename",
    "release",
    "version",
    "machine",
    "domainname",
];
const SENTINEL_IOVEC_FIELDS: [&str; 2] = ["iov_base", "iov_len"];
const SENTINEL_PIPEFD_PAIR_FIELDS: [&str; 2] = ["read_fd", "write_fd"];
const LAYOUT_KEYS: [&str; 10] = [
    "source",
    "isa",
    "embedding",
    "observer_sha256",
    "probe_c_sha256",
    "alignments",
    "sentinels",
    "variants",
    "cross_checks",
    "layouts",
];
/// `scripts/probe_linux_constants.py` (`probe:constants-v1`): single-bit groups enforce powers of two,
/// `dirfd` and `si_code` carry signed `i32` values (`AT_FDCWD`, `SI_TKILL`).
const CONSTANT_GROUPS: [&str; 43] = [
    "syscalls",
    "errno",
    "open",
    "dirfd",
    "at",
    "seek",
    "poll",
    "ioctl",
    "af",
    "sock",
    "epoll",
    "eventfd",
    "clock",
    "timer_flag",
    "timerfd_flag",
    "prctl",
    "seccomp",
    "seccomp_flag",
    "audit",
    "landlock_flag",
    "landlock_rule",
    "landlock_access_fs",
    "dirent",
    "fcntl",
    "fd_flag",
    "wait",
    "clone",
    "signal",
    "sigmask",
    "sig_handler",
    "sa_flag",
    "si_code",
    "ss_flag",
    "sigaction",
    "siginfo",
    "altstack",
    "signal_frame",
    "signal_fp",
    "msg",
    "itimer",
    "arch_prctl",
    "prot",
    "map",
];
const CONSTANT_KEYS: [&str; 47] = [
    "source",
    "isa",
    "embedding",
    "observer_sha256",
    "syscalls",
    "errno",
    "open",
    "dirfd",
    "at",
    "seek",
    "poll",
    "ioctl",
    "af",
    "sock",
    "epoll",
    "eventfd",
    "clock",
    "timer_flag",
    "timerfd_flag",
    "prctl",
    "seccomp",
    "seccomp_flag",
    "audit",
    "landlock_flag",
    "landlock_rule",
    "landlock_access_fs",
    "dirent",
    "fcntl",
    "fd_flag",
    "wait",
    "clone",
    "signal",
    "sigmask",
    "sig_handler",
    "sa_flag",
    "si_code",
    "ss_flag",
    "sigaction",
    "siginfo",
    "altstack",
    "signal_frame",
    "signal_fp",
    "msg",
    "itimer",
    "arch_prctl",
    "prot",
    "map",
];
const SINGLE_BIT_GROUPS: [&str; 17] = [
    "open",
    "at",
    "poll",
    "eventfd",
    "timer_flag",
    "timerfd_flag",
    "seccomp_flag",
    "landlock_flag",
    "landlock_access_fs",
    "fd_flag",
    "wait",
    "clone",
    "sa_flag",
    "ss_flag",
    "msg",
    "prot",
    "map",
];
const SIGNED_FLAG_GROUPS: [&str; 2] = ["dirfd", "si_code"];
/// The groups that one ISA does not have.
const ABSENT_GROUPS: [(&str, &str); 2] = [("aarch64", "arch_prctl"), ("x86_64", "signal_fp")];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum ObservedValue {
    Unsigned(u64),
    Signed(i64),
}

type Observation = BTreeMap<String, json::Value>;

/// One retained Hosted record per ISA, each under `probe:<probe>-<isa>`, all from one observer.
fn retained_observations<'a>(
    observations: &'a Observation,
    probe: &str,
    keys: &[&str],
) -> Option<Vec<(&'static str, &'a Observation)>> {
    if observations.len() != ABI_ARCHES.len() {
        return None;
    }
    let mut observer = None;
    let mut records = Vec::new();
    for arch in ABI_ARCHES {
        let record = observations.get(arch)?.as_obj()?;
        let field = |key: &str| record.get(key).and_then(json::Value::as_str);
        let digest = field("observer_sha256").filter(|s| is_valid_hex64(s))?;
        let source = format!("probe:{probe}-{arch}");
        if field("isa") != Some(arch)
            || field("source") != Some(source.as_str())
            || field("embedding") != Some("Hosted")
            || record.len() != keys.len()
            || !keys.iter().all(|key| record.contains_key(*key))
            || observer
                .replace(digest)
                .is_some_and(|other| other != digest)
        {
            return None;
        }
        records.push((arch, record));
    }
    Some(records)
}

fn is_dotted_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    (parts.len() == 2 || parts.len() == 3)
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn sentinel_events_call(events: &[json::Value], expected_len: usize) -> Option<(&str, u64)> {
    if events.len() != expected_len {
        return None;
    }
    let first = events.first()?.as_arr()?;
    if first.len() != 2 {
        return None;
    }
    let call = first[0].as_str()?;
    let nr = first[1].as_u64()?;
    if !SENTINEL_CALLS.contains(&call) || events.iter().any(|event| event != &events[0]) {
        return None;
    }
    Some((call, nr))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum LayoutMode {
    Natural,
    Packed,
    ByteArray,
}

type ValidatedLayout = (u64, u64, BTreeMap<&'static str, (u64, u64)>);

fn validate_layout_record(
    entry: &Observation,
    expected_fields: &[&'static str],
    mode: LayoutMode,
) -> Option<ValidatedLayout> {
    let stride = entry.get("stride")?.as_u64()?;
    let align = entry.get("align")?.as_u64()?;
    let fields = entry.get("fields")?.as_obj()?;
    if entry.len() != 3
        || align == 0
        || !align.is_power_of_two()
        || stride == 0
        || !stride.is_multiple_of(align)
        || fields.len() != expected_fields.len()
    {
        return None;
    }
    let mut widest = 0u64;
    let mut slot_span = None;
    let mut parsed = BTreeMap::new();
    for (idx, &name) in expected_fields.iter().enumerate() {
        let field = fields.get(name)?.as_obj()?;
        let offset = field.get("offset")?.as_u64()?;
        let span = field.get("span")?.as_u64()?;
        if field.len() != 2 || span == 0 || offset.checked_add(span)? > stride {
            return None;
        }
        match mode {
            LayoutMode::ByteArray => {
                let expected_span = *slot_span.get_or_insert(span);
                let expected_offset = (idx as u64).checked_mul(expected_span)?;
                if span != expected_span || offset != expected_offset {
                    return None;
                }
            }
            LayoutMode::Natural | LayoutMode::Packed => {
                let natural = span.checked_next_power_of_two()?;
                let req_align = if mode == LayoutMode::Packed {
                    align.min(natural)
                } else {
                    natural
                };
                if !offset.is_multiple_of(req_align) {
                    return None;
                }
                widest = widest.max(natural);
            }
        }
        parsed.insert(name, (offset, span));
    }
    match mode {
        LayoutMode::ByteArray => {
            let expected_stride = slot_span?.checked_mul(expected_fields.len() as u64)?;
            if align != 1 || stride != expected_stride {
                return None;
            }
        }
        LayoutMode::Natural | LayoutMode::Packed => {
            let stride_pow2 = 1u64 << stride.trailing_zeros();
            let expected_align = if mode == LayoutMode::Packed {
                widest.min(stride_pow2)
            } else {
                widest
            };
            if align != expected_align {
                return None;
            }
        }
    }
    Some((stride, align, parsed))
}

/// Recheck the sentinel derivation and multi-library / dual-compiler agreement:
/// both `musl` and `glibc`, each with both `gcc` and `clang`, `byte_identical == true`,
/// consistent traced calls per library, and identical `stat` offsets/spans/stride/align.
fn sentinel_layout(
    record: &Observation,
) -> Option<BTreeMap<(&'static str, &'static str), [u64; 3]>> {
    let ints = |key: &str| -> Option<Vec<u64>> {
        record
            .get(key)?
            .as_arr()?
            .iter()
            .map(json::Value::as_u64)
            .collect()
    };
    let probe_c_digest = record
        .get("probe_c_sha256")
        .and_then(json::Value::as_str)
        .filter(|s| is_valid_hex64(s))?;
    let _ = probe_c_digest;
    if ints("alignments")? != SENTINEL_ALIGNMENTS
        || ints("sentinels")? != SENTINEL_BYTES
        || record.get("variants")?.as_u64()? != SENTINEL_VARIANTS
    {
        return None;
    }
    let layouts = record.get("layouts")?.as_obj()?;
    let specs: [(&'static str, &[&'static str], LayoutMode); 5] = [
        ("stat", &SENTINEL_FIELDS, LayoutMode::Natural),
        ("epoll_event", &SENTINEL_EPOLL_FIELDS, LayoutMode::Packed),
        ("utsname", &SENTINEL_UTSNAME_FIELDS, LayoutMode::ByteArray),
        ("iovec", &SENTINEL_IOVEC_FIELDS, LayoutMode::Natural),
        (
            "pipefd_pair",
            &SENTINEL_PIPEFD_PAIR_FIELDS,
            LayoutMode::Natural,
        ),
    ];
    if layouts.len() != specs.len() {
        return None;
    }
    let mut found = BTreeMap::new();
    let mut canonical_stat = None;
    for (layout_name, expected_fields, mode) in specs {
        let entry = layouts.get(layout_name)?.as_obj()?;
        let validated = validate_layout_record(entry, expected_fields, mode)?;
        for (&name, &(offset, _span)) in &validated.2 {
            found.insert((layout_name, name), [offset, validated.0, validated.1]);
        }
        if layout_name == "stat" {
            canonical_stat = Some(validated);
        }
    }
    let canonical_stat = canonical_stat?;

    let runs_per_variant = SENTINEL_ALIGNMENTS.len() * SENTINEL_BYTES.len();
    let expected_py_events = (SENTINEL_VARIANTS as usize) * (1 + runs_per_variant);
    let expected_c_events = (SENTINEL_VARIANTS as usize) * runs_per_variant;
    let cross_checks = record.get("cross_checks")?.as_obj()?;
    if cross_checks.len() != SENTINEL_LIBCS.len() {
        return None;
    }
    for libc_name in SENTINEL_LIBCS {
        let cc = cross_checks.get(libc_name)?.as_obj()?;
        let libc_version = cc.get("libc_version").and_then(json::Value::as_str)?;
        let call = cc.get("call").and_then(json::Value::as_str)?;
        let events = cc.get("events")?.as_arr()?;
        let compilers = cc.get("compilers")?.as_obj()?;
        if cc.len() != 4
            || !is_dotted_version(libc_version)
            || !SENTINEL_CALLS.contains(&call)
            || compilers.len() != SENTINEL_COMPILERS.len()
        {
            return None;
        }
        let (traced_call, traced_nr) = sentinel_events_call(events, expected_py_events)?;
        if traced_call != call {
            return None;
        }
        for cname in SENTINEL_COMPILERS {
            let comp = compilers.get(cname)?.as_obj()?;
            let version = comp.get("version").and_then(json::Value::as_str)?;
            let c_events = comp.get("events")?.as_arr()?;
            let byte_identical =
                matches!(comp.get("byte_identical"), Some(json::Value::Bool(true)));
            let comp_stat_obj = comp.get("stat")?.as_obj()?;
            if comp.len() != 4 || !is_dotted_version(version) || !byte_identical {
                return None;
            }
            let (c_call, c_nr) = sentinel_events_call(c_events, expected_c_events)?;
            if c_call != traced_call || c_nr != traced_nr {
                return None;
            }
            let comp_stat =
                validate_layout_record(comp_stat_obj, &SENTINEL_FIELDS, LayoutMode::Natural)?;
            if comp_stat != canonical_stat {
                return None;
            }
        }
    }
    Some(found)
}

/// Every layout row is its own ISA's retained sentinel observation, and every observed field has a row.
fn check_linux_layouts(doc: &Document, text: &str) -> Result<(), RegistryFinding> {
    let invalid = || {
        finding(
            RegistryGroup::LinuxAbi,
            1,
            "layout_reference",
            RegistryReason::ParseError,
        )
    };
    let observations = json::parse_object(text).map_err(|_| invalid())?;
    let records =
        retained_observations(&observations, "sentinel-v1", &LAYOUT_KEYS).ok_or_else(invalid)?;
    let mut probe_c = None;
    for (_, record) in &records {
        let digest = record
            .get("probe_c_sha256")
            .and_then(json::Value::as_str)
            .filter(|s| is_valid_hex64(s))
            .ok_or_else(invalid)?;
        if probe_c.replace(digest).is_some_and(|other| other != digest) {
            return Err(invalid());
        }
    }
    let rows = doc
        .arrays
        .get("layouts")
        .map(Vec::as_slice)
        .unwrap_or_default();
    for (arch, record) in records {
        let observed = sentinel_layout(record).ok_or_else(invalid)?;
        let source = format!("probe:sentinel-v1-{arch}");
        let mut bound = BTreeSet::new();
        for (idx, row) in rows.iter().enumerate() {
            let name = row.get_str("name").unwrap_or_default();
            let field = row.get_str("field").unwrap_or_default();
            let fact =
                ["offset", "stride", "align"].map(|key| row.get_int(&format!("{arch}_{key}")));
            let matched = observed
                .get(&(name, field))
                .is_some_and(|value| value.map(Some) == fact);
            if row.get_str(&format!("{arch}_source")) != Some(source.as_str())
                || !matched
                || !bound.insert((name, field))
            {
                return Err(finding(
                    RegistryGroup::LinuxAbi,
                    idx + 1,
                    format!("{name}.{field}:{arch}"),
                    RegistryReason::UnsupportedAbiSource,
                ));
            }
        }
        if let Some((name, field)) = observed.keys().find(|key| !bound.contains(*key)) {
            return Err(finding(
                RegistryGroup::LinuxAbi,
                rows.len() + 1,
                format!("{name}.{field}:{arch}"),
                RegistryReason::MissingAbiSource,
            ));
        }
    }
    Ok(())
}

/// Recheck what the constants probe enforced: distinct values per group, single bits for bitmask groups,
/// signed `i32` for two of them, and an empty group only where its ISA has none.
fn observed_constants<'a>(
    arch: &str,
    record: &'a Observation,
) -> Option<BTreeMap<(&'static str, &'a str), ObservedValue>> {
    let mut found = BTreeMap::new();
    for group in CONSTANT_GROUPS {
        let values = record.get(group)?.as_obj()?;
        let mut distinct = BTreeSet::new();
        let is_signed = SIGNED_FLAG_GROUPS.contains(&group);
        for (name, value) in values {
            let parsed = if is_signed {
                let v = value.as_i64()?;
                if !(i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&v) {
                    return None;
                }
                ObservedValue::Signed(v)
            } else {
                let v = value.as_u64()?;
                if SINGLE_BIT_GROUPS.contains(&group) && !v.is_power_of_two() {
                    return None;
                }
                ObservedValue::Unsigned(v)
            };
            if !abi_ident(name) || !distinct.insert(parsed) {
                return None;
            }
            found.insert((group, name.as_str()), parsed);
        }
        let allow_empty = ABSENT_GROUPS.contains(&(arch, group));
        if values.is_empty() && !allow_empty {
            return None;
        }
        if allow_empty && !values.is_empty() {
            return None;
        }
    }
    Some(found)
}

/// A row sourced from the constants probe equals its own ISA's retained value; each value has a row.
fn check_linux_constants(doc: &Document, text: &str) -> Result<(), RegistryFinding> {
    let invalid = || {
        finding(
            RegistryGroup::LinuxAbi,
            1,
            "constant_reference",
            RegistryReason::ParseError,
        )
    };
    let observations = json::parse_object(text).map_err(|_| invalid())?;
    let records =
        retained_observations(&observations, "constants-v1", &CONSTANT_KEYS).ok_or_else(invalid)?;
    for (arch, record) in records {
        let observed = observed_constants(arch, record).ok_or_else(invalid)?;
        let source = format!("probe:constants-v1-{arch}");
        let mut bound = BTreeSet::new();
        for (section, value_key) in [("syscalls", "nr"), ("flags", "value")] {
            let rows = doc
                .arrays
                .get(section)
                .map(Vec::as_slice)
                .unwrap_or_default();
            for (idx, row) in rows.iter().enumerate() {
                let Some(src) = row.get_str(&format!("{arch}_source")) else {
                    continue;
                };
                if !src.starts_with("probe:constants-") {
                    continue;
                }
                let group = match section {
                    "syscalls" => "syscalls",
                    _ => row.get_str("group").unwrap_or_default(),
                };
                let name = row.get_str("name").unwrap_or_default();
                let value = if SIGNED_FLAG_GROUPS.contains(&group) {
                    row.get_i64(&format!("{arch}_{value_key}"))
                        .map(ObservedValue::Signed)
                } else {
                    row.get_int(&format!("{arch}_{value_key}"))
                        .map(ObservedValue::Unsigned)
                };
                let matched = observed
                    .get(&(group, name))
                    .is_some_and(|observed| value == Some(*observed));
                if src != source || !matched || !bound.insert((group, name)) {
                    return Err(finding(
                        RegistryGroup::LinuxAbi,
                        idx + 1,
                        format!("{group}.{name}:{arch}"),
                        RegistryReason::UnsupportedAbiSource,
                    ));
                }
            }
        }
        if let Some((group, name)) = observed.keys().find(|key| !bound.contains(*key)) {
            return Err(finding(
                RegistryGroup::LinuxAbi,
                1,
                format!("{group}.{name}:{arch}"),
                RegistryReason::MissingAbiSource,
            ));
        }
    }
    Ok(())
}

const CENSUS_KEYS: [&str; 6] = [
    "source",
    "isa",
    "embedding",
    "observer_sha256",
    "scan_limit",
    "syscalls",
];
const CENSUS_SCAN_LIMIT: u64 = 512;
const SYSCALL_GROUPS: [&str; 30] = [
    "identity_exit",
    "threads",
    "process",
    "memory",
    "file_io",
    "paths_metadata",
    "xattr",
    "durability",
    "file_locks",
    "readiness",
    "event_descriptors",
    "pipes",
    "futex",
    "signals",
    "clocks_timers",
    "scheduling",
    "credentials",
    "limits_info",
    "sockets",
    "sessions_terminals",
    "memory_files",
    "change_notification",
    "sysv_posix_ipc",
    "mounts",
    "namespaces",
    "io_uring",
    "sandboxing",
    "debugging",
    "refused_by_design",
    "unclassified_absent",
];
const ARG_KINDS: [&str; 16] = [
    "Fd", "DirFd", "Ptr", "MutPtr", "CStr", "Size", "Offset", "Flags", "Mode", "Pid", "Id",
    "Signal", "Cmd", "IoctlReq", "Int", "U64",
];
const REFUSAL_ERRNOS: [&str; 2] = ["EPERM", "ENOSYS"];

/// Every assigned syscall observed by `probe_linux_census.py` has a row with its exact per-ISA
/// number, and no row sourced from `probe:census-*` may disagree with or fabricate a number.
fn check_linux_census(doc: &Document, text: &str) -> Result<(), RegistryFinding> {
    let invalid = || {
        finding(
            RegistryGroup::LinuxAbi,
            1,
            "census_reference",
            RegistryReason::ParseError,
        )
    };
    let observations = json::parse_object(text).map_err(|_| invalid())?;
    let records =
        retained_observations(&observations, "census-v1", &CENSUS_KEYS).ok_or_else(invalid)?;
    let rows = doc
        .arrays
        .get("syscalls")
        .map(Vec::as_slice)
        .unwrap_or_default();
    for (arch, record) in records {
        if record.get("scan_limit").and_then(json::Value::as_u64) != Some(CENSUS_SCAN_LIMIT) {
            return Err(invalid());
        }
        let raw_calls = record
            .get("syscalls")
            .and_then(json::Value::as_obj)
            .ok_or_else(invalid)?;
        if raw_calls.len() < 250 {
            return Err(invalid());
        }
        let mut observed = BTreeMap::new();
        let mut seen_nrs = BTreeSet::new();
        for (name, val) in raw_calls {
            let nr = val.as_u64().ok_or_else(invalid)?;
            if !abi_ident(name) || nr >= CENSUS_SCAN_LIMIT || !seen_nrs.insert(nr) {
                return Err(invalid());
            }
            observed.insert(name.as_str(), nr);
        }
        let census_src = format!("probe:census-v1-{arch}");
        let nr_key = format!("{arch}_nr");
        let src_key = format!("{arch}_source");
        let mut bound = BTreeSet::new();
        for (idx, row) in rows.iter().enumerate() {
            let name = row.get_str("name").unwrap_or_default();
            let src = row.get_str(&src_key).unwrap_or_default();
            let nr = row.get_int(&nr_key);
            if src.starts_with("probe:census-") {
                let matched = observed.get(name).is_some_and(|exp| nr == Some(*exp));
                if src != census_src || !matched {
                    return Err(finding(
                        RegistryGroup::LinuxAbi,
                        idx + 1,
                        format!("syscalls.{name}:{arch}"),
                        RegistryReason::UnsupportedAbiSource,
                    ));
                }
            }
            if let Some(&exp) = observed.get(name) {
                if nr != Some(exp) || !bound.insert(name) {
                    return Err(finding(
                        RegistryGroup::LinuxAbi,
                        idx + 1,
                        format!("syscalls.{name}:{arch}"),
                        RegistryReason::UnsupportedAbiSource,
                    ));
                }
            } else if nr.is_some()
                && (src == census_src
                    || src == format!("probe:graft-v1-{arch}")
                    || src == format!("probe:constants-v1-{arch}"))
            {
                return Err(finding(
                    RegistryGroup::LinuxAbi,
                    idx + 1,
                    format!("syscalls.{name}:{arch}"),
                    RegistryReason::UnsupportedAbiSource,
                ));
            }
        }
        if let Some(missing) = observed.keys().find(|name| !bound.contains(*name)) {
            return Err(finding(
                RegistryGroup::LinuxAbi,
                1,
                format!("syscalls.{missing}:{arch}"),
                RegistryReason::MissingAbiSource,
            ));
        }
    }
    Ok(())
}

fn names_abi_probe(source: &str, arch: &str) -> bool {
    let Some(id) = source.strip_prefix("probe:") else {
        return false;
    };
    is_permitted_abi_source(source)
        && id.contains('-')
        && id.split('-').all(|part| !part.is_empty())
        && id
            .split('-')
            .filter(|part| ABI_ARCHES.contains(part))
            .eq([arch])
}

fn abi_ident(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn syscall_number(table: &Table, arch: &str) -> Result<Option<u64>, RegistryReason> {
    let invalid = RegistryReason::ParseError;
    let status = table.get_str("status").ok_or(invalid)?;
    match (status, table.get_int("tier")) {
        ("absent", None) if !table.fields.contains_key("tier") => {}
        ("implemented" | "partial", Some(0..=3)) | ("refused", Some(0..=4)) => {}
        _ => return Err(invalid),
    }
    if table.fields.contains_key("group") {
        let grp = table.get_str("group").ok_or(invalid)?;
        if !SYSCALL_GROUPS.contains(&grp) {
            return Err(invalid);
        }
        if (status == "refused") != (grp == "refused_by_design") {
            return Err(invalid);
        }
        if grp == "unclassified_absent" && table.fields.contains_key("target_tier") {
            return Err(invalid);
        }
    }
    if table.fields.contains_key("target_tier") {
        let tt = table.get_int("target_tier").ok_or(invalid)?;
        match status {
            "refused" if tt == 4 => {}
            "absent" if tt <= 3 => {}
            "implemented" | "partial" if Some(tt) == table.get_int("tier") => {}
            _ => return Err(invalid),
        }
    }
    if table.fields.contains_key("refusal_errno") {
        let err = table.get_str("refusal_errno").ok_or(invalid)?;
        if status != "refused" || !REFUSAL_ERRNOS.contains(&err) {
            return Err(invalid);
        }
    }
    if table.fields.contains_key("args") {
        let args = table.get_array("args").ok_or(invalid)?;
        if args.len() > 6 || args.iter().any(|a| !ARG_KINDS.contains(&a.as_str())) {
            return Err(invalid);
        }
    }
    let handler = match table.get_str("handler") {
        Some(value) => value,
        None if !table.fields.contains_key("handler") => "",
        None => return Err(invalid),
    };
    if (handler.is_empty() && status == "implemented")
        || (!handler.is_empty() && !handler.split("::").all(abi_ident))
    {
        return Err(invalid);
    }
    let probe = format!("{arch}_probe");
    if (status == "implemented" || table.fields.contains_key(&probe))
        && !table
            .get_str(&probe)
            .is_some_and(|src| names_abi_probe(src, arch) && !src.starts_with("probe:graft-v1-"))
    {
        return Err(RegistryReason::UnsupportedAbiSource);
    }
    let key = format!("{arch}_nr");
    if matches!(status, "absent" | "refused") && !table.fields.contains_key(&key) {
        return Ok(None);
    }
    table.get_int(&key).map(Some).ok_or(invalid)
}

/// Clean-room ABI source check (plan §32.7).
/// Rejects omitted values, unknown schemes, and any Linux kernel source path.
pub fn is_permitted_abi_source(source: &str) -> bool {
    if !source.bytes().all(|b| b.is_ascii_graphic())
        || source.contains('\\')
        || source.contains("..")
    {
        return false;
    }
    if let Some(name) = source.strip_prefix(PROC_SOURCE) {
        return PROC_TIERS.iter().any(|(path, _)| *path == name);
    }
    let forbidden_in_suffix = [
        "linux/",
        "include/uapi",
        "torvalds/linux",
        "kernel.org/",
        "arch/x86",
        "arch/arm64",
        "/usr/include/",
        "glibc/",
    ];
    let permitted_prefixes = [
        "https://man7.org/linux/man-pages/",
        "man:",
        "posix:",
        "sysv-abi:",
        "arch-abi:",
        "libc-doc:",
        "conformance:",
        "probe:",
    ];
    for prefix in permitted_prefixes {
        if let Some(suffix) = source.strip_prefix(prefix) {
            let suffix = suffix.to_ascii_lowercase();
            return !suffix.is_empty()
                && !forbidden_in_suffix.iter().any(|bad| suffix.contains(bad));
        }
    }
    false
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrateFamily {
    KernelFrame,
    NucleusCapApi,
    NucleusInternal,
    Graft,
    Driver,
    SysOrSeam,
    ServiceOrTool,
    Lab,
    Reference,
    External,
}

fn classify_package(name: &str) -> CrateFamily {
    match name {
        "fos-reference" => CrateFamily::Reference,
        "fos-lab"
        | "fos-vlab"
        | "fos-refine"
        | "fos-mir-gate"
        | "fos-fuzz"
        | "fos-frm11"
        | "fos-simdev"
        | "fos-oracle-readiness" => CrateFamily::Lab,
        "fos-nucleus-cap-api" => CrateFamily::NucleusCapApi,
        "fos-frame-unwind" | "fos-drv-kit" => CrateFamily::SysOrSeam,
        "fos-frame" | "fos-frame-api" | "fos-frame-sync" | "fos-frame-mm" | "fos-frame-x86_64"
        | "fos-frame-aarch64" | "fos-frame-simd" | "fos-boot" => CrateFamily::KernelFrame,
        "fos-seam" | "fos-sys" | "fos-sys-mem" | "fos-sdk" | "fos-alloc" | "fos-kernels" => {
            CrateFamily::SysOrSeam
        }
        "fos-seam-hosted" | "fos-seam-hosted-ffi" | "registry-check" => CrateFamily::ServiceOrTool,
        n if n.starts_with("fos-frame-") => CrateFamily::KernelFrame,
        n if n.starts_with("fos-nucleus-") => CrateFamily::NucleusInternal,
        n if n.starts_with("fos-graft-") => CrateFamily::Graft,
        n if n.starts_with("fos-drv-") => CrateFamily::Driver,
        n if n.starts_with("fos-") || AUTHORIZED_DRIVER_HOSTS.contains(&n) => {
            CrateFamily::ServiceOrTool
        }
        _ => CrateFamily::External,
    }
}

/// Plan §32.1 dependency-edge matrix, independent of `rustc_driver`.
pub fn is_allowed_cargo_edge(from: &str, to: &str, kind: &str) -> bool {
    if !matches!(kind, "normal" | "dev" | "build") || from == to {
        return false;
    }
    // `registry-check` has zero dependencies outside `std` (C2 / §32.6).
    if from == "registry-check" {
        return false;
    }
    let src = classify_package(from);
    let dst = classify_package(to);
    match src {
        // fos-reference is completely standalone (§29.3, §32.1).
        CrateFamily::Reference => false,
        // Lab crates may depend on workspace subjects, fos-reference, and each other.
        CrateFamily::Lab => !matches!(dst, CrateFamily::External),
        // Kernel Frame crates depend only on each other.
        CrateFamily::KernelFrame => matches!(dst, CrateFamily::KernelFrame),
        // Nucleus consumes only safe Frame facade/API/sync and Nucleus crates.
        CrateFamily::NucleusCapApi | CrateFamily::NucleusInternal => {
            matches!(
                dst,
                CrateFamily::NucleusCapApi | CrateFamily::NucleusInternal
            ) || matches!(to, "fos-frame" | "fos-frame-api" | "fos-frame-sync")
        }
        // Graft consumes only fos-nucleus-cap-api and other Graft crates (FOS-INV-10).
        CrateFamily::Graft => matches!(dst, CrateFamily::NucleusCapApi | CrateFamily::Graft),
        // Drivers consume sys/sdk/drv-kit/seam and driver modules, never Nucleus, Frame, Lab or Reference.
        CrateFamily::Driver => matches!(dst, CrateFamily::SysOrSeam | CrateFamily::Driver),
        // Sys/Seam crates depend only on each other.
        CrateFamily::SysOrSeam => matches!(dst, CrateFamily::SysOrSeam),
        // Services and tools never depend on Nucleus internals, Frame internals, or fos-reference.
        // Shipped normal/build edges to Lab are forbidden; only the reviewed hosted test edge is dev-allowed.
        // Only authorized driver hosts may link `fos-drv-*` modules.
        CrateFamily::ServiceOrTool => {
            if matches!(
                dst,
                CrateFamily::KernelFrame | CrateFamily::NucleusInternal | CrateFamily::Reference
            ) {
                return false;
            }
            if matches!(dst, CrateFamily::Lab) {
                return from == "fos-seam-hosted" && to == "fos-lab" && kind == "dev";
            }
            if matches!(dst, CrateFamily::Driver) {
                return AUTHORIZED_DRIVER_HOSTS.contains(&from);
            }
            matches!(
                dst,
                CrateFamily::SysOrSeam | CrateFamily::ServiceOrTool | CrateFamily::NucleusCapApi
            )
        }
        CrateFamily::External => false,
    }
}

pub fn check_cargo_edges(edges: &[CargoEdgeObservation]) -> Result<(), RegistryFinding> {
    if edges.is_empty() {
        return Err(finding(
            RegistryGroup::Edges,
            1,
            "edges",
            RegistryReason::MissingFile,
        ));
    }
    let mut seen = BTreeSet::new();
    for (idx, edge) in edges.iter().enumerate() {
        let row = idx + 1;
        let key = format!("{}->{}:{}", edge.from, edge.to, edge.kind);
        if !seen.insert((&edge.from, &edge.to, &edge.kind)) {
            return Err(finding(
                RegistryGroup::Edges,
                row,
                key,
                RegistryReason::DuplicateId,
            ));
        }
        if !is_allowed_cargo_edge(&edge.from, &edge.to, &edge.kind) {
            return Err(finding(
                RegistryGroup::Edges,
                row,
                key,
                RegistryReason::ForbiddenCargoEdge,
            ));
        }
    }
    Ok(())
}

/// Scan a Rust source string for code-level `unsafe` tokens outside comments and literals.
/// Returns 1-based line numbers where `unsafe` appears as an identifier token.
pub fn scan_rust_unsafe_lines(source: &str) -> Vec<u64> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line: u64 = 1;
    let mut block_comment_depth: usize = 0;
    let mut hits = Vec::new();

    while i < len {
        let b = bytes[i];
        if block_comment_depth > 0 {
            if b == b'\n' {
                line += 1;
                i += 1;
            } else if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                i += 2;
            } else if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment start
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            block_comment_depth = 1;
            i += 2;
            continue;
        }
        // Raw string literal r#"..."#, br#"..."#, or cr#"..."#
        if (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r'))
            && let Some((end, added_lines)) = skip_raw_string(bytes, i)
        {
            i = end;
            line += added_lines;
            continue;
        }
        // Normal string literal "...", byte string b"...", or C-string c"..."
        if b == b'"' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"') {
            i += if b == b'"' { 1 } else { 2 };
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line += 1;
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Char or byte char literal (avoiding lifetimes like 'a)
        if b == b'\'' {
            if i + 3 < len && bytes[i + 1] == b'\\' {
                // Skip opening quote, backslash, and the escaped byte (handles '\'' and '\\').
                i += 3;
                while i < len && bytes[i] != b'\'' && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < len && bytes[i] == b'\'' {
                    i += 1;
                }
                continue;
            } else if i + 2 < len && bytes[i + 2] == b'\'' && bytes[i + 1] != b'\n' {
                i += 3;
                continue;
            }
        }
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &bytes[start..i];
            if ident == b"unsafe"
                || ((ident == b"global_asm" || ident == b"naked_asm") && followed_by_bang(bytes, i))
            {
                hits.push(line);
            }
            continue;
        }
        i += 1;
    }

    hits
}

fn followed_by_bang(bytes: &[u8], mut k: usize) -> bool {
    let len = bytes.len();
    while k < len {
        match bytes[k] {
            b' ' | b'\t' | b'\r' | b'\n' => k += 1,
            b'/' if k + 1 < len && bytes[k + 1] == b'/' => {
                k += 2;
                while k < len && bytes[k] != b'\n' {
                    k += 1;
                }
            }
            b'/' if k + 1 < len && bytes[k + 1] == b'*' => {
                let mut depth = 1usize;
                k += 2;
                while k < len && depth > 0 {
                    if bytes[k] == b'/' && k + 1 < len && bytes[k + 1] == b'*' {
                        depth += 1;
                        k += 2;
                    } else if bytes[k] == b'*' && k + 1 < len && bytes[k + 1] == b'/' {
                        depth -= 1;
                        k += 2;
                    } else {
                        k += 1;
                    }
                }
            }
            b'!' => return true,
            _ => return false,
        }
    }
    false
}

fn skip_raw_string(bytes: &[u8], start: usize) -> Option<(usize, u64)> {
    let mut j = start;
    if matches!(bytes.get(j), Some(b'b' | b'c')) {
        j += 1;
    }
    if bytes.get(j) != Some(&b'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    let mut lines = 0u64;
    while j < bytes.len() {
        if bytes[j] == b'\n' {
            lines += 1;
        }
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut matched = 0usize;
            while matched < hashes && bytes.get(k) == Some(&b'#') {
                matched += 1;
                k += 1;
            }
            if matched == hashes {
                return Some((k, lines));
            }
        }
        j += 1;
    }
    Some((bytes.len(), lines))
}

/// Validate all five active GOV.02 registries in memory, plus observed unsafe sites and Cargo edges.
/// Performs zero I/O; caller supplies all texts and observations.
pub fn check_registry_texts(
    texts: &RegistryTexts<'_>,
    unsafe_sites: &[UnsafeSiteObservation],
    edges: &[CargoEdgeObservation],
) -> Result<WorkspaceReport, RegistryFinding> {
    let inv_doc = parse_registry(
        texts.invariants,
        "invariants.toml",
        RegistryGroup::Invariants,
    )?;
    let allow_doc = parse_registry(
        texts.unsafe_crates,
        "unsafe-crates.toml",
        RegistryGroup::UnsafeCrates,
    )?;
    let ledger_doc = parse_registry(
        texts.unsafe_ledger,
        "unsafe_ledger.toml",
        RegistryGroup::UnsafeLedger,
    )?;
    let proof_doc = parse_registry(
        texts.proof_manifest,
        "proof_manifest.toml",
        RegistryGroup::ProofManifest,
    )?;
    let abi_doc = parse_registry(texts.linux_abi, "linux_abi.toml", RegistryGroup::LinuxAbi)?;
    for (doc, group, section) in [
        (&inv_doc, RegistryGroup::Invariants, "invariants"),
        (&allow_doc, RegistryGroup::UnsafeCrates, "crates"),
        (&ledger_doc, RegistryGroup::UnsafeLedger, "sites"),
        (&proof_doc, RegistryGroup::ProofManifest, "models"),
    ] {
        if doc.root.fields.len() != 1
            || !doc.tables.is_empty()
            || doc.arrays.keys().any(|key| key != section)
        {
            return Err(finding(
                group,
                1,
                section,
                RegistryReason::UnsupportedSchema,
            ));
        }
    }

    // 1. Validate invariants.toml rows and collect stable IDs.
    let inv_rows = inv_doc
        .arrays
        .get("invariants")
        .map_or(&[][..], Vec::as_slice);
    if inv_rows.is_empty() {
        return Err(finding(
            RegistryGroup::Invariants,
            1,
            "invariants",
            RegistryReason::MissingRequiredInvariant,
        ));
    }
    let checkers = REQUIRED_G0_INVARIANTS.iter().map(|r| r.checker).collect();
    let mut invariant_ids = BTreeSet::new();
    for (idx, table) in inv_rows.iter().enumerate() {
        let row = idx + 1;
        let id = req_non_empty(
            table,
            "id",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        if !invariant_ids.insert(id.to_owned()) {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }
        let class = req_non_empty(
            table,
            "class",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        if class != "safety" {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        let stage = req_non_empty(
            table,
            "required_from",
            RegistryGroup::Invariants,
            row,
            RegistryReason::InvalidStage,
        )?;
        if stage != "G0" {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::InvalidStage,
            ));
        }
        let owner = req_non_empty(
            table,
            "owner",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        let checker = req_non_empty(
            table,
            "checker",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        let emb = req_non_empty(
            table,
            "embedding",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        let Some(&binding) = REQUIRED_G0_INVARIANTS.iter().find(|r| r.id == id) else {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                "id",
                RegistryReason::ParseError,
            ));
        };
        check_binding(Invariant { id, owner, checker }, binding, &checkers).map_err(|fault| {
            let reason = match fault {
                Reason::WrongOwner => RegistryReason::WrongOwner,
                Reason::UnknownChecker => RegistryReason::UnknownChecker,
                Reason::WrongChecker => RegistryReason::WrongChecker,
                _ => RegistryReason::ParseError,
            };
            finding(RegistryGroup::Invariants, row, id, reason)
        })?;
        if emb
            != if id == "FOS-INV-01" {
                "Static"
            } else {
                "Simulated"
            }
        {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::EmbeddingMismatch,
            ));
        }
        let extensions: &[&str] = match id {
            "FOS-INV-01" => &["FRM.11"],
            "FOS-INV-04" => &["NUC.20"],
            _ => &[],
        };
        if !table
            .get_array("extended_by")
            .is_some_and(|a| a == extensions)
        {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
    }

    // 2. Validate unsafe-crates.toml allowlist (exact target tuple, no facades, no wildcards).
    let allow_rows = allow_doc
        .arrays
        .get("crates")
        .map_or(&[][..], Vec::as_slice);
    if allow_rows.is_empty() {
        return Err(finding(
            RegistryGroup::UnsafeCrates,
            1,
            "crates",
            RegistryReason::ForbiddenAllowlistEntry,
        ));
    }
    let mut admitted_targets = BTreeSet::new();
    for (idx, table) in allow_rows.iter().enumerate() {
        let row = idx + 1;
        let pkg = req_non_empty(
            table,
            "package",
            RegistryGroup::UnsafeCrates,
            row,
            RegistryReason::ParseError,
        )?;
        let kind = req_non_empty(
            table,
            "target_kind",
            RegistryGroup::UnsafeCrates,
            row,
            RegistryReason::ParseError,
        )?;
        let name = req_non_empty(
            table,
            "target_name",
            RegistryGroup::UnsafeCrates,
            row,
            RegistryReason::ParseError,
        )?;
        let cat = req_non_empty(
            table,
            "category",
            RegistryGroup::UnsafeCrates,
            row,
            RegistryReason::ParseError,
        )?;
        req_non_empty(
            table,
            "reason",
            RegistryGroup::UnsafeCrates,
            row,
            RegistryReason::ParseError,
        )?;
        let default_name = if kind == "lib" {
            pkg.replace('-', "_")
        } else {
            pkg.to_owned()
        };
        if name != default_name || !BOUNDARIES.contains(&(pkg, kind, cat)) {
            return Err(finding(
                RegistryGroup::UnsafeCrates,
                row,
                pkg,
                RegistryReason::ForbiddenAllowlistEntry,
            ));
        }
        let target_key = (pkg.to_owned(), kind.to_owned(), name.to_owned());
        if !admitted_targets.insert(target_key) {
            return Err(finding(
                RegistryGroup::UnsafeCrates,
                row,
                format!("{pkg}/{kind}/{name}"),
                RegistryReason::DuplicateId,
            ));
        }
    }

    if admitted_targets.len() != BOUNDARIES.len() {
        return Err(finding(
            RegistryGroup::UnsafeCrates,
            1,
            "crates",
            RegistryReason::ForbiddenAllowlistEntry,
        ));
    }

    // 3. Validate unsafe_ledger.toml site rows and cross-references.
    type SiteCoord = (String, String, String, String, u64);
    let ledger_rows = ledger_doc
        .arrays
        .get("sites")
        .map_or(&[][..], Vec::as_slice);
    let mut site_ids = BTreeSet::new();
    let mut ledger_sites: BTreeMap<SiteCoord, (usize, String)> = BTreeMap::new();
    for (idx, table) in ledger_rows.iter().enumerate() {
        let row = idx + 1;
        let id = req_non_empty(
            table,
            "id",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        let pkg = req_non_empty(
            table,
            "package",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        let kind = req_non_empty(
            table,
            "target_kind",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        let name = req_non_empty(
            table,
            "target_name",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        let path = req_non_empty(
            table,
            "path",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        let line = table.get_int("line").filter(|&n| n >= 1).ok_or_else(|| {
            finding(
                RegistryGroup::UnsafeLedger,
                row,
                id,
                RegistryReason::IncompleteLedgerRow,
            )
        })?;
        let inv = req_non_empty(
            table,
            "invariant",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        req_non_empty(
            table,
            "safety_invariant",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        req_non_empty(
            table,
            "evidence",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        req_non_empty(
            table,
            "fallback",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        req_non_empty(
            table,
            "no_claim",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
        if !site_ids.insert(id.to_owned()) {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }
        let target_key = (pkg.to_owned(), kind.to_owned(), name.to_owned());
        if !admitted_targets.contains(&target_key) {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                row,
                format!("{pkg}/{kind}/{name}"),
                RegistryReason::OrphanLedgerRow,
            ));
        }
        if !invariant_ids.contains(inv) {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                row,
                format!("{id}:{inv}"),
                RegistryReason::MissingInvariantRef,
            ));
        }
        let coord = (
            pkg.to_owned(),
            kind.to_owned(),
            name.to_owned(),
            path.to_owned(),
            line,
        );
        if ledger_sites.insert(coord, (row, id.to_owned())).is_some() {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }
    }

    // 4. Validate proof_manifest.toml models, owners, stages, invariant refs, and G0 subjects.
    let model_rows = proof_doc
        .arrays
        .get("models")
        .map_or(&[][..], Vec::as_slice);
    let mut seen_model_ids = BTreeSet::new();
    let mut seen_subjects: BTreeMap<(String, String, String), (usize, String)> = BTreeMap::new();
    for (idx, table) in model_rows.iter().enumerate() {
        let row = idx + 1;
        let id = req_non_empty(
            table,
            "id",
            RegistryGroup::ProofManifest,
            row,
            RegistryReason::ParseError,
        )?;
        if !seen_model_ids.insert(id.to_owned()) {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }
        let task = req_non_empty(
            table,
            "task",
            RegistryGroup::ProofManifest,
            row,
            RegistryReason::ParseError,
        )?;
        let due_gate = req_non_empty(
            table,
            "due_gate",
            RegistryGroup::ProofManifest,
            row,
            RegistryReason::InvalidStage,
        )?;
        if !VALID_STAGES.contains(&due_gate) {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                id,
                RegistryReason::InvalidStage,
            ));
        }
        let receipt_gate = req_non_empty(
            table,
            "receipt_gate",
            RegistryGroup::ProofManifest,
            row,
            RegistryReason::InvalidStage,
        )?;
        if !VALID_STAGES.contains(&receipt_gate) {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                id,
                RegistryReason::InvalidStage,
            ));
        }
        let owner = match table.get_str("owner") {
            Some(v) if !v.trim().is_empty() => v,
            _ => {
                return Err(finding(
                    RegistryGroup::ProofManifest,
                    row,
                    id,
                    RegistryReason::MissingModelOwner,
                ));
            }
        };
        if receipt_gate != due_gate {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                id,
                RegistryReason::LateGateReceipt,
            ));
        }
        let tool = req_non_empty(
            table,
            "tool",
            RegistryGroup::ProofManifest,
            row,
            RegistryReason::ParseError,
        )?;
        let status = req_non_empty(
            table,
            "receipt_status",
            RegistryGroup::ProofManifest,
            row,
            RegistryReason::ParseError,
        )?;
        // Schema 1 registers subjects only. It has no LAB.10 proof receipts.
        if status != "pending" || tool != "TLA+" {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        let refs = table
            .get_array("invariants")
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                finding(
                    RegistryGroup::ProofManifest,
                    row,
                    id,
                    RegistryReason::MissingInvariantRef,
                )
            })?;
        for inv_ref in refs {
            if !invariant_ids.contains(inv_ref) {
                return Err(finding(
                    RegistryGroup::ProofManifest,
                    row,
                    format!("{id}:{inv_ref}"),
                    RegistryReason::MissingInvariantRef,
                ));
            }
        }
        let required_refs: &[&str] = match id {
            "M1" => &["FOS-INV-04", "FOS-INV-06", "FOS-INV-07"],
            "M2" => &["FOS-INV-02", "FOS-INV-03"],
            _ => {
                return Err(finding(
                    RegistryGroup::ProofManifest,
                    row,
                    "id",
                    RegistryReason::MissingModelSubject,
                ));
            }
        };
        for required in required_refs {
            if !refs.iter().any(|r| r == required) {
                return Err(finding(
                    RegistryGroup::ProofManifest,
                    row,
                    format!("{id}:{required}"),
                    RegistryReason::MissingInvariantRef,
                ));
            }
        }
        if refs.len() != required_refs.len()
            || !REQUIRED_G0_MODELS
                .iter()
                .any(|&(m, t, g, _)| (m, t, g) == (id, task, due_gate))
        {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                format!("{id}/{task}/{due_gate}"),
                RegistryReason::ParseError,
            ));
        }
        let subj_key = (id.to_owned(), task.to_owned(), due_gate.to_owned());
        if seen_subjects
            .insert(subj_key, (row, owner.to_owned()))
            .is_some()
        {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                format!("{id}/{task}/{due_gate}"),
                RegistryReason::DuplicateId,
            ));
        }
    }
    for (idx, &(model, task, gate, expected_owner)) in REQUIRED_G0_MODELS.iter().enumerate() {
        let key = (model.to_owned(), task.to_owned(), gate.to_owned());
        match seen_subjects.get(&key) {
            None => {
                return Err(finding(
                    RegistryGroup::ProofManifest,
                    idx + 1,
                    format!("{model}/{task}/{gate}"),
                    RegistryReason::MissingModelSubject,
                ));
            }
            Some((row, owner)) if owner != expected_owner => {
                return Err(finding(
                    RegistryGroup::ProofManifest,
                    *row,
                    model,
                    RegistryReason::WrongModelOwner,
                ));
            }
            Some(_) => {}
        }
    }

    // 5. Verify complete required G0 Appendix C invariant set.
    for (idx, &required) in REQUIRED_G0_INVARIANTS.iter().enumerate() {
        if !invariant_ids.contains(required.id) {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                required.id,
                RegistryReason::MissingRequiredInvariant,
            ));
        }
    }

    // 6. Validate linux_abi.toml clean-room provenance (plan §32.7).
    if !abi_doc.tables.get("policy").is_some_and(|policy| {
        policy.fields.len() == 5
            && policy.get_str("unknown_after_filter") == Some("absent:ENOSYS")
            && policy.get_str("missing_path") == Some("absent:ENOENT")
            && policy.get_str("hidden_device") == Some("/dev/kvm")
            && policy.get_int("hidden_tier") == Some(4)
            && policy.get_str("hidden_result") == Some("refused:ENOENT")
    }) || abi_doc.root.fields.len() != 2
        || abi_doc.root.get_str("reference") != Some("graft-v1")
        || abi_doc
            .tables
            .keys()
            .any(|k| k != "policy" && !k.starts_with("paths."))
    {
        return Err(finding(
            RegistryGroup::LinuxAbi,
            1,
            "policy",
            RegistryReason::ParseError,
        ));
    }
    let abi_paths: Vec<(&str, &Table)> = abi_doc
        .tables
        .iter()
        .filter_map(|(k, v)| k.strip_prefix("paths.").map(|name| (name, v)))
        .collect();
    if abi_paths.is_empty() {
        return Err(finding(
            RegistryGroup::LinuxAbi,
            1,
            "paths",
            RegistryReason::MissingAbiSource,
        ));
    }
    for (idx, (name, table)) in abi_paths.iter().enumerate() {
        let row = idx + 1;
        let tier = table.get_int("tier").ok_or_else(|| {
            finding(
                RegistryGroup::LinuxAbi,
                row,
                *name,
                RegistryReason::ParseError,
            )
        })?;
        if !PROC_TIERS.contains(&(*name, tier)) {
            return Err(finding(
                RegistryGroup::LinuxAbi,
                row,
                *name,
                RegistryReason::ParseError,
            ));
        }
        for arch in ABI_ARCHES {
            let key = format!("{name}:{arch}");
            let Some(src) = table.get_str(arch).filter(|s| !s.trim().is_empty()) else {
                return Err(finding(
                    RegistryGroup::LinuxAbi,
                    row,
                    key,
                    RegistryReason::MissingAbiSource,
                ));
            };
            if src.strip_prefix(PROC_SOURCE) != Some(*name) || !is_permitted_abi_source(src) {
                return Err(finding(
                    RegistryGroup::LinuxAbi,
                    row,
                    key,
                    RegistryReason::UnsupportedAbiSource,
                ));
            }
        }
        if table.fields.len() != 1 + ABI_ARCHES.len() {
            return Err(finding(
                RegistryGroup::LinuxAbi,
                row,
                *name,
                RegistryReason::UnsupportedSchema,
            ));
        }
    }

    if abi_paths.len() != PROC_TIERS.len() {
        return Err(finding(
            RegistryGroup::LinuxAbi,
            1,
            "paths",
            RegistryReason::MissingAbiSource,
        ));
    }
    for (section, rows) in &abi_doc.arrays {
        if !matches!(section.as_str(), "syscalls" | "flags" | "layouts") {
            return Err(finding(
                RegistryGroup::LinuxAbi,
                1,
                "section",
                RegistryReason::UnsupportedSchema,
            ));
        }
        let mut facts = BTreeSet::new();
        let mut symbols = BTreeMap::new();
        let mut numbers = BTreeSet::new();
        let mut records = BTreeMap::new();
        for (idx, table) in rows.iter().enumerate() {
            let row = idx + 1;
            for arch in ABI_ARCHES {
                let key = format!("{section}:{arch}");
                let Some(src) = table
                    .get_str(&format!("{arch}_source"))
                    .filter(|s| !s.trim().is_empty())
                else {
                    return Err(finding(
                        RegistryGroup::LinuxAbi,
                        row,
                        key,
                        RegistryReason::MissingAbiSource,
                    ));
                };
                if !is_permitted_abi_source(src)
                    || src.starts_with(PROC_SOURCE)
                    || (src.starts_with("probe:") && !names_abi_probe(src, arch))
                    || (section == "layouts" && !src.starts_with("probe:sentinel-"))
                {
                    return Err(finding(
                        RegistryGroup::LinuxAbi,
                        row,
                        key,
                        RegistryReason::UnsupportedAbiSource,
                    ));
                }
            }
            let fail = |reason| finding(RegistryGroup::LinuxAbi, row, section, reason);
            let invalid = || fail(RegistryReason::ParseError);
            let field = |key| {
                table
                    .get_str(key)
                    .filter(|s| abi_ident(s))
                    .ok_or_else(invalid)
            };
            let name = field("name")?;
            if (section != "syscalls" || !GRAFT_STEPS.contains(&name))
                && ABI_ARCHES.iter().any(|arch| {
                    table
                        .get_str(&format!("{arch}_source"))
                        .is_some_and(|src| src.starts_with("probe:graft-v1-"))
                })
            {
                return Err(fail(RegistryReason::UnsupportedAbiSource));
            }
            let subkey = match section.as_str() {
                "flags" => field("group")?,
                "layouts" => field("field")?,
                _ => "",
            };
            if !facts.insert((name, subkey)) {
                return Err(fail(RegistryReason::DuplicateId));
            }
            // Match the generator's actual symbol, including joins and case folding.
            let symbol = match section.as_str() {
                "flags" => format!("{subkey}_{name}"),
                "layouts" => format!("{name}_{subkey}"),
                _ => name.to_owned(),
            }
            .to_ascii_uppercase();
            let emitted = symbols.entry(symbol).or_insert([false; ABI_ARCHES.len()]);
            for (arch, present) in ABI_ARCHES.into_iter().zip(emitted) {
                let int = |key| table.get_int(&format!("{arch}_{key}")).ok_or_else(invalid);
                match section.as_str() {
                    "flags" => {
                        let val_key = format!("{arch}_value");
                        if ABSENT_GROUPS.contains(&(arch, subkey))
                            && !table.fields.contains_key(&val_key)
                        {
                            if table
                                .get_str(&format!("{arch}_source"))
                                .is_some_and(|s| s.starts_with("probe:constants-"))
                            {
                                return Err(fail(RegistryReason::UnsupportedAbiSource));
                            }
                            continue;
                        }
                        if SIGNED_FLAG_GROUPS.contains(&subkey) {
                            let v = table.get_i64(&val_key).ok_or_else(invalid)?;
                            if !(i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&v) {
                                return Err(invalid());
                            }
                        } else {
                            int("value")?;
                        }
                    }
                    "layouts" => {
                        let offset = int("offset")?;
                        let (stride, align) = (int("stride")?, int("align")?);
                        let shape = (stride, align);
                        if offset >= stride
                            || !align.is_power_of_two()
                            || !stride.is_multiple_of(align)
                            || *records.entry((arch, name)).or_insert(shape) != shape
                        {
                            return Err(invalid());
                        }
                    }
                    _ => {
                        let Some(number) = syscall_number(table, arch).map_err(fail)? else {
                            continue;
                        };
                        if !numbers.insert((arch, number)) {
                            return Err(fail(RegistryReason::DuplicateId));
                        }
                    }
                }
                if *present {
                    return Err(fail(RegistryReason::DuplicateId));
                }
                *present = true;
            }
        }
    }

    check_linux_observations(&abi_doc, texts.linux_observations)?;
    check_linux_layouts(&abi_doc, texts.linux_layouts)?;
    check_linux_constants(&abi_doc, texts.linux_constants)?;
    check_linux_census(&abi_doc, texts.linux_census)?;

    // 7. Cross-check observed unsafe sites against exact admitted targets and ledger rows (fos-fn3).
    let mut matched_ledger = BTreeSet::new();
    for (idx, site) in unsafe_sites.iter().enumerate() {
        let row = idx + 1;
        let target_label = format!("{}/{}/{}", site.package, site.target_kind, site.target_name);
        let target_key = (
            site.package.clone(),
            site.target_kind.clone(),
            site.target_name.clone(),
        );
        if !admitted_targets.contains(&target_key) {
            return Err(finding(
                RegistryGroup::Targets,
                row,
                target_label,
                RegistryReason::DisallowedUnsafeTarget,
            ));
        }
        let coord = (
            site.package.clone(),
            site.target_kind.clone(),
            site.target_name.clone(),
            site.path.clone(),
            site.line,
        );
        if !ledger_sites.contains_key(&coord) {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                row,
                format!("{target_label}:{}:{}", site.path, site.line),
                RegistryReason::UnledgeredUnsafeSite,
            ));
        }
        if !matched_ledger.insert(coord) {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                row,
                target_label,
                RegistryReason::DuplicateId,
            ));
        }
    }
    // Reject stale ledger rows whose site was not observed (1:1 correspondence).
    for (coord, (row, id)) in &ledger_sites {
        if !matched_ledger.contains(coord) {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                *row,
                id.as_str(),
                RegistryReason::StaleLedgerRow,
            ));
        }
    }

    // 8. Enforce plan §32.1 dependency-edge policy (fos-7nn).
    check_cargo_edges(edges)?;

    Ok(WorkspaceReport {
        invariants: invariant_ids.len(),
        allowlist: admitted_targets.len(),
        ledger_sites: ledger_sites.len(),
        models: seen_subjects.len(),
        abi_paths: abi_paths.len(),
        unsafe_sites: unsafe_sites.len(),
        edges: edges.len(),
    })
}

/// Validate `registries/claims.toml` in memory against supplied gate-lane observations (REL.02 / C5).
/// Performs zero I/O; rejects missing gate results, embedding promotion (e.g. Hosted as Native),
/// stale commits, unledgered performance measurements, and invalid `[TARGET]` entries.
pub fn check_claims_text(
    claims_toml: &str,
    expected_commit: &str,
    gate_lanes: &[GateLaneObservation],
) -> Result<ClaimsReport, RegistryFinding> {
    let doc = parse_registry(claims_toml, "claims.toml", RegistryGroup::Claims)?;
    let claim_rows = doc.arrays.get("claims").map_or(&[][..], Vec::as_slice);
    if claim_rows.is_empty() {
        return Err(finding(
            RegistryGroup::Claims,
            1,
            "claims",
            RegistryReason::ParseError,
        ));
    }

    if expected_commit.len() != 40 || !expected_commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(finding(
            RegistryGroup::Claims,
            1,
            "commit",
            RegistryReason::StaleCommit,
        ));
    }
    let mut lanes = BTreeMap::new();
    for (idx, lane) in gate_lanes.iter().enumerate() {
        if lanes.insert(lane.lane.as_str(), lane).is_some() {
            return Err(finding(
                RegistryGroup::Claims,
                idx + 1,
                "lane",
                RegistryReason::DuplicateId,
            ));
        }
    }

    let mut seen_ids = BTreeSet::new();
    let mut unrun_count = 0usize;
    for (idx, table) in claim_rows.iter().enumerate() {
        let row = idx + 1;
        let id = req_non_empty(
            table,
            "id",
            RegistryGroup::Claims,
            row,
            RegistryReason::ParseError,
        )?;
        if !seen_ids.insert(id.to_owned()) {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }
        let kind = req_non_empty(
            table,
            "kind",
            RegistryGroup::Claims,
            row,
            RegistryReason::ParseError,
        )?;
        if !matches!(kind, "capability" | "performance") {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        let state = req_non_empty(
            table,
            "state",
            RegistryGroup::Claims,
            row,
            RegistryReason::ParseError,
        )?;
        if !matches!(
            state,
            "designed" | "in the lab" | "hosted" | "native" | "gated"
        ) {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        let embedding = req_non_empty(
            table,
            "embedding",
            RegistryGroup::Claims,
            row,
            RegistryReason::ParseError,
        )?;
        if !matches!(
            embedding,
            "Static"
                | "Simulated"
                | "Hosted"
                | "Hosted+Simulated"
                | "Native"
                | "Contract"
                | "Formal"
        ) {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        let rung = req_non_empty(
            table,
            "rung",
            RegistryGroup::Claims,
            row,
            RegistryReason::ParseError,
        )?;
        if !matches!(rung, "V0" | "V1" | "V2" | "V3" | "V4" | "V5" | "V6" | "V7") {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        let lane = req_non_empty(
            table,
            "gate_lane",
            RegistryGroup::Claims,
            row,
            RegistryReason::ParseError,
        )?;
        req_non_empty(
            table,
            "capability",
            RegistryGroup::Claims,
            row,
            RegistryReason::ParseError,
        )?;
        let status = req_non_empty(
            table,
            "evidence_status",
            RegistryGroup::Claims,
            row,
            RegistryReason::ParseError,
        )?;
        if !matches!(status, "passed" | "failed" | "did not run") {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        let Some(commit) = table.get_str("ledger_commit") else {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::ParseError,
            ));
        };
        let Some(ledger_row) = table.get_str("ledger_row") else {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::ParseError,
            ));
        };

        if kind == "performance" && ledger_row.trim().is_empty() {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::UnledgeredMeasurement,
            ));
        }
        if status == "did not run" {
            unrun_count += 1;
        }
        if state != "designed" {
            if status != "passed" {
                return Err(finding(
                    RegistryGroup::Claims,
                    row,
                    id,
                    RegistryReason::MissingGateResult,
                ));
            }
            if commit != expected_commit {
                return Err(finding(
                    RegistryGroup::Claims,
                    row,
                    id,
                    RegistryReason::StaleCommit,
                ));
            }
            if (state == "native" && embedding != "Native")
                || (state == "hosted" && !matches!(embedding, "Hosted" | "Hosted+Simulated"))
                || (state == "in the lab" && !matches!(embedding, "Simulated" | "Static"))
            {
                return Err(finding(
                    RegistryGroup::Claims,
                    row,
                    id,
                    RegistryReason::EmbeddingMismatch,
                ));
            }
            let Some(obs) = lanes.get(lane) else {
                return Err(finding(
                    RegistryGroup::Claims,
                    row,
                    id,
                    RegistryReason::MissingGateResult,
                ));
            };
            if obs.verdict != "passed" {
                return Err(finding(
                    RegistryGroup::Claims,
                    row,
                    id,
                    RegistryReason::MissingGateResult,
                ));
            }
            if obs.embedding != embedding {
                return Err(finding(
                    RegistryGroup::Claims,
                    row,
                    id,
                    RegistryReason::EmbeddingMismatch,
                ));
            }
            if obs.commit != expected_commit {
                return Err(finding(
                    RegistryGroup::Claims,
                    row,
                    id,
                    RegistryReason::StaleCommit,
                ));
            }
        } else if status == "passed" {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::MissingGateResult,
            ));
        }
    }

    let target_rows = doc.arrays.get("targets").map_or(&[][..], Vec::as_slice);
    let mut seen_targets = BTreeSet::new();
    for (idx, table) in target_rows.iter().enumerate() {
        let row = idx + 1;
        let id = req_non_empty(
            table,
            "id",
            RegistryGroup::Claims,
            row,
            RegistryReason::InvalidTargetClaim,
        )?;
        if !seen_targets.insert(id.to_owned()) {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }
        let label = req_non_empty(
            table,
            "label",
            RegistryGroup::Claims,
            row,
            RegistryReason::InvalidTargetClaim,
        )?;
        let gate = req_non_empty(
            table,
            "gate",
            RegistryGroup::Claims,
            row,
            RegistryReason::InvalidTargetClaim,
        )?;
        req_non_empty(
            table,
            "comparison_cell",
            RegistryGroup::Claims,
            row,
            RegistryReason::InvalidTargetClaim,
        )?;
        if !label.contains("[TARGET]")
            || !VALID_STAGES.contains(&gate)
            || table.get_bool("measured") != Some(false)
        {
            return Err(finding(
                RegistryGroup::Claims,
                row,
                id,
                RegistryReason::InvalidTargetClaim,
            ));
        }
    }

    Ok(ClaimsReport {
        claims: claim_rows.len(),
        targets: target_rows.len(),
        unrun: unrun_count,
    })
}

/// One observed transitive dependency edge in a permitted GOV.06 family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepClosureObservation {
    pub decision_id: String,
    pub root_crate: String,
    pub transitive_crate: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DepsReport {
    pub decisions: usize,
    pub decided: usize,
    pub open: usize,
    pub tools: usize,
    pub closure_edges: usize,
}

/// Verified build-time tool fields extracted from a GOV.09 G2 GenMC JSON record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenmcRecordTools {
    pub schema: u64,
    pub genmc: String,
    pub genmc_llvm: String,
    pub proof_rustc: String,
    pub proof_llvm: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenmcToolsReport {
    pub matched_tools: usize,
    pub decided_tools: usize,
    pub open_tools: usize,
}

const DEV_TOOL_AREA: &str = "dev-tool";

const REQUIRED_GOV06_AREAS: &[&str] = &[
    "kernel-crypto",
    "service-crypto",
    "certificates",
    "compression",
    "serialization",
    "fonts",
    "codecs",
    "shader-frontend",
];

fn is_valid_crate_ident(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !name.starts_with('-')
}

fn is_valid_tool_ident(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !name.starts_with('-')
}

fn is_placeholder_value(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    lower.is_empty() || lower.starts_with("pending") || lower.starts_with("todo") || lower == "tbd"
}

fn is_valid_llvm_version(val: &str) -> bool {
    if val.is_empty() || val.len() > 32 {
        return false;
    }
    let mut count = 0usize;
    for part in val.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    (1..=4).contains(&count)
}

fn llvm_major(val: &str) -> &str {
    val.split('.').next().unwrap_or("")
}

fn is_valid_hex64(val: &str) -> bool {
    val.len() == 64
        && val
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_tool_source(val: &str) -> bool {
    val.starts_with("https://")
        && val.len() > "https://".len()
        && !val
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
}

fn is_tokio_ecosystem_crate(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "tokio"
        || lower.starts_with("tokio-")
        || lower.starts_with("tokio_")
        || lower == "hyper-util"
        || lower == "tower-http"
        || lower == "axum"
}

fn is_valid_iso_date(date: &str) -> bool {
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits_ok = b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit);
    if !digits_ok {
        return false;
    }
    let month: u32 = date[5..7].parse().unwrap_or(0);
    let day: u32 = date[8..10].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

struct ParsedDepDecision {
    scope: String,
    decided: bool,
    admitted: BTreeSet<String>,
    closure: BTreeSet<String>,
}

struct ParsedDevTool {
    row: usize,
    id: String,
    pin: String,
    llvm: String,
    decided: bool,
}

fn parse_and_validate_deps(
    text: &str,
    observed: &[DepClosureObservation],
) -> Result<(DepsReport, BTreeMap<String, ParsedDevTool>), RegistryFinding> {
    let doc = parse_registry(text, "deps.toml", RegistryGroup::Deps)?;

    let rows = doc
        .arrays
        .get("decisions")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            finding(
                RegistryGroup::Deps,
                1,
                "decisions",
                RegistryReason::MissingRequiredArea,
            )
        })?;

    let mut seen_ids = BTreeSet::new();
    let mut seen_areas = BTreeSet::new();
    let mut by_id: BTreeMap<String, ParsedDepDecision> = BTreeMap::new();
    let mut dev_tools: BTreeMap<String, ParsedDevTool> = BTreeMap::new();
    let mut decided_count = 0usize;
    let mut open_count = 0usize;

    for (idx, table) in rows.iter().enumerate() {
        let row = idx + 1;
        let id = req_non_empty(
            table,
            "id",
            RegistryGroup::Deps,
            row,
            RegistryReason::ParseError,
        )?;
        if !seen_ids.insert(id.to_owned()) {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }

        let area = req_non_empty(
            table,
            "area",
            RegistryGroup::Deps,
            row,
            RegistryReason::UnknownArea,
        )?;
        let is_dev_tool = area == DEV_TOOL_AREA;
        if !is_dev_tool {
            if !REQUIRED_GOV06_AREAS.contains(&area) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    area,
                    RegistryReason::UnknownArea,
                ));
            }
            if !seen_areas.insert(area.to_owned()) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    area,
                    RegistryReason::DuplicateId,
                ));
            }
        }

        req_non_empty(
            table,
            "need",
            RegistryGroup::Deps,
            row,
            RegistryReason::ParseError,
        )?;
        req_non_empty(
            table,
            "why_no_suite",
            RegistryGroup::Deps,
            row,
            RegistryReason::ParseError,
        )?;
        let unsafe_digest = req_non_empty(
            table,
            "unsafe_digest",
            RegistryGroup::Deps,
            row,
            RegistryReason::ParseError,
        )?;
        req_non_empty(
            table,
            "removal_path",
            RegistryGroup::Deps,
            row,
            RegistryReason::ParseError,
        )?;
        req_non_empty(
            table,
            "plan_ref",
            RegistryGroup::Deps,
            row,
            RegistryReason::ParseError,
        )?;

        let scope = req_non_empty(
            table,
            "scope",
            RegistryGroup::Deps,
            row,
            RegistryReason::ParseError,
        )?;
        if !matches!(scope, "kernel" | "service" | "confined-helper" | "tool") {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }

        let dev_tool_fields = if is_dev_tool {
            if scope != "tool" || table.get_bool("ships") != Some(false) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::InvalidToolRow,
                ));
            }
            let tool = table.get_str("tool").unwrap_or("").trim();
            let pin = table.get_str("pin").unwrap_or("").trim();
            let llvm = table.get_str("llvm").unwrap_or("").trim();
            let source = table.get_str("source").unwrap_or("").trim();
            // Pin the TLC jar separately from the tools that consume LLVM IR.
            let valid_runtime = if tool == "tlc" || id == "DEP-TOOL-TLC" {
                tool == "tlc"
                    && id == "DEP-TOOL-TLC"
                    && !table.fields.contains_key("llvm")
                    && table.get_str("jar_sha256").is_some_and(is_valid_hex64)
            } else {
                is_valid_llvm_version(llvm) && !table.fields.contains_key("jar_sha256")
            };
            if !is_valid_tool_ident(tool)
                || is_placeholder_value(pin)
                || pin.bytes().any(|b| b < 0x20 || b == 0x7f)
                || !valid_runtime
                || !is_valid_tool_source(source)
            {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::InvalidToolRow,
                ));
            }
            if dev_tools.contains_key(tool) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    tool,
                    RegistryReason::DuplicateId,
                ));
            }
            Some((tool.to_owned(), pin.to_owned(), llvm.to_owned()))
        } else {
            None
        };

        let Some(no_c) = table.get_bool("no_c") else {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::ParseError,
            ));
        };
        let c_permitted = scope == "confined-helper" || (is_dev_tool && scope == "tool");
        if !no_c && !c_permitted {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::ForbiddenNativeC,
            ));
        }

        let status = req_non_empty(
            table,
            "status",
            RegistryGroup::Deps,
            row,
            RegistryReason::ParseError,
        )?;
        let is_decided = match status {
            "decided" => {
                let reviewer = table.get_str("reviewer").unwrap_or("").trim();
                let evidence = table.get_str("review_evidence").unwrap_or("").trim();
                if reviewer.is_empty() || evidence.is_empty() {
                    return Err(finding(
                        RegistryGroup::Deps,
                        row,
                        id,
                        RegistryReason::MissingReviewer,
                    ));
                }
                if is_placeholder_value(unsafe_digest) {
                    return Err(finding(
                        RegistryGroup::Deps,
                        row,
                        id,
                        RegistryReason::InvalidClosureSpec,
                    ));
                }
                decided_count += 1;
                true
            }
            "open" => {
                let owner = table.get_str("owner").unwrap_or("").trim();
                let due = table.get_str("review_due").unwrap_or("").trim();
                let gate = table.get_str("deciding_gate").unwrap_or("").trim();
                if owner.is_empty() || !is_valid_iso_date(due) || !VALID_STAGES.contains(&gate) {
                    return Err(finding(
                        RegistryGroup::Deps,
                        row,
                        id,
                        RegistryReason::MissingOpenMetadata,
                    ));
                }
                open_count += 1;
                false
            }
            _ => {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::ParseError,
                ));
            }
        };

        let Some(admitted_arr) = table.get_array("admitted_crates") else {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::InvalidClosureSpec,
            ));
        };
        let Some(closure_arr) = table.get_array("transitive_closure") else {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::InvalidClosureSpec,
            ));
        };

        let mut admitted = BTreeSet::new();
        for c in admitted_arr {
            if !is_valid_crate_ident(c) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::InvalidClosureSpec,
                ));
            }
            if is_tokio_ecosystem_crate(c) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    format!("{id}/{c}"),
                    RegistryReason::ForbiddenTokioCrate,
                ));
            }
            admitted.insert(c.clone());
        }

        let mut closure = BTreeSet::new();
        for c in closure_arr {
            if !is_valid_crate_ident(c) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::InvalidClosureSpec,
                ));
            }
            if is_tokio_ecosystem_crate(c) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    format!("{id}/{c}"),
                    RegistryReason::ForbiddenTokioCrate,
                ));
            }
            closure.insert(c.clone());
        }

        if scope == "kernel" && (!admitted.is_empty() || !closure.is_empty()) {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::KernelExternalCrate,
            ));
        }

        if is_dev_tool && (!admitted.is_empty() || !closure.is_empty()) {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::InvalidClosureSpec,
            ));
        }

        if !is_decided && (!admitted.is_empty() || !closure.is_empty()) {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::UnreviewedTransitiveDep,
            ));
        }

        for c in &admitted {
            if !closure.contains(c) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    format!("{id}/{c}"),
                    RegistryReason::InvalidClosureSpec,
                ));
            }
        }

        if let Some((tool, pin, llvm)) = dev_tool_fields {
            dev_tools.insert(
                tool,
                ParsedDevTool {
                    row,
                    id: id.to_owned(),
                    pin,
                    llvm,
                    decided: is_decided,
                },
            );
        }

        by_id.insert(
            id.to_owned(),
            ParsedDepDecision {
                scope: scope.to_owned(),
                decided: is_decided,
                admitted,
                closure,
            },
        );
    }

    for &required_area in REQUIRED_GOV06_AREAS {
        if !seen_areas.contains(required_area) {
            return Err(finding(
                RegistryGroup::Deps,
                0,
                required_area,
                RegistryReason::MissingRequiredArea,
            ));
        }
    }

    for (idx, obs) in observed.iter().enumerate() {
        let row = idx + 1;
        if is_tokio_ecosystem_crate(&obs.root_crate) {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                format!("{}/{}", obs.decision_id, obs.root_crate),
                RegistryReason::ForbiddenTokioCrate,
            ));
        }
        if is_tokio_ecosystem_crate(&obs.transitive_crate) {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                format!("{}/{}", obs.decision_id, obs.transitive_crate),
                RegistryReason::ForbiddenTokioCrate,
            ));
        }
        let Some(decision) = by_id.get(&obs.decision_id) else {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                format!("{}/{}", obs.decision_id, obs.transitive_crate),
                RegistryReason::UnreviewedTransitiveDep,
            ));
        };
        if decision.scope == "kernel" {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                format!("{}/{}", obs.decision_id, obs.transitive_crate),
                RegistryReason::KernelExternalCrate,
            ));
        }
        if !decision.decided
            || !decision.admitted.contains(&obs.root_crate)
            || !decision.closure.contains(&obs.transitive_crate)
        {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                format!("{}/{}", obs.decision_id, obs.transitive_crate),
                RegistryReason::UnreviewedTransitiveDep,
            ));
        }
    }

    let report = DepsReport {
        decisions: rows.len(),
        decided: decided_count,
        open: open_count,
        tools: dev_tools.len(),
        closure_edges: observed.len(),
    };
    Ok((report, dev_tools))
}

/// GOV.06 dependency admission & transitive closure validator (`registries/deps.toml`, plan §32.5).
pub fn check_deps_text(
    text: &str,
    observed: &[DepClosureObservation],
) -> Result<DepsReport, RegistryFinding> {
    parse_and_validate_deps(text, observed).map(|(report, _)| report)
}

/// Parse the build-time tool identity fields from one `fos-mir-gate` GenMC schema-2 JSON record.
/// Rejects oversized payloads, duplicate/extra/missing keys, obsolete schemas, and invalid field types.
pub fn parse_genmc_record_tools(record_json: &str) -> Result<GenmcRecordTools, &'static str> {
    let map = json::parse_object(record_json)?;
    if map.len() != 26 {
        return Err("incomplete or unexpected genmc record fields");
    }
    let schema = map
        .get("schema")
        .and_then(json::Value::as_u64)
        .filter(|&s| s == 2)
        .ok_or("missing or unsupported genmc record schema")?;
    for key in ["threads", "unroll"] {
        map.get(key)
            .and_then(json::Value::as_u64)
            .filter(|&n| n >= 1)
            .ok_or("missing or invalid genmc integer field")?;
    }
    let coverage = map
        .get("coverage")
        .and_then(json::Value::as_str)
        .ok_or("missing genmc record coverage")?;
    if coverage != "bounded" {
        return Err("unsupported genmc record coverage");
    }
    let model = map
        .get("model")
        .and_then(json::Value::as_str)
        .ok_or("missing genmc record model")?;
    if !matches!(model, "rc11" | "imm") {
        return Err("unsupported genmc record model");
    }
    let verdict = map
        .get("verdict")
        .and_then(json::Value::as_str)
        .ok_or("missing genmc record verdict")?;
    if !matches!(
        verdict,
        "bounded-clean" | "violation" | "trace-divergence" | "uncovered"
    ) {
        return Err("unsupported genmc record verdict");
    }
    for key in [
        "digest",
        "harness_sha256",
        "ir_sha256",
        "spec_sha256",
        "subject_receipt",
        "subject_sha256",
    ] {
        let hex = map
            .get(key)
            .and_then(json::Value::as_str)
            .ok_or("missing genmc digest field")?;
        if !is_valid_hex64(hex) {
            return Err("invalid genmc digest field");
        }
    }
    for key in [
        "diagnostics",
        "intrinsics",
        "trace_divergent",
        "trace_matched",
        "trace_uncompared",
        "trace_unexercised",
        "warnings",
    ] {
        let arr = map
            .get(key)
            .and_then(json::Value::as_arr)
            .ok_or("missing genmc array field")?;
        if !arr.iter().all(|v| v.as_str().is_some()) {
            return Err("non-string element in genmc array field");
        }
    }
    let result_str = map
        .get("result")
        .and_then(json::Value::as_str)
        .ok_or("missing genmc result field")?;
    if result_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("control byte in genmc result field");
    }
    let req_str = |key: &str| -> Result<String, &'static str> {
        let val = map
            .get(key)
            .and_then(json::Value::as_str)
            .filter(|s| !s.is_empty() && s.trim() == *s)
            .ok_or("missing or untrimmed genmc string field")?;
        if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("control byte in genmc string field");
        }
        Ok(val.to_owned())
    };
    let _ = req_str("case")?;
    let _ = req_str("compiler")?;
    Ok(GenmcRecordTools {
        schema,
        genmc: req_str("genmc")?,
        genmc_llvm: req_str("genmc_llvm")?,
        proof_rustc: req_str("proof_rustc")?,
        proof_llvm: req_str("proof_llvm")?,
    })
}

/// Validate parsed GenMC record tools against `area = "dev-tool"` rows in `registries/deps.toml`.
pub fn check_genmc_record_tools(
    deps_toml: &str,
    record: &GenmcRecordTools,
    require_decided: bool,
) -> Result<GenmcToolsReport, RegistryFinding> {
    let (_, dev_tools) = parse_and_validate_deps(deps_toml, &[])?;
    if !is_valid_llvm_version(&record.genmc_llvm)
        || !is_valid_llvm_version(&record.proof_llvm)
        || llvm_major(&record.genmc_llvm) != llvm_major(&record.proof_llvm)
    {
        return Err(finding(
            RegistryGroup::Deps,
            1,
            "dev-tool/llvm-major",
            RegistryReason::UnledgeredDevTool,
        ));
    }

    let checks = [
        ("genmc", record.genmc.as_str(), record.genmc_llvm.as_str()),
        (
            "proof_rustc",
            record.proof_rustc.as_str(),
            record.proof_llvm.as_str(),
        ),
    ];
    let mut decided_tools = 0usize;
    let mut open_tools = 0usize;
    for (tool_name, pin, llvm) in checks {
        let Some(entry) = dev_tools.get(tool_name) else {
            return Err(finding(
                RegistryGroup::Deps,
                1,
                format!("dev-tool/{tool_name}"),
                RegistryReason::UnledgeredDevTool,
            ));
        };
        if entry.pin != pin || entry.llvm != llvm {
            return Err(finding(
                RegistryGroup::Deps,
                entry.row,
                format!("dev-tool/{tool_name}"),
                RegistryReason::UnledgeredDevTool,
            ));
        }
        if entry.decided {
            decided_tools += 1;
        } else {
            if require_decided {
                return Err(finding(
                    RegistryGroup::Deps,
                    entry.row,
                    &entry.id,
                    RegistryReason::UnreviewedDevTool,
                ));
            }
            open_tools += 1;
        }
    }

    Ok(GenmcToolsReport {
        matched_tools: checks.len(),
        decided_tools,
        open_tools,
    })
}

/// Parse and validate `registries/perf_ledger.toml` (Doctrine C5 / STA.01 `PL-effect`).
/// Rejects missing durability barriers, inverted percentiles, unmeasured/fabricated Linux ratios
/// on non-Native rows, and Native Linux ratio claims without >= 6 ABBA blocks (plan §30.1).
pub fn check_perf_ledger_text(text: &str) -> Result<PerfLedgerReport, RegistryFinding> {
    let doc = parse_registry(text, "perf_ledger.toml", RegistryGroup::PerfLedger)?;
    let rows = doc
        .arrays
        .get("entries")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            finding(
                RegistryGroup::PerfLedger,
                1,
                "entries",
                RegistryReason::InvalidPerfLedgerRow,
            )
        })?;

    let mut seen_ids = BTreeSet::new();
    let mut hosted = 0usize;
    let mut native = 0usize;

    for (idx, table) in rows.iter().enumerate() {
        let row = idx + 1;
        let id = req_non_empty(
            table,
            "id",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        if !seen_ids.insert(id.to_owned()) {
            return Err(finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }
        req_non_empty(
            table,
            "subsystem",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        let embedding = req_non_empty(
            table,
            "embedding",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        match embedding {
            "Hosted" => hosted += 1,
            "Native" => native += 1,
            _ => {
                return Err(finding(
                    RegistryGroup::PerfLedger,
                    row,
                    id,
                    RegistryReason::EmbeddingMismatch,
                ));
            }
        }
        let commit = req_non_empty(
            table,
            "commit",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        if commit.len() != 40 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::StaleCommit,
            ));
        }
        req_non_empty(
            table,
            "host",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        req_non_empty(
            table,
            "filesystem",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        let durability_class = req_non_empty(
            table,
            "durability_class",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        if !matches!(durability_class, "Sync" | "Batched" | "Async") {
            return Err(finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::InvalidPerfLedgerRow,
            ));
        }
        let batch_size = table
            .get_int("batch_size")
            .filter(|&n| n >= 1)
            .ok_or_else(|| {
                finding(
                    RegistryGroup::PerfLedger,
                    row,
                    id,
                    RegistryReason::InvalidPerfLedgerRow,
                )
            })?;
        let _flush_interval_ms = table.get_int("flush_interval_ms").ok_or_else(|| {
            finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::InvalidPerfLedgerRow,
            )
        })?;
        let durability_barriers = table.get_int("durability_barriers").ok_or_else(|| {
            finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::InvalidPerfLedgerRow,
            )
        })?;
        if durability_class == "Sync" && durability_barriers < 2 {
            return Err(finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::InvalidPerfLedgerRow,
            ));
        }
        let samples = table
            .get_int("samples")
            .filter(|&n| n >= 1)
            .ok_or_else(|| {
                finding(
                    RegistryGroup::PerfLedger,
                    row,
                    id,
                    RegistryReason::InvalidPerfLedgerRow,
                )
            })?;
        let (Some(p50_us), Some(p95_us), Some(p99_us)) = (
            table.get_int("p50_us"),
            table.get_int("p95_us"),
            table.get_int("p99_us"),
        ) else {
            return Err(finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::InvalidPerfLedgerRow,
            ));
        };
        if p50_us > p95_us || p95_us > p99_us {
            return Err(finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::InvalidPerfLedgerRow,
            ));
        }
        let throughput_ops_s = table
            .get_int("throughput_ops_s")
            .filter(|&n| n >= 1)
            .ok_or_else(|| {
                finding(
                    RegistryGroup::PerfLedger,
                    row,
                    id,
                    RegistryReason::InvalidPerfLedgerRow,
                )
            })?;
        let _ = (batch_size, samples, throughput_ops_s);

        req_non_empty(
            table,
            "fixture",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        req_non_empty(
            table,
            "replay_cmd",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        let Some(linux_ratio_claimed) = table.get_bool("linux_ratio_claimed") else {
            return Err(finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::InvalidPerfLedgerRow,
            ));
        };
        let incumbent = req_non_empty(
            table,
            "incumbent",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
        if linux_ratio_claimed {
            if embedding != "Native" {
                return Err(finding(
                    RegistryGroup::PerfLedger,
                    row,
                    id,
                    RegistryReason::EmbeddingMismatch,
                ));
            }
            if incumbent == "none" || table.get_int("ab_blocks").is_none_or(|b| b < 6) {
                return Err(finding(
                    RegistryGroup::PerfLedger,
                    row,
                    id,
                    RegistryReason::InvalidPerfLedgerRow,
                ));
            }
        } else if incumbent != "none" {
            return Err(finding(
                RegistryGroup::PerfLedger,
                row,
                id,
                RegistryReason::InvalidPerfLedgerRow,
            ));
        }
        req_non_empty(
            table,
            "notes",
            RegistryGroup::PerfLedger,
            row,
            RegistryReason::InvalidPerfLedgerRow,
        )?;
    }

    Ok(PerfLedgerReport {
        rows: rows.len(),
        hosted,
        native,
    })
}

/// Parse and validate one GenMC JSON record against `registries/deps.toml` (`fos-rkwpa.1`).
pub fn check_genmc_record_text(
    deps_toml: &str,
    record_json: &str,
    require_decided: bool,
) -> Result<GenmcToolsReport, RegistryFinding> {
    let record = parse_genmc_record_tools(record_json).map_err(|_| {
        finding(
            RegistryGroup::Deps,
            1,
            "genmc-record",
            RegistryReason::ParseError,
        )
    })?;
    check_genmc_record_tools(deps_toml, &record, require_decided)
}
