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
    ScriptDispositions,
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
            Self::ScriptDispositions => "ScriptDispositions",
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
    MissingSiteId,
    MovedUnsafeSite,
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
    CheckerNotLive,
    MissingCheckerBead,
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
    MissingScriptDisposition,
    StaleScriptDisposition,
    UnreachableGatedScript,
    InvalidScriptDisposition,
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
            Self::MissingSiteId => "MissingSiteId",
            Self::MovedUnsafeSite => "MovedUnsafeSite",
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
            Self::CheckerNotLive => "CheckerNotLive",
            Self::MissingCheckerBead => "MissingCheckerBead",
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
            Self::MissingScriptDisposition => "MissingScriptDisposition",
            Self::StaleScriptDisposition => "StaleScriptDisposition",
            Self::UnreachableGatedScript => "UnreachableGatedScript",
            Self::InvalidScriptDisposition => "InvalidScriptDisposition",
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
    pub site: UnsafeSite,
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

/// Tuple spec for one Appendix C invariant row: `(id, class, owner, extended_by, first_due_gate)`.
pub type AppendixCSpec = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
);

/// Tuple spec for one LAB.10 proof-lane model subject:
/// `(id, task, due_gate, owner, tool, invariants)`.
pub type ProofModelSpec = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
);

/// Canonical Appendix C invariant specification (id, class, owner, extended_by, first due gate).
/// Kept in 1-to-1 correspondence with `COMPREHENSIVE_PLAN_FOR_FRANKENOS.md` Appendix C (57 rows)
/// and cross-checked live by `parse_appendix_c_invariants` when the plan file is provided.
pub const APPENDIX_C_INVARIANTS: &[AppendixCSpec] = &[
    // G0 (8)
    ("FOS-INV-01", "safety", "GOV.02", &["FRM.11"], "G0"),
    ("FOS-INV-02", "safety", "NUC.01", &[], "G0"),
    ("FOS-INV-03", "safety", "NUC.01", &[], "G0"),
    ("FOS-INV-04", "safety", "NUC.02", &["NUC.20"], "G0"),
    ("FOS-INV-05", "safety", "NUC.02", &[], "G0"),
    ("FOS-INV-06", "safety", "NUC.02", &[], "G0"),
    ("FOS-INV-07", "safety", "NUC.02", &[], "G0"),
    ("FOS-INV-09", "safety", "LAB.02", &[], "G0"),
    // G1 (24)
    (
        "FOS-INV-08",
        "liveness",
        "NUC.02",
        &["NUC.03", "NUC.20"],
        "G1",
    ),
    ("FOS-INV-10", "safety", "GFT.01", &["SEC.10"], "G1"),
    (
        "FOS-INV-11",
        "safety",
        "NUC.05",
        &["SEC.09", "VMM.01", "VMM.02", "VMM.05", "VMM.08"],
        "G1",
    ),
    ("FOS-INV-13", "safety", "SEC.03", &[], "G1"),
    ("FOS-INV-14", "safety", "STA.01", &["STA.03"], "G1"),
    ("FOS-INV-15", "safety", "STA.03", &[], "G1"),
    ("FOS-INV-16", "safety", "NUC.09", &["STO.04"], "G1"),
    (
        "FOS-INV-17",
        "safety",
        "STO.10",
        &["STA.01", "STA.08"],
        "G1",
    ),
    ("FOS-INV-19", "safety", "NUC.13", &[], "G1"),
    ("FOS-INV-21", "safety", "AGT.02", &[], "G1"),
    (
        "FOS-INV-24",
        "safety",
        "FRM.09",
        &["DRV.01", "NUC.19"],
        "G1",
    ),
    ("FOS-INV-25", "liveness", "NUC.03", &[], "G1"),
    ("FOS-INV-27", "safety", "FRM.05", &["NUC.05"], "G1"),
    ("FOS-INV-28", "safety", "NUC.07", &["NUC.08"], "G1"),
    ("FOS-INV-29", "security", "SEC.03", &[], "G1"),
    ("FOS-INV-31", "safety", "NUC.09", &["STO.04"], "G1"),
    ("FOS-INV-32", "security", "STA.03", &[], "G1"),
    ("FOS-INV-33", "liveness", "NUC.12", &[], "G1"),
    ("FOS-INV-34", "liveness", "NUC.03", &[], "G1"),
    ("FOS-INV-37", "safety", "STA.01", &[], "G1"),
    ("FOS-INV-38", "security", "AGT.02", &[], "G1"),
    ("FOS-INV-48", "safety", "FRM.16", &["NUC.16"], "G1"),
    ("FOS-INV-50", "safety", "STO.04", &["STO.05"], "G1"),
    (
        "FOS-INV-57",
        "safety",
        "LAB.14",
        &["LAB.15", "LAB.16", "LAB.17"],
        "G1",
    ),
    // G2-G5 (25)
    ("FOS-INV-12", "safety", "NUC.14", &["SEC.04"], "G2"),
    ("FOS-INV-18", "safety", "STO.14", &[], "G2"),
    ("FOS-INV-20", "safety", "NUC.15", &["LAB.04"], "G2"),
    (
        "FOS-INV-22",
        "safety",
        "FRM.01",
        &["SEC.09", "SEC.07"],
        "G2",
    ),
    ("FOS-INV-23", "safety", "SEC.05", &[], "G2"),
    ("FOS-INV-26", "safety", "STA.08", &[], "G3"),
    (
        "FOS-INV-30",
        "security",
        "SEC.06",
        &["UIX.03", "UIX.07"],
        "G2",
    ),
    ("FOS-INV-35", "safety", "NUC.04", &["GFT.08"], "G3"),
    ("FOS-INV-36", "safety", "LBC.03", &["LBC.04"], "G2"),
    ("FOS-INV-39", "security", "SEC.03", &["SEC.06"], "G2"),
    ("FOS-INV-40", "safety", "STA.06", &["LAB.10"], "G2"),
    ("FOS-INV-41", "security", "AGT.17", &[], "G3"),
    ("FOS-INV-42", "security", "UIX.14", &[], "G4"),
    ("FOS-INV-43", "liveness", "STA.06", &["LAB.10"], "G2"),
    ("FOS-INV-44", "safety", "AGT.18", &[], "G3"),
    ("FOS-INV-45", "security", "SEC.15", &[], "G4"),
    ("FOS-INV-46", "security", "RUN.12", &["AGT.19"], "G4"),
    ("FOS-INV-47", "safety", "NET.14", &["AGT.20"], "G5"),
    (
        "FOS-INV-49",
        "security",
        "NET.05",
        &["NET.06", "VMM.02"],
        "G2",
    ),
    (
        "FOS-INV-51",
        "safety",
        "RUN.13",
        &["RUN.14", "RUN.15"],
        "G3",
    ),
    (
        "FOS-INV-52",
        "security",
        "NET.15",
        &["RUN.13", "HST.06", "HST.07", "RUN.15"],
        "G3",
    ),
    (
        "FOS-INV-53",
        "security",
        "AGT.10",
        &["AGT.22", "AGT.24", "AGT.25"],
        "G3",
    ),
    (
        "FOS-INV-54",
        "safety",
        "AGT.21",
        &["AGT.22", "AGT.23", "AGT.25"],
        "G3",
    ),
    (
        "FOS-INV-55",
        "safety",
        "NUC.24",
        &["UIX.15", "UIX.04", "AGT.26", "UIX.17"],
        "G2",
    ),
    (
        "FOS-INV-56",
        "security",
        "UIX.15",
        &["UIX.04", "AGT.26", "UIX.16", "UIX.17"],
        "G2",
    ),
];

/// All 22 LAB.10 proof-lane model subjects (plan §29.7 & §32.6):
/// (id, task, due_gate, owner, tool, invariants).
pub const REQUIRED_ALL_MODELS: &[ProofModelSpec] = &[
    // G0 (2)
    (
        "M1",
        "NUC.02",
        "G0",
        "NUC.02",
        "TLA+",
        &["FOS-INV-04", "FOS-INV-06", "FOS-INV-07"],
    ),
    (
        "M2",
        "NUC.01",
        "G0",
        "NUC.01",
        "TLA+",
        &["FOS-INV-02", "FOS-INV-03"],
    ),
    // G1 (9)
    ("M3", "NUC.07", "G1", "NUC.07", "TLA+", &["FOS-INV-28"]),
    (
        "M4",
        "NUC.09",
        "G1",
        "NUC.09",
        "TLA+",
        &["FOS-INV-16", "FOS-INV-31"],
    ),
    (
        "M5",
        "SEC.03",
        "G1",
        "SEC.03",
        "TLA+",
        &["FOS-INV-13", "FOS-INV-29"],
    ),
    ("M7", "SEC.04", "G1", "SEC.04", "Lean", &["FOS-INV-12"]),
    (
        "M17",
        "NUC.05",
        "G1",
        "NUC.05",
        "TLA+",
        &["FOS-INV-11", "FOS-INV-27"],
    ),
    ("M18", "SEC.04", "G1", "SEC.04", "TLA+", &["FOS-INV-12"]),
    ("M19", "NUC.19", "G1", "NUC.19", "TLA+", &["FOS-INV-24"]),
    ("M20", "STO.04", "G1", "STO.04", "TLA+", &["FOS-INV-50"]),
    ("M22", "LAB.14", "G1", "LAB.14", "TLA+", &["FOS-INV-57"]),
    // G2-G5 (11)
    ("M6", "STA.08", "G3", "STA.08", "TLA+", &["FOS-INV-26"]),
    ("M8", "STO.14", "G2", "STO.14", "TLA+", &["FOS-INV-18"]),
    (
        "M9",
        "STA.06",
        "G2",
        "STA.06",
        "TLA+",
        &["FOS-INV-40", "FOS-INV-43"],
    ),
    ("M10", "AGT.18", "G3", "AGT.18", "TLA+", &["FOS-INV-44"]),
    ("M11", "SEC.15", "G4", "SEC.15", "TLA+", &["FOS-INV-45"]),
    ("M12", "RUN.12", "G4", "RUN.12", "TLA+", &["FOS-INV-46"]),
    ("M13", "NET.14", "G5", "NET.14", "TLA+", &["FOS-INV-47"]),
    ("M14", "RUN.13", "G3", "RUN.13", "TLA+", &["FOS-INV-51"]),
    (
        "M15",
        "AGT.10",
        "G3",
        "AGT.10",
        "TLA+",
        &["FOS-INV-53", "FOS-INV-54"],
    ),
    (
        "M16",
        "NUC.24",
        "G2",
        "NUC.24",
        "TLA+",
        &["FOS-INV-55", "FOS-INV-56"],
    ),
    (
        "M21",
        "AGT.05",
        "G2",
        "AGT.05",
        "TLA+",
        &["FOS-INV-13", "FOS-INV-29"],
    ),
];

const VALID_INVARIANT_EMBEDDINGS: &[&str] = &["Static", "Simulated", "Hosted", "Native", "Formal"];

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

fn check_top_level_schema(
    doc: &Document,
    group: RegistryGroup,
    allowed_arrays: &[&str],
    key: &str,
) -> Result<(), RegistryFinding> {
    if doc.root.fields.len() != 1
        || !doc.tables.is_empty()
        || doc
            .arrays
            .keys()
            .any(|section| !allowed_arrays.contains(&section.as_str()))
    {
        return Err(finding(group, 1, key, RegistryReason::UnsupportedSchema));
    }
    Ok(())
}

fn check_allowed_fields(
    table: &Table,
    allowed: &[&str],
    group: RegistryGroup,
    row: usize,
    key: impl Into<String>,
) -> Result<(), RegistryFinding> {
    if table.fields.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(finding(group, row, key, RegistryReason::UnsupportedSchema));
    }
    Ok(())
}

fn is_valid_site_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("SITE-") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && rest
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && rest
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

fn is_valid_bead_id(bead: &str) -> bool {
    let Some(rest) = bead.strip_prefix("fos-") else {
        return false;
    };
    !rest.is_empty()
        && !rest.contains("..")
        && !rest.contains("--")
        && rest
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && rest
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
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
const SHARED_CALLS: [&str; 17] = [
    "ppoll",
    "pselect6",
    "epoll_pwait",
    "rt_sigprocmask",
    "utimensat",
    "getitimer",
    "timerfd_settime",
    "timerfd_gettime",
    "read",
    "write",
    "bind",
    "getsockname",
    "ioctl",
    "capget",
    "get_robust_list",
    "gettimeofday",
    "prlimit64",
];
const SENTINEL_SHARED: [(&str, &[&str]); 18] = [
    ("pollfd", &["fd", "events", "revents"]),
    ("timespec", &["tv_sec", "tv_nsec"]),
    ("itimerspec", &["it_interval", "it_value"]),
    ("timeval", &["tv_sec", "tv_usec"]),
    ("itimerval", &["it_interval", "it_value"]),
    ("kernel_sigset", &["bits"]),
    ("pselect6_sigarg", &["ss", "ss_len"]),
    ("counter", &["value"]),
    ("fdset_word", &["bits"]),
    ("rlimit64", &["rlim_cur", "rlim_max"]),
    ("cap_header", &["version", "pid"]),
    ("cap_data_legacy", &["bytes"]),
    ("cap_data", &["bytes"]),
    ("timezone", &["bytes"]),
    ("robust_list_head", &["bytes"]),
    ("sockaddr_un", &["sun_family", "sun_path"]),
    (
        "kernel_termios",
        &["c_iflag", "c_oflag", "c_cflag", "c_lflag", "control_bytes"],
    ),
    ("winsize", &["ws_row", "ws_col", "ws_xpixel", "ws_ypixel"]),
];
const LAYOUT_KEYS: [&str; 11] = [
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
    "console",
];
/// `scripts/probe_linux_constants.py` (`probe:constants-v1`): single-bit groups enforce powers of two,
/// signed groups include C int arguments such as the mode of shutdown(2).
const CONSTANT_GROUPS: [&str; 84] = [
    "syscalls",
    "errno",
    "open",
    "open_whole",
    "dirfd",
    "at",
    "seek",
    "poll",
    "ioctl",
    "af",
    "sock",
    "shutdown",
    "sockopt_level",
    "sockopt",
    "tcpopt",
    "epoll",
    "epoll_flag",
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
    "at_statx",
    "statx",
    "rlimit",
    "rlim",
    "utime",
    "sync_range",
    "flock",
    "record_lock",
    "lock_type",
    "lock_place",
    "close_range",
    "resolve",
    "capability",
    "file_type",
    "file_type_mask",
    "fs_magic",
    "map_whole",
    "advice",
    "futex",
    "futex_flag",
    "st_flag",
    "stx",
    "statfs",
    "rusage",
    "rusage_who",
    "tms",
    "msghdr",
    "access_mode",
    "at_access",
    "rename_flag",
    "stat",
    "grnd",
    "memfd_flag",
    "seals",
    "seal",
];
const CONSTANT_KEYS: [&str; 89] = [
    "source",
    "isa",
    "embedding",
    "observer_sha256",
    "scanner_sha256",
    "syscalls",
    "errno",
    "open",
    "open_whole",
    "dirfd",
    "at",
    "seek",
    "poll",
    "ioctl",
    "af",
    "sock",
    "shutdown",
    "sockopt_level",
    "sockopt",
    "tcpopt",
    "epoll",
    "epoll_flag",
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
    "at_statx",
    "statx",
    "rlimit",
    "rlim",
    "utime",
    "sync_range",
    "flock",
    "record_lock",
    "lock_type",
    "lock_place",
    "close_range",
    "resolve",
    "capability",
    "file_type",
    "file_type_mask",
    "fs_magic",
    "map_whole",
    "advice",
    "futex",
    "futex_flag",
    "st_flag",
    "stx",
    "statfs",
    "rusage",
    "rusage_who",
    "tms",
    "msghdr",
    "access_mode",
    "at_access",
    "rename_flag",
    "stat",
    "grnd",
    "memfd_flag",
    "seals",
    "seal",
];
const SINGLE_BIT_GROUPS: [&str; 30] = [
    "open",
    "at",
    "poll",
    "epoll_flag",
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
    "at_statx",
    "sync_range",
    "close_range",
    "memfd_flag",
    "seal",
    "resolve",
    "futex_flag",
    "st_flag",
    "access_mode",
    "at_access",
    "rename_flag",
    "grnd",
];
const SIGNED_FLAG_GROUPS: [&str; 5] = ["dirfd", "shutdown", "si_code", "rlim", "rusage_who"];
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
    /// Consecutive fields. A nested member supplies its own stride and alignment.
    Shared(Option<(u64, u64)>),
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
    let mut end = 0;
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
            LayoutMode::Shared(member) => {
                // Both tails are measured arrays of bytes.
                let alignment = if matches!(name, "sun_path" | "control_bytes") {
                    1
                } else {
                    span
                };
                let (width, natural) = member.unwrap_or((span, alignment));
                if width != span
                    || !natural.is_power_of_two()
                    || offset != end
                    || !offset.is_multiple_of(natural)
                {
                    return None;
                }
                end = offset.checked_add(span)?;
                widest = widest.max(natural);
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
        LayoutMode::Shared(_) => {
            if end != stride || align != widest {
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

struct ObservedField<'a> {
    metrics: [u64; 3],
    console: Option<&'a str>,
}

type ObservedLayout<'a> = BTreeMap<(&'static str, &'static str), ObservedField<'a>>;

/// Recheck the sentinel derivation and multi-library / dual-compiler agreement:
/// both `musl` and `glibc`, each with both `gcc` and `clang`, `byte_identical == true`,
/// consistent traced calls per library, and identical stat and shared layouts.
fn sentinel_layout<'a>(record: &'a Observation, doc: &Document) -> Option<ObservedLayout<'a>> {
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
    if layouts.len() != specs.len() + SENTINEL_SHARED.len() {
        return None;
    }
    let mut found = BTreeMap::new();
    let mut canonical_stat = None;
    for (layout_name, expected_fields, mode) in specs {
        let entry = layouts.get(layout_name)?.as_obj()?;
        let validated = validate_layout_record(entry, expected_fields, mode)?;
        for (&name, &(offset, _span)) in &validated.2 {
            found.insert(
                (layout_name, name),
                ObservedField {
                    metrics: [offset, validated.0, validated.1],
                    console: None,
                },
            );
        }
        if layout_name == "stat" {
            canonical_stat = Some(validated);
        }
    }
    let canonical_stat = canonical_stat?;
    let mut shared = BTreeMap::new();
    let console = record.get("console")?.as_str()?;
    let hex_index = |n: u64| usize::try_from(n).ok()?.checked_mul(2);
    let mut timespec = None;
    let mut timeval = None;
    for (name, fields) in SENTINEL_SHARED {
        let mode = match (name, fields) {
            ("itimerspec", _) => LayoutMode::Shared(Some(timespec?)),
            ("itimerval", _) => LayoutMode::Shared(Some(timeval?)),
            (_, ["bytes"]) => LayoutMode::ByteArray,
            _ => LayoutMode::Shared(None),
        };
        let entry = layouts.get(name)?.as_obj()?;
        let (stride, align, parsed) = validate_layout_record(entry, fields, mode)?;
        if name == "timespec" {
            timespec = Some((stride, align));
        } else if name == "timeval" {
            timeval = Some((stride, align));
        } else if name == "kernel_termios" {
            if console.len() != hex_index(stride)?
                || !console
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return None;
            }
            let bytes = console
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| {
                    let digits = std::str::from_utf8(pair).ok()?;
                    u8::from_str_radix(digits, 16).ok().map(u64::from)
                })
                .collect::<Option<Vec<_>>>()?;
            shared.insert("console", bytes);
        }
        let mut words = vec![stride, align];
        for &field in fields {
            let &(offset, span) = parsed.get(field)?;
            words.extend([offset, span]);
            let initial = if name == "kernel_termios" {
                Some(console.get(hex_index(offset)?..hex_index(offset.checked_add(span)?)?)?)
            } else {
                None
            };
            found.insert(
                (name, field),
                ObservedField {
                    metrics: [offset, stride, align],
                    console: initial,
                },
            );
        }
        shared.insert(name, words);
    }

    let runs_per_variant = SENTINEL_ALIGNMENTS.len() * SENTINEL_BYTES.len();
    let expected_py_events = (SENTINEL_VARIANTS as usize) * (1 + runs_per_variant);
    let expected_c_events = (SENTINEL_VARIANTS as usize) * runs_per_variant;
    let cross_checks = record.get("cross_checks")?.as_obj()?;
    if cross_checks.len() != SENTINEL_LIBCS.len() {
        return None;
    }
    let syscall_rows = doc.arrays.get("syscalls")?;
    let nr_key = format!("{}_nr", record.get("isa")?.as_str()?);
    for libc_name in SENTINEL_LIBCS {
        let cc = cross_checks.get(libc_name)?.as_obj()?;
        let libc_version = cc.get("libc_version").and_then(json::Value::as_str)?;
        let call = cc.get("call").and_then(json::Value::as_str)?;
        let events = cc.get("events")?.as_arr()?;
        let compilers = cc.get("compilers")?.as_obj()?;
        let calls = cc.get("shared_calls")?.as_obj()?;
        if calls.len() != SHARED_CALLS.len() {
            return None;
        }
        for name in SHARED_CALLS {
            let row = syscall_rows
                .iter()
                .find(|row| row.get_str("name") == Some(name))?;
            if calls.get(name)?.as_u64()? != row.get_int(&nr_key)? {
                return None;
            }
        }
        if cc.len() != 5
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
        let traced_row = syscall_rows
            .iter()
            .find(|row| row.get_str("name") == Some(traced_call))?;
        if traced_row.get_int(&nr_key)? != traced_nr {
            return None;
        }
        for cname in SENTINEL_COMPILERS {
            let comp = compilers.get(cname)?.as_obj()?;
            let version = comp.get("version").and_then(json::Value::as_str)?;
            let c_events = comp.get("events")?.as_arr()?;
            let byte_identical =
                matches!(comp.get("byte_identical"), Some(json::Value::Bool(true)));
            let comp_stat_obj = comp.get("stat")?.as_obj()?;
            if comp.len() != 5 || !is_dotted_version(version) || !byte_identical {
                return None;
            }
            let measured = comp.get("shared")?.as_obj()?;
            if measured.len() != shared.len() {
                return None;
            }
            for (&name, words) in &shared {
                let actual = measured.get(name)?.as_arr()?;
                if actual
                    .iter()
                    .map(json::Value::as_u64)
                    .ne(words.iter().copied().map(Some))
                {
                    return None;
                }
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
        let observed = sentinel_layout(record, doc).ok_or_else(invalid)?;
        let source = format!("probe:sentinel-v1-{arch}");
        let console = format!("{arch}_console");
        let mut bound = BTreeSet::new();
        for (idx, row) in rows.iter().enumerate() {
            let name = row.get_str("name").unwrap_or_default();
            let field = row.get_str("field").unwrap_or_default();
            let fact =
                ["offset", "stride", "align"].map(|key| row.get_int(&format!("{arch}_{key}")));
            let matched = observed.get(&(name, field)).is_some_and(|value| {
                value.metrics.map(Some) == fact
                    && row.fields.contains_key(&console) == value.console.is_some()
                    && row.get_str(&console) == value.console
            });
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
        if group == "sock" {
            let packet = values.get("SOCK_PACKET")?.as_u64()?;
            let mask = values.get("SOCK_TYPE_MASK")?.as_u64()?;
            if packet >= mask || mask >= 32 || !(mask + 1).is_power_of_two() {
                return None;
            }
            for name in ["SOCK_STREAM", "SOCK_DGRAM", "SOCK_RAW", "SOCK_SEQPACKET"] {
                if !(1..packet).contains(&values.get(name)?.as_u64()?) {
                    return None;
                }
            }
        }
        if group == "shutdown"
            && (values.len() != 3
                || ["SHUT_RD", "SHUT_WR", "SHUT_RDWR"]
                    .iter()
                    .any(|name| values.get(*name).and_then(|n| n.as_u64()).is_none()))
        {
            return None;
        }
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
                if group == "dirent" && !(1..=u64::from(u8::MAX)).contains(&v) {
                    return None;
                }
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
fn check_linux_constants(doc: &Document, text: &str, scanner: &str) -> Result<(), RegistryFinding> {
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
        if record.get("scanner_sha256").and_then(json::Value::as_str) != Some(scanner) {
            return Err(invalid());
        }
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
                if section != "syscalls" && group == "syscalls" {
                    return Err(finding(
                        RegistryGroup::LinuxAbi,
                        idx + 1,
                        format!("{group}.{name}:{arch}"),
                        RegistryReason::UnsupportedAbiSource,
                    ));
                }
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
fn check_linux_census(doc: &Document, text: &str) -> Result<String, RegistryFinding> {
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
    // Both ISAs have the same validated observer. The constants probe runs this scanner too.
    let scanner = records
        .first()
        .and_then(|(_, record)| record.get("observer_sha256"))
        .and_then(json::Value::as_str)
        .ok_or_else(invalid)?;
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
        let expected = if arch == "x86_64" { 379 } else { 322 };
        if raw_calls.len() != expected {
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
    Ok(scanner.to_owned())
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
    if status == "refused" || table.fields.contains_key("refusal_errno") {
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
    let is_active = matches!(status, "implemented" | "partial");
    if (handler.is_empty() && is_active)
        || (!handler.is_empty() && !handler.split("::").all(abi_ident))
    {
        return Err(invalid);
    }
    let probe = format!("{arch}_probe");
    if (is_active || table.fields.contains_key(&probe))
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
        "include/linux",
        "include/asm",
        "uapi/",
        "asm-generic/",
        "torvalds/linux",
        "kernel.org",
        "arch/x86",
        "arch/arm64",
        "/usr/include/",
        "glibc/",
        ".tbl",
        "%2e",
        "%2f",
        "%5c",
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
        | "fos-lab-asupersync"
        | "fos-vlab"
        | "fos-vlab-ptrace"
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
        n if n.starts_with("fos-lab-") || n.starts_with("fos-vlab-") => CrateFamily::Lab,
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
            if to == "fos-seam-hosted-ffi" {
                return from == "fos-seam-hosted";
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

/// One `unsafe` token in a source file, and what identifies it (plan §6.3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsafeSite {
    /// 1-based, for messages. The ledger does not store it, because it drifts.
    pub line: u64,
    /// The id at the front of the `SAFETY:` comment that belongs to the site.
    pub id: Option<String>,
    /// The function, type or block that has the site, such as `Cell::get`,
    /// `Cell.Sync` for a trait implementation, `extern` or `global_asm`.
    pub item: String,
}

/// Finds each `unsafe` token of a source file outside comments and literals,
/// and each `global_asm!` and `naked_asm!`.
///
/// A site has the id of the last `SAFETY:` comment before it, unless another
/// site has taken it or a block has begun or ended since. The end of a
/// statement and a line that ends with a comma also end its reach, but not
/// inside brackets that opened after the comment.
#[must_use]
pub fn scan_rust_unsafe_sites(source: &str) -> Vec<UnsafeSite> {
    let tokens = rust_tokens(source);
    let word = |at: usize| tokens.get(at).map_or("", |token| token.text);
    let mut sites: Vec<UnsafeSite> = Vec::new();
    // Sites that belong to an item that starts before the next `;`, `{` or `}`,
    // such as `unsafe fn` and attributes. For `unsafe {` that is none.
    let mut unnamed: Vec<usize> = Vec::new();
    let mut items = ItemPath::default();
    let mut id = None;
    let mut id_parens = 0;
    for (at, token) in tokens.iter().enumerate() {
        if let Some(text) = token.safety {
            id = safety_id(text);
            id_parens = items.parens;
        }
        let before = if at == 0 { "" } else { word(at - 1) };
        // Between two items or statements, or behind an attribute.
        let starts_item = matches!(before, "" | ";" | "{" | "}" | "]" | "unsafe");
        let named = is_rust_name(word(at + 1));
        let opened = match token.text {
            "unsafe" => {
                unnamed.push(sites.len());
                sites.push(UnsafeSite {
                    line: token.line,
                    id: id.take(),
                    item: items.name("unsafe"),
                });
                None
            }
            "global_asm" | "naked_asm" | "r#global_asm" | "r#naked_asm" if word(at + 1) == "!" => {
                let macro_name = token.text.strip_prefix("r#").unwrap_or(token.text);
                sites.push(UnsafeSite {
                    line: token.line,
                    id: id.take(),
                    item: items.name(macro_name),
                });
                None
            }
            "global_asm" | "naked_asm" | "r#global_asm" | "r#naked_asm" if word(at + 1) == "as" => {
                // Reject aliased inline-asm macro imports (`use core::arch::global_asm as g;`)
                // as unledgered unsafe sites so renamed macro calls cannot evade scanning.
                let macro_name = token.text.strip_prefix("r#").unwrap_or(token.text);
                sites.push(UnsafeSite {
                    line: token.line,
                    id: None,
                    item: items.name(macro_name),
                });
                None
            }
            "*" if at >= 3
                && word(at - 1) == ":"
                && word(at - 2) == ":"
                && word(at - 3) == "arch" =>
            {
                // Reject glob imports of `arch::*` that could pull `global_asm!`/`naked_asm!`
                // into scope without explicit ledgered invocations.
                sites.push(UnsafeSite {
                    line: token.line,
                    id: None,
                    item: items.name("arch_glob_import"),
                });
                None
            }
            "fn" | "mod" | "trait" | "type" if named => Some(word(at + 1).to_owned()),
            "const" | "static" if !matches!(before, "<" | "," | "*") => {
                let name = at + if word(at + 1) == "mut" { 2 } else { 1 };
                // Not the operand `const layout::SIZE` of an assembly block.
                let has_type = word(name + 1) == ":" && word(name + 2) != ":";
                (is_rust_name(word(name)) && has_type).then(|| word(name).to_owned())
            }
            "macro_rules" if word(at + 1) == "!" => Some(word(at + 2).to_owned()),
            "extern" if word(at + 1) == "{" => Some("extern".to_owned()),
            "impl" if starts_item => Some(impl_name(&tokens, at + 1)),
            text => {
                // After `,` at the end of a line comes another match arm, field or argument.
                let ends_line = tokens.get(at + 1).is_none_or(|next| next.line > token.line);
                let ends = text == ";" || (text == "," && ends_line);
                // Not inside brackets that opened after the comment, as in `[u8; 4]`.
                if matches!(text, "{" | "}") || (ends && items.parens <= id_parens) {
                    id = None;
                }
                if matches!(text, ";" | "{" | "}") {
                    unnamed.clear();
                }
                items.step(before, text);
                None
            }
        };
        if let Some(name) = opened {
            let until_semicolon = matches!(token.text, "const" | "static" | "type");
            items.open(name, until_semicolon);
            for site in unnamed.drain(..) {
                sites[site].item = items.name("");
            }
        }
    }
    sites
}

/// Reads one site from each line: package, target kind, target name, path, line,
/// id and item, with `-` for a site without an id.
pub fn parse_unsafe_sites_tsv(text: &str) -> Result<Vec<UnsafeSiteObservation>, String> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed.split('\t').collect();
        let [package, target_kind, target_name, path, line, id, item] = fields[..] else {
            return Err(format!("malformed unsafe-sites-tsv row {}", idx + 1));
        };
        if [package, target_kind, target_name, path, id, item]
            .iter()
            .any(|field| field.trim().is_empty())
        {
            return Err(format!("empty unsafe-sites-tsv field at row {}", idx + 1));
        }
        let line: u64 =
            line.parse().ok().filter(|&n| n >= 1).ok_or_else(|| {
                format!("invalid line number in unsafe-sites-tsv row {}", idx + 1)
            })?;
        out.push(UnsafeSiteObservation {
            package: package.to_owned(),
            target_kind: target_kind.to_owned(),
            target_name: target_name.to_owned(),
            path: path.to_owned(),
            site: UnsafeSite {
                line,
                id: (id != "-").then(|| id.to_owned()),
                item: item.to_owned(),
            },
        });
    }
    Ok(out)
}

/// Where the ledger says that each site is, by its id.
type LedgerSites<'a> = BTreeMap<&'a str, LedgerPlace<'a>>;

struct LedgerPlace<'a> {
    row: usize,
    /// Package, target kind and target name.
    target: [&'a str; 3],
    path: &'a str,
    item: &'a str,
}

fn ledger_place(table: &Table, row: usize) -> LedgerPlace<'_> {
    let field = |name| table.get_str(name).unwrap_or_default();
    LedgerPlace {
        row,
        target: ["package", "target_kind", "target_name"].map(field),
        path: field("path"),
        item: field("item"),
    }
}

/// What is wrong with a site, and where. A site with an id of its own is named
/// by that alone, so the message stays right when lines move.
fn site_fault<'a>(
    observed: &'a UnsafeSiteObservation,
    ledger: &LedgerSites<'_>,
    used_ids: &mut BTreeSet<&'a str>,
) -> Option<(String, RegistryReason)> {
    let UnsafeSiteObservation { path, site, .. } = observed;
    let Some(id) = site.id.as_deref() else {
        let key = format!("{path}:{}", site.line);
        return Some((key, RegistryReason::MissingSiteId));
    };
    if !used_ids.insert(id) {
        let key = format!("{id}:{path}:{}", site.line);
        return Some((key, RegistryReason::DuplicateId));
    }
    let Some(place) = ledger.get(id) else {
        return Some((format!("{id}:{path}"), RegistryReason::UnledgeredUnsafeSite));
    };
    let target = [
        observed.package.as_str(),
        observed.target_kind.as_str(),
        observed.target_name.as_str(),
    ];
    let moved_to = if place.target != target || place.path != path {
        path
    } else if place.item != site.item {
        &site.item
    } else {
        return None;
    };
    Some((format!("{id}:{moved_to}"), RegistryReason::MovedUnsafeSite))
}

/// One line for each site with its place, id, item and what is wrong with it,
/// one for each ledger row that repeats an id, stores a line or has no site,
/// and how many of them are wrong. [`check_registry_texts`] stops at the first
/// fault. It also checks the other fields of each row and whether the target
/// may have unsafe code.
pub fn list_unsafe_sites(
    unsafe_ledger: &str,
    sites: &[UnsafeSiteObservation],
) -> Result<(Vec<String>, usize), RegistryFinding> {
    let doc = parse_registry(
        unsafe_ledger,
        "unsafe_ledger.toml",
        RegistryGroup::UnsafeLedger,
    )?;
    check_top_level_schema(&doc, RegistryGroup::UnsafeLedger, &["sites"], "sites")?;
    let rows = doc.arrays.get("sites").map_or(&[][..], Vec::as_slice);
    let mut ledger = LedgerSites::new();
    let mut used_ids = BTreeSet::new();
    let mut faults = 0;
    let mut lines = Vec::new();
    for (idx, table) in rows.iter().enumerate() {
        let id = table.get_str("id").unwrap_or_default();
        let place = ledger_place(table, idx + 1);
        let stores_line = table.fields.contains_key("line");
        let missing_id = id.trim().is_empty();
        for (wrong, reason) in [
            (stores_line, RegistryReason::UnsupportedSchema),
            (missing_id, RegistryReason::IncompleteLedgerRow),
            (
                !missing_id && ledger.contains_key(id),
                RegistryReason::DuplicateId,
            ),
        ] {
            if wrong {
                faults += 1;
                lines.push(format!("{} {id} {} {reason}", place.path, place.item));
            }
        }
        if !missing_id {
            ledger.entry(id).or_insert(place);
        }
    }
    for observed in sites {
        let verdict = match site_fault(observed, &ledger, &mut used_ids) {
            Some((_, reason)) => {
                faults += 1;
                reason.to_string()
            }
            None => "ok".to_owned(),
        };
        let UnsafeSiteObservation { path, site, .. } = observed;
        let id = site.id.as_deref().unwrap_or("-");
        lines.push(format!("{path}:{} {id} {} {verdict}", site.line, site.item));
    }
    for (id, place) in ledger.iter().filter(|(id, _)| !used_ids.contains(*id)) {
        faults += 1;
        let reason = RegistryReason::StaleLedgerRow;
        lines.push(format!("{} {id} {} {reason}", place.path, place.item));
    }
    Ok((lines, faults))
}

/// The id in `SAFETY: SITE-X86-028: why it is sound`, or in the id alone.
fn safety_id(comment: &str) -> Option<String> {
    let text = comment.trim_start();
    let end = text
        .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'))
        .unwrap_or(text.len());
    let (id, rest) = text.split_at(end);
    (is_valid_site_id(id) && (rest.starts_with(':') || rest.trim().is_empty()))
        .then(|| id.to_owned())
}

/// The items around a place in a source file, from the outermost.
#[derive(Default)]
struct ItemPath {
    open: Vec<OpenItem>,
    braces: usize,
    parens: usize,
}

struct OpenItem {
    name: String,
    /// How deep the item itself stands.
    braces: usize,
    parens: usize,
    /// A `const`, `static` or `type` does not end with its first block.
    until_semicolon: bool,
    /// Angle brackets that are open in the head of the item.
    angles: usize,
    in_body: bool,
}

impl ItemPath {
    fn open(&mut self, name: String, until_semicolon: bool) {
        self.open.push(OpenItem {
            name,
            braces: self.braces,
            parens: self.parens,
            until_semicolon,
            angles: 0,
            in_body: false,
        });
    }

    /// The path of the innermost item, or `otherwise` outside of them.
    fn name(&self, otherwise: &str) -> String {
        if self.open.is_empty() {
            return otherwise.to_owned();
        }
        let names: Vec<&str> = self.open.iter().map(|item| item.name.as_str()).collect();
        names.join("::")
    }

    /// Goes on by the token `text`, which stands behind the token `before`.
    fn step(&mut self, before: &str, text: &str) {
        match text {
            "<" => {
                if let Some(item) = self.innermost_here() {
                    item.angles += 1;
                }
            }
            // The `>` of an arrow closes nothing.
            ">" if before != "-" => {
                if let Some(item) = self.innermost_here() {
                    item.angles = item.angles.saturating_sub(1);
                }
            }
            "{" => {
                // The block in `Buf<{ N }>` is an argument and no body.
                if let Some(item) = self.innermost_here() {
                    item.in_body = item.angles == 0;
                }
                self.braces += 1;
            }
            "(" | "[" => self.parens += 1,
            ")" | "]" => {
                self.parens = self.parens.saturating_sub(1);
                self.close_deeper();
            }
            "}" => {
                self.braces = self.braces.saturating_sub(1);
                self.close_deeper();
                if self
                    .innermost_here()
                    .is_some_and(|item| item.in_body && !item.until_semicolon)
                {
                    self.open.pop();
                }
            }
            ";" => {
                while self.innermost_here().is_some() {
                    self.open.pop();
                }
            }
            _ => {}
        }
    }

    /// Ends the items of brackets that have closed, such as the `static` in
    /// `m!(static A: u8)`.
    fn close_deeper(&mut self) {
        while self
            .open
            .last()
            .is_some_and(|item| item.braces > self.braces || item.parens > self.parens)
        {
            self.open.pop();
        }
    }

    /// The innermost item, unless this place is in its body or in its brackets.
    fn innermost_here(&mut self) -> Option<&mut OpenItem> {
        self.open
            .last_mut()
            .filter(|item| item.braces == self.braces && item.parens == self.parens)
    }
}

fn is_rust_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
}

/// `Type` or `Type.Trait` for the implementation whose head starts here.
fn impl_name(tokens: &[RustToken<'_>], from: usize) -> String {
    let mut angles = 0usize;
    let mut last = "";
    let mut of_trait = None;
    for at in from..tokens.len() {
        match tokens[at].text {
            "<" => angles += 1,
            // The `>` of an arrow closes nothing.
            ">" if tokens[at - 1].text != "-" => angles = angles.saturating_sub(1),
            _ if angles > 0 => {}
            "{" | ";" | "where" => break,
            "for" => of_trait = Some(std::mem::take(&mut last)),
            "dyn" | "mut" | "const" | "unsafe" | "extern" | "fn" => {}
            text if is_rust_name(text) => last = text,
            _ => {}
        }
    }
    of_trait.map_or_else(|| last.to_owned(), |name| format!("{last}.{name}"))
}

/// A name, keyword or punctuation mark of a source file.
struct RustToken<'a> {
    line: u64,
    text: &'a str,
    /// What follows `SAFETY:` in the last such comment right before the token.
    safety: Option<&'a str>,
}

/// The code of a source file without its comments and literals.
fn rust_tokens(source: &str) -> Vec<RustToken<'_>> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line: u64 = 1;
    let mut safety = None;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            // `// // SAFETY:` and `//// SAFETY:` are code that is commented out.
            let text = &source[start + 2..i];
            let text = text.strip_prefix(['/', '!']).unwrap_or(text);
            if let Some(text) = text.trim_start().strip_prefix("SAFETY:") {
                safety = Some(text);
            }
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    line += u64::from(bytes[i] == b'\n');
                    i += 1;
                }
            }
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
        if b == b'\''
            && let Some(end) = skip_char_literal(source, i)
        {
            i = end;
            continue;
        }
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        let start = i;
        // `r#type` is a name and no keyword, so it keeps its prefix, and so
        // does the lifetime in `&'static str`.
        if b == b'r' && i + 1 < len && bytes[i + 1] == b'#' {
            i += 2;
        } else if b == b'\'' {
            i += 1;
        }
        while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if i == start {
            i += 1;
            if !b.is_ascii_punctuation() {
                continue;
            }
        }
        tokens.push(RustToken {
            line,
            text: &source[start..i],
            safety: safety.take(),
        });
    }

    tokens
}

/// Skip a Rust char or byte-char literal starting at the opening `'` byte offset `start`,
/// handling escapes (`'\''`, `'\\'`, `'\x..'`, `'\u{...}'`) and multi-byte UTF-8 scalars
/// without confusing lifetimes (`'a`, `'static`, `'_`).
fn skip_char_literal(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    if bytes.get(start + 1) == Some(&b'\\') {
        if start + 3 >= bytes.len() {
            return None;
        }
        // Skip opening quote, backslash, and the escaped byte (handles '\'' and '\\').
        let mut j = start + 3;
        while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
            j += 1;
        }
        return (bytes.get(j) == Some(&b'\'')).then_some(j + 1);
    }
    let ch = source.get(start + 1..)?.chars().next()?;
    if matches!(ch, '\'' | '\\' | '\n' | '\r') {
        return None;
    }
    let close = start + 1 + ch.len_utf8();
    (bytes.get(close) == Some(&b'\'')).then_some(close + 1)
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

    // 1. Validate invariants.toml rows (all 57 Appendix C invariants) and collect stable IDs.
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
    let g0_checkers: BTreeSet<&str> = REQUIRED_G0_INVARIANTS.iter().map(|r| r.checker).collect();
    let expected_specs: BTreeMap<&str, (&str, &str, &[&str], &str)> = APPENDIX_C_INVARIANTS
        .iter()
        .map(|&(id, class, owner, ext, gate)| (id, (class, owner, ext, gate)))
        .collect();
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
        let Some(&(exp_class, exp_owner, exp_ext, exp_gate)) = expected_specs.get(id) else {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                "id",
                RegistryReason::ParseError,
            ));
        };
        let class = req_non_empty(
            table,
            "class",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        if class != exp_class {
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
        if !VALID_STAGES.contains(&stage) || stage != exp_gate {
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
        if let Some(&binding) = REQUIRED_G0_INVARIANTS.iter().find(|r| r.id == id) {
            if stage != "G0" {
                return Err(finding(
                    RegistryGroup::Invariants,
                    row,
                    id,
                    RegistryReason::InvalidStage,
                ));
            }
            check_binding(Invariant { id, owner, checker }, binding, &g0_checkers).map_err(
                |fault| {
                    let reason = match fault {
                        Reason::WrongOwner => RegistryReason::WrongOwner,
                        Reason::UnknownChecker => RegistryReason::UnknownChecker,
                        Reason::WrongChecker => RegistryReason::WrongChecker,
                        _ => RegistryReason::ParseError,
                    };
                    finding(RegistryGroup::Invariants, row, id, reason)
                },
            )?;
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
        } else {
            if owner != exp_owner {
                return Err(finding(
                    RegistryGroup::Invariants,
                    row,
                    id,
                    RegistryReason::WrongOwner,
                ));
            }
            if !VALID_INVARIANT_EMBEDDINGS.contains(&emb) {
                return Err(finding(
                    RegistryGroup::Invariants,
                    row,
                    id,
                    RegistryReason::EmbeddingMismatch,
                ));
            }
            req_non_empty(
                table,
                "first_subject",
                RegistryGroup::Invariants,
                row,
                RegistryReason::ParseError,
            )?;
        }
        if !table.get_array("extended_by").is_some_and(|a| a == exp_ext) {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        validate_invariant_checker_metadata(table, row, id, exp_gate, checker)?;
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
        check_allowed_fields(
            table,
            &[
                "package",
                "target_kind",
                "target_name",
                "category",
                "reason",
            ],
            RegistryGroup::UnsafeCrates,
            row,
            pkg,
        )?;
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
    let ledger_rows = ledger_doc
        .arrays
        .get("sites")
        .map_or(&[][..], Vec::as_slice);
    let mut ledger_sites: LedgerSites<'_> = BTreeMap::new();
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
        req_non_empty(
            table,
            "item",
            RegistryGroup::UnsafeLedger,
            row,
            RegistryReason::IncompleteLedgerRow,
        )?;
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
        if !is_valid_site_id(id) || !is_safe_repo_rel_path(path) {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                row,
                id,
                RegistryReason::IncompleteLedgerRow,
            ));
        }
        // A row from before the ids. Nothing would keep its line right.
        if table.fields.contains_key("line") {
            return Err(finding(
                RegistryGroup::UnsafeLedger,
                row,
                format!("{id}:line"),
                RegistryReason::UnsupportedSchema,
            ));
        }
        check_allowed_fields(
            table,
            &[
                "id",
                "package",
                "target_kind",
                "target_name",
                "path",
                "item",
                "invariant",
                "safety_invariant",
                "evidence",
                "fallback",
                "no_claim",
            ],
            RegistryGroup::UnsafeLedger,
            row,
            id,
        )?;
        if ledger_sites.insert(id, ledger_place(table, row)).is_some() {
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
    }

    // 4. Validate proof_manifest.toml models (all 22 models M1-M22), owners, stages, and refs.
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
        let Some(&(_, exp_task, exp_gate, _, exp_tool, required_refs)) =
            REQUIRED_ALL_MODELS.iter().find(|&&(m, ..)| m == id)
        else {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                "id",
                RegistryReason::MissingModelSubject,
            ));
        };
        // Schema 1 registers subjects only. It has no LAB.10 proof receipts.
        if status != "pending" || tool != exp_tool {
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
        if refs.len() != required_refs.len() || (task, due_gate) != (exp_task, exp_gate) {
            return Err(finding(
                RegistryGroup::ProofManifest,
                row,
                format!("{id}/{task}/{due_gate}"),
                RegistryReason::ParseError,
            ));
        }
        check_allowed_fields(
            table,
            &[
                "id",
                "task",
                "due_gate",
                "owner",
                "tool",
                "invariants",
                "receipt_gate",
                "receipt_status",
            ],
            RegistryGroup::ProofManifest,
            row,
            id,
        )?;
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
    for (idx, &(model, task, gate, expected_owner, _, _)) in REQUIRED_ALL_MODELS.iter().enumerate()
    {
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

    // 5. Verify complete required Appendix C invariant set (G0 first, then G1-G5).
    for (idx, &(id, _, _, _, _)) in APPENDIX_C_INVARIANTS.iter().enumerate() {
        if !invariant_ids.contains(id) {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                id,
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
                "flags" => {
                    let grp = field("group")?;
                    if grp == "syscalls" {
                        return Err(invalid());
                    }
                    grp
                }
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
                        if ABSENT_GROUPS.contains(&(arch, subkey)) {
                            if table.fields.contains_key(&val_key) {
                                return Err(invalid());
                            }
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
            let allowed_row_keys: &[&str] = match section.as_str() {
                "flags" => &[
                    "group",
                    "name",
                    "x86_64_value",
                    "x86_64_source",
                    "aarch64_value",
                    "aarch64_source",
                ],
                "layouts" => &[
                    "name",
                    "field",
                    "x86_64_offset",
                    "x86_64_stride",
                    "x86_64_align",
                    "x86_64_source",
                    "x86_64_console",
                    "aarch64_offset",
                    "aarch64_stride",
                    "aarch64_align",
                    "aarch64_source",
                    "aarch64_console",
                ],
                _ => &[
                    "name",
                    "status",
                    "tier",
                    "group",
                    "target_tier",
                    "refusal_errno",
                    "args",
                    "handler",
                    "x86_64_nr",
                    "x86_64_source",
                    "x86_64_probe",
                    "aarch64_nr",
                    "aarch64_source",
                    "aarch64_probe",
                ],
            };
            check_allowed_fields(
                table,
                allowed_row_keys,
                RegistryGroup::LinuxAbi,
                row,
                section.as_str(),
            )?;
        }
    }

    check_linux_observations(&abi_doc, texts.linux_observations)?;
    check_linux_layouts(&abi_doc, texts.linux_layouts)?;
    let scanner = check_linux_census(&abi_doc, texts.linux_census)?;
    check_linux_constants(&abi_doc, texts.linux_constants, &scanner)?;

    // GFT.03. RegistryTexts contains Linux observations only. No input
    // attests that this tree ran a guest handler on either ISA. Check this
    // after provenance so a malformed fact keeps its own diagnostic.
    if let Some(idx) = abi_doc
        .arrays
        .get("syscalls")
        .into_iter()
        .flatten()
        .position(|call| matches!(call.get_str("status"), Some("implemented" | "partial")))
    {
        return Err(finding(
            RegistryGroup::LinuxAbi,
            idx + 1,
            "syscalls",
            RegistryReason::MissingGateResult,
        ));
    }

    // 7. Cross-check observed unsafe sites against exact admitted targets and ledger rows (fos-fn3).
    let mut used_ids = BTreeSet::new();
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
        if let Some((key, reason)) = site_fault(site, &ledger_sites, &mut used_ids) {
            return Err(finding(RegistryGroup::UnsafeLedger, row, key, reason));
        }
    }
    // Reject stale ledger rows whose site was not observed (1:1 correspondence).
    if let Some((id, place)) = ledger_sites
        .iter()
        .filter(|(id, _)| !used_ids.contains(*id))
        .min_by_key(|(_, place)| place.row)
    {
        return Err(finding(
            RegistryGroup::UnsafeLedger,
            place.row,
            *id,
            RegistryReason::StaleLedgerRow,
        ));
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
/// The registry only makes the claims. Verdict and commit come from the observations.
pub fn check_claims_text(
    claims_toml: &str,
    expected_commit: &str,
    gate_lanes: &[GateLaneObservation],
) -> Result<ClaimsReport, RegistryFinding> {
    let doc = parse_registry(claims_toml, "claims.toml", RegistryGroup::Claims)?;
    check_top_level_schema(
        &doc,
        RegistryGroup::Claims,
        &["claims", "targets"],
        "claims",
    )?;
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
        if lane.lane.trim().is_empty() {
            return Err(finding(
                RegistryGroup::Claims,
                idx + 1,
                "lane",
                RegistryReason::ParseError,
            ));
        }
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
        for field in ["capability", "limits"] {
            req_non_empty(
                table,
                field,
                RegistryGroup::Claims,
                row,
                RegistryReason::ParseError,
            )?;
        }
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
        if state == "designed" {
            unrun_count += 1;
        } else {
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
        }
        check_allowed_fields(
            table,
            &[
                "id",
                "kind",
                "capability",
                "state",
                "embedding",
                "rung",
                "gate_lane",
                "ledger_row",
                "limits",
            ],
            RegistryGroup::Claims,
            row,
            id,
        )?;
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
        if !seen_targets.insert(id.to_owned()) || seen_ids.contains(id) {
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
        check_allowed_fields(
            table,
            &["id", "label", "gate", "comparison_cell", "measured"],
            RegistryGroup::Claims,
            row,
            id,
        )?;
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
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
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

pub(crate) fn is_tokio_ecosystem_crate(name: &str) -> bool {
    let norm = name.to_ascii_lowercase().replace('-', "_");
    norm == "tokio"
        || norm.starts_with("tokio_")
        || norm == "hyper"
        || norm.starts_with("hyper_")
        || norm == "tower"
        || norm.starts_with("tower_")
        || norm == "tonic"
        || norm.starts_with("tonic_")
        || norm == "axum"
        || norm.starts_with("axum_")
        || norm == "mio"
        || norm == "reqwest"
        || norm == "warp"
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
    let year: u32 = date[0..4].parse().unwrap_or(0);
    let month: u32 = date[5..7].parse().unwrap_or(0);
    let day: u32 = date[8..10].parse().unwrap_or(0);
    if year == 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => 0,
    };
    day <= max_day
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

fn is_valid_advisory_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("RUSTSEC-") else {
        return false;
    };
    let Some((year, num)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && num.len() >= 4
        && num.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_lock_rel_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return false;
    }
    let parts: Vec<&str> = trimmed.split(['/', '\\']).collect();
    if parts.iter().any(|p| p.is_empty() || *p == "..") {
        return false;
    }
    parts.last().copied() == Some("Cargo.lock")
}

fn is_placeholder_advisory_reason(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "none" | "n/a" | "unknown" | "placeholder"
    ) || lower.starts_with("todo")
        || lower.starts_with("tbd")
        || lower.starts_with("pending")
        || lower.starts_with("fixme")
}

fn parse_and_validate_deps(
    text: &str,
    observed: &[DepClosureObservation],
) -> Result<(DepsReport, BTreeMap<String, ParsedDevTool>), RegistryFinding> {
    let doc = parse_registry(text, "deps.toml", RegistryGroup::Deps)?;
    check_top_level_schema(
        &doc,
        RegistryGroup::Deps,
        &["decisions", "advisory_exceptions"],
        "decisions",
    )?;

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
                if is_placeholder_value(reviewer) || is_placeholder_value(evidence) {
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
            if !admitted.insert(c.clone()) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    format!("{id}/{c}"),
                    RegistryReason::InvalidClosureSpec,
                ));
            }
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
            if !closure.insert(c.clone()) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    format!("{id}/{c}"),
                    RegistryReason::InvalidClosureSpec,
                ));
            }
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

        if admitted.is_empty() && !closure.is_empty() {
            return Err(finding(
                RegistryGroup::Deps,
                row,
                id,
                RegistryReason::InvalidClosureSpec,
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

        let mut allowed_dep_keys = vec![
            "id",
            "area",
            "need",
            "status",
            "scope",
            "why_no_suite",
            "admitted_crates",
            "transitive_closure",
            "unsafe_digest",
            "no_c",
            "removal_path",
            "plan_ref",
        ];
        if is_decided {
            allowed_dep_keys.extend(["reviewer", "review_evidence"]);
        } else {
            allowed_dep_keys.extend(["owner", "review_due", "deciding_gate"]);
        }
        if let Some((tool, _, _)) = dev_tool_fields.as_ref() {
            allowed_dep_keys.extend(["tool", "pin", "source", "ships"]);
            if tool == "tlc" {
                allowed_dep_keys.push("jar_sha256");
            } else {
                allowed_dep_keys.push("llvm");
            }
        }
        check_allowed_fields(table, &allowed_dep_keys, RegistryGroup::Deps, row, id)?;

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

    if let Some(exc_rows) = doc.arrays.get("advisory_exceptions") {
        let mut seen_exceptions: BTreeSet<(String, Option<String>, Option<String>)> =
            BTreeSet::new();
        for (idx, table) in exc_rows.iter().enumerate() {
            let row = idx + 1;
            let id = req_non_empty(
                table,
                "id",
                RegistryGroup::Deps,
                row,
                RegistryReason::ParseError,
            )?;
            if !is_valid_advisory_id(id.trim()) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::ParseError,
                ));
            }
            check_allowed_fields(
                table,
                &["id", "reason", "bead", "crate", "lock", "expires"],
                RegistryGroup::Deps,
                row,
                id,
            )?;
            let reason = req_non_empty(
                table,
                "reason",
                RegistryGroup::Deps,
                row,
                RegistryReason::ParseError,
            )?;
            if is_placeholder_advisory_reason(reason) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::ParseError,
                ));
            }
            let bead = req_non_empty(
                table,
                "bead",
                RegistryGroup::Deps,
                row,
                RegistryReason::ParseError,
            )?;
            if !is_valid_bead_id(bead.trim()) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::ParseError,
                ));
            }
            let norm_crate = if table.fields.contains_key("crate") {
                let crate_name = req_non_empty(
                    table,
                    "crate",
                    RegistryGroup::Deps,
                    row,
                    RegistryReason::ParseError,
                )?
                .trim();
                if !is_valid_crate_ident(crate_name) {
                    return Err(finding(
                        RegistryGroup::Deps,
                        row,
                        id,
                        RegistryReason::ParseError,
                    ));
                }
                if is_tokio_ecosystem_crate(crate_name) {
                    return Err(finding(
                        RegistryGroup::Deps,
                        row,
                        format!("{id}/{crate_name}"),
                        RegistryReason::ForbiddenTokioCrate,
                    ));
                }
                Some(crate_name.to_ascii_lowercase().replace('-', "_"))
            } else {
                None
            };
            let lock = if table.fields.contains_key("lock") {
                let lock_path = req_non_empty(
                    table,
                    "lock",
                    RegistryGroup::Deps,
                    row,
                    RegistryReason::ParseError,
                )?
                .trim();
                if !is_valid_lock_rel_path(lock_path) {
                    return Err(finding(
                        RegistryGroup::Deps,
                        row,
                        id,
                        RegistryReason::ParseError,
                    ));
                }
                Some(lock_path.to_owned())
            } else {
                None
            };
            if table.fields.contains_key("expires") {
                let expires = req_non_empty(
                    table,
                    "expires",
                    RegistryGroup::Deps,
                    row,
                    RegistryReason::ParseError,
                )?
                .trim();
                if !is_valid_iso_date(expires) {
                    return Err(finding(
                        RegistryGroup::Deps,
                        row,
                        id,
                        RegistryReason::ParseError,
                    ));
                }
            }
            if !seen_exceptions.insert((id.trim().to_owned(), norm_crate, lock)) {
                return Err(finding(
                    RegistryGroup::Deps,
                    row,
                    id,
                    RegistryReason::DuplicateId,
                ));
            }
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

/// What a row states about Linux, and only a row that claims a ratio may state it (`fos-ooriy.1`):
/// the cost of one operation on both systems in picoseconds, and in thousandths the ratio, both
/// ends of its interval, and the ratio of the same work without a system call.
const LINUX_RATIO_KEYS: [&str; 6] = [
    "candidate_ps",
    "incumbent_ps",
    "ratio_milli",
    "ratio_low_milli",
    "ratio_high_milli",
    "control_milli",
];

/// The ratio is that of the two costs, up to rounding. Its interval contains it. Work without a call
/// took both guests the same time, or their clocks or processors differed.
fn linux_ratio_is_consistent(table: &Table) -> bool {
    let [
        Some(candidate),
        Some(incumbent),
        Some(ratio),
        Some(low),
        Some(high),
        Some(control),
    ] = LINUX_RATIO_KEYS.map(|key| table.get_int(key).filter(|&n| n >= 1))
    else {
        return false;
    };
    let (claimed, measured) = (
        u128::from(ratio) * u128::from(incumbent),
        u128::from(candidate) * 1000,
    );
    claimed.abs_diff(measured) <= u128::from(incumbent) + measured / 500
        && low <= ratio
        && ratio <= high
        && (950..=1050).contains(&control)
}

/// Parse and validate `registries/perf_ledger.toml` (Doctrine C5 / STA.01 `PL-effect`).
/// Rejects missing durability barriers, inverted percentiles, unmeasured/fabricated Linux ratios
/// on non-Native rows, and Native Linux ratio claims without >= 6 ABBA blocks, an interval and a
/// matching control (plan §30.1).
pub fn check_perf_ledger_text(text: &str) -> Result<PerfLedgerReport, RegistryFinding> {
    let doc = parse_registry(text, "perf_ledger.toml", RegistryGroup::PerfLedger)?;
    check_top_level_schema(&doc, RegistryGroup::PerfLedger, &["entries"], "entries")?;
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
            if incumbent == "none"
                || table.get_int("ab_blocks").is_none_or(|b| b < 6)
                || !linux_ratio_is_consistent(table)
            {
                return Err(finding(
                    RegistryGroup::PerfLedger,
                    row,
                    id,
                    RegistryReason::InvalidPerfLedgerRow,
                ));
            }
        } else if incumbent != "none"
            || table.fields.contains_key("ab_blocks")
            || LINUX_RATIO_KEYS
                .iter()
                .any(|key| table.fields.contains_key(*key))
        {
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
        let mut allowed_perf_keys = vec![
            "id",
            "subsystem",
            "embedding",
            "commit",
            "host",
            "filesystem",
            "durability_class",
            "batch_size",
            "flush_interval_ms",
            "durability_barriers",
            "samples",
            "p50_us",
            "p95_us",
            "p99_us",
            "throughput_ops_s",
            "fixture",
            "replay_cmd",
            "linux_ratio_claimed",
            "incumbent",
            "notes",
        ];
        if linux_ratio_claimed {
            allowed_perf_keys.push("ab_blocks");
            allowed_perf_keys.extend(LINUX_RATIO_KEYS);
        }
        check_allowed_fields(
            table,
            &allowed_perf_keys,
            RegistryGroup::PerfLedger,
            row,
            id,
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

/// One invariant row parsed directly from Appendix C of `COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppendixCInvariant {
    pub id: String,
    pub class: String,
    pub owner: String,
    pub extended_by: Vec<String>,
    pub required_from: String,
}

/// Gate-scoped invariant verification summary (`fos-gmu0o.4`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GateInvariantReport {
    pub gate: String,
    pub total_registered: usize,
    pub due_count: usize,
    pub live_count: usize,
    pub missing_by_owner: BTreeMap<String, Vec<(String, String)>>,
}

fn gate_rank(stage: &str) -> Option<u8> {
    match stage {
        "G0" => Some(0),
        "G1" => Some(1),
        "G2" => Some(2),
        "G3" => Some(3),
        "G4" => Some(4),
        "G5" => Some(5),
        _ => None,
    }
}

fn is_safe_repo_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        && path.bytes().all(|b| b.is_ascii_graphic())
}

fn is_valid_checker_path(checker: &str) -> bool {
    let parts: Vec<&str> = checker.split("::").collect();
    parts.len() >= 2 && parts.iter().all(|seg| abi_ident(seg))
}

fn validate_invariant_checker_metadata(
    table: &Table,
    row: usize,
    id: &str,
    exp_gate: &str,
    checker: &str,
) -> Result<(), RegistryFinding> {
    if checker == "missing" {
        let Some(bead) = table.get_str("bead").filter(|b| is_valid_bead_id(b)) else {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::MissingCheckerBead,
            ));
        };
        let _ = bead;
        if table.fields.contains_key("checker_source")
            || table.fields.contains_key("seeded_violation")
            || table.fields.contains_key("seeded_violation_pass")
        {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        return check_allowed_fields(
            table,
            &[
                "id",
                "class",
                "owner",
                "extended_by",
                "required_from",
                "checker",
                "embedding",
                "first_subject",
                "bead",
            ],
            RegistryGroup::Invariants,
            row,
            id,
        );
    }

    if !is_valid_checker_path(checker) {
        return Err(finding(
            RegistryGroup::Invariants,
            row,
            id,
            RegistryReason::UnknownChecker,
        ));
    }

    if table.fields.contains_key("bead") {
        return Err(finding(
            RegistryGroup::Invariants,
            row,
            id,
            RegistryReason::ParseError,
        ));
    }

    let require_seeded = exp_gate != "G0"
        || table.fields.contains_key("checker_source")
        || table.fields.contains_key("seeded_violation")
        || table.fields.contains_key("seeded_violation_pass");

    if require_seeded {
        let Some(src) = table
            .get_str("checker_source")
            .filter(|s| is_safe_repo_rel_path(s))
        else {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::UnknownChecker,
            ));
        };
        let _ = src;
        let Some(sv) = table.get_str("seeded_violation") else {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::CheckerNotLive,
            ));
        };
        let Some((sv_file, sv_target)) = sv.split_once('#') else {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::CheckerNotLive,
            ));
        };
        if !is_safe_repo_rel_path(sv_file)
            || sv_target.is_empty()
            || !sv_target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::CheckerNotLive,
            ));
        }
        if table.get_bool("seeded_violation_pass") != Some(false) {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::CheckerNotLive,
            ));
        }
    }
    check_allowed_fields(
        table,
        &[
            "id",
            "class",
            "owner",
            "extended_by",
            "required_from",
            "checker",
            "embedding",
            "first_subject",
            "checker_source",
            "seeded_violation",
            "seeded_violation_pass",
        ],
        RegistryGroup::Invariants,
        row,
        id,
    )
}

fn extract_task_tokens(cell: &str) -> Vec<String> {
    let bytes = cell.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 6 <= bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let next_ok = i + 6 == bytes.len() || !bytes[i + 6].is_ascii_alphanumeric();
        if prev_ok
            && next_ok
            && bytes[i].is_ascii_uppercase()
            && bytes[i + 1].is_ascii_uppercase()
            && bytes[i + 2].is_ascii_uppercase()
            && bytes[i + 3] == b'.'
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5].is_ascii_digit()
        {
            if let Ok(tok) = std::str::from_utf8(&bytes[i..i + 6]) {
                let s = tok.to_owned();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
            i += 6;
            continue;
        }
        i += 1;
    }
    out
}

fn extract_first_gate_token(cell: &str) -> Option<String> {
    let bytes = cell.as_bytes();
    let mut i = 0usize;
    while i + 2 <= bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let next_ok = i + 2 == bytes.len() || !bytes[i + 2].is_ascii_alphanumeric();
        if prev_ok && next_ok && bytes[i] == b'G' && matches!(bytes[i + 1], b'0'..=b'5') {
            return std::str::from_utf8(&bytes[i..i + 2])
                .ok()
                .map(str::to_owned);
        }
        i += 1;
    }
    None
}

/// Derive the expected Appendix C invariant set directly from `COMPREHENSIVE_PLAN_FOR_FRANKENOS.md`.
pub fn parse_appendix_c_invariants(
    plan_text: &str,
) -> Result<Vec<AppendixCInvariant>, RegistryFinding> {
    let Some(start) = plan_text.find("## Appendix C") else {
        return Err(finding(
            RegistryGroup::Invariants,
            1,
            "appendix-c",
            RegistryReason::ParseError,
        ));
    };
    let tail = &plan_text[start..];
    let section = match tail.find("\n## Appendix D") {
        Some(end) => &tail[..end],
        None => tail,
    };

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (idx, line) in section.lines().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with("| FOS-INV-") && !trimmed.starts_with("| `FOS-INV-") {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cols.len() < 7 {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                "appendix-c",
                RegistryReason::ParseError,
            ));
        }
        let id = cols[0].trim_matches('`');
        let class = cols[1].trim_matches('`');
        let valid_inv_id = id
            .strip_prefix("FOS-INV-")
            .is_some_and(|num| !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()));
        if !valid_inv_id
            || !matches!(class, "safety" | "liveness" | "security")
            || !seen.insert(id.to_owned())
        {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                id,
                RegistryReason::ParseError,
            ));
        }
        let owners = extract_task_tokens(cols[5]);
        let Some(owner) = owners.first().cloned() else {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                id,
                RegistryReason::ParseError,
            ));
        };
        let extended_by = owners[1..].to_vec();
        let Some(required_from) = extract_first_gate_token(cols[6]) else {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                id,
                RegistryReason::InvalidStage,
            ));
        };
        out.push(AppendixCInvariant {
            id: id.to_owned(),
            class: class.to_owned(),
            owner,
            extended_by,
            required_from,
        });
    }
    if out.is_empty() {
        return Err(finding(
            RegistryGroup::Invariants,
            1,
            "appendix-c",
            RegistryReason::MissingRequiredInvariant,
        ));
    }
    Ok(out)
}

fn rust_tokens_define_type_or_impl(tokens: &[RustToken<'_>], name: &str) -> bool {
    let mut in_use = false;
    for (i, token) in tokens.iter().enumerate() {
        match token.text {
            "use" if tokens.get(i + 1).is_some_and(|next| next.text != "<") => {
                in_use = true;
                continue;
            }
            ";" => {
                in_use = false;
                continue;
            }
            _ if in_use => continue,
            "struct" | "enum" | "trait" | "type" => {
                if tokens.get(i + 1).is_some_and(|next| next.text == name) {
                    return true;
                }
            }
            "impl" => {
                let mut angles = 0usize;
                let mut last_ident = "";
                let mut j = i + 1;
                while let Some(tok) = tokens.get(j) {
                    match tok.text {
                        "<" => angles += 1,
                        ">" if j > 0 && tokens[j - 1].text != "-" => {
                            angles = angles.saturating_sub(1);
                        }
                        _ if angles > 0 => {}
                        "{" | ";" | "where" => break,
                        "for" => last_ident = "",
                        "dyn" | "mut" | "const" | "unsafe" | "extern" | "fn" => {}
                        text if is_rust_name(text) => last_ident = text,
                        _ => {}
                    }
                    j += 1;
                }
                if last_ident == name {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn rust_source_defines_symbol(source: &str, checker_path: &str) -> bool {
    let parts: Vec<&str> = checker_path.split("::").collect();
    let Some(&leaf) = parts.last() else {
        return false;
    };
    let tokens = rust_tokens(source);
    let leaf_is_upper = leaf.as_bytes().first().is_some_and(u8::is_ascii_uppercase);
    let mut in_use = false;
    let mut leaf_defined = false;
    for (i, token) in tokens.iter().enumerate() {
        match token.text {
            "use" if tokens.get(i + 1).is_some_and(|next| next.text != "<") => {
                in_use = true;
                continue;
            }
            ";" => {
                in_use = false;
                continue;
            }
            _ if in_use => continue,
            _ => {}
        }
        if leaf_is_upper {
            if token.text != leaf {
                continue;
            }
            let prev = i.checked_sub(1).and_then(|p| tokens.get(p)).map(|t| t.text);
            let next = tokens.get(i + 1).map(|t| t.text);
            let direct_def = matches!(
                prev,
                Some("struct" | "enum" | "trait" | "type" | "const" | "static")
            );
            let variant_def =
                prev != Some(":") && matches!(next, Some("," | "{" | "(" | "}" | "=" | ":" | "<"));
            if direct_def || variant_def {
                leaf_defined = true;
                break;
            }
        } else if matches!(token.text, "fn" | "mod" | "const" | "static")
            && tokens.get(i + 1).is_some_and(|next| next.text == leaf)
            && (token.text != "fn"
                || tokens
                    .get(i + 2)
                    .is_some_and(|after| matches!(after.text, "(" | "<")))
        {
            leaf_defined = true;
            break;
        }
    }
    if !leaf_defined {
        return false;
    }
    if parts.len() >= 2 {
        let parent = parts[parts.len() - 2];
        if parent
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_uppercase)
            && !rust_tokens_define_type_or_impl(&tokens, parent)
        {
            return false;
        }
    }
    true
}

/// Remove Python `#` line comments and triple-quoted strings/docstrings outside quoted strings
/// so commented-out or docstring-only names cannot satisfy seeded-violation checks.
fn strip_python_comments_and_docstrings(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut seg_start = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'#' {
            out.push_str(&source[seg_start..i]);
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            seg_start = i;
            continue;
        }
        if (b == b'"' || b == b'\'') && i + 2 < len && bytes[i + 1] == b && bytes[i + 2] == b {
            out.push_str(&source[seg_start..i]);
            out.push(' ');
            i += 3;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if i + 2 < len && bytes[i] == b && bytes[i + 1] == b && bytes[i + 2] == b {
                    i += 3;
                    break;
                }
                i += 1;
            }
            seg_start = i;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    break;
                }
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    out.push_str(&source[seg_start..len]);
    out
}

fn rs_fn_has_active_test_attr(tokens: &[RustToken<'_>], fn_idx: usize) -> bool {
    let mut i = fn_idx;
    // Skip item qualifiers between outer attributes and `fn` (e.g., `pub`, `pub(crate)`, `async`, `const`).
    while i > 0 {
        let prev = tokens[i - 1].text;
        if matches!(prev, "pub" | "async" | "const" | "unsafe") {
            i -= 1;
            continue;
        }
        if prev == ")" {
            let mut depth = 0usize;
            let mut j = i;
            let mut matched = false;
            while j > 0 {
                j -= 1;
                if tokens[j].text == ")" {
                    depth += 1;
                } else if tokens[j].text == "(" {
                    depth -= 1;
                    if depth == 0 {
                        matched = j > 0 && tokens[j - 1].text == "pub";
                        break;
                    }
                }
            }
            if matched {
                i = j - 1;
                continue;
            }
        }
        break;
    }

    let mut saw_test = false;
    let mut saw_ignore = false;
    while i > 0 && tokens[i - 1].text == "]" {
        let mut depth = 0usize;
        let mut j = i;
        while j > 0 {
            j -= 1;
            if tokens[j].text == "]" {
                depth += 1;
            } else if tokens[j].text == "[" {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
        }
        if j == 0 || tokens[j - 1].text != "#" {
            break;
        }
        let attr = &tokens[j + 1..i - 1];
        if !attr.is_empty() {
            let first = attr[0].text;
            let is_test = (attr.len() == 1 && first == "test")
                || (attr.len() >= 3
                    && attr.last().is_some_and(|t| t.text == "test")
                    && attr[attr.len() - 2].text == ":");
            if is_test {
                saw_test = true;
            }
            if first == "ignore" {
                saw_ignore = true;
            }
        }
        i = j - 1;
    }
    saw_test && !saw_ignore
}

fn source_contains_seeded_violation(source: &str, rel_path: &str, target: &str) -> bool {
    if rel_path.ends_with(".rs") {
        let tokens = rust_tokens(source);
        return tokens.windows(3).enumerate().any(|(idx, w)| {
            w[0].text == "fn"
                && w[1].text == target
                && matches!(w[2].text, "(" | "<")
                && rs_fn_has_active_test_attr(&tokens, idx)
        });
    }
    let code = strip_python_comments_and_docstrings(source);
    let dq = format!("\"{target}\"");
    let sq = format!("'{target}'");
    let def = format!("def {target}(");
    code.contains(&dq) || code.contains(&sq) || code.contains(&def)
}

/// Validate `registries/invariants.toml` against Appendix C for a target gate (`G0`..`G5`),
/// verifying every due live checker symbol and seeded-violation control in the source tree
/// and grouping due `"missing"` checkers by owner and bead (`fos-gmu0o.4`).
pub fn check_invariants_for_gate<F>(
    invariants_text: &str,
    plan_text: Option<&str>,
    target_gate: &str,
    mut read_repo_file: F,
) -> Result<GateInvariantReport, RegistryFinding>
where
    F: FnMut(&str) -> Option<String>,
{
    let Some(target_rank) = gate_rank(target_gate) else {
        return Err(finding(
            RegistryGroup::Invariants,
            1,
            target_gate,
            RegistryReason::InvalidStage,
        ));
    };

    let expected_list: Vec<AppendixCInvariant> = match plan_text {
        Some(plan) => parse_appendix_c_invariants(plan)?,
        None => APPENDIX_C_INVARIANTS
            .iter()
            .map(|&(id, class, owner, ext, gate)| AppendixCInvariant {
                id: id.to_owned(),
                class: class.to_owned(),
                owner: owner.to_owned(),
                extended_by: ext.iter().map(|s| (*s).to_owned()).collect(),
                required_from: gate.to_owned(),
            })
            .collect(),
    };
    let expected_map: BTreeMap<&str, &AppendixCInvariant> = expected_list
        .iter()
        .map(|spec| (spec.id.as_str(), spec))
        .collect();

    let inv_doc = parse_registry(
        invariants_text,
        "invariants.toml",
        RegistryGroup::Invariants,
    )?;
    if inv_doc.root.fields.len() != 1
        || !inv_doc.tables.is_empty()
        || inv_doc.arrays.keys().any(|key| key != "invariants")
    {
        return Err(finding(
            RegistryGroup::Invariants,
            1,
            "invariants",
            RegistryReason::UnsupportedSchema,
        ));
    }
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

    let g0_checkers: BTreeSet<&str> = REQUIRED_G0_INVARIANTS.iter().map(|r| r.checker).collect();
    let mut seen_ids = BTreeSet::new();
    let mut due_count = 0usize;
    let mut live_count = 0usize;
    let mut missing_by_owner: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    for (idx, table) in inv_rows.iter().enumerate() {
        let row = idx + 1;
        let id = req_non_empty(
            table,
            "id",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        if !seen_ids.insert(id.to_owned()) {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::DuplicateId,
            ));
        }
        let Some(&spec) = expected_map.get(id) else {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                "id",
                RegistryReason::ParseError,
            ));
        };
        let class = req_non_empty(
            table,
            "class",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        if class != spec.class {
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
        let Some(row_rank) = gate_rank(stage) else {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::InvalidStage,
            ));
        };
        if stage != spec.required_from {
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
        if let Some(&binding) = REQUIRED_G0_INVARIANTS.iter().find(|r| r.id == id) {
            if stage != "G0" {
                return Err(finding(
                    RegistryGroup::Invariants,
                    row,
                    id,
                    RegistryReason::InvalidStage,
                ));
            }
            check_binding(Invariant { id, owner, checker }, binding, &g0_checkers).map_err(
                |fault| {
                    let reason = match fault {
                        Reason::WrongOwner => RegistryReason::WrongOwner,
                        Reason::UnknownChecker => RegistryReason::UnknownChecker,
                        Reason::WrongChecker => RegistryReason::WrongChecker,
                        _ => RegistryReason::ParseError,
                    };
                    finding(RegistryGroup::Invariants, row, id, reason)
                },
            )?;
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
        } else {
            if owner != spec.owner {
                return Err(finding(
                    RegistryGroup::Invariants,
                    row,
                    id,
                    RegistryReason::WrongOwner,
                ));
            }
            if !VALID_INVARIANT_EMBEDDINGS.contains(&emb) {
                return Err(finding(
                    RegistryGroup::Invariants,
                    row,
                    id,
                    RegistryReason::EmbeddingMismatch,
                ));
            }
        }
        req_non_empty(
            table,
            "first_subject",
            RegistryGroup::Invariants,
            row,
            RegistryReason::ParseError,
        )?;
        if !table
            .get_array("extended_by")
            .is_some_and(|a| a == spec.extended_by.as_slice())
        {
            return Err(finding(
                RegistryGroup::Invariants,
                row,
                id,
                RegistryReason::ParseError,
            ));
        }
        validate_invariant_checker_metadata(table, row, id, &spec.required_from, checker)?;

        if row_rank <= target_rank {
            due_count += 1;
            if checker == "missing" {
                let bead = table.get_str("bead").unwrap_or_default().to_owned();
                missing_by_owner
                    .entry(owner.to_owned())
                    .or_default()
                    .push((id.to_owned(), bead));
            } else {
                let src_path = table.get_str("checker_source").ok_or_else(|| {
                    finding(
                        RegistryGroup::Invariants,
                        row,
                        id,
                        RegistryReason::UnknownChecker,
                    )
                })?;
                let src_text = read_repo_file(src_path).ok_or_else(|| {
                    finding(
                        RegistryGroup::Invariants,
                        row,
                        id,
                        RegistryReason::UnknownChecker,
                    )
                })?;
                if !rust_source_defines_symbol(&src_text, checker) {
                    return Err(finding(
                        RegistryGroup::Invariants,
                        row,
                        id,
                        RegistryReason::UnknownChecker,
                    ));
                }
                let sv = table.get_str("seeded_violation").ok_or_else(|| {
                    finding(
                        RegistryGroup::Invariants,
                        row,
                        id,
                        RegistryReason::CheckerNotLive,
                    )
                })?;
                let Some((sv_file, sv_target)) = sv.split_once('#') else {
                    return Err(finding(
                        RegistryGroup::Invariants,
                        row,
                        id,
                        RegistryReason::CheckerNotLive,
                    ));
                };
                let sv_text = read_repo_file(sv_file).ok_or_else(|| {
                    finding(
                        RegistryGroup::Invariants,
                        row,
                        id,
                        RegistryReason::CheckerNotLive,
                    )
                })?;
                if !source_contains_seeded_violation(&sv_text, sv_file, sv_target) {
                    return Err(finding(
                        RegistryGroup::Invariants,
                        row,
                        id,
                        RegistryReason::CheckerNotLive,
                    ));
                }
                if table.get_bool("seeded_violation_pass") != Some(false) {
                    return Err(finding(
                        RegistryGroup::Invariants,
                        row,
                        id,
                        RegistryReason::CheckerNotLive,
                    ));
                }
                live_count += 1;
            }
        }
    }

    // Check due invariants first, then later invariants so a dropped row at or before target_gate
    // always surfaces deterministically.
    for (idx, spec) in expected_list.iter().enumerate() {
        if gate_rank(&spec.required_from).is_some_and(|r| r <= target_rank)
            && !seen_ids.contains(&spec.id)
        {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                &spec.id,
                RegistryReason::MissingRequiredInvariant,
            ));
        }
    }
    // Independently require all 8 G0 invariants even if a truncated --plan omits them.
    for (idx, required) in REQUIRED_G0_INVARIANTS.iter().enumerate() {
        if !seen_ids.contains(required.id) {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                required.id,
                RegistryReason::MissingRequiredInvariant,
            ));
        }
    }
    for (idx, spec) in expected_list.iter().enumerate() {
        if !seen_ids.contains(&spec.id) {
            return Err(finding(
                RegistryGroup::Invariants,
                idx + 1,
                &spec.id,
                RegistryReason::MissingRequiredInvariant,
            ));
        }
    }

    for entries in missing_by_owner.values_mut() {
        entries.sort();
    }

    Ok(GateInvariantReport {
        gate: target_gate.to_owned(),
        total_registered: seen_ids.len(),
        due_count,
        live_count,
        missing_by_owner,
    })
}

#[cfg(test)]
mod aliased_asm_tests {
    use super::*;

    #[test]
    fn scan_rust_unsafe_sites_flags_aliased_asm_and_arch_glob_imports() {
        let src = r#"
use core::arch::global_asm as g;
use std::arch::naked_asm as n;
use core::arch::*;
"#;
        let sites = scan_rust_unsafe_sites(src);
        assert_eq!(sites.len(), 3, "expected 3 unledgered sites, got {sites:?}");
        assert!(sites.iter().all(|s| s.id.is_none()));
        assert_eq!(sites[0].item, "global_asm");
        assert_eq!(sites[1].item, "naked_asm");
        assert_eq!(sites[2].item, "arch_glob_import");
    }
}
