//! GOV.02 G1 same-package placement, boundary, and expanded-code verifier
//! (`fos-i265b`, `fos-yo1j3`, Plan §§5.3, 7.9, 32.1, DEC-06).
//!
//! Zero external dependencies (`std` only), `#![forbid(unsafe_code)]`.
//! Performs pure in-memory analysis over caller-supplied raw or post-expansion
//! (`rustc -Zunpretty=expanded`) Rust source units alongside Cargo dependency
//! closures and an independently supplied placement boundary manifest.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::registries::{AUTHORIZED_DRIVER_HOSTS, is_tokio_ecosystem_crate};
use crate::toml;

/// Plan §§5.3 & 32.1 architectural placement layer for a workspace package.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PlacementLayer {
    KernelFrame,
    NucleusCore,
    NucleusCapApi,
    Graft,
    Driver,
    SysOrSeam,
    ServiceOrTool,
    Lab,
    Reference,
    External,
}

impl PlacementLayer {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelFrame => "KernelFrame",
            Self::NucleusCore => "NucleusCore",
            Self::NucleusCapApi => "NucleusCapApi",
            Self::Graft => "Graft",
            Self::Driver => "Driver",
            Self::SysOrSeam => "SysOrSeam",
            Self::ServiceOrTool => "ServiceOrTool",
            Self::Lab => "Lab",
            Self::Reference => "Reference",
            Self::External => "External",
        }
    }

    pub fn is_kernel_privileged(self) -> bool {
        matches!(self, Self::KernelFrame | Self::NucleusCore)
    }
}

impl fmt::Display for PlacementLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalize a Cargo package name (`fos-nucleus-region`) to a Rust crate ident (`fos_nucleus_region`).
pub fn crate_ident(package: &str) -> String {
    package.replace('-', "_")
}

/// Normalize a Rust crate ident (`fos_nucleus_region`) back to canonical Cargo kebab-case when known.
pub fn package_name_from_ident(ident: &str) -> String {
    ident.replace('_', "-")
}

/// Classify a Cargo package name (or normalized crate ident) into its Plan §32.1 layer.
pub fn classify_layer(name: &str) -> PlacementLayer {
    let pkg = package_name_from_ident(name);
    match pkg.as_str() {
        "fos-reference" => PlacementLayer::Reference,
        "fos-lab"
        | "fos-lab-asupersync"
        | "fos-vlab"
        | "fos-refine"
        | "fos-mir-gate"
        | "fos-fuzz"
        | "fos-frm11"
        | "fos-simdev"
        | "fos-oracle-readiness"
        | "fos-seam"
        | "fos-seam-hosted" => PlacementLayer::Lab,
        "fos-nucleus-cap-api" => PlacementLayer::NucleusCapApi,
        "fos-frame-unwind" | "fos-drv-kit" | "fos-sys" | "fos-sys-mem" | "fos-sdk"
        | "fos-alloc" | "fos-kernels" | "fos-kernel-crypto" => PlacementLayer::SysOrSeam,
        "fos-frame" | "fos-frame-api" | "fos-frame-sync" | "fos-frame-mm" | "fos-frame-x86_64"
        | "fos-frame-aarch64" | "fos-frame-simd" | "fos-frame-pci" | "fos-boot" => {
            PlacementLayer::KernelFrame
        }
        "fos-seam-hosted-ffi"
        | "registry-check"
        | "nervec"
        | "depotd"
        | "ffsd"
        | "blockd"
        | "netd"
        | "wardend"
        | "witnessd"
        | "atlasd"
        | "sessiond"
        | "maild"
        | "init"
        | "hosted-plane"
        | "fos-net-proto"
        | "fos-image"
        | "fos-sh"
        | "fos-utils" => PlacementLayer::ServiceOrTool,
        n if n.starts_with("fos-frame-") => PlacementLayer::KernelFrame,
        n if n.starts_with("fos-nucleus-") => PlacementLayer::NucleusCore,
        n if n.starts_with("fos-graft-") => PlacementLayer::Graft,
        n if n.starts_with("fos-drv-") => PlacementLayer::Driver,
        n if n.starts_with("fos-svc-") || n.starts_with("fos-") => PlacementLayer::ServiceOrTool,
        n if AUTHORIZED_DRIVER_HOSTS.contains(&n) => PlacementLayer::ServiceOrTool,
        _ => PlacementLayer::External,
    }
}

/// Classification of a module within a kernel package under Plan §§5.3, 7.9, DEC-06.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModuleClass {
    KernelMechanism,
    ServicePolicyOrProtocol,
    ConfinedGraft,
    LabHarness,
    Unauthorized,
}

impl ModuleClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelMechanism => "KernelMechanism",
            Self::ServicePolicyOrProtocol => "ServicePolicyOrProtocol",
            Self::ConfinedGraft => "ConfinedGraft",
            Self::LabHarness => "LabHarness",
            Self::Unauthorized => "Unauthorized",
        }
    }
}

/// Independently reviewed placement boundary manifest (never derived from inspected source).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementBoundaryManifest {
    /// Authorized top-level modules per kernel package (`fos-nucleus-region`, `fos-boot`, ...).
    /// Any kernel module absent from this allowlist fails closed.
    pub authorized_kernel_modules: BTreeMap<String, BTreeSet<String>>,
    /// Known service policy/protocol/format/driver/sys modules -> proper owner package.
    pub service_module_owners: BTreeMap<String, String>,
    /// Known confined-Graft personality modules -> proper `fos-graft-*` owner package.
    pub graft_module_owners: BTreeMap<String, String>,
    /// Known simulator-only / lab harness modules -> proper `fos-lab` owner package.
    pub lab_module_owners: BTreeMap<String, String>,
    /// Packages permitted to be imported directly by `fos-graft-*` crates (besides `core` & `fos-graft-*`).
    pub authorized_graft_crates: BTreeSet<String>,
    /// Target-specific or bootstrap modules in kernel packages whose architectural owner
    /// has been independently reviewed (`(package, module) -> owner`) and which remain
    /// prohibited in the kernel crate (`ModuleClass::Unauthorized` -> fail closed) until
    /// relocated to their reviewed owner (e.g., `("fos-boot", "init_program") -> "init"`).
    pub reviewed_target_module_owners: BTreeMap<(String, String), String>,
}

impl PlacementBoundaryManifest {
    /// Canonical G1 placement policy derived directly from Plan §§5.3, 7.9, 32.1, and DEC-06.
    pub fn canonical_g1() -> Self {
        let mut authorized_kernel_modules: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        authorized_kernel_modules.insert(
            "fos-nucleus-region".to_owned(),
            [
                "bootfs",
                "channel",
                "containment",
                "cx",
                "evidence",
                "finalizer",
                "gateway",
                "label_flow",
                "labels",
                "memfs_pipe",
                "page_cache",
                "process",
                "pty_custody",
                "reclaim_ctrl",
                "ring",
                "service_route",
                "socket_obj",
                "vfs",
                "virtio_pci",
                "virtio_ring_io",
                "virtqueue_guard",
                "zone",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        );
        authorized_kernel_modules.insert(
            "fos-boot".to_owned(),
            [
                "boot_info",
                "cfg",
                "cold",
                "esp",
                "host_entry",
                "kernel",
                "lab_order",
                "memory_map",
                "nucleus",
                "release",
                "uefi_entry",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        );
        authorized_kernel_modules.insert(
            "fos-frame-x86_64".to_owned(),
            [
                "acpi", "cpuid", "ecam", "entropy", "fb", "hw", "idt", "markers", "paging", "seam",
                "smp", "topology", "user",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        );
        authorized_kernel_modules.insert(
            "fos-frame-aarch64".to_owned(),
            [
                "discovery",
                "ecam",
                "entropy",
                "features",
                "hw",
                "markers",
                "mmu",
                "seam",
                "smp",
                "topology",
                "vectors",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        );
        authorized_kernel_modules.insert(
            "fos-frame-api".to_owned(),
            [
                "acpi", "mm", "mmu", "power", "seam", "smp", "time", "trap", "unwind",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        );
        authorized_kernel_modules.insert("fos-frame-mm".to_owned(), BTreeSet::new());
        authorized_kernel_modules.insert("fos-frame-pci".to_owned(), BTreeSet::new());
        authorized_kernel_modules.insert("fos-frame-sync".to_owned(), BTreeSet::new());
        authorized_kernel_modules.insert("fos-nucleus-collections".to_owned(), BTreeSet::new());
        authorized_kernel_modules.insert("fos-nucleus-object".to_owned(), BTreeSet::new());
        authorized_kernel_modules.insert(
            "fos-nucleus-sched".to_owned(),
            ["port", "smp", "timer"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        );
        authorized_kernel_modules.insert(
            "fos-nucleus-vm".to_owned(),
            ["fault", "table"].into_iter().map(str::to_owned).collect(),
        );

        let service_module_owners: BTreeMap<String, String> = [
            ("warden", "wardend"),
            ("witness", "witnessd"),
            ("atlas", "atlasd"),
            ("sessiond", "sessiond"),
            ("mcp_gateway", "hosted-plane"),
            ("mail_leases", "maild"),
            ("init_supervisor", "init"),
            ("egress_broker", "netd"),
            ("net_proto", "fos-net-proto"),
            ("net_config", "netd"),
            ("netd_shards", "netd"),
            ("fs_proto", "ffsd"),
            ("block_ring", "blockd"),
            ("drv_framework", "fos-drv-kit"),
            ("hybrid_rtm", "fos-sys"),
        ]
        .into_iter()
        .map(|(m, o)| (m.to_owned(), o.to_owned()))
        .collect();

        let graft_module_owners: BTreeMap<String, String> = [
            ("elf_loader", "fos-graft-exec"),
            ("graft_tier0", "fos-graft-core"),
            ("graft_signals", "fos-graft-signal"),
            ("graft_sockets", "fos-graft-net"),
            ("proc_sys_dev", "fos-graft-synth"),
            ("seccomp_landlock", "fos-graft-core"),
        ]
        .into_iter()
        .map(|(m, o)| (m.to_owned(), o.to_owned()))
        .collect();

        let lab_module_owners: BTreeMap<String, String> = [("model_adapter", "fos-lab")]
            .into_iter()
            .map(|(m, o)| (m.to_owned(), o.to_owned()))
            .collect();

        let authorized_graft_crates: BTreeSet<String> = ["core", "fos_nucleus_cap_api"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        // Independently reviewed target-specific embedded user ELF fixtures (`SITE-BOOT-021`/`022`).
        // Both x86_64 and aarch64 `fos-boot::init_program` modules remain prohibited in the kernel
        // loader until sealed userspace `init` is booted independently; never exempted by `#[cfg]`.
        let reviewed_target_module_owners: BTreeMap<(String, String), String> = [(
            ("fos-boot".to_owned(), "init_program".to_owned()),
            "init".to_owned(),
        )]
        .into_iter()
        .collect();

        Self {
            authorized_kernel_modules,
            service_module_owners,
            graft_module_owners,
            lab_module_owners,
            authorized_graft_crates,
            reviewed_target_module_owners,
        }
    }

    /// Parse an independent placement boundary manifest from strict TOML.
    pub fn parse_toml(text: &str) -> Result<Self, String> {
        let doc = toml::parse(text)
            .map_err(|e| format!("invalid placement manifest TOML at line {}", e.line))?;
        let mut authorized_kernel_modules = BTreeMap::new();
        let mut service_module_owners = BTreeMap::new();
        let mut graft_module_owners = BTreeMap::new();
        let mut lab_module_owners = BTreeMap::new();
        let mut authorized_graft_crates = BTreeSet::new();
        let mut reviewed_target_module_owners = BTreeMap::new();

        if let Some(rows) = doc.arrays.get("kernel_package") {
            for row in rows {
                let pkg = row
                    .get_str("package")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        format!("missing kernel_package.package at line {}", row.line)
                    })?;
                let mods = row.get_array("authorized_modules").ok_or_else(|| {
                    format!(
                        "missing kernel_package.authorized_modules at line {}",
                        row.line
                    )
                })?;
                let mut set = BTreeSet::new();
                for m in mods {
                    if m.trim().is_empty() || !set.insert(m.clone()) {
                        return Err(format!(
                            "invalid or duplicate authorized_modules entry '{m}' at line {}",
                            row.line
                        ));
                    }
                }
                if authorized_kernel_modules
                    .insert(pkg.to_owned(), set)
                    .is_some()
                {
                    return Err(format!(
                        "duplicate kernel_package '{pkg}' at line {}",
                        row.line
                    ));
                }
            }
        }

        for (section, target_map) in [
            ("service_module", &mut service_module_owners),
            ("graft_module", &mut graft_module_owners),
            ("lab_module", &mut lab_module_owners),
        ] {
            if let Some(rows) = doc.arrays.get(section) {
                for row in rows {
                    let module = row
                        .get_str("module")
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| format!("missing {section}.module at line {}", row.line))?;
                    let owner = row
                        .get_str("owner")
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| format!("missing {section}.owner at line {}", row.line))?;
                    if target_map
                        .insert(module.to_owned(), owner.to_owned())
                        .is_some()
                    {
                        return Err(format!(
                            "duplicate {section}.module '{module}' at line {}",
                            row.line
                        ));
                    }
                }
            }
        }

        if let Some(graft) = doc.tables.get("graft") {
            let crates = graft
                .get_array("authorized_crates")
                .ok_or_else(|| format!("missing graft.authorized_crates at line {}", graft.line))?;
            for c in crates {
                let norm = crate_ident(c);
                if norm.is_empty() || !authorized_graft_crates.insert(norm) {
                    return Err(format!(
                        "invalid or duplicate graft.authorized_crates entry '{c}' at line {}",
                        graft.line
                    ));
                }
            }
        } else {
            authorized_graft_crates.insert("core".to_owned());
            authorized_graft_crates.insert("fos_nucleus_cap_api".to_owned());
        }

        if let Some(rows) = doc.arrays.get("reviewed_target_module") {
            for row in rows {
                let pkg = row
                    .get_str("package")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        format!(
                            "missing reviewed_target_module.package at line {}",
                            row.line
                        )
                    })?;
                let module = row
                    .get_str("module")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        format!("missing reviewed_target_module.module at line {}", row.line)
                    })?;
                let owner = row
                    .get_str("owner")
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        format!("missing reviewed_target_module.owner at line {}", row.line)
                    })?;
                if authorized_kernel_modules
                    .get(pkg)
                    .is_some_and(|set| set.contains(module))
                {
                    return Err(format!(
                        "contradictory manifest: '{pkg}::{module}' in both kernel_package and reviewed_target_module at line {}",
                        row.line
                    ));
                }
                if reviewed_target_module_owners
                    .insert((pkg.to_owned(), module.to_owned()), owner.to_owned())
                    .is_some()
                {
                    return Err(format!(
                        "duplicate reviewed_target_module '{pkg}::{module}' at line {}",
                        row.line
                    ));
                }
            }
        }

        if authorized_kernel_modules.is_empty()
            && service_module_owners.is_empty()
            && graft_module_owners.is_empty()
            && reviewed_target_module_owners.is_empty()
        {
            return Err("empty placement boundary manifest".to_owned());
        }

        Ok(Self {
            authorized_kernel_modules,
            service_module_owners,
            graft_module_owners,
            lab_module_owners,
            authorized_graft_crates,
            reviewed_target_module_owners,
        })
    }

    /// Classify a module declared inside a kernel package.
    pub fn classify_kernel_module(&self, package: &str, module: &str) -> (ModuleClass, String) {
        if let Some(owner) = self.service_module_owners.get(module) {
            return (ModuleClass::ServicePolicyOrProtocol, owner.clone());
        }
        if let Some(owner) = self.graft_module_owners.get(module) {
            return (ModuleClass::ConfinedGraft, owner.clone());
        }
        if let Some(owner) = self.lab_module_owners.get(module) {
            return (ModuleClass::LabHarness, owner.clone());
        }
        if let Some(owner) = self
            .reviewed_target_module_owners
            .get(&(package.to_owned(), module.to_owned()))
        {
            return (ModuleClass::Unauthorized, owner.clone());
        }
        if let Some(allowed) = self.authorized_kernel_modules.get(package) {
            if allowed.contains(module) {
                return (ModuleClass::KernelMechanism, package.to_owned());
            }
            return (ModuleClass::Unauthorized, "unreviewed".to_owned());
        }
        // Heuristic fail-closed guard for kernel crates without an explicit module table:
        // policy/graft/lab module names are still blocked even without a per-package row.
        if module.starts_with("graft_") {
            return (ModuleClass::ConfinedGraft, "fos-graft-core".to_owned());
        }
        if module.contains("policy") {
            return (
                ModuleClass::ServicePolicyOrProtocol,
                "service-owner".to_owned(),
            );
        }
        if module.starts_with("lab_") || module.starts_with("sim_") {
            return (ModuleClass::LabHarness, "fos-lab".to_owned());
        }
        (ModuleClass::KernelMechanism, package.to_owned())
    }
}

/// One Rust source file (raw or macro-expanded) belonging to a target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceFileUnit {
    /// Workspace-relative file path (e.g. `crates/nucleus/fos-nucleus-region/src/lib.rs`).
    pub rel_path: String,
    /// Logical Rust module path (e.g. `crate`, `crate::warden`, `crate::helper`).
    pub module_path: String,
    /// Raw or `rustc -Zunpretty=expanded` Rust source text.
    pub source: String,
}

/// One compiled/checked Cargo target with its declared Cargo dependencies and source units.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TargetPlacementUnit {
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
    pub embedding: String,
    pub target_triple: String,
    /// True when `files` contain compiler-expanded source (`rustc -Zunpretty=expanded`).
    pub expanded: bool,
    /// Normalized Rust crate identifiers (`fos_nucleus_object`, ...) declared as direct
    /// Cargo dependencies of this package/target/feature closure.
    pub declared_deps: BTreeSet<String>,
    pub files: Vec<SourceFileUnit>,
}

/// Exact reason why a placement check failed closed.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PlacementReason {
    SameCratePolicyBypass,
    GraftInKernelCrate,
    LabHelperInProduction,
    UnauthorizedKernelModule,
    TargetOnlyHelperBypass,
    GraftPrivateKernelImport,
    GraftAmbientAllocation,
    TransitiveForbiddenImport,
    MacroBypassImport,
    ServiceUndeclaredDependency,
    ForbiddenServiceReexport,
    ForbiddenLayerImport,
}

impl PlacementReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SameCratePolicyBypass => "SameCratePolicyBypass",
            Self::GraftInKernelCrate => "GraftInKernelCrate",
            Self::LabHelperInProduction => "LabHelperInProduction",
            Self::UnauthorizedKernelModule => "UnauthorizedKernelModule",
            Self::TargetOnlyHelperBypass => "TargetOnlyHelperBypass",
            Self::GraftPrivateKernelImport => "GraftPrivateKernelImport",
            Self::GraftAmbientAllocation => "GraftAmbientAllocation",
            Self::TransitiveForbiddenImport => "TransitiveForbiddenImport",
            Self::MacroBypassImport => "MacroBypassImport",
            Self::ServiceUndeclaredDependency => "ServiceUndeclaredDependency",
            Self::ForbiddenServiceReexport => "ForbiddenServiceReexport",
            Self::ForbiddenLayerImport => "ForbiddenLayerImport",
        }
    }
}

impl fmt::Display for PlacementReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One concrete placement violation with exact source location and first prohibited edge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementFinding {
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
    pub embedding: String,
    pub target_triple: String,
    pub file: String,
    pub line: u64,
    pub reason: PlacementReason,
    pub owner: String,
    pub edge: String,
    pub cfg_gate: Option<String>,
}

impl fmt::Display for PlacementFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "group=Placement package={} target={}/{} embedding={} triple={} file={} line={} reason={} owner={} edge={}",
            self.package,
            self.target_kind,
            self.target_name,
            self.embedding,
            self.target_triple,
            self.file,
            self.line,
            self.reason,
            self.owner,
            self.edge
        )?;
        if let Some(cfg) = &self.cfg_gate {
            write!(f, " cfg={cfg}")?;
        }
        Ok(())
    }
}

/// One observed module or import edge for the reachability inventory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedEdgeRecord {
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
    pub embedding: String,
    pub target_triple: String,
    pub file: String,
    pub line: u64,
    pub kind: String,
    pub edge: String,
    pub alias: Option<String>,
    pub is_pub: bool,
    pub cfg_gate: Option<String>,
    pub in_cfg_test: bool,
    pub owner: String,
    pub violation: Option<PlacementReason>,
}

/// Deterministic placement audit and reachability inventory across one or more targets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlacementReport {
    pub targets_scanned: usize,
    pub files_scanned: usize,
    pub edges_observed: usize,
    pub authorized_mechanism_modules: usize,
    pub misplaced_service_modules: usize,
    pub misplaced_graft_modules: usize,
    pub misplaced_lab_modules: usize,
    pub findings: Vec<PlacementFinding>,
    pub inventory: Vec<ObservedEdgeRecord>,
}

impl PlacementReport {
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn first_finding(&self) -> Option<&PlacementFinding> {
        self.findings.first()
    }

    /// Emit deterministic JSON summary + inventory (zero external crates).
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!(
            "  \"status\": \"{}\",\n",
            if self.passed() { "passed" } else { "failed" }
        ));
        out.push_str(&format!(
            "  \"targets_scanned\": {},\n",
            self.targets_scanned
        ));
        out.push_str(&format!("  \"files_scanned\": {},\n", self.files_scanned));
        out.push_str(&format!("  \"edges_observed\": {},\n", self.edges_observed));
        out.push_str(&format!(
            "  \"authorized_mechanism_modules\": {},\n",
            self.authorized_mechanism_modules
        ));
        out.push_str(&format!(
            "  \"misplaced_service_modules\": {},\n",
            self.misplaced_service_modules
        ));
        out.push_str(&format!(
            "  \"misplaced_graft_modules\": {},\n",
            self.misplaced_graft_modules
        ));
        out.push_str(&format!(
            "  \"misplaced_lab_modules\": {},\n",
            self.misplaced_lab_modules
        ));
        out.push_str(&format!(
            "  \"violations_count\": {},\n",
            self.findings.len()
        ));
        out.push_str("  \"findings\": [");
        for (idx, f) in self.findings.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("\n    {");
            out.push_str(&format!(
                "\"package\":{},\"target_kind\":{},\"target_name\":{},\"embedding\":{},\"target_triple\":{},\"file\":{},\"line\":{},\"reason\":{},\"owner\":{},\"edge\":{},\"cfg_gate\":{}",
                json_str(&f.package),
                json_str(&f.target_kind),
                json_str(&f.target_name),
                json_str(&f.embedding),
                json_str(&f.target_triple),
                json_str(&f.file),
                f.line,
                json_str(f.reason.as_str()),
                json_str(&f.owner),
                json_str(&f.edge),
                match &f.cfg_gate {
                    Some(c) => json_str(c),
                    None => "null".to_owned(),
                }
            ));
            out.push('}');
        }
        if !self.findings.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("],\n");
        out.push_str("  \"inventory\": [");
        for (idx, rec) in self.inventory.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("\n    {");
            out.push_str(&format!(
                "\"package\":{},\"target_kind\":{},\"target_name\":{},\"embedding\":{},\"target_triple\":{},\"file\":{},\"line\":{},\"kind\":{},\"edge\":{},\"alias\":{},\"is_pub\":{},\"cfg_gate\":{},\"in_cfg_test\":{},\"owner\":{},\"violation\":{}",
                json_str(&rec.package),
                json_str(&rec.target_kind),
                json_str(&rec.target_name),
                json_str(&rec.embedding),
                json_str(&rec.target_triple),
                json_str(&rec.file),
                rec.line,
                json_str(&rec.kind),
                json_str(&rec.edge),
                match &rec.alias {
                    Some(a) => json_str(a),
                    None => "null".to_owned(),
                },
                rec.is_pub,
                match &rec.cfg_gate {
                    Some(c) => json_str(c),
                    None => "null".to_owned(),
                },
                rec.in_cfg_test,
                json_str(&rec.owner),
                match rec.violation {
                    Some(v) => json_str(v.as_str()),
                    None => "null".to_owned(),
                }
            ));
            out.push('}');
        }
        if !self.inventory.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

pub(crate) fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Zero-dependency Rust tokenizer & item extractor
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TokKind {
    Ident(String),
    StrLit(String),
    ColonColon,
    Pound,
    Bang,
    Semi,
    Comma,
    Star,
    Eq,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Other(char),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Token {
    pub(crate) kind: TokKind,
    pub(crate) line: u64,
}

fn skip_raw_string_lit(bytes: &[u8], start: usize) -> Option<(usize, u64, String)> {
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
    let content_start = j;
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
                let s = String::from_utf8_lossy(&bytes[content_start..j]).into_owned();
                return Some((k, lines, s));
            }
        }
        j += 1;
    }
    Some((bytes.len(), lines, String::new()))
}

pub(crate) fn tokenize_rust(source: &str) -> Vec<Token> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line: u64 = 1;
    let mut block_depth: usize = 0;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'\n' {
                line += 1;
                i += 1;
            } else if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Raw identifier `r#ident` (supporting RFC 2457 non-ASCII identifiers).
        if b == b'r' && i + 2 < len && bytes[i + 1] == b'#' {
            let next_starts = bytes[i + 2].is_ascii_alphabetic()
                || bytes[i + 2] == b'_'
                || (bytes[i + 2] >= 0x80
                    && source
                        .get(i + 2..)
                        .and_then(|s| s.chars().next())
                        .is_some_and(char::is_alphabetic));
            if next_starts {
                let tok_line = line;
                i += 2;
                let start = i;
                if let Some(rest) = source.get(i..) {
                    for ch in rest.chars() {
                        if ch.is_alphanumeric() || ch == '_' {
                            i += ch.len_utf8();
                        } else {
                            break;
                        }
                    }
                }
                let ident = source[start..i].to_owned();
                tokens.push(Token {
                    kind: TokKind::Ident(ident),
                    line: tok_line,
                });
                continue;
            }
        }
        // Raw string literal
        if (b == b'r' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'r'))
            && let Some((end, added_lines, s)) = skip_raw_string_lit(bytes, i)
        {
            tokens.push(Token {
                kind: TokKind::StrLit(s),
                line,
            });
            i = end;
            line += added_lines;
            continue;
        }
        // Normal / byte / C string literal
        if b == b'"' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"') {
            let tok_line = line;
            i += if b == b'"' { 1 } else { 2 };
            let mut s = String::new();
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    let esc = bytes[i + 1];
                    if esc < 0x80 {
                        match esc {
                            b'\n' => line += 1,
                            b'n' => s.push('\n'),
                            b'r' => s.push('\r'),
                            b't' => s.push('\t'),
                            b'\\' => s.push('\\'),
                            b'"' => s.push('"'),
                            _ => s.push(esc as char),
                        }
                        i += 2;
                    } else if let Some(ch) = source[i + 1..].chars().next() {
                        s.push(ch);
                        i += 1 + ch.len_utf8();
                    } else {
                        i += 2;
                    }
                    continue;
                }
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] < 0x80 {
                    s.push(bytes[i] as char);
                    i += 1;
                } else if let Some(ch) = source[i..].chars().next() {
                    s.push(ch);
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            tokens.push(Token {
                kind: TokKind::StrLit(s),
                line: tok_line,
            });
            continue;
        }
        // Byte char literal `b'x'` or `b'\''`
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
            i += 2;
            while i < len && bytes[i] != b'\'' && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i < len && bytes[i] == b'\'' {
                i += 1;
            }
            continue;
        }
        // Char literal (avoiding lifetimes like `'a`, handling escapes and UTF-8 scalars).
        if b == b'\'' {
            if i + 2 < len && bytes[i + 1] == b'\\' {
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        break;
                    }
                    i += 1;
                }
                continue;
            } else if let Some(rest) = source.get(i + 1..) {
                let mut chars = rest.chars();
                if let Some(ch) = chars.next()
                    && ch != '\n'
                    && chars.next() == Some('\'')
                {
                    i += 1 + ch.len_utf8() + 1;
                    continue;
                }
            }
        }
        let starts_ident = b.is_ascii_alphabetic()
            || b == b'_'
            || (b >= 0x80
                && source
                    .get(i..)
                    .and_then(|s| s.chars().next())
                    .is_some_and(char::is_alphabetic));
        if starts_ident {
            let tok_line = line;
            let start = i;
            if let Some(rest) = source.get(i..) {
                for ch in rest.chars() {
                    if ch.is_alphanumeric() || ch == '_' {
                        i += ch.len_utf8();
                    } else {
                        break;
                    }
                }
            }
            let ident = source[start..i].to_owned();
            tokens.push(Token {
                kind: TokKind::Ident(ident),
                line: tok_line,
            });
            continue;
        }
        if b == b':' && i + 1 < len && bytes[i + 1] == b':' {
            tokens.push(Token {
                kind: TokKind::ColonColon,
                line,
            });
            i += 2;
            continue;
        }
        let kind = match b {
            b'#' => TokKind::Pound,
            b'!' => TokKind::Bang,
            b';' => TokKind::Semi,
            b',' => TokKind::Comma,
            b'*' => TokKind::Star,
            b'=' => TokKind::Eq,
            b'{' => TokKind::LBrace,
            b'}' => TokKind::RBrace,
            b'(' => TokKind::LParen,
            b')' => TokKind::RParen,
            b'[' => TokKind::LBracket,
            b']' => TokKind::RBracket,
            other => TokKind::Other(other as char),
        };
        tokens.push(Token { kind, line });
        i += 1;
    }

    tokens
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ItemVis {
    Private,
    Restricted,
    Public,
}

impl ItemVis {
    fn is_public(self) -> bool {
        matches!(self, Self::Public)
    }

    fn is_crate_visible(self) -> bool {
        matches!(self, Self::Public | Self::Restricted)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedModDecl {
    name: String,
    is_pub: bool,
    is_inline: bool,
    path_attr: Option<String>,
    extra_path_attrs: Vec<String>,
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    line: u64,
    enclosing_mod_depth: usize,
    inline_mod_path: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedExternCrate {
    crate_name: String,
    alias: Option<String>,
    vis: ItemVis,
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    line: u64,
    inline_mod_path: Vec<String>,
    in_block_scope: bool,
    scope_id: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedUseItem {
    leading_colons: bool,
    segments: Vec<String>,
    alias: Option<String>,
    is_glob: bool,
    vis: ItemVis,
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    line: u64,
    inline_mod_path: Vec<String>,
    in_block_scope: bool,
    scope_id: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedQualifiedPath {
    leading_colons: bool,
    segments: Vec<String>,
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    line: u64,
    inline_mod_path: Vec<String>,
    in_block_scope: bool,
    scope_id: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedLocalItem {
    name: String,
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    inline_mod_path: Vec<String>,
    in_block_scope: bool,
    scope_id: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedMacroFact {
    kind: String, // "macro_rules" | "macro_call" | "include"
    name: String,
    referenced_idents: Vec<String>,
    included_path: Option<String>,
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    line: u64,
}

#[derive(Clone, Debug, Default)]
struct FileFacts {
    mods: Vec<ParsedModDecl>,
    extern_crates: Vec<ParsedExternCrate>,
    uses: Vec<ParsedUseItem>,
    qualified_paths: Vec<ParsedQualifiedPath>,
    local_items: Vec<ParsedLocalItem>,
    macros: Vec<ParsedMacroFact>,
    /// Maps each lexical block scope ID to its enclosing block/module scope ID,
    /// stopping at module boundaries so aliases never leak across modules.
    block_parents: BTreeMap<usize, usize>,
}

pub(crate) fn is_ident(tok: Option<&Token>, expected: &str) -> bool {
    matches!(tok, Some(Token { kind: TokKind::Ident(s), .. }) if s == expected)
}

pub(crate) fn render_attr_tokens(tokens: &[Token]) -> String {
    let mut out = String::new();
    for tok in tokens {
        match &tok.kind {
            TokKind::Ident(s) => {
                if !out.is_empty()
                    && !out.ends_with('(')
                    && !out.ends_with(':')
                    && !out.ends_with(' ')
                {
                    out.push(' ');
                }
                out.push_str(s);
            }
            TokKind::StrLit(s) => {
                out.push('"');
                for ch in s.chars() {
                    match ch {
                        '\\' => out.push_str("\\\\"),
                        '"' => out.push_str("\\\""),
                        _ => out.push(ch),
                    }
                }
                out.push('"');
            }
            TokKind::ColonColon => out.push_str("::"),
            TokKind::Comma => out.push_str(", "),
            TokKind::Eq => out.push_str(" = "),
            TokKind::LParen => out.push('('),
            TokKind::RParen => out.push(')'),
            TokKind::LBracket => out.push('['),
            TokKind::RBracket => out.push(']'),
            TokKind::LBrace => out.push('{'),
            TokKind::RBrace => out.push('}'),
            TokKind::Bang => out.push('!'),
            TokKind::Pound => out.push('#'),
            TokKind::Semi => out.push(';'),
            TokKind::Star => out.push('*'),
            TokKind::Other(c) => out.push(*c),
        }
    }
    out.trim().to_owned()
}

const MAX_CFG_PARSE_DEPTH: usize = 32;
const MAX_MACRO_SCAN_DEPTH: usize = 32;

pub(crate) fn is_cfg_test_expr(expr: &str) -> bool {
    is_cfg_test_expr_inner(expr, 0)
}

fn is_cfg_test_expr_inner(expr: &str, depth: usize) -> bool {
    if depth >= MAX_CFG_PARSE_DEPTH {
        return false;
    }
    let trimmed = expr.trim();
    if trimmed == "test" {
        return true;
    }
    let Some(after_all) = trimmed.strip_prefix("all") else {
        return false;
    };
    let after_all = after_all.trim_start();
    let Some(rest) = after_all.strip_prefix('(') else {
        return false;
    };
    let Some(inner) = rest.strip_suffix(')') else {
        return false;
    };
    let bytes = inner.as_bytes();
    let mut paren_depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut start = 0usize;
    let mut parts = Vec::new();
    for (idx, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => paren_depth += 1,
            b')' => {
                if paren_depth == 0 {
                    return false;
                }
                paren_depth -= 1;
            }
            b',' if paren_depth == 0 => {
                parts.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_str || paren_depth != 0 {
        return false;
    }
    parts.push(&inner[start..]);
    parts
        .into_iter()
        .any(|part| is_cfg_test_expr_inner(part, depth + 1))
}

pub(crate) fn combine_cfg_expr(prev: Option<String>, next: String) -> String {
    match prev {
        Some(p) => format!("all({p}, {next})"),
        None => next,
    }
}

fn is_scannable_expr_macro(name: &str) -> bool {
    matches!(
        name,
        "cfg_if"
            | "asm"
            | "global_asm"
            | "naked_asm"
            | "vec"
            | "format"
            | "format_args"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "matches"
            | "panic"
            | "todo"
            | "unimplemented"
            | "unreachable"
    )
}

pub(crate) fn find_matching_delim(tokens: &[Token], open_idx: usize) -> Option<usize> {
    let (open, close) = match tokens.get(open_idx)?.kind {
        TokKind::LBracket => (&TokKind::LBracket, &TokKind::RBracket),
        TokKind::LParen => (&TokKind::LParen, &TokKind::RParen),
        TokKind::LBrace => (&TokKind::LBrace, &TokKind::RBrace),
        _ => return None,
    };
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if &tok.kind == open {
            depth += 1;
        } else if &tok.kind == close {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

/// Parse a `use` tree recursively starting at `pos`, appending flattened paths into `out`.
#[allow(clippy::too_many_arguments)]
fn parse_use_tree(
    tokens: &[Token],
    mut pos: usize,
    prefix: &[String],
    leading_colons: bool,
    vis: ItemVis,
    cfg_gate: &Option<String>,
    in_cfg_test: bool,
    line: u64,
    inline_mod_path: &[String],
    in_block_scope: bool,
    scope_id: usize,
    out: &mut Vec<ParsedUseItem>,
) -> usize {
    let mut local_leading = leading_colons;
    let mut segs = prefix.to_vec();
    if prefix.is_empty()
        && matches!(
            tokens.get(pos),
            Some(Token {
                kind: TokKind::ColonColon,
                ..
            })
        )
    {
        local_leading = true;
        pos += 1;
    }

    loop {
        match tokens.get(pos) {
            Some(Token {
                kind: TokKind::Star,
                ..
            }) => {
                pos += 1;
                out.push(ParsedUseItem {
                    leading_colons: local_leading,
                    segments: segs,
                    alias: None,
                    is_glob: true,
                    vis,
                    cfg_gate: cfg_gate.clone(),
                    in_cfg_test,
                    line,
                    inline_mod_path: inline_mod_path.to_vec(),
                    in_block_scope,
                    scope_id,
                });
                return pos;
            }
            Some(Token {
                kind: TokKind::LBrace,
                ..
            }) => {
                pos += 1;
                while pos < tokens.len() && !matches!(tokens[pos].kind, TokKind::RBrace) {
                    pos = parse_use_tree(
                        tokens,
                        pos,
                        &segs,
                        local_leading,
                        vis,
                        cfg_gate,
                        in_cfg_test,
                        line,
                        inline_mod_path,
                        in_block_scope,
                        scope_id,
                        out,
                    );
                    if matches!(
                        tokens.get(pos),
                        Some(Token {
                            kind: TokKind::Comma,
                            ..
                        })
                    ) {
                        pos += 1;
                    } else {
                        break;
                    }
                }
                if matches!(
                    tokens.get(pos),
                    Some(Token {
                        kind: TokKind::RBrace,
                        ..
                    })
                ) {
                    pos += 1;
                }
                return pos;
            }
            Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) => {
                if name == "self" && !segs.is_empty() {
                    pos += 1;
                } else {
                    segs.push(name.clone());
                    pos += 1;
                }
                if matches!(
                    tokens.get(pos),
                    Some(Token {
                        kind: TokKind::ColonColon,
                        ..
                    })
                ) {
                    pos += 1;
                    continue;
                }
                let mut alias = None;
                if is_ident(tokens.get(pos), "as") {
                    pos += 1;
                    if let Some(Token {
                        kind: TokKind::Ident(a),
                        ..
                    }) = tokens.get(pos)
                    {
                        alias = Some(a.clone());
                        pos += 1;
                    }
                }
                if !segs.is_empty() {
                    out.push(ParsedUseItem {
                        leading_colons: local_leading,
                        segments: segs,
                        alias,
                        is_glob: false,
                        vis,
                        cfg_gate: cfg_gate.clone(),
                        in_cfg_test,
                        line,
                        inline_mod_path: inline_mod_path.to_vec(),
                        in_block_scope,
                        scope_id,
                    });
                }
                return pos;
            }
            _ => return pos,
        }
    }
}

#[derive(Clone, Debug)]
struct ScopeEntry {
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    mod_name: Option<String>,
    is_block: bool,
    scope_id: usize,
}

#[derive(Clone, Debug)]
struct PendingCfg {
    expr: String,
    brace_depth: usize,
    paren_depth: usize,
    bracket_depth: usize,
    angle_depth: usize,
    in_item_header: bool,
    subpart_only: bool,
}

fn active_cfg(
    file_scope: &ScopeEntry,
    scopes: &[ScopeEntry],
    pending_cfgs: &[PendingCfg],
) -> (Option<String>, bool) {
    let mut parts = Vec::new();
    let mut in_test = file_scope.in_cfg_test;
    if let Some(c) = &file_scope.cfg_gate {
        parts.push(c.as_str());
    }
    for s in scopes {
        if s.in_cfg_test {
            in_test = true;
        }
        if let Some(c) = &s.cfg_gate {
            parts.push(c.as_str());
        }
    }
    for p in pending_cfgs {
        if is_cfg_test_expr(&p.expr) {
            in_test = true;
        } else {
            parts.push(p.expr.as_str());
        }
    }
    let gate = if parts.is_empty() {
        None
    } else {
        Some(parts.join(" && "))
    };
    (gate, in_test)
}

fn extract_file_facts(source: &str) -> FileFacts {
    let tokens = tokenize_rust(source);
    let mut facts = FileFacts::default();
    let mut next_scope_id = 1usize;
    extract_tokens_facts(
        &tokens,
        None,
        false,
        &[],
        0,
        false,
        0,
        false,
        &mut next_scope_id,
        &mut facts,
    );
    facts
}

fn extract_cfg_attr_paths(inner: &[Token], out: &mut Vec<String>, depth: usize) {
    if depth >= MAX_CFG_PARSE_DEPTH
        || !is_ident(inner.first(), "cfg_attr")
        || !matches!(
            inner.get(1),
            Some(Token {
                kind: TokKind::LParen,
                ..
            })
        )
    {
        return;
    }
    let Some(rp) = find_matching_delim(inner, 1) else {
        return;
    };
    let args = &inner[2..rp];
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut slices = Vec::new();
    let mut start = 0usize;
    for (idx, tok) in args.iter().enumerate() {
        match tok.kind {
            TokKind::LParen => paren_depth += 1,
            TokKind::RParen => paren_depth = paren_depth.saturating_sub(1),
            TokKind::LBracket => bracket_depth += 1,
            TokKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
            TokKind::LBrace => brace_depth += 1,
            TokKind::RBrace => brace_depth = brace_depth.saturating_sub(1),
            TokKind::Comma if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                slices.push(&args[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < args.len() {
        slices.push(&args[start..]);
    }
    // Skip condition slice 0; inspect every meta-item argument after the first comma.
    for arg in slices.into_iter().skip(1) {
        if is_ident(arg.first(), "path")
            && matches!(
                arg.get(1),
                Some(Token {
                    kind: TokKind::Eq,
                    ..
                })
            )
            && let Some(Token {
                kind: TokKind::StrLit(p),
                ..
            }) = arg.get(2)
        {
            out.push(p.clone());
        } else if is_ident(arg.first(), "cfg_attr") {
            extract_cfg_attr_paths(arg, out, depth + 1);
        }
    }
}

fn current_inline_mod_path(base_mod_path: &[String], scopes: &[ScopeEntry]) -> Vec<String> {
    let mut path = base_mod_path.to_vec();
    for s in scopes {
        if let Some(name) = &s.mod_name {
            path.push(name.clone());
        }
    }
    path
}

fn effective_module_path(file_module_path: &str, inline_mod_path: &[String]) -> String {
    let mut out = if file_module_path.is_empty() {
        "crate".to_owned()
    } else {
        file_module_path.to_owned()
    };
    for seg in inline_mod_path {
        out.push_str("::");
        out.push_str(seg);
    }
    out
}

fn export_mod_prefix(own_ident: &str, eff_mod: &str) -> String {
    if eff_mod == "crate" || eff_mod.is_empty() {
        own_ident.to_owned()
    } else if let Some(rest) = eff_mod.strip_prefix("crate::") {
        format!("{own_ident}::{rest}")
    } else {
        format!("{own_ident}::{eff_mod}")
    }
}

type ScopedLocalMods = BTreeMap<String, BTreeSet<String>>;

fn is_scoped_local_mod(
    local_mods_by_scope: &ScopedLocalMods,
    eff_mod: &str,
    ident: &str,
    target: &TargetPlacementUnit,
) -> bool {
    if is_std_facade_crate(ident)
        || is_known_workspace_crate_ident(ident)
        || target.declared_deps.contains(ident)
    {
        return false;
    }
    local_mods_by_scope
        .get(eff_mod)
        .is_some_and(|mods| mods.contains(ident))
}

fn is_in_block_scope(root_in_block: bool, scopes: &[ScopeEntry]) -> bool {
    root_in_block || scopes.iter().any(|s| s.is_block)
}

fn current_scope_id(root_scope_id: usize, scopes: &[ScopeEntry]) -> usize {
    scopes.last().map_or(root_scope_id, |s| s.scope_id)
}

fn detect_local_item_name(tokens: &[Token], i: usize) -> Option<(String, usize)> {
    let TokKind::Ident(kw) = &tokens.get(i)?.kind else {
        return None;
    };
    match kw.as_str() {
        "fn" => {
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(i + 1)
                && matches!(
                    tokens.get(i + 2).map(|t| &t.kind),
                    Some(TokKind::LParen | TokKind::Other('<'))
                )
            {
                return Some((name.clone(), i + 2));
            }
        }
        "struct" => {
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(i + 1)
                && (matches!(
                    tokens.get(i + 2).map(|t| &t.kind),
                    Some(TokKind::LBrace | TokKind::LParen | TokKind::Semi | TokKind::Other('<'))
                ) || is_ident(tokens.get(i + 2), "where"))
            {
                return Some((name.clone(), i + 2));
            }
        }
        "enum" | "union" => {
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(i + 1)
                && (matches!(
                    tokens.get(i + 2).map(|t| &t.kind),
                    Some(TokKind::LBrace | TokKind::Other('<'))
                ) || is_ident(tokens.get(i + 2), "where"))
            {
                return Some((name.clone(), i + 2));
            }
        }
        "trait" => {
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(i + 1)
                && (matches!(
                    tokens.get(i + 2).map(|t| &t.kind),
                    Some(TokKind::LBrace | TokKind::Other('<') | TokKind::Other(':'))
                ) || is_ident(tokens.get(i + 2), "where"))
            {
                return Some((name.clone(), i + 2));
            }
        }
        "const" => {
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(i + 1)
                && name != "_"
                && matches!(
                    tokens.get(i + 2).map(|t| &t.kind),
                    Some(TokKind::Other(':'))
                )
            {
                return Some((name.clone(), i + 2));
            }
        }
        "static" => {
            let name_idx = if is_ident(tokens.get(i + 1), "mut") {
                i + 2
            } else {
                i + 1
            };
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(name_idx)
                && matches!(
                    tokens.get(name_idx + 1).map(|t| &t.kind),
                    Some(TokKind::Other(':'))
                )
            {
                return Some((name.clone(), name_idx + 1));
            }
        }
        "type" => {
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(i + 1)
                && matches!(
                    tokens.get(i + 2).map(|t| &t.kind),
                    Some(TokKind::Eq | TokKind::Other('<') | TokKind::Semi)
                )
            {
                return Some((name.clone(), i + 2));
            }
        }
        _ => {}
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn extract_tokens_facts(
    tokens: &[Token],
    base_cfg_gate: Option<String>,
    base_in_cfg_test: bool,
    base_mod_path: &[String],
    root_scope_id: usize,
    root_in_block: bool,
    macro_depth: usize,
    in_cfg_if: bool,
    next_scope_id: &mut usize,
    facts: &mut FileFacts,
) {
    let mut file_scope = ScopeEntry {
        cfg_gate: base_cfg_gate,
        in_cfg_test: base_in_cfg_test,
        mod_name: None,
        is_block: root_in_block,
        scope_id: root_scope_id,
    };
    let mut scopes: Vec<ScopeEntry> = Vec::new();
    let mut pending_cfgs: Vec<PendingCfg> = Vec::new();
    let mut pending_paths: Vec<String> = Vec::new();
    let mut pending_vis = ItemVis::Private;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut angle_depth = 0usize;
    let mut in_header = false;

    let pop_local_cfg = |pending_cfgs: &mut Vec<PendingCfg>,
                         b: usize,
                         p: usize,
                         k: usize,
                         a: usize|
     -> Option<String> {
        if pending_cfgs.last().is_some_and(|c| {
            c.brace_depth == b && c.paren_depth == p && c.bracket_depth == k && c.angle_depth == a
        }) {
            pending_cfgs.pop().map(|c| c.expr)
        } else {
            None
        }
    };

    let mut i = 0usize;
    let n = tokens.len();

    while i < n {
        // Attributes: `#[...]` or `#![...]`
        if matches!(tokens[i].kind, TokKind::Pound) {
            let is_inner = matches!(
                tokens.get(i + 1),
                Some(Token {
                    kind: TokKind::Bang,
                    ..
                })
            );
            let bracket_idx = if is_inner { i + 2 } else { i + 1 };
            if matches!(
                tokens.get(bracket_idx),
                Some(Token {
                    kind: TokKind::LBracket,
                    ..
                })
            ) && let Some(end_bracket) = find_matching_delim(tokens, bracket_idx)
            {
                let inner = &tokens[bracket_idx + 1..end_bracket];
                if !inner.is_empty() {
                    if is_ident(inner.first(), "cfg")
                        && matches!(
                            inner.get(1),
                            Some(Token {
                                kind: TokKind::LParen,
                                ..
                            })
                        )
                        && let Some(rp) = find_matching_delim(inner, 1)
                    {
                        let expr = render_attr_tokens(&inner[2..rp]);
                        if is_inner {
                            let is_test = is_cfg_test_expr(&expr);
                            let target_scope = scopes.last_mut().unwrap_or(&mut file_scope);
                            if is_test {
                                target_scope.in_cfg_test = true;
                            } else {
                                let prev = target_scope.cfg_gate.take();
                                target_scope.cfg_gate = Some(combine_cfg_expr(prev, expr));
                            }
                        } else {
                            let cur_brace = scopes.len();
                            let subpart = in_header || angle_depth > 0;
                            if let Some(last) = pending_cfgs.last_mut().filter(|c| {
                                !c.in_item_header
                                    && c.subpart_only == subpart
                                    && c.brace_depth == cur_brace
                                    && c.paren_depth == paren_depth
                                    && c.bracket_depth == bracket_depth
                                    && c.angle_depth == angle_depth
                            }) {
                                let prev = std::mem::take(&mut last.expr);
                                last.expr = combine_cfg_expr(Some(prev), expr);
                            } else {
                                pending_cfgs.push(PendingCfg {
                                    expr,
                                    brace_depth: cur_brace,
                                    paren_depth,
                                    bracket_depth,
                                    angle_depth,
                                    in_item_header: false,
                                    subpart_only: subpart,
                                });
                            }
                        }
                    } else if !is_inner
                        && is_ident(inner.first(), "path")
                        && matches!(
                            inner.get(1),
                            Some(Token {
                                kind: TokKind::Eq,
                                ..
                            })
                        )
                        && let Some(Token {
                            kind: TokKind::StrLit(p),
                            ..
                        }) = inner.get(2)
                    {
                        pending_paths.push(p.clone());
                    } else if !is_inner && is_ident(inner.first(), "cfg_attr") {
                        extract_cfg_attr_paths(inner, &mut pending_paths, 0);
                    }
                }
                i = end_bracket + 1;
                continue;
            }
        }

        // Track brace, paren, bracket, and generic-header angle scopes so
        // parameter/field/generic `#[cfg(...)]` attributes cannot leak into item bodies.
        if matches!(tokens[i].kind, TokKind::LBrace) {
            // Discard any subpart-only cfg (e.g. `where #[cfg(test)] T: Copy` or unclosed
            // `<#[cfg(test)] T>`) before attaching the item's own outer cfg to `{`.
            while pending_cfgs.last().is_some_and(|c| {
                c.brace_depth == scopes.len()
                    && c.paren_depth == paren_depth
                    && c.bracket_depth == bracket_depth
                    && (c.subpart_only || c.angle_depth > 0)
            }) {
                let _ = pending_cfgs.pop();
            }
            let consumed = pop_local_cfg(
                &mut pending_cfgs,
                scopes.len(),
                paren_depth,
                bracket_depth,
                0,
            );
            in_header = false;
            angle_depth = 0;
            let is_test = consumed.as_deref().is_some_and(is_cfg_test_expr);
            let gate = consumed.filter(|c| !is_cfg_test_expr(c));
            let parent_sid = current_scope_id(root_scope_id, &scopes);
            let is_cfg_if_branch = in_cfg_if && scopes.is_empty() && !root_in_block;
            let is_block = !is_cfg_if_branch;
            let sid = *next_scope_id;
            *next_scope_id += 1;
            facts.block_parents.insert(sid, parent_sid);
            scopes.push(ScopeEntry {
                cfg_gate: gate,
                in_cfg_test: is_test,
                mod_name: None,
                is_block,
                scope_id: sid,
            });
            pending_vis = ItemVis::Private;
            pending_paths.clear();
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokKind::RBrace) {
            let popped_depth = scopes.len();
            let _ = scopes.pop();
            in_header = false;
            angle_depth = 0;
            while pending_cfgs.last().is_some_and(|c| {
                c.brace_depth >= popped_depth
                    || (c.brace_depth == scopes.len()
                        && c.paren_depth == paren_depth
                        && c.bracket_depth == bracket_depth)
            }) {
                let _ = pending_cfgs.pop();
            }
            pending_paths.clear();
            pending_vis = ItemVis::Private;
            i += 1;
            continue;
        }
        if in_header
            && paren_depth == 0
            && bracket_depth == 0
            && matches!(tokens[i].kind, TokKind::Other('<'))
        {
            angle_depth += 1;
            i += 1;
            continue;
        }
        if in_header
            && paren_depth == 0
            && bracket_depth == 0
            && angle_depth > 0
            && matches!(tokens[i].kind, TokKind::Other('>'))
            && !matches!(
                tokens.get(i.wrapping_sub(1)).map(|t| &t.kind),
                Some(TokKind::Other('-'))
            )
        {
            angle_depth -= 1;
            while pending_cfgs
                .last()
                .is_some_and(|c| c.angle_depth > angle_depth)
            {
                let _ = pending_cfgs.pop();
            }
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokKind::LParen) {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokKind::RParen) {
            paren_depth = paren_depth.saturating_sub(1);
            let mut cleared = false;
            while pending_cfgs
                .last()
                .is_some_and(|c| c.paren_depth > paren_depth)
            {
                let _ = pending_cfgs.pop();
                cleared = true;
            }
            if cleared {
                pending_paths.clear();
                pending_vis = ItemVis::Private;
            }
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokKind::LBracket) {
            bracket_depth += 1;
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokKind::RBracket) {
            bracket_depth = bracket_depth.saturating_sub(1);
            let mut cleared = false;
            while pending_cfgs
                .last()
                .is_some_and(|c| c.bracket_depth > bracket_depth)
            {
                let _ = pending_cfgs.pop();
                cleared = true;
            }
            if cleared {
                pending_paths.clear();
                pending_vis = ItemVis::Private;
            }
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokKind::Comma) {
            if pending_cfgs.last().is_some_and(|c| {
                !c.in_item_header
                    && c.brace_depth == scopes.len()
                    && c.paren_depth == paren_depth
                    && c.bracket_depth == bracket_depth
                    && c.angle_depth == angle_depth
            }) {
                let _ = pending_cfgs.pop();
                pending_paths.clear();
                pending_vis = ItemVis::Private;
            }
            i += 1;
            continue;
        }

        // Visibility prefix `pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`
        if is_ident(tokens.get(i), "pub") {
            let mut next = i + 1;
            let mut vis = ItemVis::Public;
            if matches!(
                tokens.get(next),
                Some(Token {
                    kind: TokKind::LParen,
                    ..
                })
            ) && let Some(rp) = find_matching_delim(tokens, next)
            {
                // `pub(crate)` / `pub(super)` / `pub(in ...)` is restricted visibility:
                // visible intra-crate, never an unrestricted cross-crate export.
                vis = ItemVis::Restricted;
                next = rp + 1;
            }
            pending_vis = vis;
            i = next;
            continue;
        }

        // `macro_rules! name { ... }`
        if is_ident(tokens.get(i), "macro_rules")
            && matches!(
                tokens.get(i + 1),
                Some(Token {
                    kind: TokKind::Bang,
                    ..
                })
            )
            && let Some(Token {
                kind: TokKind::Ident(mname),
                line,
            }) = tokens.get(i + 2)
        {
            let mname = mname.clone();
            let line = *line;
            let (cfg_gate, in_cfg_test) = active_cfg(&file_scope, &scopes, &pending_cfgs);
            let inline_mod_path = current_inline_mod_path(base_mod_path, &scopes);
            let cur_in_block = is_in_block_scope(root_in_block, &scopes);
            let cur_sid = current_scope_id(root_scope_id, &scopes);
            facts.local_items.push(ParsedLocalItem {
                name: mname.clone(),
                cfg_gate: cfg_gate.clone(),
                in_cfg_test,
                inline_mod_path,
                in_block_scope: cur_in_block,
                scope_id: cur_sid,
            });
            let mut end_idx = i + 3;
            let mut idents = Vec::new();
            if matches!(
                tokens.get(i + 3),
                Some(Token {
                    kind: TokKind::LBrace | TokKind::LParen | TokKind::LBracket,
                    ..
                })
            ) && let Some(close) = find_matching_delim(tokens, i + 3)
            {
                let body = &tokens[i + 4..close];
                for (bi, tok) in body.iter().enumerate() {
                    if let TokKind::Ident(id) = &tok.kind {
                        idents.push(id.clone());
                        if id == "include"
                            && matches!(
                                body.get(bi + 1),
                                Some(Token {
                                    kind: TokKind::Bang,
                                    ..
                                })
                            )
                        {
                            let inc_path = body
                                .get(bi + 2)
                                .filter(|t| {
                                    matches!(
                                        t.kind,
                                        TokKind::LParen | TokKind::LBrace | TokKind::LBracket
                                    )
                                })
                                .and_then(|_| find_matching_delim(body, bi + 2))
                                .and_then(|c| {
                                    body[bi + 3..c].iter().find_map(|t| match &t.kind {
                                        TokKind::StrLit(s) => Some(s.clone()),
                                        _ => None,
                                    })
                                });
                            facts.macros.push(ParsedMacroFact {
                                kind: "include".to_owned(),
                                name: "include".to_owned(),
                                referenced_idents: Vec::new(),
                                included_path: inc_path,
                                cfg_gate: cfg_gate.clone(),
                                in_cfg_test,
                                line: tok.line,
                            });
                        }
                    }
                }
                end_idx = close + 1;
            }
            facts.macros.push(ParsedMacroFact {
                kind: "macro_rules".to_owned(),
                name: mname,
                referenced_idents: idents,
                included_path: None,
                cfg_gate,
                in_cfg_test,
                line,
            });
            let _ = pop_local_cfg(
                &mut pending_cfgs,
                scopes.len(),
                paren_depth,
                bracket_depth,
                angle_depth,
            );
            pending_paths.clear();
            pending_vis = ItemVis::Private;
            i = end_idx;
            continue;
        }

        // `mod foo;` or `mod foo { ... }`
        if is_ident(tokens.get(i), "mod")
            && let Some(Token {
                kind: TokKind::Ident(mname),
                line,
            }) = tokens.get(i + 1)
        {
            let mname = mname.clone();
            let line = *line;
            let (cfg_gate, in_cfg_test) = active_cfg(&file_scope, &scopes, &pending_cfgs);
            let is_inline = matches!(
                tokens.get(i + 2),
                Some(Token {
                    kind: TokKind::LBrace,
                    ..
                })
            );
            let inline_mod_path = current_inline_mod_path(base_mod_path, &scopes);
            let cur_in_block = is_in_block_scope(root_in_block, &scopes);
            let cur_sid = current_scope_id(root_scope_id, &scopes);
            let enclosing_mod_depth = inline_mod_path.len();
            let mut mod_paths = std::mem::take(&mut pending_paths);
            let path_attr = if mod_paths.is_empty() {
                None
            } else {
                Some(mod_paths.remove(0))
            };
            facts.local_items.push(ParsedLocalItem {
                name: mname.clone(),
                cfg_gate: cfg_gate.clone(),
                in_cfg_test,
                inline_mod_path: inline_mod_path.clone(),
                in_block_scope: cur_in_block,
                scope_id: cur_sid,
            });
            facts.mods.push(ParsedModDecl {
                name: mname.clone(),
                is_pub: pending_vis.is_public(),
                is_inline,
                path_attr,
                extra_path_attrs: mod_paths,
                cfg_gate: cfg_gate.clone(),
                in_cfg_test,
                line,
                enclosing_mod_depth,
                inline_mod_path,
            });
            pending_vis = ItemVis::Private;
            let consumed = pop_local_cfg(
                &mut pending_cfgs,
                scopes.len(),
                paren_depth,
                bracket_depth,
                angle_depth,
            );
            if is_inline {
                let is_test = consumed.as_deref().is_some_and(is_cfg_test_expr);
                let gate = consumed.filter(|c| !is_cfg_test_expr(c));
                let sid = *next_scope_id;
                *next_scope_id += 1;
                // Do NOT link into `block_parents`: nested modules do not inherit parent bindings.
                scopes.push(ScopeEntry {
                    cfg_gate: gate,
                    in_cfg_test: is_test,
                    mod_name: Some(mname),
                    is_block: false,
                    scope_id: sid,
                });
                i += 3;
            } else {
                i += 2;
                if matches!(
                    tokens.get(i),
                    Some(Token {
                        kind: TokKind::Semi,
                        ..
                    })
                ) {
                    i += 1;
                }
            }
            continue;
        }

        // `extern crate foo [as bar];`
        if is_ident(tokens.get(i), "extern")
            && is_ident(tokens.get(i + 1), "crate")
            && let Some(Token {
                kind: TokKind::Ident(cname),
                line,
            }) = tokens.get(i + 2)
        {
            let cname = cname.clone();
            let line = *line;
            let (cfg_gate, in_cfg_test) = active_cfg(&file_scope, &scopes, &pending_cfgs);
            let mut next = i + 3;
            let mut alias = None;
            if is_ident(tokens.get(next), "as") {
                next += 1;
                if let Some(Token {
                    kind: TokKind::Ident(a),
                    ..
                }) = tokens.get(next)
                {
                    alias = Some(a.clone());
                    next += 1;
                }
            }
            facts.extern_crates.push(ParsedExternCrate {
                crate_name: cname,
                alias,
                vis: pending_vis,
                cfg_gate,
                in_cfg_test,
                line,
                inline_mod_path: current_inline_mod_path(base_mod_path, &scopes),
                in_block_scope: is_in_block_scope(root_in_block, &scopes),
                scope_id: current_scope_id(root_scope_id, &scopes),
            });
            let _ = pop_local_cfg(
                &mut pending_cfgs,
                scopes.len(),
                paren_depth,
                bracket_depth,
                angle_depth,
            );
            pending_paths.clear();
            pending_vis = ItemVis::Private;
            if matches!(
                tokens.get(next),
                Some(Token {
                    kind: TokKind::Semi,
                    ..
                })
            ) {
                next += 1;
            }
            i = next;
            continue;
        }

        // `use ...;`
        if is_ident(tokens.get(i), "use") {
            let line = tokens[i].line;
            let (cfg_gate, in_cfg_test) = active_cfg(&file_scope, &scopes, &pending_cfgs);
            let inline_mod_path = current_inline_mod_path(base_mod_path, &scopes);
            let cur_in_block = is_in_block_scope(root_in_block, &scopes);
            let cur_sid = current_scope_id(root_scope_id, &scopes);
            let next = parse_use_tree(
                tokens,
                i + 1,
                &[],
                false,
                pending_vis,
                &cfg_gate,
                in_cfg_test,
                line,
                &inline_mod_path,
                cur_in_block,
                cur_sid,
                &mut facts.uses,
            );
            let _ = pop_local_cfg(
                &mut pending_cfgs,
                scopes.len(),
                paren_depth,
                bracket_depth,
                angle_depth,
            );
            pending_paths.clear();
            pending_vis = ItemVis::Private;
            i = if matches!(
                tokens.get(next),
                Some(Token {
                    kind: TokKind::Semi,
                    ..
                })
            ) {
                next + 1
            } else {
                next.max(i + 1)
            };
            continue;
        }

        // Macro invocations: `include!("...")` or `some_macro!(...)`
        if let TokKind::Ident(mname) = &tokens[i].kind
            && matches!(
                tokens.get(i + 1),
                Some(Token {
                    kind: TokKind::Bang,
                    ..
                })
            )
            && matches!(
                tokens.get(i + 2),
                Some(Token {
                    kind: TokKind::LParen | TokKind::LBrace | TokKind::LBracket,
                    ..
                })
            )
            && let Some(close) = find_matching_delim(tokens, i + 2)
        {
            let mname = mname.clone();
            let line = tokens[i].line;
            let (cfg_gate, in_cfg_test) = active_cfg(&file_scope, &scopes, &pending_cfgs);
            let inner = &tokens[i + 3..close];
            let cur_mod_path = current_inline_mod_path(base_mod_path, &scopes);
            let cur_in_block = is_in_block_scope(root_in_block, &scopes);
            let cur_sid = current_scope_id(root_scope_id, &scopes);
            record_macro_invocation(
                mname,
                false,
                inner,
                cfg_gate,
                in_cfg_test,
                &cur_mod_path,
                cur_sid,
                cur_in_block,
                macro_depth,
                next_scope_id,
                line,
                facts,
            );
            let _ = pop_local_cfg(
                &mut pending_cfgs,
                scopes.len(),
                paren_depth,
                bracket_depth,
                angle_depth,
            );
            pending_paths.clear();
            pending_vis = ItemVis::Private;
            i = close + 1;
            continue;
        }

        // Inline qualified paths: `[::] ident :: ident (:: ident)*`
        let leading_colons = matches!(tokens[i].kind, TokKind::ColonColon);
        let first_ident_idx = if leading_colons { i + 1 } else { i };
        if let Some(Token {
            kind: TokKind::Ident(first_seg),
            line,
        }) = tokens.get(first_ident_idx)
            && matches!(
                tokens.get(first_ident_idx + 1),
                Some(Token {
                    kind: TokKind::ColonColon,
                    ..
                })
            )
            && matches!(
                tokens.get(first_ident_idx + 2),
                Some(Token {
                    kind: TokKind::Ident(_),
                    ..
                })
            )
        {
            let line = *line;
            let (cfg_gate, in_cfg_test) = active_cfg(&file_scope, &scopes, &pending_cfgs);
            let mut segs = vec![first_seg.clone()];
            let mut k = first_ident_idx + 1;
            while matches!(
                tokens.get(k),
                Some(Token {
                    kind: TokKind::ColonColon,
                    ..
                })
            ) {
                if let Some(Token {
                    kind: TokKind::Ident(seg),
                    ..
                }) = tokens.get(k + 1)
                {
                    segs.push(seg.clone());
                    k += 2;
                } else {
                    break;
                }
            }
            let first_seg_root = segs.first().cloned();
            let last_seg = segs.last().cloned();
            let cur_mod_path = current_inline_mod_path(base_mod_path, &scopes);
            let cur_in_block = is_in_block_scope(root_in_block, &scopes);
            let cur_sid = current_scope_id(root_scope_id, &scopes);
            facts.qualified_paths.push(ParsedQualifiedPath {
                leading_colons,
                segments: segs,
                cfg_gate: cfg_gate.clone(),
                in_cfg_test,
                line,
                inline_mod_path: cur_mod_path.clone(),
                in_block_scope: cur_in_block,
                scope_id: cur_sid,
            });
            // Also catch path-qualified macro invocations like `core::include!("...")`
            // or `core::assert_eq!(::fos_nucleus_object::..., 0)`.
            if let Some(mname) = last_seg
                && matches!(
                    tokens.get(k),
                    Some(Token {
                        kind: TokKind::Bang,
                        ..
                    })
                )
                && matches!(
                    tokens.get(k + 1),
                    Some(Token {
                        kind: TokKind::LParen | TokKind::LBrace | TokKind::LBracket,
                        ..
                    })
                )
                && let Some(close) = find_matching_delim(tokens, k + 1)
            {
                let inner = &tokens[k + 2..close];
                let qualified_non_std =
                    !matches!(first_seg_root.as_deref(), Some("core" | "std" | "alloc"));
                record_macro_invocation(
                    mname,
                    qualified_non_std,
                    inner,
                    cfg_gate,
                    in_cfg_test,
                    &cur_mod_path,
                    cur_sid,
                    cur_in_block,
                    macro_depth,
                    next_scope_id,
                    line,
                    facts,
                );
                let _ = pop_local_cfg(
                    &mut pending_cfgs,
                    scopes.len(),
                    paren_depth,
                    bracket_depth,
                    angle_depth,
                );
                pending_paths.clear();
                pending_vis = ItemVis::Private;
                i = close + 1;
                continue;
            }
            i = k;
            continue;
        }

        // Local item declarations (`fn`, `struct`, `enum`, `union`, `trait`, `const`, `static`, `type`)
        if paren_depth == 0
            && bracket_depth == 0
            && let Some((item_name, _after_idx)) = detect_local_item_name(tokens, i)
        {
            let (cfg_gate, in_cfg_test) = active_cfg(&file_scope, &scopes, &pending_cfgs);
            let inline_mod_path = current_inline_mod_path(base_mod_path, &scopes);
            let cur_in_block = is_in_block_scope(root_in_block, &scopes);
            let cur_sid = current_scope_id(root_scope_id, &scopes);
            facts.local_items.push(ParsedLocalItem {
                name: item_name,
                cfg_gate,
                in_cfg_test,
                inline_mod_path,
                in_block_scope: cur_in_block,
                scope_id: cur_sid,
            });
        }

        // Reset item-level pending modifiers on non-prefix boundaries.
        if matches!(tokens[i].kind, TokKind::Semi) {
            if paren_depth == 0 && bracket_depth == 0 {
                in_header = false;
                angle_depth = 0;
            }
            while pending_cfgs.last().is_some_and(|c| {
                c.brace_depth == scopes.len()
                    && c.paren_depth == paren_depth
                    && c.bracket_depth == bracket_depth
                    && (c.subpart_only || c.angle_depth > 0)
            }) {
                let _ = pending_cfgs.pop();
            }
            let _ = pop_local_cfg(
                &mut pending_cfgs,
                scopes.len(),
                paren_depth,
                bracket_depth,
                angle_depth,
            );
            pending_paths.clear();
            pending_vis = ItemVis::Private;
        } else if matches!(tokens[i].kind, TokKind::Ident(ref s) if matches!(s.as_str(), "fn" | "struct" | "enum" | "union" | "trait" | "impl" | "const" | "static" | "type"))
            && !matches!(
                tokens.get(i + 1),
                Some(Token {
                    kind: TokKind::Other(':'),
                    ..
                })
            )
        {
            if paren_depth == 0 && bracket_depth == 0 && angle_depth == 0 {
                in_header = true;
            }
            if let Some(last) = pending_cfgs.last_mut().filter(|c| {
                !c.subpart_only
                    && c.brace_depth == scopes.len()
                    && c.paren_depth == paren_depth
                    && c.bracket_depth == bracket_depth
                    && c.angle_depth == angle_depth
            }) {
                last.in_item_header = true;
            }
            pending_vis = ItemVis::Private;
            pending_paths.clear();
        }

        i += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn record_macro_invocation(
    mname: String,
    qualified_non_std: bool,
    inner: &[Token],
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    cur_mod_path: &[String],
    cur_scope_id: usize,
    cur_in_block: bool,
    macro_depth: usize,
    next_scope_id: &mut usize,
    line: u64,
    facts: &mut FileFacts,
) {
    if mname == "include" && !qualified_non_std {
        let inc_path = inner.iter().find_map(|t| match &t.kind {
            TokKind::StrLit(s) => Some(s.clone()),
            _ => None,
        });
        facts.macros.push(ParsedMacroFact {
            kind: "include".to_owned(),
            name: mname,
            referenced_idents: Vec::new(),
            included_path: inc_path,
            cfg_gate,
            in_cfg_test,
            line,
        });
        return;
    }
    if !qualified_non_std && is_scannable_expr_macro(&mname) && macro_depth < MAX_MACRO_SCAN_DEPTH {
        extract_tokens_facts(
            inner,
            cfg_gate.clone(),
            in_cfg_test,
            cur_mod_path,
            cur_scope_id,
            cur_in_block,
            macro_depth + 1,
            mname == "cfg_if",
            next_scope_id,
            facts,
        );
        if mname == "cfg_if" {
            return;
        }
    }
    let idents: Vec<String> = inner
        .iter()
        .filter_map(|t| match &t.kind {
            TokKind::Ident(id) => Some(id.clone()),
            _ => None,
        })
        .collect();
    if !idents.is_empty() {
        facts.macros.push(ParsedMacroFact {
            kind: if qualified_non_std {
                "qualified_macro_call".to_owned()
            } else {
                "macro_call".to_owned()
            },
            name: mname,
            referenced_idents: idents,
            included_path: None,
            cfg_gate,
            in_cfg_test,
            line,
        });
    }
}

// ---------------------------------------------------------------------------
// Boundary validation & transitive resolution engine
// ---------------------------------------------------------------------------

fn is_std_facade_crate(ident: &str) -> bool {
    matches!(ident, "core" | "alloc" | "std" | "proc_macro" | "test")
}

fn is_relative_root(ident: &str) -> bool {
    matches!(ident, "crate" | "self" | "super")
}

fn is_known_workspace_crate_ident(ident: &str) -> bool {
    ident.starts_with("fos_nucleus_")
        || ident.starts_with("fos_frame_")
        || ident.starts_with("fos_graft_")
        || ident.starts_with("fos_drv_")
        || ident.starts_with("fos_svc_")
        || ident.starts_with("fos_sys")
        || ident.starts_with("fos_seam")
        || ident.starts_with("fos_net_")
        || matches!(
            ident,
            "fos_boot"
                | "fos_sdk"
                | "fos_alloc"
                | "fos_kernels"
                | "fos_kernel_crypto"
                | "fos_lab"
                | "fos_vlab"
                | "fos_refine"
                | "fos_mir_gate"
                | "fos_fuzz"
                | "fos_frm11"
                | "fos_simdev"
                | "fos_oracle_readiness"
                | "fos_reference"
                | "fos_image"
                | "fos_sh"
                | "fos_utils"
                | "wardend"
                | "witnessd"
                | "atlasd"
                | "depotd"
                | "ffsd"
                | "blockd"
                | "netd"
                | "sessiond"
                | "maild"
                | "hosted_plane"
                | "registry_check"
                | "nervec"
        )
}

pub(crate) fn is_standard_non_import_macro(name: &str) -> bool {
    matches!(
        name,
        "vec"
            | "format"
            | "format_args"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "matches"
            | "panic"
            | "todo"
            | "unimplemented"
            | "unreachable"
            | "asm"
            | "global_asm"
            | "naked_asm"
            | "concat"
            | "stringify"
            | "cfg"
            | "env"
            | "option_env"
            | "file"
            | "line"
            | "column"
            | "module_path"
            | "compile_error"
            | "include_bytes"
            | "include_str"
    )
}

fn is_cfg_inactive_for_triple(cfg_gate: Option<&str>, target_triple: &str) -> bool {
    let Some(expr) = cfg_gate else {
        return false;
    };
    let compact: String = expr.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    // On UEFI targets, host-only `#[cfg(not(target_os = "uefi"))]` CLI stubs are not compiled.
    target_triple.ends_with("-uefi") && compact == "not(target_os=\"uefi\")"
}

fn is_ambient_alloc_path(root: &str, segs: &[String]) -> bool {
    if root == "std" {
        return true;
    }
    if root == "alloc" {
        // Any global heap container or allocator import from `alloc` violates
        // DEC-06 instance-owned arena discipline in Graft.
        let _ = segs;
        return true;
    }
    false
}

/// Check whether a cross-crate edge `src_pkg -> dst_crate_ident` is permitted by Plan §32.1.
fn is_layer_import_allowed(
    src_pkg: &str,
    src_layer: PlacementLayer,
    dst_ident: &str,
    manifest: &PlacementBoundaryManifest,
    is_test_or_lab_target: bool,
) -> Result<(), (PlacementReason, String)> {
    let dst_pkg = package_name_from_ident(dst_ident);
    let dst_layer = classify_layer(dst_ident);

    // Doctrine C2: nothing from the Tokio ecosystem is admissible anywhere.
    if !matches!(src_layer, PlacementLayer::External) && is_tokio_ecosystem_crate(dst_ident) {
        return Err((
            PlacementReason::ForbiddenLayerImport,
            "c2-no-tokio-ecosystem".to_owned(),
        ));
    }

    match src_layer {
        PlacementLayer::Reference => {
            if is_std_facade_crate(dst_ident) {
                Ok(())
            } else {
                Err((
                    PlacementReason::ForbiddenLayerImport,
                    "fos-reference-standalone".to_owned(),
                ))
            }
        }
        PlacementLayer::Lab => {
            if matches!(dst_layer, PlacementLayer::External) && !is_std_facade_crate(dst_ident) {
                Err((PlacementReason::ForbiddenLayerImport, "fos-lab".to_owned()))
            } else {
                Ok(())
            }
        }
        PlacementLayer::Graft => {
            if is_ambient_alloc_path(dst_ident, &[]) {
                return Err((
                    PlacementReason::GraftAmbientAllocation,
                    "fos-nucleus-cap-api".to_owned(),
                ));
            }
            if manifest.authorized_graft_crates.contains(dst_ident)
                || matches!(dst_layer, PlacementLayer::Graft)
            {
                return Ok(());
            }
            if matches!(
                dst_layer,
                PlacementLayer::NucleusCore | PlacementLayer::KernelFrame
            ) {
                return Err((
                    PlacementReason::GraftPrivateKernelImport,
                    "fos-nucleus-cap-api".to_owned(),
                ));
            }
            Err((
                PlacementReason::ForbiddenLayerImport,
                "fos-nucleus-cap-api".to_owned(),
            ))
        }
        PlacementLayer::NucleusCore | PlacementLayer::NucleusCapApi => {
            if matches!(dst_ident, "core" | "alloc") {
                return Ok(());
            }
            if dst_ident == "std" {
                return if is_test_or_lab_target {
                    Ok(())
                } else {
                    Err((
                        PlacementReason::ForbiddenLayerImport,
                        "no_std-kernel".to_owned(),
                    ))
                };
            }
            if matches!(
                dst_layer,
                PlacementLayer::NucleusCore | PlacementLayer::NucleusCapApi
            ) || matches!(
                dst_pkg.as_str(),
                "fos-frame" | "fos-frame-api" | "fos-frame-sync" | "fos-kernel-crypto"
            ) {
                return Ok(());
            }
            if matches!(dst_layer, PlacementLayer::Lab | PlacementLayer::Reference) {
                return Err((PlacementReason::LabHelperInProduction, "fos-lab".to_owned()));
            }
            if matches!(dst_layer, PlacementLayer::Graft) {
                return Err((PlacementReason::GraftInKernelCrate, dst_pkg));
            }
            Err((PlacementReason::ForbiddenLayerImport, dst_pkg))
        }
        PlacementLayer::KernelFrame => {
            if matches!(dst_ident, "core" | "alloc") {
                return Ok(());
            }
            if dst_ident == "std" {
                return if is_test_or_lab_target {
                    Ok(())
                } else {
                    Err((
                        PlacementReason::ForbiddenLayerImport,
                        "no_std-frame".to_owned(),
                    ))
                };
            }
            // `fos-boot` links Frame + safe Nucleus entry points + pure-Rust kernel crypto
            // (never service/Graft/lab crates).
            if src_pkg == "fos-boot"
                && (matches!(
                    dst_layer,
                    PlacementLayer::KernelFrame
                        | PlacementLayer::NucleusCore
                        | PlacementLayer::NucleusCapApi
                ) || dst_pkg == "fos-kernel-crypto")
            {
                return Ok(());
            }
            if matches!(dst_layer, PlacementLayer::KernelFrame) || dst_pkg == "fos-kernel-crypto" {
                return Ok(());
            }
            if matches!(dst_layer, PlacementLayer::Lab | PlacementLayer::Reference) {
                return Err((PlacementReason::LabHelperInProduction, "fos-lab".to_owned()));
            }
            if matches!(dst_layer, PlacementLayer::Graft) {
                return Err((PlacementReason::GraftInKernelCrate, dst_pkg));
            }
            Err((PlacementReason::ForbiddenLayerImport, dst_pkg))
        }
        PlacementLayer::Driver => {
            if is_std_facade_crate(dst_ident)
                || matches!(
                    dst_layer,
                    PlacementLayer::SysOrSeam | PlacementLayer::Driver
                )
            {
                Ok(())
            } else {
                Err((PlacementReason::ForbiddenLayerImport, dst_pkg))
            }
        }
        PlacementLayer::SysOrSeam => {
            if is_std_facade_crate(dst_ident) || matches!(dst_layer, PlacementLayer::SysOrSeam) {
                Ok(())
            } else {
                Err((PlacementReason::ForbiddenLayerImport, dst_pkg))
            }
        }
        PlacementLayer::ServiceOrTool => {
            if is_std_facade_crate(dst_ident) {
                return Ok(());
            }
            if matches!(
                dst_layer,
                PlacementLayer::KernelFrame
                    | PlacementLayer::NucleusCore
                    | PlacementLayer::Reference
            ) {
                return Err((PlacementReason::ForbiddenLayerImport, dst_pkg));
            }
            if matches!(dst_layer, PlacementLayer::Lab) {
                if src_pkg == "fos-seam-hosted" && dst_pkg == "fos-lab" && is_test_or_lab_target {
                    return Ok(());
                }
                return Err((PlacementReason::LabHelperInProduction, "fos-lab".to_owned()));
            }
            if matches!(dst_layer, PlacementLayer::Driver) {
                if AUTHORIZED_DRIVER_HOSTS.contains(&src_pkg) {
                    return Ok(());
                }
                return Err((PlacementReason::ForbiddenLayerImport, "blockd".to_owned()));
            }
            Ok(())
        }
        PlacementLayer::External => Ok(()),
    }
}

fn module_path_parts(file_module_path: &str) -> Vec<&str> {
    if file_module_path.is_empty() || file_module_path == "crate" {
        return Vec::new();
    }
    let stripped = file_module_path
        .strip_prefix("crate::")
        .unwrap_or(file_module_path);
    if stripped.is_empty() {
        Vec::new()
    } else {
        stripped.split("::").collect()
    }
}

fn normalize_relative_to_crate(file_module_path: &str, segs: &[String]) -> Option<Vec<String>> {
    let root = segs.first()?.as_str();
    match root {
        "crate" => Some(segs.to_vec()),
        "self" => {
            let mut out = vec!["crate".to_owned()];
            for p in module_path_parts(file_module_path) {
                out.push(p.to_owned());
            }
            out.extend_from_slice(&segs[1..]);
            Some(out)
        }
        "super" => {
            let super_count = segs.iter().take_while(|s| s.as_str() == "super").count();
            let after = &segs[super_count..];
            if after.is_empty() {
                return None;
            }
            let parts = module_path_parts(file_module_path);
            let keep = parts.len().saturating_sub(super_count);
            let mut out = vec!["crate".to_owned()];
            for p in &parts[..keep] {
                out.push((*p).to_owned());
            }
            out.extend_from_slice(after);
            Some(out)
        }
        _ => None,
    }
}

fn is_path_attr_escape(path_attr: &str) -> bool {
    let trimmed = path_attr.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.as_bytes().get(1) == Some(&b':')
    {
        return true;
    }
    trimmed.split(['/', '\\']).any(|seg| seg == "..")
}

fn path_attr_module_candidates(path_attr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let segs: Vec<&str> = path_attr
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for (idx, seg) in segs.iter().enumerate() {
        let is_last = idx + 1 == segs.len();
        let stem = if is_last {
            seg.strip_suffix(".rs").unwrap_or(seg)
        } else {
            seg
        };
        if !stem.is_empty() && stem != "mod" && stem != "lib" && stem != "main" {
            out.push(stem.to_owned());
        }
    }
    out
}

fn classify_kernel_mod_path_attr(
    manifest: &PlacementBoundaryManifest,
    package: &str,
    path_attr: &str,
    cfg_gate: Option<&str>,
) -> Option<(ModuleClass, String, PlacementReason)> {
    if is_path_attr_escape(path_attr) {
        let reason = if cfg_gate.is_some() {
            PlacementReason::TargetOnlyHelperBypass
        } else {
            PlacementReason::UnauthorizedKernelModule
        };
        return Some((
            ModuleClass::Unauthorized,
            "path-attr-escape".to_owned(),
            reason,
        ));
    }
    let candidates = path_attr_module_candidates(path_attr);
    if candidates.is_empty() {
        let reason = if cfg_gate.is_some() {
            PlacementReason::TargetOnlyHelperBypass
        } else {
            PlacementReason::UnauthorizedKernelModule
        };
        return Some((ModuleClass::Unauthorized, "unreviewed".to_owned(), reason));
    }
    for cand in candidates {
        let (class, owner) = manifest.classify_kernel_module(package, &cand);
        if !matches!(class, ModuleClass::KernelMechanism) {
            let reason = match class {
                ModuleClass::ServicePolicyOrProtocol => {
                    if cfg_gate.is_some() {
                        PlacementReason::TargetOnlyHelperBypass
                    } else {
                        PlacementReason::SameCratePolicyBypass
                    }
                }
                ModuleClass::ConfinedGraft => PlacementReason::GraftInKernelCrate,
                ModuleClass::LabHarness => PlacementReason::LabHelperInProduction,
                ModuleClass::Unauthorized => {
                    if cfg_gate.is_some() {
                        PlacementReason::TargetOnlyHelperBypass
                    } else {
                        PlacementReason::UnauthorizedKernelModule
                    }
                }
                ModuleClass::KernelMechanism => unreachable!(),
            };
            return Some((class, owner, reason));
        }
    }
    None
}

fn relative_kernel_misplaced_candidate<'a>(
    manifest: &PlacementBoundaryManifest,
    package: &str,
    file_module_path: &str,
    segs: &'a [String],
) -> Option<&'a str> {
    if segs.len() < 2 {
        return None;
    }
    match segs[0].as_str() {
        "crate" => {
            let submod = segs[1].as_str();
            submod
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase())
                .then_some(submod)
        }
        "self" => {
            let submod = segs[1].as_str();
            if !submod
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase())
            {
                return None;
            }
            let is_root = file_module_path.is_empty() || file_module_path == "crate";
            let is_known_misplaced = manifest.service_module_owners.contains_key(submod)
                || manifest.graft_module_owners.contains_key(submod)
                || manifest.lab_module_owners.contains_key(submod)
                || manifest
                    .reviewed_target_module_owners
                    .contains_key(&(package.to_owned(), submod.to_owned()));
            if is_known_misplaced || (is_root && segs.len() >= 3) {
                Some(submod)
            } else {
                None
            }
        }
        "super" => {
            let super_count = segs.iter().take_while(|s| s.as_str() == "super").count();
            let after = &segs[super_count..];
            let first = after.first()?.as_str();
            if !first.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
                return None;
            }
            let is_known_misplaced = manifest.service_module_owners.contains_key(first)
                || manifest.graft_module_owners.contains_key(first)
                || manifest.lab_module_owners.contains_key(first)
                || manifest
                    .reviewed_target_module_owners
                    .contains_key(&(package.to_owned(), first.to_owned()));
            if is_known_misplaced {
                return Some(first);
            }
            let parts = module_path_parts(file_module_path);
            let lands_at_root =
                parts.len() == super_count || (parts.is_empty() && super_count == 1);
            if lands_at_root && after.len() >= 2 {
                Some(first)
            } else {
                None
            }
        }
        _ => None,
    }
}

struct TransitiveEnv<'a> {
    export_map: &'a BTreeMap<String, Vec<String>>,
    glob_map: &'a BTreeMap<String, Vec<Vec<String>>>,
    private_exports: &'a BTreeMap<String, Vec<String>>,
    private_globs: &'a BTreeMap<String, Vec<Vec<String>>>,
    local_items: &'a BTreeMap<String, BTreeSet<String>>,
    caller_mod: &'a str,
}

impl TransitiveEnv<'_> {
    fn can_see_private(&self, mod_key: &str) -> bool {
        if self.caller_mod == mod_key {
            return true;
        }
        self.caller_mod
            .strip_prefix(mod_key)
            .is_some_and(|rest| rest.starts_with("::"))
    }

    fn lookup_explicit(&self, key: &str) -> Option<&Vec<String>> {
        if let Some(target) = self.export_map.get(key) {
            return Some(target);
        }
        if let Some((mod_key, _)) = key.rsplit_once("::")
            && self.can_see_private(mod_key)
        {
            return self.private_exports.get(key);
        }
        None
    }

    fn is_shadowed_in_mod(&self, mod_key: &str, name: &str) -> bool {
        if self
            .local_items
            .get(mod_key)
            .is_some_and(|items| items.contains(name))
        {
            return true;
        }
        let full = format!("{mod_key}::{name}");
        if self.export_map.contains_key(&full) {
            return true;
        }
        self.can_see_private(mod_key) && self.private_exports.contains_key(&full)
    }
}

/// Resolve chains of `pub use`, `pub(crate) use`, visible parent `use`, glob re-exports
/// (`pub use foo::*;`), and alias mappings up to 16 hops (cycle-safe, bounded expansion),
/// respecting Rust lexical visibility and local-item shadowing over glob imports.
fn resolve_transitive_paths(
    initial: &[String],
    include_self_glob: bool,
    env: &TransitiveEnv<'_>,
) -> Vec<Vec<String>> {
    let mut queue = std::collections::VecDeque::new();
    let mut visited = BTreeSet::new();
    let mut resolved = Vec::new();
    let init_key = initial.join("::");
    visited.insert(init_key);
    queue.push_back((initial.to_vec(), 0usize));

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= 16 || resolved.len() >= 32 {
            continue;
        }
        let mut nexts: Vec<Vec<String>> = Vec::new();
        let key_full = cur.join("::");
        if let Some(target) = env.lookup_explicit(&key_full) {
            nexts.push(target.clone());
        } else {
            for split in (1..cur.len()).rev() {
                let prefix_key = cur[..split].join("::");
                if let Some(target) = env.lookup_explicit(&prefix_key) {
                    let mut next = target.clone();
                    next.extend_from_slice(&cur[split..]);
                    nexts.push(next);
                    break;
                }
            }
        }
        for split in (1..cur.len()).rev() {
            let prefix_key = cur[..split].join("::");
            let next_seg = cur[split].as_str();
            if env.is_shadowed_in_mod(&prefix_key, next_seg) {
                continue;
            }
            if let Some(targets) = env.glob_map.get(&prefix_key) {
                for target in targets {
                    let mut next = target.clone();
                    next.extend_from_slice(&cur[split..]);
                    nexts.push(next);
                }
            }
            if env.can_see_private(&prefix_key)
                && let Some(targets) = env.private_globs.get(&prefix_key)
            {
                for target in targets {
                    let mut next = target.clone();
                    next.extend_from_slice(&cur[split..]);
                    nexts.push(next);
                }
            }
        }
        if include_self_glob {
            if let Some(targets) = env.glob_map.get(&key_full) {
                for target in targets {
                    nexts.push(target.clone());
                }
            }
            if env.can_see_private(&key_full)
                && let Some(targets) = env.private_globs.get(&key_full)
            {
                for target in targets {
                    nexts.push(target.clone());
                }
            }
        }
        for next in nexts {
            let nk = next.join("::");
            if visited.insert(nk) {
                resolved.push(next.clone());
                if resolved.len() >= 32 {
                    break;
                }
                queue.push_back((next, depth + 1));
            }
        }
    }
    resolved
}

#[allow(clippy::too_many_arguments)]
fn find_forbidden_transitive(
    initial: &[String],
    include_self_glob: bool,
    env: &TransitiveEnv<'_>,
    package: &str,
    layer: PlacementLayer,
    own_ident: &str,
    skip_root: Option<&str>,
    manifest: &PlacementBoundaryManifest,
    is_test_target: bool,
) -> Option<(Vec<String>, PlacementReason, String)> {
    for candidate in resolve_transitive_paths(initial, include_self_glob, env) {
        if let Some(r_root) = candidate.first()
            && skip_root.is_none_or(|sr| r_root != sr)
            && !is_relative_root(r_root)
            && r_root != own_ident
            && let Err((reason, expected_owner)) =
                is_layer_import_allowed(package, layer, r_root, manifest, is_test_target)
        {
            return Some((candidate, reason, expected_owner));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn canonicalize_use_segments(
    u: &ParsedUseItem,
    eff_mod: &str,
    local_mods_by_scope: &ScopedLocalMods,
    local_items_by_mod: &BTreeMap<String, BTreeSet<String>>,
    module_bindings: &BTreeMap<String, Vec<String>>,
    crate_extern_aliases: &BTreeMap<String, String>,
    target: &TargetPlacementUnit,
) -> Vec<String> {
    if u.segments.is_empty() {
        return Vec::new();
    }
    let root = u.segments[0].as_str();
    if is_relative_root(root) {
        return normalize_relative_to_crate(eff_mod, &u.segments)
            .unwrap_or_else(|| u.segments.clone());
    }
    if !u.leading_colons {
        if is_scoped_local_mod(local_mods_by_scope, eff_mod, root, target)
            || (!is_std_facade_crate(root)
                && !is_known_workspace_crate_ident(root)
                && !target.declared_deps.contains(root)
                && local_items_by_mod
                    .get(eff_mod)
                    .is_some_and(|items| items.contains(root)))
        {
            let mut v: Vec<String> = eff_mod.split("::").map(ToOwned::to_owned).collect();
            v.extend_from_slice(&u.segments);
            return v;
        }
        let mod_key = format!("{eff_mod}::{root}");
        if let Some(bound) = module_bindings.get(&mod_key)
            && bound.first().map(String::as_str) != Some(root)
        {
            let mut v = bound.clone();
            v.extend_from_slice(&u.segments[1..]);
            return v;
        }
        if let Some(ext_crate) = crate_extern_aliases.get(root) {
            let mut v = vec![ext_crate.clone()];
            v.extend_from_slice(&u.segments[1..]);
            return v;
        }
    }
    u.segments.clone()
}

fn crate_segs_to_global(own_ident: &str, segs: &[String]) -> Vec<String> {
    if segs.first().map(String::as_str) == Some("crate") {
        let mut out = vec![own_ident.to_owned()];
        out.extend_from_slice(&segs[1..]);
        out
    } else {
        segs.to_vec()
    }
}

#[allow(clippy::too_many_arguments)]
fn lookup_lexical_alias(
    scope_id: usize,
    eff_mod: &str,
    root: &str,
    block_aliases: &BTreeMap<(usize, String), Vec<String>>,
    block_parents: &BTreeMap<usize, usize>,
    target_exports: &BTreeMap<String, Vec<String>>,
    private_exports: &BTreeMap<String, Vec<String>>,
    crate_extern_aliases: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    let mut cur = Some(scope_id);
    let mut hops = 0usize;
    while let Some(sid) = cur {
        if hops >= 64 {
            break;
        }
        if let Some(bound) = block_aliases.get(&(sid, root.to_owned())) {
            return Some(bound.clone());
        }
        cur = block_parents.get(&sid).copied();
        hops += 1;
    }
    let mod_key = format!("{eff_mod}::{root}");
    if let Some(bound) = target_exports
        .get(&mod_key)
        .or_else(|| private_exports.get(&mod_key))
    {
        return Some(bound.clone());
    }
    crate_extern_aliases
        .get(root)
        .map(|cname| vec![cname.clone()])
}

/// Analyze a set of workspace targets against the independently supplied boundary manifest.
/// Performs zero I/O and returns both a deterministic reachability inventory and all findings.
pub fn check_workspace_placement(
    manifest: &PlacementBoundaryManifest,
    targets: &[TargetPlacementUnit],
) -> PlacementReport {
    let mut report = PlacementReport {
        targets_scanned: targets.len(),
        files_scanned: 0,
        edges_observed: 0,
        authorized_mechanism_modules: 0,
        misplaced_service_modules: 0,
        misplaced_graft_modules: 0,
        misplaced_lab_modules: 0,
        findings: Vec::new(),
        inventory: Vec::new(),
    };

    // Pass 1: parse all files and construct global cross-crate export, glob, and local-item maps.
    struct ParsedTarget {
        file_facts: Vec<FileFacts>,
        local_mods_by_scope: ScopedLocalMods,
        target_local_items: BTreeMap<String, BTreeSet<String>>,
        crate_extern_aliases: BTreeMap<String, String>,
    }

    let mut parsed_targets: Vec<ParsedTarget> = Vec::with_capacity(targets.len());
    // Maps `crate_ident[::mod]::exported_name` -> target canonical path segments
    let mut global_exports: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Maps `crate_ident[::mod]` -> glob re-exported target prefix segments (`pub use target::*;`)
    let mut global_glob_exports: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
    // Maps `crate_ident[::mod]` -> unconditional module-scope local item names (shadow cross-crate globs)
    let mut global_local_items: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for target in targets {
        let own_ident = crate_ident(&target.package);
        let mut file_facts = Vec::with_capacity(target.files.len());
        let mut local_mods_by_scope: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut target_local_items: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut crate_extern_aliases: BTreeMap<String, String> = BTreeMap::new();

        for file in &target.files {
            report.files_scanned += 1;
            let facts = extract_file_facts(&file.source);
            for m in &facts.mods {
                if m.in_cfg_test && !target.expanded {
                    continue;
                }
                let scope = effective_module_path(&file.module_path, &m.inline_mod_path);
                local_mods_by_scope
                    .entry(scope)
                    .or_default()
                    .insert(m.name.clone());
            }
            for li in &facts.local_items {
                if li.in_block_scope {
                    continue;
                }
                // Never let `#[cfg(test)]` or unexpanded conditional items shadow a production glob.
                if (li.in_cfg_test || li.cfg_gate.is_some()) && !target.expanded {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &li.inline_mod_path);
                target_local_items
                    .entry(eff_mod.clone())
                    .or_default()
                    .insert(li.name.clone());
                let global_mod = export_mod_prefix(&own_ident, &eff_mod);
                global_local_items
                    .entry(global_mod)
                    .or_default()
                    .insert(li.name.clone());
            }
            for ec in &facts.extern_crates {
                if ec.in_block_scope || (ec.in_cfg_test && !target.expanded) {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &ec.inline_mod_path);
                if eff_mod == "crate"
                    && let Some(a) = &ec.alias
                {
                    crate_extern_aliases.insert(a.clone(), ec.crate_name.clone());
                }
            }
            file_facts.push(facts);
        }

        // Collect module-scope non-glob bindings first so `pub use ImportedEnum::*;` resolves cleanly.
        let mut mod_non_glob_bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (file, facts) in target.files.iter().zip(file_facts.iter()) {
            for ec in &facts.extern_crates {
                if ec.in_block_scope || (ec.in_cfg_test && !target.expanded) {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &ec.inline_mod_path);
                let name = ec.alias.as_deref().unwrap_or(&ec.crate_name);
                mod_non_glob_bindings
                    .insert(format!("{eff_mod}::{name}"), vec![ec.crate_name.clone()]);
            }
            for u in &facts.uses {
                if u.in_block_scope
                    || u.is_glob
                    || u.segments.is_empty()
                    || (u.in_cfg_test && !target.expanded)
                {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &u.inline_mod_path);
                let name = u
                    .alias
                    .as_deref()
                    .or_else(|| u.segments.last().map(String::as_str))
                    .unwrap_or("");
                if name.is_empty() || name == "_" {
                    continue;
                }
                let target_segs = canonicalize_use_segments(
                    u,
                    &eff_mod,
                    &local_mods_by_scope,
                    &target_local_items,
                    &mod_non_glob_bindings,
                    &crate_extern_aliases,
                    target,
                );
                mod_non_glob_bindings.insert(format!("{eff_mod}::{name}"), target_segs);
            }
        }

        for (file, facts) in target.files.iter().zip(file_facts.iter()) {
            for ec in &facts.extern_crates {
                if ec.vis.is_public() && !ec.in_block_scope && !(ec.in_cfg_test && !target.expanded)
                {
                    let eff_mod = effective_module_path(&file.module_path, &ec.inline_mod_path);
                    let mod_prefix = export_mod_prefix(&own_ident, &eff_mod);
                    let export_name = ec.alias.as_deref().unwrap_or(&ec.crate_name);
                    global_exports.insert(
                        format!("{mod_prefix}::{export_name}"),
                        vec![ec.crate_name.clone()],
                    );
                }
            }
            for u in &facts.uses {
                if !u.vis.is_public()
                    || u.in_block_scope
                    || u.segments.is_empty()
                    || (u.in_cfg_test && !target.expanded)
                {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &u.inline_mod_path);
                let crate_segs = canonicalize_use_segments(
                    u,
                    &eff_mod,
                    &local_mods_by_scope,
                    &target_local_items,
                    &mod_non_glob_bindings,
                    &crate_extern_aliases,
                    target,
                );
                let canonical = crate_segs_to_global(&own_ident, &crate_segs);
                let mod_prefix = export_mod_prefix(&own_ident, &eff_mod);
                if u.is_glob {
                    let entry = global_glob_exports.entry(mod_prefix).or_default();
                    if !entry.contains(&canonical) {
                        entry.push(canonical);
                    }
                } else {
                    let export_name = u
                        .alias
                        .as_deref()
                        .or_else(|| u.segments.last().map(String::as_str))
                        .unwrap_or("");
                    if !export_name.is_empty() && export_name != "_" {
                        global_exports.insert(format!("{mod_prefix}::{export_name}"), canonical);
                    }
                }
            }
        }
        parsed_targets.push(ParsedTarget {
            file_facts,
            local_mods_by_scope,
            target_local_items,
            crate_extern_aliases,
        });
    }

    // Pass 2: validate every target, file, module, import, re-export, qualified path, and macro.
    let mut seen_kernel_mods: BTreeSet<(String, String, ModuleClass)> = BTreeSet::new();

    for (target, parsed) in targets.iter().zip(parsed_targets.iter()) {
        let all_facts = &parsed.file_facts;
        let local_mods_by_scope = &parsed.local_mods_by_scope;
        let crate_extern_aliases = &parsed.crate_extern_aliases;
        let layer = classify_layer(&target.package);
        let own_ident = crate_ident(&target.package);
        let is_test_target = matches!(target.target_kind.as_str(), "test" | "bench" | "example")
            || target.embedding == "Simulated";
        let is_production_kernel = layer.is_kernel_privileged() && !is_test_target;

        // Combine global cross-crate local items with this target's `crate::...` local items.
        let mut combined_local_items = global_local_items.clone();
        for (mod_key, items) in &parsed.target_local_items {
            combined_local_items
                .entry(mod_key.clone())
                .or_default()
                .extend(items.iter().cloned());
        }

        // Build per-target intra-crate crate-visible (`pub` / `pub(crate)`) vs module-private
        // export & glob maps. Block-local `use` items NEVER enter module export maps.
        let mut target_exports = global_exports.clone();
        let mut target_glob_exports = global_glob_exports.clone();
        let mut private_exports: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut private_globs: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();

        // Step 2a: populate non-glob module-scope bindings first so module-scope globs resolve them.
        let mut mod_non_glob_bindings: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (file, facts) in target.files.iter().zip(all_facts.iter()) {
            for ec in &facts.extern_crates {
                if ec.in_block_scope || (ec.in_cfg_test && !target.expanded) {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &ec.inline_mod_path);
                let name = ec.alias.as_deref().unwrap_or(&ec.crate_name);
                let key = format!("{eff_mod}::{name}");
                let val = vec![ec.crate_name.clone()];
                mod_non_glob_bindings.insert(key.clone(), val.clone());
                if ec.vis.is_crate_visible() {
                    target_exports.insert(key, val);
                } else {
                    private_exports.insert(key, val);
                }
            }
            for u in &facts.uses {
                if u.in_block_scope
                    || u.is_glob
                    || u.segments.is_empty()
                    || (u.in_cfg_test && !target.expanded)
                {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &u.inline_mod_path);
                let exported = u
                    .alias
                    .as_deref()
                    .or_else(|| u.segments.last().map(String::as_str))
                    .unwrap_or("");
                if exported.is_empty() || exported == "_" {
                    continue;
                }
                let target_segs = canonicalize_use_segments(
                    u,
                    &eff_mod,
                    local_mods_by_scope,
                    &combined_local_items,
                    &mod_non_glob_bindings,
                    crate_extern_aliases,
                    target,
                );
                let key = format!("{eff_mod}::{exported}");
                mod_non_glob_bindings.insert(key.clone(), target_segs.clone());
                if u.vis.is_crate_visible() {
                    target_exports.insert(key, target_segs);
                } else {
                    private_exports.insert(key, target_segs);
                }
            }
        }

        // Step 2b: populate module-scope glob imports (never block-local globs!).
        for (file, facts) in target.files.iter().zip(all_facts.iter()) {
            for u in &facts.uses {
                if u.in_block_scope
                    || !u.is_glob
                    || u.segments.is_empty()
                    || (u.in_cfg_test && !target.expanded)
                {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &u.inline_mod_path);
                let target_segs = canonicalize_use_segments(
                    u,
                    &eff_mod,
                    local_mods_by_scope,
                    &combined_local_items,
                    &mod_non_glob_bindings,
                    crate_extern_aliases,
                    target,
                );
                let dest = if u.vis.is_crate_visible() {
                    target_glob_exports.entry(eff_mod).or_default()
                } else {
                    private_globs.entry(eff_mod).or_default()
                };
                if !dest.contains(&target_segs) {
                    dest.push(target_segs);
                }
            }
        }

        let mut push_record = |file: &SourceFileUnit,
                               line: u64,
                               kind: &str,
                               edge: String,
                               alias: Option<String>,
                               is_pub: bool,
                               cfg_gate: Option<String>,
                               in_cfg_test: bool,
                               owner: String,
                               violation: Option<PlacementReason>| {
            report.edges_observed += 1;
            if let Some(reason) = violation {
                report.findings.push(PlacementFinding {
                    package: target.package.clone(),
                    target_kind: target.target_kind.clone(),
                    target_name: target.target_name.clone(),
                    embedding: target.embedding.clone(),
                    target_triple: target.target_triple.clone(),
                    file: file.rel_path.clone(),
                    line,
                    reason,
                    owner: owner.clone(),
                    edge: edge.clone(),
                    cfg_gate: cfg_gate.clone(),
                });
            }
            report.inventory.push(ObservedEdgeRecord {
                package: target.package.clone(),
                target_kind: target.target_kind.clone(),
                target_name: target.target_name.clone(),
                embedding: target.embedding.clone(),
                target_triple: target.target_triple.clone(),
                file: file.rel_path.clone(),
                line,
                kind: kind.to_owned(),
                edge,
                alias,
                is_pub,
                cfg_gate,
                in_cfg_test,
                owner,
                violation,
            });
        };

        // Doctrine C2: reject any Tokio-ecosystem crate declared directly in Cargo metadata,
        // even if no source file imports it yet. Emits nothing on Tokio-free targets.
        if !matches!(layer, PlacementLayer::External) {
            let fallback_unit = SourceFileUnit {
                rel_path: format!("{}/Cargo.toml", target.package),
                module_path: "crate".to_owned(),
                source: String::new(),
            };
            let anchor_file = target.files.first().unwrap_or(&fallback_unit);
            for dep in &target.declared_deps {
                if is_tokio_ecosystem_crate(dep) {
                    push_record(
                        anchor_file,
                        1,
                        "cargo_dep",
                        format!("{}->{}", target.package, dep),
                        None,
                        false,
                        None,
                        false,
                        "c2-no-tokio-ecosystem".to_owned(),
                        Some(PlacementReason::ForbiddenLayerImport),
                    );
                }
            }
        }

        for (file, facts) in target.files.iter().zip(all_facts.iter()) {
            let is_crate_root = file.module_path == "crate" || file.module_path.is_empty();
            // Per-block-scope local alias map (`fn f() { use x::y as z; }` / `extern crate x as z;`).
            // Strictly scoped to `(scope_id, ident)` so aliases never leak across functions or modules.
            let mut block_aliases: BTreeMap<(usize, String), Vec<String>> = BTreeMap::new();
            for ec in &facts.extern_crates {
                if !ec.in_block_scope || (ec.in_cfg_test && !target.expanded) {
                    continue;
                }
                let name = ec.alias.as_deref().unwrap_or(&ec.crate_name);
                block_aliases.insert((ec.scope_id, name.to_owned()), vec![ec.crate_name.clone()]);
            }
            for u in &facts.uses {
                if !u.in_block_scope
                    || u.is_glob
                    || u.segments.is_empty()
                    || (u.in_cfg_test && !target.expanded)
                {
                    continue;
                }
                let eff_mod = effective_module_path(&file.module_path, &u.inline_mod_path);
                let bound = canonicalize_use_segments(
                    u,
                    &eff_mod,
                    local_mods_by_scope,
                    &combined_local_items,
                    &mod_non_glob_bindings,
                    crate_extern_aliases,
                    target,
                );
                if let Some(a) = &u.alias {
                    if a != "_" {
                        block_aliases.insert((u.scope_id, a.clone()), bound);
                    }
                } else if u.segments.len() >= 2
                    && let Some(last) = u.segments.last()
                {
                    block_aliases.insert((u.scope_id, last.clone()), bound);
                }
            }

            // 1. Module declarations (`mod foo;` / `pub mod foo;` / `#[cfg(...)] mod helper { ... }`)
            for m in &facts.mods {
                if is_cfg_inactive_for_triple(m.cfg_gate.as_deref(), &target.target_triple) {
                    continue;
                }
                if m.in_cfg_test && !target.expanded {
                    // Record unit-test modules transparently in inventory; never treat as production bypass.
                    push_record(
                        file,
                        m.line,
                        "mod_test",
                        format!("{}::{}", target.package, m.name),
                        None,
                        m.is_pub,
                        m.cfg_gate.clone(),
                        true,
                        target.package.clone(),
                        None,
                    );
                    continue;
                }
                let known_misplaced = manifest.service_module_owners.contains_key(&m.name)
                    || manifest.graft_module_owners.contains_key(&m.name)
                    || manifest.lab_module_owners.contains_key(&m.name);
                if is_production_kernel
                    && (is_crate_root && m.enclosing_mod_depth == 0
                        || m.path_attr.is_some()
                        || m.cfg_gate.is_some()
                        || known_misplaced)
                {
                    let (mut class, mut owner) =
                        manifest.classify_kernel_module(&target.package, &m.name);
                    let mut violation = match class {
                        ModuleClass::KernelMechanism => None,
                        ModuleClass::ServicePolicyOrProtocol => {
                            if m.cfg_gate.is_some() {
                                Some(PlacementReason::TargetOnlyHelperBypass)
                            } else {
                                Some(PlacementReason::SameCratePolicyBypass)
                            }
                        }
                        ModuleClass::ConfinedGraft => Some(PlacementReason::GraftInKernelCrate),
                        ModuleClass::LabHarness => Some(PlacementReason::LabHelperInProduction),
                        ModuleClass::Unauthorized => {
                            if m.cfg_gate.is_some() {
                                Some(PlacementReason::TargetOnlyHelperBypass)
                            } else {
                                Some(PlacementReason::UnauthorizedKernelModule)
                            }
                        }
                    };
                    let mut reported_path_attr = m.path_attr.clone();
                    if violation.is_none() {
                        for p in m.path_attr.iter().chain(m.extra_path_attrs.iter()) {
                            if let Some((p_class, p_owner, p_reason)) =
                                classify_kernel_mod_path_attr(
                                    manifest,
                                    &target.package,
                                    p,
                                    m.cfg_gate.as_deref(),
                                )
                            {
                                class = p_class;
                                owner = p_owner;
                                violation = Some(p_reason);
                                reported_path_attr = Some(p.clone());
                                break;
                            }
                        }
                    }
                    if seen_kernel_mods.insert((target.package.clone(), m.name.clone(), class)) {
                        match class {
                            ModuleClass::KernelMechanism => {
                                report.authorized_mechanism_modules += 1;
                            }
                            ModuleClass::ServicePolicyOrProtocol => {
                                report.misplaced_service_modules += 1;
                            }
                            ModuleClass::ConfinedGraft => {
                                report.misplaced_graft_modules += 1;
                            }
                            ModuleClass::LabHarness => {
                                report.misplaced_lab_modules += 1;
                            }
                            ModuleClass::Unauthorized => {}
                        }
                    }
                    push_record(
                        file,
                        m.line,
                        if m.is_inline {
                            "mod_inline"
                        } else {
                            "mod_decl"
                        },
                        format!("{}::{}", target.package, m.name),
                        reported_path_attr,
                        m.is_pub,
                        m.cfg_gate.clone(),
                        m.in_cfg_test,
                        owner,
                        violation,
                    );
                } else if (layer == PlacementLayer::Graft || layer == PlacementLayer::ServiceOrTool)
                    && (m.path_attr.is_some()
                        || (layer == PlacementLayer::Graft && m.cfg_gate.is_some()))
                {
                    // Check `#[path = "..."]` / `#[cfg_attr(..., path = "...")]` escapes in Graft/Service
                    // and target-gated helper modules inside Graft.
                    let mut owner = target.package.clone();
                    let mut violation = None;
                    let mut reported_path_attr = m.path_attr.clone();
                    for p in m.path_attr.iter().chain(m.extra_path_attrs.iter()) {
                        if is_path_attr_escape(p) {
                            owner = if layer == PlacementLayer::Graft {
                                "fos-nucleus-cap-api".to_owned()
                            } else {
                                "path-attr-escape".to_owned()
                            };
                            violation = Some(if layer == PlacementLayer::Graft {
                                PlacementReason::GraftPrivateKernelImport
                            } else {
                                PlacementReason::ForbiddenLayerImport
                            });
                            reported_path_attr = Some(p.clone());
                            break;
                        }
                        if layer == PlacementLayer::Graft {
                            for cand in path_attr_module_candidates(p) {
                                let (p_class, p_owner) =
                                    manifest.classify_kernel_module(&target.package, &cand);
                                if matches!(
                                    p_class,
                                    ModuleClass::ServicePolicyOrProtocol | ModuleClass::LabHarness
                                ) {
                                    owner = p_owner;
                                    violation = Some(if m.cfg_gate.is_some() {
                                        PlacementReason::TargetOnlyHelperBypass
                                    } else {
                                        PlacementReason::ForbiddenLayerImport
                                    });
                                    reported_path_attr = Some(p.clone());
                                    break;
                                }
                            }
                            if violation.is_some() {
                                break;
                            }
                        }
                    }
                    if violation.is_none() && layer == PlacementLayer::Graft && m.cfg_gate.is_some()
                    {
                        let (class, c_owner) =
                            manifest.classify_kernel_module(&target.package, &m.name);
                        owner = c_owner;
                        violation = match class {
                            ModuleClass::ServicePolicyOrProtocol | ModuleClass::LabHarness => {
                                Some(PlacementReason::TargetOnlyHelperBypass)
                            }
                            _ => None,
                        };
                    }
                    if violation.is_some()
                        || (layer == PlacementLayer::Graft && m.cfg_gate.is_some())
                    {
                        push_record(
                            file,
                            m.line,
                            "mod_decl",
                            format!("{}::{}", target.package, m.name),
                            reported_path_attr,
                            m.is_pub,
                            m.cfg_gate.clone(),
                            m.in_cfg_test,
                            owner,
                            violation,
                        );
                    }
                }
            }

            // 2. `extern crate foo [as bar];`
            for ec in &facts.extern_crates {
                if ec.in_cfg_test && !target.expanded {
                    continue;
                }
                let dst = ec.crate_name.as_str();
                let mut violation: Option<PlacementReason> = None;
                let mut owner = package_name_from_ident(dst);

                if !is_std_facade_crate(dst)
                    && dst != own_ident
                    && !target.declared_deps.contains(dst)
                {
                    violation = Some(
                        if layer == PlacementLayer::Graft
                            && matches!(
                                classify_layer(dst),
                                PlacementLayer::NucleusCore | PlacementLayer::KernelFrame
                            )
                        {
                            owner = "fos-nucleus-cap-api".to_owned();
                            PlacementReason::GraftPrivateKernelImport
                        } else if layer == PlacementLayer::ServiceOrTool {
                            PlacementReason::ServiceUndeclaredDependency
                        } else {
                            PlacementReason::ForbiddenLayerImport
                        },
                    );
                } else if let Err((reason, expected_owner)) =
                    is_layer_import_allowed(&target.package, layer, dst, manifest, is_test_target)
                {
                    violation = Some(
                        if ec.vis.is_public() && layer == PlacementLayer::ServiceOrTool {
                            PlacementReason::ForbiddenServiceReexport
                        } else {
                            reason
                        },
                    );
                    owner = expected_owner;
                }

                push_record(
                    file,
                    ec.line,
                    "extern_crate",
                    format!("{}->{}", target.package, dst),
                    ec.alias.clone(),
                    ec.vis.is_public(),
                    ec.cfg_gate.clone(),
                    ec.in_cfg_test,
                    owner,
                    violation,
                );
            }

            // 3. `use` and `pub use` items (including renamed, nested, transitive, and re-exports)
            for u in &facts.uses {
                if u.segments.is_empty() {
                    continue;
                }
                if (u.in_cfg_test && !target.expanded)
                    || is_cfg_inactive_for_triple(u.cfg_gate.as_deref(), &target.target_triple)
                {
                    continue;
                }
                let root = u.segments[0].as_str();
                let full_path = u.segments.join("::");
                let eff_mod = effective_module_path(&file.module_path, &u.inline_mod_path);
                let u_is_pub = u.vis.is_public();
                let trans_env = TransitiveEnv {
                    export_map: &target_exports,
                    glob_map: &target_glob_exports,
                    private_exports: &private_exports,
                    private_globs: &private_globs,
                    local_items: &combined_local_items,
                    caller_mod: &eff_mod,
                };

                // Case 3a: intra-crate `use crate::/self::/super::<mod>::...` inside a kernel crate or Graft!
                if is_relative_root(root) {
                    if is_production_kernel
                        && let Some(submod) = relative_kernel_misplaced_candidate(
                            manifest,
                            &target.package,
                            &eff_mod,
                            &u.segments,
                        )
                    {
                        let (class, owner) =
                            manifest.classify_kernel_module(&target.package, submod);
                        let violation = match class {
                            ModuleClass::KernelMechanism => None,
                            ModuleClass::ServicePolicyOrProtocol => Some(if u.cfg_gate.is_some() {
                                PlacementReason::TargetOnlyHelperBypass
                            } else {
                                PlacementReason::SameCratePolicyBypass
                            }),
                            ModuleClass::ConfinedGraft => Some(PlacementReason::GraftInKernelCrate),
                            ModuleClass::LabHarness => Some(PlacementReason::LabHelperInProduction),
                            ModuleClass::Unauthorized => Some(if u.cfg_gate.is_some() {
                                PlacementReason::TargetOnlyHelperBypass
                            } else {
                                PlacementReason::UnauthorizedKernelModule
                            }),
                        };
                        if violation.is_some() {
                            push_record(
                                file,
                                u.line,
                                if u_is_pub {
                                    "pub_use_local"
                                } else {
                                    "use_local"
                                },
                                format!("{}->{}", target.package, full_path),
                                u.alias.clone(),
                                u_is_pub,
                                u.cfg_gate.clone(),
                                u.in_cfg_test,
                                owner,
                                violation,
                            );
                            continue;
                        }
                    }
                    // Transitive intra-crate alias resolution (e.g. `use crate::bridge::HiddenKernel;`
                    // or `use super::bridge::HiddenKernel;`)
                    let normalized = normalize_relative_to_crate(&eff_mod, &u.segments);
                    let lookup = normalized.as_deref().unwrap_or(&u.segments);
                    if let Some((resolved, reason, expected_owner)) = find_forbidden_transitive(
                        lookup,
                        u.is_glob,
                        &trans_env,
                        &target.package,
                        layer,
                        &own_ident,
                        None,
                        manifest,
                        is_test_target,
                    ) {
                        let effective_reason = match reason {
                            PlacementReason::GraftPrivateKernelImport
                            | PlacementReason::GraftAmbientAllocation => reason,
                            _ => PlacementReason::TransitiveForbiddenImport,
                        };
                        push_record(
                            file,
                            u.line,
                            "use_transitive",
                            format!(
                                "{}->{} (via {})",
                                target.package,
                                resolved.join("::"),
                                full_path
                            ),
                            u.alias.clone(),
                            u_is_pub,
                            u.cfg_gate.clone(),
                            u.in_cfg_test,
                            expected_owner,
                            Some(effective_reason),
                        );
                    }
                    continue;
                }

                // Case 3b: `use <local_mod>::...` — only match a non-test direct child module
                // in the current scope that does not shadow std/workspace/declared external crates!
                if !u.leading_colons
                    && is_scoped_local_mod(local_mods_by_scope, &eff_mod, root, target)
                {
                    let mut scoped_lookup: Vec<String> =
                        eff_mod.split("::").map(ToOwned::to_owned).collect();
                    scoped_lookup.extend_from_slice(&u.segments);
                    if let Some((resolved, reason, expected_owner)) = find_forbidden_transitive(
                        &scoped_lookup,
                        u.is_glob,
                        &trans_env,
                        &target.package,
                        layer,
                        &own_ident,
                        None,
                        manifest,
                        is_test_target,
                    ) {
                        let effective_reason = match reason {
                            PlacementReason::GraftPrivateKernelImport
                            | PlacementReason::GraftAmbientAllocation => reason,
                            _ => PlacementReason::TransitiveForbiddenImport,
                        };
                        push_record(
                            file,
                            u.line,
                            "use_transitive",
                            format!(
                                "{}->{} (via {})",
                                target.package,
                                resolved.join("::"),
                                full_path
                            ),
                            u.alias.clone(),
                            u_is_pub,
                            u.cfg_gate.clone(),
                            u.in_cfg_test,
                            expected_owner,
                            Some(effective_reason),
                        );
                    }
                    continue;
                }

                // Case 3c: `use MyEnum::Variant;` or `use MyEnum::*;` (uppercase local/imported type
                // path without leading `::`). Resolve through lexical/module imports first so a
                // forbidden crate's re-exported enum (`use fos_nucleus_object::Op; use Op::*;`) is
                // still caught, while local enums (`enum Op { ... }; use Op::*;`) remain clean.
                if !u.leading_colons && !root.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                {
                    if let Some(base) = lookup_lexical_alias(
                        u.scope_id,
                        &eff_mod,
                        root,
                        &block_aliases,
                        &facts.block_parents,
                        &target_exports,
                        &private_exports,
                        crate_extern_aliases,
                    ) && base.first().map(String::as_str) != Some(root)
                    {
                        let mut expanded = base;
                        expanded.extend_from_slice(&u.segments[1..]);
                        if let Some((resolved, reason, expected_owner)) = find_forbidden_transitive(
                            &expanded,
                            u.is_glob,
                            &trans_env,
                            &target.package,
                            layer,
                            &own_ident,
                            None,
                            manifest,
                            is_test_target,
                        ) {
                            let effective_reason = match reason {
                                PlacementReason::GraftPrivateKernelImport
                                | PlacementReason::GraftAmbientAllocation => reason,
                                _ => PlacementReason::TransitiveForbiddenImport,
                            };
                            push_record(
                                file,
                                u.line,
                                "use_transitive",
                                format!(
                                    "{}->{} (via {})",
                                    target.package,
                                    resolved.join("::"),
                                    full_path
                                ),
                                u.alias.clone(),
                                u_is_pub,
                                u.cfg_gate.clone(),
                                u.in_cfg_test,
                                expected_owner,
                                Some(effective_reason),
                            );
                        }
                    }
                    continue;
                }

                // Case 3d: `use <lexical_alias>::...` (e.g. `extern crate fos_nucleus_region as nr; use nr::x;`)
                let resolved_via_alias = if !u.leading_colons {
                    lookup_lexical_alias(
                        u.scope_id,
                        &eff_mod,
                        root,
                        &block_aliases,
                        &facts.block_parents,
                        &target_exports,
                        &private_exports,
                        crate_extern_aliases,
                    )
                    .and_then(|base| {
                        if base.first().map(String::as_str) == Some(root) {
                            None
                        } else {
                            let mut v = base;
                            v.extend_from_slice(&u.segments[1..]);
                            Some(v)
                        }
                    })
                    .or_else(|| {
                        if !is_std_facade_crate(root)
                            && !is_known_workspace_crate_ident(root)
                            && !target.declared_deps.contains(root)
                        {
                            let mut scoped_probe: Vec<String> =
                                eff_mod.split("::").map(ToOwned::to_owned).collect();
                            scoped_probe.extend_from_slice(&u.segments);
                            let candidates =
                                resolve_transitive_paths(&scoped_probe, false, &trans_env);
                            // Prefer an explicit resolved crate/target path (e.g., `use super::*; use linux_abi::...;`)
                            // or an intra-crate path that lands on a real local item in that parent module.
                            candidates.into_iter().find(|cand| {
                                let Some(c0) = cand.first().map(String::as_str) else {
                                    return false;
                                };
                                if c0 == "crate" {
                                    if cand.len() >= 2 {
                                        let parent_mod = cand[..cand.len().min(2)].join("::");
                                        let item_mod = if cand.len() >= 3 {
                                            cand[..cand.len() - 1].join("::")
                                        } else {
                                            "crate".to_owned()
                                        };
                                        let _ = parent_mod;
                                        return combined_local_items
                                            .get("crate")
                                            .is_some_and(|s| s.contains(&cand[1]))
                                            || (cand.len() >= 3
                                                && combined_local_items
                                                    .get(&item_mod)
                                                    .is_some_and(|s| {
                                                        s.contains(cand.last().unwrap())
                                                    }));
                                    }
                                    false
                                } else {
                                    is_std_facade_crate(c0)
                                        || is_known_workspace_crate_ident(c0)
                                        || target.declared_deps.contains(c0)
                                }
                            })
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                let effective_segs = resolved_via_alias.as_ref().unwrap_or(&u.segments);
                let eff_root = effective_segs[0].as_str();
                if is_relative_root(eff_root) || eff_root == own_ident {
                    let crate_form = if eff_root == own_ident {
                        let mut v = vec!["crate".to_owned()];
                        v.extend_from_slice(&effective_segs[1..]);
                        Some(v)
                    } else {
                        normalize_relative_to_crate(&eff_mod, effective_segs)
                    };
                    let lookup = crate_form.as_deref().unwrap_or(effective_segs);
                    if is_production_kernel
                        && is_relative_root(eff_root)
                        && let Some(submod) = relative_kernel_misplaced_candidate(
                            manifest,
                            &target.package,
                            &eff_mod,
                            lookup,
                        )
                    {
                        let (class, owner) =
                            manifest.classify_kernel_module(&target.package, submod);
                        let violation = match class {
                            ModuleClass::KernelMechanism => None,
                            ModuleClass::ServicePolicyOrProtocol => Some(if u.cfg_gate.is_some() {
                                PlacementReason::TargetOnlyHelperBypass
                            } else {
                                PlacementReason::SameCratePolicyBypass
                            }),
                            ModuleClass::ConfinedGraft => Some(PlacementReason::GraftInKernelCrate),
                            ModuleClass::LabHarness => Some(PlacementReason::LabHelperInProduction),
                            ModuleClass::Unauthorized => Some(if u.cfg_gate.is_some() {
                                PlacementReason::TargetOnlyHelperBypass
                            } else {
                                PlacementReason::UnauthorizedKernelModule
                            }),
                        };
                        if violation.is_some() {
                            push_record(
                                file,
                                u.line,
                                if u_is_pub {
                                    "pub_use_local"
                                } else {
                                    "use_local"
                                },
                                format!("{}->{}", target.package, effective_segs.join("::")),
                                u.alias.clone(),
                                u_is_pub,
                                u.cfg_gate.clone(),
                                u.in_cfg_test,
                                owner,
                                violation,
                            );
                            continue;
                        }
                    }
                    if let Some((resolved, reason, expected_owner)) = find_forbidden_transitive(
                        lookup,
                        u.is_glob,
                        &trans_env,
                        &target.package,
                        layer,
                        &own_ident,
                        None,
                        manifest,
                        is_test_target,
                    ) {
                        let effective_reason = match reason {
                            PlacementReason::GraftPrivateKernelImport
                            | PlacementReason::GraftAmbientAllocation => reason,
                            _ => PlacementReason::TransitiveForbiddenImport,
                        };
                        push_record(
                            file,
                            u.line,
                            "use_transitive",
                            format!(
                                "{}->{} (via {})",
                                target.package,
                                resolved.join("::"),
                                full_path
                            ),
                            u.alias.clone(),
                            u_is_pub,
                            u.cfg_gate.clone(),
                            u.in_cfg_test,
                            expected_owner,
                            Some(effective_reason),
                        );
                    }
                    continue;
                }

                // Check 1: Cross-crate transitive re-export (e.g. `use helper_svc::LeakedKernelObj;`)
                if let Some((trans, reason, expected_owner)) = find_forbidden_transitive(
                    effective_segs,
                    u.is_glob,
                    &trans_env,
                    &target.package,
                    layer,
                    &own_ident,
                    Some(eff_root),
                    manifest,
                    is_test_target,
                ) {
                    let final_reason = if u_is_pub && layer == PlacementLayer::ServiceOrTool {
                        PlacementReason::ForbiddenServiceReexport
                    } else if matches!(
                        reason,
                        PlacementReason::GraftPrivateKernelImport
                            | PlacementReason::GraftAmbientAllocation
                    ) {
                        reason
                    } else {
                        PlacementReason::TransitiveForbiddenImport
                    };
                    push_record(
                        file,
                        u.line,
                        if u_is_pub {
                            "pub_use_transitive"
                        } else {
                            "use_transitive"
                        },
                        format!(
                            "{}->{} (via {})",
                            target.package,
                            trans.join("::"),
                            full_path
                        ),
                        u.alias.clone(),
                        u_is_pub,
                        u.cfg_gate.clone(),
                        u.in_cfg_test,
                        expected_owner,
                        Some(final_reason),
                    );
                    continue;
                }

                // Check 2: Kernel crate importing a misplaced module from a sibling kernel crate!
                // Example: `fos-boot` importing `fos_nucleus_region::net_proto` or `fos_nucleus_region::warden`!
                if is_production_kernel
                    && classify_layer(eff_root) == PlacementLayer::NucleusCore
                    && effective_segs.len() >= 2
                {
                    let submod = effective_segs[1].as_str();
                    if submod
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_lowercase())
                    {
                        let dst_pkg = package_name_from_ident(eff_root);
                        let (class, owner) = manifest.classify_kernel_module(&dst_pkg, submod);
                        let violation = match class {
                            ModuleClass::KernelMechanism => None,
                            ModuleClass::ServicePolicyOrProtocol => Some(if u.cfg_gate.is_some() {
                                PlacementReason::TargetOnlyHelperBypass
                            } else {
                                PlacementReason::SameCratePolicyBypass
                            }),
                            ModuleClass::ConfinedGraft => Some(PlacementReason::GraftInKernelCrate),
                            ModuleClass::LabHarness => Some(PlacementReason::LabHelperInProduction),
                            ModuleClass::Unauthorized => Some(if u.cfg_gate.is_some() {
                                PlacementReason::TargetOnlyHelperBypass
                            } else {
                                PlacementReason::UnauthorizedKernelModule
                            }),
                        };
                        if violation.is_some() {
                            push_record(
                                file,
                                u.line,
                                if u_is_pub { "pub_use" } else { "use" },
                                format!("{}->{}", target.package, effective_segs.join("::")),
                                u.alias.clone(),
                                u_is_pub,
                                u.cfg_gate.clone(),
                                u.in_cfg_test,
                                owner,
                                violation,
                            );
                            continue;
                        }
                    }
                }

                // Check 3: Direct layer boundary violation
                if let Err((reason, expected_owner)) = is_layer_import_allowed(
                    &target.package,
                    layer,
                    eff_root,
                    manifest,
                    is_test_target,
                ) {
                    let final_reason = if u_is_pub && layer == PlacementLayer::ServiceOrTool {
                        PlacementReason::ForbiddenServiceReexport
                    } else if u.cfg_gate.is_some()
                        && !matches!(
                            reason,
                            PlacementReason::GraftPrivateKernelImport
                                | PlacementReason::GraftAmbientAllocation
                        )
                    {
                        PlacementReason::TargetOnlyHelperBypass
                    } else {
                        reason
                    };
                    push_record(
                        file,
                        u.line,
                        if u_is_pub { "pub_use" } else { "use" },
                        format!("{}->{}", target.package, effective_segs.join("::")),
                        u.alias.clone(),
                        u_is_pub,
                        u.cfg_gate.clone(),
                        u.in_cfg_test,
                        expected_owner,
                        Some(final_reason),
                    );
                    continue;
                }

                // Check 4: Undeclared dependency in `use` / `pub use` (even if Cargo metadata looks clean!)
                if !is_std_facade_crate(eff_root)
                    && !target.declared_deps.contains(eff_root)
                    && (u.leading_colons
                        || u_is_pub
                        || is_known_workspace_crate_ident(eff_root)
                        || layer == PlacementLayer::ServiceOrTool
                        || layer == PlacementLayer::Graft
                        || is_production_kernel)
                {
                    let reason = if layer == PlacementLayer::ServiceOrTool {
                        PlacementReason::ServiceUndeclaredDependency
                    } else if layer == PlacementLayer::Graft {
                        PlacementReason::GraftPrivateKernelImport
                    } else {
                        PlacementReason::ForbiddenLayerImport
                    };
                    push_record(
                        file,
                        u.line,
                        if u_is_pub { "pub_use" } else { "use" },
                        format!("{}->{}", target.package, effective_segs.join("::")),
                        u.alias.clone(),
                        u_is_pub,
                        u.cfg_gate.clone(),
                        u.in_cfg_test,
                        package_name_from_ident(eff_root),
                        Some(reason),
                    );
                    continue;
                }

                // Permitted cross-crate edge -> record in reachability inventory.
                if !is_std_facade_crate(eff_root) {
                    push_record(
                        file,
                        u.line,
                        if u_is_pub { "pub_use" } else { "use" },
                        format!("{}->{}", target.package, effective_segs.join("::")),
                        u.alias.clone(),
                        u_is_pub,
                        u.cfg_gate.clone(),
                        u.in_cfg_test,
                        package_name_from_ident(eff_root),
                        None,
                    );
                }
            }

            // 4. Inline qualified paths (`::fos_nucleus_object::...`, `alloc::vec::Vec`, `crate::warden::...`)
            for qp in &facts.qualified_paths {
                if qp.segments.len() < 2 {
                    continue;
                }
                if (qp.in_cfg_test && !target.expanded)
                    || is_cfg_inactive_for_triple(qp.cfg_gate.as_deref(), &target.target_triple)
                {
                    continue;
                }
                let root = qp.segments[0].as_str();
                let eff_mod = effective_module_path(&file.module_path, &qp.inline_mod_path);
                let trans_env = TransitiveEnv {
                    export_map: &target_exports,
                    glob_map: &target_glob_exports,
                    private_exports: &private_exports,
                    private_globs: &private_globs,
                    local_items: &combined_local_items,
                    caller_mod: &eff_mod,
                };

                // Inline `crate::/self::/super::...` inside a kernel crate or transitive intra-crate alias
                if is_relative_root(root) {
                    if is_production_kernel
                        && let Some(submod) = relative_kernel_misplaced_candidate(
                            manifest,
                            &target.package,
                            &eff_mod,
                            &qp.segments,
                        )
                    {
                        let (class, owner) =
                            manifest.classify_kernel_module(&target.package, submod);
                        if !matches!(class, ModuleClass::KernelMechanism) {
                            let reason = match class {
                                ModuleClass::ServicePolicyOrProtocol => {
                                    if qp.cfg_gate.is_some() {
                                        PlacementReason::TargetOnlyHelperBypass
                                    } else {
                                        PlacementReason::SameCratePolicyBypass
                                    }
                                }
                                ModuleClass::ConfinedGraft => PlacementReason::GraftInKernelCrate,
                                ModuleClass::LabHarness => PlacementReason::LabHelperInProduction,
                                ModuleClass::Unauthorized => {
                                    if qp.cfg_gate.is_some() {
                                        PlacementReason::TargetOnlyHelperBypass
                                    } else {
                                        PlacementReason::UnauthorizedKernelModule
                                    }
                                }
                                ModuleClass::KernelMechanism => unreachable!(),
                            };
                            push_record(
                                file,
                                qp.line,
                                "qualified_path",
                                format!("{}->{}", target.package, qp.segments.join("::")),
                                None,
                                false,
                                qp.cfg_gate.clone(),
                                qp.in_cfg_test,
                                owner,
                                Some(reason),
                            );
                            continue;
                        }
                    }
                    let normalized = normalize_relative_to_crate(&eff_mod, &qp.segments);
                    let lookup = normalized.as_deref().unwrap_or(&qp.segments);
                    if let Some((resolved, reason, expected_owner)) = find_forbidden_transitive(
                        lookup,
                        false,
                        &trans_env,
                        &target.package,
                        layer,
                        &own_ident,
                        None,
                        manifest,
                        is_test_target,
                    ) {
                        let effective_reason = match reason {
                            PlacementReason::GraftPrivateKernelImport
                            | PlacementReason::GraftAmbientAllocation => reason,
                            _ => PlacementReason::TransitiveForbiddenImport,
                        };
                        push_record(
                            file,
                            qp.line,
                            "qualified_path_transitive",
                            format!(
                                "{}->{} (via {})",
                                target.package,
                                resolved.join("::"),
                                qp.segments.join("::")
                            ),
                            None,
                            false,
                            qp.cfg_gate.clone(),
                            qp.in_cfg_test,
                            expected_owner,
                            Some(effective_reason),
                        );
                    }
                    continue;
                }

                // Inline `<local_mod>::...` transitive re-export check (e.g. `bridge::hidden::Obj::new()`)
                if !qp.leading_colons
                    && is_scoped_local_mod(local_mods_by_scope, &eff_mod, root, target)
                {
                    let mut scoped_lookup: Vec<String> =
                        eff_mod.split("::").map(ToOwned::to_owned).collect();
                    scoped_lookup.extend_from_slice(&qp.segments);
                    if let Some((resolved, reason, expected_owner)) = find_forbidden_transitive(
                        &scoped_lookup,
                        false,
                        &trans_env,
                        &target.package,
                        layer,
                        &own_ident,
                        None,
                        manifest,
                        is_test_target,
                    ) {
                        let effective_reason = match reason {
                            PlacementReason::GraftPrivateKernelImport
                            | PlacementReason::GraftAmbientAllocation => reason,
                            _ => PlacementReason::TransitiveForbiddenImport,
                        };
                        push_record(
                            file,
                            qp.line,
                            "qualified_path_transitive",
                            format!(
                                "{}->{} (via {})",
                                target.package,
                                resolved.join("::"),
                                qp.segments.join("::")
                            ),
                            None,
                            false,
                            qp.cfg_gate.clone(),
                            qp.in_cfg_test,
                            expected_owner,
                            Some(effective_reason),
                        );
                        continue;
                    }
                }

                // Resolve lexical alias or check leading `::` / known workspace crate / Graft ambient alloc
                let resolved_segs = if !qp.leading_colons {
                    lookup_lexical_alias(
                        qp.scope_id,
                        &eff_mod,
                        root,
                        &block_aliases,
                        &facts.block_parents,
                        &target_exports,
                        &private_exports,
                        crate_extern_aliases,
                    )
                    .map(|base| {
                        let mut v = base;
                        v.extend_from_slice(&qp.segments[1..]);
                        v
                    })
                } else {
                    None
                };
                let eff = resolved_segs.as_ref().unwrap_or(&qp.segments);
                let eff_root = eff[0].as_str();
                if is_relative_root(eff_root) || eff_root == own_ident {
                    let crate_form = if eff_root == own_ident {
                        let mut v = vec!["crate".to_owned()];
                        v.extend_from_slice(&eff[1..]);
                        Some(v)
                    } else {
                        normalize_relative_to_crate(&eff_mod, eff)
                    };
                    let lookup = crate_form.as_deref().unwrap_or(eff);
                    if let Some((resolved, reason, expected_owner)) = find_forbidden_transitive(
                        lookup,
                        false,
                        &trans_env,
                        &target.package,
                        layer,
                        &own_ident,
                        None,
                        manifest,
                        is_test_target,
                    ) {
                        let effective_reason = match reason {
                            PlacementReason::GraftPrivateKernelImport
                            | PlacementReason::GraftAmbientAllocation => reason,
                            _ => PlacementReason::TransitiveForbiddenImport,
                        };
                        push_record(
                            file,
                            qp.line,
                            "qualified_path_transitive",
                            format!(
                                "{}->{} (via {})",
                                target.package,
                                resolved.join("::"),
                                qp.segments.join("::")
                            ),
                            None,
                            false,
                            qp.cfg_gate.clone(),
                            qp.in_cfg_test,
                            expected_owner,
                            Some(effective_reason),
                        );
                    }
                    continue;
                }

                // Cross-crate transitive re-export via inline qualified path
                // (e.g. `fos_svc_helper::PublicCap::new()` without any `use` item)
                if let Some((trans, reason, expected_owner)) = find_forbidden_transitive(
                    eff,
                    false,
                    &trans_env,
                    &target.package,
                    layer,
                    &own_ident,
                    Some(eff_root),
                    manifest,
                    is_test_target,
                ) {
                    let final_reason = match reason {
                        PlacementReason::GraftPrivateKernelImport
                        | PlacementReason::GraftAmbientAllocation => reason,
                        _ => PlacementReason::TransitiveForbiddenImport,
                    };
                    push_record(
                        file,
                        qp.line,
                        "qualified_path_transitive",
                        format!(
                            "{}->{} (via {})",
                            target.package,
                            trans.join("::"),
                            qp.segments.join("::")
                        ),
                        None,
                        false,
                        qp.cfg_gate.clone(),
                        qp.in_cfg_test,
                        expected_owner,
                        Some(final_reason),
                    );
                    continue;
                }

                // Ambient alloc / std in Graft via inline qualified path
                if layer == PlacementLayer::Graft && is_ambient_alloc_path(eff_root, &eff[1..]) {
                    push_record(
                        file,
                        qp.line,
                        "qualified_path",
                        format!("{}->{}", target.package, eff.join("::")),
                        None,
                        false,
                        qp.cfg_gate.clone(),
                        qp.in_cfg_test,
                        "fos-nucleus-cap-api".to_owned(),
                        Some(PlacementReason::GraftAmbientAllocation),
                    );
                    continue;
                }

                if qp.leading_colons
                    || is_known_workspace_crate_ident(eff_root)
                    || target.declared_deps.contains(eff_root)
                    || (is_production_kernel && eff_root == "std")
                {
                    // Check kernel-to-sibling-kernel misplaced module path inline
                    if is_production_kernel
                        && classify_layer(eff_root) == PlacementLayer::NucleusCore
                        && eff.len() >= 2
                    {
                        let submod = eff[1].as_str();
                        if submod
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_lowercase())
                        {
                            let dst_pkg = package_name_from_ident(eff_root);
                            let (class, owner) = manifest.classify_kernel_module(&dst_pkg, submod);
                            if !matches!(class, ModuleClass::KernelMechanism) {
                                let reason = match class {
                                    ModuleClass::ServicePolicyOrProtocol => {
                                        PlacementReason::SameCratePolicyBypass
                                    }
                                    ModuleClass::ConfinedGraft => {
                                        PlacementReason::GraftInKernelCrate
                                    }
                                    ModuleClass::LabHarness => {
                                        PlacementReason::LabHelperInProduction
                                    }
                                    ModuleClass::Unauthorized => {
                                        PlacementReason::UnauthorizedKernelModule
                                    }
                                    ModuleClass::KernelMechanism => unreachable!(),
                                };
                                push_record(
                                    file,
                                    qp.line,
                                    "qualified_path",
                                    format!("{}->{}", target.package, eff.join("::")),
                                    None,
                                    false,
                                    qp.cfg_gate.clone(),
                                    qp.in_cfg_test,
                                    owner,
                                    Some(reason),
                                );
                                continue;
                            }
                        }
                    }

                    if let Err((reason, expected_owner)) = is_layer_import_allowed(
                        &target.package,
                        layer,
                        eff_root,
                        manifest,
                        is_test_target,
                    ) {
                        push_record(
                            file,
                            qp.line,
                            "qualified_path",
                            format!("{}->{}", target.package, eff.join("::")),
                            None,
                            false,
                            qp.cfg_gate.clone(),
                            qp.in_cfg_test,
                            expected_owner,
                            Some(reason),
                        );
                    } else if !is_std_facade_crate(eff_root)
                        && !target.declared_deps.contains(eff_root)
                    {
                        let reason = if layer == PlacementLayer::ServiceOrTool {
                            PlacementReason::ServiceUndeclaredDependency
                        } else if layer == PlacementLayer::Graft {
                            PlacementReason::GraftPrivateKernelImport
                        } else {
                            PlacementReason::ForbiddenLayerImport
                        };
                        push_record(
                            file,
                            qp.line,
                            "qualified_path",
                            format!("{}->{}", target.package, eff.join("::")),
                            None,
                            false,
                            qp.cfg_gate.clone(),
                            qp.in_cfg_test,
                            package_name_from_ident(eff_root),
                            Some(reason),
                        );
                    }
                }
            }

            // 5. Macro definitions, macro calls, and unexpanded `include!` smuggling checks
            let local_macro_rules: BTreeSet<&str> = facts
                .macros
                .iter()
                .filter(|mf| mf.kind == "macro_rules")
                .map(|mf| mf.name.as_str())
                .collect();
            let import_generating_macros: BTreeSet<&str> = facts
                .macros
                .iter()
                .filter(|mf| {
                    mf.kind == "macro_rules"
                        && mf
                            .referenced_idents
                            .iter()
                            .any(|id| matches!(id.as_str(), "use" | "extern" | "mod"))
                })
                .map(|mf| mf.name.as_str())
                .collect();

            for mf in &facts.macros {
                if (mf.in_cfg_test && !target.expanded)
                    || is_cfg_inactive_for_triple(mf.cfg_gate.as_deref(), &target.target_triple)
                {
                    continue;
                }
                if mf.kind == "macro_call"
                    && is_standard_non_import_macro(&mf.name)
                    && !local_macro_rules.contains(mf.name.as_str())
                    && !import_generating_macros.contains(mf.name.as_str())
                {
                    continue;
                }
                if mf.kind == "include" && !target.expanded {
                    let inc = mf
                        .included_path
                        .clone()
                        .unwrap_or_else(|| "<dynamic>".to_owned());
                    if is_production_kernel
                        || layer == PlacementLayer::Graft
                        || layer == PlacementLayer::ServiceOrTool
                        || layer == PlacementLayer::Driver
                        || layer == PlacementLayer::SysOrSeam
                    {
                        push_record(
                            file,
                            mf.line,
                            "include_macro",
                            format!("{}->include!({})", target.package, inc),
                            None,
                            false,
                            mf.cfg_gate.clone(),
                            mf.in_cfg_test,
                            "expanded-source-required".to_owned(),
                            Some(PlacementReason::MacroBypassImport),
                        );
                    }
                    continue;
                }
                let is_import_macro_call =
                    matches!(mf.kind.as_str(), "macro_call" | "qualified_macro_call")
                        && import_generating_macros.contains(mf.name.as_str());
                for ident in &mf.referenced_idents {
                    if ident == &own_ident {
                        continue;
                    }
                    let forbidden_by_layer = is_known_workspace_crate_ident(ident)
                        && is_layer_import_allowed(
                            &target.package,
                            layer,
                            ident,
                            manifest,
                            is_test_target,
                        )
                        .is_err();
                    let undeclared_in_macro = (is_known_workspace_crate_ident(ident)
                        || (is_import_macro_call
                            && ident.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                            && !is_std_facade_crate(ident)
                            && !is_relative_root(ident)
                            && !local_mods_by_scope
                                .values()
                                .any(|mods| mods.contains(ident))
                            && !matches!(
                                ident.as_str(),
                                "pub"
                                    | "use"
                                    | "as"
                                    | "mod"
                                    | "fn"
                                    | "struct"
                                    | "enum"
                                    | "const"
                                    | "static"
                                    | "type"
                                    | "trait"
                                    | "impl"
                                    | "extern"
                                    | "crate"
                            )))
                        && !target.declared_deps.contains(ident)
                        && (layer == PlacementLayer::ServiceOrTool
                            || layer == PlacementLayer::Graft
                            || is_production_kernel);
                    let graft_alloc_in_macro =
                        layer == PlacementLayer::Graft && is_ambient_alloc_path(ident, &[]);
                    let kernel_std_in_macro = is_production_kernel && ident == "std";
                    let kernel_misplaced_mod_in_macro = is_production_kernel
                        && (manifest.service_module_owners.contains_key(ident)
                            || manifest.graft_module_owners.contains_key(ident)
                            || manifest.lab_module_owners.contains_key(ident));
                    if forbidden_by_layer
                        || undeclared_in_macro
                        || graft_alloc_in_macro
                        || kernel_std_in_macro
                        || kernel_misplaced_mod_in_macro
                    {
                        let owner = if let Some(o) = manifest.service_module_owners.get(ident) {
                            o.clone()
                        } else if let Some(o) = manifest.graft_module_owners.get(ident) {
                            o.clone()
                        } else if let Some(o) = manifest.lab_module_owners.get(ident) {
                            o.clone()
                        } else if kernel_std_in_macro {
                            if layer == PlacementLayer::KernelFrame {
                                "no_std-frame".to_owned()
                            } else {
                                "no_std-kernel".to_owned()
                            }
                        } else if layer == PlacementLayer::Graft {
                            "fos-nucleus-cap-api".to_owned()
                        } else {
                            package_name_from_ident(ident)
                        };
                        push_record(
                            file,
                            mf.line,
                            &mf.kind,
                            format!("{}->{}!({})", target.package, mf.name, ident),
                            None,
                            false,
                            mf.cfg_gate.clone(),
                            mf.in_cfg_test,
                            owner,
                            Some(PlacementReason::MacroBypassImport),
                        );
                        break;
                    }
                }
            }
        }
    }

    report
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    fn check_graft_src(src: &str) -> PlacementReport {
        let unit = TargetPlacementUnit {
            package: "fos-graft-core".to_owned(),
            target_name: "fos-graft-core".to_owned(),
            target_kind: "lib".to_owned(),
            embedding: "native".to_owned(),
            target_triple: "x86_64-unknown-none".to_owned(),
            declared_deps: BTreeSet::from(["fos_nucleus_cap_api".to_owned()]),
            files: vec![SourceFileUnit {
                rel_path: "crates/graft/fos-graft-core/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: src.to_owned(),
            }],
            expanded: false,
        };
        let manifest = PlacementBoundaryManifest::canonical_g1();
        check_workspace_placement(&manifest, &[unit])
    }

    #[test]
    fn escaped_cfg_string_utf8_char_non_ascii_mod_generic_cfg_and_shadowed_macros_fail_closed() {
        // C4: escaped quotes in #![cfg(...)] must not forge in_cfg_test = true.
        let r4 = check_graft_src(
            r#"
#![cfg(all(not(feature = "x\"), test, not(feature = \"y")))]
use fos_nucleus_object::ObjectManager;
"#,
        );
        assert!(!r4.passed(), "C4 bypass must be caught");

        // C5: multi-byte UTF-8 char literal must not desync into string mode.
        let r5 = check_graft_src(
            r#"
pub fn f(c: char) -> bool {
    let _ = matches!(c, '§' | '"');
    let _ = fos_nucleus_object::ObjectManager::new();
    true
}
"#,
        );
        assert!(!r5.passed(), "C5 bypass must be caught");

        // C6: non-ASCII module identifier must be lexed as Ident so #[path] escape is caught.
        let r6 = check_graft_src(
            r#"
#[path = "../../nucleus/fos-nucleus-object/src/lib.rs"]
pub mod α;
"#,
        );
        assert!(!r6.passed(), "C6 bypass must be caught");

        // C7: #[cfg(test)] on a generic parameter must not mark the production fn body as test.
        let r7 = check_graft_src(
            r#"
pub fn steal<#[cfg(all(test, feature = "never"))] T>() {
    use fos_nucleus_object::ObjectManager;
}
"#,
        );
        assert!(!r7.passed(), "C7 bypass must be caught");

        // C8: shadowing standard macros (`concat!`, `vec!`) must not bypass macro smuggling checks.
        let r8a = check_graft_src(
            r#"
macro_rules! concat { ($c:ident, $t:ident) => { use $c::$t; }; }
concat!(fos_nucleus_object, ObjectManager);
"#,
        );
        assert!(!r8a.passed(), "C8 concat! shadow must be caught");

        let r8b = check_graft_src(
            r#"
macro_rules! vec { ($c:ident, $t:ident) => { use $c::$t; }; }
vec!(fos_nucleus_object, ObjectManager);
"#,
        );
        assert!(!r8b.passed(), "C8 vec! shadow must be caught");
    }

    #[test]
    fn service_or_tool_rejects_tokio_ecosystem_imports_and_declared_deps() {
        let manifest = PlacementBoundaryManifest::canonical_g1();

        let service_with_tokio_use = TargetPlacementUnit {
            package: "atlasd".to_owned(),
            target_name: "atlasd".to_owned(),
            target_kind: "lib".to_owned(),
            embedding: "Hosted".to_owned(),
            target_triple: "host".to_owned(),
            declared_deps: BTreeSet::from(["tokio".to_owned()]),
            files: vec![SourceFileUnit {
                rel_path: "crates/services/atlasd/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: "use tokio::runtime::Runtime;\n".to_owned(),
            }],
            expanded: false,
        };
        let r_use = check_workspace_placement(&manifest, &[service_with_tokio_use]);
        assert!(!r_use.passed(), "tokio import in ServiceOrTool must fail");
        assert!(
            r_use.findings.iter().any(|f| {
                f.reason == PlacementReason::ForbiddenLayerImport
                    && f.owner == "c2-no-tokio-ecosystem"
            }),
            "expected c2-no-tokio-ecosystem finding, got {:?}",
            r_use.findings
        );

        let service_with_cargo_only_reqwest = TargetPlacementUnit {
            package: "atlasd".to_owned(),
            target_name: "atlasd".to_owned(),
            target_kind: "lib".to_owned(),
            embedding: "Hosted".to_owned(),
            target_triple: "host".to_owned(),
            declared_deps: BTreeSet::from(["reqwest".to_owned()]),
            files: vec![SourceFileUnit {
                rel_path: "crates/services/atlasd/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: "pub fn ok() -> usize { 1 }\n".to_owned(),
            }],
            expanded: false,
        };
        let r_dep = check_workspace_placement(&manifest, &[service_with_cargo_only_reqwest]);
        assert!(
            !r_dep.passed(),
            "Cargo-only Tokio-ecosystem dep must fail closed"
        );
        assert!(
            r_dep
                .findings
                .iter()
                .any(|f| f.reason == PlacementReason::ForbiddenLayerImport
                    && f.edge == "atlasd->reqwest"),
            "expected atlasd->reqwest finding, got {:?}",
            r_dep.findings
        );

        let clean_service = TargetPlacementUnit {
            package: "atlasd".to_owned(),
            target_name: "atlasd".to_owned(),
            target_kind: "lib".to_owned(),
            embedding: "Hosted".to_owned(),
            target_triple: "host".to_owned(),
            declared_deps: BTreeSet::from(["fsqlite".to_owned()]),
            files: vec![SourceFileUnit {
                rel_path: "crates/services/atlasd/src/lib.rs".to_owned(),
                module_path: "crate".to_owned(),
                source: "use fsqlite::Connection;\n".to_owned(),
            }],
            expanded: false,
        };
        let r_clean = check_workspace_placement(&manifest, &[clean_service]);
        assert!(
            r_clean.passed(),
            "non-Tokio service dep should remain allowed: {:?}",
            r_clean.findings
        );
    }
}
