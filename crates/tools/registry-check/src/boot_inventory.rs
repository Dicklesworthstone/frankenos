//! GOV.02 G1 item-level `fos-boot` placement inventory & policy-smuggling guard
//! (`fos-gmu0o.3.1`, Plan §§5.3, 32.1).
//!
//! Inventories every non-`#[cfg(test)]` module-level item (`fn`, `struct`, `enum`, `union`,
//! `trait`, `const`, `static`, `type`, `macro_rules`) across `fos-boot` — including items
//! behind target `#[cfg(...)]` attributes and items defined or synthesized through macros —
//! and checks them against the independently reviewed table
//! `registries/fos_boot_item_inventory.toml`.
//!
//! Enforcement rules:
//! 1. Every observed non-test item in `fos-boot` MUST have a reviewed row; any unclassified
//!    new item (plain, target-cfg gated, or via macro) fails closed (`UnclassifiedItem`).
//! 2. Every row in `registries/fos_boot_item_inventory.toml` MUST still exist in `fos-boot`;
//!    removing or renaming an item without updating the table fails closed (`StaleInventoryEntry`).
//! 3. Any `service_policy_or_protocol`, `confined_graft`, or `driver` item MUST be marked
//!    `status = "open"` with a concrete `removal_bead` (`fos-...`) and rightful external owner;
//!    marking it `permitted` fails closed (`InvalidInventoryEntry`), and every open item is
//!    ALWAYS emitted as a `MisplacedOpenItem` finding so the tree is never reported clean.
//! 4. Permitted `kernel_mechanism` and `boot_only_test` items in the table emit zero findings.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::placement::{
    SourceFileUnit, TargetPlacementUnit, TokKind, Token, combine_cfg_expr, find_matching_delim,
    is_cfg_test_expr, is_ident, is_standard_non_import_macro, json_str, render_attr_tokens,
    tokenize_rust,
};
use crate::toml;

/// Plan §5.3 classification of an item residing inside `fos-boot`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BootItemClass {
    KernelMechanism,
    ConfinedGraft,
    ServicePolicyOrProtocol,
    Driver,
    BootOnlyTest,
}

impl BootItemClass {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "kernel_mechanism" => Some(Self::KernelMechanism),
            "confined_graft" => Some(Self::ConfinedGraft),
            "service_policy_or_protocol" => Some(Self::ServicePolicyOrProtocol),
            "driver" => Some(Self::Driver),
            "boot_only_test" => Some(Self::BootOnlyTest),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelMechanism => "kernel_mechanism",
            Self::ConfinedGraft => "confined_graft",
            Self::ServicePolicyOrProtocol => "service_policy_or_protocol",
            Self::Driver => "driver",
            Self::BootOnlyTest => "boot_only_test",
        }
    }

    /// True if this class does NOT belong inside `fos-boot` under Plan §5.3.
    pub fn is_misplaced(self) -> bool {
        matches!(
            self,
            Self::ConfinedGraft | Self::ServicePolicyOrProtocol | Self::Driver
        )
    }
}

/// Disposition status of a reviewed `fos-boot` item inventory row.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BootItemStatus {
    Permitted,
    Open,
}

impl BootItemStatus {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "permitted" => Some(Self::Permitted),
            "open" => Some(Self::Open),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permitted => "permitted",
            Self::Open => "open",
        }
    }
}

/// Stable identity key for one module-level item in `fos-boot`.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BootItemKey {
    pub file: String,
    pub module: String,
    pub kind: String,
    pub name: String,
}

impl fmt::Display for BootItemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}::{}({})",
            self.file, self.module, self.name, self.kind
        )
    }
}

/// One reviewed row in `registries/fos_boot_item_inventory.toml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootInventoryEntry {
    pub key: BootItemKey,
    pub class: BootItemClass,
    pub owner: String,
    pub status: BootItemStatus,
    pub removal_bead: Option<String>,
    pub toml_line: usize,
}

/// Parsed reviewed `fos-boot` item inventory table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootItemInventory {
    pub schema: String,
    pub package: String,
    pub entries: BTreeMap<BootItemKey, BootInventoryEntry>,
}

const ALLOWED_ITEM_KINDS: &[&str] = &[
    "fn",
    "struct",
    "enum",
    "union",
    "trait",
    "const",
    "static",
    "type",
    "macro_rules",
    "macro_item",
];

impl BootItemInventory {
    /// Parse `registries/fos_boot_item_inventory.toml` strictly with zero external deps.
    pub fn parse_toml(text: &str) -> Result<Self, String> {
        let doc = toml::parse(text)
            .map_err(|e| format!("invalid boot item inventory TOML at line {}", e.line))?;
        if !doc.root.fields.is_empty() {
            return Err("unexpected root keys in fos_boot_item_inventory.toml".to_owned());
        }
        if let Some(extra) = doc.tables.keys().find(|k| k.as_str() != "meta") {
            return Err(format!(
                "unexpected table [{extra}] in fos_boot_item_inventory.toml"
            ));
        }
        if let Some(extra) = doc.arrays.keys().find(|k| k.as_str() != "item") {
            return Err(format!(
                "unexpected array [[{extra}]] in fos_boot_item_inventory.toml"
            ));
        }
        let meta = doc
            .tables
            .get("meta")
            .ok_or_else(|| "missing [meta] table in fos_boot_item_inventory.toml".to_owned())?;
        if let Some(extra) = meta
            .fields
            .keys()
            .find(|k| !matches!(k.as_str(), "schema" | "package"))
        {
            return Err(format!(
                "unexpected [meta] key '{extra}' at line {}",
                meta.line
            ));
        }
        let schema = meta
            .get_str("schema")
            .filter(|s| *s == "fos.boot.item_inventory.v1")
            .ok_or_else(|| {
                format!(
                    "expected meta.schema = \"fos.boot.item_inventory.v1\" at line {}",
                    meta.line
                )
            })?
            .to_owned();
        let package = meta
            .get_str("package")
            .filter(|s| *s == "fos-boot")
            .ok_or_else(|| format!("expected meta.package = \"fos-boot\" at line {}", meta.line))?
            .to_owned();

        let rows = doc
            .arrays
            .get("item")
            .ok_or_else(|| "missing [[item]] rows in fos_boot_item_inventory.toml".to_owned())?;
        if rows.is_empty() {
            return Err("empty [[item]] table in fos_boot_item_inventory.toml".to_owned());
        }

        const ALLOWED_ROW_KEYS: &[&str] = &[
            "file",
            "module",
            "kind",
            "name",
            "class",
            "owner",
            "status",
            "removal_bead",
        ];
        let mut entries = BTreeMap::new();
        for row in rows {
            if let Some(extra) = row
                .fields
                .keys()
                .find(|k| !ALLOWED_ROW_KEYS.contains(&k.as_str()))
            {
                return Err(format!(
                    "unexpected [[item]] key '{extra}' at line {}",
                    row.line
                ));
            }
            let file = row
                .get_str("file")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("missing item.file at line {}", row.line))?
                .to_owned();
            let module = row
                .get_str("module")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("missing item.module at line {}", row.line))?
                .to_owned();
            let kind = row
                .get_str("kind")
                .map(str::trim)
                .filter(|s| ALLOWED_ITEM_KINDS.contains(s))
                .ok_or_else(|| format!("invalid item.kind at line {}", row.line))?
                .to_owned();
            let name = row
                .get_str("name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("missing item.name at line {}", row.line))?
                .to_owned();
            let class = row
                .get_str("class")
                .and_then(BootItemClass::parse)
                .ok_or_else(|| format!("invalid item.class at line {}", row.line))?;
            let owner = row
                .get_str("owner")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("missing item.owner at line {}", row.line))?
                .to_owned();
            let status = row
                .get_str("status")
                .and_then(BootItemStatus::parse)
                .ok_or_else(|| format!("invalid item.status at line {}", row.line))?;
            let removal_bead = if row.fields.contains_key("removal_bead") {
                let bead = row
                    .get_str("removal_bead")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("invalid item.removal_bead at line {}", row.line))?;
                Some(bead.to_owned())
            } else {
                None
            };

            let key = BootItemKey {
                file,
                module,
                kind,
                name,
            };
            if entries
                .insert(
                    key.clone(),
                    BootInventoryEntry {
                        key: key.clone(),
                        class,
                        owner,
                        status,
                        removal_bead,
                        toml_line: row.line,
                    },
                )
                .is_some()
            {
                return Err(format!(
                    "duplicate [[item]] entry {key} at line {}",
                    row.line
                ));
            }
        }

        Ok(Self {
            schema,
            package,
            entries,
        })
    }
}

/// One module-level non-test item observed in `fos-boot` source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedBootItem {
    pub key: BootItemKey,
    pub line: u64,
    pub cfg_gate: Option<String>,
    pub via_macro: bool,
    pub suspected_owner: Option<String>,
}

/// Classification of a `fos-boot` item inventory finding.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BootItemFindingKind {
    /// Reviewed misplaced item (`service_policy_or_protocol`, `confined_graft`, `driver`)
    /// tracked as `open` with a concrete `removal_bead`; prevents calling the tree clean.
    MisplacedOpenItem,
    /// Unclassified item in `fos-boot` (plain, behind target `#[cfg]`, or via macro); hard fail.
    UnclassifiedItem,
    /// Entry in `registries/fos_boot_item_inventory.toml` no longer present in `fos-boot`; hard fail.
    StaleInventoryEntry,
    /// Structurally invalid table entry (e.g., marking misplaced class `permitted` or omitting `removal_bead`).
    InvalidInventoryEntry,
}

impl BootItemFindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MisplacedOpenItem => "MisplacedOpenItem",
            Self::UnclassifiedItem => "UnclassifiedItem",
            Self::StaleInventoryEntry => "StaleInventoryEntry",
            Self::InvalidInventoryEntry => "InvalidInventoryEntry",
        }
    }

    pub fn is_blocking(self) -> bool {
        !matches!(self, Self::MisplacedOpenItem)
    }
}

/// One structured item-level placement finding for `fos-boot`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootItemFinding {
    pub kind: BootItemFindingKind,
    pub target_triple: String,
    pub file: String,
    pub module: String,
    pub item_kind: String,
    pub name: String,
    pub line: u64,
    pub class: Option<BootItemClass>,
    pub owner: String,
    pub removal_bead: Option<String>,
    pub cfg_gate: Option<String>,
    pub via_macro: bool,
    pub detail: String,
}

impl fmt::Display for BootItemFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "group=BootItemInventory triple={} reason={} file={} line={} item={}::{}({}) owner={}",
            self.target_triple,
            self.kind.as_str(),
            self.file,
            self.line,
            self.module,
            self.name,
            self.item_kind,
            self.owner
        )?;
        if let Some(bead) = &self.removal_bead {
            write!(f, " removal_bead={bead}")?;
        }
        if let Some(cfg) = &self.cfg_gate {
            write!(f, " cfg={cfg}")?;
        }
        if self.via_macro {
            write!(f, " via_macro=true")?;
        }
        Ok(())
    }
}

/// Complete report from evaluating `fos-boot` items against `registries/fos_boot_item_inventory.toml`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootItemReport {
    pub target_triples: Vec<String>,
    pub files_scanned: usize,
    pub items_observed: usize,
    pub inventory_entries: usize,
    pub permitted_mechanism_items: usize,
    pub permitted_boot_test_items: usize,
    pub open_misplaced_items: usize,
    pub unclassified_items: usize,
    pub stale_entries: usize,
    pub invalid_entries: usize,
    pub open_findings_by_owner: BTreeMap<String, usize>,
    pub open_findings_by_class: BTreeMap<String, usize>,
    pub findings: Vec<BootItemFinding>,
}

impl BootItemReport {
    pub fn blocking_violations(&self) -> usize {
        self.unclassified_items + self.stale_entries + self.invalid_entries
    }

    /// True ONLY when zero blocking violations AND zero open misplaced items remain.
    pub fn tree_is_clean(&self) -> bool {
        self.blocking_violations() == 0 && self.open_misplaced_items == 0
    }

    /// True when the inventory table itself is complete and non-stale (zero blocking violations).
    /// Even when `gate_usable() == true`, `tree_is_clean()` stays `false` while `open_misplaced_items > 0`.
    pub fn gate_usable(&self) -> bool {
        self.blocking_violations() == 0
    }

    pub fn first_blocking(&self) -> Option<&BootItemFinding> {
        self.findings.iter().find(|f| f.kind.is_blocking())
    }

    pub fn first_finding(&self) -> Option<&BootItemFinding> {
        self.findings.first()
    }

    pub fn to_json(&self) -> String {
        let status = if self.blocking_violations() > 0 {
            "failed"
        } else if self.open_misplaced_items > 0 {
            "open_findings"
        } else {
            "passed"
        };
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"schema\": \"fos.boot.item_inventory.report.v1\",\n");
        out.push_str(&format!("  \"status\": {},\n", json_str(status)));
        out.push_str(&format!("  \"tree_is_clean\": {},\n", self.tree_is_clean()));
        out.push_str(&format!("  \"gate_usable\": {},\n", self.gate_usable()));
        out.push_str("  \"target_triples\": [");
        for (i, t) in self.target_triples.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_str(t));
        }
        out.push_str("],\n");
        out.push_str(&format!("  \"files_scanned\": {},\n", self.files_scanned));
        out.push_str(&format!("  \"items_observed\": {},\n", self.items_observed));
        out.push_str(&format!(
            "  \"inventory_entries\": {},\n",
            self.inventory_entries
        ));
        out.push_str(&format!(
            "  \"permitted_mechanism_items\": {},\n",
            self.permitted_mechanism_items
        ));
        out.push_str(&format!(
            "  \"permitted_boot_test_items\": {},\n",
            self.permitted_boot_test_items
        ));
        out.push_str(&format!(
            "  \"open_misplaced_items\": {},\n",
            self.open_misplaced_items
        ));
        out.push_str(&format!(
            "  \"unclassified_items\": {},\n",
            self.unclassified_items
        ));
        out.push_str(&format!("  \"stale_entries\": {},\n", self.stale_entries));
        out.push_str(&format!(
            "  \"invalid_entries\": {},\n",
            self.invalid_entries
        ));
        out.push_str(&format!(
            "  \"blocking_violations\": {},\n",
            self.blocking_violations()
        ));
        out.push_str("  \"open_findings_by_owner\": {");
        for (i, (owner, cnt)) in self.open_findings_by_owner.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("{}: {}", json_str(owner), cnt));
        }
        out.push_str("},\n");
        out.push_str("  \"open_findings_by_class\": {");
        for (i, (cls, cnt)) in self.open_findings_by_class.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("{}: {}", json_str(cls), cnt));
        }
        out.push_str("},\n");
        let first_div = self.first_blocking().or_else(|| self.first_finding());
        out.push_str(&format!(
            "  \"first_divergence\": {},\n",
            match first_div {
                Some(f) => json_str(&f.to_string()),
                None => "null".to_owned(),
            }
        ));
        out.push_str("  \"findings\": [");
        for (idx, f) in self.findings.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("\n    {");
            out.push_str(&format!(
                "\"kind\":{},\"blocking\":{},\"target_triple\":{},\"file\":{},\"module\":{},\"item_kind\":{},\"name\":{},\"line\":{},\"class\":{},\"owner\":{},\"removal_bead\":{},\"cfg_gate\":{},\"via_macro\":{},\"detail\":{}",
                json_str(f.kind.as_str()),
                f.kind.is_blocking(),
                json_str(&f.target_triple),
                json_str(&f.file),
                json_str(&f.module),
                json_str(&f.item_kind),
                json_str(&f.name),
                f.line,
                match f.class {
                    Some(c) => json_str(c.as_str()),
                    None => "null".to_owned(),
                },
                json_str(&f.owner),
                match &f.removal_bead {
                    Some(b) => json_str(b),
                    None => "null".to_owned(),
                },
                match &f.cfg_gate {
                    Some(c) => json_str(c),
                    None => "null".to_owned(),
                },
                f.via_macro,
                json_str(&f.detail)
            ));
            out.push('}');
        }
        if !self.findings.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("]\n}\n");
        out
    }
}

// ---------------------------------------------------------------------------
// Module-level item extractor (including target #[cfg] and macro bodies)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ItemScope {
    cfg_gate: Option<String>,
    in_cfg_test: bool,
    mod_name: Option<String>,
    is_block: bool,
    is_anon_const: bool,
    enter_paren_depth: usize,
    enter_bracket_depth: usize,
}

#[derive(Clone, Debug)]
struct PendingAttrCfg {
    expr: String,
    brace_depth: usize,
    paren_depth: usize,
    bracket_depth: usize,
    in_item_header: bool,
}

fn active_item_cfg(
    file_scope: &ItemScope,
    scopes: &[ItemScope],
    pending_cfgs: &[PendingAttrCfg],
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

fn detect_module_item(tokens: &[Token], i: usize) -> Option<(&'static str, String, usize)> {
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
                return Some(("fn", name.clone(), i + 2));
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
                return Some(("struct", name.clone(), i + 2));
            }
        }
        "enum" => {
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(i + 1)
                && (matches!(
                    tokens.get(i + 2).map(|t| &t.kind),
                    Some(TokKind::LBrace | TokKind::Other('<'))
                ) || is_ident(tokens.get(i + 2), "where"))
            {
                return Some(("enum", name.clone(), i + 2));
            }
        }
        "union" => {
            if let Some(Token {
                kind: TokKind::Ident(name),
                ..
            }) = tokens.get(i + 1)
                && (matches!(
                    tokens.get(i + 2).map(|t| &t.kind),
                    Some(TokKind::LBrace | TokKind::Other('<'))
                ) || is_ident(tokens.get(i + 2), "where"))
            {
                return Some(("union", name.clone(), i + 2));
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
                return Some(("trait", name.clone(), i + 2));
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
                return Some(("const", name.clone(), i + 2));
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
                return Some(("static", name.clone(), name_idx + 1));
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
                return Some(("type", name.clone(), i + 2));
            }
        }
        _ => {}
    }
    None
}

fn infer_suspected_owner_from_idents<'a>(
    name: &str,
    body_idents: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let check_specific = |raw: &str| -> Option<&'static str> {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("ext4")
            || lower.contains("fs_proto")
            || lower.contains("ffsd")
            || lower.contains("superblock")
            || lower.contains("inode")
        {
            return Some("ffsd");
        }
        if lower.contains("http")
            || lower.contains("tcp")
            || lower.contains("udp")
            || lower.contains("dns")
            || lower.contains("arp")
            || lower.contains("ethertype")
            || lower.contains("net_proto")
            || lower.contains("netd")
            || lower.contains("neighbor_table")
        {
            return Some("netd");
        }
        if lower.contains("block_ring")
            || lower.contains("blockd")
            || lower.contains("gpt")
            || lower.contains("boot_volume")
            || lower.contains("boot_disk")
            || lower.contains("data_partition")
        {
            return Some("blockd");
        }
        if lower.contains("witness") || lower.contains("audit_area") {
            return Some("witnessd");
        }
        if lower.contains("warden") {
            return Some("wardend");
        }
        if lower.contains("atlas") {
            return Some("atlasd");
        }
        if lower.contains("graft")
            || lower.contains("linux")
            || lower.contains("sigaction")
            || lower.contains("signal")
            || lower.contains("elf_loader")
        {
            return Some("fos-graft-core");
        }
        if lower.contains("virtio") {
            return Some("fos-drv-virtio");
        }
        None
    };

    if let Some(o) = check_specific(name) {
        return Some(o.to_owned());
    }
    let mut saw_generic_policy = name.to_ascii_lowercase().contains("policy");
    for ident in body_idents {
        if let Some(o) = check_specific(ident) {
            return Some(o.to_owned());
        }
        if !saw_generic_policy && ident.to_ascii_lowercase().contains("policy") {
            saw_generic_policy = true;
        }
    }
    if saw_generic_policy {
        return Some("wardend".to_owned());
    }
    None
}

fn scan_item_body_idents(tokens: &[Token], start: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut idx = start;
    while idx < tokens.len() && idx < start + 128 {
        match &tokens[idx].kind {
            TokKind::Semi => break,
            TokKind::LBrace => {
                if let Some(close) = find_matching_delim(tokens, idx) {
                    let limit = close.min(idx + 256);
                    for tok in &tokens[idx + 1..limit] {
                        if let TokKind::Ident(s) = &tok.kind {
                            out.push(s.clone());
                        }
                    }
                }
                break;
            }
            TokKind::Ident(s) => out.push(s.clone()),
            _ => {}
        }
        idx += 1;
    }
    out
}

fn macro_body_synthesizes_metavar_item(body: &[Token]) -> bool {
    for idx in 0..body.len() {
        if let TokKind::Ident(kw) = &body[idx].kind {
            let next_is_dollar = matches!(
                body.get(idx + 1).map(|t| &t.kind),
                Some(TokKind::Other('$'))
            );
            let static_mut_dollar = kw == "static"
                && is_ident(body.get(idx + 1), "mut")
                && matches!(
                    body.get(idx + 2).map(|t| &t.kind),
                    Some(TokKind::Other('$'))
                );
            if (matches!(
                kw.as_str(),
                "fn" | "struct" | "enum" | "union" | "trait" | "const" | "static" | "type"
            ) && next_is_dollar)
                || static_mut_dollar
            {
                return true;
            }
        }
    }
    false
}

const MAX_ITEM_MACRO_DEPTH: usize = 8;

#[allow(clippy::too_many_arguments)]
fn extract_items_from_tokens(
    file: &str,
    base_module: &str,
    tokens: &[Token],
    base_cfg: Option<String>,
    base_in_test: bool,
    via_macro: bool,
    macro_depth: usize,
    item_macros: &mut BTreeSet<String>,
    local_macros: &mut BTreeSet<String>,
    out: &mut Vec<ObservedBootItem>,
) {
    let mut file_scope = ItemScope {
        cfg_gate: base_cfg,
        in_cfg_test: base_in_test,
        mod_name: None,
        is_block: false,
        is_anon_const: false,
        enter_paren_depth: 0,
        enter_bracket_depth: 0,
    };
    let mut scopes: Vec<ItemScope> = Vec::new();
    let mut pending_cfgs: Vec<PendingAttrCfg> = Vec::new();
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut in_item_rhs = false;
    let mut anon_const_depth: Option<usize> = None;
    let mut pending_item_body = false;

    let pop_local_cfg =
        |pending_cfgs: &mut Vec<PendingAttrCfg>, b: usize, p: usize, k: usize| -> Option<String> {
            if pending_cfgs
                .last()
                .is_some_and(|c| c.brace_depth == b && c.paren_depth == p && c.bracket_depth == k)
            {
                pending_cfgs.pop().map(|c| c.expr)
            } else {
                None
            }
        };

    let current_module = |scopes: &[ItemScope]| -> String {
        let mut m = if base_module.is_empty() {
            "crate".to_owned()
        } else {
            base_module.to_owned()
        };
        for s in scopes {
            if let Some(name) = &s.mod_name {
                m.push_str("::");
                m.push_str(name);
            }
        }
        m
    };

    let mut i = 0usize;
    let n = tokens.len();

    while i < n {
        // Attributes `#[...]` / `#![...]`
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
                        if let Some(last) = pending_cfgs.last_mut().filter(|c| {
                            !c.in_item_header
                                && c.brace_depth == cur_brace
                                && c.paren_depth == paren_depth
                                && c.bracket_depth == bracket_depth
                        }) {
                            let prev = std::mem::take(&mut last.expr);
                            last.expr = combine_cfg_expr(Some(prev), expr);
                        } else {
                            pending_cfgs.push(PendingAttrCfg {
                                expr,
                                brace_depth: cur_brace,
                                paren_depth,
                                bracket_depth,
                                in_item_header: false,
                            });
                        }
                    }
                }
                i = end_bracket + 1;
                continue;
            }
        }

        if matches!(tokens[i].kind, TokKind::LBrace) {
            let in_anon_const_context = !scopes.iter().any(|s| s.is_block)
                && !pending_item_body
                && (scopes.last().is_some_and(|s| s.is_anon_const)
                    || (anon_const_depth.is_some() && in_item_rhs));
            if pending_item_body {
                pending_item_body = false;
            }
            if !scopes.iter().any(|s| s.is_block) && anon_const_depth.is_none() {
                in_item_rhs = false;
            }
            let consumed =
                pop_local_cfg(&mut pending_cfgs, scopes.len(), paren_depth, bracket_depth);
            let is_test = consumed.as_deref().is_some_and(is_cfg_test_expr);
            let gate = consumed.filter(|c| !is_cfg_test_expr(c));
            scopes.push(ItemScope {
                cfg_gate: gate,
                in_cfg_test: is_test,
                mod_name: None,
                is_block: !in_anon_const_context,
                is_anon_const: in_anon_const_context,
                enter_paren_depth: paren_depth,
                enter_bracket_depth: bracket_depth,
            });
            i += 1;
            continue;
        }
        if matches!(tokens[i].kind, TokKind::RBrace) {
            let popped_depth = scopes.len();
            let _ = scopes.pop();
            if !scopes.iter().any(|s| s.is_block) && anon_const_depth.is_none() {
                in_item_rhs = false;
            }
            while pending_cfgs.last().is_some_and(|c| {
                c.brace_depth >= popped_depth
                    || (c.brace_depth == scopes.len()
                        && c.paren_depth == paren_depth
                        && c.bracket_depth == bracket_depth)
            }) {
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
            while pending_cfgs
                .last()
                .is_some_and(|c| c.paren_depth > paren_depth)
            {
                let _ = pending_cfgs.pop();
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
            while pending_cfgs
                .last()
                .is_some_and(|c| c.bracket_depth > bracket_depth)
            {
                let _ = pending_cfgs.pop();
            }
            i += 1;
            continue;
        }

        let in_block = scopes.iter().any(|s| s.is_block);
        let at_item_depth = (paren_depth == 0 && bracket_depth == 0)
            || scopes.last().is_some_and(|s| {
                s.is_anon_const
                    && s.enter_paren_depth == paren_depth
                    && s.enter_bracket_depth == bracket_depth
            });

        // `mod foo { ... }` or `mod foo;`
        if !in_block
            && at_item_depth
            && is_ident(tokens.get(i), "mod")
            && let Some(Token {
                kind: TokKind::Ident(mname),
                ..
            }) = tokens.get(i + 1)
        {
            let mname = mname.clone();
            let is_inline = matches!(
                tokens.get(i + 2),
                Some(Token {
                    kind: TokKind::LBrace,
                    ..
                })
            );
            let consumed =
                pop_local_cfg(&mut pending_cfgs, scopes.len(), paren_depth, bracket_depth);
            if is_inline {
                let is_test = consumed.as_deref().is_some_and(is_cfg_test_expr);
                let gate = consumed.filter(|c| !is_cfg_test_expr(c));
                scopes.push(ItemScope {
                    cfg_gate: gate,
                    in_cfg_test: is_test,
                    mod_name: Some(mname),
                    is_block: false,
                    is_anon_const: false,
                    enter_paren_depth: paren_depth,
                    enter_bracket_depth: bracket_depth,
                });
                if anon_const_depth.is_none() {
                    in_item_rhs = false;
                }
                i += 3;
            } else {
                i += 2;
                if matches!(tokens.get(i).map(|t| &t.kind), Some(TokKind::Semi)) {
                    i += 1;
                }
            }
            continue;
        }

        // Module-level `extern { ... }` or `extern "C" { ... }` foreign item block
        // (including `unsafe extern "C" { ... }`, where `unsafe` is skipped before `extern`).
        if !in_block && at_item_depth && is_ident(tokens.get(i), "extern") {
            let brace_offset =
                if matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokKind::LBrace)) {
                    Some(1)
                } else if matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokKind::StrLit(_)))
                    && matches!(tokens.get(i + 2).map(|t| &t.kind), Some(TokKind::LBrace))
                {
                    Some(2)
                } else {
                    None
                };
            if let Some(off) = brace_offset {
                let consumed =
                    pop_local_cfg(&mut pending_cfgs, scopes.len(), paren_depth, bracket_depth);
                let is_test = consumed.as_deref().is_some_and(is_cfg_test_expr);
                let gate = consumed.filter(|c| !is_cfg_test_expr(c));
                scopes.push(ItemScope {
                    cfg_gate: gate,
                    in_cfg_test: is_test,
                    mod_name: None,
                    is_block: false,
                    is_anon_const: false,
                    enter_paren_depth: paren_depth,
                    enter_bracket_depth: bracket_depth,
                });
                if anon_const_depth.is_none() {
                    in_item_rhs = false;
                }
                i += off + 1;
                continue;
            }
        }

        // `macro_rules! name { ... }` at module scope
        if !in_block
            && at_item_depth
            && is_ident(tokens.get(i), "macro_rules")
            && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokKind::Bang))
            && let Some(Token {
                kind: TokKind::Ident(mname),
                line,
            }) = tokens.get(i + 2)
        {
            let mname = mname.clone();
            let line = *line;
            let (cfg_gate, in_cfg_test) = active_item_cfg(&file_scope, &scopes, &pending_cfgs);
            let module = current_module(&scopes);
            let mut end_idx = i + 3;
            if matches!(
                tokens.get(i + 3).map(|t| &t.kind),
                Some(TokKind::LBrace | TokKind::LParen | TokKind::LBracket)
            ) && let Some(close) = find_matching_delim(tokens, i + 3)
            {
                let body = &tokens[i + 4..close];
                if !in_cfg_test {
                    local_macros.insert(mname.clone());
                    let body_idents: Vec<&str> = body
                        .iter()
                        .filter_map(|t| match &t.kind {
                            TokKind::Ident(s) => Some(s.as_str()),
                            _ => None,
                        })
                        .collect();
                    let suspected =
                        infer_suspected_owner_from_idents(&mname, body_idents.into_iter());
                    out.push(ObservedBootItem {
                        key: BootItemKey {
                            file: file.to_owned(),
                            module: module.clone(),
                            kind: "macro_rules".to_owned(),
                            name: mname.clone(),
                        },
                        line,
                        cfg_gate: cfg_gate.clone(),
                        via_macro,
                        suspected_owner: suspected,
                    });
                    if macro_body_synthesizes_metavar_item(body) {
                        item_macros.insert(mname.clone());
                    }
                    // Scan every macro expansion arm `=> { ... }` for literal items!
                    if macro_depth < MAX_ITEM_MACRO_DEPTH {
                        let mut bi = 0usize;
                        while bi < body.len() {
                            if matches!(body[bi].kind, TokKind::Eq)
                                && matches!(
                                    body.get(bi + 1).map(|t| &t.kind),
                                    Some(TokKind::Other('>'))
                                )
                                && matches!(
                                    body.get(bi + 2).map(|t| &t.kind),
                                    Some(TokKind::LBrace | TokKind::LParen | TokKind::LBracket)
                                )
                                && let Some(arm_close) = find_matching_delim(body, bi + 2)
                            {
                                extract_items_from_tokens(
                                    file,
                                    &module,
                                    &body[bi + 3..arm_close],
                                    cfg_gate.clone(),
                                    false,
                                    true,
                                    macro_depth + 1,
                                    item_macros,
                                    local_macros,
                                    out,
                                );
                                bi = arm_close + 1;
                                continue;
                            }
                            bi += 1;
                        }
                    } else {
                        let body_idents: Vec<&str> = body
                            .iter()
                            .filter_map(|t| match &t.kind {
                                TokKind::Ident(s) | TokKind::StrLit(s) => Some(s.as_str()),
                                _ => None,
                            })
                            .collect();
                        let synth_name = format!("{mname}!depth_exceeded_L{line}");
                        let suspected =
                            infer_suspected_owner_from_idents(&synth_name, body_idents.into_iter());
                        out.push(ObservedBootItem {
                            key: BootItemKey {
                                file: file.to_owned(),
                                module: module.clone(),
                                kind: "macro_item".to_owned(),
                                name: synth_name,
                            },
                            line,
                            cfg_gate: cfg_gate.clone(),
                            via_macro: true,
                            suspected_owner: suspected,
                        });
                    }
                }
                end_idx = close + 1;
            }
            let _ = pop_local_cfg(&mut pending_cfgs, scopes.len(), paren_depth, bracket_depth);
            i = end_idx;
            continue;
        }

        // Module-level macro invocation `some_macro!(...)`
        if !in_block
            && at_item_depth
            && let TokKind::Ident(mname) = &tokens[i].kind
            && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokKind::Bang))
            && matches!(
                tokens.get(i + 2).map(|t| &t.kind),
                Some(TokKind::LParen | TokKind::LBrace | TokKind::LBracket)
            )
            && let Some(close) = find_matching_delim(tokens, i + 2)
        {
            let mname = mname.clone();
            let line = tokens[i].line;
            // Detect whether this macro is path-qualified by a non-core/std/alloc prefix
            // (e.g. `helper_crate::vec!(...)`), which must never be exempted as a standard macro.
            let qualified_non_std = if i > 0
                && matches!(
                    tokens.get(i - 1).map(|t| &t.kind),
                    Some(TokKind::ColonColon)
                ) {
                let mut p = i - 1;
                let mut root: Option<&str> = None;
                while p > 0 && matches!(tokens.get(p).map(|t| &t.kind), Some(TokKind::ColonColon)) {
                    if let Some(TokKind::Ident(seg)) = tokens.get(p - 1).map(|t| &t.kind) {
                        root = Some(seg.as_str());
                        if p >= 2
                            && matches!(
                                tokens.get(p - 2).map(|t| &t.kind),
                                Some(TokKind::ColonColon)
                            )
                        {
                            p -= 2;
                            continue;
                        }
                    }
                    break;
                }
                !matches!(root, Some("core" | "std" | "alloc"))
            } else {
                false
            };
            let is_exempt_std = !qualified_non_std
                && !local_macros.contains(&mname)
                && !item_macros.contains(&mname)
                && is_standard_non_import_macro(&mname);
            let (cfg_gate, in_cfg_test) = active_item_cfg(&file_scope, &scopes, &pending_cfgs);
            let module = current_module(&scopes);
            let inner = &tokens[i + 3..close];
            if !in_cfg_test && !is_exempt_std {
                if macro_depth >= MAX_ITEM_MACRO_DEPTH {
                    if mname == "cfg_if"
                        || mname == "include"
                        || item_macros.contains(&mname)
                        || qualified_non_std
                        || !in_item_rhs
                    {
                        let arg_idents: Vec<&str> = inner
                            .iter()
                            .filter_map(|t| match &t.kind {
                                TokKind::Ident(s) | TokKind::StrLit(s) => Some(s.as_str()),
                                _ => None,
                            })
                            .collect();
                        let synth_name = format!("{mname}!depth_exceeded_L{line}");
                        let suspected =
                            infer_suspected_owner_from_idents(&synth_name, arg_idents.into_iter());
                        out.push(ObservedBootItem {
                            key: BootItemKey {
                                file: file.to_owned(),
                                module,
                                kind: "macro_item".to_owned(),
                                name: synth_name,
                            },
                            line,
                            cfg_gate,
                            via_macro: true,
                            suspected_owner: suspected,
                        });
                    }
                } else if mname == "cfg_if" && !qualified_non_std {
                    // Scan each `{ ... }` branch inside `cfg_if! { ... }` as module scope.
                    let mut ci = 0usize;
                    while ci < inner.len() {
                        if matches!(inner[ci].kind, TokKind::LBrace)
                            && let Some(br_close) = find_matching_delim(inner, ci)
                        {
                            extract_items_from_tokens(
                                file,
                                &module,
                                &inner[ci + 1..br_close],
                                cfg_gate.clone(),
                                false,
                                true,
                                macro_depth + 1,
                                item_macros,
                                local_macros,
                                out,
                            );
                            ci = br_close + 1;
                            continue;
                        }
                        ci += 1;
                    }
                } else {
                    let before = out.len();
                    extract_items_from_tokens(
                        file,
                        &module,
                        inner,
                        cfg_gate.clone(),
                        false,
                        true,
                        macro_depth + 1,
                        item_macros,
                        local_macros,
                        out,
                    );
                    // Record fail-closed when:
                    // - `item_macros` synthesizes an item from metavar args (even if a decoy item
                    //   also appeared inside `inner`), OR
                    // - `include!` appears anywhere (including on an item/const RHS), OR
                    // - an opaque/external module-level macro produced no scanned literal items.
                    let force_record = item_macros.contains(&mname)
                        || mname == "include"
                        || (out.len() == before && (qualified_non_std || !in_item_rhs));
                    if force_record {
                        let arg_idents: Vec<&str> = inner
                            .iter()
                            .filter_map(|t| match &t.kind {
                                TokKind::Ident(s) | TokKind::StrLit(s) => Some(s.as_str()),
                                _ => None,
                            })
                            .collect();
                        let first_ident = inner.iter().find_map(|t| match &t.kind {
                            TokKind::Ident(s) => Some(s.as_str()),
                            _ => None,
                        });
                        let synth_name = if let Some(first) = first_ident {
                            format!("{mname}!{first}")
                        } else {
                            format!("{mname}!L{line}")
                        };
                        let suspected =
                            infer_suspected_owner_from_idents(&synth_name, arg_idents.into_iter());
                        out.push(ObservedBootItem {
                            key: BootItemKey {
                                file: file.to_owned(),
                                module,
                                kind: "macro_item".to_owned(),
                                name: synth_name,
                            },
                            line,
                            cfg_gate,
                            via_macro: true,
                            suspected_owner: suspected,
                        });
                    }
                }
            }
            let _ = pop_local_cfg(&mut pending_cfgs, scopes.len(), paren_depth, bracket_depth);
            i = close + 1;
            continue;
        }

        // Module-level `fn`, `struct`, `enum`, `union`, `trait`, `const`, `static`, `type`
        if !in_block
            && at_item_depth
            && let Some((kind, name, after_idx)) = detect_module_item(tokens, i)
        {
            let line = tokens[i].line;
            let (cfg_gate, in_cfg_test) = active_item_cfg(&file_scope, &scopes, &pending_cfgs);
            if !in_cfg_test {
                let module = current_module(&scopes);
                let body_idents = scan_item_body_idents(tokens, after_idx);
                let suspected = infer_suspected_owner_from_idents(
                    &name,
                    body_idents.iter().map(String::as_str),
                );
                out.push(ObservedBootItem {
                    key: BootItemKey {
                        file: file.to_owned(),
                        module,
                        kind: kind.to_owned(),
                        name,
                    },
                    line,
                    cfg_gate,
                    via_macro,
                    suspected_owner: suspected,
                });
            }
            if matches!(kind, "fn" | "struct" | "enum" | "union" | "trait") {
                pending_item_body = true;
            }
            if let Some(last) = pending_cfgs.last_mut().filter(|c| {
                c.brace_depth == scopes.len()
                    && c.paren_depth == paren_depth
                    && c.bracket_depth == bracket_depth
            }) {
                last.in_item_header = true;
            }
            i += 1;
            continue;
        }

        if !in_block
            && at_item_depth
            && is_ident(tokens.get(i), "const")
            && is_ident(tokens.get(i + 1), "_")
            && matches!(
                tokens.get(i + 2).map(|t| &t.kind),
                Some(TokKind::Other(':'))
            )
        {
            if anon_const_depth.is_none() {
                anon_const_depth = Some(scopes.len());
            }
            i += 1;
            continue;
        }

        if matches!(tokens[i].kind, TokKind::Semi) {
            pending_item_body = false;
            if !in_block && paren_depth == 0 && bracket_depth == 0 {
                if anon_const_depth == Some(scopes.len()) {
                    anon_const_depth = None;
                    in_item_rhs = false;
                } else if anon_const_depth.is_none() {
                    in_item_rhs = false;
                }
            }
            let _ = pop_local_cfg(&mut pending_cfgs, scopes.len(), paren_depth, bracket_depth);
        } else if matches!(tokens[i].kind, TokKind::Eq)
            && !in_block
            && paren_depth == 0
            && bracket_depth == 0
        {
            in_item_rhs = true;
        } else if matches!(tokens[i].kind, TokKind::Ident(ref s) if s == "impl") {
            if !in_block && at_item_depth {
                pending_item_body = true;
            }
            if let Some(last) = pending_cfgs.last_mut().filter(|c| {
                c.brace_depth == scopes.len()
                    && c.paren_depth == paren_depth
                    && c.bracket_depth == bracket_depth
            }) {
                last.in_item_header = true;
            }
        }

        i += 1;
    }
}

fn collect_item_macro_names(
    tokens: &[Token],
    item_macros: &mut BTreeSet<String>,
    local_macros: &mut BTreeSet<String>,
) {
    let mut i = 0usize;
    let n = tokens.len();
    while i < n {
        if is_ident(tokens.get(i), "macro_rules")
            && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokKind::Bang))
            && let Some(Token {
                kind: TokKind::Ident(mname),
                ..
            }) = tokens.get(i + 2)
            && matches!(
                tokens.get(i + 3).map(|t| &t.kind),
                Some(TokKind::LBrace | TokKind::LParen | TokKind::LBracket)
            )
            && let Some(close) = find_matching_delim(tokens, i + 3)
        {
            local_macros.insert(mname.clone());
            if macro_body_synthesizes_metavar_item(&tokens[i + 4..close]) {
                item_macros.insert(mname.clone());
            }
            i = close + 1;
            continue;
        }
        i += 1;
    }
}

/// Extract every non-`#[cfg(test)]` module-level item across a set of `fos-boot` files.
pub fn extract_fos_boot_items(files: &[SourceFileUnit]) -> Vec<ObservedBootItem> {
    let mut out = Vec::new();
    let mut item_macros = BTreeSet::new();
    let mut local_macros = BTreeSet::new();
    let tokenized: Vec<(&SourceFileUnit, Vec<Token>)> = files
        .iter()
        .map(|file| (file, tokenize_rust(&file.source)))
        .collect();
    for (_, tokens) in &tokenized {
        collect_item_macro_names(tokens, &mut item_macros, &mut local_macros);
    }
    for (file, tokens) in &tokenized {
        extract_items_from_tokens(
            &file.rel_path,
            &file.module_path,
            tokens,
            None,
            false,
            false,
            0,
            &mut item_macros,
            &mut local_macros,
            &mut out,
        );
    }
    out
}

/// Validate `fos-boot` source files against the reviewed `BootItemInventory`.
pub fn check_fos_boot_items(
    files: &[SourceFileUnit],
    inventory: &BootItemInventory,
    target_triples: &[String],
) -> BootItemReport {
    let triples: Vec<String> = if target_triples.is_empty() {
        vec!["all".to_owned()]
    } else {
        target_triples.to_vec()
    };
    let primary_triple = triples.join(",");

    let observed_raw = extract_fos_boot_items(files);
    // Group observed occurrences by canonical key so mutually exclusive `#[cfg(...)]`
    // definitions sharing `(file, module, kind, name)` reconcile cleanly without hiding any arm.
    let mut observed_by_key: BTreeMap<BootItemKey, Vec<ObservedBootItem>> = BTreeMap::new();
    for item in observed_raw {
        observed_by_key
            .entry(item.key.clone())
            .or_default()
            .push(item);
    }

    let mut findings = Vec::new();
    let mut open_findings_by_owner: BTreeMap<String, usize> = BTreeMap::new();
    let mut open_findings_by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut permitted_mechanism_items = 0usize;
    let mut permitted_boot_test_items = 0usize;
    let mut open_misplaced_items = 0usize;
    let mut unclassified_items = 0usize;
    let mut stale_entries = 0usize;
    let mut invalid_entries = 0usize;

    // 1. Validate structural invariants of every table entry & detect stale rows.
    for (key, entry) in &inventory.entries {
        if entry.class.is_misplaced() {
            if entry.status != BootItemStatus::Open {
                invalid_entries += 1;
                findings.push(BootItemFinding {
                    kind: BootItemFindingKind::InvalidInventoryEntry,
                    target_triple: primary_triple.clone(),
                    file: key.file.clone(),
                    module: key.module.clone(),
                    item_kind: key.kind.clone(),
                    name: key.name.clone(),
                    line: entry.toml_line as u64,
                    class: Some(entry.class),
                    owner: entry.owner.clone(),
                    removal_bead: entry.removal_bead.clone(),
                    cfg_gate: None,
                    via_macro: false,
                    detail: format!(
                        "misplaced class `{}` cannot have status `{}`; must be `open` with removal_bead",
                        entry.class.as_str(),
                        entry.status.as_str()
                    ),
                });
            }
            if entry
                .removal_bead
                .as_deref()
                .is_none_or(|b| !b.starts_with("fos-"))
            {
                invalid_entries += 1;
                findings.push(BootItemFinding {
                    kind: BootItemFindingKind::InvalidInventoryEntry,
                    target_triple: primary_triple.clone(),
                    file: key.file.clone(),
                    module: key.module.clone(),
                    item_kind: key.kind.clone(),
                    name: key.name.clone(),
                    line: entry.toml_line as u64,
                    class: Some(entry.class),
                    owner: entry.owner.clone(),
                    removal_bead: entry.removal_bead.clone(),
                    cfg_gate: None,
                    via_macro: false,
                    detail: "misplaced item must name a concrete `removal_bead` (fos-...)"
                        .to_owned(),
                });
            }
            if entry.owner == "fos-boot" {
                invalid_entries += 1;
                findings.push(BootItemFinding {
                    kind: BootItemFindingKind::InvalidInventoryEntry,
                    target_triple: primary_triple.clone(),
                    file: key.file.clone(),
                    module: key.module.clone(),
                    item_kind: key.kind.clone(),
                    name: key.name.clone(),
                    line: entry.toml_line as u64,
                    class: Some(entry.class),
                    owner: entry.owner.clone(),
                    removal_bead: entry.removal_bead.clone(),
                    cfg_gate: None,
                    via_macro: false,
                    detail: "misplaced item must name its rightful external owner, not `fos-boot`"
                        .to_owned(),
                });
            }
        } else if entry.status == BootItemStatus::Open
            && entry
                .removal_bead
                .as_deref()
                .is_none_or(|b| !b.starts_with("fos-"))
        {
            invalid_entries += 1;
            findings.push(BootItemFinding {
                kind: BootItemFindingKind::InvalidInventoryEntry,
                target_triple: primary_triple.clone(),
                file: key.file.clone(),
                module: key.module.clone(),
                item_kind: key.kind.clone(),
                name: key.name.clone(),
                line: entry.toml_line as u64,
                class: Some(entry.class),
                owner: entry.owner.clone(),
                removal_bead: entry.removal_bead.clone(),
                cfg_gate: None,
                via_macro: false,
                detail: "open inventory entry must name a concrete `removal_bead`".to_owned(),
            });
        }

        if !observed_by_key.contains_key(key) {
            stale_entries += 1;
            findings.push(BootItemFinding {
                kind: BootItemFindingKind::StaleInventoryEntry,
                target_triple: primary_triple.clone(),
                file: key.file.clone(),
                module: key.module.clone(),
                item_kind: key.kind.clone(),
                name: key.name.clone(),
                line: entry.toml_line as u64,
                class: Some(entry.class),
                owner: entry.owner.clone(),
                removal_bead: entry.removal_bead.clone(),
                cfg_gate: None,
                via_macro: false,
                detail: "listed fos-boot item was removed or renamed without updating registries/fos_boot_item_inventory.toml".to_owned(),
            });
        }
    }

    // 2. Check every observed item in `fos-boot` against the reviewed table.
    for (key, occurrences) in &observed_by_key {
        let first = &occurrences[0];
        let any_via_macro = occurrences.iter().any(|o| o.via_macro);
        let merged_cfg = {
            let cfgs: BTreeSet<&str> = occurrences
                .iter()
                .filter_map(|o| o.cfg_gate.as_deref())
                .collect();
            if cfgs.is_empty() {
                None
            } else {
                Some(cfgs.into_iter().collect::<Vec<_>>().join(" | "))
            }
        };

        let Some(entry) = inventory.entries.get(key) else {
            unclassified_items += 1;
            let suspected = occurrences
                .iter()
                .find_map(|o| o.suspected_owner.clone())
                .unwrap_or_else(|| "unclassified".to_owned());
            findings.push(BootItemFinding {
                kind: BootItemFindingKind::UnclassifiedItem,
                target_triple: primary_triple.clone(),
                file: key.file.clone(),
                module: key.module.clone(),
                item_kind: key.kind.clone(),
                name: key.name.clone(),
                line: first.line,
                class: None,
                owner: suspected,
                removal_bead: None,
                cfg_gate: merged_cfg,
                via_macro: any_via_macro,
                detail: "unclassified item in fos-boot; must be moved to its owning crate or classified in registries/fos_boot_item_inventory.toml".to_owned(),
            });
            continue;
        };

        if entry.class.is_misplaced() || entry.status == BootItemStatus::Open {
            open_misplaced_items += 1;
            *open_findings_by_owner
                .entry(entry.owner.clone())
                .or_insert(0) += 1;
            *open_findings_by_class
                .entry(entry.class.as_str().to_owned())
                .or_insert(0) += 1;
            findings.push(BootItemFinding {
                kind: BootItemFindingKind::MisplacedOpenItem,
                target_triple: primary_triple.clone(),
                file: key.file.clone(),
                module: key.module.clone(),
                item_kind: key.kind.clone(),
                name: key.name.clone(),
                line: first.line,
                class: Some(entry.class),
                owner: entry.owner.clone(),
                removal_bead: entry.removal_bead.clone(),
                cfg_gate: merged_cfg,
                via_macro: any_via_macro,
                detail: format!(
                    "open misplaced {} item owned by {} (tracked for removal by {})",
                    entry.class.as_str(),
                    entry.owner,
                    entry.removal_bead.as_deref().unwrap_or("unspecified")
                ),
            });
        } else {
            match entry.class {
                BootItemClass::KernelMechanism => permitted_mechanism_items += 1,
                BootItemClass::BootOnlyTest => permitted_boot_test_items += 1,
                _ => {}
            }
        }
    }

    // Put blocking violations ahead of tracked open findings so `first_divergence`
    // immediately points at any unclassified/stale/invalid defect first.
    findings.sort_by(|a, b| {
        b.kind
            .is_blocking()
            .cmp(&a.kind.is_blocking())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.name.cmp(&b.name))
    });

    BootItemReport {
        target_triples: triples,
        files_scanned: files.len(),
        items_observed: observed_by_key.len(),
        inventory_entries: inventory.entries.len(),
        permitted_mechanism_items,
        permitted_boot_test_items,
        open_misplaced_items,
        unclassified_items,
        stale_entries,
        invalid_entries,
        open_findings_by_owner,
        open_findings_by_class,
        findings,
    }
}

/// Collect unique `fos-boot` source files from loaded `TargetPlacementUnit`s and evaluate
/// them against `inventory`. Returns `None` if no `fos-boot` targets are present.
pub fn check_placement_units_boot_items(
    units: &[TargetPlacementUnit],
    inventory: &BootItemInventory,
) -> Option<BootItemReport> {
    let mut files_by_rel: BTreeMap<String, SourceFileUnit> = BTreeMap::new();
    let mut triples: BTreeSet<String> = BTreeSet::new();
    for unit in units {
        if unit.package != "fos-boot" {
            continue;
        }
        triples.insert(unit.target_triple.clone());
        for f in &unit.files {
            files_by_rel
                .entry(f.rel_path.clone())
                .or_insert_with(|| f.clone());
        }
    }
    if files_by_rel.is_empty() {
        return None;
    }
    let files: Vec<SourceFileUnit> = files_by_rel.into_values().collect();
    let triple_vec: Vec<String> = triples.into_iter().collect();
    Some(check_fos_boot_items(&files, inventory, &triple_vec))
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    fn observed_names(src: &str) -> BTreeSet<String> {
        let files = vec![SourceFileUnit {
            rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
            module_path: "crate::boot".to_owned(),
            source: src.to_owned(),
        }];
        extract_fos_boot_items(&files)
            .into_iter()
            .map(|item| item.key.name)
            .collect()
    }

    #[test]
    fn wrapped_nested_anon_const_qualified_macro_rhs_include_and_non_ascii_mod_are_observed() {
        let names = observed_names(
            r#"
pub mod α { pub fn plain_ascii_http_server() {} }
const _: () = ({ pub extern "C" fn smuggled_paren() {} });
const _: () = { { pub extern "C" fn smuggled_nested() {} } };
const _: [(); 1] = [{ pub fn smuggled_array() {} }];
const _: () = if true {} else { pub fn smuggled_else() {} };
const _: () = include!("hidden.rs");
helper_crate::vec!(fn smuggled_qual_macro() {});
"#,
        );
        for want in [
            "plain_ascii_http_server",
            "smuggled_paren",
            "smuggled_nested",
            "smuggled_array",
            "smuggled_else",
            "smuggled_qual_macro",
        ] {
            assert!(
                names.contains(want),
                "expected {want} in observed items: {names:?}"
            );
        }
        assert!(
            names.iter().any(|n| n.starts_with("include!")),
            "expected include! macro_item in observed items: {names:?}"
        );
    }
}
