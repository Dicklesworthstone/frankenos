//! `.nerve`-driven CLI completion, injection-safe shell argument quoting, and
//! history secret redaction (`RUN.01 G3`, `fos-jqm8`, `plan §26.4`).
#![forbid(unsafe_code)]

use crate::job_region::ReversibilityClass;
use crate::parser::parse_script;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NerveMethodSpec {
    pub interface: String,
    pub service: String,
    pub method: String,
    pub params: Vec<String>,
    pub reversibility: ReversibilityClass,
    pub supports_dry_run: bool,
    pub doc: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionCandidate {
    pub display: String,
    pub insert_text: String,
    pub description: String,
    pub reversibility: Option<ReversibilityClass>,
}

/// Kind of a command-specific option in [`FOS_COMMANDS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FosOptKind {
    Flag,
    Value,
}

/// One option accepted by a `fos` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FosOptSpec {
    pub name: &'static str,
    pub kind: FosOptKind,
    pub repeatable: bool,
    /// Nonzero values group alias or mutually exclusive options (`-r`/`--recursive`,
    /// `--max`/`--max-events`, `--confirm`/`--withhold`) so `validate_fos_command`
    /// refuses any two from the same group in one place.
    pub exclusive_group: u8,
}

/// Allowed positional argument count for a `fos` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosBounds {
    pub min: usize,
    pub max: Option<usize>,
}

/// How a `fos` command handles `--dry-run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunSupport {
    /// No preview exists; `--dry-run` is refused with exit 2 before sending anything.
    None,
    /// Plane dispatcher previews the effect (`dry_run: true`, `effect`, `needs_approval`).
    EffectPreview,
    /// Plane method previews itself (`atlas.rebuild`, `workspace.edit`) and returns `dry_run: true`.
    SelfPreview,
}

/// Single shared specification of every `fos` command used by BOTH `complete_line`
/// and the central option/argument validator in `exec.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FosCommandSpec {
    pub sub: &'static str,
    pub action: Option<&'static str>,
    pub options: &'static [FosOptSpec],
    pub pos: PosBounds,
    pub supports_json: bool,
    pub supports_approval: bool,
    pub dry_run: DryRunSupport,
    pub uses_plane: bool,
    /// When `Some(cmd_label)`, an extra non-`--` positional is refused via `secret_as_word`
    /// without echoing the token.
    pub secret_positional_guard: Option<&'static str>,
    /// 0-indexed positional slot holding raw text that may start with a single `-`.
    pub raw_content_pos: Option<usize>,
    /// Bitmask of 0-indexed positional slots where a negative integer (e.g. `-1`) is
    /// accepted as a positional value without requiring `--`.
    pub numeric_pos_mask: u8,
    /// When true (`fos zone exec`), option scanning stops at `--` or at positional index 1 (`<cmd>`).
    pub pass_through_after_dashdash: bool,
    pub usage: &'static str,
}

impl FosCommandSpec {
    pub fn display_name(&self) -> String {
        match self.action {
            Some(act) => format!("fos {} {act}", self.sub),
            None => format!("fos {}", self.sub),
        }
    }

    pub const fn supports_dry_run(&self) -> bool {
        !matches!(self.dry_run, DryRunSupport::None)
    }
}

/// Result of resolving leading `fos` words against [`FOS_COMMANDS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FosLookup {
    Found {
        spec: &'static FosCommandSpec,
        /// Number of leading tokens consumed (`1` for `fos <sub>`, `2` for `fos <sub> <action>`).
        consumed: usize,
    },
    MissingAction {
        sub: &'static str,
        usage: &'static str,
    },
    UnknownAction {
        sub: &'static str,
        usage: &'static str,
    },
    UnknownSubcommand,
}

const fn flag(name: &'static str) -> FosOptSpec {
    FosOptSpec {
        name,
        kind: FosOptKind::Flag,
        repeatable: false,
        exclusive_group: 0,
    }
}

const fn flag_group(name: &'static str, exclusive_group: u8) -> FosOptSpec {
    FosOptSpec {
        name,
        kind: FosOptKind::Flag,
        repeatable: false,
        exclusive_group,
    }
}

const fn val(name: &'static str) -> FosOptSpec {
    FosOptSpec {
        name,
        kind: FosOptKind::Value,
        repeatable: false,
        exclusive_group: 0,
    }
}

const fn val_group(name: &'static str, exclusive_group: u8) -> FosOptSpec {
    FosOptSpec {
        name,
        kind: FosOptKind::Value,
        repeatable: false,
        exclusive_group,
    }
}

const fn rep_val(name: &'static str) -> FosOptSpec {
    FosOptSpec {
        name,
        kind: FosOptKind::Value,
        repeatable: true,
        exclusive_group: 0,
    }
}

const fn pos_exact(n: usize) -> PosBounds {
    PosBounds {
        min: n,
        max: Some(n),
    }
}

const fn pos_range(min: usize, max: usize) -> PosBounds {
    PosBounds {
        min,
        max: Some(max),
    }
}

const fn pos_at_least(min: usize) -> PosBounds {
    PosBounds { min, max: None }
}

macro_rules! opt_some {
    () => {
        None
    };
    ($v:expr) => {
        Some($v)
    };
}

macro_rules! opt_bool_default {
    () => {
        false
    };
    ($v:expr) => {
        $v
    };
}

macro_rules! opt_u8_zero {
    () => {
        0u8
    };
    ($v:expr) => {
        $v
    };
}

macro_rules! fos_cmd {
    (
        $sub:literal, $act:expr,
        opts: $opts:expr,
        pos: $pos:expr,
        json: $json:expr,
        approval: $appr:expr,
        dry_run: $dr:expr,
        plane: $plane:expr,
        usage: $usage:literal
        $(, secret_guard: $sg:literal)?
        $(, raw_content_pos: $rcp:expr)?
        $(, numeric_pos: $npm:expr)?
        $(, pass_through: $pt:expr)?
    ) => {
        FosCommandSpec {
            sub: $sub,
            action: $act,
            options: $opts,
            pos: $pos,
            supports_json: $json,
            supports_approval: $appr,
            dry_run: $dr,
            uses_plane: $plane,
            secret_positional_guard: opt_some!($($sg)?),
            raw_content_pos: opt_some!($($rcp)?),
            numeric_pos_mask: opt_u8_zero!($($npm)?),
            pass_through_after_dashdash: opt_bool_default!($($pt)?),
            usage: $usage,
        }
    };
}

/// Complete, authoritative table of every `fos` command, its options, positional bounds,
/// `--json`, `--require-approval`, `--dry-run`, and `--deadline` support.
///
/// Both shell completion (`complete_line`) and command execution (`validate_fos_command` in
/// `exec.rs`) read this single table so no command can drift or silently ignore options.
pub const FOS_COMMANDS: &[FosCommandSpec] = &[
    // Core status & local ext4 / ffsd
    fos_cmd!(
        "situation", None,
        opts: &[val("--clearance")],
        pos: pos_exact(0),
        json: true, approval: true, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos situation [--clearance <public|internal|secret>] [--require-approval <op_id>] [--json]"
    ),
    fos_cmd!(
        "fsck", None,
        opts: &[],
        pos: pos_exact(0),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos fsck"
    ),
    fos_cmd!(
        "sync", None,
        opts: &[],
        pos: pos_exact(0),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos sync"
    ),
    // ffsd filesystem watches
    fos_cmd!(
        "watch", Some("register"),
        opts: &[flag_group("--recursive", 1), flag_group("-r", 1), val("--capacity")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos watch register <path> [--recursive] [--capacity <N>] [--json]"
    ),
    fos_cmd!(
        "watch", Some("poll"),
        opts: &[val_group("--max", 1), val_group("--max-events", 1)],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos watch poll <watch_id> [--max <N>] [--json]",
        numeric_pos: 1 << 0
    ),
    fos_cmd!(
        "watch", Some("close"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos watch close <watch_id> [--json]",
        numeric_pos: 1 << 0
    ),
    // ffsd subtree path leases
    fos_cmd!(
        "fs-lease", Some("acquire"),
        opts: &[val("--reason")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos fs-lease acquire <path> [--reason <text>] [--json]"
    ),
    fos_cmd!(
        "fs-lease", Some("release"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos fs-lease release <lease_id> [--json]",
        numeric_pos: 1 << 0
    ),
    fos_cmd!(
        "fs-lease", Some("list"),
        opts: &[],
        pos: pos_range(0, 1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos fs-lease list [path] [--json]"
    ),
    // Confined zones
    fos_cmd!(
        "zone", Some("create"),
        opts: &[val("--image"), flag("--ro"), flag("--overwrite")],
        pos: pos_exact(1),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos zone create <name> [--image <ref>] [--ro] [--overwrite]"
    ),
    fos_cmd!(
        "zone", Some("list"),
        opts: &[],
        pos: pos_exact(0),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos zone list"
    ),
    fos_cmd!(
        "zone", Some("status"),
        opts: &[],
        pos: pos_exact(1),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos zone status <name>"
    ),
    fos_cmd!(
        "zone", Some("install-elf"),
        opts: &[],
        pos: pos_exact(3),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos zone install-elf <name> <zone_dst_path> <host_src_path>"
    ),
    fos_cmd!(
        "zone", Some("exec"),
        opts: &[flag("--builtin")],
        pos: pos_at_least(2),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos zone exec <name> [--builtin] [--] <cmd> [args...]",
        pass_through: true
    ),
    fos_cmd!(
        "zone", Some("destroy"),
        opts: &[],
        pos: pos_exact(1),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos zone destroy <name>"
    ),
    // MCP bridge (CLI raw stdio entry point)
    fos_cmd!(
        "mcp", Some("serve"),
        opts: &[val("--profile"), val("--actor"), val("--hosted-plane"), val("--nerve-sock")],
        pos: pos_exact(0),
        json: false, approval: false, dry_run: DryRunSupport::None, plane: false,
        usage: "usage: fos mcp serve --profile <dir> [--actor <name>] [--hosted-plane <path>] [--nerve-sock <path>]"
    ),
    // Supervised services
    fos_cmd!(
        "service", Some("list"),
        opts: &[],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos service list [--json]"
    ),
    fos_cmd!(
        "service", Some("status"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos service status <name> [--json]"
    ),
    fos_cmd!(
        "service", Some("token"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos service token <name> [--require-approval <op_id>] [--json]"
    ),
    fos_cmd!(
        "service", Some("start"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos service start <name> [--json]"
    ),
    fos_cmd!(
        "service", Some("stop"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos service stop <name> [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "service", Some("fault"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos service fault <name> [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "service", Some("restart"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos service restart <name> [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "service", Some("ping"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos service ping <name> [--json]"
    ),
    fos_cmd!(
        "service", Some("check-auth"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos service check-auth <name> [--json]",
        secret_guard: "fos service check-auth <name>"
    ),
    // OCI images
    fos_cmd!(
        "image", Some("list"),
        opts: &[val("--domain")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos image list [--domain <d>] [--json]"
    ),
    fos_cmd!(
        "image", Some("import"),
        opts: &[val("--domain")],
        pos: pos_at_least(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos image import <name> <layer[@sha256]>... [--domain <d>] [--json]"
    ),
    // Operation reconciliation
    fos_cmd!(
        "op", Some("status"),
        opts: &[],
        pos: pos_exact(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos op status <principal> <op_id> [--json]"
    ),
    // Atlas query & rebuild
    fos_cmd!(
        "atlas", Some("query"),
        opts: &[val("--kind"), val("--agent"), val("--path")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos atlas [query] [--kind <k>] [--agent <a>] [--path <p>] [--json]"
    ),
    fos_cmd!(
        "atlas", Some("rebuild"),
        opts: &[val("--through")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::SelfPreview, plane: true,
        usage: "usage: fos atlas rebuild [--through <record>] [--dry-run] [--json]"
    ),
    // Workspace budgets, leases, edits, forks, swarm
    fos_cmd!(
        "budget", Some("carve"),
        opts: &[val("--cleanup"), val("--final")],
        pos: pos_exact(2),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos budget carve <agent> <amount> [--cleanup <n>] [--final <n>] [--require-approval <op_id>] [--dry-run] [--json]",
        numeric_pos: 1 << 1
    ),
    fos_cmd!(
        "lease", Some("list"),
        opts: &[],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos lease list [--json]"
    ),
    fos_cmd!(
        "lease", Some("acquire"),
        opts: &[val("--reason")],
        pos: pos_exact(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos lease acquire <agent> <path> [--reason <r>] [--json]"
    ),
    fos_cmd!(
        "lease", Some("release"),
        opts: &[],
        pos: pos_exact(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos lease release <agent> <path> [--json]"
    ),
    fos_cmd!(
        "edit-status", None,
        opts: &[val("--idem")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos edit-status <agent> --idem <key> [--json]"
    ),
    fos_cmd!(
        "edit", None,
        opts: &[val("--cost"), val("--idem")],
        pos: pos_exact(3),
        json: true, approval: false, dry_run: DryRunSupport::SelfPreview, plane: true,
        usage: "usage: fos edit <agent> <path> <content> [--cost <n>] [--idem <key>] [--dry-run] [--json]",
        raw_content_pos: 2
    ),
    fos_cmd!(
        "undo", None,
        opts: &[val("--actor"), val("--agent"), val("--to-seq"), flag("--force")],
        pos: pos_exact(0),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos undo [--actor <name>] [--agent <name>] [--to-seq <n>] [--force] [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "swarm", Some("start"),
        opts: &[val("--run-id"), val("--actor"), val("--agents"), val("--per-agent"), flag("--undo")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos swarm start --run-id <tag> [--agents <2..=12>] [--per-agent <n>] [--actor <name>] [--undo] [--json]"
    ),
    fos_cmd!(
        "swarm", Some("status"),
        opts: &[val("--run-id"), val("--actor")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos swarm status --run-id <tag> [--actor <name>] [--json]"
    ),
    fos_cmd!(
        "fork", None,
        opts: &[val("--actor")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos fork <branch> [--actor <name>] [--json]"
    ),
    fos_cmd!(
        "fork-edit", None,
        opts: &[val("--cost")],
        pos: pos_exact(4),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos fork-edit <branch> <agent> <path> <content> [--cost <n>] [--json]",
        raw_content_pos: 3
    ),
    fos_cmd!(
        "compare", None,
        opts: &[],
        pos: pos_at_least(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos compare [branch...] [--json]"
    ),
    fos_cmd!(
        "promote", None,
        opts: &[val("--actor"), flag("--force")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos promote <branch> [--actor <name>] [--force] [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "discard", None,
        opts: &[val("--actor")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos discard <branch> [--actor <name>] [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    // Plane diagnostics & confinement
    fos_cmd!(
        "doctor", None,
        opts: &[flag("--full")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos doctor [--full] [--json]"
    ),
    fos_cmd!(
        "confinement", None,
        opts: &[],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos confinement [--json]"
    ),
    // Warden approvals & sessions
    fos_cmd!(
        "approval", Some("challenge"),
        opts: &[val("--actor"), val("--ttl")],
        pos: pos_exact(5),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos approval challenge <op_id> <method> <args> <compensation> <nonce> [--actor <proposer>] [--ttl <ms>] [--json]"
    ),
    fos_cmd!(
        "approval", Some("vote"),
        opts: &[val("--reviewer")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos approval vote <op_id> --reviewer <name> [--json]"
    ),
    fos_cmd!(
        "approval", Some("list"),
        opts: &[flag("--full")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos approval list [--full] [--json]"
    ),
    fos_cmd!(
        "approval", Some("status"),
        opts: &[flag("--full")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos approval status <op_id> [--full] [--json]"
    ),
    fos_cmd!(
        "session", Some("end"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos session end <name> [--json]"
    ),
    // Secrets & credential custody
    fos_cmd!(
        "secret", Some("unlock"),
        opts: &[val("--actor")],
        pos: pos_exact(0),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos secret unlock [--actor <op>] [--require-approval <op_id>] [--dry-run] [--json]",
        secret_guard: "fos secret unlock"
    ),
    fos_cmd!(
        "secret", Some("add"),
        opts: &[val("--actor")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos secret add <secret_id> [--actor <op>] [--require-approval <op_id>] [--dry-run] [--json]",
        secret_guard: "fos secret add <secret_id>"
    ),
    fos_cmd!(
        "secret", Some("list"),
        opts: &[val("--actor")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos secret list [--actor <op>] [--json]"
    ),
    fos_cmd!(
        "secret", Some("issue-ref"),
        opts: &[val("--uses"), val("--actor")],
        pos: pos_exact(4),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos secret issue-ref <ref_id> <client_id> <secret_id> <destination> [--uses <n>] [--actor <op>] [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "secret", Some("sign"),
        opts: &[],
        pos: pos_exact(4),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos secret sign <ref_id> <client_id> <destination> <payload_digest> [--json]"
    ),
    fos_cmd!(
        "secret", Some("rotate"),
        opts: &[val("--expected-version"), val("--actor")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos secret rotate <secret_id> [--expected-version <n>] [--actor <op>] [--require-approval <op_id>] [--dry-run] [--json]",
        secret_guard: "fos secret rotate <secret_id>"
    ),
    fos_cmd!(
        "secret", Some("revoke"),
        opts: &[val("--actor")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos secret revoke <secret_id> [--actor <op>] [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "secret", Some("export-raw"),
        opts: &[val("--actor")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos secret export-raw <secret_id> [--actor <client>] [--json]"
    ),
    // Transactional configuration
    fos_cmd!(
        "config", Some("get"),
        opts: &[],
        pos: pos_range(0, 1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos config get [key] [--json]"
    ),
    fos_cmd!(
        "config", Some("set"),
        opts: &[val("--expected-head"), val("--actor")],
        pos: pos_at_least(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos config set <key=val>... | <key> <val> --expected-head <head> [--actor <p>] [--require-approval <op>] [--dry-run] [--json]",
        numeric_pos: 1 << 1
    ),
    fos_cmd!(
        "config", Some("rollback"),
        opts: &[val("--actor")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos config rollback <revision> [--actor <p>] [--require-approval <op>] [--dry-run] [--json]",
        numeric_pos: 1 << 0
    ),
    fos_cmd!(
        "config", Some("trial-start"),
        opts: &[val("--expected-head"), val("--window-ms"), val("--actor")],
        pos: pos_exact(3),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos config trial-start <trial_id> <key> <val> --expected-head <head> [--window-ms <ms>] [--actor <p>] [--require-approval <op>] [--dry-run] [--json]",
        numeric_pos: 1 << 2
    ),
    fos_cmd!(
        "config", Some("trial-eval"),
        opts: &[flag_group("--confirm", 1), flag_group("--withhold", 1), val("--actor")],
        pos: pos_exact(0),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos config trial-eval [--confirm|--withhold] [--actor <p>] [--require-approval <op>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "config", Some("views"),
        opts: &[val("--zone")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos config views [--zone <name>] [--json]"
    ),
    fos_cmd!(
        "config", Some("import-view"),
        opts: &[],
        pos: pos_exact(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos config import-view <view_name> <contents> [--json]",
        raw_content_pos: 1
    ),
    // Audit log & certificates
    fos_cmd!(
        "audit", Some("record"),
        opts: &[val("--from"), val("--sink")],
        pos: pos_exact(4),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos audit record <principal> <kind> <handle> <subtree> [--from <parent>] [--sink <url>] [--json]"
    ),
    fos_cmd!(
        "audit", Some("checkpoint"),
        opts: &[flag("--full")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos audit checkpoint [--full] [--json]"
    ),
    fos_cmd!(
        "audit", Some("use-cert"),
        opts: &[rep_val("--allow-sink"), flag("--full")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos audit use-cert <root_principal> [--allow-sink <url>]... [--full] [--json]"
    ),
    fos_cmd!(
        "audit", Some("non-use-cert"),
        opts: &[flag("--full")],
        pos: pos_exact(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos audit non-use-cert <root_principal> <protected_subtree> [--full] [--json]"
    ),
    // Crash capture & vault
    fos_cmd!(
        "crash", Some("list"),
        opts: &[],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos crash list [--json]"
    ),
    fos_cmd!(
        "crash", Some("view"),
        opts: &[val("--clearance")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos crash view <crash_id> [--clearance <public|operator|private_secret>] [--require-approval <op_id>] [--json]"
    ),
    fos_cmd!(
        "crash", Some("show"),
        opts: &[val("--clearance")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos crash show <crash_id> [--clearance <public|operator|private_secret>] [--require-approval <op_id>] [--json]"
    ),
    fos_cmd!(
        "crash", Some("seal-core"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos crash seal-core <crash_id> [--require-approval <op_id>] [--dry-run] [--json]",
        secret_guard: "fos crash seal-core <crash_id>"
    ),
    fos_cmd!(
        "crash", Some("harvest"),
        opts: &[val("--slot"), flag("--replay")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos crash harvest [--slot <slot>] [--replay] [--json]"
    ),
    fos_cmd!(
        "crash", Some("unlock-vault"),
        opts: &[],
        pos: pos_exact(0),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos crash unlock-vault [--require-approval <op_id>] [--dry-run] [--json]",
        secret_guard: "fos crash unlock-vault"
    ),
    fos_cmd!(
        "crash", Some("lock-vault"),
        opts: &[],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos crash lock-vault [--dry-run] [--json]"
    ),
    fos_cmd!(
        "crash", Some("open-harvest"),
        opts: &[val("--clearance"), flag("--key")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos crash open-harvest <crash_id> [--clearance <public|operator|private_secret>] [--key] [--require-approval <op_id>] [--json]",
        secret_guard: "fos crash open-harvest <crash_id> --key"
    ),
    // Scoped graph
    fos_cmd!(
        "graph", Some("add-node"),
        opts: &[],
        pos: pos_range(2, 3),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos graph add-node <id> <scope> [label] [--json]",
        numeric_pos: 1 << 2
    ),
    fos_cmd!(
        "graph", Some("add-edge"),
        opts: &[],
        pos: pos_exact(4),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos graph add-edge <from> <to> <kind> <scope> [--json]"
    ),
    fos_cmd!(
        "graph", Some("query"),
        opts: &[rep_val("--scope")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos graph query <root> --scope <s1> [--scope <s2>...] [--json]"
    ),
    // Identity & agent binding
    fos_cmd!(
        "identity", Some("enroll"),
        opts: &[val("--host"), val("--challenge")],
        pos: pos_exact(4),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos identity enroll <enroll_id> <login_id:fp> <approval_id:fp> <recovery_id:fp> [--host <h>] [--challenge <c>] [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "identity", Some("password-login"),
        opts: &[],
        pos: pos_range(0, 1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos identity password-login [user] [--json]",
        secret_guard: "fos identity password-login <user>"
    ),
    fos_cmd!(
        "identity", Some("may-approve"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos identity may-approve <key_id> [--json]"
    ),
    fos_cmd!(
        "identity", Some("delegate"),
        opts: &[],
        pos: pos_exact(4),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos identity delegate <delegator_key> <new_key> <agent_principal> <pubkey_fp> [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "identity", Some("revoke"),
        opts: &[val("--actor")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos identity revoke <key_id> [--actor <p>] [--require-approval <op_id>] [--dry-run] [--json]"
    ),
    fos_cmd!(
        "identity", Some("auth"),
        opts: &[val("--transport"), val("--epoch")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos identity auth <key_id> [--transport <remote|local-console>] [--epoch <n>] [--json]"
    ),
    fos_cmd!(
        "identity", Some("bind-agent"),
        opts: &[val("--broker-model"), val("--local-sha256")],
        pos: pos_exact(3),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos identity bind-agent <delegated_key> <manifest_digest> <declared_model> [--broker-model <m>] [--local-sha256 <h>] [--json]"
    ),
    // Anchors & checkpoint export
    fos_cmd!(
        "anchor", Some("as-of"),
        opts: &[val("--table")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos anchor as-of <cut_seq> [--table <t>] [--json]",
        numeric_pos: 1 << 0
    ),
    fos_cmd!(
        "anchor", Some("capture"),
        opts: &[val("--table")],
        pos: pos_range(1, 2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos anchor capture <anchor_id> [cut_seq] [--table <t>] [--json]",
        numeric_pos: 1 << 1
    ),
    fos_cmd!(
        "anchor", Some("verify"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos anchor verify <anchor_id> [--json]"
    ),
    fos_cmd!(
        "anchor", Some("export-verify"),
        opts: &[val("--granted")],
        pos: pos_range(0, 1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos anchor export-verify [prefix_seq] [--granted <n>] [--json]",
        numeric_pos: 1 << 0
    ),
    // External exposure ledger
    fos_cmd!(
        "exposure", Some("status"),
        opts: &[],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos exposure status [--json]"
    ),
    fos_cmd!(
        "exposure", Some("grant"),
        opts: &[val("--actor")],
        pos: pos_exact(1),
        json: true, approval: true, dry_run: DryRunSupport::EffectPreview, plane: true,
        usage: "usage: fos exposure grant <amount> [--actor <p>] [--require-approval <op_id>] [--dry-run] [--json]",
        numeric_pos: 1 << 0
    ),
    fos_cmd!(
        "exposure", Some("reserve"),
        opts: &[],
        pos: pos_exact(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos exposure reserve <res_id> <max_exposure> [--json]",
        numeric_pos: 1 << 1
    ),
    fos_cmd!(
        "exposure", Some("cancel"),
        opts: &[],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos exposure cancel <res_id> [--json]"
    ),
    fos_cmd!(
        "exposure", Some("reconcile"),
        opts: &[val("--actual")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos exposure reconcile <res_id> [--actual <n>] [--json]"
    ),
    // Clearance capsule
    fos_cmd!(
        "capsule", None,
        opts: &[val("--clearance"), val("--expected-seq")],
        pos: pos_exact(0),
        json: true, approval: true, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos capsule [--clearance <public|operator|private_secret>] [--expected-seq <n>] [--require-approval <op_id>] [--json]"
    ),
    // Agent mail
    fos_cmd!(
        "mail", Some("send"),
        opts: &[val("--body"), val("--idem"), val("--actor")],
        pos: pos_exact(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos mail send <recipient> <subject> [--body <text>] [--idem <key>] [--actor <name>] [--json]"
    ),
    fos_cmd!(
        "mail", Some("inbox"),
        opts: &[val("--after"), val("--limit"), flag("--no-bodies"), val("--actor")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos mail inbox [--after <n>] [--limit <n>] [--no-bodies] [--actor <name>] [--json]"
    ),
    fos_cmd!(
        "mail", Some("events"),
        opts: &[val("--after"), val("--limit"), val("--actor")],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos mail events [--after <n>] [--limit <n>] [--actor <name>] [--json]"
    ),
    fos_cmd!(
        "mail", Some("reply"),
        opts: &[val("--subject"), val("--body"), val("--idem"), val("--actor")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos mail reply <message_id> [--subject <text>] [--body <text>] [--idem <key>] [--actor <name>] [--json]"
    ),
    fos_cmd!(
        "mail", Some("ack"),
        opts: &[val("--idem"), val("--actor")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos mail ack <message_id> [--idem <key>] [--actor <name>] [--json]"
    ),
    fos_cmd!(
        "mail", Some("mark-read"),
        opts: &[val("--idem"), val("--actor")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos mail mark-read <message_id> [--idem <key>] [--actor <name>] [--json]"
    ),
];

/// Summary usage line for a multi-action `fos` parent subcommand.
pub fn fos_parent_usage(sub: &str) -> &'static str {
    match sub {
        "watch" => {
            "usage: fos watch <register <path> [--recursive] [--capacity <N>] | poll <watch_id> [--max <N>] | close <watch_id>> [--json]"
        }
        "fs-lease" => {
            "usage: fos fs-lease <acquire <path> [--reason <text>] | release <lease_id> | list [path]> [--json]"
        }
        "zone" => "usage: fos zone <create|list|status|install-elf|exec|destroy> [args...]",
        "mcp" => "usage: fos mcp serve --profile <dir>",
        "service" => {
            "usage: fos service <list|status|token|start|stop|fault|restart|ping|check-auth> [args...] [--json]"
        }
        "image" => {
            "usage: fos image <import <name> <layer[@sha256]>...|list> [--domain <d>] [--json]"
        }
        "op" => "usage: fos op status <principal> <op_id> [--json]",
        "atlas" => "usage: fos atlas <query|rebuild> [args...] [--json]",
        "budget" => {
            "usage: fos budget carve <agent> <amount> [--cleanup <n>] [--final <n>] [--require-approval <op_id>] [--dry-run] [--json]"
        }
        "lease" => {
            "usage: fos lease <acquire <agent> <path> [--reason <r>]|release <agent> <path>|list> [--json]"
        }
        "swarm" => "usage: fos swarm <start|status> --run-id <tag> [args...] [--json]",
        "approval" => "usage: fos approval <challenge|vote|list|status> [args...] [--json]",
        "session" => "usage: fos session end <name> [--json]",
        "secret" => {
            "usage: fos secret <unlock|add|list|issue-ref|sign|rotate|revoke|export-raw> [args...] [--json]"
        }
        "config" => {
            "usage: fos config <get|set|rollback|trial-start|trial-eval|views|import-view> [args...] [--json]"
        }
        "audit" => "usage: fos audit <record|checkpoint|use-cert|non-use-cert> [args...] [--json]",
        "crash" => {
            "usage: fos crash <list|show|view|seal-core|harvest|unlock-vault|lock-vault|open-harvest> [args...] [--json]"
        }
        "graph" => "usage: fos graph <add-node|add-edge|query> [args...] [--json]",
        "identity" => {
            "usage: fos identity <enroll|password-login|may-approve|delegate|revoke|auth|bind-agent> [args...] [--json]"
        }
        "anchor" => "usage: fos anchor <as-of|capture|verify|export-verify> [args...] [--json]",
        "exposure" => {
            "usage: fos exposure <status|grant|reserve|cancel|reconcile> [args...] [--json]"
        }
        "mail" => "usage: fos mail <send|inbox|events|reply|ack|mark-read> [args...] [--json]",
        _ => {
            "usage: fos <situation|doctor|confinement|config|fsck|sync|service|zone|watch|fs-lease|mcp|image|approval|secret|session|audit|crash|graph|identity|anchor|exposure|capsule|mail|op|atlas|budget|lease|edit|edit-status|undo|swarm|fork|fork-edit|compare|promote|discard> ..."
        }
    }
}

/// Resolve leading `fos` words (`args` after `"fos"`) against [`FOS_COMMANDS`].
pub fn lookup_fos_command(args: &[&str]) -> FosLookup {
    let Some(&sub) = args.first() else {
        return FosLookup::UnknownSubcommand;
    };
    if let Some(spec) = FOS_COMMANDS
        .iter()
        .find(|c| c.sub == sub && c.action.is_none())
    {
        return FosLookup::Found { spec, consumed: 1 };
    }
    let Some(parent_row) = FOS_COMMANDS.iter().find(|c| c.sub == sub) else {
        return FosLookup::UnknownSubcommand;
    };
    let static_sub = parent_row.sub;
    let second = args.get(1).copied();
    if static_sub == "atlas" {
        match second {
            Some("query") => {
                if let Some(spec) = FOS_COMMANDS
                    .iter()
                    .find(|c| c.sub == "atlas" && c.action == Some("query"))
                {
                    return FosLookup::Found { spec, consumed: 2 };
                }
            }
            Some("rebuild") => {
                if let Some(spec) = FOS_COMMANDS
                    .iter()
                    .find(|c| c.sub == "atlas" && c.action == Some("rebuild"))
                {
                    return FosLookup::Found { spec, consumed: 2 };
                }
            }
            None => {
                if let Some(spec) = FOS_COMMANDS
                    .iter()
                    .find(|c| c.sub == "atlas" && c.action == Some("query"))
                {
                    return FosLookup::Found { spec, consumed: 1 };
                }
            }
            Some(tok) if tok.starts_with('-') => {
                if let Some(spec) = FOS_COMMANDS
                    .iter()
                    .find(|c| c.sub == "atlas" && c.action == Some("query"))
                {
                    return FosLookup::Found { spec, consumed: 1 };
                }
            }
            Some(_) => {
                return FosLookup::UnknownAction {
                    sub: "atlas",
                    usage: fos_parent_usage("atlas"),
                };
            }
        }
    }
    let Some(act) = second else {
        return FosLookup::MissingAction {
            sub: static_sub,
            usage: fos_parent_usage(static_sub),
        };
    };
    if let Some(spec) = FOS_COMMANDS
        .iter()
        .find(|c| c.sub == static_sub && c.action == Some(act))
    {
        return FosLookup::Found { spec, consumed: 2 };
    }
    FosLookup::UnknownAction {
        sub: static_sub,
        usage: fos_parent_usage(static_sub),
    }
}

fn push_fos_spec_flags(
    spec: &FosCommandSpec,
    prefix: &str,
    out: &mut Vec<CompletionCandidate>,
    seen: &mut Vec<String>,
) {
    let mut push_flag = |flag: &str, desc: &str| {
        if flag.starts_with(prefix) && !seen.iter().any(|s| s == flag) {
            seen.push(flag.to_string());
            out.push(CompletionCandidate {
                display: flag.to_string(),
                insert_text: flag.to_string(),
                description: desc.to_string(),
                reversibility: None,
            });
        }
    };
    for opt in spec.options {
        push_flag(opt.name, spec.usage);
    }
    if spec.supports_dry_run() {
        push_flag("--dry-run", "validate without applying side effects");
    }
    if spec.supports_approval {
        push_flag("--require-approval", "attach an approval operation id");
    }
    if spec.uses_plane {
        push_flag("--deadline", "set request deadline (e.g. 5s)");
    }
    if spec.supports_json {
        push_flag("--json", "emit structured JSON envelope");
    }
}

/// Parse a `.nerve` schema file into structured method specifications for generated
/// shell help and completion (`plan §26.4`).
pub fn parse_nerve_schema(src: &str) -> Vec<NerveMethodSpec> {
    let mut interface = String::new();
    let mut current_service = String::new();
    let mut pending_doc = String::new();
    let mut methods = Vec::new();

    let lines: Vec<&str> = src.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx].trim();
        if let Some(rest) = line.strip_prefix("interface ") {
            interface = rest.trim_end_matches(';').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("///") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("example:") {
                if !pending_doc.is_empty() {
                    pending_doc.push(' ');
                }
                pending_doc.push_str(trimmed);
            }
        } else if let Some(rest) = line.strip_prefix("service ") {
            current_service = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches('{')
                .to_string();
            pending_doc.clear();
        } else if let Some(rest) = line.strip_prefix("method ") {
            let method_name = rest.split('(').next().unwrap_or("").trim().to_string();
            let params_str = rest
                .split('(')
                .nth(1)
                .and_then(|s| s.split(')').next())
                .unwrap_or("");
            let params: Vec<String> = params_str
                .split(',')
                .filter_map(|p| {
                    let name = p.split(':').next()?.trim();
                    if name.is_empty() {
                        None
                    } else {
                        Some(name.to_string())
                    }
                })
                .collect();
            let mut reversibility = ReversibilityClass::R0Read;
            let mut supports_dry_run = false;
            while idx < lines.len() && !lines[idx].contains('}') {
                let body_line = lines[idx].trim();
                if body_line.starts_with("effect ") {
                    if body_line.contains("R3") {
                        reversibility = ReversibilityClass::R3Irreversible;
                    } else if body_line.contains("R2") {
                        reversibility = ReversibilityClass::R2Compensable;
                    } else if body_line.contains("R1") {
                        reversibility = ReversibilityClass::R1Reversible;
                    } else {
                        reversibility = ReversibilityClass::R0Read;
                    }
                } else if body_line == "dry_run;" {
                    supports_dry_run = true;
                }
                idx += 1;
            }
            if !method_name.is_empty() {
                methods.push(NerveMethodSpec {
                    interface: interface.clone(),
                    service: current_service.clone(),
                    method: method_name,
                    params,
                    reversibility,
                    supports_dry_run,
                    doc: std::mem::take(&mut pending_doc),
                });
            }
        } else if !line.is_empty() && !line.starts_with("//") {
            pending_doc.clear();
        }
        idx += 1;
    }
    methods
}

/// Load all `.nerve` definitions from a directory.
pub fn load_nerve_dir(dir: &Path) -> Result<Vec<NerveMethodSpec>, String> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry_res.map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("nerve") {
            entries.push(path);
        }
    }
    entries.sort();
    let mut specs = Vec::new();
    for path in entries {
        let content =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        specs.extend(parse_nerve_schema(&content));
    }
    Ok(specs)
}

/// Safely quote a shell argument so whitespace and shell metacharacters (`$`, `` ` ``,
/// `|`, `;`, `'`, `"`, `(`, `)`, etc.) remain ONE literal argument and NEVER execute
/// command substitutions (`fos-jqm8`).
pub fn shell_quote_arg(raw: &str) -> String {
    if raw.is_empty() {
        return "''".to_string();
    }
    let needs_quoting = raw.bytes().any(|b| {
        !(b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'=' | b'@'))
    });
    if !needs_quoting {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Generate completion candidates for a command line from [`FOS_COMMANDS`],
/// `.nerve` schemas, and path candidates.
pub fn complete_line(
    line: &str,
    nerve_specs: &[NerveMethodSpec],
    path_candidates: &[&str],
) -> Vec<CompletionCandidate> {
    let word_start = trailing_word_start(line);
    let prior_tokens: Vec<&str> = line[..word_start].split_whitespace().collect();
    let prefix_owned = plain_word(&line[word_start..]);
    let prefix = prefix_owned.as_str();
    let mut out = Vec::new();

    if prior_tokens.first().copied() == Some("fos") {
        if prior_tokens.len() == 1 {
            let mut seen = Vec::new();
            for cmd in FOS_COMMANDS {
                if cmd.sub.starts_with(prefix) && !seen.iter().any(|s| s == cmd.sub) {
                    seen.push(cmd.sub.to_string());
                    let desc = if cmd.action.is_none() {
                        cmd.usage.to_string()
                    } else {
                        fos_parent_usage(cmd.sub).to_string()
                    };
                    out.push(CompletionCandidate {
                        display: cmd.sub.to_string(),
                        insert_text: shell_quote_arg(cmd.sub),
                        description: desc,
                        reversibility: None,
                    });
                }
            }
            for spec in nerve_specs {
                let svc = spec.service.to_ascii_lowercase();
                if svc.starts_with(prefix) && !seen.contains(&svc) {
                    seen.push(svc.clone());
                    out.push(CompletionCandidate {
                        display: svc.clone(),
                        insert_text: shell_quote_arg(&svc),
                        description: format!("service {} ({})", spec.service, spec.interface),
                        reversibility: None,
                    });
                }
            }
            return out;
        }
        let svc_token = prior_tokens.get(1).copied().unwrap_or("");
        if prior_tokens.len() == 2 {
            let mut seen = Vec::new();
            for cmd in FOS_COMMANDS {
                if cmd.sub != svc_token {
                    continue;
                }
                if let Some(act) = cmd.action {
                    if act.starts_with(prefix) && !seen.iter().any(|s| s == act) {
                        seen.push(act.to_string());
                        out.push(CompletionCandidate {
                            display: act.to_string(),
                            insert_text: shell_quote_arg(act),
                            description: cmd.usage.to_string(),
                            reversibility: None,
                        });
                    }
                } else {
                    push_fos_spec_flags(cmd, prefix, &mut out, &mut seen);
                }
            }
            if prefix.starts_with('-')
                && let FosLookup::Found { spec, .. } = lookup_fos_command(&[svc_token])
            {
                push_fos_spec_flags(spec, prefix, &mut out, &mut seen);
            }
            for spec in nerve_specs {
                if spec.service.eq_ignore_ascii_case(svc_token)
                    && spec.method.starts_with(prefix)
                    && !seen.contains(&spec.method)
                {
                    seen.push(spec.method.clone());
                    out.push(CompletionCandidate {
                        display: spec.method.clone(),
                        insert_text: shell_quote_arg(&spec.method),
                        description: format!("[{}] {}", spec.reversibility.as_str(), spec.doc),
                        reversibility: Some(spec.reversibility),
                    });
                }
            }
            return out;
        }
        // Complete flags from `FOS_COMMANDS` first, then any `.nerve` schema parameters.
        let mut seen = Vec::new();
        let lookup_tokens = &prior_tokens[1..];
        if let FosLookup::Found { spec, .. } = lookup_fos_command(lookup_tokens) {
            push_fos_spec_flags(spec, prefix, &mut out, &mut seen);
        }
        let method_token = prior_tokens.get(2).copied().unwrap_or("");
        for spec in nerve_specs {
            if spec.service.eq_ignore_ascii_case(svc_token) && spec.method == method_token {
                for p in &spec.params {
                    let flag = format!("--{}", p.replace('_', "-"));
                    if flag.starts_with(prefix) && !seen.contains(&flag) {
                        seen.push(flag.clone());
                        out.push(CompletionCandidate {
                            display: flag.clone(),
                            insert_text: flag,
                            description: format!("parameter `{p}`"),
                            reversibility: Some(spec.reversibility),
                        });
                    }
                }
                if spec.supports_dry_run
                    && "--dry-run".starts_with(prefix)
                    && !seen.iter().any(|s| s == "--dry-run")
                {
                    seen.push("--dry-run".to_string());
                    out.push(CompletionCandidate {
                        display: "--dry-run".into(),
                        insert_text: "--dry-run".into(),
                        description: "validate without applying side effects".into(),
                        reversibility: Some(ReversibilityClass::R0Read),
                    });
                }
            }
        }
    }

    // Argument/path completion — always shell-quoted safely!
    for &cand in path_candidates {
        if cand.starts_with(prefix) {
            out.push(CompletionCandidate {
                display: cand.to_string(),
                insert_text: shell_quote_arg(cand),
                description: "path".into(),
                reversibility: None,
            });
        }
    }
    out
}

/// Byte index where the trailing shell word in `buf` begins, respecting single quotes,
/// double quotes, nested `$(...)`, and backslash escapes so accepting a completion never
/// truncates inside a quote or leaves a dangling backslash before `insert_text`.
fn trailing_word_start(buf: &str) -> usize {
    let bytes = buf.as_bytes();
    let mut word_start = 0usize;
    let mut in_word = false;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match (quote, b) {
            (Some(b'\''), b'\'') => {
                quote = None;
                i += 1;
            }
            (Some(b'\''), _) => {
                i += 1;
            }
            (Some(b'"'), b'\\') => {
                let step = buf[i + 1..].chars().next().map_or(0, char::len_utf8);
                i += 1 + step;
            }
            (Some(b'"'), b'$') if bytes.get(i + 1) == Some(&b'(') => {
                i = end_of_open(buf, i + 2, b')').0;
            }
            (Some(b'"'), b'"') => {
                quote = None;
                i += 1;
            }
            (Some(_), _) => {
                i += 1;
            }
            (None, b'\\') => {
                if !in_word {
                    word_start = i;
                    in_word = true;
                }
                let step = buf[i + 1..].chars().next().map_or(0, char::len_utf8);
                i += 1 + step;
            }
            (None, b'\'' | b'"') => {
                if !in_word {
                    word_start = i;
                    in_word = true;
                }
                quote = Some(b);
                i += 1;
            }
            (None, b)
                if b.is_ascii_whitespace()
                    || matches!(b, b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')') =>
            {
                in_word = false;
                word_start = i + 1;
                i += 1;
            }
            (None, _) => {
                if !in_word {
                    word_start = i;
                    in_word = true;
                }
                i += 1;
            }
        }
    }
    word_start
}

/// Interactive line editor buffer supporting completion acceptance and history redaction.
#[derive(Debug, Clone)]
pub struct LineEditor {
    pub buffer: String,
    pub history: Vec<String>,
}

impl LineEditor {
    pub fn new(initial: &str) -> Self {
        Self {
            buffer: initial.to_string(),
            history: Vec::new(),
        }
    }

    /// Accept a completion candidate by replacing the trailing partial shell word with
    /// the safely quoted `insert_text`.
    pub fn accept_completion(&mut self, cand: &CompletionCandidate) -> String {
        let start = trailing_word_start(&self.buffer);
        self.buffer.truncate(start);
        self.buffer.push_str(&cand.insert_text);
        self.buffer.clone()
    }

    /// Record a line into Atlas-backed history with secret redaction (`plan §26.4`).
    pub fn commit_history(&mut self, secret_patterns: &[&str]) -> String {
        let redacted = redact_history_entry(&self.buffer, secret_patterns);
        self.history.push(redacted.clone());
        redacted
    }

    /// Append the redacted line to a real history file on disk (mode `0o600` on Unix)
    /// and record it in `self.history`.
    pub fn commit_history_to_file(
        &mut self,
        path: &Path,
        secret_patterns: &[&str],
    ) -> std::io::Result<String> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let redacted = self.commit_history(secret_patterns);
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        writeln!(file, "{redacted}")?;
        file.flush()?;
        Ok(redacted)
    }
}

fn redact_embedded_auth_scheme(tok: &str) -> Option<String> {
    let lower = tok.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let orig = tok.as_bytes();
    let mut out = String::with_capacity(tok.len());
    let mut pos = 0usize;
    let mut changed = false;
    while pos < bytes.len() {
        let rest = &lower[pos..];
        let matched_len = if rest.starts_with("bearer")
            && (pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_')
        {
            Some(6usize)
        } else if rest.starts_with("basic")
            && lower[..pos].contains("authorization:")
            && (pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() && bytes[pos - 1] != b'_')
        {
            Some(5usize)
        } else {
            None
        };
        if let Some(kw_len) = matched_len {
            let after_kw = pos + kw_len;
            if after_kw < bytes.len() && bytes[after_kw].is_ascii_whitespace() {
                let mut val_start = after_kw;
                while val_start < bytes.len() && bytes[val_start].is_ascii_whitespace() {
                    val_start += 1;
                }
                if val_start < bytes.len() {
                    if matches!(orig[val_start], b'\'' | b'"') {
                        let q = orig[val_start];
                        let mut val_end = val_start + 1;
                        while val_end < bytes.len() {
                            if orig[val_end] == b'\\' && q == b'"' && val_end + 1 < bytes.len() {
                                let ch = tok[val_end + 1..].chars().next().unwrap_or('\0');
                                val_end += 1 + ch.len_utf8();
                                continue;
                            }
                            if orig[val_end] == q {
                                break;
                            }
                            val_end += 1;
                        }
                        if val_end > val_start + 1 {
                            out.push_str(&tok[pos..=val_start]);
                            out.push_str("[REDACTED]");
                            pos = val_end;
                            changed = true;
                            continue;
                        }
                    } else {
                        let mut val_end = val_start;
                        while val_end < bytes.len()
                            && !bytes[val_end].is_ascii_whitespace()
                            && !matches!(orig[val_end], b'\'' | b'"')
                        {
                            val_end += 1;
                        }
                        out.push_str(&tok[pos..val_start]);
                        out.push_str("[REDACTED]");
                        pos = val_end;
                        changed = true;
                        continue;
                    }
                }
            }
        }
        let ch = tok[pos..].chars().next().unwrap_or('\0');
        out.push(ch);
        pos += ch.len_utf8();
    }
    changed.then_some(out)
}

/// Redact secret assignments (`TOKEN=...`, `SECRET=...`, `PASSWORD=...`, `PASSPHRASE=...`,
/// `API_KEY=...`, including quoted values containing spaces and assignments glued to `;`, `|`,
/// `&`, `(`, `)`), secret CLI flags, every word that a `fos` command which takes a secret was
/// given for one, here-strings and here-documents, embedded `Bearer`/`Authorization: Basic`
/// headers, the same in nested `$(...)` and quoted scripts, and any caller-provided protected
/// values (longest-first) before persisting history to Atlas.
pub fn redact_history_entry(line: &str, extra_secrets: &[&str]) -> String {
    let out = redact_history_tokens(line, 0);
    let mut sorted_secrets: Vec<&str> = extra_secrets
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect();
    sorted_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    sorted_secrets.dedup();
    if sorted_secrets.is_empty() {
        return out;
    }
    let out_bytes = out.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (idx, _) in out.char_indices() {
        for sec in &sorted_secrets {
            let end = idx + sec.len();
            if end <= out_bytes.len()
                && out.is_char_boundary(end)
                && &out_bytes[idx..end] == sec.as_bytes()
            {
                spans.push((idx, end));
                break;
            }
        }
    }
    if spans.is_empty() {
        return out;
    }
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && start < last.1
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    let mut redacted = String::with_capacity(out.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        redacted.push_str(&out[cursor..start]);
        redacted.push_str("[REDACTED]");
        cursor = end;
    }
    redacted.push_str(&out[cursor..]);
    redacted
}

/// How deep scripts in scripts are read. What is deeper is left out as a whole.
const MAX_NESTED_SCRIPTS: usize = 8;

/// Where what was opened before `from` ends: behind its `closing` (a parenthesis or a double quote), or at the
/// end of the text without one.
fn end_of_open(text: &str, from: usize, closing: u8) -> (usize, bool) {
    let bytes = text.as_bytes();
    let mut open = vec![closing];
    let mut i = from;
    while let Some(&closing) = open.last()
        && i < bytes.len()
    {
        match bytes[i] {
            b'\\' => i += text[i + 1..].chars().next().map_or(0, char::len_utf8),
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                open.push(b')');
                i += 1;
            }
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                open.push(b'}');
                i += 1;
            }
            b if b == closing => {
                open.pop();
            }
            b'"' => open.push(b'"'),
            b'(' if closing == b')' => open.push(b')'),
            b'\'' if closing == b')' => i = end_of_single_quote(text, i + 1).0 - 1,
            _ => {}
        }
        i += 1;
    }
    (i.min(bytes.len()), open.is_empty())
}

fn end_of_single_quote(text: &str, from: usize) -> (usize, bool) {
    text.as_bytes()[from..]
        .iter()
        .position(|b| *b == b'\'')
        .map_or((text.len(), false), |at| (from + at + 1, true))
}

/// Whether the command ends here, and not only a word. `>&`, `&>` and `>|` are redirections.
fn ends_command(bytes: &[u8], at: usize) -> bool {
    let before = at.checked_sub(1).map(|before| bytes[before]);
    match bytes[at] {
        b';' | b'(' | b')' | b'\n' => true,
        b'|' => before != Some(b'>'),
        b'&' => !matches!(before, Some(b'<' | b'>')) && bytes.get(at + 1) != Some(&b'>'),
        _ => false,
    }
}

/// The end of the word that begins at `from`. An unquoted redirection is a word of its own.
fn end_of_word(line: &str, from: usize) -> usize {
    let bytes = line.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += line[i + 1..].chars().next().map_or(0, char::len_utf8),
            b'\'' => i = end_of_single_quote(line, i + 1).0 - 1,
            b'"' => i = end_of_open(line, i + 1, b'"').0 - 1,
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                i = end_of_open(line, i + 2, b')').0 - 1;
            }
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                i = end_of_open(line, i + 2, b'}').0 - 1;
            }
            b if b.is_ascii_whitespace() || ends_command(bytes, i) => return i,
            b'&' if i > from && !matches!(bytes[i - 1], b'<' | b'>') => return i,
            b'<' | b'>'
                if !bytes[from..i]
                    .iter()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'<' | b'>' | b'&')) =>
            {
                return i;
            }
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

/// What a command gets for this word: without the quotes and the backslashes.
fn plain_word(tok: &str) -> String {
    let mut plain = String::with_capacity(tok.len());
    let mut quote = None;
    let mut chars = tok.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some('\''), _) => plain.push(c),
            (_, '\\') => plain.extend(chars.next()),
            (None, '\'' | '"') => quote = Some(c),
            _ => plain.push(c),
        }
    }
    plain
}

fn unescape_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next @ ('"' | '\\' | '$' | '`')) => out.push(next),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape_for_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The word with each script in it read as one: what is in `$(…)` and what is in quotes, because the word can
/// be one for `sh -c`, `ssh` or `env`.
fn redact_scripts_in_word(tok: &str, depth: usize) -> String {
    let bytes = tok.as_bytes();
    let mut out = String::with_capacity(tok.len());
    let mut copied = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let (is_dquote, from, (end, closed)) = match bytes[i] {
            b'\\' => {
                let step = tok[i + 1..].chars().next().map_or(0, char::len_utf8);
                i += 1 + step;
                continue;
            }
            b'\'' => (false, i + 1, end_of_single_quote(tok, i + 1)),
            b'"' => (true, i + 1, end_of_open(tok, i + 1, b'"')),
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                (false, i + 2, end_of_open(tok, i + 2, b')'))
            }
            _ => {
                i += 1;
                continue;
            }
        };
        let to = end - usize::from(closed);
        out.push_str(&tok[copied..from]);
        let inner = &tok[from..to];
        if is_dquote && inner.contains("\\\"") {
            let unescaped = unescape_double_quoted(inner);
            let redacted_unesc = redact_history_tokens(&unescaped, depth + 1);
            if redacted_unesc != unescaped {
                out.push_str(&escape_for_double_quoted(&redacted_unesc));
            } else {
                out.push_str(&redact_history_tokens(inner, depth + 1));
            }
        } else {
            out.push_str(&redact_history_tokens(inner, depth + 1));
        }
        copied = to;
        i = end;
    }
    if copied == 0 && tok.contains('\\') {
        let plain = plain_word(tok);
        if plain.bytes().any(|b| b.is_ascii_whitespace()) {
            let redacted = redact_history_tokens(&plain, depth + 1);
            if redacted != plain {
                return redacted;
            }
        }
    }
    out.push_str(&tok[copied..]);
    out
}

/// Whether a variable, an option or a header of this name holds a secret. How long a token or a key lives
/// (`--token-ttl`) is none.
fn names_a_secret(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.rsplit(['-', '_']).next() != Some("TTL")
        && [
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "PASSPHRASE",
            "KEY",
            "SESSION-MAC",
            "SESSION_MAC",
        ]
        .iter()
        .any(|part| name.contains(part))
}

/// From which argument on the `fos` command of these two words is given a secret.
fn first_secret_argument(group: &str, action: &str) -> Option<usize> {
    match (group, action) {
        ("secret", "unlock") | ("crash", "unlock-vault") => Some(0),
        ("secret", "add" | "rotate")
        | ("crash", "seal-core" | "open-harvest")
        | ("service", "check-auth")
        | ("identity", "password-login") => Some(1),
        _ => None,
    }
}

/// What is known of a command while its words are read from left to right.
#[derive(Default)]
struct CommandSoFar {
    /// Its last word that is no option.
    last: String,
    /// From which argument on it is given a secret, once its name is known.
    secret_from: Option<usize>,
    arguments: usize,
    options_ended: bool,
    option_value_next: bool,
    redirect_target_next: bool,
    secret_next: bool,
    secret_rest: bool,
    after_auth_header: bool,
}

fn is_known_non_secret_opt(name: &str) -> bool {
    matches!(
        name,
        "--actor"
            | "--role"
            | "--expected-version"
            | "--require-approval"
            | "--deadline"
            | "--clearance"
    )
}

impl CommandSoFar {
    /// Takes the next word, and says whether it is a secret by its place.
    fn takes_as_secret(&mut self, word: &str) -> bool {
        if self.option_value_next {
            self.option_value_next = false;
            return false;
        }
        if !self.options_ended {
            if word == "--" {
                self.options_ended = self.secret_from.is_some();
                return false;
            }
            let (name, value) = word
                .split_once('=')
                .map_or((word, None), |(name, value)| (name, Some(value)));
            if matches!(name, "--json" | "--dry-run" | "--key") && value.is_none() {
                return false;
            }
            if is_known_non_secret_opt(name) {
                self.option_value_next = value.is_none();
                return false;
            }
        }
        if let Some(from) = self.secret_from {
            if !self.options_ended && word.starts_with('-') && word.contains('=') {
                return false;
            }
            self.arguments += 1;
            return self.arguments > from;
        }
        if !word.starts_with('-') {
            self.secret_from = first_secret_argument(&self.last, word);
            word.clone_into(&mut self.last);
        }
        false
    }

    /// The word as it goes into the history when its place says nothing.
    fn show(&mut self, tok: &str, word: &str, depth: usize) -> String {
        let after_auth_header = std::mem::take(&mut self.after_auth_header);
        if self.secret_rest {
            return REDACTED.to_string();
        }
        if self.secret_next {
            if word == "--" {
                // Keep `secret_next` armed across `--` so `--token -- SECRET` redacts `SECRET`.
                return tok.to_string();
            }
            self.secret_next = false;
            return REDACTED.to_string();
        }
        let shown = redact_scripts_in_word(tok, depth);
        if let Some((name, _)) = shown.split_once('=') {
            if names_a_secret(name)
                || (self.secret_from.is_some()
                    && !self.options_ended
                    && word.starts_with('-')
                    && !is_known_non_secret_opt(name))
            {
                return format!("{name}={REDACTED}");
            }
        } else if (word.starts_with("--")
            && names_a_secret(word)
            && !(self.secret_from.is_some() && word == "--key"))
            || (word.ends_with(':') && names_a_secret(word))
            || word.eq_ignore_ascii_case("bearer")
            || (after_auth_header && word.eq_ignore_ascii_case("basic"))
        {
            if depth > 0 && word.ends_with(':') && names_a_secret(word) {
                self.secret_rest = true;
            } else {
                self.secret_next = true;
            }
        } else {
            self.after_auth_header = word.to_ascii_lowercase().ends_with("authorization:");
        }
        redact_embedded_auth_scheme(&shown).unwrap_or(shown)
    }
}

const REDACTED: &str = "[REDACTED]";

/// In doubt a word is left out: a history entry that says too little gives nothing away.
fn redact_history_tokens(line: &str, depth: usize) -> String {
    if depth > MAX_NESTED_SCRIPTS {
        return REDACTED.to_string();
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut command = CommandSoFar::default();
    let mut here_document = false;
    // Where `out` has the words of an `echo` or a `printf`: of the running one from here on,
    // and of those before it in this pipeline.
    let mut says_from = None;
    let mut said: Vec<(usize, usize)> = Vec::new();
    while i < bytes.len() {
        if ends_command(bytes, i) {
            command = CommandSoFar::default();
            let two = |at: Option<usize>| at.and_then(|at| bytes.get(at)) == Some(&b'|');
            let pipe = bytes[i] == b'|' && !two(i.checked_sub(1)) && !two(Some(i + 1));
            match says_from.take() {
                Some(from) if pipe => said.push((from, out.len())),
                _ if !pipe => said.clear(),
                _ => {}
            }
        }
        if ends_command(bytes, i) || bytes[i].is_ascii_whitespace() {
            out.push(bytes[i] as char);
            if bytes[i] == b'\n' && here_document {
                out.push_str(REDACTED);
                return out;
            }
            i += 1;
            continue;
        }
        let tok = &line[i..end_of_word(line, i)];
        i += tok.len();

        let after_fd = tok.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        if let Some(text) = after_fd.strip_prefix("<<<") {
            out.push_str(&tok[..tok.len() - text.len()]);
            if text.is_empty() {
                command.secret_next = true;
            } else {
                out.push_str(REDACTED);
            }
            continue;
        }
        if after_fd.starts_with(['<', '>']) {
            here_document |= after_fd.starts_with("<<");
            command.redirect_target_next = tok.ends_with(['<', '>', '&', '|']) || after_fd == "<<-";
            out.push_str(&redact_scripts_in_word(tok, depth));
            continue;
        }
        if std::mem::take(&mut command.redirect_target_next) {
            out.push_str(&redact_scripts_in_word(tok, depth));
            continue;
        }

        let word = plain_word(tok);
        let named_before = command.secret_from.is_some();
        let shown = if command.takes_as_secret(&word) {
            command.secret_next = false;
            command.after_auth_header = false;
            REDACTED.to_string()
        } else {
            command.show(tok, &word, depth)
        };
        if command.secret_from.is_some() && !named_before && says_from.is_none() {
            // It reads its secret from what the commands before it in this pipeline say.
            for (from, to) in said.drain(..).rev() {
                out.replace_range(from..to, " [REDACTED] ");
            }
        }
        out.push_str(&shown);
        if says_from.is_none() && matches!(word.rsplit('/').next(), Some("echo" | "printf")) {
            says_from = Some(out.len());
        }
    }
    out
}

fn word_contains_cmd_subst(word: &crate::parser::Word) -> bool {
    fn part_has_subst(part: &crate::parser::WordPart) -> bool {
        match part {
            crate::parser::WordPart::CmdSubst(_) => true,
            crate::parser::WordPart::DoubleQuoted(inner) => inner.iter().any(part_has_subst),
            crate::parser::WordPart::ParamDefault { default, .. } => {
                default.iter().any(part_has_subst)
            }
            _ => false,
        }
    }
    word.parts.iter().any(part_has_subst)
}

/// Verify that accepting a completion yields a syntactically valid single command
/// whose arguments, assignments, and redirections parse cleanly with zero nested
/// or top-level `CmdSubst` nodes (`fos-jqm8`).
pub fn verify_completion_no_substitution(accepted_line: &str) -> Result<usize, String> {
    let cmd = parse_script(accepted_line).map_err(|e| e.to_string())?;
    match cmd {
        crate::parser::Command::Simple {
            assignments,
            argv,
            redirects,
        } => {
            if assignments
                .iter()
                .any(|a| word_contains_cmd_subst(&a.value))
                || argv.iter().any(word_contains_cmd_subst)
                || redirects.iter().any(|r| word_contains_cmd_subst(&r.target))
            {
                return Err("command substitution leaked into completed argument".into());
            }
            Ok(argv.len())
        }
        other => Err(format!("expected simple command, got {other:?}")),
    }
}
