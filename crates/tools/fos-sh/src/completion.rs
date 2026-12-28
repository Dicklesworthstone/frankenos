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
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos budget carve <agent> <amount> [--cleanup <n>] [--final <n>] [--json]",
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
        opts: &[],
        pos: pos_exact(0),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos audit checkpoint [--json]"
    ),
    fos_cmd!(
        "audit", Some("use-cert"),
        opts: &[rep_val("--allow-sink")],
        pos: pos_exact(1),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos audit use-cert <root_principal> [--allow-sink <url>]... [--json]"
    ),
    fos_cmd!(
        "audit", Some("non-use-cert"),
        opts: &[],
        pos: pos_exact(2),
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos audit non-use-cert <root_principal> <protected_subtree> [--json]"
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
        json: true, approval: false, dry_run: DryRunSupport::None, plane: true,
        usage: "usage: fos crash seal-core <crash_id> [--json]",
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
            "usage: fos budget carve <agent> <amount> [--cleanup <n>] [--final <n>] [--json]"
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
    let trailing_space = line.ends_with(' ');
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut out = Vec::new();

    if tokens.first().copied() == Some("fos") {
        let prefix = if trailing_space {
            ""
        } else {
            tokens.last().copied().unwrap_or("")
        };
        if tokens.len() <= 2 && !(tokens.len() == 2 && trailing_space) {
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
        let svc_token = tokens.get(1).copied().unwrap_or("");
        if (tokens.len() == 2 && trailing_space) || (tokens.len() == 3 && !trailing_space) {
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
        let lookup_tokens = if trailing_space {
            &tokens[1..]
        } else {
            &tokens[1..tokens.len().saturating_sub(1)]
        };
        if let FosLookup::Found { spec, .. } = lookup_fos_command(lookup_tokens) {
            push_fos_spec_flags(spec, prefix, &mut out, &mut seen);
        }
        let method_token = tokens.get(2).copied().unwrap_or("");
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
    let prefix = if trailing_space {
        ""
    } else {
        tokens.last().copied().unwrap_or("")
    };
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

    /// Accept a completion candidate by replacing the trailing partial token with
    /// the safely quoted `insert_text`.
    pub fn accept_completion(&mut self, cand: &CompletionCandidate) -> String {
        if self.buffer.ends_with(' ') || self.buffer.is_empty() {
            self.buffer.push_str(&cand.insert_text);
        } else if let Some(last_sp) = self.buffer.rfind(' ') {
            self.buffer.truncate(last_sp + 1);
            self.buffer.push_str(&cand.insert_text);
        } else {
            self.buffer = cand.insert_text.clone();
        }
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

fn strip_outer_quotes(tok: &str) -> &str {
    if tok.len() >= 2
        && ((tok.starts_with('\'') && tok.ends_with('\''))
            || (tok.starts_with('"') && tok.ends_with('"')))
    {
        &tok[1..tok.len() - 1]
    } else {
        tok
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
/// `&`, `(`, `)`), secret CLI flags, positional `fos secret`/`fos crash` credentials, embedded
/// `Bearer`/`Authorization: Basic` headers, nested `$(...)` and `-c` sub-scripts, and any
/// caller-provided protected values (longest-first) before persisting history to Atlas.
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

fn is_shell_cmd_prefix_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "if" | "then"
            | "elif"
            | "else"
            | "do"
            | "while"
            | "until"
            | "!"
            | "{"
            | "time"
            | "command"
            | "builtin"
            | "exec"
    )
}

fn is_standalone_redir_op(tok: &str) -> bool {
    matches!(
        tok,
        ">" | ">>" | "<" | "2>" | "2>>" | "1>" | "1>>" | "&>" | "&>>"
    )
}

fn is_attached_redir_tok(tok: &str) -> bool {
    tok == "2>&1"
        || tok.starts_with('>')
        || tok.starts_with('<')
        || tok.starts_with("2>")
        || tok.starts_with("1>")
        || tok.starts_with("&>")
}

fn redact_cmd_substs_in_token(tok: &str, depth: usize) -> String {
    if depth >= 8 || !tok.contains("$(") {
        return tok.to_string();
    }
    let bytes = tok.as_bytes();
    let mut out = String::with_capacity(tok.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            let ch = tok[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let ch = tok[i + 1..].chars().next().unwrap_or('\0');
            out.push('\\');
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = !in_double;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
            let inner_start = i + 2;
            let mut j = inner_start;
            let mut paren_depth = 1usize;
            let mut q: Option<u8> = None;
            while j < bytes.len() && paren_depth > 0 {
                let c = bytes[j];
                if let Some(qc) = q {
                    if c == b'\\' && qc == b'"' && j + 1 < bytes.len() {
                        let ch = tok[j + 1..].chars().next().unwrap_or('\0');
                        j += 1 + ch.len_utf8();
                        continue;
                    }
                    if c == qc {
                        q = None;
                    }
                    j += 1;
                } else if c == b'\\' && j + 1 < bytes.len() {
                    let ch = tok[j + 1..].chars().next().unwrap_or('\0');
                    j += 1 + ch.len_utf8();
                } else if c == b'\'' || c == b'"' {
                    q = Some(c);
                    j += 1;
                } else if c == b'(' {
                    paren_depth += 1;
                    j += 1;
                } else if c == b')' {
                    paren_depth -= 1;
                    j += 1;
                } else {
                    let ch = tok[j..].chars().next().unwrap_or('\0');
                    j += ch.len_utf8();
                }
            }
            if paren_depth == 0 {
                let inner = &tok[inner_start..j - 1];
                out.push_str("$(");
                out.push_str(&redact_history_tokens(inner, depth + 1));
                out.push(')');
                i = j;
                continue;
            }
        }
        let ch = tok[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Whether this command reads a secret from its input.
fn takes_secret(head: &[String]) -> bool {
    let [first, second, third] = head else {
        return false;
    };
    matches!(
        (first.as_str(), second.as_str(), third.as_str()),
        ("fos", "secret", "unlock" | "add" | "rotate")
            | (
                "fos",
                "crash",
                "unlock-vault" | "seal-core" | "open-harvest"
            )
            | ("fos", "service", "check-auth")
            | ("fos", "identity", "password-login")
    )
}

fn redact_history_tokens(line: &str, depth: usize) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut redact_next = false;
    let mut cmd_head: Vec<String> = Vec::with_capacity(3);
    let mut positional_after_subcmd = 0usize;
    let mut skip_flag_value = false;
    let mut skip_redir_target = false;
    let mut saw_auth_header = false;
    let mut redact_nested_script_next = false;
    // Where `out` has the words of an `echo` or a `printf`: of the running one from here on,
    // and of those before it in this pipeline.
    let mut says_from = None;
    let mut said: Vec<(usize, usize)> = Vec::new();
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace()
            || matches!(bytes[i], b';' | b'|' | b'&' | b'(' | b')' | b'\n')
        {
            if matches!(bytes[i], b';' | b'|' | b'&' | b'(' | b')' | b'\n') {
                redact_next = false;
                cmd_head.clear();
                positional_after_subcmd = 0;
                skip_flag_value = false;
                skip_redir_target = false;
                saw_auth_header = false;
                redact_nested_script_next = false;
                let two = |at: Option<usize>| at.and_then(|at| bytes.get(at)) == Some(&b'|');
                let pipe = bytes[i] == b'|' && !two(i.checked_sub(1)) && !two(Some(i + 1));
                match says_from.take() {
                    Some(from) if pipe => said.push((from, out.len())),
                    _ if !pipe => said.clear(),
                    _ => {}
                }
            }
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let tok_start = i;
        let mut quote: Option<u8> = None;
        let mut subst_depth = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                    let ch = line[i + 1..].chars().next().unwrap_or('\0');
                    i += 1 + ch.len_utf8();
                    continue;
                }
                if b == q {
                    quote = None;
                }
                i += 1;
            } else if subst_depth == 0
                && (b.is_ascii_whitespace()
                    || matches!(b, b';' | b'|' | b'&' | b'(' | b')' | b'\n'))
            {
                break;
            } else if b == b'\\' && i + 1 < bytes.len() {
                let ch = line[i + 1..].chars().next().unwrap_or('\0');
                i += 1 + ch.len_utf8();
            } else if b == b'\'' || b == b'"' {
                quote = Some(b);
                i += 1;
            } else if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                subst_depth += 1;
                i += 2;
            } else if b == b')' && subst_depth > 0 {
                subst_depth -= 1;
                i += 1;
            } else {
                let ch = line[i..].chars().next().unwrap_or('\0');
                i += ch.len_utf8();
            }
        }
        let tok = &line[tok_start..i];
        let unquoted = strip_outer_quotes(tok);

        if redact_nested_script_next {
            redact_nested_script_next = false;
            if depth < 8 {
                if tok.len() >= 2
                    && ((tok.starts_with('\'') && tok.ends_with('\''))
                        || (tok.starts_with('"') && tok.ends_with('"')))
                {
                    let q = &tok[..1];
                    out.push_str(q);
                    out.push_str(&redact_history_tokens(&tok[1..tok.len() - 1], depth + 1));
                    out.push_str(q);
                    continue;
                }
                out.push_str(&redact_history_tokens(tok, depth + 1));
                continue;
            }
        }

        // Skip redirection operators and targets so `>log fos secret unlock ...` still tracks `fos`.
        if skip_redir_target {
            skip_redir_target = false;
            let scrubbed_subst = redact_cmd_substs_in_token(tok, depth);
            out.push_str(&scrubbed_subst);
            continue;
        }
        if tok == unquoted && is_standalone_redir_op(tok) {
            skip_redir_target = true;
            out.push_str(tok);
            continue;
        }
        if tok == unquoted && is_attached_redir_tok(tok) {
            let scrubbed_subst = redact_cmd_substs_in_token(tok, depth);
            out.push_str(&scrubbed_subst);
            continue;
        }

        // Reset command-head tracking across shell prefix keywords (`if`, `then`, `do`, `!`, `{`, ...).
        if cmd_head.is_empty() && tok == unquoted && is_shell_cmd_prefix_keyword(tok) {
            out.push_str(tok);
            continue;
        }

        // Track command head (`fos secret unlock|add|rotate`, `fos crash unlock-vault|seal-core`)
        // while ignoring leading `VAR=VAL` assignments before the command word.
        let is_leading_assignment = cmd_head.is_empty() && tok.contains('=');
        let mut redact_positional_secret = false;
        if !is_leading_assignment {
            if skip_flag_value {
                skip_flag_value = false;
            } else if matches!(unquoted, "--json" | "--dry-run" | "--key")
                || unquoted.starts_with("--actor=")
                || unquoted.starts_with("--role=")
                || unquoted.starts_with("--expected-version=")
                || unquoted.starts_with("--require-approval=")
                || unquoted.starts_with("--deadline=")
                || unquoted.starts_with("--clearance=")
            {
                // Flag without separate value token; does not advance command head or positional index.
            } else if matches!(
                unquoted,
                "--actor"
                    | "--role"
                    | "--expected-version"
                    | "--require-approval"
                    | "--deadline"
                    | "--clearance"
            ) {
                skip_flag_value = true;
            } else if cmd_head.len() < 3 {
                if cmd_head
                    .first()
                    .is_some_and(|c| matches!(c.as_str(), "sh" | "bash" | "zsh" | "fos-sh"))
                    && unquoted == "-c"
                {
                    redact_nested_script_next = true;
                }
                cmd_head.push(unquoted.to_string());
                if cmd_head.len() == 1 && matches!(unquoted, "echo" | "printf") {
                    says_from = Some(out.len() + tok.len());
                }
                if takes_secret(&cmd_head) {
                    for (from, to) in said.drain(..).rev() {
                        out.replace_range(from..to, " [REDACTED] ");
                    }
                }
            } else {
                let secret_pos = match (
                    cmd_head[0].as_str(),
                    cmd_head[1].as_str(),
                    cmd_head[2].as_str(),
                ) {
                    ("fos", "secret", "unlock") | ("fos", "crash", "unlock-vault") => Some(0usize),
                    ("fos", "secret", "add" | "rotate")
                    | ("fos", "crash", "seal-core" | "open-harvest")
                    | ("fos", "service", "check-auth")
                    | ("fos", "identity", "password-login") => Some(1usize),
                    _ => None,
                };
                if let Some(target_idx) = secret_pos {
                    if positional_after_subcmd == target_idx {
                        redact_positional_secret = true;
                    }
                    positional_after_subcmd += 1;
                }
            }
        }

        if redact_positional_secret {
            redact_next = false;
            saw_auth_header = false;
            out.push_str("[REDACTED]");
            continue;
        }
        if redact_next {
            redact_next = false;
            saw_auth_header = false;
            if !unquoted.starts_with("--") {
                out.push_str("[REDACTED]");
                continue;
            }
        }
        if let Some((k, _)) = tok.split_once('=') {
            let ku = k.to_ascii_uppercase();
            if !ku.contains("TTL")
                && (ku.contains("SECRET")
                    || ku.contains("TOKEN")
                    || ku.contains("PASSWORD")
                    || ku.contains("PASSPHRASE")
                    || ku.contains("KEY")
                    || ku.contains("SESSION-MAC")
                    || ku.contains("SESSION_MAC"))
            {
                out.push_str(k);
                out.push_str("=[REDACTED]");
                continue;
            }
        } else {
            let ku = unquoted.to_ascii_uppercase();
            let is_secret_flag = unquoted.starts_with("--")
                && !ku.contains("TTL")
                && (ku.contains("SECRET")
                    || ku.contains("TOKEN")
                    || ku.contains("PASSWORD")
                    || ku.contains("PASSPHRASE")
                    || ku.contains("KEY")
                    || ku.contains("SESSION-MAC")
                    || ku.contains("SESSION_MAC"));
            if is_secret_flag
                || unquoted.eq_ignore_ascii_case("bearer")
                || (saw_auth_header && unquoted.eq_ignore_ascii_case("basic"))
            {
                redact_next = true;
                saw_auth_header = false;
            } else {
                saw_auth_header = unquoted.to_ascii_lowercase().ends_with("authorization:");
            }
        }
        let with_subst = redact_cmd_substs_in_token(tok, depth);
        if let Some(scrubbed) = redact_embedded_auth_scheme(&with_subst) {
            out.push_str(&scrubbed);
        } else {
            out.push_str(&with_subst);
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
