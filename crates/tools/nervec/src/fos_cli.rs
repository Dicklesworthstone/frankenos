//! `AGT.03 G1` (`fos-zwqbc`: `fos-ncc`, `fos-oiu`, `fos-63h`, `fos-0tl`, `fos-a42`):
//! Generated Nerve-backed `fos` CLI runtime, capability-scoped discovery, strict
//! intent correction, independent TOON/JSON/human rendering, D.3 foreign-text
//! wrapping, uncounted truncation with cursors, causal `--min-anchor` reads,
//! dry-run/idempotency routing, and output-stream verifier (`§23.4`, `§D.1–D.9`).
#![forbid(unsafe_code)]

use crate::ast::{InterfaceDef, TypeExpr};
use crate::hosted::LabTransport;
use crate::json::{JsonValue, parse_json};
use crate::parser::parse_and_validate;
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread;

pub const FOS_TOOL_VERSION: &str = "fos 1.0.0";
pub const APPENDIX_D_EXIT_CODES: &[u8] = &[0, 2, 3, 4, 5, 6, 7, 8];

/// Complete §23.4 v1.0 top-level noun catalog (47 canonical nouns).
pub const V1_TOP_LEVEL_NOUNS: &[&str] = &[
    "zone",
    "graft",
    "image",
    "session",
    "agent",
    "swarm",
    "mux",
    "pane",
    "mission",
    "mail",
    "lease",
    "slot",
    "workspace",
    "budget",
    "approve",
    "warden",
    "audit",
    "secret",
    "mediation",
    "attest",
    "situation",
    "verify",
    "atlas",
    "witness",
    "depot",
    "update",
    "config",
    "net",
    "device",
    "run",
    "git",
    "pool",
    "debug",
    "console",
    "wait",
    "explain",
    "trace",
    "metrics",
    "crash",
    "transfer",
    "memory",
    "skill",
    "connector",
    "mcp",
    "doctor",
    "capabilities",
    "robot-docs",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Toon,
    Json,
    Human,
}

impl OutputFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "toon" => Ok(Self::Toon),
            "json" => Ok(Self::Json),
            "human" => Ok(Self::Human),
            other => Err(format!(
                "unsupported format `{other}` (expected toon|json|human)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Toon => "toon",
            Self::Json => "json",
            Self::Human => "human",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    pub path: Vec<String>,
    pub interface: String,
    pub method: String,
    pub summary: String,
    pub effect: String,
    pub requires: String,
    pub idempotency: String,
    pub dry_run: bool,
    pub paged: bool,
    pub local_r0_discovery: bool,
    pub visible: bool,
    pub held: bool,
    pub tier: String,
    pub errors: Vec<String>,
}

impl CommandSpec {
    pub fn cli_form(&self) -> String {
        format!("fos {}", self.path.join(" "))
    }

    pub fn key(&self) -> String {
        self.path.join(" ")
    }
}

#[derive(Clone, Debug)]
pub struct LeaseItem {
    pub id: String,
    pub target: String,
    pub holder: String,
    pub token: u64,
    pub expires: String,
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct FosRuntime {
    pub embedding: String,
    pub principal: String,
    pub session: String,
    pub zone: String,
    pub policy_epoch: String,
    pub narrow_clearance: bool,
    pub projection_gen: u64,
    pub projection_seq: u64,
    pub commands: Vec<CommandSpec>,
    pub leases: Vec<LeaseItem>,
    pub mutations: usize,
    pub idempotency_log: BTreeMap<String, (String, u64, String)>,
}

#[derive(Clone, Debug)]
pub struct FosReply {
    pub exit_code: u8,
    pub envelope: JsonValue,
    pub rendered: String,
    pub format: OutputFormat,
    pub dispatched: bool,
    pub mutations: usize,
}

fn jobj(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(s.to_string())
}

/// D.3 foreign-text isolation wrapper: never interpolates raw untrusted bytes into system text.
pub fn wrap_foreign_text(origin: &str, raw: &str) -> JsonValue {
    jobj(vec![
        ("origin", jstr(origin)),
        ("label", jstr("untrusted+external-text")),
        ("wrapped", JsonValue::Bool(true)),
        ("text", jstr(raw)),
    ])
}

/// Parse signed causal anchor `a_<gen>_<seq>`.
pub fn parse_anchor(raw: &str) -> Result<(u64, u64), String> {
    let body = raw
        .strip_prefix("a_")
        .ok_or_else(|| format!("malformed anchor `{raw}` (expected a_<gen>_<seq>)"))?;
    let (g_s, s_s) = body
        .split_once('_')
        .ok_or_else(|| format!("malformed anchor `{raw}` (expected a_<gen>_<seq>)"))?;
    let generation: u64 = g_s
        .parse()
        .map_err(|_| format!("invalid anchor generation `{g_s}`"))?;
    let seq: u64 = s_s
        .parse()
        .map_err(|_| format!("invalid anchor sequence `{s_s}`"))?;
    if generation == 0 {
        return Err("anchor generation must be >= 1".to_string());
    }
    Ok((generation, seq))
}

pub fn format_anchor(generation: u64, seq: u64) -> String {
    format!("a_{generation}_{seq}")
}

/// Exact Levenshtein edit distance for §23.4 intent correction.
pub fn edit_distance(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut curr = vec![0usize; bv.len() + 1];
    for (i, &ac) in av.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in bv.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        prev.copy_from_slice(&curr);
    }
    prev[bv.len()]
}

/// Build the Nerve-generated command catalog from `nerve/lease.nerve` plus G1 bootstrap methods.
pub fn build_command_tree(
    lease_iface: &InterfaceDef,
    include_secret_admin: bool,
    hold_lease_revoke: bool,
) -> Vec<CommandSpec> {
    // 1. Public local R0 discovery commands (eligible for §23.4 edit-distance-1 typo correction),
    //    2. Default read binding for `fos situation` (G1 audit-volatile posture),
    //    3. Nested 3-level command path from §23.4 (`fos memory proof show`).
    let mut out = vec![
        CommandSpec {
            path: vec!["capabilities".to_string()],
            interface: "fos.discovery@1".to_string(),
            method: "capabilities".to_string(),
            summary: "List reachable Nerve methods, effects, and held grants".to_string(),
            effect: "R0".to_string(),
            requires: "none".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: true,
            visible: true,
            held: true,
            tier: "core".to_string(),
            errors: vec![],
        },
        CommandSpec {
            path: vec!["robot-docs".to_string(), "guide".to_string()],
            interface: "fos.discovery@1".to_string(),
            method: "robot_docs_guide".to_string(),
            summary: "Token-bounded machine orientation generated from reachable interfaces"
                .to_string(),
            effect: "R0".to_string(),
            requires: "none".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: true,
            visible: true,
            held: true,
            tier: "core".to_string(),
            errors: vec![],
        },
        CommandSpec {
            path: vec!["situation".to_string()],
            interface: "fos.situation@1".to_string(),
            method: "show".to_string(),
            summary: "Show G1 bootstrap situation health slice and audit posture".to_string(),
            effect: "R0".to_string(),
            requires: "session(read)".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: false,
            visible: true,
            held: true,
            tier: "core".to_string(),
            errors: vec!["ProjectionLag".to_string()],
        },
        CommandSpec {
            path: vec![
                "memory".to_string(),
                "proof".to_string(),
                "show".to_string(),
            ],
            interface: "fos.memory@1".to_string(),
            method: "proof_show".to_string(),
            summary: "Inspect proof metadata for a memory recall record".to_string(),
            effect: "R0".to_string(),
            requires: "memory(read)".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: false,
            visible: true,
            held: true,
            tier: "extended".to_string(),
            errors: vec!["NotFound".to_string()],
        },
    ];
    // 4. Every method generated directly from parsed `fos.lease@1` Nerve AST.
    for svc in &lease_iface.services {
        for m in &svc.methods {
            let held = if m.name == "revoke" {
                hold_lease_revoke
            } else {
                true
            };
            let req = if m.requires.is_empty() {
                "none".to_string()
            } else {
                m.requires
                    .iter()
                    .map(|r| format!("{}:{}({})", r.param, r.kind, r.right))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let doc_line = m
                .doc
                .first()
                .cloned()
                .unwrap_or_else(|| format!("Nerve method {}.{}", lease_iface.name, m.name));
            out.push(CommandSpec {
                path: vec!["lease".to_string(), m.name.clone()],
                interface: format!("{}@{}", lease_iface.name, lease_iface.major),
                method: m.name.clone(),
                summary: doc_line,
                effect: m.effect.map_or("R0", |e| e.as_str()).to_string(),
                requires: req,
                idempotency: if m.idempotency_key {
                    "key".to_string()
                } else {
                    "natural".to_string()
                },
                dry_run: m.dry_run,
                paged: matches!(m.ret, TypeExpr::Page(_)),
                local_r0_discovery: false,
                visible: true,
                held,
                tier: m.tier.clone().unwrap_or_else(|| "core".to_string()),
                errors: m.errors.clone(),
            });
        }
    }
    // 5. Foreign-text inspection helper command (for `fos-oiu` piped envelope wrapping).
    out.push(CommandSpec {
        path: vec!["lease".to_string(), "inspect-foreign".to_string()],
        interface: "fos.lease@1".to_string(),
        method: "inspect_foreign".to_string(),
        summary: "Wrap external text in a single D.3 untrusted envelope without decoration"
            .to_string(),
        effect: "R0".to_string(),
        requires: "none".to_string(),
        idempotency: "natural".to_string(),
        dry_run: false,
        paged: false,
        local_r0_discovery: false,
        visible: true,
        held: true,
        tier: "core".to_string(),
        errors: vec![],
    });
    // 6. Invisible privileged command (omitted unless caller holds admin reachability).
    out.push(CommandSpec {
        path: vec!["secret".to_string(), "reveal".to_string()],
        interface: "fos.secret@1".to_string(),
        method: "reveal".to_string(),
        summary: "Reveal vaulted secret material under R3 control.admin approval".to_string(),
        effect: "R3".to_string(),
        requires: "vault:secret(reveal)".to_string(),
        idempotency: "key".to_string(),
        dry_run: true,
        paged: false,
        local_r0_discovery: false,
        visible: include_secret_admin,
        held: include_secret_admin,
        tier: "extended".to_string(),
        errors: vec![
            "PermissionDenied".to_string(),
            "ApprovalRequired".to_string(),
        ],
    });
    out
}

impl FosRuntime {
    pub fn from_lease_nerve(
        lease_src: &str,
        embedding: &str,
        narrow_clearance: bool,
        include_secret_admin: bool,
    ) -> Result<Self, String> {
        let iface = parse_and_validate(lease_src).map_err(|e| format!("{e:?}"))?;
        let commands = build_command_tree(&iface, include_secret_admin, !narrow_clearance);
        let leases = vec![
            LeaseItem {
                id: "ls_7f3a".to_string(),
                target: "obj_16".to_string(),
                holder: "agent/BlueLake".to_string(),
                token: 41,
                expires: "2027-03-02T10:30:00Z".to_string(),
                path: "crates/net/src/lib.rs".to_string(),
                reason: "FOS-101 socket refactor".to_string(),
            },
            LeaseItem {
                id: "ls_7f41".to_string(),
                target: "obj_24".to_string(),
                holder: "agent/RedFern".to_string(),
                token: 12,
                expires: "2027-03-02T10:05:00Z".to_string(),
                path: "crates/frame/src/mm.rs".to_string(),
                reason: "FOS-102 page allocator".to_string(),
            },
            LeaseItem {
                id: "ls_7f55".to_string(),
                target: "obj_31".to_string(),
                holder: "agent/AmberRidge".to_string(),
                token: 9_007_199_254_740_993,
                expires: "2027-03-02T11:00:00Z".to_string(),
                path: "crates/tools/fos/src/main.rs".to_string(),
                reason: "FOS-103 CLI wide-int check".to_string(),
            },
        ];
        Ok(Self {
            embedding: embedding.to_string(),
            principal: "agent/BlueStork".to_string(),
            session: "ses_g1_01".to_string(),
            zone: "zone_dev_01".to_string(),
            policy_epoch: "pe_2026_12_14".to_string(),
            narrow_clearance,
            projection_gen: 1,
            projection_seq: 10,
            commands,
            leases,
            mutations: 0,
            idempotency_log: BTreeMap::new(),
        })
    }

    pub fn execute(&mut self, args: &[String], foreign_stdin: Option<&str>) -> FosReply {
        // Parse standard flags without ever reading a TTY/prompt in robot mode.
        let mut format = OutputFormat::Toon; // Robot mode default (§23.4)
        let mut meta_full = false;
        let mut dry_run = false;
        let mut uncounted = false;
        let mut limit: Option<usize> = None;
        let mut cursor: Option<String> = None;
        let mut fields: Option<BTreeSet<String>> = None;
        let mut min_anchor: Option<String> = None;
        let mut catch_up_to: Option<u64> = None;
        let mut idempotency_key: Option<String> = None;
        let mut rel_path: Option<String> = None;
        let mut reason_arg: Option<String> = None;
        let mut expected_token: Option<u64> = None;
        let mut stale_authority = false;
        let mut simulate_lost_reply = false;
        let mut socket_path: Option<String> = None;
        let mut positional: Vec<String> = Vec::new();
        let mut unknown_flags: Vec<String> = Vec::new();
        let mut forbidden_flag: Option<String> = None;

        let mut i = 0usize;
        while i < args.len() {
            let a = &args[i];
            match a.as_str() {
                "--force" | "--yes" => {
                    forbidden_flag = Some(a.clone());
                }
                "--format" => {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        return self.err_reply(
                            2,
                            "USAGE_ERROR",
                            "usage",
                            "missing value after --format",
                            "cli.flags",
                            "none",
                            false,
                            "Pass --format toon, --format json, or --format human",
                            format,
                            meta_full,
                        );
                    };
                    match OutputFormat::parse(v) {
                        Ok(f) => format = f,
                        Err(msg) => {
                            return self.err_reply(
                                2,
                                "USAGE_ERROR",
                                "usage",
                                &msg,
                                "cli.flags",
                                "none",
                                false,
                                "Use --format toon|json|human",
                                format,
                                meta_full,
                            );
                        }
                    }
                }
                "--meta" => {
                    i += 1;
                    match args.get(i).map(String::as_str) {
                        Some("full") => meta_full = true,
                        Some("compact") => meta_full = false,
                        _ => {
                            return self.err_reply(
                                2,
                                "USAGE_ERROR",
                                "usage",
                                "invalid --meta value (expected compact|full)",
                                "cli.flags",
                                "none",
                                false,
                                "Pass --meta compact or --meta full",
                                format,
                                meta_full,
                            );
                        }
                    }
                }
                "--dry-run" => dry_run = true,
                "--uncounted" => uncounted = true,
                "--stale-authority" => stale_authority = true,
                "--simulate-lost-reply" => simulate_lost_reply = true,
                "--limit" => {
                    i += 1;
                    let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                        return self.err_reply(
                            2,
                            "USAGE_ERROR",
                            "usage",
                            "invalid integer for --limit",
                            "cli.flags",
                            "none",
                            false,
                            "Pass a non-negative integer to --limit",
                            format,
                            meta_full,
                        );
                    };
                    limit = Some(v);
                }
                "--cursor" => {
                    i += 1;
                    cursor = args.get(i).cloned();
                }
                "--fields" => {
                    i += 1;
                    if let Some(v) = args.get(i) {
                        fields = Some(v.split(',').map(|s| s.trim().to_string()).collect());
                    }
                }
                "--min-anchor" => {
                    i += 1;
                    min_anchor = args.get(i).cloned();
                }
                "--catch-up-to" => {
                    i += 1;
                    catch_up_to = args.get(i).and_then(|s| s.parse::<u64>().ok());
                }
                "--idempotency-key" => {
                    i += 1;
                    idempotency_key = args.get(i).cloned();
                }
                "--path" => {
                    i += 1;
                    rel_path = args.get(i).cloned();
                }
                "--reason" => {
                    i += 1;
                    reason_arg = args.get(i).cloned();
                }
                "--expected-token" => {
                    i += 1;
                    expected_token = args.get(i).and_then(|s| s.parse::<u64>().ok());
                }
                "--socket" => {
                    i += 1;
                    socket_path = args.get(i).cloned();
                }
                flag if flag.starts_with("--") => {
                    unknown_flags.push(flag.to_string());
                }
                pos => positional.push(pos.to_string()),
            }
            i += 1;
        }

        // D.5: Never allow `--force` or `--yes` (authority never comes from a CLI flag).
        if let Some(flag) = forbidden_flag {
            return self.err_reply(
                2,
                "FORBIDDEN_FLAG",
                "usage",
                &format!(
                    "flag `{flag}` does not exist in fos; authority comes from capabilities or approvals"
                ),
                "cli.flags",
                "none",
                false,
                "Inspect held rights with `fos capabilities` instead",
                format,
                meta_full,
            );
        }

        // §23.4: Unknown write selector / flag MUST fail with usage error, zero dispatch, and zero hidden suggestions!
        if !unknown_flags.is_empty() {
            return self.err_reply(
                2,
                "USAGE_ERROR",
                "usage",
                &format!(
                    "unrecognized option `{}`; selectors and write flags are never auto-corrected",
                    unknown_flags[0]
                ),
                "cli.flags",
                "none",
                false,
                "Run `fos robot-docs guide` to inspect allowed flags",
                format,
                meta_full,
            );
        }

        if positional.is_empty() {
            return self.err_reply(
                2,
                "USAGE_ERROR",
                "usage",
                "missing command noun",
                "cli.dispatch",
                "none",
                false,
                "Run `fos capabilities` or `fos robot-docs guide`",
                format,
                meta_full,
            );
        }

        // §23.4 Strict intent correction:
        // ONLY auto-correct unique edit-distance-1 typo of a PUBLIC LOCAL R0 discovery command!
        let mut warnings: Vec<String> = Vec::new();
        if positional.len() == 1 {
            let cmd = &positional[0];
            let exact_exists = self
                .commands
                .iter()
                .any(|c| c.visible && c.path.len() == 1 && c.path[0] == *cmd);
            if !exact_exists {
                let discovery_candidates: Vec<&str> = ["capabilities", "robot-docs"]
                    .into_iter()
                    .filter(|cand| edit_distance(cmd, cand) == 1)
                    .collect();
                if discovery_candidates.len() == 1 {
                    let target = discovery_candidates[0];
                    warnings.push(format!(
                        "intent_corrected: `{cmd}` -> `{target}` (edit-distance-1 public local R0 discovery)"
                    ));
                    if target == "robot-docs" {
                        positional = vec!["robot-docs".to_string(), "guide".to_string()];
                    } else {
                        positional = vec![target.to_string()];
                    }
                }
            }
        }

        let cmd_key = positional.join(" ");
        match cmd_key.as_str() {
            "capabilities" => self.handle_capabilities(format, meta_full, warnings),
            "robot-docs guide" | "robot-docs" => {
                self.handle_robot_docs(format, meta_full, warnings)
            }
            "situation" => self.handle_situation(format, meta_full, min_anchor, catch_up_to),
            "memory proof show" => self.handle_memory_proof_show(format, meta_full),
            "lease list" => self.handle_lease_list(
                format,
                meta_full,
                limit,
                cursor,
                uncounted,
                fields,
                min_anchor,
                catch_up_to,
            ),
            "lease show" => self.handle_lease_show(format, meta_full, fields),
            "lease inspect-foreign" => {
                self.handle_inspect_foreign(format, meta_full, foreign_stdin.unwrap_or(""))
            }
            "lease acquire" => self.handle_lease_acquire(
                format,
                meta_full,
                dry_run,
                rel_path.as_deref().unwrap_or("src/net"),
                reason_arg.as_deref().unwrap_or("FOS-G1"),
                idempotency_key.as_deref(),
                stale_authority,
                simulate_lost_reply,
                socket_path.as_deref(),
            ),
            "lease revoke" => self.handle_lease_revoke(
                format,
                meta_full,
                dry_run,
                expected_token.unwrap_or(41),
                idempotency_key.as_deref(),
                stale_authority,
            ),
            _ => {
                // CRITICAL §23.4 negative control (`fos-ncc`):
                // NEVER disclose invisible commands or suggest hidden commands!
                let safe_visible: Vec<String> = self
                    .commands
                    .iter()
                    .filter(|c| c.visible && edit_distance(&cmd_key, &c.key()) <= 2)
                    .map(CommandSpec::cli_form)
                    .collect();
                let fix = if safe_visible.is_empty() {
                    "Run `fos capabilities` to list reachable commands".to_string()
                } else {
                    format!("Did you mean one of: {}", safe_visible.join(", "))
                };
                self.err_reply(
                    2,
                    "USAGE_ERROR",
                    "usage",
                    "unknown or unreachable command; nothing was dispatched",
                    "cli.dispatch",
                    "none",
                    false,
                    &fix,
                    format,
                    meta_full,
                )
            }
        }
    }

    fn build_meta(
        &self,
        schema: &str,
        anchor: &str,
        page: Option<JsonValue>,
        causal_covered: Option<bool>,
        meta_full: bool,
        data: &JsonValue,
    ) -> JsonValue {
        let mut entries = vec![
            ("schema", jstr(schema)),
            ("request_id", jstr("rq_g1_01")),
            ("anchor", jstr(anchor)),
            ("embedding", jstr(&self.embedding)),
            (
                "mediation",
                jobj(vec![(
                    "leases",
                    jstr(if self.embedding == "Hosted" {
                        "COOPERATIVE_GATE"
                    } else {
                        "BROKERED_EFFECTS"
                    }),
                )]),
            ),
        ];
        if let Some(p) = page {
            entries.push(("page", p));
        }
        if let Some(cc) = causal_covered {
            entries.push(("causal_covered", JsonValue::Bool(cc)));
        }
        if meta_full {
            entries.push(("principal", jstr(&self.principal)));
            entries.push(("session", jstr(&self.session)));
            entries.push(("zone", jstr(&self.zone)));
            entries.push(("policy_epoch", jstr(&self.policy_epoch)));
            entries.push(("trace_id", jstr("tr_g1_0001")));
            entries.push((
                "data_sha256",
                jstr(&sha256_hex(data.to_canonical_string().as_bytes())),
            ));
        }
        jobj(entries)
    }

    #[allow(clippy::too_many_arguments)]
    fn ok_reply(
        &self,
        schema: &str,
        anchor: &str,
        data: JsonValue,
        page: Option<JsonValue>,
        causal_covered: Option<bool>,
        warnings: Vec<String>,
        commands: Vec<JsonValue>,
        format: OutputFormat,
        meta_full: bool,
        dispatched: bool,
    ) -> FosReply {
        let meta = self.build_meta(schema, anchor, page, causal_covered, meta_full, &data);
        let env = jobj(vec![
            ("ok", JsonValue::Bool(true)),
            ("tool_version", jstr(FOS_TOOL_VERSION)),
            ("data", data),
            ("meta", meta),
            (
                "warnings",
                JsonValue::Array(warnings.into_iter().map(|w| jstr(&w)).collect()),
            ),
            ("commands", JsonValue::Array(commands)),
        ]);
        let rendered = render_envelope(&env, format);
        FosReply {
            exit_code: 0,
            envelope: env,
            rendered,
            format,
            dispatched,
            mutations: self.mutations,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn err_reply(
        &self,
        exit_code: u8,
        code: &str,
        class: &str,
        what: &str,
        where_: &str,
        wrote: &str,
        retryable: bool,
        fix: &str,
        format: OutputFormat,
        meta_full: bool,
    ) -> FosReply {
        let data = JsonValue::Null;
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        let meta = self.build_meta("fos.error.v1", &anchor, None, None, meta_full, &data);
        let err_obj = jobj(vec![
            ("code", jstr(code)),
            ("class", jstr(class)),
            ("message", jstr(what)),
            ("where", jstr(where_)),
            ("wrote", jstr(wrote)),
            ("retryable", JsonValue::Bool(retryable)),
            ("fix", jstr(fix)),
            ("safe_alternative", jstr("fos capabilities")),
        ]);
        let env = jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("tool_version", jstr(FOS_TOOL_VERSION)),
            ("data", data),
            ("meta", meta),
            ("warnings", JsonValue::Array(vec![])),
            (
                "commands",
                JsonValue::Array(vec![jobj(vec![
                    ("command", jstr("fos capabilities")),
                    ("rationale", jstr("Inspect reachable methods")),
                    ("effect", jstr("R0")),
                    ("destructive", JsonValue::Bool(false)),
                ])]),
            ),
            ("error", err_obj),
        ]);
        let rendered = render_envelope(&env, format);
        FosReply {
            exit_code,
            envelope: env,
            rendered,
            format,
            dispatched: false,
            mutations: self.mutations,
        }
    }

    fn check_causal_cut(
        &self,
        min_anchor: Option<&str>,
        catch_up_to: Option<u64>,
        format: OutputFormat,
        meta_full: bool,
    ) -> Result<(String, bool), FosReply> {
        let effective_seq = catch_up_to
            .unwrap_or(self.projection_seq)
            .max(self.projection_seq);
        let observed = format_anchor(self.projection_gen, effective_seq);
        let Some(req_raw) = min_anchor else {
            return Ok((observed, true));
        };
        let (req_gen, req_seq) = match parse_anchor(req_raw) {
            Ok(v) => v,
            Err(msg) => {
                return Err(self.err_reply(
                    2,
                    "INVALID_ANCHOR",
                    "usage",
                    &msg,
                    "cli.min_anchor",
                    "none",
                    false,
                    "Provide --min-anchor a_<gen>_<seq>",
                    format,
                    meta_full,
                ));
            }
        };
        if req_gen != self.projection_gen {
            return Err(self.err_reply(
                5,
                "INCOMPARABLE_ANCHOR",
                "conflict",
                &format!(
                    "requested lineage gen={req_gen} is incomparable with projection gen={}",
                    self.projection_gen
                ),
                "cli.causal_read",
                "none",
                false,
                "Re-read current anchor from authoritative owner before retrying",
                format,
                meta_full,
            ));
        }
        if req_seq > effective_seq {
            let lag = req_seq - effective_seq;
            let anchor = format_anchor(self.projection_gen, effective_seq);
            let data = jobj(vec![
                ("observed_anchor", jstr(&anchor)),
                ("required_min_anchor", jstr(req_raw)),
                ("lag_steps", JsonValue::Int(lag as i64)),
                ("causal_covered", JsonValue::Bool(false)),
            ]);
            let meta = self.build_meta(
                "fos.causal.lag.v1",
                &anchor,
                None,
                Some(false),
                meta_full,
                &data,
            );
            let err_obj = jobj(vec![
                ("code", jstr("PROJECTION_LAG")),
                ("class", jstr("retry_after_wait")),
                (
                    "message",
                    jstr(&format!(
                        "projection cut {anchor} lags behind required --min-anchor {req_raw} by {lag} steps"
                    )),
                ),
                ("where", jstr("cli.causal_read")),
                ("wrote", jstr("none")),
                ("retryable", JsonValue::Bool(true)),
                (
                    "fix",
                    jstr(&format!("Retry after catch-up with --min-anchor {req_raw}")),
                ),
                ("safe_alternative", jstr("fos situation")),
            ]);
            let env = jobj(vec![
                ("ok", JsonValue::Bool(false)),
                ("tool_version", jstr(FOS_TOOL_VERSION)),
                ("data", data),
                ("meta", meta),
                ("warnings", JsonValue::Array(vec![])),
                ("commands", JsonValue::Array(vec![])),
                ("error", err_obj),
            ]);
            let rendered = render_envelope(&env, format);
            return Err(FosReply {
                exit_code: 6, // Appendix D.2: retry-after-wait
                envelope: env,
                rendered,
                format,
                dispatched: false,
                mutations: self.mutations,
            });
        }
        Ok((observed, true))
    }

    fn handle_capabilities(
        &self,
        format: OutputFormat,
        meta_full: bool,
        warnings: Vec<String>,
    ) -> FosReply {
        // D.6: Omit unreachable commands completely; reachable-but-unheld show `held: false`.
        let entries: Vec<JsonValue> = self
            .commands
            .iter()
            .filter(|c| c.visible)
            .map(|c| {
                jobj(vec![
                    ("interface", jstr(&c.interface)),
                    ("method", jstr(&c.method)),
                    ("summary", jstr(&c.summary)),
                    ("effect", jstr(&c.effect)),
                    ("requires", jstr(&c.requires)),
                    ("held", JsonValue::Bool(c.held)),
                    ("idempotency", jstr(&c.idempotency)),
                    ("dry_run", JsonValue::Bool(c.dry_run)),
                    ("paged", JsonValue::Bool(c.paged)),
                    ("cli", jstr(&c.cli_form())),
                    ("tier", jstr(&c.tier)),
                ])
            })
            .collect();
        let data = jobj(vec![
            ("contract", jstr("appendix-d.v1")),
            (
                "formats",
                JsonValue::Array(vec![jstr("toon"), jstr("json"), jstr("human")]),
            ),
            (
                "noun_catalog_count",
                JsonValue::Int(V1_TOP_LEVEL_NOUNS.len() as i64),
            ),
            ("principal", jstr(&self.principal)),
            ("session", jstr(&self.session)),
            ("zone", jstr(&self.zone)),
            ("policy_epoch", jstr(&self.policy_epoch)),
            ("methods", JsonValue::Array(entries)),
        ]);
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        self.ok_reply(
            "fos.capabilities.v1",
            &anchor,
            data,
            None,
            None,
            warnings,
            vec![],
            format,
            meta_full,
            true,
        )
    }

    fn handle_robot_docs(
        &self,
        format: OutputFormat,
        meta_full: bool,
        warnings: Vec<String>,
    ) -> FosReply {
        let visible_clis: Vec<JsonValue> = self
            .commands
            .iter()
            .filter(|c| c.visible)
            .map(|c| jstr(&c.cli_form()))
            .collect();
        let data = jobj(vec![
            ("guide_version", jstr("1.0")),
            ("default_robot_format", jstr("toon")),
            ("reads_tty_in_robot_mode", JsonValue::Bool(false)),
            ("visible_commands", JsonValue::Array(visible_clis)),
            (
                "standard_flags",
                JsonValue::Array(vec![
                    jstr("--format"),
                    jstr("--fields"),
                    jstr("--limit"),
                    jstr("--cursor"),
                    jstr("--min-anchor"),
                    jstr("--meta"),
                    jstr("--dry-run"),
                    jstr("--idempotency-key"),
                ]),
            ),
        ]);
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        self.ok_reply(
            "fos.robot_docs.guide.v1",
            &anchor,
            data,
            None,
            None,
            warnings,
            vec![],
            format,
            meta_full,
            true,
        )
    }

    fn handle_situation(
        &self,
        format: OutputFormat,
        meta_full: bool,
        min_anchor: Option<String>,
        catch_up_to: Option<u64>,
    ) -> FosReply {
        let (anchor, covered) =
            match self.check_causal_cut(min_anchor.as_deref(), catch_up_to, format, meta_full) {
                Ok(v) => v,
                Err(r) => return r,
            };
        // Plan §23.4 / §14.7 G1 audit-volatile posture until native witnessd lands at G2.
        let data = jobj(vec![
            ("principal", jstr(&self.principal)),
            ("session", jstr(&self.session)),
            ("zone", jstr(&self.zone)),
            ("audit_posture", jstr("audit-volatile")),
            (
                "durable_anchor",
                jobj(vec![
                    ("state", jstr("Unknown")),
                    ("reason", jstr("native_witness_due_at_g2")),
                ]),
            ),
        ]);
        self.ok_reply(
            "fos.situation.show.v1",
            &anchor,
            data,
            None,
            Some(covered),
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }

    fn handle_memory_proof_show(&self, format: OutputFormat, meta_full: bool) -> FosReply {
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        let data = jobj(vec![
            ("command_binding", jstr("fos.memory.proof_show")),
            ("nested_depth", JsonValue::Int(3)),
            (
                "proof_state",
                jobj(vec![
                    ("state", jstr("Known")),
                    ("value", jstr("verified-anchor")),
                ]),
            ),
        ]);
        self.ok_reply(
            "fos.memory.proof.show.v1",
            &anchor,
            data,
            None,
            None,
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_lease_list(
        &self,
        format: OutputFormat,
        meta_full: bool,
        limit: Option<usize>,
        cursor: Option<String>,
        uncounted: bool,
        fields: Option<BTreeSet<String>>,
        min_anchor: Option<String>,
        catch_up_to: Option<u64>,
    ) -> FosReply {
        let (anchor, covered) =
            match self.check_causal_cut(min_anchor.as_deref(), catch_up_to, format, meta_full) {
                Ok(v) => v,
                Err(r) => return r,
            };
        let start: usize = match cursor.as_deref() {
            None => 0,
            Some(c) => match c.strip_prefix("cur_").and_then(|n| n.parse::<usize>().ok()) {
                Some(idx) if idx <= self.leases.len() => idx,
                _ => {
                    return self.err_reply(
                        2,
                        "INVALID_CURSOR",
                        "usage",
                        "malformed or out-of-range continuation cursor",
                        "lease.list",
                        "none",
                        false,
                        "Re-run `fos lease list` without --cursor",
                        format,
                        meta_full,
                    );
                }
            },
        };
        let take = limit.unwrap_or(self.leases.len());
        let end = (start + take).min(self.leases.len());
        let slice = &self.leases[start..end];
        let truncated = end < self.leases.len();
        let next_cursor = if truncated {
            jstr(&format!("cur_{end}"))
        } else {
            JsonValue::Null
        };

        let include_path = fields.as_ref().is_some_and(|f| f.contains("path"));
        let include_reason = fields.as_ref().is_some_and(|f| f.contains("reason"));

        let rows: Vec<JsonValue> = slice
            .iter()
            .map(|ls| {
                let holder = if self.narrow_clearance {
                    jobj(vec![
                        ("state", jstr("Withheld")),
                        ("how", jstr("requires lease(audit) clearance")),
                    ])
                } else {
                    jobj(vec![("state", jstr("Known")), ("value", jstr(&ls.holder))])
                };
                let mut m = vec![
                    ("id", jstr(&ls.id)),
                    ("target", jstr(&ls.target)),
                    ("holder", holder),
                    ("token", jstr(&ls.token.to_string())),
                    ("expires", jstr(&ls.expires)),
                ];
                if include_path {
                    m.push(("path", wrap_foreign_text("lease.path", &ls.path)));
                }
                if include_reason {
                    m.push(("reason", wrap_foreign_text("lease.reason", &ls.reason)));
                }
                jobj(m)
            })
            .collect();

        // `fos-63h`: Uncounted truncated listing MUST report exact returned count,
        // `Unknown` total (never omitted, never faked as returned), and usable continuation cursor!
        let total_val = if uncounted {
            jobj(vec![
                ("state", jstr("Unknown")),
                ("reason", jstr("uncounted_listing")),
            ])
        } else {
            JsonValue::Int(self.leases.len() as i64)
        };
        let page = jobj(vec![
            ("returned", JsonValue::Int(rows.len() as i64)),
            ("total", total_val),
            ("truncated", JsonValue::Bool(truncated)),
            ("cursor", next_cursor),
        ]);
        let commands = if let Some(first) = slice.first() {
            vec![jobj(vec![
                ("command", jstr(&format!("fos lease show {}", first.id))),
                ("rationale", jstr("Inspect one lease")),
                ("effect", jstr("R0")),
                ("destructive", JsonValue::Bool(false)),
            ])]
        } else {
            vec![]
        };
        self.ok_reply(
            "fos.lease.list.v1",
            &anchor,
            jobj(vec![("leases", JsonValue::Array(rows))]),
            Some(page),
            Some(covered),
            vec![],
            commands,
            format,
            meta_full,
            true,
        )
    }

    fn handle_lease_show(
        &self,
        format: OutputFormat,
        meta_full: bool,
        _fields: Option<BTreeSet<String>>,
    ) -> FosReply {
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        let first = &self.leases[0];
        let data = jobj(vec![
            ("id", jstr(&first.id)),
            ("target", jstr(&first.target)),
            ("token", jstr(&first.token.to_string())),
            ("expires", jstr(&first.expires)),
        ]);
        self.ok_reply(
            "fos.lease.show.v1",
            &anchor,
            data,
            None,
            None,
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }

    fn handle_inspect_foreign(
        &self,
        format: OutputFormat,
        meta_full: bool,
        foreign_raw: &str,
    ) -> FosReply {
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        let data = jobj(vec![
            ("foreign", wrap_foreign_text("stdin.external", foreign_raw)),
            ("byte_len", JsonValue::Int(foreign_raw.len() as i64)),
        ]);
        self.ok_reply(
            "fos.lease.inspect_foreign.v1",
            &anchor,
            data,
            None,
            None,
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_lease_acquire(
        &mut self,
        format: OutputFormat,
        meta_full: bool,
        dry_run: bool,
        rel_path: &str,
        reason: &str,
        idempotency_key: Option<&str>,
        stale_authority: bool,
        simulate_lost_reply: bool,
        socket_path: Option<&str>,
    ) -> FosReply {
        if stale_authority {
            return self.err_reply(
                4,
                "STALE_AUTHORITY",
                "denied",
                "caller capability generation was revoked prior to dispatch",
                "lease.acquire",
                "none",
                false,
                "Refresh session delegation before acquiring lease",
                format,
                meta_full,
            );
        }
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        if dry_run {
            let data = jobj(vec![
                ("dry_run", JsonValue::Bool(true)),
                ("effect_class", jstr("R1")),
                ("planned_path", jstr(rel_path)),
                ("warden_decision", jstr("Allow")),
                ("mutations", JsonValue::Int(self.mutations as i64)),
            ]);
            return self.ok_reply(
                "fos.lease.acquire.dry_run.v1",
                &anchor,
                data,
                None,
                None,
                vec![],
                vec![],
                format,
                meta_full,
                true,
            );
        }

        // Real Hosted Unix-domain socket exercise when `--socket` is provided (fail-closed, C8).
        if let Some(sock) = socket_path {
            let sock_p = Path::new(sock).to_path_buf();
            let listener = match UnixListener::bind(&sock_p) {
                Ok(l) => l,
                Err(e) => {
                    return self.err_reply(
                        6,
                        "HOSTED_TRANSPORT_ERROR",
                        "retry_after_wait",
                        &format!("failed to bind hosted unix socket: {e}"),
                        "lease.acquire",
                        "none",
                        true,
                        "Provide a fresh writable --socket path in a temp directory",
                        format,
                        meta_full,
                    );
                }
            };
            let server = thread::spawn(move || -> Result<(), String> {
                let (stream, _) = listener
                    .accept()
                    .map_err(|e| format!("accept failed: {e}"))?;
                let mut reader = BufReader::new(
                    stream
                        .try_clone()
                        .map_err(|e| format!("clone failed: {e}"))?,
                );
                let mut line = String::new();
                reader
                    .read_line(&mut line)
                    .map_err(|e| format!("read failed: {e}"))?;
                let req = parse_json(line.trim()).map_err(|e| format!("{e:?}"))?;
                let mut transport = LabTransport::with_embedding("Hosted");
                let resp = transport.call(&req)?;
                let mut writer = stream;
                writer
                    .write_all(format!("{}\n", resp.to_canonical_string()).as_bytes())
                    .map_err(|e| format!("write failed: {e}"))?;
                Ok(())
            });
            let req = jobj(vec![
                ("method", jstr("acquire")),
                ("surface", jstr("cli")),
                ("principal", jstr(&self.principal)),
                ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
                (
                    "args",
                    jobj(vec![
                        ("rel_path", jstr(rel_path)),
                        ("ttl", jstr("30m")),
                        ("reason", jstr(reason)),
                        (
                            "idempotency_key",
                            jstr(idempotency_key.unwrap_or("cli-hosted-1")),
                        ),
                    ]),
                ),
            ]);
            let roundtrip: Result<(), String> = (|| {
                let mut client =
                    UnixStream::connect(&sock_p).map_err(|e| format!("connect failed: {e}"))?;
                client
                    .write_all(format!("{}\n", req.to_canonical_string()).as_bytes())
                    .map_err(|e| format!("client write failed: {e}"))?;
                let mut reply_line = String::new();
                let mut reader = BufReader::new(client);
                reader
                    .read_line(&mut reply_line)
                    .map_err(|e| format!("client read failed: {e}"))?;
                let parsed = parse_json(reply_line.trim())
                    .map_err(|e| format!("invalid hosted reply: {e:?}"))?;
                if parsed.get("ok").and_then(JsonValue::as_bool) != Some(true)
                    || parsed
                        .get("data")
                        .and_then(|d| d.get("id"))
                        .and_then(JsonValue::as_str)
                        .is_none()
                {
                    return Err(format!(
                        "hosted transport rejected acquire request: {}",
                        reply_line.trim()
                    ));
                }
                Ok(())
            })();
            let server_res = server
                .join()
                .map_err(|_| "hosted socket thread panicked".to_string())
                .and_then(|inner| inner);
            if let Err(err) = roundtrip.and(server_res) {
                return self.err_reply(
                    6,
                    "HOSTED_TRANSPORT_ERROR",
                    "retry_after_wait",
                    &err,
                    "lease.acquire",
                    "unknown",
                    true,
                    "Retry with the same --idempotency-key",
                    format,
                    meta_full,
                );
            }
        }

        let fp = format!("{rel_path}|{reason}");
        if let Some(key) = idempotency_key
            && let Some((orig_fp, tok, id)) = self.idempotency_log.get(key)
        {
            if orig_fp != &fp {
                return self.err_reply(
                    5,
                    "IDEMPOTENCY_CONFLICT",
                    "conflict",
                    "idempotency key was already committed with different parameters",
                    "lease.acquire",
                    "none",
                    false,
                    "Use a fresh --idempotency-key for a distinct request",
                    format,
                    meta_full,
                );
            }
            let data = jobj(vec![
                ("id", jstr(id)),
                ("token", jstr(&tok.to_string())),
                ("replayed", JsonValue::Bool(true)),
                ("mutations", JsonValue::Int(self.mutations as i64)),
            ]);
            return self.ok_reply(
                "fos.lease.acquire.v1",
                &anchor,
                data,
                None,
                None,
                vec![],
                vec![],
                format,
                meta_full,
                true,
            );
        }

        // Perform exactly one live mutation!
        self.mutations += 1;
        self.projection_seq += 1;
        let tok = 100 + self.mutations as u64;
        let id = format!("ls_live_{}", self.mutations);
        self.leases.push(LeaseItem {
            id: id.clone(),
            target: format!("obj_{}", 40 + self.mutations),
            holder: self.principal.clone(),
            token: tok,
            expires: "2027-03-02T12:00:00Z".to_string(),
            path: rel_path.to_string(),
            reason: reason.to_string(),
        });
        if let Some(key) = idempotency_key {
            self.idempotency_log
                .insert(key.to_string(), (fp, tok, id.clone()));
        }

        if simulate_lost_reply {
            return self.err_reply(
                6,
                "REPLY_LOST_UNKNOWN",
                "retry_after_wait",
                "reply was lost after commit; outcome is Unknown until retried with same idempotency key",
                "lease.acquire",
                "unknown",
                true,
                &format!(
                    "Retry with the same --idempotency-key {}",
                    idempotency_key.unwrap_or("<key>")
                ),
                format,
                meta_full,
            );
        }

        let new_anchor = format_anchor(self.projection_gen, self.projection_seq);
        let data = jobj(vec![
            ("id", jstr(&id)),
            ("token", jstr(&tok.to_string())),
            ("replayed", JsonValue::Bool(false)),
            ("mutations", JsonValue::Int(self.mutations as i64)),
        ]);
        self.ok_reply(
            "fos.lease.acquire.v1",
            &new_anchor,
            data,
            None,
            None,
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }

    fn handle_lease_revoke(
        &mut self,
        format: OutputFormat,
        meta_full: bool,
        dry_run: bool,
        expected_token: u64,
        _idempotency_key: Option<&str>,
        stale_authority: bool,
    ) -> FosReply {
        if self.narrow_clearance || stale_authority {
            return self.err_reply(
                4,
                "PERMISSION_DENIED",
                "denied",
                "caller lacks lease(revoke) authority",
                "lease.revoke",
                "none",
                false,
                "Check held rights with `fos capabilities`",
                format,
                meta_full,
            );
        }
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        if dry_run {
            let data = jobj(vec![
                ("dry_run", JsonValue::Bool(true)),
                ("effect_class", jstr("R2")),
                ("expected_token", jstr(&expected_token.to_string())),
                ("warden_decision", jstr("RequireApproval")),
                ("mutations", JsonValue::Int(self.mutations as i64)),
            ]);
            return self.ok_reply(
                "fos.lease.revoke.dry_run.v1",
                &anchor,
                data,
                None,
                None,
                vec![],
                vec![],
                format,
                meta_full,
                true,
            );
        }
        if expected_token != 41 {
            return self.err_reply(
                5,
                "STALE_FENCE",
                "conflict",
                "expected fencing token does not match current lease generation",
                "lease.revoke",
                "none",
                false,
                "Read current token with `fos lease list`",
                format,
                meta_full,
            );
        }
        self.mutations += 1;
        self.projection_seq += 1;
        let new_anchor = format_anchor(self.projection_gen, self.projection_seq);
        let data = jobj(vec![
            ("previous", jstr("41")),
            ("advanced", jstr("42")),
            ("handoff", jstr("Ready")),
        ]);
        self.ok_reply(
            "fos.lease.revoke.v1",
            &new_anchor,
            data,
            None,
            None,
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }
}

// ---------------------------------------------------------------------------
// Independent Renderers: TOON, JSON, Human (three projections of ONE value)
// ---------------------------------------------------------------------------

fn toon_scalar(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "null".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Str(s) => {
            let needs_quote = s.is_empty()
                || s.contains(':')
                || s.contains(',')
                || s.contains('\n')
                || s.contains('\r')
                || s.contains('"')
                || s.chars().all(|c| c.is_ascii_digit());
            if needs_quote {
                JsonValue::Str(s.clone()).to_canonical_string()
            } else {
                s.clone()
            }
        }
        other => other.to_canonical_string(),
    }
}

fn render_toon_obj(map: &BTreeMap<String, JsonValue>, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for (k, v) in map {
        match v {
            JsonValue::Object(sub) => {
                out.push_str(&format!("{pad}{k}:\n"));
                render_toon_obj(sub, indent + 2, out);
            }
            JsonValue::Array(items) => {
                let has_nested_foreign = items
                    .iter()
                    .any(|it| it.get("path").is_some() || it.get("reason").is_some());
                if k == "leases" && !items.is_empty() && !has_nested_foreign {
                    out.push_str(&format!(
                        "{pad}leases[{}]{{id,target,holder_state,holder_value,token,expires}}:\n",
                        items.len()
                    ));
                    for item in items {
                        let id = item
                            .get("id")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let target = item
                            .get("target")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let h_state = item
                            .get("holder")
                            .and_then(|h| h.get("state"))
                            .map_or_else(|| "Unknown".to_string(), toon_scalar);
                        let h_val = if h_state == "Known" {
                            item.get("holder")
                                .and_then(|h| h.get("value"))
                                .map_or_else(|| "null".to_string(), toon_scalar)
                        } else {
                            "null".to_string()
                        };
                        let tok = item
                            .get("token")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let exp = item
                            .get("expires")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        out.push_str(&format!(
                            "{pad}  {id},{target},{h_state},{h_val},{tok},{exp}\n"
                        ));
                    }
                } else if k == "commands" && !items.is_empty() {
                    out.push_str(&format!(
                        "{pad}commands[{}]{{command,rationale,effect,destructive}}:\n",
                        items.len()
                    ));
                    for item in items {
                        let c = item
                            .get("command")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let r = item
                            .get("rationale")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let e = item
                            .get("effect")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let d = item
                            .get("destructive")
                            .map_or_else(|| "false".to_string(), toon_scalar);
                        out.push_str(&format!("{pad}  {c},{r},{e},{d}\n"));
                    }
                } else if items.is_empty() {
                    out.push_str(&format!("{pad}{k}[0]:\n"));
                } else {
                    out.push_str(&format!("{pad}{k}[{}]:\n", items.len()));
                    for item in items {
                        out.push_str(&format!("{pad}  - {}\n", toon_scalar(item)));
                    }
                }
            }
            scalar => {
                out.push_str(&format!("{pad}{k}: {}\n", toon_scalar(scalar)));
            }
        }
    }
}

pub fn render_envelope(env: &JsonValue, format: OutputFormat) -> String {
    match format {
        OutputFormat::Json => env.to_canonical_string(),
        OutputFormat::Toon => {
            let mut out = String::new();
            if let JsonValue::Object(map) = env {
                // Canonical Appendix D.9 top-level key order
                for key in [
                    "ok",
                    "tool_version",
                    "data",
                    "meta",
                    "warnings",
                    "commands",
                    "error",
                ] {
                    if let Some(v) = map.get(key) {
                        let mut single = BTreeMap::new();
                        single.insert(key.to_string(), v.clone());
                        render_toon_obj(&single, 0, &mut out);
                    }
                }
            }
            out
        }
        OutputFormat::Human => {
            let mut out = String::new();
            let ok = env.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
            let schema = env
                .get("meta")
                .and_then(|m| m.get("schema"))
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown");
            out.push_str(&format!(
                "STATUS: {} ({schema})\n",
                if ok { "OK" } else { "ERROR" }
            ));
            if let Some(leases) = env
                .get("data")
                .and_then(|d| d.get("leases"))
                .and_then(JsonValue::as_array)
            {
                out.push_str("ID       | TARGET | HOLDER          | TOKEN | EXPIRES\n");
                for row in leases {
                    let id = row.get("id").and_then(JsonValue::as_str).unwrap_or("-");
                    let target = row.get("target").and_then(JsonValue::as_str).unwrap_or("-");
                    let h = row
                        .get("holder")
                        .and_then(|h| {
                            if h.get("state").and_then(JsonValue::as_str) == Some("Known") {
                                h.get("value").and_then(JsonValue::as_str)
                            } else {
                                h.get("state").and_then(JsonValue::as_str)
                            }
                        })
                        .unwrap_or("Unknown");
                    let tok = row.get("token").and_then(JsonValue::as_str).unwrap_or("-");
                    let exp = row
                        .get("expires")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("-");
                    out.push_str(&format!(
                        "{id:<8} | {target:<6} | {h:<15} | {tok:<5} | {exp}\n"
                    ));
                }
            } else if let Some(err) = env.get("error") {
                let code = err
                    .get("code")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("ERROR");
                let msg = err.get("message").and_then(JsonValue::as_str).unwrap_or("");
                let fix = err.get("fix").and_then(JsonValue::as_str).unwrap_or("");
                out.push_str(&format!("ERROR {code}: {msg}\nFIX: {fix}\n"));
            } else if let Some(data) = env.get("data") {
                out.push_str(&format!("{}\n", data.to_canonical_string()));
            }
            out
        }
    }
}

/// Independent output verifier for `AGT.03` negative controls:
/// rejects forged/double envelopes, raw stream interleaving, ANSI codes in robot mode,
/// and foreign exit codes (such as `91`) outside Appendix D.2.
pub fn verify_cli_stream(format: OutputFormat, exit_code: u8, stdout: &str) -> Result<(), String> {
    if !APPENDIX_D_EXIT_CODES.contains(&exit_code) {
        return Err(format!(
            "FOREIGN_EXIT_CODE: exit code {exit_code} is not in Appendix D.2 dictionary {APPENDIX_D_EXIT_CODES:?}"
        ));
    }
    if matches!(format, OutputFormat::Json | OutputFormat::Toon) && stdout.contains('\x1b') {
        return Err("ANSI_DECORATION_IN_ROBOT_MODE: ANSI escape found in robot stdout".to_string());
    }
    match format {
        OutputFormat::Json => {
            let trimmed = stdout.trim();
            // Reject raw stream interleaving or two concatenated JSON envelopes!
            let parsed =
                parse_json(trimmed).map_err(|e| format!("FORGED_OR_INTERLEAVED_STDOUT: {e:?}"))?;
            let Some(ok) = parsed.get("ok").and_then(JsonValue::as_bool) else {
                return Err("MISSING_OK_FIELD: JSON envelope lacks boolean ok".to_string());
            };
            if ok && parsed.get("error").is_some() {
                return Err("INVALID_ENVELOPE: ok=true must not carry error".to_string());
            }
            if !ok && parsed.get("error").is_none() {
                return Err("INVALID_ENVELOPE: ok=false must carry error".to_string());
            }
            Ok(())
        }
        OutputFormat::Toon => {
            let lines: Vec<&str> = stdout.lines().collect();
            let Some(&first) = lines.first() else {
                return Err("FORGED_OR_INTERLEAVED_STDOUT: empty TOON stream".to_string());
            };
            let ok = match first {
                "ok: true" => true,
                "ok: false" => false,
                _ => {
                    return Err(format!(
                        "FORGED_OR_INTERLEAVED_STDOUT: TOON stream must begin with ok header, got `{first}`"
                    ));
                }
            };
            if lines.get(1) != Some(&"tool_version: fos 1.0.0") {
                return Err(
                    "MISSING_TOOL_VERSION: TOON envelope missing tool_version on line 2"
                        .to_string(),
                );
            }
            let top_lines: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|l| !l.starts_with(' '))
                .collect();
            let ok_lines = top_lines
                .iter()
                .filter(|l| **l == "ok: true" || **l == "ok: false")
                .count();
            if ok_lines != 1 {
                return Err(format!(
                    "FORGED_OR_INTERLEAVED_STDOUT: expected exactly 1 TOON envelope header, found {ok_lines}"
                ));
            }
            let allowed_top = |l: &str| {
                l == "ok: true"
                    || l == "ok: false"
                    || l.starts_with("tool_version:")
                    || l == "data:"
                    || l == "meta:"
                    || l.starts_with("warnings")
                    || l.starts_with("commands")
                    || l == "error:"
            };
            if let Some(bad) = top_lines.iter().find(|l| !allowed_top(l)) {
                return Err(format!(
                    "FORGED_OR_INTERLEAVED_STDOUT: unexpected top-level line `{bad}`"
                ));
            }
            let has_error = top_lines.contains(&"error:");
            if ok && has_error {
                return Err("INVALID_ENVELOPE: ok=true must not carry error".to_string());
            }
            if !ok && !has_error {
                return Err("INVALID_ENVELOPE: ok=false must carry error".to_string());
            }
            Ok(())
        }
        OutputFormat::Human => {
            if stdout.trim().is_empty() {
                return Err("EMPTY_HUMAN_OUTPUT".to_string());
            }
            Ok(())
        }
    }
}

/// Stateful `AGT.03` (`fos-0tl` / `fos-a42`) scenario driving dry-run, lost-reply retry,
/// idempotency conflict, stale authority, and Hosted Unix-socket dispatch on one `FosRuntime`.
pub fn run_fos_retry_scenario(lease_src: &str, sock_path: &Path) -> Result<JsonValue, String> {
    let mut rt = FosRuntime::from_lease_nerve(lease_src, "Hosted", false, false)?;
    let s = |v: &str| v.to_string();

    // 1. Dry-run acquire -> 0 mutations.
    let dry = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/net"),
            s("--reason"),
            s("FOS-DRY"),
            s("--dry-run"),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if dry.exit_code != 0 || dry.mutations != 0 {
        return Err(format!(
            "dry-run failed or mutated: exit={} mutations={}",
            dry.exit_code, dry.mutations
        ));
    }
    verify_cli_stream(OutputFormat::Json, dry.exit_code, &dry.rendered)?;

    // 2. Live acquire with lost reply over real Hosted Unix socket -> exit 6 (Unknown), 1 commit!
    let lost = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/net"),
            s("--reason"),
            s("FOS-LIVE"),
            s("--idempotency-key"),
            s("k_fos_0tl_1"),
            s("--simulate-lost-reply"),
            s("--socket"),
            sock_path.display().to_string(),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if lost.exit_code != 6 || lost.mutations != 1 {
        return Err(format!(
            "lost-reply acquire unexpected: exit={} mutations={}",
            lost.exit_code, lost.mutations
        ));
    }
    verify_cli_stream(OutputFormat::Json, lost.exit_code, &lost.rendered)?;

    // 3. Retry with exact same idempotency key -> exit 0, replayed=true, STILL 1 mutation!
    let retry = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/net"),
            s("--reason"),
            s("FOS-LIVE"),
            s("--idempotency-key"),
            s("k_fos_0tl_1"),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if retry.exit_code != 0 || retry.mutations != 1 {
        return Err(format!(
            "idempotent retry unexpected: exit={} mutations={}",
            retry.exit_code, retry.mutations
        ));
    }
    let replayed = retry
        .envelope
        .get("data")
        .and_then(|d| d.get("replayed"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if !replayed {
        return Err("expected replayed=true on idempotent retry".to_string());
    }

    // 4. Conflicting retry under same idempotency key -> exit 5 IDEMPOTENCY_CONFLICT, STILL 1 mutation!
    let conflict = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/other"),
            s("--reason"),
            s("FOS-CONFLICT"),
            s("--idempotency-key"),
            s("k_fos_0tl_1"),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if conflict.exit_code != 5 || conflict.mutations != 1 {
        return Err(format!(
            "idempotency conflict unexpected: exit={} mutations={}",
            conflict.exit_code, conflict.mutations
        ));
    }

    // 5. Stale authority -> exit 4 STALE_AUTHORITY, STILL 1 mutation!
    let stale = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/stale"),
            s("--stale-authority"),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if stale.exit_code != 4 || stale.mutations != 1 {
        return Err(format!(
            "stale authority unexpected: exit={} mutations={}",
            stale.exit_code, stale.mutations
        ));
    }

    Ok(jobj(vec![
        ("status", jstr("passed")),
        ("embedding", jstr("Hosted")),
        ("dry_run_mutations", JsonValue::Int(0)),
        ("post_retry_mutations", JsonValue::Int(rt.mutations as i64)),
        ("lost_reply_exit", JsonValue::Int(i64::from(lost.exit_code))),
        ("retry_replayed", JsonValue::Bool(replayed)),
        (
            "conflict_exit",
            JsonValue::Int(i64::from(conflict.exit_code)),
        ),
        (
            "stale_authority_exit",
            JsonValue::Int(i64::from(stale.exit_code)),
        ),
    ]))
}
