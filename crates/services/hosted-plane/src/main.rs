//! `hosted-plane` CLI entrypoint (`HST.02`–`HST.04` G1; `STA.10`–`STA.11` & `AGT.08`–`AGT.09` G2).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use depotd::blake3_hex;
use hosted_plane::agent_plane::run_agt08_agt09_integrated;
use hosted_plane::anchors::run_sta10_sta11_integrated;
use hosted_plane::approvals::run_sec06_integrated;
use hosted_plane::audit::run_sec11_integrated;
use hosted_plane::bus::HostedServer;
use hosted_plane::config::run_sta07_integrated;
use hosted_plane::confinement::run_hst03_integrated;
use hosted_plane::crash::run_rel06_integrated;
use hosted_plane::doctor::run_rel05_integrated;
use hosted_plane::graph::run_sta09_integrated;
use hosted_plane::identity::run_sec08_integrated;
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::migration::run_hst04_integrated;
use hosted_plane::reply;
use hosted_plane::secrets::run_sec05_integrated;
use hosted_plane::shadow::{Verdict, shadow_compare, shadow_record};
use hosted_plane::witness::{DEFAULT_HOSTED_STREAM_ID, ProfileJail, bench_hosted_witness_sync};
use hosted_plane::workflow::{
    EditKeyScope, WorkflowError, WorkspaceProfile, workspace_atlas_query, workspace_budget_carve,
    workspace_compare, workspace_discard, workspace_edit_scoped, workspace_edit_status_scoped,
    workspace_epoch_advance, workspace_fork, workspace_fork_edit, workspace_idem_compact,
    workspace_init, workspace_lease_acquire, workspace_lease_list, workspace_lease_release,
    workspace_lease_renew, workspace_promote, workspace_situation, workspace_swarm_run,
    workspace_undo,
};
use hosted_plane::{run_hst02_integrated, run_hst02_negative_control};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: hosted-plane <hst02|hst03|hst04|sta07|sta10-sta11|agt08-agt09|sec05|sec06|rel05|sec08|rel06|sec11|sta09|witness-bench|negative-control|workspace-init|workspace-budget-carve|workspace-lease|workspace-edit|workspace-edit-status|workspace-undo|workspace-situation|workspace-atlas|workspace-swarm|workspace-fork|workspace-fork-edit|workspace-compare|workspace-promote|workspace-discard|workspace-serve|mcp-stdio|shadow-record|shadow-compare> --profile <dir> ..."
        );
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "shadow-record" | "shadow-compare" => shadow(cmd, rest),
        "mcp-stdio" => {
            if rest.len() != 2 || rest[0] != "--profile" {
                eprintln!("usage: hosted-plane mcp-stdio --profile <running workspace profile>");
                return ExitCode::from(2);
            }
            match hosted_plane::bus::serve_stdio(std::path::Path::new(&rest[1])) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!(
                        "MCP channel interrupted. Check the workspace-serve profile and request framing."
                    );
                    ExitCode::from(7)
                }
            }
        }
        "hst02" | "hst03" | "hst04" | "sta07" | "sta10-sta11" | "agt08-agt09" | "sec05"
        | "sec06" | "rel05" | "sec08" | "rel06" | "sec11" | "sta09" => {
            let mut profile: Option<PathBuf> = None;
            let mut run_id = String::from("manual-run");
            let mut attempt: u64 = 1;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--run" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            run_id = v.clone();
                        }
                    }
                    "--attempt" => {
                        i += 1;
                        if let Some(v) = rest.get(i).and_then(|s| s.parse::<u64>().ok()) {
                            attempt = v;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            let Some(dir) = profile else {
                eprintln!("missing --profile <dir>");
                return ExitCode::from(2);
            };
            let res = match cmd.as_str() {
                "hst02" => run_hst02_integrated(&dir, &run_id, attempt),
                "hst03" => run_hst03_integrated(&dir, &run_id, attempt),
                "hst04" => run_hst04_integrated(&dir, &run_id, attempt),
                "sta07" => run_sta07_integrated(&dir, &run_id, attempt),
                "sta10-sta11" => run_sta10_sta11_integrated(&dir, &run_id, attempt),
                "sec05" => run_sec05_integrated(&dir, &run_id, attempt),
                "sec06" => run_sec06_integrated(&dir, &run_id, attempt),
                "rel05" => run_rel05_integrated(&dir, &run_id, attempt),
                "sec08" => run_sec08_integrated(&dir, &run_id, attempt),
                "rel06" => run_rel06_integrated(&dir, &run_id, attempt),
                "sec11" => run_sec11_integrated(&dir, &run_id, attempt),
                "sta09" => run_sta09_integrated(&dir, &run_id, attempt),
                _ => run_agt08_agt09_integrated(&dir, &run_id, attempt),
            };
            match res {
                Ok(report) => {
                    println!("{}", report.to_canonical_string());
                    if report.get("all_passed").and_then(|v| v.as_bool()) == Some(true) {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("{cmd} failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "witness-bench" => {
            let mut profile: Option<PathBuf> = None;
            let mut samples: u64 = 32;
            let mut batch_size: u64 = 1;
            let mut stream_id: u64 = DEFAULT_HOSTED_STREAM_ID;
            let mut log_name = String::from("witness-bench.jsonl");
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--samples" => {
                        i += 1;
                        match parse_u64_arg("--samples", rest.get(i)) {
                            Ok(v) => samples = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--batch-size" => {
                        i += 1;
                        match parse_u64_arg("--batch-size", rest.get(i)) {
                            Ok(v) => batch_size = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--stream-id" => {
                        i += 1;
                        match parse_u64_arg("--stream-id", rest.get(i)) {
                            Ok(v) => stream_id = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--log" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            log_name = v.clone();
                        }
                    }
                    other => {
                        eprintln!("unknown witness-bench flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(dir) = profile else {
                eprintln!(
                    "usage: hosted-plane witness-bench --profile <dir> [--samples <n>] [--batch-size <n>] [--stream-id <n>] [--log <file>]"
                );
                return ExitCode::from(2);
            };
            let jail = match ProfileJail::open(&dir) {
                Ok(j) => j,
                Err(e) => {
                    eprintln!("witness-bench profile error: {e}");
                    return ExitCode::from(1);
                }
            };
            match bench_hosted_witness_sync(
                &jail,
                &log_name,
                stream_id,
                samples as usize,
                batch_size as usize,
            ) {
                Ok(report) => {
                    println!("{}", report.to_json().to_canonical_string());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("witness-bench failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "negative-control" => {
            let mut profile: Option<PathBuf> = None;
            let mut fault: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--fault" => {
                        i += 1;
                        fault = rest.get(i).cloned();
                    }
                    _ => {}
                }
                i += 1;
            }
            let (Some(dir), Some(f)) = (profile, fault) else {
                eprintln!("usage: hosted-plane negative-control --profile <dir> --fault <name>");
                return ExitCode::from(2);
            };
            match run_hst02_negative_control(&dir, &f) {
                Ok(report) => {
                    println!("{}", report.to_canonical_string());
                    if report.get("detected").and_then(|v| v.as_bool()) == Some(true) {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("negative-control failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "workspace-init" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut budget: u64 = 1000;
            let mut cleanup_reserve: u64 = 100;
            let mut final_turn_reserve: u64 = 100;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--budget" => {
                        i += 1;
                        match parse_u64_arg("--budget", rest.get(i)) {
                            Ok(v) => budget = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--cleanup-reserve" => {
                        i += 1;
                        match parse_u64_arg("--cleanup-reserve", rest.get(i)) {
                            Ok(v) => cleanup_reserve = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--final-turn-reserve" => {
                        i += 1;
                        match parse_u64_arg("--final-turn-reserve", rest.get(i)) {
                            Ok(v) => final_turn_reserve = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-init flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w)) = (profile, workspace) else {
                eprintln!(
                    "usage: hosted-plane workspace-init --profile <dir> --workspace <dir> [--budget <n>] [--cleanup-reserve <n>] [--final-turn-reserve <n>]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "fos.workspace.init.v1",
                workspace_init(&p, &w, budget, cleanup_reserve, final_turn_reserve),
            )
        }
        "workspace-budget-carve" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut agent: Option<String> = None;
            let mut amount: Option<u64> = None;
            let mut cleanup_reserve: u64 = 0;
            let mut final_turn_reserve: u64 = 0;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--agent" => {
                        i += 1;
                        agent = rest.get(i).cloned();
                    }
                    "--amount" => {
                        i += 1;
                        match parse_u64_arg("--amount", rest.get(i)) {
                            Ok(v) => amount = Some(v),
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--cleanup-reserve" => {
                        i += 1;
                        match parse_u64_arg("--cleanup-reserve", rest.get(i)) {
                            Ok(v) => cleanup_reserve = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--final-turn-reserve" => {
                        i += 1;
                        match parse_u64_arg("--final-turn-reserve", rest.get(i)) {
                            Ok(v) => final_turn_reserve = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-budget-carve flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w), Some(a), Some(amt)) = (profile, workspace, agent, amount) else {
                eprintln!(
                    "usage: hosted-plane workspace-budget-carve --profile <dir> --workspace <dir> --agent <name> --amount <n> [--cleanup-reserve <n>] [--final-turn-reserve <n>]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "fos.workspace.budget.carve.v1",
                workspace_budget_carve(&p, &w, &a, amt, cleanup_reserve, final_turn_reserve),
            )
        }
        "workspace-lease" => {
            let Some((sub, sub_rest)) = rest.split_first() else {
                eprintln!(
                    "usage: hosted-plane workspace-lease <acquire|renew|release|list> --profile <dir> ..."
                );
                return ExitCode::from(2);
            };
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut agent: Option<String> = None;
            let mut path: Option<String> = None;
            let mut ttl_ms: Option<u64> = None;
            let mut reason = String::new();
            let mut i = 0;
            while i < sub_rest.len() {
                match sub_rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = sub_rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = sub_rest.get(i).map(PathBuf::from);
                    }
                    "--agent" => {
                        i += 1;
                        agent = sub_rest.get(i).cloned();
                    }
                    "--path" => {
                        i += 1;
                        path = sub_rest.get(i).cloned();
                    }
                    "--reason" => {
                        i += 1;
                        if let Some(v) = sub_rest.get(i) {
                            reason = v.clone();
                        }
                    }
                    "--ttl-ms" => {
                        i += 1;
                        ttl_ms = sub_rest.get(i).and_then(|v| v.parse().ok());
                        if ttl_ms.is_none() {
                            eprintln!("--ttl-ms needs a whole number of milliseconds");
                            return ExitCode::from(2);
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-lease flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            match sub.as_str() {
                "acquire" | "renew" => {
                    let (Some(p), Some(w), Some(a), Some(rel)) = (profile, workspace, agent, path)
                    else {
                        eprintln!(
                            "usage: hosted-plane workspace-lease {sub} --profile <dir> --workspace <dir> --agent <name> --path <rel> [--ttl-ms <n>] [--reason <str>]"
                        );
                        return ExitCode::from(2);
                    };
                    emit_workflow_result(
                        &format!("fos.workspace.lease.{sub}.v1"),
                        if sub == "renew" {
                            workspace_lease_renew(&p, &w, &a, &rel, ttl_ms)
                        } else {
                            workspace_lease_acquire(&p, &w, &a, &rel, &reason, ttl_ms)
                        },
                    )
                }
                "release" => {
                    let (Some(p), Some(w), Some(a), Some(rel)) = (profile, workspace, agent, path)
                    else {
                        eprintln!(
                            "usage: hosted-plane workspace-lease release --profile <dir> --workspace <dir> --agent <name> --path <rel>"
                        );
                        return ExitCode::from(2);
                    };
                    emit_workflow_result(
                        "fos.workspace.lease.release.v1",
                        workspace_lease_release(&p, &w, &a, &rel),
                    )
                }
                "list" => {
                    let Some(p) = profile else {
                        eprintln!("usage: hosted-plane workspace-lease list --profile <dir>");
                        return ExitCode::from(2);
                    };
                    emit_workflow_result("fos.workspace.lease.list.v1", workspace_lease_list(&p))
                }
                other => {
                    eprintln!("unknown workspace-lease action `{other}`");
                    ExitCode::from(2)
                }
            }
        }
        "workspace-edit" | "workspace-edit-status" => {
            let status_only = cmd == "workspace-edit-status";
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut agent: Option<String> = None;
            let mut path: Option<String> = None;
            let mut content: Option<String> = None;
            let mut content_file: Option<PathBuf> = None;
            let mut cost: u64 = 1;
            let mut idempotency_key: Option<String> = None;
            let mut session: Option<String> = None;
            let mut epoch: u64 = 0;
            let mut dry_run = false;
            let mut seen = std::collections::BTreeSet::new();
            let mut i = 0;
            while i < rest.len() {
                let flag = rest[i].as_str();
                if !seen.insert(flag) {
                    eprintln!("expected each edit option exactly once with a value");
                    return ExitCode::from(2);
                }
                if flag == "--dry-run" {
                    if status_only {
                        eprintln!("workspace-edit-status accepts no mutation arguments");
                        return ExitCode::from(2);
                    }
                    dry_run = true;
                    i += 1;
                    continue;
                }
                let Some(next_val) = rest.get(i + 1) else {
                    eprintln!("expected each edit option exactly once with a value");
                    return ExitCode::from(2);
                };
                if flag != "--content" && next_val.starts_with("--") {
                    eprintln!("option `{flag}` requires a value, not option `{next_val}`");
                    return ExitCode::from(2);
                }
                if status_only
                    && !matches!(
                        flag,
                        "--profile"
                            | "--workspace"
                            | "--agent"
                            | "--idempotency-key"
                            | "--session"
                            | "--epoch"
                    )
                {
                    eprintln!("workspace-edit-status accepts no mutation arguments");
                    return ExitCode::from(2);
                }
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--agent" => {
                        i += 1;
                        agent = rest.get(i).cloned();
                    }
                    "--path" => {
                        i += 1;
                        path = rest.get(i).cloned();
                    }
                    "--content" => {
                        i += 1;
                        content = rest.get(i).cloned();
                    }
                    "--content-file" => {
                        i += 1;
                        content_file = rest.get(i).map(PathBuf::from);
                    }
                    "--cost" => {
                        i += 1;
                        match parse_u64_arg("--cost", rest.get(i)) {
                            Ok(v) => cost = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--idempotency-key" => {
                        i += 1;
                        idempotency_key = rest.get(i).cloned();
                    }
                    "--session" => {
                        i += 1;
                        session = rest.get(i).cloned();
                    }
                    "--epoch" => {
                        i += 1;
                        match parse_u64_arg("--epoch", rest.get(i)) {
                            Ok(v) => epoch = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-edit flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            if status_only {
                let (Some(p), Some(w), Some(a), Some(key)) =
                    (profile, workspace, agent, idempotency_key)
                else {
                    eprintln!(
                        "usage: hosted-plane workspace-edit-status --profile <dir> --workspace <dir> --agent <name> --idempotency-key <key> [--session <id>] [--epoch <n>]"
                    );
                    return ExitCode::from(2);
                };
                return emit_workflow_result(
                    "fos.workspace.edit.status.v1",
                    workspace_edit_status_scoped(&p, &w, &a, &key, session.as_deref(), epoch),
                );
            }
            let (Some(p), Some(w), Some(a), Some(rel)) = (profile, workspace, agent, path) else {
                eprintln!(
                    "usage: hosted-plane workspace-edit --profile <dir> --workspace <dir> --agent <name> --path <rel> (--content <str> | --content-file <file>) [--cost <n>] [--idempotency-key <k>] [--session <id>] [--epoch <n>] [--dry-run]"
                );
                return ExitCode::from(2);
            };
            let bytes = match (content, content_file) {
                (Some(s), None) => s.into_bytes(),
                (None, Some(src)) => match fs::read(&src) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("failed to read --content-file {}: {e}", src.display());
                        return ExitCode::from(2);
                    }
                },
                _ => {
                    eprintln!("provide exactly one of --content or --content-file");
                    return ExitCode::from(2);
                }
            };
            emit_workflow_result(
                "fos.workspace.edit.v1",
                workspace_edit_scoped(
                    WorkspaceProfile::offline(&p),
                    &w,
                    &a,
                    &rel,
                    &bytes,
                    cost,
                    idempotency_key.as_deref(),
                    EditKeyScope {
                        session: session.as_deref(),
                        epoch,
                        dry_run,
                    },
                ),
            )
        }
        "workspace-epoch-advance" | "workspace-idem-compact" => {
            let is_epoch = cmd == "workspace-epoch-advance";
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut actor = String::from("operator");
            let mut value: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--actor" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            actor = v.clone();
                        }
                    }
                    "--epoch" if is_epoch => {
                        i += 1;
                        match parse_u64_arg("--epoch", rest.get(i)) {
                            Ok(v) => value = Some(v),
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--through-seq" if !is_epoch => {
                        i += 1;
                        match parse_u64_arg("--through-seq", rest.get(i)) {
                            Ok(v) => value = Some(v),
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown {cmd} flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w), Some(v)) = (profile, workspace, value) else {
                eprintln!(
                    "usage: hosted-plane {cmd} --profile <dir> --workspace <dir> [--actor <name>] {}",
                    if is_epoch {
                        "--epoch <n>"
                    } else {
                        "--through-seq <n>"
                    }
                );
                return ExitCode::from(2);
            };
            if is_epoch {
                emit_workflow_result(
                    "fos.workspace.epoch.advance.v1",
                    workspace_epoch_advance(&p, &w, &actor, v),
                )
            } else {
                emit_workflow_result(
                    "fos.workspace.idem.compact.v1",
                    workspace_idem_compact(&p, &w, &actor, v),
                )
            }
        }
        "workspace-undo" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut actor = String::from("operator");
            let mut filter_agent: Option<String> = None;
            let mut to_seq: Option<u64> = None;
            let mut force = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--actor" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            actor = v.clone();
                        }
                    }
                    "--agent" => {
                        i += 1;
                        filter_agent = rest.get(i).cloned();
                    }
                    "--to-seq" => {
                        i += 1;
                        match parse_u64_arg("--to-seq", rest.get(i)) {
                            Ok(v) => to_seq = Some(v),
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--force" => {
                        force = true;
                    }
                    other => {
                        eprintln!("unknown workspace-undo flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w)) = (profile, workspace) else {
                eprintln!(
                    "usage: hosted-plane workspace-undo --profile <dir> --workspace <dir> [--actor <name>] [--agent <name>] [--to-seq <n>] [--force]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "fos.workspace.undo.v1",
                workspace_undo(&p, &w, &actor, filter_agent.as_deref(), to_seq, force),
            )
        }
        "workspace-situation" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    other => {
                        eprintln!("unknown workspace-situation flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w)) = (profile, workspace) else {
                eprintln!(
                    "usage: hosted-plane workspace-situation --profile <dir> --workspace <dir>"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result("fos.workspace.situation.v1", workspace_situation(&p, &w))
        }
        "workspace-atlas" => {
            let mut profile: Option<PathBuf> = None;
            let mut kind: Option<String> = None;
            let mut agent: Option<String> = None;
            let mut path: Option<String> = None;
            let mut reset_view = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--kind" => {
                        i += 1;
                        kind = rest.get(i).cloned();
                    }
                    "--agent" => {
                        i += 1;
                        agent = rest.get(i).cloned();
                    }
                    "--path" => {
                        i += 1;
                        path = rest.get(i).cloned();
                    }
                    "--reset-view" => {
                        reset_view = true;
                    }
                    other => {
                        eprintln!("unknown workspace-atlas flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(p) = profile else {
                eprintln!(
                    "usage: hosted-plane workspace-atlas --profile <dir> [--kind <k>] [--agent <name>] [--path <substr>] [--reset-view]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "fos.workspace.atlas.v1",
                workspace_atlas_query(
                    &p,
                    kind.as_deref(),
                    agent.as_deref(),
                    path.as_deref(),
                    reset_view,
                ),
            )
        }
        "workspace-swarm" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut agents: usize = 3;
            let mut budget: u64 = 1000;
            let mut keep_edits = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--agents" => {
                        i += 1;
                        match parse_u64_arg("--agents", rest.get(i)) {
                            Ok(v) => agents = v as usize,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--budget" => {
                        i += 1;
                        match parse_u64_arg("--budget", rest.get(i)) {
                            Ok(v) => budget = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--keep-edits" => {
                        keep_edits = true;
                    }
                    other => {
                        eprintln!("unknown workspace-swarm flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w)) = (profile, workspace) else {
                eprintln!(
                    "usage: hosted-plane workspace-swarm --profile <dir> --workspace <dir> [--agents <n>] [--budget <n>] [--keep-edits]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "fos.workspace.swarm.run.v1",
                workspace_swarm_run(&p, &w, agents, budget, !keep_edits),
            )
        }
        "workspace-fork" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut branch: Option<String> = None;
            let mut agent: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--branch" => {
                        i += 1;
                        branch = rest.get(i).cloned();
                    }
                    "--agent" => {
                        i += 1;
                        agent = rest.get(i).cloned();
                    }
                    other => {
                        eprintln!("unknown workspace-fork flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w), Some(b), Some(a)) = (profile, workspace, branch, agent) else {
                eprintln!(
                    "usage: hosted-plane workspace-fork --profile <dir> --workspace <dir> --branch <name> --agent <name>"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result("fos.workspace.fork.v1", workspace_fork(&p, &w, &b, &a))
        }
        "workspace-fork-edit" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut branch: Option<String> = None;
            let mut agent: Option<String> = None;
            let mut path: Option<String> = None;
            let mut content: Option<String> = None;
            let mut content_file: Option<PathBuf> = None;
            let mut cost: u64 = 1;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--branch" => {
                        i += 1;
                        branch = rest.get(i).cloned();
                    }
                    "--agent" => {
                        i += 1;
                        agent = rest.get(i).cloned();
                    }
                    "--path" => {
                        i += 1;
                        path = rest.get(i).cloned();
                    }
                    "--content" => {
                        i += 1;
                        content = rest.get(i).cloned();
                    }
                    "--content-file" => {
                        i += 1;
                        content_file = rest.get(i).map(PathBuf::from);
                    }
                    "--cost" => {
                        i += 1;
                        match parse_u64_arg("--cost", rest.get(i)) {
                            Ok(v) => cost = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-fork-edit flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w), Some(b), Some(a), Some(rel)) =
                (profile, workspace, branch, agent, path)
            else {
                eprintln!(
                    "usage: hosted-plane workspace-fork-edit --profile <dir> --workspace <dir> --branch <name> --agent <name> --path <rel> (--content <str> | --content-file <file>) [--cost <n>]"
                );
                return ExitCode::from(2);
            };
            let bytes = match (content, content_file) {
                (Some(s), None) => s.into_bytes(),
                (None, Some(src)) => match fs::read(&src) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("failed to read --content-file {}: {e}", src.display());
                        return ExitCode::from(2);
                    }
                },
                _ => {
                    eprintln!("provide exactly one of --content or --content-file");
                    return ExitCode::from(2);
                }
            };
            emit_workflow_result(
                "fos.workspace.fork.edit.v1",
                workspace_fork_edit(
                    WorkspaceProfile::offline(&p),
                    &w,
                    &b,
                    &a,
                    &rel,
                    &bytes,
                    cost,
                ),
            )
        }
        "workspace-compare" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut branches: Option<Vec<String>> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--branches" => {
                        i += 1;
                        if let Some(raw) = rest.get(i) {
                            let list: Vec<String> = raw
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(String::from)
                                .collect();
                            branches = Some(list);
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-compare flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w)) = (profile, workspace) else {
                eprintln!(
                    "usage: hosted-plane workspace-compare --profile <dir> --workspace <dir> [--branches <b1,b2,...>]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "fos.workspace.compare.v1",
                workspace_compare(&p, &w, branches.as_deref()),
            )
        }
        "workspace-promote" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut branch: Option<String> = None;
            let mut actor = String::from("operator");
            let mut force = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--branch" => {
                        i += 1;
                        branch = rest.get(i).cloned();
                    }
                    "--actor" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            actor = v.clone();
                        }
                    }
                    "--force" => {
                        force = true;
                    }
                    other => {
                        eprintln!("unknown workspace-promote flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w), Some(b)) = (profile, workspace, branch) else {
                eprintln!(
                    "usage: hosted-plane workspace-promote --profile <dir> --workspace <dir> --branch <name> [--actor <name>] [--force]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "fos.workspace.promote.v1",
                workspace_promote(WorkspaceProfile::offline(&p), &w, &b, &actor, force, None),
            )
        }
        "workspace-discard" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut branch: Option<String> = None;
            let mut actor = String::from("operator");
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--branch" => {
                        i += 1;
                        branch = rest.get(i).cloned();
                    }
                    "--actor" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            actor = v.clone();
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-discard flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w), Some(b)) = (profile, workspace, branch) else {
                eprintln!(
                    "usage: hosted-plane workspace-discard --profile <dir> --workspace <dir> --branch <name> [--actor <name>]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "fos.workspace.discard.v1",
                workspace_discard(&p, &w, &b, &actor),
            )
        }
        "workspace-serve" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut max_requests: Option<u64> = None;
            let mut timeout_secs: u64 = 60;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--max-requests" => {
                        i += 1;
                        match parse_u64_arg("--max-requests", rest.get(i)) {
                            Ok(v) => max_requests = Some(v),
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--timeout-secs" => {
                        i += 1;
                        match parse_u64_arg("--timeout-secs", rest.get(i)) {
                            Ok(v) => timeout_secs = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-serve flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w)) = (profile, workspace) else {
                eprintln!(
                    "usage: hosted-plane workspace-serve --profile <dir> --workspace <dir> [--max-requests <n>] [--timeout-secs <n>]"
                );
                return ExitCode::from(2);
            };
            let server = match HostedServer::serve_workspace(&p, &w) {
                Ok(s) => s,
                Err(err) => {
                    println!("{}", err.to_envelope().to_canonical_string());
                    return ExitCode::from(1);
                }
            };
            let ready = JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("event", JsonValue::str_val("workspace.serve.ready")),
                (
                    "nerve_sock",
                    JsonValue::str_val(server.nerve_socket().to_string_lossy().as_ref()),
                ),
                (
                    "mcp_sock",
                    JsonValue::str_val(server.mcp_socket().to_string_lossy().as_ref()),
                ),
                (
                    "workspace_root",
                    JsonValue::str_val(w.to_string_lossy().as_ref()),
                ),
                ("embedding", JsonValue::str_val("Hosted")),
                ("kernel_fencing", JsonValue::Bool(false)),
            ]);
            println!("{}", ready.to_canonical_string());

            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            while Instant::now() < deadline {
                if let Some(limit) = max_requests
                    && server.handled_requests() >= limit
                {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let handled = server.handled_requests();
            let clean = server.shutdown().unwrap_or(false);
            let done = JsonValue::obj(vec![
                ("ok", JsonValue::Bool(clean)),
                ("event", JsonValue::str_val("workspace.serve.stopped")),
                ("handled_requests", JsonValue::Int(handled as i64)),
                ("clean_teardown", JsonValue::Bool(clean)),
            ]);
            println!("{}", done.to_canonical_string());
            if clean {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "service-worker" => {
            let mut name: Option<String> = None;
            let mut sock: Option<PathBuf> = None;
            let mut region: u64 = 0;
            let mut generation: u64 = 0;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--name" => {
                        i += 1;
                        name = rest.get(i).cloned();
                    }
                    "--sock" => {
                        i += 1;
                        sock = rest.get(i).map(PathBuf::from);
                    }
                    "--region" => {
                        i += 1;
                        match parse_u64_arg("--region", rest.get(i)) {
                            Ok(v) => region = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--gen" => {
                        i += 1;
                        match parse_u64_arg("--gen", rest.get(i)) {
                            Ok(v) => generation = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown service-worker flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(svc_name), Some(sock_path)) = (name, sock) else {
                eprintln!(
                    "usage: hosted-plane service-worker --name <svc> --sock <path> --region <n> --gen <n>"
                );
                return ExitCode::from(2);
            };
            let Ok(token) = env::var("FOS_SERVICE_TOKEN") else {
                eprintln!("service-worker requires FOS_SERVICE_TOKEN");
                return ExitCode::from(1);
            };
            if token.is_empty() {
                eprintln!("service-worker requires non-empty FOS_SERVICE_TOKEN");
                return ExitCode::from(1);
            }
            let token_digest = blake3_hex(token.as_bytes());
            match fs::symlink_metadata(&sock_path) {
                Ok(meta) if meta.file_type().is_socket() => {
                    if let Err(e) = fs::remove_file(&sock_path) {
                        eprintln!(
                            "service-worker remove stale socket {}: {e}",
                            sock_path.display()
                        );
                        return ExitCode::from(1);
                    }
                }
                Ok(_) => {
                    eprintln!(
                        "service-worker refused to overwrite non-socket path {}",
                        sock_path.display()
                    );
                    return ExitCode::from(1);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    eprintln!("service-worker stat {}: {e}", sock_path.display());
                    return ExitCode::from(1);
                }
            }
            let listener = match UnixListener::bind(&sock_path) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("service-worker bind {}: {e}", sock_path.display());
                    return ExitCode::from(1);
                }
            };
            if let Err(e) = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)) {
                eprintln!("service-worker protect {}: {e}", sock_path.display());
                return ExitCode::from(1);
            }
            // The server holds the other end of this pipe and never writes to it.
            // When the server is gone, however it ended, the read ends, and so
            // does this worker (`fos-zckc7.14`).
            // It starts here because the socket at this path is its own only now. It
            // took any file there with it before, although the worker refused the path.
            let own_socket = sock_path.clone();
            thread::spawn(move || {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a pipe that fails means the same as one that ends"
                )]
                let _ = io::copy(&mut io::stdin(), &mut io::sink());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the next server removes the socket of a worker that is gone"
                )]
                let _ = fs::remove_file(&own_socket);
                std::process::exit(0);
            });
            let pid = std::process::id();
            let ready = JsonValue::obj(vec![
                ("ready", JsonValue::Bool(true)),
                ("service", JsonValue::str_val(&svc_name)),
                ("pid", JsonValue::Int(i64::from(pid))),
                ("region", JsonValue::Int(region as i64)),
                ("gen", JsonValue::Int(generation as i64)),
                (
                    "sock",
                    JsonValue::str_val(sock_path.to_string_lossy().as_ref()),
                ),
            ]);
            println!("{}", ready.to_canonical_string());

            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else {
                    break;
                };
                let limit = Some(Duration::from_secs(30));
                let limits = stream.set_read_timeout(limit);
                if limits
                    .and_then(|()| stream.set_write_timeout(limit))
                    .is_err()
                {
                    continue;
                }
                let mut line = String::new();
                let Ok(cloned) = stream.try_clone() else {
                    continue;
                };
                let mut limited = BufReader::new(cloned).take((65_536 + 1) as u64);
                match limited.read_line(&mut line) {
                    Ok(n) if n > 0 && n <= 65_536 && line.ends_with('\n') => {}
                    _ => continue,
                }
                let op = parse_json(line.trim())
                    .ok()
                    .and_then(|v| v.get("op").and_then(JsonValue::as_str).map(String::from))
                    .unwrap_or_default();
                let (reply, should_stop) = match op.as_str() {
                    "ping" => (
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(true)),
                            ("service", JsonValue::str_val(&svc_name)),
                            ("pid", JsonValue::Int(i64::from(pid))),
                            ("region", JsonValue::Int(region as i64)),
                            ("gen", JsonValue::Int(generation as i64)),
                            ("token_digest", JsonValue::str_val(&token_digest)),
                        ]),
                        false,
                    ),
                    "shutdown" => (
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(true)),
                            ("stopping", JsonValue::Bool(true)),
                            ("pid", JsonValue::Int(i64::from(pid))),
                        ]),
                        true,
                    ),
                    _ => (
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(false)),
                            ("error", JsonValue::str_val("UNKNOWN_OP")),
                        ]),
                        false,
                    ),
                };
                let mut wire = reply.to_canonical_string();
                wire.push('\n');
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a caller that is gone needs no reply"
                )]
                let _ = stream.write_all(wire.as_bytes());
                if should_stop {
                    break;
                }
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the next server removes the socket of a worker that is gone"
            )]
            let _ = fs::remove_file(&sock_path);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}

/// Exit 0 when the two weeks agree, 1 when something disagreed, and 2 when it is
/// not enough yet or did not run.
fn shadow(cmd: &str, rest: &[String]) -> ExitCode {
    let (mut profile, mut archive, mut transcripts) = (None, None, Vec::new());
    let (mut from, mut until) = (None, None);
    let (pairs, odd) = rest.as_chunks();
    let mut known = odd.is_empty();
    for [flag, value] in pairs {
        let path = PathBuf::from(value);
        match flag.as_str() {
            "--profile" => profile = Some(path),
            "--archive" => archive = Some(path),
            "--transcripts" => transcripts.push(path),
            "--from" => from = value.parse().ok(),
            "--until" => until = value.parse().ok(),
            _ => known = false,
        }
    }
    let result = match (cmd, profile, archive, from, until) {
        ("shadow-record", Some(profile), Some(archive), Some(from), Some(until)) if known => {
            shadow_record(&profile, &archive, &transcripts, from, until).map(|done| (0, done))
        }
        ("shadow-compare", Some(profile), None, None, None) if known && transcripts.is_empty() => {
            shadow_compare(&profile).map(|(verdict, report)| {
                let disagreed = report.get("disagreed").and_then(JsonValue::as_u64);
                let code = match verdict {
                    Verdict::Agreement => 0,
                    Verdict::NotYet if disagreed > Some(0) => 1,
                    Verdict::NotYet | Verdict::DidNotRun => 2,
                };
                (code, report)
            })
        }
        _ => {
            eprintln!(
                "usage: hosted-plane shadow-record --profile <dir> --archive <mail archive> [--transcripts <dir>]... --from <ms> --until <ms>\n       hosted-plane shadow-compare --profile <dir>"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok((code, report)) => {
            println!("{}", report.to_canonical_string());
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!("{cmd} did not run: {e}");
            ExitCode::from(2)
        }
    }
}

fn parse_u64_arg(flag: &str, raw: Option<&String>) -> Result<u64, String> {
    let s = raw.ok_or_else(|| format!("missing integer value for {flag}"))?;
    s.parse::<u64>()
        .map_err(|_| format!("invalid unsigned integer `{s}` for {flag}"))
}

fn emit_workflow_result(schema: &str, res: Result<JsonValue, WorkflowError>) -> ExitCode {
    let env = match res {
        Ok(mut env) => {
            reply::set_meta(&mut env, "schema", JsonValue::str_val(schema));
            env
        }
        Err(err) => err.to_envelope(),
    };
    println!("{}", reply::to_wire(&env));
    ExitCode::from(reply::exit_code(&env))
}
