//! `nervec` CLI entrypoint (`AGT.01` G0).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use nervec::check::check_evolution;
use nervec::codegen::{
    generate_bundle, is_valid_duration_str, method_table, verify_bundle_inventory,
    verify_wire_against_generated, wire_from_schema_id, write_bundle,
};
use nervec::contract_kit::{
    judge_replies, reply_exit, run_contract_kit, run_cross_transport_retry_matrix,
    validate_agent_envelope,
};
use nervec::fos_cli::{
    FOS_TOOL_VERSION, FosRuntime, OutputFormat, render_envelope, run_fos_retry_scenario,
    verify_cli_stream_with_options, wrap_foreign_text,
};
use nervec::hosted::{
    SampleServerConfig, compare_lab_and_hosted_vectors, request_digest, run_hosted_sample,
    sign_session_mac, start_cli_lease_sample, start_lease_sample_configured,
};
use nervec::json::{JsonValue, parse_canonical_u64_str, parse_json};
use nervec::parser::{MAX_SOURCE_BYTES, parse_and_validate_bytes};
use nervec::plane_session::{PlaneSession, unique};
use nervec::secret_input;
use nervec::validator::validate_binding_trace_json;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(s.to_string())
}

struct CleanupDir(PathBuf);

impl Drop for CleanupDir {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("{} is left over: {e}", self.0.display());
        }
    }
}

fn jobj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn write_stdout_all(text: &str) -> Result<(), ExitCode> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| {
            let mut err = std::io::stderr().lock();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "cannot recover if diagnostic stderr is also closed"
            )]
            let _ = writeln!(err, "nervec: stdout write failed: {e}").and_then(|()| err.flush());
            ExitCode::from(16)
        })
}

fn finish_json(val: &JsonValue, code: ExitCode) -> ExitCode {
    let mut line = val.to_canonical_string();
    line.push('\n');
    match write_stdout_all(&line) {
        Ok(()) => code,
        Err(rc) => rc,
    }
}

fn read_text(path: &PathBuf) -> Result<String, ExitCode> {
    fs::read_to_string(path).map_err(|e| {
        finish_json(
            &jobj(vec![
                ("status", jstr("unavailable")),
                ("code", jstr("IO_ERROR")),
                (
                    "message",
                    jstr(&format!("failed to read {}: {e}", path.display())),
                ),
            ]),
            ExitCode::from(2),
        )
    })
}

fn read_nerve_bytes(path: &PathBuf) -> Result<Vec<u8>, ExitCode> {
    let io_err = |e: std::io::Error| {
        finish_json(
            &jobj(vec![
                ("status", jstr("unavailable")),
                ("code", jstr("IO_ERROR")),
                (
                    "message",
                    jstr(&format!("failed to read {}: {e}", path.display())),
                ),
            ]),
            ExitCode::from(2),
        )
    };
    let file = fs::File::open(path).map_err(io_err)?;
    let mut bytes = Vec::new();
    file.take((MAX_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(io_err)?;
    Ok(bytes)
}

fn read_nerve_bounded_text(path: &PathBuf) -> Result<String, String> {
    let file =
        fs::File::open(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take((MAX_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    parse_and_validate_bytes(&bytes).map_err(|diags| {
        diags
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8: {e}"))
}

fn cmd_parse(args: &[String]) -> ExitCode {
    if args.len() != 1 {
        eprintln!("usage: nervec parse <file.nerve>");
        return ExitCode::from(2);
    }
    let path = PathBuf::from(&args[0]);
    let bytes = match read_nerve_bytes(&path) {
        Ok(b) => b,
        Err(rc) => return rc,
    };
    match parse_and_validate_bytes(&bytes) {
        Ok(iface) => {
            let method_count: usize = iface.services.iter().map(|s| s.methods.len()).sum();
            finish_json(
                &jobj(vec![
                    ("status", jstr("passed")),
                    (
                        "interface",
                        jstr(&format!("{}@{}", iface.name, iface.major)),
                    ),
                    ("records", JsonValue::Int(iface.records.len() as i64)),
                    ("enums", JsonValue::Int(iface.enums.len() as i64)),
                    ("errors", JsonValue::Int(iface.errors.len() as i64)),
                    ("services", JsonValue::Int(iface.services.len() as i64)),
                    ("methods", JsonValue::Int(method_count as i64)),
                ]),
                ExitCode::SUCCESS,
            )
        }
        Err(diags) => {
            let items: Vec<JsonValue> = diags
                .iter()
                .map(|d| {
                    jobj(vec![
                        ("code", jstr(d.code)),
                        ("span", jstr(&d.span.to_string())),
                        (
                            "method",
                            match &d.method {
                                Some(m) => jstr(m),
                                None => JsonValue::Null,
                            },
                        ),
                        ("message", jstr(&d.message)),
                    ])
                })
                .collect();
            finish_json(
                &jobj(vec![
                    ("status", jstr("failed")),
                    ("diagnostics", JsonValue::Array(items)),
                ]),
                ExitCode::from(1),
            )
        }
    }
}

fn cmd_generate(args: &[String]) -> ExitCode {
    if args.len() != 3 || args[1] != "--out" {
        eprintln!("usage: nervec generate <file.nerve> --out <dir>");
        return ExitCode::from(2);
    }
    let path = PathBuf::from(&args[0]);
    let out_dir = PathBuf::from(&args[2]);
    let bytes = match read_nerve_bytes(&path) {
        Ok(b) => b,
        Err(rc) => return rc,
    };
    let iface = match parse_and_validate_bytes(&bytes) {
        Ok(i) => i,
        Err(diags) => {
            let items: Vec<JsonValue> = diags
                .iter()
                .map(|d| {
                    jobj(vec![
                        ("code", jstr(d.code)),
                        ("span", jstr(&d.span.to_string())),
                        ("message", jstr(&d.message)),
                    ])
                })
                .collect();
            return finish_json(
                &jobj(vec![
                    ("status", jstr("failed")),
                    ("diagnostics", JsonValue::Array(items)),
                ]),
                ExitCode::from(1),
            );
        }
    };
    let Ok(src) = String::from_utf8(bytes) else {
        return finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("InvalidUtf8")),
                ("message", jstr("invalid UTF-8 in source")),
            ]),
            ExitCode::from(1),
        );
    };
    let bundle = generate_bundle(&iface, &src);
    if let Err(e) = write_bundle(&bundle, &out_dir) {
        return finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("WRITE_ERROR")),
                ("message", jstr(&e)),
            ]),
            ExitCode::from(1),
        );
    }
    let names: Vec<JsonValue> = bundle.files.keys().map(|k| jstr(k)).collect();
    finish_json(
        &jobj(vec![
            ("status", jstr("passed")),
            (
                "interface",
                jstr(&format!("{}@{}", iface.name, iface.major)),
            ),
            ("source_sha256", jstr(&bundle.source_sha256)),
            ("manifest_sha256", jstr(&bundle.manifest_sha256)),
            ("artifact_count", JsonValue::Int(bundle.files.len() as i64)),
            ("artifacts", JsonValue::Array(names)),
        ]),
        ExitCode::SUCCESS,
    )
}

/// Print the table of methods that the hosted plane is built from.
fn cmd_method_table(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("usage: nervec method-table <interface.nerve>...");
        return ExitCode::from(2);
    }
    let mut ifaces = Vec::new();
    for path in args {
        let bytes = match read_nerve_bytes(&PathBuf::from(path)) {
            Ok(bytes) => bytes,
            Err(rc) => return rc,
        };
        match parse_and_validate_bytes(&bytes) {
            Ok(iface) => ifaces.push(iface),
            Err(diags) => {
                for diag in diags {
                    eprintln!("{path}: {diag}");
                }
                return ExitCode::from(1);
            }
        }
    }
    match method_table(&ifaces) {
        Ok(table) => match write_stdout_all(&table) {
            Ok(()) => ExitCode::SUCCESS,
            Err(rc) => rc,
        },
        Err(why) => {
            eprintln!("{why}");
            ExitCode::from(1)
        }
    }
}

fn cmd_check(args: &[String]) -> ExitCode {
    if args.len() != 3 || args[0] != "--against" {
        eprintln!("usage: nervec check --against <old.nerve> <new.nerve>");
        return ExitCode::from(2);
    }
    let old_path = PathBuf::from(&args[1]);
    let new_path = PathBuf::from(&args[2]);
    let old_bytes = match read_nerve_bytes(&old_path) {
        Ok(b) => b,
        Err(rc) => return rc,
    };
    let new_bytes = match read_nerve_bytes(&new_path) {
        Ok(b) => b,
        Err(rc) => return rc,
    };
    let old_iface = match parse_and_validate_bytes(&old_bytes) {
        Ok(i) => i,
        Err(diags) => {
            let items: Vec<JsonValue> = diags
                .iter()
                .map(|d| {
                    jobj(vec![
                        ("code", jstr(d.code)),
                        ("span", jstr(&d.span.to_string())),
                        ("message", jstr(&d.message)),
                    ])
                })
                .collect();
            return finish_json(
                &jobj(vec![
                    ("status", jstr("failed")),
                    ("side", jstr("old")),
                    ("message", jstr(&diags[0].to_string())),
                    ("diagnostics", JsonValue::Array(items)),
                ]),
                ExitCode::from(1),
            );
        }
    };
    let new_iface = match parse_and_validate_bytes(&new_bytes) {
        Ok(i) => i,
        Err(diags) => {
            let items: Vec<JsonValue> = diags
                .iter()
                .map(|d| {
                    jobj(vec![
                        ("code", jstr(d.code)),
                        ("span", jstr(&d.span.to_string())),
                        ("message", jstr(&d.message)),
                    ])
                })
                .collect();
            return finish_json(
                &jobj(vec![
                    ("status", jstr("failed")),
                    ("side", jstr("new")),
                    ("diagnostics", JsonValue::Array(items)),
                ]),
                ExitCode::from(1),
            );
        }
    };
    let breaking = check_evolution(&old_iface, &new_iface);
    if breaking.is_empty() {
        finish_json(
            &jobj(vec![
                ("status", jstr("passed")),
                ("breaking_changes", JsonValue::Array(Vec::new())),
            ]),
            ExitCode::SUCCESS,
        )
    } else {
        let items: Vec<JsonValue> = breaking
            .iter()
            .map(|b| {
                jobj(vec![
                    ("code", jstr(b.code)),
                    ("subject", jstr(&b.subject)),
                    ("message", jstr(&b.message)),
                ])
            })
            .collect();
        finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("breaking_changes", JsonValue::Array(items)),
            ]),
            ExitCode::from(1),
        )
    }
}

fn cmd_validate_binding(args: &[String]) -> ExitCode {
    if args.len() != 1 {
        eprintln!("usage: nervec validate-binding <trace.json>");
        return ExitCode::from(2);
    }
    let path = PathBuf::from(&args[0]);
    let src = match read_text(&path) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    match validate_binding_trace_json(&src) {
        Ok(violations) if violations.is_empty() => finish_json(
            &jobj(vec![
                ("status", jstr("passed")),
                ("validator", jstr("independent-fos-inv-57")),
                ("violations", JsonValue::Array(Vec::new())),
            ]),
            ExitCode::SUCCESS,
        ),
        Ok(violations) => {
            let items: Vec<JsonValue> = violations
                .iter()
                .map(|v| {
                    jobj(vec![
                        ("code", jstr(v.code)),
                        ("step", JsonValue::Int(v.step as i64)),
                        ("invariant", jstr(v.invariant)),
                        ("message", jstr(&v.message)),
                    ])
                })
                .collect();
            finish_json(
                &jobj(vec![
                    ("status", jstr("failed")),
                    ("validator", jstr("independent-fos-inv-57")),
                    ("violations", JsonValue::Array(items)),
                ]),
                ExitCode::from(1),
            )
        }
        Err(e) => finish_json(
            &jobj(vec![
                ("status", jstr("unavailable")),
                ("code", jstr("INVALID_TRACE")),
                ("message", jstr(&e)),
            ]),
            ExitCode::from(2),
        ),
    }
}

fn cmd_verify_wire(args: &[String]) -> ExitCode {
    if args.len() != 4 {
        eprintln!("usage: nervec verify-wire <gen_dir> <ipc|mcp|cli> <method> <payload.json>");
        return ExitCode::from(2);
    }
    let gen_dir = PathBuf::from(&args[0]);
    let surface = &args[1];
    let method = &args[2];
    let payload_path = PathBuf::from(&args[3]);
    let payload = match read_text(&payload_path) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    match verify_wire_against_generated(&gen_dir, surface, method, &payload) {
        Ok(()) => finish_json(
            &jobj(vec![
                ("status", jstr("passed")),
                ("surface", jstr(surface)),
                ("method", jstr(method)),
            ]),
            ExitCode::SUCCESS,
        ),
        Err(e) => finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("WIRE_TYPE_REJECTED")),
                ("surface", jstr(surface)),
                ("method", jstr(method)),
                ("message", jstr(&e)),
            ]),
            ExitCode::from(1),
        ),
    }
}

fn cmd_verify_bundle(args: &[String]) -> ExitCode {
    if args.len() != 2 || args[0] != "--dir" {
        eprintln!("usage: nervec verify-bundle --dir <generated-dir>");
        return ExitCode::from(2);
    }
    let dir = PathBuf::from(&args[1]);
    if !dir.is_dir() {
        return finish_json(
            &jobj(vec![
                ("status", jstr("unavailable")),
                ("code", jstr("IO_ERROR")),
                (
                    "message",
                    jstr(&format!("bundle directory not found: {}", dir.display())),
                ),
            ]),
            ExitCode::from(2),
        );
    }
    let format_report = |status: &str, r: &nervec::codegen::BundleInventoryReport| {
        jobj(vec![
            ("status", jstr(status)),
            ("expected", JsonValue::Int(r.expected as i64)),
            (
                "present",
                JsonValue::Array(r.present.iter().map(|s| jstr(s)).collect()),
            ),
            (
                "missing",
                JsonValue::Array(r.missing.iter().map(|s| jstr(s)).collect()),
            ),
            (
                "digest_mismatches",
                JsonValue::Array(r.digest_mismatches.iter().map(|s| jstr(s)).collect()),
            ),
            (
                "unexpected_files",
                JsonValue::Array(r.unexpected_files.iter().map(|s| jstr(s)).collect()),
            ),
            (
                "interface",
                match &r.interface {
                    Some(i) => jstr(i),
                    None => JsonValue::Null,
                },
            ),
            (
                "manifest_sha256",
                match &r.manifest_sha256 {
                    Some(h) => jstr(h),
                    None => JsonValue::Null,
                },
            ),
            (
                "first_mismatch",
                match &r.first_mismatch {
                    Some(m) => jstr(m),
                    None => JsonValue::Null,
                },
            ),
        ])
    };
    match verify_bundle_inventory(&dir) {
        Ok(report) => finish_json(&format_report("passed", &report), ExitCode::SUCCESS),
        Err(report) => finish_json(&format_report("failed", &report), ExitCode::from(1)),
    }
}

fn cmd_verify_parity(args: &[String]) -> ExitCode {
    if args.len() != 2 || args[0] != "--socket" {
        eprintln!("usage: nervec verify-parity --socket <path.sock>");
        return ExitCode::from(2);
    }
    let sock_path = PathBuf::from(&args[1]);
    match compare_lab_and_hosted_vectors(&sock_path) {
        Ok(report) => finish_json(
            &jobj(vec![
                ("status", jstr("passed")),
                (
                    "vectors_compared",
                    JsonValue::Int(report.vectors_compared as i64),
                ),
                ("lab_embedding", jstr(&report.lab_embedding)),
                ("hosted_embedding", jstr(&report.hosted_embedding)),
                (
                    "lab_delivered_bytes",
                    jstr(&report.lab_delivered_bytes.to_string()),
                ),
                (
                    "hosted_delivered_bytes",
                    jstr(&report.hosted_delivered_bytes.to_string()),
                ),
                (
                    "lab_opaque_delivered_bytes",
                    jstr(&report.lab_opaque_delivered_bytes.to_string()),
                ),
                (
                    "hosted_opaque_delivered_bytes",
                    jstr(&report.hosted_opaque_delivered_bytes.to_string()),
                ),
                ("opaque_refusal_code", jstr(&report.opaque_refusal_code)),
                (
                    "lab_faults_verified",
                    JsonValue::Int(report.lab_faults_verified as i64),
                ),
            ]),
            ExitCode::SUCCESS,
        ),
        Err(e) => finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("PARITY_DIVERGENCE")),
                ("message", jstr(&e)),
            ]),
            ExitCode::from(1),
        ),
    }
}

fn cmd_contract_kit(args: &[String]) -> ExitCode {
    let nerve_dir = if args.len() == 2 && args[0] == "--nerve-dir" {
        PathBuf::from(&args[1])
    } else if args.is_empty() {
        PathBuf::from("nerve")
    } else {
        eprintln!("usage: nervec contract-kit [--nerve-dir <dir>]");
        return ExitCode::from(2);
    };
    if !nerve_dir.is_dir() {
        return finish_json(
            &jobj(vec![
                ("status", jstr("unavailable")),
                ("code", jstr("IO_ERROR")),
                (
                    "message",
                    jstr(&format!(
                        "nerve directory not found: {}",
                        nerve_dir.display()
                    )),
                ),
            ]),
            ExitCode::from(2),
        );
    }
    match run_contract_kit(&nerve_dir) {
        Ok(r) => finish_json(
            &jobj(vec![
                ("status", jstr("passed")),
                ("evidence_class", jstr("Simulated")),
                (
                    "wide_ints_roundtripped",
                    JsonValue::Int(r.wide_ints_roundtripped as i64),
                ),
                (
                    "epistemic_states_roundtripped",
                    JsonValue::Int(r.epistemic_states_roundtripped as i64),
                ),
                (
                    "duplicate_key_rejections",
                    JsonValue::Int(r.duplicate_key_rejections as i64),
                ),
                (
                    "seeded_violations_caught",
                    JsonValue::Int(r.seeded_violations_caught as i64),
                ),
                (
                    "interfaces_checked",
                    JsonValue::Int(r.interfaces_checked as i64),
                ),
            ]),
            ExitCode::SUCCESS,
        ),
        Err(e) => finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("CONTRACT_KIT_ERROR")),
                ("message", jstr(&e)),
            ]),
            ExitCode::from(1),
        ),
    }
}

/// Judge the replies of any server, one in each line of a file or of standard input. `--foreign`
/// names a text of another principal, which no reply may show without its mark.
fn cmd_judge_replies(args: &[String]) -> ExitCode {
    let (mut foreign, mut file) = (Vec::new(), None);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match (arg == "--foreign").then(|| rest.next()) {
            Some(Some(text)) => foreign.push(text.as_str()),
            None if file.is_none() && !arg.starts_with("--") => file = Some(PathBuf::from(arg)),
            _ => {
                eprintln!("usage: nervec judge-replies [--foreign <text>]... [<file>]");
                return ExitCode::from(2);
            }
        }
    }
    let unavailable = |code: &str, message: &str| {
        finish_json(
            &jobj(vec![
                ("status", jstr("unavailable")),
                ("code", jstr(code)),
                ("message", jstr(message)),
            ]),
            ExitCode::from(2),
        )
    };
    let text = match file {
        Some(path) => match read_text(&path) {
            Ok(text) => text,
            Err(rc) => return rc,
        },
        None => match std::io::read_to_string(std::io::stdin()) {
            Ok(text) => text,
            Err(e) => return unavailable("IO_ERROR", &format!("failed to read the replies: {e}")),
        },
    };
    let (judged, refused) = judge_replies(&text, &foreign);
    if judged == 0 {
        return unavailable("NO_REPLIES", "there was no reply to judge");
    }
    let passed = refused.is_empty();
    let refused = refused.iter().map(|(line, why)| {
        jobj(vec![
            ("line", JsonValue::Int(*line as i64)),
            ("row", jstr(why.row)),
            ("code", jstr(why.code)),
            ("detail", jstr(&why.detail)),
        ])
    });
    finish_json(
        &jobj(vec![
            ("status", jstr(if passed { "passed" } else { "failed" })),
            ("judged", JsonValue::Int(judged as i64)),
            ("refused", JsonValue::Array(refused.collect())),
        ]),
        if passed {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        },
    )
}

fn cmd_retry_matrix(args: &[String]) -> ExitCode {
    if args.len() != 2 || args[0] != "--socket" {
        eprintln!("usage: nervec retry-matrix --socket <path.sock>");
        return ExitCode::from(2);
    }
    let sock_path = PathBuf::from(&args[1]);
    match run_cross_transport_retry_matrix(&sock_path) {
        Ok(r) => finish_json(
            &jobj(vec![
                ("status", jstr("passed")),
                ("evidence_class", jstr("Simulated+Hosted")),
                (
                    "dry_run_mutations",
                    JsonValue::Int(r.dry_run_mutations as i64),
                ),
                (
                    "lab_mutations_after_lost_reply_and_retries",
                    JsonValue::Int(r.lab_mutations_after_lost_reply_and_retries as i64),
                ),
                (
                    "hosted_mutations_after_lost_reply_and_retries",
                    JsonValue::Int(r.hosted_mutations_after_lost_reply_and_retries as i64),
                ),
                ("lab_replayed_token", jstr(&r.lab_replayed_token)),
                ("hosted_replayed_token", jstr(&r.hosted_replayed_token)),
                (
                    "conflict_rejected_both_transports",
                    JsonValue::Bool(r.conflict_rejected_both_transports),
                ),
                (
                    "withheld_on_narrow_grant",
                    JsonValue::Bool(r.withheld_on_narrow_grant),
                ),
                (
                    "foreign_canary_isolated",
                    JsonValue::Bool(r.foreign_canary_isolated),
                ),
                (
                    "envelopes_validated",
                    JsonValue::Int(r.envelopes_validated as i64),
                ),
            ]),
            ExitCode::SUCCESS,
        ),
        Err(e) => finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("RETRY_MATRIX_ERROR")),
                ("message", jstr(&e)),
            ]),
            ExitCode::from(1),
        ),
    }
}

fn cmd_hosted_sample(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) == Some("--serve") {
        use std::io::IsTerminal;
        use std::os::unix::fs::DirBuilderExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        // A pipe ties the fixture to the caller's lifetime, including on a
        // crashed parent. Do not open a terminal or choose a shared endpoint.
        let mut owner = std::io::stdin().lock();
        if owner.is_terminal() {
            eprintln!("--serve needs a lifetime pipe on stdin");
            return ExitCode::from(2);
        }
        let make_private_dir = || -> Result<PathBuf, ExitCode> {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = PathBuf::from(format!("/tmp/nervec-{}-{stamp}", std::process::id()));
            if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir) {
                eprintln!("could not create a private sample directory: {e}");
                return Err(ExitCode::from(7));
            }
            Ok(dir)
        };

        if args.len() == 1 {
            let dir = match make_private_dir() {
                Ok(dir) => dir,
                Err(rc) => return rc,
            };
            let _cleanup = CleanupDir(dir.clone());
            let path = dir.join("lease.sock");
            let _service = match start_cli_lease_sample(&path) {
                Ok(server) => server,
                Err(e) => {
                    eprintln!("could not start a lease sample: {e}");
                    return ExitCode::from(7);
                }
            };
            let ready = jobj(vec![
                ("status", jstr("ready")),
                ("embedding", jstr("Hosted")),
                ("scope", jstr("single-session-fixture")),
                ("socket", jstr(&path.to_string_lossy())),
            ]);
            let mut output = std::io::stdout().lock();
            if writeln!(output, "{}", ready.to_canonical_string())
                .and_then(|()| output.flush())
                .is_err()
            {
                return ExitCode::from(7);
            }
            return match owner.read(&mut [0]) {
                Ok(0) => ExitCode::SUCCESS,
                Ok(_) => {
                    eprintln!("close the lifetime pipe without sending data");
                    ExitCode::from(2)
                }
                Err(_) => ExitCode::from(7),
            };
        }

        // Configured durable / multi-surface / approval-gated Hosted server.
        let mut cfg = SampleServerConfig {
            cli_only: false,
            ..SampleServerConfig::default()
        };
        let mut i = 1usize;
        while i < args.len() {
            match args[i].as_str() {
                "--store" => {
                    i += 1;
                    let Some(p) = args.get(i) else {
                        eprintln!("--store requires a path");
                        return ExitCode::from(2);
                    };
                    cfg.store_path = Some(PathBuf::from(p));
                }
                "--counter-file" => {
                    i += 1;
                    let Some(p) = args.get(i) else {
                        eprintln!("--counter-file requires a path");
                        return ExitCode::from(2);
                    };
                    cfg.counter_path = Some(PathBuf::from(p));
                }
                "--enable-approvals" => cfg.require_r2_approval = true,
                "--require-auth" => cfg.require_session_auth = true,
                "--concurrent" => cfg.concurrent = true,
                "--session" => {
                    i += 1;
                    let Some(s) = args.get(i) else {
                        eprintln!("--session requires a value");
                        return ExitCode::from(2);
                    };
                    cfg.session = Some(s.clone());
                }
                "--extra-session" => {
                    i += 1;
                    let Some(s) = args.get(i) else {
                        eprintln!("--extra-session requires a value");
                        return ExitCode::from(2);
                    };
                    cfg.extra_sessions.push(s.clone());
                }
                "--epoch" => {
                    i += 1;
                    let Some(ep) = args
                        .get(i)
                        .and_then(|s| parse_canonical_u64_str(s).ok())
                        .filter(|&v| v >= 1)
                    else {
                        eprintln!("--epoch requires a positive integer");
                        return ExitCode::from(2);
                    };
                    cfg.epoch = Some(ep);
                }
                "--session-secret-file" => {
                    i += 1;
                    cfg.session_secret = match secret_of("--session-secret-file", args.get(i)) {
                        Ok(secret) => Some(secret),
                        Err(refused) => return refused,
                    };
                }
                other if other == "--session-secret" || other.starts_with("--session-secret=") => {
                    eprintln!("{}", secret_input::not_an_option("--session-secret"));
                    return ExitCode::from(2);
                }
                "--clock-ms" => {
                    i += 1;
                    let Some(ms) = args.get(i).and_then(|s| parse_canonical_u64_str(s).ok()) else {
                        eprintln!("--clock-ms requires a non-negative canonical u64");
                        return ExitCode::from(2);
                    };
                    cfg.clock_ms = Some(ms);
                }
                _ => {
                    eprintln!("unknown --serve option");
                    return ExitCode::from(2);
                }
            }
            i += 1;
        }
        let dir = match make_private_dir() {
            Ok(dir) => dir,
            Err(rc) => return rc,
        };
        let _cleanup = CleanupDir(dir.clone());
        let path = dir.join("lease.sock");
        let session_label = cfg
            .session
            .clone()
            .unwrap_or_else(|| "ses_g1_01".to_string());
        let epoch_label = cfg.epoch.unwrap_or(1);
        let _service = match start_lease_sample_configured(&path, cfg) {
            Ok((server, _)) => server,
            Err(e) => {
                eprintln!("could not start configured lease sample: {e}");
                return ExitCode::from(7);
            }
        };
        let ready = jobj(vec![
            ("status", jstr("ready")),
            ("embedding", jstr("Hosted")),
            ("scope", jstr("durable-approval-fixture")),
            ("socket", jstr(&path.to_string_lossy())),
            ("session", jstr(&session_label)),
            ("epoch", jstr(&epoch_label.to_string())),
        ]);
        let mut output = std::io::stdout().lock();
        if writeln!(output, "{}", ready.to_canonical_string())
            .and_then(|()| output.flush())
            .is_err()
        {
            return ExitCode::from(7);
        }
        return match owner.read(&mut [0]) {
            Ok(0) => ExitCode::SUCCESS,
            Ok(_) => {
                eprintln!("close the lifetime pipe without sending data");
                ExitCode::from(2)
            }
            Err(_) => ExitCode::from(7),
        };
    }
    if args.len() != 2 || args[0] != "--socket" {
        eprintln!("usage: nervec hosted-sample --socket <path.sock> | --serve");
        return ExitCode::from(2);
    }
    let sock_path = PathBuf::from(&args[1]);
    match run_hosted_sample(&sock_path) {
        Ok(report) => finish_json(
            &jobj(vec![("status", jstr("passed")), ("report", report)]),
            ExitCode::SUCCESS,
        ),
        Err(e) => finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("HOSTED_SAMPLE_ERROR")),
                ("message", jstr(&e)),
            ]),
            ExitCode::from(1),
        ),
    }
}

fn cmd_fos(args: &[String]) -> ExitCode {
    let mut nerve_path = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--" => break,
            "--nerve" => {
                i += 1;
                let Some(p) = args.get(i).filter(|p| !p.starts_with("--")) else {
                    eprintln!("--nerve requires a file path");
                    return ExitCode::from(2);
                };
                if nerve_path.replace(PathBuf::from(p)).is_some() {
                    eprintln!("--nerve must select exactly one interface");
                    return ExitCode::from(2);
                }
            }
            flag if nervec::fos_cli::option_takes_value(flag)
                || matches!(flag, "--plane-socket" | "--principal") =>
            {
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    let lease_src = nerve_path.as_ref().map(read_nerve_bounded_text).transpose();
    let lease_src = match lease_src {
        Ok(src) => src,
        Err(why) => {
            eprintln!("{why}");
            return ExitCode::from(2);
        }
    };
    let source = lease_src
        .as_deref()
        .unwrap_or(include_str!("../../../../nerve/lease.nerve"));
    let mut dynamic_value_flags = BTreeSet::new();
    if let Ok(iface) = parse_and_validate_bytes(source.as_bytes()) {
        for svc in &iface.services {
            for m in &svc.methods {
                for p in &m.params {
                    if p.ty.wire_encoding() != "boolean" {
                        let flag = format!("--{}", p.name.replace('_', "-"));
                        if p.ty.is_secret() {
                            dynamic_value_flags.insert(format!("{flag}-file"));
                        } else {
                            dynamic_value_flags.insert(flag);
                        }
                    }
                }
            }
        }
    }

    let mut narrow = false;
    let mut read_foreign_stdin = false;
    let mut fos_args: Vec<String> = Vec::new();
    let mut positional = Vec::new();
    let mut after_double_dash = false;
    let mut i = 0usize;
    while i < args.len() {
        if after_double_dash {
            fos_args.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => {
                after_double_dash = true;
                fos_args.push("--".into());
            }
            "--nerve" => {
                i += 1;
            }
            "--narrow-clearance" if !narrow => narrow = true,
            "--read-foreign-stdin" if !read_foreign_stdin => read_foreign_stdin = true,
            flag if nervec::fos_cli::option_takes_value(flag)
                || matches!(flag, "--plane-socket" | "--principal")
                || dynamic_value_flags.contains(flag) =>
            {
                fos_args.push(flag.into());
                i += 1;
                // Keep a misplaced control flag visible to the runtime so
                // stripping wrapper options cannot repair a malformed write.
                if let Some(value) = args.get(i) {
                    fos_args.push(value.clone());
                }
            }
            other => {
                if !other.starts_with("--") {
                    positional.push(other);
                }
                fos_args.push(other.to_string());
            }
        }
        i += 1;
    }
    let mut rt = match FosRuntime::from_nerve(source, narrow) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fos runtime init failed: {e}");
            return ExitCode::from(2);
        }
    };
    if read_foreign_stdin && positional != ["lease", "inspect-foreign"] {
        // Reject as an unsupported option without blocking on a pipe.
        fos_args.push("--read-foreign-stdin".into());
        read_foreign_stdin = false;
    }
    let stdin_buf = if read_foreign_stdin {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            eprintln!("foreign text requires a pipe or file");
            return ExitCode::from(2);
        }
        let mut s = String::new();
        if std::io::stdin().read_to_string(&mut s).is_err() {
            return ExitCode::from(2);
        }
        Some(s)
    } else {
        None
    };
    let reply = rt.execute(&fos_args, stdin_buf.as_deref());
    let mut rendered = reply.rendered;
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    if let Err(rc) = write_stdout_all(&rendered) {
        return rc;
    }
    ExitCode::from(reply.exit_code)
}

fn cmd_fos_scenario(args: &[String]) -> ExitCode {
    let mut nerve_path = PathBuf::from("nerve/lease.nerve");
    let mut sock_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--nerve" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("--nerve requires a path");
                    return ExitCode::from(2);
                };
                nerve_path = PathBuf::from(p);
            }
            "--socket" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("--socket requires a path");
                    return ExitCode::from(2);
                };
                sock_path = Some(PathBuf::from(p));
            }
            other => {
                eprintln!("unknown fos-scenario option `{other}`");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(sock) = sock_path else {
        eprintln!("usage: nervec fos-scenario --nerve <path> --socket <path.sock>");
        return ExitCode::from(2);
    };
    let lease_src = match read_nerve_bounded_text(&nerve_path) {
        Ok(src) => src,
        Err(why) => {
            eprintln!("{why}");
            return ExitCode::from(2);
        }
    };
    match run_fos_retry_scenario(&lease_src, &sock) {
        Ok(report) => finish_json(&report, ExitCode::SUCCESS),
        Err(e) => finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("FOS_SCENARIO_ERROR")),
                ("message", jstr(&e)),
            ]),
            ExitCode::from(1),
        ),
    }
}

fn cmd_fos_verify_stream(args: &[String]) -> ExitCode {
    let mut fmt = OutputFormat::Json;
    let mut exit_code: u8 = 0;
    let mut expected_embedding: Option<String> = None;
    let mut expect_replayed: Option<bool> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| OutputFormat::parse(s).ok()) else {
                    eprintln!("invalid --format");
                    return ExitCode::from(2);
                };
                fmt = v;
            }
            "--exit" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<u8>().ok()) else {
                    eprintln!("invalid --exit");
                    return ExitCode::from(2);
                };
                exit_code = v;
            }
            "--expected-embedding" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("invalid --expected-embedding");
                    return ExitCode::from(2);
                };
                expected_embedding = Some(v.clone());
            }
            "--expect-replayed" => {
                expect_replayed = Some(true);
            }
            other => {
                eprintln!("unknown fos-verify-stream option `{other}`");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let mut buf = String::new();
    // What came before a failed read is not the stream, even if it looks whole.
    let checked = std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("UNREADABLE_STREAM: {e}"))
        .and_then(|_| {
            verify_cli_stream_with_options(
                fmt,
                exit_code,
                &buf,
                expected_embedding.as_deref(),
                expect_replayed,
            )
        });
    match checked {
        Ok(()) => finish_json(
            &jobj(vec![
                ("status", jstr("passed")),
                ("format", jstr(fmt.as_str())),
                ("exit_code", JsonValue::Int(i64::from(exit_code))),
            ]),
            ExitCode::SUCCESS,
        ),
        Err(e) => finish_json(
            &jobj(vec![("status", jstr("failed")), ("message", jstr(&e))]),
            ExitCode::from(1),
        ),
    }
}

fn send_unix_line(
    sock_path: &Path,
    payload: &JsonValue,
) -> Result<Result<JsonValue, String>, String> {
    let mut stream = nervec::plane_session::connect_agent_socket(sock_path, None)
        .map_err(|e| format!("connect before admission failed: {e}"))?;
    let timeout = Some(Duration::from_secs(5));
    stream
        .set_read_timeout(timeout)
        .and_then(|()| stream.set_write_timeout(timeout))
        .map_err(|e| format!("no time limit before admission: {e}"))?;
    let line = format!("{}\n", payload.to_canonical_string());
    if let Err(e) = stream
        .write_all(line.as_bytes())
        .and_then(|()| stream.flush())
    {
        return Ok(Err(format!("write interrupted after connect: {e}")));
    }
    let mut reader = BufReader::new(stream).take(1 << 20);
    let mut reply = String::new();
    match reader.read_line(&mut reply) {
        Ok(n) if n > 0 && reply.ends_with('\n') => {
            Ok(parse_json(reply.trim()).map_err(|e| format!("invalid JSON reply: {e}")))
        }
        _ => Ok(Err("lost reply after dispatch".into())),
    }
}

/// Generated MCP JSON-RPC 2.0 surface driven directly from `mcp_tools.json` (`fos-g4bbx`).
fn cmd_mcp_call(args: &[String]) -> ExitCode {
    let mut bundle_dir: Option<PathBuf> = None;
    let mut sock_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                i += 1;
                bundle_dir = args.get(i).map(PathBuf::from);
            }
            "--socket" => {
                i += 1;
                sock_path = args.get(i).map(PathBuf::from);
            }
            _ => {
                eprintln!("usage: nervec mcp-call --bundle <dir> --socket <path.sock>");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(bundle_dir), Some(sock_path)) = (bundle_dir, sock_path) else {
        eprintln!("usage: nervec mcp-call --bundle <dir> --socket <path.sock>");
        return ExitCode::from(2);
    };
    if verify_bundle_inventory(&bundle_dir).is_err() {
        return finish_json(
            &jobj(vec![
                ("jsonrpc", jstr("2.0")),
                ("id", JsonValue::Null),
                (
                    "error",
                    jobj(vec![
                        ("code", JsonValue::Int(-32002)),
                        ("message", jstr("invalid generated Nerve bundle")),
                    ]),
                ),
            ]),
            ExitCode::from(2),
        );
    }
    let mcp_tools_raw = match read_text(&bundle_dir.join("mcp_tools.json")) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let Ok(mcp_tools_doc) = parse_json(&mcp_tools_raw) else {
        return ExitCode::from(2);
    };
    let mut stdin_buf = String::new();
    if std::io::stdin().read_to_string(&mut stdin_buf).is_err() {
        return ExitCode::from(2);
    }
    let rpc = match parse_json(stdin_buf.trim()) {
        Ok(v) => v,
        Err(e) => {
            return finish_json(
                &jobj(vec![
                    ("jsonrpc", jstr("2.0")),
                    ("id", JsonValue::Null),
                    (
                        "error",
                        jobj(vec![
                            ("code", JsonValue::Int(-32700)),
                            ("message", jstr(&format!("malformed MCP JSON-RPC: {e}"))),
                        ]),
                    ),
                ]),
                ExitCode::from(2),
            );
        }
    };
    let rpc_id = rpc.get("id").cloned().unwrap_or(JsonValue::Null);
    if rpc.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0")
        || rpc.get("method").and_then(JsonValue::as_str) != Some("tools/call")
    {
        return finish_json(
            &jobj(vec![
                ("jsonrpc", jstr("2.0")),
                ("id", rpc_id),
                (
                    "error",
                    jobj(vec![
                        ("code", JsonValue::Int(-32601)),
                        ("message", jstr("expected JSON-RPC 2.0 tools/call")),
                    ]),
                ),
            ]),
            ExitCode::from(2),
        );
    }
    let invalid_params = |id: JsonValue, msg: &str| {
        finish_json(
            &jobj(vec![
                ("jsonrpc", jstr("2.0")),
                ("id", id),
                (
                    "error",
                    jobj(vec![
                        ("code", JsonValue::Int(-32602)),
                        ("message", jstr(msg)),
                    ]),
                ),
            ]),
            ExitCode::from(2),
        )
    };
    let Some(params) = rpc.get("params").and_then(JsonValue::as_object) else {
        return invalid_params(rpc_id, "params must be a JSON object");
    };
    let Some(tool_name) = params.get("name").and_then(JsonValue::as_str) else {
        return invalid_params(rpc_id, "params.name must be a string");
    };
    let Some(arguments) = params.get("arguments").and_then(JsonValue::as_object) else {
        return invalid_params(rpc_id, "params.arguments must be a JSON object");
    };
    let ctx = match params.get("context") {
        None | Some(JsonValue::Null) => BTreeMap::new(),
        Some(JsonValue::Object(map)) => map.clone(),
        Some(_) => {
            return invalid_params(rpc_id, "params.context must be a JSON object");
        }
    };

    let bundle_interface = mcp_tools_doc
        .get("interface")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let mut wire_method_name: Option<String> = None;
    let mut schema_id_name: Option<String> = None;
    let mut declared_effect: Option<String> = None;
    let mut supports_dry_run = false;
    let mut is_declared_nerve_method = false;
    if let Some(tools) = mcp_tools_doc.get("tools").and_then(JsonValue::as_array) {
        for tool in tools {
            if tool.get("name").and_then(JsonValue::as_str) == Some(tool_name) {
                let bare_method = tool
                    .get("method")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string);
                schema_id_name = tool
                    .get("schema")
                    .and_then(|s| s.get("schema_id"))
                    .and_then(JsonValue::as_str)
                    .map(str::to_string);
                wire_method_name = if bundle_interface == "fos.lease@1" {
                    bare_method
                } else {
                    schema_id_name
                        .as_deref()
                        .and_then(wire_from_schema_id)
                        .map(str::to_string)
                        .or(bare_method)
                };
                declared_effect = tool
                    .get("effect")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string);
                supports_dry_run = tool
                    .get("inputSchema")
                    .and_then(|s| s.get("properties"))
                    .and_then(|p| p.get("dry_run"))
                    .is_some();
                is_declared_nerve_method = true;
                break;
            }
        }
    }
    let method = match wire_method_name.as_deref() {
        Some(m) => m,
        None if bundle_interface == "fos.lease@1" => match tool_name {
            "fos_lease_status" => "status",
            "fos_lease_approve_challenge" => "approve_challenge",
            "fos_lease_batch" => "batch",
            "fos_lease_compact" => "compact",
            "fos_lease_check_write" => "check_write",
            "fos_lease_complete_sync" => "complete_sync",
            _ => {
                return finish_json(
                    &jobj(vec![
                        ("jsonrpc", jstr("2.0")),
                        ("id", rpc_id),
                        (
                            "error",
                            jobj(vec![
                                ("code", JsonValue::Int(-32602)),
                                ("message", jstr("unknown MCP tool name")),
                            ]),
                        ),
                    ]),
                    ExitCode::from(2),
                );
            }
        },
        None => {
            return finish_json(
                &jobj(vec![
                    ("jsonrpc", jstr("2.0")),
                    ("id", rpc_id),
                    (
                        "error",
                        jobj(vec![
                            ("code", JsonValue::Int(-32602)),
                            ("message", jstr("unknown MCP tool name")),
                        ]),
                    ),
                ]),
                ExitCode::from(2),
            );
        }
    };
    let schema_label = schema_id_name.unwrap_or_else(|| format!("fos.lease.{method}.v1"));
    let reject_wire = |rpc_id: JsonValue, err: &str| -> ExitCode {
        let structured = jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("tool_version", jstr("nervec-mcp-surface/0.1.0")),
            ("data", JsonValue::Null),
            (
                "meta",
                jobj(vec![
                    ("schema", jstr(&schema_label)),
                    ("anchor", jstr("mcp-client-precheck")),
                    ("surface", jstr("mcp")),
                    ("embedding", jstr("Hosted")),
                ]),
            ),
            ("warnings", JsonValue::Array(Vec::new())),
            ("commands", JsonValue::Array(Vec::new())),
            (
                "error",
                jobj(vec![
                    ("code", jstr("WIRE_TYPE_REJECTED")),
                    ("class", jstr("usage")),
                    ("message", jstr(err)),
                    ("wrote", jstr("none")),
                    ("retryable", JsonValue::Bool(false)),
                    ("fix", JsonValue::Array(Vec::new())),
                ]),
            ),
        ]);
        finish_json(
            &jobj(vec![
                ("jsonrpc", jstr("2.0")),
                ("id", rpc_id),
                (
                    "result",
                    jobj(vec![
                        ("isError", JsonValue::Bool(true)),
                        ("structuredContent", structured),
                    ]),
                ),
            ]),
            ExitCode::from(2),
        )
    };

    let sample_ctx_keys = [
        "approval_id",
        "approval_token",
        "withhold_holder",
        "clearance",
        "key_ttl",
        "challenge_ttl",
    ];
    let mut wire_args = arguments.clone();
    if bundle_interface == "fos.lease@1" {
        // Validate declared Nerve arguments strictly against `mcp_tools.json`, then check
        // each lease-sample `params.context` overlay option by its own sample type.
        if is_declared_nerve_method {
            let arg_doc = JsonValue::Object(arguments.clone()).to_canonical_string();
            if let Err(err) = verify_wire_against_generated(&bundle_dir, "mcp", tool_name, &arg_doc)
            {
                return reject_wire(rpc_id, &err);
            }
        }
        for k in sample_ctx_keys {
            if let Some(v) = ctx.get(k) {
                let allowed = match k {
                    "key_ttl" => matches!(method, "acquire" | "revoke"),
                    "challenge_ttl" | "approval_id" | "approval_token" => method == "revoke",
                    "withhold_holder" | "clearance" => {
                        matches!(method, "acquire" | "list" | "show" | "status")
                    }
                    _ => false,
                };
                if !allowed {
                    return reject_wire(
                        rpc_id,
                        &format!("context option `{k}` is not valid for lease method `{method}`"),
                    );
                }
                let type_ok = match k {
                    "key_ttl" | "challenge_ttl" => v.as_str().is_some_and(is_valid_duration_str),
                    "approval_id" | "approval_token" => v
                        .as_str()
                        .is_some_and(|s| !s.trim().is_empty() && !s.chars().any(char::is_control)),
                    "withhold_holder" | "clearance" => v.as_bool().is_some(),
                    _ => false,
                };
                if !type_ok {
                    return reject_wire(
                        rpc_id,
                        &format!("invalid value for lease sample context option `{k}`"),
                    );
                }
                wire_args.insert(k.to_string(), v.clone());
            }
        }
    } else {
        for k in sample_ctx_keys {
            if let Some(v) = ctx.get(k) {
                wire_args.insert(k.to_string(), v.clone());
            }
        }
        // Validate the exact `wire_args` that will be transmitted, with no exceptions.
        if is_declared_nerve_method {
            let wire_doc = JsonValue::Object(wire_args.clone()).to_canonical_string();
            if let Err(err) =
                verify_wire_against_generated(&bundle_dir, "mcp", tool_name, &wire_doc)
            {
                return reject_wire(rpc_id, &err);
            }
        }
    }
    if wire_args
        .get("idempotency_key")
        .and_then(JsonValue::as_str)
        .is_some_and(str::is_empty)
    {
        return reject_wire(
            rpc_id,
            "an empty `idempotency_key` names no request; choose a non-empty key or omit it",
        );
    }

    let principal = ctx
        .get("principal")
        .and_then(JsonValue::as_str)
        .unwrap_or("agent/BlueStork");
    let grants = ctx
        .get("grants")
        .cloned()
        .unwrap_or_else(|| JsonValue::Array(Vec::new()));
    let req_id = format!("nervec-mcp-{}-{:016x}", std::process::id(), unique());
    let mut frame_pairs = vec![
        ("request_id", jstr(&req_id)),
        ("surface", jstr("mcp")),
        ("wire_protocol", jstr("mcp-jsonrpc-2.0")),
        ("method", jstr(method)),
        ("principal", jstr(principal)),
        ("grants", grants),
        ("args", JsonValue::Object(wire_args)),
    ];
    for k in [
        "session",
        "epoch",
        "session_mac",
        "mode",
        "drop_reply",
        "drop_reply_on_commit",
        "require_approval",
        "simulate_deadline",
        "cancel_before_dispatch",
        "cancel_after_dispatch",
    ] {
        if let Some(v) = ctx.get(k) {
            frame_pairs.push((k, v.clone()));
        }
    }
    let method_mutates = match declared_effect.as_deref() {
        Some("R0") => false,
        Some(_) => true,
        None => matches!(
            method,
            "acquire" | "revoke" | "approve_challenge" | "batch" | "compact" | "complete_sync"
        ),
    };
    let dry_run_requested =
        supports_dry_run && arguments.get("dry_run").and_then(JsonValue::as_bool) == Some(true);
    let is_mutation = method_mutates && !dry_run_requested;
    let frame = jobj(frame_pairs);

    let emit_mcp = |rpc_id: JsonValue, env: JsonValue| -> ExitCode {
        let exit = reply_exit(&env).unwrap_or(16);
        let is_err = env.get("ok").and_then(JsonValue::as_bool) != Some(true);
        finish_json(
            &jobj(vec![
                ("jsonrpc", jstr("2.0")),
                ("id", rpc_id),
                (
                    "result",
                    jobj(vec![
                        ("isError", JsonValue::Bool(is_err)),
                        ("structuredContent", env),
                    ]),
                ),
            ]),
            ExitCode::from(exit),
        )
    };

    let ask_status = jobj(vec![
        (
            "command",
            jstr("fos lease status --idempotency-key <saved-key>"),
        ),
        ("rationale", jstr("Ask what became of the request")),
        ("effect", jstr("R0")),
        ("destructive", JsonValue::Bool(false)),
    ]);
    let make_local_err = |class: &str,
                          err_code: &str,
                          msg: &str,
                          wrote: &str,
                          retryable: bool,
                          fix: Vec<JsonValue>| {
        jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("tool_version", jstr("nervec-mcp-surface/0.1.0")),
            ("data", JsonValue::Null),
            (
                "meta",
                jobj(vec![
                    ("schema", jstr(&schema_label)),
                    ("anchor", jstr("hosted-live-cut-1")),
                    ("surface", jstr("mcp")),
                    ("embedding", jstr("Hosted")),
                    ("principal", jstr(principal)),
                ]),
            ),
            ("warnings", JsonValue::Array(Vec::new())),
            ("commands", JsonValue::Array(Vec::new())),
            (
                "error",
                jobj(vec![
                    ("code", jstr(err_code)),
                    ("class", jstr(class)),
                    ("message", jstr(msg)),
                    ("wrote", jstr(wrote)),
                    ("retryable", JsonValue::Bool(retryable)),
                    ("fix", JsonValue::Array(fix)),
                ]),
            ),
        ])
    };

    match send_unix_line(&sock_path, &frame) {
        Err(_) => emit_mcp(
            rpc_id,
            make_local_err(
                "unavailable",
                "HOSTED_TRANSPORT_ERROR",
                "MCP transport could not connect before admission",
                "none",
                true,
                vec![],
            ),
        ),
        Ok(Err(_)) => {
            if is_mutation {
                emit_mcp(
                    rpc_id,
                    make_local_err(
                        "unknown_outcome",
                        "REPLY_LOST_UNKNOWN",
                        "dispatch may have occurred; do not resend; query fos_lease_status by saved key",
                        "unknown",
                        false,
                        vec![ask_status.clone()],
                    ),
                )
            } else {
                emit_mcp(
                    rpc_id,
                    make_local_err(
                        "unavailable",
                        "REPLY_UNAVAILABLE",
                        "could not verify read-only MCP reply",
                        "none",
                        true,
                        vec![],
                    ),
                )
            }
        }
        Ok(Ok(reply)) => {
            let emb_ok = reply
                .get("meta")
                .and_then(|m| m.get("embedding"))
                .and_then(JsonValue::as_str)
                == Some("Hosted");
            let surface_ok = reply
                .get("meta")
                .and_then(|m| m.get("surface"))
                .and_then(JsonValue::as_str)
                == Some("mcp");
            let reply_req_id = reply
                .get("meta")
                .and_then(|m| m.get("request_id"))
                .and_then(JsonValue::as_str);
            let reply_digest = reply
                .get("meta")
                .and_then(|m| m.get("request_digest"))
                .and_then(JsonValue::as_str);
            let expected_digest = request_digest(&frame);
            let corr_ok = (reply_req_id.is_some() || reply_digest.is_some())
                && reply_req_id.is_none_or(|r| r == req_id.as_str())
                && reply_digest.is_none_or(|d| d == expected_digest.as_str());
            let whole = validate_agent_envelope(&reply, &[]).is_ok();
            if !whole || !emb_ok || !surface_ok || !corr_ok {
                if is_mutation {
                    return emit_mcp(
                        rpc_id,
                        make_local_err(
                            "unknown_outcome",
                            "UNVERIFIED_MUTATION_REPLY",
                            "untrusted or wrong-class MCP reply after possible mutation; query fos_lease_status",
                            "unknown",
                            false,
                            vec![ask_status.clone()],
                        ),
                    );
                }
                // A whole reply of another evidence class or for another surface is not from the
                // service that was asked. `nervec fos lease list` says the same about it.
                if whole && !(emb_ok && surface_ok) {
                    return emit_mcp(
                        rpc_id,
                        make_local_err(
                            "unavailable",
                            "REPLY_UNAVAILABLE",
                            "could not verify read-only MCP reply",
                            "none",
                            true,
                            vec![],
                        ),
                    );
                }
                // As in `nervec fos`: a peer that breaks the contract does so again on a repetition.
                let (code, message) = if corr_ok {
                    (
                        "MALFORMED_PEER_REPLY",
                        "the reply to this read breaks the interface contract",
                    )
                } else {
                    (
                        "MISMATCHED_REQUEST_ID",
                        "the reply to this read does not name this request",
                    )
                };
                return emit_mcp(
                    rpc_id,
                    make_local_err("internal", code, message, "none", false, vec![]),
                );
            }
            emit_mcp(rpc_id, reply)
        }
    }
}

/// The secret in the file that an option names, or the exit code of the refusal.
fn secret_of(option: &str, path: Option<&String>) -> Result<String, ExitCode> {
    let nowhere = || Err(std::io::Error::other("no file is named"));
    let read = path.map_or_else(nowhere, |path| secret_input::from_file(path));
    read.map_err(|why| {
        eprintln!("no secret in the file of {option}: {why}");
        ExitCode::from(2)
    })
}

fn cmd_approve_challenge(args: &[String]) -> ExitCode {
    let mut sock_path: Option<PathBuf> = None;
    let mut challenge_id: Option<String> = None;
    let mut decision: Option<String> = None;
    let mut approver = "warden/HumanReviewer".to_string();
    let mut surface = "cli".to_string();
    let mut session: Option<String> = None;
    let mut epoch: Option<u64> = None;
    let mut session_mac: Option<String> = None;
    let mut session_secret: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("approve-challenge: --socket requires a path");
                    return ExitCode::from(2);
                };
                sock_path = Some(PathBuf::from(p));
            }
            "--challenge-id" => {
                i += 1;
                let Some(id) = args.get(i) else {
                    eprintln!("approve-challenge: --challenge-id requires a value");
                    return ExitCode::from(2);
                };
                challenge_id = Some(id.clone());
            }
            "--decision" => {
                i += 1;
                let Some(d) = args.get(i) else {
                    eprintln!("approve-challenge: --decision requires approve or deny");
                    return ExitCode::from(2);
                };
                decision = Some(d.clone());
            }
            "--approver" => {
                i += 1;
                let Some(a) = args.get(i) else {
                    eprintln!("approve-challenge: --approver requires a value");
                    return ExitCode::from(2);
                };
                approver = a.clone();
            }
            "--surface" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("approve-challenge: --surface requires a value");
                    return ExitCode::from(2);
                };
                surface = s.clone();
            }
            "--session" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("approve-challenge: --session requires a value");
                    return ExitCode::from(2);
                };
                session = Some(s.clone());
            }
            "--epoch" => {
                i += 1;
                let Some(ep) = args
                    .get(i)
                    .and_then(|s| parse_canonical_u64_str(s).ok())
                    .filter(|&v| v >= 1)
                else {
                    eprintln!("approve-challenge: --epoch requires a positive integer");
                    return ExitCode::from(2);
                };
                epoch = Some(ep);
            }
            option @ ("--session-mac-file" | "--session-secret-file") => {
                i += 1;
                let secret = match secret_of(option, args.get(i)) {
                    Ok(secret) => Some(secret),
                    Err(refused) => return refused,
                };
                if option == "--session-mac-file" {
                    session_mac = secret;
                } else {
                    session_secret = secret;
                }
            }
            option @ ("--session-mac" | "--session-secret") => {
                eprintln!("{}", secret_input::not_an_option(option));
                return ExitCode::from(2);
            }
            other if other.starts_with("--session-mac=") => {
                eprintln!("{}", secret_input::not_an_option("--session-mac"));
                return ExitCode::from(2);
            }
            other if other.starts_with("--session-secret=") => {
                eprintln!("{}", secret_input::not_an_option("--session-secret"));
                return ExitCode::from(2);
            }
            _ => {
                eprintln!("unknown approve-challenge option");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(sock_path), Some(challenge_id), Some(decision)) = (sock_path, challenge_id, decision)
    else {
        eprintln!(
            "usage: nervec approve-challenge --socket <sock> --challenge-id <id> --decision <approve|deny>"
        );
        return ExitCode::from(2);
    };
    let mut pairs = vec![
        ("surface", jstr(&surface)),
        ("method", jstr("approve_challenge")),
        ("principal", jstr(&approver)),
        ("grants", JsonValue::Array(vec![jstr("warden(approve)")])),
        (
            "args",
            jobj(vec![
                ("challenge_id", jstr(&challenge_id)),
                ("decision", jstr(&decision)),
            ]),
        ),
    ];
    let eff_sess = session.as_deref().unwrap_or("ses_g1_01");
    let eff_epoch = epoch.unwrap_or(1);
    if let Some(s) = &session {
        pairs.push(("session", jstr(s)));
    }
    if let Some(ep) = epoch {
        pairs.push(("epoch", jstr(&ep.to_string())));
    }
    if let Some(mac) = session_mac {
        pairs.push(("session_mac", jstr(&mac)));
    } else if let Some(sec) = session_secret {
        pairs.push((
            "session_mac",
            jstr(&sign_session_mac(&sec, &approver, eff_sess, eff_epoch)),
        ));
    }
    let frame = jobj(pairs);
    let make_unknown_env = |code: &str, msg: &str| {
        jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("tool_version", jstr(FOS_TOOL_VERSION)),
            ("data", JsonValue::Null),
            (
                "meta",
                jobj(vec![
                    ("schema", jstr("fos.lease.approve_challenge.v1")),
                    ("anchor", jstr("hosted-live-cut-1")),
                    ("surface", jstr(&surface)),
                    ("embedding", jstr("Hosted")),
                    ("principal", jstr(&approver)),
                ]),
            ),
            ("warnings", JsonValue::Array(Vec::new())),
            ("commands", JsonValue::Array(Vec::new())),
            (
                "error",
                jobj(vec![
                    ("code", jstr(code)),
                    ("class", jstr("unknown_outcome")),
                    ("message", jstr(msg)),
                    ("wrote", jstr("unknown")),
                    ("retryable", JsonValue::Bool(false)),
                    ("fix", JsonValue::Array(Vec::new())),
                ]),
            ),
        ])
    };
    match send_unix_line(&sock_path, &frame) {
        Err(_) => {
            eprintln!("approve-challenge: transport connect failed before admission");
            ExitCode::from(7)
        }
        Ok(Err(_)) => {
            eprintln!("approve-challenge: reply lost after dispatch; outcome unknown");
            finish_json(
                &make_unknown_env(
                    "REPLY_LOST_UNKNOWN",
                    "approve_challenge reply lost after possible mutation dispatch; inspect challenge state before acting",
                ),
                ExitCode::from(11),
            )
        }
        Ok(Ok(reply)) => {
            let emb_ok = reply
                .get("meta")
                .and_then(|m| m.get("embedding"))
                .and_then(JsonValue::as_str)
                == Some("Hosted");
            let digest_ok = reply
                .get("meta")
                .and_then(|m| m.get("request_digest"))
                .and_then(JsonValue::as_str)
                == Some(&request_digest(&frame));
            if validate_agent_envelope(&reply, &[]).is_err() || !emb_ok || !digest_ok {
                eprintln!("approve-challenge: unverified reply after dispatch; outcome unknown");
                return finish_json(
                    &make_unknown_env(
                        "UNVERIFIED_MUTATION_REPLY",
                        "untrusted or mismatched reply after possible approve_challenge mutation; inspect challenge state",
                    ),
                    ExitCode::from(11),
                );
            }
            finish_json(&reply, ExitCode::from(reply_exit(&reply).unwrap_or(16)))
        }
    }
}

/// Real child-process wait wrapper distinguishing child exit codes (0/1/11/91/137, SIGKILL 9)
/// from top-level Appendix D.2 envelope status (`fos-g4bbx`).
fn cmd_wait_child(args: &[String]) -> ExitCode {
    let mut format = OutputFormat::Json;
    let mut timeout_ms: Option<u64> = None;
    let mut simulate_lost_launch = false;
    let mut kill_sigkill = false;
    let mut cmd_start: Option<usize> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let Some(f) = args.get(i).and_then(|s| OutputFormat::parse(s).ok()) else {
                    return ExitCode::from(2);
                };
                format = f;
            }
            "--timeout-ms" => {
                i += 1;
                let Some(ms) = args.get(i).and_then(|s| parse_canonical_u64_str(s).ok()) else {
                    eprintln!("wait-child: --timeout-ms requires a canonical non-negative integer");
                    return ExitCode::from(2);
                };
                timeout_ms = Some(ms);
            }
            "--simulate-lost-launch" => simulate_lost_launch = true,
            "--kill-sigkill" => kill_sigkill = true,
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            _ => return ExitCode::from(2),
        }
        i += 1;
    }
    let Some(start) = cmd_start else {
        eprintln!(
            "usage: nervec wait-child [--timeout-ms N] [--simulate-lost-launch] [--kill-sigkill] -- <cmd> [args...]"
        );
        return ExitCode::from(2);
    };
    let Some((prog, prog_args)) = args[start..].split_first() else {
        return ExitCode::from(2);
    };

    let emit_env = |exit_code: u8, env: JsonValue| -> ExitCode {
        let mut rendered = render_envelope(&env, format);
        if !rendered.ends_with('\n') {
            rendered.push('\n');
        }
        if let Err(rc) = write_stdout_all(&rendered) {
            return rc;
        }
        ExitCode::from(exit_code)
    };

    if simulate_lost_launch {
        let env = jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("tool_version", jstr(FOS_TOOL_VERSION)),
            ("data", JsonValue::Null),
            (
                "meta",
                jobj(vec![
                    ("schema", jstr("fos.wait.child.v1")),
                    ("anchor", jstr("hosted-live-cut-1")),
                    ("embedding", jstr("Hosted")),
                ]),
            ),
            ("warnings", JsonValue::Array(Vec::new())),
            ("commands", JsonValue::Array(Vec::new())),
            (
                "error",
                jobj(vec![
                    ("code", jstr("LAUNCH_OUTCOME_UNKNOWN")),
                    ("class", jstr("unknown_outcome")),
                    (
                        "message",
                        jstr(
                            "child launch reply lost after possible spawn; query process status rather than relaunching",
                        ),
                    ),
                    ("wrote", jstr("unknown")),
                    ("retryable", JsonValue::Bool(false)),
                    (
                        "fix",
                        JsonValue::Array(vec![jobj(vec![
                            (
                                "command",
                                jstr("fos status --operation launch --idempotency-key <saved-key>"),
                            ),
                            ("rationale", jstr("Ask what became of the launch")),
                            ("effect", jstr("R0")),
                            ("destructive", JsonValue::Bool(false)),
                        ])]),
                    ),
                ]),
            ),
        ]);
        return emit_env(11, env);
    }

    let mut child = match Command::new(prog)
        .args(prog_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        // The answer does not have it. In a pipe that nobody reads the child would get stuck.
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            let env = jobj(vec![
                ("ok", JsonValue::Bool(false)),
                ("tool_version", jstr(FOS_TOOL_VERSION)),
                ("data", JsonValue::Null),
                (
                    "meta",
                    jobj(vec![
                        ("schema", jstr("fos.wait.child.v1")),
                        ("anchor", jstr("hosted-live-cut-1")),
                        ("embedding", jstr("Hosted")),
                    ]),
                ),
                ("warnings", JsonValue::Array(Vec::new())),
                ("commands", JsonValue::Array(Vec::new())),
                (
                    "error",
                    jobj(vec![
                        ("code", jstr("LAUNCH_UNAVAILABLE")),
                        ("class", jstr("unavailable")),
                        (
                            "message",
                            jstr(
                                "failed to spawn child process before admission; check the path of its program",
                            ),
                        ),
                        ("wrote", jstr("none")),
                        ("retryable", JsonValue::Bool(true)),
                        ("fix", JsonValue::Array(vec![])),
                    ]),
                ),
            ]);
            return emit_env(7, env);
        }
    };

    // Read while the child runs. It could not end with more to say than a pipe holds.
    let stdout_pipe = child.stdout.take();
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let res = stdout_pipe
            .map_or(Ok(0), |mut pipe| pipe.read_to_end(&mut bytes))
            .map(|_| bytes);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "receiver may already have returned on WAIT_INTERRUPTED_DEADLINE"
        )]
        let _ = stdout_tx.send(res);
    });

    if kill_sigkill && let Err(e) = child.kill() {
        eprintln!("wait-child: the child cannot be killed: {e}");
        return ExitCode::from(16);
    }

    let make_deadline_env = |pid: u32| {
        jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("tool_version", jstr(FOS_TOOL_VERSION)),
            ("data", JsonValue::Null),
            (
                "meta",
                jobj(vec![
                    ("schema", jstr("fos.wait.child.v1")),
                    ("anchor", jstr("hosted-live-cut-1")),
                    ("embedding", jstr("Hosted")),
                    ("child_pid", jstr(&pid.to_string())),
                ]),
            ),
            ("warnings", JsonValue::Array(Vec::new())),
            ("commands", JsonValue::Array(Vec::new())),
            (
                "error",
                jobj(vec![
                    ("code", jstr("WAIT_INTERRUPTED_DEADLINE")),
                    ("class", jstr("deadline")),
                    (
                        "message",
                        jstr(
                            "wait exceeded deadline without re-launching child; wait again on its handle",
                        ),
                    ),
                    ("wrote", jstr("none")),
                    ("retryable", JsonValue::Bool(true)),
                    ("fix", JsonValue::Array(vec![])),
                ]),
            ),
        ])
    };

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if let Some(limit_ms) = timeout_ms
                    && started.elapsed() >= Duration::from_millis(limit_ms)
                {
                    let pid = child.id();
                    if let Err(e) = child.kill().and_then(|()| child.wait()) {
                        eprintln!("wait-child: the child cannot be ended: {e}");
                        return ExitCode::from(16);
                    }
                    return emit_env(8, make_deadline_env(pid));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return ExitCode::from(16),
        }
    };

    let out_bytes = if let Some(limit_ms) = timeout_ms {
        let rem = Duration::from_millis(limit_ms).saturating_sub(started.elapsed());
        match stdout_rx.recv_timeout(rem) {
            Ok(Ok(bytes)) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "reader thread already sent its final buffer before exiting"
                )]
                let _ = reader.join();
                bytes
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return emit_env(8, make_deadline_env(child.id()));
            }
            _ => {
                eprintln!("wait-child: the output of the child cannot be read");
                return ExitCode::from(16);
            }
        }
    } else {
        let Ok(Ok(bytes)) = stdout_rx.recv() else {
            eprintln!("wait-child: the output of the child cannot be read");
            return ExitCode::from(16);
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "reader thread already sent its final buffer before exiting"
        )]
        let _ = reader.join();
        bytes
    };
    let out_text = String::from_utf8_lossy(&out_bytes).into_owned();
    let child_exit = status
        .code()
        .map_or(JsonValue::Null, |c| JsonValue::Int(i64::from(c)));
    let child_signal = status
        .signal()
        .map_or(JsonValue::Null, |s| JsonValue::Int(i64::from(s)));

    // A completed wait ALWAYS exits 0 at top level, even when child exited 91 or died by SIGKILL (9)!
    let data = jobj(vec![
        ("wait_completed", JsonValue::Bool(true)),
        ("exited", child_exit),
        ("signal", child_signal),
        ("stdout_bytes", JsonValue::Int(out_bytes.len() as i64)),
        (
            "foreign_stdout",
            wrap_foreign_text("child.process.stdout", &out_text),
        ),
    ]);
    let env = jobj(vec![
        ("ok", JsonValue::Bool(true)),
        ("tool_version", jstr(FOS_TOOL_VERSION)),
        ("data", data),
        (
            "meta",
            jobj(vec![
                ("schema", jstr("fos.wait.child.v1")),
                ("anchor", jstr("hosted-live-cut-1")),
                ("embedding", jstr("Hosted")),
            ]),
        ),
        ("warnings", JsonValue::Array(Vec::new())),
        ("commands", JsonValue::Array(Vec::new())),
    ]);
    emit_env(0, env)
}

fn run_nervec_fos_cmd(nervec_bin: &PathBuf, args: &[&str]) -> Result<(u8, String, String), String> {
    let out = Command::new(nervec_bin)
        .arg("fos")
        .args(args)
        .output()
        .map_err(|e| format!("failed to spawn nervec fos: {e}"))?;
    let code = out
        .status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(16);
    Ok((
        code,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn send_plane_rpc(sock: &PathBuf, req: &JsonValue) -> Result<JsonValue, String> {
    let mut stream =
        UnixStream::connect(sock).map_err(|e| format!("connect {} failed: {e}", sock.display()))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(5))))
        .map_err(|e| format!("no time limit for {}: {e}", sock.display()))?;
    let mut wire = req.to_canonical_string();
    wire.push('\n');
    stream
        .write_all(wire.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write nerve.sock failed: {e}"))?;
    let mut line = String::new();
    let mut reader = BufReader::new(stream).take(1 << 20);
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("read nerve.sock failed: {e}"))?;
    if n == 0 || !line.ends_with('\n') {
        return Err("nerve.sock closed before complete reply".into());
    }
    parse_json(line.trim()).map_err(|e| format!("malformed nerve.sock reply: {e:?}"))
}

fn run_fos_workspace_self_test(
    hosted_plane_override: Option<PathBuf>,
    with_agt03: bool,
) -> Result<JsonValue, String> {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let nervec_bin =
        env::current_exe().map_err(|e| format!("failed to locate nervec executable: {e}"))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // Both suites bind Unix sockets under this directory, and a socket path must
    // fit in `sockaddr_un.sun_path` (104 bytes on macOS, 108 on Linux). RCH
    // workers set TMPDIR deep inside the synced checkout, so stay under /tmp.
    let tmp_root = PathBuf::from("/tmp").join(format!(
        "fos-nervec-workspace-self-test-{}-{stamp}",
        std::process::id()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmp_root)
        .map_err(|e| format!("mkdir tmp failed: {e}"))?;

    let _cleanup = CleanupDir(tmp_root.clone());

    // -------------------------------------------------------------------------
    // Suite A: Arbitrary custom `.nerve` schema + live v3 -> v4 evolution
    // (proves zero hardcoded per-service dispatch in `nervec fos`)
    // -------------------------------------------------------------------------
    let custom_nerve_v3 = r#"interface fos.telemetry@3;

record SnapshotReport {
  target: RelPath,
  depth: u32,
  verbose: bool,
  samples: u64,
}

record ResetReceipt {
  target: RelPath,
  cleared: u64,
  dry_run: bool,
}

error Denied: denied {
  reason: Text,
}

service Telemetry {
  method snapshot(target: RelPath, depth: u32, verbose: bool = false) -> SnapshotReport {
    effect R0;
    tier core;
  }

  method reset(target: RelPath, reason: Text) -> ResetReceipt {
    effect R2;
    requires target: dir(write);
    idempotency key;
    dry_run;
    errors Denied;
    tier core;
  }
}
"#;
    let custom_nerve_v4 = r#"interface fos.telemetry@4;

record SnapshotReport {
  target: RelPath,
  depth: u32,
  verbose: bool,
  label: Text,
  samples: u64,
}

service Telemetry {
  method capture_metrics(target: RelPath, depth: u32, verbose: bool = false, label: Text) -> SnapshotReport {
    effect R0;
    tier core;
  }
}
"#;
    let custom_nerve_path = tmp_root.join("telemetry.nerve");
    fs::write(&custom_nerve_path, custom_nerve_v3)
        .map_err(|e| format!("write telemetry v3 failed: {e}"))?;
    let custom_nerve_str = custom_nerve_path.to_string_lossy().into_owned();

    // A1: Capabilities discovery & narrow-clearance R2 concealment
    let (rc, out, err) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "capabilities",
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite A capabilities failed rc={rc}: {err} {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Simulated"), None)?;
    let cap_json = parse_json(out.trim()).map_err(|e| format!("parse cap json: {e:?}"))?;
    // `fos.capabilities.v1` lists reachable commands under `data.methods`.
    let cmds = cap_json
        .get("data")
        .and_then(|d| d.get("methods"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "capabilities missing data.methods".to_string())?;
    if cmds.len() != 4 {
        return Err(format!(
            "Suite A expected 4 methods (2 discovery + 2 telemetry), got {}",
            cmds.len()
        ));
    }

    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "--narrow-clearance",
            "capabilities",
            "--format",
            "json",
        ],
    )?;
    if rc != 0 || out.contains("telemetry reset") {
        return Err(format!(
            "Suite A narrow-clearance leaked R2 command: rc={rc} out={out}"
        ));
    }
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "--narrow-clearance",
            "telemetry",
            "reset",
            "--target",
            "src/net",
            "--reason",
            "audit",
            "--format",
            "json",
        ],
    )?;
    if rc != 2 || out.contains("telemetry reset") {
        return Err(format!(
            "Suite A narrow-clearance hidden reset leaked or wrong exit: rc={rc} out={out}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Simulated"), None)?;

    // A2: Schema-driven negative controls before transport
    let neg_cases: &[(&str, &[&str], u8)] = &[
        (
            "missing_required_param",
            &[
                "--nerve",
                &custom_nerve_str,
                "telemetry",
                "snapshot",
                "--depth",
                "2",
                "--format",
                "json",
            ],
            2,
        ),
        (
            "non_canonical_leading_zero_u32",
            &[
                "--nerve",
                &custom_nerve_str,
                "telemetry",
                "snapshot",
                "--target",
                "src/net",
                "--depth",
                "01",
                "--format",
                "json",
            ],
            2,
        ),
        (
            "forbidden_force_flag",
            &[
                "--nerve",
                &custom_nerve_str,
                "telemetry",
                "snapshot",
                "--target",
                "src/net",
                "--depth",
                "2",
                "--force",
                "--format",
                "json",
            ],
            2,
        ),
        (
            "dry_run_on_non_dry_run_method",
            &[
                "--nerve",
                &custom_nerve_str,
                "telemetry",
                "snapshot",
                "--target",
                "src/net",
                "--depth",
                "2",
                "--dry-run",
                "--format",
                "json",
            ],
            2,
        ),
        (
            "missing_socket_fail_closed",
            &[
                "--nerve",
                &custom_nerve_str,
                "telemetry",
                "snapshot",
                "--target",
                "src/net",
                "--depth",
                "2",
                "--format",
                "json",
            ],
            15,
        ),
    ];
    for (name, argv, expected_rc) in neg_cases {
        let (rc, out, _) = run_nervec_fos_cmd(&nervec_bin, argv)?;
        if rc != *expected_rc {
            return Err(format!(
                "Suite A negative control `{name}` expected exit {expected_rc}, got {rc}: {out}"
            ));
        }
        verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Simulated"), None)?;
    }

    // A3: Independent Unix-socket peer receiving dynamic frames + drop-on-live-mutation control
    let mock_sock = tmp_root.join("telemetry.sock");
    let listener =
        UnixListener::bind(&mock_sock).map_err(|e| format!("bind telemetry.sock failed: {e}"))?;
    // Otherwise the peer would wait in `accept` and never see that it has to stop.
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("telemetry.sock cannot be polled: {e}"))?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let observed_frames: Arc<Mutex<Vec<JsonValue>>> = Arc::new(Mutex::new(Vec::new()));
    let drop_next_reset = Arc::new(AtomicBool::new(false));
    let srv_stop = Arc::clone(&stop_flag);
    let srv_frames = Arc::clone(&observed_frames);
    let srv_drop = Arc::clone(&drop_next_reset);
    let handled = Arc::new(AtomicUsize::new(0));
    let srv_handled = Arc::clone(&handled);
    let srv_thread = std::thread::spawn(move || {
        while !srv_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let ready_io = stream
                        .set_nonblocking(false)
                        .and_then(|()| stream.set_read_timeout(Some(Duration::from_secs(2))))
                        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(2))));
                    let Ok(cloned) = ready_io.and_then(|()| stream.try_clone()) else {
                        continue;
                    };
                    let mut line = String::new();
                    let mut reader = BufReader::new(cloned);
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let Ok(req) = parse_json(line.trim()) else {
                        continue;
                    };
                    if let Ok(mut guard) = srv_frames.lock() {
                        guard.push(req.clone());
                    }
                    srv_handled.fetch_add(1, Ordering::SeqCst);
                    let req_id = req
                        .get("request_id")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("req");
                    let method = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
                    let args = req.get("args").cloned().unwrap_or(JsonValue::Null);
                    let arg = |name| args.get(name).cloned().unwrap_or(JsonValue::Null);
                    let is_dry = args
                        .get("dry_run")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    if method == "telemetry.reset" && !is_dry && srv_drop.load(Ordering::SeqCst) {
                        // Intentionally drop socket after receiving live R2 mutation!
                        drop(stream);
                        continue;
                    }
                    let ignores = args.get("target").and_then(JsonValue::as_str)
                        == Some("src/ignores-dry-run");
                    // The record that the interface declares: a client refuses any other field.
                    let mut data = vec![("target", arg("target"))];
                    if method == "telemetry.reset" {
                        data.push(("cleared", jstr("42")));
                        data.push(("dry_run", JsonValue::Bool(is_dry && !ignores)));
                    } else {
                        data.push(("depth", arg("depth")));
                        data.push(("verbose", arg("verbose")));
                        data.push(("samples", jstr("42")));
                        data.extend(args.get("label").map(|label| ("label", label.clone())));
                    }
                    let reply = jobj(vec![
                        ("ok", JsonValue::Bool(true)),
                        ("data", jobj(data)),
                        ("meta", jobj(vec![("request_id", jstr(req_id))])),
                    ]);
                    let mut wire = reply.to_canonical_string();
                    wire.push('\n');
                    // Nothing answers after that, and the next step fails.
                    if stream.write_all(wire.as_bytes()).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // RAII guard declared after `_cleanup` so any early `?` stops and joins the peer
    // thread before `tmp_root` is removed.
    struct PeerGuard {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl PeerGuard {
        fn stop_and_join(&mut self) -> &'static str {
            self.stop.store(true, Ordering::SeqCst);
            match self.handle.take() {
                Some(peer) => peer.join().map_or("; the mock peer panicked", |()| ""),
                None => "",
            }
        }
    }
    impl Drop for PeerGuard {
        fn drop(&mut self) {
            self.stop_and_join();
        }
    }
    let mut peer_guard = PeerGuard {
        stop: Arc::clone(&stop_flag),
        handle: Some(srv_thread),
    };

    let mock_sock_str = mock_sock.to_string_lossy().into_owned();
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "telemetry",
            "snapshot",
            "--target",
            "src/net",
            "--depth",
            "2",
            "--verbose",
            "--socket",
            &mock_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        let peer = peer_guard.stop_and_join();
        return Err(format!(
            "Suite A telemetry snapshot live failed rc={rc}: {out}{peer}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;
    let snap_json = parse_json(out.trim()).map_err(|e| format!("parse snap: {e:?}"))?;
    // What went over the wire, and what the command made of the answer.
    let asked = observed_frames
        .lock()
        .ok()
        .and_then(|frames| frames.last().cloned())
        .unwrap_or(JsonValue::Null);
    let sent = |name: &str| asked.get("args").and_then(|args| args.get(name));
    let shown = |name: &str| snap_json.get("data").and_then(|data| data.get(name));
    if asked.get("method") != Some(&jstr("telemetry.snapshot"))
        || [sent("depth"), shown("depth")] != [Some(&JsonValue::Int(2)); 2]
        || [sent("verbose"), shown("verbose")] != [Some(&JsonValue::Bool(true)); 2]
        || shown("samples") != Some(&jstr("42"))
    {
        let peer = peer_guard.stop_and_join();
        return Err(format!(
            "Suite A telemetry snapshot wire mismatch: {out}{peer}"
        ));
    }

    // Dry-run R2 reset in TOON format
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "telemetry",
            "reset",
            "--target",
            "src/net",
            "--reason",
            "maintenance",
            "--idempotency-key",
            "k-reset-1",
            "--dry-run",
            "--socket",
            &mock_sock_str,
            "--format",
            "toon",
        ],
    )?;
    if rc != 0 {
        let peer = peer_guard.stop_and_join();
        return Err(format!(
            "Suite A telemetry reset dry-run TOON failed rc={rc}: {out}{peer}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Toon, rc, &out, Some("Hosted"), None)?;

    // Fault control: a peer that does not say that it only previewed may have
    // made the change (`fos-1hy83`).
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "telemetry",
            "reset",
            "--target",
            "src/ignores-dry-run",
            "--reason",
            "maintenance",
            "--idempotency-key",
            "k-reset-2",
            "--dry-run",
            "--socket",
            &mock_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 11 {
        let peer = peer_guard.stop_and_join();
        return Err(format!(
            "Suite A ignored dry run expected exit 11, got {rc}: {out}{peer}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    // Fault control: live R2 reset with mid-flight peer disconnect MUST return exit 11 OUTCOME_UNKNOWN
    drop_next_reset.store(true, Ordering::SeqCst);
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "telemetry",
            "reset",
            "--target",
            "src/net",
            "--reason",
            "live-fault",
            "--idempotency-key",
            "k-reset-drop",
            "--socket",
            &mock_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 11 {
        let peer = peer_guard.stop_and_join();
        return Err(format!(
            "Suite A dropped live mutation expected exit 11, got {rc}: {out}{peer}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Simulated"), None)?;

    // A4: Live schema evolution v3 -> v4 WITHOUT recompiling or modifying `nervec`!
    fs::write(&custom_nerve_path, custom_nerve_v4)
        .map_err(|e| format!("write telemetry v4 failed: {e}"))?;
    let (rc_old, _, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "telemetry",
            "snapshot",
            "--target",
            "src/net",
            "--depth",
            "3",
            "--socket",
            &mock_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc_old != 2 {
        let peer = peer_guard.stop_and_join();
        return Err(format!(
            "Suite A v4 evolution: removed v3 method should exit 2, got {rc_old}{peer}"
        ));
    }
    let (rc_new, out_new, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &custom_nerve_str,
            "telemetry",
            "capture-metrics",
            "--target",
            "src/net",
            "--depth",
            "3",
            "--verbose",
            "--label",
            "canary",
            "--socket",
            &mock_sock_str,
            "--format",
            "json",
        ],
    )?;
    let peer = peer_guard.stop_and_join();
    if !peer.is_empty() {
        return Err(format!("Suite A is over{peer}"));
    }
    let observed_count = observed_frames.lock().map(|g| g.len()).unwrap_or(0);
    if observed_count != 5 {
        return Err(format!(
            "Suite A expected exactly 5 observed socket frames (negative controls must send 0), got {observed_count}"
        ));
    }
    if rc_new != 0 {
        return Err(format!(
            "Suite A v4 capture-metrics failed rc={rc_new}: {out_new}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc_new, &out_new, Some("Hosted"), None)?;
    let v4_json = parse_json(out_new.trim()).map_err(|e| format!("parse v4: {e:?}"))?;
    if v4_json
        .get("meta")
        .and_then(|m| m.get("schema"))
        .and_then(JsonValue::as_str)
        != Some("fos.telemetry.capture_metrics.v4")
        || v4_json
            .get("data")
            .and_then(|d| d.get("label"))
            .and_then(JsonValue::as_str)
            != Some("canary")
    {
        return Err(format!("Suite A v4 response mismatch: {out_new}"));
    }

    // -------------------------------------------------------------------------
    // Suite B: Real Cross-Binary `nervec fos --nerve nerve/workspace.nerve`
    //          <-> Live `hosted-plane workspace-serve` over `nerve.sock`
    // -------------------------------------------------------------------------
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .map_err(|e| format!("resolve repo root failed: {e}"))?;
    let ws_nerve_path = repo_root.join("nerve/workspace.nerve");
    let ws_nerve_str = ws_nerve_path.to_string_lossy().into_owned();

    let hosted_plane_bin = if let Some(bin) = hosted_plane_override {
        bin
    } else {
        let plane_target = tmp_root.join("plane-target");
        let build_status = Command::new("cargo")
            .args([
                "build",
                "-j",
                "1",
                "--locked",
                "--offline",
                "--manifest-path",
                repo_root
                    .join("crates/services/hosted-plane/Cargo.toml")
                    .to_string_lossy()
                    .as_ref(),
                "--bin",
                "hosted-plane",
                "--target-dir",
                plane_target.to_string_lossy().as_ref(),
            ])
            .status()
            .map_err(|e| format!("failed to build hosted-plane: {e}"))?;
        if !build_status.success() {
            return Err(format!(
                "building hosted-plane failed with status {build_status}"
            ));
        }
        plane_target.join("debug/hosted-plane")
    };

    let prof_dir = tmp_root.join("profile");
    let ws_dir = tmp_root.join("workspace");
    fs::create_dir_all(&prof_dir).map_err(|e| format!("mkdir profile: {e}"))?;
    fs::create_dir_all(&ws_dir).map_err(|e| format!("mkdir workspace: {e}"))?;
    fs::write(ws_dir.join("seed.txt"), b"initial-seed\n")
        .map_err(|e| format!("write seed.txt: {e}"))?;

    let init_out = Command::new(&hosted_plane_bin)
        .args([
            "workspace-init",
            "--profile",
            prof_dir.to_string_lossy().as_ref(),
            "--workspace",
            ws_dir.to_string_lossy().as_ref(),
            "--budget",
            "1000",
            "--cleanup-reserve",
            "100",
            "--final-turn-reserve",
            "100",
        ])
        .output()
        .map_err(|e| format!("spawn hosted-plane workspace-init failed: {e}"))?;
    if !init_out.status.success() {
        return Err(format!(
            "hosted-plane workspace-init failed: {}",
            String::from_utf8_lossy(&init_out.stdout)
        ));
    }

    let stderr_log = fs::File::create(tmp_root.join("hosted-plane.stderr"))
        .map_err(|e| format!("create hosted-plane stderr log: {e}"))?;
    let mut serve_child = Command::new(&hosted_plane_bin)
        .args([
            "workspace-serve",
            "--profile",
            prof_dir.to_string_lossy().as_ref(),
            "--workspace",
            ws_dir.to_string_lossy().as_ref(),
            "--timeout-secs",
            "60",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr_log))
        .spawn()
        .map_err(|e| format!("spawn hosted-plane workspace-serve failed: {e}"))?;

    struct KillChild {
        child: std::process::Child,
        drainer: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for KillChild {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "both fail only if somebody has waited for the process already"
        )]
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            if let Some(handle) = self.drainer.take() {
                let _ = handle.join();
            }
        }
    }

    let stdout_pipe = serve_child
        .stdout
        .take()
        .ok_or_else(|| "hosted-plane stdout missing".to_string())?;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let stdout_drainer = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout_pipe);
        let mut first = String::new();
        let res = reader
            .read_line(&mut first)
            .map_err(|e| format!("read workspace.serve.ready failed: {e}"))
            .and_then(|n| {
                if n == 0 {
                    Err("hosted-plane exited before printing workspace.serve.ready".into())
                } else {
                    Ok(first)
                }
            });
        #[expect(
            clippy::let_underscore_must_use,
            reason = "receiver may already have timed out waiting for readiness"
        )]
        let _ = ready_tx.send(res);
        let mut sink = std::io::sink();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "drain remaining server stdout until EOF on shutdown"
        )]
        let _ = std::io::copy(&mut reader, &mut sink);
    });
    let _serve_guard = KillChild {
        child: serve_child,
        drainer: Some(stdout_drainer),
    };
    let ready_line = ready_rx
        .recv_timeout(Duration::from_secs(15))
        .map_err(|e| format!("timed out waiting for workspace.serve.ready: {e}"))??;
    let ready_json =
        parse_json(ready_line.trim()).map_err(|e| format!("parse ready json: {e:?}"))?;
    if ready_json.get("event").and_then(JsonValue::as_str) != Some("workspace.serve.ready") {
        return Err(format!("unexpected readiness line: {ready_line}"));
    }
    let nerve_sock_str = ready_json
        .get("nerve_sock")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "workspace.serve.ready missing nerve_sock".to_string())?
        .to_string();
    let nerve_sock = PathBuf::from(&nerve_sock_str);

    // B1: Full & narrow-clearance discovery of `nerve/workspace.nerve`
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &["--nerve", &ws_nerve_str, "capabilities", "--format", "json"],
    )?;
    if rc != 0 {
        return Err(format!("Suite B capabilities failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Simulated"), None)?;
    let ws_cap = parse_json(out.trim()).map_err(|e| format!("parse ws cap: {e:?}"))?;
    let ws_cmds = ws_cap
        .get("data")
        .and_then(|d| d.get("methods"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Suite B capabilities missing data.methods".to_string())?;
    if ws_cmds.len() != 41 {
        return Err(format!(
            "Suite B expected 41 methods (2 discovery + 39 fos.workspace@3), got {}",
            ws_cmds.len()
        ));
    }

    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "--narrow-clearance",
            "capabilities",
            "--format",
            "json",
        ],
    )?;
    if rc != 0 || out.contains("workspace undo") || out.contains("workspace discard") {
        return Err(format!(
            "Suite B narrow-clearance leaked R2/R3 commands: rc={rc}"
        ));
    }
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "robot-docs",
            "guide",
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite B robot-docs guide failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Simulated"), None)?;

    // B2: Missing socket fails closed (exit 15)
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "situation",
            "--format",
            "json",
        ],
    )?;
    if rc != 15 {
        return Err(format!(
            "Suite B missing socket expected exit 15, got {rc}: {out}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Simulated"), None)?;

    // B3: Live `workspace situation` in JSON, TOON, and Human!
    for (fmt_name, fmt_enum) in [
        ("json", OutputFormat::Json),
        ("toon", OutputFormat::Toon),
        ("human", OutputFormat::Human),
    ] {
        let (rc, out, _) = run_nervec_fos_cmd(
            &nervec_bin,
            &[
                "--nerve",
                &ws_nerve_str,
                "workspace",
                "situation",
                "--plane-socket",
                &nerve_sock_str,
                "--format",
                fmt_name,
            ],
        )?;
        if rc != 0 {
            return Err(format!(
                "Suite B workspace situation ({fmt_name}) failed rc={rc}: {out}"
            ));
        }
        verify_cli_stream_with_options(
            fmt_enum,
            rc,
            &out,
            if matches!(fmt_enum, OutputFormat::Human) {
                None
            } else {
                Some("Hosted")
            },
            None,
        )?;
    }

    // B4: Live `workspace atlas`, `workspace doctor`, `workspace confinement`
    for sub in ["atlas", "doctor", "confinement"] {
        let (rc, out, _) = run_nervec_fos_cmd(
            &nervec_bin,
            &[
                "--nerve",
                &ws_nerve_str,
                "workspace",
                sub,
                "--plane-socket",
                &nerve_sock_str,
                "--format",
                "json",
            ],
        )?;
        if rc != 0 {
            return Err(format!("Suite B workspace {sub} failed rc={rc}: {out}"));
        }
        verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;
    }

    // hosted-plane `validate_agent_name` permits ASCII alphanumeric plus `-`, `_`, `.` (no `/`).
    const SUITE_B_AGENT: &str = "BlueLake";

    // B5: Live `workspace carve-budget`, by the agent for itself. For another one a person decides.
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "carve-budget",
            "--principal",
            SUITE_B_AGENT,
            "--agent",
            SUITE_B_AGENT,
            "--amount",
            "20",
            "--cleanup-reserve",
            "2",
            "--final-turn-reserve",
            "1",
            "--plane-socket",
            &nerve_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite B carve-budget failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    // B6: Fail-closed unleased `workspace edit` -> exit 5, file MUST NOT exist on disk!
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "edit",
            "--principal",
            SUITE_B_AGENT,
            "--path",
            "demo.txt",
            "--content",
            "blocked-without-lease",
            "--cost",
            "2",
            "--idempotency-key",
            "k-nolease-1",
            "--plane-socket",
            &nerve_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 5 || ws_dir.join("demo.txt").exists() {
        return Err(format!(
            "Suite B unleased edit expected exit 5 and absent file, got rc={rc}: {out}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    // B7: Acquire lease over `nerve.sock`, execute real leased `workspace edit`, verify disk bytes,
    //     reconcile with `workspace edit-status`, then roll back via `workspace undo`!
    //     B5 introduced this agent, and its secret is where `nervec fos` keeps it.
    let session = PlaneSession::of(&nerve_sock, SUITE_B_AGENT)
        .map_err(|e| format!("session of {SUITE_B_AGENT}: {e}"))?;
    let mut lease = vec![
        ("request_id", jstr("self-test-lease-1")),
        ("surface", jstr("fos")),
        ("principal", jstr(SUITE_B_AGENT)),
        ("tool_participating", JsonValue::Bool(true)),
        ("op_id", jstr("op-self-test-lease-1")),
        ("method", jstr("workspace.lease.acquire")),
        (
            "args",
            jobj(vec![
                ("path", jstr("demo.txt")),
                ("reason", jstr("nervec-fos-self-test")),
            ]),
        ),
    ];
    lease.extend(session.secret().map(|secret| ("session", jstr(secret))));
    let lease_resp = send_plane_rpc(&nerve_sock, &jobj(lease))?;
    if lease_resp.get("ok").and_then(JsonValue::as_bool) != Some(true) {
        return Err(format!(
            "Suite B workspace.lease.acquire failed: {}",
            lease_resp.to_canonical_string()
        ));
    }

    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "edit",
            "--principal",
            SUITE_B_AGENT,
            "--path",
            "demo.txt",
            "--content",
            "written-via-nervec-fos",
            "--cost",
            "2",
            "--idempotency-key",
            "k-live-edit-1",
            "--plane-socket",
            &nerve_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite B leased edit failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;
    let disk_content = fs::read_to_string(ws_dir.join("demo.txt"))
        .map_err(|e| format!("demo.txt not written on disk: {e}"))?;
    if disk_content != "written-via-nervec-fos" {
        return Err(format!(
            "Suite B demo.txt content mismatch: {disk_content:?}"
        ));
    }

    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "edit-status",
            "--principal",
            SUITE_B_AGENT,
            "--idempotency-key",
            "k-live-edit-1",
            "--plane-socket",
            &nerve_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite B edit-status failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    // Without `--agent` it would undo everybody's work, which a person has to
    // allow. Its own work the agent may undo alone.
    let undo = [
        "--nerve",
        &ws_nerve_str,
        "workspace",
        "undo",
        "--principal",
        SUITE_B_AGENT,
        "--plane-socket",
        &nerve_sock_str,
        "--format",
        "json",
        "--agent",
        SUITE_B_AGENT,
    ];
    let (rc, out, _) = run_nervec_fos_cmd(&nervec_bin, &undo[..undo.len() - 2])?;
    if rc != 91 || !ws_dir.join("demo.txt").exists() {
        return Err(format!(
            "Suite B undo of everybody's work expected exit 91 and the file, got rc={rc}: {out}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;
    let (rc, out, _) = run_nervec_fos_cmd(&nervec_bin, &undo)?;
    if rc != 0 || ws_dir.join("demo.txt").exists() {
        return Err(format!(
            "Suite B workspace undo failed or left demo.txt: rc={rc} out={out}"
        ));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    // B8: Live Fork -> Fork-Edit -> Compare -> Discard workflow!
    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "fork",
            "--principal",
            SUITE_B_AGENT,
            "--branch",
            "exp-nervec",
            "--plane-socket",
            &nerve_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite B workspace fork failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "fork-edit",
            "--principal",
            SUITE_B_AGENT,
            "--branch",
            "exp-nervec",
            "--path",
            "seed.txt",
            "--content",
            "branch-experiment\n",
            "--cost",
            "1",
            "--plane-socket",
            &nerve_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite B workspace fork-edit failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "compare",
            "--plane-socket",
            &nerve_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite B workspace compare failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    let (rc, out, _) = run_nervec_fos_cmd(
        &nervec_bin,
        &[
            "--nerve",
            &ws_nerve_str,
            "workspace",
            "discard",
            "--principal",
            SUITE_B_AGENT,
            "--branch",
            "exp-nervec",
            "--plane-socket",
            &nerve_sock_str,
            "--format",
            "json",
        ],
    )?;
    if rc != 0 {
        return Err(format!("Suite B workspace discard failed rc={rc}: {out}"));
    }
    verify_cli_stream_with_options(OutputFormat::Json, rc, &out, Some("Hosted"), None)?;

    let agt03_passed = if with_agt03 {
        let agt03_out = Command::new("python3")
            .args([
                "-IB",
                repo_root
                    .join("scripts/test_agt03_e2e.py")
                    .to_string_lossy()
                    .as_ref(),
                "--bin",
                nervec_bin.to_string_lossy().as_ref(),
            ])
            .current_dir(&repo_root)
            .output()
            .map_err(|e| format!("spawn scripts/test_agt03_e2e.py failed: {e}"))?;
        if !agt03_out.status.success() {
            return Err(format!(
                "scripts/test_agt03_e2e.py failed ({}): stdout={} stderr={}",
                agt03_out.status,
                String::from_utf8_lossy(&agt03_out.stdout),
                String::from_utf8_lossy(&agt03_out.stderr),
            ));
        }
        true
    } else {
        false
    };

    Ok(jobj(vec![
        ("status", jstr("passed")),
        ("embedding", jstr("Hosted")),
        (
            "suite_a_custom_nerve_frames",
            JsonValue::Int(handled.load(Ordering::SeqCst) as i64),
        ),
        (
            "suite_a_v3_to_v4_zero_code_evolution",
            JsonValue::Bool(true),
        ),
        (
            "suite_b_workspace_commands_discovered",
            JsonValue::Int(ws_cmds.len() as i64),
        ),
        (
            "suite_b_formats_verified",
            JsonValue::Array(vec![jstr("json"), jstr("toon"), jstr("human")]),
        ),
        ("suite_b_unleased_edit_refused", JsonValue::Bool(true)),
        (
            "suite_b_leased_edit_status_undo_verified",
            JsonValue::Bool(true),
        ),
        (
            "suite_b_fork_edit_compare_discard_verified",
            JsonValue::Bool(true),
        ),
        (
            "agt03_regression_suite_passed",
            JsonValue::Bool(agt03_passed),
        ),
    ]))
}

fn cmd_fos_workspace_self_test(args: &[String]) -> ExitCode {
    let mut hosted_plane_override: Option<PathBuf> = None;
    let mut with_agt03 = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--hosted-plane" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!(
                        "usage: nervec fos-workspace-self-test [--hosted-plane <path>] [--with-agt03]"
                    );
                    return ExitCode::from(2);
                };
                hosted_plane_override = Some(PathBuf::from(p));
            }
            "--with-agt03" => with_agt03 = true,
            other => {
                eprintln!("unknown fos-workspace-self-test flag `{other}`");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    match run_fos_workspace_self_test(hosted_plane_override, with_agt03) {
        Ok(report) => finish_json(&report, ExitCode::SUCCESS),
        Err(msg) => finish_json(
            &jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("FOS_WORKSPACE_SELF_TEST_FAILED")),
                ("message", jstr(&msg)),
            ]),
            ExitCode::from(1),
        ),
    }
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                eprintln!("nervec: non-UTF-8 command-line argument");
                return ExitCode::from(2);
            }
        }
    }
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: nervec <parse|generate|check|method-table|validate-binding|verify-wire|verify-bundle|verify-parity|contract-kit|judge-replies|retry-matrix|fos|fos-scenario|fos-workspace-self-test|fos-verify-stream|hosted-sample|mcp-call|approve-challenge|wait-child> ..."
        );
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "parse" => cmd_parse(rest),
        "generate" => cmd_generate(rest),
        "check" => cmd_check(rest),
        "method-table" => cmd_method_table(rest),
        "validate-binding" => cmd_validate_binding(rest),
        "verify-wire" => cmd_verify_wire(rest),
        "verify-bundle" => cmd_verify_bundle(rest),
        "verify-parity" => cmd_verify_parity(rest),
        "contract-kit" => cmd_contract_kit(rest),
        "judge-replies" => cmd_judge_replies(rest),
        "retry-matrix" => cmd_retry_matrix(rest),
        "fos" => cmd_fos(rest),
        "fos-scenario" => cmd_fos_scenario(rest),
        "fos-workspace-self-test" => cmd_fos_workspace_self_test(rest),
        "fos-verify-stream" => cmd_fos_verify_stream(rest),
        "hosted-sample" => cmd_hosted_sample(rest),
        "mcp-call" => cmd_mcp_call(rest),
        "approve-challenge" => cmd_approve_challenge(rest),
        "wait-child" => cmd_wait_child(rest),
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
