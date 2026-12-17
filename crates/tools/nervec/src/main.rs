//! `nervec` CLI entrypoint (`AGT.01` G0).
#![forbid(unsafe_code)]

use nervec::check::check_evolution;
use nervec::codegen::{
    generate_bundle, verify_bundle_inventory, verify_wire_against_generated, write_bundle,
};
use nervec::contract_kit::{
    run_contract_kit, run_cross_transport_retry_matrix, validate_agent_envelope,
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
use nervec::parser::parse_and_validate;
use nervec::validator::validate_binding_trace_json;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(s.to_string())
}

fn jobj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn print_json(val: &JsonValue) {
    println!("{}", val.to_canonical_string());
}

fn read_text(path: &PathBuf) -> Result<String, ExitCode> {
    fs::read_to_string(path).map_err(|e| {
        print_json(&jobj(vec![
            ("status", jstr("unavailable")),
            ("code", jstr("IO_ERROR")),
            (
                "message",
                jstr(&format!("failed to read {}: {e}", path.display())),
            ),
        ]));
        ExitCode::from(2)
    })
}

fn cmd_parse(args: &[String]) -> ExitCode {
    let Some(path) = args.first().map(PathBuf::from) else {
        eprintln!("usage: nervec parse <file.nerve>");
        return ExitCode::from(2);
    };
    let src = match read_text(&path) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    match parse_and_validate(&src) {
        Ok(iface) => {
            let method_count: usize = iface.services.iter().map(|s| s.methods.len()).sum();
            print_json(&jobj(vec![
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
            ]));
            ExitCode::SUCCESS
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
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("diagnostics", JsonValue::Array(items)),
            ]));
            ExitCode::from(1)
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
    let src = match read_text(&path) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let iface = match parse_and_validate(&src) {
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
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("diagnostics", JsonValue::Array(items)),
            ]));
            return ExitCode::from(1);
        }
    };
    let bundle = generate_bundle(&iface, &src);
    if let Err(e) = write_bundle(&bundle, &out_dir) {
        print_json(&jobj(vec![
            ("status", jstr("failed")),
            ("code", jstr("WRITE_ERROR")),
            ("message", jstr(&e)),
        ]));
        return ExitCode::from(1);
    }
    let names: Vec<JsonValue> = bundle.files.keys().map(|k| jstr(k)).collect();
    print_json(&jobj(vec![
        ("status", jstr("passed")),
        (
            "interface",
            jstr(&format!("{}@{}", iface.name, iface.major)),
        ),
        ("source_sha256", jstr(&bundle.source_sha256)),
        ("manifest_sha256", jstr(&bundle.manifest_sha256)),
        ("artifact_count", JsonValue::Int(bundle.files.len() as i64)),
        ("artifacts", JsonValue::Array(names)),
    ]));
    ExitCode::SUCCESS
}

fn cmd_check(args: &[String]) -> ExitCode {
    if args.len() < 3 || args[0] != "--against" {
        eprintln!("usage: nervec check --against <old.nerve> <new.nerve>");
        return ExitCode::from(2);
    }
    let old_path = PathBuf::from(&args[1]);
    let new_path = PathBuf::from(&args[2]);
    let old_src = match read_text(&old_path) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let new_src = match read_text(&new_path) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let old_iface = match parse_and_validate(&old_src) {
        Ok(i) => i,
        Err(diags) => {
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("side", jstr("old")),
                ("message", jstr(&diags[0].to_string())),
            ]));
            return ExitCode::from(1);
        }
    };
    let new_iface = match parse_and_validate(&new_src) {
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
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("side", jstr("new")),
                ("diagnostics", JsonValue::Array(items)),
            ]));
            return ExitCode::from(1);
        }
    };
    let breaking = check_evolution(&old_iface, &new_iface);
    if breaking.is_empty() {
        print_json(&jobj(vec![
            ("status", jstr("passed")),
            ("breaking_changes", JsonValue::Array(Vec::new())),
        ]));
        ExitCode::SUCCESS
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
        print_json(&jobj(vec![
            ("status", jstr("failed")),
            ("breaking_changes", JsonValue::Array(items)),
        ]));
        ExitCode::from(1)
    }
}

fn cmd_validate_binding(args: &[String]) -> ExitCode {
    let Some(path) = args.first().map(PathBuf::from) else {
        eprintln!("usage: nervec validate-binding <trace.json>");
        return ExitCode::from(2);
    };
    let src = match read_text(&path) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    match validate_binding_trace_json(&src) {
        Ok(violations) if violations.is_empty() => {
            print_json(&jobj(vec![
                ("status", jstr("passed")),
                ("validator", jstr("independent-fos-inv-57")),
                ("violations", JsonValue::Array(Vec::new())),
            ]));
            ExitCode::SUCCESS
        }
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
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("validator", jstr("independent-fos-inv-57")),
                ("violations", JsonValue::Array(items)),
            ]));
            ExitCode::from(1)
        }
        Err(e) => {
            print_json(&jobj(vec![
                ("status", jstr("unavailable")),
                ("code", jstr("INVALID_TRACE")),
                ("message", jstr(&e)),
            ]));
            ExitCode::from(2)
        }
    }
}

fn cmd_verify_wire(args: &[String]) -> ExitCode {
    if args.len() < 4 {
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
        Ok(()) => {
            print_json(&jobj(vec![
                ("status", jstr("passed")),
                ("surface", jstr(surface)),
                ("method", jstr(method)),
            ]));
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("WIRE_TYPE_REJECTED")),
                ("surface", jstr(surface)),
                ("method", jstr(method)),
                ("message", jstr(&e)),
            ]));
            ExitCode::from(1)
        }
    }
}

fn cmd_verify_bundle(args: &[String]) -> ExitCode {
    if args.len() < 2 || args[0] != "--dir" {
        eprintln!("usage: nervec verify-bundle --dir <generated-dir>");
        return ExitCode::from(2);
    }
    let dir = PathBuf::from(&args[1]);
    if !dir.is_dir() {
        print_json(&jobj(vec![
            ("status", jstr("unavailable")),
            ("code", jstr("IO_ERROR")),
            (
                "message",
                jstr(&format!("bundle directory not found: {}", dir.display())),
            ),
        ]));
        return ExitCode::from(2);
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
        Ok(report) => {
            print_json(&format_report("passed", &report));
            ExitCode::SUCCESS
        }
        Err(report) => {
            print_json(&format_report("failed", &report));
            ExitCode::from(1)
        }
    }
}

fn cmd_verify_parity(args: &[String]) -> ExitCode {
    if args.len() < 2 || args[0] != "--socket" {
        eprintln!("usage: nervec verify-parity --socket <path.sock>");
        return ExitCode::from(2);
    }
    let sock_path = PathBuf::from(&args[1]);
    match compare_lab_and_hosted_vectors(&sock_path) {
        Ok(report) => {
            print_json(&jobj(vec![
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
            ]));
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("PARITY_DIVERGENCE")),
                ("message", jstr(&e)),
            ]));
            ExitCode::from(1)
        }
    }
}

fn cmd_contract_kit(args: &[String]) -> ExitCode {
    let nerve_dir = if args.len() >= 2 && args[0] == "--nerve-dir" {
        PathBuf::from(&args[1])
    } else if args.is_empty() {
        PathBuf::from("nerve")
    } else {
        eprintln!("usage: nervec contract-kit [--nerve-dir <dir>]");
        return ExitCode::from(2);
    };
    if !nerve_dir.is_dir() {
        print_json(&jobj(vec![
            ("status", jstr("unavailable")),
            ("code", jstr("IO_ERROR")),
            (
                "message",
                jstr(&format!(
                    "nerve directory not found: {}",
                    nerve_dir.display()
                )),
            ),
        ]));
        return ExitCode::from(2);
    }
    match run_contract_kit(&nerve_dir) {
        Ok(r) => {
            print_json(&jobj(vec![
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
            ]));
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("CONTRACT_KIT_ERROR")),
                ("message", jstr(&e)),
            ]));
            ExitCode::from(1)
        }
    }
}

fn cmd_retry_matrix(args: &[String]) -> ExitCode {
    if args.len() < 2 || args[0] != "--socket" {
        eprintln!("usage: nervec retry-matrix --socket <path.sock>");
        return ExitCode::from(2);
    }
    let sock_path = PathBuf::from(&args[1]);
    match run_cross_transport_retry_matrix(&sock_path) {
        Ok(r) => {
            print_json(&jobj(vec![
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
            ]));
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("RETRY_MATRIX_ERROR")),
                ("message", jstr(&e)),
            ]));
            ExitCode::from(1)
        }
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
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/nervec-{}-{stamp}", std::process::id()));
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir) {
            eprintln!("could not create a private sample directory: {e}");
            return ExitCode::from(7);
        }
        let path = dir.join("lease.sock");

        if args.len() == 1 {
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
                    let Some(ep) = args.get(i).and_then(|s| parse_canonical_u64_str(s).ok()) else {
                        eprintln!("--epoch requires a positive integer");
                        return ExitCode::from(2);
                    };
                    cfg.epoch = Some(ep);
                }
                "--session-secret" => {
                    i += 1;
                    let Some(sec) = args.get(i) else {
                        eprintln!("--session-secret requires a value");
                        return ExitCode::from(2);
                    };
                    cfg.session_secret = Some(sec.clone());
                }
                "--clock-ms" => {
                    i += 1;
                    let Some(ms) = args.get(i).and_then(|s| parse_canonical_u64_str(s).ok()) else {
                        eprintln!("--clock-ms requires a non-negative canonical u64");
                        return ExitCode::from(2);
                    };
                    cfg.clock_ms = Some(ms);
                }
                other => {
                    eprintln!("unknown --serve option `{other}`");
                    return ExitCode::from(2);
                }
            }
            i += 1;
        }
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
        Ok(report) => {
            print_json(&jobj(vec![("status", jstr("passed")), ("report", report)]));
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("HOSTED_SAMPLE_ERROR")),
                ("message", jstr(&e)),
            ]));
            ExitCode::from(1)
        }
    }
}

fn cmd_fos(args: &[String]) -> ExitCode {
    let mut nerve_path = None;
    let mut narrow = false;
    let mut read_foreign_stdin = false;
    let mut fos_args: Vec<String> = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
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
            "--narrow-clearance" if !narrow => narrow = true,
            "--read-foreign-stdin" if !read_foreign_stdin => read_foreign_stdin = true,
            flag if nervec::fos_cli::option_takes_value(flag) => {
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
    let lease_src = nerve_path.as_ref().map(fs::read_to_string).transpose();
    let Ok(lease_src) = lease_src else {
        eprintln!("failed to read the selected Nerve interface");
        return ExitCode::from(2);
    };
    let source = lease_src
        .as_deref()
        .unwrap_or(include_str!("../../../../nerve/lease.nerve"));
    let mut rt = match FosRuntime::from_lease_nerve(source, narrow, false) {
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
    if reply.rendered.ends_with('\n') {
        print!("{}", reply.rendered);
    } else {
        println!("{}", reply.rendered);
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
                if let Some(p) = args.get(i) {
                    nerve_path = PathBuf::from(p);
                }
            }
            "--socket" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    sock_path = Some(PathBuf::from(p));
                }
            }
            _ => {}
        }
        i += 1;
    }
    let Some(sock) = sock_path else {
        eprintln!("usage: nervec fos-scenario --nerve <path> --socket <path.sock>");
        return ExitCode::from(2);
    };
    let Ok(lease_src) = fs::read_to_string(&nerve_path) else {
        eprintln!("failed to read nerve file: {}", nerve_path.display());
        return ExitCode::from(2);
    };
    match run_fos_retry_scenario(&lease_src, &sock) {
        Ok(report) => {
            print_json(&report);
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("code", jstr("FOS_SCENARIO_ERROR")),
                ("message", jstr(&e)),
            ]));
            ExitCode::from(1)
        }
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
            _ => {}
        }
        i += 1;
    }
    let mut buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut buf);
    match verify_cli_stream_with_options(
        fmt,
        exit_code,
        &buf,
        expected_embedding.as_deref(),
        expect_replayed,
    ) {
        Ok(()) => {
            print_json(&jobj(vec![
                ("status", jstr("passed")),
                ("format", jstr(fmt.as_str())),
                ("exit_code", JsonValue::Int(i64::from(exit_code))),
            ]));
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_json(&jobj(vec![
                ("status", jstr("failed")),
                ("message", jstr(&e)),
            ]));
            ExitCode::from(1)
        }
    }
}

fn send_unix_line(
    sock_path: &PathBuf,
    payload: &JsonValue,
) -> Result<Result<JsonValue, String>, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("connect before admission failed: {e}"))?;
    let timeout = Some(Duration::from_secs(5));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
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
        print_json(&jobj(vec![
            ("jsonrpc", jstr("2.0")),
            ("id", JsonValue::Null),
            (
                "error",
                jobj(vec![
                    ("code", JsonValue::Int(-32002)),
                    ("message", jstr("invalid generated Nerve bundle")),
                ]),
            ),
        ]));
        return ExitCode::from(2);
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
            print_json(&jobj(vec![
                ("jsonrpc", jstr("2.0")),
                ("id", JsonValue::Null),
                (
                    "error",
                    jobj(vec![
                        ("code", JsonValue::Int(-32700)),
                        ("message", jstr(&format!("malformed MCP JSON-RPC: {e}"))),
                    ]),
                ),
            ]));
            return ExitCode::from(2);
        }
    };
    let rpc_id = rpc.get("id").cloned().unwrap_or(JsonValue::Null);
    if rpc.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0")
        || rpc.get("method").and_then(JsonValue::as_str) != Some("tools/call")
    {
        print_json(&jobj(vec![
            ("jsonrpc", jstr("2.0")),
            ("id", rpc_id),
            (
                "error",
                jobj(vec![
                    ("code", JsonValue::Int(-32601)),
                    ("message", jstr("expected JSON-RPC 2.0 tools/call")),
                ]),
            ),
        ]));
        return ExitCode::from(2);
    }
    let Some(params) = rpc.get("params").and_then(JsonValue::as_object) else {
        return ExitCode::from(2);
    };
    let Some(tool_name) = params.get("name").and_then(JsonValue::as_str) else {
        return ExitCode::from(2);
    };
    let Some(arguments) = params.get("arguments").and_then(JsonValue::as_object) else {
        return ExitCode::from(2);
    };
    let ctx = params
        .get("context")
        .and_then(JsonValue::as_object)
        .cloned()
        .unwrap_or_default();

    let mut method_name: Option<String> = None;
    let mut is_declared_nerve_method = false;
    if let Some(tools) = mcp_tools_doc.get("tools").and_then(JsonValue::as_array) {
        for tool in tools {
            if tool.get("name").and_then(JsonValue::as_str) == Some(tool_name) {
                method_name = tool
                    .get("method")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string);
                is_declared_nerve_method = true;
                break;
            }
        }
    }
    let method = match method_name.as_deref() {
        Some(m) => m,
        None => match tool_name {
            "fos_lease_status" => "status",
            "fos_lease_approve_challenge" => "approve_challenge",
            "fos_lease_batch" => "batch",
            "fos_lease_compact" => "compact",
            "fos_lease_check_write" => "check_write",
            "fos_lease_complete_sync" => "complete_sync",
            _ => {
                print_json(&jobj(vec![
                    ("jsonrpc", jstr("2.0")),
                    ("id", rpc_id),
                    (
                        "error",
                        jobj(vec![
                            ("code", JsonValue::Int(-32602)),
                            ("message", jstr("unknown MCP tool name")),
                        ]),
                    ),
                ]));
                return ExitCode::from(2);
            }
        },
    };

    // Validate declared Nerve arguments strictly against the generated `mcp_tools.json` schema!
    if is_declared_nerve_method {
        let arg_doc = JsonValue::Object(arguments.clone()).to_canonical_string();
        if let Err(err) = verify_wire_against_generated(&bundle_dir, "mcp", method, &arg_doc) {
            let structured = jobj(vec![
                ("ok", JsonValue::Bool(false)),
                ("exit_code", JsonValue::Int(2)),
                ("tool_version", jstr("nervec-mcp-surface/0.1.0")),
                ("data", JsonValue::Null),
                (
                    "meta",
                    jobj(vec![
                        ("schema", jstr(&format!("fos.lease.{method}.v1"))),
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
                        ("message", jstr(&err)),
                        ("wrote", jstr("none")),
                        ("retryable", JsonValue::Bool(false)),
                        ("fix", JsonValue::Array(Vec::new())),
                    ]),
                ),
            ]);
            print_json(&jobj(vec![
                ("jsonrpc", jstr("2.0")),
                ("id", rpc_id),
                (
                    "result",
                    jobj(vec![
                        ("isError", JsonValue::Bool(true)),
                        ("structuredContent", structured),
                    ]),
                ),
            ]));
            return ExitCode::from(2);
        }
    }

    let mut wire_args = arguments.clone();
    for k in [
        "approval_id",
        "approval_token",
        "withhold_holder",
        "clearance",
        "key_ttl",
        "challenge_ttl",
    ] {
        if let Some(v) = ctx.get(k) {
            wire_args.insert(k.to_string(), v.clone());
        }
    }
    let principal = ctx
        .get("principal")
        .and_then(JsonValue::as_str)
        .unwrap_or("agent/BlueStork");
    let grants = ctx
        .get("grants")
        .cloned()
        .unwrap_or_else(|| JsonValue::Array(Vec::new()));
    let mut frame_pairs = vec![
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
    let is_mutation = matches!(method, "acquire" | "revoke")
        && arguments.get("dry_run").and_then(JsonValue::as_bool) != Some(true);
    let frame = jobj(frame_pairs);

    let emit_mcp = |rpc_id: JsonValue, env: JsonValue| -> ExitCode {
        let exit = env
            .get("exit_code")
            .and_then(JsonValue::as_i64)
            .and_then(|c| u8::try_from(c).ok())
            .unwrap_or(16);
        let is_err = env.get("ok").and_then(JsonValue::as_bool) != Some(true);
        print_json(&jobj(vec![
            ("jsonrpc", jstr("2.0")),
            ("id", rpc_id),
            (
                "result",
                jobj(vec![
                    ("isError", JsonValue::Bool(is_err)),
                    ("structuredContent", env),
                ]),
            ),
        ]));
        ExitCode::from(exit)
    };

    let make_local_err = |code: i64,
                          class: &str,
                          err_code: &str,
                          msg: &str,
                          wrote: &str,
                          retryable: bool,
                          fix: Vec<JsonValue>| {
        jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("exit_code", JsonValue::Int(code)),
            ("tool_version", jstr("nervec-mcp-surface/0.1.0")),
            ("data", JsonValue::Null),
            (
                "meta",
                jobj(vec![
                    ("schema", jstr(&format!("fos.lease.{method}.v1"))),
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
                7,
                "unavailable",
                "HOSTED_TRANSPORT_ERROR",
                "MCP transport could not connect before admission",
                "none",
                true,
                vec![jstr("retry connection after service becomes reachable")],
            ),
        ),
        Ok(Err(_)) => {
            if is_mutation {
                emit_mcp(
                    rpc_id,
                    make_local_err(
                        11,
                        "unknown_outcome",
                        "REPLY_LOST_UNKNOWN",
                        "dispatch may have occurred; do not resend; query fos_lease_status by saved key",
                        "unknown",
                        false,
                        vec![jstr("fos_lease_status --idempotency-key <saved-key>")],
                    ),
                )
            } else {
                emit_mcp(
                    rpc_id,
                    make_local_err(
                        7,
                        "unavailable",
                        "REPLY_UNAVAILABLE",
                        "could not verify read-only MCP reply",
                        "none",
                        true,
                        vec![jstr("retry read-only query")],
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
            let digest_ok = reply
                .get("meta")
                .and_then(|m| m.get("request_digest"))
                .and_then(JsonValue::as_str)
                == Some(&request_digest(&frame));
            if validate_agent_envelope(&reply, &[]).is_err() || !emb_ok || !surface_ok || !digest_ok
            {
                if is_mutation {
                    return emit_mcp(
                        rpc_id,
                        make_local_err(
                            11,
                            "unknown_outcome",
                            "UNVERIFIED_MUTATION_REPLY",
                            "untrusted or wrong-class MCP reply after possible mutation; query fos_lease_status",
                            "unknown",
                            false,
                            vec![jstr("fos_lease_status --idempotency-key <saved-key>")],
                        ),
                    );
                }
                return emit_mcp(
                    rpc_id,
                    make_local_err(
                        7,
                        "unavailable",
                        "UNVERIFIED_READ_REPLY",
                        "untrusted or wrong-class MCP reply on read",
                        "none",
                        true,
                        vec![],
                    ),
                );
            }
            emit_mcp(rpc_id, reply)
        }
    }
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
                sock_path = args.get(i).map(PathBuf::from);
            }
            "--challenge-id" => {
                i += 1;
                challenge_id = args.get(i).cloned();
            }
            "--decision" => {
                i += 1;
                decision = args.get(i).cloned();
            }
            "--approver" => {
                i += 1;
                if let Some(a) = args.get(i) {
                    approver = a.clone();
                }
            }
            "--surface" => {
                i += 1;
                if let Some(s) = args.get(i) {
                    surface = s.clone();
                }
            }
            "--session" => {
                i += 1;
                session = args.get(i).cloned();
            }
            "--epoch" => {
                i += 1;
                epoch = args.get(i).and_then(|s| parse_canonical_u64_str(s).ok());
            }
            "--session-mac" => {
                i += 1;
                session_mac = args.get(i).cloned();
            }
            "--session-secret" => {
                i += 1;
                session_secret = args.get(i).cloned();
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
    match send_unix_line(&sock_path, &jobj(pairs)) {
        Ok(Ok(reply)) => {
            print_json(&reply);
            let exit = reply
                .get("exit_code")
                .and_then(JsonValue::as_i64)
                .and_then(|c| u8::try_from(c).ok())
                .unwrap_or(16);
            ExitCode::from(exit)
        }
        _ => {
            eprintln!("approve-challenge transport failed");
            ExitCode::from(7)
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
                timeout_ms = args.get(i).and_then(|s| parse_canonical_u64_str(s).ok());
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
        let rendered = render_envelope(&env, format);
        if rendered.ends_with('\n') {
            print!("{rendered}");
        } else {
            println!("{rendered}");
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
                        jstr("fos status --operation launch --idempotency-key <saved-key>"),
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
        .stderr(Stdio::piped())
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
                            jstr("failed to spawn child process before admission"),
                        ),
                        ("wrote", jstr("none")),
                        ("retryable", JsonValue::Bool(true)),
                        ("fix", jstr("check child binary path")),
                    ]),
                ),
            ]);
            return emit_env(7, env);
        }
    };

    if kill_sigkill {
        let _ = child.kill();
    }

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if let Some(limit_ms) = timeout_ms
                    && started.elapsed() >= Duration::from_millis(limit_ms)
                {
                    let pid = child.id();
                    let _ = child.kill();
                    let _ = child.wait();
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
                                    jstr("wait exceeded deadline without re-launching child"),
                                ),
                                ("wrote", jstr("none")),
                                ("retryable", JsonValue::Bool(true)),
                                ("fix", jstr("wait again on existing child handle")),
                            ]),
                        ),
                    ]);
                    return emit_env(8, env);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return ExitCode::from(16),
        }
    };

    let mut out_bytes = Vec::new();
    if let Some(mut stdout_pipe) = child.stdout.take() {
        let _ = stdout_pipe.read_to_end(&mut out_bytes);
    }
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: nervec <parse|generate|check|validate-binding|verify-wire|verify-bundle|verify-parity|contract-kit|retry-matrix|fos|fos-scenario|fos-verify-stream|hosted-sample|mcp-call|approve-challenge|wait-child> ..."
        );
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "parse" => cmd_parse(rest),
        "generate" => cmd_generate(rest),
        "check" => cmd_check(rest),
        "validate-binding" => cmd_validate_binding(rest),
        "verify-wire" => cmd_verify_wire(rest),
        "verify-bundle" => cmd_verify_bundle(rest),
        "verify-parity" => cmd_verify_parity(rest),
        "contract-kit" => cmd_contract_kit(rest),
        "retry-matrix" => cmd_retry_matrix(rest),
        "fos" => cmd_fos(rest),
        "fos-scenario" => cmd_fos_scenario(rest),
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
