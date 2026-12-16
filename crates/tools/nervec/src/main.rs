//! `nervec` CLI entrypoint (`AGT.01` G0).
#![forbid(unsafe_code)]

use nervec::check::check_evolution;
use nervec::codegen::{
    generate_bundle, verify_bundle_inventory, verify_wire_against_generated, write_bundle,
};
use nervec::contract_kit::{run_contract_kit, run_cross_transport_retry_matrix};
use nervec::fos_cli::{FosRuntime, OutputFormat, run_fos_retry_scenario, verify_cli_stream};
use nervec::hosted::{compare_lab_and_hosted_vectors, run_hosted_sample, start_cli_lease_sample};
use nervec::json::JsonValue;
use nervec::parser::parse_and_validate;
use nervec::validator::validate_binding_trace_json;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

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
    if args == ["--serve"] {
        use std::io::{IsTerminal, Write};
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
            _ => {}
        }
        i += 1;
    }
    let mut buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut buf);
    match verify_cli_stream(fmt, exit_code, &buf) {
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: nervec <parse|generate|check|validate-binding|verify-wire|verify-bundle|verify-parity|contract-kit|retry-matrix|fos|fos-scenario|fos-verify-stream|hosted-sample> ..."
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
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
