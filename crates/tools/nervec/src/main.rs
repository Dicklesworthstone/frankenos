//! `nervec` CLI entrypoint (`AGT.01` G0).
#![forbid(unsafe_code)]

use nervec::check::check_evolution;
use nervec::codegen::{
    generate_bundle, verify_bundle_inventory, verify_wire_against_generated, write_bundle,
};
use nervec::contract_kit::{run_contract_kit, run_cross_transport_retry_matrix};
use nervec::hosted::{compare_lab_and_hosted_vectors, run_hosted_sample};
use nervec::json::JsonValue;
use nervec::parser::parse_and_validate;
use nervec::validator::validate_binding_trace_json;
use std::collections::BTreeMap;
use std::env;
use std::fs;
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
    if args.len() < 3 || args[1] != "--out" {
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
    if args.len() < 2 || args[0] != "--socket" {
        eprintln!("usage: nervec hosted-sample --socket <path.sock>");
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: nervec <parse|generate|check|validate-binding|verify-wire|verify-bundle|verify-parity|hosted-sample> ..."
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
        "hosted-sample" => cmd_hosted_sample(rest),
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
