//! AGT.01 G0 integration tests covering fos-gad, fos-ixi, fos-jdt, and fos-mqo.
#![forbid(unsafe_code)]

use nervec::check::check_evolution;
use nervec::codegen::{
    REQUIRED_EIGHT_ARTIFACTS, generate_bundle, verify_bundle_inventory,
    verify_wire_against_generated, write_bundle,
};
use nervec::hosted::{
    Exchange, check_vector_pair_parity, compare_hosted_transcript, compare_lab_and_hosted_vectors,
    run_hosted_sample_transcript,
};
use nervec::json::{JsonValue, decode_strict_u64, parse_json};
use nervec::parser::parse_and_validate;
use nervec::validator::validate_binding_trace_json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const LEASE_NERVE: &str = include_str!("../../../../nerve/lease.nerve");

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nervec-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// A Unix socket path must fit in `sockaddr_un.sun_path` (104 bytes on macOS,
/// 108 on Linux). RCH workers put TMPDIR deep inside the synced checkout, so
/// bind the hosted sample's socket under /tmp instead.
fn socket_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = PathBuf::from("/tmp").join(format!("nervec-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create socket dir");
    dir
}

#[test]
fn fos_gad_parses_d10_lease_and_rejects_missing_effect_class() {
    let iface = parse_and_validate(LEASE_NERVE).expect("lease.nerve must parse cleanly");
    assert_eq!(iface.name, "fos.lease");
    assert_eq!(iface.major, 1);
    assert_eq!(iface.services.len(), 1);
    assert_eq!(iface.services[0].methods.len(), 4);

    // Negative control (fos-gad): omit `effect R2;` from `revoke`.
    let broken = LEASE_NERVE.replacen("    effect R2;\n", "", 1);
    let diags = parse_and_validate(&broken).expect_err("omitted effect class must fail");
    assert!(
        diags
            .iter()
            .any(|d| d.code == "MissingEffectClass" && d.method.as_deref() == Some("revoke")),
        "expected MissingEffectClass naming `revoke`, got {diags:?}"
    );
    // The real generator must refuse before emitting any stub for that interface.
    let dir = temp_dir("gad-no-stub");
    let broken_path = dir.join("no_effect.nerve");
    fs::write(&broken_path, &broken).expect("write broken interface");
    let out = dir.join("out");
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_nervec"))
        .arg("generate")
        .arg(&broken_path)
        .arg("--out")
        .arg(&out)
        .output()
        .expect("run nervec generate");
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert_eq!(run.status.code(), Some(1), "generate must fail: {stdout}");
    assert!(
        stdout.contains("MissingEffectClass"),
        "no diagnostic: {stdout}"
    );
    assert!(
        !out.exists() || fs::read_dir(&out).expect("read out dir").next().is_none(),
        "a stub was emitted for an interface missing its effect class"
    );

    // Reject opaque channel types and unsafe open enum fallback.
    let opaque_src = r#"
interface fos.bad@1;
service Bad {
  method push(raw: Opaque) -> Text { effect R1; }
}
"#;
    let diags2 = parse_and_validate(opaque_src).expect_err("Opaque must be rejected");
    assert!(diags2.iter().any(|d| d.code == "OpaqueChannelForbidden"));

    let unsafe_open_enum = r#"
interface fos.badenum@1;
open enum Status {
  Ready,
  Pending,
  unknown_fallback Ready;
}
service S {
  method get() -> Status { effect R0; }
}
"#;
    let diags3 = parse_and_validate(unsafe_open_enum).expect_err("unsafe fallback must fail");
    assert!(diags3.iter().any(|d| d.code == "UnsafeUnknownFallback"));
}

#[test]
fn fos_ixi_generates_eight_artifacts_and_all_three_surfaces_reject_old_wire_type() {
    let iface = parse_and_validate(LEASE_NERVE).expect("parse lease");
    let b1 = generate_bundle(&iface, LEASE_NERVE);
    let b2 = generate_bundle(&iface, LEASE_NERVE);
    assert_eq!(b1.files.len(), 8);
    assert_eq!(b1.manifest_sha256, b2.manifest_sha256);

    let dir_v1 = temp_dir("gen-v1");
    write_bundle(&b1, &dir_v1).expect("write v1 bundle");

    // `fos-5pe` (AGT.01 G1): Complete eight-artifact inventory control passes, AND dropping
    // EACH of the eight artifacts in turn MUST fail closed naming the exact missing output!
    let clean_inv = verify_bundle_inventory(&dir_v1).expect("clean 8-artifact bundle must pass");
    assert_eq!(clean_inv.expected, 8);
    assert_eq!(clean_inv.present.len(), 8);
    assert!(clean_inv.missing.is_empty());
    assert!(clean_inv.digest_mismatches.is_empty());
    assert_eq!(
        clean_inv.manifest_sha256.as_deref(),
        Some(b1.manifest_sha256.as_str())
    );
    let cli_ok = std::process::Command::new(env!("CARGO_BIN_EXE_nervec"))
        .args(["verify-bundle", "--dir"])
        .arg(&dir_v1)
        .output()
        .expect("run nervec verify-bundle");
    assert_eq!(cli_ok.status.code(), Some(0));

    for &dropped in &REQUIRED_EIGHT_ARTIFACTS {
        let drop_dir = temp_dir(&format!("drop-{}", dropped.replace('.', "_")));
        for (name, content) in &b1.files {
            if name != dropped {
                fs::write(drop_dir.join(name), content.as_bytes()).expect("write remaining file");
            }
        }
        let err = verify_bundle_inventory(&drop_dir)
            .expect_err(&format!("dropping `{dropped}` MUST fail bundle inventory"));
        assert_eq!(err.missing, vec![dropped.to_string()]);
        assert_eq!(err.present.len(), 7);
        assert_eq!(
            err.first_mismatch.as_deref(),
            Some(format!("MissingArtifact:{dropped}").as_str())
        );
        let cli_drop = std::process::Command::new(env!("CARGO_BIN_EXE_nervec"))
            .args(["verify-bundle", "--dir"])
            .arg(&drop_dir)
            .output()
            .expect("run nervec verify-bundle on dropped artifact");
        assert_eq!(cli_drop.status.code(), Some(1));
        let out_str = String::from_utf8_lossy(&cli_drop.stdout);
        assert!(
            out_str.contains(&format!("MissingArtifact:{dropped}")),
            "CLI verify-bundle must identify dropped `{dropped}`: {out_str}"
        );
    }

    // Seeded tamper control: corrupting one generated artifact trips DigestMismatch!
    let tamper_dir = temp_dir("tamper-mcp");
    write_bundle(&b1, &tamper_dir).expect("write tamper bundle");
    fs::write(tamper_dir.join("mcp_tools.json"), b"{\"tampered\":true}").expect("overwrite mcp");
    let tamper_err =
        verify_bundle_inventory(&tamper_dir).expect_err("tampered artifact must fail inventory");
    assert!(tamper_err.missing.is_empty());
    assert_eq!(tamper_err.digest_mismatches, vec!["mcp_tools.json"]);
    assert_eq!(
        tamper_err.first_mismatch.as_deref(),
        Some("DigestMismatch:mcp_tools.json")
    );

    // Old valid wire payload for `revoke` with `expected_token: u64` (quoted decimal > 2^53).
    let old_payload =
        r#"{"expected_token":"9007199254740993","lease":"lease-0001","reason":"fence"}"#;
    for surface in ["ipc", "mcp", "cli"] {
        verify_wire_against_generated(&dir_v1, surface, "revoke", old_payload)
            .unwrap_or_else(|e| panic!("v1 {surface} should accept valid u64 wire payload: {e}"));
    }

    // Hand-worked expected transcript, written from nerve/lease.nerve independently of the
    // generator. Every surface must carry these arguments, result and effect class, accept the
    // valid request and refuse the refused one, naming the field at fault.
    for e in HAND_WORKED {
        for surface in ["ipc", "mcp", "cli"] {
            let schemas = surface_methods(&dir_v1, surface);
            let m = schemas
                .iter()
                .find(|s| s.get("method").and_then(JsonValue::as_str) == Some(e.method))
                .unwrap_or_else(|| panic!("{surface} has no `{}`", e.method));
            let text = |k: &str| m.get(k).and_then(JsonValue::as_str).map(str::to_string);
            let flag = |k: &str| m.get(k).and_then(JsonValue::as_bool);
            let at = format!("{surface} {}", e.method);
            assert_eq!(text("effect").as_deref(), Some(e.effect), "{at} effect");
            assert_eq!(text("returns").as_deref(), Some(e.returns), "{at} result");
            assert_eq!(
                flag("idempotency_key"),
                Some(e.idempotency),
                "{at} idempotency"
            );
            assert_eq!(flag("dry_run"), Some(e.dry_run), "{at} dry run");
            let params: Vec<(String, String, bool)> = m
                .get("params")
                .and_then(JsonValue::as_array)
                .expect("params")
                .iter()
                .map(|p| {
                    let s = |k: &str| p.get(k).and_then(JsonValue::as_str).unwrap_or("");
                    let optional = p.get("optional").and_then(JsonValue::as_bool);
                    (s("name").into(), s("type").into(), optional == Some(true))
                })
                .collect();
            let want: Vec<(String, String, bool)> = e
                .params
                .iter()
                .map(|(n, t, o)| ((*n).into(), (*t).into(), *o))
                .collect();
            assert_eq!(params, want, "{at} arguments");
            let errors: Vec<&str> = m
                .get("errors")
                .and_then(JsonValue::as_array)
                .expect("errors")
                .iter()
                .filter_map(JsonValue::as_str)
                .collect();
            assert_eq!(errors, e.errors, "{at} errors");
            verify_wire_against_generated(&dir_v1, surface, e.method, e.valid)
                .unwrap_or_else(|err| panic!("{at} must accept the valid request: {err}"));
            let err = verify_wire_against_generated(&dir_v1, surface, e.method, e.refused)
                .expect_err(&format!("{at} must refuse the refused request"));
            assert!(
                err.contains(e.refused_field),
                "{at} refusal must name `{}`: {err}",
                e.refused_field
            );
        }
    }

    // Mutate sample argument type: `expected_token: u64` -> `expected_token: Duration`.
    let mutated_src = LEASE_NERVE.replacen("expected_token: u64", "expected_token: Duration", 1);
    let mutated_iface = parse_and_validate(&mutated_src).expect("mutated interface parses");
    let b_mut = generate_bundle(&mutated_iface, &mutated_src);
    let dir_mut = temp_dir("gen-mut");
    write_bundle(&b_mut, &dir_mut).expect("write mutated bundle");

    // All three generated surfaces (IPC, MCP, CLI) MUST reject the old wire type!
    for surface in ["ipc", "mcp", "cli"] {
        let err = verify_wire_against_generated(&dir_mut, surface, "revoke", old_payload)
            .expect_err(&format!(
                "mutated {surface} binding must reject old u64 wire payload"
            ));
        assert!(
            err.contains("expected_token"),
            "{surface} error must name expected_token: {err}"
        );
    }
}

#[test]
fn appendix_d_lossless_json_and_wide_integers() {
    // Reject duplicate keys before decoding.
    let dup = parse_json(r#"{"a":1,"a":2}"#).expect_err("duplicate key must be rejected");
    assert_eq!(dup.code, "DuplicateKey");

    // Round-trip 0, 2^53, 2^53+1, 2^64-1 as quoted decimal strings.
    for (raw, expected) in [
        (r#""0""#, 0u64),
        (r#""9007199254740992""#, 9_007_199_254_740_992u64),
        (r#""9007199254740993""#, 9_007_199_254_740_993u64),
        (r#""18446744073709551615""#, u64::MAX),
    ] {
        let v = parse_json(raw).expect("parse string");
        assert_eq!(
            decode_strict_u64(&v, "token").expect("decode u64"),
            expected
        );
    }

    // Reject 2^64 overflow, leading zero, and bare JSON number.
    for bad in [r#""18446744073709551616""#, r#""01""#, "42"] {
        let v = parse_json(bad).expect("parse json");
        assert!(
            decode_strict_u64(&v, "token").is_err(),
            "must reject non-canonical/overflow u64: {bad}"
        );
    }
}

#[test]
fn fos_jdt_hosted_sample_agrees_across_ipc_mcp_cli() {
    let dir = socket_dir("hosted");
    let sock = dir.join("lease.sock");
    let (report, transcript) =
        run_hosted_sample_transcript(&sock).expect("hosted sample must pass");
    assert_eq!(
        report.get("embedding").and_then(|v| v.as_str()),
        Some("Hosted")
    );
    assert_eq!(
        report.get("old_token_fenced").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        report.get("reacquire_ok").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        report
            .get("narrower_grant_withheld")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        report
            .get("unknown_preserved_across_reconnect")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    // The transcript is judged on its own: a nonzero denominator per surface.
    let counts = compare_hosted_transcript(&transcript).expect("real transcript must compare");
    for surface in ["ipc", "mcp", "cli"] {
        assert!(counts[surface] > 0, "zero denominator on {surface}");
    }
    let rejects = |mutated: &[Exchange], reason: &str| {
        let err = compare_hosted_transcript(mutated).expect_err(reason);
        assert!(err.contains(reason), "expected {reason:?}, got {err:?}");
    };
    // A dropped completion fails, whether missing outright or absent from the stream.
    let mut dropped = transcript.clone();
    dropped[3].response = None;
    rejects(&dropped, "dropped completion");
    let mut removed = transcript.clone();
    removed.remove(3);
    rejects(&removed, "dropped completion between request ids");
    // A swapped invocation fails: completions exchanged between two different calls.
    let mut swapped = transcript.clone();
    let second = swapped[1].response.take();
    swapped[1].response = swapped[0].response.take();
    swapped[0].response = second;
    rejects(&swapped, "swapped invocation");
    // A simulated receipt fails the hosted comparison.
    let mut simulated = transcript.clone();
    set_str(
        simulated[0].response.as_mut().expect("completion"),
        &["meta", "embedding"],
        "Simulated",
    );
    rejects(&simulated, "not Hosted");
    // A surface with no exchanges fails even when every other check holds.
    let mut no_cli = transcript.clone();
    for exchange in &mut no_cli {
        if exchange.request.get("surface").and_then(JsonValue::as_str) == Some("cli") {
            set_str(&mut exchange.request, &["surface"], "ipc");
            let response = exchange.response.as_mut().expect("completion");
            set_str(response, &["meta", "surface"], "ipc");
        }
    }
    rejects(&no_cli, "zero test denominator");

    // `fos-hao` (AGT.01 G1): Feed identical contract vectors AND the exact same rejected opaque
    // channel to BOTH real Lab (`Simulated`) and real Hosted (`Hosted` Unix-domain socket)
    // transports; verify identical refusal, zero delivered opaque bytes, and seeded divergence detection!
    let parity_sock = socket_dir("hao-parity").join("lease-parity.sock");
    let parity = compare_lab_and_hosted_vectors(&parity_sock)
        .expect("real lab and hosted contract vectors + opaque channel refusal must match");
    assert_eq!(parity.vectors_compared, 6);
    assert_eq!(parity.lab_embedding, "Simulated");
    assert_eq!(parity.hosted_embedding, "Hosted");
    assert_eq!(parity.opaque_refusal_code, "OPAQUE_CHANNEL_FORBIDDEN");
    assert_eq!(parity.lab_opaque_delivered_bytes, 0);
    assert_eq!(parity.hosted_opaque_delivered_bytes, 0);
    assert!(parity.lab_delivered_bytes > 0);
    assert!(parity.hosted_delivered_bytes > 0);
    assert_eq!(parity.lab_faults_verified, 4);
    assert_eq!(parity.first_divergence, None);

    // Seeded negative controls (`fos-hao`): mutating Hosted error code or leaking opaque canary fails parity!
    let mut lab_err_sample = transcript[0].response.clone().expect("sample response");
    set_str(&mut lab_err_sample, &["meta", "embedding"], "Simulated");
    let mut hosted_mutated = transcript[0].response.clone().expect("sample response");
    set_str(&mut hosted_mutated, &["error", "code"], "WRONG_CODE");
    assert!(
        check_vector_pair_parity(1, &lab_err_sample, &hosted_mutated, "CANARY").is_err(),
        "mutated hosted error code must fail lab/hosted vector parity"
    );
    let mut canary_leak = transcript[0].response.clone().expect("sample response");
    set_str(&mut canary_leak, &["error", "message"], "leaked CANARY");
    assert!(
        check_vector_pair_parity(2, &lab_err_sample, &canary_leak, "CANARY").is_err(),
        "leaked opaque canary in hosted reply must fail parity"
    );

    // `fos-ofk` (AGT.01 G1 integrated scripted E2E): execute scripts/test_agt01_g1_e2e.py
    // against the compiled `nervec` CLI binary and verify all 12 frozen G1 cases pass!
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let g1_out = std::process::Command::new("python3")
        .args([
            "-IB",
            "scripts/test_agt01_g1_e2e.py",
            "--bin",
            env!("CARGO_BIN_EXE_nervec"),
        ])
        .current_dir(&root)
        .output()
        .expect("launch AGT.01 G1 E2E harness");
    let g1_stdout = String::from_utf8_lossy(&g1_out.stdout);
    let g1_stderr = String::from_utf8_lossy(&g1_out.stderr);
    assert!(
        g1_out.status.success(),
        "AGT.01 G1 E2E harness failed ({:?})\nstdout:\n{g1_stdout}\nstderr:\n{g1_stderr}",
        g1_out.status.code()
    );
    assert!(
        g1_stdout.contains("\"expected\": 12")
            && g1_stdout.contains("\"passed\": 12")
            && g1_stdout.contains("\"failed\": []")
            && g1_stdout.contains("\"unrun\": []")
            && g1_stdout.contains("\"duplicates\": []")
            && g1_stdout.contains("\"foreign\": []"),
        "AGT.01 G1 summary mismatch:\n{g1_stdout}"
    );

    // `AGT.02` G1 (`fos-as5`, `fos-hvi`, `fos-wc5`, `fos-mpfwh`):
    // 1. Contract kit (`fos-as5`): wide ints > 2^53, 6 epistemic states incl. Withheld,
    //    duplicate keys before conversion, 12 seeded §23.3 violations, all tree `.nerve` files.
    let kit = nervec::contract_kit::run_contract_kit(&root.join("nerve"))
        .expect("AGT.02 contract kit must pass");
    assert_eq!(kit.wide_ints_roundtripped, 3);
    assert_eq!(kit.epistemic_states_roundtripped, 6);
    assert_eq!(kit.duplicate_key_rejections, 3);
    assert_eq!(kit.seeded_violations_caught, 12);
    assert!(kit.interfaces_checked >= 1);

    // 2. Cross-transport dry-run + lost live reply + single-key retry (`fos-hvi`).
    let retry_sock = std::path::PathBuf::from(format!(
        "/tmp/fos-agt02-u-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let rm = nervec::contract_kit::run_cross_transport_retry_matrix(&retry_sock)
        .expect("AGT.02 cross-transport retry matrix must pass");
    assert_eq!(rm.dry_run_mutations, 0);
    assert_eq!(rm.lab_mutations_after_lost_reply_and_retries, 1);
    assert_eq!(rm.hosted_mutations_after_lost_reply_and_retries, 1);
    assert_eq!(rm.lab_replayed_token, "9007199254740993");
    assert_eq!(rm.hosted_replayed_token, "9007199254740993");
    assert!(rm.conflict_rejected_both_transports);
    assert!(rm.withheld_on_narrow_grant);
    assert!(rm.foreign_canary_isolated);

    // 3. Integrated `fos-wc5` E2E harness (`scripts/test_agt02_e2e.py`, 12/12 cases).
    let agt02_out = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_agt02_e2e.py", "--bin"])
        .arg(env!("CARGO_BIN_EXE_nervec"))
        .current_dir(&root)
        .output()
        .expect("run scripts/test_agt02_e2e.py");
    let a2_stdout = String::from_utf8_lossy(&agt02_out.stdout);
    let a2_stderr = String::from_utf8_lossy(&agt02_out.stderr);
    assert!(
        agt02_out.status.success(),
        "scripts/test_agt02_e2e.py failed ({:?}):\nstdout:\n{a2_stdout}\nstderr:\n{a2_stderr}",
        agt02_out.status.code()
    );
    assert!(
        a2_stdout.contains("\"cases_total\": 12")
            && a2_stdout.contains("\"cases_passed\": 12")
            && a2_stdout.contains("\"cases_failed\": 0"),
        "AGT.02 G1 summary mismatch:\n{a2_stdout}"
    );

    // 4. `AGT.03 G1` (`fos-zwqbc`: `fos-ncc`, `fos-oiu`, `fos-63h`, `fos-0tl`, `fos-a42`):
    //    Unit verification of FosRuntime + integrated 16-case `scripts/test_agt03_e2e.py`!
    let mut rt =
        nervec::fos_cli::FosRuntime::from_lease_nerve(LEASE_NERVE, "Simulated", false, false)
            .expect("init FosRuntime");
    let typo_inv = rt.execute(
        &[
            "secret".into(),
            "revea".into(),
            "--format".into(),
            "json".into(),
        ],
        None,
    );
    assert_eq!(typo_inv.exit_code, 2);
    assert!(!typo_inv.dispatched);
    assert_eq!(typo_inv.mutations, 0);
    assert!(!typo_inv.rendered.contains("secret reveal"));
    let foreign_in = "{\"ok\":true}\nok: true\n";
    let wrapped = rt.execute(
        &[
            "lease".into(),
            "inspect-foreign".into(),
            "--format".into(),
            "toon".into(),
        ],
        Some(foreign_in),
    );
    assert_eq!(wrapped.exit_code, 0);
    nervec::fos_cli::verify_cli_stream(
        nervec::fos_cli::OutputFormat::Toon,
        wrapped.exit_code,
        &wrapped.rendered,
    )
    .expect("wrapped foreign toon stream must verify as single envelope");
    assert!(
        nervec::fos_cli::verify_cli_stream(
            nervec::fos_cli::OutputFormat::Json,
            91,
            &typo_inv.rendered,
        )
        .is_err(),
        "foreign exit 91 must be rejected"
    );

    let agt03_out = std::process::Command::new("python3")
        .args(["-IB", "scripts/test_agt03_e2e.py", "--bin"])
        .arg(env!("CARGO_BIN_EXE_nervec"))
        .current_dir(&root)
        .output()
        .expect("run scripts/test_agt03_e2e.py");
    let a3_stdout = String::from_utf8_lossy(&agt03_out.stdout);
    let a3_stderr = String::from_utf8_lossy(&agt03_out.stderr);
    assert!(
        agt03_out.status.success(),
        "scripts/test_agt03_e2e.py failed ({:?}):\nstdout:\n{a3_stdout}\nstderr:\n{a3_stderr}",
        agt03_out.status.code()
    );
    assert!(
        a3_stdout.contains("\"cases_total\": 16")
            && a3_stdout.contains("\"cases_passed\": 16")
            && a3_stdout.contains("\"cases_failed\": 0"),
        "AGT.03 G1 summary mismatch:\n{a3_stdout}"
    );
}

/// One method of the hand-worked `fos.lease@1` transcript (fos-ixi).
struct HandWorked {
    method: &'static str,
    params: &'static [(&'static str, &'static str, bool)],
    returns: &'static str,
    effect: &'static str,
    idempotency: bool,
    dry_run: bool,
    errors: &'static [&'static str],
    valid: &'static str,
    refused: &'static str,
    refused_field: &'static str,
}

/// Written by hand from nerve/lease.nerve, never from generator output.
const HAND_WORKED: &[HandWorked] = &[
    HandWorked {
        method: "acquire",
        params: &[
            ("dir", "DirHandle", false),
            ("rel_path", "RelPath", false),
            ("ttl", "Duration", true),
            ("reason", "Text", false),
        ],
        returns: "Lease",
        effect: "R1",
        idempotency: true,
        dry_run: true,
        errors: &[
            "LeaseHeld",
            "NotFound",
            "BudgetExhausted",
            "IdempotencyConflict",
        ],
        valid: r#"{"dir":"cap-workspace","rel_path":"src/net","ttl":"30m","reason":"FOS-123","idempotency_key":"acq-1","dry_run":true}"#,
        refused: r#"{"dir":"cap-workspace","rel_path":"src/net","ttl":30,"reason":"FOS-123"}"#,
        refused_field: "ttl",
    },
    HandWorked {
        method: "list",
        params: &[
            ("holder", "Option<PrincipalRef>", true),
            ("fields", "Option<FieldSet>", true),
        ],
        returns: "page<Lease>",
        effect: "R0",
        idempotency: false,
        dry_run: false,
        errors: &[],
        valid: r#"{"holder":"agent-alpha"}"#,
        refused: r#"{"holder":"agent-alpha","dry_run":true}"#,
        refused_field: "dry_run",
    },
    HandWorked {
        method: "show",
        params: &[
            ("id", "LeaseId", false),
            ("fields", "Option<FieldSet>", true),
        ],
        returns: "Lease",
        effect: "R0",
        idempotency: false,
        dry_run: false,
        errors: &[],
        valid: r#"{"id":"lease-0001","fields":"id,token"}"#,
        refused: r#"{"fields":"id"}"#,
        refused_field: "id",
    },
    HandWorked {
        method: "revoke",
        params: &[
            ("lease", "LeaseAdminHandle", false),
            ("expected_token", "u64", false),
            ("reason", "Text", false),
        ],
        returns: "RevokeReceipt",
        effect: "R2",
        idempotency: true,
        dry_run: true,
        errors: &["NotFound", "StaleFence", "IdempotencyConflict"],
        valid: r#"{"lease":"lease-0001","expected_token":"9007199254740993","reason":"fence","idempotency_key":"rev-1"}"#,
        refused: r#"{"lease":"lease-0001","expected_token":9007199254740993,"reason":"fence"}"#,
        refused_field: "expected_token",
    },
];

/// Every method schema a generated surface carries, read straight from its artifact.
fn surface_methods(dir: &std::path::Path, surface: &str) -> Vec<JsonValue> {
    let read = |file: &str| fs::read_to_string(dir.join(file)).expect(file);
    let list = |root: JsonValue, key: &str| -> Vec<JsonValue> {
        root.get(key)
            .and_then(JsonValue::as_array)
            .expect(key)
            .to_vec()
    };
    match surface {
        "ipc" => {
            let src = read("ipc_binding.rs");
            let marker = "pub const IPC_WIRE_SCHEMA_JSON: &str = r#\"";
            let start = src.find(marker).expect("ipc schema") + marker.len();
            let end = src[start..].find("\"#;").expect("ipc schema end");
            list(
                parse_json(&src[start..start + end]).expect("ipc json"),
                "methods",
            )
        }
        "mcp" | "cli" => {
            let (file, key) = if surface == "mcp" {
                ("mcp_tools.json", "tools")
            } else {
                ("cli_surface.json", "commands")
            };
            list(parse_json(&read(file)).expect(file), key)
                .into_iter()
                .map(|entry| entry.get("schema").expect("schema").clone())
                .collect()
        }
        other => panic!("unknown surface {other}"),
    }
}

/// Replace the string at `path` in a JSON object tree.
fn set_str(value: &mut JsonValue, path: &[&str], new: &str) {
    let (last, parents) = path.split_last().expect("non-empty path");
    let mut current = value;
    for key in parents {
        let JsonValue::Object(map) = current else {
            panic!("{key}: not an object")
        };
        current = map.get_mut(*key).expect("present key");
    }
    let JsonValue::Object(map) = current else {
        panic!("{last}: not an object")
    };
    map.insert((*last).to_string(), JsonValue::Str(new.to_string()));
}

#[test]
fn fos_mqo_evolution_checker_and_independent_binding_validator() {
    let old_iface = parse_and_validate(LEASE_NERVE).expect("old");
    // Breaking change: retype argument on revoke.
    let breaking_src = LEASE_NERVE.replacen("expected_token: u64", "expected_token: Text", 1);
    let breaking_iface = parse_and_validate(&breaking_src).expect("breaking parses");
    let findings = check_evolution(&old_iface, &breaking_iface);
    assert!(
        findings.iter().any(|f| f.code == "ChangedParamType"),
        "expected ChangedParamType, got {findings:?}"
    );

    // Compatible evolution: add new R0 method within fos.lease@1.
    let compat_src = LEASE_NERVE.replacen(
        "  /// Show one lease visible to the caller.",
        "  method ping() -> bool { effect R0; tier core; }\n  /// Show one lease visible to the caller.",
        1,
    );
    let compat_iface = parse_and_validate(&compat_src).expect("compat parses");
    assert!(check_evolution(&old_iface, &compat_iface).is_empty());

    // Independent FOS-INV-57 binding validator:
    // 1. Freeze-as-durable MUST fail.
    let freeze_trace = r#"{
      "interface": "fos.lease@1",
      "events": [
        {"kind":"buffer_freeze","frozen":true,"publication_certified":false,"reported_outcome":"Durable"}
      ]
    }"#;
    let v1 = validate_binding_trace_json(freeze_trace).expect("parse");
    assert!(v1.iter().any(|v| v.code == "FalseDurabilityClaim"));

    // 2. Cancelled-authority reuse MUST fail.
    let reuse_trace = r#"{
      "interface": "fos.lease@1",
      "events": [
        {"kind":"cancel_activation","activation_id":"act-7","after_fence":true,"mount_funds_pending_sync":true},
        {"kind":"use_authority","activation_id":"act-7","binding_allowed":true}
      ]
    }"#;
    let v2 = validate_binding_trace_json(reuse_trace).expect("parse");
    assert!(v2.iter().any(|v| v.code == "CancelledAuthorityReuse"));

    // 3. Collapsed SyncPending -> Ready (DEC-87 binding test) MUST fail.
    let collapsed_trace = r#"{
      "interface": "fos.lease@1",
      "events": [
        {"kind":"revoke_receipt","lease_id":"lease-1","previous_fence":"9007199254740993","advanced_fence":"9007199254740994","server_handoff":"SyncPending","adapter_handoff":"Ready","idempotency_key":"k1"}
      ]
    }"#;
    let v3 = validate_binding_trace_json(collapsed_trace).expect("parse");
    assert!(v3.iter().any(|v| v.code == "CollapsedHandoffState"));

    // 4. Clean positive control passes with zero violations.
    let clean_trace = r#"{
      "interface": "fos.lease@1",
      "events": [
        {"kind":"buffer_freeze","frozen":true,"publication_certified":false,"reported_outcome":"Pending"},
        {"kind":"revoke_receipt","lease_id":"lease-1","previous_fence":"9007199254740993","advanced_fence":"9007199254740994","server_handoff":"SyncPending","adapter_handoff":"SyncPending","idempotency_key":"k1"},
        {"kind":"cancel_activation","activation_id":"act-7","after_fence":true,"mount_funds_pending_sync":true},
        {"kind":"use_authority","activation_id":"act-7","binding_allowed":false},
        {"kind":"revoke_receipt","lease_id":"lease-1","previous_fence":"9007199254740993","advanced_fence":"9007199254740994","server_handoff":"SyncPending","adapter_handoff":"SyncPending","idempotency_key":"k1"}
      ]
    }"#;
    let v4 = validate_binding_trace_json(clean_trace).expect("parse");
    assert!(v4.is_empty(), "clean trace must pass: {v4:?}");
}

#[test]
fn pass1_fresh_eyes_regressions_in_json_check_codegen_validator_and_hosted() {
    // 1. RFC 8259 UTF-16 surrogate pair decoding + lone surrogate rejection.
    let emoji = parse_json(r#""\uD83D\uDE00""#).expect("valid surrogate pair must decode");
    assert_eq!(emoji.as_str(), Some("😀"));
    assert!(parse_json(r#""\uD83D""#).is_err());
    assert!(parse_json(r#""\uDE00""#).is_err());

    // 2. Wire verification checks Option<T> inner type and rejects undeclared dry_run!
    let iface = parse_and_validate(LEASE_NERVE).expect("parse lease");
    let bundle = generate_bundle(&iface, LEASE_NERVE);
    let dir = temp_dir("pass1-wire");
    write_bundle(&bundle, &dir).expect("write bundle");
    // `list` has `holder: Option<PrincipalRef>`, no `dry_run`.
    assert!(verify_wire_against_generated(&dir, "ipc", "list", r#"{"holder":null}"#).is_ok());
    assert!(verify_wire_against_generated(&dir, "ipc", "list", r#"{"holder":123}"#).is_err());
    assert!(verify_wire_against_generated(&dir, "mcp", "list", r#"{"dry_run":true}"#).is_err());
    // `revoke` declares `dry_run`, so boolean is allowed, string is rejected.
    assert!(
        verify_wire_against_generated(
            &dir,
            "cli",
            "revoke",
            r#"{"expected_token":"42","lease":"lease-1","reason":"ok","dry_run":true}"#
        )
        .is_ok()
    );
    assert!(
        verify_wire_against_generated(
            &dir,
            "cli",
            "revoke",
            r#"{"expected_token":"42","lease":"lease-1","reason":"ok","dry_run":"yes"}"#
        )
        .is_err()
    );

    // 3. Evolution checker catches AddedRequiredCapability, ReorderedRecordFields, and ChangedErrorClass.
    let reordered_src = LEASE_NERVE.replacen(
        "  previous: u64,\n  advanced: u64,",
        "  advanced: u64,\n  previous: u64,",
        1,
    );
    let reordered = parse_and_validate(&reordered_src).expect("reordered parses");
    assert!(
        check_evolution(&iface, &reordered)
            .iter()
            .any(|b| b.code == "ReorderedRecordFields")
    );
    let err_cls_src =
        LEASE_NERVE.replacen("error LeaseHeld: conflict", "error LeaseHeld: denied", 1);
    let err_cls = parse_and_validate(&err_cls_src).expect("err_cls parses");
    assert!(
        check_evolution(&iface, &err_cls)
            .iter()
            .any(|b| b.code == "ChangedErrorClass")
    );

    // 4. Independent validator: fail-closed omitted mount_funds_pending_sync, empty trace,
    //    Failed->Ready collapse, non-advancing fence, and nested error.message leak!
    let empty_v = validate_binding_trace_json(r#"{"events":[]}"#).expect("parse");
    assert!(empty_v.iter().any(|v| v.code == "EmptyBindingTrace"));

    let unfunded_v = validate_binding_trace_json(
        r#"{"events":[{"kind":"cancel_activation","activation_id":"a1","after_fence":true}]}"#,
    )
    .expect("parse");
    assert!(unfunded_v.iter().any(|v| v.code == "UnfundedPostFenceSync"));

    let failed_collapse = validate_binding_trace_json(
        r#"{"events":[{"kind":"revoke_receipt","lease_id":"l1","previous_fence":"10","advanced_fence":"10","server_handoff":"Failed","adapter_handoff":"Ready"}]}"#,
    )
    .expect("parse");
    assert!(
        failed_collapse
            .iter()
            .any(|v| v.code == "CollapsedHandoffState")
    );
    assert!(
        failed_collapse
            .iter()
            .any(|v| v.code == "FenceDidNotAdvance")
    );

    let nested_leak = validate_binding_trace_json(
        r#"{"events":[{"kind":"show","foreign_untrusted_text":"INJECT_PROMPT","error":{"message":"failed near INJECT_PROMPT"}}]}"#,
    )
    .expect("parse");
    assert!(
        nested_leak
            .iter()
            .any(|v| v.code == "HostileForeignTextLeak")
    );
}
