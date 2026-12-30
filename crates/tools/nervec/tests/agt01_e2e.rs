//! AGT.01 G0 integrated end-to-end verification test (`fos-a6k`).
//! Invokes `scripts/test_agt01_e2e.py` against the freshly compiled `nervec` binary.
#![forbid(unsafe_code)]

use nervec::check::check_evolution;
use nervec::codegen::{generate_bundle, write_bundle};
use nervec::json::{JsonValue, parse_json};
use nervec::parser::parse_and_validate;
use nervec::secret_input::{MOST_BYTES, from_file, one_line};
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn verify_wave9_nervec_regressions(root: &Path, nervec_bin: &Path, scratch: &Path) {
    // 1. Secret input: exact 64 KiB + trailing EOL accepted; 64 KiB + 1 byte + EOL rejected.
    let mut max_lf = vec![b'x'; MOST_BYTES];
    max_lf.push(b'\n');
    assert_eq!(one_line(max_lf).expect("64 KiB + LF").len(), MOST_BYTES);
    let mut max_crlf = vec![b'y'; MOST_BYTES];
    max_crlf.extend_from_slice(b"\r\n");
    assert_eq!(one_line(max_crlf).expect("64 KiB + CRLF").len(), MOST_BYTES);
    let mut over_lf = vec![b'z'; MOST_BYTES + 1];
    over_lf.push(b'\n');
    let err = one_line(over_lf).expect_err("64 KiB + 1 + LF must fail");
    assert!(err.to_string().contains("64 KiB"), "{err}");
    let sec_file = scratch.join("w9_max_secret.txt");
    let mut file_bytes = vec![b'k'; MOST_BYTES];
    file_bytes.extend_from_slice(b"\r\n");
    std::fs::write(&sec_file, &file_bytes).expect("write max secret file");
    assert_eq!(
        from_file(sec_file.to_str().expect("utf8 path"))
            .expect("from_file 64 KiB + CRLF")
            .len(),
        MOST_BYTES
    );

    // 2. AST `TypeExpr::is_secret`: `Option<SecretText>` allowed; `Option<Option<SecretText>>` rejected.
    let ok_sec = r#"interface fos.w9sec@1;
service S {
  method auth(tok: Option<SecretText>) -> bool { effect R0; tier core; }
}
"#;
    assert!(parse_and_validate(ok_sec).is_ok());
    let nested_sec = r#"interface fos.w9sec@1;
service S {
  method auth(tok: Option<Option<SecretText>>) -> bool { effect R0; tier core; }
}
"#;
    let diags = parse_and_validate(nested_sec).expect_err("nested Option<Option<SecretText>>");
    assert!(
        diags.iter().any(|d| d.code == "MisplacedSecret"),
        "expected MisplacedSecret, got {diags:?}"
    );

    // 3. Evolution checker catches changed defaults and Optional default add/remove.
    let base_def = parse_and_validate(
        r#"interface fos.w9ev@1;
service S {
  method q(limit: u32 = 10, tag: Option<Text> = "a", opt: Option<Text>) -> bool { effect R0; tier core; }
}
"#,
    )
    .expect("base_def");
    assert!(check_evolution(&base_def, &base_def).is_empty());
    let changed_def = parse_and_validate(
        r#"interface fos.w9ev@1;
service S {
  method q(limit: u32 = 20, tag: Option<Text> = "a", opt: Option<Text>) -> bool { effect R0; tier core; }
}
"#,
    )
    .expect("changed_def");
    assert!(
        check_evolution(&base_def, &changed_def)
            .iter()
            .any(|b| b.code == "ChangedParamDefault")
    );
    let dropped_opt_def = parse_and_validate(
        r#"interface fos.w9ev@1;
service S {
  method q(limit: u32 = 10, tag: Option<Text>, opt: Option<Text>) -> bool { effect R0; tier core; }
}
"#,
    )
    .expect("dropped_opt_def");
    assert!(
        check_evolution(&base_def, &dropped_opt_def)
            .iter()
            .any(|b| b.code == "RemovedParamDefault")
    );
    let added_opt_def = parse_and_validate(
        r#"interface fos.w9ev@1;
service S {
  method q(limit: u32 = 10, tag: Option<Text> = "a", opt: Option<Text> = "z") -> bool { effect R0; tier core; }
}
"#,
    )
    .expect("added_opt_def");
    assert!(
        check_evolution(&base_def, &added_opt_def)
            .iter()
            .any(|b| b.code == "ChangedParamDefault")
    );

    // 4. JSON nesting limit: depth 64 empty container accepted, depth 65 rejected.
    let ok_arr = format!("{}{}", "[".repeat(64), "]".repeat(64));
    assert!(parse_json(&ok_arr).is_ok());
    let bad_arr = format!("{}{}", "[".repeat(65), "]".repeat(65));
    assert_eq!(parse_json(&bad_arr).unwrap_err().code, "NestingLimit");
    let bad_obj = format!("{}{{}}{}", r#"{"a":"#.repeat(64), "}".repeat(64));
    assert_eq!(parse_json(&bad_obj).unwrap_err().code, "NestingLimit");

    // 5. `hosted-sample --serve`: never echoes inline secret or unknown option; `--epoch 0` exits 2.
    for argv in [
        &[
            "hosted-sample",
            "--serve",
            "--session-secret=CANARY_W9_SECRET",
        ][..],
        &["hosted-sample", "--serve", "--unknown=CANARY_W9_SECRET"][..],
        &["hosted-sample", "--serve", "--epoch", "0"][..],
    ] {
        let out = Command::new(nervec_bin)
            .args(argv)
            .stdin(Stdio::null())
            .output()
            .expect("spawn hosted-sample --serve negative");
        assert_eq!(out.status.code(), Some(2), "argv={argv:?}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains("CANARY_W9_SECRET"),
            "secret leaked in {argv:?}: {combined}"
        );
    }

    // 6. `nervec fos`: dynamic value-taking flag does not strip `--narrow-clearance` from its value
    //    (preventing silent repair of a malformed R1 write into a live mutation).
    let probe_nerve = scratch.join("w9_probe.nerve");
    std::fs::write(
        &probe_nerve,
        r#"interface fos.w9probe@1;
record Ack { ok: bool, }
service Probe {
  method edit_note(content: Text) -> Ack {
    effect R1;
    tier core;
  }
  method write_note(content: Text) -> Ack {
    effect R2;
    tier core;
  }
}
"#,
    )
    .expect("write probe nerve");
    let probe_path = probe_nerve.to_str().expect("utf8 probe path");
    let narrow_caps = Command::new(nervec_bin)
        .args([
            "fos",
            "--nerve",
            probe_path,
            "--narrow-clearance",
            "capabilities",
            "--format",
            "json",
        ])
        .output()
        .expect("fos narrow capabilities");
    assert_eq!(narrow_caps.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&narrow_caps.stdout).contains("probe write-note"));

    // Positive: valid `--content` value passes CLI validation and fails closed on missing socket (15).
    let valid_r1 = Command::new(nervec_bin)
        .args([
            "fos",
            "--nerve",
            probe_path,
            "probe",
            "edit-note",
            "--content",
            "valid-value",
            "--format",
            "json",
        ])
        .output()
        .expect("fos valid R1 edit-note");
    assert_eq!(
        valid_r1.status.code(),
        Some(15),
        "expected missing-socket exit 15 for valid R1 call, got {:?}",
        String::from_utf8_lossy(&valid_r1.stdout)
    );

    // Planted negative: `--narrow-clearance` placed as the value of `--content` MUST stay attached
    // so `fos_cli` rejects `--content --narrow-clearance` (exit 2 INVALID_OPTION) instead of
    // stripping `--narrow-clearance` and silently repairing the call into `--content repaired-value`!
    let val_not_stripped = Command::new(nervec_bin)
        .args([
            "fos",
            "--nerve",
            probe_path,
            "probe",
            "edit-note",
            "--content",
            "--narrow-clearance",
            "repaired-value",
            "--format",
            "json",
        ])
        .output()
        .expect("fos value carrying --narrow-clearance");
    assert_eq!(
        val_not_stripped.status.code(),
        Some(2),
        "expected INVALID_OPTION exit 2 (no silent wrapper-flag stripping), got {:?}",
        String::from_utf8_lossy(&val_not_stripped.stdout)
    );
    assert!(
        String::from_utf8_lossy(&val_not_stripped.stdout).contains("INVALID_OPTION"),
        "expected INVALID_OPTION envelope, got {}",
        String::from_utf8_lossy(&val_not_stripped.stdout)
    );

    // 7. Trailing extra argument on single-path subcommand fails closed with exit 2.
    let extra = Command::new(nervec_bin)
        .args(["parse", "nerve/lease.nerve", "unexpected_extra"])
        .current_dir(root)
        .output()
        .expect("nervec parse extra arg");
    assert_eq!(extra.status.code(), Some(2));

    // 8. `mcp-call`: malformed params emits JSON-RPC -32602; forged `dry_run:true` on non-dry-run
    //    mutating tool (`fos_lease_compact`) still yields exit 11 (`REPLY_LOST_UNKNOWN`).
    let lease_src =
        std::fs::read_to_string(root.join("nerve/lease.nerve")).expect("read lease.nerve");
    let lease_iface = parse_and_validate(&lease_src).expect("parse lease.nerve");
    let bundle = generate_bundle(&lease_iface, &lease_src);
    let bundle_dir = scratch.join("w9_mcp_bundle");
    write_bundle(&bundle, &bundle_dir).expect("write w9 bundle");
    let drop_sock = PathBuf::from(format!("/tmp/nervec-w9-drop-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&drop_sock).ok();
    struct RmFile(PathBuf);
    impl Drop for RmFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0).ok();
        }
    }
    let _rm_sock = RmFile(drop_sock.clone());
    let listener = UnixListener::bind(&drop_sock).expect("bind w9 drop sock");
    let drop_server = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            drop(stream);
        }
    });

    let mut bad_mcp = Command::new(nervec_bin)
        .args([
            "mcp-call",
            "--bundle",
            bundle_dir.to_str().expect("bundle utf8"),
            "--socket",
            drop_sock.to_str().expect("sock utf8"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bad mcp-call");
    bad_mcp
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":"not-an-object"}"#)
        .expect("write bad rpc");
    drop(bad_mcp.stdin.take());
    let bad_out = bad_mcp.wait_with_output().expect("wait bad mcp");
    assert_eq!(bad_out.status.code(), Some(2));
    let bad_json =
        parse_json(String::from_utf8_lossy(&bad_out.stdout).trim()).expect("parse -32602 reply");
    assert_eq!(
        bad_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(-32602)
    );

    let mut compact_mcp = Command::new(nervec_bin)
        .args([
            "mcp-call",
            "--bundle",
            bundle_dir.to_str().expect("bundle utf8"),
            "--socket",
            drop_sock.to_str().expect("sock utf8"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn compact mcp-call");
    compact_mcp
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(
            br#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"fos_lease_compact","arguments":{"dry_run":true},"context":{"principal":"warden/HumanReviewer","grants":["warden(compact)"]}}}"#,
        )
        .expect("write compact rpc");
    drop(compact_mcp.stdin.take());
    let compact_out = compact_mcp.wait_with_output().expect("wait compact mcp");
    drop_server.join().expect("join drop server");
    assert_eq!(
        compact_out.status.code(),
        Some(11),
        "non-dry-run mutating tool with forged dry_run:true must exit 11, stdout={}",
        String::from_utf8_lossy(&compact_out.stdout)
    );
    let compact_json = parse_json(String::from_utf8_lossy(&compact_out.stdout).trim())
        .expect("parse compact reply");
    assert_eq!(
        compact_json
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .and_then(|s| s.get("error"))
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("REPLY_LOST_UNKNOWN")
    );

    // 9. `wait-child`: deadline still fires when a grandchild inherits stdout after child exit.
    let t0 = Instant::now();
    let wc = Command::new(nervec_bin)
        .args([
            "wait-child",
            "--timeout-ms",
            "400",
            "--format",
            "json",
            "--",
            "python3",
            "-c",
            "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(3)'], close_fds=False); sys.exit(0)",
        ])
        .output()
        .expect("spawn wait-child inherited stdout");
    assert_eq!(wc.status.code(), Some(8));
    assert!(
        t0.elapsed() < Duration::from_millis(2500),
        "wait-child blocked past deadline on inherited stdout: {:?}",
        t0.elapsed()
    );
    let wc_json =
        parse_json(String::from_utf8_lossy(&wc.stdout).trim()).expect("parse wait-child json");
    assert_eq!(
        wc_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("WAIT_INTERRUPTED_DEADLINE")
    );

    // 10. Non-UTF-8 OS argument fails closed with exit 2 instead of panicking (101).
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let out = Command::new(nervec_bin)
            .arg(OsStr::from_bytes(&[0xff, 0xfe]))
            .output()
            .expect("spawn nervec non-utf8 arg");
        assert_eq!(out.status.code(), Some(2));
    }
}

#[test]
fn agt01_e2e_harness_passes_all_23_cases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let nervec_bin = env!("CARGO_BIN_EXE_nervec");

    // A worker can put both scratch roots under the same checkout, beyond the length of
    // a Unix socket address. Exercise both real listeners in that setting on every host.
    let scratch = std::env::var_os("BIG_SCRATCH")
        .filter(|base| !base.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join(format!(
            "{}{}",
            "agt01-long-path-".repeat(7),
            std::process::id()
        ));
    std::fs::create_dir_all(&scratch).expect("create long AGT.01 scratch path");
    let output = Command::new("python3")
        .args(["-IB", "scripts/test_agt01_e2e.py", "--emit-rows", "--bin"])
        .arg(nervec_bin)
        .env("BIG_SCRATCH", &scratch)
        .env("TMPDIR", &scratch)
        .current_dir(&root)
        .output()
        .expect("launch AGT.01 E2E harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut row_count = 0usize;
    let mut summary_count = 0usize;
    for line in stdout.lines() {
        if line.starts_with("row=agt01 ") {
            row_count += 1;
            println!("{line}");
        } else if line.starts_with("row=agt01-summary ") {
            summary_count += 1;
            println!("{line}");
        }
    }
    assert!(
        output.status.success(),
        "AGT.01 E2E harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert_eq!(row_count, 23, "missing or extra AGT.01 evidence rows");
    assert_eq!(summary_count, 1, "missing AGT.01 terminal summary row");
    assert!(
        stdout.contains("\"cases_total\": 23")
            && stdout.contains("\"cases_passed\": 23")
            && stdout.contains("\"cases_failed\": 0")
            && stdout.contains("\"cases_unrun\": 0")
            && stdout.contains("\"source_sha256_unchanged\": true"),
        "AGT.01 E2E summary did not report 23/23 clean passes:\n{stdout}"
    );
    verify_wave9_nervec_regressions(&root, Path::new(nervec_bin), &scratch);
    std::fs::remove_dir_all(scratch).expect("remove the folder of this run");
}
