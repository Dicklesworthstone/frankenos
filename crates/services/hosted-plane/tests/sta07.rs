//! `STA.07 G2` (`fos-qbvtt`: `fos-vezt`, `fos-ckj7`, `fos-a2p2`) integration tests.
#![forbid(unsafe_code)]

use hosted_plane::config::{BatchKind, ConfigError, ConfigTransactor, ConfigValue, TrialOutcome};
use hosted_plane::witness::{HostedWitness, ProfileJail};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

fn temp_profile(label: &str) -> PathBuf {
    let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("fos-sta07-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn fos_vezt_race_authority_head_schema_owner_and_one_way_generated_views() {
    let root = temp_profile("vezt");
    let jail = ProfileJail::open(&root).unwrap();
    let mut witness = HostedWitness::open(&jail, "witness.jsonl").unwrap();
    let mut tx = ConfigTransactor::new(ConfigTransactor::default_system_schema());

    let head0 = tx.authority_head().to_string();
    let mut a = BTreeMap::new();
    a.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.10.0.53".into()),
    );
    let mut b = BTreeMap::new();
    b.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.20.0.53".into()),
    );

    // First commit wins; second with same predecessor fails with rebase info & views unchanged!
    let rev1 = tx
        .commit_batch(&mut witness, "op-a", "admin:net", &head0, a)
        .unwrap();
    let views1 = tx.generated_views().clone();
    assert!(views1.resolv_conf.contains("nameserver 10.10.0.53"));

    match tx.commit_batch(&mut witness, "op-b", "admin:net", &head0, b) {
        Err(ConfigError::AuthorityHeadMismatch {
            expected,
            current,
            intervening,
        }) => {
            assert_eq!(expected, head0);
            assert_eq!(current, rev1.new_head);
            assert_eq!(intervening.len(), 1);
            assert_eq!(intervening[0].revision, 1);
        }
        other => panic!("expected AuthorityHeadMismatch, got {other:?}"),
    }
    assert_eq!(tx.generated_views(), &views1);

    // Schema bounds & owner enforcement fail closed!
    let mut bad_range = BTreeMap::new();
    bad_range.insert("service.ffsd.max_dirty_mb".into(), ConfigValue::Uint(1));
    assert!(matches!(
        tx.commit_batch(
            &mut witness,
            "op-range",
            "admin:sys",
            &rev1.new_head,
            bad_range
        ),
        Err(ConfigError::SchemaViolation(_))
    ));
    let mut wrong_owner = BTreeMap::new();
    wrong_owner.insert("service.ffsd.max_dirty_mb".into(), ConfigValue::Uint(128));
    assert!(matches!(
        tx.commit_batch(
            &mut witness,
            "op-owner",
            "admin:net",
            &rev1.new_head,
            wrong_owner
        ),
        Err(ConfigError::OwnerPermissionDenied { .. })
    ));

    // Rollback appends a new revision restoring prior values WITHOUT rewriting history!
    tx.spend_authority(&mut witness, "op-spend", "admin:net", 4)
        .unwrap();
    let rb = tx
        .rollback_to_revision(&mut witness, "op-rb", "admin:sys", 0)
        .unwrap();
    assert_eq!(rb.kind, BatchKind::Rollback);
    assert_eq!(tx.revision(), 2);
    assert_eq!(tx.history().len(), 2);
    assert_eq!(
        tx.effective("net.dns.nameserver"),
        Some(&ConfigValue::Text("10.0.0.53".into()))
    );
    assert_eq!(
        tx.spent_authority_units(),
        4,
        "rollback MUST NOT rewind spent authority"
    );

    // Generated views NEVER flow back!
    assert!(matches!(
        tx.attempt_reverse_import_generated_view("/etc/hosts", "1.2.3.4 evil"),
        Err(ConfigError::GeneratedViewReadOnly(_))
    ));

    // Regression: generated-view keys MUST reject /etc/passwd, /etc/hosts, and /etc/resolv.conf
    // injection payloads (colons, slashes, whitespace, CR/control chars, non-IP nameservers)!
    let cur_head = tx.authority_head().to_string();
    let views_before = tx.generated_views().clone();
    for (op, actor, key, bad_val) in [
        (
            "op-inj-user-colon",
            "admin:sys",
            "zone.default_user",
            "evil:x:0:0:root:/root:/bin/sh",
        ),
        (
            "op-inj-user-slash",
            "admin:sys",
            "zone.default_user",
            "../root",
        ),
        (
            "op-inj-host-space",
            "admin:net",
            "zone.hostname",
            "good evil.example",
        ),
        (
            "op-inj-host-cr",
            "admin:net",
            "zone.hostname",
            "good\r1.2.3.4 evil",
        ),
        (
            "op-inj-dns-opts",
            "admin:net",
            "net.dns.nameserver",
            "1.1.1.1 search evil.local",
        ),
        (
            "op-inj-dns-nonip",
            "admin:net",
            "net.dns.nameserver",
            "not-an-ip",
        ),
    ] {
        let mut batch = BTreeMap::new();
        batch.insert(key.into(), ConfigValue::Text(bad_val.into()));
        assert!(
            matches!(
                tx.commit_batch(&mut witness, op, actor, &cur_head, batch),
                Err(ConfigError::SchemaViolation(_))
            ),
            "expected SchemaViolation for `{key}` = `{bad_val}`"
        );
    }
    assert_eq!(tx.generated_views(), &views_before);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fos_ckj7_config_trial_withheld_health_reverts_advancing_history_and_retaining_authority() {
    let root = temp_profile("ckj7");
    let jail = ProfileJail::open(&root).unwrap();
    let mut witness = HostedWitness::open(&jail, "witness.jsonl").unwrap();
    let mut tx = ConfigTransactor::new(ConfigTransactor::default_system_schema());

    // Freeze shared early config during an image trial!
    tx.set_image_trial_active(&mut witness, "op-img-on", "admin:sys", true)
        .unwrap();
    let h0 = tx.authority_head().to_string();
    let mut early = BTreeMap::new();
    early.insert("boot.early.serial_baud".into(), ConfigValue::Uint(230_400));
    assert!(matches!(
        tx.commit_batch(&mut witness, "op-early", "admin:sys", &h0, early),
        Err(ConfigError::SharedEarlyConfigFrozenDuringImageTrial(_))
    ));
    tx.set_image_trial_active(&mut witness, "op-img-off", "admin:sys", false)
        .unwrap();

    // Commit baseline DNS, spend authority, start trial, spend MORE authority, withhold health!
    let mut good = BTreeMap::new();
    good.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.1.0.53".into()),
    );
    let r1 = tx
        .commit_batch(&mut witness, "op-good", "admin:net", &h0, good)
        .unwrap();
    tx.spend_authority(&mut witness, "op-auth-a", "admin:net", 7)
        .unwrap();

    let mut risky = BTreeMap::new();
    risky.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.250.0.53".into()),
    );
    let trial = tx
        .start_config_trial(
            &mut witness,
            "t-1",
            "admin:net",
            &r1.new_head,
            risky,
            10_000,
            5_000,
        )
        .unwrap();
    assert_eq!(tx.revision(), 2);
    // Regression: concurrent commit_batch or rollback_to_revision during an active Pending
    // guarded trial MUST fail closed rather than being clobbered on revert!
    let mut concurrent = BTreeMap::new();
    concurrent.insert(
        "zone.hostname".into(),
        ConfigValue::Text("clobbered-host".into()),
    );
    assert!(matches!(
        tx.commit_batch(
            &mut witness,
            "op-concurrent",
            "admin:net",
            &trial.trial_head,
            concurrent
        ),
        Err(ConfigError::TrialAlreadyActive(_))
    ));
    assert!(matches!(
        tx.rollback_to_revision(&mut witness, "op-concurrent-rb", "admin:sys", 1),
        Err(ConfigError::TrialAlreadyActive(_))
    ));
    tx.spend_authority(&mut witness, "op-auth-b", "admin:net", 3)
        .unwrap();

    // Cut BEFORE health credit (withhold health) -> automatic guarded revert!
    let res = tx
        .evaluate_trial_cut(&mut witness, "op-t1-cut", "admin:net", 16_000, false)
        .unwrap();
    assert_eq!(res, TrialOutcome::Reverted);
    assert_eq!(tx.revision(), 3, "revert must advance history");
    assert_ne!(tx.authority_head(), trial.lkg_head);
    assert_eq!(
        tx.history().last().unwrap().kind,
        BatchKind::GuardedTrialRevert
    );
    assert_eq!(
        tx.effective("net.dns.nameserver"),
        Some(&ConfigValue::Text("10.1.0.53".into()))
    );
    assert_eq!(
        tx.spent_authority_units(),
        10,
        "spent authority MUST be retained across revert"
    );
    assert!(
        tx.generated_views()
            .resolv_conf
            .contains("nameserver 10.1.0.53")
    );

    // Cut AFTER health credit -> trial confirms cleanly!
    let h3 = tx.authority_head().to_string();
    let mut good2 = BTreeMap::new();
    good2.insert(
        "net.dns.nameserver".into(),
        ConfigValue::Text("10.7.0.53".into()),
    );
    tx.start_config_trial(&mut witness, "t-2", "admin:net", &h3, good2, 20_000, 5_000)
        .unwrap();
    let res2 = tx
        .evaluate_trial_cut(&mut witness, "op-t2-cut", "admin:net", 22_000, true)
        .unwrap();
    assert_eq!(res2, TrialOutcome::Confirmed);
    assert_eq!(
        tx.effective("net.dns.nameserver"),
        Some(&ConfigValue::Text("10.7.0.53".into()))
    );
    assert_eq!(tx.spent_authority_units(), 10);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fos_a2p2_python_e2e_harness_passes() {
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
    let repo_root = env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_sta07_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sta07_e2e.py");
    assert!(
        out.status.success(),
        "test_sta07_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Part A (`fos-ckj7`): verifies a real-clock expired trial is automatically reverted
/// by principal `hosted-plane` both (a) when reopening a profile after the window elapsed
/// and (b) from `workspace-serve`'s idle loop while zero requests arrive.
#[test]
fn fos_ckj7_expired_trial_reverts_on_reopen_and_in_idle_server_loop() {
    use hosted_plane::bus::HostedState;
    use hosted_plane::json::{JsonValue, parse_json};
    use hosted_plane::witness::HostedWitness;
    use hosted_plane::workflow::workspace_init;
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    struct Guard {
        dir: PathBuf,
        child: Option<std::process::Child>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    let wall_now_ms = || -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_millis() as u64
    };

    // (a) Reopen after real wall-clock window elapses -> `HostedState::open` reverts as `hosted-plane`.
    let reopen_dir = temp_profile("sta07-reopen");
    {
        let jail = ProfileJail::open(&reopen_dir).unwrap();
        let mut w = HostedWitness::open(&jail, "witness.log").unwrap();
        let mut tx = ConfigTransactor::new(ConfigTransactor::default_system_schema());
        let head = tx.authority_head().to_string();
        let mut changes = BTreeMap::new();
        changes.insert(
            "net.dns.nameserver".into(),
            ConfigValue::Text("10.44.44.44".into()),
        );
        tx.start_config_trial(
            &mut w,
            "reopen-t",
            "admin:net",
            &head,
            changes,
            wall_now_ms(),
            1_000,
        )
        .unwrap();
    }
    std::thread::sleep(Duration::from_millis(1_100));
    {
        let jail = ProfileJail::open(&reopen_dir).unwrap();
        let _st = HostedState::open(jail.clone()).unwrap();
        let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let last = records.last().expect("revert record");
        assert_eq!(last.principal, "hosted-plane");
        assert_eq!(
            last.payload.get("batch_kind").and_then(JsonValue::as_str),
            Some("guarded_trial_revert")
        );
        let cfg =
            ConfigTransactor::from_records(ConfigTransactor::default_system_schema(), &records)
                .unwrap();
        assert_eq!(
            cfg.effective("net.dns.nameserver"),
            Some(&ConfigValue::Text("10.0.0.53".into()))
        );
    }
    let _ = fs::remove_dir_all(&reopen_dir);

    // (b) `workspace-serve` idle loop reverts an expired trial without receiving any request.
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
    let base = temp_profile("sta07-idle");
    let mut guard = Guard {
        dir: base.clone(),
        child: None,
    };
    let profile = base.join("p");
    let ws = base.join("w");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("seed.txt"), b"ok\n").unwrap();
    workspace_init(&profile, &ws, 200, 40, 40).unwrap();

    // Record an active trial with a 1.5s window right before starting `workspace-serve`.
    let jail = ProfileJail::open(&profile).unwrap();
    {
        let mut w = HostedWitness::open(&jail, "witness.log").unwrap();
        let mut tx =
            ConfigTransactor::from_records(ConfigTransactor::default_system_schema(), w.records())
                .unwrap();
        let head = tx.authority_head().to_string();
        let mut changes = BTreeMap::new();
        changes.insert(
            "net.dns.nameserver".into(),
            ConfigValue::Text("10.33.33.33".into()),
        );
        tx.start_config_trial(
            &mut w,
            "idle-t",
            "admin:net",
            &head,
            changes,
            wall_now_ms(),
            1_500,
        )
        .unwrap();
    }

    let mut srv = Command::new(&bin)
        .args(["workspace-serve", "--timeout-secs", "30", "--profile"])
        .arg(&profile)
        .arg("--workspace")
        .arg(&ws)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn workspace-serve");
    let stdout = srv.stdout.take().expect("stdout");
    guard.child = Some(srv);
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready line");
    let ready = parse_json(line.trim()).expect("parse ready");
    assert_eq!(ready.get("ok"), Some(&JsonValue::Bool(true)), "{ready:?}");

    // Send ZERO requests; poll the Witness log on disk until the idle loop writes the revert.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_revert = false;
    while Instant::now() < deadline {
        if let Ok(records) = HostedWitness::verify_and_read_all(&jail, "witness.log")
            && records.iter().any(|r| {
                r.principal == "hosted-plane"
                    && r.payload.get("batch_kind").and_then(JsonValue::as_str)
                        == Some("guarded_trial_revert")
            })
        {
            let cfg =
                ConfigTransactor::from_records(ConfigTransactor::default_system_schema(), &records)
                    .unwrap();
            assert_eq!(
                cfg.effective("net.dns.nameserver"),
                Some(&ConfigValue::Text("10.0.0.53".into()))
            );
            saw_revert = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        saw_revert,
        "workspace-serve idle loop must append guarded_trial_revert as hosted-plane with zero requests"
    );
    drop(reader);
    drop(guard);
}
