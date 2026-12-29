//! `STO.07 G2` integration tests (`fos-h6yqt`: `fos-926s`, `fos-du26`, `fos-jzeq`).
#![forbid(unsafe_code)]

use ffsd::change_notify::run_sto07_integrated;
use std::env;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_926s_fos_du26_publication_rename_overflow_rescan_and_pl_build() {
    let out = run_sto07_integrated().expect("run_sto07_integrated");
    assert!(out.contains("\"fos_926s\":true"), "fos-926s failed: {out}");
    assert!(out.contains("\"fos_du26\":true"), "fos-du26 failed: {out}");
    assert!(out.contains("\"fos_jzeq\":true"), "fos-jzeq failed: {out}");
    assert!(out.contains("\"pl_build_overflows\":0"), "overflow during PL-build: {out}");
    assert!(out.contains("\"all_passed\":true"), "unexpected: {out}");

    // Regression: overflow dropped_count must include cleared queued events, and
    // ServerChanged on an unknown path (inode 0) must not create a phantom mirror entry.
    let mut hub = ffsd::change_notify::NamespaceChangeHub::new(7, 16);
    let w = hub.add_watch("/a", true, 2);
    for i in 0..4usize {
        let tx = hub.prepare(ffsd::change_notify::PendingOp::Create {
            path: format!("/a/f{i}"),
            mode: 0o644,
            data: b"x".to_vec(),
        });
        hub.commit(tx).expect("commit");
    }
    assert!(matches!(
        hub.poll_watch(w).expect("poll"),
        ffsd::change_notify::DeliveryResult::RescanRequired {
            from_seq: 1,
            current_head_seq: 4,
            dropped_count: 4,
        }
    ));
    let phantom_ev = hub.emit_server_changed("/ghost", "scrub").expect("emit");
    let mut mirror = std::collections::BTreeMap::new();
    ffsd::change_notify::apply_event_to_mirror(&mut mirror, &phantom_ev);
    assert!(!mirror.contains_key("/ghost"));

    // Fresh-eyes regression: non-recursive watch on "/" must match only top-level children,
    // NOT arbitrarily nested paths like "/nested/deep/file".
    let mut root_hub = ffsd::change_notify::NamespaceChangeHub::new(8, 16);
    let w_root_shallow = root_hub.add_watch("/", false, 16);
    let tx_top = root_hub.prepare(ffsd::change_notify::PendingOp::Create {
        path: "/top.txt".into(),
        mode: 0o644,
        data: b"top".to_vec(),
    });
    root_hub.commit(tx_top).expect("commit top");
    let tx_deep = root_hub.prepare(ffsd::change_notify::PendingOp::Create {
        path: "/sub/deep.txt".into(),
        mode: 0o644,
        data: b"deep".to_vec(),
    });
    root_hub.commit(tx_deep).expect("commit deep");
    match root_hub.poll_watch(w_root_shallow).expect("poll root shallow") {
        ffsd::change_notify::DeliveryResult::Events(evs) => {
            assert_eq!(evs.len(), 1, "non-recursive '/' watch matched nested child: {evs:?}");
        }
        other => panic!("unexpected delivery result: {other:?}"),
    }
    // Batch N7 regression: a future/discontinuous journal cursor (`after_seq > head_seq`)
    // MUST signal `RescanRequired` rather than silently reporting caught-up empty events!
    assert!(matches!(
        root_hub.tail_journal(root_hub.head_seq() + 10),
        ffsd::change_notify::DeliveryResult::RescanRequired {
            from_seq: 1,
            current_head_seq,
            dropped_count,
        } if current_head_seq == root_hub.head_seq() && dropped_count == root_hub.head_seq()
    ));

    // Regression: invalid paths and no-op self-renames fail closed without advancing head_seq,
    // while normalized watch prefixes ("///", "/work/") still deliver matching events cleanly.
    let seq_before = root_hub.head_seq();
    for bad in ["", "relative/file.txt", "/a/../b", "/a//b", "/a\0b", "/a/"] {
        let tx_bad = root_hub.prepare(ffsd::change_notify::PendingOp::Create {
            path: bad.into(),
            mode: 0o644,
            data: b"bad".to_vec(),
        });
        assert!(root_hub.commit(tx_bad).is_err(), "bad path `{bad:?}` must fail");
        assert!(root_hub.emit_server_changed(bad, "test").is_err());
    }
    let tx_self = root_hub.prepare(ffsd::change_notify::PendingOp::Rename {
        old_path: "/top.txt".into(),
        new_path: "/top.txt".into(),
    });
    assert!(root_hub.commit(tx_self).is_err());
    assert_eq!(root_hub.head_seq(), seq_before);

    let w_norm_root = root_hub.add_watch("///", false, 8);
    let w_norm_dir = root_hub.add_watch("/work/", false, 8);
    let tx_n1 = root_hub.prepare(ffsd::change_notify::PendingOp::Create {
        path: "/root_child.txt".into(),
        mode: 0o644,
        data: b"r".to_vec(),
    });
    root_hub.commit(tx_n1).expect("commit root child");
    let tx_n2 = root_hub.prepare(ffsd::change_notify::PendingOp::Create {
        path: "/work/item.txt".into(),
        mode: 0o644,
        data: b"w".to_vec(),
    });
    root_hub.commit(tx_n2).expect("commit work item");
    assert!(matches!(
        root_hub.poll_watch(w_norm_root).expect("poll ///"),
        ffsd::change_notify::DeliveryResult::Events(ref evs) if evs.len() == 1
    ));
    assert!(matches!(
        root_hub.poll_watch(w_norm_dir).expect("poll /work/"),
        ffsd::change_notify::DeliveryResult::Events(ref evs) if evs.len() == 1
    ));
}

#[test]
fn fos_jzeq_python_e2e_harness_passes() {
    let bin = env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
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
        .arg(repo_root.join("scripts/test_sto07_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sto07_e2e.py");
    assert!(
        out.status.success(),
        "test_sto07_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
