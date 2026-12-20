//! `STA.09 G3` integration tests (`fos-nw1th`: `fos-f2qz`, `fos-pe87`, `fos-07es`).
#![forbid(unsafe_code)]

use hosted_plane::graph::run_sta09_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_f2qz_fos_pe87_scoped_graph_reference_parity_and_hidden_non_interference() {
    let dir = env::temp_dir().join(format!("fos-sta09-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_sta09_integrated(&dir, "unit-sta09", 1).expect("sta09 integrated");
    assert_eq!(report.get("fos_f2qz").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_pe87").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        report.get("all_passed").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Regression: moving a node to a hidden scope MUST evict it from the old scope index
    // so `query_reachable` stays identical to `reference_authorized_traversal`!
    let mut g = hosted_plane::graph::SystemGraph::new();
    g.add_node("a", "vis", "root");
    g.add_node("b", "vis", "child");
    g.add_edge("a", "b", hosted_plane::graph::EdgeKind::Delegates, "vis");
    g.add_node("b", "hidden", "reclassified-secret");
    let vis: std::collections::BTreeSet<String> = ["vis".to_string()].into_iter().collect();
    let view = g.query_reachable(&vis, "a");
    let (ref_nodes, ref_edges) = g.reference_authorized_traversal(&vis, "a");
    assert_eq!(view.reachable_nodes, ref_nodes);
    assert_eq!(view.reachable_edges, ref_edges);
    assert!(!view.reachable_nodes.contains(&"b".to_string()));
    // Regression: hidden-scope mutations must NOT advance visible caller's `cut_generation`!
    let cut_before_hidden = view.cut_generation;
    g.add_node("h_extra", "hidden", "secret");
    g.add_edge("b", "h_extra", hosted_plane::graph::EdgeKind::OwnsRegion, "hidden");
    assert!(g.remove_edge("b", "h_extra", hosted_plane::graph::EdgeKind::OwnsRegion, "hidden"));
    let view_after_hidden = g.query_reachable(&vis, "a");
    assert_eq!(
        view_after_hidden.cut_generation, cut_before_hidden,
        "hidden-scope writes must not leak via TraversalView::cut_generation"
    );
    g.add_node("c_vis", "vis", "visible");
    let view_after_vis = g.query_reachable(&vis, "a");
    assert!(
        view_after_vis.cut_generation > cut_before_hidden,
        "visible-scope writes must advance visible cut_generation"
    );

    // Regression: snapshot save/rebuild MUST escape `\n`, `\t`, and `%` losslessly
    // (including multi-byte UTF-8) so untrusted labels cannot inject forged graph
    // nodes/edges or corrupt UTF-8 across restart!
    let mut g_inj = hosted_plane::graph::SystemGraph::new();
    g_inj.add_node(
        "root",
        "vis",
        "ok-café\nN\tforged\tvis\tinjected\nE\troot\tforged\tdelegates\tvis",
    );
    g_inj.add_node("leaf\t1%25-日本語🔐", "vis", "plain\rlabel-é");
    g_inj.add_edge(
        "root",
        "leaf\t1%25-日本語🔐",
        hosted_plane::graph::EdgeKind::Delegates,
        "vis",
    );
    let inj_snap = dir.join("inj.snap");
    g_inj
        .save_snapshot(&inj_snap)
        .expect("save escaped snapshot");
    let rebuilt_inj =
        hosted_plane::graph::SystemGraph::rebuild_from_snapshot(&inj_snap).expect("rebuild");
    let view_before = g_inj.query_reachable(&vis, "root");
    let view_after = rebuilt_inj.query_reachable(&vis, "root");
    assert_eq!(view_before.digest, view_after.digest);
    assert!(!view_after.reachable_nodes.contains(&"forged".to_string()));
    assert!(
        view_after
            .reachable_nodes
            .contains(&"leaf\t1%25-日本語🔐".to_string())
    );
    // Regression: truncated graph snapshot missing trailing newline MUST fail closed!
    let trunc_snap = dir.join("trunc.snap");
    fs::write(&trunc_snap, "N\troot\tvis\tok").expect("write truncated snap");
    assert!(matches!(
        hosted_plane::graph::SystemGraph::rebuild_from_snapshot(&trunc_snap),
        Err(hosted_plane::witness::PlaneError::InvalidInput(ref m)) if m.contains("unterminated trailing")
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_07es_python_e2e_harness_passes() {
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
        .arg(repo_root.join("scripts/test_sta09_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sta09_e2e.py");
    assert!(
        out.status.success(),
        "test_sta09_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
