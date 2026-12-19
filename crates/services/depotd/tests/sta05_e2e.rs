//! `STA.05 G1` (`fos-n9d38` / `fos-zot`) integrated E2E driver test invoking
//! `scripts/test_sta05_e2e.py` against the compiled `depotd` binary.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;

#[test]
fn sta05_g1_integrated_e2e_simulated_and_hosted() {
    run(&[]);
}

#[test]
fn sta05_g2_integrated_e2e_simulated_and_hosted() {
    run(&["--g2"]);
}

fn run(options: &[&str]) {
    let repo_root = std::env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            manifest_dir
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("depotd lives at crates/services/depotd")
                .to_path_buf()
        });
    let script = repo_root.join("scripts").join("test_sta05_e2e.py");
    let bin = std::env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_depotd").to_string());

    let out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .arg("--bin")
        .arg(&bin)
        .args(options)
        .current_dir(&repo_root)
        .output()
        .expect("run scripts/test_sta05_e2e.py");

    println!("{}", String::from_utf8_lossy(&out.stdout));
    assert!(
        out.status.success(),
        "scripts/test_sta05_e2e.py failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}
