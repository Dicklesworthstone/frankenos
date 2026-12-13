//! GOV.06 G1 integrated end-to-end verification test (`fos-oiv1l`).
//! Compiles `registry-check` into an isolated scratch target directory and runs
//! `scripts/test_gov06_e2e.py` against both `registry-check` and `fos-kernel-crypto`.
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct ScratchGuard(PathBuf);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn gov06_e2e_harness_passes_all_cases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let crypto_bin = env!("CARGO_BIN_EXE_fos-kernel-crypto");

    let base = std::env::var_os("BIG_SCRATCH")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let scratch = base.join(format!("fos-gov06-rc-build-{}", std::process::id()));
    let _guard = ScratchGuard(scratch.clone());
    let rc_target = scratch.join("target");
    fs::create_dir_all(&rc_target).expect("create isolated registry-check target dir");

    let build = Command::new("cargo")
        .args([
            "build",
            "-j",
            "2",
            "--locked",
            "--offline",
            "--manifest-path",
        ])
        .arg(root.join("Cargo.toml"))
        .args(["-p", "registry-check", "--bin", "registry-check"])
        .env("CARGO_TARGET_DIR", &rc_target)
        .output()
        .expect("build registry-check for GOV.06 E2E");
    assert!(
        build.status.success(),
        "building registry-check failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let reg_bin = rc_target.join("debug").join("registry-check");
    assert!(
        reg_bin.is_file(),
        "compiled registry-check binary missing at {}",
        reg_bin.display()
    );

    let output = Command::new("python3")
        .args(["-IB", "scripts/test_gov06_e2e.py", "--registry-check-bin"])
        .arg(&reg_bin)
        .arg("--crypto-bin")
        .arg(crypto_bin)
        .current_dir(&root)
        .output()
        .expect("launch GOV.06 E2E harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut count = 0;
    let mut summaries = 0;
    for line in stdout.lines() {
        if line.starts_with("row=gov06 ") {
            count += 1;
            println!("{line}");
        } else if line.starts_with("row=gov06-summary ") {
            summaries += 1;
            println!("{line}");
        }
    }
    assert!(
        output.status.success(),
        "GOV.06 E2E harness exited with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert_eq!(count, 21, "missing or extra GOV.06 E2E cases");
    assert_eq!(summaries, 1);
    assert!(
        stdout.contains("\"failed\": []")
            && stdout.contains("\"unrun\": []")
            && stdout.contains("\"duplicates\": []")
            && stdout.contains("\"foreign\": []"),
        "GOV.06 E2E summary reported failed, unrun, duplicate, or foreign cases:\n{stdout}"
    );
}
