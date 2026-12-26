//! GOV.02 integrated end-to-end verification test (fos-r32).
//! Runs `scripts/test_gov02_e2e.py` against the compiled `registry-check` binary.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

/// What `--list-unsafe-sites` prints for this file of targets or sites, and its
/// exit code.
fn list_of_sites(flag: &str, name: &str, rows: &str) -> (Option<i32>, Vec<String>) {
    let file = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&file, rows).expect("write the rows");
    let output = Command::new(env!("CARGO_BIN_EXE_registry-check"))
        .arg("--root")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."))
        .arg(flag)
        .arg(&file)
        .arg("--list-unsafe-sites")
        .output()
        .expect("launch registry-check");
    let stdout = String::from_utf8(output.stdout).expect("text");
    let lines = stdout.lines().map(str::to_owned).collect();
    (output.status.code(), lines)
}

/// The list has every row of the ledger, and shows a site without an id.
fn check_the_list_of_sites() {
    let ledger = include_str!("../../../../registries/unsafe_ledger.toml");
    let rows = ledger.lines().filter(|line| *line == "[[sites]]").count();
    assert!(rows > 0);

    // Every target that has rows in the ledger.
    let targets = "fos-boot\tbin\tfos-boot\tcrates/frame/fos-boot/src/main.rs\n\
        fos-frame-aarch64\tlib\tfos_frame_aarch64\tcrates/frame/fos-frame-aarch64/src/lib.rs\n\
        fos-frame-sync\tlib\tfos_frame_sync\tcrates/frame/fos-frame-sync/src/lib.rs\n\
        fos-frame-x86_64\tlib\tfos_frame_x86_64\tcrates/frame/fos-frame-x86_64/src/lib.rs\n";
    let (code, lines) = list_of_sites("--scan-targets-tsv", "list-targets.tsv", targets);
    let summary = format!("sites={rows} faults=0");
    assert_eq!((code, lines.last()), (Some(0), Some(&summary)));
    assert_eq!(lines.len(), rows + 1);

    let site = "fos-frame-sync\tlib\tfos_frame_sync\tcrates/a.rs\t7\t-\tCell::get\n";
    let (code, lines) = list_of_sites("--unsafe-sites-tsv", "list-sites.tsv", site);
    let summary = format!("sites=1 faults={}", rows + 1);
    assert_eq!((code, lines.last()), (Some(1), Some(&summary)));
    assert_eq!(lines[0], "crates/a.rs:7 - Cell::get MissingSiteId");
}

#[test]
fn gov02_e2e_harness_passes_all_cases() {
    check_the_list_of_sites();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let bin = env!("CARGO_BIN_EXE_registry-check");
    let output = Command::new("python3")
        .args(["-IB", "scripts/test_gov02_e2e.py", "--bin", bin])
        .current_dir(&root)
        .output()
        .expect("launch GOV.02 E2E harness");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut count = 0;
    let mut summaries = 0;
    for line in stdout.lines() {
        if line.starts_with("row=gov02 ") {
            count += 1;
            println!("{line}");
        } else if line.starts_with("row=gov02-summary ") {
            summaries += 1;
            println!("{line}");
        }
    }
    assert!(
        output.status.success(),
        "GOV.02 E2E harness exited with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert_eq!(count, 58, "missing or extra GOV.02 cases");
    assert_eq!(summaries, 1);
    assert!(
        stdout.contains("\"failed\": []")
            && stdout.contains("\"unrun\": []")
            && stdout.contains("\"duplicates\": []")
            && stdout.contains("\"foreign\": []"),
        "GOV.02 E2E summary reported failed, unrun, duplicate, or foreign cases"
    );
}
