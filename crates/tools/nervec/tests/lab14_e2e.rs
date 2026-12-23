//! LAB.14: the binding that `nervec` generates and serves, judged by a checker that shares no code with it (`fos-3flik`).
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

#[test]
fn fos_3flik_an_independent_judge_accepts_the_real_binding_and_no_planted_one() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let output = Command::new("python3")
        .args(["-IB", "scripts/test_lab14_e2e.py", "--real"])
        .arg(env!("CARGO_BIN_EXE_nervec"))
        .current_dir(&root)
        .output()
        .expect("start scripts/test_lab14_e2e.py");
    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("{stdout}");
    // Exit 2 says that a part did not run. That is no pass either.
    assert!(
        output.status.success() && stdout.contains("\"missed\": []"),
        "exit {:?}\n{stdout}\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
}
