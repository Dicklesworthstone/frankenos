//! GOV.02 integrated end-to-end verification test (fos-r32).
//! Runs `scripts/test_gov02_e2e.py` against the compiled `registry-check` binary.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use registry_check::boot_inventory::{
    BootItemFindingKind, BootItemInventory, check_fos_boot_items,
};
use registry_check::placement::SourceFileUnit;
use registry_check::registries::{RegistryGroup, RegistryReason};
use registry_check::scripts_gate::{
    check_script_dispositions, parse_iso_date_days, scan_python_script_refs, scan_shell_script_refs,
};
use registry_check::toml::{self, ParseErrorKind};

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

/// Folded regression controls for TOML root/table/array shadowing & hierarchy conflicts.
fn check_toml_hierarchy_and_shadowing_controls() {
    let valid = toml::parse(
        "schema = 1\n[paths.status]\nx86_64 = \"ok\"\n[policy]\nstrict = true\n[[scripts]]\npath = \"scripts/test_a.py\"\n",
    )
    .expect("valid disjoint TOML must parse");
    assert_eq!(valid.root.get_int("schema"), Some(1));
    assert_eq!(valid.tables["paths.status"].get_str("x86_64"), Some("ok"));
    assert_eq!(valid.arrays["scripts"].len(), 1);

    for (label, doc, expected) in [
        (
            "root-key-vs-table",
            "meta = \"x\"\n[meta]\na = \"y\"\n",
            ParseErrorKind::DuplicateKey,
        ),
        (
            "root-key-vs-dotted-table",
            "meta = \"x\"\n[meta.sub]\na = \"y\"\n",
            ParseErrorKind::DuplicateKey,
        ),
        (
            "root-key-vs-array",
            "scripts = \"x\"\n[[scripts]]\na = \"y\"\n",
            ParseErrorKind::DuplicateKey,
        ),
        (
            "table-scalar-vs-subtable",
            "[a]\nb = \"scalar\"\n[a.b]\nc = \"y\"\n",
            ParseErrorKind::DuplicateKey,
        ),
        (
            "subtable-vs-parent-scalar",
            "[a.b]\nc = \"y\"\n[a]\nb = \"scalar\"\n",
            ParseErrorKind::DuplicateKey,
        ),
        (
            "array-vs-dotted-subtable",
            "[[a]]\nx = \"1\"\n[a.b]\ny = \"2\"\n",
            ParseErrorKind::TableArrayConflict,
        ),
        (
            "array-vs-nested-array",
            "[[a]]\nx = \"1\"\n[[a.b]]\ny = \"2\"\n",
            ParseErrorKind::TableArrayConflict,
        ),
        (
            "dotted-table-vs-parent-array",
            "[a.b]\nx = \"1\"\n[[a]]\ny = \"2\"\n",
            ParseErrorKind::TableArrayConflict,
        ),
    ] {
        let err = toml::parse(doc).expect_err(label);
        assert_eq!(err.kind, expected, "TOML control failed: {label}");
    }
}

/// Folded regression controls for `scripts_gate` docstring/shell/import/disposition bypasses.
fn check_scripts_gate_bypass_controls() {
    assert!(parse_iso_date_days("2026-12-22").is_some());
    for bad_date in ["+026-01-01", "-001-01-01", "2026-+1-+5", "2026-02-29"] {
        assert_eq!(
            parse_iso_date_days(bad_date),
            None,
            "malformed ISO date must fail: {bad_date}"
        );
    }

    let known: BTreeSet<String> = [
        "scripts/test_sh_live.py",
        "scripts/test_sh_commented.py",
        "scripts/test_orphan.py",
        "scripts/check_mod_a.py",
        "scripts/check_mod_b.py",
        "scripts/check_mod_c.py",
        "scripts/check_mod_d.py",
        "scripts/check_mod_e.py",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    // Shell parameter expansion `$#` / `${VAR#prefix}` must not truncate line as comment,
    // while true word-start `#` comments must stay ignored.
    let sh_refs = scan_shell_script_refs(
        "if [ $# -gt 0 ]; then X=${FOO#bar} python3 scripts/test_sh_live.py; fi\n\
         echo ok # python3 scripts/test_sh_commented.py\n",
        &known,
    );
    assert!(sh_refs.contains("scripts/test_sh_live.py"));
    assert!(!sh_refs.contains("scripts/test_sh_commented.py"));

    // Python docstring with trailing `;` or standalone string after `;` must NEVER forge reachability,
    // while `from scripts.X import ...`, `from scripts import X`, `from . import (X)`, and `;`-chained
    // imports must be discovered cleanly.
    let (py_exec, py_imports) = scan_python_script_refs(
        "\"\"\"scripts/test_orphan.py\"\"\";\n\
         pass; \"scripts/test_orphan.py\"\n\
         from scripts.check_mod_a import helper\n\
         from scripts import check_mod_b as b\n\
         from . import (\n\
             check_mod_c,\n\
         )\n\
         import check_mod_d; import scripts.check_mod_e\n",
        &known,
    );
    assert!(!py_exec.contains("scripts/test_orphan.py"));
    for expected in [
        "scripts/check_mod_a.py",
        "scripts/check_mod_b.py",
        "scripts/check_mod_c.py",
        "scripts/check_mod_d.py",
        "scripts/check_mod_e.py",
    ] {
        assert!(
            py_imports.contains(expected),
            "missing python import ref {expected}: {py_imports:?}"
        );
    }

    // Valid scheduled row with non-empty `runs` passes.
    let valid_sched_toml = r#"
schema = 1
[[scripts]]
path = "scripts/test_sched.py"
disposition = "scheduled"
owner = "GOV.05"
cadence_days = 7
last_pass_commit = "0000000000000000000000000000000000000001"
last_pass_date = "2026-12-20"
reason = "Weekly control."
runs = ["--unit"]
"#;
    let mut one_script = BTreeMap::new();
    one_script.insert("scripts/test_sched.py".to_owned(), "pass\n".to_owned());
    let ok_rep = check_script_dispositions(
        valid_sched_toml,
        &one_script,
        &BTreeMap::new(),
        "2026-12-22",
    )
    .expect("valid scheduled row with runs passes");
    assert_eq!(ok_rep.scheduled, 1);
    assert!(ok_rep.overdue_scheduled.is_empty());

    // Docstring + `;` cannot satisfy `gated` reachability.
    let mut orphan_only = BTreeMap::new();
    orphan_only.insert(
        "scripts/landing_gate.py".to_owned(),
        "\"\"\"scripts/test_orphan.py\"\"\";\npass; \"scripts/test_orphan.py\"\n".to_owned(),
    );
    orphan_only.insert("scripts/test_orphan.py".to_owned(), "pass\n".to_owned());
    let gated_orphan = r#"
schema = 1
[[scripts]]
path = "scripts/test_orphan.py"
disposition = "gated"
owner = "GOV.05"
entry = "exec:scripts/landing_gate.py"
"#;
    let err = check_script_dispositions(gated_orphan, &orphan_only, &BTreeMap::new(), "2026-12-22")
        .expect_err("docstring+semicolon must not forge gated reachability");
    assert_eq!(err.group, RegistryGroup::ScriptDispositions);
    assert_eq!(err.reason, RegistryReason::UnreachableGatedScript);

    // Overflowing cadence_days (`u64::MAX`), unknown typo field, and empty `runs = []` must fail closed.
    for (label, bad_toml) in [
        (
            "cadence-overflow",
            valid_sched_toml.replace("cadence_days = 7", "cadence_days = 18446744073709551615"),
        ),
        (
            "unknown-row-key",
            format!("{valid_sched_toml}extra_field = \"smuggled\"\n"),
        ),
        (
            "empty-runs",
            valid_sched_toml.replace("runs = [\"--unit\"]", "runs = []"),
        ),
    ] {
        let err = check_script_dispositions(&bad_toml, &one_script, &BTreeMap::new(), "2026-12-22")
            .expect_err(label);
        assert_eq!(
            err.reason,
            RegistryReason::InvalidScriptDisposition,
            "control failed: {label}"
        );
    }

    // Chained `superseded` -> `superseded` must fail closed even when the target string appears in landing_gate.py.
    let mut sup_scripts = BTreeMap::new();
    sup_scripts.insert(
        "scripts/landing_gate.py".to_owned(),
        "CMD = ['python3', 'scripts/test_sup_b.py']\n".to_owned(),
    );
    sup_scripts.insert("scripts/test_sup_a.py".to_owned(), "pass\n".to_owned());
    sup_scripts.insert("scripts/test_sup_b.py".to_owned(), "pass\n".to_owned());
    let chained_sup = r#"
schema = 1
[[scripts]]
path = "scripts/test_sup_a.py"
disposition = "superseded"
owner = "GOV.05"
replaced_by = "scripts/test_sup_b.py"
reason = "Chained superseded target."

[[scripts]]
path = "scripts/test_sup_b.py"
disposition = "superseded"
owner = "GOV.05"
replaced_by = "scripts/landing_gate.py"
reason = "Also superseded."
"#;
    let err = check_script_dispositions(chained_sup, &sup_scripts, &BTreeMap::new(), "2026-12-22")
        .expect_err("chained superseded must fail closed");
    assert_eq!(err.reason, RegistryReason::InvalidScriptDisposition);
}

/// Folded regression controls for `boot_inventory` TOML smuggling, module-level `extern`,
/// `static mut $name` macro synthesis, and external/opaque module-level macro calls (`include!`).
fn check_boot_inventory_bypass_controls() {
    let valid_toml = r#"
[meta]
schema = "fos.boot.item_inventory.v1"
package = "fos-boot"

[[item]]
file = "crates/frame/fos-boot/src/boot.rs"
module = "crate::boot"
kind = "fn"
name = "handoff_entry"
class = "kernel_mechanism"
owner = "fos-boot"
status = "permitted"
"#;
    let inv = BootItemInventory::parse_toml(valid_toml).expect("valid boot inventory");
    let triples = ["x86_64-unknown-uefi".to_owned()];

    // Positive: function-local `unsafe extern "C"` block stays scoped inside `fn handoff_entry`.
    let clean_units = [SourceFileUnit {
        rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
        module_path: "crate::boot".to_owned(),
        source: "pub fn handoff_entry() { unsafe extern \"C\" { static local_sym: u8; } }\n"
            .to_owned(),
    }];
    let clean_rep = check_fos_boot_items(&clean_units, &inv, &triples);
    assert_eq!(clean_rep.blocking_violations(), 0);
    assert!(clean_rep.tree_is_clean());

    // Negative TOML schema smuggling controls.
    for (label, bad_toml) in [
        ("root-key", format!("extra = 1\n{valid_toml}")),
        ("extra-table", format!("{valid_toml}\n[extra]\nk = \"v\"\n")),
        (
            "extra-item-key",
            format!("{valid_toml}smuggled = \"yes\"\n"),
        ),
        (
            "empty-removal-bead",
            format!("{valid_toml}removal_bead = \"\"\n"),
        ),
    ] {
        assert!(
            BootItemInventory::parse_toml(&bad_toml).is_err(),
            "boot inventory parser must reject {label}"
        );
    }

    // Negative: module-level `unsafe extern "C"`, `static mut $n` macro synthesis, external macro,
    // and `include!(...)` must ALL be surfaced as UnclassifiedItem findings.
    let smuggled_units = [SourceFileUnit {
        rel_path: "crates/frame/fos-boot/src/boot.rs".to_owned(),
        module_path: "crate::boot".to_owned(),
        source: r#"
pub fn handoff_entry() {}

unsafe extern "C" {
    fn hidden_http_handler();
    static HIDDEN_EXT4_STATE: u32;
}

macro_rules! smuggle_mut {
    ($n:ident) => {
        static mut $n: u64 = 0;
    };
}
smuggle_mut!(SNEAKY_HTTP_BUF);

other_crate::emit_service!(sneaky_tcp_srv);
include!("hidden_http.rs");
"#
        .to_owned(),
    }];
    let rep = check_fos_boot_items(&smuggled_units, &inv, &triples);
    assert!(rep.unclassified_items >= 5, "findings: {:?}", rep.findings);
    for (name, expected_owner) in [
        ("hidden_http_handler", "netd"),
        ("HIDDEN_EXT4_STATE", "ffsd"),
        ("smuggle_mut!SNEAKY_HTTP_BUF", "netd"),
        ("emit_service!sneaky_tcp_srv", "netd"),
    ] {
        assert!(
            rep.findings.iter().any(|f| {
                f.kind == BootItemFindingKind::UnclassifiedItem
                    && f.name == name
                    && f.owner == expected_owner
            }),
            "missing expected finding {name} (owner={expected_owner}) in {:?}",
            rep.findings
        );
    }
    assert!(
        rep.findings.iter().any(|f| {
            f.kind == BootItemFindingKind::UnclassifiedItem
                && f.name.starts_with("include!L")
                && f.via_macro
                && f.owner == "netd"
        }),
        "missing expected include! finding in {:?}",
        rep.findings
    );
}

/// Folded CLI regression controls for standalone flag conflicts, malformed edges under
/// `--list-unsafe-sites`, missing explicit `--crates-root`, and symlinked registry refusal.
fn check_cli_standalone_conflict_and_symlink_controls(root: &Path, bin: &str) {
    // Positive: standalone `--check-scripts` on live tree passes (exit 0).
    let ok = Command::new(bin)
        .args([
            "--root",
            root.to_str().expect("utf8 root"),
            "--check-scripts",
            "--as-of-date",
            "2026-12-22",
        ])
        .output()
        .expect("run standalone --check-scripts");
    assert_eq!(ok.status.code(), Some(0));

    // Negative 1: combining two standalone modes without G0 inputs must fail closed (exit 2),
    // never silently skip the second mode and exit 0.
    for extra in ["--check-page-size-literals", "--check-deps"] {
        let out = Command::new(bin)
            .args([
                "--root",
                root.to_str().expect("utf8 root"),
                "--check-scripts",
                extra,
                "--as-of-date",
                "2026-12-22",
            ])
            .output()
            .expect("run conflicting standalone modes");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "conflicting standalone flags with {extra} must exit 2, stderr={stderr}"
        );
        assert!(
            stderr.contains("ConflictingStandaloneModes"),
            "expected ConflictingStandaloneModes for {extra}, got: {stderr}"
        );
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("wave8-cli-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("create wave8 temp dir");

    // Negative 2: explicit missing `--crates-root` must fail closed (exit 2), never silently scan 0 files.
    let missing_crates = tmp.join("nonexistent-crates");
    let out = Command::new(bin)
        .args([
            "--root",
            root.to_str().expect("utf8 root"),
            "--check-scripts",
            "--crates-root",
            missing_crates.to_str().expect("utf8 missing crates"),
            "--as-of-date",
            "2026-12-22",
        ])
        .output()
        .expect("run missing --crates-root");
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ScanError"),
        "expected ScanError for missing --crates-root"
    );

    // Negative 3: malformed `--edges-tsv` under `--list-unsafe-sites` must fail closed (exit 2).
    let bad_edges = tmp.join("bad-edges.tsv");
    std::fs::write(&bad_edges, "malformed_row_missing_tabs\n").expect("write bad edges");
    let site_tsv = tmp.join("one-site.tsv");
    std::fs::write(
        &site_tsv,
        "fos-frame-sync\tlib\tfos_frame_sync\tcrates/a.rs\t7\t-\tCell::get\n",
    )
    .expect("write one site");
    let out = Command::new(bin)
        .args([
            "--root",
            root.to_str().expect("utf8 root"),
            "--edges-tsv",
            bad_edges.to_str().expect("utf8 bad edges"),
            "--unsafe-sites-tsv",
            site_tsv.to_str().expect("utf8 one site"),
            "--list-unsafe-sites",
        ])
        .output()
        .expect("run malformed edges with --list-unsafe-sites");
    assert_eq!(out.status.code(), Some(2));

    // Negative 4: symlinked registry file under `registries/` must fail closed (exit 2).
    #[cfg(unix)]
    {
        let sym_root = tmp.join("sym-root");
        let sym_reg = sym_root.join("registries");
        let sym_scripts = sym_root.join("scripts");
        std::fs::create_dir_all(&sym_reg).expect("create sym reg dir");
        std::fs::create_dir_all(&sym_scripts).expect("create sym scripts dir");
        std::fs::write(sym_scripts.join("test_a.py"), "pass\n").expect("write script");
        std::os::unix::fs::symlink(
            root.join("registries/script_dispositions.toml"),
            sym_reg.join("script_dispositions.toml"),
        )
        .expect("symlink registry");
        let out = Command::new(bin)
            .args([
                "--root",
                sym_root.to_str().expect("utf8 sym root"),
                "--check-scripts",
                "--as-of-date",
                "2026-12-22",
            ])
            .output()
            .expect("run symlinked registry control");
        assert_eq!(out.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("MissingFile"),
            "expected MissingFile for symlinked registry"
        );
    }

    // Negative 5: duplicate value-taking flags must fail closed (exit 2) rather than silently
    // overwriting earlier gate/root/date arguments.
    let root_str = root.to_str().expect("utf8 root");
    for (label, args) in [
        (
            "duplicate-root",
            vec!["--root", root_str, "--root", root_str, "--check-scripts"],
        ),
        (
            "duplicate-gate",
            vec!["--root", root_str, "--gate", "G1", "--gate", "G0"],
        ),
        (
            "duplicate-as-of-date",
            vec![
                "--root",
                root_str,
                "--check-scripts",
                "--as-of-date",
                "2026-12-22",
                "--as-of-date",
                "2026-12-23",
            ],
        ),
    ] {
        let out = Command::new(bin)
            .args(&args)
            .output()
            .expect("run duplicate flag control");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "duplicate flag {label} must exit 2, stderr={stderr}"
        );
        assert!(
            stderr.contains("DuplicateArgument"),
            "expected DuplicateArgument for {label}, got: {stderr}"
        );
    }

    // Negative 6: non-UTF-8 string option values must fail closed (exit 2), never lossily decode.
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let out = Command::new(bin)
            .args(["--root", root_str, "--check-scripts", "--as-of-date"])
            .arg(OsStr::from_bytes(b"2026-\xff-22"))
            .output()
            .expect("run non-utf8 --as-of-date control");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "non-UTF-8 --as-of-date must exit 2, stderr={stderr}"
        );
        assert!(
            stderr.contains("InvalidArguments"),
            "expected InvalidArguments for non-UTF-8 --as-of-date, got: {stderr}"
        );
    }

    // Negative 7 (`C-07`): Cargo build output `target/` at crate root (next to `Cargo.toml`) is
    // skipped, but Rust source submodule `src/target/*.rs` MUST be scanned by page-size lint.
    let target_submod_root = tmp.join("c07-target-submod");
    let demo_crate = target_submod_root.join("crates/nucleus/fos-demo");
    std::fs::create_dir_all(demo_crate.join("src/target")).expect("create src/target dir");
    std::fs::create_dir_all(demo_crate.join("target")).expect("create crate target dir");
    std::fs::write(
        demo_crate.join("Cargo.toml"),
        "[package]\nname = \"fos-demo\"\nversion = \"0.1.0\"\n",
    )
    .expect("write demo Cargo.toml");
    std::fs::write(
        demo_crate.join("src/lib.rs"),
        "pub fn ok() -> usize { 1 }\n",
    )
    .expect("write demo lib.rs");
    std::fs::write(
        demo_crate.join("target/generated.rs"),
        "pub const PAGE_SIZE: usize = 4096;\n",
    )
    .expect("write crate target/generated.rs");
    let c07_crates_arg = target_submod_root.join("crates");
    let c07_crates_str = c07_crates_arg.to_str().expect("utf8 c07 crates");
    let c07_clean = Command::new(bin)
        .args([
            "--root",
            root_str,
            "--check-page-size-literals",
            "--crates-root",
            c07_crates_str,
        ])
        .output()
        .expect("run C-07 crate target/ skip check");
    assert_eq!(
        c07_clean.status.code(),
        Some(0),
        "crate-root target/ must be skipped, stdout={}, stderr={}",
        String::from_utf8_lossy(&c07_clean.stdout),
        String::from_utf8_lossy(&c07_clean.stderr)
    );
    std::fs::write(
        demo_crate.join("src/target/mod.rs"),
        "pub const PAGE_SIZE: usize = 4096;\n",
    )
    .expect("write demo src/target/mod.rs");
    let c07_caught = Command::new(bin)
        .args([
            "--root",
            root_str,
            "--check-page-size-literals",
            "--crates-root",
            c07_crates_str,
        ])
        .output()
        .expect("run C-07 src/target/ scan check");
    let c07_stderr = String::from_utf8_lossy(&c07_caught.stderr);
    assert_eq!(
        c07_caught.status.code(),
        Some(1),
        "src/target/mod.rs must be scanned and rejected, stderr={c07_stderr}"
    );
    assert!(
        c07_stderr.contains("src/target/mod.rs") && c07_stderr.contains("PageSizeConstLiteral"),
        "expected PageSizeConstLiteral on src/target/mod.rs, got: {c07_stderr}"
    );

    // Negative 8 (`#19`): orphaned auxiliary flags (`--plan`, `--source-root`, `--as-of-date`,
    // `--crates-root`) without their consuming mode MUST fail closed (exit 2).
    let plan_str = root
        .join("COMPREHENSIVE_PLAN_FOR_FRANKENOS.md")
        .to_str()
        .expect("utf8 plan")
        .to_owned();
    for (label, args, token) in [
        (
            "orphaned-plan",
            vec![
                "--root",
                root_str,
                "--check-scripts",
                "--as-of-date",
                "2026-12-22",
                "--plan",
                plan_str.as_str(),
            ],
            "OrphanedGateAuxArg",
        ),
        (
            "orphaned-source-root",
            vec![
                "--root",
                root_str,
                "--check-scripts",
                "--as-of-date",
                "2026-12-22",
                "--source-root",
                root_str,
            ],
            "OrphanedGateAuxArg",
        ),
        (
            "orphaned-as-of-date",
            vec![
                "--root",
                root_str,
                "--gate",
                "G0",
                "--as-of-date",
                "2026-12-22",
            ],
            "OrphanedScriptsAuxArg",
        ),
        (
            "orphaned-crates-root",
            vec![
                "--root",
                root_str,
                "--gate",
                "G0",
                "--crates-root",
                c07_crates_str,
            ],
            "OrphanedCratesRootArg",
        ),
    ] {
        let out = Command::new(bin)
            .args(&args)
            .output()
            .expect("run orphaned aux flag control");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "orphaned flag {label} must exit 2, stderr={stderr}"
        );
        assert!(
            stderr.contains(token),
            "expected {token} for {label}, got: {stderr}"
        );
    }

    // Negative 9 (`#20`): `--crates-root` with an arbitrary directory basename (not literally
    // `"crates"`) MUST still normalize keys under `crates/...` so page-size lint scans it.
    let custom_crates = tmp.join("custom_crates_dir");
    let custom_demo = custom_crates.join("nucleus/fos-custom/src");
    std::fs::create_dir_all(&custom_demo).expect("create custom crates dir");
    std::fs::write(
        custom_demo.join("lib.rs"),
        "pub const PAGE_SIZE: usize = 4096;\n",
    )
    .expect("write custom lib.rs");
    let custom_out = Command::new(bin)
        .args([
            "--root",
            root_str,
            "--check-page-size-literals",
            "--crates-root",
            custom_crates.to_str().expect("utf8 custom crates"),
        ])
        .output()
        .expect("run custom --crates-root basename check");
    let custom_stderr = String::from_utf8_lossy(&custom_out.stderr);
    assert_eq!(
        custom_out.status.code(),
        Some(1),
        "custom --crates-root basename must be scanned and catch PageSizeConstLiteral, stderr={custom_stderr}"
    );
    assert!(
        custom_stderr.contains("crates/nucleus/fos-custom/src/lib.rs")
            && custom_stderr.contains("PageSizeConstLiteral"),
        "expected normalized crates/... finding, got: {custom_stderr}"
    );

    // Negative 10 (`#21`): nested `src/sub/main.rs` MUST map to `crate::sub::main` (never `crate::sub`).
    let mod_root = tmp.join("nested-main-mod");
    let boot_sub = mod_root.join("crates/frame/fos-boot/src/sub");
    std::fs::create_dir_all(&boot_sub).expect("create nested fos-boot sub dir");
    std::fs::write(
        mod_root.join("crates/frame/fos-boot/src/main.rs"),
        "mod sub;\nfn boot_entry() {}\n",
    )
    .expect("write fos-boot main.rs");
    std::fs::write(boot_sub.join("main.rs"), "pub fn nested_main_helper() {}\n")
        .expect("write fos-boot sub/main.rs");
    let inv_file = mod_root.join("inv.toml");
    std::fs::write(
        &inv_file,
        "[meta]\nschema = \"fos.boot.item_inventory.v1\"\npackage = \"fos-boot\"\n\n\
         [[item]]\nfile = \"crates/frame/fos-boot/src/main.rs\"\nmodule = \"crate\"\nkind = \"fn\"\nname = \"boot_entry\"\nclass = \"kernel_mechanism\"\nowner = \"fos-boot\"\nstatus = \"permitted\"\n\n\
         [[item]]\nfile = \"crates/frame/fos-boot/src/sub/main.rs\"\nmodule = \"crate::sub::main\"\nkind = \"fn\"\nname = \"nested_main_helper\"\nclass = \"kernel_mechanism\"\nowner = \"fos-boot\"\nstatus = \"permitted\"\n",
    )
    .expect("write boot inventory toml");
    let mod_out = Command::new(bin)
        .args([
            "--root",
            mod_root.to_str().expect("utf8 mod root"),
            "--boot-item-inventory",
            inv_file.to_str().expect("utf8 inv file"),
        ])
        .output()
        .expect("run nested sub/main.rs module path check");
    assert_eq!(
        mod_out.status.code(),
        Some(0),
        "sub/main.rs must resolve to module crate::sub::main, stdout={}, stderr={}",
        String::from_utf8_lossy(&mod_out.stdout),
        String::from_utf8_lossy(&mod_out.stderr)
    );
}

#[test]
fn gov02_e2e_harness_passes_all_cases() {
    check_the_list_of_sites();
    check_toml_hierarchy_and_shadowing_controls();
    check_scripts_gate_bypass_controls();
    check_boot_inventory_bypass_controls();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let bin = env!("CARGO_BIN_EXE_registry-check");
    check_cli_standalone_conflict_and_symlink_controls(&root, bin);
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
