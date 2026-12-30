//! Focused unit & pinned-rustc integration controls for GOV.09 (`fos-ffp`, `fos-xql`, `fos-2d8`).
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fos_mir_gate::analysis::Rule;
use fos_mir_gate::{GateConfig, verify_source};

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let base = std::env::var_os("BIG_SCRATCH")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let pid = std::process::id();
    let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("fos-mir-unit-{label}-{pid}-{seq}"));
    fs::create_dir_all(&dir).expect("create test scratch dir");
    dir
}

fn write_file(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, body).expect("write fixture file");
    p
}

const ADMITTED_ALLOWLIST: &str = r#"
schema = 1

[[crates]]
package = "fos-frame-mm"
target_kind = "lib"
target_name = "subject"
category = "privileged"
reason = "Frame physical memory boundary"

[[crates]]
package = "fos-seam-hosted-ffi"
target_kind = "lib"
target_name = "subject"
category = "hosted-dev"
reason = "Hosted OS FFI boundary"
"#;

#[test]
fn ffp_detects_hidden_macro_unsafe_and_enforces_ledger_and_receipt_invalidation() {
    let dir = scratch_dir("ffp");
    let allow = write_file(&dir, "unsafe-crates.toml", ADMITTED_ALLOWLIST);
    let empty_ledger = write_file(&dir, "empty_ledger.toml", "schema = 1\n");

    // 1. Safe macro expansion control passes cleanly.
    let safe_src = write_file(
        &dir,
        "safe.rs",
        r#"
macro_rules! safe_add {
    ($a:expr, $b:expr) => { $a.wrapping_add($b) };
}
pub fn clean_caller(a: u32, b: u32) -> u32 {
    safe_add!(a, b)
}
"#,
    );
    let safe_cfg = GateConfig {
        source_path: safe_src,
        package: "fos-service-demo".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow.clone()),
        unsafe_ledger_path: Some(empty_ledger.clone()),
        ..GateConfig::default()
    };
    let safe_report = verify_source(&safe_cfg).expect("safe control must run");
    assert!(
        safe_report.passed(),
        "unexpected findings: {:?}",
        safe_report.findings
    );
    assert_eq!(safe_report.unsafe_sites, 0);

    // 2. Hidden macro unsafe in non-admitted crate fails with expanded & call-site spans.
    let hidden_src = write_file(
        &dir,
        "subject.rs",
        r#"macro_rules! stealth_read {
    ($p:expr) => {
        // SAFETY: SITE-MM-MACRO-001: `$p` comes from a reference.
        unsafe { core::ptr::read_volatile($p) }
    };
}

pub fn clean_looking_caller(x: &u8) -> u8 {
    let ptr: *const u8 = x;
    stealth_read!(ptr)
}
"#,
    );
    let hidden_cfg = GateConfig {
        source_path: hidden_src.clone(),
        package: "fos-service-demo".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow.clone()),
        unsafe_ledger_path: Some(empty_ledger.clone()),
        ..GateConfig::default()
    };
    let hidden_report = verify_source(&hidden_cfg).expect("hidden unsafe check must run");
    assert!(!hidden_report.passed());
    assert!(
        hidden_report.findings.iter().any(|f| {
            f.rule == Rule::HiddenUnsafe
                && f.owner == "clean_looking_caller"
                && f.span.starts_with("subject.rs:10:")
                && f.detail.contains("expanded=subject.rs:4:")
                && f.detail.contains("macro=stealth_read!")
                && f.detail.contains("ledger=disallowed_target")
        }),
        "missing expected hidden unsafe finding: {:?}",
        hidden_report.findings
    );

    // 3. Admitted target WITHOUT a ledger row still fails closed (`ledger=missing_row`).
    let unledgered_cfg = GateConfig {
        package: "fos-frame-mm".into(),
        ..hidden_cfg.clone()
    };
    let unledgered_report = verify_source(&unledgered_cfg).expect("unledgered check must run");
    assert!(!unledgered_report.passed());
    assert!(
        unledgered_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::HiddenUnsafe && f.detail.contains("ledger=missing_row")),
        "expected missing ledger finding: {:?}",
        unledgered_report.findings
    );

    // 4. Permitted ledgered macro expansion passes and emits a deterministic receipt.
    let ledger = write_file(
        &dir,
        "unsafe_ledger.toml",
        r#"
schema = 1

[[sites]]
id = "SITE-MM-MACRO-001"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "subject"
path = "subject.rs"
"#,
    );
    let ledgered_cfg = GateConfig {
        package: "fos-frame-mm".into(),
        unsafe_ledger_path: Some(ledger.clone()),
        ..hidden_cfg.clone()
    };
    let ledgered_report = verify_source(&ledgered_cfg).expect("ledgered control must run");
    assert!(
        ledgered_report.passed(),
        "ledgered macro unsafe should pass: {:?}",
        ledgered_report.findings
    );
    assert_eq!(ledgered_report.unsafe_sites, 1);

    // 5. Changing ONLY the expanded macro body invalidates the previous receipt.
    let mutated_src = write_file(
        &dir,
        "subject.rs",
        r#"macro_rules! stealth_read {
    ($p:expr) => {
        // SAFETY: SITE-MM-MACRO-001: `$p` comes from a reference.
        unsafe { core::ptr::read_volatile($p).wrapping_add(1) }
    };
}

pub fn clean_looking_caller(x: &u8) -> u8 {
    let ptr: *const u8 = x;
    stealth_read!(ptr)
}
"#,
    );
    let stale_cfg = GateConfig {
        source_path: mutated_src,
        expected_receipt: Some(ledgered_report.receipt.clone()),
        ..ledgered_cfg
    };
    let stale_report = verify_source(&stale_cfg).expect("stale receipt check must run");
    assert!(!stale_report.passed());
    assert!(
        stale_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::StaleReceipt),
        "expected StaleReceipt on changed expanded body: {:?}",
        stale_report.findings
    );

    // 6. Multi-module crate with identical basenames (`a/mod.rs` vs `b/mod.rs`):
    //    a ledger row for `a/mod.rs` must never admit an unledgered site in `b/mod.rs`,
    //    also not one with a copied id, or deduplicate them as the same span.
    let mod_dir = dir.join("multi_mod");
    fs::create_dir_all(mod_dir.join("a")).expect("create mod a");
    fs::create_dir_all(mod_dir.join("b")).expect("create mod b");
    let root_rs = write_file(&mod_dir, "lib.rs", "pub mod a;\npub mod b;\n");
    write_file(
        &mod_dir,
        "a/mod.rs",
        "// SAFETY: SITE-MOD-A-001: read by the test alone.\npub fn ok(p: *const u8) -> u8 { unsafe { core::ptr::read_volatile(p) } }\n",
    );
    write_file(
        &mod_dir,
        "b/mod.rs",
        "// SAFETY: SITE-MOD-A-001: copied.\npub fn unledgered(p: *const u8) -> u8 { unsafe { core::ptr::read_volatile(p) } }\n",
    );
    let mod_ledger = write_file(
        &mod_dir,
        "mod_ledger.toml",
        r#"
schema = 1

[[sites]]
id = "SITE-MOD-A-001"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "subject"
path = "a/mod.rs"
"#,
    );
    let mod_report = verify_source(&GateConfig {
        source_path: root_rs,
        package: "fos-frame-mm".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow),
        unsafe_ledger_path: Some(mod_ledger),
        ..GateConfig::default()
    })
    .expect("multi-module unsafe check must run");
    assert!(!mod_report.passed());
    assert_eq!(mod_report.unsafe_sites, 1);
    assert!(
        mod_report.findings.iter().any(|f| {
            f.rule == Rule::HiddenUnsafe
                && f.span.starts_with("b/mod.rs:2:")
                && f.detail.contains("ledger=missing_row")
        }),
        "expected HiddenUnsafe on b/mod.rs:2, got: {:?}",
        mod_report.findings
    );

    // 7. One row admits one site of its file: a site without an id and one with
    //    a copied id both stay hidden, and moved lines change nothing.
    let twice_dir = dir.join("twice");
    fs::create_dir_all(&twice_dir).expect("create dir for the copied id");
    let site = "    // SAFETY: SITE-MM-MACRO-001: read by the test alone.\n    unsafe { core::ptr::read_volatile(p) }\n";
    let bare = "    unsafe { core::ptr::read_volatile(p) }\n";
    for (first, second, missing) in [
        (site, "    0\n", None),
        (site, bare, Some("subject.rs:9:")),
        (site, site, Some("subject.rs:10:")),
    ] {
        let source = format!(
            "\n\npub fn first(p: *const u8) -> u8 {{\n{first}}}\n\npub fn second(p: *const u8) -> u8 {{\n{second}}}\n"
        );
        let report = verify_source(&GateConfig {
            source_path: write_file(&twice_dir, "subject.rs", &source),
            package: "fos-frame-mm".into(),
            unsafe_ledger_path: Some(ledger.clone()),
            ..hidden_cfg.clone()
        })
        .expect("the check of two sites must run");
        let hidden: Vec<&str> = report
            .findings
            .iter()
            .map(|finding| finding.span.as_str())
            .collect();
        assert_eq!(hidden.len(), usize::from(missing.is_some()), "{hidden:?}");
        assert!(
            missing.is_none_or(|place| hidden[0].starts_with(place)),
            "{hidden:?}"
        );
        assert_eq!(report.unsafe_sites, 1);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// fos-5x6lp: built MIR trims std names that are unique in the crate graph
/// (`spawn::<..>`, `yield_now()`), so the hosted-API rule must see full paths.
#[test]
fn hosted_escape_rule_sees_std_calls_whose_mir_paths_would_be_trimmed() {
    let dir = scratch_dir("trimmed");
    let subject = r#"
use std::sync::atomic::{AtomicU64, Ordering};

pub static SLOT: AtomicU64 = AtomicU64::new(0);

fn worker() {
    SLOT.store(1, Ordering::Relaxed);
}

pub fn yields_to_host() {
    std::thread::yield_now();
}

pub fn spawns_fn_item() {
    let _ = std::thread::spawn(worker);
}

pub fn spawns_closure() {
    let _ = std::thread::spawn(|| SLOT.store(2, Ordering::Relaxed));
}
"#;
    let src = write_file(&dir, "trimmed.rs", subject);
    let cfg = |package: &str| GateConfig {
        source_path: src.clone(),
        package: package.into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        ..GateConfig::default()
    };

    let report = verify_source(&cfg("fos-service-demo")).expect("portable subject must run");
    let owners: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule == Rule::HostedApiEscape)
        .map(|f| f.owner.as_str())
        .collect();
    for entry in ["yields_to_host", "spawns_fn_item", "spawns_closure"] {
        assert!(
            owners.iter().any(|o| o.contains(entry)),
            "{entry} escaped the hosted API rule: {:?}",
            report.findings
        );
    }

    // The same calls are legal inside the hosted seam, and atomics alone are clean.
    let seam = verify_source(&cfg("fos-seam-hosted")).expect("seam subject must run");
    assert!(seam.passed(), "seam findings: {:?}", seam.findings);
    let control = write_file(
        &dir,
        "control.rs",
        &subject[..subject.find("pub fn yields_to_host").expect("split")],
    );
    let clean = verify_source(&GateConfig {
        source_path: control,
        ..cfg("fos-service-demo")
    })
    .expect("control must run");
    assert!(clean.passed(), "control findings: {:?}", clean.findings);

    // Fresh-eyes regressions: unbalanced parentheses or quote char literals in
    // call arguments and `->` arrows inside generic fn-item / type arguments must
    // never bypass MIR call parsing or generic instantiation resolution.
    let parser_bypass = write_file(
        &dir,
        "parser_bypass.rs",
        r#"
pub fn read_close_paren() {
    let _ = std::fs::read(")");
}

pub fn read_open_paren() {
    let _ = std::fs::read("(");
}

fn take_quote_char(_c: char, _s: &str) {
    let _ = std::fs::read("a = b");
}

pub fn call_with_quote_char_and_comma() {
    take_quote_char('"', "a, b");
}

fn leaky_ret() -> u8 {
    let _ = std::fs::read("x");
    0
}

fn invoke_ret<F: FnOnce() -> u8>(f: F) -> u8 {
    f()
}

pub fn generic_fn_item_with_arrow() -> u8 {
    invoke_ret(leaky_ret)
}

fn invoke_with_marker<T, F: FnOnce()>(_m: core::marker::PhantomData<T>, f: F) {
    f();
}

pub fn generic_type_with_arrow() {
    invoke_with_marker::<fn() -> u8, _>(core::marker::PhantomData, || {
        let _ = std::fs::read(")");
    });
}
"#,
    );
    let bypass_report = verify_source(&GateConfig {
        source_path: parser_bypass,
        ..cfg("fos-service-demo")
    })
    .expect("parser bypass regression must run");
    let bypass_owners: Vec<&str> = bypass_report
        .findings
        .iter()
        .filter(|f| f.rule == Rule::HostedApiEscape)
        .map(|f| f.owner.as_str())
        .collect();
    for entry in [
        "read_close_paren",
        "read_open_paren",
        "call_with_quote_char_and_comma",
        "generic_fn_item_with_arrow",
        "generic_type_with_arrow",
    ] {
        assert!(
            bypass_owners.iter().any(|o| o.contains(entry)),
            "{entry} bypassed MIR parser/generic resolution: {:?}",
            bypass_report.findings
        );
    }

    // Fresh-eyes regression: `assert(...) -> [success: bb1, unwind: bb2]` terminators
    // (e.g. checked addition `n + 1`) must parse as Assert (not Call), preserving CFG
    // reachability without inflating call yield points.
    let assert_only = write_file(
        &dir,
        "assert_only.rs",
        r#"
pub fn checked_add(n: u32) -> u32 {
    n + 1
}
"#,
    );
    let assert_report = verify_source(&GateConfig {
        source_path: assert_only,
        ..cfg("fos-service-demo")
    })
    .expect("assert terminator check must run");
    assert!(
        assert_report.passed(),
        "unexpected findings: {:?}",
        assert_report.findings
    );
    assert_eq!(
        assert_report.yield_points, 0,
        "checked_add has no calls or back-edges; Assert terminator must not be misparsed as Call"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn xql_separates_generic_hosted_escape_and_irq_allocation_and_classifies_opaque_edges() {
    let dir = scratch_dir("xql");
    let allow = write_file(&dir, "unsafe-crates.toml", ADMITTED_ALLOWLIST);
    let ledger = write_file(
        &dir,
        "unsafe_ledger.toml",
        r#"
schema = 1

[[sites]]
id = "SITE-FFI-001"
package = "fos-seam-hosted-ffi"
target_kind = "lib"
target_name = "subject"
path = "opaque_ffi.rs"

[[sites]]
id = "SITE-FFI-002"
package = "fos-seam-hosted-ffi"
target_kind = "lib"
target_name = "subject"
path = "opaque_ffi.rs"
"#,
    );

    // 1. Dual generic instantiations: ONE generic `dispatch<F>` used for BOTH a hosted API
    //    escape AND an IRQ heap allocation must report BOTH separate forbidden call paths.
    let dual_src = write_file(
        &dir,
        "dual.rs",
        r#"
fn dispatch<F: FnOnce()>(f: F) {
    f();
}

fn sneaky_fs_helper() {
    let _ = std::fs::read("secret.txt");
}

fn sneaky_alloc_helper() {
    let mut v = Vec::new();
    v.push(42u8);
}

pub fn portable_service_entry() {
    dispatch(sneaky_fs_helper);
}

pub fn irq_timer_handler() {
    dispatch(sneaky_alloc_helper);
}
"#,
    );
    let dual_cfg = GateConfig {
        source_path: dual_src.clone(),
        package: "fos-service-demo".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        irq_entries: vec!["irq_timer_handler".into()],
        unsafe_crates_path: Some(allow.clone()),
        ..GateConfig::default()
    };
    let dual_report = verify_source(&dual_cfg).expect("dual generic check must run");
    assert!(!dual_report.passed());
    assert!(
        dual_report.findings.iter().any(|f| {
            f.rule == Rule::HostedApiEscape
                && f.owner.contains("portable_service_entry")
                && f.owner.contains("dispatch<sneaky_fs_helper>")
                && f.owner.contains("sneaky_fs_helper")
        }),
        "missing hosted escape generic path: {:?}",
        dual_report.findings
    );
    assert!(
        dual_report.findings.iter().any(|f| {
            f.rule == Rule::IrqAllocation
                && f.owner.contains("irq_timer_handler")
                && f.owner.contains("dispatch<sneaky_alloc_helper>")
                && f.owner.contains("sneaky_alloc_helper")
        }),
        "missing IRQ allocation generic path: {:?}",
        dual_report.findings
    );

    // 2. Hosted seam exception (`fos-seam-hosted`) admits mediated host fs access
    //    and a preallocated IRQ handler passes cleanly.
    let mediated_src = write_file(
        &dir,
        "mediated.rs",
        r#"
pub fn hosted_read(path: &str) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

pub fn irq_preallocated(buf: &mut [u8; 8], byte: u8) {
    buf[0] = byte;
}
"#,
    );
    let hosted_ok = verify_source(&GateConfig {
        source_path: mediated_src,
        package: "fos-seam-hosted".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        irq_entries: vec!["irq_preallocated".into()],
        ..GateConfig::default()
    })
    .expect("hosted seam control must run");
    assert!(
        hosted_ok.passed(),
        "fos-seam-hosted mediated control failed: {:?}",
        hosted_ok.findings
    );

    // 3. Unresolved indirect call, FFI call, and inline assembly fail closed unless summarized.
    let indirect_src = write_file(
        &dir,
        "indirect.rs",
        r#"
pub fn invoke_opaque(cb: fn()) {
    cb();
}
"#,
    );
    let ind_report = verify_source(&GateConfig {
        source_path: indirect_src,
        package: "fos-service-demo".into(),
        ..GateConfig::default()
    })
    .expect("indirect check must run");
    assert!(
        ind_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::UnresolvedOpaqueEdge && f.detail.contains("kind=IndirectCall")),
        "expected IndirectCall opaque finding: {:?}",
        ind_report.findings
    );

    let ffi_src = write_file(
        &dir,
        "opaque_ffi.rs",
        r#"// SAFETY: SITE-FFI-001: declared for the test.
unsafe extern "C" {
    fn foreign_symbol();
}

pub fn portable_ffi_caller() {
    // SAFETY: SITE-FFI-002: never called.
    unsafe { foreign_symbol() };
}
"#,
    );
    let ffi_fail = verify_source(&GateConfig {
        source_path: ffi_src.clone(),
        package: "fos-seam-hosted-ffi".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow.clone()),
        unsafe_ledger_path: Some(ledger.clone()),
        ..GateConfig::default()
    })
    .expect("ffi without summary must run");
    assert!(
        ffi_fail
            .findings
            .iter()
            .any(|f| f.rule == Rule::UnresolvedOpaqueEdge && f.detail.contains("kind=FfiCall")),
        "expected FfiCall opaque finding: {:?}",
        ffi_fail.findings
    );

    // Providing an explicit conservative summary discharges the opaque edge.
    let summary_tsv = write_file(&dir, "summaries.tsv", "FfiCall\tforeign_symbol\tnone\n");
    let ffi_pass = verify_source(&GateConfig {
        source_path: ffi_src,
        package: "fos-seam-hosted-ffi".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow),
        unsafe_ledger_path: Some(ledger),
        summaries_tsv_path: Some(summary_tsv),
        ..GateConfig::default()
    })
    .expect("ffi with explicit summary must run");
    assert!(
        ffi_pass.passed(),
        "explicit FFI summary should pass: {:?}",
        ffi_pass.findings
    );

    // 4. Overwriting or branching a local fn pointer from a known safe item to an unknown
    //    parameter must fail closed as IndirectCall, never stick to the earlier safe fn item.
    let overwrite_src = write_file(
        &dir,
        "overwrite_indirect.rs",
        r#"
fn safe_noop() {}

pub fn invoke_overwritten(cb: fn(), take_cb: bool) {
    let mut fp: fn() = safe_noop;
    if take_cb {
        fp = cb;
    }
    fp();
}
"#,
    );
    let overwrite_report = verify_source(&GateConfig {
        source_path: overwrite_src,
        package: "fos-service-demo".into(),
        ..GateConfig::default()
    })
    .expect("overwritten indirect check must run");
    assert!(
        overwrite_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::UnresolvedOpaqueEdge && f.detail.contains("kind=IndirectCall")),
        "overwritten fn pointer must fail closed: {:?}",
        overwrite_report.findings
    );

    // 5. Cross-directory ledger path with matching basename must not satisfy another module's site,
    //    and unescaped TOML string quotes must be rejected.
    let multi_ledger = fos_mir_gate::ledger::parse_unsafe_ledger_toml(
        r#"
schema = 1
[[sites]]
id = "SITE-A"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "fos_frame_mm"
path = "crates/frame/fos-frame-mm/src/a/mod.rs"
"#,
    )
    .expect("valid ledger");
    let multi_policy = fos_mir_gate::ledger::PolicyInputs {
        ledger_sites: multi_ledger,
        ..fos_mir_gate::ledger::PolicyInputs::default()
    };
    assert!(
        multi_policy
            .find_ledger_site(
                "fos-frame-mm",
                "lib",
                "fos_frame_mm",
                "src/b/mod.rs",
                "SITE-A"
            )
            .is_none(),
        "cross-directory basename match must fail closed"
    );
    for (id, known) in [("SITE-A", true), ("SITE-B", false)] {
        let row = multi_policy.find_ledger_site(
            "fos-frame-mm",
            "lib",
            "fos_frame_mm",
            "src/a/mod.rs",
            id,
        );
        assert_eq!(row.is_some(), known, "{id}");
    }

    // The id comes from the comment right before the site and from nowhere else.
    use fos_mir_gate::ledger::site_id;
    for (source, line, id) in [
        ("// SAFETY: SITE-A-1: why\nunsafe {}", 2, Some("SITE-A-1")),
        ("// SAFETY: SITE-A-1\nunsafe {}", 2, Some("SITE-A-1")),
        (
            "    // SAFETY: SITE-A-1: why;\n    // more {\n    let x =\n        unsafe {};",
            4,
            Some("SITE-A-1"),
        ),
        ("// SAFETY: SITE-A-1: why\nlet x = 1;\nunsafe {}", 3, None),
        (
            "// SAFETY: SITE-A-1: why\nlet x = 1; // one\nunsafe {}",
            3,
            None,
        ),
        ("// SAFETY: SITE-A-1: why\nfn f() {\nunsafe {}\n}", 3, None),
        ("// SAFETY: SITE-A-1: why\n}\nunsafe {}", 3, None),
        ("// SAFETY: why\nunsafe {}", 2, None),
        // Code that is commented out has no site any more.
        (
            "// // SAFETY: SITE-A-1: why\n// unsafe {}\nunsafe {}",
            3,
            None,
        ),
        ("//// SAFETY: SITE-A-1: why\nunsafe {}", 2, None),
        ("/// SAFETY: SITE-A-1: why\nunsafe {}", 2, Some("SITE-A-1")),
        // The next match arm has another site.
        (
            "// SAFETY: SITE-A-1: why\n0 => a(),\n_ => unsafe {}",
            3,
            None,
        ),
        (
            "// SAFETY: SITE-A-1: why\nlet (a, b) =\nunsafe {}",
            3,
            Some("SITE-A-1"),
        ),
        // A wrapped list between the comment and the site.
        (
            "// SAFETY: SITE-A-1: why\nlet (\na,\nb,\n) = unsafe {};",
            5,
            Some("SITE-A-1"),
        ),
        (
            "// SAFETY: SITE-A-1: why\n#[expect(\na,\nreason = \"b\"\n)]\nunsafe {}",
            6,
            Some("SITE-A-1"),
        ),
        ("// SAFETY: SITE-A-1: why\na(b), // why\nunsafe {}", 3, None),
        ("a(\n// SAFETY: SITE-A-1: why\nb,\nunsafe {})", 4, None),
        ("// SAFETY: as SITE-A-1: why\nunsafe {}", 2, None),
        ("// SAFETY: SITE-A-1 why\nunsafe {}", 2, None),
        ("// SAFETY: SITE-A-1x: why\nunsafe {}", 2, None),
        ("// SAFETY: SITE-A-1: why\nunsafe {}", 3, None),
        ("unsafe {}", 1, None),
        ("unsafe {}", 0, None),
    ] {
        assert_eq!(site_id(source, line), id, "{source} at {line}");
    }
    assert!(
        fos_mir_gate::ledger::parse_unsafe_ledger_toml(
            "schema = 1\n[[sites]]\nid = \"bad\" \"quote\"\n"
        )
        .is_err()
    );

    // 7. Regressions (MIR-3, MIR-4, MIR-5):
    //    - FFI call taking a const `&str` argument must NOT lose its `extern "C"` const_ty.
    //    - `FnOnce::call_once` with a known external `FnItem` (`std::fs::read_to_string`) must
    //      still trigger `HostedApiEscape`.
    //    - A decoy instantiation `helper(|| {})` must NOT suppress `UnresolvedOpaqueEdge` for
    //      `helper(cb)`, and `two(|| {}, cb)` must NOT smear `F`'s closure onto `G`.
    let mir345_src = write_file(
        &dir,
        "mir345.rs",
        r#"#![feature(fn_traits)]
unsafe extern "C" {
    fn c_log(s: &str);
}
pub fn ffi_with_const_arg() {
    unsafe { c_log("hi"); }
}
pub fn fn_once_hosted_escape() {
    let f = std::fs::read_to_string;
    let _ = core::ops::FnOnce::call_once(f, ("/etc/passwd",));
}
fn helper<F: FnOnce()>(f: F) { f(); }
pub fn decoy_instantiation() { helper(|| {}); }
pub fn opaque_via_decoy_helper(cb: fn()) { helper(cb); }
fn two<F: FnOnce(), G: FnOnce()>(f: F, g: G) { f(); g(); }
pub fn mixed_two_callbacks(cb: fn()) { two(|| {}, cb); }
"#,
    );
    let mir345_rep = verify_source(&GateConfig {
        source_path: mir345_src,
        package: "fos-service-portable".into(),
        ..GateConfig::default()
    })
    .expect("MIR-3/4/5 regression check must run");
    assert!(
        mir345_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::UnresolvedOpaqueEdge && f.detail.contains("c_log")),
        "FFI call with const arg must emit UnresolvedOpaqueEdge: {:?}",
        mir345_rep.findings
    );
    assert!(
        mir345_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::HostedApiEscape && f.owner.contains("fn_once_hosted_escape")),
        "FnOnce::call_once(std::fs::read_to_string, ...) must emit HostedApiEscape: {:?}",
        mir345_rep.findings
    );
    assert!(
        mir345_rep.findings.iter().any(|f| {
            f.rule == Rule::UnresolvedOpaqueEdge && f.owner.contains("opaque_via_decoy_helper")
        }),
        "decoy generic instantiation must not suppress opaque helper(cb): {:?}",
        mir345_rep.findings
    );
    assert!(
        mir345_rep.findings.iter().any(|f| {
            f.rule == Rule::UnresolvedOpaqueEdge && f.owner.contains("mixed_two_callbacks")
        }),
        "two(|| {{}}, cb) must not smear F's closure onto G: {:?}",
        mir345_rep.findings
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lock_order_verifier_accepts_disjoint_and_rejects_callback_inversions_and_leaks() {
    let dir = scratch_dir("locks");

    // 1. Legal A -> B plus disjoint B (drop) -> A passes cleanly.
    let legal_src = write_file(
        &dir,
        "legal_locks.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn legal_ab(a: &LockA, b: &LockB) {
    let _ga = a.lock();
    let _gb = b.lock();
}

pub fn disjoint_ba(a: &LockA, b: &LockB) {
    let gb = b.lock();
    drop(gb);
    let _ga = a.lock();
}

pub fn error_exit_releases(a: &LockA, b: &LockB, fail: bool) -> Result<(), ()> {
    let _ga = a.lock();
    if fail {
        return Err(());
    }
    let _gb = b.lock();
    Ok(())
}
"#,
    );
    let legal_report = verify_source(&GateConfig {
        source_path: legal_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("legal locks must run");
    assert!(
        legal_report.passed(),
        "legal + disjoint locks failed: {:?}",
        legal_report.findings
    );
    assert_eq!(legal_report.lock_edges, 1);

    // 2. Callback lock inversion (`path_ba_via_callback -> with_lock_b -> closure`) reports cycle with BOTH witnesses.
    let inv_src = write_file(
        &dir,
        "invert_locks.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn with_lock_b(b: &LockB, f: impl FnOnce()) {
    let _gb = b.lock();
    f();
}

pub fn path_ab(a: &LockA, b: &LockB) {
    let _ga = a.lock();
    let _gb = b.lock();
}

pub fn path_ba_via_callback(a: &LockA, b: &LockB) {
    with_lock_b(b, || {
        let _ga = a.lock();
    });
}
"#,
    );
    let inv_report = verify_source(&GateConfig {
        source_path: inv_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("callback lock inversion must run");
    assert!(!inv_report.passed());
    assert!(
        inv_report.findings.iter().any(|f| {
            f.rule == Rule::LockOrderInversion
                && f.owner.contains("path_ba_via_callback")
                && f.owner.contains("with_lock_b")
                && f.owner.contains("{closure#0}")
                && f.detail.contains("LockA@")
                && f.detail.contains(">LockB@")
                && f.detail.contains("LockB@")
                && f.detail.contains(">LockA@")
        }),
        "missing callback cycle witness: {:?}",
        inv_report.findings
    );

    // 3. Leaked guard via `core::mem::forget` fails with `LockNotReleased`.
    let leak_src = write_file(
        &dir,
        "leak_lock.rs",
        r#"
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn leaks_guard(a: &LockA) {
    let g = a.lock();
    core::mem::forget(g);
}
"#,
    );
    let leak_report = verify_source(&GateConfig {
        source_path: leak_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("leaked lock check must run");
    assert!(
        leak_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockNotReleased && f.detail.contains("lock=LockA")),
        "expected LockNotReleased finding: {:?}",
        leak_report.findings
    );

    // 3b. Leaked guard via `MaybeUninit::new` or `Box::leak(Box::new(g))` must also fail
    //     with `LockNotReleased`, while dropping a `Box::new(g)` normally stays clean.
    let maybe_uninit_src = write_file(
        &dir,
        "leak_maybe_uninit.rs",
        r#"
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn leaks_via_maybe_uninit(a: &LockA) {
    let g = a.lock();
    let _ = core::mem::MaybeUninit::new(g);
}
"#,
    );
    let mu_report = verify_source(&GateConfig {
        source_path: maybe_uninit_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("MaybeUninit lock leak check must run");
    assert!(
        mu_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockNotReleased && f.detail.contains("lock=LockA")),
        "expected LockNotReleased via MaybeUninit::new: {:?}",
        mu_report.findings
    );

    let box_leak_src = write_file(
        &dir,
        "leak_box.rs",
        r#"
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn leaks_via_box(a: &'static LockA) {
    let b = Box::new(a.lock());
    let _ = Box::leak(b);
}
"#,
    );
    let box_leak_report = verify_source(&GateConfig {
        source_path: box_leak_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("Box::leak lock check must run");
    assert!(
        box_leak_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockNotReleased && f.detail.contains("lock=LockA")),
        "expected LockNotReleased via Box::leak(Box::new(g)): {:?}",
        box_leak_report.findings
    );

    let box_drop_src = write_file(
        &dir,
        "box_drop_clean.rs",
        r#"
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn clean_box_drop(a: &LockA) {
    let b = Box::new(a.lock());
    drop(b);
}
"#,
    );
    let box_drop_report = verify_source(&GateConfig {
        source_path: box_drop_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("Box::new + drop clean check must run");
    assert!(
        !box_drop_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockNotReleased),
        "unexpected LockNotReleased on dropped Box<Guard>: {:?}",
        box_drop_report.findings
    );

    // 3c. Regressions (MIR-1, MIR-2, MIR-6, MIR-8, MIR-9):
    //     - `while` loop (`falseUnwind`) must not truncate CFG and hide LockOrderInversion/leak.
    //     - `let _f: fn() -> u8 = noop;` must not misparse as Call terminator and skip the BB.
    //     - `Box::into_raw`, `MaybeUninit::write`, and `Box::pin` leaks must emit LockNotReleased.
    //     - Recursive self-deadlock / recursive inversion must emit LockOrderInversion.
    //     - `Option::Some(a.lock())` clean drop passes while forgotten returned Option<Guard> leaks.
    let mir_locks_src = write_file(
        &dir,
        "mir_lock_regressions.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

fn noop() -> u8 { 0 }

pub fn loop_leak(a: &LockA, n: u32) {
    let ga = a.lock();
    let mut i = 0;
    while i < n { i += 1; }
    core::mem::forget(ga);
}

pub fn fn_arrow_stmt_leak(a: &LockA) {
    let g = a.lock();
    let _f: fn() -> u8 = noop;
    let _ = std::fs::File::open("/etc/passwd");
    core::mem::forget(g);
}

pub fn box_into_raw_leak(a: &'static LockA) {
    let b = Box::new(a.lock());
    let _ = Box::into_raw(b);
}

pub fn maybe_uninit_write_leak(a: &LockA) {
    let mut m = core::mem::MaybeUninit::uninit();
    m.write(a.lock());
}

pub fn box_pin_leak(a: &'static LockA) {
    let p = Box::pin(a.lock());
    core::mem::forget(p);
}

pub fn self_deadlock(a: &LockA, d: usize) {
    let _g = a.lock();
    if d > 0 {
        self_deadlock(a, d - 1);
    }
}

pub fn try_lock_opt<'a>(a: &'a LockA) -> Option<Guard<'a, LockA>> {
    Some(a.lock())
}

pub fn clean_opt_guard(a: &LockA) {
    let _g = try_lock_opt(a);
}

pub fn leaked_opt_guard(a: &LockA) {
    let g = try_lock_opt(a);
    core::mem::forget(g);
}
"#,
    );
    let mir_locks_rep = verify_source(&GateConfig {
        source_path: mir_locks_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("MIR lock regression check must run");
    for owner in [
        "loop_leak",
        "fn_arrow_stmt_leak",
        "box_into_raw_leak",
        "maybe_uninit_write_leak",
        "box_pin_leak",
        "leaked_opt_guard",
    ] {
        assert!(
            mir_locks_rep
                .findings
                .iter()
                .any(|f| f.rule == Rule::LockNotReleased && f.owner == owner),
            "expected LockNotReleased in `{owner}`: {:?}",
            mir_locks_rep.findings
        );
    }
    assert!(
        mir_locks_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::HostedApiEscape && f.owner == "fn_arrow_stmt_leak"),
        "expected HostedApiEscape after `fn() -> u8` stmt: {:?}",
        mir_locks_rep.findings
    );
    assert!(
        mir_locks_rep.findings.iter().any(|f| {
            f.rule == Rule::LockOrderInversion
                && f.owner == "self_deadlock"
                && f.detail.contains("LockA@")
                && f.detail.contains(">LockA@")
        }),
        "expected recursive self-deadlock LockOrderInversion: {:?}",
        mir_locks_rep.findings
    );
    assert!(
        !mir_locks_rep.findings.iter().any(|f| {
            f.rule == Rule::LockNotReleased
                && (f.owner == "try_lock_opt" || f.owner == "clean_opt_guard")
        }),
        "clean Option<Guard> return/drop must not false-positive: {:?}",
        mir_locks_rep.findings
    );

    // 4. Opaque indirect call summary declaring `lock:LockA` while holding `LockB`
    //    must participate in cycle detection against `LockA -> LockB`.
    let opaque_lock_src = write_file(
        &dir,
        "opaque_lock_inv.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn path_ab(a: &LockA, b: &LockB) {
    let _ga = a.lock();
    let _gb = b.lock();
}

pub fn path_ba_via_indirect(b: &LockB, cb: fn()) {
    let _gb = b.lock();
    cb();
}
"#,
    );
    let opaque_lock_sum = write_file(
        &dir,
        "opaque_lock_summaries.tsv",
        "IndirectCall\t*\tlock:LockA\n",
    );
    let opaque_lock_report = verify_source(&GateConfig {
        source_path: opaque_lock_src,
        package: "fos-nucleus-lock".into(),
        summaries_tsv_path: Some(opaque_lock_sum),
        ..GateConfig::default()
    })
    .expect("opaque indirect lock inversion must run");
    assert!(
        opaque_lock_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockOrderInversion),
        "expected LockOrderInversion via indirect summary: {:?}",
        opaque_lock_report.findings
    );

    // 5. Passing a held guard by move into an intra-crate helper that leaks it
    //    must fail with `LockNotReleased`; a helper that drops the moved guard
    //    before acquiring another lock must not report a false inversion.
    let helper_leak_src = write_file(
        &dir,
        "helper_leak.rs",
        r#"
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

fn consume_and_leak(g: Guard<'_, LockA>) {
    core::mem::forget(g);
}

pub fn leaks_via_helper(a: &LockA) {
    let g = a.lock();
    consume_and_leak(g);
}
"#,
    );
    let helper_leak_report = verify_source(&GateConfig {
        source_path: helper_leak_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("helper leak check must run");
    assert!(
        helper_leak_report.findings.iter().any(|f| {
            f.rule == Rule::LockNotReleased
                && f.owner.contains("leaks_via_helper->consume_and_leak")
                && f.detail.contains("lock=LockA")
        }),
        "expected LockNotReleased through helper call: {:?}",
        helper_leak_report.findings
    );

    let helper_drop_src = write_file(
        &dir,
        "helper_drop_then_lock.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

fn release_then_lock_b(ga: Guard<'_, LockA>, b: &LockB) {
    drop(ga);
    let _gb = b.lock();
}

pub fn legal_ba(a: &LockA, b: &LockB) {
    let _gb = b.lock();
    let _ga = a.lock();
}

pub fn legal_handoff(a: &LockA, b: &LockB) {
    let ga = a.lock();
    release_then_lock_b(ga, b);
}
"#,
    );
    let helper_drop_report = verify_source(&GateConfig {
        source_path: helper_drop_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("helper drop-then-lock check must run");
    assert!(
        helper_drop_report.passed(),
        "drop-then-lock helper must not trigger false inversion: {:?}",
        helper_drop_report.findings
    );

    // 6. `&dyn Fn()` callback with an `IndirectCall` lock summary must participate
    //    in cycle detection just like a raw function pointer.
    let dyn_lock_src = write_file(
        &dir,
        "dyn_lock_inv.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn path_ab(a: &LockA, b: &LockB) {
    let _ga = a.lock();
    let _gb = b.lock();
}

pub fn path_ba_via_dyn(b: &LockB, cb: &dyn Fn()) {
    let _gb = b.lock();
    cb();
}
"#,
    );
    let dyn_lock_sum = write_file(
        &dir,
        "dyn_lock_summaries.tsv",
        "IndirectCall\t*\tlock:LockA\n",
    );
    let dyn_lock_report = verify_source(&GateConfig {
        source_path: dyn_lock_src,
        package: "fos-nucleus-lock".into(),
        summaries_tsv_path: Some(dyn_lock_sum),
        ..GateConfig::default()
    })
    .expect("dyn Fn indirect lock inversion must run");
    assert!(
        dyn_lock_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockOrderInversion),
        "expected LockOrderInversion via dyn Fn summary: {:?}",
        dyn_lock_report.findings
    );

    // 7. Passing a held guard by move through a statically resolved local function pointer
    //    must transfer ownership cleanly (no false LockNotReleased or false inversion) while
    //    still catching leaks inside the resolved indirect target.
    let indirect_handoff_src = write_file(
        &dir,
        "indirect_handoff.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

fn release_then_lock_b(ga: Guard<'_, LockA>, b: &LockB) {
    drop(ga);
    let _gb = b.lock();
}

pub fn legal_ba(a: &LockA, b: &LockB) {
    let _gb = b.lock();
    let _ga = a.lock();
}

pub fn legal_indirect_handoff(a: &LockA, b: &LockB) {
    let handoff: fn(Guard<'_, LockA>, &LockB) = release_then_lock_b;
    let ga = a.lock();
    handoff(ga, b);
    let _gb = b.lock();
}
"#,
    );
    let indirect_handoff_report = verify_source(&GateConfig {
        source_path: indirect_handoff_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("indirect guard handoff check must run");
    assert!(
        indirect_handoff_report.passed(),
        "statically resolved indirect guard handoff must not report false leak/inversion: {:?}",
        indirect_handoff_report.findings
    );

    let indirect_leak_src = write_file(
        &dir,
        "indirect_leak.rs",
        r#"
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

fn consume_and_leak(g: Guard<'_, LockA>) {
    core::mem::forget(g);
}

pub fn leaks_via_indirect(a: &LockA) {
    let leaker: fn(Guard<'_, LockA>) = consume_and_leak;
    let ga = a.lock();
    leaker(ga);
}
"#,
    );
    let indirect_leak_report = verify_source(&GateConfig {
        source_path: indirect_leak_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("indirect guard leak check must run");
    let leak_findings: Vec<_> = indirect_leak_report
        .findings
        .iter()
        .filter(|f| f.rule == Rule::LockNotReleased)
        .collect();
    assert_eq!(
        leak_findings.len(),
        1,
        "indirect guard leak must report exactly the callee leak (not a duplicate caller leak): {:?}",
        indirect_leak_report.findings
    );
    assert!(
        leak_findings[0]
            .owner
            .contains("leaks_via_indirect->consume_and_leak"),
        "expected callee leak owner: {:?}",
        leak_findings[0]
    );

    // 8. Regressions for field projections, Box deref moves, move-capturing closures,
    //    closure value parameters, and opaque function pointers receiving moved guards.
    let field_and_closure_leaks_src = write_file(
        &dir,
        "field_and_closure_leaks.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn tuple_field_leak(a: &LockA) {
    let pair = (a.lock(), 42u32);
    core::mem::forget(pair.0);
}

pub fn option_unpack_leak(a: &LockA) {
    let opt = Some(a.lock());
    if let Some(g) = opt {
        core::mem::forget(g);
    }
}

pub fn box_deref_leak(a: &LockA) {
    let b = Box::new(a.lock());
    core::mem::forget(*b);
}

pub fn closure_capture_leak(a: &LockA) {
    let g = a.lock();
    let f = move || {
        core::mem::forget(g);
    };
    f();
}

pub fn closure_capture_forgotten(a: &LockA) {
    let g = a.lock();
    let f = move || {
        drop(g);
    };
    core::mem::forget(f);
}

pub fn closure_param_leak(a: &LockA) {
    let g = a.lock();
    let f = |guard: Guard<'_, LockA>| {
        core::mem::forget(guard);
    };
    f(g);
}

pub fn opaque_fn_ptr_leak(a: &LockA, cb: fn(Guard<'_, LockA>)) {
    let g = a.lock();
    cb(g);
}
"#,
    );
    let fc_leaks_rep = verify_source(&GateConfig {
        source_path: field_and_closure_leaks_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("field and closure lock leak check must run");
    for owner in [
        "tuple_field_leak",
        "option_unpack_leak",
        "box_deref_leak",
        "closure_capture_leak",
        "closure_capture_forgotten",
        "closure_param_leak",
        "opaque_fn_ptr_leak",
    ] {
        assert!(
            fc_leaks_rep
                .findings
                .iter()
                .any(|f| f.rule == Rule::LockNotReleased && f.owner.contains(owner)),
            "expected LockNotReleased in `{owner}`: {:?}",
            fc_leaks_rep.findings
        );
    }

    let field_and_closure_clean_src = write_file(
        &dir,
        "field_and_closure_clean.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn tuple_two_guards_clean(a: &LockA, b: &LockB) {
    let pair = (a.lock(), b.lock());
    drop(pair.0);
}

pub fn option_unpack_clean(a: &LockA) {
    let opt = Some(a.lock());
    if let Some(g) = opt {
        drop(g);
    }
}

pub fn closure_capture_clean(a: &LockA) {
    let g = a.lock();
    let f = move || {
        drop(g);
    };
    f();
}

pub fn closure_param_clean(a: &LockA) {
    let g = a.lock();
    let f = |guard: Guard<'_, LockA>| {
        drop(guard);
    };
    f(g);
}

fn with_guard<F: FnOnce(Guard<'_, LockA>)>(a: &LockA, f: F) {
    f(a.lock());
}

pub fn generic_raii_clean(a: &LockA) {
    with_guard(a, |g| drop(g));
}
"#,
    );
    let fc_clean_rep = verify_source(&GateConfig {
        source_path: field_and_closure_clean_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("field and closure clean lock check must run");
    assert!(
        fc_clean_rep.passed(),
        "clean field/closure/generic guard releases must not false-positive: {:?}",
        fc_clean_rep.findings
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compiler_and_dependency_digest_changes_invalidate_receipt_and_yield_points_are_counted() {
    let dir = scratch_dir("receipt");
    let src = write_file(
        &dir,
        "loop_subject.rs",
        r#"
pub fn helper(n: u32) -> u32 {
    let mut acc = 0u32;
    let mut i = 0u32;
    while i < n {
        acc = acc.wrapping_add(i);
        i += 1;
    }
    acc
}
"#,
    );
    let base_cfg = GateConfig {
        source_path: src,
        package: "fos-service-demo".into(),
        compiler_tag: "nightly-2026-08-31-a".into(),
        deps_digest: "deps-v1".into(),
        proof_digest: "proof-v1".into(),
        ..GateConfig::default()
    };
    let r1 = verify_source(&base_cfg).expect("base run");
    assert!(r1.passed());
    assert!(
        r1.yield_points >= 1,
        "loop back-edge should count as yield point"
    );

    // Identical rerun with expected receipt passes.
    let r_same = verify_source(&GateConfig {
        expected_receipt: Some(r1.receipt.clone()),
        ..base_cfg.clone()
    })
    .expect("identical rerun");
    assert!(r_same.passed());
    assert_eq!(r_same.receipt, r1.receipt);

    // Changed compiler tag invalidates receipt even on the identical source tree.
    let r_compiler = verify_source(&GateConfig {
        compiler_tag: "nightly-2026-08-31-b".into(),
        expected_receipt: Some(r1.receipt.clone()),
        ..base_cfg.clone()
    })
    .expect("changed compiler rerun");
    assert!(
        r_compiler
            .findings
            .iter()
            .any(|f| f.rule == Rule::StaleReceipt),
        "changed compiler tag must invalidate receipt"
    );

    // Changed deps digest invalidates receipt.
    let r_deps = verify_source(&GateConfig {
        deps_digest: "deps-v2".into(),
        expected_receipt: Some(r1.receipt.clone()),
        ..base_cfg
    })
    .expect("changed deps rerun");
    assert!(
        r_deps.findings.iter().any(|f| f.rule == Rule::StaleReceipt),
        "changed deps digest must invalidate receipt"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn forbid_unsafe_macro_and_non_drop_unwind_leak_and_asm_summary_are_verified() {
    let dir = scratch_dir("extra");
    let allow = write_file(&dir, "unsafe-crates.toml", ADMITTED_ALLOWLIST);

    // 1. Even when `#![forbid(unsafe_code)]` aborts rustc before MIR emission,
    //    `fos-mir-gate` still emits `HiddenUnsafe` with owner + macro + spans.
    let forbid_src = write_file(
        &dir,
        "forbid_macro.rs",
        r#"#![forbid(unsafe_code)]

macro_rules! hidden_unsafe {
    ($p:expr) => {
        unsafe { core::ptr::read_volatile($p) }
    };
}

pub fn forbidden_caller(x: &u8) -> u8 {
    let p: *const u8 = x;
    hidden_unsafe!(p)
}
"#,
    );
    let forbid_report = verify_source(&GateConfig {
        source_path: forbid_src,
        package: "fos-service-demo".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow.clone()),
        ..GateConfig::default()
    })
    .expect("forbid(unsafe_code) macro expansion must still report HiddenUnsafe");
    assert!(!forbid_report.passed());
    assert!(
        forbid_report.findings.iter().any(|f| {
            f.rule == Rule::HiddenUnsafe
                && f.owner == "forbidden_caller"
                && f.detail.contains("macro=hidden_unsafe!")
                && f.detail.contains("ledger=disallowed_target")
        }),
        "expected HiddenUnsafe on #![forbid(unsafe_code)] macro: {:?}",
        forbid_report.findings
    );

    // 2. Non-Drop lock guard leaks on early error return and unwind paths.
    let raw_guard_src = write_file(
        &dir,
        "raw_guard.rs",
        r#"
pub struct RawLock;
pub struct RawGuard;
impl RawLock {
    pub fn lock(&self) -> RawGuard { RawGuard }
}
fn might_panic(v: u8) -> u8 {
    if v == 0 { panic!("boom"); }
    v
}
pub fn leaks_on_unwind(l: &RawLock, v: u8) -> u8 {
    let g = l.lock();
    let out = might_panic(v);
    drop(g);
    out
}
"#,
    );
    let raw_report = verify_source(&GateConfig {
        source_path: raw_guard_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("non-Drop guard unwind check must run");
    assert!(
        raw_report.findings.iter().any(|f| {
            f.rule == Rule::LockNotReleased
                && f.owner == "leaks_on_unwind"
                && f.detail.contains("lock=RawLock")
                && f.detail.contains("path=unwind")
        }),
        "expected unwind LockNotReleased for non-Drop guard: {:?}",
        raw_report.findings
    );

    // 3. InlineAsm fails closed without a summary and passes when explicitly summarized.
    let asm_src = write_file(
        &dir,
        "asm_subject.rs",
        r#"pub fn nop_barrier() {
    // SAFETY: SITE-ASM-001: `nop` changes nothing.
    unsafe { core::arch::asm!("nop") };
}
"#,
    );
    let asm_ledger = write_file(
        &dir,
        "asm_ledger.toml",
        r#"
schema = 1

[[sites]]
id = "SITE-ASM-001"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "subject"
path = "asm_subject.rs"
"#,
    );
    let asm_summary = write_file(&dir, "asm_summaries.tsv", "InlineAsm\tinline_asm\tnone\n");
    let asm_pass = verify_source(&GateConfig {
        source_path: asm_src,
        package: "fos-frame-mm".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow),
        unsafe_ledger_path: Some(asm_ledger),
        summaries_tsv_path: Some(asm_summary),
        ..GateConfig::default()
    })
    .expect("explicit InlineAsm summary must run");
    assert!(
        asm_pass.passed(),
        "explicit InlineAsm summary should pass: {:?}",
        asm_pass.findings
    );

    // 4. Diagnostic JSON parser enforces RFC 8259 control/number rules and linear UTF-8 parsing.
    assert_eq!(
        fos_mir_gate::json::parse(r#""café \uD83D\uDE00""#).expect("utf8 + surrogate"),
        fos_mir_gate::json::Value::Str("café 😀".into())
    );

    // 5. Regressions (MIR-2 diverging call unwind + MIR-10 forbid(unsafe_code) on ledgered site):
    //    - A direct diverging call (`fail() -> !`) must still follow `unwind: bbN` and report
    //      `LockNotReleased (path=unwind)` on a non-Drop guard.
    //    - `#![forbid(unsafe_code)]` aborting compilation on an admitted + ledgered site must
    //      return `Err(CompilationFailed)`, NEVER `passed` with 0 functions.
    let div_unwind_src = write_file(
        &dir,
        "diverging_unwind.rs",
        r#"
pub struct RawLock;
pub struct RawGuard;
impl RawLock {
    pub fn lock(&self) -> RawGuard { RawGuard }
    pub fn unlock(&self, _g: RawGuard) {}
}
#[inline(never)]
fn fail_now() -> ! { panic!("boom") }
pub fn leaks_on_diverging_call(l: &RawLock, flag: bool) {
    let g = l.lock();
    if flag {
        fail_now();
    }
    l.unlock(g);
}
"#,
    );
    let div_rep = verify_source(&GateConfig {
        source_path: div_unwind_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("diverging unwind check must run");
    assert!(
        div_rep.findings.iter().any(|f| {
            f.rule == Rule::LockNotReleased
                && f.owner == "leaks_on_diverging_call"
                && f.detail.contains("path=unwind")
        }),
        "expected unwind LockNotReleased across diverging call: {:?}",
        div_rep.findings
    );

    let forbid_ledgered_src = write_file(
        &dir,
        "forbid_ledgered.rs",
        r#"#![forbid(unsafe_code)]
pub fn ok(p: *const u8) -> u8 {
    let _: u32 = "type_error_aborts_before_mir";
    // SAFETY: SITE-FORBID-001: never compiled to the end.
    unsafe { core::ptr::read_volatile(p) }
}
"#,
    );
    let forbid_ledger = write_file(
        &dir,
        "forbid_ledger.toml",
        r#"
schema = 1
[[sites]]
id = "SITE-FORBID-001"
package = "fos-frame-mm"
target_kind = "lib"
target_name = "subject"
path = "forbid_ledgered.rs"
"#,
    );
    let allow2 = write_file(
        &dir,
        "unsafe_crates2.toml",
        "schema = 1\n[[crates]]\npackage = \"fos-frame-mm\"\ntarget_kind = \"lib\"\ntarget_name = \"subject\"\n",
    );
    let forbid_res = verify_source(&GateConfig {
        source_path: forbid_ledgered_src,
        package: "fos-frame-mm".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow2),
        unsafe_ledger_path: Some(forbid_ledger),
        ..GateConfig::default()
    });
    assert!(
        matches!(forbid_res, Err(ref u) if u.reason == "CompilationFailed"),
        "aborted #![forbid(unsafe_code)] compile on ledgered site must return CompilationFailed, got: {forbid_res:?}"
    );
    assert!(fos_mir_gate::json::parse("\"raw\nctl\"").is_err());
    assert!(fos_mir_gate::json::parse("01").is_err());
    assert!(fos_mir_gate::json::parse("1.").is_err());
    assert!(fos_mir_gate::json::parse("1e+").is_err());
    assert!(fos_mir_gate::json::parse("1e999").is_err());
    assert!(fos_mir_gate::json::parse("\x0c{}").is_err());

    let _ = fs::remove_dir_all(&dir);
    wave2_nested_macros_and_strict_json_fail_closed_on_hidden_unsafe();
    wave2_const_fn_pointers_and_impl_methods_and_asm_labels_fail_closed();
    wave2_guard_ref_aliasing_budget_recursive_closure_and_header_regressions();
}

fn wave2_nested_macros_and_strict_json_fail_closed_on_hidden_unsafe() {
    let dir = scratch_dir("wave2-macros");
    // 36 distinct nested macros produce rustc JSON expansion depth > 75 (> old 64 limit).
    let mut src_body = String::from("macro_rules! m0 { ($e:expr) => { unsafe { $e } }; }\n");
    for i in 1..=36 {
        let prev = i - 1;
        src_body.push_str(&format!(
            "macro_rules! m{i} {{ ($e:expr) => {{ m{prev}!($e) }}; }}\n"
        ));
    }
    src_body.push_str("pub fn deep_unsafe(p: *const u8) -> u8 { m36!(*p) }\n");
    let src = write_file(&dir, "deep_macros.rs", &src_body);
    let rep = verify_source(&GateConfig {
        source_path: src,
        package: "fos-nucleus-core".into(),
        ..GateConfig::default()
    })
    .expect("deep macro crate must analyze");
    assert!(
        rep.findings.iter().any(|f| f.rule == Rule::HiddenUnsafe),
        "36-level nested macro unsafe must be caught as HiddenUnsafe: {:?}",
        rep.findings
    );

    // Negative control: malformed `{...` diagnostic JSON fails closed in strict parser.
    assert!(
        fos_mir_gate::mir::parse_unsafe_diagnostics_with_prefix_strict("{broken json", "").is_err()
    );

    let _ = fs::remove_dir_all(&dir);
}

fn wave2_const_fn_pointers_and_impl_methods_and_asm_labels_fail_closed() {
    let dir = scratch_dir("wave2-const-impl-asm");

    // 1. Direct `const` fn pointer & copied `const` FFI pointer must fail closed.
    let const_src = write_file(
        &dir,
        "const_fn_ptr.rs",
        r#"
const YIELD: fn() = std::thread::yield_now;
pub fn escape_const() {
    YIELD();
}
unsafe extern "C" {
    fn hidden_ffi();
}
const F: unsafe extern "C" fn() = hidden_ffi;
pub fn call_const_ffi() {
    let f = F;
    // SAFETY: SITE-CONST-FFI: test fixture.
    unsafe { f(); }
}
"#,
    );
    let const_rep = verify_source(&GateConfig {
        source_path: const_src,
        package: "fos-nucleus-core".into(),
        ..GateConfig::default()
    })
    .expect("const fn ptr fixture must run");
    assert!(
        const_rep.findings.iter().any(|f| {
            f.rule == Rule::UnresolvedOpaqueEdge
                && f.owner == "escape_const"
                && f.detail.contains("kind=IndirectCall")
        }),
        "const fn pointer call must emit IndirectCall UnresolvedOpaqueEdge: {:?}",
        const_rep.findings
    );
    assert!(
        const_rep.findings.iter().any(|f| {
            f.rule == Rule::UnresolvedOpaqueEdge
                && f.owner == "call_const_ffi"
                && f.detail.contains("kind=FfiCall")
        }),
        "copied const extern \"C\" fn pointer must emit FfiCall UnresolvedOpaqueEdge: {:?}",
        const_rep.findings
    );

    // 2. Inherent & trait `impl` methods must resolve interprocedurally for IRQ, lock order, and leaks.
    let impl_src = write_file(
        &dir,
        "impl_methods.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub struct Driver;
impl Driver {
    pub fn alloc_in_method(&self) {
        let _ = Vec::<u8>::with_capacity(64);
    }
    pub fn take_b(&self, b: &LockB) {
        let _gb = b.lock();
    }
}
pub trait Runner {
    fn leak_a(&self, a: &LockA);
}
impl Runner for Driver {
    fn leak_a(&self, a: &LockA) {
        let g = a.lock();
        core::mem::forget(g);
    }
}
pub fn irq_handler(d: &Driver) {
    d.alloc_in_method();
}
pub fn ab_via_method(a: &LockA, b: &LockB, d: &Driver) {
    let _ga = a.lock();
    d.take_b(b);
}
pub fn ba_direct(a: &LockA, b: &LockB) {
    let _gb = b.lock();
    let _ga = a.lock();
}
pub fn trigger_trait_leak(a: &LockA, d: &Driver) {
    <Driver as Runner>::leak_a(d, a);
}
"#,
    );
    let impl_rep = verify_source(&GateConfig {
        source_path: impl_src,
        package: "fos-nucleus-core".into(),
        irq_entries: vec!["irq_handler".into()],
        ..GateConfig::default()
    })
    .expect("impl method fixture must run");
    assert!(
        impl_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::IrqAllocation && f.owner.contains("irq_handler")),
        "inherent impl method called from IRQ must emit IrqAllocation: {:?}",
        impl_rep.findings
    );
    assert!(
        impl_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockOrderInversion),
        "inherent impl method taking LockB under LockA must emit LockOrderInversion: {:?}",
        impl_rep.findings
    );
    assert!(
        impl_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockNotReleased),
        "trait impl method leaking guard must emit LockNotReleased: {:?}",
        impl_rep.findings
    );

    // 3. `asm!(..., label { ... })` must remain an InlineAsm terminator and preserve CFG lock paths.
    let asm_src = write_file(
        &dir,
        "asm_label.rs",
        r#"
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn asm_label_bypass(a: &LockA) {
    let g = a.lock();
    // SAFETY: SITE-ASM-LBL: test fixture.
    unsafe { core::arch::asm!("/* {} */", label {}); }
    core::mem::forget(g);
}
"#,
    );
    let asm_rep = verify_source(&GateConfig {
        source_path: asm_src,
        package: "fos-nucleus-core".into(),
        ..GateConfig::default()
    })
    .expect("asm label fixture must run");
    assert!(
        asm_rep.findings.iter().any(|f| {
            f.rule == Rule::UnresolvedOpaqueEdge && f.detail.contains("kind=InlineAsm")
        }),
        "asm! with label must emit InlineAsm UnresolvedOpaqueEdge: {:?}",
        asm_rep.findings
    );
    assert!(
        asm_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockNotReleased && f.owner == "asm_label_bypass"),
        "asm! with label must not truncate CFG before core::mem::forget(g): {:?}",
        asm_rep.findings
    );

    let _ = fs::remove_dir_all(&dir);
}

fn wave2_guard_ref_aliasing_budget_recursive_closure_and_header_regressions() {
    let dir = scratch_dir("wave2-locks-misc");

    // 1. Positive control: clean Option::take + drop and clean Rc::clone + drop pass.
    let clean_ref_src = write_file(
        &dir,
        "clean_ref_guards.rs",
        r#"
use std::rc::Rc;
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn clean_option_take(a: &LockA) {
    let mut s = Some(a.lock());
    if let Some(g) = s.take() {
        drop(g);
    }
}
pub fn clean_rc_clone(a: &LockA) {
    let r = Rc::new(a.lock());
    let r2 = Rc::clone(&r);
    drop(r2);
    drop(r);
}
"#,
    );
    let clean_rep = verify_source(&GateConfig {
        source_path: clean_ref_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("clean ref guard fixture must run");
    assert!(
        clean_rep.passed(),
        "clean Option::take and Rc::clone must not false-positive: {:?}",
        clean_rep.findings
    );

    // 2. Negative controls: Option::take leak, Rc::clone leak, Option::take inversion,
    //    non-guard MoveLocal budget bypass, recursive closure self-deadlock, and P<'('/P<')'> headers.
    let bad_src = write_file(
        &dir,
        "bad_ref_and_misc.rs",
        r#"
use std::rc::Rc;
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }

pub fn leak_opt_take(a: &LockA) {
    let mut s = Some(a.lock());
    if let Some(g) = s.take() {
        core::mem::forget(g);
    }
}
pub fn leak_rc_clone(a: &LockA) {
    let r = Rc::new(a.lock());
    let r2 = Rc::clone(&r);
    core::mem::forget(r2);
}
pub fn inv_opt_take(a: &LockA, b: &LockB) {
    let mut s = Some(a.lock());
    let held = s.take();
    drop(s);
    let _gb = b.lock();
    drop(held);
}
pub fn ba_order(a: &LockA, b: &LockB) {
    let _gb = b.lock();
    let _ga = a.lock();
}
struct Tok;
fn eat(_: Tok) {}
pub fn many_non_guard_moves_then_leak(flag: bool, mask: u32, a: &LockA) {
    if flag {
        let (t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11) =
            (Tok, Tok, Tok, Tok, Tok, Tok, Tok, Tok, Tok, Tok, Tok, Tok);
        if mask & 1 != 0 { eat(t0); }
        if mask & 2 != 0 { eat(t1); }
        if mask & 4 != 0 { eat(t2); }
        if mask & 8 != 0 { eat(t3); }
        if mask & 16 != 0 { eat(t4); }
        if mask & 32 != 0 { eat(t5); }
        if mask & 64 != 0 { eat(t6); }
        if mask & 128 != 0 { eat(t7); }
        if mask & 256 != 0 { eat(t8); }
        if mask & 512 != 0 { eat(t9); }
        if mask & 1024 != 0 { eat(t10); }
        if mask & 2048 != 0 { eat(t11); }
    } else {
        let g = a.lock();
        core::mem::forget(g);
    }
}
pub fn self_deadlock_via_closure(a: &LockA, n: usize) {
    let _g = (|| a.lock())();
    if n > 0 {
        self_deadlock_via_closure(a, n - 1);
    }
}
pub struct P<const C: char>;
pub fn header_char_open(_x: P<'('>) {}
pub fn header_char_close(_x: P<')'>, a: &LockA) {
    let g = a.lock();
    core::mem::forget(g);
}
"#,
    );
    let bad_rep = verify_source(&GateConfig {
        source_path: bad_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("bad ref/budget/header fixture must run");
    for fn_name in [
        "leak_opt_take",
        "leak_rc_clone",
        "many_non_guard_moves_then_leak",
        "header_char_close",
    ] {
        assert!(
            bad_rep
                .findings
                .iter()
                .any(|f| f.rule == Rule::LockNotReleased && f.owner == fn_name),
            "expected LockNotReleased in {fn_name}: {:?}",
            bad_rep.findings
        );
    }
    assert!(
        bad_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockOrderInversion
                && f.detail.contains("LockA")
                && f.detail.contains("LockB")),
        "expected LockA<->LockB inversion via Option::take: {:?}",
        bad_rep.findings
    );
    assert!(
        bad_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockOrderInversion
                && f.detail.contains("self_deadlock_via_closure")),
        "expected recursive self-deadlock via closure: {:?}",
        bad_rep.findings
    );

    // 3. Receipt binds edition and non-unsafe submodule source bytes, and relative
    //    subdirectory spans (`sub/mod.rs:2:1:`) keep their directory separator intact (C-06).
    let sub_dir = dir.join("receipt_sub");
    fs::create_dir_all(sub_dir.join("sub")).expect("mkdir sub_dir/sub");
    write_file(
        &sub_dir.join("sub"),
        "mod.rs",
        r#"
pub struct Driver;
pub trait Runner {
    fn alloc_trait() -> Vec<u8>;
}
impl Driver {
    pub fn alloc_static() -> Vec<u8> {
        let mut v = Vec::new();
        v.push(1);
        v
    }
}
impl Runner for Driver {
    fn alloc_trait() -> Vec<u8> {
        let mut v = Vec::new();
        v.push(2);
        v
    }
}
"#,
    );
    let sub_irq_src = write_file(
        &sub_dir,
        "sub_irq.rs",
        r#"
mod sub;
use sub::Runner;
pub fn irq_sub_entry() {
    let _a = sub::Driver::alloc_static();
    let _b = <sub::Driver as Runner>::alloc_trait();
}
"#,
    );
    let sub_irq_rep = verify_source(&GateConfig {
        source_path: sub_irq_src,
        package: "fos-frame-sub".into(),
        irq_entries: vec!["irq_sub_entry".into()],
        ..GateConfig::default()
    })
    .expect("subdir impl irq fixture must run");
    assert!(
        sub_irq_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::IrqAllocation && f.detail.contains("alloc_static")),
        "C-06: expected IrqAllocation through sub::Driver::alloc_static: {:?}",
        sub_irq_rep.findings
    );
    assert!(
        sub_irq_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::IrqAllocation && f.detail.contains("alloc_trait")),
        "C-06: expected IrqAllocation through <sub::Driver as Runner>::alloc_trait: {:?}",
        sub_irq_rep.findings
    );

    // 4. Wave 17 `#15`: spanless `unsafe_code` JSON diagnostics never silently drop,
    //    non-array `spans` fails closed, and coroutine `yield(...) -> [resume: bbN, ...]`
    //    preserves CFG reachability across `.await` and `coroutine_drop` cancellation.
    let empty_spans_json =
        r#"{"code":{"code":"unsafe_code"},"level":"warning","message":"unsafe op","spans":[]}"#;
    let missing_spans_json =
        r#"{"code":{"code":"unsafe_code"},"level":"warning","message":"unsafe op"}"#;
    let bad_spans_json =
        r#"{"code":{"code":"unsafe_code"},"level":"warning","message":"unsafe op","spans":42}"#;
    let empty_diags =
        fos_mir_gate::mir::parse_unsafe_diagnostics_with_prefix_strict(empty_spans_json, "")
            .expect("empty spans must emit unknown span diagnostic");
    assert_eq!(empty_diags.len(), 1);
    assert_eq!(empty_diags[0].expanded_span.file, "<unknown>");
    let missing_diags =
        fos_mir_gate::mir::parse_unsafe_diagnostics_with_prefix_strict(missing_spans_json, "")
            .expect("missing spans must emit unknown span diagnostic");
    assert_eq!(missing_diags.len(), 1);
    assert!(
        fos_mir_gate::mir::parse_unsafe_diagnostics_with_prefix_strict(bad_spans_json, "").is_err(),
        "non-array spans must fail closed"
    );
    let spanless_analysis = fos_mir_gate::analysis::run_analysis(
        &fos_mir_gate::analysis::AnalysisInput {
            package: "fos-frame-mm".into(),
            target_kind: "lib".into(),
            target_name: "subject".into(),
            edition: "2024".into(),
            irq_entries: Vec::new(),
            compiler_version: "rustc-test".into(),
            compiler_tag: "pinned".into(),
            deps_digest: "none".into(),
            proof_digest: "none".into(),
            source_bytes: vec![("lib.rs".into(), b"pub fn ok() {}\n".to_vec())],
            registry_bytes: Vec::new(),
            expected_receipt: None,
        },
        &fos_mir_gate::ledger::PolicyInputs::default(),
        &empty_diags,
        &[],
    );
    assert!(
        spanless_analysis
            .findings
            .iter()
            .any(|f| f.rule == Rule::HiddenUnsafe && f.span == "<unknown>"),
        "spanless unsafe_code diagnostic must fail closed as HiddenUnsafe: {:?}",
        spanless_analysis.findings
    );

    let async_clean_src = write_file(
        &dir,
        "async_clean.rs",
        r#"
pub struct LockA;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
async fn step() {}
pub async fn clean_across_await(a: &LockA) {
    let g = a.lock();
    step().await;
    drop(g);
}
"#,
    );
    let async_clean_rep = verify_source(&GateConfig {
        source_path: async_clean_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("clean async fixture must run");
    assert!(
        async_clean_rep.passed(),
        "clean async Drop guard across .await must pass: {:?}",
        async_clean_rep.findings
    );

    let async_bad_src = write_file(
        &dir,
        "async_bad.rs",
        r#"
pub struct LockA;
pub struct LockB;
pub struct Guard<'a, T>(&'a T);
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {}
}
impl LockA { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
impl LockB { pub fn lock(&self) -> Guard<'_, Self> { Guard(self) } }
pub struct RawLock;
pub struct RawGuard;
impl RawLock {
    pub fn lock(&self) -> RawGuard { RawGuard }
    pub fn unlock(&self, _g: RawGuard) {}
}
async fn step() {}
pub async fn leak_after_await(a: &LockA) {
    let g = a.lock();
    step().await;
    core::mem::forget(g);
}
pub async fn inversion_after_await(a: &LockA, b: &LockB) {
    let _ga = a.lock();
    step().await;
    let _gb = b.lock();
}
pub fn ba_order_sync(a: &LockA, b: &LockB) {
    let _gb = b.lock();
    let _ga = a.lock();
}
pub async fn cancel_leaks_raw_guard(r: &RawLock) {
    let g = r.lock();
    step().await;
    r.unlock(g);
}
"#,
    );
    let async_bad_rep = verify_source(&GateConfig {
        source_path: async_bad_src,
        package: "fos-nucleus-lock".into(),
        ..GateConfig::default()
    })
    .expect("bad async fixture must run");
    assert!(
        async_bad_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockNotReleased && f.owner.contains("leak_after_await")),
        "yield CFG must catch LockNotReleased after .await: {:?}",
        async_bad_rep.findings
    );
    assert!(
        async_bad_rep.findings.iter().any(|f| {
            f.rule == Rule::LockOrderInversion
                && f.detail.contains("LockA")
                && f.detail.contains("LockB")
        }),
        "yield CFG must catch LockOrderInversion after .await: {:?}",
        async_bad_rep.findings
    );
    assert!(
        async_bad_rep
            .findings
            .iter()
            .any(|f| f.rule == Rule::LockNotReleased && f.owner.contains("cancel_leaks_raw_guard")),
        "yield drop/coroutine_drop CFG must catch non-Drop guard leak on async cancellation: {:?}",
        async_bad_rep.findings
    );

    write_file(
        &sub_dir,
        "sub.rs",
        "pub const X: u64 = 1;\npub fn v() -> u64 { X }\n",
    );
    let root_src = write_file(
        &sub_dir,
        "lib.rs",
        "mod sub;\npub fn f() -> u64 { sub::v() }\n",
    );
    let r_2024 = verify_source(&GateConfig {
        source_path: root_src.clone(),
        edition: "2024".into(),
        ..GateConfig::default()
    })
    .expect("edition 2024 run");
    let r_2021 = verify_source(&GateConfig {
        source_path: root_src.clone(),
        edition: "2021".into(),
        ..GateConfig::default()
    })
    .expect("edition 2021 run");
    assert_ne!(
        r_2024.receipt, r_2021.receipt,
        "edition change must alter receipt"
    );
    write_file(
        &sub_dir,
        "sub.rs",
        "pub const X: u64 = 2;\npub fn v() -> u64 { X }\n",
    );
    let r_sub_changed = verify_source(&GateConfig {
        source_path: root_src,
        edition: "2024".into(),
        ..GateConfig::default()
    })
    .expect("modified submodule run");
    assert_ne!(
        r_2024.receipt, r_sub_changed.receipt,
        "non-unsafe submodule edit must alter receipt"
    );

    let _ = fs::remove_dir_all(&dir);
}
