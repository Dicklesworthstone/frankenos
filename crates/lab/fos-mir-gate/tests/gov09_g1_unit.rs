//! Focused unit & pinned-rustc integration controls for GOV.09 G1
//! (`fos-zw9`, `fos-1w3`, `fos-s65`, `fos-3x0u9`).
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fos_mir_gate::analysis::Rule;
use fos_mir_gate::ledger::AccessKind;
use fos_mir_gate::{GateConfig, verify_source};

static G1_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let base = std::env::var_os("BIG_SCRATCH")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let pid = std::process::id();
    let seq = G1_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("fos-mir-g1-unit-{label}-{pid}-{seq}"));
    fs::create_dir_all(&dir).expect("create G1 unit scratch dir");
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
package = "fos-frame-sync"
target_kind = "lib"
target_name = "subject"
category = "privileged"
reason = "Frame synchronization boundary"

[[crates]]
package = "fos-seam-hosted-ffi"
target_kind = "lib"
target_name = "subject"
category = "hosted-dev"
reason = "Hosted OS FFI boundary"
"#;

#[test]
fn zw9_emits_conservative_conflict_ranges_for_atomics_unsafecell_volatile_and_opaque_ops() {
    let dir = scratch_dir("zw9");
    let allow = write_file(&dir, "unsafe-crates.toml", ADMITTED_ALLOWLIST);
    let ledger = write_file(
        &dir,
        "unsafe_ledger.toml",
        r#"
schema = 1

[[sites]]
id = "SITE-SYNC-001"
package = "fos-frame-sync"
target_kind = "lib"
target_name = "subject"
path = "sync_ops.rs"

[[sites]]
id = "SITE-SYNC-002"
package = "fos-frame-sync"
target_kind = "lib"
target_name = "subject"
path = "sync_ops.rs"
"#,
    );
    let src = write_file(
        &dir,
        "sync_ops.rs",
        r#"use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering, fence};

pub fn publish_and_read(flag: &AtomicU64, cell: &UnsafeCell<u64>) -> u64 {
    let v = flag.load(Ordering::Acquire);
    flag.store(v.wrapping_add(1), Ordering::Release);
    let _old = flag.fetch_add(1, Ordering::AcqRel);
    fence(Ordering::SeqCst);
    let p = cell.get();
    // SAFETY: SITE-SYNC-001: `p` points into `cell`.
    unsafe { core::ptr::write_volatile(p, v) };
    // SAFETY: SITE-SYNC-002: as above.
    unsafe { core::ptr::read_volatile(p) }
}
"#,
    );
    let report = verify_source(&GateConfig {
        source_path: src,
        package: "fos-frame-sync".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow.clone()),
        unsafe_ledger_path: Some(ledger),
        ..GateConfig::default()
    })
    .expect("atomic/volatile conflict range extraction must run");
    assert!(
        report.passed(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert_eq!(report.conflict_ranges.len(), 7);
    assert_eq!(report.trace_events.len(), 7);

    let summary: Vec<(&str, &str, AccessKind, &str, bool)> = report
        .conflict_ranges
        .iter()
        .map(|c| {
            (
                c.kind.as_str(),
                c.ordering.as_str(),
                c.access,
                c.region.as_str(),
                c.conservative,
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("AtomicLoad", "Acquire", AccessKind::Read, "flag", false),
            ("AtomicStore", "Release", AccessKind::Write, "flag", false),
            ("AtomicRmw", "AcqRel", AccessKind::ReadWrite, "flag", false),
            ("AtomicFence", "SeqCst", AccessKind::ReadWrite, "*", true),
            (
                "UnsafeCellAccess",
                "None",
                AccessKind::ReadWrite,
                "cell",
                true
            ),
            ("VolatileWrite", "None", AccessKind::Write, "*", true),
            ("VolatileRead", "None", AccessKind::Read, "*", true),
        ]
    );

    // Opaque FFI without summary fails closed AND still emits a maximal conservative `*` ReadWrite conflict range.
    let ffi_src = write_file(
        &dir,
        "opaque_mem.rs",
        r#"// SAFETY: SITE-FFI-1: declared for the test.
unsafe extern "C" {
    fn mmio_kick();
}
pub fn kick_device() {
    // SAFETY: SITE-FFI-2: never called.
    unsafe { mmio_kick() };
}
"#,
    );
    let ffi_ledger = write_file(
        &dir,
        "ffi_ledger.toml",
        r#"
schema = 1

[[sites]]
id = "SITE-FFI-1"
package = "fos-seam-hosted-ffi"
target_kind = "lib"
target_name = "subject"
path = "opaque_mem.rs"

[[sites]]
id = "SITE-FFI-2"
package = "fos-seam-hosted-ffi"
target_kind = "lib"
target_name = "subject"
path = "opaque_mem.rs"
"#,
    );
    let ffi_fail = verify_source(&GateConfig {
        source_path: ffi_src.clone(),
        package: "fos-seam-hosted-ffi".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow.clone()),
        unsafe_ledger_path: Some(ffi_ledger.clone()),
        ..GateConfig::default()
    })
    .expect("unsummarized opaque FFI must run");
    assert!(
        ffi_fail
            .findings
            .iter()
            .any(|f| f.rule == Rule::UnresolvedOpaqueEdge),
        "expected unresolved opaque edge: {:?}",
        ffi_fail.findings
    );
    assert_eq!(ffi_fail.conflict_ranges.len(), 1);
    assert_eq!(ffi_fail.conflict_ranges[0].kind, "OpaqueFfi");
    assert_eq!(ffi_fail.conflict_ranges[0].region, "*");
    assert_eq!(ffi_fail.conflict_ranges[0].access, AccessKind::ReadWrite);
    assert!(ffi_fail.conflict_ranges[0].conservative);

    // Explicit conservative memory range summary (`mem:mmio_ring:write`) narrows region while keeping conservative=true.
    let sums = write_file(
        &dir,
        "summaries.tsv",
        "FfiCall\tmmio_kick\tmem:mmio_ring:write\n",
    );
    let ffi_ok = verify_source(&GateConfig {
        source_path: ffi_src,
        package: "fos-seam-hosted-ffi".into(),
        target_kind: "lib".into(),
        target_name: "subject".into(),
        unsafe_crates_path: Some(allow),
        unsafe_ledger_path: Some(ffi_ledger),
        summaries_tsv_path: Some(sums),
        ..GateConfig::default()
    })
    .expect("summarized opaque FFI must run");
    assert!(
        ffi_ok.passed(),
        "unexpected findings: {:?}",
        ffi_ok.findings
    );
    assert_eq!(ffi_ok.conflict_ranges.len(), 1);
    assert_eq!(ffi_ok.conflict_ranges[0].region, "mmio_ring");
    assert_eq!(ffi_ok.conflict_ranges[0].access, AccessKind::Write);
    assert!(ffi_ok.conflict_ranges[0].conservative);

    // Branched lock release must emit LockRelease on every CFG drop branch, and
    // `&dyn Fn()` must emit an `OpaqueIndirect` conservative conflict range.
    let branch_dyn_src = write_file(
        &dir,
        "branch_and_dyn.rs",
        r#"pub struct LockA;
pub struct Guard<'a>(&'a LockA);
impl Drop for Guard<'_> {
    fn drop(&mut self) {}
}
impl LockA {
    pub fn lock(&self) -> Guard<'_> { Guard(self) }
}

pub fn branched_release(a: &LockA, fail: bool) -> Result<(), ()> {
    let _g = a.lock();
    if fail {
        return Err(());
    }
    Ok(())
}

pub fn call_dyn(cb: &dyn Fn()) {
    cb();
}
"#,
    );
    let dyn_sums = write_file(
        &dir,
        "dyn_mem_summaries.tsv",
        "IndirectCall\t*\tmem:cb_state:rw\n",
    );
    let branch_dyn_report = verify_source(&GateConfig {
        source_path: branch_dyn_src,
        package: "fos-frame-sync".into(),
        summaries_tsv_path: Some(dyn_sums),
        ..GateConfig::default()
    })
    .expect("branched lock and dyn Fn conflict range extraction must run");
    assert!(
        branch_dyn_report.passed(),
        "unexpected findings: {:?}",
        branch_dyn_report.findings
    );
    let releases = branch_dyn_report
        .trace_events
        .iter()
        .filter(|e| e.func == "branched_release" && e.kind == "LockRelease" && e.region == "LockA")
        .count();
    assert_eq!(
        releases, 2,
        "both early-return and normal drop branches must emit LockRelease: {:?}",
        branch_dyn_report.trace_events
    );
    assert!(
        branch_dyn_report.conflict_ranges.iter().any(|c| {
            c.func == "call_dyn"
                && c.kind == "OpaqueIndirect"
                && c.region == "cb_state"
                && c.access == AccessKind::ReadWrite
                && c.conservative
        }),
        "expected OpaqueIndirect conflict range for &dyn Fn(): {:?}",
        branch_dyn_report.conflict_ranges
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn w3_compares_exported_traces_against_independent_annotations_and_rejects_ordering_defects() {
    let dir = scratch_dir("1w3");
    let good_src = write_file(
        &dir,
        "good_acquire.rs",
        r#"use core::sync::atomic::{AtomicU64, Ordering, fence};

pub fn consume(flag: &AtomicU64) -> u64 {
    let v = flag.load(Ordering::Acquire);
    fence(Ordering::SeqCst);
    v
}
"#,
    );
    let ann = write_file(
        &dir,
        "annotations.tsv",
        "# func\tkind\tordering\taccess\tregion\nconsume\tAtomicLoad\tAcquire\tRead\tflag\nconsume\tAtomicFence\tSeqCst\tReadWrite\t*\n",
    );

    // 1. Clean subject matches independent annotations and emits a deterministic receipt.
    let good_report = verify_source(&GateConfig {
        source_path: good_src,
        package: "fos-frame-sync".into(),
        expected_annotations_path: Some(ann.clone()),
        ..GateConfig::default()
    })
    .expect("clean trace annotation check must run");
    assert!(
        good_report.passed(),
        "clean annotated trace failed: {:?}",
        good_report.findings
    );

    // 2. Seeded weak-memory bug: Relaxed load where independent annotation requires Acquire.
    let relaxed_src = write_file(
        &dir,
        "bad_relaxed.rs",
        r#"use core::sync::atomic::{AtomicU64, Ordering, fence};

pub fn consume(flag: &AtomicU64) -> u64 {
    let v = flag.load(Ordering::Relaxed);
    fence(Ordering::SeqCst);
    v
}
"#,
    );
    let relaxed_report = verify_source(&GateConfig {
        source_path: relaxed_src.clone(),
        package: "fos-frame-sync".into(),
        expected_annotations_path: Some(ann.clone()),
        ..GateConfig::default()
    })
    .expect("relaxed ordering defect check must run");
    assert!(!relaxed_report.passed());
    assert!(
        relaxed_report.findings.iter().any(|f| {
            f.rule == Rule::TraceAnnotationMismatch
                && f.owner == "consume"
                && f.detail.contains("step=1_")
                && f.detail.contains("expected=AtomicLoad/Acquire/Read/flag")
                && f.detail.contains("observed=AtomicLoad/Relaxed/Read/flag")
        }),
        "missing expected Relaxed-vs-Acquire trace mismatch: {:?}",
        relaxed_report.findings
    );

    // 3. Receipt invalidation when ordering changes from Acquire -> Relaxed.
    let stale_report = verify_source(&GateConfig {
        source_path: relaxed_src,
        package: "fos-frame-sync".into(),
        expected_receipt: Some(good_report.receipt.clone()),
        ..GateConfig::default()
    })
    .expect("stale receipt check must run");
    assert!(
        stale_report
            .findings
            .iter()
            .any(|f| f.rule == Rule::StaleReceipt),
        "ordering change must invalidate receipt: {:?}",
        stale_report.findings
    );

    // 4. Dropped fence detected as missing expected event.
    let dropped_src = write_file(
        &dir,
        "dropped_fence.rs",
        r#"use core::sync::atomic::{AtomicU64, Ordering};

pub fn consume(flag: &AtomicU64) -> u64 {
    flag.load(Ordering::Acquire)
}
"#,
    );
    let dropped_report = verify_source(&GateConfig {
        source_path: dropped_src,
        package: "fos-frame-sync".into(),
        expected_annotations_path: Some(ann.clone()),
        ..GateConfig::default()
    })
    .expect("dropped fence check must run");
    assert!(
        dropped_report.findings.iter().any(|f| {
            f.rule == Rule::TraceAnnotationMismatch
                && f.detail
                    .contains("step=2_missing_expected=AtomicFence/SeqCst/ReadWrite/*")
        }),
        "missing expected dropped-fence mismatch: {:?}",
        dropped_report.findings
    );

    // 5. Extra unannotated atomic store detected as unexpected observed event.
    let extra_src = write_file(
        &dir,
        "extra_store.rs",
        r#"use core::sync::atomic::{AtomicU64, Ordering, fence};

pub fn consume(flag: &AtomicU64) -> u64 {
    let v = flag.load(Ordering::Acquire);
    fence(Ordering::SeqCst);
    flag.store(v, Ordering::Relaxed);
    v
}
"#,
    );
    let extra_report = verify_source(&GateConfig {
        source_path: extra_src,
        package: "fos-frame-sync".into(),
        expected_annotations_path: Some(ann),
        ..GateConfig::default()
    })
    .expect("extra store check must run");
    assert!(
        extra_report.findings.iter().any(|f| {
            f.rule == Rule::TraceAnnotationMismatch
                && f.detail
                    .contains("step=3_unexpected_observed=AtomicStore/Relaxed/Write/flag")
        }),
        "missing expected extra-store mismatch: {:?}",
        extra_report.findings
    );

    // 6. Empty (0-row) annotations TSV fails closed as unavailable/InvalidAnnotations.
    let empty_ann = write_file(&dir, "empty_ann.tsv", "# comment only\n\n");
    let err = verify_source(&GateConfig {
        source_path: dir.join("good_acquire.rs"),
        package: "fos-frame-sync".into(),
        expected_annotations_path: Some(empty_ann),
        ..GateConfig::default()
    })
    .expect_err("empty annotations must fail closed");
    assert_eq!(err.reason, "InvalidAnnotations");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn runtime_ordering_and_distinct_compare_exchange_outcomes_cannot_claim_acquire() {
    let dir = scratch_dir("ordering");
    let src = write_file(
        &dir,
        "ordering.rs",
        r#"use core::sync::atomic::{AtomicU64, Ordering};

pub fn conditional(flag: &AtomicU64, dynamic: Ordering, strict: bool) -> u64 {
    let ord = if strict { Ordering::Acquire } else { dynamic };
    flag.load(ord)
}

pub fn exchange(flag: &AtomicU64) {
    let _ = flag.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed);
}
"#,
    );
    let report = verify_source(&GateConfig {
        source_path: src,
        package: "fos-frame-sync".into(),
        ..GateConfig::default()
    })
    .expect("extract runtime and dual orderings");
    assert!(report.passed(), "{:?}", report.findings);
    assert_eq!(report.trace_events.len(), 2);
    for name in ["conditional", "exchange"] {
        let event = report
            .trace_events
            .iter()
            .find(|e| e.func == name)
            .expect("missing atomic event");
        assert_eq!(event.ordering, "Opaque", "{name}");
        assert!(event.conservative, "{name}");
    }
}

#[test]
fn zw9_unresolved_branch_and_call_aliases_preserve_wildcard_conflicts() {
    let dir = scratch_dir("zw9-alias");
    let src = write_file(
        &dir,
        "aliased_sync.rs",
        r#"use core::sync::atomic::{AtomicU64, Ordering};

fn pick_ref<'a>(pick_a: bool, a: &'a AtomicU64, b: &'a AtomicU64) -> &'a AtomicU64 {
    if pick_a { a } else { b }
}

pub fn aliased_branch(pick_a: bool, a: &AtomicU64, b: &AtomicU64) {
    let target = if pick_a { a } else { b };
    target.store(1, Ordering::Release);
}

pub fn aliased_call(pick_a: bool, a: &AtomicU64, b: &AtomicU64) {
    let target = pick_ref(pick_a, a, b);
    target.store(1, Ordering::Release);
}

pub fn aliased_order(strict: bool, flag: &AtomicU64) -> u64 {
    let ord = if strict { Ordering::Acquire } else { Ordering::Relaxed };
    flag.load(ord)
}
"#,
    );

    let report = verify_source(&GateConfig {
        source_path: src.clone(),
        package: "fos-frame-sync".into(),
        ..GateConfig::default()
    })
    .expect("unresolved alias extraction must run");
    assert!(
        report.passed(),
        "unexpected findings: {:?}",
        report.findings
    );

    let branch_range = report
        .conflict_ranges
        .iter()
        .find(|c| c.func == "aliased_branch")
        .expect("missing conflict range for aliased_branch");
    assert_eq!(branch_range.kind, "AtomicStore");
    assert_eq!(branch_range.ordering, "Release");
    assert_eq!(branch_range.access, AccessKind::Write);
    assert_eq!(
        branch_range.region, "*",
        "branch alias must widen to `*` instead of falsely selecting one branch"
    );
    assert!(branch_range.conservative);

    let call_range = report
        .conflict_ranges
        .iter()
        .find(|c| c.func == "aliased_call")
        .expect("missing conflict range for aliased_call");
    assert_eq!(call_range.kind, "AtomicStore");
    assert_eq!(call_range.ordering, "Release");
    assert_eq!(call_range.access, AccessKind::Write);
    assert_eq!(
        call_range.region, "*",
        "call-returned alias must widen to `*` instead of local name `target`"
    );
    assert!(call_range.conservative);

    let order_range = report
        .conflict_ranges
        .iter()
        .find(|c| c.func == "aliased_order")
        .expect("missing conflict range for aliased_order");
    assert_eq!(order_range.kind, "AtomicLoad");
    assert_eq!(
        order_range.ordering, "Opaque",
        "branch-dependent ordering must widen to `Opaque`"
    );
    assert_eq!(order_range.region, "flag");
    assert!(order_range.conservative);

    // Independent annotation expecting `Acquire` must reject the ambiguous `Opaque` ordering.
    let ann = write_file(
        &dir,
        "strict_alias_ann.tsv",
        "aliased_branch\tAtomicStore\tRelease\tWrite\t*\naliased_call\tAtomicStore\tRelease\tWrite\t*\naliased_order\tAtomicLoad\tAcquire\tRead\tflag\n",
    );
    let reject = verify_source(&GateConfig {
        source_path: src,
        package: "fos-frame-sync".into(),
        expected_annotations_path: Some(ann),
        ..GateConfig::default()
    })
    .expect("strict annotation comparison on ambiguous ordering must run");
    assert!(!reject.passed());
    assert!(
        reject.findings.iter().any(|f| {
            f.rule == Rule::TraceAnnotationMismatch
                && f.owner == "aliased_order"
                && f.detail.contains("step=1_")
                && f.detail.contains("expected=AtomicLoad/Acquire/Read/flag")
                && f.detail.contains("observed=AtomicLoad/Opaque/Read/flag")
        }),
        "expected ambiguous ordering rejection: {:?}",
        reject.findings
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn w3_perturbed_range_in_multi_defect_trace_identifies_earliest_disagreement() {
    let dir = scratch_dir("1w3-earliest");
    // Step 1 matches (`flag` Acquire load).
    // Step 2 perturbs region (`other` instead of expected `flag`).
    // Step 3 also perturbs ordering (`Relaxed` instead of expected `AcqRel`).
    // Independent annotations must identify the earliest disagreement (`step=2`).
    let src = write_file(
        &dir,
        "multi_defect.rs",
        r#"use core::sync::atomic::{AtomicU64, Ordering};

pub fn publish_two(flag: &AtomicU64, other: &AtomicU64) -> u64 {
    let v = flag.load(Ordering::Acquire);
    other.store(v, Ordering::Release);
    flag.fetch_add(1, Ordering::Relaxed)
}
"#,
    );
    let ann = write_file(
        &dir,
        "expected.tsv",
        "# func\tkind\tordering\taccess\tregion\npublish_two\tAtomicLoad\tAcquire\tRead\tflag\npublish_two\tAtomicStore\tRelease\tWrite\tflag\npublish_two\tAtomicRmw\tAcqRel\tReadWrite\tflag\n",
    );
    let report = verify_source(&GateConfig {
        source_path: src,
        package: "fos-frame-sync".into(),
        expected_annotations_path: Some(ann),
        ..GateConfig::default()
    })
    .expect("multi-defect trace check must run");
    assert!(!report.passed());
    let trace_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == Rule::TraceAnnotationMismatch)
        .collect();
    assert_eq!(
        trace_findings.len(),
        1,
        "expected exactly one earliest divergence finding per function: {trace_findings:?}"
    );
    assert!(
        trace_findings[0].detail.contains("step=2_")
            && trace_findings[0]
                .detail
                .contains("expected=AtomicStore/Release/Write/flag")
            && trace_findings[0]
                .detail
                .contains("observed=AtomicStore/Release/Write/other"),
        "expected earliest divergence at step=2, got: {:?}",
        trace_findings[0]
    );

    let _ = fs::remove_dir_all(&dir);
    wave2_g1_fn_ptr_atomics_const_ordering_rmw_and_uninstantiated_callback();
}

fn wave2_g1_fn_ptr_atomics_const_ordering_rmw_and_uninstantiated_callback() {
    let dir = scratch_dir("wave2-g1");
    let src = write_file(
        &dir,
        "wave2_g1_subject.rs",
        r#"use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

const FAIL_ORD: Ordering = Ordering::Relaxed;

pub fn fn_ptr_atomic_load(a: &AtomicU64) -> u64 {
    let f: fn(&AtomicU64, Ordering) -> u64 = AtomicU64::load;
    f(a, Ordering::Relaxed)
}

pub fn cas_with_const_fail_order(a: &AtomicU64) {
    let _ = a.compare_exchange(0, 1, Ordering::Acquire, FAIL_ORD);
}

pub fn newer_atomic_rmws(b: &AtomicBool, p: &AtomicPtr<u8>) {
    let _ = b.fetch_not(Ordering::AcqRel);
    let _ = p.fetch_byte_add(1, Ordering::Release);
}

pub fn two_callbacks<F: FnOnce(), G: FnOnce()>(f: F, g: G) {
    f();
    g();
}

pub fn call_two_with_opaque_second(g: fn()) {
    two_callbacks(|| {}, g);
}
"#,
    );
    let rep = verify_source(&GateConfig {
        source_path: src,
        package: "fos-frame-sync".into(),
        ..GateConfig::default()
    })
    .expect("wave2 g1 fixture must run");

    assert!(
        rep.trace_events.iter().any(|e| {
            e.func == "fn_ptr_atomic_load"
                && e.kind == "AtomicLoad"
                && e.ordering == "Relaxed"
                && e.access == AccessKind::Read
        }),
        "resolved local fn pointer to AtomicU64::load must emit AtomicLoad trace event: {:?}",
        rep.trace_events
    );
    assert!(
        rep.trace_events.iter().any(|e| {
            e.func == "cas_with_const_fail_order"
                && e.kind == "AtomicRmw"
                && e.ordering == "Opaque"
                && e.conservative
        }),
        "compare_exchange with const failure ordering must emit Opaque ordering: {:?}",
        rep.trace_events
    );
    let rmw_count = rep
        .trace_events
        .iter()
        .filter(|e| e.func == "newer_atomic_rmws" && e.kind == "AtomicRmw")
        .count();
    assert_eq!(
        rmw_count, 2,
        "fetch_not and fetch_byte_add must both classify as AtomicRmw: {:?}",
        rep.trace_events
    );
    assert!(
        rep.trace_events
            .iter()
            .any(|e| e.func == "two_callbacks" && e.kind == "OpaqueIndirect"),
        "uninstantiated second callback parameter g must still emit OpaqueIndirect: {:?}",
        rep.trace_events
    );

    let _ = fs::remove_dir_all(&dir);
}
