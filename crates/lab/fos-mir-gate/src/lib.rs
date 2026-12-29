//! GOV.09 compiler-side MIR verifier (`fos-mir-gate`, plan §32.2, §29.2, §29.7).
//!
//! Zero external dependencies (`std` only), `#![forbid(unsafe_code)]`, isolated
//! from `registry-check` and all shipping images. Runs the pinned nightly `rustc`
//! compiler to inspect post-expansion unsafe sites and typed built MIR bodies.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod analysis;
pub mod genmc;
pub mod json;
pub mod ledger;
pub mod mir;
pub mod sha256;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use analysis::{AnalysisInput, AnalysisReport, run_analysis};
use ledger::{
    PolicyInputs, parse_opaque_summaries_tsv, parse_trace_annotations_tsv,
    parse_unsafe_crates_toml, parse_unsafe_ledger_toml,
};
use mir::{MirFunction, parse_mir_file, parse_unsafe_diagnostics_with_prefix_strict};

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct GateConfig {
    pub source_path: PathBuf,
    pub package: String,
    pub target_kind: String,
    pub target_name: String,
    pub edition: String,
    pub rustc_bin: String,
    pub unsafe_crates_path: Option<PathBuf>,
    pub unsafe_ledger_path: Option<PathBuf>,
    pub summaries_tsv_path: Option<PathBuf>,
    pub expected_annotations_path: Option<PathBuf>,
    pub irq_entries: Vec<String>,
    pub compiler_tag: String,
    pub deps_digest: String,
    pub proof_digest: String,
    pub expected_receipt: Option<String>,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            source_path: PathBuf::new(),
            package: "fos-service-demo".to_owned(),
            target_kind: "lib".to_owned(),
            target_name: "subject".to_owned(),
            edition: "2024".to_owned(),
            rustc_bin: env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned()),
            unsafe_crates_path: None,
            unsafe_ledger_path: None,
            summaries_tsv_path: None,
            expected_annotations_path: None,
            irq_entries: Vec::new(),
            compiler_tag: "pinned".to_owned(),
            deps_digest: "none".to_owned(),
            proof_digest: "none".to_owned(),
            expected_receipt: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GateUnavailable {
    pub reason: String,
}

pub fn query_compiler_version(rustc_bin: &str) -> Result<String, GateUnavailable> {
    let out = Command::new(rustc_bin)
        .args(["--version", "--verbose"])
        .output()
        .map_err(|_| GateUnavailable {
            reason: "CompilerUnavailable".to_owned(),
        })?;
    if !out.status.success() {
        return Err(GateUnavailable {
            reason: "CompilerVersionFailed".to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn verify_source(config: &GateConfig) -> Result<AnalysisReport, GateUnavailable> {
    if !config.source_path.is_file() {
        return Err(GateUnavailable {
            reason: "MissingSourceFile".to_owned(),
        });
    }
    let src_abs = config
        .source_path
        .canonicalize()
        .map_err(|_| GateUnavailable {
            reason: "MissingSourceFile".to_owned(),
        })?;
    let src_bytes = fs::read(&src_abs).map_err(|_| GateUnavailable {
        reason: "UnreadableSourceFile".to_owned(),
    })?;
    let src_name = src_abs
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("subject.rs")
        .to_owned();
    let strip_prefix = src_abs
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut policy = PolicyInputs::default();
    let mut registry_bytes = Vec::new();

    if let Some(ref allow_path) = config.unsafe_crates_path {
        let raw = fs::read_to_string(allow_path).map_err(|_| GateUnavailable {
            reason: "MissingUnsafeCratesRegistry".to_owned(),
        })?;
        policy.allowlist = parse_unsafe_crates_toml(&raw).map_err(|_| GateUnavailable {
            reason: "InvalidUnsafeCratesRegistry".to_owned(),
        })?;
        registry_bytes.push(("unsafe-crates.toml".to_owned(), raw.into_bytes()));
    }

    if let Some(ref ledger_path) = config.unsafe_ledger_path {
        let raw = fs::read_to_string(ledger_path).map_err(|_| GateUnavailable {
            reason: "MissingUnsafeLedgerRegistry".to_owned(),
        })?;
        policy.ledger_sites = parse_unsafe_ledger_toml(&raw).map_err(|_| GateUnavailable {
            reason: "InvalidUnsafeLedgerRegistry".to_owned(),
        })?;
        registry_bytes.push(("unsafe_ledger.toml".to_owned(), raw.into_bytes()));
    }

    if let Some(ref sum_path) = config.summaries_tsv_path {
        let raw = fs::read_to_string(sum_path).map_err(|_| GateUnavailable {
            reason: "MissingOpaqueSummaries".to_owned(),
        })?;
        policy.opaque_summaries =
            parse_opaque_summaries_tsv(&raw).map_err(|_| GateUnavailable {
                reason: "InvalidOpaqueSummaries".to_owned(),
            })?;
        registry_bytes.push(("summaries.tsv".to_owned(), raw.into_bytes()));
    }

    if let Some(ref ann_path) = config.expected_annotations_path {
        let raw = fs::read_to_string(ann_path).map_err(|_| GateUnavailable {
            reason: "MissingAnnotations".to_owned(),
        })?;
        policy.expected_annotations =
            Some(
                parse_trace_annotations_tsv(&raw).map_err(|_| GateUnavailable {
                    reason: "InvalidAnnotations".to_owned(),
                })?,
            );
        registry_bytes.push(("annotations.tsv".to_owned(), raw.into_bytes()));
    }

    let compiler_version = query_compiler_version(&config.rustc_bin)?;
    let crate_type = match config.target_kind.as_str() {
        "bin" => "bin",
        _ => "lib",
    };

    let scratch = ScratchGuard(create_scratch_dir()?);
    let mir_dir = scratch.0.join("mir_dump");
    fs::create_dir_all(&mir_dir).map_err(|_| GateUnavailable {
        reason: "ScratchDirFailed".to_owned(),
    })?;
    let rmeta_out = scratch.0.join(format!("lib{}.rmeta", config.target_name));

    let rustc_out = Command::new(&config.rustc_bin)
        .args([
            "--edition",
            &config.edition,
            "--crate-type",
            crate_type,
            "--crate-name",
            &config.target_name,
            "--force-warn",
            "unsafe-code",
            "--error-format=json",
            "-Z",
            "mir-opt-level=0",
            "-Z",
            "mir-include-spans=on",
            "-Z",
            "dump-mir=built",
            "-Z",
            "dump-mir-dataflow=no",
            "-Z",
            "dump-mir-graphviz=no",
            // Built MIR otherwise prints unique std names trimmed
            // (`spawn::<..>`, `yield_now()`), which hides host API paths (fos-5x6lp).
            "-Z",
            "trim-diagnostic-paths=false",
            "-Z",
        ])
        .arg(format!("dump-mir-dir={}", mir_dir.display()))
        .arg("--emit=metadata")
        .arg("-o")
        .arg(&rmeta_out)
        .arg(&src_abs)
        .output();

    let output = rustc_out.map_err(|_| GateUnavailable {
        reason: "CompilerSpawnFailed".to_owned(),
    })?;

    let stderr = String::from_utf8_lossy(&output.stderr);
    let unsafe_diags =
        parse_unsafe_diagnostics_with_prefix_strict(&stderr, &strip_prefix).map_err(|_| {
            GateUnavailable {
                reason: "DiagnosticJsonParseFailed".to_owned(),
            }
        })?;

    // If compilation failed with non-unsafe errors (e.g., syntax/type error), report unavailable.
    if !output.status.success() && !unsafe_diags.iter().any(|d| d.is_error) {
        return Err(GateUnavailable {
            reason: "CompilationFailed".to_owned(),
        });
    }

    let functions = collect_mir_functions(&mir_dir, &strip_prefix)?;
    drop(scratch);

    // Load all referenced crate submodule files (both unsafe diagnostic spans and MIR
    // function/span files) so receipts bind the full crate source tree and ledger IDs
    // resolve across modules.
    let mut source_bytes = BTreeMap::from([(src_name, src_bytes)]);
    let mut load_source = |file: &str| {
        if file.is_empty() || file == "<unknown>" || source_bytes.contains_key(file) {
            return;
        }
        let path = Path::new(file);
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            Path::new(&strip_prefix).join(file)
        };
        if let Ok(bytes) = fs::read(candidate) {
            source_bytes.insert(file.to_owned(), bytes);
        }
    };
    for diag in &unsafe_diags {
        load_source(&diag.expanded_span.file);
        load_source(&diag.call_site_span.file);
    }
    for f in &functions {
        load_source(&f.file);
        for span in &f.all_spans {
            load_source(&span.file);
        }
    }

    let analysis_input = AnalysisInput {
        package: config.package.clone(),
        target_kind: config.target_kind.clone(),
        target_name: config.target_name.clone(),
        edition: config.edition.clone(),
        irq_entries: config.irq_entries.clone(),
        compiler_version,
        compiler_tag: config.compiler_tag.clone(),
        deps_digest: config.deps_digest.clone(),
        proof_digest: config.proof_digest.clone(),
        source_bytes: source_bytes.into_iter().collect(),
        registry_bytes,
        expected_receipt: config.expected_receipt.clone(),
    };

    let report = run_analysis(
        &analysis_input,
        &policy,
        &unsafe_diags,
        &functions,
    );

    // A non-zero rustc exit (e.g. `#![forbid(unsafe_code)]` aborting before MIR dump
    // on an admitted/ledgered site, or another compile error alongside an unsafe error)
    // must NEVER return `passed` with unanalyzed MIR.
    if !output.status.success() && report.passed() {
        return Err(GateUnavailable {
            reason: "CompilationFailed".to_owned(),
        });
    }

    Ok(report)
}

fn collect_mir_functions(
    mir_dir: &Path,
    strip_prefix: &str,
) -> Result<Vec<MirFunction>, GateUnavailable> {
    let mut paths = Vec::new();
    let entries = fs::read_dir(mir_dir).map_err(|_| GateUnavailable {
        reason: "MirReadFailed".to_owned(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|_| GateUnavailable {
            reason: "MirReadFailed".to_owned(),
        })?;
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|s| s.to_str())
            && name.ends_with(".built.after.mir")
        {
            paths.push(p);
        }
    }
    paths.sort();

    let mut out = Vec::new();
    for path in paths {
        let raw = fs::read_to_string(&path).map_err(|_| GateUnavailable {
            reason: "MirReadFailed".to_owned(),
        })?;
        if let Some(func) = parse_mir_file(&raw, strip_prefix).map_err(|_| GateUnavailable {
            reason: "MirParseFailed".to_owned(),
        })? {
            out.push(func);
        }
    }
    Ok(out)
}

fn create_scratch_dir() -> Result<PathBuf, GateUnavailable> {
    let base = env::var_os("BIG_SCRATCH")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(env::temp_dir);
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("fos-mir-gate-{pid}-{seq}"));
        if fs::create_dir(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(GateUnavailable {
        reason: "ScratchDirFailed".to_owned(),
    })
}

struct ScratchGuard(PathBuf);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cleanup of ephemeral scratch dir cannot propagate I/O errors"
        )]
        let _ = fs::remove_dir_all(&self.0);
    }
}
