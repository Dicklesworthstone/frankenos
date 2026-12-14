//! GOV.02 CLI validator (`registry-check`), zero dependencies outside `std`.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use registry_check::json::MAX_JSON_BYTES;
use registry_check::registries::{
    CargoEdgeObservation, DepClosureObservation, GateLaneObservation, GenmcRecordTools,
    RegistryGroup, RegistryTexts, UnsafeSiteObservation, check_claims_text, check_deps_text,
    check_genmc_record_tools, check_registry_texts, parse_genmc_record_tools,
    scan_rust_unsafe_lines,
};

fn read_registry(root: &Path, file: &str, group: RegistryGroup) -> Result<String, ExitCode> {
    let path = root.join("registries").join(file);
    fs::read_to_string(&path).map_err(|_| {
        eprintln!(
            "registry-check status=unavailable group={group} row=0 key={file} reason=MissingFile"
        );
        ExitCode::from(2)
    })
}

fn parse_edges_tsv(path: &Path) -> Result<Vec<CargoEdgeObservation>, String> {
    let text = fs::read_to_string(path).map_err(|_| "cannot read edges-tsv".to_owned())?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split('\t');
        let (Some(from), Some(to), Some(kind), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("malformed edges-tsv row {}", idx + 1));
        };
        if from.is_empty() || to.is_empty() || kind.is_empty() {
            return Err(format!("empty edges-tsv field at row {}", idx + 1));
        }
        out.push(CargoEdgeObservation {
            from: from.to_owned(),
            to: to.to_owned(),
            kind: kind.to_owned(),
        });
    }
    Ok(out)
}

fn parse_unsafe_sites_tsv(path: &Path) -> Result<Vec<UnsafeSiteObservation>, String> {
    let text = fs::read_to_string(path).map_err(|_| "cannot read unsafe-sites-tsv".to_owned())?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split('\t');
        let (
            Some(package),
            Some(target_kind),
            Some(target_name),
            Some(file_path),
            Some(line_raw),
            None,
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            return Err(format!("malformed unsafe-sites-tsv row {}", idx + 1));
        };
        let line_num = line_raw
            .parse::<u64>()
            .map_err(|_| format!("invalid line number in unsafe-sites-tsv row {}", idx + 1))?;
        out.push(UnsafeSiteObservation {
            package: package.to_owned(),
            target_kind: target_kind.to_owned(),
            target_name: target_name.to_owned(),
            path: file_path.to_owned(),
            line: line_num,
        });
    }
    Ok(out)
}

struct TargetEntry {
    package: String,
    target_kind: String,
    target_name: String,
    src_path: PathBuf,
}

fn parse_targets_tsv(path: &Path) -> Result<Vec<TargetEntry>, String> {
    let text = fs::read_to_string(path).map_err(|_| "cannot read targets-tsv".to_owned())?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split('\t');
        let (Some(package), Some(target_kind), Some(target_name), Some(src_path), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(format!("malformed targets-tsv row {}", idx + 1));
        };
        if package.is_empty()
            || target_kind.is_empty()
            || target_name.is_empty()
            || src_path.is_empty()
        {
            return Err(format!("empty targets-tsv field at row {}", idx + 1));
        }
        out.push(TargetEntry {
            package: package.to_owned(),
            target_kind: target_kind.to_owned(),
            target_name: target_name.to_owned(),
            src_path: PathBuf::from(src_path),
        });
    }
    if out.is_empty() {
        return Err("empty targets-tsv".to_owned());
    }
    Ok(out)
}

fn collect_module_files(
    dir: &Path,
    other_roots: &BTreeSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "cannot read target source dir".to_owned())?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| "cannot read directory entry".to_owned())?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        if path.is_symlink() {
            return Err("symlink in source inventory".to_owned());
        }
        if path.is_dir() {
            // Do not cross into `src/bin` when scanning a library target's `src/` tree.
            if path.file_name().and_then(|s| s.to_str()) == Some("bin") {
                continue;
            }
            collect_module_files(&path, other_roots, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs")
            && !other_roots.contains(&path)
        {
            if !path.is_file() {
                return Err("invalid target source".to_owned());
            }
            out.push(path);
        }
    }
    Ok(())
}

/// Scan explicit Cargo targets from `cargo metadata` (never inferring package or kind from directory names).
fn scan_targets(
    root: &Path,
    targets: &[TargetEntry],
) -> Result<Vec<UnsafeSiteObservation>, String> {
    let root = root
        .canonicalize()
        .map_err(|_| "cannot resolve workspace")?;
    let mut all_roots = BTreeSet::new();
    let mut resolved_paths = Vec::new();
    let mut seen = BTreeSet::new();
    for t in targets {
        let path = root.join(&t.src_path);
        let resolved = path.canonicalize().map_err(|_| "missing target source")?;
        if !resolved.starts_with(&root)
            || !resolved.is_file()
            || path.is_symlink()
            || !seen.insert((&t.package, &t.target_kind, &t.target_name))
        {
            return Err("invalid target inventory".to_owned());
        }
        all_roots.insert(resolved.clone());
        resolved_paths.push(resolved);
    }

    let mut sites = Vec::new();
    for (target, resolved) in targets.iter().zip(resolved_paths) {
        let mut files = Vec::new();
        let is_crate_dir_root = (target.target_kind == "lib"
            && resolved.file_name().and_then(|s| s.to_str()) == Some("lib.rs"))
            || (target.target_kind == "bin"
                && resolved.file_name().and_then(|s| s.to_str()) == Some("main.rs")
                && resolved.parent().is_some_and(|p| {
                    p.file_name().and_then(|s| s.to_str()) == Some("src")
                        && !p.join("lib.rs").exists()
                }));
        if is_crate_dir_root && let Some(parent) = resolved.parent() {
            let mut other = all_roots.clone();
            other.remove(&resolved);
            collect_module_files(parent, &other, &mut files)?;
        } else {
            files.push(resolved);
        }
        files.sort();
        files.dedup();
        for file in files {
            let src = fs::read_to_string(&file)
                .map_err(|_| "cannot read target Rust source".to_owned())?;
            let rel = file
                .strip_prefix(&root)
                .map(|p| {
                    p.components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/")
                })
                .map_err(|_| "source outside workspace")?;
            for line in scan_rust_unsafe_lines(&src) {
                sites.push(UnsafeSiteObservation {
                    package: target.package.clone(),
                    target_kind: target.target_kind.clone(),
                    target_name: target.target_name.clone(),
                    path: rel.clone(),
                    line,
                });
            }
        }
    }
    Ok(sites)
}

fn parse_gate_lanes_tsv(path: &Path) -> Result<Vec<GateLaneObservation>, String> {
    let text = fs::read_to_string(path).map_err(|_| "cannot read gate-lanes-tsv".to_owned())?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split('\t');
        let (Some(lane), Some(verdict), Some(embedding), Some(commit), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(format!("malformed gate-lanes-tsv row {}", idx + 1));
        };
        out.push(GateLaneObservation {
            lane: lane.to_owned(),
            verdict: verdict.to_owned(),
            embedding: embedding.to_owned(),
            commit: commit.to_owned(),
        });
    }
    Ok(out)
}

fn parse_deps_closure_tsv(path: &Path) -> Result<Vec<DepClosureObservation>, String> {
    let text = fs::read_to_string(path).map_err(|_| "cannot read deps-closure-tsv".to_owned())?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split('\t');
        let (Some(decision_id), Some(root_crate), Some(transitive_crate), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(format!("malformed deps-closure-tsv row {}", idx + 1));
        };
        if decision_id.is_empty() || root_crate.is_empty() || transitive_crate.is_empty() {
            return Err(format!("empty deps-closure-tsv field at row {}", idx + 1));
        }
        out.push(DepClosureObservation {
            decision_id: decision_id.to_owned(),
            root_crate: root_crate.to_owned(),
            transitive_crate: transitive_crate.to_owned(),
        });
    }
    Ok(out)
}

enum GenmcRecordLoadError {
    Missing,
    Malformed,
}

fn load_genmc_record(path: &Path) -> Result<GenmcRecordTools, GenmcRecordLoadError> {
    let file = fs::File::open(path).map_err(|_| GenmcRecordLoadError::Missing)?;
    let mut buf = Vec::new();
    file.take((MAX_JSON_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|_| GenmcRecordLoadError::Missing)?;
    if buf.len() > MAX_JSON_BYTES {
        return Err(GenmcRecordLoadError::Malformed);
    }
    let text = std::str::from_utf8(&buf).map_err(|_| GenmcRecordLoadError::Malformed)?;
    parse_genmc_record_tools(text).map_err(|_| GenmcRecordLoadError::Malformed)
}

fn run() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let mut root: Option<PathBuf> = None;
    let mut edges_path: Option<PathBuf> = None;
    let mut sites_path: Option<PathBuf> = None;
    let mut targets_path: Option<PathBuf> = None;
    let mut gate_lanes_path: Option<PathBuf> = None;
    let mut expected_commit: Option<String> = None;
    let mut check_deps = false;
    let mut deps_closure_path: Option<PathBuf> = None;
    let mut genmc_record_path: Option<PathBuf> = None;
    let mut require_decided_tools = false;

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--root") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingRootArg");
                    return ExitCode::from(2);
                };
                root = Some(PathBuf::from(val));
            }
            Some("--edges-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingEdgesArg");
                    return ExitCode::from(2);
                };
                edges_path = Some(PathBuf::from(val));
            }
            Some("--unsafe-sites-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingSitesArg");
                    return ExitCode::from(2);
                };
                sites_path = Some(PathBuf::from(val));
            }
            Some("--scan-targets-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingTargetsArg");
                    return ExitCode::from(2);
                };
                targets_path = Some(PathBuf::from(val));
            }
            Some("--gate-lanes-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingGateLanesArg");
                    return ExitCode::from(2);
                };
                gate_lanes_path = Some(PathBuf::from(val));
            }
            Some("--expected-commit") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingCommitArg");
                    return ExitCode::from(2);
                };
                expected_commit = Some(val.to_string_lossy().into_owned());
            }
            Some("--check-deps") => {
                check_deps = true;
            }
            Some("--deps-closure-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingDepsClosureArg");
                    return ExitCode::from(2);
                };
                check_deps = true;
                deps_closure_path = Some(PathBuf::from(val));
            }
            Some("--genmc-record") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingGenmcRecordArg");
                    return ExitCode::from(2);
                };
                check_deps = true;
                genmc_record_path = Some(PathBuf::from(val));
            }
            Some("--require-decided-tools") => {
                require_decided_tools = true;
            }
            _ => {
                eprintln!("registry-check status=unavailable reason=InvalidArguments");
                return ExitCode::from(2);
            }
        }
    }

    let Some(root) = root else {
        eprintln!("registry-check status=unavailable reason=MissingRootArg");
        return ExitCode::from(2);
    };

    let invariants = match read_registry(&root, "invariants.toml", RegistryGroup::Invariants) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let unsafe_crates =
        match read_registry(&root, "unsafe-crates.toml", RegistryGroup::UnsafeCrates) {
            Ok(s) => s,
            Err(code) => return code,
        };
    let unsafe_ledger =
        match read_registry(&root, "unsafe_ledger.toml", RegistryGroup::UnsafeLedger) {
            Ok(s) => s,
            Err(code) => return code,
        };
    let proof_manifest =
        match read_registry(&root, "proof_manifest.toml", RegistryGroup::ProofManifest) {
            Ok(s) => s,
            Err(code) => return code,
        };
    let linux_abi = match read_registry(&root, "linux_abi.toml", RegistryGroup::LinuxAbi) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let linux_observations = match read_registry(
        &root,
        "linux_abi_observations.json",
        RegistryGroup::LinuxAbi,
    ) {
        Ok(s) => s,
        Err(code) => return code,
    };

    let Some(edges) = edges_path
        .as_deref()
        .and_then(|p| parse_edges_tsv(p).ok())
        .filter(|v| !v.is_empty())
    else {
        eprintln!("registry-check status=unavailable group=Edges reason=MissingInventory");
        return ExitCode::from(2);
    };
    if sites_path.is_none() && targets_path.is_none() {
        eprintln!("registry-check status=unavailable group=Targets reason=MissingInventory");
        return ExitCode::from(2);
    }
    let mut sites = match sites_path {
        Some(path) => match parse_unsafe_sites_tsv(&path) {
            Ok(v) => v,
            Err(_) => {
                eprintln!("registry-check status=unavailable group=Targets reason=MissingFile");
                return ExitCode::from(2);
            }
        },
        None => Vec::new(),
    };
    if let Some(path) = targets_path {
        let targets = match parse_targets_tsv(&path) {
            Ok(v) => v,
            Err(_) => {
                eprintln!("registry-check status=unavailable group=Targets reason=MissingFile");
                return ExitCode::from(2);
            }
        };
        match scan_targets(&root, &targets) {
            Ok(scanned) => sites.extend(scanned),
            Err(_) => {
                eprintln!("registry-check status=unavailable group=Targets reason=ScanError");
                return ExitCode::from(2);
            }
        }
    }

    let gate_lanes = match gate_lanes_path {
        Some(path) => match parse_gate_lanes_tsv(&path) {
            Ok(v) => Some(v),
            Err(_) => {
                eprintln!("registry-check status=unavailable group=Claims reason=MissingFile");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    // REL.02 is independent of the five GOV.02 inputs. A claims verdict needs both
    // a pinned commit and external observations, never just a self-asserted file.
    let claims = match (expected_commit, gate_lanes) {
        (None, None) => None,
        (Some(commit), Some(lanes)) if !lanes.is_empty() => {
            match read_registry(&root, "claims.toml", RegistryGroup::Claims) {
                Ok(text) => Some((text, commit, lanes)),
                Err(code) => return code,
            }
        }
        _ => {
            eprintln!("registry-check status=unavailable group=Claims reason=MissingEvidence");
            return ExitCode::from(2);
        }
    };

    if require_decided_tools && genmc_record_path.is_none() {
        eprintln!("registry-check status=unavailable group=Deps reason=MissingEvidence");
        return ExitCode::from(2);
    }

    // GOV.06 dependency admission & build-time tool check is opt-in so G0 fixture dirs
    // without deps.toml preserve their exact GOV.02 interface.
    let deps = if check_deps {
        let deps_text = match read_registry(&root, "deps.toml", RegistryGroup::Deps) {
            Ok(text) => text,
            Err(code) => return code,
        };
        let closure_edges = match deps_closure_path {
            Some(path) => match parse_deps_closure_tsv(&path) {
                Ok(v) if !v.is_empty() => v,
                Ok(_) => {
                    eprintln!(
                        "registry-check status=unavailable group=Deps reason=MissingEvidence"
                    );
                    return ExitCode::from(2);
                }
                Err(_) => {
                    eprintln!("registry-check status=unavailable group=Deps reason=MissingFile");
                    return ExitCode::from(2);
                }
            },
            None => Vec::new(),
        };
        let genmc_record = match genmc_record_path {
            Some(path) => match load_genmc_record(&path) {
                Ok(rec) => Some(rec),
                Err(GenmcRecordLoadError::Missing) => {
                    eprintln!(
                        "registry-check status=unavailable group=Deps key=genmc-record reason=MissingFile"
                    );
                    return ExitCode::from(2);
                }
                Err(GenmcRecordLoadError::Malformed) => {
                    eprintln!(
                        "registry-check status=unavailable group=Deps key=genmc-record reason=MalformedGenmcRecord"
                    );
                    return ExitCode::from(2);
                }
            },
            None => None,
        };
        Some((deps_text, closure_edges, genmc_record))
    } else {
        None
    };

    let texts = RegistryTexts {
        invariants: &invariants,
        unsafe_crates: &unsafe_crates,
        unsafe_ledger: &unsafe_ledger,
        proof_manifest: &proof_manifest,
        linux_abi: &linux_abi,
        linux_observations: &linux_observations,
    };

    match check_registry_texts(&texts, &sites, &edges) {
        Ok(report) => {
            if let Some((text, commit, lanes)) = &claims
                && let Err(finding) = check_claims_text(text, commit, lanes)
            {
                eprintln!("registry-check status=failed {finding}");
                return ExitCode::from(1);
            }
            let deps_report = if let Some((text, closure_edges, genmc_record)) = &deps {
                let dr = match check_deps_text(text, closure_edges) {
                    Ok(dr) => dr,
                    Err(finding) => {
                        eprintln!("registry-check status=failed {finding}");
                        return ExitCode::from(1);
                    }
                };
                let gr = if let Some(record) = genmc_record {
                    match check_genmc_record_tools(text, record, require_decided_tools) {
                        Ok(gr) => Some(gr),
                        Err(finding) => {
                            eprintln!("registry-check status=failed {finding}");
                            return ExitCode::from(1);
                        }
                    }
                } else {
                    None
                };
                Some((dr, gr))
            } else {
                None
            };
            let claims_state = if claims.is_some() {
                "checked"
            } else {
                "unrequested"
            };
            if let Some((dr, gr)) = deps_report {
                if let Some(gr) = gr {
                    println!(
                        "registry-check status=passed invariants={} allowlist={} ledger_sites={} models={} abi_paths={} unsafe_sites={} edges={} claims={} deps=checked deps_decisions={} deps_open={} deps_tools={} deps_edges={} genmc_tools=checked genmc_tools_decided={} genmc_tools_open={}",
                        report.invariants,
                        report.allowlist,
                        report.ledger_sites,
                        report.models,
                        report.abi_paths,
                        report.unsafe_sites,
                        report.edges,
                        claims_state,
                        dr.decisions,
                        dr.open,
                        dr.tools,
                        dr.closure_edges,
                        gr.decided_tools,
                        gr.open_tools
                    );
                } else {
                    println!(
                        "registry-check status=passed invariants={} allowlist={} ledger_sites={} models={} abi_paths={} unsafe_sites={} edges={} claims={} deps=checked deps_decisions={} deps_open={} deps_tools={} deps_edges={}",
                        report.invariants,
                        report.allowlist,
                        report.ledger_sites,
                        report.models,
                        report.abi_paths,
                        report.unsafe_sites,
                        report.edges,
                        claims_state,
                        dr.decisions,
                        dr.open,
                        dr.tools,
                        dr.closure_edges
                    );
                }
            } else {
                println!(
                    "registry-check status=passed invariants={} allowlist={} ledger_sites={} models={} abi_paths={} unsafe_sites={} edges={} claims={}",
                    report.invariants,
                    report.allowlist,
                    report.ledger_sites,
                    report.models,
                    report.abi_paths,
                    report.unsafe_sites,
                    report.edges,
                    claims_state
                );
            }
            ExitCode::SUCCESS
        }
        Err(finding) => {
            eprintln!("registry-check status=failed {finding}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    run()
}
