//! GOV.02 CLI validator (`registry-check`), zero dependencies outside `std`.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use registry_check::boot_inventory::{
    BootItemInventory, BootItemReport, check_fos_boot_items, check_placement_units_boot_items,
};
use registry_check::json::MAX_JSON_BYTES;
use registry_check::page_size_lint::check_page_size_literals;
use registry_check::placement::{
    PlacementBoundaryManifest, SourceFileUnit, TargetPlacementUnit, check_workspace_placement,
    crate_ident,
};
use registry_check::registries::{
    CargoEdgeObservation, DepClosureObservation, GateInvariantReport, GateLaneObservation,
    GenmcRecordTools, RegistryGroup, RegistryTexts, UnsafeSiteObservation, check_claims_text,
    check_deps_text, check_genmc_record_tools, check_invariants_for_gate, check_perf_ledger_text,
    check_registry_texts, list_unsafe_sites, parse_genmc_record_tools, parse_unsafe_sites_tsv,
    scan_rust_unsafe_sites,
};
use registry_check::scripts_gate::{
    ScriptDispositionReport, check_script_dispositions, format_iso_date_from_days,
};

fn current_utc_iso_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_iso_date_from_days(secs.div_euclid(86_400))
}

fn load_scripts_dir(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let scripts_dir = root.join("scripts");
    if scripts_dir.is_symlink() {
        return Err("symlink scripts dir".to_owned());
    }
    let entries = fs::read_dir(&scripts_dir).map_err(|_| "cannot read scripts dir".to_owned())?;
    let mut out = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|_| "cannot read scripts entry".to_owned())?;
        let path = entry.path();
        if path.is_symlink() {
            return Err("symlink in scripts dir".to_owned());
        }
        if !path.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if ext != "py" && ext != "sh" {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let content =
            fs::read_to_string(&path).map_err(|_| "cannot read script file".to_owned())?;
        out.insert(format!("scripts/{name}"), content);
    }
    Ok(out)
}

fn collect_rust_files_recursive(
    base_root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|_| "cannot read crates dir".to_owned())?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| "cannot read crates entry".to_owned())?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        if path.is_symlink() {
            return Err("symlink in crates dir".to_owned());
        }
        if path.is_dir() {
            // Skip Cargo build output `target/` at workspace or crate root, but NEVER skip
            // Rust source submodule directories named `src/target/` (`C-07`).
            let is_cargo_target_dir = path.file_name().and_then(|s| s.to_str()) == Some("target")
                && (path == base_root.join("target") || dir.join("Cargo.toml").is_file());
            if is_cargo_target_dir {
                continue;
            }
            collect_rust_files_recursive(base_root, &path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") && path.is_file() {
            let rel = path
                .strip_prefix(base_root)
                .map(|p| {
                    p.components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/")
                })
                .map_err(|_| "rust file outside root".to_owned())?;
            let content =
                fs::read_to_string(&path).map_err(|_| "cannot read rust source file".to_owned())?;
            out.insert(rel, content);
        }
    }
    Ok(())
}

fn load_crates_rust_files(
    crates_root: &Path,
    must_exist: bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    if crates_root.is_symlink() {
        return Err("symlink crates dir".to_owned());
    }
    if !crates_root.exists() {
        if must_exist {
            return Err("missing crates dir".to_owned());
        }
        return Ok(out);
    }
    if !crates_root.is_dir() {
        return Err("crates root is not a directory".to_owned());
    }
    let mut rel_files = BTreeMap::new();
    collect_rust_files_recursive(crates_root, crates_root, &mut rel_files)?;
    for (rel, content) in rel_files {
        out.insert(format!("crates/{rel}"), content);
    }
    Ok(out)
}

fn format_overdue_scripts(report: &ScriptDispositionReport) -> String {
    report
        .overdue_scheduled
        .iter()
        .map(|o| {
            format!(
                "{}:{}:{}",
                o.path,
                &o.last_pass_commit[..8],
                o.last_pass_date
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn read_workspace_rel_file(root: &Path, rel: &str) -> Option<String> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return None;
    }
    let root_canon = root.canonicalize().ok()?;
    if has_symlink_component_under(&root_canon, rel_path) {
        return None;
    }
    let full = root_canon.join(rel_path);
    let canon = full.canonicalize().ok()?;
    if !canon.starts_with(&root_canon) || !canon.is_file() {
        return None;
    }
    fs::read_to_string(&canon).ok()
}

fn format_missing_by_owner(report: &GateInvariantReport) -> (usize, String) {
    let mut parts = Vec::new();
    for (owner, items) in &report.missing_by_owner {
        for (inv_id, bead) in items {
            parts.push(format!("{owner}:{inv_id}:{bead}"));
        }
    }
    (parts.len(), parts.join(","))
}

fn read_registry(root: &Path, file: &str, group: RegistryGroup) -> Result<String, ExitCode> {
    let reg_dir = root.join("registries");
    let path = reg_dir.join(file);
    if reg_dir.is_symlink() || path.is_symlink() {
        eprintln!(
            "registry-check status=unavailable group={group} row=0 key={file} reason=MissingFile"
        );
        return Err(ExitCode::from(2));
    }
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

fn read_unsafe_sites_tsv(path: &Path) -> Result<Vec<UnsafeSiteObservation>, String> {
    let text = fs::read_to_string(path).map_err(|_| "cannot read unsafe-sites-tsv".to_owned())?;
    parse_unsafe_sites_tsv(&text)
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
    is_src_root: bool,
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
            // Only skip top-level `src/bin` when scanning a library target's `src/` tree;
            // nested `<submod>/bin/` directories remain ordinary library submodules.
            if is_src_root && path.file_name().and_then(|s| s.to_str()) == Some("bin") {
                continue;
            }
            collect_module_files(&path, other_roots, false, out)?;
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

fn has_symlink_component_under(root_canon: &Path, rel: &Path) -> bool {
    let mut cur = root_canon.to_path_buf();
    let mut depth = 0usize;
    for comp in rel.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                depth += 1;
                if fs::symlink_metadata(&cur)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return true;
                }
            }
            std::path::Component::ParentDir => {
                if depth == 0 {
                    return true;
                }
                cur.pop();
                depth -= 1;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return true;
            }
        }
    }
    false
}

fn path_has_symlink_escape(root: &Path, root_canon: &Path, src_path: &Path) -> bool {
    if !src_path.is_absolute() {
        return has_symlink_component_under(root_canon, src_path);
    }
    if let Ok(rel) = src_path.strip_prefix(root_canon) {
        return has_symlink_component_under(root_canon, rel);
    }
    if let Ok(rel) = src_path.strip_prefix(root) {
        return has_symlink_component_under(root_canon, rel);
    }
    src_path.is_symlink()
}

/// Scan explicit Cargo targets from `cargo metadata` (never inferring package or kind from directory names).
fn scan_targets(
    root: &Path,
    targets: &[TargetEntry],
) -> Result<Vec<UnsafeSiteObservation>, String> {
    let raw_root = root;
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
            || path_has_symlink_escape(raw_root, &root, &t.src_path)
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
            collect_module_files(parent, &other, true, &mut files)?;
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
            for site in scan_rust_unsafe_sites(&src) {
                sites.push(UnsafeSiteObservation {
                    package: target.package.clone(),
                    target_kind: target.target_kind.clone(),
                    target_name: target.target_name.clone(),
                    path: rel.clone(),
                    site,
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

struct PlacementRow {
    package: String,
    target_kind: String,
    target_name: String,
    embedding: String,
    target_triple: String,
    expanded: bool,
    declared_deps: BTreeSet<String>,
    module_path: String,
    src_path: PathBuf,
}

fn parse_placement_targets_tsv(path: &Path) -> Result<Vec<PlacementRow>, String> {
    let text =
        fs::read_to_string(path).map_err(|_| "cannot read placement-targets-tsv".to_owned())?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\t').collect();
        if parts.len() != 9 {
            return Err(format!("malformed placement-targets-tsv row {}", idx + 1));
        }
        let package = parts[0].trim();
        let target_kind = parts[1].trim();
        let target_name = parts[2].trim();
        let embedding = parts[3].trim();
        let target_triple = parts[4].trim();
        let expanded_raw = parts[5].trim();
        let deps_raw = parts[6].trim();
        let module_path = parts[7].trim();
        let src_path = parts[8].trim();
        if package.is_empty()
            || target_kind.is_empty()
            || target_name.is_empty()
            || embedding.is_empty()
            || target_triple.is_empty()
            || module_path.is_empty()
            || src_path.is_empty()
        {
            return Err(format!(
                "empty placement-targets-tsv field at row {}",
                idx + 1
            ));
        }
        let expanded = match expanded_raw {
            "0" | "false" => false,
            "1" | "true" => true,
            _ => {
                return Err(format!(
                    "invalid expanded flag at placement-targets-tsv row {}",
                    idx + 1
                ));
            }
        };
        let mut declared_deps = BTreeSet::new();
        if !deps_raw.is_empty() && deps_raw != "-" {
            for dep in deps_raw.split(',') {
                let d = dep.trim();
                if !d.is_empty() {
                    declared_deps.insert(crate_ident(d));
                }
            }
        }
        out.push(PlacementRow {
            package: package.to_owned(),
            target_kind: target_kind.to_owned(),
            target_name: target_name.to_owned(),
            embedding: embedding.to_owned(),
            target_triple: target_triple.to_owned(),
            expanded,
            declared_deps,
            module_path: module_path.to_owned(),
            src_path: PathBuf::from(src_path),
        });
    }
    if out.is_empty() {
        return Err("empty placement-targets-tsv".to_owned());
    }
    Ok(out)
}

fn module_path_for_file(src_root_dir: &Path, file: &Path) -> String {
    let Ok(rel) = file.strip_prefix(src_root_dir) else {
        return "crate".to_owned();
    };
    let mut parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if let Some(last) = parts.last_mut()
        && let Some(stem) = last.strip_suffix(".rs")
    {
        *last = stem.to_owned();
    }
    if parts.last().map(String::as_str) == Some("mod")
        || (parts.len() == 1 && matches!(parts.first().map(String::as_str), Some("lib" | "main")))
    {
        parts.pop();
    }
    if parts.is_empty() {
        "crate".to_owned()
    } else {
        format!("crate::{}", parts.join("::"))
    }
}

fn load_placement_units(
    root: &Path,
    rows: &[PlacementRow],
) -> Result<Vec<TargetPlacementUnit>, String> {
    let root_canon = root
        .canonicalize()
        .map_err(|_| "cannot resolve workspace root".to_owned())?;
    let mut all_roots = BTreeSet::new();
    let mut resolved_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let joined = if row.src_path.is_absolute() {
            row.src_path.clone()
        } else {
            root_canon.join(&row.src_path)
        };
        if joined.is_symlink() || path_has_symlink_escape(root, &root_canon, &row.src_path) {
            return Err("symlink in placement target source".to_owned());
        }
        let resolved = joined.canonicalize().map_err(|_| {
            format!(
                "missing placement target source: {}",
                row.src_path.display()
            )
        })?;
        if !resolved.is_file() {
            return Err("invalid placement target source".to_owned());
        }
        if !row.expanded && !resolved.starts_with(&root_canon) {
            return Err("raw placement target outside workspace root".to_owned());
        }
        all_roots.insert(resolved.clone());
        resolved_rows.push(resolved);
    }

    type TargetKey = (String, String, String, String, String, bool);
    let mut grouped: BTreeMap<TargetKey, TargetPlacementUnit> = BTreeMap::new();

    for (row, resolved) in rows.iter().zip(resolved_rows) {
        let key: TargetKey = (
            row.package.clone(),
            row.target_kind.clone(),
            row.target_name.clone(),
            row.embedding.clone(),
            row.target_triple.clone(),
            row.expanded,
        );
        let unit = grouped.entry(key).or_insert_with(|| TargetPlacementUnit {
            package: row.package.clone(),
            target_kind: row.target_kind.clone(),
            target_name: row.target_name.clone(),
            embedding: row.embedding.clone(),
            target_triple: row.target_triple.clone(),
            expanded: row.expanded,
            declared_deps: BTreeSet::new(),
            files: Vec::new(),
        });
        unit.declared_deps.extend(row.declared_deps.iter().cloned());

        let is_crate_dir_root = !row.expanded
            && ((row.target_kind == "lib"
                && resolved.file_name().and_then(|s| s.to_str()) == Some("lib.rs"))
                || (row.target_kind == "bin"
                    && resolved.file_name().and_then(|s| s.to_str()) == Some("main.rs")
                    && resolved.parent().is_some_and(|p| {
                        p.file_name().and_then(|s| s.to_str()) == Some("src")
                            && !p.join("lib.rs").exists()
                    })));

        let mut files = Vec::new();
        let src_dir_for_mods = if is_crate_dir_root && let Some(parent) = resolved.parent() {
            let mut other = all_roots.clone();
            other.remove(&resolved);
            collect_module_files(parent, &other, true, &mut files)?;
            Some(parent.to_path_buf())
        } else {
            files.push(resolved.clone());
            None
        };
        files.sort();
        files.dedup();
        for f in files {
            let source = fs::read_to_string(&f)
                .map_err(|_| format!("cannot read placement source: {}", f.display()))?;
            let rel_path = match f.strip_prefix(&root_canon) {
                Ok(rel) => rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/"),
                Err(_) => f.to_string_lossy().into_owned(),
            };
            let mod_path = if let Some(ref base) = src_dir_for_mods {
                module_path_for_file(base, &f)
            } else {
                row.module_path.clone()
            };
            if !unit
                .files
                .iter()
                .any(|existing| existing.rel_path == rel_path)
            {
                unit.files.push(SourceFileUnit {
                    rel_path,
                    module_path: mod_path,
                    source,
                });
            }
        }
    }

    Ok(grouped.into_values().collect())
}

fn run_scripts_check(
    root: &Path,
    crates_root: Option<&Path>,
    as_of_date: Option<&str>,
    emit_passed: bool,
) -> Result<(), ExitCode> {
    let disp_text = read_registry(
        root,
        "script_dispositions.toml",
        RegistryGroup::ScriptDispositions,
    )?;
    let scripts_map = load_scripts_dir(root).map_err(|_| {
        eprintln!(
            "registry-check status=unavailable group=ScriptDispositions row=0 key=scripts reason=ScanError"
        );
        ExitCode::from(2)
    })?;
    let crates_dir = crates_root.map_or_else(|| root.join("crates"), Path::to_path_buf);
    let rust_map = load_crates_rust_files(&crates_dir, crates_root.is_some()).map_err(|_| {
        eprintln!(
            "registry-check status=unavailable group=ScriptDispositions row=0 key=crates reason=ScanError"
        );
        ExitCode::from(2)
    })?;
    let today = as_of_date.map_or_else(current_utc_iso_date, str::to_owned);
    match check_script_dispositions(&disp_text, &scripts_map, &rust_map, &today) {
        Ok(rep) => {
            if !rep.overdue_scheduled.is_empty() {
                eprintln!(
                    "registry-check status=did-not-run group=ScriptDispositions total={} gated={} scheduled={} superseded={} overdue={} overdue_scripts={}",
                    rep.total,
                    rep.gated,
                    rep.scheduled,
                    rep.superseded,
                    rep.overdue_scheduled.len(),
                    format_overdue_scripts(&rep)
                );
                return Err(ExitCode::from(2));
            }
            if emit_passed {
                println!(
                    "registry-check status=passed group=ScriptDispositions total={} gated={} scheduled={} superseded={} overdue=0",
                    rep.total, rep.gated, rep.scheduled, rep.superseded
                );
            }
            Ok(())
        }
        Err(finding) => {
            eprintln!("registry-check status=failed {finding}");
            Err(ExitCode::from(1))
        }
    }
}

fn run_standalone_boot_inventory(
    root: &Path,
    inv_path: &Path,
    boot_inventory_json_path: Option<&Path>,
    allow_open_boot_items: bool,
    emit_passed: bool,
) -> Result<(), ExitCode> {
    let raw = fs::read_to_string(inv_path).map_err(|_| {
        eprintln!(
            "registry-check status=unavailable group=BootItemInventory reason=MissingInventory"
        );
        ExitCode::from(2)
    })?;
    let inv = BootItemInventory::parse_toml(&raw).map_err(|_| {
        eprintln!(
            "registry-check status=unavailable group=BootItemInventory reason=InvalidInventory"
        );
        ExitCode::from(2)
    })?;
    let boot_src = root.join("crates/frame/fos-boot/src");
    if boot_src.is_symlink() || !boot_src.is_dir() {
        eprintln!(
            "registry-check status=unavailable group=BootItemInventory reason=MissingFosBootSrc"
        );
        return Err(ExitCode::from(2));
    }
    let mut files = Vec::new();
    let mut rs_paths = BTreeMap::new();
    if collect_rust_files_recursive(root, &boot_src, &mut rs_paths).is_err() {
        eprintln!("registry-check status=unavailable group=BootItemInventory reason=ScanError");
        return Err(ExitCode::from(2));
    }
    for (rel_path, source) in rs_paths {
        let full = root.join(&rel_path);
        let module_path = module_path_for_file(&boot_src, &full);
        files.push(SourceFileUnit {
            rel_path,
            module_path,
            source,
        });
    }
    let br = check_fos_boot_items(
        &files,
        &inv,
        &[
            "x86_64-unknown-uefi".to_owned(),
            "aarch64-unknown-uefi".to_owned(),
        ],
    );
    if let Some(bjson) = boot_inventory_json_path {
        let payload = br.to_json();
        if bjson.as_os_str() == "-" {
            print!("{payload}");
        } else if fs::write(bjson, payload).is_err() {
            eprintln!(
                "registry-check status=unavailable group=BootItemInventory reason=WriteError"
            );
            return Err(ExitCode::from(2));
        }
    }
    if br.blocking_violations() > 0 {
        if let Some(first) = br.first_blocking() {
            eprintln!("registry-check status=failed {first}");
        }
        return Err(ExitCode::from(1));
    }
    if br.open_misplaced_items > 0 && !allow_open_boot_items {
        if let Some(first) = br.first_finding() {
            eprintln!("registry-check status=failed {first}");
        }
        return Err(ExitCode::from(1));
    }
    if emit_passed {
        println!(
            "registry-check status={} group=BootItemInventory tree_clean={} files={} items={} entries={} permitted_mech={} permitted_test={} open_misplaced={} unclassified=0 stale=0 invalid=0",
            if br.tree_is_clean() {
                "passed"
            } else {
                "open_findings"
            },
            br.tree_is_clean(),
            br.files_scanned,
            br.items_observed,
            br.inventory_entries,
            br.permitted_mechanism_items,
            br.permitted_boot_test_items,
            br.open_misplaced_items
        );
    }
    Ok(())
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
    let mut placement_targets_path: Option<PathBuf> = None;
    let mut placement_manifest_path: Option<PathBuf> = None;
    let mut placement_json_path: Option<PathBuf> = None;
    let mut placement_inventory_only = false;
    let mut boot_item_inventory_path: Option<PathBuf> = None;
    let mut boot_inventory_json_path: Option<PathBuf> = None;
    let mut allow_open_boot_items = false;
    let mut perf_ledger_path: Option<PathBuf> = None;
    let mut target_gate: Option<String> = None;
    let mut plan_path: Option<PathBuf> = None;
    let mut source_root: Option<PathBuf> = None;
    let mut check_scripts = false;
    let mut list_sites = false;
    let mut as_of_date: Option<String> = None;
    let mut crates_root: Option<PathBuf> = None;
    let mut check_page_size_literals_flag = false;
    let mut page_size_lint_json_path: Option<PathBuf> = None;

    let set_path = |slot: &mut Option<PathBuf>, val: std::ffi::OsString| -> Result<(), ExitCode> {
        if slot.is_some() {
            eprintln!("registry-check status=unavailable reason=DuplicateArgument");
            return Err(ExitCode::from(2));
        }
        *slot = Some(PathBuf::from(val));
        Ok(())
    };
    let set_utf8 = |slot: &mut Option<String>, val: std::ffi::OsString| -> Result<(), ExitCode> {
        if slot.is_some() {
            eprintln!("registry-check status=unavailable reason=DuplicateArgument");
            return Err(ExitCode::from(2));
        }
        let Some(s) = val.to_str() else {
            eprintln!("registry-check status=unavailable reason=InvalidArguments");
            return Err(ExitCode::from(2));
        };
        *slot = Some(s.to_owned());
        Ok(())
    };

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--root") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingRootArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut root, val) {
                    return code;
                }
            }
            Some("--edges-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingEdgesArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut edges_path, val) {
                    return code;
                }
            }
            Some("--unsafe-sites-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingSitesArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut sites_path, val) {
                    return code;
                }
            }
            Some("--scan-targets-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingTargetsArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut targets_path, val) {
                    return code;
                }
            }
            Some("--gate-lanes-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingGateLanesArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut gate_lanes_path, val) {
                    return code;
                }
            }
            Some("--expected-commit") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingCommitArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_utf8(&mut expected_commit, val) {
                    return code;
                }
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
                if let Err(code) = set_path(&mut deps_closure_path, val) {
                    return code;
                }
            }
            Some("--genmc-record") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingGenmcRecordArg");
                    return ExitCode::from(2);
                };
                check_deps = true;
                if let Err(code) = set_path(&mut genmc_record_path, val) {
                    return code;
                }
            }
            Some("--require-decided-tools") => {
                require_decided_tools = true;
            }
            Some("--placement-targets-tsv") => {
                let Some(val) = args.next() else {
                    eprintln!(
                        "registry-check status=unavailable reason=MissingPlacementTargetsArg"
                    );
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut placement_targets_path, val) {
                    return code;
                }
            }
            Some("--placement-manifest") => {
                let Some(val) = args.next() else {
                    eprintln!(
                        "registry-check status=unavailable reason=MissingPlacementManifestArg"
                    );
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut placement_manifest_path, val) {
                    return code;
                }
            }
            Some("--placement-json") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingPlacementJsonArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut placement_json_path, val) {
                    return code;
                }
            }
            Some("--placement-inventory-only") => {
                placement_inventory_only = true;
            }
            Some("--boot-item-inventory") => {
                let Some(val) = args.next() else {
                    eprintln!(
                        "registry-check status=unavailable reason=MissingBootItemInventoryArg"
                    );
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut boot_item_inventory_path, val) {
                    return code;
                }
            }
            Some("--boot-inventory-json") => {
                let Some(val) = args.next() else {
                    eprintln!(
                        "registry-check status=unavailable reason=MissingBootInventoryJsonArg"
                    );
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut boot_inventory_json_path, val) {
                    return code;
                }
            }
            Some("--allow-open-boot-items") => {
                allow_open_boot_items = true;
            }
            Some("--perf-ledger") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingPerfLedgerArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut perf_ledger_path, val) {
                    return code;
                }
            }
            Some("--gate") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingGateArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_utf8(&mut target_gate, val) {
                    return code;
                }
            }
            Some("--plan") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingPlanArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut plan_path, val) {
                    return code;
                }
            }
            Some("--source-root") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingSourceRootArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut source_root, val) {
                    return code;
                }
            }
            Some("--check-scripts") => {
                check_scripts = true;
            }
            Some("--list-unsafe-sites") => {
                list_sites = true;
            }
            Some("--as-of-date") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingAsOfDateArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_utf8(&mut as_of_date, val) {
                    return code;
                }
            }
            Some("--crates-root") => {
                let Some(val) = args.next() else {
                    eprintln!("registry-check status=unavailable reason=MissingCratesRootArg");
                    return ExitCode::from(2);
                };
                if let Err(code) = set_path(&mut crates_root, val) {
                    return code;
                }
            }
            Some("--check-page-size-literals") => {
                check_page_size_literals_flag = true;
            }
            Some("--page-size-lint-json") => {
                let Some(val) = args.next() else {
                    eprintln!(
                        "registry-check status=unavailable reason=MissingPageSizeLintJsonArg"
                    );
                    return ExitCode::from(2);
                };
                check_page_size_literals_flag = true;
                if let Err(code) = set_path(&mut page_size_lint_json_path, val) {
                    return code;
                }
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

    let has_placement_aux = placement_manifest_path.is_some()
        || placement_json_path.is_some()
        || placement_inventory_only;
    if has_placement_aux && placement_targets_path.is_none() {
        eprintln!(
            "registry-check status=unavailable group=Placement reason=MissingPlacementTargets"
        );
        return ExitCode::from(2);
    }
    if (boot_inventory_json_path.is_some() || allow_open_boot_items)
        && boot_item_inventory_path.is_none()
    {
        eprintln!(
            "registry-check status=unavailable group=BootItemInventory reason=MissingBootItemInventory"
        );
        return ExitCode::from(2);
    }
    if (plan_path.is_some() || source_root.is_some()) && target_gate.is_none() {
        eprintln!("registry-check status=unavailable group=Invariants reason=OrphanedGateAuxArg");
        return ExitCode::from(2);
    }
    if as_of_date.is_some() && !check_scripts {
        eprintln!(
            "registry-check status=unavailable group=ScriptDispositions reason=OrphanedScriptsAuxArg"
        );
        return ExitCode::from(2);
    }
    if crates_root.is_some() && !check_scripts && !check_page_size_literals_flag {
        eprintln!("registry-check status=unavailable reason=OrphanedCratesRootArg");
        return ExitCode::from(2);
    }

    let evaluate_placement = |p_path: &Path| -> Result<
        (
            registry_check::placement::PlacementReport,
            Option<BootItemReport>,
        ),
        ExitCode,
    > {
        let manifest = match placement_manifest_path {
            Some(ref m_path) => match fs::read_to_string(m_path) {
                Ok(raw) => match PlacementBoundaryManifest::parse_toml(&raw) {
                    Ok(m) => m,
                    Err(_) => {
                        eprintln!(
                            "registry-check status=unavailable group=Placement reason=InvalidManifest"
                        );
                        return Err(ExitCode::from(2));
                    }
                },
                Err(_) => {
                    eprintln!(
                        "registry-check status=unavailable group=Placement reason=MissingManifest"
                    );
                    return Err(ExitCode::from(2));
                }
            },
            None => PlacementBoundaryManifest::canonical_g1(),
        };
        let rows = match parse_placement_targets_tsv(p_path) {
            Ok(v) => v,
            Err(_) => {
                eprintln!("registry-check status=unavailable group=Placement reason=MissingFile");
                return Err(ExitCode::from(2));
            }
        };
        let units = match load_placement_units(&root, &rows) {
            Ok(u) => u,
            Err(_) => {
                eprintln!("registry-check status=unavailable group=Placement reason=ScanError");
                return Err(ExitCode::from(2));
            }
        };
        let report = check_workspace_placement(&manifest, &units);
        if let Some(ref json_out) = placement_json_path {
            let payload = report.to_json();
            if json_out.as_os_str() == "-" {
                print!("{payload}");
            } else if fs::write(json_out, payload).is_err() {
                eprintln!("registry-check status=unavailable group=Placement reason=WriteError");
                return Err(ExitCode::from(2));
            }
        }
        let boot_report = if let Some(ref inv_path) = boot_item_inventory_path {
            let raw = match fs::read_to_string(inv_path) {
                Ok(s) => s,
                Err(_) => {
                    eprintln!(
                        "registry-check status=unavailable group=BootItemInventory reason=MissingInventory"
                    );
                    return Err(ExitCode::from(2));
                }
            };
            let inv = match BootItemInventory::parse_toml(&raw) {
                Ok(i) => i,
                Err(_) => {
                    eprintln!(
                        "registry-check status=unavailable group=BootItemInventory reason=InvalidInventory"
                    );
                    return Err(ExitCode::from(2));
                }
            };
            let Some(br) = check_placement_units_boot_items(&units, &inv) else {
                eprintln!(
                    "registry-check status=unavailable group=BootItemInventory reason=NoFosBootTargets"
                );
                return Err(ExitCode::from(2));
            };
            if let Some(ref bjson) = boot_inventory_json_path {
                let payload = br.to_json();
                if bjson.as_os_str() == "-" {
                    print!("{payload}");
                } else if fs::write(bjson, payload).is_err() {
                    eprintln!(
                        "registry-check status=unavailable group=BootItemInventory reason=WriteError"
                    );
                    return Err(ExitCode::from(2));
                }
            }
            Some(br)
        } else {
            None
        };
        Ok((report, boot_report))
    };

    let has_g0_inputs =
        edges_path.is_some() || sites_path.is_some() || targets_path.is_some() || list_sites;
    let has_claims_inputs = gate_lanes_path.is_some() || expected_commit.is_some();
    let has_deps_inputs = check_deps || require_decided_tools;
    // Count distinct standalone check modes (`--placement-targets-tsv` + `--boot-item-inventory`
    // is one paired mode). Fail closed if unrelated modes are combined without G0 inputs so no
    // requested check can ever be silently dropped.
    let standalone_modes = usize::from(check_scripts)
        + usize::from(target_gate.is_some())
        + usize::from(perf_ledger_path.is_some())
        + usize::from(check_page_size_literals_flag)
        + usize::from(placement_targets_path.is_some())
        + usize::from(boot_item_inventory_path.is_some() && placement_targets_path.is_none());
    if (!has_g0_inputs
        && standalone_modes > 0
        && (standalone_modes > 1 || has_claims_inputs || has_deps_inputs))
        || (list_sites && (standalone_modes > 0 || has_claims_inputs || has_deps_inputs))
    {
        eprintln!("registry-check status=unavailable reason=ConflictingStandaloneModes");
        return ExitCode::from(2);
    }

    // Standalone script reachability & disposition check mode (`fos-gmu0o.6`: `--check-scripts`).
    if check_scripts && !has_g0_inputs {
        return match run_scripts_check(&root, crates_root.as_deref(), as_of_date.as_deref(), true) {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => code,
        };
    }

    // Standalone target-gate invariant check mode (`fos-gmu0o.4`: `--gate G0|G1|...`).
    if let Some(ref gate) = target_gate
        && !has_g0_inputs
    {
        let invariants = match read_registry(&root, "invariants.toml", RegistryGroup::Invariants) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let plan_text = match plan_path {
            Some(ref p) => match fs::read_to_string(p) {
                Ok(s) => Some(s),
                Err(_) => {
                    eprintln!(
                        "registry-check status=unavailable group=Invariants row=0 key=plan reason=MissingFile"
                    );
                    return ExitCode::from(2);
                }
            },
            None => fs::read_to_string(root.join("COMPREHENSIVE_PLAN_FOR_FRANKENOS.md")).ok(),
        };
        let src_root = source_root.as_deref().unwrap_or(root.as_path());
        return match check_invariants_for_gate(&invariants, plan_text.as_deref(), gate, |rel| {
            read_workspace_rel_file(src_root, rel)
        }) {
            Ok(rep) => {
                let (missing_count, missing_list) = format_missing_by_owner(&rep);
                if missing_count > 0 {
                    eprintln!(
                        "registry-check status=did-not-run group=Invariants gate={} registered={} due={} live={} missing={} missing_by_owner={}",
                        rep.gate,
                        rep.total_registered,
                        rep.due_count,
                        rep.live_count,
                        missing_count,
                        missing_list
                    );
                    ExitCode::from(2)
                } else {
                    println!(
                        "registry-check status=passed group=Invariants gate={} registered={} due={} live={} missing=0",
                        rep.gate, rep.total_registered, rep.due_count, rep.live_count
                    );
                    ExitCode::SUCCESS
                }
            }
            Err(finding) => {
                eprintln!("registry-check status=failed {finding}");
                ExitCode::from(1)
            }
        };
    }

    // Standalone perf-ledger check mode when no G0 edges/sites or placement args are supplied.
    if let Some(ref pl_path) = perf_ledger_path
        && !has_g0_inputs
    {
        let raw = match fs::read_to_string(pl_path) {
            Ok(s) => s,
            Err(_) => {
                eprintln!(
                    "registry-check status=unavailable group=PerfLedger row=0 key=perf_ledger.toml reason=MissingFile"
                );
                return ExitCode::from(2);
            }
        };
        return match check_perf_ledger_text(&raw) {
            Ok(rep) => {
                println!(
                    "registry-check status=passed group=PerfLedger rows={} hosted={} native={}",
                    rep.rows, rep.hosted, rep.native
                );
                ExitCode::SUCCESS
            }
            Err(finding) => {
                eprintln!("registry-check status=failed {finding}");
                ExitCode::from(1)
            }
        };
    }

    // Standalone Plan §6.9 page-size literal lint above Frame (`fos-gmu0o.13`).
    if check_page_size_literals_flag && !has_g0_inputs {
        let scan_crates_root = crates_root.clone().unwrap_or_else(|| root.join("crates"));
        if scan_crates_root.is_symlink() || !scan_crates_root.is_dir() {
            eprintln!(
                "registry-check status=unavailable group=PageSizeLint reason=MissingCratesDir"
            );
            return ExitCode::from(2);
        }
        let Ok(rs_files) = load_crates_rust_files(&scan_crates_root, true) else {
            eprintln!("registry-check status=unavailable group=PageSizeLint reason=ScanError");
            return ExitCode::from(2);
        };
        let lint_report = check_page_size_literals(&rs_files);
        if let Some(ref jpath) = page_size_lint_json_path {
            let payload = lint_report.to_json();
            if jpath.as_os_str() == "-" {
                print!("{payload}");
            } else if fs::write(jpath, payload).is_err() {
                eprintln!("registry-check status=unavailable group=PageSizeLint reason=WriteError");
                return ExitCode::from(2);
            }
        }
        if lint_report.files_scanned == 0 {
            eprintln!(
                "registry-check status=unavailable group=PageSizeLint reason=ZeroAuditedFiles"
            );
            return ExitCode::from(2);
        }
        if let Some(first) = lint_report.first_finding() {
            eprintln!(
                "registry-check status=failed {first} violations={} files={} crates={}",
                lint_report.findings.len(),
                lint_report.files_scanned,
                lint_report.crates_scanned
            );
            return ExitCode::from(1);
        }
        println!(
            "registry-check status=passed group=PageSizeLint files={} crates={} named_non_page_consts={} violations=0",
            lint_report.files_scanned,
            lint_report.crates_scanned,
            lint_report.named_non_page_consts_accepted
        );
        return ExitCode::SUCCESS;
    }

    // Standalone `fos-boot` item-level inventory check mode (`fos-gmu0o.3.1`).
    if let Some(ref inv_path) = boot_item_inventory_path
        && placement_targets_path.is_none()
        && !has_g0_inputs
    {
        return match run_standalone_boot_inventory(
            &root,
            inv_path,
            boot_inventory_json_path.as_deref(),
            allow_open_boot_items,
            true,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => code,
        };
    }

    // Standalone GOV.02 G1 placement & expanded-code check mode when no G0 edges/sites args are supplied.
    if let Some(ref p_path) = placement_targets_path
        && !has_g0_inputs
    {
        let (report, boot_report) = match evaluate_placement(p_path) {
            Ok(r) => r,
            Err(code) => return code,
        };
        if let Some(ref br) = boot_report {
            if br.blocking_violations() > 0 {
                if let Some(first) = br.first_blocking() {
                    eprintln!("registry-check status=failed {first}");
                }
                return ExitCode::from(1);
            }
            if !placement_inventory_only && !allow_open_boot_items && br.open_misplaced_items > 0 {
                if let Some(first) = br.first_finding() {
                    eprintln!("registry-check status=failed {first}");
                }
                return ExitCode::from(1);
            }
        }
        if placement_inventory_only {
            println!(
                "registry-check status=inventory group=Placement targets={} files={} edges={} authorized_mods={} misplaced_service={} misplaced_graft={} misplaced_lab={} violations={}",
                report.targets_scanned,
                report.files_scanned,
                report.edges_observed,
                report.authorized_mechanism_modules,
                report.misplaced_service_modules,
                report.misplaced_graft_modules,
                report.misplaced_lab_modules,
                report.findings.len()
            );
            return ExitCode::SUCCESS;
        }
        if let Some(first) = report.first_finding() {
            eprintln!("registry-check status=failed {first}");
            return ExitCode::from(1);
        }
        if let Some(ref br) = boot_report
            && br.open_misplaced_items > 0
        {
            println!(
                "registry-check status=open_findings group=Placement targets={} files={} edges={} authorized_mods={} misplaced_service=0 misplaced_graft=0 misplaced_lab=0 violations=0 boot_tree_clean=false boot_open_misplaced={}",
                report.targets_scanned,
                report.files_scanned,
                report.edges_observed,
                report.authorized_mechanism_modules,
                br.open_misplaced_items
            );
            return ExitCode::SUCCESS;
        }
        println!(
            "registry-check status=passed group=Placement targets={} files={} edges={} authorized_mods={} misplaced_service=0 misplaced_graft=0 misplaced_lab=0 violations=0",
            report.targets_scanned,
            report.files_scanned,
            report.edges_observed,
            report.authorized_mechanism_modules
        );
        return ExitCode::SUCCESS;
    }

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
    let linux_layouts =
        match read_registry(&root, "linux_abi_layouts.json", RegistryGroup::LinuxAbi) {
            Ok(s) => s,
            Err(code) => return code,
        };
    let linux_constants =
        match read_registry(&root, "linux_abi_constants.json", RegistryGroup::LinuxAbi) {
            Ok(s) => s,
            Err(code) => return code,
        };
    let linux_census = match read_registry(&root, "linux_abi_census.json", RegistryGroup::LinuxAbi)
    {
        Ok(s) => s,
        Err(code) => return code,
    };

    let edges = match edges_path.as_deref() {
        Some(p) => match parse_edges_tsv(p) {
            Ok(v) => v,
            Err(_) => {
                eprintln!("registry-check status=unavailable group=Edges reason=MissingInventory");
                return ExitCode::from(2);
            }
        },
        None => Vec::new(),
    };
    if edges.is_empty() && !list_sites {
        eprintln!("registry-check status=unavailable group=Edges reason=MissingInventory");
        return ExitCode::from(2);
    }
    if sites_path.is_none() && targets_path.is_none() {
        eprintln!("registry-check status=unavailable group=Targets reason=MissingInventory");
        return ExitCode::from(2);
    }
    let mut sites = match sites_path {
        Some(path) => match read_unsafe_sites_tsv(&path) {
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
    if list_sites {
        return match list_unsafe_sites(&unsafe_ledger, &sites) {
            Ok((lines, faults)) => {
                for line in &lines {
                    println!("{line}");
                }
                println!("sites={} faults={faults}", sites.len());
                ExitCode::from(u8::from(faults > 0))
            }
            Err(fault) => {
                eprintln!("registry-check status=failed {fault}");
                ExitCode::from(1)
            }
        };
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
        linux_layouts: &linux_layouts,
        linux_constants: &linux_constants,
        linux_census: &linux_census,
    };

    match check_registry_texts(&texts, &sites, &edges) {
        Ok(report) => {
            if check_page_size_literals_flag {
                let scan_crates_root = crates_root.clone().unwrap_or_else(|| root.join("crates"));
                if scan_crates_root.is_symlink() || !scan_crates_root.is_dir() {
                    eprintln!(
                        "registry-check status=unavailable group=PageSizeLint reason=MissingCratesDir"
                    );
                    return ExitCode::from(2);
                }
                let Ok(rs_files) = load_crates_rust_files(&scan_crates_root, true) else {
                    eprintln!(
                        "registry-check status=unavailable group=PageSizeLint reason=ScanError"
                    );
                    return ExitCode::from(2);
                };
                let lint_report = check_page_size_literals(&rs_files);
                if let Some(ref jpath) = page_size_lint_json_path {
                    let payload = lint_report.to_json();
                    if jpath.as_os_str() == "-" {
                        print!("{payload}");
                    } else if fs::write(jpath, payload).is_err() {
                        eprintln!(
                            "registry-check status=unavailable group=PageSizeLint reason=WriteError"
                        );
                        return ExitCode::from(2);
                    }
                }
                if lint_report.files_scanned == 0 {
                    eprintln!(
                        "registry-check status=unavailable group=PageSizeLint reason=ZeroAuditedFiles"
                    );
                    return ExitCode::from(2);
                }
                if let Some(first) = lint_report.first_finding() {
                    eprintln!(
                        "registry-check status=failed {first} violations={} files={} crates={}",
                        lint_report.findings.len(),
                        lint_report.files_scanned,
                        lint_report.crates_scanned
                    );
                    return ExitCode::from(1);
                }
            }
            if check_scripts
                && let Err(code) =
                    run_scripts_check(&root, crates_root.as_deref(), as_of_date.as_deref(), false)
            {
                return code;
            }
            if let Some(ref p_path) = placement_targets_path {
                let (p_report, boot_report) = match evaluate_placement(p_path) {
                    Ok(r) => r,
                    Err(code) => return code,
                };
                if let Some(ref br) = boot_report {
                    if br.blocking_violations() > 0 {
                        if let Some(first) = br.first_blocking() {
                            eprintln!("registry-check status=failed {first}");
                        }
                        return ExitCode::from(1);
                    }
                    if !placement_inventory_only
                        && !allow_open_boot_items
                        && br.open_misplaced_items > 0
                    {
                        if let Some(first) = br.first_finding() {
                            eprintln!("registry-check status=failed {first}");
                        }
                        return ExitCode::from(1);
                    }
                }
                if !placement_inventory_only && let Some(first) = p_report.first_finding() {
                    eprintln!("registry-check status=failed {first}");
                    return ExitCode::from(1);
                }
            } else if let Some(ref inv_path) = boot_item_inventory_path
                && let Err(code) = run_standalone_boot_inventory(
                    &root,
                    inv_path,
                    boot_inventory_json_path.as_deref(),
                    allow_open_boot_items,
                    false,
                )
            {
                return code;
            }
            if let Some((text, commit, lanes)) = &claims
                && let Err(finding) = check_claims_text(text, commit, lanes)
            {
                eprintln!("registry-check status=failed {finding}");
                return ExitCode::from(1);
            }
            if let Some(ref gate) = target_gate {
                let plan_text = match plan_path {
                    Some(ref p) => match fs::read_to_string(p) {
                        Ok(s) => Some(s),
                        Err(_) => {
                            eprintln!(
                                "registry-check status=unavailable group=Invariants row=0 key=plan reason=MissingFile"
                            );
                            return ExitCode::from(2);
                        }
                    },
                    None => {
                        fs::read_to_string(root.join("COMPREHENSIVE_PLAN_FOR_FRANKENOS.md")).ok()
                    }
                };
                let src_root = source_root.as_deref().unwrap_or(root.as_path());
                match check_invariants_for_gate(&invariants, plan_text.as_deref(), gate, |rel| {
                    read_workspace_rel_file(src_root, rel)
                }) {
                    Ok(rep) => {
                        let (missing_count, missing_list) = format_missing_by_owner(&rep);
                        if missing_count > 0 {
                            eprintln!(
                                "registry-check status=did-not-run group=Invariants gate={} registered={} due={} live={} missing={} missing_by_owner={}",
                                rep.gate,
                                rep.total_registered,
                                rep.due_count,
                                rep.live_count,
                                missing_count,
                                missing_list
                            );
                            return ExitCode::from(2);
                        }
                    }
                    Err(finding) => {
                        eprintln!("registry-check status=failed {finding}");
                        return ExitCode::from(1);
                    }
                }
            }
            if let Some(ref pl_path) = perf_ledger_path {
                let raw = match fs::read_to_string(pl_path) {
                    Ok(s) => s,
                    Err(_) => {
                        eprintln!(
                            "registry-check status=unavailable group=PerfLedger row=0 key=perf_ledger.toml reason=MissingFile"
                        );
                        return ExitCode::from(2);
                    }
                };
                if let Err(finding) = check_perf_ledger_text(&raw) {
                    eprintln!("registry-check status=failed {finding}");
                    return ExitCode::from(1);
                }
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
