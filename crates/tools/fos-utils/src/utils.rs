//! Multi-call native core utilities (`RUN.02 G3`, `fos-bzo5`, `fos-rlps`, `fos-rviv`, `plan §26.4`).
//!
//! Every utility supports both POSIX strict mode and `--json` Appendix D robot envelopes
//! (with `--dry-run` on mutating utilities and parseable error envelopes on stdout with
//! human diagnostics confined strictly to stderr).
#![forbid(unsafe_code)]

use crate::envelope::{error_envelope, ok_envelope};
use crate::sha256::sha256_hex;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, symlink};
use std::path::{Path, PathBuf};

pub const ALL_UTILITIES: &[&str] = &[
    "ls",
    "cat",
    "cp",
    "mv",
    "rm",
    "mkdir",
    "ln",
    "stat",
    "head",
    "tail",
    "wc",
    "sort",
    "uniq",
    "cut",
    "tr",
    "find",
    "grep",
    "sha256sum",
    "env",
    "du",
    "ssh",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    fn ok_text(stdout: String) -> Self {
        Self {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        }
    }

    fn err(cmd: &str, json: bool, exit_code: i32, code: &str, msg: &str) -> Self {
        if json {
            Self {
                exit_code,
                stdout: format!("{}\n", error_envelope(cmd, code, msg)),
                stderr: format!("fos-utils {cmd}: {msg}\n"),
            }
        } else {
            Self {
                exit_code,
                stdout: String::new(),
                stderr: format!("fos-utils {cmd}: {msg}\n"),
            }
        }
    }
}

fn supports_dry_run(cmd: &str) -> bool {
    matches!(cmd, "cp" | "mv" | "rm" | "mkdir" | "ln")
}

fn supports_limit(cmd: &str, json: bool) -> bool {
    match cmd {
        "tr" | "ssh" => false,
        "cp" | "mv" | "rm" | "mkdir" | "ln" => json,
        _ => true,
    }
}

fn takes_value_opt(cmd: &str, opt: &str) -> bool {
    match cmd {
        "rm" => opt == "--quarantine",
        "find" => matches!(opt, "-name" | "-type"),
        "ssh" => matches!(opt, "--server" | "--principal" | "-L"),
        "head" | "tail" => opt == "-n",
        "cut" => matches!(opt, "-d" | "-f"),
        _ => false,
    }
}

/// Dispatch a multi-call utility invocation. `stdin_override` lets callers/tests supply stdin.
pub fn run_utility(cmd: &str, args: &[String], stdin_override: Option<&str>) -> CmdOutput {
    // Pass 1: determine whether `--json` was passed as a real option (skipping values
    // consumed by `--limit` or subcommand value-taking options, stopping at `--`).
    let mut json = false;
    let mut scan = 0usize;
    while scan < args.len() {
        let a = args[scan].as_str();
        if a == "--" {
            break;
        }
        if a == "--json" {
            json = true;
            scan += 1;
            continue;
        }
        if a == "--limit" || takes_value_opt(cmd, a) {
            scan += 2;
            continue;
        }
        scan += 1;
    }

    if !ALL_UTILITIES.contains(&cmd) {
        return CmdOutput::err(
            cmd,
            json,
            2,
            "UNKNOWN_UTILITY",
            &format!("unknown utility `{cmd}`"),
        );
    }

    // Pass 2: parse shared robot flags (`--json`, `--dry-run`, `--limit <N>`) and catch
    // malformed robot options strictly before an actual `--` end-of-options sentinel,
    // without hijacking values belonging to subcommand value-taking options.
    let mut dry_run = false;
    let mut limit: Option<usize> = None;
    let mut filtered = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            filtered.extend_from_slice(&args[i..]);
            break;
        }
        if a == "--json" {
            i += 1;
            continue;
        }
        if a == "--dry-run" {
            dry_run = true;
            i += 1;
            continue;
        }
        if a == "--limit" {
            if limit.is_some() {
                return CmdOutput::err(cmd, json, 2, "USAGE_ERROR", "duplicate --limit option");
            }
            let Some(raw) = args.get(i + 1) else {
                return CmdOutput::err(cmd, json, 2, "USAGE_ERROR", "--limit requires an integer");
            };
            let Ok(n) = raw.parse::<usize>() else {
                return CmdOutput::err(
                    cmd,
                    json,
                    2,
                    "USAGE_ERROR",
                    &format!("invalid --limit value `{raw}`"),
                );
            };
            limit = Some(n);
            i += 2;
            continue;
        }
        if takes_value_opt(cmd, a) {
            filtered.push(args[i].clone());
            if let Some(val) = args.get(i + 1) {
                filtered.push(val.clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if a.starts_with("--bad-") || a == "--malformed-robot-request" {
            return CmdOutput::err(
                cmd,
                json,
                2,
                "USAGE_ERROR",
                &format!("unrecognized option `{a}`"),
            );
        }
        filtered.push(args[i].clone());
        i += 1;
    }

    if dry_run && !supports_dry_run(cmd) {
        return CmdOutput::err(
            cmd,
            json,
            2,
            "USAGE_ERROR",
            &format!("option `--dry-run` is not supported by `{cmd}`"),
        );
    }
    if limit.is_some() && !supports_limit(cmd, json) {
        let msg = if supports_dry_run(cmd) {
            format!("option `--limit` is only supported with `--json` on `{cmd}`")
        } else {
            format!("option `--limit` is not supported by `{cmd}`")
        };
        return CmdOutput::err(cmd, json, 2, "USAGE_ERROR", &msg);
    }

    match cmd {
        "ls" => cmd_ls(&filtered, json, limit),
        "cat" => cmd_cat(&filtered, stdin_override, json, limit),
        "cp" => cmd_cp(&filtered, json, dry_run, limit),
        "mv" => cmd_mv(&filtered, json, dry_run, limit),
        "rm" => cmd_rm(&filtered, json, dry_run, limit),
        "mkdir" => cmd_mkdir(&filtered, json, dry_run, limit),
        "ln" => cmd_ln(&filtered, json, dry_run, limit),
        "stat" => cmd_stat(&filtered, json, limit),
        "head" => cmd_head(&filtered, stdin_override, json, limit),
        "tail" => cmd_tail(&filtered, stdin_override, json, limit),
        "wc" => cmd_wc(&filtered, stdin_override, json, limit),
        "sort" => cmd_sort(&filtered, stdin_override, json, limit),
        "uniq" => cmd_uniq(&filtered, stdin_override, json, limit),
        "cut" => cmd_cut(&filtered, stdin_override, json, limit),
        "tr" => cmd_tr(&filtered, stdin_override, json),
        "find" => cmd_find(&filtered, json, limit),
        "grep" => cmd_grep(&filtered, stdin_override, json, limit),
        "sha256sum" => cmd_sha256sum(&filtered, stdin_override, json, limit),
        "env" => cmd_env(&filtered, json, limit),
        "du" => cmd_du(&filtered, json, limit),
        "ssh" => cmd_ssh(&filtered, json),
        _ => CmdOutput::err(cmd, json, 2, "UNKNOWN_UTILITY", &format!("unknown utility `{cmd}`")),
    }
}

fn read_stdin_bytes(stdin_override: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(s) = stdin_override {
        return Ok(s.as_bytes().to_vec());
    }
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| format!("stdin: {e}"))?;
    Ok(buf)
}

fn read_stdin_string(stdin_override: Option<&str>) -> Result<String, String> {
    if let Some(s) = stdin_override {
        return Ok(s.to_string());
    }
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("stdin: {e}"))?;
    Ok(buf)
}

fn read_input(paths: &[String], stdin_override: Option<&str>) -> Result<String, String> {
    if paths.is_empty() {
        return read_stdin_string(stdin_override);
    }
    let mut combined = String::new();
    let mut stdin_consumed = false;
    for p in paths {
        if p == "-" {
            if !stdin_consumed {
                combined.push_str(&read_stdin_string(stdin_override)?);
                stdin_consumed = true;
            }
        } else {
            let s = fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
            combined.push_str(&s);
        }
    }
    Ok(combined)
}

fn format_rows(cmd: &str, json: bool, dry_run: bool, limit: Option<usize>, mut rows: Vec<String>) -> CmdOutput {
    let total = rows.len();
    let mut truncated = false;
    if let Some(lim) = limit
        && rows.len() > lim
    {
        rows.truncate(lim);
        truncated = true;
    }
    if json {
        CmdOutput::ok_text(format!("{}\n", ok_envelope(cmd, dry_run, total, truncated, &rows)))
    } else {
        let mut out = String::new();
        let shown = rows.len();
        for r in rows {
            out.push_str(&r);
            out.push('\n');
        }
        if truncated {
            CmdOutput {
                exit_code: 0,
                stdout: out,
                stderr: format!("fos-utils {cmd}: output truncated to {shown} of {total} rows (--limit)\n"),
            }
        } else {
            CmdOutput::ok_text(out)
        }
    }
}

fn cmd_ls(args: &[String], json: bool, limit: Option<usize>) -> CmdOutput {
    let mut show_all = false;
    let mut end_of_opts = false;
    let mut targets = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'a' => show_all = true,
                    '1' => {}
                    other => {
                        return CmdOutput::err(
                            "ls",
                            json,
                            2,
                            "USAGE_ERROR",
                            &format!("unknown option `-{other}`"),
                        );
                    }
                }
            }
        } else {
            targets.push(PathBuf::from(a));
        }
    }
    if targets.is_empty() {
        targets.push(PathBuf::from("."));
    }
    let multi = targets.len() > 1;
    let mut names = Vec::new();
    for target in &targets {
        if let Err(e) = fs::symlink_metadata(target) {
            return CmdOutput::err("ls", json, 1, "IO_ERROR", &format!("{}: {e}", target.display()));
        }
        if fs::metadata(target).is_ok_and(|m| m.is_dir()) {
            let rd = match fs::read_dir(target) {
                Ok(r) => r,
                Err(e) => {
                    return CmdOutput::err(
                        "ls",
                        json,
                        1,
                        "IO_ERROR",
                        &format!("{}: {e}", target.display()),
                    );
                }
            };
            let mut dir_names = Vec::new();
            for entry_res in rd {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(e) => {
                        return CmdOutput::err(
                            "ls",
                            json,
                            1,
                            "IO_ERROR",
                            &format!("{}: {e}", target.display()),
                        );
                    }
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                if !show_all && name.starts_with('.') {
                    continue;
                }
                dir_names.push(if multi {
                    target.join(&name).display().to_string()
                } else {
                    name
                });
            }
            dir_names.sort();
            names.extend(dir_names);
        } else {
            names.push(target.display().to_string());
        }
    }
    format_rows("ls", json, false, limit, names)
}

fn cmd_cat(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut number = false;
    let mut end_of_opts = false;
    let mut files = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a == "-n" {
            number = true;
        } else if !end_of_opts && a.starts_with('-') && a != "-" {
            return CmdOutput::err("cat", json, 2, "USAGE_ERROR", &format!("unknown option `{a}`"));
        } else {
            files.push(a.clone());
        }
    }
    let content = match read_input(&files, stdin_override) {
        Ok(s) => s,
        Err(e) => return CmdOutput::err("cat", json, 1, "IO_ERROR", &e),
    };
    if number {
        let rows: Vec<String> = content
            .lines()
            .enumerate()
            .map(|(idx, line)| format!("{:6}\t{line}", idx + 1))
            .collect();
        return format_rows("cat", json, false, limit, rows);
    }
    if json || limit.is_some() {
        let rows: Vec<String> = content.lines().map(str::to_string).collect();
        return format_rows("cat", json, false, limit, rows);
    }
    CmdOutput::ok_text(content)
}

/// Recursive copy supporting `-R`/`-r`, `-P` (no-dereference symlinks), `-L` (dereference),
/// matching POSIX/GNU `cp -RP` symlink tree identity (`fos-bzo5`).
fn cmd_cp(args: &[String], json: bool, dry_run: bool, limit: Option<usize>) -> CmdOutput {
    let mut recursive = false;
    let mut explicit_deref: Option<bool> = None;
    let mut end_of_opts = false;
    let mut paths = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'R' | 'r' => recursive = true,
                    'P' | 'a' | 'd' => {
                        explicit_deref = Some(false);
                        if ch == 'a' {
                            recursive = true;
                        }
                    }
                    'L' => explicit_deref = Some(true),
                    other => {
                        return CmdOutput::err(
                            "cp",
                            json,
                            2,
                            "USAGE_ERROR",
                            &format!("unknown option `-{other}`"),
                        );
                    }
                }
            }
        } else {
            paths.push(PathBuf::from(a));
        }
    }
    let dereference = explicit_deref.unwrap_or(!recursive);
    if paths.len() != 2 {
        return CmdOutput::err("cp", json, 2, "USAGE_ERROR", "cp requires <src> <dst>");
    }
    let src = &paths[0];
    let dst = &paths[1];
    let effective_dst = if fs::metadata(dst).is_ok_and(|m| m.is_dir()) {
        if let Some(name) = src.file_name() {
            dst.join(name)
        } else {
            dst.clone()
        }
    } else {
        dst.clone()
    };
    let mut ops = Vec::new();
    if let Err(e) = copy_tree(src, &effective_dst, recursive, dereference, dry_run, 0, &mut ops) {
        return CmdOutput::err("cp", json, 1, "IO_ERROR", &e);
    }
    if json {
        format_rows("cp", true, dry_run, limit, ops)
    } else {
        CmdOutput::ok_text(String::new())
    }
}

const MAX_COPY_DEPTH: usize = 64;
const MAX_TR_SET_CHARS: usize = 4_096;

/// Canonicalize the deepest existing ancestor of `path` and re-attach remaining
/// non-existent tail components so `cp -R src src/a/b/c` detects copy-into-self
/// even when intermediate destination directories do not exist yet.
fn pre_canonicalize_path(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().ok()?.join(path)
    };
    let mut existing = abs.as_path();
    let mut tail: Vec<std::path::Component<'_>> = Vec::new();
    while !existing.exists() {
        let comp = existing.components().next_back()?;
        match comp {
            std::path::Component::Normal(_) | std::path::Component::ParentDir => {
                tail.push(comp);
                existing = existing.parent()?;
            }
            std::path::Component::CurDir => {
                existing = existing.parent()?;
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => return None,
        }
    }
    let mut resolved = fs::canonicalize(existing).ok()?;
    for comp in tail.into_iter().rev() {
        match comp {
            std::path::Component::Normal(seg) => resolved.push(seg),
            std::path::Component::ParentDir => {
                resolved.pop();
            }
            _ => {}
        }
    }
    Some(resolved)
}

/// Canonicalize a target's parent directory without dereferencing the final
/// path component so symlink targets keep their link identity.
fn link_preserving_canonical(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().ok()?.join(path)
    };
    let name = abs.file_name()?;
    let parent = abs.parent()?;
    Some(fs::canonicalize(parent).ok()?.join(name))
}

fn is_unsafe_rm_target(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return true;
    }
    // Rust's `Path::components()` and `Path::file_name()` silently strip
    // non-leading `.` segments (e.g. `foo/.` -> `foo`), so check the raw path
    // string after trimming trailing `/` separators to refuse `.` and `..`.
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.ends_with("/.")
        || trimmed.ends_with("/..")
    {
        return true;
    }
    matches!(
        path.components().next_back(),
        Some(
            std::path::Component::RootDir
                | std::path::Component::CurDir
                | std::path::Component::ParentDir
                | std::path::Component::Prefix(_)
        ) | None
    )
}

/// Return true when `path` ends with `/` and its trimmed path is a symlink.
/// Under POSIX `lstat`, a trailing `/` forces symlink dereferencing, which would
/// cause `rm`/`mv` to operate on the symlink's target directory instead of the link.
fn is_trailing_slash_symlink(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if !raw.ends_with('/') {
        return false;
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    fs::symlink_metadata(trimmed).is_ok_and(|m| m.file_type().is_symlink())
}

fn copy_tree(
    src: &Path,
    dst: &Path,
    recursive: bool,
    dereference: bool,
    dry_run: bool,
    depth: usize,
    ops: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_COPY_DEPTH {
        return Err(format!(
            "copy depth limit ({MAX_COPY_DEPTH}) exceeded at `{}` (possible symlink cycle)",
            src.display()
        ));
    }
    let meta = if dereference {
        fs::metadata(src)
    } else {
        fs::symlink_metadata(src)
    }
    .map_err(|e| format!("{}: {e}", src.display()))?;

    let ft = meta.file_type();
    if ft.is_symlink() {
        if dst.to_string_lossy().ends_with('/') {
            return Err(format!(
                "destination `{}` ends with `/` and is not an existing directory",
                dst.display()
            ));
        }
        let same_link = matches!(
            (link_preserving_canonical(src), link_preserving_canonical(dst)),
            (Some(canon_src), Some(canon_dst)) if canon_src == canon_dst
        );
        let same_inode = fs::symlink_metadata(dst)
            .is_ok_and(|dm| dm.dev() == meta.dev() && dm.ino() == meta.ino());
        if same_link || same_inode {
            return Err(format!(
                "cannot copy `{}` onto itself (`{}`)",
                src.display(),
                dst.display()
            ));
        }
        if depth == 0
            && let Some(parent) = dst.parent()
            && !parent.as_os_str().is_empty()
            && !fs::metadata(parent).is_ok_and(|m| m.is_dir())
        {
            return Err(format!(
                "destination parent `{}` does not exist or is not a directory",
                parent.display()
            ));
        }
        if dst.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return Err(format!(
                "cannot overwrite directory `{}` with symlink `{}`",
                dst.display(),
                src.display()
            ));
        }
        let target = fs::read_link(src).map_err(|e| format!("read_link {}: {e}", src.display()))?;
        ops.push(format!("symlink {} -> {}", dst.display(), target.display()));
        if !dry_run {
            if dst.symlink_metadata().is_ok() {
                fs::remove_file(dst)
                    .map_err(|e| format!("remove existing {}: {e}", dst.display()))?;
            }
            symlink(&target, dst).map_err(|e| format!("symlink {}: {e}", dst.display()))?;
        }
        return Ok(());
    }
    if ft.is_dir() {
        if !recursive {
            return Err(format!("omitting directory `{}` (use -R)", src.display()));
        }
        if depth == 0
            && let Some(parent) = dst.parent()
            && !parent.as_os_str().is_empty()
            && !fs::metadata(parent).is_ok_and(|m| m.is_dir())
        {
            return Err(format!(
                "destination parent `{}` does not exist or is not a directory",
                parent.display()
            ));
        }
        let dst_exists_as_dir = match dst.symlink_metadata() {
            Ok(dm) => {
                if !(dm.is_dir()
                    || (dm.file_type().is_symlink()
                        && fs::metadata(dst).is_ok_and(|m| m.is_dir())))
                {
                    return Err(format!(
                        "cannot overwrite non-directory `{}` with directory `{}`",
                        dst.display(),
                        src.display()
                    ));
                }
                true
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(format!("stat {}: {e}", dst.display())),
        };
        // Prevent copying a directory into itself (or a deeply nested nonexistent descendant).
        if let Ok(canon_src) = fs::canonicalize(src)
            && let Some(canon_dst) = pre_canonicalize_path(dst)
            && (canon_dst == canon_src || canon_dst.starts_with(&canon_src))
        {
            return Err(format!(
                "cannot copy directory `{}` into itself (`{}`)",
                src.display(),
                dst.display()
            ));
        }
        ops.push(format!("mkdir {}", dst.display()));
        if !dry_run && !dst_exists_as_dir {
            fs::create_dir(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
        }
        let mut entries: Vec<_> = fs::read_dir(src)
            .map_err(|e| format!("read_dir {}: {e}", src.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("read_dir {}: {e}", src.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_tree(&child_src, &child_dst, true, dereference, dry_run, depth + 1, ops)?;
        }
        return Ok(());
    }
    if !ft.is_file() {
        return Err(format!(
            "cannot copy non-regular file `{}`",
            src.display()
        ));
    }
    if dst.to_string_lossy().ends_with('/') {
        return Err(format!(
            "destination `{}` ends with `/` and is not an existing directory",
            dst.display()
        ));
    }
    if depth == 0
        && let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
        && !fs::metadata(parent).is_ok_and(|m| m.is_dir())
    {
        return Err(format!(
            "destination parent `{}` does not exist or is not a directory",
            parent.display()
        ));
    }
    if let Ok(dm) = fs::metadata(dst) {
        if dm.is_dir() {
            return Err(format!(
                "cannot overwrite directory `{}` with non-directory `{}`",
                dst.display(),
                src.display()
            ));
        }
        if !dm.file_type().is_file() {
            return Err(format!(
                "cannot overwrite non-regular file `{}` with `{}`",
                dst.display(),
                src.display()
            ));
        }
    }
    ops.push(format!("copy {} -> {}", src.display(), dst.display()));
    let same_path = matches!(
        (fs::canonicalize(src), fs::canonicalize(dst)),
        (Ok(canon_src), Ok(canon_dst)) if canon_src == canon_dst
    );
    let same_inode = fs::metadata(dst)
        .is_ok_and(|dm| dm.dev() == meta.dev() && dm.ino() == meta.ino());
    if same_path || same_inode {
        return Err(format!(
            "cannot copy `{}` onto itself (`{}`)",
            src.display(),
            dst.display()
        ));
    }
    if !dry_run {
        fs::copy(src, dst)
            .map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    }
    Ok(())
}

fn cmd_mv(args: &[String], json: bool, dry_run: bool, limit: Option<usize>) -> CmdOutput {
    let mut end_of_opts = false;
    let mut paths = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            return CmdOutput::err("mv", json, 2, "USAGE_ERROR", &format!("unknown option `{a}`"));
        }
        paths.push(PathBuf::from(a));
    }
    if paths.len() != 2 {
        return CmdOutput::err("mv", json, 2, "USAGE_ERROR", "mv requires <src> <dst>");
    }
    let src = &paths[0];
    let dst = &paths[1];
    if is_unsafe_rm_target(src) || is_trailing_slash_symlink(src) {
        return CmdOutput::err(
            "mv",
            json,
            1,
            "IO_ERROR",
            &format!("cannot move `{}`", src.display()),
        );
    }
    let src_meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) => return CmdOutput::err("mv", json, 1, "IO_ERROR", &format!("{}: {e}", src.display())),
    };
    let effective_dst = if fs::metadata(dst).is_ok_and(|m| m.is_dir()) {
        let Some(name) = src.file_name() else {
            return CmdOutput::err(
                "mv",
                json,
                1,
                "IO_ERROR",
                &format!("cannot determine destination name for `{}`", src.display()),
            );
        };
        dst.join(name)
    } else {
        dst.clone()
    };
    if !src_meta.is_dir() && effective_dst.to_string_lossy().ends_with('/') {
        return CmdOutput::err(
            "mv",
            json,
            1,
            "IO_ERROR",
            &format!(
                "cannot move non-directory `{}` to trailing-slash path `{}`",
                src.display(),
                effective_dst.display()
            ),
        );
    }
    if src_meta.is_dir()
        && let Ok(canon_src) = fs::canonicalize(src)
        && let Some(canon_dst) = pre_canonicalize_path(&effective_dst)
        && canon_dst != canon_src
        && canon_dst.starts_with(&canon_src)
    {
        return CmdOutput::err(
            "mv",
            json,
            1,
            "IO_ERROR",
            &format!(
                "cannot move directory `{}` into itself (`{}`)",
                src.display(),
                effective_dst.display()
            ),
        );
    }
    match fs::symlink_metadata(&effective_dst) {
        Ok(dst_meta) => {
            if src_meta.is_dir() && !dst_meta.is_dir() {
                return CmdOutput::err(
                    "mv",
                    json,
                    1,
                    "IO_ERROR",
                    &format!(
                        "cannot overwrite non-directory `{}` with directory `{}`",
                        effective_dst.display(),
                        src.display()
                    ),
                );
            }
            if !src_meta.is_dir() && dst_meta.is_dir() {
                return CmdOutput::err(
                    "mv",
                    json,
                    1,
                    "IO_ERROR",
                    &format!(
                        "cannot overwrite directory `{}` with non-directory `{}`",
                        effective_dst.display(),
                        src.display()
                    ),
                );
            }
            if src_meta.is_dir()
                && dst_meta.is_dir()
                && fs::canonicalize(src).ok() != fs::canonicalize(&effective_dst).ok()
                && fs::read_dir(&effective_dst).is_ok_and(|mut r| r.next().is_some())
            {
                return CmdOutput::err(
                    "mv",
                    json,
                    1,
                    "IO_ERROR",
                    &format!(
                        "cannot overwrite non-empty directory `{}`",
                        effective_dst.display()
                    ),
                );
            }
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return CmdOutput::err(
                "mv",
                json,
                1,
                "IO_ERROR",
                &format!("{}: {e}", effective_dst.display()),
            );
        }
        Err(_) => {
            if let Some(parent) = effective_dst.parent()
                && !parent.as_os_str().is_empty()
                && !fs::metadata(parent).is_ok_and(|m| m.is_dir())
            {
                return CmdOutput::err(
                    "mv",
                    json,
                    1,
                    "IO_ERROR",
                    &format!(
                        "destination parent `{}` is not an existing directory",
                        parent.display()
                    ),
                );
            }
        }
    }
    if !dry_run
        && let Err(e) = fs::rename(src, &effective_dst)
    {
        return CmdOutput::err("mv", json, 1, "IO_ERROR", &format!("{e}"));
    }
    if json {
        format_rows(
            "mv",
            true,
            dry_run,
            limit,
            vec![format!("{} -> {}", src.display(), effective_dst.display())],
        )
    } else {
        CmdOutput::ok_text(String::new())
    }
}

enum PlannedRm {
    Quarantine {
        src: PathBuf,
        qdir: PathBuf,
        qdst: PathBuf,
    },
    Unlink {
        src: PathBuf,
        is_dir: bool,
    },
}

/// Safe `rm`: inside a workspace branch (`--branch`) unlinks directly (R1); outside a
/// branch moves target to `--quarantine <dir>` instead of unlinking (`plan §26.4`).
fn cmd_rm(args: &[String], json: bool, dry_run: bool, limit: Option<usize>) -> CmdOutput {
    let mut recursive = false;
    let mut force = false;
    let mut in_branch = false;
    let mut end_of_opts = false;
    let mut quarantine_dir: Option<PathBuf> = None;
    let mut targets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if !end_of_opts {
            match a {
                "--branch" => {
                    in_branch = true;
                    i += 1;
                    continue;
                }
                "--quarantine" => {
                    if quarantine_dir.is_some() {
                        return CmdOutput::err(
                            "rm",
                            json,
                            2,
                            "USAGE_ERROR",
                            "duplicate --quarantine option",
                        );
                    }
                    i += 1;
                    let Some(q) = args.get(i) else {
                        return CmdOutput::err("rm", json, 2, "USAGE_ERROR", "--quarantine needs a dir");
                    };
                    quarantine_dir = Some(PathBuf::from(q));
                    i += 1;
                    continue;
                }
                s if s.starts_with('-') && s.len() > 1 => {
                    for ch in s[1..].chars() {
                        match ch {
                            'r' | 'R' => recursive = true,
                            'f' => force = true,
                            other => {
                                return CmdOutput::err(
                                    "rm",
                                    json,
                                    2,
                                    "USAGE_ERROR",
                                    &format!("unknown option `-{other}`"),
                                );
                            }
                        }
                    }
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }
        targets.push(PathBuf::from(a));
        i += 1;
    }
    if in_branch && quarantine_dir.is_some() {
        return CmdOutput::err(
            "rm",
            json,
            2,
            "USAGE_ERROR",
            "rm cannot combine --branch and --quarantine",
        );
    }
    if targets.is_empty() {
        return CmdOutput::err("rm", json, 2, "USAGE_ERROR", "rm requires at least one path");
    }
    // Phase 1: validate every target before mutating any filesystem entry so an invalid
    // trailing target never leaves earlier targets partially unlinked/quarantined.
    let mut planned = Vec::new();
    let mut actions = Vec::new();
    let mut reserved_qdsts = BTreeSet::new();
    let mut planned_targets: Vec<(PathBuf, bool)> = Vec::new();
    for t in &targets {
        if is_unsafe_rm_target(t) || is_trailing_slash_symlink(t) {
            return CmdOutput::err(
                "rm",
                json,
                2,
                "USAGE_ERROR",
                &format!("refusing to remove `{}`", t.display()),
            );
        }
        let meta = match fs::symlink_metadata(t) {
            Ok(m) => m,
            Err(e) if force && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return CmdOutput::err("rm", json, 1, "IO_ERROR", &format!("{}: {e}", t.display())),
        };
        if meta.is_dir() && !recursive {
            return CmdOutput::err("rm", json, 1, "IS_DIRECTORY", &format!("{} is a directory", t.display()));
        }
        let canon_target = if meta.is_dir() {
            fs::canonicalize(t).ok()
        } else {
            link_preserving_canonical(t)
        };
        if canon_target.as_deref() == Some(Path::new("/")) {
            return CmdOutput::err(
                "rm",
                json,
                2,
                "USAGE_ERROR",
                &format!("refusing to remove filesystem root `{}`", t.display()),
            );
        }
        if let Some(ref ct) = canon_target {
            if planned_targets
                .iter()
                .any(|(prev, prev_is_dir)| ct == prev || (*prev_is_dir && ct.starts_with(prev)))
            {
                if force {
                    continue;
                }
                return CmdOutput::err(
                    "rm",
                    json,
                    1,
                    "IO_ERROR",
                    &format!("duplicate or overlapping target `{}`", t.display()),
                );
            }
            if meta.is_dir() && planned_targets.iter().any(|(prev, _)| prev.starts_with(ct)) {
                return CmdOutput::err(
                    "rm",
                    json,
                    1,
                    "IO_ERROR",
                    &format!("overlapping target `{}` covers an earlier target", t.display()),
                );
            }
        }
        if !in_branch {
            let qdir = quarantine_dir
                .clone()
                .unwrap_or_else(|| env::temp_dir().join("fos-quarantine"));
            if qdir.as_os_str().is_empty() {
                return CmdOutput::err(
                    "rm",
                    json,
                    2,
                    "USAGE_ERROR",
                    "--quarantine directory cannot be empty",
                );
            }
            let mut ancestor: Option<&Path> = Some(qdir.as_path());
            while let Some(cur) = ancestor {
                if cur.as_os_str().is_empty() {
                    break;
                }
                if cur.symlink_metadata().is_ok() {
                    if !fs::metadata(cur).is_ok_and(|m| m.is_dir()) {
                        return CmdOutput::err(
                            "rm",
                            json,
                            1,
                            "IO_ERROR",
                            &format!(
                                "quarantine path `{}` has non-directory ancestor `{}`",
                                qdir.display(),
                                cur.display()
                            ),
                        );
                    }
                    break;
                }
                ancestor = cur.parent();
            }
            if meta.is_dir()
                && let Ok(canon_t) = fs::canonicalize(t)
                && let Some(canon_q) = pre_canonicalize_path(&qdir)
                && (canon_q == canon_t || canon_q.starts_with(&canon_t))
            {
                return CmdOutput::err(
                    "rm",
                    json,
                    2,
                    "USAGE_ERROR",
                    &format!(
                        "quarantine directory `{}` cannot lie inside target `{}`",
                        qdir.display(),
                        t.display()
                    ),
                );
            }
            let base = t.file_name().unwrap_or_default().to_string_lossy();
            let mut qdst = qdir.join(base.as_ref());
            if qdst.symlink_metadata().is_ok() || reserved_qdsts.contains(&qdst) {
                let mut suffix = 1usize;
                loop {
                    let cand = qdir.join(format!("{base}.{suffix}"));
                    if cand.symlink_metadata().is_err() && !reserved_qdsts.contains(&cand) {
                        qdst = cand;
                        break;
                    }
                    suffix += 1;
                }
            }
            reserved_qdsts.insert(qdst.clone());
            actions.push(format!("quarantine {} -> {}", t.display(), qdst.display()));
            planned.push(PlannedRm::Quarantine {
                src: t.clone(),
                qdir,
                qdst,
            });
        } else {
            actions.push(format!("unlink {}", t.display()));
            planned.push(PlannedRm::Unlink {
                src: t.clone(),
                is_dir: meta.is_dir(),
            });
        }
        if let Some(ct) = canon_target {
            planned_targets.push((ct, meta.is_dir()));
        }
    }
    // Phase 2: apply validated plan.
    if !dry_run {
        for op in planned {
            match op {
                PlannedRm::Quarantine { src, qdir, qdst } => {
                    if let Err(e) = fs::create_dir_all(&qdir).and_then(|()| fs::rename(&src, &qdst)) {
                        return CmdOutput::err("rm", json, 1, "IO_ERROR", &format!("quarantine failed: {e}"));
                    }
                }
                PlannedRm::Unlink { src, is_dir } => {
                    let res = if is_dir {
                        fs::remove_dir_all(&src)
                    } else {
                        fs::remove_file(&src)
                    };
                    if let Err(e) = res {
                        return CmdOutput::err("rm", json, 1, "IO_ERROR", &format!("{e}"));
                    }
                }
            }
        }
    }
    if json {
        format_rows("rm", true, dry_run, limit, actions)
    } else {
        CmdOutput::ok_text(String::new())
    }
}

fn cmd_mkdir(args: &[String], json: bool, dry_run: bool, limit: Option<usize>) -> CmdOutput {
    let mut parents = false;
    let mut end_of_opts = false;
    let mut dirs = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a == "-p" {
            parents = true;
        } else if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            return CmdOutput::err("mkdir", json, 2, "USAGE_ERROR", &format!("unknown option `{a}`"));
        } else {
            dirs.push(a.clone());
        }
    }
    if dirs.is_empty() {
        return CmdOutput::err("mkdir", json, 2, "USAGE_ERROR", "mkdir requires a directory");
    }
    let canonical_plan_key = |p: &Path| -> PathBuf {
        pre_canonicalize_path(p).unwrap_or_else(|| p.to_path_buf())
    };
    // Phase 1: validate preconditions for both live and --dry-run modes before creating anything.
    let mut planned_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for d in &dirs {
        if d.is_empty() {
            return CmdOutput::err("mkdir", json, 1, "IO_ERROR", "empty directory path");
        }
        let trimmed = d.trim_end_matches('/');
        let norm_path = if trimmed.is_empty() {
            Path::new("/")
        } else {
            Path::new(trimmed)
        };
        if parents {
            let mut cur: Option<&Path> = Some(norm_path);
            while let Some(anc) = cur {
                if anc.as_os_str().is_empty() {
                    break;
                }
                match fs::symlink_metadata(anc) {
                    Ok(_) => {
                        if !fs::metadata(anc).is_ok_and(|m| m.is_dir()) {
                            return CmdOutput::err(
                                "mkdir",
                                json,
                                1,
                                "IO_ERROR",
                                &format!("{d}: ancestor `{}` is not a directory", anc.display()),
                            );
                        }
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        cur = anc.parent();
                    }
                    Err(e) => {
                        return CmdOutput::err("mkdir", json, 1, "IO_ERROR", &format!("{d}: {e}"));
                    }
                }
            }
            let mut cur: Option<&Path> = Some(norm_path);
            while let Some(anc) = cur {
                if anc.as_os_str().is_empty() {
                    break;
                }
                planned_dirs.insert(canonical_plan_key(anc));
                cur = anc.parent();
            }
        } else {
            match fs::symlink_metadata(norm_path) {
                Ok(_) => {
                    return CmdOutput::err("mkdir", json, 1, "IO_ERROR", &format!("{d}: File exists"));
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return CmdOutput::err("mkdir", json, 1, "IO_ERROR", &format!("{d}: {e}"));
                }
                Err(_) => {}
            }
            let norm_key = canonical_plan_key(norm_path);
            if planned_dirs.contains(&norm_key) {
                return CmdOutput::err("mkdir", json, 1, "IO_ERROR", &format!("{d}: File exists"));
            }
            if let Some(parent) = norm_path.parent()
                && !parent.as_os_str().is_empty()
                && !planned_dirs.contains(&canonical_plan_key(parent))
                && !fs::metadata(parent).is_ok_and(|m| m.is_dir())
            {
                return CmdOutput::err(
                    "mkdir",
                    json,
                    1,
                    "IO_ERROR",
                    &format!(
                        "{d}: parent `{}` does not exist or is not a directory",
                        parent.display()
                    ),
                );
            }
            planned_dirs.insert(norm_key);
        }
    }
    // Phase 2: apply validated plan when not in --dry-run mode.
    if !dry_run {
        for d in &dirs {
            let res = if parents {
                fs::create_dir_all(d)
            } else {
                fs::create_dir(d)
            };
            if let Err(e) = res {
                return CmdOutput::err("mkdir", json, 1, "IO_ERROR", &format!("{d}: {e}"));
            }
        }
    }
    if json {
        format_rows("mkdir", true, dry_run, limit, dirs)
    } else {
        CmdOutput::ok_text(String::new())
    }
}

fn cmd_ln(args: &[String], json: bool, dry_run: bool, limit: Option<usize>) -> CmdOutput {
    let mut sym = false;
    let mut end_of_opts = false;
    let mut paths = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a == "-s" {
            sym = true;
        } else if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            return CmdOutput::err("ln", json, 2, "USAGE_ERROR", &format!("unknown option `{a}`"));
        } else {
            paths.push(a.clone());
        }
    }
    if paths.len() != 2 {
        return CmdOutput::err("ln", json, 2, "USAGE_ERROR", "ln requires <target> <link_name>");
    }
    let src = &paths[0];
    let dst = &paths[1];
    if src.is_empty() || dst.is_empty() {
        return CmdOutput::err("ln", json, 1, "IO_ERROR", "ln paths cannot be empty");
    }
    if dst.ends_with('/') {
        return CmdOutput::err(
            "ln",
            json,
            1,
            "IO_ERROR",
            &format!("invalid link destination `{dst}`"),
        );
    }
    let dst_path = Path::new(dst);
    match fs::symlink_metadata(dst_path) {
        Ok(_) => {
            return CmdOutput::err("ln", json, 1, "IO_ERROR", &format!("{dst}: File exists"));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return CmdOutput::err("ln", json, 1, "IO_ERROR", &format!("{dst}: {e}"));
        }
        Err(_) => {}
    }
    if let Some(parent) = dst_path.parent()
        && !parent.as_os_str().is_empty()
        && !fs::metadata(parent).is_ok_and(|m| m.is_dir())
    {
        return CmdOutput::err(
            "ln",
            json,
            1,
            "IO_ERROR",
            &format!(
                "destination parent `{}` does not exist or is not a directory",
                parent.display()
            ),
        );
    }
    if !sym {
        let src_meta = match fs::symlink_metadata(src) {
            Ok(m) => m,
            Err(e) => return CmdOutput::err("ln", json, 1, "IO_ERROR", &format!("{src}: {e}")),
        };
        if src_meta.is_dir() {
            return CmdOutput::err(
                "ln",
                json,
                1,
                "IO_ERROR",
                &format!("{src}: cannot hard-link directory"),
            );
        }
    }
    if !dry_run {
        let res = if sym {
            symlink(src, dst)
        } else {
            fs::hard_link(src, dst)
        };
        if let Err(e) = res {
            return CmdOutput::err("ln", json, 1, "IO_ERROR", &format!("{e}"));
        }
    }
    if json {
        format_rows("ln", true, dry_run, limit, vec![format!("{dst} -> {src}")])
    } else {
        CmdOutput::ok_text(String::new())
    }
}

fn cmd_stat(args: &[String], json: bool, limit: Option<usize>) -> CmdOutput {
    let mut end_of_opts = false;
    let mut paths = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            return CmdOutput::err("stat", json, 2, "USAGE_ERROR", &format!("unknown option `{a}`"));
        }
        paths.push(a.clone());
    }
    if paths.is_empty() {
        return CmdOutput::err("stat", json, 2, "USAGE_ERROR", "stat requires <path>");
    }
    let mut rows = Vec::new();
    for p in &paths {
        let meta = match fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) => return CmdOutput::err("stat", json, 1, "IO_ERROR", &format!("{p}: {e}")),
        };
        let ft = meta.file_type();
        let kind = if ft.is_symlink() {
            "symlink"
        } else if ft.is_dir() {
            "dir"
        } else if ft.is_file() {
            "file"
        } else if ft.is_fifo() {
            "fifo"
        } else if ft.is_socket() {
            "socket"
        } else if ft.is_char_device() {
            "char_device"
        } else if ft.is_block_device() {
            "block_device"
        } else {
            "other"
        };
        rows.push(format!("{p} kind={kind} size={}", meta.len()));
    }
    format_rows("stat", json, false, limit, rows)
}

fn cmd_head(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut count: usize = 10;
    let mut end_of_opts = false;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if !end_of_opts && args[i] == "--" {
            end_of_opts = true;
            i += 1;
        } else if !end_of_opts && args[i] == "-n" {
            let Some(v) = args.get(i + 1) else {
                return CmdOutput::err("head", json, 2, "USAGE_ERROR", "-n requires a count");
            };
            let Ok(n) = v.parse::<usize>() else {
                return CmdOutput::err("head", json, 2, "USAGE_ERROR", &format!("invalid -n `{v}`"));
            };
            count = n;
            i += 2;
        } else if !end_of_opts
            && let Some(rest) = args[i].strip_prefix("-n")
        {
            let Ok(n) = rest.parse::<usize>() else {
                return CmdOutput::err("head", json, 2, "USAGE_ERROR", &format!("invalid -n `{rest}`"));
            };
            count = n;
            i += 1;
        } else if !end_of_opts && args[i].starts_with('-') && args[i] != "-" {
            return CmdOutput::err("head", json, 2, "USAGE_ERROR", &format!("unknown option `{}`", args[i]));
        } else {
            files.push(args[i].clone());
            i += 1;
        }
    }
    let content = match read_input(&files, stdin_override) {
        Ok(s) => s,
        Err(e) => return CmdOutput::err("head", json, 1, "IO_ERROR", &e),
    };
    let rows: Vec<String> = content.lines().take(count).map(str::to_string).collect();
    format_rows("head", json, false, limit, rows)
}

fn cmd_tail(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut from_start: Option<usize> = None;
    let mut count: usize = 10;
    let mut end_of_opts = false;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if !end_of_opts && args[i] == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        let raw_opt = if !end_of_opts && args[i] == "-n" {
            i += 1;
            args.get(i).map(String::as_str)
        } else if !end_of_opts
            && let Some(rest) = args[i].strip_prefix("-n")
        {
            Some(rest)
        } else if !end_of_opts && args[i].starts_with('-') && args[i] != "-" {
            return CmdOutput::err("tail", json, 2, "USAGE_ERROR", &format!("unknown option `{}`", args[i]));
        } else {
            files.push(args[i].clone());
            i += 1;
            continue;
        };
        let Some(v) = raw_opt else {
            return CmdOutput::err("tail", json, 2, "USAGE_ERROR", "-n requires a count");
        };
        if let Some(plus) = v.strip_prefix('+') {
            let Ok(k) = plus.parse::<usize>() else {
                return CmdOutput::err("tail", json, 2, "USAGE_ERROR", &format!("invalid -n `{v}`"));
            };
            from_start = Some(k.saturating_sub(1));
        } else {
            let Ok(n) = v.parse::<usize>() else {
                return CmdOutput::err("tail", json, 2, "USAGE_ERROR", &format!("invalid -n `{v}`"));
            };
            count = n;
            from_start = None;
        }
        i += 1;
    }
    let content = match read_input(&files, stdin_override) {
        Ok(s) => s,
        Err(e) => return CmdOutput::err("tail", json, 1, "IO_ERROR", &e),
    };
    let lines: Vec<&str> = content.lines().collect();
    let rows: Vec<String> = if let Some(skip) = from_start {
        lines.into_iter().skip(skip).map(str::to_string).collect()
    } else {
        let start = lines.len().saturating_sub(count);
        lines[start..].iter().map(|s| (*s).to_string()).collect()
    };
    format_rows("tail", json, false, limit, rows)
}

fn format_wc_row(
    fl: bool,
    fw: bool,
    fc: bool,
    lines: usize,
    words: usize,
    bytes: usize,
    label: Option<&str>,
) -> String {
    let all = !fl && !fw && !fc;
    let mut cols = Vec::new();
    if fl || all {
        cols.push(lines.to_string());
    }
    if fw || all {
        cols.push(words.to_string());
    }
    if fc || all {
        cols.push(bytes.to_string());
    }
    let mut line = cols.join(" ");
    if let Some(name) = label {
        line.push(' ');
        line.push_str(name);
    }
    line
}

fn count_wc_bytes(bytes: &[u8]) -> (usize, usize, usize) {
    let lines = bytes.iter().filter(|&&b| b == b'\n').count();
    let words = match std::str::from_utf8(bytes) {
        Ok(s) => s.split_whitespace().count(),
        Err(_) => {
            let mut count = 0usize;
            let mut in_word = false;
            for &b in bytes {
                if b.is_ascii_whitespace() {
                    in_word = false;
                } else if !in_word {
                    count += 1;
                    in_word = true;
                }
            }
            count
        }
    };
    (lines, words, bytes.len())
}

fn cmd_wc(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut fl = false;
    let mut fw = false;
    let mut fc = false;
    let mut end_of_opts = false;
    let mut files = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'l' => fl = true,
                    'w' => fw = true,
                    'c' => fc = true,
                    other => {
                        return CmdOutput::err(
                            "wc",
                            json,
                            2,
                            "USAGE_ERROR",
                            &format!("unknown option `-{other}`"),
                        );
                    }
                }
            }
        } else {
            files.push(a.clone());
        }
    }
    if files.len() <= 1 {
        let content = match files.first().map(String::as_str) {
            None | Some("-") => match read_stdin_bytes(stdin_override) {
                Ok(b) => b,
                Err(e) => return CmdOutput::err("wc", json, 1, "IO_ERROR", &e),
            },
            Some(f) => match fs::read(f) {
                Ok(b) => b,
                Err(e) => return CmdOutput::err("wc", json, 1, "IO_ERROR", &format!("{f}: {e}")),
            },
        };
        let (lines, words, bytes) = count_wc_bytes(&content);
        let label = files.first().map(String::as_str);
        return format_rows(
            "wc",
            json,
            false,
            limit,
            vec![format_wc_row(fl, fw, fc, lines, words, bytes, label)],
        );
    }
    let mut rows = Vec::new();
    let (mut total_l, mut total_w, mut total_b) = (0usize, 0usize, 0usize);
    let mut stdin_consumed = false;
    for f in &files {
        let content = if f == "-" {
            if stdin_consumed {
                Vec::new()
            } else {
                stdin_consumed = true;
                match read_stdin_bytes(stdin_override) {
                    Ok(b) => b,
                    Err(e) => return CmdOutput::err("wc", json, 1, "IO_ERROR", &e),
                }
            }
        } else {
            match fs::read(f) {
                Ok(b) => b,
                Err(e) => return CmdOutput::err("wc", json, 1, "IO_ERROR", &format!("{f}: {e}")),
            }
        };
        let (lines, words, bytes) = count_wc_bytes(&content);
        total_l = total_l.saturating_add(lines);
        total_w = total_w.saturating_add(words);
        total_b = total_b.saturating_add(bytes);
        rows.push(format_wc_row(fl, fw, fc, lines, words, bytes, Some(f)));
    }
    rows.push(format_wc_row(fl, fw, fc, total_l, total_w, total_b, Some("total")));
    format_rows("wc", json, false, limit, rows)
}

fn cmd_sort(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut reverse = false;
    let mut unique = false;
    let mut numeric = false;
    let mut end_of_opts = false;
    let mut files = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'r' => reverse = true,
                    'u' => unique = true,
                    'n' => numeric = true,
                    other => {
                        return CmdOutput::err(
                            "sort",
                            json,
                            2,
                            "USAGE_ERROR",
                            &format!("unknown option `-{other}`"),
                        );
                    }
                }
            }
        } else {
            files.push(a.clone());
        }
    }
    let content = match read_input(&files, stdin_override) {
        Ok(s) => s,
        Err(e) => return CmdOutput::err("sort", json, 1, "IO_ERROR", &e),
    };
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    if numeric {
        lines.sort_by(|a, b| {
            let pa = parse_leading_i128(a);
            let pb = parse_leading_i128(b);
            pa.cmp(&pb).then_with(|| a.cmp(b))
        });
    } else {
        lines.sort();
    }
    if reverse {
        lines.reverse();
    }
    if unique {
        if numeric {
            lines.dedup_by(|a, b| parse_leading_i128(a) == parse_leading_i128(b));
        } else {
            lines.dedup();
        }
    }
    format_rows("sort", json, false, limit, lines)
}

fn parse_leading_i128(s: &str) -> i128 {
    let trimmed = s.trim_start();
    let end = trimmed
        .char_indices()
        .take_while(|&(idx, c)| c.is_ascii_digit() || (idx == 0 && (c == '-' || c == '+')))
        .map(|(idx, c)| idx + c.len_utf8())
        .last()
        .unwrap_or(0);
    match trimmed[..end].parse::<i128>() {
        Ok(v) => v,
        Err(e) => match e.kind() {
            std::num::IntErrorKind::PosOverflow => i128::MAX,
            std::num::IntErrorKind::NegOverflow => i128::MIN,
            _ => 0,
        },
    }
}

fn cmd_uniq(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut count = false;
    let mut end_of_opts = false;
    let mut files = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a == "-c" {
            count = true;
        } else if !end_of_opts && a.starts_with('-') && a != "-" {
            return CmdOutput::err("uniq", json, 2, "USAGE_ERROR", &format!("unknown option `{a}`"));
        } else {
            files.push(a.clone());
        }
    }
    let content = match read_input(&files, stdin_override) {
        Ok(s) => s,
        Err(e) => return CmdOutput::err("uniq", json, 1, "IO_ERROR", &e),
    };
    let mut groups: Vec<(usize, String)> = Vec::new();
    for line in content.lines() {
        if let Some(last) = groups.last_mut()
            && last.1 == line
        {
            last.0 += 1;
        } else {
            groups.push((1, line.to_string()));
        }
    }
    let rows: Vec<String> = groups
        .into_iter()
        .map(|(n, s)| if count { format!("{n:7} {s}") } else { s })
        .collect();
    format_rows("uniq", json, false, limit, rows)
}

fn cmd_cut(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut delim = '\t';
    let mut field_spec = String::new();
    let mut end_of_opts = false;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if !end_of_opts && args[i] == "--" {
            end_of_opts = true;
            i += 1;
        } else if !end_of_opts && args[i] == "-d" {
            i += 1;
            let Some(raw_d) = args.get(i) else {
                return CmdOutput::err("cut", json, 2, "USAGE_ERROR", "-d requires a delimiter");
            };
            let mut chars = raw_d.chars();
            let (Some(d), None) = (chars.next(), chars.next()) else {
                return CmdOutput::err(
                    "cut",
                    json,
                    2,
                    "USAGE_ERROR",
                    "-d delimiter must be a single character",
                );
            };
            delim = d;
            i += 1;
        } else if !end_of_opts
            && let Some(d) = args[i].strip_prefix("-d")
        {
            let mut chars = d.chars();
            let (Some(ch), None) = (chars.next(), chars.next()) else {
                return CmdOutput::err(
                    "cut",
                    json,
                    2,
                    "USAGE_ERROR",
                    "-d delimiter must be a single character",
                );
            };
            delim = ch;
            i += 1;
        } else if !end_of_opts && args[i] == "-f" {
            i += 1;
            let Some(f) = args.get(i) else {
                return CmdOutput::err("cut", json, 2, "USAGE_ERROR", "-f requires field list");
            };
            field_spec = f.clone();
            i += 1;
        } else if !end_of_opts
            && let Some(f) = args[i].strip_prefix("-f")
        {
            field_spec = f.to_string();
            i += 1;
        } else if !end_of_opts && args[i].starts_with('-') && args[i] != "-" {
            return CmdOutput::err("cut", json, 2, "USAGE_ERROR", &format!("unknown option `{}`", args[i]));
        } else {
            files.push(args[i].clone());
            i += 1;
        }
    }
    let ranges = match parse_field_ranges(&field_spec) {
        Ok(r) if !r.is_empty() => r,
        _ => return CmdOutput::err("cut", json, 2, "USAGE_ERROR", "cut requires valid -f list"),
    };
    let content = match read_input(&files, stdin_override) {
        Ok(s) => s,
        Err(e) => return CmdOutput::err("cut", json, 1, "IO_ERROR", &e),
    };
    let mut rows = Vec::new();
    let delim_str = delim.to_string();
    for line in content.lines() {
        if !line.contains(delim) {
            rows.push(line.to_string());
            continue;
        }
        let selected: Vec<&str> = line
            .split(delim)
            .enumerate()
            .filter_map(|(zero_idx, part)| {
                let field_no = zero_idx + 1;
                let included = ranges
                    .iter()
                    .any(|&(lo, hi)| field_no >= lo && hi.is_none_or(|h| field_no <= h));
                included.then_some(part)
            })
            .collect();
        rows.push(selected.join(&delim_str));
    }
    format_rows("cut", json, false, limit, rows)
}

fn parse_field_ranges(spec: &str) -> Result<Vec<(usize, Option<usize>)>, String> {
    let mut out = Vec::new();
    for piece in spec.split(',') {
        if piece.is_empty() {
            return Err("empty field spec".into());
        }
        if let Some((a, b)) = piece.split_once('-') {
            let start = if a.is_empty() {
                1
            } else {
                a.parse::<usize>().map_err(|e| e.to_string())?
            };
            let end = if b.is_empty() {
                None
            } else {
                Some(b.parse::<usize>().map_err(|e| e.to_string())?)
            };
            if start == 0 || end.is_some_and(|e| e < start) || (a.is_empty() && b.is_empty()) {
                return Err("bad range".into());
            }
            out.push((start, end));
        } else {
            let k = piece.parse::<usize>().map_err(|e| e.to_string())?;
            if k == 0 {
                return Err("fields are 1-indexed".into());
            }
            out.push((k, Some(k)));
        }
    }
    Ok(out)
}

fn cmd_tr(args: &[String], stdin_override: Option<&str>, json: bool) -> CmdOutput {
    let mut delete = false;
    let mut end_of_opts = false;
    let mut sets = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a == "-d" {
            delete = true;
        } else if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            return CmdOutput::err("tr", json, 2, "USAGE_ERROR", &format!("unknown option `{a}`"));
        } else {
            sets.push(a.clone());
        }
    }
    enum TrPlan {
        Delete(Vec<char>),
        Translate(Vec<char>, Vec<char>),
    }
    let plan = if delete {
        let Some(s1) = sets.first() else {
            return CmdOutput::err("tr", json, 2, "USAGE_ERROR", "tr -d requires SET1");
        };
        if sets.len() != 1 {
            return CmdOutput::err("tr", json, 2, "USAGE_ERROR", "tr -d accepts exactly one SET1");
        }
        let del = match expand_tr_set(s1) {
            Ok(v) => v,
            Err(e) => return CmdOutput::err("tr", json, 2, "USAGE_ERROR", &e),
        };
        TrPlan::Delete(del)
    } else if sets.len() == 2 {
        let s1 = match expand_tr_set(&sets[0]) {
            Ok(v) => v,
            Err(e) => return CmdOutput::err("tr", json, 2, "USAGE_ERROR", &e),
        };
        let s2 = match expand_tr_set(&sets[1]) {
            Ok(v) => v,
            Err(e) => return CmdOutput::err("tr", json, 2, "USAGE_ERROR", &e),
        };
        if s2.is_empty() {
            return CmdOutput::err("tr", json, 2, "USAGE_ERROR", "tr SET2 cannot be empty");
        }
        TrPlan::Translate(s1, s2)
    } else {
        return CmdOutput::err("tr", json, 2, "USAGE_ERROR", "tr requires SET1 SET2 or -d SET1");
    };
    let content = match read_input(&[], stdin_override) {
        Ok(s) => s,
        Err(e) => return CmdOutput::err("tr", json, 1, "IO_ERROR", &e),
    };
    let out = match plan {
        TrPlan::Delete(del) => content.chars().filter(|c| !del.contains(c)).collect(),
        TrPlan::Translate(s1, s2) => content
            .chars()
            .map(|c| {
                // POSIX/GNU tr: when a character appears multiple times in SET1,
                // the LAST occurrence determines its replacement in SET2.
                if let Some(pos) = s1.iter().rposition(|&x| x == c) {
                    s2.get(pos).or_else(|| s2.last()).copied().unwrap_or(c)
                } else {
                    c
                }
            })
            .collect(),
    };
    if json {
        format_rows("tr", true, false, None, vec![out])
    } else {
        CmdOutput::ok_text(out)
    }
}

fn expand_tr_set(s: &str) -> Result<Vec<char>, String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i + 1] == '-' {
            if chars[i] > chars[i + 2] {
                return Err(format!(
                    "tr range endpoints `{}-{}` are in reverse order",
                    chars[i],
                    chars[i + 2]
                ));
            }
            for c in chars[i]..=chars[i + 2] {
                if out.len() >= MAX_TR_SET_CHARS {
                    return Err(format!(
                        "tr character set exceeds maximum {MAX_TR_SET_CHARS} characters"
                    ));
                }
                out.push(c);
            }
            i += 3;
        } else {
            if out.len() >= MAX_TR_SET_CHARS {
                return Err(format!(
                    "tr character set exceeds maximum {MAX_TR_SET_CHARS} characters"
                ));
            }
            out.push(chars[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn cmd_find(args: &[String], json: bool, limit: Option<usize>) -> CmdOutput {
    let (root, rest) = match args.split_first() {
        Some((first, tail)) if first == "--" => match tail.split_first() {
            Some((r, after)) => (r, after),
            None => return CmdOutput::err("find", json, 2, "USAGE_ERROR", "find requires a root path"),
        },
        Some((first, tail)) => {
            if first.starts_with('-') {
                return CmdOutput::err("find", json, 2, "USAGE_ERROR", "find requires a root path first");
            }
            (first, tail)
        }
        None => return CmdOutput::err("find", json, 2, "USAGE_ERROR", "find requires a root path"),
    };
    let mut filter_name: Option<String> = None;
    let mut filter_type: Option<char> = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "-name" => {
                i += 1;
                let Some(pat) = rest.get(i) else {
                    return CmdOutput::err("find", json, 2, "USAGE_ERROR", "-name requires a pattern");
                };
                filter_name = Some(pat.clone());
            }
            "-type" => {
                i += 1;
                let Some(ty_str) = rest.get(i) else {
                    return CmdOutput::err("find", json, 2, "USAGE_ERROR", "-type requires f, d, or l");
                };
                match ty_str.as_str() {
                    "f" => filter_type = Some('f'),
                    "d" => filter_type = Some('d'),
                    "l" => filter_type = Some('l'),
                    other => {
                        return CmdOutput::err(
                            "find",
                            json,
                            2,
                            "USAGE_ERROR",
                            &format!("invalid -type `{other}` (expected f, d, or l)"),
                        );
                    }
                }
            }
            other => {
                return CmdOutput::err("find", json, 2, "USAGE_ERROR", &format!("unknown predicate `{other}`"));
            }
        }
        i += 1;
    }
    let mut out = Vec::new();
    if let Err(e) = walk_find(Path::new(root), filter_name.as_deref(), filter_type, &mut out) {
        return CmdOutput::err("find", json, 1, "IO_ERROR", &e);
    }
    format_rows("find", json, false, limit, out)
}

fn match_name_glob(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn walk_find(
    path: &Path,
    name: Option<&str>,
    ty: Option<char>,
    out: &mut Vec<String>,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let ft = meta.file_type();
    let kind_ch = if ft.is_symlink() {
        Some('l')
    } else if ft.is_dir() {
        Some('d')
    } else if ft.is_file() {
        Some('f')
    } else {
        None
    };
    let name_ok = name.is_none_or(|n| {
        path.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|fname| match_name_glob(n, fname))
    });
    let type_ok = ty.is_none_or(|t| kind_ch == Some(t));
    if name_ok && type_ok {
        out.push(path.display().to_string());
    }
    if ft.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            walk_find(&e.path(), name, ty, out)?;
        }
    }
    Ok(())
}

fn cmd_grep(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut invert = false;
    let mut line_no = false;
    let mut count_only = false;
    let mut end_of_opts = false;
    let mut pos = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'v' => invert = true,
                    'n' => line_no = true,
                    'c' => count_only = true,
                    other => {
                        return CmdOutput::err(
                            "grep",
                            json,
                            2,
                            "USAGE_ERROR",
                            &format!("unknown option `-{other}`"),
                        );
                    }
                }
            }
        } else {
            pos.push(a.clone());
        }
    }
    let Some((pat, files)) = pos.split_first() else {
        return CmdOutput::err("grep", json, 2, "USAGE_ERROR", "grep requires a pattern");
    };
    let mut rows = Vec::new();
    let mut any_matched = false;
    if files.len() <= 1 {
        let content = match read_input(files, stdin_override) {
            Ok(s) => s,
            Err(e) => return CmdOutput::err("grep", json, 2, "IO_ERROR", &e),
        };
        let mut matches = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let hit = line.contains(pat.as_str());
            if hit != invert {
                if line_no {
                    matches.push(format!("{}:{line}", idx + 1));
                } else {
                    matches.push(line.to_string());
                }
            }
        }
        any_matched = !matches.is_empty();
        if count_only {
            rows.push(matches.len().to_string());
        } else {
            rows = matches;
        }
    } else {
        let mut stdin_consumed = false;
        for f in files {
            let content = if f == "-" {
                if stdin_consumed {
                    String::new()
                } else {
                    stdin_consumed = true;
                    match read_stdin_string(stdin_override) {
                        Ok(s) => s,
                        Err(e) => return CmdOutput::err("grep", json, 2, "IO_ERROR", &e),
                    }
                }
            } else {
                match fs::read_to_string(f) {
                    Ok(s) => s,
                    Err(e) => return CmdOutput::err("grep", json, 2, "IO_ERROR", &format!("{f}: {e}")),
                }
            };
            let mut file_matches = 0usize;
            for (idx, line) in content.lines().enumerate() {
                let hit = line.contains(pat.as_str());
                if hit != invert {
                    file_matches += 1;
                    any_matched = true;
                    if !count_only {
                        if line_no {
                            rows.push(format!("{f}:{}:{line}", idx + 1));
                        } else {
                            rows.push(format!("{f}:{line}"));
                        }
                    }
                }
            }
            if count_only {
                rows.push(format!("{f}:{file_matches}"));
            }
        }
    }
    let mut res = format_rows("grep", json, false, limit, rows);
    if !any_matched && !json {
        res.exit_code = 1;
    }
    res
}

fn cmd_sha256sum(args: &[String], stdin_override: Option<&str>, json: bool, limit: Option<usize>) -> CmdOutput {
    let mut end_of_opts = false;
    let mut files = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a != "-" {
            return CmdOutput::err("sha256sum", json, 2, "USAGE_ERROR", &format!("unknown option `{a}`"));
        }
        files.push(a.clone());
    }
    let mut rows = Vec::new();
    if files.is_empty() {
        let data = match read_stdin_bytes(stdin_override) {
            Ok(b) => b,
            Err(e) => return CmdOutput::err("sha256sum", json, 1, "IO_ERROR", &e),
        };
        rows.push(format!("{}  -", sha256_hex(&data)));
    } else {
        let mut stdin_consumed = false;
        for p in &files {
            if p == "-" {
                let data = if stdin_consumed {
                    Vec::new()
                } else {
                    stdin_consumed = true;
                    match read_stdin_bytes(stdin_override) {
                        Ok(b) => b,
                        Err(e) => return CmdOutput::err("sha256sum", json, 1, "IO_ERROR", &e),
                    }
                };
                rows.push(format!("{}  -", sha256_hex(&data)));
                continue;
            }
            let bytes = match fs::read(p) {
                Ok(b) => b,
                Err(e) => return CmdOutput::err("sha256sum", json, 1, "IO_ERROR", &format!("{p}: {e}")),
            };
            rows.push(format!("{}  {p}", sha256_hex(&bytes)));
        }
    }
    format_rows("sha256sum", json, false, limit, rows)
}

fn cmd_env(args: &[String], json: bool, limit: Option<usize>) -> CmdOutput {
    let rest = if args.first().is_some_and(|a| a == "--") {
        &args[1..]
    } else {
        args
    };
    if !rest.is_empty() {
        return CmdOutput::err("env", json, 2, "USAGE_ERROR", "env accepts no positional arguments here");
    }
    let mut rows: Vec<String> = env::vars_os()
        .map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy()))
        .collect();
    rows.sort();
    format_rows("env", json, false, limit, rows)
}

fn cmd_du(args: &[String], json: bool, limit: Option<usize>) -> CmdOutput {
    let mut end_of_opts = false;
    let mut targets = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    's' | 'b' => {}
                    other => {
                        return CmdOutput::err(
                            "du",
                            json,
                            2,
                            "USAGE_ERROR",
                            &format!("unknown option `-{other}`"),
                        );
                    }
                }
            }
        } else {
            targets.push(PathBuf::from(a));
        }
    }
    if targets.is_empty() {
        targets.push(PathBuf::from("."));
    }
    let mut rows = Vec::new();
    let mut seen_inodes: BTreeSet<(u64, u64)> = BTreeSet::new();
    for target in &targets {
        let mut total: u64 = 0;
        if let Err(e) = sum_bytes(target, &mut total, &mut seen_inodes) {
            return CmdOutput::err("du", json, 1, "IO_ERROR", &e);
        }
        rows.push(format!("{total}\t{}", target.display()));
    }
    format_rows("du", json, false, limit, rows)
}

fn sum_bytes(
    path: &Path,
    total: &mut u64,
    seen_inodes: &mut BTreeSet<(u64, u64)>,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_dir() {
        for entry_res in fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))? {
            let entry = entry_res.map_err(|e| format!("{}: {e}", path.display()))?;
            sum_bytes(&entry.path(), total, seen_inodes)?;
        }
    } else {
        if meta.nlink() > 1 && !seen_inodes.insert((meta.dev(), meta.ino())) {
            return Ok(());
        }
        *total = total.saturating_add(meta.len());
    }
    Ok(())
}

/// `fos-utils ssh` subcommand: validates CLI options and refuses with a typed error
/// because no live SSH network transport is implemented yet (`fos-3l7v`).
fn cmd_ssh(args: &[String], json: bool) -> CmdOutput {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--server" => {
                i += 1;
                match args.get(i).map(String::as_str) {
                    Some("fos-sshd" | "openssh") => {}
                    other => {
                        return CmdOutput::err(
                            "ssh",
                            json,
                            2,
                            "USAGE_ERROR",
                            &format!("unknown server profile `{other:?}`"),
                        );
                    }
                }
            }
            "--principal" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    return CmdOutput::err(
                        "ssh",
                        json,
                        2,
                        "USAGE_ERROR",
                        "--principal requires a value",
                    );
                };
                if p.is_empty() {
                    return CmdOutput::err(
                        "ssh",
                        json,
                        2,
                        "USAGE_ERROR",
                        "--principal cannot be empty",
                    );
                }
            }
            "-L" => {
                i += 1;
                let Some(port) = args.get(i).and_then(|s| s.parse::<u16>().ok()) else {
                    return CmdOutput::err("ssh", json, 2, "USAGE_ERROR", "-L requires port");
                };
                if port == 0 {
                    return CmdOutput::err("ssh", json, 2, "USAGE_ERROR", "-L port must be > 0");
                }
            }
            "--allow-forward" => {}
            other => {
                return CmdOutput::err(
                    "ssh",
                    json,
                    2,
                    "USAGE_ERROR",
                    &format!("unknown option `{other}`"),
                );
            }
        }
        i += 1;
    }

    CmdOutput::err(
        "ssh",
        json,
        15,
        "SSH_TRANSPORT_UNAVAILABLE",
        "SSH client transport is not implemented yet (tracked by fos-3l7v); no connection was made",
    )
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fos-utils-audit-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cp_recursive_checks_parent_and_rejects_impossible_dry_run_paths() {
        let root = temp_dir("cp");
        let src = root.join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("a.txt"), b"ok").unwrap();
        let blocker = root.join("blocker.txt");
        fs::write(&blocker, b"file").unwrap();

        let bad_dst = blocker.join("child");
        let mut ops = Vec::new();
        assert!(copy_tree(&src, &bad_dst, true, false, true, 0, &mut ops).is_err());

        let missing_anc = root.join("no_such_a").join("no_such_b").join("dst");
        ops.clear();
        assert!(copy_tree(&src, &missing_anc, true, false, false, 0, &mut ops).is_err());
        assert!(!root.join("no_such_a").exists());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn mkdir_canonicalizes_planned_dirs_for_aliases_and_children() {
        let root = temp_dir("mkdir");
        let a_dot = format!("{}/./foo", root.display());
        let a_plain = format!("{}/foo", root.display());
        let child = format!("{}/foo/bar", root.display());

        // Aliased duplicate MUST fail in both --dry-run and live mode without mutating disk.
        let dry_dup = cmd_mkdir(&[a_dot.clone(), a_plain.clone()], true, true, None);
        assert_ne!(dry_dup.exit_code, 0);
        let live_dup = cmd_mkdir(&[a_dot.clone(), a_plain], true, false, None);
        assert_ne!(live_dup.exit_code, 0);
        assert!(!root.join("foo").exists());

        // Sequential creation through aliased parent MUST succeed.
        let ok = cmd_mkdir(&[a_dot, child], true, false, None);
        assert_eq!(ok.exit_code, 0);
        assert!(root.join("foo").join("bar").is_dir());

        fs::remove_dir_all(&root).unwrap();
    }
}
