//! POSIX shell evaluator & region-bound pipeline executor (`RUN.01 G3`, `plan §26.4`).
#![forbid(unsafe_code)]

use crate::job_region::{
    JobBudget, JobRegion, ReversibilityClass, SIGINT_EXIT_CODE, StageSpec,
};
use crate::parser::{AndOrOp, Command, RedirectKind, Word, WordPart, parse_script};
use crate::ext4_volume::{DEFAULT_VOLUME_BLOCKS, EntryKind, Ext4Volume};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const SERVICES_STATE_PATH: &str = "/var/lib/fos/services.state";
const ZONES_STATE_PATH: &str = "/var/lib/fos/zones.state";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRecord {
    pub name: String,
    pub image: String,
    pub root_path: String,
    pub rights: String,
    pub state: String,
    pub region_id: u64,
    pub generation: u32,
    pub exec_count: u32,
    pub last_exec_mode: String,
    pub active_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRegistryState {
    pub next_region_id: u64,
    pub zones: BTreeMap<String, ZoneRecord>,
    pub revoked_tokens: Vec<String>,
}

impl ZoneRegistryState {
    pub fn empty() -> Self {
        Self {
            next_region_id: 100,
            zones: BTreeMap::new(),
            revoked_tokens: Vec::new(),
        }
    }

    fn encode(&self) -> String {
        let mut out = format!("ZSTATE\t{}\n", self.next_region_id);
        for rec in self.zones.values() {
            let tok = rec.active_token.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "ZONE\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{tok}\n",
                rec.name,
                rec.image,
                rec.root_path,
                rec.rights,
                rec.state,
                rec.region_id,
                rec.generation,
                rec.exec_count,
                rec.last_exec_mode,
            ));
        }
        for rev in &self.revoked_tokens {
            out.push_str(&format!("ZREVOKED\t{rev}\n"));
        }
        out
    }

    fn decode(text: &str) -> Result<Self, String> {
        let mut next_region_id = 100u64;
        let mut zones = BTreeMap::new();
        let mut revoked_tokens = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.first().copied() {
                Some("ZSTATE") if parts.len() == 2 => {
                    next_region_id = parts[1]
                        .parse::<u64>()
                        .map_err(|_| "bad ZSTATE next_region_id".to_string())?;
                }
                Some("ZONE") if parts.len() == 11 => {
                    let region_id = parts[6]
                        .parse::<u64>()
                        .map_err(|_| "bad ZONE region_id".to_string())?;
                    let generation = parts[7]
                        .parse::<u32>()
                        .map_err(|_| "bad ZONE generation".to_string())?;
                    let exec_count = parts[8]
                        .parse::<u32>()
                        .map_err(|_| "bad ZONE exec_count".to_string())?;
                    let active_token = if parts[10] == "-" {
                        None
                    } else {
                        Some(parts[10].to_string())
                    };
                    zones.insert(
                        parts[1].to_string(),
                        ZoneRecord {
                            name: parts[1].to_string(),
                            image: parts[2].to_string(),
                            root_path: parts[3].to_string(),
                            rights: parts[4].to_string(),
                            state: parts[5].to_string(),
                            region_id,
                            generation,
                            exec_count,
                            last_exec_mode: parts[9].to_string(),
                            active_token,
                        },
                    );
                }
                Some("ZREVOKED") if parts.len() == 2 => {
                    revoked_tokens.push(parts[1].to_string());
                }
                Some("") | None => {}
                _ => return Err(format!("corrupt zones.state line `{line}`")),
            }
        }
        Ok(Self {
            next_region_id,
            zones,
            revoked_tokens,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    pub name: String,
    pub state: String,
    pub region_id: u64,
    pub generation: u32,
    pub restarts: u32,
    pub active_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSupervisionState {
    pub next_region_id: u64,
    pub services: BTreeMap<String, ServiceRecord>,
    pub revoked_tokens: Vec<String>,
}

impl ServiceSupervisionState {
    pub fn default_bootstrap() -> Self {
        let mut services = BTreeMap::new();
        for (idx, name) in ["ffsd", "witnessd", "example"].iter().enumerate() {
            let rid = (idx as u64) + 1;
            services.insert(
                (*name).to_string(),
                ServiceRecord {
                    name: (*name).to_string(),
                    state: "ready".into(),
                    region_id: rid,
                    generation: 1,
                    restarts: 0,
                    active_token: Some(format!("svc:{name}:r{rid}:g1:live")),
                },
            );
        }
        Self {
            next_region_id: 4,
            services,
            revoked_tokens: Vec::new(),
        }
    }

    fn encode(&self) -> String {
        let mut out = format!("STATE\t{}\n", self.next_region_id);
        for rec in self.services.values() {
            let tok = rec.active_token.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "SVC\t{}\t{}\t{}\t{}\t{}\t{tok}\n",
                rec.name, rec.state, rec.region_id, rec.generation, rec.restarts
            ));
        }
        for rev in &self.revoked_tokens {
            out.push_str(&format!("REVOKED\t{rev}\n"));
        }
        out
    }

    fn decode(text: &str) -> Result<Self, String> {
        let mut next_region_id = 1u64;
        let mut services = BTreeMap::new();
        let mut revoked_tokens = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.first().copied() {
                Some("STATE") if parts.len() == 2 => {
                    next_region_id = parts[1]
                        .parse::<u64>()
                        .map_err(|_| "bad STATE next_region_id".to_string())?;
                }
                Some("SVC") if parts.len() == 7 => {
                    let region_id = parts[3]
                        .parse::<u64>()
                        .map_err(|_| "bad SVC region_id".to_string())?;
                    let generation = parts[4]
                        .parse::<u32>()
                        .map_err(|_| "bad SVC generation".to_string())?;
                    let restarts = parts[5]
                        .parse::<u32>()
                        .map_err(|_| "bad SVC restarts".to_string())?;
                    let active_token = if parts[6] == "-" {
                        None
                    } else {
                        Some(parts[6].to_string())
                    };
                    services.insert(
                        parts[1].to_string(),
                        ServiceRecord {
                            name: parts[1].to_string(),
                            state: parts[2].to_string(),
                            region_id,
                            generation,
                            restarts,
                            active_token,
                        },
                    );
                }
                Some("REVOKED") if parts.len() == 2 => {
                    revoked_tokens.push(parts[1].to_string());
                }
                Some("") | None => {}
                _ => return Err(format!("corrupt services.state line `{line}`")),
            }
        }
        Ok(Self {
            next_region_id,
            services,
            revoked_tokens,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub job_regions_closed: usize,
    pub last_region_quiescent: bool,
}

#[derive(Debug, Clone)]
pub struct ShellState {
    vars: BTreeMap<String, String>,
    local_scopes: Vec<BTreeMap<String, Option<String>>>,
    functions: BTreeMap<String, Command>,
    positional: Vec<String>,
    pub last_status: i32,
    pub pipefail: bool,
    pub errexit: bool,
    pub exit_requested: Option<i32>,
    pub return_requested: Option<i32>,
    next_region_id: u64,
    pub job_regions_closed: usize,
    pub last_region_quiescent: bool,
    ext4_root_path: Option<PathBuf>,
    cwd: String,
    zone_jail_root: Option<String>,
    zone_read_only: bool,
    services: ServiceSupervisionState,
    zones: ZoneRegistryState,
}

impl Default for ShellState {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellState {
    pub fn new() -> Self {
        let mut vars = BTreeMap::new();
        vars.insert("IFS".into(), " \t\n".into());
        vars.insert("HOME".into(), "/home/agent".into());
        vars.insert("PWD".into(), "/".into());
        Self {
            vars,
            local_scopes: Vec::new(),
            functions: BTreeMap::new(),
            positional: Vec::new(),
            last_status: 0,
            pipefail: false,
            errexit: false,
            exit_requested: None,
            return_requested: None,
            next_region_id: 1,
            job_regions_closed: 0,
            last_region_quiescent: true,
            ext4_root_path: None,
            cwd: "/".to_string(),
            zone_jail_root: None,
            zone_read_only: false,
            services: ServiceSupervisionState::default_bootstrap(),
            zones: ZoneRegistryState::empty(),
        }
    }

    /// Mount an existing standard `ffsd` ext4 root disk image onto this shell session.
    pub fn with_ext4_root(path: PathBuf) -> Result<Self, String> {
        let mut sh = Self::new();
        sh.mount_ext4_root(path)?;
        Ok(sh)
    }

    /// Open an existing standard ext4 root image or format & bootstrap a fresh FrankenOS root
    /// (`/etc/os-release`, `/home/agent`, `/var/lib/fos/services.state`) if the file does not exist.
    pub fn init_or_open_ext4_root(path: PathBuf) -> Result<Self, String> {
        if !path.is_file() {
            let mut vol = Ext4Volume::create_file(&path, DEFAULT_VOLUME_BLOCKS, "FrankenOS")
                .map_err(|e| format!("format ext4 root {}: {e}", path.display()))?;
            vol.mkdir_p("/etc")
                .map_err(|e| format!("mkdir /etc: {e}"))?;
            vol.mkdir_p("/home/agent")
                .map_err(|e| format!("mkdir /home/agent: {e}"))?;
            vol.mkdir_p("/var/lib/fos")
                .map_err(|e| format!("mkdir /var/lib/fos: {e}"))?;
            vol.write_file(
                "/etc/os-release",
                b"NAME=\"FrankenOS\"\nVERSION=\"0.1-g1\"\nID=frankenos\n",
            )
            .map_err(|e| format!("write /etc/os-release: {e}"))?;
            let svc = ServiceSupervisionState::default_bootstrap();
            vol.write_file(SERVICES_STATE_PATH, svc.encode().as_bytes())
                .map_err(|e| format!("write {SERVICES_STATE_PATH}: {e}"))?;
        }
        Self::with_ext4_root(path)
    }

    pub fn mount_ext4_root(&mut self, path: PathBuf) -> Result<(), String> {
        let vol = Ext4Volume::open_file(&path)
            .map_err(|e| format!("mount ext4 root {}: {e}", path.display()))?;
        if let Ok(raw) = vol.read_file(SERVICES_STATE_PATH)
            && let Ok(text) = std::str::from_utf8(&raw)
            && let Ok(decoded) = ServiceSupervisionState::decode(text)
        {
            self.services = decoded;
        }
        if let Ok(raw) = vol.read_file(ZONES_STATE_PATH)
            && let Ok(text) = std::str::from_utf8(&raw)
            && let Ok(decoded) = ZoneRegistryState::decode(text)
        {
            self.zones = decoded;
        }
        self.ext4_root_path = Some(path);
        self.cwd = "/".to_string();
        self.set_var("PWD", "/".to_string());
        Ok(())
    }

    pub fn ext4_root_path(&self) -> Option<&Path> {
        self.ext4_root_path.as_deref()
    }

    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    fn check_zone_writable(&self) -> Result<(), String> {
        if self.zone_read_only {
            return Err("EACCES: read-only zone".to_string());
        }
        Ok(())
    }

    /// Resolve a logical path strictly within `self.cwd`, refusing any `..` escape above a
    /// confined zone jail (`FOS-INV-10` / Doctrine C12). Returns `(logical_path, physical_ext4_path)`.
    fn resolve_logical_and_physical(&self, raw: &str) -> Result<(String, String), String> {
        let combined = if raw.starts_with('/') {
            raw.to_string()
        } else if self.cwd == "/" {
            format!("/{raw}")
        } else {
            format!("{}/{raw}", self.cwd)
        };
        let mut parts: Vec<&str> = Vec::new();
        for seg in combined.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if parts.is_empty() {
                    if let Some(ref jail) = self.zone_jail_root {
                        return Err(format!("PERMISSION_DENIED: zone escape above {jail} refused"));
                    }
                } else {
                    parts.pop();
                }
            } else {
                parts.push(seg);
            }
        }
        let logical = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        let physical = match self.zone_jail_root.as_deref() {
            Some(jail) => {
                if logical == "/" {
                    jail.to_string()
                } else {
                    format!("{jail}{logical}")
                }
            }
            None => logical.clone(),
        };
        Ok((logical, physical))
    }

    fn resolve_ext4_path_checked(&self, raw: &str) -> Result<String, String> {
        self.resolve_logical_and_physical(raw).map(|(_, phys)| phys)
    }

    fn open_ext4(&self) -> Result<Ext4Volume, String> {
        let path = self
            .ext4_root_path
            .as_deref()
            .ok_or_else(|| "no ext4 root mounted".to_string())?;
        Ext4Volume::open_file(path).map_err(|e| e.to_string())
    }

    fn fs_read_bytes(&self, target: &str) -> Result<Vec<u8>, String> {
        if self.ext4_root_path.is_some() {
            let p = self.resolve_ext4_path_checked(target)?;
            let vol = self.open_ext4()?;
            vol.read_file(&p).map_err(|e| e.to_string())
        } else {
            fs::read(target).map_err(|e| e.to_string())
        }
    }

    fn fs_read_string(&self, target: &str) -> Result<String, String> {
        let bytes = self.fs_read_bytes(target)?;
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }

    fn fs_write_bytes(&self, target: &str, data: &[u8]) -> Result<(), String> {
        self.check_zone_writable()?;
        if self.ext4_root_path.is_some() {
            let p = self.resolve_ext4_path_checked(target)?;
            let mut vol = self.open_ext4()?;
            vol.write_file(&p, data).map_err(|e| e.to_string())?;
            Ok(())
        } else {
            fs::write(target, data).map_err(|e| e.to_string())
        }
    }

    fn fs_append_bytes(&self, target: &str, data: &[u8]) -> Result<(), String> {
        self.check_zone_writable()?;
        if self.ext4_root_path.is_some() {
            let p = self.resolve_ext4_path_checked(target)?;
            let mut vol = self.open_ext4()?;
            vol.append_file(&p, data).map_err(|e| e.to_string())?;
            Ok(())
        } else {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(target)
                .and_then(|mut f| f.write_all(data))
                .map_err(|e| e.to_string())
        }
    }

    fn reload_services_if_mounted(&mut self) {
        if self.ext4_root_path.is_some()
            && let Ok(vol) = self.open_ext4()
        {
            if let Ok(raw) = vol.read_file(SERVICES_STATE_PATH)
                && let Ok(text) = std::str::from_utf8(&raw)
                && let Ok(decoded) = ServiceSupervisionState::decode(text)
            {
                self.services = decoded;
            }
            if let Ok(raw) = vol.read_file(ZONES_STATE_PATH)
                && let Ok(text) = std::str::from_utf8(&raw)
                && let Ok(decoded) = ZoneRegistryState::decode(text)
            {
                self.zones = decoded;
            }
        }
    }

    fn persist_services_if_mounted(&self) -> Result<(), String> {
        if self.ext4_root_path.is_some() {
            let mut vol = self.open_ext4()?;
            vol.mkdir_p("/var/lib/fos").map_err(|e| e.to_string())?;
            vol.write_file(SERVICES_STATE_PATH, self.services.encode().as_bytes())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn persist_zones_if_mounted(&self) -> Result<(), String> {
        if self.ext4_root_path.is_some() {
            let mut vol = self.open_ext4()?;
            vol.mkdir_p("/var/lib/fos").map_err(|e| e.to_string())?;
            vol.write_file(ZONES_STATE_PATH, self.zones.encode().as_bytes())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn set_var(&mut self, name: &str, value: String) {
        self.vars.insert(name.to_string(), value);
    }

    pub fn set_local(&mut self, name: &str, value: Option<String>) {
        if let Some(scope) = self.local_scopes.last_mut() {
            scope
                .entry(name.to_string())
                .or_insert_with(|| self.vars.get(name).cloned());
        }
        if let Some(v) = value {
            self.vars.insert(name.to_string(), v);
        }
    }

    pub fn get_var(&self, name: &str) -> String {
        self.vars.get(name).cloned().unwrap_or_default()
    }

    pub fn eval_script(&mut self, script: &str) -> Result<ExecResult, String> {
        let ast = parse_script(script).map_err(|e| e.to_string())?;
        let mut stdout = String::new();
        let mut stderr = String::new();
        let code = self.eval_command(&ast, "", &mut stdout, &mut stderr);
        self.last_status = code;
        Ok(ExecResult {
            exit_code: code,
            stdout,
            stderr,
            job_regions_closed: self.job_regions_closed,
            last_region_quiescent: self.last_region_quiescent,
        })
    }

    fn eval_command(
        &mut self,
        cmd: &Command,
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        if let Some(code) = self.exit_requested {
            return code;
        }
        if let Some(code) = self.return_requested {
            return code;
        }
        match cmd {
            Command::List(items) => {
                let mut status = 0;
                for item in items {
                    status = self.eval_command(&item.cmd, stdin, stdout, stderr);
                    self.last_status = status;
                    if self.exit_requested.is_some() || self.return_requested.is_some() {
                        break;
                    }
                    if self.errexit && status != 0 {
                        break;
                    }
                }
                status
            }
            Command::AndOr { first, rest } => {
                let mut status = self.eval_command(first, stdin, stdout, stderr);
                self.last_status = status;
                for (op, rhs) in rest {
                    if self.exit_requested.is_some() || self.return_requested.is_some() {
                        break;
                    }
                    let should_run = match op {
                        AndOrOp::And => status == 0,
                        AndOrOp::Or => status != 0,
                    };
                    if should_run {
                        status = self.eval_command(rhs, stdin, stdout, stderr);
                        self.last_status = status;
                    }
                }
                status
            }
            Command::Pipeline { negated, stages } => {
                let region_id = self.next_region_id;
                self.next_region_id += 1;
                let mut region = JobRegion::new(
                    region_id,
                    JobBudget {
                        max_stages: stages.len().max(1) + 4,
                        max_pipes: stages.len() + 4,
                        max_memory_bytes: 64 * 1024 * 1024,
                        cancel_cleanup_steps: 64,
                    },
                );
                let plan: Vec<StageSpec> = (0..stages.len())
                    .map(|i| StageSpec {
                        name: format!("stage-{i}"),
                        memory_bytes: 64 * 1024,
                        reversibility: ReversibilityClass::R0Read,
                        warden_approved: true,
                        blocked_reader: false,
                        dry_run: false,
                    })
                    .collect();
                if let Err(e) = region.start_pipeline(&plan) {
                    stderr.push_str(&format!("fos-sh: pipeline admission failed: {e}\n"));
                    self.job_regions_closed += 1;
                    self.last_region_quiescent = region.assert_quiescent().is_ok();
                    return 126;
                }

                let mut cur_in = stdin.to_string();
                let mut codes = Vec::with_capacity(stages.len());
                let mut interrupted = false;
                for (idx, stage) in stages.iter().enumerate() {
                    let is_last = idx + 1 == stages.len();
                    let mut stage_out = String::new();
                    let code = if is_last {
                        self.eval_command(stage, &cur_in, stdout, stderr)
                    } else {
                        self.eval_command(stage, &cur_in, &mut stage_out, stderr)
                    };
                    if code == SIGINT_EXIT_CODE {
                        interrupted = true;
                    }
                    codes.push(code);
                    cur_in = stage_out;
                }
                let outcome = region.finish_pipeline(interrupted, &codes, self.pipefail);
                self.job_regions_closed += 1;
                self.last_region_quiescent = outcome.quiescent;
                let mut status = outcome.exit_code;
                if *negated {
                    status = if status == 0 { 1 } else { 0 };
                }
                self.last_status = status;
                status
            }
            Command::If {
                branches,
                else_branch,
            } => {
                let prev_errexit = self.errexit;
                for (cond, body) in branches {
                    self.errexit = false;
                    let c = self.eval_command(cond, stdin, stdout, stderr);
                    self.errexit = prev_errexit;
                    if c == 0 {
                        return self.eval_command(body, stdin, stdout, stderr);
                    }
                }
                if let Some(el) = else_branch {
                    self.eval_command(el, stdin, stdout, stderr)
                } else {
                    0
                }
            }
            Command::For { var, items, body } => {
                let mut expanded = Vec::new();
                for w in items {
                    expanded.extend(self.expand_word_to_fields(w, stderr));
                }
                let mut status = 0;
                for val in expanded {
                    self.set_var(var, val);
                    status = self.eval_command(body, stdin, stdout, stderr);
                    if self.exit_requested.is_some() || self.return_requested.is_some() {
                        break;
                    }
                }
                status
            }
            Command::While { cond, body } => {
                let mut status = 0;
                let mut guard = 0usize;
                let prev_errexit = self.errexit;
                while guard < 10_000 {
                    guard += 1;
                    self.errexit = false;
                    let c = self.eval_command(cond, stdin, stdout, stderr);
                    self.errexit = prev_errexit;
                    if c != 0 {
                        break;
                    }
                    status = self.eval_command(body, stdin, stdout, stderr);
                    if self.exit_requested.is_some() || self.return_requested.is_some() {
                        break;
                    }
                }
                status
            }
            Command::FuncDef { name, body } => {
                self.functions.insert(name.clone(), (**body).clone());
                0
            }
            Command::DoubleBracket(words) => {
                let vals: Vec<String> = words
                    .iter()
                    .map(|w| self.expand_word_single(w, stderr))
                    .collect();
                if self.eval_cond_expr(&vals) { 0 } else { 1 }
            }
            Command::Simple {
                assignments,
                argv,
                redirects,
            } => {
                let mut expanded_argv = Vec::new();
                for w in argv {
                    expanded_argv.extend(self.expand_word_to_fields(w, stderr));
                }
                if expanded_argv.is_empty() {
                    self.last_status = 0;
                    for asgn in assignments {
                        let val = self.expand_word_single(&asgn.value, stderr);
                        self.set_var(&asgn.name, val);
                    }
                    for r in redirects {
                        let target = self.expand_word_single(&r.target, stderr);
                        let res = match r.kind {
                            RedirectKind::StdinRead => self.fs_read_string(&target).map(|_| ()),
                            RedirectKind::StdoutTrunc | RedirectKind::StderrTrunc => {
                                if target == "/dev/null" {
                                    Ok(())
                                } else {
                                    self.fs_write_bytes(&target, b"")
                                }
                            }
                            RedirectKind::StdoutAppend => {
                                if target == "/dev/null" {
                                    Ok(())
                                } else {
                                    self.fs_append_bytes(&target, b"")
                                }
                            }
                            RedirectKind::StderrToStdout => Ok(()),
                        };
                        if let Err(e) = res {
                            stderr.push_str(&format!("fos-sh: {target}: {e}\n"));
                            return 1;
                        }
                    }
                    return self.last_status;
                }

                // Scoped temp env assignments for this command
                let mut saved_vars = Vec::new();
                for asgn in assignments {
                    let val = self.expand_word_single(&asgn.value, stderr);
                    let prev = self.vars.insert(asgn.name.clone(), val);
                    saved_vars.push((asgn.name.clone(), prev));
                }

                let mut local_in = stdin.to_string();
                let mut local_out = String::new();
                let mut local_err = String::new();
                let mut redir_out_target: Option<(String, bool)> = None;
                let mut redir_err_to_out = false;
                let mut redir_err_target: Option<String> = None;

                for r in redirects {
                    let target = self.expand_word_single(&r.target, stderr);
                    match r.kind {
                        RedirectKind::StdinRead => match self.fs_read_string(&target) {
                            Ok(s) => local_in = s,
                            Err(e) => {
                                stderr.push_str(&format!("fos-sh: {target}: {e}\n"));
                                restore_vars(&mut self.vars, saved_vars);
                                return 1;
                            }
                        },
                        RedirectKind::StdoutTrunc => redir_out_target = Some((target, false)),
                        RedirectKind::StdoutAppend => redir_out_target = Some((target, true)),
                        RedirectKind::StderrToStdout => redir_err_to_out = true,
                        RedirectKind::StderrTrunc => redir_err_target = Some(target),
                    }
                }

                let cmd_name = expanded_argv[0].as_str();
                let args = &expanded_argv[1..];
                let status = self.dispatch_command(
                    cmd_name,
                    args,
                    &local_in,
                    &mut local_out,
                    &mut local_err,
                );

                restore_vars(&mut self.vars, saved_vars);

                if redir_err_to_out {
                    local_out.push_str(&local_err);
                    local_err.clear();
                } else if let Some(path) = redir_err_target {
                    if path != "/dev/null"
                        && let Err(e) = self.fs_write_bytes(&path, local_err.as_bytes())
                    {
                        stderr.push_str(&format!("fos-sh: {path}: {e}\n"));
                        return 1;
                    }
                    local_err.clear();
                }

                if let Some((path, append)) = redir_out_target {
                    if path != "/dev/null" {
                        let res = if append {
                            self.fs_append_bytes(&path, local_out.as_bytes())
                        } else {
                            self.fs_write_bytes(&path, local_out.as_bytes())
                        };
                        if let Err(e) = res {
                            stderr.push_str(&format!("fos-sh: {path}: {e}\n"));
                            return 1;
                        }
                    }
                } else {
                    stdout.push_str(&local_out);
                }
                stderr.push_str(&local_err);
                status
            }
        }
    }

    fn dispatch_command(
        &mut self,
        cmd_name: &str,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        if let Some(body) = self.functions.get(cmd_name).cloned() {
            let prev_pos = std::mem::replace(&mut self.positional, args.to_vec());
            self.local_scopes.push(BTreeMap::new());
            let mut status = self.eval_command(&body, stdin, stdout, stderr);
            if let Some(ret) = self.return_requested.take() {
                status = ret;
            }
            if let Some(scope) = self.local_scopes.pop() {
                for (k, prev) in scope {
                    match prev {
                        Some(v) => {
                            self.vars.insert(k, v);
                        }
                        None => {
                            self.vars.remove(&k);
                        }
                    }
                }
            }
            self.positional = prev_pos;
            return status;
        }

        match cmd_name {
            "true" | ":" => 0,
            "false" => 1,
            "echo" => {
                let mut no_nl = false;
                let mut start = 0;
                if args.first().map(String::as_str) == Some("-n") {
                    no_nl = true;
                    start = 1;
                }
                stdout.push_str(&args[start..].join(" "));
                if !no_nl {
                    stdout.push('\n');
                }
                0
            }
            "printf" => builtin_printf(args, stdout, stderr),
            "export" => {
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        self.set_var(k, v.to_string());
                    }
                }
                0
            }
            "local" => {
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        self.set_local(k, Some(v.to_string()));
                    } else {
                        self.set_local(a, None);
                    }
                }
                0
            }
            "set" => {
                let mut i = 0;
                while i < args.len() {
                    match args[i].as_str() {
                        "-e" => self.errexit = true,
                        "+e" => self.errexit = false,
                        "-o" if args.get(i + 1).map(String::as_str) == Some("pipefail") => {
                            self.pipefail = true;
                            i += 1;
                        }
                        "+o" if args.get(i + 1).map(String::as_str) == Some("pipefail") => {
                            self.pipefail = false;
                            i += 1;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                0
            }
            "exit" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(self.last_status);
                self.exit_requested = Some(code);
                code
            }
            "return" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(self.last_status);
                self.return_requested = Some(code);
                code
            }
            "test" | "[" => {
                let slice = if cmd_name == "[" {
                    if args.last().map(String::as_str) != Some("]") {
                        stderr.push_str("fos-sh: [: missing ']'\n");
                        return 2;
                    }
                    &args[..args.len() - 1]
                } else {
                    args
                };
                if self.eval_cond_expr(slice) { 0 } else { 1 }
            }
            "pwd" => {
                if self.ext4_root_path.is_some() {
                    stdout.push_str(&self.cwd);
                    stdout.push('\n');
                    0
                } else {
                    match std::env::current_dir() {
                        Ok(p) => {
                            stdout.push_str(&p.display().to_string());
                            stdout.push('\n');
                            0
                        }
                        Err(e) => {
                            stderr.push_str(&format!("pwd: {e}\n"));
                            1
                        }
                    }
                }
            }
            "cd" => self.builtin_cd(args, stderr),
            "ls" => self.builtin_ls(args, stdout, stderr),
            "mkdir" => self.builtin_mkdir(args, stderr),
            "rm" => self.builtin_rm(args, stderr),
            "rmdir" => self.builtin_rmdir(args, stderr),
            "touch" => self.builtin_touch(args, stderr),
            "cp" => self.builtin_cp(args, stderr),
            "mv" => self.builtin_mv(args, stderr),
            "head" => self.builtin_head_tail(args, stdin, stdout, stderr, true),
            "tail" => self.builtin_head_tail(args, stdin, stdout, stderr, false),
            "stat" => self.builtin_stat(args, stdout, stderr),
            "fos" => self.builtin_fos(args, stdout, stderr),
            "cat" => {
                if args.is_empty() {
                    stdout.push_str(stdin);
                    0
                } else {
                    for p in args {
                        match self.fs_read_string(p) {
                            Ok(s) => stdout.push_str(&s),
                            Err(e) => {
                                stderr.push_str(&format!("cat: {p}: {e}\n"));
                                return 1;
                            }
                        }
                    }
                    0
                }
            }
            "wc" => builtin_wc(args, stdin, stdout),
            "tr" => builtin_tr(args, stdin, stdout),
            "grep" => builtin_grep(args, stdin, stdout),
            "disown" => {
                stderr.push_str(
                    "fos-sh: disown is forbidden (§26.4); use `fos run --persist` instead\n",
                );
                2
            }
            _ => {
                stderr.push_str(&format!("fos-sh: {cmd_name}: command not found\n"));
                127
            }
        }
    }

    pub fn expand_word_single(&mut self, word: &Word, stderr: &mut String) -> String {
        let mut out = String::new();
        for part in &word.parts {
            match part {
                WordPart::Literal(s) | WordPart::SingleQuoted(s) => out.push_str(s),
                WordPart::DoubleQuoted(inner) => {
                    for ip in inner {
                        self.expand_part_into(ip, &mut out, stderr);
                    }
                }
                other => self.expand_part_into(other, &mut out, stderr),
            }
        }
        out
    }

    /// Expand a shell word into 0, 1, or N fields preserving exact POSIX quote & IFS rules:
    /// - Quoted parts (`'...'`, `"..."`) NEVER split on IFS and keep empty words (`""`).
    /// - Unquoted `$VAR` and `$(...)` split on IFS whitespace characters.
    pub fn expand_word_to_fields(&mut self, word: &Word, stderr: &mut String) -> Vec<String> {
        let ifs = self.get_var("IFS");
        let ifs_chars: Vec<char> = if ifs.is_empty() {
            Vec::new()
        } else {
            ifs.chars().collect()
        };

        let mut fields: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut has_token = false;

        for part in &word.parts {
            match part {
                WordPart::Literal(s) => {
                    current.push_str(s);
                    has_token = true;
                }
                WordPart::SingleQuoted(s) => {
                    current.push_str(s);
                    has_token = true;
                }
                WordPart::DoubleQuoted(inner) => {
                    has_token = true;
                    for ip in inner {
                        self.expand_part_into(ip, &mut current, stderr);
                    }
                }
                WordPart::Var(_) | WordPart::SpecialVar(_) | WordPart::CmdSubst(_) => {
                    let mut val = String::new();
                    self.expand_part_into(part, &mut val, stderr);
                    if ifs_chars.is_empty() {
                        if !val.is_empty() {
                            current.push_str(&val);
                            has_token = true;
                        }
                    } else {
                        for ch in val.chars() {
                            if ifs_chars.contains(&ch) {
                                if has_token {
                                    fields.push(std::mem::take(&mut current));
                                    has_token = false;
                                }
                            } else {
                                current.push(ch);
                                has_token = true;
                            }
                        }
                    }
                }
            }
        }
        if has_token {
            fields.push(current);
        }
        fields
    }

    fn expand_part_into(&mut self, part: &WordPart, out: &mut String, stderr: &mut String) {
        match part {
            WordPart::Literal(s) | WordPart::SingleQuoted(s) => out.push_str(s),
            WordPart::DoubleQuoted(inner) => {
                for ip in inner {
                    self.expand_part_into(ip, out, stderr);
                }
            }
            WordPart::Var(name) => out.push_str(&self.get_var(name)),
            WordPart::SpecialVar(ch) => match ch {
                '?' => out.push_str(&self.last_status.to_string()),
                '#' => out.push_str(&self.positional.len().to_string()),
                '@' | '*' => out.push_str(&self.positional.join(" ")),
                '1'..='9' => {
                    let idx = (*ch as usize) - ('1' as usize);
                    if let Some(v) = self.positional.get(idx) {
                        out.push_str(v);
                    }
                }
                _ => {}
            },
            WordPart::CmdSubst(script) => {
                // Command substitution runs in an isolated subshell state so side effects
                // don't mutate the parent shell's variables, and strips trailing '\n' per POSIX.
                let mut sub = self.clone();
                sub.exit_requested = None;
                sub.return_requested = None;
                match sub.eval_script(script) {
                    Ok(res) => {
                        stderr.push_str(&res.stderr);
                        self.last_status = res.exit_code;
                        self.job_regions_closed += res.job_regions_closed;
                        out.push_str(res.stdout.trim_end_matches('\n'));
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos-sh: substitution parse error: {e}\n"));
                        self.last_status = 2;
                    }
                }
            }
        }
    }
    fn eval_cond_expr(&self, args: &[String]) -> bool {
        if args.is_empty() {
            return false;
        }
        if let Some(pos) = args.iter().position(|s| s == "||") {
            return self.eval_cond_expr(&args[..pos]) || self.eval_cond_expr(&args[pos + 1..]);
        }
        if let Some(pos) = args.iter().position(|s| s == "&&") {
            return self.eval_cond_expr(&args[..pos]) && self.eval_cond_expr(&args[pos + 1..]);
        }
        if args[0] == "!" {
            return !self.eval_cond_expr(&args[1..]);
        }
        match args {
            [a] => !a.is_empty(),
            [op, a] if op == "-n" => !a.is_empty(),
            [op, a] if op == "-z" => a.is_empty(),
            [op, p] if matches!(op.as_str(), "-e" | "-f" | "-d" | "-s") => {
                if self.ext4_root_path.is_some() {
                    let Ok(resolved) = self.resolve_ext4_path_checked(p) else {
                        return false;
                    };
                    match self.open_ext4().and_then(|v| v.stat(&resolved).map_err(|e| e.to_string())) {
                        Ok(st) => match op.as_str() {
                            "-e" => true,
                            "-f" => st.kind == EntryKind::File,
                            "-d" => st.kind == EntryKind::Directory,
                            "-s" => st.size > 0,
                            _ => false,
                        },
                        Err(_) => false,
                    }
                } else {
                    match fs::metadata(p) {
                        Ok(m) => match op.as_str() {
                            "-e" => true,
                            "-f" => m.is_file(),
                            "-d" => m.is_dir(),
                            "-s" => m.len() > 0,
                            _ => false,
                        },
                        Err(_) => false,
                    }
                }
            }
            [a, op, b] => match op.as_str() {
                "=" | "==" => a == b,
                "!=" => a != b,
                "-eq" => parse_int_pair(a, b).is_some_and(|(x, y)| x == y),
                "-ne" => parse_int_pair(a, b).is_some_and(|(x, y)| x != y),
                "-lt" => parse_int_pair(a, b).is_some_and(|(x, y)| x < y),
                "-le" => parse_int_pair(a, b).is_some_and(|(x, y)| x <= y),
                "-gt" => parse_int_pair(a, b).is_some_and(|(x, y)| x > y),
                "-ge" => parse_int_pair(a, b).is_some_and(|(x, y)| x >= y),
                _ => false,
            },
            _ => false,
        }
    }

    fn builtin_cd(&mut self, args: &[String], stderr: &mut String) -> i32 {
        let target = args
            .first()
            .cloned()
            .unwrap_or_else(|| {
                let h = self.get_var("HOME");
                if h.is_empty() { "/".to_string() } else { h }
            });
        if self.ext4_root_path.is_some() {
            let (logical, resolved) = match self.resolve_logical_and_physical(&target) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cd: {target}: {e}\n"));
                    return 1;
                }
            };
            match self
                .open_ext4()
                .and_then(|v| v.stat(&resolved).map_err(|e| e.to_string()))
            {
                Ok(st) if st.kind == EntryKind::Directory => {
                    self.cwd = logical.clone();
                    self.set_var("PWD", logical);
                    0
                }
                Ok(_) => {
                    stderr.push_str(&format!("cd: {target}: not a directory\n"));
                    1
                }
                Err(e) => {
                    stderr.push_str(&format!("cd: {target}: {e}\n"));
                    1
                }
            }
        } else if let Err(e) = std::env::set_current_dir(&target) {
            stderr.push_str(&format!("cd: {target}: {e}\n"));
            1
        } else {
            if let Ok(p) = std::env::current_dir() {
                self.set_var("PWD", p.display().to_string());
            }
            0
        }
    }

    fn builtin_ls(&self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        let long = args.iter().any(|a| a == "-l" || a == "-la" || a == "-al");
        let targets: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        let paths = if targets.is_empty() {
            vec!["."]
        } else {
            targets
        };
        for p in paths {
            if self.ext4_root_path.is_some() {
                let resolved = match self.resolve_ext4_path_checked(p) {
                    Ok(r) => r,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                };
                let vol = match self.open_ext4() {
                    Ok(v) => v,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                };
                let st = match vol.stat(&resolved) {
                    Ok(s) => s,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                };
                if st.kind == EntryKind::File {
                    if long {
                        stdout.push_str(&format!("- {:>6} {}\n", st.size, p));
                    } else {
                        stdout.push_str(&format!("{p}\n"));
                    }
                    continue;
                }
                match vol.list_dir(&resolved) {
                    Ok(entries) => {
                        for e in entries {
                            if long {
                                let child_path = if resolved == "/" {
                                    format!("/{}", e.name)
                                } else {
                                    format!("{resolved}/{}", e.name)
                                };
                                let cst = vol.stat(&child_path).ok();
                                let kind_ch = if e.kind == EntryKind::Directory { 'd' } else { '-' };
                                let sz = cst.map(|s| s.size).unwrap_or(0);
                                stdout.push_str(&format!("{kind_ch} {:>6} {}\n", sz, e.name));
                            } else {
                                stdout.push_str(&format!("{}\n", e.name));
                            }
                        }
                    }
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                }
            } else {
                match fs::metadata(p) {
                    Ok(m) if m.is_file() => {
                        if long {
                            stdout.push_str(&format!("- {:>6} {p}\n", m.len()));
                        } else {
                            stdout.push_str(&format!("{p}\n"));
                        }
                    }
                    Ok(_) => match fs::read_dir(p) {
                        Ok(rd) => {
                            let mut entries: Vec<(String, bool, u64)> = rd
                                .filter_map(Result::ok)
                                .map(|e| {
                                    let name = e.file_name().to_string_lossy().to_string();
                                    let meta = e.metadata().ok();
                                    let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
                                    let len = meta.as_ref().map_or(0, |m| m.len());
                                    (name, is_dir, len)
                                })
                                .collect();
                            entries.sort_by(|a, b| a.0.cmp(&b.0));
                            for (name, is_dir, len) in entries {
                                if long {
                                    let kind_ch = if is_dir { 'd' } else { '-' };
                                    stdout.push_str(&format!("{kind_ch} {:>6} {name}\n", len));
                                } else {
                                    stdout.push_str(&format!("{name}\n"));
                                }
                            }
                        }
                        Err(e) => {
                            stderr.push_str(&format!("ls: {p}: {e}\n"));
                            return 1;
                        }
                    },
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                }
            }
        }
        0
    }

    fn builtin_mkdir(&self, args: &[String], stderr: &mut String) -> i32 {
        let parents = args.iter().any(|a| a == "-p");
        let dirs: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        if dirs.is_empty() {
            stderr.push_str("mkdir: missing operand\n");
            return 1;
        }
        for d in dirs {
            let res = self.check_zone_writable().and_then(|()| {
                if self.ext4_root_path.is_some() {
                    let resolved = self.resolve_ext4_path_checked(d)?;
                    self.open_ext4().and_then(|mut vol| {
                        let r = if parents {
                            vol.mkdir_p(&resolved)
                        } else {
                            vol.mkdir(&resolved)
                        };
                        r.map(|_| ()).map_err(|e| e.to_string())
                    })
                } else if parents {
                    fs::create_dir_all(d).map_err(|e| e.to_string())
                } else {
                    fs::create_dir(d).map_err(|e| e.to_string())
                }
            });
            if let Err(e) = res {
                stderr.push_str(&format!("mkdir: {d}: {e}\n"));
                return 1;
            }
        }
        0
    }

    fn builtin_rm(&self, args: &[String], stderr: &mut String) -> i32 {
        let force = args.iter().any(|a| a == "-f");
        let files: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        if files.is_empty() {
            if force {
                return 0;
            }
            stderr.push_str("rm: missing operand\n");
            return 1;
        }
        for f in files {
            let res = self.check_zone_writable().and_then(|()| {
                if self.ext4_root_path.is_some() {
                    let resolved = self.resolve_ext4_path_checked(f)?;
                    self.open_ext4()
                        .and_then(|mut vol| vol.unlink(&resolved).map_err(|e| e.to_string()))
                } else {
                    fs::remove_file(f).map_err(|e| e.to_string())
                }
            });
            if let Err(e) = res
                && !force
            {
                stderr.push_str(&format!("rm: {f}: {e}\n"));
                return 1;
            }
        }
        0
    }

    fn builtin_rmdir(&self, args: &[String], stderr: &mut String) -> i32 {
        if args.is_empty() {
            stderr.push_str("rmdir: missing operand\n");
            return 1;
        }
        for d in args {
            let res = self.check_zone_writable().and_then(|()| {
                if self.ext4_root_path.is_some() {
                    let resolved = self.resolve_ext4_path_checked(d)?;
                    self.open_ext4()
                        .and_then(|mut vol| vol.rmdir(&resolved).map_err(|e| e.to_string()))
                } else {
                    fs::remove_dir(d).map_err(|e| e.to_string())
                }
            });
            if let Err(e) = res {
                stderr.push_str(&format!("rmdir: {d}: {e}\n"));
                return 1;
            }
        }
        0
    }

    fn builtin_touch(&self, args: &[String], stderr: &mut String) -> i32 {
        if args.is_empty() {
            stderr.push_str("touch: missing operand\n");
            return 1;
        }
        for f in args {
            if self.fs_read_bytes(f).is_err()
                && let Err(e) = self.fs_write_bytes(f, b"")
            {
                stderr.push_str(&format!("touch: {f}: {e}\n"));
                return 1;
            }
        }
        0
    }

    fn builtin_cp(&self, args: &[String], stderr: &mut String) -> i32 {
        if args.len() != 2 {
            stderr.push_str("usage: cp <src> <dst>\n");
            return 1;
        }
        let data = match self.fs_read_bytes(&args[0]) {
            Ok(b) => b,
            Err(e) => {
                stderr.push_str(&format!("cp: {}: {e}\n", args[0]));
                return 1;
            }
        };
        let mut dst = args[1].clone();
        if self.ext4_root_path.is_some() {
            let (src_log, _) = match self.resolve_logical_and_physical(&args[0]) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {}: {e}\n", args[0]));
                    return 1;
                }
            };
            let (dst_log, dst_phys) = match self.resolve_logical_and_physical(&dst) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {dst}: {e}\n"));
                    return 1;
                }
            };
            if let Ok(vol) = self.open_ext4()
                && vol
                    .stat(&dst_phys)
                    .is_ok_and(|s| s.kind == EntryKind::Directory)
                && let Some(base) = src_log.rsplit('/').next()
            {
                dst = if dst_log == "/" {
                    format!("/{base}")
                } else {
                    format!("{dst_log}/{base}")
                };
            }
        } else if Path::new(&dst).is_dir()
            && let Some(base) = Path::new(&args[0]).file_name()
        {
            dst = Path::new(&dst).join(base).display().to_string();
        }
        if let Err(e) = self.fs_write_bytes(&dst, &data) {
            stderr.push_str(&format!("cp: {dst}: {e}\n"));
            return 1;
        }
        0
    }

    fn builtin_mv(&self, args: &[String], stderr: &mut String) -> i32 {
        if args.len() != 2 {
            stderr.push_str("usage: mv <src> <dst>\n");
            return 1;
        }
        let res = self.check_zone_writable().and_then(|()| {
            if self.ext4_root_path.is_some() {
                let src = self.resolve_ext4_path_checked(&args[0])?;
                let mut dst = self.resolve_ext4_path_checked(&args[1])?;
                self.open_ext4().and_then(|mut vol| {
                    if vol
                        .stat(&dst)
                        .is_ok_and(|s| s.kind == EntryKind::Directory)
                        && let Some(base) = src.rsplit('/').next()
                    {
                        dst = if dst == "/" {
                            format!("/{base}")
                        } else {
                            format!("{dst}/{base}")
                        };
                    }
                    vol.rename(&src, &dst).map_err(|e| e.to_string())
                })
            } else {
                fs::rename(&args[0], &args[1]).map_err(|e| e.to_string())
            }
        });
        if let Err(e) = res {
            stderr.push_str(&format!("mv: {e}\n"));
            return 1;
        }
        0
    }

    fn builtin_head_tail(
        &self,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
        is_head: bool,
    ) -> i32 {
        let mut count = 10usize;
        let mut file: Option<&str> = None;
        let mut i = 0;
        while i < args.len() {
            if args[i] == "-n" {
                i += 1;
                let Some(n) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    stderr.push_str("head/tail: invalid -n count\n");
                    return 1;
                };
                count = n;
            } else if let Some(rest) = args[i].strip_prefix("-n") {
                let Ok(n) = rest.parse::<usize>() else {
                    stderr.push_str("head/tail: invalid -n count\n");
                    return 1;
                };
                count = n;
            } else if file.is_none() {
                file = Some(&args[i]);
            }
            i += 1;
        }
        let text = match file {
            Some(p) => match self.fs_read_string(p) {
                Ok(s) => s,
                Err(e) => {
                    stderr.push_str(&format!("{}: {p}: {e}\n", if is_head { "head" } else { "tail" }));
                    return 1;
                }
            },
            None => stdin.to_string(),
        };
        let lines: Vec<&str> = text.lines().collect();
        let selected: &[&str] = if is_head {
            &lines[..count.min(lines.len())]
        } else {
            let start = lines.len().saturating_sub(count);
            &lines[start..]
        };
        for l in selected {
            stdout.push_str(l);
            stdout.push('\n');
        }
        0
    }

    fn builtin_stat(&self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        if args.is_empty() {
            stderr.push_str("stat: missing operand\n");
            return 1;
        }
        for p in args {
            if self.ext4_root_path.is_some() {
                let (logical, resolved) = match self.resolve_logical_and_physical(p) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("stat: {p}: {e}\n"));
                        return 1;
                    }
                };
                match self
                    .open_ext4()
                    .and_then(|v| v.stat(&resolved).map_err(|e| e.to_string()))
                {
                    Ok(st) => {
                        let kind = match st.kind {
                            EntryKind::Directory => "dir",
                            EntryKind::File => "file",
                        };
                        stdout.push_str(&format!(
                            "path={logical} ino={} kind={kind} size={} links={} blocks_512={} extents={}\n",
                            st.ino, st.size, st.links, st.blocks_512, st.extent_count
                        ));
                    }
                    Err(e) => {
                        stderr.push_str(&format!("stat: {p}: {e}\n"));
                        return 1;
                    }
                }
            } else {
                match fs::metadata(p) {
                    Ok(m) => {
                        let kind = if m.is_dir() { "dir" } else { "file" };
                        stdout.push_str(&format!("path={p} kind={kind} size={}\n", m.len()));
                    }
                    Err(e) => {
                        stderr.push_str(&format!("stat: {p}: {e}\n"));
                        return 1;
                    }
                }
            }
        }
        0
    }

    fn builtin_fos(&mut self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        if self.zone_jail_root.is_some() {
            stderr.push_str("PERMISSION_DENIED: host control plane unavailable inside confined zone\n");
            return 1;
        }
        self.reload_services_if_mounted();
        let Some((sub, rest)) = args.split_first() else {
            stderr.push_str("usage: fos <situation|fsck|service|zone> ...\n");
            return 2;
        };
        match sub.as_str() {
            "situation" => {
                let ready = self
                    .services
                    .services
                    .values()
                    .filter(|s| s.state == "ready")
                    .count();
                let total = self.services.services.len();
                let zones_open = self
                    .zones
                    .zones
                    .values()
                    .filter(|z| z.state == "open")
                    .count();
                let zones_total = self.zones.zones.len();
                stdout.push_str("embedding=Hosted\n");
                if let Some(p) = self.ext4_root_path.as_deref() {
                    match Ext4Volume::open_file(p).and_then(|v| v.fsck_validate()) {
                        Ok(rep) => stdout.push_str(&format!(
                            "root_fs=ext4({}) fsck=valid label={} free_blocks={}/{} free_inodes={}/{} files={} dirs={}\n",
                            p.display(),
                            rep.volume_name,
                            rep.free_blocks,
                            rep.block_count,
                            rep.free_inodes,
                            rep.inode_count,
                            rep.reachable_files,
                            rep.reachable_dirs
                        )),
                        Err(e) => stdout.push_str(&format!(
                            "root_fs=ext4({}) fsck=ERROR({e})\n",
                            p.display()
                        )),
                    }
                } else {
                    stdout.push_str("root_fs=host\n");
                }
                stdout.push_str(&format!(
                    "services_ready={ready}/{total} zones_open={zones_open}/{zones_total} job_regions_closed={} last_region_quiescent={} revoked_tokens={}\n",
                    self.job_regions_closed,
                    self.last_region_quiescent,
                    self.services.revoked_tokens.len() + self.zones.revoked_tokens.len()
                ));
                0
            }
            "fsck" => {
                let Some(p) = self.ext4_root_path.as_deref() else {
                    stderr.push_str("fos fsck: no --root-image ext4 mounted\n");
                    return 1;
                };
                match Ext4Volume::open_file(p).and_then(|v| v.fsck_validate()) {
                    Ok(rep) => {
                        stdout.push_str(&format!(
                            "ext4_fsck=valid label={} blocks={} free_blocks={} inodes={} free_inodes={} files={} dirs={}\n",
                            rep.volume_name,
                            rep.block_count,
                            rep.free_blocks,
                            rep.inode_count,
                            rep.free_inodes,
                            rep.reachable_files,
                            rep.reachable_dirs
                        ));
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos fsck: failed: {e}\n"));
                        1
                    }
                }
            }
            "service" => {
                let Some((action, sargs)) = rest.split_first() else {
                    stderr.push_str(
                        "usage: fos service <list|status|token|start|stop|fault|restart|check-auth> [args...]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "list" => {
                        for rec in self.services.services.values() {
                            let tok = rec.active_token.as_deref().unwrap_or("-");
                            stdout.push_str(&format!(
                                "{} state={} region={} gen={} restarts={} token={tok}\n",
                                rec.name, rec.state, rec.region_id, rec.generation, rec.restarts
                            ));
                        }
                        0
                    }
                    "status" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str("usage: fos service status <name>\n");
                            return 2;
                        };
                        let Some(rec) = self.services.services.get(name) else {
                            stderr.push_str(&format!("fos service: unknown service `{name}`\n"));
                            return 1;
                        };
                        let tok = rec.active_token.as_deref().unwrap_or("-");
                        stdout.push_str(&format!(
                            "service={} state={} region={} gen={} restarts={} token={tok} revoked_total={}\n",
                            rec.name,
                            rec.state,
                            rec.region_id,
                            rec.generation,
                            rec.restarts,
                            self.services.revoked_tokens.len()
                        ));
                        0
                    }
                    "token" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str("usage: fos service token <name>\n");
                            return 2;
                        };
                        match self
                            .services
                            .services
                            .get(name)
                            .and_then(|r| r.active_token.as_deref())
                        {
                            Some(tok) => {
                                stdout.push_str(tok);
                                stdout.push('\n');
                                0
                            }
                            None => {
                                stderr.push_str(&format!(
                                    "fos service token: `{name}` has no active authority token\n"
                                ));
                                1
                            }
                        }
                    }
                    "fault" | "stop" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str(&format!("usage: fos service {action} <name>\n"));
                            return 2;
                        };
                        let Some(rec) = self.services.services.get_mut(name) else {
                            stderr.push_str(&format!("fos service: unknown service `{name}`\n"));
                            return 1;
                        };
                        let old_region = rec.region_id;
                        let retired = rec.active_token.take();
                        rec.state = if action == "fault" {
                            "closed".into()
                        } else {
                            "stopped".into()
                        };
                        rec.region_id = 0;
                        if let Some(ref tok) = retired
                            && !self.services.revoked_tokens.contains(tok)
                        {
                            self.services.revoked_tokens.push(tok.clone());
                        }
                        if let Err(e) = self.persist_services_if_mounted() {
                            stderr.push_str(&format!("fos service {action}: persist failed: {e}\n"));
                            return 1;
                        }
                        stdout.push_str(&format!(
                            "{action}={name} retired_region={old_region} retired_token={}\n",
                            retired.as_deref().unwrap_or("-")
                        ));
                        0
                    }
                    "start" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str("usage: fos service start <name>\n");
                            return 2;
                        };
                        let next_region = self.services.next_region_id;
                        let Some(rec) = self.services.services.get_mut(name) else {
                            stderr.push_str(&format!("fos service: unknown service `{name}`\n"));
                            return 1;
                        };
                        if rec.state == "ready" {
                            stderr.push_str(&format!("fos service start: `{name}` already ready\n"));
                            return 1;
                        }
                        self.services.next_region_id += 1;
                        rec.generation = rec.generation.saturating_add(1);
                        rec.region_id = next_region;
                        rec.state = "ready".into();
                        let new_tok = format!("svc:{name}:r{next_region}:g{}:live", rec.generation);
                        rec.active_token = Some(new_tok.clone());
                        let generation = rec.generation;
                        if let Err(e) = self.persist_services_if_mounted() {
                            stderr.push_str(&format!("fos service start: persist failed: {e}\n"));
                            return 1;
                        }
                        stdout.push_str(&format!(
                            "started={name} region={next_region} gen={generation} active_token={new_tok}\n"
                        ));
                        0
                    }
                    "restart" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str("usage: fos service restart <name>\n");
                            return 2;
                        };
                        let next_region = self.services.next_region_id;
                        let Some(rec) = self.services.services.get_mut(name) else {
                            stderr.push_str(&format!("fos service: unknown service `{name}`\n"));
                            return 1;
                        };
                        // Non-overlapping restart (`FOS-INV-04`): retire predecessor region and
                        // permanently revoke its authority token BEFORE launching replacement!
                        let old_region = rec.region_id;
                        let retired = rec.active_token.take();
                        self.services.next_region_id += 1;
                        rec.generation = rec.generation.saturating_add(1);
                        rec.restarts = rec.restarts.saturating_add(1);
                        rec.region_id = next_region;
                        rec.state = "ready".into();
                        let new_tok = format!("svc:{name}:r{next_region}:g{}:live", rec.generation);
                        rec.active_token = Some(new_tok.clone());
                        let generation = rec.generation;
                        if let Some(ref tok) = retired
                            && !self.services.revoked_tokens.contains(tok)
                        {
                            self.services.revoked_tokens.push(tok.clone());
                        }
                        if let Err(e) = self.persist_services_if_mounted() {
                            stderr.push_str(&format!("fos service restart: persist failed: {e}\n"));
                            return 1;
                        }
                        stdout.push_str(&format!(
                            "restarted={name} old_region={old_region} new_region={next_region} gen={generation} retired_token={} active_token={new_tok}\n",
                            retired.as_deref().unwrap_or("-")
                        ));
                        0
                    }
                    "check-auth" => {
                        if sargs.len() < 2 {
                            stderr.push_str("usage: fos service check-auth <name> <token>\n");
                            return 2;
                        }
                        let name = &sargs[0];
                        let token = &sargs[1];
                        if self.services.revoked_tokens.contains(token) {
                            stdout.push_str(&format!("REVOKED_AUTHORITY {name} {token}\n"));
                            return 1;
                        }
                        match self.services.services.get(name) {
                            Some(rec)
                                if rec.state == "ready"
                                    && rec.active_token.as_deref() == Some(token.as_str()) =>
                            {
                                stdout.push_str(&format!("AUTHORIZED {name} {token}\n"));
                                0
                            }
                            _ => {
                                stdout.push_str(&format!("DENIED {name} {token}\n"));
                                1
                            }
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos service: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "zone" => self.builtin_fos_zone(rest, stdout, stderr),
            other => {
                stderr.push_str(&format!("fos: unknown subcommand `{other}`\n"));
                2
            }
        }
    }

    fn builtin_fos_zone(
        &mut self,
        rest: &[String],
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let Some((action, zargs)) = rest.split_first() else {
            stderr.push_str(
                "usage: fos zone <create|list|status|token|install-elf|exec|destroy|check-auth> [args...]\n",
            );
            return 2;
        };
        match action.as_str() {
            "create" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone create <name> [--image <ref>] [--ro]\n");
                    return 2;
                };
                if name.is_empty()
                    || name.len() > 32
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    stderr.push_str(&format!("fos zone create: invalid zone name `{name}`\n"));
                    return 2;
                }
                let mut image = String::from("frankenos:minimal");
                let mut rights = String::from("rw");
                let mut i = 1;
                while i < zargs.len() {
                    match zargs[i].as_str() {
                        "--image" => {
                            i += 1;
                            if let Some(v) = zargs.get(i) {
                                image = v.clone();
                            }
                        }
                        "--ro" => rights = String::from("ro"),
                        _ => {}
                    }
                    i += 1;
                }
                if self
                    .zones
                    .zones
                    .get(name)
                    .is_some_and(|z| z.state == "open")
                {
                    stderr.push_str(&format!("ZONE_EXISTS: zone `{name}` is already open\n"));
                    return 1;
                }
                let prev_gen = self.zones.zones.get(name).map_or(0, |z| z.generation);
                let generation = prev_gen.saturating_add(1);
                let rid = self.zones.next_region_id;
                let root_path = format!("/zones/{name}");
                let token = format!("zone:{name}:r{rid}:g{generation}:live");
                if self.ext4_root_path.is_some() {
                    let seed_res = self.open_ext4().and_then(|mut vol| {
                        for sub in ["etc", "home/agent", "bin", "tmp"] {
                            vol.mkdir_p(&format!("{root_path}/{sub}"))
                                .map_err(|e| e.to_string())?;
                        }
                        let os_rel = format!(
                            "NAME=\"FrankenOS Zone\"\nZONE=\"{name}\"\nIMAGE=\"{image}\"\nRIGHTS=\"{rights}\"\n"
                        );
                        vol.write_file(&format!("{root_path}/etc/os-release"), os_rel.as_bytes())
                            .map_err(|e| e.to_string())?;
                        Ok(())
                    });
                    if let Err(e) = seed_res {
                        stderr.push_str(&format!("fos zone create: ext4 seed failed: {e}\n"));
                        return 1;
                    }
                }
                self.zones.next_region_id += 1;
                self.zones.zones.insert(
                    name.clone(),
                    ZoneRecord {
                        name: name.clone(),
                        image: image.clone(),
                        root_path: root_path.clone(),
                        rights: rights.clone(),
                        state: "open".into(),
                        region_id: rid,
                        generation,
                        exec_count: 0,
                        last_exec_mode: "none".into(),
                        active_token: Some(token.clone()),
                    },
                );
                if let Err(e) = self.persist_zones_if_mounted() {
                    stderr.push_str(&format!("fos zone create: persist failed: {e}\n"));
                    return 1;
                }
                stdout.push_str(&format!(
                    "created={name} image={image} root={root_path} rights={rights} region={rid} gen={generation} token={token}\n"
                ));
                0
            }
            "list" => {
                for rec in self.zones.zones.values() {
                    let tok = rec.active_token.as_deref().unwrap_or("-");
                    stdout.push_str(&format!(
                        "{} state={} image={} root={} rights={} region={} gen={} execs={} last_exec_mode={} token={tok}\n",
                        rec.name,
                        rec.state,
                        rec.image,
                        rec.root_path,
                        rec.rights,
                        rec.region_id,
                        rec.generation,
                        rec.exec_count,
                        rec.last_exec_mode
                    ));
                }
                0
            }
            "status" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone status <name>\n");
                    return 2;
                };
                let Some(rec) = self.zones.zones.get(name) else {
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                    return 1;
                };
                let tok = rec.active_token.as_deref().unwrap_or("-");
                stdout.push_str(&format!(
                    "zone={} state={} image={} root={} rights={} region={} gen={} execs={} last_exec_mode={} token={tok}\n",
                    rec.name,
                    rec.state,
                    rec.image,
                    rec.root_path,
                    rec.rights,
                    rec.region_id,
                    rec.generation,
                    rec.exec_count,
                    rec.last_exec_mode
                ));
                0
            }
            "token" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone token <name>\n");
                    return 2;
                };
                match self
                    .zones
                    .zones
                    .get(name)
                    .and_then(|z| z.active_token.as_deref())
                {
                    Some(tok) => {
                        stdout.push_str(tok);
                        stdout.push('\n');
                        0
                    }
                    None => {
                        stderr.push_str(&format!("fos zone token: `{name}` has no active token\n"));
                        1
                    }
                }
            }
            "check-auth" => {
                if zargs.len() < 2 {
                    stderr.push_str("usage: fos zone check-auth <name> <token>\n");
                    return 2;
                }
                let name = &zargs[0];
                let token = &zargs[1];
                if self.zones.revoked_tokens.contains(token) {
                    stdout.push_str(&format!("REVOKED_AUTHORITY {name} {token}\n"));
                    return 1;
                }
                match self.zones.zones.get(name) {
                    Some(rec)
                        if rec.state == "open"
                            && rec.active_token.as_deref() == Some(token.as_str()) =>
                    {
                        stdout.push_str(&format!("AUTHORIZED {name} {token}\n"));
                        0
                    }
                    _ => {
                        stdout.push_str(&format!("DENIED {name} {token}\n"));
                        1
                    }
                }
            }
            "install-elf" => {
                if zargs.len() < 3 {
                    stderr.push_str(
                        "usage: fos zone install-elf <name> <zone_dst_path> <host_src_path>\n",
                    );
                    return 2;
                }
                let name = &zargs[0];
                let zone_dst = &zargs[1];
                let host_src = &zargs[2];
                let Some(rec) = self.zones.zones.get(name).cloned() else {
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                    return 1;
                };
                if rec.state != "open" {
                    stderr.push_str(&format!("ZONE_CLOSED: `{name}`\n"));
                    return 1;
                }
                let bytes = match fs::read(host_src) {
                    Ok(b) => b,
                    Err(e) => {
                        stderr.push_str(&format!("fos zone install-elf: read {host_src}: {e}\n"));
                        return 1;
                    }
                };
                if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
                    stderr.push_str("fos zone install-elf: source is not an ELF binary\n");
                    return 1;
                }
                let mut child = self.make_confined_zone_shell(&rec);
                child.zone_read_only = false; // host operator installation
                let phys_dst = match child.resolve_ext4_path_checked(zone_dst) {
                    Ok(p) => p,
                    Err(e) => {
                        stderr.push_str(&format!("fos zone install-elf: {e}\n"));
                        return 1;
                    }
                };
                if self.ext4_root_path.is_some() {
                    let res = self.open_ext4().and_then(|mut vol| {
                        if let Some((parent, _)) = phys_dst.rsplit_once('/')
                            && !parent.is_empty()
                        {
                            vol.mkdir_p(parent).map_err(|e| e.to_string())?;
                        }
                        vol.write_file(&phys_dst, &bytes).map_err(|e| e.to_string())
                    });
                    if let Err(e) = res {
                        stderr.push_str(&format!("fos zone install-elf: ext4 write failed: {e}\n"));
                        return 1;
                    }
                }
                stdout.push_str(&format!(
                    "installed_elf={name} path={zone_dst} bytes={}\n",
                    bytes.len()
                ));
                0
            }
            "exec" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone exec <name> [--] <cmd> [args...]\n");
                    return 2;
                };
                let mut cmd_slice = &zargs[1..];
                if cmd_slice.first().map(String::as_str) == Some("--") {
                    cmd_slice = &cmd_slice[1..];
                }
                if cmd_slice.is_empty() {
                    stderr.push_str("fos zone exec: missing command\n");
                    return 2;
                }
                let Some(rec) = self.zones.zones.get(name).cloned() else {
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                    return 1;
                };
                if rec.state != "open" {
                    stderr.push_str(&format!("ZONE_CLOSED: zone `{name}` is retired\n"));
                    return 1;
                }
                let cmd = &cmd_slice[0];
                let cmd_args = &cmd_slice[1..];
                let mut child = self.make_confined_zone_shell(&rec);

                // 1. Check if `cmd` points to a real ELF binary stored inside the zone's ext4 root!
                let maybe_elf = if self.ext4_root_path.is_some()
                    && (cmd.starts_with('/') || cmd.starts_with("./"))
                {
                    child
                        .resolve_ext4_path_checked(cmd)
                        .ok()
                        .and_then(|phys| self.open_ext4().ok().and_then(|v| v.read_file(&phys).ok()))
                        .filter(|bytes| bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF")
                } else {
                    None
                };

                let (status, mode_used) = if let Some(elf_bytes) = maybe_elf {
                    let st = self.exec_real_elf_in_zone(&rec, cmd, &elf_bytes, cmd_args, stdout, stderr);
                    (st, "elf_binary")
                } else {
                    // Confined zone shell / BusyBox applet execution strictly inside `/zones/<name>`!
                    let (eff_cmd, eff_args): (&str, &[String]) =
                        if matches!(cmd.as_str(), "/bin/busybox" | "busybox") {
                            let Some((applet, rest_a)) = cmd_args.split_first() else {
                                stderr.push_str("busybox: missing applet\n");
                                return 2;
                            };
                            (applet.as_str(), rest_a)
                        } else {
                            (cmd.as_str(), cmd_args)
                        };
                    let st = if eff_cmd == "sh"
                        && eff_args.first().map(String::as_str) == Some("-c")
                        && eff_args.len() >= 2
                    {
                        match child.eval_script(&eff_args[1]) {
                            Ok(res) => {
                                stdout.push_str(&res.stdout);
                                stderr.push_str(&res.stderr);
                                self.job_regions_closed += res.job_regions_closed;
                                res.exit_code
                            }
                            Err(e) => {
                                stderr.push_str(&format!("zone sh: parse error: {e}\n"));
                                2
                            }
                        }
                    } else {
                        child.dispatch_command(eff_cmd, eff_args, "", stdout, stderr)
                    };
                    (st, "confined_builtin")
                };

                if let Some(zm) = self.zones.zones.get_mut(name) {
                    zm.exec_count = zm.exec_count.saturating_add(1);
                    zm.last_exec_mode = mode_used.to_string();
                }
                let _ = self.persist_zones_if_mounted();
                status
            }
            "destroy" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone destroy <name>\n");
                    return 2;
                };
                let Some(rec) = self.zones.zones.get_mut(name) else {
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                    return 1;
                };
                let old_region = rec.region_id;
                let retired = rec.active_token.take();
                rec.state = "closed".into();
                rec.region_id = 0;
                if let Some(ref tok) = retired
                    && !self.zones.revoked_tokens.contains(tok)
                {
                    self.zones.revoked_tokens.push(tok.clone());
                }
                if let Err(e) = self.persist_zones_if_mounted() {
                    stderr.push_str(&format!("fos zone destroy: persist failed: {e}\n"));
                    return 1;
                }
                stdout.push_str(&format!(
                    "destroyed={name} retired_region={old_region} retired_token={}\n",
                    retired.as_deref().unwrap_or("-")
                ));
                0
            }
            other => {
                stderr.push_str(&format!("fos zone: unknown action `{other}`\n"));
                2
            }
        }
    }

    fn make_confined_zone_shell(&self, rec: &ZoneRecord) -> Self {
        let mut child = Self::new();
        child.ext4_root_path = self.ext4_root_path.clone();
        child.zone_jail_root = Some(rec.root_path.clone());
        child.zone_read_only = rec.rights == "ro";
        child.cwd = "/".to_string();
        child.set_var("PWD", "/".to_string());
        child.set_var("HOME", "/home/agent".to_string());
        child.set_var("FOS_ZONE", rec.name.clone());
        child
    }

    fn exec_real_elf_in_zone(
        &self,
        rec: &ZoneRecord,
        zone_cmd: &str,
        elf_bytes: &[u8],
        cmd_args: &[String],
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let e_machine = u16::from_le_bytes([elf_bytes[18], elf_bytes[19]]);
        let host_matches = cfg!(target_os = "linux")
            && ((cfg!(target_arch = "x86_64") && e_machine == 62)
                || (cfg!(target_arch = "aarch64") && e_machine == 183));
        if !host_matches {
            stderr.push_str(&format!(
                "UNSUPPORTED_HOST_ELF_EXEC: ELF e_machine={e_machine} requires matching Linux host or native FrankenOS guest\n"
            ));
            return 126;
        }

        let Some(vol) = self.open_ext4().ok() else {
            stderr.push_str("fos zone exec: ext4 root unavailable\n");
            return 1;
        };
        let stage_dir = std::env::temp_dir().join(format!(
            "fos-zone-exec-{}-{}-{}",
            std::process::id(),
            rec.name,
            rec.exec_count
        ));
        let _ = fs::remove_dir_all(&stage_dir);
        if let Err(e) = extract_ext4_subtree(&vol, &rec.root_path, &stage_dir) {
            stderr.push_str(&format!("fos zone exec: materialize zone failed: {e}\n"));
            let _ = fs::remove_dir_all(&stage_dir);
            return 1;
        }
        let bin_rel = zone_cmd.trim_start_matches('/').trim_start_matches("./");
        let bin_path = stage_dir.join(bin_rel);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755));
        }

        // Remap zone-absolute file arguments (e.g. `/etc/os-release`) to the materialized zone tree,
        // rejecting any `..` escape attempts!
        let mut mapped_args = Vec::with_capacity(cmd_args.len());
        let child = self.make_confined_zone_shell(rec);
        for a in cmd_args {
            if a.starts_with('/') {
                match child.resolve_logical_and_physical(a) {
                    Ok((logical, _)) => {
                        let rel = logical.trim_start_matches('/');
                        mapped_args.push(stage_dir.join(rel).display().to_string());
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos zone exec: arg `{a}` refused: {e}\n"));
                        let _ = fs::remove_dir_all(&stage_dir);
                        return 1;
                    }
                }
            } else {
                mapped_args.push(a.clone());
            }
        }

        let res = std::process::Command::new(&bin_path)
            .args(&mapped_args)
            .current_dir(&stage_dir)
            .env_clear()
            .env("PATH", "/bin")
            .env("HOME", "/home/agent")
            .env("FOS_ZONE", &rec.name)
            .output();
        let _ = fs::remove_dir_all(&stage_dir);
        match res {
            Ok(out) => {
                stdout.push_str(&String::from_utf8_lossy(&out.stdout));
                stderr.push_str(&String::from_utf8_lossy(&out.stderr));
                out.status.code().unwrap_or(1)
            }
            Err(e) => {
                stderr.push_str(&format!("fos zone exec: spawn ELF failed: {e}\n"));
                126
            }
        }
    }
}

fn extract_ext4_subtree(vol: &Ext4Volume, ext4_dir: &str, host_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(host_dir).map_err(|e| e.to_string())?;
    let entries = vol.list_dir(ext4_dir).map_err(|e| e.to_string())?;
    for entry in entries {
        let child_ext4 = if ext4_dir == "/" {
            format!("/{}", entry.name)
        } else {
            format!("{ext4_dir}/{}", entry.name)
        };
        let child_host = host_dir.join(&entry.name);
        match entry.kind {
            EntryKind::Directory => extract_ext4_subtree(vol, &child_ext4, &child_host)?,
            EntryKind::File => {
                let bytes = vol.read_file(&child_ext4).map_err(|e| e.to_string())?;
                fs::write(&child_host, &bytes).map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

fn restore_vars(vars: &mut BTreeMap<String, String>, saved: Vec<(String, Option<String>)>) {
    // Restore in reverse assignment order so repeated prefix assignments (`X=1 X=2 cmd`)
    // unwind cleanly back to the original pre-command binding of `X`!
    for (k, prev) in saved.into_iter().rev() {
        match prev {
            Some(v) => {
                vars.insert(k, v);
            }
            None => {
                vars.remove(&k);
            }
        }
    }
}

fn parse_int_pair(a: &str, b: &str) -> Option<(i64, i64)> {
    Some((a.trim().parse::<i64>().ok()?, b.trim().parse::<i64>().ok()?))
}

fn builtin_printf(args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
    let Some((fmt_str, rest)) = args.split_first() else {
        stderr.push_str("printf: missing format string\n");
        return 1;
    };
    let mut arg_idx = 0usize;
    loop {
        let start_idx = arg_idx;
        let bytes = fmt_str.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                let next_ch = fmt_str[i + 1..].chars().next().unwrap_or('\0');
                match next_ch {
                    'n' => stdout.push('\n'),
                    't' => stdout.push('\t'),
                    'r' => stdout.push('\r'),
                    '\\' => stdout.push('\\'),
                    other => {
                        stdout.push('\\');
                        stdout.push(other);
                    }
                }
                i += 1 + next_ch.len_utf8();
            } else if bytes[i] == b'%' && i + 1 < bytes.len() {
                let next_ch = fmt_str[i + 1..].chars().next().unwrap_or('\0');
                match next_ch {
                    '%' => stdout.push('%'),
                    's' => {
                        if let Some(a) = rest.get(arg_idx) {
                            stdout.push_str(a);
                        }
                        arg_idx += 1;
                    }
                    'd' => {
                        let n = rest
                            .get(arg_idx)
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0);
                        stdout.push_str(&n.to_string());
                        arg_idx += 1;
                    }
                    other => {
                        stdout.push('%');
                        stdout.push(other);
                    }
                }
                i += 1 + next_ch.len_utf8();
            } else {
                let ch = fmt_str[i..].chars().next().unwrap_or('\0');
                stdout.push(ch);
                i += ch.len_utf8();
            }
        }
        if arg_idx >= rest.len() || arg_idx == start_idx {
            break;
        }
    }
    0
}

fn builtin_wc(args: &[String], stdin: &str, stdout: &mut String) -> i32 {
    let lines = stdin.bytes().filter(|&b| b == b'\n').count();
    let words = stdin.split_whitespace().count();
    let bytes = stdin.len();
    if args.iter().any(|a| a == "-l") {
        stdout.push_str(&format!("{lines}\n"));
    } else if args.iter().any(|a| a == "-w") {
        stdout.push_str(&format!("{words}\n"));
    } else if args.iter().any(|a| a == "-c") {
        stdout.push_str(&format!("{bytes}\n"));
    } else {
        stdout.push_str(&format!("{lines} {words} {bytes}\n"));
    }
    0
}

fn builtin_tr(args: &[String], stdin: &str, stdout: &mut String) -> i32 {
    if args.len() >= 2 && args[0] == "a-z" && args[1] == "A-Z" {
        stdout.push_str(&stdin.to_ascii_uppercase());
        return 0;
    }
    if args.len() >= 2 && args[0] == "A-Z" && args[1] == "a-z" {
        stdout.push_str(&stdin.to_ascii_lowercase());
        return 0;
    }
    if args.len() >= 2 {
        let from: Vec<char> = args[0].chars().collect();
        let to: Vec<char> = args[1].chars().collect();
        for ch in stdin.chars() {
            if let Some(pos) = from.iter().position(|&c| c == ch) {
                let rep = to.get(pos).or_else(|| to.last()).copied().unwrap_or(ch);
                stdout.push(rep);
            } else {
                stdout.push(ch);
            }
        }
        return 0;
    }
    stdout.push_str(stdin);
    0
}

fn builtin_grep(args: &[String], stdin: &str, stdout: &mut String) -> i32 {
    let invert = args.iter().any(|a| a == "-v");
    let Some(pat) = args.iter().find(|a| !a.starts_with('-')) else {
        return 2;
    };
    let mut matched = false;
    for line in stdin.lines() {
        let hit = line.contains(pat.as_str());
        if hit != invert {
            stdout.push_str(line);
            stdout.push('\n');
            matched = true;
        }
    }
    if matched { 0 } else { 1 }
}
