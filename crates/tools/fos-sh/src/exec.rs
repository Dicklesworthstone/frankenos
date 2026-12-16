//! POSIX shell evaluator & region-bound pipeline executor (`RUN.01 G3`, `plan §26.4`).
#![forbid(unsafe_code)]

use crate::job_region::{
    JobBudget, JobRegion, ReversibilityClass, SIGINT_EXIT_CODE, StageSpec,
};
use crate::parser::{AndOrOp, Command, RedirectKind, Word, WordPart, parse_script};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;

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
        }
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
                if eval_cond_expr(&vals) { 0 } else { 1 }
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
                            RedirectKind::StdinRead => fs::read_to_string(&target).map(|_| ()),
                            RedirectKind::StdoutTrunc | RedirectKind::StderrTrunc => {
                                if target == "/dev/null" {
                                    Ok(())
                                } else {
                                    fs::write(&target, "")
                                }
                            }
                            RedirectKind::StdoutAppend => {
                                if target == "/dev/null" {
                                    Ok(())
                                } else {
                                    OpenOptions::new()
                                        .create(true)
                                        .append(true)
                                        .open(&target)
                                        .map(|_| ())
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
                        RedirectKind::StdinRead => match fs::read_to_string(&target) {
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
                        && let Err(e) = fs::write(&path, &local_err)
                    {
                        stderr.push_str(&format!("fos-sh: {path}: {e}\n"));
                        return 1;
                    }
                    local_err.clear();
                }

                if let Some((path, append)) = redir_out_target {
                    if path != "/dev/null" {
                        let res = if append {
                            OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(&path)
                                .and_then(|mut f| f.write_all(local_out.as_bytes()))
                        } else {
                            fs::write(&path, &local_out)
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
                if eval_cond_expr(slice) { 0 } else { 1 }
            }
            "cat" => {
                if args.is_empty() {
                    stdout.push_str(stdin);
                    0
                } else {
                    for p in args {
                        match fs::read_to_string(p) {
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

fn eval_cond_expr(args: &[String]) -> bool {
    if args.is_empty() {
        return false;
    }
    if let Some(pos) = args.iter().position(|s| s == "||") {
        return eval_cond_expr(&args[..pos]) || eval_cond_expr(&args[pos + 1..]);
    }
    if let Some(pos) = args.iter().position(|s| s == "&&") {
        return eval_cond_expr(&args[..pos]) && eval_cond_expr(&args[pos + 1..]);
    }
    if args[0] == "!" {
        return !eval_cond_expr(&args[1..]);
    }
    match args {
        [a] => !a.is_empty(),
        [op, a] if op == "-n" => !a.is_empty(),
        [op, a] if op == "-z" => a.is_empty(),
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
