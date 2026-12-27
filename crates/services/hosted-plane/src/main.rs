//! `hosted-plane` CLI entrypoint (`HST.02`–`HST.04` G1; `STA.10`–`STA.11` & `AGT.08`–`AGT.09` G2).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use depotd::blake3_hex;
use hosted_plane::agent_plane::run_agt08_agt09_integrated;
use hosted_plane::anchors::run_sta10_sta11_integrated;
use hosted_plane::approvals::run_sec06_integrated;
use hosted_plane::audit::run_sec11_integrated;
use hosted_plane::bus::HostedServer;
use hosted_plane::config::run_sta07_integrated;
use hosted_plane::confinement::run_hst03_integrated;
use hosted_plane::crash::run_rel06_integrated;
use hosted_plane::doctor::run_rel05_integrated;
use hosted_plane::graph::run_sta09_integrated;
use hosted_plane::identity::run_sec08_integrated;
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::migration::{
    ImportOptions, import_mail_archive, import_transcripts, run_hst04_integrated,
};
use hosted_plane::reply::{self, Class};
use hosted_plane::secrets::run_sec05_integrated;
use hosted_plane::shadow::{Host, MOST_DISK, Verdict, shadow_compare, shadow_daily, shadow_record};
use hosted_plane::witness::{
    DEFAULT_HOSTED_STREAM_ID, PlaneError, ProfileJail, bench_hosted_witness_sync,
};
use hosted_plane::workflow::{WorkflowError, workspace_init};
use hosted_plane::{run_hst02_integrated, run_hst02_negative_control, schema_name};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: hosted-plane <hst02|hst03|hst04|sta07|sta10-sta11|agt08-agt09|sec05|sec06|rel05|sec08|rel06|sec11|sta09|witness-bench|negative-control|workspace-init|workspace-serve|vault-reseal|mcp-stdio|import-archive|import-transcripts|shadow-record|shadow-compare|shadow-daily> --profile <dir> ..."
        );
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "import-archive" => import_archive(rest),
        "import-transcripts" => import_transcripts_cmd(rest),
        "shadow-record" | "shadow-compare" | "shadow-daily" => shadow(cmd, rest),
        "vault-reseal" => vault_reseal(rest),
        "mcp-stdio" => {
            if rest.len() != 2 || rest[0] != "--profile" {
                eprintln!("usage: hosted-plane mcp-stdio --profile <running workspace profile>");
                return ExitCode::from(2);
            }
            // `fos mcp serve --actor` sets both.
            let named = |name| env::var(name).ok().filter(|value| !value.is_empty());
            let (who, secret) = (named("FOS_MCP_PRINCIPAL"), named("FOS_MCP_SESSION"));
            if who.is_some() != secret.is_some() {
                eprintln!("FOS_MCP_PRINCIPAL and FOS_MCP_SESSION go together");
                return ExitCode::from(2);
            }
            let session = who.as_deref().zip(secret.as_deref());
            match hosted_plane::bus::serve_stdio(std::path::Path::new(&rest[1]), session) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!(
                        "MCP channel interrupted. Check the workspace-serve profile and request framing."
                    );
                    ExitCode::from(7)
                }
            }
        }
        "hst02" | "hst03" | "hst04" | "sta07" | "sta10-sta11" | "agt08-agt09" | "sec05"
        | "sec06" | "rel05" | "sec08" | "rel06" | "sec11" | "sta09" => {
            let mut profile: Option<PathBuf> = None;
            let mut run_id = String::from("manual-run");
            let mut attempt: u64 = 1;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--run" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            run_id = v.clone();
                        }
                    }
                    "--attempt" => {
                        i += 1;
                        if let Some(v) = rest.get(i).and_then(|s| s.parse::<u64>().ok()) {
                            attempt = v;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            let Some(dir) = profile else {
                eprintln!("missing --profile <dir>");
                return ExitCode::from(2);
            };
            let res = match cmd.as_str() {
                "hst02" => run_hst02_integrated(&dir, &run_id, attempt),
                "hst03" => run_hst03_integrated(&dir, &run_id, attempt),
                "hst04" => run_hst04_integrated(&dir, &run_id, attempt),
                "sta07" => run_sta07_integrated(&dir, &run_id, attempt),
                "sta10-sta11" => run_sta10_sta11_integrated(&dir, &run_id, attempt),
                "sec05" => run_sec05_integrated(&dir, &run_id, attempt),
                "sec06" => run_sec06_integrated(&dir, &run_id, attempt),
                "rel05" => run_rel05_integrated(&dir, &run_id, attempt),
                "sec08" => run_sec08_integrated(&dir, &run_id, attempt),
                "rel06" => run_rel06_integrated(&dir, &run_id, attempt),
                "sec11" => run_sec11_integrated(&dir, &run_id, attempt),
                "sta09" => run_sta09_integrated(&dir, &run_id, attempt),
                _ => run_agt08_agt09_integrated(&dir, &run_id, attempt),
            };
            match res {
                Ok(report) => {
                    println!("{}", report.to_canonical_string());
                    judged(&report, "all_passed", Class::Findings)
                }
                Err(e) => failed(cmd, e),
            }
        }
        "witness-bench" => {
            let mut profile: Option<PathBuf> = None;
            let mut samples: u64 = 32;
            let mut batch_size: u64 = 1;
            let mut stream_id: u64 = DEFAULT_HOSTED_STREAM_ID;
            let mut log_name = String::from("witness-bench.jsonl");
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--samples" => {
                        i += 1;
                        match parse_u64_arg("--samples", rest.get(i)) {
                            Ok(v) => samples = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--batch-size" => {
                        i += 1;
                        match parse_u64_arg("--batch-size", rest.get(i)) {
                            Ok(v) => batch_size = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--stream-id" => {
                        i += 1;
                        match parse_u64_arg("--stream-id", rest.get(i)) {
                            Ok(v) => stream_id = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--log" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            log_name = v.clone();
                        }
                    }
                    other => {
                        eprintln!("unknown witness-bench flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(dir) = profile else {
                eprintln!(
                    "usage: hosted-plane witness-bench --profile <dir> [--samples <n>] [--batch-size <n>] [--stream-id <n>] [--log <file>]"
                );
                return ExitCode::from(2);
            };
            let jail = match ProfileJail::open(&dir) {
                Ok(j) => j,
                Err(e) => return failed("witness-bench", e),
            };
            match bench_hosted_witness_sync(
                &jail,
                &log_name,
                stream_id,
                samples as usize,
                batch_size as usize,
            ) {
                Ok(report) => {
                    println!("{}", report.to_json().to_canonical_string());
                    ExitCode::SUCCESS
                }
                Err(e) => failed("witness-bench", e),
            }
        }
        "negative-control" => {
            let mut profile: Option<PathBuf> = None;
            let mut fault: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--fault" => {
                        i += 1;
                        fault = rest.get(i).cloned();
                    }
                    _ => {}
                }
                i += 1;
            }
            let (Some(dir), Some(f)) = (profile, fault) else {
                eprintln!("usage: hosted-plane negative-control --profile <dir> --fault <name>");
                return ExitCode::from(2);
            };
            match run_hst02_negative_control(&dir, &f) {
                Ok(report) => {
                    println!("{}", report.to_canonical_string());
                    judged(&report, "detected", Class::Findings)
                }
                Err(e) => failed("negative-control", e),
            }
        }
        "workspace-init" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut budget: u64 = 1000;
            let mut cleanup_reserve: u64 = 100;
            let mut final_turn_reserve: u64 = 100;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--budget" => {
                        i += 1;
                        match parse_u64_arg("--budget", rest.get(i)) {
                            Ok(v) => budget = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--cleanup-reserve" => {
                        i += 1;
                        match parse_u64_arg("--cleanup-reserve", rest.get(i)) {
                            Ok(v) => cleanup_reserve = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--final-turn-reserve" => {
                        i += 1;
                        match parse_u64_arg("--final-turn-reserve", rest.get(i)) {
                            Ok(v) => final_turn_reserve = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown workspace-init flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w)) = (profile, workspace) else {
                eprintln!(
                    "usage: hosted-plane workspace-init --profile <dir> --workspace <dir> [--budget <n>] [--cleanup-reserve <n>] [--final-turn-reserve <n>]"
                );
                return ExitCode::from(2);
            };
            emit_workflow_result(
                "workspace.init",
                workspace_init(&p, &w, budget, cleanup_reserve, final_turn_reserve),
            )
        }
        "workspace-serve" => {
            let mut profile: Option<PathBuf> = None;
            let mut workspace: Option<PathBuf> = None;
            let mut passphrase_file: Option<String> = None;
            let mut max_requests: Option<u64> = None;
            let mut timeout_secs: u64 = 60;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--workspace" => {
                        i += 1;
                        workspace = rest.get(i).map(PathBuf::from);
                    }
                    "--max-requests" => {
                        i += 1;
                        match parse_u64_arg("--max-requests", rest.get(i)) {
                            Ok(v) => max_requests = Some(v),
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--timeout-secs" => {
                        i += 1;
                        match parse_u64_arg("--timeout-secs", rest.get(i)) {
                            Ok(v) => timeout_secs = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--vault-passphrase-file" => {
                        i += 1;
                        // Without a name it is the empty one, which is no file.
                        passphrase_file = Some(rest.get(i).cloned().unwrap_or_default());
                    }
                    other => {
                        eprintln!("unknown workspace-serve flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(p), Some(w)) = (profile, workspace) else {
                eprintln!(
                    "usage: hosted-plane workspace-serve --profile <dir> --workspace <dir> [--vault-passphrase-file <file>] [--max-requests <n>] [--timeout-secs <n>]"
                );
                return ExitCode::from(2);
            };
            if env::var_os("FOS_VAULT_PASSPHRASE").is_some() {
                eprintln!(
                    "FOS_VAULT_PASSPHRASE is not read any more, because every child process gets it. Unset it and name a file with --vault-passphrase-file"
                );
                return ExitCode::from(2);
            }
            // The standard input of a child process is its own. Every other descriptor that
            // this server got goes to each of them, and they could read a file again.
            let goes_on = passphrase_file
                .as_deref()
                .filter(|file| inherited_fd_file(file));
            if let Some(file) = goes_on {
                eprintln!(
                    "--vault-passphrase-file: every process that the server starts could read `{file}` again. Name the file itself, or use a pipe or /dev/stdin"
                );
                return ExitCode::from(2);
            }
            let given = passphrase_file.map(|file| passphrase_in(&file, false));
            let passphrase = match given.transpose() {
                Ok(text) => text.filter(|text| !text.is_empty()),
                Err(why) => {
                    eprintln!("--vault-passphrase-file: {why}");
                    return ExitCode::from(2);
                }
            };
            let server = match HostedServer::serve_workspace(&p, &w, passphrase.as_deref()) {
                Ok(s) => s,
                Err(err) => {
                    let refusal = err.to_envelope();
                    println!("{}", reply::to_wire(&refusal));
                    return ExitCode::from(reply::exit_code(&refusal));
                }
            };
            let ready = JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("event", JsonValue::str_val("workspace.serve.ready")),
                (
                    "nerve_sock",
                    JsonValue::str_val(server.nerve_socket().to_string_lossy().as_ref()),
                ),
                (
                    "mcp_sock",
                    JsonValue::str_val(server.mcp_socket().to_string_lossy().as_ref()),
                ),
                (
                    "operator_sock",
                    JsonValue::str_val(server.operator_socket().to_string_lossy().as_ref()),
                ),
                (
                    "workspace_root",
                    JsonValue::str_val(w.to_string_lossy().as_ref()),
                ),
                ("embedding", JsonValue::str_val("Hosted")),
                ("kernel_fencing", JsonValue::Bool(false)),
            ]);
            println!("{}", ready.to_canonical_string());

            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            while Instant::now() < deadline {
                if server.is_broken() {
                    break;
                }
                if let Some(limit) = max_requests
                    && server.handled_requests() >= limit
                {
                    break;
                }
                server.tick_expired_trial();
                thread::sleep(Duration::from_millis(10));
            }
            let check_broken = server.broken_after_shutdown();
            let handled = server.handled_requests();
            let shutdown = server.shutdown();
            let broken = check_broken();
            let (done, reason) = workspace_serve_stopped_event(handled, shutdown, broken);
            if let Some(reason) = reason {
                eprintln!("workspace-serve did not end cleanly: {reason}");
            }
            println!("{}", done.to_canonical_string());
            judged(&done, "ok", Class::Internal)
        }
        "service-worker" => {
            let mut name: Option<String> = None;
            let mut sock: Option<PathBuf> = None;
            let mut region: u64 = 0;
            let mut generation: u64 = 0;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--name" => {
                        i += 1;
                        name = rest.get(i).cloned();
                    }
                    "--sock" => {
                        i += 1;
                        sock = rest.get(i).map(PathBuf::from);
                    }
                    "--region" => {
                        i += 1;
                        match parse_u64_arg("--region", rest.get(i)) {
                            Ok(v) => region = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--gen" => {
                        i += 1;
                        match parse_u64_arg("--gen", rest.get(i)) {
                            Ok(v) => generation = v,
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("unknown service-worker flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(svc_name), Some(sock_path)) = (name, sock) else {
                eprintln!(
                    "usage: hosted-plane service-worker --name <svc> --sock <path> --region <n> --gen <n>"
                );
                return ExitCode::from(2);
            };
            let Ok(token) = env::var("FOS_SERVICE_TOKEN") else {
                eprintln!("service-worker requires FOS_SERVICE_TOKEN");
                return ExitCode::from(2);
            };
            if token.is_empty() {
                eprintln!("service-worker requires non-empty FOS_SERVICE_TOKEN");
                return ExitCode::from(2);
            }
            let token_digest = blake3_hex(token.as_bytes());
            match fs::symlink_metadata(&sock_path) {
                Ok(meta) if meta.file_type().is_socket() => {
                    if let Err(e) = fs::remove_file(&sock_path) {
                        return worker_io("remove stale socket", &sock_path, &e);
                    }
                }
                Ok(_) => {
                    eprintln!(
                        "service-worker refused to overwrite non-socket path {}",
                        sock_path.display()
                    );
                    return ExitCode::from(Class::Conflict.exit_code());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return worker_io("stat", &sock_path, &e),
            }
            let listener = match UnixListener::bind(&sock_path) {
                Ok(l) => l,
                Err(e) => return worker_io("bind", &sock_path, &e),
            };
            if let Err(e) = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)) {
                return worker_io("protect", &sock_path, &e);
            }
            // The server holds the other end of this pipe and never writes to it.
            // When the server is gone, however it ended, the read ends, and so
            // does this worker (`fos-zckc7.14`).
            // It starts here because the socket at this path is its own only now. It
            // took any file there with it before, although the worker refused the path.
            let own_socket = sock_path.clone();
            thread::spawn(move || {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a pipe that fails means the same as one that ends"
                )]
                let _ = io::copy(&mut io::stdin(), &mut io::sink());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the next server removes the socket of a worker that is gone"
                )]
                let _ = fs::remove_file(&own_socket);
                std::process::exit(0);
            });
            let pid = std::process::id();
            let ready = JsonValue::obj(vec![
                ("ready", JsonValue::Bool(true)),
                ("service", JsonValue::str_val(&svc_name)),
                ("pid", JsonValue::Int(i64::from(pid))),
                ("region", JsonValue::from(region)),
                ("gen", JsonValue::from(generation)),
                (
                    "sock",
                    JsonValue::str_val(sock_path.to_string_lossy().as_ref()),
                ),
            ]);
            println!("{}", ready.to_canonical_string());

            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else {
                    break;
                };
                let limit = Some(Duration::from_secs(30));
                let limits = stream.set_read_timeout(limit);
                if limits
                    .and_then(|()| stream.set_write_timeout(limit))
                    .is_err()
                {
                    continue;
                }
                let mut line = String::new();
                let Ok(cloned) = stream.try_clone() else {
                    continue;
                };
                let mut limited = BufReader::new(cloned).take((65_536 + 1) as u64);
                match limited.read_line(&mut line) {
                    Ok(n) if n > 0 && n <= 65_536 && line.ends_with('\n') => {}
                    _ => continue,
                }
                let op = parse_json(line.trim())
                    .ok()
                    .and_then(|v| v.get("op").and_then(JsonValue::as_str).map(String::from))
                    .unwrap_or_default();
                let (reply, should_stop) = match op.as_str() {
                    "ping" => (
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(true)),
                            ("service", JsonValue::str_val(&svc_name)),
                            ("pid", JsonValue::Int(i64::from(pid))),
                            ("region", JsonValue::from(region)),
                            ("gen", JsonValue::from(generation)),
                            ("token_digest", JsonValue::str_val(&token_digest)),
                        ]),
                        false,
                    ),
                    "shutdown" => (
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(true)),
                            ("stopping", JsonValue::Bool(true)),
                            ("pid", JsonValue::Int(i64::from(pid))),
                        ]),
                        true,
                    ),
                    _ => (
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(false)),
                            ("error", JsonValue::str_val("UNKNOWN_OP")),
                        ]),
                        false,
                    ),
                };
                let mut wire = reply.to_canonical_string();
                wire.push('\n');
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a caller that is gone needs no reply"
                )]
                let _ = stream.write_all(wire.as_bytes());
                if should_stop {
                    break;
                }
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the next server removes the socket of a worker that is gone"
            )]
            let _ = fs::remove_file(&sock_path);
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}

fn import_archive(rest: &[String]) -> ExitCode {
    let usage = "usage: hosted-plane import-archive --profile <dir> --archive <dir> [--project <slug>] [--dry-run] [--skip-unreadable]";
    let mut profile: Option<PathBuf> = None;
    let mut archive: Option<PathBuf> = None;
    let mut options = ImportOptions::default();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--profile" => {
                i += 1;
                let Some(val) = rest.get(i) else {
                    eprintln!("missing value for --profile\n{usage}");
                    return ExitCode::from(2);
                };
                if profile.replace(PathBuf::from(val)).is_some() {
                    eprintln!("duplicate --profile flag\n{usage}");
                    return ExitCode::from(2);
                }
            }
            "--archive" => {
                i += 1;
                let Some(val) = rest.get(i) else {
                    eprintln!("missing value for --archive\n{usage}");
                    return ExitCode::from(2);
                };
                if archive.replace(PathBuf::from(val)).is_some() {
                    eprintln!("duplicate --archive flag\n{usage}");
                    return ExitCode::from(2);
                }
            }
            "--project" => {
                i += 1;
                let Some(val) = rest.get(i) else {
                    eprintln!("missing value for --project\n{usage}");
                    return ExitCode::from(2);
                };
                if options.project.replace(val.clone()).is_some() {
                    eprintln!("duplicate --project flag\n{usage}");
                    return ExitCode::from(2);
                }
            }
            "--dry-run" => options.dry_run = true,
            "--skip-unreadable" => options.skip_unreadable = true,
            other => {
                eprintln!("unknown import-archive flag `{other}`\n{usage}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(profile), Some(archive)) = (profile, archive) else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    match import_mail_archive(&profile, &archive, &options) {
        Ok(report) => {
            println!("{}", report.to_canonical_string());
            ExitCode::SUCCESS
        }
        Err(e) => failed("import-archive", e),
    }
}

fn import_transcripts_cmd(rest: &[String]) -> ExitCode {
    let usage = "usage: hosted-plane import-transcripts --profile <dir> --transcripts <dir> [--transcripts <dir>]... [--dry-run] [--skip-unreadable]";
    let mut profile: Option<PathBuf> = None;
    let mut sources: Vec<PathBuf> = Vec::new();
    let mut options = ImportOptions::default();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--profile" => {
                i += 1;
                let Some(val) = rest.get(i) else {
                    eprintln!("missing value for --profile\n{usage}");
                    return ExitCode::from(2);
                };
                if profile.replace(PathBuf::from(val)).is_some() {
                    eprintln!("duplicate --profile flag\n{usage}");
                    return ExitCode::from(2);
                }
            }
            "--transcripts" => {
                i += 1;
                let Some(val) = rest.get(i) else {
                    eprintln!("missing value for --transcripts\n{usage}");
                    return ExitCode::from(2);
                };
                sources.push(PathBuf::from(val));
            }
            "--dry-run" => options.dry_run = true,
            "--skip-unreadable" => options.skip_unreadable = true,
            other => {
                eprintln!("unknown import-transcripts flag `{other}`\n{usage}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let Some(profile) = profile else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    if sources.is_empty() {
        eprintln!("{usage}");
        return ExitCode::from(2);
    }
    match import_transcripts(&profile, &sources, &options) {
        Ok(report) => {
            println!("{}", report.to_canonical_string());
            ExitCode::SUCCESS
        }
        Err(e) => failed("import-transcripts", e),
    }
}

/// Exit 0 when the two weeks agree, 1 when something disagreed, and 2 when it is
/// not enough yet or did not run.
fn shadow(cmd: &str, rest: &[String]) -> ExitCode {
    let (mut profile, mut archive, mut transcripts) = (None, None, Vec::new());
    let (mut numbers, mut private_copy) = (BTreeMap::new(), false);
    let (pairs, odd) = rest.as_chunks();
    let mut known = odd.is_empty();
    for [flag, value] in pairs {
        let path = PathBuf::from(value);
        match (flag.as_str(), value.parse::<u64>()) {
            ("--profile", _) => profile = Some(path),
            ("--archive", _) => archive = Some(path),
            ("--transcripts", _) => transcripts.push(path),
            ("--limits", _) if value == "off" => private_copy = true,
            (
                flag @ ("--from" | "--until" | "--start" | "--max-load" | "--min-free-gib"),
                Ok(number),
            ) => {
                numbers.insert(flag, number);
            }
            _ => known = false,
        }
    }
    let judged = |(verdict, report): (Verdict, JsonValue)| {
        let disagreed = report.get("disagreed").and_then(JsonValue::as_u64);
        let code = match verdict {
            Verdict::Agreement => 0,
            Verdict::NotYet if disagreed > Some(0) => 1,
            Verdict::NotYet | Verdict::DidNotRun => 2,
        };
        (code, report)
    };
    // In the order of the names of the flags.
    let numbers: Vec<(&str, u64)> = numbers.into_iter().collect();
    let result = match (cmd, profile, archive, numbers.as_slice()) {
        (
            "shadow-record",
            Some(profile),
            Some(archive),
            &[("--from", from), ("--until", until)],
        ) if known && !private_copy => {
            shadow_record(&profile, &archive, &transcripts, from, until).map(|done| (0, done))
        }
        ("shadow-compare", Some(profile), None, [])
            if known && !private_copy && transcripts.is_empty() =>
        {
            shadow_compare(&profile).map(judged)
        }
        (
            "shadow-daily",
            Some(profile),
            Some(archive),
            &[
                ("--max-load", load),
                ("--min-free-gib", free),
                ("--start", start),
            ],
        ) if known => {
            let bound = Host {
                load: load.saturating_mul(100),
                free: free.saturating_mul(1 << 30),
                own: MOST_DISK,
            };
            let done = shadow_daily(&profile, &archive, &transcripts, start, bound, private_copy);
            done.map(judged)
        }
        _ => {
            eprintln!(
                "usage: hosted-plane shadow-record --profile <dir> --archive <mail archive> [--transcripts <dir>]... --from <ms> --until <ms>\n       hosted-plane shadow-compare --profile <dir>\n       hosted-plane shadow-daily --profile <dir> --archive <mail archive> [--transcripts <dir>]... --start <ms of a midnight UTC> --max-load <n> --min-free-gib <n> [--limits off]"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok((code, report)) => {
            println!("{}", report.to_canonical_string());
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!("{cmd} did not run: {e}");
            ExitCode::from(2)
        }
    }
}

/// Give the vault of a profile that nobody serves another passphrase (`fos-phl4l.1`).
fn vault_reseal(rest: &[String]) -> ExitCode {
    let (pairs, odd) = rest.as_chunks::<2>();
    let given: BTreeMap<&str, &str> = pairs
        .iter()
        .map(|[flag, value]| (flag.as_str(), value.as_str()))
        .collect();
    let named = |flag| given.get(flag).copied();
    let (Some(profile), Some(old), Some(new), 3, []) = (
        named("--profile"),
        named("--old-passphrase-file"),
        named("--new-passphrase-file"),
        pairs.len(),
        odd,
    ) else {
        eprintln!(
            "usage: hosted-plane vault-reseal --profile <dir> --old-passphrase-file <file> --new-passphrase-file <file>"
        );
        return ExitCode::from(2);
    };
    let (old, new) = match (passphrase_in(old, true), passphrase_in(new, false)) {
        (Ok(old), Ok(new)) => (old, new),
        (Err(why), _) | (_, Err(why)) => {
            eprintln!("{why}");
            return ExitCode::from(2);
        }
    };
    match HostedServer::reseal_vault(Path::new(profile), &old, &new) {
        Ok(unfinished) => {
            let unfinished = unfinished.as_deref();
            let next = "copies of the old file still open with the old passphrase. If anybody can have one, rotate each credential";
            let done = JsonValue::obj(vec![
                ("ok", JsonValue::Bool(true)),
                ("event", JsonValue::str_val("vault.resealed")),
                (
                    "unfinished",
                    unfinished.map_or(JsonValue::Null, JsonValue::str_val),
                ),
                ("next", JsonValue::str_val(next)),
            ]);
            println!("{}", done.to_canonical_string());
            ExitCode::SUCCESS
        }
        Err(refused) => {
            let refusal = refused.to_envelope();
            println!("{}", reply::to_wire(&refusal));
            ExitCode::from(reply::exit_code(&refusal))
        }
    }
}

/// The passphrase in a file that an option names, `/dev/stdin` for example. It is never
/// a word of the command or of the environment, because other processes can read those
/// (`fos-zckc7.21`). Only an `old` one may have control characters, because the
/// environment of older versions took any text.
fn passphrase_in(path: &str, old: bool) -> Result<String, String> {
    const MOST: u64 = 64 * 1024;
    let not_read = |e: io::Error| format!("cannot read `{path}`: {e}");
    let (input, shown): (Box<dyn Read>, bool) = if path == "/dev/stdin" {
        // Linux opens no socket by a name, and some programs give one to their children.
        let input = io::stdin();
        let shown = input.is_terminal();
        (Box::new(input), shown)
    } else {
        let input = fs::File::open(path).map_err(not_read)?;
        let shown = input.is_terminal();
        (Box::new(input), shown)
    };
    if shown {
        return Err(format!(
            "`{path}` is a terminal, which would show the passphrase. Use a file or a pipe"
        ));
    }
    let mut text = String::new();
    let mut input = input.take(MOST + 1);
    input.read_to_string(&mut text).map_err(not_read)?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if text.len() as u64 > MOST || (!old && line.contains(char::is_control)) {
        return Err(format!(
            "a passphrase is one line of at most 64 KiB without control characters, and `{path}` is not"
        ));
    }
    Ok(line.to_owned())
}

fn parse_u64_arg(flag: &str, raw: Option<&String>) -> Result<u64, String> {
    let s = raw.ok_or_else(|| format!("missing integer value for {flag}"))?;
    s.parse::<u64>()
        .map_err(|_| format!("invalid unsigned integer `{s}` for {flag}"))
}

/// Exit 0 when the report says yes, and the code of `class` when it does not.
fn judged(report: &JsonValue, field: &str, class: Class) -> ExitCode {
    match report.get(field).and_then(JsonValue::as_bool) {
        Some(true) => ExitCode::SUCCESS,
        _ => ExitCode::from(class.exit_code()),
    }
}

/// The exit code of the dictionary for an error that ended a command.
fn failed(cmd: &str, error: PlaneError) -> ExitCode {
    let refusal = WorkflowError::from_plane(error);
    eprintln!("{cmd} failed: {}: {}", refusal.code, refusal.message);
    ExitCode::from(reply::class_of(refusal.code).exit_code())
}

fn worker_io(doing: &str, sock: &Path, error: &io::Error) -> ExitCode {
    let what = format!("{doing} {}: {error}", sock.display());
    failed("service-worker", PlaneError::Io(what))
}

fn inherited_fd_file(file: &str) -> bool {
    inherited_fd_file_in(file, &[Path::new("/dev/fd"), Path::new("/proc/self/fd")])
}

fn inherited_fd_file_in(file: &str, fd_dirs: &[&Path]) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(target) = fs::metadata(file) else {
        return false;
    };
    if target.file_type().is_fifo() {
        return false;
    }
    let target_id = (target.dev(), target.ino());
    for dir in fd_dirs {
        if fs::metadata(dir.join("0")).is_ok_and(|stdin| (stdin.dev(), stdin.ino()) == target_id) {
            return false;
        }
    }
    let Some(entries) = fd_dirs.iter().find_map(|dir| fs::read_dir(dir).ok()) else {
        // Fail closed (C8): if open descriptors cannot be inspected, refuse the file.
        return true;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true;
        };
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if fd < 3 {
            continue;
        }
        match fs::metadata(entry.path()) {
            Ok(meta) if !meta.file_type().is_fifo() && (meta.dev(), meta.ino()) == target_id => {
                return true;
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}

fn emit_workflow_result(method: &str, res: Result<JsonValue, WorkflowError>) -> ExitCode {
    let env = match res {
        Ok(mut env) => {
            let schema = JsonValue::str_val(schema_name(method));
            reply::set_meta(&mut env, "schema", schema);
            env
        }
        Err(err) => err.to_envelope(),
    };
    println!("{}", reply::to_wire(&env));
    ExitCode::from(reply::exit_code(&env))
}
fn workspace_serve_stopped_event(
    handled: u64,
    shutdown: Result<bool, PlaneError>,
    broken: bool,
) -> (JsonValue, Option<String>) {
    let (clean, reason) = match shutdown {
        Ok(true) => (true, None),
        Ok(false) => (
            false,
            Some("socket file remained on disk after teardown".to_string()),
        ),
        Err(err) => (false, Some(err.to_string())),
    };
    let ok = clean && !broken;
    let mut fields = vec![
        ("ok", JsonValue::Bool(ok)),
        ("event", JsonValue::str_val("workspace.serve.stopped")),
        ("handled_requests", JsonValue::from(handled)),
        ("clean_teardown", JsonValue::Bool(clean)),
        ("broken", JsonValue::Bool(broken)),
    ];
    if let Some(ref why) = reason {
        fields.push(("reason", JsonValue::str_val(why)));
    }
    (JsonValue::obj(fields), reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};

    #[test]
    fn workspace_serve_stopped_event_reports_reason_on_unclean_teardown() {
        let (ok_ev, ok_reason) = workspace_serve_stopped_event(3, Ok(true), false);
        assert_eq!(ok_ev.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            ok_ev.get("clean_teardown").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            ok_ev.get("broken").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert!(ok_ev.get("reason").is_none());
        assert!(ok_reason.is_none());

        let (broken_ev, broken_reason) = workspace_serve_stopped_event(4, Ok(true), true);
        assert_eq!(
            broken_ev.get("ok").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert_eq!(
            broken_ev.get("broken").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(broken_reason.is_none());

        let (leftover_ev, leftover_reason) = workspace_serve_stopped_event(2, Ok(false), false);
        assert_eq!(
            leftover_ev
                .get("clean_teardown")
                .and_then(JsonValue::as_bool),
            Some(false)
        );
        assert!(
            leftover_ev
                .get("reason")
                .and_then(JsonValue::as_str)
                .is_some_and(|s| s.contains("socket"))
        );
        assert!(leftover_reason.is_some());

        let (err_ev, err_reason) = workspace_serve_stopped_event(
            5,
            Err(PlaneError::Io(
                "local crash metadata could not be saved: disk full".into(),
            )),
            false,
        );
        assert_eq!(err_ev.get("ok").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(
            err_ev.get("clean_teardown").and_then(JsonValue::as_bool),
            Some(false)
        );
        let why = err_ev
            .get("reason")
            .and_then(JsonValue::as_str)
            .expect("reason in stopped event");
        assert!(
            why.contains("local crash metadata could not be saved"),
            "{why}"
        );
        assert_eq!(err_reason.as_deref(), Some(why));
    }

    #[test]
    fn vault_passphrase_file_rejects_dot_and_dotdot_fd_bypasses() {
        let pid = std::process::id();
        let path = PathBuf::from(format!("/tmp/fos-l6-fd-check-{pid}.txt"));
        let hardlink = PathBuf::from(format!("/tmp/fos-l6-fd-hardlink-{pid}.txt"));
        let closed = PathBuf::from(format!("/tmp/fos-l6-fd-closed-{pid}.txt"));
        drop(fs::remove_file(&hardlink));
        fs::write(&path, "passphrase\n").expect("write temp passphrase file");
        fs::hard_link(&path, &hardlink).expect("create hard link");
        fs::write(&closed, "passphrase\n").expect("write closed passphrase file");
        let opened = File::open(&path).expect("open temp passphrase file");
        let fd = opened.as_raw_fd();

        for bypass in [
            format!("/dev/fd/{fd}"),
            format!("/dev/./fd/{fd}"),
            format!("/dev/fd/../fd/{fd}"),
            format!("/../dev/fd/{fd}"),
            hardlink.to_string_lossy().into_owned(),
        ] {
            if fs::metadata(format!("/dev/fd/{fd}")).is_ok() {
                assert!(
                    inherited_fd_file(&bypass),
                    "non-FIFO inherited descriptor path `{bypass}` must be refused"
                );
            }
        }
        if fs::metadata(format!("/proc/self/fd/{fd}")).is_ok() {
            assert!(inherited_fd_file(&format!("/proc/./self/fd/{fd}")));
            assert!(inherited_fd_file(&format!("/proc/self/../self/fd/{fd}")));
        }

        // Controls: /dev/stdin, /dev/fd/0, a real pipe on fd >= 3, and an ordinary closed file.
        assert!(!inherited_fd_file("/dev/fd/0"));
        assert!(!inherited_fd_file("/dev/./fd/0"));
        assert!(!inherited_fd_file("/dev/stdin"));
        assert!(!inherited_fd_file(&closed.to_string_lossy()));

        let mut pipe_child = Command::new("/bin/sh")
            .args(["-c", "printf 'pass\\n'; sleep 10"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn pipe producer");
        let pipe_rd = pipe_child.stdout.take().expect("pipe stdout");
        let pipe_fd = pipe_rd.as_raw_fd();
        if fs::metadata(format!("/dev/fd/{pipe_fd}")).is_ok() {
            assert!(
                !inherited_fd_file(&format!("/dev/fd/{pipe_fd}")),
                "pipe on /dev/fd/{pipe_fd} must remain allowed"
            );
        }
        drop(pipe_rd);
        drop(pipe_child.kill());
        drop(pipe_child.wait());

        // Once the open descriptor is closed, the ordinary file and its hard link are allowed.
        drop(opened);
        assert!(!inherited_fd_file(&path.to_string_lossy()));
        assert!(!inherited_fd_file(&hardlink.to_string_lossy()));

        fs::remove_file(&hardlink).expect("remove hardlink");
        fs::remove_file(&path).expect("remove temp passphrase file");
        fs::remove_file(&closed).expect("remove closed passphrase file");
    }

    #[test]
    fn stranger_p5_inherited_fd_file_must_refuse_symlink_and_dev_fd_dotdot() {
        let pid = std::process::id();
        let path = PathBuf::from(format!("/tmp/fos-stranger-p5-fd-{pid}.txt"));
        let link = PathBuf::from(format!("/tmp/fos-stranger-p5-fd-link-{pid}"));
        drop(fs::remove_file(&link));
        fs::write(&path, "passphrase\n").expect("write temp passphrase file");
        let opened = File::open(&path).expect("open temp passphrase file");
        let fd = opened.as_raw_fd();

        // (a) Symlink pointing to /dev/fd/<fd>: File::open succeeds, inherited_fd_file must refuse.
        let mut failures = Vec::new();
        if fs::metadata(format!("/dev/fd/{fd}")).is_ok() {
            std::os::unix::fs::symlink(format!("/dev/fd/{fd}"), &link).expect("symlink to fd");
            assert!(File::open(&link).is_ok(), "symlink to /dev/fd/{fd} opens");
            if !inherited_fd_file(&link.to_string_lossy()) {
                failures.push(format!(
                    "symlink `{}` -> /dev/fd/{fd} bypassed inherited_fd_file",
                    link.display()
                ));
            }
            drop(fs::remove_file(&link));
        }

        // (b) On Linux where /dev/fd -> /proc/self/fd, `/dev/fd/../../self/fd/<fd>` opens the
        //     inherited fd through the kernel while lexical normalization yields `/self/fd/<fd>`.
        let dotdot = format!("/dev/fd/../../self/fd/{fd}");
        if File::open(&dotdot).is_ok() && !inherited_fd_file(&dotdot) {
            failures.push(format!(
                "Linux symlink-dotdot path `{dotdot}` opened inherited fd yet bypassed inherited_fd_file"
            ));
        }

        drop(opened);
        drop(fs::remove_file(&path));
        assert!(failures.is_empty(), "{}", failures.join("; "));
    }

    #[test]
    fn inherited_fd_file_fails_closed_when_fd_dir_unreadable_or_entry_errors() {
        let pid = std::process::id();
        let root = PathBuf::from(format!("/tmp/fos-l6-fd-fail-closed-{pid}"));
        drop(fs::remove_dir_all(&root));
        fs::create_dir_all(&root).expect("create temp dir");
        let target = root.join("pass.txt");
        fs::write(&target, "passphrase\n").expect("write target");
        let target_str = target.to_string_lossy();

        // 1. Neither fd directory can be listed -> refuse (fail closed).
        let missing1 = root.join("no-dev-fd");
        let missing2 = root.join("no-proc-fd");
        assert!(
            inherited_fd_file_in(&target_str, &[missing1.as_path(), missing2.as_path()]),
            "unreadable/missing fd dirs must fail closed"
        );

        // 2. Entry >= 3 with NotFound (closed fd race) is skipped cleanly.
        let fd_dir = root.join("fds");
        fs::create_dir_all(&fd_dir).expect("create fake fd dir");
        std::os::unix::fs::symlink(root.join("gone"), fd_dir.join("7")).expect("broken symlink");
        assert!(
            !inherited_fd_file_in(&target_str, &[fd_dir.as_path()]),
            "NotFound entry (closed fd) must not refuse ordinary file"
        );

        // 3. Entry >= 3 whose metadata fails with non-NotFound (ELOOP symlink loop) -> refuse.
        std::os::unix::fs::symlink(fd_dir.join("9"), fd_dir.join("8")).expect("loop link 8");
        std::os::unix::fs::symlink(fd_dir.join("8"), fd_dir.join("9")).expect("loop link 9");
        assert!(
            inherited_fd_file_in(&target_str, &[fd_dir.as_path()]),
            "non-NotFound metadata error on fd >= 3 must fail closed"
        );

        fs::remove_dir_all(&root).expect("cleanup temp dir");
    }

    /// Missing test M5: `inherited_fd_file` must refuse a relative path that resolves
    /// to an inherited file descriptor (without changing process working directory).
    #[test]
    fn stranger_m5_inherited_fd_file_refuses_relative_path() {
        let pid = std::process::id();
        let path = PathBuf::from(format!("/tmp/fos-stranger-m5-fd-{pid}.txt"));
        fs::write(&path, "passphrase\n").expect("write temp passphrase file");
        let opened = File::open(&path).expect("open temp passphrase file");
        let fd = opened.as_raw_fd();

        let cwd = std::env::current_dir().expect("cwd");
        let depth = cwd
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .count();
        let mut rel = PathBuf::new();
        for _ in 0..depth {
            rel.push("..");
        }
        rel.push("dev");
        rel.push("fd");
        rel.push(fd.to_string());
        let rel_str = rel.to_string_lossy().into_owned();
        assert!(!rel.is_absolute(), "expected relative path: {rel_str}");
        assert!(
            inherited_fd_file(&rel_str),
            "relative path `{rel_str}` resolving to /dev/fd/{fd} must be refused"
        );

        drop(opened);
        fs::remove_file(&path).expect("remove temp passphrase file");
    }
}
