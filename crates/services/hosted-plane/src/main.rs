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
    check_unix_socket_path,
};
use hosted_plane::workflow::{WorkflowError, workspace_init};
use hosted_plane::{run_hst02_integrated, run_hst02_negative_control, schema_name};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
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
                Err(err @ PlaneError::SocketPathTooLong { .. }) => failed("mcp-stdio", err),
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
            if let Err(err) = check_unix_socket_path(&sock_path) {
                return failed("service-worker", err);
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
            let (listener, wake) =
                match prepare_worker_listener(&sock_path, hosted_plane::bus::listener_wake) {
                    Ok(pair) => pair,
                    Err(err) => return failed("service-worker", err),
                };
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

            let identity = WorkerIdentity {
                svc_name: &svc_name,
                pid,
                region,
                generation,
                token_digest: &token_digest,
            };
            let accept_res = run_worker_accept_loop(
                || listener.accept().map(|(stream, _)| stream),
                identity,
                &wake,
            );
            remove_worker_socket(&sock_path);
            match accept_res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => worker_io("accept", &sock_path, &e),
            }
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

#[derive(Clone, Copy)]
struct WorkerIdentity<'a> {
    svc_name: &'a str,
    pid: u32,
    region: u64,
    generation: u64,
    token_digest: &'a str,
}

/// Bind, protect, configure blocking mode, and create the listener's shutdown wake
/// before the worker announces `ready`. If any step after `bind` fails, remove the
/// socket file before returning the error.
fn prepare_worker_listener<F>(
    sock_path: &Path,
    make_wake: F,
) -> Result<(UnixListener, UnixStream), PlaneError>
where
    F: FnOnce(&UnixListener) -> Result<UnixStream, PlaneError>,
{
    let io_err = |doing: &str, e: &io::Error| {
        PlaneError::Io(format!("{doing} {}: {e}", sock_path.display()))
    };
    let listener = UnixListener::bind(sock_path).map_err(|e| io_err("bind", &e))?;
    let wake = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| io_err("protect", &e))
        .and_then(|()| {
            listener
                .set_nonblocking(!cfg!(target_os = "linux"))
                .map_err(|e| io_err("nonblocking", &e))
        })
        .and_then(|()| make_wake(&listener));
    match wake {
        Ok(wake) => Ok((listener, wake)),
        Err(err) => {
            remove_worker_socket(sock_path);
            Err(err)
        }
    }
}

/// The socket of a worker ends with the worker. If its name stays, the next server removes it.
fn remove_worker_socket(sock_path: &Path) {
    drop(fs::remove_file(sock_path));
}

fn run_worker_accept_loop<F>(
    mut accept_next: F,
    identity: WorkerIdentity<'_>,
    wake: &UnixStream,
) -> Result<(), io::Error>
where
    F: FnMut() -> io::Result<UnixStream>,
{
    const WORKER_REQ_TIMEOUT: Duration = Duration::from_secs(3);
    const WORKER_SLICE: Duration = Duration::from_millis(200);
    const MAX_WORKER_CONNS: usize = 32;
    let stop = std::sync::atomic::AtomicBool::new(false);
    let active = std::sync::atomic::AtomicUsize::new(0);
    let mut accept_err: Option<io::Error> = None;
    thread::scope(|scope| {
        let mut idle = Duration::from_micros(200);
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            let mut stream = match accept_next() {
                Ok(stream) => {
                    idle = Duration::from_micros(200);
                    stream
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(idle);
                    idle = (idle * 2).min(Duration::from_millis(50));
                    continue;
                }
                Err(e) => {
                    if !stop.load(std::sync::atomic::Ordering::SeqCst) {
                        accept_err = Some(e);
                    }
                    break;
                }
            };
            if stop.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            if stream.set_nonblocking(false).is_err() {
                continue;
            }
            if active
                .try_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |n| (n < MAX_WORKER_CONNS).then_some(n + 1),
                )
                .is_err()
            {
                let busy = JsonValue::obj(vec![
                    ("ok", JsonValue::Bool(false)),
                    ("error", JsonValue::str_val("WORKER_BUSY")),
                ]);
                let mut wire = busy.to_canonical_string();
                wire.push('\n');
                drop(stream.set_write_timeout(Some(Duration::from_millis(100))));
                drop(hosted_plane::confinement::write_bounded_all(
                    &mut stream,
                    wire.as_bytes(),
                    Duration::from_millis(100),
                    Some(&stop),
                ));
                continue;
            }
            let (stop_r, active_r) = (&stop, &active);
            let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                struct Slot<'a>(&'a std::sync::atomic::AtomicUsize);
                impl Drop for Slot<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                let _slot = Slot(active_r);
                let limits = stream
                    .set_read_timeout(Some(WORKER_SLICE))
                    .and_then(|()| stream.set_write_timeout(Some(WORKER_SLICE)));
                if limits.is_err() {
                    return;
                }
                let Ok(raw) = hosted_plane::confinement::read_bounded_line(
                    &mut stream,
                    WORKER_REQ_TIMEOUT,
                    Some(stop_r),
                ) else {
                    return;
                };
                let Ok(line) = std::str::from_utf8(&raw) else {
                    return;
                };
                let op = parse_json(line.trim())
                    .ok()
                    .and_then(|v| v.get("op").and_then(JsonValue::as_str).map(String::from))
                    .unwrap_or_default();
                let (reply, should_stop) = match op.as_str() {
                    "ping" => (
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(true)),
                            ("service", JsonValue::str_val(identity.svc_name)),
                            ("pid", JsonValue::Int(i64::from(identity.pid))),
                            ("region", JsonValue::from(identity.region)),
                            ("gen", JsonValue::from(identity.generation)),
                            ("token_digest", JsonValue::str_val(identity.token_digest)),
                        ]),
                        false,
                    ),
                    "shutdown" => (
                        JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(true)),
                            ("stopping", JsonValue::Bool(true)),
                            ("pid", JsonValue::Int(i64::from(identity.pid))),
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
                drop(hosted_plane::confinement::write_bounded_all(
                    &mut stream,
                    wire.as_bytes(),
                    WORKER_REQ_TIMEOUT,
                    (!should_stop).then_some(stop_r),
                ));
                if should_stop {
                    stop_r.store(true, std::sync::atomic::Ordering::SeqCst);
                    hosted_plane::bus::wake_listener(wake);
                }
            });
            if spawned.is_err() {
                active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    match accept_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Metadata with the real backing device/inode. On macOS, `stat("/dev/fd/N")`
/// reports `devfs`'s `st_dev` instead of the underlying filesystem's `st_dev`;
/// opening a regular file duplicates the descriptor so `fstat` (`File::metadata`)
/// reports the real device number. The temporary descriptor is dropped before
/// returning.
fn real_metadata(path: &Path) -> io::Result<fs::Metadata> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Ok(meta);
    }
    Ok(fs::File::open(path)
        .and_then(|file| file.metadata())
        .unwrap_or(meta))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathCheck {
    /// Ordinary path outside `/dev/fd` and `/proc`.
    Normal,
    /// This process's own standard input (`/dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`,
    /// `/proc/thread-self/fd/0`, or `/proc/<own_pid>/fd/0`): skips path refusal only,
    /// while still checking inherited descriptors `fd >= 3`.
    OwnStdin,
    /// Another descriptor of this process (`/dev/fd/<N>` or `/proc/<own_pid>/fd/<N>`):
    /// allowed only for a FIFO pipe, refused otherwise.
    OwnFd,
    /// Any other `/proc` or `/dev/fd` path (including `/proc/<other_pid>/fd/0`),
    /// symlink bound overflow, or non-`NotFound` error during component resolution.
    ForeignProcOrError,
}

fn is_under_fd_or_proc_abs(abs: &Path) -> bool {
    abs.starts_with("/dev/fd") || abs.starts_with("/proc")
}

fn is_expandable_proc_or_fd_link(abs: &Path) -> bool {
    abs == Path::new("/dev/fd")
        || abs == Path::new("/proc/self")
        || abs == Path::new("/proc/thread-self")
}

fn classify_fd_or_proc(abs: &Path) -> PathCheck {
    if abs == Path::new("/dev/stdin") {
        return PathCheck::OwnStdin;
    }
    let own_pid = std::process::id().to_string();
    let comps: Vec<_> = abs.components().collect();
    if !matches!(comps.first(), Some(std::path::Component::RootDir)) {
        return PathCheck::Normal;
    }
    let norm = |idx: usize| -> Option<&str> {
        match comps.get(idx)? {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        }
    };
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());

    match (norm(1), norm(2)) {
        (Some("dev"), Some("fd")) => match (comps.len(), norm(3)) {
            (4, Some("0")) => PathCheck::OwnStdin,
            (4, Some(fd)) if is_digits(fd) => PathCheck::OwnFd,
            _ => PathCheck::ForeignProcOrError,
        },
        (Some("proc"), _) => {
            let own_fd_seg = match (comps.len(), norm(2), norm(3), norm(4), norm(5), norm(6)) {
                (5, Some(pid), Some("fd"), Some(fd), None, None)
                    if (pid == "self" || pid == "thread-self" || pid == own_pid.as_str())
                        && is_digits(fd) =>
                {
                    Some(fd)
                }
                (7, Some(pid), Some("task"), Some(tid), Some("fd"), Some(fd))
                    if (pid == "self" || pid == own_pid.as_str())
                        && is_digits(tid)
                        && is_digits(fd) =>
                {
                    Some(fd)
                }
                _ => None,
            };
            match own_fd_seg {
                Some("0") => PathCheck::OwnStdin,
                Some(_) => PathCheck::OwnFd,
                None => PathCheck::ForeignProcOrError,
            }
        }
        _ => PathCheck::Normal,
    }
}

/// Resolve `path` one component at a time, expanding symlinks before applying `..`,
/// with a fixed symlink bound. Any I/O error other than `NotFound` along the way
/// fails closed (`PathCheck::ForeignProcOrError`).
fn resolve_path_for_fd_check(path: &Path) -> PathCheck {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    const MAX_SYMLINKS: usize = 40;

    enum Step {
        Root,
        Parent,
        Normal(OsString),
    }

    let push_front = |queue: &mut VecDeque<Step>, target: &Path| {
        let mut steps = Vec::new();
        for comp in target.components() {
            match comp {
                std::path::Component::RootDir => steps.push(Step::Root),
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => steps.push(Step::Parent),
                std::path::Component::Normal(seg) => steps.push(Step::Normal(seg.to_os_string())),
                std::path::Component::Prefix(p) => {
                    steps.push(Step::Normal(p.as_os_str().to_os_string()));
                }
            }
        }
        for step in steps.into_iter().rev() {
            queue.push_front(step);
        }
    };

    let mut cur = if path.is_absolute() {
        PathBuf::from("/")
    } else {
        match env::current_dir() {
            Ok(cwd) => cwd,
            Err(_) => return PathCheck::ForeignProcOrError,
        }
    };
    let mut queue = VecDeque::new();
    push_front(&mut queue, path);

    let mut symlinks = 0usize;
    let mut missing = false;

    while let Some(step) = queue.pop_front() {
        match step {
            Step::Root => {
                cur = PathBuf::from("/");
                missing = false;
            }
            Step::Parent => {
                if missing {
                    if is_under_fd_or_proc_abs(&cur) {
                        return PathCheck::ForeignProcOrError;
                    }
                    cur.push("..");
                } else {
                    cur.pop();
                }
            }
            Step::Normal(seg) => {
                cur.push(&seg);
                if missing {
                    continue;
                }
                if queue.is_empty() {
                    let kind = classify_fd_or_proc(&cur);
                    if kind != PathCheck::Normal {
                        return kind;
                    }
                }
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            if is_under_fd_or_proc_abs(&cur) && !is_expandable_proc_or_fd_link(&cur)
                            {
                                return PathCheck::ForeignProcOrError;
                            }
                            symlinks += 1;
                            if symlinks > MAX_SYMLINKS {
                                return PathCheck::ForeignProcOrError;
                            }
                            let Ok(target) = fs::read_link(&cur) else {
                                return PathCheck::ForeignProcOrError;
                            };
                            if target.is_absolute() {
                                cur = PathBuf::from("/");
                            } else {
                                cur.pop();
                            }
                            push_front(&mut queue, &target);
                        } else if !queue.is_empty() && !meta.is_dir() {
                            return PathCheck::ForeignProcOrError;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        missing = true;
                    }
                    Err(_) => return PathCheck::ForeignProcOrError,
                }
            }
        }
    }

    classify_fd_or_proc(&cur)
}

fn inherited_fd_file(file: &str) -> bool {
    inherited_fd_file_in(file, &[Path::new("/dev/fd"), Path::new("/proc/self/fd")])
}

fn inherited_fd_file_in(file: &str, fd_dirs: &[&Path]) -> bool {
    use std::os::unix::fs::MetadataExt;
    if file.is_empty() {
        return false;
    }
    let path_check = resolve_path_for_fd_check(Path::new(file));
    if path_check == PathCheck::ForeignProcOrError {
        return true;
    }
    let target = match real_metadata(Path::new(file)) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return path_check == PathCheck::OwnFd;
        }
        Err(_) => return true,
    };
    if target.file_type().is_fifo() {
        return false;
    }
    if path_check == PathCheck::OwnFd {
        return true;
    }
    if !target.is_file() {
        return false;
    }
    let target_id = (target.dev(), target.ino());
    let Some(entries) = fd_dirs.iter().find_map(|dir| fs::read_dir(dir).ok()) else {
        // Ordinary files outside `/dev/fd` and `/proc` remain usable when no fd
        // directory can be listed (e.g. minimal Linux containers without `/proc`).
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if fd < 3 {
            continue;
        }
        if let Ok(meta) = real_metadata(&entry.path())
            && meta.is_file()
            && (meta.dev(), meta.ino()) == target_id
        {
            return true;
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
        let opened = File::open(&target).expect("open target");
        let fd = opened.as_raw_fd();
        let fd_path = if fs::metadata(format!("/dev/fd/{fd}")).is_ok() {
            Some(format!("/dev/fd/{fd}"))
        } else if fs::metadata(format!("/proc/self/fd/{fd}")).is_ok() {
            Some(format!("/proc/self/fd/{fd}"))
        } else {
            None
        };

        // 1. Neither fd directory can be listed: ordinary file stays allowed (4D),
        //    while a path under `/dev/fd` or `/proc` (direct or via symlink) is still refused.
        let missing1 = root.join("no-dev-fd");
        let missing2 = root.join("no-proc-fd");
        assert!(
            !inherited_fd_file_in(&target_str, &[missing1.as_path(), missing2.as_path()]),
            "ordinary file outside /dev/fd and /proc must stay allowed when fd dirs are missing"
        );
        if let Some(p) = &fd_path {
            assert!(
                inherited_fd_file_in(p, &[missing1.as_path(), missing2.as_path()]),
                "path `{p}` under /dev/fd or /proc must still be refused when fd dirs are missing"
            );
            let link = root.join("link-to-fd");
            std::os::unix::fs::symlink(p, &link).expect("symlink to fd");
            assert!(
                inherited_fd_file_in(
                    &link.to_string_lossy(),
                    &[missing1.as_path(), missing2.as_path()],
                ),
                "symlink to `{p}` must still be refused when fd dirs are missing"
            );
        }

        // 2. Entry >= 3 with NotFound (closed fd race) is skipped cleanly.
        let fd_dir = root.join("fds");
        fs::create_dir_all(&fd_dir).expect("create fake fd dir");
        std::os::unix::fs::symlink(root.join("gone"), fd_dir.join("7")).expect("broken symlink");
        assert!(
            !inherited_fd_file_in(&target_str, &[fd_dir.as_path()]),
            "NotFound entry (closed fd) must not refuse ordinary file"
        );

        // 3. Entry >= 3 whose metadata fails with non-NotFound (ELOOP symlink loop):
        //    ordinary file without a matching open fd stays allowed (4D), `/dev/fd` path
        //    stays refused, and an actual matching fd alongside the ELOOP entry is refused.
        std::os::unix::fs::symlink(fd_dir.join("9"), fd_dir.join("8")).expect("loop link 8");
        std::os::unix::fs::symlink(fd_dir.join("8"), fd_dir.join("9")).expect("loop link 9");
        assert!(
            !inherited_fd_file_in(&target_str, &[fd_dir.as_path()]),
            "unreadable fd entry must not refuse an ordinary file without a matching descriptor"
        );
        if let Some(p) = &fd_path {
            assert!(
                inherited_fd_file_in(p, &[fd_dir.as_path()]),
                "path `{p}` under /dev/fd or /proc must remain refused on ELOOP entry"
            );
        }
        std::os::unix::fs::symlink(&target, fd_dir.join("6")).expect("matching fd 6");
        assert!(
            inherited_fd_file_in(&target_str, &[fd_dir.as_path()]),
            "real matching descriptor fd 6 must still be refused alongside ELOOP entries"
        );

        drop(opened);
        fs::remove_dir_all(&root).expect("cleanup temp dir");
    }

    /// Mail #59587 (4A–4D): verifies macOS `fstat` real device resolution (4B),
    /// fd-0 no longer masking fd >= 3 (4C), and ordinary files remaining usable
    /// alongside unreadable/missing fd dirs while `/dev/fd` and `/proc` paths fail closed (4D).
    #[test]
    fn fos_59587_4a_4b_4c_4d_inherited_fd_file_repairs() {
        use std::os::unix::fs::MetadataExt;

        let pid = std::process::id();
        let root = PathBuf::from(format!("/tmp/fos-59587-4abcd-{pid}"));
        drop(fs::remove_dir_all(&root));
        fs::create_dir_all(&root).expect("create temp dir");
        let target = root.join("pass.txt");
        let hardlink = root.join("pass-hardlink.txt");
        fs::write(&target, "passphrase\n").expect("write target");
        fs::hard_link(&target, &hardlink).expect("create hardlink");
        let target_str = target.to_string_lossy().into_owned();

        // 4C: when BOTH fd 0 and fd 3 reference `target`, fd 0 must NOT bypass the fd >= 3 check;
        //     when ONLY fd 0 references `target`, `target` stays allowed.
        let fd_dir = root.join("fds-4c");
        fs::create_dir_all(&fd_dir).expect("create fd_dir");
        std::os::unix::fs::symlink(&target, fd_dir.join("0")).expect("stdin link");
        assert!(
            !inherited_fd_file_in(&target_str, &[fd_dir.as_path()]),
            "only fd 0 matching must not refuse ordinary file"
        );
        std::os::unix::fs::symlink(&target, fd_dir.join("3")).expect("fd 3 link");
        assert!(
            inherited_fd_file_in(&target_str, &[fd_dir.as_path()]),
            "4C: fd 0 pointing to target must not mask inherited fd 3 pointing to target"
        );
        assert!(
            !inherited_fd_file_in("/dev/fd/0", &[fd_dir.as_path()]),
            "/dev/fd/0 remains allowed as stdin"
        );
        assert!(
            !inherited_fd_file_in("/dev/stdin", &[fd_dir.as_path()]),
            "/dev/stdin remains allowed as stdin"
        );

        // 4B: `real_metadata("/dev/fd/<fd>")` returns the real backing `(dev, ino)` matching
        //     the on-disk file (including on macOS where `stat("/dev/fd/N")` reports devfs),
        //     so hardlinks to an open descriptor are refused on both macOS and Linux.
        let opened = File::open(&target).expect("open target");
        let fd = opened.as_raw_fd();
        let disk_meta = fs::metadata(&target).expect("stat target");
        for probe in [format!("/dev/fd/{fd}"), format!("/proc/self/fd/{fd}")] {
            if fs::metadata(&probe).is_ok() {
                let fd_meta = real_metadata(Path::new(&probe)).expect("real_metadata");
                assert_eq!(
                    (fd_meta.dev(), fd_meta.ino()),
                    (disk_meta.dev(), disk_meta.ino()),
                    "4B: real_metadata({probe}) must return backing filesystem (dev, ino)"
                );
                assert!(
                    inherited_fd_file(&hardlink.to_string_lossy()),
                    "4B: hardlink to open fd {fd} must be refused"
                );
            }
        }

        // 4D: ordinary file stays allowed when fd dirs cannot be listed, while a relative
        //     path to `/dev/fd/<fd>` is still refused.
        let missing = root.join("no-such-fd-dir");
        assert!(!inherited_fd_file_in(&target_str, &[missing.as_path()]));
        if fs::metadata(format!("/dev/fd/{fd}")).is_ok() {
            let cwd = env::current_dir().expect("cwd");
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
            assert!(
                inherited_fd_file_in(&rel.to_string_lossy(), &[missing.as_path()]),
                "4D: relative path under /dev/fd must still be refused when fd dirs are missing"
            );
        }

        drop(opened);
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

    fn hosted_plane_bin() -> PathBuf {
        if let Some(p) = env::var_os("FOS_TEST_BIN")
            .or_else(|| env::var_os("FOS_HOSTED_PLANE_BIN"))
            .map(PathBuf::from)
            .filter(|p| p.is_file())
        {
            return p;
        }
        let exe = env::current_exe().expect("current_exe");
        for anc in exe.ancestors() {
            let candidate = anc.join("hosted-plane");
            if candidate.is_file() {
                return candidate;
            }
        }
        panic!(
            "expected compiled hosted-plane binary in ancestors of {}",
            exe.display()
        );
    }

    struct CleanupDir(PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    /// A passphrase file on standard input (`fos-7tr81`):
    /// - `/dev/stdin`, `/dev/fd/0`, and `/proc/self/fd/0` skip only the path check;
    ///   when the same regular file is open on both fd 0 and fd 3, the real
    ///   `hosted-plane workspace-serve` process refuses it (exit 2), while fd 0
    ///   alone stays allowed (exit 0).
    /// - Numeric `/proc/<pid>/fd/0` counts as standard input only for our own pid.
    #[test]
    fn passphrase_on_stdin_is_refused_if_descriptor_3_has_the_same_file() {
        let pid = std::process::id();
        let root = CleanupDir(PathBuf::from(format!("/tmp/fos-f12-s1-{pid}")));
        drop(fs::remove_dir_all(&root.0));
        let profile = root.0.join("p");
        let workspace = root.0.join("w");
        fs::create_dir_all(&workspace).expect("create workspace dir");
        workspace_init(&profile, &workspace, 1000, 100, 50).expect("workspace_init");

        let pass_file = root.0.join("pass.txt");
        fs::write(&pass_file, "a passphrase\n").expect("write passphrase file");

        // Unit check (both macOS and Linux): `/proc/<other_pid>/fd/0` is refused even when
        // fd dirs cannot be listed, while `/proc/<own_pid>/fd/0` is classified as OwnStdin.
        let missing = root.0.join("no-fd-dir");
        let other_pid = if pid == 1 { 2 } else { 1 };
        let other_pid2 = pid.saturating_add(1);
        assert!(
            inherited_fd_file_in(&format!("/proc/{other_pid}/fd/0"), &[missing.as_path()]),
            "/proc/{other_pid}/fd/0 must not be treated as our own stdin"
        );
        assert!(
            inherited_fd_file_in(&format!("/proc/{other_pid2}/fd/0"), &[missing.as_path()]),
            "/proc/{other_pid2}/fd/0 must not be treated as our own stdin"
        );
        assert_eq!(
            classify_fd_or_proc(&PathBuf::from(format!("/proc/{pid}/fd/0"))),
            PathCheck::OwnStdin
        );

        let bin = hosted_plane_bin();
        let mut stdin_paths = vec!["/dev/stdin", "/dev/fd/0"];
        if Path::new("/proc/self/fd/0").exists() {
            stdin_paths.push("/proc/self/fd/0");
        }

        for stdin_arg in stdin_paths {
            // Same file on fd 0 AND fd 3: MUST be refused with exit 2 before starting.
            let refused = Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"exec "$1" workspace-serve --profile "$2" --workspace "$3" --vault-passphrase-file "$4" --max-requests 0 --timeout-secs 5 <"$5" 3<"$5""#,
                    "_",
                ])
                .arg(&bin)
                .arg(&profile)
                .arg(&workspace)
                .arg(stdin_arg)
                .arg(&pass_file)
                .env_remove("FOS_VAULT_PASSPHRASE")
                .output()
                .expect("run workspace-serve with fd 0 and fd 3");
            let refused_err = String::from_utf8_lossy(&refused.stderr);
            let refused_out = String::from_utf8_lossy(&refused.stdout);
            assert_eq!(
                refused.status.code(),
                Some(2),
                "{stdin_arg} with fd 0 + fd 3 must exit 2: stdout={refused_out:?} stderr={refused_err:?}"
            );
            assert!(
                refused_err.contains("every process that the server starts could read"),
                "{stdin_arg} refusal must explain inherited fd: stderr={refused_err:?}"
            );
            assert!(
                refused_out.trim().is_empty(),
                "{stdin_arg} refused server must not emit ready event: stdout={refused_out:?}"
            );

            // Same file on fd 0 ALONE: MUST stay allowed and exit 0 cleanly.
            let allowed = Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"exec "$1" workspace-serve --profile "$2" --workspace "$3" --vault-passphrase-file "$4" --max-requests 0 --timeout-secs 5 <"$5""#,
                    "_",
                ])
                .arg(&bin)
                .arg(&profile)
                .arg(&workspace)
                .arg(stdin_arg)
                .arg(&pass_file)
                .env_remove("FOS_VAULT_PASSPHRASE")
                .output()
                .expect("run workspace-serve with fd 0 alone");
            let allowed_err = String::from_utf8_lossy(&allowed.stderr);
            let allowed_out = String::from_utf8_lossy(&allowed.stdout);
            assert!(
                allowed.status.success(),
                "{stdin_arg} with fd 0 alone must stay allowed: status={:?} stdout={allowed_out:?} stderr={allowed_err:?}",
                allowed.status.code()
            );
            assert!(
                allowed_out.contains("workspace.serve.ready"),
                "{stdin_arg} with fd 0 alone must start cleanly: stdout={allowed_out:?}"
            );
        }

        // On Linux, verify numeric `/proc/<pid>/fd/0` end-to-end on the real binary:
        // own pid (`$$`) obeys the same fd 0 vs fd 0 + fd 3 rule, while another pid
        // (this test process's pid) is always refused.
        if Path::new("/proc/self/fd/0").exists() {
            let own_both = Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"exec "$1" workspace-serve --profile "$2" --workspace "$3" --vault-passphrase-file "/proc/$$/fd/0" --max-requests 0 --timeout-secs 5 <"$4" 3<"$4""#,
                    "_",
                ])
                .arg(&bin)
                .arg(&profile)
                .arg(&workspace)
                .arg(&pass_file)
                .env_remove("FOS_VAULT_PASSPHRASE")
                .output()
                .expect("run workspace-serve with /proc/$$/fd/0 on fd 0 and fd 3");
            assert_eq!(
                own_both.status.code(),
                Some(2),
                "/proc/$$/fd/0 with fd 0 + fd 3 must be refused: stderr={:?}",
                String::from_utf8_lossy(&own_both.stderr)
            );

            let own_only = Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"exec "$1" workspace-serve --profile "$2" --workspace "$3" --vault-passphrase-file "/proc/$$/fd/0" --max-requests 0 --timeout-secs 5 <"$4""#,
                    "_",
                ])
                .arg(&bin)
                .arg(&profile)
                .arg(&workspace)
                .arg(&pass_file)
                .env_remove("FOS_VAULT_PASSPHRASE")
                .output()
                .expect("run workspace-serve with /proc/$$/fd/0 on fd 0 alone");
            assert!(
                own_only.status.success(),
                "/proc/$$/fd/0 with fd 0 alone must stay allowed: status={:?} stderr={:?}",
                own_only.status.code(),
                String::from_utf8_lossy(&own_only.stderr)
            );

            let foreign_arg = format!("/proc/{pid}/fd/0");
            let foreign = Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"exec "$1" workspace-serve --profile "$2" --workspace "$3" --vault-passphrase-file "$4" --max-requests 0 --timeout-secs 5 <"$5""#,
                    "_",
                ])
                .arg(&bin)
                .arg(&profile)
                .arg(&workspace)
                .arg(&foreign_arg)
                .arg(&pass_file)
                .env_remove("FOS_VAULT_PASSPHRASE")
                .output()
                .expect("run workspace-serve with another pid's /proc/<pid>/fd/0");
            let foreign_err = String::from_utf8_lossy(&foreign.stderr);
            assert_eq!(
                foreign.status.code(),
                Some(2),
                "{foreign_arg} belongs to another pid and must be refused: stderr={foreign_err:?}"
            );
            assert!(
                foreign_err.contains("every process that the server starts could read"),
                "{foreign_arg} must fail the inherited-fd check: stderr={foreign_err:?}"
            );
        }
    }

    /// The way to a passphrase file (`fos-7tr81`):
    /// component-by-component symlink resolution (links before `..`), symlink bound,
    /// and refusing any non-`NotFound` error along the way (while `NotFound` stays unrefused).
    #[test]
    fn passphrase_path_follows_links_before_dotdot_and_refuses_other_errors() {
        let pid = std::process::id();
        let root = CleanupDir(PathBuf::from(format!("/tmp/fos-f12-s2-{pid}")));
        drop(fs::remove_dir_all(&root.0));
        fs::create_dir_all(&root.0).expect("create root");
        let missing = root.0.join("no-fd-dir");

        let pass = root.0.join("pass.txt");
        let closed = root.0.join("closed.txt");
        fs::write(&pass, "passphrase\n").expect("write pass");
        fs::write(&closed, "passphrase\n").expect("write closed");
        let opened = File::open(&pass).expect("open pass");
        let fd = opened.as_raw_fd();

        if fs::metadata(format!("/dev/fd/{fd}")).is_ok() {
            // (a) Parent-directory symlink -> /dev/fd must be refused even when fd dirs are missing.
            let dir_link = root.0.join("dir-to-dev-fd");
            std::os::unix::fs::symlink("/dev/fd", &dir_link).expect("symlink to /dev/fd");
            let through_dir = dir_link.join(fd.to_string());
            assert!(
                File::open(&through_dir).is_ok(),
                "parent symlink path opens"
            );
            assert!(
                inherited_fd_file_in(&through_dir.to_string_lossy(), &[missing.as_path()]),
                "parent symlink -> /dev/fd must be refused even when fd dirs cannot be listed"
            );

            // (b) Links resolved before `..`: `sub/to_dev -> /dev`, then `sub/to_dev/../dev/fd/<fd>`.
            // Lexical `..` would yield `sub/dev/fd/<fd>` (outside /dev/fd), whereas kernel lookup
            // expands `to_dev` to `/dev` before `..`, reaching `/dev/fd/<fd>`.
            let sub = root.0.join("sub");
            fs::create_dir_all(&sub).expect("create sub");
            let to_dev = sub.join("to_dev");
            std::os::unix::fs::symlink("/dev", &to_dev).expect("symlink to /dev");
            let link_before_dotdot = format!("{}/../dev/fd/{fd}", to_dev.display());
            assert!(
                File::open(&link_before_dotdot).is_ok(),
                "link-before-dotdot path must really open in the kernel"
            );
            assert!(
                inherited_fd_file_in(&link_before_dotdot, &[missing.as_path()]),
                "link expanded before `..` reaching /dev/fd/{fd} must be refused even without fd dirs"
            );
        }

        // (c) Linux `/dev/fd/../../self/fd/<fd>` with missing fd dirs.
        let dotdot = format!("/dev/fd/../../self/fd/{fd}");
        if File::open(&dotdot).is_ok() {
            assert!(
                inherited_fd_file_in(&dotdot, &[missing.as_path()]),
                "Linux /dev/fd/../../self/fd/{fd} must be refused even when fd dirs are missing"
            );
        }

        // (d) Symlink loop and symlink chain exceeding the bound must be refused.
        let loop_a = root.0.join("loop_a");
        let loop_b = root.0.join("loop_b");
        std::os::unix::fs::symlink(&loop_b, &loop_a).expect("loop_a");
        std::os::unix::fs::symlink(&loop_a, &loop_b).expect("loop_b");
        assert!(
            inherited_fd_file_in(&loop_a.to_string_lossy(), &[missing.as_path()]),
            "symlink loop must be refused"
        );

        let chain_dir = root.0.join("chain");
        fs::create_dir_all(&chain_dir).expect("chain dir");
        let mut prev = closed.clone();
        for i in 0..42 {
            let next = chain_dir.join(format!("l{i}"));
            std::os::unix::fs::symlink(&prev, &next).expect("chain link");
            prev = next;
        }
        assert!(
            inherited_fd_file_in(&prev.to_string_lossy(), &[missing.as_path()]),
            "symlink chain exceeding bound must be refused"
        );
        // Control: short valid symlink chain to an ordinary closed file stays allowed.
        let short_ok = chain_dir.join("l2");
        assert!(
            !inherited_fd_file_in(&short_ok.to_string_lossy(), &[missing.as_path()]),
            "short valid symlink chain to a closed file must stay allowed"
        );
        // Control: an ordinary closed file behind a linked folder (as `/var/run`) stays allowed.
        let plain_link = root.0.join("plain-link");
        std::os::unix::fs::symlink(&chain_dir, &plain_link).expect("symlink to a plain folder");
        fs::write(chain_dir.join("closed.txt"), "passphrase\n").expect("write behind the link");
        for ordinary in ["closed.txt", "../chain/closed.txt"] {
            let behind = plain_link.join(ordinary);
            assert!(File::open(&behind).is_ok(), "{behind:?} opens");
            assert!(
                !inherited_fd_file_in(&behind.to_string_lossy(), &[missing.as_path()]),
                "{behind:?} is an ordinary file and must stay allowed"
            );
        }

        // (e) Non-NotFound error on the way (ENOTDIR via regular file parent) refuses the file,
        //     including `..` after a non-directory, while plain NotFound stays unrefused.
        let not_a_dir = root.0.join("not_a_dir");
        fs::write(&not_a_dir, "plain file\n").expect("write not_a_dir");
        assert!(
            inherited_fd_file_in(
                &format!("{}/pass.txt", not_a_dir.display()),
                &[missing.as_path()],
            ),
            "ENOTDIR along the path must refuse the file"
        );
        assert!(
            inherited_fd_file_in(&format!("{}/..", not_a_dir.display()), &[missing.as_path()]),
            "`..` after a non-directory must refuse the file"
        );
        assert!(
            !inherited_fd_file_in(
                &root.0.join("does-not-exist/pass.txt").to_string_lossy(),
                &[missing.as_path()],
            ),
            "ordinary NotFound path must remain unrefused by inherited_fd_file"
        );

        drop(opened);
    }

    /// A service worker that cannot be woken or cannot accept (`fos-du69l.1`):
    /// - wake failure cleans up the bound socket and fails with a non-zero exit code
    ///   before printing `ready`,
    /// - `ErrorKind::Interrupted` from `accept` retries and keeps serving,
    /// - any other `accept` error while not stopping ends with a failure (not 0),
    /// - real `service-worker` process starts, answers `ping`, and shuts down cleanly.
    #[test]
    fn service_worker_needs_its_wake_and_reports_a_failed_accept() {
        use std::io::{BufRead, BufReader, Write};

        let pid = std::process::id();
        let root = CleanupDir(PathBuf::from(format!("/tmp/fos-f12-s3-{pid}")));
        drop(fs::remove_dir_all(&root.0));
        fs::create_dir_all(&root.0).expect("create root");

        // 3a. Wake creation failure removes the bound socket and yields a non-zero exit code.
        let wake_fail_sock = root.0.join("wf.sock");
        let wake_err = prepare_worker_listener(&wake_fail_sock, |_| {
            Err(PlaneError::Io("simulated wake failure (EMFILE)".into()))
        })
        .expect_err("wake failure must refuse startup before ready");
        assert!(
            !wake_fail_sock.exists(),
            "socket must be removed when listener_wake fails"
        );
        assert_ne!(
            reply::class_of(WorkflowError::from_plane(wake_err).code).exit_code(),
            0,
            "wake failure must map to a non-zero exit code"
        );

        // 3b. `ErrorKind::Interrupted` from `accept` continues serving `ping` and `shutdown`.
        let eintr_sock = root.0.join("ei.sock");
        let (listener, wake) =
            prepare_worker_listener(&eintr_sock, hosted_plane::bus::listener_wake)
                .expect("prepare eintr listener");
        let identity = WorkerIdentity {
            svc_name: "worker-eintr",
            pid,
            region: 1,
            generation: 1,
            token_digest: "blake3:test",
        };
        let client_sock = eintr_sock.clone();
        let client = thread::spawn(move || {
            let rpc = |msg: &str| -> JsonValue {
                let mut stream = UnixStream::connect(&client_sock).expect("connect eintr sock");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("read timeout");
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .expect("write timeout");
                stream.write_all(msg.as_bytes()).expect("write request");
                stream.flush().expect("flush request");
                let mut line = String::new();
                BufReader::new(&stream)
                    .read_line(&mut line)
                    .expect("read reply");
                parse_json(line.trim()).expect("parse reply")
            };
            let ping = rpc("{\"op\":\"ping\"}\n");
            assert_eq!(ping.get("ok").and_then(JsonValue::as_bool), Some(true));
            let shut = rpc("{\"op\":\"shutdown\"}\n");
            assert_eq!(shut.get("ok").and_then(JsonValue::as_bool), Some(true));
            assert_eq!(
                shut.get("stopping").and_then(JsonValue::as_bool),
                Some(true)
            );
        });

        let mut eintr_left = 2usize;
        let eintr_res = run_worker_accept_loop(
            || {
                if eintr_left > 0 {
                    eintr_left -= 1;
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                listener.accept().map(|(stream, _)| stream)
            },
            identity,
            &wake,
        );
        client.join().expect("client thread");
        drop(fs::remove_file(&eintr_sock));
        assert!(
            eintr_res.is_ok(),
            "Interrupted from accept must continue and exit cleanly on shutdown: {eintr_res:?}"
        );
        assert_eq!(eintr_left, 0, "both Interrupted errors must have been hit");

        // 3c. Any other accept error while not stopping ends with Err (non-zero exit code).
        let err_sock = root.0.join("er.sock");
        let (_err_listener, err_wake) =
            prepare_worker_listener(&err_sock, hosted_plane::bus::listener_wake)
                .expect("prepare err listener");
        let accept_err = run_worker_accept_loop(
            || {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "simulated accept failure",
                ))
            },
            identity,
            &err_wake,
        )
        .expect_err("non-Interrupted accept error while running must fail, not exit 0");
        drop(fs::remove_file(&err_sock));
        assert_eq!(accept_err.kind(), io::ErrorKind::InvalidInput);
        assert_ne!(
            reply::class_of(WorkflowError::from_plane(PlaneError::Io(accept_err.to_string())).code)
                .exit_code(),
            0
        );

        // 3d. Real `hosted-plane service-worker` binary prints ready, serves ping, and
        //     exits 0 while removing its socket on shutdown.
        let live_sock = root.0.join("lv.sock");
        let bin = hosted_plane_bin();
        let mut child = Command::new(&bin)
            .args(["service-worker", "--name", "worker-live", "--sock"])
            .arg(&live_sock)
            .args(["--region", "7", "--gen", "1"])
            .env("FOS_SERVICE_TOKEN", "worker-token")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn service-worker");
        let keep_stdin = child.stdin.take().expect("worker stdin");
        let stdout = child.stdout.take().expect("worker stdout");
        let mut ready_line = String::new();
        BufReader::new(stdout)
            .read_line(&mut ready_line)
            .expect("read worker ready");
        let ready = parse_json(ready_line.trim()).expect("parse ready");
        assert_eq!(ready.get("ready").and_then(JsonValue::as_bool), Some(true));
        assert!(live_sock.exists(), "worker socket must exist after ready");

        let rpc_live = |msg: &str| -> JsonValue {
            let mut stream = UnixStream::connect(&live_sock).expect("connect live worker");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .expect("write timeout");
            stream.write_all(msg.as_bytes()).expect("write live req");
            stream.flush().expect("flush live req");
            let mut line = String::new();
            BufReader::new(&stream)
                .read_line(&mut line)
                .expect("read live reply");
            parse_json(line.trim()).expect("parse live reply")
        };
        let ping = rpc_live("{\"op\":\"ping\"}\n");
        assert_eq!(ping.get("ok").and_then(JsonValue::as_bool), Some(true));
        let shut = rpc_live("{\"op\":\"shutdown\"}\n");
        assert_eq!(shut.get("ok").and_then(JsonValue::as_bool), Some(true));

        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(st) = child.try_wait().expect("try_wait worker") {
                break st;
            }
            assert!(
                Instant::now() < deadline,
                "service-worker did not exit within 5s after shutdown"
            );
            thread::sleep(Duration::from_millis(10));
        };
        assert!(
            status.success(),
            "service-worker must exit 0 on clean shutdown, got {status:?}"
        );
        assert!(
            !live_sock.exists(),
            "service-worker must remove its socket on shutdown"
        );
        drop(keep_stdin);
    }
}
