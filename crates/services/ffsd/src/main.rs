//! `ffsd` CLI entrypoint (`STO.05`, `STO.10` G1; `STO.14`, `STO.08` G2).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use ffsd::change_notify::run_sto07_integrated;
use ffsd::ext4_fs::{DEFAULT_VOLUME_BLOCKS, EntryKind, Ext4Volume};
use ffsd::formats::run_sto15_integrated;
use ffsd::recovery_binding::PersistenceProfile;
use ffsd::server::{
    ServeOptions, SocketRequest, check_unix_socket_path, decode_hex, encode_hex,
    extract_json_string_field, send_client_request, serve_unix_socket_with_options,
};
use ffsd::workspace::run_agt07_integrated;
use ffsd::{
    run_sto05_integrated, run_sto08_integrated, run_sto10_integrated, run_sto14_integrated,
};
use std::env;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

fn run_json_cmd(label: &str, res: Result<String, ffsd::device::FfsdError>) -> ExitCode {
    match res {
        Ok(json) => {
            println!("{json}");
            if json.contains("\"all_passed\":true") {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("{label} failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn parse_image_flag(rest: &[String]) -> Result<(PathBuf, Vec<String>), String> {
    let mut img: Option<PathBuf> = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "--image" {
            if img.is_some() {
                return Err("duplicate --image flag".to_owned());
            }
            i += 1;
            let Some(p) = rest.get(i) else {
                return Err("missing --image value".to_owned());
            };
            img = Some(PathBuf::from(p));
        } else {
            positional.push(rest[i].clone());
        }
        i += 1;
    }
    img.ok_or_else(|| "missing --image <path>".to_owned())
        .map(|p| (p, positional))
}

fn main() -> ExitCode {
    let mut args: Vec<String> = Vec::new();
    for raw in env::args_os().skip(1) {
        let Some(s) = raw.to_str() else {
            eprintln!("invalid non-UTF-8 command-line argument");
            return ExitCode::from(2);
        };
        args.push(s.to_owned());
    }
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: ffsd <sto05 --image <path>|sto07|sto10|sto14|sto08|sto15|agt07|serve|client|ext4-format|ext4-mkdir|ext4-write|ext4-cat|ext4-ls|ext4-stat|ext4-rm|ext4-rmdir|ext4-mv|ext4-check>"
        );
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "sto05" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}");
                    return ExitCode::from(2);
                }
            };
            if !pos.is_empty() {
                eprintln!("unexpected sto05 arg `{}`", pos[0]);
                return ExitCode::from(2);
            }
            run_json_cmd("sto05", run_sto05_integrated(&path))
        }
        "sto07" | "sto10" | "sto14" | "sto08" | "sto15" | "agt07" => {
            if !rest.is_empty() {
                eprintln!("unexpected {cmd} arg `{}`", rest[0]);
                return ExitCode::from(2);
            }
            match cmd.as_str() {
                "sto07" => run_json_cmd("sto07", run_sto07_integrated()),
                "sto10" => run_json_cmd("sto10", run_sto10_integrated()),
                "sto14" => run_json_cmd("sto14", run_sto14_integrated()),
                "sto08" => run_json_cmd("sto08", run_sto08_integrated()),
                "sto15" => run_json_cmd("sto15", run_sto15_integrated()),
                "agt07" => run_json_cmd("agt07", run_agt07_integrated()),
                _ => unreachable!(),
            }
        }
        "serve" => {
            let mut image: Option<PathBuf> = None;
            let mut sock: Option<PathBuf> = None;
            let mut opts = ServeOptions::default_for_mount(1);
            let mut seen_mount_gen = false;
            let mut seen_profile = false;
            let mut seen_source_rev = false;
            let mut seen_max_clients = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--image" => {
                        if image.is_some() {
                            eprintln!("duplicate --image flag");
                            return ExitCode::from(2);
                        }
                        i += 1;
                        let Some(p) = rest.get(i) else {
                            eprintln!("missing --image value");
                            return ExitCode::from(2);
                        };
                        image = Some(PathBuf::from(p));
                    }
                    "--sock" => {
                        if sock.is_some() {
                            eprintln!("duplicate --sock flag");
                            return ExitCode::from(2);
                        }
                        i += 1;
                        let Some(p) = rest.get(i) else {
                            eprintln!("missing --sock value");
                            return ExitCode::from(2);
                        };
                        sock = Some(PathBuf::from(p));
                    }
                    "--mount-gen" => {
                        if seen_mount_gen {
                            eprintln!("duplicate --mount-gen flag");
                            return ExitCode::from(2);
                        }
                        seen_mount_gen = true;
                        i += 1;
                        let Some(g) = rest.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                            eprintln!("invalid --mount-gen value");
                            return ExitCode::from(2);
                        };
                        opts.mount_gen = g;
                    }
                    "--trace" => {
                        if opts.trace_path.is_some() {
                            eprintln!("duplicate --trace flag");
                            return ExitCode::from(2);
                        }
                        i += 1;
                        let Some(p) = rest.get(i) else {
                            eprintln!("missing --trace value");
                            return ExitCode::from(2);
                        };
                        opts.trace_path = Some(PathBuf::from(p));
                    }
                    "--persistence-profile" => {
                        if seen_profile {
                            eprintln!("duplicate --persistence-profile flag");
                            return ExitCode::from(2);
                        }
                        seen_profile = true;
                        i += 1;
                        let Some(prof) = rest.get(i).and_then(|s| PersistenceProfile::parse(s))
                        else {
                            eprintln!(
                                "invalid --persistence-profile (expected honest|dishonest-drop-flush|skip-flush)"
                            );
                            return ExitCode::from(2);
                        };
                        opts.persistence_profile = prof;
                    }
                    "--device-id" => {
                        if opts.device_id.is_some() {
                            eprintln!("duplicate --device-id flag");
                            return ExitCode::from(2);
                        }
                        i += 1;
                        let Some(d) = rest.get(i) else {
                            eprintln!("missing --device-id value");
                            return ExitCode::from(2);
                        };
                        opts.device_id = Some(d.clone());
                    }
                    "--source-revision" => {
                        if seen_source_rev {
                            eprintln!("duplicate --source-revision flag");
                            return ExitCode::from(2);
                        }
                        seen_source_rev = true;
                        i += 1;
                        let Some(rev) = rest.get(i) else {
                            eprintln!("missing --source-revision value");
                            return ExitCode::from(2);
                        };
                        opts.source_revision = rev.clone();
                    }
                    "--max-clients" => {
                        if seen_max_clients {
                            eprintln!("duplicate --max-clients flag");
                            return ExitCode::from(2);
                        }
                        seen_max_clients = true;
                        i += 1;
                        let Some(n) = rest.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                            eprintln!("invalid --max-clients value");
                            return ExitCode::from(2);
                        };
                        opts.max_concurrent_clients = n;
                    }
                    other => {
                        eprintln!("unknown serve flag `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let (Some(img_path), Some(sock_path)) = (image, sock) else {
                eprintln!(
                    "usage: ffsd serve --image <path> --sock <path> [--mount-gen <N>] [--trace <path>] [--persistence-profile <honest|dishonest-drop-flush|skip-flush>] [--device-id <id>] [--source-revision <rev>] [--max-clients <N>]"
                );
                return ExitCode::from(2);
            };
            match serve_unix_socket_with_options(&img_path, &sock_path, opts) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err @ ffsd::device::FfsdError::SocketPathTooLong { .. }) => {
                    eprintln!("ffsd serve failed: SOCKET_PATH_TOO_LONG: {err}");
                    ExitCode::from(2)
                }
                Err(e) => {
                    eprintln!("ffsd serve failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "client" => run_client_cmd(rest),
        "ext4-format" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!(
                        "{msg}; usage: ffsd ext4-format --image <path> [--blocks <N>] [--journal-blocks <N>] [--label <name>]"
                    );
                    return ExitCode::from(2);
                }
            };
            let mut blocks = DEFAULT_VOLUME_BLOCKS;
            let mut seen_blocks = false;
            let mut journal_blocks = None;
            let mut label = "FrankenOS".to_string();
            let mut seen_label = false;
            let mut i = 0;
            while i < pos.len() {
                match pos[i].as_str() {
                    "--blocks" => {
                        if seen_blocks {
                            eprintln!("duplicate --blocks flag");
                            return ExitCode::from(2);
                        }
                        seen_blocks = true;
                        i += 1;
                        let Some(n) = pos.get(i).and_then(|s| s.parse::<u32>().ok()) else {
                            eprintln!("invalid --blocks value");
                            return ExitCode::from(2);
                        };
                        blocks = n;
                    }
                    "--journal-blocks" => {
                        if journal_blocks.is_some() {
                            eprintln!("duplicate --journal-blocks flag");
                            return ExitCode::from(2);
                        }
                        i += 1;
                        let Some(n) = pos.get(i).and_then(|s| s.parse::<u32>().ok()) else {
                            eprintln!("invalid --journal-blocks value");
                            return ExitCode::from(2);
                        };
                        journal_blocks = Some(n);
                    }
                    "--label" => {
                        if seen_label {
                            eprintln!("duplicate --label flag");
                            return ExitCode::from(2);
                        }
                        seen_label = true;
                        i += 1;
                        let Some(l) = pos.get(i) else {
                            eprintln!("missing --label value");
                            return ExitCode::from(2);
                        };
                        label = l.clone();
                    }
                    other => {
                        eprintln!("unknown ext4-format arg `{other}`");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let made = match journal_blocks {
                Some(n) => Ext4Volume::create_journaled_file(&path, blocks, n, &label),
                None => Ext4Volume::create_file(&path, blocks, &label)
                    .and_then(|vol| vol.fsck_validate()),
            };
            match made {
                Ok(rep) => {
                    println!(
                        "{{\"ok\":true,\"blocks\":{},\"inodes\":{},\"free_blocks\":{},\"free_inodes\":{},\"label\":\"{}\"}}",
                        rep.block_count,
                        rep.inode_count,
                        rep.free_blocks,
                        rep.free_inodes,
                        ffsd::server::json_escape(&rep.volume_name)
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ext4-format failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-mkdir" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}; usage: ffsd ext4-mkdir --image <path> [-p] <dir>");
                    return ExitCode::from(2);
                }
            };
            let mut parents = false;
            let mut dir: Option<&str> = None;
            for arg in &pos {
                if arg == "-p" {
                    parents = true;
                } else if arg.starts_with('-') {
                    eprintln!("unknown ext4-mkdir flag `{arg}`");
                    return ExitCode::from(2);
                } else if dir.is_none() {
                    dir = Some(arg.as_str());
                } else {
                    eprintln!("unexpected extra ext4-mkdir arg `{arg}`");
                    return ExitCode::from(2);
                }
            }
            let Some(dir) = dir else {
                eprintln!("missing directory path");
                return ExitCode::from(2);
            };
            let res = Ext4Volume::open_file_for_write(&path).and_then(|mut vol| {
                if parents {
                    vol.mkdir_p(dir)
                } else {
                    vol.mkdir(dir)
                }
            });
            match res {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-mkdir failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-write" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!(
                        "{msg}; usage: ffsd ext4-write --image <path> <file> [--data <text>|--stdin]"
                    );
                    return ExitCode::from(2);
                }
            };
            let mut target: Option<String> = None;
            let mut data: Option<Vec<u8>> = None;
            let mut read_stdin = false;
            let mut i = 0;
            while i < pos.len() {
                if pos[i] == "--data" {
                    if data.is_some() {
                        eprintln!("duplicate --data flag");
                        return ExitCode::from(2);
                    }
                    i += 1;
                    let Some(val) = pos.get(i) else {
                        eprintln!("missing --data value");
                        return ExitCode::from(2);
                    };
                    data = Some(val.as_bytes().to_vec());
                } else if pos[i] == "--stdin" {
                    read_stdin = true;
                } else if pos[i].starts_with('-') {
                    eprintln!("unknown ext4-write flag `{}`", pos[i]);
                    return ExitCode::from(2);
                } else if target.is_none() {
                    target = Some(pos[i].clone());
                } else {
                    eprintln!("unexpected extra ext4-write arg `{}`", pos[i]);
                    return ExitCode::from(2);
                }
                i += 1;
            }
            if read_stdin && data.is_some() {
                eprintln!("--data and --stdin cannot be combined");
                return ExitCode::from(2);
            }
            let Some(file_path) = target else {
                eprintln!("missing target file path");
                return ExitCode::from(2);
            };
            let payload = if read_stdin {
                let mut buf = Vec::new();
                if let Err(e) = io::stdin().read_to_end(&mut buf) {
                    eprintln!("stdin read failed: {e}");
                    return ExitCode::from(1);
                }
                buf
            } else {
                data.unwrap_or_default()
            };
            match Ext4Volume::open_file_for_write(&path)
                .and_then(|mut vol| vol.write_file(&file_path, &payload))
            {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-write failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-cat" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}; usage: ffsd ext4-cat --image <path> <file>");
                    return ExitCode::from(2);
                }
            };
            if pos.len() != 1 {
                eprintln!("usage: ffsd ext4-cat --image <path> <file>");
                return ExitCode::from(2);
            }
            let file_path = &pos[0];
            match Ext4Volume::open_file(&path).and_then(|vol| vol.read_file(file_path)) {
                Ok(bytes) => {
                    use std::io::Write as _;
                    if let Err(e) = io::stdout().write_all(&bytes) {
                        eprintln!("stdout write failed: {e}");
                        return ExitCode::from(1);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ext4-cat failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-ls" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}; usage: ffsd ext4-ls --image <path> [dir]");
                    return ExitCode::from(2);
                }
            };
            if pos.len() > 1 {
                eprintln!("usage: ffsd ext4-ls --image <path> [dir]");
                return ExitCode::from(2);
            }
            let dir = pos.first().map(String::as_str).unwrap_or("/");
            match Ext4Volume::open_file(&path).and_then(|vol| vol.list_dir(dir)) {
                Ok(entries) => {
                    for e in entries {
                        let suffix = if e.kind == EntryKind::Directory {
                            "/"
                        } else {
                            ""
                        };
                        println!("{}{suffix}", e.name);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ext4-ls failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-stat" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}; usage: ffsd ext4-stat --image <path> <path>");
                    return ExitCode::from(2);
                }
            };
            if pos.len() != 1 {
                eprintln!("usage: ffsd ext4-stat --image <path> <path>");
                return ExitCode::from(2);
            }
            let target = &pos[0];
            match Ext4Volume::open_file(&path).and_then(|vol| vol.stat(target)) {
                Ok(st) => {
                    let kind = st.kind.as_str();
                    println!(
                        "{{\"ino\":{},\"kind\":\"{kind}\",\"mode\":{},\"size\":{},\"links\":{},\"blocks_512\":{},\"extents\":{}}}",
                        st.ino, st.mode, st.size, st.links, st.blocks_512, st.extent_count
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ext4-stat failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-rm" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}; usage: ffsd ext4-rm --image <path> <file>");
                    return ExitCode::from(2);
                }
            };
            if pos.len() != 1 {
                eprintln!("usage: ffsd ext4-rm --image <path> <file>");
                return ExitCode::from(2);
            }
            let target = &pos[0];
            match Ext4Volume::open_file_for_write(&path).and_then(|mut vol| vol.unlink(target)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-rm failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-rmdir" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}; usage: ffsd ext4-rmdir --image <path> <dir>");
                    return ExitCode::from(2);
                }
            };
            if pos.len() != 1 {
                eprintln!("usage: ffsd ext4-rmdir --image <path> <dir>");
                return ExitCode::from(2);
            }
            let target = &pos[0];
            match Ext4Volume::open_file_for_write(&path).and_then(|mut vol| vol.rmdir(target)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-rmdir failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-mv" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}; usage: ffsd ext4-mv --image <path> <src> <dst>");
                    return ExitCode::from(2);
                }
            };
            if pos.len() != 2 {
                eprintln!("usage: ffsd ext4-mv --image <path> <src> <dst>");
                return ExitCode::from(2);
            }
            match Ext4Volume::open_file_for_write(&path)
                .and_then(|mut vol| vol.rename(&pos[0], &pos[1]))
            {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-mv failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-check" => {
            let (path, pos) = match parse_image_flag(rest) {
                Ok(v) => v,
                Err(msg) => {
                    eprintln!("{msg}; usage: ffsd ext4-check --image <path>");
                    return ExitCode::from(2);
                }
            };
            if !pos.is_empty() {
                eprintln!("unexpected ext4-check arg `{}`", pos[0]);
                return ExitCode::from(2);
            }
            match Ext4Volume::open_file(&path).and_then(|vol| vol.fsck_validate()) {
                Ok(rep) => {
                    println!(
                        "{{\"valid\":{},\"label\":\"{}\",\"blocks\":{},\"inodes\":{},\"free_blocks\":{},\"free_inodes\":{},\"used_dirs\":{},\"files\":{},\"dirs\":{}}}",
                        rep.valid,
                        ffsd::server::json_escape(&rep.volume_name),
                        rep.block_count,
                        rep.inode_count,
                        rep.free_blocks,
                        rep.free_inodes,
                        rep.used_dirs,
                        rep.reachable_files,
                        rep.reachable_dirs
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ext4-check failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}

fn run_client_cmd(rest: &[String]) -> ExitCode {
    let mut sock: Option<PathBuf> = None;
    let mut client_id: Option<String> = None;
    let mut mount_gen: Option<u64> = None;
    let mut op_id: Option<String> = None;
    let mut json_output = false;
    let mut parents = false;
    let mut recursive = false;
    let mut capacity: Option<u64> = None;
    let mut max_events: Option<u64> = None;
    let mut reason: Option<String> = None;
    let mut data_arg: Option<Vec<u8>> = None;
    let mut read_stdin = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--sock" => {
                if sock.is_some() {
                    eprintln!("duplicate --sock flag");
                    return ExitCode::from(2);
                }
                i += 1;
                let Some(p) = rest.get(i) else {
                    eprintln!("missing --sock value");
                    return ExitCode::from(2);
                };
                sock = Some(PathBuf::from(p));
            }
            "--client" => {
                if client_id.is_some() {
                    eprintln!("duplicate --client flag");
                    return ExitCode::from(2);
                }
                i += 1;
                let Some(c) = rest.get(i) else {
                    eprintln!("missing --client value");
                    return ExitCode::from(2);
                };
                client_id = Some(c.clone());
            }
            "--mount-gen" => {
                if mount_gen.is_some() {
                    eprintln!("duplicate --mount-gen flag");
                    return ExitCode::from(2);
                }
                i += 1;
                let Some(g) = rest.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("invalid --mount-gen value");
                    return ExitCode::from(2);
                };
                mount_gen = Some(g);
            }
            "--op-id" => {
                if op_id.is_some() {
                    eprintln!("duplicate --op-id flag");
                    return ExitCode::from(2);
                }
                i += 1;
                let Some(id) = rest.get(i) else {
                    eprintln!("missing --op-id value");
                    return ExitCode::from(2);
                };
                op_id = Some(id.clone());
            }
            "--json" => json_output = true,
            "-p" => parents = true,
            "--recursive" | "-r" => recursive = true,
            "--capacity" => {
                if capacity.is_some() {
                    eprintln!("duplicate --capacity flag");
                    return ExitCode::from(2);
                }
                i += 1;
                let Some(c) = rest.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("invalid --capacity value");
                    return ExitCode::from(2);
                };
                capacity = Some(c);
            }
            "--max-events" => {
                if max_events.is_some() {
                    eprintln!("duplicate --max-events flag");
                    return ExitCode::from(2);
                }
                i += 1;
                let Some(m) = rest.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("invalid --max-events value");
                    return ExitCode::from(2);
                };
                max_events = Some(m);
            }
            "--reason" => {
                if reason.is_some() {
                    eprintln!("duplicate --reason flag");
                    return ExitCode::from(2);
                }
                i += 1;
                let Some(r) = rest.get(i) else {
                    eprintln!("missing --reason value");
                    return ExitCode::from(2);
                };
                reason = Some(r.clone());
            }
            "--data" => {
                if data_arg.is_some() {
                    eprintln!("duplicate --data flag");
                    return ExitCode::from(2);
                }
                i += 1;
                let Some(val) = rest.get(i) else {
                    eprintln!("missing --data value");
                    return ExitCode::from(2);
                };
                data_arg = Some(val.as_bytes().to_vec());
            }
            "--stdin" => read_stdin = true,
            other if other.starts_with("--") => {
                eprintln!("unknown client flag `{other}`");
                return ExitCode::from(2);
            }
            other => positional.push(other.to_owned()),
        }
        i += 1;
    }
    if read_stdin && data_arg.is_some() {
        eprintln!("--data and --stdin cannot be combined");
        return ExitCode::from(2);
    }
    let client_id = client_id.unwrap_or_else(|| String::from("default"));
    let Some(sock_path) = sock else {
        eprintln!(
            "usage: ffsd client --sock <path> [--client <id>] [--mount-gen <N>] [--op-id <key>] [--json] <ping|mkdir|write|append|cat|ls|stat|rm|rmdir|mv|fsync|check|watch-register|watch-poll|watch-close|lease-acquire|lease-release|lease-list|activations|cancel-client|shutdown> ..."
        );
        return ExitCode::from(2);
    };
    let Some((op_raw, op_args)) = positional.split_first() else {
        eprintln!("missing client operation");
        return ExitCode::from(2);
    };
    if let Err(err) = check_unix_socket_path(&sock_path) {
        eprintln!("ffsd client failed: SOCKET_PATH_TOO_LONG: {err}");
        return ExitCode::from(2);
    }
    let mut watch_id: Option<u64> = None;
    let mut lease_id: Option<u64> = None;
    let (op, path, dst, data_hex, target_client) = match op_raw.as_str() {
        "ping" | "fsync" | "check" | "activations" | "shutdown" => {
            if !op_args.is_empty() {
                eprintln!("unexpected extra arg `{}` for {op_raw}", op_args[0]);
                return ExitCode::from(2);
            }
            (op_raw.clone(), None, None, None, None)
        }
        "trace-summary" => {
            if !op_args.is_empty() {
                eprintln!("unexpected extra arg `{}` for {op_raw}", op_args[0]);
                return ExitCode::from(2);
            }
            ("trace_summary".to_owned(), None, None, None, None)
        }
        "mkdir" | "cat" | "stat" | "rm" | "rmdir" => {
            if op_args.len() != 1 {
                eprintln!("usage: ffsd client --sock <path> {op_raw} <path>");
                return ExitCode::from(2);
            }
            (op_raw.clone(), Some(op_args[0].clone()), None, None, None)
        }
        "ls" => {
            if op_args.len() > 1 {
                eprintln!("usage: ffsd client --sock <path> ls [path]");
                return ExitCode::from(2);
            }
            (
                "ls".to_owned(),
                Some(op_args.first().cloned().unwrap_or_else(|| "/".to_owned())),
                None,
                None,
                None,
            )
        }
        "mv" => {
            if op_args.len() != 2 {
                eprintln!("usage: ffsd client --sock <path> mv <src> <dst>");
                return ExitCode::from(2);
            }
            (
                "mv".to_owned(),
                Some(op_args[0].clone()),
                Some(op_args[1].clone()),
                None,
                None,
            )
        }
        "write" | "append" => {
            if op_args.len() != 1 {
                eprintln!("usage: ffsd client --sock <path> {op_raw} <path>");
                return ExitCode::from(2);
            }
            let p = &op_args[0];
            let bytes = if read_stdin {
                let mut buf = Vec::new();
                if let Err(e) = io::stdin().read_to_end(&mut buf) {
                    eprintln!("stdin read failed: {e}");
                    return ExitCode::from(1);
                }
                buf
            } else {
                data_arg.unwrap_or_default()
            };
            (
                op_raw.clone(),
                Some(p.clone()),
                None,
                Some(encode_hex(&bytes)),
                None,
            )
        }
        "watch-register" => {
            if op_args.len() != 1 {
                eprintln!(
                    "usage: ffsd client --sock <path> watch-register <path> [--recursive] [--capacity <N>]"
                );
                return ExitCode::from(2);
            }
            (
                "watch_register".to_owned(),
                Some(op_args[0].clone()),
                None,
                None,
                None,
            )
        }
        "watch-poll" => {
            if op_args.len() != 1 {
                eprintln!(
                    "usage: ffsd client --sock <path> watch-poll <watch_id> [--max-events <N>]"
                );
                return ExitCode::from(2);
            }
            let Some(wid) = op_args[0].parse::<u64>().ok() else {
                eprintln!(
                    "usage: ffsd client --sock <path> watch-poll <watch_id> [--max-events <N>]"
                );
                return ExitCode::from(2);
            };
            watch_id = Some(wid);
            ("watch_poll".to_owned(), None, None, None, None)
        }
        "watch-close" => {
            if op_args.len() != 1 {
                eprintln!("usage: ffsd client --sock <path> watch-close <watch_id>");
                return ExitCode::from(2);
            }
            let Some(wid) = op_args[0].parse::<u64>().ok() else {
                eprintln!("usage: ffsd client --sock <path> watch-close <watch_id>");
                return ExitCode::from(2);
            };
            watch_id = Some(wid);
            ("watch_close".to_owned(), None, None, None, None)
        }
        "lease-acquire" => {
            if op_args.len() != 1 {
                eprintln!(
                    "usage: ffsd client --sock <path> lease-acquire <path> [--reason <text>] [--op-id <key>]"
                );
                return ExitCode::from(2);
            }
            (
                "lease_acquire".to_owned(),
                Some(op_args[0].clone()),
                None,
                None,
                None,
            )
        }
        "lease-release" => {
            if op_args.len() != 1 {
                eprintln!("usage: ffsd client --sock <path> lease-release <lease_id>");
                return ExitCode::from(2);
            }
            let Some(lid) = op_args[0].parse::<u64>().ok() else {
                eprintln!("usage: ffsd client --sock <path> lease-release <lease_id>");
                return ExitCode::from(2);
            };
            lease_id = Some(lid);
            ("lease_release".to_owned(), None, None, None, None)
        }
        "lease-list" => {
            if op_args.len() > 1 {
                eprintln!("usage: ffsd client --sock <path> lease-list [path]");
                return ExitCode::from(2);
            }
            (
                "lease_list".to_owned(),
                op_args.first().cloned(),
                None,
                None,
                None,
            )
        }
        "cancel-client" => {
            let Some(target) = op_args.first() else {
                eprintln!("usage: ffsd client --sock <path> cancel-client <client_id>");
                return ExitCode::from(2);
            };
            (
                "cancel_client".to_owned(),
                None,
                None,
                None,
                Some(target.clone()),
            )
        }
        other => {
            eprintln!("unknown client operation `{other}`");
            return ExitCode::from(2);
        }
    };

    let req = SocketRequest {
        op: op.clone(),
        client_id,
        mount_gen,
        op_id,
        path,
        dst,
        parents,
        data_hex,
        target_client,
        recursive,
        capacity,
        watch_id,
        max_events,
        lease_id,
        reason,
    };
    let resp = match send_client_request(&sock_path, &req) {
        Ok(r) => r,
        Err(err @ ffsd::device::FfsdError::SocketPathTooLong { .. }) => {
            eprintln!("ffsd client failed: SOCKET_PATH_TOO_LONG: {err}");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("ffsd client transport failed: {e}");
            return ExitCode::from(2);
        }
    };
    let ok = resp.starts_with("{\"ok\":true,");
    if op == "cat" && ok && !json_output {
        if let Some(hex) = extract_json_string_field(&resp, "data_hex")
            && let Ok(bytes) = decode_hex(&hex)
        {
            use std::io::Write as _;
            if let Err(e) = io::stdout().write_all(&bytes) {
                eprintln!("stdout write failed: {e}");
                return ExitCode::from(1);
            }
            return ExitCode::SUCCESS;
        }
        eprintln!("malformed cat response: {resp}");
        return ExitCode::from(1);
    }
    println!("{resp}");
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
