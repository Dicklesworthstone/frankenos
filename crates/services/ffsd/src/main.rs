//! `ffsd` CLI entrypoint (`STO.05`, `STO.10` G1; `STO.14`, `STO.08` G2).
#![forbid(unsafe_code)]

use ffsd::change_notify::run_sto07_integrated;
use ffsd::ext4_fs::{DEFAULT_VOLUME_BLOCKS, EntryKind, Ext4Volume};
use ffsd::formats::run_sto15_integrated;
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

fn parse_image_flag(rest: &[String]) -> Option<(PathBuf, Vec<String>)> {
    let mut img: Option<PathBuf> = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "--image" {
            i += 1;
            img = rest.get(i).map(PathBuf::from);
        } else {
            positional.push(rest[i].clone());
        }
        i += 1;
    }
    img.map(|p| (p, positional))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!(
            "usage: ffsd <sto05 --image <path>|sto07|sto10|sto14|sto08|sto15|agt07|ext4-format|ext4-mkdir|ext4-write|ext4-cat|ext4-ls|ext4-stat|ext4-rm|ext4-rmdir|ext4-mv|ext4-check>"
        );
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "sto05" => {
            let Some((path, _)) = parse_image_flag(rest) else {
                eprintln!("missing --image <path>");
                return ExitCode::from(2);
            };
            run_json_cmd("sto05", run_sto05_integrated(&path))
        }
        "sto07" => run_json_cmd("sto07", run_sto07_integrated()),
        "sto10" => run_json_cmd("sto10", run_sto10_integrated()),
        "sto14" => run_json_cmd("sto14", run_sto14_integrated()),
        "sto08" => run_json_cmd("sto08", run_sto08_integrated()),
        "sto15" => run_json_cmd("sto15", run_sto15_integrated()),
        "agt07" => run_json_cmd("agt07", run_agt07_integrated()),
        "ext4-format" => {
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-format --image <path> [--blocks <N>] [--label <name>]");
                return ExitCode::from(2);
            };
            let mut blocks = DEFAULT_VOLUME_BLOCKS;
            let mut label = "FrankenOS".to_string();
            let mut i = 0;
            while i < pos.len() {
                if pos[i] == "--blocks" {
                    i += 1;
                    let Some(n) = pos.get(i).and_then(|s| s.parse::<u32>().ok()) else {
                        eprintln!("invalid --blocks value");
                        return ExitCode::from(2);
                    };
                    blocks = n;
                } else if pos[i] == "--label" {
                    i += 1;
                    if let Some(l) = pos.get(i) {
                        label = l.clone();
                    }
                }
                i += 1;
            }
            match Ext4Volume::create_file(&path, blocks, &label) {
                Ok(vol) => match vol.fsck_validate() {
                    Ok(rep) => {
                        println!(
                            "{{\"ok\":true,\"blocks\":{},\"inodes\":{},\"free_blocks\":{},\"free_inodes\":{},\"label\":\"{}\"}}",
                            rep.block_count, rep.inode_count, rep.free_blocks, rep.free_inodes, rep.volume_name
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("ext4-format verify failed: {e}");
                        ExitCode::from(1)
                    }
                },
                Err(e) => {
                    eprintln!("ext4-format failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-mkdir" => {
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-mkdir --image <path> [-p] <dir>");
                return ExitCode::from(2);
            };
            let parents = pos.iter().any(|a| a == "-p");
            let Some(dir) = pos.iter().find(|a| *a != "-p") else {
                eprintln!("missing directory path");
                return ExitCode::from(2);
            };
            let res = Ext4Volume::open_file(&path).and_then(|mut vol| {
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
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-write --image <path> <file> [--data <text>|--stdin]");
                return ExitCode::from(2);
            };
            let mut target: Option<String> = None;
            let mut data: Option<Vec<u8>> = None;
            let mut read_stdin = false;
            let mut i = 0;
            while i < pos.len() {
                if pos[i] == "--data" {
                    i += 1;
                    data = pos.get(i).map(|s| s.as_bytes().to_vec());
                } else if pos[i] == "--stdin" {
                    read_stdin = true;
                } else if target.is_none() {
                    target = Some(pos[i].clone());
                }
                i += 1;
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
            match Ext4Volume::open_file(&path).and_then(|mut vol| vol.write_file(&file_path, &payload))
            {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-write failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-cat" => {
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-cat --image <path> <file>");
                return ExitCode::from(2);
            };
            let Some(file_path) = pos.first() else {
                eprintln!("missing file path");
                return ExitCode::from(2);
            };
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
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-ls --image <path> [dir]");
                return ExitCode::from(2);
            };
            let dir = pos.first().map(String::as_str).unwrap_or("/");
            match Ext4Volume::open_file(&path).and_then(|vol| vol.list_dir(dir)) {
                Ok(entries) => {
                    for e in entries {
                        let suffix = if e.kind == EntryKind::Directory { "/" } else { "" };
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
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-stat --image <path> <path>");
                return ExitCode::from(2);
            };
            let Some(target) = pos.first() else {
                eprintln!("missing target path");
                return ExitCode::from(2);
            };
            match Ext4Volume::open_file(&path).and_then(|vol| vol.stat(target)) {
                Ok(st) => {
                    let kind = match st.kind {
                        EntryKind::Directory => "dir",
                        EntryKind::File => "file",
                    };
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
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-rm --image <path> <file>");
                return ExitCode::from(2);
            };
            let Some(target) = pos.first() else {
                eprintln!("missing file path");
                return ExitCode::from(2);
            };
            match Ext4Volume::open_file(&path).and_then(|mut vol| vol.unlink(target)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-rm failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-rmdir" => {
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-rmdir --image <path> <dir>");
                return ExitCode::from(2);
            };
            let Some(target) = pos.first() else {
                eprintln!("missing dir path");
                return ExitCode::from(2);
            };
            match Ext4Volume::open_file(&path).and_then(|mut vol| vol.rmdir(target)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-rmdir failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-mv" => {
            let Some((path, pos)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-mv --image <path> <src> <dst>");
                return ExitCode::from(2);
            };
            if pos.len() < 2 {
                eprintln!("usage: ffsd ext4-mv --image <path> <src> <dst>");
                return ExitCode::from(2);
            }
            match Ext4Volume::open_file(&path).and_then(|mut vol| vol.rename(&pos[0], &pos[1])) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("ext4-mv failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "ext4-check" => {
            let Some((path, _)) = parse_image_flag(rest) else {
                eprintln!("usage: ffsd ext4-check --image <path>");
                return ExitCode::from(2);
            };
            match Ext4Volume::open_file(&path).and_then(|vol| vol.fsck_validate()) {
                Ok(rep) => {
                    println!(
                        "{{\"valid\":{},\"label\":\"{}\",\"blocks\":{},\"inodes\":{},\"free_blocks\":{},\"free_inodes\":{},\"used_dirs\":{},\"files\":{},\"dirs\":{}}}",
                        rep.valid,
                        rep.volume_name,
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
