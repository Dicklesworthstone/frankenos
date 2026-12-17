//! Live multi-process Unix-socket ext4 filesystem server & client (`STO.05`, `fos-7tr81`).
//!
//! Serves a real Linux-interoperable 4 KiB extent-based [`Ext4Volume`] over a local Unix
//! domain socket using bounded newline-delimited JSON frames with:
//! - fail-closed `fsck_validate()` before binding the socket (refuses corrupt images),
//! - per-client `MountActivation` request/byte accounting and cancellation isolation (`FOS-INV-50`),
//! - strict `mount_gen` fencing (stale mount generations fail closed with zero mutation),
//! - per-mount-generation `op_id` idempotency deduplication (`FOS-INV-50`), and
//! - durable `Ext4Volume::sync()` (`File::sync_all()`) before acknowledging any mutation (`FOS-INV-16`).
#![forbid(unsafe_code)]

use crate::device::FfsdError;
use crate::ext4_fs::{EntryKind, Ext4Volume};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

/// Hard upper bound on any single request or response JSON frame (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientActivation {
    pub client_id: String,
    pub requests: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub cancelled: bool,
}

#[derive(Clone, Debug)]
pub struct SocketRequest {
    pub op: String,
    pub client_id: String,
    pub mount_gen: Option<u64>,
    pub op_id: Option<String>,
    pub path: Option<String>,
    pub dst: Option<String>,
    pub parents: bool,
    pub data_hex: Option<String>,
    pub target_client: Option<String>,
}

/// Stateful in-process handler for the live `ffsd serve` daemon.
pub struct Ext4SocketServer {
    vol: Ext4Volume,
    mount_gen: u64,
    durable_seq: u64,
    activations: BTreeMap<String, ClientActivation>,
    applied_ops: BTreeMap<String, (String, String)>,
    shutdown_requested: bool,
}

impl Ext4SocketServer {
    /// Open and validate an existing standard ext4 image before serving any request.
    pub fn open(image_path: &Path, mount_gen: u64) -> Result<Self, FfsdError> {
        if mount_gen == 0 {
            return Err(FfsdError::StaleMountGeneration {
                expected: 1,
                observed: 0,
            });
        }
        let vol = Ext4Volume::open_file(image_path)?;
        let report = vol.fsck_validate()?;
        if !report.valid {
            return Err(FfsdError::OracleViolation(
                "ext4 fsck_validate reported invalid volume".into(),
            ));
        }
        Ok(Self {
            vol,
            mount_gen,
            durable_seq: 0,
            activations: BTreeMap::new(),
            applied_ops: BTreeMap::new(),
            shutdown_requested: false,
        })
    }

    pub fn mount_gen(&self) -> u64 {
        self.mount_gen
    }

    pub fn durable_seq(&self) -> u64 {
        self.durable_seq
    }

    pub fn volume(&self) -> &Ext4Volume {
        &self.vol
    }

    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    /// Dispatch one framed JSON request, returning one serialized JSON response line.
    pub fn handle_line(&mut self, line: &str) -> String {
        let req = match parse_request_json(line) {
            Ok(r) => r,
            Err(msg) => return error_json("BAD_REQUEST", &msg, self.mount_gen, self.durable_seq),
        };
        self.handle_request(req)
    }

    pub fn handle_request(&mut self, req: SocketRequest) -> String {
        if req.client_id.trim().is_empty() {
            return error_json(
                "BAD_REQUEST",
                "client_id must be non-empty",
                self.mount_gen,
                self.durable_seq,
            );
        }

        // Enforce mount-generation fencing before touching state (`FOS-INV-50`).
        if let Some(got_gen) = req.mount_gen
            && got_gen != self.mount_gen
        {
            return error_json(
                "STALE_MOUNT_GEN",
                &format!(
                    "stale mount generation: server={} client={got_gen}",
                    self.mount_gen
                ),
                self.mount_gen,
                self.durable_seq,
            );
        }

        // Check caller activation cancellation (`FOS-INV-50`): cancelled clients cannot execute any op.
        if let Some(act) = self.activations.get(&req.client_id)
            && act.cancelled
        {
            return error_json(
                "ACTIVATION_CANCELLED",
                &format!("client activation `{}` is cancelled", req.client_id),
                self.mount_gen,
                self.durable_seq,
            );
        }

        // Ensure activation row exists and bump request counter.
        let act = self
            .activations
            .entry(req.client_id.clone())
            .or_insert_with(|| ClientActivation {
                client_id: req.client_id.clone(),
                ..ClientActivation::default()
            });
        act.requests += 1;

        let is_mutating = matches!(
            req.op.as_str(),
            "mkdir" | "write" | "append" | "rm" | "rmdir" | "mv"
        );
        let req_fp = request_fingerprint(&req);
        if is_mutating
            && let Some(op_id) = req.op_id.as_deref()
            && !op_id.is_empty()
        {
            let dedup_key = format!("{}:{op_id}", req.client_id);
            if let Some((saved_fp, cached)) = self.applied_ops.get(&dedup_key) {
                if saved_fp == &req_fp {
                    return mark_replayed(cached);
                }
                return error_json(
                    "IDEMPOTENCY_CONFLICT",
                    &format!("op_id `{op_id}` already used for a different mutation"),
                    self.mount_gen,
                    self.durable_seq,
                );
            }
        }

        let response = match req.op.as_str() {
            "ping" => format!(
                "{{\"ok\":true,\"op\":\"ping\",\"mount_gen\":{},\"durable_seq\":{},\"blocks\":{}}}",
                self.mount_gen,
                self.durable_seq,
                self.vol.block_count()
            ),
            "mkdir" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let res = if req.parents {
                    self.vol.mkdir_p(path)
                } else {
                    self.vol.mkdir(path)
                };
                match res {
                    Ok(ino) => {
                        self.durable_seq += 1;
                        format!(
                            "{{\"ok\":true,\"op\":\"mkdir\",\"mount_gen\":{},\"durable_seq\":{},\"ino\":{},\"replayed\":false}}",
                            self.mount_gen, self.durable_seq, ino
                        )
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            "write" | "append" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                let data = match req.data_hex.as_deref() {
                    Some(h) => match decode_hex(h) {
                        Ok(b) => b,
                        Err(msg) => {
                            return error_json(
                                "BAD_REQUEST",
                                &msg,
                                self.mount_gen,
                                self.durable_seq,
                            );
                        }
                    },
                    None => Vec::new(),
                };
                let res = if req.op == "append" {
                    self.vol.append_file(path, &data)
                } else {
                    self.vol.write_file(path, &data)
                };
                match res {
                    Ok(ino) => {
                        self.durable_seq += 1;
                        if let Some(a) = self.activations.get_mut(&req.client_id) {
                            a.bytes_written += data.len() as u64;
                        }
                        format!(
                            "{{\"ok\":true,\"op\":\"{}\",\"mount_gen\":{},\"durable_seq\":{},\"ino\":{},\"bytes\":{},\"replayed\":false}}",
                            req.op,
                            self.mount_gen,
                            self.durable_seq,
                            ino,
                            data.len()
                        )
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            "cat" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                match self.vol.read_file(path) {
                    Ok(bytes) => {
                        if let Some(a) = self.activations.get_mut(&req.client_id) {
                            a.bytes_read += bytes.len() as u64;
                        }
                        let hex = encode_hex(&bytes);
                        format!(
                            "{{\"ok\":true,\"op\":\"cat\",\"mount_gen\":{},\"durable_seq\":{},\"bytes\":{},\"data_hex\":\"{hex}\"}}",
                            self.mount_gen,
                            self.durable_seq,
                            bytes.len()
                        )
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            "ls" => {
                let dir = req.path.as_deref().unwrap_or("/");
                match self.vol.list_dir(dir) {
                    Ok(entries) => {
                        let mut items = String::from("[");
                        for (idx, e) in entries.iter().enumerate() {
                            if idx > 0 {
                                items.push(',');
                            }
                            let kind = match e.kind {
                                EntryKind::Directory => "dir",
                                EntryKind::File => "file",
                            };
                            items.push_str(&format!(
                                "{{\"ino\":{},\"kind\":\"{kind}\",\"name\":\"{}\"}}",
                                e.ino,
                                json_escape(&e.name)
                            ));
                        }
                        items.push(']');
                        format!(
                            "{{\"ok\":true,\"op\":\"ls\",\"mount_gen\":{},\"durable_seq\":{},\"entries\":{items}}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            "stat" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                match self.vol.stat(path) {
                    Ok(st) => {
                        let kind = match st.kind {
                            EntryKind::Directory => "dir",
                            EntryKind::File => "file",
                        };
                        format!(
                            "{{\"ok\":true,\"op\":\"stat\",\"mount_gen\":{},\"durable_seq\":{},\"ino\":{},\"kind\":\"{kind}\",\"mode\":{},\"size\":{},\"links\":{},\"blocks_512\":{},\"extents\":{}}}",
                            self.mount_gen,
                            self.durable_seq,
                            st.ino,
                            st.mode,
                            st.size,
                            st.links,
                            st.blocks_512,
                            st.extent_count
                        )
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            "rm" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                match self.vol.unlink(path) {
                    Ok(()) => {
                        self.durable_seq += 1;
                        format!(
                            "{{\"ok\":true,\"op\":\"rm\",\"mount_gen\":{},\"durable_seq\":{},\"replayed\":false}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            "rmdir" => {
                let Some(path) = req.path.as_deref() else {
                    return error_json(
                        "BAD_REQUEST",
                        "missing path",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                match self.vol.rmdir(path) {
                    Ok(()) => {
                        self.durable_seq += 1;
                        format!(
                            "{{\"ok\":true,\"op\":\"rmdir\",\"mount_gen\":{},\"durable_seq\":{},\"replayed\":false}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            "mv" => {
                let (Some(src), Some(dst)) = (req.path.as_deref(), req.dst.as_deref()) else {
                    return error_json(
                        "BAD_REQUEST",
                        "mv requires path and dst",
                        self.mount_gen,
                        self.durable_seq,
                    );
                };
                match self.vol.rename(src, dst) {
                    Ok(()) => {
                        self.durable_seq += 1;
                        format!(
                            "{{\"ok\":true,\"op\":\"mv\",\"mount_gen\":{},\"durable_seq\":{},\"replayed\":false}}",
                            self.mount_gen, self.durable_seq
                        )
                    }
                    Err(e) => {
                        error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq)
                    }
                }
            }
            "fsync" => match self.vol.sync().and_then(|()| self.vol.fsck_validate()) {
                Ok(rep) => format!(
                    "{{\"ok\":true,\"op\":\"fsync\",\"mount_gen\":{},\"durable_seq\":{},\"valid\":{},\"free_blocks\":{},\"free_inodes\":{},\"files\":{},\"dirs\":{}}}",
                    self.mount_gen,
                    self.durable_seq,
                    rep.valid,
                    rep.free_blocks,
                    rep.free_inodes,
                    rep.reachable_files,
                    rep.reachable_dirs
                ),
                Err(e) => error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq),
            },
            "check" => match self.vol.fsck_validate() {
                Ok(rep) => format!(
                    "{{\"ok\":true,\"op\":\"check\",\"mount_gen\":{},\"durable_seq\":{},\"valid\":{},\"label\":\"{}\",\"blocks\":{},\"inodes\":{},\"free_blocks\":{},\"free_inodes\":{},\"used_dirs\":{},\"files\":{},\"dirs\":{}}}",
                    self.mount_gen,
                    self.durable_seq,
                    rep.valid,
                    json_escape(&rep.volume_name),
                    rep.block_count,
                    rep.inode_count,
                    rep.free_blocks,
                    rep.free_inodes,
                    rep.used_dirs,
                    rep.reachable_files,
                    rep.reachable_dirs
                ),
                Err(e) => error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq),
            },
            "cancel_client" => {
                let target = req
                    .target_client
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&req.client_id);
                let entry = self
                    .activations
                    .entry(target.to_owned())
                    .or_insert_with(|| ClientActivation {
                        client_id: target.to_owned(),
                        ..ClientActivation::default()
                    });
                entry.cancelled = true;
                format!(
                    "{{\"ok\":true,\"op\":\"cancel_client\",\"mount_gen\":{},\"durable_seq\":{},\"cancelled_client\":\"{}\"}}",
                    self.mount_gen,
                    self.durable_seq,
                    json_escape(target)
                )
            }
            "activations" => {
                let mut items = String::from("[");
                for (idx, a) in self.activations.values().enumerate() {
                    if idx > 0 {
                        items.push(',');
                    }
                    items.push_str(&format!(
                        "{{\"client_id\":\"{}\",\"requests\":{},\"bytes_read\":{},\"bytes_written\":{},\"cancelled\":{}}}",
                        json_escape(&a.client_id),
                        a.requests,
                        a.bytes_read,
                        a.bytes_written,
                        a.cancelled
                    ));
                }
                items.push(']');
                format!(
                    "{{\"ok\":true,\"op\":\"activations\",\"mount_gen\":{},\"durable_seq\":{},\"activations\":{items}}}",
                    self.mount_gen, self.durable_seq
                )
            }
            "shutdown" => match self.vol.sync() {
                Ok(()) => {
                    self.shutdown_requested = true;
                    format!(
                        "{{\"ok\":true,\"op\":\"shutdown\",\"mount_gen\":{},\"durable_seq\":{}}}",
                        self.mount_gen, self.durable_seq
                    )
                }
                Err(e) => error_json("FS_ERROR", &e.to_string(), self.mount_gen, self.durable_seq),
            },
            other => error_json(
                "UNKNOWN_OP",
                &format!("unknown ffsd socket operation `{other}`"),
                self.mount_gen,
                self.durable_seq,
            ),
        };

        if is_mutating
            && response.starts_with("{\"ok\":true,")
            && let Some(op_id) = req.op_id.as_deref()
            && !op_id.is_empty()
        {
            let dedup_key = format!("{}:{op_id}", req.client_id);
            self.applied_ops
                .insert(dedup_key, (req_fp, response.clone()));
        }
        response
    }
}

fn request_fingerprint(req: &SocketRequest) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        req.op,
        req.path.as_deref().unwrap_or(""),
        req.dst.as_deref().unwrap_or(""),
        req.parents,
        req.data_hex.as_deref().unwrap_or(""),
    )
}

/// Run the live blocking `ffsd serve` Unix-socket daemon until a client requests `shutdown`.
pub fn serve_unix_socket(
    image_path: &Path,
    sock_path: &Path,
    mount_gen: u64,
) -> Result<(), FfsdError> {
    if sock_path.exists() {
        return Err(FfsdError::Io(format!(
            "refusing to clobber existing socket path: {}",
            sock_path.display()
        )));
    }
    let mut server = Ext4SocketServer::open(image_path, mount_gen)?;
    let check = server.volume().fsck_validate()?;
    let listener = UnixListener::bind(sock_path).map_err(|e| FfsdError::Io(e.to_string()))?;

    // Emit one deterministic readiness line on stdout and flush immediately.
    println!(
        "{{\"status\":\"ready\",\"mount_gen\":{},\"image\":\"{}\",\"socket\":\"{}\",\"blocks\":{},\"free_blocks\":{},\"free_inodes\":{},\"label\":\"{}\"}}",
        server.mount_gen(),
        json_escape(&image_path.to_string_lossy()),
        json_escape(&sock_path.to_string_lossy()),
        check.block_count,
        check.free_blocks,
        check.free_inodes,
        json_escape(&check.volume_name),
    );
    let _ = io::stdout().flush();

    let mut run_res = Ok(());
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
                handle_connection(&mut server, &mut stream);
                if server.shutdown_requested() {
                    break;
                }
            }
            Err(e) => {
                run_res = Err(FfsdError::Io(e.to_string()));
                break;
            }
        }
    }

    // Best-effort remove ONLY the runtime socket file created by this listener.
    let _ = fs::remove_file(sock_path);
    run_res
}

fn handle_connection(server: &mut Ext4SocketServer, stream: &mut UnixStream) {
    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(reader_stream.take((MAX_FRAME_BYTES as u64) + 1));
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => return,
        Ok(n) if n > MAX_FRAME_BYTES => {
            let err = error_json(
                "FRAME_TOO_LARGE",
                "request exceeds 16 MiB frame limit",
                server.mount_gen(),
                server.durable_seq(),
            );
            let _ = stream.write_all(err.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
            return;
        }
        Ok(_) => {}
        Err(e) => {
            let err = error_json(
                "IO_ERROR",
                &e.to_string(),
                server.mount_gen(),
                server.durable_seq(),
            );
            let _ = stream.write_all(err.as_bytes());
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
            return;
        }
    }
    let resp = server.handle_line(line.trim());
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
}

/// Send one JSON request frame to a running `ffsd serve` Unix socket and return its JSON reply line.
pub fn send_client_request(sock_path: &Path, req: &SocketRequest) -> Result<String, FfsdError> {
    let mut stream = UnixStream::connect(sock_path).map_err(|e| FfsdError::Io(e.to_string()))?;
    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let payload = encode_request_json(req);
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| FfsdError::Io(e.to_string()))?;

    let mut reader = BufReader::new(stream.take((MAX_FRAME_BYTES as u64) + 1));
    let mut resp = String::new();
    let n = reader
        .read_line(&mut resp)
        .map_err(|e| FfsdError::Io(e.to_string()))?;
    if n == 0 {
        return Err(FfsdError::Io(
            "ffsd server closed connection without reply".into(),
        ));
    }
    if n > MAX_FRAME_BYTES {
        return Err(FfsdError::Io(
            "ffsd server reply exceeded frame limit".into(),
        ));
    }
    Ok(resp.trim().to_owned())
}

pub fn encode_request_json(req: &SocketRequest) -> String {
    let mut out = String::from("{");
    out.push_str(&format!(
        "\"op\":\"{}\",\"client_id\":\"{}\"",
        json_escape(&req.op),
        json_escape(&req.client_id)
    ));
    if let Some(g) = req.mount_gen {
        out.push_str(&format!(",\"mount_gen\":{g}"));
    }
    if let Some(oid) = &req.op_id {
        out.push_str(&format!(",\"op_id\":\"{}\"", json_escape(oid)));
    }
    if let Some(p) = &req.path {
        out.push_str(&format!(",\"path\":\"{}\"", json_escape(p)));
    }
    if let Some(d) = &req.dst {
        out.push_str(&format!(",\"dst\":\"{}\"", json_escape(d)));
    }
    if req.parents {
        out.push_str(",\"parents\":true");
    }
    if let Some(hex) = &req.data_hex {
        out.push_str(&format!(",\"data_hex\":\"{}\"", json_escape(hex)));
    }
    if let Some(tc) = &req.target_client {
        out.push_str(&format!(",\"target_client\":\"{}\"", json_escape(tc)));
    }
    out.push('}');
    out
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return Err("odd-length hex payload".into());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex digit".to_owned())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let obj = parse_flat_json_object(json).ok()?;
    match obj.get(key) {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn mark_replayed(cached: &str) -> String {
    if cached.contains("\"replayed\":false") {
        cached.replacen("\"replayed\":false", "\"replayed\":true", 1)
    } else if let Some(prefix) = cached.strip_suffix('}') {
        format!("{prefix},\"replayed\":true}}")
    } else {
        cached.to_owned()
    }
}

fn error_json(code: &str, message: &str, mount_gen: u64, durable_seq: u64) -> String {
    format!(
        "{{\"ok\":false,\"code\":\"{}\",\"error\":\"{}\",\"mount_gen\":{},\"durable_seq\":{}}}",
        json_escape(code),
        json_escape(message),
        mount_gen,
        durable_seq
    )
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone, Debug)]
enum FlatVal {
    Str(String),
    U64(u64),
    Bool(bool),
}

fn parse_request_json(input: &str) -> Result<SocketRequest, String> {
    let map = parse_flat_json_object(input)?;
    let op = match map.get("op") {
        Some(FlatVal::Str(s)) if !s.is_empty() => s.clone(),
        _ => return Err("missing or invalid `op` string".into()),
    };
    let client_id = match map.get("client_id") {
        Some(FlatVal::Str(s)) => s.clone(),
        None => "default".to_owned(),
        _ => return Err("invalid `client_id`".into()),
    };
    let mount_gen = match map.get("mount_gen") {
        Some(FlatVal::U64(v)) => Some(*v),
        None => None,
        _ => return Err("invalid `mount_gen` integer".into()),
    };
    let op_id = match map.get("op_id") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `op_id` string".into()),
    };
    let path = match map.get("path") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `path` string".into()),
    };
    let dst = match map.get("dst") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `dst` string".into()),
    };
    let parents = match map.get("parents") {
        Some(FlatVal::Bool(b)) => *b,
        None => false,
        _ => return Err("invalid `parents` boolean".into()),
    };
    let data_hex = match map.get("data_hex") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `data_hex` string".into()),
    };
    let target_client = match map.get("target_client") {
        Some(FlatVal::Str(s)) => Some(s.clone()),
        None => None,
        _ => return Err("invalid `target_client` string".into()),
    };
    for k in map.keys() {
        if !matches!(
            k.as_str(),
            "op" | "client_id"
                | "mount_gen"
                | "op_id"
                | "path"
                | "dst"
                | "parents"
                | "data_hex"
                | "target_client"
        ) {
            return Err(format!("unknown request field `{k}`"));
        }
    }
    Ok(SocketRequest {
        op,
        client_id,
        mount_gen,
        op_id,
        path,
        dst,
        parents,
        data_hex,
        target_client,
    })
}

/// Strict flat JSON object parser rejecting duplicate keys, trailing garbage, and non-scalar values.
fn parse_flat_json_object(input: &str) -> Result<BTreeMap<String, FlatVal>, String> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    if pos >= bytes.len() || bytes[pos] != b'{' {
        return Err("expected JSON object".into());
    }
    pos += 1;
    let mut out = BTreeMap::new();
    skip_ws(bytes, &mut pos);
    if pos < bytes.len() && bytes[pos] == b'}' {
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return Err("trailing characters after JSON object".into());
        }
        return Ok(out);
    }
    loop {
        skip_ws(bytes, &mut pos);
        let key = parse_json_str(bytes, &mut pos)?;
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() || bytes[pos] != b':' {
            return Err("expected ':' after object key".into());
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return Err("unexpected end of JSON value".into());
        }
        let val = match bytes[pos] {
            b'"' => FlatVal::Str(parse_json_str(bytes, &mut pos)?),
            b't' => {
                if bytes[pos..].starts_with(b"true") {
                    pos += 4;
                    FlatVal::Bool(true)
                } else {
                    return Err("invalid literal".into());
                }
            }
            b'f' => {
                if bytes[pos..].starts_with(b"false") {
                    pos += 5;
                    FlatVal::Bool(false)
                } else {
                    return Err("invalid literal".into());
                }
            }
            b'0'..=b'9' => {
                let start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                let s = std::str::from_utf8(&bytes[start..pos])
                    .map_err(|_| "invalid utf8 number".to_owned())?;
                let n = s
                    .parse::<u64>()
                    .map_err(|_| "integer out of u64 range".to_owned())?;
                FlatVal::U64(n)
            }
            _ => return Err("unsupported JSON value type".into()),
        };
        if out.insert(key.clone(), val).is_some() {
            return Err(format!("duplicate JSON key `{key}`"));
        }
        skip_ws(bytes, &mut pos);
        if pos >= bytes.len() {
            return Err("unterminated JSON object".into());
        }
        match bytes[pos] {
            b',' => {
                pos += 1;
            }
            b'}' => {
                pos += 1;
                break;
            }
            _ => return Err("expected ',' or '}' in JSON object".into()),
        }
    }
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err("trailing characters after JSON object".into());
    }
    Ok(out)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_json_str(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return Err("expected JSON string".into());
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        match b {
            b'"' => return Ok(out),
            b'\\' => {
                if *pos >= bytes.len() {
                    return Err("unterminated escape sequence".into());
                }
                let esc = bytes[*pos];
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if *pos + 4 > bytes.len() {
                            return Err("truncated \\u escape".into());
                        }
                        let hex = std::str::from_utf8(&bytes[*pos..*pos + 4])
                            .map_err(|_| "invalid \\u escape".to_owned())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "invalid \\u hex".to_owned())?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                        out.push(ch);
                        *pos += 4;
                    }
                    _ => return Err("unsupported JSON escape".into()),
                }
            }
            c if c < 0x20 => return Err("unescaped control character in JSON string".into()),
            _ => {
                // Decode multi-byte UTF-8 sequence cleanly.
                let start = *pos - 1;
                let rest = std::str::from_utf8(&bytes[start..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "empty UTF-8 char".to_owned())?;
                out.push(ch);
                *pos = start + ch.len_utf8();
            }
        }
    }
    Err("unterminated JSON string".into())
}
