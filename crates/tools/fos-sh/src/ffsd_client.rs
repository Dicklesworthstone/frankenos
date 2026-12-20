//! Standalone `std`-only Unix-domain-socket client for the live `ffsd serve` ext4 daemon
//! (`STO.05` + `RUN.01`, plan §18.6 & §32.1).
//!
//! Connects `fos-sh` directly to a process-isolated `ffsd serve` instance over a local Unix
//! socket without linking any service crate:
//! - discovers or verifies the pinned `mount_gen` at mount time (`FOS-INV-50`),
//! - sends explicit `mount_gen` fencing, `client_id` activation attribution, and unique
//!   monotonic `op_id` keys on every mutating operation,
//! - fails closed on `STALE_MOUNT_GEN`, `ACTIVATION_CANCELLED`, `IDEMPOTENCY_CONFLICT`,
//!   truncated replies, or protocol mismatches (Doctrine C8), and
//! - unifies local `--root-image` and remote `--ffsd-sock` roots behind [`Ext4Backend`].
#![forbid(unsafe_code)]

use crate::ext4_volume::{EntryKind, Ext4DirEntry, Ext4FsckReport, Ext4Stat, Ext4Volume};
use crate::plane_client::{JsonVal, parse_json};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Matches `ffsd::server::MAX_FRAME_BYTES` (16 MiB).
pub const MAX_FFSD_FRAME_BYTES: usize = 16 * 1024 * 1024;
const FFSD_IO_TIMEOUT: Duration = Duration::from_secs(30);
static NEXT_FFSD_OP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Live Unix-socket handle bound to one `ffsd serve` instance and pinned `mount_gen`.
#[derive(Clone, Debug)]
pub struct FfsdClient {
    sock_path: PathBuf,
    client_id: String,
    mount_gen: u64,
    op_seq: Arc<AtomicU64>,
}

/// Summary returned by `ffsd` `ping`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfsdPingInfo {
    pub mount_gen: u64,
    pub durable_seq: u64,
    pub blocks: u64,
}

/// Summary returned by `ffsd` `fsync`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfsdSyncInfo {
    pub mount_gen: u64,
    pub durable_seq: u64,
    pub valid: bool,
    pub free_blocks: u32,
    pub free_inodes: u32,
    pub files: usize,
    pub dirs: usize,
}

/// Registration receipt returned by `ffsd` `watch_register` (`STO.07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfsdWatchRegistration {
    pub mount_gen: u64,
    pub durable_seq: u64,
    pub watch_id: u64,
    pub path: String,
    pub recursive: bool,
    pub capacity: u64,
    pub head_seq: u64,
}

/// One sequenced change event delivered by `ffsd` `watch_poll` (`STO.07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfsdChangeEvent {
    pub seq: u64,
    pub mount_gen: u64,
    pub inode: u64,
    pub kind: String,
    pub path: Option<String>,
    pub old_path: Option<String>,
    pub new_path: Option<String>,
    pub content_digest: Option<String>,
}

/// Delivery payload returned by `ffsd` `watch_poll` (`STO.07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FfsdWatchDelivery {
    Events {
        head_seq: u64,
        remaining: u64,
        events: Vec<FfsdChangeEvent>,
    },
    RescanRequired {
        from_seq: u64,
        current_head_seq: u64,
        dropped_count: u64,
    },
}

/// Full reply returned by `ffsd` `watch_poll`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfsdWatchPoll {
    pub mount_gen: u64,
    pub durable_seq: u64,
    pub watch_id: u64,
    pub delivery: FfsdWatchDelivery,
}

/// Active exclusive subtree path lease on `ffsd serve` (`STO.14` / `FOS-INV-18`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FfsdLease {
    pub mount_gen: u64,
    pub durable_seq: u64,
    pub lease_id: u64,
    pub token: String,
    pub holder: String,
    pub path: String,
    pub reason: String,
}

impl FfsdClient {
    /// Connect to a live `ffsd serve` Unix socket, perform an authenticated `ping`, and pin
    /// the mount generation for all subsequent operations in this session.
    ///
    /// If `expected_mount_gen` is `Some(g)`, the server MUST match `g` or mount fails closed
    /// with `STALE_MOUNT_GEN`.
    pub fn connect(
        sock_path: PathBuf,
        client_id: String,
        expected_mount_gen: Option<u64>,
    ) -> Result<(Self, FfsdPingInfo), String> {
        if client_id.trim().is_empty() {
            return Err("BAD_REQUEST: ffsd client_id must be non-empty".into());
        }
        let mut fields = vec![
            ("op", JsonVal::s("ping")),
            ("client_id", JsonVal::s(&client_id)),
        ];
        if let Some(g) = expected_mount_gen {
            fields.push((
                "mount_gen",
                JsonVal::Int(i64::try_from(g).map_err(|_| "mount_gen overflow".to_string())?),
            ));
        }
        let reply = send_frame(&sock_path, &JsonVal::obj(fields))?;
        let got_op = reply
            .get("op")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd ping reply missing `op` field".to_string())?;
        if got_op != "ping" {
            return Err(format!(
                "PROTOCOL_MISMATCH: expected ffsd op `ping`, got `{got_op}`"
            ));
        }
        let mount_gen = json_u64(&reply, "mount_gen")?;
        if let Some(exp) = expected_mount_gen
            && mount_gen != exp
        {
            return Err(format!(
                "STALE_MOUNT_GEN: expected mount_gen={exp}, server reported {mount_gen}"
            ));
        }
        let durable_seq = json_u64(&reply, "durable_seq")?;
        let blocks = json_u64(&reply, "blocks")?;
        let client = Self {
            sock_path,
            client_id,
            mount_gen,
            op_seq: Arc::new(AtomicU64::new(1)),
        };
        Ok((
            client,
            FfsdPingInfo {
                mount_gen,
                durable_seq,
                blocks,
            },
        ))
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn mount_gen(&self) -> u64 {
        self.mount_gen
    }

    /// Derive a zone-scoped client activation on the same pinned `mount_gen` so a
    /// confined zone cannot access or release host watches or path leases (`FOS-INV-10`, `FOS-INV-50`).
    /// Shares `op_seq` with the parent client so repeated `fos zone exec` invocations never collide
    /// on `op_id` (`IDEMPOTENCY_CONFLICT`).
    pub fn with_scoped_client_id(&self, scope: &str) -> Self {
        Self {
            sock_path: self.sock_path.clone(),
            client_id: format!("{}:{scope}", self.client_id),
            mount_gen: self.mount_gen,
            op_seq: Arc::clone(&self.op_seq),
        }
    }

    fn next_op_id(&self, op: &str) -> String {
        let seq = NEXT_FFSD_OP_SEQ.fetch_add(1, Ordering::Relaxed);
        self.op_seq.store(seq, Ordering::Relaxed);
        format!("{}-{}-{op}-{seq}", self.client_id, std::process::id())
    }

    fn base_fields(
        &self,
        op: &str,
        mutating: bool,
    ) -> Result<Vec<(&'static str, JsonVal)>, String> {
        let mut fields = vec![
            ("op", JsonVal::s(op)),
            ("client_id", JsonVal::s(&self.client_id)),
            (
                "mount_gen",
                JsonVal::Int(
                    i64::try_from(self.mount_gen).map_err(|_| "mount_gen overflow".to_string())?,
                ),
            ),
        ];
        if mutating {
            fields.push(("op_id", JsonVal::s(&self.next_op_id(op))));
        }
        Ok(fields)
    }

    fn call_checked(&self, expected_op: &str, payload: &JsonVal) -> Result<JsonVal, String> {
        let reply = send_frame(&self.sock_path, payload)?;
        let got_op = reply
            .get("op")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd reply missing `op` field".to_string())?;
        if got_op != expected_op {
            return Err(format!(
                "PROTOCOL_MISMATCH: expected ffsd op `{expected_op}`, got `{got_op}`"
            ));
        }
        let got_gen = json_u64(&reply, "mount_gen")?;
        if got_gen != self.mount_gen {
            return Err(format!(
                "STALE_MOUNT_GEN: pinned mount_gen={}, server replied {got_gen}",
                self.mount_gen
            ));
        }
        Ok(reply)
    }

    pub fn ping(&self) -> Result<FfsdPingInfo, String> {
        let fields = self.base_fields("ping", false)?;
        let reply = self.call_checked("ping", &JsonVal::obj(fields))?;
        Ok(FfsdPingInfo {
            mount_gen: json_u64(&reply, "mount_gen")?,
            durable_seq: json_u64(&reply, "durable_seq")?,
            blocks: json_u64(&reply, "blocks")?,
        })
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, String> {
        let mut fields = self.base_fields("cat", false)?;
        fields.push(("path", JsonVal::s(path)));
        let reply = self.call_checked("cat", &JsonVal::obj(fields))?;
        let hex = reply
            .get("data_hex")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd cat reply missing `data_hex`".to_string())?;
        decode_hex(hex)
    }

    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<u32, String> {
        let mut fields = self.base_fields("write", true)?;
        fields.push(("path", JsonVal::s(path)));
        fields.push(("data_hex", JsonVal::s(&encode_hex(data))));
        let reply = self.call_checked("write", &JsonVal::obj(fields))?;
        json_u32(&reply, "ino")
    }

    pub fn append_file(&self, path: &str, data: &[u8]) -> Result<u32, String> {
        let mut fields = self.base_fields("append", true)?;
        fields.push(("path", JsonVal::s(path)));
        fields.push(("data_hex", JsonVal::s(&encode_hex(data))));
        let reply = self.call_checked("append", &JsonVal::obj(fields))?;
        json_u32(&reply, "ino")
    }

    pub fn mkdir(&self, path: &str) -> Result<u32, String> {
        let mut fields = self.base_fields("mkdir", true)?;
        fields.push(("path", JsonVal::s(path)));
        let reply = self.call_checked("mkdir", &JsonVal::obj(fields))?;
        json_u32(&reply, "ino")
    }

    pub fn mkdir_p(&self, path: &str) -> Result<u32, String> {
        let mut fields = self.base_fields("mkdir", true)?;
        fields.push(("path", JsonVal::s(path)));
        fields.push(("parents", JsonVal::Bool(true)));
        let reply = self.call_checked("mkdir", &JsonVal::obj(fields))?;
        json_u32(&reply, "ino")
    }

    pub fn unlink(&self, path: &str) -> Result<(), String> {
        let mut fields = self.base_fields("rm", true)?;
        fields.push(("path", JsonVal::s(path)));
        let _ = self.call_checked("rm", &JsonVal::obj(fields))?;
        Ok(())
    }

    pub fn rmdir(&self, path: &str) -> Result<(), String> {
        let mut fields = self.base_fields("rmdir", true)?;
        fields.push(("path", JsonVal::s(path)));
        let _ = self.call_checked("rmdir", &JsonVal::obj(fields))?;
        Ok(())
    }

    pub fn rename(&self, src: &str, dst: &str) -> Result<(), String> {
        let mut fields = self.base_fields("mv", true)?;
        fields.push(("path", JsonVal::s(src)));
        fields.push(("dst", JsonVal::s(dst)));
        let _ = self.call_checked("mv", &JsonVal::obj(fields))?;
        Ok(())
    }

    pub fn stat(&self, path: &str) -> Result<Ext4Stat, String> {
        let mut fields = self.base_fields("stat", false)?;
        fields.push(("path", JsonVal::s(path)));
        let reply = self.call_checked("stat", &JsonVal::obj(fields))?;
        let kind = match reply.get("kind").and_then(JsonVal::as_str) {
            Some("dir") => EntryKind::Directory,
            Some("file") => EntryKind::File,
            other => return Err(format!("ffsd stat returned unknown kind {other:?}")),
        };
        Ok(Ext4Stat {
            ino: json_u32(&reply, "ino")?,
            kind,
            mode: json_u16(&reply, "mode")?,
            size: json_u64(&reply, "size")?,
            links: json_u16(&reply, "links")?,
            blocks_512: json_u32(&reply, "blocks_512")?,
            extent_count: json_u16(&reply, "extents")?,
        })
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, String> {
        let mut fields = self.base_fields("ls", false)?;
        fields.push(("path", JsonVal::s(path)));
        let reply = self.call_checked("ls", &JsonVal::obj(fields))?;
        let arr = reply
            .get("entries")
            .and_then(JsonVal::as_array)
            .ok_or_else(|| "ffsd ls reply missing `entries` array".to_string())?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let kind = match item.get("kind").and_then(JsonVal::as_str) {
                Some("dir") => EntryKind::Directory,
                Some("file") => EntryKind::File,
                other => return Err(format!("ffsd ls entry has unknown kind {other:?}")),
            };
            let name = item
                .get("name")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| "ffsd ls entry missing `name`".to_string())?
                .to_string();
            if name.is_empty() || name.contains('/') || name.contains('\0') {
                return Err(format!("ffsd ls entry has invalid name `{name}`"));
            }
            out.push(Ext4DirEntry {
                ino: json_u32(item, "ino")?,
                kind,
                name,
            });
        }
        Ok(out)
    }

    pub fn fsck_validate(&self) -> Result<(Ext4FsckReport, u64), String> {
        let fields = self.base_fields("check", false)?;
        let reply = self.call_checked("check", &JsonVal::obj(fields))?;
        let valid = reply
            .get("valid")
            .and_then(JsonVal::as_bool)
            .ok_or_else(|| "ffsd check reply missing `valid`".to_string())?;
        let label = reply
            .get("label")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd check reply missing `label`".to_string())?
            .to_string();
        let report = Ext4FsckReport {
            volume_name: label,
            block_count: json_u32(&reply, "blocks")?,
            inode_count: json_u32(&reply, "inodes")?,
            free_blocks: json_u32(&reply, "free_blocks")?,
            free_inodes: json_u32(&reply, "free_inodes")?,
            used_dirs: json_u16(&reply, "used_dirs")?,
            reachable_files: usize::try_from(json_u64(&reply, "files")?)
                .map_err(|_| "files overflow".to_string())?,
            reachable_dirs: usize::try_from(json_u64(&reply, "dirs")?)
                .map_err(|_| "dirs overflow".to_string())?,
            valid,
        };
        let durable_seq = json_u64(&reply, "durable_seq")?;
        Ok((report, durable_seq))
    }

    pub fn sync(&self) -> Result<FfsdSyncInfo, String> {
        let fields = self.base_fields("fsync", false)?;
        let reply = self.call_checked("fsync", &JsonVal::obj(fields))?;
        Ok(FfsdSyncInfo {
            mount_gen: json_u64(&reply, "mount_gen")?,
            durable_seq: json_u64(&reply, "durable_seq")?,
            valid: reply
                .get("valid")
                .and_then(JsonVal::as_bool)
                .ok_or_else(|| "ffsd fsync reply missing `valid`".to_string())?,
            free_blocks: json_u32(&reply, "free_blocks")?,
            free_inodes: json_u32(&reply, "free_inodes")?,
            files: usize::try_from(json_u64(&reply, "files")?)
                .map_err(|_| "files overflow".to_string())?,
            dirs: usize::try_from(json_u64(&reply, "dirs")?)
                .map_err(|_| "dirs overflow".to_string())?,
        })
    }

    pub fn watch_register(
        &self,
        path: &str,
        recursive: bool,
        capacity: Option<u64>,
    ) -> Result<FfsdWatchRegistration, String> {
        let mut fields = self.base_fields("watch_register", false)?;
        fields.push(("path", JsonVal::s(path)));
        if recursive {
            fields.push(("recursive", JsonVal::Bool(true)));
        }
        if let Some(cap) = capacity {
            fields.push((
                "capacity",
                JsonVal::Int(i64::try_from(cap).map_err(|_| "capacity overflow".to_string())?),
            ));
        }
        let reply = self.call_checked("watch_register", &JsonVal::obj(fields))?;
        let norm_path = reply
            .get("path")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd watch_register reply missing `path`".to_string())?
            .to_string();
        let rec = reply
            .get("recursive")
            .and_then(JsonVal::as_bool)
            .ok_or_else(|| "ffsd watch_register reply missing `recursive`".to_string())?;
        Ok(FfsdWatchRegistration {
            mount_gen: json_u64(&reply, "mount_gen")?,
            durable_seq: json_u64(&reply, "durable_seq")?,
            watch_id: json_u64(&reply, "watch_id")?,
            path: norm_path,
            recursive: rec,
            capacity: json_u64(&reply, "capacity")?,
            head_seq: json_u64(&reply, "head_seq")?,
        })
    }

    pub fn watch_poll(
        &self,
        watch_id: u64,
        max_events: Option<u64>,
    ) -> Result<FfsdWatchPoll, String> {
        let mut fields = self.base_fields("watch_poll", false)?;
        fields.push((
            "watch_id",
            JsonVal::Int(i64::try_from(watch_id).map_err(|_| "watch_id overflow".to_string())?),
        ));
        if let Some(limit) = max_events {
            fields.push((
                "max_events",
                JsonVal::Int(i64::try_from(limit).map_err(|_| "max_events overflow".to_string())?),
            ));
        }
        let reply = self.call_checked("watch_poll", &JsonVal::obj(fields))?;
        let got_wid = json_u64(&reply, "watch_id")?;
        if got_wid != watch_id {
            return Err(format!(
                "PROTOCOL_MISMATCH: expected watch_id={watch_id}, got {got_wid}"
            ));
        }
        let mode = reply
            .get("delivery")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd watch_poll reply missing `delivery`".to_string())?;
        let delivery = match mode {
            "rescan_required" => FfsdWatchDelivery::RescanRequired {
                from_seq: json_u64(&reply, "from_seq")?,
                current_head_seq: json_u64(&reply, "current_head_seq")?,
                dropped_count: json_u64(&reply, "dropped_count")?,
            },
            "events" => {
                let arr = reply
                    .get("events")
                    .and_then(JsonVal::as_array)
                    .ok_or_else(|| "ffsd watch_poll reply missing `events` array".to_string())?;
                let mut events = Vec::with_capacity(arr.len());
                for item in arr {
                    let ev_gen = json_u64(item, "mount_gen")?;
                    if ev_gen != self.mount_gen {
                        return Err(format!(
                            "STALE_MOUNT_GEN: watch event mount_gen={ev_gen} != pinned {}",
                            self.mount_gen
                        ));
                    }
                    let kind = item
                        .get("kind")
                        .and_then(JsonVal::as_str)
                        .ok_or_else(|| "ffsd change event missing `kind`".to_string())?
                        .to_string();
                    events.push(FfsdChangeEvent {
                        seq: json_u64(item, "seq")?,
                        mount_gen: ev_gen,
                        inode: json_u64(item, "inode")?,
                        kind,
                        path: item
                            .get("path")
                            .and_then(JsonVal::as_str)
                            .map(str::to_owned),
                        old_path: item
                            .get("old_path")
                            .and_then(JsonVal::as_str)
                            .map(str::to_owned),
                        new_path: item
                            .get("new_path")
                            .and_then(JsonVal::as_str)
                            .map(str::to_owned),
                        content_digest: item
                            .get("content_digest")
                            .and_then(JsonVal::as_str)
                            .map(str::to_owned),
                    });
                }
                FfsdWatchDelivery::Events {
                    head_seq: json_u64(&reply, "head_seq")?,
                    remaining: json_u64(&reply, "remaining")?,
                    events,
                }
            }
            other => {
                return Err(format!(
                    "ffsd watch_poll returned unknown delivery `{other}`"
                ));
            }
        };
        Ok(FfsdWatchPoll {
            mount_gen: json_u64(&reply, "mount_gen")?,
            durable_seq: json_u64(&reply, "durable_seq")?,
            watch_id: got_wid,
            delivery,
        })
    }

    pub fn watch_close(&self, watch_id: u64) -> Result<(), String> {
        let mut fields = self.base_fields("watch_close", false)?;
        fields.push((
            "watch_id",
            JsonVal::Int(i64::try_from(watch_id).map_err(|_| "watch_id overflow".to_string())?),
        ));
        let reply = self.call_checked("watch_close", &JsonVal::obj(fields))?;
        let got_wid = json_u64(&reply, "watch_id")?;
        if got_wid != watch_id {
            return Err(format!(
                "PROTOCOL_MISMATCH: watch_close expected watch_id={watch_id}, got {got_wid}"
            ));
        }
        if reply.get("closed").and_then(JsonVal::as_bool) != Some(true) {
            return Err("PROTOCOL_MISMATCH: watch_close missing closed=true".into());
        }
        Ok(())
    }

    pub fn lease_acquire(&self, path: &str, reason: Option<&str>) -> Result<FfsdLease, String> {
        let mut fields = self.base_fields("lease_acquire", true)?;
        fields.push(("path", JsonVal::s(path)));
        if let Some(r) = reason {
            fields.push(("reason", JsonVal::s(r)));
        }
        let reply = self.call_checked("lease_acquire", &JsonVal::obj(fields))?;
        let token = reply
            .get("token")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd lease_acquire reply missing `token`".to_string())?
            .to_string();
        let holder = reply
            .get("holder")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd lease_acquire reply missing `holder`".to_string())?
            .to_string();
        if holder != self.client_id {
            return Err(format!(
                "PROTOCOL_MISMATCH: lease_acquire holder `{holder}` != client `{}`",
                self.client_id
            ));
        }
        let norm_path = reply
            .get("path")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "ffsd lease_acquire reply missing `path`".to_string())?
            .to_string();
        let rsn = reply
            .get("reason")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        Ok(FfsdLease {
            mount_gen: json_u64(&reply, "mount_gen")?,
            durable_seq: json_u64(&reply, "durable_seq")?,
            lease_id: json_u64(&reply, "lease_id")?,
            token,
            holder,
            path: norm_path,
            reason: rsn,
        })
    }

    pub fn lease_release(&self, lease_id: u64) -> Result<(), String> {
        let mut fields = self.base_fields("lease_release", false)?;
        fields.push((
            "lease_id",
            JsonVal::Int(i64::try_from(lease_id).map_err(|_| "lease_id overflow".to_string())?),
        ));
        let reply = self.call_checked("lease_release", &JsonVal::obj(fields))?;
        let got_lid = json_u64(&reply, "lease_id")?;
        if got_lid != lease_id {
            return Err(format!(
                "PROTOCOL_MISMATCH: lease_release expected lease_id={lease_id}, got {got_lid}"
            ));
        }
        if reply.get("released").and_then(JsonVal::as_bool) != Some(true) {
            return Err("PROTOCOL_MISMATCH: lease_release missing released=true".into());
        }
        Ok(())
    }

    pub fn lease_list(&self, path: Option<&str>) -> Result<Vec<FfsdLease>, String> {
        let mut fields = self.base_fields("lease_list", false)?;
        if let Some(p) = path {
            fields.push(("path", JsonVal::s(p)));
        }
        let reply = self.call_checked("lease_list", &JsonVal::obj(fields))?;
        let mount_gen = json_u64(&reply, "mount_gen")?;
        let durable_seq = json_u64(&reply, "durable_seq")?;
        let arr = reply
            .get("leases")
            .and_then(JsonVal::as_array)
            .ok_or_else(|| "ffsd lease_list reply missing `leases` array".to_string())?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let token = item
                .get("token")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| "ffsd lease entry missing `token`".to_string())?
                .to_string();
            let holder = item
                .get("holder")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| "ffsd lease entry missing `holder`".to_string())?
                .to_string();
            let norm_path = item
                .get("path")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| "ffsd lease entry missing `path`".to_string())?
                .to_string();
            let reason = item
                .get("reason")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .to_string();
            out.push(FfsdLease {
                mount_gen,
                durable_seq,
                lease_id: json_u64(item, "lease_id")?,
                token,
                holder,
                path: norm_path,
                reason,
            });
        }
        Ok(out)
    }

    pub fn cancel_client(&self, target_client: &str) -> Result<(), String> {
        let mut fields = self.base_fields("cancel_client", false)?;
        fields.push(("target_client", JsonVal::s(target_client)));
        let _ = self.call_checked("cancel_client", &JsonVal::obj(fields))?;
        Ok(())
    }

    pub fn shutdown(&self) -> Result<(), String> {
        let fields = self.base_fields("shutdown", false)?;
        let _ = self.call_checked("shutdown", &JsonVal::obj(fields))?;
        Ok(())
    }
}

/// Unified ext4 root handle allowing every `fos-sh` builtin, redirect, service persistence
/// store, and confined zone operation to run identically against either a local `--root-image`
/// or a live process-isolated `ffsd serve` Unix socket (`--ffsd-sock`).
pub enum Ext4Backend {
    ImageFile(Ext4Volume),
    FfsdSocket(FfsdClient),
}

impl Ext4Backend {
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, String> {
        match self {
            Self::ImageFile(v) => v.read_file(path),
            Self::FfsdSocket(c) => c.read_file(path),
        }
    }

    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<u32, String> {
        match self {
            Self::ImageFile(v) => v.write_file(path, data),
            Self::FfsdSocket(c) => c.write_file(path, data),
        }
    }

    pub fn append_file(&mut self, path: &str, data: &[u8]) -> Result<u32, String> {
        match self {
            Self::ImageFile(v) => v.append_file(path, data),
            Self::FfsdSocket(c) => c.append_file(path, data),
        }
    }

    pub fn mkdir(&mut self, path: &str) -> Result<u32, String> {
        match self {
            Self::ImageFile(v) => v.mkdir(path),
            Self::FfsdSocket(c) => c.mkdir(path),
        }
    }

    pub fn mkdir_p(&mut self, path: &str) -> Result<u32, String> {
        match self {
            Self::ImageFile(v) => v.mkdir_p(path),
            Self::FfsdSocket(c) => c.mkdir_p(path),
        }
    }

    pub fn unlink(&mut self, path: &str) -> Result<(), String> {
        match self {
            Self::ImageFile(v) => v.unlink(path),
            Self::FfsdSocket(c) => c.unlink(path),
        }
    }

    pub fn rmdir(&mut self, path: &str) -> Result<(), String> {
        match self {
            Self::ImageFile(v) => v.rmdir(path),
            Self::FfsdSocket(c) => c.rmdir(path),
        }
    }

    pub fn rename(&mut self, src: &str, dst: &str) -> Result<(), String> {
        match self {
            Self::ImageFile(v) => v.rename(src, dst),
            Self::FfsdSocket(c) => c.rename(src, dst),
        }
    }

    pub fn stat(&self, path: &str) -> Result<Ext4Stat, String> {
        match self {
            Self::ImageFile(v) => v.stat(path),
            Self::FfsdSocket(c) => c.stat(path),
        }
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<Ext4DirEntry>, String> {
        match self {
            Self::ImageFile(v) => v.list_dir(path),
            Self::FfsdSocket(c) => c.list_dir(path),
        }
    }

    pub fn fsck_validate(&self) -> Result<Ext4FsckReport, String> {
        match self {
            Self::ImageFile(v) => v.fsck_validate(),
            Self::FfsdSocket(c) => c.fsck_validate().map(|(rep, _)| rep),
        }
    }
}

fn send_frame(sock_path: &Path, payload: &JsonVal) -> Result<JsonVal, String> {
    let encoded = payload.to_json_string();
    if encoded.len() + 1 > MAX_FFSD_FRAME_BYTES {
        return Err("FRAME_TOO_LARGE: request exceeds 16 MiB ffsd limit".into());
    }
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("FFSD_UNAVAILABLE: connect {}: {e}", sock_path.display()))?;
    let _ = stream.set_read_timeout(Some(FFSD_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(FFSD_IO_TIMEOUT));
    stream
        .write_all(encoded.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("FFSD_IO_ERROR: write failed: {e}"))?;

    let mut reader = BufReader::new(stream.take((MAX_FFSD_FRAME_BYTES as u64) + 1));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("FFSD_IO_ERROR: read failed: {e}"))?;
    if n > MAX_FFSD_FRAME_BYTES {
        return Err("FRAME_TOO_LARGE: ffsd reply exceeded 16 MiB limit".into());
    }
    if n == 0 || !line.ends_with('\n') {
        return Err("FFSD_IO_ERROR: server closed connection without complete reply".into());
    }
    let parsed = parse_json(line.trim())
        .map_err(|e| format!("PROTOCOL_ERROR: malformed ffsd JSON reply: {e}"))?;
    match parsed.get("ok").and_then(JsonVal::as_bool) {
        Some(true) => Ok(parsed),
        Some(false) => {
            let code = parsed
                .get("code")
                .and_then(JsonVal::as_str)
                .unwrap_or("FFSD_ERROR");
            let msg = parsed
                .get("message")
                .or_else(|| parsed.get("error"))
                .and_then(JsonVal::as_str)
                .unwrap_or("ffsd operation refused");
            Err(format!("{code}: {msg}"))
        }
        None => Err("PROTOCOL_ERROR: ffsd reply missing boolean `ok` field".into()),
    }
}

fn json_u64(obj: &JsonVal, key: &str) -> Result<u64, String> {
    let v = obj
        .get(key)
        .and_then(JsonVal::as_i64)
        .ok_or_else(|| format!("ffsd reply missing integer `{key}`"))?;
    u64::try_from(v).map_err(|_| format!("ffsd reply negative `{key}`: {v}"))
}

fn json_u32(obj: &JsonVal, key: &str) -> Result<u32, String> {
    let v = json_u64(obj, key)?;
    u32::try_from(v).map_err(|_| format!("ffsd reply `{key}` exceeds u32: {v}"))
}

fn json_u16(obj: &JsonVal, key: &str) -> Result<u16, String> {
    let v = json_u64(obj, key)?;
    u16::try_from(v).map_err(|_| format!("ffsd reply `{key}` exceeds u16: {v}"))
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
        return Err("PROTOCOL_ERROR: odd-length hex payload from ffsd".into());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_b, lo_b] in pairs {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("PROTOCOL_ERROR: invalid hex byte 0x{b:02x}")),
    }
}
