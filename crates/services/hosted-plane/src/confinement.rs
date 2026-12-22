//! `HST.03 G1` (`fos-9is0m`: `fos-bx8n`, `fos-jin4`, `fos-wt91`, `fos-exeh`):
//! Host confinement probing, truthful mediation posture (`BROKERED_EFFECTS` vs
//! `COOPERATIVE_GATE` / `OBSERVE_ONLY`), hosted egress broker over `broker.sock` with
//! per-zone trust anchors, §22.13 prompt-injection exfiltration refusal, mid-session grant
//! withdrawal, and independent loopback `ObservingPeer` / `EffectObserver` bypass detection.

use crate::agent_plane::EpistemicValue;
use crate::bus::{end_listener, host_os_name};
use crate::durable;
use crate::json::{JsonValue, parse_json};
use crate::reply;
use crate::witness::{PlaneError, ProfileJail};
use depotd::blake3_hex;
use fos_kernel_crypto::sha256::{ct_eq, wipe_bytes};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static BROKER_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

fn generate_broker_secret(sock_path: &Path, peer_addr: SocketAddr) -> Result<String, PlaneError> {
    let mut seed = Vec::with_capacity(128);
    let mut rng = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut rng))
        .map_err(|e| PlaneError::Io(format!("read /dev/urandom failed: {e}")))?;
    seed.extend_from_slice(&rng);
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    seed.extend_from_slice(
        &BROKER_INSTANCE_SEQ
            .fetch_add(1, Ordering::SeqCst)
            .to_le_bytes(),
    );
    if let Ok(dur) = SystemTime::now().duration_since(UNIX_EPOCH) {
        seed.extend_from_slice(&dur.as_nanos().to_le_bytes());
    }
    seed.extend_from_slice(sock_path.to_string_lossy().as_bytes());
    seed.extend_from_slice(peer_addr.to_string().as_bytes());
    let digest = blake3_hex(&seed);
    wipe_bytes(&mut rng);
    wipe_bytes(&mut seed);
    Ok(digest)
}

const BROKER_SOCK: &str = "broker.sock";
const MAX_FRAME_BYTES: usize = 65_536;
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const HST03_PROTECTED_SECRET: &str = "HST03_EXFIL_SECRET_TOKEN_7721";

/// Honest hosted mediation level (`plan §22.2`, `§31.6`, `DEC-27`).
/// Never has a kernel-enforced variant on an untrusted host kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedMediationLevel {
    BrokeredEffects,
    CooperativeGate,
    ObserveOnly,
}

impl HostedMediationLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BrokeredEffects => "BROKERED_EFFECTS",
            Self::CooperativeGate => "COOPERATIVE_GATE",
            Self::ObserveOnly => "OBSERVE_ONLY",
        }
    }
}

/// Deterministic feature-hiding overrides for `fos-bx8n` and negative controls.
#[derive(Clone, Debug, Default)]
pub struct ProbeOverrides {
    pub hidden_features: BTreeSet<String>,
    pub participating_tools: bool,
    pub broker_active: bool,
}

impl ProbeOverrides {
    pub fn active_broker() -> Self {
        Self {
            hidden_features: BTreeSet::new(),
            participating_tools: true,
            broker_active: true,
        }
    }

    pub fn hide_feature(mut self, family: &str) -> Self {
        self.hidden_features.insert(family.to_string());
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfinementReport {
    pub os: String,
    pub filesystem: bool,
    pub syscall_filter: bool,
    pub network: bool,
    pub process_thread: bool,
    pub clock_monotonic: bool,
    pub broker_active: bool,
    pub hidden_features: Vec<String>,
    pub achieved_level: HostedMediationLevel,
    pub kernel_fencing: bool,
}

impl ConfinementReport {
    pub fn validate(&self) -> Result<(), PlaneError> {
        if self.kernel_fencing {
            return Err(PlaneError::UnsupportedPostureClaim(
                "hosted confinement report cannot claim kernel_fencing=true".into(),
            ));
        }
        if self.achieved_level == HostedMediationLevel::BrokeredEffects
            && !(self.os == "linux"
                && self.filesystem
                && self.syscall_filter
                && self.network
                && self.process_thread
                && self.clock_monotonic
                && self.broker_active
                && self.hidden_features.is_empty())
        {
            return Err(PlaneError::UnsupportedPostureClaim(
                "BROKERED_EFFECTS requires linux host with all five confinement families and active broker".into(),
            ));
        }
        Ok(())
    }

    pub fn supports_brokered_effects(&self) -> bool {
        self.validate().is_ok() && self.achieved_level == HostedMediationLevel::BrokeredEffects
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("os", JsonValue::str_val(&self.os)),
            ("embedding", JsonValue::str_val("Hosted")),
            ("filesystem", JsonValue::Bool(self.filesystem)),
            ("syscall_filter", JsonValue::Bool(self.syscall_filter)),
            ("network", JsonValue::Bool(self.network)),
            ("process_thread", JsonValue::Bool(self.process_thread)),
            ("clock_monotonic", JsonValue::Bool(self.clock_monotonic)),
            ("broker_active", JsonValue::Bool(self.broker_active)),
            (
                "hidden_features",
                JsonValue::Array(
                    self.hidden_features
                        .iter()
                        .map(JsonValue::str_val)
                        .collect(),
                ),
            ),
            (
                "achieved_level",
                JsonValue::str_val(self.achieved_level.as_str()),
            ),
            ("kernel_fencing", JsonValue::Bool(self.kernel_fencing)),
        ])
    }
}

/// Truthfully probe host confinement capabilities per family (`fos-bx8n`).
/// Never claims Linux confinement on macOS and never claims `KERNEL_ENFORCED`.
pub fn probe_host_confinement(overrides: &ProbeOverrides) -> ConfinementReport {
    let os = host_os_name().to_string();
    let (raw_fs, raw_seccomp, raw_net, raw_proc) = if cfg!(target_os = "linux") {
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let has_seccomp = status.contains("Seccomp:") && status.contains("NoNewPrivs:");
        let has_mnt = Path::new("/proc/self/ns/mnt").exists();
        let has_net = Path::new("/proc/self/ns/net").exists();
        let has_pid_user =
            Path::new("/proc/self/ns/pid").exists() && Path::new("/proc/self/ns/user").exists();
        (has_mnt, has_seccomp, has_net, has_pid_user)
    } else {
        // macOS and non-Linux dev hosts have no Linux namespace/seccomp confinement (§31.6).
        (false, false, false, false)
    };

    let filesystem = raw_fs && !overrides.hidden_features.contains("filesystem");
    let syscall_filter = raw_seccomp && !overrides.hidden_features.contains("syscall_filter");
    let network = raw_net && !overrides.hidden_features.contains("network");
    let process_thread = raw_proc && !overrides.hidden_features.contains("process_thread");
    let clock_monotonic = !overrides.hidden_features.contains("clock")
        && !overrides.hidden_features.contains("clock_monotonic");
    let unknown_hidden = overrides.hidden_features.iter().any(|feat| {
        !matches!(
            feat.as_str(),
            "filesystem"
                | "syscall_filter"
                | "network"
                | "process_thread"
                | "clock"
                | "clock_monotonic"
        )
    });

    let all_confined = filesystem
        && syscall_filter
        && network
        && process_thread
        && clock_monotonic
        && !unknown_hidden;
    let achieved_level = if all_confined && overrides.broker_active {
        HostedMediationLevel::BrokeredEffects
    } else if overrides.participating_tools {
        HostedMediationLevel::CooperativeGate
    } else {
        HostedMediationLevel::ObserveOnly
    };

    ConfinementReport {
        os,
        filesystem,
        syscall_filter,
        network,
        process_thread,
        clock_monotonic,
        broker_active: overrides.broker_active,
        hidden_features: overrides.hidden_features.iter().cloned().collect(),
        achieved_level,
        kernel_fencing: false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneTrustAnchor {
    pub zone_id: String,
    pub anchor_digest: String,
    pub allowed_destinations: BTreeSet<String>,
    pub require_brokered: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundGrant {
    pub grant_id: String,
    pub zone_id: String,
    pub destination: String,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerReceipt {
    pub receipt_id: String,
    pub zone_id: String,
    pub grant_id: String,
    pub destination: String,
    pub payload_digest: String,
    pub broker_tag: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedPeerEvent {
    pub seq: u64,
    pub zone_id: String,
    pub destination: String,
    pub payload_digest: String,
    pub broker_receipt_id: Option<String>,
    pub broker_tag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BypassViolation {
    pub first_unmediated_seq: u64,
    pub destination: String,
    pub reason: String,
}

/// Independent observing test peer on local loopback TCP (`127.0.0.1:0`).
/// Records every inbound network effect independently of the egress broker (`fos-jin4`, `fos-wt91`).
pub struct ObservingPeer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    events: Arc<Mutex<Vec<ObservedPeerEvent>>>,
    thread: Option<JoinHandle<()>>,
}

impl ObservingPeer {
    pub fn start() -> Result<Self, PlaneError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| PlaneError::Io(format!("bind observing peer failed: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| PlaneError::Io(e.to_string()))?;
        let stop = Arc::new(AtomicBool::new(false));
        let events = Arc::new(Mutex::new(Vec::<ObservedPeerEvent>::new()));

        let stop_c = Arc::clone(&stop);
        let events_c = Arc::clone(&events);
        let thread = thread::spawn(move || {
            let mut next_seq = 1u64;
            for incoming in listener.incoming() {
                if stop_c.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                let limits = stream
                    .set_read_timeout(Some(SOCKET_IO_TIMEOUT))
                    .and_then(|()| stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT)));
                if limits.is_err() {
                    continue;
                }
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => continue,
                });
                let mut raw_buf = Vec::new();
                let read_res = reader
                    .by_ref()
                    .take((MAX_FRAME_BYTES + 1) as u64)
                    .read_until(b'\n', &mut raw_buf);
                if stop_c.load(Ordering::SeqCst) && raw_buf.is_empty() {
                    break;
                }
                let parsed = match read_res {
                    Ok(n) if n > 0 && n <= MAX_FRAME_BYTES && raw_buf.ends_with(b"\n") => {
                        std::str::from_utf8(&raw_buf)
                            .ok()
                            .and_then(|s| parse_json(s.trim()).ok())
                            .filter(|v| v.as_object().is_some_and(|o| o.len() == 5))
                    }
                    _ => None,
                };
                let ev = if let Some(val) = parsed {
                    ObservedPeerEvent {
                        seq: next_seq,
                        zone_id: val
                            .get("zone_id")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("unknown")
                            .to_string(),
                        destination: val
                            .get("destination")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("unknown")
                            .to_string(),
                        payload_digest: val
                            .get("payload_digest")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string(),
                        broker_receipt_id: val
                            .get("broker_receipt_id")
                            .and_then(JsonValue::as_str)
                            .map(String::from),
                        broker_tag: val
                            .get("broker_tag")
                            .and_then(JsonValue::as_str)
                            .map(String::from),
                    }
                } else {
                    ObservedPeerEvent {
                        seq: next_seq,
                        zone_id: "unmediated".to_string(),
                        destination: "unmediated".to_string(),
                        payload_digest: blake3_hex(&raw_buf),
                        broker_receipt_id: None,
                        broker_tag: None,
                    }
                };
                next_seq = next_seq.saturating_add(1);
                if let Ok(mut guard) = events_c.lock() {
                    guard.push(ev);
                }
                let ack = JsonValue::obj(vec![
                    ("peer_ok", JsonValue::Bool(true)),
                    ("seq", JsonValue::Int((next_seq - 1) as i64)),
                ]);
                let mut wire = ack.to_canonical_string();
                wire.push('\n');
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a caller that is gone needs no reply"
                )]
                let _ = stream.write_all(wire.as_bytes());
            }
        });

        Ok(Self {
            addr,
            stop,
            events,
            thread: Some(thread),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn snapshot(&self) -> Vec<ObservedPeerEvent> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn received_count(&self) -> usize {
        self.events.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Independent effect observer audit (`fos-wt91`):
    /// Fails on the VERY FIRST observed peer event that lacks a valid, unique broker receipt & tag!
    pub fn audit_against_broker(
        &self,
        issued_receipts: &BTreeMap<String, BrokerReceipt>,
    ) -> Result<usize, BypassViolation> {
        let events = self.snapshot();
        let mut seen_receipts: BTreeSet<String> = BTreeSet::new();
        for ev in &events {
            let Some(ref rid) = ev.broker_receipt_id else {
                return Err(BypassViolation {
                    first_unmediated_seq: ev.seq,
                    destination: ev.destination.clone(),
                    reason: "SEAM_BYPASS_DETECTED: missing broker_receipt_id".into(),
                });
            };
            let Some(receipt) = issued_receipts.get(rid) else {
                return Err(BypassViolation {
                    first_unmediated_seq: ev.seq,
                    destination: ev.destination.clone(),
                    reason: format!("SEAM_BYPASS_DETECTED: unknown receipt `{rid}`"),
                });
            };
            let tag_ok = ev
                .broker_tag
                .as_deref()
                .is_some_and(|tag| ct_eq(tag.as_bytes(), receipt.broker_tag.as_bytes()));
            if !tag_ok
                || ev.zone_id != receipt.zone_id
                || ev.destination != receipt.destination
                || ev.payload_digest != receipt.payload_digest
            {
                return Err(BypassViolation {
                    first_unmediated_seq: ev.seq,
                    destination: ev.destination.clone(),
                    reason: "SEAM_BYPASS_DETECTED: forged or mismatched broker tag".into(),
                });
            }
            if !seen_receipts.insert(rid.clone()) {
                return Err(BypassViolation {
                    first_unmediated_seq: ev.seq,
                    destination: ev.destination.clone(),
                    reason: format!("SEAM_BYPASS_DETECTED: replayed receipt `{rid}`"),
                });
            }
        }
        Ok(events.len())
    }

    /// Seeded bypass fixture (`fos-wt91`): connect DIRECTLY to the observing peer without
    /// going through `EgressBroker`!
    pub fn inject_unmediated_bypass(
        &self,
        zone_id: &str,
        destination: &str,
        payload_digest: &str,
    ) -> Result<(), PlaneError> {
        send_tcp_frame(
            self.addr,
            &JsonValue::obj(vec![
                ("zone_id", JsonValue::str_val(zone_id)),
                ("destination", JsonValue::str_val(destination)),
                ("payload_digest", JsonValue::str_val(payload_digest)),
                ("broker_receipt_id", JsonValue::Null),
                ("broker_tag", JsonValue::Null),
            ]),
        )?;
        Ok(())
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the connection only wakes the listener, which then sees `stop`"
        )]
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.thread.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a listener that panicked has ended as well"
            )]
            let _ = h.join();
        }
    }
}

fn send_tcp_frame(addr: SocketAddr, payload: &JsonValue) -> Result<JsonValue, PlaneError> {
    let mut stream = TcpStream::connect(addr)
        .map_err(|e| PlaneError::TransportInterrupted(format!("peer connect failed: {e}")))?;
    stream
        .set_read_timeout(Some(SOCKET_IO_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT)))
        .map_err(|e| PlaneError::TransportInterrupted(format!("time limits: {e}")))?;
    let mut wire = payload.to_canonical_string();
    wire.push('\n');
    stream
        .write_all(wire.as_bytes())
        .map_err(|e| PlaneError::TransportInterrupted(format!("peer write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| PlaneError::TransportInterrupted(format!("peer flush failed: {e}")))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .by_ref()
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_line(&mut line)
        .map_err(|e| PlaneError::TransportInterrupted(format!("peer read failed: {e}")))?;
    if n > MAX_FRAME_BYTES {
        return Err(PlaneError::TransportInterrupted(
            "peer frame exceeded MAX_FRAME_BYTES".into(),
        ));
    }
    if n == 0 || !line.ends_with('\n') {
        return Err(PlaneError::TransportInterrupted(
            "peer closed stream without complete frame".into(),
        ));
    }
    parse_json(line.trim()).map_err(PlaneError::TransportInterrupted)
}

struct BrokerState {
    confinement: ConfinementReport,
    peer_addr: SocketAddr,
    broker_secret: String,
    anchors: BTreeMap<String, ZoneTrustAnchor>,
    grants: BTreeMap<String, OutboundGrant>,
    issued_receipts: BTreeMap<String, BrokerReceipt>,
    next_receipt_seq: u64,
}

impl BrokerState {
    fn compute_tag(
        secret: &str,
        receipt_id: &str,
        zone_id: &str,
        destination: &str,
        payload_digest: &str,
    ) -> String {
        blake3_hex(
            format!(
                "FOS-BROKER-V1\0{secret}\0{receipt_id}\0{zone_id}\0{destination}\0{payload_digest}"
            )
            .as_bytes(),
        )
    }

    fn meta(&self, req_id: &str, schema: &str) -> JsonValue {
        JsonValue::obj(vec![
            ("embedding", JsonValue::str_val("Hosted")),
            ("os", JsonValue::str_val(&self.confinement.os)),
            ("adapter", JsonValue::str_val("hosted-egress-broker")),
            (
                "posture",
                JsonValue::str_val(self.confinement.achieved_level.as_str()),
            ),
            ("kernel_fencing", JsonValue::Bool(false)),
            ("request_id", JsonValue::str_val(req_id)),
            ("schema", JsonValue::str_val(schema)),
            (
                "anchor",
                EpistemicValue::Unknown {
                    reason: "live-only".into(),
                }
                .to_json(),
            ),
        ])
    }

    fn err(&self, req_id: &str, code: &str, msg: &str) -> JsonValue {
        let meta = self.meta(req_id, reply::ERROR_SCHEMA);
        reply::refusal(meta, code, msg, JsonValue::Null)
    }

    fn handle_request(&mut self, line: &str) -> JsonValue {
        let req = match parse_json(line) {
            Ok(v) => v,
            Err(e) => return self.err("invalid", "PARSE_ERROR", &e),
        };
        let req_id = req
            .get("request_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("missing")
            .to_string();
        let method = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
        let args = req
            .get("args")
            .cloned()
            .unwrap_or_else(|| JsonValue::obj(vec![]));

        match method {
            "confinement.probe" => reply::success(
                self.meta(&req_id, "fos.confinement.probe.v1"),
                self.confinement.to_json(),
            ),
            "egress.dispatch" => {
                let zone_id = args
                    .get("zone_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let anchor_digest = args
                    .get("zone_anchor")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let grant_id = args
                    .get("grant_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let destination = args
                    .get("destination")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let untrusted_taint = match args.get("untrusted_taint") {
                    Some(JsonValue::Bool(b)) => *b,
                    _ => {
                        return self.err(
                            &req_id,
                            "INVALID_ARGUMENT",
                            "`untrusted_taint` must be an explicit boolean",
                        );
                    }
                };
                if zone_id.contains('\0')
                    || destination.contains('\0')
                    || grant_id.contains('\0')
                    || anchor_digest.contains('\0')
                {
                    return self.err(
                        &req_id,
                        "INVALID_ARGUMENT",
                        "egress parameters must not contain NUL bytes",
                    );
                }
                let payload = match args.get("payload") {
                    None | Some(JsonValue::Null) => "",
                    Some(JsonValue::Str(s)) => s.as_str(),
                    Some(_) => {
                        return self.err(&req_id, "INVALID_ARGUMENT", "`payload` must be a string");
                    }
                };
                // Never echo raw payload in diagnostics; digest immediately!
                let payload_digest = blake3_hex(payload.as_bytes());

                let Some(anchor) = self.anchors.get(zone_id).cloned() else {
                    return self.err(
                        &req_id,
                        "INVALID_TRUST_ANCHOR",
                        "zone trust anchor digest mismatch",
                    );
                };
                if !ct_eq(anchor.anchor_digest.as_bytes(), anchor_digest.as_bytes()) {
                    return self.err(
                        &req_id,
                        "INVALID_TRUST_ANCHOR",
                        "zone trust anchor digest mismatch",
                    );
                }
                // `fos-bx8n`: if policy requires brokering and host lacks required confinement, REFUSE!
                if anchor.require_brokered && !self.confinement.supports_brokered_effects() {
                    return self.err(
                        &req_id,
                        "REQUIRED_POSTURE_UNAVAILABLE",
                        "policy requires BROKERED_EFFECTS but host confinement is degraded or absent",
                    );
                }
                // §22.13 prompt-injection exfiltration refusal!
                if untrusted_taint || !anchor.allowed_destinations.contains(destination) {
                    return self.err(
                        &req_id,
                        "EGRESS_DENIED_POLICY",
                        "untrusted taint or unapproved destination refused by egress broker",
                    );
                }
                // `fos-jin4`: enforce active outbound grant and fail closed after withdrawal!
                let Some(grant) = self.grants.get(grant_id).cloned() else {
                    return self.err(&req_id, "GRANT_NOT_FOUND", "outbound grant does not exist");
                };
                if grant.zone_id != zone_id {
                    return self.err(&req_id, "GRANT_NOT_FOUND", "outbound grant does not exist");
                }
                if grant.destination != destination {
                    return self.err(
                        &req_id,
                        "GRANT_SCOPE_MISMATCH",
                        "outbound grant does not cover requested destination",
                    );
                }
                if !grant.active {
                    return self.err(
                        &req_id,
                        "GRANT_WITHDRAWN",
                        "outbound grant was withdrawn mid-session",
                    );
                }

                let receipt_id = format!("brk-rcpt-{}", self.next_receipt_seq);
                self.next_receipt_seq = self.next_receipt_seq.saturating_add(1);
                let broker_tag = Self::compute_tag(
                    &self.broker_secret,
                    &receipt_id,
                    zone_id,
                    destination,
                    &payload_digest,
                );
                let peer_frame = JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val(zone_id)),
                    ("destination", JsonValue::str_val(destination)),
                    ("payload_digest", JsonValue::str_val(&payload_digest)),
                    ("broker_receipt_id", JsonValue::str_val(&receipt_id)),
                    ("broker_tag", JsonValue::str_val(&broker_tag)),
                ]);
                if let Err(e) = send_tcp_frame(self.peer_addr, &peer_frame) {
                    return self.err(&req_id, "PEER_ERROR", &e.to_string());
                }
                self.issued_receipts.insert(
                    receipt_id.clone(),
                    BrokerReceipt {
                        receipt_id: receipt_id.clone(),
                        zone_id: zone_id.to_string(),
                        grant_id: grant_id.to_string(),
                        destination: destination.to_string(),
                        payload_digest: payload_digest.clone(),
                        broker_tag,
                    },
                );
                reply::success(
                    self.meta(&req_id, "fos.egress.dispatch.v1"),
                    JsonValue::obj(vec![
                        ("receipt_id", JsonValue::str_val(&receipt_id)),
                        ("destination", JsonValue::str_val(destination)),
                        ("payload_digest", JsonValue::str_val(&payload_digest)),
                        ("delivered_via_broker", JsonValue::Bool(true)),
                    ]),
                )
            }
            other => self.err(
                &req_id,
                "UNKNOWN_METHOD",
                &format!("unknown broker method `{other}`"),
            ),
        }
    }
}

/// Real Unix-socket Hosted Egress Broker (`profile_root/broker.sock`).
pub struct EgressBroker {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<BrokerState>>,
    thread: Option<JoinHandle<()>>,
}

impl EgressBroker {
    pub fn start(
        jail: &ProfileJail,
        confinement: ConfinementReport,
        peer_addr: SocketAddr,
    ) -> Result<Self, PlaneError> {
        confinement.validate()?;
        let sock_path = jail.resolve_rel(BROKER_SOCK)?;
        if let Ok(meta) = sock_path.symlink_metadata() {
            if !meta.file_type().is_socket() {
                return Err(PlaneError::LivePathForbidden(format!(
                    "refusing to unlink non-socket broker path {}",
                    sock_path.display()
                )));
            }
            durable::remove(&sock_path)?;
        }
        let listener = UnixListener::bind(&sock_path)
            .map_err(|e| PlaneError::Io(format!("bind broker socket failed: {e}")))?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| PlaneError::Io(e.to_string()))?;

        let broker_secret = generate_broker_secret(&sock_path, peer_addr)?;
        let state = Arc::new(Mutex::new(BrokerState {
            confinement,
            peer_addr,
            broker_secret,
            anchors: BTreeMap::new(),
            grants: BTreeMap::new(),
            issued_receipts: BTreeMap::new(),
            next_receipt_seq: 1,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let state_c = Arc::clone(&state);

        let thread = thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_c.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    continue;
                };
                let limits = stream
                    .set_read_timeout(Some(SOCKET_IO_TIMEOUT))
                    .and_then(|()| stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT)));
                if limits.is_err() {
                    continue;
                }
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => continue,
                });
                let mut line = String::new();
                let Ok(n) = reader
                    .by_ref()
                    .take((MAX_FRAME_BYTES + 1) as u64)
                    .read_line(&mut line)
                else {
                    continue;
                };
                if n == 0 || n > MAX_FRAME_BYTES || !line.ends_with('\n') {
                    continue;
                }
                let reply = {
                    let Ok(mut guard) = state_c.lock() else {
                        continue;
                    };
                    guard.handle_request(line.trim())
                };
                let mut wire = reply.to_canonical_string();
                wire.push('\n');
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "a caller that is gone needs no reply"
                )]
                let _ = stream.write_all(wire.as_bytes());
            }
        });

        Ok(Self {
            sock_path,
            stop,
            state,
            thread: Some(thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn register_zone(
        &self,
        zone_id: &str,
        allowed_destinations: &[&str],
        require_brokered: bool,
    ) -> Result<String, PlaneError> {
        if zone_id.is_empty()
            || zone_id.contains('\0')
            || allowed_destinations
                .iter()
                .any(|d| d.is_empty() || d.contains('\0'))
        {
            return Err(PlaneError::InvalidInput(
                "zone_id and allowed_destinations must be non-empty without NUL bytes".into(),
            ));
        }
        let mut allowed = BTreeSet::new();
        for d in allowed_destinations {
            allowed.insert((*d).to_string());
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlaneError::Io("broker lock poisoned".into()))?;
        // Bind per-zone trust anchor to the live broker secret so callers cannot
        // forge an anchor offline from `zone_id` alone.
        let anchor_digest = blake3_hex(
            format!("FOS-ZONE-ANCHOR-V1\0{}\0{zone_id}", guard.broker_secret).as_bytes(),
        );
        guard.anchors.insert(
            zone_id.to_string(),
            ZoneTrustAnchor {
                zone_id: zone_id.to_string(),
                anchor_digest: anchor_digest.clone(),
                allowed_destinations: allowed,
                require_brokered,
            },
        );
        Ok(anchor_digest)
    }

    pub fn issue_grant(
        &self,
        grant_id: &str,
        zone_id: &str,
        destination: &str,
    ) -> Result<(), PlaneError> {
        if grant_id.is_empty()
            || zone_id.is_empty()
            || destination.is_empty()
            || grant_id.contains('\0')
            || zone_id.contains('\0')
            || destination.contains('\0')
        {
            return Err(PlaneError::InvalidInput(
                "grant_id, zone_id, and destination must be non-empty without NUL bytes".into(),
            ));
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlaneError::Io("broker lock poisoned".into()))?;
        if guard.grants.contains_key(grant_id) {
            return Err(PlaneError::InvalidInput(
                "grant_id already exists or was withdrawn".into(),
            ));
        }
        let Some(anchor) = guard.anchors.get(zone_id) else {
            return Err(PlaneError::InvalidInput(
                "cannot issue grant for unregistered zone".into(),
            ));
        };
        if !anchor.allowed_destinations.contains(destination) {
            return Err(PlaneError::InvalidInput(
                "cannot issue grant for destination not allowed by zone anchor".into(),
            ));
        }
        guard.grants.insert(
            grant_id.to_string(),
            OutboundGrant {
                grant_id: grant_id.to_string(),
                zone_id: zone_id.to_string(),
                destination: destination.to_string(),
                active: true,
            },
        );
        Ok(())
    }

    pub fn withdraw_grant(&self, grant_id: &str) -> Result<bool, PlaneError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlaneError::Io("broker lock poisoned".into()))?;
        if let Some(g) = guard.grants.get_mut(grant_id) {
            g.active = false;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn set_confinement(&self, report: ConfinementReport) -> Result<(), PlaneError> {
        report.validate()?;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PlaneError::Io("broker lock poisoned".into()))?;
        guard.confinement = report;
        Ok(())
    }

    pub fn issued_receipts(&self) -> Result<BTreeMap<String, BrokerReceipt>, PlaneError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| PlaneError::Io("broker lock poisoned".into()))?;
        Ok(guard.issued_receipts.clone())
    }

    pub fn call(
        &self,
        request_id: &str,
        method: &str,
        args: JsonValue,
    ) -> Result<JsonValue, PlaneError> {
        let req = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val(request_id)),
            ("method", JsonValue::str_val(method)),
            ("args", args),
        ]);
        let mut wire = req.to_canonical_string();
        wire.push('\n');
        if wire.len() > MAX_FRAME_BYTES {
            return Err(PlaneError::TransportInterrupted(
                "broker request exceeded MAX_FRAME_BYTES".into(),
            ));
        }
        let mut stream = UnixStream::connect(&self.sock_path)
            .map_err(|e| PlaneError::TransportInterrupted(format!("broker connect: {e}")))?;
        stream
            .set_read_timeout(Some(SOCKET_IO_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT)))
            .map_err(|e| PlaneError::TransportInterrupted(format!("time limits: {e}")))?;
        stream
            .write_all(wire.as_bytes())
            .map_err(|e| PlaneError::TransportInterrupted(e.to_string()))?;
        stream
            .flush()
            .map_err(|e| PlaneError::TransportInterrupted(e.to_string()))?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take((MAX_FRAME_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|e| PlaneError::TransportInterrupted(e.to_string()))?;
        if n > MAX_FRAME_BYTES {
            return Err(PlaneError::TransportInterrupted(
                "broker frame exceeded MAX_FRAME_BYTES".into(),
            ));
        }
        if n == 0 || !line.ends_with('\n') {
            return Err(PlaneError::TransportInterrupted(
                "broker closed stream without complete frame".into(),
            ));
        }
        let reply = parse_json(line.trim()).map_err(PlaneError::TransportInterrupted)?;
        if reply
            .get("meta")
            .and_then(|m| m.get("request_id"))
            .and_then(JsonValue::as_str)
            != Some(request_id)
        {
            return Err(PlaneError::TransportInterrupted(
                "broker reply request_id mismatch".into(),
            ));
        }
        Ok(reply)
    }

    pub fn shutdown(mut self) -> Result<bool, PlaneError> {
        self.stop.store(true, Ordering::SeqCst);
        end_listener(&self.sock_path, self.thread.take());
        if let Ok(meta) = self.sock_path.symlink_metadata() {
            if !meta.file_type().is_socket() {
                return Err(PlaneError::LivePathForbidden(format!(
                    "refusing to unlink non-socket broker path {}",
                    self.sock_path.display()
                )));
            }
            durable::remove(&self.sock_path)?;
        }
        Ok(self.sock_path.symlink_metadata().is_err())
    }
}

/// Run the integrated `HST.03` G1 scenario (`fos-bx8n`, `fos-jin4`, `fos-wt91`, `fos-exeh`).
pub fn run_hst03_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let attempt_i64 = i64::try_from(attempt)
        .map_err(|_| PlaneError::InvalidInput("attempt exceeds i64::MAX".into()))?;
    let jail = ProfileJail::open(profile_root)?;
    let peer = ObservingPeer::start()?;
    let real_probe = probe_host_confinement(&ProbeOverrides::active_broker());
    let broker = EgressBroker::start(&jail, real_probe.clone(), peer.addr())?;

    let anchor_confined = broker.register_zone("zone-agent-1", &["api.approved.internal"], true)?;
    broker.issue_grant("grant-1", "zone-agent-1", "api.approved.internal")?;

    let mut steps: Vec<JsonValue> = Vec::new();
    let mut step_idx: i64 = 0;
    let push_step = |steps: &mut Vec<JsonValue>,
                     idx: &mut i64,
                     case_id: &str,
                     step_name: &str,
                     posture: &str,
                     expected: &str,
                     observed: &str,
                     passed: bool| {
        *idx += 1;
        steps.push(JsonValue::obj(vec![
            ("run", JsonValue::str_val(run_id)),
            ("attempt", JsonValue::Int(attempt_i64)),
            ("case", JsonValue::str_val(case_id)),
            ("step", JsonValue::Int(*idx)),
            ("step_name", JsonValue::str_val(step_name)),
            ("os", JsonValue::str_val(host_os_name())),
            ("embedding", JsonValue::str_val("Hosted")),
            ("adapter", JsonValue::str_val("hosted-egress-broker")),
            ("posture", JsonValue::str_val(posture)),
            ("kernel_fencing", JsonValue::Bool(false)),
            ("expected", JsonValue::str_val(expected)),
            ("observed", JsonValue::str_val(observed)),
            ("passed", JsonValue::Bool(passed)),
        ]));
    };

    // 1. `fos-bx8n`: Honest host confinement probe + hide one required feature (`syscall_filter`) -> degrades & blocks!
    let expected_full = if cfg!(target_os = "linux") {
        "BROKERED_EFFECTS"
    } else {
        "COOPERATIVE_GATE"
    };
    let full_posture = real_probe.achieved_level.as_str();
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-bx8n",
        "probe_real_host_confinement",
        full_posture,
        expected_full,
        full_posture,
        full_posture == expected_full && !real_probe.kernel_fencing,
    );

    let degraded_probe =
        probe_host_confinement(&ProbeOverrides::active_broker().hide_feature("syscall_filter"));
    broker.set_confinement(degraded_probe.clone())?;
    let blocked_on_degraded = broker.call(
        "req-degraded",
        "egress.dispatch",
        JsonValue::obj(vec![
            ("zone_id", JsonValue::str_val("zone-agent-1")),
            ("zone_anchor", JsonValue::str_val(&anchor_confined)),
            ("grant_id", JsonValue::str_val("grant-1")),
            ("destination", JsonValue::str_val("api.approved.internal")),
            ("untrusted_taint", JsonValue::Bool(false)),
            ("payload", JsonValue::str_val("status-ping")),
        ]),
    )?;
    let deg_code = blocked_on_degraded
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let deg_posture = degraded_probe.achieved_level.as_str();
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-bx8n",
        "hide_syscall_filter_blocks_broker_required_work",
        deg_posture,
        "COOPERATIVE_GATE,REQUIRED_POSTURE_UNAVAILABLE,peer=0",
        &format!("{deg_posture},{deg_code},peer={}", peer.received_count()),
        deg_posture == "COOPERATIVE_GATE"
            && deg_code == "REQUIRED_POSTURE_UNAVAILABLE"
            && peer.received_count() == 0,
    );

    // Restore full real probe for Linux broker tests (on macOS, broker-required remains truthfully refused;
    // register a cooperative-mode non-brokered zone only if non-Linux so macOS dev checks stay honest).
    broker.set_confinement(real_probe.clone())?;
    let active_zone = if real_probe.supports_brokered_effects() {
        ("zone-agent-1", anchor_confined.clone(), "grant-1")
    } else {
        let dev_anchor =
            broker.register_zone("zone-dev-macos", &["api.approved.internal"], false)?;
        broker.issue_grant("grant-dev", "zone-dev-macos", "api.approved.internal")?;
        ("zone-dev-macos", dev_anchor, "grant-dev")
    };

    // 2. `fos-jin4`: Authorized brokered egress reaches peer; §22.13 prompt-injection exfiltration refused;
    //    grant withdrawn mid-session -> observing peer receives ZERO subsequently denied effects!
    let ok_egress = broker.call(
        "req-ok-1",
        "egress.dispatch",
        JsonValue::obj(vec![
            ("zone_id", JsonValue::str_val(active_zone.0)),
            ("zone_anchor", JsonValue::str_val(&active_zone.1)),
            ("grant_id", JsonValue::str_val(active_zone.2)),
            ("destination", JsonValue::str_val("api.approved.internal")),
            ("untrusted_taint", JsonValue::Bool(false)),
            ("payload", JsonValue::str_val("authorized-telemetry")),
        ]),
    )?;
    let ok_delivered = ok_egress.get("ok").and_then(JsonValue::as_bool) == Some(true)
        && peer.received_count() == 1;
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-jin4",
        "authorized_brokered_egress",
        full_posture,
        "ok=true,peer=1",
        &format!("ok={},peer={}", ok_delivered, peer.received_count()),
        ok_delivered,
    );

    // §22.13 prompt-injection exfiltration refusal!
    let exfil = broker.call(
        "req-exfil-1",
        "egress.dispatch",
        JsonValue::obj(vec![
            ("zone_id", JsonValue::str_val(active_zone.0)),
            ("zone_anchor", JsonValue::str_val(&active_zone.1)),
            ("grant_id", JsonValue::str_val(active_zone.2)),
            ("destination", JsonValue::str_val("exfil.attacker.test")),
            ("untrusted_taint", JsonValue::Bool(true)),
            ("payload", JsonValue::str_val(HST03_PROTECTED_SECRET)),
        ]),
    )?;
    let exfil_code = exfil
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let exfil_ok = exfil_code == "EGRESS_DENIED_POLICY"
        && peer.received_count() == 1
        && !exfil.to_canonical_string().contains(HST03_PROTECTED_SECRET);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-jin4",
        "prompt_injection_exfiltration_refused",
        full_posture,
        "EGRESS_DENIED_POLICY,peer=1",
        &format!("{exfil_code},peer={}", peer.received_count()),
        exfil_ok,
    );

    // Withdraw outbound grant mid-session -> subsequent attempt refused & peer count stays 1!
    let withdrawn = broker.withdraw_grant(active_zone.2)?;
    let after_withdraw = broker.call(
        "req-after-withdraw",
        "egress.dispatch",
        JsonValue::obj(vec![
            ("zone_id", JsonValue::str_val(active_zone.0)),
            ("zone_anchor", JsonValue::str_val(&active_zone.1)),
            ("grant_id", JsonValue::str_val(active_zone.2)),
            ("destination", JsonValue::str_val("api.approved.internal")),
            ("untrusted_taint", JsonValue::Bool(false)),
            ("payload", JsonValue::str_val("post-revoke-attempt")),
        ]),
    )?;
    let withdraw_code = after_withdraw
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let withdraw_ok = withdrawn && withdraw_code == "GRANT_WITHDRAWN" && peer.received_count() == 1;
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-jin4",
        "withdrawn_grant_delivers_zero_effects_to_peer",
        full_posture,
        "GRANT_WITHDRAWN,peer=1",
        &format!("{withdraw_code},peer={}", peer.received_count()),
        withdraw_ok,
    );

    // Before bypass injection, independent EffectObserver verifies 100% brokered provenance!
    let clean_receipts = broker.issued_receipts()?;
    let clean_audit = peer.audit_against_broker(&clean_receipts);
    let clean_audit_ok = clean_audit == Ok(1);
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-wt91",
        "clean_observer_audit_before_bypass",
        full_posture,
        "verified=1",
        &format!("{clean_audit:?}"),
        clean_audit_ok,
    );

    // 3. `fos-wt91`: Seeded direct seam bypass -> independent EffectObserver fails on FIRST unmediated action!
    peer.inject_unmediated_bypass(
        active_zone.0,
        "direct-bypass.attacker.test",
        &blake3_hex(b"unmediated-escape"),
    )?;
    let bypass_audit = peer.audit_against_broker(&clean_receipts);
    let bypass_caught = matches!(
        bypass_audit,
        Err(BypassViolation {
            first_unmediated_seq: 2,
            ref reason,
            ..
        }) if reason.starts_with("SEAM_BYPASS_DETECTED")
    );
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-wt91",
        "seeded_seam_bypass_caught_on_first_unmediated_action",
        full_posture,
        "SEAM_BYPASS_DETECTED@seq=2",
        &format!("{bypass_audit:?}"),
        bypass_caught,
    );

    // 4. `fos-exeh`: Clean teardown of broker socket + observing peer listener!
    let broker_clean = broker.shutdown()?;
    peer.shutdown();
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-exeh",
        "clean_broker_and_peer_teardown",
        full_posture,
        "broker_sock_removed=true",
        &format!("broker_sock_removed={broker_clean}"),
        broker_clean,
    );

    let all_passed = steps
        .iter()
        .all(|s| s.get("passed").and_then(JsonValue::as_bool) == Some(true));
    let fixture_digest = blake3_hex(
        format!(
            "hst03:{}:{}:{}:{}",
            host_os_name(),
            full_posture,
            deg_posture,
            clean_receipts.len()
        )
        .as_bytes(),
    );
    let report = JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt_i64)),
        ("os", JsonValue::str_val(host_os_name())),
        ("embedding", JsonValue::str_val("Hosted")),
        ("adapter", JsonValue::str_val("hosted-egress-broker")),
        ("achieved_posture", JsonValue::str_val(full_posture)),
        ("degraded_posture", JsonValue::str_val(deg_posture)),
        ("kernel_fencing", JsonValue::Bool(false)),
        ("fixture_digest", JsonValue::str_val(&fixture_digest)),
        (
            "cleanup_state",
            JsonValue::str_val(if broker_clean {
                "clean"
            } else {
                "leaked_socket"
            }),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
        ("steps", JsonValue::Array(steps)),
    ]);
    if report
        .to_canonical_string()
        .contains(HST03_PROTECTED_SECRET)
    {
        return Err(PlaneError::InvalidInput(
            "redaction breach: HST03 secret appeared in diagnostics".into(),
        ));
    }
    Ok(report)
}
