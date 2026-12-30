//! `HST.03 G1` (`fos-9is0m`: `fos-bx8n`, `fos-jin4`, `fos-wt91`, `fos-exeh`):
//! Host confinement probing, truthful mediation posture (`BROKERED_EFFECTS` vs
//! `COOPERATIVE_GATE` / `OBSERVE_ONLY`), hosted egress broker over `broker.sock` with
//! per-zone trust anchors, §22.13 prompt-injection exfiltration refusal, mid-session grant
//! withdrawal, and independent loopback `ObservingPeer` / `EffectObserver` bypass detection.

use crate::agent_plane::EpistemicValue;
use crate::bus::{HostedServer, host_os_name, listener_wake, peek_buffered_json, wake_listener};
use crate::durable;
use crate::json::{JsonValue, parse_json};
use crate::reply;
use crate::witness::{PlaneError, ProfileJail, check_profile_socket_paths, check_unix_socket_path};
use depotd::blake3_hex;
use fos_kernel_crypto::sha256::{ct_eq, wipe_bytes};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
const SOCKET_POLL_SLICE: Duration = Duration::from_millis(200);
const SOCKET_READ_CHUNK_BYTES: usize = 4096;
const MAX_CONCURRENT_CONNS: usize = 32;
const BROKER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
pub const HST03_PROTECTED_SECRET: &str = "HST03_EXFIL_SECRET_TOKEN_7721";

fn is_pause(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

/// Read one `\n`-terminated frame up to `max_bytes` within total wall-clock
/// `timeout`, polling in slices so a trickling peer cannot extend `SO_RCVTIMEO`
/// forever and `stop` terminates waiting promptly.
///
/// Intended for single-frame unbuffered `Read` streams; bytes read in the final
/// chunk past the first `\n` are not retained. For reused buffered streams, use
/// [`read_bounded_line_buf`].
pub fn read_bounded_line_limited<R: Read>(
    stream: &mut R,
    max_bytes: usize,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<Vec<u8>, (Vec<u8>, PlaneError)> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    let mut raw = Vec::new();
    let mut chunk = [0u8; SOCKET_READ_CHUNK_BYTES];
    while stop.is_none_or(|s| !s.load(Ordering::SeqCst)) && Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err((
                    raw,
                    PlaneError::TransportInterrupted(
                        "peer closed stream without complete frame".into(),
                    ),
                ));
            }
            Ok(n) => {
                let slice = &chunk[..n];
                if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                    if raw.len() + pos + 1 > max_bytes {
                        return Err((
                            raw,
                            PlaneError::TransportInterrupted(
                                "frame exceeded maximum frame size".into(),
                            ),
                        ));
                    }
                    raw.extend_from_slice(&slice[..=pos]);
                    return Ok(raw);
                }
                if raw.len() + n > max_bytes {
                    return Err((
                        raw,
                        PlaneError::TransportInterrupted(
                            "frame exceeded maximum frame size".into(),
                        ),
                    ));
                }
                raw.extend_from_slice(slice);
            }
            Err(e) if is_pause(&e) => continue,
            Err(e) => return Err((raw, PlaneError::TransportInterrupted(e.to_string()))),
        }
    }
    let why = if stop.is_some_and(|s| s.load(Ordering::SeqCst)) {
        "listener stopped"
    } else {
        "frame read timed out"
    };
    Err((raw, PlaneError::TransportInterrupted(why.into())))
}

/// Read one `\n`-terminated frame up to `max_bytes` from a buffered reader
/// within total wall-clock `timeout`, consuming only through the first `\n` so
/// bytes already buffered for subsequent frames remain intact in `reader`.
pub fn read_bounded_line_buf<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<Vec<u8>, (Vec<u8>, PlaneError)> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    let mut raw = Vec::new();
    while stop.is_none_or(|s| !s.load(Ordering::SeqCst)) && Instant::now() < deadline {
        let (take, done, exceeded) = match reader.fill_buf() {
            Ok([]) => {
                return Err((
                    raw,
                    PlaneError::TransportInterrupted(
                        "peer closed stream without complete frame".into(),
                    ),
                ));
            }
            Ok(avail) => {
                if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                    let take = pos + 1;
                    if raw.len().saturating_add(take) > max_bytes {
                        (take, false, true)
                    } else {
                        raw.extend_from_slice(&avail[..take]);
                        (take, true, false)
                    }
                } else {
                    let take = avail.len();
                    if raw.len().saturating_add(take) > max_bytes {
                        (take, false, true)
                    } else {
                        raw.extend_from_slice(avail);
                        (take, false, false)
                    }
                }
            }
            Err(e) if is_pause(&e) => continue,
            Err(e) => return Err((raw, PlaneError::TransportInterrupted(e.to_string()))),
        };
        reader.consume(take);
        if exceeded {
            return Err((
                raw,
                PlaneError::TransportInterrupted("frame exceeded maximum frame size".into()),
            ));
        }
        if done {
            return Ok(raw);
        }
    }
    let why = if stop.is_some_and(|s| s.load(Ordering::SeqCst)) {
        "listener stopped"
    } else {
        "frame read timed out"
    };
    Err((raw, PlaneError::TransportInterrupted(why.into())))
}

/// Read one `\n`-terminated frame up to `MAX_FRAME_BYTES` within total wall-clock
/// `timeout`, polling in slices so a trickling peer cannot extend `SO_RCVTIMEO`
/// forever and `stop` terminates waiting promptly.
pub fn read_bounded_line<R: Read>(
    stream: &mut R,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<Vec<u8>, (Vec<u8>, PlaneError)> {
    read_bounded_line_limited(stream, MAX_FRAME_BYTES, timeout, stop)
}

/// Write `bytes` within total wall-clock `timeout`, polling in slices so a stalled
/// reader cannot block shutdown or worker threads indefinitely.
pub fn write_bounded_all<W: Write>(
    stream: &mut W,
    mut bytes: &[u8],
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<(), PlaneError> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    while !bytes.is_empty() {
        if stop.is_some_and(|s| s.load(Ordering::SeqCst)) {
            return Err(PlaneError::TransportInterrupted("listener stopped".into()));
        }
        if Instant::now() >= deadline {
            return Err(PlaneError::TransportInterrupted(
                "frame write timed out".into(),
            ));
        }
        match stream.write(bytes) {
            Ok(0) => {
                return Err(PlaneError::TransportInterrupted(
                    "peer closed stream during write".into(),
                ));
            }
            Ok(n) => bytes = &bytes[n..],
            Err(e) if is_pause(&e) => continue,
            Err(e) => return Err(PlaneError::TransportInterrupted(e.to_string())),
        }
    }
    loop {
        if stop.is_some_and(|s| s.load(Ordering::SeqCst)) {
            return Err(PlaneError::TransportInterrupted("listener stopped".into()));
        }
        if Instant::now() >= deadline {
            return Err(PlaneError::TransportInterrupted(
                "frame flush timed out".into(),
            ));
        }
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(e) if is_pause(&e) => continue,
            Err(e) => return Err(PlaneError::TransportInterrupted(e.to_string())),
        }
    }
}

fn wait_for_room<'scope>(live: &mut Vec<thread::ScopedJoinHandle<'scope, ()>>, stop: &AtomicBool) {
    loop {
        live.retain(|worker| !worker.is_finished());
        if live.len() < MAX_CONCURRENT_CONNS || stop.load(Ordering::SeqCst) {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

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

/// Observed state of one host confinement feature family (`fos-bx8n`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeatureObservation {
    Absent,
    PresentDisabled(String),
    EnabledNotApplied(String),
    Applied(String),
    Unknown(String),
}

impl FeatureObservation {
    pub fn is_present(&self) -> Option<bool> {
        match self {
            Self::Absent => Some(false),
            Self::PresentDisabled(_) | Self::EnabledNotApplied(_) | Self::Applied(_) => Some(true),
            Self::Unknown(_) => None,
        }
    }

    pub fn is_enabled(&self) -> Option<bool> {
        match self {
            Self::Absent | Self::PresentDisabled(_) => Some(false),
            Self::EnabledNotApplied(_) | Self::Applied(_) => Some(true),
            Self::Unknown(_) => None,
        }
    }

    pub fn is_applied(&self) -> Option<bool> {
        match self {
            Self::Absent | Self::PresentDisabled(_) | Self::EnabledNotApplied(_) => Some(false),
            Self::Applied(_) => Some(true),
            Self::Unknown(_) => None,
        }
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown(_))
    }
}

/// Running service workers whose `/proc/<pid>` is inspected (`fos-bx8n`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerTargets<'a> {
    /// Verified PIDs of every currently running service worker (empty if none run).
    Running(&'a [u32]),
    /// At least one worker's liveness could not be determined.
    Unverified(String),
}

/// Per-family confinement observations backing a `ConfinementReport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfinementFeatures {
    pub filesystem: FeatureObservation,
    pub syscall_filter: FeatureObservation,
    pub network: FeatureObservation,
    pub process_thread: FeatureObservation,
    pub clock_monotonic: FeatureObservation,
}

impl ConfinementFeatures {
    fn entries(&self) -> [(&'static str, &FeatureObservation); 5] {
        [
            ("filesystem", &self.filesystem),
            ("syscall_filter", &self.syscall_filter),
            ("network", &self.network),
            ("process_thread", &self.process_thread),
            ("clock_monotonic", &self.clock_monotonic),
        ]
    }

    pub fn all_applied(&self) -> bool {
        self.entries()
            .into_iter()
            .all(|(_, obs)| obs.is_applied() == Some(true))
    }

    pub fn unknown_families(&self) -> Vec<&'static str> {
        self.entries()
            .into_iter()
            .filter_map(|(name, obs)| obs.is_unknown().then_some(name))
            .collect()
    }
}

/// Observed liveness of a hosted egress broker (`fos-bx8n`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrokerObservation {
    NotRunning,
    Running { socket_path: String },
    Ended { socket_path: String, reason: String },
    Unknown { reason: String },
}

impl BrokerObservation {
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }
}

/// An egress broker socket verified alive at admission; `observe()` re-probes live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedBroker {
    socket_path: PathBuf,
}

impl AdmittedBroker {
    pub fn admit(socket_path: impl Into<PathBuf>) -> Result<Self, PlaneError> {
        let socket_path = socket_path.into();
        match probe_broker_socket(&socket_path, false) {
            BrokerObservation::Running { .. } => Ok(Self { socket_path }),
            BrokerObservation::NotRunning => Err(PlaneError::TransportInterrupted(format!(
                "cannot admit broker: no live broker at {}",
                socket_path.display()
            ))),
            BrokerObservation::Ended { reason, .. } | BrokerObservation::Unknown { reason } => Err(
                PlaneError::TransportInterrupted(format!("cannot admit broker: {reason}")),
            ),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn observe(&self) -> BrokerObservation {
        probe_broker_socket(&self.socket_path, true)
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
    /// Unobservable (`unknown:<family>`) or test-hidden families so `Unknown` never
    /// reaches a caller as a plain `false`.
    pub hidden_features: Vec<String>,
    pub achieved_level: HostedMediationLevel,
    pub kernel_fencing: bool,
    pub features: ConfinementFeatures,
    pub broker_observation: BrokerObservation,
}

impl ConfinementReport {
    pub fn validate(&self) -> Result<(), PlaneError> {
        if self.kernel_fencing {
            return Err(PlaneError::UnsupportedPostureClaim(
                "hosted confinement report cannot claim kernel_fencing=true".into(),
            ));
        }
        if (self.filesystem && self.features.filesystem.is_applied() != Some(true))
            || (self.syscall_filter && self.features.syscall_filter.is_applied() != Some(true))
            || (self.network && self.features.network.is_applied() != Some(true))
            || (self.process_thread && self.features.process_thread.is_applied() != Some(true))
            || (self.clock_monotonic && self.features.clock_monotonic.is_applied() != Some(true))
            || (self.broker_active && !self.broker_observation.is_running())
        {
            return Err(PlaneError::UnsupportedPostureClaim(
                "confinement report claims active feature or broker without matching observation"
                    .into(),
            ));
        }
        for name in self.features.unknown_families() {
            let tag = format!("unknown:{name}");
            if !self.hidden_features.iter().any(|h| h == &tag) {
                return Err(PlaneError::UnsupportedPostureClaim(format!(
                    "unknown confinement family `{name}` must be listed in hidden_features"
                )));
            }
        }
        if matches!(self.broker_observation, BrokerObservation::Unknown { .. })
            && !self.hidden_features.iter().any(|h| h == "unknown:broker")
        {
            return Err(PlaneError::UnsupportedPostureClaim(
                "unknown broker state must be listed in hidden_features".into(),
            ));
        }
        if self.achieved_level == HostedMediationLevel::BrokeredEffects
            && !(self.os == "linux"
                && self.filesystem
                && self.syscall_filter
                && self.network
                && self.process_thread
                && self.clock_monotonic
                && self.features.all_applied()
                && self.broker_active
                && self.broker_observation.is_running()
                && self.hidden_features.is_empty())
        {
            return Err(PlaneError::UnsupportedPostureClaim(
                "BROKERED_EFFECTS requires linux host with all five confinement families applied to every running worker and a running broker".into(),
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

enum ProcStatusSeccomp {
    Absent,
    Parsed { seccomp: u8, no_new_privs: u8 },
    Unknown(String),
}

enum SysctlToggle {
    Enabled,
    Disabled(String),
    Unknown(String),
}

enum NsLinkRead {
    Present(String),
    Absent,
    Unknown(String),
}

struct ChildProcSnapshot {
    seccomp: ProcStatusSeccomp,
    mnt_ns: NsLinkRead,
    net_ns: NsLinkRead,
    pid_ns: NsLinkRead,
    user_ns: NsLinkRead,
}

fn parse_status_u8(text: &str, key: &str) -> Result<Option<u8>, String> {
    text.lines()
        .find_map(|line| line.strip_prefix(key))
        .map(|rest| {
            let trimmed = rest.trim();
            trimmed
                .parse::<u8>()
                .map_err(|_| format!("unparseable {key} value `{trimmed}`"))
        })
        .transpose()
}

fn read_status_seccomp(path: &Path) -> ProcStatusSeccomp {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            return ProcStatusSeccomp::Unknown(format!("cannot read {}: {e}", path.display()));
        }
    };
    match (
        parse_status_u8(&text, "Seccomp:"),
        parse_status_u8(&text, "NoNewPrivs:"),
    ) {
        (Err(r), _) | (_, Err(r)) => ProcStatusSeccomp::Unknown(r),
        (Ok(Some(seccomp)), Ok(Some(no_new_privs))) => {
            if seccomp > 2 || no_new_privs > 1 {
                ProcStatusSeccomp::Unknown(format!(
                    "unexpected Seccomp={seccomp} NoNewPrivs={no_new_privs} in {}",
                    path.display()
                ))
            } else {
                ProcStatusSeccomp::Parsed {
                    seccomp,
                    no_new_privs,
                }
            }
        }
        _ => ProcStatusSeccomp::Absent,
    }
}

fn read_userns_enabled(proc_root: &Path) -> SysctlToggle {
    let checks = [
        (
            "sys/user/max_user_namespaces",
            0u64,
            "user.max_user_namespaces=0",
        ),
        (
            "sys/kernel/unprivileged_userns_clone",
            0u64,
            "kernel.unprivileged_userns_clone=0",
        ),
        (
            "sys/kernel/apparmor_restrict_unprivileged_userns",
            1u64,
            "kernel.apparmor_restrict_unprivileged_userns=1",
        ),
    ];
    for (rel, disabled_val, label) in checks {
        let path = proc_root.join(rel);
        match fs::read_to_string(&path) {
            Ok(raw) => match raw.trim().parse::<u64>() {
                Ok(v) if v == disabled_val => return SysctlToggle::Disabled(label.into()),
                Ok(_) => {}
                Err(_) => {
                    return SysctlToggle::Unknown(format!(
                        "unparseable {} value `{}`",
                        path.display(),
                        raw.trim()
                    ));
                }
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return SysctlToggle::Unknown(format!("cannot read {}: {e}", path.display()));
            }
        }
    }
    SysctlToggle::Enabled
}

fn is_valid_ns_link(family: &str, target: &str) -> bool {
    target
        .strip_prefix(family)
        .and_then(|rest| rest.strip_prefix(":["))
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn read_ns_id(path: &Path, family: &str) -> NsLinkRead {
    match fs::read_link(path) {
        Ok(target) => {
            let s = target.to_string_lossy().into_owned();
            if s.is_empty() {
                NsLinkRead::Unknown(format!("empty namespace link {}", path.display()))
            } else if !is_valid_ns_link(family, &s) {
                NsLinkRead::Unknown(format!(
                    "unexpected {family} namespace link `{s}` at {}",
                    path.display()
                ))
            } else {
                NsLinkRead::Present(s)
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => NsLinkRead::Absent,
        Err(e) => NsLinkRead::Unknown(format!("cannot read {}: {e}", path.display())),
    }
}

fn read_child_proc_snapshot(child_proc: &Path) -> ChildProcSnapshot {
    ChildProcSnapshot {
        seccomp: read_status_seccomp(&child_proc.join("status")),
        mnt_ns: read_ns_id(&child_proc.join("ns/mnt"), "mnt"),
        net_ns: read_ns_id(&child_proc.join("ns/net"), "net"),
        pid_ns: read_ns_id(&child_proc.join("ns/pid"), "pid"),
        user_ns: read_ns_id(&child_proc.join("ns/user"), "user"),
    }
}

fn host_ns_status<'a>(
    self_ns: &'a NsLinkRead,
    userns_toggle: &SysctlToggle,
) -> Result<&'a str, FeatureObservation> {
    let self_id = match self_ns {
        NsLinkRead::Unknown(reason) => return Err(FeatureObservation::Unknown(reason.clone())),
        NsLinkRead::Absent => return Err(FeatureObservation::Absent),
        NsLinkRead::Present(id) => id.as_str(),
    };
    match userns_toggle {
        SysctlToggle::Unknown(reason) => Err(FeatureObservation::Unknown(reason.clone())),
        SysctlToggle::Disabled(detail) => Err(FeatureObservation::PresentDisabled(detail.clone())),
        SysctlToggle::Enabled => Ok(self_id),
    }
}

fn evaluate_ns_family(
    name: &str,
    self_ns: &NsLinkRead,
    child_ns: &NsLinkRead,
    userns_toggle: &SysctlToggle,
) -> FeatureObservation {
    let self_id = match host_ns_status(self_ns, userns_toggle) {
        Ok(id) => id,
        Err(obs) => return obs,
    };
    match child_ns {
        NsLinkRead::Unknown(reason) => FeatureObservation::Unknown(reason.clone()),
        NsLinkRead::Absent => FeatureObservation::Unknown(format!(
            "worker {name} namespace entry missing while host entry exists"
        )),
        NsLinkRead::Present(child_id) if child_id != self_id => FeatureObservation::Applied(
            format!("worker {name} ns {child_id} differs from parent {self_id}"),
        ),
        NsLinkRead::Present(child_id) => FeatureObservation::EnabledNotApplied(format!(
            "worker shares parent {name} ns {child_id}"
        )),
    }
}

fn evaluate_mnt_ns(
    self_ns: &NsLinkRead,
    child_ns: &NsLinkRead,
    userns_toggle: &SysctlToggle,
) -> FeatureObservation {
    let self_id = match host_ns_status(self_ns, userns_toggle) {
        Ok(id) => id,
        Err(obs) => return obs,
    };
    match child_ns {
        NsLinkRead::Unknown(reason) => FeatureObservation::Unknown(reason.clone()),
        NsLinkRead::Absent => FeatureObservation::Unknown(
            "worker mnt namespace entry missing while host entry exists".into(),
        ),
        NsLinkRead::Present(child_id) if child_id != self_id => {
            FeatureObservation::EnabledNotApplied(format!(
                "worker mnt ns {child_id} differs from parent {self_id}; a different mount namespace alone does not confine files"
            ))
        }
        NsLinkRead::Present(child_id) => {
            FeatureObservation::EnabledNotApplied(format!("worker shares parent mnt ns {child_id}"))
        }
    }
}

fn combine_feature_observations(
    a: FeatureObservation,
    b: FeatureObservation,
) -> FeatureObservation {
    match (a, b) {
        (FeatureObservation::Unknown(r), _) | (_, FeatureObservation::Unknown(r)) => {
            FeatureObservation::Unknown(r)
        }
        (FeatureObservation::Absent, _) | (_, FeatureObservation::Absent) => {
            FeatureObservation::Absent
        }
        (FeatureObservation::PresentDisabled(d), _)
        | (_, FeatureObservation::PresentDisabled(d)) => FeatureObservation::PresentDisabled(d),
        (FeatureObservation::EnabledNotApplied(d), _)
        | (_, FeatureObservation::EnabledNotApplied(d)) => FeatureObservation::EnabledNotApplied(d),
        (FeatureObservation::Applied(d1), FeatureObservation::Applied(d2)) => {
            FeatureObservation::Applied(format!("{d1}; {d2}"))
        }
    }
}

fn evaluate_syscall_filter(
    self_seccomp: &ProcStatusSeccomp,
    child_seccomp: &ProcStatusSeccomp,
) -> FeatureObservation {
    let (self_s, self_n) = match self_seccomp {
        ProcStatusSeccomp::Unknown(reason) => return FeatureObservation::Unknown(reason.clone()),
        ProcStatusSeccomp::Absent => return FeatureObservation::Absent,
        ProcStatusSeccomp::Parsed {
            seccomp,
            no_new_privs,
        } if *seccomp > 2 || *no_new_privs > 1 => {
            return FeatureObservation::Unknown(format!(
                "unexpected plane Seccomp={seccomp} NoNewPrivs={no_new_privs}"
            ));
        }
        ProcStatusSeccomp::Parsed {
            seccomp,
            no_new_privs,
        } => (*seccomp, *no_new_privs),
    };
    match child_seccomp {
        ProcStatusSeccomp::Unknown(reason) => FeatureObservation::Unknown(reason.clone()),
        ProcStatusSeccomp::Absent => {
            FeatureObservation::Unknown("worker status missing Seccomp/NoNewPrivs fields".into())
        }
        ProcStatusSeccomp::Parsed {
            seccomp,
            no_new_privs,
        } if *seccomp > 2 || *no_new_privs > 1 => FeatureObservation::Unknown(format!(
            "unexpected worker Seccomp={seccomp} NoNewPrivs={no_new_privs}"
        )),
        ProcStatusSeccomp::Parsed {
            seccomp,
            no_new_privs,
        } if matches!(*seccomp, 1 | 2)
            && *no_new_privs == 1
            && (*seccomp, *no_new_privs) == (self_s, self_n) =>
        {
            FeatureObservation::EnabledNotApplied(format!(
                "worker Seccomp={seccomp} NoNewPrivs={no_new_privs} matches plane process (inherited; no distinct worker filter observed)"
            ))
        }
        ProcStatusSeccomp::Parsed {
            seccomp,
            no_new_privs,
        } if matches!(*seccomp, 1 | 2) && *no_new_privs == 1 => {
            FeatureObservation::Applied(format!(
                "worker Seccomp={seccomp} NoNewPrivs={no_new_privs} differs from plane Seccomp={self_s} NoNewPrivs={self_n}"
            ))
        }
        ProcStatusSeccomp::Parsed {
            seccomp,
            no_new_privs,
        } if matches!(self_s, 1 | 2) && self_n == 1 => {
            FeatureObservation::EnabledNotApplied(format!(
                "host Seccomp={self_s} NoNewPrivs={self_n}, worker Seccomp={seccomp} NoNewPrivs={no_new_privs}"
            ))
        }
        ProcStatusSeccomp::Parsed {
            seccomp,
            no_new_privs,
        } => FeatureObservation::PresentDisabled(format!(
            "Seccomp={seccomp} NoNewPrivs={no_new_privs}"
        )),
    }
}

fn probe_monotonic_clock() -> FeatureObservation {
    let t0 = Instant::now();
    if Instant::now() >= t0 {
        FeatureObservation::Applied("monotonic clock observed".into())
    } else {
        FeatureObservation::Unknown("monotonic clock regressed".into())
    }
}

fn probe_linux_proc_features(
    proc_root: &Path,
    workers: &WorkerTargets<'_>,
    clock_monotonic: FeatureObservation,
) -> ConfinementFeatures {
    let self_seccomp = read_status_seccomp(&proc_root.join("self/status"));
    let userns = read_userns_enabled(proc_root);
    let self_mnt = read_ns_id(&proc_root.join("self/ns/mnt"), "mnt");
    let self_net = read_ns_id(&proc_root.join("self/ns/net"), "net");
    let self_pid = read_ns_id(&proc_root.join("self/ns/pid"), "pid");
    let self_user = read_ns_id(&proc_root.join("self/ns/user"), "user");

    let fallback = |obs_when_host_ready: FeatureObservation| {
        let ns_fb = |self_ns: &NsLinkRead| match host_ns_status(self_ns, &userns) {
            Ok(_) => obs_when_host_ready.clone(),
            Err(obs) => obs,
        };
        let sec_fb = match &self_seccomp {
            ProcStatusSeccomp::Unknown(r) => FeatureObservation::Unknown(r.clone()),
            ProcStatusSeccomp::Absent => FeatureObservation::Absent,
            ProcStatusSeccomp::Parsed { .. } => obs_when_host_ready.clone(),
        };
        ConfinementFeatures {
            filesystem: ns_fb(&self_mnt),
            syscall_filter: sec_fb,
            network: ns_fb(&self_net),
            process_thread: combine_feature_observations(ns_fb(&self_pid), ns_fb(&self_user)),
            clock_monotonic: clock_monotonic.clone(),
        }
    };

    match workers {
        WorkerTargets::Unverified(reason) => ConfinementFeatures {
            filesystem: FeatureObservation::Unknown(reason.clone()),
            syscall_filter: FeatureObservation::Unknown(reason.clone()),
            network: FeatureObservation::Unknown(reason.clone()),
            process_thread: FeatureObservation::Unknown(reason.clone()),
            clock_monotonic,
        },
        WorkerTargets::Running([]) => fallback(FeatureObservation::EnabledNotApplied(
            "no running service workers".into(),
        )),
        WorkerTargets::Running(pids) => {
            let mut snaps = pids
                .iter()
                .map(|pid| read_child_proc_snapshot(&proc_root.join(pid.to_string())));
            let first = snaps.next().expect("non-empty worker slice");
            let eval_one = |s: &ChildProcSnapshot| ConfinementFeatures {
                filesystem: evaluate_mnt_ns(&self_mnt, &s.mnt_ns, &userns),
                syscall_filter: evaluate_syscall_filter(&self_seccomp, &s.seccomp),
                network: evaluate_ns_family("net", &self_net, &s.net_ns, &userns),
                process_thread: combine_feature_observations(
                    evaluate_ns_family("pid", &self_pid, &s.pid_ns, &userns),
                    evaluate_ns_family("user", &self_user, &s.user_ns, &userns),
                ),
                clock_monotonic: clock_monotonic.clone(),
            };
            snaps.fold(eval_one(&first), |acc, snap| {
                let next = eval_one(&snap);
                ConfinementFeatures {
                    filesystem: combine_feature_observations(acc.filesystem, next.filesystem),
                    syscall_filter: combine_feature_observations(
                        acc.syscall_filter,
                        next.syscall_filter,
                    ),
                    network: combine_feature_observations(acc.network, next.network),
                    process_thread: combine_feature_observations(
                        acc.process_thread,
                        next.process_thread,
                    ),
                    clock_monotonic: clock_monotonic.clone(),
                }
            })
        }
    }
}

fn probe_live_features(workers: &WorkerTargets<'_>) -> ConfinementFeatures {
    let clock_monotonic = probe_monotonic_clock();
    if cfg!(target_os = "linux") {
        probe_linux_proc_features(Path::new("/proc"), workers, clock_monotonic)
    } else {
        ConfinementFeatures {
            filesystem: FeatureObservation::Absent,
            syscall_filter: FeatureObservation::Absent,
            network: FeatureObservation::Absent,
            process_thread: FeatureObservation::Absent,
            clock_monotonic,
        }
    }
}

enum BrokerCallError {
    NotRunning(String),
    SocketPathTooLong(PlaneError),
    Unknown(String),
}

fn call_broker_unix_classified(
    sock_path: &Path,
    request_id: &str,
    method: &str,
    args: JsonValue,
    timeout: Duration,
) -> Result<JsonValue, BrokerCallError> {
    let req = JsonValue::obj(vec![
        ("request_id", JsonValue::str_val(request_id)),
        ("method", JsonValue::str_val(method)),
        ("args", args),
    ]);
    let mut wire = req.to_canonical_string();
    wire.push('\n');
    if wire.len() > MAX_FRAME_BYTES {
        return Err(BrokerCallError::Unknown(
            "broker request exceeded MAX_FRAME_BYTES".into(),
        ));
    }
    check_unix_socket_path(sock_path).map_err(BrokerCallError::SocketPathTooLong)?;
    let slice = timeout.clamp(Duration::from_millis(1), SOCKET_POLL_SLICE);
    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) {
            BrokerCallError::NotRunning(format!("broker connect: {e}"))
        } else {
            BrokerCallError::Unknown(format!("broker connect: {e}"))
        }
    })?;
    stream
        .set_read_timeout(Some(slice))
        .and_then(|()| stream.set_write_timeout(Some(slice)))
        .map_err(|e| BrokerCallError::Unknown(format!("time limits: {e}")))?;
    let deadline = Instant::now() + timeout;
    let write_err = write_bounded_all(&mut stream, wire.as_bytes(), timeout, None).err();
    let remaining = deadline.saturating_duration_since(Instant::now());
    let raw = match read_bounded_line(&mut stream, remaining, None) {
        Ok(raw) => raw,
        Err((_, read_err)) => {
            let err = write_err.unwrap_or(read_err);
            return Err(BrokerCallError::Unknown(err.to_string()));
        }
    };
    let line = std::str::from_utf8(&raw)
        .map_err(|e| BrokerCallError::Unknown(format!("broker invalid utf-8: {e}")))?;
    let reply = parse_json(line.trim()).map_err(BrokerCallError::Unknown)?;
    let is_busy_fallback = reply.get("ok").and_then(JsonValue::as_bool) == Some(false)
        && reply
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            == Some("WORKSPACE_BUSY")
        && reply
            .get("meta")
            .and_then(|m| m.get("request_id"))
            .and_then(JsonValue::as_str)
            == Some("busy");
    if !is_busy_fallback
        && reply
            .get("meta")
            .and_then(|m| m.get("request_id"))
            .and_then(JsonValue::as_str)
            != Some(request_id)
    {
        return Err(BrokerCallError::Unknown(
            "broker reply request_id mismatch".into(),
        ));
    }
    Ok(reply)
}

fn call_broker_unix(
    sock_path: &Path,
    request_id: &str,
    method: &str,
    args: JsonValue,
    timeout: Duration,
) -> Result<JsonValue, PlaneError> {
    call_broker_unix_classified(sock_path, request_id, method, args, timeout).map_err(|e| match e {
        BrokerCallError::NotRunning(m) | BrokerCallError::Unknown(m) => {
            PlaneError::TransportInterrupted(m)
        }
        BrokerCallError::SocketPathTooLong(err) => err,
    })
}

fn probe_broker_socket(sock_path: &Path, was_admitted: bool) -> BrokerObservation {
    let sock_display = sock_path.to_string_lossy().into_owned();
    let down = |reason: String| {
        if was_admitted {
            BrokerObservation::Ended {
                socket_path: sock_display.clone(),
                reason,
            }
        } else {
            BrokerObservation::NotRunning
        }
    };
    let meta = match fs::symlink_metadata(sock_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return down("broker socket not found".into()),
        Err(e) => {
            return BrokerObservation::Unknown {
                reason: format!("cannot stat broker socket: {e}"),
            };
        }
    };
    if !meta.file_type().is_socket() {
        return BrokerObservation::Unknown {
            reason: "broker path is not a Unix socket".into(),
        };
    }
    let req_id = format!(
        "broker-probe-{}",
        BROKER_INSTANCE_SEQ.fetch_add(1, Ordering::SeqCst)
    );
    match call_broker_unix_classified(
        sock_path,
        &req_id,
        "confinement.probe",
        JsonValue::obj(vec![]),
        BROKER_PROBE_TIMEOUT,
    ) {
        Ok(reply)
            if reply.get("ok").and_then(JsonValue::as_bool) == Some(true)
                && reply
                    .get("meta")
                    .and_then(|m| m.get("adapter"))
                    .and_then(JsonValue::as_str)
                    == Some("hosted-egress-broker") =>
        {
            BrokerObservation::Running {
                socket_path: sock_display,
            }
        }
        Ok(reply)
            if reply
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str)
                == Some("WORKSPACE_BUSY") =>
        {
            BrokerObservation::Unknown {
                reason: "broker busy (WORKSPACE_BUSY); probe refused".into(),
            }
        }
        Ok(_) => BrokerObservation::Unknown {
            reason: "peer on broker socket did not answer valid broker probe".into(),
        },
        Err(BrokerCallError::NotRunning(reason)) => down(reason),
        Err(BrokerCallError::SocketPathTooLong(err)) => BrokerObservation::Unknown {
            reason: err.to_string(),
        },
        Err(BrokerCallError::Unknown(reason)) => BrokerObservation::Unknown { reason },
    }
}

fn build_confinement_report(
    os: String,
    features: ConfinementFeatures,
    broker_observation: BrokerObservation,
    participating_tools: bool,
    extra_hidden: Vec<String>,
) -> ConfinementReport {
    let filesystem = features.filesystem.is_applied() == Some(true);
    let syscall_filter = features.syscall_filter.is_applied() == Some(true);
    let network = features.network.is_applied() == Some(true);
    let process_thread = features.process_thread.is_applied() == Some(true);
    let clock_monotonic = features.clock_monotonic.is_applied() == Some(true);
    let broker_active = broker_observation.is_running();

    let mut hidden: BTreeSet<String> = extra_hidden.into_iter().collect();
    for name in features.unknown_families() {
        hidden.insert(format!("unknown:{name}"));
    }
    if matches!(broker_observation, BrokerObservation::Unknown { .. }) {
        hidden.insert("unknown:broker".into());
    }
    let hidden_features: Vec<String> = hidden.into_iter().collect();

    let all_confined = os == "linux"
        && filesystem
        && syscall_filter
        && network
        && process_thread
        && clock_monotonic
        && features.all_applied()
        && hidden_features.is_empty();
    let achieved_level = if all_confined && broker_active {
        HostedMediationLevel::BrokeredEffects
    } else if participating_tools {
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
        broker_active,
        hidden_features,
        achieved_level,
        kernel_fencing: false,
        features,
        broker_observation,
    }
}

/// Truthfully probe host confinement across the given running service workers
/// and an optional admitted broker, without overrides or spawning processes (`fos-bx8n`).
pub fn probe_live_host_confinement(
    participating_tools: bool,
    workers: WorkerTargets<'_>,
    broker: Option<&AdmittedBroker>,
) -> ConfinementReport {
    let broker_observation = broker.map_or(BrokerObservation::NotRunning, AdmittedBroker::observe);
    let extra_hidden = if matches!(workers, WorkerTargets::Running([])) {
        vec!["no_running_workers".into()]
    } else {
        Vec::new()
    };
    build_confinement_report(
        host_os_name().to_string(),
        probe_live_features(&workers),
        broker_observation,
        participating_tools,
        extra_hidden,
    )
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// Bytes were sent (or started sending) on the peer TCP connection, but the peer
    /// closed or timed out before acknowledging. Never proof that the frame arrived,
    /// yet valid if the peer independently observed the broker-MACd frame.
    SentAnswerUnknown,
    /// The peer acknowledged receipt of the broker-MACd frame.
    PeerAcknowledged,
}

impl DeliveryOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SentAnswerUnknown => "sent_answer_unknown",
            Self::PeerAcknowledged => "peer_acknowledged",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerReceipt {
    pub receipt_id: String,
    pub zone_id: String,
    pub grant_id: String,
    pub destination: String,
    pub payload_digest: String,
    pub broker_tag: String,
    pub delivery: DeliveryOutcome,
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
            thread::scope(|scope| {
                let mut live: Vec<thread::ScopedJoinHandle<'_, ()>> = Vec::new();
                for incoming in listener.incoming() {
                    wait_for_room(&mut live, &stop_c);
                    if stop_c.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        continue;
                    };
                    let (stop_r, events_r) = (&stop_c, &events_c);
                    if let Ok(worker) = thread::Builder::new().spawn_scoped(scope, move || {
                        serve_peer_connection(stream, stop_r, events_r);
                    }) {
                        live.push(worker);
                    }
                }
            });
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

    fn teardown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.thread.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the connection only wakes the listener, which then sees `stop`"
            )]
            let _ = TcpStream::connect(self.addr);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a listener that panicked has ended as well"
            )]
            let _ = h.join();
        }
    }

    pub fn shutdown(mut self) {
        self.teardown();
    }
}

impl Drop for ObservingPeer {
    fn drop(&mut self) {
        self.teardown();
    }
}

fn serve_peer_connection(
    mut stream: TcpStream,
    stop: &AtomicBool,
    events: &Mutex<Vec<ObservedPeerEvent>>,
) {
    let limits = stream
        .set_read_timeout(Some(SOCKET_POLL_SLICE))
        .and_then(|()| stream.set_write_timeout(Some(SOCKET_POLL_SLICE)));
    if limits.is_err() {
        return;
    }
    let (raw_buf, complete) = match read_bounded_line(&mut stream, SOCKET_IO_TIMEOUT, Some(stop)) {
        Ok(buf) => (buf, true),
        Err((partial, _)) => (partial, false),
    };
    if stop.load(Ordering::SeqCst) && raw_buf.is_empty() {
        return;
    }
    let parsed = if complete {
        std::str::from_utf8(&raw_buf)
            .ok()
            .and_then(|s| parse_json(s.trim()).ok())
            .filter(|v| v.as_object().is_some_and(|o| o.len() == 5))
    } else {
        None
    };
    let mut ev = if let Some(val) = parsed {
        ObservedPeerEvent {
            seq: 0,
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
            seq: 0,
            zone_id: "unmediated".to_string(),
            destination: "unmediated".to_string(),
            payload_digest: blake3_hex(&raw_buf),
            broker_receipt_id: None,
            broker_tag: None,
        }
    };
    let seq = {
        let Ok(mut guard) = events.lock() else {
            return;
        };
        let seq = (guard.len() as u64).saturating_add(1);
        ev.seq = seq;
        guard.push(ev);
        seq
    };
    let ack = JsonValue::obj(vec![
        ("peer_ok", JsonValue::Bool(true)),
        ("seq", JsonValue::from(seq)),
    ]);
    let mut wire = ack.to_canonical_string();
    wire.push('\n');
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a caller that is gone needs no reply"
    )]
    let _ = write_bounded_all(&mut stream, wire.as_bytes(), SOCKET_IO_TIMEOUT, Some(stop));
}

fn send_tcp_frame_on_stream(
    stream: &mut TcpStream,
    payload: &JsonValue,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<JsonValue, PlaneError> {
    let slice = timeout.clamp(Duration::from_millis(1), SOCKET_POLL_SLICE);
    stream
        .set_read_timeout(Some(slice))
        .and_then(|()| stream.set_write_timeout(Some(slice)))
        .map_err(|e| PlaneError::TransportInterrupted(format!("time limits: {e}")))?;
    let mut wire = payload.to_canonical_string();
    wire.push('\n');
    if wire.len() > MAX_FRAME_BYTES {
        return Err(PlaneError::TransportInterrupted(
            "peer request exceeded MAX_FRAME_BYTES".into(),
        ));
    }
    write_bounded_all(stream, wire.as_bytes(), timeout, stop)?;
    let raw = read_bounded_line(stream, timeout, stop).map_err(|(_, e)| e)?;
    let line = std::str::from_utf8(&raw)
        .map_err(|e| PlaneError::TransportInterrupted(format!("peer invalid utf-8: {e}")))?;
    parse_json(line.trim()).map_err(PlaneError::TransportInterrupted)
}

fn send_tcp_frame(addr: SocketAddr, payload: &JsonValue) -> Result<JsonValue, PlaneError> {
    let mut stream = TcpStream::connect_timeout(&addr, SOCKET_IO_TIMEOUT)
        .map_err(|e| PlaneError::TransportInterrupted(format!("peer connect failed: {e}")))?;
    send_tcp_frame_on_stream(&mut stream, payload, SOCKET_IO_TIMEOUT, None)
}

struct PendingForward {
    req_id: String,
    peer_addr: SocketAddr,
    zone_id: String,
    anchor_digest: String,
    grant_id: String,
    destination: String,
    payload_digest: String,
}

enum PreparedDispatch {
    Immediate(JsonValue),
    Forward(PendingForward),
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

    fn prepare_request(&self, line: &str) -> PreparedDispatch {
        let req = match parse_json(line) {
            Ok(v) => v,
            Err(e) => return PreparedDispatch::Immediate(self.err("invalid", "PARSE_ERROR", &e)),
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
            "confinement.probe" => PreparedDispatch::Immediate(reply::success(
                self.meta(&req_id, "fos.confinement.probe.v1"),
                self.confinement.to_json(),
            )),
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
                        return PreparedDispatch::Immediate(self.err(
                            &req_id,
                            "INVALID_ARGUMENT",
                            "`untrusted_taint` must be an explicit boolean",
                        ));
                    }
                };
                if zone_id.contains('\0')
                    || destination.contains('\0')
                    || grant_id.contains('\0')
                    || anchor_digest.contains('\0')
                {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "INVALID_ARGUMENT",
                        "egress parameters must not contain NUL bytes",
                    ));
                }
                let payload = match args.get("payload") {
                    None | Some(JsonValue::Null) => "",
                    Some(JsonValue::Str(s)) => s.as_str(),
                    Some(_) => {
                        return PreparedDispatch::Immediate(self.err(
                            &req_id,
                            "INVALID_ARGUMENT",
                            "`payload` must be a string",
                        ));
                    }
                };
                // Never echo raw payload in diagnostics; digest immediately!
                let payload_digest = blake3_hex(payload.as_bytes());

                let Some(anchor) = self.anchors.get(zone_id) else {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "INVALID_TRUST_ANCHOR",
                        "zone trust anchor digest mismatch",
                    ));
                };
                if !ct_eq(anchor.anchor_digest.as_bytes(), anchor_digest.as_bytes()) {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "INVALID_TRUST_ANCHOR",
                        "zone trust anchor digest mismatch",
                    ));
                }
                // `fos-bx8n`: if policy requires brokering and host lacks required confinement, REFUSE!
                if anchor.require_brokered && !self.confinement.supports_brokered_effects() {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "REQUIRED_POSTURE_UNAVAILABLE",
                        "policy requires BROKERED_EFFECTS but host confinement is degraded or absent",
                    ));
                }
                // §22.13 prompt-injection exfiltration refusal!
                if untrusted_taint || !anchor.allowed_destinations.contains(destination) {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "EGRESS_DENIED_POLICY",
                        "untrusted taint or unapproved destination refused by egress broker",
                    ));
                }
                // `fos-jin4`: enforce active outbound grant and fail closed after withdrawal!
                let Some(grant) = self.grants.get(grant_id) else {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "GRANT_NOT_FOUND",
                        "outbound grant does not exist",
                    ));
                };
                if grant.zone_id != zone_id {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "GRANT_NOT_FOUND",
                        "outbound grant does not exist",
                    ));
                }
                if grant.destination != destination {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "GRANT_SCOPE_MISMATCH",
                        "outbound grant does not cover requested destination",
                    ));
                }
                if !grant.active {
                    return PreparedDispatch::Immediate(self.err(
                        &req_id,
                        "GRANT_WITHDRAWN",
                        "outbound grant was withdrawn mid-session",
                    ));
                }

                PreparedDispatch::Forward(PendingForward {
                    req_id,
                    peer_addr: self.peer_addr,
                    zone_id: zone_id.to_string(),
                    anchor_digest: anchor_digest.to_string(),
                    grant_id: grant_id.to_string(),
                    destination: destination.to_string(),
                    payload_digest,
                })
            }
            other => PreparedDispatch::Immediate(self.err(
                &req_id,
                "UNKNOWN_METHOD",
                &format!("unknown broker method `{other}`"),
            )),
        }
    }

    /// Re-check anchor, posture, destination policy, and grant right after TCP connect
    /// succeeded, then mint and record the receipt as `SentAnswerUnknown` immediately
    /// before writing bytes on the socket. If policy, posture, or grant changed while
    /// connecting, returns `Err(refusal)` and records nothing (no bytes leave the host).
    fn commit_before_send(
        &mut self,
        pending: &PendingForward,
    ) -> Result<(String, JsonValue), JsonValue> {
        let Some(anchor) = self.anchors.get(&pending.zone_id) else {
            return Err(self.err(
                &pending.req_id,
                "INVALID_TRUST_ANCHOR",
                "zone trust anchor digest mismatch",
            ));
        };
        if !ct_eq(
            anchor.anchor_digest.as_bytes(),
            pending.anchor_digest.as_bytes(),
        ) {
            return Err(self.err(
                &pending.req_id,
                "INVALID_TRUST_ANCHOR",
                "zone trust anchor digest mismatch",
            ));
        }
        if anchor.require_brokered && !self.confinement.supports_brokered_effects() {
            return Err(self.err(
                &pending.req_id,
                "REQUIRED_POSTURE_UNAVAILABLE",
                "policy requires BROKERED_EFFECTS but host confinement is degraded or absent",
            ));
        }
        if !anchor.allowed_destinations.contains(&pending.destination) {
            return Err(self.err(
                &pending.req_id,
                "EGRESS_DENIED_POLICY",
                "untrusted taint or unapproved destination refused by egress broker",
            ));
        }
        let Some(grant) = self.grants.get(&pending.grant_id) else {
            return Err(self.err(
                &pending.req_id,
                "GRANT_NOT_FOUND",
                "outbound grant does not exist",
            ));
        };
        if grant.zone_id != pending.zone_id {
            return Err(self.err(
                &pending.req_id,
                "GRANT_NOT_FOUND",
                "outbound grant does not exist",
            ));
        }
        if grant.destination != pending.destination {
            return Err(self.err(
                &pending.req_id,
                "GRANT_SCOPE_MISMATCH",
                "outbound grant does not cover requested destination",
            ));
        }
        if !grant.active {
            return Err(self.err(
                &pending.req_id,
                "GRANT_WITHDRAWN",
                "outbound grant was withdrawn mid-session",
            ));
        }

        let receipt_id = format!("brk-rcpt-{}", self.next_receipt_seq);
        self.next_receipt_seq = self.next_receipt_seq.saturating_add(1);
        let broker_tag = Self::compute_tag(
            &self.broker_secret,
            &receipt_id,
            &pending.zone_id,
            &pending.destination,
            &pending.payload_digest,
        );
        let peer_frame = JsonValue::obj(vec![
            ("zone_id", JsonValue::str_val(&pending.zone_id)),
            ("destination", JsonValue::str_val(&pending.destination)),
            (
                "payload_digest",
                JsonValue::str_val(&pending.payload_digest),
            ),
            ("broker_receipt_id", JsonValue::str_val(&receipt_id)),
            ("broker_tag", JsonValue::str_val(&broker_tag)),
        ]);
        self.issued_receipts.insert(
            receipt_id.clone(),
            BrokerReceipt {
                receipt_id: receipt_id.clone(),
                zone_id: pending.zone_id.clone(),
                grant_id: pending.grant_id.clone(),
                destination: pending.destination.clone(),
                payload_digest: pending.payload_digest.clone(),
                broker_tag,
                delivery: DeliveryOutcome::SentAnswerUnknown,
            },
        );
        Ok((receipt_id, peer_frame))
    }

    fn mark_acknowledged(&mut self, pending: &PendingForward, receipt_id: &str) -> JsonValue {
        if let Some(rcpt) = self.issued_receipts.get_mut(receipt_id) {
            rcpt.delivery = DeliveryOutcome::PeerAcknowledged;
        }
        reply::success(
            self.meta(&pending.req_id, "fos.egress.dispatch.v1"),
            JsonValue::obj(vec![
                ("receipt_id", JsonValue::str_val(receipt_id)),
                ("destination", JsonValue::str_val(&pending.destination)),
                (
                    "payload_digest",
                    JsonValue::str_val(&pending.payload_digest),
                ),
                ("delivered_via_broker", JsonValue::Bool(true)),
                (
                    "delivery",
                    JsonValue::str_val(DeliveryOutcome::PeerAcknowledged.as_str()),
                ),
            ]),
        )
    }

    fn sent_answer_unknown(&self, req_id: &str, receipt_id: &str, reason: &str) -> JsonValue {
        let meta = self.meta(req_id, reply::ERROR_SCHEMA);
        reply::refusal(
            meta,
            "OUTCOME_UNKNOWN",
            &format!("frame sent to peer, answer unknown: {reason}"),
            JsonValue::obj(vec![
                ("receipt_id", JsonValue::str_val(receipt_id)),
                (
                    "delivery",
                    JsonValue::str_val(DeliveryOutcome::SentAnswerUnknown.as_str()),
                ),
                ("delivered_via_broker", JsonValue::Bool(false)),
            ]),
        )
    }
}

fn serve_broker_connection(mut stream: UnixStream, state: &Mutex<BrokerState>, stop: &AtomicBool) {
    let limits = stream
        .set_read_timeout(Some(SOCKET_POLL_SLICE))
        .and_then(|()| stream.set_write_timeout(Some(SOCKET_POLL_SLICE)));
    if limits.is_err() {
        return;
    }
    let Ok(raw) = read_bounded_line(&mut stream, SOCKET_IO_TIMEOUT, Some(stop)) else {
        return;
    };
    let Ok(line) = std::str::from_utf8(&raw) else {
        return;
    };
    let prepared = {
        let Ok(guard) = state.lock() else {
            return;
        };
        guard.prepare_request(line.trim())
    };
    let reply = match prepared {
        PreparedDispatch::Immediate(r) => r,
        PreparedDispatch::Forward(pending) => {
            // Connect to peer WITHOUT holding `BrokerState` lock. If connect fails,
            // no frame left the host and no receipt is recorded.
            match TcpStream::connect_timeout(&pending.peer_addr, SOCKET_IO_TIMEOUT) {
                Err(e) => {
                    let Ok(guard) = state.lock() else {
                        return;
                    };
                    guard.err(
                        &pending.req_id,
                        "PEER_ERROR",
                        &format!("peer connect failed: {e}"),
                    )
                }
                Ok(mut peer_stream) => {
                    let committed = {
                        let Ok(mut guard) = state.lock() else {
                            return;
                        };
                        guard.commit_before_send(&pending)
                    };
                    match committed {
                        Err(refusal) => refusal,
                        Ok((receipt_id, peer_frame)) => {
                            // Perform peer TCP write + ack read WITHOUT holding `BrokerState` lock.
                            match send_tcp_frame_on_stream(
                                &mut peer_stream,
                                &peer_frame,
                                SOCKET_IO_TIMEOUT,
                                Some(stop),
                            ) {
                                Ok(_) => {
                                    let Ok(mut guard) = state.lock() else {
                                        return;
                                    };
                                    guard.mark_acknowledged(&pending, &receipt_id)
                                }
                                Err(e) => {
                                    let Ok(guard) = state.lock() else {
                                        return;
                                    };
                                    guard.sent_answer_unknown(
                                        &pending.req_id,
                                        &receipt_id,
                                        &e.to_string(),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    let mut wire = reply.to_canonical_string();
    wire.push('\n');
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a caller that is gone needs no reply"
    )]
    let _ = write_bounded_all(&mut stream, wire.as_bytes(), SOCKET_IO_TIMEOUT, Some(stop));
}

fn reject_busy_broker(mut stream: UnixStream, state: &Mutex<BrokerState>, stop: &AtomicBool) {
    let req_id = peek_buffered_json(&mut stream)
        .and_then(|req| {
            req.get("request_id")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| "busy".to_owned());
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    const BUSY_WRITE_LIMIT: Duration = Duration::from_millis(100);
    if stream.set_write_timeout(Some(BUSY_WRITE_LIMIT)).is_err() {
        return;
    }
    const MSG: &str = "too many open connections; nothing was done. Retry shortly";
    let reply = match state.lock() {
        Ok(guard) => guard.err(&req_id, "WORKSPACE_BUSY", MSG),
        Err(_) => {
            let meta = JsonValue::obj(vec![
                ("embedding", JsonValue::str_val("Hosted")),
                ("os", JsonValue::str_val(host_os_name())),
                ("adapter", JsonValue::str_val("hosted-egress-broker")),
                ("posture", JsonValue::str_val("OBSERVE_ONLY")),
                ("kernel_fencing", JsonValue::Bool(false)),
                ("request_id", JsonValue::str_val(&req_id)),
                ("schema", JsonValue::str_val(reply::ERROR_SCHEMA)),
                (
                    "anchor",
                    EpistemicValue::Unknown {
                        reason: "live-only".into(),
                    }
                    .to_json(),
                ),
            ]);
            reply::refusal(meta, "WORKSPACE_BUSY", MSG, JsonValue::Null)
        }
    };
    let mut wire = reply.to_canonical_string();
    wire.push('\n');
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort bounded busy refusal; client may have closed already"
    )]
    let _ = write_bounded_all(&mut stream, wire.as_bytes(), BUSY_WRITE_LIMIT, Some(stop));
}

/// Real Unix-socket Hosted Egress Broker (`profile_root/broker.sock`).
pub struct EgressBroker {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    wake: UnixStream,
    state: Arc<Mutex<BrokerState>>,
    thread: Option<JoinHandle<()>>,
}

impl EgressBroker {
    pub fn start(
        jail: &ProfileJail,
        confinement: ConfinementReport,
        peer_addr: SocketAddr,
    ) -> Result<Self, PlaneError> {
        check_profile_socket_paths(jail.root())?;
        confinement.validate()?;
        let sock_path = jail.resolve_rel(BROKER_SOCK)?;
        if let Ok(meta) = sock_path.symlink_metadata()
            && !meta.file_type().is_socket()
        {
            return Err(PlaneError::LivePathForbidden(format!(
                "refusing to unlink non-socket broker path {}",
                sock_path.display()
            )));
        }
        let (listener, sock_path) = HostedServer::bind_private_unix_socket(jail, BROKER_SOCK)?;
        let wake = listener_wake(&listener).inspect_err(|_| {
            durable::discard(&sock_path);
        })?;

        let broker_secret = generate_broker_secret(&sock_path, peer_addr).inspect_err(|_| {
            durable::discard(&sock_path);
        })?;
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
            thread::scope(|scope| {
                let mut live: Vec<thread::ScopedJoinHandle<'_, ()>> = Vec::new();
                let mut idle = Duration::from_micros(200);
                while !stop_c.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            idle = Duration::from_micros(200);
                            live.retain(|worker| !worker.is_finished());
                            if stop_c.load(Ordering::SeqCst) {
                                break;
                            }
                            if live.len() >= MAX_CONCURRENT_CONNS {
                                reject_busy_broker(stream, &state_c, &stop_c);
                                continue;
                            }
                            if stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            let (state_r, stop_r) = (&state_c, &stop_c);
                            if let Ok(worker) =
                                thread::Builder::new().spawn_scoped(scope, move || {
                                    serve_broker_connection(stream, state_r, stop_r);
                                })
                            {
                                live.push(worker);
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            live.retain(|worker| !worker.is_finished());
                            if stop_c.load(Ordering::SeqCst) {
                                break;
                            }
                            thread::sleep(idle);
                            idle = (idle * 2).min(Duration::from_millis(50));
                        }
                        Err(_) => {
                            live.retain(|worker| !worker.is_finished());
                            if stop_c.load(Ordering::SeqCst) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            });
        });

        Ok(Self {
            sock_path,
            stop,
            wake,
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
        call_broker_unix(&self.sock_path, request_id, method, args, SOCKET_IO_TIMEOUT)
    }

    fn teardown(&mut self) -> Result<bool, PlaneError> {
        self.stop.store(true, Ordering::SeqCst);
        wake_listener(&self.wake);
        if let Some(h) = self.thread.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a listener that panicked has ended as well"
            )]
            let _ = h.join();
        }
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

    pub fn shutdown(mut self) -> Result<bool, PlaneError> {
        self.teardown()
    }
}

impl Drop for EgressBroker {
    fn drop(&mut self) {
        #[expect(clippy::let_underscore_must_use, reason = "Drop cannot return Result")]
        let _ = self.teardown();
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
    check_profile_socket_paths(profile_root)?;
    let jail = ProfileJail::open(profile_root)?;
    let peer = ObservingPeer::start()?;
    let probe_before_broker = probe_live_host_confinement(true, WorkerTargets::Running(&[]), None);
    let broker = EgressBroker::start(&jail, probe_before_broker.clone(), peer.addr())?;
    let admitted = AdmittedBroker::admit(broker.socket_path())?;
    let real_probe =
        probe_live_host_confinement(true, WorkerTargets::Running(&[]), Some(&admitted));
    broker.set_confinement(real_probe.clone())?;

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

    // 1. `fos-bx8n`: Honest host confinement probe: no broker before start -> never claims broker;
    //    live broker observed after admission; disabling `syscall_filter` degrades & blocks!
    let expected_full = if real_probe.os == "linux"
        && real_probe.features.all_applied()
        && real_probe.broker_active
    {
        "BROKERED_EFFECTS"
    } else {
        "COOPERATIVE_GATE"
    };
    let full_posture = real_probe.achieved_level.as_str();
    let no_broker_honest = !probe_before_broker.broker_active
        && probe_before_broker.broker_observation == BrokerObservation::NotRunning
        && !probe_before_broker.supports_brokered_effects();
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-bx8n",
        "probe_real_host_confinement",
        full_posture,
        expected_full,
        full_posture,
        no_broker_honest
            && full_posture == expected_full
            && real_probe.broker_active
            && !real_probe.kernel_fencing
            && real_probe.validate().is_ok(),
    );

    let confined_features = ConfinementFeatures {
        filesystem: FeatureObservation::Applied("mnt ns isolated".into()),
        syscall_filter: FeatureObservation::Applied("Seccomp=2 NoNewPrivs=1".into()),
        network: FeatureObservation::Applied("net ns isolated".into()),
        process_thread: FeatureObservation::Applied("pid+user ns isolated".into()),
        clock_monotonic: FeatureObservation::Applied("monotonic clock observed".into()),
    };
    let confined_control = build_confinement_report(
        "linux".into(),
        confined_features.clone(),
        real_probe.broker_observation.clone(),
        true,
        Vec::new(),
    );
    let mut degraded_features = confined_features;
    degraded_features.syscall_filter =
        FeatureObservation::PresentDisabled("Seccomp=0 NoNewPrivs=0".into());
    let degraded_probe = build_confinement_report(
        "linux".into(),
        degraded_features,
        real_probe.broker_observation.clone(),
        true,
        Vec::new(),
    );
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
        "BROKERED_EFFECTS->COOPERATIVE_GATE,REQUIRED_POSTURE_UNAVAILABLE,peer=0",
        &format!(
            "{}->{deg_posture},{deg_code},peer={}",
            confined_control.achieved_level.as_str(),
            peer.received_count()
        ),
        confined_control.achieved_level == HostedMediationLevel::BrokeredEffects
            && confined_control.validate().is_ok()
            && deg_posture == "COOPERATIVE_GATE"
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

    // 4. `fos-exeh`: Clean teardown of broker socket + observing peer listener,
    //    and verify re-probing the admitted broker observes it ended!
    let broker_clean = broker.shutdown()?;
    peer.shutdown();
    let probe_after_end =
        probe_live_host_confinement(true, WorkerTargets::Running(&[]), Some(&admitted));
    let broker_ended_ok = !probe_after_end.broker_active
        && matches!(
            probe_after_end.broker_observation,
            BrokerObservation::Ended { .. }
        )
        && !probe_after_end.supports_brokered_effects();
    push_step(
        &mut steps,
        &mut step_idx,
        "fos-exeh",
        "clean_broker_and_peer_teardown",
        full_posture,
        "broker_sock_removed=true,broker_ended=true",
        &format!("broker_sock_removed={broker_clean},broker_ended={broker_ended_ok}"),
        broker_clean && broker_ended_ok,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = crate::witness::short_test_dir(tag);
            if dir.exists() {
                fs::remove_dir_all(&dir).expect("clean prior test dir");
            }
            fs::create_dir_all(&dir).expect("create test dir");
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort temp cleanup")]
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_worker_proc(proc_root: &Path, pid: u32, suffix: u32, status: &str) -> PathBuf {
        let dir = proc_root.join(pid.to_string());
        let ns_dir = dir.join("ns");
        fs::create_dir_all(&ns_dir).expect("mkdir worker ns");
        fs::write(dir.join("status"), status).expect("worker status");
        for (ns, base) in [
            ("mnt", 4026532200u32),
            ("net", 4026532300u32),
            ("pid", 4026532400u32),
            ("user", 4026532500u32),
        ] {
            symlink(format!("{ns}:[{}]", base + suffix), ns_dir.join(ns)).expect("worker ns");
        }
        dir
    }

    fn write_confined_linux_proc(proc_root: &Path) -> PathBuf {
        let self_ns = proc_root.join("self/ns");
        for d in [
            &self_ns,
            &proc_root.join("sys/user"),
            &proc_root.join("sys/kernel"),
        ] {
            fs::create_dir_all(d).expect("mkdir");
        }
        let plane_status = "Name:\tplane\nNoNewPrivs:\t0\nSeccomp:\t0\n";
        let worker_status = "Name:\tworker\nNoNewPrivs:\t1\nSeccomp:\t2\n";
        fs::write(proc_root.join("self/status"), plane_status).expect("self/status");
        fs::write(proc_root.join("sys/user/max_user_namespaces"), "1024\n").expect("max_user_ns");
        fs::write(
            proc_root.join("sys/kernel/unprivileged_userns_clone"),
            "1\n",
        )
        .expect("clone");
        for (ns, p) in [
            ("mnt", "mnt:[4026531840]"),
            ("net", "net:[4026531992]"),
            ("pid", "pid:[4026531836]"),
            ("user", "user:[4026531837]"),
        ] {
            symlink(p, self_ns.join(ns)).expect("self ns");
        }
        write_worker_proc(proc_root, 4242, 1, worker_status)
    }

    fn all_applied_features() -> ConfinementFeatures {
        ConfinementFeatures {
            filesystem: FeatureObservation::Applied("verified confined rootfs".into()),
            syscall_filter: FeatureObservation::Applied(
                "worker Seccomp=2 NoNewPrivs=1 differs from plane Seccomp=0 NoNewPrivs=0".into(),
            ),
            network: FeatureObservation::Applied(
                "worker net ns net:[4026532301] differs from parent net:[4026531992]".into(),
            ),
            process_thread: FeatureObservation::Applied(
                "worker pid ns pid:[4026532401] differs from parent pid:[4026531836]; worker user ns user:[4026532501] differs from parent user:[4026531837]".into(),
            ),
            clock_monotonic: probe_monotonic_clock(),
        }
    }

    fn eval_linux(
        proc_root: &Path,
        workers: WorkerTargets<'_>,
        broker: BrokerObservation,
        participating: bool,
    ) -> ConfinementReport {
        let features = probe_linux_proc_features(proc_root, &workers, probe_monotonic_clock());
        let extra_hidden = if matches!(workers, WorkerTargets::Running([])) {
            vec!["no_running_workers".into()]
        } else {
            Vec::new()
        };
        build_confinement_report(
            "linux".into(),
            features,
            broker,
            participating,
            extra_hidden,
        )
    }

    fn start_admitted_broker(
        tag: &str,
    ) -> (
        TempDir,
        ProfileJail,
        ObservingPeer,
        EgressBroker,
        AdmittedBroker,
    ) {
        let dir = TempDir::new(tag);
        let jail = ProfileJail::open(&dir.0).expect("jail");
        let peer = ObservingPeer::start().expect("peer");
        let init = probe_live_host_confinement(true, WorkerTargets::Running(&[]), None);
        let broker = EgressBroker::start(&jail, init, peer.addr()).expect("start broker");
        let admitted = AdmittedBroker::admit(broker.socket_path()).expect("admit");
        (dir, jail, peer, broker, admitted)
    }

    fn assert_strict_refuses(jail: &ProfileJail, peer: &ObservingPeer, report: ConfinementReport) {
        let broker = EgressBroker::start(jail, report, peer.addr()).expect("start broker");
        let anchor = broker
            .register_zone("z", &["api.approved.internal"], true)
            .expect("zone");
        broker
            .issue_grant("g", "z", "api.approved.internal")
            .expect("grant");
        let reply = broker
            .call(
                "req-s",
                "egress.dispatch",
                JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val("z")),
                    ("zone_anchor", JsonValue::str_val(&anchor)),
                    ("grant_id", JsonValue::str_val("g")),
                    ("destination", JsonValue::str_val("api.approved.internal")),
                    ("untrusted_taint", JsonValue::Bool(false)),
                    ("payload", JsonValue::str_val("blocked")),
                ]),
            )
            .expect("reply");
        assert_eq!(
            reply
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("REQUIRED_POSTURE_UNAVAILABLE")
        );
        assert_eq!(peer.received_count(), 0);
        assert!(broker.shutdown().expect("shutdown"));
    }

    /// Catches old `status.contains("Seccomp:")`, `Path::exists("/proc/self/ns/...")`,
    /// claiming applied features with zero workers, or letting one confined worker hide
    /// an unconfined sibling worker.
    #[test]
    fn fos_bx8n_present_but_disabled_feature_lowers_posture() {
        let dir = TempDir::new("disabled");
        let proc_root = dir.0.join("proc");
        let child_dir = write_confined_linux_proc(&proc_root);
        let (_bdir, jail, peer, live_broker, admitted) = start_admitted_broker("disabled-brk");
        let run = |w: &[u32]| {
            eval_linux(
                &proc_root,
                WorkerTargets::Running(w),
                admitted.observe(),
                true,
            )
        };
        let set_worker_status = |text: &str| {
            fs::write(child_dir.join("status"), text).expect("write worker status");
        };

        // Zero running workers -> nothing is applied and the answer says so.
        let no_workers = run(&[]);
        assert!(
            !no_workers.filesystem
                && !no_workers.syscall_filter
                && !no_workers.network
                && !no_workers.process_thread
        );
        assert!(
            no_workers
                .hidden_features
                .iter()
                .any(|h| h == "no_running_workers")
        );
        assert_eq!(
            no_workers.achieved_level,
            HostedMediationLevel::CooperativeGate
        );

        // Distinct worker seccomp/net/pid+user are Applied, while mnt ns alone is not enough
        // to claim filesystem confinement (`CooperativeGate`, not `BrokeredEffects`).
        let base = run(&[4242]);
        assert!(base.syscall_filter && base.network && base.process_thread && base.clock_monotonic);
        assert!(!base.filesystem);
        assert!(matches!(
            base.features.filesystem,
            FeatureObservation::EnabledNotApplied(_)
        ));
        assert_eq!(base.achieved_level, HostedMediationLevel::CooperativeGate);
        assert!(base.hidden_features.is_empty());

        // A second unconfined worker lowers applied families even though worker 4242 is confined.
        let sibling_dir = write_worker_proc(&proc_root, 4243, 2, "NoNewPrivs:\t1\nSeccomp:\t2\n");
        fs::remove_file(sibling_dir.join("ns/mnt")).expect("rm sibling mnt");
        symlink("mnt:[4026531840]", sibling_dir.join("ns/mnt")).expect("shared sibling mnt");
        fs::remove_file(sibling_dir.join("ns/net")).expect("rm sibling net");
        symlink("net:[4026531992]", sibling_dir.join("ns/net")).expect("shared sibling net");
        let mixed = run(&[4242, 4243]);
        assert!(!mixed.filesystem && !mixed.network);
        assert!(matches!(
            mixed.features.network,
            FeatureObservation::EnabledNotApplied(_)
        ));
        assert_eq!(mixed.achieved_level, HostedMediationLevel::CooperativeGate);

        // Present in status, disabled (`Seccomp: 0`), then `NoNewPrivs: 0`.
        set_worker_status("NoNewPrivs:\t1\nSeccomp:\t0\n");
        let dis_sec = run(&[4242]);
        assert_eq!(
            (
                dis_sec.features.syscall_filter.is_present(),
                dis_sec.features.syscall_filter.is_enabled(),
                dis_sec.features.syscall_filter.is_applied()
            ),
            (Some(true), Some(false), Some(false))
        );
        assert_eq!(
            dis_sec.achieved_level,
            HostedMediationLevel::CooperativeGate
        );

        set_worker_status("NoNewPrivs:\t0\nSeccomp:\t2\n");
        let dis_nnp = run(&[4242]);
        assert!(matches!(
            dis_nnp.features.syscall_filter,
            FeatureObservation::PresentDisabled(_)
        ));
        assert_eq!(
            dis_nnp.achieved_level,
            HostedMediationLevel::CooperativeGate
        );

        // Namespaces present, disabled via sysctl (`max_user_namespaces=0`).
        set_worker_status("NoNewPrivs:\t1\nSeccomp:\t2\n");
        fs::write(proc_root.join("sys/user/max_user_namespaces"), "0\n").expect("userns 0");
        let dis_ns = run(&[4242]);
        assert!(matches!(
            dis_ns.features.filesystem,
            FeatureObservation::PresentDisabled(_)
        ));
        assert!(!dis_ns.network);
        assert_eq!(dis_ns.achieved_level, HostedMediationLevel::CooperativeGate);

        // Enabled on host, NOT applied to the worker (worker shares parent mnt ns).
        fs::write(proc_root.join("sys/user/max_user_namespaces"), "1024\n")
            .expect("restore userns");
        fs::remove_file(child_dir.join("ns/mnt")).expect("rm child mnt");
        symlink("mnt:[4026531840]", child_dir.join("ns/mnt")).expect("shared mnt");
        let unapplied = run(&[4242]);
        assert_eq!(
            (
                unapplied.features.filesystem.is_enabled(),
                unapplied.features.filesystem.is_applied()
            ),
            (Some(true), Some(false))
        );
        assert_eq!(
            unapplied.achieved_level,
            HostedMediationLevel::CooperativeGate
        );

        assert!(live_broker.shutdown().expect("shutdown"));
        assert_strict_refuses(&jail, &peer, dis_sec);
        peer.shutdown();
    }

    /// Catches old `unwrap_or_default()` / `.exists()` swallowing read errors and reporting
    /// plain `false` instead of marking unreadable probes unknown in `hidden_features`.
    #[test]
    fn fos_bx8n_unreadable_probe_is_unknown_and_lowers_posture() {
        let dir = TempDir::new("unreadable");
        let proc_root = dir.0.join("proc");
        let _child_dir = write_confined_linux_proc(&proc_root);
        let (_bdir, jail, peer, live_broker, admitted) = start_admitted_broker("unreadable-brk");
        let run = |w| eval_linux(&proc_root, w, admitted.observe(), true);
        let base = run(WorkerTargets::Running(&[4242]));
        assert!(base.syscall_filter && base.network && base.process_thread);
        assert!(base.hidden_features.is_empty());

        // Unreadable `self/status` (directory fails read even as root) -> unknown on wire too.
        fs::remove_file(proc_root.join("self/status")).expect("rm status");
        fs::create_dir(proc_root.join("self/status")).expect("dir status");
        let unk_status = run(WorkerTargets::Running(&[4242]));
        assert!(unk_status.features.syscall_filter.is_unknown());
        assert_eq!(
            unk_status.achieved_level,
            HostedMediationLevel::CooperativeGate
        );
        assert!(
            unk_status
                .hidden_features
                .iter()
                .any(|h| h == "unknown:syscall_filter")
        );
        assert!(
            unk_status
                .to_json()
                .to_canonical_string()
                .contains("\"unknown:syscall_filter\"")
        );
        assert!(unk_status.validate().is_ok());

        // Refusal: stripping `unknown:<family>` from `hidden_features` fails `validate()`.
        let mut disguised = unk_status.clone();
        disguised.hidden_features.clear();
        assert!(disguised.validate().is_err());

        // Invalid UTF-8 status -> unknown.
        fs::remove_dir(proc_root.join("self/status")).expect("rm dir");
        fs::write(proc_root.join("self/status"), [0xffu8, 0xfe, b'\n']).expect("bad utf8");
        assert!(
            run(WorkerTargets::Running(&[4242]))
                .features
                .syscall_filter
                .is_unknown()
        );

        // Unreadable `self/ns/net` (regular file causes `read_link` to fail even as root).
        fs::write(
            proc_root.join("self/status"),
            "Name:\tplane\nNoNewPrivs:\t0\nSeccomp:\t0\n",
        )
        .expect("ok");
        fs::remove_file(proc_root.join("self/ns/net")).expect("rm net");
        fs::write(proc_root.join("self/ns/net"), b"not-a-link").expect("file net");
        let unk_net = run(WorkerTargets::Running(&[4242]));
        assert!(unk_net.features.network.is_unknown());
        assert!(
            unk_net
                .hidden_features
                .iter()
                .any(|h| h == "unknown:network")
        );
        assert_eq!(
            unk_net.achieved_level,
            HostedMediationLevel::CooperativeGate
        );

        // Unverified worker set -> all 4 Linux families unknown in `hidden_features`.
        fs::remove_file(proc_root.join("self/ns/net")).expect("rm net file");
        symlink("net:[4026531992]", proc_root.join("self/ns/net")).expect("restore net");
        let unverified = run(WorkerTargets::Unverified("worker try_wait failed".into()));
        for fam in ["filesystem", "syscall_filter", "network", "process_thread"] {
            assert!(
                unverified
                    .hidden_features
                    .contains(&format!("unknown:{fam}"))
            );
        }
        assert_eq!(
            unverified.achieved_level,
            HostedMediationLevel::CooperativeGate
        );

        assert!(live_broker.shutdown().expect("shutdown"));
        assert_strict_refuses(&jail, &peer, unk_net);
        peer.shutdown();
    }

    /// Catches old `ProbeOverrides::active_broker()` claiming a broker when none runs.
    #[test]
    fn fos_bx8n_no_broker_lowers_posture_and_refuses_admission() {
        let dir = TempDir::new("nobroker");
        let proc_root = dir.0.join("proc");
        let _child_dir = write_confined_linux_proc(&proc_root);
        let missing_sock = dir.0.join("broker.sock");
        let stale_sock = dir.0.join("stale.sock");
        drop(UnixListener::bind(&stale_sock).expect("bind stale"));

        assert!(AdmittedBroker::admit(&missing_sock).is_err());
        assert!(AdmittedBroker::admit(&stale_sock).is_err());

        for sock in [&missing_sock, &stale_sock] {
            let obs = probe_broker_socket(sock, false);
            assert_eq!(obs, BrokerObservation::NotRunning);
            let rep = eval_linux(&proc_root, WorkerTargets::Running(&[4242]), obs, true);
            assert!(!rep.broker_active);
            assert_eq!(rep.achieved_level, HostedMediationLevel::CooperativeGate);
        }
        let mut forged = eval_linux(
            &proc_root,
            WorkerTargets::Running(&[4242]),
            BrokerObservation::NotRunning,
            false,
        );
        assert_eq!(forged.achieved_level, HostedMediationLevel::ObserveOnly);
        forged.broker_active = true;
        assert!(forged.validate().is_err());
    }

    /// Catches caching `broker_active: true` at admission without re-probing after exit.
    #[test]
    fn fos_bx8n_broker_ending_after_admission_lowers_posture() {
        let (_bdir, jail, peer, broker, admitted) = start_admitted_broker("brk-end-run");
        let run = |p| {
            build_confinement_report(
                "linux".into(),
                all_applied_features(),
                admitted.observe(),
                p,
                Vec::new(),
            )
        };

        let alive = run(true);
        assert!(
            alive.broker_active && alive.achieved_level == HostedMediationLevel::BrokeredEffects
        );

        assert!(broker.shutdown().expect("shutdown"));
        let ended = run(true);
        assert!(!ended.broker_active);
        assert!(matches!(
            ended.broker_observation,
            BrokerObservation::Ended { .. }
        ));
        assert_eq!(ended.achieved_level, HostedMediationLevel::CooperativeGate);

        // Even a stale dead socket at the old path must still report Ended.
        drop(UnixListener::bind(admitted.socket_path()).expect("bind dead"));
        let stale = run(false);
        assert!(matches!(
            stale.broker_observation,
            BrokerObservation::Ended { .. }
        ));
        assert_eq!(stale.achieved_level, HostedMediationLevel::ObserveOnly);
        fs::remove_file(admitted.socket_path()).expect("rm dead");

        assert_strict_refuses(&jail, &peer, ended);
        peer.shutdown();
    }

    /// Catches `probe_linux_proc_features` reporting `PresentDisabled` instead of `Unknown`
    /// for `WorkerTargets::Unverified` when `max_user_namespaces=0` on the host.
    #[test]
    fn fos_bx8n_unverified_workers_stays_unknown_even_when_userns_disabled() {
        let dir = TempDir::new("unver-userns");
        let proc_root = dir.0.join("proc");
        let _child_dir = write_confined_linux_proc(&proc_root);
        fs::write(proc_root.join("sys/user/max_user_namespaces"), "0\n").expect("disable userns");
        let (_bdir, _jail, peer, live_broker, admitted) = start_admitted_broker("unver-userns-brk");

        let rep = eval_linux(
            &proc_root,
            WorkerTargets::Unverified("worker try_wait failed".into()),
            admitted.observe(),
            true,
        );
        for fam in ["filesystem", "syscall_filter", "network", "process_thread"] {
            assert!(
                rep.hidden_features.contains(&format!("unknown:{fam}")),
                "unverified worker set must report unknown:{fam} even with userns disabled: {:?}",
                rep.hidden_features
            );
        }
        assert_eq!(rep.achieved_level, HostedMediationLevel::CooperativeGate);
        assert!(live_broker.shutdown().expect("shutdown"));
        peer.shutdown();
    }

    /// Catches `build_confinement_report` or `ConfinementReport::validate` ignoring non-applied
    /// `clock_monotonic` or an arbitrary/unknown `hidden_features` entry (e.g. `"seccomp"`).
    #[test]
    fn fos_bx8n_clock_monotonic_and_unknown_hidden_feature_degrade_and_refuse_forgery() {
        let (_bdir, jail, peer, live_broker, admitted) = start_admitted_broker("clock-hidden-brk");
        let broker_obs = admitted.observe();

        let base = build_confinement_report(
            "linux".into(),
            all_applied_features(),
            broker_obs.clone(),
            true,
            Vec::new(),
        );
        assert_eq!(base.achieved_level, HostedMediationLevel::BrokeredEffects);
        assert!(base.supports_brokered_effects());

        // 1. Non-applied `clock_monotonic` (`PresentDisabled` and `Unknown`) lowers posture.
        let mut disabled_clock_features = base.features.clone();
        disabled_clock_features.clock_monotonic =
            FeatureObservation::PresentDisabled("clock disabled".into());
        let disabled_clock = build_confinement_report(
            "linux".into(),
            disabled_clock_features,
            broker_obs.clone(),
            true,
            Vec::new(),
        );
        assert!(!disabled_clock.clock_monotonic);
        assert_eq!(
            disabled_clock.achieved_level,
            HostedMediationLevel::CooperativeGate
        );
        assert!(!disabled_clock.supports_brokered_effects());
        assert!(disabled_clock.validate().is_ok());

        let mut unknown_clock_features = base.features.clone();
        unknown_clock_features.clock_monotonic =
            FeatureObservation::Unknown("monotonic clock regressed".into());
        let unknown_clock = build_confinement_report(
            "linux".into(),
            unknown_clock_features,
            broker_obs.clone(),
            true,
            Vec::new(),
        );
        assert!(!unknown_clock.clock_monotonic);
        assert!(
            unknown_clock
                .hidden_features
                .contains(&"unknown:clock_monotonic".to_string())
        );
        assert_eq!(
            unknown_clock.achieved_level,
            HostedMediationLevel::CooperativeGate
        );
        assert!(!unknown_clock.supports_brokered_effects());
        assert!(unknown_clock.validate().is_ok());

        let mut forged_clock = disabled_clock.clone();
        forged_clock.clock_monotonic = true;
        assert!(forged_clock.validate().is_err());
        let mut forged_clock_level = disabled_clock.clone();
        forged_clock_level.achieved_level = HostedMediationLevel::BrokeredEffects;
        assert!(forged_clock_level.validate().is_err());

        // 2. Arbitrary/unknown entry in `hidden_features` (e.g. `"seccomp"`) degrades posture,
        //    and claiming `BrokeredEffects` with any hidden feature fails `validate()`.
        let hidden_unknown = build_confinement_report(
            "linux".into(),
            base.features.clone(),
            broker_obs,
            true,
            vec!["seccomp".into()],
        );
        assert_eq!(
            hidden_unknown.achieved_level,
            HostedMediationLevel::CooperativeGate
        );
        assert!(!hidden_unknown.supports_brokered_effects());
        assert!(hidden_unknown.validate().is_ok());

        let mut forged_hidden_level = base.clone();
        forged_hidden_level.hidden_features.push("seccomp".into());
        assert!(forged_hidden_level.validate().is_err());
        assert!(!forged_hidden_level.supports_brokered_effects());

        assert!(live_broker.shutdown().expect("shutdown"));
        assert_strict_refuses(&jail, &peer, disabled_clock);
        assert_strict_refuses(&jail, &peer, hidden_unknown);
        peer.shutdown();
    }

    /// Part C.2: catches (1) `evaluate_syscall_filter` counting a container-inherited
    /// seccomp filter (same Seccomp/NoNewPrivs as the plane process) as `Applied`,
    /// (2) `filesystem` counting a different `mnt` ns link alone as `Applied` even though
    /// a different mount namespace alone does not confine files, and (3) namespace details
    /// overclaiming "isolated" instead of reporting only that the ns link differs.
    #[test]
    fn part_c_inherited_seccomp_and_mnt_ns_alone_are_not_applied() {
        let dir = TempDir::new("partc-conf");
        let proc_root = dir.0.join("proc");
        let _child_dir = write_confined_linux_proc(&proc_root);
        let (_bdir, _jail, peer, live_broker, admitted) = start_admitted_broker("partc-conf-brk");

        // 1. Inherited seccomp: plane and worker have identical Seccomp=2 NoNewPrivs=1.
        let same_status = "Name:\tproc\nNoNewPrivs:\t1\nSeccomp:\t2\n";
        fs::write(proc_root.join("self/status"), same_status).expect("self same");
        fs::write(proc_root.join("4242/status"), same_status).expect("child same");
        let inherited = eval_linux(
            &proc_root,
            WorkerTargets::Running(&[4242]),
            admitted.observe(),
            true,
        );
        assert!(
            !inherited.syscall_filter,
            "inherited seccomp must not set syscall_filter=true"
        );
        assert!(
            matches!(
                inherited.features.syscall_filter,
                FeatureObservation::EnabledNotApplied(ref why)
                    if why.contains("matches plane") || why.contains("inherited")
            ),
            "expected EnabledNotApplied for inherited seccomp, got {:?}",
            inherited.features.syscall_filter
        );
        assert_eq!(
            inherited.achieved_level,
            HostedMediationLevel::CooperativeGate
        );

        // 2. Plane unfiltered (Seccomp=0 NoNewPrivs=0), worker filtered (Seccomp=2 NoNewPrivs=1):
        //    syscall_filter is Applied, but a different mnt ns alone STILL does not confine files!
        fs::write(
            proc_root.join("self/status"),
            "Name:\tplane\nNoNewPrivs:\t0\nSeccomp:\t0\n",
        )
        .expect("self unfiltered");
        let distinct = eval_linux(
            &proc_root,
            WorkerTargets::Running(&[4242]),
            admitted.observe(),
            true,
        );
        assert!(
            distinct.syscall_filter,
            "distinct worker seccomp should be Applied: {:?}",
            distinct.features.syscall_filter
        );
        assert!(matches!(
            distinct.features.syscall_filter,
            FeatureObservation::Applied(_)
        ));
        assert!(
            !distinct.filesystem,
            "a different mnt ns alone must not set filesystem=true"
        );
        assert!(
            matches!(
                distinct.features.filesystem,
                FeatureObservation::EnabledNotApplied(ref why)
                    if why.contains("differs") && why.contains("does not confine")
            ),
            "expected EnabledNotApplied for mnt ns alone, got {:?}",
            distinct.features.filesystem
        );
        assert_eq!(
            distinct.achieved_level,
            HostedMediationLevel::CooperativeGate
        );

        // 3. Other namespace descriptions say only what was seen ("differs from parent"),
        //    never overclaiming "isolated".
        for (label, obs) in [
            ("network", &distinct.features.network),
            ("process_thread", &distinct.features.process_thread),
        ] {
            match obs {
                FeatureObservation::Applied(detail) => {
                    assert!(
                        !detail.contains("isolated"),
                        "{label} detail must not claim isolated: {detail}"
                    );
                    assert!(
                        detail.contains("differs from parent"),
                        "{label} detail must report only ns difference: {detail}"
                    );
                }
                other => panic!("expected Applied for {label}, got {other:?}"),
            }
        }

        assert!(live_broker.shutdown().expect("shutdown"));
        peer.shutdown();
    }

    /// #58882 C1: a stalled client holding a half-written frame on `broker.sock` or on
    /// `ObservingPeer` must never block concurrent requests, `AdmittedBroker::observe()`,
    /// or prompt `shutdown()`, and a trickling peer must hit the total wall-clock timeout
    /// rather than resetting `SO_RCVTIMEO` indefinitely.
    #[test]
    fn part_58882_c1_slow_or_trickling_client_never_blocks_broker_or_peer() {
        use std::io::{BufRead, BufReader};
        use std::sync::mpsc;

        let (_bdir, _jail, peer, broker, admitted) = start_admitted_broker("c1-slow");

        // 1. Open a stalled client on broker.sock sending half a frame without '\n'.
        let mut stalled_broker =
            UnixStream::connect(broker.socket_path()).expect("connect stalled broker client");
        stalled_broker
            .write_all(b"{\"request_id\":\"stall\"")
            .expect("write partial broker frame");

        // While stalled_broker sits open, a normal probe and AdmittedBroker::observe() must succeed fast.
        let t0 = Instant::now();
        let obs = admitted.observe();
        assert!(
            matches!(obs, BrokerObservation::Running { .. }),
            "stalled client must not cause AdmittedBroker::observe() to fail: {obs:?}"
        );
        let probe = broker
            .call("c1-fast", "confinement.probe", JsonValue::obj(vec![]))
            .expect("concurrent broker.call must succeed despite stalled client");
        assert_eq!(probe.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert!(
            t0.elapsed() < Duration::from_millis(1500),
            "broker probe stalled for {:?}",
            t0.elapsed()
        );

        // 2. Open a stalled TCP client on ObservingPeer sending half a frame without '\n'.
        let mut stalled_peer = TcpStream::connect(peer.addr()).expect("connect stalled peer");
        stalled_peer
            .write_all(b"{\"zone_id\":\"stall\"")
            .expect("write partial peer frame");

        let t1 = Instant::now();
        let (ptx, prx) = mpsc::channel();
        let paddr = peer.addr();
        let ph = thread::spawn(move || {
            let frame = JsonValue::obj(vec![
                ("zone_id", JsonValue::str_val("z")),
                ("destination", JsonValue::str_val("d")),
                ("payload_digest", JsonValue::str_val("h")),
                ("broker_receipt_id", JsonValue::Null),
                ("broker_tag", JsonValue::Null),
            ]);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "receiver may have timed out"
            )]
            let _ = ptx.send(send_tcp_frame(paddr, &frame));
        });
        let peer_res = prx.recv_timeout(Duration::from_millis(1500));
        assert!(
            peer_res.as_ref().is_ok_and(|r| r.is_ok()),
            "concurrent TCP frame to ObservingPeer stalled behind slow client: {peer_res:?} ({:?})",
            t1.elapsed()
        );
        ph.join().expect("peer helper thread");

        // 3. Trickling broker server (1 byte every 150ms, never sending '\n') must trip
        //    call_broker_unix's total deadline (~500ms) instead of resetting SO_RCVTIMEO forever.
        let trick_dir = TempDir::new("c1-trickle");
        let trick_sock = trick_dir.0.join("trick.sock");
        let trick_listener = UnixListener::bind(&trick_sock).expect("bind trickle sock");
        let trick_stop = Arc::new(AtomicBool::new(false));
        let trick_stop_c = Arc::clone(&trick_stop);
        let trick_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = trick_listener.accept() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test peer ignores read error"
                )]
                let _ = r.read_line(&mut line);
                for _ in 0..20 {
                    if trick_stop_c.load(Ordering::SeqCst) {
                        break;
                    }
                    if s.write_all(b"x").is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(150));
                }
            }
        });
        let t_trick = Instant::now();
        let trick_res = call_broker_unix(
            &trick_sock,
            "trick-1",
            "confinement.probe",
            JsonValue::obj(vec![]),
            Duration::from_millis(500),
        );
        let trick_elapsed = t_trick.elapsed();
        trick_stop.store(true, Ordering::SeqCst);
        trick_thread.join().expect("trickle thread");
        assert!(trick_res.is_err(), "trickling server must time out");
        assert!(
            trick_elapsed < Duration::from_millis(1500),
            "call_broker_unix must enforce total deadline against trickle (took {trick_elapsed:?})"
        );

        // 4. Shutdown of broker & peer completes quickly even while stalled clients stay open.
        let t_shut = Instant::now();
        let (stx, srx) = mpsc::channel();
        let sh = thread::spawn(move || {
            let b_ok = broker.shutdown();
            peer.shutdown();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "receiver may have timed out"
            )]
            let _ = stx.send(b_ok);
        });
        match srx.recv_timeout(Duration::from_secs(2)) {
            Ok(res) => {
                assert!(res.expect("broker shutdown"));
                sh.join().expect("shutdown thread");
            }
            Err(_) => {
                drop(stalled_broker);
                drop(stalled_peer);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "cleaning up timed-out thread"
                )]
                let _ = sh.join();
                panic!(
                    "broker/peer shutdown hung with stalled clients still connected ({:?})",
                    t_shut.elapsed()
                );
            }
        }
        drop(stalled_broker);
        drop(stalled_peer);
    }

    /// #58882 C2: BrokerState lock must not be held during peer TCP I/O, a frame that
    /// never left (connect refused) must record no receipt, and a frame sent whose peer
    /// drops before writing `\n` ack must fail the call honestly (`OUTCOME_UNKNOWN`,
    /// `delivery == "sent_answer_unknown"`, never `ok: true`) while retaining a
    /// `SentAnswerUnknown` receipt so audit does not falsely cry bypass.
    #[test]
    fn part_58882_c2_broker_lock_not_held_over_tcp_and_receipt_tracks_sent_answer_unknown() {
        use std::io::{BufRead, BufReader};
        use std::sync::mpsc;

        // (a) Slow peer holds connection open 1.2s before ack: broker control calls must NOT block.
        let slow_listener = TcpListener::bind("127.0.0.1:0").expect("bind slow peer");
        let slow_addr = slow_listener.local_addr().unwrap();
        let (acc_tx, acc_rx) = mpsc::channel();
        let slow_thread = thread::spawn(move || {
            let (mut s, _) = slow_listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).expect("read slow frame");
            acc_tx.send(()).expect("signal accepted");
            thread::sleep(Duration::from_millis(1200));
            s.write_all(b"{\"peer_ok\":true,\"seq\":1}\n")
                .expect("write slow ack");
        });

        let bdir = TempDir::new("c2-slow-peer");
        let jail = ProfileJail::open(&bdir.0).expect("jail");
        let conf = build_confinement_report(
            "linux".into(),
            all_applied_features(),
            BrokerObservation::NotRunning,
            true,
            Vec::new(),
        );
        let broker = Arc::new(EgressBroker::start(&jail, conf, slow_addr).expect("start broker"));
        let anchor = broker
            .register_zone("z1", &["api.test"], false)
            .expect("register zone");
        broker.issue_grant("g1", "z1", "api.test").expect("grant 1");
        broker.issue_grant("g2", "z1", "api.test").expect("grant 2");

        let broker_c = Arc::clone(&broker);
        let anchor_c = anchor.clone();
        let disp_h = thread::spawn(move || {
            broker_c.call(
                "c2-slow",
                "egress.dispatch",
                JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val("z1")),
                    ("zone_anchor", JsonValue::str_val(&anchor_c)),
                    ("grant_id", JsonValue::str_val("g1")),
                    ("destination", JsonValue::str_val("api.test")),
                    ("untrusted_taint", JsonValue::Bool(false)),
                    ("payload", JsonValue::str_val("hello")),
                ]),
            )
        });
        acc_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("slow peer should receive connection");
        let t_ctrl = Instant::now();
        assert!(broker.withdraw_grant("g2").expect("withdraw g2"));
        let ctrl_elapsed = t_ctrl.elapsed();
        assert!(
            ctrl_elapsed < Duration::from_millis(300),
            "broker control call blocked behind TCP I/O for {ctrl_elapsed:?}"
        );
        let slow_reply = disp_h.join().unwrap().expect("slow dispatch reply");
        assert_eq!(
            slow_reply.get("ok").and_then(JsonValue::as_bool),
            Some(true)
        );
        let slow_rcpts = broker.issued_receipts().unwrap();
        assert_eq!(slow_rcpts.len(), 1);
        assert_eq!(
            slow_rcpts.values().next().unwrap().delivery,
            DeliveryOutcome::PeerAcknowledged
        );
        slow_thread.join().unwrap();
        let broker = Arc::try_unwrap(broker).ok().expect("unique broker arc");
        assert!(broker.shutdown().expect("shutdown slow broker"));

        // (b) Closed peer port (connect refused, frame NEVER leaves) -> error AND 0 receipts.
        let dead_listener = TcpListener::bind("127.0.0.1:0").expect("bind dead peer");
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let bdir2 = TempDir::new("c2-dead-peer");
        let jail2 = ProfileJail::open(&bdir2.0).expect("jail2");
        let conf2 = build_confinement_report(
            "linux".into(),
            all_applied_features(),
            BrokerObservation::NotRunning,
            true,
            Vec::new(),
        );
        let broker2 = EgressBroker::start(&jail2, conf2, dead_addr).expect("start broker2");
        let anchor2 = broker2
            .register_zone("z1", &["api.test"], false)
            .expect("register zone2");
        broker2
            .issue_grant("g1", "z1", "api.test")
            .expect("grant dead");
        let dead_reply = broker2
            .call(
                "c2-dead",
                "egress.dispatch",
                JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val("z1")),
                    ("zone_anchor", JsonValue::str_val(&anchor2)),
                    ("grant_id", JsonValue::str_val("g1")),
                    ("destination", JsonValue::str_val("api.test")),
                    ("untrusted_taint", JsonValue::Bool(false)),
                    ("payload", JsonValue::str_val("never-sent")),
                ]),
            )
            .expect("dead reply");
        assert_eq!(
            dead_reply.get("ok").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert!(
            broker2.issued_receipts().unwrap().is_empty(),
            "a frame that never left (connect failed) must record no receipt"
        );
        assert!(broker2.shutdown().expect("shutdown dead broker"));

        // (c) Peer reads the broker-MACd frame then drops connection before writing '\n' ack:
        //     call must return OUTCOME_UNKNOWN with delivery=sent_answer_unknown (NOT ok:true),
        //     and broker retains a SentAnswerUnknown receipt so audit does not cry bypass.
        let drop_listener = TcpListener::bind("127.0.0.1:0").expect("bind drop peer");
        let drop_addr = drop_listener.local_addr().unwrap();
        let (frame_tx, frame_rx) = mpsc::channel();
        let drop_thread = thread::spawn(move || {
            let (s, _) = drop_listener.accept().unwrap();
            let mut r = BufReader::new(s);
            let mut line = String::new();
            r.read_line(&mut line).expect("read drop frame");
            frame_tx.send(line).expect("send captured frame");
            // Drop socket immediately without sending '\n' ack!
        });
        let bdir3 = TempDir::new("c2-drop-ack");
        let jail3 = ProfileJail::open(&bdir3.0).expect("jail3");
        let conf3 = build_confinement_report(
            "linux".into(),
            all_applied_features(),
            BrokerObservation::NotRunning,
            true,
            Vec::new(),
        );
        let broker3 = EgressBroker::start(&jail3, conf3, drop_addr).expect("start broker3");
        let anchor3 = broker3
            .register_zone("z1", &["api.test"], false)
            .expect("register zone3");
        broker3
            .issue_grant("g1", "z1", "api.test")
            .expect("grant drop");
        let drop_reply = broker3
            .call(
                "c2-drop",
                "egress.dispatch",
                JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val("z1")),
                    ("zone_anchor", JsonValue::str_val(&anchor3)),
                    ("grant_id", JsonValue::str_val("g1")),
                    ("destination", JsonValue::str_val("api.test")),
                    ("untrusted_taint", JsonValue::Bool(false)),
                    ("payload", JsonValue::str_val("sent-no-ack")),
                ]),
            )
            .expect("drop reply");
        drop_thread.join().unwrap();
        let raw_seen = frame_rx.recv().expect("peer received frame");
        let seen_doc = parse_json(raw_seen.trim()).expect("peer frame valid json");
        assert_eq!(
            drop_reply.get("ok").and_then(JsonValue::as_bool),
            Some(false),
            "dropped ack must NOT return ok:true: {drop_reply:?}"
        );
        let err_obj = drop_reply.get("error").expect("error object");
        assert_eq!(
            err_obj.get("code").and_then(JsonValue::as_str),
            Some("OUTCOME_UNKNOWN"),
            "dropped ack must return OUTCOME_UNKNOWN: {drop_reply:?}"
        );
        assert_eq!(
            err_obj.get("wrote").and_then(JsonValue::as_str),
            Some("unknown")
        );
        let ev_obj = err_obj.get("evidence").expect("error evidence");
        assert_eq!(
            ev_obj.get("delivery").and_then(JsonValue::as_str),
            Some("sent_answer_unknown")
        );
        assert_eq!(
            ev_obj
                .get("delivered_via_broker")
                .and_then(JsonValue::as_bool),
            Some(false)
        );
        let receipts = broker3.issued_receipts().unwrap();
        let seen_id = seen_doc
            .get("broker_receipt_id")
            .and_then(JsonValue::as_str)
            .expect("frame carries broker_receipt_id");
        let rcpt = receipts
            .get(seen_id)
            .expect("broker must retain receipt when frame was sent before peer dropped ack");
        assert_eq!(
            rcpt.delivery,
            DeliveryOutcome::SentAnswerUnknown,
            "receipt must record SentAnswerUnknown, never PeerAcknowledged"
        );
        // Verify audit accepts the broker-MACd frame without falsely crying SEAM_BYPASS_DETECTED.
        let audit_peer = ObservingPeer::start().expect("audit peer");
        send_tcp_frame(audit_peer.addr(), &seen_doc)
            .expect("replay observed frame into audit peer");
        assert_eq!(
            audit_peer.audit_against_broker(&receipts),
            Ok(1),
            "audit_against_broker must accept SentAnswerUnknown receipt when peer observed frame"
        );
        audit_peer.shutdown();
        assert!(broker3.shutdown().expect("shutdown drop broker"));
    }

    /// #58882 C3: `EgressBroker::start` must bind inside a private 0o700 `.s` staging
    /// directory, chmod 0o600 before publishing, and atomically rename into `broker.sock`
    /// (eliminating the bind-then-chmod window and symlink-following `set_permissions`).
    #[test]
    fn part_58882_c3_broker_sock_uses_private_staging_dir_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("c3-stage");
        let jail = ProfileJail::open(&dir.0).expect("jail");
        let peer = ObservingPeer::start().expect("peer");
        let conf = build_confinement_report(
            "linux".into(),
            all_applied_features(),
            BrokerObservation::NotRunning,
            true,
            Vec::new(),
        );
        let broker = EgressBroker::start(&jail, conf.clone(), peer.addr()).expect("start broker");
        let stage_dir = jail.root().join(".s");
        let stage_meta =
            fs::symlink_metadata(&stage_dir).expect("broker must use private .s staging directory");
        assert!(stage_meta.is_dir() && !stage_meta.file_type().is_symlink());
        assert_eq!(
            stage_meta.permissions().mode() & 0o777,
            0o700,
            ".s staging directory must be mode 0700"
        );
        let sock_meta = fs::symlink_metadata(broker.socket_path()).expect("broker.sock meta");
        assert!(sock_meta.file_type().is_socket());
        assert_eq!(
            sock_meta.permissions().mode() & 0o777,
            0o600,
            "broker.sock must be mode 0600"
        );
        assert!(broker.shutdown().expect("shutdown"));

        // An insecure (0o755) `.s` staging directory must be refused cleanly.
        let dir_bad = TempDir::new("c3-bad-stage");
        let jail_bad = ProfileJail::open(&dir_bad.0).expect("jail bad");
        let bad_stage = jail_bad.root().join(".s");
        fs::create_dir(&bad_stage).expect("mkdir .s");
        fs::set_permissions(&bad_stage, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert!(
            EgressBroker::start(&jail_bad, conf, peer.addr()).is_err(),
            "world-accessible .s staging directory must be refused"
        );
        peer.shutdown();
    }

    /// #58882 C4: dropping `EgressBroker` or `ObservingPeer` without calling `.shutdown()`
    /// (such as on an early `?` error) must tear down listener threads and remove `broker.sock`.
    #[test]
    fn part_58882_c4_drop_tears_down_broker_and_peer_cleanly() {
        let dir = TempDir::new("c4-drop");
        let jail = ProfileJail::open(&dir.0).expect("jail");
        let (sock_path, peer_addr) = {
            let peer = ObservingPeer::start().expect("peer");
            let conf = build_confinement_report(
                "linux".into(),
                all_applied_features(),
                BrokerObservation::NotRunning,
                true,
                Vec::new(),
            );
            let broker = EgressBroker::start(&jail, conf, peer.addr()).expect("broker");
            let sock = broker.socket_path().to_path_buf();
            let addr = peer.addr();
            assert!(sock.symlink_metadata().is_ok());
            // Drop both WITHOUT calling `.shutdown()`.
            (sock, addr)
        };
        assert!(
            sock_path.symlink_metadata().is_err(),
            "dropping EgressBroker must remove broker.sock: {}",
            sock_path.display()
        );
        assert!(
            UnixStream::connect(&sock_path).is_err(),
            "broker socket must not accept connections after Drop"
        );
        assert!(
            TcpStream::connect_timeout(&peer_addr, Duration::from_millis(300)).is_err(),
            "ObservingPeer must stop accepting TCP connections after Drop"
        );
    }

    /// Stranger audit Part 1 (Finding 1): unexpected / corrupt `/proc` probe values
    /// (`Seccomp: 9`, non-namespace `ns/net` target) MUST produce `Unknown` and appear
    /// in `hidden_features`, never `Applied` (`true`).
    #[test]
    fn stranger_p1_unexpected_proc_values_must_be_unknown_never_applied() {
        let dir = TempDir::new("stranger-p1-proc");
        let proc_root = dir.0.join("proc");
        let child_dir = write_confined_linux_proc(&proc_root);
        let (_bdir, _jail, peer, live_broker, admitted) = start_admitted_broker("stranger-p1-brk");

        // (a) Unexpected `Seccomp: 9` (only 0, 1, 2 exist in Linux) must be Unknown, not Applied.
        fs::write(child_dir.join("status"), "NoNewPrivs:\t1\nSeccomp:\t9\n").unwrap();
        let bad_sec = eval_linux(
            &proc_root,
            WorkerTargets::Running(&[4242]),
            admitted.observe(),
            true,
        );
        assert!(
            !bad_sec.syscall_filter && bad_sec.features.syscall_filter.is_unknown(),
            "unexpected Seccomp=9 must be Unknown, never Applied: {:?}",
            bad_sec.features.syscall_filter
        );
        assert!(
            bad_sec
                .hidden_features
                .iter()
                .any(|h| h == "unknown:syscall_filter"),
            "hidden_features must list unknown:syscall_filter: {:?}",
            bad_sec.hidden_features
        );

        // (b) Unexpected non-namespace `ns/net` link target must be Unknown, not Applied.
        fs::write(child_dir.join("status"), "NoNewPrivs:\t1\nSeccomp:\t2\n").unwrap();
        fs::remove_file(child_dir.join("ns/net")).unwrap();
        symlink("corrupt-not-a-ns", child_dir.join("ns/net")).unwrap();
        let bad_ns = eval_linux(
            &proc_root,
            WorkerTargets::Running(&[4242]),
            admitted.observe(),
            true,
        );
        assert!(
            !bad_ns.network && bad_ns.features.network.is_unknown(),
            "unexpected ns/net link target must be Unknown, never Applied: {:?}",
            bad_ns.features.network
        );
        assert!(
            bad_ns
                .hidden_features
                .iter()
                .any(|h| h == "unknown:network"),
            "hidden_features must list unknown:network: {:?}",
            bad_ns.hidden_features
        );

        assert!(live_broker.shutdown().expect("shutdown"));
        peer.shutdown();
    }

    /// Stranger audit Part 1 (Finding 2): a peer on `broker.sock` that returns malformed
    /// JSON, returns a mismatched `request_id`, or times out MUST produce
    /// `BrokerObservation::Unknown` (and `"unknown:broker"` in `hidden_features`),
    /// never `NotRunning` or `Ended`.
    #[test]
    fn stranger_p1_broker_probe_timeout_and_garbage_reply_must_be_unknown() {
        use std::io::{BufRead, BufReader};

        // (a) Peer writes malformed non-JSON reply.
        let dir = TempDir::new("stranger-p1-brkprobe");
        let sock_garb = dir.0.join("garb.sock");
        let l_garb = UnixListener::bind(&sock_garb).unwrap();
        let h_garb = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = l_garb.accept() {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    let mut line = String::new();
                    drop(r.read_line(&mut line));
                    drop(s.write_all(b"not-valid-json\n"));
                    drop(s.flush());
                }
            }
        });
        let obs_garb_new = probe_broker_socket(&sock_garb, false);
        let obs_garb_adm = probe_broker_socket(&sock_garb, true);
        h_garb.join().unwrap();
        assert!(
            matches!(obs_garb_new, BrokerObservation::Unknown { .. }),
            "malformed reply on unadmitted broker.sock must be Unknown, got {obs_garb_new:?}"
        );
        assert!(
            matches!(obs_garb_adm, BrokerObservation::Unknown { .. }),
            "malformed reply on admitted broker.sock must be Unknown, got {obs_garb_adm:?}"
        );

        // (b) Peer answers valid JSON with mismatched request_id.
        let sock_mismatch = dir.0.join("mismatch.sock");
        let l_mis = UnixListener::bind(&sock_mismatch).unwrap();
        let h_mis = thread::spawn(move || {
            if let Ok((mut s, _)) = l_mis.accept() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                drop(r.read_line(&mut line));
                drop(s.write_all(
                    b"{\"ok\":true,\"meta\":{\"request_id\":\"wrong-id\",\"adapter\":\"hosted-egress-broker\"}}\n",
                ));
                drop(s.flush());
            }
        });
        let obs_mis = probe_broker_socket(&sock_mismatch, false);
        h_mis.join().unwrap();
        assert!(
            matches!(obs_mis, BrokerObservation::Unknown { .. }),
            "mismatched request_id on broker.sock must be Unknown, got {obs_mis:?}"
        );

        // (c) Peer accepts connection and stalls past BROKER_PROBE_TIMEOUT.
        let sock_hang = dir.0.join("hang.sock");
        let l_hang = UnixListener::bind(&sock_hang).unwrap();
        let release = Arc::new(AtomicBool::new(false));
        let release_c = Arc::clone(&release);
        let h_hang = thread::spawn(move || {
            if let Ok((_s, _)) = l_hang.accept() {
                while !release_c.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(25));
                }
            }
        });
        let obs_hang = probe_broker_socket(&sock_hang, true);
        release.store(true, Ordering::SeqCst);
        h_hang.join().unwrap();
        assert!(
            matches!(obs_hang, BrokerObservation::Unknown { .. }),
            "timed-out broker probe must be Unknown, not Ended/NotRunning: {obs_hang:?}"
        );
        let rep = build_confinement_report(
            "linux".into(),
            all_applied_features(),
            obs_hang,
            true,
            Vec::new(),
        );
        assert!(
            rep.hidden_features.iter().any(|h| h == "unknown:broker"),
            "timed-out broker must appear as unknown:broker in hidden_features: {:?}",
            rep.hidden_features
        );
    }

    /// #59286 missing behavioral test 1 (`confinement.rs:1493`): an active egress
    /// grant scoped to destination A must refuse a send to another allowed
    /// destination B with `GRANT_SCOPE_MISMATCH` and deliver zero bytes to the peer.
    #[test]
    fn behavior_59286_1_active_grant_for_a_refuses_send_to_allowed_b() {
        let dir = TempDir::new("59286-grant-scope");
        let jail = ProfileJail::open(&dir.0).expect("jail");
        let peer = ObservingPeer::start().expect("peer");
        let conf = build_confinement_report(
            "linux".into(),
            all_applied_features(),
            BrokerObservation::Running {
                socket_path: dir.0.join("broker.sock").to_string_lossy().into_owned(),
            },
            true,
            Vec::new(),
        );
        let broker = EgressBroker::start(&jail, conf, peer.addr()).expect("start broker");
        let anchor = broker
            .register_zone(
                "z-scope",
                &["dest-a.approved.internal", "dest-b.approved.internal"],
                true,
            )
            .expect("register zone");
        broker
            .issue_grant("g-only-a", "z-scope", "dest-a.approved.internal")
            .expect("issue grant for A");

        let refused = broker
            .call(
                "req-scope-b",
                "egress.dispatch",
                JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val("z-scope")),
                    ("zone_anchor", JsonValue::str_val(&anchor)),
                    ("grant_id", JsonValue::str_val("g-only-a")),
                    (
                        "destination",
                        JsonValue::str_val("dest-b.approved.internal"),
                    ),
                    ("untrusted_taint", JsonValue::Bool(false)),
                    ("payload", JsonValue::str_val("must-not-leave")),
                ]),
            )
            .expect("dispatch call");
        assert_eq!(refused.get("ok"), Some(&JsonValue::Bool(false)));
        assert_eq!(
            refused
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("GRANT_SCOPE_MISMATCH"),
            "expected GRANT_SCOPE_MISMATCH, got {refused:?}"
        );
        assert_eq!(
            peer.received_count(),
            0,
            "nothing may leave to peer when grant destination mismatches"
        );

        // Sending to destination A with the same grant still succeeds.
        let allowed = broker
            .call(
                "req-scope-a",
                "egress.dispatch",
                JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val("z-scope")),
                    ("zone_anchor", JsonValue::str_val(&anchor)),
                    ("grant_id", JsonValue::str_val("g-only-a")),
                    (
                        "destination",
                        JsonValue::str_val("dest-a.approved.internal"),
                    ),
                    ("untrusted_taint", JsonValue::Bool(false)),
                    ("payload", JsonValue::str_val("allowed-to-a")),
                ]),
            )
            .expect("dispatch call to A");
        assert_eq!(
            allowed.get("ok"),
            Some(&JsonValue::Bool(true)),
            "{allowed:?}"
        );
        assert_eq!(peer.received_count(), 1);
        assert!(broker.shutdown().expect("shutdown"));
        peer.shutdown();
    }

    /// Without a dedicated `BrokerCallError` variant, `call_broker_unix` flattens
    /// `PlaneError::SocketPathTooLong` into a generic `PlaneError::TransportInterrupted`.
    #[test]
    fn call_broker_unix_preserves_socket_path_too_long() {
        let over_s = format!(
            "/{}",
            "a".repeat(crate::witness::UNIX_SOCKET_PATH_MAX_BYTES)
        );
        assert_eq!(over_s.len(), crate::witness::UNIX_SOCKET_PATH_MAX_BYTES + 1);
        let err = call_broker_unix(
            Path::new(&over_s),
            "req-over-limit",
            "confinement.probe",
            JsonValue::obj(vec![]),
            Duration::from_secs(1),
        )
        .expect_err("1-byte-over broker path must be refused");
        assert!(
            matches!(
                err,
                PlaneError::SocketPathTooLong { ref path, len, limit }
                    if path == &over_s
                        && len == crate::witness::UNIX_SOCKET_PATH_MAX_BYTES + 1
                        && limit == crate::witness::UNIX_SOCKET_PATH_MAX_BYTES
            ),
            "expected PlaneError::SocketPathTooLong, got {err:?}"
        );
    }

    /// Without clamping the poll slice to at least 1 ms, `send_tcp_frame_on_stream`
    /// passes `Some(Duration::ZERO)` to `set_read_timeout`, which fails with `InvalidInput`
    /// ("time limits: cannot set a 0 duration timeout") instead of timing out cleanly.
    #[test]
    fn send_tcp_frame_zero_timeout_times_out_instead_of_invalid_time_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let mut stream = TcpStream::connect(addr).expect("connect loopback");
        let _accepted = listener.accept().expect("accept loopback");
        let err = send_tcp_frame_on_stream(
            &mut stream,
            &JsonValue::obj(vec![("ping", JsonValue::Bool(true))]),
            Duration::ZERO,
            None,
        )
        .expect_err("zero timeout must time out");
        match err {
            PlaneError::TransportInterrupted(msg) => {
                assert!(
                    msg.contains("timed out") && !msg.contains("time limits"),
                    "expected frame timeout rather than set_timeout failure, got {msg:?}"
                );
            }
            other => panic!("expected TransportInterrupted(timed out), got {other:?}"),
        }
    }

    #[test]
    fn egress_broker_commit_before_send_rechecks_destination_anchor_and_grant_scope() {
        let peer = ObservingPeer::start().expect("start peer");
        let dir = TempDir::new("broker-recheck-toctou");
        let jail = ProfileJail::open(&dir.0).expect("jail");
        let conf = build_confinement_report(
            "linux".into(),
            all_applied_features(),
            BrokerObservation::Running {
                socket_path: dir.0.join("broker.sock").to_string_lossy().into_owned(),
            },
            true,
            Vec::new(),
        );
        let broker = EgressBroker::start(&jail, conf, peer.addr()).expect("start broker");
        let anchor = broker
            .register_zone("z-recheck", &["dest-a.internal"], true)
            .expect("register zone");
        broker
            .issue_grant("g-a", "z-recheck", "dest-a.internal")
            .expect("issue grant");

        let req_line = JsonValue::obj(vec![
            ("request_id", JsonValue::str_val("req-recheck-1")),
            ("method", JsonValue::str_val("egress.dispatch")),
            (
                "args",
                JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val("z-recheck")),
                    ("zone_anchor", JsonValue::str_val(&anchor)),
                    ("grant_id", JsonValue::str_val("g-a")),
                    ("destination", JsonValue::str_val("dest-a.internal")),
                    ("untrusted_taint", JsonValue::Bool(false)),
                    ("payload", JsonValue::str_val("toctou-check")),
                ]),
            ),
        ])
        .to_canonical_string();

        let pending = {
            let guard = broker.state.lock().expect("lock state");
            match guard.prepare_request(&req_line) {
                PreparedDispatch::Forward(p) => p,
                PreparedDispatch::Immediate(r) => panic!("expected Forward, got {r:?}"),
            }
        };

        let refusal_code = |res: Result<(String, JsonValue), JsonValue>| -> Option<String> {
            let err = res.expect_err("commit_before_send must refuse");
            err.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str)
                .map(String::from)
        };

        // 1. Zone allowed_destinations narrowed mid-connect via public `register_zone`.
        broker
            .register_zone("z-recheck", &["dest-b.internal"], true)
            .expect("narrow allowed_destinations");
        {
            let mut guard = broker.state.lock().expect("lock state");
            assert_eq!(
                refusal_code(guard.commit_before_send(&pending)).as_deref(),
                Some("EGRESS_DENIED_POLICY"),
                "destination removed during connect must be refused before send"
            );
            assert!(guard.issued_receipts.is_empty());
        }

        // Restore destination allowance.
        broker
            .register_zone("z-recheck", &["dest-a.internal"], true)
            .expect("restore allowed_destinations");

        // 2. Grant destination scope changed mid-connect -> GRANT_SCOPE_MISMATCH.
        {
            let mut guard = broker.state.lock().expect("lock state");
            guard.grants.get_mut("g-a").unwrap().destination = "dest-b.internal".into();
            assert_eq!(
                refusal_code(guard.commit_before_send(&pending)).as_deref(),
                Some("GRANT_SCOPE_MISMATCH"),
                "grant destination mismatch must be refused before send"
            );
            assert!(guard.issued_receipts.is_empty());
            guard.grants.get_mut("g-a").unwrap().destination = "dest-a.internal".into();
        }

        // 3. Grant zone_id changed mid-connect -> GRANT_NOT_FOUND.
        {
            let mut guard = broker.state.lock().expect("lock state");
            guard.grants.get_mut("g-a").unwrap().zone_id = "z-other".into();
            assert_eq!(
                refusal_code(guard.commit_before_send(&pending)).as_deref(),
                Some("GRANT_NOT_FOUND"),
                "grant zone_id mismatch must be refused before send"
            );
            assert!(guard.issued_receipts.is_empty());
            guard.grants.get_mut("g-a").unwrap().zone_id = "z-recheck".into();
        }

        // 4. Zone anchor digest rotated mid-connect -> INVALID_TRUST_ANCHOR.
        {
            let mut guard = broker.state.lock().expect("lock state");
            let saved = guard
                .anchors
                .get("z-recheck")
                .unwrap()
                .anchor_digest
                .clone();
            guard.anchors.get_mut("z-recheck").unwrap().anchor_digest = "rotated-anchor".into();
            assert_eq!(
                refusal_code(guard.commit_before_send(&pending)).as_deref(),
                Some("INVALID_TRUST_ANCHOR"),
                "rotated trust anchor must be refused before send"
            );
            assert!(guard.issued_receipts.is_empty());
            guard.anchors.get_mut("z-recheck").unwrap().anchor_digest = saved;
        }

        // 5. Public call after narrowing refuses with EGRESS_DENIED_POLICY and delivers nothing.
        broker
            .register_zone("z-recheck", &["dest-b.internal"], true)
            .expect("narrow again");
        let denied = broker
            .call(
                "req-live-denied",
                "egress.dispatch",
                JsonValue::obj(vec![
                    ("zone_id", JsonValue::str_val("z-recheck")),
                    ("zone_anchor", JsonValue::str_val(&anchor)),
                    ("grant_id", JsonValue::str_val("g-a")),
                    ("destination", JsonValue::str_val("dest-a.internal")),
                    ("untrusted_taint", JsonValue::Bool(false)),
                    ("payload", JsonValue::str_val("blocked")),
                ]),
            )
            .expect("broker call");
        assert_eq!(
            denied
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("EGRESS_DENIED_POLICY"),
            "{denied:?}"
        );
        assert_eq!(peer.received_count(), 0);

        assert!(broker.shutdown().expect("shutdown"));
        peer.shutdown();
    }

    #[test]
    fn read_bounded_line_buf_preserves_bytes_after_first_newline_on_reused_bufreader() {
        use std::io::BufReader;
        use std::net::Shutdown;

        let (mut writer, reader_sock) = UnixStream::pair().expect("unix pair");
        reader_sock
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("set read timeout");
        let mut reader = BufReader::new(reader_sock);

        // Write two back-to-back frames in a single write so BufReader pulls both at once.
        writer
            .write_all(b"{\"seq\":1}\n{\"seq\":2}\n")
            .expect("write two lines");
        let l1 = read_bounded_line_buf(&mut reader, MAX_FRAME_BYTES, Duration::from_secs(1), None)
            .expect("first line");
        let l2 = read_bounded_line_buf(&mut reader, MAX_FRAME_BYTES, Duration::from_secs(1), None)
            .expect("second line");
        assert_eq!(l1, b"{\"seq\":1}\n");
        assert_eq!(l2, b"{\"seq\":2}\n");

        // Multi-chunk line (> 8 KiB) followed immediately by another line in the same stream.
        let mut big = vec![b'a'; 10_000];
        big.push(b'\n');
        let mut combined = big.clone();
        combined.extend_from_slice(b"tail\n");
        writer.write_all(&combined).expect("write big + tail");
        let got_big =
            read_bounded_line_buf(&mut reader, MAX_FRAME_BYTES, Duration::from_secs(1), None)
                .expect("big line");
        let got_tail =
            read_bounded_line_buf(&mut reader, MAX_FRAME_BYTES, Duration::from_secs(1), None)
                .expect("tail line");
        assert_eq!(got_big, big);
        assert_eq!(got_tail, b"tail\n");

        // Oversized line is rejected cleanly.
        writer.write_all(b"0123456789\n").expect("write over-limit");
        let (_, err) = read_bounded_line_buf(&mut reader, 8, Duration::from_secs(1), None)
            .expect_err("must reject line > max_bytes");
        assert!(
            matches!(err, PlaneError::TransportInterrupted(ref m) if m.contains("maximum frame size")),
            "unexpected error: {err:?}"
        );

        drop(writer.shutdown(Shutdown::Both));
    }
}
