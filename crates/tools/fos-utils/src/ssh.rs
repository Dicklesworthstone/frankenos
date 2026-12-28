//! Pure-Rust in-memory `fos-ssh-client` policy & capability model (`RUN.02 G3`, `fos-3l7v`, `plan §13.9`).
//!
//! Models public-key-only authentication (including `sk-*` presence verification),
//! `ControlMaster` channel multiplexing, request cancellation, and capability-gated
//! port forwarding against `fos-sshd` and pinned OpenSSH server profiles without
//! opening a network socket.
#![forbid(unsafe_code)]

use crate::sha256::sha256_hex;
use std::collections::BTreeSet;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshServerKind {
    FosSshd,
    OpenSshReference,
}

impl SshServerKind {
    pub fn banner(self) -> &'static str {
        match self {
            Self::FosSshd => "SSH-2.0-fos-sshd-0.1",
            Self::OpenSshReference => "SSH-2.0-OpenSSH_9.9",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SshCap {
    LoginShell,
    ExecTyped,
    LocalPortForward,
    RemotePortForward,
    DynamicSocksForward,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshKeyKind {
    Ed25519 { fingerprint: String },
    SkEd25519 { fingerprint: String, user_presence: bool },
    PasswordRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardRequest {
    Local { bind_port: u16, target_host: String, target_port: u16 },
    Remote { bind_port: u16, target_host: String, target_port: u16 },
    Dynamic { bind_port: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshError {
    PasswordAuthForbidden,
    PresenceRequiredForSecurityKey,
    KeyRevoked { generation: u64 },
    ForwardingCapabilityRequired { kind: &'static str },
    InvalidRequest(&'static str),
    UnknownServerBanner(String),
    SessionClosed,
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PasswordAuthForbidden => write!(f, "password authentication is forbidden; public-key only"),
            Self::PresenceRequiredForSecurityKey => write!(f, "sk-* key requires live user presence"),
            Self::KeyRevoked { generation } => write!(f, "principal key revoked at generation {generation}"),
            Self::ForwardingCapabilityRequired { kind } => {
                write!(f, "{kind} port forwarding refused: missing capability")
            }
            Self::InvalidRequest(reason) => write!(f, "invalid SSH request: {reason}"),
            Self::UnknownServerBanner(b) => write!(f, "untrusted server banner `{b}`"),
            Self::SessionClosed => write!(f, "SSH session is closed"),
        }
    }
}

impl std::error::Error for SshError {}

#[derive(Debug, Clone)]
pub struct SshClientSession {
    pub server_kind: SshServerKind,
    pub server_banner: String,
    pub principal: String,
    pub session_id: String,
    pub capabilities: BTreeSet<SshCap>,
    pub active_channels: usize,
    pub active_forwards: usize,
    pub control_master: bool,
    pub closed: bool,
}

impl SshClientSession {
    pub fn connect(
        server_kind: SshServerKind,
        principal: &str,
        key: &SshKeyKind,
        key_revoked_gen: Option<u64>,
        capabilities: BTreeSet<SshCap>,
        control_master: bool,
    ) -> Result<Self, SshError> {
        if principal.is_empty() {
            return Err(SshError::InvalidRequest("empty principal"));
        }
        if principal
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return Err(SshError::InvalidRequest("invalid principal characters"));
        }
        if capabilities.is_empty() {
            return Err(SshError::InvalidRequest(
                "at least one SSH capability is required",
            ));
        }
        if let Some(generation) = key_revoked_gen {
            return Err(SshError::KeyRevoked { generation });
        }
        let fp = match key {
            SshKeyKind::PasswordRejected => return Err(SshError::PasswordAuthForbidden),
            SshKeyKind::SkEd25519 { user_presence: false, .. } => {
                return Err(SshError::PresenceRequiredForSecurityKey);
            }
            SshKeyKind::Ed25519 { fingerprint } | SshKeyKind::SkEd25519 { fingerprint, .. } => {
                if fingerprint.is_empty() {
                    return Err(SshError::InvalidRequest("empty key fingerprint"));
                }
                if fingerprint
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(SshError::InvalidRequest(
                        "invalid key fingerprint characters",
                    ));
                }
                fingerprint.as_str()
            }
        };
        let banner = server_kind.banner().to_string();
        let mut preimage = Vec::new();
        preimage.extend_from_slice(b"ssh-kex-x25519\0");
        for field in [banner.as_bytes(), principal.as_bytes(), fp.as_bytes()] {
            preimage.extend_from_slice(&(field.len() as u64).to_le_bytes());
            preimage.extend_from_slice(field);
        }
        let session_id = sha256_hex(&preimage);
        Ok(Self {
            server_kind,
            server_banner: banner,
            principal: principal.to_string(),
            session_id,
            capabilities,
            active_channels: 1,
            active_forwards: 0,
            control_master,
            closed: false,
        })
    }

    /// Request a forwarded port. Fails closed without opening any listener unless
    /// the corresponding forwarding capability is held (`fos-3l7v`).
    pub fn request_forward(&mut self, req: &ForwardRequest) -> Result<u16, SshError> {
        if self.closed {
            return Err(SshError::SessionClosed);
        }
        let (needed, kind, port) = match req {
            ForwardRequest::Local {
                bind_port,
                target_host,
                target_port,
            } => {
                if *bind_port == 0
                    || *target_port == 0
                    || target_host.is_empty()
                    || target_host
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(SshError::InvalidRequest("invalid local forward endpoint"));
                }
                (SshCap::LocalPortForward, "local", *bind_port)
            }
            ForwardRequest::Remote {
                bind_port,
                target_host,
                target_port,
            } => {
                if *bind_port == 0
                    || *target_port == 0
                    || target_host.is_empty()
                    || target_host
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(SshError::InvalidRequest("invalid remote forward endpoint"));
                }
                (SshCap::RemotePortForward, "remote", *bind_port)
            }
            ForwardRequest::Dynamic { bind_port } => {
                if *bind_port == 0 {
                    return Err(SshError::InvalidRequest("invalid dynamic forward port"));
                }
                (SshCap::DynamicSocksForward, "dynamic", *bind_port)
            }
        };
        if !self.capabilities.contains(&needed) {
            return Err(SshError::ForwardingCapabilityRequired { kind });
        }
        self.active_forwards += 1;
        Ok(port)
    }

    pub fn open_multiplexed_channel(&mut self) -> Result<usize, SshError> {
        if self.closed {
            return Err(SshError::SessionClosed);
        }
        if !self.control_master {
            return Err(SshError::InvalidRequest(
                "control_master multiplexing is disabled",
            ));
        }
        self.active_channels += 1;
        Ok(self.active_channels)
    }

    pub fn cancel_and_close(&mut self) {
        self.active_channels = 0;
        self.active_forwards = 0;
        self.closed = true;
    }
}
