//! `NET.06 G2` (`fos-v4gkm`: `fos-bhb2`, `fos-ldab`, `fos-t0n0`, `fos-9hul`, `fos-9vb1`, `fos-59bq`):
//! Egress broker and default-deny zone firewall enforcing kernel-bound original destination
//! metadata (`FOS-INV-49`), SNI/Host authority consistency before credential injection,
//! immutable body-bound effect units without double spend, unapproved protocol-upgrade refusal,
//! and fail-closed Warden interruption recovery (`plan §13.7`, `§13.8`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;

/// Kernel-bound original destination record attached to a transparently intercepted flow (`fos-bhb2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginalDestMetadata {
    pub zone_id: u64,
    pub zone_generation: u64,
    pub synthetic_ip: [u8; 4],
    pub orig_dst_ip: [u8; 4],
    pub orig_dst_port: u16,
    pub bound_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressGrant {
    pub zone_id: u64,
    pub allowed_name: String,
    pub allowed_port: u16,
    pub allow_protocol_upgrade: bool,
    pub inject_credential_label: Option<String>,
    pub budget_remaining_units: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpEgressRequest {
    pub operation_key: String,
    pub sni_host: String,
    pub http_authority: String,
    pub method: String,
    pub path: String,
    pub body_digest: u64,
    pub requested_upgrade: Option<String>,
    pub stream_cost_units: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressReceipt {
    pub operation_key: String,
    pub resolved_endpoint_ip: [u8; 4],
    pub bound_name: String,
    pub body_digest: u64,
    pub debited_units: u64,
    pub credential_injected: bool,
    pub replayed_idempotent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EgressError {
    WardenUnavailableFailClosed,
    ZoneGenerationMismatch { expected: u64, observed: u64 },
    DefaultDenyNoGrant { zone_id: u64, name: String, port: u16 },
    SniAuthorityMismatch {
        bound_name: String,
        sni_host: String,
        http_authority: String,
    },
    UnapprovedUpgradeRefused { upgrade: String },
    ImmutableBodyMismatch {
        operation_key: String,
        approved_digest: u64,
        submitted_digest: u64,
    },
    BudgetExhausted { requested: u64, remaining: u64 },
    MetadataOrLoopbackBlocked([u8; 4]),
}

/// Pure-Rust deterministic 64-bit FNV-1a body digest for `#![no_std]` effect-unit binding.
pub fn body_digest_u64(body: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in body {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[derive(Clone, Debug)]
struct CommittedOp {
    receipt: EgressReceipt,
    orig_dst_port: u16,
    method: String,
    path: String,
    requested_upgrade: Option<String>,
}

/// Egress broker & default-deny firewall tracking live zone generations, Warden availability,
/// committed operation-key bindings, and independent sink observation counters.
#[derive(Clone, Debug, Default)]
pub struct EgressBroker {
    warden_online: bool,
    warden_epoch: u64,
    live_zone_generations: BTreeMap<u64, u64>,
    /// Keyed by `(zone_id, lowercase_name, port)`.
    grants: BTreeMap<(u64, String, u16), EgressGrant>,
    /// Committed effect units keyed by `(zone_id, zone_generation, operation_key)` -> full immutable effect binding.
    committed_ops: BTreeMap<(u64, u64, String), CommittedOp>,
    /// Shared-IP backend table mapping real IP -> set of distinct hostnames.
    shared_ips: BTreeMap<[u8; 4], BTreeSet<String>>,
    /// Independent sink counters for verifying ZERO unintended dispatch/injection/relay on refusal!
    pub upstream_dispatches: u64,
    pub credentials_injected: u64,
    pub opaque_bytes_forwarded: u64,
    pub total_debited_units: u64,
    pub total_spend_events: u64,
}

impl EgressBroker {
    pub fn new() -> Self {
        Self {
            warden_online: true,
            warden_epoch: 1,
            ..Self::default()
        }
    }

    pub fn set_warden_online(&mut self, online: bool) {
        if online && !self.warden_online {
            self.warden_epoch = self.warden_epoch.saturating_add(1);
        }
        self.warden_online = online;
    }

    pub fn warden_epoch(&self) -> u64 {
        self.warden_epoch
    }

    pub fn register_zone(&mut self, zone_id: u64, generation: u64) {
        if generation == 0 {
            return;
        }
        match self.live_zone_generations.get_mut(&zone_id) {
            Some(existing) if *existing >= generation => {}
            Some(existing) => *existing = generation,
            None => {
                self.live_zone_generations.insert(zone_id, generation);
            }
        }
    }

    pub fn register_backend_name(&mut self, ip: [u8; 4], name: &str) {
        self.shared_ips
            .entry(ip)
            .or_default()
            .insert(name.to_ascii_lowercase());
    }

    pub fn install_grant(&mut self, mut grant: EgressGrant) {
        grant.allowed_name = grant.allowed_name.to_ascii_lowercase();
        let key = (grant.zone_id, grant.allowed_name.clone(), grant.allowed_port);
        self.grants.insert(key, grant);
    }

    /// Authorize and dispatch an HTTP egress request over a transparently intercepted flow.
    /// Every refusal fails closed BEFORE credential injection, budget spend, or upstream contact!
    pub fn dispatch_http(
        &mut self,
        meta: &OriginalDestMetadata,
        req: &HttpEgressRequest,
        pending_opaque_bytes: u64,
    ) -> Result<EgressReceipt, EgressError> {
        // 1. Fail closed when Warden is interrupted/offline (`fos-9vb1`)!
        if !self.warden_online {
            return Err(EgressError::WardenUnavailableFailClosed);
        }

        // 2. Verify kernel-bound zone generation (`fos-bhb2`, `FOS-INV-49`)!
        let live_gen = self
            .live_zone_generations
            .get(&meta.zone_id)
            .copied()
            .unwrap_or(0);
        if live_gen == 0 || meta.zone_generation != live_gen {
            return Err(EgressError::ZoneGenerationMismatch {
                expected: live_gen,
                observed: meta.zone_generation,
            });
        }

        // 3. Block link-local metadata, loopback, unspecified, RFC 1918 private,
        //    RFC 6598 CGNAT (100.64/10), IETF protocol (192.0.0/24), benchmark (198.18/15),
        //    multicast, and broadcast targets unconditionally.
        let ip = meta.orig_dst_ip;
        let is_private_or_special = (ip[0] == 169 && ip[1] == 254)
            || ip[0] == 127
            || ip[0] == 0
            || ip[0] == 10
            || (ip[0] == 100 && (64..=127).contains(&ip[1]))
            || (ip[0] == 172 && (16..=31).contains(&ip[1]))
            || (ip[0] == 192 && ip[1] == 168)
            || (ip[0] == 192 && ip[1] == 0 && ip[2] == 0)
            || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19))
            || ip[0] >= 224;
        if is_private_or_special {
            return Err(EgressError::MetadataOrLoopbackBlocked(ip));
        }

        // 4. Require non-empty, control-free, consistent bound_name == SNI == HTTP :authority,
        //    plus well-formed HTTP method/path/upgrade tokens free of CRLF/whitespace smuggling
        //    BEFORE credential injection (`fos-ldab`)!
        let bound = meta.bound_name.to_ascii_lowercase();
        let sni = req.sni_host.to_ascii_lowercase();
        let auth = req.http_authority.to_ascii_lowercase();
        let has_ctl_or_ws = |s: &str| s.chars().any(|c| c.is_control() || c.is_ascii_whitespace());
        if bound.trim().is_empty()
            || has_ctl_or_ws(&bound)
            || sni != bound
            || auth != bound
            || req.method.is_empty()
            || has_ctl_or_ws(&req.method)
            || !req.path.starts_with('/')
            || has_ctl_or_ws(&req.path)
        {
            return Err(EgressError::SniAuthorityMismatch {
                bound_name: bound,
                sni_host: sni,
                http_authority: auth,
            });
        }
        if let Some(ref u) = req.requested_upgrade
            && (u.is_empty() || has_ctl_or_ws(u))
        {
            return Err(EgressError::UnapprovedUpgradeRefused { upgrade: u.clone() });
        }

        // 4b. Enforce backend IP-to-name binding so DNS rebinding / arbitrary attacker IPs
        //     cannot receive injected credentials for `bound`.
        if !self
            .shared_ips
            .get(&meta.orig_dst_ip)
            .is_some_and(|names| names.contains(&bound))
        {
            return Err(EgressError::DefaultDenyNoGrant {
                zone_id: meta.zone_id,
                name: bound,
                port: meta.orig_dst_port,
            });
        }

        // 5. Default-deny firewall grant lookup
        let grant_key = (meta.zone_id, bound.clone(), meta.orig_dst_port);
        let Some(grant) = self.grants.get_mut(&grant_key) else {
            return Err(EgressError::DefaultDenyNoGrant {
                zone_id: meta.zone_id,
                name: bound,
                port: meta.orig_dst_port,
            });
        };

        // 6. Reject unapproved protocol upgrades/relays (including HTTP CONNECT tunnels)
        //    forwarding ZERO opaque bytes (`fos-9hul`, `docs/spec/egress-broker.md`)!
        let upgrade_or_connect = req
            .requested_upgrade
            .as_deref()
            .or_else(|| req.method.trim().eq_ignore_ascii_case("CONNECT").then_some("CONNECT"));
        if let Some(upgrade) = upgrade_or_connect
            && !grant.allow_protocol_upgrade
        {
            let _ = pending_opaque_bytes; // explicitly NOT forwarded
            return Err(EgressError::UnapprovedUpgradeRefused {
                upgrade: upgrade.into(),
            });
        }

        // 7. Immutable effect-unit check (`fos-t0n0`): reject empty operation keys; same
        //    `(zone_id, zone_generation, operation_key)` with ANY differing body, cost, target
        //    host/IP/port, method, path, or upgrade MUST fail closed WITHOUT a second budget spend;
        //    exact identical retry returns an idempotent receipt!
        if req.operation_key.trim().is_empty() {
            return Err(EgressError::ImmutableBodyMismatch {
                operation_key: req.operation_key.clone(),
                approved_digest: 0,
                submitted_digest: req.body_digest,
            });
        }
        let op_key = (meta.zone_id, meta.zone_generation, req.operation_key.clone());
        if let Some(existing) = self.committed_ops.get(&op_key) {
            if existing.receipt.body_digest != req.body_digest
                || existing.receipt.debited_units != req.stream_cost_units
                || existing.receipt.bound_name != bound
                || existing.receipt.resolved_endpoint_ip != meta.orig_dst_ip
                || existing.orig_dst_port != meta.orig_dst_port
                || existing.method != req.method
                || existing.path != req.path
                || existing.requested_upgrade != req.requested_upgrade
            {
                return Err(EgressError::ImmutableBodyMismatch {
                    operation_key: req.operation_key.clone(),
                    approved_digest: existing.receipt.body_digest,
                    submitted_digest: req.body_digest,
                });
            }
            let mut replay = existing.receipt.clone();
            replay.replayed_idempotent = true;
            return Ok(replay);
        }

        // 8. Budget debit check (zero-cost requests cannot bypass an exhausted grant budget).
        if req.stream_cost_units == 0 || req.stream_cost_units > grant.budget_remaining_units {
            return Err(EgressError::BudgetExhausted {
                requested: req.stream_cost_units,
                remaining: grant.budget_remaining_units,
            });
        }
        grant.budget_remaining_units -= req.stream_cost_units;
        self.total_debited_units = self.total_debited_units.saturating_add(req.stream_cost_units);
        self.total_spend_events = self.total_spend_events.saturating_add(1);

        let cred_injected = grant.inject_credential_label.is_some();
        if cred_injected {
            self.credentials_injected = self.credentials_injected.saturating_add(1);
        }
        if upgrade_or_connect.is_some() {
            self.opaque_bytes_forwarded = self
                .opaque_bytes_forwarded
                .saturating_add(pending_opaque_bytes);
        }
        self.upstream_dispatches = self.upstream_dispatches.saturating_add(1);

        let receipt = EgressReceipt {
            operation_key: req.operation_key.clone(),
            resolved_endpoint_ip: meta.orig_dst_ip,
            bound_name: bound,
            body_digest: req.body_digest,
            debited_units: req.stream_cost_units,
            credential_injected: cred_injected,
            replayed_idempotent: false,
        };
        self.committed_ops.insert(
            op_key,
            CommittedOp {
                receipt: receipt.clone(),
                orig_dst_port: meta.orig_dst_port,
                method: req.method.clone(),
                path: req.path.clone(),
                requested_upgrade: req.requested_upgrade.clone(),
            },
        );
        Ok(receipt)
    }

    pub fn is_shared_backend_ip(&self, ip: [u8; 4]) -> bool {
        self.shared_ips.get(&ip).is_some_and(|s| s.len() > 1)
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn unbound_backend_ip_rfc1918_and_zero_cost_requests_fail_closed() {
        let mut broker = EgressBroker::new();
        broker.register_zone(7, 42);
        broker.register_backend_name([203, 0, 113, 50], "api.allowed.example");
        broker.install_grant(EgressGrant {
            zone_id: 7,
            allowed_name: "api.allowed.example".into(),
            allowed_port: 443,
            allow_protocol_upgrade: false,
            inject_credential_label: Some("tok".into()),
            budget_remaining_units: 10,
        });
        let req = HttpEgressRequest {
            operation_key: "op-1".into(),
            sni_host: "api.allowed.example".into(),
            http_authority: "api.allowed.example".into(),
            method: "GET".into(),
            path: "/".into(),
            body_digest: body_digest_u64(b""),
            requested_upgrade: None,
            stream_cost_units: 1,
        };
        // DNS-rebind to an unbound public IP must fail closed before credential injection.
        let rebind = OriginalDestMetadata {
            zone_id: 7,
            zone_generation: 42,
            synthetic_ip: [100, 64, 0, 1],
            orig_dst_ip: [198, 51, 100, 99],
            orig_dst_port: 443,
            bound_name: "api.allowed.example".into(),
        };
        assert!(matches!(
            broker.dispatch_http(&rebind, &req, 0),
            Err(EgressError::DefaultDenyNoGrant { .. })
        ));
        assert_eq!(broker.credentials_injected, 0);

        // RFC 1918 / CGNAT destinations fail closed even if registered.
        for private_ip in [[10, 0, 0, 1], [172, 16, 0, 1], [192, 168, 1, 1], [100, 64, 0, 2]] {
            broker.register_backend_name(private_ip, "api.allowed.example");
            let mut m = rebind.clone();
            m.orig_dst_ip = private_ip;
            assert_eq!(
                broker.dispatch_http(&m, &req, 0),
                Err(EgressError::MetadataOrLoopbackBlocked(private_ip))
            );
        }

        // Zero-cost requests must not bypass budget enforcement.
        let mut zero_req = req;
        zero_req.stream_cost_units = 0;
        let mut good_meta = rebind;
        good_meta.orig_dst_ip = [203, 0, 113, 50];
        assert!(matches!(
            broker.dispatch_http(&good_meta, &zero_req, 0),
            Err(EgressError::BudgetExhausted { requested: 0, .. })
        ));
        // HTTP CONNECT tunnel without `allow_protocol_upgrade` must fail closed even when
        // `requested_upgrade` is None.
        let mut connect_req = zero_req;
        connect_req.method = "CONNECT".into();
        connect_req.stream_cost_units = 1;
        assert_eq!(
            broker.dispatch_http(&good_meta, &connect_req, 512),
            Err(EgressError::UnapprovedUpgradeRefused {
                upgrade: "CONNECT".into(),
            })
        );
        assert_eq!(broker.upstream_dispatches, 0);
        assert_eq!(broker.opaque_bytes_forwarded, 0);
    }
}
