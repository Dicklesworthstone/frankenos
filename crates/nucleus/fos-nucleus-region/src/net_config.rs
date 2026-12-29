//! `NET.05 G2` (`fos-v9uxq`: `fos-halm`, `fos-rl4w`, `fos-m469`, `fos-8svc`, `fos-6ksg`):
//! Address configuration, longest-prefix routing, trusted monotonic time across
//! backward wall-clock slews, synthetic vs upstream DNS separation, 10,000-
//! wildcard zone exhaustion policy preserving exact-name reservations without
//! stale recycling, in-TTL revocation fencing pooled connections, and §13.7
//! name-only mediation over shared IPs (`§13.6`, `§13.7`, `FOS-INV-09`, `FOS-INV-13`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimeTrustLevel {
    Unknown = 0,
    LocalRtc = 1,
    AuthenticatedNts = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonotonicTimer {
    pub timer_id: u64,
    pub deadline_mono_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub if_name: String,
    pub ipv4_addr: [u8; 4],
    pub prefix_len: u8,
    pub mtu: u16,
    pub up: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub dest_network: [u8; 4],
    pub prefix_len: u8,
    pub gateway: [u8; 4],
    pub if_name: String,
    pub metric: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneNetworkPolicy {
    BrokerOnlySynthetic,
    DirectUpstreamAllowed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsBinding {
    pub name: String,
    pub synthetic_ip: [u8; 4],
    pub real_upstream_ip: Option<[u8; 4]>,
    pub generation: u64,
    pub ttl_expires_ms: u64,
    pub exact_reservation: bool,
    pub pinned_active_conns: u32,
    pub revoked: bool,
    pub retired_at_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PooledConnection {
    pub conn_id: u64,
    pub bound_name: String,
    pub synthetic_ip: [u8; 4],
    pub binding_generation: u64,
    pub mediated_sni_host: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetConfigError {
    UnauthenticatedTimeTrustWidening,
    InvalidPrefixLen(u8),
    InterfaceNotFound(String),
    NoRouteToHost([u8; 4]),
    ForbiddenName(String),
    NameNotAdmitted(String),
    RebindToMetadataForbidden([u8; 4]),
    WildcardPoolExhausted,
    BindingGenerationRevoked { expected_active: Option<u64>, observed: u64 },
    BindingExpired,
    NameMediationRequiredForSharedIp { granted_name: String, presented: Option<String> },
}

/// Monotonic & wall-clock time authority (`fos-halm`): monotonic time NEVER
/// moves backward when wall time slews backward, and widening trust requires an
/// authenticated NTS proof token.
#[derive(Clone, Debug)]
pub struct TimeAuthority {
    monotonic_ns: u64,
    wall_ns: i64,
    trust_level: TimeTrustLevel,
    expected_nts_key: [u8; 8],
    timers: Vec<MonotonicTimer>,
}

#[inline(never)]
fn ct_eq_key8(a: [u8; 8], b: [u8; 8]) -> bool {
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

impl TimeAuthority {
    pub fn new(initial_wall_ns: i64, expected_nts_key: [u8; 8]) -> Self {
        Self {
            monotonic_ns: 1_000_000,
            wall_ns: initial_wall_ns,
            trust_level: TimeTrustLevel::LocalRtc,
            expected_nts_key,
            timers: Vec::new(),
        }
    }

    pub fn monotonic_ns(&self) -> u64 {
        self.monotonic_ns
    }

    pub fn wall_ns(&self) -> i64 {
        self.wall_ns
    }

    pub fn trust_level(&self) -> TimeTrustLevel {
        self.trust_level
    }

    pub fn advance_monotonic(&mut self, delta_ns: u64) -> u64 {
        self.monotonic_ns = self.monotonic_ns.saturating_add(delta_ns);
        let wall_delta = i64::try_from(delta_ns).unwrap_or(i64::MAX);
        self.wall_ns = self.wall_ns.saturating_add(wall_delta);
        self.monotonic_ns
    }

    /// Slew wall clock (including backward jumps!). Monotonic clock is never
    /// decremented (`fos-halm`, `FOS-INV-09`).
    pub fn slew_wall_clock(&mut self, delta_wall_ns: i64) {
        self.wall_ns = self.wall_ns.saturating_add(delta_wall_ns);
    }

    /// Widening time trust (e.g., to `AuthenticatedNts`) requires a verified
    /// authentication proof; unauthenticated widening fails closed (`fos-halm`).
    pub fn set_trust_level(
        &mut self,
        target: TimeTrustLevel,
        auth_proof: Option<[u8; 8]>,
    ) -> Result<(), NetConfigError> {
        if target > self.trust_level
            && !auth_proof.is_some_and(|proof| ct_eq_key8(proof, self.expected_nts_key))
        {
            return Err(NetConfigError::UnauthenticatedTimeTrustWidening);
        }
        self.trust_level = target;
        Ok(())
    }

    pub fn schedule_timer(&mut self, timer_id: u64, after_ns: u64) -> u64 {
        let deadline = self.monotonic_ns.saturating_add(after_ns);
        self.timers.push(MonotonicTimer {
            timer_id,
            deadline_mono_ns: deadline,
        });
        deadline
    }

    /// Pop all timers whose monotonic deadline `<= monotonic_ns`, ordered
    /// strictly by `(deadline_mono_ns, timer_id)`.
    pub fn poll_expired_timers(&mut self) -> Vec<u64> {
        let now = self.monotonic_ns;
        let mut fired: Vec<MonotonicTimer> = Vec::new();
        let mut remaining: Vec<MonotonicTimer> = Vec::new();
        for t in self.timers.drain(..) {
            if t.deadline_mono_ns <= now {
                fired.push(t);
            } else {
                remaining.push(t);
            }
        }
        self.timers = remaining;
        fired.sort_by_key(|t| (t.deadline_mono_ns, t.timer_id));
        fired.into_iter().map(|t| t.timer_id).collect()
    }
}

/// Interface & longest-prefix IPv4 routing table (`fos-halm`).
#[derive(Clone, Debug, Default)]
pub struct RouteTable {
    interfaces: BTreeMap<String, InterfaceConfig>,
    routes: Vec<RouteEntry>,
    route_generation: u64,
}

impl RouteTable {
    pub fn upsert_interface(&mut self, cfg: InterfaceConfig) -> Result<(), NetConfigError> {
        if cfg.prefix_len > 32 {
            return Err(NetConfigError::InvalidPrefixLen(cfg.prefix_len));
        }
        self.interfaces.insert(cfg.if_name.clone(), cfg);
        self.route_generation = self.route_generation.saturating_add(1);
        Ok(())
    }

    pub fn upsert_route(&mut self, route: RouteEntry) -> Result<(), NetConfigError> {
        if route.prefix_len > 32 {
            return Err(NetConfigError::InvalidPrefixLen(route.prefix_len));
        }
        if !self.interfaces.contains_key(&route.if_name) {
            return Err(NetConfigError::InterfaceNotFound(route.if_name));
        }
        self.routes.retain(|r| {
            !(r.dest_network == route.dest_network
                && r.prefix_len == route.prefix_len
                && r.if_name == route.if_name)
        });
        self.routes.push(route);
        self.route_generation = self.route_generation.saturating_add(1);
        Ok(())
    }

    pub fn lookup(&self, dst: [u8; 4]) -> Result<&RouteEntry, NetConfigError> {
        let dst_u32 = u32::from_be_bytes(dst);
        let mut best: Option<&RouteEntry> = None;
        for r in &self.routes {
            let Some(iface) = self.interfaces.get(&r.if_name) else {
                continue;
            };
            if !iface.up {
                continue;
            }
            let mask = if r.prefix_len == 0 {
                0u32
            } else {
                !0u32 << (32 - u32::from(r.prefix_len))
            };
            let net_u32 = u32::from_be_bytes(r.dest_network);
            if (dst_u32 & mask) == (net_u32 & mask) {
                let better = match best {
                    None => true,
                    Some(prev) => {
                        r.prefix_len > prev.prefix_len
                            || (r.prefix_len == prev.prefix_len && r.metric < prev.metric)
                    }
                };
                if better {
                    best = Some(r);
                }
            }
        }
        best.ok_or(NetConfigError::NoRouteToHost(dst))
    }

    pub fn generation(&self) -> u64 {
        self.route_generation
    }
}

pub fn is_forbidden_or_metadata_ip(ip: [u8; 4]) -> bool {
    // 169.254.0.0/16 link-local / cloud metadata (incl. 169.254.169.254),
    // 100.64.0.0/10 RFC 6598 CGNAT (zone synthetic DNS pool),
    // 127.0.0.0/8 loopback, 0.0.0.0/8 unspecified, 224.0.0.0/4 multicast,
    // and 255.255.255.255 broadcast (224..=255).
    (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 100 && (ip[1] & 0xC0) == 64)
        || ip[0] == 127
        || ip[0] == 0
        || ip[0] >= 224
}

pub fn is_forbidden_hostname(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('.');
    trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed == "metadata.google.internal"
        || trimmed == "metadata"
        || trimmed == "instance-data"
        || trimmed.ends_with(".internal.metadata")
}

/// Per-zone DNS resolver enforcing synthetic/upstream isolation (`fos-rl4w`),
/// partitioned exact vs wildcard pools (`fos-m469`), in-TTL revocation fencing,
/// and §13.7 shared-IP mediation (`fos-8svc`).
pub struct ZoneDnsResolver {
    policy: ZoneNetworkPolicy,
    admitted_exact_names: BTreeSet<String>,
    admitted_wildcard_suffixes: Vec<String>,
    exact_bindings: BTreeMap<String, DnsBinding>,
    wildcard_bindings: BTreeMap<String, DnsBinding>,
    wildcard_pool_limit: usize,
    recycle_cooldown_ms: u64,
    /// Maps retired synthetic IP -> `(former_name, cooldown_until_ms)` so a
    /// stale address is NEVER silently recycled to a different name while active
    /// or inside cooldown (`fos-m469`).
    retired_ips: BTreeMap<[u8; 4], (String, u64)>,
    next_exact_index: u16,
    next_wildcard_index: u32,
    next_generation: u64,
    upstream_queries_observed: u64,
    /// Shared real-IP -> set of distinct names pointing to that backend IP.
    shared_backend_names: BTreeMap<[u8; 4], BTreeSet<String>>,
    /// Simulated external upstream DNS table (consulted ONLY under DirectUpstreamAllowed).
    upstream_records: BTreeMap<String, [u8; 4]>,
}

impl ZoneDnsResolver {
    pub fn new(
        policy: ZoneNetworkPolicy,
        wildcard_pool_limit: usize,
        recycle_cooldown_ms: u64,
    ) -> Self {
        Self {
            policy,
            admitted_exact_names: BTreeSet::new(),
            admitted_wildcard_suffixes: Vec::new(),
            exact_bindings: BTreeMap::new(),
            wildcard_bindings: BTreeMap::new(),
            wildcard_pool_limit: wildcard_pool_limit.max(1),
            recycle_cooldown_ms,
            retired_ips: BTreeMap::new(),
            next_exact_index: 1,
            next_wildcard_index: 1,
            next_generation: 1,
            upstream_queries_observed: 0,
            shared_backend_names: BTreeMap::new(),
            upstream_records: BTreeMap::new(),
        }
    }

    pub fn upstream_queries_observed(&self) -> u64 {
        self.upstream_queries_observed
    }

    pub fn admit_exact_name(&mut self, name: &str) {
        self.admitted_exact_names.insert(name.to_ascii_lowercase());
    }

    /// Admit wildcard suffix like `".api.example.com"`.
    pub fn admit_wildcard_suffix(&mut self, dot_suffix: &str) {
        self.admitted_wildcard_suffixes
            .push(dot_suffix.to_ascii_lowercase());
    }

    pub fn seed_upstream_record(&mut self, name: &str, ip: [u8; 4]) {
        let lower = name.to_ascii_lowercase();
        if let Some(old_ip) = self.upstream_records.insert(lower.clone(), ip)
            && old_ip != ip
            && let Some(old_set) = self.shared_backend_names.get_mut(&old_ip)
        {
            old_set.remove(&lower);
            if old_set.is_empty() {
                self.shared_backend_names.remove(&old_ip);
            }
        }
        self.shared_backend_names.entry(ip).or_default().insert(lower);
    }

    fn is_valid_dns_hostname(lower: &str) -> bool {
        let trimmed = lower.strip_suffix('.').unwrap_or(lower);
        if trimmed.is_empty() || trimmed.len() > 253 {
            return false;
        }
        trimmed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
    }

    fn matches_wildcard(&self, lower: &str) -> bool {
        Self::is_valid_dns_hostname(lower)
            && self
                .admitted_wildcard_suffixes
                .iter()
                .any(|sfx| lower.ends_with(sfx) && lower.len() > sfx.len())
    }

    fn alloc_generation(&mut self) -> u64 {
        let g = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);
        g
    }

    /// Resolve `name` at virtual time `now_ms` with TTL `ttl_ms`.
    pub fn resolve(
        &mut self,
        name: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<DnsBinding, NetConfigError> {
        let lower = name.to_ascii_lowercase();
        if !Self::is_valid_dns_hostname(&lower) || is_forbidden_hostname(&lower) {
            return Err(NetConfigError::ForbiddenName(lower));
        }

        let is_exact = self.admitted_exact_names.contains(&lower);
        let is_wild = !is_exact && self.matches_wildcard(&lower);
        if !is_exact && !is_wild {
            return Err(NetConfigError::NameNotAdmitted(lower));
        }

        // Only DirectUpstreamAllowed zones ever consult external upstream DNS;
        // BrokerOnlySynthetic zones emit ZERO external queries (`fos-rl4w`)!
        let real_ip = match self.policy {
            ZoneNetworkPolicy::BrokerOnlySynthetic => None,
            ZoneNetworkPolicy::DirectUpstreamAllowed => {
                self.upstream_queries_observed = self.upstream_queries_observed.saturating_add(1);
                if let Some(&ip) = self.upstream_records.get(&lower) {
                    if is_forbidden_or_metadata_ip(ip) {
                        return Err(NetConfigError::RebindToMetadataForbidden(ip));
                    }
                    Some(ip)
                } else {
                    None
                }
            }
        };

        if is_exact {
            if let Some(existing) = self.exact_bindings.get(&lower)
                && !existing.revoked
            {
                let needs_new_gen =
                    existing.real_upstream_ip != real_ip || now_ms >= existing.ttl_expires_ms;
                let new_gen = if needs_new_gen {
                    Some(self.alloc_generation())
                } else {
                    None
                };
                if let Some(existing) = self.exact_bindings.get_mut(&lower) {
                    if let Some(g) = new_gen {
                        existing.generation = g;
                    }
                    existing.ttl_expires_ms = now_ms.saturating_add(ttl_ms);
                    existing.real_upstream_ip = real_ip;
                    return Ok(existing.clone());
                }
            }
            let idx = self.next_exact_index;
            let synthetic_ip = if idx <= 254 {
                [100, 64, 0, idx as u8]
            } else if idx <= 1524 {
                let offset = idx - 255;
                let hi = 251 + (offset / 254) as u8;
                let lo = 1 + (offset % 254) as u8;
                [100, 64, hi, lo]
            } else {
                return Err(NetConfigError::WildcardPoolExhausted);
            };
            self.next_exact_index = idx.saturating_add(1);
            let generation = self.alloc_generation();
            let b = DnsBinding {
                name: lower.clone(),
                synthetic_ip,
                real_upstream_ip: real_ip,
                generation,
                ttl_expires_ms: now_ms.saturating_add(ttl_ms),
                exact_reservation: true,
                pinned_active_conns: 0,
                revoked: false,
                retired_at_ms: None,
            };
            self.exact_bindings.insert(lower, b.clone());
            return Ok(b);
        }

        // Wildcard lookup (`fos-m469`): exact reservations are untouched!
        if let Some(existing) = self.wildcard_bindings.get(&lower)
            && !existing.revoked
        {
            let needs_new_gen =
                existing.real_upstream_ip != real_ip || now_ms >= existing.ttl_expires_ms;
            let new_gen = if needs_new_gen {
                Some(self.alloc_generation())
            } else {
                None
            };
            if let Some(existing) = self.wildcard_bindings.get_mut(&lower) {
                if let Some(g) = new_gen {
                    existing.generation = g;
                }
                existing.ttl_expires_ms = now_ms.saturating_add(ttl_ms);
                existing.real_upstream_ip = real_ip;
                return Ok(existing.clone());
            }
        }

        // If a revoked binding exists for `lower`, retire its old synthetic IP into cooldown
        // BEFORE allocating a replacement so the revoked IP cannot silently recycle early!
        if self
            .wildcard_bindings
            .get(&lower)
            .is_some_and(|b| b.revoked)
            && let Some(old) = self.wildcard_bindings.remove(&lower)
        {
            self.retired_ips.insert(
                old.synthetic_ip,
                (old.name, now_ms.saturating_add(self.recycle_cooldown_ms)),
            );
        }

        // Enforce constrained wildcard pool without EVER recycling a live or
        // uncooled synthetic IP to a different name (`fos-m469`)!
        if self.wildcard_bindings.len() >= self.wildcard_pool_limit {
            // Try to evict ONLY a revoked entry OR an unpinned expired entry whose
            // IP enters cooldown — NEVER evict a live pinned entry, NEVER assign
            // that IP to the new name until cooldown expires!
            let evict_key = self
                .wildcard_bindings
                .iter()
                .find(|(_, b)| {
                    b.revoked || (b.pinned_active_conns == 0 && now_ms >= b.ttl_expires_ms)
                })
                .map(|(k, _)| k.clone());
            let Some(k) = evict_key else {
                return Err(NetConfigError::WildcardPoolExhausted);
            };
            if let Some(old) = self.wildcard_bindings.remove(&k) {
                self.retired_ips.insert(
                    old.synthetic_ip,
                    (old.name, now_ms.saturating_add(self.recycle_cooldown_ms)),
                );
            }
        }

        // Pick a fresh synthetic wildcard IP (`100.64.1.1`..`100.64.250.254`)
        // that is NOT currently in use AND NOT in retired cooldown!
        let mut candidate_ip = None;
        for _ in 0..self.wildcard_pool_limit.saturating_add(64) {
            let idx = self.next_wildcard_index;
            self.next_wildcard_index = self.next_wildcard_index.wrapping_add(1);
            let hi = 1 + ((idx / 254) % 250) as u8;
            let lo = 1 + (idx % 254) as u8;
            let ip = [100, 64, hi, lo];
            let in_use = self.wildcard_bindings.values().any(|b| b.synthetic_ip == ip);
            let cooling = self
                .retired_ips
                .get(&ip)
                .is_some_and(|(old_name, until)| old_name != &lower && now_ms < *until);
            if !in_use && !cooling {
                candidate_ip = Some(ip);
                break;
            }
        }
        let synthetic_ip = candidate_ip.ok_or(NetConfigError::WildcardPoolExhausted)?;
        let generation = self.alloc_generation();
        let b = DnsBinding {
            name: lower.clone(),
            synthetic_ip,
            real_upstream_ip: real_ip,
            generation,
            ttl_expires_ms: now_ms.saturating_add(ttl_ms),
            exact_reservation: false,
            pinned_active_conns: 0,
            revoked: false,
            retired_at_ms: None,
        };
        self.wildcard_bindings.insert(lower, b.clone());
        Ok(b)
    }

    pub fn pin_connection(
        &mut self,
        conn_id: u64,
        name: &str,
        mediated_sni_host: Option<&str>,
    ) -> Result<PooledConnection, NetConfigError> {
        let lower = name.to_ascii_lowercase();
        let binding = self
            .exact_bindings
            .get_mut(&lower)
            .or_else(|| self.wildcard_bindings.get_mut(&lower))
            .ok_or_else(|| NetConfigError::NameNotAdmitted(lower.clone()))?;
        if binding.revoked {
            return Err(NetConfigError::BindingGenerationRevoked {
                expected_active: None,
                observed: binding.generation,
            });
        }
        binding.pinned_active_conns = binding.pinned_active_conns.saturating_add(1);
        Ok(PooledConnection {
            conn_id,
            bound_name: lower,
            synthetic_ip: binding.synthetic_ip,
            binding_generation: binding.generation,
            mediated_sni_host: mediated_sni_host.map(ToString::to_string),
        })
    }

    pub fn unpin_connection(&mut self, conn: &PooledConnection) -> bool {
        if let Some(binding) = self
            .exact_bindings
            .get_mut(&conn.bound_name)
            .or_else(|| self.wildcard_bindings.get_mut(&conn.bound_name))
            && binding.generation == conn.binding_generation
            && binding.pinned_active_conns > 0
        {
            binding.pinned_active_conns -= 1;
            return true;
        }
        false
    }

    /// Revoke a binding immediately — even while its DNS answer is still within
    /// its cached TTL (`fos-8svc`)!
    pub fn revoke_binding(&mut self, name: &str, now_ms: u64) -> bool {
        let lower = name.to_ascii_lowercase();
        if let Some(b) = self
            .exact_bindings
            .get_mut(&lower)
            .or_else(|| self.wildcard_bindings.get_mut(&lower))
        {
            b.revoked = true;
            b.retired_at_ms = Some(now_ms);
            return true;
        }
        false
    }

    /// Authorize reuse of an existing pooled connection (`fos-8svc`):
    /// - Rejects any connection holding a revoked or superseded generation
    ///   even if `now_ms < ttl_expires_ms`!
    /// - Rejects expired TTL bindings!
    /// - If the backend IP is shared across multiple names, requires §13.7
    ///   Host/SNI mediation matching `conn.bound_name`!
    pub fn authorize_pooled_send(
        &self,
        conn: &PooledConnection,
        now_ms: u64,
    ) -> Result<(), NetConfigError> {
        let binding = self
            .exact_bindings
            .get(&conn.bound_name)
            .or_else(|| self.wildcard_bindings.get(&conn.bound_name))
            .ok_or(NetConfigError::BindingGenerationRevoked {
                expected_active: None,
                observed: conn.binding_generation,
            })?;
        if binding.revoked
            || binding.generation != conn.binding_generation
            || binding.synthetic_ip != conn.synthetic_ip
        {
            return Err(NetConfigError::BindingGenerationRevoked {
                expected_active: if binding.revoked {
                    None
                } else {
                    Some(binding.generation)
                },
                observed: conn.binding_generation,
            });
        }
        if now_ms >= binding.ttl_expires_ms {
            return Err(NetConfigError::BindingExpired);
        }
        if let Some(real_ip) = binding.real_upstream_ip {
            let is_shared = self
                .shared_backend_names
                .get(&real_ip)
                .is_some_and(|names| names.len() > 1);
            if is_shared {
                match conn.mediated_sni_host.as_deref() {
                    Some(sni) if sni.eq_ignore_ascii_case(&conn.bound_name) => {}
                    other => {
                        return Err(NetConfigError::NameMediationRequiredForSharedIp {
                            granted_name: conn.bound_name.clone(),
                            presented: other.map(ToString::to_string),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    pub fn exact_binding(&self, name: &str) -> Option<&DnsBinding> {
        self.exact_bindings.get(&name.to_ascii_lowercase())
    }
}
