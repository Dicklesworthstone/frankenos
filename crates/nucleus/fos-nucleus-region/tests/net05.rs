//! `NET.05 G2` integration tests (`fos-v9uxq`: `fos-halm`, `fos-rl4w`, `fos-m469`, `fos-8svc`, `fos-6ksg`).
#![forbid(unsafe_code)]

use fos_nucleus_region::net_config::{
    InterfaceConfig, NetConfigError, RouteEntry, RouteTable, TimeAuthority, TimeTrustLevel,
    ZoneDnsResolver, ZoneNetworkPolicy,
};
use std::collections::BTreeMap;

#[test]
fn fos_halm_backward_wall_slew_preserves_monotonic_timers_and_route_lpm() {
    let nts_key = *b"NTSKEY01";
    let mut clock = TimeAuthority::new(1_700_000_000_000_000_000, nts_key);
    let mut routes = RouteTable::default();

    routes
        .upsert_interface(InterfaceConfig {
            if_name: "eth0".into(),
            ipv4_addr: [10, 0, 0, 2],
            prefix_len: 24,
            mtu: 1500,
            up: true,
        })
        .expect("upsert eth0");
    routes
        .upsert_route(RouteEntry {
            dest_network: [0, 0, 0, 0],
            prefix_len: 0,
            gateway: [10, 0, 0, 1],
            if_name: "eth0".into(),
            metric: 100,
        })
        .expect("default route");
    routes
        .upsert_route(RouteEntry {
            dest_network: [10, 20, 0, 0],
            prefix_len: 16,
            gateway: [10, 0, 0, 254],
            if_name: "eth0".into(),
            metric: 10,
        })
        .expect("specific route");

    // Schedule timers before backward wall-clock slew during route changes
    let t1 = clock.schedule_timer(1, 500);
    let t2 = clock.schedule_timer(2, 1000);
    assert!(t1 < t2);

    // Slew wall time backward by 1 hour — monotonic time MUST NOT decrease!
    let mono_before = clock.monotonic_ns();
    clock.slew_wall_clock(-3_600_000_000_000);
    assert_eq!(clock.monotonic_ns(), mono_before);

    // Unauthenticated trust widening MUST fail closed; authenticated NTS proof succeeds
    assert_eq!(
        clock.set_trust_level(TimeTrustLevel::AuthenticatedNts, None),
        Err(NetConfigError::UnauthenticatedTimeTrustWidening)
    );
    assert_eq!(
        clock.set_trust_level(TimeTrustLevel::AuthenticatedNts, Some(*b"WRONGKEY")),
        Err(NetConfigError::UnauthenticatedTimeTrustWidening)
    );
    assert_eq!(clock.trust_level(), TimeTrustLevel::LocalRtc);
    clock
        .set_trust_level(TimeTrustLevel::AuthenticatedNts, Some(nts_key))
        .expect("authenticated NTS widening must pass");
    assert_eq!(clock.trust_level(), TimeTrustLevel::AuthenticatedNts);

    // Update route during monotonic progress & verify LPM and timer order
    routes
        .upsert_route(RouteEntry {
            dest_network: [10, 20, 30, 0],
            prefix_len: 24,
            gateway: [10, 0, 0, 200],
            if_name: "eth0".into(),
            metric: 5,
        })
        .expect("more specific route");
    assert_eq!(
        routes.lookup([10, 20, 30, 9]).expect("lpm /24").gateway,
        [10, 0, 0, 200]
    );
    assert_eq!(
        routes.lookup([10, 20, 99, 9]).expect("lpm /16").gateway,
        [10, 0, 0, 254]
    );
    assert_eq!(
        routes.lookup([8, 8, 8, 8]).expect("lpm /0").gateway,
        [10, 0, 0, 1]
    );

    clock.advance_monotonic(500);
    assert_eq!(clock.poll_expired_timers(), vec![1]);
    clock.advance_monotonic(500);
    assert_eq!(clock.poll_expired_timers(), vec![2]);

    // Regression: advancing monotonic time by > i64::MAX must NEVER wrap wall_ns backward!
    let wall_before_huge = clock.wall_ns();
    clock.advance_monotonic((i64::MAX as u64) + 123);
    assert!(
        clock.wall_ns() >= wall_before_huge,
        "large unsigned monotonic advance must saturate wall_ns instead of wrapping negative"
    );
}

#[test]
fn fos_rl4w_broker_only_synthetic_dns_zero_upstream_disclosure_and_metadata_rebind_refusal() {
    let mut broker_dns = ZoneDnsResolver::new(ZoneNetworkPolicy::BrokerOnlySynthetic, 32, 60_000);
    broker_dns.admit_wildcard_suffix(".svc.example.com");
    broker_dns.seed_upstream_record("api.svc.example.com", [93, 184, 216, 34]);

    let binding = broker_dns
        .resolve("api.svc.example.com", 1000, 30_000)
        .expect("admitted wildcard resolves synthetically");
    assert_eq!(binding.synthetic_ip[0], 100);
    assert_eq!(binding.synthetic_ip[1], 64);
    assert_eq!(binding.real_upstream_ip, None);
    assert_eq!(
        broker_dns.upstream_queries_observed(),
        0,
        "broker-only zone must leak zero external upstream DNS queries"
    );

    // Forbidden metadata/localhost names fail closed
    assert!(matches!(
        broker_dns.resolve("metadata.google.internal", 1000, 30_000),
        Err(NetConfigError::ForbiddenName(_))
    ));
    assert!(matches!(
        broker_dns.resolve("foo.localhost", 1000, 30_000),
        Err(NetConfigError::ForbiddenName(_))
    ));

    // DirectUpstreamAllowed zone still rejects DNS rebinding to metadata (169.254.169.254) or loopback
    let mut direct_dns = ZoneDnsResolver::new(ZoneNetworkPolicy::DirectUpstreamAllowed, 32, 60_000);
    direct_dns.admit_exact_name("evil.example.com");
    direct_dns.seed_upstream_record("evil.example.com", [169, 254, 169, 254]);
    assert_eq!(
        direct_dns.resolve("evil.example.com", 1000, 30_000),
        Err(NetConfigError::RebindToMetadataForbidden([169, 254, 169, 254]))
    );
    // Regression: multicast (224/4) and broadcast (255.255.255.255) rebinds also fail closed!
    for blocked_ip in [[224, 0, 0, 1], [255, 255, 255, 255]] {
        direct_dns.seed_upstream_record("evil.example.com", blocked_ip);
        assert_eq!(
            direct_dns.resolve("evil.example.com", 1000, 30_000),
            Err(NetConfigError::RebindToMetadataForbidden(blocked_ip))
        );
    }
    assert_eq!(direct_dns.upstream_queries_observed(), 3);
}

#[test]
fn fos_m469_10000_wildcard_exhaustion_preserves_exact_names_and_never_recycles_stale_ips() {
    let mut dns = ZoneDnsResolver::new(ZoneNetworkPolicy::BrokerOnlySynthetic, 64, 300_000);
    dns.admit_exact_name("critical.exact.example");
    dns.admit_wildcard_suffix(".wild.example");

    let exact_before = dns
        .resolve("critical.exact.example", 1000, 60_000)
        .expect("exact reservation");
    assert!(exact_before.exact_reservation);

    // Drive 10,000 distinct wildcard lookups across both active-TTL saturation and post-TTL churn!
    let mut ip_owner_history: BTreeMap<[u8; 4], String> = BTreeMap::new();
    let mut exhausted_count = 0usize;
    let mut allocated_count = 0usize;
    for i in 0..10_000u64 {
        let name = format!("w{i}.wild.example");
        // Advance time gently so first 5,000 hit saturation, later 5,000 trigger eviction into cooldown
        let now_ms = if i < 5_000 { 1000 } else { 70_000 + (i - 5_000) };
        match dns.resolve(&name, now_ms, 5_000) {
            Ok(b) => {
                allocated_count += 1;
                if let Some(prev_name) = ip_owner_history.insert(b.synthetic_ip, name.clone()) {
                    assert_eq!(
                        prev_name, name,
                        "stale synthetic IP {:?} recycled from {prev_name} to {name} within cooldown!",
                        b.synthetic_ip
                    );
                }
            }
            Err(NetConfigError::WildcardPoolExhausted) => {
                exhausted_count += 1;
            }
            Err(other) => panic!("unexpected error on wildcard {i}: {other:?}"),
        }
    }
    assert!(allocated_count >= 64, "pool should admit at least 64 wildcards");
    assert!(exhausted_count > 0, "constrained pool must trigger exhaustion under 10,000 storm");

    // Exact-name reservation MUST remain completely intact with the exact same synthetic IP and generation!
    let exact_after = dns
        .exact_binding("critical.exact.example")
        .expect("exact reservation preserved");
    assert_eq!(exact_after.synthetic_ip, exact_before.synthetic_ip);
    assert_eq!(exact_after.generation, exact_before.generation);

    // Regression: >255 exact names MUST NOT saturate and collide on 100.64.0.255!
    let mut seen_exact_ips = std::collections::BTreeSet::new();
    seen_exact_ips.insert(exact_before.synthetic_ip);
    for i in 0..300u32 {
        let host = format!("exact-{i}.corp.example");
        dns.admit_exact_name(&host);
        let b = dns.resolve(&host, 2000, 60_000).expect("exact allocation");
        assert!(
            seen_exact_ips.insert(b.synthetic_ip),
            "duplicate synthetic exact IP {:?} allocated for {host}",
            b.synthetic_ip
        );
    }
}

#[test]
fn fos_8svc_in_ttl_revocation_fences_pooled_conn_and_shared_ip_requires_sni_mediation() {
    let mut dns = ZoneDnsResolver::new(ZoneNetworkPolicy::DirectUpstreamAllowed, 32, 60_000);
    dns.admit_exact_name("alpha.shared.example");
    dns.admit_exact_name("beta.shared.example");
    // Both names resolve to the SAME shared CDN IP -> triggers §13.7 mediation requirement!
    let shared_ip = [203, 0, 113, 42];
    dns.seed_upstream_record("alpha.shared.example", shared_ip);
    dns.seed_upstream_record("beta.shared.example", shared_ip);

    let b = dns
        .resolve("alpha.shared.example", 10_000, 60_000)
        .expect("resolve alpha");
    assert_eq!(b.real_upstream_ip, Some(shared_ip));

    // Unmediated connection over shared IP MUST be refused (§13.7)!
    let unmediated = dns
        .pin_connection(1, "alpha.shared.example", None)
        .expect("pin unmediated");
    assert!(matches!(
        dns.authorize_pooled_send(&unmediated, 15_000),
        Err(NetConfigError::NameMediationRequiredForSharedIp { .. })
    ));

    // Wrong SNI host over shared IP MUST be refused!
    let wrong_sni = dns
        .pin_connection(2, "alpha.shared.example", Some("beta.shared.example"))
        .expect("pin wrong sni");
    assert!(matches!(
        dns.authorize_pooled_send(&wrong_sni, 15_000),
        Err(NetConfigError::NameMediationRequiredForSharedIp { .. })
    ));

    // Properly mediated pooled connection succeeds while active
    let pooled = dns
        .pin_connection(3, "alpha.shared.example", Some("alpha.shared.example"))
        .expect("pin valid sni");
    assert!(dns.authorize_pooled_send(&pooled, 15_000).is_ok());

    // Regression: spoofed synthetic_ip on a pooled connection fails closed!
    let mut spoofed_ip = pooled.clone();
    spoofed_ip.synthetic_ip[3] ^= 0xff;
    assert!(matches!(
        dns.authorize_pooled_send(&spoofed_ip, 15_000),
        Err(NetConfigError::BindingGenerationRevoked { .. })
    ));

    // Regression: wildcard cache refresh under DirectUpstreamAllowed updates real_upstream_ip!
    dns.admit_wildcard_suffix(".dyn.example");
    dns.seed_upstream_record("svc.dyn.example", [198, 51, 100, 1]);
    let w1 = dns.resolve("svc.dyn.example", 15_000, 60_000).unwrap();
    assert_eq!(w1.real_upstream_ip, Some([198, 51, 100, 1]));
    dns.seed_upstream_record("svc.dyn.example", [198, 51, 100, 2]);
    let w2 = dns.resolve("svc.dyn.example", 16_000, 60_000).unwrap();
    assert_eq!(w2.real_upstream_ip, Some([198, 51, 100, 2]));

    // Revoke the binding WHILE ITS ANSWER IS STILL CACHED (now=20_000 < ttl_expires=70_000)!
    assert!(dns.revoke_binding("alpha.shared.example", 20_000));
    assert!(matches!(
        dns.authorize_pooled_send(&pooled, 25_000),
        Err(NetConfigError::BindingGenerationRevoked {
            expected_active: None,
            observed
        }) if observed == b.generation
    ));

    // Regression: revoking & re-resolving a wildcard binding places its revoked synthetic IP into
    // cooldown instead of silently dropping it and allowing immediate recycling to another name!
    let mut small = ZoneDnsResolver::new(ZoneNetworkPolicy::BrokerOnlySynthetic, 2, 60_000);
    small.admit_wildcard_suffix(".cool.example");
    let first = small.resolve("a.cool.example", 1_000, 5_000).unwrap();
    assert!(small.revoke_binding("a.cool.example", 1_500));
    let replacement = small.resolve("a.cool.example", 2_000, 5_000).unwrap();
    assert_ne!(replacement.synthetic_ip, first.synthetic_ip);
    let other = small.resolve("b.cool.example", 2_500, 5_000).unwrap();
    assert_ne!(
        other.synthetic_ip, first.synthetic_ip,
        "revoked wildcard IP must stay in cooldown and never recycle early to another name"
    );
}
