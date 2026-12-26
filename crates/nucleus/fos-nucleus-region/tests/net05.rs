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
    // Regression: malformed hostnames with empty labels, leading dot, or control bytes fail closed!
    for bad in [
        ".svc.example.com",
        "a..svc.example.com",
        "bad\r\n.svc.example.com",
        "bad .svc.example.com",
    ] {
        assert!(
            matches!(
                broker_dns.resolve(bad, 1000, 30_000),
                Err(NetConfigError::ForbiddenName(_))
            ),
            "malformed hostname {bad:?} must fail closed"
        );
    }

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

    // Regression: wildcard cache refresh under DirectUpstreamAllowed updates real_upstream_ip
    // AND bumps binding generation so connections pinned to the old IP fail closed!
    dns.admit_wildcard_suffix(".dyn.example");
    dns.seed_upstream_record("svc.dyn.example", [198, 51, 100, 1]);
    let w1 = dns.resolve("svc.dyn.example", 15_000, 60_000).unwrap();
    assert_eq!(w1.real_upstream_ip, Some([198, 51, 100, 1]));
    let old_dyn_conn = dns
        .pin_connection(99, "svc.dyn.example", Some("svc.dyn.example"))
        .unwrap();
    assert!(dns.authorize_pooled_send(&old_dyn_conn, 15_500).is_ok());
    dns.seed_upstream_record("svc.dyn.example", [198, 51, 100, 2]);
    let w2 = dns.resolve("svc.dyn.example", 16_000, 60_000).unwrap();
    assert_eq!(w2.real_upstream_ip, Some([198, 51, 100, 2]));
    assert!(
        w2.generation > w1.generation,
        "upstream IP rotation must bump binding generation"
    );
    assert!(matches!(
        dns.authorize_pooled_send(&old_dyn_conn, 16_500),
        Err(NetConfigError::BindingGenerationRevoked {
            expected_active: Some(active),
            observed
        }) if active == w2.generation && observed == w1.generation
    ));

    // Regression: moving a host off a shared IP removes it from the old IP's shared set!
    let mut move_dns = ZoneDnsResolver::new(ZoneNetworkPolicy::DirectUpstreamAllowed, 16, 60_000);
    move_dns.admit_exact_name("one.move.example");
    move_dns.admit_exact_name("two.move.example");
    move_dns.seed_upstream_record("one.move.example", [203, 0, 113, 88]);
    move_dns.seed_upstream_record("two.move.example", [203, 0, 113, 88]);
    move_dns.seed_upstream_record("two.move.example", [203, 0, 113, 89]);
    let b_one = move_dns.resolve("one.move.example", 1_000, 10_000).unwrap();
    let conn_one = move_dns.pin_connection(10, "one.move.example", None).unwrap();
    assert!(
        move_dns.authorize_pooled_send(&conn_one, 2_000).is_ok(),
        "sole remaining host on 203.0.113.88 should no longer require shared-IP SNI"
    );
    // Re-resolving after TTL expiry bumps generation and fences stale pooled connections!
    let b_one_post_ttl = move_dns
        .resolve("one.move.example", 12_000, 10_000)
        .unwrap();
    assert!(b_one_post_ttl.generation > b_one.generation);
    assert!(matches!(
        move_dns.authorize_pooled_send(&conn_one, 12_500),
        Err(NetConfigError::BindingGenerationRevoked { .. })
    ));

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

    // Regressions for net_proto (RFC 792 ICMP, IPv4 fragment L4 guard, TCP OOO/retransmitted FIN,
    // HTTP/1.0 strict status line) and graft_sockets (RFC 9112 bare-LF anti-smuggling).
    {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_region::graft_sockets::{
            GraftSockError, SockAddrIn, run_busybox_http_fetch,
        };
        use fos_nucleus_region::net_proto::{
            ETHERTYPE_IPV4, EthHeader, IPV4_MIN_HEADER_LEN, L2LinkConfig, MAX_ETH_FRAME_BYTES,
            NetError, PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_FIN, TCP_PSH, TcpEndpoint, TcpHeader,
            TcpSegment, TcpState, decode_icmp_error, decode_tcp_eth_frame, decode_udp_eth_frame,
            encode_eth, encode_icmp_error, encode_ipv4, encode_tcp_eth_frame, encode_tcp_ipv4,
            encode_udp_ipv4, http_get_l2, internet_checksum,
        };
        let mut alloc = AllocBudget::unlimited();

        // 1. RFC 792 ICMP error quoting a 1500-byte original IPv4 packet (only 28 bytes quoted):
        let mut icmp = [0u8; 36];
        let ilen = encode_icmp_error(
            3,
            3,
            PROTO_TCP,
            [10, 0, 2, 15],
            [10, 0, 2, 2],
            49152,
            80,
            &mut icmp,
        )
        .unwrap();
        // Set quoted inner IPv4 total_len = 1500 and recompute inner + outer checksums!
        icmp[8 + 2..8 + 4].copy_from_slice(&1500u16.to_be_bytes());
        icmp[8 + 10..8 + 12].copy_from_slice(&[0, 0]);
        let inner_csum = internet_checksum(&icmp[8..8 + IPV4_MIN_HEADER_LEN]);
        icmp[8 + 10..8 + 12].copy_from_slice(&inner_csum.to_be_bytes());
        icmp[2..4].copy_from_slice(&[0, 0]);
        let outer_csum = internet_checksum(&icmp[..ilen]);
        icmp[2..4].copy_from_slice(&outer_csum.to_be_bytes());
        let decoded_icmp = decode_icmp_error(&icmp[..ilen]).expect("RFC 792 truncated quote valid");
        assert_eq!(decoded_icmp.quoted_src_port, 49152);
        assert_eq!(decoded_icmp.quoted_dst_port, 80);

        // Non-error ICMP Echo Request (type=8) MUST be rejected!
        let mut echo_req = icmp;
        echo_req[0] = 8;
        echo_req[2..4].copy_from_slice(&[0, 0]);
        let echo_csum = internet_checksum(&echo_req[..ilen]);
        echo_req[2..4].copy_from_slice(&echo_csum.to_be_bytes());
        assert_eq!(
            decode_icmp_error(&echo_req[..ilen]),
            Err(NetError::InvalidIpHeader)
        );

        // Quoted non-zero fragment offset MUST be rejected!
        let mut frag_icmp = icmp;
        frag_icmp[8 + 6..8 + 8].copy_from_slice(&1u16.to_be_bytes()); // offset = 8 bytes
        frag_icmp[8 + 10..8 + 12].copy_from_slice(&[0, 0]);
        let inner_fc = internet_checksum(&frag_icmp[8..8 + IPV4_MIN_HEADER_LEN]);
        frag_icmp[8 + 10..8 + 12].copy_from_slice(&inner_fc.to_be_bytes());
        frag_icmp[2..4].copy_from_slice(&[0, 0]);
        let outer_fc = internet_checksum(&frag_icmp[..ilen]);
        frag_icmp[2..4].copy_from_slice(&outer_fc.to_be_bytes());
        assert_eq!(
            decode_icmp_error(&frag_icmp[..ilen]),
            Err(NetError::InvalidIpHeader)
        );

        // 2. Fragmented IPv4 TCP/UDP frames MUST be rejected by decode_tcp_eth_frame / decode_udp_eth_frame!
        let mut tcp_l4 = [0u8; 32];
        let tlen = encode_tcp_ipv4(
            [10, 0, 2, 2],
            [10, 0, 2, 15],
            TcpHeader {
                src_port: 80,
                dst_port: 49152,
                seq: 1,
                ack: 1,
                flags: TCP_ACK,
                window: 4096,
            },
            b"hi",
            &mut tcp_l4,
        )
        .unwrap();
        let mut ip_frag = [0u8; 64];
        let ip_len = encode_ipv4(
            [10, 0, 2, 2],
            [10, 0, 2, 15],
            PROTO_TCP,
            7,
            0,
            true, // MF=1 fragment!
            &tcp_l4[..tlen],
            &mut ip_frag,
        )
        .unwrap();
        let mut eth_frag = [0u8; 128];
        let elen = encode_eth(
            EthHeader {
                dst: [1; 6],
                src: [2; 6],
                ethertype: ETHERTYPE_IPV4,
            },
            &ip_frag[..ip_len],
            &mut eth_frag,
        )
        .unwrap();
        assert_eq!(
            decode_tcp_eth_frame(&eth_frag[..elen]),
            Err(NetError::InvalidIpHeader)
        );

        let mut udp_l4 = [0u8; 32];
        let ulen = encode_udp_ipv4([10, 0, 2, 2], [10, 0, 2, 15], 53, 50000, b"hi", &mut udp_l4)
            .unwrap();
        // Zero UDP checksum (RFC 768 optional in IPv4) on a non-first fragment MUST still fail!
        udp_l4[6..8].copy_from_slice(&[0, 0]);
        let ip_ulen = encode_ipv4(
            [10, 0, 2, 2],
            [10, 0, 2, 15],
            PROTO_UDP,
            8,
            8, // non-zero fragment offset!
            false,
            &udp_l4[..ulen],
            &mut ip_frag,
        )
        .unwrap();
        let eulen = encode_eth(
            EthHeader {
                dst: [1; 6],
                src: [2; 6],
                ethertype: ETHERTYPE_IPV4,
            },
            &ip_frag[..ip_ulen],
            &mut eth_frag,
        )
        .unwrap();
        assert_eq!(
            decode_udp_eth_frame(&eth_frag[..eulen]),
            Err(NetError::InvalidIpHeader)
        );

        // 3. TCP OOO segment carrying FIN + OOO pure FIN + retransmitted pure FIN re-ACK!
        let mut ep = TcpEndpoint::resume_established(
            [10, 0, 2, 15],
            49152,
            [10, 0, 2, 2],
            80,
            1000,
            1000,
            100,
            false,
        );
        let mk_seg = |seq: u32, flags: u8, bytes: &[u8]| {
            let mut p = [0u8; 128];
            p[..bytes.len()].copy_from_slice(bytes);
            TcpSegment {
                hdr: TcpHeader {
                    src_port: 80,
                    dst_port: 49152,
                    seq,
                    ack: 1000,
                    flags,
                    window: 4096,
                },
                len: bytes.len(),
                payload: p,
            }
        };
        // Second half with FIN arrives first (OOO)
        let ack1 = ep
            .on_segment(&mk_seg(105, TCP_ACK | TCP_PSH | TCP_FIN, b"WORLD"), 10, &mut alloc)
            .unwrap()
            .expect("OOO FIN+data triggers dup-ACK");
        assert_eq!(ack1.hdr.ack, 100);
        assert_eq!(ep.state, TcpState::Established);
        // First half arrives -> delivers all 10 bytes AND consumes buffered FIN into CloseWait!
        let ack2 = ep
            .on_segment(&mk_seg(100, TCP_ACK | TCP_PSH, b"HELLO"), 20, &mut alloc)
            .unwrap()
            .expect("gap fill must ACK past FIN");
        assert_eq!(ep.delivered_bytes(), b"HELLOWORLD");
        assert_eq!(ep.state, TcpState::CloseWait);
        assert_eq!(ep.rcv_nxt, 111);
        assert_eq!(ack2.hdr.ack, 111);
        // Retransmitted pure FIN (lost prior ACK) MUST still return an ACK without bumping rcv_nxt!
        let re_ack = ep
            .on_segment(&mk_seg(110, TCP_ACK | TCP_FIN, b""), 30, &mut alloc)
            .unwrap()
            .expect("retransmitted pure FIN must be re-ACKed");
        assert_eq!(re_ack.hdr.ack, 111);
        assert_eq!(ep.rcv_nxt, 111);

        // OOO pure FIN (len=0) before final data chunk also transitions cleanly when gap fills!
        let mut ep2 = TcpEndpoint::resume_established(
            [10, 0, 2, 15],
            49153,
            [10, 0, 2, 2],
            80,
            2000,
            2000,
            200,
            false,
        );
        let _ = ep2
            .on_segment(&mk_seg(204, TCP_ACK | TCP_FIN, b""), 10, &mut alloc)
            .unwrap()
            .expect("OOO pure FIN ACK");
        assert_eq!(ep2.state, TcpState::Established);
        let ack_done = ep2
            .on_segment(&mk_seg(200, TCP_ACK | TCP_PSH, b"TEST"), 20, &mut alloc)
            .unwrap()
            .expect("gap fill consumes buffered pure FIN");
        assert_eq!(ep2.delivered_bytes(), b"TEST");
        assert_eq!(ep2.state, TcpState::CloseWait);
        assert_eq!(ack_done.hdr.ack, 205);

        // 4. http_get_l2 rejects control characters in path/host and malformed status lines!
        let l2_cfg = L2LinkConfig {
            local_mac: [0x52, 0x54, 0, 0, 0, 1],
            gateway_mac: [0x52, 0x55, 0, 0, 0, 2],
            local_ip: [10, 0, 2, 15],
            remote_ip: [10, 0, 2, 2],
            local_port: 49200,
            remote_port: 80,
            seed: 42,
        };
        assert_eq!(
            http_get_l2(l2_cfg, "10.0.2.2", "/bad\0path", 4, |_, _| Ok(None), &mut alloc).err(),
            Some(NetError::InvalidIpHeader)
        );
        assert_eq!(
            http_get_l2(l2_cfg, "10.0.2.2\t", "/ok", 4, |_, _| Ok(None), &mut alloc).err(),
            Some(NetError::InvalidIpHeader)
        );
        // Malformed status line "HTTP/1.1 200999\r\n\r\n" must fail closed!
        let mut bad_srv = TcpEndpoint::new(99, l2_cfg.remote_ip, 80, l2_cfg.local_ip, 49200, true);
        let mut q: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
        let mut sent_bad = false;
        let bad_http = http_get_l2(
            l2_cfg,
            "10.0.2.2",
            "/ok",
            24,
            |tx_opt, rx_buf| {
                let mut a = AllocBudget::unlimited();
                if let Some(tx) = tx_opt {
                    let (_, _, tcp, payload) = decode_tcp_eth_frame(tx)?;
                    let mut p = [0u8; 128];
                    p[..payload.len()].copy_from_slice(payload);
                    if let Some(rep) = bad_srv.on_segment(
                        &TcpSegment {
                            hdr: tcp,
                            len: payload.len(),
                            payload: p,
                        },
                        10,
                        &mut a,
                    )? {
                        let mut f = [0u8; MAX_ETH_FRAME_BYTES];
                        let n = encode_tcp_eth_frame(
                            l2_cfg.gateway_mac,
                            l2_cfg.local_mac,
                            l2_cfg.remote_ip,
                            l2_cfg.local_ip,
                            1,
                            rep.hdr,
                            rep.payload_slice(),
                            &mut f,
                        )?;
                        q.push_back(f[..n].to_vec());
                    }
                    if !sent_bad && bad_srv.delivered_bytes().ends_with(b"\r\n\r\n") {
                        sent_bad = true;
                        let mut f = [0u8; MAX_ETH_FRAME_BYTES];
                        let n = encode_tcp_eth_frame(
                            l2_cfg.gateway_mac,
                            l2_cfg.local_mac,
                            l2_cfg.remote_ip,
                            l2_cfg.local_ip,
                            2,
                            TcpHeader {
                                src_port: 80,
                                dst_port: 49200,
                                seq: bad_srv.snd_nxt,
                                ack: bad_srv.rcv_nxt,
                                flags: TCP_ACK | TCP_PSH | TCP_FIN,
                                window: 4096,
                            },
                            b"HTTP/1.1 200999\r\n\r\nok",
                            &mut f,
                        )?;
                        q.push_back(f[..n].to_vec());
                    }
                }
                if let Some(nf) = q.pop_front() {
                    rx_buf[..nf.len()].copy_from_slice(&nf);
                    Ok(Some(nf.len()))
                } else {
                    Ok(None)
                }
            },
            &mut alloc,
        );
        assert_eq!(bad_http.err(), Some(NetError::TruncatedPacket));

        // 5. graft_sockets::run_busybox_http_fetch rejects bare-LF smuggling and invalid status codes!
        let peer = SockAddrIn::from_host([127, 0, 0, 1], 8080);
        let req = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let bare_lf_smuggle: [&[u8]; 1] =
            [b"HTTP/1.1 200 OK\r\nHost: ok\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\nhi"];
        assert_eq!(
            run_busybox_http_fetch(peer, req, &bare_lf_smuggle, &mut alloc).err(),
            Some(GraftSockError::HttpMalformed)
        );
        let bad_status: [&[u8]; 1] = [b"HTTP/1.1 999 Weird\r\nContent-Length: 2\r\n\r\nhi"];
        assert_eq!(
            run_busybox_http_fetch(peer, req, &bad_status, &mut alloc).err(),
            Some(GraftSockError::HttpMalformed)
        );
    }
}

/// What a caller sees of the route table, the timers, the zone resolver and a
/// received ICMP error at their edges (`fos-gmu0o.7`: planted defects that no
/// test caught).
#[test]
fn fos_gmu0o_7_routes_timers_names_and_icmp_errors_hold_at_their_edges() {
    use fos_nucleus_region::net_proto::{
        NetError, PROTO_TCP, decode_icmp_error, encode_icmp_error,
    };

    // Timers that are due fire by deadline, and by number at one deadline,
    // whatever order they were set in.
    let mut clock = TimeAuthority::new(1_700_000_000_000_000_000, *b"NTSKEY01");
    clock.schedule_timer(30, 300);
    clock.schedule_timer(20, 200);
    clock.schedule_timer(10, 200);
    clock.schedule_timer(40, 900);
    clock.advance_monotonic(300);
    assert_eq!(clock.poll_expired_timers(), vec![10, 20, 30]);
    clock.advance_monotonic(600);
    assert_eq!(clock.poll_expired_timers(), vec![40]);

    // A route to one host (/32) is a route; a prefix longer than an address is
    // refused and changes nothing. Each change that was made is a new
    // generation for those who cached a lookup.
    let mut routes = RouteTable::default();
    routes
        .upsert_interface(InterfaceConfig {
            if_name: "eth0".into(),
            ipv4_addr: [10, 0, 0, 2],
            prefix_len: 24,
            mtu: 1500,
            up: true,
        })
        .unwrap();
    let route = |dest_network, prefix_len, gateway| RouteEntry {
        dest_network,
        prefix_len,
        gateway,
        if_name: "eth0".into(),
        metric: 10,
    };
    let start = routes.generation();
    routes
        .upsert_route(route([0, 0, 0, 0], 0, [10, 0, 0, 1]))
        .unwrap();
    let after_default = routes.generation();
    assert!(after_default > start);
    routes
        .upsert_route(route([192, 0, 2, 7], 32, [10, 0, 0, 9]))
        .unwrap();
    let after_host = routes.generation();
    assert!(after_host > after_default);
    assert_eq!(
        routes.lookup([192, 0, 2, 7]).unwrap().gateway,
        [10, 0, 0, 9]
    );
    assert_eq!(
        routes.lookup([192, 0, 2, 8]).unwrap().gateway,
        [10, 0, 0, 1]
    );
    assert_eq!(
        routes.upsert_route(route([192, 0, 2, 7], 33, [10, 0, 0, 8])),
        Err(NetConfigError::InvalidPrefixLen(33))
    );
    assert_eq!(routes.generation(), after_host);
    assert_eq!(
        routes.lookup([192, 0, 2, 7]).unwrap().gateway,
        [10, 0, 0, 9]
    );

    // A name asked for again within its time to live keeps its generation and
    // lives on from the new answer, exact and wildcard alike.
    let mut dns = ZoneDnsResolver::new(ZoneNetworkPolicy::BrokerOnlySynthetic, 2, 60_000);
    dns.admit_exact_name("db.exact.example");
    dns.admit_wildcard_suffix(".wild.example");
    for name in ["db.exact.example", "a.wild.example"] {
        let first = dns.resolve(name, 1_000, 1_000).unwrap();
        assert_eq!(first.ttl_expires_ms, 2_000, "{name}");
        let again = dns.resolve(name, 1_500, 1_000).unwrap();
        assert_eq!(again.ttl_expires_ms, 2_500, "{name}");
        assert_eq!(again.generation, first.generation, "{name}");
        assert_eq!(again.synthetic_ip, first.synthetic_ip, "{name}");
        // Past the first answer's end, but within the second's: still the same.
        let later = dns.resolve(name, 2_200, 1_000).unwrap();
        assert_eq!(later.generation, first.generation, "{name}");
        // Past the second's end it is a new generation of the same address.
        let expired = dns.resolve(name, 3_300, 1_000).unwrap();
        assert!(expired.generation > first.generation, "{name}");
        assert_eq!(expired.synthetic_ip, first.synthetic_ip, "{name}");
    }

    // A wildcard pool of two holds two live names, and a third is refused
    // while both live; once one has expired, the third takes a fresh address.
    let b = dns.resolve("b.wild.example", 3_300, 10_000).unwrap();
    assert_eq!(
        dns.resolve("c.wild.example", 3_400, 10_000),
        Err(NetConfigError::WildcardPoolExhausted)
    );
    let a_ip = dns
        .resolve("a.wild.example", 3_400, 10_000)
        .unwrap()
        .synthetic_ip;
    let c = dns.resolve("c.wild.example", 13_500, 10_000).unwrap();
    assert_ne!(c.synthetic_ip, a_ip);
    assert_ne!(c.synthetic_ip, b.synthetic_ip);

    // An ICMP error damaged on the way is refused, not believed: the quoted
    // ports are covered by the ICMP checksum only.
    let mut icmp = [0u8; 36];
    let len = encode_icmp_error(
        3,
        3,
        PROTO_TCP,
        [10, 0, 2, 15],
        [10, 0, 2, 2],
        49_152,
        80,
        &mut icmp,
    )
    .unwrap();
    assert_eq!(
        decode_icmp_error(&icmp[..len]).unwrap().quoted_src_port,
        49_152
    );
    for at in [1, 5, 8 + 20, 8 + 23] {
        let mut damaged = icmp;
        damaged[at] ^= 0x01;
        assert_eq!(
            decode_icmp_error(&damaged[..len]),
            Err(NetError::BadChecksum),
            "byte {at}"
        );
    }
}
