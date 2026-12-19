//! `NET.06 G2` integration tests (`fos-v4gkm`: `fos-bhb2`, `fos-ldab`, `fos-t0n0`, `fos-9hul`, `fos-9vb1`, `fos-59bq`).
#![forbid(unsafe_code)]

use fos_nucleus_region::egress_broker::{
    EgressBroker, EgressError, EgressGrant, HttpEgressRequest, OriginalDestMetadata,
    body_digest_u64,
};

fn base_meta(zone_generation: u64) -> OriginalDestMetadata {
    OriginalDestMetadata {
        zone_id: 7,
        zone_generation,
        synthetic_ip: [100, 64, 0, 10],
        orig_dst_ip: [203, 0, 113, 50],
        orig_dst_port: 443,
        bound_name: "api.allowed.example".into(),
    }
}

fn setup_broker() -> EgressBroker {
    let mut b = EgressBroker::new();
    b.register_zone(7, 42);
    b.register_backend_name([203, 0, 113, 50], "api.allowed.example");
    b.register_backend_name([203, 0, 113, 50], "admin.other.example");
    b.install_grant(EgressGrant {
        zone_id: 7,
        allowed_name: "api.allowed.example".into(),
        allowed_port: 443,
        allow_protocol_upgrade: false,
        inject_credential_label: Some("api-bearer-token".into()),
        budget_remaining_units: 100,
    });
    b
}

#[test]
fn fos_bhb2_substituted_zone_generation_rejected_without_contacting_endpoint() {
    let mut broker = setup_broker();
    let bad_meta = base_meta(99); // live generation is 42!
    let req = HttpEgressRequest {
        operation_key: "op-bhb2".into(),
        sni_host: "api.allowed.example".into(),
        http_authority: "api.allowed.example".into(),
        method: "GET".into(),
        path: "/v1/items".into(),
        body_digest: body_digest_u64(b""),
        requested_upgrade: None,
        stream_cost_units: 10,
    };
    let err = broker.dispatch_http(&bad_meta, &req, 0).unwrap_err();
    assert_eq!(
        err,
        EgressError::ZoneGenerationMismatch {
            expected: 42,
            observed: 99
        }
    );
    assert_eq!(broker.upstream_dispatches, 0);
    assert_eq!(broker.credentials_injected, 0);

    // Regression: register_zone must refuse generation 0 and monotonic generation rollback!
    broker.register_zone(7, 0);
    broker.register_zone(7, 10);
    assert_eq!(
        broker.dispatch_http(&base_meta(10), &req, 0).unwrap_err(),
        EgressError::ZoneGenerationMismatch {
            expected: 42,
            observed: 10
        }
    );

    // Regression: multicast (224/4) and broadcast (255.255.255.255) destinations fail closed!
    for blocked_ip in [[224, 0, 0, 1], [255, 255, 255, 255]] {
        let mut m = base_meta(42);
        m.orig_dst_ip = blocked_ip;
        assert_eq!(
            broker.dispatch_http(&m, &req, 0).unwrap_err(),
            EgressError::MetadataOrLoopbackBlocked(blocked_ip)
        );
    }

    // Regression: empty or control-character bound_name fails closed before grant lookup!
    let mut empty_name_meta = base_meta(42);
    empty_name_meta.bound_name = String::new();
    let mut empty_name_req = req;
    empty_name_req.sni_host = String::new();
    empty_name_req.http_authority = String::new();
    assert!(matches!(
        broker.dispatch_http(&empty_name_meta, &empty_name_req, 0),
        Err(EgressError::SniAuthorityMismatch { .. })
    ));
    assert_eq!(broker.upstream_dispatches, 0);
}

#[test]
fn fos_ldab_mismatched_sni_and_http_authority_refused_before_credential_injection() {
    let mut broker = setup_broker();
    assert!(broker.is_shared_backend_ip([203, 0, 113, 50]));
    let meta = base_meta(42);
    // SNI matches bound name, HTTP :authority targets another tenant on the same IP!
    let req = HttpEgressRequest {
        operation_key: "op-ldab".into(),
        sni_host: "api.allowed.example".into(),
        http_authority: "admin.other.example".into(),
        method: "POST".into(),
        path: "/v1/secret".into(),
        body_digest: body_digest_u64(b"hello"),
        requested_upgrade: None,
        stream_cost_units: 10,
    };
    let err = broker.dispatch_http(&meta, &req, 0).unwrap_err();
    assert!(matches!(err, EgressError::SniAuthorityMismatch { .. }));
    assert_eq!(broker.credentials_injected, 0);
    assert_eq!(broker.upstream_dispatches, 0);
}

#[test]
fn fos_t0n0_changed_body_under_same_operation_key_fails_without_second_spend() {
    let mut broker = setup_broker();
    let meta = base_meta(42);
    let d1 = body_digest_u64(b"{\"action\":\"read\"}");
    let d2 = body_digest_u64(b"{\"action\":\"delete_all\"}");

    let req1 = HttpEgressRequest {
        operation_key: "op-immutable-1".into(),
        sni_host: "api.allowed.example".into(),
        http_authority: "api.allowed.example".into(),
        method: "POST".into(),
        path: "/v1/run".into(),
        body_digest: d1,
        requested_upgrade: None,
        stream_cost_units: 25,
    };
    let r1 = broker.dispatch_http(&meta, &req1, 0).expect("initial approved dispatch");
    assert!(!r1.replayed_idempotent);
    assert!(r1.credential_injected);
    assert_eq!(broker.total_spend_events, 1);
    assert_eq!(broker.total_debited_units, 25);

    // Exact retry returns idempotent receipt without second spend
    let r1_retry = broker.dispatch_http(&meta, &req1, 0).expect("exact retry");
    assert!(r1_retry.replayed_idempotent);
    assert_eq!(broker.total_spend_events, 1);

    // Mutated body under the SAME operation_key MUST fail closed WITHOUT a second spend!
    let mut mutated = req1;
    mutated.body_digest = d2;
    let err = broker.dispatch_http(&meta, &mutated, 0).unwrap_err();
    assert_eq!(
        err,
        EgressError::ImmutableBodyMismatch {
            operation_key: "op-immutable-1".into(),
            approved_digest: d1,
            submitted_digest: d2,
        }
    );
    assert_eq!(broker.total_spend_events, 1);
    assert_eq!(broker.total_debited_units, 25);
    assert_eq!(broker.upstream_dispatches, 1);

    // Regression: replaying the same operation_key & body_digest against a DIFFERENT path or method
    // MUST fail closed without returning the original receipt or spending again!
    let mut diff_path = mutated;
    diff_path.body_digest = d1;
    diff_path.path = "/v1/admin/delete".into();
    assert!(matches!(
        broker.dispatch_http(&meta, &diff_path, 0),
        Err(EgressError::ImmutableBodyMismatch { .. })
    ));
    let mut diff_method = diff_path;
    diff_method.path = "/v1/run".into();
    diff_method.method = "DELETE".into();
    assert!(matches!(
        broker.dispatch_http(&meta, &diff_method, 0),
        Err(EgressError::ImmutableBodyMismatch { .. })
    ));
    // Regression: replaying the same operation_key with a different stream_cost_units MUST fail closed!
    let mut diff_cost = diff_method;
    diff_cost.method = "POST".into();
    diff_cost.stream_cost_units = 50;
    assert!(matches!(
        broker.dispatch_http(&meta, &diff_cost, 0),
        Err(EgressError::ImmutableBodyMismatch { .. })
    ));
    // Regression: empty operation_key MUST fail closed so unrelated requests never collide!
    let mut empty_op = diff_cost;
    empty_op.stream_cost_units = 25;
    empty_op.operation_key = "   ".into();
    assert!(matches!(
        broker.dispatch_http(&meta, &empty_op, 0),
        Err(EgressError::ImmutableBodyMismatch { .. })
    ));
    assert_eq!(broker.total_spend_events, 1);
    assert_eq!(broker.upstream_dispatches, 1);

    // Regression: committed_ops is scoped by zone_generation — a restarted zone incarnation
    // (gen 43) using the same operation_key with a fresh body dispatches independently instead of
    // replaying or colliding with the retired generation 42!
    broker.register_zone(7, 43);
    let meta_gen43 = base_meta(43);
    let mut req_gen43 = empty_op;
    req_gen43.operation_key = "op-immutable-1".into();
    req_gen43.body_digest = d2;
    let r_gen43 = broker
        .dispatch_http(&meta_gen43, &req_gen43, 0)
        .expect("fresh zone generation dispatches cleanly without colliding with retired generation");
    assert!(!r_gen43.replayed_idempotent);
    assert_eq!(r_gen43.body_digest, d2);
    assert_eq!(broker.total_spend_events, 2);
    assert_eq!(broker.upstream_dispatches, 2);
}

#[test]
fn fos_9hul_fos_9vb1_unapproved_upgrade_and_warden_crash_recovery_fail_closed() {
    let mut broker = setup_broker();
    let meta = base_meta(42);

    // fos-9hul: unapproved WebSocket upgrade forwards ZERO opaque bytes!
    let upgrade_req = HttpEgressRequest {
        operation_key: "op-upgrade-1".into(),
        sni_host: "api.allowed.example".into(),
        http_authority: "api.allowed.example".into(),
        method: "GET".into(),
        path: "/ws".into(),
        body_digest: body_digest_u64(b""),
        requested_upgrade: Some("websocket".into()),
        stream_cost_units: 5,
    };
    assert_eq!(
        broker.dispatch_http(&meta, &upgrade_req, 4096).unwrap_err(),
        EgressError::UnapprovedUpgradeRefused {
            upgrade: "websocket".into()
        }
    );
    assert_eq!(broker.opaque_bytes_forwarded, 0);
    assert_eq!(broker.upstream_dispatches, 0);

    // fos-9vb1: interrupt Warden -> fails closed, dispatches 0; after recovery fresh auth succeeds!
    let epoch_before = broker.warden_epoch();
    broker.set_warden_online(false);
    let normal_req = HttpEgressRequest {
        operation_key: "op-post-recovery".into(),
        sni_host: "api.allowed.example".into(),
        http_authority: "api.allowed.example".into(),
        method: "GET".into(),
        path: "/health".into(),
        body_digest: body_digest_u64(b""),
        requested_upgrade: None,
        stream_cost_units: 5,
    };
    assert_eq!(
        broker.dispatch_http(&meta, &normal_req, 0).unwrap_err(),
        EgressError::WardenUnavailableFailClosed
    );
    assert_eq!(broker.upstream_dispatches, 0);

    // Recover Warden (bumps warden_epoch) -> fresh authorization now succeeds
    broker.set_warden_online(true);
    assert!(broker.warden_epoch() > epoch_before);
    let ok = broker
        .dispatch_http(&meta, &normal_req, 0)
        .expect("fresh auth after Warden recovery");
    assert_eq!(ok.resolved_endpoint_ip, [203, 0, 113, 50]);
    assert_eq!(broker.upstream_dispatches, 1);
}
