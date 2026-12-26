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
    let r1 = broker
        .dispatch_http(&meta, &req1, 0)
        .expect("initial approved dispatch");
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

    // `fos-gmu0o.7`: each dispatch comes out of the grant of 100 units. After 25
    // a request for 76 is refused whole and one for 75 takes the rest.
    let mut spender = setup_broker();
    for (key, units, refusal) in [
        ("op-first", 25, None),
        ("op-over", 76, Some(75)),
        ("op-rest", 75, None),
        ("op-none-left", 1, Some(0)),
    ] {
        let mut request = mutated.clone();
        request.operation_key = key.into();
        request.stream_cost_units = units;
        let answer = spender.dispatch_http(&meta, &request, 0);
        assert_eq!(
            answer.err(),
            refusal.map(|remaining| EgressError::BudgetExhausted {
                requested: units,
                remaining,
            })
        );
    }
    assert_eq!(
        (spender.total_spend_events, spender.total_debited_units),
        (2, 100)
    );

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
    let r_gen43 = broker.dispatch_http(&meta_gen43, &req_gen43, 0).expect(
        "fresh zone generation dispatches cleanly without colliding with retired generation",
    );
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

    // Regression (warden): audit_degraded blocks ControlAdmin even at R0/R1,
    // StreamAdmission expiry caps concrete permit expiry, and grant debits advance snapshot_seq.
    {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_region::warden::{
            ApprovalGrant, DecisionContext, EffectClass, EffectCommitment, EffectFamily,
            EffectIdentity, EffectProposal, ExecutionProvenance, IndependentReceiver, IntentLog,
            MediationPosture, ResolvedTarget, RetryResolution, StandingGrant, WardenEngine,
            WardenError, compute_identity_hash,
        };

        let mut alloc = AllocBudget::unlimited();
        let mut eng = WardenEngine::new(5, 2, MediationPosture::HostedBrokeredEffects);
        eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
            .unwrap();
        let mut recv = IndependentReceiver::new();
        let base_exec = ExecutionProvenance {
            principal_generation: 2,
            manifest_digest: [0x11; 32],
            execution_generation: 1,
            full_coverage: true,
        };

        // 1. ControlAdmin tagged R0 must still fail closed with AuditDegraded when audit is degraded.
        let admin_r0 = EffectProposal {
            identity: EffectIdentity {
                family: EffectFamily::ControlAdmin,
                class: EffectClass::R0,
                session_principal: 10,
                session_id: 20,
                zone_id: 1,
                execution: base_exec,
                target: ResolvedTarget::AdminAction {
                    action_code: 1,
                    target_id: 2,
                },
                commitment: EffectCommitment::FrozenEffect {
                    payload_digest: [0x22; 32],
                    payload_size: 16,
                },
                broker_id: 9,
                contract_version: 1,
            },
            context: DecisionContext {
                region_id: 1,
                trace_id: 1,
                effective_label_conf: 0,
                effective_label_taint: 0,
                qty_bytes: 16,
                qty_calls: 1,
                qty_cost: 1,
                operation_key: [0xA1; 32],
                has_compensation: true,
                deadline_ns: 10_000,
                policy_epoch: 5,
                decision_snapshot_seq: 1,
            },
        };
        // `fos-gmu0o.7`: a new approval gives the policy state a new number, which
        // every later decision is stamped with.
        let before_approval = eng.capture_snapshot(&mut alloc).unwrap().snapshot_seq;
        eng.register_approval_grant(
            ApprovalGrant {
                grant_id: 1,
                approval_id: 101,
                identity_hash: compute_identity_hash(&admin_r0.identity),
                session_principal: 10,
                session_id: 20,
                zone_id: 1,
                broker_id: 9,
                policy_epoch: 5,
                principal_generation: 2,
                execution_generation: 1,
                human_signed_display_verified: true,
                max_uses: 2,
                uses_remaining: 2,
                max_bytes: 1024,
                bytes_remaining: 1024,
                max_cost: 100,
                cost_remaining: 100,
                expires_ns: 10_000,
                revoked: false,
            },
            &mut alloc,
        )
        .unwrap();
        assert_eq!(
            eng.capture_snapshot(&mut alloc).unwrap().snapshot_seq,
            before_approval + 1
        );
        eng.observe_audit_degraded(true);
        assert_eq!(
            eng.reserve_permit_and_intent(&admin_r0, 100, &mut alloc),
            Err(WardenError::AuditDegraded)
        );
        eng.observe_audit_degraded(false);

        // 2. StreamAdmission expiry_ns (2_000) must cap permit expiry even when deadline_ns (10_000) is longer,
        //    and debiting the standing grant must advance snapshot_seq.
        eng.register_standing_grant(
            StandingGrant {
                grant_id: 2,
                family: EffectFamily::NetEgress,
                session_principal: 10,
                session_id: 20,
                zone_id: 1,
                broker_id: 9,
                policy_epoch: 5,
                principal_generation: 2,
                requires_full_coverage: true,
                repo_scope_filter: None,
                max_conf: 0xFF,
                forbidden_taint: 0,
                max_uses: 5,
                uses_remaining: 5,
                max_bytes: 4096,
                bytes_remaining: 4096,
                max_cost: 500,
                cost_remaining: 500,
                expires_ns: 10_000,
                revoked: false,
            },
            &mut alloc,
        )
        .unwrap();
        let snap_before = eng.capture_snapshot(&mut alloc).unwrap();
        let stream_prop = EffectProposal {
            identity: EffectIdentity {
                family: EffectFamily::NetEgress,
                class: EffectClass::R3,
                session_principal: 10,
                session_id: 20,
                zone_id: 1,
                execution: base_exec,
                target: ResolvedTarget::NetEndpoint {
                    pinned_addr: [0; 16],
                    port: 443,
                    verified_host_hash: 0xBEEF,
                },
                commitment: EffectCommitment::StreamAdmission {
                    admission_nonce: 7,
                    max_units: 10,
                    max_bytes: 1024,
                    max_cost: 50,
                    expiry_ns: 2_000,
                    revocation_gen: 1,
                },
                broker_id: 9,
                contract_version: 1,
            },
            context: DecisionContext {
                region_id: 1,
                trace_id: 2,
                effective_label_conf: 0,
                effective_label_taint: 0,
                qty_bytes: 64,
                qty_calls: 1,
                qty_cost: 5,
                operation_key: [0xB2; 32],
                has_compensation: true,
                deadline_ns: 10_000,
                policy_epoch: 5,
                decision_snapshot_seq: 1,
            },
        };
        let RetryResolution::FreshReservation {
            permit_id,
            intent_id,
        } = eng
            .reserve_permit_and_intent(&stream_prop, 1_000, &mut alloc)
            .unwrap()
        else {
            panic!("expected fresh stream reservation");
        };
        let snap_after = eng.capture_snapshot(&mut alloc).unwrap();
        assert!(snap_after.snapshot_seq > snap_before.snapshot_seq);
        let ack = eng.intents().last().unwrap().acknowledged_by(1);
        assert_eq!(ack.intent_id, intent_id);
        eng.acknowledge_intent(ack).unwrap();
        assert_eq!(
            eng.broker_dispatch(permit_id, 9, 2_500, false, 5_000, &mut recv, &mut alloc),
            Err(WardenError::PermitExpiredOrRevoked)
        );
        assert!(recv.dispatches().is_empty());
    }

    // Regression (witness): unflushed EffectReceipt must not hide unresolved intents during
    // recovery, and a damaged peer commitment slot must fail closed on acknowledge_sync/checkpoint/reclaim.
    {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_region::witness::{
            DurabilityClass, WitnessError, WitnessKind, WitnessStore,
        };

        let mut alloc = AllocBudget::unlimited();
        let mut ws = WitnessStore::new(42, 32, 8);
        let s1 = ws
            .append_framed(
                42,
                42,
                1,
                1,
                0,
                DurabilityClass::Sync,
                WitnessKind::EffectIntent(909),
                b"intent-909",
                true,
                &mut alloc,
            )
            .unwrap();
        let _ = ws.publish_commit_slot(true).unwrap();
        let _ = ws.rotate_checkpoint(s1, false).unwrap();
        // Append an UNFLUSHED receipt for intent 909: must NOT resolve intent 909!
        let _ = ws
            .append_framed(
                42,
                42,
                1,
                1,
                0,
                DurabilityClass::Sync,
                WitnessKind::EffectReceipt(909),
                b"volatile-receipt",
                false,
                &mut alloc,
            )
            .unwrap();
        let (intents, cnt) = ws.recover_unresolved_intents().unwrap();
        assert_eq!(cnt, 1);
        assert_eq!(intents[0], 909);

        // Damage alternate commit slot -> acknowledge_sync, rotate_checkpoint, and reclaim_segment
        // must all refuse with IntegrityRepairRequired!
        let mut ws2 = WitnessStore::new(42, 32, 8);
        let a1 = ws2
            .append_framed(
                42,
                42,
                1,
                1,
                0,
                DurabilityClass::Sync,
                WitnessKind::Ordinary,
                b"g1",
                true,
                &mut alloc,
            )
            .unwrap();
        let _ = ws2.publish_commit_slot(true).unwrap();
        let _ = ws2
            .append_framed(
                42,
                42,
                1,
                1,
                0,
                DurabilityClass::Sync,
                WitnessKind::Ordinary,
                b"g2",
                true,
                &mut alloc,
            )
            .unwrap();
        let _ = ws2.publish_commit_slot(true).unwrap();
        ws2.inject_damage_peer_slot_and_lose_tail(1).unwrap();
        assert_eq!(
            ws2.acknowledge_sync(a1),
            Err(WitnessError::IntegrityRepairRequired)
        );
        assert_eq!(
            ws2.rotate_checkpoint(a1, false),
            Err(WitnessError::IntegrityRepairRequired)
        );
        assert_eq!(
            ws2.reclaim_segment(1),
            Err(WitnessError::IntegrityRepairRequired)
        );
    }

    // Regression (fs_proto): OOM during in-order deliver_shard_verdict must not wedge the LSN in
    // pending_verdicts, and Rename of an existing entry must update in place without extra allocation.
    {
        use fos_frame_sync::AllocBudget;
        use fos_nucleus_region::fs_proto::{FsProtoError, FsProtoMount, MutationKind, StagingRef};

        let mut alloc = AllocBudget::unlimited();
        let mut m = FsProtoMount::try_new(1, 4, &mut alloc).unwrap();
        // Commit lsn 1 (Create 0x1111) and lsn 2 (Rename 0x1111 -> 0x2222).
        let g0 = m.reserve_slot(0, 10, 0).unwrap();
        let s0 = StagingRef::freeze(
            1,
            1,
            0,
            g0,
            10,
            1,
            MutationKind::Create {
                name_hash: 0x1111,
                inode_id: 500,
            },
            0xABCD,
            0,
            1,
        );
        m.submit_prepared(s0).unwrap();
        let (lsn1, _) = m.commit_cas(0, g0, 10, 0xABCD, &mut alloc).unwrap();
        assert_eq!(lsn1, 1);

        let g1 = m.reserve_slot(1, 11, 1).unwrap();
        let s1 = StagingRef::freeze(
            1,
            1,
            1,
            g1,
            11,
            2,
            MutationKind::Rename {
                old_name_hash: 0x1111,
                new_name_hash: 0x2222,
                inode_id: 500,
            },
            0xDCBA,
            0,
            2,
        );
        m.submit_prepared(s1).unwrap();
        let (lsn2, _) = m.commit_cas(1, g1, 11, 0xDCBA, &mut alloc).unwrap();
        assert_eq!(lsn2, 2);

        // Park lsn 2 out-of-order first so pending_verdicts already has capacity.
        assert_eq!(m.deliver_shard_verdict(1, lsn2, &mut alloc), Ok(0));

        // Deliver lsn 1 with a failing budget -> must fail cleanly with OutOfMemory, NOT wedge lsn 1.
        let mut oom = AllocBudget::fail_on(1);
        assert_eq!(
            m.deliver_shard_verdict(0, lsn1, &mut oom),
            Err(FsProtoError::OutOfMemory)
        );
        assert_eq!(m.applied_lsn(), 0);

        // Retry lsn 1 with working budget -> succeeds and drains parked lsn 2 (Rename updates in place!).
        assert_eq!(m.deliver_shard_verdict(0, lsn1, &mut alloc), Ok(2));
        assert_eq!(m.applied_lsn(), 2);
        assert_eq!(m.applied_lookup(0x1111), None);
        assert_eq!(m.applied_lookup(0x2222), Some(500));
        assert_eq!(m.sync_through(2), Ok(2));
    }
}
