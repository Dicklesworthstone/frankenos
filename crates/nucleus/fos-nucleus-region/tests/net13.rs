//! `NET.13 G2` integration tests (`fos-hgu6q`: `fos-jgdi`, `fos-m5jx`, `fos-6647`).
#![forbid(unsafe_code)]

use fos_nucleus_region::model_adapter::{
    ModelAdapterError, ModelProviderAdapter, ModelRequest, ProviderWireProfile, StreamStatus,
};
use std::collections::BTreeMap;

fn valid_fields() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("model".into(), "claude-sonnet".into());
    m.insert("messages".into(), "[{\"role\":\"user\",\"content\":\"hi\"}]".into());
    m.insert("max_tokens".into(), "500".into());
    m.insert("stream".into(), "true".into());
    m
}

#[test]
fn fos_jgdi_interrupted_stream_retains_reservation_refuses_unfunded_continuation_and_server_state() {
    let mut adapter = ModelProviderAdapter::new(ProviderWireProfile::pinned_default("anthropic"));
    adapter.fund_scope("scope-alpha", 1000);

    // Prohibited server-side state (`store`, `previous_response_id`) fails closed BEFORE transmission!
    let mut bad_fields = valid_fields();
    bad_fields.insert("store".into(), "true".into());
    let bad_req = ModelRequest {
        stream_id: "s-bad".into(),
        scope_id: "scope-alpha".into(),
        max_reserve_tokens: 100,
        fields: bad_fields,
        prompt_cache_hint: None,
    };
    assert_eq!(
        adapter.start_stream(&bad_req),
        Err(ModelAdapterError::ProhibitedServerStateField("store".into()))
    );
    assert_eq!(adapter.transmitted_requests, 0);

    // Start metered stream reserving 800 of 1000 tokens (leaving 200 available)
    let req1 = ModelRequest {
        stream_id: "s-1".into(),
        scope_id: "scope-alpha".into(),
        max_reserve_tokens: 800,
        fields: valid_fields(),
        prompt_cache_hint: None,
    };
    adapter.start_stream(&req1).expect("start stream 1");
    assert_eq!(adapter.available_tokens("scope-alpha"), 200);
    assert_eq!(adapter.reserved_tokens("scope-alpha"), 800);

    // Interrupt BEFORE final usage arrives -> full 800 reservation MUST stay retained!
    assert_eq!(adapter.interrupt_stream_before_usage("s-1"), Ok(800));
    assert_eq!(
        adapter.stream_status("s-1"),
        Some(StreamStatus::UnresolvedInterrupted {
            reserved_tokens: 800
        })
    );
    assert_eq!(adapter.available_tokens("scope-alpha"), 200);
    assert_eq!(adapter.reserved_tokens("scope-alpha"), 800);

    // Unfunded continuation needing 500 tokens (> 200 available) MUST fail BEFORE transmission!
    let cont = ModelRequest {
        stream_id: "s-1-cont".into(),
        scope_id: "scope-alpha".into(),
        max_reserve_tokens: 500,
        fields: valid_fields(),
        prompt_cache_hint: None,
    };
    assert_eq!(
        adapter.continue_interrupted_stream("s-1", &cont),
        Err(ModelAdapterError::UnfundedContinuationRefused {
            parent_stream: "s-1".into(),
            retained_reservation: 800,
            available_budget: 200,
        })
    );
    assert_eq!(adapter.transmitted_continuations, 0);

    // Once real usage (300 in + 150 out = 450) settles, 350 refunds -> 550 available -> continuation succeeds!
    assert_eq!(adapter.settle_stream("s-1", 300, 150), Ok(350));
    assert_eq!(adapter.available_tokens("scope-alpha"), 550);
    assert_eq!(adapter.spent_tokens("scope-alpha"), 450);
    assert_eq!(adapter.reserved_tokens("scope-alpha"), 0);
    adapter
        .continue_interrupted_stream("s-1", &cont)
        .expect("funded continuation succeeds after settlement");
    assert_eq!(adapter.transmitted_continuations, 1);

    // Regression 1: duplicate stream_id fails closed WITHOUT leaking reserved tokens!
    let avail_before_dup = adapter.available_tokens("scope-alpha");
    let res_before_dup = adapter.reserved_tokens("scope-alpha");
    assert_eq!(
        adapter.start_stream(&cont),
        Err(ModelAdapterError::StreamAlreadyTerminal("s-1-cont".into()))
    );
    assert_eq!(adapter.available_tokens("scope-alpha"), avail_before_dup);
    assert_eq!(adapter.reserved_tokens("scope-alpha"), res_before_dup);

    // Regression 2: cross-scope continuation MUST fail closed!
    adapter.fund_scope("scope-hijack", 1000);
    let cross_cont = ModelRequest {
        stream_id: "s-1-cross".into(),
        scope_id: "scope-hijack".into(),
        max_reserve_tokens: 100,
        fields: valid_fields(),
        prompt_cache_hint: None,
    };
    assert!(matches!(
        adapter.continue_interrupted_stream("s-1", &cross_cont),
        Err(ModelAdapterError::UnfundedContinuationRefused { .. })
    ));
    assert_eq!(adapter.transmitted_continuations, 1);

    // Regression 3: zero-token reservation bypass MUST fail closed on start and continuation!
    let zero_req = ModelRequest {
        stream_id: "s-zero".into(),
        scope_id: "scope-alpha".into(),
        max_reserve_tokens: 0,
        fields: valid_fields(),
        prompt_cache_hint: None,
    };
    assert_eq!(
        adapter.start_stream(&zero_req),
        Err(ModelAdapterError::InsufficientTokenBudget {
            requested: 0,
            available: adapter.available_tokens("scope-alpha"),
        })
    );
    assert!(matches!(
        adapter.continue_interrupted_stream("s-1", &zero_req),
        Err(ModelAdapterError::UnfundedContinuationRefused { .. })
    ));

    // Regression 4: continuing an InFlight stream (not interrupted/settled) MUST fail closed!
    let live_cont = ModelRequest {
        stream_id: "s-1-cont-child".into(),
        scope_id: "scope-alpha".into(),
        max_reserve_tokens: 10,
        fields: valid_fields(),
        prompt_cache_hint: None,
    };
    assert!(matches!(
        adapter.continue_interrupted_stream("s-1-cont", &live_cont),
        Err(ModelAdapterError::UnfundedContinuationRefused {
            retained_reservation: 500,
            ..
        })
    ));
    assert_eq!(adapter.transmitted_continuations, 1);

    // Regression 5: settle_stream overrun MUST NOT silently clamp spent_tokens to reserved!
    // Unfunded overrun fails closed without mutating balances; funded overrun charges exact excess!
    let mut ov = ModelProviderAdapter::new(ProviderWireProfile::pinned_default("anthropic"));
    ov.fund_scope("scope-ov", 500);
    let ov_req = ModelRequest {
        stream_id: "s-ov".into(),
        scope_id: "scope-ov".into(),
        max_reserve_tokens: 400,
        fields: valid_fields(),
        prompt_cache_hint: None,
    };
    ov.start_stream(&ov_req).expect("start overrun test stream");
    // 350 + 250 = 600 > 500 total scope budget (400 reserved + 100 available) -> fail closed!
    assert_eq!(
        ov.settle_stream("s-ov", 350, 250),
        Err(ModelAdapterError::InsufficientTokenBudget {
            requested: 600,
            available: 500,
        })
    );
    assert_eq!(ov.available_tokens("scope-ov"), 100);
    assert_eq!(ov.reserved_tokens("scope-ov"), 400);
    assert_eq!(ov.spent_tokens("scope-ov"), 0);
    assert_eq!(
        ov.stream_status("s-ov"),
        Some(StreamStatus::InFlight {
            reserved_tokens: 400
        })
    );
    // Fund 150 more tokens (total funded = 650, available = 250) -> settlement charges 200 excess!
    ov.fund_scope("scope-ov", 150);
    assert_eq!(ov.settle_stream("s-ov", 350, 250), Ok(0));
    assert_eq!(ov.available_tokens("scope-ov"), 50);
    assert_eq!(ov.reserved_tokens("scope-ov"), 0);
    assert_eq!(ov.spent_tokens("scope-ov"), 600);
    assert_eq!(
        ov.stream_status("s-ov"),
        Some(StreamStatus::Settled {
            input_tokens: 350,
            output_tokens: 250,
        })
    );
}

#[test]
fn fos_m5jx_wire_profile_validation_and_cross_scope_cache_hint_isolation() {
    let mut adapter = ModelProviderAdapter::new(ProviderWireProfile::pinned_default("openai"));
    adapter.fund_scope("scope-alpha", 1000);
    adapter.fund_scope("scope-beta", 1000);

    // Unknown field absent from pinned wire profile MUST fail closed BEFORE transmission!
    let mut extra_fields = valid_fields();
    extra_fields.insert("undocumented_beta_knob".into(), "1".into());
    let extra_req = ModelRequest {
        stream_id: "s-extra".into(),
        scope_id: "scope-alpha".into(),
        max_reserve_tokens: 100,
        fields: extra_fields,
        prompt_cache_hint: None,
    };
    assert_eq!(
        adapter.start_stream(&extra_req),
        Err(ModelAdapterError::FieldAbsentFromWireProfile(
            "undocumented_beta_knob".into()
        ))
    );
    assert_eq!(adapter.transmitted_requests, 0);

    // Scope alpha binds prompt cache hint `cache-key-secret-1`
    let req_alpha = ModelRequest {
        stream_id: "s-alpha".into(),
        scope_id: "scope-alpha".into(),
        max_reserve_tokens: 200,
        fields: valid_fields(),
        prompt_cache_hint: Some("cache-key-secret-1".into()),
    };
    adapter.start_stream(&req_alpha).expect("alpha binds cache hint");

    // Scope beta attempting to reuse alpha's cache hint MUST fail closed!
    let req_beta = ModelRequest {
        stream_id: "s-beta".into(),
        scope_id: "scope-beta".into(),
        max_reserve_tokens: 200,
        fields: valid_fields(),
        prompt_cache_hint: Some("cache-key-secret-1".into()),
    };
    assert_eq!(
        adapter.start_stream(&req_beta),
        Err(ModelAdapterError::CrossScopeCacheHintForbidden {
            hint: "cache-key-secret-1".into(),
            owner_scope: "scope-alpha".into(),
            caller_scope: "scope-beta".into(),
        })
    );
    assert_eq!(adapter.transmitted_requests, 1);

    // Regression: smuggling another scope's cache key via `fields["prompt_cache_key"]` with
    // `prompt_cache_hint: None` MUST also fail closed!
    let mut smuggled_fields = valid_fields();
    smuggled_fields.insert("prompt_cache_key".into(), "cache-key-secret-1".into());
    let req_beta_wire = ModelRequest {
        stream_id: "s-beta-wire".into(),
        scope_id: "scope-beta".into(),
        max_reserve_tokens: 200,
        fields: smuggled_fields,
        prompt_cache_hint: None,
    };
    assert_eq!(
        adapter.start_stream(&req_beta_wire),
        Err(ModelAdapterError::CrossScopeCacheHintForbidden {
            hint: "cache-key-secret-1".into(),
            owner_scope: "scope-alpha".into(),
            caller_scope: "scope-beta".into(),
        })
    );
    assert_eq!(adapter.transmitted_requests, 1);
}
