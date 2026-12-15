//! AGT.14 G2 recovery at the Nerve boundary. The expiry driver and observer
//! have their own grants. Neither supplies a receipt to the caller.
#![forbid(unsafe_code)]

use fos_lab::services::{Endpoint, File, Services};
use fos_seam::{Clock, Failure, Ipc, Request, Storage};
use nervec::hosted::{LabFault, LabTransport};
use nervec::json::{JsonValue, parse_json};
use std::cell::RefCell;
use std::rc::Rc;

const OP: &[u8; 4] = b"op-6";
const ACQUIRE: &str = r#"{"surface":"cli","method":"acquire","principal":"worker",
    "grants":["dir(lease)"],"args":{"rel_path":"src/recovery","reason":"PRIVATE_AGT14",
    "ttl":"2s","idempotency_key":"op-6"}}"#;

fn field<'a>(value: &'a JsonValue, key: &str) -> &'a JsonValue {
    value.get(key).expect("missing response field")
}

fn text<'a>(value: &'a JsonValue, key: &str) -> &'a str {
    field(value, key).as_str().expect("expected text")
}

fn dispatch(service: &mut LabTransport, request: &str) -> JsonValue {
    let req = parse_json(request).expect("invalid fixture");
    let reply = service.call(&req).expect("unexpected transport failure");
    assert_eq!(text(field(&reply, "meta"), "embedding"), "Simulated");
    reply
}

fn listing(service: &mut LabTransport, cleared: bool) -> JsonValue {
    let grants = if cleared {
        r#""lease(foreign_text)""#
    } else {
        ""
    };
    let reply = dispatch(
        service,
        &format!(
            r#"{{"surface":"ipc","method":"list","principal":"observer","grants":[{grants}],
        "args":{{"fields":"path,reason","clearance":true}}}}"#
        ),
    );
    let items = field(field(&reply, "data"), "items")
        .as_array()
        .expect("items");
    let [lease] = items else {
        panic!("expected exactly one lease")
    };
    let reason = field(lease, "reason");
    if cleared {
        let value = field(reason, "value");
        assert_eq!(text(reason, "state"), "Known");
        assert_eq!(text(value, "label"), "foreign-text");
        assert!(text(value, "untrusted") == "PRIVATE_AGT14");
    } else {
        for name in ["path", "reason"] {
            let projection = field(lease, name);
            assert_eq!(text(projection, "state"), "Withheld");
            assert!(projection.get("value").is_none());
        }
        let raw = reply.to_canonical_string();
        assert!(!raw.contains("PRIVATE_AGT14") && !raw.contains("src/recovery"));
    }
    lease.clone()
}

fn check_write(service: &mut LabTransport, lease: &JsonValue, live: bool) {
    let reply = dispatch(
        service,
        &format!(
            r#"{{"method":"check_write","principal":"worker","args":{{"lease":"{}","token":"{}"}}}}"#,
            text(lease, "id"),
            text(lease, "token")
        ),
    );
    if live {
        assert_eq!(
            field(field(&reply, "data"), "authorized").as_bool(),
            Some(true)
        );
    } else {
        assert_eq!(text(field(&reply, "error"), "code"), "STALE_FENCE");
    }
}

#[derive(Debug, PartialEq)]
enum Action {
    Reconcile,
    FundRead,
    Abstain,
}

// The client cannot use the observer's copy of the key to fill a hole in
// its journal. Read one extra byte to reject a longer, different operation.
fn resume(lab: &mut Services<'_>, file: &File, budget: usize) -> Action {
    let mut key = [0; OP.len() + 1];
    match lab
        .read_at(&Request::new(budget), file, 0, &mut key)
        .value()
    {
        Ok(n) if &key[..*n] == OP => Action::Reconcile,
        Err(Failure::Exhausted) => Action::FundRead,
        _ => Action::Abstain,
    }
}

fn recover(sync: bool, attempt: u8) -> Action {
    let mut lab = Services::new(6);
    let pending = File::default();
    let funded = Request::new(OP.len());
    let service = Rc::new(RefCell::new(LabTransport::new()));
    let acquire = parse_json(ACQUIRE).expect("acquire");
    assert_eq!(
        field(field(&acquire, "args"), "idempotency_key")
            .as_str()
            .map(str::as_bytes),
        Some(OP.as_slice())
    );
    assert_eq!(
        lab.write_at(&funded, &pending, 0, OP).value(),
        &Ok(OP.len())
    );
    if sync {
        assert_eq!(lab.sync(&funded, &pending).value(), &Ok(()));
    }
    let server = Rc::clone(&service);
    let endpoint = Endpoint::new(move |frame| {
        assert_eq!(&frame[..OP.len()], OP);
        let mut transport = server.borrow_mut();
        transport.inject_fault(LabFault::PeerCrashMidCall);
        transport.call(&acquire).ok().map(|_| frame)
    });
    let mut frame = [0; 16];
    frame[..OP.len()].copy_from_slice(OP);
    let outcome = lab.call(&Request::new(frame.len()), &endpoint, frame);
    assert_eq!(outcome.value(), &Err(Failure::Unknown));
    let mut service = Rc::into_inner(service)
        .expect("endpoint consumed")
        .into_inner();
    let before = listing(&mut service, true);
    lab.advance().expect("before deadline");
    check_write(&mut service, &before, true);
    lab.advance().expect("at deadline");
    assert_eq!(*lab.now().value(), 2);
    let fence = dispatch(
        &mut service,
        &format!(
            r#"{{"method":"revoke","principal":"expiry","grants":["lease(revoke)"],
        "args":{{"lease":"{}","expected_token":"{}"}}}}"#,
            text(&before, "id"),
            text(&before, "token")
        ),
    );
    let advanced = text(field(&fence, "data"), "advanced");
    assert_ne!(advanced, text(&before, "token"));
    check_write(&mut service, &before, false);

    // The caller is interrupted after expiry and before it gets a receipt.
    // No transport fault or unsynced client data may cross that boundary.
    service.inject_fault(LabFault::Drop);
    let mut service = service.restart();
    pending.crash();
    let short = resume(&mut lab, &pending, OP.len());
    assert_eq!(short, Action::FundRead);
    let next = resume(&mut lab, &pending, OP.len() + 1);
    assert_eq!(service.delivered_bytes(), 0);
    let mut replayed = false;
    if next == Action::Reconcile {
        let denied = dispatch(&mut service, &ACQUIRE.replace(r#""dir(lease)""#, ""));
        assert_eq!(text(field(&denied, "error"), "code"), "PERMISSION_DENIED");
        assert!(!denied.to_canonical_string().contains("PRIVATE_AGT14"));
        let reply = dispatch(&mut service, ACQUIRE);
        replayed = field(field(&reply, "meta"), "replayed")
            .as_bool()
            .expect("replay flag");
        assert!(replayed);
        let receipt = field(&reply, "data");
        assert!(receipt == &before, "replay returned a different receipt");
        check_write(&mut service, receipt, false);
    }
    let after = listing(&mut service, false);
    assert_eq!(text(&after, "id"), text(&before, "id"));
    assert_eq!(text(&after, "token"), advanced);
    let Err(lost) = outcome.value() else {
        panic!("expected lost reply")
    };
    println!(
        r#"row=agt14 {{"attempt":{attempt},"synced":{sync},"tick":{},"outcome":"{lost:?}","short":"{short:?}","next":"{next:?}","replayed":{replayed},"projection":"{}"}}"#,
        lab.now().value(),
        text(field(&after, "reason"), "state")
    );
    next
}

#[test]
fn fos_ipel_replay_preserves_unknown_until_receipt() {
    let first = recover(true, 1);
    assert_eq!(first, Action::Reconcile);
    assert_eq!(recover(true, 2), first);
}

#[test]
fn fos_ipel_missing_intent_cannot_authorize_retry() {
    assert_eq!(recover(false, 1), Action::Abstain);
    assert_eq!(recover(false, 2), Action::Abstain);

    let mut lab = Services::new(6);
    for other in [b"op-60".as_slice(), b"op-5", b"op-"] {
        let file = File::default();
        assert_eq!(
            lab.write_at(&Request::new(5), &file, 0, other).value(),
            &Ok(other.len())
        );
        assert_eq!(resume(&mut lab, &file, 5), Action::Abstain);
    }
}
