//! Somebody at another terminal, for the calls that need an approval.
use hosted_plane::json::{JsonValue, parse_json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Send a request with `send(op_id, method, args)`. If its effect needs an
/// approval, ask for one as the same caller, let the person give it, and send the
/// request again.
pub fn approved(
    profile: &Path,
    op: &str,
    method: &str,
    args: JsonValue,
    mut send: impl FnMut(&str, &str, JsonValue) -> JsonValue,
) -> JsonValue {
    let first = send(op, method, args.clone());
    let error = first.get("error");
    let wanted = |key: &str| error?.get("evidence")?.get(key).cloned();
    if error.and_then(|e| e.get("code")?.as_str()) != Some("APPROVAL_REQUIRED") {
        return first;
    }
    let (Some(effect_method), Some(effect_args)) = (wanted("effect_method"), wanted("effect_args"))
    else {
        return first;
    };
    let name = format!("ask-{op}");
    let ask = JsonValue::obj(vec![
        ("operation_id", JsonValue::str_val(&name)),
        ("effect_method", effect_method),
        ("effect_args", effect_args),
        ("compensation_summary", JsonValue::str_val("undo it")),
        ("presence_nonce", JsonValue::str_val(&name)),
        // The usual minute is too short for a person on a busy computer.
        ("ttl_ms", JsonValue::str_val("3600000")),
    ]);
    let asked = send(&name, "approval.challenge", ask);
    assert_eq!(asked.get("ok"), Some(&JsonValue::Bool(true)), "{asked:?}");
    approve(profile, &name);
    let JsonValue::Object(mut args) = args else {
        panic!("the arguments of {method} are an object")
    };
    args.insert("approval_op_id".into(), JsonValue::str_val(&name));
    send(op, method, JsonValue::Object(args))
}

fn approve(profile: &Path, name: &str) {
    let root = std::env::var("FOS_REPO_ROOT").map_or_else(
        |_| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."),
        PathBuf::from,
    );
    let mut person = Command::new("python3")
        .arg(root.join("scripts/test_hst02_e2e.py"))
        .arg("--approve")
        .arg(profile)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start a person");
    let mut asked = person.stdin.take().expect("a person listens");
    writeln!(asked, "{name}").expect("ask a person");
    drop(asked);
    let said = person.wait_with_output().expect("the answer of a person");
    let said = String::from_utf8_lossy(&said.stdout);
    let given = parse_json(said.trim()).ok();
    let given = given.and_then(|reply| reply.get("ok")?.as_bool());
    assert_eq!(given, Some(true), "nobody approved {name}: {said}");
}
