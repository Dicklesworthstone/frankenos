//! `HST.04 G1` (`fos-lfrzt`: `fos-u8ad`, `fos-koil`, `fos-074o`):
//! Read-only importers for real foreign mail archives and session transcripts
//! (Claude Code and Codex JSONL), plus §23.7 compatibility alias mapping.
//! The two-week comparison is in `shadow`.

use crate::atlas::{HostedAtlas, TranscriptPrevious};
use crate::bus::host_os_name;
use crate::json::JsonValue;
use crate::methods::Method;
use crate::shadow::{DAYS, Day, Verdict, judge, micros, shadow_record};
use crate::witness::{
    HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord, format_blake3_hex,
};
use crate::workflow::{
    RegularReadError, WorkspaceLock, lock_server, lock_stores, open_regular_file,
};
use depotd::{blake3, blake3_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const HST04_PROTECTED_SECRET: &str = "HST04_ARCHIVE_SECRET_TOKEN_3319";
pub const ARCHIVE_IMPORTER_PRINCIPAL: &str = "system/archive-importer";
pub const MAIL_ARCHIVE_KIND: &str = "mcp-agent-mail";
pub const TRANSCRIPT_ARCHIVE_KIND: &str = "session-transcripts";
pub const TRANSCRIPT_IMPORT_EVENT: &str = "transcript.import";
pub const MAX_ARCHIVE_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_TRANSCRIPT_FILE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TRANSCRIPT_LINE_BYTES: usize = 32 * 1024 * 1024;
const MAX_TRANSCRIPT_SESSION_ID_BYTES: usize = 160;
const MAX_TRANSCRIPT_AGENT_ID_BYTES: usize = 128;
const MAX_FRONTMATTER_JSON_DEPTH: usize = 64;
const MAX_REPORTED_LEFT_OUT: usize = 20;
const MAX_REPORTED_CONFLICTS: usize = 20;
const IMPORT_BATCH_SIZE: usize = 512;
const MAX_WALK_DEPTH: usize = 64;
const MAX_JSON_SCAN_DEPTH: usize = 512;
const IMPORTER_LOCK_HELD_MSG: &str = "another importer or a running plane holds this profile";

/// §23.7 compatibility alias table mapping legacy swarm tool names to canonical Nerve methods.
pub const COMPAT_ALIASES: &[(&str, &str)] = &[
    ("macro_start_session", "session.start"),
    ("register_agent", "session.start"),
    ("ensure_project", "session.start"),
    ("send_message", "mail.send"),
    ("reply_message", "mail.reply"),
    ("fetch_inbox", "mail.inbox"),
    ("fetch_inbox_events", "mail.events"),
    ("acknowledge_message", "mail.ack"),
    ("mark_message_read", "mail.mark_read"),
    ("file_reservation_paths", "lease.acquire"),
    ("renew_file_reservations", "lease.renew"),
    ("release_file_reservations", "lease.release"),
    ("force_release_file_reservation", "lease.revoke"),
    ("check_file_reservation_conflicts", "lease.check"),
    ("acquire_build_slot", "slot.acquire"),
    ("renew_build_slot", "slot.renew"),
    ("release_build_slot", "slot.release"),
    ("request_contact", "mail.contact.request"),
    ("respond_contact", "mail.contact.respond"),
    ("set_contact_policy", "mail.contact.policy"),
    ("list_contacts", "mail.contact.list"),
    ("search_messages", "mail.search"),
    ("whois", "agent.show"),
];

/// Resolve one §23.7 legacy swarm tool name to its canonical Nerve method.
pub fn resolve_compat_alias(legacy_tool: &str) -> Option<&'static str> {
    COMPAT_ALIASES
        .iter()
        .find_map(|&(legacy, target)| (legacy == legacy_tool).then_some(target))
}

/// Legacy `file_reservation_paths` default TTL in seconds (`reservations.rs:2331, 2372`).
const DEFAULT_COMPAT_LEASE_TTL_SECONDS: u64 = 3_600;
/// What `renew_file_reservations` adds when it is not told how much.
const DEFAULT_COMPAT_LEASE_EXTEND_SECONDS: u64 = 1_800;
/// How many hits `search_messages` returns when it is not told how many.
const DEFAULT_COMPAT_SEARCH_LIMIT: i64 = 20;

/// Failure when translating legacy Agent Mail arguments for a live §23.7 compatibility alias.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompatArgError {
    pub(crate) argument: Option<String>,
    pub(crate) message: String,
}

fn safe_compat_arg_name(key: &str) -> (Option<String>, String) {
    if crate::reply::is_name(key) {
        (Some(key.to_owned()), format!("`{key}`"))
    } else {
        (None, "that argument".to_owned())
    }
}

fn refuse_compat_arg(alias: &str, target: &str, key: &str, why: String) -> CompatArgError {
    let (argument, _) = safe_compat_arg_name(key);
    CompatArgError {
        argument,
        message: format!("`{alias}` (target `{target}`): {why}"),
    }
}

fn refuse_unhonourable_compat_key(alias: &str, target: &str, key: &str) -> CompatArgError {
    let (argument, shown) = safe_compat_arg_name(key);
    let message = match key {
        "sender" | "sender_name" | "from_agent" | "recipient_kind" | "importance" | "thread_id"
        | "date_start" | "date_end" | "date_from" | "date_to" | "after" | "before" | "since"
        | "until"
            if target == "mail.search" =>
        {
            format!(
                "`{key}` is not supported on `{alias}`: `mail.search` filters by text only; leave it out and choose among the hits by their own fields"
            )
        }
        "offset" => format!(
            "`offset` other than `0` is not supported on `{alias}`: pass `next_cursor` of the last answer as `cursor`"
        ),
        "ranking" => format!(
            "`ranking` other than `\"recency\"` is not supported on `{alias}`: `mail.search` answers newest first"
        ),
        "file_reservation_ids" => format!(
            "`file_reservation_ids` is not supported on `{alias}`: `{target}` finds a lease by its path; name it in `paths`"
        ),
        "sender_name" => "`sender_name` does not match this channel's principal: the sender of every message comes from the channel session and cannot be chosen (plan §23.7)".to_owned(),
        "agent_name" => "`agent_name` does not match this channel's principal: caller identity comes from the channel session and cannot be chosen (plan §23.7)".to_owned(),
        "from_agent" if target == "mail.contact.request" => "`from_agent` does not match this channel's principal: caller identity comes from the channel session and cannot be chosen (plan §23.7)".to_owned(),
        "to_agent" if target == "mail.contact.respond" => "`to_agent` does not match this channel's principal: caller identity comes from the channel session and cannot be chosen (plan §23.7)".to_owned(),
        "project_key" | "to_project" | "from_project" => format!(
            "`{key}` does not match the workspace served by this plane"
        ),
        "cc" | "bcc" => format!(
            "`{key}` with recipients is not supported on `{alias}`: `{target}` delivers to one recipient per call; send a separate message per recipient"
        ),
        "attachments" | "attachment_paths" => format!(
            "`{key}` with entries is not supported by `{target}` and cannot be honoured on `{alias}`"
        ),
        "importance" => format!(
            "`importance` other than `\"normal\"` is not supported by `{target}` and cannot be honoured on `{alias}`"
        ),
        "ack_required"
        | "convert_images"
        | "auto_contact_if_blocked"
        | "broadcast"
        | "urgent_only"
        | "unread_only"
        | "ack_overdue_only"
        | "explain"
        | "position_now"
        | "register_if_missing" => format!(
            "`{key}` other than `false` is not supported by `{target}` and cannot be honoured on `{alias}`"
        ),
        "mark_read" => format!(
            "`mark_read` other than `false` is not supported on `{alias}`: `mail.inbox` is read-only (use `mark_message_read` or `fos_mail_mark_read`)"
        ),
        "thread_id" | "topic" | "sender_token" => {
            format!("`{key}` is not supported by `{target}` and cannot be honoured on `{alias}`")
        }
        "to" if target == "mail.reply" => format!(
            "`to` is not accepted on `{alias}`: `mail.reply` always replies to the original message's sender"
        ),
        "subject_prefix" => format!(
            "`subject_prefix` other than `\"Re:\"` is not supported on `{alias}`: `mail.reply` uses `Re:` automatically (use `fos_mail_reply` to pass an explicit `subject`)"
        ),
        "since_ts" => format!(
            "`since_ts` is not supported on `{alias}`: `{target}` uses the durable cursor `after_cursor` rather than wall-clock timestamps (plan §23.7)"
        ),
        "include_bodies" if target == "mail.events" => format!(
            "`include_bodies` other than `false` is not supported on `{alias}`: `mail.events` returns header-only delivery events (use `fetch_inbox` or `fos_mail_inbox` for bodies)"
        ),
        "reason" if target == "lease.acquire" => format!(
            "`reason` is not supported by `lease.acquire` on `{alias}` (use `fos_workspace_lease_acquire` for a workspace lease with a reason)"
        ),
        "include_recent_commits" if target == "agent.show" => format!(
            "`include_recent_commits` other than `false` is not supported on `{alias}`: this plane keeps no commits"
        ),
        "commit_limit" if target == "agent.show" => format!(
            "`commit_limit` is not supported on `{alias}`: this plane keeps no commits"
        ),
        _ => format!(
            "{shown} is not supported on `{alias}` (target `{target}`); check the native tool schema"
        ),
    };
    CompatArgError { argument, message }
}

fn check_compat_identity(
    alias: &str,
    target: &str,
    key: &str,
    val: Option<&JsonValue>,
    caller_principal: &str,
) -> Result<(), CompatArgError> {
    match val {
        None | Some(JsonValue::Null) => Ok(()),
        Some(JsonValue::Str(name)) if name == caller_principal => Ok(()),
        Some(_) => Err(refuse_unhonourable_compat_key(alias, target, key)),
    }
}

fn check_compat_project_key_named(
    alias: &str,
    target: &str,
    key: &str,
    val: Option<&JsonValue>,
    workspace_root: Option<&Path>,
) -> Result<(), CompatArgError> {
    let Some(val) = val.filter(|v| **v != JsonValue::Null) else {
        return Ok(());
    };
    let matches = val
        .as_str()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .zip(workspace_root)
        .is_some_and(|(given, bound)| {
            let given_path = Path::new(given);
            given_path.is_absolute()
                && fs::canonicalize(given_path)
                    .ok()
                    .zip(fs::canonicalize(bound).ok())
                    .is_some_and(|(a, b)| a == b)
        });
    if matches {
        Ok(())
    } else {
        Err(refuse_unhonourable_compat_key(alias, target, key))
    }
}

fn check_compat_project_key(
    alias: &str,
    target: &str,
    val: Option<&JsonValue>,
    workspace_root: Option<&Path>,
) -> Result<(), CompatArgError> {
    check_compat_project_key_named(alias, target, "project_key", val, workspace_root)
}

fn compat_contact_peer<'a>(
    alias: &str,
    target: &str,
    key: &str,
    val: Option<&'a JsonValue>,
) -> Result<&'a str, CompatArgError> {
    match val {
        None | Some(JsonValue::Null) => Err(refuse_compat_arg(
            alias,
            target,
            key,
            format!("missing `{key}` (must name a local principal)"),
        )),
        Some(JsonValue::Str(peer)) => {
            if peer.contains('#') || peer.starts_with("project:") {
                return Err(refuse_compat_arg(
                    alias,
                    target,
                    key,
                    format!(
                        "`{key}` cross-project target is not supported; name a local principal in this project"
                    ),
                ));
            }
            if peer.is_empty() || !crate::reply::is_name(peer) {
                return Err(refuse_compat_arg(
                    alias,
                    target,
                    key,
                    format!(
                        "`{key}` must be a valid principal name (1..=256 visible ASCII characters, no spaces)"
                    ),
                ));
            }
            Ok(peer.as_str())
        }
        Some(_) => Err(refuse_compat_arg(
            alias,
            target,
            key,
            format!("`{key}` must be a principal name string"),
        )),
    }
}

fn check_compat_empty_list(
    alias: &str,
    target: &str,
    key: &str,
    val: Option<&JsonValue>,
) -> Result<(), CompatArgError> {
    match val {
        None | Some(JsonValue::Null) => Ok(()),
        Some(JsonValue::Array(items)) if items.is_empty() => Ok(()),
        Some(_) => Err(refuse_unhonourable_compat_key(alias, target, key)),
    }
}

fn check_compat_importance_normal(
    alias: &str,
    target: &str,
    val: Option<&JsonValue>,
) -> Result<(), CompatArgError> {
    match val {
        None | Some(JsonValue::Null) => Ok(()),
        Some(JsonValue::Str(s)) if s == "normal" => Ok(()),
        Some(_) => Err(refuse_unhonourable_compat_key(alias, target, "importance")),
    }
}

fn check_compat_false_flag(
    alias: &str,
    target: &str,
    key: &str,
    val: Option<&JsonValue>,
) -> Result<(), CompatArgError> {
    match val {
        None | Some(JsonValue::Null | JsonValue::Bool(false)) => Ok(()),
        Some(_) => Err(refuse_unhonourable_compat_key(alias, target, key)),
    }
}

fn check_compat_null_only(
    alias: &str,
    target: &str,
    key: &str,
    val: Option<&JsonValue>,
) -> Result<(), CompatArgError> {
    match val {
        None | Some(JsonValue::Null) => Ok(()),
        Some(_) => Err(refuse_unhonourable_compat_key(alias, target, key)),
    }
}

fn check_compat_reply_subject_prefix(
    alias: &str,
    target: &str,
    val: Option<&JsonValue>,
) -> Result<(), CompatArgError> {
    match val {
        None | Some(JsonValue::Null) => Ok(()),
        Some(JsonValue::Str(s)) if s == "Re:" => Ok(()),
        Some(_) => Err(refuse_unhonourable_compat_key(
            alias,
            target,
            "subject_prefix",
        )),
    }
}

/// One entry of a legacy `paths` list as a normal workspace path. A lease covers a path and all
/// that is below it, so `dir`, `dir/**` and `dir/**/*` are the same; any other pattern is refused.
fn compat_path(alias: &str, target: &str, entry: &JsonValue) -> Result<String, CompatArgError> {
    const SUBTREE_TAILS: [&str; 2] = ["/**/*", "/**"];
    const GLOB_CHARS: [char; 4] = ['*', '?', '[', '{'];
    let refuse = |why: String| refuse_compat_arg(alias, target, "paths", why);
    let Some(pattern) = entry.as_str() else {
        return Err(refuse(
            "`paths` entries must be non-empty relative path strings".into(),
        ));
    };
    let body = SUBTREE_TAILS
        .iter()
        .find_map(|tail| pattern.strip_suffix(tail))
        .unwrap_or(pattern);
    if body.contains(GLOB_CHARS) {
        return Err(refuse(format!(
            "`paths` glob patterns (including `dir/*`, which matches only direct children) are not supported; `{target}` takes a path or subtree (`dir`, `dir/**`, `dir/**/*`), so use `dir/**` for a subtree"
        )));
    }
    crate::atlas::workspace_path(body).map_err(|why| {
        refuse(format!(
            "`paths`: {why}. Name a path below the workspace root, such as `src/a` or `src/a/**`"
        ))
    })
}

/// The one path of a legacy `paths` list for a method that takes one path per call. A longer list
/// is refused, never cut, and so is a missing one, which the old tools read as every reservation.
fn one_compat_path(
    alias: &str,
    target: &str,
    given: Option<&JsonValue>,
) -> Result<String, CompatArgError> {
    let refuse = |why: String| Err(refuse_compat_arg(alias, target, "paths", why));
    match given {
        None | Some(JsonValue::Null) if target == "lease.acquire" => {
            refuse("missing `paths` (must be a single-path list `[path]`)".into())
        }
        None | Some(JsonValue::Null) => refuse(format!(
            "missing `paths`: `{alias}` would mean every reservation of the agent, but `{target}` takes one path per call; name it as `[path]`"
        )),
        Some(JsonValue::Array(items)) => match items.as_slice() {
            [only] => compat_path(alias, target, only),
            [] => refuse("`paths` must name one path (got an empty list)".into()),
            more => refuse(format!(
                "`paths` named {} paths, but `{target}` takes one path per call; call it once for each path",
                more.len()
            )),
        },
        Some(_) => refuse("`paths` must be a single-path list `[path]`".into()),
    }
}

/// A legacy number of seconds as milliseconds in decimal text. Nothing is clamped: a number that
/// the native method does not take is refused there.
fn compat_seconds_as_ms(
    alias: &str,
    target: &str,
    key: &str,
    given: Option<&JsonValue>,
    default_seconds: u64,
) -> Result<JsonValue, CompatArgError> {
    let seconds = match given {
        None | Some(JsonValue::Null) => Some(default_seconds),
        Some(JsonValue::Int(n)) => u64::try_from(*n).ok(),
        Some(JsonValue::Wide(n)) => Some(*n),
        Some(_) => None,
    };
    let Some(seconds) = seconds else {
        return Err(refuse_compat_arg(
            alias,
            target,
            key,
            format!("`{key}` must be a non-negative integer number of seconds"),
        ));
    };
    let Some(ms) = seconds.checked_mul(1_000) else {
        return Err(refuse_compat_arg(
            alias,
            target,
            key,
            format!("`{key}` overflows milliseconds"),
        ));
    };
    Ok(JsonValue::str_val(ms.to_string()))
}

fn compat_slot_pool(
    alias: &str,
    target: &str,
    given: Option<&JsonValue>,
) -> Result<String, CompatArgError> {
    let refuse = |why: String| Err(refuse_compat_arg(alias, target, "slot", why));
    let Some(pool) = given.and_then(JsonValue::as_str) else {
        return refuse(
            "missing or non-string `slot` (must name a configured build-slot pool)".into(),
        );
    };
    if !crate::config::is_valid_slot_pool_name(pool) {
        return refuse(
            "`slot` must be 1..=64 ASCII `[a-z0-9_-]` characters starting with `[a-z0-9]`".into(),
        );
    }
    Ok(pool.to_owned())
}

/// A legacy search query as the plain text that `mail.search` looks for. One word means nearly the
/// same in both, and so does one quoted phrase. Several words are joined by AND in the old search,
/// which also knows operators, prefixes and columns; as plain text they would find nothing, and an
/// empty answer would be read as "there is no such letter".
fn compat_search_text(
    alias: &str,
    target: &str,
    given: &JsonValue,
) -> Result<JsonValue, CompatArgError> {
    const OPERATORS: [char; 7] = ['"', '*', '(', ')', ':', '^', '+'];
    let refuse = |why: &str| Err(refuse_compat_arg(alias, target, "query", why.to_owned()));
    let Some(query) = given.as_str() else {
        return refuse("`query` must be a text");
    };
    let query = query.trim();
    if let Some(phrase) = query
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        && !phrase.contains('"')
    {
        return Ok(JsonValue::str_val(phrase));
    }
    if query.contains(char::is_whitespace) || query.contains(OPERATORS) || query.starts_with('-') {
        return refuse(
            "`query` with several words, operators or wildcards is not supported: `mail.search` looks for one piece of text exactly as it is given; name one word, or put a phrase in double quotes",
        );
    }
    Ok(JsonValue::str_val(query))
}

/// Translate legacy Agent Mail arguments for one live §23.7 compatibility alias into
/// canonical Nerve arguments for `target` (wire encoding, wide integers as decimal text).
///
/// Arguments that only repeat what already holds on this channel and workspace are
/// accepted; any argument that would change behaviour is refused by name so nothing
/// is silently dropped. Universal native arguments (`claim_posture`, `dry_run`) pass
/// through unchanged for `host.answer`.
pub(crate) fn translate_compat_args(
    alias: &str,
    target: Method,
    given: &JsonValue,
    caller_principal: &str,
    workspace_root: Option<&Path>,
    op_id: &str,
) -> Result<JsonValue, CompatArgError> {
    let target_name = target.contract().name;
    let Some(obj) = given.as_object() else {
        return Err(CompatArgError {
            argument: None,
            message: format!("the arguments of `{alias}` must be an object"),
        });
    };
    let check_allowed = |allowed: &[&str]| -> Result<(), CompatArgError> {
        if let Some(bad) = obj.keys().find(|k| {
            !matches!(k.as_str(), "claim_posture" | "dry_run") && !allowed.contains(&k.as_str())
        }) {
            return Err(refuse_unhonourable_compat_key(alias, target_name, bad));
        }
        Ok(())
    };
    let mut out = BTreeMap::new();
    for universal in ["claim_posture", "dry_run"] {
        if let Some(val) = obj.get(universal) {
            out.insert(universal.into(), val.clone());
        }
    }
    match target {
        Method::MailSend => {
            check_allowed(&[
                "project_key",
                "sender_name",
                "to",
                "subject",
                "body_md",
                "cc",
                "bcc",
                "attachments",
                "attachment_paths",
                "importance",
                "ack_required",
                "convert_images",
                "auto_contact_if_blocked",
                "broadcast",
                "thread_id",
                "topic",
                "sender_token",
                "idempotency_key",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "sender_name",
                obj.get("sender_name"),
                caller_principal,
            )?;
            for key in ["cc", "bcc", "attachments", "attachment_paths"] {
                check_compat_empty_list(alias, target_name, key, obj.get(key))?;
            }
            check_compat_importance_normal(alias, target_name, obj.get("importance"))?;
            for key in [
                "ack_required",
                "convert_images",
                "auto_contact_if_blocked",
                "broadcast",
            ] {
                check_compat_false_flag(alias, target_name, key, obj.get(key))?;
            }
            for key in ["thread_id", "topic", "sender_token"] {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            match obj.get("to") {
                None | Some(JsonValue::Null) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "to",
                        "missing `to` (must be a single-recipient list `[recipient]`)".into(),
                    ));
                }
                Some(JsonValue::Array(items)) if items.len() == 1 => match &items[0] {
                    JsonValue::Str(recipient)
                        if !recipient.is_empty() && crate::reply::is_name(recipient) =>
                    {
                        out.insert("recipient".into(), JsonValue::str_val(recipient));
                    }
                    JsonValue::Str(_) => {
                        return Err(refuse_compat_arg(
                            alias,
                            target_name,
                            "to",
                            "`to` entry must be a valid principal name (1..=256 visible ASCII characters, no spaces)".into(),
                        ));
                    }
                    _ => {
                        return Err(refuse_compat_arg(
                            alias,
                            target_name,
                            "to",
                            "`to` entries must be strings naming a recipient".into(),
                        ));
                    }
                },
                Some(JsonValue::Array(items)) if items.is_empty() => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "to",
                        "`to` must name one recipient (got an empty list)".into(),
                    ));
                }
                Some(JsonValue::Array(items)) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "to",
                        format!(
                            "`to` named {} recipients, but `mail.send` delivers to one recipient per call; send one message per recipient",
                            items.len()
                        ),
                    ));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "to",
                        "`to` must be a single-recipient list `[recipient]`".into(),
                    ));
                }
            }
            if let Some(subject) = obj.get("subject").filter(|v| **v != JsonValue::Null) {
                out.insert("subject".into(), subject.clone());
            }
            match obj.get("body_md") {
                None | Some(JsonValue::Null) => {}
                Some(JsonValue::Str(body)) => {
                    out.insert("body".into(), JsonValue::str_val(body));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "body_md",
                        "`body_md` must be a text".into(),
                    ));
                }
            }
            match obj
                .get("idempotency_key")
                .filter(|v| **v != JsonValue::Null)
            {
                Some(idem) => {
                    out.insert("idempotency_key".into(), idem.clone());
                }
                None => {
                    out.insert("idempotency_key".into(), JsonValue::str_val(op_id));
                }
            }
        }
        Method::MailReply => {
            check_allowed(&[
                "project_key",
                "sender_name",
                "message_id",
                "body_md",
                "to",
                "cc",
                "bcc",
                "attachments",
                "attachment_paths",
                "subject_prefix",
                "importance",
                "ack_required",
                "convert_images",
                "sender_token",
                "idempotency_key",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "sender_name",
                obj.get("sender_name"),
                caller_principal,
            )?;
            for key in ["cc", "bcc", "attachments", "attachment_paths"] {
                check_compat_empty_list(alias, target_name, key, obj.get(key))?;
            }
            check_compat_reply_subject_prefix(alias, target_name, obj.get("subject_prefix"))?;
            check_compat_importance_normal(alias, target_name, obj.get("importance"))?;
            for key in ["ack_required", "convert_images"] {
                check_compat_false_flag(alias, target_name, key, obj.get(key))?;
            }
            for key in ["to", "sender_token"] {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            if let Some(mid) = obj.get("message_id").filter(|v| **v != JsonValue::Null) {
                out.insert("message_id".into(), mid.clone());
            }
            match obj.get("body_md") {
                None | Some(JsonValue::Null) => {}
                Some(JsonValue::Str(body)) => {
                    out.insert("body".into(), JsonValue::str_val(body));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "body_md",
                        "`body_md` must be a text".into(),
                    ));
                }
            }
            if let Some(idem) = obj
                .get("idempotency_key")
                .filter(|v| **v != JsonValue::Null)
            {
                out.insert("idempotency_key".into(), idem.clone());
            }
        }
        Method::MailInbox => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "after_cursor",
                "limit",
                "include_bodies",
                "urgent_only",
                "unread_only",
                "ack_overdue_only",
                "mark_read",
                "since_ts",
                "topic",
                "sender_token",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            for key in [
                "urgent_only",
                "unread_only",
                "ack_overdue_only",
                "mark_read",
            ] {
                check_compat_false_flag(alias, target_name, key, obj.get(key))?;
            }
            for key in ["since_ts", "topic", "sender_token"] {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            for key in ["after_cursor", "limit", "include_bodies"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
        }
        Method::MailEvents => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "after_cursor",
                "after",
                "limit",
                "include_bodies",
                "position_now",
                "since_ts",
                "sender_token",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            for key in ["include_bodies", "position_now"] {
                check_compat_false_flag(alias, target_name, key, obj.get(key))?;
            }
            for key in ["since_ts", "sender_token"] {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            for key in ["after_cursor", "limit"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
            match obj.get("after") {
                None | Some(JsonValue::Null) => {}
                Some(_) if out.contains_key("after_cursor") => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "after",
                        "cannot pass both `after` and `after_cursor`".into(),
                    ));
                }
                Some(JsonValue::Int(n)) if *n >= 0 => {
                    out.insert("after_cursor".into(), JsonValue::str_val(n.to_string()));
                }
                Some(JsonValue::Wide(n)) => {
                    out.insert("after_cursor".into(), JsonValue::str_val(n.to_string()));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "after",
                        "`after` must be a non-negative integer cursor".into(),
                    ));
                }
            }
        }
        Method::MailAck | Method::MailMarkRead => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "message_id",
                "idempotency_key",
                "sender_token",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            check_compat_null_only(alias, target_name, "sender_token", obj.get("sender_token"))?;
            for key in ["message_id", "idempotency_key"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
        }
        Method::LeaseAcquire => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "paths",
                "ttl_seconds",
                "exclusive",
                "reason",
                "idempotency_key",
                "sender_token",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            for key in ["reason", "sender_token"] {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            match obj.get("exclusive") {
                None | Some(JsonValue::Null | JsonValue::Bool(true)) => {}
                Some(JsonValue::Bool(false)) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "exclusive",
                        "`exclusive: false` (shared reservation) is not supported: `lease.acquire` grants exclusive leases only".into(),
                    ));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "exclusive",
                        "`exclusive` must be `true` (shared leases are not supported)".into(),
                    ));
                }
            }
            let path = one_compat_path(alias, target_name, obj.get("paths"))?;
            out.insert("path".into(), JsonValue::str_val(path));
            let ttl = compat_seconds_as_ms(
                alias,
                target_name,
                "ttl_seconds",
                obj.get("ttl_seconds"),
                DEFAULT_COMPAT_LEASE_TTL_SECONDS,
            )?;
            out.insert("ttl_ms".into(), ttl);
            if let Some(idem) = obj
                .get("idempotency_key")
                .filter(|v| **v != JsonValue::Null)
            {
                out.insert("idempotency_key".into(), idem.clone());
            }
        }
        Method::LeaseRenew | Method::LeaseRelease => {
            let renews = target == Method::LeaseRenew;
            check_allowed(if renews {
                &[
                    "project_key",
                    "agent_name",
                    "extend_seconds",
                    "paths",
                    "file_reservation_ids",
                ]
            } else {
                &["project_key", "agent_name", "paths", "file_reservation_ids"]
            })?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            check_compat_null_only(
                alias,
                target_name,
                "file_reservation_ids",
                obj.get("file_reservation_ids"),
            )?;
            let path = one_compat_path(alias, target_name, obj.get("paths"))?;
            out.insert("path".into(), JsonValue::str_val(path));
            if renews {
                // The old tool adds to the end that the reservation has; `lease.renew` counts from
                // now and never shortens. So the lease holds at least as long from now as asked,
                // and the receipt says until when.
                let ttl = compat_seconds_as_ms(
                    alias,
                    target_name,
                    "extend_seconds",
                    obj.get("extend_seconds"),
                    DEFAULT_COMPAT_LEASE_EXTEND_SECONDS,
                )?;
                out.insert("ttl_ms".into(), ttl);
            }
        }
        Method::LeaseRevoke => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "path",
                "paths",
                "file_reservation_id",
                "lease_id",
                "approval_op_id",
                "idempotency_key",
                "note",
                "notify_previous",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            check_compat_null_only(alias, target_name, "note", obj.get("note"))?;
            match obj.get("notify_previous") {
                None | Some(JsonValue::Null | JsonValue::Bool(true)) => {}
                Some(JsonValue::Bool(false)) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "notify_previous",
                        "`notify_previous: false` is not supported: the former holder is always told when its lease was revoked".into(),
                    ));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "notify_previous",
                        "`notify_previous` must be `true` or null".into(),
                    ));
                }
            }
            let raw_path = obj.get("path").filter(|v| **v != JsonValue::Null);
            let raw_paths = obj.get("paths").filter(|v| **v != JsonValue::Null);
            let path = match (raw_path, raw_paths) {
                (Some(_), Some(_)) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "paths",
                        "cannot pass both `path` and `paths`".into(),
                    ));
                }
                (Some(p), None) => compat_path(alias, target_name, p)?,
                (None, Some(ps)) => one_compat_path(alias, target_name, Some(ps))?,
                (None, None) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "path",
                        "`force_release_file_reservation` requires `path` (or single-element `paths`) and `file_reservation_id`/`lease_id`".into(),
                    ));
                }
            };
            out.insert("path".into(), JsonValue::str_val(path));
            let raw_res_id = obj
                .get("file_reservation_id")
                .filter(|v| **v != JsonValue::Null);
            let raw_lease_id = obj.get("lease_id").filter(|v| **v != JsonValue::Null);
            let lease_id = match (raw_res_id, raw_lease_id) {
                (Some(_), Some(_)) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "lease_id",
                        "cannot pass both `file_reservation_id` and `lease_id`".into(),
                    ));
                }
                (Some(JsonValue::Str(id)), None) | (None, Some(JsonValue::Str(id)))
                    if !id.is_empty() =>
                {
                    id.clone()
                }
                (Some(_), None) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "file_reservation_id",
                        "`file_reservation_id` must be a non-empty FrankenOS lease id string (such as `lease-1`)".into(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "lease_id",
                        "`lease_id` must be a non-empty string".into(),
                    ));
                }
                (None, None) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "file_reservation_id",
                        "`force_release_file_reservation` requires `file_reservation_id` (or `lease_id`)".into(),
                    ));
                }
            };
            out.insert("lease_id".into(), JsonValue::str_val(lease_id));
            for key in ["approval_op_id", "idempotency_key"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
        }
        Method::LeaseCheck => {
            check_allowed(&["project_key", "agent_name", "paths"])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            match obj.get("paths") {
                None | Some(JsonValue::Null) => {}
                Some(JsonValue::Array(items)) => {
                    let paths = items
                        .iter()
                        .map(|entry| compat_path(alias, target_name, entry).map(JsonValue::str_val))
                        .collect::<Result<Vec<_>, _>>()?;
                    out.insert("paths".into(), JsonValue::Array(paths));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "paths",
                        "`paths` must be a list of paths".into(),
                    ));
                }
            }
        }
        Method::MailSearch => {
            const FILTERS: [&str; 14] = [
                "sender",
                "sender_name",
                "from_agent",
                "recipient_kind",
                "importance",
                "thread_id",
                "date_start",
                "date_end",
                "date_from",
                "date_to",
                "after",
                "before",
                "since",
                "until",
            ];
            let mut allowed = vec![
                "project_key",
                "query",
                "limit",
                "offset",
                "cursor",
                "ranking",
                "explain",
                "include_body_md",
            ];
            allowed.extend(FILTERS);
            check_allowed(&allowed)?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            for key in FILTERS {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            check_compat_false_flag(alias, target_name, "explain", obj.get("explain"))?;
            if !matches!(
                obj.get("offset"),
                None | Some(JsonValue::Null | JsonValue::Int(0))
            ) {
                return Err(refuse_unhonourable_compat_key(alias, target_name, "offset"));
            }
            match obj.get("ranking") {
                None | Some(JsonValue::Null) => {}
                Some(JsonValue::Str(order)) if order == "recency" => {}
                Some(_) => {
                    return Err(refuse_unhonourable_compat_key(
                        alias,
                        target_name,
                        "ranking",
                    ));
                }
            }
            if let Some(query) = obj.get("query").filter(|v| **v != JsonValue::Null) {
                let text = compat_search_text(alias, target_name, query)?;
                out.insert("query".into(), text);
            }
            let limit = obj.get("limit").filter(|v| **v != JsonValue::Null);
            let limit = limit
                .cloned()
                .unwrap_or(JsonValue::Int(DEFAULT_COMPAT_SEARCH_LIMIT));
            out.insert("limit".into(), limit);
            // The old tool leaves the bodies out unless it is asked for them.
            match obj.get("include_body_md") {
                None | Some(JsonValue::Null) => {
                    out.insert("include_bodies".into(), JsonValue::Bool(false));
                }
                Some(JsonValue::Bool(wanted)) => {
                    out.insert("include_bodies".into(), JsonValue::Bool(*wanted));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "include_body_md",
                        "`include_body_md` must be `true` or `false`".into(),
                    ));
                }
            }
            if let Some(cursor) = obj.get("cursor").filter(|v| **v != JsonValue::Null) {
                out.insert("before_cursor".into(), cursor.clone());
            }
        }
        Method::MailContactPolicy => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "policy",
                "sender_token",
                "idempotency_key",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            check_compat_null_only(alias, target_name, "sender_token", obj.get("sender_token"))?;
            for key in ["policy", "idempotency_key"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
        }
        Method::MailContactRequest => {
            check_allowed(&[
                "project_key",
                "from_agent",
                "to_agent",
                "to_project",
                "reason",
                "ttl_seconds",
                "register_if_missing",
                "program",
                "model",
                "task_description",
                "sender_token",
                "idempotency_key",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_project_key_named(
                alias,
                target_name,
                "to_project",
                obj.get("to_project"),
                workspace_root,
            )?;
            check_compat_identity(
                alias,
                target_name,
                "from_agent",
                obj.get("from_agent"),
                caller_principal,
            )?;
            check_compat_false_flag(
                alias,
                target_name,
                "register_if_missing",
                obj.get("register_if_missing"),
            )?;
            for key in [
                "ttl_seconds",
                "program",
                "model",
                "task_description",
                "sender_token",
            ] {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            let to = compat_contact_peer(alias, target_name, "to_agent", obj.get("to_agent"))?;
            out.insert("to".into(), JsonValue::str_val(to));
            for key in ["reason", "idempotency_key"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
        }
        Method::MailContactRespond => {
            check_allowed(&[
                "project_key",
                "to_agent",
                "from_agent",
                "from_project",
                "accept",
                "ttl_seconds",
                "sender_token",
                "idempotency_key",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_project_key_named(
                alias,
                target_name,
                "from_project",
                obj.get("from_project"),
                workspace_root,
            )?;
            check_compat_identity(
                alias,
                target_name,
                "to_agent",
                obj.get("to_agent"),
                caller_principal,
            )?;
            for key in ["ttl_seconds", "sender_token"] {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            let from =
                compat_contact_peer(alias, target_name, "from_agent", obj.get("from_agent"))?;
            out.insert("from".into(), JsonValue::str_val(from));
            for key in ["accept", "idempotency_key"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
        }
        Method::MailContactList => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "cursor",
                "limit",
                "sender_token",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            check_compat_null_only(alias, target_name, "sender_token", obj.get("sender_token"))?;
            for key in ["cursor", "limit"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
        }
        Method::SlotAcquire => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "slot",
                "ttl_seconds",
                "exclusive",
                "idempotency_key",
                "sender_token",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            check_compat_null_only(alias, target_name, "sender_token", obj.get("sender_token"))?;
            match obj.get("exclusive") {
                None | Some(JsonValue::Null | JsonValue::Bool(true)) => {}
                Some(JsonValue::Bool(false)) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "exclusive",
                        "`exclusive: false` (shared build slot) is not supported: `slot.acquire` grants exclusive counted slots only".into(),
                    ));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "exclusive",
                        "`exclusive` must be `true` (shared build slots are not supported)".into(),
                    ));
                }
            }
            let pool = compat_slot_pool(alias, target_name, obj.get("slot"))?;
            out.insert("pool".into(), JsonValue::str_val(pool));
            let ttl = compat_seconds_as_ms(
                alias,
                target_name,
                "ttl_seconds",
                obj.get("ttl_seconds"),
                DEFAULT_COMPAT_LEASE_TTL_SECONDS,
            )?;
            out.insert("ttl_ms".into(), ttl);
            if let Some(idem) = obj
                .get("idempotency_key")
                .filter(|v| **v != JsonValue::Null)
            {
                out.insert("idempotency_key".into(), idem.clone());
            }
        }
        Method::SlotRenew | Method::SlotRelease => {
            let renews = target == Method::SlotRenew;
            check_allowed(if renews {
                &[
                    "project_key",
                    "agent_name",
                    "slot",
                    "extend_seconds",
                    "slot_id",
                    "idempotency_key",
                    "sender_token",
                ]
            } else {
                &[
                    "project_key",
                    "agent_name",
                    "slot",
                    "slot_id",
                    "idempotency_key",
                    "sender_token",
                ]
            })?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_identity(
                alias,
                target_name,
                "agent_name",
                obj.get("agent_name"),
                caller_principal,
            )?;
            check_compat_null_only(alias, target_name, "sender_token", obj.get("sender_token"))?;
            let pool = compat_slot_pool(alias, target_name, obj.get("slot"))?;
            out.insert("pool".into(), JsonValue::str_val(pool));
            if renews {
                let ttl = compat_seconds_as_ms(
                    alias,
                    target_name,
                    "extend_seconds",
                    obj.get("extend_seconds"),
                    DEFAULT_COMPAT_LEASE_EXTEND_SECONDS,
                )?;
                out.insert("ttl_ms".into(), ttl);
            }
            for key in ["slot_id", "idempotency_key"] {
                if let Some(val) = obj.get(key).filter(|v| **v != JsonValue::Null) {
                    out.insert(key.into(), val.clone());
                }
            }
        }
        Method::AgentShow => {
            check_allowed(&[
                "project_key",
                "agent_name",
                "include_recent_commits",
                "commit_limit",
                "sender_token",
            ])?;
            check_compat_project_key(alias, target_name, obj.get("project_key"), workspace_root)?;
            check_compat_false_flag(
                alias,
                target_name,
                "include_recent_commits",
                obj.get("include_recent_commits"),
            )?;
            for key in ["commit_limit", "sender_token"] {
                check_compat_null_only(alias, target_name, key, obj.get(key))?;
            }
            match obj.get("agent_name") {
                None | Some(JsonValue::Null) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "agent_name",
                        "missing `agent_name` (must name a principal)".into(),
                    ));
                }
                Some(JsonValue::Str(name)) if !name.is_empty() && crate::reply::is_name(name) => {
                    out.insert("name".into(), JsonValue::str_val(name));
                }
                Some(_) => {
                    return Err(refuse_compat_arg(
                        alias,
                        target_name,
                        "agent_name",
                        "`agent_name` must be a valid principal name (1..=256 visible ASCII characters, no spaces)".into(),
                    ));
                }
            }
        }
        _ => {
            return Err(CompatArgError {
                argument: None,
                message: format!(
                    "compatibility alias `{alias}` target `{target_name}` has no argument translator"
                ),
            });
        }
    }
    Ok(JsonValue::Object(out))
}

/// Options for `hosted-plane import-archive` and `hosted-plane import-transcripts`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportOptions {
    pub project: Option<String>,
    pub dry_run: bool,
    pub skip_unreadable: bool,
}

/// Deterministic stable message id for an imported letter-recipient pair.
/// Derived strictly from archive kind, project slug, archive message id, and recipient.
pub fn imported_mail_stable_id(
    archive_kind: &str,
    project_slug: &str,
    archive_message_id: i64,
    recipient: &str,
) -> String {
    let framed = format!(
        "FOS-IMP-MAIL-V2\0{}\0{archive_kind}\0{}\0{project_slug}\0{archive_message_id}\0{}\0{recipient}",
        archive_kind.len(),
        project_slug.len(),
        recipient.len(),
    );
    let hash = blake3_hex(framed.as_bytes());
    let hex = hash.strip_prefix("blake3:").unwrap_or(&hash);
    format!("imp_mail_{}", &hex[..32])
}

/// Deterministic stable record id for an imported transcript snapshot.
/// Derived strictly from program, session_id, whole-line prefix bytes, and file_digest.
pub fn imported_transcript_record_id(
    program: &str,
    session_id: &str,
    bytes: u64,
    file_digest: &str,
) -> String {
    let framed = format!(
        "FOS-IMP-TRANSCRIPT-V1\0{}\0{program}\0{}\0{session_id}\0{bytes}\0{file_digest}",
        program.len(),
        session_id.len(),
    );
    let hash = blake3_hex(framed.as_bytes());
    let hex = hash.strip_prefix("blake3:").unwrap_or(&hash);
    format!("imp_tr_{}", &hex[..32])
}

pub(crate) fn is_valid_transcript_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TRANSCRIPT_SESSION_ID_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\'))
}

pub(crate) fn is_valid_line_type(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnreadableReason {
    NotRegularFile,
    NonUtf8Name,
    UnexpectedPath,
    TooLarge,
    ChangedDuringRead,
    IoError,
    InvalidUtf8,
    InvalidFrontmatter,
    InvalidJson,
    InvalidField,
    InvalidCreated,
}

impl UnreadableReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotRegularFile => "not_regular_file",
            Self::NonUtf8Name => "non_utf8_name",
            Self::UnexpectedPath => "unexpected_path",
            Self::TooLarge => "too_large",
            Self::ChangedDuringRead => "changed_during_read",
            Self::IoError => "io_error",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::InvalidFrontmatter => "invalid_frontmatter",
            Self::InvalidJson => "invalid_json",
            Self::InvalidField => "invalid_field",
            Self::InvalidCreated => "invalid_created",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DirIdentity {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

fn dir_identity(path: &Path) -> io::Result<Option<DirIdentity>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(None);
    }
    Ok(Some(DirIdentity {
        path: path.to_path_buf(),
        dev: meta.dev(),
        ino: meta.ino(),
    }))
}

fn extend_ancestors(ancestors: &[DirIdentity], child: DirIdentity) -> Arc<[DirIdentity]> {
    let mut next = Vec::with_capacity(ancestors.len() + 1);
    next.extend_from_slice(ancestors);
    next.push(child);
    Arc::from(next)
}

fn verify_ancestor_dirs(ancestors: &[DirIdentity]) -> bool {
    ancestors.iter().all(|dir| {
        fs::symlink_metadata(&dir.path).is_ok_and(|meta| {
            !meta.file_type().is_symlink()
                && meta.is_dir()
                && meta.dev() == dir.dev
                && meta.ino() == dir.ino
        })
    })
}

fn canonicalize_source_dir(source: &Path, label: &str) -> Result<PathBuf, PlaneError> {
    let meta = fs::metadata(source).map_err(|e| {
        PlaneError::InvalidInput(format!("{label} {} is not readable: {e}", source.display()))
    })?;
    if !meta.is_dir() {
        return Err(PlaneError::InvalidInput(format!(
            "{label} path is not a directory: {}",
            source.display()
        )));
    }
    fs::canonicalize(source).map_err(|e| {
        PlaneError::InvalidInput(format!("{label} {} is not readable: {e}", source.display()))
    })
}

struct ArchiveEntry {
    dir_slug: String,
    rel_path: String,
    abs_path: PathBuf,
    ancestors: Arc<[DirIdentity]>,
}

struct ParsedLetter {
    archive_message_id: i64,
    project_slug: String,
    claimed_sender: String,
    recipients: Vec<(&'static str, String)>,
    subject: String,
    created: String,
    created_us: u64,
    thread_id: Option<String>,
    topic: Option<String>,
    importance: String,
    ack_required: bool,
    body_digest: String,
}

struct PendingImportRow {
    stable_id: String,
    project_slug: String,
    archive_message_id: i64,
    created: String,
    rel_path: String,
    file_digest: String,
    claimed_sender: String,
    recipient: String,
    recipient_kind: &'static str,
    subject: String,
    body_digest: String,
    thread_id: Option<String>,
    topic: Option<String>,
    importance: String,
    ack_required: bool,
}

#[derive(Default)]
struct LeftOutTracker {
    total: usize,
    by_reason: BTreeMap<&'static str, usize>,
    sample: Vec<(String, &'static str, String)>,
}

impl LeftOutTracker {
    fn record(&mut self, rel_path: String, reason: UnreadableReason, detail: String) {
        self.total += 1;
        *self.by_reason.entry(reason.as_str()).or_insert(0) += 1;
        if self.sample.len() < MAX_REPORTED_LEFT_OUT {
            self.sample.push((rel_path, reason.as_str(), detail));
        }
    }

    fn to_json(&self) -> JsonValue {
        let by_reason: Vec<(&str, JsonValue)> = self
            .by_reason
            .iter()
            .map(|(k, v)| (*k, JsonValue::Int(*v as i64)))
            .collect();
        let files: Vec<JsonValue> = self
            .sample
            .iter()
            .map(|(path, reason, detail)| {
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val(path)),
                    ("reason", JsonValue::str_val(*reason)),
                    ("detail", JsonValue::str_val(detail)),
                ])
            })
            .collect();
        let more = self.total.saturating_sub(self.sample.len());
        JsonValue::obj(vec![
            ("total", JsonValue::Int(self.total as i64)),
            ("by_reason", JsonValue::obj(by_reason)),
            ("files", JsonValue::Array(files)),
            ("more", JsonValue::Int(more as i64)),
        ])
    }

    fn summary_error(&self) -> String {
        let listed: Vec<String> = self
            .sample
            .iter()
            .map(|(path, reason, detail)| format!("{path} ({reason}: {detail})"))
            .collect();
        let more = self.total.saturating_sub(self.sample.len());
        if more > 0 {
            format!(
                "unreadable archive files ({} total; showing first {}): {}; plus {} more (re-run with --skip-unreadable to skip)",
                self.total,
                self.sample.len(),
                listed.join(", "),
                more
            )
        } else {
            format!(
                "unreadable archive file(s) ({}): {} (re-run with --skip-unreadable to skip)",
                self.total,
                listed.join(", ")
            )
        }
    }
}

struct ConflictTracker {
    noun: &'static str,
    total: usize,
    seen_keys: BTreeSet<(String, String, String)>,
    sample: Vec<String>,
}

impl ConflictTracker {
    fn new(noun: &'static str) -> Self {
        Self {
            noun,
            total: 0,
            seen_keys: BTreeSet::new(),
            sample: Vec::new(),
        }
    }

    fn record(
        &mut self,
        rel_path: &str,
        stable_id: &str,
        existing_desc: String,
        archive_digest: &str,
    ) {
        let key = (
            rel_path.to_owned(),
            existing_desc.clone(),
            archive_digest.to_owned(),
        );
        if !self.seen_keys.insert(key) {
            return;
        }
        self.total += 1;
        if self.sample.len() < MAX_REPORTED_CONFLICTS {
            self.sample.push(format!(
                "{rel_path} ({stable_id}: {existing_desc}, archive digest {archive_digest})"
            ));
        }
    }

    fn summary_error(&self) -> String {
        let noun = self.noun;
        let more = self.total.saturating_sub(self.sample.len());
        if more > 0 {
            format!(
                "import digest conflicts ({} changed {noun}s; showing first {}): {}; plus {} more",
                self.total,
                self.sample.len(),
                self.sample.join("; "),
                more
            )
        } else if self.total == 1 {
            format!("import digest conflict (1 changed {noun}): {}", self.sample[0])
        } else {
            format!(
                "import digest conflicts ({} changed {noun}s): {}",
                self.total,
                self.sample.join("; ")
            )
        }
    }
}

type AfterFileRead<'a> = &'a dyn Fn(&Path, usize);

#[derive(Default)]
struct ImportHooks<'a> {
    after_file_read: Option<AfterFileRead<'a>>,
    stop_after_writes: Option<usize>,
    batch_size: Option<usize>,
}

fn with_partial_progress(
    err: PlaneError,
    written: usize,
    total: usize,
    view_only: bool,
) -> PlaneError {
    // A save of the view that is in doubt leaves no doubt about the records.
    let uncertain = !view_only && matches!(err, PlaneError::OutcomeUnknown(_));
    if written == 0 && !uncertain {
        return err;
    }
    let note = |msg: String| {
        if uncertain {
            format!(
                "at least {written} of {total} records may have been written to witness.log; run the same command again to finish the rest: {msg}"
            )
        } else if view_only {
            format!(
                "{written} of {total} records were written to witness.log (atlas.view update failed); run the same command again to finish the rest: {msg}"
            )
        } else {
            format!(
                "{written} of {total} records were written to witness.log; run the same command again to finish the rest: {msg}"
            )
        }
    };
    match err {
        PlaneError::LivePathForbidden(m) => PlaneError::LivePathForbidden(note(m)),
        PlaneError::ChainTampered(m) => PlaneError::ChainTampered(note(m)),
        PlaneError::InvalidInput(m) => PlaneError::InvalidInput(note(m)),
        PlaneError::UnsupportedPostureClaim(m) => PlaneError::UnsupportedPostureClaim(note(m)),
        PlaneError::TransportInterrupted(m) => PlaneError::TransportInterrupted(note(m)),
        PlaneError::ProfileBusy(m) => PlaneError::ProfileBusy(note(m)),
        PlaneError::ServerRunning(m) => PlaneError::ServerRunning(note(m)),
        PlaneError::ChangesRefused(m) => PlaneError::ChangesRefused(note(m)),
        PlaneError::OperationTaken(m) => PlaneError::OperationTaken(note(m)),
        PlaneError::OutcomeUnknown(m) => PlaneError::OutcomeUnknown(note(m)),
        PlaneError::RecordedOnly { seq, reason } => PlaneError::RecordedOnly {
            seq,
            reason: note(reason),
        },
        PlaneError::Depot(m) => PlaneError::Depot(note(m)),
        PlaneError::Io(m) => PlaneError::Io(note(m)),
        other => PlaneError::Io(note(other.to_string())),
    }
}

pub(crate) fn witness_has_torn_tail(jail: &ProfileJail) -> Result<bool, PlaneError> {
    let path = jail.resolve_rel("witness.log")?;
    let (mut file, meta) = match open_regular_file(&path) {
        Ok(pair) => pair,
        Err(RegularReadError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(crate::witness::map_witness_open_err(&path, err)),
    };
    let len = meta.len();
    if len == 0 {
        return Ok(false);
    }
    file.seek(io::SeekFrom::End(-1))
        .map_err(|e| PlaneError::Io(e.to_string()))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)
        .map_err(|e| PlaneError::Io(e.to_string()))?;
    Ok(last[0] != b'\n')
}

fn same_file_snapshot(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

/// Read one regular archive file strictly read-only without blocking or following
/// symlinks, verifying scanned ancestor directory identities after opening and
/// after reading, and enforcing the 4 MiB cap. If the file changes while being
/// read, read it once more; if it changes again, report it as unreadable.
fn read_stable_archive_file(
    path: &Path,
    ancestors: &[DirIdentity],
    after_file_read: Option<AfterFileRead<'_>>,
) -> Result<Vec<u8>, (UnreadableReason, String)> {
    for attempt in 0..2 {
        let (file, meta_before) = match open_regular_file(path) {
            Ok(pair) => pair,
            Err(RegularReadError::NotRegular(e)) => {
                return Err((UnreadableReason::NotRegularFile, e.to_string()));
            }
            Err(RegularReadError::Io(e)) => {
                return Err((UnreadableReason::IoError, e.to_string()));
            }
        };
        if !verify_ancestor_dirs(ancestors) {
            return Err((
                UnreadableReason::ChangedDuringRead,
                "ancestor directory changed or became a symlink during read".into(),
            ));
        }
        if meta_before.len() > MAX_ARCHIVE_FILE_BYTES {
            return Err((
                UnreadableReason::TooLarge,
                format!(
                    "{} bytes exceeds {} byte limit",
                    meta_before.len(),
                    MAX_ARCHIVE_FILE_BYTES
                ),
            ));
        }
        let mut buf = Vec::with_capacity((meta_before.len() as usize).min(65_536));
        let mut limited = file.take(MAX_ARCHIVE_FILE_BYTES + 1);
        if let Err(e) = limited.read_to_end(&mut buf) {
            return Err((UnreadableReason::IoError, e.to_string()));
        }
        let file = limited.into_inner();
        if let Some(hook) = after_file_read {
            hook(path, attempt);
        }
        if buf.len() as u64 > MAX_ARCHIVE_FILE_BYTES {
            return Err((
                UnreadableReason::TooLarge,
                format!("exceeded {MAX_ARCHIVE_FILE_BYTES} byte limit while reading"),
            ));
        }
        if !verify_ancestor_dirs(ancestors) {
            return Err((
                UnreadableReason::ChangedDuringRead,
                "ancestor directory changed or became a symlink during read".into(),
            ));
        }
        let changed = match (file.metadata(), fs::symlink_metadata(path)) {
            (Ok(after_fd), Ok(after_path)) => {
                !after_path.is_file()
                    || buf.len() as u64 != meta_before.len()
                    || !same_file_snapshot(&meta_before, &after_fd)
                    || !same_file_snapshot(&meta_before, &after_path)
            }
            _ => true,
        };
        if !changed {
            return Ok(buf);
        }
        if attempt == 1 {
            return Err((
                UnreadableReason::ChangedDuringRead,
                "file changed twice while being read".into(),
            ));
        }
    }
    Err((
        UnreadableReason::ChangedDuringRead,
        "file changed while being read".into(),
    ))
}

enum FrontmatterValue {
    Null,
    Bool(bool),
    Int(i64),
    /// Valid RFC 8259 number that is not a plain `i64` (float, exponent, `-0`, or wide int).
    /// Kept distinct from `Null` so numeric `thread_id`/`topic`/`id` are refused, while
    /// floats in ignored fields (such as attachment metadata) stay valid.
    Number,
    Str(String),
    Array(Vec<FrontmatterValue>),
    Object(BTreeMap<String, FrontmatterValue>),
}

impl FrontmatterValue {
    fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

struct FrontmatterParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> FrontmatterParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.next().ok_or_else(|| "truncated \\u escape".to_owned())?;
            let nib = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(format!("invalid hex in \\u escape at byte {}", self.pos)),
            };
            val = (val << 4) | nib;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or_else(|| "truncated escape".to_owned())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = u32::from(self.parse_hex4()?);
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(format!("unpaired high surrogate 0x{code:04x}"));
                                }
                                self.pos += 2;
                                let low = u32::from(self.parse_hex4()?);
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(format!("invalid low surrogate 0x{low:04x}"));
                                }
                                let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(format!("unpaired low surrogate 0x{code:04x}"));
                            } else {
                                let ch = char::from_u32(code)
                                    .ok_or_else(|| "invalid unicode scalar".to_owned())?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid escape 0x{other:02x}")),
                    }
                }
                c if c < 0x20 => return Err(format!("unescaped control byte 0x{c:02x}")),
                _ => {
                    let start = self.pos - 1;
                    while let Some(nb) = self.peek() {
                        if nb == b'"' || nb == b'\\' || nb < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let seg = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    out.push_str(seg);
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_number(&mut self) -> Result<FrontmatterValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("leading zero not permitted at byte {start}"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at byte {start}")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fractional JSON number at byte {start}"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent in JSON number at byte {start}"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let token = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in JSON number".to_owned())?;
        if !is_float
            && token != "-0"
            && let Ok(n) = token.parse::<i64>()
        {
            return Ok(FrontmatterValue::Int(n));
        }
        Ok(FrontmatterValue::Number)
    }

    fn parse_value(&mut self, depth: usize) -> Result<FrontmatterValue, String> {
        if depth > MAX_FRONTMATTER_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".into());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON".to_owned())?;
        match b {
            b'n' => self.expect_lit(b"null").map(|()| FrontmatterValue::Null),
            b't' => self.expect_lit(b"true").map(|()| FrontmatterValue::Bool(true)),
            b'f' => self
                .expect_lit(b"false")
                .map(|()| FrontmatterValue::Bool(false)),
            b'"' => self.parse_string().map(FrontmatterValue::Str),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected JSON byte 0x{other:02x} at {}", self.pos)),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<FrontmatterValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(FrontmatterValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(FrontmatterValue::Array(items)),
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<FrontmatterValue, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(FrontmatterValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(format!("expected ':' after key at byte {}", self.pos));
            }
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate JSON key `{key}`"));
            }
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(FrontmatterValue::Object(map)),
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

fn parse_frontmatter_json(input: &str) -> Result<FrontmatterValue, String> {
    let mut parser = FrontmatterParser::new(input);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes after JSON at {}", parser.pos));
    }
    Ok(value)
}

fn split_frontmatter(text: &str) -> Option<(&str, &str)> {
    let mut offset = 0usize;
    let mut header_start = None;
    let mut header_end = None;
    let mut body_start = text.len();
    for (idx, line) in text.split_inclusive('\n').enumerate() {
        let stripped = line.trim_end_matches(['\r', '\n']);
        if idx == 0 {
            if stripped != "---json" {
                return None;
            }
            header_start = Some(offset + line.len());
        } else if stripped == "---" {
            header_end = Some(offset);
            body_start = offset + line.len();
            break;
        }
        offset += line.len();
    }
    let (start, end) = (header_start?, header_end?);
    Some((&text[start..end], &text[body_start..]))
}

fn parse_mail_archive_file(
    raw: &[u8],
    dir_slug: &str,
) -> Result<ParsedLetter, (UnreadableReason, String)> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| (UnreadableReason::InvalidUtf8, format!("invalid utf-8: {e}")))?;
    let (header_raw, body) = split_frontmatter(text).ok_or_else(|| {
        (
            UnreadableReason::InvalidFrontmatter,
            "missing `---json` ... `---` frontmatter".into(),
        )
    })?;
    let header = parse_frontmatter_json(header_raw).map_err(|e| {
        (
            UnreadableReason::InvalidJson,
            format!("frontmatter is not valid JSON: {e}"),
        )
    })?;
    if header.as_object().is_none() {
        return Err((
            UnreadableReason::InvalidJson,
            "frontmatter JSON must be an object".into(),
        ));
    }

    let req_non_empty = |key: &str| -> Result<String, (UnreadableReason, String)> {
        match header.get(key) {
            Some(FrontmatterValue::Str(s)) if !s.is_empty() && !s.contains('\0') => Ok(s.clone()),
            Some(FrontmatterValue::Str(_)) => Err((
                UnreadableReason::InvalidField,
                format!("field `{key}` is empty or contains NUL"),
            )),
            Some(_) => Err((
                UnreadableReason::InvalidField,
                format!("field `{key}` must be a string"),
            )),
            None => Err((
                UnreadableReason::InvalidField,
                format!("missing required field `{key}`"),
            )),
        }
    };
    let req_str_allow_empty = |key: &str| -> Result<String, (UnreadableReason, String)> {
        match header.get(key) {
            Some(FrontmatterValue::Str(s)) if !s.contains('\0') => Ok(s.clone()),
            Some(FrontmatterValue::Str(_)) => Err((
                UnreadableReason::InvalidField,
                format!("field `{key}` contains NUL"),
            )),
            Some(_) => Err((
                UnreadableReason::InvalidField,
                format!("field `{key}` must be a string"),
            )),
            None => Err((
                UnreadableReason::InvalidField,
                format!("missing required field `{key}`"),
            )),
        }
    };
    let opt_nullable_str = |key: &str| -> Result<Option<String>, (UnreadableReason, String)> {
        match header.get(key) {
            Some(FrontmatterValue::Null) => Ok(None),
            Some(FrontmatterValue::Str(s)) if !s.contains('\0') => Ok(Some(s.clone())),
            Some(FrontmatterValue::Str(_)) => Err((
                UnreadableReason::InvalidField,
                format!("field `{key}` contains NUL"),
            )),
            Some(_) => Err((
                UnreadableReason::InvalidField,
                format!("field `{key}` must be a string or null"),
            )),
            None => Err((
                UnreadableReason::InvalidField,
                format!("missing required field `{key}`"),
            )),
        }
    };
    let req_name_list = |key: &str| -> Result<Vec<String>, (UnreadableReason, String)> {
        let Some(val) = header.get(key) else {
            return Err((
                UnreadableReason::InvalidField,
                format!("missing required field `{key}`"),
            ));
        };
        let Some(items) = val.as_array() else {
            return Err((
                UnreadableReason::InvalidField,
                format!("field `{key}` must be a list of names"),
            ));
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match item {
                FrontmatterValue::Str(s) if !s.is_empty() && crate::reply::is_name(s) => {
                    out.push(s.clone())
                }
                _ => {
                    return Err((
                        UnreadableReason::InvalidField,
                        format!("field `{key}` holds something that is no name"),
                    ));
                }
            }
        }
        Ok(out)
    };

    let archive_message_id = match header.get("id") {
        Some(FrontmatterValue::Int(n)) if *n >= 0 => *n,
        Some(_) => {
            return Err((
                UnreadableReason::InvalidField,
                "field `id` must be a non-negative integer".into(),
            ));
        }
        None => {
            return Err((
                UnreadableReason::InvalidField,
                "missing required field `id`".into(),
            ));
        }
    };
    let claimed_sender = req_non_empty("from")?;
    let to = req_name_list("to")?;
    let cc = req_name_list("cc")?;
    let bcc = req_name_list("bcc")?;
    let subject = req_str_allow_empty("subject")?;
    let created = req_non_empty("created")?;
    let created_us = micros(&created).ok_or_else(|| {
        (
            UnreadableReason::InvalidCreated,
            format!("invalid RFC 3339 UTC timestamp `{created}`"),
        )
    })?;
    let thread_id = opt_nullable_str("thread_id")?;
    let topic = opt_nullable_str("topic")?;
    let _project = req_non_empty("project")?;
    let project_slug = req_non_empty("project_slug")?;
    if project_slug != dir_slug {
        return Err((
            UnreadableReason::InvalidField,
            format!("`project_slug` (`{project_slug}`) does not match folder `{dir_slug}`"),
        ));
    }
    let importance = req_non_empty("importance")?;
    let ack_required = match header.get("ack_required") {
        Some(FrontmatterValue::Bool(b)) => *b,
        Some(_) => {
            return Err((
                UnreadableReason::InvalidField,
                "field `ack_required` must be a boolean".into(),
            ));
        }
        None => {
            return Err((
                UnreadableReason::InvalidField,
                "missing required field `ack_required`".into(),
            ));
        }
    };
    match header.get("attachments") {
        Some(FrontmatterValue::Array(_)) => {}
        Some(_) => {
            return Err((
                UnreadableReason::InvalidField,
                "field `attachments` must be an array".into(),
            ));
        }
        None => {
            return Err((
                UnreadableReason::InvalidField,
                "missing required field `attachments`".into(),
            ));
        }
    }

    // Deduplicate recipients within one letter in to -> cc -> bcc order.
    let mut seen_recip = BTreeSet::new();
    let mut recipients = Vec::with_capacity(to.len() + cc.len() + bcc.len());
    for (kind, list) in [("to", to), ("cc", cc), ("bcc", bcc)] {
        for name in list {
            if seen_recip.insert(name.clone()) {
                recipients.push((kind, name));
            }
        }
    }
    if recipients.is_empty() {
        return Err((
            UnreadableReason::InvalidField,
            "letter has no recipients in `to`, `cc`, or `bcc`".into(),
        ));
    }

    let body_digest = blake3_hex(body.as_bytes());
    Ok(ParsedLetter {
        archive_message_id,
        project_slug,
        claimed_sender,
        recipients,
        subject,
        created,
        created_us,
        thread_id,
        topic,
        importance,
        ack_required,
        body_digest,
    })
}

fn validate_project_slug(slug: &str) -> Result<(), PlaneError> {
    if slug.is_empty()
        || slug == "."
        || slug == ".."
        || slug.contains(['/', '\\', '\0'])
    {
        return Err(PlaneError::InvalidInput(format!(
            "invalid project slug `{slug}`"
        )));
    }
    Ok(())
}

fn resolve_without_creating(path: &Path) -> Result<PathBuf, PlaneError> {
    let abs = std::path::absolute(path).map_err(|e| PlaneError::Io(e.to_string()))?;
    let mut existing = abs.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }
    let mut resolved = fs::canonicalize(existing).map_err(|e| PlaneError::Io(e.to_string()))?;
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    Ok(resolved)
}

fn is_year_dir(name: &str) -> bool {
    name.len() == 4 && name.bytes().all(|b| b.is_ascii_digit())
}

fn is_month_dir(name: &str) -> bool {
    name.len() == 2
        && name.bytes().all(|b| b.is_ascii_digit())
        && (1..=12).contains(&name.parse::<u8>().unwrap_or(0))
}

struct ArchiveScan {
    entries: Vec<ArchiveEntry>,
    left_out: LeftOutTracker,
    threads_files: usize,
}

fn read_sorted_dir(dir: &Path) -> io::Result<Vec<fs::DirEntry>> {
    let mut entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    Ok(entries)
}

fn count_threads_dir(
    dir: &Path,
    rel: &str,
    depth: usize,
    threads_files: &mut usize,
    left_out: &mut LeftOutTracker,
) {
    if depth >= MAX_WALK_DEPTH {
        left_out.record(
            rel.to_owned(),
            UnreadableReason::UnexpectedPath,
            "threads directory nesting exceeds depth limit".into(),
        );
        return;
    }
    let entries = match read_sorted_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            left_out.record(rel.to_owned(), UnreadableReason::IoError, e.to_string());
            return;
        }
    };
    for entry in entries {
        let raw_name = entry.file_name();
        let name = match raw_name.into_string() {
            Ok(s) => s,
            Err(os) => {
                left_out.record(
                    format!("{rel}/{}", os.to_string_lossy()),
                    UnreadableReason::NonUtf8Name,
                    "non-UTF-8 entry name inside messages/threads".into(),
                );
                continue;
            }
        };
        let child_rel = format!("{rel}/{name}");
        let kind = match entry.file_type() {
            Ok(k) => k,
            Err(e) => {
                left_out.record(child_rel, UnreadableReason::IoError, e.to_string());
                continue;
            }
        };
        if kind.is_symlink() {
            left_out.record(
                child_rel,
                UnreadableReason::NotRegularFile,
                "symlink inside messages/threads; symlinks are never followed".into(),
            );
        } else if kind.is_dir() {
            count_threads_dir(
                &entry.path(),
                &child_rel,
                depth + 1,
                threads_files,
                left_out,
            );
        } else if kind.is_file() {
            *threads_files += 1;
        } else {
            left_out.record(
                child_rel,
                UnreadableReason::NotRegularFile,
                "non-regular file inside messages/threads".into(),
            );
        }
    }
}

fn record_unexpected_subtree(
    dir: &Path,
    rel: &str,
    context: &str,
    depth: usize,
    record_if_empty: bool,
    left_out: &mut LeftOutTracker,
) {
    if depth >= MAX_WALK_DEPTH {
        left_out.record(
            rel.to_owned(),
            UnreadableReason::UnexpectedPath,
            format!("{context}: directory nesting exceeds depth limit"),
        );
        return;
    }
    let entries = match read_sorted_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            left_out.record(
                rel.to_owned(),
                UnreadableReason::IoError,
                format!("{context}: {e}"),
            );
            return;
        }
    };
    if entries.is_empty() {
        if record_if_empty {
            left_out.record(
                rel.to_owned(),
                UnreadableReason::UnexpectedPath,
                format!("{context}: empty unexpected directory"),
            );
        }
        return;
    }
    for entry in entries {
        let raw_name = entry.file_name();
        let name = match raw_name.into_string() {
            Ok(s) => s,
            Err(os) => {
                left_out.record(
                    format!("{rel}/{}", os.to_string_lossy()),
                    UnreadableReason::NonUtf8Name,
                    format!("{context}: non-UTF-8 entry name"),
                );
                continue;
            }
        };
        let child_rel = format!("{rel}/{name}");
        let kind = match entry.file_type() {
            Ok(k) => k,
            Err(e) => {
                left_out.record(
                    child_rel,
                    UnreadableReason::IoError,
                    format!("{context}: {e}"),
                );
                continue;
            }
        };
        if kind.is_symlink() {
            left_out.record(
                child_rel,
                UnreadableReason::NotRegularFile,
                format!("{context}: symlink; symlinks are never followed"),
            );
        } else if kind.is_dir() {
            record_unexpected_subtree(
                &entry.path(),
                &child_rel,
                context,
                depth + 1,
                true,
                left_out,
            );
        } else if kind.is_file() {
            left_out.record(
                child_rel,
                UnreadableReason::UnexpectedPath,
                format!("{context}: file outside <YYYY>/<MM>/*.md"),
            );
        } else {
            left_out.record(
                child_rel,
                UnreadableReason::NotRegularFile,
                format!("{context}: non-regular file"),
            );
        }
    }
}

fn scan_archive(archive: &Path, project_filter: Option<&str>) -> Result<ArchiveScan, PlaneError> {
    let archive_id = dir_identity(archive)
        .map_err(|e| {
            PlaneError::InvalidInput(format!("archive {} is not readable: {e}", archive.display()))
        })?
        .ok_or_else(|| {
            PlaneError::InvalidInput(format!(
                "archive path is not a regular directory: {}",
                archive.display()
            ))
        })?;
    let archive_ancestors = extend_ancestors(&[], archive_id);
    let projects_dir = archive.join("projects");
    let projects_meta = fs::symlink_metadata(&projects_dir).map_err(|e| {
        PlaneError::InvalidInput(format!(
            "archive missing `projects` directory {}: {e}",
            projects_dir.display()
        ))
    })?;
    if projects_meta.file_type().is_symlink() || !projects_meta.is_dir() {
        return Err(PlaneError::InvalidInput(format!(
            "archive `projects` path is not a regular directory: {}",
            projects_dir.display()
        )));
    }
    let projects_ancestors = extend_ancestors(
        &archive_ancestors,
        DirIdentity {
            path: projects_dir.clone(),
            dev: projects_meta.dev(),
            ino: projects_meta.ino(),
        },
    );

    let mut left_out = LeftOutTracker::default();
    let mut threads_files = 0usize;
    let mut project_dirs: Vec<(String, PathBuf, Arc<[DirIdentity]>)> = Vec::new();
    if let Some(slug) = project_filter {
        validate_project_slug(slug)?;
        let dir = projects_dir.join(slug);
        let meta = fs::symlink_metadata(&dir).map_err(|e| {
            PlaneError::InvalidInput(format!("project `{slug}` not found in archive: {e}"))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(PlaneError::InvalidInput(format!(
                "project `{slug}` in archive is not a regular directory"
            )));
        }
        let proj_ancestors = extend_ancestors(
            &projects_ancestors,
            DirIdentity {
                path: dir.clone(),
                dev: meta.dev(),
                ino: meta.ino(),
            },
        );
        project_dirs.push((slug.to_owned(), dir, proj_ancestors));
    } else {
        let entries = read_sorted_dir(&projects_dir)
            .map_err(|e| PlaneError::Io(format!("read {}: {e}", projects_dir.display())))?;
        for entry in entries {
            let slug = match entry.file_name().into_string() {
                Ok(s) => s,
                Err(os) => {
                    left_out.record(
                        format!("projects/{}", os.to_string_lossy()),
                        UnreadableReason::NonUtf8Name,
                        "non-UTF-8 entry name under projects/".into(),
                    );
                    continue;
                }
            };
            let proj_rel = format!("projects/{slug}");
            let kind = match entry.file_type() {
                Ok(k) => k,
                Err(e) => {
                    left_out.record(proj_rel, UnreadableReason::IoError, e.to_string());
                    continue;
                }
            };
            if kind.is_symlink() {
                left_out.record(
                    proj_rel,
                    UnreadableReason::NotRegularFile,
                    "project entry is a symlink; symlinks are never followed".into(),
                );
            } else if kind.is_dir() {
                let path = entry.path();
                match dir_identity(&path) {
                    Ok(Some(id)) => {
                        let proj_ancestors = extend_ancestors(&projects_ancestors, id);
                        project_dirs.push((slug, path, proj_ancestors));
                    }
                    Ok(None) => {
                        left_out.record(
                            proj_rel,
                            UnreadableReason::NotRegularFile,
                            "project entry became a symlink or non-directory during scan".into(),
                        );
                    }
                    Err(e) => {
                        left_out.record(proj_rel, UnreadableReason::IoError, e.to_string());
                    }
                }
            } else if kind.is_file() {
                left_out.record(
                    proj_rel,
                    UnreadableReason::UnexpectedPath,
                    "unexpected file under projects/".into(),
                );
            } else {
                left_out.record(
                    proj_rel,
                    UnreadableReason::NotRegularFile,
                    "non-regular entry under projects/".into(),
                );
            }
        }
    }

    let mut out = Vec::new();
    for (slug, proj_dir, proj_ancestors) in project_dirs {
        let messages_dir = proj_dir.join("messages");
        let messages_rel = format!("projects/{slug}/messages");
        let messages_ancestors = match fs::symlink_metadata(&messages_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                left_out.record(messages_rel, UnreadableReason::IoError, e.to_string());
                continue;
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                left_out.record(
                    messages_rel,
                    UnreadableReason::NotRegularFile,
                    "`messages` is a symlink; symlinks are never followed".into(),
                );
                continue;
            }
            Ok(meta) if !meta.is_dir() => {
                left_out.record(
                    messages_rel,
                    UnreadableReason::UnexpectedPath,
                    "`messages` is not a directory".into(),
                );
                continue;
            }
            Ok(meta) => extend_ancestors(
                &proj_ancestors,
                DirIdentity {
                    path: messages_dir.clone(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                },
            ),
        };
        let years = match read_sorted_dir(&messages_dir) {
            Ok(entries) => entries,
            Err(e) => {
                left_out.record(messages_rel, UnreadableReason::IoError, e.to_string());
                continue;
            }
        };
        for year_entry in years {
            let year_name = match year_entry.file_name().into_string() {
                Ok(s) => s,
                Err(os) => {
                    left_out.record(
                        format!("{messages_rel}/{}", os.to_string_lossy()),
                        UnreadableReason::NonUtf8Name,
                        "non-UTF-8 entry name under messages/".into(),
                    );
                    continue;
                }
            };
            let year_rel = format!("{messages_rel}/{year_name}");
            let kind = match year_entry.file_type() {
                Ok(k) => k,
                Err(e) => {
                    left_out.record(year_rel, UnreadableReason::IoError, e.to_string());
                    continue;
                }
            };
            if year_name == "threads" {
                if kind.is_symlink() {
                    left_out.record(
                        year_rel,
                        UnreadableReason::NotRegularFile,
                        "`messages/threads` is a symlink; symlinks are never followed".into(),
                    );
                } else if kind.is_dir() {
                    count_threads_dir(
                        &year_entry.path(),
                        &year_rel,
                        0,
                        &mut threads_files,
                        &mut left_out,
                    );
                } else {
                    left_out.record(
                        year_rel,
                        UnreadableReason::UnexpectedPath,
                        "`messages/threads` is not a directory".into(),
                    );
                }
                continue;
            }
            if kind.is_symlink() {
                left_out.record(
                    year_rel,
                    UnreadableReason::NotRegularFile,
                    "entry under messages/ is a symlink; symlinks are never followed".into(),
                );
                continue;
            }
            if kind.is_dir() && is_year_dir(&year_name) {
                let year_path = year_entry.path();
                let year_ancestors = match dir_identity(&year_path) {
                    Ok(Some(id)) => extend_ancestors(&messages_ancestors, id),
                    Ok(None) => {
                        left_out.record(
                            year_rel,
                            UnreadableReason::NotRegularFile,
                            "year entry became a symlink or non-directory during scan".into(),
                        );
                        continue;
                    }
                    Err(e) => {
                        left_out.record(year_rel, UnreadableReason::IoError, e.to_string());
                        continue;
                    }
                };
                let months = match read_sorted_dir(&year_path) {
                    Ok(entries) => entries,
                    Err(e) => {
                        left_out.record(year_rel, UnreadableReason::IoError, e.to_string());
                        continue;
                    }
                };
                for month_entry in months {
                    let month_name = match month_entry.file_name().into_string() {
                        Ok(s) => s,
                        Err(os) => {
                            left_out.record(
                                format!("{year_rel}/{}", os.to_string_lossy()),
                                UnreadableReason::NonUtf8Name,
                                "non-UTF-8 entry name under year directory".into(),
                            );
                            continue;
                        }
                    };
                    let month_rel = format!("{year_rel}/{month_name}");
                    let mkind = match month_entry.file_type() {
                        Ok(k) => k,
                        Err(e) => {
                            left_out.record(month_rel, UnreadableReason::IoError, e.to_string());
                            continue;
                        }
                    };
                    if mkind.is_symlink() {
                        left_out.record(
                            month_rel,
                            UnreadableReason::NotRegularFile,
                            "entry under year directory is a symlink; symlinks are never followed"
                                .into(),
                        );
                    } else if mkind.is_dir() && is_month_dir(&month_name) {
                        let month_path = month_entry.path();
                        let month_ancestors = match dir_identity(&month_path) {
                            Ok(Some(id)) => extend_ancestors(&year_ancestors, id),
                            Ok(None) => {
                                left_out.record(
                                    month_rel,
                                    UnreadableReason::NotRegularFile,
                                    "month entry became a symlink or non-directory during scan"
                                        .into(),
                                );
                                continue;
                            }
                            Err(e) => {
                                left_out.record(
                                    month_rel,
                                    UnreadableReason::IoError,
                                    e.to_string(),
                                );
                                continue;
                            }
                        };
                        let files = match read_sorted_dir(&month_path) {
                            Ok(entries) => entries,
                            Err(e) => {
                                left_out.record(
                                    month_rel,
                                    UnreadableReason::IoError,
                                    e.to_string(),
                                );
                                continue;
                            }
                        };
                        for file_entry in files {
                            let file_name = match file_entry.file_name().into_string() {
                                Ok(s) => s,
                                Err(os) => {
                                    left_out.record(
                                        format!("{month_rel}/{}", os.to_string_lossy()),
                                        UnreadableReason::NonUtf8Name,
                                        "non-UTF-8 entry name inside month directory".into(),
                                    );
                                    continue;
                                }
                            };
                            let file_rel = format!("{month_rel}/{file_name}");
                            let fkind = match file_entry.file_type() {
                                Ok(k) => k,
                                Err(e) => {
                                    left_out.record(
                                        file_rel,
                                        UnreadableReason::IoError,
                                        e.to_string(),
                                    );
                                    continue;
                                }
                            };
                            if fkind.is_symlink() {
                                left_out.record(
                                    file_rel,
                                    UnreadableReason::NotRegularFile,
                                    "symlink inside month directory; symlinks are never followed"
                                        .into(),
                                );
                            } else if fkind.is_dir() {
                                if file_name.ends_with(".md") {
                                    left_out.record(
                                        file_rel.clone(),
                                        UnreadableReason::NotRegularFile,
                                        "directory with `.md` letter name inside month directory"
                                            .into(),
                                    );
                                    record_unexpected_subtree(
                                        &file_entry.path(),
                                        &file_rel,
                                        "inside directory with `.md` name",
                                        0,
                                        false,
                                        &mut left_out,
                                    );
                                } else {
                                    record_unexpected_subtree(
                                        &file_entry.path(),
                                        &file_rel,
                                        "deeper folder below month directory",
                                        0,
                                        true,
                                        &mut left_out,
                                    );
                                }
                            } else if fkind.is_file() {
                                if file_name.ends_with(".md") {
                                    out.push(ArchiveEntry {
                                        dir_slug: slug.clone(),
                                        rel_path: file_rel,
                                        abs_path: file_entry.path(),
                                        ancestors: Arc::clone(&month_ancestors),
                                    });
                                } else {
                                    left_out.record(
                                        file_rel,
                                        UnreadableReason::UnexpectedPath,
                                        "non-`.md` file inside month directory".into(),
                                    );
                                }
                            } else {
                                left_out.record(
                                    file_rel,
                                    UnreadableReason::NotRegularFile,
                                    "non-regular file inside month directory".into(),
                                );
                            }
                        }
                    } else if mkind.is_dir() {
                        record_unexpected_subtree(
                            &month_entry.path(),
                            &month_rel,
                            "invalid month directory",
                            0,
                            true,
                            &mut left_out,
                        );
                    } else if mkind.is_file() {
                        left_out.record(
                            month_rel,
                            UnreadableReason::UnexpectedPath,
                            "file directly under year directory outside `<MM>/`".into(),
                        );
                    } else {
                        left_out.record(
                            month_rel,
                            UnreadableReason::NotRegularFile,
                            "non-regular file directly under year directory".into(),
                        );
                    }
                }
            } else if kind.is_dir() {
                record_unexpected_subtree(
                    &year_entry.path(),
                    &year_rel,
                    "unexpected directory under messages/",
                    0,
                    true,
                    &mut left_out,
                );
            } else if kind.is_file() {
                left_out.record(
                    year_rel,
                    UnreadableReason::UnexpectedPath,
                    "file directly under messages/ outside `<YYYY>/<MM>/`".into(),
                );
            } else {
                left_out.record(
                    year_rel,
                    UnreadableReason::NotRegularFile,
                    "non-regular file directly under messages/".into(),
                );
            }
        }
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(ArchiveScan {
        entries: out,
        left_out,
        threads_files,
    })
}

/// Lock an already-existing `server.lock` without creating one, so `--dry-run`
/// and refused runs create zero files while still refusing any running plane or
/// concurrent importer.
fn lock_existing_server(jail: &ProfileJail) -> Result<Option<WorkspaceLock>, PlaneError> {
    let path = jail.resolve_rel("server.lock")?;
    match File::open(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(PlaneError::Io(format!("open {}: {e}", path.display()))),
        Ok(file) => WorkspaceLock::take(file)?
            .ok_or_else(|| PlaneError::ServerRunning(IMPORTER_LOCK_HELD_MSG.into()))
            .map(Some),
    }
}

fn lock_importer_server(jail: &ProfileJail) -> Result<WorkspaceLock, PlaneError> {
    lock_server(jail).map_err(|err| match err {
        PlaneError::ServerRunning(_) => PlaneError::ServerRunning(IMPORTER_LOCK_HELD_MSG.into()),
        other => other,
    })
}

fn not_imported_json() -> JsonValue {
    JsonValue::obj(vec![
        (
            "read_state",
            JsonValue::str_val("not stored in the archive"),
        ),
        (
            "acknowledged_state",
            JsonValue::str_val(
                "not stored in the archive; imported letters are history and cannot be acknowledged",
            ),
        ),
        (
            "attachments",
            JsonValue::str_val("attachment payloads are not imported"),
        ),
    ])
}

struct ImportContext {
    existing_jail: Option<ProfileJail>,
    store_lock: Option<WorkspaceLock>,
    server_lock: Option<WorkspaceLock>,
    atlas: HostedAtlas,
}

impl ImportContext {
    /// Ensure the profile exists, both `server.lock` and the profile directory lock
    /// (`lock_stores`) are held in `server.lock -> lock_stores` order, and `self.atlas`
    /// reflects what currently stands in `witness.log` under those locks.
    fn ensure_locked_and_loaded(&mut self, profile: &Path) -> Result<(), PlaneError> {
        if self.existing_jail.is_none() {
            let jail = ProfileJail::open(profile)?;
            self.server_lock = Some(lock_importer_server(&jail)?);
            self.store_lock = Some(lock_stores(&jail)?);
            let records = HostedWitness::verify_and_read_all(&jail, "witness.log")?;
            self.atlas = HostedAtlas::rebuild_from_records(&records)?;
            self.existing_jail = Some(jail);
        } else if self.server_lock.is_none() || self.store_lock.is_none() {
            return Err(PlaneError::Io(
                "import context missing required profile locks".into(),
            ));
        }
        Ok(())
    }
}

/// Shared Pass-1 setup for both `import-archive` and `import-transcripts`:
/// validates the profile root, refuses any overlap with any canonicalized source
/// directory, and if the profile already exists:
/// - on a real run, locks `server.lock` FIRST (creating it if absent), then the
///   profile directory lock (`lock_stores`), matching `HostedServer::claim`, before
///   reading `witness.log`;
/// - on `--dry-run`, creates zero files: locks existing `server.lock` if present,
///   takes the profile directory lock (`lock_stores`, no file created) only around
///   the `witness.log` read, drops it before Phase A (never holding it across
///   `server.lock` checks), and re-checks `server.lock` after dropping `lock_stores`
///   if `server.lock` did not exist beforehand so a server starting concurrently is
///   still refused with `ServerRunning`.
fn open_import_context(
    profile: &Path,
    canon_sources: &[&Path],
    dry_run: bool,
) -> Result<ImportContext, PlaneError> {
    ProfileJail::validate_root_path(profile)?;
    let profile_resolved = resolve_without_creating(profile)?;
    for source_canon in canon_sources {
        if profile_resolved.starts_with(source_canon)
            || source_canon.starts_with(&profile_resolved)
        {
            return Err(PlaneError::InvalidInput(
                "profile directory cannot overlap an import source".into(),
            ));
        }
    }
    let existing_jail = ProfileJail::open_existing_optional(profile)?;
    let mut store_lock: Option<WorkspaceLock> = None;
    let mut server_lock: Option<WorkspaceLock> = None;
    let atlas = if let Some(ref jail) = existing_jail {
        if dry_run {
            let server = lock_existing_server(jail)?;
            let stores = match lock_stores(jail) {
                Ok(lock) => lock,
                Err(PlaneError::ProfileBusy(msg)) if server.is_none() => {
                    // A server or real importer may have created and locked `server.lock`
                    // between `lock_existing_server` (`NotFound`) and `lock_stores`.
                    drop(lock_existing_server(jail)?);
                    return Err(PlaneError::ProfileBusy(msg));
                }
                Err(e) => return Err(e),
            };
            let records = HostedWitness::verify_and_read_all(jail, "witness.log")?;
            drop(stores);
            if server.is_none() {
                drop(lock_existing_server(jail)?);
            }
            drop(server);
            HostedAtlas::rebuild_from_records(&records)?
        } else {
            // Always lock `server.lock` before `lock_stores`, matching `HostedServer::claim`.
            server_lock = Some(lock_importer_server(jail)?);
            store_lock = Some(lock_stores(jail)?);
            let records = HostedWitness::verify_and_read_all(jail, "witness.log")?;
            HostedAtlas::rebuild_from_records(&records)?
        }
    } else {
        HostedAtlas::empty()
    };
    Ok(ImportContext {
        existing_jail,
        store_lock,
        server_lock,
        atlas,
    })
}

/// Run the exact replay check (`WitnessRecord::compute_hash` + `HostedAtlas::apply`)
/// on a copy of `atlas` across every pending row before calling `append_batch`.
/// If any row would be refused on reopen, nothing is written to `witness.log`.
fn preflight_witness_records<R, FBuild>(
    atlas: &HostedAtlas,
    rows: &[R],
    mut build_entry: FBuild,
) -> Result<(), PlaneError>
where
    FBuild: FnMut(&R) -> (String, WitnessKind, JsonValue),
{
    let mut copy = atlas.clone();
    let mut seq = copy.applied_seq;
    let mut prev_hash = copy.witness_head_hash.clone();
    for row in rows {
        let (op_id, kind, payload) = build_entry(row);
        seq = seq
            .checked_add(1)
            .ok_or_else(|| PlaneError::ChainTampered("seq overflow".into()))?;
        let record_hash = WitnessRecord::compute_hash(
            seq,
            &prev_hash,
            &op_id,
            ARCHIVE_IMPORTER_PRINCIPAL,
            kind,
            &payload,
        );
        let sim_rec = WitnessRecord {
            seq,
            prev_hash,
            op_id,
            principal: ARCHIVE_IMPORTER_PRINCIPAL.to_owned(),
            kind,
            payload,
            record_hash: record_hash.clone(),
        };
        copy.apply(&sim_rec)?;
        prev_hash = record_hash;
    }
    Ok(())
}

/// Shared Pass-2 committer for both `import-archive` and `import-transcripts`:
/// - Writes nothing on `--dry-run`.
/// - Expects `ctx` to already hold profile locks when writing (or acquires them
///   before preflight) so planning and commit share one locked view of `witness.log`.
/// - Runs `preflight_witness_records` on a copy of `ctx.atlas` before any
///   `append_batch` call so `witness.log` never accepts a record Atlas would refuse.
/// - Appends records in groups of `IMPORT_BATCH_SIZE` via `HostedWitness::append_batch`
///   with mid-import `{written} of {total}` progress reporting on error.
/// - Persists `atlas.view`, and on empty-write re-runs heals any missing/stale
///   `atlas.view` or trailing torn bytes while writing zero bytes when already current.
fn commit_import_records<R, FBuild>(
    profile: &Path,
    mut ctx: ImportContext,
    to_write: Vec<R>,
    options: &ImportOptions,
    hooks: &ImportHooks<'_>,
    mut build_entry: FBuild,
) -> Result<(), PlaneError>
where
    FBuild: FnMut(&R) -> (String, WitnessKind, JsonValue),
{
    if options.dry_run {
        if !to_write.is_empty() {
            // Dry runs verify every planned record through the exact replay rule on a copy
            // of Atlas without creating or writing any file.
            preflight_witness_records(&ctx.atlas, &to_write, &mut build_entry)?;
        }
    } else if !to_write.is_empty() {
        ctx.ensure_locked_and_loaded(profile)?;
        let jail = ctx
            .existing_jail
            .as_ref()
            .ok_or_else(|| PlaneError::Io("missing profile jail after lock".into()))?;
        let mut witness = HostedWitness::open(jail, "witness.log")?;
        witness.require_settled()?;
        if witness.head_hash() != ctx.atlas.witness_head_hash {
            return Err(PlaneError::ChainTampered(
                "witness head hash diverged from atlas view before append".into(),
            ));
        }
        // Replay-check the whole planned sequence on a copy of Atlas before writing a byte.
        preflight_witness_records(&ctx.atlas, &to_write, &mut build_entry)?;

        let total_to_write = to_write.len();
        let batch_size = hooks.batch_size.unwrap_or(IMPORT_BATCH_SIZE).max(1);
        let mut written = 0usize;
        let mut rows = to_write.into_iter();
        while written < total_to_write {
            if let Some(limit) = hooks.stop_after_writes
                && written >= limit
            {
                return Err(with_partial_progress(
                    PlaneError::TransportInterrupted(format!(
                        "simulated crash after {written} imported records"
                    )),
                    written,
                    total_to_write,
                    false,
                ));
            }
            let take_n = hooks
                .stop_after_writes
                .map_or(batch_size, |limit| batch_size.min(limit.saturating_sub(written)));
            let mut batch = Vec::with_capacity(take_n);
            for row in rows.by_ref().take(take_n) {
                let (op_id, kind, payload) = build_entry(&row);
                batch.push((
                    op_id,
                    ARCHIVE_IMPORTER_PRINCIPAL.to_owned(),
                    kind,
                    payload,
                ));
            }
            let recs = witness
                .append_batch(&batch)
                .map_err(|e| with_partial_progress(e, written, total_to_write, false))?;
            for wrec in &recs {
                ctx.atlas
                    .apply(wrec)
                    .map_err(|e| with_partial_progress(e, written, total_to_write, false))?;
                written += 1;
            }
            if hooks.stop_after_writes == Some(written) {
                return Err(with_partial_progress(
                    PlaneError::TransportInterrupted(format!(
                        "simulated crash after {written} imported records"
                    )),
                    written,
                    total_to_write,
                    false,
                ));
            }
        }
        ctx.atlas
            .persist(jail, "atlas.view")
            .map_err(|e| with_partial_progress(e, written, total_to_write, true))?;
    } else if let Some(ref jail) = ctx.existing_jail {
        let torn_tail = witness_has_torn_tail(jail)?;
        let stale_view =
            ctx.atlas.applied_seq > 0 && !ctx.atlas.matches_saved_view(jail, "atlas.view");
        if torn_tail || stale_view {
            if torn_tail {
                drop(HostedWitness::open(jail, "witness.log")?);
            }
            if stale_view {
                ctx.atlas.persist(jail, "atlas.view")?;
            }
        }
    }
    drop(ctx.store_lock);
    drop(ctx.server_lock);
    Ok(())
}

/// Read-only importer for real `mcp-agent-mail` archives (`fos-u8ad`).
///
/// Opens archive files strictly read-only (non-blocking, `O_NOFOLLOW`, regular file,
/// 4 MiB cap, one file at a time), validates every header field fail-closed, checks
/// stable-id digest conflicts, and appends imported `MailDeliver` records under the
/// importer principal without advancing recipient inbox delivery sequences.
pub fn import_mail_archive(
    profile: &Path,
    archive: &Path,
    options: &ImportOptions,
) -> Result<JsonValue, PlaneError> {
    import_mail_archive_with(profile, archive, options, &ImportHooks::default())
}

struct ParsedArchiveFile {
    rel_path: String,
    file_digest: String,
    parsed: ParsedLetter,
}

fn import_mail_archive_with(
    profile: &Path,
    archive: &Path,
    options: &ImportOptions,
    hooks: &ImportHooks<'_>,
) -> Result<JsonValue, PlaneError> {
    ProfileJail::validate_root_path(profile)?;
    if let Some(slug) = options.project.as_deref() {
        validate_project_slug(slug)?;
    }

    // Resolve any symlink passed as the archive source argument once at the start.
    let archive_root = canonicalize_source_dir(archive, "archive")?;
    let ArchiveScan {
        entries,
        mut left_out,
        threads_files,
    } = scan_archive(&archive_root, options.project.as_deref())?;
    let mut ctx = open_import_context(profile, &[archive_root.as_path()], options.dry_run)?;

    // Phase A: read and validate one file at a time (bodies are hashed and dropped
    // immediately so memory never grows with body sizes). No profile files are created
    // yet if the profile is new, so refused unreadable runs and `--dry-run` touch nothing.
    let files_seen = entries.len() + left_out.total;
    let mut parsed_files: Vec<ParsedArchiveFile> = Vec::with_capacity(entries.len());
    let mut in_run_seen: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut in_run_conflicts = ConflictTracker::new("letter");

    for entry in entries {
        let raw = match read_stable_archive_file(
            &entry.abs_path,
            &entry.ancestors,
            hooks.after_file_read,
        ) {
            Ok(bytes) => bytes,
            Err((reason, detail)) => {
                left_out.record(entry.rel_path, reason, detail);
                continue;
            }
        };
        let file_digest = blake3_hex(&raw);
        let parsed = match parse_mail_archive_file(&raw, &entry.dir_slug) {
            Ok(letter) => letter,
            Err((reason, detail)) => {
                left_out.record(entry.rel_path, reason, detail);
                continue;
            }
        };
        drop(raw);

        for (_, recipient) in &parsed.recipients {
            let stable_id = imported_mail_stable_id(
                MAIL_ARCHIVE_KIND,
                &parsed.project_slug,
                parsed.archive_message_id,
                recipient,
            );
            if let Some((prev_digest, prev_path)) = in_run_seen.get(&stable_id) {
                if prev_digest != &file_digest {
                    in_run_conflicts.record(
                        &entry.rel_path,
                        &stable_id,
                        format!("archive file `{prev_path}` digest {prev_digest}"),
                        &file_digest,
                    );
                }
            } else {
                in_run_seen.insert(stable_id, (file_digest.clone(), entry.rel_path.clone()));
            }
        }

        parsed_files.push(ParsedArchiveFile {
            rel_path: entry.rel_path,
            file_digest,
            parsed,
        });
    }

    // Refuse internal conflicts or unreadable files before creating a brand-new profile.
    if ctx.existing_jail.is_none() {
        if in_run_conflicts.total > 0 {
            return Err(PlaneError::OperationTaken(in_run_conflicts.summary_error()));
        }
        if !options.skip_unreadable && left_out.total > 0 {
            return Err(PlaneError::InvalidInput(left_out.summary_error()));
        }
        if !options.dry_run && !parsed_files.is_empty() {
            // Take the profile lock FIRST, then plan against what stands in the log.
            ctx.ensure_locked_and_loaded(profile)?;
        }
    }

    // Phase B: plan every row sequentially against what stands in `ctx.atlas`.
    let mut letters = 0usize;
    let mut recipients = 0usize;
    let mut new_count = 0usize;
    let mut already_there = 0usize;
    let mut conflicts = ConflictTracker::new("letter");
    let mut first_date: Option<(u64, String)> = None;
    let mut last_date: Option<(u64, String)> = None;
    let mut seen_in_run: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut to_write: Vec<PendingImportRow> = Vec::new();

    for file in parsed_files {
        let mut file_conflicted = false;
        let mut file_rows = Vec::with_capacity(file.parsed.recipients.len());
        let mut file_already = 0usize;
        for (recipient_kind, recipient) in file.parsed.recipients {
            recipients += 1;
            let stable_id = imported_mail_stable_id(
                MAIL_ARCHIVE_KIND,
                &file.parsed.project_slug,
                file.parsed.archive_message_id,
                &recipient,
            );
            if let Some(existing) = ctx.atlas.mail.get(&stable_id) {
                match existing.imported.as_ref() {
                    Some(origin) if origin.file_digest == file.file_digest => {
                        file_already += 1;
                        continue;
                    }
                    Some(origin) => {
                        conflicts.record(
                            &file.rel_path,
                            &stable_id,
                            format!("existing digest {}", origin.file_digest),
                            &file.file_digest,
                        );
                        file_conflicted = true;
                        continue;
                    }
                    None => {
                        conflicts.record(
                            &file.rel_path,
                            &stable_id,
                            "existing record has no imported file digest".into(),
                            &file.file_digest,
                        );
                        file_conflicted = true;
                        continue;
                    }
                }
            }
            if let Some((prev_digest, prev_path)) = seen_in_run.get(&stable_id) {
                if prev_digest == &file.file_digest {
                    file_already += 1;
                    continue;
                }
                conflicts.record(
                    &file.rel_path,
                    &stable_id,
                    format!("archive file `{prev_path}` digest {prev_digest}"),
                    &file.file_digest,
                );
                file_conflicted = true;
                continue;
            }
            let op_id = format!("op-{stable_id}");
            match ctx.atlas.can_import_mail(&stable_id, &op_id, &recipient) {
                Ok(()) => {}
                Err(PlaneError::OperationTaken(msg)) => {
                    conflicts.record(&file.rel_path, &stable_id, msg, &file.file_digest);
                    file_conflicted = true;
                    continue;
                }
                Err(e) => return Err(e),
            }
            seen_in_run.insert(
                stable_id.clone(),
                (file.file_digest.clone(), file.rel_path.clone()),
            );
            file_rows.push(PendingImportRow {
                stable_id,
                project_slug: file.parsed.project_slug.clone(),
                archive_message_id: file.parsed.archive_message_id,
                created: file.parsed.created.clone(),
                rel_path: file.rel_path.clone(),
                file_digest: file.file_digest.clone(),
                claimed_sender: file.parsed.claimed_sender.clone(),
                recipient,
                recipient_kind,
                subject: file.parsed.subject.clone(),
                body_digest: file.parsed.body_digest.clone(),
                thread_id: file.parsed.thread_id.clone(),
                topic: file.parsed.topic.clone(),
                importance: file.parsed.importance.clone(),
                ack_required: file.parsed.ack_required,
            });
        }
        already_there += file_already;
        if !file_conflicted {
            letters += 1;
            new_count += file_rows.len();
            to_write.extend(file_rows);
            if first_date
                .as_ref()
                .is_none_or(|(us, _)| file.parsed.created_us < *us)
            {
                first_date = Some((file.parsed.created_us, file.parsed.created.clone()));
            }
            if last_date
                .as_ref()
                .is_none_or(|(us, _)| file.parsed.created_us > *us)
            {
                last_date = Some((file.parsed.created_us, file.parsed.created));
            }
        }
    }

    if conflicts.total > 0 {
        return Err(PlaneError::OperationTaken(conflicts.summary_error()));
    }

    if !options.skip_unreadable && left_out.total > 0 {
        return Err(PlaneError::InvalidInput(left_out.summary_error()));
    }

    commit_import_records(profile, ctx, to_write, options, hooks, |row| {
        let op_id = format!("op-{}", row.stable_id);
        let payload = JsonValue::obj(vec![
            ("message_id", JsonValue::str_val(&row.stable_id)),
            ("recipient", JsonValue::str_val(&row.recipient)),
            ("idempotency_key", JsonValue::str_val(&row.stable_id)),
            ("subject", JsonValue::str_val(&row.subject)),
            ("body_digest", JsonValue::str_val(&row.body_digest)),
            (
                "imported",
                JsonValue::obj(vec![
                    ("archive_kind", JsonValue::str_val(MAIL_ARCHIVE_KIND)),
                    ("project_slug", JsonValue::str_val(&row.project_slug)),
                    (
                        "archive_message_id",
                        JsonValue::Int(row.archive_message_id),
                    ),
                    ("created", JsonValue::str_val(&row.created)),
                    ("path", JsonValue::str_val(&row.rel_path)),
                    ("file_digest", JsonValue::str_val(&row.file_digest)),
                    ("claimed_sender", JsonValue::str_val(&row.claimed_sender)),
                    ("recipient_kind", JsonValue::str_val(row.recipient_kind)),
                    (
                        "thread_id",
                        row.thread_id
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    (
                        "topic",
                        row.topic
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    ("importance", JsonValue::str_val(&row.importance)),
                    ("ack_required", JsonValue::Bool(row.ack_required)),
                ]),
            ),
        ]);
        (op_id, WitnessKind::MailDeliver, payload)
    })?;

    Ok(JsonValue::obj(vec![
        ("archive_kind", JsonValue::str_val(MAIL_ARCHIVE_KIND)),
        ("files_seen", JsonValue::Int(files_seen as i64)),
        ("letters", JsonValue::Int(letters as i64)),
        ("recipients", JsonValue::Int(recipients as i64)),
        ("new", JsonValue::Int(new_count as i64)),
        ("already_there", JsonValue::Int(already_there as i64)),
        ("threads_files", JsonValue::Int(threads_files as i64)),
        ("left_out", left_out.to_json()),
        (
            "first_date",
            first_date
                .as_ref()
                .map_or(JsonValue::Null, |(_, s)| JsonValue::str_val(s)),
        ),
        (
            "last_date",
            last_date
                .as_ref()
                .map_or(JsonValue::Null, |(_, s)| JsonValue::str_val(s)),
        ),
        ("not_imported", not_imported_json()),
    ]))
}

// ---------------------------------------------------------------------------
// Read-only session transcript importer (Claude Code and Codex JSONL)
// ---------------------------------------------------------------------------

struct TranscriptEntry {
    rel_path: String,
    abs_path: PathBuf,
    ancestors: Arc<[DirIdentity]>,
    scan_len: u64,
}

struct TranscriptScan {
    entries: Vec<TranscriptEntry>,
    left_out: LeftOutTracker,
}

#[derive(Default)]
struct TranscriptLineMeta {
    duplicate_key: Option<String>,
    line_type: Option<String>,
    bad_line_type: bool,
    record_type: Option<String>,
    bad_record_type: bool,
    has_claude_session_id: bool,
    session_id: Option<String>,
    snake_session_id: Option<String>,
    top_id: Option<String>,
    top_id_too_long: bool,
    top_id_invalid: bool,
    top_id_bad_type: bool,
    too_long_id: Option<&'static str>,
    invalid_id: Option<&'static str>,
    bad_type_id: Option<&'static str>,
    timestamp: Option<String>,
    bad_timestamp: bool,
    is_sidechain: Option<bool>,
    bad_is_sidechain: bool,
    agent_id: Option<String>,
    payload_id: Option<String>,
    payload_id_too_long: bool,
    payload_id_invalid: bool,
    payload_id_bad_type: bool,
    payload_session_id: Option<String>,
    payload_session_id_bad_type: bool,
    payload_timestamp: Option<String>,
    payload_bad_timestamp: bool,
    has_codex_originator: bool,
    snapshot_timestamp: Option<String>,
    snapshot_bad_timestamp: bool,
}

struct ParsedTranscript {
    program: &'static str,
    session_id: String,
    first_time: Option<(u64, String)>,
    last_time: Option<(u64, String)>,
    line_counts: BTreeMap<String, u64>,
    bytes: u64,
    file_digest: String,
    unfinished_last_line_bytes: u64,
    had_several_ids: bool,
    prefix_digests: BTreeMap<u64, String>,
}

struct TranscriptReadError {
    reason: UnreadableReason,
    detail: String,
    had_several_ids: bool,
}

impl TranscriptReadError {
    fn new(reason: UnreadableReason, detail: String, had_several_ids: bool) -> Self {
        Self {
            reason,
            detail,
            had_several_ids,
        }
    }
}

struct PendingTranscriptRow {
    record_id: String,
    program: &'static str,
    session_id: String,
    first_time: Option<String>,
    last_time: Option<String>,
    line_counts: BTreeMap<String, u64>,
    bytes: u64,
    file_digest: String,
    previous: Option<TranscriptPrevious>,
}

enum SmallString {
    Value(String),
    TooLong,
    InvalidSurrogate,
}

impl SmallString {
    fn into_value(self) -> Option<String> {
        match self {
            Self::Value(s) => Some(s),
            Self::TooLong | Self::InvalidSurrogate => None,
        }
    }
}

#[derive(Clone, Copy)]
enum ScanContainer {
    Array,
    Object,
}

/// Zero-allocation RFC 8259 JSON line scanner for transcript metadata.
/// Validates every byte of the JSON object while skipping prompts, answers,
/// tool inputs/outputs, and folder paths without ever copying them.
struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn expect_byte(&mut self, want: u8) -> Result<(), String> {
        self.skip_ws();
        match self.next() {
            Some(b) if b == want => Ok(()),
            _ => Err(format!("expected '{}' at byte {}", want as char, self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val = 0u16;
        for _ in 0..4 {
            let b = self.next().ok_or_else(|| "truncated \\u escape".to_owned())?;
            let nib = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(format!("invalid hex in \\u escape at byte {}", self.pos)),
            };
            val = (val << 4) | nib;
        }
        Ok(val)
    }

    /// Validate a JSON string without allocating. Accepts any 4-hex `\uXXXX` inside
    /// skipped text values so JS/Node lone surrogates in ignored tool outputs do not break.
    fn skip_string(&mut self) -> Result<(), String> {
        if self.next() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(()),
                b'\\' => match self.next() {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {}
                    Some(b'u') => {
                        let _ = self.parse_hex4()?;
                    }
                    _ => return Err(format!("invalid string escape at byte {}", self.pos)),
                },
                c if c < 0x20 => {
                    return Err(format!("unescaped control byte 0x{c:02x} at {}", self.pos));
                }
                _ => {}
            }
        }
        Err("unterminated JSON string".into())
    }

    /// Parse a short metadata string strictly; if longer than `max_len`, finishes
    /// validating the string without allocating further and returns `SmallString::TooLong`.
    fn parse_small_string(&mut self, max_len: usize) -> Result<SmallString, String> {
        self.skip_ws();
        if self.next() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        let mut out = SmallString::Value(String::new());
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or_else(|| "truncated escape".to_owned())?;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\x08',
                        b'f' => '\x0c',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let code = u32::from(self.parse_hex4()?);
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                    self.pos += 2;
                                    let low = u32::from(self.parse_hex4()?);
                                    if !(0xDC00..=0xDFFF).contains(&low) {
                                        return Err("invalid UTF-16 low surrogate".into());
                                    }
                                    let cp = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                    char::from_u32(cp)
                                        .ok_or_else(|| "invalid unicode scalar".to_owned())?
                                } else {
                                    if matches!(out, SmallString::Value(_)) {
                                        out = SmallString::InvalidSurrogate;
                                    }
                                    continue;
                                }
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                if matches!(out, SmallString::Value(_)) {
                                    out = SmallString::InvalidSurrogate;
                                }
                                continue;
                            } else {
                                char::from_u32(code)
                                    .ok_or_else(|| "invalid unicode scalar".to_owned())?
                            }
                        }
                        _ => return Err(format!("invalid escape at byte {}", self.pos)),
                    };
                    if let SmallString::Value(buf) = &mut out {
                        if buf.len() + ch.len_utf8() <= max_len {
                            buf.push(ch);
                        } else {
                            out = SmallString::TooLong;
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(format!("unescaped control byte 0x{c:02x} at {}", self.pos));
                }
                _ => {
                    let start = self.pos - 1;
                    while let Some(nb) = self.peek() {
                        if nb == b'"' || nb == b'\\' || nb < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    if let SmallString::Value(buf) = &mut out {
                        if buf.len() + slice.len() <= max_len {
                            buf.push_str(slice);
                        } else {
                            out = SmallString::TooLong;
                        }
                    }
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn skip_number(&mut self) -> Result<(), String> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at byte {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid fractional JSON number at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent in JSON number at byte {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    /// Iteratively skip and validate any RFC 8259 JSON value without recursion or allocation.
    fn skip_value(&mut self) -> Result<(), String> {
        let mut stack: Vec<ScanContainer> = Vec::new();
        loop {
            self.skip_ws();
            let b = self
                .peek()
                .ok_or_else(|| "unexpected end of JSON value".to_owned())?;
            match b {
                b'n' => self.expect_lit(b"null")?,
                b't' => self.expect_lit(b"true")?,
                b'f' => self.expect_lit(b"false")?,
                b'"' => self.skip_string()?,
                b'-' | b'0'..=b'9' => self.skip_number()?,
                b'[' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                    } else {
                        if stack.len() >= MAX_JSON_SCAN_DEPTH {
                            return Err("JSON nesting depth exceeded".into());
                        }
                        stack.push(ScanContainer::Array);
                        continue;
                    }
                }
                b'{' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                    } else {
                        if stack.len() >= MAX_JSON_SCAN_DEPTH {
                            return Err("JSON nesting depth exceeded".into());
                        }
                        stack.push(ScanContainer::Object);
                        // Consume the first key + colon immediately, then loop to parse its value.
                        self.skip_string()?;
                        self.expect_byte(b':')?;
                        continue;
                    }
                }
                other => {
                    return Err(format!("unexpected JSON byte 0x{other:02x} at {}", self.pos));
                }
            }

            // A value just completed; advance enclosing containers.
            while let Some(top) = stack.last_mut() {
                self.skip_ws();
                match top {
                    ScanContainer::Array => match self.next() {
                        Some(b',') => break,
                        Some(b']') => {
                            stack.pop();
                        }
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
                    },
                    ScanContainer::Object => match self.next() {
                        Some(b',') => {
                            self.skip_ws();
                            self.skip_string()?;
                            self.expect_byte(b':')?;
                            break;
                        }
                        Some(b'}') => {
                            stack.pop();
                        }
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
                    },
                }
            }
            if stack.is_empty() {
                return Ok(());
            }
        }
    }

    fn scan_object_fields<F>(
        &mut self,
        dup_key: &mut Option<String>,
        mut on_field: F,
    ) -> Result<(), String>
    where
        F: FnMut(Option<&str>, &mut Self, &mut Option<String>) -> Result<(), String>,
    {
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();
        loop {
            let key = self.parse_small_string(64)?.into_value();
            if let Some(ref k) = key
                && seen_keys.contains(k.as_str())
                && dup_key.is_none()
            {
                *dup_key = Some(k.clone());
            }
            self.expect_byte(b':')?;
            self.skip_ws();
            on_field(key.as_deref(), self, dup_key)?;
            if let Some(k) = key {
                seen_keys.insert(k);
            }
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(()),
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

fn scan_transcript_line(line: &str) -> Result<TranscriptLineMeta, String> {
    let mut scanner = JsonScanner::new(line);
    let mut meta = TranscriptLineMeta::default();
    let mut dup_key: Option<String> = None;
    scanner.scan_object_fields(&mut dup_key, |key, sc, dup| {
        match key {
            Some("type") => {
                if sc.peek() == Some(b'"') {
                    match sc.parse_small_string(64)? {
                        SmallString::Value(s) => meta.line_type = Some(s),
                        SmallString::TooLong | SmallString::InvalidSurrogate => {
                            meta.bad_line_type = true;
                        }
                    }
                } else {
                    meta.bad_line_type = true;
                    sc.skip_value()?;
                }
            }
            Some("record_type") => {
                if sc.peek() == Some(b'"') {
                    match sc.parse_small_string(64)? {
                        SmallString::Value(s) => meta.record_type = Some(s),
                        SmallString::TooLong | SmallString::InvalidSurrogate => {
                            meta.bad_record_type = true;
                        }
                    }
                } else {
                    meta.bad_record_type = true;
                    sc.skip_value()?;
                }
            }
            Some("sessionId") => {
                meta.has_claude_session_id = true;
                if sc.peek() == Some(b'"') {
                    match sc.parse_small_string(MAX_TRANSCRIPT_SESSION_ID_BYTES)? {
                        SmallString::Value(s) => meta.session_id = Some(s),
                        SmallString::TooLong => {
                            meta.too_long_id.get_or_insert("sessionId");
                        }
                        SmallString::InvalidSurrogate => {
                            meta.invalid_id.get_or_insert("sessionId");
                        }
                    }
                } else {
                    meta.bad_type_id.get_or_insert("sessionId");
                    sc.skip_value()?;
                }
            }
            Some("session_id") => {
                if sc.peek() == Some(b'"') {
                    match sc.parse_small_string(MAX_TRANSCRIPT_SESSION_ID_BYTES)? {
                        SmallString::Value(s) => meta.snake_session_id = Some(s),
                        SmallString::TooLong => {
                            meta.too_long_id.get_or_insert("session_id");
                        }
                        SmallString::InvalidSurrogate => {
                            meta.invalid_id.get_or_insert("session_id");
                        }
                    }
                } else {
                    meta.bad_type_id.get_or_insert("session_id");
                    sc.skip_value()?;
                }
            }
            Some("id") => {
                if sc.peek() == Some(b'"') {
                    match sc.parse_small_string(MAX_TRANSCRIPT_SESSION_ID_BYTES)? {
                        SmallString::Value(s) => meta.top_id = Some(s),
                        SmallString::TooLong => meta.top_id_too_long = true,
                        SmallString::InvalidSurrogate => meta.top_id_invalid = true,
                    }
                } else {
                    meta.top_id_bad_type = true;
                    sc.skip_value()?;
                }
            }
            Some("timestamp") => match sc.peek() {
                Some(b'"') => match sc.parse_small_string(64)? {
                    SmallString::Value(ts) => meta.timestamp = Some(ts),
                    SmallString::TooLong | SmallString::InvalidSurrogate => {
                        meta.bad_timestamp = true;
                    }
                },
                Some(b'n') => sc.expect_lit(b"null")?,
                _ => {
                    meta.bad_timestamp = true;
                    sc.skip_value()?;
                }
            },
            Some("isSidechain") => match sc.peek() {
                Some(b't') => {
                    sc.expect_lit(b"true")?;
                    meta.is_sidechain = Some(true);
                }
                Some(b'f') => {
                    sc.expect_lit(b"false")?;
                    meta.is_sidechain = Some(false);
                }
                _ => {
                    meta.bad_is_sidechain = true;
                    sc.skip_value()?;
                }
            },
            Some("agentId") => {
                if sc.peek() == Some(b'"') {
                    match sc.parse_small_string(MAX_TRANSCRIPT_AGENT_ID_BYTES)? {
                        SmallString::Value(s) => meta.agent_id = Some(s),
                        SmallString::TooLong => {
                            meta.too_long_id.get_or_insert("agentId");
                        }
                        SmallString::InvalidSurrogate => {
                            meta.invalid_id.get_or_insert("agentId");
                        }
                    }
                } else {
                    meta.bad_type_id.get_or_insert("agentId");
                    sc.skip_value()?;
                }
            }
            Some("payload") if sc.peek() == Some(b'{') => {
                sc.scan_object_fields(dup, |pkey, psc, _| {
                    match pkey {
                        Some("id") => {
                            if psc.peek() == Some(b'"') {
                                match psc.parse_small_string(MAX_TRANSCRIPT_SESSION_ID_BYTES)? {
                                    SmallString::Value(s) => meta.payload_id = Some(s),
                                    SmallString::TooLong => meta.payload_id_too_long = true,
                                    SmallString::InvalidSurrogate => meta.payload_id_invalid = true,
                                }
                            } else {
                                meta.payload_id_bad_type = true;
                                psc.skip_value()?;
                            }
                        }
                        Some("session_id") => {
                            if psc.peek() == Some(b'"') {
                                match psc.parse_small_string(MAX_TRANSCRIPT_SESSION_ID_BYTES)? {
                                    SmallString::Value(s) => meta.payload_session_id = Some(s),
                                    SmallString::TooLong => {
                                        meta.too_long_id.get_or_insert("payload.session_id");
                                    }
                                    SmallString::InvalidSurrogate => {
                                        meta.invalid_id.get_or_insert("payload.session_id");
                                    }
                                }
                            } else {
                                meta.payload_session_id_bad_type = true;
                                psc.skip_value()?;
                            }
                        }
                        Some("timestamp") => match psc.peek() {
                            Some(b'"') => match psc.parse_small_string(64)? {
                                SmallString::Value(ts) => meta.payload_timestamp = Some(ts),
                                SmallString::TooLong | SmallString::InvalidSurrogate => {
                                    meta.payload_bad_timestamp = true;
                                }
                            },
                            Some(b'n') => psc.expect_lit(b"null")?,
                            _ => {
                                meta.payload_bad_timestamp = true;
                                psc.skip_value()?;
                            }
                        },
                        Some("originator") => {
                            meta.has_codex_originator = true;
                            psc.skip_value()?;
                        }
                        _ => psc.skip_value()?,
                    }
                    Ok(())
                })?;
            }
            Some("snapshot") if sc.peek() == Some(b'{') => {
                sc.scan_object_fields(dup, |skey, ssc, _| {
                    match skey {
                        Some("timestamp") => match ssc.peek() {
                            Some(b'"') => match ssc.parse_small_string(64)? {
                                SmallString::Value(ts) => meta.snapshot_timestamp = Some(ts),
                                SmallString::TooLong | SmallString::InvalidSurrogate => {
                                    meta.snapshot_bad_timestamp = true;
                                }
                            },
                            Some(b'n') => ssc.expect_lit(b"null")?,
                            _ => {
                                meta.snapshot_bad_timestamp = true;
                                ssc.skip_value()?;
                            }
                        },
                        _ => ssc.skip_value()?,
                    }
                    Ok(())
                })?;
            }
            _ => sc.skip_value()?,
        }
        Ok(())
    })?;
    meta.duplicate_key = dup_key;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return Err(format!("trailing bytes after JSON object at {}", scanner.pos));
    }
    Ok(meta)
}

fn is_claude_line_type(t: &str) -> bool {
    matches!(
        t,
        "user"
            | "assistant"
            | "system"
            | "progress"
            | "summary"
            | "file-history-snapshot"
            | "queue-operation"
            | "result"
            | "pr-link"
            | "custom-title"
            | "agent-name"
            | "last-prompt"
            | "permission-mode"
            | "attachment"
    )
}

fn is_codex_line_type(t: &str) -> bool {
    matches!(
        t,
        "session_meta"
            | "response_item"
            | "event_msg"
            | "turn_context"
            | "compacted"
            | "message"
            | "reasoning"
            | "function_call"
            | "function_call_output"
            | "custom_tool_call"
            | "custom_tool_call_output"
            | "local_shell_call"
    )
}

#[derive(Default)]
struct TranscriptParseState {
    lines: usize,
    saw_claude: bool,
    saw_codex: bool,
    claude_session_ids: BTreeSet<String>,
    snake_session_ids: BTreeSet<String>,
    claude_sidechain_agents: BTreeSet<String>,
    saw_sidechain_true: bool,
    saw_sidechain_false: bool,
    codex_session_ids: BTreeSet<String>,
    pending_codex_payload_sids: BTreeSet<String>,
    pending_codex_payload_bad_type: bool,
    first_time: Option<(u64, String)>,
    last_time: Option<(u64, String)>,
    line_counts: BTreeMap<String, u64>,
}

impl TranscriptParseState {
    fn has_several_ids(&self) -> bool {
        let claude_n = self.claude_session_ids.union(&self.snake_session_ids).count();
        let codex_n = self.codex_session_ids.union(&self.snake_session_ids).count();
        (self.saw_claude && claude_n > 1)
            || (self.saw_codex && codex_n > 1)
            || (!self.saw_claude && !self.saw_codex && self.snake_session_ids.len() > 1)
            || self.claude_sidechain_agents.len() > 1
            || (self.saw_sidechain_true
                && self.saw_sidechain_false
                && !self.claude_sidechain_agents.is_empty())
    }

    fn record_time(&mut self, ts: &str) -> Result<(), (UnreadableReason, String)> {
        let us = micros(ts).ok_or_else(|| {
            (
                UnreadableReason::InvalidCreated,
                format!("invalid RFC 3339 UTC timestamp `{ts}`"),
            )
        })?;
        if self.first_time.as_ref().is_none_or(|(min, _)| us < *min) {
            self.first_time = Some((us, ts.to_owned()));
        }
        if self.last_time.as_ref().is_none_or(|(max, _)| us > *max) {
            self.last_time = Some((us, ts.to_owned()));
        }
        Ok(())
    }

    fn add_prefix_target(
        known_prev_bytes: &BTreeMap<(String, String), BTreeSet<u64>>,
        target_bytes: &mut BTreeSet<u64>,
        prev_whole: u64,
        program: &str,
        sid: &str,
    ) {
        if let Some(targets) = known_prev_bytes.get(&(program.to_owned(), sid.to_owned())) {
            for &t in targets {
                if t > prev_whole {
                    target_bytes.insert(t);
                }
            }
        }
    }

    fn push(
        &mut self,
        meta: TranscriptLineMeta,
        known_prev_bytes: &BTreeMap<(String, String), BTreeSet<u64>>,
        target_bytes: &mut BTreeSet<u64>,
        prev_whole: u64,
    ) -> Result<(), (UnreadableReason, String)> {
        let line_idx = self.lines;
        self.lines += 1;

        if let Some(ref key) = meta.duplicate_key {
            return Err((
                UnreadableReason::InvalidJson,
                format!("duplicate JSON key `{key}` in transcript line"),
            ));
        }
        if meta.bad_line_type {
            return Err((
                UnreadableReason::InvalidField,
                "transcript line `type` must be a valid short string".into(),
            ));
        }
        if meta.bad_record_type {
            return Err((
                UnreadableReason::InvalidField,
                "transcript line `record_type` must be a valid short string".into(),
            ));
        }
        if meta.bad_timestamp {
            return Err((
                UnreadableReason::InvalidCreated,
                "timestamp field is not a valid RFC 3339 string".into(),
            ));
        }
        if let Some(field) = meta.too_long_id {
            return Err((
                UnreadableReason::InvalidField,
                format!("transcript `{field}` exceeds maximum length"),
            ));
        }
        if let Some(field) = meta.invalid_id {
            return Err((
                UnreadableReason::InvalidField,
                format!("transcript `{field}` contains invalid unicode"),
            ));
        }
        if let Some(field) = meta.bad_type_id {
            return Err((
                UnreadableReason::InvalidField,
                format!("transcript `{field}` must be a string"),
            ));
        }
        if meta.bad_is_sidechain {
            return Err((
                UnreadableReason::InvalidField,
                "transcript `isSidechain` must be a boolean".into(),
            ));
        }

        let is_legacy_codex_header = line_idx == 0
            && meta.line_type.is_none()
            && meta.record_type.is_none()
            && (meta.top_id.is_some()
                || meta.top_id_too_long
                || meta.top_id_invalid
                || meta.top_id_bad_type)
            && meta.timestamp.is_some()
            && !meta.has_claude_session_id;

        if meta.has_claude_session_id {
            self.saw_claude = true;
        }
        if meta.has_codex_originator || is_legacy_codex_header || meta.record_type.is_some() {
            self.saw_codex = true;
        }
        if let Some(ref lt) = meta.line_type {
            if is_claude_line_type(lt) {
                self.saw_claude = true;
            } else if is_codex_line_type(lt) {
                self.saw_codex = true;
            }
        }
        if self.saw_claude && self.saw_codex {
            return Err((
                UnreadableReason::InvalidField,
                "mixed claude-code and codex lines in one transcript".into(),
            ));
        }

        if self.saw_codex {
            if self.pending_codex_payload_bad_type {
                return Err((
                    UnreadableReason::InvalidField,
                    "codex payload.session_id must be a string".into(),
                ));
            }
            for sid in std::mem::take(&mut self.pending_codex_payload_sids) {
                if self.codex_session_ids.insert(sid.clone()) {
                    Self::add_prefix_target(
                        known_prev_bytes,
                        target_bytes,
                        prev_whole,
                        "codex",
                        &sid,
                    );
                }
            }
        }

        let kind = if let Some(lt) = meta.line_type.as_deref() {
            if !is_valid_line_type(lt) {
                return Err((
                    UnreadableReason::InvalidField,
                    format!("invalid transcript line type `{lt}`"),
                ));
            }
            lt.to_owned()
        } else if let Some(rt) = meta.record_type.as_deref() {
            if !is_valid_line_type(rt) {
                return Err((
                    UnreadableReason::InvalidField,
                    format!("invalid transcript record_type `{rt}`"),
                ));
            }
            rt.to_owned()
        } else if is_legacy_codex_header {
            "session_meta".to_owned()
        } else {
            return Err((
                UnreadableReason::InvalidField,
                "transcript line missing `type`".into(),
            ));
        };
        *self.line_counts.entry(kind.clone()).or_insert(0) += 1;

        // Validate every present timestamp field independently (never skipping
        // `payload.timestamp` or `snapshot.timestamp` when top-level `timestamp` exists).
        if let Some(ref ts) = meta.timestamp {
            self.record_time(ts)?;
        }
        if kind == "session_meta" {
            if meta.payload_bad_timestamp {
                return Err((
                    UnreadableReason::InvalidCreated,
                    "session_meta payload.timestamp is not a valid RFC 3339 string".into(),
                ));
            }
            if let Some(ref ts) = meta.payload_timestamp {
                self.record_time(ts)?;
            }
        }
        if kind == "file-history-snapshot" {
            if meta.snapshot_bad_timestamp {
                return Err((
                    UnreadableReason::InvalidCreated,
                    "file-history-snapshot snapshot.timestamp is not a valid RFC 3339 string"
                        .into(),
                ));
            }
            if let Some(ref ts) = meta.snapshot_timestamp {
                self.record_time(ts)?;
            }
        }

        if let Some(sid) = meta.session_id {
            if !is_valid_transcript_session_id(&sid) {
                return Err((
                    UnreadableReason::InvalidField,
                    "invalid `sessionId` value in transcript".into(),
                ));
            }
            if self.claude_session_ids.insert(sid.clone()) {
                Self::add_prefix_target(
                    known_prev_bytes,
                    target_bytes,
                    prev_whole,
                    "claude-code",
                    &sid,
                );
                for aid in &self.claude_sidechain_agents {
                    let combined = format!("{sid}:agent:{aid}");
                    if is_valid_transcript_session_id(&combined) {
                        Self::add_prefix_target(
                            known_prev_bytes,
                            target_bytes,
                            prev_whole,
                            "claude-code",
                            &combined,
                        );
                    }
                }
            }
        }

        if let Some(sid) = meta.snake_session_id {
            if !is_valid_transcript_session_id(&sid) {
                return Err((
                    UnreadableReason::InvalidField,
                    "invalid `session_id` value in transcript".into(),
                ));
            }
            if self.snake_session_ids.insert(sid.clone()) {
                if !self.saw_codex {
                    Self::add_prefix_target(
                        known_prev_bytes,
                        target_bytes,
                        prev_whole,
                        "claude-code",
                        &sid,
                    );
                    for aid in &self.claude_sidechain_agents {
                        let combined = format!("{sid}:agent:{aid}");
                        if is_valid_transcript_session_id(&combined) {
                            Self::add_prefix_target(
                                known_prev_bytes,
                                target_bytes,
                                prev_whole,
                                "claude-code",
                                &combined,
                            );
                        }
                    }
                }
                if !self.saw_claude {
                    Self::add_prefix_target(
                        known_prev_bytes,
                        target_bytes,
                        prev_whole,
                        "codex",
                        &sid,
                    );
                }
            }
        }

        if !self.saw_codex {
            if let Some(sidechain) = meta.is_sidechain {
                if sidechain {
                    self.saw_sidechain_true = true;
                } else {
                    self.saw_sidechain_false = true;
                }
            }
            if let Some(aid) = meta.agent_id {
                if aid.len() > MAX_TRANSCRIPT_AGENT_ID_BYTES || !is_valid_transcript_session_id(&aid)
                {
                    return Err((
                        UnreadableReason::InvalidField,
                        "invalid `agentId` value in transcript".into(),
                    ));
                }
                if meta.is_sidechain == Some(true)
                    && self.claude_sidechain_agents.insert(aid.clone())
                {
                    for base in self.claude_session_ids.union(&self.snake_session_ids) {
                        let combined = format!("{base}:agent:{aid}");
                        if is_valid_transcript_session_id(&combined) {
                            Self::add_prefix_target(
                                known_prev_bytes,
                                target_bytes,
                                prev_whole,
                                "claude-code",
                                &combined,
                            );
                        }
                    }
                }
            }
        }

        if kind == "session_meta" {
            if meta.payload_id_too_long || meta.top_id_too_long {
                return Err((
                    UnreadableReason::InvalidField,
                    "codex session_meta id exceeds maximum length".into(),
                ));
            }
            if meta.payload_id_invalid || meta.top_id_invalid {
                return Err((
                    UnreadableReason::InvalidField,
                    "codex session_meta id contains invalid unicode".into(),
                ));
            }
            if meta.payload_id_bad_type || meta.top_id_bad_type {
                return Err((
                    UnreadableReason::InvalidField,
                    "codex session_meta id must be a string".into(),
                ));
            }
            if meta.payload_session_id_bad_type {
                return Err((
                    UnreadableReason::InvalidField,
                    "codex payload.session_id must be a string".into(),
                ));
            }
            for sid in [meta.payload_id, meta.payload_session_id, meta.top_id]
                .into_iter()
                .flatten()
            {
                if !is_valid_transcript_session_id(&sid) {
                    return Err((
                        UnreadableReason::InvalidField,
                        "invalid codex session_meta id".into(),
                    ));
                }
                if self.codex_session_ids.insert(sid.clone()) {
                    Self::add_prefix_target(
                        known_prev_bytes,
                        target_bytes,
                        prev_whole,
                        "codex",
                        &sid,
                    );
                }
            }
        } else {
            if meta.payload_session_id_bad_type {
                if self.saw_codex {
                    return Err((
                        UnreadableReason::InvalidField,
                        "codex payload.session_id must be a string".into(),
                    ));
                }
                if !self.saw_claude {
                    self.pending_codex_payload_bad_type = true;
                }
            }
            if let Some(sid) = meta.payload_session_id {
                if self.saw_codex {
                    if !is_valid_transcript_session_id(&sid) {
                        return Err((
                            UnreadableReason::InvalidField,
                            "invalid codex payload.session_id".into(),
                        ));
                    }
                    if self.codex_session_ids.insert(sid.clone()) {
                        Self::add_prefix_target(
                            known_prev_bytes,
                            target_bytes,
                            prev_whole,
                            "codex",
                            &sid,
                        );
                    }
                } else if !self.saw_claude {
                    if !is_valid_transcript_session_id(&sid) {
                        return Err((
                            UnreadableReason::InvalidField,
                            "invalid payload.session_id value in transcript".into(),
                        ));
                    }
                    if self.pending_codex_payload_sids.insert(sid.clone()) {
                        Self::add_prefix_target(
                            known_prev_bytes,
                            target_bytes,
                            prev_whole,
                            "codex",
                            &sid,
                        );
                    }
                }
            }
        }

        Ok(())
    }

    fn finish(
        mut self,
        file_stem: &str,
        bytes: u64,
        file_digest: String,
        unfinished_last_line_bytes: u64,
        prefix_digests: BTreeMap<u64, String>,
    ) -> Result<ParsedTranscript, TranscriptReadError> {
        let had_several_ids = self.has_several_ids();
        if self.lines == 0 || self.line_counts.is_empty() {
            return Err(TranscriptReadError::new(
                UnreadableReason::InvalidJson,
                "transcript has no complete JSONL lines".into(),
                had_several_ids,
            ));
        }
        let (program, session_id) = if self.saw_claude {
            self.claude_session_ids.extend(self.snake_session_ids);
            let base = match self.claude_session_ids.len() {
                0 => {
                    return Err(TranscriptReadError::new(
                        UnreadableReason::InvalidField,
                        "claude-code transcript missing `sessionId`".into(),
                        had_several_ids,
                    ));
                }
                1 => self
                    .claude_session_ids
                    .into_iter()
                    .next()
                    .expect("length checked"),
                _ => {
                    if self.claude_session_ids.contains(file_stem) {
                        file_stem.to_owned()
                    } else {
                        return Err(TranscriptReadError::new(
                            UnreadableReason::InvalidField,
                            format!(
                                "multiple claude-code sessionId values in transcript and none matches filename `{file_stem}`"
                            ),
                            true,
                        ));
                    }
                }
            };
            if self.saw_sidechain_true && self.saw_sidechain_false {
                return Err(TranscriptReadError::new(
                    UnreadableReason::InvalidField,
                    "claude-code transcript mixes sidechain and non-sidechain lines".into(),
                    had_several_ids,
                ));
            }
            let sid = if self.saw_sidechain_true && !self.claude_sidechain_agents.is_empty() {
                let aid = match self.claude_sidechain_agents.len() {
                    1 => self
                        .claude_sidechain_agents
                        .into_iter()
                        .next()
                        .expect("length checked"),
                    _ => {
                        let matched = self
                            .claude_sidechain_agents
                            .get(file_stem)
                            .or_else(|| {
                                file_stem
                                    .strip_prefix("agent-")
                                    .and_then(|s| self.claude_sidechain_agents.get(s))
                            })
                            .cloned();
                        match matched {
                            Some(id) => id,
                            None => {
                                return Err(TranscriptReadError::new(
                                    UnreadableReason::InvalidField,
                                    format!(
                                        "multiple claude-code sidechain agentId values in transcript and none matches filename `{file_stem}`"
                                    ),
                                    true,
                                ));
                            }
                        }
                    }
                };
                let combined = format!("{base}:agent:{aid}");
                if is_valid_transcript_session_id(&combined) {
                    combined
                } else {
                    return Err(TranscriptReadError::new(
                        UnreadableReason::InvalidField,
                        "combined sidechain sessionId exceeds length limit".into(),
                        had_several_ids,
                    ));
                }
            } else {
                base
            };
            ("claude-code", sid)
        } else if self.saw_codex {
            self.codex_session_ids.extend(self.snake_session_ids);
            let sid = match self.codex_session_ids.len() {
                0 => {
                    return Err(TranscriptReadError::new(
                        UnreadableReason::InvalidField,
                        "codex transcript missing session id in `session_meta`".into(),
                        had_several_ids,
                    ));
                }
                1 => self
                    .codex_session_ids
                    .into_iter()
                    .next()
                    .expect("length checked"),
                _ => {
                    let matched = if self.codex_session_ids.contains(file_stem) {
                        Some(file_stem.to_owned())
                    } else {
                        let mut suffix_matches = self.codex_session_ids.iter().filter(|id| {
                            file_stem
                                .strip_suffix(id.as_str())
                                .is_some_and(|prefix| prefix.ends_with('-'))
                        });
                        match (suffix_matches.next(), suffix_matches.next()) {
                            (Some(only), None) => Some(only.clone()),
                            _ => None,
                        }
                    };
                    match matched {
                        Some(id) => id,
                        None => {
                            return Err(TranscriptReadError::new(
                                UnreadableReason::InvalidField,
                                format!(
                                    "multiple codex session_id values in transcript and none matches filename `{file_stem}`"
                                ),
                                true,
                            ));
                        }
                    }
                }
            };
            ("codex", sid)
        } else {
            return Err(TranscriptReadError::new(
                UnreadableReason::InvalidField,
                "unrecognized transcript format (expected claude-code or codex JSONL)".into(),
                had_several_ids,
            ));
        };
        Ok(ParsedTranscript {
            program,
            session_id,
            first_time: self.first_time,
            last_time: self.last_time,
            line_counts: self.line_counts,
            bytes,
            file_digest,
            unfinished_last_line_bytes,
            had_several_ids,
            prefix_digests,
        })
    }
}

fn hash_fd_prefix(file: &mut File, len: u64) -> Result<String, io::Error> {
    file.seek(SeekFrom::Start(0))?;
    let mut limited = file.take(len);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file shrunk before prefix length",
            ));
        }
        hasher.update(&buf[..n]);
        remaining = remaining.saturating_sub(n as u64);
    }
    Ok(format_blake3_hex(&hasher.finalize()))
}

enum ReadLineOutcome {
    Complete,
    TrailingWithoutNewline,
    Eof,
}

fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<ReadLineOutcome> {
    out.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if out.is_empty() {
                ReadLineOutcome::Eof
            } else {
                ReadLineOutcome::TrailingWithoutNewline
            });
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if out.len().saturating_add(take) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "transcript line exceeds maximum line size",
                ));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(ReadLineOutcome::Complete);
        }
        let len = available.len();
        if out.len().saturating_add(len) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "transcript line exceeds maximum line size",
            ));
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

fn hash_line_with_targets(
    hasher: &mut blake3::Hasher,
    line_buf: &[u8],
    prev_whole: u64,
    target_bytes: &BTreeSet<u64>,
    prefix_digests: &mut BTreeMap<u64, String>,
) {
    let next_whole = prev_whole.saturating_add(line_buf.len() as u64);
    let mut cursor = 0usize;
    for &target in target_bytes.range((prev_whole + 1)..=next_whole) {
        let split = (target - prev_whole) as usize;
        hasher.update(&line_buf[cursor..split]);
        cursor = split;
        prefix_digests.insert(target, format_blake3_hex(&hasher.finalize()));
    }
    if cursor < line_buf.len() {
        hasher.update(&line_buf[cursor..]);
    }
}

/// Stream a possibly-growing Claude Code or Codex transcript read-only from ONE
/// file descriptor in ONE pass, computing both `file_digest` and any requested
/// prior-snapshot `prefix_digests`. Verifies scanned ancestor directory
/// identities after opening and after reading, rejects any in-place shrink below
/// `start_len`, counts a trailing non-`\n` line if it is complete whole JSON,
/// and reports unfinished trailing bytes otherwise.
fn read_and_parse_transcript(
    path: &Path,
    ancestors: &[DirIdentity],
    known_prev_bytes: &BTreeMap<(String, String), BTreeSet<u64>>,
    file_stem: &str,
    after_file_read: Option<AfterFileRead<'_>>,
) -> Result<ParsedTranscript, TranscriptReadError> {
    for attempt in 0..2 {
        let (file, meta_before) = match open_regular_file(path) {
            Ok(pair) => pair,
            Err(RegularReadError::NotRegular(e)) => {
                return Err(TranscriptReadError::new(
                    UnreadableReason::NotRegularFile,
                    e.to_string(),
                    false,
                ));
            }
            Err(RegularReadError::Io(e)) => {
                return Err(TranscriptReadError::new(
                    UnreadableReason::IoError,
                    e.to_string(),
                    false,
                ));
            }
        };
        if !verify_ancestor_dirs(ancestors) {
            return Err(TranscriptReadError::new(
                UnreadableReason::ChangedDuringRead,
                "ancestor directory changed or became a symlink during read".into(),
                false,
            ));
        }
        let start_len = meta_before.len();
        if start_len > MAX_TRANSCRIPT_FILE_BYTES {
            return Err(TranscriptReadError::new(
                UnreadableReason::TooLarge,
                format!(
                    "{start_len} bytes exceeds {MAX_TRANSCRIPT_FILE_BYTES} byte transcript limit"
                ),
                false,
            ));
        }
        if start_len == 0 {
            return Err(TranscriptReadError::new(
                UnreadableReason::InvalidJson,
                "transcript file is empty".into(),
                false,
            ));
        }

        let mut reader = BufReader::new(file.take(start_len));
        let mut line_buf = Vec::new();
        let mut hasher = blake3::Hasher::new();
        let mut whole_bytes = 0u64;
        let mut unfinished_last_line_bytes = 0u64;
        let mut target_bytes: BTreeSet<u64> = BTreeSet::new();
        let mut prefix_digests: BTreeMap<u64, String> = BTreeMap::new();
        let mut state = TranscriptParseState::default();

        loop {
            match read_line_bounded(&mut reader, &mut line_buf, MAX_TRANSCRIPT_LINE_BYTES) {
                Ok(ReadLineOutcome::Complete) => {
                    let prev_whole = whole_bytes;
                    let text = std::str::from_utf8(&line_buf).map_err(|e| {
                        TranscriptReadError::new(
                            UnreadableReason::InvalidUtf8,
                            format!("invalid utf-8: {e}"),
                            state.has_several_ids(),
                        )
                    })?;
                    let trimmed = text.trim_end_matches(['\r', '\n']);
                    let meta = scan_transcript_line(trimmed).map_err(|e| {
                        TranscriptReadError::new(
                            UnreadableReason::InvalidJson,
                            e,
                            state.has_several_ids(),
                        )
                    })?;
                    state
                        .push(meta, known_prev_bytes, &mut target_bytes, prev_whole)
                        .map_err(|(r, d)| TranscriptReadError::new(r, d, state.has_several_ids()))?;
                    hash_line_with_targets(
                        &mut hasher,
                        &line_buf,
                        prev_whole,
                        &target_bytes,
                        &mut prefix_digests,
                    );
                    whole_bytes = whole_bytes.saturating_add(line_buf.len() as u64);
                }
                Ok(ReadLineOutcome::TrailingWithoutNewline) => {
                    let trailing_meta = std::str::from_utf8(&line_buf)
                        .ok()
                        .and_then(|text| scan_transcript_line(text.trim_end_matches('\r')).ok());
                    if let Some(meta) = trailing_meta {
                        let prev_whole = whole_bytes;
                        state
                            .push(meta, known_prev_bytes, &mut target_bytes, prev_whole)
                            .map_err(|(r, d)| {
                                TranscriptReadError::new(r, d, state.has_several_ids())
                            })?;
                        hash_line_with_targets(
                            &mut hasher,
                            &line_buf,
                            prev_whole,
                            &target_bytes,
                            &mut prefix_digests,
                        );
                        whole_bytes = whole_bytes.saturating_add(line_buf.len() as u64);
                    } else {
                        unfinished_last_line_bytes = line_buf.len() as u64;
                    }
                    break;
                }
                Ok(ReadLineOutcome::Eof) => break,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    return Err(TranscriptReadError::new(
                        UnreadableReason::TooLarge,
                        e.to_string(),
                        state.has_several_ids(),
                    ));
                }
                Err(e) => {
                    return Err(TranscriptReadError::new(
                        UnreadableReason::IoError,
                        e.to_string(),
                        state.has_several_ids(),
                    ));
                }
            }
        }

        let mut file = reader.into_inner().into_inner();
        if let Some(hook) = after_file_read {
            hook(path, attempt);
        }
        if !verify_ancestor_dirs(ancestors) {
            return Err(TranscriptReadError::new(
                UnreadableReason::ChangedDuringRead,
                "ancestor directory changed or became a symlink during read".into(),
                state.has_several_ids(),
            ));
        }
        if whole_bytes == 0 {
            return Err(TranscriptReadError::new(
                UnreadableReason::InvalidJson,
                "transcript has no complete JSONL line within initial size".into(),
                state.has_several_ids(),
            ));
        }
        let file_digest = format_blake3_hex(&hasher.finalize());

        let stable = match (file.metadata(), fs::symlink_metadata(path)) {
            (Ok(after_fd), Ok(after_path))
                if after_path.is_file()
                    && after_fd.dev() == meta_before.dev()
                    && after_fd.ino() == meta_before.ino()
                    && after_path.dev() == meta_before.dev()
                    && after_path.ino() == meta_before.ino()
                    && after_fd.len() >= start_len
                    && after_path.len() >= start_len =>
            {
                if same_file_snapshot(&meta_before, &after_fd)
                    && same_file_snapshot(&meta_before, &after_path)
                {
                    true
                } else {
                    // Live session grew the file while we read; confirm prefix `0..whole_bytes`
                    // did not change underneath us on the same open descriptor.
                    hash_fd_prefix(&mut file, whole_bytes)
                        .is_ok_and(|rehash| rehash == file_digest)
                }
            }
            _ => false,
        };
        if stable {
            let mut parsed = state.finish(
                file_stem,
                whole_bytes,
                file_digest,
                unfinished_last_line_bytes,
                prefix_digests,
            )?;
            // If a tampered file moved its session id past any target length, compute
            // `0..target` from this SAME open descriptor (never opening the path twice).
            if let Some(targets) =
                known_prev_bytes.get(&(parsed.program.to_owned(), parsed.session_id.clone()))
            {
                for &target in targets {
                    if target > 0
                        && target < parsed.bytes
                        && !parsed.prefix_digests.contains_key(&target)
                    {
                        match hash_fd_prefix(&mut file, target) {
                            Ok(dig) => {
                                parsed.prefix_digests.insert(target, dig);
                            }
                            Err(e) => {
                                return Err(TranscriptReadError::new(
                                    UnreadableReason::IoError,
                                    e.to_string(),
                                    parsed.had_several_ids,
                                ));
                            }
                        }
                    }
                }
            }
            return Ok(parsed);
        }
        if attempt == 1 {
            return Err(TranscriptReadError::new(
                UnreadableReason::ChangedDuringRead,
                "transcript prefix changed twice while being read".into(),
                state.has_several_ids(),
            ));
        }
    }
    Err(TranscriptReadError::new(
        UnreadableReason::ChangedDuringRead,
        "transcript changed while being read".into(),
        false,
    ))
}

fn walk_transcript_dir(
    dir: &Path,
    rel: &str,
    depth: usize,
    ancestors: Arc<[DirIdentity]>,
    entries: &mut Vec<TranscriptEntry>,
    left_out: &mut LeftOutTracker,
) {
    if depth >= MAX_WALK_DEPTH {
        left_out.record(
            rel.to_owned(),
            UnreadableReason::UnexpectedPath,
            "transcript directory nesting exceeds depth limit".into(),
        );
        return;
    }
    let dir_entries = match read_sorted_dir(dir) {
        Ok(list) => list,
        Err(e) => {
            left_out.record(rel.to_owned(), UnreadableReason::IoError, e.to_string());
            return;
        }
    };
    for entry in dir_entries {
        let name = match entry.file_name().into_string() {
            Ok(s) => s,
            Err(os) => {
                let path = if rel.is_empty() {
                    os.to_string_lossy().into_owned()
                } else {
                    format!("{rel}/{}", os.to_string_lossy())
                };
                left_out.record(
                    path,
                    UnreadableReason::NonUtf8Name,
                    "non-UTF-8 entry name in transcript tree".into(),
                );
                continue;
            }
        };
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let kind = match entry.file_type() {
            Ok(k) => k,
            Err(e) => {
                left_out.record(child_rel, UnreadableReason::IoError, e.to_string());
                continue;
            }
        };
        if kind.is_symlink() {
            left_out.record(
                child_rel,
                UnreadableReason::NotRegularFile,
                "symlink in transcript tree; symlinks are never followed".into(),
            );
        } else if kind.is_dir() {
            if name.ends_with(".jsonl") {
                left_out.record(
                    child_rel.clone(),
                    UnreadableReason::NotRegularFile,
                    "directory with `.jsonl` name in transcript tree".into(),
                );
                record_unexpected_subtree(
                    &entry.path(),
                    &child_rel,
                    "inside directory with `.jsonl` name",
                    0,
                    false,
                    left_out,
                );
            } else {
                let child_path = entry.path();
                match dir_identity(&child_path) {
                    Ok(Some(id)) => {
                        let child_ancestors = extend_ancestors(&ancestors, id);
                        walk_transcript_dir(
                            &child_path,
                            &child_rel,
                            depth + 1,
                            child_ancestors,
                            entries,
                            left_out,
                        );
                    }
                    Ok(None) => {
                        left_out.record(
                            child_rel,
                            UnreadableReason::NotRegularFile,
                            "directory became a symlink or non-directory during scan".into(),
                        );
                    }
                    Err(e) => {
                        left_out.record(child_rel, UnreadableReason::IoError, e.to_string());
                    }
                }
            }
        } else if kind.is_file() {
            if name.ends_with(".jsonl") {
                let abs_path = entry.path();
                let scan_len = fs::symlink_metadata(&abs_path)
                    .map(|m| m.len())
                    .unwrap_or(u64::MAX);
                entries.push(TranscriptEntry {
                    rel_path: child_rel,
                    abs_path,
                    ancestors: Arc::clone(&ancestors),
                    scan_len,
                });
            } else {
                left_out.record(
                    child_rel,
                    UnreadableReason::UnexpectedPath,
                    "non-`.jsonl` file in transcript tree".into(),
                );
            }
        } else {
            left_out.record(
                child_rel,
                UnreadableReason::NotRegularFile,
                "non-regular file in transcript tree".into(),
            );
        }
    }
}

fn scan_transcript_sources(canon_sources: &[PathBuf]) -> Result<TranscriptScan, PlaneError> {
    let mut entries = Vec::new();
    let mut left_out = LeftOutTracker::default();
    let multi = canon_sources.len() > 1;
    for (idx, source) in canon_sources.iter().enumerate() {
        let source_id = dir_identity(source)
            .map_err(|e| {
                PlaneError::InvalidInput(format!(
                    "transcript source {} is not readable: {e}",
                    source.display()
                ))
            })?
            .ok_or_else(|| {
                PlaneError::InvalidInput(format!(
                    "transcript source path is not a regular directory: {}",
                    source.display()
                ))
            })?;
        let root_ancestors = extend_ancestors(&[], source_id);
        let prefix = if multi {
            format!("source-{idx}")
        } else {
            String::new()
        };
        walk_transcript_dir(
            source,
            &prefix,
            0,
            root_ancestors,
            &mut entries,
            &mut left_out,
        );
    }
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(TranscriptScan { entries, left_out })
}

fn transcripts_not_imported_json() -> JsonValue {
    JsonValue::obj(vec![
        (
            "prompts_and_answers",
            JsonValue::str_val("transcript text is never written to witness.log"),
        ),
        (
            "tool_inputs_and_outputs",
            JsonValue::str_val("tool arguments and outputs are never written to witness.log"),
        ),
        (
            "paths_and_folder_names",
            JsonValue::str_val("source file paths and folder names are never written to witness.log"),
        ),
    ])
}

struct ParsedTranscriptFile {
    entry: TranscriptEntry,
    parsed: ParsedTranscript,
}

struct PlannedTranscriptLatest {
    origin_label: String,
    record_id: String,
    bytes: u64,
    file_digest: String,
}

fn record_accepted_transcript_stats(
    parsed: &ParsedTranscript,
    transcripts: &mut usize,
    first_date: &mut Option<(u64, String)>,
    last_date: &mut Option<(u64, String)>,
    unfinished_files: &mut usize,
    unfinished_bytes: &mut u64,
) {
    *transcripts += 1;
    if parsed.unfinished_last_line_bytes > 0 {
        *unfinished_files += 1;
        *unfinished_bytes = unfinished_bytes.saturating_add(parsed.unfinished_last_line_bytes);
    }
    if let Some((us, ref s)) = parsed.first_time
        && first_date.as_ref().is_none_or(|(min, _)| us < *min)
    {
        *first_date = Some((us, s.clone()));
    }
    if let Some((us, ref s)) = parsed.last_time
        && last_date.as_ref().is_none_or(|(max, _)| us > *max)
    {
        *last_date = Some((us, s.clone()));
    }
}

/// Read-only importer for Claude Code and Codex JSONL session transcripts (`fos-u8ad`).
///
/// Shares the full-accounting walk, refusal posture, `--dry-run`, `--skip-unreadable`,
/// batched Witness writes, conflict summary, and idempotent/healing second run of
/// `import_mail_archive`. Never stores prompt, answer, tool, or folder text in Witness.
pub fn import_transcripts(
    profile: &Path,
    sources: &[PathBuf],
    options: &ImportOptions,
) -> Result<JsonValue, PlaneError> {
    import_transcripts_with(profile, sources, options, &ImportHooks::default())
}

/// Check for conflicting snapshots of the same session within `parsed_files`
/// (grouped by `(program, session_id)` and checked shortest-first) BEFORE creating
/// a brand-new profile directory or lock file.
fn check_in_run_transcript_conflicts(
    parsed_files: &mut Vec<ParsedTranscriptFile>,
    left_out: &mut LeftOutTracker,
    files_with_several_ids: &mut usize,
) -> ConflictTracker {
    let mut conflicts = ConflictTracker::new("transcript");
    let mut by_session: BTreeMap<(String, String), Vec<(ParsedTranscriptFile, u8)>> =
        BTreeMap::new();
    let total_cap = parsed_files.len();
    for item in std::mem::take(parsed_files) {
        let key = (item.parsed.program.to_owned(), item.parsed.session_id.clone());
        by_session.entry(key).or_default().push((item, 0));
    }
    let mut retained = Vec::with_capacity(total_cap);

    for (key, mut session_items) in by_session {
        let mut prev: Option<(u64, String, String)> = None;
        let mut seen_versions: BTreeSet<(u64, String)> = BTreeSet::new();
        while !session_items.is_empty() {
            session_items.sort_by(|(a, _), (b, _)| {
                (
                    b.parsed.bytes,
                    b.parsed.file_digest.as_str(),
                    b.entry.rel_path.as_str(),
                )
                    .cmp(&(
                        a.parsed.bytes,
                        a.parsed.file_digest.as_str(),
                        a.entry.rel_path.as_str(),
                    ))
            });
            let (mut item, reread_count) = session_items.pop().expect("non-empty checked");
            let ver = (item.parsed.bytes, item.parsed.file_digest.clone());
            if seen_versions.contains(&ver) {
                retained.push(item);
                continue;
            }
            let label = format!("{}/{}", item.parsed.program, item.parsed.session_id);
            if let Some((p_bytes, ref p_digest, ref p_path)) = prev {
                if item.parsed.bytes > p_bytes && !item.parsed.prefix_digests.contains_key(&p_bytes)
                {
                    let stem = item
                        .entry
                        .abs_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let mut targets: BTreeMap<(String, String), BTreeSet<u64>> = BTreeMap::new();
                    let target_set = targets.entry(key.clone()).or_default();
                    target_set.insert(p_bytes);
                    for (other, _) in &session_items {
                        target_set.insert(other.parsed.bytes);
                    }
                    let prev_several = item.parsed.had_several_ids;
                    let old_bytes = item.parsed.bytes;
                    match read_and_parse_transcript(
                        &item.entry.abs_path,
                        &item.entry.ancestors,
                        &targets,
                        stem,
                        None,
                    ) {
                        Ok(reread) => {
                            if !prev_several && reread.had_several_ids {
                                *files_with_several_ids += 1;
                            }
                            if (reread.program, reread.session_id.as_str())
                                != (key.0.as_str(), key.1.as_str())
                            {
                                left_out.record(
                                    item.entry.rel_path,
                                    UnreadableReason::ChangedDuringRead,
                                    "transcript identity changed while checking in-run conflicts"
                                        .into(),
                                );
                                continue;
                            }
                            item.parsed = reread;
                            if seen_versions
                                .contains(&(item.parsed.bytes, item.parsed.file_digest.clone()))
                            {
                                retained.push(item);
                                continue;
                            }
                            if item.parsed.bytes > old_bytes
                                && reread_count < 2
                                && session_items
                                    .iter()
                                    .any(|(other, _)| other.parsed.bytes < item.parsed.bytes)
                            {
                                session_items.push((item, reread_count + 1));
                                continue;
                            }
                        }
                        Err(err) => {
                            if !prev_several && err.had_several_ids {
                                *files_with_several_ids += 1;
                            }
                            left_out.record(item.entry.rel_path, err.reason, err.detail);
                            continue;
                        }
                    }
                }
                if item.parsed.bytes > p_bytes {
                    match item.parsed.prefix_digests.get(&p_bytes) {
                        Some(prefix_digest) if prefix_digest == p_digest => {
                            seen_versions
                                .insert((item.parsed.bytes, item.parsed.file_digest.clone()));
                            prev = Some((
                                item.parsed.bytes,
                                item.parsed.file_digest.clone(),
                                item.entry.rel_path.clone(),
                            ));
                        }
                        Some(prefix_digest) => {
                            conflicts.record(
                                &item.entry.rel_path,
                                &label,
                                format!(
                                    "archive file `{p_path}` prefix digest {p_digest} (first {p_bytes} bytes)"
                                ),
                                prefix_digest,
                            );
                        }
                        None => {
                            left_out.record(
                                item.entry.rel_path,
                                UnreadableReason::ChangedDuringRead,
                                "missing single-pass prefix digest for prior snapshot".into(),
                            );
                            continue;
                        }
                    }
                } else {
                    conflicts.record(
                        &item.entry.rel_path,
                        &label,
                        format!("archive file `{p_path}` digest {p_digest} ({p_bytes} bytes)"),
                        &format!("{} ({} bytes)", item.parsed.file_digest, item.parsed.bytes),
                    );
                }
            } else {
                seen_versions.insert(ver);
                prev = Some((
                    item.parsed.bytes,
                    item.parsed.file_digest.clone(),
                    item.entry.rel_path.clone(),
                ));
            }
            retained.push(item);
        }
    }
    *parsed_files = retained;
    conflicts
}

fn import_transcripts_with(
    profile: &Path,
    sources: &[PathBuf],
    options: &ImportOptions,
    hooks: &ImportHooks<'_>,
) -> Result<JsonValue, PlaneError> {
    if options.project.is_some() {
        return Err(PlaneError::InvalidInput(
            "--project is not valid for import-transcripts".into(),
        ));
    }
    if sources.is_empty() {
        return Err(PlaneError::InvalidInput(
            "at least one --transcripts directory is required".into(),
        ));
    }
    // Resolve any symlink passed as a source argument once at the start.
    let mut canon_sources = Vec::with_capacity(sources.len());
    for source in sources {
        canon_sources.push(canonicalize_source_dir(source, "transcript source")?);
    }

    let TranscriptScan {
        mut entries,
        mut left_out,
    } = scan_transcript_sources(&canon_sources)?;
    let source_refs: Vec<&Path> = canon_sources.iter().map(PathBuf::as_path).collect();
    let mut ctx = open_import_context(profile, &source_refs, options.dry_run)?;

    let files_seen = entries.len() + left_out.total;
    // Order Phase A shortest-first (`scan_len` ascending, then `rel_path`) so shorter
    // snapshots of a session are read first and every longer snapshot computes all
    // required prefix digests in ONE pass from ONE open descriptor regardless of
    // `--transcripts` source-folder order or filenames.
    entries.sort_by(|a, b| (a.scan_len, a.rel_path.as_str()).cmp(&(b.scan_len, b.rel_path.as_str())));
    let mut known_prev_bytes: BTreeMap<(String, String), BTreeSet<u64>> = BTreeMap::new();
    for (k, proj) in &ctx.atlas.transcripts {
        known_prev_bytes
            .entry(k.clone())
            .or_default()
            .insert(proj.bytes);
    }
    let mut files_with_several_ids = 0usize;
    let mut parsed_files: Vec<ParsedTranscriptFile> = Vec::with_capacity(entries.len());

    // Phase A: read and parse each scanned file once from one descriptor.
    // No profile directory is created yet on a new profile so refused unreadable
    // runs, in-run conflicts, and `--dry-run` leave the filesystem untouched.
    for entry in entries {
        let stem = entry
            .abs_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        match read_and_parse_transcript(
            &entry.abs_path,
            &entry.ancestors,
            &known_prev_bytes,
            stem,
            hooks.after_file_read,
        ) {
            Ok(parsed) => {
                if parsed.had_several_ids {
                    files_with_several_ids += 1;
                }
                known_prev_bytes
                    .entry((parsed.program.to_owned(), parsed.session_id.clone()))
                    .or_default()
                    .insert(parsed.bytes);
                parsed_files.push(ParsedTranscriptFile { entry, parsed });
            }
            Err(err) => {
                if err.had_several_ids {
                    files_with_several_ids += 1;
                }
                left_out.record(entry.rel_path, err.reason, err.detail);
            }
        }
    }

    // Plan snapshots in a folder-order-independent order: grouped by `(program, session_id)`
    // and ordered shortest-first (`bytes` ascending) so passing source folders in any order
    // chains the same snapshots and yields identical Witness records and JSON reports.
    parsed_files.sort_by(|a, b| {
        (
            a.parsed.program,
            a.parsed.session_id.as_str(),
            a.parsed.bytes,
            a.parsed.file_digest.as_str(),
            a.entry.rel_path.as_str(),
        )
            .cmp(&(
                b.parsed.program,
                b.parsed.session_id.as_str(),
                b.parsed.bytes,
                b.parsed.file_digest.as_str(),
                b.entry.rel_path.as_str(),
            ))
    });

    // Refuse in-run conflicts or unreadable files BEFORE creating a brand-new profile;
    // otherwise take the profile locks (`server.lock`, then `stores.lock`) FIRST and
    // reload what stands in witness.log before planning.
    if ctx.existing_jail.is_none() {
        let in_run_conflicts = check_in_run_transcript_conflicts(
            &mut parsed_files,
            &mut left_out,
            &mut files_with_several_ids,
        );
        if in_run_conflicts.total > 0 {
            return Err(PlaneError::OperationTaken(in_run_conflicts.summary_error()));
        }
        if !options.skip_unreadable && left_out.total > 0 {
            return Err(PlaneError::InvalidInput(left_out.summary_error()));
        }
        if !options.dry_run && !parsed_files.is_empty() {
            ctx.ensure_locked_and_loaded(profile)?;
        }
    }

    // Phase B: plan every snapshot sequentially per session against what stands in
    // `ctx.atlas`. `planned_latest` advances row by row so `previous` chains properly
    // even inside a single batch after another importer raced on a new profile.
    let mut transcripts = 0usize;
    let mut new_count = 0usize;
    let mut grown_count = 0usize;
    let mut already_there = 0usize;
    let mut unfinished_last_line_files = 0usize;
    let mut unfinished_last_line_bytes = 0u64;
    let mut conflicts = ConflictTracker::new("transcript");
    let mut first_date: Option<(u64, String)> = None;
    let mut last_date: Option<(u64, String)> = None;
    let mut planned_latest: BTreeMap<(String, String), PlannedTranscriptLatest> = ctx
        .atlas
        .transcripts
        .iter()
        .map(|(k, p)| {
            (
                k.clone(),
                PlannedTranscriptLatest {
                    origin_label: "existing".to_owned(),
                    record_id: p.record_id.clone(),
                    bytes: p.bytes,
                    file_digest: p.file_digest.clone(),
                },
            )
        })
        .collect();
    let mut planned_versions: BTreeSet<(String, String, u64, String)> = BTreeSet::new();
    let mut to_write: Vec<PendingTranscriptRow> = Vec::new();
    let mut by_session: BTreeMap<(String, String), Vec<(ParsedTranscriptFile, u8)>> =
        BTreeMap::new();
    for item in parsed_files {
        let key = (item.parsed.program.to_owned(), item.parsed.session_id.clone());
        by_session.entry(key).or_default().push((item, 0));
    }

    for (key, mut session_items) in by_session {
        while !session_items.is_empty() {
            // Sort descending so `pop()` always yields the shortest pending snapshot.
            session_items.sort_by(|(a, _), (b, _)| {
                (
                    b.parsed.bytes,
                    b.parsed.file_digest.as_str(),
                    b.entry.rel_path.as_str(),
                )
                    .cmp(&(
                        a.parsed.bytes,
                        a.parsed.file_digest.as_str(),
                        a.entry.rel_path.as_str(),
                    ))
            });
            let (mut item, reread_count) = session_items.pop().expect("non-empty checked");
            let label = format!("{}/{}", item.parsed.program, item.parsed.session_id);

            // Any snapshot matching ANY version already stored (or already planned in this run)
            // with the exact same byte count and digest counts as `already_there`.
            if ctx.atlas.has_transcript_version(
                item.parsed.program,
                &item.parsed.session_id,
                item.parsed.bytes,
                &item.parsed.file_digest,
            ) || planned_versions.contains(&(
                item.parsed.program.to_owned(),
                item.parsed.session_id.clone(),
                item.parsed.bytes,
                item.parsed.file_digest.clone(),
            )) {
                already_there += 1;
                record_accepted_transcript_stats(
                    &item.parsed,
                    &mut transcripts,
                    &mut first_date,
                    &mut last_date,
                    &mut unfinished_last_line_files,
                    &mut unfinished_last_line_bytes,
                );
                continue;
            }

            let previous = if let Some(prior) = planned_latest.get(&key) {
                // Only reached when another importer created `prior` while this run was
                // in Phase A on a brand-new profile (or on a rare `scan_len`/`whole_bytes`
                // inversion): re-read this file once from one descriptor with `prior.bytes`
                // and every pending snapshot length of this session as single-pass targets.
                if item.parsed.bytes > prior.bytes
                    && !item.parsed.prefix_digests.contains_key(&prior.bytes)
                {
                    let stem = item
                        .entry
                        .abs_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("");
                    let mut raced_targets: BTreeMap<(String, String), BTreeSet<u64>> =
                        BTreeMap::new();
                    let target_set = raced_targets.entry(key.clone()).or_default();
                    target_set.insert(prior.bytes);
                    for (other, _) in &session_items {
                        target_set.insert(other.parsed.bytes);
                    }
                    let prev_several = item.parsed.had_several_ids;
                    let old_bytes = item.parsed.bytes;
                    match read_and_parse_transcript(
                        &item.entry.abs_path,
                        &item.entry.ancestors,
                        &raced_targets,
                        stem,
                        None,
                    ) {
                        Ok(reread) => {
                            if !prev_several && reread.had_several_ids {
                                files_with_several_ids += 1;
                            }
                            item.parsed = reread;
                        }
                        Err(err) => {
                            if !prev_several && err.had_several_ids {
                                files_with_several_ids += 1;
                            }
                            left_out.record(item.entry.rel_path, err.reason, err.detail);
                            continue;
                        }
                    }
                    if (item.parsed.program, item.parsed.session_id.as_str())
                        != (key.0.as_str(), key.1.as_str())
                    {
                        left_out.record(
                            item.entry.rel_path,
                            UnreadableReason::ChangedDuringRead,
                            "transcript identity changed while resolving concurrent import".into(),
                        );
                        continue;
                    }
                    if ctx.atlas.has_transcript_version(
                        item.parsed.program,
                        &item.parsed.session_id,
                        item.parsed.bytes,
                        &item.parsed.file_digest,
                    ) || planned_versions.contains(&(
                        item.parsed.program.to_owned(),
                        item.parsed.session_id.clone(),
                        item.parsed.bytes,
                        item.parsed.file_digest.clone(),
                    )) {
                        already_there += 1;
                        record_accepted_transcript_stats(
                            &item.parsed,
                            &mut transcripts,
                            &mut first_date,
                            &mut last_date,
                            &mut unfinished_last_line_files,
                            &mut unfinished_last_line_bytes,
                        );
                        continue;
                    }
                    // If a live file grew past another pending snapshot of the same session
                    // during the re-read, defer it behind the shorter snapshots so a genuine
                    // intermediate snapshot never fails with a false `OP_ID_CONFLICT`.
                    if item.parsed.bytes > old_bytes
                        && reread_count < 2
                        && session_items
                            .iter()
                            .any(|(other, _)| other.parsed.bytes < item.parsed.bytes)
                    {
                        session_items.push((item, reread_count + 1));
                        continue;
                    }
                }

                if item.parsed.bytes > prior.bytes {
                    match item.parsed.prefix_digests.get(&prior.bytes) {
                        Some(prefix_digest) if prefix_digest == &prior.file_digest => {
                            Some(TranscriptPrevious {
                                record_id: prior.record_id.clone(),
                                bytes: prior.bytes,
                                file_digest: prior.file_digest.clone(),
                            })
                        }
                        Some(prefix_digest) => {
                            conflicts.record(
                                &item.entry.rel_path,
                                &label,
                                format!(
                                    "{} prefix digest {} (first {} bytes)",
                                    prior.origin_label, prior.file_digest, prior.bytes
                                ),
                                prefix_digest,
                            );
                            continue;
                        }
                        None => {
                            left_out.record(
                                item.entry.rel_path,
                                UnreadableReason::ChangedDuringRead,
                                "missing single-pass prefix digest for prior snapshot".into(),
                            );
                            continue;
                        }
                    }
                } else {
                    conflicts.record(
                        &item.entry.rel_path,
                        &label,
                        format!(
                            "{} digest {} ({} bytes)",
                            prior.origin_label, prior.file_digest, prior.bytes
                        ),
                        &format!("{} ({} bytes)", item.parsed.file_digest, item.parsed.bytes),
                    );
                    continue;
                }
            } else {
                None
            };

            let record_id = imported_transcript_record_id(
                item.parsed.program,
                &item.parsed.session_id,
                item.parsed.bytes,
                &item.parsed.file_digest,
            );
            planned_versions.insert((
                item.parsed.program.to_owned(),
                item.parsed.session_id.clone(),
                item.parsed.bytes,
                item.parsed.file_digest.clone(),
            ));
            planned_latest.insert(
                key.clone(),
                PlannedTranscriptLatest {
                    origin_label: format!("archive file `{}`", item.entry.rel_path),
                    record_id: record_id.clone(),
                    bytes: item.parsed.bytes,
                    file_digest: item.parsed.file_digest.clone(),
                },
            );
            new_count += 1;
            if previous.is_some() {
                grown_count += 1;
            }
            record_accepted_transcript_stats(
                &item.parsed,
                &mut transcripts,
                &mut first_date,
                &mut last_date,
                &mut unfinished_last_line_files,
                &mut unfinished_last_line_bytes,
            );
            to_write.push(PendingTranscriptRow {
                record_id,
                program: item.parsed.program,
                session_id: item.parsed.session_id,
                first_time: item.parsed.first_time.map(|(_, s)| s),
                last_time: item.parsed.last_time.map(|(_, s)| s),
                line_counts: item.parsed.line_counts,
                bytes: item.parsed.bytes,
                file_digest: item.parsed.file_digest,
                previous,
            });
        }
    }

    if conflicts.total > 0 {
        return Err(PlaneError::OperationTaken(conflicts.summary_error()));
    }

    if !options.skip_unreadable && left_out.total > 0 {
        return Err(PlaneError::InvalidInput(left_out.summary_error()));
    }

    commit_import_records(profile, ctx, to_write, options, hooks, |row| {
        let op_id = format!("op-{}", row.record_id);
        let counts: Vec<(&str, JsonValue)> = row
            .line_counts
            .iter()
            .map(|(k, v)| (k.as_str(), JsonValue::from(*v)))
            .collect();
        let prev_json = match &row.previous {
            None => JsonValue::Null,
            Some(prev) => JsonValue::obj(vec![
                ("record_id", JsonValue::str_val(&prev.record_id)),
                ("bytes", JsonValue::from(prev.bytes)),
                ("file_digest", JsonValue::str_val(&prev.file_digest)),
            ]),
        };
        // Strictly metadata only: no prompt, answer, tool input/output, or folder names.
        let payload = JsonValue::obj(vec![
            ("event", JsonValue::str_val("transcript.import")),
            ("posture", JsonValue::str_val("OBSERVE_ONLY")),
            ("record_id", JsonValue::str_val(&row.record_id)),
            ("program", JsonValue::str_val(row.program)),
            ("session_id", JsonValue::str_val(&row.session_id)),
            (
                "first_time",
                row.first_time
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
            (
                "last_time",
                row.last_time
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
            ("line_counts", JsonValue::obj(counts)),
            ("bytes", JsonValue::from(row.bytes)),
            ("file_digest", JsonValue::str_val(&row.file_digest)),
            ("previous", prev_json),
        ]);
        (op_id, WitnessKind::SessionEvent, payload)
    })?;

    Ok(JsonValue::obj(vec![
        ("archive_kind", JsonValue::str_val(TRANSCRIPT_ARCHIVE_KIND)),
        ("files_seen", JsonValue::Int(files_seen as i64)),
        ("transcripts", JsonValue::Int(transcripts as i64)),
        ("new", JsonValue::Int(new_count as i64)),
        ("grown", JsonValue::Int(grown_count as i64)),
        ("already_there", JsonValue::Int(already_there as i64)),
        (
            "unfinished_last_line",
            JsonValue::obj(vec![
                ("files", JsonValue::Int(unfinished_last_line_files as i64)),
                ("bytes", JsonValue::from(unfinished_last_line_bytes)),
            ]),
        ),
        (
            "files_with_several_ids",
            JsonValue::Int(files_with_several_ids as i64),
        ),
        ("left_out", left_out.to_json()),
        (
            "first_date",
            first_date
                .as_ref()
                .map_or(JsonValue::Null, |(_, s)| JsonValue::str_val(s)),
        ),
        (
            "last_date",
            last_date
                .as_ref()
                .map_or(JsonValue::Null, |(_, s)| JsonValue::str_val(s)),
        ),
        ("not_imported", transcripts_not_imported_json()),
    ]))
}

/// Run the integrated `HST.04` G1 scenario (`fos-u8ad`, `fos-koil`, `fos-074o`).
pub fn run_hst04_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let archive_root = jail.resolve_rel("archive")?;
    let plane_root = jail.resolve_rel("plane")?;

    // Single helper keeps direct scenario-setup fs calls to 2 (`durable.rs`).
    let write_fixture = |path: &Path, bytes: &[u8]| -> Result<(), PlaneError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| PlaneError::Io(e.to_string()))?;
        }
        fs::write(path, bytes).map_err(|e| PlaneError::Io(e.to_string()))
    };

    let msg_dir = archive_root.join("projects/hst04/messages/2026/12");
    let m1_path = msg_dir.join("2026-12-22T04-16-18Z__handoff__501.md");
    let m2_path = msg_dir.join("2026-12-22T04-17-00Z__ack__502.md");
    let m1_raw = format!(
        concat!(
            "---json\n",
            "{{\n",
            "  \"id\": 501,\n",
            "  \"from\": \"agent-alpha\",\n",
            "  \"to\": [\"agent-beta\"],\n",
            "  \"cc\": [\"agent-gamma\"],\n",
            "  \"bcc\": [],\n",
            "  \"subject\": \"handoff\",\n",
            "  \"created\": \"2026-12-22T04:16:18.268327Z\",\n",
            "  \"thread_id\": \"hst04-thread\",\n",
            "  \"topic\": null,\n",
            "  \"project\": \"/srv/hst04\",\n",
            "  \"project_slug\": \"hst04\",\n",
            "  \"importance\": \"normal\",\n",
            "  \"ack_required\": true,\n",
            "  \"attachments\": []\n",
            "}}\n",
            "---\n",
            "{}\n"
        ),
        HST04_PROTECTED_SECRET
    );
    let m2_raw = concat!(
        "---json\n",
        "{\n",
        "  \"id\": 502,\n",
        "  \"from\": \"agent-beta\",\n",
        "  \"to\": [\"agent-alpha\"],\n",
        "  \"cc\": [],\n",
        "  \"bcc\": [],\n",
        "  \"subject\": \"ack\",\n",
        "  \"created\": \"2026-12-22T04:17:00.000000Z\",\n",
        "  \"thread_id\": null,\n",
        "  \"topic\": null,\n",
        "  \"project\": \"/srv/hst04\",\n",
        "  \"project_slug\": \"hst04\",\n",
        "  \"importance\": \"normal\",\n",
        "  \"ack_required\": false,\n",
        "  \"attachments\": []\n",
        "}\n",
        "---\n",
        "ready\n"
    );
    write_fixture(&m1_path, m1_raw.as_bytes())?;
    write_fixture(&m2_path, m2_raw.as_bytes())?;
    let source_digest_before = blake3_hex(format!("{m1_raw}\0{m2_raw}").as_bytes());

    let mut steps: Vec<JsonValue> = Vec::new();
    let mut idx = 0i64;
    let push_step = |steps: &mut Vec<JsonValue>,
                     idx: &mut i64,
                     case_id: &str,
                     step_name: &str,
                     expected: &str,
                     observed: &str,
                     passed: bool| {
        *idx += 1;
        steps.push(JsonValue::obj(vec![
            ("run", JsonValue::str_val(run_id)),
            ("attempt", JsonValue::from(attempt)),
            ("case", JsonValue::str_val(case_id)),
            ("step", JsonValue::Int(*idx)),
            ("step_name", JsonValue::str_val(step_name)),
            ("os", JsonValue::str_val(host_os_name())),
            ("embedding", JsonValue::str_val("Hosted")),
            ("adapter", JsonValue::str_val("readonly-migration-importer")),
            ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
            ("kernel_fencing", JsonValue::Bool(false)),
            ("expected", JsonValue::str_val(expected)),
            ("observed", JsonValue::str_val(observed)),
            ("passed", JsonValue::Bool(passed)),
        ]));
    };

    // 1. `fos-u8ad`: First real-archive read-only import + replay second time -> 0 duplicates,
    // byte-identical witness.log, source bytes preserved.
    let opts = ImportOptions::default();
    let pass1 = import_mail_archive(&plane_root, &archive_root, &opts)?;
    let plane_jail = ProfileJail::open_existing(&plane_root)?;
    let log_after_1 = fs::read(plane_jail.resolve_rel("witness.log")?)
        .map_err(|e| PlaneError::Io(e.to_string()))?;
    let atlas_after_1 = HostedAtlas::rebuild_from_records(&HostedWitness::verify_and_read_all(
        &plane_jail,
        "witness.log",
    )?)?;
    let cut_after_1 = atlas_after_1.cut_digest();

    let pass2 = import_mail_archive(&plane_root, &archive_root, &opts)?;
    let log_after_2 = fs::read(plane_jail.resolve_rel("witness.log")?)
        .map_err(|e| PlaneError::Io(e.to_string()))?;
    let atlas_after_2 = HostedAtlas::rebuild_from_records(&HostedWitness::verify_and_read_all(
        &plane_jail,
        "witness.log",
    )?)?;
    let cut_after_2 = atlas_after_2.cut_digest();

    let m1_after = fs::read_to_string(&m1_path).map_err(|e| PlaneError::Io(e.to_string()))?;
    let m2_after = fs::read_to_string(&m2_path).map_err(|e| PlaneError::Io(e.to_string()))?;
    let source_preserved = m1_after == m1_raw && m2_after == m2_raw;

    let count = |v: &JsonValue, key: &str| v.get(key).and_then(JsonValue::as_u64).unwrap_or(999);
    let pass1_ok = source_preserved
        && count(&pass1, "letters") == 2
        && count(&pass1, "recipients") == 3
        && count(&pass1, "new") == 3
        && count(&pass1, "already_there") == 0
        && atlas_after_1
            .mail
            .values()
            .all(|m| m.event_seq.is_none() && m.sender == ARCHIVE_IMPORTER_PRINCIPAL);
    push_step(
        &mut steps,
        &mut idx,
        "fos-u8ad",
        "first_readonly_import",
        "preserved=true,letters=2,new=3,already_there=0,history_only=true",
        &format!(
            "preserved={source_preserved},letters={},new={},already_there={},history_only={}",
            count(&pass1, "letters"),
            count(&pass1, "new"),
            count(&pass1, "already_there"),
            atlas_after_1
                .mail
                .values()
                .all(|m| m.event_seq.is_none() && m.sender == ARCHIVE_IMPORTER_PRINCIPAL),
        ),
        pass1_ok,
    );

    let pass2_ok = source_preserved
        && count(&pass2, "new") == 0
        && count(&pass2, "already_there") == 3
        && log_after_1 == log_after_2
        && cut_after_1 == cut_after_2
        && atlas_after_1.applied_seq == atlas_after_2.applied_seq;
    push_step(
        &mut steps,
        &mut idx,
        "fos-u8ad",
        "second_replay_idempotent_zero_duplicates",
        "new=0,already_there=3,log_identical=true,cut_match=true",
        &format!(
            "new={},already_there={},log_identical={},cut_match={}",
            count(&pass2, "new"),
            count(&pass2, "already_there"),
            log_after_1 == log_after_2,
            cut_after_1 == cut_after_2,
        ),
        pass2_ok,
    );

    // Verify §23.7 compatibility alias coverage.
    let aliases_ok = resolve_compat_alias("macro_start_session") == Some("session.start")
        && resolve_compat_alias("send_message") == Some("mail.send")
        && resolve_compat_alias("file_reservation_paths") == Some("lease.acquire")
        && resolve_compat_alias("acquire_build_slot") == Some("slot.acquire")
        && resolve_compat_alias("whois") == Some("agent.show");
    push_step(
        &mut steps,
        &mut idx,
        "fos-u8ad",
        "compat_alias_resolution",
        "aliases_mapped=true",
        &format!("aliases_mapped={aliases_ok}"),
        aliases_ok,
    );

    // 2. `fos-koil`: two weeks with enough operations agree. A gap, or too few
    // operations, do not.
    let days = |compared| {
        [Day {
            compared,
            ..Day::default()
        }; DAYS]
    };
    let (full, few) = (days(300), days(2));
    let mut gap = full;
    gap[6].gap_ms = 1;
    for (name, days, verdict, left_out) in [
        ("two_weeks_agree", &full, Verdict::Agreement, vec![]),
        ("a_gap_pauses_the_clock", &gap, Verdict::NotYet, vec![7]),
        (
            "few_operations_prove_nothing",
            &few,
            Verdict::NotYet,
            vec![],
        ),
    ] {
        let found = judge(days);
        let show = |verdict: Verdict, days: &[usize]| format!("{},{days:?}", verdict.as_str());
        push_step(
            &mut steps,
            &mut idx,
            "fos-koil",
            name,
            &show(verdict, &left_out),
            &show(found.verdict, &found.days_left_out),
            (found.verdict, &found.days_left_out) == (verdict, &left_out),
        );
    }

    // 3. `fos-074o`: the comparison writes nothing into the data of the old service.
    let refused = shadow_record(&archive_root.join("profile"), &archive_root, &[], 0, 1).is_err();
    let untouched = !archive_root.join("profile").exists();
    push_step(
        &mut steps,
        &mut idx,
        "fos-074o",
        "no_profile_inside_a_source",
        "refused=true,untouched=true",
        &format!("refused={refused},untouched={untouched}"),
        refused && untouched,
    );

    let all_passed = steps
        .iter()
        .all(|s| s.get("passed").and_then(JsonValue::as_bool) == Some(true));
    let fixture_digest = blake3_hex(format!("hst04:{source_digest_before}:{cut_after_2}").as_bytes());
    let report = JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::from(attempt)),
        ("os", JsonValue::str_val(host_os_name())),
        ("embedding", JsonValue::str_val("Hosted")),
        ("adapter", JsonValue::str_val("readonly-migration-importer")),
        ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
        ("kernel_fencing", JsonValue::Bool(false)),
        ("fixture_digest", JsonValue::str_val(&fixture_digest)),
        ("atlas_cut_digest", JsonValue::str_val(&cut_after_2)),
        ("cleanup_state", JsonValue::str_val("clean")),
        ("all_passed", JsonValue::Bool(all_passed)),
        ("steps", JsonValue::Array(steps)),
    ]);
    if report.to_canonical_string().contains(HST04_PROTECTED_SECRET) {
        return Err(PlaneError::InvalidInput(
            "redaction breach: HST04 archive secret leaked into report".into(),
        ));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{FosUnixClient, HostedServer};
    use crate::witness::settle_tests::profile;
    use std::cell::Cell;
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::time::{Duration, Instant};

    #[allow(clippy::too_many_arguments)]
    fn format_letter(
        id: i64,
        from: &str,
        to: &[&str],
        cc: &[&str],
        bcc: &[&str],
        subject: &str,
        created: &str,
        thread_id: Option<&str>,
        topic: Option<&str>,
        project_slug: &str,
        body: &str,
    ) -> String {
        let names = |list: &[&str]| {
            JsonValue::Array(list.iter().map(|s| JsonValue::str_val(*s)).collect())
        };
        let header = JsonValue::obj(vec![
            ("id", JsonValue::Int(id)),
            ("from", JsonValue::str_val(from)),
            ("to", names(to)),
            ("cc", names(cc)),
            ("bcc", names(bcc)),
            ("subject", JsonValue::str_val(subject)),
            ("created", JsonValue::str_val(created)),
            (
                "thread_id",
                thread_id.map_or(JsonValue::Null, JsonValue::str_val),
            ),
            ("topic", topic.map_or(JsonValue::Null, JsonValue::str_val)),
            ("project", JsonValue::str_val(format!("/srv/{project_slug}"))),
            ("project_slug", JsonValue::str_val(project_slug)),
            ("importance", JsonValue::str_val("normal")),
            ("ack_required", JsonValue::Bool(true)),
            ("attachments", JsonValue::Array(Vec::new())),
        ]);
        format!("---json\n{}\n---\n{body}", header.to_canonical_string())
    }

    fn write_letter(
        archive: &Path,
        slug: &str,
        ym: (&str, &str),
        filename: &str,
        contents: &str,
    ) -> PathBuf {
        let dir = archive
            .join("projects")
            .join(slug)
            .join("messages")
            .join(ym.0)
            .join(ym.1);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(filename);
        fs::write(&path, contents.as_bytes()).unwrap();
        path
    }

    type TreeSnapshot = BTreeMap<String, (u64, i64, i64, Option<Vec<u8>>)>;

    fn snapshot_tree(root: &Path) -> TreeSnapshot {
        fn walk(base: &Path, cur: &Path, out: &mut TreeSnapshot) {
            let meta = fs::symlink_metadata(cur).unwrap();
            let rel = cur
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let bytes = meta.is_file().then(|| fs::read(cur).unwrap());
            out.insert(rel, (meta.len(), meta.mtime(), meta.mtime_nsec(), bytes));
            if meta.is_dir() {
                let mut entries: Vec<_> = fs::read_dir(cur)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .collect();
                entries.sort();
                for path in entries {
                    walk(base, &path, out);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    #[test]
    fn fos_u8ad_imports_real_archive_shapes_and_skips_threads_dir() {
        let (root, _) = profile("u8ad-shapes");
        let archive = root.join("archive");
        let prof = root.join("plane");

        // Two letters with the EXACT SAME body and different ids.
        let shared_body = format!("same body with secret {HST04_PROTECTED_SECRET}\n");
        write_letter(
            &archive,
            "proj-a",
            ("2026", "12"),
            "2026-12-01T10-00-00Z__dup1__101.md",
            &format_letter(
                101,
                "SenderOne",
                &["Alice"],
                &[],
                &[],
                "first copy",
                "2026-12-01T10:00:00.000001Z",
                Some("t-1"),
                Some("topic-1"),
                "proj-a",
                &shared_body,
            ),
        );
        write_letter(
            &archive,
            "proj-a",
            ("2026", "12"),
            "2026-12-01T10-05-00Z__dup2__102.md",
            &format_letter(
                102,
                "SenderOne",
                &["Alice"],
                &[],
                &[],
                "second copy",
                "2026-12-01T10:05:00.000002Z",
                None,
                None,
                "proj-a",
                &shared_body,
            ),
        );
        // One letter to three `to` recipients (catches recipient left out of stable id).
        write_letter(
            &archive,
            "proj-a",
            ("2026", "12"),
            "2026-12-02T11-00-00Z__three__103.md",
            &format_letter(
                103,
                "SenderTwo",
                &["Alice", "Bob", "Carol"],
                &[],
                &[],
                "three recipients",
                "2026-12-02T11:00:00.123456Z",
                Some("t-2"),
                None,
                "proj-a",
                "hello all three\n",
            ),
        );
        // One letter with `to`, `cc`, and `bcc`, and null thread/topic.
        write_letter(
            &archive,
            "proj-a",
            ("2026", "12"),
            "2026-12-03T12-00-00Z__ccbcc__104.md",
            &format_letter(
                104,
                "SenderThree",
                &["Alice"],
                &["Dave"],
                &["Erin"],
                "with cc and bcc",
                "2026-12-03T12:00:00.654321Z",
                None,
                None,
                "proj-a",
                "secret cc/bcc body\n",
            ),
        );
        // Another project for `--project` filtering check.
        write_letter(
            &archive,
            "proj-b",
            ("2026", "12"),
            "2026-12-04T09-00-00Z__other__201.md",
            &format_letter(
                201,
                "OtherSender",
                &["Frank"],
                &[],
                &[],
                "other project",
                "2026-12-04T09:00:00.000000Z",
                None,
                None,
                "proj-b",
                "other body\n",
            ),
        );
        // `messages/threads` holds no letters and must be ignored even if containing `.md`.
        let threads_dir = archive.join("projects/proj-a/messages/threads");
        fs::create_dir_all(&threads_dir).unwrap();
        fs::write(threads_dir.join("thread-summary.md"), "not a letter\n").unwrap();

        let opts = ImportOptions {
            project: Some("proj-a".into()),
            dry_run: false,
            skip_unreadable: false,
        };
        let rep = import_mail_archive(&prof, &archive, &opts).unwrap();
        assert_eq!(rep.get("files_seen").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(rep.get("letters").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(rep.get("recipients").and_then(JsonValue::as_u64), Some(8));
        assert_eq!(rep.get("new").and_then(JsonValue::as_u64), Some(8));
        assert_eq!(rep.get("already_there").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(rep.get("threads_files").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(
            rep.get("first_date").and_then(JsonValue::as_str),
            Some("2026-12-01T10:00:00.000001Z")
        );
        assert_eq!(
            rep.get("last_date").and_then(JsonValue::as_str),
            Some("2026-12-03T12:00:00.654321Z")
        );
        let not_imp = rep.get("not_imported").expect("not_imported");
        assert!(not_imp.get("read_state").is_some());
        assert!(not_imp.get("acknowledged_state").is_some());
        assert!(not_imp.get("attachments").is_some());

        let pj = ProfileJail::open_existing(&prof).unwrap();
        let records = HostedWitness::verify_and_read_all(&pj, "witness.log").unwrap();
        assert_eq!(records.len(), 8);
        let raw_log = fs::read_to_string(pj.resolve_rel("witness.log").unwrap()).unwrap();
        assert!(!raw_log.contains(HST04_PROTECTED_SECRET));
        let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
        assert_eq!(atlas.mail.len(), 8);

        // Two same-body letters got distinct stable IDs with identical body_digest.
        let id_101 = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "proj-a", 101, "Alice");
        let id_102 = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "proj-a", 102, "Alice");
        assert_ne!(id_101, id_102);
        assert_eq!(atlas.mail[&id_101].body_digest, atlas.mail[&id_102].body_digest);

        // Three recipients of id 103 got 3 distinct rows.
        for r in ["Alice", "Bob", "Carol"] {
            let id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "proj-a", 103, r);
            let m = atlas.mail.get(&id).expect("recipient row present");
            assert_eq!(m.recipient, r);
            assert_eq!(m.event_seq, None);
            assert_eq!(m.imported.as_ref().unwrap().recipient_kind, "to");
        }
        // cc & bcc rows recorded with their recipient_kind and null thread_id/topic.
        for (r, kind) in [("Alice", "to"), ("Dave", "cc"), ("Erin", "bcc")] {
            let id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "proj-a", 104, r);
            let origin = atlas.mail[&id].imported.as_ref().unwrap();
            assert_eq!(origin.recipient_kind, kind);
            assert_eq!(origin.thread_id, None);
            assert_eq!(origin.topic, None);
            assert_eq!(origin.created, "2026-12-03T12:00:00.654321Z");
        }
        // proj-b was excluded by `--project proj-a`.
        let id_201 = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "proj-b", 201, "Frank");
        assert!(!atlas.mail.contains_key(&id_201));

        // Atlas JSON exposes imported origin and date.
        let atlas_json = atlas.to_query_json().to_canonical_string();
        assert!(atlas_json.contains("2026-12-03T12:00:00.654321Z"));
        assert!(atlas_json.contains("\"archive_kind\":\"mcp-agent-mail\""));
        assert!(!atlas_json.contains(HST04_PROTECTED_SECRET));

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_u8ad_second_run_writes_nothing_and_archive_is_untouched() {
        let (root, _) = profile("u8ad-idempotent");
        let archive = root.join("archive");
        let prof = root.join("plane");
        write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__one__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob", "Carol"],
                &[],
                &[],
                "hello",
                "2026-12-10T01:00:00.000000Z",
                Some("t1"),
                None,
                "p",
                "body one\n",
            ),
        );
        let before = snapshot_tree(&archive);

        let r1 = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(r1.get("new").and_then(JsonValue::as_u64), Some(2));
        assert_eq!(r1.get("already_there").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(snapshot_tree(&archive), before, "pass 1 modified archive");

        let log_path = prof.join("witness.log");
        let view_path = prof.join("atlas.view");
        let log_bytes_1 = fs::read(&log_path).unwrap();
        let view_meta_1 = fs::metadata(&view_path).unwrap();
        let view_bytes_1 = fs::read(&view_path).unwrap();
        let r2 = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(r2.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(r2.get("already_there").and_then(JsonValue::as_u64), Some(2));
        assert_eq!(
            fs::read(&log_path).unwrap(),
            log_bytes_1,
            "second run changed witness.log bytes"
        );
        let view_meta_2 = fs::metadata(&view_path).unwrap();
        assert_eq!(
            (
                view_meta_2.ino(),
                view_meta_2.mtime(),
                view_meta_2.mtime_nsec(),
                fs::read(&view_path).unwrap(),
            ),
            (
                view_meta_1.ino(),
                view_meta_1.mtime(),
                view_meta_1.mtime_nsec(),
                view_bytes_1,
            ),
            "healthy second run must not rewrite atlas.view"
        );
        assert_eq!(snapshot_tree(&archive), before, "pass 2 modified archive");

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_u8ad_fifo_symlink_and_dir_named_md_finish_within_two_seconds() {
        let (root, _) = profile("u8ad-special-files");
        let archive = root.join("archive");
        let prof = root.join("plane");
        let month_dir = archive.join("projects/p/messages/2026/12");
        fs::create_dir_all(&month_dir).unwrap();

        // One real letter.
        write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__real__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "real",
                "2026-12-10T01:00:00.000000Z",
                None,
                None,
                "p",
                "real body\n",
            ),
        );
        // A FIFO named `fifo.md` in the month folder.
        let fifo_path = month_dir.join("fifo.md");
        let mkfifo = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
        assert!(mkfifo.success(), "mkfifo failed");

        // A symlink named `link.md` pointing to a valid letter outside the archive.
        let outside = root.join("outside.md");
        fs::write(
            &outside,
            format_letter(
                99,
                "Mallory",
                &["Bob"],
                &[],
                &[],
                "outside",
                "2026-12-10T02:00:00.000000Z",
                None,
                None,
                "p",
                "outside secret\n",
            ),
        )
        .unwrap();
        let link_path = month_dir.join("link.md");
        symlink(&outside, &link_path).unwrap();

        // A directory named `x.md` containing a nested `.md` file.
        let dir_md = month_dir.join("x.md");
        fs::create_dir_all(&dir_md).unwrap();
        fs::write(
            dir_md.join("nested.md"),
            format_letter(
                100,
                "Mallory",
                &["Bob"],
                &[],
                &[],
                "nested",
                "2026-12-10T03:00:00.000000Z",
                None,
                None,
                "p",
                "nested body\n",
            ),
        )
        .unwrap();

        // Without `--skip-unreadable`, special files and `.md` directories MUST refuse
        // within 2 seconds without creating the profile directory.
        let t0 = Instant::now();
        let err = import_mail_archive(&prof, &archive, &ImportOptions::default())
            .expect_err("FIFO, symlink, and dir named .md must refuse without --skip-unreadable");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "refused import took too long: {:?}",
            t0.elapsed()
        );
        assert!(!prof.exists(), "refused import must not create profile");
        let err_msg = err.to_string();
        for expected in ["fifo.md", "link.md", "x.md", "x.md/nested.md"] {
            assert!(
                err_msg.contains(expected),
                "refusal must name `{expected}`, got: {err_msg}"
            );
        }

        // With `--skip-unreadable`, all 4 non-letter entries are counted and reported,
        // and only the single real letter is imported.
        let t1 = Instant::now();
        let rep = import_mail_archive(
            &prof,
            &archive,
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "import with --skip-unreadable took too long: {:?}",
            t1.elapsed()
        );
        assert_eq!(rep.get("files_seen").and_then(JsonValue::as_u64), Some(5));
        assert_eq!(rep.get("letters").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep.get("new").and_then(JsonValue::as_u64), Some(1));
        let lo = rep.get("left_out").unwrap();
        assert_eq!(lo.get("total").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(
            lo.get("by_reason")
                .and_then(|m| m.get("not_regular_file"))
                .and_then(JsonValue::as_u64),
            Some(3)
        );
        assert_eq!(
            lo.get("by_reason")
                .and_then(|m| m.get("unexpected_path"))
                .and_then(JsonValue::as_u64),
            Some(1)
        );

        // Direct open via read_stable_archive_file (using open_regular_file) also refuses
        // FIFO, symlink, and directory `x.md` non-blockingly within 2 seconds each.
        for special in [&fifo_path, &link_path, &dir_md] {
            let start = Instant::now();
            let err = read_stable_archive_file(special, &[], None)
                .expect_err("special path must be refused as non-regular");
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "{} took {:?}",
                special.display(),
                start.elapsed()
            );
            assert_eq!(err.0, UnreadableReason::NotRegularFile, "{}", special.display());
        }

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_u8ad_killed_after_each_of_first_ten_records_resumes_identically() {
        let (root, _) = profile("u8ad-crash-resume");
        let archive = root.join("archive");
        for i in 1..=12i64 {
            write_letter(
                &archive,
                "p",
                ("2026", "12"),
                &format!("2026-12-10T01-{i:02}-00Z__msg__{i}.md"),
                &format_letter(
                    i,
                    "Alice",
                    &["Bob"],
                    &[],
                    &[],
                    &format!("subject {i}"),
                    &format!("2026-12-10T01:{i:02}:00.000000Z"),
                    Some("t"),
                    None,
                    "p",
                    &format!("body {i}\n"),
                ),
            );
        }

        let baseline_prof = root.join("baseline");
        let base_rep =
            import_mail_archive(&baseline_prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(base_rep.get("new").and_then(JsonValue::as_u64), Some(12));
        let base_jail = ProfileJail::open_existing(&baseline_prof).unwrap();
        let base_records = HostedWitness::verify_and_read_all(&base_jail, "witness.log").unwrap();
        let base_atlas = HostedAtlas::rebuild_from_records(&base_records).unwrap();
        let base_rows: Vec<_> = base_records
            .iter()
            .map(|r| (r.op_id.clone(), r.principal.clone(), r.kind, r.payload.clone()))
            .collect();

        for k in 1..=10usize {
            let prof = root.join(format!("killed-{k}"));
            let hooks = ImportHooks {
                after_file_read: None,
                stop_after_writes: Some(k),
                batch_size: None,
            };
            let cut = import_mail_archive_with(&prof, &archive, &ImportOptions::default(), &hooks);
            let err = cut.expect_err("kill must abort mid-run");
            assert!(
                matches!(err, PlaneError::TransportInterrupted(_)),
                "kill at {k} must abort with TransportInterrupted, got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("{k} of 12 records were written to witness.log"))
                    && msg.contains("run the same command again to finish the rest"),
                "kill at {k} must report progress and retry guidance, got: {msg}"
            );
            // Also append a torn half-line on k == 5 to verify torn-tail recovery.
            if k == 5 {
                let log_path = prof.join("witness.log");
                let mut raw = fs::read(&log_path).unwrap();
                raw.extend_from_slice(b"{\"seq\":6,\"op_id\":\"torn");
                fs::write(&log_path, raw).unwrap();
            }

            let resumed = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
            assert_eq!(
                resumed.get("already_there").and_then(JsonValue::as_u64),
                Some(k as u64),
                "kill {k}"
            );
            assert_eq!(
                resumed.get("new").and_then(JsonValue::as_u64),
                Some((12 - k) as u64),
                "kill {k}"
            );
            let jail = ProfileJail::open_existing(&prof).unwrap();
            let recs = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
            let rows: Vec<_> = recs
                .iter()
                .map(|r| (r.op_id.clone(), r.principal.clone(), r.kind, r.payload.clone()))
                .collect();
            assert_eq!(rows, base_rows, "kill {k} rows differ from uninterrupted run");
            let atlas = HostedAtlas::rebuild_from_records(&recs).unwrap();
            assert_eq!(
                atlas.cut_digest(),
                base_atlas.cut_digest(),
                "kill {k} cut_digest differs"
            );
        }

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_u8ad_live_inbox_unchanged_after_1000_old_letters_and_server_refused() {
        let (root, _) = profile("u8ad-live-inbox");
        let prof = root.join("plane");
        let archive = root.join("archive");

        // Build 1,000 old letters addressed to `agent-beta`.
        for i in 1..=1000i64 {
            write_letter(
                &archive,
                "hist",
                ("2025", "06"),
                &format!("2025-06-01T00-00-00Z__old__{i:04}.md"),
                &format_letter(
                    i,
                    "OldSender",
                    &["agent-beta"],
                    &[],
                    &[],
                    &format!("old {i}"),
                    "2025-06-01T00:00:00.000000Z",
                    None,
                    None,
                    "hist",
                    "old archive body\n",
                ),
            );
        }

        // Start a live plane, register alpha & beta, send 2 unread/unacked letters to beta.
        let jail = ProfileJail::open(&prof).unwrap();
        let server = HostedServer::start(jail.clone()).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        fos.call(
            "agent-alpha",
            true,
            "op-reg-a",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("alpha"))]),
        )
        .unwrap();
        fos.call(
            "agent-beta",
            true,
            "op-reg-b",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("beta"))]),
        )
        .unwrap();
        for (op, key, subj) in [("op-m1", "k1", "live-1"), ("op-m2", "k2", "live-2")] {
            server
                .state()
                .lock()
                .unwrap()
                .faults_mut()
                .drop_next_mail_ack = true;
            let res = fos.call(
                "agent-alpha",
                true,
                op,
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", JsonValue::str_val("agent-beta")),
                    ("idempotency_key", JsonValue::str_val(key)),
                    ("subject", JsonValue::str_val(subj)),
                    ("body", JsonValue::str_val("live body")),
                ]),
            );
            assert!(matches!(res, Err(PlaneError::TransportInterrupted(_))));
        }

        // While the server runs, import-archive MUST refuse (even in --dry-run!).
        for dry_run in [false, true] {
            let err = import_mail_archive(
                &prof,
                &archive,
                &ImportOptions {
                    dry_run,
                    ..ImportOptions::default()
                },
            )
            .expect_err("import must refuse while a server serves the profile");
            assert!(
                matches!(err, PlaneError::ServerRunning(_)),
                "dry_run={dry_run}: expected ServerRunning, got {err:?}"
            );
        }
        assert!(server.shutdown().unwrap());

        let live_inbox_snapshot = |atlas: &HostedAtlas| -> Vec<(String, u64, String, bool)> {
            let mut rows: Vec<_> = atlas
                .mail
                .values()
                .filter(|m| m.recipient == "agent-beta" && m.event_seq.is_some())
                .map(|m| {
                    (
                        m.message_id.clone(),
                        m.event_seq.unwrap(),
                        m.subject.clone(),
                        m.acked,
                    )
                })
                .collect();
            rows.sort_by_key(|(_, seq, _, _)| *seq);
            rows
        };
        let unacked_live_count = |atlas: &HostedAtlas| -> usize {
            atlas
                .mail
                .values()
                .filter(|m| m.recipient == "agent-beta" && m.event_seq.is_some() && !m.acked)
                .count()
        };

        let atlas_before = HostedAtlas::rebuild_from_records(
            &HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap(),
        )
        .unwrap();
        let inbox_before = live_inbox_snapshot(&atlas_before);
        assert_eq!(inbox_before.len(), 2);
        assert_eq!(inbox_before[0].1, 1);
        assert_eq!(inbox_before[1].1, 2);
        assert_eq!(unacked_live_count(&atlas_before), 2);

        // Import 1,000 old letters.
        let rep = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(rep.get("new").and_then(JsonValue::as_u64), Some(1000));

        let atlas_after = HostedAtlas::rebuild_from_records(
            &HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap(),
        )
        .unwrap();
        assert_eq!(
            live_inbox_snapshot(&atlas_after),
            inbox_before,
            "live inbox changed after importing 1,000 old letters"
        );
        assert_eq!(
            unacked_live_count(&atlas_after),
            2,
            "imported letters must not count as unacknowledged mail"
        );
        let imp_id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "hist", 1, "agent-beta");
        assert_eq!(atlas_after.mail[&imp_id].event_seq, None);

        // Nobody can acknowledge an imported letter.
        let mut try_ack_atlas = atlas_after.clone();
        let temp_witness = HostedWitness::open(&jail, "witness.log").unwrap();
        let ack_seq = temp_witness.head_seq() + 1;
        let ack_prev = temp_witness.head_hash().to_owned();
        let ack_payload = JsonValue::obj(vec![("message_id", JsonValue::str_val(&imp_id))]);
        let ack_hash = crate::witness::WitnessRecord::compute_hash(
            ack_seq,
            &ack_prev,
            "op-ack-imported",
            "agent-beta",
            WitnessKind::MailAck,
            &ack_payload,
        );
        let fake_ack = crate::witness::WitnessRecord {
            seq: ack_seq,
            prev_hash: ack_prev,
            op_id: "op-ack-imported".into(),
            principal: "agent-beta".into(),
            kind: WitnessKind::MailAck,
            payload: ack_payload,
            record_hash: ack_hash,
        };
        assert!(
            try_ack_atlas.apply(&fake_ack).is_err(),
            "acknowledging an imported letter must be refused"
        );
        drop(temp_witness);

        // Restart the plane and send a 3rd live letter -> its inbox number MUST be 3, not 1003!
        let server2 = HostedServer::start(jail.clone()).unwrap();
        let mut fos2 = FosUnixClient::new(server2.nerve_socket().to_path_buf());
        let sent3 = fos2
            .call(
                "agent-alpha",
                true,
                "op-m3",
                "mail.send",
                JsonValue::obj(vec![
                    ("recipient", JsonValue::str_val("agent-beta")),
                    ("idempotency_key", JsonValue::str_val("k3")),
                    ("subject", JsonValue::str_val("live-3")),
                    ("body", JsonValue::str_val("live body 3")),
                ]),
            )
            .unwrap();
        let msg3_id = sent3
            .get("data")
            .and_then(|d| d.get("message_id"))
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_owned();
        assert!(server2.shutdown().unwrap());
        let atlas_final = HostedAtlas::rebuild_from_records(
            &HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap(),
        )
        .unwrap();
        assert_eq!(
            atlas_final.mail[&msg3_id].event_seq,
            Some(3),
            "next live letter after 1,000 imported letters must take inbox seq 3, not 1003"
        );

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_u8ad_foreign_sender_matching_plane_principal_does_not_impersonate_them() {
        let (root, _) = profile("u8ad-no-impersonate");
        let prof = root.join("plane");
        let archive = root.join("archive");

        let jail = ProfileJail::open(&prof).unwrap();
        let server = HostedServer::start(jail.clone()).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        fos.call(
            "agent-alpha",
            true,
            "op-reg-alpha",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("alpha"))]),
        )
        .unwrap();
        assert!(server.shutdown().unwrap());
        let alpha_seqs_before = HostedAtlas::rebuild_from_records(
            &HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap(),
        )
        .unwrap()
            .sessions
            .values()
            .find(|s| s.principal == "agent-alpha")
            .unwrap()
            .event_seqs
            .clone();

        // Archive letter claims `from: "agent-alpha"` — a real principal of this plane!
        write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-10T05-00-00Z__forged__7.md",
            &format_letter(
                7,
                "agent-alpha",
                &["agent-beta"],
                &[],
                &[],
                "not really sent by plane alpha",
                "2026-12-10T05:00:00.000000Z",
                None,
                None,
                "p",
                "claim body\n",
            ),
        );
        import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();

        let recs = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let mail_rec = recs
            .iter()
            .find(|r| r.kind == WitnessKind::MailDeliver)
            .expect("imported MailDeliver record");
        assert_eq!(
            mail_rec.principal, ARCHIVE_IMPORTER_PRINCIPAL,
            "Witness principal must be importer, never claimed foreign sender"
        );
        assert_ne!(mail_rec.principal, "agent-alpha");

        let atlas = HostedAtlas::rebuild_from_records(&recs).unwrap();
        let id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "p", 7, "agent-beta");
        let row = &atlas.mail[&id];
        assert_eq!(row.sender, ARCHIVE_IMPORTER_PRINCIPAL);
        assert_ne!(row.sender, "agent-alpha");
        assert_eq!(row.imported.as_ref().unwrap().claimed_sender, "agent-alpha");
        let alpha_seqs_after = atlas
            .sessions
            .values()
            .find(|s| s.principal == "agent-alpha")
            .unwrap()
            .event_seqs
            .clone();
        assert_eq!(
            alpha_seqs_after, alpha_seqs_before,
            "imported letter must not attach to agent-alpha's session history"
        );

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_u8ad_conflicts_refusals_dry_run_mid_read_change_and_legacy_log_compat() {
        let (root, _) = profile("u8ad-refusals");
        let archive = root.join("archive");
        let prof = root.join("plane");

        // 1. `--dry-run` returns the exact same report and writes nothing (not even profile dir).
        let letter_path = write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__one__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "subj",
                "2026-12-10T01:00:00.000000Z",
                None,
                None,
                "p",
                "original body\n",
            ),
        );
        let dry_rep = import_mail_archive(
            &prof,
            &archive,
            &ImportOptions {
                dry_run: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert!(!prof.exists(), "--dry-run must not create profile dir or log");
        let real_rep = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(dry_rep, real_rep, "--dry-run must produce exact same report");

        // 2. Digest conflict (same stable id, changed file content) refuses and names BOTH digests.
        let old_digest = blake3_hex(&fs::read(&letter_path).unwrap());
        let modified = format_letter(
            1,
            "Alice",
            &["Bob"],
            &[],
            &[],
            "subj",
            "2026-12-10T01:00:00.000000Z",
            None,
            None,
            "p",
            "TAMPERED body\n",
        );
        fs::write(&letter_path, modified.as_bytes()).unwrap();
        let new_digest = blake3_hex(modified.as_bytes());
        assert_ne!(old_digest, new_digest);
        let log_before_conflict = fs::read(prof.join("witness.log")).unwrap();
        let conflict_err = import_mail_archive(&prof, &archive, &ImportOptions::default())
            .expect_err("digest conflict must refuse, never count as already_there");
        let conflict_msg = conflict_err.to_string();
        assert!(
            conflict_msg.contains(&old_digest) && conflict_msg.contains(&new_digest),
            "conflict refusal must name both digests ({old_digest}, {new_digest}), got: {conflict_msg}"
        );
        assert_eq!(fs::read(prof.join("witness.log")).unwrap(), log_before_conflict);

        // 3. Unreadable files (>4 MiB, missing/wrong field, bad created) refuse atomically without
        // `--skip-unreadable`, and import the rest with `--skip-unreadable` (first 20 + `more`).
        let bad_archive = root.join("bad-archive");
        let bad_prof = root.join("bad-plane");
        write_letter(
            &bad_archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__good__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "good",
                "2026-12-10T01:00:00.000000Z",
                None,
                None,
                "p",
                "ok\n",
            ),
        );
        // Oversized > 4 MiB file.
        let huge_body = "x".repeat(MAX_ARCHIVE_FILE_BYTES as usize + 64);
        write_letter(
            &bad_archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-01-00Z__huge__2.md",
            &format_letter(
                2,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "huge",
                "2026-12-10T01:01:00.000000Z",
                None,
                None,
                "p",
                &huge_body,
            ),
        );
        // 24 more bad files (missing `id`, no header, no name, bad date) -> 25 total left out.
        // One kind has no other fault: a reply gives the recipient as a name.
        let to_a_sentence = format_letter(
            10,
            "Alice",
            &["obey, all of you"],
            &[],
            &[],
            "s",
            "2026-12-10T01:00:00.000000Z",
            None,
            None,
            "p",
            "no name\n",
        );
        for n in 0..24 {
            let content = match n % 4 {
                0 => "---json\n{\"from\":\"A\",\"to\":[\"B\"]}\n---\nmissing id\n",
                1 => "not frontmatter at all\n",
                2 => to_a_sentence.as_str(),
                _ => "---json\n{\"id\":9,\"from\":\"A\",\"to\":[\"B\"],\"cc\":[],\"bcc\":[],\"subject\":\"s\",\"created\":\"not-a-date\",\"thread_id\":null,\"topic\":null,\"project\":\"/p\",\"project_slug\":\"p\",\"importance\":\"normal\",\"ack_required\":false,\"attachments\":[]}\n---\nbad date\n",
            };
            write_letter(
                &bad_archive,
                "p",
                ("2026", "12"),
                &format!("2026-12-10T02-{n:02}-00Z__bad__{n}.md"),
                content,
            );
        }
        let refuse_err = import_mail_archive(&bad_prof, &bad_archive, &ImportOptions::default())
            .expect_err("unreadable files must refuse without --skip-unreadable");
        assert!(!bad_prof.exists(), "refused import must write nothing");
        assert!(refuse_err.to_string().contains("too_large"));

        let skip_rep = import_mail_archive(
            &bad_prof,
            &bad_archive,
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(skip_rep.get("files_seen").and_then(JsonValue::as_u64), Some(26));
        assert_eq!(skip_rep.get("letters").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(skip_rep.get("new").and_then(JsonValue::as_u64), Some(1));
        let lo = skip_rep.get("left_out").unwrap();
        assert_eq!(lo.get("total").and_then(JsonValue::as_u64), Some(25));
        assert_eq!(
            lo.get("files").and_then(JsonValue::as_array).map(|a| a.len()),
            Some(20)
        );
        assert_eq!(lo.get("more").and_then(JsonValue::as_u64), Some(5));
        assert_eq!(
            lo.get("by_reason")
                .and_then(|m| m.get("too_large"))
                .and_then(JsonValue::as_u64),
            Some(1)
        );

        // 4. Mid-read file change: changes once -> retried and succeeds; changes twice -> unreadable.
        let live_archive = root.join("live-archive");
        let live_file = write_letter(
            &live_archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__live__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "v1",
                "2026-12-10T01:00:00.000000Z",
                None,
                None,
                "p",
                "v1\n",
            ),
        );
        let v2 = format_letter(
            1,
            "Alice",
            &["Bob"],
            &[],
            &[],
            "v2",
            "2026-12-10T01:00:00.000000Z",
            None,
            None,
            "p",
            "version two longer\n",
        );
        let once_hook = |path: &Path, attempt: usize| {
            if attempt == 0 {
                fs::write(path, v2.as_bytes()).unwrap();
            }
        };
        let live_prof_1 = root.join("live-prof-1");
        let ok_after_retry = import_mail_archive_with(
            &live_prof_1,
            &live_archive,
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&once_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .expect("single mid-read change should succeed on retry");
        assert_eq!(ok_after_retry.get("new").and_then(JsonValue::as_u64), Some(1));

        let n = Cell::new(0usize);
        let twice_hook = |path: &Path, _attempt: usize| {
            let count = n.get() + 1;
            n.set(count);
            let next = format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                &format!("churn-{count}"),
                "2026-12-10T01:00:00.000000Z",
                None,
                None,
                "p",
                &"z".repeat(count * 10),
            );
            fs::write(path, next.as_bytes()).unwrap();
        };
        let live_prof_2 = root.join("live-prof-2");
        let churn_rep = import_mail_archive_with(
            &live_prof_2,
            &live_archive,
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
            &ImportHooks {
                after_file_read: Some(&twice_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .unwrap();
        assert_eq!(churn_rep.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(
            churn_rep
                .get("left_out")
                .and_then(|l| l.get("by_reason"))
                .and_then(|m| m.get("changed_during_read"))
                .and_then(JsonValue::as_u64),
            Some(1)
        );
        let _ = live_file;

        // 5. Legacy `imp_mail_<16hex>` Witness logs still open and show those letters as before.
        let legacy_prof = root.join("legacy");
        let legacy_jail = ProfileJail::open(&legacy_prof).unwrap();
        let mut legacy_witness = HostedWitness::open(&legacy_jail, "witness.log").unwrap();
        let legacy_id = "imp_mail_0123456789abcdef";
        legacy_witness
            .append(
                &format!("op-{legacy_id}"),
                "old-sender",
                WitnessKind::MailDeliver,
                JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(legacy_id)),
                    ("recipient", JsonValue::str_val("old-recipient")),
                    ("idempotency_key", JsonValue::str_val(legacy_id)),
                    ("subject", JsonValue::str_val("legacy subject")),
                    ("body_digest", JsonValue::str_val(blake3_hex(b"legacy"))),
                ]),
            )
            .unwrap();
        let legacy_atlas =
            HostedAtlas::rebuild_from_witness(&legacy_jail, "witness.log", "atlas.view").unwrap();
        let row = legacy_atlas
            .mail
            .get(legacy_id)
            .expect("legacy imp_mail_<16hex> must still open");
        assert_eq!(row.sender, "old-sender");
        assert_eq!(row.recipient, "old-recipient");
        assert_eq!(row.subject, "legacy subject");
        assert_eq!(row.event_seq, None);
        assert_eq!(row.imported, None);
        // Legacy row serializes without extra `"imported"` key.
        let legacy_json = legacy_atlas.to_query_json();
        let mail_rows = legacy_json
            .get("mail")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(mail_rows.len(), 1);
        assert!(mail_rows[0].get("imported").is_none());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_u8ad_replay_refuses_mixed_import_id_and_origin_forms() {
        let (root, _) = profile("u8ad-mixed-forms");
        let sample_origin = JsonValue::obj(vec![
            ("archive_kind", JsonValue::str_val(MAIL_ARCHIVE_KIND)),
            ("project_slug", JsonValue::str_val("p")),
            ("archive_message_id", JsonValue::Int(1)),
            ("created", JsonValue::str_val("2026-12-10T01:00:00.000000Z")),
            (
                "path",
                JsonValue::str_val("projects/p/messages/2026/12/a.md"),
            ),
            ("file_digest", JsonValue::str_val(blake3_hex(b"file"))),
            ("claimed_sender", JsonValue::str_val("Alice")),
            ("recipient_kind", JsonValue::str_val("to")),
            ("thread_id", JsonValue::Null),
            ("topic", JsonValue::Null),
            ("importance", JsonValue::str_val("normal")),
            ("ack_required", JsonValue::Bool(false)),
        ]);

        // 1. 32-hex imp_mail id WITHOUT `imported` must be refused at replay.
        let j1 = ProfileJail::open(&root.join("mix-32-no-origin")).unwrap();
        let mut w1 = HostedWitness::open(&j1, "witness.log").unwrap();
        let id32 = "imp_mail_0123456789abcdef0123456789abcdef";
        w1.append(
            &format!("op-{id32}"),
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::MailDeliver,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(id32)),
                ("recipient", JsonValue::str_val("Bob")),
                ("idempotency_key", JsonValue::str_val(id32)),
                ("subject", JsonValue::str_val("s")),
                ("body_digest", JsonValue::str_val(blake3_hex(b"b"))),
            ]),
        )
        .unwrap();
        assert!(matches!(
            HostedAtlas::rebuild_from_witness(&j1, "witness.log", "atlas.view"),
            Err(PlaneError::ChainTampered(_))
        ));

        // 2. 16-hex imp_mail id WITH `imported` must be refused at replay.
        let j2 = ProfileJail::open(&root.join("mix-16-with-origin")).unwrap();
        let mut w2 = HostedWitness::open(&j2, "witness.log").unwrap();
        let id16 = "imp_mail_0123456789abcdef";
        w2.append(
            &format!("op-{id16}"),
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::MailDeliver,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(id16)),
                ("recipient", JsonValue::str_val("Bob")),
                ("idempotency_key", JsonValue::str_val(id16)),
                ("subject", JsonValue::str_val("s")),
                ("body_digest", JsonValue::str_val(blake3_hex(b"b"))),
                ("imported", sample_origin.clone()),
            ]),
        )
        .unwrap();
        assert!(matches!(
            HostedAtlas::rebuild_from_witness(&j2, "witness.log", "atlas.view"),
            Err(PlaneError::ChainTampered(_))
        ));

        // 3. Live `msg_1` WITH `imported` must be refused at replay.
        let j3 = ProfileJail::open(&root.join("mix-live-with-origin")).unwrap();
        let mut w3 = HostedWitness::open(&j3, "witness.log").unwrap();
        w3.append(
            "op-live-1",
            "Alice",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.send")),
                ("recipient", JsonValue::str_val("Bob")),
                ("idempotency_key", JsonValue::str_val("k1")),
            ]),
        )
        .unwrap();
        w3.append(
            "op-live-1",
            "Alice",
            WitnessKind::MailIntent,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_1")),
                ("recipient", JsonValue::str_val("Bob")),
                ("idempotency_key", JsonValue::str_val("k1")),
            ]),
        )
        .unwrap();
        w3.append(
            "op-live-1",
            "Alice",
            WitnessKind::MailDeliver,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_1")),
                ("recipient", JsonValue::str_val("Bob")),
                ("idempotency_key", JsonValue::str_val("k1")),
                ("subject", JsonValue::str_val("s")),
                ("body_digest", JsonValue::str_val(blake3_hex(b"b"))),
                ("imported", sample_origin),
            ]),
        )
        .unwrap();
        assert!(matches!(
            HostedAtlas::rebuild_from_witness(&j3, "witness.log", "atlas.view"),
            Err(PlaneError::ChainTampered(_))
        ));

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_u8ad_refuses_colliding_op_id_before_appending_witness() {
        let (root, _) = profile("u8ad-opid-collision");
        let prof = root.join("plane");
        let arch = root.join("archive");
        let created = "2026-12-10T01:00:00.000000Z";
        write_letter(
            &arch,
            "proj",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__collide__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "collide",
                created,
                None,
                None,
                "proj",
                "body",
            ),
        );
        let colliding_id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "proj", 1, "Bob");
        let colliding_op_id = format!("op-{colliding_id}");

        let jail = ProfileJail::open(&prof).unwrap();
        let mut witness = HostedWitness::open(&jail, "witness.log").unwrap();
        witness
            .append(
                &colliding_op_id,
                "Alice",
                WitnessKind::OpIntent,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.send")),
                    ("recipient", JsonValue::str_val("Bob")),
                    ("idempotency_key", JsonValue::str_val("live-k")),
                ]),
            )
            .unwrap();
        drop(witness);
        let log_before = fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap();

        let err = import_mail_archive(&prof, &arch, &ImportOptions::default())
            .expect_err("colliding op_id must be refused by atlas.can_import_mail before append");
        assert!(
            matches!(err, PlaneError::OperationTaken(_)),
            "expected OperationTaken, got {err:?}"
        );
        let log_after = fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap();
        assert_eq!(
            log_before, log_after,
            "refused import must not append any record to witness.log"
        );

        fs::remove_dir_all(&root).unwrap();
    }

    struct CleanupDir(PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    #[test]
    fn fos_u8ad_unexpected_paths_non_utf8_and_symlinks_are_counted_and_refused() {
        let (root, _) = profile("u8ad-walk-accounting");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        let prof = root.join("plane");

        // 1 valid letter.
        write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__valid__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "valid",
                "2026-12-10T01:00:00.000000Z",
                None,
                None,
                "p",
                "valid body\n",
            ),
        );

        // `messages/threads/` is the sole folder left out on purpose; report its file count.
        let threads = archive.join("projects/p/messages/threads");
        fs::create_dir_all(threads.join("nested")).unwrap();
        fs::write(threads.join("t1.md"), "thread 1\n").unwrap();
        fs::write(threads.join("t2.md"), "thread 2\n").unwrap();
        fs::write(threads.join("nested/t3.md"), "thread 3\n").unwrap();

        // Unexpected placements that must NOT silently vanish:
        // (1) letter directly under messages/<YYYY>/
        fs::write(
            archive.join("projects/p/messages/2026/direct.md"),
            format_letter(
                2,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "direct",
                "2026-12-10T01:01:00.000000Z",
                None,
                None,
                "p",
                "direct\n",
            ),
        )
        .unwrap();
        // (2) letter under invalid month `13/`
        let bad_month = archive.join("projects/p/messages/2026/13");
        fs::create_dir_all(&bad_month).unwrap();
        fs::write(bad_month.join("month13.md"), "bad month\n").unwrap();
        // (3) letter in deeper folder below <MM>/
        let deep_dir = archive.join("projects/p/messages/2026/12/sub");
        fs::create_dir_all(&deep_dir).unwrap();
        fs::write(deep_dir.join("deep.md"), "deep\n").unwrap();
        // (4) non-.md file in <MM>/
        fs::write(archive.join("projects/p/messages/2026/12/notes.txt"), "txt\n").unwrap();

        // Symlinked directory nodes that must NOT silently vanish:
        let outside = root.join("outside-tree");
        write_letter(
            &outside,
            "ext",
            ("2026", "12"),
            "2026-12-10T02-00-00Z__ext__9.md",
            &format_letter(
                9,
                "Mallory",
                &["Bob"],
                &[],
                &[],
                "ext",
                "2026-12-10T02:00:00.000000Z",
                None,
                None,
                "ext",
                "ext\n",
            ),
        );
        // (5) symlinked project under projects/
        symlink(
            outside.join("projects/ext"),
            archive.join("projects/link-proj"),
        )
        .unwrap();
        // (6) project whose `messages` is a symlink
        fs::create_dir_all(archive.join("projects/p-link-msg")).unwrap();
        symlink(
            outside.join("projects/ext/messages"),
            archive.join("projects/p-link-msg/messages"),
        )
        .unwrap();
        // (7) symlinked year folder under messages/
        symlink(
            outside.join("projects/ext/messages/2026"),
            archive.join("projects/p/messages/2025"),
        )
        .unwrap();
        // (8) symlinked month folder under messages/2026/
        symlink(
            outside.join("projects/ext/messages/2026/12"),
            archive.join("projects/p/messages/2026/11"),
        )
        .unwrap();

        // (9) non-UTF-8 filename on Linux (macOS APFS enforces UTF-8 filenames).
        #[cfg(target_os = "linux")]
        let expected_non_utf8 = {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;
            let raw_name = OsString::from_vec(b"bad-\xff.md".to_vec());
            fs::write(
                archive.join("projects/p/messages/2026/12").join(raw_name),
                b"non-utf8 name\n",
            )
            .unwrap();
            1u64
        };
        #[cfg(not(target_os = "linux"))]
        let expected_non_utf8 = 0u64;

        let expected_left_out = 8 + expected_non_utf8;

        // Without `--skip-unreadable`, refuse and write nothing.
        let err = import_mail_archive(&prof, &archive, &ImportOptions::default())
            .expect_err("unexpected paths, symlinks, and non-UTF-8 names must refuse");
        assert!(matches!(err, PlaneError::InvalidInput(_)));
        assert!(!prof.exists(), "refused import must create nothing");
        let msg = err.to_string();
        for path in [
            "projects/link-proj",
            "projects/p-link-msg/messages",
            "projects/p/messages/2025",
            "projects/p/messages/2026/11",
            "projects/p/messages/2026/direct.md",
            "projects/p/messages/2026/13/month13.md",
            "projects/p/messages/2026/12/sub/deep.md",
            "projects/p/messages/2026/12/notes.txt",
        ] {
            assert!(msg.contains(path), "refusal must name `{path}`, got: {msg}");
        }

        // With `--skip-unreadable`, count every skipped entry with reason and report `threads_files`.
        let rep = import_mail_archive(
            &prof,
            &archive,
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            rep.get("files_seen").and_then(JsonValue::as_u64),
            Some(1 + expected_left_out)
        );
        assert_eq!(rep.get("letters").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep.get("new").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep.get("threads_files").and_then(JsonValue::as_u64), Some(3));
        let lo = rep.get("left_out").unwrap();
        assert_eq!(
            lo.get("total").and_then(JsonValue::as_u64),
            Some(expected_left_out)
        );
        assert_eq!(
            lo.get("by_reason")
                .and_then(|m| m.get("unexpected_path"))
                .and_then(JsonValue::as_u64),
            Some(4)
        );
        assert_eq!(
            lo.get("by_reason")
                .and_then(|m| m.get("not_regular_file"))
                .and_then(JsonValue::as_u64),
            Some(4)
        );
        if expected_non_utf8 > 0 {
            assert_eq!(
                lo.get("by_reason")
                    .and_then(|m| m.get("non_utf8_name"))
                    .and_then(JsonValue::as_u64),
                Some(expected_non_utf8)
            );
        }
    }

    #[test]
    fn fos_u8ad_replay_refuses_imported_origin_from_non_system_principal() {
        assert_eq!(ARCHIVE_IMPORTER_PRINCIPAL, "system/archive-importer");
        let (root, _) = profile("u8ad-principal-gate");
        let _cleanup = CleanupDir(root.clone());

        let id32 = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "p", 1, "Bob");
        let payload = JsonValue::obj(vec![
            ("message_id", JsonValue::str_val(&id32)),
            ("recipient", JsonValue::str_val("Bob")),
            ("idempotency_key", JsonValue::str_val(&id32)),
            ("subject", JsonValue::str_val("s")),
            ("body_digest", JsonValue::str_val(blake3_hex(b"body"))),
            (
                "imported",
                JsonValue::obj(vec![
                    ("archive_kind", JsonValue::str_val(MAIL_ARCHIVE_KIND)),
                    ("project_slug", JsonValue::str_val("p")),
                    ("archive_message_id", JsonValue::Int(1)),
                    ("created", JsonValue::str_val("2026-12-10T01:00:00.000000Z")),
                    (
                        "path",
                        JsonValue::str_val("projects/p/messages/2026/12/a.md"),
                    ),
                    ("file_digest", JsonValue::str_val(blake3_hex(b"file"))),
                    ("claimed_sender", JsonValue::str_val("Alice")),
                    ("recipient_kind", JsonValue::str_val("to")),
                    ("thread_id", JsonValue::Null),
                    ("topic", JsonValue::Null),
                    ("importance", JsonValue::str_val("normal")),
                    ("ack_required", JsonValue::Bool(false)),
                ]),
            ),
        ]);

        // Any principal other than `system/archive-importer` MUST be refused on replay.
        for forged in ["hosted-archive-importer", "Alice", "system/other"] {
            let tag = forged.replace('/', "_");
            let jail = ProfileJail::open(&root.join(format!("forged-{tag}"))).unwrap();
            let mut witness = HostedWitness::open(&jail, "witness.log").unwrap();
            witness
                .append(
                    &format!("op-{id32}"),
                    forged,
                    WitnessKind::MailDeliver,
                    payload.clone(),
                )
                .unwrap();
            assert!(
                matches!(
                    HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view"),
                    Err(PlaneError::ChainTampered(_))
                ),
                "forged principal `{forged}` must be refused at replay"
            );
        }

        // The reserved `system/archive-importer` principal replays cleanly.
        let ok_jail = ProfileJail::open(&root.join("ok-system")).unwrap();
        let mut ok_witness = HostedWitness::open(&ok_jail, "witness.log").unwrap();
        ok_witness
            .append(
                &format!("op-{id32}"),
                ARCHIVE_IMPORTER_PRINCIPAL,
                WitnessKind::MailDeliver,
                payload,
            )
            .unwrap();
        let atlas = HostedAtlas::rebuild_from_witness(&ok_jail, "witness.log", "atlas.view")
            .expect("system/archive-importer must replay cleanly");
        assert_eq!(atlas.mail[&id32].sender, ARCHIVE_IMPORTER_PRINCIPAL);
    }

    #[test]
    fn fos_u8ad_mid_import_error_reports_progress_and_second_run_heals_missing_view() {
        use crate::doctor::{CheckStatus, diagnose_profile_readonly};
        use crate::witness::{DiskStep, settle_tests};

        let (root, _) = profile("u8ad-progress-and-view");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        for i in 1..=10i64 {
            write_letter(
                &archive,
                "p",
                ("2026", "12"),
                &format!("2026-12-10T01-{i:02}-00Z__m__{i}.md"),
                &format_letter(
                    i,
                    "Alice",
                    &["Bob"],
                    &[],
                    &[],
                    &format!("subj {i}"),
                    &format!("2026-12-10T01:{i:02}:00.000000Z"),
                    None,
                    None,
                    "p",
                    &format!("body {i}\n"),
                ),
            );
        }

        // Part A: real DiskStep::Write failure on batch 2 (batch_size=3) after batch 1 committed.
        // Write #1 = settle_end on open, Write #2 = batch 1 (3 records), Write #3 = batch 2 fails.
        let prof_mid = root.join("mid-err");
        settle_tests::fail_after(2, &[DiskStep::Write]);
        let err = import_mail_archive_with(
            &prof_mid,
            &archive,
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: None,
                stop_after_writes: None,
                batch_size: Some(3),
            },
        )
        .expect_err("batch 2 write failure must abort");
        assert!(settle_tests::all_failed());
        let mid_msg = err.to_string();
        assert!(
            matches!(err, PlaneError::Io(_))
                && mid_msg.contains("3 of 10 records were written to witness.log")
                && mid_msg.contains("run the same command again to finish the rest"),
            "mid-import write error must report written/total and retry hint, got: {mid_msg}"
        );
        // Re-running finishes the remaining 7 records.
        let resumed = import_mail_archive(&prof_mid, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(resumed.get("already_there").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(resumed.get("new").and_then(JsonValue::as_u64), Some(7));

        // Part B: `atlas.persist` fails after the last record -> doctor fails on missing view ->
        // second run writes `atlas.view` while keeping `witness.log` byte-identical, and doctor passes.
        let prof_view = root.join("view-fail");
        settle_tests::fail(&[DiskStep::View]);
        let view_err = import_mail_archive(&prof_view, &archive, &ImportOptions::default())
            .expect_err("injected DiskStep::View must fail atlas.persist");
        assert!(settle_tests::all_failed());
        let view_msg = view_err.to_string();
        assert!(
            view_msg.contains("10 of 10 records were written to witness.log")
                && view_msg.contains("run the same command again to finish the rest"),
            "view persist failure must report 10 of 10 written and retry hint, got: {view_msg}"
        );

        let jail = ProfileJail::open_existing(&prof_view).unwrap();
        assert_eq!(HostedAtlas::saved_seq(&jail, "atlas.view"), None);
        let log_before = fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap();

        let doc_before = diagnose_profile_readonly(&prof_view, false).unwrap();
        let atlas_check_before = doc_before
            .findings
            .iter()
            .find(|f| f.check_id == "atlas_witness_agreement")
            .expect("doctor atlas finding");
        assert_eq!(
            atlas_check_before.status,
            CheckStatus::Failed,
            "doctor must flag missing atlas.view"
        );

        // Second run has 0 new records, keeps witness.log byte-identical, and heals atlas.view.
        let heal = import_mail_archive(&prof_view, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(heal.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(heal.get("already_there").and_then(JsonValue::as_u64), Some(10));
        assert_eq!(
            fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap(),
            log_before,
            "view heal must not touch witness.log"
        );
        assert_eq!(HostedAtlas::saved_seq(&jail, "atlas.view"), Some(10));

        let doc_after = diagnose_profile_readonly(&prof_view, false).unwrap();
        let atlas_check_after = doc_after
            .findings
            .iter()
            .find(|f| f.check_id == "atlas_witness_agreement")
            .expect("doctor atlas finding after heal");
        assert_eq!(
            atlas_check_after.status,
            CheckStatus::Passed,
            "doctor must pass after second run writes atlas.view: {atlas_check_after:?}"
        );

        // Part C: the new view is in place, but its directory entry may not be durable. That
        // leaves no doubt about the records. A clean run tells which sync belongs to the view.
        let steps = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen = std::rc::Rc::clone(&steps);
        let prof_clean = root.join("view-clean");
        settle_tests::watch(
            move |step| seen.borrow_mut().push(step),
            || {
                import_mail_archive(&prof_clean, &archive, &ImportOptions::default())
                    .expect("clean import");
            },
        );
        let steps = steps.take();
        let view = steps
            .iter()
            .position(|step| *step == DiskStep::View)
            .expect("an import saves the view");
        let syncs_before = steps[..view]
            .iter()
            .filter(|step| **step == DiskStep::SyncDir)
            .count();

        let prof_unsure = root.join("view-unsure");
        settle_tests::fail_after(syncs_before, &[DiskStep::SyncDir]);
        let unsure = import_mail_archive(&prof_unsure, &archive, &ImportOptions::default())
            .expect_err("the sync behind the view's rename must fail");
        assert!(settle_tests::all_failed());
        let unsure_msg = unsure.to_string();
        assert!(
            matches!(unsure, PlaneError::OutcomeUnknown(_))
                && unsure_msg.contains(
                    "10 of 10 records were written to witness.log (atlas.view update failed)"
                )
                && !unsure_msg.contains("may have been written"),
            "a view in doubt must not put the records in doubt, got: {unsure_msg}"
        );
        let again = import_mail_archive(&prof_unsure, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(again.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(
            again.get("already_there").and_then(JsonValue::as_u64),
            Some(10)
        );
        let jail = ProfileJail::open_existing(&prof_unsure).unwrap();
        assert_eq!(HostedAtlas::saved_seq(&jail, "atlas.view"), Some(10));
    }

    #[test]
    fn fos_u8ad_dry_run_names_up_to_20_changed_letters_and_total_count() {
        let (root, _) = profile("u8ad-many-conflicts");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        let prof = root.join("plane");

        let mut paths = Vec::new();
        let mut old_digests = Vec::new();
        for i in 1..=26i64 {
            // Give letter 1 three recipients to verify multi-recipient conflicts count as 1 letter.
            let recips: &[&str] = if i == 1 {
                &["Bob", "Carol", "Dave"]
            } else {
                &["Bob"]
            };
            let raw = format_letter(
                i,
                "Alice",
                recips,
                &[],
                &[],
                &format!("msg {i}"),
                &format!("2026-12-10T01:{i:02}:00.000000Z"),
                None,
                None,
                "p",
                &format!("original body {i}\n"),
            );
            let p = write_letter(
                &archive,
                "p",
                ("2026", "12"),
                &format!("2026-12-10T01-{i:02}-00Z__msg__{i:02}.md"),
                &raw,
            );
            old_digests.push(blake3_hex(raw.as_bytes()));
            paths.push(p);
        }

        let initial = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(initial.get("letters").and_then(JsonValue::as_u64), Some(26));
        assert_eq!(initial.get("new").and_then(JsonValue::as_u64), Some(28));
        let log_before = fs::read(prof.join("witness.log")).unwrap();

        // Change 25 of the 26 letters (leaving #26 untouched).
        let mut new_digests = Vec::new();
        for i in 1..=25i64 {
            let recips: &[&str] = if i == 1 {
                &["Bob", "Carol", "Dave"]
            } else {
                &["Bob"]
            };
            let altered = format_letter(
                i,
                "Alice",
                recips,
                &[],
                &[],
                &format!("msg {i}"),
                &format!("2026-12-10T01:{i:02}:00.000000Z"),
                None,
                None,
                "p",
                &format!("ALTERED body {i}\n"),
            );
            fs::write(&paths[(i - 1) as usize], altered.as_bytes()).unwrap();
            new_digests.push(blake3_hex(altered.as_bytes()));
        }

        for dry_run in [true, false] {
            let err = import_mail_archive(
                &prof,
                &archive,
                &ImportOptions {
                    dry_run,
                    ..ImportOptions::default()
                },
            )
            .expect_err("changed letters must refuse");
            assert!(matches!(err, PlaneError::OperationTaken(_)));
            let msg = err.to_string();
            assert!(
                msg.contains("25 changed letters")
                    && msg.contains("showing first 20")
                    && msg.contains("plus 5 more"),
                "dry_run={dry_run}: expected count + cap + remainder, got: {msg}"
            );
            for i in 1..=20usize {
                let fname = format!("2026-12-10T01-{i:02}-00Z__msg__{i:02}.md");
                assert!(
                    msg.contains(&fname)
                        && msg.contains(&old_digests[i - 1])
                        && msg.contains(&new_digests[i - 1]),
                    "dry_run={dry_run}: missing item {i} (`{fname}`) or digests in: {msg}"
                );
            }
            for i in 21..=25usize {
                let fname = format!("2026-12-10T01-{i:02}-00Z__msg__{i:02}.md");
                assert!(
                    !msg.contains(&fname),
                    "dry_run={dry_run}: item {i} should be omitted beyond cap 20"
                );
            }
        }
        assert_eq!(fs::read(prof.join("witness.log")).unwrap(), log_before);
    }

    #[test]
    fn fos_u8ad_batched_import_power_cut_mid_line_recovers_and_completes() {
        use crate::doctor::{CheckStatus, diagnose_profile_readonly};
        use crate::witness::{DiskStep, settle_tests};

        let (root, _) = profile("u8ad-batch-powercut");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        let total_letters = 1_200i64; // 512 + 512 + 176 across 3 batches
        for i in 1..=total_letters {
            let mm = format!("{:02}", (i % 12) + 1);
            write_letter(
                &archive,
                "p",
                ("2026", &mm),
                &format!("2026-{mm}-01T00-00-00Z__b__{i:04}.md"),
                &format_letter(
                    i,
                    "Alice",
                    &["Bob"],
                    &[],
                    &[],
                    &format!("batch {i}"),
                    &format!("2026-{mm}-01T00:00:00.000000Z"),
                    None,
                    None,
                    "p",
                    &format!("batch body {i}\n"),
                ),
            );
        }

        let baseline_prof = root.join("baseline");
        let base_rep =
            import_mail_archive(&baseline_prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(base_rep.get("new").and_then(JsonValue::as_u64), Some(1_200));
        let base_jail = ProfileJail::open_existing(&baseline_prof).unwrap();
        let base_log = fs::read(base_jail.resolve_rel("witness.log").unwrap()).unwrap();
        let base_recs = HostedWitness::verify_and_read_all(&base_jail, "witness.log").unwrap();
        let base_atlas = HostedAtlas::rebuild_from_records(&base_recs).unwrap();

        // Compute byte offsets of every newline in baseline witness.log.
        let line_ends: Vec<usize> = base_log
            .iter()
            .enumerate()
            .filter_map(|(idx, &b)| (b == b'\n').then_some(idx + 1))
            .collect();
        assert_eq!(line_ends.len(), 1_200);

        // Simulate power cuts mid-line at:
        //  (a) inside record 1 (0 complete lines + torn prefix)
        //  (b) inside batch 1 (200 complete lines + 37 bytes of record 201)
        //  (c) inside batch 2 (700 complete lines + 50 bytes of record 701)
        //  (d) torn garbage trailing after ALL 1,200 complete lines
        let cuts: [(&str, usize, usize, usize); 4] = [
            ("mid-rec-1", 0, 29, 1_200),
            ("mid-batch-1", 200, line_ends[199] + 37, 1_000),
            ("mid-batch-2", 700, line_ends[699] + 50, 500),
            ("trailing-after-all", 1_200, base_log.len(), 0),
        ];
        for (label, expected_kept, slice_len, expected_new) in cuts {
            let cut_prof = root.join(format!("cut-{label}"));
            let cut_jail = ProfileJail::open(&cut_prof).unwrap();
            let mut prefix = base_log[..slice_len].to_vec();
            if label == "trailing-after-all" {
                prefix.extend_from_slice(b"{\"seq\":1201,\"op_id\":\"torn");
            }
            fs::write(cut_jail.resolve_rel("witness.log").unwrap(), &prefix).unwrap();

            let rep = import_mail_archive(&cut_prof, &archive, &ImportOptions::default()).unwrap();
            assert_eq!(
                rep.get("already_there").and_then(JsonValue::as_u64),
                Some(expected_kept as u64),
                "{label}"
            );
            assert_eq!(
                rep.get("new").and_then(JsonValue::as_u64),
                Some(expected_new as u64),
                "{label}"
            );
            let recs = HostedWitness::verify_and_read_all(&cut_jail, "witness.log").unwrap();
            assert_eq!(recs.len(), 1_200, "{label}");
            let atlas = HostedAtlas::rebuild_from_records(&recs).unwrap();
            assert_eq!(atlas.cut_digest(), base_atlas.cut_digest(), "{label}");
            assert_eq!(
                HostedAtlas::saved_seq(&cut_jail, "atlas.view"),
                Some(1_200),
                "{label}"
            );
            let doc = diagnose_profile_readonly(&cut_prof, false).unwrap();
            for cid in ["witness_chain_integrity", "atlas_witness_agreement"] {
                let finding = doc.findings.iter().find(|f| f.check_id == cid).unwrap();
                assert_eq!(
                    finding.status,
                    CheckStatus::Passed,
                    "{label} {cid}: {finding:?}"
                );
            }
        }

        // Also simulate an in-process write+cut failure mid-batch 2 -> leaves torn half-batch
        // on disk and returns OutcomeUnknown; re-run settles and completes identically.
        let prof_cut = root.join("write-and-cut-fail");
        settle_tests::fail_after(2, &[DiskStep::Write, DiskStep::Cut]);
        let err = import_mail_archive(&prof_cut, &archive, &ImportOptions::default())
            .expect_err("write+cut failure on batch 2 must return OutcomeUnknown");
        assert!(settle_tests::all_failed());
        let msg = err.to_string();
        assert!(
            matches!(err, PlaneError::OutcomeUnknown(_))
                && msg.contains("at least 512 of 1200 records may have been written to witness.log")
                && msg.contains("run the same command again to finish the rest"),
            "unexpected OutcomeUnknown message: {msg}"
        );
        let resumed = import_mail_archive(&prof_cut, &archive, &ImportOptions::default()).unwrap();
        let kept = resumed
            .get("already_there")
            .and_then(JsonValue::as_u64)
            .unwrap();
        let added = resumed.get("new").and_then(JsonValue::as_u64).unwrap();
        assert!(kept > 512 && kept < 1_024, "expected mid-batch prefix, got {kept}");
        assert_eq!(kept + added, 1_200);
        let cut_jail = ProfileJail::open_existing(&prof_cut).unwrap();
        let recs = HostedWitness::verify_and_read_all(&cut_jail, "witness.log").unwrap();
        assert_eq!(
            HostedAtlas::rebuild_from_records(&recs).unwrap().cut_digest(),
            base_atlas.cut_digest()
        );
    }

    #[test]
    fn fos_u8ad_bcc_hidden_from_other_recipients_across_mail_and_workspace_atlas() {
        let (root, _) = profile("u8ad-bcc-privacy");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        let prof = root.join("plane");
        let ws = root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("readme.txt"), b"workspace fixture\n").unwrap();

        crate::workflow::workspace_init(&prof, &ws, 1000, 100, 100).unwrap();

        write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__bcc__77.md",
            &format_letter(
                77,
                "Alice",
                &["Bob"],
                &["Carol"],
                &["SecretBccPrincipal"],
                "confidential note",
                "2026-12-10T01:00:00.000000Z",
                Some("t-bcc"),
                None,
                "p",
                "visible body\n",
            ),
        );
        let rep = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(rep.get("new").and_then(JsonValue::as_u64), Some(3));

        let bcc_stable_id =
            imported_mail_stable_id(MAIL_ARCHIVE_KIND, "p", 77, "SecretBccPrincipal");
        let bcc_op_id = format!("op-{bcc_stable_id}");

        let jail = ProfileJail::open_existing(&prof).unwrap();
        let server = HostedServer::start_with_workspace(jail, ws).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());
        for (who, alias) in [("Bob", "bob"), ("Carol", "carol")] {
            fos.call(
                who,
                true,
                &format!("op-reg-{alias}"),
                "session.register",
                JsonValue::obj(vec![("alias", JsonValue::str_val(alias))]),
            )
            .unwrap();
        }

        for who in ["Bob", "Carol"] {
            // 1. Imported letters never enter a live mailbox, so neither bcc nor anything else
            //    of them is in `mail.inbox` or `mail.events`. `mail.receipt` is not a method.
            for (method, served) in [
                ("mail.inbox", Some("messages")),
                ("mail.events", Some("events")),
                ("mail.receipt", None),
            ] {
                let res = fos
                    .call(who, true, &format!("op-{who}-{method}"), method, JsonValue::obj(vec![]))
                    .unwrap();
                match served {
                    Some(rows) => assert_eq!(
                        res.get("data")
                            .and_then(|data| data.get(rows))
                            .and_then(JsonValue::as_array)
                            .map(|rows| rows.len()),
                        Some(0),
                        "{who} {method}: {res:?}"
                    ),
                    None => assert_eq!(
                        res.get("error")
                            .and_then(|e| e.get("code"))
                            .and_then(JsonValue::as_str),
                        Some("UNKNOWN_METHOD"),
                        "{who} {method}: {res:?}"
                    ),
                }
                let wire = res.to_canonical_string();
                assert!(!wire.contains("SecretBccPrincipal") && !wire.contains("\"bcc\""));
            }

            // 2. `atlas.query` must not disclose bcc or imported records of other principals.
            let aq = fos
                .call(who, true, &format!("op-{who}-aq"), "atlas.query", JsonValue::obj(vec![]))
                .unwrap();
            assert_eq!(aq.get("ok"), Some(&JsonValue::Bool(true)));
            let aq_wire = aq.to_canonical_string();
            assert!(
                !aq_wire.contains("SecretBccPrincipal") && !aq_wire.contains("\"bcc\""),
                "{who} atlas.query leaked bcc: {aq_wire}"
            );

            // 3. `op.reconcile` on the bcc import op_id must not disclose bcc.
            let rec = fos
                .call(
                    who,
                    true,
                    &format!("op-{who}-rec"),
                    "op.reconcile",
                    JsonValue::obj(vec![("op_id", JsonValue::str_val(&bcc_op_id))]),
                )
                .unwrap();
            let rec_wire = rec.to_canonical_string();
            assert!(
                !rec_wire.contains("SecretBccPrincipal") && !rec_wire.contains("\"bcc\""),
                "{who} op.reconcile leaked bcc: {rec_wire}"
            );

            // 4. `workspace.atlas` (unfiltered, kind=MailDeliver, agent=system/archive-importer)
            //    must not disclose `SecretBccPrincipal` or `"bcc"` to `to`/`cc` recipients.
            for (tag, args) in [
                ("all", JsonValue::obj(vec![])),
                (
                    "kind",
                    JsonValue::obj(vec![("kind", JsonValue::str_val("MailDeliver"))]),
                ),
                (
                    "agent",
                    JsonValue::obj(vec![(
                        "agent",
                        JsonValue::str_val(ARCHIVE_IMPORTER_PRINCIPAL),
                    )]),
                ),
            ] {
                let wa = fos
                    .call(
                        who,
                        true,
                        &format!("op-{who}-wa-{tag}"),
                        "workspace.atlas",
                        args,
                    )
                    .unwrap();
                assert_eq!(wa.get("ok"), Some(&JsonValue::Bool(true)), "{who} {tag}: {wa:?}");
                let wa_wire = wa.to_canonical_string();
                assert!(
                    !wa_wire.contains("SecretBccPrincipal") && !wa_wire.contains("\"bcc\""),
                    "{who} workspace.atlas ({tag}) leaked bcc recipient or kind: {wa_wire}"
                );
            }
        }
        assert!(server.shutdown().unwrap());
    }

    fn claude_line(
        kind: &str,
        session_id: &str,
        timestamp: Option<&str>,
        text: &str,
        sidechain_agent: Option<&str>,
    ) -> String {
        let mut fields = vec![
            ("type", JsonValue::str_val(kind)),
            ("sessionId", JsonValue::str_val(session_id)),
            ("cwd", JsonValue::str_val("/srv/secret-folder-name-9915/repo")),
            (
                "message",
                JsonValue::obj(vec![
                    ("role", JsonValue::str_val(kind)),
                    (
                        "content",
                        JsonValue::Array(vec![JsonValue::obj(vec![
                            ("type", JsonValue::str_val("text")),
                            ("text", JsonValue::str_val(text)),
                        ])]),
                    ),
                ]),
            ),
        ];
        if let Some(ts) = timestamp {
            fields.push(("timestamp", JsonValue::str_val(ts)));
        }
        if let Some(agent) = sidechain_agent {
            fields.push(("isSidechain", JsonValue::Bool(true)));
            fields.push(("agentId", JsonValue::str_val(agent)));
        }
        let mut line = JsonValue::obj(fields).to_canonical_string();
        line.push('\n');
        line
    }

    fn codex_session_meta(session_id: &str, timestamp: &str, instructions: &str) -> String {
        let mut line = JsonValue::obj(vec![
            ("timestamp", JsonValue::str_val(timestamp)),
            ("type", JsonValue::str_val("session_meta")),
            (
                "payload",
                JsonValue::obj(vec![
                    ("id", JsonValue::str_val(session_id)),
                    ("timestamp", JsonValue::str_val(timestamp)),
                    ("cwd", JsonValue::str_val("/srv/secret-folder-name-9915/codex")),
                    ("originator", JsonValue::str_val("codex_cli_rs")),
                    ("instructions", JsonValue::str_val(instructions)),
                ]),
            ),
        ])
        .to_canonical_string();
        line.push('\n');
        line
    }

    fn codex_event_line(timestamp: &str, tool_in: &str, tool_out: &str) -> String {
        let mut line = JsonValue::obj(vec![
            ("timestamp", JsonValue::str_val(timestamp)),
            ("type", JsonValue::str_val("event_msg")),
            (
                "payload",
                JsonValue::obj(vec![
                    ("type", JsonValue::str_val("item_completed")),
                    (
                        "item",
                        JsonValue::obj(vec![
                            ("type", JsonValue::str_val("McpToolCall")),
                            ("arguments", JsonValue::str_val(tool_in)),
                            ("result", JsonValue::str_val(tool_out)),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_canonical_string();
        line.push('\n');
        line
    }

    #[test]
    fn fos_u8ad_transcript_import_claude_and_codex_no_text_and_idempotent_second_run() {
        let (root, _) = profile("u8ad-tr-basic");
        let _cleanup = CleanupDir(root.clone());
        let claude_dir = root.join("claude-src/-srv-secret-folder-name-9915");
        let sub_dir = claude_dir.join("sess-c1/subagents");
        let codex_dir = root.join("codex-src/2026/12/22");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&codex_dir).unwrap();

        let prompt_marker = "TRANSCRIPT_PROMPT_MARKER_9911";
        let answer_marker = "TRANSCRIPT_ANSWER_MARKER_9912";
        let tool_in_marker = "TRANSCRIPT_TOOL_IN_MARKER_9913";
        let tool_out_marker = "TRANSCRIPT_TOOL_OUT_MARKER_9914";
        let folder_marker = "secret-folder-name-9915";
        let file_marker = "secret-file-name-9916";

        // 1. Claude Code main transcript (with float cost, summary line without timestamp,
        //    and prompt/answer/folder markers that MUST NEVER enter witness.log).
        let mut claude_text = String::new();
        claude_text.push_str(&claude_line(
            "user",
            "sess-c1",
            Some("2026-12-22T04:16:18.268327Z"),
            prompt_marker,
            None,
        ));
        claude_text.push_str(&format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"sess-c1\",\"timestamp\":\"2026-12-22T04:17:00.500Z\",\"cost\":0.25,\"message\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{answer_marker}\"}}]}}}}\n"
        ));
        claude_text.push_str(
            "{\"type\":\"summary\",\"summary\":\"SUMMARY_NEVER_STORED_9917\"}\n",
        );
        fs::write(
            claude_dir.join(format!("{file_marker}.jsonl")),
            claude_text.as_bytes(),
        )
        .unwrap();

        // 2. Claude Code sidechain subagent transcript under the same parent sessionId.
        let sub_text = format!(
            "{}{}",
            claude_line(
                "user",
                "sess-c1",
                Some("2026-12-22T04:16:30.000Z"),
                prompt_marker,
                Some("sub1")
            ),
            claude_line(
                "assistant",
                "sess-c1",
                Some("2026-12-22T04:16:40.000Z"),
                answer_marker,
                Some("sub1")
            ),
        );
        fs::write(sub_dir.join("agent-sub1.jsonl"), sub_text.as_bytes()).unwrap();

        // 3. Codex modern rollout transcript.
        let codex_text = format!(
            "{}{}",
            codex_session_meta("codex-001", "2026-12-22T05:00:00.123Z", prompt_marker),
            codex_event_line("2026-12-22T05:05:00.456Z", tool_in_marker, tool_out_marker),
        );
        fs::write(
            codex_dir.join("rollout-2026-12-22-codex-001.jsonl"),
            codex_text.as_bytes(),
        )
        .unwrap();

        // 4. Codex legacy rollout transcript (line 1 has `id` + `timestamp`, no `type`).
        let legacy_codex_text = format!(
            "{{\"id\":\"codex-legacy-2\",\"timestamp\":\"2026-12-22T06:00:00Z\",\"instructions\":\"{prompt_marker}\"}}\n\
             {{\"type\":\"message\",\"role\":\"assistant\",\"content\":\"{answer_marker}\"}}\n\
             {{\"record_type\":\"state\",\"value\":\"{tool_out_marker}\"}}\n"
        );
        fs::write(
            codex_dir.join("rollout-legacy.jsonl"),
            legacy_codex_text.as_bytes(),
        )
        .unwrap();

        let sources = vec![root.join("claude-src"), root.join("codex-src")];
        let snap_claude_before = snapshot_tree(&sources[0]);
        let snap_codex_before = snapshot_tree(&sources[1]);
        let prof = root.join("plane");

        // `--dry-run` returns the exact same report and writes nothing.
        let dry_rep = import_transcripts(
            &prof,
            &sources,
            &ImportOptions {
                dry_run: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert!(!prof.exists(), "--dry-run must not create profile directory");

        let rep = import_transcripts(&prof, &sources, &ImportOptions::default()).unwrap();
        assert_eq!(dry_rep, rep);
        assert_eq!(rep.get("files_seen").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(rep.get("transcripts").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(rep.get("new").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(rep.get("grown").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(rep.get("already_there").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(
            rep.get("first_date").and_then(JsonValue::as_str),
            Some("2026-12-22T04:16:18.268327Z")
        );
        assert_eq!(
            rep.get("last_date").and_then(JsonValue::as_str),
            Some("2026-12-22T06:00:00Z")
        );

        // Source trees untouched bit-for-bit.
        assert_eq!(snapshot_tree(&sources[0]), snap_claude_before);
        assert_eq!(snapshot_tree(&sources[1]), snap_codex_before);

        // Raw witness.log, atlas.view, and JSON report must contain ZERO text/folder markers.
        let jail = ProfileJail::open_existing(&prof).unwrap();
        let raw_log = fs::read_to_string(jail.resolve_rel("witness.log").unwrap()).unwrap();
        let raw_view = fs::read_to_string(jail.resolve_rel("atlas.view").unwrap()).unwrap();
        let raw_rep = rep.to_canonical_string();
        for marker in [
            prompt_marker,
            answer_marker,
            tool_in_marker,
            tool_out_marker,
            folder_marker,
            file_marker,
            "SUMMARY_NEVER_STORED_9917",
        ] {
            assert!(!raw_log.contains(marker), "witness.log leaked `{marker}`");
            assert!(!raw_view.contains(marker), "atlas.view leaked `{marker}`");
            assert!(!raw_rep.contains(marker), "report leaked `{marker}`");
        }

        // Verify AuditWitness has a rule for every transcript.import record (zero gaps!).
        let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        assert_eq!(records.len(), 4);
        assert!(
            records
                .iter()
                .all(|r| r.principal == ARCHIVE_IMPORTER_PRINCIPAL && crate::audit::has_rule(r))
        );
        assert!(
            crate::audit::AuditWitness::from_records(&records)
                .create_checkpoint()
                .gaps
                .is_empty()
        );

        // Verify rebuilt Atlas projections match exact metadata.
        let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
        assert_eq!(atlas.transcripts.len(), 4);
        let c1 = &atlas.transcripts[&("claude-code".into(), "sess-c1".into())];
        assert_eq!(c1.bytes, claude_text.len() as u64);
        assert_eq!(c1.file_digest, blake3_hex(claude_text.as_bytes()));
        assert_eq!(c1.first_time.as_deref(), Some("2026-12-22T04:16:18.268327Z"));
        assert_eq!(c1.last_time.as_deref(), Some("2026-12-22T04:17:00.500Z"));
        assert_eq!(c1.line_counts.get("user"), Some(&1));
        assert_eq!(c1.line_counts.get("assistant"), Some(&1));
        assert_eq!(c1.line_counts.get("summary"), Some(&1));
        assert_eq!(c1.posture, "OBSERVE_ONLY");
        assert_eq!(c1.previous, None);

        let sub1 = &atlas.transcripts[&("claude-code".into(), "sess-c1:agent:sub1".into())];
        assert_eq!(sub1.bytes, sub_text.len() as u64);
        let cx1 = &atlas.transcripts[&("codex".into(), "codex-001".into())];
        assert_eq!(cx1.line_counts.get("session_meta"), Some(&1));
        assert_eq!(cx1.line_counts.get("event_msg"), Some(&1));
        let cx2 = &atlas.transcripts[&("codex".into(), "codex-legacy-2".into())];
        assert_eq!(cx2.line_counts.get("session_meta"), Some(&1));
        assert_eq!(cx2.line_counts.get("message"), Some(&1));
        assert_eq!(cx2.line_counts.get("state"), Some(&1));

        // Second run writes nothing (byte-identical witness.log AND untouched atlas.view).
        let log_bytes_1 = fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap();
        let view_path = jail.resolve_rel("atlas.view").unwrap();
        let view_meta_1 = fs::metadata(&view_path).unwrap();
        let rep2 = import_transcripts(&prof, &sources, &ImportOptions::default()).unwrap();
        assert_eq!(rep2.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(rep2.get("grown").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(rep2.get("already_there").and_then(JsonValue::as_u64), Some(4));
        assert_eq!(
            fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap(),
            log_bytes_1,
            "second run must not write to witness.log"
        );
        let view_meta_2 = fs::metadata(&view_path).unwrap();
        assert_eq!(
            (view_meta_2.ino(), view_meta_2.mtime(), view_meta_2.mtime_nsec()),
            (view_meta_1.ino(), view_meta_1.mtime(), view_meta_1.mtime_nsec()),
            "healthy second run must not rewrite atlas.view"
        );

        // Seeded mistake control: a record carrying extra `"prompt"` or `"path"` text
        // is caught both by the raw marker check AND rejected by Atlas replay.
        for (extra_key, extra_val) in [("prompt", prompt_marker), ("path", folder_marker)] {
            let bad_jail = ProfileJail::open(&root.join(format!("seeded-{extra_key}"))).unwrap();
            let mut bad_w = HostedWitness::open(&bad_jail, "witness.log").unwrap();
            let dig = blake3_hex(b"sample");
            let rid = imported_transcript_record_id("claude-code", "sess-seeded", 6, &dig);
            bad_w
                .append(
                    &format!("op-{rid}"),
                    ARCHIVE_IMPORTER_PRINCIPAL,
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![
                        ("event", JsonValue::str_val("transcript.import")),
                        ("posture", JsonValue::str_val("OBSERVE_ONLY")),
                        ("record_id", JsonValue::str_val(&rid)),
                        ("program", JsonValue::str_val("claude-code")),
                        ("session_id", JsonValue::str_val("sess-seeded")),
                        ("first_time", JsonValue::Null),
                        ("last_time", JsonValue::Null),
                        ("line_counts", JsonValue::obj(vec![("user", JsonValue::Int(1))])),
                        ("bytes", JsonValue::Int(6)),
                        ("file_digest", JsonValue::str_val(&dig)),
                        ("previous", JsonValue::Null),
                        (extra_key, JsonValue::str_val(extra_val)),
                    ]),
                )
                .unwrap();
            let raw_seeded = fs::read_to_string(bad_jail.resolve_rel("witness.log").unwrap()).unwrap();
            assert!(raw_seeded.contains(extra_val));
            assert!(
                matches!(
                    HostedAtlas::rebuild_from_witness(&bad_jail, "witness.log", "atlas.view"),
                    Err(PlaneError::ChainTampered(_))
                ),
                "seeded `{extra_key}` field must be rejected at replay"
            );
        }
    }

    #[test]
    fn fos_u8ad_transcript_growing_live_file_chains_previous_and_changed_beginning_refuses() {
        let (root, _) = profile("u8ad-tr-grow");
        let _cleanup = CleanupDir(root.clone());
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let prof = root.join("plane");

        let line1 = claude_line(
            "user",
            "sess-live",
            Some("2026-12-22T01:00:00Z"),
            "LIVE_PROMPT_1",
            None,
        );
        let line2 = claude_line(
            "assistant",
            "sess-live",
            Some("2026-12-22T01:00:05Z"),
            "LIVE_ANSWER_1",
            None,
        );
        let line3 = claude_line(
            "user",
            "sess-live",
            Some("2026-12-22T01:01:00Z"),
            "LIVE_PROMPT_2",
            None,
        );
        // Split line 2 in half to simulate an in-progress write at open time.
        let (line2_head, line2_tail) = line2.split_at(line2.len() / 2);

        let tr_path = src.join("sess-live.jsonl");
        let initial_with_partial = format!("{line1}{line2_head}");
        fs::write(&tr_path, initial_with_partial.as_bytes()).unwrap();

        // While we read, the live session finishes line 2 AND appends line 3!
        let live_append_hook = |path: &Path, attempt: usize| {
            if attempt == 0 {
                let mut cur = fs::read(path).unwrap();
                cur.extend_from_slice(line2_tail.as_bytes());
                cur.extend_from_slice(line3.as_bytes());
                fs::write(path, cur).unwrap();
            }
        };

        // Run 1 reads up to the last whole line within `start_len` (= `line1` only!),
        // verifies `0..line1.len()` stayed stable despite the concurrent append, and succeeds!
        let rep1 = import_transcripts_with(
            &prof,
            std::slice::from_ref(&src),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&live_append_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .unwrap();
        assert_eq!(rep1.get("new").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep1.get("grown").and_then(JsonValue::as_u64), Some(0));

        let jail = ProfileJail::open_existing(&prof).unwrap();
        let recs1 = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        assert_eq!(recs1.len(), 1);
        let atlas1 = HostedAtlas::rebuild_from_records(&recs1).unwrap();
        let p1 = &atlas1.transcripts[&("claude-code".into(), "sess-live".into())];
        assert_eq!(p1.bytes, line1.len() as u64);
        assert_eq!(p1.file_digest, blake3_hex(line1.as_bytes()));
        assert_eq!(p1.previous, None);

        // Run 2 sees the longer file with the SAME beginning -> NOT a conflict: writes a new
        // record that names Run 1's record in `previous`!
        let full_v2 = format!("{line1}{line2}{line3}");
        assert_eq!(fs::read_to_string(&tr_path).unwrap(), full_v2);
        let rep2 = import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
            .unwrap();
        assert_eq!(rep2.get("new").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep2.get("grown").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep2.get("already_there").and_then(JsonValue::as_u64), Some(0));

        let recs2 = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        assert_eq!(recs2.len(), 2);
        let atlas2 = HostedAtlas::rebuild_from_records(&recs2).unwrap();
        let p2 = &atlas2.transcripts[&("claude-code".into(), "sess-live".into())];
        assert_eq!(p2.bytes, full_v2.len() as u64);
        assert_eq!(p2.file_digest, blake3_hex(full_v2.as_bytes()));
        assert_eq!(
            p2.previous,
            Some(TranscriptPrevious {
                record_id: p1.record_id.clone(),
                bytes: p1.bytes,
                file_digest: p1.file_digest.clone(),
            })
        );

        // Run 3 with no further changes writes nothing.
        let log_before = fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap();
        let rep3 = import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
            .unwrap();
        assert_eq!(rep3.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(rep3.get("already_there").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap(), log_before);

        // Case A: Changed beginning WITH extra appended lines (longer file, altered prefix) -> CONFLICT!
        let altered_line1 = claude_line(
            "user",
            "sess-live",
            Some("2026-12-22T01:00:00Z"),
            "TAMPERED_PROMPT_X",
            None,
        );
        let line4 = claude_line(
            "assistant",
            "sess-live",
            Some("2026-12-22T01:02:00Z"),
            "EXTRA_LINE_4",
            None,
        );
        let altered_longer = format!("{altered_line1}{line2}{line3}{line4}");
        assert!(altered_longer.len() > full_v2.len());
        fs::write(&tr_path, altered_longer.as_bytes()).unwrap();
        let expected_bad_prefix = blake3_hex(&altered_longer.as_bytes()[..full_v2.len()]);
        let err = import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
            .expect_err("changed beginning on a longer transcript MUST refuse as conflict");
        assert!(matches!(err, PlaneError::OperationTaken(_)));
        let msg = err.to_string();
        assert!(
            msg.contains(&p2.file_digest) && msg.contains(&expected_bad_prefix),
            "conflict must name both prefix digests, got: {msg}"
        );
        assert_eq!(fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap(), log_before);

        // Re-importing the exact earlier stored snapshot `p1` (`line1`) counts as
        // `already_there` (any stored version matches, not only the newest).
        fs::write(&tr_path, line1.as_bytes()).unwrap();
        let rep_old =
            import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
                .unwrap();
        assert_eq!(rep_old.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(
            rep_old.get("already_there").and_then(JsonValue::as_u64),
            Some(1)
        );
        assert_eq!(
            fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap(),
            log_before
        );

        // Case B: Truncated/shrunk file that matches no stored version -> CONFLICT!
        let truncated_v2 = format!("{line1}{line2}");
        fs::write(&tr_path, truncated_v2.as_bytes()).unwrap();
        let err_shrink =
            import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
                .expect_err("shrunk transcript must refuse as conflict");
        assert!(matches!(err_shrink, PlaneError::OperationTaken(_)));

        // Case C: 25 changed transcripts -> both --dry-run and real run report count 25,
        // first 20 paths, and `plus 5 more`.
        let many_src = root.join("many-src");
        let many_prof = root.join("many-plane");
        fs::create_dir_all(&many_src).unwrap();
        for i in 1..=26usize {
            let content = codex_session_meta(
                &format!("cx-{i:02}"),
                &format!("2026-12-22T02:{i:02}:00Z"),
                &format!("orig {i}"),
            );
            fs::write(many_src.join(format!("t-{i:02}.jsonl")), content.as_bytes()).unwrap();
        }
        import_transcripts(&many_prof, std::slice::from_ref(&many_src), &ImportOptions::default())
            .unwrap();
        for i in 1..=25usize {
            let altered = codex_session_meta(
                &format!("cx-{i:02}"),
                &format!("2026-12-22T02:{i:02}:00Z"),
                &format!("CHANGED {i}"),
            );
            fs::write(many_src.join(format!("t-{i:02}.jsonl")), altered.as_bytes()).unwrap();
        }
        for dry_run in [true, false] {
            let err = import_transcripts(
                &many_prof,
                std::slice::from_ref(&many_src),
                &ImportOptions {
                    dry_run,
                    ..ImportOptions::default()
                },
            )
            .expect_err("25 changed transcripts must refuse");
            assert!(matches!(err, PlaneError::OperationTaken(_)));
            let msg = err.to_string();
            assert!(
                msg.contains("25 changed transcripts")
                    && msg.contains("showing first 20")
                    && msg.contains("plus 5 more"),
                "dry_run={dry_run}: {msg}"
            );
        }
    }

    #[test]
    fn fos_u8ad_transcript_walk_refusals_forged_principal_and_seeded_mistakes() {
        let (root, _) = profile("u8ad-tr-refusals");
        let _cleanup = CleanupDir(root.clone());
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let prof = root.join("plane");

        // 1 valid transcript.
        fs::write(
            src.join("good.jsonl"),
            codex_session_meta("cx-good", "2026-12-22T01:00:00Z", "ok").as_bytes(),
        )
        .unwrap();

        // Special files & bad files that must NEVER vanish silently:
        // (1) FIFO named pipe.jsonl
        let mkfifo = Command::new("mkfifo").arg(src.join("pipe.jsonl")).status().unwrap();
        assert!(mkfifo.success());
        // (2) symlink to external .jsonl
        let outside = root.join("outside.jsonl");
        fs::write(
            &outside,
            codex_session_meta("cx-ext", "2026-12-22T01:00:00Z", "ext").as_bytes(),
        )
        .unwrap();
        symlink(&outside, src.join("link.jsonl")).unwrap();
        // (3) directory named dir.jsonl with nested.jsonl inside -> counts dir (not_regular_file) + nested (unexpected_path)
        fs::create_dir_all(src.join("dir.jsonl")).unwrap();
        fs::write(
            src.join("dir.jsonl/nested.jsonl"),
            codex_session_meta("cx-nest", "2026-12-22T01:00:00Z", "nest").as_bytes(),
        )
        .unwrap();
        // (4) non-.jsonl file
        fs::write(src.join("notes.txt"), b"not jsonl\n").unwrap();
        // (5) corrupt JSONL line
        fs::write(src.join("corrupt.jsonl"), b"{\"type\":\"user\" BROKEN\n").unwrap();
        // (6) missing session_id
        fs::write(
            src.join("no-sid.jsonl"),
            b"{\"type\":\"user\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
        )
        .unwrap();
        // (7) mixed Claude Code + Codex lines
        let mixed = format!(
            "{}{}",
            claude_line("user", "s1", Some("2026-12-22T01:00:00Z"), "hi", None),
            codex_session_meta("c1", "2026-12-22T01:00:01Z", "hi"),
        );
        fs::write(src.join("mixed.jsonl"), mixed.as_bytes()).unwrap();

        #[cfg(target_os = "linux")]
        let expected_non_utf8 = {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt;
            fs::write(src.join(OsString::from_vec(b"bad-\xff.jsonl".to_vec())), b"{}\n").unwrap();
            1u64
        };
        #[cfg(not(target_os = "linux"))]
        let expected_non_utf8 = 0u64;

        let expected_left_out = 8 + expected_non_utf8;

        // Without `--skip-unreadable`: finishes < 2s, refuses, writes nothing.
        let t0 = Instant::now();
        let err = import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
            .expect_err("special/bad files must refuse without --skip-unreadable");
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(matches!(err, PlaneError::InvalidInput(_)));
        assert!(!prof.exists());
        let msg = err.to_string();
        for name in ["pipe.jsonl", "link.jsonl", "dir.jsonl", "notes.txt", "corrupt.jsonl"] {
            assert!(msg.contains(name), "refusal missing `{name}`: {msg}");
        }

        // With `--skip-unreadable`: counts every skipped entry with reason and imports good.jsonl.
        let rep = import_transcripts(
            &prof,
            std::slice::from_ref(&src),
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            rep.get("files_seen").and_then(JsonValue::as_u64),
            Some(1 + expected_left_out)
        );
        assert_eq!(rep.get("transcripts").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep.get("new").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(
            rep.get("left_out")
                .and_then(|l| l.get("total"))
                .and_then(JsonValue::as_u64),
            Some(expected_left_out)
        );

        // Profile inside transcript source is refused before creating anything.
        let inside_prof = src.join("nested-profile");
        assert!(matches!(
            import_transcripts(&inside_prof, std::slice::from_ref(&src), &ImportOptions::default()),
            Err(PlaneError::InvalidInput(_))
        ));
        assert!(!inside_prof.exists());

        // Forged principal on `transcript.import` MUST be refused at replay.
        let dig = blake3_hex(b"dummy");
        let rid = imported_transcript_record_id("codex", "cx-forged", 10, &dig);
        let tr_payload = JsonValue::obj(vec![
            ("event", JsonValue::str_val("transcript.import")),
            ("posture", JsonValue::str_val("OBSERVE_ONLY")),
            ("record_id", JsonValue::str_val(&rid)),
            ("program", JsonValue::str_val("codex")),
            ("session_id", JsonValue::str_val("cx-forged")),
            ("first_time", JsonValue::str_val("2026-12-22T01:00:00Z")),
            ("last_time", JsonValue::str_val("2026-12-22T01:00:00Z")),
            (
                "line_counts",
                JsonValue::obj(vec![("session_meta", JsonValue::Int(1))]),
            ),
            ("bytes", JsonValue::Int(10)),
            ("file_digest", JsonValue::str_val(&dig)),
            ("previous", JsonValue::Null),
        ]);
        for forged in ["hosted-archive-importer", "Alice", "system/other"] {
            let tag = forged.replace('/', "_");
            let j = ProfileJail::open(&root.join(format!("tr-forged-{tag}"))).unwrap();
            let mut w = HostedWitness::open(&j, "witness.log").unwrap();
            w.append(
                &format!("op-{rid}"),
                forged,
                WitnessKind::SessionEvent,
                tr_payload.clone(),
            )
            .unwrap();
            assert!(
                matches!(
                    HostedAtlas::rebuild_from_witness(&j, "witness.log", "atlas.view"),
                    Err(PlaneError::ChainTampered(_))
                ),
                "forged principal `{forged}` must be refused at replay"
            );
        }

        // Running server on profile refuses import-transcripts (even in --dry-run).
        let live_jail = ProfileJail::open_existing(&prof).unwrap();
        let server = HostedServer::start(live_jail).unwrap();
        for dry_run in [false, true] {
            let res = import_transcripts(
                &prof,
                std::slice::from_ref(&src),
                &ImportOptions {
                    dry_run,
                    skip_unreadable: true,
                    ..ImportOptions::default()
                },
            );
            assert!(
                matches!(res, Err(PlaneError::ServerRunning(_))),
                "dry_run={dry_run}: expected ServerRunning, got {res:?}"
            );
        }
        assert!(server.shutdown().unwrap());
    }

    #[test]
    fn fos_u8ad_transcript_batched_power_cut_mid_error_and_view_heal() {
        use crate::doctor::{CheckStatus, diagnose_profile_readonly};
        use crate::witness::{DiskStep, settle_tests};

        let (root, _) = profile("u8ad-tr-batch-heal");
        let _cleanup = CleanupDir(root.clone());
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        for i in 1..=600usize {
            let content = codex_session_meta(
                &format!("cx-batch-{i:04}"),
                "2026-12-22T01:00:00Z",
                &format!("instr {i}"),
            );
            fs::write(src.join(format!("b-{i:04}.jsonl")), content.as_bytes()).unwrap();
        }

        // 1. Mid-batch write failure on batch 2 (after 512 records committed) reports progress.
        let prof_mid = root.join("mid");
        settle_tests::fail_after(2, &[DiskStep::Write]);
        let err = import_transcripts(&prof_mid, std::slice::from_ref(&src), &ImportOptions::default())
            .expect_err("batch 2 write failure must abort");
        assert!(settle_tests::all_failed());
        let msg = err.to_string();
        assert!(
            matches!(err, PlaneError::Io(_))
                && msg.contains("512 of 600 records were written to witness.log")
                && msg.contains("run the same command again to finish the rest"),
            "unexpected mid-import transcript error: {msg}"
        );
        let resumed =
            import_transcripts(&prof_mid, std::slice::from_ref(&src), &ImportOptions::default())
                .unwrap();
        assert_eq!(resumed.get("already_there").and_then(JsonValue::as_u64), Some(512));
        assert_eq!(resumed.get("new").and_then(JsonValue::as_u64), Some(88));

        // 2. Failed atlas.persist heals on second run and flips doctor to Passed.
        let prof_view = root.join("view");
        settle_tests::fail(&[DiskStep::View]);
        let view_err =
            import_transcripts(&prof_view, std::slice::from_ref(&src), &ImportOptions::default())
                .expect_err("DiskStep::View must fail atlas.persist");
        assert!(settle_tests::all_failed());
        assert!(
            view_err
                .to_string()
                .contains("600 of 600 records were written to witness.log")
        );
        let jail = ProfileJail::open_existing(&prof_view).unwrap();
        let log_before = fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap();
        assert_eq!(HostedAtlas::saved_seq(&jail, "atlas.view"), None);
        let heal =
            import_transcripts(&prof_view, std::slice::from_ref(&src), &ImportOptions::default())
                .unwrap();
        assert_eq!(heal.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(heal.get("already_there").and_then(JsonValue::as_u64), Some(600));
        assert_eq!(fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap(), log_before);
        assert_eq!(HostedAtlas::saved_seq(&jail, "atlas.view"), Some(600));
        let doc = diagnose_profile_readonly(&prof_view, false).unwrap();
        let atlas_check = doc
            .findings
            .iter()
            .find(|f| f.check_id == "atlas_witness_agreement")
            .unwrap();
        assert_eq!(atlas_check.status, CheckStatus::Passed);
    }

    #[test]
    fn fos_u8ad_compat_alias_targets_checked_against_live_method_table() {
        const HANDWRITTEN_COMPAT_ALIASES: [(&str, &str, bool); 23] = [
            ("macro_start_session", "session.start", false),
            ("register_agent", "session.start", false),
            ("ensure_project", "session.start", false),
            ("send_message", "mail.send", true),
            ("reply_message", "mail.reply", true),
            ("fetch_inbox", "mail.inbox", true),
            ("fetch_inbox_events", "mail.events", true),
            ("acknowledge_message", "mail.ack", true),
            ("mark_message_read", "mail.mark_read", true),
            ("file_reservation_paths", "lease.acquire", true),
            ("renew_file_reservations", "lease.renew", true),
            ("release_file_reservations", "lease.release", true),
            ("force_release_file_reservation", "lease.revoke", true),
            ("check_file_reservation_conflicts", "lease.check", true),
            ("acquire_build_slot", "slot.acquire", true),
            ("renew_build_slot", "slot.renew", true),
            ("release_build_slot", "slot.release", true),
            ("request_contact", "mail.contact.request", true),
            ("respond_contact", "mail.contact.respond", true),
            ("set_contact_policy", "mail.contact.policy", true),
            ("list_contacts", "mail.contact.list", true),
            ("search_messages", "mail.search", true),
            ("whois", "agent.show", true),
        ];

        let expected_pairs: Vec<(&str, &str)> = HANDWRITTEN_COMPAT_ALIASES
            .iter()
            .map(|&(legacy, target, _)| (legacy, target))
            .collect();
        assert_eq!(
            COMPAT_ALIASES,
            expected_pairs.as_slice(),
            "COMPAT_ALIASES drifted from hand-written table"
        );

        let live_methods: BTreeSet<&str> =
            crate::methods::CONTRACTS.iter().map(|c| c.name).collect();
        for (legacy, expected_target, expected_live) in HANDWRITTEN_COMPAT_ALIASES {
            assert_eq!(
                resolve_compat_alias(legacy),
                Some(expected_target),
                "resolve_compat_alias(`{legacy}`) drifted"
            );
            assert_eq!(
                live_methods.contains(expected_target),
                expected_live,
                "liveness of `{legacy}` -> `{expected_target}` changed"
            );
            if expected_live {
                let method =
                    Method::named(expected_target).expect("live target must resolve to Method");
                if let Err(err) = translate_compat_args(
                    legacy,
                    method,
                    &JsonValue::obj(vec![]),
                    "ann",
                    None,
                    "op-check",
                ) {
                    assert!(
                        !err.message.contains("has no argument translator"),
                        "live compat alias `{legacy}` -> `{expected_target}` lacks translator: {err:?}"
                    );
                }
            } else {
                assert!(
                    Method::named(expected_target).is_none(),
                    "non-live alias `{legacy}` -> `{expected_target}` is now in CONTRACTS; update table"
                );
            }
        }
    }

    /// `fos-lvb12.1`: the old names of `lease.renew`, `lease.release`, `lease.check` and
    /// `mail.search`. What is accepted keeps its old meaning; what the native method cannot do is
    /// refused under the name that the caller used. Two mistakes would be silent: a release without
    /// `paths` (the old tool gives everything back) and a search for several words (as plain text
    /// it finds nothing, which reads as "there is no such letter").
    #[test]
    fn fos_lvb12_1_old_lease_and_search_arguments_keep_their_meaning_or_are_refused() {
        use crate::json::parse_json;

        let translated = |alias: &str, args: &str| {
            let target = Method::named(resolve_compat_alias(alias).unwrap()).unwrap();
            let args = parse_json(args).unwrap();
            translate_compat_args(alias, target, &args, "ann", None, "op-1")
        };
        let renew = "renew_file_reservations";
        let release = "release_file_reservations";
        let check = "check_file_reservation_conflicts";
        let search = "search_messages";
        for (alias, args, native) in [
            (
                renew,
                r#"{"paths":["src/a/**"]}"#,
                r#"{"path":"src/a","ttl_ms":"1800000"}"#,
            ),
            (
                renew,
                r#"{"agent_name":"ann","extend_seconds":7200,"paths":["./src//a/"],"file_reservation_ids":null}"#,
                r#"{"path":"src/a","ttl_ms":"7200000"}"#,
            ),
            (
                release,
                r#"{"agent_name":"ann","paths":["src/a"]}"#,
                r#"{"path":"src/a"}"#,
            ),
            (
                check,
                r#"{"agent_name":"ann","paths":["a/**","b/**/*","c.rs"]}"#,
                r#"{"paths":["a","b","c.rs"]}"#,
            ),
            (
                search,
                r#"{"query":" needle "}"#,
                r#"{"query":"needle","limit":20,"include_bodies":false}"#,
            ),
            (
                search,
                r#"{"query":"\"build plan\"","limit":5,"cursor":"17","offset":0,"ranking":"recency","explain":false,"include_body_md":true,"sender":null}"#,
                r#"{"query":"build plan","limit":5,"before_cursor":"17","include_bodies":true}"#,
            ),
        ] {
            assert_eq!(
                translated(alias, args),
                Ok(parse_json(native).unwrap()),
                "{alias} {args}"
            );
        }
        for (alias, argument, args) in [
            (renew, "paths", r#"{"extend_seconds":600}"#),
            (renew, "paths", r#"{"paths":["a","b"]}"#),
            (
                renew,
                "extend_seconds",
                r#"{"paths":["a"],"extend_seconds":-1}"#,
            ),
            (
                renew,
                "extend_seconds",
                r#"{"paths":["a"],"extend_seconds":"60"}"#,
            ),
            (
                renew,
                "file_reservation_ids",
                r#"{"file_reservation_ids":[7]}"#,
            ),
            (release, "paths", "{}"),
            (release, "paths", r#"{"paths":null}"#),
            (release, "paths", r#"{"paths":[]}"#),
            (release, "paths", r#"{"paths":["src/*.rs"]}"#),
            (
                release,
                "file_reservation_ids",
                r#"{"paths":["a"],"file_reservation_ids":[7]}"#,
            ),
            (
                release,
                "extend_seconds",
                r#"{"paths":["a"],"extend_seconds":60}"#,
            ),
            (check, "paths", r#"{"paths":"a"}"#),
            (check, "paths", r#"{"paths":["a","b/*"]}"#),
            (check, "paths", r#"{"paths":["a","../b"]}"#),
            (check, "paths", r#"{"paths":["a",7]}"#),
            (search, "query", r#"{"query":"build plan"}"#),
            (search, "query", r#"{"query":"migrat*"}"#),
            (search, "query", r#"{"query":"\"a\" \"b\""}"#),
            (search, "query", r#"{"query":"subject:plan"}"#),
            (search, "query", r#"{"query":"-plan"}"#),
            (search, "query", r#"{"query":7}"#),
            (search, "offset", r#"{"query":"a","offset":20}"#),
            (search, "ranking", r#"{"query":"a","ranking":"relevance"}"#),
            (search, "explain", r#"{"query":"a","explain":true}"#),
            (
                search,
                "include_body_md",
                r#"{"query":"a","include_body_md":"yes"}"#,
            ),
            (search, "sender", r#"{"query":"a","sender":"bob"}"#),
            (
                search,
                "sender_name",
                r#"{"query":"a","sender_name":"ann"}"#,
            ),
            (search, "importance", r#"{"query":"a","importance":"high"}"#),
            (search, "since", r#"{"query":"a","since":"2026-12-27"}"#),
            (search, "thread_id", r#"{"query":"a","thread_id":"bd-1"}"#),
        ] {
            let refused = translated(alias, args).expect_err(args);
            assert_eq!(
                refused.argument.as_deref(),
                Some(argument),
                "{alias} {args}"
            );
            let named = format!("`{argument}`");
            assert!(
                refused.message.contains(&named) && refused.message.contains(alias),
                "{alias} {args}: {}",
                refused.message
            );
        }
    }

    // -----------------------------------------------------------------------
    // Stranger audit (`#59223`, thread `fos-u8ad`): red finding tests & sound controls.
    // All fixtures below use strictly made-up letters and transcripts.
    // -----------------------------------------------------------------------

    #[test]
    fn stranger_audit_p1_transcript_last_line_without_newline_silently_dropped() {
        let (root, _) = profile("u8ad-sa-p1-nonl");
        let _cleanup = CleanupDir(root.clone());
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let prof = root.join("plane");

        let line1 = claude_line(
            "user",
            "sess-no-nl",
            Some("2026-12-22T01:00:00Z"),
            "prompt-1",
            None,
        );
        let line2_full = claude_line(
            "assistant",
            "sess-no-nl",
            Some("2026-12-22T01:05:00Z"),
            "answer-2",
            None,
        );
        let line2_no_nl = line2_full.trim_end_matches('\n');
        let content = format!("{line1}{line2_no_nl}");
        fs::write(src.join("static-no-nl.jsonl"), content.as_bytes()).unwrap();

        let rep =
            import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
                .unwrap();
        let jail = ProfileJail::open_existing(&prof).unwrap();
        let recs = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let atlas = HostedAtlas::rebuild_from_records(&recs).unwrap();
        let proj = &atlas.transcripts[&("claude-code".into(), "sess-no-nl".into())];

        assert_eq!(
            proj.bytes,
            content.len() as u64,
            "final line without trailing newline was silently dropped (bytes={} vs file_len={}, line_counts={:?}, last_time={:?}, report={})",
            proj.bytes,
            content.len(),
            proj.line_counts,
            proj.last_time,
            rep.to_canonical_string()
        );
        assert_eq!(proj.line_counts.get("assistant"), Some(&1));
        assert_eq!(proj.last_time.as_deref(), Some("2026-12-22T01:05:00Z"));
    }

    #[test]
    fn stranger_audit_p1_claude_conflicting_session_id_and_agent_id_silently_overwritten() {
        let (root, _) = profile("u8ad-sa-p1-claude-sid");
        let _cleanup = CleanupDir(root.clone());

        // Case A: conflicting `sessionId` across two lines in one Claude Code file.
        let src_a = root.join("src-sid");
        fs::create_dir_all(&src_a).unwrap();
        let mixed_sid = format!(
            "{}{}",
            claude_line("user", "sess-first", Some("2026-12-22T01:00:00Z"), "p1", None),
            claude_line("assistant", "sess-second", Some("2026-12-22T01:01:00Z"), "a1", None),
        );
        fs::write(src_a.join("mixed-sid.jsonl"), mixed_sid.as_bytes()).unwrap();
        let res_a = import_transcripts(
            &root.join("plane-a"),
            std::slice::from_ref(&src_a),
            &ImportOptions::default(),
        );

        // Case B: conflicting sidechain `agentId` across two lines in one Claude Code file.
        let src_b = root.join("src-aid");
        fs::create_dir_all(&src_b).unwrap();
        let mixed_aid = format!(
            "{}{}",
            claude_line(
                "user",
                "sess-parent",
                Some("2026-12-22T01:00:00Z"),
                "p1",
                Some("sub-alpha"),
            ),
            claude_line(
                "assistant",
                "sess-parent",
                Some("2026-12-22T01:01:00Z"),
                "a1",
                Some("sub-beta"),
            ),
        );
        fs::write(src_b.join("mixed-aid.jsonl"), mixed_aid.as_bytes()).unwrap();
        let res_b = import_transcripts(
            &root.join("plane-b"),
            std::slice::from_ref(&src_b),
            &ImportOptions::default(),
        );

        assert!(
            res_a.is_err() && res_b.is_err(),
            "conflicting Claude Code sessionId / agentId must refuse (like Codex), got sid={res_a:?}, aid={res_b:?}"
        );
    }

    #[test]
    fn stranger_audit_p1_mail_parse_foreign_turns_corrupt_thread_id_into_null() {
        let (root, _) = profile("u8ad-sa-p1-threadid");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        let prof = root.join("plane");

        // Corrupt unquoted `123-456` and numeric float `1.5` in `thread_id`:
        // `shadow::parse_foreign` silently rewrites both to `null`, losing `thread_id`.
        let corrupt_tid = concat!(
            "---json\n",
            "{\n",
            "  \"id\": 10,\n",
            "  \"from\": \"Alice\",\n",
            "  \"to\": [\"Bob\"],\n",
            "  \"cc\": [],\n",
            "  \"bcc\": [],\n",
            "  \"subject\": \"corrupt tid\",\n",
            "  \"created\": \"2026-12-22T04:16:18.000000Z\",\n",
            "  \"thread_id\": 123-456,\n",
            "  \"topic\": 1.5,\n",
            "  \"project\": \"/srv/p\",\n",
            "  \"project_slug\": \"p\",\n",
            "  \"importance\": \"normal\",\n",
            "  \"ack_required\": false,\n",
            "  \"attachments\": []\n",
            "}\n",
            "---\n",
            "body\n"
        );
        write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-22T04-16-18Z__badtid__10.md",
            corrupt_tid,
        );

        let res = import_mail_archive(&prof, &archive, &ImportOptions::default());
        assert!(
            res.is_err(),
            "corrupt/numeric thread_id and topic must be refused rather than silently rewritten to null: {res:?}"
        );
    }

    #[test]
    fn stranger_audit_p2_parent_dir_swapped_to_symlink_follows_link_out_of_source() {
        let (root, _) = profile("u8ad-sa-p2-dirlink");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        let outside = root.join("outside");
        let moved = root.join("moved-02");
        let prof = root.join("plane");
        fs::create_dir_all(&outside).unwrap();

        write_letter(
            &archive,
            "p",
            ("2026", "01"),
            "2026-01-01T00-00-00Z__a__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "inside-a",
                "2026-01-01T00:00:00.000000Z",
                None,
                None,
                "p",
                "inside a\n",
            ),
        );
        write_letter(
            &archive,
            "p",
            ("2026", "02"),
            "2026-02-01T00-00-00Z__b__2.md",
            &format_letter(
                2,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "inside-b",
                "2026-02-01T00:00:00.000000Z",
                None,
                None,
                "p",
                "inside b\n",
            ),
        );
        let outside_marker = "OUTSIDE_SYMLINK_ESCAPE_SUBJECT";
        fs::write(
            outside.join("2026-02-01T00-00-00Z__b__2.md"),
            format_letter(
                2,
                "Mallory",
                &["Bob"],
                &[],
                &[],
                outside_marker,
                "2026-02-01T00:00:00.000000Z",
                None,
                None,
                "p",
                "external payload\n",
            )
            .as_bytes(),
        )
        .unwrap();

        // Between reading file 1 and file 2, replace parent directory `2026/02` with a symlink
        // pointing outside the archive tree.
        let swapped = Cell::new(false);
        let month_02 = archive.join("projects/p/messages/2026/02");
        let swap_hook = |path: &Path, _attempt: usize| {
            if !swapped.get() && path.ends_with("2026-01-01T00-00-00Z__a__1.md") {
                swapped.set(true);
                fs::rename(&month_02, &moved).unwrap();
                symlink(&outside, &month_02).unwrap();
            }
        };

        let res = import_mail_archive_with(
            &prof,
            &archive,
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&swap_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        );
        assert!(swapped.get());
        if let Ok(rep) = res {
            let jail = ProfileJail::open_existing(&prof).unwrap();
            let raw_log = fs::read_to_string(jail.resolve_rel("witness.log").unwrap()).unwrap();
            assert!(
                !raw_log.contains(outside_marker),
                "importer followed swapped parent-dir symlink out of source and imported external letter (report={})",
                rep.to_canonical_string()
            );
        }
    }

    #[test]
    fn stranger_audit_p2_transcript_shrunk_in_place_during_read_silently_accepted() {
        let (root, _) = profile("u8ad-sa-p2-shrink");
        let _cleanup = CleanupDir(root.clone());
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let prof = root.join("plane");

        let line1 = claude_line(
            "user",
            "sess-shrink",
            Some("2026-12-22T01:00:00Z"),
            "p1",
            None,
        );
        let line2 = claude_line(
            "assistant",
            "sess-shrink",
            Some("2026-12-22T01:01:00Z"),
            "partial-tail-that-will-be-truncated-in-place",
            None,
        );
        let (tail_head, _) = line2.split_at(line2.len() - 5);
        let initial = format!("{line1}{tail_head}");
        let tr_path = src.join("shrink.jsonl");
        fs::write(&tr_path, initial.as_bytes()).unwrap();

        // Shrink the file in-place (same inode) on every read attempt so `after_fd.len() < meta_before.len()`
        // while still `>= whole_bytes`.
        let attempts = Cell::new(0usize);
        let shrink_hook = |path: &Path, attempt: usize| {
            attempts.set(attempts.get() + 1);
            let target_len = if attempt == 0 {
                (line1.len() + 10) as u64
            } else {
                line1.len() as u64
            };
            let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            f.set_len(target_len).unwrap();
        };

        let res = import_transcripts_with(
            &prof,
            std::slice::from_ref(&src),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&shrink_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        );
        assert!(
            res.is_err(),
            "transcript shrunk in-place during read must not be silently accepted (attempts={}, res={res:?})",
            attempts.get()
        );
    }

    #[test]
    fn stranger_audit_p3_second_run_on_unchanged_two_snapshot_transcript_source_conflicts() {
        let (root, _) = profile("u8ad-sa-p3-twosnap");
        let _cleanup = CleanupDir(root.clone());
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let prof = root.join("plane");

        let l1 = codex_session_meta("cx-two-snap", "2026-12-22T01:00:00Z", "instr");
        let l2 = codex_event_line("2026-12-22T01:01:00Z", "in", "out");
        fs::write(src.join("a.jsonl"), l1.as_bytes()).unwrap();
        fs::write(src.join("b.jsonl"), format!("{l1}{l2}").as_bytes()).unwrap();

        let rep1 =
            import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
                .unwrap();
        assert_eq!(rep1.get("new").and_then(JsonValue::as_u64), Some(2));

        // Second run on the EXACT same untouched source must be idempotent, not OP_ID_CONFLICT.
        let rep2 = import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default());
        assert!(
            rep2.is_ok(),
            "second run on unchanged two-snapshot source failed: {rep2:?}"
        );
    }

    #[test]
    fn stranger_audit_p3_concurrent_transcript_importers_on_new_profile_brick_reopen() {
        let (root, _) = profile("u8ad-sa-p3-racebrick");
        let _cleanup = CleanupDir(root.clone());
        let src_v1 = root.join("src-v1");
        let src_v23 = root.join("src-v23");
        fs::create_dir_all(&src_v1).unwrap();
        fs::create_dir_all(&src_v23).unwrap();
        let prof = root.join("plane");

        let l1 = codex_session_meta("cx-race", "2026-12-22T01:00:00Z", "instr");
        let l2 = codex_event_line("2026-12-22T01:01:00Z", "in2", "out2");
        let l3 = codex_event_line("2026-12-22T01:02:00Z", "in3", "out3");
        fs::write(src_v1.join("v1.jsonl"), l1.as_bytes()).unwrap();
        fs::write(src_v23.join("01_v2.jsonl"), format!("{l1}{l2}").as_bytes()).unwrap();
        fs::write(
            src_v23.join("02_v3.jsonl"),
            format!("{l1}{l2}{l3}").as_bytes(),
        )
        .unwrap();

        // While Importer B is still in Pass 1 on a NEW profile (holding no locks), Importer A
        // creates the profile and commits `v1`. Then Importer B enters Pass 2 (`recheck_on_race`).
        let raced = Cell::new(false);
        let race_hook = |path: &Path, _attempt: usize| {
            if !raced.get() && path.ends_with("02_v3.jsonl") {
                raced.set(true);
                import_transcripts(
                    &prof,
                    std::slice::from_ref(&src_v1),
                    &ImportOptions::default(),
                )
                .unwrap();
            }
        };

        let _res_b = import_transcripts_with(
            &prof,
            std::slice::from_ref(&src_v23),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&race_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        );
        assert!(raced.get());

        // Regardless of how Importer B handled the race, `witness.log` must NEVER contain a
        // record that a later start refuses!
        let jail = ProfileJail::open_existing(&prof).unwrap();
        let reopen = HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view");
        assert!(
            reopen.is_ok(),
            "concurrent transcript importers left witness.log permanently unopenable: {reopen:?}"
        );
    }

    #[test]
    fn stranger_audit_p4_one_mb_session_id_and_agent_id_silently_dropped() {
        let (root, _) = profile("u8ad-sa-p4-1mb-sid");
        let _cleanup = CleanupDir(root.clone());
        let big_id = "a".repeat(1024 * 1024);

        // Case A: Claude Code sidechain with 1 MiB `agentId` -> silently imported under parent sessionId!
        let src_a = root.join("src-a");
        fs::create_dir_all(&src_a).unwrap();
        let sidechain = claude_line(
            "user",
            "parent-1mb",
            Some("2026-12-22T01:00:00Z"),
            "p1",
            Some(&big_id),
        );
        fs::write(src_a.join("sidechain.jsonl"), sidechain.as_bytes()).unwrap();
        let res_a = import_transcripts(
            &root.join("plane-a"),
            std::slice::from_ref(&src_a),
            &ImportOptions::default(),
        );

        // Case B: Claude Code line 1 has 1 MiB `sessionId`, line 2 has valid `sessionId` -> line 1's invalid ID silently ignored!
        let src_b = root.join("src-b");
        fs::create_dir_all(&src_b).unwrap();
        let two_line = format!(
            "{}{}",
            claude_line("user", &big_id, Some("2026-12-22T01:00:00Z"), "p1", None),
            claude_line(
                "assistant",
                "sess-after-1mb",
                Some("2026-12-22T01:01:00Z"),
                "a1",
                None,
            ),
        );
        fs::write(src_b.join("two-line.jsonl"), two_line.as_bytes()).unwrap();
        let res_b = import_transcripts(
            &root.join("plane-b"),
            std::slice::from_ref(&src_b),
            &ImportOptions::default(),
        );

        // Case C: Codex `session_meta` has 1 MiB `payload.id`, line 2 has `payload.session_id` -> 1 MiB id silently ignored!
        let src_c = root.join("src-c");
        fs::create_dir_all(&src_c).unwrap();
        let codex_1mb = format!(
            "{}{{\"timestamp\":\"2026-12-22T01:01:00Z\",\"type\":\"event_msg\",\"payload\":{{\"session_id\":\"cx-after-1mb\"}}}}\n",
            codex_session_meta(&big_id, "2026-12-22T01:00:00Z", "instr"),
        );
        fs::write(src_c.join("codex-1mb.jsonl"), codex_1mb.as_bytes()).unwrap();
        let res_c = import_transcripts(
            &root.join("plane-c"),
            std::slice::from_ref(&src_c),
            &ImportOptions::default(),
        );

        assert!(
            res_a.is_err() && res_b.is_err() && res_c.is_err(),
            "1 MiB session/agent IDs must be refused rather than silently dropped: sidechain={res_a:?}, claude_two_line={res_b:?}, codex={res_c:?}"
        );
    }

    #[test]
    fn stranger_audit_p5_stranger_sees_imported_bcc_and_transcripts_via_workspace_atlas() {
        let (root, _) = profile("u8ad-sa-p5-stranger");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        let tr_src = root.join("transcripts");
        let prof = root.join("plane");
        let ws = root.join("ws");
        fs::create_dir_all(&tr_src).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("readme.txt"), b"ws\n").unwrap();

        crate::workflow::workspace_init(&prof, &ws, 1000, 100, 100).unwrap();

        write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__priv__88.md",
            &format_letter(
                88,
                "Alice",
                &["Bob"],
                &["Carol"],
                &["SecretBccPrincipal"],
                "private bcc topic",
                "2026-12-10T01:00:00.000000Z",
                Some("t-priv"),
                None,
                "p",
                "body text\n",
            ),
        );
        import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();

        fs::write(
            tr_src.join("sess-stranger.jsonl"),
            claude_line(
                "user",
                "sess-stranger-42",
                Some("2026-12-22T01:00:00Z"),
                "TRANSCRIPT_PROMPT_NEVER_STORED_88",
                None,
            )
            .as_bytes(),
        )
        .unwrap();
        import_transcripts(&prof, std::slice::from_ref(&tr_src), &ImportOptions::default())
            .unwrap();

        let jail = ProfileJail::open_existing(&prof).unwrap();
        let server = HostedServer::start_with_workspace(jail, ws).unwrap();
        let mut fos = FosUnixClient::new(server.nerve_socket().to_path_buf());

        // Eve is a complete stranger (neither sender nor to/cc/bcc recipient).
        fos.call(
            "Eve",
            true,
            "op-reg-eve",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("eve"))]),
        )
        .unwrap();

        let wa = fos
            .call(
                "Eve",
                true,
                "op-eve-wa",
                "workspace.atlas",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(wa.get("ok"), Some(&JsonValue::Bool(true)));
        let wire = wa.to_canonical_string();
        assert!(!wire.contains("TRANSCRIPT_PROMPT_NEVER_STORED_88"));
        assert!(
            !wire.contains("SecretBccPrincipal")
                && !wire.contains("\"bcc\"")
                && !wire.contains("private bcc topic"),
            "stranger Eve saw imported mail/bcc via workspace.atlas: {wire}"
        );
        assert!(server.shutdown().unwrap());
    }

    #[test]
    fn stranger_audit_sound_controls_verified() {
        use std::os::unix::net::UnixListener;

        let (root, _) = profile("u8ad-s");
        let _cleanup = CleanupDir(root.clone());

        // 1. Point 2 sound controls: Unix socket + symlink to `/` + folder turning into a file.
        let arch = root.join("a");
        let mdir = arch.join("projects/p/messages/2026/12");
        fs::create_dir_all(&mdir).unwrap();
        write_letter(
            &arch,
            "p",
            ("2026", "12"),
            "2026-12-22T01-00-00Z__ok__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "ok",
                "2026-12-22T01:00:00.000000Z",
                None,
                None,
                "p",
                "body\n",
            ),
        );
        let sock_path = mdir.join("s.sock");
        let _arch_sock = UnixListener::bind(&sock_path).unwrap();
        symlink(Path::new("/"), mdir.join("root-link.md")).unwrap();

        let t0 = Instant::now();
        let rep = import_mail_archive(
            &root.join("p-sock"),
            &arch,
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert_eq!(rep.get("letters").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(
            rep.get("left_out")
                .and_then(|l| l.get("by_reason"))
                .and_then(|m| m.get("not_regular_file"))
                .and_then(JsonValue::as_u64),
            Some(2)
        );

        // Folder turning into a regular file between scan and read -> counted as io_error.
        let tr_turn = root.join("tr-turn");
        fs::create_dir_all(tr_turn.join("d1")).unwrap();
        fs::create_dir_all(tr_turn.join("d2")).unwrap();
        fs::write(
            tr_turn.join("d1/1.jsonl"),
            codex_session_meta("cx-t1", "2026-12-22T01:00:00Z", "ok").as_bytes(),
        )
        .unwrap();
        fs::write(
            tr_turn.join("d2/2.jsonl"),
            codex_session_meta("cx-t2", "2026-12-22T01:01:00Z", "ok").as_bytes(),
        )
        .unwrap();
        let turned = Cell::new(false);
        let d2 = tr_turn.join("d2");
        let turn_hook = |path: &Path, _attempt: usize| {
            if !turned.get() && path.ends_with("1.jsonl") {
                turned.set(true);
                fs::remove_dir_all(&d2).unwrap();
                fs::write(&d2, b"now a regular file\n").unwrap();
            }
        };
        let turn_rep = import_transcripts_with(
            &root.join("p-turn"),
            std::slice::from_ref(&tr_turn),
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
            &ImportHooks {
                after_file_read: Some(&turn_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .unwrap();
        assert_eq!(
            turn_rep.get("transcripts").and_then(JsonValue::as_u64),
            Some(1)
        );
        assert_eq!(
            turn_rep
                .get("left_out")
                .and_then(|l| l.get("by_reason"))
                .and_then(|m| m.get("io_error"))
                .and_then(JsonValue::as_u64),
            Some(1)
        );

        // 2. Point 4 sound controls:
        // (a) 1,000-level-deep folder finishes < 2s without stack overflow and reports depth cutoff.
        let deep_root = root.join("deep");
        let mut cur = deep_root.clone();
        for _ in 0..1_000 {
            cur.push("a");
        }
        fs::create_dir_all(&cur).unwrap();
        fs::write(
            cur.join("bottom.jsonl"),
            codex_session_meta("cx-deep", "2026-12-22T01:00:00Z", "deep").as_bytes(),
        )
        .unwrap();
        let t_deep = Instant::now();
        let deep_err = import_transcripts(
            &root.join("p-deep"),
            std::slice::from_ref(&deep_root),
            &ImportOptions::default(),
        )
        .expect_err("1000-level-deep folder must refuse depth cutoff");
        assert!(t_deep.elapsed() < Duration::from_secs(2));
        assert!(
            deep_err.to_string().contains("exceeds depth limit"),
            "{deep_err}"
        );

        // (b) 33 MiB single line (> MAX_TRANSCRIPT_LINE_BYTES = 32 MiB) refused promptly as too_large.
        let big_line_src = root.join("bigline");
        fs::create_dir_all(&big_line_src).unwrap();
        let mut big_line = String::with_capacity(MAX_TRANSCRIPT_LINE_BYTES + 1024);
        big_line.push_str("{\"type\":\"user\",\"sessionId\":\"s-big\",\"text\":\"");
        big_line.extend(std::iter::repeat_n('x', MAX_TRANSCRIPT_LINE_BYTES + 256));
        big_line.push_str("\"}\n");
        fs::write(big_line_src.join("huge.jsonl"), big_line.as_bytes()).unwrap();
        drop(big_line);
        let t_big = Instant::now();
        let big_err = import_transcripts(
            &root.join("p-bigline"),
            std::slice::from_ref(&big_line_src),
            &ImportOptions::default(),
        )
        .expect_err(">32 MiB transcript line must refuse as too_large");
        assert!(t_big.elapsed() < Duration::from_secs(5));
        assert!(big_err.to_string().contains("too_large"), "{big_err}");

        // (c) Sole 1 MiB sessionId on all lines refuses cleanly without OOM.
        let sole_1mb_src = root.join("sole1mb");
        fs::create_dir_all(&sole_1mb_src).unwrap();
        let big_sid = "z".repeat(1024 * 1024);
        fs::write(
            sole_1mb_src.join("sole.jsonl"),
            claude_line("user", &big_sid, Some("2026-12-22T01:00:00Z"), "p", None).as_bytes(),
        )
        .unwrap();
        assert!(
            import_transcripts(
                &root.join("p-sole1mb"),
                std::slice::from_ref(&sole_1mb_src),
                &ImportOptions::default(),
            )
            .is_err()
        );

        // 3. Point 5 sound controls: stranger Eve calling `atlas.query`, `op.reconcile`,
        //    `session.replay`, and `anchor.as-of` sees no imported bcc and no transcript text.
        let prof5 = root.join("p5");
        let arch5 = root.join("arch5");
        write_letter(
            &arch5,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__bcc__99.md",
            &format_letter(
                99,
                "Alice",
                &["Bob"],
                &[],
                &["SecretBccPrincipal"],
                "hidden subject",
                "2026-12-10T01:00:00.000000Z",
                Some("t-99"),
                None,
                "p",
                "body\n",
            ),
        );
        import_mail_archive(&prof5, &arch5, &ImportOptions::default()).unwrap();
        let bcc_op = format!(
            "op-{}",
            imported_mail_stable_id(MAIL_ARCHIVE_KIND, "p", 99, "SecretBccPrincipal")
        );
        let jail5 = ProfileJail::open_existing(&prof5).unwrap();
        let server5 = HostedServer::start(jail5).unwrap();
        let mut fos5 = FosUnixClient::new(server5.nerve_socket().to_path_buf());
        fos5.call(
            "Eve",
            true,
            "op-eve-reg",
            "session.register",
            JsonValue::obj(vec![("alias", JsonValue::str_val("eve"))]),
        )
        .unwrap();
        for (method, args) in [
            ("atlas.query", JsonValue::obj(vec![])),
            (
                "op.reconcile",
                JsonValue::obj(vec![("op_id", JsonValue::str_val(&bcc_op))]),
            ),
            ("session.replay", JsonValue::obj(vec![])),
            (
                "anchor.as-of",
                JsonValue::obj(vec![("cut_seq", JsonValue::Int(2))]),
            ),
        ] {
            let resp = fos5
                .call("Eve", true, &format!("op-eve-{method}"), method, args)
                .unwrap();
            let wire = resp.to_canonical_string();
            assert!(
                !wire.contains("SecretBccPrincipal")
                    && !wire.contains("\"bcc\"")
                    && !wire.contains("hidden subject"),
                "{method} leaked imported bcc to stranger Eve: {wire}"
            );
        }
        assert!(server5.shutdown().unwrap());
    }

    // -----------------------------------------------------------------------
    // Repair verification tests for `#59287` (items 1-11).
    // -----------------------------------------------------------------------

    #[test]
    fn fos_u8ad_two_importers_at_once_both_orders_and_preflight_replay_guard() {
        let (root, _) = profile("u8ad-two-importers");
        let _cleanup = CleanupDir(root.clone());

        let l1 = codex_session_meta("cx-both", "2026-12-22T01:00:00Z", "instr");
        let l2 = codex_event_line("2026-12-22T01:01:00Z", "in2", "out2");
        let l3 = codex_event_line("2026-12-22T01:02:00Z", "in3", "out3");
        let v1_bytes = l1.clone();
        let v2_bytes = format!("{l1}{l2}");
        let v3_bytes = format!("{l1}{l2}{l3}");

        let src_v1 = root.join("src-v1");
        let src_all = root.join("src-all");
        let src_v23 = root.join("src-v23");
        fs::create_dir_all(&src_v1).unwrap();
        fs::create_dir_all(&src_all).unwrap();
        fs::create_dir_all(&src_v23).unwrap();
        fs::write(src_v1.join("01_v1.jsonl"), v1_bytes.as_bytes()).unwrap();
        fs::write(src_all.join("01_v1.jsonl"), v1_bytes.as_bytes()).unwrap();
        fs::write(src_all.join("02_v2.jsonl"), v2_bytes.as_bytes()).unwrap();
        fs::write(src_all.join("03_v3.jsonl"), v3_bytes.as_bytes()).unwrap();
        fs::write(src_v23.join("02_v2.jsonl"), v2_bytes.as_bytes()).unwrap();
        fs::write(src_v23.join("03_v3.jsonl"), v3_bytes.as_bytes()).unwrap();

        let assert_all_three_once = |prof: &Path| {
            let jail = ProfileJail::open_existing(prof).unwrap();
            let recs = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
            assert_eq!(recs.len(), 3, "expected exactly 3 versions in witness.log");
            let atlas =
                HostedAtlas::rebuild_from_witness(&jail, "witness.log", "atlas.view").unwrap();
            let latest = &atlas.transcripts[&("codex".into(), "cx-both".into())];
            assert_eq!(latest.bytes, v3_bytes.len() as u64);
            let mut seen_bytes: Vec<u64> = recs
                .iter()
                .map(|r| r.payload.get("bytes").and_then(JsonValue::as_u64).unwrap())
                .collect();
            seen_bytes.sort();
            assert_eq!(
                seen_bytes,
                vec![
                    v1_bytes.len() as u64,
                    v2_bytes.len() as u64,
                    v3_bytes.len() as u64,
                ]
            );
            assert!(atlas.has_transcript_version(
                "codex",
                "cx-both",
                v1_bytes.len() as u64,
                &blake3_hex(v1_bytes.as_bytes()),
            ));
            assert!(atlas.has_transcript_version(
                "codex",
                "cx-both",
                v2_bytes.len() as u64,
                &blake3_hex(v2_bytes.as_bytes()),
            ));
            assert!(atlas.has_transcript_version(
                "codex",
                "cx-both",
                v3_bytes.len() as u64,
                &blake3_hex(v3_bytes.as_bytes()),
            ));
        };

        // Order 1: A (`src_v1`) commits during B (`src_all`)'s Phase A on a brand-new profile.
        let prof_1 = root.join("prof-order1");
        let raced_1 = Cell::new(false);
        let hook_1 = |path: &Path, _attempt: usize| {
            if !raced_1.get() && path.ends_with("03_v3.jsonl") {
                raced_1.set(true);
                import_transcripts(
                    &prof_1,
                    std::slice::from_ref(&src_v1),
                    &ImportOptions::default(),
                )
                .unwrap();
            }
        };
        let rep_1 = import_transcripts_with(
            &prof_1,
            std::slice::from_ref(&src_all),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&hook_1),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .unwrap();
        assert!(raced_1.get());
        assert_eq!(rep_1.get("already_there").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep_1.get("new").and_then(JsonValue::as_u64), Some(2));
        assert_all_three_once(&prof_1);

        // Order 2: B (`src_all`) commits during A (`src_v1`)'s Phase A on a brand-new profile.
        let prof_2 = root.join("prof-order2");
        let raced_2 = Cell::new(false);
        let hook_2 = |path: &Path, _attempt: usize| {
            if !raced_2.get() && path.ends_with("01_v1.jsonl") {
                raced_2.set(true);
                import_transcripts(
                    &prof_2,
                    std::slice::from_ref(&src_all),
                    &ImportOptions::default(),
                )
                .unwrap();
            }
        };
        let rep_2 = import_transcripts_with(
            &prof_2,
            std::slice::from_ref(&src_v1),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&hook_2),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .unwrap();
        assert!(raced_2.get());
        assert_eq!(rep_2.get("already_there").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(rep_2.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_all_three_once(&prof_2);

        // Disjoint Order 2: B (`src_v23`) commits while A (`src_v1`) reads; A refuses conflict
        // and writes zero bytes so the profile stays openable.
        let prof_disjoint = root.join("prof-disjoint");
        let raced_d = Cell::new(false);
        let hook_d = |path: &Path, _attempt: usize| {
            if !raced_d.get() && path.ends_with("01_v1.jsonl") {
                raced_d.set(true);
                import_transcripts(
                    &prof_disjoint,
                    std::slice::from_ref(&src_v23),
                    &ImportOptions::default(),
                )
                .unwrap();
            }
        };
        let err_d = import_transcripts_with(
            &prof_disjoint,
            std::slice::from_ref(&src_v1),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&hook_d),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .expect_err("unrecorded shorter snapshot arriving after v2/v3 must refuse");
        assert!(matches!(err_d, PlaneError::OperationTaken(_)));
        let jail_d = ProfileJail::open_existing(&prof_disjoint).unwrap();
        assert!(HostedAtlas::rebuild_from_witness(&jail_d, "witness.log", "atlas.view").is_ok());

        // Real concurrent threads racing on a brand-new profile: each either commits cleanly
        // or receives the lock-held refusal; a follow-up run leaves all 3 versions once.
        let prof_mt = root.join("prof-mt");
        let barrier = std::sync::Barrier::new(2);
        let (r_a, r_b) = std::thread::scope(|s| {
            let t1 = s.spawn(|| {
                barrier.wait();
                import_transcripts(&prof_mt, std::slice::from_ref(&src_v1), &ImportOptions::default())
            });
            let t2 = s.spawn(|| {
                barrier.wait();
                import_transcripts(
                    &prof_mt,
                    std::slice::from_ref(&src_all),
                    &ImportOptions::default(),
                )
            });
            (t1.join().unwrap(), t2.join().unwrap())
        });
        for outcome in [&r_a, &r_b] {
            match outcome {
                Ok(_) => {}
                Err(PlaneError::ServerRunning(msg)) => assert_eq!(msg, IMPORTER_LOCK_HELD_MSG),
                Err(other) => panic!("unexpected concurrent importer error: {other:?}"),
            }
        }
        import_transcripts(
            &prof_mt,
            std::slice::from_ref(&src_all),
            &ImportOptions::default(),
        )
        .unwrap();
        assert_all_three_once(&prof_mt);

        // Direct preflight replay guard: feeding a broken batch (`v2(prev=v1)` + `v3(prev=v1)`)
        // into `commit_import_records` must refuse BEFORE `append_batch` and write ZERO bytes.
        let prof_pf = root.join("prof-preflight");
        import_transcripts(&prof_pf, std::slice::from_ref(&src_v1), &ImportOptions::default())
            .unwrap();
        let jail_pf = ProfileJail::open_existing(&prof_pf).unwrap();
        let log_before = fs::read(jail_pf.resolve_rel("witness.log").unwrap()).unwrap();
        let ctx_pf = open_import_context(&prof_pf, &[src_all.as_path()], false).unwrap();
        let v1_proj = ctx_pf.atlas.transcripts[&("codex".into(), "cx-both".into())].clone();
        let bad_prev = TranscriptPrevious {
            record_id: v1_proj.record_id.clone(),
            bytes: v1_proj.bytes,
            file_digest: v1_proj.file_digest.clone(),
        };
        let d2 = blake3_hex(v2_bytes.as_bytes());
        let d3 = blake3_hex(v3_bytes.as_bytes());
        let broken_rows = vec![
            PendingTranscriptRow {
                record_id: imported_transcript_record_id(
                    "codex",
                    "cx-both",
                    v2_bytes.len() as u64,
                    &d2,
                ),
                program: "codex",
                session_id: "cx-both".into(),
                first_time: Some("2026-12-22T01:00:00Z".into()),
                last_time: Some("2026-12-22T01:01:00Z".into()),
                line_counts: BTreeMap::from([
                    ("session_meta".into(), 1),
                    ("event_msg".into(), 1),
                ]),
                bytes: v2_bytes.len() as u64,
                file_digest: d2,
                previous: Some(bad_prev.clone()),
            },
            PendingTranscriptRow {
                record_id: imported_transcript_record_id(
                    "codex",
                    "cx-both",
                    v3_bytes.len() as u64,
                    &d3,
                ),
                program: "codex",
                session_id: "cx-both".into(),
                first_time: Some("2026-12-22T01:00:00Z".into()),
                last_time: Some("2026-12-22T01:02:00Z".into()),
                line_counts: BTreeMap::from([
                    ("session_meta".into(), 1),
                    ("event_msg".into(), 2),
                ]),
                bytes: v3_bytes.len() as u64,
                file_digest: d3,
                // Deliberately points back to `v1` instead of `v2`.
                previous: Some(bad_prev),
            },
        ];
        let pf_err = commit_import_records(
            &prof_pf,
            ctx_pf,
            broken_rows,
            &ImportOptions::default(),
            &ImportHooks::default(),
            |row| {
                let op_id = format!("op-{}", row.record_id);
                let counts: Vec<(&str, JsonValue)> = row
                    .line_counts
                    .iter()
                    .map(|(k, v)| (k.as_str(), JsonValue::from(*v)))
                    .collect();
                let prev_json = match &row.previous {
                    None => JsonValue::Null,
                    Some(prev) => JsonValue::obj(vec![
                        ("record_id", JsonValue::str_val(&prev.record_id)),
                        ("bytes", JsonValue::from(prev.bytes)),
                        ("file_digest", JsonValue::str_val(&prev.file_digest)),
                    ]),
                };
                let payload = JsonValue::obj(vec![
                    ("event", JsonValue::str_val("transcript.import")),
                    ("posture", JsonValue::str_val("OBSERVE_ONLY")),
                    ("record_id", JsonValue::str_val(&row.record_id)),
                    ("program", JsonValue::str_val(row.program)),
                    ("session_id", JsonValue::str_val(&row.session_id)),
                    (
                        "first_time",
                        row.first_time
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    (
                        "last_time",
                        row.last_time
                            .as_deref()
                            .map_or(JsonValue::Null, JsonValue::str_val),
                    ),
                    ("line_counts", JsonValue::obj(counts)),
                    ("bytes", JsonValue::from(row.bytes)),
                    ("file_digest", JsonValue::str_val(&row.file_digest)),
                    ("previous", prev_json),
                ]);
                (op_id, WitnessKind::SessionEvent, payload)
            },
        )
        .expect_err("preflight replay check must refuse broken batch before append_batch");
        assert!(matches!(pf_err, PlaneError::ChainTampered(_)), "{pf_err:?}");
        assert_eq!(
            fs::read(jail_pf.resolve_rel("witness.log").unwrap()).unwrap(),
            log_before,
            "preflight refusal must write ZERO bytes to witness.log"
        );
        assert!(HostedAtlas::rebuild_from_witness(&jail_pf, "witness.log", "atlas.view").is_ok());
    }

    #[test]
    fn fos_u8ad_unfinished_last_line_reported_and_complete_last_line_counted() {
        let (root, _) = profile("u8ad-unfinished-line");
        let _cleanup = CleanupDir(root.clone());
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let prof = root.join("plane");

        let l1 = claude_line("user", "sess-partial", Some("2026-12-22T01:00:00Z"), "p1", None);
        let partial = "{\"type\":\"assistant\",\"sessionId\":\"sess-partial\",\"text\":\"cut-mid-wr";
        fs::write(
            src.join("partial.jsonl"),
            format!("{l1}{partial}").as_bytes(),
        )
        .unwrap();

        let l2_a = claude_line("user", "sess-whole", Some("2026-12-22T02:00:00Z"), "p2", None);
        let l2_b = claude_line(
            "assistant",
            "sess-whole",
            Some("2026-12-22T02:01:00Z"),
            "a2",
            None,
        );
        let whole_content = format!("{l2_a}{}", l2_b.trim_end_matches('\n'));
        fs::write(src.join("whole-no-nl.jsonl"), whole_content.as_bytes()).unwrap();

        let dry = import_transcripts(
            &prof,
            std::slice::from_ref(&src),
            &ImportOptions {
                dry_run: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        let rep =
            import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
                .unwrap();
        assert_eq!(dry, rep);
        assert_eq!(rep.get("transcripts").and_then(JsonValue::as_u64), Some(2));
        let unf = rep.get("unfinished_last_line").unwrap();
        assert_eq!(unf.get("files").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(
            unf.get("bytes").and_then(JsonValue::as_u64),
            Some(partial.len() as u64)
        );

        let jail = ProfileJail::open_existing(&prof).unwrap();
        let recs = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let atlas = HostedAtlas::rebuild_from_records(&recs).unwrap();
        assert_eq!(
            atlas.transcripts[&("claude-code".into(), "sess-partial".into())].bytes,
            l1.len() as u64
        );
        assert_eq!(
            atlas.transcripts[&("claude-code".into(), "sess-whole".into())].bytes,
            whole_content.len() as u64
        );

        // File containing ONLY an unfinished partial line (0 whole lines) must be refused.
        let only_partial = root.join("only-partial");
        fs::create_dir_all(&only_partial).unwrap();
        fs::write(only_partial.join("only.jsonl"), partial.as_bytes()).unwrap();
        assert!(
            import_transcripts(
                &root.join("plane-only-partial"),
                std::slice::from_ref(&only_partial),
                &ImportOptions::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn fos_u8ad_several_ids_resolved_by_filename_and_counted_in_report() {
        let (root, _) = profile("u8ad-several-ids");
        let _cleanup = CleanupDir(root.clone());
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let prof = root.join("plane");

        // 1. Claude sidechain file with two agentIds, named after `sub-alpha` -> resolved!
        let side_multi = format!(
            "{}{}",
            claude_line(
                "user",
                "sess-parent",
                Some("2026-12-22T01:00:00Z"),
                "p1",
                Some("sub-alpha"),
            ),
            claude_line(
                "assistant",
                "sess-parent",
                Some("2026-12-22T01:01:00Z"),
                "a1",
                Some("sub-beta"),
            ),
        );
        fs::write(src.join("agent-sub-alpha.jsonl"), side_multi.as_bytes()).unwrap();

        // 2. Claude main file with two sessionIds, named after `sess-first` -> resolved!
        let main_multi = format!(
            "{}{}",
            claude_line("user", "sess-first", Some("2026-12-22T02:00:00Z"), "p2", None),
            claude_line("assistant", "sess-second", Some("2026-12-22T02:01:00Z"), "a2", None),
        );
        fs::write(src.join("sess-first.jsonl"), main_multi.as_bytes()).unwrap();

        // 3. Codex file with two session ids, rollout filename ending in `-cx-alpha` -> resolved!
        let codex_multi = format!(
            "{}{{\"timestamp\":\"2026-12-22T03:01:00Z\",\"type\":\"event_msg\",\"payload\":{{\"session_id\":\"cx-beta\"}}}}\n",
            codex_session_meta("cx-alpha", "2026-12-22T03:00:00Z", "instr"),
        );
        fs::write(
            src.join("rollout-2026-12-22-cx-alpha.jsonl"),
            codex_multi.as_bytes(),
        )
        .unwrap();

        let rep =
            import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
                .unwrap();
        assert_eq!(rep.get("transcripts").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(
            rep.get("files_with_several_ids").and_then(JsonValue::as_u64),
            Some(3)
        );
        let jail = ProfileJail::open_existing(&prof).unwrap();
        let recs = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let atlas = HostedAtlas::rebuild_from_records(&recs).unwrap();
        assert!(atlas
            .transcripts
            .contains_key(&("claude-code".into(), "sess-parent:agent:sub-alpha".into())));
        assert!(atlas
            .transcripts
            .contains_key(&("claude-code".into(), "sess-first".into())));
        assert!(atlas
            .transcripts
            .contains_key(&("codex".into(), "cx-alpha".into())));

        // 4. Unmatched filename -> left out by name AND still counted in `files_with_several_ids`.
        fs::write(src.join("unmatched-multi.jsonl"), side_multi.as_bytes()).unwrap();
        let err = import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
            .expect_err("unmatched multi-ID file must refuse without --skip-unreadable");
        assert!(err.to_string().contains("unmatched-multi.jsonl"), "{err}");
        let rep_skip = import_transcripts(
            &prof,
            std::slice::from_ref(&src),
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            rep_skip
                .get("files_with_several_ids")
                .and_then(JsonValue::as_u64),
            Some(4)
        );
        assert_eq!(
            rep_skip
                .get("left_out")
                .and_then(|l| l.get("total"))
                .and_then(JsonValue::as_u64),
            Some(1)
        );
    }

    #[test]
    fn fos_u8ad_source_symlink_resolved_once_and_strict_frontmatter_floats() {
        let (root, _) = profile("u8ad-src-link-fm");
        let _cleanup = CleanupDir(root.clone());

        // 1. Symlink passed as the source argument itself is resolved once and accepted.
        let real_arch = root.join("real-archive");
        let link_arch = root.join("link-archive");
        let letter_with_ignored_float = concat!(
            "---json\n",
            "{\n",
            "  \"id\": 1,\n",
            "  \"from\": \"Alice\",\n",
            "  \"to\": [\"Bob\"],\n",
            "  \"cc\": [],\n",
            "  \"bcc\": [],\n",
            "  \"subject\": \"float in ignored field\",\n",
            "  \"created\": \"2026-12-22T04:16:18.000000Z\",\n",
            "  \"thread_id\": \"t-ok\",\n",
            "  \"topic\": null,\n",
            "  \"project\": \"/srv/p\",\n",
            "  \"project_slug\": \"p\",\n",
            "  \"importance\": \"normal\",\n",
            "  \"ack_required\": false,\n",
            "  \"attachments\": [{\"size_mb\": 1.5}],\n",
            "  \"extra_score\": 0.25\n",
            "}\n",
            "---\n",
            "body\n"
        );
        write_letter(
            &real_arch,
            "p",
            ("2026", "12"),
            "2026-12-22T04-16-18Z__ok__1.md",
            letter_with_ignored_float,
        );
        symlink(&real_arch, &link_arch).unwrap();

        let rep_arch =
            import_mail_archive(&root.join("p-arch"), &link_arch, &ImportOptions::default())
                .unwrap();
        assert_eq!(rep_arch.get("letters").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(
            rep_arch
                .get("left_out")
                .and_then(|l| l.get("total"))
                .and_then(JsonValue::as_u64),
            Some(0)
        );

        let real_tr = root.join("real-tr");
        let link_tr = root.join("link-tr");
        fs::create_dir_all(&real_tr).unwrap();
        fs::write(
            real_tr.join("ok.jsonl"),
            codex_session_meta("cx-link-arg", "2026-12-22T01:00:00Z", "ok").as_bytes(),
        )
        .unwrap();
        symlink(&real_tr, &link_tr).unwrap();
        let rep_tr = import_transcripts(
            &root.join("p-tr"),
            std::slice::from_ref(&link_tr),
            &ImportOptions::default(),
        )
        .unwrap();
        assert_eq!(rep_tr.get("new").and_then(JsonValue::as_u64), Some(1));

        // 2. Numeric `thread_id` (float 1.5) and numeric `topic` (int 42) are left out by name.
        let bad_arch = root.join("bad-arch");
        let bad_tid = concat!(
            "---json\n",
            "{\"id\":2,\"from\":\"Alice\",\"to\":[\"Bob\"],\"cc\":[],\"bcc\":[],",
            "\"subject\":\"s\",\"created\":\"2026-12-22T04:16:18.000000Z\",",
            "\"thread_id\":1.5,\"topic\":null,\"project\":\"/srv/p\",\"project_slug\":\"p\",",
            "\"importance\":\"normal\",\"ack_required\":false,\"attachments\":[]}\n",
            "---\nbody\n"
        );
        let bad_topic = concat!(
            "---json\n",
            "{\"id\":3,\"from\":\"Alice\",\"to\":[\"Bob\"],\"cc\":[],\"bcc\":[],",
            "\"subject\":\"s\",\"created\":\"2026-12-22T04:16:18.000000Z\",",
            "\"thread_id\":null,\"topic\":42,\"project\":\"/srv/p\",\"project_slug\":\"p\",",
            "\"importance\":\"normal\",\"ack_required\":false,\"attachments\":[]}\n",
            "---\nbody\n"
        );
        write_letter(&bad_arch, "p", ("2026", "12"), "bad-tid.md", bad_tid);
        write_letter(&bad_arch, "p", ("2026", "12"), "bad-topic.md", bad_topic);
        let err = import_mail_archive(&root.join("p-bad"), &bad_arch, &ImportOptions::default())
            .expect_err("numeric thread_id and topic must be refused by name");
        let msg = err.to_string();
        assert!(msg.contains("bad-tid.md") && msg.contains("bad-topic.md"), "{msg}");
    }

    #[test]
    fn fos_u8ad_dates_after_checks_snapshot_timestamp_and_lock_message() {
        let (root, _) = profile("u8ad-dates-snap-lock");
        let _cleanup = CleanupDir(root.clone());

        // 1. Bad `snapshot.timestamp` (non-string or invalid RFC 3339) is refused and does not
        //    pollute `first_date`/`last_date` when skipped.
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("good.jsonl"),
            claude_line("user", "sess-good", Some("2026-12-10T10:00:00Z"), "ok", None).as_bytes(),
        )
        .unwrap();
        let bad_snap_num = concat!(
            "{\"type\":\"user\",\"sessionId\":\"sess-badsnap\",\"timestamp\":\"2020-01-01T00:00:00Z\"}\n",
            "{\"type\":\"file-history-snapshot\",\"snapshot\":{\"timestamp\":12345}}\n"
        );
        fs::write(src.join("bad-snap-num.jsonl"), bad_snap_num.as_bytes()).unwrap();
        let bad_snap_big = format!(
            "{{\"type\":\"user\",\"sessionId\":\"sess-badsnap2\",\"timestamp\":\"2029-01-01T00:00:00Z\"}}\n\
             {{\"type\":\"file-history-snapshot\",\"snapshot\":{{\"timestamp\":\"{}\"}}}}\n",
            "9".repeat(80)
        );
        fs::write(src.join("bad-snap-big.jsonl"), bad_snap_big.as_bytes()).unwrap();

        let err = import_transcripts(
            &root.join("p-snap-refuse"),
            std::slice::from_ref(&src),
            &ImportOptions::default(),
        )
        .expect_err("invalid snapshot.timestamp must be refused");
        assert!(
            err.to_string().contains("bad-snap-num.jsonl")
                && err.to_string().contains("bad-snap-big.jsonl"),
            "{err}"
        );

        let prof = root.join("p-snap-skip");
        let rep = import_transcripts(
            &prof,
            std::slice::from_ref(&src),
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(rep.get("transcripts").and_then(JsonValue::as_u64), Some(1));
        assert_eq!(
            rep.get("first_date").and_then(JsonValue::as_str),
            Some("2026-12-10T10:00:00Z")
        );
        assert_eq!(
            rep.get("last_date").and_then(JsonValue::as_str),
            Some("2026-12-10T10:00:00Z")
        );

        // 2. A file that passes Phase A read but fails Phase B (raced dir swap / unreadable on
        //    re-read) must NOT pollute `first_date` or `last_date`.
        let src_v1 = root.join("race-v1");
        let src_v2 = root.join("race-v2");
        fs::create_dir_all(&src_v1).unwrap();
        fs::create_dir_all(&src_v2).unwrap();
        let l1 = codex_session_meta("cx-date", "2026-12-15T12:00:00Z", "ok");
        let l2 = codex_event_line("2030-01-01T00:00:00Z", "in", "out");
        let good_other = codex_session_meta("cx-other", "2026-12-15T12:00:00Z", "ok");
        let trigger = codex_session_meta("cx-trigger", "2026-12-15T12:00:00Z", "ok");
        fs::write(src_v1.join("v1.jsonl"), l1.as_bytes()).unwrap();
        fs::write(src_v2.join("01_good.jsonl"), good_other.as_bytes()).unwrap();
        fs::write(src_v2.join("02_v2.jsonl"), format!("{l1}{l2}").as_bytes()).unwrap();
        fs::write(src_v2.join("03_trigger.jsonl"), trigger.as_bytes()).unwrap();

        let prof_date = root.join("p-date-race");
        let raced = Cell::new(false);
        let v2_file = src_v2.join("02_v2.jsonl");
        let race_remove_hook = |path: &Path, _attempt: usize| {
            if !raced.get() && path.ends_with("03_trigger.jsonl") {
                raced.set(true);
                import_transcripts(
                    &prof_date,
                    std::slice::from_ref(&src_v1),
                    &ImportOptions::default(),
                )
                .unwrap();
                // Remove `02_v2.jsonl` AFTER it already passed Phase A so Phase B's
                // single-descriptor re-read records it in `left_out` instead of accepting it.
                fs::remove_file(&v2_file).unwrap();
            }
        };
        let rep_date = import_transcripts_with(
            &prof_date,
            std::slice::from_ref(&src_v2),
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
            &ImportHooks {
                after_file_read: Some(&race_remove_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .unwrap();
        assert!(raced.get());
        assert_eq!(rep_date.get("transcripts").and_then(JsonValue::as_u64), Some(2));
        assert_eq!(
            rep_date.get("last_date").and_then(JsonValue::as_str),
            Some("2026-12-15T12:00:00Z"),
            "excluded transcript must not pollute last_date"
        );

        // 3. Held profile lock reports `"another importer or a running plane holds this profile"`.
        let jail = ProfileJail::open_existing(&prof).unwrap();
        let _held = lock_importer_server(&jail).unwrap();
        let tr_lock_err = import_transcripts(
            &prof,
            std::slice::from_ref(&src),
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .expect_err("held lock must refuse import_transcripts");
        assert!(
            matches!(&tr_lock_err, PlaneError::ServerRunning(m) if m == IMPORTER_LOCK_HELD_MSG),
            "unexpected transcript lock error: {tr_lock_err:?}"
        );
        let arch_dummy = root.join("arch-dummy");
        write_letter(
            &arch_dummy,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__a__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "s",
                "2026-12-10T01:00:00.000000Z",
                None,
                None,
                "p",
                "b\n",
            ),
        );
        let mail_lock_err = import_mail_archive(&prof, &arch_dummy, &ImportOptions::default())
            .expect_err("held lock must refuse import_mail_archive");
        assert!(
            matches!(&mail_lock_err, PlaneError::ServerRunning(m) if m == IMPORTER_LOCK_HELD_MSG),
            "unexpected mail lock error: {mail_lock_err:?}"
        );
    }

    #[test]
    fn fos_u8ad_transcript_limits_line_length_depth_and_id_lengths() {
        let (root, _) = profile("u8ad-limits");
        let _cleanup = CleanupDir(root.clone());

        // 1. Line length limit (`MAX_TRANSCRIPT_LINE_BYTES`): red without the limit.
        let line_src = root.join("line-over");
        fs::create_dir_all(&line_src).unwrap();
        let mut over_line = String::with_capacity(MAX_TRANSCRIPT_LINE_BYTES + 512);
        over_line.push_str("{\"type\":\"user\",\"sessionId\":\"s-lim\",\"text\":\"");
        over_line.extend(std::iter::repeat_n('x', MAX_TRANSCRIPT_LINE_BYTES + 64));
        over_line.push_str("\"}\n");
        fs::write(line_src.join("over.jsonl"), over_line.as_bytes()).unwrap();
        drop(over_line);
        let line_err = import_transcripts(
            &root.join("p-line"),
            std::slice::from_ref(&line_src),
            &ImportOptions::default(),
        )
        .expect_err("line exceeding MAX_TRANSCRIPT_LINE_BYTES must refuse");
        assert!(line_err.to_string().contains("too_large"), "{line_err}");

        // 2. Folder depth limit (`MAX_WALK_DEPTH`): depth MAX_WALK_DEPTH-1 passes,
        //    depth MAX_WALK_DEPTH refuses (red without the limit).
        let depth_ok_src = root.join("depth-ok");
        let mut ok_dir = depth_ok_src.clone();
        for _ in 0..(MAX_WALK_DEPTH - 1) {
            ok_dir.push("d");
        }
        fs::create_dir_all(&ok_dir).unwrap();
        fs::write(
            ok_dir.join("ok.jsonl"),
            codex_session_meta("cx-depth-ok", "2026-12-22T01:00:00Z", "ok").as_bytes(),
        )
        .unwrap();
        let ok_rep = import_transcripts(
            &root.join("p-depth-ok"),
            std::slice::from_ref(&depth_ok_src),
            &ImportOptions::default(),
        )
        .unwrap();
        assert_eq!(ok_rep.get("new").and_then(JsonValue::as_u64), Some(1));

        let depth_over_src = root.join("depth-over");
        let mut over_dir = depth_over_src.clone();
        for _ in 0..MAX_WALK_DEPTH {
            over_dir.push("d");
        }
        fs::create_dir_all(&over_dir).unwrap();
        fs::write(
            over_dir.join("too-deep.jsonl"),
            codex_session_meta("cx-depth-over", "2026-12-22T01:00:00Z", "over").as_bytes(),
        )
        .unwrap();
        let depth_err = import_transcripts(
            &root.join("p-depth-over"),
            std::slice::from_ref(&depth_over_src),
            &ImportOptions::default(),
        )
        .expect_err("directory at MAX_WALK_DEPTH must refuse");
        assert!(
            depth_err.to_string().contains("exceeds depth limit"),
            "{depth_err}"
        );

        // 3. ID length limits (`MAX_TRANSCRIPT_SESSION_ID_BYTES = 160`,
        //    `MAX_TRANSCRIPT_AGENT_ID_BYTES = 128`): exact boundary accepted, +1 refused by name.
        let sid_160 = "s".repeat(MAX_TRANSCRIPT_SESSION_ID_BYTES);
        let sid_161 = "s".repeat(MAX_TRANSCRIPT_SESSION_ID_BYTES + 1);
        let aid_128 = "a".repeat(MAX_TRANSCRIPT_AGENT_ID_BYTES);
        let aid_129 = "a".repeat(MAX_TRANSCRIPT_AGENT_ID_BYTES + 1);

        let id_ok_src = root.join("id-ok");
        fs::create_dir_all(&id_ok_src).unwrap();
        fs::write(
            id_ok_src.join("sid160.jsonl"),
            claude_line("user", &sid_160, Some("2026-12-22T01:00:00Z"), "ok", None).as_bytes(),
        )
        .unwrap();
        fs::write(
            id_ok_src.join("aid128.jsonl"),
            claude_line("user", "p", Some("2026-12-22T01:00:00Z"), "ok", Some(&aid_128)).as_bytes(),
        )
        .unwrap();
        let id_ok_rep = import_transcripts(
            &root.join("p-id-ok"),
            std::slice::from_ref(&id_ok_src),
            &ImportOptions::default(),
        )
        .unwrap();
        assert_eq!(id_ok_rep.get("new").and_then(JsonValue::as_u64), Some(2));

        let sid_over_src = root.join("sid-over");
        fs::create_dir_all(&sid_over_src).unwrap();
        fs::write(
            sid_over_src.join("sid161.jsonl"),
            claude_line("user", &sid_161, Some("2026-12-22T01:00:00Z"), "bad", None).as_bytes(),
        )
        .unwrap();
        let sid_err = import_transcripts(
            &root.join("p-sid-over"),
            std::slice::from_ref(&sid_over_src),
            &ImportOptions::default(),
        )
        .expect_err("161-byte sessionId must refuse by name");
        assert!(
            sid_err.to_string().contains("sid161.jsonl")
                && sid_err.to_string().contains("sessionId"),
            "{sid_err}"
        );

        let aid_over_src = root.join("aid-over");
        fs::create_dir_all(&aid_over_src).unwrap();
        fs::write(
            aid_over_src.join("aid129.jsonl"),
            claude_line("user", "p", Some("2026-12-22T01:00:00Z"), "bad", Some(&aid_129))
                .as_bytes(),
        )
        .unwrap();
        let aid_err = import_transcripts(
            &root.join("p-aid-over"),
            std::slice::from_ref(&aid_over_src),
            &ImportOptions::default(),
        )
        .expect_err("129-byte agentId must refuse by name");
        assert!(
            aid_err.to_string().contains("aid129.jsonl") && aid_err.to_string().contains("agentId"),
            "{aid_err}"
        );

        let cx_over_src = root.join("cx-id-over");
        fs::create_dir_all(&cx_over_src).unwrap();
        fs::write(
            cx_over_src.join("cx161.jsonl"),
            codex_session_meta(&sid_161, "2026-12-22T01:00:00Z", "bad").as_bytes(),
        )
        .unwrap();
        let cx_err = import_transcripts(
            &root.join("p-cx-over"),
            std::slice::from_ref(&cx_over_src),
            &ImportOptions::default(),
        )
        .expect_err("161-byte codex session_meta id must refuse by name");
        assert!(
            cx_err.to_string().contains("cx161.jsonl")
                && cx_err.to_string().contains("session_meta"),
            "{cx_err}"
        );
    }

    #[test]
    fn fos_u8ad_replay_refuses_empty_recipient_extra_origin_keys_negative_id_and_impossible_dates()
    {
        let (root, _) = profile("u8ad-origin-gaps");
        let _cleanup = CleanupDir(root.clone());

        let base_origin = |id: i64, created: &str, extra: Option<(&str, &str)>| {
            let mut fields = vec![
                ("archive_kind", JsonValue::str_val(MAIL_ARCHIVE_KIND)),
                ("project_slug", JsonValue::str_val("p")),
                ("archive_message_id", JsonValue::Int(id)),
                ("created", JsonValue::str_val(created)),
                (
                    "path",
                    JsonValue::str_val("projects/p/messages/2026/12/a.md"),
                ),
                ("file_digest", JsonValue::str_val(blake3_hex(b"file"))),
                ("claimed_sender", JsonValue::str_val("Alice")),
                ("recipient_kind", JsonValue::str_val("to")),
                ("thread_id", JsonValue::Null),
                ("topic", JsonValue::Null),
                ("importance", JsonValue::str_val("normal")),
                ("ack_required", JsonValue::Bool(false)),
            ];
            if let Some((k, v)) = extra {
                fields.push((k, JsonValue::str_val(v)));
            }
            JsonValue::obj(fields)
        };

        let make_payload = |id: &str, recipient: &str, origin: JsonValue| {
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(id)),
                ("recipient", JsonValue::str_val(recipient)),
                ("idempotency_key", JsonValue::str_val(id)),
                ("subject", JsonValue::str_val("s")),
                ("body_digest", JsonValue::str_val(blake3_hex(b"body"))),
                ("imported", origin),
            ])
        };

        let id32 = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "p", 1, "Bob");

        // 1. Empty recipient must be refused at replay.
        // 2. Unknown extra key in `imported` must be refused at replay.
        // 3. Negative `archive_message_id` must be refused at replay.
        // 4. Impossible / non-RFC-3339 dates in `imported.created` must be refused at replay.
        let bad_cases = [
            (
                "empty-recipient",
                make_payload(&id32, "", base_origin(1, "2026-12-10T01:00:00Z", None)),
            ),
            (
                "extra-origin-key",
                make_payload(
                    &id32,
                    "Bob",
                    base_origin(1, "2026-12-10T01:00:00Z", Some(("body", "secret"))),
                ),
            ),
            (
                "negative-archive-id",
                make_payload(&id32, "Bob", base_origin(-1, "2026-12-10T01:00:00Z", None)),
            ),
            (
                "feb-29-non-leap",
                make_payload(&id32, "Bob", base_origin(1, "2026-02-29T00:00:00Z", None)),
            ),
            (
                "feb-30",
                make_payload(&id32, "Bob", base_origin(1, "2026-02-30T00:00:00Z", None)),
            ),
            (
                "apr-31",
                make_payload(&id32, "Bob", base_origin(1, "2026-04-31T00:00:00Z", None)),
            ),
            (
                "not-a-date",
                make_payload(&id32, "Bob", base_origin(1, "not-a-date", None)),
            ),
        ];
        for (name, payload) in bad_cases {
            let j = ProfileJail::open(&root.join(name)).unwrap();
            let mut w = HostedWitness::open(&j, "witness.log").unwrap();
            w.append(
                &format!("op-{id32}"),
                ARCHIVE_IMPORTER_PRINCIPAL,
                WitnessKind::MailDeliver,
                payload,
            )
            .unwrap();
            assert!(
                matches!(
                    HostedAtlas::rebuild_from_witness(&j, "witness.log", "atlas.view"),
                    Err(PlaneError::ChainTampered(_))
                ),
                "case `{name}` must be refused at replay"
            );
        }

        // Control: valid leap-day origin with exact 12 keys and non-empty recipient replays cleanly.
        let ok_j = ProfileJail::open(&root.join("ok-leap-day")).unwrap();
        let mut ok_w = HostedWitness::open(&ok_j, "witness.log").unwrap();
        ok_w.append(
            &format!("op-{id32}"),
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::MailDeliver,
            make_payload(
                &id32,
                "Bob",
                base_origin(1, "2024-02-29T12:00:00.000000Z", None),
            ),
        )
        .unwrap();
        assert!(HostedAtlas::rebuild_from_witness(&ok_j, "witness.log", "atlas.view").is_ok());

        // Importer itself also refuses impossible calendar dates in `created`.
        let bad_arch = root.join("arch-feb30");
        write_letter(
            &bad_arch,
            "p",
            ("2026", "02"),
            "2026-02-30T00-00-00Z__bad__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "feb 30",
                "2026-02-30T00:00:00.000000Z",
                None,
                None,
                "p",
                "body\n",
            ),
        );
        let imp_err =
            import_mail_archive(&root.join("prof-feb30"), &bad_arch, &ImportOptions::default())
                .expect_err("impossible date 2026-02-30 must refuse at import time");
        assert!(imp_err.to_string().contains("invalid_created"), "{imp_err}");
    }

    #[test]
    fn fos_u8ad_dry_run_preflights_replay_and_matches_real_run_refusal() {
        let (root, _) = profile("u8ad-dry-preflight");
        let _cleanup = CleanupDir(root.clone());

        let src_v1 = root.join("src-v1");
        fs::create_dir_all(&src_v1).unwrap();
        let l1 = codex_session_meta("cx-dry-pf", "2026-12-22T01:00:00Z", "instr");
        let l2 = codex_event_line("2026-12-22T01:01:00Z", "in2", "out2");
        let l3 = codex_event_line("2026-12-22T01:02:00Z", "in3", "out3");
        let v2_bytes = format!("{l1}{l2}");
        let v3_bytes = format!("{l1}{l2}{l3}");
        fs::write(src_v1.join("v1.jsonl"), l1.as_bytes()).unwrap();

        let prof = root.join("prof");
        import_transcripts(&prof, std::slice::from_ref(&src_v1), &ImportOptions::default())
            .unwrap();
        let jail = ProfileJail::open_existing(&prof).unwrap();
        let log_before = fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap();

        let make_bad_rows = |v1_proj: &crate::atlas::TranscriptProjection| {
            let bad_prev = TranscriptPrevious {
                record_id: v1_proj.record_id.clone(),
                bytes: v1_proj.bytes,
                file_digest: v1_proj.file_digest.clone(),
            };
            let d2 = blake3_hex(v2_bytes.as_bytes());
            let d3 = blake3_hex(v3_bytes.as_bytes());
            vec![
                PendingTranscriptRow {
                    record_id: imported_transcript_record_id(
                        "codex",
                        "cx-dry-pf",
                        v2_bytes.len() as u64,
                        &d2,
                    ),
                    program: "codex",
                    session_id: "cx-dry-pf".into(),
                    first_time: Some("2026-12-22T01:00:00Z".into()),
                    last_time: Some("2026-12-22T01:01:00Z".into()),
                    line_counts: BTreeMap::from([
                        ("session_meta".into(), 1),
                        ("event_msg".into(), 1),
                    ]),
                    bytes: v2_bytes.len() as u64,
                    file_digest: d2,
                    previous: Some(bad_prev.clone()),
                },
                PendingTranscriptRow {
                    record_id: imported_transcript_record_id(
                        "codex",
                        "cx-dry-pf",
                        v3_bytes.len() as u64,
                        &d3,
                    ),
                    program: "codex",
                    session_id: "cx-dry-pf".into(),
                    first_time: Some("2026-12-22T01:00:00Z".into()),
                    last_time: Some("2026-12-22T01:02:00Z".into()),
                    line_counts: BTreeMap::from([
                        ("session_meta".into(), 1),
                        ("event_msg".into(), 2),
                    ]),
                    bytes: v3_bytes.len() as u64,
                    file_digest: d3,
                    // Deliberately stale previous pointing to v1 instead of v2.
                    previous: Some(bad_prev),
                },
            ]
        };
        let build_tr = |row: &PendingTranscriptRow| {
            let op_id = format!("op-{}", row.record_id);
            let counts: Vec<(&str, JsonValue)> = row
                .line_counts
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::from(*v)))
                .collect();
            let prev_json = match &row.previous {
                None => JsonValue::Null,
                Some(prev) => JsonValue::obj(vec![
                    ("record_id", JsonValue::str_val(&prev.record_id)),
                    ("bytes", JsonValue::from(prev.bytes)),
                    ("file_digest", JsonValue::str_val(&prev.file_digest)),
                ]),
            };
            let payload = JsonValue::obj(vec![
                ("event", JsonValue::str_val("transcript.import")),
                ("posture", JsonValue::str_val("OBSERVE_ONLY")),
                ("record_id", JsonValue::str_val(&row.record_id)),
                ("program", JsonValue::str_val(row.program)),
                ("session_id", JsonValue::str_val(&row.session_id)),
                (
                    "first_time",
                    row.first_time
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::str_val),
                ),
                (
                    "last_time",
                    row.last_time
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::str_val),
                ),
                ("line_counts", JsonValue::obj(counts)),
                ("bytes", JsonValue::from(row.bytes)),
                ("file_digest", JsonValue::str_val(&row.file_digest)),
                ("previous", prev_json),
            ]);
            (op_id, WitnessKind::SessionEvent, payload)
        };

        // 1. `--dry-run` on planted bad batch must refuse with the exact same error and write nothing.
        let ctx_dry = open_import_context(&prof, &[src_v1.as_path()], true).unwrap();
        let v1_proj = ctx_dry.atlas.transcripts[&("codex".into(), "cx-dry-pf".into())].clone();
        let dry_err = commit_import_records(
            &prof,
            ctx_dry,
            make_bad_rows(&v1_proj),
            &ImportOptions {
                dry_run: true,
                ..ImportOptions::default()
            },
            &ImportHooks::default(),
            build_tr,
        )
        .expect_err("--dry-run must run preflight_witness_records and refuse bad batch");
        assert_eq!(
            fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap(),
            log_before,
            "--dry-run preflight refusal must write nothing"
        );

        // 2. Real run on the exact same planted bad batch gives the exact same refusal and writes nothing.
        let ctx_real = open_import_context(&prof, &[src_v1.as_path()], false).unwrap();
        let real_err = commit_import_records(
            &prof,
            ctx_real,
            make_bad_rows(&v1_proj),
            &ImportOptions::default(),
            &ImportHooks::default(),
            build_tr,
        )
        .expect_err("real run must refuse bad batch before append_batch");
        assert_eq!(
            fs::read(jail.resolve_rel("witness.log").unwrap()).unwrap(),
            log_before,
            "real run preflight refusal must write nothing"
        );
        assert!(matches!(dry_err, PlaneError::ChainTampered(_)), "{dry_err:?}");
        assert_eq!(dry_err.to_string(), real_err.to_string());

        // 3. Brand-new profile `--dry-run` with a planted bad mail row refuses and creates no dir.
        let new_prof = root.join("brand-new-dry-refused");
        let ctx_new = open_import_context(&new_prof, &[src_v1.as_path()], true).unwrap();
        let bad_mail_row = PendingImportRow {
            stable_id: imported_mail_stable_id(MAIL_ARCHIVE_KIND, "p", 1, ""),
            project_slug: "p".into(),
            archive_message_id: 1,
            created: "2026-12-22T01:00:00Z".into(),
            rel_path: "projects/p/messages/2026/12/a.md".into(),
            file_digest: blake3_hex(b"raw"),
            claimed_sender: "Alice".into(),
            recipient: String::new(),
            recipient_kind: "to",
            subject: "s".into(),
            body_digest: blake3_hex(b"body"),
            thread_id: None,
            topic: None,
            importance: "normal".into(),
            ack_required: false,
        };
        let dry_mail_err = commit_import_records(
            &new_prof,
            ctx_new,
            vec![bad_mail_row],
            &ImportOptions {
                dry_run: true,
                ..ImportOptions::default()
            },
            &ImportHooks::default(),
            |row| {
                let op_id = format!("op-{}", row.stable_id);
                let payload = JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(&row.stable_id)),
                    ("recipient", JsonValue::str_val(&row.recipient)),
                    ("idempotency_key", JsonValue::str_val(&row.stable_id)),
                    ("subject", JsonValue::str_val(&row.subject)),
                    ("body_digest", JsonValue::str_val(&row.body_digest)),
                    (
                        "imported",
                        JsonValue::obj(vec![
                            ("archive_kind", JsonValue::str_val(MAIL_ARCHIVE_KIND)),
                            ("project_slug", JsonValue::str_val(&row.project_slug)),
                            ("archive_message_id", JsonValue::Int(row.archive_message_id)),
                            ("created", JsonValue::str_val(&row.created)),
                            ("path", JsonValue::str_val(&row.rel_path)),
                            ("file_digest", JsonValue::str_val(&row.file_digest)),
                            ("claimed_sender", JsonValue::str_val(&row.claimed_sender)),
                            ("recipient_kind", JsonValue::str_val(row.recipient_kind)),
                            ("thread_id", JsonValue::Null),
                            ("topic", JsonValue::Null),
                            ("importance", JsonValue::str_val(&row.importance)),
                            ("ack_required", JsonValue::Bool(row.ack_required)),
                        ]),
                    ),
                ]);
                (op_id, WitnessKind::MailDeliver, payload)
            },
        )
        .expect_err("dry-run on bad mail row must refuse via preflight");
        assert!(matches!(dry_mail_err, PlaneError::ChainTampered(_)));
        assert!(!new_prof.exists(), "--dry-run must create nothing");
    }

    #[test]
    fn fos_u8ad_transcript_import_is_independent_of_source_folder_order() {
        let (root, _) = profile("u8ad-folder-order");
        let _cleanup = CleanupDir(root.clone());

        let dir_old = root.join("folder-old");
        let dir_new = root.join("folder-new");
        fs::create_dir_all(&dir_old).unwrap();
        fs::create_dir_all(&dir_new).unwrap();

        let l1 = codex_session_meta("cx-ord", "2026-12-22T01:00:00Z", "instr");
        let l2 = codex_event_line("2026-12-22T01:01:00Z", "in2", "out2");
        let l3 = codex_event_line("2026-12-22T01:02:00Z", "in3", "out3");
        let claude_a = claude_line("user", "cl-ord", Some("2026-12-22T00:30:00Z"), "p1", None);
        let claude_b = claude_line(
            "assistant",
            "cl-ord",
            Some("2026-12-22T00:31:00Z"),
            "a1",
            None,
        );

        // `dir_old` has older snapshots (`v1` for codex, `v1` for claude);
        // `dir_new` has newer snapshots (`v2` and `v3` for codex, `v2` for claude).
        fs::write(dir_old.join("z_old_codex.jsonl"), l1.as_bytes()).unwrap();
        fs::write(dir_old.join("z_old_claude.jsonl"), claude_a.as_bytes()).unwrap();
        fs::write(
            dir_new.join("a_new_codex_v3.jsonl"),
            format!("{l1}{l2}{l3}").as_bytes(),
        )
        .unwrap();
        fs::write(
            dir_new.join("b_new_codex_v2.jsonl"),
            format!("{l1}{l2}").as_bytes(),
        )
        .unwrap();
        fs::write(
            dir_new.join("a_new_claude_v2.jsonl"),
            format!("{claude_a}{claude_b}").as_bytes(),
        )
        .unwrap();

        let order_ab = vec![dir_old.clone(), dir_new.clone()];
        let order_ba = vec![dir_new.clone(), dir_old.clone()];

        let prof_ab = root.join("prof-ab");
        let prof_ba = root.join("prof-ba");

        let dry_ab = import_transcripts(
            &prof_ab,
            &order_ab,
            &ImportOptions {
                dry_run: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        let dry_ba = import_transcripts(
            &prof_ba,
            &order_ba,
            &ImportOptions {
                dry_run: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        let rep_ab = import_transcripts(&prof_ab, &order_ab, &ImportOptions::default()).unwrap();
        let rep_ba = import_transcripts(&prof_ba, &order_ba, &ImportOptions::default()).unwrap();

        assert_eq!(dry_ab, rep_ab);
        assert_eq!(dry_ba, rep_ba);
        assert_eq!(
            rep_ab, rep_ba,
            "folder order changed the report: ab={rep_ab:?}, ba={rep_ba:?}"
        );
        assert_eq!(rep_ab.get("new").and_then(JsonValue::as_u64), Some(5));
        assert_eq!(rep_ab.get("grown").and_then(JsonValue::as_u64), Some(3));

        let jail_ab = ProfileJail::open_existing(&prof_ab).unwrap();
        let jail_ba = ProfileJail::open_existing(&prof_ba).unwrap();
        let log_ab = fs::read(jail_ab.resolve_rel("witness.log").unwrap()).unwrap();
        let log_ba = fs::read(jail_ba.resolve_rel("witness.log").unwrap()).unwrap();
        assert_eq!(
            log_ab, log_ba,
            "folder order changed the Witness records written to witness.log"
        );
        let atlas_ab = HostedAtlas::rebuild_from_witness(&jail_ab, "witness.log", "atlas.view")
            .unwrap();
        let atlas_ba = HostedAtlas::rebuild_from_witness(&jail_ba, "witness.log", "atlas.view")
            .unwrap();
        assert_eq!(atlas_ab.cut_digest(), atlas_ba.cut_digest());

        // Re-running in the opposite folder order is idempotent and writes zero bytes.
        let rerun = import_transcripts(&prof_ab, &order_ba, &ImportOptions::default()).unwrap();
        assert_eq!(rerun.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(
            rerun.get("already_there").and_then(JsonValue::as_u64),
            Some(5)
        );
        assert_eq!(
            fs::read(jail_ab.resolve_rel("witness.log").unwrap()).unwrap(),
            log_ab
        );

        // Spec check: a shorter copy whose bytes are a true beginning of what the log ALREADY
        // holds from an earlier run (but was never itself stored) still refuses as a conflict.
        let prof_newer_only = root.join("prof-newer-only");
        import_transcripts(
            &prof_newer_only,
            std::slice::from_ref(&dir_new),
            &ImportOptions::default(),
        )
        .unwrap();
        let conflict = import_transcripts(
            &prof_newer_only,
            std::slice::from_ref(&dir_old),
            &ImportOptions::default(),
        )
        .expect_err("unrecorded shorter snapshot arriving in a later run must still conflict");
        assert!(matches!(conflict, PlaneError::OperationTaken(_)));
    }

    // -----------------------------------------------------------------------
    // Repair verification tests for `#59544` (findings 1-9 of `#59537`).
    // -----------------------------------------------------------------------

    #[test]
    fn fos_u8ad_swapped_source_root_symlink_refused_for_transcripts_and_mail() {
        let (root, _) = profile("u8ad-src-root-swap");
        let _cleanup = CleanupDir(root.clone());

        // 1. Transcript depth-0 root swap: `src/` itself becomes a symlink to `outside/`
        //    between reading `01.jsonl` and `02.jsonl`.
        let src = root.join("tr-src");
        let moved = root.join("tr-moved");
        let outside = root.join("tr-outside");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(
            src.join("01.jsonl"),
            codex_session_meta("cx-root-1", "2026-12-22T01:00:00Z", "ok").as_bytes(),
        )
        .unwrap();
        fs::write(
            src.join("02.jsonl"),
            codex_session_meta("cx-root-2", "2026-12-22T01:00:00Z", "ok").as_bytes(),
        )
        .unwrap();
        fs::write(
            outside.join("02.jsonl"),
            codex_session_meta("cx-escaped", "2026-12-22T01:00:00Z", "bad").as_bytes(),
        )
        .unwrap();

        let swapped_tr = Cell::new(false);
        let tr_hook = |path: &Path, _attempt: usize| {
            if !swapped_tr.get() && path.ends_with("01.jsonl") {
                swapped_tr.set(true);
                fs::rename(&src, &moved).unwrap();
                symlink(&outside, &src).unwrap();
            }
        };
        let prof_tr = root.join("prof-tr");
        let res_tr = import_transcripts_with(
            &prof_tr,
            std::slice::from_ref(&src),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&tr_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        );
        assert!(swapped_tr.get());
        let err_tr = res_tr.expect_err("swapped transcript source root symlink must be refused");
        assert!(
            err_tr.to_string().contains("changed_during_read"),
            "{err_tr}"
        );
        assert!(!prof_tr.exists());

        // 2. Mail archive root swap: `archive/` itself becomes a symlink to `outside-arch/`
        //    while preserving `projects/`'s `(dev, ino)` by moving it under `outside-arch/`.
        let archive = root.join("mail-archive");
        let moved_arch = root.join("mail-moved");
        let outside_arch = root.join("mail-outside");
        write_letter(
            &archive,
            "p",
            ("2026", "01"),
            "2026-01-01T00-00-00Z__a__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "inside-a",
                "2026-01-01T00:00:00.000000Z",
                None,
                None,
                "p",
                "inside a\n",
            ),
        );
        write_letter(
            &archive,
            "p",
            ("2026", "02"),
            "2026-02-01T00-00-00Z__b__2.md",
            &format_letter(
                2,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "inside-b",
                "2026-02-01T00:00:00.000000Z",
                None,
                None,
                "p",
                "inside b\n",
            ),
        );
        let evil_letter = format_letter(
            2,
            "Mallory",
            &["Bob"],
            &[],
            &[],
            "OUTSIDE_ARCHIVE_ROOT_ESCAPE",
            "2026-02-01T00:00:00.000000Z",
            None,
            None,
            "p",
            "escaped\n",
        );

        let swapped_mail = Cell::new(false);
        let mail_hook = |path: &Path, _attempt: usize| {
            if !swapped_mail.get() && path.ends_with("2026-01-01T00-00-00Z__a__1.md") {
                swapped_mail.set(true);
                fs::rename(&archive, &moved_arch).unwrap();
                fs::create_dir_all(&outside_arch).unwrap();
                fs::rename(moved_arch.join("projects"), outside_arch.join("projects")).unwrap();
                fs::write(
                    outside_arch.join("projects/p/messages/2026/02/2026-02-01T00-00-00Z__b__2.md"),
                    evil_letter.as_bytes(),
                )
                .unwrap();
                symlink(&outside_arch, &archive).unwrap();
            }
        };
        let prof_mail = root.join("prof-mail");
        let res_mail = import_mail_archive_with(
            &prof_mail,
            &archive,
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&mail_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        );
        assert!(swapped_mail.get());
        let err_mail = res_mail.expect_err("swapped mail archive root symlink must be refused");
        assert!(
            err_mail.to_string().contains("changed_during_read"),
            "{err_mail}"
        );
        assert!(!prof_mail.exists());
    }

    #[test]
    fn fos_u8ad_transcript_single_open_reverse_order_and_live_growth_no_false_conflict() {
        let (root, _) = profile("u8ad-single-open-live");
        let _cleanup = CleanupDir(root.clone());

        let l1 = codex_session_meta("cx-so", "2026-12-22T01:00:00Z", "instr");
        let l2 = codex_event_line("2026-12-22T01:01:00Z", "in2", "out2");
        let l3 = codex_event_line("2026-12-22T01:02:00Z", "in3", "out3");
        let marker_big = codex_session_meta("cx-marker", "2026-12-22T01:05:00Z", &"m".repeat(512));

        // 1. Reverse folder order `[dir_new, dir_old]` must open `a_v2.jsonl` ONLY ONCE:
        //    removing `a_v2.jsonl` after Phase A finishes reading `z_marker.jsonl` fails
        //    if Phase B attempts a second open of `a_v2.jsonl`.
        let dir_new = root.join("dir-new");
        let dir_old = root.join("dir-old");
        fs::create_dir_all(&dir_new).unwrap();
        fs::create_dir_all(&dir_old).unwrap();
        let a_v2 = dir_new.join("a_v2.jsonl");
        fs::write(&a_v2, format!("{l1}{l2}").as_bytes()).unwrap();
        fs::write(dir_new.join("z_marker.jsonl"), marker_big.as_bytes()).unwrap();
        fs::write(dir_old.join("b_v1.jsonl"), l1.as_bytes()).unwrap();

        let removed_1 = Cell::new(false);
        let hook_1 = |path: &Path, _attempt: usize| {
            if !removed_1.get() && path.ends_with("z_marker.jsonl") {
                removed_1.set(true);
                fs::remove_file(&a_v2).unwrap();
            }
        };
        let prof_1 = root.join("prof-rev");
        let rep_1 = import_transcripts_with(
            &prof_1,
            &[dir_new, dir_old.clone()],
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&hook_1),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .expect("reverse folder order must not re-open a_v2.jsonl in Phase B");
        assert!(removed_1.get());
        assert_eq!(rep_1.get("new").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(rep_1.get("grown").and_then(JsonValue::as_u64), Some(1));

        // 2. Existing profile holding `v1` + folder where `a_v3.jsonl` sorts before `b_v2.jsonl`:
        //    neither file may be opened twice (known_prev_bytes must keep `v1` and `v2`).
        let prof_2 = root.join("prof-existing-v1");
        import_transcripts(
            &prof_2,
            std::slice::from_ref(&dir_old),
            &ImportOptions::default(),
        )
        .unwrap();
        let dir_23 = root.join("dir-23");
        fs::create_dir_all(&dir_23).unwrap();
        let p_v3 = dir_23.join("a_v3.jsonl");
        let p_v2 = dir_23.join("b_v2.jsonl");
        fs::write(&p_v3, format!("{l1}{l2}{l3}").as_bytes()).unwrap();
        fs::write(&p_v2, format!("{l1}{l2}").as_bytes()).unwrap();
        fs::write(dir_23.join("z_marker.jsonl"), marker_big.as_bytes()).unwrap();

        let removed_2 = Cell::new(false);
        let hook_2 = |path: &Path, _attempt: usize| {
            if !removed_2.get() && path.ends_with("z_marker.jsonl") {
                removed_2.set(true);
                fs::remove_file(&p_v2).unwrap();
                fs::remove_file(&p_v3).unwrap();
            }
        };
        let rep_2 = import_transcripts_with(
            &prof_2,
            std::slice::from_ref(&dir_23),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&hook_2),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .expect("existing v1 + reverse-named v3/v2 must open each file only once");
        assert!(removed_2.get());
        assert_eq!(rep_2.get("new").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(rep_2.get("grown").and_then(JsonValue::as_u64), Some(2));

        // 3. Concurrent-importer race where a live file grows past an intermediate snapshot
        //    and gains a second ID before Phase B's race re-read: must NOT fail with
        //    OP_ID_CONFLICT and must update `files_with_several_ids`.
        let l1_live = codex_session_meta("cx-live", "2026-12-22T02:00:00Z", "instr");
        let l2_live = codex_event_line("2026-12-22T02:01:00Z", "in2", "out2");
        let l3_live = codex_event_line("2026-12-22T02:02:00Z", "in3", "out3");
        let l4_live_multi = "{\"timestamp\":\"2026-12-22T02:03:00Z\",\"type\":\"event_msg\",\"payload\":{\"session_id\":\"cx-extra-id\"}}\n";
        let trig_big = codex_session_meta("cx-trig", "2026-12-22T02:04:00Z", &"t".repeat(700));

        let src_v1 = root.join("live-v1");
        let src_race = root.join("live-race");
        fs::create_dir_all(&src_v1).unwrap();
        fs::create_dir_all(&src_race).unwrap();
        fs::write(src_v1.join("v1.jsonl"), l1_live.as_bytes()).unwrap();
        let live_path = src_race.join("rollout-2026-12-22-cx-live.jsonl");
        let v3_bytes = format!("{l1_live}{l2_live}{l3_live}");
        let v4_bytes = format!("{v3_bytes}{l4_live_multi}");
        fs::write(&live_path, format!("{l1_live}{l2_live}").as_bytes()).unwrap();
        fs::write(src_race.join("c_v3.jsonl"), v3_bytes.as_bytes()).unwrap();
        fs::write(src_race.join("z_trigger.jsonl"), trig_big.as_bytes()).unwrap();

        let prof_live = root.join("prof-live-race");
        let raced = Cell::new(false);
        let race_hook = |path: &Path, _attempt: usize| {
            if !raced.get() && path.ends_with("z_trigger.jsonl") {
                raced.set(true);
                import_transcripts(
                    &prof_live,
                    std::slice::from_ref(&src_v1),
                    &ImportOptions::default(),
                )
                .unwrap();
                // Grow live file past `c_v3.jsonl` and add a second ID matching filename stem.
                fs::write(&live_path, v4_bytes.as_bytes()).unwrap();
            }
        };
        let rep_live = import_transcripts_with(
            &prof_live,
            std::slice::from_ref(&src_race),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&race_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .expect("live growth during concurrent-race re-read must not falsely conflict with c_v3");
        assert!(raced.get());
        assert_eq!(rep_live.get("new").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(rep_live.get("grown").and_then(JsonValue::as_u64), Some(2));
        assert_eq!(
            rep_live
                .get("files_with_several_ids")
                .and_then(JsonValue::as_u64),
            Some(1),
            "re-read gaining a second ID must update files_with_several_ids"
        );
        let jail_live = ProfileJail::open_existing(&prof_live).unwrap();
        let atlas_live =
            HostedAtlas::rebuild_from_witness(&jail_live, "witness.log", "atlas.view").unwrap();
        assert_eq!(
            atlas_live.transcripts[&("codex".into(), "cx-live".into())].bytes,
            v4_bytes.len() as u64
        );
        assert!(atlas_live.has_transcript_version(
            "codex",
            "cx-live",
            v3_bytes.len() as u64,
            &blake3_hex(v3_bytes.as_bytes()),
        ));
    }

    #[test]
    fn fos_u8ad_lock_order_existing_profile_without_server_lock_returns_server_running() {
        let (root, _) = profile("u8ad-lock-order");
        let _cleanup = CleanupDir(root.clone());
        let ws = root.join("ws");
        let prof = root.join("prof");
        let tr_src = root.join("tr-src");
        let mail_arch = root.join("mail-arch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&tr_src).unwrap();
        fs::write(ws.join("f.txt"), b"hi\n").unwrap();

        // `workspace_init` creates an existing profile WITHOUT `server.lock`.
        crate::workflow::workspace_init(&prof, &ws, 1000, 100, 100).unwrap();
        assert!(
            !prof.join("server.lock").exists(),
            "workspace_init profile starts without server.lock"
        );

        fs::write(
            tr_src.join("one.jsonl"),
            codex_session_meta("cx-lock", "2026-12-22T01:00:00Z", "ok").as_bytes(),
        )
        .unwrap();
        write_letter(
            &mail_arch,
            "p",
            ("2026", "12"),
            "2026-12-22T01-00-00Z__a__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob"],
                &[],
                &[],
                "s",
                "2026-12-22T01:00:00.000000Z",
                None,
                None,
                "p",
                "body\n",
            ),
        );

        // 1. `--dry-run` on an existing profile without `server.lock` must create nothing.
        import_transcripts(
            &prof,
            std::slice::from_ref(&tr_src),
            &ImportOptions {
                dry_run: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert!(
            !prof.join("server.lock").exists(),
            "--dry-run must not create server.lock"
        );

        // 2. While Importer 1 is in Phase A on a profile that started without `server.lock`,
        //    Importer 1 already holds `server.lock` FIRST (then `stores.lock`), so a second
        //    importer (transcript, mail, or dry-run) receives `ServerRunning`, NEVER `ProfileBusy`.
        let checked = Cell::new(false);
        let probe_hook = |_path: &Path, _attempt: usize| {
            if !checked.get() {
                checked.set(true);
                let err_tr = import_transcripts(
                    &prof,
                    std::slice::from_ref(&tr_src),
                    &ImportOptions::default(),
                )
                .expect_err("second transcript importer must be refused");
                assert!(
                    matches!(&err_tr, PlaneError::ServerRunning(m) if m == IMPORTER_LOCK_HELD_MSG),
                    "expected ServerRunning, got {err_tr:?}"
                );
                let err_mail = import_mail_archive(&prof, &mail_arch, &ImportOptions::default())
                    .expect_err("second mail importer must be refused");
                assert!(
                    matches!(&err_mail, PlaneError::ServerRunning(m) if m == IMPORTER_LOCK_HELD_MSG),
                    "expected ServerRunning, got {err_mail:?}"
                );
                let err_dry = import_transcripts(
                    &prof,
                    std::slice::from_ref(&tr_src),
                    &ImportOptions {
                        dry_run: true,
                        ..ImportOptions::default()
                    },
                )
                .expect_err("dry-run during active real importer must see ServerRunning");
                assert!(
                    matches!(&err_dry, PlaneError::ServerRunning(m) if m == IMPORTER_LOCK_HELD_MSG),
                    "expected ServerRunning on dry-run, got {err_dry:?}"
                );
            }
        };
        let rep = import_transcripts_with(
            &prof,
            std::slice::from_ref(&tr_src),
            &ImportOptions::default(),
            &ImportHooks {
                after_file_read: Some(&probe_hook),
                stop_after_writes: None,
                batch_size: None,
            },
        )
        .unwrap();
        assert!(checked.get());
        assert_eq!(rep.get("new").and_then(JsonValue::as_u64), Some(1));
        assert!(prof.join("server.lock").exists());
    }

    #[test]
    fn fos_u8ad_transcript_in_run_conflict_on_new_profile_creates_nothing() {
        let (root, _) = profile("u8ad-conflict-leaves-nothing");
        let _cleanup = CleanupDir(root.clone());

        // Case A: same-length conflicting snapshots on a brand-new profile.
        let src_same = root.join("src-same");
        fs::create_dir_all(&src_same).unwrap();
        fs::write(
            src_same.join("a.jsonl"),
            codex_session_meta("cx-conf", "2026-12-22T01:00:00Z", "aaa").as_bytes(),
        )
        .unwrap();
        fs::write(
            src_same.join("b.jsonl"),
            codex_session_meta("cx-conf", "2026-12-22T01:00:00Z", "bbb").as_bytes(),
        )
        .unwrap();
        let prof_same = root.join("prof-same");
        let err_same = import_transcripts(
            &prof_same,
            std::slice::from_ref(&src_same),
            &ImportOptions::default(),
        )
        .expect_err("conflicting same-length snapshots must refuse");
        assert!(matches!(err_same, PlaneError::OperationTaken(_)));
        assert!(
            !prof_same.exists(),
            "refused same-length transcript conflict must not create profile dir or server.lock"
        );

        // Case B: longer snapshot with modified beginning on a brand-new profile.
        let src_pref = root.join("src-pref");
        fs::create_dir_all(&src_pref).unwrap();
        let l1a = codex_session_meta("cx-conf2", "2026-12-22T01:00:00Z", "aaa");
        let l1b = codex_session_meta("cx-conf2", "2026-12-22T01:00:00Z", "bbb");
        let l2 = codex_event_line("2026-12-22T01:01:00Z", "in", "out");
        fs::write(src_pref.join("a.jsonl"), l1a.as_bytes()).unwrap();
        fs::write(src_pref.join("b.jsonl"), format!("{l1b}{l2}").as_bytes()).unwrap();
        let prof_pref = root.join("prof-pref");
        let err_pref = import_transcripts(
            &prof_pref,
            std::slice::from_ref(&src_pref),
            &ImportOptions::default(),
        )
        .expect_err("conflicting prefix snapshot must refuse");
        assert!(matches!(err_pref, PlaneError::OperationTaken(_)));
        assert!(
            !prof_pref.exists(),
            "refused prefix transcript conflict must not create profile dir or server.lock"
        );
    }

    #[test]
    fn fos_u8ad_transcript_strict_ids_duplicate_keys_and_all_timestamps_refused() {
        let (root, _) = profile("u8ad-strict-tr");
        let _cleanup = CleanupDir(root.clone());

        let bad_files: &[(&str, &str, &str)] = &[
            // Finding 5: duplicate JSON keys overwrite earlier IDs or invalid dates.
            (
                "dup-sid.jsonl",
                "{\"type\":\"user\",\"sessionId\":\"sess-first\",\"sessionId\":\"sess-second\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
                "duplicate JSON key",
            ),
            (
                "dup-bad-mask.jsonl",
                "{\"type\":\"user\",\"sessionId\":\"../bad\",\"sessionId\":\"sess-ok\",\"timestamp\":\"2026-02-30T00:00:00Z\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
                "duplicate JSON key",
            ),
            (
                "dup-payload.jsonl",
                "{\"type\":\"session_meta\",\"timestamp\":\"2026-12-22T01:00:00Z\",\"payload\":{\"id\":\"cx-1\",\"id\":\"cx-2\"}}\n",
                "duplicate JSON key",
            ),
            // Finding 6: wrong-type metadata IDs and isSidechain.
            (
                "bad-type-agentid.jsonl",
                "{\"type\":\"user\",\"sessionId\":\"parent\",\"isSidechain\":true,\"agentId\":12345,\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
                "agentId",
            ),
            (
                "bad-type-sid.jsonl",
                "{\"type\":\"user\",\"sessionId\":12345,\"timestamp\":\"2026-12-22T01:00:00Z\"}\n{\"type\":\"assistant\",\"sessionId\":\"sess-ok\",\"timestamp\":\"2026-12-22T01:01:00Z\"}\n",
                "sessionId",
            ),
            (
                "bad-type-payload-id.jsonl",
                "{\"type\":\"session_meta\",\"timestamp\":\"2026-12-22T01:00:00Z\",\"payload\":{\"id\":999,\"session_id\":\"cx-ok\"}}\n",
                "session_meta id",
            ),
            (
                "bad-type-sidechain.jsonl",
                "{\"type\":\"user\",\"sessionId\":\"parent\",\"isSidechain\":\"true\",\"agentId\":\"sub-1\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
                "isSidechain",
            ),
            // Finding 7a: both `sessionId` and `session_id` on one line.
            (
                "both-bad-snake.jsonl",
                "{\"type\":\"user\",\"sessionId\":\"sess-a\",\"session_id\":\"../evil\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
                "session_id",
            ),
            (
                "unrelated-both.jsonl",
                "{\"type\":\"user\",\"sessionId\":\"sess-a\",\"session_id\":\"sess-b\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
                "multiple claude-code sessionId",
            ),
            // Finding 7b: Codex ID on an earlier custom line before `session_meta`.
            (
                "pre-codex-snake.jsonl",
                "{\"type\":\"custom_header\",\"session_id\":\"cx-first\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n{\"type\":\"session_meta\",\"payload\":{\"id\":\"cx-second\"},\"timestamp\":\"2026-12-22T01:01:00Z\"}\n",
                "multiple codex session_id",
            ),
            (
                "pre-codex-payload.jsonl",
                "{\"type\":\"custom_header\",\"payload\":{\"session_id\":\"cx-first\"},\"timestamp\":\"2026-12-22T01:00:00Z\"}\n{\"type\":\"session_meta\",\"payload\":{\"id\":\"cx-second\"},\"timestamp\":\"2026-12-22T01:01:00Z\"}\n",
                "multiple codex session_id",
            ),
            // Finding 7c: mixed `isSidechain: true` (multiple agentIds) and `isSidechain: false`.
            (
                "mixed-sidechain.jsonl",
                "{\"type\":\"user\",\"sessionId\":\"sess-p\",\"isSidechain\":true,\"agentId\":\"sub-alpha\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n{\"type\":\"assistant\",\"sessionId\":\"sess-p\",\"isSidechain\":true,\"agentId\":\"sub-beta\",\"timestamp\":\"2026-12-22T01:01:00Z\"}\n{\"type\":\"user\",\"sessionId\":\"sess-p\",\"isSidechain\":false,\"timestamp\":\"2026-12-22T01:02:00Z\"}\n",
                "mixes sidechain",
            ),
            // Finding 8: invalid `payload.timestamp` and string `snapshot.timestamp` with top-level `timestamp`.
            (
                "bad-payload-ts-num.jsonl",
                "{\"timestamp\":\"2026-12-22T01:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"cx-1\",\"timestamp\":12345}}\n",
                "payload.timestamp",
            ),
            (
                "bad-payload-ts-date.jsonl",
                "{\"timestamp\":\"2026-12-22T01:00:00Z\",\"type\":\"session_meta\",\"payload\":{\"id\":\"cx-1\",\"timestamp\":\"2026-02-30T00:00:00Z\"}}\n",
                "2026-02-30",
            ),
            (
                "bad-snap-ts-with-top.jsonl",
                "{\"type\":\"user\",\"sessionId\":\"s1\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n{\"type\":\"file-history-snapshot\",\"timestamp\":\"2026-12-22T01:01:00Z\",\"snapshot\":{\"timestamp\":\"2026-02-30T00:00:00Z\"}}\n",
                "2026-02-30",
            ),
        ];

        for (idx, &(fname, body, expect_substr)) in bad_files.iter().enumerate() {
            let src = root.join(format!("bad-{idx}"));
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join(fname), body.as_bytes()).unwrap();
            let prof = root.join(format!("prof-bad-{idx}"));
            let Err(err) =
                import_transcripts(&prof, std::slice::from_ref(&src), &ImportOptions::default())
            else {
                panic!("case `{fname}` must be refused");
            };
            let msg = err.to_string();
            assert!(
                msg.contains(fname) && msg.contains(expect_substr),
                "case `{fname}` expected `{expect_substr}`, got `{msg}`"
            );
            assert!(!prof.exists(), "refused `{fname}` must not create profile");
        }

        // Verify multi-ID files (`unrelated-both`, `pre-codex-snake`, `pre-codex-payload`,
        // `mixed-sidechain`) are ALSO counted in `files_with_several_ids` when skipped.
        let multi_src = root.join("multi-count-src");
        fs::create_dir_all(&multi_src).unwrap();
        for &(fname, body, _) in &bad_files[8..12] {
            fs::write(multi_src.join(fname), body.as_bytes()).unwrap();
        }
        let rep_multi = import_transcripts(
            &root.join("prof-multi-skip"),
            std::slice::from_ref(&multi_src),
            &ImportOptions {
                skip_unreadable: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            rep_multi
                .get("files_with_several_ids")
                .and_then(JsonValue::as_u64),
            Some(4),
            "all four multi-ID cases must be counted in files_with_several_ids"
        );
        assert_eq!(
            rep_multi
                .get("left_out")
                .and_then(|l| l.get("total"))
                .and_then(JsonValue::as_u64),
            Some(4)
        );

        // Positive controls matching real Claude Code data on disk:
        // (a) `sessionId == session_id` on one line -> 1 ID (`files_with_several_ids == 0`);
        // (b) `sessionId != session_id` with filename matching `sessionId` -> resolved & counted;
        // (c) `agentId` on a valid line without `isSidechain` -> accepted.
        let ok_src = root.join("ok-real-shapes");
        fs::create_dir_all(&ok_src).unwrap();
        fs::write(
            ok_src.join("same-both.jsonl"),
            b"{\"type\":\"user\",\"sessionId\":\"sess-eq\",\"session_id\":\"sess-eq\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
        )
        .unwrap();
        fs::write(
            ok_src.join("sess-match.jsonl"),
            b"{\"type\":\"user\",\"sessionId\":\"sess-match\",\"session_id\":\"sess-other\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n",
        )
        .unwrap();
        fs::write(
            ok_src.join("agent-sub-ok.jsonl"),
            b"{\"type\":\"user\",\"sessionId\":\"sess-parent\",\"isSidechain\":true,\"agentId\":\"sub-ok\",\"timestamp\":\"2026-12-22T01:00:00Z\"}\n{\"type\":\"api-request\",\"sessionId\":\"sess-parent\",\"agentId\":\"sub-ok\",\"timestamp\":\"2026-12-22T01:01:00Z\"}\n",
        )
        .unwrap();
        let prof_ok = root.join("prof-ok-shapes");
        let rep_ok = import_transcripts(
            &prof_ok,
            std::slice::from_ref(&ok_src),
            &ImportOptions::default(),
        )
        .expect("real-world Claude shapes must import cleanly");
        assert_eq!(rep_ok.get("new").and_then(JsonValue::as_u64), Some(3));
        assert_eq!(
            rep_ok
                .get("files_with_several_ids")
                .and_then(JsonValue::as_u64),
            Some(1)
        );
    }

    #[test]
    fn fos_u8ad_replay_refuses_tampered_imported_mail_top_keys_id_and_origin_values() {
        let (root, _) = profile("u8ad-replay-mail-strict");
        let _cleanup = CleanupDir(root.clone());

        let valid_id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "p", 1, "Bob");
        let valid_file_dig = blake3_hex(b"file");
        let valid_body_dig = blake3_hex(b"body");

        let make_origin = |archive_kind: &str,
                           project_slug: &str,
                           path: &str,
                           file_digest: &str,
                           claimed_sender: &str,
                           recipient_kind: &str,
                           importance: &str| {
            JsonValue::obj(vec![
                ("archive_kind", JsonValue::str_val(archive_kind)),
                ("project_slug", JsonValue::str_val(project_slug)),
                ("archive_message_id", JsonValue::Int(1)),
                ("created", JsonValue::str_val("2026-12-10T01:00:00.000000Z")),
                ("path", JsonValue::str_val(path)),
                ("file_digest", JsonValue::str_val(file_digest)),
                ("claimed_sender", JsonValue::str_val(claimed_sender)),
                ("recipient_kind", JsonValue::str_val(recipient_kind)),
                ("thread_id", JsonValue::Null),
                ("topic", JsonValue::Null),
                ("importance", JsonValue::str_val(importance)),
                ("ack_required", JsonValue::Bool(false)),
            ])
        };

        let valid_origin = make_origin(
            MAIL_ARCHIVE_KIND,
            "p",
            "projects/p/messages/2026/12/a.md",
            &valid_file_dig,
            "Alice",
            "to",
            "normal",
        );

        let make_payload =
            |id: &str, body_digest: &str, origin: JsonValue, extra_top: Option<(&str, &str)>| {
            let mut fields = vec![
                ("message_id", JsonValue::str_val(id)),
                ("recipient", JsonValue::str_val("Bob")),
                ("idempotency_key", JsonValue::str_val(id)),
                ("subject", JsonValue::str_val("s")),
                ("body_digest", JsonValue::str_val(body_digest)),
                ("imported", origin),
            ];
            if let Some((k, v)) = extra_top {
                fields.push((k, JsonValue::str_val(v)));
            }
            JsonValue::obj(fields)
        };

        // Control: canonical valid record replays cleanly.
        let ok_jail = ProfileJail::open(&root.join("ok-valid")).unwrap();
        let mut ok_w = HostedWitness::open(&ok_jail, "witness.log").unwrap();
        ok_w.append(
            &format!("op-{valid_id}"),
            ARCHIVE_IMPORTER_PRINCIPAL,
            WitnessKind::MailDeliver,
            make_payload(&valid_id, &valid_body_dig, valid_origin.clone(), None),
        )
        .unwrap();
        assert!(HostedAtlas::rebuild_from_witness(&ok_jail, "witness.log", "atlas.view").is_ok());

        let wrong_id = "imp_mail_0123456789abcdef0123456789abcdef";
        let bad_cases: Vec<(&str, &str, JsonValue)> = vec![
            (
                "extra-top-body-key",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    valid_origin.clone(),
                    Some(("body", "LEAKED_SECRET_BODY")),
                ),
            ),
            (
                "mismatched-message-id",
                wrong_id,
                make_payload(wrong_id, &valid_body_dig, valid_origin.clone(), None),
            ),
            (
                "invalid-body-digest",
                valid_id.as_str(),
                make_payload(&valid_id, "not-a-blake3-hash", valid_origin.clone(), None),
            ),
            (
                "empty-archive-kind",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        "",
                        "p",
                        "projects/p/messages/2026/12/a.md",
                        &valid_file_dig,
                        "Alice",
                        "to",
                        "normal",
                    ),
                    None,
                ),
            ),
            (
                "unknown-archive-kind",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        "other-mail",
                        "p",
                        "projects/p/messages/2026/12/a.md",
                        &valid_file_dig,
                        "Alice",
                        "to",
                        "normal",
                    ),
                    None,
                ),
            ),
            (
                "empty-project-slug",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        MAIL_ARCHIVE_KIND,
                        "",
                        "projects/p/messages/2026/12/a.md",
                        &valid_file_dig,
                        "Alice",
                        "to",
                        "normal",
                    ),
                    None,
                ),
            ),
            (
                "slash-project-slug",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        MAIL_ARCHIVE_KIND,
                        "../escape",
                        "projects/p/messages/2026/12/a.md",
                        &valid_file_dig,
                        "Alice",
                        "to",
                        "normal",
                    ),
                    None,
                ),
            ),
            (
                "empty-path",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        MAIL_ARCHIVE_KIND,
                        "p",
                        "",
                        &valid_file_dig,
                        "Alice",
                        "to",
                        "normal",
                    ),
                    None,
                ),
            ),
            (
                "invalid-file-digest",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        MAIL_ARCHIVE_KIND,
                        "p",
                        "projects/p/messages/2026/12/a.md",
                        "not-a-hash",
                        "Alice",
                        "to",
                        "normal",
                    ),
                    None,
                ),
            ),
            (
                "empty-claimed-sender",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        MAIL_ARCHIVE_KIND,
                        "p",
                        "projects/p/messages/2026/12/a.md",
                        &valid_file_dig,
                        "",
                        "to",
                        "normal",
                    ),
                    None,
                ),
            ),
            (
                "bogus-recipient-kind",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        MAIL_ARCHIVE_KIND,
                        "p",
                        "projects/p/messages/2026/12/a.md",
                        &valid_file_dig,
                        "Alice",
                        "bogus",
                        "normal",
                    ),
                    None,
                ),
            ),
            (
                "empty-importance",
                valid_id.as_str(),
                make_payload(
                    &valid_id,
                    &valid_body_dig,
                    make_origin(
                        MAIL_ARCHIVE_KIND,
                        "p",
                        "projects/p/messages/2026/12/a.md",
                        &valid_file_dig,
                        "Alice",
                        "to",
                        "",
                    ),
                    None,
                ),
            ),
        ];

        for (name, id, payload) in bad_cases {
            let j = ProfileJail::open(&root.join(name)).unwrap();
            let mut w = HostedWitness::open(&j, "witness.log").unwrap();
            w.append(
                &format!("op-{id}"),
                ARCHIVE_IMPORTER_PRINCIPAL,
                WitnessKind::MailDeliver,
                payload,
            )
            .unwrap();
            assert!(
                matches!(
                    HostedAtlas::rebuild_from_witness(&j, "witness.log", "atlas.view"),
                    Err(PlaneError::ChainTampered(_))
                ),
                "tampered imported mail case `{name}` must be refused at replay"
            );
        }
    }

    /// Finding 6 (Category 1 — remaining `stores.lock -> server.lock` inversion of `#59537` #4):
    ///
    /// On an existing profile that has no `server.lock` file yet (created offline),
    /// `open_import_context` skips `server.lock` (`lock_existing_server` returns `Ok(None)`)
    /// and acquires `stores.lock`, holding it across Phase A before `ensure_locked_and_loaded`
    /// (`migration.rs:1786`) tries to acquire `server.lock` — the exact reverse of
    /// `HostedServer::claim`'s `server.lock -> stores.lock` order (`bus.rs:11773-11774`).
    #[test]
    fn importer_on_profile_without_server_lock_inverts_stores_and_server_lock_order() {
        use std::sync::mpsc;
        use std::thread;

        let (root, _) = profile("mig-lock-inversion");
        let _cleanup = CleanupDir(root.clone());
        let prof = root.join("prof");
        let jail = ProfileJail::open(&prof).unwrap();
        drop(HostedWitness::open(&jail, "witness.log").unwrap());
        assert!(
            !prof.join("server.lock").exists(),
            "existing offline profile must not have server.lock yet"
        );

        let archive_dir = root.join("archive");
        let letter = format_letter(
            1,
            "Alice",
            &["Bob"],
            &[],
            &[],
            "lock-order",
            "2026-12-22T04:16:18Z",
            Some("t-1"),
            None,
            "lockproj",
            "body",
        );
        write_letter(
            &archive_dir,
            "lockproj",
            ("2026", "12"),
            "2026-12-22T04-16-18Z__lock-order__1.md",
            &letter,
        );

        let (paused_tx, paused_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel::<()>();
        let prof_c = prof.clone();
        let archive_c = archive_dir.clone();
        let importer = thread::spawn(move || {
            let after = |_path: &Path, attempt: usize| {
                if attempt == 0 {
                    paused_tx.send(()).unwrap();
                    let _resumed = resume_rx.recv_timeout(Duration::from_secs(4)).is_ok();
                }
            };
            let hooks = ImportHooks {
                after_file_read: Some(&after),
                ..ImportHooks::default()
            };
            import_mail_archive_with(&prof_c, &archive_c, &ImportOptions::default(), &hooks)
        });

        paused_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("importer must pause in Phase A after reading archive file");

        let (srv_tx, srv_rx) = mpsc::channel();
        let jail_c = jail.clone();
        let server_thread = thread::spawn(move || {
            let res = HostedServer::start(jail_c);
            drop(srv_tx.send(res));
        });

        // Under consistent lock order (`server.lock -> stores.lock` or releasing `stores.lock`
        // during Phase A), `HostedServer::start` must not sit blocked holding `server.lock`
        // waiting for the importer's `stores.lock`.
        let srv_early = srv_rx.recv_timeout(Duration::from_millis(400));
        let srv_returned_promptly = srv_early.is_ok();
        drop(resume_tx);

        let import_res = importer.join().expect("join importer");
        let srv_res = match srv_early {
            Ok(res) => Ok(res),
            Err(_) => srv_rx.recv_timeout(Duration::from_secs(4)),
        };
        if let Ok(Ok(server)) = srv_res {
            drop(server.shutdown());
        }
        drop(server_thread.join());

        assert!(
            srv_returned_promptly,
            "HostedServer::start stood still holding server.lock in wait_for_stores while importer held stores.lock and then collided on server.lock in reverse order (import_res={import_res:?})"
        );
    }

    /// `fos-lvb12`: verify all 4 legacy contact compatibility aliases translate repeat-only
    /// legacy arguments cleanly and refuse every unhonourable argument by argument name
    /// (never silently dropping TTLs, cross-project targets, foreign principals, or auto-contact).
    #[test]
    fn fos_lvb12_contact_compat_aliases_translate_and_refuse_unhonourable_args_by_name() {
        let (root, _) = profile("lvb12-contact-compat");
        let _cleanup = CleanupDir(root.clone());
        let ws = root.join("ws");
        let other = root.join("other-ws");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&other).unwrap();
        let ws_s = ws.to_str().unwrap();
        let other_s = other.to_str().unwrap();

        // 1. Happy-path translations for all 4 aliases.
        let req_ok = translate_compat_args(
            "request_contact",
            Method::MailContactRequest,
            &JsonValue::obj(vec![
                ("project_key", JsonValue::str_val(ws_s)),
                ("from_agent", JsonValue::str_val("alice")),
                ("to_agent", JsonValue::str_val("bob")),
                ("to_project", JsonValue::str_val(ws_s)),
                ("reason", JsonValue::str_val("sync")),
                ("ttl_seconds", JsonValue::Null),
                ("register_if_missing", JsonValue::Bool(false)),
                ("program", JsonValue::Null),
                ("model", JsonValue::Null),
                ("task_description", JsonValue::Null),
                ("sender_token", JsonValue::Null),
                ("idempotency_key", JsonValue::str_val("k-1")),
            ]),
            "alice",
            Some(&ws),
            "op-1",
        )
        .unwrap();
        assert_eq!(
            req_ok,
            JsonValue::obj(vec![
                ("to", JsonValue::str_val("bob")),
                ("reason", JsonValue::str_val("sync")),
                ("idempotency_key", JsonValue::str_val("k-1")),
            ])
        );

        let resp_ok = translate_compat_args(
            "respond_contact",
            Method::MailContactRespond,
            &JsonValue::obj(vec![
                ("project_key", JsonValue::str_val(ws_s)),
                ("to_agent", JsonValue::str_val("bob")),
                ("from_agent", JsonValue::str_val("alice")),
                ("from_project", JsonValue::str_val(ws_s)),
                ("accept", JsonValue::Bool(true)),
                ("ttl_seconds", JsonValue::Null),
                ("sender_token", JsonValue::Null),
            ]),
            "bob",
            Some(&ws),
            "op-2",
        )
        .unwrap();
        assert_eq!(
            resp_ok,
            JsonValue::obj(vec![
                ("from", JsonValue::str_val("alice")),
                ("accept", JsonValue::Bool(true)),
            ])
        );

        let pol_ok = translate_compat_args(
            "set_contact_policy",
            Method::MailContactPolicy,
            &JsonValue::obj(vec![
                ("project_key", JsonValue::str_val(ws_s)),
                ("agent_name", JsonValue::str_val("bob")),
                ("policy", JsonValue::str_val("contacts_only")),
                ("sender_token", JsonValue::Null),
            ]),
            "bob",
            Some(&ws),
            "op-3",
        )
        .unwrap();
        assert_eq!(
            pol_ok,
            JsonValue::obj(vec![("policy", JsonValue::str_val("contacts_only"))])
        );

        let list_ok = translate_compat_args(
            "list_contacts",
            Method::MailContactList,
            &JsonValue::obj(vec![
                ("project_key", JsonValue::str_val(ws_s)),
                ("agent_name", JsonValue::str_val("bob")),
                ("cursor", JsonValue::str_val("4")),
                ("limit", JsonValue::Int(20)),
                ("sender_token", JsonValue::Null),
            ]),
            "bob",
            Some(&ws),
            "op-4",
        )
        .unwrap();
        assert_eq!(
            list_ok,
            JsonValue::obj(vec![
                ("cursor", JsonValue::str_val("4")),
                ("limit", JsonValue::Int(20)),
            ])
        );

        // 2. Every unhonourable argument is refused by its exact argument name.
        let cases: [(&str, Method, &str, JsonValue, &str); 21] = [
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("from_agent", JsonValue::str_val("eve")),
                    ("to_agent", JsonValue::str_val("bob")),
                ]),
                "from_agent",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("project_key", JsonValue::str_val(other_s)),
                    ("to_agent", JsonValue::str_val("bob")),
                ]),
                "project_key",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("to_project", JsonValue::str_val(other_s)),
                ]),
                "to_project",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![("to_agent", JsonValue::str_val("project:other#bob"))]),
                "to_agent",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![("to_agent", JsonValue::str_val("other#bob"))]),
                "to_agent",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("ttl_seconds", JsonValue::Int(3600)),
                ]),
                "ttl_seconds",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("register_if_missing", JsonValue::Bool(true)),
                ]),
                "register_if_missing",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("program", JsonValue::str_val("codex")),
                ]),
                "program",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("model", JsonValue::str_val("m1")),
                ]),
                "model",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("task_description", JsonValue::str_val("work")),
                ]),
                "task_description",
            ),
            (
                "respond_contact",
                Method::MailContactRespond,
                "bob",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("eve")),
                    ("from_agent", JsonValue::str_val("alice")),
                    ("accept", JsonValue::Bool(true)),
                ]),
                "to_agent",
            ),
            (
                "respond_contact",
                Method::MailContactRespond,
                "bob",
                JsonValue::obj(vec![
                    ("from_agent", JsonValue::str_val("project:other#alice")),
                    ("accept", JsonValue::Bool(true)),
                ]),
                "from_agent",
            ),
            (
                "respond_contact",
                Method::MailContactRespond,
                "bob",
                JsonValue::obj(vec![
                    ("from_agent", JsonValue::str_val("alice")),
                    ("from_project", JsonValue::str_val(other_s)),
                    ("accept", JsonValue::Bool(true)),
                ]),
                "from_project",
            ),
            (
                "respond_contact",
                Method::MailContactRespond,
                "bob",
                JsonValue::obj(vec![
                    ("from_agent", JsonValue::str_val("alice")),
                    ("accept", JsonValue::Bool(true)),
                    ("ttl_seconds", JsonValue::Int(600)),
                ]),
                "ttl_seconds",
            ),
            (
                "set_contact_policy",
                Method::MailContactPolicy,
                "bob",
                JsonValue::obj(vec![
                    ("agent_name", JsonValue::str_val("eve")),
                    ("policy", JsonValue::str_val("open")),
                ]),
                "agent_name",
            ),
            (
                "list_contacts",
                Method::MailContactList,
                "bob",
                JsonValue::obj(vec![("agent_name", JsonValue::str_val("eve"))]),
                "agent_name",
            ),
            (
                "send_message",
                Method::MailSend,
                "alice",
                JsonValue::obj(vec![
                    ("to", JsonValue::Array(vec![JsonValue::str_val("bob")])),
                    ("body_md", JsonValue::str_val("hi")),
                    ("auto_contact_if_blocked", JsonValue::Bool(true)),
                ]),
                "auto_contact_if_blocked",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("sender_token", JsonValue::str_val("tok")),
                ]),
                "sender_token",
            ),
            (
                "respond_contact",
                Method::MailContactRespond,
                "bob",
                JsonValue::obj(vec![
                    ("from_agent", JsonValue::str_val("alice")),
                    ("accept", JsonValue::Bool(true)),
                    ("sender_token", JsonValue::str_val("tok")),
                ]),
                "sender_token",
            ),
            (
                "set_contact_policy",
                Method::MailContactPolicy,
                "bob",
                JsonValue::obj(vec![
                    ("policy", JsonValue::str_val("open")),
                    ("sender_token", JsonValue::str_val("tok")),
                ]),
                "sender_token",
            ),
            (
                "list_contacts",
                Method::MailContactList,
                "bob",
                JsonValue::obj(vec![("sender_token", JsonValue::str_val("tok"))]),
                "sender_token",
            ),
        ];

        for (alias, target, caller, args, want_arg) in cases {
            let Err(err) = translate_compat_args(alias, target, &args, caller, Some(&ws), "op-err")
            else {
                panic!("{alias} must refuse `{want_arg}`");
            };
            assert_eq!(
                err.argument.as_deref(),
                Some(want_arg),
                "{alias} refused wrong arg: {err:?}"
            );
        }

        // 3. `list_contacts` and `search_messages` hand `cursor` on
        //    verbatim without a second parser, so native `Method::*.contract().arguments`
        //    accepts canonical `"0"` / `"17"` and refuses non-canonical or non-string cursors
        //    with the exact same error as the native method.
        for canonical_cur in ["0", "17"] {
            let ok_list = translate_compat_args(
                "list_contacts",
                Method::MailContactList,
                &JsonValue::obj(vec![("cursor", JsonValue::str_val(canonical_cur))]),
                "bob",
                Some(&ws),
                "op-cur-ok",
            )
            .unwrap();
            assert_eq!(
                ok_list.get("cursor").and_then(JsonValue::as_str),
                Some(canonical_cur)
            );
            assert!(Method::MailContactList.contract().arguments(&ok_list).is_ok());

            let ok_search = translate_compat_args(
                "search_messages",
                Method::MailSearch,
                &JsonValue::obj(vec![
                    ("query", JsonValue::str_val("needle")),
                    ("cursor", JsonValue::str_val(canonical_cur)),
                ]),
                "bob",
                Some(&ws),
                "op-cur-ok-s",
            )
            .unwrap();
            assert_eq!(
                ok_search.get("before_cursor").and_then(JsonValue::as_str),
                Some(canonical_cur)
            );
            assert!(Method::MailSearch.contract().arguments(&ok_search).is_ok());
        }
        for bad_cur in [
            JsonValue::str_val("01"),
            JsonValue::str_val("+1"),
            JsonValue::str_val("00"),
            JsonValue::str_val("-1"),
            JsonValue::str_val("next"),
            JsonValue::str_val("not-a-number"),
            JsonValue::Int(4),
            JsonValue::Int(-1),
        ] {
            let fwd_list = translate_compat_args(
                "list_contacts",
                Method::MailContactList,
                &JsonValue::obj(vec![("cursor", bad_cur.clone())]),
                "bob",
                Some(&ws),
                "op-cur-bad",
            )
            .expect("list_contacts must hand cursor on verbatim");
            assert_eq!(fwd_list.get("cursor"), Some(&bad_cur));
            let err_list = Method::MailContactList
                .contract()
                .arguments(&fwd_list)
                .unwrap_err();
            let err_list_native = Method::MailContactList
                .contract()
                .arguments(&JsonValue::obj(vec![("cursor", bad_cur.clone())]))
                .unwrap_err();
            assert_eq!(
                err_list, err_list_native,
                "list_contacts cursor `{bad_cur:?}` refusal must match native"
            );

            let fwd_search = translate_compat_args(
                "search_messages",
                Method::MailSearch,
                &JsonValue::obj(vec![
                    ("query", JsonValue::str_val("needle")),
                    ("cursor", bad_cur.clone()),
                ]),
                "bob",
                Some(&ws),
                "op-cur-bad-s",
            )
            .expect("search_messages must hand cursor on verbatim as before_cursor");
            assert_eq!(fwd_search.get("before_cursor"), Some(&bad_cur));
            let err_search = Method::MailSearch
                .contract()
                .arguments(&fwd_search)
                .unwrap_err();
            let err_search_native = Method::MailSearch
                .contract()
                .arguments(&JsonValue::obj(vec![
                    ("query", JsonValue::str_val("needle")),
                    ("before_cursor", bad_cur.clone()),
                ]))
                .unwrap_err();
            assert_eq!(
                err_search, err_search_native,
                "search_messages cursor `{bad_cur:?}` refusal must match native"
            );
        }

        // 4. Repeat-only contact arguments state what is wrong
        //    (another caller / another project / only `false`), never falling into
        //    the misleading `"is not supported on"` default arm.
        let wording_cases: [(&str, Method, &str, JsonValue, &str); 5] = [
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("from_agent", JsonValue::str_val("eve")),
                    ("to_agent", JsonValue::str_val("bob")),
                ]),
                "does not match this channel's principal",
            ),
            (
                "respond_contact",
                Method::MailContactRespond,
                "bob",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("eve")),
                    ("from_agent", JsonValue::str_val("alice")),
                    ("accept", JsonValue::Bool(true)),
                ]),
                "does not match this channel's principal",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("to_project", JsonValue::str_val(other_s)),
                ]),
                "does not match the workspace served by this plane",
            ),
            (
                "respond_contact",
                Method::MailContactRespond,
                "bob",
                JsonValue::obj(vec![
                    ("from_agent", JsonValue::str_val("alice")),
                    ("from_project", JsonValue::str_val(other_s)),
                    ("accept", JsonValue::Bool(true)),
                ]),
                "does not match the workspace served by this plane",
            ),
            (
                "request_contact",
                Method::MailContactRequest,
                "alice",
                JsonValue::obj(vec![
                    ("to_agent", JsonValue::str_val("bob")),
                    ("register_if_missing", JsonValue::Bool(true)),
                ]),
                "other than `false`",
            ),
        ];
        for (alias, target, caller, args, expected_phrase) in wording_cases {
            let err =
                translate_compat_args(alias, target, &args, caller, Some(&ws), "op-wording")
                    .unwrap_err();
            assert!(
                err.message.contains(expected_phrase),
                "{alias} expected `{expected_phrase}` in `{}`",
                err.message
            );
            assert!(
                !err.message.contains("is not supported on"),
                "{alias} fell into misleading default refusal: `{}`",
                err.message
            );
        }
    }

    #[test]
    fn fos_lvb12_1_whois_compat_arg_translation_and_refusals() {
        let dir = crate::witness::short_test_dir("whois-compat");
        let ws = dir.join("ws");
        let other = dir.join("other");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&other).unwrap();
        let ws_s = ws.to_str().unwrap();
        let other_s = other.to_str().unwrap();

        // 1. Accepted calls: querying another principal (`bob`) as `alice`, with matching
        //    `project_key`, `include_recent_commits: false`, and null optional fields.
        let ok_full = translate_compat_args(
            "whois",
            Method::AgentShow,
            &JsonValue::obj(vec![
                ("project_key", JsonValue::str_val(ws_s)),
                ("agent_name", JsonValue::str_val("bob")),
                ("include_recent_commits", JsonValue::Bool(false)),
                ("commit_limit", JsonValue::Null),
                ("sender_token", JsonValue::Null),
            ]),
            "alice",
            Some(&ws),
            "op-whois-1",
        )
        .unwrap();
        assert_eq!(
            ok_full,
            JsonValue::obj(vec![("name", JsonValue::str_val("bob"))])
        );

        let ok_minimal = translate_compat_args(
            "whois",
            Method::AgentShow,
            &JsonValue::obj(vec![("agent_name", JsonValue::str_val("bob"))]),
            "alice",
            None,
            "op-whois-2",
        )
        .unwrap();
        assert_eq!(
            ok_minimal,
            JsonValue::obj(vec![("name", JsonValue::str_val("bob"))])
        );

        // 2. Every unhonourable or invalid argument is refused by its exact legacy name.
        let refused: [(JsonValue, &str, &str); 10] = [
            (
                JsonValue::obj(vec![
                    ("agent_name", JsonValue::str_val("bob")),
                    ("include_recent_commits", JsonValue::Bool(true)),
                ]),
                "include_recent_commits",
                "keeps no commits",
            ),
            (
                JsonValue::obj(vec![
                    ("agent_name", JsonValue::str_val("bob")),
                    ("include_recent_commits", JsonValue::str_val("false")),
                ]),
                "include_recent_commits",
                "keeps no commits",
            ),
            (
                JsonValue::obj(vec![
                    ("agent_name", JsonValue::str_val("bob")),
                    ("commit_limit", JsonValue::Int(5)),
                ]),
                "commit_limit",
                "keeps no commits",
            ),
            (
                JsonValue::obj(vec![
                    ("agent_name", JsonValue::str_val("bob")),
                    ("commit_limit", JsonValue::Int(0)),
                ]),
                "commit_limit",
                "keeps no commits",
            ),
            (
                JsonValue::obj(vec![
                    ("project_key", JsonValue::str_val(other_s)),
                    ("agent_name", JsonValue::str_val("bob")),
                ]),
                "project_key",
                "does not match the workspace served by this plane",
            ),
            (
                JsonValue::obj(vec![
                    ("agent_name", JsonValue::str_val("bob")),
                    ("sender_token", JsonValue::str_val("tok")),
                ]),
                "sender_token",
                "sender_token",
            ),
            (
                JsonValue::obj(vec![
                    ("agent_name", JsonValue::str_val("bob")),
                    ("bogus_flag", JsonValue::Bool(true)),
                ]),
                "bogus_flag",
                "bogus_flag",
            ),
            (JsonValue::obj(vec![]), "agent_name", "missing `agent_name`"),
            (
                JsonValue::obj(vec![("agent_name", JsonValue::str_val("has space"))]),
                "agent_name",
                "valid principal name",
            ),
            (
                JsonValue::obj(vec![("agent_name", JsonValue::Int(7))]),
                "agent_name",
                "valid principal name",
            ),
        ];
        for (args, want_arg, want_phrase) in refused {
            let err = translate_compat_args(
                "whois",
                Method::AgentShow,
                &args,
                "alice",
                Some(&ws),
                "op-e",
            )
            .unwrap_err();
            assert_eq!(
                err.argument.as_deref(),
                Some(want_arg),
                "whois refused wrong arg for {args:?}: {err:?}"
            );
            assert!(
                err.message.contains(want_phrase),
                "whois refusal for `{want_arg}` missing `{want_phrase}`: {}",
                err.message
            );
        }

        // 3. Passing `project_key` when the plane has no bound workspace refuses `project_key`
        //    without disclosing paths.
        let unbound_err = translate_compat_args(
            "whois",
            Method::AgentShow,
            &JsonValue::obj(vec![
                ("project_key", JsonValue::str_val(ws_s)),
                ("agent_name", JsonValue::str_val("bob")),
            ]),
            "alice",
            None,
            "op-unbound",
        )
        .unwrap_err();
        assert_eq!(unbound_err.argument.as_deref(), Some("project_key"));
        assert!(
            !unbound_err.message.contains(ws_s),
            "{}",
            unbound_err.message
        );
    }

    #[test]
    fn empty_write_rerun_heals_same_seq_tampered_view_and_keeps_valid_legacy_view() {
        use crate::doctor::{CheckStatus, diagnose_profile_readonly};
        use crate::json::parse_json;

        let (root, _) = profile("rerun-heal-same-seq");
        let _cleanup = CleanupDir(root.clone());
        let archive = root.join("archive");
        let prof = root.join("plane");
        write_letter(
            &archive,
            "p",
            ("2026", "12"),
            "2026-12-10T01-00-00Z__one__1.md",
            &format_letter(
                1,
                "Alice",
                &["Bob", "Carol"],
                &[],
                &[],
                "hello",
                "2026-12-10T01:00:00.000000Z",
                Some("t1"),
                None,
                "p",
                "body one\n",
            ),
        );

        let r1 = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(r1.get("new").and_then(JsonValue::as_u64), Some(2));
        let jail = ProfileJail::open_existing(&prof).unwrap();
        let log_path = prof.join("witness.log");
        let view_path = prof.join("atlas.view");
        let log_bytes = fs::read(&log_path).unwrap();
        let canonical_view = fs::read_to_string(&view_path).unwrap();
        let canonical_doc = parse_json(&canonical_view).unwrap();
        assert!(canonical_doc.get("slots").is_none());
        assert!(canonical_doc.get("contact_policies").is_none());
        assert!(canonical_doc.get("contact_links").is_none());
        let view_meta_1 = fs::metadata(&view_path).unwrap();

        // A healthy empty-write re-run must leave the valid seven-field `atlas.view`
        // untouched on disk (same inode, mtime, and bytes) and keep `witness.log` unchanged.
        let r2 = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
        assert_eq!(r2.get("new").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(r2.get("already_there").and_then(JsonValue::as_u64), Some(2));
        let view_meta_2 = fs::metadata(&view_path).unwrap();
        assert_eq!(
            (
                view_meta_2.ino(),
                view_meta_2.mtime(),
                view_meta_2.mtime_nsec(),
                fs::read_to_string(&view_path).unwrap(),
            ),
            (
                view_meta_1.ino(),
                view_meta_1.mtime(),
                view_meta_1.mtime_nsec(),
                canonical_view.clone(),
            ),
            "healthy empty-write re-run must not rewrite valid seven-field atlas.view"
        );
        assert_eq!(fs::read(&log_path).unwrap(), log_bytes);

        // Two tampered `atlas.view` files that both keep `applied_seq: 2` and the original
        // `cut_digest`: (a) injecting empty `"slots": []` and (b) emptying `"mail": []`.
        // Empty-write re-runs must repair both back to the canonical view without touching
        // `witness.log`, restoring doctor agreement.
        type Damage = fn(&mut BTreeMap<String, JsonValue>);
        let cases: [(&str, Damage); 2] = [
            ("extra-empty-slots", |m| {
                m.insert("slots".into(), JsonValue::Array(Vec::new()));
            }),
            ("tampered-mail-rows", |m| {
                m.insert("mail".into(), JsonValue::Array(Vec::new()));
            }),
        ];
        for (label, mutate) in cases {
            let mut tampered = canonical_doc.clone();
            if let JsonValue::Object(ref mut m) = tampered {
                mutate(m);
            }
            fs::write(&view_path, format!("{}\n", tampered.to_canonical_string())).unwrap();
            assert_eq!(
                HostedAtlas::saved_seq(&jail, "atlas.view"),
                Some(2),
                "{label}: applied_seq must stay 2 so seq-only check would miss it"
            );
            let doc_before = diagnose_profile_readonly(&prof, false).unwrap();
            assert!(
                doc_before.findings.iter().any(|f| {
                    f.check_id == "atlas_witness_agreement" && f.status == CheckStatus::Failed
                }),
                "{label}: doctor must flag tampered atlas.view before heal"
            );

            let heal = import_mail_archive(&prof, &archive, &ImportOptions::default()).unwrap();
            assert_eq!(heal.get("new").and_then(JsonValue::as_u64), Some(0));
            assert_eq!(
                heal.get("already_there").and_then(JsonValue::as_u64),
                Some(2)
            );
            assert_eq!(
                fs::read(&log_path).unwrap(),
                log_bytes,
                "{label}: healing atlas.view must not touch witness.log"
            );
            assert_eq!(
                fs::read_to_string(&view_path).unwrap(),
                canonical_view,
                "{label}: empty-write re-run must restore canonical seven-field atlas.view"
            );
            let doc_after = diagnose_profile_readonly(&prof, false).unwrap();
            assert!(
                doc_after.findings.iter().any(|f| {
                    f.check_id == "atlas_witness_agreement" && f.status == CheckStatus::Passed
                }),
                "{label}: doctor must pass after healing atlas.view"
            );
        }
    }
}
