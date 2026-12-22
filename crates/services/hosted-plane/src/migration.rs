//! `HST.04 G1` (`fos-lfrzt`: `fos-u8ad`, `fos-koil`, `fos-074o`):
//! Read-only importer for existing mail archives & session transcripts, §23.7 compatibility
//! alias mapping, and two-week (14-interval) shadow comparison report that withholds
//! agreement credit if any interval is omitted or any legacy service is mutated.

use crate::atlas::HostedAtlas;
use crate::bus::host_os_name;
use crate::json::{JsonValue, parse_json};
use crate::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

pub const HST04_PROTECTED_SECRET: &str = "HST04_ARCHIVE_SECRET_TOKEN_3319";
const SHADOW_DAYS: u64 = 14;

/// §23.7 compatibility alias table mapping legacy swarm tool names to canonical Nerve methods.
pub fn resolve_compat_alias(legacy_tool: &str) -> Option<&'static str> {
    match legacy_tool {
        "macro_start_session" | "register_agent" | "ensure_project" => Some("session.start"),
        "send_message" => Some("mail.send"),
        "reply_message" => Some("mail.reply"),
        "fetch_inbox" => Some("mail.inbox"),
        "fetch_inbox_events" => Some("mail.events"),
        "acknowledge_message" => Some("mail.ack"),
        "mark_message_read" => Some("mail.mark_read"),
        "file_reservation_paths" => Some("lease.acquire"),
        "renew_file_reservations" => Some("lease.renew"),
        "release_file_reservations" => Some("lease.release"),
        "force_release_file_reservation" => Some("lease.revoke"),
        "check_file_reservation_conflicts" => Some("lease.check"),
        "acquire_build_slot" => Some("slot.acquire"),
        "renew_build_slot" => Some("slot.renew"),
        "release_build_slot" => Some("slot.release"),
        "request_contact" => Some("mail.contact.request"),
        "respond_contact" => Some("mail.contact.respond"),
        "set_contact_policy" => Some("mail.contact.policy"),
        "list_contacts" => Some("mail.contact.list"),
        "search_messages" => Some("mail.search"),
        "whois" => Some("agent.show"),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportSummary {
    pub source_digest_before: String,
    pub source_digest_after: String,
    pub source_bytes_preserved: bool,
    pub imported_new: usize,
    pub deduplicated: usize,
    pub stable_ids: Vec<String>,
    pub atlas_applied_seq: u64,
    pub atlas_cut_digest: String,
}

fn read_only_bytes(path: &Path) -> Result<Vec<u8>, PlaneError> {
    // Strictly read-only `File::open` — never opens source archives with write flags!
    let mut f = File::open(path)
        .map_err(|e| PlaneError::Io(format!("read-only open {} failed: {e}", path.display())))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .map_err(|e| PlaneError::Io(format!("read {} failed: {e}", path.display())))?;
    Ok(buf)
}

/// Replay a read-only JSONL fixture containing legacy mail archive and session transcript
/// entries into an isolated `HostedWitness` + `HostedAtlas` (`fos-u8ad`).
///
/// Guarantees:
/// 1. Source file is opened strictly read-only and its pre/post BLAKE3 digests are identical.
/// 2. Every imported entry derives a deterministic stable ID from its immutable source fields.
/// 3. Replaying the same archive a second time imports `0` new records and preserves exact IDs
///    and Atlas `cut_digest` without duplicates!
pub fn import_archive_read_only(
    jail: &ProfileJail,
    source_fixture: &Path,
) -> Result<ImportSummary, PlaneError> {
    let raw_before = read_only_bytes(source_fixture)?;
    let source_digest_before = blake3_hex(&raw_before);
    let text = std::str::from_utf8(&raw_before)
        .map_err(|_| PlaneError::InvalidInput("archive fixture is not valid utf-8".into()))?;

    enum ParsedArchiveEntry {
        Mail {
            stable_id: String,
            sender: String,
            recipient: String,
            subject: String,
            body_digest: String,
        },
        Session {
            stable_id: String,
            zone_id: String,
            principal: String,
            alias: String,
        },
    }

    let validate_field = |name: &str, val: &str, line_no: usize| -> Result<(), PlaneError> {
        if val.is_empty() || val.contains('\0') {
            return Err(PlaneError::InvalidInput(format!(
                "invalid empty or NUL-containing `{name}` at line {}",
                line_no + 1
            )));
        }
        Ok(())
    };

    // Phase 1: parse & validate EVERY line before appending any record to Witness
    // so a malformed archive never produces a partial Witness/Atlas import.
    let mut parsed_entries = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec = parse_json(trimmed).map_err(|e| {
            PlaneError::InvalidInput(format!("corrupt fixture json at line {}: {e}", line_no + 1))
        })?;
        let kind = rec
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| PlaneError::InvalidInput("missing fixture kind".into()))?;
        match kind {
            "mail" => {
                let sender = rec
                    .get("sender")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("unknown");
                let recipient = rec
                    .get("recipient")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("unknown");
                let legacy_id = rec
                    .get("legacy_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("0");
                let subject = rec
                    .get("subject")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("imported");
                let body = rec.get("body").and_then(JsonValue::as_str).unwrap_or("");
                validate_field("sender", sender, line_no)?;
                validate_field("recipient", recipient, line_no)?;
                validate_field("legacy_id", legacy_id, line_no)?;
                let body_digest = blake3_hex(body.as_bytes());
                let stable_hash = blake3_hex(
                    format!("FOS-IMP-MAIL-V1\0{legacy_id}\0{sender}\0{recipient}\0{body_digest}")
                        .as_bytes(),
                );
                let stable_id = format!("imp_mail_{}", &stable_hash[7..23]);
                parsed_entries.push(ParsedArchiveEntry::Mail {
                    stable_id,
                    sender: sender.to_string(),
                    recipient: recipient.to_string(),
                    subject: subject.to_string(),
                    body_digest,
                });
            }
            "session" => {
                let principal = rec
                    .get("principal")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("unknown");
                let alias = rec
                    .get("alias")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(principal);
                let legacy_session = rec
                    .get("legacy_session_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("0");
                let legacy_tool = rec
                    .get("legacy_tool")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("macro_start_session");
                validate_field("principal", principal, line_no)?;
                validate_field("alias", alias, line_no)?;
                validate_field("legacy_session_id", legacy_session, line_no)?;
                if resolve_compat_alias(legacy_tool).is_none() {
                    return Err(PlaneError::InvalidInput(format!(
                        "unknown §23.7 compatibility alias `{legacy_tool}`"
                    )));
                }
                let stable_hash = blake3_hex(
                    format!("FOS-IMP-SESS-V1\0{legacy_session}\0{principal}\0{alias}").as_bytes(),
                );
                let stable_id = format!("imp_sess_{}", &stable_hash[7..23]);
                let zone_id = format!("imp_zone_{}", &stable_hash[7..15]);
                parsed_entries.push(ParsedArchiveEntry::Session {
                    stable_id,
                    zone_id,
                    principal: principal.to_string(),
                    alias: alias.to_string(),
                });
            }
            other => {
                return Err(PlaneError::InvalidInput(format!(
                    "unsupported archive record kind `{other}`"
                )));
            }
        }
    }

    // Phase 2: apply validated entries idempotently to Witness + Atlas.
    let mut witness = HostedWitness::open(jail, "witness.log")?;
    let mut atlas = HostedAtlas::rebuild_from_witness(jail, "witness.log", "atlas.view")?;

    let mut seen_mail: BTreeSet<String> = atlas.mail.keys().cloned().collect();
    let mut seen_sessions: BTreeSet<String> = atlas.sessions.keys().cloned().collect();

    let mut imported_new = 0usize;
    let mut deduplicated = 0usize;
    let mut stable_ids = Vec::with_capacity(parsed_entries.len());

    for entry in parsed_entries {
        match entry {
            ParsedArchiveEntry::Mail {
                stable_id,
                sender,
                recipient,
                subject,
                body_digest,
            } => {
                stable_ids.push(stable_id.clone());
                if seen_mail.contains(&stable_id) {
                    deduplicated += 1;
                    continue;
                }
                let op_id = format!("op-{stable_id}");
                let payload = JsonValue::obj(vec![
                    ("message_id", JsonValue::str_val(&stable_id)),
                    ("recipient", JsonValue::str_val(&recipient)),
                    ("idempotency_key", JsonValue::str_val(&stable_id)),
                    ("subject", JsonValue::str_val(&subject)),
                    ("body_digest", JsonValue::str_val(&body_digest)),
                ]);
                let wrec = witness.append(&op_id, &sender, WitnessKind::MailDeliver, payload)?;
                atlas.apply(&wrec)?;
                seen_mail.insert(stable_id);
                imported_new += 1;
            }
            ParsedArchiveEntry::Session {
                stable_id,
                zone_id,
                principal,
                alias,
            } => {
                stable_ids.push(stable_id.clone());
                if seen_sessions.contains(&stable_id) {
                    deduplicated += 1;
                    continue;
                }
                let op_id = format!("op-{stable_id}");
                let payload = JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(&stable_id)),
                    ("alias", JsonValue::str_val(&alias)),
                    ("zone_id", JsonValue::str_val(&zone_id)),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]);
                let wrec =
                    witness.append(&op_id, &principal, WitnessKind::SessionRegister, payload)?;
                atlas.apply(&wrec)?;
                seen_sessions.insert(stable_id);
                imported_new += 1;
            }
        }
    }

    atlas.persist(jail, "atlas.view")?;
    let raw_after = read_only_bytes(source_fixture)?;
    let source_digest_after = blake3_hex(&raw_after);
    let source_bytes_preserved = source_digest_before == source_digest_after;
    if !source_bytes_preserved {
        return Err(PlaneError::ChainTampered(
            "source fixture bytes changed during read-only import".into(),
        ));
    }

    Ok(ImportSummary {
        source_digest_before,
        source_digest_after,
        source_bytes_preserved,
        imported_new,
        deduplicated,
        stable_ids,
        atlas_applied_seq: atlas.applied_seq,
        atlas_cut_digest: atlas.cut_digest(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowInterval {
    pub day: u64,
    pub checked_ops: u64,
    pub agreed_ops: u64,
    pub divergent_ops: u64,
    pub legacy_service_mutated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowVerdict {
    AgreementVerified,
    IncompleteWindow,
    DivergenceDetected,
    LegacyServiceMutated,
}

impl ShadowVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgreementVerified => "AGREEMENT_VERIFIED",
            Self::IncompleteWindow => "INCOMPLETE_WINDOW",
            Self::DivergenceDetected => "DIVERGENCE_DETECTED",
            Self::LegacyServiceMutated => "LEGACY_SERVICE_MUTATED",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowComparisonReport {
    pub required_days: u64,
    pub observed_days: u64,
    pub missing_intervals: Vec<u64>,
    pub duplicate_intervals: Vec<u64>,
    pub divergent_intervals: Vec<u64>,
    pub mutated_intervals: Vec<u64>,
    pub total_checked_ops: u64,
    pub total_agreed_ops: u64,
    pub agreement_credit_granted: bool,
    pub verdict: ShadowVerdict,
}

/// Evaluate a two-week (14-day) parallel shadow run beside untouched legacy tools (`fos-koil`).
/// Omitting ANY interval from 1..=14 explicitly reports the missing interval and strictly
/// withholds agreement credit (`agreement_credit_granted = false`)!
pub fn evaluate_shadow_window(intervals: &[ShadowInterval]) -> ShadowComparisonReport {
    let mut by_day: BTreeMap<u64, &ShadowInterval> = BTreeMap::new();
    let mut duplicate_intervals = Vec::new();
    let mut divergent_intervals = Vec::new();
    let mut mutated_intervals = Vec::new();
    let mut total_checked_ops = 0u64;
    let mut total_agreed_ops = 0u64;

    for iv in intervals {
        if iv.legacy_service_mutated {
            mutated_intervals.push(iv.day);
        }
        if iv.day == 0 || iv.day > SHADOW_DAYS {
            divergent_intervals.push(iv.day);
            continue;
        }
        if by_day.insert(iv.day, iv).is_some() {
            duplicate_intervals.push(iv.day);
            continue;
        }
        total_checked_ops = total_checked_ops.saturating_add(iv.checked_ops);
        total_agreed_ops = total_agreed_ops.saturating_add(iv.agreed_ops);
        if iv.checked_ops == 0
            || iv.divergent_ops > 0
            || iv.agreed_ops.checked_add(iv.divergent_ops) != Some(iv.checked_ops)
        {
            divergent_intervals.push(iv.day);
        }
    }

    let mut missing_intervals = Vec::new();
    for day in 1..=SHADOW_DAYS {
        if !by_day.contains_key(&day) {
            missing_intervals.push(day);
        }
    }

    let verdict = if !mutated_intervals.is_empty() {
        ShadowVerdict::LegacyServiceMutated
    } else if !divergent_intervals.is_empty() || !duplicate_intervals.is_empty() {
        ShadowVerdict::DivergenceDetected
    } else if !missing_intervals.is_empty() {
        ShadowVerdict::IncompleteWindow
    } else {
        ShadowVerdict::AgreementVerified
    };

    let agreement_credit_granted = verdict == ShadowVerdict::AgreementVerified;
    ShadowComparisonReport {
        required_days: SHADOW_DAYS,
        observed_days: by_day.len() as u64,
        missing_intervals,
        duplicate_intervals,
        divergent_intervals,
        mutated_intervals,
        total_checked_ops,
        total_agreed_ops,
        agreement_credit_granted,
        verdict,
    }
}

/// Run the integrated `HST.04` G1 scenario (`fos-u8ad`, `fos-koil`, `fos-074o`).
pub fn run_hst04_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let fixture_path = jail.resolve_rel("readonly_legacy_archive.jsonl")?;
    let fixture_contents = format!(
        concat!(
            "{{\"kind\":\"session\",\"legacy_session_id\":\"s-101\",\"legacy_tool\":\"macro_start_session\",\"principal\":\"agent-alpha\",\"alias\":\"alpha\"}}\n",
            "{{\"kind\":\"mail\",\"legacy_id\":\"m-501\",\"sender\":\"agent-alpha\",\"recipient\":\"agent-beta\",\"subject\":\"handoff\",\"body\":\"{}\"}}\n",
            "{{\"kind\":\"mail\",\"legacy_id\":\"m-502\",\"sender\":\"agent-beta\",\"recipient\":\"agent-alpha\",\"subject\":\"ack\",\"body\":\"ready\"}}\n"
        ),
        HST04_PROTECTED_SECRET
    );
    fs::write(&fixture_path, fixture_contents.as_bytes())
        .map_err(|e| PlaneError::Io(e.to_string()))?;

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
            ("attempt", JsonValue::Int(attempt as i64)),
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

    // 1. `fos-u8ad`: First read-only import + replay second time -> 0 duplicates, stable IDs, source bytes preserved!
    let pass1 = import_archive_read_only(&jail, &fixture_path)?;
    let pass2 = import_archive_read_only(&jail, &fixture_path)?;
    let pass1_ok = pass1.source_bytes_preserved && pass1.imported_new == 3 && pass1.deduplicated == 0;
    push_step(
        &mut steps,
        &mut idx,
        "fos-u8ad",
        "first_readonly_import",
        "preserved=true,new=3,dedup=0",
        &format!(
            "preserved={},new={},dedup={}",
            pass1.source_bytes_preserved, pass1.imported_new, pass1.deduplicated
        ),
        pass1_ok,
    );

    let pass2_ok = pass2.source_bytes_preserved
        && pass2.source_digest_after == pass1.source_digest_before
        && pass2.imported_new == 0
        && pass2.deduplicated == 3
        && pass2.stable_ids == pass1.stable_ids
        && pass2.atlas_cut_digest == pass1.atlas_cut_digest
        && pass2.atlas_applied_seq == pass1.atlas_applied_seq;
    push_step(
        &mut steps,
        &mut idx,
        "fos-u8ad",
        "second_replay_idempotent_zero_duplicates",
        "new=0,dedup=3,stable_ids_match=true,cut_match=true",
        &format!(
            "new={},dedup={},stable_ids_match={},cut_match={}",
            pass2.imported_new,
            pass2.deduplicated,
            pass2.stable_ids == pass1.stable_ids,
            pass2.atlas_cut_digest == pass1.atlas_cut_digest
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

    // 2. `fos-koil`: Full 14-day shadow run earns credit; omitting day 7 reports missing=[7] & withholds credit!
    let full_14: Vec<ShadowInterval> = (1..=14)
        .map(|day| ShadowInterval {
            day,
            checked_ops: 24,
            agreed_ops: 24,
            divergent_ops: 0,
            legacy_service_mutated: false,
        })
        .collect();
    let full_rep = evaluate_shadow_window(&full_14);
    let full_ok = full_rep.agreement_credit_granted
        && full_rep.verdict == ShadowVerdict::AgreementVerified
        && full_rep.missing_intervals.is_empty();
    push_step(
        &mut steps,
        &mut idx,
        "fos-koil",
        "full_14_day_shadow_agreement",
        "AGREEMENT_VERIFIED,credit=true",
        &format!(
            "{},credit={}",
            full_rep.verdict.as_str(),
            full_rep.agreement_credit_granted
        ),
        full_ok,
    );

    let missing_day7: Vec<ShadowInterval> = full_14
        .iter()
        .filter(|iv| iv.day != 7)
        .cloned()
        .collect();
    let gap_rep = evaluate_shadow_window(&missing_day7);
    let gap_ok = !gap_rep.agreement_credit_granted
        && gap_rep.verdict == ShadowVerdict::IncompleteWindow
        && gap_rep.missing_intervals == vec![7];
    push_step(
        &mut steps,
        &mut idx,
        "fos-koil",
        "omit_interval_withholds_agreement_credit",
        "INCOMPLETE_WINDOW,credit=false,missing=[7]",
        &format!(
            "{},credit={},missing={:?}",
            gap_rep.verdict.as_str(),
            gap_rep.agreement_credit_granted,
            gap_rep.missing_intervals
        ),
        gap_ok,
    );

    // Negative control: mutating a legacy service MUST withhold agreement credit!
    let mut mutated_14 = full_14;
    mutated_14[3].legacy_service_mutated = true;
    let mut_rep = evaluate_shadow_window(&mutated_14);
    let mut_ok = !mut_rep.agreement_credit_granted
        && mut_rep.verdict == ShadowVerdict::LegacyServiceMutated
        && mut_rep.mutated_intervals == vec![4];
    push_step(
        &mut steps,
        &mut idx,
        "fos-074o",
        "legacy_service_mutation_refuses_credit",
        "LEGACY_SERVICE_MUTATED,credit=false",
        &format!(
            "{},credit={}",
            mut_rep.verdict.as_str(),
            mut_rep.agreement_credit_granted
        ),
        mut_ok,
    );

    let all_passed = steps
        .iter()
        .all(|s| s.get("passed").and_then(JsonValue::as_bool) == Some(true));
    let fixture_digest = blake3_hex(
        format!(
            "hst04:{}:{}:{}",
            pass1.source_digest_before, pass2.atlas_cut_digest, full_rep.total_agreed_ops
        )
        .as_bytes(),
    );
    let report = JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt as i64)),
        ("os", JsonValue::str_val(host_os_name())),
        ("embedding", JsonValue::str_val("Hosted")),
        ("adapter", JsonValue::str_val("readonly-migration-importer")),
        ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
        ("kernel_fencing", JsonValue::Bool(false)),
        ("fixture_digest", JsonValue::str_val(&fixture_digest)),
        ("atlas_cut_digest", JsonValue::str_val(&pass2.atlas_cut_digest)),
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
