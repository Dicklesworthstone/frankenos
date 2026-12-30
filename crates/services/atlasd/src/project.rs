//! The projector: what each Witness record changes in Atlas.
//!
//! These are the record kinds of the qualification fixture of `STA.02`.

use std::fmt;

use fos_kernel_crypto::sha256::sha256;
use fsqlite::SqliteValue;
use hosted_plane::json::JsonValue;

use crate::store::{Change, Cut, Schema, Step, hex};

/// The tables that the qualification of `STA.02` projects into.
pub const FIXTURE: Schema = Schema {
    sql: include_str!("schema.sql"),
    version: 1,
    tables: &[
        ("witness_meta", "singleton"),
        ("principals", "id, valid_from_seq"),
        ("leases", "id, valid_from_seq"),
    ],
    genesis: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectError {
    /// The record is not the one that follows.
    OutOfOrder { wanted: i64, got: Option<i64> },
    /// The record does not continue the chain.
    Unchained { seq: i64 },
    /// A field is missing or has another type.
    Field { seq: i64, name: &'static str },
    /// The projector does not know this kind, and stops ahead of it.
    Unknown { seq: i64, kind: String },
    /// The sequence counter reached its maximum and cannot advance.
    SequenceOverflow { last: i64 },
    /// A record violates a subsystem state-machine rule.
    Invalid { seq: i64, why: String },
}

impl fmt::Display for ProjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfOrder { wanted, got } => write!(f, "record {wanted} is due, not {got:?}"),
            Self::Unchained { seq } => write!(f, "record {seq} does not follow the one before it"),
            Self::Field { seq, name } => write!(f, "record {seq} has no usable `{name}`"),
            Self::Unknown { seq, kind } => write!(f, "record {seq} is of unknown kind `{kind}`"),
            Self::SequenceOverflow { last } => write!(f, "no sequence number follows {last}"),
            Self::Invalid { seq, why } => write!(f, "record {seq} is invalid: {why}"),
        }
    }
}

impl std::error::Error for ProjectError {}

/// Projects the records that follow `from`.
pub fn project(from: &Cut, records: &[JsonValue]) -> Result<Vec<Step>, ProjectError> {
    let mut steps: Vec<Step> = Vec::with_capacity(records.len());
    for record in records {
        let last = steps.last().map_or(from, |step| &step.cut);
        steps.push(step(last, record)?);
    }
    Ok(steps)
}

fn step(last: &Cut, record: &JsonValue) -> Result<Step, ProjectError> {
    let Some(seq) = last.seq.checked_add(1) else {
        return Err(ProjectError::SequenceOverflow { last: last.seq });
    };
    if seq <= 0 {
        return Err(ProjectError::OutOfOrder {
            wanted: 1,
            got: Some(last.seq),
        });
    }
    let got = record.get("seq").and_then(JsonValue::as_i64);
    if got != Some(seq) {
        return Err(ProjectError::OutOfOrder { wanted: seq, got });
    }
    if let Some(ver) = record.get("schema_ver") {
        match ver.as_i64() {
            Some(v) if v == FIXTURE.version => {}
            Some(v) => {
                return Err(ProjectError::Unknown {
                    seq,
                    kind: format!("schema_ver:{v}"),
                });
            }
            None => {
                return Err(ProjectError::Field {
                    seq,
                    name: "schema_ver",
                });
            }
        }
    }
    let text = |name: &'static str| -> Result<SqliteValue, ProjectError> {
        let value = record.get(name).and_then(JsonValue::as_str);
        value
            .map(Into::into)
            .ok_or(ProjectError::Field { seq, name })
    };
    let at = SqliteValue::Integer(seq);
    let changes = match record.get("kind").and_then(JsonValue::as_str) {
        Some("principal.upsert") => vec![
            Change {
                sql: "UPDATE principals SET valid_to_seq = ?1 WHERE id = ?2 AND valid_to_seq IS NULL",
                params: vec![at.clone(), text("id")?],
                one: false,
            },
            Change {
                sql: "INSERT INTO principals (id, kind, name, state, valid_from_seq, valid_to_seq) \
                      VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                params: vec![
                    text("id")?,
                    text("pkind")?,
                    text("name")?,
                    text("state")?,
                    at,
                ],
                one: false,
            },
        ],
        Some("lease.grant") => {
            let token = record.get("fence_token").and_then(JsonValue::as_i64);
            let name = "fence_token";
            let token = token.ok_or(ProjectError::Field { seq, name })?;
            vec![
                Change {
                    sql: "UPDATE leases SET valid_to_seq = ?1 WHERE id = ?2 AND valid_to_seq IS NULL",
                    params: vec![at.clone(), text("id")?],
                    one: false,
                },
                Change {
                    sql: "INSERT INTO leases \
                          (id, path, holder, fence_token, state, valid_from_seq, valid_to_seq) \
                          VALUES (?1, ?2, ?3, ?4, 'active', ?5, NULL)",
                    params: vec![
                        text("id")?,
                        text("path")?,
                        text("holder")?,
                        token.into(),
                        at,
                    ],
                    one: false,
                },
            ]
        }
        Some("lease.revoke") => vec![Change {
            sql: "UPDATE leases SET state = 'revoked', valid_to_seq = ?1 \
                  WHERE id = ?2 AND valid_to_seq IS NULL",
            params: vec![at, text("id")?],
            one: false,
        }],
        Some(kind) => {
            let kind = kind.to_owned();
            return Err(ProjectError::Unknown { seq, kind });
        }
        None => return Err(ProjectError::Field { seq, name: "kind" }),
    };
    let before = last.chain.trim_start_matches("sha256:");
    let hashed = format!("FOS-STA02-W1\0{before}\0{}", record.to_canonical_string());
    let chain = format!("sha256:{}", hex(&sha256(hashed.as_bytes())));
    let cut = Cut { seq, chain };
    Ok(Step { cut, changes })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use hosted_plane::json::parse_json;

    /// The records that `scripts/check_sta02.py` freezes.
    pub(crate) fn records() -> Vec<JsonValue> {
        let text = r#"[
          {"seq":1,"kind":"principal.upsert","id":"p-alpha","pkind":"agent","name":"alpha","state":"active"},
          {"seq":2,"kind":"principal.upsert","id":"p-beta","pkind":"agent","name":"beta","state":"active"},
          {"seq":3,"kind":"lease.grant","id":"l-1","path":"crates/sched/src/lib.rs","holder":"p-alpha","fence_token":1},
          {"seq":4,"kind":"lease.revoke","id":"l-1"},
          {"seq":5,"kind":"lease.grant","id":"l-2","path":"crates/sched/src/lib.rs","holder":"p-beta","fence_token":2}
        ]"#;
        parse_json(text).unwrap().as_array().unwrap().to_vec()
    }

    #[test]
    fn a_missing_record_stops_the_projector() {
        let mut records = records();
        records.remove(2);
        let error = project(&FIXTURE.start(), &records).unwrap_err();
        assert_eq!(
            error,
            ProjectError::OutOfOrder {
                wanted: 3,
                got: Some(4)
            }
        );
    }

    #[test]
    fn an_unknown_kind_and_an_unusable_field_stop_the_projector() {
        let one = |text: &str| project(&FIXTURE.start(), &[parse_json(text).unwrap()]).unwrap_err();
        let kind = "lease.lend".to_owned();
        assert_eq!(
            one(r#"{"seq":1,"kind":"lease.lend","id":"l-1","optional":true}"#),
            ProjectError::Unknown { seq: 1, kind }
        );
        assert_eq!(
            one(r#"{"seq":1,"kind":"lease.revoke","id":7}"#),
            ProjectError::Field { seq: 1, name: "id" }
        );
        assert_eq!(
            one(
                r#"{"seq":1,"schema_ver":2,"optional_hint":true,"kind":"lease.revoke","id":"l-1"}"#
            ),
            ProjectError::Unknown {
                seq: 1,
                kind: "schema_ver:2".to_owned(),
            }
        );
        let at_max = Cut {
            seq: i64::MAX,
            chain: FIXTURE.genesis.to_owned(),
        };
        let after_max = parse_json(r#"{"seq":0,"kind":"lease.revoke","id":"l-1"}"#).unwrap();
        assert_eq!(
            project(&at_max, &[after_max]).unwrap_err(),
            ProjectError::SequenceOverflow { last: i64::MAX }
        );
    }

    #[test]
    fn the_chain_covers_every_byte_of_every_record() {
        let head = |records: &[JsonValue]| {
            project(&FIXTURE.start(), records)
                .unwrap()
                .pop()
                .unwrap()
                .cut
        };
        let mut other = records();
        let JsonValue::Object(fields) = &mut other[0] else {
            panic!("a record is an object")
        };
        fields.insert("name".into(), JsonValue::Str("alphb".into()));
        assert_ne!(head(&records()), head(&other));
    }
}
