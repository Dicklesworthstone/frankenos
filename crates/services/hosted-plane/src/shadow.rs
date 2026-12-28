//! `HST.04`: compare the plane's leases with the file reservations that the
//! existing mail service gave out (`fos-lfrzt.1`).
//!
//! `record` reads the service's archive and the session transcripts, and writes
//! a recording into a private profile. It opens the sources for reading only.
//! `compare` replays recordings into planes of its own and compares each answer.
//! `judge` says whether that is enough. `daily` does all of it beside the live
//! service, one day after the other (`fos-lfrzt.2`).
//!
//! The archive holds every grant and its end, but no refusal. Refusals and
//! renewals are only in the transcripts of the programs that asked.

use crate::atlas::workspace_path;
use crate::bus::HostedState;
use crate::durable;
use crate::json::{JsonValue, parse_json};
use crate::reply;
use crate::witness::{PlaneError, ProfileJail, now_ms};
use crate::workflow::{RegularReadError, WorkspaceLock, open_regular_file, workspace_init};
use depotd::blake3_hex;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, UNIX_EPOCH};

const FORMAT: &str = "fos-shadow-leases-1";
const DAY_MS: u64 = 86_400_000;
/// An answer can reach its transcript a little after the window closes.
const SETTLE_MS: u64 = 600_000;

// The stopping rule. It was fixed before the first live run.

/// The rate of disagreement that a run has to rule out: one in a thousand.
pub const LIMIT: f64 = 0.001;
/// Stop when the evidence against a rate of `LIMIT` or more reaches this. If the
/// rate is that high, it happens in at most 1 of 20 runs, however often we look.
pub const STOP_AT: f64 = 20.0;
pub const DAYS: usize = 14;
/// Parts of the stake that are bet on "the next one agrees". Large ones finish
/// soon when nothing disagrees, small ones survive a disagreement.
const BETS: [f64; 5] = [1.0, 0.75, 0.5, 0.25, 0.1];

/// Log of the average stake across `BETS`, computed via log-sum-exp so very
/// large counts never multiply `inf * 0.0 = NaN`.
fn log_evidence(operations: u64, disagreed: u64, limit: f64) -> f64 {
    let agreed = operations.saturating_sub(disagreed);
    let logs = BETS.map(|bet| {
        let grow = if agreed == 0 {
            0.0
        } else {
            (bet * limit).ln_1p() * agreed as f64
        };
        let drop = if disagreed == 0 {
            0.0
        } else {
            let kept = 1.0 - bet + bet * limit;
            if kept <= 0.0 {
                f64::NEG_INFINITY
            } else {
                kept.ln() * disagreed as f64
            }
        };
        grow + drop
    });
    let max = logs.into_iter().fold(f64::NEG_INFINITY, f64::max);
    if !max.is_finite() {
        return max;
    }
    let sum: f64 = logs.into_iter().map(|x| (x - max).exp()).sum();
    max + sum.ln() - (BETS.len() as f64).ln()
}

/// The stake after these results, averaged over the bets. It starts at 1, and if
/// the true rate is `limit` or more it does not grow on average.
pub fn evidence(operations: u64, disagreed: u64, limit: f64) -> f64 {
    log_evidence(operations, disagreed, limit).exp()
}

/// The lowest rate that these results rule out by the same rule.
pub fn rate_below(operations: u64, disagreed: u64) -> f64 {
    let target = STOP_AT.ln();
    let (mut low, mut high) = (0.0, 1.0);
    for _ in 0..60 {
        let middle = (low + high) / 2.0;
        if log_evidence(operations, disagreed, middle) >= target {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Day {
    pub compared: u64,
    pub disagreed: u64,
    /// How much of the day no recording covers.
    pub gap_ms: u64,
}

impl Day {
    fn counts(&self) -> bool {
        self.gap_ms == 0 && self.compared > 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Agreement,
    NotYet,
    DidNotRun,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agreement => "agreement",
            Self::NotYet => "not_yet",
            Self::DidNotRun => "did_not_run",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Judgement {
    pub verdict: Verdict,
    pub operations: u64,
    pub disagreed: u64,
    pub days_counted: usize,
    /// Days with a gap or without operations, from 1.
    pub days_left_out: Vec<usize>,
    pub evidence: f64,
    pub rate_below: f64,
}

/// A day with a gap or without operations does not count, and its operations do
/// not either. Its disagreements do.
pub fn judge(days: &[Day]) -> Judgement {
    let counted = || days.iter().filter(|day| day.counts());
    let disagreed = days.iter().map(|day| day.disagreed).sum();
    let agreed: u64 = counted()
        .map(|day| day.compared.saturating_sub(day.disagreed))
        .sum();
    let operations = agreed + disagreed;
    let log_ev = log_evidence(operations, disagreed, LIMIT);
    let evidence = log_ev.exp();
    let days_counted = counted().count();
    let ran = days.iter().any(|day| day.compared + day.disagreed > 0);
    let verdict = if !ran {
        Verdict::DidNotRun
    } else if log_ev >= STOP_AT.ln() && days_counted >= DAYS {
        Verdict::Agreement
    } else {
        Verdict::NotYet
    };
    let left_out = days.iter().enumerate().filter(|(_, day)| !day.counts());
    Judgement {
        verdict,
        operations,
        disagreed,
        days_counted,
        days_left_out: left_out.map(|(at, _)| at + 1).collect(),
        evidence,
        rate_below: rate_below(operations, disagreed),
    }
}

// Recordings.

/// Who holds or wants a reservation, and its pattern as the service wrote it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Claim {
    pub agent: String,
    pub pattern: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Grant {
        id: i64,
        claim: Claim,
        exclusive: bool,
        end_ms: u64,
    },
    Refusal {
        claim: Claim,
        exclusive: bool,
        ttl_ms: u64,
        holders: Vec<Claim>,
    },
    Renewal {
        id: i64,
        end_ms: u64,
    },
    Release {
        id: i64,
        /// Somebody else than its holder ended it.
        forced: bool,
    },
    /// An event whose order relative to its paired event cannot be told from the record.
    OrderUnknown {
        id: i64,
        claim: Claim,
        end_ms: Option<u64>,
    },
}

impl Event {
    fn name(&self) -> &'static str {
        match self {
            Self::Grant { .. } => "grant",
            Self::Refusal { .. } => "refusal",
            Self::Renewal { .. } => "renewal",
            Self::Release { .. } => "release",
            Self::OrderUnknown { .. } => "order_unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Before the start of the recording for a reservation that was already held.
    pub at_ms: u64,
    pub project: String,
    pub event: Event,
}

/// What the service did from `from_ms` until just before `until_ms`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recording {
    pub from_ms: u64,
    pub until_ms: u64,
    pub rows: Vec<Row>,
    /// What was read, and what could not be.
    pub coverage: BTreeMap<String, u64>,
}

fn int(value: u64) -> JsonValue {
    JsonValue::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

fn counts_json(counts: &BTreeMap<String, u64>) -> JsonValue {
    JsonValue::Object(counts.iter().map(|(k, v)| (k.clone(), int(*v))).collect())
}

fn claim_json(claim: &Claim) -> JsonValue {
    JsonValue::obj(vec![
        ("agent", JsonValue::str_val(&claim.agent)),
        ("pattern", JsonValue::str_val(&claim.pattern)),
    ])
}

fn read_claim(value: &JsonValue) -> Option<Claim> {
    Some(Claim {
        agent: value.get("agent")?.as_str()?.to_owned(),
        pattern: value.get("pattern")?.as_str()?.to_owned(),
    })
}

impl Row {
    fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("at_ms", int(self.at_ms)),
            ("project", JsonValue::str_val(&self.project)),
            ("event", JsonValue::str_val(self.event.name())),
        ];
        match &self.event {
            Event::Grant {
                id,
                claim,
                exclusive,
                end_ms,
            } => fields.extend([
                ("id", JsonValue::Int(*id)),
                ("claim", claim_json(claim)),
                ("exclusive", JsonValue::Bool(*exclusive)),
                ("end_ms", int(*end_ms)),
            ]),
            Event::Refusal {
                claim,
                exclusive,
                ttl_ms,
                holders,
            } => fields.extend([
                ("claim", claim_json(claim)),
                ("exclusive", JsonValue::Bool(*exclusive)),
                ("ttl_ms", int(*ttl_ms)),
                (
                    "holders",
                    JsonValue::Array(holders.iter().map(claim_json).collect()),
                ),
            ]),
            Event::Renewal { id, end_ms } => {
                fields.extend([("id", JsonValue::Int(*id)), ("end_ms", int(*end_ms))]);
            }
            Event::Release { id, forced } => fields.extend([
                ("id", JsonValue::Int(*id)),
                ("forced", JsonValue::Bool(*forced)),
            ]),
            Event::OrderUnknown { id, claim, end_ms } => {
                fields.extend([("id", JsonValue::Int(*id)), ("claim", claim_json(claim))]);
                if let Some(end_ms) = end_ms {
                    fields.push(("end_ms", int(*end_ms)));
                }
            }
        }
        JsonValue::obj(fields)
    }

    fn from_json(row: &JsonValue) -> Option<Self> {
        let number = |key| row.get(key).and_then(JsonValue::as_u64);
        let flag = |key| row.get(key).and_then(JsonValue::as_bool);
        let id = || row.get("id").and_then(JsonValue::as_i64);
        let claim = || row.get("claim").and_then(read_claim);
        let event = match row.get("event")?.as_str()? {
            "grant" => Event::Grant {
                id: id()?,
                claim: claim()?,
                exclusive: flag("exclusive")?,
                end_ms: number("end_ms")?,
            },
            "refusal" => Event::Refusal {
                claim: claim()?,
                exclusive: flag("exclusive")?,
                ttl_ms: number("ttl_ms")?,
                holders: (row.get("holders")?.as_array()?.iter())
                    .map(read_claim)
                    .collect::<Option<_>>()?,
            },
            "renewal" => Event::Renewal {
                id: id()?,
                end_ms: number("end_ms")?,
            },
            "release" => Event::Release {
                id: id()?,
                forced: flag("forced")?,
            },
            "order_unknown" => Event::OrderUnknown {
                id: id()?,
                claim: claim()?,
                end_ms: number("end_ms"),
            },
            _ => return None,
        };
        Some(Self {
            at_ms: number("at_ms")?,
            project: row.get("project")?.as_str()?.to_owned(),
            event,
        })
    }
}

impl Recording {
    /// The first line says what the file covers. Each other line is one event.
    pub fn to_text(&self) -> String {
        let head = JsonValue::obj(vec![
            ("format", JsonValue::str_val(FORMAT)),
            ("from_ms", int(self.from_ms)),
            ("until_ms", int(self.until_ms)),
            ("rows", int(self.rows.len() as u64)),
            ("coverage", counts_json(&self.coverage)),
        ]);
        let lines = std::iter::once(head).chain(self.rows.iter().map(Row::to_json));
        lines.map(|l| l.to_canonical_string() + "\n").collect()
    }

    pub fn from_text(text: &str) -> Result<Self, PlaneError> {
        let bad = |line: usize| PlaneError::InvalidInput(format!("recording line {line}"));
        let mut lines = text.lines().enumerate();
        let head = lines.next().and_then(|(_, line)| parse_json(line).ok());
        let head = head.ok_or_else(|| bad(1))?;
        let number = |key| head.get(key).and_then(JsonValue::as_u64);
        let (Some(from_ms), Some(until_ms), Some(count), Some(coverage), Some(FORMAT)) = (
            number("from_ms"),
            number("until_ms"),
            number("rows"),
            head.get("coverage").and_then(JsonValue::as_object),
            head.get("format").and_then(JsonValue::as_str),
        ) else {
            return Err(bad(1));
        };
        let mut rows = Vec::new();
        for (at, line) in lines {
            let row = parse_json(line).ok().and_then(|row| Row::from_json(&row));
            rows.push(row.ok_or_else(|| bad(at + 1))?);
        }
        // A file that was cut short must not look like a quiet day.
        let in_order = rows.is_sorted_by_key(|row| row.at_ms);
        let inside = rows.last().is_none_or(|row| row.at_ms < until_ms);
        if rows.len() as u64 != count || from_ms >= until_ms || !in_order || !inside {
            return Err(PlaneError::InvalidInput("incomplete recording".into()));
        }
        let coverage = coverage.iter();
        let coverage = coverage.filter_map(|(k, v)| Some((k.clone(), v.as_u64()?)));
        Ok(Self {
            from_ms,
            until_ms,
            rows,
            coverage: coverage.collect(),
        })
    }
}

// Reading what the service and its callers left behind.

/// Microseconds since 1970 of a UTC time such as `2026-12-22T04:16:18.268327Z`.
pub(crate) fn micros(text: &str) -> Option<u64> {
    let parse_fixed = |part: &str, width: usize| -> Option<i64> {
        (part.len() == width && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse().ok())
            .flatten()
    };
    let (date, time) = text.split_once('T')?;
    let time = time.strip_suffix('Z').or(time.strip_suffix("+00:00"))?;
    let (clock, part) = time.split_once('.').unwrap_or((time, "0"));
    let mut d = date.split('-');
    let (year, month, day) = (
        parse_fixed(d.next()?, 4)?,
        parse_fixed(d.next()?, 2)?,
        parse_fixed(d.next()?, 2)?,
    );
    if d.next().is_some() {
        return None;
    }
    let mut c = clock.split(':');
    let (hour, minute, second) = (
        parse_fixed(c.next()?, 2)?,
        parse_fixed(c.next()?, 2)?,
        parse_fixed(c.next()?, 2)?,
    );
    if c.next().is_some() {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    let in_range = (1970..10_000).contains(&year)
        && (1..=max_day).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..=60).contains(&second);
    if !in_range || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Years start in March, so the leap day is the last one.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day;
    let seconds = ((days - 719_469) * 24 + hour) * 3600 + minute * 60 + second;
    let part = part.bytes().chain(std::iter::repeat(b'0')).take(6);
    let part = part.fold(0, |sum, digit| sum * 10 + i64::from(digit - b'0'));
    u64::try_from(seconds * 1_000_000 + part).ok()
}

/// The plane's JSON has no decimals, and transcripts do. Nothing here needs one,
/// so each becomes null.
pub(crate) fn parse_foreign(text: &str) -> Option<JsonValue> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(|c: char| c == '"' || c == '-' || c.is_ascii_digit()) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = if rest.starts_with('"') {
            let mut escaped = false;
            let close = rest.bytes().skip(1).position(|b| {
                let closes = b == b'"' && !escaped;
                escaped = b == b'\\' && !escaped;
                closes
            });
            close? + 2
        } else {
            let number = |c: char| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E');
            rest.find(|c: char| !number(c)).unwrap_or(rest.len())
        };
        let (token, after) = rest.split_at(end);
        let whole = token.starts_with('"') || (token != "-0" && token.parse::<i64>().is_ok());
        out.push_str(if whole { token } else { "null" });
        rest = after;
    }
    out.push_str(rest);
    parse_json(&out).ok()
}

/// Names and paths leave the sources only as keyed hashes. Equal ones stay
/// equal, and a pattern keeps its shape.
struct Redactor(String);

impl Redactor {
    fn name(&self, kind: char, text: &str) -> String {
        let hash = blake3_hex(format!("{}\0{text}", self.0).as_bytes());
        format!("{kind}{}", &hash[7..23])
    }

    fn claim(&self, project: &str, agent: &str, pattern: &str) -> Claim {
        let inside = pattern.strip_prefix(project);
        let inside = inside.and_then(|rest| rest.strip_prefix('/'));
        let parts = inside.unwrap_or(pattern).split('/').map(|part| match part {
            "" | "." | ".." | "*" | "**" => part.to_owned(),
            _ if part.contains(GLOB) => self.name('g', part) + "*",
            _ => self.name('f', part),
        });
        Claim {
            agent: self.name('a', agent),
            pattern: parts.collect::<Vec<_>>().join("/"),
        }
    }
}

const GLOB: [char; 4] = ['*', '?', '[', '{'];

/// One reservation, from its file in the archive. Times are in microseconds.
struct Reservation {
    from: u64,
    /// As the file has it: after the last renewal.
    end: u64,
    released: Option<u64>,
    claim: Claim,
    exclusive: bool,
}

impl Reservation {
    fn over(&self) -> u64 {
        self.released.map_or(self.end, |at| at.min(self.end))
    }
}

type Key = (String, i64);

/// A refused path, and when the caller asked and had its answer.
struct Refused {
    asked: u64,
    answered: u64,
    project: String,
    claim: Claim,
    exclusive: bool,
    ttl_ms: u64,
    holders: Vec<Claim>,
}

/// The calls that take, extend or break a reservation. The archive has the rest.
const TAKES: [&str; 3] = [
    "file_reservation_paths",
    "macro_start_session",
    "macro_file_reservation_cycle",
];
const RENEWS: &str = "renew_file_reservations";
const FORCES: &str = "force_release_file_reservation";

/// When it was asked, which call, and with what.
type Asked = (u64, String, JsonValue);

/// What the transcripts say about reservations.
#[derive(Default)]
struct Heard {
    calls: BTreeSet<String>,
    refused: Vec<Refused>,
    /// The end that the caller was told with the grant.
    granted: BTreeMap<Key, u64>,
    /// When the caller asked, the end before and the end after.
    renewed: BTreeMap<Key, Vec<(u64, u64, u64)>>,
    forced: BTreeSet<Key>,
}

/// Asked again and again during the work. An error ends it.
type GoOn<'a> = &'a dyn Fn() -> Result<(), PlaneError>;

struct Sources {
    redact: Redactor,
    coverage: BTreeMap<String, u64>,
    heard: Heard,
}

fn io(path: &Path, e: &std::io::Error) -> PlaneError {
    PlaneError::Io(format!("read {}: {e}", path.display()))
}

/// The files below `dir` that changed at or after `since_ms`, in a fixed order.
/// Links are not followed. An entry with a matching name that is no plain file is
/// found too, so that it is refused and counted when it is opened.
fn files_below(
    dir: &Path,
    since_ms: u64,
    wanted: &dyn Fn(&str) -> bool,
    found: &mut Vec<PathBuf>,
) -> Result<(), PlaneError> {
    let entries = fs::read_dir(dir).map_err(|e| io(dir, &e))?;
    let mut entries = (entries.collect::<Result<Vec<_>, _>>()).map_err(|e| io(dir, &e))?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| io(&path, &e))?;
        if kind.is_dir() {
            files_below(&path, since_ms, wanted, found)?;
        } else if wanted(&entry.file_name().to_string_lossy()) {
            if kind.is_file() {
                // One that is gone by now is found to be missing when it is opened.
                let changed = entry.metadata().and_then(|meta| meta.modified());
                let since = UNIX_EPOCH + Duration::from_millis(since_ms);
                if changed.map_or(true, |changed| changed >= since) {
                    found.push(path);
                }
            } else {
                found.push(path);
            }
        }
    }
    Ok(())
}

/// Exact reservation archive file names: `id-<digits>.json` only.
fn is_archive_reservation_file(name: &str) -> bool {
    name.strip_prefix("id-")
        .and_then(|rest| rest.strip_suffix(".json"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

impl Sources {
    fn count(&mut self, what: &str, by: u64) {
        *self.coverage.entry(what.to_owned()).or_insert(0) += by;
    }

    /// Every reservation file holds one reservation, with its last known end.
    fn read_archive(
        &mut self,
        archive: &Path,
        since_ms: u64,
        go_on: GoOn<'_>,
    ) -> Result<BTreeMap<Key, Reservation>, PlaneError> {
        let mut files = Vec::new();
        let wanted = is_archive_reservation_file;
        files_below(&archive.join("projects"), since_ms, &wanted, &mut files)?;
        let mut held = BTreeMap::new();
        for path in files {
            go_on()?;
            let mut text = String::new();
            let file = match open_regular_file(&path) {
                Ok((mut file, _)) => file.read_to_string(&mut text).ok(),
                Err(RegularReadError::NotRegular(_)) => {
                    self.count("archive_non_regular", 1);
                    None
                }
                Err(RegularReadError::Io(_)) => None,
            };
            let row = file.and_then(|_| parse_foreign(&text));
            match row.and_then(|row| self.reservation(&row)) {
                Some((key, reservation)) => {
                    self.count("archive_reservations", 1);
                    if held.insert(key, reservation).is_some() {
                        self.count("archive_ids_used_twice", 1);
                    }
                }
                None => self.count("archive_files_unread", 1),
            }
        }
        Ok(held)
    }

    fn reservation(&self, row: &JsonValue) -> Option<(Key, Reservation)> {
        let text = |key| row.get(key).and_then(JsonValue::as_str);
        let project = text("project")?;
        let reservation = Reservation {
            from: micros(text("created_ts")?)?,
            end: micros(text("expires_ts")?)?,
            released: match row.get("released_ts") {
                None | Some(JsonValue::Null) => None,
                Some(at) => Some(micros(at.as_str()?)?),
            },
            claim: (self.redact).claim(project, text("agent")?, text("path_pattern")?),
            exclusive: row.get("exclusive")?.as_bool()?,
        };
        let key = (project.to_owned(), row.get("id")?.as_i64()?);
        Some((key, reservation))
    }

    /// A session of Claude Code or Codex, one JSON row in each line.
    fn read_transcript(&mut self, path: &Path, go_on: GoOn<'_>) -> Result<(), PlaneError> {
        let file = match open_regular_file(path) {
            Ok((file, _)) => file,
            Err(RegularReadError::NotRegular(_)) => {
                self.count("transcripts_non_regular", 1);
                self.count("transcripts_unread", 1);
                return Ok(());
            }
            Err(RegularReadError::Io(_)) => {
                self.count("transcripts_unread", 1);
                return Ok(());
            }
        };
        let mut lines = BufReader::new(file);
        let mut raw = Vec::new();
        let mut asked: BTreeMap<String, Asked> = BTreeMap::new();
        loop {
            go_on()?;
            raw.clear();
            if lines
                .read_until(b'\n', &mut raw)
                .map_err(|e| io(path, &e))?
                == 0
            {
                return Ok(());
            }
            let Ok(line) = std::str::from_utf8(&raw) else {
                self.count("transcript_rows_unread", 1);
                continue;
            };
            let about = line.contains("file_reservation");
            let call = about && (line.contains("tool_use") || line.contains("item_completed"));
            let answer = !asked.is_empty() && line.contains("tool_use_id");
            if !call && !answer {
                continue;
            }
            match parse_foreign(line) {
                Some(row) => self.read_row(&row, &mut asked),
                None => self.count("transcript_rows_unread", 1),
            }
        }
    }

    fn read_row(&mut self, row: &JsonValue, asked: &mut BTreeMap<String, Asked>) {
        let text = |value: &JsonValue, key: &str| Some(value.get(key)?.as_str()?.to_owned());
        let wanted = |tool: &str| TAKES.contains(&tool) || tool == RENEWS || tool == FORCES;
        // Codex: the call and its answer are one item.
        if let Some(payload) = row.get("payload") {
            let (Some(item), Some("item_completed")) = (
                payload.get("item"),
                payload.get("type").and_then(JsonValue::as_str),
            ) else {
                return;
            };
            let time = |key| payload.get(key).and_then(JsonValue::as_u64);
            if let (Some(tool), Some(id), Some(args), Some(from), Some(until)) = (
                text(item, "tool"),
                text(item, "id"),
                item.get("arguments"),
                time("started_at_ms"),
                time("completed_at_ms"),
            ) && wanted(&tool)
            {
                let answer = item.get("result").and_then(|result| result.get("content"));
                let call = (from * 1000, tool, args.clone());
                // Both ends are cut to milliseconds.
                self.hear(&id, &call, until * 1000 + 999, answer);
            }
            return;
        }
        // Claude Code: two rows. Copies of a row have no time.
        let Some(at) = text(row, "timestamp").and_then(|at| micros(&at)) else {
            return;
        };
        let message = row
            .get("message")
            .and_then(|message| message.get("content"));
        for part in message.and_then(JsonValue::as_array).unwrap_or(&[]) {
            if let (Some(name), Some(id), Some(args)) =
                (text(part, "name"), text(part, "id"), part.get("input"))
            {
                let tool = name.rsplit("__").next().unwrap_or(&name);
                if wanted(tool) {
                    asked.insert(id, (at, tool.to_owned(), args.clone()));
                }
            } else if let Some(id) = text(part, "tool_use_id")
                && let Some(call) = asked.remove(&id)
            {
                self.hear(&id, &call, at + 999, part.get("content"));
            }
        }
    }

    /// One call and its answer. A session that was continued holds it again.
    fn hear(&mut self, id: &str, call: &Asked, answered: u64, answer: Option<&JsonValue>) {
        if self.heard.calls.insert(id.to_owned()) {
            self.count("calls_read", 1);
            if self.answer(call, answered, answer).is_none() {
                self.count("answers_unread", 1);
            }
        }
    }

    fn answer(
        &mut self,
        (asked, tool, args): &Asked,
        answered: u64,
        answer: Option<&JsonValue>,
    ) -> Option<()> {
        let asked = *asked;
        let project = args
            .get("project_key")
            .or(args.get("human_key"))?
            .as_str()?;
        let key = |id: &JsonValue| Some((project.to_owned(), id.as_i64()?));
        let body = match answer? {
            JsonValue::Str(text) => text.clone(),
            JsonValue::Array(parts) => {
                let texts = parts.iter().filter_map(|part| part.get("text")?.as_str());
                texts.collect()
            }
            _ => return None,
        };
        let mut body = parse_foreign(&body)?;
        if let Some(inner) = body
            .get("result")
            .filter(|inner| inner.as_object().is_some())
        {
            body = inner.clone();
        }
        if body
            .get("error")
            .is_some_and(|error| *error != JsonValue::Null)
        {
            self.count("calls_with_an_error", 1);
            return Some(());
        }
        if tool == RENEWS {
            for row in body.get("file_reservations")?.as_array()? {
                let end = |key| micros(row.get(key)?.as_str()?);
                let ends = (asked, end("old_expires_ts")?, end("new_expires_ts")?);
                let renewed = self.heard.renewed.entry(key(row.get("id")?)?);
                renewed.or_default().push(ends);
            }
            return Some(());
        }
        if tool == FORCES {
            let id = args.get("file_reservation_id")?;
            self.heard.forced.insert(key(id)?);
            return Some(());
        }
        // A macro can choose the name, and answers with more or without any.
        let chosen = body.get("agent").and_then(|agent| agent.get("name"));
        let agent = args.get("agent_name").or(chosen).cloned();
        if let Some(inner) = body.get("file_reservations") {
            body = inner.clone();
        }
        if body == JsonValue::Null {
            return Some(());
        }
        for row in body.get("granted")?.as_array()? {
            let end = micros(row.get("expires_ts")?.as_str()?)?;
            self.heard.granted.insert(key(row.get("id")?)?, end);
        }
        // Defaults of the service, for a caller that left them out.
        let exclusive = args.get("exclusive").and_then(JsonValue::as_bool);
        let ttl = ["ttl_seconds", "file_reservation_ttl_seconds"].map(|key| args.get(key));
        let ttl = ttl.into_iter().flatten().find_map(JsonValue::as_u64);
        for row in body.get("conflicts")?.as_array()? {
            let mut holders = Vec::new();
            for holder in row.get("holders")?.as_array()? {
                let field = |key| holder.get(key).and_then(JsonValue::as_str);
                let (holder, pattern) = (field("agent")?, field("path_pattern")?);
                holders.push(self.redact.claim(project, holder, pattern));
            }
            let path = row.get("path")?.as_str()?;
            self.heard.refused.push(Refused {
                asked,
                answered,
                project: project.to_owned(),
                claim: self.redact.claim(project, agent.as_ref()?.as_str()?, path),
                exclusive: exclusive.unwrap_or(true),
                ttl_ms: ttl.unwrap_or(3600).saturating_mul(1000),
                holders,
            });
        }
        Some(())
    }

    /// Put both sources into one order of events, by the service's own times.
    fn events(&mut self, held: &BTreeMap<Key, Reservation>, from: u64, until: u64) -> Vec<Row> {
        // Order at the exact same microsecond:
        //   tier 0: release of a lease granted earlier (frees the path first)
        //   tier 1: renewal / order_unknown of a lease granted earlier
        //   tier 2: same-microsecond grant + renewals + release of one lease, kept contiguous
        //   tier 3: surviving grant (+ any same-us renewal)
        //   tier 4: refusal
        let mut events: Vec<(u64, u8, i64, u32, usize, Row)> = Vec::new();
        let mut seq = 0usize;
        let mut add = |at: u64, tier: u8, lease_id: i64, step: u32, project: &str, event: Event| {
            let project = project.to_owned();
            let at_ms = at / 1000;
            let order_seq = seq;
            seq += 1;
            events.push((
                at,
                tier,
                lease_id,
                step,
                order_seq,
                Row {
                    at_ms,
                    project,
                    event,
                },
            ));
        };
        let mut counts = [0; 5];
        for (key, lease) in held {
            let (project, id) = (key.0.as_str(), key.1);
            // Reversed archive timestamps (`released_ts < created_ts`): the record
            // contradicts causality and cannot tell the order of this grant/release pair.
            if let Some(rel) = lease.released.filter(|rel| *rel < lease.from) {
                let span_start = rel.min(lease.from);
                let span_end = lease.end.max(lease.from);
                if span_start >= until || span_end <= from {
                    continue;
                }
                let told = self.heard.granted.get(key);
                if lease.from >= from {
                    counts[0] += 1;
                    counts[1] += u64::from(told.is_none());
                }
                let first_at = rel.max(from);
                let second_at = lease.from.max(first_at);
                add(
                    first_at,
                    1,
                    id,
                    0,
                    project,
                    Event::OrderUnknown {
                        id,
                        claim: lease.claim.clone(),
                        end_ms: None,
                    },
                );
                add(
                    second_at,
                    1,
                    id,
                    1,
                    project,
                    Event::OrderUnknown {
                        id,
                        claim: lease.claim.clone(),
                        end_ms: None,
                    },
                );
                continue;
            }
            if lease.from >= until || lease.over() <= from {
                continue;
            }
            let mut renewed = self.heard.renewed.get(key).cloned().unwrap_or_default();
            // Order renewals by the service's own `old_expires_ts -> new_expires_ts` chain
            // rather than the caller's transcript clock.
            renewed.sort_unstable_by_key(|&(asked, old, new)| (old, new, asked));
            let told = self.heard.granted.get(key);
            if lease.from >= from {
                counts[0] += 1;
                counts[1] += u64::from(told.is_none());
            }
            let mut ambiguous = vec![false; renewed.len()];
            for (i, &(_, old, new)) in renewed.iter().enumerate() {
                if old >= new {
                    ambiguous[i] = true;
                }
            }
            for i in 0..renewed.len().saturating_sub(1) {
                let (_, prev_old, prev_new) = renewed[i];
                let (_, next_old, _) = renewed[i + 1];
                if prev_old == next_old || prev_new > next_old {
                    ambiguous[i] = true;
                    ambiguous[i + 1] = true;
                }
            }
            if let (Some(&grant_end), Some(&(_, first_old, _))) = (told, renewed.first())
                && first_old < grant_end
            {
                ambiguous[0] = true;
            }

            // The end at first, then after each renewal that a transcript has.
            let first = told.copied().or(renewed.first().map(|r| r.1));
            let mut grant_end = first.unwrap_or(lease.end);
            if let Some(last) = renewed.last_mut() {
                if last.2 != lease.end {
                    counts[2] += 1;
                    last.2 = lease.end;
                }
            } else if grant_end != lease.end {
                counts[2] += 1;
                grant_end = lease.end;
            }

            let released_at = lease.released.filter(|at| *at < lease.end);
            let same_us_release = released_at == Some(lease.from);
            let grant = Event::Grant {
                id,
                claim: lease.claim.clone(),
                exclusive: lease.exclusive,
                end_ms: grant_end / 1000,
            };
            let grant_tier = if same_us_release { 2 } else { 3 };
            add(lease.from, grant_tier, id, 0, project, grant);

            let mut prev_at = lease.from;
            for (i, &(asked, old_end, new_end)) in renewed.iter().enumerate() {
                // The recorded service (`mcp-agent-mail`) renews only what is not
                // released and has `expires_ts > now` in microseconds, and it acts
                // after it was asked. So a renewal asked for after the release, or
                // after the millisecond of the old end, contradicts the record or
                // shows a real difference. Neither may count as an agreement.
                let too_late = asked / 1000 > old_end / 1000
                    || released_at.is_some_and(|released| asked > released);
                // The plane counts milliseconds. A renewal in the millisecond of the
                // old end goes one millisecond back, as refusals do. One that came
                // too late gives the lease up while both sides still have it.
                let latest_live = old_end.saturating_sub(1000);
                let ceiling = released_at.map_or(latest_live, |rel| latest_live.min(rel));
                let mut at = asked.max(prev_at);
                if at / 1000 >= old_end / 1000 || released_at.is_some_and(|rel| at > rel) {
                    at = ceiling.max(prev_at);
                }
                let step = u32::try_from(i).unwrap_or(u32::MAX - 2) + 1;
                let tier = if same_us_release && at == lease.from {
                    2
                } else if at == lease.from {
                    3
                } else if released_at == Some(at) {
                    // In the release's microsecond, `(lease_id, step)` sorts it
                    // strictly before the release.
                    0
                } else {
                    1
                };
                let end_ms = new_end / 1000;
                let event = if ambiguous[i] || too_late {
                    Event::OrderUnknown {
                        id,
                        claim: lease.claim.clone(),
                        end_ms: Some(end_ms),
                    }
                } else {
                    Event::Renewal { id, end_ms }
                };
                add(at, tier, id, step, project, event);
                prev_at = at;
            }
            if let Some(at) = released_at {
                let forced = self.heard.forced.contains(key);
                let rel_at = at.max(prev_at);
                let rel_tier = if same_us_release && rel_at == lease.from {
                    2
                } else if rel_at == lease.from {
                    3
                } else {
                    0
                };
                add(
                    rel_at,
                    rel_tier,
                    id,
                    u32::MAX,
                    project,
                    Event::Release { id, forced },
                );
            }
        }
        let mut by_claim: BTreeMap<(&str, &Claim), Vec<&Reservation>> = BTreeMap::new();
        for (key, lease) in held {
            let same = by_claim.entry((&key.0, &lease.claim)).or_default();
            same.push(lease);
        }
        for refused in &self.heard.refused {
            // The answer does not say when the service gave it. Take the last moment
            // in which the archive shows all holders that it names. The caller
            // may have waited before the call, and rarely after it.
            let last = |holder| {
                let held = by_claim.get(&(refused.project.as_str(), holder))?.iter();
                let during = |lease: &&&Reservation| {
                    lease.from <= refused.answered && lease.over() > refused.asked
                };
                held.filter(during).max_by_key(|lease| lease.from)
            };
            let named: Vec<_> = refused.holders.iter().filter_map(last).collect();
            let start = named.iter().map(|lease| lease.from).max();
            let at = named.iter().map(|lease| lease.over() - 1000).min();
            let at = at
                .map(|at| at.min(refused.answered))
                .filter(|at| Some(*at) >= start);
            // It belongs to the window of that moment, whenever the caller asked.
            if !(from..until).contains(&at.unwrap_or(refused.asked)) {
                continue;
            }
            counts[3] += 1;
            let Some(at) = at else {
                counts[4] += 1;
                continue;
            };
            let event = Event::Refusal {
                claim: refused.claim.clone(),
                exclusive: refused.exclusive,
                ttl_ms: refused.ttl_ms,
                holders: refused.holders.clone(),
            };
            add(at, 4, 0, 0, &refused.project, event);
        }
        let names = [
            "grants",
            "grants_without_transcript",
            "ends_without_transcript",
            "refusals",
            "refusals_without_a_holder_in_the_archive",
        ];
        for (name, by) in names.into_iter().zip(counts) {
            self.count(name, by);
        }
        events.retain(|(at, ..)| *at < until);
        events.sort_by_key(|(at, tier, lease_id, step, order_seq, _)| {
            (*at, *tier, *lease_id, *step, *order_seq)
        });
        let mut rows: Vec<Row> = events.into_iter().map(|(.., row)| row).collect();
        for row in &mut rows {
            row.project = self.redact.name('p', &row.project);
        }
        rows
    }
}

/// Read what the service and its callers recorded about `from_ms..until_ms`.
fn read_sources(
    key: String,
    archive: &Path,
    transcripts: &[PathBuf],
    from_ms: u64,
    until_ms: u64,
    go_on: GoOn<'_>,
) -> Result<Recording, PlaneError> {
    let mut sources = Sources {
        redact: Redactor(key),
        coverage: BTreeMap::new(),
        heard: Heard::default(),
    };
    // No reservation is longer than a day, and a renewal writes the file again.
    let held = sources.read_archive(archive, from_ms.saturating_sub(2 * DAY_MS), go_on)?;
    let mut files = Vec::new();
    for dir in transcripts {
        let wanted = |name: &str| name.ends_with(".jsonl");
        files_below(dir, from_ms, &wanted, &mut files)?;
    }
    for path in &files {
        sources.read_transcript(path, go_on)?;
    }
    sources.count("transcripts", files.len() as u64);
    let rows = sources.events(&held, from_ms * 1000, until_ms * 1000);
    Ok(Recording {
        from_ms,
        until_ms,
        rows,
        coverage: sources.coverage,
    })
}

// Comparing.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Acquire {
        ttl_ms: u64,
    },
    Renew {
        ttl_ms: u64,
    },
    Release,
    /// Who holds exactly this path?
    Show,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question<'a> {
    pub at_ms: u64,
    pub project: &'a str,
    pub agent: &'a str,
    pub path: &'a str,
    pub call: Call,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The lease that the caller has now, or the one in its way.
    Held {
        holder: String,
        path: String,
        end_ms: u64,
        /// The caller had it before.
        again: bool,
    },
    Free,
    Failed(String),
}

/// A plane to compare with. The tests put faults into one.
pub type Plane<'p> = dyn FnMut(&Question<'_>) -> Result<Answer, PlaneError> + 'p;

/// Error codes from the plane that name the state of the host (disk full,
/// unsettled I/O, busy profile lock) rather than a defect of the plane's lease
/// rules. Any of these ends the run as `did_not_run` (exit 2) without counting a day.
const HOST_ERROR_CODES: [&str; 6] = [
    "IO_ERROR",
    "OUTCOME_UNKNOWN",
    "CHANGES_REFUSED",
    "RECORDED_VIEW_NOT_UPDATED",
    "WORKSPACE_BUSY",
    "WITNESS_RELOAD_ERROR",
];

fn is_host_error(code: &str) -> bool {
    HOST_ERROR_CODES.contains(&code)
}

/// Real planes, one for each project, in a directory of their own.
struct Planes {
    dir: PathBuf,
    open: BTreeMap<String, HostedState>,
    asked: u64,
}

impl Planes {
    fn new(dir: PathBuf) -> Result<Self, PlaneError> {
        fs::create_dir(&dir).map_err(|e| io(&dir, &e))?;
        Ok(Self {
            dir,
            open: BTreeMap::new(),
            asked: 0,
        })
    }

    fn ask(&mut self, question: &Question<'_>) -> Result<Answer, PlaneError> {
        if !self.open.contains_key(question.project) {
            let root = self.dir.join(self.open.len().to_string());
            let (profile, workspace) = (root.join("profile"), root.join("workspace"));
            durable::create_dirs(&workspace)?;
            workspace_init(&profile, &workspace, 1000, 2, 1)
                .map_err(|e| PlaneError::InvalidInput(e.message))?;
            let jail = ProfileJail::open(&profile)?;
            let state = HostedState::open_with_workspace(jail, workspace)?;
            self.open.insert(question.project.to_owned(), state);
        }
        let Some(state) = self.open.get_mut(question.project) else {
            return Err(PlaneError::InvalidInput("no plane".into()));
        };
        self.asked += 1;
        let mut args = vec![("path", JsonValue::str_val(question.path))];
        let method = match question.call {
            Call::Acquire { ttl_ms } => {
                args.push(("ttl_ms", int(ttl_ms)));
                "workspace.lease.acquire"
            }
            Call::Renew { ttl_ms } => {
                args.push(("ttl_ms", int(ttl_ms)));
                "workspace.lease.renew"
            }
            Call::Release => "workspace.lease.release",
            // All leases: the path of the question picks one from the reply.
            Call::Show => {
                args.clear();
                "workspace.lease.list"
            }
        };
        let op_id = format!("shadow-{}", self.asked);
        let args = JsonValue::obj(args);
        let reply = state.answer_at(question.at_ms, question.agent, &op_id, method, &args);
        let lease = |lease: &JsonValue, path: &str| {
            let field = |key| lease.get(key).and_then(JsonValue::as_str);
            Some(Answer::Held {
                holder: field("holder")?.to_owned(),
                path: reply::text_in(lease, path)?.to_owned(),
                end_ms: lease.get("expires_at_ms")?.as_u64()?,
                again: lease.get("reentrant").and_then(JsonValue::as_bool) == Some(true),
            })
        };
        let error = reply.get("error");
        let code = error
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str);
        let data = reply.get("data");
        let answer = match (question.call, code) {
            (Call::Acquire { .. }, Some("LEASE_CONFLICT")) => error
                .and_then(|error| error.get("evidence"))
                .and_then(|evidence| lease(evidence, "leased_path")),
            (_, Some(code)) if is_host_error(code) => {
                let msg = error
                    .and_then(|error| error.get("message"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or(code);
                return Err(PlaneError::Io(format!("host error ({code}): {msg}")));
            }
            (_, Some(code)) => Some(Answer::Failed(code.to_owned())),
            (Call::Release, None) => Some(Answer::Free),
            (Call::Show, None) => data
                .and_then(|data| data.get("leases"))
                .and_then(JsonValue::as_array)
                .map(|leases| {
                    let here = |l: &&JsonValue| reply::text_in(l, "path") == Some(question.path);
                    let held = leases.iter().find(here);
                    held.and_then(|l| lease(l, "path")).unwrap_or(Answer::Free)
                }),
            (_, None) => data.and_then(|data| lease(data, "path")),
        };
        Ok(answer.unwrap_or_else(|| Answer::Failed("REPLY_NOT_UNDERSTOOD".into())))
    }
}

impl Drop for Planes {
    fn drop(&mut self) {
        self.open.clear();
        // It made this directory. The recordings are elsewhere.
        durable::discard(&self.dir);
    }
}

/// Tails that make a pattern of the service cover all of a directory.
const TAILS: [&str; 3] = ["/**/*", "/**", "/*"];

/// The path to lease for this pattern, or the declared difference that keeps the
/// plane from taking it.
fn plane_path(pattern: &str, exclusive: bool) -> Result<String, &'static str> {
    if !exclusive {
        return Err("shared");
    }
    let tail = TAILS.iter().find_map(|tail| pattern.strip_suffix(tail));
    let body = tail.unwrap_or(pattern);
    if body.contains(GLOB) {
        return Err("glob");
    }
    workspace_path(body).map_err(|_| "path_outside")
}

/// The rule of the service for two patterns that `plane_path` takes: one matches
/// the other as `fnmatch` does, where a star also matches slashes.
fn service_overlaps(a: &str, b: &str) -> bool {
    let matches = |pattern: &str, name: &str| {
        let below = |dir: &str| Some(name.strip_prefix(dir)?.strip_prefix('/')?.contains('/'));
        pattern == name
            || match TAILS.map(|tail| pattern.strip_suffix(tail)) {
                [Some(dir), ..] => below(dir) == Some(true),
                [_, Some(dir), _] | [.., Some(dir)] => below(dir).is_some(),
                _ => false,
            }
    };
    matches(a, b) || matches(b, a)
}

/// Whether two normalized plane paths overlap in the plane: equal (for instance
/// `src/**` and `src` both map to `src`), or one lies below the other compared
/// by whole path segments (`src` vs `src/a`, never `src` vs `src2`).
fn plane_overlaps(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let (mut a, mut b) = (a.split('/'), b.split('/'));
    loop {
        match (a.next(), b.next()) {
            (Some(x), Some(y)) if x == y => {}
            (None, _) | (_, None) => return true,
            _ => return false,
        }
    }
}

#[derive(Clone, Debug)]
struct Live {
    claim: Claim,
    end_ms: u64,
    /// The path of its lease in the plane, or why it has none there.
    path: Result<String, &'static str>,
}

enum Outcome {
    Agreed,
    /// A declared difference explains it. It counts for nothing.
    Apart(&'static str),
    /// The service broke its own rule, as its own records show.
    Theirs(String),
    Differs {
        expected: String,
        observed: String,
    },
}

/// What the comparison found, over all recordings.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    pub days: Vec<Day>,
    pub compared: BTreeMap<String, u64>,
    pub apart: BTreeMap<String, u64>,
    /// With enough to find the row again. Up to `DETAILS` each for `theirs` and `not_explained`.
    pub details: Vec<JsonValue>,
    /// Disagreements from rows before a recording's start (at start or after a gap).
    pub disagreed_from_before: u64,
    before_start_disagreed: Vec<u64>,
    details_theirs: usize,
    details_not_explained: usize,
    start_ms: u64,
}

const DETAILS: usize = 100;

impl Tally {
    fn day_index(&mut self, at_ms: u64) -> usize {
        let day = usize::try_from(at_ms.saturating_sub(self.start_ms) / DAY_MS).unwrap_or(0);
        if self.days.len() <= day {
            self.days.resize(day + 1, Day::default());
            self.before_start_disagreed.resize(day + 1, 0);
        }
        day
    }

    fn day(&mut self, at_ms: u64) -> &mut Day {
        let day = self.day_index(at_ms);
        &mut self.days[day]
    }

    fn missing(&mut self, mut from_ms: u64, until_ms: u64) {
        while from_ms < until_ms {
            let next = from_ms + DAY_MS - from_ms.saturating_sub(self.start_ms) % DAY_MS;
            let stop = next.min(until_ms);
            self.day(from_ms).gap_ms += stop - from_ms;
            from_ms = stop;
        }
    }
}

struct Replay<'p, 'q> {
    plane: &'p mut Plane<'q>,
    live: BTreeMap<Key, Live>,
    tally: &'p mut Tally,
    from_ms: u64,
    line: usize,
}

fn differs(expected: impl Into<String>, observed: &Answer) -> Outcome {
    Outcome::Differs {
        expected: expected.into(),
        observed: match observed {
            Answer::Held {
                holder,
                path,
                end_ms,
                ..
            } => format!("held by {holder} on {path} until {end_ms}"),
            Answer::Free => "free".into(),
            Answer::Failed(code) => format!("error {code}"),
        },
    }
}

impl Replay<'_, '_> {
    fn ask(
        &mut self,
        at_ms: u64,
        project: &str,
        agent: &str,
        path: &str,
        call: Call,
    ) -> Result<Answer, PlaneError> {
        let answer = (self.plane)(&Question {
            at_ms,
            project,
            agent,
            path,
            call,
        })?;
        if let Answer::Failed(code) = &answer
            && is_host_error(code)
        {
            return Err(PlaneError::Io(format!("host error ({code})")));
        }
        Ok(answer)
    }

    /// The last end of the agent's leases on this path. The plane has one lease
    /// for each path, the service one for each request.
    fn own_end(&self, project: &str, agent: &str, path: &str) -> Option<u64> {
        let same = |live: &&Live| {
            live.claim.agent == agent && live.path.as_ref().is_ok_and(|own| own == path)
        };
        let here = self.live.iter().filter(|(key, _)| key.0 == project);
        here.map(|(_, live)| live)
            .filter(same)
            .map(|live| live.end_ms)
            .max()
    }

    fn holder(&self, project: &str, agent: &str, path: &str) -> Option<&Live> {
        let mut here = self.live.iter().filter(|(key, _)| key.0 == project);
        let found = here.find(|(_, live)| {
            live.claim.agent == agent && live.path.as_ref().is_ok_and(|own| own == path)
        });
        found.map(|(_, live)| live)
    }

    /// Give the agent's lease this end. The caller already holds it.
    fn move_end(
        &mut self,
        at_ms: u64,
        project: &str,
        agent: &str,
        path: &str,
        end_ms: u64,
    ) -> Result<Outcome, PlaneError> {
        let ttl_ms = end_ms.saturating_sub(at_ms);
        if !(1000..=DAY_MS).contains(&ttl_ms) {
            return Ok(Outcome::Apart("length"));
        }
        let answer = self.ask(at_ms, project, agent, path, Call::Renew { ttl_ms })?;
        Ok(match &answer {
            Answer::Held {
                holder,
                end_ms: end,
                ..
            } if holder == agent && *end == end_ms => Outcome::Agreed,
            _ => differs(format!("held by {agent} until {end_ms}"), &answer),
        })
    }

    /// Every reservation whose time is over by now: held until its end, free then.
    fn end_until(&mut self, at_ms: u64) -> Result<(), PlaneError> {
        let over = self.live.iter().filter(|(_, live)| live.end_ms <= at_ms);
        let mut over: Vec<(u64, Key)> = over.map(|(k, live)| (live.end_ms, k.clone())).collect();
        over.sort_unstable();
        for (end_ms, key) in over {
            let Some(live) = self.live.remove(&key) else {
                continue;
            };
            let (project, agent) = (key.0.as_str(), live.claim.agent.as_str());
            let Ok(path) = &live.path else { continue };
            if self.own_end(project, agent, path).is_some() {
                continue;
            }
            let before = self.ask(end_ms - 1, project, agent, path, Call::Show)?;
            let after = self.ask(end_ms, project, agent, path, Call::Show)?;
            let held = matches!(&before, Answer::Held { holder, end_ms: end, .. }
                if holder == agent && *end == end_ms);
            let outcome = if !held {
                differs(format!("held by {agent} until {end_ms}"), &before)
            } else if after != Answer::Free {
                self.ask(end_ms, project, agent, path, Call::Release)?;
                differs(format!("free from {end_ms}"), &after)
            } else {
                Outcome::Agreed
            };
            self.count(end_ms, project, "end", &live.claim, outcome);
        }
        Ok(())
    }

    fn count(&mut self, at_ms: u64, project: &str, what: &str, claim: &Claim, outcome: Outcome) {
        let from_before = at_ms < self.from_ms;
        // What was held before the start only prepares the planes, except a
        // disagreement: it counts once on the first day the recording covers so
        // `after_a_disagreement` is never the only trace.
        if from_before && !matches!(outcome, Outcome::Differs { .. }) {
            return;
        }
        let (class, expected, observed) = match outcome {
            Outcome::Agreed => {
                *self.tally.compared.entry(what.to_owned()).or_insert(0) += 1;
                // An end is not a call that somebody made.
                self.tally.day(at_ms).compared += u64::from(what != "end");
                return;
            }
            Outcome::Apart(why) => {
                *self.tally.apart.entry(why.to_owned()).or_insert(0) += 1;
                return;
            }
            Outcome::Theirs(why) => {
                let theirs = self.tally.apart.entry("service_broke_its_rule".to_owned());
                *theirs.or_insert(0) += 1;
                ("theirs", why, "refused".to_owned())
            }
            Outcome::Differs { expected, observed } => {
                *self.tally.compared.entry(what.to_owned()).or_insert(0) += 1;
                let day_idx = self.tally.day_index(at_ms.max(self.from_ms));
                self.tally.days[day_idx].disagreed += 1;
                if from_before {
                    self.tally.before_start_disagreed[day_idx] += 1;
                    self.tally.disagreed_from_before += 1;
                } else {
                    self.tally.days[day_idx].compared += 1;
                }
                ("not_explained", expected, observed)
            }
        };
        let room = match class {
            "not_explained" => &mut self.tally.details_not_explained,
            _ => &mut self.tally.details_theirs,
        };
        if *room < DETAILS {
            *room += 1;
            let mut detail = vec![
                ("class", JsonValue::str_val(class)),
                ("recording_from_ms", int(self.from_ms)),
                ("line", int(self.line as u64)),
                ("at_ms", int(at_ms)),
                ("event", JsonValue::str_val(what)),
                ("project", JsonValue::str_val(project)),
                ("claim", claim_json(claim)),
                ("expected", JsonValue::str_val(expected)),
                ("observed", JsonValue::str_val(observed)),
            ];
            if from_before {
                detail.push(("from_before", JsonValue::Bool(true)));
            }
            self.tally.details.push(JsonValue::obj(detail));
        }
    }

    fn row(&mut self, row: &Row) -> Result<(), PlaneError> {
        self.end_until(row.at_ms)?;
        let (at_ms, project) = (row.at_ms, row.project.as_str());
        let nobody = Claim {
            agent: String::new(),
            pattern: String::new(),
        };
        let (claim, outcome) = match &row.event {
            Event::Grant {
                id,
                claim,
                exclusive,
                end_ms,
            } => {
                let key = (row.project.clone(), *id);
                if self.live.contains_key(&key) {
                    return Err(PlaneError::InvalidInput(format!(
                        "line {}: reservation {id} is granted twice",
                        self.line
                    )));
                }
                let (outcome, path) = self.grant(at_ms, project, claim, *exclusive, *end_ms)?;
                let live = Live {
                    claim: claim.clone(),
                    end_ms: *end_ms,
                    path,
                };
                self.live.insert(key, live);
                (claim.clone(), outcome)
            }
            Event::Refusal {
                claim,
                exclusive,
                ttl_ms,
                holders,
            } => {
                let outcome = self.refusal(at_ms, project, claim, *exclusive, *ttl_ms, holders)?;
                (claim.clone(), outcome)
            }
            Event::Renewal { id, end_ms } => {
                let key = (row.project.clone(), *id);
                match self.live.get_mut(&key) {
                    None => (nobody, Outcome::Apart("not_held")),
                    Some(live) => {
                        live.end_ms = *end_ms;
                        let live = live.clone();
                        (live.claim.clone(), self.renewal(at_ms, &key, &live)?)
                    }
                }
            }
            Event::Release { id, forced } => match self.live.remove(&(row.project.clone(), *id)) {
                None => (nobody, Outcome::Apart("not_held")),
                Some(live) => {
                    let outcome = self.release(at_ms, project, &live)?;
                    let outcome = match outcome {
                        Outcome::Agreed if *forced => Outcome::Apart("forced_release"),
                        outcome => outcome,
                    };
                    (live.claim, outcome)
                }
            },
            Event::OrderUnknown { id, claim, end_ms } => {
                let key = (row.project.clone(), *id);
                if let Some(live) = self.live.get_mut(&key) {
                    if let Some(end_ms) = end_ms {
                        live.end_ms = live.end_ms.max(*end_ms);
                    }
                    if let Ok(path) = live.path.clone() {
                        let agent = live.claim.agent.clone();
                        self.give_up(at_ms, project, &agent, &path, "order_unknown")?;
                    } else {
                        live.path = Err("order_unknown");
                    }
                }
                (claim.clone(), Outcome::Apart("order_unknown"))
            }
        };
        self.count(at_ms, project, row.event.name(), &claim, outcome);
        Ok(())
    }

    /// The service granted it. The plane has to grant it too, with the same end.
    fn grant(
        &mut self,
        at_ms: u64,
        project: &str,
        claim: &Claim,
        exclusive: bool,
        end_ms: u64,
    ) -> Result<(Outcome, Result<String, &'static str>), PlaneError> {
        let path = match plane_path(&claim.pattern, exclusive) {
            Ok(path) => path,
            Err(why) => return Ok((Outcome::Apart(why), Err(why))),
        };
        let ttl_ms = end_ms.saturating_sub(at_ms);
        if !(1000..=DAY_MS).contains(&ttl_ms) {
            return Ok((Outcome::Apart("length"), Err("length")));
        }
        let agent = claim.agent.as_str();
        let own = self.own_end(project, agent, &path);
        let answer = self.ask(at_ms, project, agent, &path, Call::Acquire { ttl_ms })?;
        let mine = matches!(&answer, Answer::Held { holder, .. } if holder == agent);
        let outcome = match &answer {
            Answer::Held { end_ms: end, .. } if mine && *end == own.unwrap_or(end_ms) => {
                match own.filter(|own| end_ms > *own) {
                    Some(_) => self.move_end(at_ms, project, agent, &path, end_ms)?,
                    None => Outcome::Agreed,
                }
            }
            Answer::Held {
                holder,
                path: leased,
                ..
            } if !mine => match self.holder(project, holder, leased) {
                None => differs("granted, nobody holds it", &answer),
                Some(live) if service_overlaps(&live.claim.pattern, &claim.pattern) => {
                    Outcome::Theirs(format!("granted over {holder} on {leased}"))
                }
                Some(_) if plane_overlaps(&path, leased) => Outcome::Apart("subtree"),
                Some(_) => differs(format!("granted until {end_ms}"), &answer),
            },
            _ => differs(format!("granted until {end_ms}"), &answer),
        };
        let path = match outcome {
            Outcome::Agreed => Ok(path),
            Outcome::Apart(why) => Err(why),
            Outcome::Theirs(_) => Err("service_broke_its_rule"),
            Outcome::Differs { .. } => {
                if mine {
                    self.give_up(at_ms, project, agent, &path, "after_a_disagreement")?;
                }
                Err("after_a_disagreement")
            }
        };
        Ok((outcome, path))
    }

    /// The service refused it. The plane has to refuse it because of a holder
    /// that the service named.
    fn refusal(
        &mut self,
        at_ms: u64,
        project: &str,
        claim: &Claim,
        exclusive: bool,
        ttl_ms: u64,
        holders: &[Claim],
    ) -> Result<Outcome, PlaneError> {
        let path = match plane_path(&claim.pattern, exclusive) {
            Ok(path) => path,
            Err(why) => return Ok(Outcome::Apart(why)),
        };
        if !(1000..=DAY_MS).contains(&ttl_ms) {
            return Ok(Outcome::Apart("length"));
        }
        let here = self.live.iter().filter(|(key, _)| key.0 == project);
        let named = here.filter(|(_, live)| holders.contains(&live.claim));
        let named: Vec<Live> = named.map(|(_, live)| live.clone()).collect();
        let Some(first) = named.first() else {
            return Ok(Outcome::Apart("not_held"));
        };
        let agent = claim.agent.as_str();
        let answer = self.ask(at_ms, project, agent, &path, Call::Acquire { ttl_ms })?;
        let Answer::Held {
            holder,
            path: leased,
            again,
            ..
        } = &answer
        else {
            return Ok(differs(
                format!("refused, held by {}", first.claim.agent),
                &answer,
            ));
        };
        if holder == agent && !again {
            self.ask(at_ms, project, agent, &path, Call::Release)?;
        }
        let same = |live: &Live| live.claim.agent == *holder && live.path.as_ref() == Ok(leased);
        if holder != agent && named.iter().any(same) {
            return Ok(Outcome::Agreed);
        }
        // The plane never had what the service named.
        let absent = named.iter().filter_map(|live| live.path.as_ref().err());
        let absent: Vec<_> = absent.collect();
        if absent.len() == named.len() {
            return Ok(Outcome::Apart(absent[0]));
        }
        // It has it, and found another one first: above or below the path, or one
        // that the service should have named too.
        if holder != agent
            && let Some(other) = self.holder(project, holder, leased)
        {
            if service_overlaps(&other.claim.pattern, &claim.pattern) {
                return Ok(Outcome::Theirs(format!(
                    "refused without naming {holder} on {leased}"
                )));
            }
            if plane_overlaps(&path, leased) {
                return Ok(Outcome::Apart("subtree"));
            }
        }
        Ok(differs(
            format!("refused, held by {}", first.claim.agent),
            &answer,
        ))
    }

    fn renewal(&mut self, at_ms: u64, key: &Key, live: &Live) -> Result<Outcome, PlaneError> {
        let (project, agent) = (key.0.as_str(), live.claim.agent.as_str());
        let path = match &live.path {
            Ok(path) => path,
            Err(why) => return Ok(Outcome::Apart(why)),
        };
        let end_ms = self.own_end(project, agent, path).unwrap_or(live.end_ms);
        let outcome = self.move_end(at_ms, project, agent, path, end_ms)?;
        let why = match outcome {
            Outcome::Agreed => return Ok(outcome),
            Outcome::Apart(why) => why,
            _ => "after_a_disagreement",
        };
        self.give_up(at_ms, project, agent, path, why)?;
        Ok(outcome)
    }

    fn release(&mut self, at_ms: u64, project: &str, live: &Live) -> Result<Outcome, PlaneError> {
        let agent = live.claim.agent.as_str();
        let path = match &live.path {
            Ok(path) => path,
            Err(why) => return Ok(Outcome::Apart(why)),
        };
        if let Some(end_ms) = self.own_end(project, agent, path) {
            // Another request of the same agent still holds the path, perhaps for
            // a shorter time. The plane has one lease for both, and a renewal
            // never makes it shorter.
            let ttl_ms = end_ms.saturating_sub(at_ms);
            if !(1000..=DAY_MS).contains(&ttl_ms) {
                self.give_up(at_ms, project, agent, path, "length")?;
                return Ok(Outcome::Apart("length"));
            }
            self.ask(at_ms, project, agent, path, Call::Release)?;
            let answer = self.ask(at_ms, project, agent, path, Call::Acquire { ttl_ms })?;
            if matches!(&answer, Answer::Held { holder, end_ms: end, .. }
                if holder == agent && *end == end_ms)
            {
                return Ok(Outcome::Apart("one_lease_per_path"));
            }
            self.give_up(at_ms, project, agent, path, "after_a_disagreement")?;
            return Ok(differs(format!("held by {agent} until {end_ms}"), &answer));
        }
        let answer = self.ask(at_ms, project, agent, path, Call::Release)?;
        if answer != Answer::Free {
            return Ok(differs("released", &answer));
        }
        let after = self.ask(at_ms, project, agent, path, Call::Show)?;
        Ok(if after == Answer::Free {
            Outcome::Agreed
        } else {
            differs("free after its release", &after)
        })
    }

    /// The two sides differ about this lease now. Take it out of the plane, so
    /// that one difference is counted once.
    fn give_up(
        &mut self,
        at_ms: u64,
        project: &str,
        agent: &str,
        path: &str,
        why: &'static str,
    ) -> Result<(), PlaneError> {
        self.ask(at_ms, project, agent, path, Call::Release)?;
        for (key, live) in &mut self.live {
            let same = live.path.as_ref().is_ok_and(|own| own == path);
            if key.0 == project && live.claim.agent == agent && same {
                live.path = Err(why);
            }
        }
        Ok(())
    }
}

/// Replay recordings in the order of their time. `planes` gives a new, empty
/// plane at the start and after each gap, because nobody knows what changed in it.
pub fn compare<'p>(
    recordings: &[Recording],
    mut planes: impl FnMut() -> Result<Box<Plane<'p>>, PlaneError>,
) -> Result<Tally, PlaneError> {
    let mut tally = Tally {
        start_ms: recordings.first().map_or(0, |first| first.from_ms),
        ..Tally::default()
    };
    let mut until_ms = tally.start_ms;
    let mut plane = planes()?;
    let mut live = BTreeMap::new();
    for (nth, recording) in recordings.iter().enumerate() {
        if recording.from_ms < until_ms {
            return Err(PlaneError::InvalidInput("recordings overlap".into()));
        }
        let gap = recording.from_ms > until_ms;
        if gap {
            tally.missing(until_ms, recording.from_ms);
            plane = planes()?;
            live = BTreeMap::new();
        }
        let mut replay = Replay {
            plane: plane.as_mut(),
            live,
            tally: &mut tally,
            from_ms: recording.from_ms,
            line: 1,
        };
        for row in &recording.rows {
            replay.line += 1;
            // Without a gap the planes hold these already.
            if row.at_ms >= recording.from_ms || gap || nth == 0 {
                replay.row(row)?;
            }
        }
        replay.end_until(recording.until_ms - 1)?;
        live = replay.live;
        until_ms = recording.until_ms;
        tally.day(until_ms - 1);
    }
    // The last day is not over yet.
    let into = until_ms.saturating_sub(tally.start_ms) % DAY_MS;
    if into > 0 {
        tally.missing(until_ms, until_ms + DAY_MS - into);
    }
    // Fold pre-start disagreements into `day.compared` only on days that already
    // have in-window operations so `agreed = compared - disagreed` stays exact
    // without turning a zero-operation day into a counted day.
    for (day, before) in tally.days.iter_mut().zip(&tally.before_start_disagreed) {
        if day.compared > 0 {
            day.compared += *before;
        }
    }
    Ok(tally)
}

// The commands.

const PLANES: &str = "shadow-planes-";

fn name_of(from_ms: u64) -> String {
    format!("leases-{from_ms:015}.jsonl")
}

/// The start of the recording that has this name.
fn start_in(name: &str) -> Option<u64> {
    let start = name.strip_prefix("leases-")?.strip_suffix(".jsonl")?;
    if start.is_empty() || !start.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    start.parse().ok()
}

fn names_in(jail: &ProfileJail) -> Result<Vec<String>, PlaneError> {
    let entries = fs::read_dir(jail.root()).map_err(|e| io(jail.root(), &e))?;
    let names = entries.filter_map(|entry| entry.ok()?.file_name().into_string().ok());
    let mut names: Vec<String> = names.collect();
    names.sort_unstable();
    Ok(names)
}

fn open_lock(jail: &ProfileJail) -> Result<File, PlaneError> {
    let path = jail.resolve_rel("shadow.lock")?;
    let mut options = OpenOptions::new();
    let options = options.create(true).truncate(false).write(true).mode(0o600);
    options.open(&path).map_err(|e| io(&path, &e))
}

fn only_one_on(jail: &ProfileJail, file: File) -> Result<WorkspaceLock, PlaneError> {
    let lock = WorkspaceLock::take(file)?.ok_or_else(|| {
        let why = "another comparison works in this profile";
        PlaneError::ProfileBusy(why.into())
    })?;
    let names = names_in(jail)?.into_iter();
    for left in names.filter(|name| name.starts_with(PLANES)) {
        durable::discard(&jail.resolve_rel(&left)?);
    }
    Ok(lock)
}

/// One command at a time works in a profile. It removes the planes that a killed
/// one left behind.
fn only_one(jail: &ProfileJail) -> Result<WorkspaceLock, PlaneError> {
    only_one_on(jail, open_lock(jail)?)
}

/// The profile of a comparison. The sources belong to somebody else, so it must not
/// lie inside one of them. Nothing is created before that is known.
fn own_profile(
    profile: &Path,
    archive: &Path,
    transcripts: &[PathBuf],
) -> Result<ProfileJail, PlaneError> {
    let mut real = Vec::new();
    for source in std::iter::once(archive).chain(transcripts.iter().map(PathBuf::as_path)) {
        real.push(fs::canonicalize(source).map_err(|e| io(source, &e))?);
    }
    let profile = &std::path::absolute(profile).map_err(|e| io(profile, &e))?;
    let parent = profile
        .ancestors()
        .find_map(|dir| fs::canonicalize(dir).ok());
    let inside = |dir: &Path| real.iter().any(|source| dir.starts_with(source));
    if parent.is_none_or(|dir| inside(&dir)) {
        return Err(PlaneError::LivePathForbidden(
            "the profile must not lie inside a source".into(),
        ));
    }
    ProfileJail::open(profile)
}

/// `shadow-record`: one recording in the profile, and what it covers.
pub fn shadow_record(
    profile: &Path,
    archive: &Path,
    transcripts: &[PathBuf],
    from_ms: u64,
    until_ms: u64,
) -> Result<JsonValue, PlaneError> {
    if from_ms >= until_ms || until_ms.saturating_add(SETTLE_MS) > now_ms() {
        return Err(PlaneError::InvalidInput(
            "the window must be over for ten minutes, and end after it starts".into(),
        ));
    }
    let jail = own_profile(profile, archive, transcripts)?;
    let _only = only_one(&jail)?;
    record(&jail, archive, transcripts, from_ms, until_ms, &|| Ok(()))
}

fn record(
    jail: &ProfileJail,
    archive: &Path,
    transcripts: &[PathBuf],
    from_ms: u64,
    until_ms: u64,
    go_on: GoOn<'_>,
) -> Result<JsonValue, PlaneError> {
    let key_file = jail.resolve_rel("shadow.key")?;
    if !key_file.exists() {
        let mut key = [0u8; 32];
        let read = File::open("/dev/urandom").and_then(|mut random| random.read_exact(&mut key));
        read.map_err(|e| PlaneError::Io(e.to_string()))?;
        durable::replace(&key_file, blake3_hex(&key).as_bytes(), Some(0o600))?;
    }
    let key = fs::read_to_string(&key_file).map_err(|e| io(&key_file, &e))?;
    let name = name_of(from_ms);
    let path = jail.resolve_rel(&name)?;
    if path.exists() {
        return Err(PlaneError::InvalidInput(format!(
            "{name} is there already, and a recording is never written over"
        )));
    }
    let recording = read_sources(key, archive, transcripts, from_ms, until_ms, go_on)?;
    let text = recording.to_text();
    durable::replace(&path, text.as_bytes(), Some(0o600))?;
    Ok(JsonValue::obj(vec![
        ("recording", JsonValue::str_val(name)),
        ("digest", JsonValue::str_val(blake3_hex(text.as_bytes()))),
        ("rows", int(recording.rows.len() as u64)),
        ("coverage", counts_json(&recording.coverage)),
    ]))
}

/// `shadow-compare`: replay every recording in the profile, and report.
pub fn shadow_compare(profile: &Path) -> Result<(Verdict, JsonValue), PlaneError> {
    let jail = ProfileJail::open_existing(profile)?;
    let _only = only_one(&jail)?;
    let (recordings, inputs) = recordings_since(&jail, 0)?;
    let tally = compare_here(&jail, &recordings, &|_, _| {}, &|| Ok(()))?;
    let judgement = judge(&tally.days);
    let report = report(&tally, &judgement, judgement.verdict, inputs);
    Ok((judgement.verdict, report))
}

/// One recording and its text. An error names the file, because a person has to look at it.
fn read_recording(jail: &ProfileJail, name: &str) -> Result<(String, Recording), PlaneError> {
    let path = jail.resolve_rel(name)?;
    let text = fs::read_to_string(&path).map_err(|e| io(&path, &e))?;
    let recording = Recording::from_text(&text).map_err(|e| match e {
        PlaneError::InvalidInput(why) => PlaneError::InvalidInput(format!(
            "`{name}` cannot be used and is left untouched: {why}. Move it out of this \
             profile, or run in a separate profile"
        )),
        other => other,
    })?;
    Ok((text, recording))
}

/// The recordings that start then or later, and what the report says about each.
fn recordings_since(
    jail: &ProfileJail,
    start_ms: u64,
) -> Result<(Vec<Recording>, Vec<JsonValue>), PlaneError> {
    let mut names = names_in(jail)?;
    names.retain(|name| start_in(name).is_some_and(|from_ms| from_ms >= start_ms));
    let (mut recordings, mut inputs) = (Vec::new(), Vec::new());
    let mut prev: Option<(&str, u64)> = None;
    for name in &names {
        let (text, recording) = read_recording(jail, name)?;
        if let Some((prev_name, prev_until)) = prev
            && recording.from_ms < prev_until
        {
            return Err(PlaneError::InvalidInput(format!(
                "recording `{name}` overlaps `{prev_name}` and is left untouched. Move the \
                 overlapping file out of this profile, or run in a separate profile"
            )));
        }
        prev = Some((name.as_str(), recording.until_ms));
        inputs.push(JsonValue::obj(vec![
            ("recording", JsonValue::str_val(name)),
            ("digest", JsonValue::str_val(blake3_hex(text.as_bytes()))),
            ("from_ms", int(recording.from_ms)),
            ("until_ms", int(recording.until_ms)),
            ("coverage", counts_json(&recording.coverage)),
        ]));
        recordings.push(recording);
    }
    Ok((recordings, inputs))
}

/// Compare with real planes in the profile. `change` sees each answer first.
fn compare_here(
    jail: &ProfileJail,
    recordings: &[Recording],
    change: &dyn Fn(&Question<'_>, &mut Answer),
    go_on: GoOn<'_>,
) -> Result<Tally, PlaneError> {
    let mut nth = 0;
    compare(recordings, || {
        nth += 1;
        let dir = format!("{PLANES}{}-{nth}", std::process::id());
        let mut planes = Planes::new(jail.resolve_rel(&dir)?)?;
        let plane = move |question: &Question<'_>| {
            go_on()?;
            let mut answer = planes.ask(question)?;
            change(question, &mut answer);
            Ok(answer)
        };
        Ok(Box::new(plane) as Box<Plane<'_>>)
    })
}

// Every day on the host of the service, which has other work to do.

/// What the system must hold the job to. Fixed before the first live run.
const MOST_MEMORY: u64 = 4 << 30;
const MOST_PROCESSORS: u64 = 2;
/// How much of the disk its persistent profile files may take.
pub const MOST_DISK: u64 = 2 << 30;
/// Separate bound for live temporary replay planes (`shadow-planes-*`) during a run.
const MOST_PLANES_DISK: u64 = MOST_DISK;
const LOOK_EVERY: Duration = Duration::from_secs(10);
/// An older start is a mistake, and would record a day for each day since then.
const OLDEST_START_DAYS: u64 = 60;

/// What a host has, or the bounds that it must stay within.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Host {
    /// The load over five minutes, in hundredths.
    pub load: u64,
    /// Free bytes on the disk of the profile.
    pub free: u64,
    /// Bytes in the profile.
    pub own: u64,
}

impl Host {
    fn to_json(self) -> JsonValue {
        JsonValue::obj(vec![
            ("load_hundredths", int(self.load)),
            ("free_bytes", int(self.free)),
            ("own_bytes", int(self.own)),
        ])
    }
}

/// The stop rule: the bound that the host has crossed.
fn crossed(now: Host, bound: Host) -> Option<&'static str> {
    if now.free < bound.free {
        Some("free_disk")
    } else if now.load > bound.load {
        Some("load")
    } else if now.own > bound.own {
        Some("own_disk")
    } else {
        None
    }
}

/// Looks at the host while the job works, and ends the work at a bound.
struct Watch<'a> {
    look: &'a dyn Fn() -> Result<Host, PlaneError>,
    bound: Host,
    planes_bound: u64,
    every: Duration,
    last: Option<Instant>,
    /// The worst that it has seen.
    worst: Option<Host>,
    worst_planes: Option<u64>,
    stopped: Option<&'static str>,
}

impl<'a> Watch<'a> {
    fn new(look: &'a dyn Fn() -> Result<Host, PlaneError>, bound: Host, every: Duration) -> Self {
        Self {
            look,
            bound,
            planes_bound: MOST_PLANES_DISK,
            every,
            last: None,
            worst: None,
            worst_planes: None,
            stopped: None,
        }
    }

    #[cfg(test)]
    fn with_planes_bound(mut self, planes_bound: u64) -> Self {
        self.planes_bound = planes_bound;
        self
    }

    fn check(&mut self, planes_bytes: impl FnOnce() -> u64) -> Result<(), PlaneError> {
        if self.last.is_some_and(|last| last.elapsed() < self.every) {
            return Ok(());
        }
        let now = (self.look)()?;
        let planes_bytes = planes_bytes();
        self.last = Some(Instant::now());
        let worst = self.worst.get_or_insert(now);
        *worst = Host {
            load: worst.load.max(now.load),
            free: worst.free.min(now.free),
            own: worst.own.max(now.own),
        };
        let worst_planes = self.worst_planes.get_or_insert(planes_bytes);
        *worst_planes = (*worst_planes).max(planes_bytes);
        self.stopped = crossed(now, self.bound)
            .or_else(|| (planes_bytes > self.planes_bound).then_some("planes_disk"));
        match self.stopped {
            None => Ok(()),
            Some(why) => Err(PlaneError::ChangesRefused(format!(
                "the comparison stops itself: {why}"
            ))),
        }
    }
}

/// The clock: the days since `start_ms` that are over and have no recording.
fn days_due(start_ms: u64, now_ms: u64, have: &BTreeSet<u64>) -> Result<Vec<u64>, PlaneError> {
    let since = now_ms.saturating_sub(start_ms).saturating_sub(SETTLE_MS);
    let over = since / DAY_MS;
    if !start_ms.is_multiple_of(DAY_MS) || over > OLDEST_START_DAYS {
        return Err(PlaneError::InvalidInput(format!(
            "the start must be a midnight UTC, at most {OLDEST_START_DAYS} days ago"
        )));
    }
    let days = (0..over).map(|nth| start_ms + nth * DAY_MS);
    Ok(days.filter(|day| !have.contains(day)).collect())
}

/// Whether the comparison still finds a wrong answer: the first new lease ends a
/// millisecond early. Nothing, if the recording has no new lease.
fn finds_a_wrong_answer(
    jail: &ProfileJail,
    recording: &Recording,
    go_on: GoOn<'_>,
) -> Result<Option<bool>, PlaneError> {
    // For a path that the service refused, a wrong answer can have an explanation.
    let granted = |question: &Question<'_>| {
        recording.rows.iter().any(|row| match &row.event {
            Event::Grant {
                claim, exclusive, ..
            } => {
                let path = plane_path(&claim.pattern, *exclusive);
                row.at_ms == question.at_ms
                    && row.project == question.project
                    && claim.agent == question.agent
                    && path.is_ok_and(|path| path == question.path)
            }
            _ => false,
        })
    };
    let wrong = Cell::new(None);
    let change = |question: &Question<'_>, answer: &mut Answer| {
        // Another agent's lease in the way is no new lease. Nobody compares its end.
        if let Answer::Held {
            holder,
            end_ms,
            again: false,
            ..
        } = answer
            && holder == question.agent
            && wrong.get().is_none()
            && question.at_ms >= recording.from_ms
            && matches!(question.call, Call::Acquire { .. })
            && granted(question)
        {
            *end_ms -= 1;
            wrong.set(Some(question.at_ms));
        }
    };
    let recordings = std::slice::from_ref(recording);
    let tally = compare_here(jail, recordings, &change, go_on)?;
    let found = |at_ms: u64| {
        tally.details.iter().any(|detail| {
            let class = detail.get("class").and_then(JsonValue::as_str);
            let at = detail.get("at_ms").and_then(JsonValue::as_u64);
            (class, at) == (Some("not_explained"), Some(at_ms))
        })
    };
    Ok(wrong.get().map(found))
}

/// A comparison that finds nothing did not run. One that nobody could try today
/// does not agree today.
fn if_awake(finds: Option<bool>, verdict: Verdict) -> Verdict {
    match (finds, verdict) {
        (Some(false), _) => Verdict::DidNotRun,
        (None, Verdict::Agreement) => Verdict::NotYet,
        (_, verdict) => verdict,
    }
}

/// Record each day that is due, and compare everything since the start.
fn each_day(
    profile: &Path,
    archive: &Path,
    transcripts: &[PathBuf],
    start_ms: u64,
    now_ms: u64,
    recorded: &mut Vec<JsonValue>,
    go_on: GoOn<'_>,
) -> Result<(Verdict, JsonValue), PlaneError> {
    go_on()?;
    let jail = own_profile(profile, archive, transcripts)?;
    let _only = only_one(&jail)?;
    let existing = names_in(&jail)?;
    for name in &existing {
        let Some(file_from_ms) = start_in(name) else {
            continue;
        };
        let (_, rec) = read_recording(&jail, name)?;
        if rec.until_ms <= start_ms {
            continue;
        }
        if !file_from_ms.is_multiple_of(DAY_MS)
            || rec.from_ms != file_from_ms
            || rec.until_ms != file_from_ms + DAY_MS
        {
            return Err(PlaneError::InvalidInput(format!(
                "partial recording `{name}` ({}..{}) overlaps the daily run starting at \
                 {start_ms} and is left untouched. Move `{name}` out of this profile, run \
                 `shadow-daily` in a separate profile, or pass `--start` at a midnight UTC \
                 at or after {}",
                rec.from_ms, rec.until_ms, rec.until_ms
            )));
        }
    }
    let have = existing.iter().filter_map(|name| start_in(name)).collect();
    for from_ms in days_due(start_ms, now_ms, &have)? {
        let until_ms = from_ms + DAY_MS;
        let day = record(&jail, archive, transcripts, from_ms, until_ms, go_on)?;
        recorded.push(day);
    }
    let (recordings, inputs) = recordings_since(&jail, start_ms)?;
    let tally = compare_here(&jail, &recordings, &|_, _| {}, go_on)?;
    let judgement = judge(&tally.days);
    let finds = match recordings.last() {
        Some(last) => finds_a_wrong_answer(&jail, last, go_on)?,
        None => None,
    };
    let verdict = if_awake(finds, judgement.verdict);
    let mut report = report(&tally, &judgement, verdict, inputs);
    if let JsonValue::Object(fields) = &mut report {
        let finds = finds.map_or(JsonValue::Null, JsonValue::Bool);
        fields.insert("finds_a_wrong_answer".into(), finds);
    }
    Ok((verdict, report))
}

fn daily(
    profile: &Path,
    archive: &Path,
    transcripts: &[PathBuf],
    start_ms: u64,
    now_ms: u64,
    watch: Watch<'_>,
) -> Result<(Verdict, JsonValue), PlaneError> {
    let (watch, mut recorded) = (RefCell::new(watch), Vec::new());
    let done = {
        let go_on = || watch.borrow_mut().check(|| planes_bytes_below(profile));
        let days = &mut recorded;
        each_day(
            profile,
            archive,
            transcripts,
            start_ms,
            now_ms,
            days,
            &go_on,
        )
    };
    let watch = watch.into_inner();
    let (verdict, mut report) = match (done, watch.stopped) {
        (Ok(done), _) => done,
        (Err(e), None) => return Err(e),
        (Err(_), Some(_)) => {
            let verdict = Verdict::DidNotRun;
            let said = JsonValue::str_val(verdict.as_str());
            (verdict, JsonValue::obj(vec![("verdict", said)]))
        }
    };
    let host = JsonValue::obj(vec![
        ("bound", watch.bound.to_json()),
        ("worst", watch.worst.map_or(JsonValue::Null, Host::to_json)),
        ("planes_bound_bytes", int(watch.planes_bound)),
        (
            "planes_worst_bytes",
            watch.worst_planes.map_or(JsonValue::Null, int),
        ),
    ]);
    if let JsonValue::Object(fields) = &mut report {
        let stopped = watch.stopped.map_or(JsonValue::Null, JsonValue::str_val);
        fields.insert("start_ms".into(), int(start_ms));
        fields.insert("recorded".into(), JsonValue::Array(recorded));
        fields.insert("host".into(), host);
        fields.insert("stopped".into(), stopped);
    }
    Ok((verdict, report))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Priority {
    nice: Option<i64>,
    policy: Option<u64>,
}

impl Priority {
    fn to_json(self) -> JsonValue {
        JsonValue::obj(vec![
            ("nice", self.nice.map_or(JsonValue::Null, JsonValue::Int)),
            ("policy", self.policy.map_or(JsonValue::Null, int)),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcessHeld {
    memory_bytes: u64,
    processors: u64,
    start_priority: Priority,
}

fn process_json(held: ProcessHeld, end_priority: Priority) -> JsonValue {
    JsonValue::obj(vec![
        ("memory_bytes", int(held.memory_bytes)),
        ("processors", int(held.processors)),
        (
            "priority",
            JsonValue::obj(vec![
                ("start", held.start_priority.to_json()),
                ("end", end_priority.to_json()),
            ]),
        ),
    ])
}

/// Read `nice` (`nth(16)` after the last `)`) and `policy` (`nth(38)` after the
/// last `)`) from `/proc/self/stat` (fields 19 and 41 in proc(5)). Unreadable or
/// missing fields stay `None` (`null`), never a guessed number.
fn priority_in(stat: &str) -> Priority {
    let Some((_, fields)) = stat.rsplit_once(')') else {
        return Priority::default();
    };
    let fields: Vec<&str> = fields.split_whitespace().collect();
    let nice = fields.get(16).and_then(|raw| raw.parse::<i64>().ok());
    let policy = fields.get(38).and_then(|raw| raw.parse::<u64>().ok());
    Priority { nice, policy }
}

fn read_priority() -> Priority {
    fs::read_to_string("/proc/self/stat")
        .ok()
        .map_or_else(Priority::default, |stat| priority_in(&stat))
}

/// What the system holds a process to, from its files in `/proc`. Hard conditions
/// are two processors and 4 GiB of address space; priority is observed from
/// `/proc/self/stat` without refusing when a host daemon resets it.
fn held_to(limits: &str, status: &str, stat: Option<&str>) -> Result<ProcessHeld, String> {
    let after = |text: &str, name: &str| {
        let mut lines = text.lines();
        lines.find_map(|line| Some(line.strip_prefix(name)?.trim().to_owned()))
    };
    let mut problems = Vec::new();
    let memory = match after(limits, "Max address space") {
        None => {
            problems.push("limits: missing `Max address space`".to_owned());
            None
        }
        Some(line) => {
            let raw = line.split_whitespace().next().unwrap_or("");
            match raw.parse::<u64>() {
                Ok(bytes) if bytes <= MOST_MEMORY => Some(bytes),
                Ok(bytes) => {
                    problems.push(format!("memory_bytes={bytes} (need <= {MOST_MEMORY})"));
                    None
                }
                Err(_) => {
                    problems.push(format!("memory_bytes=`{raw}` (need <= {MOST_MEMORY})"));
                    None
                }
            }
        }
    };
    let count = |part: &str| {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last): (u64, u64) = (first.parse().ok()?, last.parse().ok()?);
        Some(last.checked_sub(first)? + 1)
    };
    let processors = match after(status, "Cpus_allowed_list:") {
        None => {
            problems.push("status: missing `Cpus_allowed_list:`".to_owned());
            None
        }
        Some(raw) => match raw.split(',').map(count).sum::<Option<u64>>() {
            Some(n) if n <= MOST_PROCESSORS => Some(n),
            Some(n) => {
                problems.push(format!(
                    "processors={n} (`{raw}`, need <= {MOST_PROCESSORS})"
                ));
                None
            }
            None => {
                problems.push(format!(
                    "processors=`{raw}` (unparseable, need <= {MOST_PROCESSORS})"
                ));
                None
            }
        },
    };
    let start_priority = stat.map_or_else(Priority::default, priority_in);
    match (memory, processors) {
        (Some(memory_bytes), Some(processors)) if problems.is_empty() => Ok(ProcessHeld {
            memory_bytes,
            processors,
            start_priority,
        }),
        _ => Err(problems.join("; ")),
    }
}

fn read_process_limits() -> Result<ProcessHeld, String> {
    let read_proc = |name: &str| {
        let path = format!("/proc/self/{name}");
        fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))
    };
    let stat = fs::read_to_string("/proc/self/stat").ok();
    match (read_proc("limits"), read_proc("status")) {
        (Ok(limits), Ok(status)) => held_to(&limits, &status, stat.as_deref()),
        (limits, status) => {
            let errs: Vec<String> = [limits, status]
                .into_iter()
                .filter_map(Result::err)
                .collect();
            Err(errs.join("; "))
        }
    }
}

/// The second of the three loads, in hundredths.
fn load_in(text: &str) -> Option<u64> {
    let numbers = text.split_whitespace();
    let mut loads = numbers.filter_map(|word| word.parse::<f64>().ok());
    Some((loads.nth(1)? * 100.0).round() as u64)
}

/// The free bytes in what `df -Pk` says. The names around the numbers can have
/// spaces, so it is the number before the one with the percent sign.
fn free_in(text: &str) -> Option<u64> {
    let words: Vec<&str> = text.lines().last()?.split_whitespace().collect();
    let used = words.iter().position(|word| word.ends_with('%'))?;
    let free: u64 = words.get(used.checked_sub(1)?)?.parse().ok()?;
    free.checked_mul(1024)
}

fn bytes_all_below(dir: &Path) -> u64 {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let bytes = entries.map(|entry| match fs::symlink_metadata(entry.path()) {
        Ok(meta) if meta.is_dir() => bytes_all_below(&entry.path()),
        Ok(meta) => meta.len(),
        Err(_) => 0, // It has gone meanwhile.
    });
    bytes.sum()
}

/// Persistent bytes in `dir`, excluding temporary live replay planes (`shadow-planes-*`).
fn bytes_below(dir: &Path) -> u64 {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let bytes = entries
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with(PLANES))
        .map(|entry| match fs::symlink_metadata(entry.path()) {
            Ok(meta) if meta.is_dir() => bytes_all_below(&entry.path()),
            Ok(meta) => meta.len(),
            Err(_) => 0,
        });
    bytes.sum()
}

/// Temporary bytes used right now by live replay planes (`shadow-planes-*`) in `dir`.
fn planes_bytes_below(dir: &Path) -> u64 {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let bytes = entries
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(PLANES))
        .map(|entry| match fs::symlink_metadata(entry.path()) {
            Ok(meta) if meta.is_dir() => bytes_all_below(&entry.path()),
            Ok(meta) => meta.len(),
            Err(_) => 0,
        });
    bytes.sum()
}

fn host_of(profile: &Path) -> Result<Host, PlaneError> {
    let said = |program: &str, args: &[&OsStr]| {
        let mut command = Command::new(program);
        let run = command.args(args).env("LC_ALL", "C").output().ok()?;
        let text = String::from_utf8_lossy(&run.stdout).into_owned();
        run.status.success().then_some(text)
    };
    let profile = std::path::absolute(profile).map_err(|e| io(profile, &e))?;
    let there = profile.ancestors().find(|dir| dir.exists());
    let there = there.unwrap_or(Path::new("/")).as_os_str();
    let load = fs::read_to_string("/proc/loadavg").ok();
    let sysctl = || said("/usr/sbin/sysctl", &["-n".as_ref(), "vm.loadavg".as_ref()]);
    let load = load.or_else(sysctl).as_deref().and_then(load_in);
    let free = said("/bin/df", &["-Pk".as_ref(), there]);
    let free = free.as_deref().and_then(free_in);
    match (load, free) {
        (Some(load), Some(free)) => Ok(Host {
            load,
            free,
            own: bytes_below(&profile),
        }),
        _ => Err(PlaneError::Io(
            "this host does not say its load or its free disk".into(),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn shadow_daily_with(
    profile: &Path,
    archive: &Path,
    transcripts: &[PathBuf],
    start_ms: u64,
    now_ms: u64,
    watch: Watch<'_>,
    private_copy: bool,
    read_limits: impl FnOnce() -> Result<ProcessHeld, String>,
    read_end_priority: impl FnOnce() -> Priority,
) -> Result<(Verdict, JsonValue), PlaneError> {
    let held = read_limits();
    if let Err(why) = &held
        && !private_copy
    {
        return Err(PlaneError::InvalidInput(format!(
            "nothing holds this process to 2 processors and 4 GiB of address space ({why}). \
             Start it with `nice -n 39 ionice -c 3 taskset -c 0,1 sh -c \
             'ulimit -v 4194304 && exec hosted-plane shadow-daily ...'`. For a private copy of \
             the archive, use `--limits off`"
        )));
    }
    let (verdict, mut report) = daily(profile, archive, transcripts, start_ms, now_ms, watch)?;
    if let JsonValue::Object(fields) = &mut report {
        let process = held
            .ok()
            .filter(|_| !private_copy)
            .map(|h| process_json(h, read_end_priority()));
        fields.insert("process".into(), process.unwrap_or(JsonValue::Null));
    }
    Ok((verdict, report))
}

/// `shadow-daily`: one job for each day beside the live service. On a private copy
/// nothing has to hold it to its limits, and the report says so.
pub fn shadow_daily(
    profile: &Path,
    archive: &Path,
    transcripts: &[PathBuf],
    start_ms: u64,
    bound: Host,
    private_copy: bool,
) -> Result<(Verdict, JsonValue), PlaneError> {
    let look = || host_of(profile);
    let watch = Watch::new(&look, bound, LOOK_EVERY);
    shadow_daily_with(
        profile,
        archive,
        transcripts,
        start_ms,
        now_ms(),
        watch,
        private_copy,
        read_process_limits,
        read_priority,
    )
}

fn report(
    tally: &Tally,
    judgement: &Judgement,
    verdict: Verdict,
    inputs: Vec<JsonValue>,
) -> JsonValue {
    let days = tally.days.iter().enumerate().map(|(at, day)| {
        JsonValue::obj(vec![
            ("day", int(at as u64 + 1)),
            ("compared", int(day.compared)),
            ("disagreed", int(day.disagreed)),
            ("gap_ms", int(day.gap_ms)),
            ("counts", JsonValue::Bool(day.counts())),
        ])
    });
    let left_out = judgement.days_left_out.iter().map(|day| int(*day as u64));
    let rule = JsonValue::obj(vec![
        ("limit_per_million", int((LIMIT * 1e6) as u64)),
        ("stop_at", int(STOP_AT as u64)),
        ("days_needed", int(DAYS as u64)),
        (
            "evidence",
            JsonValue::str_val(format!("{:.3}", judgement.evidence)),
        ),
        (
            "rate_below_per_million",
            int((judgement.rate_below * 1e6).ceil() as u64),
        ),
    ]);
    let compared_of = |what: &str| tally.compared.get(what).copied().unwrap_or(0);
    let compared_summary = JsonValue::obj(vec![
        ("refusals", int(compared_of("refusal"))),
        ("renewals", int(compared_of("renewal"))),
        ("releases", int(compared_of("release"))),
    ]);
    JsonValue::obj(vec![
        ("format", JsonValue::str_val("fos-shadow-report-1")),
        ("function", JsonValue::str_val("leases")),
        ("embedding", JsonValue::str_val("Hosted")),
        ("verdict", JsonValue::str_val(verdict.as_str())),
        ("operations", int(judgement.operations)),
        ("disagreed", int(judgement.disagreed)),
        ("disagreed_from_before", int(tally.disagreed_from_before)),
        ("days_counted", int(judgement.days_counted as u64)),
        ("days_left_out", JsonValue::Array(left_out.collect())),
        ("rule", rule),
        ("days", JsonValue::Array(days.collect())),
        ("compared", counts_json(&tally.compared)),
        ("compared_summary", compared_summary),
        ("apart", counts_json(&tally.apart)),
        ("details", JsonValue::Array(tally.details.clone())),
        ("inputs", JsonValue::Array(inputs)),
        (
            "replay_cmd",
            JsonValue::str_val("hosted-plane shadow-compare --profile <profile>"),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness::settle_tests::profile;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Dice(u64);

    impl Dice {
        fn roll(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, limit: u64) -> u64 {
            self.roll() % limit
        }

        /// How many operations until the next disagreement, at this rate.
        fn gap(&mut self, rate: f64) -> u64 {
            let unit = (self.roll() >> 11) as f64 / (1u64 << 53) as f64;
            ((1.0 - unit).ln() / (1.0 - rate).ln()) as u64 + 1
        }
    }

    #[test]
    fn fos_lfrzt_1_the_rule_needs_these_numbers() {
        for (disagreed, needed) in [4173, 7513, 9286, 11_010].into_iter().enumerate() {
            let disagreed = disagreed as u64;
            assert!(evidence(needed, disagreed, LIMIT) >= STOP_AT);
            assert!(evidence(needed - 1, disagreed, LIMIT) < STOP_AT);
            assert!(rate_below(needed, disagreed) <= LIMIT);
            assert!(rate_below(needed - 1, disagreed) > LIMIT);
        }
        assert!((rate_below(0, 0) - 1.0).abs() < 1e-9);
        assert!(rate_below(1000, 1000) > 0.99);

        // Half a day is not enough. Only nothing at all did not run.
        let day = |compared| Day {
            compared,
            gap_ms: 1,
            ..Day::default()
        };
        assert_eq!(judge(&[day(9)]).verdict, Verdict::NotYet);
        assert_eq!(judge(&[day(0)]).verdict, Verdict::DidNotRun);
    }

    /// The service keeps two requests of one agent for one path apart. When the
    /// longer one is released, the path is held until the end of the other.
    #[test]
    fn fos_lfrzt_1_the_longer_of_two_requests_can_be_released() {
        let from_ms = 20_000 * DAY_MS;
        let grant = |id, minutes: u64| Event::Grant {
            id,
            claim: Claim {
                agent: "ann".into(),
                pattern: "a".into(),
            },
            exclusive: true,
            end_ms: from_ms + minutes * 60_000,
        };
        let (id, forced) = (2, false);
        let events = [grant(1, 10), grant(2, 30), Event::Release { id, forced }];
        let row = |(at, event)| Row {
            at_ms: from_ms + at,
            project: "project".into(),
            event,
        };
        let recording = Recording {
            from_ms,
            until_ms: from_ms + DAY_MS,
            rows: (1..).zip(events).map(row).collect(),
            coverage: BTreeMap::new(),
        };
        let (tally, _) = run(&[recording], Fault::None);
        assert!(tally.details.is_empty(), "{:?}", tally.details);
        assert_eq!(tally.compared["grant"], 2);
        assert_eq!(tally.compared["end"], 1);
        assert_eq!(tally.apart["one_lease_per_path"], 1);
    }

    /// Somebody looks every day for 14 days, and the true rate is the limit. The
    /// rule may be wrong in 5% of runs. The usual 95% bound is not made for that.
    #[test]
    fn fos_lfrzt_1_looking_every_day_does_not_break_the_rule() {
        const RUNS: u64 = 4000;
        // The chance of at most this many disagreements, if the rate is the limit.
        let chance = |disagreed: u64, operations: u64| {
            let mean = operations as f64 * LIMIT;
            let mut term = (-mean).exp();
            let mut sum = term;
            for k in 1..=disagreed {
                term *= mean / k as f64;
                sum += term;
            }
            sum
        };
        for each_day in [600, 1000, 3000] {
            let mut dice = Dice(each_day);
            let (mut wrong, mut wrong_bound) = (0, 0);
            for _ in 0..RUNS {
                let (mut disagreed, mut next) = (0, dice.gap(LIMIT));
                let (mut stopped, mut stopped_bound) = (false, false);
                for day in 1..=DAYS as u64 {
                    let operations = day * each_day;
                    while next <= operations {
                        disagreed += 1;
                        next += dice.gap(LIMIT);
                    }
                    stopped |= evidence(operations, disagreed, LIMIT) >= STOP_AT;
                    stopped_bound |= chance(disagreed, operations) <= 0.05;
                }
                wrong += u64::from(stopped);
                wrong_bound += u64::from(stopped_bound);
            }
            let percent = |runs: u64| runs as f64 * 100.0 / RUNS as f64;
            let (rule, bound) = (percent(wrong), percent(wrong_bound));
            println!("{each_day} a day: rule {rule:.1}%, fixed bound {bound:.1}%");
            assert!(rule <= 5.0 && bound > 5.0, "{each_day}: {rule} {bound}");
        }
    }

    #[test]
    fn fos_lfrzt_1_times_and_decimals_of_others_are_read() {
        for (text, expected) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2000-03-01T00:00:00+00:00", Some(951_868_800_000_000)),
            ("2024-02-29T12:00:00.5Z", Some(1_709_208_000_500_000)),
            ("2000-02-29T00:00:00Z", Some(951_782_400_000_000)),
            ("2026-12-22T08:16:18.268327Z", Some(1_797_927_378_268_327)),
            ("2026-02-29T00:00:00Z", None),
            ("2026-02-30T00:00:00Z", None),
            ("2026-04-31T00:00:00Z", None),
            ("2100-02-29T00:00:00Z", None),
            ("2026-2-03T01:02:03Z", None),
            ("+2026-02-03T01:02:03Z", None),
            ("2026-12-22T08:16:18", None),
            ("2026-12-22T08:16:18+01:00", None),
            ("2026-13-22T08:16:18Z", None),
            ("2026-12-22T08:16:18.Z", None),
            ("2026-12-22", None),
        ] {
            assert_eq!(micros(text), expected, "{text}");
        }
        let row = r#"{"a":1.5,"b":"-0 \" 1.5 \\","c":[-0,1e3,-7,99999999999999999999,true]}"#;
        let plain = r#"{"a":null,"b":"-0 \" 1.5 \\","c":[null,null,-7,null,true]}"#;
        assert_eq!(parse_foreign(row), parse_json(plain).ok());
        assert_eq!(parse_foreign(r#"{"a":"cut"#), None);
    }

    /// `fnmatch` for patterns with stars. They match slashes too.
    fn fnmatch(pattern: &[u8], name: &[u8]) -> bool {
        match pattern.split_first() {
            None => name.is_empty(),
            Some((b'*', rest)) => (0..=name.len()).any(|at| fnmatch(rest, &name[at..])),
            Some((first, rest)) => name.first() == Some(first) && fnmatch(rest, &name[1..]),
        }
    }

    fn overlaps(a: &str, b: &str) -> bool {
        fnmatch(a.as_bytes(), b.as_bytes()) || fnmatch(b.as_bytes(), a.as_bytes())
    }

    const PATTERNS: [&str; 12] = [
        "a", "a/x", "a/y", "a/**", "a/*", "a/**/*", "a/x/k", "ab", "b/z", "b/**", "c", "*.md",
    ];

    #[test]
    fn fos_lfrzt_1_the_rule_of_the_service_is_fnmatch() {
        let plain = || PATTERNS.into_iter().filter(|p| plane_path(p, true).is_ok());
        for a in plain() {
            for b in plain() {
                assert_eq!(service_overlaps(a, b), overlaps(a, b), "{a} {b}");
            }
        }
        assert_eq!(plane_path("a/**/*", true).as_deref(), Ok("a"));
        assert_eq!(plane_path("a", false), Err("shared"));
        assert_eq!(plane_path("*.md", true), Err("glob"));
        assert_eq!(plane_path("a/{x,y}", true), Err("glob"));
        assert_eq!(plane_path("../a", true), Err("path_outside"));
    }

    /// The service as its documentation has it: a reservation for each granted
    /// request. It refuses one if somebody else holds an exclusive one that
    /// overlaps.
    fn service(seed: u64, calls: i64) -> Recording {
        let (mut dice, mut rows) = (Dice(seed), Vec::new());
        let mut held: Vec<(i64, Claim, bool, u64)> = Vec::new();
        let from_ms = 20_000 * DAY_MS;
        let mut at_ms = from_ms;
        for id in 1..=calls {
            at_ms += 1 + dice.below(300_000);
            held.retain(|lease| lease.3 > at_ms);
            let ttl_ms = 60_000 * (1 + dice.below(30));
            let pick = dice.below(held.len().max(1) as u64) as usize;
            let what = if held.is_empty() { 9 } else { dice.below(10) };
            let event = if what < 2 {
                held[pick].3 += ttl_ms;
                Event::Renewal {
                    id: held[pick].0,
                    end_ms: held[pick].3,
                }
            } else if what < 5 {
                Event::Release {
                    id: held.swap_remove(pick).0,
                    forced: dice.below(8) == 0,
                }
            } else {
                let claim = Claim {
                    agent: format!("agent{}", dice.below(4)),
                    pattern: PATTERNS[dice.below(12) as usize].to_owned(),
                };
                let exclusive = dice.below(10) != 0;
                let holders = held.iter().filter(|(_, other, theirs, _)| {
                    let same = overlaps(&other.pattern, &claim.pattern);
                    *theirs && other.agent != claim.agent && same
                });
                let holders: Vec<Claim> = holders.map(|lease| lease.1.clone()).collect();
                if holders.is_empty() {
                    let end_ms = at_ms + ttl_ms;
                    held.push((id, claim.clone(), exclusive, end_ms));
                    Event::Grant {
                        id,
                        claim,
                        exclusive,
                        end_ms,
                    }
                } else {
                    Event::Refusal {
                        claim,
                        exclusive,
                        ttl_ms,
                        holders,
                    }
                }
            };
            let project = "project".to_owned();
            rows.push(Row {
                at_ms,
                project,
                event,
            });
        }
        Recording {
            from_ms,
            until_ms: at_ms + 1,
            rows,
            coverage: BTreeMap::new(),
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Fault {
        None,
        MissedConflict,
        /// One millisecond too early, and the reply does not say so.
        EarlyEnd,
        /// The path stays taken until somebody looks.
        LostRelease,
    }

    /// Compare with real planes that have this fault, and count how often it struck.
    fn run(recordings: &[Recording], fault: Fault) -> (Tally, u64) {
        static RUNS: AtomicU64 = AtomicU64::new(0);
        let (root, _) = profile(&format!("shadow-{}", RUNS.fetch_add(1, Ordering::SeqCst)));
        let struck = std::cell::Cell::new(0);
        let strike = || struck.set(struck.get() + 1);
        let mut nth = 0;
        let tally = compare(recordings, || {
            nth += 1;
            let mut planes = Planes::new(root.join(nth.to_string()))?;
            let mut lost: Option<(String, String)> = None;
            let strike = &strike;
            let plane = move |question: &Question<'_>| {
                let mut asked = question.clone();
                if let Some((agent, path)) = lost.take() {
                    let seen = question.call == Call::Show && question.path == path;
                    let answer = seen.then(|| planes.ask(question)).transpose()?;
                    planes.ask(&Question {
                        agent: &agent,
                        path: &path,
                        call: Call::Release,
                        ..asked
                    })?;
                    if let Some(answer) = answer {
                        strike();
                        return Ok(answer);
                    }
                }
                match (fault, question.call) {
                    (Fault::EarlyEnd, Call::Acquire { ttl_ms }) => {
                        asked.call = Call::Acquire { ttl_ms: ttl_ms - 1 };
                    }
                    (Fault::LostRelease, Call::Release) => {
                        lost = Some((question.agent.to_owned(), question.path.to_owned()));
                        return Ok(Answer::Free);
                    }
                    _ => {}
                }
                let mut answer = planes.ask(&asked)?;
                if let (
                    Call::Acquire { ttl_ms },
                    Answer::Held {
                        holder,
                        end_ms,
                        again: false,
                        ..
                    },
                ) = (question.call, &mut answer)
                {
                    let refused = holder != question.agent;
                    if (fault, refused) == (Fault::EarlyEnd, false)
                        || (fault, refused) == (Fault::MissedConflict, true)
                    {
                        strike();
                        *holder = question.agent.to_owned();
                        *end_ms = question.at_ms + ttl_ms;
                    }
                }
                Ok(answer)
            };
            Ok(Box::new(plane) as Box<Plane<'_>>)
        });
        fs::remove_dir_all(&root).unwrap();
        (tally.unwrap(), struck.get())
    }

    fn disagreed(tally: &Tally) -> u64 {
        tally.days.iter().map(|day| day.disagreed).sum()
    }

    fn events(tally: &Tally) -> BTreeSet<&str> {
        let details = tally.details.iter();
        details.filter_map(|d| d.get("event")?.as_str()).collect()
    }

    #[test]
    fn fos_lfrzt_1_a_correct_plane_agrees_and_each_seeded_fault_is_found() {
        let recording = service(7, 260);
        let text = recording.to_text();
        assert_eq!(Recording::from_text(&text).unwrap(), recording);
        let last_line = text.trim_end().rfind('\n').unwrap();
        assert!(Recording::from_text(&text[..=last_line]).is_err());

        let one = std::slice::from_ref(&recording);
        let (honest, _) = run(one, Fault::None);
        println!("compared {:?}, apart {:?}", honest.compared, honest.apart);
        assert!(honest.details.is_empty(), "{:?}", honest.details);
        for what in ["grant", "refusal", "renewal", "release", "end"] {
            assert!(honest.compared.get(what) > Some(&3), "{what}");
        }
        for why in [
            "shared",
            "glob",
            "subtree",
            "one_lease_per_path",
            "forced_release",
        ] {
            assert!(honest.apart.contains_key(why), "{why}: {:?}", honest.apart);
        }
        // Every row is compared, or left out for a reason that is counted.
        let seen: u64 = honest.compared.values().chain(honest.apart.values()).sum();
        let ends = honest.compared["end"];
        assert_eq!(seen - ends, recording.rows.len() as u64);

        let (tally, struck) = run(one, Fault::MissedConflict);
        assert!(struck > 3 && disagreed(&tally) >= honest.compared["refusal"]);
        assert!(events(&tally).contains("refusal"), "{:?}", tally.details);
        let (tally, struck) = run(one, Fault::EarlyEnd);
        assert!(struck > 3 && disagreed(&tally) > 3);
        assert!(events(&tally).contains("end"), "{:?}", tally.details);
        let (tally, struck) = run(one, Fault::LostRelease);
        assert_eq!(disagreed(&tally), struck, "{:?}", tally.details);
        assert!(struck > 3 && events(&tally) == BTreeSet::from(["release"]));
    }

    /// The part of a recording between two times, as the archive gives it: with
    /// what is still held at its start.
    fn part(whole: &Recording, from_ms: u64, until_ms: u64) -> Recording {
        let mut held: BTreeMap<i64, Vec<Row>> = BTreeMap::new();
        let mut inside = Vec::new();
        for row in whole.rows.iter().filter(|row| row.at_ms < until_ms) {
            match &row.event {
                _ if row.at_ms >= from_ms => inside.push(row.clone()),
                Event::Grant { id, .. } | Event::Renewal { id, .. } => {
                    held.entry(*id).or_default().push(row.clone());
                }
                Event::Release { id, .. } => {
                    held.remove(id);
                }
                Event::Refusal { .. } | Event::OrderUnknown { .. } => {}
            }
        }
        held.retain(|_, rows| match rows.last().map(|row| &row.event) {
            Some(Event::Grant { end_ms, .. } | Event::Renewal { end_ms, .. }) => *end_ms > from_ms,
            _ => false,
        });
        let mut rows: Vec<Row> = held.into_values().flatten().collect();
        rows.sort_by_key(|row| row.at_ms);
        rows.extend(inside);
        Recording {
            from_ms,
            until_ms,
            rows,
            coverage: BTreeMap::new(),
        }
    }

    /// In pieces it is the same comparison. Without one piece the planes start
    /// again behind the gap, and the report shows how long it was.
    #[test]
    fn fos_lfrzt_1_a_gap_is_seen_and_pauses_the_clock() {
        let whole = service(11, 90);
        let (first, last) = (whole.from_ms, whole.until_ms);
        let (one, two) = (first + (last - first) / 3, first + (last - first) / 2);
        let [start, middle, end] =
            [(first, one), (one, two), (two, last)].map(|(from, until)| part(&whole, from, until));
        let (all, _) = run(std::slice::from_ref(&whole), Fault::None);
        let (joined, _) = run(&[start.clone(), middle, end.clone()], Fault::None);
        assert!(joined.details.is_empty(), "{:?}", joined.details);
        assert_eq!(joined.compared, all.compared);
        assert_eq!(joined.apart, all.apart);
        assert_eq!(joined.days, all.days);

        let (parted, _) = run(&[start, end.clone()], Fault::None);
        assert!(parted.details.is_empty(), "{:?}", parted.details);
        let gaps = |tally: &Tally| tally.days.iter().map(|day| day.gap_ms).sum::<u64>();
        assert_eq!(gaps(&parted), gaps(&all) + two - one);

        let free = || Ok(Box::new(|_: &Question<'_>| Ok(Answer::Free)) as Box<Plane<'_>>);
        assert!(compare(&[whole, end], free).is_err(), "they overlap");
    }

    /// 2024-10-04, midnight UTC.
    const START: u64 = 20_000 * DAY_MS;
    const ROOM: Host = Host {
        load: 100,
        free: 2 << 30,
        own: 0,
    };
    const BOUND: Host = Host {
        load: 5100,
        free: 1 << 30,
        own: 1 << 30,
    };

    /// An archive with one reservation on each of the three days from `START`.
    fn archive(root: &Path) -> PathBuf {
        let dir = root.join("mail/projects/p/file_reservations");
        fs::create_dir_all(&dir).unwrap();
        for id in 1..=3 {
            let day = format!("2024-10-0{}T0", id + 3);
            let row = JsonValue::obj(vec![
                ("id", JsonValue::Int(id)),
                ("project", JsonValue::str_val("p")),
                ("agent", JsonValue::str_val(format!("a{id}"))),
                ("path_pattern", JsonValue::str_val(format!("src/{id}"))),
                ("exclusive", JsonValue::Bool(true)),
                ("created_ts", JsonValue::str_val(format!("{day}1:00:00Z"))),
                ("expires_ts", JsonValue::str_val(format!("{day}2:00:00Z"))),
            ]);
            let path = dir.join(format!("id-{id}.json"));
            fs::write(path, row.to_canonical_string()).unwrap();
        }
        root.join("mail")
    }

    /// The parts of a report that do not depend on the key of the profile.
    fn found(report: &JsonValue) -> Vec<Option<&JsonValue>> {
        let keys = ["operations", "disagreed", "days", "compared", "apart"];
        keys.map(|key| report.get(key)).to_vec()
    }

    fn days_in(report: &JsonValue) -> usize {
        let recorded = report.get("recorded").and_then(JsonValue::as_array);
        recorded.unwrap().len()
    }

    /// Ten minutes after its end a day is recorded, by the next job that runs, and
    /// never again.
    #[test]
    fn fos_lfrzt_2_each_day_that_is_over_is_recorded_once() {
        let (root, _) = profile("shadow-daily");
        let (mail, own) = (archive(&root), root.join("profile"));
        let look = || -> Result<Host, PlaneError> { Ok(ROOM) };
        let run = |now_ms| {
            let watch = Watch::new(&look, BOUND, Duration::ZERO);
            daily(&own, &mail, &[], START, now_ms, watch).unwrap()
        };
        let end = |day: u64| START + day * DAY_MS + SETTLE_MS;
        let number = |report: &JsonValue, key| report.get(key).and_then(JsonValue::as_u64);
        for (now_ms, new, days, verdict) in [
            (end(1) - 1, 0, 0, Verdict::DidNotRun),
            (end(1), 1, 1, Verdict::NotYet),
            (end(1), 0, 1, Verdict::NotYet),
            // No job ran on the second day.
            (end(3), 2, 3, Verdict::NotYet),
            (end(4) - 1, 0, 3, Verdict::NotYet),
        ] {
            let (said, report) = run(now_ms);
            assert_eq!((said, days_in(&report)), (verdict, new), "{report:?}");
            assert_eq!(number(&report, "days_counted"), Some(days));
            assert_eq!(number(&report, "operations"), Some(days));
            assert_eq!(number(&report, "disagreed"), Some(0));
            let finds = report.get("finds_a_wrong_answer").unwrap().as_bool();
            assert_eq!(finds, (days > 0).then_some(true));
        }

        let none = BTreeSet::new();
        assert!(days_due(START + 1, end(3), &none).is_err());
        assert_eq!(days_due(START, end(60), &none).unwrap().len(), 60);
        assert!(days_due(START, end(61), &none).is_err());
        assert!(days_due(START, START - 1, &none).unwrap().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Wherever it stops, the next job goes on, and the comparison is the same.
    #[test]
    fn fos_lfrzt_2_it_stops_itself_and_loses_no_day() {
        for (now, why) in [
            (BOUND, None),
            (
                Host {
                    load: 5101,
                    ..BOUND
                },
                Some("load"),
            ),
            (
                Host {
                    free: BOUND.free - 1,
                    ..BOUND
                },
                Some("free_disk"),
            ),
            (
                Host {
                    own: BOUND.own + 1,
                    ..BOUND
                },
                Some("own_disk"),
            ),
        ] {
            assert_eq!(crossed(now, BOUND), why);
        }

        let (root, _) = profile("shadow-stops");
        let (mail, looks) = (archive(&root), Cell::new(0));
        let run = |own: &str, stop_at: u32| {
            looks.set(0);
            let look = || -> Result<Host, PlaneError> {
                looks.set(looks.get() + 1);
                let load = if looks.get() == stop_at { 5101 } else { 100 };
                Ok(Host { load, ..ROOM })
            };
            let watch = Watch::new(&look, BOUND, Duration::ZERO);
            let now_ms = START + 3 * DAY_MS + SETTLE_MS;
            daily(&root.join(own), &mail, &[], START, now_ms, watch).unwrap()
        };
        let (_, whole) = run("whole", 0);
        let all = looks.get();
        assert!(all > 15 && whole.get("stopped") == Some(&JsonValue::Null));
        for stop_at in [1, 2, all / 4, all / 2, all - 1, all] {
            let own = format!("stopped-{stop_at}");
            let (verdict, report) = run(&own, stop_at);
            let why = report.get("stopped").and_then(JsonValue::as_str);
            assert_eq!((verdict, why), (Verdict::DidNotRun, Some("load")));
            let worst = report.get("host").and_then(|host| host.get("worst"));
            assert_eq!(worst, Some(&Host { load: 5101, ..ROOM }.to_json()));
            assert_eq!(looks.get(), stop_at, "it went on after the bound");

            let (_, after) = run(&own, 0);
            assert_eq!(found(&after), found(&whole), "stopped at look {stop_at}");
            assert_eq!(days_in(&report) + days_in(&after), 3);
        }

        // What the host does not say stops it too, and creates nothing.
        let look = || -> Result<Host, PlaneError> { Err(PlaneError::Io("silent".into())) };
        let watch = Watch::new(&look, BOUND, Duration::ZERO);
        let silent = root.join("silent");
        assert!(daily(&silent, &mail, &[], START, START + 2 * DAY_MS, watch).is_err());
        assert!(!silent.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_lfrzt_2_a_comparison_that_sees_nothing_is_no_agreement() {
        use Verdict::{Agreement, DidNotRun, NotYet};
        for (finds, verdict, said) in [
            (Some(true), Agreement, Agreement),
            (Some(true), NotYet, NotYet),
            (Some(false), Agreement, DidNotRun),
            (Some(false), NotYet, DidNotRun),
            (None, Agreement, NotYet),
            (None, DidNotRun, DidNotRun),
        ] {
            assert_eq!(if_awake(finds, verdict), said);
        }

        let (root, jail) = profile("shadow-awake");
        let recording = service(5, 60);
        let mut quiet = recording.clone();
        quiet.rows.clear();
        let finds =
            |recording: &Recording| finds_a_wrong_answer(&jail, recording, &|| Ok(())).unwrap();
        assert_eq!((finds(&recording), finds(&quiet)), (Some(true), None));

        // The plane cannot have the lease in the way of the refused path, so that
        // path is free there. Only the last row can show a wrong answer.
        let claim = |agent: &str, pattern: &str| Claim {
            agent: agent.into(),
            pattern: pattern.into(),
        };
        let grant = |id, claim| Event::Grant {
            id,
            claim,
            exclusive: true,
            end_ms: START + DAY_MS / 24,
        };
        let refusal = Event::Refusal {
            claim: claim("bob", "src/a.rs"),
            exclusive: true,
            ttl_ms: 60_000,
            holders: vec![claim("ann", "src/?.rs")],
        };
        let events = [
            grant(1, claim("ann", "src/?.rs")),
            refusal,
            grant(2, claim("bob", "docs")),
        ];
        let row = |(at, event)| Row {
            at_ms: START + at,
            project: "project".into(),
            event,
        };
        let mut refused = Recording {
            from_ms: START,
            until_ms: START + DAY_MS,
            rows: (1..).zip(events).map(row).collect(),
            coverage: BTreeMap::new(),
        };
        assert_eq!(finds(&refused), Some(true));
        refused.rows.pop();
        assert_eq!(finds(&refused), None);

        // The day begins with a file below a directory that another agent holds already. The
        // service grants it, the plane does not and names that agent.
        let mut below = refused.clone();
        let events = [
            grant(1, claim("ann", "src")),
            grant(2, claim("bob", "src/a.rs")),
            grant(3, claim("bob", "docs")),
        ];
        below.rows = (1..).zip(events).map(row).collect();
        below.from_ms = START + 2;
        assert_eq!(finds(&below), Some(true));

        // Two at once would remove each other's planes.
        let first = only_one(&jail).unwrap();
        assert!(matches!(only_one(&jail), Err(PlaneError::ProfileBusy(_))));
        drop(first);
        let left = jail.resolve_rel(&format!("{PLANES}1-1")).unwrap();
        fs::create_dir(&left).unwrap();
        drop(only_one(&jail).unwrap());
        assert!(!left.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Dropping the profile lock unlocks it explicitly so a child process between
    /// `fork` and `exec` (modeled by `try_clone`) cannot keep the lock held.
    #[test]
    fn fos_lfrzt_2_dropped_lock_frees_even_with_cloned_descriptor() {
        let (root, jail) = profile("shadow-fork-lock");
        let file = open_lock(&jail).unwrap();
        let child_copy = file.try_clone().unwrap();
        let first = only_one_on(&jail, file).unwrap();
        assert!(matches!(only_one(&jail), Err(PlaneError::ProfileBusy(_))));
        drop(first);
        let second = only_one(&jail).expect("dropped lock must unlock even with a cloned fd");
        assert!(matches!(only_one(&jail), Err(PlaneError::ProfileBusy(_))));
        drop(second);
        drop(child_copy);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn fos_lfrzt_2_the_host_is_read_as_it_says() {
        assert_eq!(load_in("0.52 12.345 0.59 1/389 12345\n"), Some(1235));
        assert_eq!(load_in("{ 100.99 98.70 60.12 }\n"), Some(9870));
        assert_eq!(load_in("0.52"), None);
        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                  map auto home 1000 400 600 40% /a b\n";
        assert_eq!(free_in(df), Some(600 * 1024));
        assert_eq!(free_in("df: no such file"), None);
        let here = host_of(Path::new("/not/there/yet")).unwrap();
        assert!(here.free > 0 && here.own == 0);

        let limits = |memory: &str| {
            format!(
                "Limit   Soft   Hard   Units\nMax address space   {memory}   {memory}   bytes\n"
            )
        };
        let status =
            |cpus: &str| format!("Name:\tx\nCpus_allowed:\t3\nCpus_allowed_list:\t{cpus}\n");
        let stat_with = |nice: &str, policy: Option<&str>| {
            let mut fields = vec!["0"; 39];
            fields[0] = "S";
            fields[16] = nice;
            if let Some(p) = policy {
                fields[38] = p;
            } else {
                fields.truncate(38);
            }
            format!("7 (a) b) {}", fields.join(" "))
        };
        let held = |memory, cpus, stat: Option<&str>| held_to(&limits(memory), &status(cpus), stat);
        let full_stat = stat_with("19", Some("0"));
        let most = held("4294967296", "3,62", Some(&full_stat)).unwrap();
        assert_eq!(most.memory_bytes, 4_294_967_296);
        assert_eq!(most.processors, 2);
        assert_eq!(
            most.start_priority,
            Priority {
                nice: Some(19),
                policy: Some(0),
            }
        );
        assert!(held("4294967296", "62-63", Some(&full_stat)).is_ok());
        // A nice value other than 19 or a missing/unreadable stat does not refuse;
        // unreadable or missing nice/policy fields stay None (reported as null).
        let nice5 = held("4294967296", "0,1", Some(&stat_with("5", Some("5")))).unwrap();
        assert_eq!(
            nice5.start_priority,
            Priority {
                nice: Some(5),
                policy: Some(5),
            }
        );
        let no_policy = held("4294967296", "0", Some(&stat_with("19", None))).unwrap();
        assert_eq!(
            no_policy.start_priority,
            Priority {
                nice: Some(19),
                policy: None,
            }
        );
        let no_stat = held("4294967296", "0", None).unwrap();
        assert_eq!(
            no_stat.start_priority,
            Priority {
                nice: None,
                policy: None,
            }
        );
        for (memory, cpus, needle) in [
            ("4294967297", "0", "memory_bytes=4294967297"),
            ("unlimited", "0", "memory_bytes=`unlimited`"),
            ("4294967296", "0-2", "processors=3"),
            ("4294967296", "0,2-3", "processors=3"),
        ] {
            let err = held(memory, cpus, Some(&full_stat)).expect_err("must refuse");
            assert!(
                err.contains(needle),
                "{memory} {cpus}: expected `{needle}` in `{err}`"
            );
        }
        let empty_err = held_to("", "", None).expect_err("empty proc must fail");
        assert!(empty_err.contains("Max address space"));
        assert!(empty_err.contains("Cpus_allowed_list:"));
    }

    /// Priority is asked for, not enforced: a job with nice 5 in its 2 processors
    /// and 4 GiB starts; 3 processors or more memory are refused naming each value;
    /// start and end priority values that differ are both reported, and missing
    /// fields are null.
    #[test]
    fn fos_lfrzt_2_priority_is_reported_start_and_end_and_only_cpus_and_memory_refuse() {
        let (root, _) = profile("shadow-priority-report");
        let mail = archive(&root);
        let limits = |memory: &str| {
            format!(
                "Limit   Soft   Hard   Units\nMax address space   {memory}   {memory}   bytes\n"
            )
        };
        let status = |cpus: &str| format!("Name:\tx\nCpus_allowed_list:\t{cpus}\n");
        let stat = |nice: &str, policy: &str| {
            let mut fields = vec!["0"; 39];
            fields[0] = "S";
            fields[16] = nice;
            fields[38] = policy;
            format!("7 (comm) x) {}", fields.join(" "))
        };
        let look = || -> Result<Host, PlaneError> { Ok(ROOM) };
        let now_ms = START + DAY_MS + SETTLE_MS;

        // 1. nice=5 inside 2 processors and 4 GiB starts; start != end priority both appear.
        let ok_dir = root.join("nice5");
        let start_stat = stat("5", "5");
        let end_stat = stat("5", "0");
        let (verdict, rep) = shadow_daily_with(
            &ok_dir,
            &mail,
            &[],
            START,
            now_ms,
            Watch::new(&look, BOUND, Duration::ZERO),
            false,
            || held_to(&limits("4294967296"), &status("0,1"), Some(&start_stat)),
            || priority_in(&end_stat),
        )
        .expect("nice=5 in 2 CPUs and 4 GiB must start");
        assert_eq!(verdict, Verdict::NotYet);
        let proc_obj = rep.get("process").expect("process object");
        assert_eq!(
            proc_obj.get("memory_bytes").and_then(JsonValue::as_u64),
            Some(4_294_967_296)
        );
        assert_eq!(
            proc_obj.get("processors").and_then(JsonValue::as_u64),
            Some(2)
        );
        let prio = proc_obj.get("priority").expect("priority object");
        let start = prio.get("start").expect("start priority");
        let end = prio.get("end").expect("end priority");
        assert_eq!(start.get("nice"), Some(&JsonValue::Int(5)));
        assert_eq!(start.get("policy"), Some(&JsonValue::Int(5)));
        assert_eq!(end.get("nice"), Some(&JsonValue::Int(5)));
        assert_eq!(end.get("policy"), Some(&JsonValue::Int(0)));

        // Start=19/0 -> end=5/0 (ananicy-cpp reset during run) reports both values.
        let reset_dir = root.join("reset");
        let s19 = stat("19", "0");
        let s5 = stat("5", "0");
        let (_, rep_reset) = shadow_daily_with(
            &reset_dir,
            &mail,
            &[],
            START,
            now_ms,
            Watch::new(&look, BOUND, Duration::ZERO),
            false,
            || held_to(&limits("4294967296"), &status("0,1"), Some(&s19)),
            || priority_in(&s5),
        )
        .unwrap();
        let p = rep_reset.get("process").unwrap().get("priority").unwrap();
        assert_eq!(
            p.get("start").unwrap().get("nice"),
            Some(&JsonValue::Int(19))
        );
        assert_eq!(p.get("end").unwrap().get("nice"), Some(&JsonValue::Int(5)));

        // Unreadable/missing nice or policy is reported as null, never guessed.
        let null_dir = root.join("null-prio");
        let (_, rep_null) = shadow_daily_with(
            &null_dir,
            &mail,
            &[],
            START,
            now_ms,
            Watch::new(&look, BOUND, Duration::ZERO),
            false,
            || held_to(&limits("4294967296"), &status("0"), None),
            || priority_in("7 (comm) S short"),
        )
        .unwrap();
        let pn = rep_null.get("process").unwrap().get("priority").unwrap();
        assert_eq!(pn.get("start").unwrap().get("nice"), Some(&JsonValue::Null));
        assert_eq!(
            pn.get("start").unwrap().get("policy"),
            Some(&JsonValue::Null)
        );
        assert_eq!(pn.get("end").unwrap().get("nice"), Some(&JsonValue::Null));
        assert_eq!(pn.get("end").unwrap().get("policy"), Some(&JsonValue::Null));

        // 2. Three processors or more than 4 GiB are still refused, each with its
        // value in the text, asking for nice/ionice while naming only the two real bounds.
        for (name, mem, cpus, needle) in [
            ("three-cpus", "4294967296", "0-2", "processors=3"),
            (
                "too-much-mem",
                "4294967297",
                "0,1",
                "memory_bytes=4294967297",
            ),
        ] {
            let refused_dir = root.join(name);
            let err = shadow_daily_with(
                &refused_dir,
                &mail,
                &[],
                START,
                now_ms,
                Watch::new(&look, BOUND, Duration::ZERO),
                false,
                || held_to(&limits(mem), &status(cpus), Some(&s19)),
                || priority_in(&s19),
            )
            .expect_err("over-limit process must be refused");
            let msg = err.to_string();
            assert!(!refused_dir.exists(), "{name} must not create profile");
            assert!(
                msg.contains(needle),
                "{name}: expected `{needle}` in `{msg}`"
            );
            assert!(
                msg.contains("2 processors and 4 GiB of address space"),
                "{name}: refusal must name only the two real bounds: `{msg}`"
            );
            assert!(
                !msg.contains("and the lowest priority"),
                "{name}: refusal must not claim priority as a hard condition: `{msg}`"
            );
            assert!(
                msg.contains("nice -n 39 ionice -c 3"),
                "{name}: start command must still ask for lowest priority: `{msg}`"
            );
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Both host stop rules (`load` and `free_disk`) stop the job both before it
    /// starts (creating nothing) and in the middle of its work (resuming cleanly
    /// to the exact same result).
    #[test]
    fn fos_lfrzt_2_load_and_free_disk_stop_before_start_and_mid_work() {
        let (root, _) = profile("shadow-stop-rules");
        let mail = archive(&root);
        let now_ms = START + 3 * DAY_MS + SETTLE_MS;

        let looks = Cell::new(0u32);
        let look_ok = || -> Result<Host, PlaneError> {
            looks.set(looks.get() + 1);
            Ok(ROOM)
        };
        let (_, whole) = daily(
            &root.join("whole"),
            &mail,
            &[],
            START,
            now_ms,
            Watch::new(&look_ok, BOUND, Duration::ZERO),
        )
        .unwrap();
        let total_looks = looks.get();
        assert!(total_looks > 10);

        for (rule, tripped) in [
            (
                "load",
                Host {
                    load: BOUND.load + 1,
                    ..ROOM
                },
            ),
            (
                "free_disk",
                Host {
                    free: BOUND.free - 1,
                    ..ROOM
                },
            ),
        ] {
            // Before start (look 1): stops before creating profile or recording anything.
            let pre_dir = root.join(format!("{rule}-pre"));
            looks.set(0);
            let look_pre = || -> Result<Host, PlaneError> {
                looks.set(looks.get() + 1);
                Ok(tripped)
            };
            let (verdict, rep) = daily(
                &pre_dir,
                &mail,
                &[],
                START,
                now_ms,
                Watch::new(&look_pre, BOUND, Duration::ZERO),
            )
            .unwrap();
            assert_eq!(verdict, Verdict::DidNotRun, "{rule} pre-start");
            assert_eq!(
                rep.get("stopped").and_then(JsonValue::as_str),
                Some(rule),
                "{rule} pre-start stopped"
            );
            assert_eq!(looks.get(), 1, "{rule} pre-start went past first check");
            assert_eq!(days_in(&rep), 0, "{rule} pre-start recorded a day");
            assert!(
                !pre_dir.exists(),
                "{rule} pre-start must not create profile directory"
            );

            // Mid-work (halfway through): stops at that check, then next run finishes identically.
            let mid_dir = root.join(format!("{rule}-mid"));
            let stop_at = total_looks / 2;
            looks.set(0);
            let look_mid = || -> Result<Host, PlaneError> {
                looks.set(looks.get() + 1);
                Ok(if looks.get() == stop_at {
                    tripped
                } else {
                    ROOM
                })
            };
            let (verdict_mid, rep_mid) = daily(
                &mid_dir,
                &mail,
                &[],
                START,
                now_ms,
                Watch::new(&look_mid, BOUND, Duration::ZERO),
            )
            .unwrap();
            assert_eq!(verdict_mid, Verdict::DidNotRun, "{rule} mid-work");
            assert_eq!(
                rep_mid.get("stopped").and_then(JsonValue::as_str),
                Some(rule),
                "{rule} mid-work stopped"
            );
            assert_eq!(
                looks.get(),
                stop_at,
                "{rule} mid-work continued past tripped check"
            );
            assert_eq!(
                rep_mid.get("host").and_then(|h| h.get("worst")),
                Some(&tripped.to_json()),
                "{rule} mid-work worst"
            );

            // Resume under healthy host finishes all 3 days with the exact same comparison.
            let look_resume = || -> Result<Host, PlaneError> { Ok(ROOM) };
            let (_, rep_after) = daily(
                &mid_dir,
                &mail,
                &[],
                START,
                now_ms,
                Watch::new(&look_resume, BOUND, Duration::ZERO),
            )
            .unwrap();
            assert_eq!(found(&rep_after), found(&whole), "{rule} mid-work resume");
            assert_eq!(days_in(&rep_mid) + days_in(&rep_after), 3);
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Build `DAYS` full days with `per_day` disjoint grants each (`DAYS * per_day > 4_173`).
    fn fourteen_days_of_grants(per_day: u64) -> Vec<Recording> {
        let mut recs = Vec::with_capacity(DAYS);
        let mut next_id = 1i64;
        for d in 0..DAYS as u64 {
            let from_ms = START + d * DAY_MS;
            let mut rows = Vec::with_capacity(per_day as usize);
            for i in 0..per_day {
                let at_ms = from_ms + 1_000 + i * 1_000;
                rows.push(Row {
                    at_ms,
                    project: "p".into(),
                    event: Event::Grant {
                        id: next_id,
                        claim: Claim {
                            agent: "ann".into(),
                            pattern: format!("d{d}/f{i}"),
                        },
                        exclusive: true,
                        end_ms: at_ms + 60_000,
                    },
                });
                next_id += 1;
            }
            recs.push(Recording {
                from_ms,
                until_ms: from_ms + DAY_MS,
                rows,
                coverage: BTreeMap::new(),
            });
        }
        recs
    }

    /// Item 1: Pre-start disagreements (at the start and after a gap) must count once
    /// on the first day the recording covers, be marked in the report as from before,
    /// never turn an empty day into a counted day, and never leave `after_a_disagreement`
    /// as the only trace.
    #[test]
    fn fos_lfrzt_2_pre_start_disagreement_counts_once_on_first_day_and_after_gap() {
        let claim = Claim {
            agent: "ann".into(),
            pattern: "src/a.rs".into(),
        };
        let rec = Recording {
            from_ms: START,
            until_ms: START + DAY_MS,
            rows: vec![
                Row {
                    at_ms: START - 60_000,
                    project: "p".into(),
                    event: Event::Grant {
                        id: 1,
                        claim: claim.clone(),
                        exclusive: true,
                        end_ms: START + 600_000,
                    },
                },
                Row {
                    at_ms: START + 60_000,
                    project: "p".into(),
                    event: Event::Renewal {
                        id: 1,
                        end_ms: START + 1_200_000,
                    },
                },
                Row {
                    at_ms: START + 120_000,
                    project: "p".into(),
                    event: Event::Release {
                        id: 1,
                        forced: false,
                    },
                },
            ],
            coverage: BTreeMap::new(),
        };
        let wrong_end_plane = || {
            let plane = |q: &Question<'_>| match q.call {
                Call::Acquire { ttl_ms } => Ok(Answer::Held {
                    holder: q.agent.to_owned(),
                    path: q.path.to_owned(),
                    end_ms: q.at_ms + ttl_ms + 5_000,
                    again: false,
                }),
                _ => Ok(Answer::Free),
            };
            Ok(Box::new(plane) as Box<Plane<'_>>)
        };
        let tally = compare(&[rec], wrong_end_plane).unwrap();
        let judgement = judge(&tally.days);
        let rep = report(&tally, &judgement, judgement.verdict, Vec::new());
        assert_eq!(disagreed(&tally), 1, "details={:?}", tally.details);
        assert_eq!(tally.days[0].disagreed, 1);
        assert!(
            !tally.days[0].counts(),
            "a pre-start disagreement alone must not turn a zero-op day into a counted day"
        );
        assert_eq!(judgement.days_counted, 0);
        assert_eq!(judgement.verdict, Verdict::NotYet);
        assert_eq!(
            rep.get("disagreed_from_before").and_then(JsonValue::as_u64),
            Some(1)
        );
        assert_eq!(tally.details.len(), 1);
        assert_eq!(
            tally.details[0]
                .get("from_before")
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(tally.apart.get("after_a_disagreement"), Some(&2));

        // After a gap (day 1 ok, day 2 missing, day 3 starts with a pre-start disagreement).
        let day1 = Recording {
            from_ms: START,
            until_ms: START + DAY_MS,
            rows: vec![Row {
                at_ms: START + 1_000,
                project: "p".into(),
                event: Event::Grant {
                    id: 1,
                    claim: Claim {
                        agent: "bob".into(),
                        pattern: "docs/ok.md".into(),
                    },
                    exclusive: true,
                    end_ms: START + 61_000,
                },
            }],
            coverage: BTreeMap::new(),
        };
        let day3_start = START + 2 * DAY_MS;
        let day3 = Recording {
            from_ms: day3_start,
            until_ms: day3_start + DAY_MS,
            rows: vec![
                Row {
                    at_ms: day3_start - 30_000,
                    project: "p".into(),
                    event: Event::Grant {
                        id: 2,
                        claim,
                        exclusive: true,
                        end_ms: day3_start + 600_000,
                    },
                },
                Row {
                    at_ms: day3_start + 10_000,
                    project: "p".into(),
                    event: Event::Release {
                        id: 2,
                        forced: false,
                    },
                },
            ],
            coverage: BTreeMap::new(),
        };
        let gap_tally = compare(&[day1, day3], || {
            let plane = |q: &Question<'_>| match q.call {
                Call::Acquire { ttl_ms } if q.path == "src/a.rs" => Ok(Answer::Held {
                    holder: q.agent.to_owned(),
                    path: q.path.to_owned(),
                    end_ms: q.at_ms + ttl_ms + 5_000,
                    again: false,
                }),
                Call::Acquire { ttl_ms } => Ok(Answer::Held {
                    holder: q.agent.to_owned(),
                    path: q.path.to_owned(),
                    end_ms: q.at_ms + ttl_ms,
                    again: false,
                }),
                Call::Show if q.path == "docs/ok.md" && q.at_ms < START + 61_000 => {
                    Ok(Answer::Held {
                        holder: "bob".into(),
                        path: "docs/ok.md".into(),
                        end_ms: START + 61_000,
                        again: false,
                    })
                }
                _ => Ok(Answer::Free),
            };
            Ok(Box::new(plane) as Box<Plane<'_>>)
        })
        .unwrap();
        assert_eq!(gap_tally.days[0].disagreed, 0);
        assert_eq!(gap_tally.days[1].disagreed, 0);
        assert_eq!(
            gap_tally.days[2].disagreed, 1,
            "pre-start disagreement after gap must count on day 3 (first day recording covers): {:?}",
            gap_tally.days
        );
        assert_eq!(
            gap_tally.details[0]
                .get("from_before")
                .and_then(JsonValue::as_bool),
            Some(true)
        );
    }

    /// Item 1 planted wrong plane: a plane that gives a wrong answer from before day 1
    /// (and one that gives a wrong answer on day 1) must not reach agreement over
    /// 14 days with > 4,173 operations.
    #[test]
    fn fos_lfrzt_2_planted_wrong_plane_from_day_one_never_reaches_agreement() {
        let mut recs = fourteen_days_of_grants(320); // 4,480 ops (> 4,173, < 7,513)
        recs[0].rows.insert(
            0,
            Row {
                at_ms: START - 60_000,
                project: "p".into(),
                event: Event::Grant {
                    id: 999_999,
                    claim: Claim {
                        agent: "ann".into(),
                        pattern: "pre/start".into(),
                    },
                    exclusive: true,
                    end_ms: START + 600_000,
                },
            },
        );
        let tally = compare(&recs, || {
            let mut held: BTreeMap<String, (String, u64)> = BTreeMap::new();
            let plane = move |q: &Question<'_>| match q.call {
                Call::Acquire { ttl_ms } => {
                    let end = if q.path == "pre/start" {
                        q.at_ms + ttl_ms + 5_000
                    } else {
                        q.at_ms + ttl_ms
                    };
                    held.insert(q.path.to_owned(), (q.agent.to_owned(), end));
                    Ok(Answer::Held {
                        holder: q.agent.to_owned(),
                        path: q.path.to_owned(),
                        end_ms: end,
                        again: false,
                    })
                }
                Call::Release => {
                    held.remove(q.path);
                    Ok(Answer::Free)
                }
                Call::Show => Ok(match held.get(q.path) {
                    Some((holder, end)) if *end > q.at_ms => Answer::Held {
                        holder: holder.clone(),
                        path: q.path.to_owned(),
                        end_ms: *end,
                        again: false,
                    },
                    _ => Answer::Free,
                }),
                Call::Renew { ttl_ms } => {
                    let end = q.at_ms + ttl_ms;
                    held.insert(q.path.to_owned(), (q.agent.to_owned(), end));
                    Ok(Answer::Held {
                        holder: q.agent.to_owned(),
                        path: q.path.to_owned(),
                        end_ms: end,
                        again: false,
                    })
                }
            };
            Ok(Box::new(plane) as Box<Plane<'_>>)
        })
        .unwrap();
        let judgement = judge(&tally.days);
        assert!(judgement.operations > 4_173);
        assert_eq!(judgement.disagreed, 1);
        assert_ne!(
            judgement.verdict,
            Verdict::Agreement,
            "plane wrong from before day 1 must not reach agreement: {judgement:?}"
        );
    }

    /// Item 2: `Apart("subtree")` applies only when normalized paths overlap by whole
    /// path segments; refusing disjoint `src2` because of `src` is a disagreement in
    /// both `Replay::grant` and `Replay::refusal`.
    #[test]
    fn fos_lfrzt_2_disjoint_conflict_in_plane_is_not_hidden_as_subtree() {
        // Case A: Replay::grant refuses disjoint "src2" citing "bob" on "src".
        let rec_grant = Recording {
            from_ms: START,
            until_ms: START + DAY_MS,
            rows: vec![
                Row {
                    at_ms: START + 1_000,
                    project: "p".into(),
                    event: Event::Grant {
                        id: 1,
                        claim: Claim {
                            agent: "bob".into(),
                            pattern: "src".into(),
                        },
                        exclusive: true,
                        end_ms: START + 600_000,
                    },
                },
                Row {
                    at_ms: START + 2_000,
                    project: "p".into(),
                    event: Event::Grant {
                        id: 2,
                        claim: Claim {
                            agent: "ann".into(),
                            pattern: "src2".into(),
                        },
                        exclusive: true,
                        end_ms: START + 600_000,
                    },
                },
            ],
            coverage: BTreeMap::new(),
        };
        let tally = compare(&[rec_grant], || {
            let plane = |q: &Question<'_>| match (q.call, q.path) {
                (Call::Acquire { ttl_ms }, "src") => Ok(Answer::Held {
                    holder: q.agent.to_owned(),
                    path: "src".into(),
                    end_ms: q.at_ms + ttl_ms,
                    again: false,
                }),
                (Call::Acquire { .. }, "src2") => Ok(Answer::Held {
                    holder: "bob".into(),
                    path: "src".into(),
                    end_ms: START + 600_000,
                    again: false,
                }),
                (Call::Show, "src") => Ok(if q.at_ms < START + 600_000 {
                    Answer::Held {
                        holder: "bob".into(),
                        path: "src".into(),
                        end_ms: START + 600_000,
                        again: false,
                    }
                } else {
                    Answer::Free
                }),
                _ => Ok(Answer::Free),
            };
            Ok(Box::new(plane) as Box<Plane<'_>>)
        })
        .unwrap();
        assert_eq!(
            disagreed(&tally),
            1,
            "grant disjoint conflict src vs src2 hidden as apart={:?}",
            tally.apart
        );
        assert_eq!(tally.apart.get("subtree"), None);

        // Case B: Replay::refusal refuses "src2" citing unrelated "bob" on "src"
        // instead of the named holder "carol" on "src2".
        let rec_refusal = Recording {
            from_ms: START,
            until_ms: START + DAY_MS,
            rows: vec![
                Row {
                    at_ms: START + 1_000,
                    project: "p".into(),
                    event: Event::Grant {
                        id: 1,
                        claim: Claim {
                            agent: "bob".into(),
                            pattern: "src".into(),
                        },
                        exclusive: true,
                        end_ms: START + 600_000,
                    },
                },
                Row {
                    at_ms: START + 1_500,
                    project: "p".into(),
                    event: Event::Grant {
                        id: 2,
                        claim: Claim {
                            agent: "carol".into(),
                            pattern: "src2".into(),
                        },
                        exclusive: true,
                        end_ms: START + 600_000,
                    },
                },
                Row {
                    at_ms: START + 2_000,
                    project: "p".into(),
                    event: Event::Refusal {
                        claim: Claim {
                            agent: "ann".into(),
                            pattern: "src2".into(),
                        },
                        exclusive: true,
                        ttl_ms: 60_000,
                        holders: vec![Claim {
                            agent: "carol".into(),
                            pattern: "src2".into(),
                        }],
                    },
                },
            ],
            coverage: BTreeMap::new(),
        };
        let tally_ref = compare(&[rec_refusal], || {
            let plane = |q: &Question<'_>| match (q.call, q.agent, q.path) {
                (Call::Acquire { ttl_ms }, "bob", "src") => Ok(Answer::Held {
                    holder: "bob".into(),
                    path: "src".into(),
                    end_ms: q.at_ms + ttl_ms,
                    again: false,
                }),
                (Call::Acquire { ttl_ms }, "carol", "src2") => Ok(Answer::Held {
                    holder: "carol".into(),
                    path: "src2".into(),
                    end_ms: q.at_ms + ttl_ms,
                    again: false,
                }),
                (Call::Acquire { .. }, "ann", "src2") => Ok(Answer::Held {
                    holder: "bob".into(),
                    path: "src".into(),
                    end_ms: START + 600_000,
                    again: false,
                }),
                (Call::Show, _, "src") => Ok(if q.at_ms < START + 600_000 {
                    Answer::Held {
                        holder: "bob".into(),
                        path: "src".into(),
                        end_ms: START + 600_000,
                        again: false,
                    }
                } else {
                    Answer::Free
                }),
                (Call::Show, _, "src2") => Ok(if q.at_ms < START + 600_000 {
                    Answer::Held {
                        holder: "carol".into(),
                        path: "src2".into(),
                        end_ms: START + 600_000,
                        again: false,
                    }
                } else {
                    Answer::Free
                }),
                _ => Ok(Answer::Free),
            };
            Ok(Box::new(plane) as Box<Plane<'_>>)
        })
        .unwrap();
        assert_eq!(
            disagreed(&tally_ref),
            1,
            "refusal disjoint conflict src vs src2 hidden as apart={:?}",
            tally_ref.apart
        );
        assert_eq!(tally_ref.apart.get("subtree"), None);

        // Whole-segment subtree checks directly.
        assert!(plane_overlaps("src", "src/a"));
        assert!(plane_overlaps("src/a", "src"));
        assert!(plane_overlaps("src", "src"));
        assert!(!plane_overlaps("src", "src2"));
        assert!(!plane_overlaps("src", "src2/a"));
        assert!(!plane_overlaps("src/a", "src/a2"));
        assert!(!plane_overlaps("src/a", "src/b"));
        assert!(!plane_overlaps("", "src"));
    }

    /// Item 2 planted wrong plane: a plane that refuses neighbor `src2` when `src`
    /// is held must not reach agreement over 14 days with > 4,173 operations.
    #[test]
    fn fos_lfrzt_2_planted_wrong_plane_refusing_neighbor_src2_never_reaches_agreement() {
        let mut recs = fourteen_days_of_grants(320); // 4,480 ops (> 4,173, < 7,513)
        recs[0].rows.insert(
            0,
            Row {
                at_ms: START + 100,
                project: "p".into(),
                event: Event::Grant {
                    id: 900_001,
                    claim: Claim {
                        agent: "bob".into(),
                        pattern: "src".into(),
                    },
                    exclusive: true,
                    end_ms: START + 600_000,
                },
            },
        );
        recs[0].rows.insert(
            1,
            Row {
                at_ms: START + 200,
                project: "p".into(),
                event: Event::Grant {
                    id: 900_002,
                    claim: Claim {
                        agent: "ann".into(),
                        pattern: "src2".into(),
                    },
                    exclusive: true,
                    end_ms: START + 600_000,
                },
            },
        );
        let tally = compare(&recs, || {
            let mut held: BTreeMap<String, (String, u64)> = BTreeMap::new();
            let plane = move |q: &Question<'_>| match q.call {
                Call::Acquire { ttl_ms } => {
                    if let Some((path, (holder, end))) = held.iter().find(|(p, (h, end))| {
                        h != q.agent
                            && *end > q.at_ms
                            && (q.path.starts_with(p.as_str()) || p.starts_with(q.path))
                    }) {
                        return Ok(Answer::Held {
                            holder: holder.clone(),
                            path: path.clone(),
                            end_ms: *end,
                            again: false,
                        });
                    }
                    let end = q.at_ms + ttl_ms;
                    held.insert(q.path.to_owned(), (q.agent.to_owned(), end));
                    Ok(Answer::Held {
                        holder: q.agent.to_owned(),
                        path: q.path.to_owned(),
                        end_ms: end,
                        again: false,
                    })
                }
                Call::Release => {
                    held.remove(q.path);
                    Ok(Answer::Free)
                }
                Call::Show => Ok(match held.get(q.path) {
                    Some((holder, end)) if *end > q.at_ms => Answer::Held {
                        holder: holder.clone(),
                        path: q.path.to_owned(),
                        end_ms: *end,
                        again: false,
                    },
                    _ => Answer::Free,
                }),
                Call::Renew { ttl_ms } => {
                    let end = q.at_ms + ttl_ms;
                    held.insert(q.path.to_owned(), (q.agent.to_owned(), end));
                    Ok(Answer::Held {
                        holder: q.agent.to_owned(),
                        path: q.path.to_owned(),
                        end_ms: end,
                        again: false,
                    })
                }
            };
            Ok(Box::new(plane) as Box<Plane<'_>>)
        })
        .unwrap();
        let judgement = judge(&tally.days);
        assert!(judgement.operations > 4_173);
        assert_eq!(judgement.disagreed, 1);
        assert_ne!(
            judgement.verdict,
            Verdict::Agreement,
            "neighbor-refusing plane must not reach agreement: {judgement:?}"
        );
    }

    /// Item 3: The stopping rule stays unchanged, and the report always includes
    /// the numbers of compared refusals, renewals, and releases (even when zero).
    #[test]
    fn fos_lfrzt_2_report_includes_compared_refusals_renewals_and_releases() {
        let recs = fourteen_days_of_grants(300); // 4,200 grant-only ops
        let tally = compare(&recs, || {
            let mut held: BTreeMap<String, (String, u64)> = BTreeMap::new();
            let plane = move |q: &Question<'_>| match q.call {
                Call::Acquire { ttl_ms } => {
                    let end = q.at_ms + ttl_ms;
                    held.insert(q.path.to_owned(), (q.agent.to_owned(), end));
                    Ok(Answer::Held {
                        holder: q.agent.to_owned(),
                        path: q.path.to_owned(),
                        end_ms: end,
                        again: false,
                    })
                }
                Call::Show => Ok(match held.get(q.path) {
                    Some((holder, end)) if *end > q.at_ms => Answer::Held {
                        holder: holder.clone(),
                        path: q.path.to_owned(),
                        end_ms: *end,
                        again: false,
                    },
                    _ => Answer::Free,
                }),
                _ => Ok(Answer::Free),
            };
            Ok(Box::new(plane) as Box<Plane<'_>>)
        })
        .unwrap();
        let judgement = judge(&tally.days);
        assert_eq!(judgement.verdict, Verdict::Agreement);
        let rep = report(&tally, &judgement, judgement.verdict, Vec::new());
        let summary = rep
            .get("compared_summary")
            .expect("report must include compared_summary");
        assert_eq!(summary.get("refusals").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(summary.get("renewals").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(summary.get("releases").and_then(JsonValue::as_u64), Some(0));

        // Non-zero counts also flow into compared_summary.
        let mixed = service(7, 260);
        let (mixed_tally, _) = run(&[mixed], Fault::None);
        let mixed_j = judge(&mixed_tally.days);
        let mixed_rep = report(&mixed_tally, &mixed_j, mixed_j.verdict, Vec::new());
        let mixed_summary = mixed_rep.get("compared_summary").unwrap();
        assert_eq!(
            mixed_summary.get("refusals").and_then(JsonValue::as_u64),
            mixed_tally.compared.get("refusal").copied()
        );
        assert_eq!(
            mixed_summary.get("renewals").and_then(JsonValue::as_u64),
            mixed_tally.compared.get("renewal").copied()
        );
        assert_eq!(
            mixed_summary.get("releases").and_then(JsonValue::as_u64),
            mixed_tally.compared.get("release").copied()
        );
    }

    /// Item 4: Host-state errors (e.g. disk full inside the replay) must end the run
    /// with `Err(PlaneError::Io(_))` (`did_not_run`, exit 2), never count as a plane
    /// disagreement or agreement.
    #[test]
    fn fos_lfrzt_2_disk_full_in_plane_ends_as_did_not_run_not_disagreement() {
        use crate::witness::DiskStep;
        use crate::witness::settle_tests::{fail, fail_after};

        let (root, jail) = profile("shadow-disk-full");
        let rec = Recording {
            from_ms: START,
            until_ms: START + DAY_MS,
            rows: vec![
                Row {
                    at_ms: START + 1_000,
                    project: "p".into(),
                    event: Event::Grant {
                        id: 1,
                        claim: Claim {
                            agent: "ann".into(),
                            pattern: "src/a.rs".into(),
                        },
                        exclusive: true,
                        end_ms: START + 600_000,
                    },
                },
                Row {
                    at_ms: START + 2_000,
                    project: "p".into(),
                    event: Event::Grant {
                        id: 2,
                        claim: Claim {
                            agent: "bob".into(),
                            pattern: "src/b.rs".into(),
                        },
                        exclusive: true,
                        end_ms: START + 600_000,
                    },
                },
            ],
            coverage: BTreeMap::new(),
        };
        for steps in [
            &[DiskStep::Write][..],
            &[DiskStep::Sync][..],
            &[DiskStep::Sync, DiskStep::Cut][..],
        ] {
            let calls = Cell::new(0u32);
            let res = compare_here(
                &jail,
                std::slice::from_ref(&rec),
                &|_, _| {
                    let n = calls.get() + 1;
                    calls.set(n);
                    if n == 1 {
                        fail_after(0, steps);
                    }
                },
                &|| Ok(()),
            );
            fail(&[]);
            assert!(
                matches!(res, Err(PlaneError::Io(_))),
                "disk fault {steps:?} must end run as Err(Io), got: {:?}",
                res.map(|t| (disagreed(&t), t.details))
            );
        }

        // Verify every code in HOST_ERROR_CODES aborts compare() as Err(Io).
        for code in HOST_ERROR_CODES {
            let res = compare(std::slice::from_ref(&rec), || {
                let plane = move |_: &Question<'_>| Ok(Answer::Failed(code.to_owned()));
                Ok(Box::new(plane) as Box<Plane<'_>>)
            });
            assert!(
                matches!(res, Err(PlaneError::Io(_))),
                "host error code {code} must abort compare() as Err(Io)"
            );
        }

        // Verify HOST_ERROR_CODES matches the real codes emitted by the plane and
        // never swallows lease-rule or integrity defects.
        use crate::workflow::WorkflowError;
        let from_plane = [
            WorkflowError::from_plane(PlaneError::Io("disk".into())).code,
            WorkflowError::from_plane(PlaneError::OutcomeUnknown("sync".into())).code,
            WorkflowError::from_plane(PlaneError::ChangesRefused("unsettled".into())).code,
            WorkflowError::from_plane(PlaneError::RecordedOnly {
                seq: 1,
                reason: "view".into(),
            })
            .code,
            WorkflowError::from_plane(PlaneError::ProfileBusy("busy".into())).code,
        ];
        for code in from_plane {
            assert!(
                HOST_ERROR_CODES.contains(&code),
                "plane host code {code} missing from HOST_ERROR_CODES"
            );
        }
        let distinct: BTreeSet<&str> = HOST_ERROR_CODES.into_iter().collect();
        assert_eq!(distinct.len(), HOST_ERROR_CODES.len());
        for not_host in [
            "LEASE_CONFLICT",
            "LEASE_NOT_HELD",
            "LEASE_HOLDER_MISMATCH",
            "INVALID_ARGUMENT",
            "WITNESS_CHAIN_TAMPERED",
            "REPLY_NOT_UNDERSTOOD",
        ] {
            assert!(
                !is_host_error(not_host),
                "non-host code {not_host} must not be treated as host error"
            );
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Item 4 planted wrong plane: a plane that answers `IO_ERROR` to everything over
    /// 14 days with > 4,173 operations must end as `did_not_run` (`Err(PlaneError::Io(_))`)
    /// and never reach agreement.
    #[test]
    fn fos_lfrzt_2_planted_wrong_plane_answering_io_error_never_reaches_agreement() {
        let recs = fourteen_days_of_grants(320); // 4,480 ops (> 4,173)
        let res = compare(&recs, || {
            let plane = |_: &Question<'_>| Ok(Answer::Failed("IO_ERROR".into()));
            Ok(Box::new(plane) as Box<Plane<'_>>)
        });
        assert!(
            matches!(res, Err(PlaneError::Io(_))),
            "plane answering IO_ERROR to everything must abort as Err(Io), not produce a tally: {:?}",
            res.map(|t| judge(&t.days))
        );
    }

    fn write_archive_lease(dir: &Path, name: &str, row: JsonValue) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(name), row.to_canonical_string()).unwrap();
    }

    fn claude_pair(
        id: &str,
        tool: &str,
        asked: &str,
        answered: &str,
        args: JsonValue,
        ans: JsonValue,
    ) -> String {
        let u = JsonValue::obj(vec![
            ("type", JsonValue::str_val("assistant")),
            ("timestamp", JsonValue::str_val(asked)),
            (
                "message",
                JsonValue::obj(vec![(
                    "content",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("type", JsonValue::str_val("tool_use")),
                        ("id", JsonValue::str_val(id)),
                        ("name", JsonValue::str_val(format!("mcp__mail__{tool}"))),
                        ("input", args),
                    ])]),
                )]),
            ),
        ]);
        let r = JsonValue::obj(vec![
            ("type", JsonValue::str_val("user")),
            ("timestamp", JsonValue::str_val(answered)),
            (
                "message",
                JsonValue::obj(vec![(
                    "content",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("type", JsonValue::str_val("tool_result")),
                        ("tool_use_id", JsonValue::str_val(id)),
                        ("content", JsonValue::str_val(ans.to_canonical_string())),
                    ])]),
                )]),
            ),
        ]);
        format!("{}\n{}\n", u.to_canonical_string(), r.to_canonical_string())
    }

    /// Item 5: A partial recording from `shadow-record` must not be deleted or
    /// silently skipped; `shadow-daily` must refuse before creating a conflicting
    /// day file, name the partial file, and explain what a person can do with it.
    #[test]
    fn fos_lfrzt_2_partial_recording_names_file_and_gives_actionable_error() {
        let (root, _) = profile("shadow-partial-recording");
        let (mail, own) = (archive(&root), root.join("profile"));
        let partial_from = START + 3_600_000;
        let partial_name = name_of(partial_from);
        shadow_record(&own, &mail, &[], partial_from, START + 7_200_000).unwrap();
        let partial_path = own.join(&partial_name);
        assert!(partial_path.is_file());

        let look = || -> Result<Host, PlaneError> { Ok(ROOM) };
        let err = daily(
            &own,
            &mail,
            &[],
            START,
            START + DAY_MS + SETTLE_MS,
            Watch::new(&look, BOUND, Duration::ZERO),
        )
        .expect_err("partial recording must not be silently skipped");
        let msg = err.to_string();
        assert!(
            partial_path.is_file(),
            "partial recording must not be deleted"
        );
        assert!(
            !own.join(name_of(START)).exists(),
            "shadow-daily must fail before writing an overlapping day recording"
        );
        assert!(
            msg.contains(&partial_name),
            "error must name the partial file `{partial_name}`, got: {msg}"
        );
        assert!(
            msg.contains("--start") || msg.contains("profile") || msg.contains("move"),
            "error must explain what a person can do with the file, got: {msg}"
        );

        // Moving `--start` past the partial recording lets shadow-daily proceed cleanly
        // while still leaving the earlier partial recording untouched on disk.
        let (verdict, rep) = daily(
            &own,
            &mail,
            &[],
            START + DAY_MS,
            START + 2 * DAY_MS + SETTLE_MS,
            Watch::new(&look, BOUND, Duration::ZERO),
        )
        .unwrap();
        assert_eq!(verdict, Verdict::NotYet);
        assert_eq!(days_in(&rep), 1);
        assert!(partial_path.is_file());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Item 6: Renewals follow the service's `old_expires_ts -> new_expires_ts` chain
    /// order despite client clock skew, and renewals whose order the record cannot
    /// tell are classified as `apart["order_unknown"]`.
    #[test]
    fn fos_lfrzt_2_renewals_follow_service_chain_order_and_mark_unorderable_pair_apart() {
        let (root, _) = profile("shadow-renew-order");
        let mail = root.join("mail");
        let dir = mail.join("projects/p/file_reservations");
        write_archive_lease(
            &dir,
            "id-1.json",
            JsonValue::obj(vec![
                ("id", JsonValue::Int(1)),
                ("project", JsonValue::str_val("p")),
                ("agent", JsonValue::str_val("ann")),
                ("path_pattern", JsonValue::str_val("src/a.rs")),
                ("exclusive", JsonValue::Bool(true)),
                ("created_ts", JsonValue::str_val("2024-10-04T01:00:00Z")),
                ("expires_ts", JsonValue::str_val("2024-10-04T01:40:00Z")),
            ]),
        );
        let sess = root.join("sessions");
        fs::create_dir_all(&sess).unwrap();
        let grant_line = claude_pair(
            "c0",
            "file_reservation_paths",
            "2024-10-04T01:00:00Z",
            "2024-10-04T01:00:00.100Z",
            JsonValue::obj(vec![
                ("project_key", JsonValue::str_val("p")),
                ("agent_name", JsonValue::str_val("ann")),
            ]),
            JsonValue::obj(vec![
                (
                    "granted",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("id", JsonValue::Int(1)),
                        ("expires_ts", JsonValue::str_val("2024-10-04T01:10:00Z")),
                    ])]),
                ),
                ("conflicts", JsonValue::Array(vec![])),
            ]),
        );
        let renew = |id: &str, asked: &str, ans: &str, old: &str, new: &str| {
            claude_pair(
                id,
                "renew_file_reservations",
                asked,
                ans,
                JsonValue::obj(vec![("project_key", JsonValue::str_val("p"))]),
                JsonValue::obj(vec![(
                    "file_reservations",
                    JsonValue::Array(vec![JsonValue::obj(vec![
                        ("id", JsonValue::Int(1)),
                        ("old_expires_ts", JsonValue::str_val(old)),
                        ("new_expires_ts", JsonValue::str_val(new)),
                    ])]),
                )]),
            )
        };
        let text = format!(
            "{grant_line}{}{}{}",
            renew(
                "c1",
                "2024-10-04T01:05:00Z",
                "2024-10-04T01:05:01Z",
                "2024-10-04T01:10:00Z",
                "2024-10-04T01:20:00Z"
            ),
            renew(
                "c2",
                "2024-10-04T01:04:00Z",
                "2024-10-04T01:04:01Z",
                "2024-10-04T01:20:00Z",
                "2024-10-04T01:30:00Z"
            ),
            renew(
                "c3",
                "2024-10-04T01:06:00Z",
                "2024-10-04T01:06:01Z",
                "2024-10-04T01:30:00Z",
                "2024-10-04T01:40:00Z"
            ),
        );
        fs::write(sess.join("s.jsonl"), text).unwrap();
        let rec = read_sources(
            "k".into(),
            &mail,
            &[sess],
            START,
            START + DAY_MS,
            &|| Ok(()),
        )
        .unwrap();
        assert_eq!(Recording::from_text(&rec.to_text()).unwrap(), rec);
        let (tally, _) = run(&[rec], Fault::None);
        assert_eq!(
            disagreed(&tally),
            0,
            "clock step-back between chained renewals caused false disagreement: {:?}",
            tally.details
        );
        assert_eq!(tally.compared.get("renewal"), Some(&3));

        // Ambiguous pair: two renewals share the exact same old_expires_ts with
        // different new_expires_ts so the record cannot tell which ran first.
        let sess_amb = root.join("sessions-amb");
        fs::create_dir_all(&sess_amb).unwrap();
        let amb_text = format!(
            "{grant_line}{}{}",
            renew(
                "a1",
                "2024-10-04T01:05:00Z",
                "2024-10-04T01:05:01Z",
                "2024-10-04T01:10:00Z",
                "2024-10-04T01:20:00Z"
            ),
            renew(
                "a2",
                "2024-10-04T01:05:00Z",
                "2024-10-04T01:05:01Z",
                "2024-10-04T01:10:00Z",
                "2024-10-04T01:40:00Z"
            ),
        );
        fs::write(sess_amb.join("s.jsonl"), amb_text).unwrap();
        let rec_amb = read_sources(
            "k".into(),
            &mail,
            &[sess_amb],
            START,
            START + DAY_MS,
            &|| Ok(()),
        )
        .unwrap();
        assert_eq!(Recording::from_text(&rec_amb.to_text()).unwrap(), rec_amb);
        let (tally_amb, _) = run(&[rec_amb], Fault::None);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(disagreed(&tally_amb), 0, "details={:?}", tally_amb.details);
        assert_eq!(
            tally_amb.apart.get("order_unknown"),
            Some(&2),
            "unorderable renewal pair must be apart[\"order_unknown\"]: {:?}",
            tally_amb.apart
        );
    }

    /// Item 7: A release in the same microsecond as its grant sorts after the grant
    /// (never leaving a zombie lease), and a reversed archive clock (`released_ts < created_ts`)
    /// is classified as `apart["order_unknown"]`.
    #[test]
    fn fos_lfrzt_2_same_microsecond_release_sorts_after_grant_and_reversed_clock_is_order_unknown()
    {
        let (root, _) = profile("shadow-same-us-rel");
        let mail = root.join("mail");
        let dir = mail.join("projects/p/file_reservations");
        write_archive_lease(
            &dir,
            "id-1.json",
            JsonValue::obj(vec![
                ("id", JsonValue::Int(1)),
                ("project", JsonValue::str_val("p")),
                ("agent", JsonValue::str_val("ann")),
                ("path_pattern", JsonValue::str_val("src/a.rs")),
                ("exclusive", JsonValue::Bool(true)),
                (
                    "created_ts",
                    JsonValue::str_val("2024-10-04T01:00:00.500000Z"),
                ),
                (
                    "expires_ts",
                    JsonValue::str_val("2024-10-04T02:00:00.500000Z"),
                ),
                (
                    "released_ts",
                    JsonValue::str_val("2024-10-04T01:00:00.500000Z"),
                ),
            ]),
        );
        write_archive_lease(
            &dir,
            "id-2.json",
            JsonValue::obj(vec![
                ("id", JsonValue::Int(2)),
                ("project", JsonValue::str_val("p")),
                ("agent", JsonValue::str_val("bob")),
                ("path_pattern", JsonValue::str_val("src/a.rs")),
                ("exclusive", JsonValue::Bool(true)),
                (
                    "created_ts",
                    JsonValue::str_val("2024-10-04T01:01:00.000000Z"),
                ),
                (
                    "expires_ts",
                    JsonValue::str_val("2024-10-04T01:11:00.000000Z"),
                ),
            ]),
        );
        let rec = read_sources("k".into(), &mail, &[], START, START + DAY_MS, &|| Ok(())).unwrap();
        let (tally, _) = run(&[rec], Fault::None);
        assert!(
            tally.details.is_empty()
                && tally.compared.get("grant") == Some(&2)
                && tally.compared.get("release") == Some(&1),
            "same-us release left zombie lease: compared={:?} apart={:?} details={:?}",
            tally.compared,
            tally.apart,
            tally.details
        );

        // Reversed archive timestamps (`released_ts < created_ts`) cannot be ordered.
        let mail_rev = root.join("mail-rev");
        let dir_rev = mail_rev.join("projects/p/file_reservations");
        write_archive_lease(
            &dir_rev,
            "id-1.json",
            JsonValue::obj(vec![
                ("id", JsonValue::Int(1)),
                ("project", JsonValue::str_val("p")),
                ("agent", JsonValue::str_val("ann")),
                ("path_pattern", JsonValue::str_val("src/a.rs")),
                ("exclusive", JsonValue::Bool(true)),
                ("created_ts", JsonValue::str_val("2024-10-04T01:05:00Z")),
                ("expires_ts", JsonValue::str_val("2024-10-04T02:05:00Z")),
                ("released_ts", JsonValue::str_val("2024-10-04T01:04:00Z")),
            ]),
        );
        let rec_rev = read_sources(
            "k".into(),
            &mail_rev,
            &[],
            START,
            START + DAY_MS,
            &|| Ok(()),
        )
        .unwrap();
        assert_eq!(Recording::from_text(&rec_rev.to_text()).unwrap(), rec_rev);
        let (tally_rev, _) = run(&[rec_rev], Fault::None);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(disagreed(&tally_rev), 0, "details={:?}", tally_rev.details);
        assert_eq!(
            tally_rev.apart.get("order_unknown"),
            Some(&2),
            "reversed grant/release pair must be apart[\"order_unknown\"]: {:?}",
            tally_rev.apart
        );
    }

    /// Item 8: The recorded service (`mcp-agent-mail`) renews strictly when
    /// `expires_ts > now` in microseconds. A valid renewal in the expiry millisecond
    /// (e.g. 300 us before expiry) must stay live and be compared rather than evicted.
    #[test]
    fn fos_lfrzt_2_renewal_in_expiry_millisecond_follows_service_record() {
        let (root, _) = profile("shadow-renew-exact-end");
        let mail = root.join("mail");
        let dir = mail.join("projects/p/file_reservations");
        write_archive_lease(
            &dir,
            "id-1.json",
            JsonValue::obj(vec![
                ("id", JsonValue::Int(1)),
                ("project", JsonValue::str_val("p")),
                ("agent", JsonValue::str_val("ann")),
                ("path_pattern", JsonValue::str_val("src/a.rs")),
                ("exclusive", JsonValue::Bool(true)),
                (
                    "created_ts",
                    JsonValue::str_val("2024-10-04T01:00:00.000500Z"),
                ),
                (
                    "expires_ts",
                    JsonValue::str_val("2024-10-04T01:20:00.000500Z"),
                ),
                (
                    "released_ts",
                    JsonValue::str_val("2024-10-04T01:15:00.000000Z"),
                ),
            ]),
        );
        let sess = root.join("sessions");
        fs::create_dir_all(&sess).unwrap();
        let text = claude_pair(
            "r1",
            "renew_file_reservations",
            "2024-10-04T01:10:00.000200Z",
            "2024-10-04T01:10:00.000400Z",
            JsonValue::obj(vec![("project_key", JsonValue::str_val("p"))]),
            JsonValue::obj(vec![(
                "file_reservations",
                JsonValue::Array(vec![JsonValue::obj(vec![
                    ("id", JsonValue::Int(1)),
                    (
                        "old_expires_ts",
                        JsonValue::str_val("2024-10-04T01:10:00.000500Z"),
                    ),
                    (
                        "new_expires_ts",
                        JsonValue::str_val("2024-10-04T01:20:00.000500Z"),
                    ),
                ])]),
            )]),
        );
        fs::write(sess.join("s.jsonl"), text).unwrap();
        let rec = read_sources(
            "k".into(),
            &mail,
            &[sess],
            START,
            START + DAY_MS,
            &|| Ok(()),
        )
        .unwrap();
        let (tally, _) = run(&[rec], Fault::None);
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(disagreed(&tally), 0, "details={:?}", tally.details);
        assert_eq!(
            (
                tally.compared.get("renewal"),
                tally.compared.get("release"),
                tally.apart.get("not_held")
            ),
            (Some(&1), Some(&1), None),
            "renewal in expiry millisecond evicted live lease: compared={:?} apart={:?}",
            tally.compared,
            tally.apart
        );
    }

    /// One lease of `ann` from 01:00 on, and one renewal of it. All times are of one day.
    fn one_renewal(
        name: &str,
        released: Option<&str>,
        asked: &str,
        old_end: &str,
        new_end: &str,
    ) -> Recording {
        let at = |time: &str| format!("2024-10-04T{time}Z");
        let (root, _) = profile(name);
        let (mail, sess) = (root.join("mail"), root.join("sessions"));
        let mut lease = vec![
            ("id", JsonValue::Int(1)),
            ("project", JsonValue::str_val("p")),
            ("agent", JsonValue::str_val("ann")),
            ("path_pattern", JsonValue::str_val("src/a.rs")),
            ("exclusive", JsonValue::Bool(true)),
            ("created_ts", JsonValue::str_val(at("01:00:00"))),
            ("expires_ts", JsonValue::str_val(at(new_end))),
        ];
        if let Some(released) = released {
            lease.push(("released_ts", JsonValue::str_val(at(released))));
        }
        write_archive_lease(
            &mail.join("projects/p/file_reservations"),
            "id-1.json",
            JsonValue::obj(lease),
        );
        fs::create_dir_all(&sess).unwrap();
        let text = claude_pair(
            "r1",
            "renew_file_reservations",
            &at(asked),
            &at(asked),
            JsonValue::obj(vec![("project_key", JsonValue::str_val("p"))]),
            JsonValue::obj(vec![(
                "file_reservations",
                JsonValue::Array(vec![JsonValue::obj(vec![
                    ("id", JsonValue::Int(1)),
                    ("old_expires_ts", JsonValue::str_val(at(old_end))),
                    ("new_expires_ts", JsonValue::str_val(at(new_end))),
                ])]),
            )]),
        );
        fs::write(sess.join("s.jsonl"), text).unwrap();
        let recording = read_sources(
            "k".into(),
            &mail,
            &[sess],
            START,
            START + DAY_MS,
            &|| Ok(()),
        )
        .unwrap();
        fs::remove_dir_all(&root).unwrap();
        recording
    }

    /// The names of the events, and how many of each were compared or left out.
    fn judged(recording: Recording) -> (Vec<&'static str>, [Option<u64>; 3], Option<u64>) {
        let names = recording.rows.iter().map(|row| row.event.name()).collect();
        let (tally, _) = run(&[recording], Fault::None);
        assert_eq!(disagreed(&tally), 0, "details={:?}", tally.details);
        let compared = ["grant", "renewal", "release"].map(|e| tally.compared.get(e).copied());
        (names, compared, tally.apart.get("order_unknown").copied())
    }

    /// The service renews only while the lease lives, and it acts after it was asked.
    /// A renewal asked for later than the millisecond of the old end is no agreement.
    #[test]
    fn fos_lfrzt_2_renewal_asked_after_the_end_is_order_unknown() {
        let asked_at = |asked| {
            let name = "shadow-renew-after-the-end";
            judged(one_renewal(
                name,
                None,
                asked,
                "01:10:00.000500",
                "01:20:00.000500",
            ))
        };
        for same_millisecond in ["01:10:00.000400", "01:10:00.000999"] {
            assert_eq!(
                asked_at(same_millisecond),
                (vec!["grant", "renewal"], [Some(1), Some(1), None], None),
                "{same_millisecond}"
            );
        }
        for later in ["01:10:00.001000", "01:15:00"] {
            assert_eq!(
                asked_at(later),
                (
                    vec!["grant", "order_unknown"],
                    [Some(1), None, None],
                    Some(1)
                ),
                "{later}"
            );
        }
    }

    /// The same for a release. The release itself cannot be judged then either.
    #[test]
    fn fos_lfrzt_2_renewal_asked_after_the_release_is_order_unknown() {
        let asked_at = |asked| {
            let name = "shadow-renew-after-the-release";
            judged(one_renewal(
                name,
                Some("01:15:00"),
                asked,
                "01:30:00",
                "01:40:00",
            ))
        };
        assert_eq!(
            asked_at("01:15:00"),
            (
                vec!["grant", "renewal", "release"],
                [Some(1), Some(1), Some(1)],
                None
            ),
            "in the microsecond of the release the renewal comes first"
        );
        for later in ["01:15:00.000001", "01:20:00", "01:35:00"] {
            assert_eq!(
                asked_at(later),
                (
                    vec!["grant", "order_unknown", "release"],
                    [Some(1), None, None],
                    Some(2)
                ),
                "{later}"
            );
        }
    }

    /// Somebody has to look at a recording that cannot be read, so the error names it.
    /// That holds for a file from before the start too.
    #[test]
    fn fos_lfrzt_2_damaged_recording_is_named_in_the_error() {
        let (root, _) = profile("shadow-damaged-recording");
        let (mail, own) = (archive(&root), root.join("profile"));
        shadow_record(&own, &mail, &[], START, START + DAY_MS).unwrap();
        let name = name_of(START);
        let whole = fs::read_to_string(own.join(&name)).unwrap();
        let last_line = whole.trim_end().rfind('\n').unwrap();
        let look = || -> Result<Host, PlaneError> { Ok(ROOM) };
        for (text, why) in [
            ("", "recording line 1"),
            (&whole[..=last_line], "incomplete recording"),
        ] {
            fs::write(own.join(&name), text).unwrap();
            let compared = shadow_compare(&own).unwrap_err();
            let watch = Watch::new(&look, BOUND, Duration::ZERO);
            let (start, now) = (START + DAY_MS, START + 2 * DAY_MS + SETTLE_MS);
            let after = daily(&own, &mail, &[], start, now, watch).unwrap_err();
            for said in [compared.to_string(), after.to_string()] {
                assert!(
                    said.contains(&format!("`{name}`")) && said.contains(why),
                    "{why}: {said}"
                );
            }
            let left = fs::read_to_string(own.join(&name)).unwrap();
            assert_eq!(left, text, "the file is left as it was");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Item 9: `not_explained` has its own detail budget so 100+ `theirs` entries
    /// cannot push it out or break `finds_a_wrong_answer`.
    #[test]
    fn fos_lfrzt_2_not_explained_has_separate_room_from_theirs_in_details() {
        let (root, jail) = profile("shadow-details-cap");
        let claim = |agent: &str, pattern: &str| Claim {
            agent: agent.into(),
            pattern: pattern.into(),
        };
        let mut rows = vec![Row {
            at_ms: START - 60_000,
            project: "p".into(),
            event: Event::Grant {
                id: 1,
                claim: claim("ann", "src/a.rs"),
                exclusive: true,
                end_ms: START + 3_600_000,
            },
        }];
        for i in 0..105i64 {
            rows.push(Row {
                at_ms: START + 1_000 + i as u64,
                project: "p".into(),
                event: Event::Grant {
                    id: 2 + i,
                    claim: claim("bob", "src/a.rs"),
                    exclusive: true,
                    end_ms: START + 600_000,
                },
            });
        }
        rows.push(Row {
            at_ms: START + 5_000,
            project: "p".into(),
            event: Event::Grant {
                id: 200,
                claim: claim("carol", "docs/ok.md"),
                exclusive: true,
                end_ms: START + 600_000,
            },
        });
        let rec = Recording {
            from_ms: START,
            until_ms: START + DAY_MS,
            rows,
            coverage: BTreeMap::new(),
        };
        let finds = finds_a_wrong_answer(&jail, &rec, &|| Ok(())).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            finds,
            Some(true),
            "100+ theirs entries must not push not_explained out of details"
        );
    }

    /// Item 10: Only exact `id-<digits>.json` files are read from the archive
    /// (backups like `id-1.json.bak` or `id-1.json.tmp` are ignored).
    #[test]
    fn fos_lfrzt_2_archive_reads_exact_id_json_filenames_only() {
        let (root, _) = profile("shadow-id-bak");
        let mail = root.join("mail");
        let dir = mail.join("projects/p/file_reservations");
        let mk = |end: &str| {
            JsonValue::obj(vec![
                ("id", JsonValue::Int(1)),
                ("project", JsonValue::str_val("p")),
                ("agent", JsonValue::str_val("ann")),
                ("path_pattern", JsonValue::str_val("src/a.rs")),
                ("exclusive", JsonValue::Bool(true)),
                ("created_ts", JsonValue::str_val("2024-10-04T01:00:00Z")),
                ("expires_ts", JsonValue::str_val(end)),
            ])
        };
        write_archive_lease(&dir, "id-1.json", mk("2024-10-04T02:00:00Z"));
        write_archive_lease(&dir, "id-1.json.bak", mk("2024-10-04T01:30:00Z"));
        write_archive_lease(&dir, "id-1.json.tmp", mk("2024-10-04T01:20:00Z"));
        fs::write(dir.join("id-abc.json"), "{not json").unwrap();
        let rec = read_sources("k".into(), &mail, &[], START, START + DAY_MS, &|| Ok(())).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(rec.rows.len(), 1);
        let end_ms = match &rec.rows[0].event {
            Event::Grant { end_ms, .. } => *end_ms,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(
            (
                rec.coverage.get("archive_ids_used_twice"),
                rec.coverage.get("archive_files_unread"),
                end_ms
            ),
            (None, None, START + 2 * 3_600_000),
            "non-exact id-* files must be ignored: coverage={:?}",
            rec.coverage
        );
    }

    /// Item 11: `evidence` and `rate_below` work in log-space without `inf * 0 = NaN`,
    /// preserve the 4 spec table numbers, and match independent 80-digit Decimal checks.
    #[test]
    fn fos_lfrzt_2_evidence_and_rate_below_use_logarithms_without_overflow() {
        // Spec table boundaries remain exact.
        for (disagreed, needed) in [4173, 7513, 9286, 11_010].into_iter().enumerate() {
            let disagreed = disagreed as u64;
            assert!(evidence(needed, disagreed, LIMIT) >= STOP_AT);
            assert!(evidence(needed - 1, disagreed, LIMIT) < STOP_AT);
            assert!(rate_below(needed, disagreed) <= LIMIT);
            assert!(rate_below(needed - 1, disagreed) > LIMIT);
        }

        // Cross-checked against 80-digit Decimal reference calculation:
        // (200_000, 150) -> ev(0.001) = 202.8166..., rate_below = 0.000949483963
        let ev_a = evidence(200_000, 150, LIMIT);
        let rb_a = rate_below(200_000, 150);
        assert!(
            (ev_a - 202.8166).abs() < 1e-2,
            "ev(200k, 150) mismatch: {ev_a}"
        );
        assert!(
            (rb_a - 0.000949483963).abs() < 1e-9,
            "rate_below(200k, 150) mismatch: {rb_a} (expected ~0.000949484)"
        );

        // (711_000, 108) -> ev(0.001) = 7.666861e165 (previously NaN), rate_below = 0.000199665567
        let ev_b = evidence(711_000, 108, LIMIT);
        let rb_b = rate_below(711_000, 108);
        assert!(
            ev_b.is_finite() && ((ev_b / 7.666861e165) - 1.0).abs() < 1e-5,
            "ev(711k, 108) mismatch: {ev_b}"
        );
        assert!(
            (rb_b - 0.000199665567).abs() < 1e-9,
            "rate_below(711k, 108) mismatch: {rb_b}"
        );

        // (1_000_000, 900) -> ev(0.001) = 35.55561..., rate_below = 0.000994246348
        let ev_c = evidence(1_000_000, 900, LIMIT);
        let rb_c = rate_below(1_000_000, 900);
        assert!(
            (ev_c - 35.55561).abs() < 1e-3,
            "ev(1M, 900) mismatch: {ev_c}"
        );
        assert!(
            (rb_c - 0.000994246348).abs() < 1e-9,
            "rate_below(1M, 900) mismatch: {rb_c}"
        );

        let mut days = vec![
            Day {
                compared: 50_000,
                disagreed: 0,
                gap_ms: 0,
            };
            DAYS
        ];
        days[0] = Day {
            compared: 61_000,
            disagreed: 108,
            gap_ms: 0,
        };
        let j_b = judge(&days);
        assert_eq!(j_b.verdict, Verdict::Agreement);
        assert!(!j_b.evidence.is_nan());
    }

    /// Item 12: Live `shadow-planes-*` temporary replay directories do not count
    /// against `own_disk` (which guards persistent profile files); they are counted
    /// separately under their own bound.
    #[test]
    fn fos_lfrzt_2_live_planes_are_counted_separately_from_saved_profile_disk() {
        let (root, _) = profile("shadow-own-disk");
        let (mail, own) = (archive(&root), root.join("profile"));
        let tight = Host {
            load: 5100,
            free: 0,
            own: 1024,
        };
        let look = || -> Result<Host, PlaneError> {
            Ok(Host {
                load: 100,
                free: 2 << 30,
                own: bytes_below(&own),
            })
        };
        let (v1, r1) = daily(
            &own,
            &mail,
            &[],
            START,
            START + DAY_MS + SETTLE_MS,
            Watch::new(&look, tight, Duration::ZERO),
        )
        .unwrap();
        let saved_after_r1 = bytes_below(&own);
        assert!(
            saved_after_r1 <= tight.own,
            "saved={saved_after_r1} > {}",
            tight.own
        );
        let (v2, r2) = daily(
            &own,
            &mail,
            &[],
            START,
            START + DAY_MS + SETTLE_MS,
            Watch::new(&look, tight, Duration::ZERO),
        )
        .unwrap();
        assert_ne!(
            v2,
            Verdict::DidNotRun,
            "live shadow-planes-* must not trip own_disk when saved profile is {saved_after_r1} B <= {} B: v1={v1:?} r1={} | v2={v2:?} r2={}",
            tight.own,
            r1.to_canonical_string(),
            r2.to_canonical_string()
        );
        assert_eq!(r2.get("stopped"), Some(&JsonValue::Null));

        // Live temporary planes still have their own separate bound (`planes_disk`).
        let (v3, r3) = daily(
            &own,
            &mail,
            &[],
            START,
            START + DAY_MS + SETTLE_MS,
            Watch::new(&look, BOUND, Duration::ZERO).with_planes_bound(1024),
        )
        .unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(v3, Verdict::DidNotRun);
        assert_eq!(
            r3.get("stopped").and_then(JsonValue::as_str),
            Some("planes_disk")
        );
        let host3 = r3.get("host").unwrap();
        assert_eq!(
            host3.get("planes_bound_bytes").and_then(JsonValue::as_u64),
            Some(1024)
        );
        assert!(
            host3
                .get("planes_worst_bytes")
                .and_then(JsonValue::as_u64)
                .is_some_and(|n| n > 1024),
            "expected planes_worst_bytes > 1024, got {host3:?}"
        );
    }

    /// Review point 2 (#58850): `Watch::check` evaluates both `look` and `planes_bytes`
    /// lazily, only when `every` has elapsed, not on every question.
    #[test]
    fn fos_lfrzt_2_watch_measures_planes_only_when_due() {
        let look_calls = Cell::new(0u32);
        let planes_calls = Cell::new(0u32);
        let look = || -> Result<Host, PlaneError> {
            look_calls.set(look_calls.get() + 1);
            Ok(ROOM)
        };
        let mut watch = Watch::new(&look, BOUND, Duration::from_secs(60));
        for _ in 0..50 {
            watch
                .check(|| {
                    planes_calls.set(planes_calls.get() + 1);
                    123
                })
                .unwrap();
        }
        assert_eq!(look_calls.get(), 1, "look must run once within `every`");
        assert_eq!(
            planes_calls.get(),
            1,
            "planes_bytes must run once within `every`, not on every question"
        );
    }

    /// A plain `File::open` on a FIFO waits for a writer that never comes, and `shadow.lock`
    /// would stay held meanwhile. A scanned file that is replaced by a FIFO before it is opened
    /// must be refused without blocking and counted. Its path stays out of the report.
    #[test]
    fn shadow_record_refuses_a_file_swapped_for_a_fifo_without_blocking() {
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, mpsc};

        #[cfg(target_os = "macos")]
        const O_NONBLOCK: i32 = 0x0004;
        #[cfg(not(target_os = "macos"))]
        const O_NONBLOCK: i32 = 0x0800;

        struct UnblockFifo {
            fifo: PathBuf,
            armed: Arc<AtomicBool>,
        }

        impl Drop for UnblockFifo {
            fn drop(&mut self) {
                if self.armed.load(Ordering::SeqCst) {
                    // Non-blocking O_WRONLY immediately wakes a blocked O_RDONLY reader
                    // on the FIFO and returns ENXIO without blocking if none is waiting.
                    drop(
                        OpenOptions::new()
                            .write(true)
                            .custom_flags(O_NONBLOCK)
                            .open(&self.fifo),
                    );
                }
            }
        }

        let (root, _) = profile("shadow-fifo-hang");
        let mail = archive(&root);
        let own = root.join("profile");
        let jail = ProfileJail::open(&own).unwrap();
        let target = mail.join("projects/p/file_reservations/id-1.json");
        assert!(target.is_file(), "fixture reservation file must exist");

        let armed = Arc::new(AtomicBool::new(false));
        let (swapped_tx, swapped_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let target_c = target.clone();
        let armed_c = Arc::clone(&armed);
        let mail_c = mail.clone();

        let worker = std::thread::spawn(move || {
            let _only = only_one(&jail).unwrap();
            let swapped = Cell::new(false);
            let go_on = || -> Result<(), PlaneError> {
                if !swapped.replace(true) {
                    fs::remove_file(&target_c).unwrap();
                    let status = Command::new("mkfifo")
                        .arg(&target_c)
                        .status()
                        .expect("run mkfifo");
                    assert!(status.success(), "mkfifo failed for {}", target_c.display());
                    armed_c.store(true, Ordering::SeqCst);
                    swapped_tx.send(()).unwrap();
                }
                Ok(())
            };
            let res = record(&jail, &mail_c, &[], START, START + DAY_MS, &go_on);
            drop(done_tx.send(res));
        });

        let unblock = UnblockFifo {
            fifo: target,
            armed,
        };
        swapped_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("worker must reach go_on right before the file is opened");

        // What a second caller gets at this moment. It only explains a failure: once the FIFO is
        // refused, `record` may be done already, so nothing is asserted about it.
        let busy = shadow_compare(&own);
        let outcome = done_rx.recv_timeout(Duration::from_secs(30));
        // Unblock the FIFO so the worker exits cleanly before assertions and dir cleanup.
        drop(unblock);
        drop(worker.join());
        drop(fs::remove_dir_all(&root));

        let report = outcome
            .expect("shadow::record stood still for >30s in blocking File::open on a swapped FIFO while holding shadow.lock")
            .unwrap_or_else(|e| panic!("shadow::record failed on swapped FIFO: {e} (concurrent shadow_compare={busy:?})"));
        assert_eq!(
            report
                .get("coverage")
                .and_then(|c| c.get("archive_non_regular"))
                .and_then(JsonValue::as_u64),
            Some(1),
            "swapped archive FIFO must be counted in archive_non_regular: {report:?}"
        );
        assert!(
            !report.to_canonical_string().contains("id-1"),
            "a path left the sources in clear text: {report:?}"
        );
    }

    #[test]
    fn shadow_record_counts_a_transcript_fifo_without_blocking() {
        use std::sync::mpsc;

        let (root, _) = profile("shadow-transcript-fifo");
        let mail = archive(&root);
        let transcripts = root.join("transcripts");
        fs::create_dir_all(&transcripts).unwrap();
        let fifo = transcripts.join("stalled.jsonl");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed for {}", fifo.display());

        let own = root.join("profile");
        let (done_tx, done_rx) = mpsc::channel();
        let own_c = own.clone();
        let mail_c = mail.clone();
        let transcripts_c = transcripts.clone();
        let worker = std::thread::spawn(move || {
            let res = shadow_record(&own_c, &mail_c, &[transcripts_c], START, START + DAY_MS);
            drop(done_tx.send(res));
        });

        let outcome = done_rx.recv_timeout(Duration::from_secs(30));
        if outcome.is_ok() {
            drop(worker.join());
        }
        drop(fs::remove_dir_all(&root));

        let report = outcome
            .expect("shadow_record stood still for >30s on a transcript FIFO")
            .expect("shadow_record must complete while refusing transcript FIFO");
        assert_eq!(
            report
                .get("coverage")
                .and_then(|c| c.get("transcripts_non_regular"))
                .and_then(JsonValue::as_u64),
            Some(1),
            "transcript FIFO must be counted in transcripts_non_regular: {report:?}"
        );
        assert!(
            !report.to_canonical_string().contains("stalled"),
            "a path left the sources in clear text: {report:?}"
        );
    }
}
