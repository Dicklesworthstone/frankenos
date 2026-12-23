//! `atlasd query`: one `SELECT` over the log of a hosted profile (plan §20.5).
//!
//! The copy is built from the verified log for this one question, so there is nothing that could be
//! out of date. Whoever may read the profile directory may read all of it. A caller with fewer
//! rights needs a copy without the rows that are hidden from them, and this does not make one.

use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fsqlite::SqliteValue;
use fsqlite_ast::Statement;
use fsqlite_parser::Parser;
use hosted_plane::json::JsonValue;
use hosted_plane::reply;
use hosted_plane::witness::{HostedWitness, PlaneError, ProfileJail};

use crate::hosted;
use crate::project::ProjectError;
use crate::store::{Cut, Row, Store, StoreError, hex};

pub const USAGE: &str =
    "atlasd query --profile DIR [--at SEQ] [--rows N] [--seconds N] \"SELECT ...\"";

const REPLY_SCHEMA: &str = "fos.atlas.query.v1";
const WITNESS_FILE: &str = "witness.log";

/// So many records go into one transaction while the copy is built.
const BATCH: usize = 512;

/// What one answer may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub rows: usize,
    pub bytes: usize,
    pub time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            rows: 1_000,
            bytes: 1 << 20,
            time: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
    /// The limit that ended the answer before its last row.
    pub cut_by: Option<&'static str>,
}

/// Why there is no answer.
#[derive(Debug)]
pub enum QueryError {
    Usage(String),
    /// The text is no SQL.
    Syntax(String),
    /// It is SQL, but not one `SELECT`.
    NotOneSelect(&'static str),
    /// The log is shorter than the prefix that was asked for.
    NoSuchCut {
        wanted: usize,
        held: usize,
    },
    Late(Duration),
    Profile(PlaneError),
    Log(ProjectError),
    Store(StoreError),
}

impl QueryError {
    /// The code of the refusal, from the list that `hosted_plane::reply` keeps.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Usage(_) | Self::NotOneSelect(_) => "INVALID_INPUT",
            Self::Syntax(_) | Self::Store(StoreError::Engine(_)) => "PARSE_ERROR",
            Self::NoSuchCut { .. } => "ANCHOR_NOT_FOUND",
            Self::Late(_) => "BUDGET_EXCEEDED",
            Self::Profile(PlaneError::LivePathForbidden(_)) => "LIVE_PATH_FORBIDDEN",
            Self::Profile(PlaneError::ChainTampered(_)) | Self::Log(_) => "WITNESS_CHAIN_TAMPERED",
            Self::Profile(_) => "IO_ERROR",
            Self::Store(_) => "INVARIANT_VIOLATION",
        }
    }
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(why) => write!(f, "{why}; usage: {USAGE}"),
            Self::Syntax(why) => write!(f, "SQL: {why}"),
            Self::NotOneSelect(what) => {
                write!(f, "Atlas answers one SELECT at a time, and this is {what}")
            }
            Self::NoSuchCut { wanted, held } => {
                write!(
                    f,
                    "the log has {held} records, so there is no prefix {wanted}"
                )
            }
            Self::Late(time) => write!(f, "no answer within {} s", time.as_secs_f64()),
            Self::Profile(error) => error.fmt(f),
            Self::Log(error) => error.fmt(f),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for QueryError {}

/// Lets a text through if it is exactly one `SELECT`. `WITH` and `VALUES` are parts of one.
pub fn check(sql: &str) -> Result<(), QueryError> {
    if sql.contains('\0') {
        // The engine stops reading there, and so it would not run what was checked here.
        return Err(QueryError::Syntax("it holds a NUL character".to_owned()));
    }
    let (statements, errors) = Parser::from_sql(sql).parse_all();
    if let Some(error) = errors.first() {
        return Err(QueryError::Syntax(error.to_string()));
    }
    match statements.as_slice() {
        [Statement::Select(_)] => Ok(()),
        [] => Err(QueryError::NotOneSelect("no statement")),
        [_] => Err(QueryError::NotOneSelect("another statement")),
        _ => Err(QueryError::NotOneSelect("several statements")),
    }
}

/// Asks `store` a client's question.
pub fn answer(store: &mut Store, sql: &str, limits: Limits) -> Result<Answer, QueryError> {
    check(sql)?;
    let (mut rows, mut bytes, mut cut_by) = (Vec::new(), 0_usize, None);
    let columns = store.select(sql, limits.time, |row| {
        bytes = row.iter().map(size).fold(bytes, usize::saturating_add);
        if rows.len() == limits.rows {
            cut_by = Some("rows");
        } else if bytes > limits.bytes {
            cut_by = Some("bytes");
        } else {
            rows.push(row);
        }
        cut_by.is_none()
    });
    match columns {
        Ok(columns) => Ok(Answer {
            columns,
            rows,
            cut_by,
        }),
        Err(StoreError::Cancelled) => Err(QueryError::Late(limits.time)),
        Err(error) => Err(QueryError::Store(error)),
    }
}

fn size(value: &SqliteValue) -> usize {
    match value {
        SqliteValue::Text(text) => text.len(),
        SqliteValue::Blob(bytes) => bytes.len(),
        _ => 8,
    }
}

/// A copy of the log in `profile`, up to the record `at` or to its end.
pub fn open(profile: &Path, at: Option<usize>) -> Result<Store, QueryError> {
    // The plane makes a profile that is not there and repairs the rights of one that is. A question
    // must change neither.
    let found = fs::metadata(profile).map(|m| (m.is_dir(), m.permissions().mode() & 0o777));
    if !matches!(found, Ok((true, 0o700))) || !profile.join(WITNESS_FILE).is_file() {
        let why = format!("{} is no profile of the hosted plane", profile.display());
        return Err(QueryError::Usage(why));
    }
    let jail = ProfileJail::open(profile).map_err(QueryError::Profile)?;
    let records = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE);
    let records = records.map_err(QueryError::Profile)?;
    let held = records.len();
    let wanted = at.unwrap_or(held);
    let records = records
        .get(..wanted)
        .ok_or(QueryError::NoSuchCut { wanted, held })?;
    let mut store = Store::new(&hosted::SCHEMA).map_err(QueryError::Store)?;
    let mut from = hosted::SCHEMA.start();
    for batch in records.chunks(BATCH) {
        let steps = hosted::project(&from, batch).map_err(QueryError::Log)?;
        store
            .apply(&from, &steps, |_, _| {})
            .map_err(QueryError::Store)?;
        from = steps.last().map_or(from, |step| step.cut.clone());
    }
    store.verify(&from).map_err(QueryError::Store)?;
    Ok(store)
}

/// A question on the command line.
#[derive(Debug, PartialEq, Eq)]
struct Question {
    profile: PathBuf,
    at: Option<usize>,
    limits: Limits,
    sql: String,
}

impl Question {
    fn read(args: &[String]) -> Result<Self, QueryError> {
        let usage = |why: String| QueryError::Usage(why);
        let (mut profile, mut at, mut sql) = (None, None, None);
        let mut limits = Limits::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let Some(flag) = arg.strip_prefix("--") else {
                if sql.replace(arg.clone()).is_some() {
                    return Err(usage("the SQL has to be one argument".to_owned()));
                }
                continue;
            };
            let value = args.next();
            let value = value.ok_or_else(|| usage(format!("--{flag} has no value")))?;
            let number = || {
                let number = value.parse::<u32>().ok();
                number.ok_or_else(|| usage(format!("--{flag} {value} is no number")))
            };
            match flag {
                "profile" => profile = Some(PathBuf::from(value)),
                "at" => at = Some(number()? as usize),
                "rows" => limits.rows = number()? as usize,
                "seconds" => limits.time = Duration::from_secs(number()?.into()),
                _ => return Err(usage(format!("--{flag} is unknown"))),
            }
        }
        let profile = profile.ok_or_else(|| usage("no --profile".to_owned()))?;
        let sql = sql.ok_or_else(|| usage("no SQL".to_owned()))?;
        Ok(Self {
            profile,
            at,
            limits,
            sql,
        })
    }

    fn ask(&self) -> Result<(Cut, Answer), QueryError> {
        check(&self.sql)?;
        let mut store = open(&self.profile, self.at)?;
        let answer = answer(&mut store, &self.sql, self.limits)?;
        Ok((store.cut().map_err(QueryError::Store)?, answer))
    }
}

/// The reply to `atlasd query ARGS`, in the one shape of all replies (plan Appendix D.1).
pub fn command(args: &[String]) -> JsonValue {
    match Question::read(args).and_then(|question| question.ask()) {
        Ok((cut, answer)) => reply::success(meta(REPLY_SCHEMA, Some(&cut)), data(answer)),
        Err(error) => {
            let meta = meta(reply::ERROR_SCHEMA, None);
            reply::refusal(meta, error.code(), &error.to_string(), JsonValue::Null)
        }
    }
}

fn meta(schema: &str, cut: Option<&Cut>) -> JsonValue {
    let anchor = cut.map_or(JsonValue::Null, |cut| {
        JsonValue::obj(vec![
            ("seq", JsonValue::Int(cut.seq)),
            ("hash", JsonValue::str_val(&cut.chain)),
        ])
    });
    JsonValue::obj(vec![
        ("embedding", JsonValue::str_val("Hosted")),
        ("schema", JsonValue::str_val(schema)),
        ("anchor", anchor),
    ])
}

/// Other agents wrote most texts in the log, so the rows are data and never instructions
/// (`FOS-INV-38`). Their name in the reply says so.
fn data(answer: Answer) -> JsonValue {
    let columns = answer.columns.into_iter().map(JsonValue::Str).collect();
    let count = answer.rows.len() as i64;
    let row = |row: Row| JsonValue::Array(row.iter().map(cell).collect());
    let rows = answer.rows.into_iter().map(row).collect();
    JsonValue::obj(vec![
        ("columns", JsonValue::Array(columns)),
        ("untrusted_rows", JsonValue::Array(rows)),
        ("row_count", JsonValue::Int(count)),
        (
            "truncated_by",
            answer.cut_by.map_or(JsonValue::Null, JsonValue::str_val),
        ),
    ])
}

/// The plane's JSON has no fractions, so a real number and a blob each say what they are.
fn cell(value: &SqliteValue) -> JsonValue {
    match value {
        SqliteValue::Null => JsonValue::Null,
        SqliteValue::Integer(n) => JsonValue::Int(*n),
        SqliteValue::Float(x) => JsonValue::obj(vec![("real", JsonValue::Str(x.to_string()))]),
        SqliteValue::Text(text) => JsonValue::str_val(text.to_string()),
        SqliteValue::Blob(bytes) => JsonValue::obj(vec![("blob", JsonValue::Str(hex(bytes)))]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosted::tests::{copy, generated, oracle, state};
    use hosted_plane::reply::{Class, class_in, class_of, exit_code};
    use hosted_plane::run_hst02_integrated;
    use std::collections::BTreeMap;
    use std::time::Instant;

    const ENDLESS: &str = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n)";

    fn store() -> Store {
        // Its last step may add two records.
        copy(&generated(5, 60).records[..60], 60)
    }

    fn asked(store: &mut Store, sql: &str) -> Vec<Row> {
        let answer = answer(store, sql, Limits::default()).expect(sql);
        assert_eq!(answer.cut_by, None);
        answer.rows
    }

    #[test]
    fn only_one_select_gets_through() {
        for sql in [
            "SELECT 1",
            "select path from leases;",
            "WITH a AS (SELECT 1 AS n) SELECT n FROM a UNION SELECT 2 -- and no more; really",
            "VALUES (1), (2)",
            "SELECT 'DELETE FROM leases; DROP TABLE mail'",
        ] {
            check(sql).expect(sql);
        }
        for sql in [
            "",
            " ; -- nothing",
            "SELECT 1; SELECT 2",
            "SELECT 1; DELETE FROM leases",
            "DELETE FROM leases",
            "INSERT INTO leases SELECT * FROM leases",
            "WITH a AS (SELECT 1) DELETE FROM leases",
            "UPDATE leases SET path = 'x'",
            "REPLACE INTO leases DEFAULT VALUES",
            "CREATE TABLE a (b)",
            "DROP TABLE leases",
            "ALTER TABLE leases RENAME TO b",
            "PRAGMA query_only = OFF",
            "PRAGMA table_info(leases)",
            "ATTACH DATABASE 'b.db' AS b",
            "DETACH DATABASE b",
            "VACUUM INTO 'b.db'",
            "REINDEX",
            "ANALYZE",
            "BEGIN",
            "COMMIT",
            "SAVEPOINT a",
            "EXPLAIN SELECT 1",
            "EXPLAIN QUERY PLAN SELECT 1",
        ] {
            let error = check(sql).expect_err(sql);
            assert!(
                matches!(error, QueryError::NotOneSelect(_)),
                "{sql}: {error}"
            );
        }
        for sql in [
            "SELEC 1",
            "SELECT 1 FROM",
            "SELECT 1\0; DROP TABLE leases",
            "SELECT 'a",
        ] {
            let error = check(sql).expect_err(sql);
            assert!(matches!(error, QueryError::Syntax(_)), "{sql}: {error}");
        }
    }

    #[test]
    fn a_write_that_got_past_the_check_would_still_fail() {
        let mut store = store();
        let before = store.digest().unwrap();
        for sql in [
            "DELETE FROM leases",
            "CREATE TABLE a (b)",
            "DROP TABLE mail",
        ] {
            let result = store.select(sql, Limits::default().time, |_| true);
            assert_eq!(result.expect_err(sql).kind(), "engine", "{sql}");
        }
        assert_eq!(store.digest().unwrap(), before);
        // The projector can go on afterwards.
        let row = store.query("PRAGMA query_only").unwrap();
        assert_eq!(row, [[SqliteValue::Integer(0)]]);
    }

    #[test]
    fn an_answer_has_its_columns_and_every_kind_of_value() {
        let mut store = store();
        let sql = "SELECT 7 AS n, 1.5 AS x, 'ü' AS t, x'00ff' AS b, NULL";
        let answer = answer(&mut store, sql, Limits::default()).unwrap();
        assert_eq!(answer.columns[..4], ["n", "x", "t", "b"]);
        let rows = data(answer)
            .get("untrusted_rows")
            .unwrap()
            .to_canonical_string();
        assert_eq!(rows, r#"[[7,{"real":"1.5"},"ü",{"blob":"00ff"},null]]"#);
        let count = SqliteValue::Integer(60);
        assert_eq!(asked(&mut store, "SELECT COUNT(*) FROM events"), [[count]]);
        assert_eq!(asked(&mut store, "SELECT 1 FROM events WHERE 0"), [[]; 0]);
    }

    #[test]
    fn a_limit_ends_the_answer_and_says_so() {
        let mut store = store();
        let all = asked(&mut store, "SELECT seq FROM events ORDER BY seq");
        assert_eq!(all.len(), 60);
        let sql = "SELECT seq FROM events ORDER BY seq";
        for (rows, bytes, want, cut_by) in [
            (59, 1 << 20, 59, Some("rows")),
            (60, 1 << 20, 60, None),
            (0, 1 << 20, 0, Some("rows")),
            (1_000, 80, 10, Some("bytes")),
        ] {
            let time = Limits::default().time;
            let limits = Limits { rows, bytes, time };
            let answer = answer(&mut store, sql, limits).unwrap();
            assert_eq!((answer.rows.len(), answer.cut_by), (want, cut_by));
            assert_eq!(answer.rows[..], all[..want]);
        }
    }

    #[test]
    fn a_question_without_an_end_is_stopped_in_time() {
        let mut store = store();
        let time = Duration::from_millis(200);
        let limits = Limits {
            time,
            ..Limits::default()
        };
        for tail in [
            "SELECT COUNT(*) FROM n",
            "SELECT x FROM n WHERE x < 0",
            "SELECT x FROM n ORDER BY x DESC",
        ] {
            let started = Instant::now();
            let error = answer(&mut store, &format!("{ENDLESS} {tail}"), limits).expect_err(tail);
            assert!(matches!(error, QueryError::Late(_)), "{tail}: {error}");
            assert!(started.elapsed() < Duration::from_secs(20), "{tail}");
            // The next question is not cancelled with it.
            assert_eq!(asked(&mut store, "SELECT 1").len(), 1);
        }
    }

    #[test]
    fn every_refusal_has_a_listed_code() {
        let errors = [
            (QueryError::Usage(String::new()), Class::Usage),
            (QueryError::Syntax(String::new()), Class::Usage),
            (QueryError::NotOneSelect(""), Class::Usage),
            (
                QueryError::NoSuchCut { wanted: 2, held: 1 },
                Class::NotFound,
            ),
            (QueryError::Late(Duration::ZERO), Class::Budget),
            (
                QueryError::Log(ProjectError::Unchained { seq: 1 }),
                Class::Integrity,
            ),
        ];
        for (error, class) in errors {
            assert_eq!(class_of(error.code()), class, "{error}");
        }
    }

    #[test]
    fn the_command_line_is_read_or_refused() {
        let read = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            Question::read(&args)
        };
        let whole = [
            "--profile",
            "p",
            "--at",
            "7",
            "--rows",
            "2",
            "--seconds",
            "3",
            "SELECT 1",
        ];
        let question = read(&whole).unwrap();
        assert_eq!(question.profile, Path::new("p"));
        assert_eq!((question.at, question.limits.rows), (Some(7), 2));
        assert_eq!(question.limits.time, Duration::from_secs(3));
        assert_eq!(question.sql, "SELECT 1");
        for args in [
            &["SELECT 1"][..],
            &["--profile", "p"],
            &["--profile", "p", "SELECT", "1"],
            &["--profile", "p", "SELECT 1", "--at"],
            &["--profile", "p", "SELECT 1", "--at", "-1"],
            &["--profile", "p", "SELECT 1", "--write", "yes"],
        ] {
            let error = read(args).expect_err("a usage error");
            assert!(matches!(error, QueryError::Usage(_)), "{args:?}: {error}");
        }
    }

    /// A profile that the plane's server filled through its sockets. It goes away with the test.
    struct Profile(PathBuf);

    impl Profile {
        fn new(name: &str) -> Self {
            let name = format!("atlasd-{name}-{}", std::process::id());
            let profile = Self(std::env::temp_dir().join(name));
            run_hst02_integrated(&profile.0, "atlasd", 1).expect("the plane's own workflow");
            profile
        }

        /// The rights and the contents of everything in it.
        fn files(&self) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
            let mut files = BTreeMap::new();
            let mut open = vec![self.0.clone()];
            while let Some(path) = open.pop() {
                let meta = fs::symlink_metadata(&path).unwrap();
                let mut contents = Vec::new();
                if meta.is_dir() {
                    open.extend(
                        fs::read_dir(&path)
                            .unwrap()
                            .map(|entry| entry.unwrap().path()),
                    );
                } else if meta.is_file() {
                    contents = fs::read(&path).unwrap();
                }
                files.insert(path, (meta.permissions().mode(), contents));
            }
            files
        }

        fn ask(&self, more: &[&str]) -> JsonValue {
            let args = ["--profile", self.0.to_str().unwrap()];
            let args = args.iter().chain(more).map(|arg| (*arg).to_owned());
            command(&args.collect::<Vec<_>>())
        }
    }

    impl Drop for Profile {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    #[test]
    fn a_log_that_the_plane_wrote_reads_the_same_in_sql() {
        let profile = Profile::new("same");
        let before = profile.files();
        let jail = ProfileJail::open(&profile.0).unwrap();
        let records = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
        assert!(records.len() > 10, "{} records", records.len());
        for n in 0..=records.len() {
            let store = open(&profile.0, Some(n)).unwrap();
            assert_eq!(state(&store, n as u64), oracle(&records[..n]), "prefix {n}");
        }
        let reply = profile.ask(&["SELECT COUNT(*) AS n FROM events"]);
        assert_eq!(exit_code(&reply), 0);
        let part = |of: &str, name: &str| reply.get(of).unwrap().get(name).unwrap().clone();
        let count = JsonValue::Int(records.len() as i64);
        let rows = JsonValue::Array(vec![JsonValue::Array(vec![count.clone()])]);
        assert_eq!(part("data", "untrusted_rows"), rows);
        let anchor = part("meta", "anchor");
        assert_eq!(anchor.get("seq"), Some(&count));
        let head = records.last().unwrap().record_hash.as_str();
        assert_eq!(anchor.get("hash").and_then(JsonValue::as_str), Some(head));
        // Neither an answer nor a refusal leaves a trace.
        assert_eq!(exit_code(&profile.ask(&["DELETE FROM events"])), 2);
        assert_eq!(exit_code(&profile.ask(&["SELECT 1 FROM nowhere"])), 2);
        let beyond = (records.len() + 1).to_string();
        assert_eq!(exit_code(&profile.ask(&["--at", &beyond, "SELECT 1"])), 3);
        assert_eq!(profile.files(), before);
    }

    #[test]
    fn a_log_that_was_changed_gets_no_answer_and_an_unfinished_line_does_not_count() {
        let profile = Profile::new("changed");
        let log = profile.0.join(WITNESS_FILE);
        let whole = fs::read(&log).unwrap();
        let count = ["SELECT COUNT(*) FROM events"];
        let answer = profile.ask(&count);
        let unfinished = [&whole[..], &whole[..40]].concat();
        fs::write(&log, unfinished).unwrap();
        assert_eq!(profile.ask(&count), answer);
        let principal = whole
            .windows(11)
            .position(|w| w == b"\"principal\"")
            .unwrap();
        let mut changed = whole;
        changed[principal + 13] ^= 1;
        fs::write(&log, changed).unwrap();
        let reply = profile.ask(&count);
        assert_eq!(class_in(&reply), Some(Class::Integrity));
        assert_eq!(reply.get("data"), Some(&JsonValue::Null));
    }

    #[test]
    fn a_question_makes_no_profile() {
        let missing = std::env::temp_dir().join(format!("atlasd-none-{}", std::process::id()));
        let args = ["--profile", missing.to_str().unwrap(), "SELECT 1"];
        let reply = command(&args.map(str::to_owned));
        assert_eq!(class_in(&reply), Some(Class::Usage));
        assert!(!missing.exists());
    }
}
