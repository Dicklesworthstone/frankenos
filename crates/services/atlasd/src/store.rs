//! One copy of Atlas: a FrankenSQLite database that holds the projection of a Witness prefix.
//!
//! The copy records which prefix it holds in the transaction that writes the rows (plan §20.2).
//! Nothing in it is truth. A copy that fails a check here is thrown away and rebuilt.

use std::fmt;
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::Duration;

use fos_kernel_crypto::sha256::Sha256;
use fsqlite::blocking::{self, Connection, block_on};
use fsqlite::fsqlite_vfs::Vfs;
use fsqlite::{FrankenError, SqliteValue};
use fsqlite_types::cx::{CancelReason, LocalCancelRelay};

/// The tables of a copy, and where its log starts.
#[derive(Debug)]
pub struct Schema {
    pub sql: &'static str,
    /// Goes into the record of the prefix. A copy with another version is not read.
    pub version: i64,
    /// Every table with its key, in the order in which [`Store::digest`] reads them.
    pub tables: &'static [(&'static str, &'static str)],
    /// The chain hash ahead of the first record.
    pub genesis: &'static str,
}

impl Schema {
    /// The empty prefix.
    pub fn start(&self) -> Cut {
        Cut {
            seq: 0,
            chain: self.genesis.to_owned(),
        }
    }
}

/// A setting that `atlasd` may issue: name, value written, value that must read back.
type Setting = (&'static str, &'static str, &'static str);

/// The settings of every copy. Strict names come first, so that a misspelled setting after it
/// fails instead of succeeding silently. Concurrent mode is off because Atlas has one writer
/// (`DEC-42`).
const SETTINGS: [Setting; 4] = [
    ("fsqlite.strict_pragmas", "ON", "1"),
    ("fsqlite.concurrent_mode", "OFF", "0"),
    ("foreign_keys", "ON", "1"),
    ("temp_store", "MEMORY", "2"),
];

/// The settings of a copy in a file. Witness is what lasts, so a commit does not wait for the
/// disk, and a power cut may take the newest batches back out (plan §20.2). The engine's own
/// trigger for a checkpoint depends on how fast the clock says that it writes, so `atlasd` turns
/// it off and calls [`Store::checkpoint`].
const FILE_SETTINGS: [Setting; 3] = [
    ("journal_mode", "WAL", "wal"),
    ("synchronous", "NORMAL", "1"),
    ("wal_autocheckpoint", "0", "0"),
];

pub type Row = Vec<SqliteValue>;

/// A prefix of Witness: its last sequence number and the chain hash there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cut {
    pub seq: i64,
    pub chain: String,
}

impl fmt::Display for Cut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.seq, self.chain)
    }
}

/// One statement of the projector.
#[derive(Clone, Debug)]
pub struct Change {
    pub sql: &'static str,
    pub params: Vec<SqliteValue>,
    /// The record is about one row that is there. If the statement does not change exactly one,
    /// the log contradicts itself, and the batch is refused.
    pub one: bool,
}

/// What one Witness record does to a copy, and the prefix that the copy holds afterwards.
#[derive(Clone, Debug)]
pub struct Step {
    pub cut: Cut,
    pub changes: Vec<Change>,
}

#[derive(Debug)]
pub enum StoreError {
    /// The engine refused or failed.
    Engine(Box<FrankenError>),
    /// The caller withdrew the operation, and the copy is as it was.
    Cancelled,
    /// A setting did not read back as written.
    Setting { name: &'static str, got: String },
    /// The batch starts at another prefix than the copy holds, or leaves out a record.
    Gap { held: Cut, from: Cut },
    /// The copy holds less than the prefix asked for.
    Behind { held: Cut, wanted: Cut },
    /// The copy holds more than the prefix asked for.
    Ahead { held: Cut, wanted: Cut },
    /// The copy holds as many records, but other ones.
    Diverged { held: Cut, wanted: Cut },
    /// A record changes something that the copy does not hold.
    Missed { seq: i64, rows: usize },
    /// The copy does not say which prefix it holds, or a failed batch may have left part of itself.
    Unusable(String),
}

impl StoreError {
    /// A stable name for logs and tests.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Engine(_) => "engine",
            Self::Cancelled => "cancelled",
            Self::Setting { .. } => "setting",
            Self::Gap { .. } => "gap",
            Self::Behind { .. } => "behind",
            Self::Ahead { .. } => "ahead",
            Self::Diverged { .. } => "diverged",
            Self::Missed { .. } => "missed",
            Self::Unusable(_) => "unusable",
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Engine(error) => write!(f, "FrankenSQLite: {error}"),
            Self::Cancelled => f.write_str("cancelled; the copy is unchanged"),
            Self::Setting { name, got } => write!(f, "setting {name} reads back as {got}"),
            Self::Gap { held, from } => {
                write!(f, "the copy holds {held}, and the batch starts at {from}")
            }
            Self::Behind { held, wanted } => {
                write!(f, "the copy holds {held}, which is behind {wanted}")
            }
            Self::Ahead { held, wanted } => {
                write!(f, "the copy holds {held}, which is ahead of {wanted}")
            }
            Self::Diverged { held, wanted } => {
                write!(f, "the copy holds {held}, which is not {wanted}")
            }
            Self::Missed { seq, rows } => {
                write!(f, "record {seq} is about one row, and {rows} fit it")
            }
            Self::Unusable(why) => write!(f, "the copy has to be rebuilt: {why}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<FrankenError> for StoreError {
    fn from(error: FrankenError) -> Self {
        match error {
            FrankenError::Abort | FrankenError::Interrupt => Self::Cancelled,
            error => Self::Engine(Box::new(error)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoreMode {
    Full,
    Scoped,
}

/// One copy, and the only connection to it.
pub struct Store {
    db: Connection,
    schema: &'static Schema,
    settings: Vec<Setting>,
    mode: StoreMode,
    /// Why the copy can no longer be used.
    broken: Option<String>,
}

/// Handle for inserting trusted rows into a fresh scoped copy within one transaction.
pub(crate) struct ScopedWriter<'a>(&'a Store);

impl ScopedWriter<'_> {
    pub(crate) fn insert(&self, sql: &str, params: &[SqliteValue]) -> Result<(), StoreError> {
        self.0.run(sql, params)?;
        Ok(())
    }
}

impl Store {
    /// An empty copy in memory, which holds no Witness record yet.
    pub fn new(schema: &'static Schema) -> Result<Self, StoreError> {
        Self::set_up(
            Connection::open_in_memory(),
            schema,
            SETTINGS.to_vec(),
            StoreMode::Full,
        )
    }

    /// An empty scoped copy in memory (`witness_meta` has no `chain_hash` column).
    pub fn new_scoped(schema: &'static Schema) -> Result<Self, StoreError> {
        Self::set_up(
            Connection::open_in_memory(),
            schema,
            SETTINGS.to_vec(),
            StoreMode::Scoped,
        )
    }

    /// The copy in the file `path` of `disk`, which is made if it is not there.
    ///
    /// It may hold any earlier prefix. Compare its [`cut`](Self::cut) with Witness before use.
    pub fn open_on<V>(schema: &'static Schema, disk: V, path: &str) -> Result<Self, StoreError>
    where
        V: Vfs + 'static,
        V::File: 'static,
    {
        let settings = [&SETTINGS[..], &FILE_SETTINGS].concat();
        Self::set_up(
            Connection::open_with_vfs(path, disk),
            schema,
            settings,
            StoreMode::Full,
        )
    }

    fn set_up(
        db: Result<Connection, blocking::Error>,
        schema: &'static Schema,
        settings: Vec<Setting>,
        mode: StoreMode,
    ) -> Result<Self, StoreError> {
        let db = db.map_err(|error| StoreError::Unusable(format!("it does not open: {error}")))?;
        let store = Self {
            db,
            schema,
            settings,
            mode,
            broken: None,
        };
        for (name, value, _) in &store.settings {
            store.run(&format!("PRAGMA {name} = {value}"), &[])?;
        }
        for (name, want, got) in store.settings()? {
            if got != want {
                return Err(StoreError::Setting { name, got });
            }
        }
        if store.query("SELECT name FROM sqlite_schema")?.is_empty() {
            store.run("BEGIN IMMEDIATE", &[])?;
            block_on(store.db.as_async().execute_batch(schema.sql))?;
            match mode {
                StoreMode::Full => store.record(&schema.start())?,
                StoreMode::Scoped => store.record_scoped(0)?,
            }
            store.run("COMMIT", &[])?;
        }
        match mode {
            StoreMode::Full => {
                store.cut()?;
            }
            StoreMode::Scoped => {
                store.scoped_position()?;
            }
        }
        Ok(store)
    }

    /// Each setting with the value it must have and the value it has.
    pub fn settings(&self) -> Result<Vec<(&'static str, &'static str, String)>, StoreError> {
        let read = |&(name, _, want): &Setting| {
            let rows = self.query(&format!("PRAGMA {name}"))?;
            let got = match rows.as_slice() {
                [row] if row.len() == 1 => text(&row[0]),
                other => format!("{} rows", other.len()),
            };
            Ok((name, want, got))
        };
        self.settings.iter().map(read).collect()
    }

    /// Moves what a copy in a file has in its log into the database, and makes it last.
    pub fn checkpoint(&self) -> Result<(), StoreError> {
        let rows = self.query("PRAGMA wal_checkpoint(PASSIVE)")?;
        // Busy, frames in the log, frames moved; non-WAL DBs report `[-1, -1]`.
        match rows.as_slice() {
            [row] => match row.as_slice() {
                [
                    SqliteValue::Integer(0),
                    SqliteValue::Integer(log),
                    SqliteValue::Integer(moved),
                ] if *log >= 0 && *log == *moved => Ok(()),
                _ => Err(StoreError::Unusable(format!("a checkpoint said {rows:?}"))),
            },
            other => Err(StoreError::Unusable(format!("a checkpoint said {other:?}"))),
        }
    }

    /// The prefix that a full copy holds.
    pub fn cut(&self) -> Result<Cut, StoreError> {
        let rows =
            self.query("SELECT applied_seq, chain_hash, schema_version FROM witness_meta")?;
        match rows.as_slice() {
            [row] => match row.as_slice() {
                [
                    SqliteValue::Integer(seq),
                    SqliteValue::Text(chain),
                    SqliteValue::Integer(version),
                ] if *seq >= 0
                    && *version == self.schema.version
                    && (*seq != 0 || chain.as_bytes() == self.schema.genesis.as_bytes()) =>
                {
                    Ok(Cut {
                        seq: *seq,
                        chain: chain.to_string(),
                    })
                }
                other => Err(StoreError::Unusable(format!("its record reads {other:?}"))),
            },
            other => Err(StoreError::Unusable(format!(
                "it has {} records of its prefix",
                other.len()
            ))),
        }
    }

    /// The visible position recorded in a scoped copy.
    pub fn scoped_position(&self) -> Result<i64, StoreError> {
        let rows = self.query("SELECT applied_seq, schema_version FROM witness_meta")?;
        match rows.as_slice() {
            [row] => match row.as_slice() {
                [SqliteValue::Integer(seq), SqliteValue::Integer(version)]
                    if *seq >= 0 && *version == self.schema.version =>
                {
                    Ok(*seq)
                }
                other => Err(StoreError::Unusable(format!("scoped meta reads {other:?}"))),
            },
            other => Err(StoreError::Unusable(format!(
                "scoped copy has {} meta rows",
                other.len()
            ))),
        }
    }

    /// The sequence number or visible position recorded in `witness_meta`.
    pub fn applied_seq(&self) -> Result<i64, StoreError> {
        match self.mode {
            StoreMode::Full => self.cut().map(|cut| cut.seq),
            StoreMode::Scoped => self.scoped_position(),
        }
    }

    /// Succeeds only if the copy holds exactly `wanted`.
    pub fn verify(&self, wanted: &Cut) -> Result<(), StoreError> {
        let held = self.cut()?;
        if held == *wanted {
            return Ok(());
        }
        let wanted = wanted.clone();
        Err(match held.seq.cmp(&wanted.seq) {
            std::cmp::Ordering::Less => StoreError::Behind { held, wanted },
            std::cmp::Ordering::Equal => StoreError::Diverged { held, wanted },
            std::cmp::Ordering::Greater => StoreError::Ahead { held, wanted },
        })
    }

    /// Applies the records that follow `from` in one transaction, or none of them.
    ///
    /// `before` runs ahead of each statement, `COMMIT` included, with the authority to cancel the
    /// batch. The relay may also be sent elsewhere and used while a statement runs.
    pub fn apply(
        &mut self,
        from: &Cut,
        steps: &[Step],
        before: impl FnMut(usize, &LocalCancelRelay),
    ) -> Result<(), StoreError> {
        let held = self.cut()?;
        let mut last = from;
        for step in steps {
            let Some(expected) = last.seq.checked_add(1) else {
                let (held, from) = (last.clone(), step.cut.clone());
                return Err(StoreError::Gap { held, from });
            };
            if step.cut.seq != expected {
                let (held, from) = (last.clone(), step.cut.clone());
                return Err(StoreError::Gap { held, from });
            }
            last = &step.cut;
        }
        if held != *from {
            let from = from.clone();
            return Err(StoreError::Gap { held, from });
        }
        if steps.is_empty() {
            return Ok(());
        }
        let result = self.transact(steps, last, before);
        if result.is_err() {
            // The cancellation ended with the context of the batch, so this runs in any case.
            let undone = match self.db.is_autocommit() {
                true => Ok(0),
                false => self.run("ROLLBACK", &[]),
            };
            if let Err(error) = undone.and_then(|_| self.verify(from)) {
                self.broken = Some(format!("a failed batch was not undone: {error}"));
            }
        }
        result
    }

    fn transact(
        &self,
        steps: &[Step],
        last: &Cut,
        mut before: impl FnMut(usize, &LocalCancelRelay),
    ) -> Result<(), StoreError> {
        let db = self.db.as_async();
        let (cx, relay) = db.root_cx().create_child_with_local_cancel_relay();
        let _bound = db.bind_operation_cx(&cx);
        let mut at = 0;
        let mut next = || {
            before(at, &relay);
            at += 1;
        };
        next();
        self.run("BEGIN IMMEDIATE", &[])?;
        for step in steps {
            for change in &step.changes {
                next();
                let rows = self.run(change.sql, &change.params)?;
                if change.one && rows != 1 {
                    let seq = step.cut.seq;
                    return Err(StoreError::Missed { seq, rows });
                }
            }
        }
        next();
        self.record(last)?;
        next();
        self.run("COMMIT", &[])?;
        Ok(())
    }

    fn record(&self, cut: &Cut) -> Result<(), StoreError> {
        let params = [
            SqliteValue::Integer(cut.seq),
            cut.chain.as_str().into(),
            SqliteValue::Integer(self.schema.version),
        ];
        self.run(RECORD, &params)?;
        Ok(())
    }

    fn record_scoped(&self, position: i64) -> Result<(), StoreError> {
        let params = [
            SqliteValue::Integer(position),
            SqliteValue::Integer(self.schema.version),
        ];
        self.run(RECORD_SCOPED, &params)?;
        Ok(())
    }

    /// Populate a fresh scoped copy in a single transaction.
    pub(crate) fn populate_scoped(
        &mut self,
        position: i64,
        write: impl FnOnce(&ScopedWriter<'_>) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if self.mode != StoreMode::Scoped {
            return Err(StoreError::Unusable(
                "populate_scoped requires a scoped store".to_owned(),
            ));
        }
        if let Some(why) = &self.broken {
            return Err(StoreError::Unusable(why.clone()));
        }
        self.run("BEGIN IMMEDIATE", &[])?;
        let res = write(&ScopedWriter(self))
            .and_then(|()| self.record_scoped(position))
            .and_then(|()| self.run("COMMIT", &[]).map(|_| ()));
        if res.is_err()
            && !self.db.is_autocommit()
            && let Err(err) = self.run("ROLLBACK", &[])
        {
            self.broken = Some(format!("failed scoped populate rollback: {err}"));
        }
        res
    }

    /// Runs one statement and says how many rows it changed.
    fn run(&self, sql: &str, params: &[SqliteValue]) -> Result<usize, StoreError> {
        let db = self.db.as_async();
        let rows = if params.is_empty() {
            block_on(db.execute(sql))?
        } else {
            block_on(db.execute_with_params(sql, params))?
        };
        Ok(rows)
    }

    /// Execute a multi-statement SQL batch in one call (used by tests).
    #[cfg(test)]
    pub(crate) fn exec_batch(&self, sql: &str) -> Result<(), StoreError> {
        if let Some(why) = &self.broken {
            return Err(StoreError::Unusable(why.clone()));
        }
        block_on(self.db.as_async().execute_batch(sql))?;
        Ok(())
    }

    /// The rows of one query.
    pub fn query(&self, sql: &str) -> Result<Vec<Row>, StoreError> {
        if let Some(why) = &self.broken {
            return Err(StoreError::Unusable(why.clone()));
        }
        let rows = block_on(self.db.as_async().query(sql))?;
        Ok(rows.iter().map(|row| row.values().to_vec()).collect())
    }

    /// Stream rows of a parameterized trusted query without buffering hidden rows.
    pub(crate) fn stream(
        &self,
        sql: &str,
        params: &[SqliteValue],
        mut take: impl FnMut(&[SqliteValue]) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        if let Some(why) = &self.broken {
            return Err(StoreError::Unusable(why.clone()));
        }
        let db = self.db.as_async();
        let mut failure: Option<StoreError> = None;
        let ended = block_on(async {
            let statement = db.prepare(sql).await?;
            statement
                .query_with_params_for_each(params, |row| match take(row.values()) {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        failure = Some(err);
                        Err(FrankenError::Abort)
                    }
                })
                .await
        });
        if let Some(err) = failure {
            return Err(err);
        }
        ended.map_err(StoreError::from)
    }

    /// Collect rows of a parameterized trusted query.
    pub(crate) fn query_params(
        &self,
        sql: &str,
        params: &[SqliteValue],
    ) -> Result<Vec<Row>, StoreError> {
        let mut rows = Vec::new();
        self.stream(sql, params, |row| {
            rows.push(row.to_vec());
            Ok(())
        })?;
        Ok(rows)
    }

    /// Hands each row of `sql` to `take` until there is none left or `take` answers `false`, and
    /// returns the names of the columns.
    ///
    /// The statement cannot write. After `time` it is cancelled, and that is the only way in which
    /// this fails with [`StoreError::Cancelled`].
    pub fn select(
        &mut self,
        sql: &str,
        time: Duration,
        take: impl FnMut(Row) -> bool,
    ) -> Result<Vec<String>, StoreError> {
        self.select_params(sql, &[], time, take)
    }

    /// Parameterized variant of [`Self::select`], binding `params` without string interpolation.
    pub fn select_params(
        &mut self,
        sql: &str,
        params: &[SqliteValue],
        time: Duration,
        take: impl FnMut(Row) -> bool,
    ) -> Result<Vec<String>, StoreError> {
        if let Some(why) = &self.broken {
            return Err(StoreError::Unusable(why.clone()));
        }
        let name = "query_only";
        self.run("PRAGMA query_only = ON", &[])?;
        let held = self.query("PRAGMA query_only");
        let result = held.and_then(|rows| match rows.as_slice() {
            [row] if row.as_slice() == [SqliteValue::Integer(1)] => {
                self.timed(sql, params, time, take)
            }
            other => {
                let got = format!("{other:?}");
                Err(StoreError::Setting { name, got })
            }
        });
        if let Err(error) = self.run("PRAGMA query_only = OFF", &[]) {
            self.broken = Some(format!("it stays read-only: {error}"));
        }
        result
    }

    fn timed(
        &self,
        sql: &str,
        params: &[SqliteValue],
        time: Duration,
        mut take: impl FnMut(Row) -> bool,
    ) -> Result<Vec<String>, StoreError> {
        if time.is_zero() {
            return Err(StoreError::Cancelled);
        }
        let db = self.db.as_async();
        let (cx, relay) = db.root_cx().create_child_with_local_cancel_relay();
        let _bound = db.bind_operation_cx(&cx);
        let (done, finished) = channel::<()>();
        thread::scope(|scope| {
            let clock = move || {
                if finished.recv_timeout(time) == Err(RecvTimeoutError::Timeout) {
                    // The statement may be over by now, and then there is nothing to cancel.
                    let _sent = relay.cancel_local(CancelReason::Timeout);
                }
            };
            thread::Builder::new()
                .name("atlas-clock".to_owned())
                .spawn_scoped(scope, clock)
                .map_err(|error| StoreError::Unusable(format!("no thread: {error}")))?;
            let mut full = false;
            let ended = block_on(async {
                let statement = db.prepare(sql).await?;
                let rows = statement.query_with_params_for_each(params, |row| {
                    full = !take(row.values().to_vec());
                    if full {
                        Err(FrankenError::Abort)
                    } else {
                        Ok(())
                    }
                });
                let ended = rows.await;
                Ok::<_, FrankenError>((statement.column_names(), ended))
            });
            drop(done);
            match ended {
                Ok((columns, Ok(()))) => Ok(columns),
                Ok((columns, Err(FrankenError::Abort))) if full => Ok(columns),
                Ok((_, Err(error))) | Err(error) => Err(StoreError::from(error)),
            }
        })
    }

    /// What FrankenSQLite's own check of the database finds.
    pub fn integrity(&self) -> Result<String, StoreError> {
        let rows = self.query("PRAGMA integrity_check")?;
        let found: Vec<String> = rows.iter().flatten().map(text).collect();
        Ok(found.join("; "))
    }

    /// SHA-256 over every row of every table, in primary-key order.
    ///
    /// `scripts/check_sta02.py` computes the same digest from stock SQLite.
    pub fn digest(&self) -> Result<String, StoreError> {
        let mut hash = Sha256::new();
        for (table, key) in self.schema.tables {
            hash.update(format!("{table}\n").as_bytes());
            for row in self.query(&format!("SELECT * FROM {table} ORDER BY {key}"))? {
                for value in &row {
                    encode(value, &mut hash);
                }
                hash.update(b"\n");
            }
        }
        Ok(format!("sha256:{}", hex(&hash.finalize())))
    }
}

/// The statement that records the prefix, last in every batch.
pub const RECORD: &str = "INSERT OR REPLACE INTO witness_meta \
     (singleton, applied_seq, chain_hash, schema_version) VALUES (1, ?1, ?2, ?3)";

/// The statement that records the visible position in a scoped copy.
const RECORD_SCOPED: &str = "INSERT OR REPLACE INTO witness_meta \
     (singleton, applied_seq, schema_version) VALUES (1, ?1, ?2)";

/// Type, length and bytes of a value, so that no two rows have the same encoding.
fn encode(value: &SqliteValue, hash: &mut Sha256) {
    let (kind, bytes) = match value {
        SqliteValue::Null => ('n', Vec::new()),
        SqliteValue::Integer(n) => ('i', n.to_string().into_bytes()),
        SqliteValue::Float(x) => ('r', format!("{:016x}", x.to_bits()).into_bytes()),
        SqliteValue::Text(text) => ('t', text.as_bytes().to_vec()),
        SqliteValue::Blob(bytes) => ('b', bytes.to_vec()),
    };
    hash.update(format!("{kind}{}:", bytes.len()).as_bytes());
    hash.update(&bytes);
}

/// A value as text, without the quotes that SQL would need.
fn text(value: &SqliteValue) -> String {
    match value {
        SqliteValue::Text(text) => text.to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::{FIXTURE, project, tests::records};
    use fsqlite_types::cx::CancelReason;

    fn nothing(_: usize, _: &LocalCancelRelay) {}

    fn steps() -> Vec<Step> {
        project(&FIXTURE.start(), &records()).expect("the records are known")
    }

    #[test]
    fn every_setting_reads_back_and_an_unknown_one_is_refused() {
        let store = Store::new(&FIXTURE).unwrap();
        for (name, want, got) in store.settings().unwrap() {
            assert_eq!(got, want, "{name}");
        }
        let error = store.run("PRAGMA forein_keys = ON", &[]).unwrap_err();
        assert!(error.to_string().contains("forein_keys"), "{error}");
    }

    #[test]
    fn a_batch_applies_whole_and_batching_does_not_matter() {
        let steps = steps();
        let head = steps.last().unwrap().cut.clone();
        let mut digests = Vec::new();
        for size in 1..=steps.len() {
            let mut store = Store::new(&FIXTURE).unwrap();
            for batch in steps.chunks(size) {
                let from = store.cut().unwrap();
                store.apply(&from, batch, nothing).unwrap();
            }
            store.verify(&head).unwrap();
            assert_eq!(store.integrity().unwrap(), "ok");
            digests.push(store.digest().unwrap());
        }
        digests.dedup();
        assert_eq!(digests.len(), 1, "{digests:?}");
        assert_ne!(digests[0], Store::new(&FIXTURE).unwrap().digest().unwrap());
    }

    #[test]
    fn cancelling_at_any_statement_leaves_the_copy_as_it_was() {
        let steps = steps();
        let (first, rest) = steps.split_at(2);
        let from = &first[1].cut;
        let head = &steps.last().unwrap().cut;
        let whole = {
            let mut store = Store::new(&FIXTURE).unwrap();
            store.apply(&FIXTURE.start(), &steps, nothing).unwrap();
            store.digest().unwrap()
        };
        let mut store = Store::new(&FIXTURE).unwrap();
        store.apply(&FIXTURE.start(), first, nothing).unwrap();
        let before = store.digest().unwrap();
        let statements = rest.iter().map(|step| step.changes.len()).sum::<usize>() + 3;
        for stop in 0..statements {
            let result = store.apply(from, rest, |at, relay| {
                if at == stop {
                    assert!(relay.cancel_local(CancelReason::UserInterrupt));
                }
            });
            assert_eq!(result.unwrap_err().kind(), "cancelled", "statement {stop}");
            assert_eq!(store.digest().unwrap(), before, "statement {stop}");
            assert_eq!(store.verify(head).unwrap_err().kind(), "behind");
        }
        store.apply(from, rest, nothing).unwrap();
        store.verify(head).unwrap();
        assert_eq!(store.digest().unwrap(), whole);
    }

    #[test]
    fn a_statement_that_fails_takes_the_whole_batch_with_it() {
        let mut steps = steps();
        let mut store = Store::new(&FIXTURE).unwrap();
        let before = store.digest().unwrap();
        // The same row twice breaks the primary key, after the statements ahead of it have run.
        let again = steps[0].changes.last().unwrap().clone();
        steps.last_mut().unwrap().changes.push(again);
        let error = store.apply(&FIXTURE.start(), &steps, nothing).unwrap_err();
        assert_eq!(error.kind(), "engine", "{error}");
        assert_eq!(store.digest().unwrap(), before);
    }

    #[test]
    fn a_batch_must_start_where_the_copy_ends() {
        let steps = steps();
        let mut store = Store::new(&FIXTURE).unwrap();
        // One left out at the start, one in the middle, and one applied twice.
        let skipped = store.apply(&steps[0].cut, &steps[1..], nothing);
        assert_eq!(skipped.unwrap_err().kind(), "gap");
        let holed = [steps[0].clone(), steps[2].clone()];
        let holed = store.apply(&FIXTURE.start(), &holed, nothing);
        assert_eq!(holed.unwrap_err().kind(), "gap");
        store.apply(&FIXTURE.start(), &steps[..1], nothing).unwrap();
        let twice = store.apply(&FIXTURE.start(), &steps[..1], nothing);
        assert_eq!(twice.unwrap_err().kind(), "gap");
        store.verify(&steps[0].cut).unwrap();
    }

    #[test]
    fn a_copy_that_is_ahead_or_holds_other_records_is_found_out() {
        let steps = steps();
        let mut store = Store::new(&FIXTURE).unwrap();
        store.apply(&FIXTURE.start(), &steps, nothing).unwrap();
        let head = steps.last().unwrap().cut.clone();
        assert_eq!(store.verify(&steps[1].cut).unwrap_err().kind(), "ahead");
        let other = Cut {
            seq: head.seq,
            chain: FIXTURE.start().chain,
        };
        assert_eq!(store.verify(&other).unwrap_err().kind(), "diverged");
        store.run("DELETE FROM witness_meta", &[]).unwrap();
        assert_eq!(store.verify(&head).unwrap_err().kind(), "unusable");
    }

    #[test]
    fn the_digest_sees_one_changed_value() {
        let mut store = Store::new(&FIXTURE).unwrap();
        store.apply(&FIXTURE.start(), &steps(), nothing).unwrap();
        let before = store.digest().unwrap();
        store
            .run(
                "UPDATE leases SET fence_token = fence_token + 1 WHERE id = ?1",
                &["l-1".into()],
            )
            .unwrap();
        assert_ne!(store.digest().unwrap(), before);
    }

    #[test]
    fn negative_seq_forged_genesis_and_max_seq_wrap_are_refused() {
        let mut store = Store::new(&FIXTURE).unwrap();

        // A forged non-genesis chain hash at seq 0 MUST fail `cut()`.
        store
            .run("UPDATE witness_meta SET chain_hash = 'sha256:forged'", &[])
            .unwrap();
        assert_eq!(store.cut().unwrap_err().kind(), "unusable");

        // A negative sequence number in witness_meta MUST fail `cut()`.
        store
            .run("UPDATE witness_meta SET applied_seq = -1", &[])
            .unwrap();
        assert_eq!(store.cut().unwrap_err().kind(), "unusable");

        // A record at i64::MAX cannot be followed by a wrapping step.
        let at_max = Cut {
            seq: i64::MAX,
            chain: "sha256:max".to_owned(),
        };
        store.record(&at_max).unwrap();
        assert_eq!(store.cut().unwrap(), at_max);
        let wrapped = Step {
            cut: Cut {
                seq: i64::MIN,
                chain: "sha256:wrap".to_owned(),
            },
            changes: Vec::new(),
        };
        assert_eq!(
            store
                .apply(&at_max, &[wrapped], nothing)
                .unwrap_err()
                .kind(),
            "gap"
        );
    }

    #[test]
    fn select_params_refuses_broken_store_without_running_pragmas() {
        let mut store = Store::new(&FIXTURE).unwrap();
        // Simulate a store previously marked broken after `PRAGMA query_only = OFF` failed.
        store.run("PRAGMA query_only = ON", &[]).unwrap();
        store.broken = Some("it stays read-only: prior failure".to_owned());

        let err = store
            .select("SELECT 1", Duration::from_secs(1), |_| true)
            .expect_err("broken store must refuse select");
        assert!(
            matches!(err, StoreError::Unusable(ref why) if why == "it stays read-only: prior failure"),
            "expected Unusable with prior broken reason, got {err:?}"
        );
        // `select_params` must return before touching `PRAGMA query_only`, leaving it ON (1).
        let rows = block_on(store.db.as_async().query("PRAGMA query_only")).unwrap();
        assert_eq!(
            rows[0].values(),
            &[SqliteValue::Integer(1)],
            "select_params on a broken store must not toggle PRAGMA query_only"
        );
    }
}
