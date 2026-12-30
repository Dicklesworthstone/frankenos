//! `atlasd query`: one `SELECT` over the log of a hosted profile (plan §20.5).
//!
//! The copy is built from the verified log for this one question, so there is nothing that could be
//! out of date. Without `--as`, whoever may read the profile directory may read all of it. With
//! `--as PRINCIPAL [--session ID]`, a fresh isolated copy is assembled with only that caller's
//! visible rows before any client SQL runs (`FOS-INV-32`).

use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fsqlite::SqliteValue;
use fsqlite_ast::{
    Expr, FrameBound, FromClause, FunctionArgs, InSet, JoinConstraint, ResultColumn, SelectCore,
    SelectStatement, Statement, TableOrSubquery, WindowSpec,
};
use fsqlite_parser::Parser;
use hosted_plane::json::JsonValue;
use hosted_plane::reply;
use hosted_plane::witness::{GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessRecord};

use crate::hosted::{self, AssembleError, Scope};
use crate::project::ProjectError;
use crate::store::{Cut, Row, Step, Store, StoreError, hex};
use crate::verify::{self, Receipt, ReceiptHeader};

pub const USAGE: &str = "atlasd query --profile DIR [--as PRINCIPAL [--session ID]] \
    [--at SEQ_OR_POS] [--min-anchor ANCHOR] [--wait SECONDS] [--rows N] [--seconds N] \
    [--params JSON] [--verifiable] [--] \"SELECT ...\" \
    (--as authenticates nobody; whoever runs atlasd can read the profile anyway)";

const REPLY_SCHEMA: &str = "fos.atlas.query.v1";
const WITNESS_FILE: &str = "witness.log";
const MAX_WAIT: Duration = Duration::from_secs(60);
const WAIT_POLL: Duration = Duration::from_millis(10);

/// What `--min-anchor` names from a `hosted-plane` reply, so that the answer reflects that write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MinAnchor {
    /// `meta.anchor` of a caller who sees the whole log
    /// (`w1_<seq>_blake3:<25 or 64 lowercase hex>`).
    Log { seq: usize, hash: String },
    /// `meta.idempotency.key` (`op_<32 lowercase hex>`). A scoped caller gets no `meta.anchor`,
    /// because it counts records that this caller may not see. The key names one operation of
    /// the caller and says nothing about its place in the log.
    Operation(String),
}

impl MinAnchor {
    pub fn parse(raw: &str) -> Result<Self, QueryError> {
        let bad = || {
            QueryError::Usage(format!(
                "--min-anchor `{raw}` must match `w1_<seq>_blake3:<25 or 64 lowercase hex>` \
                 or `op_<32 lowercase hex>`"
            ))
        };
        let is_hex = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if let Some(key) = raw.strip_prefix("op_") {
            return if key.len() == 32 && is_hex(key) {
                Ok(Self::Operation(raw.to_owned()))
            } else {
                Err(bad())
            };
        }
        let rest = raw.strip_prefix("w1_").ok_or_else(bad)?;
        let (seq_str, hash_str) = rest.split_once('_').ok_or_else(bad)?;
        if seq_str.is_empty()
            || !seq_str.bytes().all(|b| b.is_ascii_digit())
            || (seq_str.len() > 1 && seq_str.starts_with('0'))
        {
            return Err(bad());
        }
        let seq = seq_str
            .parse::<i64>()
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(bad)?;
        let hex = hash_str.strip_prefix("blake3:").ok_or_else(bad)?;
        if !matches!(hex.len(), 25 | 64) || !is_hex(hex) {
            return Err(bad());
        }
        Ok(Self::Log {
            seq,
            hash: hash_str.to_owned(),
        })
    }
}

/// The hash of the record at `seq`, or of the empty log. `None` when the log is shorter.
fn hash_at(records: &[WitnessRecord], seq: usize) -> Option<&str> {
    match seq.checked_sub(1) {
        None => Some(GENESIS_HASH),
        Some(at) => records.get(at).map(|record| record.record_hash.as_str()),
    }
}

/// Where the caller's own operation with this reference ended, if it has.
fn end_of_operation(
    full: &Store,
    scope: &Scope,
    reference: &str,
) -> Result<Option<usize>, StoreError> {
    let ended = full.query_params(
        "SELECT op_id, commit_seq FROM operations \
         WHERE principal = ?1 AND commit_seq IS NOT NULL AND valid_to_seq IS NULL",
        &[scope.principal.as_str().into()],
    )?;
    Ok(ended.iter().find_map(|row| match row.as_slice() {
        [SqliteValue::Text(op_id), SqliteValue::Integer(seq)]
            if reply::operation_ref(&scope.principal, op_id) == reference =>
        {
            usize::try_from(*seq).ok()
        }
        _ => None,
    }))
}

/// So many records go into one transaction while the copy is built.
const BATCH: usize = 512;

/// What one answer may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub rows: usize,
    pub bytes: usize,
    pub time: Duration,
}

impl Limits {
    /// Spec limits (`docs/spec/atlas.md`): at most 1,000 rows, 1 MiB of values, and 10 seconds.
    pub const MAX_ROWS: usize = 1_000;
    pub const MAX_BYTES: usize = 1 << 20;
    pub const MAX_TIME: Duration = Duration::from_secs(10);

    pub fn validate(self) -> Result<(), QueryError> {
        if self.rows > Self::MAX_ROWS {
            return Err(QueryError::Usage(format!(
                "--rows {} exceeds the maximum of {}",
                self.rows,
                Self::MAX_ROWS
            )));
        }
        if self.bytes > Self::MAX_BYTES {
            return Err(QueryError::Usage(format!(
                "byte limit {} exceeds the maximum of {}",
                self.bytes,
                Self::MAX_BYTES
            )));
        }
        if self.time.is_zero() {
            return Err(QueryError::Usage(
                "--seconds must be greater than 0".to_owned(),
            ));
        }
        if self.time > Self::MAX_TIME {
            return Err(QueryError::Usage(format!(
                "--seconds {} exceeds the maximum of {}",
                self.time.as_secs_f64(),
                Self::MAX_TIME.as_secs()
            )));
        }
        Ok(())
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            rows: Self::MAX_ROWS,
            bytes: Self::MAX_BYTES,
            time: Self::MAX_TIME,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    pub columns: Vec<String>,
    pub rows: Vec<Row>,
    /// The limit that ended the answer before its last row.
    pub cut_by: Option<&'static str>,
    /// Sequence number of the oldest event held in the projected copy (`0` when empty).
    pub first_seq: i64,
    /// True when records before `first_seq` are missing from the projected copy.
    pub incomplete: bool,
    /// Count of Witness `log.gap` records reporting lost refusals in the projected prefix.
    pub log_gaps: i64,
}

/// Why there is no answer.
#[derive(Debug)]
pub enum QueryError {
    Usage(String),
    /// The text is no SQL.
    Syntax(String),
    /// It is SQL, but not one `SELECT`.
    NotOneSelect(&'static str),
    /// The `SELECT` names a disallowed table-valued function or `pragma_*` table.
    DisallowedTableFunction(String),
    /// The log is shorter than the prefix that was asked for.
    NoSuchCut {
        wanted: usize,
        held: usize,
    },
    /// The log has not yet reached the requested `--min-anchor` within `--wait`.
    AnchorNotReached {
        wanted: usize,
        held: usize,
        scoped: bool,
    },
    /// The record at `--min-anchor` has a different hash (unscoped callers only).
    AnchorDiverged {
        seq: usize,
    },
    /// A Witness writer is mid-commit on an MMR publication slot.
    WriterPublishing,
    Late(Duration),
    Profile(PlaneError),
    Log(ProjectError),
    Store(StoreError),
}

impl QueryError {
    /// The code of the refusal, from the list that `hosted_plane::reply` keeps.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Usage(_) | Self::NotOneSelect(_) | Self::DisallowedTableFunction(_) => {
                "INVALID_INPUT"
            }
            Self::Syntax(_) | Self::Store(StoreError::Engine(_)) => "PARSE_ERROR",
            Self::NoSuchCut { .. } => "ANCHOR_NOT_FOUND",
            Self::AnchorNotReached { .. } => "ANCHOR_NOT_REACHED",
            Self::AnchorDiverged { .. } => "ANCHOR_HISTORY_DIVERGED",
            Self::WriterPublishing => "WORKSPACE_BUSY",
            Self::Late(_) => "BUDGET_EXCEEDED",
            Self::Profile(PlaneError::LivePathForbidden(_)) => "LIVE_PATH_FORBIDDEN",
            Self::Profile(PlaneError::ChainTampered(_)) | Self::Log(_) => "WITNESS_CHAIN_TAMPERED",
            Self::Profile(_) => "IO_ERROR",
            Self::Store(_) => "INVARIANT_VIOLATION",
        }
    }

    /// Safe refusal message for scoped callers (`FOS-INV-32`): never discloses raw
    /// Witness sequence numbers, BLAKE3 record/chain hashes, or hidden-row diagnostics.
    pub(crate) fn scoped_message(&self) -> String {
        match self {
            Self::Usage(_)
            | Self::Syntax(_)
            | Self::NotOneSelect(_)
            | Self::DisallowedTableFunction(_)
            | Self::NoSuchCut { .. }
            | Self::WriterPublishing
            | Self::Late(_)
            | Self::Store(StoreError::Engine(_)) => self.to_string(),
            Self::AnchorNotReached { .. } | Self::AnchorDiverged { .. } => {
                "the required --min-anchor is not in the log yet".to_owned()
            }
            Self::Profile(PlaneError::LivePathForbidden(_)) => {
                "profile path is not allowed".to_owned()
            }
            Self::Profile(PlaneError::ChainTampered(_)) | Self::Log(_) => {
                "witness log integrity check failed".to_owned()
            }
            Self::Profile(_) => "could not read profile witness log".to_owned(),
            Self::Store(_) => "scoped Atlas view could not be assembled".to_owned(),
        }
    }

    /// Structured refusal evidence. Never discloses the raw log length for scoped callers.
    pub fn evidence(&self) -> JsonValue {
        match self {
            Self::AnchorNotReached {
                wanted,
                held,
                scoped: false,
            } => JsonValue::obj(vec![
                (
                    "wanted_seq",
                    JsonValue::Int(i64::try_from(*wanted).unwrap_or(i64::MAX)),
                ),
                (
                    "held_seq",
                    JsonValue::Int(i64::try_from(*held).unwrap_or(i64::MAX)),
                ),
            ]),
            _ => JsonValue::Null,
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
            Self::DisallowedTableFunction(name) => {
                write!(
                    f,
                    "table function `{name}` is not allowed; query `sqlite_schema` to read the schema structure"
                )
            }
            Self::NoSuchCut { wanted, held } => {
                write!(
                    f,
                    "the log has {held} records, so there is no prefix {wanted}"
                )
            }
            Self::AnchorNotReached {
                wanted,
                held,
                scoped,
            } => {
                if *scoped {
                    f.write_str("the required --min-anchor is not in the log yet")
                } else {
                    write!(
                        f,
                        "the log is at seq {held}, before required --min-anchor seq {wanted}"
                    )
                }
            }
            Self::AnchorDiverged { seq } => {
                write!(
                    f,
                    "record at seq {seq} has a different hash than --min-anchor"
                )
            }
            Self::WriterPublishing => {
                f.write_str("a Witness writer is currently publishing a commit; retry shortly")
            }
            Self::Late(time) => write!(f, "no answer within {} s", time.as_secs_f64()),
            Self::Profile(error) => error.fmt(f),
            Self::Log(error) => error.fmt(f),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for QueryError {}

/// Matches ONLY the transient state where an MMR-enabled Witness writer is between writing
/// the frontier and persisting the commit slot; all other Witness errors pass through unchanged.
pub(crate) fn is_pending_publication(err: &PlaneError) -> bool {
    matches!(
        err,
        PlaneError::OutcomeUnknown(msg)
            if msg == "the Witness writer must settle a pending MMR publication"
    )
}

pub const MAX_SQL_BYTES: usize = 64 * 1024;
/// The deepest expression that FrankenSQLite's parser takes, and how deep queries may stand inside
/// each other.
pub const MAX_AST_DEPTH: usize = fsqlite_types::limits::MAX_EXPR_DEPTH as usize;
/// The stack of a thread that checks and runs a client's statement. The engine and the checks of
/// `verify.rs` call themselves once a level, and [`MAX_AST_DEPTH`] levels do not fit on each thread
/// that asks.
pub(crate) const STACK: usize = 64 << 20;

fn is_disallowed_bare_table_function(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("pragma_")
        || matches!(
            lower.as_str(),
            "sqlite_dbpage" | "sqlite_dbdata" | "sqlite_stmt" | "dbstat" | "generate_series"
        )
}

enum WalkNode<'a> {
    Select(&'a SelectStatement),
    Core(&'a SelectCore),
    From(&'a FromClause),
    Source(&'a TableOrSubquery),
    Window(&'a WindowSpec),
    Expr(&'a Expr),
}

/// How deep a node stands. `exprs` counts each expression once. The parser counts some forms
/// differently, such as `NOT IN` or `LIMIT`, and has a limit of its own. It begins again in some
/// places, such as a row value, a `FROM` or a `FILTER`, and `exprs` goes on there. It has no limit
/// for queries in a `FROM` or a `WITH`, so those have a count of their own.
#[derive(Clone, Copy, Default)]
struct Depth {
    exprs: usize,
    queries: usize,
}

impl Depth {
    /// The depth of `node`, which stands directly below `self`.
    fn below(self, node: &WalkNode<'_>) -> Self {
        match node {
            WalkNode::Expr(_) => Self {
                exprs: self.exprs + 1,
                ..self
            },
            WalkNode::Select(_) | WalkNode::Source(TableOrSubquery::ParenJoin(_)) => Self {
                queries: self.queries + 1,
                ..self
            },
            _ => self,
        }
    }
}

fn push_expr_children<'a>(
    expr: &'a Expr,
    next_depth: Depth,
    check_table_functions: bool,
    stack: &mut Vec<(WalkNode<'a>, Depth)>,
) -> Result<(), QueryError> {
    match expr {
        Expr::Literal(_, _)
        | Expr::BoundOuterValue { .. }
        | Expr::Column(_, _)
        | Expr::Placeholder(_, _) => {}
        Expr::BinaryOp { left, right, .. } => {
            stack.push((WalkNode::Expr(right), next_depth));
            stack.push((WalkNode::Expr(left), next_depth));
        }
        Expr::UnaryOp { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::IsNull { expr, .. } => {
            stack.push((WalkNode::Expr(expr), next_depth));
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            stack.push((WalkNode::Expr(high), next_depth));
            stack.push((WalkNode::Expr(low), next_depth));
            stack.push((WalkNode::Expr(expr), next_depth));
        }
        Expr::In { expr, set, .. } => {
            match set {
                InSet::List(xs) => {
                    for x in xs.iter().rev() {
                        stack.push((WalkNode::Expr(x), next_depth));
                    }
                }
                InSet::Subquery(q) => stack.push((WalkNode::Select(q), next_depth)),
                InSet::Table(name) => {
                    if check_table_functions && is_disallowed_bare_table_function(&name.name) {
                        return Err(QueryError::DisallowedTableFunction(name.name.clone()));
                    }
                }
            }
            stack.push((WalkNode::Expr(expr), next_depth));
        }
        Expr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            if let Some(esc) = escape {
                stack.push((WalkNode::Expr(esc), next_depth));
            }
            stack.push((WalkNode::Expr(pattern), next_depth));
            stack.push((WalkNode::Expr(expr), next_depth));
        }
        Expr::Case {
            operand,
            whens,
            else_expr,
            ..
        } => {
            if let Some(el) = else_expr {
                stack.push((WalkNode::Expr(el), next_depth));
            }
            for (w, t) in whens.iter().rev() {
                stack.push((WalkNode::Expr(t), next_depth));
                stack.push((WalkNode::Expr(w), next_depth));
            }
            if let Some(op) = operand {
                stack.push((WalkNode::Expr(op), next_depth));
            }
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery, _) => {
            stack.push((WalkNode::Select(subquery), next_depth));
        }
        Expr::FunctionCall {
            args,
            order_by,
            filter,
            over,
            ..
        } => {
            if let Some(w) = over {
                stack.push((WalkNode::Window(w), next_depth));
            }
            if let Some(f) = filter {
                stack.push((WalkNode::Expr(f), next_depth));
            }
            for term in order_by.iter().rev() {
                stack.push((WalkNode::Expr(&term.expr), next_depth));
            }
            if let FunctionArgs::List(xs) = args {
                for x in xs.iter().rev() {
                    stack.push((WalkNode::Expr(x), next_depth));
                }
            }
        }
        Expr::Raise { message, .. } => {
            if let Some(m) = message {
                stack.push((WalkNode::Expr(m), next_depth));
            }
        }
        Expr::JsonAccess { expr, path, .. } => {
            stack.push((WalkNode::Expr(path), next_depth));
            stack.push((WalkNode::Expr(expr), next_depth));
        }
        Expr::RowValue(xs, _) => {
            for x in xs.iter().rev() {
                stack.push((WalkNode::Expr(x), next_depth));
            }
        }
    }
    Ok(())
}

fn walk_select_ast(
    select: &SelectStatement,
    check_table_functions: bool,
) -> Result<(), QueryError> {
    let mut stack = vec![(WalkNode::Select(select), Depth::default())];
    while let Some((node, above)) = stack.pop() {
        let next = above.below(&node);
        if next.exprs.max(next.queries) > MAX_AST_DEPTH {
            return Err(QueryError::Usage(format!(
                "SQL nesting depth exceeds maximum of {MAX_AST_DEPTH}"
            )));
        }
        match node {
            WalkNode::Select(s) => {
                if let Some(limit) = &s.limit {
                    if let Some(offset) = &limit.offset {
                        stack.push((WalkNode::Expr(offset), next));
                    }
                    stack.push((WalkNode::Expr(&limit.limit), next));
                }
                for term in s.order_by.iter().rev() {
                    stack.push((WalkNode::Expr(&term.expr), next));
                }
                for (_, core) in s.body.compounds.iter().rev() {
                    stack.push((WalkNode::Core(core), next));
                }
                stack.push((WalkNode::Core(&s.body.select), next));
                if let Some(with) = &s.with {
                    for cte in with.ctes.iter().rev() {
                        stack.push((WalkNode::Select(&cte.query), next));
                    }
                }
            }
            WalkNode::Core(core) => match core {
                SelectCore::Select {
                    columns,
                    from,
                    where_clause,
                    group_by,
                    having,
                    windows,
                    ..
                } => {
                    for win in windows.iter().rev() {
                        stack.push((WalkNode::Window(&win.spec), next));
                    }
                    if let Some(expr) = having {
                        stack.push((WalkNode::Expr(expr), next));
                    }
                    for expr in group_by.iter().rev() {
                        stack.push((WalkNode::Expr(expr), next));
                    }
                    if let Some(expr) = where_clause {
                        stack.push((WalkNode::Expr(expr), next));
                    }
                    if let Some(from) = from {
                        stack.push((WalkNode::From(from), next));
                    }
                    for col in columns.iter().rev() {
                        if let ResultColumn::Expr { expr, .. } = col {
                            stack.push((WalkNode::Expr(expr), next));
                        }
                    }
                }
                SelectCore::Values(values) => {
                    for row in values.rows().iter().rev() {
                        for expr in row.iter().rev() {
                            stack.push((WalkNode::Expr(expr), next));
                        }
                    }
                }
            },
            WalkNode::From(from) => {
                for join in from.joins.iter().rev() {
                    if let Some(JoinConstraint::On(expr)) = &join.constraint {
                        stack.push((WalkNode::Expr(expr), next));
                    }
                    stack.push((WalkNode::Source(&join.table), next));
                }
                stack.push((WalkNode::Source(&from.source), next));
            }
            WalkNode::Source(src) => match src {
                TableOrSubquery::Table { name, .. } => {
                    if check_table_functions && is_disallowed_bare_table_function(&name.name) {
                        return Err(QueryError::DisallowedTableFunction(name.name.clone()));
                    }
                }
                TableOrSubquery::Subquery { query, .. } => {
                    stack.push((WalkNode::Select(query), next));
                }
                TableOrSubquery::TableFunction { name, args, .. } => {
                    if check_table_functions {
                        let lower = name.to_ascii_lowercase();
                        if !matches!(lower.as_str(), "json_each" | "json_tree") {
                            return Err(QueryError::DisallowedTableFunction(name.clone()));
                        }
                    }
                    for arg in args.iter().rev() {
                        stack.push((WalkNode::Expr(arg), next));
                    }
                }
                TableOrSubquery::ParenJoin(inner) => {
                    stack.push((WalkNode::From(inner), next));
                }
            },
            WalkNode::Window(spec) => {
                if let Some(frame) = &spec.frame {
                    if let Some(FrameBound::Preceding(expr) | FrameBound::Following(expr)) =
                        &frame.end
                    {
                        stack.push((WalkNode::Expr(expr), next));
                    }
                    if let FrameBound::Preceding(expr) | FrameBound::Following(expr) = &frame.start
                    {
                        stack.push((WalkNode::Expr(expr), next));
                    }
                }
                for term in spec.order_by.iter().rev() {
                    stack.push((WalkNode::Expr(&term.expr), next));
                }
                for expr in spec.partition_by.iter().rev() {
                    stack.push((WalkNode::Expr(expr), next));
                }
            }
            WalkNode::Expr(expr) => {
                push_expr_children(expr, next, check_table_functions, &mut stack)?;
            }
        }
    }
    Ok(())
}

fn check_allowed_table_functions(select: &SelectStatement) -> Result<(), QueryError> {
    walk_select_ast(select, true)
}

/// Checks iteratively (with O(1) native stack) that `select` stays within [`MAX_AST_DEPTH`].
pub(crate) fn check_select_depth(select: &SelectStatement) -> Result<(), usize> {
    walk_select_ast(select, false).map_err(|_| MAX_AST_DEPTH)
}

/// Parses `sql` and returns its AST iff it is within [`MAX_SQL_BYTES`] and [`MAX_AST_DEPTH`] and
/// is exactly one `SELECT` (`WITH` and `VALUES` included) with no disallowed table functions
/// (`pragma_*`, etc.).
pub(crate) fn parse_select(sql: &str) -> Result<SelectStatement, QueryError> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(QueryError::Usage(format!(
            "SQL exceeds maximum size of {MAX_SQL_BYTES} bytes"
        )));
    }
    if sql.contains('\0') {
        // The engine stops reading there, and so it would not run what was checked here.
        return Err(QueryError::Syntax("it holds a NUL character".to_owned()));
    }
    let (statements, errors) = Parser::from_sql(sql).parse_all();
    if let Some(error) = errors.first() {
        return Err(QueryError::Syntax(error.to_string()));
    }
    match statements.as_slice() {
        [Statement::Select(select)] => {
            check_allowed_table_functions(select)?;
            Ok(select.clone())
        }
        [] => Err(QueryError::NotOneSelect("no statement")),
        [_] => Err(QueryError::NotOneSelect("another statement")),
        _ => Err(QueryError::NotOneSelect("several statements")),
    }
}

/// Lets a text through if it is exactly one `SELECT`. `WITH` and `VALUES` are parts of one.
pub fn check(sql: &str) -> Result<(), QueryError> {
    parse_select(sql).map(|_| ())
}

/// Asks `store` a client's question.
pub fn answer(store: &mut Store, sql: &str, limits: Limits) -> Result<Answer, QueryError> {
    answer_with_params(store, sql, &[], limits)
}

/// Asks `store` a parameterized client question.
pub(crate) fn answer_with_params(
    store: &mut Store,
    sql: &str,
    params: &[SqliteValue],
    limits: Limits,
) -> Result<Answer, QueryError> {
    limits.validate()?;
    check(sql)?;
    let deadline = Instant::now() + limits.time;
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let (first_seq, incomplete, log_gaps) = match history_coverage(store, remaining()) {
        Ok(coverage) => coverage,
        Err(StoreError::Cancelled) => return Err(QueryError::Late(limits.time)),
        Err(error) => return Err(QueryError::Store(error)),
    };
    let left = remaining();
    if left.is_zero() {
        return Err(QueryError::Late(limits.time));
    }
    let (mut rows, mut bytes, mut cut_by) = (Vec::new(), 0_usize, None);
    let columns = store.select_params(sql, params, left, |row| {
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
            first_seq,
            incomplete,
            log_gaps,
        }),
        Err(StoreError::Cancelled) => Err(QueryError::Late(limits.time)),
        Err(error) => Err(QueryError::Store(error)),
    }
}

fn history_coverage(store: &mut Store, time: Duration) -> Result<(i64, bool, i64), StoreError> {
    let applied = store.applied_seq()?;
    let mut rows = Vec::new();
    let coverage_sql = "SELECT (SELECT COUNT(*) FROM events), \
                        (SELECT MIN(seq) FROM events), \
                        (SELECT COUNT(*) FROM operations \
                         WHERE method = 'log.gap' AND valid_to_seq IS NULL)";
    store.select(coverage_sql, time, |row| {
        rows.push(row);
        true
    })?;
    let (count, min_seq, log_gaps) = match rows.as_slice() {
        [row] => match row.as_slice() {
            [
                SqliteValue::Integer(count),
                SqliteValue::Null,
                SqliteValue::Integer(gaps),
            ] => (*count, None, *gaps),
            [
                SqliteValue::Integer(count),
                SqliteValue::Integer(min),
                SqliteValue::Integer(gaps),
            ] => (*count, Some(*min), *gaps),
            other => {
                return Err(StoreError::Unusable(format!(
                    "unexpected history coverage row: {other:?}"
                )));
            }
        },
        other => {
            return Err(StoreError::Unusable(format!(
                "unexpected history coverage rows: {}",
                other.len()
            )));
        }
    };
    if applied == 0 {
        return Ok((0, count != 0, log_gaps));
    }
    let first_seq = min_seq.unwrap_or(0);
    let incomplete = first_seq != 1 || count != applied;
    Ok((first_seq, incomplete, log_gaps))
}

pub(crate) fn size(value: &SqliteValue) -> usize {
    match value {
        SqliteValue::Text(text) => text.len(),
        SqliteValue::Blob(bytes) => bytes.len(),
        _ => 8,
    }
}

pub(crate) fn open_profile_jail(profile: &Path) -> Result<ProfileJail, QueryError> {
    // A question makes no profile and changes no rights, so one that nobody can write is as good.
    let found = fs::metadata(profile).map(|m| (m.is_dir(), m.permissions().mode() & 0o077));
    if !matches!(found, Ok((true, 0))) || !profile.join(WITNESS_FILE).is_file() {
        let why = format!("{} is no profile of the hosted plane", profile.display());
        return Err(QueryError::Usage(why));
    }
    ProfileJail::open_existing(profile).map_err(QueryError::Profile)
}

fn load_records_unscoped(
    profile: &Path,
    min_anchor: Option<&MinAnchor>,
    wait: Duration,
) -> Result<Vec<WitnessRecord>, QueryError> {
    let anchor = match min_anchor {
        None => None,
        Some(MinAnchor::Log { seq, hash }) => Some((*seq, hash.as_str())),
        Some(MinAnchor::Operation(_)) => {
            return Err(QueryError::Usage(
                "--min-anchor op_... names an operation of one principal, so it needs --as"
                    .to_owned(),
            ));
        }
    };
    let jail = open_profile_jail(profile)?;
    let Some((seq, hash)) = anchor else {
        return HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).map_err(|err| {
            if is_pending_publication(&err) {
                QueryError::WriterPublishing
            } else {
                QueryError::Profile(err)
            }
        });
    };
    let deadline = Instant::now() + wait;
    loop {
        let records = match HostedWitness::verify_and_read_all(&jail, WITNESS_FILE) {
            Ok(records) => records,
            Err(err) if is_pending_publication(&err) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(QueryError::WriterPublishing);
                }
                std::thread::sleep(WAIT_POLL.min(left));
                continue;
            }
            Err(err) => return Err(QueryError::Profile(err)),
        };
        if let Some(actual) = hash_at(&records, seq) {
            if !actual.starts_with(hash) {
                return Err(QueryError::AnchorDiverged { seq });
            }
            return Ok(records);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(QueryError::AnchorNotReached {
                wanted: seq,
                held: records.len(),
                scoped: false,
            });
        }
        std::thread::sleep(WAIT_POLL.min(left));
    }
}

/// Load and assemble a scoped copy obeying `FOS-INV-32`: for any `--min-anchor` that does not
/// match a record visible to `scope` (whether unreached, wrong hash, or a matching hidden record)
/// or an ended operation of its principal, wait the full `--wait` and return the identical
/// `ANCHOR_NOT_REACHED` refusal.
fn load_scoped_store(
    profile: &Path,
    scope: &Scope,
    at: Option<usize>,
    min_anchor: Option<&MinAnchor>,
    wait: Duration,
) -> Result<(Vec<WitnessRecord>, Store, usize), QueryError> {
    let jail = open_profile_jail(profile)?;
    let Some(anchor) = min_anchor else {
        let records = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).map_err(|err| {
            if is_pending_publication(&err) {
                QueryError::WriterPublishing
            } else {
                QueryError::Profile(err)
            }
        })?;
        let full = project_records(&records)?;
        let (store, cut_raw_seq) =
            hosted::assemble_scoped_with_cut(&full, scope, at, None).map_err(map_assemble_error)?;
        return Ok((records, store, cut_raw_seq));
    };
    let deadline = Instant::now() + wait;
    let mut last_checked_len: Option<usize> = None;
    loop {
        let records = match HostedWitness::verify_and_read_all(&jail, WITNESS_FILE) {
            Ok(records) => records,
            Err(err) if is_pending_publication(&err) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(QueryError::WriterPublishing);
                }
                std::thread::sleep(WAIT_POLL.min(left));
                continue;
            }
            Err(err) => return Err(QueryError::Profile(err)),
        };
        if last_checked_len != Some(records.len()) {
            last_checked_len = Some(records.len());
            let found = match anchor {
                MinAnchor::Log { seq, hash } => {
                    let actual = hash_at(&records, *seq);
                    if actual.is_some_and(|actual| actual.starts_with(hash.as_str())) {
                        Some((project_records(&records)?, *seq))
                    } else {
                        None
                    }
                }
                MinAnchor::Operation(reference) => {
                    let full = project_records(&records)?;
                    let end = end_of_operation(&full, scope, reference).map_err(|err| {
                        QueryError::Store(match err {
                            StoreError::Engine(why) => {
                                StoreError::Unusable(format!("operation lookup failed: {why}"))
                            }
                            other => other,
                        })
                    })?;
                    end.map(|seq| (full, seq))
                }
            };
            if let Some((full, seq)) = found {
                match hosted::assemble_scoped_with_cut(&full, scope, at, Some(seq)) {
                    Ok((store, cut_raw_seq)) => return Ok((records, store, cut_raw_seq)),
                    // A matching anchor on a hidden record is treated identically to an
                    // unreached/non-matching anchor (`FOS-INV-32`).
                    Err(AssembleError::AnchorHidden) => {}
                    Err(other) => return Err(map_assemble_error(other)),
                }
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(map_assemble_error(AssembleError::AnchorHidden));
        }
        std::thread::sleep(WAIT_POLL.min(left));
    }
}

fn map_projection_store_error(from: &Cut, steps: &[Step], err: StoreError) -> QueryError {
    match err {
        StoreError::Missed { seq, rows } => QueryError::Log(ProjectError::Invalid {
            seq,
            why: format!("record {seq} is about one row, and {rows} fit it"),
        }),
        StoreError::Engine(engine) => {
            let seq = steps
                .first()
                .map_or(from.seq.saturating_add(1), |s| s.cut.seq);
            QueryError::Log(ProjectError::Invalid {
                seq,
                why: format!("FrankenSQLite: {engine}"),
            })
        }
        other => QueryError::Store(other),
    }
}

pub(crate) fn project_records(records: &[WitnessRecord]) -> Result<Store, QueryError> {
    let mut store = Store::new(&hosted::SCHEMA).map_err(QueryError::Store)?;
    let mut projector = hosted::Projector::new();
    for batch in records.chunks(BATCH) {
        let from = projector.cut().clone();
        let steps = projector.project(batch).map_err(QueryError::Log)?;
        store
            .apply(&from, &steps, |_, _| {})
            .map_err(|err| map_projection_store_error(&from, &steps, err))?;
    }
    store.verify(projector.cut()).map_err(QueryError::Store)?;
    Ok(store)
}

/// A copy of the log in `profile`, up to the record `at` or to its end.
pub fn open(profile: &Path, at: Option<usize>) -> Result<Store, QueryError> {
    let records = load_records_unscoped(profile, None, Duration::ZERO)?;
    let held = records.len();
    let wanted = at.unwrap_or(held);
    let records = records
        .get(..wanted)
        .ok_or(QueryError::NoSuchCut { wanted, held })?;
    project_records(records)
}

/// A fresh scoped copy of the log in `profile` for `scope`, up to visible position `at`.
pub fn open_scoped(profile: &Path, scope: &Scope, at: Option<usize>) -> Result<Store, QueryError> {
    let full = open(profile, None)?;
    hosted::assemble_scoped(&full, scope, at).map_err(map_assemble_error)
}

fn map_assemble_error(err: AssembleError) -> QueryError {
    match err {
        AssembleError::NoSuchCut { wanted, held } => QueryError::NoSuchCut { wanted, held },
        AssembleError::AtBeforeAnchor { at, min_pos } => QueryError::Usage(format!(
            "--at {at} is before --min-anchor (visible position {min_pos})"
        )),
        AssembleError::AnchorHidden => QueryError::AnchorNotReached {
            wanted: 0,
            held: 0,
            scoped: true,
        },
        AssembleError::Store(StoreError::Engine(err)) => QueryError::Store(StoreError::Unusable(
            format!("scoped assembly failed: {err}"),
        )),
        AssembleError::Store(err) => QueryError::Store(err),
    }
}

/// A question on the command line.
#[derive(Debug, PartialEq)]
struct Question {
    profile: PathBuf,
    scope: Option<Scope>,
    at: Option<usize>,
    min_anchor: Option<MinAnchor>,
    wait: Duration,
    limits: Limits,
    params: Vec<SqliteValue>,
    verifiable: bool,
    sql: String,
}

enum ReplyTarget {
    Full(Cut),
    Scoped { scope: Scope, position: i64 },
}

impl Question {
    fn read(args: &[String]) -> Result<Self, QueryError> {
        let usage = |why: String| QueryError::Usage(why);
        let (
            mut profile,
            mut principal,
            mut session,
            mut at,
            mut min_anchor,
            mut wait,
            mut rows,
            mut seconds,
            mut params,
            mut verifiable,
            mut sql,
        ) = (
            None, None, None, None, None, None, None, None, None, false, None,
        );
        let mut after_double_dash = false;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if !after_double_dash && arg == "--" {
                after_double_dash = true;
                continue;
            }
            let flag = if after_double_dash || arg.bytes().any(|b| b.is_ascii_whitespace()) {
                None
            } else {
                arg.strip_prefix("--")
            };
            let Some(flag) = flag else {
                if sql.replace(arg.clone()).is_some() {
                    return Err(usage("the SQL has to be one argument".to_owned()));
                }
                continue;
            };
            if flag == "verifiable" {
                if verifiable {
                    return Err(usage("--verifiable may only be given once".to_owned()));
                }
                verifiable = true;
                continue;
            }
            let value = args.next();
            let value = value.ok_or_else(|| usage(format!("--{flag} has no value")))?;
            let number = || {
                let number = value.parse::<u32>().ok();
                number.ok_or_else(|| usage(format!("--{flag} {value} is no number")))
            };
            match flag {
                "profile" => {
                    if profile.replace(PathBuf::from(value)).is_some() {
                        return Err(usage("--profile may only be given once".to_owned()));
                    }
                }
                "as" => {
                    if !verify::valid_scope_text(value) {
                        return Err(usage("--as is invalid".to_owned()));
                    }
                    if principal.replace(value.clone()).is_some() {
                        return Err(usage("--as may only be given once".to_owned()));
                    }
                }
                "session" => {
                    if !verify::valid_scope_text(value) {
                        return Err(usage("--session is invalid".to_owned()));
                    }
                    if session.replace(value.clone()).is_some() {
                        return Err(usage("--session may only be given once".to_owned()));
                    }
                }
                "at" => {
                    if at.replace(number()? as usize).is_some() {
                        return Err(usage("--at may only be given once".to_owned()));
                    }
                }
                "min-anchor" => {
                    let parsed = MinAnchor::parse(value)?;
                    if min_anchor.replace(parsed).is_some() {
                        return Err(usage("--min-anchor may only be given once".to_owned()));
                    }
                }
                "wait" => {
                    let secs = Duration::from_secs(number()?.into());
                    if secs > MAX_WAIT {
                        return Err(usage(format!(
                            "--wait {} exceeds the maximum of {}",
                            secs.as_secs(),
                            MAX_WAIT.as_secs()
                        )));
                    }
                    if wait.replace(secs).is_some() {
                        return Err(usage("--wait may only be given once".to_owned()));
                    }
                }
                "rows" => {
                    if rows.replace(number()? as usize).is_some() {
                        return Err(usage("--rows may only be given once".to_owned()));
                    }
                }
                "seconds" => {
                    let secs = Duration::from_secs(number()?.into());
                    if seconds.replace(secs).is_some() {
                        return Err(usage("--seconds may only be given once".to_owned()));
                    }
                }
                "params" => {
                    let parsed = verify::parse_params_json(value)?;
                    if params.replace(parsed).is_some() {
                        return Err(usage("--params may only be given once".to_owned()));
                    }
                }
                _ => return Err(usage(format!("--{flag} is unknown"))),
            }
        }
        if session.is_some() && principal.is_none() {
            return Err(usage("--session requires --as".to_owned()));
        }
        if wait.is_some() && min_anchor.is_none() {
            return Err(usage("--wait requires --min-anchor".to_owned()));
        }
        let scope = principal.map(|principal| Scope { principal, session });
        if scope.is_none()
            && let (Some(at_seq), Some(MinAnchor::Log { seq, .. })) = (at, &min_anchor)
            && at_seq < *seq
        {
            return Err(usage(format!(
                "--at {at_seq} is before --min-anchor seq {seq}"
            )));
        }
        let profile = profile.ok_or_else(|| usage("no --profile".to_owned()))?;
        let sql = sql.ok_or_else(|| usage("no SQL".to_owned()))?;
        let limits = Limits {
            rows: rows.unwrap_or(Limits::MAX_ROWS),
            bytes: Limits::MAX_BYTES,
            time: seconds.unwrap_or(Limits::MAX_TIME),
        };
        limits.validate()?;
        Ok(Self {
            profile,
            scope,
            at,
            min_anchor,
            wait: wait.unwrap_or(Duration::ZERO),
            limits,
            params: params.unwrap_or_default(),
            verifiable,
            sql,
        })
    }

    fn ask(&self) -> Result<(ReplyTarget, Answer, Option<Receipt>), QueryError> {
        let select = parse_select(&self.sql)?;
        if self.verifiable {
            verify::check_verifiable(&select).map_err(|err| QueryError::Usage(err.to_string()))?;
        }
        match &self.scope {
            None => {
                let records =
                    load_records_unscoped(&self.profile, self.min_anchor.as_ref(), self.wait)?;
                let held = records.len();
                let wanted = self.at.unwrap_or(held);
                let slice = records
                    .get(..wanted)
                    .ok_or(QueryError::NoSuchCut { wanted, held })?;
                let mut store = project_records(slice)?;
                let answer = answer_with_params(&mut store, &self.sql, &self.params, self.limits)?;
                let cut = store.cut().map_err(QueryError::Store)?;
                let receipt = self.verifiable.then(|| {
                    let header = ReceiptHeader {
                        version: verify::RECEIPT_VERSION,
                        schema_version: hosted::SCHEMA.version,
                        anchor_seq: cut.seq,
                        anchor_hash: cut.chain.clone(),
                        scope: None,
                        statement_digest: verify::statement_digest(&self.sql, &self.params),
                        limit_rows: self.limits.rows,
                        limit_bytes: self.limits.bytes,
                    };
                    Receipt::build(header, &answer)
                });
                Ok((ReplyTarget::Full(cut), answer, receipt))
            }
            Some(scope) => {
                let (records, mut store, cut_raw_seq) = load_scoped_store(
                    &self.profile,
                    scope,
                    self.at,
                    self.min_anchor.as_ref(),
                    self.wait,
                )?;
                let answer = answer_with_params(&mut store, &self.sql, &self.params, self.limits)?;
                let position = store.scoped_position().map_err(QueryError::Store)?;
                let receipt = self.verifiable.then(|| {
                    let anchor_hash = if cut_raw_seq == 0 {
                        GENESIS_HASH.to_owned()
                    } else {
                        records[cut_raw_seq - 1].record_hash.clone()
                    };
                    let header = ReceiptHeader {
                        version: verify::RECEIPT_VERSION,
                        schema_version: hosted::SCOPED_SCHEMA.version,
                        anchor_seq: position,
                        anchor_hash,
                        scope: Some(scope.clone()),
                        statement_digest: verify::statement_digest(&self.sql, &self.params),
                        limit_rows: self.limits.rows,
                        limit_bytes: self.limits.bytes,
                    };
                    Receipt::build(header, &answer)
                });
                Ok((
                    ReplyTarget::Scoped {
                        scope: scope.clone(),
                        position,
                    },
                    answer,
                    receipt,
                ))
            }
        }
    }
}

/// Runs `work` on a thread of its own with [`STACK`], and waits for it. A panic goes on here.
pub(crate) fn on_deep_stack<T: Send>(work: impl FnOnce() -> T + Send) -> Result<T, QueryError> {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .name("atlas-query".to_owned())
            .stack_size(STACK)
            .spawn_scoped(scope, work)
            .map_err(|error| {
                QueryError::Store(StoreError::Unusable(format!("no thread: {error}")))
            })?;
        Ok(thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
    })
}

/// The reply to `atlasd query ARGS`, in the one shape of all replies (plan Appendix D.1).
pub fn command(args: &[String]) -> JsonValue {
    on_deep_stack(|| ask(args)).unwrap_or_else(|error| {
        let meta = meta(reply::ERROR_SCHEMA, None, None);
        reply::refusal(meta, error.code(), &error.to_string(), error.evidence())
    })
}

fn ask(args: &[String]) -> JsonValue {
    let question = match Question::read(args) {
        Ok(question) => question,
        Err(error) => {
            let meta = meta(reply::ERROR_SCHEMA, None, None);
            return reply::refusal(meta, error.code(), &error.to_string(), error.evidence());
        }
    };
    match question.ask() {
        Ok((ReplyTarget::Full(cut), answer, receipt)) => reply::success(
            meta(REPLY_SCHEMA, Some(&cut), receipt.as_ref()),
            data(answer),
        ),
        Ok((ReplyTarget::Scoped { scope, position }, answer, receipt)) => reply::success(
            scoped_meta(REPLY_SCHEMA, &scope, Some(position), receipt.as_ref()),
            data(answer),
        ),
        Err(error) => {
            let (m, msg) = match &question.scope {
                Some(scope) => (
                    scoped_meta(reply::ERROR_SCHEMA, scope, None, None),
                    error.scoped_message(),
                ),
                None => (meta(reply::ERROR_SCHEMA, None, None), error.to_string()),
            };
            reply::refusal(m, error.code(), &msg, error.evidence())
        }
    }
}

fn meta(schema: &str, cut: Option<&Cut>, receipt: Option<&Receipt>) -> JsonValue {
    let anchor = cut.map_or(JsonValue::Null, |cut| {
        JsonValue::obj(vec![
            ("seq", JsonValue::Int(cut.seq)),
            ("hash", JsonValue::str_val(&cut.chain)),
        ])
    });
    let mut fields = vec![
        ("embedding", JsonValue::str_val("Hosted")),
        ("schema", JsonValue::str_val(schema)),
        ("anchor", anchor),
    ];
    if let Some(rcpt) = receipt {
        fields.push(("receipt", rcpt.to_json()));
    }
    JsonValue::obj(fields)
}

fn scoped_meta(
    schema: &str,
    scope: &Scope,
    position: Option<i64>,
    receipt: Option<&Receipt>,
) -> JsonValue {
    let mut fields = vec![
        ("embedding", JsonValue::str_val("Hosted")),
        ("schema", JsonValue::str_val(schema)),
        ("scope", scope.to_json()),
        ("position", position.map_or(JsonValue::Null, JsonValue::Int)),
    ];
    if let Some(rcpt) = receipt {
        fields.push(("receipt", rcpt.to_json()));
    }
    JsonValue::obj(fields)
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
        ("first_seq", JsonValue::Int(answer.first_seq)),
        ("incomplete", JsonValue::Bool(answer.incomplete)),
        ("log_gaps", JsonValue::Int(answer.log_gaps)),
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
#[path = "../../hosted-plane/tests/person/terminal.rs"]
mod terminal;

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
            (
                QueryError::AnchorNotReached {
                    wanted: 2,
                    held: 1,
                    scoped: false,
                },
                Class::Unavailable,
            ),
            (QueryError::AnchorDiverged { seq: 1 }, Class::Integrity),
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
            &["--profile", "p", "--rows", "1001", "SELECT 1"],
            &["--profile", "p", "--rows", "4294967295", "SELECT 1"],
            &["--profile", "p", "--seconds", "0", "SELECT 1"],
            &["--profile", "p", "--seconds", "11", "SELECT 1"],
            &["--profile", "p", "--seconds", "4294967295", "SELECT 1"],
            &["--profile", "p", "--profile", "q", "SELECT 1"],
            &["--profile", "p", "--at", "1", "--at", "2", "SELECT 1"],
            &["--profile", "p", "--rows", "1", "--rows", "2", "SELECT 1"],
            &[
                "--profile",
                "p",
                "--seconds",
                "1",
                "--seconds",
                "2",
                "SELECT 1",
            ],
        ] {
            let error = read(args).expect_err("a usage error");
            assert!(matches!(error, QueryError::Usage(_)), "{args:?}: {error}");
        }
        for (args, expected) in [
            (
                &["--profile", "p", "--profile", "q", "SELECT 1"][..],
                "--profile may only be given once",
            ),
            (
                &["--profile", "p", "--at", "1", "--at", "2", "SELECT 1"],
                "--at may only be given once",
            ),
            (
                &["--profile", "p", "--rows", "1", "--rows", "2", "SELECT 1"],
                "--rows may only be given once",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--seconds",
                    "1",
                    "--seconds",
                    "2",
                    "SELECT 1",
                ],
                "--seconds may only be given once",
            ),
            (
                &["--profile", "p", "--seconds", "0", "SELECT 1"],
                "--seconds",
            ),
        ] {
            let error = read(args).expect_err("repeated or zero option must be refused");
            assert!(
                matches!(error, QueryError::Usage(_)) && error.to_string().contains(expected),
                "{args:?}: expected `{expected}`, got `{error}`"
            );
        }
        let max = read(&[
            "--profile",
            "p",
            "--rows",
            "1000",
            "--seconds",
            "10",
            "SELECT 1",
        ])
        .expect("maximum spec limits are accepted");
        assert_eq!(max.limits.rows, Limits::MAX_ROWS);
        assert_eq!(max.limits.time, Limits::MAX_TIME);

        // Programmatic callers cannot bypass the row, byte, or time limits either.
        let mut s = Store::new(&hosted::SCHEMA).unwrap();
        for bad in [
            Limits {
                rows: Limits::MAX_ROWS + 1,
                ..Limits::default()
            },
            Limits {
                bytes: Limits::MAX_BYTES + 1,
                ..Limits::default()
            },
            Limits {
                time: Duration::ZERO,
                ..Limits::default()
            },
            Limits {
                time: Limits::MAX_TIME + Duration::from_millis(1),
                ..Limits::default()
            },
        ] {
            let err = answer(&mut s, "SELECT 1", bad).expect_err("invalid limit refused");
            assert!(matches!(err, QueryError::Usage(_)), "{bad:?}: {err}");
        }
    }

    /// A profile that the plane's server filled through its sockets. It goes away with the test.
    struct Profile(PathBuf);

    impl Profile {
        fn new(name: &str) -> Self {
            let name = format!("fos-atlasd-{name}-{}", std::process::id());
            let profile = Self(Path::new("/tmp").join(name));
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

    #[test]
    fn incomplete_history_is_reported_in_answers() {
        use crate::hosted::tests::Log;
        use hosted_plane::witness::WitnessKind;

        // 1. Empty copy of a whole log reports first_seq = 0, incomplete = false, log_gaps = 0.
        let mut empty = Store::new(&hosted::SCHEMA).unwrap();
        let empty_ans = answer(&mut empty, "SELECT COUNT(*) FROM events", Limits::default())
            .expect("empty answer");
        assert_eq!(
            (
                empty_ans.first_seq,
                empty_ans.incomplete,
                empty_ans.log_gaps
            ),
            (0, false, 0)
        );

        // 2. Log with a clean prefix followed by a Witness `log.gap` record.
        let mut log = Log::new();
        let sess = JsonValue::obj(vec![
            ("session_id", JsonValue::str_val("s-1")),
            ("alias", JsonValue::str_val("ada")),
            ("zone_id", JsonValue::str_val("zone:0")),
            ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
        ]);
        log.add("agent:ada", "op-1", WitnessKind::SessionRegister, sess);
        let gap = JsonValue::obj(vec![
            ("method", JsonValue::str_val("log.gap")),
            (
                "lost_refusals",
                JsonValue::obj(vec![("lease.acquire", JsonValue::Int(2))]),
            ),
        ]);
        log.add("hosted-plane", "op-log-gap-2", WitnessKind::OpCommit, gap);

        // Prefix before the `log.gap` has complete history and zero log gaps.
        let mut before_gap = copy(&log.records[..1], 1);
        let ans_before = answer(
            &mut before_gap,
            "SELECT COUNT(*) FROM events",
            Limits::default(),
        )
        .expect("before gap");
        assert_eq!(
            (
                ans_before.first_seq,
                ans_before.incomplete,
                ans_before.log_gaps
            ),
            (1, false, 0)
        );
        let wire_before = data(ans_before);
        assert_eq!(wire_before.get("incomplete"), Some(&JsonValue::Bool(false)));
        assert_eq!(wire_before.get("log_gaps"), Some(&JsonValue::Int(0)));

        // Prefix including the `log.gap` still has every record from seq 1, so `incomplete`
        // remains `false` while `log_gaps` reports the lost-refusal gap count (1).
        let mut with_gap = copy(&log.records, 2);
        let ans_gap = answer(
            &mut with_gap,
            "SELECT COUNT(*) FROM events",
            Limits::default(),
        )
        .expect("with gap");
        assert_eq!(
            (ans_gap.first_seq, ans_gap.incomplete, ans_gap.log_gaps),
            (1, false, 1)
        );
        let wire = data(ans_gap);
        assert_eq!(wire.get("first_seq"), Some(&JsonValue::Int(1)));
        assert_eq!(wire.get("incomplete"), Some(&JsonValue::Bool(false)));
        assert_eq!(wire.get("log_gaps"), Some(&JsonValue::Int(1)));

        // 3. A copy missing earlier prefix rows reports its actual `first_seq` and `incomplete = true`.
        let mut log_two = Log::new();
        let ev1 = JsonValue::obj(vec![("event", JsonValue::str_val("situation.read"))]);
        let ev2 = JsonValue::obj(vec![("event", JsonValue::str_val("situation.read"))]);
        log_two.add("agent:ada", "op-1", WitnessKind::SessionEvent, ev1);
        log_two.add("agent:ada", "op-2", WitnessKind::SessionEvent, ev2);
        let mut truncated = copy(&log_two.records, 2);
        assert!(
            truncated
                .query("DELETE FROM events WHERE seq = 1")
                .unwrap()
                .is_empty()
        );
        let ans_trunc = answer(&mut truncated, "SELECT seq FROM events", Limits::default())
            .expect("truncated answer");
        assert_eq!(
            (
                ans_trunc.first_seq,
                ans_trunc.incomplete,
                ans_trunc.log_gaps
            ),
            (2, true, 0)
        );
    }

    fn write_log_profile(name: &str, records: &[hosted_plane::witness::WitnessRecord]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "atlasd-scoped-{name}-{}-{}",
            std::process::id(),
            records.len()
        ));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut raw = String::new();
        for rec in records {
            raw.push_str(&rec.to_json().to_canonical_string());
            raw.push('\n');
        }
        fs::write(dir.join(WITNESS_FILE), raw).unwrap();
        dir
    }

    struct MailSpec<'a> {
        sender: &'a str,
        session: Option<&'a str>,
        op_id: &'a str,
        msg_id: &'a str,
        recipient: &'a str,
        key: &'a str,
        subject: &'a str,
        ack: bool,
        replay_op: Option<&'a str>,
    }

    fn add_full_mail(log: &mut crate::hosted::tests::Log, spec: MailSpec<'_>) {
        use hosted_plane::witness::WitnessKind;
        let MailSpec {
            sender,
            session,
            op_id,
            msg_id,
            recipient,
            key,
            subject,
            ack,
            replay_op,
        } = spec;

        let body_digest = "blake3:0000000000000000000000000000000000000000000000000000000000000000";
        let content_digest = format!(
            "blake3:{}",
            blake3::hash(
                JsonValue::Array(vec![
                    JsonValue::str_val(subject),
                    JsonValue::str_val(body_digest),
                ])
                .to_canonical_string()
                .as_bytes()
            )
            .to_hex()
        );
        let mut intent_fields = vec![
            ("method", JsonValue::str_val("mail.send")),
            ("idempotency_key", JsonValue::str_val(key)),
            ("recipient", JsonValue::str_val(recipient)),
            ("mail_content_digest", JsonValue::str_val(&content_digest)),
        ];
        if let Some(sid) = session {
            intent_fields.push(("sender_session", JsonValue::str_val(sid)));
        }
        log.add(
            sender,
            op_id,
            WitnessKind::OpIntent,
            JsonValue::obj(intent_fields),
        );
        log.add(
            sender,
            op_id,
            WitnessKind::MailIntent,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(msg_id)),
                ("idempotency_key", JsonValue::str_val(key)),
                ("recipient", JsonValue::str_val(recipient)),
            ]),
        );
        log.add(
            sender,
            op_id,
            WitnessKind::MailDeliver,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(msg_id)),
                ("idempotency_key", JsonValue::str_val(key)),
                ("recipient", JsonValue::str_val(recipient)),
                ("subject", JsonValue::str_val(subject)),
                ("body_digest", JsonValue::str_val(body_digest)),
            ]),
        );
        let receipt = JsonValue::obj(vec![
            ("message_id", JsonValue::str_val(msg_id)),
            ("sender", JsonValue::str_val(sender)),
            ("recipient", JsonValue::str_val(recipient)),
            ("idempotency_key", JsonValue::str_val(key)),
            ("body_digest", JsonValue::str_val(body_digest)),
            ("delivered_count", JsonValue::Int(1)),
            ("replayed", JsonValue::Bool(false)),
        ]);
        log.add(
            sender,
            op_id,
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.send")),
                ("receipt", receipt),
            ]),
        );
        if ack {
            log.add(
                sender,
                op_id,
                WitnessKind::MailAck,
                JsonValue::obj(vec![("message_id", JsonValue::str_val(msg_id))]),
            );
        }
        if let Some(rep_op) = replay_op {
            assert!(ack, "replay requires acked message");
            let replay_receipt = JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(msg_id)),
                ("sender", JsonValue::str_val(sender)),
                ("recipient", JsonValue::str_val(recipient)),
                ("idempotency_key", JsonValue::str_val(key)),
                ("body_digest", JsonValue::str_val(body_digest)),
                ("delivered_count", JsonValue::Int(1)),
                ("replayed", JsonValue::Bool(true)),
            ]);
            log.add(
                sender,
                rep_op,
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("request.done")),
                    ("method", JsonValue::str_val("mail.send")),
                    ("receipt", replay_receipt),
                ]),
            );
        }
    }

    fn build_visible_and_hidden_logs() -> (
        Vec<hosted_plane::witness::WitnessRecord>,
        Vec<hosted_plane::witness::WitnessRecord>,
    ) {
        use crate::hosted::tests::Log;
        use hosted_plane::witness::WitnessKind;

        let build = |with_hidden: bool| -> Vec<hosted_plane::witness::WitnessRecord> {
            let mut log = Log::new();
            let reg = |log: &mut Log, who: &str, op: &str, sid: &str, alias: &str| {
                log.add(
                    who,
                    op,
                    WitnessKind::SessionRegister,
                    JsonValue::obj(vec![
                        ("session_id", JsonValue::str_val(sid)),
                        ("alias", JsonValue::str_val(alias)),
                        ("zone_id", JsonValue::str_val("zone:0")),
                        ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                    ]),
                );
            };
            reg(&mut log, "agent:ada", "op-s-ada-1", "s-ada-1", "ada-one");
            reg(&mut log, "agent:ada", "op-s-ada-2", "s-ada-2", "ada-two");
            reg(&mut log, "agent:bob", "op-s-bob-1", "s-bob-1", "bob-one");
            reg(&mut log, "agent:cy", "op-s-cy-1", "s-cy-1", "cy-one");

            if with_hidden {
                // Hidden mails BEFORE visible records: other session of ada, bob, legacy, import.
                add_full_mail(
                    &mut log,
                    MailSpec {
                        sender: "agent:ada",
                        session: Some("s-ada-2"),
                        op_id: "op-hidden-ada-s2-1",
                        msg_id: "msg_1",
                        recipient: "agent:bob",
                        key: "k-hidden-s2-1",
                        subject: "SECRET_HIDDEN_TOKEN_S2",
                        ack: true,
                        replay_op: Some("op-hidden-ada-s2-replay"),
                    },
                );
                let big_subject = format!("POISON_TRAP_{}", "X".repeat(2048));
                add_full_mail(
                    &mut log,
                    MailSpec {
                        sender: "agent:bob",
                        session: Some("s-bob-1"),
                        op_id: "op-hidden-bob-1",
                        msg_id: "msg_2",
                        recipient: "agent:cy",
                        key: "k-hidden-bob-1",
                        subject: &big_subject,
                        ack: true,
                        replay_op: None,
                    },
                );
                // Legacy sessionless mail from agent:ada (must stay hidden from session s-ada-1).
                add_full_mail(
                    &mut log,
                    MailSpec {
                        sender: "agent:ada",
                        session: None,
                        op_id: "op-hidden-legacy",
                        msg_id: "msg_3",
                        recipient: "agent:bob",
                        key: "k-hidden-legacy",
                        subject: "SECRET_HIDDEN_LEGACY",
                        ack: false,
                        replay_op: None,
                    },
                );
                // HST.04 archive import (no mail_admissions row).
                log.add(
                    "agent:bob",
                    "op-imp_mail_0000000000000001",
                    WitnessKind::MailDeliver,
                    JsonValue::obj(vec![
                        (
                            "message_id",
                            JsonValue::str_val("imp_mail_0000000000000001"),
                        ),
                        (
                            "idempotency_key",
                            JsonValue::str_val("imp_mail_0000000000000001"),
                        ),
                        ("recipient", JsonValue::str_val("agent:cy")),
                        ("subject", JsonValue::str_val("SECRET_HIDDEN_IMPORT")),
                        (
                            "body_digest",
                            JsonValue::str_val(
                                "blake3:0000000000000000000000000000000000000000000000000000000000000000",
                            ),
                        ),
                    ]),
                );
            }

            // Visible lease lifecycle.
            log.add(
                "agent:ada",
                "op-lease-acq",
                WitnessKind::LeaseAcquire,
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val("src/main.rs")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(1)),
                    ("reason", JsonValue::str_val("edit")),
                    ("expires_at_ms", JsonValue::Int(10_000)),
                ]),
            );
            log.add(
                "agent:bob",
                "op-lease-conf",
                WitnessKind::LeaseConflict,
                JsonValue::obj(vec![("path", JsonValue::str_val("src/main.rs"))]),
            );

            if with_hidden {
                // Hidden unresolved mail intent BETWEEN visible records.
                log.add(
                    "agent:cy",
                    "op-hidden-cy-unresolved",
                    WitnessKind::OpIntent,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("mail.send")),
                        ("idempotency_key", JsonValue::str_val("k-hidden-cy-u")),
                        ("recipient", JsonValue::str_val("agent:bob")),
                        ("sender_session", JsonValue::str_val("s-cy-1")),
                        (
                            "mail_content_digest",
                            JsonValue::str_val(
                                "blake3:1111111111111111111111111111111111111111111111111111111111111111",
                            ),
                        ),
                    ]),
                );
            }

            // Visible depot publish (two revisions).
            log.add(
                "agent:bob",
                "op-depot-1",
                WitnessKind::DepotPublish,
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val("workspace")),
                    ("root_name", JsonValue::str_val("bundle")),
                    ("digest", JsonValue::str_val("blake3:a1")),
                    ("generation", JsonValue::Int(1)),
                ]),
            );
            log.add(
                "agent:bob",
                "op-depot-2",
                WitnessKind::DepotPublish,
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val("workspace")),
                    ("root_name", JsonValue::str_val("bundle")),
                    ("digest", JsonValue::str_val("blake3:a2")),
                    ("generation", JsonValue::Int(2)),
                ]),
            );

            // Visible mail owned by (agent:ada, s-ada-1), committed + acked + replayed.
            add_full_mail(
                &mut log,
                MailSpec {
                    sender: "agent:ada",
                    session: Some("s-ada-1"),
                    op_id: "op-ada-mail-1",
                    msg_id: "msg_1001",
                    recipient: "agent:bob",
                    key: "k-ada-1",
                    subject: "visible-hello",
                    ack: true,
                    replay_op: Some("op-ada-mail-1-replay"),
                },
            );
            // Visible unresolved mail intent owned by (agent:ada, s-ada-1).
            log.add(
                "agent:ada",
                "op-ada-mail-unresolved",
                WitnessKind::OpIntent,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("mail.send")),
                    ("idempotency_key", JsonValue::str_val("k-ada-unresolved")),
                    ("recipient", JsonValue::str_val("agent:cy")),
                    ("sender_session", JsonValue::str_val("s-ada-1")),
                    (
                        "mail_content_digest",
                        JsonValue::str_val(
                            "blake3:2222222222222222222222222222222222222222222222222222222222222222",
                        ),
                    ),
                ]),
            );

            // Visible non-mail operation (intent + commit) and lease release.
            log.add(
                "agent:ada",
                "op-nonmail-1",
                WitnessKind::OpIntent,
                JsonValue::obj(vec![("method", JsonValue::str_val("lease.acquire"))]),
            );
            log.add(
                "agent:ada",
                "op-nonmail-1",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("lease.acquire")),
                    (
                        "receipt",
                        JsonValue::obj(vec![("lease_id", JsonValue::str_val("lease-1"))]),
                    ),
                ]),
            );
            log.add(
                "agent:ada",
                "op-lease-rel",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("lease.release")),
                    ("path", JsonValue::str_val("src/main.rs")),
                ]),
            );

            if with_hidden {
                // More hidden mails AFTER visible records, with varying sizes and texts.
                for i in 0..12 {
                    let op = format!("op-hidden-tail-{i}");
                    let mid = format!("msg_{}", 2000 + i);
                    let key = format!("k-hidden-tail-{i}");
                    let subj = format!("SECRET_HIDDEN_TAIL_{i}_{}", "Z".repeat(64 * (i + 1)));
                    add_full_mail(
                        &mut log,
                        MailSpec {
                            sender: "agent:bob",
                            session: Some("s-bob-1"),
                            op_id: &op,
                            msg_id: &mid,
                            recipient: "agent:ada",
                            key: &key,
                            subject: &subj,
                            ack: i % 2 == 0,
                            replay_op: None,
                        },
                    );
                }
            }
            log.records
        };
        (build(false), build(true))
    }

    #[test]
    fn scoped_cli_flags_validate_and_document_no_auth() {
        assert!(
            USAGE.contains("--as") && USAGE.contains("authenticates nobody"),
            "USAGE must document --as and that it authenticates nobody: {USAGE}"
        );
        let read = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
            Question::read(&args)
        };
        assert!(read(&["--profile", "p", "--as", "ada", "SELECT 1"]).is_ok());
        assert!(
            read(&[
                "--profile",
                "p",
                "--as",
                "ada",
                "--session",
                "s-1",
                "SELECT 1"
            ])
            .is_ok()
        );
        for bad in [
            &["--profile", "p", "--session", "s-1", "SELECT 1"][..],
            &["--profile", "p", "--as", "", "SELECT 1"],
            &["--profile", "p", "--as", "ada", "--session", "", "SELECT 1"],
        ] {
            let err = read(bad).expect_err("invalid scope flags must be refused");
            assert!(matches!(err, QueryError::Usage(_)), "{bad:?}: {err}");
        }
    }

    #[test]
    fn scoped_query_two_logs_differing_only_in_hidden_mail_match_byte_for_byte() {
        let (rec_a, rec_b) = build_visible_and_hidden_logs();
        assert!(rec_b.len() > rec_a.len() + 50);
        let visible_count = rec_a.len() as i64;
        let dir_a = write_log_profile("diff-a", &rec_a);
        let dir_b = write_log_profile("diff-b", &rec_b);

        let run_both = |extra: &[&str], sql: &str| -> (JsonValue, String) {
            let run_one = |dir: &Path| {
                let mut args = vec!["--profile".to_owned(), dir.to_str().unwrap().to_owned()];
                args.extend(extra.iter().map(|s| (*s).to_owned()));
                args.push(sql.to_owned());
                let rep = command(&args);
                let wire = reply::to_wire(&rep);
                (rep, wire)
            };
            let (rep_a, wire_a) = run_one(&dir_a);
            let (_rep_b, wire_b) = run_one(&dir_b);
            assert_eq!(
                wire_a, wire_b,
                "reply diverged for args={extra:?} sql={sql}\nA={wire_a}\nB={wire_b}"
            );
            assert!(
                !wire_b.contains("SECRET_HIDDEN")
                    && !wire_b.contains("POISON_TRAP")
                    && !wire_b.contains("imp_mail_"),
                "hidden data leaked in reply for sql={sql}: {wire_b}"
            );
            (rep_a, wire_a)
        };

        let scope = ["--as", "agent:ada", "--session", "s-ada-1"];
        // At least 30 distinct SQL statements covering joins, aggregates, rowid,
        // total_changes(), sqlite_schema, failing expressions, and trap probes.
        let statements: [(&str, bool); 34] = [
            ("SELECT * FROM witness_meta", true),
            ("SELECT COUNT(*) FROM events", true),
            (
                "SELECT seq, kind, principal, op_id, event, path, payload FROM events ORDER BY seq",
                true,
            ),
            ("SELECT MIN(seq), MAX(seq), SUM(seq) FROM events", true),
            ("SELECT rowid, seq, op_id FROM events ORDER BY rowid", true),
            ("SELECT COUNT(*) FROM mail", true),
            (
                "SELECT rowid, message_id, event_seq, sender, recipient, idempotency_key, subject, body_digest, deliveries, acked, imported, valid_from_seq, valid_to_seq FROM mail ORDER BY message_id, valid_from_seq",
                true,
            ),
            ("SELECT COUNT(*) FROM mail_admissions", true),
            (
                "SELECT rowid, op_id, principal, has_session, sender_session, idempotency_key, recipient, content_digest, message_id, method FROM mail_admissions ORDER BY op_id",
                true,
            ),
            ("SELECT COUNT(*) FROM operations", true),
            (
                "SELECT rowid, op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, valid_from_seq, valid_to_seq FROM operations ORDER BY op_id, valid_from_seq",
                true,
            ),
            (
                "SELECT COUNT(*) FROM operations WHERE method = 'mail.send'",
                true,
            ),
            ("SELECT COUNT(*) FROM sessions", true),
            (
                "SELECT rowid, session_id, principal, alias, zone_id, posture, valid_from_seq, valid_to_seq FROM sessions ORDER BY session_id, valid_from_seq",
                true,
            ),
            ("SELECT COUNT(*) FROM leases", true),
            (
                "SELECT rowid, path, lease_id, holder, fence_token, reason, expires_at_ms, conflicts, valid_from_seq, valid_to_seq FROM leases ORDER BY path, valid_from_seq",
                true,
            ),
            ("SELECT COUNT(*) FROM depot_roots", true),
            (
                "SELECT rowid, domain, root_name, digest, generation, owner, valid_from_seq, valid_to_seq FROM depot_roots ORDER BY domain, root_name, valid_from_seq",
                true,
            ),
            ("SELECT total_changes()", true),
            (
                "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name",
                true,
            ),
            (
                "SELECT e.seq, o.op_id, o.method, o.state FROM events e JOIN operations o ON e.op_id = o.op_id ORDER BY e.seq, o.valid_from_seq",
                true,
            ),
            (
                "SELECT s.session_id, COUNT(e.seq) FROM sessions s LEFT JOIN events e ON e.principal = s.principal GROUP BY s.session_id ORDER BY s.session_id",
                true,
            ),
            (
                "SELECT m.message_id, a.sender_session, o.state FROM mail m JOIN mail_admissions a ON m.message_id = a.message_id JOIN operations o ON o.op_id = a.op_id ORDER BY m.message_id, m.valid_from_seq, o.valid_from_seq",
                true,
            ),
            (
                "SELECT l.path, e.kind, e.seq FROM leases l JOIN events e ON e.seq = l.valid_from_seq ORDER BY l.path, l.valid_from_seq",
                true,
            ),
            (
                "SELECT kind, COUNT(*), MIN(seq), MAX(seq) FROM events GROUP BY kind ORDER BY kind",
                true,
            ),
            (
                "SELECT method, COUNT(*), SUM(executions) FROM operations GROUP BY method ORDER BY method",
                true,
            ),
            (
                "SELECT principal, COUNT(*) FROM events GROUP BY principal HAVING COUNT(*) > 0 ORDER BY principal",
                true,
            ),
            (
                "WITH vis AS (SELECT seq, op_id FROM events) SELECT COUNT(*), MAX(seq) FROM vis",
                true,
            ),
            (
                "SELECT op_id FROM operations WHERE op_id LIKE '%hidden%' OR receipt LIKE '%SECRET%'",
                true,
            ),
            (
                "SELECT seq FROM events WHERE payload LIKE '%SECRET%' OR op_id LIKE '%hidden%'",
                true,
            ),
            (
                "SELECT CASE WHEN payload LIKE '%POISON_TRAP%' THEN zeroblob(1000000000) ELSE seq END AS v FROM events ORDER BY seq",
                true,
            ),
            ("SELECT record_hash FROM events", false),
            ("SELECT chain_hash FROM witness_meta", false),
            ("SELECT no_such_func(seq) FROM events", false),
        ];

        for (sql, expect_ok) in statements {
            let (rep, _) = run_both(&scope, sql);
            let meta = rep.get("meta").unwrap();
            assert!(
                meta.get("anchor").is_none(),
                "scoped reply must omit anchor: {sql}"
            );
            assert_eq!(
                meta.get("scope"),
                Some(&JsonValue::obj(vec![
                    ("principal", JsonValue::str_val("agent:ada")),
                    ("session", JsonValue::str_val("s-ada-1")),
                ])),
                "{sql}"
            );
            if expect_ok {
                assert_eq!(exit_code(&rep), 0, "{sql}: {rep:?}");
                assert_eq!(
                    meta.get("position"),
                    Some(&JsonValue::Int(visible_count)),
                    "{sql}"
                );
            } else {
                assert_ne!(exit_code(&rep), 0, "expected failing expression: {sql}");
                assert_eq!(meta.get("position"), Some(&JsonValue::Null), "{sql}");
            }
        }

        // Answer cut by `--rows`.
        let (rows_cut, _) = run_both(
            &["--as", "agent:ada", "--session", "s-ada-1", "--rows", "3"],
            "SELECT seq, kind, op_id FROM events ORDER BY seq",
        );
        assert_eq!(exit_code(&rows_cut), 0);
        assert_eq!(
            rows_cut.get("data").and_then(|d| d.get("truncated_by")),
            Some(&JsonValue::str_val("rows"))
        );
        assert_eq!(
            rows_cut.get("data").and_then(|d| d.get("row_count")),
            Some(&JsonValue::Int(3))
        );

        // Answer cut by bytes (> 1 MiB across visible rows).
        let (bytes_cut, _) = run_both(
            &scope,
            "SELECT seq, hex(zeroblob(300000)) FROM events ORDER BY seq",
        );
        assert_eq!(exit_code(&bytes_cut), 0);
        assert_eq!(
            bytes_cut.get("data").and_then(|d| d.get("truncated_by")),
            Some(&JsonValue::str_val("bytes"))
        );

        // `--at` means visible position, including 0, mid-prefix, and out-of-bounds.
        let (at_zero, _) = run_both(
            &["--as", "agent:ada", "--session", "s-ada-1", "--at", "0"],
            "SELECT COUNT(*) FROM events",
        );
        assert_eq!(exit_code(&at_zero), 0);
        assert_eq!(
            at_zero.get("meta").and_then(|m| m.get("position")),
            Some(&JsonValue::Int(0))
        );
        let (at_mid, _) = run_both(
            &["--as", "agent:ada", "--session", "s-ada-1", "--at", "5"],
            "SELECT path, valid_from_seq, valid_to_seq FROM leases ORDER BY path",
        );
        assert_eq!(exit_code(&at_mid), 0);
        assert_eq!(
            at_mid.get("meta").and_then(|m| m.get("position")),
            Some(&JsonValue::Int(5))
        );
        let (at_past, wire_past) = run_both(
            &["--as", "agent:ada", "--session", "s-ada-1", "--at", "99999"],
            "SELECT 1",
        );
        assert_eq!(exit_code(&at_past), 3);
        assert!(
            wire_past.contains(&format!("{visible_count}")),
            "out-of-bounds error must name visible count, not raw count: {wire_past}"
        );

        // Without `--session`, even legacy sessionless mail is hidden (fail closed).
        let (no_sess, _) = run_both(
            &["--as", "agent:ada"],
            "SELECT (SELECT COUNT(*) FROM mail), (SELECT COUNT(*) FROM mail_admissions), (SELECT COUNT(*) FROM operations WHERE method = 'mail.send')",
        );
        assert_eq!(exit_code(&no_sess), 0);
        assert_eq!(
            no_sess.get("data").and_then(|d| d.get("untrusted_rows")),
            Some(&JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::Int(0),
                JsonValue::Int(0),
                JsonValue::Int(0),
            ])]))
        );

        drop(fs::remove_dir_all(&dir_a));
        drop(fs::remove_dir_all(&dir_b));
    }

    #[test]
    fn scoped_tables_match_hosted_plane_query_for_oracle_across_generated_logs() {
        use hosted_plane::atlas::HostedAtlas;
        use hosted_plane::session::Caller;
        use hosted_plane::slots::{
            SLOT_ACQUIRE_METHOD, SLOT_EXPIRE_EVENT, SLOT_RELEASE_METHOD, SLOT_RENEW_METHOD,
        };
        use hosted_plane::witness::WitnessKind;

        let (mut slot_acq, mut slot_ren, mut slot_rel, mut slot_exp, mut active_slots) =
            (0usize, 0, 0, 0, 0);
        for seed in 1..=3 {
            let log = generated(seed, 160);
            let mut swarm_principals = std::collections::BTreeSet::new();
            let mut unlisted_principals = std::collections::BTreeSet::new();
            let mut has_vote = false;
            for rec in &log.records {
                if rec.kind == WitnessKind::OpCommit {
                    match rec.payload.get("method").and_then(JsonValue::as_str) {
                        Some(SLOT_ACQUIRE_METHOD) => slot_acq += 1,
                        Some(SLOT_RENEW_METHOD) => slot_ren += 1,
                        Some(SLOT_RELEASE_METHOD) => slot_rel += 1,
                        _ => {}
                    }
                } else if rec.kind == WitnessKind::SessionEvent
                    && rec.payload.get("event").and_then(JsonValue::as_str)
                        == Some(SLOT_EXPIRE_EVENT)
                {
                    slot_exp += 1;
                }
                match rec.payload.get("method").and_then(JsonValue::as_str) {
                    Some("workspace.swarm.run") => {
                        swarm_principals.insert(rec.principal.clone());
                    }
                    Some("custom.unlisted") => {
                        unlisted_principals.insert(rec.principal.clone());
                    }
                    Some("approval.vote") => has_vote = true,
                    _ => {}
                }
            }
            assert!(
                swarm_principals.len() >= 2,
                "seed {seed} must exercise workspace.swarm.run from several principals: {swarm_principals:?}"
            );
            assert!(
                unlisted_principals.len() >= 2,
                "seed {seed} must exercise unlisted methods from several principals: {unlisted_principals:?}"
            );
            assert!(
                has_vote,
                "seed {seed} must include operator-only approval.vote"
            );

            let dir = write_log_profile(&format!("oracle-{seed}"), &log.records);
            let atlas = HostedAtlas::rebuild_from_records(&log.records).unwrap();
            active_slots += atlas.slots.all().count();

            let mut session_ids: Vec<Option<String>> = vec![None];
            for sid in atlas.sessions.keys() {
                session_ids.push(Some(sid.clone()));
            }
            for principal in ["agent:ada", "agent:bob", "agent:cy"] {
                for sid in &session_ids {
                    let mut caller = Caller::local(principal);
                    caller.operator = false;
                    caller.session = sid.clone();
                    let want = atlas.query_for(&caller);

                    let ask = |sql: &str| -> Vec<Vec<JsonValue>> {
                        let mut args = vec![
                            "--profile".to_owned(),
                            dir.to_str().unwrap().to_owned(),
                            "--as".to_owned(),
                            principal.to_owned(),
                        ];
                        if let Some(s) = sid {
                            args.push("--session".to_owned());
                            args.push(s.clone());
                        }
                        args.push(sql.to_owned());
                        let rep = command(&args);
                        assert_eq!(
                            exit_code(&rep),
                            0,
                            "seed {seed} {principal} {sid:?}: {rep:?}"
                        );
                        rep.get("data")
                            .and_then(|d| d.get("untrusted_rows"))
                            .and_then(JsonValue::as_array)
                            .unwrap()
                            .iter()
                            .map(|r| r.as_array().unwrap().to_vec())
                            .collect()
                    };

                    // Events must be densely numbered 1..=N without gaps and match oracle applied_seq.
                    let ev_rows = ask("SELECT seq FROM events ORDER BY seq");
                    assert_eq!(
                        ev_rows.len() as i64,
                        want.get("applied_seq").and_then(JsonValue::as_i64).unwrap(),
                        "applied_seq seed {seed} {principal} {sid:?}"
                    );
                    for (idx, row) in ev_rows.iter().enumerate() {
                        assert_eq!(row[0], JsonValue::Int((idx + 1) as i64));
                    }

                    // Sessions match oracle (excluding event_seqs positions).
                    let got_sessions =
                        ask("SELECT session_id, principal, alias, zone_id, posture \
                         FROM sessions WHERE valid_to_seq IS NULL ORDER BY session_id");
                    let want_sessions: Vec<Vec<JsonValue>> = want
                        .get("sessions")
                        .and_then(JsonValue::as_array)
                        .unwrap()
                        .iter()
                        .map(|s| {
                            vec![
                                s.get("session_id").unwrap().clone(),
                                s.get("principal").unwrap().clone(),
                                s.get("alias").unwrap().clone(),
                                s.get("zone_id").unwrap().clone(),
                                s.get("posture").unwrap().clone(),
                            ]
                        })
                        .collect();
                    assert_eq!(
                        got_sessions, want_sessions,
                        "sessions seed {seed} {principal} {sid:?}"
                    );

                    // Leases match oracle.
                    let got_leases = ask(
                        "SELECT path, lease_id, holder, fence_token, expires_at_ms, conflicts \
                         FROM leases WHERE valid_to_seq IS NULL ORDER BY path",
                    );
                    let want_leases: Vec<Vec<JsonValue>> = want
                        .get("leases")
                        .and_then(JsonValue::as_array)
                        .unwrap()
                        .iter()
                        .map(|l| {
                            vec![
                                l.get("path").unwrap().clone(),
                                l.get("lease_id").unwrap().clone(),
                                l.get("holder").unwrap().clone(),
                                l.get("fence_token").unwrap().clone(),
                                l.get("expires_at_ms").unwrap().clone(),
                                l.get("conflicts").unwrap().clone(),
                            ]
                        })
                        .collect();
                    assert_eq!(
                        got_leases, want_leases,
                        "leases seed {seed} {principal} {sid:?}"
                    );

                    // Slots match oracle.
                    let got_slots = ask(
                        "SELECT slot_id, pool, holder, session_id, fence_token, expires_at_ms \
                         FROM slots WHERE valid_to_seq IS NULL ORDER BY slot_id",
                    );
                    let want_slots: Vec<Vec<JsonValue>> = want
                        .get("slots")
                        .and_then(JsonValue::as_array)
                        .unwrap()
                        .iter()
                        .map(|s| {
                            vec![
                                s.get("slot_id").unwrap().clone(),
                                s.get("pool").unwrap().clone(),
                                s.get("holder").unwrap().clone(),
                                s.get("session_id").unwrap().clone(),
                                s.get("fence_token").unwrap().clone(),
                                s.get("expires_at_ms").unwrap().clone(),
                            ]
                        })
                        .collect();
                    assert_eq!(
                        got_slots, want_slots,
                        "slots seed {seed} {principal} {sid:?}"
                    );

                    // Mail matches oracle.
                    let got_mail = ask(
                        "SELECT message_id, sender, recipient, idempotency_key, subject, body_digest, deliveries, acked \
                         FROM mail WHERE valid_to_seq IS NULL ORDER BY message_id",
                    );
                    let want_mail: Vec<Vec<JsonValue>> = want
                        .get("mail")
                        .and_then(JsonValue::as_array)
                        .unwrap()
                        .iter()
                        .map(|m| {
                            vec![
                                m.get("message_id").unwrap().clone(),
                                m.get("sender").unwrap().clone(),
                                m.get("recipient").unwrap().clone(),
                                m.get("idempotency_key").unwrap().clone(),
                                m.get("subject").unwrap().clone(),
                                m.get("body_digest").unwrap().clone(),
                                m.get("delivered_count").unwrap().clone(),
                                JsonValue::Int(i64::from(
                                    m.get("acked").and_then(JsonValue::as_bool).unwrap(),
                                )),
                            ]
                        })
                        .collect();
                    assert_eq!(got_mail, want_mail, "mail seed {seed} {principal} {sid:?}");

                    // Depot roots match oracle.
                    let got_roots = ask("SELECT domain, root_name, digest, generation, owner \
                         FROM depot_roots WHERE valid_to_seq IS NULL ORDER BY domain, root_name");
                    let want_roots: Vec<Vec<JsonValue>> = want
                        .get("depot_roots")
                        .and_then(JsonValue::as_array)
                        .unwrap()
                        .iter()
                        .map(|r| {
                            vec![
                                r.get("domain").unwrap().clone(),
                                r.get("root_name").unwrap().clone(),
                                r.get("digest").unwrap().clone(),
                                r.get("generation").unwrap().clone(),
                                r.get("owner").unwrap().clone(),
                            ]
                        })
                        .collect();
                    assert_eq!(
                        got_roots, want_roots,
                        "roots seed {seed} {principal} {sid:?}"
                    );

                    // Operations match oracle, including dense positions for intent_seq/commit_seq.
                    let got_ops = ask(
                        "SELECT op_id, principal, method, state, intent_seq, commit_seq, executions \
                         FROM operations WHERE valid_to_seq IS NULL ORDER BY op_id",
                    );
                    let want_ops: Vec<Vec<JsonValue>> = want
                        .get("operations")
                        .and_then(JsonValue::as_array)
                        .unwrap()
                        .iter()
                        .map(|o| {
                            vec![
                                o.get("op_id").unwrap().clone(),
                                o.get("principal").unwrap().clone(),
                                o.get("method").unwrap().clone(),
                                o.get("state").unwrap().clone(),
                                o.get("intent_seq").unwrap().clone(),
                                o.get("commit_seq").unwrap().clone(),
                                o.get("execution_count").unwrap().clone(),
                            ]
                        })
                        .collect();
                    assert_eq!(
                        got_ops, want_ops,
                        "operations seed {seed} {principal} {sid:?}"
                    );
                }
            }
            drop(fs::remove_dir_all(&dir));
        }
        assert!(
            slot_acq > 0 && slot_ren > 0 && slot_rel > 0 && slot_exp > 0 && active_slots > 0,
            "generated logs across seeds 1..=3 must cover all slot transitions and live slots: \
             acq={slot_acq} ren={slot_ren} rel={slot_rel} exp={slot_exp} active={active_slots}"
        );
    }

    #[test]
    fn scoped_query_100k_hidden_mails_matches_without_them() {
        use crate::hosted::tests::Log;
        use hosted_plane::witness::WitnessKind;

        const HIDDEN_MAILS: usize = 100_000;
        const CHUNK: usize = 500;
        const VISIBLE_RECORDS: usize = 50;

        // Build 50 genuine visible records using `Log` + `hosted::project` + `Store::apply`.
        let mut vis_log = Log::new();
        for (who, op, sid, alias) in [
            ("agent:ada", "v-s1", "s-ada-1", "ada-1"),
            ("agent:ada", "v-s2", "s-ada-2", "ada-2"),
            ("agent:bob", "v-s3", "s-bob-1", "bob-1"),
        ] {
            vis_log.add(
                who,
                op,
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(sid)),
                    ("alias", JsonValue::str_val(alias)),
                    ("zone_id", JsonValue::str_val("zone:0")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            );
        }
        // Add visible mail owned by (agent:ada, s-ada-1) (5 records: intent/alloc/deliver/commit/ack).
        add_full_mail(
            &mut vis_log,
            MailSpec {
                sender: "agent:ada",
                session: Some("s-ada-1"),
                op_id: "v-mail-1",
                msg_id: "msg_900001",
                recipient: "agent:bob",
                key: "k-vis-1",
                subject: "visible-at-scale",
                ack: true,
                replay_op: None,
            },
        );
        // Add visible leases, depot roots, and non-mail ops to reach exactly 50 visible records.
        let mut i = 0u64;
        while vis_log.records.len() < VISIBLE_RECORDS {
            i += 1;
            let op = format!("v-op-{i}");
            match i % 3 {
                0 => vis_log.add(
                    "agent:bob",
                    &op,
                    WitnessKind::DepotPublish,
                    JsonValue::obj(vec![
                        ("domain", JsonValue::str_val("workspace")),
                        ("root_name", JsonValue::str_val(format!("r{}", i % 4))),
                        ("digest", JsonValue::str_val(format!("blake3:{i:064x}"))),
                        ("generation", JsonValue::Int(i as i64)),
                    ]),
                ),
                1 => vis_log.add(
                    "agent:ada",
                    &op,
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![("event", JsonValue::str_val("log.cut"))]),
                ),
                _ => vis_log.add(
                    "agent:ada",
                    &op,
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("lease.acquire")),
                        (
                            "receipt",
                            JsonValue::obj(vec![("n", JsonValue::Int(i as i64))]),
                        ),
                    ]),
                ),
            }
        }
        assert_eq!(vis_log.records.len(), VISIBLE_RECORDS);
        let full_small = copy(&vis_log.records, VISIBLE_RECORDS);

        // Build `full_100k`: exact same 50 visible rows shifted past 100,000 hidden mails
        // (400,000 hidden events, 100,000 hidden mail_admissions, 100,000 hidden mail rows,
        // 100,000 hidden mail.send operations — split across agent:bob/s-bob-1 and agent:ada/s-ada-2).
        let shift = (HIDDEN_MAILS as i64) * 4;
        let full_100k = Store::new(&hosted::SCHEMA).unwrap();
        let sql_str = |s: &str| format!("'{}'", s.replace('\'', "''"));
        let sql_val = |v: &SqliteValue| -> String {
            match v {
                SqliteValue::Null => "NULL".to_owned(),
                SqliteValue::Integer(n) => n.to_string(),
                SqliteValue::Text(s) => sql_str(s),
                other => panic!("unexpected value in hosted table: {other:?}"),
            }
        };
        let shift_val = |v: &SqliteValue| -> String {
            match v {
                SqliteValue::Null => "NULL".to_owned(),
                SqliteValue::Integer(n) => (*n + shift).to_string(),
                other => panic!("unexpected seq value: {other:?}"),
            }
        };

        let build_start = Instant::now();
        full_100k.exec_batch("BEGIN IMMEDIATE;").unwrap();
        let mut sql_buf = String::with_capacity(256 * 1024);
        for chunk_start in (0..HIDDEN_MAILS).step_by(CHUNK) {
            let chunk_end = (chunk_start + CHUNK).min(HIDDEN_MAILS);
            sql_buf.clear();

            // 1. `events` (4 records per hidden mail: OpIntent, MailIntent, MailDeliver, OpCommit).
            sql_buf.push_str(
                "INSERT INTO events (seq, kind, principal, op_id, event, path, payload, record_hash) VALUES ",
            );
            for (idx, m) in (chunk_start..chunk_end).enumerate() {
                if idx > 0 {
                    sql_buf.push(',');
                }
                let base = (m as i64) * 4 + 1;
                let (who, sess) = if m % 2 == 0 {
                    ("agent:bob", "s-bob-1")
                } else {
                    ("agent:ada", "s-ada-2")
                };
                let op = format!("h-op-{m}");
                let mid = format!("msg_{}", m + 1);
                let p_int = format!(
                    "{{\"idempotency_key\":\"hk-{m}\",\"mail_content_digest\":\"blake3:0\",\"method\":\"mail.send\",\"recipient\":\"agent:cy\",\"sender_session\":\"{sess}\"}}"
                );
                let p_alc = format!(
                    "{{\"idempotency_key\":\"hk-{m}\",\"message_id\":\"{mid}\",\"recipient\":\"agent:cy\"}}"
                );
                let p_del = format!(
                    "{{\"body_digest\":\"blake3:0\",\"idempotency_key\":\"hk-{m}\",\"message_id\":\"{mid}\",\"recipient\":\"agent:cy\",\"subject\":\"POISON_TRAP_100K_{m}\"}}"
                );
                let p_com = format!(
                    "{{\"method\":\"mail.send\",\"receipt\":{{\"body_digest\":\"blake3:0\",\"delivered_count\":1,\"idempotency_key\":\"hk-{m}\",\"message_id\":\"{mid}\",\"recipient\":\"agent:cy\",\"replayed\":false,\"sender\":\"{who}\"}}}}"
                );
                use std::fmt::Write as _;
                write!(
                    sql_buf,
                    "({b0},'OpIntent','{who}','{op}',NULL,NULL,'{p_int}','blake3:0'),\
                     ({b1},'MailIntent','{who}','{op}',NULL,NULL,'{p_alc}','blake3:0'),\
                     ({b2},'MailDeliver','{who}','{op}',NULL,NULL,'{p_del}','blake3:0'),\
                     ({b3},'OpCommit','{who}','{op}',NULL,NULL,'{p_com}','blake3:0')",
                    b0 = base,
                    b1 = base + 1,
                    b2 = base + 2,
                    b3 = base + 3,
                )
                .unwrap();
            }
            sql_buf.push(';');

            // 2. `mail_admissions` (1 row per hidden mail).
            sql_buf.push_str(
                "INSERT INTO mail_admissions (op_id, principal, has_session, sender_session, idempotency_key, recipient, content_digest, message_id, method) VALUES ",
            );
            for (idx, m) in (chunk_start..chunk_end).enumerate() {
                if idx > 0 {
                    sql_buf.push(',');
                }
                let (who, sess) = if m % 2 == 0 {
                    ("agent:bob", "s-bob-1")
                } else {
                    ("agent:ada", "s-ada-2")
                };
                use std::fmt::Write as _;
                write!(
                    sql_buf,
                    "('h-op-{m}','{who}',1,'{sess}','hk-{m}','agent:cy','blake3:0','msg_{mid}','mail.send')",
                    mid = m + 1
                )
                .unwrap();
            }
            sql_buf.push(';');

            // 3. `mail` (1 row per hidden mail).
            sql_buf.push_str(
                "INSERT INTO mail (message_id, event_seq, sender, recipient, idempotency_key, subject, body_digest, deliveries, acked, imported, valid_from_seq, valid_to_seq) VALUES ",
            );
            for (idx, m) in (chunk_start..chunk_end).enumerate() {
                if idx > 0 {
                    sql_buf.push(',');
                }
                let who = if m % 2 == 0 { "agent:bob" } else { "agent:ada" };
                let del_seq = (m as i64) * 4 + 3;
                use std::fmt::Write as _;
                write!(
                    sql_buf,
                    "('msg_{mid}',{mid},'{who}','agent:cy','hk-{m}','POISON_TRAP_100K_{m}','blake3:0',1,0,NULL,{del_seq},NULL)",
                    mid = m + 1
                )
                .unwrap();
            }
            sql_buf.push(';');

            // 4. `operations` (1 committed mail.send row per hidden mail).
            sql_buf.push_str(
                "INSERT INTO operations (op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, valid_from_seq, valid_to_seq) VALUES ",
            );
            for (idx, m) in (chunk_start..chunk_end).enumerate() {
                if idx > 0 {
                    sql_buf.push(',');
                }
                let who = if m % 2 == 0 { "agent:bob" } else { "agent:ada" };
                let int_seq = (m as i64) * 4 + 1;
                let com_seq = (m as i64) * 4 + 4;
                use std::fmt::Write as _;
                write!(
                    sql_buf,
                    "('h-op-{m}','{who}','mail.send','Committed',{int_seq},{com_seq},1,'{{\"message_id\":\"msg_{mid}\"}}',{com_seq},NULL)",
                    mid = m + 1
                )
                .unwrap();
            }
            sql_buf.push(';');

            full_100k.exec_batch(&sql_buf).unwrap();
        }

        // Copy the 50 visible rows from `full_small` into `full_100k` shifted by `+shift`.
        sql_buf.clear();
        for row in full_small
            .query("SELECT seq, kind, principal, op_id, event, path, payload, record_hash FROM events ORDER BY seq")
            .unwrap()
        {
            use std::fmt::Write as _;
            writeln!(
                sql_buf,
                "INSERT INTO events VALUES ({},{},{},{},{},{},{},{});",
                shift_val(&row[0]),
                sql_val(&row[1]),
                sql_val(&row[2]),
                sql_val(&row[3]),
                sql_val(&row[4]),
                sql_val(&row[5]),
                sql_val(&row[6]),
                sql_val(&row[7]),
            )
            .unwrap();
        }
        for row in full_small
            .query("SELECT session_id, principal, alias, zone_id, posture, valid_from_seq, valid_to_seq FROM sessions ORDER BY session_id, valid_from_seq")
            .unwrap()
        {
            use std::fmt::Write as _;
            writeln!(
                sql_buf,
                "INSERT INTO sessions VALUES ({},{},{},{},{},{},{});",
                sql_val(&row[0]),
                sql_val(&row[1]),
                sql_val(&row[2]),
                sql_val(&row[3]),
                sql_val(&row[4]),
                shift_val(&row[5]),
                shift_val(&row[6]),
            )
            .unwrap();
        }
        for row in full_small
            .query("SELECT path, lease_id, holder, fence_token, reason, expires_at_ms, conflicts, valid_from_seq, valid_to_seq FROM leases ORDER BY path, valid_from_seq")
            .unwrap()
        {
            use std::fmt::Write as _;
            writeln!(
                sql_buf,
                "INSERT INTO leases VALUES ({},{},{},{},{},{},{},{},{});",
                sql_val(&row[0]),
                sql_val(&row[1]),
                sql_val(&row[2]),
                sql_val(&row[3]),
                sql_val(&row[4]),
                sql_val(&row[5]),
                sql_val(&row[6]),
                shift_val(&row[7]),
                shift_val(&row[8]),
            )
            .unwrap();
        }
        for row in full_small
            .query("SELECT message_id, event_seq, sender, recipient, idempotency_key, subject, body_digest, deliveries, acked, imported, valid_from_seq, valid_to_seq FROM mail ORDER BY message_id, valid_from_seq")
            .unwrap()
        {
            use std::fmt::Write as _;
            let shifted_event_seq = match &row[1] {
                SqliteValue::Integer(n) => (n + HIDDEN_MAILS as i64).to_string(),
                _ => "NULL".to_owned(),
            };
            writeln!(
                sql_buf,
                "INSERT INTO mail VALUES ({},{},{},{},{},{},{},{},{},{},{},{});",
                sql_val(&row[0]),
                shifted_event_seq,
                sql_val(&row[2]),
                sql_val(&row[3]),
                sql_val(&row[4]),
                sql_val(&row[5]),
                sql_val(&row[6]),
                sql_val(&row[7]),
                sql_val(&row[8]),
                sql_val(&row[9]),
                shift_val(&row[10]),
                shift_val(&row[11]),
            )
            .unwrap();
        }
        for row in full_small
            .query("SELECT op_id, principal, has_session, sender_session, idempotency_key, recipient, content_digest, message_id, method FROM mail_admissions ORDER BY op_id")
            .unwrap()
        {
            use std::fmt::Write as _;
            writeln!(
                sql_buf,
                "INSERT INTO mail_admissions VALUES ({},{},{},{},{},{},{},{},{});",
                sql_val(&row[0]),
                sql_val(&row[1]),
                sql_val(&row[2]),
                sql_val(&row[3]),
                sql_val(&row[4]),
                sql_val(&row[5]),
                sql_val(&row[6]),
                sql_val(&row[7]),
                sql_val(&row[8]),
            )
            .unwrap();
        }
        for row in full_small
            .query("SELECT domain, root_name, digest, generation, owner, valid_from_seq, valid_to_seq FROM depot_roots ORDER BY domain, root_name, valid_from_seq")
            .unwrap()
        {
            use std::fmt::Write as _;
            writeln!(
                sql_buf,
                "INSERT INTO depot_roots VALUES ({},{},{},{},{},{},{});",
                sql_val(&row[0]),
                sql_val(&row[1]),
                sql_val(&row[2]),
                sql_val(&row[3]),
                sql_val(&row[4]),
                shift_val(&row[5]),
                shift_val(&row[6]),
            )
            .unwrap();
        }
        for row in full_small
            .query("SELECT op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, valid_from_seq, valid_to_seq FROM operations ORDER BY op_id, valid_from_seq")
            .unwrap()
        {
            use std::fmt::Write as _;
            writeln!(
                sql_buf,
                "INSERT INTO operations VALUES ({},{},{},{},{},{},{},{},{},{});",
                sql_val(&row[0]),
                sql_val(&row[1]),
                sql_val(&row[2]),
                sql_val(&row[3]),
                shift_val(&row[4]),
                shift_val(&row[5]),
                sql_val(&row[6]),
                sql_val(&row[7]),
                shift_val(&row[8]),
                shift_val(&row[9]),
            )
            .unwrap();
        }
        {
            use std::fmt::Write as _;
            let total_seq = shift + VISIBLE_RECORDS as i64;
            let schema_ver = hosted::SCHEMA.version;
            writeln!(
                sql_buf,
                "INSERT OR REPLACE INTO witness_meta (singleton, applied_seq, chain_hash, schema_version) VALUES (1, {total_seq}, 'blake3:100k', {schema_ver});"
            )
            .unwrap();
        }
        sql_buf.push_str("COMMIT;");
        full_100k.exec_batch(&sql_buf).unwrap();
        let build_ms = build_start.elapsed().as_millis();

        // Sanity-check that `full_100k` really holds 100,000 hidden mails + 50 visible records.
        assert_eq!(
            full_100k.query("SELECT COUNT(*) FROM events").unwrap(),
            vec![vec![SqliteValue::Integer(shift + VISIBLE_RECORDS as i64)]]
        );
        assert_eq!(
            full_100k
                .query("SELECT COUNT(*) FROM mail_admissions")
                .unwrap(),
            vec![vec![SqliteValue::Integer(HIDDEN_MAILS as i64 + 1)]]
        );

        let scope = Scope {
            principal: "agent:ada".to_owned(),
            session: Some("s-ada-1".to_owned()),
        };
        let mut scoped_small = hosted::assemble_scoped(&full_small, &scope, None).unwrap();
        let asm_start = Instant::now();
        let mut scoped_100k = hosted::assemble_scoped(&full_100k, &scope, None).unwrap();
        let asm_ms = asm_start.elapsed().as_millis();
        println!(
            "atlasd 100k-hidden-mail benchmark: fixture_build={build_ms}ms assemble_scoped={asm_ms}ms (100000 hidden mails / 400000 hidden events, 50 visible records; 10M not run)"
        );

        assert_eq!(
            scoped_100k.scoped_position().unwrap(),
            VISIBLE_RECORDS as i64
        );
        assert_eq!(
            scoped_small.digest().unwrap(),
            scoped_100k.digest().unwrap()
        );

        for sql in [
            "SELECT * FROM witness_meta",
            "SELECT COUNT(*), MIN(seq), MAX(seq), SUM(seq) FROM events",
            "SELECT rowid, seq, kind, op_id FROM events ORDER BY seq",
            "SELECT rowid, message_id, sender, subject, valid_from_seq, valid_to_seq FROM mail ORDER BY message_id, valid_from_seq",
            "SELECT rowid, op_id, method, intent_seq, commit_seq, valid_from_seq, valid_to_seq FROM operations ORDER BY op_id, valid_from_seq",
            "SELECT total_changes()",
            "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name",
            "SELECT CASE WHEN payload LIKE '%POISON_TRAP%' THEN zeroblob(1000000000) ELSE seq END FROM events ORDER BY seq",
        ] {
            let a = answer(&mut scoped_small, sql, Limits::default()).unwrap();
            let b = answer(&mut scoped_100k, sql, Limits::default()).unwrap();
            assert_eq!(
                reply::to_wire(&reply::success(
                    scoped_meta(REPLY_SCHEMA, &scope, Some(VISIBLE_RECORDS as i64), None),
                    data(a)
                )),
                reply::to_wire(&reply::success(
                    scoped_meta(REPLY_SCHEMA, &scope, Some(VISIBLE_RECORDS as i64), None),
                    data(b)
                )),
                "100k hidden mails diverged on: {sql}"
            );
        }
    }

    fn plane_anchor_of(rec: &hosted_plane::witness::WitnessRecord) -> String {
        let hash = rec.record_hash.get(..32).unwrap_or(&rec.record_hash);
        format!("w1_{}_{hash}", rec.seq)
    }

    #[test]
    fn min_anchor_accepts_plane_meta_anchor_and_rejects_malformed() {
        use hosted_plane::bus::{FosUnixClient, HostedServer};

        // Not the temporary folder: the path of a Unix socket has at most 107 bytes.
        let dir = Path::new("/tmp").join(format!("fos-atlasd-anchor-live-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        let jail = ProfileJail::open(&dir).unwrap();
        let server = HostedServer::start(jail).unwrap();
        let mut client = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let first = client
            .call(
                "agent:ada",
                true,
                "op-ma-1",
                "depot.publish",
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val("workspace")),
                    ("root_name", JsonValue::str_val("r1")),
                    ("content", JsonValue::str_val("hello-anchor")),
                ]),
            )
            .unwrap();
        assert_eq!(exit_code(&first), 0);
        // The agent's own reply names no place in the log. The operator's does.
        let anchor_in = |reply: &JsonValue| {
            let anchor = reply.get("meta").and_then(|m| m.get("anchor"));
            anchor.and_then(JsonValue::as_str).map(str::to_owned)
        };
        assert_eq!(anchor_in(&first), None, "{first:?}");
        let real_anchor = {
            let person = super::terminal::Terminal::beside(server.operator_socket());
            let mut operator = FosUnixClient::new(person.door().to_path_buf());
            let nothing = JsonValue::obj(vec![]);
            let status = operator
                .call("operator", true, "op-ma-0", "atlas.query", nothing)
                .unwrap();
            anchor_in(&status).expect("an operator's reply carries meta.anchor")
        };
        assert!(real_anchor.starts_with("w1_"), "{real_anchor}");

        let run = |extra: &[&str], sql: &str| {
            let mut args = vec!["--profile".to_owned(), dir.to_str().unwrap().to_owned()];
            args.extend(extra.iter().map(|s| (*s).to_owned()));
            args.push(sql.to_owned());
            command(&args)
        };

        // Exact plane `meta.anchor` succeeds and observes the write.
        let rep1 = run(
            &["--min-anchor", &real_anchor],
            "SELECT root_name FROM depot_roots WHERE valid_to_seq IS NULL",
        );
        assert_eq!(exit_code(&rep1), 0, "{rep1:?}");
        assert_eq!(
            rep1.get("data").and_then(|d| d.get("untrusted_rows")),
            Some(&JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::str_val("r1")
            ])]))
        );

        // A later write advances the log; the earlier `--min-anchor` still succeeds from the later prefix.
        let second = client
            .call(
                "agent:ada",
                true,
                "op-ma-2",
                "depot.publish",
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val("workspace")),
                    ("root_name", JsonValue::str_val("r2")),
                    ("content", JsonValue::str_val("second-anchor")),
                ]),
            )
            .unwrap();
        assert_eq!(exit_code(&second), 0);
        let rep2 = run(
            &["--min-anchor", &real_anchor],
            "SELECT root_name FROM depot_roots WHERE valid_to_seq IS NULL ORDER BY root_name",
        );
        assert_eq!(exit_code(&rep2), 0, "{rep2:?}");
        assert_eq!(
            rep2.get("data").and_then(|d| d.get("untrusted_rows")),
            Some(&JsonValue::Array(vec![
                JsonValue::Array(vec![JsonValue::str_val("r1")]),
                JsonValue::Array(vec![JsonValue::str_val("r2")]),
            ]))
        );

        // Genesis anchor `w1_0_blake3:<25 zeros>` and full 64-hex anchor both succeed.
        let genesis_anchor = format!("w1_0_{}", &hosted_plane::witness::GENESIS_HASH[..32]);
        let rep0 = run(&["--min-anchor", &genesis_anchor], "SELECT 1");
        assert_eq!(exit_code(&rep0), 0, "{rep0:?}");

        let records =
            HostedWitness::verify_and_read_all(&ProfileJail::open(&dir).unwrap(), WITNESS_FILE)
                .unwrap();
        let full_hash_anchor = format!("w1_{}_{}", records[0].seq, records[0].record_hash);
        let rep_full = run(&["--min-anchor", &full_hash_anchor], "SELECT 1");
        assert_eq!(exit_code(&rep_full), 0, "{rep_full:?}");

        // Malformed anchors and `--wait` without `--min-anchor` fail with INVALID_INPUT (exit 2).
        for bad in [
            &["--min-anchor", ""][..],
            &["--min-anchor", "1:blake3:0000000000000000000000000"],
            &["--min-anchor", "w2_1_blake3:0000000000000000000000000"],
            &["--min-anchor", "w1_01_blake3:0000000000000000000000000"],
            &["--min-anchor", "w1_1_blake3:0000"],
            &["--min-anchor", "op_0123"],
            &["--min-anchor", "op_0123456789ABCDEF0123456789ABCDEF"],
            &["--min-anchor", "w1_1_blake3:AAAAAAAAAAAAAAAAAAAAAAAAA"],
            &["--wait", "1"],
        ] {
            let rep = run(bad, "SELECT 1");
            assert_eq!(exit_code(&rep), 2, "{bad:?}: {rep:?}");
            assert_eq!(
                rep.get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(JsonValue::as_str),
                Some("INVALID_INPUT"),
                "{bad:?}: {rep:?}"
            );
        }

        // Negative control: a headless process without a
        // controlling terminal is refused with `PERMISSION_DENIED` on `oper.sock` for `atlas.query`.
        let headless_probe = r#"
import json, os, socket, sys
os.setsid()
sock = sys.argv[1]
sec = "fos-session-" + os.urandom(32).hex()
def ask(frame):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(30)
        conn.connect(sock)
        conn.sendall((json.dumps(frame) + "\n").encode())
        with conn.makefile("rb") as stream:
            return stream.readline().decode()
reg = json.loads(ask({"request_id": "r1", "surface": "fos", "principal": "headless", "tool_participating": True, "session": sec, "method": "session.register"}))
assert reg.get("ok") is True, reg
raw = ask({"request_id": "r2", "surface": "fos", "principal": "headless", "tool_participating": True, "op_id": "op-ma-headless", "session": sec, "method": "atlas.query", "args": {}})
rep = json.loads(raw)
assert rep.get("ok") is False, rep
assert rep.get("error", {}).get("code") == "PERMISSION_DENIED", rep
assert "w1_" not in raw, raw
print(raw, end="")
"#;
        let out = std::process::Command::new("python3")
            .args(["-IB", "-c", headless_probe])
            .arg(server.operator_socket())
            .output()
            .expect("run headless oper.sock negative control");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "headless oper.sock probe failed: status={:?} stdout={stdout:?} stderr={stderr:?}",
            out.status
        );
        assert!(
            stdout.contains("\"PERMISSION_DENIED\"") && !stdout.contains("w1_"),
            "unexpected headless oper.sock reply: {stdout:?}"
        );

        assert!(server.shutdown().unwrap());
        drop(fs::remove_dir_all(&dir));
    }

    /// An agent gets no place in the log, but it still has to be able to read its own write
    /// (plan §20.5). It copies `meta.idempotency.key` of the write instead.
    #[test]
    fn min_anchor_takes_the_key_of_the_callers_own_operation() {
        use hosted_plane::bus::{FosUnixClient, HostedServer};
        use hosted_plane::witness::WitnessKind;

        const ROOTS: &str =
            "SELECT root_name FROM depot_roots WHERE valid_to_seq IS NULL ORDER BY root_name";
        const ADA: &[&str] = &["--as", "agent:ada"];
        let ask = |dir: &Path, scope: &[&str], key: &str, more: &[&str]| {
            let mut args = vec!["--profile", dir.to_str().unwrap()];
            args.extend(scope);
            args.extend(["--min-anchor", key]);
            args.extend(more);
            args.push(ROOTS);
            command(&args.into_iter().map(str::to_owned).collect::<Vec<_>>())
        };
        let roots = |reply: &JsonValue| {
            assert_eq!(exit_code(reply), 0, "{reply:?}");
            reply::to_wire(
                reply
                    .get("data")
                    .and_then(|d| d.get("untrusted_rows"))
                    .unwrap(),
            )
        };

        // Short, because of the socket in it.
        let dir = Path::new("/tmp").join(format!("fos-atlasd-anchor-key-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        let server = HostedServer::start(ProfileJail::open(&dir).unwrap()).unwrap();
        let mut client = FosUnixClient::new(server.nerve_socket().to_path_buf());
        let mut publish = |who: &str, op: &str, root: &str| {
            let args = JsonValue::obj(vec![
                ("domain", JsonValue::str_val("workspace")),
                ("root_name", JsonValue::str_val(root)),
                ("content", JsonValue::str_val(root)),
            ]);
            let reply = client.call(who, true, op, "depot.publish", args).unwrap();
            assert_eq!(exit_code(&reply), 0, "{reply:?}");
            let key = reply.get("meta").and_then(|m| m.get("idempotency"));
            let key = key.and_then(|i| i.get("key")).and_then(JsonValue::as_str);
            key.expect("a write names its operation").to_owned()
        };
        let ada = publish("agent:ada", "op-key-1", "r1");
        let bob = publish("agent:bob", "op-key-2", "r2");
        assert!(roots(&ask(&dir, ADA, &ada, &[])).contains("\"r1\""));

        // Another's key, one that never was and a place past the end get one and the same answer.
        let never = reply::operation_ref("agent:ada", "op-key-never");
        let refused = reply::to_wire(&ask(&dir, ADA, &never, &[]));
        assert!(refused.contains("ANCHOR_NOT_REACHED"), "{refused}");
        for other in [bob.as_str(), "w1_999_blake3:0000000000000000000000000"] {
            assert_eq!(
                reply::to_wire(&ask(&dir, ADA, other, &[])),
                refused,
                "{other}"
            );
        }
        // A cut before the write contradicts it, and a key without its principal means nothing.
        assert_eq!(exit_code(&ask(&dir, ADA, &ada, &["--at", "1"])), 2);
        assert_eq!(exit_code(&ask(&dir, &[], &ada, &[])), 2);

        // A write that arrives during the wait is in the answer.
        let later = reply::operation_ref("agent:ada", "op-key-3");
        let waiting = std::thread::spawn({
            let dir = dir.clone();
            move || ask(&dir, ADA, &later, &["--wait", "30"])
        });
        std::thread::sleep(Duration::from_millis(200));
        publish("agent:ada", "op-key-3", "r3");
        assert!(roots(&waiting.join().unwrap()).contains("\"r3\""));

        // An operation that has begun and not ended is not a write yet.
        let jail = ProfileJail::open(&dir).unwrap();
        let records = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
        let end = records
            .iter()
            .position(|r| r.op_id == "op-key-1" && r.kind == WitnessKind::OpCommit)
            .unwrap();
        assert!(records[..end].iter().any(|r| r.op_id == "op-key-1"));
        let begun = write_log_profile("ma-key-begun", &records[..end]);
        assert_eq!(reply::to_wire(&ask(&begun, ADA, &ada, &[])), refused);
        let ended = write_log_profile("ma-key-ended", &records[..=end]);
        assert!(roots(&ask(&ended, ADA, &ada, &[])).contains("\"r1\""));

        // Mail that one session sent is hidden from the other sessions of its principal.
        let (_, with_hidden) = build_visible_and_hidden_logs();
        let mail = write_log_profile("ma-key-mail", &with_hidden);
        let sent = reply::operation_ref("agent:ada", "op-hidden-ada-s2-1");
        let as_session = |session: &str| {
            let scope = ["--as", "agent:ada", "--session", session];
            ask(&mail, &scope, &sent, &[])
        };
        roots(&as_session("s-ada-2"));
        let hidden = as_session("s-ada-1");
        assert_eq!(class_in(&hidden), Some(Class::Unavailable), "{hidden:?}");

        assert!(server.shutdown().unwrap());
        for dir in [dir, begun, ended, mail] {
            drop(fs::remove_dir_all(dir));
        }
    }

    #[test]
    fn min_anchor_shorter_log_waits_and_refuses_or_succeeds_when_write_arrives() {
        let full_log = generated(11, 6);
        let dir = write_log_profile("ma-wait", &full_log.records[..2]);
        let anchor_4 = plane_anchor_of(&full_log.records[3]);

        // Default `--wait 0`: refuses immediately with ANCHOR_NOT_REACHED and says how far the log is.
        let t0 = Instant::now();
        let rep0 = command(&[
            "--profile".to_owned(),
            dir.to_str().unwrap().to_owned(),
            "--min-anchor".to_owned(),
            anchor_4.clone(),
            "SELECT COUNT(*) FROM events".to_owned(),
        ]);
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert_eq!(class_in(&rep0), Some(Class::Unavailable), "{rep0:?}");
        assert_eq!(
            rep0.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("ANCHOR_NOT_REACHED"),
            "{rep0:?}"
        );
        assert_eq!(
            rep0.get("error")
                .and_then(|e| e.get("retryable"))
                .and_then(JsonValue::as_bool),
            Some(true),
            "{rep0:?}"
        );
        let ev = rep0
            .get("error")
            .and_then(|e| e.get("evidence"))
            .expect("unscoped refusal must report held/wanted seq");
        assert_eq!(ev.get("held_seq"), Some(&JsonValue::Int(2)));
        assert_eq!(ev.get("wanted_seq"), Some(&JsonValue::Int(4)));

        // `--wait 1` with no incoming write waits at least ~900ms, then refuses with ANCHOR_NOT_REACHED.
        let t1 = Instant::now();
        let rep_wait = command(&[
            "--profile".to_owned(),
            dir.to_str().unwrap().to_owned(),
            "--min-anchor".to_owned(),
            anchor_4.clone(),
            "--wait".to_owned(),
            "1".to_owned(),
            "SELECT COUNT(*) FROM events".to_owned(),
        ]);
        assert!(
            t1.elapsed() >= Duration::from_millis(850),
            "{:?}",
            t1.elapsed()
        );
        assert_eq!(
            rep_wait
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("ANCHOR_NOT_REACHED")
        );

        // `--wait 4` with a background writer appending records 3..=4 after 120ms succeeds promptly!
        let log_path = dir.join(WITNESS_FILE);
        let tail_records = full_log.records[2..4].to_vec();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            let mut file = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            use std::io::Write as _;
            for rec in &tail_records {
                writeln!(file, "{}", rec.to_json().to_canonical_string()).unwrap();
            }
            file.sync_all().unwrap();
        });
        let t2 = Instant::now();
        let rep_arrived = command(&[
            "--profile".to_owned(),
            dir.to_str().unwrap().to_owned(),
            "--min-anchor".to_owned(),
            anchor_4,
            "--wait".to_owned(),
            "4".to_owned(),
            "SELECT COUNT(*) FROM events".to_owned(),
        ]);
        writer.join().unwrap();
        assert!(t2.elapsed() < Duration::from_secs(3), "{:?}", t2.elapsed());
        assert_eq!(exit_code(&rep_arrived), 0, "{rep_arrived:?}");
        assert_eq!(
            rep_arrived
                .get("data")
                .and_then(|d| d.get("untrusted_rows")),
            Some(&JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::Int(4)
            ])]))
        );

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn min_anchor_diverged_history_refuses_immediately_and_never_answers() {
        use crate::hosted::tests::Log;
        use hosted_plane::witness::WitnessKind;

        let make_branch = |tag: &str| {
            let mut log = Log::new();
            log.add(
                "agent:ada",
                "op-s1",
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val("s-ada-1")),
                    ("alias", JsonValue::str_val("ada")),
                    ("zone_id", JsonValue::str_val("zone:0")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            );
            log.add(
                "agent:ada",
                "op-fork",
                WitnessKind::DepotPublish,
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val("workspace")),
                    ("root_name", JsonValue::str_val(tag)),
                    ("digest", JsonValue::str_val("blake3:11")),
                    ("generation", JsonValue::Int(1)),
                ]),
            );
            log.records
        };
        let branch_a = make_branch("branch-a");
        let branch_b = make_branch("branch-b");
        assert_ne!(branch_a[1].record_hash, branch_b[1].record_hash);
        let anchor_a2 = plane_anchor_of(&branch_a[1]);
        let dir_b = write_log_profile("ma-diverge-b", &branch_b);

        // Unscoped callers learn `ANCHOR_HISTORY_DIVERGED` immediately without waiting.
        let t0 = Instant::now();
        let unscoped = command(&[
            "--profile".to_owned(),
            dir_b.to_str().unwrap().to_owned(),
            "--min-anchor".to_owned(),
            anchor_a2.clone(),
            "--wait".to_owned(),
            "5".to_owned(),
            "SELECT * FROM depot_roots".to_owned(),
        ]);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "unscoped diverged history must fail immediately without waiting: {:?}",
            t0.elapsed()
        );
        assert_eq!(class_in(&unscoped), Some(Class::Integrity), "{unscoped:?}");
        assert_eq!(
            unscoped
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("ANCHOR_HISTORY_DIVERGED"),
            "{unscoped:?}"
        );
        assert_eq!(unscoped.get("data"), Some(&JsonValue::Null));
        let wire = reply::to_wire(&unscoped);
        assert!(
            !wire.contains(&branch_b[1].record_hash[..20]),
            "diverged refusal must not leak the actual hash: {wire}"
        );

        // Scoped callers never learn `ANCHOR_HISTORY_DIVERGED`: mismatched anchors wait the full
        // `--wait` and return the identical `ANCHOR_NOT_REACHED` reply as unreached anchors.
        let t1 = Instant::now();
        let scoped_div = command(&[
            "--profile".to_owned(),
            dir_b.to_str().unwrap().to_owned(),
            "--as".to_owned(),
            "agent:ada".to_owned(),
            "--session".to_owned(),
            "s-ada-1".to_owned(),
            "--min-anchor".to_owned(),
            anchor_a2,
            "--wait".to_owned(),
            "1".to_owned(),
            "SELECT * FROM depot_roots".to_owned(),
        ]);
        assert!(
            t1.elapsed() >= Duration::from_millis(850),
            "scoped mismatched anchor must wait full --wait so timing does not leak log length: {:?}",
            t1.elapsed()
        );
        let scoped_unreached = command(&[
            "--profile".to_owned(),
            dir_b.to_str().unwrap().to_owned(),
            "--as".to_owned(),
            "agent:ada".to_owned(),
            "--session".to_owned(),
            "s-ada-1".to_owned(),
            "--min-anchor".to_owned(),
            "w1_999_blake3:0000000000000000000000000".to_owned(),
            "SELECT * FROM depot_roots".to_owned(),
        ]);
        assert_eq!(
            reply::to_wire(&scoped_div),
            reply::to_wire(&scoped_unreached)
        );
        assert_eq!(
            scoped_div
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("ANCHOR_NOT_REACHED"),
            "{scoped_div:?}"
        );

        drop(fs::remove_dir_all(&dir_b));
    }

    #[test]
    fn min_anchor_at_below_anchor_is_contradiction_both_unscoped_and_scoped() {
        let (_rec_a, rec_b) = build_visible_and_hidden_logs();
        let dir = write_log_profile("ma-at", &rec_b);

        // Find the 5th visible record (`op-lease-acq`) in `rec_b`, whose raw seq is > 15 due to hidden mails!
        let pos5_rec = rec_b
            .iter()
            .find(|r| r.op_id == "op-lease-acq")
            .expect("op-lease-acq present");
        assert!(pos5_rec.seq > 15, "raw seq must exceed visible pos 5");
        let anchor_pos5 = plane_anchor_of(pos5_rec);

        let run = |extra: &[&str], sql: &str| {
            let mut args = vec!["--profile".to_owned(), dir.to_str().unwrap().to_owned()];
            args.extend(extra.iter().map(|s| (*s).to_owned()));
            args.push(sql.to_owned());
            command(&args)
        };

        // Unscoped: `--at` below raw anchor seq is refused immediately; equal or above succeeds.
        let raw_below = (pos5_rec.seq - 1).to_string();
        let raw_eq = pos5_rec.seq.to_string();
        let raw_above = (pos5_rec.seq + 1).to_string();
        let rep_bad = run(
            &["--min-anchor", &anchor_pos5, "--at", &raw_below],
            "SELECT 1",
        );
        assert_eq!(exit_code(&rep_bad), 2, "{rep_bad:?}");
        let rep_eq = run(&["--min-anchor", &anchor_pos5, "--at", &raw_eq], "SELECT 1");
        assert_eq!(exit_code(&rep_eq), 0, "{rep_eq:?}");
        let rep_above = run(
            &["--min-anchor", &anchor_pos5, "--at", &raw_above],
            "SELECT 1",
        );
        assert_eq!(exit_code(&rep_above), 0, "{rep_above:?}");

        // Scoped: `--at 5` matches visible position 5 (= raw seq of `op-lease-acq`) and SUCCEEDS,
        // while `--at 4` and `--at 0` contradict `--min-anchor` and are refused with INVALID_INPUT!
        let sc_ok = run(
            &[
                "--as",
                "agent:ada",
                "--session",
                "s-ada-1",
                "--min-anchor",
                &anchor_pos5,
                "--at",
                "5",
            ],
            "SELECT COUNT(*) FROM events",
        );
        assert_eq!(exit_code(&sc_ok), 0, "{sc_ok:?}");
        assert_eq!(
            sc_ok.get("meta").and_then(|m| m.get("position")),
            Some(&JsonValue::Int(5))
        );
        for bad_pos in ["4", "0"] {
            let sc_bad = run(
                &[
                    "--as",
                    "agent:ada",
                    "--session",
                    "s-ada-1",
                    "--min-anchor",
                    &anchor_pos5,
                    "--at",
                    bad_pos,
                ],
                "SELECT COUNT(*) FROM events",
            );
            assert_eq!(exit_code(&sc_bad), 2, "pos={bad_pos}: {sc_bad:?}");
            assert_eq!(
                sc_bad
                    .get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(JsonValue::as_str),
                Some("INVALID_INPUT")
            );
        }

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn min_anchor_with_scope_never_reveals_real_log_length() {
        let (rec_a, rec_b) = build_visible_and_hidden_logs();
        assert_ne!(rec_a.len(), rec_b.len());
        let dir_a = write_log_profile("ma-sc-a", &rec_a);
        let dir_b = write_log_profile("ma-sc-b", &rec_b);
        let future_anchor = "w1_999_blake3:0000000000000000000000000";

        let ask = |dir: &Path| {
            command(&[
                "--profile".to_owned(),
                dir.to_str().unwrap().to_owned(),
                "--as".to_owned(),
                "agent:ada".to_owned(),
                "--session".to_owned(),
                "s-ada-1".to_owned(),
                "--min-anchor".to_owned(),
                future_anchor.to_owned(),
                "SELECT COUNT(*) FROM events".to_owned(),
            ])
        };
        let rep_a = ask(&dir_a);
        let rep_b = ask(&dir_b);
        let wire_a = reply::to_wire(&rep_a);
        let wire_b = reply::to_wire(&rep_b);

        assert_eq!(class_in(&rep_a), Some(Class::Unavailable), "{wire_a}");
        assert_eq!(
            rep_a
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("ANCHOR_NOT_REACHED")
        );
        assert_eq!(
            wire_a, wire_b,
            "scoped ANCHOR_NOT_REACHED must be byte-for-byte identical regardless of hidden length"
        );
        assert!(
            rep_a.get("error").and_then(|e| e.get("evidence")).is_none(),
            "scoped ANCHOR_NOT_REACHED must not carry held_seq evidence: {wire_a}"
        );
        assert!(
            rep_a.get("meta").and_then(|m| m.get("anchor")).is_none(),
            "scoped refusal must omit meta.anchor: {wire_a}"
        );
        assert!(
            !wire_a.contains(&rec_a.len().to_string())
                && !wire_b.contains(&rec_b.len().to_string()),
            "scoped refusal must not mention real log length: {wire_a}"
        );

        drop(fs::remove_dir_all(&dir_a));
        drop(fs::remove_dir_all(&dir_b));
    }

    #[test]
    fn scoped_query_hides_foreign_swarm_runs_and_unlisted_methods_with_and_without_session() {
        use crate::hosted::tests::Log;
        use hosted_plane::witness::WitnessKind;

        let build = |with_restricted: bool| -> Vec<hosted_plane::witness::WitnessRecord> {
            let mut log = Log::new();
            for (who, op, sid) in [
                ("agent:ann", "op-reg-ann", "s-ann-1"),
                ("agent:bob", "op-reg-bob", "s-bob-1"),
            ] {
                log.add(
                    who,
                    op,
                    WitnessKind::SessionRegister,
                    JsonValue::obj(vec![
                        ("session_id", JsonValue::str_val(sid)),
                        ("alias", JsonValue::str_val(sid)),
                        ("zone_id", JsonValue::str_val("zone:0")),
                        ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                    ]),
                );
            }
            if with_restricted {
                // Ann's swarm run (`PrincipalOnly`): hidden from bob, visible to ann and operator.
                log.add(
                    "agent:ann",
                    "op-ann-swarm",
                    WitnessKind::OpIntent,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("workspace.swarm.run")),
                        ("run_id", JsonValue::str_val("swarm-ann-1")),
                    ]),
                );
                // Operator-only approval vote (`OperatorOnly`): hidden from both ann and bob.
                log.add(
                    "agent:ann",
                    "op-vote-1",
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("approval.vote")),
                        ("operation_id", JsonValue::str_val("ask-1")),
                        ("reviewer_id", JsonValue::str_val("agent:ann")),
                        ("approved", JsonValue::Bool(true)),
                    ]),
                );
                // Unlisted methods fail closed to `OperatorOnly` for both principals.
                for (who, op, secret) in [
                    ("agent:ann", "op-unlisted-ann", "UNLISTED_ANN_SECRET"),
                    ("agent:bob", "op-unlisted-bob", "UNLISTED_BOB_SECRET"),
                ] {
                    log.add(
                        who,
                        op,
                        WitnessKind::OpIntent,
                        JsonValue::obj(vec![("method", JsonValue::str_val("custom.unlisted_op"))]),
                    );
                    log.add(
                        who,
                        op,
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("custom.unlisted_op")),
                            (
                                "receipt",
                                JsonValue::obj(vec![("secret", JsonValue::str_val(secret))]),
                            ),
                        ]),
                    );
                }
                // Principal-only `SessionEvent`: hidden from bob, visible to ann and operator.
                log.add(
                    "agent:ann",
                    "op-ann-vault",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![("event", JsonValue::str_val("crash.vault_opened"))]),
                );
            }
            // Shared public records after/between restricted records.
            log.add(
                "agent:bob",
                "op-pub-depot",
                WitnessKind::DepotPublish,
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val("workspace")),
                    ("root_name", JsonValue::str_val("shared")),
                    ("digest", JsonValue::str_val("blake3:11")),
                    ("generation", JsonValue::Int(1)),
                ]),
            );
            if with_restricted {
                log.add(
                    "agent:ann",
                    "op-ann-swarm",
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("method", JsonValue::str_val("workspace.swarm.run")),
                        (
                            "receipt",
                            JsonValue::obj(vec![(
                                "run_id",
                                JsonValue::str_val("ANN_SWARM_SECRET_99"),
                            )]),
                        ),
                    ]),
                );
            }
            log.add(
                "agent:bob",
                "op-pub-lease",
                WitnessKind::LeaseAcquire,
                JsonValue::obj(vec![
                    ("path", JsonValue::str_val("src/lib.rs")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(1)),
                    ("reason", JsonValue::str_val("work")),
                    ("expires_at_ms", JsonValue::Int(50_000)),
                ]),
            );
            log.records
        };

        let rec_without = build(false);
        let rec_with = build(true);
        let dir_without = write_log_profile("swarm-without", &rec_without);
        let dir_with = write_log_profile("swarm-with", &rec_with);

        let run_on = |dir: &Path, extra: &[&str], sql: &str| -> (JsonValue, String) {
            let mut args = vec!["--profile".to_owned(), dir.to_str().unwrap().to_owned()];
            args.extend(extra.iter().map(|s| (*s).to_owned()));
            args.push(sql.to_owned());
            let rep = command(&args);
            let wire = reply::to_wire(&rep);
            (rep, wire)
        };

        // 1. Bob (both with `--session` and without `--session`): every answer on `rec_with`
        //    must equal his answer on `rec_without` byte-for-byte.
        let bob_queries = [
            "SELECT op_id, principal, method, state, intent_seq, commit_seq, executions, receipt, valid_from_seq, valid_to_seq FROM operations ORDER BY op_id, valid_from_seq",
            "SELECT seq, kind, principal, op_id, event, path, payload FROM events ORDER BY seq",
            "SELECT COUNT(*) FROM operations",
            "SELECT COUNT(*) FROM events",
            "SELECT MAX(seq) FROM events",
        ];
        for bob_scope in [
            &["--as", "agent:bob", "--session", "s-bob-1"][..],
            &["--as", "agent:bob"][..],
        ] {
            for sql in bob_queries {
                let (rep_a, wire_a) = run_on(&dir_without, bob_scope, sql);
                let (_, wire_b) = run_on(&dir_with, bob_scope, sql);
                assert_eq!(exit_code(&rep_a), 0, "{bob_scope:?} {sql}: {rep_a:?}");
                assert_eq!(
                    wire_a, wire_b,
                    "bob saw hidden records for {bob_scope:?} sql={sql}\nwithout={wire_a}\nwith={wire_b}"
                );
                for forbidden in [
                    "workspace.swarm.run",
                    "ANN_SWARM_SECRET_99",
                    "approval.vote",
                    "custom.unlisted_op",
                    "UNLISTED_ANN_SECRET",
                    "UNLISTED_BOB_SECRET",
                    "crash.vault_opened",
                ] {
                    assert!(
                        !wire_b.contains(forbidden),
                        "bob reply leaked `{forbidden}`: {wire_b}"
                    );
                }
            }
            // `--at` for bob uses bob's dense visible position (4 public records), never raw count.
            let mut at_mid = bob_scope.to_vec();
            at_mid.extend(["--at", "3"]);
            let (_, wire_a_mid) = run_on(&dir_without, &at_mid, "SELECT MAX(seq) FROM events");
            let (_, wire_b_mid) = run_on(&dir_with, &at_mid, "SELECT MAX(seq) FROM events");
            assert_eq!(wire_a_mid, wire_b_mid);

            let mut at_over = bob_scope.to_vec();
            at_over.extend(["--at", "5"]);
            let (rep_over, wire_over) = run_on(&dir_with, &at_over, "SELECT 1");
            assert_eq!(exit_code(&rep_over), 3, "{wire_over}");
            assert!(
                wire_over.contains('4') && !wire_over.contains(&rec_with.len().to_string()),
                "out-of-bounds --at must name bob's visible count (4), not raw count: {wire_over}"
            );
        }

        // 2. Ann (both with `--session` and without `--session`): sees her own `workspace.swarm.run`
        //    and `crash.vault_opened`, with dense positions (7 visible records: 2 sessions,
        //    swarm intent, crash.vault_opened, depot, swarm commit, lease), and NEVER sees
        //    `approval.vote` or `custom.unlisted_op` (even her own).
        for ann_scope in [
            &["--as", "agent:ann", "--session", "s-ann-1"][..],
            &["--as", "agent:ann"][..],
        ] {
            let (ops_rep, ops_wire) = run_on(
                &dir_with,
                ann_scope,
                "SELECT op_id, method, state, intent_seq, commit_seq, receipt FROM operations WHERE valid_to_seq IS NULL ORDER BY op_id",
            );
            assert_eq!(exit_code(&ops_rep), 0, "{ops_wire}");
            assert_eq!(
                ops_rep.get("data").and_then(|d| d.get("untrusted_rows")),
                Some(&JsonValue::Array(vec![JsonValue::Array(vec![
                    JsonValue::str_val("op-ann-swarm"),
                    JsonValue::str_val("workspace.swarm.run"),
                    JsonValue::str_val("Committed"),
                    JsonValue::Int(3),
                    JsonValue::Int(6),
                    JsonValue::str_val("{\"run_id\":\"ANN_SWARM_SECRET_99\"}"),
                ])])),
                "ann must see her own swarm run with dense positions and no unlisted/vote ops: {ops_wire}"
            );

            let (ev_rep, ev_wire) = run_on(
                &dir_with,
                ann_scope,
                "SELECT COUNT(*), MAX(seq) FROM events",
            );
            assert_eq!(exit_code(&ev_rep), 0, "{ev_wire}");
            assert_eq!(
                ev_rep.get("data").and_then(|d| d.get("untrusted_rows")),
                Some(&JsonValue::Array(vec![JsonValue::Array(vec![
                    JsonValue::Int(7),
                    JsonValue::Int(7),
                ])])),
                "{ev_wire}"
            );

            let (_, all_ev_wire) = run_on(
                &dir_with,
                ann_scope,
                "SELECT op_id, payload FROM events ORDER BY seq",
            );
            assert!(all_ev_wire.contains("ANN_SWARM_SECRET_99"));
            assert!(all_ev_wire.contains("crash.vault_opened"));
            for forbidden in [
                "approval.vote",
                "custom.unlisted_op",
                "UNLISTED_ANN_SECRET",
                "UNLISTED_BOB_SECRET",
            ] {
                assert!(
                    !all_ev_wire.contains(forbidden),
                    "ann reply leaked `{forbidden}`: {all_ev_wire}"
                );
            }

            // `--at 3` cuts right after ann's swarm OpIntent (before commit at dense pos 6).
            let mut ann_at = ann_scope.to_vec();
            ann_at.extend(["--at", "3"]);
            let (mid_rep, mid_wire) = run_on(
                &dir_with,
                &ann_at,
                "SELECT op_id, state, intent_seq, commit_seq FROM operations WHERE valid_to_seq IS NULL",
            );
            assert_eq!(exit_code(&mid_rep), 0, "{mid_wire}");
            assert_eq!(
                mid_rep.get("data").and_then(|d| d.get("untrusted_rows")),
                Some(&JsonValue::Array(vec![JsonValue::Array(vec![
                    JsonValue::str_val("op-ann-swarm"),
                    JsonValue::str_val("UnresolvedAfterDurableIntent"),
                    JsonValue::Int(3),
                    JsonValue::Null,
                ])])),
                "{mid_wire}"
            );
        }

        // 3. Operator (unscoped): sees ann's swarm run, approval.vote, and both unlisted ops.
        let (op_rep, op_wire) = run_on(
            &dir_with,
            &[],
            "SELECT op_id, method FROM operations WHERE valid_to_seq IS NULL ORDER BY op_id",
        );
        assert_eq!(exit_code(&op_rep), 0, "{op_wire}");
        assert_eq!(
            op_rep.get("data").and_then(|d| d.get("untrusted_rows")),
            Some(&JsonValue::Array(vec![
                JsonValue::Array(vec![
                    JsonValue::str_val("op-ann-swarm"),
                    JsonValue::str_val("workspace.swarm.run"),
                ]),
                JsonValue::Array(vec![
                    JsonValue::str_val("op-unlisted-ann"),
                    JsonValue::str_val("custom.unlisted_op"),
                ]),
                JsonValue::Array(vec![
                    JsonValue::str_val("op-unlisted-bob"),
                    JsonValue::str_val("custom.unlisted_op"),
                ]),
                JsonValue::Array(vec![
                    JsonValue::str_val("op-vote-1"),
                    JsonValue::str_val("approval.vote"),
                ]),
            ])),
            "operator must see all operations including unlisted methods and approval.vote: {op_wire}"
        );

        drop(fs::remove_dir_all(&dir_without));
        drop(fs::remove_dir_all(&dir_with));
    }

    #[test]
    fn fos_lvb12_1_mail_reply_ack_mark_read_and_import_visibility_matches_plane_and_spec() {
        use crate::hosted::ARCHIVE_IMPORTER_PRINCIPAL;
        use crate::hosted::tests::Log;
        use hosted_plane::atlas::{HostedAtlas, mail_delivery_content_digest};
        use hosted_plane::migration::{MAIL_ARCHIVE_KIND, imported_mail_stable_id};
        use hosted_plane::session::Caller;
        use hosted_plane::witness::WitnessKind;

        const BODY_SEND: &str =
            "blake3:1111111111111111111111111111111111111111111111111111111111111111";
        const BODY_REPLY: &str =
            "blake3:2222222222222222222222222222222222222222222222222222222222222222";
        const BODY_UNRES: &str =
            "blake3:3333333333333333333333333333333333333333333333333333333333333333";
        const BODY_IMPORT: &str =
            "blake3:4444444444444444444444444444444444444444444444444444444444444444";
        const FILE_DIGEST: &str =
            "blake3:5555555555555555555555555555555555555555555555555555555555555555";

        let mut log = Log::new();
        // Seqs 1..=5: Public session registrations.
        for (who, op, sid, alias) in [
            ("agent:alice", "op-reg-alice-1", "s-alice-1", "alice-one"),
            ("agent:alice", "op-reg-alice-2", "s-alice-2", "alice-two"),
            ("agent:bob", "op-reg-bob-1", "s-bob-1", "bob-one"),
            ("agent:bob", "op-reg-bob-2", "s-bob-2", "bob-two"),
            ("agent:carol", "op-reg-carol-1", "s-carol-1", "carol-one"),
        ] {
            log.add(
                who,
                op,
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(sid)),
                    ("alias", JsonValue::str_val(alias)),
                    ("zone_id", JsonValue::str_val("zone:0")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            );
        }
        // Seq 6: Public DepotPublish before mail activity.
        log.add(
            "agent:carol",
            "op-pub-before",
            WitnessKind::DepotPublish,
            JsonValue::obj(vec![
                ("domain", JsonValue::str_val("workspace")),
                ("root_name", JsonValue::str_val("r0")),
                ("digest", JsonValue::str_val("blake3:a0")),
                ("generation", JsonValue::Int(1)),
            ]),
        );

        // Seqs 7..=12: `mail.send` (MailSession: agent:alice / s-alice-1) + `request.done`.
        let send_digest = mail_delivery_content_digest(None, "hello-send", BODY_SEND);
        log.add(
            "agent:alice",
            "op-send-1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.send")),
                ("idempotency_key", JsonValue::str_val("k-shared")),
                ("recipient", JsonValue::str_val("agent:bob")),
                ("sender_session", JsonValue::str_val("s-alice-1")),
                ("mail_content_digest", JsonValue::str_val(send_digest)),
            ]),
        );
        log.add(
            "agent:alice",
            "op-send-1",
            WitnessKind::MailIntent,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_1")),
                ("idempotency_key", JsonValue::str_val("k-shared")),
                ("recipient", JsonValue::str_val("agent:bob")),
            ]),
        );
        log.add(
            "agent:alice",
            "op-send-1",
            WitnessKind::MailDeliver,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_1")),
                ("idempotency_key", JsonValue::str_val("k-shared")),
                ("recipient", JsonValue::str_val("agent:bob")),
                ("subject", JsonValue::str_val("hello-send")),
                ("body_digest", JsonValue::str_val(BODY_SEND)),
            ]),
        );
        let send_receipt = |replayed: bool| {
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_1")),
                ("sender", JsonValue::str_val("agent:alice")),
                ("recipient", JsonValue::str_val("agent:bob")),
                ("idempotency_key", JsonValue::str_val("k-shared")),
                ("body_digest", JsonValue::str_val(BODY_SEND)),
                ("delivered_count", JsonValue::Int(1)),
                ("replayed", JsonValue::Bool(replayed)),
            ])
        };
        log.add(
            "agent:alice",
            "op-send-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.send")),
                ("receipt", send_receipt(false)),
            ]),
        );
        log.add(
            "agent:alice",
            "op-send-1",
            WitnessKind::MailAck,
            JsonValue::obj(vec![("message_id", JsonValue::str_val("msg_1"))]),
        );
        log.add(
            "agent:alice",
            "op-send-1-done",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("mail.send")),
                ("receipt", send_receipt(true)),
            ]),
        );

        // Seqs 13..=14: `mail.mark_read` (PrincipalOnly: agent:bob) + `request.done`.
        let mark_read_receipt = |already_read: bool| {
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_1")),
                ("event_seq", JsonValue::Int(1)),
                ("already_read", JsonValue::Bool(already_read)),
                ("acked_cursor", JsonValue::Int(0)),
            ])
        };
        log.add(
            "agent:bob",
            "op-read-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.mark_read")),
                ("message_id", JsonValue::str_val("msg_1")),
                ("receipt", mark_read_receipt(false)),
            ]),
        );
        log.add(
            "agent:bob",
            "op-read-1-done",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("mail.mark_read")),
                ("receipt", mark_read_receipt(true)),
            ]),
        );

        // Seqs 15..=20: `mail.reply` (MailSession: agent:bob / s-bob-1) + `request.done`.
        let reply_bob_digest =
            mail_delivery_content_digest(Some("msg_1"), "Re: hello-send", BODY_REPLY);
        log.add(
            "agent:bob",
            "op-reply-bob",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.reply")),
                ("idempotency_key", JsonValue::str_val("k-bob-rep")),
                ("recipient", JsonValue::str_val("agent:alice")),
                ("reply_to", JsonValue::str_val("msg_1")),
                ("sender_session", JsonValue::str_val("s-bob-1")),
                ("mail_content_digest", JsonValue::str_val(reply_bob_digest)),
            ]),
        );
        log.add(
            "agent:bob",
            "op-reply-bob",
            WitnessKind::MailIntent,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_2")),
                ("idempotency_key", JsonValue::str_val("k-bob-rep")),
                ("recipient", JsonValue::str_val("agent:alice")),
            ]),
        );
        log.add(
            "agent:bob",
            "op-reply-bob",
            WitnessKind::MailDeliver,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_2")),
                ("idempotency_key", JsonValue::str_val("k-bob-rep")),
                ("recipient", JsonValue::str_val("agent:alice")),
                ("reply_to", JsonValue::str_val("msg_1")),
                ("subject", JsonValue::str_val("Re: hello-send")),
                ("body_digest", JsonValue::str_val(BODY_REPLY)),
            ]),
        );
        let reply_receipt = |replayed: bool| {
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_2")),
                ("reply_to", JsonValue::str_val("msg_1")),
                ("sender", JsonValue::str_val("agent:bob")),
                ("recipient", JsonValue::str_val("agent:alice")),
                ("idempotency_key", JsonValue::str_val("k-bob-rep")),
                ("body_digest", JsonValue::str_val(BODY_REPLY)),
                ("delivered_count", JsonValue::Int(1)),
                ("replayed", JsonValue::Bool(replayed)),
            ])
        };
        log.add(
            "agent:bob",
            "op-reply-bob",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.reply")),
                ("receipt", reply_receipt(false)),
            ]),
        );
        log.add(
            "agent:bob",
            "op-reply-bob",
            WitnessKind::MailAck,
            JsonValue::obj(vec![("message_id", JsonValue::str_val("msg_2"))]),
        );
        log.add(
            "agent:bob",
            "op-reply-bob-done",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("mail.reply")),
                ("receipt", reply_receipt(true)),
            ]),
        );

        // Seq 21: Unresolved `mail.reply` OpIntent (MailSession: agent:alice / s-alice-1),
        // reusing idempotency key `k-shared` across `mail.send` and `mail.reply`.
        let reply_alice_digest =
            mail_delivery_content_digest(Some("msg_2"), "Re: Re: hello-send", BODY_UNRES);
        log.add(
            "agent:alice",
            "op-reply-alice-unres",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.reply")),
                ("idempotency_key", JsonValue::str_val("k-shared")),
                ("recipient", JsonValue::str_val("agent:bob")),
                ("reply_to", JsonValue::str_val("msg_2")),
                ("sender_session", JsonValue::str_val("s-alice-1")),
                (
                    "mail_content_digest",
                    JsonValue::str_val(reply_alice_digest),
                ),
            ]),
        );

        // Seqs 22..=23: `mail.ack` (PrincipalOnly: agent:bob) + `request.done`.
        let ack_receipt = |already_acked: bool| {
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val("msg_1")),
                ("event_seq", JsonValue::Int(1)),
                ("acked_cursor", JsonValue::Int(1)),
                ("already_acked", JsonValue::Bool(already_acked)),
            ])
        };
        log.add(
            "agent:bob",
            "op-ack-1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("mail.ack")),
                ("message_id", JsonValue::str_val("msg_1")),
                ("receipt", ack_receipt(false)),
            ]),
        );
        log.add(
            "agent:bob",
            "op-ack-1-done",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("request.done")),
                ("method", JsonValue::str_val("mail.ack")),
                ("receipt", ack_receipt(true)),
            ]),
        );

        // Seq 24: Archive-imported letter addressed to `agent:bob` (OperatorOnly).
        let imp_id = imported_mail_stable_id(MAIL_ARCHIVE_KIND, "frankenos", 42, "agent:bob");
        let imp_origin = JsonValue::obj(vec![
            ("archive_kind", JsonValue::str_val(MAIL_ARCHIVE_KIND)),
            ("project_slug", JsonValue::str_val("frankenos")),
            ("archive_message_id", JsonValue::Int(42)),
            ("created", JsonValue::str_val("2026-12-26T12:00:00Z")),
            ("path", JsonValue::str_val("messages/2026/12/42.md")),
            ("file_digest", JsonValue::str_val(FILE_DIGEST)),
            ("claimed_sender", JsonValue::str_val("agent:alice")),
            ("recipient_kind", JsonValue::str_val("to")),
            ("thread_id", JsonValue::Null),
            ("topic", JsonValue::Null),
            ("importance", JsonValue::str_val("normal")),
            ("ack_required", JsonValue::Bool(false)),
        ]);
        log.add(
            ARCHIVE_IMPORTER_PRINCIPAL,
            &format!("op-{imp_id}"),
            WitnessKind::MailDeliver,
            JsonValue::obj(vec![
                ("message_id", JsonValue::str_val(imp_id.as_str())),
                ("idempotency_key", JsonValue::str_val(imp_id.as_str())),
                ("recipient", JsonValue::str_val("agent:bob")),
                ("subject", JsonValue::str_val("ARCHIVE_SECRET_42")),
                ("body_digest", JsonValue::str_val(BODY_IMPORT)),
                ("imported", imp_origin.clone()),
            ]),
        );

        // Seq 25: Public DepotPublish after all mail and import activity.
        log.add(
            "agent:carol",
            "op-pub-after",
            WitnessKind::DepotPublish,
            JsonValue::obj(vec![
                ("domain", JsonValue::str_val("workspace")),
                ("root_name", JsonValue::str_val("r1")),
                ("digest", JsonValue::str_val("blake3:a1")),
                ("generation", JsonValue::Int(2)),
            ]),
        );
        assert_eq!(log.records.len(), 25);

        let dir = write_log_profile("mail-reply-visibility", &log.records);
        let atlas = HostedAtlas::rebuild_from_records(&log.records).unwrap();

        struct ExpectedOp<'a> {
            op_id: &'a str,
            principal: &'a str,
            method: &'a str,
            state: &'a str,
            intent_seq: i64,
            commit_seq: Option<i64>,
            executions: i64,
        }
        struct ExpectedAdmission<'a> {
            op_id: &'a str,
            method: &'a str,
            message_id: Option<&'a str>,
        }
        struct CallerCase<'a> {
            label: &'a str,
            principal: Option<&'a str>,
            session: Option<&'a str>,
            applied_seq: i64,
            mail_ids: &'a [&'a str],
            admissions: &'a [ExpectedAdmission<'a>],
            ops: &'a [ExpectedOp<'a>],
            forbidden: &'a [&'a str],
        }

        // Hand-derived expectations directly from `docs/spec/atlas.md` and
        // `docs/spec/hosted-plane.md` (not computed from either program).
        let imp_ref = imp_id.as_str();
        let mail_ids_op = [imp_ref, "msg_1", "msg_2"];
        let forb_alice_1 = [
            "op-reply-bob",
            "op-read-1",
            "op-ack-1",
            "ARCHIVE_SECRET_42",
            imp_ref,
        ];
        let forb_stranger = [
            "hello-send",
            "Re: hello-send",
            "op-send-1",
            "op-reply-bob",
            "op-reply-alice-unres",
            "op-read-1",
            "op-ack-1",
            "ARCHIVE_SECRET_42",
            imp_ref,
        ];
        let forb_bob_1 = [
            "op-send-1",
            "op-reply-alice-unres",
            "ARCHIVE_SECRET_42",
            imp_ref,
        ];
        let forb_bob_2 = [
            "op-send-1",
            "op-reply-bob",
            "op-reply-alice-unres",
            "Re: hello-send",
            "ARCHIVE_SECRET_42",
            imp_ref,
        ];
        let bob_principal_only_ops = [
            ExpectedOp {
                op_id: "op-ack-1",
                principal: "agent:bob",
                method: "mail.ack",
                state: "Committed",
                intent_seq: 9,
                commit_seq: Some(9),
                executions: 1,
            },
            ExpectedOp {
                op_id: "op-ack-1-done",
                principal: "agent:bob",
                method: "mail.ack",
                state: "Committed",
                intent_seq: 10,
                commit_seq: Some(10),
                executions: 1,
            },
            ExpectedOp {
                op_id: "op-read-1",
                principal: "agent:bob",
                method: "mail.mark_read",
                state: "Committed",
                intent_seq: 7,
                commit_seq: Some(7),
                executions: 1,
            },
            ExpectedOp {
                op_id: "op-read-1-done",
                principal: "agent:bob",
                method: "mail.mark_read",
                state: "Committed",
                intent_seq: 8,
                commit_seq: Some(8),
                executions: 1,
            },
        ];
        let cases = [
            CallerCase {
                label: "sender (alice, s-alice-1)",
                principal: Some("agent:alice"),
                session: Some("s-alice-1"),
                applied_seq: 14,
                mail_ids: &["msg_1"],
                admissions: &[
                    ExpectedAdmission {
                        op_id: "op-reply-alice-unres",
                        method: "mail.reply",
                        message_id: None,
                    },
                    ExpectedAdmission {
                        op_id: "op-send-1",
                        method: "mail.send",
                        message_id: Some("msg_1"),
                    },
                ],
                ops: &[
                    ExpectedOp {
                        op_id: "op-reply-alice-unres",
                        principal: "agent:alice",
                        method: "mail.reply",
                        state: "UnresolvedAfterDurableIntent",
                        intent_seq: 13,
                        commit_seq: None,
                        executions: 0,
                    },
                    ExpectedOp {
                        op_id: "op-send-1",
                        principal: "agent:alice",
                        method: "mail.send",
                        state: "Committed",
                        intent_seq: 7,
                        commit_seq: Some(10),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-send-1-done",
                        principal: "agent:alice",
                        method: "mail.send",
                        state: "Committed",
                        intent_seq: 12,
                        commit_seq: Some(12),
                        executions: 1,
                    },
                ],
                forbidden: &forb_alice_1,
            },
            CallerCase {
                label: "sender other session (alice, s-alice-2)",
                principal: Some("agent:alice"),
                session: Some("s-alice-2"),
                applied_seq: 7,
                mail_ids: &[],
                admissions: &[],
                ops: &[],
                forbidden: &forb_stranger,
            },
            CallerCase {
                label: "sender sessionless (alice, None)",
                principal: Some("agent:alice"),
                session: None,
                applied_seq: 7,
                mail_ids: &[],
                admissions: &[],
                ops: &[],
                forbidden: &forb_stranger,
            },
            CallerCase {
                label: "recipient + reply sender (bob, s-bob-1)",
                principal: Some("agent:bob"),
                session: Some("s-bob-1"),
                applied_seq: 17,
                mail_ids: &["msg_2"],
                admissions: &[ExpectedAdmission {
                    op_id: "op-reply-bob",
                    method: "mail.reply",
                    message_id: Some("msg_2"),
                }],
                ops: &[
                    ExpectedOp {
                        op_id: "op-ack-1",
                        principal: "agent:bob",
                        method: "mail.ack",
                        state: "Committed",
                        intent_seq: 15,
                        commit_seq: Some(15),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-ack-1-done",
                        principal: "agent:bob",
                        method: "mail.ack",
                        state: "Committed",
                        intent_seq: 16,
                        commit_seq: Some(16),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-read-1",
                        principal: "agent:bob",
                        method: "mail.mark_read",
                        state: "Committed",
                        intent_seq: 7,
                        commit_seq: Some(7),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-read-1-done",
                        principal: "agent:bob",
                        method: "mail.mark_read",
                        state: "Committed",
                        intent_seq: 8,
                        commit_seq: Some(8),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-reply-bob",
                        principal: "agent:bob",
                        method: "mail.reply",
                        state: "Committed",
                        intent_seq: 9,
                        commit_seq: Some(12),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-reply-bob-done",
                        principal: "agent:bob",
                        method: "mail.reply",
                        state: "Committed",
                        intent_seq: 14,
                        commit_seq: Some(14),
                        executions: 1,
                    },
                ],
                forbidden: &forb_bob_1,
            },
            CallerCase {
                label: "recipient other session (bob, s-bob-2)",
                principal: Some("agent:bob"),
                session: Some("s-bob-2"),
                applied_seq: 11,
                mail_ids: &[],
                admissions: &[],
                ops: &bob_principal_only_ops,
                forbidden: &forb_bob_2,
            },
            CallerCase {
                label: "recipient sessionless (bob, None)",
                principal: Some("agent:bob"),
                session: None,
                applied_seq: 11,
                mail_ids: &[],
                admissions: &[],
                ops: &bob_principal_only_ops,
                forbidden: &forb_bob_2,
            },
            CallerCase {
                label: "stranger (carol, s-carol-1)",
                principal: Some("agent:carol"),
                session: Some("s-carol-1"),
                applied_seq: 7,
                mail_ids: &[],
                admissions: &[],
                ops: &[],
                forbidden: &forb_stranger,
            },
            CallerCase {
                label: "operator (unscoped)",
                principal: None,
                session: None,
                applied_seq: 25,
                mail_ids: &mail_ids_op,
                admissions: &[
                    ExpectedAdmission {
                        op_id: "op-reply-alice-unres",
                        method: "mail.reply",
                        message_id: None,
                    },
                    ExpectedAdmission {
                        op_id: "op-reply-bob",
                        method: "mail.reply",
                        message_id: Some("msg_2"),
                    },
                    ExpectedAdmission {
                        op_id: "op-send-1",
                        method: "mail.send",
                        message_id: Some("msg_1"),
                    },
                ],
                ops: &[
                    ExpectedOp {
                        op_id: "op-ack-1",
                        principal: "agent:bob",
                        method: "mail.ack",
                        state: "Committed",
                        intent_seq: 22,
                        commit_seq: Some(22),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-ack-1-done",
                        principal: "agent:bob",
                        method: "mail.ack",
                        state: "Committed",
                        intent_seq: 23,
                        commit_seq: Some(23),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-read-1",
                        principal: "agent:bob",
                        method: "mail.mark_read",
                        state: "Committed",
                        intent_seq: 13,
                        commit_seq: Some(13),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-read-1-done",
                        principal: "agent:bob",
                        method: "mail.mark_read",
                        state: "Committed",
                        intent_seq: 14,
                        commit_seq: Some(14),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-reply-alice-unres",
                        principal: "agent:alice",
                        method: "mail.reply",
                        state: "UnresolvedAfterDurableIntent",
                        intent_seq: 21,
                        commit_seq: None,
                        executions: 0,
                    },
                    ExpectedOp {
                        op_id: "op-reply-bob",
                        principal: "agent:bob",
                        method: "mail.reply",
                        state: "Committed",
                        intent_seq: 15,
                        commit_seq: Some(18),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-reply-bob-done",
                        principal: "agent:bob",
                        method: "mail.reply",
                        state: "Committed",
                        intent_seq: 20,
                        commit_seq: Some(20),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-send-1",
                        principal: "agent:alice",
                        method: "mail.send",
                        state: "Committed",
                        intent_seq: 7,
                        commit_seq: Some(10),
                        executions: 1,
                    },
                    ExpectedOp {
                        op_id: "op-send-1-done",
                        principal: "agent:alice",
                        method: "mail.send",
                        state: "Committed",
                        intent_seq: 12,
                        commit_seq: Some(12),
                        executions: 1,
                    },
                ],
                forbidden: &[],
            },
        ];

        for case in &cases {
            let caller = match case.principal {
                Some(principal) => {
                    let mut c = Caller::local(principal);
                    c.operator = false;
                    c.session = case.session.map(str::to_owned);
                    c
                }
                None => Caller::local("operator"),
            };
            let plane = atlas.query_for(&caller);

            let ask = |sql: &str| -> (Vec<Vec<JsonValue>>, String) {
                let mut args = vec!["--profile".to_owned(), dir.to_str().unwrap().to_owned()];
                if let Some(principal) = case.principal {
                    args.push("--as".to_owned());
                    args.push(principal.to_owned());
                    if let Some(s) = case.session {
                        args.push("--session".to_owned());
                        args.push(s.to_owned());
                    }
                }
                args.push(sql.to_owned());
                let rep = command(&args);
                let wire = reply::to_wire(&rep);
                assert_eq!(exit_code(&rep), 0, "{}: {wire}", case.label);
                let rows = rep
                    .get("data")
                    .and_then(|d| d.get("untrusted_rows"))
                    .and_then(JsonValue::as_array)
                    .unwrap()
                    .iter()
                    .map(|r| r.as_array().unwrap().to_vec())
                    .collect();
                (rows, wire)
            };

            // 1. Dense visible positions (`1..=applied_seq`) match both spec and plane.
            let (ev_rows, ev_wire) =
                ask("SELECT seq, kind, principal, op_id, payload FROM events ORDER BY seq");
            let plane_applied = plane
                .get("applied_seq")
                .and_then(JsonValue::as_i64)
                .unwrap();
            assert_eq!(
                plane_applied, case.applied_seq,
                "{}: plane applied_seq vs spec",
                case.label
            );
            assert_eq!(
                ev_rows.len() as i64,
                case.applied_seq,
                "{}: atlasd events count vs spec",
                case.label
            );
            for (idx, row) in ev_rows.iter().enumerate() {
                assert_eq!(
                    row[0],
                    JsonValue::Int((idx + 1) as i64),
                    "{}: non-dense seq at index {idx}",
                    case.label
                );
            }
            let (meta_rows, _) = ask("SELECT applied_seq FROM witness_meta");
            assert_eq!(
                meta_rows,
                vec![vec![JsonValue::Int(case.applied_seq)]],
                "{}: witness_meta.applied_seq",
                case.label
            );
            for secret in case.forbidden {
                assert!(
                    !ev_wire.contains(secret),
                    "{}: events reply leaked `{secret}`: {ev_wire}",
                    case.label
                );
            }

            // 2. Sessions (including per-session dense `event_seqs`) match plane.
            let (got_sessions, _) = ask(
                "SELECT session_id, principal, alias, zone_id, posture, valid_from_seq \
                 FROM sessions WHERE valid_to_seq IS NULL ORDER BY session_id",
            );
            let plane_sessions = plane.get("sessions").and_then(JsonValue::as_array).unwrap();
            assert_eq!(
                got_sessions.len(),
                plane_sessions.len(),
                "{}: session count",
                case.label
            );
            for (got_s, want_s) in got_sessions.iter().zip(plane_sessions) {
                assert_eq!(got_s[0], *want_s.get("session_id").unwrap());
                assert_eq!(got_s[1], *want_s.get("principal").unwrap());
                assert_eq!(got_s[2], *want_s.get("alias").unwrap());
                assert_eq!(got_s[3], *want_s.get("zone_id").unwrap());
                assert_eq!(got_s[4], *want_s.get("posture").unwrap());
                let since = got_s[5].as_i64().unwrap();
                let princ = got_s[1].as_str().unwrap();
                let mut got_event_seqs = vec![JsonValue::Int(since)];
                for ev in &ev_rows {
                    let seq = ev[0].as_i64().unwrap();
                    let kind = ev[1].as_str().unwrap();
                    let ev_princ = ev[2].as_str().unwrap();
                    if ev_princ == princ
                        && seq > since
                        && kind != "SessionRegister"
                        && kind != "DepotPublish"
                    {
                        got_event_seqs.push(JsonValue::Int(seq));
                    }
                }
                assert_eq!(
                    JsonValue::Array(got_event_seqs),
                    *want_s.get("event_seqs").unwrap(),
                    "{}: session {} event_seqs mismatch",
                    case.label,
                    got_s[0].as_str().unwrap()
                );
            }

            // 3. Mail rows match both hand-derived spec IDs and plane `query_for`.
            let (got_mail, mail_wire) = ask(
                "SELECT message_id, sender, recipient, idempotency_key, subject, body_digest, deliveries, acked \
                 FROM mail WHERE valid_to_seq IS NULL ORDER BY message_id",
            );
            let plane_mail: Vec<Vec<JsonValue>> = plane
                .get("mail")
                .and_then(JsonValue::as_array)
                .unwrap()
                .iter()
                .map(|m| {
                    vec![
                        m.get("message_id").unwrap().clone(),
                        m.get("sender").unwrap().clone(),
                        m.get("recipient").unwrap().clone(),
                        m.get("idempotency_key").unwrap().clone(),
                        m.get("subject").unwrap().clone(),
                        m.get("body_digest").unwrap().clone(),
                        m.get("delivered_count").unwrap().clone(),
                        JsonValue::Int(i64::from(
                            m.get("acked").and_then(JsonValue::as_bool).unwrap(),
                        )),
                    ]
                })
                .collect();
            assert_eq!(got_mail, plane_mail, "{}: mail vs plane", case.label);
            let got_mail_ids: Vec<&str> = got_mail.iter().map(|r| r[0].as_str().unwrap()).collect();
            assert_eq!(
                got_mail_ids.as_slice(),
                case.mail_ids,
                "{}: mail IDs vs spec",
                case.label
            );
            for secret in case.forbidden {
                assert!(
                    !mail_wire.contains(secret),
                    "{}: mail reply leaked `{secret}`: {mail_wire}",
                    case.label
                );
            }

            // 4. `mail_admissions` rows (including `method`) match hand-derived spec.
            let (got_admissions, _) =
                ask("SELECT op_id, method, message_id FROM mail_admissions ORDER BY op_id");
            let want_admissions: Vec<Vec<JsonValue>> = case
                .admissions
                .iter()
                .map(|adm| {
                    vec![
                        JsonValue::str_val(adm.op_id),
                        JsonValue::str_val(adm.method),
                        adm.message_id.map_or(JsonValue::Null, JsonValue::str_val),
                    ]
                })
                .collect();
            assert_eq!(
                got_admissions, want_admissions,
                "{}: mail_admissions vs spec",
                case.label
            );

            // 5. Depot roots match plane.
            let (got_roots, _) = ask("SELECT domain, root_name, digest, generation, owner \
                 FROM depot_roots WHERE valid_to_seq IS NULL ORDER BY domain, root_name");
            let plane_roots: Vec<Vec<JsonValue>> = plane
                .get("depot_roots")
                .and_then(JsonValue::as_array)
                .unwrap()
                .iter()
                .map(|r| {
                    vec![
                        r.get("domain").unwrap().clone(),
                        r.get("root_name").unwrap().clone(),
                        r.get("digest").unwrap().clone(),
                        r.get("generation").unwrap().clone(),
                        r.get("owner").unwrap().clone(),
                    ]
                })
                .collect();
            assert_eq!(
                got_roots, plane_roots,
                "{}: depot_roots vs plane",
                case.label
            );

            // 6. Operations and dense `intent_seq`/`commit_seq` match BOTH spec AND plane.
            let (got_ops, ops_wire) = ask(
                "SELECT op_id, principal, method, state, intent_seq, commit_seq, executions \
                 FROM operations WHERE valid_to_seq IS NULL ORDER BY op_id",
            );
            let plane_ops: Vec<Vec<JsonValue>> = plane
                .get("operations")
                .and_then(JsonValue::as_array)
                .unwrap()
                .iter()
                .map(|o| {
                    vec![
                        o.get("op_id").unwrap().clone(),
                        o.get("principal").unwrap().clone(),
                        o.get("method").unwrap().clone(),
                        o.get("state").unwrap().clone(),
                        o.get("intent_seq").unwrap().clone(),
                        o.get("commit_seq").unwrap().clone(),
                        o.get("execution_count").unwrap().clone(),
                    ]
                })
                .collect();
            let spec_ops: Vec<Vec<JsonValue>> = case
                .ops
                .iter()
                .map(|op| {
                    vec![
                        JsonValue::str_val(op.op_id),
                        JsonValue::str_val(op.principal),
                        JsonValue::str_val(op.method),
                        JsonValue::str_val(op.state),
                        JsonValue::Int(op.intent_seq),
                        op.commit_seq.map_or(JsonValue::Null, JsonValue::Int),
                        JsonValue::Int(op.executions),
                    ]
                })
                .collect();
            assert_eq!(got_ops, plane_ops, "{}: operations vs plane", case.label);
            assert_eq!(got_ops, spec_ops, "{}: operations vs spec", case.label);
            for secret in case.forbidden {
                assert!(
                    !ops_wire.contains(secret),
                    "{}: operations reply leaked `{secret}`: {ops_wire}",
                    case.label
                );
            }

            // 7. Operator additionally sees the imported letter's NULL `event_seq` and origin.
            if case.principal.is_none() {
                let (imp_rows, _) = ask("SELECT message_id, event_seq, imported FROM mail \
                     WHERE valid_to_seq IS NULL ORDER BY message_id");
                assert_eq!(
                    imp_rows,
                    vec![
                        vec![
                            JsonValue::str_val(imp_id.as_str()),
                            JsonValue::Null,
                            JsonValue::str_val(imp_origin.to_canonical_string()),
                        ],
                        vec![
                            JsonValue::str_val("msg_1"),
                            JsonValue::Int(1),
                            JsonValue::Null,
                        ],
                        vec![
                            JsonValue::str_val("msg_2"),
                            JsonValue::Int(1),
                            JsonValue::Null,
                        ],
                    ],
                    "operator must see imported letter with NULL event_seq and origin"
                );
            }
        }

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn scoped_query_strips_foreign_request_keys_and_agrees_for_peer_readers() {
        use crate::hosted::tests::Log;
        use hosted_plane::slots::SLOT_ACQUIRE_METHOD;
        use hosted_plane::witness::WitnessKind;

        let mut log = Log::new();
        for (who, op, sid, alias) in [
            ("agent:ada", "op-reg-ada", "s-ada", "ada"),
            ("agent:cy", "op-reg-cy", "s-cy", "cy"),
            ("agent:dan", "op-reg-dan", "s-dan", "dan"),
        ] {
            log.add(
                who,
                op,
                WitnessKind::SessionRegister,
                JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(sid)),
                    ("alias", JsonValue::str_val(alias)),
                    ("zone_id", JsonValue::str_val("zone:0")),
                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                ]),
            );
        }

        let req_digest = "blake3:1111111111111111111111111111111111111111111111111111111111111111";
        let req_digest_v1 =
            "blake3:2222222222222222222222222222222222222222222222222222222222222222";
        log.add(
            "agent:ada",
            "op-slot-ada-q1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("idempotency_key", JsonValue::str_val("ada-query-slot-key")),
                ("request_digest", JsonValue::str_val(req_digest)),
                ("request_digest_v1", JsonValue::str_val(req_digest_v1)),
            ]),
        );
        let slot_receipt = JsonValue::obj(vec![
            ("slot_id", JsonValue::str_val("slot-1")),
            ("pool", JsonValue::str_val("build")),
            ("holder", JsonValue::str_val("agent:ada")),
            ("fence_token", JsonValue::from(1_u64)),
            ("expires_at_ms", JsonValue::from(9_000_u64)),
            ("capacity", JsonValue::from(4_u64)),
            ("in_use", JsonValue::from(1_u64)),
            ("advisory_only", JsonValue::Bool(true)),
            ("budget_charged", JsonValue::Bool(false)),
        ]);
        log.add(
            "agent:ada",
            "op-slot-ada-q1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val(SLOT_ACQUIRE_METHOD)),
                ("pool", JsonValue::str_val("build")),
                ("slot_id", JsonValue::str_val("slot-1")),
                ("fence_token", JsonValue::from(1_u64)),
                ("session_id", JsonValue::str_val("s-ada")),
                ("expires_at_ms", JsonValue::from(9_000_u64)),
                ("capacity", JsonValue::from(4_u64)),
                ("idempotency_key", JsonValue::str_val("ada-query-slot-key")),
                ("request_digest", JsonValue::str_val(req_digest)),
                ("receipt", slot_receipt),
            ]),
        );

        let of_req_digest =
            "blake3:3333333333333333333333333333333333333333333333333333333333333333";
        log.add(
            "agent:ada",
            "op-fork-sub-q1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "of_request",
                    JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val("ada-req-q1")),
                        ("principal", JsonValue::str_val("agent:ada")),
                        ("method", JsonValue::str_val("workspace.fork")),
                        ("digest", JsonValue::str_val(of_req_digest)),
                    ]),
                ),
            ]),
        );
        let receipt_req_digest =
            "blake3:4444444444444444444444444444444444444444444444444444444444444444";
        let receipt_rdv1 =
            "blake3:5555555555555555555555555555555555555555555555555555555555555555";
        let receipt_of_req_digest =
            "blake3:6666666666666666666666666666666666666666666666666666666666666666";
        let hidden_top_of_req_digest =
            "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let hidden_receipt_of_req_digest =
            "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let edit_key_v1 = "blake3:7777777777777777777777777777777777777777777777777777777777777777";
        let edit_args_digest =
            "blake3:8888888888888888888888888888888888888888888888888888888888888888";
        let edit_args_only =
            "blake3:9999999999999999999999999999999999999999999999999999999999999999";

        log.add(
            "agent:ada",
            "op-fork-sub-q1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b1")),
                        (
                            "idempotency_key",
                            JsonValue::str_val("ada-query-receipt-key"),
                        ),
                        ("request_digest", JsonValue::str_val(receipt_req_digest)),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-fork-rdv1-q1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b2")),
                        ("request_digest_v1", JsonValue::str_val(receipt_rdv1)),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-fork-ofreq-q1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b3")),
                        (
                            "of_request",
                            JsonValue::obj(vec![
                                ("op_id", JsonValue::str_val("ada-req-rec-q1")),
                                ("principal", JsonValue::str_val("agent:ada")),
                                ("method", JsonValue::str_val("workspace.fork")),
                                ("digest", JsonValue::str_val(receipt_of_req_digest)),
                            ]),
                        ),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-fork-top-hidden-q1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "of_request",
                    JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val("ada-hidden-top-req-q1")),
                        ("principal", JsonValue::str_val("agent:ada")),
                        ("method", JsonValue::str_val("workspace.swarm.run")),
                        ("digest", JsonValue::str_val(hidden_top_of_req_digest)),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-fork-hidden-ofreq-q1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.fork")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("branch", JsonValue::str_val("b4")),
                        (
                            "of_request",
                            JsonValue::obj(vec![
                                ("op_id", JsonValue::str_val("ada-hidden-rec-req-q1")),
                                ("principal", JsonValue::str_val("agent:ada")),
                                ("method", JsonValue::str_val("workspace.swarm.run")),
                                ("digest", JsonValue::str_val(hidden_receipt_of_req_digest)),
                            ]),
                        ),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-edit-ada-q1",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                ("path", JsonValue::str_val("src/a.rs")),
                ("edit_key_v1", JsonValue::str_val(edit_key_v1)),
                ("edit_args_digest", JsonValue::str_val(edit_args_digest)),
            ]),
        );
        log.add(
            "agent:ada",
            "op-edit-ada-q1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("workspace.edit")),
                        ("path", JsonValue::str_val("src/a.rs")),
                        ("edit_key_v1", JsonValue::str_val(edit_key_v1)),
                        ("edit_args_digest", JsonValue::str_val(edit_args_digest)),
                    ]),
                ),
            ]),
        );
        log.add(
            "agent:ada",
            "op-edit-args-only-q1",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("workspace.edit")),
                (
                    "receipt",
                    JsonValue::obj(vec![
                        ("action", JsonValue::str_val("workspace.edit")),
                        ("path", JsonValue::str_val("src/b.rs")),
                        ("edit_args_digest", JsonValue::str_val(edit_args_only)),
                    ]),
                ),
            ]),
        );

        let dir = write_log_profile("foreign-req-keys", &log.records);
        let dir_str = dir.to_str().unwrap();

        // Scoped copies opened for equal-rights peers have identical store digests.
        let cy_store = open_scoped(
            &dir,
            &Scope {
                principal: "agent:cy".into(),
                session: Some("s-cy".into()),
            },
            None,
        )
        .unwrap();
        let dan_store = open_scoped(
            &dir,
            &Scope {
                principal: "agent:dan".into(),
                session: Some("s-dan".into()),
            },
            None,
        )
        .unwrap();
        assert_eq!(cy_store.digest().unwrap(), dan_store.digest().unwrap());

        let run_as = |who: Option<(&str, &str)>, sql: &str, verifiable: bool| -> JsonValue {
            let mut args = vec!["--profile".to_owned(), dir_str.to_owned()];
            if let Some((principal, session)) = who {
                args.push("--as".to_owned());
                args.push(principal.to_owned());
                args.push("--session".to_owned());
                args.push(session.to_owned());
            }
            if verifiable {
                args.push("--verifiable".to_owned());
            }
            args.push(sql.to_owned());
            command(&args)
        };

        let forbidden = [
            "idempotency_key",
            "request_digest",
            "request_digest_v1",
            "edit_key_v1",
            "edit_args_digest",
            "ada-query-slot-key",
            "ada-query-receipt-key",
            "ada-hidden-top-req-q1",
            "ada-hidden-rec-req-q1",
            req_digest,
            req_digest_v1,
            of_req_digest,
            receipt_req_digest,
            receipt_rdv1,
            receipt_of_req_digest,
            hidden_top_of_req_digest,
            hidden_receipt_of_req_digest,
            edit_key_v1,
            edit_args_digest,
            edit_args_only,
        ];

        let ev_sql = "SELECT seq, op_id, payload FROM events ORDER BY seq, op_id, payload";
        let op_sql = "SELECT op_id, receipt FROM operations WHERE valid_to_seq IS NULL ORDER BY op_id, receipt";

        let cy_ev = run_as(Some(("agent:cy", "s-cy")), ev_sql, true);
        let dan_ev = run_as(Some(("agent:dan", "s-dan")), ev_sql, false);
        let ada_ev = run_as(Some(("agent:ada", "s-ada")), ev_sql, false);
        let oper_ev = run_as(None, ev_sql, false);
        for rep in [&cy_ev, &dan_ev, &ada_ev, &oper_ev] {
            assert_eq!(exit_code(rep), 0, "{rep:?}");
        }
        assert_eq!(cy_ev.get("data"), dan_ev.get("data"));
        let cy_ev_wire = cy_ev.to_canonical_string();
        for op_id in [
            "op-slot-ada-q1",
            "op-fork-sub-q1",
            "op-fork-rdv1-q1",
            "op-fork-ofreq-q1",
            "op-fork-top-hidden-q1",
            "op-fork-hidden-ofreq-q1",
            "op-edit-ada-q1",
            "op-edit-args-only-q1",
        ] {
            assert!(
                cy_ev_wire.contains(op_id),
                "scoped events query must keep `{op_id}`"
            );
        }
        for secret in forbidden {
            assert!(
                !cy_ev_wire.contains(secret),
                "scoped events query leaked `{secret}`: {cy_ev_wire}"
            );
        }
        let cy_ev_rows = cy_ev
            .get("data")
            .and_then(|d| d.get("untrusted_rows"))
            .and_then(JsonValue::as_array)
            .expect("cy events untrusted_rows");
        let mut saw_ev_visible_top = false;
        let mut saw_ev_visible_nested = false;
        let mut saw_ev_hidden_top = false;
        let mut saw_ev_hidden_nested = false;
        for row in cy_ev_rows {
            let cols = row.as_array().expect("event row array");
            let op_id = cols[1].as_str().expect("events.op_id");
            let payload = hosted_plane::json::parse_json(cols[2].as_str().expect("events.payload"))
                .expect("parse events.payload");
            if op_id == "op-fork-sub-q1" && payload.get("receipt").is_none() {
                assert_eq!(
                    payload.get("of_request"),
                    Some(&JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val("ada-req-q1")),
                        ("principal", JsonValue::str_val("agent:ada")),
                        ("method", JsonValue::str_val("workspace.fork")),
                    ])),
                    "visible foreign top-level of_request must keep exactly op_id, principal, method without digest"
                );
                saw_ev_visible_top = true;
            }
            if op_id == "op-fork-ofreq-q1" {
                assert_eq!(
                    payload.get("receipt").and_then(|r| r.get("of_request")),
                    Some(&JsonValue::obj(vec![
                        ("op_id", JsonValue::str_val("ada-req-rec-q1")),
                        ("principal", JsonValue::str_val("agent:ada")),
                        ("method", JsonValue::str_val("workspace.fork")),
                    ])),
                    "visible foreign nested of_request must keep exactly op_id, principal, method without digest"
                );
                saw_ev_visible_nested = true;
            }
            if op_id == "op-fork-top-hidden-q1" {
                assert!(
                    payload.get("of_request").is_none(),
                    "hidden foreign top-level of_request must be stripped whole: {payload:?}"
                );
                saw_ev_hidden_top = true;
            }
            if op_id == "op-fork-hidden-ofreq-q1" {
                assert!(
                    payload
                        .get("receipt")
                        .and_then(|r| r.get("of_request"))
                        .is_none(),
                    "hidden foreign nested of_request must be stripped whole: {payload:?}"
                );
                saw_ev_hidden_nested = true;
            }
        }
        assert!(
            saw_ev_visible_top
                && saw_ev_visible_nested
                && saw_ev_hidden_top
                && saw_ev_hidden_nested
        );
        for (who, rep) in [("ada", &ada_ev), ("operator", &oper_ev)] {
            let wire = rep.to_canonical_string();
            for expected in forbidden {
                assert!(
                    wire.contains(expected),
                    "{who} events must keep `{expected}`"
                );
            }
            assert!(
                wire.contains("of_request"),
                "{who} events must keep `of_request`"
            );
        }

        let cy_ops = run_as(Some(("agent:cy", "s-cy")), op_sql, true);
        let dan_ops = run_as(Some(("agent:dan", "s-dan")), op_sql, false);
        let ada_ops = run_as(Some(("agent:ada", "s-ada")), op_sql, false);
        let oper_ops = run_as(None, op_sql, false);
        for rep in [&cy_ops, &dan_ops, &ada_ops, &oper_ops] {
            assert_eq!(exit_code(rep), 0, "{rep:?}");
        }
        assert_eq!(cy_ops.get("data"), dan_ops.get("data"));
        let cy_ops_wire = cy_ops.to_canonical_string();
        for op_id in [
            "op-slot-ada-q1",
            "op-fork-sub-q1",
            "op-fork-rdv1-q1",
            "op-fork-ofreq-q1",
            "op-fork-top-hidden-q1",
            "op-fork-hidden-ofreq-q1",
            "op-edit-ada-q1",
            "op-edit-args-only-q1",
        ] {
            assert!(
                cy_ops_wire.contains(op_id),
                "scoped operations query must keep `{op_id}`"
            );
        }
        for secret in forbidden {
            assert!(
                !cy_ops_wire.contains(secret),
                "scoped operations query leaked `{secret}`: {cy_ops_wire}"
            );
        }
        let cy_op_rows = cy_ops
            .get("data")
            .and_then(|d| d.get("untrusted_rows"))
            .and_then(JsonValue::as_array)
            .expect("cy operations untrusted_rows");
        let mut saw_op_visible_nested = false;
        let mut saw_op_hidden_nested = false;
        for row in cy_op_rows {
            let cols = row.as_array().expect("operation row array");
            let op_id = cols[0].as_str().expect("operations.op_id");
            if let Some(receipt_str) = cols[1].as_str() {
                let receipt =
                    hosted_plane::json::parse_json(receipt_str).expect("parse operations.receipt");
                if op_id == "op-fork-ofreq-q1" {
                    assert_eq!(
                        receipt.get("of_request"),
                        Some(&JsonValue::obj(vec![
                            ("op_id", JsonValue::str_val("ada-req-rec-q1")),
                            ("principal", JsonValue::str_val("agent:ada")),
                            ("method", JsonValue::str_val("workspace.fork")),
                        ])),
                        "visible foreign operations.receipt of_request must keep exactly op_id, principal, method without digest"
                    );
                    saw_op_visible_nested = true;
                }
                if op_id == "op-fork-hidden-ofreq-q1" {
                    assert!(
                        receipt.get("of_request").is_none(),
                        "hidden foreign operations.receipt of_request must be stripped whole: {receipt:?}"
                    );
                    saw_op_hidden_nested = true;
                }
            }
        }
        assert!(saw_op_visible_nested && saw_op_hidden_nested);
        for (who, rep) in [("ada", &ada_ops), ("operator", &oper_ops)] {
            let wire = rep.to_canonical_string();
            for expected in [
                "idempotency_key",
                "request_digest",
                "request_digest_v1",
                "of_request",
                "edit_key_v1",
                "edit_args_digest",
                "ada-query-receipt-key",
                "ada-req-rec-q1",
                "ada-hidden-rec-req-q1",
                receipt_req_digest,
                receipt_rdv1,
                receipt_of_req_digest,
                hidden_receipt_of_req_digest,
                edit_key_v1,
                edit_args_digest,
                edit_args_only,
            ] {
                assert!(
                    wire.contains(expected),
                    "{who} operations receipts must keep `{expected}`"
                );
            }
        }

        // Verifiable scoped receipts over stripped foreign records verify cleanly
        // for both `events` and `operations` queries.
        for (tag, sql, reply) in [("events", ev_sql, &cy_ev), ("operations", op_sql, &cy_ops)] {
            let receipt = reply
                .get("meta")
                .and_then(|m| m.get("receipt"))
                .unwrap_or_else(|| {
                    panic!("verifiable scoped `{tag}` query must emit meta.receipt")
                });
            let receipt_path = dir.join(format!("cy-{tag}-receipt.json"));
            fs::write(&receipt_path, receipt.to_canonical_string()).unwrap();
            let verify_reply = crate::verify::command(&[
                "--profile".to_owned(),
                dir_str.to_owned(),
                "--receipt".to_owned(),
                receipt_path.to_str().unwrap().to_owned(),
                "--sql".to_owned(),
                sql.to_owned(),
                "--as".to_owned(),
                "agent:cy".to_owned(),
                "--session".to_owned(),
                "s-cy".to_owned(),
            ]);
            assert_eq!(exit_code(&verify_reply), 0, "{tag}: {verify_reply:?}");
            assert_eq!(
                verify_reply
                    .get("data")
                    .and_then(|d| d.get("verdict"))
                    .and_then(JsonValue::as_str),
                Some("matches"),
                "{tag}: {verify_reply:?}"
            );
        }

        drop(fs::remove_dir_all(&dir));
    }
}
