//! Verifiable query receipts (`--verifiable`) and independent verification (`atlasd verify`,
//! `fos-gcl9`, plan §20.5).

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fsqlite::SqliteValue;
use fsqlite_ast::{
    ColumnRef, Expr, FromClause, FunctionArgs, InSet, JoinConstraint, LikeOp, LimitClause, Literal,
    OrderingTerm, ResultColumn, SelectCore, SelectStatement, TableOrSubquery,
};
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::reply;
use hosted_plane::witness::{GENESIS_HASH, HostedWitness};

use crate::hosted::{self, AssembleError, Scope};
use crate::query::{self, Answer, Limits, QueryError};
use crate::store::Row;

pub const USAGE: &str = "atlasd verify --profile DIR --receipt FILE --sql \"SELECT ...\" \
    [--params JSON] [--as PRINCIPAL [--session ID]] [--seconds N]";

pub const RECEIPT_VERSION: i64 = 1;
const VERIFY_SCHEMA: &str = "fos.atlas.verify.v1";
const WITNESS_FILE: &str = "witness.log";
const MAX_RECEIPT_BYTES: usize = 64 * 1024;
const MAX_PARAMS_BYTES: usize = 64 * 1024;
const MAX_PARAMS_COUNT: usize = 128;
const MAX_SCOPE_LEN: usize = 256;
const UNKNOWN_RECEIPT_MSG: &str = "receipt is unknown or outside the verifier's visibility";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptHeader {
    pub version: i64,
    pub schema_version: i64,
    pub anchor_seq: i64,
    pub anchor_hash: String,
    pub scope: Option<Scope>,
    pub statement_digest: String,
    pub limit_rows: usize,
    pub limit_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub header: ReceiptHeader,
    pub truncated_by: Option<String>,
    pub result_digest: String,
}

impl Receipt {
    pub fn build(header: ReceiptHeader, answer: &Answer) -> Self {
        let digest = result_digest(&header, &answer.columns, &answer.rows, answer.cut_by);
        Self {
            header,
            truncated_by: answer.cut_by.map(str::to_owned),
            result_digest: digest,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let anchor_key = if self.header.scope.is_some() {
            "position"
        } else {
            "seq"
        };
        let anchor = JsonValue::obj(vec![
            (anchor_key, JsonValue::Int(self.header.anchor_seq)),
            ("hash", JsonValue::str_val(&self.header.anchor_hash)),
        ]);
        let scope = self
            .header
            .scope
            .as_ref()
            .map_or(JsonValue::Null, Scope::to_json);
        let limits = JsonValue::obj(vec![
            ("rows", JsonValue::Int(self.header.limit_rows as i64)),
            ("bytes", JsonValue::Int(self.header.limit_bytes as i64)),
            (
                "truncated_by",
                self.truncated_by
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::str_val),
            ),
        ]);
        JsonValue::obj(vec![
            ("version", JsonValue::Int(self.header.version)),
            ("schema_version", JsonValue::Int(self.header.schema_version)),
            ("anchor", anchor),
            ("scope", scope),
            (
                "statement_digest",
                JsonValue::str_val(&self.header.statement_digest),
            ),
            ("limits", limits),
            ("result_digest", JsonValue::str_val(&self.result_digest)),
        ])
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifiabilityError {
    NonDeterministic(String),
    Unordered(String),
}

impl fmt::Display for VerifiabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonDeterministic(what) => {
                write!(f, "--verifiable refuses non-deterministic SQL ({what})")
            }
            Self::Unordered(what) => {
                write!(
                    f,
                    "--verifiable refuses SQL without fixed row order ({what})"
                )
            }
        }
    }
}

/// Pure scalar functions whose result depends solely on their arguments across
/// platforms and engine versions (allowlist; any unlisted function is refused).
fn is_allowed_scalar_fn(lower: &str) -> bool {
    matches!(
        lower,
        // Core math & zero-blob
        "abs"
            | "sign"
            | "round"
            | "ceil"
            | "ceiling"
            | "floor"
            | "trunc"
            | "mod"
            | "sqrt"
            | "zeroblob"
            // String & blob
            | "lower"
            | "upper"
            | "length"
            | "octet_length"
            | "trim"
            | "ltrim"
            | "rtrim"
            | "replace"
            | "substr"
            | "substring"
            | "instr"
            | "char"
            | "unicode"
            | "unistr"
            | "hex"
            | "unhex"
            | "quote"
            | "unistr_quote"
            | "format"
            | "printf"
            | "concat"
            | "concat_ws"
            | "like"
            | "glob"
            // Conditional & type
            | "coalesce"
            | "ifnull"
            | "nullif"
            | "iif"
            | "if"
            | "typeof"
            // JSON1 pure scalar functions
            | "json"
            | "json_valid"
            | "json_type"
            | "json_extract"
            | "json_array"
            | "json_object"
            | "json_quote"
            | "json_set"
            | "json_insert"
            | "json_array_insert"
            | "json_replace"
            | "json_remove"
            | "json_patch"
            | "json_array_length"
            | "json_error_position"
            | "json_pretty"
            | "jsonb"
            | "jsonb_extract"
            | "jsonb_array"
            | "jsonb_object"
            | "jsonb_set"
            | "jsonb_insert"
            | "jsonb_array_insert"
            | "jsonb_replace"
            | "jsonb_remove"
            | "jsonb_patch"
    )
}

fn is_order_sensitive_agg(lower: &str) -> bool {
    matches!(lower, "group_concat" | "string_agg")
}

fn is_order_independent_agg(lower: &str, args: &FunctionArgs) -> bool {
    match lower {
        "count" => {
            matches!(args, FunctionArgs::Star)
                || matches!(args, FunctionArgs::List(xs) if xs.len() <= 1)
        }
        "sum" | "total" | "avg" => matches!(args, FunctionArgs::List(xs) if xs.len() == 1),
        "min" | "max" => matches!(args, FunctionArgs::List(xs) if xs.len() == 1),
        _ => false,
    }
}

fn is_aggregate_call(name: &str, args: &FunctionArgs) -> bool {
    let lower = name.to_ascii_lowercase();
    is_order_independent_agg(&lower, args) || is_order_sensitive_agg(&lower)
}

fn is_const_separator(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Literal(
            Literal::String(_)
                | Literal::Integer(_)
                | Literal::Float(_)
                | Literal::Blob(_)
                | Literal::Null
                | Literal::True
                | Literal::False,
            _
        ) | Expr::Placeholder(_, _)
    )
}

fn is_disallowed_table_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("pragma_")
        || matches!(
            lower.as_str(),
            "sqlite_dbpage"
                | "sqlite_dbdata"
                | "sqlite_stmt"
                | "dbstat"
                | "generate_series"
                | "completion"
                | "json_each"
                | "json_tree"
        )
}

fn opt_str_eq_ci(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
        _ => false,
    }
}

fn opt_expr_eq_ci(a: Option<&Expr>, b: Option<&Expr>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => expr_eq_ci(x, y),
        _ => false,
    }
}

fn ordering_eq_ci(a: &OrderingTerm, b: &OrderingTerm) -> bool {
    a.direction == b.direction && a.nulls == b.nulls && expr_eq_ci(&a.expr, &b.expr)
}

fn func_args_eq_ci(a: &FunctionArgs, b: &FunctionArgs) -> bool {
    match (a, b) {
        (FunctionArgs::Star, FunctionArgs::Star) => true,
        (FunctionArgs::List(xs), FunctionArgs::List(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| expr_eq_ci(x, y))
        }
        _ => false,
    }
}

fn in_set_eq_ci(a: &InSet, b: &InSet) -> bool {
    match (a, b) {
        (InSet::List(xs), InSet::List(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| expr_eq_ci(x, y))
        }
        (InSet::Table(ta), InSet::Table(tb)) => {
            opt_str_eq_ci(ta.schema.as_deref(), tb.schema.as_deref())
                && ta.name.eq_ignore_ascii_case(&tb.name)
        }
        (InSet::Subquery(qa), InSet::Subquery(qb)) => qa == qb,
        _ => false,
    }
}

/// Span-ignoring structural expression equality with ASCII case-insensitive SQL identifiers.
fn expr_eq_ci(a: &Expr, b: &Expr) -> bool {
    match (a, b) {
        (Expr::Literal(la, _), Expr::Literal(lb, _)) => la == lb,
        (Expr::Column(ca, _), Expr::Column(cb, _)) => {
            opt_str_eq_ci(ca.schema.as_deref(), cb.schema.as_deref())
                && opt_str_eq_ci(ca.table.as_deref(), cb.table.as_deref())
                && ca.column.eq_ignore_ascii_case(&cb.column)
        }
        (
            Expr::BinaryOp {
                left: la,
                op: oa,
                right: ra,
                ..
            },
            Expr::BinaryOp {
                left: lb,
                op: ob,
                right: rb,
                ..
            },
        ) => oa == ob && expr_eq_ci(la, lb) && expr_eq_ci(ra, rb),
        (
            Expr::UnaryOp {
                op: oa, expr: ea, ..
            },
            Expr::UnaryOp {
                op: ob, expr: eb, ..
            },
        ) => oa == ob && expr_eq_ci(ea, eb),
        (
            Expr::Between {
                expr: ea,
                low: la,
                high: ha,
                not: na,
                ..
            },
            Expr::Between {
                expr: eb,
                low: lb,
                high: hb,
                not: nb,
                ..
            },
        ) => na == nb && expr_eq_ci(ea, eb) && expr_eq_ci(la, lb) && expr_eq_ci(ha, hb),
        (
            Expr::In {
                expr: ea,
                set: sa,
                not: na,
                ..
            },
            Expr::In {
                expr: eb,
                set: sb,
                not: nb,
                ..
            },
        ) => na == nb && expr_eq_ci(ea, eb) && in_set_eq_ci(sa, sb),
        (
            Expr::Like {
                expr: ea,
                pattern: pa,
                escape: xa,
                op: oa,
                not: na,
                ..
            },
            Expr::Like {
                expr: eb,
                pattern: pb,
                escape: xb,
                op: ob,
                not: nb,
                ..
            },
        ) => {
            oa == ob
                && na == nb
                && expr_eq_ci(ea, eb)
                && expr_eq_ci(pa, pb)
                && opt_expr_eq_ci(xa.as_deref(), xb.as_deref())
        }
        (
            Expr::Case {
                operand: oa,
                whens: wa,
                else_expr: ea,
                ..
            },
            Expr::Case {
                operand: ob,
                whens: wb,
                else_expr: eb,
                ..
            },
        ) => {
            opt_expr_eq_ci(oa.as_deref(), ob.as_deref())
                && wa.len() == wb.len()
                && wa
                    .iter()
                    .zip(wb)
                    .all(|((w1, t1), (w2, t2))| expr_eq_ci(w1, w2) && expr_eq_ci(t1, t2))
                && opt_expr_eq_ci(ea.as_deref(), eb.as_deref())
        }
        (
            Expr::Cast {
                expr: ea,
                type_name: ta,
                ..
            },
            Expr::Cast {
                expr: eb,
                type_name: tb,
                ..
            },
        ) => expr_eq_ci(ea, eb) && ta.cast_type().eq_ignore_ascii_case(&tb.cast_type()),
        (
            Expr::FunctionCall {
                name: na,
                args: aa,
                distinct: da,
                order_by: oa,
                filter: fa,
                over: va,
                ..
            },
            Expr::FunctionCall {
                name: nb,
                args: ab,
                distinct: db,
                order_by: ob,
                filter: fb,
                over: vb,
                ..
            },
        ) => {
            na.eq_ignore_ascii_case(nb)
                && da == db
                && func_args_eq_ci(aa, ab)
                && oa.len() == ob.len()
                && oa.iter().zip(ob).all(|(x, y)| ordering_eq_ci(x, y))
                && opt_expr_eq_ci(fa.as_deref(), fb.as_deref())
                && va == vb
        }
        (
            Expr::Collate {
                expr: ea,
                collation: ca,
                ..
            },
            Expr::Collate {
                expr: eb,
                collation: cb,
                ..
            },
        ) => ca.eq_ignore_ascii_case(cb) && expr_eq_ci(ea, eb),
        (
            Expr::IsNull {
                expr: ea, not: na, ..
            },
            Expr::IsNull {
                expr: eb, not: nb, ..
            },
        ) => na == nb && expr_eq_ci(ea, eb),
        (
            Expr::JsonAccess {
                expr: ea,
                path: pa,
                arrow: aa,
                ..
            },
            Expr::JsonAccess {
                expr: eb,
                path: pb,
                arrow: ab,
                ..
            },
        ) => aa == ab && expr_eq_ci(ea, eb) && expr_eq_ci(pa, pb),
        (Expr::RowValue(xa, _), Expr::RowValue(xb, _)) => {
            xa.len() == xb.len() && xa.iter().zip(xb).all(|(x, y)| expr_eq_ci(x, y))
        }
        (Expr::Placeholder(pa, _), Expr::Placeholder(pb, _)) => pa == pb,
        (Expr::Exists { .. }, Expr::Exists { .. })
        | (Expr::Subquery(_, _), Expr::Subquery(_, _))
        | (Expr::Raise { .. }, Expr::Raise { .. })
        | (Expr::BoundOuterValue { .. }, Expr::BoundOuterValue { .. }) => a == b,
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectContext {
    TopLevel,
    Subquery,
    ScalarSubquery,
}

#[derive(Clone, Copy)]
struct Enclosing<'a> {
    has_from: bool,
    from_names: &'a [String],
}

#[derive(Clone, Copy)]
struct OuterGroup<'a> {
    outer_from: &'a [String],
    grouped: &'a [&'a Expr],
}

pub fn check_verifiable(select: &SelectStatement) -> Result<(), VerifiabilityError> {
    query::check_select_depth(select).map_err(|max| {
        VerifiabilityError::NonDeterministic(format!("SQL nesting depth exceeds maximum of {max}"))
    })?;
    let top = Enclosing {
        has_from: false,
        from_names: &[],
    };
    check_select_ast(select, SelectContext::TopLevel, top)
}

fn check_select_ast(
    select: &SelectStatement,
    ctx: SelectContext,
    enclosing: Enclosing<'_>,
) -> Result<(), VerifiabilityError> {
    if let Some(with) = &select.with {
        for cte in &with.ctes {
            check_select_ast(&cte.query, SelectContext::Subquery, enclosing)?;
        }
    }
    let single_core = select.body.compounds.is_empty();
    let core_order_by = if single_core {
        select.order_by.as_slice()
    } else {
        &[]
    };
    check_select_core(&select.body.select, core_order_by, enclosing)?;
    for (_, core) in &select.body.compounds {
        check_select_core(core, &[], enclosing)?;
    }

    let (order_local, order_has_from) =
        if single_core && let SelectCore::Select { from, .. } = &select.body.select {
            (from_names_of(from.as_ref()), from.is_some())
        } else {
            (Vec::new(), false)
        };
    let order_child_names = extend_names(enclosing.from_names, &order_local);
    let order_child_enclosing = Enclosing {
        has_from: enclosing.has_from || order_has_from,
        from_names: &order_child_names,
    };
    for term in &select.order_by {
        check_expr(&term.expr, &order_local, enclosing, order_child_enclosing)?;
    }
    if let Some(limit) = &select.limit {
        check_expr(&limit.limit, &[], enclosing, enclosing)?;
        if let Some(offset) = &limit.offset {
            check_expr(offset, &[], enclosing, enclosing)?;
        }
    }
    if single_core
        && let SelectCore::Select {
            columns,
            from,
            group_by,
            having,
            ..
        } = &select.body.select
    {
        check_order_by_bare_columns(
            columns,
            from.as_ref(),
            group_by,
            having.as_deref(),
            &select.order_by,
        )?;
    }

    match ctx {
        SelectContext::TopLevel => {
            if !is_ordered_without_order_by(select) {
                check_order_by_covers_columns(select, "top-level query")?;
            }
        }
        SelectContext::ScalarSubquery => {
            if !is_scalar_subquery_at_most_one_row(select) {
                if !is_limit_at_most_one(select.limit.as_ref()) {
                    return Err(VerifiabilityError::Unordered(
                        "scalar subquery must be an ungrouped aggregate or have LIMIT 1 with an ORDER BY naming every result column".to_owned(),
                    ));
                }
                check_order_by_covers_columns(select, "scalar subquery")?;
            }
        }
        SelectContext::Subquery => {
            if select.limit.is_some() && !is_ordered_without_order_by(select) {
                check_order_by_covers_columns(select, "subquery with LIMIT/OFFSET")?;
            }
        }
    }
    Ok(())
}

fn is_limit_at_most_one(limit: Option<&LimitClause>) -> bool {
    matches!(
        limit,
        Some(LimitClause {
            limit: Expr::Literal(Literal::Integer(0 | 1), _),
            ..
        })
    )
}

fn is_scalar_subquery_at_most_one_row(select: &SelectStatement) -> bool {
    if !select.body.compounds.is_empty() {
        return false;
    }
    match &select.body.select {
        SelectCore::Values(values) => values.rows().len() <= 1,
        SelectCore::Select { .. } => is_ordered_without_order_by(select),
    }
}

fn is_ordered_without_order_by(select: &SelectStatement) -> bool {
    if !select.body.compounds.is_empty() {
        return false;
    }
    match &select.body.select {
        SelectCore::Values(_) => true,
        SelectCore::Select { from: None, .. } => true,
        SelectCore::Select {
            from: Some(_),
            group_by,
            columns,
            ..
        } => {
            if !group_by.is_empty() || columns.is_empty() {
                return false;
            }
            let mut saw_aggregate = false;
            for col in columns {
                let ResultColumn::Expr { expr, .. } = col else {
                    return false;
                };
                if expr_has_bare_column(expr) {
                    return false;
                }
                if expr_has_ungrouped_aggregate(expr) {
                    saw_aggregate = true;
                }
            }
            saw_aggregate
        }
    }
}

fn check_order_by_covers_columns(
    select: &SelectStatement,
    context: &str,
) -> Result<(), VerifiabilityError> {
    for core in
        std::iter::once(&select.body.select).chain(select.body.compounds.iter().map(|(_, c)| c))
    {
        if let SelectCore::Select { columns, .. } = core
            && columns
                .iter()
                .any(|c| matches!(c, ResultColumn::Star | ResultColumn::TableStar(_)))
        {
            return Err(VerifiabilityError::Unordered(format!(
                "{context} refuses SELECT * / table.*; write out the result columns explicitly"
            )));
        }
    }

    enum TargetCol<'a> {
        Expr {
            expr: &'a Expr,
            alias: Option<&'a str>,
            label: String,
        },
        OrdinalOnly {
            alias: String,
            label: String,
        },
    }

    let targets: Vec<TargetCol<'_>> = match &select.body.select {
        SelectCore::Select { columns, .. } => columns
            .iter()
            .map(|col| match col {
                ResultColumn::Expr { expr, alias } => {
                    let label = alias.clone().unwrap_or_else(|| expr.to_string());
                    TargetCol::Expr {
                        expr,
                        alias: alias.as_deref(),
                        label,
                    }
                }
                ResultColumn::Star | ResultColumn::TableStar(_) => unreachable!(),
            })
            .collect(),
        SelectCore::Values(values) => {
            let Some(first_row) = values.rows().first() else {
                return Ok(());
            };
            (1..=first_row.len())
                .map(|i| TargetCol::OrdinalOnly {
                    alias: format!("column{i}"),
                    label: format!("column{i}"),
                })
                .collect()
        }
    };

    // Copies of one expression are equal in every row, but only inside a single SELECT: in a
    // compound each arm puts its own expression into the column.
    let is_compound = !select.body.compounds.is_empty();
    let same_expr = |idx: usize| -> Vec<usize> {
        let TargetCol::Expr { expr: named, .. } = &targets[idx] else {
            return vec![idx];
        };
        targets
            .iter()
            .enumerate()
            .filter(|(i, t)| {
                *i == idx
                    || (!is_compound
                        && matches!(t, TargetCol::Expr { expr, .. } if expr_eq_ci(named, expr)))
            })
            .map(|(i, _)| i)
            .collect()
    };

    let mut covered = vec![false; targets.len()];
    for term in &select.order_by {
        // The result columns this term may name; more than one name is ambiguous.
        let named: Vec<usize> = if let Expr::Literal(Literal::Integer(n), _) = &term.expr {
            // 1. By 1-based column number.
            usize::try_from(*n)
                .ok()
                .and_then(|n| n.checked_sub(1))
                .filter(|&i| i < targets.len())
                .into_iter()
                .collect()
        } else {
            // 2. By alias. An alias hides a column of the same name, so a bare name that is an
            //    alias never counts as the expression in another result column.
            let by_alias: Vec<usize> = match bare_name(&term.expr) {
                Some(name) => targets
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| match t {
                        TargetCol::Expr { alias, .. } => {
                            alias.is_some_and(|a| a.eq_ignore_ascii_case(name))
                        }
                        TargetCol::OrdinalOnly { alias, .. } => alias.eq_ignore_ascii_case(name),
                    })
                    .map(|(i, _)| i)
                    .collect(),
                None => Vec::new(),
            };
            if by_alias.is_empty() {
                // 3. By the same expression.
                let by_expr: Vec<usize> = targets
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| {
                        matches!(t, TargetCol::Expr { expr, .. } if expr_eq_ci(&term.expr, expr))
                    })
                    .map(|(i, _)| i)
                    .collect();
                if is_compound {
                    by_expr
                } else {
                    by_expr.into_iter().take(1).collect()
                }
            } else {
                by_alias
            }
        };
        if let [idx] = named[..] {
            for i in same_expr(idx) {
                covered[i] = true;
            }
        }
    }

    let missing: Vec<&str> = targets
        .iter()
        .zip(covered.iter())
        .filter_map(|(t, &ok)| {
            (!ok).then_some(match t {
                TargetCol::Expr { label, .. } | TargetCol::OrdinalOnly { label, .. } => {
                    label.as_str()
                }
            })
        })
        .collect();
    if !missing.is_empty() {
        return Err(VerifiabilityError::Unordered(format!(
            "{context} ORDER BY is missing result column(s): {}",
            missing.join(", ")
        )));
    }
    Ok(())
}

/// The name of an unqualified column reference.
fn bare_name(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Column(
            ColumnRef {
                schema: None,
                table: None,
                column,
            },
            _,
        ) => Some(column),
        _ => None,
    }
}

/// The expressions that have one value in each group.
///
/// In `GROUP BY` a column hides an alias of the same name, the other way round than in `ORDER BY`.
/// This check does not know which columns exist, so it refuses a name that could be either.
fn resolve_grouped_exprs<'a>(
    columns: &'a [ResultColumn],
    group_by: &'a [Expr],
) -> Result<Vec<&'a Expr>, VerifiabilityError> {
    let mut grouped: Vec<&'a Expr> = Vec::with_capacity(group_by.len() * 2);
    for g in group_by {
        if let Some(name) = bare_name(g)
            && columns.iter().any(|c| {
                matches!(c, ResultColumn::Expr { expr, alias: Some(a) }
                    if a.eq_ignore_ascii_case(name) && !expr_eq_ci(expr, g))
            })
        {
            return Err(VerifiabilityError::Unordered(format!(
                "GROUP BY `{name}` is also the alias of another expression; write the number of the result column or the expression"
            )));
        }
        grouped.push(g);
        if let Expr::Literal(Literal::Integer(n), _) = g
            && *n >= 1
            && let Some(ResultColumn::Expr { expr, .. }) =
                usize::try_from(*n - 1).ok().and_then(|i| columns.get(i))
        {
            grouped.push(expr);
        }
    }
    Ok(grouped)
}

fn format_col_ref(col: &ColumnRef) -> String {
    match (col.schema.as_deref(), col.table.as_deref()) {
        (Some(s), Some(t)) => format!("{s}.{t}.{}", col.column),
        (None, Some(t)) => format!("{t}.{}", col.column),
        _ => col.column.to_string(),
    }
}

fn has_name_ci(names: &[String], target: &str) -> bool {
    names.iter().any(|n| n.eq_ignore_ascii_case(target))
}

fn extend_names(base: &[String], extra: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(base.len() + extra.len());
    out.extend_from_slice(base);
    out.extend_from_slice(extra);
    out
}

fn collect_from_names(from: &FromClause, out: &mut Vec<String>) {
    for src in std::iter::once(&from.source).chain(from.joins.iter().map(|j| &j.table)) {
        match src {
            TableOrSubquery::Table { name, alias, .. } => {
                out.push(alias.as_deref().unwrap_or(&name.name).to_ascii_lowercase());
            }
            TableOrSubquery::Subquery { alias, .. }
            | TableOrSubquery::TableFunction { alias, .. } => {
                if let Some(a) = alias {
                    out.push(a.to_ascii_lowercase());
                }
            }
            TableOrSubquery::ParenJoin(inner) => collect_from_names(inner, out),
        }
    }
}

fn from_names_of(from: Option<&FromClause>) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(f) = from {
        collect_from_names(f, &mut names);
    }
    names
}

fn is_select_alias(columns: &[ResultColumn], expr: &Expr) -> bool {
    bare_name(expr).is_some_and(|name| {
        columns.iter().any(|c| {
            matches!(
                c,
                ResultColumn::Expr { alias: Some(a), .. } if a.eq_ignore_ascii_case(name)
            )
        })
    })
}

fn expr_subquery(expr: &Expr) -> Option<&SelectStatement> {
    match expr {
        Expr::Subquery(q, _)
        | Expr::Exists { subquery: q, .. }
        | Expr::In {
            set: InSet::Subquery(q),
            ..
        } => Some(q),
        _ => None,
    }
}

/// Visits every direct child expression of `expr` without descending into subqueries.
fn try_visit_child_exprs<E>(
    expr: &Expr,
    visit: &mut dyn FnMut(&Expr) -> Result<(), E>,
) -> Result<(), E> {
    match expr {
        Expr::Literal(_, _)
        | Expr::BoundOuterValue { .. }
        | Expr::Column(_, _)
        | Expr::Placeholder(_, _)
        | Expr::Exists { .. }
        | Expr::Subquery(_, _) => Ok(()),
        Expr::BinaryOp { left, right, .. } => {
            visit(left)?;
            visit(right)
        }
        Expr::UnaryOp { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::IsNull { expr, .. } => visit(expr),
        Expr::Between {
            expr, low, high, ..
        } => {
            visit(expr)?;
            visit(low)?;
            visit(high)
        }
        Expr::In { expr, set, .. } => {
            visit(expr)?;
            if let InSet::List(xs) = set {
                for x in xs {
                    visit(x)?;
                }
            }
            Ok(())
        }
        Expr::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            visit(expr)?;
            visit(pattern)?;
            if let Some(esc) = escape {
                visit(esc)?;
            }
            Ok(())
        }
        Expr::Case {
            operand,
            whens,
            else_expr,
            ..
        } => {
            if let Some(op) = operand {
                visit(op)?;
            }
            for (w, t) in whens {
                visit(w)?;
                visit(t)?;
            }
            if let Some(el) = else_expr {
                visit(el)?;
            }
            Ok(())
        }
        Expr::FunctionCall {
            args,
            order_by,
            filter,
            ..
        } => {
            if let FunctionArgs::List(xs) = args {
                for x in xs {
                    visit(x)?;
                }
            }
            for term in order_by {
                visit(&term.expr)?;
            }
            if let Some(f) = filter {
                visit(f)?;
            }
            Ok(())
        }
        Expr::JsonAccess { expr, path, .. } => {
            visit(expr)?;
            visit(path)
        }
        Expr::RowValue(xs, _) => {
            for x in xs {
                visit(x)?;
            }
            Ok(())
        }
        Expr::Raise { message, .. } => {
            if let Some(m) = message {
                visit(m)?;
            }
            Ok(())
        }
    }
}

fn visit_child_exprs(expr: &Expr, visit: &mut dyn FnMut(&Expr)) {
    match try_visit_child_exprs::<std::convert::Infallible>(expr, &mut |child| {
        visit(child);
        Ok(())
    }) {
        Ok(()) => {}
        Err(never) => match never {},
    }
}

/// What a walk calls with each expression and the `FROM` names around it.
type OnExpr<'a, E> = dyn FnMut(&Expr, &[String]) -> Result<(), E> + 'a;

fn try_walk_select_exprs<E>(
    select: &SelectStatement,
    froms: &[String],
    on_core_from: &mut dyn FnMut(&[String]) -> Result<(), E>,
    on_expr: &mut OnExpr<'_, E>,
) -> Result<(), E> {
    if let Some(with) = &select.with {
        for cte in &with.ctes {
            try_walk_select_exprs(&cte.query, froms, on_core_from, on_expr)?;
        }
    }
    for core in
        std::iter::once(&select.body.select).chain(select.body.compounds.iter().map(|(_, c)| c))
    {
        match core {
            SelectCore::Values(values) => {
                for row in values.rows() {
                    for expr in row {
                        on_expr(expr, froms)?;
                    }
                }
            }
            SelectCore::Select {
                columns,
                from,
                where_clause,
                group_by,
                having,
                ..
            } => {
                let my_from = from_names_of(from.as_ref());
                let scope = extend_names(froms, &my_from);
                for col in columns {
                    if let ResultColumn::Expr { expr, .. } = col {
                        on_expr(expr, &scope)?;
                    }
                }
                if let Some(expr) = where_clause {
                    on_expr(expr, &scope)?;
                }
                for expr in group_by {
                    on_expr(expr, &scope)?;
                }
                if let Some(expr) = having {
                    on_expr(expr, &scope)?;
                }
                if let Some(from) = from {
                    try_walk_from(from, froms, &scope, on_core_from, on_expr)?;
                }
                on_core_from(&my_from)?;
            }
        }
    }
    let order_scope = if select.body.compounds.is_empty()
        && let SelectCore::Select { from, .. } = &select.body.select
    {
        extend_names(froms, &from_names_of(from.as_ref()))
    } else {
        froms.to_vec()
    };
    let head_cols = match &select.body.select {
        SelectCore::Select { columns, .. } => columns.as_slice(),
        SelectCore::Values(_) => &[],
    };
    for term in &select.order_by {
        if is_select_alias(head_cols, &term.expr) {
            continue;
        }
        on_expr(&term.expr, &order_scope)?;
    }
    if let Some(limit) = &select.limit {
        on_expr(&limit.limit, froms)?;
        if let Some(offset) = &limit.offset {
            on_expr(offset, froms)?;
        }
    }
    Ok(())
}

fn try_walk_from<E>(
    from: &FromClause,
    outer_froms: &[String],
    scope_froms: &[String],
    on_core_from: &mut dyn FnMut(&[String]) -> Result<(), E>,
    on_expr: &mut OnExpr<'_, E>,
) -> Result<(), E> {
    for src in std::iter::once(&from.source).chain(from.joins.iter().map(|j| &j.table)) {
        match src {
            TableOrSubquery::Subquery { query, .. } => {
                try_walk_select_exprs(query, outer_froms, on_core_from, on_expr)?;
            }
            TableOrSubquery::ParenJoin(inner) => {
                try_walk_from(inner, outer_froms, scope_froms, on_core_from, on_expr)?;
            }
            TableOrSubquery::Table { .. } | TableOrSubquery::TableFunction { .. } => {}
        }
    }
    for join in &from.joins {
        if let Some(JoinConstraint::On(expr)) = &join.constraint {
            on_expr(expr, scope_froms)?;
        }
    }
    Ok(())
}

fn expr_can_resolve_inside(expr: &Expr, inner_froms: &[String]) -> bool {
    if expr_subquery(expr).is_some() {
        return true;
    }
    if let Expr::Column(col, _) = expr {
        return col.schema.is_some()
            || col
                .table
                .as_deref()
                .is_none_or(|t| has_name_ci(inner_froms, t));
    }
    try_visit_child_exprs(expr, &mut |child| {
        if expr_can_resolve_inside(child, inner_froms) {
            Err(())
        } else {
            Ok(())
        }
    })
    .is_err()
}

fn matches_outer_group(expr: &Expr, inner_froms: &[String], grouped: &[&Expr]) -> bool {
    grouped.iter().any(|g| expr_eq_ci(expr, g))
        && (inner_froms.is_empty() || !expr_can_resolve_inside(expr, inner_froms))
}

fn check_subquery_against_outer(
    select: &SelectStatement,
    inner_froms: &[String],
    outer: OuterGroup<'_>,
) -> Result<(), VerifiabilityError> {
    try_walk_select_exprs(
        select,
        inner_froms,
        &mut |my_from| {
            for name in my_from {
                if has_name_ci(outer.outer_from, name) {
                    return Err(VerifiabilityError::Unordered(format!(
                        "inner FROM name `{name}` also appears in the outer FROM; give the inner table a name of its own and write it in front"
                    )));
                }
            }
            Ok(())
        },
        &mut |expr, scope_froms| check_subquery_expr(expr, scope_froms, outer),
    )
}

fn check_subquery_expr(
    expr: &Expr,
    inner_froms: &[String],
    outer: OuterGroup<'_>,
) -> Result<(), VerifiabilityError> {
    if matches_outer_group(expr, inner_froms, outer.grouped) {
        return Ok(());
    }
    if let Expr::Column(col, _) = expr {
        let is_inner = col.schema.is_none()
            && col
                .table
                .as_deref()
                .is_some_and(|t| has_name_ci(inner_froms, t));
        if !is_inner {
            let name = format_col_ref(col);
            return Err(VerifiabilityError::Unordered(format!(
                "column `{name}` in subquery beside GROUP BY or aggregate is not qualified with an inner FROM name, and is no outer GROUP BY column that names its outer table; give the inner table a name of its own and write it in front"
            )));
        }
        return Ok(());
    }
    if let Some(subquery) = expr_subquery(expr) {
        check_subquery_against_outer(subquery, inner_froms, outer)?;
    }
    try_visit_child_exprs(expr, &mut |child| {
        check_subquery_expr(child, inner_froms, outer)
    })
}

fn check_no_bare_column_outside_group(
    expr: &Expr,
    outer: OuterGroup<'_>,
) -> Result<(), VerifiabilityError> {
    if outer.grouped.iter().any(|g| expr_eq_ci(expr, g)) {
        return Ok(());
    }
    match expr {
        Expr::Column(col, _) => {
            let name = format_col_ref(col);
            return Err(VerifiabilityError::Unordered(format!(
                "bare column `{name}` beside GROUP BY or aggregate is not deterministic"
            )));
        }
        Expr::FunctionCall {
            name,
            args,
            over: None,
            ..
        } if is_aggregate_call(name, args) => return Ok(()),
        _ => {}
    }
    if let Some(subquery) = expr_subquery(expr) {
        check_subquery_against_outer(subquery, &[], outer)?;
    }
    try_visit_child_exprs(expr, &mut |child| {
        check_no_bare_column_outside_group(child, outer)
    })
}

fn select_core_has_agg(
    columns: &[ResultColumn],
    group_by: &[Expr],
    having: Option<&Expr>,
    order_by: &[OrderingTerm],
) -> bool {
    !group_by.is_empty()
        || columns.iter().any(
            |c| matches!(c, ResultColumn::Expr { expr, .. } if expr_has_ungrouped_aggregate(expr)),
        )
        || having.is_some_and(expr_has_ungrouped_aggregate)
        || order_by
            .iter()
            .any(|term| expr_has_ungrouped_aggregate(&term.expr))
}

fn check_order_by_bare_columns(
    columns: &[ResultColumn],
    from: Option<&FromClause>,
    group_by: &[Expr],
    having: Option<&Expr>,
    order_by: &[OrderingTerm],
) -> Result<(), VerifiabilityError> {
    if !select_core_has_agg(columns, group_by, having, order_by) {
        return Ok(());
    }
    let outer_from = from_names_of(from);
    let grouped = resolve_grouped_exprs(columns, group_by)?;
    let outer = OuterGroup {
        outer_from: &outer_from,
        grouped: &grouped,
    };
    for term in order_by {
        if let Expr::Literal(Literal::Integer(n), _) = &term.expr
            && *n >= 1
            && (*n as usize) <= columns.len()
        {
            continue;
        }
        if is_select_alias(columns, &term.expr) {
            continue;
        }
        check_no_bare_column_outside_group(&term.expr, outer)?;
    }
    Ok(())
}

fn expr_has_ungrouped_aggregate(expr: &Expr) -> bool {
    if matches!(
        expr,
        Expr::FunctionCall { name, args, over: None, .. } if is_aggregate_call(name, args)
    ) {
        return true;
    }
    try_visit_child_exprs(expr, &mut |child| {
        if expr_has_ungrouped_aggregate(child) {
            Err(())
        } else {
            Ok(())
        }
    })
    .is_err()
}

fn expr_has_bare_column(expr: &Expr) -> bool {
    match expr {
        Expr::Column(_, _) => return true,
        Expr::FunctionCall {
            name,
            args,
            over: None,
            ..
        } if is_aggregate_call(name, args) => return false,
        _ => {}
    }
    try_visit_child_exprs(expr, &mut |child| {
        if expr_has_bare_column(child) {
            Err(())
        } else {
            Ok(())
        }
    })
    .is_err()
}

struct AggColScan<'a> {
    local_from: &'a [String],
    enclosing_from: &'a [String],
    saw_local: bool,
    first_other: Option<String>,
}

impl AggColScan<'_> {
    fn scan_expr(&mut self, expr: &Expr, deeper_froms: &[String]) {
        if let Expr::Column(col, _) = expr {
            if col.schema.is_none()
                && let Some(t) = col.table.as_deref()
                && !has_name_ci(self.enclosing_from, t)
            {
                if has_name_ci(deeper_froms, t) {
                    return;
                }
                if has_name_ci(self.local_from, t) {
                    self.saw_local = true;
                    return;
                }
            }
            self.first_other.get_or_insert_with(|| format_col_ref(col));
            return;
        }
        if let Some(subquery) = expr_subquery(expr) {
            self.scan_subquery(subquery, deeper_froms);
        }
        visit_child_exprs(expr, &mut |child| self.scan_expr(child, deeper_froms));
    }

    fn scan_subquery(&mut self, select: &SelectStatement, deeper_froms: &[String]) {
        match try_walk_select_exprs::<std::convert::Infallible>(
            select,
            deeper_froms,
            &mut |_| Ok(()),
            &mut |expr, scope_froms| {
                self.scan_expr(expr, scope_froms);
                Ok(())
            },
        ) {
            Ok(()) => {}
            Err(never) => match never {},
        }
    }
}

fn check_subquery_aggregate_ownership(
    name: &str,
    args: &FunctionArgs,
    order_by: &[OrderingTerm],
    filter: Option<&Expr>,
    local_from: &[String],
    enclosing_from: &[String],
) -> Result<(), VerifiabilityError> {
    let mut scan = AggColScan {
        local_from,
        enclosing_from,
        saw_local: false,
        first_other: None,
    };
    if let FunctionArgs::List(xs) = args {
        for x in xs {
            scan.scan_expr(x, &[]);
        }
    }
    for term in order_by {
        scan.scan_expr(&term.expr, &[]);
    }
    if let Some(f) = filter {
        scan.scan_expr(f, &[]);
    }
    if !scan.saw_local
        && let Some(other) = scan.first_other
    {
        return Err(VerifiabilityError::Unordered(format!(
            "aggregate `{name}` in subquery references `{other}` without any column of an inner FROM; give the inner table a name of its own and write it in front"
        )));
    }
    Ok(())
}

fn check_select_core(
    core: &SelectCore,
    order_by: &[OrderingTerm],
    enclosing: Enclosing<'_>,
) -> Result<(), VerifiabilityError> {
    match core {
        SelectCore::Select {
            columns,
            from,
            where_clause,
            group_by,
            having,
            windows,
            ..
        } => {
            if !windows.is_empty() {
                return Err(VerifiabilityError::Unordered(
                    "window functions and WINDOW clauses are refused in verifiable queries (version 1)".to_owned(),
                ));
            }
            let local_from = from_names_of(from.as_ref());
            let child_names = extend_names(enclosing.from_names, &local_from);
            let child_enclosing = Enclosing {
                has_from: enclosing.has_from || from.is_some(),
                from_names: &child_names,
            };
            for col in columns {
                if let ResultColumn::Expr { expr, .. } = col {
                    check_expr(expr, &local_from, enclosing, child_enclosing)?;
                }
            }
            if let Some(from) = from {
                check_from(from, &local_from, enclosing, child_enclosing)?;
            }
            if let Some(expr) = where_clause {
                check_expr(expr, &local_from, enclosing, child_enclosing)?;
            }
            for expr in group_by {
                check_expr(expr, &local_from, enclosing, child_enclosing)?;
            }
            if let Some(expr) = having {
                check_expr(expr, &local_from, enclosing, child_enclosing)?;
            }
            if select_core_has_agg(columns, group_by, having.as_deref(), order_by) {
                for col in columns {
                    if matches!(col, ResultColumn::Star | ResultColumn::TableStar(_)) {
                        return Err(VerifiabilityError::Unordered(
                            "SELECT * / table.* cannot be used alongside GROUP BY or an aggregate"
                                .to_owned(),
                        ));
                    }
                }
                let grouped = resolve_grouped_exprs(columns, group_by)?;
                let outer = OuterGroup {
                    outer_from: &local_from,
                    grouped: &grouped,
                };
                for col in columns {
                    if let ResultColumn::Expr { expr, .. } = col {
                        check_no_bare_column_outside_group(expr, outer)?;
                    }
                }
                if let Some(expr) = having {
                    check_no_bare_column_outside_group(expr, outer)?;
                }
            }
            Ok(())
        }
        SelectCore::Values(values) => {
            for row in values.rows() {
                for expr in row {
                    check_expr(expr, &[], enclosing, enclosing)?;
                }
            }
            Ok(())
        }
    }
}

fn check_from(
    from: &FromClause,
    local_from: &[String],
    enclosing: Enclosing<'_>,
    child_enclosing: Enclosing<'_>,
) -> Result<(), VerifiabilityError> {
    check_table_source(&from.source, local_from, enclosing, child_enclosing)?;
    for join in &from.joins {
        check_table_source(&join.table, local_from, enclosing, child_enclosing)?;
        if let Some(JoinConstraint::On(expr)) = &join.constraint {
            check_expr(expr, local_from, enclosing, child_enclosing)?;
        }
    }
    Ok(())
}

fn check_table_source(
    src: &TableOrSubquery,
    local_from: &[String],
    enclosing: Enclosing<'_>,
    child_enclosing: Enclosing<'_>,
) -> Result<(), VerifiabilityError> {
    match src {
        TableOrSubquery::Table {
            name, time_travel, ..
        } => {
            if time_travel.is_some() {
                return Err(VerifiabilityError::NonDeterministic(
                    "FOR SYSTEM_TIME AS OF is not allowed in verifiable queries".to_owned(),
                ));
            }
            if is_disallowed_table_name(&name.name) {
                return Err(VerifiabilityError::NonDeterministic(format!(
                    "table or virtual function `{}` is not in the verifiable allowlist",
                    name.name
                )));
            }
            Ok(())
        }
        TableOrSubquery::Subquery { query, .. } => {
            check_select_ast(query, SelectContext::Subquery, enclosing)
        }
        TableOrSubquery::TableFunction { name, .. } => Err(VerifiabilityError::NonDeterministic(
            format!("table function `{name}` is not in the verifiable allowlist"),
        )),
        TableOrSubquery::ParenJoin(inner) => {
            check_from(inner, local_from, enclosing, child_enclosing)
        }
    }
}

fn check_expr(
    expr: &Expr,
    local_from: &[String],
    enclosing: Enclosing<'_>,
    child_enclosing: Enclosing<'_>,
) -> Result<(), VerifiabilityError> {
    match expr {
        Expr::Literal(
            Literal::CurrentTime | Literal::CurrentDate | Literal::CurrentTimestamp,
            _,
        ) => {
            return Err(VerifiabilityError::NonDeterministic(
                "current clock literal".to_owned(),
            ));
        }
        // Texts that are equal under a collation can still differ, and which of them MIN, DISTINCT
        // or GROUP BY returns is not fixed.
        Expr::Collate { .. } => {
            return Err(VerifiabilityError::Unordered(format!(
                "COLLATE is refused in verifiable queries (version 1): `{expr}`"
            )));
        }
        Expr::In {
            set: InSet::Table(name),
            ..
        } if is_disallowed_table_name(&name.name) => {
            return Err(VerifiabilityError::NonDeterministic(format!(
                "table `{}` is not in the verifiable allowlist",
                name.name
            )));
        }
        Expr::Like {
            op: LikeOp::Match | LikeOp::Regexp,
            ..
        } => {
            return Err(VerifiabilityError::NonDeterministic(
                "MATCH/REGEXP operator is not in the verifiable allowlist".to_owned(),
            ));
        }
        Expr::FunctionCall {
            name,
            args,
            distinct,
            order_by,
            filter,
            over,
            ..
        } => {
            if over.is_some() {
                return Err(VerifiabilityError::Unordered(
                    "window functions are refused in verifiable queries (version 1)".to_owned(),
                ));
            }
            let lower = name.to_ascii_lowercase();
            if is_order_sensitive_agg(&lower) {
                let FunctionArgs::List(xs) = args else {
                    return Err(VerifiabilityError::Unordered(format!(
                        "{name} requires explicit argument list"
                    )));
                };
                let arity_ok = if lower == "string_agg" {
                    xs.len() == 2
                } else {
                    matches!(xs.len(), 1 | 2)
                };
                if !arity_ok {
                    return Err(VerifiabilityError::Unordered(format!(
                        "{name} has unsupported argument count"
                    )));
                }
                if xs.len() == 2 && !is_const_separator(&xs[1]) {
                    return Err(VerifiabilityError::Unordered(format!(
                        "{name} separator must be a constant literal or parameter"
                    )));
                }
                let joined_covered = order_by.iter().any(|term| {
                    !matches!(term.expr, Expr::Collate { .. }) && expr_eq_ci(&term.expr, &xs[0])
                });
                if !joined_covered {
                    return Err(VerifiabilityError::Unordered(format!(
                        "{name} requires in-aggregate ORDER BY naming the joined expression without COLLATE"
                    )));
                }
            } else if is_order_independent_agg(&lower, args) {
                // Allowed deterministic aggregate.
            } else if is_allowed_scalar_fn(&lower)
                || (matches!(lower.as_str(), "min" | "max")
                    && matches!(args, FunctionArgs::List(xs) if xs.len() >= 2))
            {
                if matches!(args, FunctionArgs::Star)
                    || *distinct
                    || filter.is_some()
                    || !order_by.is_empty()
                {
                    return Err(VerifiabilityError::NonDeterministic(format!(
                        "scalar function `{name}` cannot use aggregate modifiers"
                    )));
                }
            } else {
                return Err(VerifiabilityError::NonDeterministic(format!(
                    "function `{name}` is not in the verifiable allowlist"
                )));
            }
        }
        _ => {}
    }

    try_visit_child_exprs(expr, &mut |child| {
        check_expr(child, local_from, enclosing, child_enclosing)
    })?;

    if enclosing.has_from
        && let Expr::FunctionCall {
            name,
            args,
            order_by,
            filter,
            over: None,
            ..
        } = expr
        && is_aggregate_call(name, args)
    {
        check_subquery_aggregate_ownership(
            name,
            args,
            order_by,
            filter.as_deref(),
            local_from,
            enclosing.from_names,
        )?;
    }

    match expr {
        Expr::Exists { subquery, .. }
        | Expr::In {
            set: InSet::Subquery(subquery),
            ..
        } => check_select_ast(subquery, SelectContext::Subquery, child_enclosing),
        Expr::Subquery(subquery, _) => {
            check_select_ast(subquery, SelectContext::ScalarSubquery, child_enclosing)
        }
        _ => Ok(()),
    }
}

/// Parses `--params JSON` into typed SQLite bind parameters.
/// Accepted elements: `null`, integer, string, `{"real": "<finite f64>"}`, `{"blob": "<hex>"}`.
pub fn parse_params_json(raw: &str) -> Result<Vec<SqliteValue>, QueryError> {
    if raw.len() > MAX_PARAMS_BYTES {
        return Err(QueryError::Usage(format!(
            "--params exceeds maximum size of {MAX_PARAMS_BYTES} bytes"
        )));
    }
    let val = parse_json(raw)
        .map_err(|e| QueryError::Usage(format!("--params is not valid JSON: {e}")))?;
    let items = val
        .as_array()
        .ok_or_else(|| QueryError::Usage("--params must be a JSON array".to_owned()))?;
    if items.len() > MAX_PARAMS_COUNT {
        return Err(QueryError::Usage(format!(
            "--params has {} items, exceeding maximum {MAX_PARAMS_COUNT}",
            items.len()
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        out.push(
            json_to_sqlite_param(item)
                .map_err(|why| QueryError::Usage(format!("invalid --params[{idx}]: {why}")))?,
        );
    }
    Ok(out)
}

fn json_to_sqlite_param(item: &JsonValue) -> Result<SqliteValue, String> {
    match item {
        JsonValue::Null => Ok(SqliteValue::Null),
        JsonValue::Int(n) => Ok(SqliteValue::Integer(*n)),
        JsonValue::Str(s) => Ok(SqliteValue::from(s.as_str())),
        JsonValue::Object(map) if map.len() == 1 => {
            if let Some(JsonValue::Str(s)) = map.get("real") {
                let x: f64 = s
                    .parse()
                    .map_err(|_| format!("`{s}` is not a finite real number"))?;
                if !x.is_finite() {
                    return Err("real parameter must be finite".to_owned());
                }
                Ok(SqliteValue::Float(x))
            } else if let Some(JsonValue::Str(h)) = map.get("blob") {
                let bytes = decode_hex(h)?;
                Ok(SqliteValue::Blob(bytes.into()))
            } else {
                Err(
                    "object parameter must be `{\"real\": \"...\"}` or `{\"blob\": \"...\"}`"
                        .to_owned(),
                )
            }
        }
        _ => Err(
            "expected null, integer, string, `{\"real\": \"...\"}`, or `{\"blob\": \"...\"}`"
                .to_owned(),
        ),
    }
}

fn decode_hex(h: &str) -> Result<Vec<u8>, String> {
    if !h.len().is_multiple_of(2) {
        return Err("blob hex must have an even number of digits".to_owned());
    }
    let mut bytes = Vec::with_capacity(h.len() / 2);
    let (pairs, _) = h.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex in blob".to_owned())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex in blob".to_owned())?;
        bytes.push((hi << 4) | lo);
    }
    Ok(bytes)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hash_u64(h: &mut blake3::Hasher, n: u64) {
    h.update(&n.to_le_bytes());
}

fn hash_i64(h: &mut blake3::Hasher, n: i64) {
    h.update(&n.to_le_bytes());
}

fn hash_bytes(h: &mut blake3::Hasher, bytes: &[u8]) {
    hash_u64(h, bytes.len() as u64);
    h.update(bytes);
}

fn hash_str(h: &mut blake3::Hasher, text: &str) {
    hash_bytes(h, text.as_bytes());
}

fn hash_opt_str(h: &mut blake3::Hasher, text: Option<&str>) {
    match text {
        None => {
            h.update(&[0]);
        }
        Some(v) => {
            h.update(&[1]);
            hash_str(h, v);
        }
    }
}

fn hash_sqlite_value(h: &mut blake3::Hasher, val: &SqliteValue) {
    match val {
        SqliteValue::Null => {
            h.update(&[0x00]);
        }
        SqliteValue::Integer(n) => {
            h.update(&[0x01]);
            hash_i64(h, *n);
        }
        SqliteValue::Float(x) => {
            h.update(&[0x02]);
            hash_u64(h, x.to_bits());
        }
        SqliteValue::Text(s) => {
            h.update(&[0x03]);
            hash_bytes(h, s.as_bytes());
        }
        SqliteValue::Blob(b) => {
            h.update(&[0x04]);
            hash_bytes(h, b);
        }
    }
}

pub fn statement_digest(sql: &str, params: &[SqliteValue]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"FOS-ATLAS-STMT-V1\0");
    hash_str(&mut h, sql);
    hash_u64(&mut h, params.len() as u64);
    for p in params {
        hash_sqlite_value(&mut h, p);
    }
    format!("blake3:{}", h.finalize().to_hex())
}

pub fn result_digest(
    header: &ReceiptHeader,
    columns: &[String],
    rows: &[Row],
    truncated_by: Option<&str>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"FOS-ATLAS-RESULT-V1\0");
    hash_i64(&mut h, header.version);
    hash_i64(&mut h, header.schema_version);
    hash_i64(&mut h, header.anchor_seq);
    hash_str(&mut h, &header.anchor_hash);
    match &header.scope {
        None => {
            h.update(&[0]);
        }
        Some(scope) => {
            h.update(&[1]);
            hash_str(&mut h, &scope.principal);
            hash_opt_str(&mut h, scope.session.as_deref());
        }
    }
    hash_str(&mut h, &header.statement_digest);
    hash_u64(&mut h, header.limit_rows as u64);
    hash_u64(&mut h, header.limit_bytes as u64);
    hash_opt_str(&mut h, truncated_by);
    hash_u64(&mut h, columns.len() as u64);
    for col in columns {
        hash_str(&mut h, col);
    }
    hash_u64(&mut h, rows.len() as u64);
    for row in rows {
        hash_u64(&mut h, row.len() as u64);
        for val in row {
            hash_sqlite_value(&mut h, val);
        }
    }
    format!("blake3:{}", h.finalize().to_hex())
}

fn is_full_blake3_hash(s: &str) -> bool {
    s.strip_prefix("blake3:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(crate) fn valid_scope_text(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SCOPE_LEN && !s.bytes().any(|b| b.is_ascii_control())
}

enum ReceiptReadError {
    Missing,
    Invalid(String),
}

#[cfg(target_os = "macos")]
const OPEN_REGULAR_FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
#[cfg(target_os = "macos")]
const ERRNO_ELOOP: i32 = 62;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const OPEN_REGULAR_FLAGS: i32 = 0x0800 | 0x20000; // O_NONBLOCK | O_NOFOLLOW
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const OPEN_REGULAR_FLAGS: i32 = 0x0800 | 0x8000; // O_NONBLOCK | O_NOFOLLOW
#[cfg(target_os = "linux")]
const ERRNO_ELOOP: i32 = 40;

fn read_stranger_receipt(path: &Path) -> Result<Receipt, ReceiptReadError> {
    // Open once with O_NONBLOCK | O_NOFOLLOW so a swapped symlink or FIFO cannot be
    // followed or hang between metadata inspection and open (`#59302`).
    let file = File::options()
        .read(true)
        .custom_flags(OPEN_REGULAR_FLAGS)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                ReceiptReadError::Missing
            } else if e.raw_os_error() == Some(ERRNO_ELOOP)
                || e.kind() == io::ErrorKind::IsADirectory
                || e.kind() == io::ErrorKind::Unsupported
                || e.raw_os_error() == Some(6)
            {
                ReceiptReadError::Invalid(
                    "receipt path must be a regular non-symlink file".to_owned(),
                )
            } else {
                ReceiptReadError::Invalid(format!("cannot open receipt file: {e}"))
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| ReceiptReadError::Invalid(format!("cannot inspect receipt file: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(ReceiptReadError::Invalid(
            "receipt path must be a regular non-symlink file".to_owned(),
        ));
    }
    if meta.len() > MAX_RECEIPT_BYTES as u64 {
        return Err(ReceiptReadError::Invalid(format!(
            "receipt file exceeds maximum size of {MAX_RECEIPT_BYTES} bytes"
        )));
    }
    let mut buf = Vec::new();
    file.take((MAX_RECEIPT_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| ReceiptReadError::Invalid(format!("cannot read receipt file: {e}")))?;
    if buf.len() > MAX_RECEIPT_BYTES {
        return Err(ReceiptReadError::Invalid(format!(
            "receipt file exceeds maximum size of {MAX_RECEIPT_BYTES} bytes"
        )));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| ReceiptReadError::Invalid("receipt file is not valid UTF-8".to_owned()))?;
    parse_stranger_receipt_json(&text).map_err(ReceiptReadError::Invalid)
}

fn parse_stranger_receipt_json(raw: &str) -> Result<Receipt, String> {
    let val = parse_json(raw).map_err(|e| format!("receipt is not valid JSON: {e}"))?;
    let map = val
        .as_object()
        .ok_or_else(|| "receipt must be a JSON object".to_owned())?;
    let expected_keys = [
        "anchor",
        "limits",
        "result_digest",
        "schema_version",
        "scope",
        "statement_digest",
        "version",
    ];
    if map.len() != expected_keys.len() || !expected_keys.iter().all(|k| map.contains_key(*k)) {
        return Err("receipt has missing or unexpected fields".to_owned());
    }

    let version = map
        .get("version")
        .and_then(JsonValue::as_i64)
        .filter(|n| *n >= 1)
        .ok_or_else(|| "receipt.version must be a positive integer".to_owned())?;
    let schema_version = map
        .get("schema_version")
        .and_then(JsonValue::as_i64)
        .filter(|n| *n >= 1)
        .ok_or_else(|| "receipt.schema_version must be a positive integer".to_owned())?;

    let scope = match map.get("scope") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::Object(sm))
            if sm.len() == 2 && sm.contains_key("principal") && sm.contains_key("session") =>
        {
            let principal = sm
                .get("principal")
                .and_then(JsonValue::as_str)
                .filter(|s| valid_scope_text(s))
                .ok_or_else(|| "receipt.scope.principal is invalid".to_owned())?
                .to_owned();
            let session = match sm.get("session") {
                Some(JsonValue::Null) => None,
                Some(JsonValue::Str(s)) if valid_scope_text(s) => Some(s.clone()),
                _ => return Err("receipt.scope.session is invalid".to_owned()),
            };
            Some(Scope { principal, session })
        }
        _ => return Err("receipt.scope must be null or {principal, session}".to_owned()),
    };

    let anchor_map = map
        .get("anchor")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| "receipt.anchor must be an object".to_owned())?;
    let anchor_key = if scope.is_some() { "position" } else { "seq" };
    if anchor_map.len() != 2
        || !anchor_map.contains_key(anchor_key)
        || !anchor_map.contains_key("hash")
    {
        return Err(format!(
            "receipt.anchor must contain only `{anchor_key}` and `hash`"
        ));
    }
    let anchor_seq = anchor_map
        .get(anchor_key)
        .and_then(JsonValue::as_i64)
        .filter(|n| *n >= 0 && usize::try_from(*n).is_ok())
        .ok_or_else(|| format!("receipt.anchor.{anchor_key} must be a non-negative integer"))?;
    let anchor_hash = anchor_map
        .get("hash")
        .and_then(JsonValue::as_str)
        .filter(|h| is_full_blake3_hash(h))
        .ok_or_else(|| "receipt.anchor.hash must be a full 64-hex blake3 hash".to_owned())?
        .to_owned();

    let statement_digest = map
        .get("statement_digest")
        .and_then(JsonValue::as_str)
        .filter(|h| is_full_blake3_hash(h))
        .ok_or_else(|| "receipt.statement_digest must be a full 64-hex blake3 hash".to_owned())?
        .to_owned();

    let limits_map = map
        .get("limits")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| "receipt.limits must be an object".to_owned())?;
    if limits_map.len() != 3
        || !limits_map.contains_key("rows")
        || !limits_map.contains_key("bytes")
        || !limits_map.contains_key("truncated_by")
    {
        return Err(
            "receipt.limits must contain only `rows`, `bytes`, and `truncated_by`".to_owned(),
        );
    }
    let limit_rows = limits_map
        .get("rows")
        .and_then(JsonValue::as_i64)
        .filter(|n| *n >= 0 && (*n as usize) <= Limits::MAX_ROWS)
        .ok_or_else(|| "receipt.limits.rows is out of bounds".to_owned())?
        as usize;
    let limit_bytes = limits_map
        .get("bytes")
        .and_then(JsonValue::as_i64)
        .filter(|n| *n >= 0 && (*n as usize) <= Limits::MAX_BYTES)
        .ok_or_else(|| "receipt.limits.bytes is out of bounds".to_owned())?
        as usize;
    let truncated_by = match limits_map.get("truncated_by") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::Str(s)) if matches!(s.as_str(), "rows" | "bytes") => Some(s.clone()),
        _ => return Err("receipt.limits.truncated_by must be null, `rows`, or `bytes`".to_owned()),
    };

    let result_digest = map
        .get("result_digest")
        .and_then(JsonValue::as_str)
        .filter(|h| is_full_blake3_hash(h))
        .ok_or_else(|| "receipt.result_digest must be a full 64-hex blake3 hash".to_owned())?
        .to_owned();

    Ok(Receipt {
        header: ReceiptHeader {
            version,
            schema_version,
            anchor_seq,
            anchor_hash,
            scope,
            statement_digest,
            limit_rows,
            limit_bytes,
        },
        truncated_by,
        result_digest,
    })
}

fn verifier_covers(verifier: Option<&Scope>, receipt: Option<&Scope>) -> bool {
    match (verifier, receipt) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(v), Some(r)) => {
            v.principal == r.principal && (r.session.is_none() || v.session == r.session)
        }
    }
}

struct VerifyRequest {
    profile: PathBuf,
    receipt_path: PathBuf,
    sql: String,
    params: Vec<SqliteValue>,
    scope: Option<Scope>,
    time: Duration,
}

impl VerifyRequest {
    fn parse(args: &[String]) -> Result<Self, QueryError> {
        let usage = |why: String| QueryError::Usage(format!("{why}; usage: {USAGE}"));
        let (
            mut profile,
            mut receipt_path,
            mut sql,
            mut params,
            mut principal,
            mut session,
            mut time,
        ) = (None, None, None, None, None, None, None);
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let Some(flag) = arg.strip_prefix("--") else {
                return Err(usage(format!("unexpected argument `{arg}`")));
            };
            let value = args
                .next()
                .ok_or_else(|| usage(format!("--{flag} has no value")))?;
            match flag {
                "profile" => {
                    if profile.replace(PathBuf::from(value)).is_some() {
                        return Err(usage("--profile may only be given once".to_owned()));
                    }
                }
                "receipt" => {
                    if receipt_path.replace(PathBuf::from(value)).is_some() {
                        return Err(usage("--receipt may only be given once".to_owned()));
                    }
                }
                "sql" => {
                    if sql.replace(value.clone()).is_some() {
                        return Err(usage("--sql may only be given once".to_owned()));
                    }
                }
                "params" => {
                    let parsed = parse_params_json(value)?;
                    if params.replace(parsed).is_some() {
                        return Err(usage("--params may only be given once".to_owned()));
                    }
                }
                "as" => {
                    if !valid_scope_text(value) {
                        return Err(usage("--as is invalid".to_owned()));
                    }
                    if principal.replace(value.clone()).is_some() {
                        return Err(usage("--as may only be given once".to_owned()));
                    }
                }
                "session" => {
                    if !valid_scope_text(value) {
                        return Err(usage("--session is invalid".to_owned()));
                    }
                    if session.replace(value.clone()).is_some() {
                        return Err(usage("--session may only be given once".to_owned()));
                    }
                }
                "seconds" => {
                    let secs = value
                        .parse::<u32>()
                        .map_err(|_| usage(format!("--seconds {value} is no number")))?;
                    if secs == 0 {
                        return Err(usage("--seconds must be greater than 0".to_owned()));
                    }
                    let dur = Duration::from_secs(secs.into());
                    if dur > Limits::MAX_TIME {
                        return Err(usage(format!(
                            "--seconds {secs} exceeds maximum {}",
                            Limits::MAX_TIME.as_secs()
                        )));
                    }
                    if time.replace(dur).is_some() {
                        return Err(usage("--seconds may only be given once".to_owned()));
                    }
                }
                _ => return Err(usage(format!("--{flag} is unknown"))),
            }
        }
        if session.is_some() && principal.is_none() {
            return Err(usage("--session requires --as".to_owned()));
        }
        let profile = profile.ok_or_else(|| usage("no --profile".to_owned()))?;
        let receipt_path = receipt_path.ok_or_else(|| usage("no --receipt".to_owned()))?;
        let sql = sql.ok_or_else(|| usage("no --sql".to_owned()))?;
        let scope = principal.map(|principal| Scope { principal, session });
        Ok(Self {
            profile,
            receipt_path,
            sql,
            params: params.unwrap_or_default(),
            scope,
            time: time.unwrap_or(Limits::MAX_TIME),
        })
    }
}

fn verify_meta(schema: &str, scope: Option<&Scope>) -> JsonValue {
    let mut fields = vec![
        ("embedding", JsonValue::str_val("Hosted")),
        ("schema", JsonValue::str_val(schema)),
    ];
    if let Some(s) = scope {
        fields.push(("scope", s.to_json()));
    }
    JsonValue::obj(fields)
}

fn verdict_refusal(
    scope: Option<&Scope>,
    verdict: &str,
    reason: &str,
    code: &str,
    message: &str,
) -> JsonValue {
    let mut reply = reply::refusal(
        verify_meta(VERIFY_SCHEMA, scope),
        code,
        message,
        JsonValue::Null,
    );
    if let JsonValue::Object(map) = &mut reply {
        map.insert(
            "data".to_owned(),
            JsonValue::obj(vec![
                ("verdict", JsonValue::str_val(verdict)),
                ("reason", JsonValue::str_val(reason)),
            ]),
        );
    }
    reply
}

fn receipt_unknown(scope: Option<&Scope>) -> JsonValue {
    verdict_refusal(
        scope,
        "unknown",
        "receipt_unknown",
        "ANCHOR_NOT_FOUND",
        UNKNOWN_RECEIPT_MSG,
    )
}

pub fn command(args: &[String]) -> JsonValue {
    query::on_deep_stack(|| judge(args)).unwrap_or_else(|error| {
        let meta = verify_meta(reply::ERROR_SCHEMA, None);
        reply::refusal(meta, error.code(), &error.to_string(), error.evidence())
    })
}

fn judge(args: &[String]) -> JsonValue {
    let req = match VerifyRequest::parse(args) {
        Ok(req) => req,
        Err(err) => {
            return reply::refusal(
                verify_meta(reply::ERROR_SCHEMA, None),
                err.code(),
                &err.to_string(),
                err.evidence(),
            );
        }
    };
    let scope = req.scope.as_ref();
    let select_stmt = match query::parse_select(&req.sql) {
        Ok(stmt) => stmt,
        Err(err) => {
            return reply::refusal(
                verify_meta(reply::ERROR_SCHEMA, scope),
                err.code(),
                &err.to_string(),
                err.evidence(),
            );
        }
    };
    let jail = match query::open_profile_jail(&req.profile) {
        Ok(jail) => jail,
        Err(err) => {
            let msg = if scope.is_some() {
                err.scoped_message()
            } else {
                err.to_string()
            };
            return reply::refusal(
                verify_meta(reply::ERROR_SCHEMA, scope),
                err.code(),
                &msg,
                err.evidence(),
            );
        }
    };

    let receipt = match read_stranger_receipt(&req.receipt_path) {
        Ok(r) => r,
        Err(ReceiptReadError::Missing) => return receipt_unknown(scope),
        Err(ReceiptReadError::Invalid(why)) => {
            return verdict_refusal(scope, "unknown", "receipt_invalid", "TAMPERED_RECORD", &why);
        }
    };

    // Scope dominance check runs BEFORE version, statement, or log inspection so wider or
    // incomparable receipts are indistinguishable from an unknown receipt (`FOS-INV-32`).
    if !verifier_covers(scope, receipt.header.scope.as_ref()) {
        return receipt_unknown(scope);
    }

    if receipt.header.version != RECEIPT_VERSION {
        return verdict_refusal(
            scope,
            "unknown",
            "unsupported_receipt_version",
            "SCHEMA_VIOLATION",
            &format!("unsupported receipt version {}", receipt.header.version),
        );
    }
    let expected_schema = if receipt.header.scope.is_some() {
        hosted::SCOPED_SCHEMA.version
    } else {
        hosted::SCHEMA.version
    };
    if receipt.header.schema_version != expected_schema {
        return verdict_refusal(
            scope,
            "unknown",
            "schema_version_mismatch",
            "SCHEMA_VIOLATION",
            &format!(
                "receipt schema_version {} does not match atlasd schema_version {expected_schema}",
                receipt.header.schema_version
            ),
        );
    }

    let got_stmt_digest = statement_digest(&req.sql, &req.params);
    if got_stmt_digest != receipt.header.statement_digest {
        return verdict_refusal(
            scope,
            "unknown",
            "statement_mismatch",
            "INVALID_INPUT",
            "provided --sql and --params do not match receipt.statement_digest",
        );
    }

    if let Err(err) = check_verifiable(&select_stmt) {
        let reason = match err {
            VerifiabilityError::NonDeterministic(_) => "nondeterministic_sql",
            VerifiabilityError::Unordered(_) => "unordered_query",
        };
        return verdict_refusal(scope, "unknown", reason, "INVALID_INPUT", &err.to_string());
    }

    let records = match HostedWitness::verify_and_read_all(&jail, WITNESS_FILE) {
        Ok(records) => records,
        Err(err) => {
            if scope.is_some() {
                return receipt_unknown(scope);
            }
            if query::is_pending_publication(&err) {
                return verdict_refusal(
                    scope,
                    "unknown",
                    "writer_publishing",
                    "WORKSPACE_BUSY",
                    "a Witness writer is currently publishing a commit; retry shortly",
                );
            }
            return verdict_refusal(
                scope,
                "unknown",
                "witness_chain_tampered",
                "WITNESS_CHAIN_TAMPERED",
                &err.to_string(),
            );
        }
    };

    let mut store = match &receipt.header.scope {
        None => {
            let anchor_seq = receipt.header.anchor_seq as usize;
            if records.len() < anchor_seq {
                if scope.is_some() {
                    return receipt_unknown(scope);
                }
                return verdict_refusal(
                    scope,
                    "unknown",
                    "anchor_not_reached",
                    "ANCHOR_NOT_REACHED",
                    &format!(
                        "log has {} records, before receipt anchor seq {anchor_seq}",
                        records.len()
                    ),
                );
            }
            let actual_hash = if anchor_seq == 0 {
                GENESIS_HASH
            } else {
                records[anchor_seq - 1].record_hash.as_str()
            };
            if actual_hash != receipt.header.anchor_hash {
                if scope.is_some() {
                    return receipt_unknown(scope);
                }
                return verdict_refusal(
                    scope,
                    "unknown",
                    "anchor_history_diverged",
                    "ANCHOR_HISTORY_DIVERGED",
                    &format!(
                        "record at seq {anchor_seq} has a different hash than the receipt anchor"
                    ),
                );
            }
            match query::project_records(&records[..anchor_seq]) {
                Ok(full) => full,
                Err(err) => {
                    if scope.is_some() {
                        return receipt_unknown(scope);
                    }
                    return verdict_refusal(
                        scope,
                        "unknown",
                        "witness_chain_tampered",
                        err.code(),
                        &err.to_string(),
                    );
                }
            }
        }
        Some(rscope) => {
            let expected_pos = receipt.header.anchor_seq as usize;
            let expected_hash = receipt.header.anchor_hash.as_str();
            if expected_pos == 0 {
                if expected_hash != GENESIS_HASH {
                    if scope.is_some() {
                        return receipt_unknown(scope);
                    }
                    return verdict_refusal(
                        scope,
                        "unknown",
                        "anchor_history_diverged",
                        "ANCHOR_HISTORY_DIVERGED",
                        "empty scoped receipt (position 0) must anchor at GENESIS_HASH",
                    );
                }
                let full = match query::project_records(&[]) {
                    Ok(full) => full,
                    Err(err) => {
                        if scope.is_some() {
                            return receipt_unknown(scope);
                        }
                        return verdict_refusal(
                            scope,
                            "unknown",
                            "projection_failed",
                            err.code(),
                            &err.to_string(),
                        );
                    }
                };
                match hosted::assemble_scoped(&full, rscope, None) {
                    Ok(scoped) => scoped,
                    Err(err) => {
                        if scope.is_some() {
                            return receipt_unknown(scope);
                        }
                        return verdict_refusal(
                            scope,
                            "unknown",
                            "projection_failed",
                            "INVARIANT_VIOLATION",
                            &format!("failed to assemble empty scoped state: {err:?}"),
                        );
                    }
                }
            } else {
                if expected_hash == GENESIS_HASH {
                    if scope.is_some() {
                        return receipt_unknown(scope);
                    }
                    return verdict_refusal(
                        scope,
                        "unknown",
                        "anchor_history_diverged",
                        "ANCHOR_HISTORY_DIVERGED",
                        &format!(
                            "scoped receipt at position {expected_pos} cannot anchor at GENESIS_HASH"
                        ),
                    );
                }
                let Some(idx) = records.iter().position(|r| r.record_hash == expected_hash) else {
                    if scope.is_some() {
                        return receipt_unknown(scope);
                    }
                    let full = match query::project_records(&records) {
                        Ok(full) => full,
                        Err(err) => {
                            return verdict_refusal(
                                scope,
                                "unknown",
                                "witness_chain_tampered",
                                err.code(),
                                &err.to_string(),
                            );
                        }
                    };
                    let scoped_all = match hosted::assemble_scoped(&full, rscope, None) {
                        Ok(s) => s,
                        Err(err) => {
                            return verdict_refusal(
                                scope,
                                "unknown",
                                "projection_failed",
                                "INVARIANT_VIOLATION",
                                &format!("failed to assemble scoped state: {err:?}"),
                            );
                        }
                    };
                    let total_visible = match scoped_all.scoped_position() {
                        Ok(pos) => pos as usize,
                        Err(err) => {
                            return verdict_refusal(
                                scope,
                                "unknown",
                                "projection_failed",
                                "INVARIANT_VIOLATION",
                                &format!("failed to read scoped position: {err}"),
                            );
                        }
                    };
                    if total_visible >= expected_pos {
                        return verdict_refusal(
                            scope,
                            "unknown",
                            "anchor_history_diverged",
                            "ANCHOR_HISTORY_DIVERGED",
                            &format!(
                                "scoped view reached position {total_visible} without matching receipt.anchor.hash"
                            ),
                        );
                    }
                    return verdict_refusal(
                        scope,
                        "unknown",
                        "anchor_not_reached",
                        "ANCHOR_NOT_REACHED",
                        &format!(
                            "scoped log has {total_visible} visible records, before receipt anchor position {expected_pos}"
                        ),
                    );
                };
                let raw_seq = idx + 1;
                let full = match query::project_records(&records[..raw_seq]) {
                    Ok(full) => full,
                    Err(err) => {
                        if scope.is_some() {
                            return receipt_unknown(scope);
                        }
                        return verdict_refusal(
                            scope,
                            "unknown",
                            "witness_chain_tampered",
                            err.code(),
                            &err.to_string(),
                        );
                    }
                };
                let (scoped, cut_raw_seq) =
                    match hosted::assemble_scoped_with_cut(&full, rscope, None, Some(raw_seq)) {
                        Ok(pair) => pair,
                        Err(AssembleError::AnchorHidden) => {
                            if scope.is_some() {
                                return receipt_unknown(scope);
                            }
                            return verdict_refusal(
                                scope,
                                "unknown",
                                "anchor_hidden",
                                "ANCHOR_HISTORY_DIVERGED",
                                "receipt anchor hash belongs to a record hidden from receipt.scope",
                            );
                        }
                        Err(err) => {
                            if scope.is_some() {
                                return receipt_unknown(scope);
                            }
                            return verdict_refusal(
                                scope,
                                "unknown",
                                "projection_failed",
                                "INVARIANT_VIOLATION",
                                &format!("failed to assemble scoped state: {err:?}"),
                            );
                        }
                    };
                let actual_pos = match scoped.scoped_position() {
                    Ok(pos) => pos as usize,
                    Err(err) => {
                        if scope.is_some() {
                            return receipt_unknown(scope);
                        }
                        return verdict_refusal(
                            scope,
                            "unknown",
                            "projection_failed",
                            "INVARIANT_VIOLATION",
                            &format!("failed to read scoped position: {err}"),
                        );
                    }
                };
                if actual_pos != expected_pos || cut_raw_seq != raw_seq {
                    if scope.is_some() {
                        return receipt_unknown(scope);
                    }
                    return verdict_refusal(
                        scope,
                        "unknown",
                        "anchor_position_mismatch",
                        "ANCHOR_HISTORY_DIVERGED",
                        &format!(
                            "record at receipt.anchor.hash has visible position {actual_pos}, not {expected_pos}"
                        ),
                    );
                }
                scoped
            }
        }
    };

    let limits = Limits {
        rows: receipt.header.limit_rows,
        bytes: receipt.header.limit_bytes,
        time: req.time,
    };
    let answer = match query::answer_with_params(&mut store, &req.sql, &req.params, limits) {
        Ok(ans) => ans,
        Err(err) => {
            let msg = if scope.is_some() {
                err.scoped_message()
            } else {
                err.to_string()
            };
            return verdict_refusal(scope, "unknown", "query_execution_failed", err.code(), &msg);
        }
    };

    let got_result_digest = result_digest(
        &receipt.header,
        &answer.columns,
        &answer.rows,
        answer.cut_by,
    );
    if got_result_digest == receipt.result_digest
        && answer.cut_by == receipt.truncated_by.as_deref()
    {
        reply::success(
            verify_meta(VERIFY_SCHEMA, scope),
            JsonValue::obj(vec![
                ("verdict", JsonValue::str_val("matches")),
                ("reason", JsonValue::Null),
            ]),
        )
    } else {
        verdict_refusal(
            scope,
            "differs",
            "result_digest_mismatch",
            "ANCHOR_REFUSED",
            "re-evaluated result digest differs from receipt.result_digest",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosted::tests::Log;
    use crate::query;
    use hosted_plane::reply::{exit_code, to_wire};
    use hosted_plane::witness::{GENESIS_HASH, HostedWitness, ProfileJail, WitnessKind};
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fos-atlasd-verify-{tag}-{}-{n}",
            std::process::id()
        ));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn obj(pairs: &[(&str, &str)]) -> JsonValue {
        JsonValue::obj(
            pairs
                .iter()
                .map(|(k, v)| (*k, JsonValue::str_val(*v)))
                .collect(),
        )
    }

    fn with_field(mut base: JsonValue, k: &str, v: JsonValue) -> JsonValue {
        if let JsonValue::Object(ref mut m) = base {
            m.insert(k.to_owned(), v);
        }
        base
    }

    fn mail_digest(subject: &str, body_digest: &str) -> String {
        let fields = JsonValue::Array(vec![
            JsonValue::str_val(subject),
            JsonValue::str_val(body_digest),
        ]);
        format!(
            "blake3:{}",
            blake3::hash(fields.to_canonical_string().as_bytes()).to_hex()
        )
    }

    fn add_mail(log: &mut Log, who: &str, sid: &str, op: &str, mid: &str, to: &str, subj: &str) {
        let key = format!("k-{mid}");
        let body = "blake3:00";
        let digest = mail_digest(subj, body);
        log.add(
            who,
            op,
            WitnessKind::OpIntent,
            obj(&[
                ("method", "mail.send"),
                ("idempotency_key", &key),
                ("recipient", to),
                ("sender_session", sid),
                ("mail_content_digest", &digest),
            ]),
        );
        log.add(
            who,
            op,
            WitnessKind::MailIntent,
            obj(&[
                ("message_id", mid),
                ("idempotency_key", &key),
                ("recipient", to),
            ]),
        );
        log.add(
            who,
            op,
            WitnessKind::MailDeliver,
            obj(&[
                ("message_id", mid),
                ("idempotency_key", &key),
                ("recipient", to),
                ("subject", subj),
                ("body_digest", body),
            ]),
        );
        let mut rcpt = obj(&[
            ("message_id", mid),
            ("sender", who),
            ("recipient", to),
            ("idempotency_key", &key),
            ("body_digest", body),
        ]);
        rcpt = with_field(rcpt, "delivered_count", JsonValue::Int(1));
        rcpt = with_field(rcpt, "replayed", JsonValue::Bool(false));
        log.add(
            who,
            op,
            WitnessKind::OpCommit,
            with_field(obj(&[("method", "mail.send")]), "receipt", rcpt),
        );
    }

    fn write_profile(tag: &str, log: &Log) -> PathBuf {
        let dir = temp_dir(tag);
        let jail = ProfileJail::open(&dir).unwrap();
        let mut witness = HostedWitness::open(&jail, "witness.log").unwrap();
        for rec in &log.records {
            witness
                .append(&rec.op_id, &rec.principal, rec.kind, rec.payload.clone())
                .unwrap();
        }
        dir
    }

    fn build_scoped_log() -> Log {
        let mut log = Log::new();
        for (who, sid) in [
            ("agent:ada", "s-1"),
            ("agent:ada", "s-2"),
            ("agent:bob", "s-bob"),
        ] {
            log.add(
                who,
                &format!("reg-{sid}"),
                WitnessKind::SessionRegister,
                obj(&[
                    ("session_id", sid),
                    ("alias", sid),
                    ("zone_id", "zone:0"),
                    ("posture", "COOPERATIVE_GATE"),
                ]),
            );
        }
        add_mail(
            &mut log,
            "agent:ada",
            "s-1",
            "op-m1",
            "msg_1",
            "agent:bob",
            "ada-secret-1",
        );
        add_mail(
            &mut log,
            "agent:ada",
            "s-1",
            "op-m2",
            "msg_2",
            "agent:bob",
            "ada-secret-2",
        );
        add_mail(
            &mut log,
            "agent:bob",
            "s-bob",
            "op-m3",
            "msg_3",
            "agent:ada",
            "bob-secret-1",
        );
        log
    }

    fn run_query(args: &[&str]) -> JsonValue {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        query::command(&owned)
    }

    fn run_verify(args: &[&str]) -> JsonValue {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        command(&owned)
    }

    fn write_receipt_file(dir: &Path, name: &str, receipt: &JsonValue) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, receipt.to_canonical_string()).unwrap();
        path
    }

    fn verdict_of(reply: &JsonValue) -> Option<&str> {
        reply
            .get("data")
            .and_then(|d| d.get("verdict"))
            .and_then(JsonValue::as_str)
    }

    fn reason_of(reply: &JsonValue) -> Option<&str> {
        reply
            .get("data")
            .and_then(|d| d.get("reason"))
            .and_then(JsonValue::as_str)
    }

    #[test]
    fn digest_distinguishes_types_neg_zero_truncation_and_borders() {
        let header = ReceiptHeader {
            version: 1,
            schema_version: hosted::SCHEMA.version,
            anchor_seq: 5,
            anchor_hash: GENESIS_HASH.to_owned(),
            scope: None,
            statement_digest: GENESIS_HASH.to_owned(),
            limit_rows: 1000,
            limit_bytes: 1 << 20,
        };
        let cols_one = vec!["v".to_owned()];

        // 1 vs '1'
        let d_int = result_digest(&header, &cols_one, &[vec![SqliteValue::Integer(1)]], None);
        let d_str = result_digest(&header, &cols_one, &[vec![SqliteValue::from("1")]], None);
        assert!(d_int.starts_with("blake3:") && d_int.len() == 71);
        assert_ne!(d_int, d_str, "1 vs '1' must differ");

        // NULL vs empty text vs empty blob
        let d_null = result_digest(&header, &cols_one, &[vec![SqliteValue::Null]], None);
        let d_empty = result_digest(&header, &cols_one, &[vec![SqliteValue::from("")]], None);
        let d_blob = result_digest(
            &header,
            &cols_one,
            &[vec![SqliteValue::Blob(Vec::new().into())]],
            None,
        );
        assert_ne!(d_null, d_empty, "NULL vs empty text must differ");
        assert_ne!(d_null, d_blob, "NULL vs empty blob must differ");
        assert_ne!(d_empty, d_blob, "empty text vs empty blob must differ");

        // -0.0 vs +0.0
        let d_pos_zero = result_digest(&header, &cols_one, &[vec![SqliteValue::Float(0.0)]], None);
        let d_neg_zero = result_digest(&header, &cols_one, &[vec![SqliteValue::Float(-0.0)]], None);
        assert_ne!(d_pos_zero, d_neg_zero, "-0.0 vs +0.0 must differ");

        // Truncated vs complete with the same rows
        let d_trunc_rows = result_digest(
            &header,
            &cols_one,
            &[vec![SqliteValue::Integer(1)]],
            Some("rows"),
        );
        let d_trunc_bytes = result_digest(
            &header,
            &cols_one,
            &[vec![SqliteValue::Integer(1)]],
            Some("bytes"),
        );
        assert_ne!(
            d_int, d_trunc_rows,
            "complete vs truncated(rows) must differ"
        );
        assert_ne!(
            d_trunc_rows, d_trunc_bytes,
            "truncated(rows) vs truncated(bytes) must differ"
        );

        // Field borders: ["ab", "c"] vs ["a", "bc"], and column name borders
        let cols_two = vec!["a".to_owned(), "b".to_owned()];
        let d_border_1 = result_digest(
            &header,
            &cols_two,
            &[vec![SqliteValue::from("ab"), SqliteValue::from("c")]],
            None,
        );
        let d_border_2 = result_digest(
            &header,
            &cols_two,
            &[vec![SqliteValue::from("a"), SqliteValue::from("bc")]],
            None,
        );
        assert_ne!(d_border_1, d_border_2, "cell borders must differ");

        let d_col_1 = result_digest(
            &header,
            &["ab".to_owned(), "c".to_owned()],
            &[vec![SqliteValue::Integer(1), SqliteValue::Integer(2)]],
            None,
        );
        let d_col_2 = result_digest(
            &header,
            &["a".to_owned(), "bc".to_owned()],
            &[vec![SqliteValue::Integer(1), SqliteValue::Integer(2)]],
            None,
        );
        assert_ne!(d_col_1, d_col_2, "column name borders must differ");

        // Statement + parameter digests
        let s_int = statement_digest("SELECT ?1", &[SqliteValue::Integer(1)]);
        let s_str = statement_digest("SELECT ?1", &[SqliteValue::from("1")]);
        let s_null = statement_digest("SELECT ?1", &[SqliteValue::Null]);
        let s_empty = statement_digest("SELECT ?1", &[SqliteValue::from("")]);
        let s_p0 = statement_digest("SELECT ?1", &[SqliteValue::Float(0.0)]);
        let s_n0 = statement_digest("SELECT ?1", &[SqliteValue::Float(-0.0)]);
        let s_b1 = statement_digest(
            "SELECT ?1, ?2",
            &[SqliteValue::from("ab"), SqliteValue::from("c")],
        );
        let s_b2 = statement_digest(
            "SELECT ?1, ?2",
            &[SqliteValue::from("a"), SqliteValue::from("bc")],
        );
        assert!(s_int.starts_with("blake3:") && s_int.len() == 71);
        assert_ne!(s_int, s_str);
        assert_ne!(s_null, s_empty);
        assert_ne!(s_p0, s_n0);
        assert_ne!(s_b1, s_b2);
    }

    #[test]
    fn verifiable_scoped_receipt_checked_by_owner_lesser_and_peer_and_survives_log_growth() {
        let log = build_scoped_log();
        let profile = write_profile("scoped", &log);
        let p = profile.to_str().unwrap();
        let sql =
            "SELECT message_id, subject FROM mail WHERE sender = ?1 ORDER BY message_id, subject";
        let params = "[\"agent:ada\"]";

        let reply = run_query(&[
            "--profile",
            p,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
            "--params",
            params,
            "--verifiable",
            sql,
        ]);
        assert_eq!(reply.get("ok"), Some(&JsonValue::Bool(true)), "{reply:?}");
        let receipt = reply
            .get("meta")
            .and_then(|m| m.get("receipt"))
            .expect("verifiable reply carries meta.receipt");
        let work_dir = temp_dir("scoped-rcpt");
        let rcpt_path = write_receipt_file(&work_dir, "receipt.json", receipt);
        let missing_path = work_dir.join("does-not-exist.json");
        let rp = rcpt_path.to_str().unwrap();
        let mp = missing_path.to_str().unwrap();

        // 1. Owner checks receipt -> matches (exit 0).
        let by_owner = run_verify(&[
            "--profile",
            p,
            "--receipt",
            rp,
            "--sql",
            sql,
            "--params",
            params,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ]);
        assert_eq!(verdict_of(&by_owner), Some("matches"), "{by_owner:?}");
        assert_eq!(exit_code(&by_owner), 0);

        // 2. Unscoped verifier checks receipt -> runs under receipt's scope -> matches (exit 0).
        let by_admin = run_verify(&[
            "--profile",
            p,
            "--receipt",
            rp,
            "--sql",
            sql,
            "--params",
            params,
        ]);
        assert_eq!(verdict_of(&by_admin), Some("matches"), "{by_admin:?}");
        assert_eq!(exit_code(&by_admin), 0);

        // 3. Somebody with fewer rights (same principal, no session) -> unknown,
        //    byte-for-byte identical to an unknown/missing receipt.
        let by_fewer = run_verify(&[
            "--profile",
            p,
            "--receipt",
            rp,
            "--sql",
            sql,
            "--params",
            params,
            "--as",
            "agent:ada",
        ]);
        let missing_fewer = run_verify(&[
            "--profile",
            p,
            "--receipt",
            mp,
            "--sql",
            sql,
            "--params",
            params,
            "--as",
            "agent:ada",
        ]);
        assert_eq!(verdict_of(&by_fewer), Some("unknown"), "{by_fewer:?}");
        assert_eq!(reason_of(&by_fewer), Some("receipt_unknown"));
        assert_eq!(exit_code(&by_fewer), 3);
        assert_eq!(to_wire(&by_fewer), to_wire(&missing_fewer));

        // 4. Somebody with other rights of the same size (different principal or different session)
        //    -> unknown, byte-for-byte identical to a missing receipt.
        for (who, sid) in [("agent:bob", "s-bob"), ("agent:ada", "s-2")] {
            let by_peer = run_verify(&[
                "--profile",
                p,
                "--receipt",
                rp,
                "--sql",
                sql,
                "--params",
                params,
                "--as",
                who,
                "--session",
                sid,
            ]);
            let missing_peer = run_verify(&[
                "--profile",
                p,
                "--receipt",
                mp,
                "--sql",
                sql,
                "--params",
                params,
                "--as",
                who,
                "--session",
                sid,
            ]);
            assert_eq!(verdict_of(&by_peer), Some("unknown"), "{who}/{sid}");
            assert_eq!(exit_code(&by_peer), 3);
            assert_eq!(to_wire(&by_peer), to_wire(&missing_peer));
        }

        // 5. Log grows between query and check (both visible and hidden mail appended) ->
        //    answer stays `matches`!
        let jail = ProfileJail::open(&profile).unwrap();
        let mut witness = HostedWitness::open(&jail, "witness.log").unwrap();
        let mut extended = log;
        add_mail(
            &mut extended,
            "agent:ada",
            "s-1",
            "op-m4",
            "msg_4",
            "agent:bob",
            "later-visible",
        );
        add_mail(
            &mut extended,
            "agent:bob",
            "s-bob",
            "op-m5",
            "msg_5",
            "agent:ada",
            "later-hidden",
        );
        for rec in &extended.records[witness.head_seq() as usize..] {
            witness
                .append(&rec.op_id, &rec.principal, rec.kind, rec.payload.clone())
                .unwrap();
        }
        let after_growth = run_verify(&[
            "--profile",
            p,
            "--receipt",
            rp,
            "--sql",
            sql,
            "--params",
            params,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ]);
        assert_eq!(
            verdict_of(&after_growth),
            Some("matches"),
            "{after_growth:?}"
        );
        assert_eq!(exit_code(&after_growth), 0);

        drop(fs::remove_dir_all(&profile));
        drop(fs::remove_dir_all(&work_dir));
    }

    #[test]
    fn verifiable_single_byte_mutations_in_receipt_log_and_statement_never_match() {
        let log = build_scoped_log();
        let profile = write_profile("mutate", &log);
        let p = profile.to_str().unwrap();
        let sql = "SELECT COUNT(*) FROM sessions";

        let reply = run_query(&[
            "--profile",
            p,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
            "--verifiable",
            sql,
        ]);
        assert_eq!(reply.get("ok"), Some(&JsonValue::Bool(true)), "{reply:?}");
        let receipt = reply.get("meta").unwrap().get("receipt").unwrap();
        let canonical = receipt.to_canonical_string();
        let work_dir = temp_dir("mutate-rcpt");

        // Flip every single byte offset of the canonical receipt: NONE may ever yield `matches`.
        for idx in 0..canonical.len() {
            let mut bytes = canonical.as_bytes().to_vec();
            bytes[idx] = match bytes[idx] {
                b'a' => b'b',
                b'1' => b'2',
                b'0' => b'1',
                b => b ^ 0x01,
            };
            let mutated_path = work_dir.join("mutated.json");
            fs::write(&mutated_path, &bytes).unwrap();
            let res = run_verify(&[
                "--profile",
                p,
                "--receipt",
                mutated_path.to_str().unwrap(),
                "--sql",
                sql,
            ]);
            assert_ne!(
                verdict_of(&res),
                Some("matches"),
                "1-byte flip at offset {idx} still matched: {res:?}"
            );
            assert_ne!(exit_code(&res), 0, "1-byte flip at offset {idx} exited 0");
        }

        // Targeted semantic mutations:
        let mutate_and_verify = |name: &str, f: &dyn Fn(&mut JsonValue)| -> JsonValue {
            let mut copy = receipt.clone();
            f(&mut copy);
            let path = write_receipt_file(&work_dir, name, &copy);
            run_verify(&[
                "--profile",
                p,
                "--receipt",
                path.to_str().unwrap(),
                "--sql",
                sql,
            ])
        };

        // 1. Flipped result_digest -> `differs` (exit 14).
        let diff_res = mutate_and_verify("diff_result.json", &|v| {
            if let JsonValue::Object(m) = v
                && let Some(JsonValue::Str(s)) = m.get_mut("result_digest")
            {
                let last = s.pop().unwrap();
                s.push(if last == 'a' { 'b' } else { 'a' });
            }
        });
        assert_eq!(verdict_of(&diff_res), Some("differs"), "{diff_res:?}");
        assert_eq!(exit_code(&diff_res), 14);

        // 2. Flipped `limits.rows` (1000 -> 999) on a 1-row result -> `differs` (exit 14).
        let diff_lim = mutate_and_verify("diff_lim.json", &|v| {
            if let JsonValue::Object(m) = v
                && let Some(JsonValue::Object(l)) = m.get_mut("limits")
            {
                l.insert("rows".into(), JsonValue::Int(999));
            }
        });
        assert_eq!(verdict_of(&diff_lim), Some("differs"), "{diff_lim:?}");
        assert_eq!(exit_code(&diff_lim), 14);

        // 3. Flipped `scope.principal` checked by unscoped verifier -> never `matches`
        //    (since Ada's last visible record is Ada's mail commit, hidden from `agent:adb`,
        //    this yields `unknown`/`anchor_hidden`, exit 14).
        let diff_scope = mutate_and_verify("diff_scope.json", &|v| {
            if let JsonValue::Object(m) = v
                && let Some(JsonValue::Object(s)) = m.get_mut("scope")
            {
                s.insert("principal".into(), JsonValue::str_val("agent:adb"));
            }
        });
        assert_eq!(verdict_of(&diff_scope), Some("unknown"), "{diff_scope:?}");
        assert_eq!(reason_of(&diff_scope), Some("anchor_hidden"));
        assert_eq!(exit_code(&diff_scope), 14);

        // 4. Schema version mismatch -> `unknown` (`schema_version_mismatch`).
        let bad_schema = mutate_and_verify("bad_schema.json", &|v| {
            if let JsonValue::Object(m) = v {
                m.insert("schema_version".into(), JsonValue::Int(1));
            }
        });
        assert_eq!(verdict_of(&bad_schema), Some("unknown"), "{bad_schema:?}");
        assert_eq!(reason_of(&bad_schema), Some("schema_version_mismatch"));

        // 5. One changed byte in `--sql` -> `unknown` (`statement_mismatch`).
        let orig_path = write_receipt_file(&work_dir, "orig.json", receipt);
        let op = orig_path.to_str().unwrap();
        let bad_sql = run_verify(&[
            "--profile",
            p,
            "--receipt",
            op,
            "--sql",
            "SELECT COUNT(*) FROM sessions ",
        ]);
        assert_eq!(verdict_of(&bad_sql), Some("unknown"), "{bad_sql:?}");
        assert_eq!(reason_of(&bad_sql), Some("statement_mismatch"));

        // 6. One changed byte in `witness.log` before the anchor -> `unknown`, never `matches`.
        let log_path = profile.join("witness.log");
        let mut log_bytes = fs::read(&log_path).unwrap();
        let pos = log_bytes
            .windows(12)
            .position(|w| w == b"ada-secret-1")
            .expect("subject in witness.log");
        log_bytes[pos] = b'X';
        fs::write(&log_path, &log_bytes).unwrap();
        let bad_log = run_verify(&["--profile", p, "--receipt", op, "--sql", sql]);
        assert_eq!(verdict_of(&bad_log), Some("unknown"), "{bad_log:?}");
        assert_eq!(reason_of(&bad_log), Some("witness_chain_tampered"));
        assert_eq!(exit_code(&bad_log), 14);

        // 7. Forked/shorter valid log at the anchor -> `unknown` (`anchor_not_reached` / `anchor_history_diverged`).
        // Every caller sees `edit.refused`, so the fork has the same length for each of them.
        let mut forked = Log::new();
        forked.add(
            "agent:ada",
            "fork-1",
            WitnessKind::SessionEvent,
            obj(&[("event", "edit.refused")]),
        );
        let short_profile = write_profile("short", &forked);
        let short_res = run_verify(&[
            "--profile",
            short_profile.to_str().unwrap(),
            "--receipt",
            op,
            "--sql",
            sql,
        ]);
        assert_eq!(verdict_of(&short_res), Some("unknown"), "{short_res:?}");
        assert_eq!(reason_of(&short_res), Some("anchor_not_reached"));
        assert_eq!(exit_code(&short_res), 7);

        while forked.records.len() < log.records.len() {
            let n = forked.records.len();
            forked.add(
                "agent:ada",
                &format!("fork-{n}"),
                WitnessKind::SessionEvent,
                obj(&[("event", "edit.refused")]),
            );
        }
        let fork_profile = write_profile("forked", &forked);
        let fork_res = run_verify(&[
            "--profile",
            fork_profile.to_str().unwrap(),
            "--receipt",
            op,
            "--sql",
            sql,
        ]);
        assert_eq!(verdict_of(&fork_res), Some("unknown"), "{fork_res:?}");
        assert_eq!(reason_of(&fork_res), Some("anchor_history_diverged"));
        assert_eq!(exit_code(&fork_res), 14);

        drop(fs::remove_dir_all(&profile));
        drop(fs::remove_dir_all(&short_profile));
        drop(fs::remove_dir_all(&fork_profile));
        drop(fs::remove_dir_all(&work_dir));
    }

    #[test]
    fn verifiable_nondeterministic_and_unordered_queries_refused_and_unknown() {
        let log = build_scoped_log();
        let profile = write_profile("nondet", &log);
        let p = profile.to_str().unwrap();
        let head = log.records.last().unwrap();
        let work_dir = temp_dir("nondet-rcpt");

        let nondet_sqls = [
            "SELECT random()",
            "SELECT hex(randomblob(8))",
            "SELECT CURRENT_TIMESTAMP",
            "SELECT datetime('now')",
            "SELECT unixepoch()",
            "SELECT changes()",
            "SELECT total_changes()",
            "SELECT sqlite_version()",
        ];
        for sql in nondet_sqls {
            let q = run_query(&["--profile", p, "--verifiable", sql]);
            assert_eq!(
                q.get("ok"),
                Some(&JsonValue::Bool(false)),
                "expected refusal for {sql}: {q:?}"
            );
            assert_eq!(exit_code(&q), 2, "expected usage exit for {sql}");

            // Even with a hand-crafted receipt matching statement_digest, verify returns `unknown`.
            let crafted = JsonValue::obj(vec![
                ("version", JsonValue::Int(1)),
                ("schema_version", JsonValue::Int(hosted::SCHEMA.version)),
                (
                    "anchor",
                    JsonValue::obj(vec![
                        ("seq", JsonValue::Int(head.seq as i64)),
                        ("hash", JsonValue::str_val(&head.record_hash)),
                    ]),
                ),
                ("scope", JsonValue::Null),
                (
                    "statement_digest",
                    JsonValue::str_val(statement_digest(sql, &[])),
                ),
                (
                    "limits",
                    JsonValue::obj(vec![
                        ("rows", JsonValue::Int(1000)),
                        ("bytes", JsonValue::Int(1 << 20)),
                        ("truncated_by", JsonValue::Null),
                    ]),
                ),
                ("result_digest", JsonValue::str_val(GENESIS_HASH)),
            ]);
            let rp = write_receipt_file(&work_dir, "crafted.json", &crafted);
            let v = run_verify(&[
                "--profile",
                p,
                "--receipt",
                rp.to_str().unwrap(),
                "--sql",
                sql,
            ]);
            assert_eq!(verdict_of(&v), Some("unknown"), "{sql}: {v:?}");
            assert_eq!(reason_of(&v), Some("nondeterministic_sql"), "{sql}: {v:?}");
        }

        let unordered_sqls = [
            "SELECT seq FROM events",
            "SELECT kind, COUNT(*) FROM events GROUP BY kind",
            "SELECT seq FROM events LIMIT 1",
            "SELECT * FROM (SELECT seq FROM events LIMIT 2) ORDER BY seq",
            "SELECT group_concat(principal) FROM events",
        ];
        for sql in unordered_sqls {
            let q = run_query(&["--profile", p, "--verifiable", sql]);
            assert_eq!(
                q.get("ok"),
                Some(&JsonValue::Bool(false)),
                "expected refusal for unordered {sql}: {q:?}"
            );
            assert_eq!(exit_code(&q), 2);

            let crafted = JsonValue::obj(vec![
                ("version", JsonValue::Int(1)),
                ("schema_version", JsonValue::Int(hosted::SCHEMA.version)),
                (
                    "anchor",
                    JsonValue::obj(vec![
                        ("seq", JsonValue::Int(head.seq as i64)),
                        ("hash", JsonValue::str_val(&head.record_hash)),
                    ]),
                ),
                ("scope", JsonValue::Null),
                (
                    "statement_digest",
                    JsonValue::str_val(statement_digest(sql, &[])),
                ),
                (
                    "limits",
                    JsonValue::obj(vec![
                        ("rows", JsonValue::Int(1000)),
                        ("bytes", JsonValue::Int(1 << 20)),
                        ("truncated_by", JsonValue::Null),
                    ]),
                ),
                ("result_digest", JsonValue::str_val(GENESIS_HASH)),
            ]);
            let rp = write_receipt_file(&work_dir, "unordered.json", &crafted);
            let v = run_verify(&[
                "--profile",
                p,
                "--receipt",
                rp.to_str().unwrap(),
                "--sql",
                sql,
            ]);
            assert_eq!(verdict_of(&v), Some("unknown"), "{sql}: {v:?}");
            assert_eq!(reason_of(&v), Some("unordered_query"), "{sql}: {v:?}");
        }

        // Deterministic queries allowed without ORDER BY: scalar, ungrouped aggregate, VALUES,
        // and group_concat with explicit in-aggregate ORDER BY naming the joined expression.
        for sql in [
            "SELECT 1, '1', NULL, '', -0.0",
            "SELECT COUNT(*), MIN(seq), MAX(seq) FROM events",
            "VALUES (1, 'a'), (2, 'b')",
            "SELECT group_concat(principal ORDER BY seq, principal) FROM events",
        ] {
            let q = run_query(&["--profile", p, "--verifiable", sql]);
            assert_eq!(q.get("ok"), Some(&JsonValue::Bool(true)), "{sql}: {q:?}");
            let rcpt = q.get("meta").unwrap().get("receipt").unwrap();
            let rp = write_receipt_file(&work_dir, "ok.json", rcpt);
            let v = run_verify(&[
                "--profile",
                p,
                "--receipt",
                rp.to_str().unwrap(),
                "--sql",
                sql,
            ]);
            assert_eq!(verdict_of(&v), Some("matches"), "{sql}: {v:?}");
            assert_eq!(exit_code(&v), 0);
        }

        drop(fs::remove_dir_all(&profile));
        drop(fs::remove_dir_all(&work_dir));
    }

    #[test]
    fn verifiable_stranger_receipt_input_validation() {
        let log = build_scoped_log();
        let profile = write_profile("stranger", &log);
        let p = profile.to_str().unwrap();
        let sql = "SELECT COUNT(*) FROM events";
        let q = run_query(&["--profile", p, "--verifiable", sql]);
        assert_eq!(q.get("ok"), Some(&JsonValue::Bool(true)), "{q:?}");
        let valid = q.get("meta").unwrap().get("receipt").unwrap().clone();
        let work_dir = temp_dir("stranger-rcpt");

        // 1. Oversized receipt file (> 64 KiB).
        let big_path = work_dir.join("big.json");
        fs::write(&big_path, vec![b' '; 70_000]).unwrap();
        let big = run_verify(&[
            "--profile",
            p,
            "--receipt",
            big_path.to_str().unwrap(),
            "--sql",
            sql,
        ]);
        assert_eq!(verdict_of(&big), Some("unknown"), "{big:?}");
        assert_eq!(reason_of(&big), Some("receipt_invalid"));

        // 2. Symlink to a valid receipt file is refused.
        let real_path = write_receipt_file(&work_dir, "real.json", &valid);
        let sym_path = work_dir.join("link.json");
        std::os::unix::fs::symlink(&real_path, &sym_path).unwrap();
        let sym = run_verify(&[
            "--profile",
            p,
            "--receipt",
            sym_path.to_str().unwrap(),
            "--sql",
            sql,
        ]);
        assert_eq!(verdict_of(&sym), Some("unknown"), "{sym:?}");
        assert_eq!(reason_of(&sym), Some("receipt_invalid"));

        // 3. Structural / range / hex violations.
        let bad_cases: Vec<(&str, JsonValue)> = vec![
            (
                "extra_key",
                with_field(valid.clone(), "extra", JsonValue::Int(1)),
            ),
            (
                "short_25_hex_anchor",
                with_field(
                    valid.clone(),
                    "anchor",
                    JsonValue::obj(vec![
                        ("seq", JsonValue::Int(1)),
                        (
                            "hash",
                            JsonValue::str_val("blake3:0123456789abcdef012345678"),
                        ),
                    ]),
                ),
            ),
            (
                "negative_seq",
                with_field(
                    valid.clone(),
                    "anchor",
                    JsonValue::obj(vec![
                        ("seq", JsonValue::Int(-1)),
                        ("hash", JsonValue::str_val(GENESIS_HASH)),
                    ]),
                ),
            ),
            (
                "rows_above_max",
                with_field(
                    valid.clone(),
                    "limits",
                    JsonValue::obj(vec![
                        ("rows", JsonValue::Int(1001)),
                        ("bytes", JsonValue::Int(1 << 20)),
                        ("truncated_by", JsonValue::Null),
                    ]),
                ),
            ),
            (
                "bogus_truncated_by",
                with_field(
                    valid.clone(),
                    "limits",
                    JsonValue::obj(vec![
                        ("rows", JsonValue::Int(1000)),
                        ("bytes", JsonValue::Int(1 << 20)),
                        ("truncated_by", JsonValue::str_val("time")),
                    ]),
                ),
            ),
            (
                "empty_principal",
                with_field(
                    valid.clone(),
                    "scope",
                    JsonValue::obj(vec![
                        ("principal", JsonValue::str_val("")),
                        ("session", JsonValue::Null),
                    ]),
                ),
            ),
            (
                "unscoped_with_position_anchor",
                with_field(
                    valid.clone(),
                    "anchor",
                    JsonValue::obj(vec![
                        ("position", JsonValue::Int(1)),
                        ("hash", JsonValue::str_val(GENESIS_HASH)),
                    ]),
                ),
            ),
            (
                "scoped_with_seq_anchor",
                with_field(
                    valid.clone(),
                    "scope",
                    JsonValue::obj(vec![
                        ("principal", JsonValue::str_val("agent:ada")),
                        ("session", JsonValue::Null),
                    ]),
                ),
            ),
            (
                "control_char_principal",
                with_field(
                    valid,
                    "scope",
                    JsonValue::obj(vec![
                        ("principal", JsonValue::str_val("agent:\nada")),
                        ("session", JsonValue::Null),
                    ]),
                ),
            ),
        ];
        for (label, bad) in bad_cases {
            let bp = write_receipt_file(&work_dir, &format!("{label}.json"), &bad);
            let res = run_verify(&[
                "--profile",
                p,
                "--receipt",
                bp.to_str().unwrap(),
                "--sql",
                sql,
            ]);
            assert_eq!(verdict_of(&res), Some("unknown"), "{label}: {res:?}");
            assert_eq!(reason_of(&res), Some("receipt_invalid"), "{label}: {res:?}");
            assert_eq!(exit_code(&res), 14, "{label}: {res:?}");
        }

        drop(fs::remove_dir_all(&profile));
        drop(fs::remove_dir_all(&work_dir));
    }

    #[test]
    fn verifiable_truncation_by_rows_roundtrips_and_detects_tampering() {
        let log = build_scoped_log();
        let profile = write_profile("trunc", &log);
        let p = profile.to_str().unwrap();
        let sql = "SELECT seq, kind FROM events ORDER BY seq, kind";

        let q = run_query(&["--profile", p, "--rows", "2", "--verifiable", sql]);
        assert_eq!(q.get("ok"), Some(&JsonValue::Bool(true)), "{q:?}");
        assert_eq!(
            q.get("data").and_then(|d| d.get("truncated_by")),
            Some(&JsonValue::str_val("rows"))
        );
        let rcpt = q.get("meta").unwrap().get("receipt").unwrap();
        let work_dir = temp_dir("trunc-rcpt");
        let rp = write_receipt_file(&work_dir, "trunc.json", rcpt);

        let ok = run_verify(&[
            "--profile",
            p,
            "--receipt",
            rp.to_str().unwrap(),
            "--sql",
            sql,
        ]);
        assert_eq!(verdict_of(&ok), Some("matches"), "{ok:?}");
        assert_eq!(exit_code(&ok), 0);

        // Claiming truncated_by = null on a truncated result -> differs (exit 14).
        let mut lied = rcpt.clone();
        if let JsonValue::Object(m) = &mut lied
            && let Some(JsonValue::Object(l)) = m.get_mut("limits")
        {
            l.insert("truncated_by".into(), JsonValue::Null);
        }
        let lp = write_receipt_file(&work_dir, "lied.json", &lied);
        let bad = run_verify(&[
            "--profile",
            p,
            "--receipt",
            lp.to_str().unwrap(),
            "--sql",
            sql,
        ]);
        assert_eq!(verdict_of(&bad), Some("differs"), "{bad:?}");
        assert_eq!(exit_code(&bad), 14);

        drop(fs::remove_dir_all(&profile));
        drop(fs::remove_dir_all(&work_dir));
    }

    #[test]
    fn verifiable_params_neg_zero_and_scoped_at_prefix_roundtrip() {
        let log = build_scoped_log();
        let profile = write_profile("negzero-at", &log);
        let p = profile.to_str().unwrap();
        let work_dir = temp_dir("negzero-at-rcpt");

        // End-to-end `-0.0` vs `+0.0` via typed `--params` and FrankenSQLite.
        let q_neg = run_query(&[
            "--profile",
            p,
            "--params",
            "[{\"real\":\"-0.0\"}]",
            "--verifiable",
            "SELECT ?1 AS z",
        ]);
        let q_pos = run_query(&[
            "--profile",
            p,
            "--params",
            "[{\"real\":\"0.0\"}]",
            "--verifiable",
            "SELECT ?1 AS z",
        ]);
        assert_eq!(q_neg.get("ok"), Some(&JsonValue::Bool(true)), "{q_neg:?}");
        assert_eq!(q_pos.get("ok"), Some(&JsonValue::Bool(true)), "{q_pos:?}");
        let r_neg = q_neg.get("meta").unwrap().get("receipt").unwrap();
        let r_pos = q_pos.get("meta").unwrap().get("receipt").unwrap();
        assert_ne!(
            r_neg.get("result_digest"),
            r_pos.get("result_digest"),
            "-0.0 and +0.0 receipts must have different result_digest"
        );
        let p_neg = write_receipt_file(&work_dir, "neg.json", r_neg);
        let v_neg = run_verify(&[
            "--profile",
            p,
            "--receipt",
            p_neg.to_str().unwrap(),
            "--sql",
            "SELECT ?1 AS z",
            "--params",
            "[{\"real\":\"-0.0\"}]",
        ]);
        assert_eq!(verdict_of(&v_neg), Some("matches"), "{v_neg:?}");
        assert_eq!(exit_code(&v_neg), 0);

        // Scoped query at an earlier visible `--at 7` (after msg_1, before msg_2) verifies as
        // `matches` even though later records already exist in the log.
        let sql_at = "SELECT message_id FROM mail ORDER BY message_id";
        let q_at = run_query(&[
            "--profile",
            p,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
            "--at",
            "7",
            "--verifiable",
            sql_at,
        ]);
        assert_eq!(q_at.get("ok"), Some(&JsonValue::Bool(true)), "{q_at:?}");
        let r_at = q_at.get("meta").unwrap().get("receipt").unwrap();
        let p_at = write_receipt_file(&work_dir, "at7.json", r_at);
        let v_at = run_verify(&[
            "--profile",
            p,
            "--receipt",
            p_at.to_str().unwrap(),
            "--sql",
            sql_at,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ]);
        assert_eq!(verdict_of(&v_at), Some("matches"), "{v_at:?}");
        assert_eq!(exit_code(&v_at), 0);

        drop(fs::remove_dir_all(&profile));
        drop(fs::remove_dir_all(&work_dir));
    }

    #[test]
    fn verifiable_v1_receipt_returns_unknown_schema_version_mismatch_never_differs() {
        use crate::store::{Schema, Store};

        // Schema v1 DDL had no `method` column on `mail_admissions` and a 4-column UNIQUE key.
        const V1_SQL: &str = "CREATE TABLE witness_meta (\
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\
            applied_seq INTEGER NOT NULL,\
            chain_hash TEXT NOT NULL,\
            schema_version INTEGER NOT NULL\
        );\
        CREATE TABLE mail_admissions (\
            op_id TEXT PRIMARY KEY,\
            principal TEXT NOT NULL,\
            has_session INTEGER NOT NULL CHECK (has_session IN (0, 1)),\
            sender_session TEXT NOT NULL,\
            idempotency_key TEXT NOT NULL,\
            recipient TEXT NOT NULL,\
            content_digest TEXT,\
            message_id TEXT,\
            UNIQUE (principal, has_session, sender_session, idempotency_key)\
        );";
        const V1_SCOPED_SQL: &str = "CREATE TABLE witness_meta (\
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\
            applied_seq INTEGER NOT NULL,\
            schema_version INTEGER NOT NULL\
        );\
        CREATE TABLE mail_admissions (\
            op_id TEXT PRIMARY KEY,\
            principal TEXT NOT NULL,\
            has_session INTEGER NOT NULL CHECK (has_session IN (0, 1)),\
            sender_session TEXT NOT NULL,\
            idempotency_key TEXT NOT NULL,\
            recipient TEXT NOT NULL,\
            content_digest TEXT,\
            message_id TEXT,\
            UNIQUE (principal, has_session, sender_session, idempotency_key)\
        );";
        static V1_SCHEMA: Schema = Schema {
            sql: V1_SQL,
            version: 1,
            tables: &[("witness_meta", "singleton"), ("mail_admissions", "op_id")],
            genesis: GENESIS_HASH,
        };
        static V1_SCOPED_SCHEMA: Schema = Schema {
            sql: V1_SCOPED_SQL,
            version: 1,
            tables: &[("witness_meta", "singleton"), ("mail_admissions", "op_id")],
            genesis: GENESIS_HASH,
        };

        let log = build_scoped_log();
        let profile = write_profile("v1-rcpt", &log);
        let p = profile.to_str().unwrap();
        let work_dir = temp_dir("v1-rcpt-work");
        let sql = "SELECT sql FROM sqlite_schema WHERE name = 'mail_admissions' ORDER BY sql";

        // Confirm fresh receipts emit the current schema_version and verify as `matches`.
        let q_full = run_query(&["--profile", p, "--verifiable", sql]);
        assert_eq!(q_full.get("ok"), Some(&JsonValue::Bool(true)), "{q_full:?}");
        let r_full = q_full.get("meta").unwrap().get("receipt").unwrap();
        assert_eq!(
            r_full.get("schema_version").and_then(JsonValue::as_i64),
            Some(hosted::SCHEMA.version),
            "unscoped verifiable receipt must carry current schema_version: {r_full:?}"
        );
        let r_full_path = write_receipt_file(&work_dir, "v2_full.json", r_full);
        let v_full_ok = run_verify(&[
            "--profile",
            p,
            "--receipt",
            r_full_path.to_str().unwrap(),
            "--sql",
            sql,
        ]);
        assert_eq!(verdict_of(&v_full_ok), Some("matches"), "{v_full_ok:?}");
        assert_eq!(exit_code(&v_full_ok), 0);

        let q_scoped = run_query(&[
            "--profile",
            p,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
            "--verifiable",
            sql,
        ]);
        assert_eq!(
            q_scoped.get("ok"),
            Some(&JsonValue::Bool(true)),
            "{q_scoped:?}"
        );
        let r_scoped = q_scoped.get("meta").unwrap().get("receipt").unwrap();
        assert_eq!(
            r_scoped.get("schema_version").and_then(JsonValue::as_i64),
            Some(hosted::SCOPED_SCHEMA.version),
            "scoped verifiable receipt must carry current schema_version: {r_scoped:?}"
        );
        let r_scoped_path = write_receipt_file(&work_dir, "v2_scoped.json", r_scoped);
        let v_scoped_ok = run_verify(&[
            "--profile",
            p,
            "--receipt",
            r_scoped_path.to_str().unwrap(),
            "--sql",
            sql,
            "--as",
            "agent:ada",
            "--session",
            "s-1",
        ]);
        assert_eq!(verdict_of(&v_scoped_ok), Some("matches"), "{v_scoped_ok:?}");
        assert_eq!(exit_code(&v_scoped_ok), 0);

        // Compute genuine v1 query results on v1 DDL (proving the DDL rows really differ from v2,
        // so keeping SCHEMA.version = 1 would have falsely called these honest receipts `differs`).
        let mut v1_full_store = Store::new(&V1_SCHEMA).unwrap();
        let mut v1_full_rows = Vec::new();
        let v1_full_cols = v1_full_store
            .select(sql, Duration::from_secs(5), |row| {
                v1_full_rows.push(row);
                true
            })
            .unwrap();
        let mut v2_full_store = Store::new(&hosted::SCHEMA).unwrap();
        let mut v2_full_rows = Vec::new();
        let _v2_full_cols = v2_full_store
            .select(sql, Duration::from_secs(5), |row| {
                v2_full_rows.push(row);
                true
            })
            .unwrap();
        assert_ne!(
            v1_full_rows, v2_full_rows,
            "v1 and v2 mail_admissions DDL must differ"
        );

        let head = log.records.last().unwrap();
        let v1_full_header = ReceiptHeader {
            version: RECEIPT_VERSION,
            schema_version: 1,
            anchor_seq: head.seq as i64,
            anchor_hash: head.record_hash.clone(),
            scope: None,
            statement_digest: statement_digest(sql, &[]),
            limit_rows: Limits::default().rows,
            limit_bytes: Limits::default().bytes,
        };
        let v1_full_rcpt = Receipt {
            result_digest: result_digest(&v1_full_header, &v1_full_cols, &v1_full_rows, None),
            header: v1_full_header,
            truncated_by: None,
        };
        let v1_full_path = write_receipt_file(&work_dir, "v1_full.json", &v1_full_rcpt.to_json());
        let v_full_old = run_verify(&[
            "--profile",
            p,
            "--receipt",
            v1_full_path.to_str().unwrap(),
            "--sql",
            sql,
        ]);
        assert_eq!(verdict_of(&v_full_old), Some("unknown"), "{v_full_old:?}");
        assert_ne!(verdict_of(&v_full_old), Some("differs"));
        assert_eq!(
            reason_of(&v_full_old),
            Some("schema_version_mismatch"),
            "{v_full_old:?}"
        );
        assert_eq!(
            v_full_old
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str),
            Some("SCHEMA_VIOLATION"),
            "{v_full_old:?}"
        );
        assert_eq!(exit_code(&v_full_old), 2, "{v_full_old:?}");

        // Same check for an honest scoped v1 receipt (checked by scoped owner and unscoped).
        let mut v1_scoped_store = Store::new_scoped(&V1_SCOPED_SCHEMA).unwrap();
        let mut v1_scoped_rows = Vec::new();
        let v1_scoped_cols = v1_scoped_store
            .select(sql, Duration::from_secs(5), |row| {
                v1_scoped_rows.push(row);
                true
            })
            .unwrap();
        let scoped_anchor = r_scoped.get("anchor").unwrap();
        let scoped_pos = scoped_anchor
            .get("position")
            .and_then(JsonValue::as_i64)
            .unwrap();
        let scoped_hash = scoped_anchor
            .get("hash")
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_owned();
        let v1_scoped_header = ReceiptHeader {
            version: RECEIPT_VERSION,
            schema_version: 1,
            anchor_seq: scoped_pos,
            anchor_hash: scoped_hash,
            scope: Some(Scope {
                principal: "agent:ada".to_owned(),
                session: Some("s-1".to_owned()),
            }),
            statement_digest: statement_digest(sql, &[]),
            limit_rows: Limits::default().rows,
            limit_bytes: Limits::default().bytes,
        };
        let v1_scoped_rcpt = Receipt {
            result_digest: result_digest(&v1_scoped_header, &v1_scoped_cols, &v1_scoped_rows, None),
            header: v1_scoped_header,
            truncated_by: None,
        };
        let v1_scoped_path =
            write_receipt_file(&work_dir, "v1_scoped.json", &v1_scoped_rcpt.to_json());
        for extra in [
            vec![
                "--profile",
                p,
                "--receipt",
                v1_scoped_path.to_str().unwrap(),
                "--sql",
                sql,
                "--as",
                "agent:ada",
                "--session",
                "s-1",
            ],
            vec![
                "--profile",
                p,
                "--receipt",
                v1_scoped_path.to_str().unwrap(),
                "--sql",
                sql,
            ],
        ] {
            let v_old = run_verify(&extra);
            assert_eq!(verdict_of(&v_old), Some("unknown"), "{extra:?}: {v_old:?}");
            assert_ne!(verdict_of(&v_old), Some("differs"));
            assert_eq!(
                reason_of(&v_old),
                Some("schema_version_mismatch"),
                "{extra:?}: {v_old:?}"
            );
            assert_eq!(
                v_old
                    .get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(JsonValue::as_str),
                Some("SCHEMA_VIOLATION"),
                "{extra:?}: {v_old:?}"
            );
            assert_eq!(exit_code(&v_old), 2, "{extra:?}: {v_old:?}");
        }

        drop(fs::remove_dir_all(&profile));
        drop(fs::remove_dir_all(&work_dir));
    }

    #[test]
    fn verify_cli_options_refuse_zero_seconds_and_repeated_flags() {
        let parse = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
            VerifyRequest::parse(&args)
        };
        let ok = parse(&[
            "--profile",
            "p",
            "--receipt",
            "r.json",
            "--sql",
            "SELECT 1",
            "--seconds",
            "1",
        ])
        .expect("--seconds 1 is accepted");
        assert_eq!(ok.time, Duration::from_secs(1));

        let ok_max = parse(&[
            "--profile",
            "p",
            "--receipt",
            "r.json",
            "--sql",
            "SELECT 1",
            "--seconds",
            "10",
        ])
        .expect("--seconds 10 is accepted");
        assert_eq!(ok_max.time, Limits::MAX_TIME);

        for (args, expected) in [
            (
                &[
                    "--profile",
                    "p",
                    "--receipt",
                    "r.json",
                    "--sql",
                    "SELECT 1",
                    "--seconds",
                    "0",
                ][..],
                "--seconds",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--receipt",
                    "r.json",
                    "--sql",
                    "SELECT 1",
                    "--seconds",
                    "11",
                ],
                "--seconds 11",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--receipt",
                    "r.json",
                    "--sql",
                    "SELECT 1",
                    "--seconds",
                    "1",
                    "--seconds",
                    "2",
                ],
                "--seconds may only be given once",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--profile",
                    "q",
                    "--receipt",
                    "r.json",
                    "--sql",
                    "SELECT 1",
                ],
                "--profile may only be given once",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--receipt",
                    "r1.json",
                    "--receipt",
                    "r2.json",
                    "--sql",
                    "SELECT 1",
                ],
                "--receipt may only be given once",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--receipt",
                    "r.json",
                    "--sql",
                    "SELECT 1",
                    "--sql",
                    "SELECT 2",
                ],
                "--sql may only be given once",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--receipt",
                    "r.json",
                    "--sql",
                    "SELECT 1",
                    "--params",
                    "[]",
                    "--params",
                    "[]",
                ],
                "--params may only be given once",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--receipt",
                    "r.json",
                    "--sql",
                    "SELECT 1",
                    "--as",
                    "agent:ada",
                    "--as",
                    "agent:bob",
                ],
                "--as may only be given once",
            ),
            (
                &[
                    "--profile",
                    "p",
                    "--receipt",
                    "r.json",
                    "--sql",
                    "SELECT 1",
                    "--as",
                    "agent:ada",
                    "--session",
                    "s-1",
                    "--session",
                    "s-2",
                ],
                "--session may only be given once",
            ),
        ] {
            let Err(err) = parse(args) else {
                panic!("{args:?}: an invalid verify option must be refused");
            };
            assert!(
                matches!(err, QueryError::Usage(_)) && err.to_string().contains(expected),
                "{args:?}: expected `{expected}`, got `{err}`"
            );
        }

        // Also confirm `--seconds 0` and repeated `--seconds` produce exit code 2 through `command`.
        for args in [
            &[
                "--profile",
                "p",
                "--receipt",
                "r.json",
                "--sql",
                "SELECT 1",
                "--seconds",
                "0",
            ][..],
            &[
                "--profile",
                "p",
                "--receipt",
                "r.json",
                "--sql",
                "SELECT 1",
                "--seconds",
                "1",
                "--seconds",
                "2",
            ],
        ] {
            let rep = run_verify(args);
            assert_eq!(exit_code(&rep), 2, "{args:?}: {rep:?}");
        }
    }
}
