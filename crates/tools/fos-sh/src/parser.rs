//! POSIX shell lexer and recursive-descent parser (`RUN.01 G3`, `fos-b9yp`, `plan §26.4`).
//!
//! Handles single quotes, double quotes, backslash escapes, nested `$(...)` command
//! substitutions containing arbitrary quoted delimiters, pipelines (`|`), logical lists
//! (`&&`, `||`, `;`), `if`/`elif`/`else`/`fi`, `for`/`in`/`do`/`done`, `while`/`do`/`done`,
//! function definitions, `[[ ... ]]` conditionals, and basic redirections.
#![forbid(unsafe_code)]

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    UnterminatedSingleQuote { pos: usize },
    UnterminatedDoubleQuote { pos: usize },
    UnterminatedSubstitution { pos: usize },
    UnterminatedBraceVar { pos: usize },
    UnexpectedToken { expected: String, found: String },
    EmptyPipelineStage,
    InputTooLarge { bytes: usize, limit: usize },
    TooManyTokens { limit: usize },
    InvalidUtf8 { pos: usize },
    NulByte { pos: usize },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnterminatedSingleQuote { pos } => {
                write!(f, "unterminated single quote at byte {pos}")
            }
            Self::UnterminatedDoubleQuote { pos } => {
                write!(f, "unterminated double quote at byte {pos}")
            }
            Self::UnterminatedSubstitution { pos } => {
                write!(f, "unterminated command substitution at byte {pos}")
            }
            Self::UnterminatedBraceVar { pos } => {
                write!(f, "unterminated ${{...}} expansion at byte {pos}")
            }
            Self::UnexpectedToken { expected, found } => {
                write!(f, "unexpected token: expected {expected}, found {found}")
            }
            Self::EmptyPipelineStage => write!(f, "empty pipeline stage"),
            Self::InputTooLarge { bytes, limit } => {
                write!(f, "script size {bytes} bytes exceeds maximum {limit} bytes")
            }
            Self::TooManyTokens { limit } => {
                write!(f, "script token count exceeds maximum {limit}")
            }
            Self::InvalidUtf8 { pos } => {
                write!(f, "invalid UTF-8 byte sequence at byte {pos}")
            }
            Self::NulByte { pos } => {
                write!(f, "embedded NUL byte at byte {pos} is forbidden")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// A single piece inside a shell word, tracking quoting so expansion preserves
/// exact POSIX field-splitting and empty-quote semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WordPart {
    Literal(String),
    SingleQuoted(String),
    DoubleQuoted(Vec<WordPart>),
    Var(String),
    SpecialVar(char),
    ParamDefault {
        name: String,
        colon: bool,
        default: Vec<WordPart>,
    },
    CmdSubst(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub parts: Vec<WordPart>,
}

impl Word {
    pub fn as_plain_literal(&self) -> Option<&str> {
        if self.parts.len() == 1
            && let WordPart::Literal(s) = &self.parts[0]
        {
            return Some(s.as_str());
        }
        None
    }

    pub fn has_quoted_part(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p, WordPart::SingleQuoted(_) | WordPart::DoubleQuoted(_)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectKind {
    StdoutTrunc,
    StdoutAppend,
    StdinRead,
    StderrToStdout,
    StderrTrunc,
    StderrAppend,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub kind: RedirectKind,
    pub target: Word,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub name: String,
    pub value: Word,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Simple {
        assignments: Vec<Assignment>,
        argv: Vec<Word>,
        redirects: Vec<Redirect>,
    },
    Pipeline {
        negated: bool,
        stages: Vec<Command>,
    },
    AndOr {
        first: Box<Command>,
        rest: Vec<(AndOrOp, Command)>,
    },
    List(Vec<ListItem>),
    If {
        branches: Vec<(Command, Command)>,
        else_branch: Option<Box<Command>>,
    },
    For {
        var: String,
        items: Vec<Word>,
        body: Box<Command>,
    },
    While {
        cond: Box<Command>,
        body: Box<Command>,
    },
    FuncDef {
        name: String,
        body: Box<Command>,
    },
    DoubleBracket(CondExpr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CondExpr {
    Or(Box<CondExpr>, Box<CondExpr>),
    And(Box<CondExpr>, Box<CondExpr>),
    Not(Box<CondExpr>),
    Unary { op: String, arg: Word },
    Binary { lhs: Word, op: String, rhs: Word },
    NonEmpty(Word),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndOrOp {
    And,
    Or,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListItem {
    pub cmd: Command,
    pub background: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(Word),
    Pipe,
    AndIf,
    OrIf,
    Semi,
    Amp,
    Newline,
    LParen,
    RParen,
    LBrace,
    RBrace,
    DoubleLBracket,
    DoubleRBracket,
    Redir(RedirectKind),
    Eof,
}

pub const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOKENS: usize = 131_072;

fn push_token(tokens: &mut Vec<Token>, tok: Token) -> Result<(), ParseError> {
    if tokens.len() >= MAX_TOKENS {
        return Err(ParseError::TooManyTokens { limit: MAX_TOKENS });
    }
    tokens.push(tok);
    Ok(())
}

fn describe_token(tok: &Token) -> String {
    let raw = format!("{tok:?}");
    if raw.len() <= 96 {
        raw
    } else {
        let cut = raw.floor_char_boundary(96);
        format!("{}...", &raw[..cut])
    }
}

/// Tokenize a POSIX shell script, preserving nested `$(...)` with quoted delimiters.
fn tokenize(input: &str) -> Result<Vec<Token>, ParseError> {
    if input.len() > MAX_SCRIPT_BYTES {
        return Err(ParseError::InputTooLarge {
            bytes: input.len(),
            limit: MAX_SCRIPT_BYTES,
        });
    }
    if let Some(pos) = input.as_bytes().iter().position(|&b| b == 0) {
        return Err(ParseError::NulByte { pos });
    }
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        // Horizontal whitespace
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        // Line continuation outside quotes
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 2;
            continue;
        }
        // Comment at token start
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Newline
        if b == b'\n' {
            push_token(&mut tokens, Token::Newline)?;
            i += 1;
            continue;
        }
        // Two-char operators
        if i + 1 < bytes.len() {
            match (b, bytes[i + 1]) {
                (b'&', b'&') => {
                    push_token(&mut tokens, Token::AndIf)?;
                    i += 2;
                    continue;
                }
                (b'|', b'|') => {
                    push_token(&mut tokens, Token::OrIf)?;
                    i += 2;
                    continue;
                }
                (b'>', b'>') => {
                    push_token(&mut tokens, Token::Redir(RedirectKind::StdoutAppend))?;
                    i += 2;
                    continue;
                }
                (b'[', b'[')
                    if (i + 2 == bytes.len()
                        || matches!(bytes[i + 2], b' ' | b'\t' | b'\n' | b';')) =>
                {
                    push_token(&mut tokens, Token::DoubleLBracket)?;
                    i += 2;
                    continue;
                }
                (b']', b']')
                    if (i + 2 == bytes.len()
                        || matches!(bytes[i + 2], b' ' | b'\t' | b'\n' | b';' | b'&' | b'|')) =>
                {
                    push_token(&mut tokens, Token::DoubleRBracket)?;
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        // 2>&1 / 2>> / 2>
        if b == b'2' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            if i + 2 < bytes.len() && bytes[i + 2] == b'&' {
                if i + 3 < bytes.len()
                    && bytes[i + 3] == b'1'
                    && (i + 4 == bytes.len() || is_word_delimiter(bytes[i + 4]))
                {
                    push_token(&mut tokens, Token::Redir(RedirectKind::StderrToStdout))?;
                    i += 4;
                    continue;
                }
                let end = input.floor_char_boundary(bytes.len().min(i + 8));
                return Err(ParseError::UnexpectedToken {
                    expected: "'2>&1'".into(),
                    found: input[i..end].to_string(),
                });
            }
            if i + 2 < bytes.len() && bytes[i + 2] == b'>' {
                push_token(&mut tokens, Token::Redir(RedirectKind::StderrAppend))?;
                i += 3;
                continue;
            }
            push_token(&mut tokens, Token::Redir(RedirectKind::StderrTrunc))?;
            i += 2;
            continue;
        }
        // Single-char operators
        match b {
            b'|' => {
                push_token(&mut tokens, Token::Pipe)?;
                i += 1;
                continue;
            }
            b';' => {
                push_token(&mut tokens, Token::Semi)?;
                i += 1;
                continue;
            }
            b'&' => {
                push_token(&mut tokens, Token::Amp)?;
                i += 1;
                continue;
            }
            b'(' => {
                push_token(&mut tokens, Token::LParen)?;
                i += 1;
                continue;
            }
            b')' => {
                push_token(&mut tokens, Token::RParen)?;
                i += 1;
                continue;
            }
            b'>' => {
                push_token(&mut tokens, Token::Redir(RedirectKind::StdoutTrunc))?;
                i += 1;
                continue;
            }
            b'<' => {
                push_token(&mut tokens, Token::Redir(RedirectKind::StdinRead))?;
                i += 1;
                continue;
            }
            b'{' if i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t' | b'\n' | b';') => {
                push_token(&mut tokens, Token::LBrace)?;
                i += 1;
                continue;
            }
            b'}' if i + 1 == bytes.len()
                || matches!(bytes[i + 1], b' ' | b'\t' | b'\n' | b';' | b'&' | b'|') =>
            {
                push_token(&mut tokens, Token::RBrace)?;
                i += 1;
                continue;
            }
            _ => {}
        }

        let (word, next_i) = lex_word(input, i)?;
        push_token(&mut tokens, Token::Word(word))?;
        i = next_i;
    }

    tokens.push(Token::Eof);
    Ok(tokens)
}

fn is_word_delimiter(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b'|' | b'&' | b';' | b'(' | b')' | b'<' | b'>'
    )
}

fn lex_word(input: &str, start: usize) -> Result<(Word, usize), ParseError> {
    let bytes = input.as_bytes();
    let mut i = start;
    let mut parts: Vec<WordPart> = Vec::new();
    let mut lit = String::new();

    let flush_lit = |parts: &mut Vec<WordPart>, lit: &mut String| {
        if !lit.is_empty() {
            parts.push(WordPart::Literal(std::mem::take(lit)));
        }
    };

    while i < bytes.len() && !is_word_delimiter(bytes[i]) {
        match bytes[i] {
            b'\'' => {
                flush_lit(&mut parts, &mut lit);
                let (sq, next_i) = lex_single_quoted(input, i)?;
                parts.push(WordPart::SingleQuoted(sq));
                i = next_i;
            }
            b'"' => {
                flush_lit(&mut parts, &mut lit);
                let (dq, next_i) = lex_double_quoted(input, i, 0)?;
                parts.push(WordPart::DoubleQuoted(dq));
                i = next_i;
            }
            b'\\' => {
                if i + 1 < bytes.len() {
                    if bytes[i + 1] == b'\n' {
                        i += 2;
                    } else {
                        let ch = input[i + 1..].chars().next().unwrap_or('\\');
                        lit.push(ch);
                        i += 1 + ch.len_utf8();
                    }
                } else {
                    lit.push('\\');
                    i += 1;
                }
            }
            b'$' => {
                flush_lit(&mut parts, &mut lit);
                let (part, next_i) = lex_dollar_depth(input, i, false, 0)?;
                parts.push(part);
                i = next_i;
            }
            _ => {
                let ch = input[i..].chars().next().unwrap_or('\0');
                lit.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    flush_lit(&mut parts, &mut lit);
    Ok((Word { parts }, i))
}

fn lex_single_quoted(input: &str, start: usize) -> Result<(String, usize), ParseError> {
    let bytes = input.as_bytes();
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            return Ok((out, i + 1));
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(ParseError::UnterminatedSingleQuote { pos: start })
}

fn lex_double_quoted(
    input: &str,
    start: usize,
    depth: usize,
) -> Result<(Vec<WordPart>, usize), ParseError> {
    if depth >= MAX_PARSE_DEPTH {
        return Err(ParseError::UnexpectedToken {
            expected: "bounded quote nesting".into(),
            found: format!("nesting depth > {MAX_PARSE_DEPTH}"),
        });
    }
    let bytes = input.as_bytes();
    let mut i = start + 1;
    let mut parts = Vec::new();
    let mut lit = String::new();

    let flush_lit = |parts: &mut Vec<WordPart>, lit: &mut String| {
        if !lit.is_empty() {
            parts.push(WordPart::Literal(std::mem::take(lit)));
        }
    };

    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                flush_lit(&mut parts, &mut lit);
                return Ok((parts, i + 1));
            }
            b'\\' if i + 1 < bytes.len() => {
                let next = bytes[i + 1];
                if matches!(next, b'"' | b'\\' | b'$' | b'`') {
                    lit.push(next as char);
                    i += 2;
                } else if next == b'\n' {
                    i += 2;
                } else {
                    lit.push('\\');
                    i += 1;
                }
            }
            b'$' => {
                flush_lit(&mut parts, &mut lit);
                let (part, next_i) = lex_dollar_depth(input, i, true, depth)?;
                parts.push(part);
                i = next_i;
            }
            _ => {
                let ch = input[i..].chars().next().unwrap_or('\0');
                lit.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err(ParseError::UnterminatedDoubleQuote { pos: start })
}

const MAX_PARSE_DEPTH: usize = 64;

fn lex_dollar_depth(
    input: &str,
    start: usize,
    in_double_quotes: bool,
    depth: usize,
) -> Result<(WordPart, usize), ParseError> {
    if depth >= MAX_PARSE_DEPTH {
        return Err(ParseError::UnexpectedToken {
            expected: "bounded parameter expansion nesting".into(),
            found: format!("nesting depth > {MAX_PARSE_DEPTH}"),
        });
    }
    let bytes = input.as_bytes();
    if start + 1 >= bytes.len() {
        return Ok((WordPart::Literal("$".into()), start + 1));
    }
    match bytes[start + 1] {
        b'(' => {
            let (inner, next_i) = scan_cmd_subst(input, start, depth)?;
            Ok((WordPart::CmdSubst(inner), next_i))
        }
        b'{' => lex_brace_param(input, start, in_double_quotes, depth),
        b'?' | b'#' | b'$' | b'@' | b'*' | b'0'..=b'9' => {
            Ok((WordPart::SpecialVar(bytes[start + 1] as char), start + 2))
        }
        b if b.is_ascii_alphabetic() || b == b'_' => {
            let mut i = start + 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            Ok((WordPart::Var(input[start + 1..i].to_string()), i))
        }
        _ => Ok((WordPart::Literal("$".into()), start + 1)),
    }
}

fn lex_brace_param(
    input: &str,
    start: usize,
    in_double_quotes: bool,
    depth: usize,
) -> Result<(WordPart, usize), ParseError> {
    let bytes = input.as_bytes();
    let name_start = start + 2;
    if name_start >= bytes.len() {
        return Err(ParseError::UnterminatedBraceVar { pos: start });
    }
    let (name_end, special) = if matches!(
        bytes[name_start],
        b'?' | b'#' | b'$' | b'@' | b'*' | b'0'..=b'9'
    ) {
        (name_start + 1, Some(bytes[name_start] as char))
    } else if bytes[name_start].is_ascii_alphabetic() || bytes[name_start] == b'_' {
        let mut i = name_start + 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        (i, None)
    } else {
        let mut end = name_start;
        while end < bytes.len() && bytes[end] != b'}' {
            end += 1;
        }
        if end >= bytes.len() {
            return Err(ParseError::UnterminatedBraceVar { pos: start });
        }
        let body = &input[name_start..end];
        if body.is_empty() {
            return Err(ParseError::UnexpectedToken {
                expected: "parameter name".into(),
                found: "${}".into(),
            });
        }
        return Err(ParseError::UnexpectedToken {
            expected: "valid parameter name".into(),
            found: format!("${{{body}}}"),
        });
    };
    if name_end >= bytes.len() {
        return Err(ParseError::UnterminatedBraceVar { pos: start });
    }
    let name = &input[name_start..name_end];
    if bytes[name_end] == b'}' {
        return match special {
            Some(ch) => Ok((WordPart::SpecialVar(ch), name_end + 1)),
            None => Ok((WordPart::Var(name.to_string()), name_end + 1)),
        };
    }
    let (colon, mut i) = if bytes[name_end..].starts_with(b":-") {
        (true, name_end + 2)
    } else if bytes[name_end] == b'-' {
        (false, name_end + 1)
    } else {
        let mut end = name_end;
        while end < bytes.len() && bytes[end] != b'}' {
            end += 1;
        }
        if end >= bytes.len() {
            return Err(ParseError::UnterminatedBraceVar { pos: start });
        }
        return Err(ParseError::UnexpectedToken {
            expected: "valid parameter name".into(),
            found: format!("${{{}}}", &input[name_start..end]),
        });
    };
    let mut default = Vec::new();
    let mut lit = String::new();
    let flush = |parts: &mut Vec<WordPart>, buf: &mut String| {
        if !buf.is_empty() {
            parts.push(WordPart::Literal(std::mem::take(buf)));
        }
    };
    while i < bytes.len() {
        match bytes[i] {
            b'}' => {
                flush(&mut default, &mut lit);
                return Ok((
                    WordPart::ParamDefault {
                        name: name.to_string(),
                        colon,
                        default,
                    },
                    i + 1,
                ));
            }
            b'\'' if !in_double_quotes => {
                flush(&mut default, &mut lit);
                let (sq, next_i) = lex_single_quoted(input, i)?;
                default.push(WordPart::SingleQuoted(sq));
                i = next_i;
            }
            b'"' => {
                flush(&mut default, &mut lit);
                let (dq, next_i) = lex_double_quoted(input, i, depth + 1)?;
                default.push(WordPart::DoubleQuoted(dq));
                i = next_i;
            }
            b'\\' if i + 1 < bytes.len() => {
                let next = bytes[i + 1];
                if next == b'\n' {
                    i += 2;
                } else if !in_double_quotes {
                    flush(&mut default, &mut lit);
                    let ch = input[i + 1..].chars().next().unwrap_or('\\');
                    default.push(WordPart::SingleQuoted(ch.to_string()));
                    i += 1 + ch.len_utf8();
                } else if matches!(next, b'"' | b'\\' | b'$' | b'`' | b'}') {
                    let ch = input[i + 1..].chars().next().unwrap_or('\\');
                    lit.push(ch);
                    i += 1 + ch.len_utf8();
                } else {
                    lit.push('\\');
                    i += 1;
                }
            }
            b'$' => {
                flush(&mut default, &mut lit);
                let (part, next_i) = lex_dollar_depth(input, i, in_double_quotes, depth + 1)?;
                default.push(part);
                i = next_i;
            }
            _ => {
                let ch = input[i..].chars().next().unwrap_or('\0');
                lit.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err(ParseError::UnterminatedBraceVar { pos: start })
}

/// Scan `$(...)` balancing nested `$(...)`, `${...}`, `( ... )`, `'...'`, `"..."`, and `\` escapes.
/// Ensures quoted `)` or `|` inside `'...'`, `"..."`, `${...}`, or `#` comments NEVER prematurely
/// terminates `$(...)`!
fn scan_cmd_subst(
    input: &str,
    dollar_pos: usize,
    depth: usize,
) -> Result<(String, usize), ParseError> {
    if depth >= MAX_PARSE_DEPTH {
        return Err(ParseError::UnexpectedToken {
            expected: "bounded command substitution nesting".into(),
            found: format!("nesting depth > {MAX_PARSE_DEPTH}"),
        });
    }
    let bytes = input.as_bytes();
    let content_start = dollar_pos + 2;
    let mut i = content_start;
    let mut paren_depth: usize = 1;
    let mut at_word_start = true;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                // Single-quoted literal inside substitution
                let sq_start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(ParseError::UnterminatedSingleQuote { pos: sq_start });
                }
                i += 1;
                at_word_start = false;
            }
            b'"' => {
                // Double-quoted string inside substitution — may itself contain nested $(...) or ${...}!
                i = skip_double_quoted_in_subst(input, i, depth + paren_depth)?;
                at_word_start = false;
            }
            b'\\' => {
                if i + 1 < bytes.len() {
                    let ch = input[i + 1..].chars().next().unwrap_or('\0');
                    i += 1 + ch.len_utf8();
                } else {
                    i += 1;
                }
                at_word_start = false;
            }
            b'#' if at_word_start => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                let (_, next_i) = scan_cmd_subst(input, i, depth + paren_depth)?;
                i = next_i;
                at_word_start = false;
            }
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                i = skip_brace_param_in_subst(input, i, false, depth + paren_depth)?;
                at_word_start = false;
            }
            b'(' => {
                paren_depth += 1;
                if depth + paren_depth > MAX_PARSE_DEPTH {
                    return Err(ParseError::UnexpectedToken {
                        expected: "bounded command substitution nesting".into(),
                        found: format!("paren depth > {MAX_PARSE_DEPTH}"),
                    });
                }
                i += 1;
                at_word_start = true;
            }
            b')' => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    return Ok((input[content_start..i].to_string(), i + 1));
                }
                i += 1;
                at_word_start = true;
            }
            b if is_word_delimiter(b) => {
                i += 1;
                at_word_start = true;
            }
            _ => {
                i += 1;
                at_word_start = false;
            }
        }
    }
    Err(ParseError::UnterminatedSubstitution { pos: dollar_pos })
}

fn skip_double_quoted_in_subst(
    input: &str,
    quote_pos: usize,
    depth: usize,
) -> Result<usize, ParseError> {
    if depth >= MAX_PARSE_DEPTH {
        return Err(ParseError::UnexpectedToken {
            expected: "bounded quote nesting".into(),
            found: format!("nesting depth > {MAX_PARSE_DEPTH}"),
        });
    }
    let bytes = input.as_bytes();
    let mut i = quote_pos + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok(i + 1),
            b'\\' if i + 1 < bytes.len() => {
                if matches!(bytes[i + 1], b'"' | b'\\' | b'$' | b'`' | b'\n') {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'(' => {
                let (_, next_i) = scan_cmd_subst(input, i, depth + 1)?;
                i = next_i;
            }
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
                i = skip_brace_param_in_subst(input, i, true, depth + 1)?;
            }
            _ => {
                i += 1;
            }
        }
    }
    Err(ParseError::UnterminatedDoubleQuote { pos: quote_pos })
}

fn skip_brace_param_in_subst(
    input: &str,
    dollar_pos: usize,
    in_double_quotes: bool,
    depth: usize,
) -> Result<usize, ParseError> {
    if depth >= MAX_PARSE_DEPTH {
        return Err(ParseError::UnexpectedToken {
            expected: "bounded parameter expansion nesting".into(),
            found: format!("nesting depth > {MAX_PARSE_DEPTH}"),
        });
    }
    let bytes = input.as_bytes();
    let mut i = dollar_pos + 2;
    while i < bytes.len() {
        match bytes[i] {
            b'}' => return Ok(i + 1),
            b'\'' if !in_double_quotes => {
                let sq_start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(ParseError::UnterminatedSingleQuote { pos: sq_start });
                }
                i += 1;
            }
            b'"' => {
                i = skip_double_quoted_in_subst(input, i, depth + 1)?;
            }
            b'\\' if i + 1 < bytes.len() => {
                let next = bytes[i + 1];
                if next == b'\n' {
                    i += 2;
                } else if !in_double_quotes {
                    let ch = input[i + 1..].chars().next().unwrap_or('\0');
                    i += 1 + ch.len_utf8();
                } else if matches!(next, b'"' | b'\\' | b'$' | b'`' | b'}') {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'(' => {
                let (_, next_i) = scan_cmd_subst(input, i, depth + 1)?;
                i = next_i;
            }
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
                i = skip_brace_param_in_subst(input, i, in_double_quotes, depth + 1)?;
            }
            _ => {
                i += 1;
            }
        }
    }
    Err(ParseError::UnterminatedBraceVar { pos: dollar_pos })
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    cond_ops: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn peek_n(&self, offset: usize) -> &Token {
        self.tokens.get(self.pos + offset).unwrap_or(&Token::Eof)
    }

    fn bump(&mut self) -> Token {
        if self.pos < self.tokens.len() {
            let tok = self.tokens[self.pos].clone();
            self.pos += 1;
            tok
        } else {
            Token::Eof
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek(), Token::Newline) {
            self.bump();
        }
    }

    fn peek_keyword(&self) -> Option<&str> {
        if let Token::Word(w) = self.peek() {
            w.as_plain_literal()
        } else {
            None
        }
    }

    fn parse_list(
        &mut self,
        stop_keywords: &[&str],
        stop_rbrace: bool,
    ) -> Result<Command, ParseError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(ParseError::UnexpectedToken {
                expected: "bounded compound command nesting".into(),
                found: format!("nesting depth > {MAX_PARSE_DEPTH}"),
            });
        }
        self.depth += 1;
        let res = self.parse_list_inner(stop_keywords, stop_rbrace);
        self.depth -= 1;
        res
    }

    fn parse_list_inner(
        &mut self,
        stop_keywords: &[&str],
        stop_rbrace: bool,
    ) -> Result<Command, ParseError> {
        let mut items = Vec::new();
        loop {
            self.skip_newlines();
            if matches!(self.peek(), Token::Eof) {
                break;
            }
            if stop_rbrace && matches!(self.peek(), Token::RBrace) {
                break;
            }
            if let Some(kw) = self.peek_keyword()
                && stop_keywords.contains(&kw)
            {
                break;
            }
            let cmd = self.parse_and_or()?;
            let mut background = false;
            match self.peek() {
                Token::Semi => {
                    self.bump();
                }
                Token::Amp => {
                    self.bump();
                    background = true;
                }
                Token::Newline => {
                    self.bump();
                }
                Token::Eof | Token::RBrace => {}
                _ => {
                    if let Some(kw) = self.peek_keyword()
                        && stop_keywords.contains(&kw)
                    {
                        items.push(ListItem { cmd, background });
                        break;
                    }
                    return Err(ParseError::UnexpectedToken {
                        expected: "separator or end of list".into(),
                        found: describe_token(self.peek()),
                    });
                }
            }
            items.push(ListItem { cmd, background });
        }
        if items.len() == 1 && !items[0].background {
            Ok(items.remove(0).cmd)
        } else {
            Ok(Command::List(items))
        }
    }

    fn parse_and_or(&mut self) -> Result<Command, ParseError> {
        let first = self.parse_pipeline()?;
        let mut rest = Vec::new();
        loop {
            let op = match self.peek() {
                Token::AndIf => AndOrOp::And,
                Token::OrIf => AndOrOp::Or,
                _ => break,
            };
            self.bump();
            self.skip_newlines();
            let rhs = self.parse_pipeline()?;
            rest.push((op, rhs));
        }
        if rest.is_empty() {
            Ok(first)
        } else {
            Ok(Command::AndOr {
                first: Box::new(first),
                rest,
            })
        }
    }

    fn parse_pipeline(&mut self) -> Result<Command, ParseError> {
        let mut negated = false;
        if self.peek_keyword() == Some("!") {
            self.bump();
            negated = true;
        }
        let first = self.parse_command()?;
        let mut stages = vec![first];
        while matches!(self.peek(), Token::Pipe) {
            self.bump();
            self.skip_newlines();
            if matches!(self.peek(), Token::Eof | Token::Pipe | Token::Semi) {
                return Err(ParseError::EmptyPipelineStage);
            }
            stages.push(self.parse_command()?);
        }
        if stages.len() == 1 && !negated {
            Ok(stages.remove(0))
        } else {
            Ok(Command::Pipeline { negated, stages })
        }
    }

    fn parse_command(&mut self) -> Result<Command, ParseError> {
        if matches!(self.peek(), Token::DoubleLBracket) {
            return self.parse_double_bracket();
        }
        if let Some(kw) = self.peek_keyword() {
            match kw {
                "if" => return self.parse_if(),
                "for" => return self.parse_for(),
                "while" => return self.parse_while(),
                _ => {}
            }
        }
        // Check function definition: `name() { ... }`
        if let Token::Word(w) = self.peek()
            && let Some(name) = w.as_plain_literal()
            && is_valid_ident(name)
            && matches!(self.peek_n(1), Token::LParen)
            && matches!(self.peek_n(2), Token::RParen)
        {
            let fn_name = name.to_string();
            self.bump();
            self.bump();
            self.bump();
            self.skip_newlines();
            if !matches!(self.peek(), Token::LBrace) {
                return Err(ParseError::UnexpectedToken {
                    expected: "'{'".into(),
                    found: describe_token(self.peek()),
                });
            }
            self.bump();
            let body = self.parse_list(&[], true)?;
            if !matches!(self.peek(), Token::RBrace) {
                return Err(ParseError::UnexpectedToken {
                    expected: "'}'".into(),
                    found: describe_token(self.peek()),
                });
            }
            self.bump();
            return Ok(Command::FuncDef {
                name: fn_name,
                body: Box::new(body),
            });
        }
        self.parse_simple()
    }

    fn parse_double_bracket(&mut self) -> Result<Command, ParseError> {
        self.bump(); // [[
        let prev_cond_ops = self.cond_ops;
        self.cond_ops = 0;
        let expr_res = self.parse_cond_or();
        self.cond_ops = prev_cond_ops;
        let expr = expr_res?;
        if !matches!(self.peek(), Token::DoubleRBracket) {
            return Err(ParseError::UnexpectedToken {
                expected: "']]'".into(),
                found: describe_token(self.peek()),
            });
        }
        self.bump();
        Ok(Command::DoubleBracket(expr))
    }

    fn parse_cond_or(&mut self) -> Result<CondExpr, ParseError> {
        let mut lhs = self.parse_cond_and()?;
        while matches!(self.peek(), Token::OrIf) {
            self.cond_ops += 1;
            if self.cond_ops > MAX_PARSE_DEPTH {
                return Err(ParseError::UnexpectedToken {
                    expected: "bounded conditional expression".into(),
                    found: format!("conditional operator depth > {MAX_PARSE_DEPTH}"),
                });
            }
            self.bump();
            let rhs = self.parse_cond_and()?;
            lhs = CondExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cond_and(&mut self) -> Result<CondExpr, ParseError> {
        let mut lhs = self.parse_cond_not()?;
        while matches!(self.peek(), Token::AndIf) {
            self.cond_ops += 1;
            if self.cond_ops > MAX_PARSE_DEPTH {
                return Err(ParseError::UnexpectedToken {
                    expected: "bounded conditional expression".into(),
                    found: format!("conditional operator depth > {MAX_PARSE_DEPTH}"),
                });
            }
            self.bump();
            let rhs = self.parse_cond_not()?;
            lhs = CondExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cond_not(&mut self) -> Result<CondExpr, ParseError> {
        let mut negations = 0usize;
        while let Token::Word(w) = self.peek() {
            if w.as_plain_literal() != Some("!") {
                break;
            }
            // Keep `!` as an operand when it is alone (`[[ ! ]]`) or is the LHS of a binary op
            // (`[[ ! == foo ]]`), rather than a logical prefix negation.
            let next_is_term = matches!(
                self.peek_n(1),
                Token::DoubleRBracket | Token::AndIf | Token::OrIf | Token::RParen | Token::Eof
            );
            let next_is_binary_op = match self.peek_n(1) {
                Token::Word(opw) => opw.as_plain_literal().is_some_and(is_cond_binary_op),
                _ => false,
            };
            if next_is_term || next_is_binary_op {
                break;
            }
            negations += 1;
            self.cond_ops += 1;
            if negations > MAX_PARSE_DEPTH || self.cond_ops > MAX_PARSE_DEPTH {
                return Err(ParseError::UnexpectedToken {
                    expected: "bounded conditional negation".into(),
                    found: format!("negation depth > {MAX_PARSE_DEPTH}"),
                });
            }
            self.bump();
        }
        let mut expr = self.parse_cond_primary()?;
        for _ in 0..negations {
            expr = CondExpr::Not(Box::new(expr));
        }
        Ok(expr)
    }

    fn parse_cond_primary(&mut self) -> Result<CondExpr, ParseError> {
        if matches!(self.peek(), Token::LParen) {
            if self.depth >= MAX_PARSE_DEPTH {
                return Err(ParseError::UnexpectedToken {
                    expected: "bounded conditional grouping".into(),
                    found: format!("nesting depth > {MAX_PARSE_DEPTH}"),
                });
            }
            self.bump();
            self.depth += 1;
            let inner = self.parse_cond_or();
            self.depth -= 1;
            let inner = inner?;
            if !matches!(self.peek(), Token::RParen) {
                return Err(ParseError::UnexpectedToken {
                    expected: "')'".into(),
                    found: describe_token(self.peek()),
                });
            }
            self.bump();
            return Ok(inner);
        }
        let first = match self.bump() {
            Token::Word(w) => w,
            other => {
                return Err(ParseError::UnexpectedToken {
                    expected: "conditional expression".into(),
                    found: describe_token(&other),
                });
            }
        };
        // Check binary operator (`lhs op rhs`) BEFORE unary so `[[ -z == -z ]]` works properly.
        if let Token::Word(opw) = self.peek()
            && let Some(op_str) = opw.as_plain_literal()
            && is_cond_binary_op(op_str)
        {
            let op = op_str.to_string();
            self.bump();
            let rhs = match self.bump() {
                Token::Word(w) => w,
                other => {
                    return Err(ParseError::UnexpectedToken {
                        expected: "right-hand conditional operand".into(),
                        found: describe_token(&other),
                    });
                }
            };
            return Ok(CondExpr::Binary {
                lhs: first,
                op,
                rhs,
            });
        }
        if let Some(op_str) = first.as_plain_literal()
            && is_cond_unary_op(op_str)
            && matches!(self.peek(), Token::Word(_))
        {
            let op = op_str.to_string();
            let Token::Word(arg) = self.bump() else {
                unreachable!();
            };
            return Ok(CondExpr::Unary { op, arg });
        }
        Ok(CondExpr::NonEmpty(first))
    }

    fn parse_if(&mut self) -> Result<Command, ParseError> {
        self.bump(); // if
        let mut branches = Vec::new();
        let cond = self.parse_list(&["then"], false)?;
        self.expect_keyword("then")?;
        let then_body = self.parse_list(&["elif", "else", "fi"], false)?;
        branches.push((cond, then_body));

        while self.peek_keyword() == Some("elif") {
            self.bump();
            let c = self.parse_list(&["then"], false)?;
            self.expect_keyword("then")?;
            let b = self.parse_list(&["elif", "else", "fi"], false)?;
            branches.push((c, b));
        }
        let else_branch = if self.peek_keyword() == Some("else") {
            self.bump();
            Some(Box::new(self.parse_list(&["fi"], false)?))
        } else {
            None
        };
        self.expect_keyword("fi")?;
        Ok(Command::If {
            branches,
            else_branch,
        })
    }

    fn parse_for(&mut self) -> Result<Command, ParseError> {
        self.bump(); // for
        let var = match self.bump() {
            Token::Word(w) => {
                let name = w
                    .as_plain_literal()
                    .ok_or_else(|| ParseError::UnexpectedToken {
                        expected: "identifier".into(),
                        found: format!("{w:?}"),
                    })?;
                if !is_valid_ident(name) {
                    return Err(ParseError::UnexpectedToken {
                        expected: "valid shell identifier".into(),
                        found: name.to_string(),
                    });
                }
                name.to_string()
            }
            other => {
                return Err(ParseError::UnexpectedToken {
                    expected: "identifier".into(),
                    found: format!("{other:?}"),
                });
            }
        };
        self.skip_newlines();
        let mut items = Vec::new();
        if self.peek_keyword() == Some("in") {
            self.bump();
            while let Token::Word(w) = self.peek() {
                if w.as_plain_literal() == Some("do") {
                    break;
                }
                if let Token::Word(item) = self.bump() {
                    items.push(item);
                }
            }
        }
        if matches!(self.peek(), Token::Semi | Token::Newline) {
            self.bump();
        }
        self.skip_newlines();
        self.expect_keyword("do")?;
        let body = self.parse_list(&["done"], false)?;
        self.expect_keyword("done")?;
        Ok(Command::For {
            var,
            items,
            body: Box::new(body),
        })
    }

    fn parse_while(&mut self) -> Result<Command, ParseError> {
        self.bump(); // while
        let cond = self.parse_list(&["do"], false)?;
        self.expect_keyword("do")?;
        let body = self.parse_list(&["done"], false)?;
        self.expect_keyword("done")?;
        Ok(Command::While {
            cond: Box::new(cond),
            body: Box::new(body),
        })
    }

    fn expect_keyword(&mut self, kw: &str) -> Result<(), ParseError> {
        self.skip_newlines();
        if self.peek_keyword() == Some(kw) {
            self.bump();
            Ok(())
        } else {
            Err(ParseError::UnexpectedToken {
                expected: format!("keyword '{kw}'"),
                found: describe_token(self.peek()),
            })
        }
    }

    fn parse_simple(&mut self) -> Result<Command, ParseError> {
        let mut assignments = Vec::new();
        let mut argv = Vec::new();
        let mut redirects = Vec::new();

        loop {
            match self.peek() {
                Token::Word(_) => {
                    if let Token::Word(w) = self.bump() {
                        if argv.is_empty()
                            && let Some(asgn) = try_split_assignment(&w)
                        {
                            assignments.push(asgn);
                            continue;
                        }
                        argv.push(w);
                    }
                }
                Token::Redir(kind) => {
                    let kind = kind.clone();
                    self.bump();
                    if matches!(kind, RedirectKind::StderrToStdout) {
                        redirects.push(Redirect {
                            kind,
                            target: Word { parts: vec![] },
                        });
                    } else {
                        match self.bump() {
                            Token::Word(target) => redirects.push(Redirect { kind, target }),
                            other => {
                                return Err(ParseError::UnexpectedToken {
                                    expected: "redirection target".into(),
                                    found: describe_token(&other),
                                });
                            }
                        }
                    }
                }
                _ => break,
            }
        }

        if assignments.is_empty() && argv.is_empty() && redirects.is_empty() {
            return Err(ParseError::UnexpectedToken {
                expected: "command".into(),
                found: describe_token(self.peek()),
            });
        }
        Ok(Command::Simple {
            assignments,
            argv,
            redirects,
        })
    }
}

pub fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_cond_unary_op(s: &str) -> bool {
    matches!(s, "-n" | "-z" | "-e" | "-f" | "-d" | "-s")
}

fn is_cond_binary_op(s: &str) -> bool {
    matches!(
        s,
        "=" | "==" | "!=" | "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge"
    )
}

fn try_split_assignment(w: &Word) -> Option<Assignment> {
    let first = w.parts.first()?;
    let WordPart::Literal(s) = first else {
        return None;
    };
    let eq = s.find('=')?;
    let name = &s[..eq];
    if !is_valid_ident(name) {
        return None;
    }
    let mut val_parts = Vec::new();
    let rest = &s[eq + 1..];
    if !rest.is_empty() {
        val_parts.push(WordPart::Literal(rest.to_string()));
    }
    val_parts.extend_from_slice(&w.parts[1..]);
    Some(Assignment {
        name: name.to_string(),
        value: Word { parts: val_parts },
    })
}

/// Parse raw script bytes (e.g., from a file or socket), rejecting oversized inputs,
/// invalid UTF-8 sequences, and embedded NUL bytes fail-closed without panicking.
pub fn parse_script_bytes(input: &[u8]) -> Result<Command, ParseError> {
    if input.len() > MAX_SCRIPT_BYTES {
        return Err(ParseError::InputTooLarge {
            bytes: input.len(),
            limit: MAX_SCRIPT_BYTES,
        });
    }
    let text = std::str::from_utf8(input).map_err(|e| ParseError::InvalidUtf8 {
        pos: e.valid_up_to(),
    })?;
    parse_script(text)
}

/// Parse a POSIX shell script into an AST.
pub fn parse_script(input: &str) -> Result<Command, ParseError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
        cond_ops: 0,
    };
    let cmd = parser.parse_list(&[], false)?;
    parser.skip_newlines();
    if !matches!(parser.peek(), Token::Eof) {
        return Err(ParseError::UnexpectedToken {
            expected: "end of input".into(),
            found: describe_token(parser.peek()),
        });
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::ShellState;

    #[test]
    fn param_default_deep_quoted_nesting_refused_without_stack_overflow() {
        // Bounded nesting still parses and evaluates cleanly.
        for n in [10usize, 60] {
            let script = format!("echo {}end{}", "${x:-\"".repeat(n), "\"}".repeat(n));
            let mut sh = ShellState::new();
            let res = sh
                .eval_script(&script)
                .unwrap_or_else(|e| panic!("depth {n} should parse: {e}"));
            assert_eq!(res.exit_code, 0, "depth {n} stderr={:?}", res.stderr);
            assert_eq!(res.stdout, "end\n");
        }

        // 65 and 5,000 nested `${x:-"` levels fail closed with a syntax error (exit 2 via CLI),
        // never overflowing the stack.
        for n in [65usize, 5_000] {
            let script = format!("echo {}end{}", "${x:-\"".repeat(n), "\"}".repeat(n));
            let Err(err) = parse_script(&script) else {
                panic!("depth {n} must be refused");
            };
            let msg = err.to_string();
            assert!(
                msg.contains("nesting"),
                "depth {n} error must report nesting limit: {msg}"
            );
        }

        // Alternating nesting kinds share one depth counter in every order.
        let cases = [
            (
                "alt-plain-quoted",
                format!("echo {}end{}", "${x:-${y:-\"".repeat(35), "\"}}".repeat(35)),
            ),
            (
                "alt-outer-dq",
                format!("echo \"{}end{}\"", "${x:-\"".repeat(65), "\"}".repeat(65)),
            ),
            (
                "alt-param-then-subst",
                format!(
                    "echo {}{}hi{}{}",
                    "${x:-\"".repeat(40),
                    "$(echo ".repeat(30),
                    ")".repeat(30),
                    "\"}".repeat(40)
                ),
            ),
            (
                "alt-subst-then-quoted-subst",
                format!(
                    "echo {}{}hi{}{}",
                    "$(echo ".repeat(40),
                    "\"$(echo ".repeat(20),
                    ")\"".repeat(20),
                    ")".repeat(40)
                ),
            ),
            (
                "alt-quoted-then-plain",
                format!(
                    "echo {}{}end{}{}",
                    "${x:-\"".repeat(35),
                    "${y:-".repeat(35),
                    "}".repeat(35),
                    "\"}".repeat(35)
                ),
            ),
        ];
        for (label, script) in cases {
            let Err(err) = parse_script(&script) else {
                panic!("{label} exceeds MAX_PARSE_DEPTH and must fail");
            };
            assert!(
                matches!(err, ParseError::UnexpectedToken { .. }),
                "{label} unexpected error variant: {err:?}"
            );
        }
    }

    #[test]
    fn param_default_unquoted_for_and_echo_preserve_inner_quotes() {
        let cases: &[(&str, &str)] = &[
            (
                r#"for i in ${b:-"1 2" 3}; do echo "[$i]"; done"#,
                "[1 2]\n[3]\n",
            ),
            (r#"echo ${b:-'s  t'}"#, "s  t\n"),
            (r#"for i in ${b:-"a b"}; do echo "[$i]"; done"#, "[a b]\n"),
            (r#"for i in "${b:-"a b"}"; do echo "[$i]"; done"#, "[a b]\n"),
            (
                r#"for i in "${b:-"1 2" 3}"; do echo "[$i]"; done"#,
                "[1 2 3]\n",
            ),
            (
                r#"for i in "${b:-1 2 3}"; do echo "[$i]"; done"#,
                "[1 2 3]\n",
            ),
            (r#"echo "${b:-"q r"}" ${b:-'s  t'}"#, "q r s  t\n"),
            (r#"echo "${b:-'s  t'}""#, "'s  t'\n"),
            (r#"echo "${b:-a\}b}" ${b:-a\}b}"#, "a}b a}b\n"),
            (r#"for i in ${b:-""}; do echo "[$i]"; done"#, "[]\n"),
            (r#"for i in ${b:-}; do echo "[$i]"; done"#, ""),
            (
                r#"for i in ${b:-${c:-"1 2" 3}}; do echo "[$i]"; done"#,
                "[1 2]\n[3]\n",
            ),
            (
                r#"for i in pre${b:-"1 2" 3}post; do echo "[$i]"; done"#,
                "[pre1 2]\n[3post]\n",
            ),
            (
                r#"for i in ${b:-a\ b c}; do echo "[$i]"; done"#,
                "[a b]\n[c]\n",
            ),
            (
                r#"b="1 2"; for i in ${b:-"x y"}; do echo "[$i]"; done"#,
                "[1]\n[2]\n",
            ),
        ];

        for (script, expected) in cases {
            let mut sh = ShellState::new();
            let res = sh
                .eval_script(script)
                .unwrap_or_else(|e| panic!("script `{script}` failed to parse: {e}"));
            assert_eq!(
                res.exit_code, 0,
                "script `{script}` exited {} stderr={:?}",
                res.exit_code, res.stderr
            );
            assert_eq!(res.stdout, *expected, "script `{script}` stdout mismatch");
        }
    }
}
