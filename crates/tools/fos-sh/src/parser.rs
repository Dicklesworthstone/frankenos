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

/// Tokenize a POSIX shell script, preserving nested `$(...)` with quoted delimiters.
fn tokenize(input: &str) -> Result<Vec<Token>, ParseError> {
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
            tokens.push(Token::Newline);
            i += 1;
            continue;
        }
        // Two-char operators
        if i + 1 < bytes.len() {
            match (b, bytes[i + 1]) {
                (b'&', b'&') => {
                    tokens.push(Token::AndIf);
                    i += 2;
                    continue;
                }
                (b'|', b'|') => {
                    tokens.push(Token::OrIf);
                    i += 2;
                    continue;
                }
                (b'>', b'>') => {
                    tokens.push(Token::Redir(RedirectKind::StdoutAppend));
                    i += 2;
                    continue;
                }
                (b'[', b'[')
                    if (i + 2 == bytes.len()
                        || matches!(bytes[i + 2], b' ' | b'\t' | b'\n' | b';')) =>
                {
                    tokens.push(Token::DoubleLBracket);
                    i += 2;
                    continue;
                }
                (b']', b']')
                    if (i + 2 == bytes.len()
                        || matches!(bytes[i + 2], b' ' | b'\t' | b'\n' | b';' | b'&' | b'|')) =>
                {
                    tokens.push(Token::DoubleRBracket);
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
                    tokens.push(Token::Redir(RedirectKind::StderrToStdout));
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
                tokens.push(Token::Redir(RedirectKind::StderrAppend));
                i += 3;
                continue;
            }
            tokens.push(Token::Redir(RedirectKind::StderrTrunc));
            i += 2;
            continue;
        }
        // Single-char operators
        match b {
            b'|' => {
                tokens.push(Token::Pipe);
                i += 1;
                continue;
            }
            b';' => {
                tokens.push(Token::Semi);
                i += 1;
                continue;
            }
            b'&' => {
                tokens.push(Token::Amp);
                i += 1;
                continue;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
                continue;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
                continue;
            }
            b'>' => {
                tokens.push(Token::Redir(RedirectKind::StdoutTrunc));
                i += 1;
                continue;
            }
            b'<' => {
                tokens.push(Token::Redir(RedirectKind::StdinRead));
                i += 1;
                continue;
            }
            b'{' if i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t' | b'\n' | b';') => {
                tokens.push(Token::LBrace);
                i += 1;
                continue;
            }
            b'}' if i + 1 == bytes.len()
                || matches!(bytes[i + 1], b' ' | b'\t' | b'\n' | b';' | b'&' | b'|') =>
            {
                tokens.push(Token::RBrace);
                i += 1;
                continue;
            }
            _ => {}
        }

        let (word, next_i) = lex_word(input, i)?;
        tokens.push(Token::Word(word));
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
                let (dq, next_i) = lex_double_quoted(input, i)?;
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
                let (part, next_i) = lex_dollar(input, i)?;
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

fn lex_double_quoted(input: &str, start: usize) -> Result<(Vec<WordPart>, usize), ParseError> {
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
                let (part, next_i) = lex_dollar(input, i)?;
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

fn lex_dollar(input: &str, start: usize) -> Result<(WordPart, usize), ParseError> {
    let bytes = input.as_bytes();
    if start + 1 >= bytes.len() {
        return Ok((WordPart::Literal("$".into()), start + 1));
    }
    match bytes[start + 1] {
        b'(' => {
            let (inner, next_i) = scan_cmd_subst(input, start, 0)?;
            Ok((WordPart::CmdSubst(inner), next_i))
        }
        b'{' => {
            let mut i = start + 2;
            while i < bytes.len() && bytes[i] != b'}' {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(ParseError::UnterminatedBraceVar { pos: start });
            }
            let name = &input[start + 2..i];
            if name.is_empty() {
                return Err(ParseError::UnexpectedToken {
                    expected: "parameter name".into(),
                    found: "${}".into(),
                });
            }
            if name.len() == 1 {
                let ch = name.as_bytes()[0];
                if matches!(ch, b'?' | b'#' | b'$' | b'@' | b'*' | b'0'..=b'9') {
                    return Ok((WordPart::SpecialVar(ch as char), i + 1));
                }
            }
            if !is_valid_ident(name) {
                return Err(ParseError::UnexpectedToken {
                    expected: "valid parameter name".into(),
                    found: format!("${{{name}}}"),
                });
            }
            Ok((WordPart::Var(name.to_string()), i + 1))
        }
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

/// Scan `$(...)` balancing nested `$(...)`, `( ... )`, `'...'`, `"..."`, and `\` escapes.
/// Ensures quoted `)` or `|` inside `'...'` or `"..."` NEVER prematurely terminates `$(...)`!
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
            }
            b'"' => {
                // Double-quoted string inside substitution — may itself contain nested $(...)!
                i = skip_double_quoted_in_subst(input, i, depth + 1)?;
            }
            b'\\' => {
                if i + 1 < bytes.len() {
                    let ch = input[i + 1..].chars().next().unwrap_or('\0');
                    i += 1 + ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            b'#' if i == content_start
                || matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b';' | b'(') =>
            {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'(' => {
                paren_depth += 1;
                if paren_depth > MAX_PARSE_DEPTH {
                    return Err(ParseError::UnexpectedToken {
                        expected: "bounded command substitution nesting".into(),
                        found: format!("paren depth > {MAX_PARSE_DEPTH}"),
                    });
                }
                i += 1;
            }
            b')' => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    return Ok((input[content_start..i].to_string(), i + 1));
                }
                i += 1;
            }
            _ => {
                i += 1;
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
            b'\\' => {
                if i + 1 < bytes.len() {
                    let ch = input[i + 1..].chars().next().unwrap_or('\0');
                    i += 1 + ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'(' => {
                let (_, next_i) = scan_cmd_subst(input, i, depth + 1)?;
                i = next_i;
            }
            _ => {
                i += 1;
            }
        }
    }
    Err(ParseError::UnterminatedDoubleQuote { pos: quote_pos })
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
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
                        found: format!("{:?}", self.peek()),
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
                    found: format!("{:?}", self.peek()),
                });
            }
            self.bump();
            let body = self.parse_list(&[], true)?;
            if !matches!(self.peek(), Token::RBrace) {
                return Err(ParseError::UnexpectedToken {
                    expected: "'}'".into(),
                    found: format!("{:?}", self.peek()),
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
        let expr = self.parse_cond_or()?;
        if !matches!(self.peek(), Token::DoubleRBracket) {
            return Err(ParseError::UnexpectedToken {
                expected: "']]'".into(),
                found: format!("{:?}", self.peek()),
            });
        }
        self.bump();
        Ok(Command::DoubleBracket(expr))
    }

    fn parse_cond_or(&mut self) -> Result<CondExpr, ParseError> {
        let mut lhs = self.parse_cond_and()?;
        while matches!(self.peek(), Token::OrIf) {
            self.bump();
            let rhs = self.parse_cond_and()?;
            lhs = CondExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cond_and(&mut self) -> Result<CondExpr, ParseError> {
        let mut lhs = self.parse_cond_not()?;
        while matches!(self.peek(), Token::AndIf) {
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
            if negations > MAX_PARSE_DEPTH {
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
                    found: format!("{:?}", self.peek()),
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
                    found: format!("{other:?}"),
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
                        found: format!("{other:?}"),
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
                found: format!("{:?}", self.peek()),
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
                    } else if let Token::Word(target) = self.bump() {
                        redirects.push(Redirect { kind, target });
                    } else {
                        return Err(ParseError::UnexpectedToken {
                            expected: "redirection target".into(),
                            found: format!("{:?}", self.peek()),
                        });
                    }
                }
                _ => break,
            }
        }

        if assignments.is_empty() && argv.is_empty() && redirects.is_empty() {
            return Err(ParseError::UnexpectedToken {
                expected: "command".into(),
                found: format!("{:?}", self.peek()),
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

/// Parse a POSIX shell script into an AST.
pub fn parse_script(input: &str) -> Result<Command, ParseError> {
    let tokens = tokenize(input)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let cmd = parser.parse_list(&[], false)?;
    parser.skip_newlines();
    if !matches!(parser.peek(), Token::Eof) {
        return Err(ParseError::UnexpectedToken {
            expected: "end of input".into(),
            found: format!("{:?}", parser.peek()),
        });
    }
    Ok(cmd)
}
