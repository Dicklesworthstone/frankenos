//! Secrets that a person or a program gives to a command (`fos-zckc7.21`).
//!
//! A secret is never a word of a command. Every process of the computer can read those
//! words, a shell keeps them in its history and an agent in the log of its session.

use std::fs::File;
use std::io::{self, IsTerminal, Read};

/// No secret is longer.
pub const MOST_BYTES: usize = 64 * 1024;

const NO_WORD: &str =
    "a secret cannot be a word of a command, because every process can read those";

/// What to say to somebody who gave a secret as a word. It does not repeat the word.
pub fn not_a_word(command: &str) -> String {
    format!("{NO_WORD}. Give it on standard input: {command} < file")
}

/// The same for an option of a command that may need more than one secret.
pub fn not_an_option(option: &str) -> String {
    format!("{NO_WORD}. Give it in a file: {option}-file <file>")
}

/// The secret in a file that an option names. `/dev/stdin` and `/dev/fd/N` are files, too.
/// Interactive terminals are refused so a secret is never typed or echoed there.
pub fn from_file(path: &str) -> io::Result<String> {
    let file = File::open(path)?;
    if file.is_terminal() {
        let why = "a secret file cannot be a terminal";
        return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    }
    let mut given = Vec::new();
    let most = MOST_BYTES as u64 + 3;
    file.take(most).read_to_end(&mut given)?;
    one_line(given)
}

/// The secret on the standard input of this process. Nobody is asked at a terminal.
pub fn from_stdin() -> io::Result<String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let why = "a secret has to come on standard input, and that is a terminal";
        return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    }
    let mut given = Vec::new();
    let most = MOST_BYTES as u64 + 3;
    stdin.lock().take(most).read_to_end(&mut given)?;
    one_line(given)
}

/// A secret without the line end that an editor adds. The refusal of another text says only
/// what is wrong with it.
pub fn one_line(mut given: Vec<u8>) -> io::Result<String> {
    let no = |why: &str| {
        let why = format!("a secret is one line of text, and this one {why}");
        Err(io::Error::new(io::ErrorKind::InvalidInput, why))
    };
    if given.ends_with(b"\n") {
        given.pop();
        if given.ends_with(b"\r") {
            given.pop();
        }
    }
    if given.len() > MOST_BYTES {
        return no("has more than 64 KiB");
    }
    let Ok(text) = String::from_utf8(given) else {
        return no("is not UTF-8");
    };
    match text.as_str() {
        "" => no("is empty"),
        line if line.contains(['\n', '\r']) => no("has a line break"),
        line if line.contains(char::is_control) => no("has a control character"),
        _ => Ok(text),
    }
}
