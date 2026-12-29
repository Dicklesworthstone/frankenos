//! `fos-utils` multi-call binary entrypoint (`RUN.02 G3`, `plan §26.4`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use fos_utils::utils::run_utility;
use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                let mut err = io::stderr().lock();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "usage error already exits with code 2 even if stderr is closed"
                )]
                let _ = writeln!(err, "fos-utils: non-UTF-8 command-line argument")
                    .and_then(|()| err.flush());
                return ExitCode::from(2);
            }
        }
    }
    let Some((cmd, rest)) = args.split_first() else {
        let mut err = io::stderr().lock();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "usage error already exits with code 2 even if stderr is closed"
        )]
        let _ = writeln!(
            err,
            "usage: fos-utils <ls|cat|cp|mv|rm|mkdir|ln|stat|head|tail|wc|sort|uniq|cut|tr|find|grep|sha256sum|env|du|ssh> [args...]"
        )
        .and_then(|()| err.flush());
        return ExitCode::from(2);
    };
    let res = run_utility(cmd, rest, None);
    let mut out = io::stdout().lock();
    let out_res = out
        .write_all(res.stdout.as_bytes())
        .and_then(|()| out.flush());
    let mut err = io::stderr().lock();
    let err_res = err
        .write_all(res.stderr.as_bytes())
        .and_then(|()| err.flush());
    let code = u8::try_from(res.exit_code.clamp(0, 255)).unwrap_or(1);
    if let Err(e) = out_res {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "cannot recover if diagnostic stderr is also closed"
        )]
        let _ = writeln!(err, "fos-utils {cmd}: stdout write failed: {e}")
            .and_then(|()| err.flush());
        return ExitCode::from(if code == 0 { 1 } else { code });
    }
    if err_res.is_err() && code == 0 {
        return ExitCode::from(1);
    }
    ExitCode::from(code)
}
