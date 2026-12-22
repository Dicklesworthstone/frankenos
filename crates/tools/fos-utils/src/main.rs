//! `fos-utils` multi-call binary entrypoint (`RUN.02 G3`, `plan §26.4`).
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use fos_utils::utils::run_utility;
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: fos-utils <ls|cat|cp|mv|rm|mkdir|ln|stat|head|tail|wc|sort|uniq|cut|tr|find|grep|sha256sum|env|du|ssh> [args...]");
        return ExitCode::from(2);
    };
    let res = run_utility(cmd, rest, None);
    print!("{}", res.stdout);
    eprint!("{}", res.stderr);
    let code = u8::try_from(res.exit_code.clamp(0, 255)).unwrap_or(1);
    ExitCode::from(code)
}
