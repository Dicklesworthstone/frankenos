//! `fos-lab-asupersync SEED`: the case `tied` under this seed, for a replay in a fresh process.
//!
//! It prints the command that repeats the run, the machine and the linked runtime, and then the trace. Exit code 0 is a
//! whole run, 1 a run that was stopped or left the runtime with a fault. 2 means that it did not run, for example because
//! the linked runtime is not admitted.
//!
//! `fos-lab-asupersync SEED FILE` asks `FILE` for the admission, in place of the `constellation.lock` of the build.
//! Two planted mistakes end with 1. `fos-lab-asupersync SEED --foreign`: a host thread without the turn wakes a task, which
//! stops the run. `fos-lab-asupersync SEED --lost`: nobody wakes the task, and the trace ends with the faults of the runtime.
#![forbid(unsafe_code)]

use std::env::consts::{ARCH, OS};
use std::process::ExitCode;

use fos_lab_asupersync::{ADMISSIONS, LOCK, WokenBy, linked, tied};

/// The seed, who wakes the task, and the linked asupersync if it is admitted.
fn asked(args: &[String]) -> Result<(u64, WokenBy, String), String> {
    let (seed, by, admissions) = match args {
        [seed] => (seed, WokenBy::Cpu, ADMISSIONS.to_owned()),
        [seed, flag] if flag == "--foreign" => {
            (seed, WokenBy::ForeignThread, ADMISSIONS.to_owned())
        }
        [seed, flag] if flag == "--lost" => (seed, WokenBy::Nobody, ADMISSIONS.to_owned()),
        [seed, file] => {
            let text = std::fs::read_to_string(file);
            let text = text.map_err(|why| format!("{file}: {why}"))?;
            (seed, WokenBy::Cpu, text)
        }
        _ => return Err("usage: fos-lab-asupersync SEED [FILE | --foreign | --lost]".into()),
    };
    let seed = seed
        .parse()
        .map_err(|_| format!("{seed} is not a seed, which is a number"))?;
    Ok((seed, by, linked(LOCK, &admissions)?))
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (seed, by, runtime) = match asked(&args) {
        Ok(asked) => asked,
        Err(why) => {
            eprintln!("did not run: {why}");
            return ExitCode::from(2);
        }
    };
    match tied(seed, by) {
        Ok(tied) => {
            let command = args.join(" ");
            print!("fos-lab-asupersync {command}\nhost={ARCH}-{OS} {runtime}\n{tied}");
            if tied.faults.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(stop) => {
            eprintln!("seed {seed}: {stop:?}");
            ExitCode::FAILURE
        }
    }
}
