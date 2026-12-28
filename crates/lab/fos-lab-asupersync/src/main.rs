//! `fos-lab-asupersync SEED`: the trace of the case `tied` under this seed, for a replay in a fresh process.
#![forbid(unsafe_code)]

use fos_lab_asupersync::{WokenBy, tied};

fn main() -> Result<(), String> {
    let seed = std::env::args()
        .nth(1)
        .and_then(|seed| seed.parse().ok())
        .ok_or("usage: fos-lab-asupersync SEED")?;
    let run = tied(seed, WokenBy::Cpu).map_err(|stop| format!("seed {seed}: {stop:?}"))?;
    print!("{}", run.format_trace());
    Ok(())
}
