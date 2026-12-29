#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::io::{self, Read, Write};

enum Profile {
    Spark,
    Cpu,
    Pct,
    Nmi,
    Mmu,
    Copy,
    Unified,
    Budgets,
    Objects(u64),
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let profile = match args.as_slice() {
        [] => Profile::Spark,
        [cmd] if cmd == "cpu" => Profile::Cpu,
        [cmd] if cmd == "pct" => Profile::Pct,
        [cmd] if cmd == "nmi" => Profile::Nmi,
        [cmd, flag, holds] if cmd == "nmi-abandon" => {
            return fos_lab::cpu::abandon::child(flag, holds);
        }
        [cmd] if cmd == "mmu" => Profile::Mmu,
        [cmd] if cmd == "copy" => Profile::Copy,
        [cmd] if cmd == "unified" => Profile::Unified,
        [cmd] if cmd == "budgets" => Profile::Budgets,
        [cmd, seed] if cmd == "objects" => {
            let seed = seed
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or("expected a u64 seed")?;
            Profile::Objects(seed)
        }
        _ => {
            return Err(
                "usage: spark-replay [cpu | pct | nmi | mmu | copy | unified | budgets | objects SEED]"
                    .into(),
            );
        }
    };
    let tree = std::env::var_os("FOS_SOURCE_TREE").unwrap_or_else(|| "unbound".into());
    let tree = tree.to_str().ok_or("invalid FOS_SOURCE_TREE encoding")?;
    const LIMIT: usize = 1 << 20;
    let mut raw = Vec::new();
    io::stdin()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() > LIMIT {
        return Err("trace exceeds 1 MiB".into());
    }
    let record = String::from_utf8(raw).map_err(|e| e.to_string())?;
    match profile {
        Profile::Spark => fos_lab::replay(&record, tree)?,
        Profile::Cpu => fos_lab::cpu::replay(&record, tree)?,
        Profile::Pct => fos_lab::cpu::chooser::replay(&record, tree)?,
        Profile::Nmi => fos_lab::cpu::abandon::replay(&record, tree)?,
        Profile::Mmu => fos_lab::cpu::mmu::replay(&record, tree)?,
        Profile::Copy => fos_lab::cpu::dpor::replay(&record, tree)?,
        Profile::Unified => fos_lab::cpu::scheduler::replay(&record, tree)?,
        Profile::Budgets => fos_lab::replay_budgets(&record, tree)?,
        Profile::Objects(seed) => fos_lab::objects::replay(&record, tree, seed)?,
    }
    writeln!(
        io::stdout().lock(),
        "Simulated campaign replayed byte for byte"
    )
    .map_err(|e| e.to_string())
}
