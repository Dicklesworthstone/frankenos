#![forbid(unsafe_code)]

use std::io::{self, Write};

fn main() -> Result<(), String> {
    let tree = std::env::var_os("FOS_SOURCE_TREE").unwrap_or_else(|| "unbound".into());
    let tree = tree.to_str().ok_or("invalid FOS_SOURCE_TREE encoding")?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let trace = match args.as_slice() {
        [] => fos_lab::campaign(tree)?,
        [cmd] if cmd == "cpu" => fos_lab::cpu::campaign(tree)?,
        [cmd] if cmd == "budgets" => fos_lab::budget_campaign(tree)?,
        [cmd, flag] if cmd == "budgets" && flag == "--leak" => fos_lab::budget_leak(tree)?,
        [cmd] if cmd == "objects" => fos_lab::objects::campaign(tree, None)?,
        [cmd, seed] if cmd == "objects" => {
            let seed = seed
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or("expected a u64 seed")?;
            fos_lab::objects::campaign(tree, Some(seed))?
        }
        _ => return Err("usage: fos-lab [cpu | budgets [--leak] | objects [SEED]]".into()),
    };
    io::stdout()
        .lock()
        .write_all(trace.value().as_bytes())
        .map_err(|e| e.to_string())
}
