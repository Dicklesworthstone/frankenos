#![forbid(unsafe_code)]

use std::io::{self, Write};

fn main() -> Result<(), String> {
    let tree = std::env::var_os("FOS_SOURCE_TREE").unwrap_or_else(|| "unbound".into());
    let tree = tree.to_str().ok_or("invalid FOS_SOURCE_TREE encoding")?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [cmd, flag, holds] = args.as_slice()
        && cmd == "nmi-abandon"
    {
        use fos_lab::cpu::abandon::AbandonMode;
        let usage =
            "usage: fos-lab nmi-abandon --control-normal|--terminal-nmi|--unwind-mutant HOLDS";
        let mode = match flag.to_str() {
            Some("--control-normal") => AbandonMode::ControlNormal,
            Some("--terminal-nmi") => AbandonMode::TerminalNmi,
            Some("--unwind-mutant") => AbandonMode::UnwindMutant,
            _ => return Err(usage.into()),
        };
        let holds = holds.to_str().and_then(|s| s.parse().ok()).ok_or(usage)?;
        return fos_lab::cpu::abandon::run_disposable_carrier(mode, holds);
    }
    let trace = match args.as_slice() {
        [] => fos_lab::campaign(tree)?,
        [cmd] if cmd == "cpu" => fos_lab::cpu::campaign(tree)?,
        [cmd] if cmd == "mmu" => fos_lab::cpu::mmu::campaign(tree)?,
        [cmd] if cmd == "copy" => fos_lab::cpu::dpor::campaign(tree)?,
        [cmd] if cmd == "unified" => fos_lab::cpu::scheduler::campaign(tree)?,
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
        _ => {
            return Err(
                "usage: fos-lab [cpu | mmu | copy | unified | budgets [--leak] | objects [SEED] | nmi-abandon MODE HOLDS]"
                    .into(),
            );
        }
    };
    io::stdout()
        .lock()
        .write_all(trace.value().as_bytes())
        .map_err(|e| e.to_string())
}
