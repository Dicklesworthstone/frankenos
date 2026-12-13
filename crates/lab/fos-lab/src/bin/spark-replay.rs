#![forbid(unsafe_code)]

use std::io::{self, Read};

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let replay = match args.as_slice() {
        [] => fos_lab::replay,
        [cmd] if cmd == "budgets" => fos_lab::replay_budgets,
        _ => return Err("usage: spark-replay [budgets]".into()),
    };
    let tree = std::env::var_os("FOS_SOURCE_TREE").unwrap_or_else(|| "unbound".into());
    let tree = tree.to_str().ok_or("invalid FOS_SOURCE_TREE encoding")?;
    const LIMIT: usize = 1 << 20;
    let mut record = String::new();
    io::stdin()
        .take((LIMIT + 1) as u64)
        .read_to_string(&mut record)
        .map_err(|e| e.to_string())?;
    if record.len() > LIMIT {
        return Err("trace exceeds 1 MiB".into());
    }
    replay(&record, tree)?;
    println!("Simulated campaign replayed byte for byte");
    Ok(())
}
