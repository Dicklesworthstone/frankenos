#![forbid(unsafe_code)]

fn main() -> Result<(), String> {
    let tree = std::env::var_os("FOS_SOURCE_TREE").unwrap_or_else(|| "unbound".into());
    let tree = tree.to_str().ok_or("invalid FOS_SOURCE_TREE encoding")?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let trace = match args.as_slice() {
        [] => fos_lab::campaign(tree)?,
        [cmd] if cmd == "budgets" => fos_lab::budget_campaign(tree)?,
        [cmd] if cmd == "objects" => fos_lab::objects::campaign(None)?,
        [cmd, seed] if cmd == "objects" => {
            let seed = seed
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or("expected a u64 seed")?;
            fos_lab::objects::campaign(Some(seed))?
        }
        _ => return Err("usage: fos-lab [budgets | objects [SEED]]".into()),
    };
    print!("{}", trace.value());
    Ok(())
}
