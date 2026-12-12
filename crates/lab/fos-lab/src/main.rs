#![forbid(unsafe_code)]

fn main() -> Result<(), String> {
    let tree = std::env::var("FOS_SOURCE_TREE").unwrap_or_else(|_| "unbound".into());
    let args: Vec<_> = std::env::args().skip(1).collect();
    let trace = match args.as_slice() {
        [] => fos_lab::campaign(&tree)?,
        [cmd] if cmd == "objects" => fos_lab::objects::campaign(None)?,
        [cmd, seed] if cmd == "objects" => {
            fos_lab::objects::campaign(Some(seed.parse().map_err(|_| "expected a u64 seed")?))?
        }
        _ => return Err("usage: fos-lab [objects [SEED]]".into()),
    };
    print!("{}", trace.value());
    Ok(())
}
