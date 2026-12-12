#![forbid(unsafe_code)]

fn main() -> Result<(), String> {
    let tree = std::env::var("FOS_SOURCE_TREE").unwrap_or_else(|_| "unbound".into());
    let trace = fos_lab::campaign(&tree)?;
    print!("{}", trace.value());
    Ok(())
}
