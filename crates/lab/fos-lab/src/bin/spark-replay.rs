#![forbid(unsafe_code)]

use std::io::{self, Read};

fn main() -> Result<(), String> {
    let mut record = String::new();
    io::stdin()
        .take(1 << 20)
        .read_to_string(&mut record)
        .map_err(|e| e.to_string())?;
    let tree = std::env::var("FOS_SOURCE_TREE").unwrap_or_else(|_| "unbound".into());
    fos_lab::replay(&record, &tree)?;
    println!("Simulated campaign replayed byte for byte");
    Ok(())
}
