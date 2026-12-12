//! GFT.01 Linux incumbent probes. Other hosts supply zero observations.
#![forbid(unsafe_code)]
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::env::consts::ARCH;
use std::fs::File;
use std::io::{ErrorKind, Read};

fn probe(name: &str) {
    for (step, path) in [name.to_owned(), format!("fos-missing-{name}")]
        .into_iter()
        .enumerate()
    {
        let result =
            File::open(format!("/proc/self/{path}")).and_then(|mut file| file.read(&mut [0_u8; 1]));
        let expected = if step == 0 { "one_byte" } else { "not_found" };
        let observed = match &result {
            Ok(1) => "one_byte",
            Ok(_) => "empty",
            Err(error) if error.kind() == ErrorKind::NotFound => "not_found",
            Err(_) => "unexpected_error",
        };
        let errno = result.as_ref().err().and_then(|e| e.raw_os_error());
        eprintln!(
            "source=Linux isa={ARCH} case=proc_{name} step={step} expected={expected} observed={observed} errno={errno:?} writes=0"
        );
        assert_eq!(observed, expected, "proc_{name} step {step}");
    }
}

#[test]
fn proc_status() {
    probe("status");
}

#[test]
fn proc_limits() {
    probe("limits");
}

#[test]
fn proc_statm() {
    probe("statm");
}

#[test]
fn proc_uid_map() {
    probe("uid_map");
}
