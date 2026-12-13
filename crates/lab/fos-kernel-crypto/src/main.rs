//! Offline CLI vector verifier for `fos-kernel-crypto` (GOV.06 G1).
//! Drives the `#![no_std]` library directly for `scripts/test_gov06_e2e.py`.
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use fos_kernel_crypto::{blake3, ed25519};

fn decode_hex(s: &str) -> Result<Vec<u8>, ()> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn run_blake3(args: &[String]) -> ExitCode {
    let mut msg_hex: Option<String> = None;
    let mut pattern_len: Option<usize> = None;
    let mut expected_hex: Option<String> = None;
    let mut derive_ctx: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--msg-hex" => {
                i += 1;
                msg_hex = args.get(i).cloned();
            }
            "--pattern-len" => {
                i += 1;
                pattern_len = args.get(i).and_then(|s| s.parse::<usize>().ok());
            }
            "--expected" => {
                i += 1;
                expected_hex = args.get(i).cloned();
            }
            "--derive-context" => {
                i += 1;
                derive_ctx = args.get(i).cloned();
            }
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let msg = if let Some(len) = pattern_len {
        (0..len).map(|idx| (idx % 251) as u8).collect::<Vec<u8>>()
    } else if let Some(hex) = msg_hex {
        match decode_hex(&hex) {
            Ok(v) => v,
            Err(()) => {
                eprintln!("fos-kernel-crypto status=unavailable reason=InvalidHexInput");
                return ExitCode::from(2);
            }
        }
    } else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingInput");
        return ExitCode::from(2);
    };

    let Some(expected_str) = expected_hex else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingExpectedDigest");
        return ExitCode::from(2);
    };
    let Ok(expected) = decode_hex(&expected_str) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidExpectedDigest");
        return ExitCode::from(2);
    };
    if expected.len() != 32 {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidExpectedDigest");
        return ExitCode::from(2);
    }

    let digest = match derive_ctx.as_deref() {
        Some(ctx) => blake3::derive_key(ctx, &msg),
        None => blake3::hash(&msg),
    };
    if digest.as_slice() == expected.as_slice() {
        println!(
            "fos-kernel-crypto status=passed primitive=blake3 len={} digest={}",
            msg.len(),
            encode_hex(&digest)
        );
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "fos-kernel-crypto status=failed primitive=blake3 reason=DigestMismatch len={} observed={}",
            msg.len(),
            encode_hex(&digest)
        );
        ExitCode::from(1)
    }
}

fn run_ed25519(args: &[String]) -> ExitCode {
    let mut vector_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vector-file" => {
                i += 1;
                vector_file = args.get(i).map(PathBuf::from);
            }
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=InvalidArguments");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(path) = vector_file else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingVectorFile");
        return ExitCode::from(2);
    };
    let Ok(text) = fs::read_to_string(&path) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=MissingVectorFile");
        return ExitCode::from(2);
    };

    let mut pk_hex = None;
    let mut msg_hex = None;
    let mut sig_hex = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            eprintln!("fos-kernel-crypto status=unavailable reason=MalformedVectorFile");
            return ExitCode::from(2);
        };
        match k.trim() {
            "public_key" => pk_hex = Some(v.trim().to_owned()),
            "message" => msg_hex = Some(v.trim().to_owned()),
            "signature" => sig_hex = Some(v.trim().to_owned()),
            _ => {
                eprintln!("fos-kernel-crypto status=unavailable reason=MalformedVectorFile");
                return ExitCode::from(2);
            }
        }
    }

    let (Some(pk_s), Some(msg_s), Some(sig_s)) = (pk_hex, msg_hex, sig_hex) else {
        eprintln!("fos-kernel-crypto status=unavailable reason=IncompleteVectorFile");
        return ExitCode::from(2);
    };
    let (Ok(pk_vec), Ok(msg), Ok(sig_vec)) =
        (decode_hex(&pk_s), decode_hex(&msg_s), decode_hex(&sig_s))
    else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidHexInput");
        return ExitCode::from(2);
    };
    let Ok(pk): Result<[u8; 32], _> = pk_vec.try_into() else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidKeyLength");
        return ExitCode::from(2);
    };
    let Ok(sig): Result<[u8; 64], _> = sig_vec.try_into() else {
        eprintln!("fos-kernel-crypto status=unavailable reason=InvalidSignatureLength");
        return ExitCode::from(2);
    };

    match ed25519::verify(&pk, &msg, &sig) {
        Ok(()) => {
            println!(
                "fos-kernel-crypto status=passed primitive=ed25519 msg_len={}",
                msg.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!(
                "fos-kernel-crypto status=failed primitive=ed25519 reason={err} msg_len={}",
                msg.len()
            );
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("blake3") => run_blake3(&args[1..]),
        Some("ed25519") => run_ed25519(&args[1..]),
        _ => {
            eprintln!("fos-kernel-crypto status=unavailable reason=InvalidSubcommand");
            ExitCode::from(2)
        }
    }
}
