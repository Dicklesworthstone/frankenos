//! GOV.06 G1 in-house `#![no_std]`, zero-dependency, safe kernel cryptography
//! verification primitives (`BLAKE3`, `SHA-512`, `Ed25519` verify).
#![no_std]
#![forbid(unsafe_code)]

pub mod blake3;
pub mod ed25519;
pub mod sha512;
