//! GOV.06 G1 in-house `#![no_std]`, zero-dependency, safe kernel cryptography
//! scalar reference primitives (`BLAKE3`, `SHA-256`/HMAC/HKDF, `SHA-512`,
//! `Ed25519` verify, `ChaCha20-Poly1305`, `X25519`, RFC 9180 HPKE Base,
//! §19.6 boot-scoped swap AEAD, and §31.5 prearmed CPU crash sealing).
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod blake3;
pub mod chacha20poly1305;
pub mod crash_seal;
pub mod csprng;
pub mod ed25519;
pub mod hpke;
pub mod sha256;
pub mod sha512;
pub mod swap_aead;
pub mod x25519;
