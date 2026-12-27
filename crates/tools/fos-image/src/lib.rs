//! `REL.01` G1+G2 FrankenOS deterministic guest image builder, UEFI GPT
//! §21.3 raw-area layout validator, RFC 8032 Ed25519 detached-sidecar signer,
//! two-segment Cold Update Journal, and fail-closed candidate verifier.

#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod bootfs;
pub mod candidate;
pub mod ed25519_sign;
pub mod gpt;
pub mod installer;
pub mod journal;
pub mod release;
pub mod update;
