# fos-kernel-crypto

## Purpose and layer

`fos-kernel-crypto` (plan §32.5, §31.5, GOV.06 G1) provides the in-house,
`#![no_std]`, `#![forbid(unsafe_code)]`, zero-external-dependency scalar kernel
cryptography primitives required for bootfs hashing (`BLAKE3`) and sealed
artifact signature verification (`Ed25519` over `SHA-512`, RFC 8032).

The library crate depends on `core` only (no `std`, no `alloc`, no external
crates, no C code). A small companion `std` CLI binary
(`fos-kernel-crypto-verify`) is built alongside the crate strictly for offline
vector verification and GOV.06 E2E regression scripts (`scripts/test_gov06_e2e.py`).

## Principal, interfaces, and capabilities

- **Principal:** None (pure deterministic verification functions in library
  form; offline test CLI in development).
- **Provided interfaces:**
  - `fos_kernel_crypto::blake3::{Hasher, hash, keyed_hash, derive_key}`
  - `fos_kernel_crypto::sha512::{Sha512, sha512}`
  - `fos_kernel_crypto::ed25519::{verify, VerifyError}`
  - CLI binary `fos-kernel-crypto-verify` (`blake3`, `ed25519`).
- **Capabilities:** Library requires no ambient authority, no heap allocation,
  no RNG, no locks, and no I/O.

## Effects, budgets, and invariants

- **Method effects:** R0 pure deterministic computation over caller-supplied
  byte slices.
- **Invariants:**
  - Zero `unsafe` code (`#![forbid(unsafe_code)]`) and zero external crates (C1, C2).
  - Strict RFC 8032 canonical Ed25519 decoding (`S < L`, `y < p`, reject
    negative zero and off-curve points) and exact `[S]B == R + [k]A` verification.
  - Byte-exact agreement with official BLAKE3 and RFC 8032 §7.1 published test
    vectors and deterministic rejection of mutated digests, signatures, keys,
    and messages.

## Evidence, unsafe boundary, and exclusions

- **Evidence class:** `Static` / `Unit` known-answer vector verification.
- **Unsafe boundary:** `#![forbid(unsafe_code)]`; zero `unsafe` sites.
- **Exclusions:** This scalar verification library establishes known-answer
  correctness only. It does not claim hardware constant-time side-channel
  resistance (signing keys remain out of kernel scope in `secretd`) or SIMD
  route acceleration (`FRM.11` / `fos-frame-simd`).
