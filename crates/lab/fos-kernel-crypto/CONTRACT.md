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
  - Agreement of every primitive with `tests/reference.py`, a second
    implementation from the specifications with big integers in place of limbs,
    on about two thousand random and edge inputs (plan §32.5). Swap AEAD,
    crash seal and random-number generator are built from these primitives and
    have no second implementation.

## Evidence, unsafe boundary, and exclusions

- **Evidence class:** `Static` / `Unit` known-answer vectors and comparison
  with a second implementation.
- **Unsafe boundary:** `#![forbid(unsafe_code)]`; zero `unsafe` sites.
- **Exclusions:** The tests establish right answers only, and nobody has audited
  the code independently. It does not claim hardware constant-time side-channel
  resistance (signing keys remain out of kernel scope in `secretd`) or SIMD
  route acceleration (`FRM.11` / `fos-frame-simd`).

## Contract metadata

- **Package:** `fos-kernel-crypto`
- **Purpose:** Pure safe `#![no_std]` cryptographic primitive suite implementing BLAKE3, SHA-256, SHA-512, HMAC, HKDF, Ed25519 (RFC 8032), X25519 (RFC 7748), ChaCha20-Poly1305 (RFC 8439), HPKE Base Mode (RFC 9180), swap AEAD (`§19.6`), and pre-armed single-use crash-seal (`§31.5`, `GOV.06`).
- **Layer:** lab
- **Principal:** Caller-owned cryptographic library and KAT CLI (`fos-boot`, `depotd`, `fos-image`, and test harnesses supply keys, nonces, and plaintext/ciphertext buffers).
- **Provided Interfaces:** `blake3`, `sha256`, `sha512`, `hmac`, `hkdf`, `ed25519`, `x25519`, `chacha20_poly1305`, `hpke`, `swap_aead`, `crash_seal`, and CLI vector runner (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** none (pure `#![no_std]` crate, zero external dependencies).
- **Grants:** none (caller-supplied — operates exclusively on caller-provided byte slices and key material; zero host RNG, clock, or I/O authority).
- **Effects:** R0 (hashing, signature verification, AEAD decryption/authentication, key derivation), R1 (in-memory sealing/buffer transformations and single-use crash-seal consumption).
- **Payer:** Caller stack/buffer memory budget (zero heap allocation required for core primitives).
- **Limits:** Fixed-size cryptographic state structs, explicit low-order X25519 point rejection, single-use crash-seal arming, strict tag-verification before plaintext release.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-20` (`tests/vectors.rs` — bit-exact agreement with published NIST/FIPS/RFC 7748/8032/8439/9180 test vectors), `FOS-INV-22` (`src/lib.rs` — authenticated integrity and single-use seal consumption).
- **Refusal:** Fails closed on invalid Ed25519 signatures, low-order X25519 public keys, AEAD tag mismatches, replayed swap blocks, or reused crash seals without releasing unauthenticated plaintext.
- **Cancellation:** Synchronous pure transformations; error paths leave caller output buffers unauthenticated/refused and zeroize sensitive intermediates where applicable.
- **Recovery:** Stateless cryptographic routines; pre-armed crash seals are single-use by design and require explicit re-arming by caller.
- **Evidence Class:** Static, Simulated, Native
- **Determinism:** Fully deterministic cryptographic functions for identical keys, nonces, and inputs.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Does not provide hardware entropy collection, constant-time assembly intrinsics, or side-channel hardware certification.
