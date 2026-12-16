# `fos-image` Contract (`REL.01`, `STA.08` G1–G3)

Safe `#![forbid(unsafe_code)]` standalone tool building deterministic `x86_64`/`aarch64` GPT/ESP/A-B slot disk images, RFC 8032 Ed25519 detached sidecars, Cold Update Journal trials, disposable-image installer flows, and cross-host reproducible double-build checks ([image spec](../../../docs/spec/image.md), [updates spec](../../../docs/spec/updates.md), [installer spec](../../../docs/spec/installer.md)).

## Contract metadata

- **Package:** `fos-image`
- **Purpose:** Assemble deterministic guest disk images and bootfs archives, validate §21.3 GPT raw-area slot layouts, sign/verify detached Ed25519 slot sidecars, manage two-segment Cold Update Journal trials and `FloorPending` rollback floors, enforce disposable-image-only installation guardrails, and verify byte-for-byte cross-root reproducible builds (`REL.01`, `STA.08`).
- **Layer:** tools
- **Principal:** Caller-owned build/release CLI tool (invoked by developers, release pipelines, and E2E harnesses; never runs as a privileged host daemon).
- **Provided Interfaces:** `bootfs`, `candidate`, `ed25519_sign`, `gpt`, `installer`, `journal`, `update` library modules and `fos-image` CLI subcommands (`src/lib.rs`, `src/main.rs`).
- **Consumed Interfaces:** `fos-kernel-crypto` (plus dev-only `fos-boot`, `fos-lab`, `fos-nucleus-region` and `fos-frame-sync` for staging and mounting the exact slot payload in integration tests).
- **Grants:** Caller-directed filesystem read/write access strictly to caller-specified output disk images and staging directories (reason: assemble/verify disposable disk image files only; explicitly refuses raw host block devices like `/dev/disk*`, `/dev/sd*`, `/dev/nvme*`).
- **Effects:** R0 (candidate/signature/GPT/double-build verification), R1 (writing caller-directed disposable image files and staged slot sidecars), R3 (none on host devices — raw block device targets are unconditionally refused).
- **Payer:** Host operator CPU, memory, and scratch disk budget.
- **Limits:** Bounded GPT partition counts and slot extents, bounded Cold Update Journal segments, deterministic fixed-timestamp archive/image encoding.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-20` (`src/journal.rs`, `src/update.rs` — crash-cut safe journal transitions, monotonic rollback-floor advancement, spent-authority survival across rollback), `FOS-INV-22` (`src/ed25519_sign.rs`, `src/candidate.rs` — RFC 8032 Ed25519 detached signature verification and architecture/layout binding).
- **Refusal:** Fails closed on swapped-architecture payloads, overlapping GPT extents, tampered sidecar offsets/signatures, raw host block-device targets, mismatched layout identities, or dual-corrupt journals without writing partial output images.
- **Cancellation:** Per-stage installer and staging cuts leave inactive slots uncommitted and recover deterministically from the Cold Update Journal on retry.
- **Recovery:** Dual-segment Cold Update Journal and detached sidecars survive power cuts at any stage boundary; double-build checks pinpoint exact byte divergence offsets.
- **Evidence Class:** Static, Simulated, Hosted
- **Determinism:** Byte-for-byte deterministic image, GPT, bootfs, and signature outputs across independent build roots.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Never writes to real host disks, partition tables, or EFI firmware variables; hardware-in-the-loop flashing remains outside this tool.
