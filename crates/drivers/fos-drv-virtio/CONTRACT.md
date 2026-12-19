# `fos-drv-virtio` Contract (`DRV.02`, `DRV.03`, `DRV.04`)

Pure safe `#![no_std]` virtio split-ring, console, entropy, block, and multiqueue network driver core shared between lab hostile-device models and kernel/driver callers ([virtio spec](../../../docs/spec/virtio.md)).

## Contract metadata

- **Package:** `fos-drv-virtio`
- **Purpose:** Implement safe virtio split-virtqueue descriptor rings (`DRV.02`), console/entropy streams, `virtio-blk` framing with truthful durability/flush reporting (`DRV.03`), and multiqueue `virtio-net` frame exchange and control-queue validation (`DRV.04`).
- **Layer:** drivers
- **Principal:** Caller-owned library (`blockd`, `netd`, kernel boot probes, or lab harness supplies execution context and device transport).
- **Provided Interfaces:** `ring::SplitRing`, `ring::RingQueue`, `Disk`, `DiskInfo`, `net::Nic`, `net::Control`, `console::Console`, `console::Entropy`, `console::Uncredited`, descriptor token/chain validation, and feature-negotiation helpers (`src/lib.rs`, `src/ring.rs`, `src/net.rs`, `src/console.rs`).
- **Consumed Interfaces:** none (pure `#![no_std]` library; caller injects transport memory/ring hooks via safe traits).
- **Grants:** none (caller-supplied — caller holds and passes device queue/DMA access through safe trait callbacks; this crate holds no ambient MMIO or DMA authority).
- **Effects:** R0 (config/feature reads, ring inspection), R1 (bounded in-memory ring state updates), R2 (device queue submissions and flush barriers delegated through caller-supplied transport).
- **Payer:** Caller region / driver service budget (fixed-capacity ring arrays allocated by caller).
- **Limits:** Fixed queue depth (`<= 256` descriptors per split ring), bounded frame/sector counts, zero dynamic allocation inside hot ring operations.
- **Invariants:** `FOS-INV-01` (`src/lib.rs`, `#![forbid(unsafe_code)]`), `FOS-INV-13` (`src/ring.rs`, `src/lib.rs`, `src/net.rs`, `src/console.rs` — hostile used-ring indices, out-of-range lengths, and late post-reset completions quarantine the device without reusing live descriptors or freeing unowned tokens), `FOS-INV-20` (`src/lib.rs` — flush barrier bounds power-cut loss without claiming unreported durability).
- **Refusal:** Fails closed on feature mismatch, malformed used-ring descriptors, invalid multiqueue control commands, or zero/oversize lengths; refused submissions publish zero descriptors and leave ring state unchanged.
- **Cancellation:** Reset forgets in-flight chains while monotonically advancing descriptor generations so late completions after reset free nothing; caller cancels outstanding requests before ring reclamation.
- **Recovery:** Stateless across restarts; after a hostile-peer quarantine or reset, caller must reset hardware and re-initialize a fresh queue instance.
- **Evidence Class:** Static, Simulated
- **Determinism:** Deterministic state machine given identical device ring completions and caller submissions.
- **Unsafe Boundary:** `forbid(unsafe_code)` (zero `unsafe` sites; not admitted in `registries/unsafe-crates.toml`).
- **Exclusions:** Performs no direct PCI MMIO, raw DMA mapping, or interrupt registration; hardware bus mastering and physical DMA quarantine remain in Frame/DRV.01.
