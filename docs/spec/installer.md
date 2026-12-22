# Disposable-image installer and reproducible double-build (`REL.01` G3)

## Scope

* **Work item:** `REL.01` G3 (`fos-34vy6`: `fos-dv1w`, `fos-1ga3`, `fos-c3vp`)
* **Decision:** `DEC-26` (installer tests target strictly disposable image files and refuse all real host block devices; reproducible images exclude build-root/timestamp/host secrets and pass a byte-for-byte cross-host double-build check with exact divergence localization)
* **First gate:** `G3`
* **Plan references:** [§21.5 The lock file and the image builder](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#215-the-lock-file-and-the-image-builder), [§21.3 System image, slots and updates (STA.08)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#213-system-image-slots-and-updates-sta08)
* **Principal:** `fos-image` installer and double-build verifier (`crates/tools/fos-image/src/installer.rs`).
* **Supported increment:**
  1. Disposable-image-only installer & crash-cut qualification (`fos-dv1w`): enforces `validate_disposable_target` rejecting `/dev/*` block devices and host system directories (`RealDeviceTargetForbidden`). Cuts installation after every write stage on a disposable image carrying a prior valid layout and verifies every cut leaves either the intact prior layout or the complete verified new layout. Keeps host-specific keys/salts strictly in an external provisioning sidecar outside the reproducible image.
  2. Cross-host byte-for-byte reproducible double-build (`fos-1ga3`): builds independent `x86_64` and `aarch64` images under distinct build roots, timestamps, and hostnames, asserting 0 differing bytes and matching SHA-256 digests. On seeded single-input divergence, localizes the exact first differing byte offset, enclosing GPT partition, and generating input.
* **Exclusions:** Physical bare-metal NVMe flashing and cross-host networked CI runners (handled via local DSR on distinct build hosts at G3 release).

## Objects and transitions

* **`BuildEnvContext`:** Non-normative host build environment metadata (`build_root`, `build_timestamp`, `hostname`) stripped before deterministic image assembly.
* **`HostProvisioningBundle`:** Host-unique identity keys, salts, and recovery credentials persisted strictly outside reproducible guest images.
* **`DoubleBuildComparison`:** `{ identical, sha256_a, sha256_b, first_diff_offset, enclosing_partition, attributed_input }`.
* **`InstallCutStage`:** `BeforeSlotWrite | AfterSlotPayload | AfterJournalUpdate | Complete`.

## Invariants

* **No plan invariant (§21.5):** Cutting disposable-image installation after any write stage leaves a valid verifiable prior layout or a complete valid new layout (`fos-dv1w`).
* **No plan invariant (§32.9):** Independent builds over identical pinned inputs with different build roots, timestamps, and hostnames produce byte-for-byte identical guest images (`fos-1ga3`).

## Failures

* **Real block device path supplied to installer (`fos-dv1w`):** Fails closed (`RealDeviceTargetForbidden`) with zero I/O issued.
* **Mid-installation cut (`fos-dv1w`):** Prior committed image remains verifiable and bootable without corruption.
* **Non-reproducible input change (`fos-1ga3`):** Double-build comparator fails closed (`BuildsDiverged`) and reports the exact first differing byte offset, enclosing GPT partition, and generating input.

## Nerve interface

* **Callers:** `fos-image rel01-g3 <case-id|all>`, `fos image build`, and `scripts/test_rel01_g3_e2e.py`.
* **Operations:** `image.install_disposable`, `image.compare_double_build`.

## Lab scenarios

1. `fos_dv1w_disposable_only_guard_and_slot_cut_recovery`: Rejects `/dev/sda`, `/dev/nvme0n1`, `/dev/disk0`, and system paths; enumerates installation cuts after each write stage on a disposable image, verifying every cut yields a verified old or complete new layout and host provisioning remains external.
2. `fos_1ga3_cross_root_byte_for_byte_and_divergence_localizer`: Builds independent `x86_64` and `aarch64` images across distinct build roots/timestamps confirming 0 differing bytes, then injects a `constellation.lock` mutation and verifies exact offset + partition + generating-input localization.

## Open questions

* **Pure-Rust ext4 formatter admission (owner: storage lead):** Until `UCR-08` delivers a pure-Rust ext4 formatter, host `mke2fs` version/flags are recorded as an explicit non-hermetic input in release manifests (`§21.5`). Safe default: pure-Rust GPT/ESP/bootfs/slot builder stays 100% deterministic with zero external formatter tools.
