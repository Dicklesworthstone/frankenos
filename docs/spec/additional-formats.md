# Additional formats: FAT system-volume policy and read-only secondary mounts (`STO.15`)

## Scope

* **Work item:** `STO.15` (`fos-0ch0f`: `fos-peeo`, `fos-k44g`, `fos-50o0`)
* **Decision:** `DEC-12` (FAT is bound strictly to dual-ESP system-volume policy with zero writes during routine releases; secondary formats NTFS, btrfs, and ZFS mount strictly read-only in isolated instances and reject malformed media without mutating devices)
* **First gate:** `G3`
* **Plan references:** [§18.11 Additional formats (STO.15)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#1811-additional-formats-sto15), [§21.3 System image, slots and updates (STA.08)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#213-system-image-slots-and-updates-sta08)
* **Principal:** `ffsd` format-policy & read-only media validator (`crates/services/ffsd/src/formats.rs`).
* **Supported increment:**
  1. FAT system-volume policy & dual-ESP crash matrix (`fos-peeo`): models dual independent FAT32 ESPs (`ESP-A`, `ESP-B`) with BPB/signature validation and an authoritative `AuthorityTrace`. Routine OS releases issue zero FAT writes across both ESPs; writers lacking `DesignatedFirmwareUpdate` authority or targeting the active ESP are refused with zero mutations; authorized inactive-ESP Stage-0 replacement survives power cuts at every write chunk while preserving the active ESP and boot order.
  2. Permitted secondary read-only formats & malformed media (`fos-k44g`): validates `NTFS`, `Btrfs`, and `Zfs` superblock/header invariants (magic, geometry bounds, sector size, generation) and fails closed on malformed media with zero device writes. Refuses `ReadWrite` mount requests on secondary formats (`SecondaryWriteModeForbidden`) and refuses all write/create/unlink operations on mounted read-only volumes (`ReadOnlyMountWriteForbidden`) with zero block mutations.
* **Exclusions:** Full NTFS/btrfs/ZFS directory tree traversal engines (imported upstream via `frankenfs`) and exFAT removable media support (open question).

## Objects and transitions

* **`DualEspController`:** Owns independent `ESP-A` and `ESP-B` FAT32 partitions, `active_esp`, persistent boot order, and append-only `AuthorityTrace`.
* **`FatWriteAuthority`:** `RoutineReleaseUpdater | OrdinaryService | DesignatedFirmwareUpdate { target_esp }`. Only `DesignatedFirmwareUpdate` targeting the *inactive* ESP may write FAT.
* **`SecondaryMount`:** Isolated read-only volume wrapper over `SecondaryFormat::{Ntfs, Btrfs, Zfs}` tracking exact device read/write counters (`writes == 0` invariant).

## Invariants

* **FOS-INV-26:** Cutting an authorized inactive-ESP firmware update at any write chunk preserves a valid bootable active ESP and never corrupts persistent boot order before confirmed health (`fos-peeo`).
* **FOS-INV-02:** Secondary format mounts (`NTFS`, `Btrfs`, `Zfs`) enforce read-only capability bounds at the authority layer; neither malformed media parsing nor rejected writes mutate any device byte (`fos-k44g`).

## Failures

* **Unauthorized FAT writer or active-ESP write (`fos-peeo`):** Fails closed (`UnauthorizedFatWriter` / `ActiveEspWriteForbidden`) with `AuthorityTrace` denial and zero bytes written.
* **Interrupted inactive-ESP write (`fos-peeo`):** Active ESP remains byte-identical and bootable; persistent order remains unchanged until confirmed health.
* **Malformed secondary volume (`fos-k44g`):** Fails closed (`MalformedVolume`) with zero device mutations.
* **Write attempt on read-only secondary mount (`fos-k44g`):** Fails closed (`ReadOnlyMountWriteForbidden`) with `writes == 0` and bit-identical volume digest.

## Nerve interface

* **Callers:** `ffsd sto15`, `fos mount --format <ntfs|btrfs|zfs> --ro`, and `scripts/test_sto15_e2e.py`.
* **Operations:** `formats.esp_routine_trace`, `formats.esp_firmware_stage`, `formats.mount_secondary_ro`, `formats.read_secondary`.

## Lab scenarios

1. `fos_peeo_routine_release_zero_fat_writes_and_dual_esp_crash_matrix`: Traces a routine OS release across `ESP-A` and `ESP-B` confirming 0 FAT writes, rejects unauthorized/active-ESP writers, and enumerates power cuts across every chunk of an authorized inactive-ESP stub update.
2. `fos_k44g_malformed_secondary_and_readonly_write_refusal`: Presents malformed NTFS, btrfs, and ZFS headers (refused cleanly with 0 mutations), rejects `ReadWrite` mount attempts, mounts valid read-only NTFS/btrfs/ZFS images, verifies reads succeed, and rejects writes with 0 device mutations.

## Open questions

* **exFAT removable media route (owner: storage lead):** Whether to add an exFAT engine upstream in FrankenFS or mediate exFAT through a Linux microVM (Rung 3) (`§18.11`). Safe default: refuse unconfigured exFAT mounts on the host until qualified.
