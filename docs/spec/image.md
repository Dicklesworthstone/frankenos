# System image builder, slot layout and candidate verification (`REL.01`)

## Scope

* **Work item:** `REL.01` (`fos-h47gg` G1: `fos-p3h`, `fos-4877`, `fos-y6wn`, `fos-h47gg.1`; `fos-d7m2e` G2: `fos-01nn`, `fos-m521`, `fos-lax0`)
* **Decision:** `DEC-26`, `DEC-29` (immutable system image with A/B slots, trial boots, `constellation.lock` pinning, §21.3 raw disk layout, detached Ed25519-signed slot sidecar under `§32.9`, and fail-closed candidate verification in `crates/tools/fos-image`)
* **First gate:** `G1`
* **Plan references:** [§21.3 System image, slots and updates (STA.08)](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#213-system-image-slots-and-updates-sta08), [§21.5 The lock file and the image builder](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#215-the-lock-file-and-the-image-builder), [§32.9 Images and releases](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#329-images-and-releases)
* **Principal:** Offline image builder (`fos-image`) and pre-boot candidate verifier (`verify_candidate_image`) consuming pinned build inputs, `constellation.lock` digest, and role-scoped Ed25519 channel keys (`fos-kernel-crypto`).
* **Supported increment:**
  1. Deterministic `x86_64` and `aarch64` guest image assembly (`fos-p3h`): writes sorted, timestamp-free `bootfs`, ELF64 architecture-tagged kernel payloads (`e_machine = 62` for `x86_64`, `e_machine = 183` for `aarch64`), protective MBR, primary and backup UEFI GPT tables with IEEE CRC32, dual `ESP-A`/`ESP-B` FAT boot sectors, `Slot A`/`Slot B`, `Cold Update Journal`, `Warm Runtime Journal`, `Witness` genesis record, `Pre-root Vault`, `Recovery Log`, and `Data` raw areas. Rejects exchanged `x86_64`↔`aarch64` payloads even when individual file hashes remain valid.
  2. Disposable loop image layout validator (`fos-4877`): validates MBR/GPT signatures, primary and backup CRC32 and mirror equality, required §21.3 raw partitions, alignment, bounds, and strict pairwise non-overlap. Rejects overlapping slot extents before mount or installation.
  3. Deterministic detached sidecar signing (`fos-01nn`, `§32.9`): binds `arch`, `layout_identity`, `slot_generation`, `rollback_counter`, bounded non-overlapping `payload` and `sidecar` offsets/lengths, component SHA-256 digests, and `constellation.lock` digest in an RFC 8032 Ed25519-signed outer envelope verified by `fos_kernel_crypto::ed25519::verify`. Forbids self-referential sidecar digests and rejects the G0 `FixtureTestKeyOnly` test key. Changing one sidecar offset without resigning fails verification while an identical rebuild produces byte-for-byte identical outputs and verifies.
  4. Candidate verification and two-segment Cold Update Journal interface (`fos-m521`, `§21.3`, `OQ-38`): exposes `verify_candidate_image` (rejecting a previously signed candidate verified against a different `layout_identity` with a precise mismatch before boot selection) and `ColdUpdateJournal` (`Idle → Staged → Trial`, rejecting `k` outside `1..=3`, persisting attempt debits before launch, enforcing the anti-rollback floor, recovering safely across single-segment corruption without restoring spent attempts, and requiring authenticated recovery if both segments are lost).
  5. Integrated G1/G2 operator E2E harness (`fos-y6wn`, `fos-lax0`): `scripts/test_rel01_e2e.py` exercises disposable loop images across two clean attempts with redacted JSONL events, fixture digests, and exact three-state verdicts.
* **Exclusions:** Hosted disposable-image verification gives no native boot credit. FRM.02 and FRM.03 own guest execution and its judges. Cross-machine reproducibility, production slot execution and bare-metal installation remain separate.

### Booting a generated validation disk

For the G1 QEMU run, supply the existing FRM FAT16 validation volume to
`fos-image build --qemu-esp PATH --expected-esp SHA256`. Keep the compact
512 KiB layout for offline tests. The QEMU layout places two 16384-sector
ESPs at LBAs 2048 and 18432, followed by both slots, both journals, Witness,
the vault, the recovery log and DATA. The FRM guests' own disks use an ESP of
the same size. Its 8 MiB hold the loader and the probe files. A harness that
gets a larger loader fails before the first guest and names both sizes
(`fos-ourhk`). Preserve the prepared ESP bytes in
A. Relocate the hidden-sector field for B. Check the input length, digest,
FAT geometry, mirror and architecture of the fallback EFI application.
`--init` seals `/sbin/init` in the slot bootfs as in the compact profile.
The REL.01 harness seals the loader's own linked program there
(`fos-n2tl3`). `--release-seed FILE` signs with a run's throwaway release
key instead of the public fixture. `verify --release-key HEX` checks
against that key. Only the dev root's certificate in the selector lets the
guest [run the sealed init](boot.md#sealed-init-under-the-local-dev-root).
`--program PATH=FILE` seals `/etc/program` instead: the path of a [Linux
program on the data volume](boot.md#a-pinned-linux-program-on-the-data-volume)
and the SHA-256 of `FILE`, a static program for the image's ISA of at most
8 MiB. Each `--program-arg TEXT` after it seals one argument. It does not put
the file on the volume. A slot takes `--init` or `--program`, never both.
`verify` reports the pin it read back. The QEMU image is 26 MiB, so DATA has
room for the largest program.

Seal the two whole-volume SHA-256 digests in A then B order in the read-only
raw slot bootfs file `/boot/qemu-esp.sha256`. Check both volumes on every
candidate verification. Use `verify --expected-esp SHA256` to require the
exact input. The fixed ESP probe archive and linked program are distinct
from the raw slot payload. The host validates the slot and the guest checks
its probe chain and [reads back the selected raw slot](boot.md#qemu-readback-of-the-selected-raw-slot)
using a separate QEMU variable store. Neither the fixture key nor a host check grants
authority to execute an external payload.

An ordinary A/B update keeps both installed ESPs unchanged. Require the
same frozen ESP binding on the admitted source and the verified installed
slot before the first inactive-slot write. A different loader requires a
separate provisioning decision.

Run `scripts/test_rel01_e2e.py --bin BIN --efi-x86_64 X64 --efi-aarch64 AA64`
to exercise both targets. Supply `--program-x86_64 ELF64` and
`--program-aarch64 ELFARM` to exercise the Linux program cases. Each
target receives only its own file. A missing program leaves that ISA's
program cases unrun without dropping them from the inventory or borrowing
the other program. The per-ISA `--arch` and `--efi` form takes `--program`.
Reject program options for a different mode. A Native pass requires a
nonempty selection of distinct supported ISAs and every selected case.
Keep the Hosted checks and Native observations
separate. Compare identical builds before boot, run the generated image
unchanged, check the guest markers, require exactly the expected DATA
write, then verify the signed image again. A changed ESP must fail host
verification before guest launch. After provisioning the selector, separately
corrupt the active journal and the selected payload. Require a precise
guest refusal before DATA or user entry in each case. No QEMU result
qualifies hardware.

The landing gate boots these disks in its `REL.01 QEMU disks <isa>` lanes
(`fos-h47gg.1`) with `--arch ISA --efi PATH`. The EFI is the one that run's
`efi-<isa>` lane built and verified, and a host `fos-image` built from the same
tree in that run makes the disks. Before each boot the harness reads the loader
back out of the generated disk's ESP. It must equal the checked EFI byte for
byte, and the static stack bound is recomputed on those bytes. Each case prints
one row with the run, tree, EFI, builder, firmware, variable-store template,
CPU profile and first observed stage. A guest that runs past its deadline fails
and is kept as observed. QEMU stopped by a signal the harness did not send did
not run. The lane passes only when every planned disk boots or refuses as
planned and the FRM.02 or FRM.03 suite passed on the same EFI. Each row
also carries the sealed init's digest and the loaded program's exit line.
The planned disks are the seven above, plus one certified by the fixture
key and one certified by a stranger key; both are refused at the loader.
While the loader embeds the owner's dev root, the two dev-root disks and
the eight Linux program disks (`fos-a5chj`, `fos-7tr81.1`, `fos-9xdjs`) are planned as well, and so are
two that seal a console service beside its client (`fos-nfxov`), whose rows
also carry the service's digest. The run's
`linux-program-<isa>` lane builds that program from the same tree, and each of
those rows carries its digest in place of the sealed init's. The harness
writes the ext4 volume itself and works out the expected page count from the
file's segments.

### Observing the dev-linux console (`fos-55nt7`)

The host may diagnose a stop by matching the console prefix after the
exact handoff for the selected attempt. Record bounded reads with host
time intervals, independently of the serial watchdog. A partial prefix
can identify the last completed line. It supplies no guest timestamp,
cannot reset or extend either deadline and cannot change the REL.01
verdict. Preserve earlier contradictions if observation is lost.

For a complete transcript, `all_correlated_passed` requires terminal
evidence for the same tree, EFI, program, architecture, run and attempt.
Compare its independently supplied `binding_digest` with the observer's.
Require the literal boolean true for each process marker, serial audit,
disk audit and independent TCP peer check. Retain both complete disk
SHA-256 digests. Their syntax alone cannot establish a disk match.
Require `stop_kind` to report `exit` with integer status zero. A recorded
watchdog stop or a nonzero exit contradicts success. A host interruption
or unavailable evidence leaves the correlation unresolved. Missing,
ill-typed, foreign, truncated or contradictory observations never earn a
positive correlation. A recorded failure takes precedence over a gap.

Exercise the existing serial wait loop under a virtual clock before
enabling live observation (`fos-g7zzo`). Cross each serial schedule with
the observer disabled, a constant console, early progress and progress
immediately before the stop. Keep the same child status, captured serial
bytes and stop decision. Serial growth visible on a sampled quiet boundary
resets silence. The absolute cap still ends the run. An exit returned by
the preceding wait retains its status. In the full 1,201-poll control,
unchanged lengths must consume no additional observation records.

Accept only integer budgets within the existing 1,024-record, 4,096-byte
and 120-second bounds. A poll must start and finish within its budget.
Count the host interval around file operations even for unchanged sizes,
an absent file or an I/O error. A missing or unordered clock leaves
coverage incomplete. This interval cannot measure the effect of enabling
the observer on a running guest. Admit bytes only from a regular file
whose device and inode match the inspected path, including the first
open. Losing that file or reading no bytes despite reported growth
ends observation without inventing progress. Preserve the earlier prefix
and the primary watchdog decision.

On the real REL.01 path collect only for the granted `dev-linux` case.
Use `FOS_REL01_MILESTONE_OBSERVER=0` to run without the reader or peer
diagnostic. Each watchdog tick may publish its original start, sample,
last growth, limit and serial length to a nonblocking pipe. The reader
owns the separate console descriptor. A full pipe, stalled reader,
lost file or missed interval cannot delay the decision, extend a deadline
or reclassify the guest. Reap the reader after the primary child stops.
Distinguish lines observed by the stop from bytes read during shutdown.
An untimed transcript can never supply a pre-stop observation.

The host consumes the result in the case's `milestones` field. Keep the
same scrubbed diagnostic beside its private disk for failed landing runs.
It contains the attempt binding, verified intervals, first divergence
offset, terminal correlation and capture costs. Omit payload bytes and
host paths. The independent TCP peer records the count, digest and
measured whole seconds for its one exchange in the attempt directory.
Check these against the expected upload independently of console text.
Cross-check the supplied executable and the exact process exit, slot,
serial, disk and peer results after the watchdog returns. Keep the
existing `row=rel01` fields and pass criteria unchanged.

## Objects and transitions

Ordinary boot uses the [published cold selector](boot.md#cold-selector-recovery-ucr-20-fos-8anmv)
for FOSJRNL1. Scanning the newest surviving MAC is useful for inspecting
an image, but cannot establish a recovery point for launching a slot.

The REL.01 payload must pass the same layout checks as the consumers in
[Frame and Nucleus](boot.md). Stage the validation kernel as static ET_DYN
with a zero-based RX load and an entry in file-backed code after the headers.
The archive uses the STO.02 v1 layout (§18.3). Resolve each relative build
path under `/` and map uniform modes 0444, 0111 and 0555 to sealed R, X and RX.
Use the 64-byte header, sorted variable-length records, flat BLAKE3 page
hashes, and zero padding to 4096-byte boundaries. Hash full padded pages.
For one page the file hash is its page hash. Otherwise hash the concatenated
hashes, including the empty list. Reject gaps and noncanonical padding.

Detached sidecar v2 (`FOSSIDE2`, version 2) binds the BLAKE3 digest of the
entire metadata prefix up to the first body at bytes 184..216 of the
sidecar. The two length-prefixed strings follow it. Keep the whole-archive
SHA-256 and signed envelope unchanged. Verify both commitments before
reporting the mount root. Reject the earlier tool-only packed format and
v1 sidecars without a mount commitment. Rebuild disposable images from their
inputs. The manifests describe services. They confer no boot authority.

`fos-image build --init PATH` takes a caller-supplied static ELF64 PIE for
the selected ISA. The current image has room for at most four 4096-byte
init pages before the detached sidecar. Use the static layout above with
at most 32 program headers, the complete header table in the first load
at offset zero, and no interpreter, relocation or TLS requirements. Seal
the bytes as `/sbin/init` with mode 0555. The signed archive includes a
read-only `/boot/manifests/init.toml` with the architecture, absolute path,
exact length, SHA-256 of the unpadded bytes and STO.02 BLAKE3
`artifact_digest` used by the [supervisor](init.md). Verify the object
and descriptor together. A missing executable, wrong mode or disagreement
with the descriptor must fail when the descriptor names a binary.

`fos-image build --init PATH --service PATH` also seals a console service,
the one that the init is a client of (`fos-nfxov`). It is `/sbin/consoled`
with mode 0555 and the read-only descriptor
`/boot/manifests/consoled.toml`, under the same limits and checks as the
init and its descriptor. An archive holds both or neither, and never
without `/sbin/init`; otherwise verification fails. The commands report
`service_sha256`, and `verify --expected-service SHA256` requires a
specific binary. A payload that would reach the detached sidecar's usual
offset of 64 KiB moves the sidecar to the next whole page after it. The
build refuses a slot whose sidecar would end past the 128 KiB that the
guest reads. Every other image keeps its bytes.

Without `--init` the nine-file image retains its declarative manifest
and has no executable init. Both CLI commands report `init_sha256` as
hex or null. Use `verify --expected-init SHA256` to require a specific
binary. The digest covers exact bytes, including any trailing zeroes.
Test both ISAs by mounting the signed archive, refusing a changed page,
staging the verified ELF in a funded child and retiring it. This exercises
the Nucleus service loader without transferring control to the file.
The public image keys cannot authorize execution or root handles.

The CLI reports `bootfs_root_blake3` on build and successful verification.
Unless `--lock` selects another input, hash the repository's `constellation.lock`
embedded at compile time. Build only to a new disposable `.img` or `.raw`
file. Refuse an existing output before writing any bytes.

For a fresh image, `verify_candidate_image` and `fos-image verify` also
check the raw `COLD-JOURNAL` partition against the authenticated SLOT-A
payload. Reconstruct the initial Idle record from its payload digest and
rollback counter, generation one and the separately supplied journal key.
Require the selected sector at byte 8192 to match, including its MAC, and
the spare sector at byte zero to be blank. Never infer a selector from
disk. The CLI uses a public disposable-image key for this consistency
check. It cannot authorize a boot.

Use `verify_candidate_slot` to check a staged slot independently of boot
selection. After installation use the [published selector](boot.md#cold-selector-recovery-ucr-20-fos-8anmv)
for recovery. An intact older sector cannot replace a lost selected debit.
An unpublished newer spare does not supersede the selected record.

### Installed A/B images in the simulator

Keep the original verified Witness genesis across updates. At installation
verify the complete fresh image against the expected layout, ISA, key and
initial selector. Retain its genesis inputs outside the disk. For a later
release, verify the source slot and its own genesis, then match the exact
envelope digest and every signed update-manifest field against the admitted
release. In this path the format digest is SHA-256 of the 14 little-endian
bytes of `FormatTable::encode`. Only copy to the inactive raw partition.
Verify the copied bytes before retaining the new envelope digest. Staging
does not publish a selector or replace the installation's Witness history.

Read the selected sector from the installed disk using the update owner's
separate selector and floor. Require Idle and no pending floor transition.
Recheck the original genesis and the committed slot's own signatures,
envelope, manifest, payload, sidecar, kernel and bootfs. The allocation-free
loader checks the selected raw slot against an independently admitted
envelope and the selected sector, including the packed kernel and bootfs
extents. The host checks GPT, genesis, update policy and sidecar contents.
Neither verification authorizes execution. The model retains owner state
across cuts and copies bytes in disposable images. It makes no firmware,
physical flush, TPM or native trial-boot claim.

Validate the selected record's trial history in both readers. A trial has
a nonzero ID and its fallback slot and digest equal the committed pair.
Each credit and the outstanding boot consume distinct attempts. Neither
may count against an unspent attempt. With no trial the ID, threshold,
attempts, credits and outstanding flag are zero. A prior exclusion bars
both its ID and its payload from automatic reuse. Refuse inconsistent
state even with an authentic MAC and matching selector, before writing
the spare or returning a launch decision.

For an ordinary trial, crediting a healthy boot can switch slots but
must preserve the rollback floor, including on the final attempt. The
development `FOSRAW03` loader requires the signed rollback counter to
equal the armed counter. It has no conditional R3 authorization or
protected `FloorPending` publication, so it refuses security trials.
Before writing a credit, recheck the selected context and its exact
persisted debit on disk. A different authentic debit at the same
generation, a missing debit or an already spent boot cannot earn credit.

* **`GptDiskImage` (`src/gpt.rs`):** 512-byte sector disposable loop image carrying Protective MBR (LBA 0), Primary GPT Header (LBA 1) + 128-entry Partition Array (LBAs 2..34), all 10 §21.3 partitions (`ESP-A`, `ESP-B`, `SLOT-A`, `SLOT-B`, `COLD-JOURNAL`, `WARM-JOURNAL`, `WITNESS`, `PRE-ROOT-VAULT`, `RECOVERY-LOG`, `DATA`), and Backup Partition Array + Backup GPT Header at `last_lba`. `layout_identity` (`FOS-LAYOUT-ID-V2`) is the SHA-256 digest of the disk geometry and GPT partition entries in on-disk entry order, covering name, type GUID, unique GUID, first and last LBA, and attributes; non-empty unused entries, sparse entry gaps, trailing non-zero UTF-16 name bytes, and boot code or CHS bytes in the protective MBR are refused.
* **`BootfsArchive` (`src/bootfs.rs`):** Deterministic read-only `FOSBFS01` archive of sorted entries with zero timestamps, embedding `/etc/os-release`, `/boot/constellation.lock.sha256`, `/boot/trust-roots.bin`, and early service manifests (`init`, `devd`, `blockd`, `witnessd`, `secretd`, `ffsd`).
* **`DetachedSidecar` & `SignedSlotEnvelope` (`src/candidate.rs`):** Stored inside a raw slot at non-overlapping bounded offsets `[envelope | payload | sidecar]`. The sidecar is excluded from the measured payload digest and MUST NOT contain its enclosing envelope digest. The outer envelope is signed with RFC 8032 Ed25519 (`src/ed25519_sign.rs`) by a role-scoped channel key and verified independently by `fos_kernel_crypto::ed25519::verify`.
* **`ColdUpdateJournal` (`src/journal.rs`):** Two-segment old-or-new authenticated journal (`HmacSha256` domain-separated MAC, monotonic `generation`, `anti_rollback_floor`). Transitions: `Idle` → `arm_trial(k in 1..=3, attempts=3, credits=0)` → `debit_attempt_before_launch()` → `credit_healthy_boot()` → `Committed` (only when `credits == k`) or automatic fallback to `previous_slot` with `failed_trial` exclusion when `remaining_attempts == 0`.

## Invariants

* **FOS-INV-01:** `crates/tools/fos-image` enforces `#![forbid(unsafe_code)]`, `[lints.clippy] all = "deny"`, and depends exclusively on `std` and `fos-kernel-crypto`.
* **FOS-INV-14:** The `WITNESS` partition genesis record binds the image's payload digest, `constellation.lock` digest, and trusted channel public key via an authenticated hash chain root.
* **FOS-INV-22:** Every executed slot payload and detached sidecar is content-addressed (SHA-256) and verified against an Ed25519-signed outer envelope bound to architecture, bounded offsets, and `layout_identity` before boot selection; the G0 fixture test key is rejected.
* **FOS-INV-26:** `ColdUpdateJournal` never writes the committed slot during staging, enforces `k ∈ 1..=3`, persists attempt debits before launch, never decreases `anti_rollback_floor`, never restores spent attempts from an older segment, and requires authenticated recovery if both journal segments are lost.

## Failures

* **Architecture payload swap (`fos-p3h`):** Exchanging `x86_64` and `aarch64` payloads after assembly fails closed with `ArchMismatch` / `ElfArchMismatch` even when individual file hashes match.
* **Overlapping GPT slot extents (`fos-4877`):** Any overlap between partition LBA intervals fails closed with `OverlappingExtents` before mount or installation; corrupted CRC32, missing §21.3 raw areas, or primary/backup GPT divergence likewise fail closed.
* **Tampered sidecar offset without resigning (`fos-01nn`):** Shifting `sidecar_offset` without a valid re-signature fails closed with `SignatureInvalid` or `SidecarDigestMismatch`; embedding the enclosing envelope digest inside the sidecar fails closed with `SelfReferentialSidecar`.
* **Layout identity mismatch (`fos-m521`):** Presenting a valid signed candidate against a different `expected_layout_identity` or modified GPT geometry fails closed with `LayoutIdentityMismatch` before boot selection.
* **Invalid trial parameters or dual-segment journal loss (`fos-m521`):** `k = 0` or `k = 4` fails closed with `InvalidRequiredBoots`; rollback below floor fails with `RollbackBelowFloor`; corrupting both journal segments fails with `RecoveryEnvironmentRequired`.
* **G0 fixture test key substitution:** Signing or verifying with `G0_FIXTURE_TEST_PUBLIC_KEY` fails closed with `FixtureTestKeyRejected`.

## Release candidate use (REL.03, fos-fqgs5)

Assembly and offline package inspection establish artifact integrity only.
Neither step can qualify G2. A detached signature authenticates the commitment.
It cannot attest to a later execution. A name, path, matching checksum and
caller-supplied success flag can establish a binding but carry no execution
credit. Treat unresolved evidence as unrun and contradictory evidence as
failed, preserving the first mismatch even if another platform is unavailable.

In `fos-image build --release`, the clean `--source` tree is checked when the
image is assembled rather than while the kernel is compiled, so the record does
not show that the kernel came from the supplied build log; a second build with
the same EFI digest shows that. A release image also uses the public fixed slot
journal key (`DEFAULT_JOURNAL_KEY`, recorded as `"slot_journal_key":"public_image_key"`)
and fixed disk GUID from `default_spec`, because a downloadable image cannot
carry a per-machine secret and installation must give each machine its own
(`fos-qd6y`, `fos-bnkob`).

For each of the six roles, resolve the committed producer digest to the
retained result from the same nonpublishing local DSR run. Check the exact
source commit and tree, toolchain, target, features, lock files, linked C
inventory, unsafe ledgers and output bytes. Bind the qualification table
and the candidate to the independent execution evidence after assembly.
Replay from relative names inside the package and the externally authorized
run identity. Never execute a path found in an observation during replay.
Fixtures and unsigned development results are ineligible for G2.

Use the manifest from one clean local `dsr build frankenos` with the heavy
builds offloaded through RCH. The `assemble-candidate` command in
`scripts/check_rel03.py` takes that `--manifest`, an `--artifacts` directory,
the measured `--census`, and `--inputs` containing the original `source_commit`,
`dsr_invocation`, `toolchain`, `features` and the role-to-DSR-name map
`outputs`. Read the four source ledgers from that Git object. Match each
selected artifact to its build environment, target, size and hash before
writing the package to `--out`. A dry run supplies no artifacts.

Use `scripts/test_rel03_e2e.py --observe` with the independent candidate
digest at each site. Bring the resulting `observation.json` files back to
`check_rel03.py collect-candidate --bundle PACKAGE --manifest MANIFEST`
as repeated `--observation` arguments. Retain the new `--out` directory
with its byte-for-byte DSR manifest and execution record. Collection has
no signing authority. For `verify-candidate --bundle PACKAGE --evidence DIR`,
place the detached DSR signatures of `execution.json` and each artifact
in the evidence directory as `NAME.minisig`. Supply the operator's public
key separately as `--trusted-public-key`. Keep unsigned or incomplete
collections for diagnosis without granting credit for the missing uses.

Require the two disposable QEMU guests to reach their respective ready
markers. Open and check the isolated installer image without writing to any
device. Exercise the Linux and macOS Hosted executables on their respective
platforms. The Hosted SDK must resolve its root and adapter manifests without
a checkout, and a separate locked offline sample must run against the
extracted sources. Native SDK generation belongs to RTM.04. Booting the
installer and the installed system, cross-host reproducibility, production
approval and publication are separate observations.

For the SDK, compare the archive's source identity with the candidate.
Match the complete extracted file set to the worker receipt. Require Cargo
to have compiled the standalone binary and both libraries from the exact
manifest and source paths under that worker root. Reject a cached target,
an inherited checkout, an extra build target or a failed build even when a
plausible sample line is present. During replay compare the paths as data
only. The directory in which the worker ran need no longer exist.

## Nerve interface

* **Callers:** Release pipeline (`REL.03`), operator CLI (`fos-image build`, `fos-image verify`, `fos-image rel01`), and `scripts/test_rel01_e2e.py`.
* **Operations:** `image.build`, `image.validate_layout`, `image.verify_candidate`, `image.journal_arm`, `image.journal_debit`, `image.journal_credit`. Structured JSON verdicts report `status` (`passed`/`failed`/`did-not-run`), `candidate_digest`, `layout_identity`, `arch`, `stage`, and redacted failure diagnostics.

## Lab scenarios

1. `fos_ed25519_rfc8032_vectors_and_kernel_crypto_cross_verify`: Verifies pure-Rust RFC 8032 Ed25519 signing against official RFC 8032 §7.1 test vectors and `fos_kernel_crypto::ed25519::verify`.
2. `fos_p3h_generate_both_arches_and_reject_swapped_architecture_payloads`: Assembles deterministic `x86_64` and `aarch64` guest images, verifies both, swaps payloads post-assembly, and asserts refusal of both mismatched guests.
3. `fos_4877_gpt_layout_validation_and_overlapping_slot_extents_refusal`: Verifies clean GPT/Backup-GPT/§21.3 raw-area layout, then mutates Slot A/Slot B to overlap (with recomputed valid GPT CRC32) and asserts `OverlappingExtents` refusal before mount.
4. `fos_01nn_deterministic_signed_sidecar_and_offset_tamper_refusal`: Verifies byte-for-byte identical deterministic rebuilds, valid detached sidecar verification, G0 fixture key rejection, self-digest rejection, and refusal when one sidecar offset is shifted without resigning.
5. `fos_m521_candidate_verification_layout_mismatch_and_boot_journal_trials`: Verifies `LayoutIdentityMismatch` when a previously signed candidate is checked against a different layout identity, plus full `ColdUpdateJournal` trial arming (`k=0`/`k=4` rejected), pre-launch debit, single-segment corruption recovery without restoring spent attempts, dual-segment loss refusal, and anti-rollback floor enforcement.
6. `fos_y6wn_fos_lax0_python_e2e_harness_passes`: Runs `scripts/test_rel01_e2e.py` end-to-end across two clean attempts on disposable loop images (`Embedding: Hosted`).

## Open questions

* **OQ-38 (resolved in plan §21.3):** The trial-boot counter lives in the authenticated two-segment Cold Update Journal, not in UEFI NVRAM variables.
* **OQ-69 (owner, default applied):** Defer ordinary advancement until the next update. Always require the separate R3 decision and fallback check in §21.3. A security release requires conditional approval before arming.
