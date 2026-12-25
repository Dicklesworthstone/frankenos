//! FRM.01 v1 structural checks. Treat every physical address as an integer.
#![forbid(unsafe_code)]

const HEADER: usize = 152;
const EXTENT: usize = 24;
const FRAMING: &str = "reason=invalid_boot_info_probe";
pub const MAX_PROBE_BYTES: usize = 512;

type Check<T> = Result<T, &'static str>;

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Check<[u8; N]> {
    bytes
        .get(offset..offset.checked_add(N).ok_or(FRAMING)?)
        .and_then(|s| s.try_into().ok())
        .ok_or(FRAMING)
}

fn word(bytes: &[u8], offset: usize) -> Check<u32> {
    Ok(u32::from_le_bytes(field(bytes, offset)?))
}

// Inclusive last byte admits a page ending exactly at 2^64 without wrapping.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Span {
    base: u64,
    last: u64,
}

impl Span {
    fn parse(bytes: &[u8], granule: u64) -> Check<Self> {
        let base = u64::from_le_bytes(field(bytes, 0)?);
        let len = u64::from_le_bytes(field(bytes, 8)?);
        if len == 0 || !base.is_multiple_of(granule) || !len.is_multiple_of(granule) {
            return Err("reason=invalid_extent");
        }
        let last = base.checked_add(len - 1).ok_or("reason=extent_overflow")?;
        Ok(Self { base, last })
    }

    fn overlaps(self, other: Self) -> bool {
        self.base <= other.last && other.base <= self.last
    }
}

pub fn validate_probe(bytes: &[u8], arm: bool) -> Check<()> {
    if bytes.len() > MAX_PROBE_BYTES || !bytes.starts_with(b"FOSBINFO\x01\0") {
        return Err(FRAMING);
    }
    let arch = u16::from_le_bytes(field(bytes, 10)?);
    let expected = if arm { 2 } else { 1 };
    if arch != expected {
        return Err("reason=boot_info_isa");
    }
    let granule = u64::from(word(bytes, 12)?);
    if granule != 4096 && !(arm && granule == 16384) {
        return Err("reason=boot_info_granule");
    }
    // Only the fixed G0 slot is available. No trial or reserved flags.
    let count = word(bytes, 144)? as usize;
    if count == 0
        || count > (MAX_PROBE_BYTES - HEADER) / EXTENT
        || bytes.len() != HEADER + count * EXTENT
        || word(bytes, 136)? != 0
        || word(bytes, 140)? != 0
        || word(bytes, 148)? != 0
    {
        return Err(FRAMING);
    }
    let kernel = Span::parse(&bytes[16..], granule)?;
    let bootfs = Span::parse(&bytes[64..], granule)?;
    let firmware = u64::from_le_bytes(field(bytes, 112)?);
    if kernel.overlaps(bootfs) {
        return Err("reason=image_overlap");
    }
    let mut usable = false;
    let mut protected = false;
    let mut kernel_seen = false;
    let mut bootfs_seen = false;
    let mut transfer_seen = false;
    let (map, remainder) = bytes[HEADER..].as_chunks::<EXTENT>();
    if !remainder.is_empty() {
        return Err(FRAMING);
    }
    for (index, entry) in map.iter().enumerate() {
        let span = Span::parse(entry, granule)?;
        let flags = word(entry, 20)?;
        if flags & !1 != 0 {
            return Err("reason=extent_flags");
        }
        // Up to 15 unordered extents in one sector. No allocator or scratch page.
        for earlier in &map[..index] {
            if span.overlaps(Span::parse(earlier, granule)?) {
                return Err("reason=extent_overlap");
            }
        }
        match word(entry, 16)? {
            1 => usable = true,
            2 | 6 => protected |= firmware != 0 && (span.base..=span.last).contains(&firmware),
            3 if span == kernel && !kernel_seen => kernel_seen = true,
            4 if span == bootfs && !bootfs_seen => bootfs_seen = true,
            5 if !transfer_seen && span.last - span.base == granule - 1 && flags == 1 => {
                transfer_seen = true;
            }
            5 => return Err("reason=unprotected_transfer"),
            7 => {}
            _ => return Err("reason=invalid_extent_owner"),
        }
    }
    if !(usable && protected && kernel_seen && bootfs_seen && transfer_seen) {
        return Err("reason=incomplete_boot_map");
    }
    Ok(())
}

/// Authenticate a G0 probe only. The fixed public test key has no authority
/// over executable images, slot state, or any address in the fixture.
pub fn verify_probe_bundle(
    wire: &[u8],
    arm: bool,
    kernel: &[u8],
    bootfs: &[u8],
    signed: &[u8],
) -> Check<()> {
    authenticate(wire, arm, kernel, bootfs, signed, false)
}

pub const ARCHIVE_BYTES: usize = 8192;
pub const COLD_SEGMENT_BYTES: usize = 512;
const STAGE_RECORD_BYTES: usize = 240;
pub const STAGE_SIGNATURE_BYTES: usize = STAGE_RECORD_BYTES + crate::release::CHAIN_BYTES;
pub(crate) const PROBE_KEY: [u8; 32] = [
    0xe2, 0x68, 0x23, 0xd8, 0x8b, 0x96, 0xa2, 0xde, 0xee, 0x62, 0xc4, 0xc1, 0x42, 0x39, 0x58, 0x40,
    0x6f, 0x32, 0x4b, 0x6f, 0x9e, 0x27, 0x68, 0xa1, 0x68, 0x82, 0x6f, 0x8e, 0x83, 0xe0, 0x71, 0x15,
];

/// A verified borrow cannot outlive the buffers read before ExitBootServices.
/// There is deliberately no API for jumping to a test-key-signed address.
pub struct Staging<'a> {
    arm: bool,
    kernel: &'a [u8],
    archive: &'a [u8; ARCHIVE_BYTES],
    seal: BootSeal,
    wire: &'a [u8],
}

/// Only authenticated commitments cross into Nucleus. In particular this
/// type cannot be used to read the loader's original, writable buffers.
pub struct BootSeal {
    info_len: usize,
    info_hash: [u8; 32],
    root: [u8; 32],
    archive_hash: [u8; 32],
    staged_hash: [u8; 32],
}

impl BootSeal {
    pub(crate) fn verify_pages(&self, pages: &fos_frame_mm::BootPages) -> Check<[u8; 32]> {
        use fos_kernel_crypto::sha256::sha256;
        if pages.info_wire(self.info_len).map(sha256) != Some(self.info_hash) {
            return Err("reason=boot_info_digest");
        }
        if sha256(&pages.kernel) != self.staged_hash {
            return Err("reason=kernel_stage");
        }
        if sha256(&pages.archive) != self.archive_hash {
            return Err("reason=bootfs_digest");
        }
        Ok(self.root)
    }
}

impl<'a> Staging<'a> {
    pub fn verify(
        wire: &'a [u8],
        arm: bool,
        kernel: &'a [u8],
        archive: &'a [u8],
        signed: &[u8],
        cold: &[u8],
    ) -> Check<Self> {
        let (stage, chain) = signed
            .split_first_chunk::<STAGE_RECORD_BYTES>()
            .ok_or("reason=release_framing")?;
        authenticate(wire, arm, kernel, archive, stage, true)?;
        let selection = crate::release::Selection::probe(arm);
        selection.verify(word(wire, 136)?, stage, chain)?;
        selection.verify_cold(cold, kernel, archive)?;
        if u64::from_le_bytes(field(wire, 24)?) != 4096
            || u64::from_le_bytes(field(wire, 72)?) != ARCHIVE_BYTES as u64
        {
            return Err("reason=stage_extent");
        }
        Ok(Self {
            wire,
            arm,
            kernel,
            archive: archive.try_into().map_err(|_| "reason=stage_extent")?,
            seal: BootSeal {
                info_len: wire.len(),
                info_hash: field(stage, 16)?,
                root: field(stage, 112)?,
                archive_hash: field(stage, 80)?,
                staged_hash: field(stage, 144)?,
            },
        })
    }

    pub fn prepare(
        self,
        staged: &'a mut [u8; fos_frame_mm::PAGE as usize],
    ) -> Check<(fos_frame_mm::BootInput<'a>, BootSeal)> {
        use crate::kernel::{Architecture, KernelImage};
        let arch = if self.arm {
            Architecture::Aarch64
        } else {
            Architecture::X86_64
        };
        let image = KernelImage::parse(self.kernel, arch).map_err(|_| "reason=kernel_layout")?;
        if image.span() != staged.len()
            || image.stage(staged).is_err()
            || fos_kernel_crypto::sha256::sha256(staged) != self.seal.staged_hash
        {
            return Err("reason=kernel_stage");
        }
        let input = fos_frame_mm::BootInput {
            wire: self.wire,
            kernel: staged,
            archive: self.archive,
        };
        Ok((input, self.seal))
    }
}

fn authenticate(
    wire: &[u8],
    arm: bool,
    kernel: &[u8],
    bootfs: &[u8],
    signed: &[u8],
    stage: bool,
) -> Check<()> {
    use fos_kernel_crypto::{ed25519, sha256::sha256};
    validate_probe(wire, arm)?;
    let (tag, message_len, valid_archive) = if stage {
        (
            b"FOS-G1-STAGE-V1\0",
            STAGE_RECORD_BYTES - 64,
            bootfs.len() == ARCHIVE_BYTES,
        )
    } else {
        (
            b"FOS-G0-PROBE-V1\0",
            112,
            (1..=MAX_PROBE_BYTES).contains(&bootfs.len()),
        )
    };
    if signed.len() != message_len + 64
        || !signed.starts_with(tag)
        || !(1..=MAX_PROBE_BYTES).contains(&kernel.len())
        || !valid_archive
    {
        return Err("reason=invalid_probe_bundle");
    }
    ed25519::verify(
        &PROBE_KEY,
        &signed[..message_len],
        &field(signed, message_len)?,
    )
    .map_err(|_| "reason=probe_signature_invalid")?;
    if sha256(wire) != signed[16..48] {
        return Err("reason=boot_info_digest");
    }
    let kernel_hash = sha256(kernel);
    if kernel_hash != signed[48..80] || kernel_hash != wire[32..64] {
        return Err("reason=kernel_digest");
    }
    let bootfs_hash = sha256(bootfs);
    if bootfs_hash != signed[80..112] || bootfs_hash != wire[80..112] {
        return Err("reason=bootfs_digest");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_probe_binds_all_inputs_before_handoff() {
        for (arch, arm) in [("x86_64", false), ("aarch64", true)] {
            let output = std::process::Command::new("python3")
                .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../scripts"))
                .args(["-B", "-c", "import sys, check_frm01 as f\nfor b in f.probe_files(sys.argv[1]).values(): sys.stdout.buffer.write(len(b).to_bytes(2, 'little') + b)", arch])
                .output().unwrap();
            assert!(output.status.success());
            let mut rest = output.stdout.as_slice();
            let mut files = core::array::from_fn::<_, 4, _>(|_| {
                let n = usize::from(u16::from_le_bytes(field(rest, 0).unwrap()));
                let (bytes, tail) = rest[2..].split_at(n);
                rest = tail;
                bytes.to_vec()
            });
            assert!(rest.is_empty());
            let verify = |[wire, kernel, fs, sig]: &[std::vec::Vec<u8>; 4]| {
                verify_probe_bundle(wire, arm, kernel, fs, sig)
            };
            assert_eq!(verify(&files), Ok(()));
            for (index, byte, reason) in [
                (0, 120, "reason=boot_info_digest"),
                (1, 0, "reason=kernel_digest"),
                (2, 0, "reason=bootfs_digest"),
                (3, 16, "reason=probe_signature_invalid"),
                (3, 175, "reason=probe_signature_invalid"),
            ] {
                files[index][byte] ^= 1;
                assert_eq!(verify(&files), Err(reason));
                files[index][byte] ^= 1;
            }
            for i in 0..4 {
                let original = files[i].clone();
                files[i].clear();
                assert!(verify(&files).is_err());
                files[i].resize(MAX_PROBE_BYTES + 1, 0);
                assert!(verify(&files).is_err());
                files[i] = original;
            }

            // Exercise the same reader, allocator failure and post-validation
            // faults as the signed guest, without granting execution authority.
            let output = std::process::Command::new("python3")
                .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../scripts"))
                .args(["-B", "-c", "import sys, check_frm01 as f\nfor b in f.staging_files(sys.argv[1]).values(): sys.stdout.buffer.write(len(b).to_bytes(2, 'little') + b)", arch])
                .output().unwrap();
            assert!(output.status.success());
            let mut rest = output.stdout.as_slice();
            let [wire, kernel, archive, signed, cold] = core::array::from_fn(|_| {
                let len = usize::from(u16::from_le_bytes(field(rest, 0).unwrap()));
                let (data, tail) = rest[2..].split_at(len);
                rest = tail;
                data
            });
            assert!(rest.is_empty());
            let verified = || Staging::verify(wire, arm, kernel, archive, signed, cold).unwrap();
            let selection = crate::release::Selection::probe(arm);
            for len in 0..512 {
                assert_eq!(
                    selection.verify_cold(&cold[..len], kernel, archive),
                    Err("reason=journal_framing")
                );
            }
            let mut extra = cold.to_vec();
            extra.push(0);
            assert_eq!(
                selection.verify_cold(&extra, kernel, archive),
                Err("reason=journal_framing")
            );
            assert_eq!(
                selection.verify_cold(cold, archive, kernel),
                Err("reason=journal_payload")
            );
            assert_eq!(
                selection.verify_cold(cold, kernel, &archive[1..]),
                Err("reason=journal_payload")
            );
            for at in [0, 8, 24, 32, 111, 143, 479, 480, 511] {
                let mut bad = cold.to_vec();
                bad[at] ^= 1;
                assert_eq!(
                    selection.verify_cold(&bad, kernel, archive),
                    Err("reason=journal_mac")
                );
            }
            let (stage, chain) = signed.split_at(STAGE_RECORD_BYTES);
            crate::release::check_selection_boundaries(arm, stage, chain);
            assert!(matches!(
                Staging::verify(wire, arm, kernel, archive, stage, cold),
                Err("reason=release_framing")
            ));
            for (at, reason) in [
                (240, "reason=certificate_signature"),
                (264, "reason=certificate_signature"),
                (312, "reason=certificate_signature"),
                (375, "reason=certificate_signature"),
                (376, "reason=release_signature"),
                (408, "reason=release_signature"),
                (448, "reason=release_signature"),
                (511, "reason=release_signature"),
            ] {
                let mut altered = signed.to_vec();
                altered[at] ^= 1;
                assert_eq!(
                    Staging::verify(wire, arm, kernel, archive, &altered, cold).err(),
                    Some(reason)
                );
            }
            let mut scratch = [0xa5; 4096];
            let (input, seal) = verified().prepare(&mut scratch).unwrap();
            let mut pages = fos_frame_mm::BootPages::EMPTY;
            pages.install(Some(input)).unwrap();
            assert!(pages.matches(Some(input)));
            let check = |seal: &BootSeal, pages: &fos_frame_mm::BootPages, fail_at| {
                crate::nucleus::mount_handoff(
                    seal,
                    pages,
                    &mut fos_frame_sync::AllocBudget {
                        fail_at,
                        ..fos_frame_sync::AllocBudget::unlimited()
                    },
                )
            };
            assert_eq!(check(&seal, &pages, None), Ok(()));
            assert!(check(&seal, &pages, Some(1)).is_err());
            // Replacing only the resident metadata must break the seal, even
            // if the changed byte lies immediately beyond the signed record.
            for at in [0, wire.len() - 1, wire.len()] {
                let mut changed = wire.to_vec();
                changed.push(0);
                changed[at] ^= 1;
                let replacement = fos_frame_mm::BootInput {
                    wire: &changed,
                    ..input
                };
                pages.install(Some(replacement)).unwrap();
                assert!(pages.matches(Some(replacement)));
                assert_eq!(check(&seal, &pages, None), Err("reason=boot_info_digest"));
            }
            pages.install(Some(input)).unwrap();
            assert!(Staging::verify(wire, !arm, kernel, archive, signed, cold).is_err());
            assert!(Staging::verify(wire, arm, kernel, archive, &signed[..176], cold).is_err());
            for at in [112, 144, 239] {
                let mut bad = signed.to_vec();
                bad[at] ^= 1;
                assert!(matches!(
                    Staging::verify(wire, arm, kernel, archive, &bad, cold),
                    Err("reason=probe_signature_invalid")
                ));
            }
            let mut bad = verified();
            bad.seal.staged_hash[0] ^= 1;
            assert!(matches!(
                bad.prepare(&mut [0; 4096]),
                Err("reason=kernel_stage")
            ));
            pages.kernel[4095] ^= 1;
            assert!(!pages.matches(Some(input)));
            assert_eq!(check(&seal, &pages, None), Err("reason=kernel_stage"));
            pages.kernel[4095] ^= 1;
            // Overwriting the source after copying cannot affect the protected image.
            scratch.fill(0x5a);
            assert_eq!(check(&seal, &pages, None), Ok(()));
            let mut bad = verified().seal;
            bad.root[0] ^= 1;
            assert_eq!(check(&bad, &pages, None), Err("reason=bootfs_mount"));
            for at in [0, 4096] {
                pages.archive[at] ^= 1;
                assert_eq!(check(&seal, &pages, None), Err("reason=bootfs_digest"));
                pages.archive[at] ^= 1;
            }
            pages.archive[4096] ^= 1;
            let mut bad = verified().seal;
            bad.archive_hash = fos_kernel_crypto::sha256::sha256(&pages.archive);
            assert_eq!(check(&bad, &pages, None), Err("reason=bootfs_page"));
        }
    }

    #[test]
    fn agrees_with_frm01_on_each_wire_bit() {
        const SIZE: usize = 296;
        const CASES: usize = 1 + 8 * SIZE;
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../scripts/test_frm01_e2e.py");
        let output = std::process::Command::new("python3")
            .arg("-IB")
            .arg(script)
            .arg("--probe-corpus")
            .output()
            .expect("FRM.01 Python oracle");
        assert!(output.status.success());
        let (rows, tail) = output.stdout.as_chunks::<{ SIZE + 1 }>();
        assert!(tail.is_empty());
        assert_eq!(rows.len(), 3 * CASES);
        for (layout, batch) in rows.as_chunks::<CASES>().0.iter().enumerate() {
            let arm = layout != 0;
            let seed = &batch[0][1..];
            assert_eq!(batch[0][0], 1);
            assert_eq!(word(seed, 12), Ok([4096, 4096, 16384][layout]));
            for (case, row) in batch.iter().enumerate() {
                let mut wire = [0; SIZE];
                wire.copy_from_slice(seed);
                if case > 0 {
                    let bit = case - 1;
                    wire[bit / 8] ^= 1 << (bit % 8);
                }
                assert_eq!(wire, &row[1..], "layout {layout} case {case}");
                let observed = validate_probe(&wire, arm);
                assert_eq!(
                    u8::from(observed.is_ok()),
                    row[0],
                    "layout {layout} case {case} observed {observed:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_partial_or_ambiguous_handoffs_before_use() {
        for (arm, page) in [(false, 4096u64), (true, 4096), (true, 16384)] {
            let mut wire = [0u8; 272];
            wire[..10].copy_from_slice(b"FOSBINFO\x01\0");
            wire[10] = if arm { 2 } else { 1 };
            wire[12..16].copy_from_slice(&(page as u32).to_le_bytes());
            wire[112..120].copy_from_slice(&page.to_le_bytes());
            wire[144] = 5;
            for (i, kind) in [6, 3, 4, 5, 1].into_iter().enumerate() {
                let pos = HEADER + EXTENT * i;
                let base = if kind == 1 {
                    u64::MAX - (page - 1)
                } else {
                    (1 + i as u64) * page
                };
                wire[pos..pos + 8].copy_from_slice(&base.to_le_bytes());
                wire[pos + 8..pos + 16].copy_from_slice(&page.to_le_bytes());
                wire[pos + 16] = kind;
                wire[pos + 20] = u8::from(kind == 5);
            }
            wire.copy_within(176..192, 16);
            wire.copy_within(200..216, 64);
            assert_eq!(validate_probe(&wire, arm), Ok(()));
            assert!(validate_probe(&wire, !arm).is_err());
            for n in 0..wire.len() {
                assert!(validate_probe(&wire[..n], arm).is_err());
            }
            for offset in [
                0, 8, 12, 16, 64, 136, 140, 144, 148, 168, 173, 192, 216, 244, 264,
            ] {
                let mut bad = wire;
                bad[offset] ^= 1;
                assert!(validate_probe(&bad, arm).is_err(), "offset {offset}");
            }
            let mut bad = wire;
            bad[256..264].copy_from_slice(&(2 * page).to_le_bytes());
            assert_eq!(validate_probe(&bad, arm), Err("reason=extent_overflow"));
            bad = wire;
            bad.copy_within(176..184, 248);
            assert_eq!(validate_probe(&bad, arm), Err("reason=extent_overlap"));
            bad = wire;
            bad.copy_within(176..184, 112);
            assert_eq!(validate_probe(&bad, arm), Err("reason=incomplete_boot_map"));
        }
    }
}
