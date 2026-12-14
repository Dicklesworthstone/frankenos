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
    use fos_kernel_crypto::{ed25519, sha256::sha256};
    const TEST_KEY: [u8; 32] = [
        0xe2, 0x68, 0x23, 0xd8, 0x8b, 0x96, 0xa2, 0xde, 0xee, 0x62, 0xc4, 0xc1, 0x42, 0x39, 0x58,
        0x40, 0x6f, 0x32, 0x4b, 0x6f, 0x9e, 0x27, 0x68, 0xa1, 0x68, 0x82, 0x6f, 0x8e, 0x83, 0xe0,
        0x71, 0x15,
    ];
    validate_probe(wire, arm)?;
    if signed.len() != 176
        || !signed.starts_with(b"FOS-G0-PROBE-V1\0")
        || !(1..=MAX_PROBE_BYTES).contains(&kernel.len())
        || !(1..=MAX_PROBE_BYTES).contains(&bootfs.len())
    {
        return Err("reason=invalid_probe_bundle");
    }
    ed25519::verify(&TEST_KEY, &signed[..112], &field(signed, 112)?)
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
