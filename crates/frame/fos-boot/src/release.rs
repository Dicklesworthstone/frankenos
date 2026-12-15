//! Authenticate the selected slot independently of the ESP and the staging key.
//! This profile has no execution authority. See docs/spec/boot.md.

use crate::boot_info::{COLD_SEGMENT_BYTES, PROBE_KEY};
use fos_kernel_crypto::{
    ed25519,
    sha256::{HmacSha256, Sha256, ct_eq, sha256},
};

type Key = [u8; 32];
type Check = Result<(), &'static str>;
const BODY: usize = 72;
pub(crate) const CHAIN_BYTES: usize = 2 * (BODY + 64);

/// All fields are supplied by the loader, never by the image being checked.
#[derive(Clone, Copy)]
pub(crate) struct Selection<'a> {
    root: Key,
    channel: [u8; 8],
    now: u64,
    revoked: &'a [Key],
    isa: u32,
    slot: u32,
    generation: u64,
    floor: u64,
    selected: [u8; 32],
}

impl Selection<'static> {
    /// Fixed G0 selectors. No live trusted clock, journal or production keys.
    pub(crate) fn probe(arm: bool) -> Self {
        Self {
            root: [
                0xb9, 0xbd, 0xac, 0x56, 0xb2, 0xae, 0xcd, 0x04, 0xfe, 0x8d, 0x21, 0xe8, 0xce, 0x42,
                0x71, 0x2f, 0x19, 0x43, 0xbb, 0xe3, 0x03, 0xac, 0xa1, 0xa0, 0xc6, 0x87, 0xa1, 0x63,
                0x77, 0x21, 0x17, 0xd8,
            ],
            channel: *b"qemu-dev",
            now: 150,
            revoked: &[],
            isa: if arm { 2 } else { 1 },
            slot: 0,
            generation: 4,
            floor: 7,
            selected: if arm {
                [
                    0x1b, 0x65, 0x38, 0xd1, 0xcf, 0x9a, 0x6f, 0xea, 0x6d, 0x85, 0xae, 0xad, 0xbe,
                    0x84, 0x3e, 0x0d, 0x1c, 0x97, 0x2d, 0x3a, 0xcc, 0x0d, 0xad, 0x60, 0x8c, 0xec,
                    0x29, 0x0d, 0x15, 0x06, 0x09, 0x4f,
                ]
            } else {
                [
                    0xf5, 0x31, 0xd7, 0x49, 0x24, 0x6f, 0x68, 0x2c, 0x55, 0x1d, 0x1e, 0x07, 0x65,
                    0x5f, 0x35, 0xd1, 0x76, 0x29, 0x07, 0x5d, 0x65, 0x1c, 0x50, 0x20, 0xd4, 0x85,
                    0xcb, 0x0a, 0x9b, 0x69, 0xa8, 0x0a,
                ]
            },
        }
    }
}

impl Selection<'_> {
    /// Verify the active sector of the initial committed REL.01 journal.
    /// The fixed selector admits no trial state, even under a valid MAC.
    pub(crate) fn verify_cold(&self, raw: &[u8], kernel: &[u8], archive: &[u8]) -> Check {
        let (body, tag) = raw
            .split_first_chunk::<{ COLD_SEGMENT_BYTES - 32 }>()
            .filter(|(_, tag)| tag.len() == 32)
            .ok_or("reason=journal_framing")?;
        let key = sha256(b"frankenos public qemu journal test seed v1");
        let mut mac = HmacSha256::new(&key);
        mac.update(b"FOS-COLD-JOURNAL-V1\0");
        mac.update(body);
        if !ct_eq(&mac.finalize(), tag) {
            return Err("reason=journal_mac");
        }
        // The initial journal generation is separate from slot generation.
        // Neither the signed image nor the journal can change this selector.
        if &body[..8] != b"FOSJRNL1" || number(&body[8..16])? != 1 {
            return Err("reason=journal_generation");
        }
        if number(&body[16..24])? != self.floor || number(&body[104..112])? != self.floor {
            return Err("reason=journal_floor");
        }
        // REL.01 uses one-based slots. Initial A, Idle, candidate B,
        // previous A, then zero trial counters and no outstanding boot.
        if self.slot != 0
            || body[24..32] != [1, 0, 2, 1, 0, 0, 0, 0]
            || body[64..104].iter().chain(&body[144..]).any(|&b| b != 0)
        {
            return Err("reason=journal_state");
        }
        let mut payload = Sha256::new();
        for file in [kernel, archive] {
            let size = u32::try_from(file.len()).map_err(|_| "reason=journal_payload")?;
            payload.update(&size.to_le_bytes());
            payload.update(file);
        }
        let digest = payload.finalize();
        if digest != body[32..64] || digest != body[112..144] {
            return Err("reason=journal_payload");
        }
        Ok(())
    }

    pub(crate) fn verify(&self, slot: u32, stage: &[u8], chain: &[u8]) -> Check {
        let [(cert, root_sig), (statement, release_sig)] = records(chain)?;
        if self.root == PROBE_KEY || self.revoked.contains(&self.root) {
            return Err("reason=release_root");
        }
        ed25519::verify(&self.root, cert, root_sig).map_err(|_| "reason=certificate_signature")?;
        let (tag, rest) = cert.split_at(16);
        let (channel, rest) = rest.split_at(8);
        let (release, times) = rest.split_first_chunk::<32>().ok_or(FRAMING)?;
        if tag != b"FOS-QEMU-CERT-1\0" || channel != self.channel {
            return Err("reason=release_channel");
        }
        if release == &PROBE_KEY || release == &self.root || self.revoked.contains(release) {
            return Err("reason=release_key");
        }
        let (start, end) = times.split_at(8);
        if !(number(start)?..number(end)?).contains(&self.now) {
            return Err("reason=release_time");
        }

        // Bind the entire delegation. Reissuing the same key for another
        // channel or validity interval cannot prolong an old statement.
        let mut signed = [0; BODY * 2];
        signed[..BODY].copy_from_slice(cert);
        signed[BODY..].copy_from_slice(statement);
        ed25519::verify(release, &signed, release_sig).map_err(|_| "reason=release_signature")?;
        if !statement.starts_with(b"FOS-QEMU-SLOT-1\0")
            || statement[16..20] != self.isa.to_le_bytes()
        {
            return Err("reason=release_isa");
        }
        if slot != self.slot || statement[20..24] != slot.to_le_bytes() {
            return Err("reason=release_slot");
        }
        if number(&statement[24..32])? != self.generation {
            return Err("reason=release_generation");
        }
        if number(&statement[32..40])? < self.floor {
            return Err("reason=release_rollback");
        }
        if statement[40..] != sha256(stage) {
            return Err("reason=release_stage");
        }
        if sha256(&signed) != self.selected {
            return Err("reason=release_selection");
        }
        Ok(())
    }
}

const FRAMING: &str = "reason=release_framing";
type Record<'a> = (&'a [u8; BODY], &'a [u8; 64]);

fn records(chain: &[u8]) -> Result<[Record<'_>; 2], &'static str> {
    let (cert, rest) = chain.split_first_chunk().ok_or(FRAMING)?;
    let (root_sig, rest) = rest.split_first_chunk().ok_or(FRAMING)?;
    let (statement, rest) = rest.split_first_chunk().ok_or(FRAMING)?;
    Ok([
        (cert, root_sig),
        (statement, rest.try_into().map_err(|_| FRAMING)?),
    ])
}

fn number(bytes: &[u8]) -> Result<u64, &'static str> {
    Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| FRAMING)?))
}

#[cfg(test)]
pub(crate) fn check_selection_boundaries(arm: bool, stage: &[u8], chain: &[u8]) {
    let pinned = Selection::probe(arm);
    let [(cert, _), _] = records(chain).unwrap();
    let release: Key = cert[24..56].try_into().unwrap();
    let revoked = [release];
    let revoked_root = [pinned.root];
    let verify = |policy: Selection<'_>| policy.verify(0, stage, chain);
    for now in [100, 199] {
        assert_eq!(verify(Selection { now, ..pinned }), Ok(()));
    }
    for now in [0, 99, 200, u64::MAX] {
        assert_eq!(
            verify(Selection { now, ..pinned }),
            Err("reason=release_time")
        );
    }
    for (policy, reason) in [
        (
            Selection {
                root: PROBE_KEY,
                ..pinned
            },
            "reason=release_root",
        ),
        (
            Selection {
                root: release,
                ..pinned
            },
            "reason=certificate_signature",
        ),
        (
            Selection {
                channel: *b"unstable",
                ..pinned
            },
            "reason=release_channel",
        ),
        (
            Selection {
                revoked: &revoked_root,
                ..pinned
            },
            "reason=release_root",
        ),
        (
            Selection {
                revoked: &revoked,
                ..pinned
            },
            "reason=release_key",
        ),
        (Selection { slot: 1, ..pinned }, "reason=release_slot"),
        (
            Selection {
                generation: 5,
                ..pinned
            },
            "reason=release_generation",
        ),
        (Selection { floor: 8, ..pinned }, "reason=release_rollback"),
        (
            Selection {
                selected: [0; 32],
                ..pinned
            },
            "reason=release_selection",
        ),
    ] {
        assert_eq!(verify(policy), Err(reason));
    }
    assert_eq!(pinned.verify(1, stage, chain), Err("reason=release_slot"));
    let mut other = stage.to_vec();
    other[16] ^= 1;
    assert_eq!(pinned.verify(0, &other, chain), Err("reason=release_stage"));
    for len in 0..CHAIN_BYTES {
        assert_eq!(pinned.verify(0, stage, &chain[..len]), Err(FRAMING));
    }
    let mut extra = chain.to_vec();
    extra.push(0);
    assert_eq!(pinned.verify(0, stage, &extra), Err(FRAMING));
}
