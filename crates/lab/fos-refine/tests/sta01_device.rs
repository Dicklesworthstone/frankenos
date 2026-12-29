//! STA.01, §18.12. Replay two Witness groups from raw simulated sectors.
//! The protected device has an atomic authority sector. Its failure domain
//! is a lab input. These replay fixtures carry no native format credit.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_lab::devices::{
    BlockFaultPlan, DecodedBlock, DeviceError, FlushOutcome, SimulatedBlockDevice,
};
use fos_nucleus_region::witness::{
    CommitSlot, DurabilityClass, WitnessError, WitnessKind, WitnessRecord, WitnessStore,
    compute_mmr_full_tree,
};

const STREAM: u64 = 77;
const SECTOR: usize = 512;
const HEAD: usize = 8;
const PUBLISH: usize = 16;
const INTENT: u64 = 0x1122_3344_5566_7788;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stop {
    SharedDomain,
    ProtectionBehind,
    Interrupted,
    LostCompletion,
    Integrity,
    Device(DeviceError),
    Witness(WitnessError),
}

impl From<DeviceError> for Stop {
    fn from(err: DeviceError) -> Self {
        Self::Device(err)
    }
}

impl From<WitnessError> for Stop {
    fn from(err: WitnessError) -> Self {
        Self::Witness(err)
    }
}

#[derive(Clone)]
struct Disk {
    domain: u8,
    media: SimulatedBlockDevice,
}

impl Disk {
    fn new(domain: u8) -> Self {
        Self {
            domain,
            media: SimulatedBlockDevice::new(HEAD + 1, SECTOR, BlockFaultPlan::default()),
        }
    }

    fn read(&self, lba: usize) -> Result<DecodedBlock<'_>, Stop> {
        self.media.raw_read_verified(lba)?.ok_or(Stop::Integrity)
    }
}

fn empty() -> WitnessStore {
    WitnessStore::new_for_stream(STREAM, 42, 8, 2)
}

// Restrict the lab vocabulary to the three submitted operations. Keep the
// operation ID and input bytes on media so recovery needs no workload trace.
fn append(store: &mut WitnessStore, kind: WitnessKind, input: &[u8]) -> Result<u64, Stop> {
    let class = match kind {
        WitnessKind::Ordinary => DurabilityClass::Batched,
        WitnessKind::EffectIntent(_) | WitnessKind::EffectReceipt(_) => DurabilityClass::Sync,
        _ => return Err(Stop::Integrity),
    };
    Ok(store.append_framed(
        42,
        42,
        1,
        1,
        0,
        class,
        kind,
        input,
        true,
        &mut AllocBudget::unlimited(),
    )?)
}

fn sector(parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = parts.concat();
    // LAB.03 adds its own 28-byte envelope.
    assert!(bytes.len() <= SECTOR - 28);
    bytes.resize(SECTOR - 28, 0);
    bytes
}

fn redo(record: &WitnessRecord) -> Vec<u8> {
    let (tag, id) = match record.kind {
        WitnessKind::Ordinary => (0, 0),
        WitnessKind::EffectIntent(id) => (1, id),
        WitnessKind::EffectReceipt(id) => (2, id),
        _ => unreachable!("outside the replay vocabulary"),
    };
    sector(&[
        b"LABRED01",
        &id.to_le_bytes(),
        &[tag, record.payload_len],
        &record.payload,
        &record.seq.to_le_bytes(),
        &record.record_hash,
    ])
}

fn replay(store: &mut WitnessStore, bytes: &[u8]) -> Result<(), Stop> {
    let id = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let kind = match bytes[16] {
        0 => WitnessKind::Ordinary,
        1 => WitnessKind::EffectIntent(id),
        2 => WitnessKind::EffectReceipt(id),
        _ => return Err(Stop::Integrity),
    };
    let len = usize::from(bytes[17]);
    append(store, kind, &bytes[18..18 + len])?;
    if bytes != redo(store.records_slice().last().unwrap()) {
        return Err(Stop::Integrity);
    }
    Ok(())
}

fn proof(store: &WitnessStore) -> Vec<u8> {
    let front = store.mmr_frontier();
    assert_eq!(front.peak_count, 1);
    let mut nodes = Vec::new();
    for record in store.records_slice() {
        nodes.extend_from_slice(&record.record_hash);
    }
    sector(&[
        b"LABMMR01",
        &front.stream_id.to_le_bytes(),
        &front.leaf_count.to_le_bytes(),
        &front.frontier_hash,
        &front.mmr_root,
        &[front.peaks[0].height],
        &front.peaks[0].hash,
        &nodes,
    ])
}

fn decision(slot: &CommitSlot, previous: &[u8; 32]) -> Vec<u8> {
    sector(&[
        b"LABSLT01",
        &slot.stream_id.to_le_bytes(),
        &slot.slot_gen.to_le_bytes(),
        &slot.committed_seq.to_le_bytes(),
        &slot.head_hash,
        &slot.leaf_count.to_le_bytes(),
        &slot.mmr_root,
        &slot.frontier_hash,
        &slot.digest,
        previous,
    ])
}

fn authority(slot: &CommitSlot) -> Vec<u8> {
    sector(&[
        b"LABCUR01",
        &slot.committed_seq.to_le_bytes(),
        &slot.stream_id.to_le_bytes(),
        &slot.digest,
    ])
}

/// A new store is private until the complete independent decision and the
/// recovered proof agree. No primary, live writer or acknowledged list enters.
fn reopen(disk: &Disk) -> Result<WitnessStore, Stop> {
    let head = disk.read(HEAD)?;
    let groups = match u64::from_le_bytes(head.payload[8..16].try_into().unwrap()) {
        2 => 1,
        4 => 2,
        _ => return Err(Stop::Integrity),
    };
    let mut store = empty();
    let mut previous = (0, 0);
    for index in 0..groups {
        let first = index * 4;
        let prior = store.boot_journal();
        let batched = disk.read(first)?;
        let sync = disk.read(first + 1)?;
        let nodes = disk.read(first + 2)?;
        let seal = disk.read(first + 3)?;
        // The raw device envelopes record submission order and flush groups.
        // Never consult the writer's queue or the device's cached snapshot.
        if previous.0 >= batched.epoch
            || previous.1 >= batched.seq
            || batched.epoch != sync.epoch
            || sync.epoch != nodes.epoch
            || nodes.epoch >= seal.epoch
            || seal.epoch >= head.epoch
            || batched.seq >= sync.seq
            || sync.seq >= nodes.seq
            || nodes.seq >= seal.seq
            || seal.seq >= head.seq
        {
            return Err(Stop::Integrity);
        }
        previous = (seal.epoch, seal.seq);
        replay(&mut store, batched.payload)?;
        replay(&mut store, sync.payload)?;
        let (destination, slot) = store.prepare_commit_slot()?;
        if destination != index
            || nodes.payload != proof(&store)
            || seal.payload != decision(&slot, &prior.warm_head_hash)
            || (index + 1 == groups && head.payload != authority(&slot))
        {
            return Err(Stop::Integrity);
        }
        store.publish_commit_slot(true)?;
    }
    let report = store.recover_after_power_loss()?;
    let hashes: Vec<_> = store
        .records_slice()
        .iter()
        .map(|r| r.record_hash)
        .collect();
    let oracle = compute_mmr_full_tree(STREAM, &hashes, &mut AllocBudget::unlimited())?;
    if !report.has_mmr_root
        || report.mmr_root != oracle.mmr_root
        || report.recovered_seq != oracle.leaf_count
        || report.rolled_forward_count != 0
    {
        return Err(Stop::Integrity);
    }
    store.verify_warm_journal_anchor()?;
    store.verify_invariants()?;
    Ok(store)
}

#[derive(Default, Clone, Copy)]
struct Fault {
    /// Per disk, bits select the two records, proof, slot and current head.
    lose: [u8; 2],
    /// Send the preceding group's bytes to this protected sector, on time.
    misdirect: Option<usize>,
    /// Numbered after each write or barrier, primary first within each pair.
    cut: usize,
    drop_reply: usize,
}

/// Publish under one exclusive writer. A lost barrier reply ends the attempt.
/// An interrupted attempt must go through recovery before another submission.
fn commit(store: &mut WitnessStore, disks: &mut [Disk; 2], fault: Fault) -> Result<u64, Stop> {
    if disks[0].domain == disks[1].domain {
        return Err(Stop::SharedDomain);
    }
    let prior = store.boot_journal();
    let (index, slot) = store.prepare_commit_slot()?;
    assert_eq!(store.boot_journal(), prior);
    let seq = slot.committed_seq;
    assert_eq!(
        store.acknowledge_sync(seq),
        Err(WitnessError::PrefixNotStable)
    );
    let pair = &store.records_slice()[index * 2..][..2];
    let first = index * 4;
    let writes = [
        Some((first, redo(&pair[0]))),
        Some((first + 1, redo(&pair[1]))),
        Some((first + 2, proof(store))),
        None,
        Some((first + 3, decision(&slot, &prior.warm_head_hash))),
        None,
        Some((HEAD, authority(&slot))),
        None,
    ];
    let lost = fault.lose.map(|mask| {
        writes
            .iter()
            .flatten()
            .enumerate()
            .filter(|(bit, _)| mask & (1 << bit) != 0)
            .map(|(_, (lba, _))| *lba)
            .collect::<Vec<_>>()
    });
    for (i, write) in writes.iter().enumerate() {
        for (side, disk) in disks.iter_mut().enumerate() {
            let step = 2 * i + side + 1;
            if let Some((lba, bytes)) = write {
                if side == 1 && fault.misdirect == Some(*lba) {
                    let other = disk.read(*lba - 4)?.payload.to_vec();
                    disk.media.write_block(*lba, &other)?;
                } else {
                    disk.media.write_block(*lba, bytes)?;
                }
            } else {
                disk.media.fault_plan.drop_next_flush_completion = fault.drop_reply == step;
                if let FlushOutcome::CompletionLost { .. } =
                    disk.media.flush_losing_writes_to(&lost[side])?
                {
                    return Err(Stop::LostCompletion);
                }
            }
            if fault.cut == step {
                return Err(Stop::Interrupted);
            }
        }
    }
    let protected = reopen(&disks[1])?.boot_journal();
    if protected.warm_seq < seq {
        return Err(Stop::ProtectionBehind);
    }
    if protected.warm_seq != seq || protected.warm_head_hash != slot.head_hash {
        return Err(Stop::Integrity);
    }
    store.publish_commit_slot(true)?;
    store.acknowledge_sync(seq)?;
    Ok(seq)
}

// Reference observations are taken at submission and never passed to reopen.
// A clean but shorter history is still a lost acknowledged Sync.
fn compare(store: &WitnessStore, submitted: &[WitnessRecord]) -> Result<(), u64> {
    for record in submitted {
        if store.record_hash_at(record.seq) != Some(record.record_hash) {
            return Err(record.seq);
        }
    }
    assert_eq!(store.records_slice().len(), submitted.len());
    assert_eq!(store.head_hash(), submitted.last().unwrap().record_hash);
    let (ids, count) = store.recover_unresolved_intents().unwrap();
    if submitted.len() == 2 {
        assert_eq!(&ids[..count], &[INTENT]);
    } else {
        assert_eq!(count, 0);
    }
    Ok(())
}

fn setup() -> (WitnessStore, [Disk; 2]) {
    let mut disks = [Disk::new(7), Disk::new(9)];
    let mut store = empty();
    append(&mut store, WitnessKind::Ordinary, b"dependency").unwrap();
    append(&mut store, WitnessKind::EffectIntent(INTENT), b"send").unwrap();
    assert_eq!(commit(&mut store, &mut disks, Fault::default()), Ok(2));
    for disk in &disks {
        compare(&reopen(disk).unwrap(), store.records_slice()).unwrap();
    }
    append(&mut store, WitnessKind::Ordinary, b"receiver").unwrap();
    append(&mut store, WitnessKind::EffectReceipt(INTENT), b"done").unwrap();
    (store, disks)
}

#[test]
fn fos_im684_every_barrier_cut_recovers_the_protected_decision() {
    let mut old = 0;
    let mut new = 0;
    let mut lost = 0;
    for cut in 1..=PUBLISH {
        let (mut store, mut disks) = setup();
        let fault = Fault {
            cut,
            ..Fault::default()
        };
        assert_eq!(
            commit(&mut store, &mut disks, fault),
            Err(Stop::Interrupted)
        );
        assert!(!store.records_slice()[3].sync_acknowledged);
        assert_eq!(store.boot_journal().warm_seq, 2);
        let [_, mut protected] = disks;
        protected.media.inject_power_loss();
        let recovered = reopen(&protected).unwrap();
        // After the last independent flush the decision survives a lost reply.
        let count = if cut == PUBLISH { 4 } else { 2 };
        compare(&recovered, &store.records_slice()[..count]).unwrap();
        match recovered.boot_journal().warm_seq {
            2 => old += 1,
            4 => new += 1,
            seq => panic!("incomplete group {seq} after step {cut}"),
        }
    }
    for drop_reply in [7, 8, 11, 12, 15, 16] {
        let (mut store, mut disks) = setup();
        let fault = Fault {
            drop_reply,
            ..Fault::default()
        };
        assert_eq!(
            commit(&mut store, &mut disks, fault),
            Err(Stop::LostCompletion)
        );
        assert!(!store.records_slice()[3].sync_acknowledged);
        assert_eq!(
            store.acknowledge_sync(4),
            Err(WitnessError::PrefixNotStable)
        );
        disks[1].media.inject_power_loss();
        let recovered = reopen(&disks[1]).unwrap();
        compare(&recovered, &store.records_slice()[..2]).unwrap();
        lost += disks
            .iter()
            .map(|d| d.media.dropped_flush_epochs.len())
            .sum::<usize>();
    }
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} device-cuts {} 16 {old}-{new}-{lost}",
            old + new
        );
    }
    assert_eq!((old, new, lost), (15, 1, 6));
}

#[test]
fn fos_im684_independent_redo_recovers_all_primary_persistence_masks() {
    let mut restored = 0;
    let mut intact = 0;
    let mut missing = 0;
    let mut rolled_back = 0;
    for lose in 0..32 {
        let (mut store, mut disks) = setup();
        let fault = Fault {
            lose: [lose, 0],
            ..Fault::default()
        };
        assert_eq!(commit(&mut store, &mut disks, fault), Ok(4));
        assert!(store.records_slice()[3].sync_acknowledged);
        let [mut primary, mut protected] = disks;
        primary.media.inject_power_loss();
        protected.media.inject_power_loss();
        for bit in 0..5 {
            let lba = 4 + bit;
            let different = primary.read(lba) != protected.read(lba);
            assert_eq!(different, lose & (1 << bit) != 0, "mask {lose}, LBA {lba}");
        }
        // Seed the error of trusting the primary's plausible earlier head.
        match reopen(&primary) {
            Err(Stop::Integrity) => missing += 1,
            Err(err) => panic!("mask {lose} failed unexpectedly: {err:?}"),
            Ok(recovered) => match compare(&recovered, store.records_slice()) {
                Ok(()) => intact += 1,
                Err(3) => rolled_back += 1,
                Err(seq) => panic!("mask {lose} first lost sequence {seq}"),
            },
        }
        drop(primary);
        let recovered = reopen(&protected).unwrap();
        compare(&recovered, store.records_slice()).unwrap();
        restored += 1;
    }
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} device-masks {restored} 3 {intact}-{missing}-{rolled_back}"
        );
    }
    assert_eq!((restored, intact, missing, rolled_back), (32, 1, 15, 16));
}

#[test]
fn fos_im684_torn_and_reordered_sectors_preserve_the_last_protected_cut() {
    let (mut complete, mut committed) = setup();
    assert_eq!(
        commit(&mut complete, &mut committed, Fault::default()),
        Ok(4)
    );
    let mut restored = [0, 0];
    let mut reordered = 0;
    // Stop immediately after writing this sector and before flushing it.
    // The protected head is atomic and has no interior tear case.
    for (lba, primary_step) in [(4, 1), (5, 3), (6, 5), (7, 9), (HEAD, 13)] {
        for side in 0..=usize::from(lba != HEAD) {
            let (mut store, mut interrupted) = setup();
            let fault = Fault {
                cut: primary_step + side,
                ..Fault::default()
            };
            assert_eq!(
                commit(&mut store, &mut interrupted, fault),
                Err(Stop::Interrupted)
            );
            assert!(!store.records_slice()[3].sync_acknowledged);
            let old = interrupted[side].media.raw_sector(lba).unwrap();
            let new = committed[side].media.raw_sector(lba).unwrap();
            assert_ne!(old, new);
            for split in 1..SECTOR {
                let mut disks = interrupted.clone();
                let disk = &mut disks[side].media;
                disk.fault_plan.tear_last_unflushed_at = Some(split);
                disk.fault_plan.reorder_unflushed_writes = true;
                let torn_lbas = disk.inject_power_loss();
                let raw = disk.raw_sector(lba).unwrap();
                assert_eq!(&raw[..split], &new[..split]);
                assert_eq!(&raw[split..], &old[split..]);
                if raw == old || raw == new {
                    assert!(torn_lbas.is_empty(), "lba={lba} side={side} split={split}");
                    assert!(disk.raw_read_verified(lba).is_ok());
                } else {
                    assert_eq!(torn_lbas, [lba], "lba={lba} side={side} split={split}");
                    assert_eq!(
                        disk.raw_read_verified(lba),
                        Err(DeviceError::CorruptedBlockChecksum { lba })
                    );
                }
                // The preceding unflushed write may survive in full. Its
                // checksum succeeds but the old decision excludes it.
                if matches!(lba, 5 | 6) {
                    let older = disk.raw_read_verified(lba - 1).unwrap().unwrap();
                    assert_eq!(older, committed[side].read(lba - 1).unwrap());
                    assert!(older.epoch > disk.committed_epoch());
                    reordered += 1;
                }
                assert!(disks[1 - side].media.inject_power_loss().is_empty());
                let [primary, protected] = disks;
                drop(primary);
                let recovered = reopen(&protected).unwrap();
                compare(&recovered, &store.records_slice()[..2]).unwrap();
                restored[side] += 1;
            }
        }
    }
    let [primary, protected] = restored;
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} device-tears {} 2 {primary}-{protected}-{reordered}",
            primary + protected
        );
    }
    assert_eq!(restored, [5 * (SECTOR - 1), 4 * (SECTOR - 1)]);
    assert_eq!(reordered, 4 * (SECTOR - 1));
}

#[test]
fn fos_im684_protected_records_must_precede_their_commit() {
    let (mut store, mut disks) = setup();
    assert_eq!(commit(&mut store, &mut disks, Fault::default()), Ok(4));
    let [_, protected] = disks;
    let mut late = Vec::new();
    for lba in 0..HEAD {
        let original = protected.read(lba).unwrap();
        let mut broken = protected.clone();
        broken.media.write_block(lba, original.payload).unwrap();
        broken.media.flush().unwrap();
        broken.media.inject_power_loss();
        let rewrite = broken.read(lba).unwrap();
        assert_eq!(rewrite.payload, original.payload);
        assert!(rewrite.epoch > protected.read(HEAD).unwrap().epoch);
        if matches!(reopen(&broken), Err(Stop::Integrity)) {
            late.push(lba);
        }
    }
    assert_eq!(late, (0..HEAD).collect::<Vec<_>>());

    // A valid previous head is sufficient for recovery of the old cut.
    // It cannot authorize a new Sync, even with an intact newer primary.
    let (mut store, mut disks) = setup();
    let fault = Fault {
        lose: [0, 1 << 4],
        ..Fault::default()
    };
    let behind = commit(&mut store, &mut disks, fault);
    assert_eq!(behind, Err(Stop::ProtectionBehind));
    assert!(!store.records_slice()[3].sync_acknowledged);
    assert_eq!(
        store.acknowledge_sync(4),
        Err(WitnessError::PrefixNotStable)
    );
    let [primary, protected] = disks;
    compare(&reopen(&primary).unwrap(), store.records_slice()).unwrap();
    compare(&reopen(&protected).unwrap(), &store.records_slice()[..2]).unwrap();
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} device-order {} 4 {behind:?}-{}",
            late.len(),
            store.boot_journal().warm_seq
        );
    }
}

#[test]
fn fos_im684_missing_independence_or_proof_never_earns_recovery() {
    let (mut store, mut disks) = setup();
    disks[1].domain = disks[0].domain;
    let shared = commit(&mut store, &mut disks, Fault::default());
    assert_eq!(shared, Err(Stop::SharedDomain));
    assert!(!store.records_slice()[3].sync_acknowledged);
    disks[1].domain = 9;
    disks[1].media.fault_plan.disappear_after_writes = Some(5);
    let absent = commit(&mut store, &mut disks, Fault::default());
    assert_eq!(absent, Err(Stop::Device(DeviceError::DeviceDisappeared)));
    assert_eq!(
        store.acknowledge_sync(4),
        Err(WitnessError::PrefixNotStable)
    );
    assert_eq!(store.boot_journal().warm_seq, 2);

    let (mut store, mut disks) = setup();
    assert_eq!(commit(&mut store, &mut disks, Fault::default()), Ok(4));
    let [_, protected] = disks;
    let mut damaged = 0;
    for lba in 0..=HEAD {
        let mut broken = protected.clone();
        broken.media.fault_plan.bit_flip = Some((lba, 45, 1));
        assert_eq!(broken.media.inject_power_loss(), [lba]);
        let expected = DeviceError::CorruptedBlockChecksum { lba };
        assert_eq!(reopen(&broken).err(), Some(Stop::Device(expected)));
        damaged += 1;
    }
    // A valid device checksum at the wrong location must also fail, even
    // with the same barrier and submission order as a clean commitment.
    let mut swapped = 0;
    for to in 4..HEAD {
        let (mut store, mut disks) = setup();
        let fault = Fault {
            misdirect: Some(to),
            ..Fault::default()
        };
        assert_eq!(commit(&mut store, &mut disks, fault), Err(Stop::Integrity));
        assert!(!store.records_slice()[3].sync_acknowledged);
        let [_, mut broken] = disks;
        broken.media.inject_power_loss();
        let actual = broken.read(to).unwrap();
        let expected = protected.read(to).unwrap();
        assert_eq!((actual.seq, actual.epoch), (expected.seq, expected.epoch));
        assert_eq!(actual.payload, protected.read(to - 4).unwrap().payload);
        assert_ne!(actual.payload, expected.payload);
        assert_eq!(reopen(&broken).err(), Some(Stop::Integrity));
        swapped += 1;
    }
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} device-damage {damaged} 1 {swapped}-{shared:?}-{absent:?}"
        );
    }
    assert_eq!((damaged, swapped), (9, 4));
}
