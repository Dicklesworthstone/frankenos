//! Safe composition of the existing Nucleus runtimes at the BSP boundary.
//! Neither Frame nor Nucleus needs a dependency on the other one's internals.

use crate::cold::{
    Authority, BootMode, CommittedSlot, JournalUpdate, QemuSelection, SlotPlan, VerifiedSlotSummary,
};
use crate::esp::{EspError, Fat16};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
pub use fos_frame_aarch64::vectors::{UserImage, UserTrap};
pub use fos_frame_api::mm::HeapBudget;
use fos_frame_api::mm::{
    FrameKind, FrameSource, FrameToken, KernelSlabHeap, MmError, SLAB_CLASSES, SlabHandle,
};
use fos_frame_api::trap::{
    ABI_QUERY_ID, ABI_QUERY_OFFSET, BAD_HANDLE_RESULT, CHANNEL_CREATE_ID, CHANNEL_CREATE_OFFSET,
    CHANNEL_RECEIVE_ID, CHANNEL_RECEIVE_OFFSET, CHANNEL_SEND_ID, CHANNEL_SEND_OFFSET,
    HANDLE_CLOSE_ID, HANDLE_CLOSE_OFFSET, HANDLE_DUPLICATE_ID, HANDLE_DUPLICATE_OFFSET,
    HANDLE_REPLACE_ID, HANDLE_REPLACE_OFFSET, HANDLE_REVOKE_ID, HANDLE_REVOKE_OFFSET,
    MAILBOX_READ_MASK, MAX_LOADED_IO, Personality as TrapPersonality, REGION_CLOSE_ID,
    REGION_CLOSE_OFFSET, REGION_OPEN_ID, REGION_OPEN_OFFSET, THREAD_EXIT_ID, THREAD_EXIT_OFFSET,
    THREAD_YIELD_ID, THREAD_YIELD_OFFSET,
};
pub use fos_frame_api::trap::{
    LOADED_SPANS, LOADED_WINDOW, LoadedEntry, LoadedImage, LoadedSpan, LoadedStep, LoadedStop,
    LoadedWindow, PageAccess, UserEntry, UserStep, UserStop,
};
pub use fos_frame_mm::{BootPages, HEAP_BYTES as HEAP_SIZE, HEAP_PAGES};
use fos_frame_pci::{Arp, Console, Device, Disk, Nic, SECTOR};
use fos_frame_sync::{AllocBudget, NoopYield};
use fos_nucleus_object::{
    CreateOptions, HandleValue, ObjectError, ObjectKind, RegionId, RegionPhase, Rights, TableId,
    TransferSpec,
};
use fos_nucleus_region::atlas::{
    AtlasError, AtlasLogRecord, AtlasRecordKind, AtlasReplica, CallerScope,
    SUPPORTED_SCHEMA_VERSION, StatementKind,
};
use fos_nucleus_region::block_ring::{
    self, BlockBackend, BlockDeviceRuntime, BlockError, BlockOp, BlockSqe, BlockStatus,
    GptPartitionSpec, IoPriority, SQE_FLAG_FUA, VOL_RIGHT_FLUSH, VOL_RIGHT_READ, VOL_RIGHT_WRITE,
};
use fos_nucleus_region::bootfs::{BOOTFS_PAGE_SIZE, BootfsArchive, SealedBootfsObject};
use fos_nucleus_region::channel::{
    ChannelError, EndpointRef, IpcRuntime, ThreadConfig, ThreadId as ChanThreadId,
};
use fos_nucleus_region::cx::{LabelSet, PrincipalRef};
pub use fos_nucleus_region::elf_loader::TargetIsa;
use fos_nucleus_region::elf_loader::{self, LoaderResourceLedger, PF_W, PF_X};
use fos_nucleus_region::evidence::{AuditKind, EvidenceError, EvidenceRuntime};
use fos_nucleus_region::gateway::{
    AbiErr, AbiOutcome, GatewayDispatcher, GatewayMapping, HandleOperation, NATIVE_ABI_VERSION,
    NATIVE_CALL_TABLE, Personality, ProcessSpace, TrapDisposition, TrapRequest, decode_handle,
    encode_handle,
};
use fos_nucleus_region::init_supervisor::{
    AuditEventKind, AuditPool, InitError, InitSupervisor, RestartPolicy, SerialAuditLine,
    ServiceLifecycle, ServiceManifest,
};
use fos_nucleus_region::labels::{
    CAT_PUBLIC, CAT_SECRET_CRED, Clearance, InfoLabel, Integrity, LabelPolicyEngine, SinkPolicy,
    TAINT_NET_RAW, TAINT_NONE,
};
use fos_nucleus_region::mcp_gateway::{
    CAP_ADMIN_SHUTDOWN, CAP_ATLAS_QUERY, CAP_MAIL_SEND, CAP_SESSION_READ, McpCallRequest,
    McpGateway, McpResponse, NativeErrorCode, ProtocolErrorCode, ToolDef, ToolTier,
};
use fos_nucleus_region::net_proto::{
    ArpPacket, DnsARecord, ETHERTYPE_ARP, EthHeader, L2LinkConfig, NeighborTable, NetError,
    TcpAcceptedState, decode_arp, decode_eth, dns_l2_resolve_a, encode_arp, encode_eth,
    http_get_l2, tcp_l2_accept_request, tcp_l2_request_response, tcp_l2_send_reply_and_close,
    udp_l2_request_response,
};
use fos_nucleus_region::seccomp_landlock::{
    SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW, SECCOMP_RET_DATA, SECCOMP_RET_ERRNO,
    SECCOMP_RET_LOG, SeccompData, SockFilter, VerifiedBpfProgram, compose_seccomp_actions,
};
use fos_nucleus_region::sessiond::{JournalEventKind, SessionError, SessionRuntime};
use fos_nucleus_region::virtio_pci;
use fos_nucleus_region::virtio_ring_io::{
    self, MAX_FRAME, NetFrames, ProbeError, ProbeFrames, VirtioBlkBackend,
};
use fos_nucleus_region::warden::{
    DecisionContext, EffectClass, EffectCommitment, EffectFamily, EffectIdentity, EffectProposal,
    ExecutionProvenance, IndependentReceiver, MediationPosture, ResolvedTarget, RetryResolution,
    StandingGrant, WardenEngine, WardenError,
};
use fos_nucleus_region::{
    Budget, CancelKind, ProcessAccess, ROOT_REGION, RegionClosedEvent, RegionError, RegionOp,
    RegionOutcome, RegionReply, RegionRuntime,
};
use fos_nucleus_sched::port::{PortPacket, Signals, TriggerMode};
use fos_nucleus_sched::timer::PeriodicTimer;
use fos_nucleus_sched::{
    BudgetMode, CpuTopology, DEFAULT_TIMESLICE_NS, DispatchAction, ExhaustionPolicy, LaneKind,
    SchedError, Scheduler, ThreadSpec, ThreadState,
};

const PAGE: usize = fos_frame_mm::PAGE as usize;
const _: () = assert!(HEAP_PAGES == u64::BITS as usize);

/// Polls of the used ring per request before the boot read of the claimed
/// disk is abandoned.
pub const DISK_POLLS: u32 = 50_000_000;

/// A lent function as Nucleus's register and ring-memory interfaces. A
/// refused access reads as all ones or zeros and is remembered.
struct Borrowed<'d, D: ?Sized> {
    device: core::cell::RefCell<&'d mut D>,
    refused: core::cell::Cell<bool>,
}

impl<'d, D: Device + ?Sized> Borrowed<'d, D> {
    fn new(device: &'d mut D) -> Self {
        Self {
            device: core::cell::RefCell::new(device),
            refused: core::cell::Cell::new(false),
        }
    }

    fn check<T>(&self, got: Option<T>, refused: T) -> T {
        got.unwrap_or_else(|| {
            self.refused.set(true);
            refused
        })
    }
}

impl<D: Device + ?Sized> virtio_pci::Regs for &Borrowed<'_, D> {
    fn read(&mut self, pa: u64, width: virtio_pci::Width) -> u32 {
        let got = self.device.borrow_mut().read(pa, width as u8);
        self.check(got, u32::MAX)
    }

    fn write(&mut self, pa: u64, width: virtio_pci::Width, value: u32) {
        let got = self.device.borrow_mut().write(pa, width as u8, value);
        self.check(got, ());
    }

    fn wait_interrupt(&mut self) -> Option<u64> {
        self.device.borrow_mut().wait_interrupt()
    }
}

impl<D: Device + ?Sized> virtio_ring_io::RingMemory for &Borrowed<'_, D> {
    fn write(&mut self, pa: u64, bytes: &[u8]) {
        let got = self.device.borrow_mut().page_write(pa, bytes);
        self.check(got, ());
    }

    fn read(&mut self, pa: u64, out: &mut [u8]) {
        let got = self.device.borrow_mut().page_read(pa, out);
        self.check(got, ());
    }

    fn store_u16_release(&mut self, pa: u64, value: u16) {
        let got = self.device.borrow_mut().store_u16_release(pa, value);
        self.check(got, ());
    }

    fn load_u16_acquire(&mut self, pa: u64) -> u16 {
        let got = self.device.borrow_mut().load_u16_acquire(pa);
        self.check(got, 0)
    }
}

/// The claimed function's virtio layout from its configuration bytes and
/// BARs, and whether every window it names is mapped.
fn claimed_layout(claim: &fos_frame_pci::Claim) -> Option<(virtio_pci::Layout, bool)> {
    let bars = claim.bars.map(|bar| {
        bar.map(|b| virtio_pci::Bar {
            base: b.base,
            len: b.len,
            memory: b.memory,
        })
    });
    let layout = virtio_pci::parse(&claim.config, &bars).ok()?;
    let windows = [
        Some(layout.common),
        Some(layout.notify),
        Some(layout.isr),
        layout.device,
    ];
    let reached = windows.iter().flatten().all(|w| claim.reaches(w.pa, w.len));
    Some((layout, reached))
}

/// Why the probe read refused or failed, as the `FOS_PCI:read` line says.
const fn probe_reason(e: ProbeError) -> &'static str {
    match e {
        ProbeError::Timeout => "probe_timeout",
        ProbeError::NoInterrupt => "probe_no_interrupt",
        ProbeError::Transport(_) => "probe_transport",
        ProbeError::Ring(_) => "probe_ring",
        ProbeError::BlockStatus(_) => "probe_status",
        ProbeError::Beyond { .. } => "probe_beyond",
        ProbeError::FramesPoisoned => "probe_poisoned",
        ProbeError::BadFrame => "probe_bad_frame",
        ProbeError::WrongDevice(_)
        | ProbeError::Request(_)
        | ProbeError::Unaligned(_)
        | ProbeError::SharedFrame(_)
        | ProbeError::ReadOnly => "probe_refused",
    }
}

/// The EFI System Partition type GUID as GPT stores it.
pub const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// A backend lent to `blockd` by reference, so its owner can inspect it
/// once `blockd` is done.
struct ByRef<'a, B>(&'a mut B);

impl<B: BlockBackend<SECTOR>> BlockBackend<SECTOR> for ByRef<'_, B> {
    fn blocks(&self) -> u64 {
        self.0.blocks()
    }

    fn read_blocks(&mut self, abs_lba: u64, dst: &mut [[u8; SECTOR]]) -> Result<(), BlockStatus> {
        self.0.read_blocks(abs_lba, dst)
    }

    fn write_blocks(&mut self, abs_lba: u64, src: &[[u8; SECTOR]]) -> Result<(), BlockStatus> {
        self.0.write_blocks(abs_lba, src)
    }
}

/// FrankenOS's general data partition type, as `fos-image` writes it (§21.3).
pub const DATA_TYPE: [u8; 16] = [
    0x07, 0x4f, 0x53, 0x46, 0x10, 0x21, 0x40, 0x07, 0x80, 0x07, 0x46, 0x52, 0x41, 0x4e, 0x4b, 0x07,
];

/// The block the boot path writes first on the data partition: this magic,
/// the FNV-1a of the ESP's first block (little-endian), then zeros. A fresh
/// ESP block makes a fresh record.
pub const DATA_MAGIC: [u8; 16] = *b"FOS-DATA-PROBE1\0";

/// The record [`write_boot_data`] writes after reading `esp_block`.
pub fn data_record(esp_block: &[u8; SECTOR]) -> [u8; SECTOR] {
    let mut record = [0; SECTOR];
    record[..16].copy_from_slice(&DATA_MAGIC);
    record[16..24].copy_from_slice(&fos_frame_pci::fnv1a64(esp_block).to_le_bytes());
    record
}

/// Find FrankenOS's data partition on `backend` with `blockd`'s GPT reader
/// and write `record` as its first block through a `blockd` volume that may
/// read, write and flush it, and nothing else. The write is forced to media
/// (FUA) with its persistence held back, so neither its completion nor a
/// volume flush may complete until `blockd` confirms it on the device; then
/// the block must read back as written, and a write one block past the volume
/// must complete `OutOfRange`. A device that offers only reading is named
/// (`data_read_only`). Returns the partition's first block and its length, or
/// `None` when the disk has no data partition.
pub fn write_boot_data<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    record: &[u8; SECTOR],
    budget: &mut AllocBudget,
) -> Result<Option<(u64, u64)>, &'static str> {
    let parts = block_ring::read_gpt(backend, budget).map_err(|e| match e {
        BlockError::Backend(_) => "data_device",
        _ => "data_gpt",
    })?;
    write_data_partition(backend, parts.as_slice(), record, budget)
}

fn write_data_partition<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    parts: &[GptPartitionSpec],
    record: &[u8; SECTOR],
    budget: &mut AllocBudget,
) -> Result<Option<(u64, u64)>, &'static str> {
    let Some(data) = parts.iter().find(|p| p.type_guid == DATA_TYPE) else {
        return Ok(None);
    };
    let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
        .map_err(|_| "data_runtime")?;
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    let volume = blockd
        .mint_or_replace_volume(
            0,
            data.first_lba,
            data.block_count(),
            rights,
            Some(1),
            budget,
        )
        .map_err(|_| "data_mint")?;
    let sqe = |op, flags, lba, user_data| BlockSqe {
        op,
        flags,
        priority: IoPriority::Normal,
        volume_slot: volume.slot_index,
        volume_gen: volume.volume_gen,
        lba,
        blocks: 1,
        region_id: 0,
        trace_id: 0,
        user_data,
    };
    let write = blockd
        .submit_write_block(
            0,
            sqe(BlockOp::Write, SQE_FLAG_FUA, 0, 1),
            *record,
            true,
            false,
            budget,
        )
        .map_err(|_| "data_write")?;
    let (Some(transfer), None) = write else {
        return Err("data_write");
    };
    blockd
        .submit_flush(0, sqe(BlockOp::Flush, 0, 0, 2), budget)
        .map_err(|_| "data_flush")?;
    blockd
        .confirm_shard_persistence(transfer, budget)
        .map_err(|e| match e {
            BlockError::Backend(BlockStatus::Denied) => "data_read_only",
            _ => "data_device",
        })?;
    // Only now, with the block on the device, may the write and then the
    // flush complete; a flush completed early would come first.
    let completed = blockd
        .completions()
        .iter()
        .map(|c| (c.user_data, c.status, c.bytes_transferred));
    if !completed.eq([(1, BlockStatus::Ok, SECTOR as u32), (2, BlockStatus::Ok, 0)]) {
        return Err("data_flush");
    }
    let mut back = [0; SECTOR];
    let readback = blockd
        .submit_read(0, sqe(BlockOp::Read, 0, 0, 3), &mut back, budget)
        .map_err(|_| "data_readback")?;
    if (readback.status, readback.bytes_transferred) != (BlockStatus::Ok, SECTOR as u32)
        || back != *record
    {
        return Err("data_readback");
    }
    let (_, beyond) = blockd
        .submit_write_block(
            0,
            sqe(BlockOp::Write, 0, volume.block_count, 4),
            [0; SECTOR],
            false,
            false,
            budget,
        )
        .map_err(|_| "data_beyond")?;
    if beyond.map(|c| c.status) != Some(BlockStatus::OutOfRange) {
        return Err("data_beyond");
    }
    Ok(Some((data.first_lba, data.block_count())))
}

/// Where the loader's bootfs lies on the EFI System Partition.
pub const BOOTFS_PATH: [[u8; 11]; 3] = [*b"EFI        ", *b"FOS        ", *b"BOOTFS  BIN"];

/// What the boot path read on its EFI System Partition: the partition's first
/// block and length in blocks, the bytes of its first block and, when a sealed
/// file was given, the volume block where its first page was reread.
pub type BootVolume = (u64, u64, [u8; SECTOR], Option<u64>);

/// The data partition the boot path wrote: its first block, its length in
/// blocks, and the record written as its first block.
pub type DataVolume = (u64, u64, [u8; SECTOR]);
type DataWrite = Result<Option<DataVolume>, &'static str>;

const fn reread_reason(e: EspError) -> &'static str {
    match e {
        EspError::Layout => "reread_layout",
        EspError::Missing => "reread_missing",
        EspError::Chain => "reread_chain",
        EspError::Read => "reread_read",
    }
}

/// Find the EFI System Partition on `backend` with `blockd`'s GPT reader and
/// read its first block through a read-only `blockd` volume. One block past
/// the volume must complete `OutOfRange`, and a write `Denied`; `blockd`
/// refuses both before the backend sees them.
///
/// Given a bootfs archive mounted from the loader's copy and a file opened in
/// it, find the archive on the volume as `BOOTFS_PATH` and reread every page
/// of the file from there: the archive must refuse any page whose hash differs
/// from the sealed one.
pub fn read_boot_volume<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    bootfs: Option<(&mut BootfsArchive, SealedBootfsObject)>,
    budget: &mut AllocBudget,
) -> Result<BootVolume, &'static str> {
    let parts = block_ring::read_gpt(backend, budget).map_err(volume_error)?;
    read_esp(backend, parts.as_slice(), bootfs, budget)
}

fn volume_error(error: BlockError) -> &'static str {
    match error {
        BlockError::Backend(_) => "volume_device",
        _ => "volume_gpt",
    }
}

fn read_esp<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    parts: &[GptPartitionSpec],
    bootfs: Option<(&mut BootfsArchive, SealedBootfsObject)>,
    budget: &mut AllocBudget,
) -> Result<BootVolume, &'static str> {
    let esp = parts
        .iter()
        .find(|p| p.type_guid == ESP_TYPE)
        .copied()
        .ok_or("volume_no_esp")?;
    let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
        .map_err(|_| "volume_runtime")?;
    let volume = blockd
        .mint_or_replace_volume(
            0,
            esp.first_lba,
            esp.block_count(),
            VOL_RIGHT_READ,
            None,
            budget,
        )
        .map_err(|_| "volume_mint")?;
    let sqe = |op, lba, user_data| BlockSqe {
        op,
        flags: 0,
        priority: IoPriority::Normal,
        volume_slot: volume.slot_index,
        volume_gen: volume.volume_gen,
        lba,
        blocks: 1,
        region_id: 0,
        trace_id: 0,
        user_data,
    };
    let mut first = [0; SECTOR];
    let read = blockd
        .submit_read(0, sqe(BlockOp::Read, 0, 1), &mut first, budget)
        .map_err(|_| "volume_read")?;
    if (read.status, read.bytes_transferred) != (BlockStatus::Ok, SECTOR as u32) {
        return Err("volume_read");
    }
    let mut past = [0; SECTOR];
    let beyond = blockd
        .submit_read(
            0,
            sqe(BlockOp::Read, volume.block_count, 2),
            &mut past,
            budget,
        )
        .map_err(|_| "volume_beyond")?;
    if beyond.status != BlockStatus::OutOfRange {
        return Err("volume_beyond");
    }
    let (_, write) = blockd
        .submit_write_block(
            0,
            sqe(BlockOp::Write, 0, 3),
            [0; SECTOR],
            false,
            false,
            budget,
        )
        .map_err(|_| "volume_write")?;
    if write.map(|c| c.status) != Some(BlockStatus::Denied) {
        return Err("volume_write");
    }
    let Some((archive, file)) = bootfs else {
        return Ok((esp.first_lba, esp.block_count(), first, None));
    };
    let mut read_sector = |lba, out: &mut [u8; SECTOR], budget: &mut AllocBudget| match blockd
        .submit_read(0, sqe(BlockOp::Read, lba, 4), out, budget)
    {
        Ok(c) if (c.status, c.bytes_transferred) == (BlockStatus::Ok, SECTOR as u32) => Ok(()),
        _ => Err(EspError::Read),
    };
    let fat = Fat16::parse(&first, volume.block_count).map_err(reread_reason)?;
    let entry = fat
        .find(&BOOTFS_PATH, &mut |lba, out| read_sector(lba, out, budget))
        .map_err(reread_reason)?;
    if u64::from(entry.size) != archive.total_size() {
        return Err("reread_size");
    }
    let mut at = None;
    for index in 0..file.page_count {
        let offset = file
            .body_offset
            .checked_add(u64::from(index) * BOOTFS_PAGE_SIZE as u64)
            .ok_or("reread_size")?;
        let offset = u32::try_from(offset).map_err(|_| "reread_size")?;
        let mut blocks = [0; BOOTFS_PAGE_SIZE / SECTOR];
        let mut read = |lba, out: &mut [u8; SECTOR]| read_sector(lba, out, budget);
        fat.blocks(entry, offset, &mut blocks, &mut read)
            .map_err(reread_reason)?;
        let mut page = [0; BOOTFS_PAGE_SIZE];
        for (bytes, block) in page.as_chunks_mut::<SECTOR>().0.iter_mut().zip(blocks) {
            read(block, bytes).map_err(reread_reason)?;
        }
        archive
            .verify_and_fault_page(&file, index, &page, budget)
            .map_err(|_| "reread_hash")?;
        at = at.or(Some(blocks[0]));
    }
    Ok((
        esp.first_lba,
        esp.block_count(),
        first,
        Some(at.ok_or("reread_size")?),
    ))
}

/// A fresh REL.01 installation has fixed-size raw areas. Read each through
/// a read-only volume and require completion of the entire request.
fn read_raw<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    part: GptPartitionSpec,
    blocks: u32,
    budget: &mut AllocBudget,
) -> Result<Vec<u8>, &'static str> {
    let mut service = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
        .map_err(|_| "raw_runtime")?;
    let volume = service
        .mint_or_replace_volume(
            0,
            part.first_lba,
            part.block_count(),
            VOL_RIGHT_READ,
            None,
            budget,
        )
        .map_err(|_| "raw_volume")?;
    let sqe = BlockSqe {
        op: BlockOp::Read,
        flags: 0,
        priority: IoPriority::Normal,
        volume_slot: volume.slot_index,
        volume_gen: volume.volume_gen,
        lba: 0,
        blocks,
        region_id: 0,
        trace_id: 0,
        user_data: 1,
    };
    let len = blocks as usize * SECTOR;
    budget.charge().map_err(|_| "raw_budget")?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| "raw_budget")?;
    bytes.resize(len, 0);
    let read = service
        .submit_read(0, sqe, &mut bytes, budget)
        .map_err(|_| "raw_read")?;
    if read.status != BlockStatus::Ok || read.bytes_transferred as usize != len {
        return Err("raw_read");
    }
    Ok(bytes)
}

/// Durably write one authenticated 512-byte `FOSJRNL1` sector into the
/// alternating segment of `COLD-JOURNAL` using FUA + Flush + exact readback
/// before any trial or rollback control transfer (`FOS-INV-26`).
#[inline(never)]
fn write_raw_journal_sector<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    journal_part: GptPartitionSpec,
    update: &JournalUpdate,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    if !update.segment_offset.is_multiple_of(SECTOR) {
        return Err("raw_journal_write");
    }
    let lba = (update.segment_offset / SECTOR) as u64;
    let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
        .map_err(|_| "raw_journal_write")?;
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    let volume = blockd
        .mint_or_replace_volume(
            0,
            journal_part.first_lba,
            journal_part.block_count(),
            rights,
            Some(1),
            budget,
        )
        .map_err(|_| "raw_journal_write")?;
    let sqe = |op, flags, user_data| BlockSqe {
        op,
        flags,
        priority: IoPriority::Normal,
        volume_slot: volume.slot_index,
        volume_gen: volume.volume_gen,
        lba,
        blocks: 1,
        region_id: 0,
        trace_id: 0,
        user_data,
    };
    let write = blockd
        .submit_write_block(
            0,
            sqe(BlockOp::Write, SQE_FLAG_FUA, 1),
            update.sector,
            true,
            false,
            budget,
        )
        .map_err(|_| "raw_journal_write")?;
    let (Some(transfer), None) = write else {
        return Err("raw_journal_write");
    };
    blockd
        .submit_flush(0, sqe(BlockOp::Flush, 0, 2), budget)
        .map_err(|_| "raw_journal_write")?;
    blockd
        .confirm_shard_persistence(transfer, budget)
        .map_err(|_| "raw_journal_write")?;
    let completed = blockd
        .completions()
        .iter()
        .map(|c| (c.user_data, c.status, c.bytes_transferred));
    if !completed.eq([(1, BlockStatus::Ok, SECTOR as u32), (2, BlockStatus::Ok, 0)]) {
        return Err("raw_journal_write");
    }
    let mut back = [0u8; SECTOR];
    let readback = blockd
        .submit_read(0, sqe(BlockOp::Read, 0, 3), &mut back, budget)
        .map_err(|_| "raw_journal_write")?;
    if (readback.status, readback.bytes_transferred) != (BlockStatus::Ok, SECTOR as u32)
        || back != update.sector
    {
        return Err("raw_journal_write");
    }
    Ok(())
}

/// The most pages `/sbin/init` may take from the sealed bootfs: the image
/// builder's own bound (`MAX_INIT_BYTES`).
pub const SEALED_INIT_PAGES: u32 = 4;

/// `/sbin/init` from the verified raw slot's bootfs, read only under
/// [`Authority::Execute`](crate::cold::Authority::Execute): every page
/// checked against the sealed root, the whole file and nothing past it.
pub type SealedInit = Option<Vec<u8>>;

fn map_cold_error(e: &'static str) -> &'static str {
    match e {
        "reason=journal_mac" => "raw_mac",
        "reason=journal_selector" => "raw_selector",
        "slot_signature" => "raw_signature",
        "slot_digest" => "raw_digest",
        _ => "raw_selection",
    }
}

#[inline(never)]
fn read_os_release_from_bootfs(
    archive: &mut BootfsArchive,
    bootfs: &[u8],
    capture: bool,
    budget: &mut AllocBudget,
) -> Result<Option<Vec<u8>>, &'static str> {
    use fos_nucleus_region::bootfs::MODE_READ;

    let file = archive
        .open_sealed("/etc/os-release", budget)
        .map_err(|_| "raw_file")?;
    if file.mode != MODE_READ || file.page_count != 1 {
        return Err("raw_file");
    }
    let page = archive
        .fault_page_from_image(&file, 0, bootfs, budget)
        .map_err(|_| "raw_page")?;
    if !page.starts_with(b"NAME=FrankenOS\nID=frankenos\n") {
        return Err("raw_contents");
    }
    if !capture {
        return Ok(None);
    }
    let len = usize::try_from(file.body_len)
        .map_err(|_| "raw_file")?
        .min(MAX_LOADED_IO);
    let mut out = Vec::new();
    budget.charge().map_err(|_| "raw_budget")?;
    out.try_reserve_exact(len).map_err(|_| "raw_budget")?;
    out.extend_from_slice(page.get(..len).ok_or("raw_file")?);
    Ok(Some(out))
}

#[inline(never)]
fn read_init_from_bootfs(
    archive: &mut BootfsArchive,
    bootfs: &[u8],
    budget: &mut AllocBudget,
) -> Result<Vec<u8>, &'static str> {
    use fos_nucleus_region::bootfs::{MODE_EXEC, MODE_READ};

    let init = archive
        .open_sealed("/sbin/init", budget)
        .map_err(|_| "raw_init")?;
    let len = usize::try_from(init.body_len).map_err(|_| "raw_init")?;
    if init.mode != MODE_READ | MODE_EXEC
        || init.page_count == 0
        || init.page_count > SEALED_INIT_PAGES
        || len > init.page_count as usize * BOOTFS_PAGE_SIZE
    {
        return Err("raw_init");
    }
    budget.charge().map_err(|_| "raw_budget")?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(init.page_count as usize * BOOTFS_PAGE_SIZE)
        .map_err(|_| "raw_budget")?;
    for index in 0..init.page_count {
        let page = archive
            .fault_page_from_image(&init, index, bootfs, budget)
            .map_err(|_| "raw_init")?;
        bytes.extend_from_slice(&page);
    }
    bytes.truncate(len);
    Ok(bytes)
}

#[inline(never)]
fn verify_slot_bootfs_and_init(
    selected: CommittedSlot<'_>,
    authority: crate::cold::Authority,
    budget: &mut AllocBudget,
) -> Result<(SealedInit, Option<Vec<u8>>), &'static str> {
    use crate::cold::Authority;

    let sidecar = selected.sidecar;
    if !sidecar.starts_with(b"FOSSIDE2\x02\0\0\0") {
        return Err("raw_sidecar");
    }
    let root = sidecar
        .get(184..216)
        .and_then(|s| s.try_into().ok())
        .ok_or("raw_sidecar")?;
    let mut archive =
        BootfsArchive::mount(selected.bootfs, Some(root), budget).map_err(|_| "raw_bootfs")?;
    archive.verify_wx_audit().map_err(|_| "raw_permissions")?;
    let capture = authority == Authority::Execute;
    let os_release = read_os_release_from_bootfs(&mut archive, selected.bootfs, capture, budget)?;
    // Without the dev root's grant nothing more is read from this bootfs.
    if !capture {
        return Ok((None, None));
    }
    let init = read_init_from_bootfs(&mut archive, selected.bootfs, budget)?;
    Ok((Some(init), os_release))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn read_and_verify_ab_slot<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    parts: &[GptPartitionSpec],
    selection: &QemuSelection,
    slot: u8,
    is_candidate: bool,
    expected_digest: &[u8; 32],
    min_rollback: u64,
    budget: &mut AllocBudget,
) -> Result<(SealedInit, Option<Vec<u8>>), &'static str> {
    let slot_bytes = read_raw(backend, slot_partition(parts, slot)?, 256, budget)?;
    let selected = selection
        .verify_ab_slot(
            &slot_bytes,
            slot,
            is_candidate,
            expected_digest,
            min_rollback,
        )
        .map_err(map_cold_error)?;
    verify_slot_bootfs_and_init(selected, selection.authority(), budget)
}

fn slot_partition(parts: &[GptPartitionSpec], slot: u8) -> Result<GptPartitionSpec, &'static str> {
    match slot {
        1 => Ok(parts[2]),
        2 => Ok(parts[3]),
        _ => Err("raw_selection"),
    }
}

/// Persisted trial debit metadata retained on the heap during an active
/// `Authority::Execute` A/B trial boot so userspace can commit or credit the
/// boot via `SLOT:COMMIT` without re-reading the journal partition.
pub struct TrialCommitContext {
    pub journal_part: GptPartitionSpec,
    pub debit_sector: Vec<u8>,
}

/// Complete boot-disk read result, including the optional verified Data
/// partition extent and active A/B trial commit context for [`NativeLoadedIo`].
pub struct BootDiskContext {
    pub capacity: u64,
    pub sector0: [u8; SECTOR],
    pub init: SealedInit,
    pub slot: Option<VerifiedSlotSummary>,
    pub os_release: Option<Vec<u8>>,
    pub data_partition: Option<(u64, u64)>,
    pub trial_commit: Option<TrialCommitContext>,
}

type RawSlotCheck = (
    VerifiedSlotSummary,
    SealedInit,
    Option<Vec<u8>>,
    Option<TrialCommitContext>,
);

#[inline(never)]
fn check_raw_slot<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    parts: &[GptPartitionSpec],
    selection: &QemuSelection,
    permit_write: &mut impl FnMut(&B) -> Result<(), &'static str>,
    budget: &mut AllocBudget,
) -> Result<RawSlotCheck, &'static str> {
    use fos_kernel_crypto::sha256::Sha256;

    let mut map = Sha256::new();
    map.update(&backend.blocks().to_le_bytes());
    for (index, p) in parts.iter().enumerate() {
        if usize::from(p.slot_index) != index {
            return Err("raw_map");
        }
        map.update(&p.type_guid);
        map.update(&p.unique_guid);
        map.update(&p.first_lba.to_le_bytes());
        map.update(&p.last_lba.to_le_bytes());
    }
    if parts.len() != 10
        || map.finalize() != selection.partition_map
        || parts[2].block_count() != 256
        || parts[3].block_count() != 256
        || parts[4].block_count() != 32
        || parts[9].type_guid != DATA_TYPE
    {
        return Err("raw_map");
    }
    let journal = read_raw(backend, parts[4], 17, budget)?;
    if !selection.is_ab() {
        let slot = read_raw(backend, parts[2], 256, budget)?;
        let selected = selection
            .verify_fresh(&journal, &slot)
            .map_err(map_cold_error)?;
        let (init, os_release) =
            verify_slot_bootfs_and_init(selected, selection.authority(), budget)?;
        return Ok((
            VerifiedSlotSummary {
                slot: 1,
                generation: 1,
                mode: BootMode::Committed,
                ab_mode: false,
            },
            init,
            os_release,
            None,
        ));
    }

    let plan = selection.plan_ab(&journal).map_err(map_cold_error)?;
    drop(journal);
    match plan {
        SlotPlan::Committed {
            slot,
            generation,
            anti_rollback_floor,
            committed_digest,
        } => {
            let (init, os_release) = read_and_verify_ab_slot(
                backend,
                parts,
                selection,
                slot,
                false,
                &committed_digest,
                anti_rollback_floor,
                budget,
            )?;
            Ok((
                VerifiedSlotSummary {
                    slot,
                    generation,
                    mode: BootMode::Committed,
                    ab_mode: true,
                },
                init,
                os_release,
                None,
            ))
        }
        SlotPlan::Trial {
            candidate_slot,
            candidate_digest,
            candidate_rollback,
            previous_slot,
            previous_digest,
            trial_id,
            anti_rollback_floor,
            remaining_after_debit,
            debit_write,
            rollback_write,
        } => {
            if !selection.has_candidate_envelope() {
                return Err("raw_selection");
            }
            let min_rb = candidate_rollback.max(anti_rollback_floor);
            match read_and_verify_ab_slot(
                backend,
                parts,
                selection,
                candidate_slot,
                true,
                &candidate_digest,
                min_rb,
                budget,
            ) {
                Ok((init, os_release)) => {
                    permit_write(backend).map_err(|_| "raw_journal_write")?;
                    write_raw_journal_sector(backend, parts[4], &debit_write, budget)?;
                    let trial_commit = if selection.authority() == Authority::Execute {
                        budget.charge().map_err(|_| "raw_budget")?;
                        let mut debit_sector = Vec::new();
                        debit_sector
                            .try_reserve_exact(debit_write.sector.len())
                            .map_err(|_| "raw_budget")?;
                        debit_sector.extend_from_slice(&debit_write.sector);
                        Some(TrialCommitContext {
                            journal_part: parts[4],
                            debit_sector,
                        })
                    } else {
                        None
                    };
                    return Ok((
                        VerifiedSlotSummary {
                            slot: candidate_slot,
                            generation: debit_write.generation,
                            mode: BootMode::Trial {
                                trial_id,
                                remaining_attempts: remaining_after_debit,
                            },
                            ab_mode: true,
                        },
                        init,
                        os_release,
                        trial_commit,
                    ));
                }
                Err("raw_budget") => return Err("raw_budget"),
                Err(_) => {}
            }
            // Candidate failed verification: its 128 KiB buffer is already dropped.
            // Verify the committed fallback slot BEFORE persisting the rollback sector.
            let (prev_init, prev_os_release) = read_and_verify_ab_slot(
                backend,
                parts,
                selection,
                previous_slot,
                false,
                &previous_digest,
                anti_rollback_floor,
                budget,
            )?;
            permit_write(backend).map_err(|_| "raw_journal_write")?;
            write_raw_journal_sector(backend, parts[4], &rollback_write, budget)?;
            Ok((
                VerifiedSlotSummary {
                    slot: previous_slot,
                    generation: rollback_write.generation,
                    mode: BootMode::RolledBack {
                        excluded_trial_id: trial_id,
                        reason: "candidate_invalid",
                    },
                    ab_mode: true,
                },
                prev_init,
                prev_os_release,
                None,
            ))
        }
        SlotPlan::ExhaustedRollback {
            previous_slot,
            previous_digest,
            excluded_trial_id,
            anti_rollback_floor,
            rollback_write,
        } => {
            let (prev_init, prev_os_release) = read_and_verify_ab_slot(
                backend,
                parts,
                selection,
                previous_slot,
                false,
                &previous_digest,
                anti_rollback_floor,
                budget,
            )?;
            permit_write(backend).map_err(|_| "raw_journal_write")?;
            write_raw_journal_sector(backend, parts[4], &rollback_write, budget)?;
            Ok((
                VerifiedSlotSummary {
                    slot: previous_slot,
                    generation: rollback_write.generation,
                    mode: BootMode::RolledBack {
                        excluded_trial_id,
                        reason: "trial_exhausted",
                    },
                    ab_mode: true,
                },
                prev_init,
                prev_os_release,
                None,
            ))
        }
    }
}

/// Use the same verified partition table for all volumes. A later table
/// must not redirect the data write onto the ESP we just read.
pub fn boot_volumes<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    bootfs: Option<(&mut BootfsArchive, SealedBootfsObject)>,
    selection: Option<&QemuSelection>,
    budget: &mut AllocBudget,
    permit_write: impl FnMut(&B) -> Result<(), &'static str>,
) -> Result<(BootVolume, DataWrite, SealedInit), &'static str> {
    boot_volumes_with_slot(backend, bootfs, selection, budget, permit_write)
        .map(|(v, d, i, _)| (v, d, i))
}

/// Verified boot volumes, optional DATA write, optional sealed init, and slot summary.
pub type BootVolumesResult = (
    BootVolume,
    DataWrite,
    SealedInit,
    Option<VerifiedSlotSummary>,
);

type BootVolumesFull = (
    BootVolume,
    DataWrite,
    SealedInit,
    Option<VerifiedSlotSummary>,
    Option<Vec<u8>>,
    Option<TrialCommitContext>,
);

/// Same as [`boot_volumes`], also returning the verified raw slot summary
/// (including any A/B trial debit or automatic rollback transition).
pub fn boot_volumes_with_slot<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    bootfs: Option<(&mut BootfsArchive, SealedBootfsObject)>,
    selection: Option<&QemuSelection>,
    budget: &mut AllocBudget,
    permit_write: impl FnMut(&B) -> Result<(), &'static str>,
) -> Result<BootVolumesResult, &'static str> {
    boot_volumes_full(backend, bootfs, selection, budget, permit_write)
        .map(|(v, d, i, s, _, _)| (v, d, i, s))
}

#[inline(never)]
fn boot_volumes_full<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    bootfs: Option<(&mut BootfsArchive, SealedBootfsObject)>,
    selection: Option<&QemuSelection>,
    budget: &mut AllocBudget,
    mut permit_write: impl FnMut(&B) -> Result<(), &'static str>,
) -> Result<BootVolumesFull, &'static str> {
    let parts = block_ring::read_gpt(backend, budget).map_err(volume_error)?;
    let volume = read_esp(backend, parts.as_slice(), bootfs, budget)?;
    let mut init = None;
    let mut slot_summary = None;
    let mut slot_os_release = None;
    let mut trial_commit = None;
    if let Some(selection) = selection {
        let (summary, sealed, os_release, commit_ctx) = check_raw_slot(
            backend,
            parts.as_slice(),
            selection,
            &mut permit_write,
            budget,
        )?;
        slot_summary = Some(summary);
        init = sealed;
        slot_os_release = os_release;
        trial_commit = commit_ctx;
    } else {
        // A partial REL.01 table is not a selector-free Frame probe.
        let frame_probe = match parts.as_slice() {
            [esp] => esp.slot_index == 0 && esp.type_guid == ESP_TYPE,
            [esp, data] => {
                esp.slot_index == 0
                    && esp.type_guid == ESP_TYPE
                    && data.slot_index == 1
                    && data.type_guid == DATA_TYPE
            }
            _ => false,
        };
        if !frame_probe {
            return Err("raw_missing");
        }
    }
    let data = permit_write(backend).and_then(|()| {
        let record = data_record(&volume.2);
        write_data_partition(backend, parts.as_slice(), &record, budget)
            .map(|d| d.map(|(first, blocks)| (first, blocks, record)))
    });
    Ok((
        volume,
        data,
        init,
        slot_summary,
        slot_os_release,
        trial_commit,
    ))
}

/// Inputs retained across firmware exit, separate from the mutable disk.
pub struct DiskHandoff<'a> {
    pub seal: &'a crate::boot_info::BootSeal,
    pub pages: &'a BootPages,
    pub selection: Option<&'a QemuSelection>,
}

/// Read the disk Frame lent, through Nucleus's virtio-blk probe and then
/// `blockd`, and record both results on the loan: sector 0 and the disk's
/// capacity, then the EFI System Partition's first block through a read-only
/// volume ([`read_boot_volume`]). The layout comes from the claimed
/// function's configuration bytes and BARs, and every window it names must
/// be reachable before anything is touched. Bus mastering is on only for the
/// reads and confirmed off after them. A reset the device did not confirm,
/// or bus mastering left on, poisons the loan, and after an unconfirmed
/// reset nothing more is read. Returns the capacity in sectors and sector 0.
/// Needs the Nucleus heap.
pub fn read_boot_disk(
    disk: &mut dyn Disk,
    polls: u32,
    bootfs: Option<DiskHandoff<'_>>,
) -> Result<(u64, [u8; SECTOR], SealedInit), &'static str> {
    read_boot_disk_with_slot(disk, polls, bootfs).map(|(c, s, i, _, _)| (c, s, i))
}

/// Boot disk capacity, sector 0, optional sealed init, optional verified slot summary,
/// and optional active slot `/etc/os-release` bytes (captured under `Authority::Execute`).
pub type DiskBootRead = (
    u64,
    [u8; SECTOR],
    SealedInit,
    Option<VerifiedSlotSummary>,
    Option<Vec<u8>>,
);

/// Same as [`read_boot_disk`], also returning the verified A/B slot summary and
/// verified `/etc/os-release` contents.
pub fn read_boot_disk_with_slot(
    disk: &mut dyn Disk,
    polls: u32,
    bootfs: Option<DiskHandoff<'_>>,
) -> Result<DiskBootRead, &'static str> {
    read_boot_disk_context(disk, polls, bootfs).map(|ctx| {
        (
            ctx.capacity,
            ctx.sector0,
            ctx.init,
            ctx.slot,
            ctx.os_release,
        )
    })
}

/// Same as [`read_boot_disk_with_slot`], also returning the verified GPT Data
/// partition extent and optional A/B trial commit context for userspace
/// capability-scoped services.
#[inline(never)]
pub fn read_boot_disk_context(
    disk: &mut dyn Disk,
    polls: u32,
    bootfs: Option<DiskHandoff<'_>>,
) -> Result<BootDiskContext, &'static str> {
    let signed = bootfs.is_some();
    let Session {
        read,
        volume,
        data,
        init,
        slot,
        os_release,
        trial_commit,
    } = read_disk(disk, polls, bootfs);
    disk.record(
        read.as_ref()
            .map(|(n, sector)| (*n, sector))
            .map_err(|e| *e),
    );
    disk.record_volume(
        volume
            .as_ref()
            .map(|(first, blocks, block, bootfs)| (*first, *blocks, block, *bootfs))
            .map_err(|e| *e),
    );
    disk.record_data(
        data.as_ref()
            .map(|d| {
                d.as_ref()
                    .map(|(first, blocks, record)| (*first, *blocks, record))
            })
            .map_err(|e| *e),
    );
    let data_partition = data
        .as_ref()
        .ok()
        .and_then(|d| d.as_ref().map(|(first, blocks, _)| (*first, *blocks)));
    if signed {
        volume?;
        data?;
    }
    read.map(|(capacity, sector0)| BootDiskContext {
        capacity,
        sector0,
        init,
        slot,
        os_release,
        data_partition,
        trial_commit,
    })
}

/// QEMU's user-mode network: the address it leases first, and its gateway.
/// The boot path has no DHCP client yet, so it asks from the first for the
/// second.
pub const LAB_IP: [u8; 4] = [10, 0, 2, 15];
/// See [`LAB_IP`].
pub const LAB_GATEWAY: [u8; 4] = [10, 0, 2, 2];
/// QEMU SLIRP built-in DNS resolver address.
pub const QEMU_DNS_IP: [u8; 4] = [10, 0, 2, 3];
/// Polls of each used ring before the gateway's answer is abandoned.
pub const NET_POLLS: u32 = 50_000_000;
/// Bounded per-step RX poll window during multi-frame TCP/HTTP exchanges over QEMU SLIRP.
pub const NET_TCP_RX_POLLS: u32 = 500_000;
/// Default echo payload transmitted over the guest virtio-net NIC when `net_tcp_port` is set.
pub const NET_TCP_ECHO_PAYLOAD: &[u8] = b"frankenos-nic-echo-v1";
/// Default HTTP/1.0 path requested over the guest virtio-net NIC when `net_http_port` is set.
pub const NET_HTTP_GET_PATH: &str = "/os-release";
/// The shortest Ethernet frame without its FCS: a request is padded to it.
pub const ETH_MIN: usize = 60;

/// Summary of a completed TCP echo exchange over the guest's claimed virtio-net NIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetTcpReport {
    pub port: u16,
    pub echo_len: usize,
    pub frames_sent: u32,
    pub frames_received: u32,
    pub retransmits: u32,
    pub peer_closed: bool,
}

/// Summary of a completed HTTP/1.0 GET exchange over the guest's claimed virtio-net NIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetHttpReport {
    pub port: u16,
    pub status_code: u16,
    pub body_len: usize,
    pub body_hash8: [u8; 8],
    pub frames_sent: u32,
    pub frames_received: u32,
}

/// Resolve the gateway on the network function Frame lent, through Nucleus's
/// virtio-net exchange and NET.01, and record the answer on the loan: the
/// function's MAC address from its configuration, then one ARP request from
/// [`LAB_IP`] for [`LAB_GATEWAY`] ([`arp_request`]) and the first frame
/// back, which must answer it ([`gateway_reply`]). The layout comes from the
/// claimed function's configuration bytes and BARs, and every window it
/// names must be reachable before anything is touched. Bus mastering is on
/// only for the exchange and confirmed off after it. A reset the device did
/// not confirm, or bus mastering left on, poisons the loan. Needs the
/// Nucleus heap.
pub fn resolve_boot_gateway(nic: &mut dyn Nic, polls: u32) -> Result<Arp, &'static str> {
    let arp = resolve_gateway(nic, polls);
    nic.record_arp(arp);
    arp
}

fn resolve_gateway(nic: &mut dyn Nic, polls: u32) -> Result<Arp, &'static str> {
    let Some((layout, reached)) = claimed_layout(nic.claim()) else {
        return Err("net_layout");
    };
    if !reached {
        return Err("net_unmapped");
    }
    let [
        desc,
        avail,
        used,
        buffer,
        tx_desc,
        tx_avail,
        tx_used,
        tx_buffer,
    ] = nic.pages();
    let frames = NetFrames {
        receive: ProbeFrames {
            desc,
            avail,
            used,
            buffer,
        },
        transmit: ProbeFrames {
            desc: tx_desc,
            avail: tx_avail,
            used: tx_used,
            buffer: tx_buffer,
        },
    };
    let port = Borrowed::new(&mut *nic);
    let (mut regs, mut mem) = (&port, &port);
    // The address needs no queue and no DMA: bus mastering stays off.
    let started = match virtio_ring_io::net_mac(&layout, &mut regs) {
        Ok(_) if port.refused.get() => Err("net_refused"),
        Ok(Some(mac)) => port
            .device
            .borrow_mut()
            .bus_master(true)
            .map(|()| mac)
            .map_err(|_| "net_bus_master"),
        Ok(None) => Err("net_no_mac"),
        Err(e) => Err(probe_reason(e)),
    };
    let mut poisoned = false;
    let arp = started.and_then(|mac| {
        let request = arp_request(mac);
        let mut out = [0; MAX_FRAME];
        let len = virtio_ring_io::exchange_frame(
            &layout, &mut regs, &mut mem, frames, &request, &mut out, polls,
        )
        .map_err(|e| {
            poisoned = e == ProbeError::FramesPoisoned;
            probe_reason(e)
        })?;
        let reply = out.get(..len).ok_or("net_reply")?;
        gateway_reply(mac, reply).map(|gateway_mac| Arp {
            mac,
            ip: LAB_IP,
            gateway: LAB_GATEWAY,
            gateway_mac,
        })
    });
    let refused = port.refused.get();
    let stopped = nic.bus_master(false);
    if poisoned || stopped.is_err() {
        nic.poison();
    }
    if stopped.is_err() {
        return Err("net_bus_master");
    }
    if refused {
        return Err("net_refused");
    }
    arp
}

/// NET.01's ARP request from `mac` at [`LAB_IP`] for [`LAB_GATEWAY`],
/// broadcast, padded to [`ETH_MIN`].
pub fn arp_request(mac: [u8; 6]) -> [u8; ETH_MIN] {
    let request = ArpPacket {
        oper: 1,
        sha: mac,
        spa: LAB_IP,
        tha: [0; 6],
        tpa: LAB_GATEWAY,
    };
    let ether = EthHeader {
        dst: [0xFF; 6],
        src: mac,
        ethertype: ETHERTYPE_ARP,
    };
    let mut arp = [0; 28];
    let mut frame = [0; ETH_MIN];
    // 28 bytes of ARP and a 14-byte header fit; neither encoder fails then.
    if let Ok(n) = encode_arp(request, &mut arp) {
        let _ = arp.get(..n).map(|arp| encode_eth(ether, arp, &mut frame));
    }
    frame
}

/// The gateway's MAC address from the frame that came back: an ARP reply
/// addressed to `mac` at [`LAB_IP`], from [`LAB_GATEWAY`], that NET.01's
/// neighbor table accepts as the answer to its one outstanding query.
/// Anything else is `net_reply`.
pub fn gateway_reply(mac: [u8; 6], frame: &[u8]) -> Result<[u8; 6], &'static str> {
    let (ether, payload) = decode_eth(frame).map_err(|_| "net_reply")?;
    let reply = decode_arp(payload).map_err(|_| "net_reply")?;
    if ether.dst != mac
        || ether.ethertype != ETHERTYPE_ARP
        || reply.tha != mac
        || reply.tpa != LAB_IP
    {
        return Err("net_reply");
    }
    // NET.01 takes only a reply, and only from the address it asked for.
    let budget = &mut AllocBudget::unlimited();
    let mut neighbors = NeighborTable::new();
    neighbors
        .queue_for_ip(LAB_GATEWAY, 0, budget)
        .map_err(|_| "net_heap")?;
    match neighbors.process_arp_frame(payload, 0, budget) {
        Ok(_) => neighbors.lookup(LAB_GATEWAY).ok_or("net_reply"),
        Err(NetError::OutOfMemory) => Err("net_heap"),
        Err(_) => Err("net_reply"),
    }
}

/// Run a guarded multi-frame virtio-net session on the claimed `nic`, turning bus
/// mastering on only for the session and confirming it off + device reset before return.
fn run_nic_session<'n, T, F>(nic: &'n mut (dyn Nic + 'n), f: F) -> Result<T, &'static str>
where
    F: for<'a, 'b, 'c> FnOnce(
        &mut virtio_ring_io::NetSession<
            'a,
            &'b Borrowed<'c, dyn Nic + 'n>,
            &'b Borrowed<'c, dyn Nic + 'n>,
        >,
    ) -> Result<T, &'static str>,
{
    let Some((layout, reached)) = claimed_layout(nic.claim()) else {
        return Err("net_layout");
    };
    if !reached {
        return Err("net_unmapped");
    }
    let [
        desc,
        avail,
        used,
        buffer,
        tx_desc,
        tx_avail,
        tx_used,
        tx_buffer,
    ] = nic.pages();
    let frames = NetFrames {
        receive: ProbeFrames {
            desc,
            avail,
            used,
            buffer,
        },
        transmit: ProbeFrames {
            desc: tx_desc,
            avail: tx_avail,
            used: tx_used,
            buffer: tx_buffer,
        },
    };
    let port = Borrowed::new(&mut *nic);
    let (mut regs, mut mem) = (&port, &port);
    let started = port
        .device
        .borrow_mut()
        .bus_master(true)
        .map_err(|_| "net_bus_master");
    let mut poisoned = false;
    let outcome: Result<T, &'static str> =
        started.and_then(|()| {
            let mut inner_err: Option<&'static str> = None;
            let session_res: Result<Option<T>, ProbeError> =
                virtio_ring_io::with_net_session(&layout, &mut regs, &mut mem, frames, |session| {
                    match f(session) {
                        Ok(val) => Ok(Some(val)),
                        Err(reason) => {
                            inner_err = Some(reason);
                            Ok(None)
                        }
                    }
                });
            match session_res {
                Ok(Some(val)) => Ok(val),
                Ok(None) => Err(inner_err.unwrap_or("net_tcp")),
                Err(e) => {
                    poisoned = e == ProbeError::FramesPoisoned;
                    Err(probe_reason(e))
                }
            }
        });
    let refused = port.refused.get();
    let stopped = nic.bus_master(false);
    if poisoned || stopped.is_err() {
        nic.poison();
    }
    if stopped.is_err() {
        return Err("net_bus_master");
    }
    if refused {
        return Err("net_refused");
    }
    outcome
}

fn net_err_reason(err: NetError) -> &'static str {
    match err {
        NetError::OutOfMemory => "net_heap",
        NetError::BadChecksum => "net_checksum",
        NetError::TruncatedPacket => "net_truncated",
        NetError::InvalidTcpState => "net_tcp",
        _ => "net_proto",
    }
}

/// Complete an RFC 9293 TCP echo exchange over the guest's claimed virtio-net NIC
/// (`NET.01` + `DRV.04`): 3-way handshake, request payload transmission, byte-for-byte
/// echo verification, FIN teardown, and confirmed virtio-net reset with bus mastering off.
/// Runs in its own non-inlined stack frame with heap-backed frame buffers to protect the
/// aarch64 EDK2 128 KiB boot stack.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn tcp_echo_on_nic(
    nic: &mut dyn Nic,
    arp: Arp,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_port: u16,
    payload: &[u8],
    max_steps: usize,
    tx_polls: u32,
    rx_polls: u32,
) -> Result<NetTcpReport, &'static str> {
    if payload.is_empty() || remote_port == 0 || local_port == 0 {
        return Err("net_arg");
    }
    let cfg = L2LinkConfig {
        local_mac: arp.mac,
        gateway_mac: arp.gateway_mac,
        local_ip: arp.ip,
        remote_ip,
        local_port,
        remote_port,
        seed: 0xF05B_0071_u64 ^ u64::from(remote_port),
    };
    run_nic_session(nic, |session| {
        let mut budget = AllocBudget::unlimited();
        let mut probe_err: Option<ProbeError> = None;
        let report = tcp_l2_request_response(
            cfg,
            payload,
            payload.len(),
            max_steps,
            |tx, rx| match session.step(tx, rx, tx_polls, rx_polls) {
                Ok(got) => Ok(got),
                Err(e) => {
                    probe_err = Some(e);
                    Err(NetError::InvalidTcpState)
                }
            },
            &mut budget,
        );
        if let Some(e) = probe_err {
            return Err(probe_reason(e));
        }
        let report = report.map_err(net_err_reason)?;
        if report.response.as_slice() != payload {
            return Err("net_echo_mismatch");
        }
        Ok(NetTcpReport {
            port: remote_port,
            echo_len: report.response.len(),
            frames_sent: report.frames_sent,
            frames_received: report.frames_received,
            retransmits: report.retransmits,
            peer_closed: report.peer_closed,
        })
    })
}

/// Complete a wire-format `HTTP/1.0 GET` over the guest's claimed virtio-net NIC
/// (`NET.01` + `DRV.04`): RFC 9293 TCP handshake, HTTP request, response header/body
/// framing, BLAKE3-256 digest prefix of the body, FIN teardown, and confirmed virtio-net
/// reset with bus mastering off.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn http_get_on_nic(
    nic: &mut dyn Nic,
    arp: Arp,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_port: u16,
    host: &str,
    path: &str,
    max_steps: usize,
    tx_polls: u32,
    rx_polls: u32,
) -> Result<NetHttpReport, &'static str> {
    if remote_port == 0 || local_port == 0 {
        return Err("net_arg");
    }
    let cfg = L2LinkConfig {
        local_mac: arp.mac,
        gateway_mac: arp.gateway_mac,
        local_ip: arp.ip,
        remote_ip,
        local_port,
        remote_port,
        seed: 0xF05B_0072_u64 ^ u64::from(remote_port),
    };
    run_nic_session(nic, |session| {
        let mut budget = AllocBudget::unlimited();
        let mut probe_err: Option<ProbeError> = None;
        let resp = http_get_l2(
            cfg,
            host,
            path,
            max_steps,
            |tx, rx| match session.step(tx, rx, tx_polls, rx_polls) {
                Ok(got) => Ok(got),
                Err(e) => {
                    probe_err = Some(e);
                    Err(NetError::InvalidTcpState)
                }
            },
            &mut budget,
        );
        if let Some(e) = probe_err {
            return Err(probe_reason(e));
        }
        let resp = resp.map_err(net_err_reason)?;
        let digest = fos_nucleus_region::bootfs::blake3_hash(resp.body());
        let mut body_hash8 = [0u8; 8];
        body_hash8.copy_from_slice(&digest[..8]);
        Ok(NetHttpReport {
            port: remote_port,
            status_code: resp.status_code,
            body_len: resp.body().len(),
            body_hash8,
            frames_sent: resp.frames_sent,
            frames_received: resp.frames_received,
        })
    })
}

/// Perform a general RFC 9293 TCP request/response exchange over the claimed
/// virtio-net NIC and copy up to `out.len()` peer reply bytes into `out`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn tcp_exchange_on_nic(
    nic: &mut dyn Nic,
    arp: Arp,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_port: u16,
    payload: &[u8],
    out: &mut [u8],
    max_steps: usize,
    tx_polls: u32,
    rx_polls: u32,
) -> Result<usize, &'static str> {
    if payload.is_empty() || remote_port == 0 || local_port == 0 {
        return Err("net_arg");
    }
    let cfg = L2LinkConfig {
        local_mac: arp.mac,
        gateway_mac: arp.gateway_mac,
        local_ip: arp.ip,
        remote_ip,
        local_port,
        remote_port,
        seed: 0xF05B_0073_u64 ^ (u64::from(local_port) << 16) ^ u64::from(remote_port),
    };
    run_nic_session(nic, |session| {
        let mut budget = AllocBudget::unlimited();
        let mut probe_err: Option<ProbeError> = None;
        let report = tcp_l2_request_response(
            cfg,
            payload,
            0,
            max_steps,
            |tx, rx| match session.step(tx, rx, tx_polls, rx_polls) {
                Ok(got) => Ok(got),
                Err(e) => {
                    probe_err = Some(e);
                    Err(NetError::InvalidTcpState)
                }
            },
            &mut budget,
        );
        if let Some(e) = probe_err {
            return Err(probe_reason(e));
        }
        let report = report.map_err(net_err_reason)?;
        let raw = report.response.as_slice();
        let take = raw.len().min(out.len());
        out[..take].copy_from_slice(&raw[..take]);
        Ok(take)
    })
}

/// Complete a wire-format `HTTP/1.0 GET` over the claimed virtio-net NIC,
/// copying up to `out.len()` response body bytes into `out` and returning
/// `(status_code, bytes_written)`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn http_fetch_on_nic(
    nic: &mut dyn Nic,
    arp: Arp,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_port: u16,
    host: &str,
    path: &str,
    out: &mut [u8],
    max_steps: usize,
    tx_polls: u32,
    rx_polls: u32,
) -> Result<(u16, usize), &'static str> {
    if remote_port == 0 || local_port == 0 {
        return Err("net_arg");
    }
    let cfg = L2LinkConfig {
        local_mac: arp.mac,
        gateway_mac: arp.gateway_mac,
        local_ip: arp.ip,
        remote_ip,
        local_port,
        remote_port,
        seed: 0xF05B_0074_u64 ^ (u64::from(local_port) << 16) ^ u64::from(remote_port),
    };
    run_nic_session(nic, |session| {
        let mut budget = AllocBudget::unlimited();
        let mut probe_err: Option<ProbeError> = None;
        let resp = http_get_l2(
            cfg,
            host,
            path,
            max_steps,
            |tx, rx| match session.step(tx, rx, tx_polls, rx_polls) {
                Ok(got) => Ok(got),
                Err(e) => {
                    probe_err = Some(e);
                    Err(NetError::InvalidTcpState)
                }
            },
            &mut budget,
        );
        if let Some(e) = probe_err {
            return Err(probe_reason(e));
        }
        let resp = resp.map_err(net_err_reason)?;
        let body = resp.body();
        let take = body.len().min(out.len());
        out[..take].copy_from_slice(&body[..take]);
        Ok((resp.status_code, take))
    })
}

/// Complete a wire-format IPv4/UDP datagram exchange over the claimed virtio-net NIC,
/// copying up to `out.len()` peer reply bytes into `out`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn udp_exchange_on_nic(
    nic: &mut dyn Nic,
    arp: Arp,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_port: u16,
    payload: &[u8],
    out: &mut [u8],
    max_steps: usize,
    tx_polls: u32,
    rx_polls: u32,
) -> Result<usize, &'static str> {
    if payload.is_empty() || remote_port == 0 || local_port == 0 {
        return Err("net_arg");
    }
    let cfg = L2LinkConfig {
        local_mac: arp.mac,
        gateway_mac: arp.gateway_mac,
        local_ip: arp.ip,
        remote_ip,
        local_port,
        remote_port,
        seed: 0xF05B_0075_u64 ^ (u64::from(local_port) << 16) ^ u64::from(remote_port),
    };
    run_nic_session(nic, |session| {
        let mut budget = AllocBudget::unlimited();
        let mut probe_err: Option<ProbeError> = None;
        let report = udp_l2_request_response(
            cfg,
            payload,
            max_steps,
            |tx, rx| match session.step(tx, rx, tx_polls, rx_polls) {
                Ok(got) => Ok(got),
                Err(e) => {
                    probe_err = Some(e);
                    Err(NetError::InvalidTcpState)
                }
            },
            &mut budget,
        );
        if let Some(e) = probe_err {
            return Err(probe_reason(e));
        }
        let report = report.map_err(net_err_reason)?;
        let raw = report.response.as_slice();
        let take = raw.len().min(out.len());
        out[..take].copy_from_slice(&raw[..take]);
        Ok(take)
    })
}

/// Complete a wire-format RFC 1035 DNS `A` lookup over the claimed virtio-net NIC.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn dns_resolve_on_nic(
    nic: &mut dyn Nic,
    arp: Arp,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_port: u16,
    txid: u16,
    host: &[u8],
    max_steps: usize,
    tx_polls: u32,
    rx_polls: u32,
) -> Result<DnsARecord, &'static str> {
    if remote_port == 0 || local_port == 0 || host.is_empty() {
        return Err("bad_arg");
    }
    let cfg = L2LinkConfig {
        local_mac: arp.mac,
        gateway_mac: arp.gateway_mac,
        local_ip: arp.ip,
        remote_ip,
        local_port,
        remote_port,
        seed: 0xF05B_00D5_u64 ^ (u64::from(local_port) << 16) ^ u64::from(txid),
    };
    run_nic_session(nic, |session| {
        let mut budget = AllocBudget::unlimited();
        let mut probe_err: Option<ProbeError> = None;
        let rec = dns_l2_resolve_a(
            cfg,
            txid,
            host,
            max_steps,
            |tx, rx| match session.step(tx, rx, tx_polls, rx_polls) {
                Ok(got) => Ok(got),
                Err(e) => {
                    probe_err = Some(e);
                    Err(NetError::InvalidTcpState)
                }
            },
            &mut budget,
        );
        if let Some(e) = probe_err {
            return Err(probe_reason(e));
        }
        rec.map_err(net_err_reason)
    })
}

/// Accept one passive inbound RFC 9293 TCP connection on `local_port` over the
/// claimed virtio-net NIC, answering ARP probes and copying the client's initial
/// request bytes into `req_out`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn tcp_accept_on_nic(
    nic: &mut dyn Nic,
    arp: Arp,
    local_port: u16,
    accept_seq: u32,
    req_out: &mut [u8],
    max_steps: usize,
    tx_polls: u32,
    rx_polls: u32,
) -> Result<(TcpAcceptedState, usize), &'static str> {
    if local_port == 0 {
        return Err("net_arg");
    }
    let seed = 0xF05B_5E20_u64 ^ (u64::from(accept_seq) << 16) ^ u64::from(local_port);
    run_nic_session(nic, |session| {
        let mut budget = AllocBudget::unlimited();
        let mut probe_err: Option<ProbeError> = None;
        let report = tcp_l2_accept_request(
            arp.mac,
            arp.ip,
            local_port,
            seed,
            max_steps,
            |tx, rx| match session.step(tx, rx, tx_polls, rx_polls) {
                Ok(got) => Ok(got),
                Err(e) => {
                    probe_err = Some(e);
                    Err(NetError::InvalidTcpState)
                }
            },
            &mut budget,
        );
        if let Some(e) = probe_err {
            return Err(probe_reason(e));
        }
        let report = report.map_err(net_err_reason)?;
        let req = report.request.as_slice();
        let take = req.len().min(req_out.len());
        req_out[..take].copy_from_slice(&req[..take]);
        Ok((report.conn, take))
    })
}

/// Send a passive-server TCP response over an accepted connection and drive clean
/// RFC 9293 `FIN` teardown on the claimed virtio-net NIC.
#[inline(never)]
pub fn tcp_reply_on_nic(
    nic: &mut dyn Nic,
    conn: TcpAcceptedState,
    response: &[u8],
    max_steps: usize,
    tx_polls: u32,
    rx_polls: u32,
) -> Result<usize, &'static str> {
    run_nic_session(nic, |session| {
        let mut budget = AllocBudget::unlimited();
        let mut probe_err: Option<ProbeError> = None;
        let report = tcp_l2_send_reply_and_close(
            conn,
            response,
            max_steps,
            |tx, rx| match session.step(tx, rx, tx_polls, rx_polls) {
                Ok(got) => Ok(got),
                Err(e) => {
                    probe_err = Some(e);
                    Err(NetError::InvalidTcpState)
                }
            },
            &mut budget,
        );
        if let Some(e) = probe_err {
            return Err(probe_reason(e));
        }
        let report = report.map_err(net_err_reason)?;
        Ok(report.bytes_sent)
    })
}

/// Polls the console line may take before the write is refused.
pub const CONSOLE_POLLS: u32 = 50_000_000;
/// Polls of the receive used ring before a console read returns clean EOF (0 bytes).
pub const CONSOLE_RX_POLLS: u32 = 20_000_000;
/// Room for the longest console line: the fixed text, an architecture name
/// and a 64-byte attempt.
pub const CONSOLE_LINE: usize = 128;

/// The boot path's first console line, `FOS_CONSOLE:line arch=<arch>
/// attempt=<attempt> ok` and a newline, or `None` for an attempt Frame
/// would not print either: 1 to 64 bytes of letters, digits and `._:/-`.
pub fn console_line(arch: &str, attempt: &str) -> Option<([u8; CONSOLE_LINE], usize)> {
    let printable = (1..=64).contains(&attempt.len())
        && attempt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'));
    if !printable {
        return None;
    }
    let mut line = LineBuf {
        bytes: [0; CONSOLE_LINE],
        len: 0,
    };
    writeln!(line, "FOS_CONSOLE:line arch={arch} attempt={attempt} ok").ok()?;
    Some((line.bytes, line.len))
}

/// A fixed buffer that refuses, rather than truncates, what does not fit.
struct LineBuf {
    bytes: [u8; CONSOLE_LINE],
    len: usize,
}

impl Write for LineBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(core::fmt::Error)?;
        self.bytes
            .get_mut(self.len..end)
            .ok_or(core::fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Print the boot path's first line on the claimed console through
/// Nucleus's console probe, with bus mastering on only for that write, and
/// record on the loan the bytes the device took, or why none were.
pub fn write_boot_console(
    console: &mut dyn Console,
    arch: &str,
    attempt: &str,
    polls: u32,
) -> Result<(), &'static str> {
    let Some((bytes, len)) = console_line(arch, attempt) else {
        console.record_printed(Err("console_line"));
        return Err("console_line");
    };
    let line = bytes.get(..len).unwrap_or_default();
    let printed = print_console(console, line, polls);
    console.record_printed(printed.map(|()| line));
    printed
}

fn print_console(console: &mut dyn Console, line: &[u8], polls: u32) -> Result<(), &'static str> {
    let Some((layout, reached)) = claimed_layout(console.claim()) else {
        return Err("console_layout");
    };
    if !reached {
        return Err("console_unmapped");
    }
    let [desc, avail, used, buffer] = console.pages();
    let frames = ProbeFrames {
        desc,
        avail,
        used,
        buffer,
    };
    if console.bus_master(true).is_err() {
        return Err("console_bus_master");
    }
    let port = Borrowed::new(&mut *console);
    let (mut regs, mut mem) = (&port, &port);
    let wrote = virtio_ring_io::write_console(&layout, &mut regs, &mut mem, frames, line, polls);
    let refused = port.refused.get();
    let stopped = console.bus_master(false);
    if wrote == Err(ProbeError::FramesPoisoned) || stopped.is_err() {
        console.poison();
    }
    if stopped.is_err() {
        return Err("console_bus_master");
    }
    if refused {
        return Err("console_refused");
    }
    wrote.map_err(probe_reason)
}

#[inline(never)]
fn read_console_dev(
    console: &mut dyn Console,
    out: &mut [u8],
    polls: u32,
) -> Result<usize, &'static str> {
    let Some((layout, reached)) = claimed_layout(console.claim()) else {
        return Err("console_layout");
    };
    if !reached {
        return Err("console_unmapped");
    }
    let [desc, avail, used, buffer] = console.pages();
    let frames = ProbeFrames {
        desc,
        avail,
        used,
        buffer,
    };
    if console.bus_master(true).is_err() {
        return Err("console_bus_master");
    }
    let port = Borrowed::new(&mut *console);
    let (mut regs, mut mem) = (&port, &port);
    let got = virtio_ring_io::read_console(&layout, &mut regs, &mut mem, frames, out, polls);
    let refused = port.refused.get();
    let stopped = console.bus_master(false);
    if got == Err(ProbeError::FramesPoisoned) || stopped.is_err() {
        console.poison();
    }
    if stopped.is_err() {
        return Err("console_bus_master");
    }
    if refused {
        return Err("console_refused");
    }
    match got {
        Ok(n) => Ok(n),
        Err(ProbeError::Timeout) => Ok(0),
        Err(e) => Err(probe_reason(e)),
    }
}

/// What one disk loan gives the boot path: sector 0, the boot volume, and
/// the data partition written (first block, blocks, the record) if any.
struct Session {
    read: Result<(u64, [u8; SECTOR]), &'static str>,
    volume: Result<BootVolume, &'static str>,
    data: DataWrite,
    init: SealedInit,
    slot: Option<VerifiedSlotSummary>,
    os_release: Option<Vec<u8>>,
    trial_commit: Option<TrialCommitContext>,
}

impl Session {
    const fn refused(reason: &'static str) -> Self {
        Self {
            read: Err(reason),
            volume: Err(reason),
            data: Err(reason),
            init: None,
            slot: None,
            os_release: None,
            trial_commit: None,
        }
    }
}

trait DiskBackendOp {
    type Output;
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<Self::Output, &'static str>;
}

#[inline(never)]
fn with_disk_backend<O: DiskBackendOp>(
    disk: &mut dyn Disk,
    polls: u32,
    op: O,
) -> Result<O::Output, &'static str> {
    let Some((layout, reached)) = claimed_layout(disk.claim()) else {
        return Err("disk_layout");
    };
    if !reached {
        return Err("disk_unmapped");
    }
    let [desc, avail, used, buffer] = disk.pages();
    let frames = ProbeFrames {
        desc,
        avail,
        used,
        buffer,
    };
    if disk.bus_master(true).is_err() {
        return Err("disk_bus_master");
    }
    let port = Borrowed::new(&mut *disk);
    let (outcome, poisoned) = match VirtioBlkBackend::open(layout, &port, &port, frames, polls) {
        Err(e) => (Err(probe_reason(e)), e == ProbeError::FramesPoisoned),
        Ok(mut backend) => {
            let mut budget = AllocBudget::unlimited();
            let res = op.run(&mut backend, &mut budget);
            let p = backend.poisoned();
            (res, p)
        }
    };
    let refused = port.refused.get();
    let stopped = disk.bus_master(false);
    if poisoned || stopped.is_err() {
        disk.poison();
    }
    if stopped.is_err() {
        return Err("disk_bus_master");
    }
    if refused {
        return Err("disk_refused");
    }
    outcome
}

struct UserBlkWriteOp<'a> {
    user_first: u64,
    user_blocks: u64,
    vol_lba: u64,
    payload: &'a [u8],
}

impl DiskBackendOp for UserBlkWriteOp<'_> {
    type Output = ();

    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<(), &'static str> {
        let mut record = [0u8; SECTOR];
        record[..self.payload.len()].copy_from_slice(self.payload);
        let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
            .map_err(|_| "blk_runtime")?;
        let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
        let volume = blockd
            .mint_or_replace_volume(
                0,
                self.user_first,
                self.user_blocks,
                rights,
                Some(1),
                budget,
            )
            .map_err(|_| "blk_mint")?;
        let sqe = |op, flags, user_data| BlockSqe {
            op,
            flags,
            priority: IoPriority::Normal,
            volume_slot: volume.slot_index,
            volume_gen: volume.volume_gen,
            lba: self.vol_lba,
            blocks: 1,
            region_id: 0,
            trace_id: 0,
            user_data,
        };
        let (Some(transfer), None) = blockd
            .submit_write_block(
                0,
                sqe(BlockOp::Write, SQE_FLAG_FUA, 1),
                record,
                true,
                false,
                budget,
            )
            .map_err(|_| "blk_write")?
        else {
            return Err("blk_write");
        };
        blockd
            .submit_flush(0, sqe(BlockOp::Flush, 0, 2), budget)
            .map_err(|_| "blk_flush")?;
        blockd
            .confirm_shard_persistence(transfer, budget)
            .map_err(|e| match e {
                BlockError::Backend(BlockStatus::Denied) => "blk_read_only",
                _ => "blk_device",
            })?;
        let ok_order = blockd
            .completions()
            .iter()
            .map(|c| (c.user_data, c.status, c.bytes_transferred))
            .eq([(1, BlockStatus::Ok, SECTOR as u32), (2, BlockStatus::Ok, 0)]);
        if !ok_order {
            return Err("blk_flush");
        }
        let mut back = [0u8; SECTOR];
        let readback = blockd
            .submit_read(0, sqe(BlockOp::Read, 0, 3), &mut back, budget)
            .map_err(|_| "blk_readback")?;
        if (readback.status, readback.bytes_transferred) != (BlockStatus::Ok, SECTOR as u32)
            || back != record
        {
            return Err("blk_readback");
        }
        Ok(())
    }
}

/// Write a user data sector strictly inside `data_first_lba + 1 .. data_first_lba + data_blocks`
/// through `BlockDeviceRuntime` with FUA + Flush + confirmed persistence + readback.
/// Sector `0` (`FOS-DATA-PROBE1`) and sectors `4..8` (`FOSWIT01` Witness log)
/// are strictly unreachable from raw user block writes.
#[inline(never)]
fn user_blk_write_on_disk(
    disk: &mut dyn Disk,
    data_first_lba: u64,
    data_blocks: u64,
    rel_sector: u64,
    payload: &[u8],
    polls: u32,
) -> Result<(), &'static str> {
    if rel_sector == 0
        || (WITNESS_DATA_OFFSET_SECTORS..WITNESS_DATA_OFFSET_SECTORS + WITNESS_SECTORS)
            .contains(&rel_sector)
        || rel_sector >= data_blocks
        || data_blocks <= 1
    {
        return Err("out_of_range");
    }
    if payload.is_empty() || payload.len() > SECTOR {
        return Err("bad_arg");
    }
    let user_first = data_first_lba.checked_add(1).ok_or("out_of_range")?;
    let user_blocks = data_blocks - 1;
    let vol_lba = rel_sector - 1;
    with_disk_backend(
        disk,
        polls,
        UserBlkWriteOp {
            user_first,
            user_blocks,
            vol_lba,
            payload,
        },
    )
}

struct UserBlkReadOp<'a> {
    user_first: u64,
    user_blocks: u64,
    vol_lba: u64,
    out: &'a mut [u8],
}

impl DiskBackendOp for UserBlkReadOp<'_> {
    type Output = usize;

    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<usize, &'static str> {
        let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
            .map_err(|_| "blk_runtime")?;
        let volume = blockd
            .mint_or_replace_volume(
                0,
                self.user_first,
                self.user_blocks,
                VOL_RIGHT_READ,
                None,
                budget,
            )
            .map_err(|_| "blk_mint")?;
        let sqe = BlockSqe {
            op: BlockOp::Read,
            flags: 0,
            priority: IoPriority::Normal,
            volume_slot: volume.slot_index,
            volume_gen: volume.volume_gen,
            lba: self.vol_lba,
            blocks: 1,
            region_id: 0,
            trace_id: 0,
            user_data: 1,
        };
        let mut buf = [0u8; SECTOR];
        let read = blockd
            .submit_read(0, sqe, &mut buf, budget)
            .map_err(|_| "blk_read")?;
        if (read.status, read.bytes_transferred) != (BlockStatus::Ok, SECTOR as u32) {
            return Err("blk_read");
        }
        let len = self.out.len();
        self.out.copy_from_slice(&buf[..len]);
        Ok(len)
    }
}

/// Read `out.len()` bytes from user data sector `rel_sector`
/// (`1 <= rel_sector < data_blocks`) through a read-only `BlockDeviceRuntime` volume.
#[inline(never)]
fn user_blk_read_on_disk(
    disk: &mut dyn Disk,
    data_first_lba: u64,
    data_blocks: u64,
    rel_sector: u64,
    out: &mut [u8],
    polls: u32,
) -> Result<usize, &'static str> {
    if rel_sector == 0 || rel_sector >= data_blocks || data_blocks <= 1 {
        return Err("out_of_range");
    }
    if out.is_empty() || out.len() > SECTOR {
        return Err("bad_arg");
    }
    let user_first = data_first_lba.checked_add(1).ok_or("out_of_range")?;
    let user_blocks = data_blocks - 1;
    let vol_lba = rel_sector - 1;
    with_disk_backend(
        disk,
        polls,
        UserBlkReadOp {
            user_first,
            user_blocks,
            vol_lba,
            out,
        },
    )
}

struct JournalWriteOp<'a> {
    journal_part: GptPartitionSpec,
    update: &'a JournalUpdate,
}

impl DiskBackendOp for JournalWriteOp<'_> {
    type Output = ();

    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<(), &'static str> {
        write_raw_journal_sector(backend, self.journal_part, self.update, budget)
    }
}

/// Compact summary returned to userspace after a durable `SLOT:COMMIT` journal
/// write (avoids returning the 512-byte journal sector across stack frames).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialCommitResult {
    pub slot: u8,
    pub generation: u64,
    pub committed: bool,
    pub healthy_credits: u8,
    pub required_boots: u8,
}

/// Persist an authenticated `FOSJRNL1` healthy-boot credit/commit sector to
/// `COLD-JOURNAL` via `BlockDeviceRuntime` FUA + Flush + readback.
#[inline(never)]
fn commit_trial_on_disk(
    disk: &mut dyn Disk,
    ctx: &TrialCommitContext,
    selection: &QemuSelection,
    polls: u32,
) -> Result<TrialCommitResult, &'static str> {
    let credit = selection.credit_trial_boot(&ctx.debit_sector)?;
    with_disk_backend(
        disk,
        polls,
        JournalWriteOp {
            journal_part: ctx.journal_part,
            update: &credit.update,
        },
    )?;
    Ok(TrialCommitResult {
        slot: credit.slot,
        generation: credit.generation,
        committed: credit.committed,
        healthy_credits: credit.healthy_credits,
        required_boots: credit.required_boots,
    })
}

/// Starting sector offset of the 4 KiB-aligned ext4 volume inside the verified
/// GPT Data partition (reserving sector `0` for `FOS-DATA-PROBE1` and sectors
/// `1..8` for raw Native `BLK:*` tests).
pub const EXT4_DATA_OFFSET_SECTORS: u64 = 8;
/// Standard 4 KiB ext4 block size (`s_log_block_size == 2`).
pub const EXT4_BLOCK_BYTES: usize = 4096;
/// Maximum file size supported by the `#![no_std]` ext4 engine (8 contiguous 4 KiB blocks = 32 KiB).
pub const EXT4_MAX_FILE_BLOCKS: usize = 8;
pub const EXT4_MAX_FILE_BYTES: usize = EXT4_MAX_FILE_BLOCKS * EXT4_BLOCK_BYTES;
const EXT4_SECTORS_PER_BLOCK: u64 = (EXT4_BLOCK_BYTES / SECTOR) as u64;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
const EXT4_ROOT_INO: u32 = 2;
const EXT4_FT_REG_FILE: u8 = 1;
const EXT4_FT_DIR: u8 = 2;

/// Starting sector offset and length of the durable on-disk SHA-256 hash-chained
/// Witness audit log (`FOSWIT01`) inside the verified GPT Data partition (sectors
/// `4..8` = 2048 bytes = 32 × 64-byte records, disjoint from sector `0` probe,
/// sectors `1..3` raw user `BLK:*`, and `ext4` at sector `8..`).
pub const WITNESS_DATA_OFFSET_SECTORS: u64 = 4;
pub const WITNESS_SECTORS: u64 = 4;
pub const WITNESS_REC_BYTES: usize = 64;
pub const WITNESS_MAX_RECORDS: usize = (WITNESS_SECTORS as usize * SECTOR) / WITNESS_REC_BYTES;
const WITNESS_MAGIC: &[u8; 8] = b"FOSWIT01";

pub const WITNESS_KIND_EXT4_FSYNC: u16 = 1;
pub const WITNESS_KIND_EXT4_MKDIR: u16 = 2;
pub const WITNESS_KIND_EXT4_UNLINK: u16 = 3;
pub const WITNESS_KIND_EXT4_RENAME: u16 = 4;
pub const WITNESS_KIND_NET_CONNECT: u16 = 5;
pub const WITNESS_KIND_SLOT_COMMIT: u16 = 6;
pub const WITNESS_KIND_POLICY_DENY: u16 = 7;
pub const WITNESS_KIND_NET_UDP: u16 = 8;
pub const WITNESS_KIND_NET_SERVE: u16 = 9;
pub const WITNESS_KIND_LABEL_RAISE: u16 = 10;
pub const WITNESS_KIND_SANDBOX_LOAD: u16 = 11;
pub const WITNESS_KIND_NET_DNS: u16 = 12;
pub const WITNESS_KIND_MCP_CALL: u16 = 13;
pub const WITNESS_KIND_ATLAS_QUERY: u16 = 14;
pub const WITNESS_DECISION_ALLOW: u8 = 1;
pub const WITNESS_DECISION_DENY: u8 = 2;

/// Verified metadata for an on-disk ext4 inode (regular file or directory).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ext4Stat {
    pub ino: u32,
    pub mode: u16,
    pub nlink: u16,
    pub size: u32,
    pub blocks_512: u32,
}

/// One directory entry returned by `ext4_list_dir_backend` or virtual directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ext4DirEntry {
    pub ino: u32,
    pub file_type: u8,
    pub name: [u8; 64],
    pub name_len: u8,
}

/// Verified head summary of the durable on-disk `FOSWIT01` SHA-256 hash chain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WitnessSummary {
    pub count: u32,
    pub head_hash: [u8; 32],
}

fn ext4_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn ext4_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn ext4_put_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn ext4_put_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

/// Validate a safe single path component inside an ext4 directory.
fn valid_ext4_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate a relative path inside `/data` (1..=4 clean components, no `..` or empty parts).
fn valid_ext4_relpath(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let mut parts = 0usize;
    for comp in rel.split('/') {
        if !valid_ext4_name(comp) {
            return false;
        }
        parts += 1;
        if parts > 4 {
            return false;
        }
    }
    parts > 0
}

/// Split `"a/b/c"` into `("a/b", "c")`, or `"file"` into `("", "file")`.
fn ext4_split_parent(rel: &str) -> Option<(&str, &str)> {
    if !valid_ext4_relpath(rel) {
        return None;
    }
    let bytes = rel.as_bytes();
    match bytes.iter().rposition(|&b| b == b'/') {
        Some(idx) => Some((
            core::str::from_utf8(bytes.get(..idx)?).ok()?,
            core::str::from_utf8(bytes.get(idx + 1..)?).ok()?,
        )),
        None => Some(("", rel)),
    }
}

#[derive(Clone, Copy)]
struct Ext4Super {
    inodes_count: u32,
    blocks_count: u32,
    free_blocks: u32,
    free_inodes: u32,
    first_ino: u32,
    inode_size: u16,
    ro_compat: u32,
    gd_block_bitmap: u32,
    gd_inode_bitmap: u32,
    gd_inode_table: u32,
    gd_free_blocks: u16,
    gd_free_inodes: u16,
    gd_used_dirs: u16,
}

impl Ext4Super {
    fn inode_table_blocks(self) -> u32 {
        let total_bytes = u64::from(self.inodes_count) * u64::from(self.inode_size);
        total_bytes.div_ceil(EXT4_BLOCK_BYTES as u64) as u32
    }

    fn parse(sb_block: &[u8], gd_block: &[u8], vol_blocks: u64) -> Result<Self, &'static str> {
        if sb_block.len() != EXT4_BLOCK_BYTES || gd_block.len() != EXT4_BLOCK_BYTES {
            return Err("ext4_io");
        }
        let sb = &sb_block[1024..2048];
        let magic = ext4_u16(sb, 56);
        let log_bs = ext4_u32(sb, 24);
        let first_data = ext4_u32(sb, 20);
        if magic != EXT4_SUPER_MAGIC || log_bs != 2 || first_data != 0 {
            return Err("ext4_super");
        }
        let inodes_count = ext4_u32(sb, 0);
        let blocks_count = ext4_u32(sb, 4);
        let free_blocks = ext4_u32(sb, 12);
        let free_inodes = ext4_u32(sb, 16);
        let first_ino = ext4_u32(sb, 84);
        let inode_size = ext4_u16(sb, 88);
        let ro_compat = ext4_u32(sb, 100);
        let gd_block_bitmap = ext4_u32(gd_block, 0);
        let gd_inode_bitmap = ext4_u32(gd_block, 4);
        let gd_inode_table = ext4_u32(gd_block, 8);
        let gd_free_blocks = ext4_u16(gd_block, 12);
        let gd_free_inodes = ext4_u16(gd_block, 14);
        let gd_used_dirs = ext4_u16(gd_block, 16);
        if inodes_count < 16
            || blocks_count < 16
            || u64::from(blocks_count) > vol_blocks
            || !(inode_size == 128 || inode_size == 256)
            || first_ino < 11
            || first_ino > inodes_count
            || gd_block_bitmap >= blocks_count
            || gd_inode_bitmap >= blocks_count
            || gd_inode_table >= blocks_count
        {
            return Err("ext4_super");
        }
        let parsed = Self {
            inodes_count,
            blocks_count,
            free_blocks,
            free_inodes,
            first_ino,
            inode_size,
            ro_compat,
            gd_block_bitmap,
            gd_inode_bitmap,
            gd_inode_table,
            gd_free_blocks,
            gd_free_inodes,
            gd_used_dirs,
        };
        if gd_inode_table
            .checked_add(parsed.inode_table_blocks())
            .is_none_or(|end| end >= blocks_count)
        {
            return Err("ext4_super");
        }
        Ok(parsed)
    }
}

fn ext4_slice_extent(
    data_first_lba: u64,
    data_blocks: u64,
) -> Result<(u64, u64, u64), &'static str> {
    if data_blocks < EXT4_DATA_OFFSET_SECTORS + 16 * EXT4_SECTORS_PER_BLOCK {
        return Err("ext4_no_dev");
    }
    let first = data_first_lba
        .checked_add(EXT4_DATA_OFFSET_SECTORS)
        .ok_or("ext4_no_dev")?;
    let usable_sectors = data_blocks - EXT4_DATA_OFFSET_SECTORS;
    let vol_blocks = usable_sectors / EXT4_SECTORS_PER_BLOCK;
    Ok((first, vol_blocks * EXT4_SECTORS_PER_BLOCK, vol_blocks))
}

#[inline(never)]
fn ext4_read_block<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    ext4_first_lba: u64,
    ext4_sectors: u64,
    blk_idx: u32,
    dst: &mut [u8],
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    if dst.len() != EXT4_BLOCK_BYTES {
        return Err("ext4_io");
    }
    let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
        .map_err(|_| "ext4_io")?;
    let volume = blockd
        .mint_or_replace_volume(
            0,
            ext4_first_lba,
            ext4_sectors,
            VOL_RIGHT_READ,
            None,
            budget,
        )
        .map_err(|_| "ext4_io")?;
    let sqe = BlockSqe {
        op: BlockOp::Read,
        flags: 0,
        priority: IoPriority::Normal,
        volume_slot: volume.slot_index,
        volume_gen: volume.volume_gen,
        lba: u64::from(blk_idx) * EXT4_SECTORS_PER_BLOCK,
        blocks: EXT4_SECTORS_PER_BLOCK as u32,
        region_id: 0,
        trace_id: 0,
        user_data: 1,
    };
    let read = blockd
        .submit_read(0, sqe, dst, budget)
        .map_err(|_| "ext4_io")?;
    if read.status != BlockStatus::Ok || read.bytes_transferred != EXT4_BLOCK_BYTES as u32 {
        return Err("ext4_io");
    }
    Ok(())
}

#[inline(never)]
fn ext4_write_block_fua<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    ext4_first_lba: u64,
    ext4_sectors: u64,
    blk_idx: u32,
    src: &[u8],
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    if src.len() != EXT4_BLOCK_BYTES {
        return Err("ext4_io");
    }
    let base_lba = u64::from(blk_idx) * EXT4_SECTORS_PER_BLOCK;
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    for sec in 0..EXT4_SECTORS_PER_BLOCK {
        let mut record = [0u8; SECTOR];
        let off = sec as usize * SECTOR;
        record.copy_from_slice(&src[off..off + SECTOR]);
        let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
            .map_err(|_| "ext4_io")?;
        let volume = blockd
            .mint_or_replace_volume(0, ext4_first_lba, ext4_sectors, rights, Some(1), budget)
            .map_err(|_| "ext4_io")?;
        let sqe = |op, flags, user_data| BlockSqe {
            op,
            flags,
            priority: IoPriority::Normal,
            volume_slot: volume.slot_index,
            volume_gen: volume.volume_gen,
            lba: base_lba + sec,
            blocks: 1,
            region_id: 0,
            trace_id: 0,
            user_data,
        };
        let (Some(transfer), None) = blockd
            .submit_write_block(
                0,
                sqe(BlockOp::Write, SQE_FLAG_FUA, 1),
                record,
                true,
                false,
                budget,
            )
            .map_err(|_| "ext4_io")?
        else {
            return Err("ext4_io");
        };
        blockd
            .submit_flush(0, sqe(BlockOp::Flush, 0, 2), budget)
            .map_err(|_| "ext4_io")?;
        blockd
            .confirm_shard_persistence(transfer, budget)
            .map_err(|_| "ext4_io")?;
        let ok_order = blockd
            .completions()
            .iter()
            .map(|c| (c.user_data, c.status, c.bytes_transferred))
            .eq([(1, BlockStatus::Ok, SECTOR as u32), (2, BlockStatus::Ok, 0)]);
        if !ok_order {
            return Err("ext4_io");
        }
        let mut back = [0u8; SECTOR];
        let readback = blockd
            .submit_read(0, sqe(BlockOp::Read, 0, 3), &mut back, budget)
            .map_err(|_| "ext4_io")?;
        if (readback.status, readback.bytes_transferred) != (BlockStatus::Ok, SECTOR as u32)
            || back != record
        {
            return Err("ext4_io");
        }
    }
    Ok(())
}

fn ext4_inode_loc(sb: Ext4Super, ino: u32) -> Result<(u32, usize), &'static str> {
    if ino == 0 || ino > sb.inodes_count {
        return Err("ext4_ino");
    }
    let byte_off = (ino as usize - 1) * usize::from(sb.inode_size);
    let blk = sb
        .gd_inode_table
        .checked_add((byte_off / EXT4_BLOCK_BYTES) as u32)
        .ok_or("ext4_ino")?;
    if blk >= sb.blocks_count {
        return Err("ext4_ino");
    }
    Ok((blk, byte_off % EXT4_BLOCK_BYTES))
}

/// Decode up to 4 inline depth-0 ext4 extents `(start_blk, block_len)` from an inode.
fn ext4_inode_extents(inode: &[u8], blocks_count: u32) -> ([(u32, u16); 4], usize) {
    let mut out = [(0u32, 0u16); 4];
    let flags = ext4_u32(inode, 32);
    if flags & EXT4_EXTENTS_FL != 0 {
        let eh_magic = ext4_u16(inode, 40);
        let eh_entries = usize::from(ext4_u16(inode, 42));
        let eh_depth = ext4_u16(inode, 46);
        if eh_magic != EXT4_EXTENT_MAGIC || eh_depth != 0 || eh_entries == 0 || eh_entries > 4 {
            return (out, 0);
        }
        let mut count = 0usize;
        for i in 0..eh_entries {
            let off = 52 + i * 12;
            let ee_len = ext4_u16(inode, off + 4) & 0x7FFF;
            let ee_hi = ext4_u16(inode, off + 6);
            let ee_lo = ext4_u32(inode, off + 8);
            if ee_hi != 0 || ee_len == 0 || ee_lo == 0 {
                return (out, 0);
            }
            if ee_lo
                .checked_add(u32::from(ee_len))
                .is_none_or(|e| e > blocks_count)
            {
                return (out, 0);
            }
            out[count] = (ee_lo, ee_len);
            count += 1;
        }
        (out, count)
    } else {
        let blk = ext4_u32(inode, 40);
        if blk > 0 && blk < blocks_count {
            out[0] = (blk, 1);
            (out, 1)
        } else {
            (out, 0)
        }
    }
}

fn ext4_inode_first_block(inode: &[u8], blocks_count: u32) -> Option<u32> {
    let (exts, n) = ext4_inode_extents(inode, blocks_count);
    (n > 0).then_some(exts[0].0)
}

fn ext4_find_in_dir(dir_block: &[u8], name: &[u8]) -> Option<u32> {
    let mut pos = 0usize;
    while pos + 8 <= dir_block.len() {
        let ino = ext4_u32(dir_block, pos);
        let rec_len = usize::from(ext4_u16(dir_block, pos + 4));
        let name_len = usize::from(dir_block[pos + 6]);
        if rec_len < 8 || !rec_len.is_multiple_of(4) || pos + rec_len > dir_block.len() {
            return None;
        }
        if ino != 0 && 8 + name_len <= rec_len && &dir_block[pos + 8..pos + 8 + name_len] == name {
            return Some(ino);
        }
        pos += rec_len;
    }
    None
}

fn ext4_find_in_dir_with_type(dir_block: &[u8], name: &[u8]) -> Option<(u32, u8, usize)> {
    let mut pos = 0usize;
    while pos + 8 <= dir_block.len() {
        let ino = ext4_u32(dir_block, pos);
        let rec_len = usize::from(ext4_u16(dir_block, pos + 4));
        let name_len = usize::from(dir_block[pos + 6]);
        let ftype = dir_block[pos + 7];
        if rec_len < 8 || !rec_len.is_multiple_of(4) || pos + rec_len > dir_block.len() {
            return None;
        }
        if ino != 0 && 8 + name_len <= rec_len && &dir_block[pos + 8..pos + 8 + name_len] == name {
            return Some((ino, ftype, pos));
        }
        pos += rec_len;
    }
    None
}

fn ext4_append_dir_entry_typed(
    dir_block: &mut [u8],
    ino: u32,
    ftype: u8,
    name: &[u8],
) -> Result<(), &'static str> {
    let need = (8 + name.len() + 3) & !3;
    let mut pos = 0usize;
    while pos + 8 <= dir_block.len() {
        let cur_ino = ext4_u32(dir_block, pos);
        let rec_len = usize::from(ext4_u16(dir_block, pos + 4));
        let cur_name_len = usize::from(dir_block[pos + 6]);
        if rec_len < 8 || !rec_len.is_multiple_of(4) || pos + rec_len > dir_block.len() {
            return Err("ext4_dir");
        }
        let used = if cur_ino == 0 {
            0
        } else {
            (8 + cur_name_len + 3) & !3
        };
        if rec_len >= used + need {
            let new_pos = pos + used;
            let new_rec_len = rec_len - used;
            if used > 0 {
                ext4_put_u16(dir_block, pos + 4, used as u16);
            }
            ext4_put_u32(dir_block, new_pos, ino);
            ext4_put_u16(dir_block, new_pos + 4, new_rec_len as u16);
            dir_block[new_pos + 6] = name.len() as u8;
            dir_block[new_pos + 7] = ftype;
            dir_block[new_pos + 8..new_pos + 8 + name.len()].copy_from_slice(name);
            return Ok(());
        }
        pos += rec_len;
    }
    Err("ext4_nospc")
}

fn ext4_remove_dir_entry(dir_block: &mut [u8], name: &[u8]) -> Result<u32, &'static str> {
    let mut pos = 0usize;
    let mut prev_pos: Option<usize> = None;
    while pos + 8 <= dir_block.len() {
        let ino = ext4_u32(dir_block, pos);
        let rec_len = usize::from(ext4_u16(dir_block, pos + 4));
        let name_len = usize::from(dir_block[pos + 6]);
        if rec_len < 8 || !rec_len.is_multiple_of(4) || pos + rec_len > dir_block.len() {
            return Err("ext4_dir");
        }
        if ino != 0 && 8 + name_len <= rec_len && &dir_block[pos + 8..pos + 8 + name_len] == name {
            if let Some(p) = prev_pos {
                let prev_len = usize::from(ext4_u16(dir_block, p + 4));
                ext4_put_u16(dir_block, p + 4, (prev_len + rec_len) as u16);
            } else {
                ext4_put_u32(dir_block, pos, 0);
            }
            return Ok(ino);
        }
        prev_pos = Some(pos);
        pos += rec_len;
    }
    Err("enoent")
}

fn ext4_dir_is_empty(dir_block: &[u8]) -> Result<bool, &'static str> {
    let mut pos = 0usize;
    while pos + 8 <= dir_block.len() {
        let ino = ext4_u32(dir_block, pos);
        let rec_len = usize::from(ext4_u16(dir_block, pos + 4));
        let name_len = usize::from(dir_block[pos + 6]);
        if rec_len < 8 || !rec_len.is_multiple_of(4) || pos + rec_len > dir_block.len() {
            return Err("ext4_dir");
        }
        if ino != 0 && 8 + name_len <= rec_len {
            let nm = &dir_block[pos + 8..pos + 8 + name_len];
            if nm != b"." && nm != b".." {
                return Ok(false);
            }
        }
        pos += rec_len;
    }
    Ok(true)
}

fn ext4_alloc_bit(bitmap: &mut [u8], start: u32, end_excl: u32) -> Option<u32> {
    for bit in start..end_excl {
        let byte = (bit / 8) as usize;
        let mask = 1u8 << (bit % 8);
        if byte < bitmap.len() && (bitmap[byte] & mask) == 0 {
            bitmap[byte] |= mask;
            return Some(bit);
        }
    }
    None
}

fn ext4_alloc_contiguous(bitmap: &mut [u8], start: u32, end_excl: u32, need: u32) -> Option<u32> {
    if need == 0 || start.checked_add(need).is_none_or(|e| e > end_excl) {
        return None;
    }
    let mut run_start = start;
    let mut run_len = 0u32;
    for bit in start..end_excl {
        let byte = (bit / 8) as usize;
        let mask = 1u8 << (bit % 8);
        if byte < bitmap.len() && (bitmap[byte] & mask) == 0 {
            if run_len == 0 {
                run_start = bit;
            }
            run_len += 1;
            if run_len == need {
                for b in run_start..run_start + need {
                    bitmap[(b / 8) as usize] |= 1u8 << (b % 8);
                }
                return Some(run_start);
            }
        } else {
            run_len = 0;
        }
    }
    None
}

fn ext4_free_bit(bitmap: &mut [u8], bit: u32) -> bool {
    let byte = (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    if byte < bitmap.len() && (bitmap[byte] & mask) != 0 {
        bitmap[byte] &= !mask;
        true
    } else {
        false
    }
}

/// Resolve a directory path (`""` = root dir inode 2, or `"sub/dir"`) to `(dir_ino, dir_data_blk)`.
#[inline(never)]
fn ext4_resolve_dir<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    first: u64,
    sectors: u64,
    sb: Ext4Super,
    dir_rel: &str,
    scratch: &mut [u8],
    budget: &mut AllocBudget,
) -> Result<(u32, u32), &'static str> {
    let mut cur_ino = EXT4_ROOT_INO;
    let inode_sz = usize::from(sb.inode_size);
    let read_dir_blk = |backend: &mut B,
                        ino: u32,
                        buf: &mut [u8],
                        budget: &mut AllocBudget|
     -> Result<u32, &'static str> {
        let (ino_blk, ino_off) = ext4_inode_loc(sb, ino)?;
        ext4_read_block(backend, first, sectors, ino_blk, buf, budget)?;
        let inode = &buf[ino_off..ino_off + inode_sz];
        if (ext4_u16(inode, 0) & 0xF000) != 0x4000 {
            return Err("enotdir");
        }
        ext4_inode_first_block(inode, sb.blocks_count).ok_or("ext4_dir")
    };
    let mut cur_blk = read_dir_blk(backend, cur_ino, scratch, budget)?;
    if dir_rel.is_empty() {
        return Ok((cur_ino, cur_blk));
    }
    for comp in dir_rel.split('/') {
        if !valid_ext4_name(comp) {
            return Err("bad_arg");
        }
        ext4_read_block(backend, first, sectors, cur_blk, scratch, budget)?;
        let next_ino = ext4_find_in_dir(scratch, comp.as_bytes()).ok_or("enoent")?;
        cur_blk = read_dir_blk(backend, next_ino, scratch, budget)?;
        cur_ino = next_ino;
    }
    Ok((cur_ino, cur_blk))
}

#[inline(never)]
fn ext4_flush_sb_gd<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    first: u64,
    sectors: u64,
    sb: Ext4Super,
    sb_blk: &mut [u8],
    gd_blk: &mut [u8],
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    ext4_put_u32(sb_blk, 1024 + 12, sb.free_blocks);
    ext4_put_u32(sb_blk, 1024 + 16, sb.free_inodes);
    ext4_put_u16(gd_blk, 12, sb.gd_free_blocks);
    ext4_put_u16(gd_blk, 14, sb.gd_free_inodes);
    ext4_put_u16(gd_blk, 16, sb.gd_used_dirs);
    ext4_write_block_fua(backend, first, sectors, 1, gd_blk, budget)?;
    ext4_write_block_fua(backend, first, sectors, 0, sb_blk, budget)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn ext4_free_inode_blocks_and_ino<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    first: u64,
    sectors: u64,
    sb: &mut Ext4Super,
    sb_blk: &mut [u8],
    gd_blk: &mut [u8],
    ino: u32,
    is_dir: bool,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    let mut work = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (ino_blk, ino_off) = ext4_inode_loc(*sb, ino)?;
    ext4_read_block(backend, first, sectors, ino_blk, &mut work, budget)?;
    let inode_sz = usize::from(sb.inode_size);
    let (exts, ext_cnt) = ext4_inode_extents(&work[ino_off..ino_off + inode_sz], sb.blocks_count);
    work[ino_off..ino_off + inode_sz].fill(0);
    ext4_write_block_fua(backend, first, sectors, ino_blk, &work, budget)?;

    if ext_cnt > 0 {
        ext4_read_block(
            backend,
            first,
            sectors,
            sb.gd_block_bitmap,
            &mut work,
            budget,
        )?;
        let mut freed = 0u32;
        for &(start_b, len_b) in &exts[..ext_cnt] {
            for b in start_b..start_b + u32::from(len_b) {
                if ext4_free_bit(&mut work, b) {
                    freed += 1;
                }
            }
        }
        ext4_write_block_fua(backend, first, sectors, sb.gd_block_bitmap, &work, budget)?;
        sb.free_blocks = sb.free_blocks.saturating_add(freed);
        sb.gd_free_blocks = sb.gd_free_blocks.saturating_add(freed as u16);
    }

    ext4_read_block(
        backend,
        first,
        sectors,
        sb.gd_inode_bitmap,
        &mut work,
        budget,
    )?;
    if ext4_free_bit(&mut work, ino - 1) {
        sb.free_inodes = sb.free_inodes.saturating_add(1);
        sb.gd_free_inodes = sb.gd_free_inodes.saturating_add(1);
    }
    ext4_write_block_fua(backend, first, sectors, sb.gd_inode_bitmap, &work, budget)?;
    if is_dir {
        sb.gd_used_dirs = sb.gd_used_dirs.saturating_sub(1);
    }
    ext4_flush_sb_gd(backend, first, sectors, *sb, sb_blk, gd_blk, budget)
}

#[inline(never)]
fn ext4_probe_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    budget: &mut AllocBudget,
) -> Result<bool, &'static str> {
    let Ok((first, sectors, vol_blocks)) = ext4_slice_extent(data_first_lba, data_blocks) else {
        return Ok(false);
    };
    let Some(mut sb_blk) = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget) else {
        return Err("ext4_mem");
    };
    let Some(mut gd_blk) = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget) else {
        return Err("ext4_mem");
    };
    if ext4_read_block(backend, first, sectors, 0, &mut sb_blk, budget).is_err()
        || ext4_read_block(backend, first, sectors, 1, &mut gd_blk, budget).is_err()
    {
        return Ok(false);
    }
    Ok(Ext4Super::parse(&sb_blk, &gd_blk, vol_blocks).is_ok())
}

#[inline(never)]
fn ext4_stat_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    rel_path: &str,
    budget: &mut AllocBudget,
) -> Result<Ext4Stat, &'static str> {
    let (first, sectors, vol_blocks) = ext4_slice_extent(data_first_lba, data_blocks)?;
    let mut sb_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let mut gd_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(backend, first, sectors, 0, &mut sb_blk, budget)?;
    ext4_read_block(backend, first, sectors, 1, &mut gd_blk, budget)?;
    let sb = Ext4Super::parse(&sb_blk, &gd_blk, vol_blocks)?;
    drop(sb_blk);
    drop(gd_blk);

    let mut blk_buf = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let target_ino = if rel_path.is_empty() {
        EXT4_ROOT_INO
    } else {
        let (parent_rel, leaf) = ext4_split_parent(rel_path).ok_or("bad_arg")?;
        let (_, dir_blk_nr) = ext4_resolve_dir(
            backend,
            first,
            sectors,
            sb,
            parent_rel,
            &mut blk_buf,
            budget,
        )?;
        ext4_read_block(backend, first, sectors, dir_blk_nr, &mut blk_buf, budget)?;
        ext4_find_in_dir(&blk_buf, leaf.as_bytes()).ok_or("enoent")?
    };
    let (ino_blk, ino_off) = ext4_inode_loc(sb, target_ino)?;
    ext4_read_block(backend, first, sectors, ino_blk, &mut blk_buf, budget)?;
    let inode = &blk_buf[ino_off..ino_off + usize::from(sb.inode_size)];
    Ok(Ext4Stat {
        ino: target_ino,
        mode: ext4_u16(inode, 0),
        nlink: ext4_u16(inode, 26),
        size: ext4_u32(inode, 4),
        blocks_512: ext4_u32(inode, 28),
    })
}

#[inline(never)]
fn ext4_list_dir_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    dir_rel: &str,
    budget: &mut AllocBudget,
) -> Result<Vec<Ext4DirEntry>, &'static str> {
    if !dir_rel.is_empty() && !valid_ext4_relpath(dir_rel) {
        return Err("bad_arg");
    }
    let (first, sectors, vol_blocks) = ext4_slice_extent(data_first_lba, data_blocks)?;
    let mut sb_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let mut gd_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(backend, first, sectors, 0, &mut sb_blk, budget)?;
    ext4_read_block(backend, first, sectors, 1, &mut gd_blk, budget)?;
    let sb = Ext4Super::parse(&sb_blk, &gd_blk, vol_blocks)?;
    drop(sb_blk);
    drop(gd_blk);

    let mut blk_buf = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (_, dir_blk_nr) =
        ext4_resolve_dir(backend, first, sectors, sb, dir_rel, &mut blk_buf, budget)?;
    ext4_read_block(backend, first, sectors, dir_blk_nr, &mut blk_buf, budget)?;

    budget.charge().map_err(|_| "ext4_mem")?;
    let mut entries = Vec::new();
    entries.try_reserve_exact(32).map_err(|_| "ext4_mem")?;
    let mut pos = 0usize;
    while pos + 8 <= blk_buf.len() && entries.len() < 32 {
        let ino = ext4_u32(&blk_buf, pos);
        let rec_len = usize::from(ext4_u16(&blk_buf, pos + 4));
        let name_len = usize::from(blk_buf[pos + 6]);
        let ftype = blk_buf[pos + 7];
        if rec_len < 8 || !rec_len.is_multiple_of(4) || pos + rec_len > blk_buf.len() {
            return Err("ext4_dir");
        }
        if ino != 0 && name_len > 0 && name_len <= 64 && 8 + name_len <= rec_len {
            let mut nm = [0u8; 64];
            nm[..name_len].copy_from_slice(&blk_buf[pos + 8..pos + 8 + name_len]);
            entries.push(Ext4DirEntry {
                ino,
                file_type: ftype,
                name: nm,
                name_len: name_len as u8,
            });
        }
        pos += rec_len;
    }
    Ok(entries)
}

#[inline(never)]
fn ext4_read_file_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    rel_path: &str,
    out: &mut [u8],
    budget: &mut AllocBudget,
) -> Result<usize, &'static str> {
    let (parent_rel, leaf) = ext4_split_parent(rel_path).ok_or("bad_arg")?;
    let (first, sectors, vol_blocks) = ext4_slice_extent(data_first_lba, data_blocks)?;
    let mut sb_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let mut gd_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(backend, first, sectors, 0, &mut sb_blk, budget)?;
    ext4_read_block(backend, first, sectors, 1, &mut gd_blk, budget)?;
    let sb = Ext4Super::parse(&sb_blk, &gd_blk, vol_blocks)?;
    drop(sb_blk);
    drop(gd_blk);

    let mut blk_buf = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (_, dir_blk_nr) = ext4_resolve_dir(
        backend,
        first,
        sectors,
        sb,
        parent_rel,
        &mut blk_buf,
        budget,
    )?;
    ext4_read_block(backend, first, sectors, dir_blk_nr, &mut blk_buf, budget)?;
    let target_ino = ext4_find_in_dir(&blk_buf, leaf.as_bytes()).ok_or("enoent")?;

    let (ino_blk, ino_off) = ext4_inode_loc(sb, target_ino)?;
    ext4_read_block(backend, first, sectors, ino_blk, &mut blk_buf, budget)?;
    let inode = &blk_buf[ino_off..ino_off + usize::from(sb.inode_size)];
    let mode = ext4_u16(inode, 0);
    if (mode & 0xF000) == 0x4000 {
        return Err("eisdir");
    }
    if (mode & 0xF000) != 0x8000 {
        return Err("ext4_type");
    }
    let size = (ext4_u32(inode, 4) as usize).min(EXT4_MAX_FILE_BYTES);
    let target_len = size.min(out.len());
    if target_len == 0 {
        return Ok(0);
    }
    let (exts, ext_cnt) = ext4_inode_extents(inode, sb.blocks_count);
    if ext_cnt == 0 {
        return Err("ext4_extent");
    }
    let mut copied = 0usize;
    'outer: for &(start_blk, blk_len) in &exts[..ext_cnt] {
        for rel_b in 0..u32::from(blk_len) {
            if copied >= target_len {
                break 'outer;
            }
            ext4_read_block(
                backend,
                first,
                sectors,
                start_blk + rel_b,
                &mut blk_buf,
                budget,
            )?;
            let take = (target_len - copied).min(EXT4_BLOCK_BYTES);
            out[copied..copied + take].copy_from_slice(&blk_buf[..take]);
            copied += take;
        }
    }
    Ok(copied)
}

#[inline(never)]
fn ext4_write_sync_file_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    rel_path: &str,
    data: &[u8],
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    let (parent_rel, leaf) = ext4_split_parent(rel_path).ok_or("bad_arg")?;
    if data.len() > EXT4_MAX_FILE_BYTES {
        return Err("bad_arg");
    }
    let (first, sectors, vol_blocks) = ext4_slice_extent(data_first_lba, data_blocks)?;
    let mut sb_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let mut gd_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(backend, first, sectors, 0, &mut sb_blk, budget)?;
    ext4_read_block(backend, first, sectors, 1, &mut gd_blk, budget)?;
    let mut sb = Ext4Super::parse(&sb_blk, &gd_blk, vol_blocks)?;
    if (sb.ro_compat & EXT4_RO_COMPAT_METADATA_CSUM) != 0 {
        return Err("ext4_csum");
    }

    let mut dir_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (_, dir_blk_nr) = ext4_resolve_dir(
        backend,
        first,
        sectors,
        sb,
        parent_rel,
        &mut dir_blk,
        budget,
    )?;
    ext4_read_block(backend, first, sectors, dir_blk_nr, &mut dir_blk, budget)?;
    let existing = ext4_find_in_dir(&dir_blk, leaf.as_bytes());
    let need_blocks = data.len().div_ceil(EXT4_BLOCK_BYTES).max(1) as u32;

    let write_data_run = |backend: &mut B,
                          start_blk: u32,
                          data: &[u8],
                          need_blocks: u32,
                          budget: &mut AllocBudget|
     -> Result<(), &'static str> {
        let mut file_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
        for b in 0..need_blocks {
            file_blk.fill(0);
            let off = b as usize * EXT4_BLOCK_BYTES;
            if off < data.len() {
                let take = (data.len() - off).min(EXT4_BLOCK_BYTES);
                file_blk[..take].copy_from_slice(&data[off..off + take]);
            }
            ext4_write_block_fua(backend, first, sectors, start_blk + b, &file_blk, budget)?;
        }
        Ok(())
    };

    let put_file_extent = |inode: &mut [u8], size: usize, start_blk: u32, blk_cnt: u32| {
        ext4_put_u32(inode, 4, size as u32);
        ext4_put_u32(inode, 28, blk_cnt * EXT4_SECTORS_PER_BLOCK as u32);
        ext4_put_u32(inode, 32, EXT4_EXTENTS_FL);
        ext4_put_u16(inode, 40, EXT4_EXTENT_MAGIC);
        ext4_put_u16(inode, 42, 1);
        ext4_put_u16(inode, 44, 4);
        ext4_put_u16(inode, 46, 0);
        ext4_put_u32(inode, 52, 0);
        ext4_put_u16(inode, 56, blk_cnt as u16);
        ext4_put_u16(inode, 58, 0);
        ext4_put_u32(inode, 60, start_blk);
    };

    if let Some(ino) = existing {
        drop(dir_blk);
        let mut work_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
        let (ino_blk_nr, ino_off) = ext4_inode_loc(sb, ino)?;
        ext4_read_block(backend, first, sectors, ino_blk_nr, &mut work_blk, budget)?;
        let inode_sz = usize::from(sb.inode_size);
        let mode = ext4_u16(&work_blk[ino_off..ino_off + inode_sz], 0);
        if (mode & 0xF000) == 0x4000 {
            return Err("eisdir");
        }
        if (mode & 0xF000) != 0x8000 {
            return Err("ext4_type");
        }
        let (old_exts, old_cnt) =
            ext4_inode_extents(&work_blk[ino_off..ino_off + inode_sz], sb.blocks_count);
        let reuse = old_cnt == 1 && u32::from(old_exts[0].1) == need_blocks;
        if reuse {
            let start_blk = old_exts[0].0;
            write_data_run(backend, start_blk, data, need_blocks, budget)?;
            put_file_extent(
                &mut work_blk[ino_off..ino_off + inode_sz],
                data.len(),
                start_blk,
                need_blocks,
            );
            ext4_write_block_fua(backend, first, sectors, ino_blk_nr, &work_blk, budget)?;
            return Ok(());
        }
        // Allocate a fresh contiguous extent first (crash-safe copy-on-write),
        // write data -> update inode -> then free old blocks and update SB/GD0!
        let mut bmp = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
        ext4_read_block(
            backend,
            first,
            sectors,
            sb.gd_block_bitmap,
            &mut bmp,
            budget,
        )?;
        let start_search = sb.gd_inode_table + sb.inode_table_blocks();
        let new_blk = ext4_alloc_contiguous(&mut bmp, start_search, sb.blocks_count, need_blocks)
            .ok_or("ext4_nospc")?;
        ext4_write_block_fua(backend, first, sectors, sb.gd_block_bitmap, &bmp, budget)?;
        write_data_run(backend, new_blk, data, need_blocks, budget)?;
        put_file_extent(
            &mut work_blk[ino_off..ino_off + inode_sz],
            data.len(),
            new_blk,
            need_blocks,
        );
        ext4_write_block_fua(backend, first, sectors, ino_blk_nr, &work_blk, budget)?;
        drop(work_blk);

        let mut freed = 0u32;
        for &(s, l) in &old_exts[..old_cnt] {
            for b in s..s + u32::from(l) {
                if ext4_free_bit(&mut bmp, b) {
                    freed += 1;
                }
            }
        }
        if freed > 0 {
            ext4_write_block_fua(backend, first, sectors, sb.gd_block_bitmap, &bmp, budget)?;
        }
        drop(bmp);
        sb.free_blocks = sb
            .free_blocks
            .saturating_sub(need_blocks)
            .saturating_add(freed);
        sb.gd_free_blocks = sb
            .gd_free_blocks
            .saturating_sub(need_blocks as u16)
            .saturating_add(freed as u16);
        ext4_flush_sb_gd(
            backend,
            first,
            sectors,
            sb,
            &mut sb_blk,
            &mut gd_blk,
            budget,
        )?;
        return Ok(());
    }

    // Create new regular file: allocate inode + contiguous data run,
    // write data -> inode -> bitmaps/SB -> publish dir entry last.
    let mut ibmp = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(
        backend,
        first,
        sectors,
        sb.gd_inode_bitmap,
        &mut ibmp,
        budget,
    )?;
    let bit = ext4_alloc_bit(&mut ibmp, sb.first_ino - 1, sb.inodes_count).ok_or("ext4_nospc")?;
    let new_ino = bit + 1;

    let mut bbmp = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(
        backend,
        first,
        sectors,
        sb.gd_block_bitmap,
        &mut bbmp,
        budget,
    )?;
    let start_search = sb.gd_inode_table + sb.inode_table_blocks();
    let data_blk_nr = ext4_alloc_contiguous(&mut bbmp, start_search, sb.blocks_count, need_blocks)
        .ok_or("ext4_nospc")?;
    ext4_write_block_fua(backend, first, sectors, sb.gd_block_bitmap, &bbmp, budget)?;
    drop(bbmp);
    sb.free_blocks = sb.free_blocks.saturating_sub(need_blocks);
    sb.gd_free_blocks = sb.gd_free_blocks.saturating_sub(need_blocks as u16);

    // 1. Write file data blocks durably.
    write_data_run(backend, data_blk_nr, data, need_blocks, budget)?;

    // 2. Write new regular file inode with valid ext4 extent tree.
    let mut work_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (ino_blk_nr, ino_off) = ext4_inode_loc(sb, new_ino)?;
    ext4_read_block(backend, first, sectors, ino_blk_nr, &mut work_blk, budget)?;
    let inode_sz = usize::from(sb.inode_size);
    let inode = &mut work_blk[ino_off..ino_off + inode_sz];
    inode.fill(0);
    ext4_put_u16(inode, 0, 0x81A4); // S_IFREG | 0644
    ext4_put_u16(inode, 26, 1); // i_links_count = 1
    put_file_extent(inode, data.len(), data_blk_nr, need_blocks);
    ext4_write_block_fua(backend, first, sectors, ino_blk_nr, &work_blk, budget)?;
    drop(work_blk);

    // 3. Persist inode bitmap + updated free counts in GD0 + Superblock.
    ext4_write_block_fua(backend, first, sectors, sb.gd_inode_bitmap, &ibmp, budget)?;
    drop(ibmp);
    sb.free_inodes = sb.free_inodes.saturating_sub(1);
    sb.gd_free_inodes = sb.gd_free_inodes.saturating_sub(1);
    ext4_flush_sb_gd(
        backend,
        first,
        sectors,
        sb,
        &mut sb_blk,
        &mut gd_blk,
        budget,
    )?;

    // 4. Publish directory entry last (crash-safe ordering).
    ext4_append_dir_entry_typed(&mut dir_blk, new_ino, EXT4_FT_REG_FILE, leaf.as_bytes())?;
    ext4_write_block_fua(backend, first, sectors, dir_blk_nr, &dir_blk, budget)?;
    Ok(())
}

#[inline(never)]
fn ext4_mkdir_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    rel_path: &str,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    let (parent_rel, leaf) = ext4_split_parent(rel_path).ok_or("bad_arg")?;
    let (first, sectors, vol_blocks) = ext4_slice_extent(data_first_lba, data_blocks)?;
    let mut sb_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let mut gd_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(backend, first, sectors, 0, &mut sb_blk, budget)?;
    ext4_read_block(backend, first, sectors, 1, &mut gd_blk, budget)?;
    let mut sb = Ext4Super::parse(&sb_blk, &gd_blk, vol_blocks)?;
    if (sb.ro_compat & EXT4_RO_COMPAT_METADATA_CSUM) != 0 {
        return Err("ext4_csum");
    }

    let mut pdir_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (parent_ino, parent_dir_blk_nr) = ext4_resolve_dir(
        backend,
        first,
        sectors,
        sb,
        parent_rel,
        &mut pdir_blk,
        budget,
    )?;
    ext4_read_block(
        backend,
        first,
        sectors,
        parent_dir_blk_nr,
        &mut pdir_blk,
        budget,
    )?;
    if ext4_find_in_dir(&pdir_blk, leaf.as_bytes()).is_some() {
        return Err("eexist");
    }

    let mut ibmp = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(
        backend,
        first,
        sectors,
        sb.gd_inode_bitmap,
        &mut ibmp,
        budget,
    )?;
    let new_ino =
        ext4_alloc_bit(&mut ibmp, sb.first_ino - 1, sb.inodes_count).ok_or("ext4_nospc")? + 1;

    let mut bbmp = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(
        backend,
        first,
        sectors,
        sb.gd_block_bitmap,
        &mut bbmp,
        budget,
    )?;
    let start_search = sb.gd_inode_table + sb.inode_table_blocks();
    let new_blk = ext4_alloc_bit(&mut bbmp, start_search, sb.blocks_count).ok_or("ext4_nospc")?;
    ext4_write_block_fua(backend, first, sectors, sb.gd_block_bitmap, &bbmp, budget)?;
    drop(bbmp);

    // 1. Initialize new directory block with "." and "..".
    let mut ndir = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_put_u32(&mut ndir, 0, new_ino);
    ext4_put_u16(&mut ndir, 4, 12);
    ndir[6] = 1;
    ndir[7] = EXT4_FT_DIR;
    ndir[8] = b'.';
    ext4_put_u32(&mut ndir, 12, parent_ino);
    ext4_put_u16(&mut ndir, 16, (EXT4_BLOCK_BYTES - 12) as u16);
    ndir[18] = 2;
    ndir[19] = EXT4_FT_DIR;
    ndir[20] = b'.';
    ndir[21] = b'.';
    ext4_write_block_fua(backend, first, sectors, new_blk, &ndir, budget)?;
    drop(ndir);

    // 2. Write new directory inode and increment parent i_links_count.
    let mut work = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (ino_blk, ino_off) = ext4_inode_loc(sb, new_ino)?;
    ext4_read_block(backend, first, sectors, ino_blk, &mut work, budget)?;
    let inode_sz = usize::from(sb.inode_size);
    let inode = &mut work[ino_off..ino_off + inode_sz];
    inode.fill(0);
    ext4_put_u16(inode, 0, 0x41ED); // S_IFDIR | 0755
    ext4_put_u32(inode, 4, EXT4_BLOCK_BYTES as u32);
    ext4_put_u16(inode, 26, 2); // "." and parent link
    ext4_put_u32(inode, 28, EXT4_SECTORS_PER_BLOCK as u32);
    ext4_put_u32(inode, 32, EXT4_EXTENTS_FL);
    ext4_put_u16(inode, 40, EXT4_EXTENT_MAGIC);
    ext4_put_u16(inode, 42, 1);
    ext4_put_u16(inode, 44, 4);
    ext4_put_u16(inode, 46, 0);
    ext4_put_u32(inode, 52, 0);
    ext4_put_u16(inode, 56, 1);
    ext4_put_u16(inode, 58, 0);
    ext4_put_u32(inode, 60, new_blk);
    ext4_write_block_fua(backend, first, sectors, ino_blk, &work, budget)?;

    let (pino_blk, pino_off) = ext4_inode_loc(sb, parent_ino)?;
    ext4_read_block(backend, first, sectors, pino_blk, &mut work, budget)?;
    let p_links = ext4_u16(&work[pino_off..pino_off + inode_sz], 26);
    ext4_put_u16(
        &mut work[pino_off..pino_off + inode_sz],
        26,
        p_links.saturating_add(1),
    );
    ext4_write_block_fua(backend, first, sectors, pino_blk, &work, budget)?;
    drop(work);

    // 3. Persist inode bitmap + SB/GD0 free counts & used_dirs.
    ext4_write_block_fua(backend, first, sectors, sb.gd_inode_bitmap, &ibmp, budget)?;
    drop(ibmp);
    sb.free_blocks = sb.free_blocks.saturating_sub(1);
    sb.gd_free_blocks = sb.gd_free_blocks.saturating_sub(1);
    sb.free_inodes = sb.free_inodes.saturating_sub(1);
    sb.gd_free_inodes = sb.gd_free_inodes.saturating_sub(1);
    sb.gd_used_dirs = sb.gd_used_dirs.saturating_add(1);
    ext4_flush_sb_gd(
        backend,
        first,
        sectors,
        sb,
        &mut sb_blk,
        &mut gd_blk,
        budget,
    )?;

    // 4. Publish directory entry in parent last.
    ext4_append_dir_entry_typed(&mut pdir_blk, new_ino, EXT4_FT_DIR, leaf.as_bytes())?;
    ext4_write_block_fua(
        backend,
        first,
        sectors,
        parent_dir_blk_nr,
        &pdir_blk,
        budget,
    )
}

#[inline(never)]
fn ext4_unlink_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    rel_path: &str,
    remove_dir: bool,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    let (parent_rel, leaf) = ext4_split_parent(rel_path).ok_or("bad_arg")?;
    let (first, sectors, vol_blocks) = ext4_slice_extent(data_first_lba, data_blocks)?;
    let mut sb_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let mut gd_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(backend, first, sectors, 0, &mut sb_blk, budget)?;
    ext4_read_block(backend, first, sectors, 1, &mut gd_blk, budget)?;
    let mut sb = Ext4Super::parse(&sb_blk, &gd_blk, vol_blocks)?;
    if (sb.ro_compat & EXT4_RO_COMPAT_METADATA_CSUM) != 0 {
        return Err("ext4_csum");
    }

    let mut pdir_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (parent_ino, parent_dir_blk_nr) = ext4_resolve_dir(
        backend,
        first,
        sectors,
        sb,
        parent_rel,
        &mut pdir_blk,
        budget,
    )?;
    ext4_read_block(
        backend,
        first,
        sectors,
        parent_dir_blk_nr,
        &mut pdir_blk,
        budget,
    )?;
    let target_ino = ext4_find_in_dir(&pdir_blk, leaf.as_bytes()).ok_or("enoent")?;

    let mut work = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (tino_blk, tino_off) = ext4_inode_loc(sb, target_ino)?;
    ext4_read_block(backend, first, sectors, tino_blk, &mut work, budget)?;
    let inode_sz = usize::from(sb.inode_size);
    let mode = ext4_u16(&work[tino_off..tino_off + inode_sz], 0);
    let is_dir = (mode & 0xF000) == 0x4000;
    if is_dir && !remove_dir {
        return Err("eisdir");
    }
    if !is_dir && remove_dir {
        return Err("enotdir");
    }
    if is_dir {
        let child_blk =
            ext4_inode_first_block(&work[tino_off..tino_off + inode_sz], sb.blocks_count)
                .ok_or("ext4_dir")?;
        ext4_read_block(backend, first, sectors, child_blk, &mut work, budget)?;
        if !ext4_dir_is_empty(&work)? {
            return Err("enotempty");
        }
    }

    // 1. Remove directory entry from parent durably first (unreachable after crash).
    ext4_remove_dir_entry(&mut pdir_blk, leaf.as_bytes())?;
    ext4_write_block_fua(
        backend,
        first,
        sectors,
        parent_dir_blk_nr,
        &pdir_blk,
        budget,
    )?;
    drop(pdir_blk);

    if is_dir {
        let (pino_blk, pino_off) = ext4_inode_loc(sb, parent_ino)?;
        ext4_read_block(backend, first, sectors, pino_blk, &mut work, budget)?;
        let p_links = ext4_u16(&work[pino_off..pino_off + inode_sz], 26);
        ext4_put_u16(
            &mut work[pino_off..pino_off + inode_sz],
            26,
            p_links.saturating_sub(1),
        );
        ext4_write_block_fua(backend, first, sectors, pino_blk, &work, budget)?;
    }
    drop(work);

    // 2. Free inode, its data blocks, and update bitmaps + SB/GD0.
    ext4_free_inode_blocks_and_ino(
        backend,
        first,
        sectors,
        &mut sb,
        &mut sb_blk,
        &mut gd_blk,
        target_ino,
        is_dir,
        budget,
    )
}

#[inline(never)]
fn ext4_rename_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    old_rel: &str,
    new_rel: &str,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    let (old_parent_rel, old_leaf) = ext4_split_parent(old_rel).ok_or("bad_arg")?;
    let (new_parent_rel, new_leaf) = ext4_split_parent(new_rel).ok_or("bad_arg")?;
    let (first, sectors, vol_blocks) = ext4_slice_extent(data_first_lba, data_blocks)?;
    let mut sb_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let mut gd_blk = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    ext4_read_block(backend, first, sectors, 0, &mut sb_blk, budget)?;
    ext4_read_block(backend, first, sectors, 1, &mut gd_blk, budget)?;
    let mut sb = Ext4Super::parse(&sb_blk, &gd_blk, vol_blocks)?;
    if (sb.ro_compat & EXT4_RO_COMPAT_METADATA_CSUM) != 0 {
        return Err("ext4_csum");
    }

    let mut old_dir = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (old_parent_ino, old_dir_blk_nr) = ext4_resolve_dir(
        backend,
        first,
        sectors,
        sb,
        old_parent_rel,
        &mut old_dir,
        budget,
    )?;
    ext4_read_block(
        backend,
        first,
        sectors,
        old_dir_blk_nr,
        &mut old_dir,
        budget,
    )?;
    let (src_ino, src_ftype, _) =
        ext4_find_in_dir_with_type(&old_dir, old_leaf.as_bytes()).ok_or("enoent")?;
    if old_rel == new_rel {
        return Ok(());
    }
    let src_is_dir = src_ftype == EXT4_FT_DIR;

    let mut new_dir = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
    let (new_parent_ino, new_dir_blk_nr) = ext4_resolve_dir(
        backend,
        first,
        sectors,
        sb,
        new_parent_rel,
        &mut new_dir,
        budget,
    )?;
    let same_parent = old_parent_ino == new_parent_ino;
    if !same_parent {
        ext4_read_block(
            backend,
            first,
            sectors,
            new_dir_blk_nr,
            &mut new_dir,
            budget,
        )?;
    }

    let existing_dst = if same_parent {
        ext4_find_in_dir_with_type(&old_dir, new_leaf.as_bytes())
    } else {
        ext4_find_in_dir_with_type(&new_dir, new_leaf.as_bytes())
    };

    let mut replaced: Option<(u32, bool)> = None;
    if let Some((dst_ino, dst_ftype, _)) = existing_dst {
        if dst_ino == src_ino {
            return Ok(());
        }
        let dst_is_dir = dst_ftype == EXT4_FT_DIR;
        if src_is_dir && !dst_is_dir {
            return Err("enotdir");
        }
        if !src_is_dir && dst_is_dir {
            return Err("eisdir");
        }
        if dst_is_dir {
            let mut work = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
            let (dino_blk, dino_off) = ext4_inode_loc(sb, dst_ino)?;
            ext4_read_block(backend, first, sectors, dino_blk, &mut work, budget)?;
            let cblk = ext4_inode_first_block(
                &work[dino_off..dino_off + usize::from(sb.inode_size)],
                sb.blocks_count,
            )
            .ok_or("ext4_dir")?;
            ext4_read_block(backend, first, sectors, cblk, &mut work, budget)?;
            if !ext4_dir_is_empty(&work)? {
                return Err("enotempty");
            }
        }
        replaced = Some((dst_ino, dst_is_dir));
    }

    if same_parent {
        drop(new_dir);
        if let Some((_, _, dst_pos)) = existing_dst {
            ext4_put_u32(&mut old_dir, dst_pos, src_ino);
            old_dir[dst_pos + 7] = src_ftype;
            ext4_remove_dir_entry(&mut old_dir, old_leaf.as_bytes())?;
        } else {
            ext4_remove_dir_entry(&mut old_dir, old_leaf.as_bytes())?;
            ext4_append_dir_entry_typed(&mut old_dir, src_ino, src_ftype, new_leaf.as_bytes())?;
        }
        ext4_write_block_fua(backend, first, sectors, old_dir_blk_nr, &old_dir, budget)?;
        drop(old_dir);
    } else {
        if let Some((_, _, dst_pos)) = existing_dst {
            ext4_put_u32(&mut new_dir, dst_pos, src_ino);
            new_dir[dst_pos + 7] = src_ftype;
        } else {
            ext4_append_dir_entry_typed(&mut new_dir, src_ino, src_ftype, new_leaf.as_bytes())?;
        }
        ext4_write_block_fua(backend, first, sectors, new_dir_blk_nr, &new_dir, budget)?;
        drop(new_dir);

        ext4_remove_dir_entry(&mut old_dir, old_leaf.as_bytes())?;
        ext4_write_block_fua(backend, first, sectors, old_dir_blk_nr, &old_dir, budget)?;
        drop(old_dir);

        if src_is_dir {
            let mut work = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
            let inode_sz = usize::from(sb.inode_size);
            let (sino_blk, sino_off) = ext4_inode_loc(sb, src_ino)?;
            ext4_read_block(backend, first, sectors, sino_blk, &mut work, budget)?;
            let sblk =
                ext4_inode_first_block(&work[sino_off..sino_off + inode_sz], sb.blocks_count)
                    .ok_or("ext4_dir")?;
            ext4_read_block(backend, first, sectors, sblk, &mut work, budget)?;
            if let Some((_, _, dotdot_pos)) = ext4_find_in_dir_with_type(&work, b"..") {
                ext4_put_u32(&mut work, dotdot_pos, new_parent_ino);
                ext4_write_block_fua(backend, first, sectors, sblk, &work, budget)?;
            }
            let (op_blk, op_off) = ext4_inode_loc(sb, old_parent_ino)?;
            ext4_read_block(backend, first, sectors, op_blk, &mut work, budget)?;
            let ol = ext4_u16(&work[op_off..op_off + inode_sz], 26);
            ext4_put_u16(
                &mut work[op_off..op_off + inode_sz],
                26,
                ol.saturating_sub(1),
            );
            ext4_write_block_fua(backend, first, sectors, op_blk, &work, budget)?;

            let (np_blk, np_off) = ext4_inode_loc(sb, new_parent_ino)?;
            ext4_read_block(backend, first, sectors, np_blk, &mut work, budget)?;
            let nl = ext4_u16(&work[np_off..np_off + inode_sz], 26);
            ext4_put_u16(
                &mut work[np_off..np_off + inode_sz],
                26,
                nl.saturating_add(1),
            );
            ext4_write_block_fua(backend, first, sectors, np_blk, &work, budget)?;
        }
    }

    if let Some((dst_ino, dst_is_dir)) = replaced {
        if dst_is_dir {
            let mut work = alloc_zeroed_buf(EXT4_BLOCK_BYTES, budget).ok_or("ext4_mem")?;
            let inode_sz = usize::from(sb.inode_size);
            let (np_blk, np_off) = ext4_inode_loc(sb, new_parent_ino)?;
            ext4_read_block(backend, first, sectors, np_blk, &mut work, budget)?;
            let nl = ext4_u16(&work[np_off..np_off + inode_sz], 26);
            ext4_put_u16(
                &mut work[np_off..np_off + inode_sz],
                26,
                nl.saturating_sub(1),
            );
            ext4_write_block_fua(backend, first, sectors, np_blk, &work, budget)?;
        }
        ext4_free_inode_blocks_and_ino(
            backend,
            first,
            sectors,
            &mut sb,
            &mut sb_blk,
            &mut gd_blk,
            dst_ino,
            dst_is_dir,
            budget,
        )?;
    }
    Ok(())
}

// --- Durable On-Disk SHA-256 Hash-Chained Witness Ledger (`FOSWIT01`, Data sectors 4..8) ---

fn witness_hash_record(prev_hash: &[u8; 32], body32: &[u8]) -> [u8; 32] {
    use fos_kernel_crypto::sha256::Sha256;
    let mut h = Sha256::new();
    h.update(prev_hash);
    h.update(body32);
    h.finalize()
}

fn witness_kind_name(kind: u16) -> &'static [u8] {
    match kind {
        WITNESS_KIND_EXT4_FSYNC => b"ext4_fsync",
        WITNESS_KIND_EXT4_MKDIR => b"ext4_mkdir",
        WITNESS_KIND_EXT4_UNLINK => b"ext4_unlink",
        WITNESS_KIND_EXT4_RENAME => b"ext4_rename",
        WITNESS_KIND_NET_CONNECT => b"net_connect",
        WITNESS_KIND_SLOT_COMMIT => b"slot_commit",
        WITNESS_KIND_POLICY_DENY => b"policy_deny",
        WITNESS_KIND_NET_UDP => b"net_udp",
        WITNESS_KIND_NET_SERVE => b"net_serve",
        WITNESS_KIND_LABEL_RAISE => b"label_raise",
        WITNESS_KIND_SANDBOX_LOAD => b"sandbox_load",
        WITNESS_KIND_NET_DNS => b"net_dns",
        WITNESS_KIND_MCP_CALL => b"mcp_call",
        WITNESS_KIND_ATLAS_QUERY => b"atlas_query",
        _ => b"unknown",
    }
}

#[inline(never)]
fn witness_read_raw_sectors<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    budget: &mut AllocBudget,
) -> Result<Vec<u8>, &'static str> {
    if data_blocks < WITNESS_DATA_OFFSET_SECTORS + WITNESS_SECTORS {
        return Err("no_dev");
    }
    let first = data_first_lba
        .checked_add(WITNESS_DATA_OFFSET_SECTORS)
        .ok_or("no_dev")?;
    let total_bytes = WITNESS_SECTORS as usize * SECTOR;
    let mut buf = alloc_zeroed_buf(total_bytes, budget).ok_or("witness_mem")?;
    let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
        .map_err(|_| "witness_io")?;
    let volume = blockd
        .mint_or_replace_volume(0, first, WITNESS_SECTORS, VOL_RIGHT_READ, None, budget)
        .map_err(|_| "witness_io")?;
    let sqe = BlockSqe {
        op: BlockOp::Read,
        flags: 0,
        priority: IoPriority::Normal,
        volume_slot: volume.slot_index,
        volume_gen: volume.volume_gen,
        lba: 0,
        blocks: WITNESS_SECTORS as u32,
        region_id: 0,
        trace_id: 0,
        user_data: 1,
    };
    let res = blockd
        .submit_read(0, sqe, &mut buf, budget)
        .map_err(|_| "witness_io")?;
    if res.status != BlockStatus::Ok || res.bytes_transferred != total_bytes as u32 {
        return Err("witness_io");
    }
    Ok(buf)
}

#[inline(never)]
fn witness_verify_buffer(buf: &[u8]) -> Result<WitnessSummary, &'static str> {
    let mut prev = [0u8; 32];
    let mut count = 0u32;
    let mut ended = false;
    for idx in 0..WITNESS_MAX_RECORDS {
        let rec = &buf[idx * WITNESS_REC_BYTES..(idx + 1) * WITNESS_REC_BYTES];
        let all_zero = rec.iter().all(|&b| b == 0);
        if ended {
            if !all_zero {
                return Err("witness_tampered");
            }
            continue;
        }
        if all_zero {
            ended = true;
            continue;
        }
        if &rec[0..8] != WITNESS_MAGIC {
            return Err("witness_tampered");
        }
        let seq = ext4_u32(rec, 8);
        let decision = rec[14];
        if seq != (idx + 1) as u32
            || !(decision == WITNESS_DECISION_ALLOW || decision == WITNESS_DECISION_DENY)
        {
            return Err("witness_tampered");
        }
        let expected = witness_hash_record(&prev, &rec[0..32]);
        if rec[32..64] != expected {
            return Err("witness_tampered");
        }
        prev = expected;
        count = seq;
    }
    Ok(WitnessSummary {
        count,
        head_hash: prev,
    })
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn witness_append_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    kind: u16,
    decision: u8,
    outcome: u8,
    target: &str,
    budget: &mut AllocBudget,
) -> Result<WitnessSummary, &'static str> {
    let mut buf = witness_read_raw_sectors(backend, data_first_lba, data_blocks, budget)?;
    let summary = witness_verify_buffer(&buf)?;
    let idx = summary.count as usize;
    if idx >= WITNESS_MAX_RECORDS {
        return Err("witness_full");
    }
    let seq = summary.count + 1;
    let rec = &mut buf[idx * WITNESS_REC_BYTES..(idx + 1) * WITNESS_REC_BYTES];
    rec.fill(0);
    rec[0..8].copy_from_slice(WITNESS_MAGIC);
    ext4_put_u32(rec, 8, seq);
    ext4_put_u16(rec, 12, kind);
    rec[14] = decision;
    rec[15] = outcome;
    let tb = target.as_bytes();
    let take = tb.len().min(16);
    rec[16..16 + take].copy_from_slice(&tb[..take]);
    let hash = witness_hash_record(&summary.head_hash, &rec[0..32]);
    rec[32..64].copy_from_slice(&hash);

    // Persist containing 512B sector durably via FUA + Flush + exact readback.
    let sec_rel = (idx * WITNESS_REC_BYTES) / SECTOR;
    let mut record = [0u8; SECTOR];
    record.copy_from_slice(&buf[sec_rel * SECTOR..(sec_rel + 1) * SECTOR]);
    drop(buf);

    let first = data_first_lba + WITNESS_DATA_OFFSET_SECTORS;
    let rights = VOL_RIGHT_READ | VOL_RIGHT_WRITE | VOL_RIGHT_FLUSH;
    let mut blockd = BlockDeviceRuntime::<SECTOR, _>::with_backend(1, 0, ByRef(backend), 1)
        .map_err(|_| "witness_io")?;
    let volume = blockd
        .mint_or_replace_volume(0, first, WITNESS_SECTORS, rights, Some(1), budget)
        .map_err(|_| "witness_io")?;
    let sqe = |op, flags, user_data| BlockSqe {
        op,
        flags,
        priority: IoPriority::Normal,
        volume_slot: volume.slot_index,
        volume_gen: volume.volume_gen,
        lba: sec_rel as u64,
        blocks: 1,
        region_id: 0,
        trace_id: 0,
        user_data,
    };
    let (Some(transfer), None) = blockd
        .submit_write_block(
            0,
            sqe(BlockOp::Write, SQE_FLAG_FUA, 1),
            record,
            true,
            false,
            budget,
        )
        .map_err(|_| "witness_io")?
    else {
        return Err("witness_io");
    };
    blockd
        .submit_flush(0, sqe(BlockOp::Flush, 0, 2), budget)
        .map_err(|_| "witness_io")?;
    blockd
        .confirm_shard_persistence(transfer, budget)
        .map_err(|_| "witness_io")?;
    let mut back = [0u8; SECTOR];
    let rb = blockd
        .submit_read(0, sqe(BlockOp::Read, 0, 3), &mut back, budget)
        .map_err(|_| "witness_io")?;
    if (rb.status, rb.bytes_transferred) != (BlockStatus::Ok, SECTOR as u32) || back != record {
        return Err("witness_io");
    }
    Ok(WitnessSummary {
        count: seq,
        head_hash: hash,
    })
}

fn push_hex8(bs: &mut BoundedSlice<'_>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        bs.push_bytes(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 0xF)]]);
    }
}

#[inline(never)]
fn witness_read_text_backend<B: BlockBackend<SECTOR>>(
    backend: &mut B,
    data_first_lba: u64,
    data_blocks: u64,
    out: &mut [u8],
    budget: &mut AllocBudget,
) -> Result<(WitnessSummary, usize), &'static str> {
    let buf = witness_read_raw_sectors(backend, data_first_lba, data_blocks, budget)?;
    let summary = witness_verify_buffer(&buf)?;
    let mut bs = BoundedSlice::new(out);
    for idx in 0..summary.count as usize {
        let rec = &buf[idx * WITNESS_REC_BYTES..(idx + 1) * WITNESS_REC_BYTES];
        let seq = ext4_u32(rec, 8);
        let kind = ext4_u16(rec, 12);
        let dec = rec[14];
        let outc = rec[15];
        let t_end = rec[16..32].iter().position(|&b| b == 0).unwrap_or(16);
        bs.push_bytes(b"seq=");
        bs.push_u64(u64::from(seq));
        bs.push_bytes(b" kind=");
        bs.push_bytes(witness_kind_name(kind));
        bs.push_bytes(if dec == WITNESS_DECISION_ALLOW {
            b" dec=ALLOW out="
        } else {
            b" dec=DENY out="
        });
        bs.push_u64(u64::from(outc));
        bs.push_bytes(b" target=");
        bs.push_bytes(&rec[16..16 + t_end]);
        bs.push_bytes(b" hash=");
        push_hex8(&mut bs, &rec[32..40]);
        bs.push_bytes(b"\n");
    }
    Ok((summary, bs.as_slice().len()))
}

struct Ext4ProbeOp {
    data_first_lba: u64,
    data_blocks: u64,
}

impl DiskBackendOp for Ext4ProbeOp {
    type Output = bool;
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<bool, &'static str> {
        ext4_probe_backend(backend, self.data_first_lba, self.data_blocks, budget)
    }
}

struct Ext4StatOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    rel_path: &'a str,
}

impl DiskBackendOp for Ext4StatOp<'_> {
    type Output = Ext4Stat;
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<Ext4Stat, &'static str> {
        ext4_stat_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.rel_path,
            budget,
        )
    }
}

struct Ext4ListDirOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    dir_rel: &'a str,
}

impl DiskBackendOp for Ext4ListDirOp<'_> {
    type Output = Vec<Ext4DirEntry>;
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<Vec<Ext4DirEntry>, &'static str> {
        ext4_list_dir_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.dir_rel,
            budget,
        )
    }
}

struct Ext4ReadOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    name: &'a str,
    out: &'a mut [u8],
}

impl DiskBackendOp for Ext4ReadOp<'_> {
    type Output = usize;
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<usize, &'static str> {
        ext4_read_file_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.name,
            self.out,
            budget,
        )
    }
}

struct Ext4WriteSyncOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    name: &'a str,
    data: &'a [u8],
}

impl DiskBackendOp for Ext4WriteSyncOp<'_> {
    type Output = ();
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<(), &'static str> {
        ext4_write_sync_file_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.name,
            self.data,
            budget,
        )
    }
}

struct Ext4MkdirOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    rel_path: &'a str,
}

impl DiskBackendOp for Ext4MkdirOp<'_> {
    type Output = ();
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<(), &'static str> {
        ext4_mkdir_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.rel_path,
            budget,
        )
    }
}

struct Ext4UnlinkOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    rel_path: &'a str,
    remove_dir: bool,
}

impl DiskBackendOp for Ext4UnlinkOp<'_> {
    type Output = ();
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<(), &'static str> {
        ext4_unlink_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.rel_path,
            self.remove_dir,
            budget,
        )
    }
}

struct Ext4RenameOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    old_rel: &'a str,
    new_rel: &'a str,
}

impl DiskBackendOp for Ext4RenameOp<'_> {
    type Output = ();
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<(), &'static str> {
        ext4_rename_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.old_rel,
            self.new_rel,
            budget,
        )
    }
}

struct WitnessAppendOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    kind: u16,
    decision: u8,
    outcome: u8,
    target: &'a str,
}

impl DiskBackendOp for WitnessAppendOp<'_> {
    type Output = WitnessSummary;
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<WitnessSummary, &'static str> {
        witness_append_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.kind,
            self.decision,
            self.outcome,
            self.target,
            budget,
        )
    }
}

struct WitnessReadOp<'a> {
    data_first_lba: u64,
    data_blocks: u64,
    out: &'a mut [u8],
}

impl DiskBackendOp for WitnessReadOp<'_> {
    type Output = (WitnessSummary, usize);
    #[inline(never)]
    fn run<B: BlockBackend<SECTOR>>(
        self,
        backend: &mut B,
        budget: &mut AllocBudget,
    ) -> Result<(WitnessSummary, usize), &'static str> {
        witness_read_text_backend(
            backend,
            self.data_first_lba,
            self.data_blocks,
            self.out,
            budget,
        )
    }
}

fn read_disk(disk: &mut dyn Disk, polls: u32, bootfs: Option<DiskHandoff<'_>>) -> Session {
    let both = Session::refused;
    let Some((layout, reached)) = claimed_layout(disk.claim()) else {
        return both("disk_layout");
    };
    if !reached {
        return both("disk_unmapped");
    }
    let [desc, avail, used, buffer] = disk.pages();
    let frames = ProbeFrames {
        desc,
        avail,
        used,
        buffer,
    };
    if disk.bus_master(true).is_err() {
        return both("disk_bus_master");
    }
    // The first read completes by the MSI-X entry Frame routed, if any;
    // every later one polls.
    let entry = disk.msix_entry();
    let port = Borrowed::new(&mut *disk);
    let mut sector = [0; SECTOR];
    let (mut regs, mut mem) = (&port, &port);
    let read = match entry {
        Some(vector) => virtio_ring_io::read_sectors_by_interrupt(
            &layout,
            &mut regs,
            &mut mem,
            frames,
            0,
            &mut sector,
            (polls, vector),
        ),
        None => virtio_ring_io::read_sectors(
            &layout,
            &mut regs,
            &mut mem,
            frames,
            0,
            &mut sector,
            polls,
        ),
    };
    let mut poisoned = read == Err(ProbeError::FramesPoisoned);
    let (volume, data, init, slot, os_release, trial_commit) = if poisoned {
        let reason = probe_reason(ProbeError::FramesPoisoned);
        (Err(reason), Err(reason), None, None, None, None)
    } else {
        match VirtioBlkBackend::open(layout, &port, &port, frames, polls) {
            Err(e) => {
                poisoned = e == ProbeError::FramesPoisoned;
                (
                    Err(probe_reason(e)),
                    Err(probe_reason(e)),
                    None,
                    None,
                    None,
                    None,
                )
            }
            Ok(mut backend) => {
                let budget = &mut AllocBudget::unlimited();
                let permit_write = |backend: &VirtioBlkBackend<_, _>| {
                    if backend.poisoned() {
                        return Err(probe_reason(ProbeError::FramesPoisoned));
                    }
                    if port.refused.get() {
                        return Err("disk_refused");
                    }
                    read.map(|_| ()).map_err(probe_reason)
                };
                let selection = bootfs.as_ref().and_then(|h| h.selection);
                let result = match bootfs.map(|h| open_release(h.seal, h.pages, budget)) {
                    None => boot_volumes_full(&mut backend, None, None, budget, permit_write),
                    Some(Ok((mut archive, file))) => boot_volumes_full(
                        &mut backend,
                        Some((&mut archive, file)),
                        selection,
                        budget,
                        permit_write,
                    ),
                    Some(Err(_)) => Err("reread_mount"),
                };
                poisoned = backend.poisoned();
                match result {
                    Ok((volume, data, init, slot, os_release, trial_commit)) => {
                        (Ok(volume), data, init, slot, os_release, trial_commit)
                    }
                    Err(reason) => (Err(reason), Err(reason), None, None, None, None),
                }
            }
        }
    };
    let refused = port.refused.get();
    let stopped = disk.bus_master(false);
    if poisoned || stopped.is_err() {
        disk.poison();
    }
    if stopped.is_err() {
        return both("disk_bus_master");
    }
    if refused {
        return both("disk_refused");
    }
    Session {
        read: read
            .map(|capacity| (capacity, sector))
            .map_err(probe_reason),
        volume,
        data,
        init,
        slot,
        os_release,
        trial_commit,
    }
}

/// Mount the loader's bootfs against its seal, audit it and open `/etc/os-release`.
fn open_release(
    seal: &crate::boot_info::BootSeal,
    pages: &fos_frame_mm::BootPages,
    budget: &mut AllocBudget,
) -> Result<(BootfsArchive, SealedBootfsObject), &'static str> {
    let root = seal.verify_pages(pages)?;
    let mut fs = BootfsArchive::mount(&pages.archive, Some(root), budget)
        .map_err(|_| "reason=bootfs_mount")?;
    fs.verify_wx_audit()
        .map_err(|_| "reason=bootfs_permissions")?;
    let file = fs
        .open_sealed("/etc/os-release", budget)
        .map_err(|_| "reason=bootfs_open")?;
    Ok((fs, file))
}

/// Bind BootInfo and both resident images to the loader's seal before opening a file.
pub fn mount_handoff(
    seal: &crate::boot_info::BootSeal,
    pages: &fos_frame_mm::BootPages,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    use fos_nucleus_region::bootfs::MODE_READ;
    let (mut fs, file) = open_release(seal, pages, budget)?;
    let expected = b"NAME=FrankenOS\nID=frankenos\n";
    if file.mode != MODE_READ
        || file.body_offset != PAGE as u64
        || file.body_len != expected.len() as u64
        || file.page_count != 1
        || file.try_write().is_ok()
        || file.try_truncate().is_ok()
    {
        return Err("reason=bootfs_seal");
    }
    let page = fs
        .fault_page_from_image(&file, 0, &pages.archive, budget)
        .map_err(|_| "reason=bootfs_page")?;
    if !page.starts_with(expected) || page[expected.len()..].iter().any(|&v| v != 0) {
        return Err("reason=bootfs_contents");
    }
    Ok(())
}

const _: () = {
    assert!(NATIVE_CALL_TABLE[ABI_QUERY_ID as usize].stub_offset == ABI_QUERY_OFFSET);
    assert!(NATIVE_CALL_TABLE[HANDLE_CLOSE_ID as usize].stub_offset == HANDLE_CLOSE_OFFSET);
    assert!(NATIVE_CALL_TABLE[HANDLE_DUPLICATE_ID as usize].stub_offset == HANDLE_DUPLICATE_OFFSET);
    assert!(NATIVE_CALL_TABLE[HANDLE_REPLACE_ID as usize].stub_offset == HANDLE_REPLACE_OFFSET);
    assert!(NATIVE_CALL_TABLE[HANDLE_REVOKE_ID as usize].stub_offset == HANDLE_REVOKE_OFFSET);
    assert!(NATIVE_CALL_TABLE[REGION_OPEN_ID as usize].stub_offset == REGION_OPEN_OFFSET);
    assert!(NATIVE_CALL_TABLE[REGION_CLOSE_ID as usize].stub_offset == REGION_CLOSE_OFFSET);
    assert!(MAILBOX_READ_MASK == Rights::READ.bits());
    assert!(BAD_HANDLE_RESULT == (1 << 32) | AbiErr::BadHandle as u64);
    assert!(NATIVE_CALL_TABLE[THREAD_YIELD_ID as usize].stub_offset == THREAD_YIELD_OFFSET);
    assert!(NATIVE_CALL_TABLE[THREAD_EXIT_ID as usize].stub_offset == THREAD_EXIT_OFFSET);
    assert!(NATIVE_CALL_TABLE[CHANNEL_CREATE_ID as usize].stub_offset == CHANNEL_CREATE_OFFSET);
    assert!(NATIVE_CALL_TABLE[CHANNEL_SEND_ID as usize].stub_offset == CHANNEL_SEND_OFFSET);
    assert!(NATIVE_CALL_TABLE[CHANNEL_RECEIVE_ID as usize].stub_offset == CHANNEL_RECEIVE_OFFSET);
};

const GATEWAY: &str = "reason=user_gateway";

/// Bind once at the isolation fault. Frame verifies the active root and
/// identity-mapped RX leaf on every transition. This image has no remapping
/// operation, so the page address identifies the mapping for generation 1.
fn bind_user(stop: UserStop) -> Result<ProcessSpace, &'static str> {
    if stop.handle != 0
        || stop.mask != 0
        || stop.root == 0
        || !stop.root.is_multiple_of(4096)
        || stop.gateway == 0
        || !stop.gateway.is_multiple_of(4096)
        || stop.gateway == stop.root
        || stop.gateway >= (1 << 39)
    {
        return Err(GATEWAY);
    }
    ProcessSpace::new(
        stop.root,
        Personality::Native,
        Some(GatewayMapping {
            base_va: stop.gateway,
            mapping_id: stop.gateway,
            sealed: true,
            pinned: true,
        }),
    )
    .map_err(|_| GATEWAY)
}

fn dispatch_user(
    dispatcher: &mut GatewayDispatcher,
    space: &mut ProcessSpace,
    evidence: &EvidenceRuntime,
    step: UserStep,
    stop: UserStop,
    operation: impl FnOnce(u16) -> AbiOutcome,
) -> Result<AbiOutcome, &'static str> {
    if stop.root != space.as_id {
        return Err(GATEWAY);
    }
    // Check the captured operands independently of Frame. Neither live
    // handle may be substituted for the other, even on the stale retry.
    let (number, expected, operand) = match step {
        UserStep::Start { .. } => (THREAD_YIELD_ID, "thread_yield", 0),
        UserStep::AfterYield { handle } => (HANDLE_DUPLICATE_ID, "handle_duplicate", handle),
        UserStep::AfterDuplicate { handle } => (HANDLE_REPLACE_ID, "handle_replace", handle),
        UserStep::AfterReplace { old, .. } => (HANDLE_CLOSE_ID, "handle_close", old),
        UserStep::AfterStaleCopy { handle }
        | UserStep::AfterDuplicateClose { handle }
        | UserStep::AfterClose { handle } => (HANDLE_CLOSE_ID, "handle_close", handle),
        UserStep::AfterBadHandle => (THREAD_EXIT_ID, "thread_exit", 0),
        UserStep::Isolation | UserStep::BootFile => return Err(GATEWAY),
    };
    let mask = if number == HANDLE_DUPLICATE_ID {
        Rights::READ
    } else {
        Rights::NONE
    };
    if stop.handle != operand || stop.mask != mask.bits() {
        return Err(GATEWAY);
    }
    let request = TrapRequest {
        trap_pc: stop.instruction,
        observed_mapping_id: stop.gateway,
        observed_as_gen: 1,
        abi_version: NATIVE_ABI_VERSION,
        call_number: u32::from(number),
        handle: stop.handle,
        arg_size_bytes: NATIVE_CALL_TABLE[number as usize].expected_arg_bytes,
        unknown_tail_nonzero: false,
        reserved_flags: 0,
        call_deadline_expired: false,
        cx_deadline_expired: false,
        audit_degraded: evidence.audit_degraded(),
        ring_gen_operand: None,
    };
    let mut admitted = false;
    let result = dispatcher.dispatch_with(space, &request, |_, desc| {
        if desc.name != expected || desc.number != request.call_number {
            return AbiOutcome::Err(AbiErr::AbiMismatch);
        }
        admitted = true;
        operation(number)
    });
    match result {
        TrapDisposition::NativeDispatched { outcome, .. } if admitted => Ok(outcome),
        TrapDisposition::NativeDispatched {
            outcome: AbiOutcome::Err(AbiErr::AuditDegraded),
            ..
        } => Ok(AbiOutcome::Err(AbiErr::AuditDegraded)),
        _ => Err(GATEWAY),
    }
}

/// Whole-page allocations in the borrowed RAM window. A single CAS
/// publishes the entire run, including for a grow that crosses a page.
#[derive(Default)]
pub struct PageRuns(AtomicU64);

impl PageRuns {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn mask(bytes: usize) -> Option<u64> {
        if !(1..=HEAP_SIZE).contains(&bytes) {
            return None;
        }
        Some(u64::MAX >> (64 - bytes.div_ceil(PAGE)))
    }

    pub fn take(&self, bytes: usize, align: usize) -> Option<usize> {
        if align > PAGE || !align.is_power_of_two() {
            return None;
        }
        let mask = Self::mask(bytes)?;
        let mut busy = self.0.load(Ordering::Acquire);
        loop {
            let first = (0..=mask.leading_zeros()).find(|i| busy & (mask << i) == 0)?;
            match self.0.compare_exchange(
                busy,
                busy | (mask << first),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(first as usize * PAGE),
                Err(actual) => busy = actual,
            }
        }
    }

    /// The allocator supplies the original offset and layout on deallocation.
    pub fn release(&self, offset: usize, bytes: usize) {
        if offset.is_multiple_of(PAGE)
            && offset < HEAP_SIZE
            && bytes <= HEAP_SIZE - offset
            && let Some(mask) = Self::mask(bytes)
        {
            self.0
                .fetch_and(!(mask << (offset / PAGE)), Ordering::Release);
        }
    }

    pub fn empty(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }
}

/// Both slab refills and large layouts draw on the same leased frames.
/// A nonzero tag identifies the current slab owner of a page.
struct HeapFrames {
    base: usize,
    runs: PageRuns,
    tags: [u32; HEAP_PAGES],
    generation: u32,
}

impl FrameSource for HeapFrames {
    fn granule(&self) -> u64 {
        PAGE as u64
    }

    fn alloc_frame(&mut self, kind: FrameKind) -> Result<FrameToken, MmError> {
        if kind != FrameKind::Anon {
            return Err(MmError::InvalidHandle);
        }
        let generation = self.generation.checked_add(1).ok_or(MmError::OutOfMemory)?;
        let offset = self.runs.take(PAGE, PAGE).ok_or(MmError::OutOfMemory)?;
        let index = offset / PAGE;
        self.generation = generation;
        self.tags[index] = generation;
        Ok(FrameToken {
            index,
            phys_addr: (self.base + offset) as u64,
            granule: self.granule(),
            kind,
            generation,
        })
    }

    fn release_frame(&mut self, token: FrameToken) -> Result<(), MmError> {
        if token.generation == 0
            || self.tags.get(token.index) != Some(&token.generation)
            || token.kind != FrameKind::Anon
            || token.granule != self.granule()
            || token.phys_addr != (self.base + token.index * PAGE) as u64
        {
            return Err(MmError::StaleToken);
        }
        self.tags[token.index] = 0;
        self.runs.release(token.index * PAGE, PAGE);
        Ok(())
    }

    fn available_frames(&self) -> usize {
        self.runs.0.load(Ordering::Acquire).count_zeros() as usize
    }

    fn total_frames(&self) -> usize {
        HEAP_PAGES
    }
}

/// CPU-local allocation metadata. Only the loader can turn a checked address
/// into storage. Neither the slab allocator nor Nucleus dereferences it.
pub struct BootHeap {
    frames: HeapFrames,
    whole: [u8; HEAP_PAGES],
    slabs: KernelSlabHeap,
    budget: HeapBudget,
    closed: bool,
}

impl BootHeap {
    pub const fn disabled() -> Self {
        Self {
            frames: HeapFrames {
                base: 0,
                runs: PageRuns::new(),
                tags: [0; HEAP_PAGES],
                generation: 0,
            },
            whole: [0; HEAP_PAGES],
            slabs: KernelSlabHeap::single_cpu(),
            budget: HeapBudget::unlimited(),
            closed: false,
        }
    }

    pub fn start(&mut self, base: usize, budget: HeapBudget) -> Result<(), &'static str> {
        if self.frames.base != 0 || self.closed {
            return Err("reason=heap_reentry");
        }
        if base == 0 || !base.is_multiple_of(PAGE) || base.checked_add(HEAP_SIZE).is_none() {
            return Err("reason=heap_range");
        }
        self.frames.base = base;
        self.budget = budget;
        Ok(())
    }

    pub fn allocate(&mut self, layout: core::alloc::Layout) -> Option<usize> {
        if self.frames.base == 0
            || self.closed
            || layout.size() == 0
            || layout.size() > HEAP_SIZE
            || layout.align() > PAGE
        {
            return None;
        }
        let size = layout.size().max(layout.align());
        if size > SLAB_CLASSES[SLAB_CLASSES.len() - 1] {
            let offset = self
                .frames
                .runs
                .take(layout.size(), layout.align())
                .or_else(|| {
                    // Empty slabs cached by CPU 0 can obstruct a contiguous run.
                    self.slabs.drain_magazines(&mut self.frames).ok()?;
                    self.frames.runs.take(layout.size(), layout.align())
                })?;
            self.whole[offset / PAGE] = layout.size().div_ceil(PAGE) as u8;
            return Some(self.frames.base + offset);
        }
        // Keep a matching cached slot even under pressure. Reclaiming its
        // backing could require a refill after the last funded refill.
        if self.frames.available_frames() == 0
            && self.slabs.cached_in_magazines() != 0
            && !self.slabs.has_cached_slot(0, size)
        {
            self.slabs.drain_magazines(&mut self.frames).ok()?;
        }
        let handle = self
            .slabs
            .alloc(0, size, &mut self.frames, &mut self.budget)
            .ok()?;
        let slab = self.slabs.slabs()[handle.slab_idx as usize].as_ref()?;
        Some(
            slab.backing.phys_addr as usize
                + handle.slot_idx as usize * SLAB_CLASSES[handle.class_idx as usize],
        )
    }

    /// GlobalAlloc supplies the original layout and a still-live address.
    /// Retain no per-allocation header in memory owned by the caller.
    fn release(&mut self, addr: usize, layout: core::alloc::Layout) -> Result<(), MmError> {
        let offset = addr
            .checked_sub(self.frames.base)
            .ok_or(MmError::InvalidHandle)?;
        if self.frames.base == 0 || offset >= HEAP_SIZE || layout.size() == 0 {
            return Err(MmError::InvalidHandle);
        }
        let size = layout.size().max(layout.align());
        let page = offset / PAGE;
        if size > SLAB_CLASSES[SLAB_CLASSES.len() - 1] {
            let end = page + layout.size().div_ceil(PAGE);
            if !offset.is_multiple_of(PAGE)
                || end > HEAP_PAGES
                || usize::from(self.whole[page]) != end - page
                || self.frames.tags[page..end].iter().any(|&tag| tag != 0)
            {
                return Err(MmError::InvalidHandle);
            }
            self.whole[page] = 0;
            self.frames.runs.release(offset, layout.size());
            return Ok(());
        }
        let class = KernelSlabHeap::size_class_for(size)?;
        let stride = SLAB_CLASSES[class];
        if !offset.is_multiple_of(stride) {
            return Err(MmError::InvalidHandle);
        }
        let (index, slab) = self
            .slabs
            .slabs()
            .iter()
            .enumerate()
            .find_map(|(i, s)| {
                s.as_ref()
                    .filter(|s| s.backing.index == page)
                    .map(|s| (i, s))
            })
            .ok_or(MmError::InvalidHandle)?;
        let handle = SlabHandle {
            class_idx: class as u8,
            slab_idx: index as u16,
            slot_idx: ((offset % PAGE) / stride) as u16,
            generation: slab.generation,
            byte_len: size as u16,
        };
        self.slabs.free(0, handle, &mut self.frames)
    }

    pub fn deallocate(&mut self, addr: usize, layout: core::alloc::Layout) {
        if self.release(addr, layout).is_err() {
            self.closed = true;
        }
    }

    pub fn available_pages(&self) -> usize {
        self.frames.available_frames()
    }

    /// Disable allocation even on failure. Never recycle a leaked window.
    pub fn finish(&mut self) -> Result<bool, &'static str> {
        if self.frames.base == 0
            || self.closed
            || self.slabs.live_objects() != 0
            || self.slabs.drain_magazines(&mut self.frames).is_err()
            || self.slabs.active_slab_count() != 0
            || self.slabs.cached_in_magazines() != 0
            || !self.frames.runs.empty()
            || self.whole.iter().any(|&n| n != 0)
            || self.frames.tags.iter().any(|&tag| tag != 0)
        {
            self.closed = true;
            return Err("reason=heap_leak");
        }
        self.closed = true;
        self.frames.base = 0;
        Ok(self.slabs.probe.total_allocs() > 0 && self.slabs.probe.total_refills() > 0)
    }
}

/// Bind the optional file mapping to the loader's seal and resident pages.
pub struct UserProgram<'a> {
    pub enter: &'a mut UserEntry<'a>,
    pub handoff: Option<(&'a crate::boot_info::BootSeal, &'a BootPages)>,
}

const USER_CALLS: u64 = 8;
const USER_ENTRIES: u64 = 2;
const MAILBOX_RIGHTS: Rights = Rights::READ.union(Rights::DUPLICATE);
const USER_GRANT: Budget = Budget {
    // One protected unit for teardown and one per concurrent entry.
    cpu: USER_CALLS + 1 + USER_ENTRIES,
    memory_guarantee: USER_ENTRIES,
    memory_limit: USER_ENTRIES,
    priority_ceiling: 4,
    ..Budget::cost(0)
};

/// Kernel-owned binding for the one native process. Only slot and
/// generation cross the gateway. The caller cannot supply a table ID.
#[derive(Clone, Copy)]
struct UserHandles {
    table: TableId,
    child: RegionId,
    issued: HandleValue,
}

/// The workers have exited. Move their entry, keeping the object at home.
fn grant_mailbox(
    mut access: ProcessAccess<'_>,
    source: HandleValue,
    expected: u64,
    budget: &mut AllocBudget,
) -> Result<UserHandles, RegionError> {
    let (child, table) = access.carve_process(
        ROOT_REGION,
        USER_GRANT,
        USER_ENTRIES as usize,
        u64::from(u32::MAX),
        budget,
    )?;
    let root = access.inspect();
    let process = root.core.account(child)?.process_id;
    if process == root.core.account(ROOT_REGION)?.process_id
        || root.objects.table(table)?.process_id != process
    {
        return Err(RegionError::Denied);
    }
    let src_table = root.table_id;
    let handle = access.transfer(
        TransferSpec {
            src_table,
            handle: source,
            dst_table: table,
            dst_region: child,
            mask: Some(MAILBOX_RIGHTS),
        },
        budget,
    )?;
    if access.write_value(table, handle, 0) != Err(ObjectError::RightsDenied) {
        return Err(RegionError::Denied);
    }
    let root = access.inspect();
    let (entry, object) = root
        .objects
        .authorize(&root.core, table, handle, None, Rights::READ)?;
    // Both fresh tables start at slot zero, generation one. The identical
    // wire value must be stale for the workers and live only for the user.
    if table == root.table_id
        || handle != source
        || entry.owner != child
        || entry.rights != MAILBOX_RIGHTS
        || object.home != ROOT_REGION
        || root.objects.read_value(&root.core, table, handle) != Ok(expected)
        || root.verify_invariants().is_err()
    {
        return Err(RegionError::Denied);
    }
    Ok(UserHandles {
        table,
        child,
        issued: handle,
    })
}

/// Check the returned value independently, without issuing another call.
fn verify_copy(
    mut access: ProcessAccess<'_>,
    user: &UserHandles,
    expected: u64,
    returned: u64,
    replaced: Option<u64>,
) -> Result<(), RegionError> {
    let UserHandles {
        table,
        child,
        issued,
    } = *user;
    let copy = decode_handle(returned).map_err(|_| RegionError::Denied)?;
    if access.write_value(table, copy, 0) != Err(ObjectError::RightsDenied) {
        return Err(RegionError::Denied);
    }
    let root = access.inspect();
    let (original, _) = root
        .objects
        .authorize(&root.core, table, issued, None, MAILBOX_RIGHTS)?;
    let (rights, read_result) = if let Some(old) = replaced {
        let old = decode_handle(old).map_err(|_| RegionError::Denied)?;
        if copy.slot != old.slot
            || old.generation.0.checked_add(1) != Some(copy.generation.0)
            || root.objects.read_value(&root.core, table, old) != Err(ObjectError::StaleHandle)
        {
            return Err(RegionError::Denied);
        }
        (Rights::NONE, Err(ObjectError::RightsDenied))
    } else {
        (Rights::READ, Ok(expected))
    };
    let (entry, object) = root
        .objects
        .authorize(&root.core, table, copy, None, rights)?;
    if copy.slot == issued.slot
        || original.owner != child
        || original.rights != MAILBOX_RIGHTS
        || entry.owner != child
        || entry.object_id != original.object_id
        || entry.object_generation != original.object_generation
        || object.home != ROOT_REGION
        || entry.rights != rights
        || root.census().live_handles != 2
        || root.core.account(child)?.memory_local != USER_ENTRIES
        || root.objects.read_value(&root.core, table, copy) != read_result
        || root.objects.read_value(&root.core, table, issued) != Ok(expected)
        || root.verify_invariants().is_err()
    {
        return Err(RegionError::Denied);
    }
    Ok(())
}

/// Capability-governed I/O backend backing a loaded program's bootstrap and
/// opened device/service channels (`R8` on x86_64 / `X2` on aarch64).
/// Implemented by [`NativeLoadedIo`] on real QEMU virtio hardware and by an
/// in-memory simulator in host tests (Constraint C4).
pub trait LoadedIo {
    fn os_release(&self) -> Option<&[u8]>;
    fn slot_info(&self) -> Option<VerifiedSlotSummary>;
    fn slot_commit(&mut self) -> Result<TrialCommitResult, &'static str>;
    fn has_console(&self) -> bool;
    fn console_write(&mut self, bytes: &[u8]) -> Result<usize, &'static str>;
    fn console_read(&mut self, out: &mut [u8]) -> Result<usize, &'static str>;
    fn net_info(&self) -> Option<([u8; 4], [u8; 4])>;
    fn net_tcp(&mut self, port: u16, payload: &[u8], out: &mut [u8])
    -> Result<usize, &'static str>;
    fn net_http(
        &mut self,
        port: u16,
        path: &str,
        out: &mut [u8],
    ) -> Result<(u16, usize), &'static str>;
    fn net_udp(
        &mut self,
        remote_ip: [u8; 4],
        port: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static str>;
    fn net_dns(
        &mut self,
        remote_ip: [u8; 4],
        port: u16,
        host: &[u8],
    ) -> Result<DnsARecord, &'static str>;
    fn net_tcp_accept(
        &mut self,
        local_port: u16,
        accept_seq: u32,
        req_out: &mut [u8],
    ) -> Result<(TcpAcceptedState, usize), &'static str>;
    fn net_tcp_reply(
        &mut self,
        conn: TcpAcceptedState,
        response: &[u8],
    ) -> Result<usize, &'static str>;
    fn blk_info(&self) -> Option<(u64, u64)>;
    fn blk_write(&mut self, rel_sector: u64, data: &[u8]) -> Result<(), &'static str>;
    fn blk_read(&mut self, rel_sector: u64, out: &mut [u8]) -> Result<usize, &'static str>;
    fn ext4_available(&mut self) -> bool;
    fn ext4_stat(&mut self, rel_path: &str) -> Result<Ext4Stat, &'static str>;
    fn ext4_list_dir(&mut self, dir_rel: &str) -> Result<Vec<Ext4DirEntry>, &'static str>;
    fn ext4_read_file(&mut self, name: &str, out: &mut [u8]) -> Result<usize, &'static str>;
    fn ext4_write_sync_file(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str>;
    fn ext4_mkdir(&mut self, rel_path: &str) -> Result<(), &'static str>;
    fn ext4_unlink(&mut self, rel_path: &str, remove_dir: bool) -> Result<(), &'static str>;
    fn ext4_rename(&mut self, old_rel: &str, new_rel: &str) -> Result<(), &'static str>;
    fn witness_append(
        &mut self,
        kind: u16,
        decision: u8,
        outcome: u8,
        target: &str,
    ) -> Result<WitnessSummary, &'static str>;
    fn witness_read(&mut self, out: &mut [u8]) -> Result<(WitnessSummary, usize), &'static str>;
}

/// Zero-sized fallback [`LoadedIo`] used when no kernel service channel is attached.
pub struct NoLoadedIo;

impl LoadedIo for NoLoadedIo {
    fn os_release(&self) -> Option<&[u8]> {
        None
    }

    fn slot_info(&self) -> Option<VerifiedSlotSummary> {
        None
    }

    fn slot_commit(&mut self) -> Result<TrialCommitResult, &'static str> {
        Err("no_dev")
    }

    fn has_console(&self) -> bool {
        false
    }

    fn console_write(&mut self, _bytes: &[u8]) -> Result<usize, &'static str> {
        Err("no_dev")
    }

    fn console_read(&mut self, _out: &mut [u8]) -> Result<usize, &'static str> {
        Err("no_dev")
    }

    fn net_info(&self) -> Option<([u8; 4], [u8; 4])> {
        None
    }

    fn net_tcp(
        &mut self,
        _port: u16,
        _payload: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, &'static str> {
        Err("no_dev")
    }

    fn net_http(
        &mut self,
        _port: u16,
        _path: &str,
        _out: &mut [u8],
    ) -> Result<(u16, usize), &'static str> {
        Err("no_dev")
    }

    fn net_udp(
        &mut self,
        _remote_ip: [u8; 4],
        _port: u16,
        _payload: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, &'static str> {
        Err("no_dev")
    }

    fn net_dns(
        &mut self,
        _remote_ip: [u8; 4],
        _port: u16,
        _host: &[u8],
    ) -> Result<DnsARecord, &'static str> {
        Err("no_dev")
    }

    fn net_tcp_accept(
        &mut self,
        _local_port: u16,
        _accept_seq: u32,
        _req_out: &mut [u8],
    ) -> Result<(TcpAcceptedState, usize), &'static str> {
        Err("no_dev")
    }

    fn net_tcp_reply(
        &mut self,
        _conn: TcpAcceptedState,
        _response: &[u8],
    ) -> Result<usize, &'static str> {
        Err("no_dev")
    }

    fn blk_info(&self) -> Option<(u64, u64)> {
        None
    }

    fn blk_write(&mut self, _rel_sector: u64, _data: &[u8]) -> Result<(), &'static str> {
        Err("no_dev")
    }

    fn blk_read(&mut self, _rel_sector: u64, _out: &mut [u8]) -> Result<usize, &'static str> {
        Err("no_dev")
    }

    fn ext4_available(&mut self) -> bool {
        false
    }

    fn ext4_stat(&mut self, _rel_path: &str) -> Result<Ext4Stat, &'static str> {
        Err("no_dev")
    }

    fn ext4_list_dir(&mut self, _dir_rel: &str) -> Result<Vec<Ext4DirEntry>, &'static str> {
        Err("no_dev")
    }

    fn ext4_read_file(&mut self, _name: &str, _out: &mut [u8]) -> Result<usize, &'static str> {
        Err("no_dev")
    }

    fn ext4_write_sync_file(&mut self, _name: &str, _data: &[u8]) -> Result<(), &'static str> {
        Err("no_dev")
    }

    fn ext4_mkdir(&mut self, _rel_path: &str) -> Result<(), &'static str> {
        Err("no_dev")
    }

    fn ext4_unlink(&mut self, _rel_path: &str, _remove_dir: bool) -> Result<(), &'static str> {
        Err("no_dev")
    }

    fn ext4_rename(&mut self, _old_rel: &str, _new_rel: &str) -> Result<(), &'static str> {
        Err("no_dev")
    }

    fn witness_append(
        &mut self,
        _kind: u16,
        _decision: u8,
        _outcome: u8,
        _target: &str,
    ) -> Result<WitnessSummary, &'static str> {
        Err("no_dev")
    }

    fn witness_read(&mut self, _out: &mut [u8]) -> Result<(WitnessSummary, usize), &'static str> {
        Err("no_dev")
    }
}

/// Real QEMU virtio hardware + verified A/B slot backend for loaded programs.
pub struct NativeLoadedIo<'a, 'c, 'n, 'd> {
    pub os_release: Option<&'a [u8]>,
    pub slot: Option<VerifiedSlotSummary>,
    pub console: Option<&'c mut (dyn Console + 'c)>,
    pub net: Option<(&'n mut (dyn Nic + 'n), Arp)>,
    pub disk: Option<&'d mut (dyn Disk + 'd)>,
    pub data_partition: Option<(u64, u64)>,
    pub trial_commit: Option<(TrialCommitContext, &'a QemuSelection)>,
    pub next_ephemeral_port: u16,
}

impl NativeLoadedIo<'_, '_, '_, '_> {
    #[inline(never)]
    fn alloc_local_port(&mut self) -> u16 {
        let port = if self.next_ephemeral_port < 49_200 {
            49_200
        } else {
            self.next_ephemeral_port
        };
        self.next_ephemeral_port = if port >= 60_000 { 49_200 } else { port + 1 };
        port
    }
}

impl LoadedIo for NativeLoadedIo<'_, '_, '_, '_> {
    fn os_release(&self) -> Option<&[u8]> {
        self.os_release
    }

    fn slot_info(&self) -> Option<VerifiedSlotSummary> {
        self.slot
    }

    #[inline(never)]
    fn slot_commit(&mut self) -> Result<TrialCommitResult, &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((ref ctx, selection)) = self.trial_commit else {
            return Err("not_trial");
        };
        let slot_num = self.slot.map_or(0, |s| s.slot);
        if let Some((first_lba, blocks)) = self.data_partition
            && blocks >= WITNESS_DATA_OFFSET_SECTORS + WITNESS_SECTORS
        {
            with_disk_backend(
                disk,
                DISK_POLLS,
                WitnessAppendOp {
                    data_first_lba: first_lba,
                    data_blocks: blocks,
                    kind: WITNESS_KIND_SLOT_COMMIT,
                    decision: WITNESS_DECISION_ALLOW,
                    outcome: slot_num,
                    target: "slot_commit",
                },
            )?;
        }
        let credit = commit_trial_on_disk(disk, ctx, selection, DISK_POLLS)?;
        self.trial_commit = None;
        if let Some(summary) = self.slot.as_mut() {
            summary.slot = credit.slot;
            summary.generation = credit.generation;
            if credit.committed {
                summary.mode = BootMode::Committed;
            }
        }
        Ok(credit)
    }

    fn has_console(&self) -> bool {
        self.console.is_some()
    }

    #[inline(never)]
    fn console_write(&mut self, bytes: &[u8]) -> Result<usize, &'static str> {
        let Some(console) = self.console.as_deref_mut() else {
            return Err("no_dev");
        };
        if bytes.is_empty()
            || bytes.len() > CONSOLE_LINE
            || !bytes
                .iter()
                .all(|&b| matches!(b, 0x20..=0x7E | b'\n' | b'\t'))
        {
            return Err("bad_arg");
        }
        print_console(console, bytes, CONSOLE_POLLS)?;
        Ok(bytes.len())
    }

    #[inline(never)]
    fn console_read(&mut self, out: &mut [u8]) -> Result<usize, &'static str> {
        let Some(console) = self.console.as_deref_mut() else {
            return Err("no_dev");
        };
        if out.is_empty() || out.len() > CONSOLE_LINE {
            return Err("bad_arg");
        }
        read_console_dev(console, out, CONSOLE_RX_POLLS)
    }

    fn net_info(&self) -> Option<([u8; 4], [u8; 4])> {
        self.net.as_ref().map(|(_, arp)| (arp.ip, LAB_GATEWAY))
    }

    #[inline(never)]
    fn net_tcp(
        &mut self,
        port: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        let local_port = self.alloc_local_port();
        let Some((nic, arp)) = self.net.as_mut() else {
            return Err("no_dev");
        };
        tcp_exchange_on_nic(
            *nic,
            *arp,
            LAB_GATEWAY,
            port,
            local_port,
            payload,
            out,
            64,
            NET_POLLS,
            NET_TCP_RX_POLLS,
        )
    }

    #[inline(never)]
    fn net_http(
        &mut self,
        port: u16,
        path: &str,
        out: &mut [u8],
    ) -> Result<(u16, usize), &'static str> {
        let local_port = self.alloc_local_port();
        let Some((nic, arp)) = self.net.as_mut() else {
            return Err("no_dev");
        };
        http_fetch_on_nic(
            *nic,
            *arp,
            LAB_GATEWAY,
            port,
            local_port,
            "10.0.2.2",
            path,
            out,
            64,
            NET_POLLS,
            NET_TCP_RX_POLLS,
        )
    }

    #[inline(never)]
    fn net_udp(
        &mut self,
        remote_ip: [u8; 4],
        port: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        let local_port = self.alloc_local_port();
        let Some((nic, arp)) = self.net.as_mut() else {
            return Err("no_dev");
        };
        udp_exchange_on_nic(
            *nic,
            *arp,
            remote_ip,
            port,
            local_port,
            payload,
            out,
            64,
            NET_POLLS,
            NET_TCP_RX_POLLS,
        )
    }

    #[inline(never)]
    fn net_dns(
        &mut self,
        remote_ip: [u8; 4],
        port: u16,
        host: &[u8],
    ) -> Result<DnsARecord, &'static str> {
        let local_port = self.alloc_local_port();
        let txid = local_port ^ 0x4242;
        let Some((nic, arp)) = self.net.as_mut() else {
            return Err("no_dev");
        };
        dns_resolve_on_nic(
            *nic,
            *arp,
            remote_ip,
            port,
            local_port,
            txid,
            host,
            64,
            NET_POLLS,
            NET_TCP_RX_POLLS,
        )
    }

    #[inline(never)]
    fn net_tcp_accept(
        &mut self,
        local_port: u16,
        accept_seq: u32,
        req_out: &mut [u8],
    ) -> Result<(TcpAcceptedState, usize), &'static str> {
        let Some((nic, arp)) = self.net.as_mut() else {
            return Err("no_dev");
        };
        tcp_accept_on_nic(
            *nic,
            *arp,
            local_port,
            accept_seq,
            req_out,
            800,
            NET_POLLS,
            NET_TCP_RX_POLLS,
        )
    }

    #[inline(never)]
    fn net_tcp_reply(
        &mut self,
        conn: TcpAcceptedState,
        response: &[u8],
    ) -> Result<usize, &'static str> {
        let Some((nic, _arp)) = self.net.as_mut() else {
            return Err("no_dev");
        };
        tcp_reply_on_nic(*nic, conn, response, 256, NET_POLLS, NET_TCP_RX_POLLS)
    }

    fn blk_info(&self) -> Option<(u64, u64)> {
        if self.disk.is_some() {
            self.data_partition
        } else {
            None
        }
    }

    #[inline(never)]
    fn blk_write(&mut self, rel_sector: u64, data: &[u8]) -> Result<(), &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        user_blk_write_on_disk(disk, first_lba, blocks, rel_sector, data, DISK_POLLS)
    }

    #[inline(never)]
    fn blk_read(&mut self, rel_sector: u64, out: &mut [u8]) -> Result<usize, &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        user_blk_read_on_disk(disk, first_lba, blocks, rel_sector, out, DISK_POLLS)
    }

    #[inline(never)]
    fn ext4_available(&mut self) -> bool {
        let Some(disk) = self.disk.as_deref_mut() else {
            return false;
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return false;
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            Ext4ProbeOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
            },
        )
        .unwrap_or(false)
    }

    #[inline(never)]
    fn ext4_stat(&mut self, rel_path: &str) -> Result<Ext4Stat, &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            Ext4StatOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                rel_path,
            },
        )
    }

    #[inline(never)]
    fn ext4_list_dir(&mut self, dir_rel: &str) -> Result<Vec<Ext4DirEntry>, &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            Ext4ListDirOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                dir_rel,
            },
        )
    }

    #[inline(never)]
    fn ext4_read_file(&mut self, name: &str, out: &mut [u8]) -> Result<usize, &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            Ext4ReadOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                name,
                out,
            },
        )
    }

    #[inline(never)]
    fn ext4_write_sync_file(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            Ext4WriteSyncOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                name,
                data,
            },
        )
    }

    #[inline(never)]
    fn ext4_mkdir(&mut self, rel_path: &str) -> Result<(), &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            Ext4MkdirOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                rel_path,
            },
        )
    }

    #[inline(never)]
    fn ext4_unlink(&mut self, rel_path: &str, remove_dir: bool) -> Result<(), &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            Ext4UnlinkOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                rel_path,
                remove_dir,
            },
        )
    }

    #[inline(never)]
    fn ext4_rename(&mut self, old_rel: &str, new_rel: &str) -> Result<(), &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            Ext4RenameOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                old_rel,
                new_rel,
            },
        )
    }

    #[inline(never)]
    fn witness_append(
        &mut self,
        kind: u16,
        decision: u8,
        outcome: u8,
        target: &str,
    ) -> Result<WitnessSummary, &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            WitnessAppendOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                kind,
                decision,
                outcome,
                target,
            },
        )
    }

    #[inline(never)]
    fn witness_read(&mut self, out: &mut [u8]) -> Result<(WitnessSummary, usize), &'static str> {
        let Some(disk) = self.disk.as_deref_mut() else {
            return Err("no_dev");
        };
        let Some((first_lba, blocks)) = self.data_partition else {
            return Err("no_dev");
        };
        with_disk_backend(
            disk,
            DISK_POLLS,
            WitnessReadOp {
                data_first_lba: first_lba,
                data_blocks: blocks,
                out,
            },
        )
    }
}

/// The second process (`fos-jotdz`): one static ELF that is part of the
/// loader image, never a boot-archive file. Nucleus validates it, composes
/// its pages and System V stack for Frame's window, and runs it in its own
/// funded process region until `thread_exit`.
pub struct LoadedProgram<'a, I: LoadedIo = NoLoadedIo> {
    pub enter: &'a mut LoadedEntry<'a>,
    pub window: LoadedWindow,
    pub elf: &'a [u8],
    pub isa: TargetIsa,
    /// `supervise=restart` (`fos-lbmwn`): kill the first instance at its
    /// first yield, prove its authority dead, then start a fresh one when
    /// `init`'s supervisor allows it (`fos-u1uu5`). The sink prints each of
    /// the supervisor's audit records, in order, as they are made.
    pub restart: Option<&'a mut SupervisionSink<'a>>,
    /// `personality=linux` (`fos-gmu0o.2` / `FOS-INV-11`): run unmodified
    /// Linux ELF64 user code with zero native gateway mapping and zero native
    /// handles, routing `SYSCALL`/`SVC #0` through the clean-room Linux ABI.
    pub linux_personality: bool,
    /// Optional capability-governed kernel service backend (verified `STO.02`
    /// bootfs, A/B slot info/commit, and scoped `CON`/`NET`/`BLK`/`ext4`
    /// endpoints).
    pub services: Option<&'a mut I>,
    /// One-shot secret boot entropy handoff slot from Frame (or an explicit
    /// fixed seed in the simulator and host tests, `fos-4954o`). Nucleus
    /// consumes and wipes the slot before expanding a per-boot `BootCsprng`;
    /// `None` means no seed exists and `getrandom(2)` fails closed.
    pub boot_entropy: Option<&'a mut Option<[u8; 32]>>,
}

/// A defect the loader puts into its own copy of the loaded program's ELF
/// before Nucleus sees it (`probe_loaded` in BOOT.CFG, `fos-bx7y4`), so a
/// native boot shows each refusal on the real path. Nucleus and Frame see
/// only the bytes, and every defect fails the boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadedDefect {
    /// The code segment is writable too: W^X refuses it (`reason=loaded_elf`).
    WriteExecute,
    /// The entry names the first segment that is not executable
    /// (`reason=loaded_elf`).
    Entry,
    /// The entry's instruction is undefined, so the program traps off the
    /// gateway (`reason=loaded_refused`).
    Trap,
    /// The entry divides by zero, which x86_64 raises as a fault of its own
    /// (`fos-yyv4z`, `reason=loaded_refused`). aarch64 has no such trap.
    Divide,
    /// The first data byte is inverted, so the program's own check fails and
    /// it exits with that check's number (`reason=loaded_status`).
    Status,
}

/// Optional native `FOS-INV-33` audit-degraded probe (`probe_audit_degraded` in `BOOT.CFG`,
/// `fos-edx4x`): overflows the kernel's teardown and supervision reserves with `witnessd` stopped
/// and verifies that the dispatcher and Warden refuse new work until `witnessd` records the gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditDegradedProbe {
    /// Enforce live `evidence.audit_degraded()` on dispatcher and Warden; must succeed.
    Enforce,
    /// Seeded negative control: ignore `evidence.audit_degraded()`; boot MUST fail with
    /// `reason=audit_degraded_ignored`.
    Ignore,
}

const EVIDENCE_SVC_BLOCKD: u64 = 1;
const EVIDENCE_SVC_WITNESSD: u64 = 2;

#[inline(never)]
fn init_kernel_evidence(budget: &mut AllocBudget) -> Result<Vec<EvidenceRuntime>, &'static str> {
    const ERR: &str = "reason=nucleus_evidence";
    let mut rt = EvidenceRuntime::try_new(4, 4, 2, 4, budget).map_err(|_| ERR)?;
    rt.bind_supervision(
        ROOT_REGION,
        &[EVIDENCE_SVC_BLOCKD, EVIDENCE_SVC_WITNESSD],
        budget,
    )
    .map_err(|_| ERR)?;
    budget.charge().map_err(|_| ERR)?;
    let mut slot = Vec::new();
    slot.try_reserve_exact(1).map_err(|_| ERR)?;
    slot.push(rt);
    Ok(slot)
}

impl LoadedDefect {
    /// A copy of `elf` with this defect, or `None` for an image without the
    /// segment the defect needs, a machine without an undefined instruction
    /// here, or no memory.
    pub fn apply(self, elf: &[u8]) -> Option<Vec<u8>> {
        let word = |at: usize, len: usize| -> Option<u64> {
            let field = elf.get(at..at.checked_add(len)?)?;
            Some(
                field
                    .iter()
                    .rev()
                    .fold(0, |acc, &b| (acc << 8) | u64::from(b)),
            )
        };
        let entry = word(24, 8)?;
        let phoff = usize::try_from(word(32, 8)?).ok()?;
        let (size, count) = (word(54, 2)? as usize, word(56, 2)? as usize);
        // Each PT_LOAD: its header's offset, flags, file offset, address and file size.
        let mut loads = (0..count).filter_map(|i| {
            let at = phoff.checked_add(i.checked_mul(size)?)?;
            (word(at, 4)? == 1).then_some(())?;
            let flags = u32::try_from(word(at + 4, 4)?).ok()?;
            Some((
                at,
                flags,
                word(at + 8, 8)?,
                word(at + 16, 8)?,
                word(at + 32, 8)?,
            ))
        });
        let (at, bytes): (u64, &[u8]) = match self {
            Self::WriteExecute => {
                let (header, flags, ..) = loads.find(|l| l.1 & PF_X != 0)?;
                (header as u64 + 4, &(flags | PF_W).to_le_bytes())
            }
            Self::Entry => {
                let (.., vaddr, _) = loads.find(|l| l.1 & PF_X == 0)?;
                (24, &vaddr.to_le_bytes())
            }
            Self::Trap | Self::Divide => {
                let (_, _, offset, vaddr, _) =
                    loads.find(|l| l.1 & PF_X != 0 && entry >= l.3 && entry - l.3 < l.4)?;
                let code: &[u8] = match (self, word(18, 2)?) {
                    (Self::Trap, 62) => &[0x0F, 0x0B], // UD2
                    (Self::Trap, 183) => &[0; 4],      // UDF #0
                    // XOR EDX, EDX; XOR ECX, ECX; DIV ECX
                    (Self::Divide, 62) => &[0x31, 0xD2, 0x31, 0xC9, 0xF7, 0xF1],
                    _ => return None,
                };
                (offset.checked_add(entry - vaddr)?, code)
            }
            Self::Status => {
                let (_, _, offset, ..) = loads.find(|l| l.1 & PF_W != 0 && l.4 != 0)?;
                (offset, &[!*elf.get(usize::try_from(offset).ok()?)?])
            }
        };
        let at = usize::try_from(at).ok()?;
        let mut copy = Vec::new();
        copy.try_reserve_exact(elf.len()).ok()?;
        copy.extend_from_slice(elf);
        copy.get_mut(at..at.checked_add(bytes.len())?)?
            .copy_from_slice(bytes);
        Some(copy)
    }
}

/// `argv[0]` of the loaded program. It has no environment.
pub const LOADED_NAME: &str = "init";
/// The calls each loaded instance is funded for (enough for interactive shell
/// sessions, full ABI query, capability handle, nested region, NUC.07 channel IPC,
/// and capability-scoped console/network/storage/slot service exercises alongside
/// yields and exit).
pub const LOADED_CALL_COUNT: u64 = 512;
/// Capability bitmap returned in `RDX`/`X1` by `abi_query(0)`.
pub const LOADED_ABI_CAPS: u64 = (1 << ABI_QUERY_ID)
    | (1 << HANDLE_CLOSE_ID)
    | (1 << HANDLE_DUPLICATE_ID)
    | (1 << HANDLE_REPLACE_ID)
    | (1 << HANDLE_REVOKE_ID)
    | (1 << REGION_OPEN_ID)
    | (1 << REGION_CLOSE_ID)
    | (1 << THREAD_EXIT_ID)
    | (1 << THREAD_YIELD_ID)
    | (1 << CHANNEL_CREATE_ID)
    | (1 << CHANNEL_SEND_ID)
    | (1 << CHANNEL_RECEIVE_ID);
const LOADED_THREAD: u64 = 4;
/// The thread of the instance its supervisor kills (`fos-lbmwn`).
const KILLED_THREAD: u64 = 5;
/// The handle table slots each loaded instance is granted.
const LOADED_ENTRIES: u64 = 16;
/// Memory units funded per loaded instance (entries + kernel objects + nested subregions).
const LOADED_MEMORY: u64 = 48;
/// Maximum nested child regions one loaded instance may carve via `region_open`.
const MAX_LOADED_SUBREGIONS: usize = 4;
/// Maximum `NUC.07` channel pairs one loaded instance may hold simultaneously.
const MAX_LOADED_CHANNELS: usize = 8;
/// Maximum in-flight transferred capability handles escrowed in channels.
const MAX_LOADED_ESCROW: usize = 12;
const LOADED_GRANT: Budget = Budget {
    // One protected unit for teardown plus memory/object/subregion headroom.
    cpu: LOADED_CALL_COUNT + 1 + LOADED_MEMORY,
    memory_guarantee: LOADED_MEMORY,
    memory_limit: LOADED_MEMORY,
    priority_ceiling: 4,
    ..Budget::cost(0)
};
/// The root's protected units per loaded instance: the object's teardown,
/// which stays reserved while the root lives, and the root's own entry to
/// it, which returns once the root releases it.
const LOADED_ROOT_UNITS: u64 = 2;
/// The value behind each loaded instance's read-only handle.
const LOADED_VALUE: u64 = 0x6C6F_6164_6564;

/// The loaded program's stack, at the window's top. One unmapped page guards
/// everything below it.
pub const LOADED_STACK_PAGES: usize = 32;

/// A validated program ready to stage (`fos-xm6wm`): its layout, the file
/// bytes behind each segment and its initial stack. The file is only
/// borrowed, so a program need not fit Nucleus's heap.
pub struct ComposedProgram<'a> {
    pub image: LoadedImage,
    /// Each segment's address and file bytes. Frame's window is zero around
    /// them.
    pieces: [Option<(u64, &'a [u8])>; LOADED_SPANS],
    /// The bytes from the initial SP to the stack's top.
    stack: Vec<u8>,
    /// The `Linux` program's anonymous pages: base and count.
    mmap: (u64, u16),
}

impl ComposedProgram<'_> {
    /// Hand every byte to Frame. Nothing runs until the start.
    fn stage(&self, enter: &mut LoadedEntry<'_>) -> Result<(), &'static str> {
        let stack = (self.image.sp, self.stack.as_slice());
        for (va, src) in self.pieces.iter().flatten().copied().chain([stack]) {
            if enter(LoadedStep::Stage { va, src })? != LoadedStop::MemoryOk(src.len()) {
                return Err("reason=loaded_stage");
            }
        }
        Ok(())
    }
}

impl Drop for ComposedProgram<'_> {
    fn drop(&mut self) {
        fos_kernel_crypto::sha256::wipe_bytes(&mut self.stack);
    }
}

/// Validate `elf` for `isa` and lay out its window: each segment's file
/// pages, zero past its file bytes, and the System V stack (`argc` 1,
/// `argv[0]` [`LOADED_NAME`], no environment, `AT_RANDOM` naming 16 bytes
/// copied from `at_random` and `AT_SYSINFO_EHDR` zero: there is no vDSO).
/// The load bias is the window's base. Under `linux_personality` the pages
/// between the program and the stack's guard are its anonymous memory, and
/// the native gateway page and handles are never given to it (`FOS-INV-11`).
#[inline(never)]
pub fn compose_loaded<'a>(
    elf: &'a [u8],
    isa: TargetIsa,
    window: LoadedWindow,
    linux_personality: bool,
    budget: &mut AllocBudget,
    at_random: [u8; 16],
) -> Result<ComposedProgram<'a>, &'static str> {
    const SPAN: &str = "reason=loaded_span";
    const MEMORY: &str = "reason=loaded_memory";
    const STACK: &str = "reason=loaded_stack";
    let mut ledger = LoaderResourceLedger::default();
    let staged = elf_loader::load_static_elf64(
        elf,
        isa,
        PAGE as u64,
        window.base,
        false,
        &mut ledger,
        budget,
    )
    .map_err(|_| "reason=loaded_elf")?;
    let stack = window.base + ((LOADED_WINDOW - LOADED_STACK_PAGES) * PAGE) as u64;
    let image_end = stack - PAGE as u64;
    let mut spans = [None; LOADED_SPANS];
    let mut pieces = [None; LOADED_SPANS];
    let mut pool = window.base;
    for (i, segment) in staged.segments.as_slice().iter().enumerate() {
        if segment.va_start < window.base || segment.va_end > image_end {
            return Err(SPAN);
        }
        // The whole file page maps, as with a file mapping, but the bytes
        // past the segment's file size stay zero.
        let lead = segment.file_offset % PAGE as u64;
        let from = usize::try_from(segment.file_offset - lead).map_err(|_| SPAN)?;
        let to = usize::try_from(segment.file_offset + segment.file_size).map_err(|_| SPAN)?;
        *pieces.get_mut(i).ok_or(SPAN)? = Some((segment.va_start, elf.get(from..to).ok_or(SPAN)?));
        let access = if segment.flags & PF_W != 0 {
            PageAccess::ReadWrite
        } else if segment.flags & PF_X != 0 {
            PageAccess::ReadExecute
        } else {
            PageAccess::Read
        };
        spans[i] = Some(LoadedSpan {
            base: segment.va_start,
            pages: usize::try_from(segment.va_end - segment.va_start)
                .map_err(|_| SPAN)?
                .div_ceil(PAGE),
            access,
        });
        pool = pool.max(segment.va_end);
    }
    let mmap_pages = ((image_end - pool) / PAGE as u64) as u16;
    let mmap = if linux_personality && mmap_pages != 0 {
        let slot = spans.iter_mut().find(|span| span.is_none()).ok_or(SPAN)?;
        *slot = Some(LoadedSpan {
            base: pool,
            pages: usize::from(mmap_pages),
            access: PageAccess::ReadWrite,
        });
        (pool, mmap_pages)
    } else {
        (0, 0)
    };
    let top = window.base + LoadedWindow::BYTES as u64;
    let initial =
        elf_loader::build_initial_stack(&staged, top, &[LOADED_NAME], &[], 0, at_random, budget)
            .map_err(|_| STACK)?;
    let len = top
        .checked_sub(initial.initial_sp)
        .and_then(|len| usize::try_from(len).ok())
        .filter(|&len| len <= PAGE)
        .ok_or(STACK)?;
    // One charge for the one allocation, as for every Nucleus collection.
    budget.charge().map_err(|_| MEMORY)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| MEMORY)?;
    bytes.resize(len, 0);
    let mut put = |at: u64, src: &[u8]| -> Result<(), &'static str> {
        let start = at
            .checked_sub(initial.initial_sp)
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or(STACK)?;
        let end = start.checked_add(src.len()).ok_or(STACK)?;
        bytes.get_mut(start..end).ok_or(STACK)?.copy_from_slice(src);
        Ok(())
    };
    for &at in initial.argv_ptrs.as_slice() {
        put(at, LOADED_NAME.as_bytes())?;
    }
    for (i, word) in initial.words.as_slice().iter().enumerate() {
        put(initial.initial_sp + 8 * i as u64, &word.to_le_bytes())?;
    }
    initial.write_random_bytes(&mut bytes).map_err(|_| STACK)?;
    let image = LoadedImage {
        spans,
        stack,
        stack_pages: LOADED_STACK_PAGES,
        gateway: if linux_personality { 0 } else { window.gateway },
        entry: staged.entry_va,
        sp: initial.initial_sp,
        initial_handle: 0,
        service_handle: 0,
        personality: if linux_personality {
            TrapPersonality::Linux
        } else {
            TrapPersonality::Native
        },
    };
    elf_loader::release_staged_elf(staged, &mut ledger);
    if ledger.live_images != 0 || ledger.live_staged_pages != 0 {
        return Err("reason=loaded_ledger");
    }
    image
        .validate(window.range(), window.gateway)
        .map_err(|_| "reason=loaded_layout")?;
    Ok(ComposedProgram {
        image,
        pieces,
        stack: bytes,
        mmap,
    })
}

/// What the loaded program did, for the accounting after its region closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LoadedRun {
    spent: u64,
    refund: u64,
    subregions_closed: u64,
    /// The `(spent, refund)` of the instance the supervisor killed first, if any.
    killed: Option<(u64, u64)>,
}

/// Prints one supervisor audit record, with the region its instance ran in.
pub type SupervisionSink<'a> =
    dyn FnMut(&SerialAuditLine, Option<RegionId>) -> Result<(), &'static str> + 'a;

/// `FOS_SVC:<event> arch=<isa> attempt=<id> seq=<n> tick=<ns> service=<id>
/// region=<n|none> pool=<ordinary|reserve> ok`: metadata only, never a value
/// the service holds.
pub fn write_supervision_line(
    out: &mut dyn Write,
    arch: &str,
    attempt: &str,
    line: &SerialAuditLine,
    region: Option<RegionId>,
) -> Result<(), &'static str> {
    const LINE: &str = "reason=loaded_line";
    let event = match line.event_kind {
        AuditEventKind::OrdinaryServiceEvent => "event",
        AuditEventKind::ServiceStart => "start",
        AuditEventKind::ServiceReady => "ready",
        AuditEventKind::ServiceFault => "fault",
        AuditEventKind::RegionClosed => "closed",
        AuditEventKind::CapabilityGrantRederived => "grant",
        AuditEventKind::ServiceRestartExec => "restart",
        AuditEventKind::AuditDegradedEntered => "degraded",
        AuditEventKind::RecoveryModeEntered => "recovery",
        AuditEventKind::ServiceShutdown => "stop",
    };
    let pool = match line.pool {
        AuditPool::Ordinary => "ordinary",
        AuditPool::InitReserve => "reserve",
    };
    write!(
        out,
        "FOS_SVC:{event} arch={arch} attempt={attempt} seq={} tick={} service={} region=",
        line.seq, line.tick, line.service_id
    )
    .map_err(|_| LINE)?;
    match region {
        Some(region) => write!(out, "{region}"),
        None => out.write_str("none"),
    }
    .map_err(|_| LINE)?;
    writeln!(out, " pool={pool} ok").map_err(|_| LINE)
}

/// The loaded program's service ID, after the two `init_kernel_evidence` binds.
const LOADED_SERVICE: u64 = 3;
/// The restarts its manifest allows in one window.
const LOADED_RESTARTS: u32 = 1;

/// `RTM.07` (`fos-u1uu5`): `init`'s supervisor deciding the loaded program's
/// starts, over its real regions. It starts an instance only with the rights
/// its manifest names, and a replacement only once the old region is closed
/// with its authority dead and the back-off has passed on the guest's timer.
struct LoadedSupervisor<'a> {
    init: InitSupervisor,
    /// The supervisor's number for each instance and the region it ran in.
    bound: [Option<(u64, RegionId)>; 2],
    sink: &'a mut SupervisionSink<'a>,
}

impl<'a> LoadedSupervisor<'a> {
    const REASON: &'static str = "reason=loaded_supervise";

    /// Register the program under a manifest bound to its ELF's digest. On
    /// the heap: the stack below holds both instances' runs.
    #[inline(never)]
    fn boxed(
        elf: &[u8],
        sink: &'a mut SupervisionSink<'a>,
        budget: &mut AllocBudget,
    ) -> Result<Vec<Self>, &'static str> {
        // The root's own rights over the object it grants. No Witness drains
        // these records yet, and one service needs no jitter between peers.
        let root = MAILBOX_RIGHTS.union(Rights::TRANSFER).bits();
        let mut init = InitSupervisor::new(root, 0, None, 16, 4);
        let manifest = ServiceManifest::new(
            LOADED_SERVICE,
            elf,
            MAILBOX_RIGHTS.bits(),
            &[],
            &[],
            RestartPolicy::Transient,
            LOADED_RESTARTS,
            u64::MAX,
            DEFAULT_TIMESLICE_NS,
            2 * DEFAULT_TIMESLICE_NS,
            true,
            true,
        )
        .map_err(|_| Self::REASON)?;
        init.register_manifest(manifest, budget)
            .map_err(|_| Self::REASON)?;
        init.validate_and_plan_boot_order(budget)
            .map_err(|_| Self::REASON)?;
        budget.charge().map_err(|_| Self::REASON)?;
        let mut slot = Vec::new();
        slot.try_reserve_exact(1).map_err(|_| Self::REASON)?;
        slot.push(Self {
            init,
            bound: [None; 2],
            sink,
        });
        Ok(slot)
    }

    fn now(sched: &Scheduler<'_>) -> Result<u64, &'static str> {
        Ok(sched.regions().map_err(|_| Self::REASON)?.now())
    }

    /// Ask to start the next instance and return the rights it may hold. A
    /// replacement refused for its back-off idles until then and asks again.
    #[inline(never)]
    fn start(
        &mut self,
        sched: &mut Scheduler<'_>,
        idle: &mut dyn FnMut() -> Result<(), &'static str>,
        budget: &mut AllocBudget,
    ) -> Result<Rights, &'static str> {
        let now = Self::now(sched)?;
        let started = if self.bound[0].is_none() {
            self.init.start_service(LOADED_SERVICE, now, budget)
        } else {
            match self.init.spawn_replacement(LOADED_SERVICE, now, budget) {
                Err(InitError::BackoffNotElapsed { earliest_tick }) => {
                    idle_until(sched, earliest_tick, idle, budget)?;
                    let now = Self::now(sched)?;
                    self.init.spawn_replacement(LOADED_SERVICE, now, budget)
                }
                asked => asked,
            }
        };
        if started.is_err() {
            // Past the restart limit, it records entering recovery.
            self.drain()?;
            return Err(Self::REASON);
        }
        let slot = self.init.service_slot(LOADED_SERVICE).ok_or(Self::REASON)?;
        Ok(Rights::from_bits(slot.granted_rights_mask))
    }

    /// The started instance runs in `child`.
    #[inline(never)]
    fn bind(&mut self, child: RegionId) -> Result<(), &'static str> {
        let slot = self.init.service_slot(LOADED_SERVICE).ok_or(Self::REASON)?;
        let free = self.bound.iter_mut().find(|b| b.is_none());
        *free.ok_or(Self::REASON)? = Some((slot.active_region_id, child));
        self.drain()
    }

    /// The instance yielded: the first time, it is ready, having checked its
    /// start-up block. `kill` faults it there.
    #[inline(never)]
    fn yielded(
        &mut self,
        sched: &Scheduler<'_>,
        kill: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), &'static str> {
        let now = Self::now(sched)?;
        let slot = self.init.service_slot(LOADED_SERVICE).ok_or(Self::REASON)?;
        if slot.state == ServiceLifecycle::Starting {
            self.init
                .signal_ready(LOADED_SERVICE, now, budget)
                .map_err(|_| Self::REASON)?;
        }
        if kill {
            self.init
                .fault_service(LOADED_SERVICE, now, budget)
                .map_err(|_| Self::REASON)?;
        }
        self.drain()
    }

    /// `child` is closed and nothing it held still works. A faulted instance
    /// may now be replaced; one that exited is stopped.
    #[inline(never)]
    fn closed(
        &mut self,
        sched: &Scheduler<'_>,
        child: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<(), &'static str> {
        let now = Self::now(sched)?;
        let slot = self.init.service_slot(LOADED_SERVICE).ok_or(Self::REASON)?;
        let token = slot.active_region_id;
        if self.bound.iter().flatten().next_back() != Some(&(token, child)) {
            return Err(Self::REASON);
        }
        if slot.state == ServiceLifecycle::Draining {
            self.init
                .complete_region_closure(LOADED_SERVICE, token, now, budget)
                .map_err(|_| Self::REASON)?;
        } else {
            self.init
                .stop_service(LOADED_SERVICE, now, budget)
                .map_err(|_| Self::REASON)?;
        }
        self.drain()
    }

    /// Print the records made since the last drain, then free their slots.
    fn drain(&mut self) -> Result<(), &'static str> {
        self.init.verify_invariants().map_err(|_| Self::REASON)?;
        for line in self.init.audit_ring() {
            if !line.drained_to_serial {
                let mut bound = self.bound.iter().flatten();
                let region = bound.find(|b| b.0 == line.region_id).map(|b| b.1);
                (self.sink)(line, region)?;
            }
        }
        self.init.drain_to_serial_sink();
        Ok(())
    }
}

/// Leave the CPU idle until logical instant `at`: one root one-shot, one
/// timer interrupt that `idle` waits for, and exactly its one packet.
#[inline(never)]
fn idle_until(
    sched: &mut Scheduler<'_>,
    at: u64,
    idle: &mut dyn FnMut() -> Result<(), &'static str>,
    budget: &mut AllocBudget,
) -> Result<(), &'static str> {
    const BACKOFF: &str = "reason=loaded_backoff";
    sched
        .arm_timer(0, ROOT_REGION, at, at, 0, budget)
        .map_err(|_| BACKOFF)?;
    if sched.compute_next_deadline(0) != Ok(Some(at)) {
        return Err(BACKOFF);
    }
    idle()?;
    let tick = sched
        .on_timer_tick(0, at, budget, &NoopYield)
        .map_err(|_| BACKOFF)?;
    let fired = sched.take_timer_packet(0, ROOT_REGION);
    let expected = |packet: &PortPacket| {
        packet.key == at && packet.edge_count == 1 && packet.trigger == TriggerMode::OneShot
    };
    if tick.charged_ns != 0
        || !matches!(
            tick.action,
            DispatchAction::Idle {
                next_deadline_ns: None,
                ..
            }
        )
        || !matches!(&fired, Ok(Some(packet)) if expected(packet))
        || sched.take_timer_packet(0, ROOT_REGION) != Ok(None)
        || sched.regions().map_err(|_| BACKOFF)?.now() != at
    {
        return Err(BACKOFF);
    }
    Ok(())
}

/// Run the loaded program to `thread_exit`. Under `restart` (`fos-lbmwn`)
/// the supervisor first runs an instance it kills at its first yield; the
/// one that exits is a fresh load into a fresh region with a fresh grant,
/// which `init`'s supervisor admits (`fos-u1uu5`). `idle` waits for one
/// timer interrupt.
/// Consume and immediately wipe the secret boot entropy handoff slot, then
/// derive a domain-separated `BootCsprng` for Nucleus user-space randomness (`fos-4954o`).
fn consume_boot_csprng(
    boot_entropy: Option<&mut Option<[u8; 32]>>,
) -> Option<fos_kernel_crypto::csprng::BootCsprng> {
    let slot = boot_entropy?;
    let mut raw = fos_kernel_crypto::csprng::take_handoff_seed(slot).ok()?;
    let mut derived =
        fos_kernel_crypto::csprng::derive_boot_csprng_seed(&raw, b"nucleus.user-csprng.v1");
    fos_kernel_crypto::sha256::wipe_bytes(&mut raw);
    let rng = fos_kernel_crypto::csprng::BootCsprng::from_boot_seed(Some(derived)).ok();
    fos_kernel_crypto::sha256::wipe_bytes(&mut derived);
    rng
}

fn run_loaded<I: LoadedIo>(
    sched: &mut Scheduler<'_>,
    evidence: &mut EvidenceRuntime,
    program: LoadedProgram<'_, I>,
    idle: &mut dyn FnMut() -> Result<(), &'static str>,
    budget: &mut AllocBudget,
) -> Result<LoadedRun, &'static str> {
    let LoadedProgram {
        enter,
        window,
        elf,
        isa,
        restart,
        linux_personality,
        mut services,
        boot_entropy,
    } = program;
    let mut boot_csprng = consume_boot_csprng(boot_entropy);
    let mut supervisor = match restart {
        Some(sink) => LoadedSupervisor::boxed(elf, sink, budget)?,
        None => Vec::new(),
    };
    let killed = if let Some(supervisor) = supervisor.first_mut() {
        let rights = supervisor.start(sched, idle, budget)?;
        let mut proc_rng = boot_csprng
            .as_mut()
            .map(|b| b.spawn_process_rng(KILLED_THREAD, b"nucleus.proc.v1"));
        let at_random = proc_rng.as_mut().map_or(
            [0u8; 16],
            fos_kernel_crypto::csprng::ProcessCsprng::fill_at_random,
        );
        let composed = compose_loaded(elf, isa, window, linux_personality, budget, at_random)?;
        let inst = if linux_personality {
            run_linux_instance(
                sched,
                evidence,
                enter,
                composed,
                isa,
                KILLED_THREAD,
                (rights, Some(supervisor)),
                None,
                services.as_deref_mut(),
                proc_rng,
                budget,
            )?
        } else {
            drop(proc_rng);
            run_instance(
                sched,
                evidence,
                enter,
                composed,
                KILLED_THREAD,
                (rights, Some(supervisor)),
                None,
                services.as_deref_mut(),
                budget,
            )?
        };
        Some(inst)
    } else {
        None
    };
    let supervised = match supervisor.first_mut() {
        Some(supervisor) => (supervisor.start(sched, idle, budget)?, Some(supervisor)),
        None => (MAILBOX_RIGHTS, None),
    };
    let mut proc_rng = boot_csprng
        .as_mut()
        .map(|b| b.spawn_process_rng(LOADED_THREAD, b"nucleus.proc.v1"));
    let at_random = proc_rng.as_mut().map_or(
        [0u8; 16],
        fos_kernel_crypto::csprng::ProcessCsprng::fill_at_random,
    );
    let composed = compose_loaded(elf, isa, window, linux_personality, budget, at_random)?;
    let dead = killed.map(|instance| DeadInstance {
        handles: instance.handles,
        extra_handles: instance.extra_handles,
    });
    let ran = if linux_personality {
        run_linux_instance(
            sched,
            evidence,
            enter,
            composed,
            isa,
            LOADED_THREAD,
            supervised,
            dead,
            services,
            proc_rng,
            budget,
        )?
    } else {
        drop(proc_rng);
        run_instance(
            sched,
            evidence,
            enter,
            composed,
            LOADED_THREAD,
            supervised,
            dead,
            services,
            budget,
        )?
    };
    Ok(LoadedRun {
        spent: ran.spent,
        refund: ran.refund,
        subregions_closed: ran.subregions_closed
            + killed.map_or(0, |instance| instance.subregions_closed),
        killed: killed.map(|instance| (instance.spent, instance.refund)),
    })
}

/// Carve a funded process region for one loaded instance and move it a copy
/// of a fresh root handle with `rights` (`READ | DUPLICATE`): the authority
/// that must die with it. The root keeps the original, so the object
/// outlives the instance.
fn grant_loaded(
    sched: &mut Scheduler<'_>,
    rights: Rights,
    budget: &mut AllocBudget,
) -> Result<(UserHandles, HandleValue), &'static str> {
    const REGION: &str = "reason=loaded_region";
    // Carve first: the guarantee comes from memory the root's own entries
    // have not taken.
    let (child, table) = sched
        .process_access()
        .map_err(|_| REGION)?
        .carve_process(
            ROOT_REGION,
            LOADED_GRANT,
            LOADED_ENTRIES as usize,
            u64::from(u32::MAX),
            budget,
        )
        .map_err(|_| REGION)?;
    let RegionReply::Handle(held) = sched
        .region_step(RegionOp::Create(ROOT_REGION, LOADED_VALUE), budget)
        .map_err(|_| REGION)?
    else {
        return Err(REGION);
    };
    let RegionReply::Handle(value) = sched
        .region_step(
            RegionOp::Duplicate(held, MAILBOX_RIGHTS.union(Rights::TRANSFER)),
            budget,
        )
        .map_err(|_| REGION)?
    else {
        return Err(REGION);
    };
    let mut access = sched.process_access().map_err(|_| REGION)?;
    let src_table = access.inspect().table_id;
    let issued = access
        .transfer(
            TransferSpec {
                src_table,
                handle: value,
                dst_table: table,
                dst_region: child,
                mask: Some(rights),
            },
            budget,
        )
        .map_err(|_| REGION)?;
    if access.write_value(table, issued, 0) != Err(ObjectError::RightsDenied) {
        return Err(REGION);
    }
    let root = access.inspect();
    let live = root
        .objects
        .authorize(&root.core, table, issued, None, Rights::READ);
    if !live.is_ok_and(|(entry, object)| {
        entry.owner == child && entry.rights == MAILBOX_RIGHTS && object.home == ROOT_REGION
    }) || root.objects.read_value(&root.core, table, issued) != Ok(LOADED_VALUE)
        || root.objects.read_value(&root.core, src_table, value) != Err(ObjectError::StaleHandle)
        || root.objects.read_value(&root.core, src_table, held) != Ok(LOADED_VALUE)
        || root.objects.owned_entry_count(child) != 1
    {
        return Err(REGION);
    }
    Ok((
        UserHandles {
            table,
            child,
            issued,
        },
        held,
    ))
}

#[derive(Clone, Copy)]
struct DeadInstance {
    handles: UserHandles,
    /// Additional bootstrap/device capability handles held by the killed
    /// instance that must also be dead once its region closes.
    extra_handles: [Option<HandleValue>; 4],
}

#[derive(Clone, Copy)]
struct Instance {
    spent: u64,
    refund: u64,
    subregions_closed: u64,
    handles: UserHandles,
    extra_handles: [Option<HandleValue>; 4],
}

const fn abi_err_bits(err: AbiErr) -> u64 {
    (1u64 << 32) | (err as u64)
}

const fn map_obj_err(err: ObjectError) -> AbiErr {
    match err {
        ObjectError::StaleHandle => AbiErr::BadHandle,
        ObjectError::Revoked => AbiErr::Revoked,
        ObjectError::RightsDenied | ObjectError::ExecuteDenied => AbiErr::AccessDenied,
        ObjectError::WrongObjectKind => AbiErr::WrongType,
        ObjectError::RegionClosing => AbiErr::RegionClosing,
        ObjectError::Busy => AbiErr::Busy,
        ObjectError::BudgetExhausted => AbiErr::BudgetExhausted,
        ObjectError::SlotsExhausted => AbiErr::LimitExceeded,
        ObjectError::OutOfMemory => AbiErr::NoMemory,
        _ => AbiErr::BadState,
    }
}

const fn map_region_err(err: RegionError) -> AbiErr {
    match err {
        RegionError::Exhausted => AbiErr::BudgetExhausted,
        RegionError::Closing | RegionError::WrongPhase => AbiErr::RegionClosing,
        RegionError::Busy => AbiErr::Busy,
        RegionError::OutOfMemory => AbiErr::NoMemory,
        _ => AbiErr::BadState,
    }
}

const fn map_channel_err(err: ChannelError) -> AbiErr {
    match err {
        ChannelError::OutOfMemory => AbiErr::NoMemory,
        ChannelError::QueueFull => AbiErr::RingFull,
        ChannelError::PayloadTooLarge => AbiErr::BufferTooSmall,
        ChannelError::PeerClosed => AbiErr::PeerClosed,
        ChannelError::ServerPanicked => AbiErr::ServerLost,
        ChannelError::LabelFlowDenied => AbiErr::FlowDenied,
        ChannelError::InvalidEndpoint | ChannelError::StaleEndpoint => AbiErr::BadHandle,
        _ => AbiErr::BadState,
    }
}

/// Which kernel-side capability service owns a channel pair's server endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServiceKind {
    Bootstrap,
    Console,
    Net,
    Block,
}

/// `(dst_ep_idx, msg_seq, escrowed_handle, attenuated_rights, record_dead)`
type EscrowEntry = (usize, u64, HandleValue, Rights, bool);

/// Heap-boxed IPC + nested-region state for one live loaded process.
/// Lazily allocated on first `region_open`, `channel_create`, or bootstrap
/// service attachment so simple programs pay zero extra heap or stack cost.
struct LoadedIpcState {
    channels: IpcRuntime,
    user_tid: ChanThreadId,
    svc_tid: ChanThreadId,
    endpoints: [Option<EndpointRef>; MAX_LOADED_CHANNELS * 2],
    closed: [bool; MAX_LOADED_CHANNELS * 2],
    service_kinds: [Option<ServiceKind>; MAX_LOADED_CHANNELS * 2],
    /// Bootstrap + opened device capability handles minted into `handles.table`
    /// so `supervise=restart` proves every one of them dies with its region.
    issued_service_handles: [Option<HandleValue>; 4],
    escrow_table: Option<TableId>,
    escrow_entries: [Option<EscrowEntry>; MAX_LOADED_ESCROW],
    subregions: [Option<RegionId>; MAX_LOADED_SUBREGIONS],
    subregions_closed: u64,
}

impl LoadedIpcState {
    fn record_issued_service_handle(&mut self, hv: HandleValue) {
        if let Some(slot) = self.issued_service_handles.iter_mut().find(|s| s.is_none()) {
            *slot = Some(hv);
        }
    }
}

#[inline(never)]
fn ensure_loaded_ipc<'a>(
    slot: &'a mut Vec<LoadedIpcState>,
    child: RegionId,
    budget: &mut AllocBudget,
) -> Result<&'a mut LoadedIpcState, AbiErr> {
    if slot.is_empty() {
        let mut channels = IpcRuntime::new(1);
        let mk_cfg = |home_region| ThreadConfig {
            principal: PrincipalRef::default(),
            home_region,
            cpu_id: 0,
            affinity_mask: 1,
            security_tag: 1,
            smt_sibling_tag: None,
            team_id: 0,
            lease_epoch: 1,
            priority: 4,
            budget_cost: 0,
            budget_cpu: LOADED_CALL_COUNT,
            label: LabelSet::new(0, 0, 0, 1),
            dispatcher: None,
        };
        let user_tid = channels
            .spawn_thread(mk_cfg(child), budget)
            .map_err(map_channel_err)?;
        let svc_tid = channels
            .spawn_thread(mk_cfg(ROOT_REGION), budget)
            .map_err(map_channel_err)?;
        budget.charge().map_err(|_| AbiErr::NoMemory)?;
        slot.try_reserve_exact(1).map_err(|_| AbiErr::NoMemory)?;
        slot.push(LoadedIpcState {
            channels,
            user_tid,
            svc_tid,
            endpoints: [None; MAX_LOADED_CHANNELS * 2],
            closed: [false; MAX_LOADED_CHANNELS * 2],
            service_kinds: [None; MAX_LOADED_CHANNELS * 2],
            issued_service_handles: [None; 4],
            escrow_table: None,
            escrow_entries: [None; MAX_LOADED_ESCROW],
            subregions: [None; MAX_LOADED_SUBREGIONS],
            subregions_closed: 0,
        });
    }
    slot.first_mut().ok_or(AbiErr::NoMemory)
}

#[inline(never)]
fn attach_service_channel(
    sched: &mut Scheduler<'_>,
    handles: UserHandles,
    ipc_box: &mut Vec<LoadedIpcState>,
    budget: &mut AllocBudget,
) -> Result<u64, &'static str> {
    const REGION: &str = "reason=loaded_region";
    let ipc = ensure_loaded_ipc(ipc_box, handles.child, budget).map_err(|_| REGION)?;
    let (user_ep, kernel_ep) = ipc
        .channels
        .create_channel(ipc.user_tid, ipc.svc_tid, 4, MAX_LOADED_IO, 1, budget)
        .map_err(|_| REGION)?;
    let mut opts = CreateOptions::value_cell(0);
    opts.kind = ObjectKind::ChannelEndpoint;
    opts.initial_rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::TRANSFER);
    let mut access = sched.process_access().map_err(|_| REGION)?;
    let hv = access
        .create_object(handles.table, handles.child, opts, None, budget)
        .map_err(|_| REGION)?;
    ipc.endpoints[0] = Some(user_ep);
    ipc.endpoints[1] = Some(kernel_ep);
    ipc.closed[0] = false;
    ipc.closed[1] = false;
    ipc.service_kinds[0] = Some(ServiceKind::Bootstrap);
    ipc.record_issued_service_handle(hv);
    encode_handle(hv).map_err(|_| REGION)
}

#[inline(never)]
fn close_region_steps(
    sched: &mut Scheduler<'_>,
    region: RegionId,
    budget: &mut AllocBudget,
) -> Result<(), AbiErr> {
    for op in [
        RegionOp::Cancel(region),
        RegionOp::Drain(region),
        RegionOp::Finalize(region),
        RegionOp::Close(region),
    ] {
        if sched.region_step(op, budget) != Ok(RegionReply::Done) {
            return Err(AbiErr::BadState);
        }
    }
    Ok(())
}

#[inline(never)]
fn loaded_region_open(
    sched: &mut Scheduler<'_>,
    handles: UserHandles,
    ipc_box: &mut Vec<LoadedIpcState>,
    cpu_req: u64,
    mem_req: u64,
    budget: &mut AllocBudget,
) -> (u64, u64) {
    if cpu_req < 2 {
        return (0, abi_err_bits(AbiErr::InvalidArgument));
    }
    let ipc = match ensure_loaded_ipc(ipc_box, handles.child, budget) {
        Ok(ipc) => ipc,
        Err(e) => return (0, abi_err_bits(e)),
    };
    let Some(slot_idx) = ipc.subregions.iter().position(Option::is_none) else {
        return (0, abi_err_bits(AbiErr::LimitExceeded));
    };
    let sub_grant = Budget {
        cpu: cpu_req,
        memory_guarantee: mem_req,
        memory_limit: mem_req,
        priority_ceiling: LOADED_GRANT.priority_ceiling,
        ..Budget::cost(0)
    };
    let sub_id = {
        let Ok(mut access) = sched.process_access() else {
            return (0, abi_err_bits(AbiErr::BadState));
        };
        match access.carve_subregion(handles.child, sub_grant, budget) {
            Ok(id) => id,
            Err(e) => return (0, abi_err_bits(map_region_err(e))),
        }
    };
    let mut opts = CreateOptions::value_cell(sub_id as u64);
    opts.kind = ObjectKind::Region;
    opts.initial_rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::REVOKE);
    let created = {
        let Ok(mut access) = sched.process_access() else {
            return (0, abi_err_bits(AbiErr::BadState));
        };
        access.create_object(handles.table, handles.child, opts, Some(sub_id), budget)
    };
    match created {
        Ok(hv) => match encode_handle(hv) {
            Ok(bits) => {
                ipc.subregions[slot_idx] = Some(sub_id);
                (bits, 0)
            }
            Err(e) => {
                if let Ok(mut access) = sched.process_access() {
                    let _ = access.release_handle(handles.table, hv, budget);
                }
                if close_region_steps(sched, sub_id, budget).is_ok() {
                    ipc.subregions_closed += 1;
                }
                (0, abi_err_bits(e))
            }
        },
        Err(e) => {
            if close_region_steps(sched, sub_id, budget).is_ok() {
                ipc.subregions_closed += 1;
            }
            (0, abi_err_bits(map_obj_err(e)))
        }
    }
}

#[inline(never)]
fn loaded_region_close(
    sched: &mut Scheduler<'_>,
    handles: UserHandles,
    ipc_box: &mut [LoadedIpcState],
    bits: u64,
    budget: &mut AllocBudget,
) -> (u64, u64) {
    let Ok(hv) = decode_handle(bits) else {
        return (0, abi_err_bits(AbiErr::BadHandle));
    };
    let Some(ipc) = ipc_box.first_mut() else {
        return (0, abi_err_bits(AbiErr::WrongType));
    };
    let (sub_id, slot_idx, refund) = {
        let Ok(root) = sched.regions() else {
            return (0, abi_err_bits(AbiErr::BadState));
        };
        let (_, obj) = match root.objects.authorize(
            &root.core,
            handles.table,
            hv,
            Some(ObjectKind::Region),
            Rights::WRITE,
        ) {
            Ok(pair) => pair,
            Err(e) => return (0, abi_err_bits(map_obj_err(e))),
        };
        let Some(sub_id) = obj.region_target else {
            return (0, abi_err_bits(AbiErr::WrongType));
        };
        let Some(slot_idx) = ipc.subregions.iter().position(|&r| r == Some(sub_id)) else {
            return (0, abi_err_bits(AbiErr::AccessDenied));
        };
        let Ok(acc) = root.core.account(sub_id) else {
            return (0, abi_err_bits(AbiErr::BadState));
        };
        (sub_id, slot_idx, acc.cpu_free)
    };
    if let Err(e) = close_region_steps(sched, sub_id, budget) {
        return (0, abi_err_bits(e));
    }
    ipc.subregions[slot_idx] = None;
    ipc.subregions_closed += 1;
    if let Ok(mut access) = sched.process_access() {
        let _ = access.release_handle(handles.table, hv, budget);
    }
    (refund, 0)
}

#[inline(never)]
fn loaded_handle_revoke(
    sched: &mut Scheduler<'_>,
    handles: UserHandles,
    ipc_box: &mut [LoadedIpcState],
    bits: u64,
    budget: &mut AllocBudget,
) -> (u64, u64) {
    let Ok(hv) = decode_handle(bits) else {
        let c = abi_err_bits(AbiErr::BadHandle);
        return (c, c);
    };
    let ep_idx = sched.regions().ok().and_then(|root| {
        let (_, obj) = root
            .objects
            .authorize(&root.core, handles.table, hv, None, Rights::REVOKE)
            .ok()?;
        (obj.kind == ObjectKind::ChannelEndpoint).then_some(obj.value as usize)
    });
    let Ok(mut access) = sched.process_access() else {
        let c = abi_err_bits(AbiErr::BadState);
        return (c, c);
    };
    match access.revoke_whole_object(handles.table, hv, 16, budget) {
        Ok(_) => {
            if let (Some(idx), Some(ipc)) = (ep_idx, ipc_box.first_mut())
                && let Some(ep) = ipc.endpoints.get(idx).copied().flatten()
            {
                let _ = ipc.channels.close_endpoint(ep, false);
                ipc.closed[idx] = true;
            }
            (0, 0)
        }
        Err(e) => {
            let c = abi_err_bits(map_obj_err(e));
            (c, c)
        }
    }
}

#[inline(never)]
fn loaded_channel_create(
    sched: &mut Scheduler<'_>,
    handles: UserHandles,
    ipc_box: &mut Vec<LoadedIpcState>,
    max_msgs_arg: u64,
    budget: &mut AllocBudget,
) -> (u64, u64) {
    let max_msgs = if max_msgs_arg == 0 {
        4
    } else {
        usize::try_from(max_msgs_arg).unwrap_or(8).clamp(1, 8)
    };
    let ipc = match ensure_loaded_ipc(ipc_box, handles.child, budget) {
        Ok(ipc) => ipc,
        Err(e) => return (0, abi_err_bits(e)),
    };
    let Some(pair) = (0..MAX_LOADED_CHANNELS)
        .find(|&p| ipc.endpoints[p * 2].is_none() && ipc.endpoints[p * 2 + 1].is_none())
    else {
        return (0, abi_err_bits(AbiErr::LimitExceeded));
    };
    let (idx_a, idx_b) = (pair * 2, pair * 2 + 1);
    let (ep_a, ep_b) = match ipc.channels.create_channel(
        ipc.user_tid,
        ipc.user_tid,
        max_msgs,
        MAX_LOADED_IO,
        1,
        budget,
    ) {
        Ok(pair) => pair,
        Err(e) => return (0, abi_err_bits(map_channel_err(e))),
    };
    let rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::TRANSFER)
        .union(Rights::REVOKE);
    let mk_opts = |idx: usize| {
        let mut opts = CreateOptions::value_cell(idx as u64);
        opts.kind = ObjectKind::ChannelEndpoint;
        opts.initial_rights = rights;
        opts
    };
    let Ok(mut access) = sched.process_access() else {
        let _ = ipc.channels.close_endpoint(ep_a, false);
        let _ = ipc.channels.close_endpoint(ep_b, false);
        return (0, abi_err_bits(AbiErr::BadState));
    };
    let hv_a =
        match access.create_object(handles.table, handles.child, mk_opts(idx_a), None, budget) {
            Ok(h) => h,
            Err(e) => {
                let _ = ipc.channels.close_endpoint(ep_a, false);
                let _ = ipc.channels.close_endpoint(ep_b, false);
                return (0, abi_err_bits(map_obj_err(e)));
            }
        };
    let hv_b =
        match access.create_object(handles.table, handles.child, mk_opts(idx_b), None, budget) {
            Ok(h) => h,
            Err(e) => {
                let _ = access.release_handle(handles.table, hv_a, budget);
                let _ = ipc.channels.close_endpoint(ep_a, false);
                let _ = ipc.channels.close_endpoint(ep_b, false);
                return (0, abi_err_bits(map_obj_err(e)));
            }
        };
    let (Ok(bits_a), Ok(bits_b)) = (encode_handle(hv_a), encode_handle(hv_b)) else {
        let _ = access.release_handle(handles.table, hv_a, budget);
        let _ = access.release_handle(handles.table, hv_b, budget);
        let _ = ipc.channels.close_endpoint(ep_a, false);
        let _ = ipc.channels.close_endpoint(ep_b, false);
        return (0, abi_err_bits(AbiErr::LimitExceeded));
    };
    ipc.endpoints[idx_a] = Some(ep_a);
    ipc.endpoints[idx_b] = Some(ep_b);
    ipc.closed[idx_a] = false;
    ipc.closed[idx_b] = false;
    (bits_a, bits_b)
}

fn parse_u64_ascii(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(acc)
}

struct BoundedSlice<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> BoundedSlice<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        let avail = self.buf.len().saturating_sub(self.len);
        let take = bytes.len().min(avail);
        if take > 0 {
            self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
            self.len += take;
        }
    }

    fn push_u64(&mut self, mut val: u64) {
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        if val == 0 {
            self.push_bytes(b"0");
            return;
        }
        while val > 0 {
            i -= 1;
            tmp[i] = b'0' + (val % 10) as u8;
            val /= 10;
        }
        self.push_bytes(&tmp[i..]);
    }

    fn push_ipv4(&mut self, ip: [u8; 4]) {
        for (idx, &oct) in ip.iter().enumerate() {
            if idx > 0 {
                self.push_bytes(b".");
            }
            self.push_u64(u64::from(oct));
        }
    }

    fn push_hex(&mut self, bytes: &[u8]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &b in bytes {
            let pair = [HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0F)]];
            self.push_bytes(&pair);
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Mint a capability-scoped device/service channel endpoint in `ipc.escrow_table`
/// and send `ok_label` with the escrowed handle attached to the bootstrap channel.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn open_service_endpoint(
    sched: &mut Scheduler<'_>,
    handles: UserHandles,
    ipc: &mut LoadedIpcState,
    dst_ep_idx: usize,
    svc_ep: EndpointRef,
    kind: ServiceKind,
    ok_label: &[u8],
    budget: &mut AllocBudget,
) {
    let send_err = |ipc: &mut LoadedIpcState, msg: &[u8], budget: &mut AllocBudget| {
        let _ = ipc
            .channels
            .channel_send_one_way(None, svc_ep, msg, &[], budget);
    };
    let Some(pair) = (0..MAX_LOADED_CHANNELS)
        .find(|&p| ipc.endpoints[p * 2].is_none() && ipc.endpoints[p * 2 + 1].is_none())
    else {
        send_err(ipc, b"ERR:LIMIT", budget);
        return;
    };
    let Some(esc_slot) = ipc.escrow_entries.iter().position(Option::is_none) else {
        send_err(ipc, b"ERR:LIMIT", budget);
        return;
    };
    let (idx_u, idx_k) = (pair * 2, pair * 2 + 1);
    let Ok((user_ep, kernel_ep)) =
        ipc.channels
            .create_channel(ipc.user_tid, ipc.svc_tid, 4, MAX_LOADED_IO, 1, budget)
    else {
        send_err(ipc, b"ERR:NOMEM", budget);
        return;
    };
    let rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::DUPLICATE)
        .union(Rights::TRANSFER)
        .union(Rights::REVOKE);
    let mut opts = CreateOptions::value_cell(idx_u as u64);
    opts.kind = ObjectKind::ChannelEndpoint;
    opts.initial_rights = rights;
    let Ok(mut access) = sched.process_access() else {
        let _ = ipc.channels.close_endpoint(user_ep, false);
        let _ = ipc.channels.close_endpoint(kernel_ep, false);
        send_err(ipc, b"ERR:STATE", budget);
        return;
    };
    let escrow_table = match ipc.escrow_table {
        Some(t) => t,
        None => match access.create_escrow_table(handles.child, MAX_LOADED_ESCROW, budget) {
            Ok(t) => {
                ipc.escrow_table = Some(t);
                t
            }
            Err(_) => {
                let _ = ipc.channels.close_endpoint(user_ep, false);
                let _ = ipc.channels.close_endpoint(kernel_ep, false);
                send_err(ipc, b"ERR:NOMEM", budget);
                return;
            }
        },
    };
    let Ok(esc_hv) = access.create_object(escrow_table, handles.child, opts, None, budget) else {
        let _ = ipc.channels.close_endpoint(user_ep, false);
        let _ = ipc.channels.close_endpoint(kernel_ep, false);
        send_err(ipc, b"ERR:LIMIT", budget);
        return;
    };
    let Ok(reply_seq) = ipc
        .channels
        .channel_send_one_way(None, svc_ep, ok_label, &[], budget)
    else {
        let _ = access.release_handle(escrow_table, esc_hv, budget);
        let _ = ipc.channels.close_endpoint(user_ep, false);
        let _ = ipc.channels.close_endpoint(kernel_ep, false);
        return;
    };
    ipc.endpoints[idx_u] = Some(user_ep);
    ipc.endpoints[idx_k] = Some(kernel_ep);
    ipc.closed[idx_u] = false;
    ipc.closed[idx_k] = false;
    ipc.service_kinds[idx_u] = Some(kind);
    ipc.escrow_entries[esc_slot] = Some((dst_ep_idx, reply_seq, esc_hv, rights, true));
}

/// Fallibly allocate a zero-initialized heap buffer charged to `budget`.
/// Uses `try_reserve_exact` + `resize` instead of `vec![0; len]` so OOM
/// stays fallible in the kernel (`FOS-INV-20`).
#[allow(clippy::slow_vector_initialization)]
fn alloc_zeroed_buf(len: usize, budget: &mut AllocBudget) -> Option<Vec<u8>> {
    budget.charge().ok()?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).ok()?;
    buf.resize(len, 0);
    Some(buf)
}

/// Dispatch one capability-scoped request sent to a kernel service endpoint
/// (`Bootstrap`, `Console`, `Net`, or `Block`) and queue its reply on the peer.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn handle_service_send<I: LoadedIo>(
    sched: &mut Scheduler<'_>,
    handles: UserHandles,
    ipc: &mut LoadedIpcState,
    ep_idx: usize,
    kind: ServiceKind,
    services: &mut I,
    budget: &mut AllocBudget,
) {
    let Some(svc_ep) = ipc.endpoints.get(ep_idx ^ 1).copied().flatten() else {
        return;
    };
    let Ok(Some(req)) = ipc.channels.channel_receive(svc_ep, budget) else {
        return;
    };
    let body = req.payload.as_slice();
    let Some(mut reply_storage) = alloc_zeroed_buf(MAX_LOADED_IO, budget) else {
        return;
    };
    let mut reply = BoundedSlice::new(reply_storage.as_mut_slice());
    match kind {
        ServiceKind::Bootstrap => {
            if body == b"GET:/etc/os-release" {
                if let Some(os_release) = services.os_release() {
                    reply.push_bytes(os_release);
                } else {
                    reply.push_bytes(b"ERR:ENOENT");
                }
            } else if body == b"SLOT:INFO" {
                if let Some(summary) = services.slot_info() {
                    reply.push_bytes(b"OK:slot=");
                    reply.push_u64(u64::from(summary.slot));
                    reply.push_bytes(b" gen=");
                    reply.push_u64(summary.generation);
                    match summary.mode {
                        BootMode::Committed => {
                            reply.push_bytes(b" mode=committed rem=0");
                        }
                        BootMode::Trial {
                            remaining_attempts, ..
                        } => {
                            reply.push_bytes(b" mode=trial rem=");
                            reply.push_u64(u64::from(remaining_attempts));
                        }
                        BootMode::RolledBack { .. } => {
                            reply.push_bytes(b" mode=rolled_back rem=0");
                        }
                    }
                    reply.push_bytes(if summary.ab_mode { b" ab=1" } else { b" ab=0" });
                } else {
                    reply.push_bytes(b"ERR:NO_DEV");
                }
            } else if body == b"SLOT:COMMIT" {
                match services.slot_commit() {
                    Ok(credit) => {
                        if credit.committed {
                            reply.push_bytes(b"OK:committed slot=");
                            reply.push_u64(u64::from(credit.slot));
                            reply.push_bytes(b" gen=");
                            reply.push_u64(credit.generation);
                        } else {
                            reply.push_bytes(b"OK:credited slot=");
                            reply.push_u64(u64::from(credit.slot));
                            reply.push_bytes(b" gen=");
                            reply.push_u64(credit.generation);
                            reply.push_bytes(b" credits=");
                            reply.push_u64(u64::from(credit.healthy_credits));
                            reply.push_bytes(b"/");
                            reply.push_u64(u64::from(credit.required_boots));
                        }
                    }
                    Err("not_trial") => {
                        reply.push_bytes(b"ERR:NOT_TRIAL");
                    }
                    Err("witness_tampered") => {
                        reply.push_bytes(b"ERR:WITNESS_CORRUPT");
                    }
                    Err("no_dev") => {
                        reply.push_bytes(b"ERR:NO_DEV");
                    }
                    Err(reason) => {
                        reply.push_bytes(b"ERR:IO:");
                        reply.push_bytes(reason.as_bytes());
                    }
                }
            } else if body == b"WITNESS:HEAD" {
                match services.witness_read(&mut []) {
                    Ok((summary, _)) => {
                        reply.push_bytes(b"OK:count=");
                        reply.push_u64(u64::from(summary.count));
                        reply.push_bytes(b" head=");
                        push_hex8(&mut reply, &summary.head_hash[..8]);
                    }
                    Err("witness_tampered") => {
                        reply.push_bytes(b"ERR:WITNESS_CORRUPT");
                    }
                    Err("no_dev") => {
                        reply.push_bytes(b"ERR:NO_DEV");
                    }
                    Err(reason) => {
                        reply.push_bytes(b"ERR:IO:");
                        reply.push_bytes(reason.as_bytes());
                    }
                }
            } else if body == b"OPEN:CON" {
                if services.has_console() {
                    open_service_endpoint(
                        sched,
                        handles,
                        ipc,
                        ep_idx,
                        svc_ep,
                        ServiceKind::Console,
                        b"OK:CON",
                        budget,
                    );
                    return;
                }
                reply.push_bytes(b"ERR:NO_DEV");
            } else if body == b"OPEN:NET" {
                if services.net_info().is_some() {
                    open_service_endpoint(
                        sched,
                        handles,
                        ipc,
                        ep_idx,
                        svc_ep,
                        ServiceKind::Net,
                        b"OK:NET",
                        budget,
                    );
                    return;
                }
                reply.push_bytes(b"ERR:NO_DEV");
            } else if body == b"OPEN:BLK" {
                if services.blk_info().is_some() {
                    open_service_endpoint(
                        sched,
                        handles,
                        ipc,
                        ep_idx,
                        svc_ep,
                        ServiceKind::Block,
                        b"OK:BLK",
                        budget,
                    );
                    return;
                }
                reply.push_bytes(b"ERR:NO_DEV");
            } else {
                reply.push_bytes(b"ERR:ENOENT");
            }
        }
        ServiceKind::Console => {
            if let Some(text) = body.strip_prefix(b"CON:WRITE:") {
                match services.console_write(text) {
                    Ok(n) => {
                        reply.push_bytes(b"OK:");
                        reply.push_u64(n as u64);
                    }
                    Err("bad_arg") => {
                        reply.push_bytes(b"ERR:BAD_ARG");
                    }
                    Err("no_dev") => {
                        reply.push_bytes(b"ERR:NO_DEV");
                    }
                    Err(r) => {
                        reply.push_bytes(b"ERR:IO:");
                        reply.push_bytes(r.as_bytes());
                    }
                }
            } else if let Some(len_bytes) = body.strip_prefix(b"CON:READ:") {
                if let Some(req_len) =
                    parse_u64_ascii(len_bytes).and_then(|v| usize::try_from(v).ok())
                    && (1..=CONSOLE_LINE).contains(&req_len)
                {
                    if let Some(mut scratch) = alloc_zeroed_buf(req_len, budget) {
                        match services.console_read(scratch.as_mut_slice()) {
                            Ok(n) => {
                                reply.push_bytes(b"OK:");
                                reply.push_bytes(&scratch[..n.min(req_len)]);
                            }
                            Err("bad_arg") => reply.push_bytes(b"ERR:BAD_ARG"),
                            Err("no_dev") => reply.push_bytes(b"ERR:NO_DEV"),
                            Err(r) => {
                                reply.push_bytes(b"ERR:IO:");
                                reply.push_bytes(r.as_bytes());
                            }
                        }
                    } else {
                        reply.push_bytes(b"ERR:NOMEM");
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else {
                reply.push_bytes(b"ERR:BAD_CMD");
            }
        }
        ServiceKind::Net => {
            if body == b"NET:INFO" {
                if let Some((ip, gw)) = services.net_info() {
                    reply.push_bytes(b"OK:ip=");
                    reply.push_ipv4(ip);
                    reply.push_bytes(b" gw=");
                    reply.push_ipv4(gw);
                } else {
                    reply.push_bytes(b"ERR:NO_DEV");
                }
            } else if let Some(rest) = body.strip_prefix(b"TCP:") {
                if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Some(port) =
                        parse_u64_ascii(&rest[..colon]).and_then(|v| u16::try_from(v).ok())
                    && port > 0
                    && !rest[colon + 1..].is_empty()
                {
                    let cap = MAX_LOADED_IO.saturating_sub(3);
                    if let Some(mut scratch) = alloc_zeroed_buf(cap, budget) {
                        match services.net_tcp(port, &rest[colon + 1..], scratch.as_mut_slice()) {
                            Ok(n) => {
                                reply.push_bytes(b"OK:");
                                reply.push_bytes(&scratch[..n.min(cap)]);
                            }
                            Err("no_dev") => {
                                reply.push_bytes(b"ERR:NO_DEV");
                            }
                            Err(r) => {
                                reply.push_bytes(b"ERR:NET:");
                                reply.push_bytes(r.as_bytes());
                            }
                        }
                    } else {
                        reply.push_bytes(b"ERR:NOMEM");
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"HTTP:") {
                if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Some(port) =
                        parse_u64_ascii(&rest[..colon]).and_then(|v| u16::try_from(v).ok())
                    && port > 0
                    && let Ok(path) = core::str::from_utf8(&rest[colon + 1..])
                    && path.starts_with('/')
                {
                    let cap = MAX_LOADED_IO.saturating_sub(12);
                    if let Some(mut scratch) = alloc_zeroed_buf(cap, budget) {
                        match services.net_http(port, path, scratch.as_mut_slice()) {
                            Ok((status, n)) => {
                                reply.push_bytes(b"OK:");
                                reply.push_u64(u64::from(status));
                                reply.push_bytes(b":");
                                reply.push_bytes(&scratch[..n.min(cap)]);
                            }
                            Err("no_dev") => {
                                reply.push_bytes(b"ERR:NO_DEV");
                            }
                            Err(r) => {
                                reply.push_bytes(b"ERR:NET:");
                                reply.push_bytes(r.as_bytes());
                            }
                        }
                    } else {
                        reply.push_bytes(b"ERR:NOMEM");
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"UDP:") {
                if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Some(port) =
                        parse_u64_ascii(&rest[..colon]).and_then(|v| u16::try_from(v).ok())
                    && port > 0
                    && !rest[colon + 1..].is_empty()
                {
                    let cap = MAX_LOADED_IO.saturating_sub(3);
                    if let Some(mut scratch) = alloc_zeroed_buf(cap, budget) {
                        let dst_ip = if port == 53 { QEMU_DNS_IP } else { LAB_GATEWAY };
                        match services.net_udp(
                            dst_ip,
                            port,
                            &rest[colon + 1..],
                            scratch.as_mut_slice(),
                        ) {
                            Ok(n) => {
                                reply.push_bytes(b"OK:");
                                reply.push_bytes(&scratch[..n.min(cap)]);
                            }
                            Err("no_dev") => {
                                reply.push_bytes(b"ERR:NO_DEV");
                            }
                            Err(r) => {
                                reply.push_bytes(b"ERR:NET:");
                                reply.push_bytes(r.as_bytes());
                            }
                        }
                    } else {
                        reply.push_bytes(b"ERR:NOMEM");
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"DNS:") {
                let (dst_ip, port, host) = if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Some(p) =
                        parse_u64_ascii(&rest[..colon]).and_then(|v| u16::try_from(v).ok())
                    && p > 0
                {
                    let ip = if p == 53 { QEMU_DNS_IP } else { LAB_GATEWAY };
                    (ip, p, &rest[colon + 1..])
                } else {
                    (QEMU_DNS_IP, 53u16, rest)
                };
                if !host.is_empty() {
                    match services.net_dns(dst_ip, port, host) {
                        Ok(rec) => {
                            reply.push_bytes(b"OK:");
                            reply.push_u64(u64::from(rec.ip[0]));
                            reply.push_bytes(b".");
                            reply.push_u64(u64::from(rec.ip[1]));
                            reply.push_bytes(b".");
                            reply.push_u64(u64::from(rec.ip[2]));
                            reply.push_bytes(b".");
                            reply.push_u64(u64::from(rec.ip[3]));
                            reply.push_bytes(b":");
                            reply.push_u64(u64::from(rec.ttl));
                        }
                        Err("no_dev") => reply.push_bytes(b"ERR:NO_DEV"),
                        Err(r) => {
                            reply.push_bytes(b"ERR:NET:");
                            reply.push_bytes(r.as_bytes());
                        }
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"EXT4:WRITE:") {
                if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Ok(name) = core::str::from_utf8(&rest[..colon])
                {
                    let payload = &rest[colon + 1..];
                    match services.ext4_write_sync_file(name, payload) {
                        Ok(()) => {
                            reply.push_bytes(b"OK:");
                            reply.push_u64(payload.len() as u64);
                        }
                        Err("bad_arg") => reply.push_bytes(b"ERR:BAD_ARG"),
                        Err("no_dev") => reply.push_bytes(b"ERR:NO_DEV"),
                        Err(r) => {
                            reply.push_bytes(b"ERR:IO:");
                            reply.push_bytes(r.as_bytes());
                        }
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"EXT4:READ:") {
                if let Ok(name) = core::str::from_utf8(rest) {
                    let cap = MAX_LOADED_IO.saturating_sub(3);
                    if let Some(mut scratch) = alloc_zeroed_buf(cap, budget) {
                        match services.ext4_read_file(name, scratch.as_mut_slice()) {
                            Ok(n) => {
                                reply.push_bytes(b"OK:");
                                reply.push_bytes(&scratch[..n.min(cap)]);
                            }
                            Err("enoent") => reply.push_bytes(b"ERR:ENOENT"),
                            Err("bad_arg") => reply.push_bytes(b"ERR:BAD_ARG"),
                            Err("no_dev") => reply.push_bytes(b"ERR:NO_DEV"),
                            Err(r) => {
                                reply.push_bytes(b"ERR:IO:");
                                reply.push_bytes(r.as_bytes());
                            }
                        }
                    } else {
                        reply.push_bytes(b"ERR:NOMEM");
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else {
                reply.push_bytes(b"ERR:BAD_CMD");
            }
        }
        ServiceKind::Block => {
            if body == b"BLK:INFO" {
                if let Some((base, count)) = services.blk_info() {
                    reply.push_bytes(b"OK:base=");
                    reply.push_u64(base);
                    reply.push_bytes(b" count=");
                    reply.push_u64(count);
                    reply.push_bytes(b" user_start=1");
                } else {
                    reply.push_bytes(b"ERR:NO_DEV");
                }
            } else if let Some(rest) = body.strip_prefix(b"BLK:WRITE:") {
                if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Some(rel) = parse_u64_ascii(&rest[..colon])
                    && !rest[colon + 1..].is_empty()
                {
                    let payload = &rest[colon + 1..];
                    match services.blk_write(rel, payload) {
                        Ok(()) => {
                            reply.push_bytes(b"OK:");
                            reply.push_u64(rel);
                            reply.push_bytes(b":");
                            reply.push_u64(payload.len() as u64);
                        }
                        Err("out_of_range") => {
                            reply.push_bytes(b"ERR:OUT_OF_RANGE");
                        }
                        Err("bad_arg") => {
                            reply.push_bytes(b"ERR:BAD_ARG");
                        }
                        Err("no_dev") => {
                            reply.push_bytes(b"ERR:NO_DEV");
                        }
                        Err(r) => {
                            reply.push_bytes(b"ERR:IO:");
                            reply.push_bytes(r.as_bytes());
                        }
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"BLK:READ:") {
                if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Some(rel) = parse_u64_ascii(&rest[..colon])
                    && let Some(len) =
                        parse_u64_ascii(&rest[colon + 1..]).and_then(|v| usize::try_from(v).ok())
                    && len > 0
                    && len <= MAX_LOADED_IO.saturating_sub(3)
                {
                    if let Some(mut scratch) = alloc_zeroed_buf(len, budget) {
                        match services.blk_read(rel, scratch.as_mut_slice()) {
                            Ok(n) => {
                                reply.push_bytes(b"OK:");
                                reply.push_bytes(&scratch[..n.min(len)]);
                            }
                            Err("out_of_range") => {
                                reply.push_bytes(b"ERR:OUT_OF_RANGE");
                            }
                            Err("bad_arg") => {
                                reply.push_bytes(b"ERR:BAD_ARG");
                            }
                            Err("no_dev") => {
                                reply.push_bytes(b"ERR:NO_DEV");
                            }
                            Err(r) => {
                                reply.push_bytes(b"ERR:IO:");
                                reply.push_bytes(r.as_bytes());
                            }
                        }
                    } else {
                        reply.push_bytes(b"ERR:NOMEM");
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"UDP:") {
                if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Some(port) =
                        parse_u64_ascii(&rest[..colon]).and_then(|v| u16::try_from(v).ok())
                    && port > 0
                    && !rest[colon + 1..].is_empty()
                {
                    let cap = MAX_LOADED_IO.saturating_sub(3);
                    if let Some(mut scratch) = alloc_zeroed_buf(cap, budget) {
                        let dst_ip = if port == 53 { QEMU_DNS_IP } else { LAB_GATEWAY };
                        match services.net_udp(
                            dst_ip,
                            port,
                            &rest[colon + 1..],
                            scratch.as_mut_slice(),
                        ) {
                            Ok(n) => {
                                reply.push_bytes(b"OK:");
                                reply.push_bytes(&scratch[..n.min(cap)]);
                            }
                            Err("no_dev") => {
                                reply.push_bytes(b"ERR:NO_DEV");
                            }
                            Err(r) => {
                                reply.push_bytes(b"ERR:NET:");
                                reply.push_bytes(r.as_bytes());
                            }
                        }
                    } else {
                        reply.push_bytes(b"ERR:NOMEM");
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"DNS:") {
                let (dst_ip, port, host) = if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Some(p) =
                        parse_u64_ascii(&rest[..colon]).and_then(|v| u16::try_from(v).ok())
                    && p > 0
                {
                    let ip = if p == 53 { QEMU_DNS_IP } else { LAB_GATEWAY };
                    (ip, p, &rest[colon + 1..])
                } else {
                    (QEMU_DNS_IP, 53u16, rest)
                };
                if !host.is_empty() {
                    match services.net_dns(dst_ip, port, host) {
                        Ok(rec) => {
                            reply.push_bytes(b"OK:");
                            reply.push_u64(u64::from(rec.ip[0]));
                            reply.push_bytes(b".");
                            reply.push_u64(u64::from(rec.ip[1]));
                            reply.push_bytes(b".");
                            reply.push_u64(u64::from(rec.ip[2]));
                            reply.push_bytes(b".");
                            reply.push_u64(u64::from(rec.ip[3]));
                            reply.push_bytes(b":");
                            reply.push_u64(u64::from(rec.ttl));
                        }
                        Err("no_dev") => reply.push_bytes(b"ERR:NO_DEV"),
                        Err(r) => {
                            reply.push_bytes(b"ERR:NET:");
                            reply.push_bytes(r.as_bytes());
                        }
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"EXT4:WRITE:") {
                if let Some(colon) = rest.iter().position(|&b| b == b':')
                    && let Ok(name) = core::str::from_utf8(&rest[..colon])
                {
                    let payload = &rest[colon + 1..];
                    match services.ext4_write_sync_file(name, payload) {
                        Ok(()) => {
                            reply.push_bytes(b"OK:");
                            reply.push_u64(payload.len() as u64);
                        }
                        Err("bad_arg") => reply.push_bytes(b"ERR:BAD_ARG"),
                        Err("no_dev") => reply.push_bytes(b"ERR:NO_DEV"),
                        Err(r) => {
                            reply.push_bytes(b"ERR:IO:");
                            reply.push_bytes(r.as_bytes());
                        }
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else if let Some(rest) = body.strip_prefix(b"EXT4:READ:") {
                if let Ok(name) = core::str::from_utf8(rest) {
                    let cap = MAX_LOADED_IO.saturating_sub(3);
                    if let Some(mut scratch) = alloc_zeroed_buf(cap, budget) {
                        match services.ext4_read_file(name, scratch.as_mut_slice()) {
                            Ok(n) => {
                                reply.push_bytes(b"OK:");
                                reply.push_bytes(&scratch[..n.min(cap)]);
                            }
                            Err("enoent") => reply.push_bytes(b"ERR:ENOENT"),
                            Err("bad_arg") => reply.push_bytes(b"ERR:BAD_ARG"),
                            Err("no_dev") => reply.push_bytes(b"ERR:NO_DEV"),
                            Err(r) => {
                                reply.push_bytes(b"ERR:IO:");
                                reply.push_bytes(r.as_bytes());
                            }
                        }
                    } else {
                        reply.push_bytes(b"ERR:NOMEM");
                    }
                } else {
                    reply.push_bytes(b"ERR:BAD_ARG");
                }
            } else {
                reply.push_bytes(b"ERR:BAD_CMD");
            }
        }
    }
    let _ = ipc
        .channels
        .channel_send_one_way(None, svc_ep, reply.as_slice(), &[], budget);
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn loaded_channel_send<I: LoadedIo>(
    sched: &mut Scheduler<'_>,
    enter: &mut LoadedEntry<'_>,
    handles: UserHandles,
    ipc_box: &mut [LoadedIpcState],
    services: Option<&mut I>,
    ep_bits: u64,
    xfer_bits: u64,
    buf_va: u64,
    buf_len: u64,
    xfer_rights_bits: u64,
    budget: &mut AllocBudget,
) -> Result<(u64, u64), &'static str> {
    let Ok(ep_hv) = decode_handle(ep_bits) else {
        return Ok((0, abi_err_bits(AbiErr::BadHandle)));
    };
    let ep_idx = {
        let Ok(root) = sched.regions() else {
            return Ok((0, abi_err_bits(AbiErr::BadState)));
        };
        match root.objects.authorize(
            &root.core,
            handles.table,
            ep_hv,
            Some(ObjectKind::ChannelEndpoint),
            Rights::WRITE,
        ) {
            Ok((_, obj)) => obj.value as usize,
            Err(e) => return Ok((0, abi_err_bits(map_obj_err(e)))),
        }
    };
    let Some(ipc) = ipc_box.first_mut() else {
        return Ok((0, abi_err_bits(AbiErr::BadHandle)));
    };
    let Some(ep_ref) = ipc.endpoints.get(ep_idx).copied().flatten() else {
        return Ok((0, abi_err_bits(AbiErr::BadHandle)));
    };
    let Ok(len) = usize::try_from(buf_len) else {
        return Ok((0, abi_err_bits(AbiErr::BufferTooSmall)));
    };
    if len > MAX_LOADED_IO {
        return Ok((0, abi_err_bits(AbiErr::BufferTooSmall)));
    }
    let mut buf = Vec::new();
    if len > 0 {
        if budget.charge().is_err() || buf.try_reserve_exact(len).is_err() {
            return Ok((0, abi_err_bits(AbiErr::NoMemory)));
        }
        buf.resize(len, 0);
        match enter(LoadedStep::ReadUser {
            va: buf_va,
            dst: buf.as_mut_slice(),
        })? {
            LoadedStop::MemoryOk(n) if n == len => {}
            LoadedStop::MemoryDenied => return Ok((0, abi_err_bits(AbiErr::BadAddress))),
            _ => return Err("reason=loaded_memory"),
        }
    }
    let permit = match ipc.channels.reserve_send_permit(ep_ref, budget) {
        Ok(p) => p,
        Err(e) => return Ok((0, abi_err_bits(map_channel_err(e)))),
    };
    let mut escrowed: Option<(usize, HandleValue, Rights)> = None;
    if xfer_bits != 0 {
        let Ok(xfer_hv) = decode_handle(xfer_bits) else {
            let _ = ipc.channels.abort_send_permit(permit);
            return Ok((0, abi_err_bits(AbiErr::BadHandle)));
        };
        let Some(esc_slot) = ipc.escrow_entries.iter().position(Option::is_none) else {
            let _ = ipc.channels.abort_send_permit(permit);
            return Ok((0, abi_err_bits(AbiErr::LimitExceeded)));
        };
        let attenuated = {
            let Ok(root) = sched.regions() else {
                let _ = ipc.channels.abort_send_permit(permit);
                return Ok((0, abi_err_bits(AbiErr::BadState)));
            };
            match root
                .objects
                .authorize(&root.core, handles.table, xfer_hv, None, Rights::TRANSFER)
            {
                Ok((entry, _)) => entry.rights.intersect(Rights::from_bits(xfer_rights_bits)),
                Err(e) => {
                    let _ = ipc.channels.abort_send_permit(permit);
                    return Ok((0, abi_err_bits(map_obj_err(e))));
                }
            }
        };
        let Ok(mut access) = sched.process_access() else {
            let _ = ipc.channels.abort_send_permit(permit);
            return Ok((0, abi_err_bits(AbiErr::BadState)));
        };
        let escrow_table = match ipc.escrow_table {
            Some(t) => t,
            None => match access.create_escrow_table(handles.child, MAX_LOADED_ESCROW, budget) {
                Ok(t) => {
                    ipc.escrow_table = Some(t);
                    t
                }
                Err(e) => {
                    let _ = ipc.channels.abort_send_permit(permit);
                    return Ok((0, abi_err_bits(map_obj_err(e))));
                }
            },
        };
        match access.transfer(
            TransferSpec {
                src_table: handles.table,
                handle: xfer_hv,
                dst_table: escrow_table,
                dst_region: handles.child,
                mask: Some(attenuated.union(Rights::TRANSFER)),
            },
            budget,
        ) {
            Ok(esc_hv) => escrowed = Some((esc_slot, esc_hv, attenuated)),
            Err(e) => {
                let _ = ipc.channels.abort_send_permit(permit);
                return Ok((0, abi_err_bits(map_obj_err(e))));
            }
        }
    }
    let seq =
        match ipc
            .channels
            .channel_send_one_way(Some(permit), ep_ref, &buf[..len], &[], budget)
        {
            Ok(seq) => seq,
            Err(e) => {
                let _ = ipc.channels.abort_send_permit(permit);
                if let (Some((_, esc_hv, _)), Some(esc_table)) = (escrowed, ipc.escrow_table)
                    && let Ok(mut access) = sched.process_access()
                {
                    let _ = access.release_handle(esc_table, esc_hv, budget);
                }
                return Ok((0, abi_err_bits(map_channel_err(e))));
            }
        };
    if let Some((esc_slot, esc_hv, attenuated)) = escrowed {
        ipc.escrow_entries[esc_slot] = Some((ep_idx ^ 1, seq, esc_hv, attenuated, false));
    }
    // Dispatch capability-scoped kernel service endpoints (`Bootstrap`, `Console`,
    // `Net`, `Block`) synchronously over their kernel peer endpoint.
    if let (Some(kind), Some(services)) =
        (ipc.service_kinds.get(ep_idx).copied().flatten(), services)
    {
        handle_service_send(sched, handles, ipc, ep_idx, kind, services, budget);
    }
    Ok((len as u64, 0))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn loaded_channel_receive(
    sched: &mut Scheduler<'_>,
    enter: &mut LoadedEntry<'_>,
    handles: UserHandles,
    ipc_box: &mut [LoadedIpcState],
    ep_bits: u64,
    buf_va: u64,
    max_len: u64,
    budget: &mut AllocBudget,
) -> Result<(u64, u64), &'static str> {
    let Ok(ep_hv) = decode_handle(ep_bits) else {
        return Ok((abi_err_bits(AbiErr::BadHandle), 0));
    };
    let ep_idx = {
        let Ok(root) = sched.regions() else {
            return Ok((abi_err_bits(AbiErr::BadState), 0));
        };
        match root.objects.authorize(
            &root.core,
            handles.table,
            ep_hv,
            Some(ObjectKind::ChannelEndpoint),
            Rights::READ,
        ) {
            Ok((_, obj)) => obj.value as usize,
            Err(e) => return Ok((abi_err_bits(map_obj_err(e)), 0)),
        }
    };
    let Some(ipc) = ipc_box.first_mut() else {
        return Ok((abi_err_bits(AbiErr::BadHandle), 0));
    };
    let Some(ep_ref) = ipc.endpoints.get(ep_idx).copied().flatten() else {
        return Ok((abi_err_bits(AbiErr::BadHandle), 0));
    };
    let msg = match ipc.channels.channel_receive(ep_ref, budget) {
        Ok(Some(msg)) => msg,
        Ok(None) => {
            let err = if ipc.closed.get(ep_idx ^ 1).copied().unwrap_or(false) {
                AbiErr::PeerClosed
            } else {
                AbiErr::WouldBlock
            };
            return Ok((abi_err_bits(err), 0));
        }
        Err(e) => return Ok((abi_err_bits(map_channel_err(e)), 0)),
    };
    let payload = msg.payload.as_slice();
    let take_escrow = |ipc: &mut LoadedIpcState| -> Option<(HandleValue, Rights, bool)> {
        let pos = ipc.escrow_entries.iter().position(
            |e| matches!(e, Some((idx, seq, _, _, _)) if *idx == ep_idx && *seq == msg.meta.seq),
        )?;
        let (_, _, hv, rights, record_dead) = ipc.escrow_entries[pos].take()?;
        Some((hv, rights, record_dead))
    };
    if (payload.len() as u64) > max_len {
        if let (Some((esc_hv, _, _)), Some(esc_table)) = (take_escrow(ipc), ipc.escrow_table)
            && let Ok(mut access) = sched.process_access()
        {
            let _ = access.release_handle(esc_table, esc_hv, budget);
        }
        return Ok((abi_err_bits(AbiErr::BufferTooSmall), 0));
    }
    if !payload.is_empty() {
        match enter(LoadedStep::WriteUser {
            va: buf_va,
            src: payload,
        })? {
            LoadedStop::MemoryOk(n) if n == payload.len() => {}
            LoadedStop::MemoryDenied => {
                if let (Some((esc_hv, _, _)), Some(esc_table)) =
                    (take_escrow(ipc), ipc.escrow_table)
                    && let Ok(mut access) = sched.process_access()
                {
                    let _ = access.release_handle(esc_table, esc_hv, budget);
                }
                return Ok((abi_err_bits(AbiErr::BadAddress), 0));
            }
            _ => return Err("reason=loaded_memory"),
        }
    }
    let mut recv_handle = 0u64;
    if let (Some((esc_hv, attenuated, record_dead)), Some(esc_table)) =
        (take_escrow(ipc), ipc.escrow_table)
    {
        let Ok(mut access) = sched.process_access() else {
            return Ok((abi_err_bits(AbiErr::BadState), 0));
        };
        match access.transfer(
            TransferSpec {
                src_table: esc_table,
                handle: esc_hv,
                dst_table: handles.table,
                dst_region: handles.child,
                mask: Some(attenuated),
            },
            budget,
        ) {
            Ok(hv) => match encode_handle(hv) {
                Ok(bits) => {
                    if record_dead {
                        ipc.record_issued_service_handle(hv);
                    }
                    recv_handle = bits;
                }
                Err(e) => {
                    let _ = access.release_handle(handles.table, hv, budget);
                    return Ok((abi_err_bits(e), 0));
                }
            },
            Err(e) => {
                let _ = access.release_handle(esc_table, esc_hv, budget);
                return Ok((abi_err_bits(map_obj_err(e)), 0));
            }
        }
    }
    Ok((payload.len() as u64, recv_handle))
}

#[inline(never)]
fn teardown_loaded_ipc(
    sched: &mut Scheduler<'_>,
    ipc_box: &mut Vec<LoadedIpcState>,
    budget: &mut AllocBudget,
) -> Result<(u64, [Option<HandleValue>; 4]), &'static str> {
    let Some(mut ipc) = ipc_box.pop() else {
        return Ok((0, [None; 4]));
    };
    let issued = ipc.issued_service_handles;
    for sub in ipc.subregions.iter_mut().rev() {
        if let Some(sub_id) = sub.take() {
            close_region_steps(sched, sub_id, budget).map_err(|_| "reason=loaded_region")?;
            ipc.subregions_closed += 1;
        }
    }
    for ep in ipc.endpoints.iter().flatten() {
        let _ = ipc.channels.close_endpoint(*ep, false);
    }
    Ok((ipc.subregions_closed, issued))
}

/// Run one composed instance in its own process region, from its entry to
/// `thread_exit`, then unmap it and close the region. Each call is checked
/// through the `NUC.17` `GatewayDispatcher` and charged before taking effect;
/// ABI query, handle capability, nested region, and `NUC.07` channel calls
/// execute against the instance's own process table and return `(value, status)`
/// in `(RAX, RDX)` / `(X0, X1)`. Any other stop, or a nonzero exit status,
/// retires the program and fails. With no `dead` instance before it, this one
/// is killed at its first yield: it never runs again, and its handles must be
/// dead once its region closes. A supervisor hears of its region, yields and
/// closure as each happens.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_instance<I: LoadedIo>(
    sched: &mut Scheduler<'_>,
    evidence: &mut EvidenceRuntime,
    enter: &mut LoadedEntry<'_>,
    composed: ComposedProgram<'_>,
    thread: u64,
    (rights, mut supervisor): (Rights, Option<&mut LoadedSupervisor<'_>>),
    dead: Option<DeadInstance>,
    mut services: Option<&mut I>,
    budget: &mut AllocBudget,
) -> Result<Instance, &'static str> {
    const REGION: &str = "reason=loaded_region";
    const SCHED: &str = "reason=loaded_schedule";
    const KILL: &str = "reason=loaded_kill";
    let mut image = composed.image;
    let kill = thread == KILLED_THREAD;
    let (handles, held) = grant_loaded(sched, rights, budget)?;
    let child = handles.child;
    if let Some(supervisor) = supervisor.as_deref_mut() {
        supervisor.bind(child)?;
    }
    image.initial_handle = encode_handle(handles.issued).map_err(|_| REGION)?;
    let mut ipc_box: Vec<LoadedIpcState> = Vec::new();
    if services.is_some() {
        image.service_handle = attach_service_channel(sched, handles, &mut ipc_box, budget)?;
    }
    if let Some(dead_inst) = dead {
        let old = dead_inst.handles;
        let root = sched.regions().map_err(|_| REGION)?;
        if old.table == handles.table
            || old.child == child
            || root
                .objects
                .read_value(&root.core, old.table, old.issued)
                .is_ok()
            || root
                .objects
                .authorize(&root.core, old.table, old.issued, None, Rights::NONE)
                .is_ok()
            || dead_inst.extra_handles.into_iter().flatten().any(|hv| {
                root.objects
                    .authorize(&root.core, old.table, hv, None, Rights::NONE)
                    .is_ok()
            })
        {
            return Err(KILL);
        }
    }
    sched
        .spawn_thread(
            ThreadSpec {
                id: thread,
                home_region: child,
                group: 1,
                base_priority: 4,
                budget_ceiling: LOADED_GRANT.priority_ceiling,
                lane: LaneKind::Ready,
                deadline_ns: None,
                cancel_severity: 0,
                initial_cpu: 0,
                home_node: 0,
                pinned: true,
                budget: BudgetMode::Own {
                    remaining_ns: LOADED_CALL_COUNT,
                    exhaustion: ExhaustionPolicy::Fail,
                },
            },
            budget,
            &NoopYield,
        )
        .map_err(|_| SCHED)?;
    let running = |sched: &Scheduler, action: &DispatchAction| {
        matches!(
            action,
            DispatchAction::Switch {
                to,
                lane: LaneKind::Ready,
                ..
            } if *to == thread
        ) && sched.thread(thread).is_ok_and(|t| {
            t.home_region == child && matches!(t.state, ThreadState::Running { cpu: 0, .. })
        })
    };
    let dispatch = sched
        .dispatch_cpu(0, budget, &NoopYield)
        .map_err(|_| SCHED)?;
    if !running(sched, &dispatch) {
        return Err(SCHED);
    }
    composed.stage(enter)?;
    drop(composed);
    let mut stop = enter(LoadedStep::Start(&image))?;
    let mut dispatcher = GatewayDispatcher::new();
    let mut space: Option<ProcessSpace> = None;
    let mut calls = 0u64;
    // `Ok(true)`: the supervisor killed it at a yield.
    let outcome = loop {
        let LoadedStop::Call {
            root,
            id,
            instruction,
            argument,
            mask,
            args,
        } = stop
        else {
            break Err("reason=loaded_refused");
        };
        if instruction != image.gateway + 16 * u64::from(id) {
            break Err("reason=loaded_gateway");
        }
        let bound_space = match space.as_mut() {
            Some(s) => {
                if s.as_id != root {
                    break Err("reason=loaded_gateway");
                }
                s
            }
            None => {
                if root == 0 || !root.is_multiple_of(4096) || root == image.gateway {
                    break Err("reason=loaded_gateway");
                }
                let Ok(created) = ProcessSpace::new(
                    root,
                    Personality::Native,
                    Some(GatewayMapping {
                        base_va: image.gateway,
                        mapping_id: image.gateway,
                        sealed: true,
                        pinned: true,
                    }),
                ) else {
                    break Err("reason=loaded_gateway");
                };
                space.insert(created)
            }
        };
        let expected_name = match id {
            ABI_QUERY_ID => "abi_query",
            HANDLE_CLOSE_ID => "handle_close",
            HANDLE_DUPLICATE_ID => "handle_duplicate",
            HANDLE_REPLACE_ID => "handle_replace",
            HANDLE_REVOKE_ID => "handle_revoke",
            REGION_OPEN_ID => "region_open",
            REGION_CLOSE_ID => "region_close",
            THREAD_EXIT_ID => "thread_exit",
            THREAD_YIELD_ID => "thread_yield",
            CHANNEL_CREATE_ID => "channel_create",
            CHANNEL_SEND_ID => "channel_send",
            CHANNEL_RECEIVE_ID => "channel_receive",
            _ => break Err("reason=loaded_call"),
        };
        if calls >= LOADED_CALL_COUNT
            || sched
                .region_step(RegionOp::SpendCpu(child, 1), budget)
                .is_err()
        {
            break Err("reason=loaded_accounting");
        }
        calls += 1;
        let request = TrapRequest {
            trap_pc: instruction,
            observed_mapping_id: image.gateway,
            observed_as_gen: 1,
            abi_version: NATIVE_ABI_VERSION,
            call_number: u32::from(id),
            handle: argument,
            arg_size_bytes: NATIVE_CALL_TABLE[id as usize].expected_arg_bytes,
            unknown_tail_nonzero: false,
            reserved_flags: 0,
            call_deadline_expired: false,
            cx_deadline_expired: false,
            audit_degraded: evidence.audit_degraded(),
            ring_gen_operand: None,
        };
        let mut admitted = false;
        let mut killed_now = false;
        let mut sched_err: Option<&'static str> = None;
        let mut pair_reply: Option<(u64, u64)> = None;
        let dispatched = dispatcher.dispatch_with(bound_space, &request, |_, desc| {
            if desc.name != expected_name || desc.number != request.call_number {
                return AbiOutcome::Err(AbiErr::AbiMismatch);
            }
            admitted = true;
            match id {
                ABI_QUERY_ID => {
                    if argument == 0 {
                        pair_reply = Some((u64::from(NATIVE_ABI_VERSION), LOADED_ABI_CAPS));
                        AbiOutcome::Ok(u64::from(NATIVE_ABI_VERSION))
                    } else {
                        pair_reply = Some((0, abi_err_bits(AbiErr::InvalidArgument)));
                        AbiOutcome::Err(AbiErr::InvalidArgument)
                    }
                }
                THREAD_YIELD_ID if kill => {
                    killed_now = true;
                    AbiOutcome::Ok(0)
                }
                THREAD_YIELD_ID => match sched.yield_current(0, thread, budget, &NoopYield) {
                    Ok(next) if running(sched, &next) => AbiOutcome::Ok(0),
                    _ => {
                        sched_err = Some(SCHED);
                        AbiOutcome::Err(AbiErr::BadState)
                    }
                },
                THREAD_EXIT_ID => match sched.exit_current(0, budget, &NoopYield) {
                    Ok(exited) if exited == thread && argument == 0 => AbiOutcome::Ok(0),
                    Ok(exited) if exited == thread => {
                        sched_err = Some("reason=loaded_status");
                        AbiOutcome::Err(AbiErr::BadState)
                    }
                    _ => {
                        sched_err = Some(SCHED);
                        AbiOutcome::Err(AbiErr::BadState)
                    }
                },
                HANDLE_CLOSE_ID => {
                    let closed_ep = decode_handle(argument).ok().and_then(|hv| {
                        let root = sched.regions().ok()?;
                        let (entry, obj) = root
                            .objects
                            .authorize(&root.core, handles.table, hv, None, Rights::NONE)
                            .ok()?;
                        (obj.kind == ObjectKind::ChannelEndpoint)
                            .then_some((entry.object_id, obj.value as usize))
                    });
                    let Ok(mut access) = sched.process_access() else {
                        return AbiOutcome::Err(AbiErr::BadState);
                    };
                    let out = access.native_handle_call(
                        child,
                        handles.table,
                        argument,
                        HandleOperation::Close,
                        budget,
                    );
                    if out == AbiOutcome::Ok(0)
                        && let (Some((obj_id, ep_idx)), Some(ipc)) =
                            (closed_ep, ipc_box.first_mut())
                        && sched
                            .regions()
                            .ok()
                            .and_then(|r| r.objects.objects().get(obj_id))
                            .is_none_or(|o| o.refcount == 0)
                        && let Some(ep) = ipc.endpoints.get(ep_idx).copied().flatten()
                    {
                        let _ = ipc.channels.close_endpoint(ep, false);
                        ipc.closed[ep_idx] = true;
                    }
                    out
                }
                HANDLE_DUPLICATE_ID | HANDLE_REPLACE_ID => {
                    let operation = if id == HANDLE_DUPLICATE_ID {
                        HandleOperation::Duplicate(Rights::from_bits(mask))
                    } else {
                        HandleOperation::Replace(Rights::from_bits(mask))
                    };
                    let Ok(mut access) = sched.process_access() else {
                        return AbiOutcome::Err(AbiErr::BadState);
                    };
                    access.native_handle_call(child, handles.table, argument, operation, budget)
                }
                HANDLE_REVOKE_ID => {
                    let r = loaded_handle_revoke(sched, handles, &mut ipc_box, argument, budget);
                    pair_reply = Some(r);
                    AbiOutcome::Ok(r.0)
                }
                REGION_OPEN_ID => {
                    let r =
                        loaded_region_open(sched, handles, &mut ipc_box, argument, mask, budget);
                    pair_reply = Some(r);
                    AbiOutcome::Ok(r.0)
                }
                REGION_CLOSE_ID => {
                    let r = loaded_region_close(sched, handles, &mut ipc_box, argument, budget);
                    pair_reply = Some(r);
                    AbiOutcome::Ok(r.0)
                }
                CHANNEL_CREATE_ID => {
                    let r = loaded_channel_create(sched, handles, &mut ipc_box, argument, budget);
                    pair_reply = Some(r);
                    AbiOutcome::Ok(r.0)
                }
                CHANNEL_SEND_ID => match loaded_channel_send(
                    sched,
                    enter,
                    handles,
                    &mut ipc_box,
                    services.as_deref_mut(),
                    argument,
                    mask,
                    args[0],
                    args[1],
                    args[2],
                    budget,
                ) {
                    Ok(r) => {
                        pair_reply = Some(r);
                        AbiOutcome::Ok(r.0)
                    }
                    Err(e) => {
                        sched_err = Some(e);
                        AbiOutcome::Err(AbiErr::BadState)
                    }
                },
                CHANNEL_RECEIVE_ID => match loaded_channel_receive(
                    sched,
                    enter,
                    handles,
                    &mut ipc_box,
                    argument,
                    mask,
                    args[0],
                    budget,
                ) {
                    Ok(r) => {
                        pair_reply = Some(r);
                        AbiOutcome::Ok(r.0)
                    }
                    Err(e) => {
                        sched_err = Some(e);
                        AbiOutcome::Err(AbiErr::BadState)
                    }
                },
                _ => AbiOutcome::Err(AbiErr::NotImplemented),
            }
        });
        let TrapDisposition::NativeDispatched { outcome, .. } = dispatched else {
            break Err("reason=loaded_gateway");
        };
        if !admitted {
            if outcome == AbiOutcome::Err(AbiErr::AuditDegraded) {
                let code = abi_err_bits(AbiErr::AuditDegraded);
                stop = enter(LoadedStep::AfterCall(0, code))?;
                continue;
            }
            break Err("reason=loaded_gateway");
        }
        if let Some(reason) = sched_err {
            break Err(reason);
        }
        if id == THREAD_YIELD_ID
            && let Some(supervisor) = supervisor.as_deref_mut()
            && let Err(reason) = supervisor.yielded(sched, killed_now, budget)
        {
            break Err(reason);
        }
        if killed_now {
            break Ok(true);
        }
        match id {
            THREAD_YIELD_ID => {
                stop = enter(LoadedStep::AfterYield)?;
            }
            THREAD_EXIT_ID => break Ok(false),
            HANDLE_CLOSE_ID => {
                let (val, st) = match outcome {
                    AbiOutcome::Ok(0) => (0, 0),
                    AbiOutcome::Err(err) => {
                        let code = abi_err_bits(err);
                        (code, code)
                    }
                    _ => break Err(REGION),
                };
                stop = enter(LoadedStep::AfterCall(val, st))?;
            }
            HANDLE_DUPLICATE_ID | HANDLE_REPLACE_ID => {
                let (val, st) = match outcome {
                    AbiOutcome::Ok(new_handle) => (new_handle, 0),
                    AbiOutcome::Err(err) => (0, abi_err_bits(err)),
                    _ => break Err(REGION),
                };
                stop = enter(LoadedStep::AfterCall(val, st))?;
            }
            ABI_QUERY_ID | HANDLE_REVOKE_ID | REGION_OPEN_ID | REGION_CLOSE_ID
            | CHANNEL_CREATE_ID | CHANNEL_SEND_ID | CHANNEL_RECEIVE_ID => {
                let Some((val, st)) = pair_reply else {
                    break Err(REGION);
                };
                stop = enter(LoadedStep::AfterCall(val, st))?;
            }
            _ => break Err("reason=loaded_call"),
        }
    };
    // Unmap and scrub before anything else, whatever the program did.
    let step = if outcome == Ok(true) {
        LoadedStep::Kill
    } else {
        LoadedStep::Retire
    };
    if enter(step)? != LoadedStop::Retired {
        return Err("reason=loaded_retire");
    }
    let was_killed = outcome?;
    let (subregions_closed, extra_handles) = teardown_loaded_ipc(sched, &mut ipc_box, budget)?;
    if was_killed {
        // The kill: cancel its region, then end its thread where it trapped.
        if sched.region_step(RegionOp::Cancel(child), budget) != Ok(RegionReply::Done)
            || sched.exit_current(0, budget, &NoopYield) != Ok(thread)
        {
            return Err(KILL);
        }
    } else if kill {
        return Err(KILL);
    }
    if sched.thread(thread).map_err(|_| SCHED)?.state != ThreadState::Exited
        || !matches!(
            sched.dispatch_cpu(0, budget, &NoopYield),
            Ok(DispatchAction::Idle {
                next_deadline_ns: None,
                ..
            })
        )
    {
        return Err(SCHED);
    }
    let (live_entries, before_spent, before_prot, before_free) = {
        let root = sched.regions().map_err(|_| REGION)?;
        let acc = root.core.account(child).map_err(|_| REGION)?;
        (
            root.objects.owned_entry_count(child) as u64,
            acc.cpu_spent,
            acc.cpu_protected.unwrap_or(0),
            acc.cpu_free,
        )
    };
    if live_entries > LOADED_ENTRIES + MAX_LOADED_ESCROW as u64
        || before_spent < calls
        || before_spent
            .checked_add(before_prot)
            .and_then(|v| v.checked_add(before_free))
            != Some(LOADED_GRANT.cpu)
    {
        return Err(REGION);
    }
    let ops = [
        RegionOp::Cancel(child),
        RegionOp::Drain(child),
        RegionOp::Finalize(child),
        RegionOp::Close(child),
    ];
    // A killed instance's region is already cancelled.
    for op in &ops[usize::from(kill)..] {
        if sched.region_step(*op, budget) != Ok(RegionReply::Done) {
            return Err(REGION);
        }
    }
    if was_killed {
        evidence
            .emit_supervision_restart(ROOT_REGION, EVIDENCE_SVC_WITNESSD, budget)
            .map_err(|_| "reason=nucleus_evidence")?;
    }
    evidence
        .emit_teardown_audit(1, child, AuditKind::ForcedFinalization, thread, budget)
        .map_err(|_| "reason=nucleus_evidence")?;
    let root = sched.regions().map_err(|_| REGION)?;
    let closed = root.core.account(child).map_err(|_| REGION)?;
    let tombstone = closed.tombstone.ok_or(REGION)?;
    let spent = tombstone.final_cpu_spent;
    let refund = LOADED_GRANT.cpu.checked_sub(spent).ok_or(REGION)?;
    if closed.phase != RegionPhase::Closed
        || tombstone.parent != Some(ROOT_REGION)
        || tombstone.outcome != RegionOutcome::Cancelled(CancelKind::User)
        || tombstone.historical_grant != LOADED_GRANT
        || spent != before_spent + before_prot
        || refund != before_free
        || tombstone.leaked_obligations != 0
        || root.objects.owned_entry_count(child) != 0
    {
        return Err(REGION);
    }
    // Its authority died with its region; the root's own handle to the same
    // object did not. The root then releases it.
    let UserHandles { table, issued, .. } = handles;
    if root.objects.read_value(&root.core, table, issued).is_ok()
        || root
            .objects
            .authorize(&root.core, table, issued, None, Rights::NONE)
            .is_ok()
        || extra_handles.into_iter().flatten().any(|hv| {
            root.objects
                .authorize(&root.core, table, hv, None, Rights::NONE)
                .is_ok()
        })
    {
        return Err(if kill { KILL } else { REGION });
    }
    let own = root.table_id;
    if root.objects.read_value(&root.core, own, held) != Ok(LOADED_VALUE)
        || sched.region_step(RegionOp::Release(held), budget) != Ok(RegionReply::Done)
    {
        return Err(REGION);
    }
    let root = sched.regions().map_err(|_| REGION)?;
    if root.objects.read_value(&root.core, own, held) != Err(ObjectError::StaleHandle) {
        return Err(REGION);
    }
    if let Some(supervisor) = supervisor {
        supervisor.closed(sched, child, budget)?;
    }
    Ok(Instance {
        spent,
        refund,
        subregions_closed,
        handles,
        extra_handles,
    })
}

use fos_nucleus_region::graft_tier0::linux_abi::{
    self, Syscall as LinuxSyscall,
    common::{
        af::{AF_INET as LINUX_AF_INET, AF_UNIX as LINUX_AF_UNIX},
        at::{AT_EMPTY_PATH as LINUX_AT_EMPTY_PATH, AT_REMOVEDIR as LINUX_AT_REMOVEDIR},
        clock::{CLOCK_MONOTONIC as LINUX_CLOCK_MONOTONIC, CLOCK_REALTIME as LINUX_CLOCK_REALTIME},
        dirent::{DT_CHR as LINUX_DT_CHR, DT_DIR as LINUX_DT_DIR, DT_REG as LINUX_DT_REG},
        dirfd::AT_FDCWD as LINUX_AT_FDCWD,
        epoll::{
            EPOLL_CTL_ADD as LINUX_EPOLL_CTL_ADD, EPOLL_CTL_DEL as LINUX_EPOLL_CTL_DEL,
            EPOLL_CTL_MOD as LINUX_EPOLL_CTL_MOD,
        },
        errno::{
            EACCES as LINUX_EACCES, EADDRINUSE as LINUX_EADDRINUSE,
            EAFNOSUPPORT as LINUX_EAFNOSUPPORT, EAGAIN as LINUX_EAGAIN, EBADF as LINUX_EBADF,
            ECONNREFUSED as LINUX_ECONNREFUSED, EDESTADDRREQ as LINUX_EDESTADDRREQ,
            EEXIST as LINUX_EEXIST, EFAULT as LINUX_EFAULT, EINVAL as LINUX_EINVAL,
            EIO as LINUX_EIO, EISCONN as LINUX_EISCONN, EISDIR as LINUX_EISDIR,
            EMFILE as LINUX_EMFILE, ENOENT as LINUX_ENOENT, ENOMEM as LINUX_ENOMEM,
            ENOSPC as LINUX_ENOSPC, ENOSYS as LINUX_ENOSYS, ENOTCONN as LINUX_ENOTCONN,
            ENOTDIR as LINUX_ENOTDIR, ENOTEMPTY as LINUX_ENOTEMPTY, ENOTSOCK as LINUX_ENOTSOCK,
            ENOTTY as LINUX_ENOTTY, EOPNOTSUPP as LINUX_EOPNOTSUPP, EPERM as LINUX_EPERM,
            EPIPE as LINUX_EPIPE, EPROTONOSUPPORT as LINUX_EPROTONOSUPPORT, ERANGE as LINUX_ERANGE,
            EROFS as LINUX_EROFS, ESPIPE as LINUX_ESPIPE,
        },
        eventfd::EFD_SEMAPHORE as LINUX_EFD_SEMAPHORE,
        fcntl::{
            F_DUPFD as LINUX_F_DUPFD, F_DUPFD_CLOEXEC as LINUX_F_DUPFD_CLOEXEC,
            F_GETFD as LINUX_F_GETFD, F_GETFL as LINUX_F_GETFL, F_SETFD as LINUX_F_SETFD,
            F_SETFL as LINUX_F_SETFL,
        },
        landlock_flag::LANDLOCK_CREATE_RULESET_VERSION as LINUX_LANDLOCK_CREATE_RULESET_VERSION,
        landlock_rule::{
            LANDLOCK_RULE_NET_PORT as LINUX_LANDLOCK_RULE_NET_PORT,
            LANDLOCK_RULE_PATH_BENEATH as LINUX_LANDLOCK_RULE_PATH_BENEATH,
        },
        map::{
            MAP_ANONYMOUS as LINUX_MAP_ANONYMOUS, MAP_FIXED as LINUX_MAP_FIXED,
            MAP_PRIVATE as LINUX_MAP_PRIVATE,
        },
        open::{
            O_ACCMODE as LINUX_O_ACCMODE, O_APPEND as LINUX_O_APPEND, O_CLOEXEC as LINUX_O_CLOEXEC,
            O_CREAT as LINUX_O_CREAT, O_NONBLOCK as LINUX_O_NONBLOCK, O_RDWR as LINUX_O_RDWR,
            O_TRUNC as LINUX_O_TRUNC, O_WRONLY as LINUX_O_WRONLY,
        },
        poll::{
            POLLERR as LINUX_POLLERR, POLLHUP as LINUX_POLLHUP, POLLIN as LINUX_POLLIN,
            POLLNVAL as LINUX_POLLNVAL, POLLOUT as LINUX_POLLOUT,
        },
        prctl::{
            PR_GET_NO_NEW_PRIVS as LINUX_PR_GET_NO_NEW_PRIVS,
            PR_GET_SECCOMP as LINUX_PR_GET_SECCOMP,
            PR_SET_NO_NEW_PRIVS as LINUX_PR_SET_NO_NEW_PRIVS,
            PR_SET_SECCOMP as LINUX_PR_SET_SECCOMP,
        },
        prot::{
            PROT_EXEC as LINUX_PROT_EXEC, PROT_READ as LINUX_PROT_READ,
            PROT_WRITE as LINUX_PROT_WRITE,
        },
        seccomp::{
            SECCOMP_MODE_FILTER as LINUX_SECCOMP_MODE_FILTER,
            SECCOMP_SET_MODE_FILTER as LINUX_SECCOMP_SET_MODE_FILTER,
        },
        seccomp_flag::SECCOMP_FILTER_FLAG_TSYNC as LINUX_SECCOMP_FILTER_FLAG_TSYNC,
        seek::{
            SEEK_CUR as LINUX_SEEK_CUR, SEEK_END as LINUX_SEEK_END, SEEK_SET as LINUX_SEEK_SET,
        },
        sock::{SOCK_DGRAM as LINUX_SOCK_DGRAM, SOCK_STREAM as LINUX_SOCK_STREAM},
    },
};

const BOOT_MAX_FDS: usize = 16;
const BOOT_MAX_PIPES: usize = 8;
const BOOT_MAX_EPOLLS: usize = 2;
const BOOT_EPOLL_MAX_ENTRIES: usize = 8;
const BOOT_PIPE_CAP: usize = 2048;
const BOOT_SERVER_TX_MAX: usize = 16_384;
const BOOT_SERVER_RX_MAX: usize = 2048;
const BOOT_UDP_MAX: usize = 1400;

const WARDEN_BROKER_NET_ANY: u64 = 1;
const WARDEN_BROKER_FS: u64 = 2;
const WARDEN_BROKER_DENIED: u64 = 0xDEAD_0001;
const WARDEN_BROKER_NET_PORT_BASE: u64 = 0x10_0000;
const WARDEN_DEFAULT_NET_USES: u64 = 32;
const WARDEN_DEFAULT_FS_USES: u64 = 64;
const LABEL_PROC_NODE: u64 = 1;
const LABEL_SINK_NET: u64 = 1;
const LABEL_SINK_FS_PROTECTED: u64 = 2;
const LABEL_SINK_FS_GENERAL: u64 = 3;

const BOOT_SECCOMP_MAX_INSNS: usize = 64;
const BOOT_LANDLOCK_ABI_VERSION: i64 = 3;

fn decode_linux_syscall(isa: TargetIsa, nr: u64) -> Option<LinuxSyscall> {
    match isa {
        TargetIsa::X86_64 => linux_abi::x86_64::lookup(nr),
        TargetIsa::Aarch64 => linux_abi::aarch64::lookup(nr),
    }
}

struct KernelWarden {
    pid: u64,
    manifest_digest: [u8; 32],
    engine: WardenEngine,
    receiver: IndependentReceiver,
    labels: LabelPolicyEngine,
    secret_prefix: [u8; 32],
    secret_prefix_len: usize,
    protected_prefix: [u8; 32],
    protected_prefix_len: usize,
    label_allows: u64,
    label_denies: u64,
    next_op_seq: u64,
    net_ports: [u16; 8],
    net_ports_len: usize,
    control_admin_refused: bool,
    denied_count: u64,
    audit_degraded_denies: u64,
    last_dispatch_hash: [u8; 8],
}

fn copy_label_prefix(raw: &[u8], dst: &mut [u8; 32]) -> usize {
    let trimmed = raw
        .strip_prefix(b"/data/")
        .or_else(|| raw.strip_prefix(b"data/"))
        .or_else(|| raw.strip_prefix(b"/"))
        .unwrap_or(raw);
    let n = trimmed.len().min(dst.len());
    dst[..n].copy_from_slice(&trimmed[..n]);
    n
}

fn rel_matches_prefix(rel: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let clean = prefix.strip_suffix(b"/").unwrap_or(prefix);
    if clean.is_empty() {
        return false;
    }
    if rel == clean {
        return true;
    }
    rel.len() > clean.len() && &rel[..clean.len()] == clean && rel[clean.len()] == b'/'
}

impl KernelWarden {
    #[inline(never)]
    fn init(
        os_release: Option<&[u8]>,
        pid: u64,
        budget: &mut AllocBudget,
    ) -> Result<Self, &'static str> {
        let raw = os_release.unwrap_or(b"");
        let manifest_digest = fos_nucleus_region::bootfs::blake3_hash(raw);
        let mut net_ports = [0u16; 8];
        let mut net_ports_len = 0usize;
        let mut net_uses = WARDEN_DEFAULT_NET_USES;
        let mut fs_uses = WARDEN_DEFAULT_FS_USES;
        let mut secret_prefix = [0u8; 32];
        let mut secret_prefix_len = copy_label_prefix(b"secret/", &mut secret_prefix);
        let mut protected_prefix = [0u8; 32];
        let mut protected_prefix_len = copy_label_prefix(b"protected/", &mut protected_prefix);

        // Parse optional sealed policy lines from Ed25519-verified `/etc/os-release`
        // using pure byte slices (no `&str` slice indexing -> safe aarch64 stack bound).
        for line in raw.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if let Some(rest) = line.strip_prefix(b"FOS_WARDEN_NET_PORTS=") {
                for tok in rest.split(|&b| b == b',') {
                    if !tok.is_empty()
                        && net_ports_len < net_ports.len()
                        && let Some(p) = parse_u64_ascii(tok).and_then(|v| u16::try_from(v).ok())
                        && p > 0
                    {
                        net_ports[net_ports_len] = p;
                        net_ports_len += 1;
                    }
                }
            } else if let Some(rest) = line.strip_prefix(b"FOS_WARDEN_NET_USES=")
                && let Some(v) = parse_u64_ascii(rest)
                && v > 0
            {
                net_uses = v;
            } else if let Some(rest) = line.strip_prefix(b"FOS_WARDEN_FS_USES=")
                && let Some(v) = parse_u64_ascii(rest)
                && v > 0
            {
                fs_uses = v;
            } else if let Some(rest) = line.strip_prefix(b"FOS_LABEL_SECRET_PREFIX=")
                && !rest.is_empty()
            {
                secret_prefix.fill(0);
                secret_prefix_len = copy_label_prefix(rest, &mut secret_prefix);
            } else if let Some(rest) = line.strip_prefix(b"FOS_LABEL_PROTECTED_PREFIX=")
                && !rest.is_empty()
            {
                protected_prefix.fill(0);
                protected_prefix_len = copy_label_prefix(rest, &mut protected_prefix);
            }
        }

        let mut engine = WardenEngine::new(1, 1, MediationPosture::NativeBrokeredEffects);
        let make_grant =
            |grant_id, family, broker_id, max_conf, max_uses, max_bytes| StandingGrant {
                grant_id,
                family,
                broker_id,
                session_principal: 1,
                session_id: pid,
                zone_id: 1,
                repo_scope_filter: None,
                max_conf,
                forbidden_taint: 0,
                policy_epoch: 1,
                principal_generation: 1,
                requires_full_coverage: true,
                max_uses,
                uses_remaining: max_uses,
                max_bytes,
                bytes_remaining: max_bytes,
                max_cost: max_uses,
                cost_remaining: max_uses,
                expires_ns: u64::MAX,
                revoked: false,
            };

        // `FOS-INV-39`: live verification that `ControlAdmin` standing grants are structurally refused.
        let control_admin_refused = matches!(
            engine.register_standing_grant(
                make_grant(1, EffectFamily::ControlAdmin, 99, 0, 1, 64),
                budget,
            ),
            Err(WardenError::ControlAdminStandingForbidden)
        );
        if !control_admin_refused {
            return Err("reason=loaded_warden");
        }

        let net_max_bytes = net_uses.saturating_mul(65_536).max(65_536);
        if net_ports_len > 0 {
            for (idx, &port) in net_ports[..net_ports_len].iter().enumerate() {
                engine
                    .register_standing_grant(
                        make_grant(
                            100 + idx as u64,
                            EffectFamily::NetEgress,
                            WARDEN_BROKER_NET_PORT_BASE + u64::from(port),
                            CAT_PUBLIC,
                            net_uses,
                            net_max_bytes,
                        ),
                        budget,
                    )
                    .map_err(|_| "reason=loaded_memory")?;
            }
        } else {
            engine
                .register_standing_grant(
                    make_grant(
                        100,
                        EffectFamily::NetEgress,
                        WARDEN_BROKER_NET_ANY,
                        CAT_PUBLIC,
                        net_uses,
                        net_max_bytes,
                    ),
                    budget,
                )
                .map_err(|_| "reason=loaded_memory")?;
        }

        let fs_max_bytes = fs_uses
            .saturating_mul(EXT4_MAX_FILE_BYTES as u64)
            .max(262_144);
        engine
            .register_standing_grant(
                make_grant(
                    200,
                    EffectFamily::FsPromote,
                    WARDEN_BROKER_FS,
                    CAT_PUBLIC | CAT_SECRET_CRED,
                    fs_uses,
                    fs_max_bytes,
                ),
                budget,
            )
            .map_err(|_| "reason=loaded_memory")?;

        // `SEC.04 G1` (`FOS-INV-12`): live `(C, I, T)` lattice + sink policy table.
        let mut labels = LabelPolicyEngine::new(1);
        labels
            .add_node(
                LABEL_PROC_NODE,
                InfoLabel::new(CAT_PUBLIC, Integrity::Agent, TAINT_NONE),
                Clearance {
                    max_conf: CAT_PUBLIC | CAT_SECRET_CRED,
                    min_integrity: Integrity::Untrusted,
                    allowed_taint: TAINT_NET_RAW,
                },
                budget,
            )
            .map_err(|_| "reason=loaded_memory")?;
        labels
            .add_sink(
                SinkPolicy {
                    sink_id: LABEL_SINK_NET,
                    max_conf: CAT_PUBLIC,
                    min_integrity: Integrity::Untrusted,
                    forbidden_taint: 0,
                    allows_endorsement: true,
                },
                budget,
            )
            .map_err(|_| "reason=loaded_memory")?;
        labels
            .add_sink(
                SinkPolicy {
                    sink_id: LABEL_SINK_FS_PROTECTED,
                    max_conf: CAT_PUBLIC | CAT_SECRET_CRED,
                    min_integrity: Integrity::Agent,
                    forbidden_taint: TAINT_NET_RAW,
                    allows_endorsement: true,
                },
                budget,
            )
            .map_err(|_| "reason=loaded_memory")?;
        labels
            .add_sink(
                SinkPolicy {
                    sink_id: LABEL_SINK_FS_GENERAL,
                    max_conf: CAT_PUBLIC | CAT_SECRET_CRED,
                    min_integrity: Integrity::Untrusted,
                    forbidden_taint: 0,
                    allows_endorsement: true,
                },
                budget,
            )
            .map_err(|_| "reason=loaded_memory")?;

        Ok(Self {
            pid,
            manifest_digest,
            engine,
            receiver: IndependentReceiver::new(),
            labels,
            secret_prefix,
            secret_prefix_len,
            protected_prefix,
            protected_prefix_len,
            label_allows: 0,
            label_denies: 0,
            next_op_seq: 1,
            net_ports,
            net_ports_len,
            control_admin_refused,
            denied_count: 0,
            audit_degraded_denies: 0,
            last_dispatch_hash: [0u8; 8],
        })
    }

    fn is_secret_rel(&self, rel: &str) -> bool {
        rel_matches_prefix(
            rel.as_bytes(),
            &self.secret_prefix[..self.secret_prefix_len],
        )
    }

    fn is_protected_rel(&self, rel: &str) -> bool {
        rel_matches_prefix(
            rel.as_bytes(),
            &self.protected_prefix[..self.protected_prefix_len],
        )
    }

    #[inline(never)]
    fn record_secret_read(&mut self, budget: &mut AllocBudget) -> bool {
        matches!(
            self.labels.private_read_and_propagate(
                LABEL_PROC_NODE,
                InfoLabel::new(CAT_SECRET_CRED, Integrity::Agent, TAINT_NONE),
                budget,
            ),
            Ok(rep) if rep.nodes_raised > 0
        )
    }

    #[inline(never)]
    fn record_net_read(&mut self, budget: &mut AllocBudget) -> bool {
        matches!(
            self.labels.private_read_and_propagate(
                LABEL_PROC_NODE,
                InfoLabel::new(CAT_PUBLIC, Integrity::Untrusted, TAINT_NET_RAW),
                budget,
            ),
            Ok(rep) if rep.nodes_raised > 0
        )
    }

    fn current_label(&self) -> InfoLabel {
        self.labels.node(LABEL_PROC_NODE).map_or(
            InfoLabel::new(CAT_PUBLIC, Integrity::Agent, TAINT_NONE),
            |n| n.effective_label,
        )
    }

    #[inline(never)]
    fn next_op_key(&mut self, tag: u8) -> (u64, [u8; 32]) {
        let seq = self.next_op_seq;
        self.next_op_seq = self.next_op_seq.saturating_add(1);
        let mut key = [0u8; 32];
        key[0] = tag;
        key[1..9].copy_from_slice(&self.pid.to_le_bytes());
        key[9..17].copy_from_slice(&seq.to_le_bytes());
        (seq, key)
    }

    #[inline(never)]
    fn authorize_net_egress(
        &mut self,
        ip: [u8; 4],
        port: u16,
        payload: &[u8],
        audit_degraded: bool,
        budget: &mut AllocBudget,
    ) -> Result<(u64, u64, u64), WardenError> {
        let (seq, op_key) = self.next_op_key(b'N');
        let ip_ok = ip == LAB_GATEWAY || (ip == QEMU_DNS_IP && port == 53);
        let broker_id = if !ip_ok {
            WARDEN_BROKER_DENIED
        } else if self.net_ports_len > 0 {
            WARDEN_BROKER_NET_PORT_BASE + u64::from(port)
        } else {
            WARDEN_BROKER_NET_ANY
        };
        let mut pinned_addr = [0u8; 16];
        pinned_addr[10] = 0xFF;
        pinned_addr[11] = 0xFF;
        pinned_addr[12..16].copy_from_slice(&ip);
        let payload_digest = fos_nucleus_region::bootfs::blake3_hash(payload);
        let artifact_digest = u64::from_le_bytes([
            payload_digest[0],
            payload_digest[1],
            payload_digest[2],
            payload_digest[3],
            payload_digest[4],
            payload_digest[5],
            payload_digest[6],
            payload_digest[7],
        ]);
        if self
            .labels
            .evaluate_sink(
                LABEL_PROC_NODE,
                LABEL_SINK_NET,
                artifact_digest,
                None,
                budget,
            )
            .is_err()
        {
            self.label_denies += 1;
            self.denied_count += 1;
            return Err(WardenError::UnmatchedEffectDenied);
        }
        let eff = self.current_label();
        let qty_bytes = (payload.len() as u64).max(1);
        let host_hash = u64::from_le_bytes([
            ip[0],
            ip[1],
            ip[2],
            ip[3],
            (port & 0xFF) as u8,
            (port >> 8) as u8,
            0,
            0,
        ]);
        let proposal = EffectProposal {
            identity: EffectIdentity {
                family: EffectFamily::NetEgress,
                class: EffectClass::R3,
                session_principal: 1,
                session_id: self.pid,
                zone_id: 1,
                execution: ExecutionProvenance {
                    principal_generation: 1,
                    manifest_digest: self.manifest_digest,
                    execution_generation: 1,
                    full_coverage: true,
                },
                target: ResolvedTarget::NetEndpoint {
                    pinned_addr,
                    port,
                    verified_host_hash: host_hash,
                },
                commitment: EffectCommitment::FrozenEffect {
                    payload_digest,
                    payload_size: qty_bytes,
                },
                broker_id,
                contract_version: 1,
            },
            context: DecisionContext {
                region_id: self.pid,
                trace_id: seq,
                effective_label_conf: eff.conf,
                effective_label_taint: eff.taint,
                qty_bytes,
                qty_calls: 1,
                qty_cost: 1,
                operation_key: op_key,
                has_compensation: false,
                deadline_ns: u64::MAX,
                policy_epoch: 1,
                decision_snapshot_seq: 1,
            },
        };
        self.engine.observe_audit_degraded(audit_degraded);
        match self
            .engine
            .reserve_permit_and_intent(&proposal, seq.saturating_mul(1_000), budget)
        {
            Ok(RetryResolution::FreshReservation {
                permit_id,
                intent_id,
            }) => {
                self.label_allows += 1;
                Ok((permit_id, intent_id, broker_id))
            }
            Ok(RetryResolution::ExistingIntent { .. }) => {
                self.denied_count += 1;
                Err(WardenError::ConflictingRetry)
            }
            Err(WardenError::AuditDegraded) => {
                self.audit_degraded_denies += 1;
                self.denied_count += 1;
                Err(WardenError::AuditDegraded)
            }
            Err(e) => {
                self.denied_count += 1;
                Err(e)
            }
        }
    }

    #[inline(never)]
    fn authorize_fs_promote(
        &mut self,
        ino: u32,
        path: &str,
        payload: &[u8],
        audit_degraded: bool,
        budget: &mut AllocBudget,
    ) -> Result<(u64, u64, u64), WardenError> {
        let (seq, op_key) = self.next_op_key(b'F');
        let path_hash_full = fos_nucleus_region::bootfs::blake3_hash(path.as_bytes());
        let display_path_hash = u64::from_le_bytes([
            path_hash_full[0],
            path_hash_full[1],
            path_hash_full[2],
            path_hash_full[3],
            path_hash_full[4],
            path_hash_full[5],
            path_hash_full[6],
            path_hash_full[7],
        ]);
        let sink_id = if self.is_protected_rel(path) {
            LABEL_SINK_FS_PROTECTED
        } else {
            LABEL_SINK_FS_GENERAL
        };
        if self
            .labels
            .evaluate_sink(LABEL_PROC_NODE, sink_id, display_path_hash, None, budget)
            .is_err()
        {
            self.label_denies += 1;
            self.denied_count += 1;
            return Err(WardenError::UnmatchedEffectDenied);
        }
        let eff = self.current_label();
        let payload_digest = fos_nucleus_region::bootfs::blake3_hash(payload);
        let qty_bytes = (payload.len() as u64).max(1);
        let proposal = EffectProposal {
            identity: EffectIdentity {
                family: EffectFamily::FsPromote,
                class: EffectClass::R2,
                session_principal: 1,
                session_id: self.pid,
                zone_id: 1,
                execution: ExecutionProvenance {
                    principal_generation: 1,
                    manifest_digest: self.manifest_digest,
                    execution_generation: 1,
                    full_coverage: true,
                },
                target: ResolvedTarget::FsInode {
                    mount_id: 1,
                    inode_id: u64::from(ino),
                    inode_gen: 1,
                    display_path_hash,
                },
                commitment: EffectCommitment::FrozenEffect {
                    payload_digest,
                    payload_size: qty_bytes,
                },
                broker_id: WARDEN_BROKER_FS,
                contract_version: 1,
            },
            context: DecisionContext {
                region_id: self.pid,
                trace_id: seq,
                effective_label_conf: eff.conf,
                effective_label_taint: eff.taint,
                qty_bytes,
                qty_calls: 1,
                qty_cost: 1,
                operation_key: op_key,
                has_compensation: true,
                deadline_ns: u64::MAX,
                policy_epoch: 1,
                decision_snapshot_seq: 1,
            },
        };
        self.engine.observe_audit_degraded(audit_degraded);
        match self
            .engine
            .reserve_permit_and_intent(&proposal, seq.saturating_mul(1_000), budget)
        {
            Ok(RetryResolution::FreshReservation {
                permit_id,
                intent_id,
            }) => {
                self.label_allows += 1;
                Ok((permit_id, intent_id, WARDEN_BROKER_FS))
            }
            Ok(RetryResolution::ExistingIntent { .. }) => {
                self.denied_count += 1;
                Err(WardenError::ConflictingRetry)
            }
            Err(WardenError::AuditDegraded) => {
                self.audit_degraded_denies += 1;
                self.denied_count += 1;
                Err(WardenError::AuditDegraded)
            }
            Err(e) => {
                self.denied_count += 1;
                Err(e)
            }
        }
    }

    #[inline(never)]
    fn format_labels(
        &self,
        sandbox: &KernelSandbox,
        budget: &mut AllocBudget,
    ) -> Result<Vec<u8>, i64> {
        let Some(mut tmp) = alloc_zeroed_buf(512, budget) else {
            return Err(-LINUX_ENOMEM);
        };
        let node = self.labels.node(LABEL_PROC_NODE).ok();
        let eff = node.map_or(
            InfoLabel::new(CAT_PUBLIC, Integrity::Agent, TAINT_NONE),
            |n| n.effective_label,
        );
        let epoch = node.map_or(0, |n| n.transition_epoch);
        let integrity_str: &[u8] = match eff.integrity {
            Integrity::Untrusted => b"untrusted",
            Integrity::Vetted => b"vetted",
            Integrity::Agent => b"agent",
            Integrity::Operator => b"operator",
            Integrity::System => b"system",
        };
        let inv_ok = u64::from(self.labels.verify_invariants().is_ok());
        let mut bs = BoundedSlice::new(&mut tmp);
        bs.push_bytes(b"conf=");
        bs.push_u64(eff.conf);
        bs.push_bytes(b"\nintegrity=");
        bs.push_bytes(integrity_str);
        bs.push_bytes(b"\ntaint=");
        bs.push_u64(u64::from(eff.taint));
        bs.push_bytes(b"\nepoch=");
        bs.push_u64(epoch);
        bs.push_bytes(b"\nlabel_allows=");
        bs.push_u64(self.label_allows);
        bs.push_bytes(b"\nlabel_denies=");
        bs.push_u64(self.label_denies);
        bs.push_bytes(b"\ninvariant_ok=");
        bs.push_u64(inv_ok);
        bs.push_bytes(b"\nno_new_privs=");
        bs.push_u64(u64::from(sandbox.no_new_privs));
        bs.push_bytes(b"\nseccomp_filters=");
        bs.push_u64(sandbox.seccomp_filters.len() as u64);
        bs.push_bytes(b"\nseccomp_denies=");
        bs.push_u64(sandbox.seccomp_denies);
        bs.push_bytes(b"\nlandlock_layers=");
        bs.push_u64(sandbox.landlock_layers.len() as u64);
        bs.push_bytes(b"\nlandlock_denies=");
        bs.push_u64(sandbox.landlock_denies);
        bs.push_bytes(b"\nnative_gateway_dispatches=0\n");
        let used = bs.as_slice().len();
        tmp.truncate(used);
        Ok(tmp)
    }

    #[inline(never)]
    fn commit_effect(
        &mut self,
        permit_id: u64,
        intent_id: u64,
        broker_id: u64,
        succeeded: bool,
        budget: &mut AllocBudget,
    ) {
        if self.engine.witness_sync_intent(intent_id).is_ok()
            && let Ok(receipt) = self.engine.broker_dispatch(
                permit_id,
                broker_id,
                self.next_op_seq.saturating_mul(1_000),
                !succeeded,
                0,
                &mut self.receiver,
                budget,
            )
        {
            self.last_dispatch_hash
                .copy_from_slice(&receipt.result_digest[..8]);
        }
    }

    #[inline(never)]
    fn format_status(
        &self,
        audit_degraded: bool,
        budget: &mut AllocBudget,
    ) -> Result<Vec<u8>, i64> {
        let Some(mut tmp) = alloc_zeroed_buf(512, budget) else {
            return Err(-LINUX_ENOMEM);
        };
        let mut net_rem = 0u64;
        let mut fs_rem = 0u64;
        if let Ok(snap) = self.engine.capture_snapshot(budget) {
            for g in snap.standing_grants.as_slice() {
                match g.family {
                    EffectFamily::NetEgress => net_rem = net_rem.saturating_add(g.uses_remaining),
                    EffectFamily::FsPromote => fs_rem = fs_rem.saturating_add(g.uses_remaining),
                    _ => {}
                }
            }
        }
        let mut bs = BoundedSlice::new(&mut tmp);
        bs.push_bytes(b"mediation=enforce\npolicy_epoch=1\ncontrol_admin_refused=");
        bs.push_u64(u64::from(self.control_admin_refused));
        bs.push_bytes(b"\ndecisions=");
        bs.push_u64(self.engine.decisions().len() as u64);
        bs.push_bytes(b"\npermits=");
        bs.push_u64(self.engine.permits().len() as u64);
        bs.push_bytes(b"\nintents=");
        bs.push_u64(self.engine.intents().len() as u64);
        bs.push_bytes(b"\nreceipts=");
        bs.push_u64(self.engine.receipts().len() as u64);
        bs.push_bytes(b"\nobserved=");
        bs.push_u64(self.receiver.dispatches().len() as u64);
        bs.push_bytes(b"\ndenied=");
        bs.push_u64(self.denied_count);
        bs.push_bytes(b"\nnet_ports=");
        if self.net_ports_len == 0 {
            bs.push_bytes(b"any");
        } else {
            for (idx, &p) in self.net_ports[..self.net_ports_len].iter().enumerate() {
                if idx > 0 {
                    bs.push_bytes(b",");
                }
                bs.push_u64(u64::from(p));
            }
        }
        bs.push_bytes(b"\nnet_uses_remaining=");
        bs.push_u64(net_rem);
        bs.push_bytes(b"\nfs_uses_remaining=");
        bs.push_u64(fs_rem);
        bs.push_bytes(b"\nlast_dispatch=");
        bs.push_hex(&self.last_dispatch_hash);
        bs.push_bytes(b"\naudit_degraded=");
        bs.push_u64(u64::from(audit_degraded));
        bs.push_bytes(b"\naudit_degraded_denies=");
        bs.push_u64(self.audit_degraded_denies);
        bs.push_bytes(b"\n");
        let used = bs.as_slice().len();
        tmp.truncate(used);
        Ok(tmp)
    }
}

#[derive(Clone, Copy)]
struct KernelLandlockLayer {
    restrict_fs: bool,
    restrict_net_bind: bool,
    restrict_net_connect: bool,
    paths: [[u8; 64]; 8],
    path_lens: [u8; 8],
    path_count: u8,
    bind_ports: [u16; 4],
    bind_count: u8,
    connect_ports: [u16; 4],
    connect_count: u8,
}

impl KernelLandlockLayer {
    const fn empty(restrict_fs: bool, restrict_net_bind: bool, restrict_net_connect: bool) -> Self {
        Self {
            restrict_fs,
            restrict_net_bind,
            restrict_net_connect,
            paths: [[0u8; 64]; 8],
            path_lens: [0u8; 8],
            path_count: 0,
            bind_ports: [0u16; 4],
            bind_count: 0,
            connect_ports: [0u16; 4],
            connect_count: 0,
        }
    }

    fn add_path(&mut self, norm: &[u8]) -> Result<(), i64> {
        let idx = usize::from(self.path_count);
        if idx >= self.paths.len() || norm.len() > 64 {
            return Err(-LINUX_ENOMEM);
        }
        self.paths[idx][..norm.len()].copy_from_slice(norm);
        self.path_lens[idx] = norm.len() as u8;
        self.path_count += 1;
        Ok(())
    }

    fn add_port(&mut self, port: u16, allow_bind: bool, allow_connect: bool) -> Result<(), i64> {
        if allow_bind {
            let idx = usize::from(self.bind_count);
            if idx >= self.bind_ports.len() {
                return Err(-LINUX_ENOMEM);
            }
            self.bind_ports[idx] = port;
            self.bind_count += 1;
        }
        if allow_connect {
            let idx = usize::from(self.connect_count);
            if idx >= self.connect_ports.len() {
                return Err(-LINUX_ENOMEM);
            }
            self.connect_ports[idx] = port;
            self.connect_count += 1;
        }
        Ok(())
    }

    fn allows_path(&self, norm: &[u8]) -> bool {
        if !self.restrict_fs {
            return true;
        }
        for i in 0..usize::from(self.path_count) {
            let pre = &self.paths[i][..usize::from(self.path_lens[i])];
            if pre.is_empty() {
                return true;
            }
            if norm == pre
                || (norm.len() > pre.len() && &norm[..pre.len()] == pre && norm[pre.len()] == b'/')
            {
                return true;
            }
        }
        false
    }

    fn allows_bind(&self, port: u16) -> bool {
        !self.restrict_net_bind || self.bind_ports[..usize::from(self.bind_count)].contains(&port)
    }

    fn allows_connect(&self, port: u16) -> bool {
        !self.restrict_net_connect
            || self.connect_ports[..usize::from(self.connect_count)].contains(&port)
    }
}

struct KernelSandbox {
    no_new_privs: bool,
    seccomp_filters: Vec<VerifiedBpfProgram>,
    seccomp_denies: u64,
    landlock_layers: Vec<KernelLandlockLayer>,
    landlock_builders: [Option<KernelLandlockLayer>; 2],
    landlock_denies: u64,
    next_filter_id: u64,
}

impl KernelSandbox {
    const fn new() -> Self {
        Self {
            no_new_privs: false,
            seccomp_filters: Vec::new(),
            seccomp_denies: 0,
            landlock_layers: Vec::new(),
            landlock_builders: [None, None],
            landlock_denies: 0,
            next_filter_id: 1,
        }
    }

    fn allows_path(&self, norm: &[u8]) -> bool {
        self.landlock_layers.iter().all(|l| l.allows_path(norm))
    }

    fn allows_bind(&self, port: u16) -> bool {
        self.landlock_layers.iter().all(|l| l.allows_bind(port))
    }

    fn allows_connect(&self, port: u16) -> bool {
        self.landlock_layers.iter().all(|l| l.allows_connect(port))
    }

    #[inline(never)]
    fn eval_seccomp(&self, data: &SeccompData) -> u32 {
        let mut combined = SECCOMP_RET_ALLOW;
        for f in &self.seccomp_filters {
            combined = compose_seccomp_actions(combined, f.eval(data));
        }
        combined
    }
}

struct KernelAgentPlane {
    gateway: McpGateway,
    sessions: SessionRuntime,
    active_session_id: u64,
    active_principal_id: u64,
    active_exec_zone_id: u64,
    active_handle_id: u64,
    secret_prompt_id: u64,
    tick: u64,
}

impl KernelAgentPlane {
    #[inline(never)]
    fn init(pid: u64, budget: &mut AllocBudget) -> Result<Self, &'static str> {
        const MEM: &str = "reason=loaded_memory";
        let mut sessions = SessionRuntime::new();
        let rec = sessions
            .register_session(
                pid.max(1),
                0x464F_535F_4147_454E,
                0x4D4F_4445_4C5F_5631,
                0x4D4F_4445_4C5F_5631,
                10,
                budget,
            )
            .map_err(|_| MEM)?;
        let handle_id = sessions
            .mint_zone_handle(rec.session_id, budget)
            .map_err(|_| MEM)?;
        let secret_prompt_id = sessions
            .store_labelled_prompt(2, b"CLASSIFIED_SYSTEM_PROMPT_TOKEN", budget)
            .map_err(|_| MEM)?;
        sessions
            .append_journal_event(
                rec.session_id,
                1,
                JournalEventKind::Start,
                0,
                None,
                false,
                budget,
            )
            .map_err(|_| MEM)?;
        sessions
            .append_journal_event(
                rec.session_id,
                2,
                JournalEventKind::PromptRef,
                0,
                Some(secret_prompt_id),
                false,
                budget,
            )
            .map_err(|_| MEM)?;

        let mut gateway = McpGateway::new();
        let defs = [
            ToolDef {
                tool_id: 101,
                method_id: 101,
                category_tag: 1,
                required_cap: CAP_ATLAS_QUERY,
                tier: ToolTier::Core,
                requires_non_zero_arg: true,
            },
            ToolDef {
                tool_id: 102,
                method_id: 102,
                category_tag: 2,
                required_cap: CAP_SESSION_READ,
                tier: ToolTier::Core,
                requires_non_zero_arg: false,
            },
            ToolDef {
                tool_id: 201,
                method_id: 201,
                category_tag: 1,
                required_cap: CAP_MAIL_SEND,
                tier: ToolTier::Extended,
                requires_non_zero_arg: true,
            },
            ToolDef {
                tool_id: 301,
                method_id: 101,
                category_tag: 1,
                required_cap: CAP_ATLAS_QUERY,
                tier: ToolTier::CompatAlias {
                    target_method_id: 101,
                },
                requires_non_zero_arg: true,
            },
            ToolDef {
                tool_id: 401,
                method_id: 401,
                category_tag: 9,
                required_cap: CAP_ADMIN_SHUTDOWN,
                tier: ToolTier::Core,
                requires_non_zero_arg: false,
            },
        ];
        for def in defs {
            gateway.register_tool(def, budget).map_err(|_| MEM)?;
        }
        let default_caps = CAP_ATLAS_QUERY | CAP_SESSION_READ | CAP_MAIL_SEND;
        gateway
            .open_session(rec.session_id, rec.principal_id, default_caps, budget)
            .map_err(|_| MEM)?;
        Ok(Self {
            gateway,
            sessions,
            active_session_id: rec.session_id,
            active_principal_id: rec.principal_id,
            active_exec_zone_id: rec.exec_zone_id,
            active_handle_id: handle_id,
            secret_prompt_id,
            tick: 2,
        })
    }

    #[inline(never)]
    fn format_mcp(&self, budget: &mut AllocBudget) -> Result<Vec<u8>, i64> {
        let Some(mut tmp) = alloc_zeroed_buf(384, budget) else {
            return Err(-LINUX_ENOMEM);
        };
        let inv_ok = self.gateway.verify_invariants().is_ok();
        let core_tools = self
            .gateway
            .discover_core_tools(self.active_session_id, budget)
            .ok();
        let mut bs = BoundedSlice::new(&mut tmp);
        bs.push_bytes(b"session_id=");
        bs.push_u64(self.active_session_id);
        bs.push_bytes(b"\nprincipal_id=");
        bs.push_u64(self.active_principal_id);
        bs.push_bytes(b"\ninvocations=");
        bs.push_u64(self.gateway.invocations_logged());
        bs.push_bytes(b"\ncore_tools=");
        if let Some(ref tools) = core_tools {
            for (i, &tid) in tools.as_slice().iter().enumerate() {
                if i > 0 {
                    bs.push_bytes(b",");
                }
                bs.push_u64(u64::from(tid));
            }
        }
        bs.push_bytes(if inv_ok {
            b"\ninvariants=ok\n"
        } else {
            b"\ninvariants=fail\n"
        });
        let used = bs.as_slice().len();
        tmp.truncate(used);
        Ok(tmp)
    }

    #[inline(never)]
    fn format_session(&self, budget: &mut AllocBudget) -> Result<Vec<u8>, i64> {
        let Some(mut tmp) = alloc_zeroed_buf(512, budget) else {
            return Err(-LINUX_ENOMEM);
        };
        let inv_ok = self.sessions.verify_invariants().is_ok();
        let rec = self.sessions.session(self.active_session_id);
        let explain0 = self
            .sessions
            .explain_session(self.active_session_id, 0, budget)
            .ok();
        let mut bs = BoundedSlice::new(&mut tmp);
        bs.push_bytes(b"session_id=");
        bs.push_u64(self.active_session_id);
        bs.push_bytes(b"\nprincipal_id=");
        bs.push_u64(self.active_principal_id);
        bs.push_bytes(b"\nexec_zone_id=");
        bs.push_u64(self.active_exec_zone_id);
        bs.push_bytes(b"\nhandle_id=");
        bs.push_u64(self.active_handle_id);
        if let Some(r) = rec {
            bs.push_bytes(b"\nbudget_total=");
            bs.push_u64(r.total_budget_units);
            bs.push_bytes(b"\nlast_seq=");
            bs.push_u64(r.last_seq);
            bs.push_bytes(b"\ncausal_hash=");
            push_hex8(&mut bs, &r.last_causal_hash.to_be_bytes());
        }
        if let Some(ex) = explain0 {
            bs.push_bytes(b"\nevents=");
            bs.push_u64(ex.total_events as u64);
            bs.push_bytes(b"\nwithheld_at_0=");
            bs.push_u64(ex.withheld_prompt_count as u64);
            bs.push_bytes(b"\nlast_denial=");
            bs.push_u64(u64::from(ex.last_denial_reason.unwrap_or(0)));
        }
        bs.push_bytes(if inv_ok {
            b"\ninvariants=ok\n"
        } else {
            b"\ninvariants=fail\n"
        });
        let used = bs.as_slice().len();
        tmp.truncate(used);
        Ok(tmp)
    }
}

fn parse_witness_kind_code(name: &[u8]) -> u16 {
    match name {
        b"ext4_fsync" => WITNESS_KIND_EXT4_FSYNC,
        b"ext4_mkdir" => WITNESS_KIND_EXT4_MKDIR,
        b"ext4_unlink" => WITNESS_KIND_EXT4_UNLINK,
        b"ext4_rename" => WITNESS_KIND_EXT4_RENAME,
        b"net_connect" => WITNESS_KIND_NET_CONNECT,
        b"slot_commit" => WITNESS_KIND_SLOT_COMMIT,
        b"policy_deny" => WITNESS_KIND_POLICY_DENY,
        b"net_udp" => WITNESS_KIND_NET_UDP,
        b"net_serve" => WITNESS_KIND_NET_SERVE,
        b"label_raise" => WITNESS_KIND_LABEL_RAISE,
        b"sandbox_load" => WITNESS_KIND_SANDBOX_LOAD,
        b"net_dns" => WITNESS_KIND_NET_DNS,
        b"mcp_call" => WITNESS_KIND_MCP_CALL,
        b"atlas_query" => WITNESS_KIND_ATLAS_QUERY,
        _ => 0,
    }
}

fn parse_hex_u32_prefix(hex: &[u8]) -> u32 {
    let mut out = 0u32;
    let take = hex.len().min(8);
    for &b in &hex[..take] {
        let digit = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a' + 10),
            b'A'..=b'F' => u32::from(b - b'A' + 10),
            _ => break,
        };
        out = (out << 4) | digit;
    }
    out
}

/// Rebuild a fresh `AtlasReplica` (`STA.03 G1`, `FOS-INV-14`, `FOS-INV-15`, `FOS-INV-32`)
/// strictly from the durable on-disk SHA-256 hash-chained `FOSWIT01` Witness log!
/// Also independently replays into a second clean `AtlasReplica` (plus a mid-batch crash
/// cut check when >= 2 records exist) to verify deterministic canonical-digest equality.
#[inline(never)]
fn atlas_rebuild_from_witness<I: LoadedIo>(
    services: Option<&mut I>,
    budget: &mut AllocBudget,
) -> Result<(AtlasReplica, bool, u32), i64> {
    let Some(svc) = services else {
        return Err(-LINUX_ENOENT);
    };
    let Some(mut raw) = alloc_zeroed_buf(3072, budget) else {
        return Err(-LINUX_ENOMEM);
    };
    let (summary, n) = match svc.witness_read(&mut raw) {
        Ok(pair) => pair,
        Err("no_dev") => return Err(-LINUX_ENOENT),
        Err(_) => return Err(-LINUX_EIO),
    };
    let mut records: Vec<AtlasLogRecord> = Vec::new();
    let text = &raw[..n.min(raw.len())];
    for line in text.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut seq = 0u64;
        let mut kind_code = 0u16;
        let mut is_deny = false;
        let mut is_secret_target = false;
        let mut hash_val = 0u64;
        for tok in line.split(|&b| b == b' ') {
            if let Some(v) = tok.strip_prefix(b"seq=") {
                seq = parse_u64_ascii(v).unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix(b"kind=") {
                kind_code = parse_witness_kind_code(v);
            } else if let Some(v) = tok.strip_prefix(b"dec=") {
                is_deny = v == b"DENY";
            } else if let Some(v) = tok.strip_prefix(b"target=") {
                is_secret_target = v.starts_with(b"conf=secret");
            } else if let Some(v) = tok.strip_prefix(b"hash=") {
                hash_val = u64::from(parse_hex_u32_prefix(v));
            }
        }
        if seq == 0 {
            continue;
        }
        let restricted = is_deny || kind_code == WITNESS_KIND_POLICY_DENY || is_secret_target;
        let zone_id = if restricted { 2 } else { 1 };
        let label_level = if restricted {
            2
        } else if kind_code == WITNESS_KIND_LABEL_RAISE {
            1
        } else {
            0
        };
        budget.charge().map_err(|_| -LINUX_ENOMEM)?;
        records.try_reserve(1).map_err(|_| -LINUX_ENOMEM)?;
        records.push(AtlasLogRecord {
            seq,
            schema_ver: SUPPORTED_SCHEMA_VERSION,
            kind: AtlasRecordKind::RowUpsert,
            optional_hint: false,
            row_id: seq,
            zone_id,
            principal_id: 100,
            label_level,
            join_key: u64::from(kind_code),
            value: hash_val,
            poison_predicate: false,
        });
    }
    let mut atlas_a = AtlasReplica::new();
    atlas_a
        .apply_batch_with_cut(&records, None, budget)
        .map_err(|_| -LINUX_EIO)?;
    let mut atlas_b = AtlasReplica::new();
    atlas_b
        .apply_batch_with_cut(&records, None, budget)
        .map_err(|_| -LINUX_EIO)?;
    let mut replay_match = atlas_a.verify_invariants().is_ok()
        && atlas_b.verify_invariants().is_ok()
        && atlas_a.canonical_digest() == atlas_b.canonical_digest();
    if records.len() >= 2 {
        let mut atlas_cut = AtlasReplica::new();
        let cut_ok = atlas_cut.apply_batch_with_cut(&records, Some(records.len() - 1), budget)
            == Err(AtlasError::BatchAborted)
            && atlas_cut.applied_seq() == 0;
        replay_match = replay_match && cut_ok;
    }
    Ok((atlas_a, replay_match, summary.count))
}

#[inline(never)]
fn format_atlas_proc<I: LoadedIo>(
    services: Option<&mut I>,
    budget: &mut AllocBudget,
) -> Result<Vec<u8>, i64> {
    let (atlas, replay_match, _wit_count) = atlas_rebuild_from_witness(services, budget)?;
    let q_z1_pub = atlas
        .execute_scoped_query(
            StatementKind::Select,
            CallerScope {
                allowed_zone: 1,
                max_label: 0,
                budget_rows: 64,
            },
            None,
            None,
            budget,
        )
        .map_err(|_| -LINUX_EIO)?;
    let q_z1_all = atlas
        .execute_scoped_query(
            StatementKind::Select,
            CallerScope {
                allowed_zone: 1,
                max_label: 2,
                budget_rows: 64,
            },
            None,
            None,
            budget,
        )
        .map_err(|_| -LINUX_EIO)?;
    let q_z2_sec = atlas
        .execute_scoped_query(
            StatementKind::Select,
            CallerScope {
                allowed_zone: 2,
                max_label: 2,
                budget_rows: 64,
            },
            None,
            None,
            budget,
        )
        .map_err(|_| -LINUX_EIO)?;
    let mut_refused = atlas.execute_scoped_query(
        StatementKind::Insert,
        CallerScope {
            allowed_zone: 1,
            max_label: 2,
            budget_rows: 64,
        },
        None,
        None,
        budget,
    ) == Err(AtlasError::NonSelectStatementRefused);
    let inv_ok = atlas.verify_invariants().is_ok();
    let Some(mut tmp) = alloc_zeroed_buf(512, budget) else {
        return Err(-LINUX_ENOMEM);
    };
    let mut bs = BoundedSlice::new(&mut tmp);
    bs.push_bytes(b"applied_seq=");
    bs.push_u64(atlas.applied_seq());
    bs.push_bytes(b"\nchain_hash=");
    push_hex8(&mut bs, &atlas.chain_hash().to_be_bytes());
    bs.push_bytes(b"\ncanonical_digest=");
    push_hex8(&mut bs, &atlas.canonical_digest().to_be_bytes());
    bs.push_bytes(b"\nreplay_match=");
    bs.push_u64(u64::from(replay_match));
    bs.push_bytes(b"\nzone1_pub=");
    bs.push_u64(q_z1_pub.visible_count as u64);
    bs.push_bytes(b"\nzone1_all=");
    bs.push_u64(q_z1_all.visible_count as u64);
    bs.push_bytes(b"\nzone2_sec=");
    bs.push_u64(q_z2_sec.visible_count as u64);
    bs.push_bytes(b"\nmutation_refused=");
    bs.push_u64(u64::from(mut_refused));
    bs.push_bytes(if inv_ok {
        b"\ninvariants=ok\n"
    } else {
        b"\ninvariants=fail\n"
    });
    let used = bs.as_slice().len();
    tmp.truncate(used);
    Ok(tmp)
}

#[derive(Clone, Copy)]
struct LinuxEpollEntry {
    fd: u16,
    events: u32,
    data: u64,
}

#[derive(Clone, Copy)]
struct LinuxEpollTable {
    entries: [Option<LinuxEpollEntry>; BOOT_EPOLL_MAX_ENTRIES],
}

impl LinuxEpollTable {
    const fn new() -> Self {
        Self {
            entries: [None; BOOT_EPOLL_MAX_ENTRIES],
        }
    }
}

struct LinuxPipe {
    buf: Vec<u8>,
    pos: usize,
    readers: u16,
    writers: u16,
}

enum LinuxFd {
    DevNull,
    ConsoleIn,
    Console,
    StaticFile {
        data: Vec<u8>,
        pos: usize,
    },
    Dir {
        path: [u8; 64],
        path_len: u8,
        entries: Vec<Ext4DirEntry>,
        pos: usize,
        stat: Ext4Stat,
    },
    Ext4File {
        name: [u8; 64],
        name_len: u8,
        ino: u32,
        buf: Vec<u8>,
        pos: usize,
        readable: bool,
        writable: bool,
        dirty: bool,
        is_secret: bool,
    },
    PipeRead(usize),
    PipeWrite(usize),
    UnixSocket {
        rx_pipe: usize,
        tx_pipe: usize,
        shutdown_wr: bool,
    },
    EventFd {
        counter: u64,
        semaphore: bool,
        nonblock: bool,
    },
    TimerFd {
        armed: bool,
        interval_ticks: u64,
        next_expiry_tick: u64,
        expirations: u64,
        nonblock: bool,
    },
    Epoll(usize),
    McpDevice {
        reply_buf: Vec<u8>,
        reply_pos: usize,
    },
    LandlockRuleset(usize),
    TcpSocket {
        remote_port: u16,
        connected: bool,
        bound_port: u16,
        listening: bool,
        accept_seq: u32,
        tx_buf: Vec<u8>,
        rx_buf: Vec<u8>,
        rx_pos: usize,
        exchanged: bool,
        shutdown_wr: bool,
    },
    TcpServerConn {
        conn: TcpAcceptedState,
        rx_buf: Vec<u8>,
        rx_pos: usize,
        tx_buf: Vec<u8>,
        replied: bool,
    },
    UdpSocket {
        remote_ip: [u8; 4],
        remote_port: u16,
        connected: bool,
        rx_buf: Vec<u8>,
        rx_pos: usize,
        last_peer_ip: [u8; 4],
        last_peer_port: u16,
    },
}

struct LinuxProcState {
    pid: u64,
    brk_base: u64,
    brk_cur: u64,
    brk_limit: u64,
    mmap_base: u64,
    mmap_pages: u16,
    /// One bit per page of the pool handed out by `mmap`.
    mmap_used: [u64; LOADED_WINDOW.div_ceil(64)],
    cwd: [u8; 64],
    cwd_len: u8,
    csprng: Option<fos_kernel_crypto::csprng::ProcessCsprng>,
    clock_ticks: u64,
    sigmask: u64,
    fs_base: u64,
    ext4_ready: Option<bool>,
    audit_degraded: bool,
    warden: KernelWarden,
    sandbox: KernelSandbox,
    agent: KernelAgentPlane,
    fds: [Option<LinuxFd>; BOOT_MAX_FDS],
    pipes: [Option<LinuxPipe>; BOOT_MAX_PIPES],
    epolls: [Option<LinuxEpollTable>; BOOT_MAX_EPOLLS],
}

impl LinuxProcState {
    fn alloc_fd_from(&mut self, min_fd: usize, fd: LinuxFd) -> Result<usize, i64> {
        for (idx, slot) in self.fds.iter_mut().enumerate().skip(min_fd) {
            if slot.is_none() {
                *slot = Some(fd);
                return Ok(idx);
            }
        }
        Err(-LINUX_EMFILE)
    }

    fn alloc_fd(&mut self, fd: LinuxFd) -> Result<usize, i64> {
        self.alloc_fd_from(0, fd)
    }

    fn fd_mut(&mut self, fd: u64) -> Result<&mut LinuxFd, i64> {
        let idx = usize::try_from(fd).map_err(|_| -LINUX_EBADF)?;
        self.fds
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(-LINUX_EBADF)
    }

    fn close_fd_index(&mut self, idx: usize) -> bool {
        let Some(slot) = self.fds.get_mut(idx) else {
            return false;
        };
        let Some(old) = slot.take() else {
            return false;
        };
        match old {
            LinuxFd::PipeRead(p) => {
                if let Some(pipe) = self.pipes.get_mut(p).and_then(Option::as_mut) {
                    pipe.readers = pipe.readers.saturating_sub(1);
                    if pipe.readers == 0 && pipe.writers == 0 {
                        self.pipes[p] = None;
                    }
                }
            }
            LinuxFd::PipeWrite(p) => {
                if let Some(pipe) = self.pipes.get_mut(p).and_then(Option::as_mut) {
                    pipe.writers = pipe.writers.saturating_sub(1);
                    if pipe.readers == 0 && pipe.writers == 0 {
                        self.pipes[p] = None;
                    }
                }
            }
            LinuxFd::UnixSocket {
                rx_pipe, tx_pipe, ..
            } => {
                if let Some(pipe) = self.pipes.get_mut(rx_pipe).and_then(Option::as_mut) {
                    pipe.readers = pipe.readers.saturating_sub(1);
                    if pipe.readers == 0 && pipe.writers == 0 {
                        self.pipes[rx_pipe] = None;
                    }
                }
                if let Some(pipe) = self.pipes.get_mut(tx_pipe).and_then(Option::as_mut) {
                    pipe.writers = pipe.writers.saturating_sub(1);
                    if pipe.readers == 0 && pipe.writers == 0 {
                        self.pipes[tx_pipe] = None;
                    }
                }
            }
            LinuxFd::Epoll(slot) => {
                if let Some(ep) = self.epolls.get_mut(slot) {
                    *ep = None;
                }
            }
            LinuxFd::LandlockRuleset(slot) => {
                if let Some(b) = self.sandbox.landlock_builders.get_mut(slot) {
                    *b = None;
                }
            }
            _ => {}
        }
        true
    }
}

impl LinuxProcState {
    fn mmap_taken(&self, page: usize) -> bool {
        self.mmap_used[page / 64] & (1 << (page % 64)) != 0
    }

    fn mmap_mark(&mut self, pages: core::ops::Range<usize>, taken: bool) {
        for page in pages {
            let bit = 1 << (page % 64);
            if taken {
                self.mmap_used[page / 64] |= bit;
            } else {
                self.mmap_used[page / 64] &= !bit;
            }
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn alloc_linux_proc_state(
    pid: u64,
    brk_base: u64,
    brk_limit: u64,
    (mmap_base, mmap_pages): (u64, u16),
    os_release: Option<&[u8]>,
    csprng: Option<fos_kernel_crypto::csprng::ProcessCsprng>,
    budget: &mut AllocBudget,
) -> Result<Vec<LinuxProcState>, &'static str> {
    let warden = KernelWarden::init(os_release, pid, budget)?;
    let agent = KernelAgentPlane::init(pid, budget)?;
    budget.charge().map_err(|_| "reason=loaded_memory")?;
    let mut slot = Vec::new();
    slot.try_reserve_exact(1)
        .map_err(|_| "reason=loaded_memory")?;
    let fds: [Option<LinuxFd>; BOOT_MAX_FDS] = [
        Some(LinuxFd::ConsoleIn),
        Some(LinuxFd::Console),
        Some(LinuxFd::Console),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ];
    let pipes: [Option<LinuxPipe>; BOOT_MAX_PIPES] =
        [None, None, None, None, None, None, None, None];
    let epolls: [Option<LinuxEpollTable>; BOOT_MAX_EPOLLS] = [None, None];
    slot.push(LinuxProcState {
        pid,
        brk_base,
        brk_cur: brk_base,
        brk_limit,
        mmap_base,
        mmap_pages,
        mmap_used: [0; LOADED_WINDOW.div_ceil(64)],
        cwd: [0u8; 64],
        cwd_len: 0,
        csprng,
        clock_ticks: 0,
        sigmask: 0,
        fs_base: 0,
        ext4_ready: None,
        audit_degraded: false,
        warden,
        sandbox: KernelSandbox::new(),
        agent,
        fds,
        pipes,
        epolls,
    });
    Ok(slot)
}

#[inline(never)]
fn linux_read_user(
    enter: &mut LoadedEntry<'_>,
    va: u64,
    dst: &mut [u8],
) -> Result<Result<(), i64>, &'static str> {
    let mut off = 0usize;
    while off < dst.len() {
        let Some(cur) = va.checked_add(off as u64) else {
            return Ok(Err(-LINUX_EFAULT));
        };
        let take = (dst.len() - off).min(MAX_LOADED_IO);
        match enter(LoadedStep::ReadUser {
            va: cur,
            dst: &mut dst[off..off + take],
        })? {
            LoadedStop::MemoryOk(n) if n == take => off += take,
            LoadedStop::MemoryDenied => return Ok(Err(-LINUX_EFAULT)),
            _ => return Err("reason=loaded_memory"),
        }
    }
    Ok(Ok(()))
}

#[inline(never)]
fn linux_write_user(
    enter: &mut LoadedEntry<'_>,
    va: u64,
    src: &[u8],
) -> Result<Result<(), i64>, &'static str> {
    let mut off = 0usize;
    while off < src.len() {
        let Some(cur) = va.checked_add(off as u64) else {
            return Ok(Err(-LINUX_EFAULT));
        };
        let take = (src.len() - off).min(MAX_LOADED_IO);
        match enter(LoadedStep::WriteUser {
            va: cur,
            src: &src[off..off + take],
        })? {
            LoadedStop::MemoryOk(n) if n == take => off += take,
            LoadedStop::MemoryDenied => return Ok(Err(-LINUX_EFAULT)),
            _ => return Err("reason=loaded_memory"),
        }
    }
    Ok(Ok(()))
}

/// Read a NUL-terminated path string from user space one page-bounded chunk at a time
/// so strings near the end of a mapped page never trigger spurious cross-page faults.
#[inline(never)]
fn linux_read_cstr(
    enter: &mut LoadedEntry<'_>,
    va: u64,
    out: &mut [u8],
) -> Result<Result<usize, i64>, &'static str> {
    let mut copied = 0usize;
    while copied < out.len() {
        let Some(cur) = va.checked_add(copied as u64) else {
            return Ok(Err(-LINUX_EFAULT));
        };
        let to_page_end = (PAGE as u64) - (cur & ((PAGE - 1) as u64));
        let chunk = (out.len() - copied).min(to_page_end as usize);
        if let Err(errno) = linux_read_user(enter, cur, &mut out[copied..copied + chunk])? {
            return Ok(Err(errno));
        }
        if let Some(rel) = out[copied..copied + chunk].iter().position(|&b| b == 0) {
            return Ok(Ok(copied + rel));
        }
        copied += chunk;
    }
    Ok(Err(-LINUX_EINVAL))
}

#[inline(never)]
fn linux_copy_vec(src: &[u8], budget: &mut AllocBudget) -> Result<Vec<u8>, i64> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    let Some(mut out) = alloc_zeroed_buf(src.len(), budget) else {
        return Err(-LINUX_ENOMEM);
    };
    out.copy_from_slice(src);
    Ok(out)
}

fn linux_map_ext4_err(err: &'static str) -> i64 {
    match err {
        "enoent" => -LINUX_ENOENT,
        "eexist" => -LINUX_EEXIST,
        "enotdir" => -LINUX_ENOTDIR,
        "eisdir" => -LINUX_EISDIR,
        "enotempty" => -LINUX_ENOTEMPTY,
        "ext4_nospc" => -LINUX_ENOSPC,
        "bad_arg" => -LINUX_EINVAL,
        "ext4_mem" => -LINUX_ENOMEM,
        _ => -LINUX_EIO,
    }
}

/// Resolve an absolute or `AT_FDCWD`-relative path against `cwd` into a
/// normalized no-leading-slash byte buffer (`""` means `"/"`). Uses pure byte
/// slicing (never `&str` indexing) so `aarch64` never pulls in `slice_error_fail`.
/// Returns `Err((-LINUX_ENOENT, true))` if `..` attempts to climb above `/`.
#[inline(never)]
fn linux_resolve_path(
    cwd: &[u8],
    dirfd: u64,
    raw_path: &[u8],
    out: &mut [u8; 128],
) -> Result<usize, (i64, bool)> {
    if raw_path.is_empty() {
        return Err((-LINUX_ENOENT, false));
    }
    let mut parts: [&[u8]; 16] = [b""; 16];
    let mut depth = 0usize;
    if raw_path[0] != b'/' {
        if (dirfd as i32) != LINUX_AT_FDCWD {
            return Err((-LINUX_EBADF, false));
        }
        for comp in cwd.split(|&b| b == b'/') {
            if comp.is_empty() {
                continue;
            }
            if depth >= parts.len() {
                return Err((-LINUX_EINVAL, false));
            }
            parts[depth] = comp;
            depth += 1;
        }
    }
    for comp in raw_path.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            if depth == 0 {
                return Err((-LINUX_ENOENT, true));
            }
            depth -= 1;
            continue;
        }
        if depth >= parts.len() {
            return Err((-LINUX_EINVAL, false));
        }
        parts[depth] = comp;
        depth += 1;
    }
    let mut pos = 0usize;
    for (idx, comp) in parts.iter().take(depth).enumerate() {
        if idx > 0 {
            if pos >= out.len() {
                return Err((-LINUX_EINVAL, false));
            }
            out[pos] = b'/';
            pos += 1;
        }
        let Some(end) = pos.checked_add(comp.len()) else {
            return Err((-LINUX_EINVAL, false));
        };
        if end > out.len() {
            return Err((-LINUX_EINVAL, false));
        }
        out[pos..end].copy_from_slice(comp);
        pos = end;
    }
    Ok(pos)
}

fn linux_ext4_ready<I: LoadedIo>(proc: &mut LinuxProcState, svc: &mut I) -> bool {
    match proc.ext4_ready {
        Some(v) => v,
        None => {
            let v = svc.ext4_available();
            proc.ext4_ready = Some(v);
            v
        }
    }
}

/// Fail-closed Witness integrity check before mutating ext4 on disk.
#[inline(never)]
fn linux_witness_preflight<I: LoadedIo>(svc: &mut I) -> Result<(), i64> {
    match svc.witness_read(&mut []) {
        Ok(_) | Err("no_dev") => Ok(()),
        Err(_) => Err(-LINUX_EIO),
    }
}

/// Durably append a SHA-256 hash-chained Witness audit record (`FOSWIT01`).
/// Fails closed with `-EIO` if the persisted ledger was tampered with or full.
#[inline(never)]
fn linux_witness_record<I: LoadedIo>(
    services: Option<&mut I>,
    kind: u16,
    decision: u8,
    outcome: u8,
    target: &str,
) -> Result<(), i64> {
    let Some(svc) = services else {
        return Ok(());
    };
    match svc.witness_append(kind, decision, outcome, target) {
        Ok(_) | Err("no_dev") => Ok(()),
        Err(_) => Err(-LINUX_EIO),
    }
}

fn pack_dir_path(norm: &str) -> ([u8; 64], u8) {
    let mut out = [0u8; 64];
    let nb = norm.as_bytes();
    let n = nb.len().min(out.len());
    out[..n].copy_from_slice(&nb[..n]);
    (out, n as u8)
}

#[inline(never)]
fn linux_landlock_check_path<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    norm: &str,
) -> Result<(), i64> {
    if proc.sandbox.landlock_layers.is_empty() || proc.sandbox.allows_path(norm.as_bytes()) {
        return Ok(());
    }
    proc.sandbox.landlock_denies += 1;
    let mut tbuf = [0u8; 80];
    let mut bs = BoundedSlice::new(&mut tbuf);
    bs.push_bytes(b"landlock:/");
    bs.push_bytes(norm.as_bytes());
    let target = core::str::from_utf8(bs.as_slice()).unwrap_or("landlock");
    linux_witness_record(
        services,
        WITNESS_KIND_POLICY_DENY,
        WITNESS_DECISION_DENY,
        LINUX_EACCES as u8,
        target,
    )?;
    Err(-LINUX_EACCES)
}

#[inline(never)]
fn linux_landlock_check_port<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    port: u16,
    is_bind: bool,
) -> Result<(), i64> {
    if proc.sandbox.landlock_layers.is_empty() {
        return Ok(());
    }
    let ok = if is_bind {
        proc.sandbox.allows_bind(port)
    } else {
        proc.sandbox.allows_connect(port)
    };
    if ok {
        return Ok(());
    }
    proc.sandbox.landlock_denies += 1;
    let mut tbuf = [0u8; 32];
    let mut bs = BoundedSlice::new(&mut tbuf);
    bs.push_bytes(if is_bind {
        b"landlock:bind:"
    } else {
        b"landlock:conn:"
    });
    bs.push_u64(u64::from(port));
    let target = core::str::from_utf8(bs.as_slice()).unwrap_or("landlock:net");
    linux_witness_record(
        services,
        WITNESS_KIND_POLICY_DENY,
        WITNESS_DECISION_DENY,
        LINUX_EACCES as u8,
        target,
    )?;
    Err(-LINUX_EACCES)
}

fn make_dirent(ino: u32, file_type: u8, name: &[u8]) -> Ext4DirEntry {
    let mut nm = [0u8; 64];
    let n = name.len().min(64);
    nm[..n].copy_from_slice(&name[..n]);
    Ext4DirEntry {
        ino,
        file_type,
        name: nm,
        name_len: n as u8,
    }
}

type VirtualDirItem<'a> = (&'a [u8], u32, u8);

#[inline(never)]
fn linux_virtual_dir(
    norm: &str,
    budget: &mut AllocBudget,
) -> Result<Option<(Ext4Stat, Vec<Ext4DirEntry>)>, i64> {
    let (ino, items): (u32, &[VirtualDirItem<'_>]) = match norm {
        "" => (
            1,
            &[
                (b".", 1, EXT4_FT_DIR),
                (b"..", 1, EXT4_FT_DIR),
                (b"data", EXT4_ROOT_INO, EXT4_FT_DIR),
                (b"dev", 3, EXT4_FT_DIR),
                (b"etc", 5, EXT4_FT_DIR),
                (b"proc", 7, EXT4_FT_DIR),
            ],
        ),
        "dev" => (
            3,
            &[
                (b".", 3, EXT4_FT_DIR),
                (b"..", 1, EXT4_FT_DIR),
                (b"null", 4, 3),
                (b"mcp", 16, LINUX_DT_CHR),
            ],
        ),
        "etc" => (
            5,
            &[
                (b".", 5, EXT4_FT_DIR),
                (b"..", 1, EXT4_FT_DIR),
                (b"os-release", 6, EXT4_FT_REG_FILE),
            ],
        ),
        "proc" => (
            7,
            &[
                (b".", 7, EXT4_FT_DIR),
                (b"..", 1, EXT4_FT_DIR),
                (b"self", 8, EXT4_FT_DIR),
            ],
        ),
        "proc/self" => (
            8,
            &[
                (b".", 8, EXT4_FT_DIR),
                (b"..", 7, EXT4_FT_DIR),
                (b"status", 9, EXT4_FT_REG_FILE),
                (b"witness", 10, EXT4_FT_REG_FILE),
                (b"warden", 11, EXT4_FT_REG_FILE),
                (b"labels", 12, EXT4_FT_REG_FILE),
                (b"atlas", 13, EXT4_FT_REG_FILE),
                (b"mcp", 14, EXT4_FT_REG_FILE),
                (b"session", 15, EXT4_FT_REG_FILE),
            ],
        ),
        _ => return Ok(None),
    };
    budget.charge().map_err(|_| -LINUX_ENOMEM)?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(items.len())
        .map_err(|_| -LINUX_ENOMEM)?;
    for &(nm, entry_ino, ftype) in items {
        entries.push(make_dirent(entry_ino, ftype, nm));
    }
    let stat = Ext4Stat {
        ino,
        mode: 0x41ED,
        nlink: 2,
        size: 4096,
        blocks_512: 8,
    };
    Ok(Some((stat, entries)))
}

#[inline(never)]
fn linux_build_status(pid: u64, budget: &mut AllocBudget) -> Result<Vec<u8>, i64> {
    let Some(mut tmp) = alloc_zeroed_buf(160, budget) else {
        return Err(-LINUX_ENOMEM);
    };
    let mut bs = BoundedSlice::new(&mut tmp);
    bs.push_bytes(b"Name:\tinit\nPid:\t");
    bs.push_u64(pid);
    bs.push_bytes(b"\nPPid:\t1\nUid:\t1000\nGid:\t1000\nPersonality:\tlinux\n");
    let used = bs.as_slice().len();
    tmp.truncate(used);
    Ok(tmp)
}

#[inline(never)]
fn linux_encode_stat(
    enter: &mut LoadedEntry<'_>,
    isa: TargetIsa,
    stat_va: u64,
    st: Ext4Stat,
) -> Result<i64, &'static str> {
    let mut buf = [0u8; linux_abi::x86_64::layout::stat::STRIDE];
    let len = match isa {
        TargetIsa::X86_64 => {
            use linux_abi::x86_64::layout::stat as lay;
            buf[0..8].copy_from_slice(&1u64.to_le_bytes());
            buf[8..16].copy_from_slice(&u64::from(st.ino).to_le_bytes());
            buf[lay::ST_NLINK_OFFSET..lay::ST_NLINK_OFFSET + 8]
                .copy_from_slice(&u64::from(st.nlink).to_le_bytes());
            buf[lay::ST_MODE_OFFSET..lay::ST_MODE_OFFSET + 4]
                .copy_from_slice(&u32::from(st.mode).to_le_bytes());
            buf[lay::ST_UID_OFFSET..lay::ST_UID_OFFSET + 4].copy_from_slice(&1000u32.to_le_bytes());
            buf[lay::ST_GID_OFFSET..lay::ST_GID_OFFSET + 4].copy_from_slice(&1000u32.to_le_bytes());
            buf[lay::ST_SIZE_OFFSET..lay::ST_SIZE_OFFSET + 8]
                .copy_from_slice(&i64::from(st.size).to_le_bytes());
            buf[56..64].copy_from_slice(&4096i64.to_le_bytes());
            buf[64..72].copy_from_slice(&i64::from(st.blocks_512).to_le_bytes());
            lay::STRIDE
        }
        TargetIsa::Aarch64 => {
            use linux_abi::aarch64::layout::stat as lay;
            buf[0..8].copy_from_slice(&1u64.to_le_bytes());
            buf[8..16].copy_from_slice(&u64::from(st.ino).to_le_bytes());
            buf[lay::ST_MODE_OFFSET..lay::ST_MODE_OFFSET + 4]
                .copy_from_slice(&u32::from(st.mode).to_le_bytes());
            buf[lay::ST_NLINK_OFFSET..lay::ST_NLINK_OFFSET + 4]
                .copy_from_slice(&u32::from(st.nlink).to_le_bytes());
            buf[lay::ST_UID_OFFSET..lay::ST_UID_OFFSET + 4].copy_from_slice(&1000u32.to_le_bytes());
            buf[lay::ST_GID_OFFSET..lay::ST_GID_OFFSET + 4].copy_from_slice(&1000u32.to_le_bytes());
            buf[lay::ST_SIZE_OFFSET..lay::ST_SIZE_OFFSET + 8]
                .copy_from_slice(&i64::from(st.size).to_le_bytes());
            buf[56..60].copy_from_slice(&4096i32.to_le_bytes());
            buf[64..72].copy_from_slice(&i64::from(st.blocks_512).to_le_bytes());
            lay::STRIDE
        }
    };
    match linux_write_user(enter, stat_va, &buf[..len])? {
        Ok(()) => Ok(0),
        Err(errno) => Ok(errno),
    }
}

#[inline(never)]
fn linux_stat_of_fd(proc: &LinuxProcState, fd: u64) -> Result<Ext4Stat, i64> {
    let idx = usize::try_from(fd).map_err(|_| -LINUX_EBADF)?;
    let entry = proc
        .fds
        .get(idx)
        .and_then(Option::as_ref)
        .ok_or(-LINUX_EBADF)?;
    Ok(match entry {
        LinuxFd::DevNull => Ext4Stat {
            ino: 4,
            mode: 0x21B6,
            nlink: 1,
            size: 0,
            blocks_512: 0,
        },
        LinuxFd::ConsoleIn | LinuxFd::Console => Ext4Stat {
            ino: 2,
            mode: 0x2190,
            nlink: 1,
            size: 0,
            blocks_512: 0,
        },
        LinuxFd::StaticFile { data, .. } => Ext4Stat {
            ino: 6,
            mode: 0x8124,
            nlink: 1,
            size: data.len() as u32,
            blocks_512: data.len().div_ceil(SECTOR) as u32,
        },
        LinuxFd::Dir { stat, .. } => *stat,
        LinuxFd::Ext4File { ino, buf, .. } => Ext4Stat {
            ino: if *ino != 0 { *ino } else { 12 },
            mode: 0x81A4,
            nlink: 1,
            size: buf.len() as u32,
            blocks_512: (buf.len().div_ceil(EXT4_BLOCK_BYTES) * 8) as u32,
        },
        LinuxFd::PipeRead(p) | LinuxFd::PipeWrite(p) => Ext4Stat {
            ino: 100 + *p as u32,
            mode: 0x1180,
            nlink: 1,
            size: 0,
            blocks_512: 0,
        },
        LinuxFd::LandlockRuleset(s) => Ext4Stat {
            ino: 300 + *s as u32,
            mode: 0x8180,
            nlink: 1,
            size: 0,
            blocks_512: 0,
        },
        LinuxFd::EventFd { .. } | LinuxFd::TimerFd { .. } | LinuxFd::Epoll(_) => Ext4Stat {
            ino: 310,
            mode: 0x8180,
            nlink: 1,
            size: 0,
            blocks_512: 0,
        },
        LinuxFd::McpDevice { reply_buf, .. } => Ext4Stat {
            ino: 16,
            mode: 0x21B6,
            nlink: 1,
            size: reply_buf.len() as u32,
            blocks_512: 0,
        },
        LinuxFd::TcpSocket { .. }
        | LinuxFd::TcpServerConn { .. }
        | LinuxFd::UdpSocket { .. }
        | LinuxFd::UnixSocket { .. } => Ext4Stat {
            ino: 200,
            mode: 0xC180,
            nlink: 1,
            size: 0,
            blocks_512: 0,
        },
    })
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_resolve_stat<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    norm: &str,
    budget: &mut AllocBudget,
) -> Result<Ext4Stat, i64> {
    if matches!(norm, "" | "dev" | "etc" | "proc" | "proc/self") {
        let ino = match norm {
            "" => 1,
            "dev" => 3,
            "etc" => 5,
            "proc" => 7,
            _ => 8,
        };
        return Ok(Ext4Stat {
            ino,
            mode: 0x41ED,
            nlink: 2,
            size: 4096,
            blocks_512: 8,
        });
    }
    if norm == "dev/null" {
        return Ok(Ext4Stat {
            ino: 4,
            mode: 0x21B6,
            nlink: 1,
            size: 0,
            blocks_512: 0,
        });
    }
    if norm == "dev/mcp" {
        return Ok(Ext4Stat {
            ino: 16,
            mode: 0x21B6,
            nlink: 1,
            size: 0,
            blocks_512: 0,
        });
    }
    if norm == "etc/os-release" {
        let Some(bytes) = services.and_then(|s| s.os_release()) else {
            return Err(-LINUX_ENOENT);
        };
        return Ok(Ext4Stat {
            ino: 6,
            mode: 0x8124,
            nlink: 1,
            size: bytes.len() as u32,
            blocks_512: bytes.len().div_ceil(SECTOR) as u32,
        });
    }
    if norm == "proc/self/status" {
        let tmp = linux_build_status(proc.pid, budget)?;
        return Ok(Ext4Stat {
            ino: 9,
            mode: 0x8124,
            nlink: 1,
            size: tmp.len() as u32,
            blocks_512: 1,
        });
    }
    if norm == "proc/self/witness" {
        let Some(svc) = services else {
            return Err(-LINUX_ENOENT);
        };
        let Some(mut tmp) = alloc_zeroed_buf(3072, budget) else {
            return Err(-LINUX_ENOMEM);
        };
        let (_, n) = match svc.witness_read(&mut tmp) {
            Ok(pair) => pair,
            Err("no_dev") => return Err(-LINUX_ENOENT),
            Err(_) => return Err(-LINUX_EIO),
        };
        return Ok(Ext4Stat {
            ino: 10,
            mode: 0x8124,
            nlink: 1,
            size: n as u32,
            blocks_512: n.div_ceil(SECTOR) as u32,
        });
    }
    if norm == "proc/self/warden" {
        let tmp = proc.warden.format_status(proc.audit_degraded, budget)?;
        return Ok(Ext4Stat {
            ino: 11,
            mode: 0x8124,
            nlink: 1,
            size: tmp.len() as u32,
            blocks_512: tmp.len().div_ceil(SECTOR) as u32,
        });
    }
    if norm == "proc/self/labels" {
        let tmp = proc.warden.format_labels(&proc.sandbox, budget)?;
        return Ok(Ext4Stat {
            ino: 12,
            mode: 0x8124,
            nlink: 1,
            size: tmp.len() as u32,
            blocks_512: tmp.len().div_ceil(SECTOR) as u32,
        });
    }
    if norm == "proc/self/atlas" {
        let tmp = format_atlas_proc(services, budget)?;
        return Ok(Ext4Stat {
            ino: 13,
            mode: 0x8124,
            nlink: 1,
            size: tmp.len() as u32,
            blocks_512: tmp.len().div_ceil(SECTOR) as u32,
        });
    }
    if norm == "proc/self/mcp" {
        let tmp = proc.agent.format_mcp(budget)?;
        return Ok(Ext4Stat {
            ino: 14,
            mode: 0x8124,
            nlink: 1,
            size: tmp.len() as u32,
            blocks_512: tmp.len().div_ceil(SECTOR) as u32,
        });
    }
    if norm == "proc/self/session" {
        let tmp = proc.agent.format_session(budget)?;
        return Ok(Ext4Stat {
            ino: 15,
            mode: 0x8124,
            nlink: 1,
            size: tmp.len() as u32,
            blocks_512: tmp.len().div_ceil(SECTOR) as u32,
        });
    }
    if norm == "data" || norm.starts_with("data/") {
        let rel = norm.strip_prefix("data/").unwrap_or("");
        if !rel.is_empty() && !valid_ext4_relpath(rel) {
            return Err(-LINUX_ENOENT);
        }
        let Some(svc) = services else {
            return Err(-LINUX_ENOENT);
        };
        if !linux_ext4_ready(proc, svc) {
            return Err(-LINUX_ENOENT);
        }
        return svc.ext4_stat(rel).map_err(linux_map_ext4_err);
    }
    Err(-LINUX_ENOENT)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_openat<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    isa: TargetIsa,
    dirfd: u64,
    path_va: u64,
    flags: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let Some(mut path_buf) = alloc_zeroed_buf(128, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let len = match linux_read_cstr(enter, path_va, &mut path_buf)? {
        Ok(n) => n,
        Err(errno) => return Ok(errno),
    };
    let Ok(raw_path) = core::str::from_utf8(&path_buf[..len]) else {
        return Ok(-LINUX_EINVAL);
    };
    let mut norm_buf = [0u8; 128];
    let cwd_slice = &proc.cwd[..usize::from(proc.cwd_len).min(proc.cwd.len())];
    let norm_len = match linux_resolve_path(cwd_slice, dirfd, raw_path.as_bytes(), &mut norm_buf) {
        Ok(n) => n,
        Err((errno, escaped)) => {
            if escaped
                && let Err(e) = linux_witness_record(
                    services.as_deref_mut(),
                    WITNESS_KIND_POLICY_DENY,
                    WITNESS_DECISION_DENY,
                    LINUX_ENOENT as u8,
                    raw_path,
                )
            {
                return Ok(e);
            }
            return Ok(errno);
        }
    };
    let Ok(norm) = core::str::from_utf8(&norm_buf[..norm_len]) else {
        return Ok(-LINUX_EINVAL);
    };
    if let Err(errno) = linux_landlock_check_path(proc, services.as_deref_mut(), norm) {
        return Ok(errno);
    }
    let acc = flags & LINUX_O_ACCMODE;
    let readable = acc == 0 || acc == LINUX_O_RDWR;
    let writable = acc == LINUX_O_WRONLY || acc == LINUX_O_RDWR;
    let creat = (flags & LINUX_O_CREAT) != 0;
    let trunc = (flags & LINUX_O_TRUNC) != 0;
    let append = (flags & LINUX_O_APPEND) != 0;
    let o_directory = match isa {
        TargetIsa::X86_64 => linux_abi::x86_64::open::O_DIRECTORY,
        TargetIsa::Aarch64 => linux_abi::aarch64::open::O_DIRECTORY,
    };
    let want_dir = (flags & o_directory) != 0;

    if let Some((stat, entries)) = match linux_virtual_dir(norm, budget) {
        Ok(v) => v,
        Err(e) => return Ok(e),
    } {
        if writable || creat || trunc {
            return Ok(-LINUX_EISDIR);
        }
        let (path, path_len) = pack_dir_path(norm);
        return Ok(proc
            .alloc_fd(LinuxFd::Dir {
                path,
                path_len,
                entries,
                pos: 0,
                stat,
            })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "dev/null" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        return Ok(proc
            .alloc_fd(LinuxFd::DevNull)
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "dev/mcp" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        return Ok(proc
            .alloc_fd(LinuxFd::McpDevice {
                reply_buf: Vec::new(),
                reply_pos: 0,
            })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "etc/os-release" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        if writable || creat || trunc {
            return Ok(-LINUX_EROFS);
        }
        let Some(bytes) = services.and_then(|s| s.os_release()) else {
            return Ok(-LINUX_ENOENT);
        };
        let data = match linux_copy_vec(bytes, budget) {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        return Ok(proc
            .alloc_fd(LinuxFd::StaticFile { data, pos: 0 })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "proc/self/status" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        if writable || creat || trunc {
            return Ok(-LINUX_EROFS);
        }
        let tmp = match linux_build_status(proc.pid, budget) {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        return Ok(proc
            .alloc_fd(LinuxFd::StaticFile { data: tmp, pos: 0 })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "proc/self/witness" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        if writable || creat || trunc {
            return Ok(-LINUX_EROFS);
        }
        let Some(svc) = services else {
            return Ok(-LINUX_ENOENT);
        };
        let Some(mut tmp) = alloc_zeroed_buf(3072, budget) else {
            return Ok(-LINUX_ENOMEM);
        };
        let (_, n) = match svc.witness_read(&mut tmp) {
            Ok(pair) => pair,
            Err("no_dev") => return Ok(-LINUX_ENOENT),
            Err(_) => return Ok(-LINUX_EIO),
        };
        tmp.truncate(n);
        return Ok(proc
            .alloc_fd(LinuxFd::StaticFile { data: tmp, pos: 0 })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "proc/self/warden" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        if writable || creat || trunc {
            return Ok(-LINUX_EROFS);
        }
        let tmp = match proc.warden.format_status(proc.audit_degraded, budget) {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        return Ok(proc
            .alloc_fd(LinuxFd::StaticFile { data: tmp, pos: 0 })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "proc/self/labels" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        if writable || creat || trunc {
            return Ok(-LINUX_EROFS);
        }
        let tmp = match proc.warden.format_labels(&proc.sandbox, budget) {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        return Ok(proc
            .alloc_fd(LinuxFd::StaticFile { data: tmp, pos: 0 })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "proc/self/atlas" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        if writable || creat || trunc {
            return Ok(-LINUX_EROFS);
        }
        let tmp = match format_atlas_proc(services, budget) {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        return Ok(proc
            .alloc_fd(LinuxFd::StaticFile { data: tmp, pos: 0 })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "proc/self/mcp" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        if writable || creat || trunc {
            return Ok(-LINUX_EROFS);
        }
        let tmp = match proc.agent.format_mcp(budget) {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        return Ok(proc
            .alloc_fd(LinuxFd::StaticFile { data: tmp, pos: 0 })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "proc/self/session" {
        if want_dir {
            return Ok(-LINUX_ENOTDIR);
        }
        if writable || creat || trunc {
            return Ok(-LINUX_EROFS);
        }
        let tmp = match proc.agent.format_session(budget) {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        return Ok(proc
            .alloc_fd(LinuxFd::StaticFile { data: tmp, pos: 0 })
            .map_or_else(|e| e, |f| f as i64));
    }
    if norm == "data" {
        if writable || creat || trunc {
            return Ok(-LINUX_EISDIR);
        }
        let Some(svc) = services else {
            return Ok(-LINUX_ENOENT);
        };
        if !linux_ext4_ready(proc, svc) {
            return Ok(-LINUX_ENOENT);
        }
        let stat = match svc.ext4_stat("") {
            Ok(s) => s,
            Err(e) => return Ok(linux_map_ext4_err(e)),
        };
        let entries = match svc.ext4_list_dir("") {
            Ok(v) => v,
            Err(e) => return Ok(linux_map_ext4_err(e)),
        };
        let (path, path_len) = pack_dir_path("data");
        return Ok(proc
            .alloc_fd(LinuxFd::Dir {
                path,
                path_len,
                entries,
                pos: 0,
                stat,
            })
            .map_or_else(|e| e, |f| f as i64));
    }
    if let Some(rel) = norm.strip_prefix("data/") {
        if !valid_ext4_relpath(rel) || rel.len() > 64 {
            return Ok(-LINUX_ENOENT);
        }
        let Some(svc) = services else {
            return Ok(-LINUX_ENOENT);
        };
        if !linux_ext4_ready(proc, svc) {
            return Ok(-LINUX_ENOENT);
        }
        match svc.ext4_stat(rel) {
            Ok(st) if (st.mode & 0xF000) == 0x4000 => {
                if writable || creat || trunc {
                    return Ok(-LINUX_EISDIR);
                }
                let entries = match svc.ext4_list_dir(rel) {
                    Ok(v) => v,
                    Err(e) => return Ok(linux_map_ext4_err(e)),
                };
                let (path, path_len) = pack_dir_path(norm);
                return Ok(proc
                    .alloc_fd(LinuxFd::Dir {
                        path,
                        path_len,
                        entries,
                        pos: 0,
                        stat: st,
                    })
                    .map_or_else(|e| e, |f| f as i64));
            }
            Ok(st) if (st.mode & 0xF000) == 0x8000 => {
                if want_dir {
                    return Ok(-LINUX_ENOTDIR);
                }
                let (buf, pos, dirty) = if trunc && writable {
                    (Vec::new(), 0, true)
                } else if st.size == 0 {
                    (Vec::new(), 0, false)
                } else {
                    let alloc_len = (st.size as usize).min(EXT4_MAX_FILE_BYTES);
                    let Some(mut scratch) = alloc_zeroed_buf(alloc_len, budget) else {
                        return Ok(-LINUX_ENOMEM);
                    };
                    match svc.ext4_read_file(rel, &mut scratch) {
                        Ok(n) => {
                            scratch.truncate(n);
                            let pos = if append { n } else { 0 };
                            (scratch, pos, false)
                        }
                        Err(e) => return Ok(linux_map_ext4_err(e)),
                    }
                };
                let mut name_arr = [0u8; 64];
                let nb = rel.as_bytes();
                name_arr[..nb.len()].copy_from_slice(nb);
                let is_secret = proc.warden.is_secret_rel(rel);
                return Ok(proc
                    .alloc_fd(LinuxFd::Ext4File {
                        name: name_arr,
                        name_len: nb.len() as u8,
                        ino: st.ino,
                        buf,
                        pos,
                        readable,
                        writable,
                        dirty,
                        is_secret,
                    })
                    .map_or_else(|e| e, |f| f as i64));
            }
            Ok(_) => return Ok(-LINUX_EIO),
            Err("enoent") => {
                if want_dir || !(creat && writable) {
                    return Ok(-LINUX_ENOENT);
                }
                if let Some((parent, _)) = ext4_split_parent(rel)
                    && !parent.is_empty()
                {
                    match svc.ext4_stat(parent) {
                        Ok(pst) if (pst.mode & 0xF000) == 0x4000 => {}
                        Ok(_) => return Ok(-LINUX_ENOTDIR),
                        Err(e) => return Ok(linux_map_ext4_err(e)),
                    }
                }
                let mut name_arr = [0u8; 64];
                let nb = rel.as_bytes();
                name_arr[..nb.len()].copy_from_slice(nb);
                let is_secret = proc.warden.is_secret_rel(rel);
                return Ok(proc
                    .alloc_fd(LinuxFd::Ext4File {
                        name: name_arr,
                        name_len: nb.len() as u8,
                        ino: 0,
                        buf: Vec::new(),
                        pos: 0,
                        readable,
                        writable,
                        dirty: true,
                        is_secret,
                    })
                    .map_or_else(|e| e, |f| f as i64));
            }
            Err(e) => return Ok(linux_map_ext4_err(e)),
        }
    }
    // Confinement (`FOS-INV-10`, Bet B4/B5): record Witness denial, fail closed if Witness corrupt.
    if let Err(e) = linux_witness_record(
        services,
        WITNESS_KIND_POLICY_DENY,
        WITNESS_DECISION_DENY,
        LINUX_ENOENT as u8,
        raw_path,
    ) {
        return Ok(e);
    }
    Ok(-LINUX_ENOENT)
}

#[inline(never)]
fn linux_mcp_execute<I: LoadedIo>(
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    raw_cmd: &[u8],
    budget: &mut AllocBudget,
) -> Result<Vec<u8>, i64> {
    let mut cmd = raw_cmd;
    while cmd
        .last()
        .is_some_and(|&b| b == b'\n' || b == b'\r' || b == b' ')
    {
        cmd = &cmd[..cmd.len() - 1];
    }
    while cmd.first().is_some_and(|&b| b == b' ') {
        cmd = &cmd[1..];
    }
    let Some(mut out) = alloc_zeroed_buf(384, budget) else {
        return Err(-LINUX_ENOMEM);
    };
    let mut bs = BoundedSlice::new(&mut out);
    let mut parts = cmd.split(|&b| b == b' ').filter(|s| !s.is_empty());
    let op = parts.next().unwrap_or(b"");

    match op {
        b"discover" => match proc
            .agent
            .gateway
            .discover_core_tools(proc.agent.active_session_id, budget)
        {
            Ok(tools) => {
                bs.push_bytes(b"OK discover=");
                for (i, &tid) in tools.as_slice().iter().enumerate() {
                    if i > 0 {
                        bs.push_bytes(b",");
                    }
                    bs.push_u64(u64::from(tid));
                }
                bs.push_bytes(b"\n");
            }
            Err(_) => bs.push_bytes(b"ERR discover_failed\n"),
        },
        b"search" => {
            let tag = parts
                .next()
                .and_then(parse_u64_ascii)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            match proc
                .agent
                .gateway
                .search_catalogue(proc.agent.active_session_id, tag, budget)
            {
                Ok(tools) => {
                    bs.push_bytes(b"OK search=");
                    for (i, &tid) in tools.as_slice().iter().enumerate() {
                        if i > 0 {
                            bs.push_bytes(b",");
                        }
                        bs.push_u64(u64::from(tid));
                    }
                    bs.push_bytes(b"\n");
                }
                Err(_) => bs.push_bytes(b"ERR search_failed\n"),
            }
        }
        b"badcall" => {
            let resp = proc.agent.gateway.invoke_mcp(
                proc.agent.active_session_id,
                McpCallRequest {
                    framing_valid: false,
                    params_well_typed: true,
                    tool_id: 101,
                    arg_value: 1,
                },
            );
            match resp {
                McpResponse::ProtocolError(ProtocolErrorCode::ParseError) => {
                    bs.push_bytes(b"ERR protocol=ParseError\n");
                }
                _ => bs.push_bytes(b"ERR protocol=Other\n"),
            }
        }
        b"call" => {
            let tool_id = parts
                .next()
                .and_then(parse_u64_ascii)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let arg_value = parts.next().and_then(parse_u64_ascii).unwrap_or(0);
            let resp = proc.agent.gateway.invoke_mcp(
                proc.agent.active_session_id,
                McpCallRequest {
                    framing_valid: true,
                    params_well_typed: true,
                    tool_id,
                    arg_value,
                },
            );
            proc.agent.tick = proc.agent.tick.saturating_add(1);
            let tick = proc.agent.tick;
            match resp {
                McpResponse::ToolResult {
                    is_error: false,
                    envelope,
                } => {
                    let _ = proc.agent.sessions.append_journal_event(
                        proc.agent.active_session_id,
                        tick,
                        JournalEventKind::ToolCall,
                        envelope.method_id,
                        None,
                        false,
                        budget,
                    );
                    let mut tbuf = [0u8; 24];
                    let mut tbs = BoundedSlice::new(&mut tbuf);
                    tbs.push_bytes(b"mcp:");
                    tbs.push_u64(u64::from(tool_id));
                    tbs.push_bytes(b":");
                    tbs.push_u64(u64::from(envelope.method_id));
                    let target = core::str::from_utf8(tbs.as_slice()).unwrap_or("mcp");
                    linux_witness_record(
                        services.as_deref_mut(),
                        WITNESS_KIND_MCP_CALL,
                        WITNESS_DECISION_ALLOW,
                        0,
                        target,
                    )?;
                    bs.push_bytes(b"OK tool=");
                    bs.push_u64(u64::from(tool_id));
                    bs.push_bytes(b" method=");
                    bs.push_u64(u64::from(envelope.method_id));
                    bs.push_bytes(b" principal=");
                    bs.push_u64(envelope.principal_id);
                    bs.push_bytes(b" digest=");
                    push_hex8(&mut bs, &envelope.result_digest.to_be_bytes());
                    bs.push_bytes(b"\n");
                }
                McpResponse::ToolResult {
                    is_error: true,
                    envelope,
                } => {
                    let _ = proc.agent.sessions.append_journal_event(
                        proc.agent.active_session_id,
                        tick,
                        JournalEventKind::EffectDenied,
                        u32::from(envelope.teaching_hint_id),
                        None,
                        false,
                        budget,
                    );
                    let mut tbuf = [0u8; 24];
                    let mut tbs = BoundedSlice::new(&mut tbuf);
                    tbs.push_bytes(b"mcp_deny:");
                    tbs.push_u64(u64::from(tool_id));
                    let target = core::str::from_utf8(tbs.as_slice()).unwrap_or("mcp_deny");
                    linux_witness_record(
                        services.as_deref_mut(),
                        WITNESS_KIND_POLICY_DENY,
                        WITNESS_DECISION_DENY,
                        LINUX_EACCES as u8,
                        target,
                    )?;
                    bs.push_bytes(b"ERR tool_denied method=");
                    bs.push_u64(u64::from(envelope.method_id));
                    bs.push_bytes(b" code=");
                    bs.push_bytes(match envelope.error_code {
                        NativeErrorCode::PermissionDenied => b"PermissionDenied",
                        NativeErrorCode::SessionClosed => b"SessionClosed",
                        NativeErrorCode::UnknownMethod => b"UnknownMethod",
                        NativeErrorCode::None => b"None",
                    });
                    bs.push_bytes(b" hint=");
                    bs.push_u64(u64::from(envelope.teaching_hint_id));
                    bs.push_bytes(b"\n");
                }
                McpResponse::ProtocolError(pe) => {
                    bs.push_bytes(b"ERR protocol=");
                    bs.push_bytes(match pe {
                        ProtocolErrorCode::ParseError => b"ParseError",
                        ProtocolErrorCode::InvalidRequest => b"InvalidRequest",
                        ProtocolErrorCode::MethodNotFound => b"MethodNotFound",
                        ProtocolErrorCode::InvalidParams => b"InvalidParams",
                    });
                    bs.push_bytes(b"\n");
                }
            }
        }
        b"revoke" => {
            let mask = parts.next().and_then(parse_u64_ascii).unwrap_or(0);
            match proc
                .agent
                .gateway
                .revoke_channel_grant(proc.agent.active_session_id, mask)
            {
                Ok(remaining) => {
                    linux_witness_record(
                        services.as_deref_mut(),
                        WITNESS_KIND_MCP_CALL,
                        WITNESS_DECISION_ALLOW,
                        0,
                        "mcp_revoke",
                    )?;
                    bs.push_bytes(b"OK caps=");
                    bs.push_u64(remaining);
                    bs.push_bytes(b"\n");
                }
                Err(_) => bs.push_bytes(b"ERR revoke_failed\n"),
            }
        }
        b"explain" => {
            let clearance = parts
                .next()
                .and_then(parse_u64_ascii)
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(0);
            match (
                proc.agent.sessions.explain_session(
                    proc.agent.active_session_id,
                    clearance,
                    budget,
                ),
                proc.agent
                    .sessions
                    .replay_session(proc.agent.active_session_id, clearance, budget),
            ) {
                (Ok(ex), Ok(views)) => {
                    let mut exposed_bytes = 0usize;
                    for v in views.as_slice() {
                        exposed_bytes = exposed_bytes.saturating_add(v.prompt_bytes_exposed);
                    }
                    bs.push_bytes(b"OK session=");
                    bs.push_u64(ex.session_id);
                    bs.push_bytes(b" events=");
                    bs.push_u64(ex.total_events as u64);
                    bs.push_bytes(b" withheld=");
                    bs.push_u64(ex.withheld_prompt_count as u64);
                    bs.push_bytes(b" exposed=");
                    bs.push_u64(exposed_bytes as u64);
                    bs.push_bytes(b" last_denial=");
                    bs.push_u64(u64::from(ex.last_denial_reason.unwrap_or(0)));
                    bs.push_bytes(b"\n");
                }
                _ => bs.push_bytes(b"ERR explain_failed\n"),
            }
        }
        b"handoff" => {
            let unresolved = parts.next().and_then(parse_u64_ascii).unwrap_or(0);
            let req_budget = parts.next().and_then(parse_u64_ascii).unwrap_or(0);
            let old_sid = proc.agent.active_session_id;
            let old_hid = proc.agent.active_handle_id;
            if proc
                .agent
                .sessions
                .set_unresolved_reservation(old_sid, unresolved)
                .is_err()
            {
                bs.push_bytes(b"ERR budget_overcommitted\n");
            } else {
                match proc
                    .agent
                    .sessions
                    .handoff_session(old_sid, req_budget, budget)
                {
                    Ok(succ) => {
                        let old_handle_denied = proc
                            .agent
                            .sessions
                            .access_zone_handle(succ.session_id, old_hid)
                            == Err(SessionError::HandleIsolationDenied);
                        let new_hid = proc
                            .agent
                            .sessions
                            .mint_zone_handle(succ.session_id, budget)
                            .unwrap_or(0);
                        let _ = proc.agent.gateway.close_session(old_sid);
                        let _ = proc.agent.gateway.open_session(
                            succ.session_id,
                            succ.principal_id,
                            CAP_ATLAS_QUERY | CAP_SESSION_READ,
                            budget,
                        );
                        proc.agent.tick = proc.agent.tick.saturating_add(1);
                        let _ = proc.agent.sessions.append_journal_event(
                            succ.session_id,
                            proc.agent.tick,
                            JournalEventKind::Handoff,
                            0,
                            None,
                            false,
                            budget,
                        );
                        let _ = proc.agent.sessions.append_journal_event(
                            succ.session_id,
                            proc.agent.tick + 1,
                            JournalEventKind::PromptRef,
                            0,
                            Some(proc.agent.secret_prompt_id),
                            false,
                            budget,
                        );
                        proc.agent.tick = proc.agent.tick.saturating_add(1);
                        proc.agent.active_session_id = succ.session_id;
                        proc.agent.active_principal_id = succ.principal_id;
                        proc.agent.active_exec_zone_id = succ.exec_zone_id;
                        proc.agent.active_handle_id = new_hid;
                        linux_witness_record(
                            services.as_deref_mut(),
                            WITNESS_KIND_MCP_CALL,
                            WITNESS_DECISION_ALLOW,
                            0,
                            "session_handoff",
                        )?;
                        bs.push_bytes(b"OK handoff old=");
                        bs.push_u64(old_sid);
                        bs.push_bytes(b" new=");
                        bs.push_u64(succ.session_id);
                        bs.push_bytes(b" principal=");
                        bs.push_u64(succ.principal_id);
                        bs.push_bytes(b" zone=");
                        bs.push_u64(succ.exec_zone_id);
                        bs.push_bytes(b" budget=");
                        bs.push_u64(succ.total_budget_units);
                        bs.push_bytes(b" old_handle_denied=");
                        bs.push_u64(u64::from(old_handle_denied));
                        bs.push_bytes(b"\n");
                    }
                    Err(SessionError::BudgetOvercommitted) => {
                        bs.push_bytes(b"ERR budget_overcommitted\n");
                    }
                    Err(_) => bs.push_bytes(b"ERR handoff_failed\n"),
                }
            }
        }
        b"atlas_query" => {
            let zone = parts
                .next()
                .and_then(parse_u64_ascii)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(1);
            let max_label = parts
                .next()
                .and_then(parse_u64_ascii)
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(0);
            let as_of = parts.next().and_then(parse_u64_ascii);
            let (atlas, replay_match, _cnt) =
                atlas_rebuild_from_witness(services.as_deref_mut(), budget)?;
            match atlas.execute_scoped_query(
                StatementKind::Select,
                CallerScope {
                    allowed_zone: zone,
                    max_label,
                    budget_rows: 64,
                },
                None,
                as_of,
                budget,
            ) {
                Ok(res) => {
                    let mut tbuf = [0u8; 24];
                    let mut tbs = BoundedSlice::new(&mut tbuf);
                    tbs.push_bytes(b"atlas:z");
                    tbs.push_u64(u64::from(zone));
                    tbs.push_bytes(b":l");
                    tbs.push_u64(u64::from(max_label));
                    let target = core::str::from_utf8(tbs.as_slice()).unwrap_or("atlas");
                    linux_witness_record(
                        services.as_deref_mut(),
                        WITNESS_KIND_ATLAS_QUERY,
                        WITNESS_DECISION_ALLOW,
                        0,
                        target,
                    )?;
                    bs.push_bytes(b"OK atlas seq=");
                    bs.push_u64(atlas.applied_seq());
                    bs.push_bytes(b" cut=");
                    bs.push_u64(res.cut_seq);
                    bs.push_bytes(b" visible=");
                    bs.push_u64(res.visible_count as u64);
                    bs.push_bytes(b" scanned=");
                    bs.push_u64(res.scanned_cost as u64);
                    bs.push_bytes(b" digest=");
                    push_hex8(&mut bs, &atlas.canonical_digest().to_be_bytes());
                    bs.push_bytes(b" replay=");
                    bs.push_u64(u64::from(replay_match));
                    bs.push_bytes(b"\n");
                }
                Err(_) => bs.push_bytes(b"ERR atlas_query_failed\n"),
            }
        }
        b"atlas_mutate" => {
            let (atlas, _, _) = atlas_rebuild_from_witness(services, budget)?;
            match atlas.execute_scoped_query(
                StatementKind::Insert,
                CallerScope {
                    allowed_zone: 1,
                    max_label: 2,
                    budget_rows: 64,
                },
                None,
                None,
                budget,
            ) {
                Err(AtlasError::NonSelectStatementRefused) => {
                    bs.push_bytes(b"ERR atlas_non_select_refused\n");
                }
                _ => bs.push_bytes(b"ERR atlas_unexpected\n"),
            }
        }
        _ => bs.push_bytes(b"ERR unknown_cmd\n"),
    }
    let used = bs.as_slice().len();
    out.truncate(used);
    Ok(out)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_read_fd<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    fd: u64,
    buf_va: u64,
    count: u64,
    explicit_off: Option<i64>,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let want = usize::try_from(count)
        .unwrap_or(EXT4_MAX_FILE_BYTES)
        .min(EXT4_MAX_FILE_BYTES);
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS && proc.fds[i].is_some() => i,
        _ => return Ok(-LINUX_EBADF),
    };
    let read_pipe_idx = match proc.fds[idx] {
        Some(LinuxFd::PipeRead(p_idx)) => Some(p_idx),
        Some(LinuxFd::UnixSocket { rx_pipe, .. }) => Some(rx_pipe),
        _ => None,
    };
    if let Some(p_idx) = read_pipe_idx {
        if explicit_off.is_some() {
            return Ok(-LINUX_ESPIPE);
        }
        let Some(pipe) = proc.pipes.get_mut(p_idx).and_then(Option::as_mut) else {
            return Ok(-LINUX_EBADF);
        };
        if pipe.pos < pipe.buf.len() {
            let take = want.min(pipe.buf.len() - pipe.pos);
            if take == 0 {
                return Ok(0);
            }
            if let Err(errno) =
                linux_write_user(enter, buf_va, &pipe.buf[pipe.pos..pipe.pos + take])?
            {
                return Ok(errno);
            }
            pipe.pos += take;
            if pipe.pos >= pipe.buf.len() {
                pipe.buf = Vec::new();
                pipe.pos = 0;
            }
            return Ok(take as i64);
        }
        return Ok(if pipe.writers == 0 { 0 } else { -LINUX_EAGAIN });
    }
    let clock_now = proc.clock_ticks;
    let warden = &mut proc.warden;
    let Some(entry) = proc.fds[idx].as_mut() else {
        return Ok(-LINUX_EBADF);
    };
    match entry {
        LinuxFd::DevNull | LinuxFd::Console => Ok(0),
        LinuxFd::ConsoleIn => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if want == 0 {
                return Ok(0);
            }
            let Some(svc) = services else {
                return Ok(0);
            };
            let take = want.min(CONSOLE_LINE);
            let Some(mut tmp) = alloc_zeroed_buf(take, budget) else {
                return Ok(-LINUX_ENOMEM);
            };
            match svc.console_read(&mut tmp) {
                Ok(0) | Err("no_dev") => Ok(0),
                Ok(n) => {
                    let got = n.min(take);
                    if let Err(errno) = linux_write_user(enter, buf_va, &tmp[..got])? {
                        return Ok(errno);
                    }
                    Ok(got as i64)
                }
                Err(_) => Ok(-LINUX_EIO),
            }
        }
        LinuxFd::Dir { .. } => Ok(-LINUX_EISDIR),
        LinuxFd::PipeWrite(_)
        | LinuxFd::PipeRead(_)
        | LinuxFd::UnixSocket { .. }
        | LinuxFd::Epoll(_)
        | LinuxFd::LandlockRuleset(_) => Ok(-LINUX_EBADF),
        LinuxFd::EventFd {
            counter, semaphore, ..
        } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if want < 8 {
                return Ok(-LINUX_EINVAL);
            }
            if *counter == 0 {
                return Ok(-LINUX_EAGAIN);
            }
            let val = if *semaphore {
                *counter -= 1;
                1u64
            } else {
                let v = *counter;
                *counter = 0;
                v
            };
            if let Err(errno) = linux_write_user(enter, buf_va, &val.to_le_bytes())? {
                return Ok(errno);
            }
            Ok(8)
        }
        LinuxFd::TimerFd {
            armed,
            interval_ticks,
            next_expiry_tick,
            expirations,
            ..
        } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if want < 8 {
                return Ok(-LINUX_EINVAL);
            }
            if *armed && clock_now >= *next_expiry_tick {
                *expirations = expirations.saturating_add(1);
                if *interval_ticks > 0 {
                    *next_expiry_tick = clock_now.saturating_add(*interval_ticks);
                } else {
                    *armed = false;
                }
            }
            if *expirations == 0 {
                return Ok(-LINUX_EAGAIN);
            }
            let val = *expirations;
            *expirations = 0;
            if let Err(errno) = linux_write_user(enter, buf_va, &val.to_le_bytes())? {
                return Ok(errno);
            }
            Ok(8)
        }
        LinuxFd::McpDevice {
            reply_buf,
            reply_pos,
        } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if *reply_pos >= reply_buf.len() || want == 0 {
                return Ok(0);
            }
            let take = want.min(reply_buf.len() - *reply_pos);
            if let Err(errno) =
                linux_write_user(enter, buf_va, &reply_buf[*reply_pos..*reply_pos + take])?
            {
                return Ok(errno);
            }
            *reply_pos += take;
            Ok(take as i64)
        }
        LinuxFd::StaticFile { data, pos } => {
            let start = match explicit_off {
                Some(o) if o < 0 => return Ok(-LINUX_EINVAL),
                Some(o) => o as usize,
                None => *pos,
            };
            if start >= data.len() || want == 0 {
                return Ok(0);
            }
            let take = want.min(data.len() - start);
            if let Err(errno) = linux_write_user(enter, buf_va, &data[start..start + take])? {
                return Ok(errno);
            }
            if explicit_off.is_none() {
                *pos = start + take;
            }
            Ok(take as i64)
        }
        LinuxFd::Ext4File {
            buf,
            pos,
            readable,
            is_secret,
            ..
        } => {
            if !*readable {
                return Ok(-LINUX_EBADF);
            }
            let start = match explicit_off {
                Some(o) if o < 0 => return Ok(-LINUX_EINVAL),
                Some(o) => o as usize,
                None => *pos,
            };
            if start >= buf.len() || want == 0 {
                return Ok(0);
            }
            let take = want.min(buf.len() - start);
            // `DEC-61` / `NUC.14`: raise effective confidentiality BEFORE delivering secret bytes!
            if *is_secret
                && warden.record_secret_read(budget)
                && let Err(e) = linux_witness_record(
                    services,
                    WITNESS_KIND_LABEL_RAISE,
                    WITNESS_DECISION_ALLOW,
                    0,
                    "conf=secret",
                )
            {
                return Ok(e);
            }
            if let Err(errno) = linux_write_user(enter, buf_va, &buf[start..start + take])? {
                return Ok(errno);
            }
            if explicit_off.is_none() {
                *pos = start + take;
            }
            Ok(take as i64)
        }
        LinuxFd::TcpSocket {
            remote_port,
            connected,
            tx_buf,
            rx_buf,
            rx_pos,
            exchanged,
            ..
        } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if !*connected {
                return Ok(-LINUX_ENOTCONN);
            }
            let mut services = services;
            if !*exchanged {
                if tx_buf.is_empty() {
                    return Ok(0);
                }
                let Some(svc) = services.as_deref_mut() else {
                    return Ok(-LINUX_EIO);
                };
                let Some(mut tmp) = alloc_zeroed_buf(MAX_LOADED_IO, budget) else {
                    return Ok(-LINUX_ENOMEM);
                };
                match svc.net_tcp(*remote_port, tx_buf.as_slice(), tmp.as_mut_slice()) {
                    Ok(n) => {
                        tmp.truncate(n);
                        *rx_buf = tmp;
                        *rx_pos = 0;
                        *exchanged = true;
                    }
                    Err(_) => return Ok(-LINUX_EIO),
                }
            }
            if *rx_pos >= rx_buf.len() || want == 0 {
                return Ok(0);
            }
            let take = want.min(rx_buf.len() - *rx_pos);
            if warden.record_net_read(budget)
                && let Err(e) = linux_witness_record(
                    services,
                    WITNESS_KIND_LABEL_RAISE,
                    WITNESS_DECISION_ALLOW,
                    0,
                    "taint=net_raw",
                )
            {
                return Ok(e);
            }
            if let Err(errno) = linux_write_user(enter, buf_va, &rx_buf[*rx_pos..*rx_pos + take])? {
                return Ok(errno);
            }
            *rx_pos += take;
            Ok(take as i64)
        }
        LinuxFd::TcpServerConn { rx_buf, rx_pos, .. } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if *rx_pos >= rx_buf.len() || want == 0 {
                return Ok(0);
            }
            let take = want.min(rx_buf.len() - *rx_pos);
            if warden.record_net_read(budget)
                && let Err(e) = linux_witness_record(
                    services,
                    WITNESS_KIND_LABEL_RAISE,
                    WITNESS_DECISION_ALLOW,
                    0,
                    "taint=net_raw",
                )
            {
                return Ok(e);
            }
            if let Err(errno) = linux_write_user(enter, buf_va, &rx_buf[*rx_pos..*rx_pos + take])? {
                return Ok(errno);
            }
            *rx_pos += take;
            Ok(take as i64)
        }
        LinuxFd::UdpSocket { rx_buf, rx_pos, .. } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if *rx_pos >= rx_buf.len() || want == 0 {
                return Ok(0);
            }
            let take = want.min(rx_buf.len() - *rx_pos);
            if warden.record_net_read(budget)
                && let Err(e) = linux_witness_record(
                    services,
                    WITNESS_KIND_LABEL_RAISE,
                    WITNESS_DECISION_ALLOW,
                    0,
                    "taint=net_raw",
                )
            {
                return Ok(e);
            }
            if let Err(errno) = linux_write_user(enter, buf_va, &rx_buf[*rx_pos..*rx_pos + take])? {
                return Ok(errno);
            }
            *rx_pos += take;
            Ok(take as i64)
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_write_fd<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    fd: u64,
    buf_va: u64,
    count: u64,
    explicit_off: Option<i64>,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let want = usize::try_from(count)
        .unwrap_or(EXT4_MAX_FILE_BYTES)
        .min(EXT4_MAX_FILE_BYTES);
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS && proc.fds[i].is_some() => i,
        _ => return Ok(-LINUX_EBADF),
    };
    let write_pipe_idx = match proc.fds[idx] {
        Some(LinuxFd::PipeWrite(p_idx)) => Some(p_idx),
        Some(LinuxFd::UnixSocket {
            tx_pipe,
            shutdown_wr,
            ..
        }) => {
            if shutdown_wr {
                return Ok(-LINUX_EPIPE);
            }
            Some(tx_pipe)
        }
        _ => None,
    };
    if let Some(p_idx) = write_pipe_idx {
        if explicit_off.is_some() {
            return Ok(-LINUX_ESPIPE);
        }
        let Some(pipe) = proc.pipes.get_mut(p_idx).and_then(Option::as_mut) else {
            return Ok(-LINUX_EBADF);
        };
        if pipe.readers == 0 {
            return Ok(-LINUX_EPIPE);
        }
        let unread = pipe.buf.len().saturating_sub(pipe.pos);
        let avail = BOOT_PIPE_CAP.saturating_sub(unread);
        if avail == 0 {
            return Ok(-LINUX_EAGAIN);
        }
        let take = want.min(avail);
        if take == 0 {
            return Ok(0);
        }
        let Some(mut grown) = alloc_zeroed_buf(unread + take, budget) else {
            return Ok(-LINUX_ENOMEM);
        };
        if unread > 0 {
            grown[..unread].copy_from_slice(&pipe.buf[pipe.pos..pipe.pos + unread]);
        }
        if let Err(errno) = linux_read_user(enter, buf_va, &mut grown[unread..])? {
            return Ok(errno);
        }
        pipe.buf = grown;
        pipe.pos = 0;
        return Ok(take as i64);
    }
    if matches!(proc.fds[idx], Some(LinuxFd::McpDevice { .. })) {
        if explicit_off.is_some() {
            return Ok(-LINUX_ESPIPE);
        }
        let take = want.min(256);
        if take == 0 {
            return Ok(0);
        }
        let Some(mut cmd_buf) = alloc_zeroed_buf(take, budget) else {
            return Ok(-LINUX_ENOMEM);
        };
        if let Err(errno) = linux_read_user(enter, buf_va, &mut cmd_buf)? {
            return Ok(errno);
        }
        let reply = match linux_mcp_execute(proc, services, &cmd_buf, budget) {
            Ok(v) => v,
            Err(e) => return Ok(e),
        };
        if let Some(LinuxFd::McpDevice {
            reply_buf,
            reply_pos,
        }) = proc.fds[idx].as_mut()
        {
            *reply_buf = reply;
            *reply_pos = 0;
        }
        return Ok(take as i64);
    }
    let Some(entry) = proc.fds[idx].as_mut() else {
        return Ok(-LINUX_EBADF);
    };
    match entry {
        LinuxFd::DevNull => {
            let probe = want.min(MAX_LOADED_IO);
            if probe > 0 {
                let Some(mut tmp) = alloc_zeroed_buf(probe, budget) else {
                    return Ok(-LINUX_ENOMEM);
                };
                if let Err(errno) = linux_read_user(enter, buf_va, &mut tmp)? {
                    return Ok(errno);
                }
            }
            Ok(want as i64)
        }
        LinuxFd::Console => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if want == 0 {
                return Ok(0);
            }
            let take = want.min(CONSOLE_LINE);
            let Some(mut tmp) = alloc_zeroed_buf(take, budget) else {
                return Ok(-LINUX_ENOMEM);
            };
            if let Err(errno) = linux_read_user(enter, buf_va, &mut tmp)? {
                return Ok(errno);
            }
            let Some(svc) = services else {
                return Ok(-LINUX_EIO);
            };
            match svc.console_write(&tmp) {
                Ok(_) => Ok(take as i64),
                Err("bad_arg") => Ok(-LINUX_EINVAL),
                Err(_) => Ok(-LINUX_EIO),
            }
        }
        LinuxFd::EventFd { counter, .. } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if want < 8 {
                return Ok(-LINUX_EINVAL);
            }
            let mut raw = [0u8; 8];
            if let Err(errno) = linux_read_user(enter, buf_va, &mut raw)? {
                return Ok(errno);
            }
            let add = u64::from_le_bytes(raw);
            if add == u64::MAX {
                return Ok(-LINUX_EINVAL);
            }
            let Some(next) = counter.checked_add(add) else {
                return Ok(-LINUX_EAGAIN);
            };
            if next == u64::MAX {
                return Ok(-LINUX_EAGAIN);
            }
            *counter = next;
            Ok(8)
        }
        LinuxFd::ConsoleIn
        | LinuxFd::StaticFile { .. }
        | LinuxFd::Dir { .. }
        | LinuxFd::PipeRead(_)
        | LinuxFd::PipeWrite(_)
        | LinuxFd::UnixSocket { .. }
        | LinuxFd::TimerFd { .. }
        | LinuxFd::Epoll(_)
        | LinuxFd::McpDevice { .. }
        | LinuxFd::LandlockRuleset(_) => Ok(-LINUX_EBADF),
        LinuxFd::Ext4File {
            buf,
            pos,
            writable,
            dirty,
            ..
        } => {
            if !*writable {
                return Ok(-LINUX_EBADF);
            }
            let start = match explicit_off {
                Some(o) if o < 0 => return Ok(-LINUX_EINVAL),
                Some(o) => o as usize,
                None => *pos,
            };
            let Some(end) = start.checked_add(want) else {
                return Ok(-LINUX_ENOSPC);
            };
            if end > EXT4_MAX_FILE_BYTES {
                return Ok(-LINUX_ENOSPC);
            }
            if want == 0 {
                return Ok(0);
            }
            if end > buf.len() {
                let Some(mut grown) = alloc_zeroed_buf(end, budget) else {
                    return Ok(-LINUX_ENOMEM);
                };
                grown[..buf.len()].copy_from_slice(buf.as_slice());
                if let Err(errno) = linux_read_user(enter, buf_va, &mut grown[start..end])? {
                    return Ok(errno);
                }
                *buf = grown;
            } else {
                let Some(mut tmp) = alloc_zeroed_buf(want, budget) else {
                    return Ok(-LINUX_ENOMEM);
                };
                if let Err(errno) = linux_read_user(enter, buf_va, &mut tmp)? {
                    return Ok(errno);
                }
                buf[start..end].copy_from_slice(&tmp);
            }
            *dirty = true;
            if explicit_off.is_none() {
                *pos = end;
            }
            Ok(want as i64)
        }
        LinuxFd::TcpSocket {
            connected,
            tx_buf,
            shutdown_wr,
            ..
        } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if !*connected {
                return Ok(-LINUX_ENOTCONN);
            }
            if *shutdown_wr {
                return Ok(-LINUX_EPIPE);
            }
            let avail = MAX_LOADED_IO.saturating_sub(tx_buf.len());
            if avail == 0 {
                return Ok(-LINUX_ENOSPC);
            }
            let take = want.min(avail);
            if take == 0 {
                return Ok(0);
            }
            let Some(mut tmp) = alloc_zeroed_buf(take, budget) else {
                return Ok(-LINUX_ENOMEM);
            };
            if let Err(errno) = linux_read_user(enter, buf_va, &mut tmp)? {
                return Ok(errno);
            }
            let new_len = tx_buf.len() + take;
            let Some(mut grown) = alloc_zeroed_buf(new_len, budget) else {
                return Ok(-LINUX_ENOMEM);
            };
            grown[..tx_buf.len()].copy_from_slice(tx_buf.as_slice());
            grown[tx_buf.len()..].copy_from_slice(&tmp);
            *tx_buf = grown;
            Ok(take as i64)
        }
        LinuxFd::TcpServerConn {
            tx_buf, replied, ..
        } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            if *replied {
                return Ok(-LINUX_EPIPE);
            }
            let avail = BOOT_SERVER_TX_MAX.saturating_sub(tx_buf.len());
            if avail == 0 {
                return Ok(-LINUX_ENOSPC);
            }
            let take = want.min(avail);
            if take == 0 {
                return Ok(0);
            }
            let Some(mut tmp) = alloc_zeroed_buf(take, budget) else {
                return Ok(-LINUX_ENOMEM);
            };
            if let Err(errno) = linux_read_user(enter, buf_va, &mut tmp)? {
                return Ok(errno);
            }
            let new_len = tx_buf.len() + take;
            let Some(mut grown) = alloc_zeroed_buf(new_len, budget) else {
                return Ok(-LINUX_ENOMEM);
            };
            grown[..tx_buf.len()].copy_from_slice(tx_buf.as_slice());
            grown[tx_buf.len()..].copy_from_slice(&tmp);
            *tx_buf = grown;
            Ok(take as i64)
        }
        LinuxFd::UdpSocket { .. } => {
            if explicit_off.is_some() {
                return Ok(-LINUX_ESPIPE);
            }
            linux_udp_sendto(enter, proc, services, idx, buf_va, count, 0, 0, budget)
        }
    }
}

#[inline(never)]
fn format_ipv4_port(ip: [u8; 4], port: u16, buf: &mut [u8; 24]) -> &str {
    let used = {
        let mut bs = BoundedSlice::new(buf);
        bs.push_ipv4(ip);
        bs.push_bytes(b":");
        bs.push_u64(u64::from(port));
        bs.as_slice().len()
    };
    core::str::from_utf8(&buf[..used]).unwrap_or("ipv4")
}

#[inline(never)]
fn linux_write_sockaddr_in(
    enter: &mut LoadedEntry<'_>,
    addr_va: u64,
    addrlen_va: u64,
    ip: [u8; 4],
    port: u16,
) -> Result<Result<(), i64>, &'static str> {
    if addr_va == 0 {
        return Ok(Ok(()));
    }
    let mut cap = 16usize;
    if addrlen_va != 0 {
        let mut raw_len = [0u8; 4];
        if let Err(errno) = linux_read_user(enter, addrlen_va, &mut raw_len)? {
            return Ok(Err(errno));
        }
        cap = (u32::from_le_bytes(raw_len) as usize).min(16);
    }
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&LINUX_AF_INET.to_le_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    if cap > 0
        && let Err(errno) = linux_write_user(enter, addr_va, &sa[..cap])?
    {
        return Ok(Err(errno));
    }
    if addrlen_va != 0
        && let Err(errno) = linux_write_user(enter, addrlen_va, &16u32.to_le_bytes())?
    {
        return Ok(Err(errno));
    }
    Ok(Ok(()))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_connect<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    fd: u64,
    addr_va: u64,
    addr_len: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    if addr_len < 16 {
        return Ok(-LINUX_EINVAL);
    }
    let mut sa = [0u8; 16];
    if let Err(errno) = linux_read_user(enter, addr_va, &mut sa)? {
        return Ok(errno);
    }
    if u16::from_le_bytes([sa[0], sa[1]]) != LINUX_AF_INET {
        return Ok(-LINUX_EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    if port == 0 {
        return Ok(-LINUX_EINVAL);
    }
    let ip = [sa[4], sa[5], sa[6], sa[7]];
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS && proc.fds[i].is_some() => i,
        _ => return Ok(-LINUX_EBADF),
    };
    if let Some(LinuxFd::UdpSocket {
        remote_ip,
        remote_port,
        connected,
        ..
    }) = proc.fds[idx].as_mut()
    {
        *remote_ip = ip;
        *remote_port = port;
        *connected = true;
        return Ok(0);
    }
    if let Err(errno) = linux_landlock_check_port(proc, services.as_deref_mut(), port, false) {
        return Ok(errno);
    }
    let mut target_buf = [0u8; 24];
    let target_str = format_ipv4_port(ip, port, &mut target_buf);
    // Live Bet-B4 `WardenEngine` evaluation (`FOS-INV-13`, `FOS-INV-29`):
    // unauthorized IPs, unpinned ports, or exhausted standing grants are refused
    // BEFORE touching `virtio-net` and recorded in `FOSWIT01`.
    let (permit_id, intent_id, broker_id) =
        match proc
            .warden
            .authorize_net_egress(ip, port, b"connect", proc.audit_degraded, budget)
        {
            Ok(ids) => ids,
            Err(_) => {
                if let Err(e) = linux_witness_record(
                    services.as_deref_mut(),
                    WITNESS_KIND_POLICY_DENY,
                    WITNESS_DECISION_DENY,
                    LINUX_EACCES as u8,
                    target_str,
                ) {
                    return Ok(e);
                }
                return Ok(-LINUX_EACCES);
            }
        };
    if services.as_deref().and_then(|s| s.net_info()).is_none() {
        return Ok(-LINUX_ECONNREFUSED);
    }
    let Some(LinuxFd::TcpSocket {
        remote_port,
        connected,
        listening,
        ..
    }) = proc.fds[idx].as_mut()
    else {
        return Ok(-LINUX_EINVAL);
    };
    if *connected || *listening {
        return Ok(-LINUX_EISCONN);
    }
    if let Err(e) = linux_witness_record(
        services,
        WITNESS_KIND_NET_CONNECT,
        WITNESS_DECISION_ALLOW,
        0,
        target_str,
    ) {
        return Ok(e);
    }
    proc.warden
        .commit_effect(permit_id, intent_id, broker_id, true, budget);
    *remote_port = port;
    *connected = true;
    Ok(0)
}

#[inline(never)]
fn linux_bind<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    fd: u64,
    addr_va: u64,
    addr_len: u64,
) -> Result<i64, &'static str> {
    if addr_len < 16 {
        return Ok(-LINUX_EINVAL);
    }
    let mut sa = [0u8; 16];
    if let Err(errno) = linux_read_user(enter, addr_va, &mut sa)? {
        return Ok(errno);
    }
    if u16::from_le_bytes([sa[0], sa[1]]) != LINUX_AF_INET {
        return Ok(-LINUX_EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    if port == 0 {
        return Ok(-LINUX_EINVAL);
    }
    let ip = [sa[4], sa[5], sa[6], sa[7]];
    let mut services = services;
    if let Err(errno) = linux_landlock_check_port(proc, services.as_deref_mut(), port, true) {
        return Ok(errno);
    }
    let guest_ip = services
        .as_deref()
        .and_then(|s| s.net_info())
        .map_or(LAB_IP, |(local, _)| local);
    if ip != [0, 0, 0, 0] && ip != guest_ip {
        return Ok(-LINUX_EACCES);
    }
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS && proc.fds[i].is_some() => i,
        _ => return Ok(-LINUX_EBADF),
    };
    let in_use = proc.fds.iter().enumerate().any(|(other, slot)| {
        other != idx
            && matches!(slot, Some(LinuxFd::TcpSocket { bound_port, .. }) if *bound_port == port)
    });
    if in_use {
        return Ok(-LINUX_EADDRINUSE);
    }
    let Some(LinuxFd::TcpSocket {
        connected,
        bound_port,
        ..
    }) = proc.fds[idx].as_mut()
    else {
        return Ok(-LINUX_ENOTSOCK);
    };
    if *connected {
        return Ok(-LINUX_EINVAL);
    }
    *bound_port = port;
    Ok(0)
}

#[inline(never)]
fn linux_listen(proc: &mut LinuxProcState, fd: u64) -> i64 {
    let entry = match proc.fd_mut(fd) {
        Ok(f) => f,
        Err(e) => return e,
    };
    let LinuxFd::TcpSocket {
        connected,
        bound_port,
        listening,
        ..
    } = entry
    else {
        return -LINUX_EOPNOTSUPP;
    };
    if *connected || *bound_port == 0 {
        return -LINUX_EINVAL;
    }
    *listening = true;
    0
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_accept<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    fd: u64,
    addr_va: u64,
    addrlen_va: u64,
    flags: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    if (flags & !(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK)) != 0 {
        return Ok(-LINUX_EINVAL);
    }
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS && proc.fds[i].is_some() => i,
        _ => return Ok(-LINUX_EBADF),
    };
    let (port, seq) = match proc.fds[idx].as_mut() {
        Some(LinuxFd::TcpSocket {
            bound_port,
            listening,
            accept_seq,
            ..
        }) if *listening && *bound_port != 0 => {
            *accept_seq = accept_seq.wrapping_add(1);
            (*bound_port, *accept_seq)
        }
        Some(LinuxFd::TcpSocket { .. }) => return Ok(-LINUX_EINVAL),
        _ => return Ok(-LINUX_ENOTSOCK),
    };
    let Some(svc) = services else {
        return Ok(-LINUX_EIO);
    };
    if let Err(e) = linux_witness_preflight(svc) {
        return Ok(e);
    }
    let Some(mut req_buf) = alloc_zeroed_buf(BOOT_SERVER_RX_MAX, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let (conn, req_len) = match svc.net_tcp_accept(port, seq, req_buf.as_mut_slice()) {
        Ok(pair) => pair,
        Err("no_dev") => return Ok(-LINUX_ECONNREFUSED),
        Err(_) => return Ok(-LINUX_EAGAIN),
    };
    req_buf.truncate(req_len);
    let mut tbuf = [0u8; 24];
    let mut bs = BoundedSlice::new(&mut tbuf);
    bs.push_bytes(b"accept:");
    bs.push_u64(u64::from(port));
    let target_str = core::str::from_utf8(bs.as_slice()).unwrap_or("accept");
    if let Err(e) = linux_witness_record(
        Some(svc),
        WITNESS_KIND_NET_SERVE,
        WITNESS_DECISION_ALLOW,
        0,
        target_str,
    ) {
        return Ok(e);
    }
    if let Err(errno) =
        linux_write_sockaddr_in(enter, addr_va, addrlen_va, conn.remote_ip, conn.remote_port)?
    {
        return Ok(errno);
    }
    Ok(proc
        .alloc_fd(LinuxFd::TcpServerConn {
            conn,
            rx_buf: req_buf,
            rx_pos: 0,
            tx_buf: Vec::new(),
            replied: false,
        })
        .map_or_else(|e| e, |f| f as i64))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_sendto<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    fd: u64,
    buf_va: u64,
    len: u64,
    dest_va: u64,
    dest_len: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS && proc.fds[i].is_some() => i,
        _ => return Ok(-LINUX_EBADF),
    };
    if !matches!(proc.fds[idx], Some(LinuxFd::UdpSocket { .. })) {
        if dest_va != 0 {
            return Ok(-LINUX_EISCONN);
        }
        return linux_write_fd(enter, proc, services, fd, buf_va, len, None, budget);
    }
    linux_udp_sendto(
        enter, proc, services, idx, buf_va, len, dest_va, dest_len, budget,
    )
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_udp_sendto<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    idx: usize,
    buf_va: u64,
    len: u64,
    dest_va: u64,
    dest_len: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let (ip, port) = if dest_va != 0 {
        if dest_len < 16 {
            return Ok(-LINUX_EINVAL);
        }
        let mut sa = [0u8; 16];
        if let Err(errno) = linux_read_user(enter, dest_va, &mut sa)? {
            return Ok(errno);
        }
        if u16::from_le_bytes([sa[0], sa[1]]) != LINUX_AF_INET {
            return Ok(-LINUX_EAFNOSUPPORT);
        }
        let p = u16::from_be_bytes([sa[2], sa[3]]);
        if p == 0 {
            return Ok(-LINUX_EINVAL);
        }
        ([sa[4], sa[5], sa[6], sa[7]], p)
    } else if let Some(LinuxFd::UdpSocket {
        remote_ip,
        remote_port,
        connected: true,
        ..
    }) = proc.fds[idx]
    {
        (remote_ip, remote_port)
    } else {
        return Ok(-LINUX_EDESTADDRREQ);
    };
    let take = match usize::try_from(len) {
        Ok(n) if n > 0 && n <= BOOT_UDP_MAX => n,
        _ => return Ok(-LINUX_EINVAL),
    };
    let Some(mut payload) = alloc_zeroed_buf(take, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    if let Err(errno) = linux_read_user(enter, buf_va, &mut payload)? {
        return Ok(errno);
    }
    if let Err(errno) = linux_landlock_check_port(proc, services.as_deref_mut(), port, false) {
        return Ok(errno);
    }
    let mut target_buf = [0u8; 24];
    let target_str = format_ipv4_port(ip, port, &mut target_buf);
    let (permit_id, intent_id, broker_id) = match proc.warden.authorize_net_egress(
        ip,
        port,
        payload.as_slice(),
        proc.audit_degraded,
        budget,
    ) {
        Ok(ids) => ids,
        Err(_) => {
            if let Err(e) = linux_witness_record(
                services,
                WITNESS_KIND_POLICY_DENY,
                WITNESS_DECISION_DENY,
                LINUX_EACCES as u8,
                target_str,
            ) {
                return Ok(e);
            }
            return Ok(-LINUX_EACCES);
        }
    };
    let Some(svc) = services else {
        return Ok(-LINUX_EIO);
    };
    if svc.net_info().is_none() {
        return Ok(-LINUX_ECONNREFUSED);
    }
    if let Err(e) = linux_witness_record(
        Some(svc),
        WITNESS_KIND_NET_UDP,
        WITNESS_DECISION_ALLOW,
        0,
        target_str,
    ) {
        return Ok(e);
    }
    let Some(mut reply) = alloc_zeroed_buf(BOOT_UDP_MAX, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let res = svc.net_udp(ip, port, payload.as_slice(), reply.as_mut_slice());
    let ok = res.is_ok();
    proc.warden
        .commit_effect(permit_id, intent_id, broker_id, ok, budget);
    match res {
        Ok(n) => {
            reply.truncate(n);
            if let Some(LinuxFd::UdpSocket {
                rx_buf,
                rx_pos,
                last_peer_ip,
                last_peer_port,
                ..
            }) = proc.fds[idx].as_mut()
            {
                *rx_buf = reply;
                *rx_pos = 0;
                *last_peer_ip = ip;
                *last_peer_port = port;
            }
            Ok(take as i64)
        }
        Err(_) => Ok(-LINUX_EIO),
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_recvfrom<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    fd: u64,
    buf_va: u64,
    len: u64,
    src_va: u64,
    srclen_va: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS && proc.fds[i].is_some() => i,
        _ => return Ok(-LINUX_EBADF),
    };
    let peer = match proc.fds[idx].as_ref() {
        Some(LinuxFd::UdpSocket {
            last_peer_ip,
            last_peer_port,
            ..
        }) => Some((*last_peer_ip, *last_peer_port)),
        Some(LinuxFd::TcpServerConn { conn, .. }) => Some((conn.remote_ip, conn.remote_port)),
        Some(LinuxFd::TcpSocket {
            remote_port,
            connected: true,
            ..
        }) => Some((LAB_GATEWAY, *remote_port)),
        _ => None,
    };
    let n = linux_read_fd(enter, proc, services, fd, buf_va, len, None, budget)?;
    if n >= 0
        && let Some((ip, port)) = peer
        && let Err(errno) = linux_write_sockaddr_in(enter, src_va, srclen_va, ip, port)?
    {
        return Ok(errno);
    }
    Ok(n)
}

#[inline(never)]
fn linux_getsock_or_peer_name<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &LinuxProcState,
    services: Option<&I>,
    fd: u64,
    addr_va: u64,
    addrlen_va: u64,
    peer: bool,
) -> Result<i64, &'static str> {
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS => i,
        _ => return Ok(-LINUX_EBADF),
    };
    let guest_ip = services
        .and_then(|s| s.net_info())
        .map_or(LAB_IP, |(local, _)| local);
    let pair = match proc.fds[idx].as_ref() {
        Some(LinuxFd::TcpSocket {
            bound_port,
            remote_port,
            connected,
            ..
        }) => {
            if peer {
                if !*connected {
                    return Ok(-LINUX_ENOTCONN);
                }
                (LAB_GATEWAY, *remote_port)
            } else {
                (guest_ip, *bound_port)
            }
        }
        Some(LinuxFd::TcpServerConn { conn, .. }) => {
            if peer {
                (conn.remote_ip, conn.remote_port)
            } else {
                (conn.local_ip, conn.local_port)
            }
        }
        Some(LinuxFd::UdpSocket {
            remote_ip,
            remote_port,
            connected,
            ..
        }) => {
            if peer {
                if !*connected {
                    return Ok(-LINUX_ENOTCONN);
                }
                (*remote_ip, *remote_port)
            } else {
                (guest_ip, 0)
            }
        }
        Some(_) => return Ok(-LINUX_ENOTSOCK),
        None => return Ok(-LINUX_EBADF),
    };
    match linux_write_sockaddr_in(enter, addr_va, addrlen_va, pair.0, pair.1)? {
        Ok(()) => Ok(0),
        Err(errno) => Ok(errno),
    }
}

#[inline(never)]
fn linux_flush_server_reply<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    idx: usize,
) -> i64 {
    let Some(LinuxFd::TcpServerConn {
        conn,
        tx_buf,
        replied,
        ..
    }) = proc.fds.get_mut(idx).and_then(Option::as_mut)
    else {
        return 0;
    };
    if *replied {
        return 0;
    }
    *replied = true;
    let Some(svc) = services else {
        return -LINUX_EIO;
    };
    match svc.net_tcp_reply(*conn, tx_buf.as_slice()) {
        Ok(_) => 0,
        Err(_) => -LINUX_EIO,
    }
}

#[inline(never)]
fn linux_uname(
    enter: &mut LoadedEntry<'_>,
    isa: TargetIsa,
    buf_va: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let Some(mut uts) = alloc_zeroed_buf(6 * 65, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let put = |uts: &mut [u8], field: usize, text: &[u8]| {
        let base = field * 65;
        let n = text.len().min(64);
        uts[base..base + n].copy_from_slice(&text[..n]);
    };
    put(&mut uts, 0, b"Linux");
    put(&mut uts, 1, b"frankenos-zone");
    put(&mut uts, 2, b"6.12.0-frankenos");
    put(&mut uts, 3, b"#1 FrankenOS Graft");
    put(
        &mut uts,
        4,
        match isa {
            TargetIsa::X86_64 => b"x86_64",
            TargetIsa::Aarch64 => b"aarch64",
        },
    );
    put(&mut uts, 5, b"(none)");
    match linux_write_user(enter, buf_va, &uts)? {
        Ok(()) => Ok(0),
        Err(errno) => Ok(errno),
    }
}

#[inline(never)]
fn linux_fsync<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    fd: u64,
    budget: &mut AllocBudget,
) -> i64 {
    let idx = match usize::try_from(fd) {
        Ok(i) if i < BOOT_MAX_FDS => i,
        _ => return -LINUX_EBADF,
    };
    let LinuxProcState {
        fds,
        warden,
        audit_degraded,
        ..
    } = proc;
    let Some(entry) = fds.get_mut(idx).and_then(Option::as_mut) else {
        return -LINUX_EBADF;
    };
    match entry {
        LinuxFd::Ext4File {
            name,
            name_len,
            ino,
            buf,
            dirty,
            ..
        } => {
            if !*dirty {
                return 0;
            }
            let Ok(name_str) = core::str::from_utf8(&name[..usize::from(*name_len)]) else {
                return -LINUX_EINVAL;
            };
            let Some(svc) = services else {
                return -LINUX_EIO;
            };
            if let Err(e) = linux_witness_preflight(svc) {
                return e;
            }
            let (permit_id, intent_id, broker_id) = match warden.authorize_fs_promote(
                *ino,
                name_str,
                buf.as_slice(),
                *audit_degraded,
                budget,
            ) {
                Ok(ids) => ids,
                Err(_) => {
                    if let Err(e) = linux_witness_record(
                        Some(svc),
                        WITNESS_KIND_POLICY_DENY,
                        WITNESS_DECISION_DENY,
                        LINUX_EACCES as u8,
                        name_str,
                    ) {
                        return e;
                    }
                    return -LINUX_EACCES;
                }
            };
            match svc.ext4_write_sync_file(name_str, buf.as_slice()) {
                Ok(()) => {
                    *dirty = false;
                    if *ino == 0
                        && let Ok(st) = svc.ext4_stat(name_str)
                    {
                        *ino = st.ino;
                    }
                    if let Err(e) = linux_witness_record(
                        Some(svc),
                        WITNESS_KIND_EXT4_FSYNC,
                        WITNESS_DECISION_ALLOW,
                        0,
                        name_str,
                    ) {
                        return e;
                    }
                    warden.commit_effect(permit_id, intent_id, broker_id, true, budget);
                    0
                }
                Err(e) => linux_map_ext4_err(e),
            }
        }
        LinuxFd::StaticFile { .. } | LinuxFd::Dir { .. } => 0,
        _ => -LINUX_EINVAL,
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_newfstatat<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    isa: TargetIsa,
    dirfd: u64,
    path_va: u64,
    stat_va: u64,
    flags: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let Some(mut path_buf) = alloc_zeroed_buf(128, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let len = match linux_read_cstr(enter, path_va, &mut path_buf)? {
        Ok(n) => n,
        Err(errno) => return Ok(errno),
    };
    if len == 0 && (flags & LINUX_AT_EMPTY_PATH) != 0 {
        let st = match linux_stat_of_fd(proc, dirfd) {
            Ok(s) => s,
            Err(e) => return Ok(e),
        };
        return linux_encode_stat(enter, isa, stat_va, st);
    }
    let Ok(raw_path) = core::str::from_utf8(&path_buf[..len]) else {
        return Ok(-LINUX_EINVAL);
    };
    let mut norm_buf = [0u8; 128];
    let cwd_slice = &proc.cwd[..usize::from(proc.cwd_len).min(proc.cwd.len())];
    let norm_len = match linux_resolve_path(cwd_slice, dirfd, raw_path.as_bytes(), &mut norm_buf) {
        Ok(n) => n,
        Err((e, _)) => return Ok(e),
    };
    let Ok(norm) = core::str::from_utf8(&norm_buf[..norm_len]) else {
        return Ok(-LINUX_EINVAL);
    };
    if let Err(errno) = linux_landlock_check_path(proc, services.as_deref_mut(), norm) {
        return Ok(errno);
    }
    let st = match linux_resolve_stat(proc, services, norm, budget) {
        Ok(s) => s,
        Err(e) => return Ok(e),
    };
    linux_encode_stat(enter, isa, stat_va, st)
}

#[inline(never)]
fn linux_getdents64(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    fd: u64,
    dirp_va: u64,
    count: u64,
) -> Result<i64, &'static str> {
    let max_count = usize::try_from(count).unwrap_or(EXT4_BLOCK_BYTES);
    let entry = match proc.fd_mut(fd) {
        Ok(f) => f,
        Err(e) => return Ok(e),
    };
    let LinuxFd::Dir { entries, pos, .. } = entry else {
        return Ok(-LINUX_ENOTDIR);
    };
    let mut written = 0usize;
    while *pos < entries.len() {
        let de = entries[*pos];
        let nlen = usize::from(de.name_len).min(64);
        let rec_len = (19 + nlen + 1 + 7) & !7;
        if written + rec_len > max_count {
            if written == 0 {
                return Ok(-LINUX_EINVAL);
            }
            break;
        }
        let mut wire = [0u8; 96];
        wire[0..8].copy_from_slice(&u64::from(de.ino).to_le_bytes());
        wire[8..16].copy_from_slice(&((*pos + 1) as i64).to_le_bytes());
        wire[16..18].copy_from_slice(&(rec_len as u16).to_le_bytes());
        wire[18] = match de.file_type {
            EXT4_FT_DIR => LINUX_DT_DIR,
            EXT4_FT_REG_FILE => LINUX_DT_REG,
            3 => LINUX_DT_CHR,
            _ => 0,
        };
        wire[19..19 + nlen].copy_from_slice(&de.name[..nlen]);
        wire[19 + nlen] = 0;
        let Some(dst) = dirp_va.checked_add(written as u64) else {
            return Ok(if written > 0 {
                written as i64
            } else {
                -LINUX_EFAULT
            });
        };
        if let Err(errno) = linux_write_user(enter, dst, &wire[..rec_len])? {
            return Ok(if written > 0 { written as i64 } else { errno });
        }
        written += rec_len;
        *pos += 1;
    }
    Ok(written as i64)
}

#[inline(never)]
fn linux_mkdirat<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    dirfd: u64,
    path_va: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let Some(mut path_buf) = alloc_zeroed_buf(128, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let len = match linux_read_cstr(enter, path_va, &mut path_buf)? {
        Ok(n) => n,
        Err(e) => return Ok(e),
    };
    let Ok(raw_path) = core::str::from_utf8(&path_buf[..len]) else {
        return Ok(-LINUX_EINVAL);
    };
    let mut norm_buf = [0u8; 128];
    let cwd_slice = &proc.cwd[..usize::from(proc.cwd_len).min(proc.cwd.len())];
    let norm_len = match linux_resolve_path(cwd_slice, dirfd, raw_path.as_bytes(), &mut norm_buf) {
        Ok(n) => n,
        Err((e, _)) => return Ok(e),
    };
    let Ok(norm) = core::str::from_utf8(&norm_buf[..norm_len]) else {
        return Ok(-LINUX_EINVAL);
    };
    if let Err(errno) = linux_landlock_check_path(proc, services.as_deref_mut(), norm) {
        return Ok(errno);
    }
    let Some(rel) = norm.strip_prefix("data/") else {
        return Ok(-LINUX_EROFS);
    };
    if !valid_ext4_relpath(rel) || rel.len() > 64 {
        return Ok(-LINUX_EINVAL);
    }
    let Some(svc) = services else {
        return Ok(-LINUX_EIO);
    };
    if !linux_ext4_ready(proc, svc) {
        return Ok(-LINUX_ENOENT);
    }
    if let Err(e) = linux_witness_preflight(svc) {
        return Ok(e);
    }
    let (permit_id, intent_id, broker_id) =
        match proc
            .warden
            .authorize_fs_promote(0, rel, rel.as_bytes(), proc.audit_degraded, budget)
        {
            Ok(ids) => ids,
            Err(_) => {
                if let Err(e) = linux_witness_record(
                    Some(svc),
                    WITNESS_KIND_POLICY_DENY,
                    WITNESS_DECISION_DENY,
                    LINUX_EACCES as u8,
                    rel,
                ) {
                    return Ok(e);
                }
                return Ok(-LINUX_EACCES);
            }
        };
    if let Err(e) = svc.ext4_mkdir(rel) {
        return Ok(linux_map_ext4_err(e));
    }
    if let Err(e) = linux_witness_record(
        Some(svc),
        WITNESS_KIND_EXT4_MKDIR,
        WITNESS_DECISION_ALLOW,
        0,
        rel,
    ) {
        return Ok(e);
    }
    proc.warden
        .commit_effect(permit_id, intent_id, broker_id, true, budget);
    Ok(0)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_unlinkat<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    dirfd: u64,
    path_va: u64,
    flags: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    if (flags & !LINUX_AT_REMOVEDIR) != 0 {
        return Ok(-LINUX_EINVAL);
    }
    let remove_dir = (flags & LINUX_AT_REMOVEDIR) != 0;
    let Some(mut path_buf) = alloc_zeroed_buf(128, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let len = match linux_read_cstr(enter, path_va, &mut path_buf)? {
        Ok(n) => n,
        Err(e) => return Ok(e),
    };
    let Ok(raw_path) = core::str::from_utf8(&path_buf[..len]) else {
        return Ok(-LINUX_EINVAL);
    };
    let mut norm_buf = [0u8; 128];
    let cwd_slice = &proc.cwd[..usize::from(proc.cwd_len).min(proc.cwd.len())];
    let norm_len = match linux_resolve_path(cwd_slice, dirfd, raw_path.as_bytes(), &mut norm_buf) {
        Ok(n) => n,
        Err((e, _)) => return Ok(e),
    };
    let Ok(norm) = core::str::from_utf8(&norm_buf[..norm_len]) else {
        return Ok(-LINUX_EINVAL);
    };
    if let Err(errno) = linux_landlock_check_path(proc, services.as_deref_mut(), norm) {
        return Ok(errno);
    }
    let Some(rel) = norm.strip_prefix("data/") else {
        return Ok(-LINUX_EROFS);
    };
    if !valid_ext4_relpath(rel) || rel.len() > 64 {
        return Ok(-LINUX_EINVAL);
    }
    let Some(svc) = services else {
        return Ok(-LINUX_EIO);
    };
    if !linux_ext4_ready(proc, svc) {
        return Ok(-LINUX_ENOENT);
    }
    if let Err(e) = linux_witness_preflight(svc) {
        return Ok(e);
    }
    let (permit_id, intent_id, broker_id) =
        match proc
            .warden
            .authorize_fs_promote(0, rel, rel.as_bytes(), proc.audit_degraded, budget)
        {
            Ok(ids) => ids,
            Err(_) => {
                if let Err(e) = linux_witness_record(
                    Some(svc),
                    WITNESS_KIND_POLICY_DENY,
                    WITNESS_DECISION_DENY,
                    LINUX_EACCES as u8,
                    rel,
                ) {
                    return Ok(e);
                }
                return Ok(-LINUX_EACCES);
            }
        };
    if let Err(e) = svc.ext4_unlink(rel, remove_dir) {
        return Ok(linux_map_ext4_err(e));
    }
    if let Err(e) = linux_witness_record(
        Some(svc),
        WITNESS_KIND_EXT4_UNLINK,
        WITNESS_DECISION_ALLOW,
        u8::from(remove_dir),
        rel,
    ) {
        return Ok(e);
    }
    proc.warden
        .commit_effect(permit_id, intent_id, broker_id, true, budget);
    Ok(0)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_renameat<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    olddirfd: u64,
    oldpath_va: u64,
    newdirfd: u64,
    newpath_va: u64,
    flags: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    if flags != 0 {
        return Ok(-LINUX_EINVAL);
    }
    let Some(mut old_buf) = alloc_zeroed_buf(128, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let Some(mut new_buf) = alloc_zeroed_buf(128, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let old_len = match linux_read_cstr(enter, oldpath_va, &mut old_buf)? {
        Ok(n) => n,
        Err(e) => return Ok(e),
    };
    let new_len = match linux_read_cstr(enter, newpath_va, &mut new_buf)? {
        Ok(n) => n,
        Err(e) => return Ok(e),
    };
    let (Ok(old_raw), Ok(new_raw)) = (
        core::str::from_utf8(&old_buf[..old_len]),
        core::str::from_utf8(&new_buf[..new_len]),
    ) else {
        return Ok(-LINUX_EINVAL);
    };
    let mut old_norm_buf = [0u8; 128];
    let mut new_norm_buf = [0u8; 128];
    let cwd_slice = &proc.cwd[..usize::from(proc.cwd_len).min(proc.cwd.len())];
    let (old_norm_len, new_norm_len) = match (
        linux_resolve_path(cwd_slice, olddirfd, old_raw.as_bytes(), &mut old_norm_buf),
        linux_resolve_path(cwd_slice, newdirfd, new_raw.as_bytes(), &mut new_norm_buf),
    ) {
        (Ok(o), Ok(n)) => (o, n),
        (Err((e, _)), _) | (_, Err((e, _))) => return Ok(e),
    };
    let (Ok(old_norm), Ok(new_norm)) = (
        core::str::from_utf8(&old_norm_buf[..old_norm_len]),
        core::str::from_utf8(&new_norm_buf[..new_norm_len]),
    ) else {
        return Ok(-LINUX_EINVAL);
    };
    if let Err(errno) = linux_landlock_check_path(proc, services.as_deref_mut(), old_norm) {
        return Ok(errno);
    }
    if let Err(errno) = linux_landlock_check_path(proc, services.as_deref_mut(), new_norm) {
        return Ok(errno);
    }
    let (Some(old_rel), Some(new_rel)) = (
        old_norm.strip_prefix("data/"),
        new_norm.strip_prefix("data/"),
    ) else {
        return Ok(-LINUX_EROFS);
    };
    if !valid_ext4_relpath(old_rel)
        || !valid_ext4_relpath(new_rel)
        || old_rel.len() > 64
        || new_rel.len() > 64
    {
        return Ok(-LINUX_EINVAL);
    }
    let Some(svc) = services else {
        return Ok(-LINUX_EIO);
    };
    if !linux_ext4_ready(proc, svc) {
        return Ok(-LINUX_ENOENT);
    }
    if let Err(e) = linux_witness_preflight(svc) {
        return Ok(e);
    }
    let (permit_id, intent_id, broker_id) = match proc.warden.authorize_fs_promote(
        0,
        new_rel,
        new_rel.as_bytes(),
        proc.audit_degraded,
        budget,
    ) {
        Ok(ids) => ids,
        Err(_) => {
            if let Err(e) = linux_witness_record(
                Some(svc),
                WITNESS_KIND_POLICY_DENY,
                WITNESS_DECISION_DENY,
                LINUX_EACCES as u8,
                new_rel,
            ) {
                return Ok(e);
            }
            return Ok(-LINUX_EACCES);
        }
    };
    if let Err(e) = svc.ext4_rename(old_rel, new_rel) {
        return Ok(linux_map_ext4_err(e));
    }
    if let Err(e) = linux_witness_record(
        Some(svc),
        WITNESS_KIND_EXT4_RENAME,
        WITNESS_DECISION_ALLOW,
        0,
        new_rel,
    ) {
        return Ok(e);
    }
    proc.warden
        .commit_effect(permit_id, intent_id, broker_id, true, budget);
    Ok(0)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_faccessat<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    dirfd: u64,
    path_va: u64,
    mode: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    if mode > 7 {
        return Ok(-LINUX_EINVAL);
    }
    let Some(mut path_buf) = alloc_zeroed_buf(128, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let len = match linux_read_cstr(enter, path_va, &mut path_buf)? {
        Ok(n) => n,
        Err(e) => return Ok(e),
    };
    let Ok(raw_path) = core::str::from_utf8(&path_buf[..len]) else {
        return Ok(-LINUX_EINVAL);
    };
    let mut norm_buf = [0u8; 128];
    let cwd_slice = &proc.cwd[..usize::from(proc.cwd_len).min(proc.cwd.len())];
    let norm_len = match linux_resolve_path(cwd_slice, dirfd, raw_path.as_bytes(), &mut norm_buf) {
        Ok(n) => n,
        Err((e, _)) => return Ok(e),
    };
    let Ok(norm) = core::str::from_utf8(&norm_buf[..norm_len]) else {
        return Ok(-LINUX_EINVAL);
    };
    if let Err(errno) = linux_landlock_check_path(proc, services.as_deref_mut(), norm) {
        return Ok(errno);
    }
    let st = match linux_resolve_stat(proc, services, norm, budget) {
        Ok(s) => s,
        Err(e) => return Ok(e),
    };
    // W_OK (2) on read-only virtual files (/etc/*, /proc/*) returns -EROFS.
    if (mode & 2) != 0 && (norm.starts_with("etc") || norm.starts_with("proc")) {
        return Ok(-LINUX_EROFS);
    }
    // X_OK (1) on non-directory regular files without execute bits returns -EACCES.
    if (mode & 1) != 0 && (st.mode & 0o111) == 0 {
        return Ok(-LINUX_EACCES);
    }
    Ok(0)
}

#[inline(never)]
fn linux_pipe2(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    pipefd_va: u64,
    flags: u64,
) -> Result<i64, &'static str> {
    if (flags & !(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK)) != 0 {
        return Ok(-LINUX_EINVAL);
    }
    let Some(p_idx) = proc.pipes.iter().position(Option::is_none) else {
        return Ok(-LINUX_EMFILE);
    };
    let mut free_fds = [0usize; 2];
    let mut found = 0usize;
    for (idx, slot) in proc.fds.iter().enumerate() {
        if slot.is_none() {
            free_fds[found] = idx;
            found += 1;
            if found == 2 {
                break;
            }
        }
    }
    if found < 2 {
        return Ok(-LINUX_EMFILE);
    }
    let mut wire = [0u8; 8];
    wire[0..4].copy_from_slice(&(free_fds[0] as i32).to_le_bytes());
    wire[4..8].copy_from_slice(&(free_fds[1] as i32).to_le_bytes());
    if let Err(errno) = linux_write_user(enter, pipefd_va, &wire)? {
        return Ok(errno);
    }
    proc.pipes[p_idx] = Some(LinuxPipe {
        buf: Vec::new(),
        pos: 0,
        readers: 1,
        writers: 1,
    });
    proc.fds[free_fds[0]] = Some(LinuxFd::PipeRead(p_idx));
    proc.fds[free_fds[1]] = Some(LinuxFd::PipeWrite(p_idx));
    Ok(0)
}

#[inline(never)]
fn linux_clone_fd(
    proc: &mut LinuxProcState,
    old_idx: usize,
    budget: &mut AllocBudget,
) -> Result<LinuxFd, i64> {
    let Some(existing) = proc.fds.get(old_idx).and_then(Option::as_ref) else {
        return Err(-LINUX_EBADF);
    };
    let cloned = match existing {
        LinuxFd::DevNull => LinuxFd::DevNull,
        LinuxFd::ConsoleIn => LinuxFd::ConsoleIn,
        LinuxFd::Console => LinuxFd::Console,
        LinuxFd::StaticFile { data, pos } => LinuxFd::StaticFile {
            data: linux_copy_vec(data, budget)?,
            pos: *pos,
        },
        LinuxFd::Dir {
            path,
            path_len,
            entries,
            pos,
            stat,
        } => {
            budget.charge().map_err(|_| -LINUX_ENOMEM)?;
            let mut copy = Vec::new();
            copy.try_reserve_exact(entries.len())
                .map_err(|_| -LINUX_ENOMEM)?;
            copy.extend_from_slice(entries);
            LinuxFd::Dir {
                path: *path,
                path_len: *path_len,
                entries: copy,
                pos: *pos,
                stat: *stat,
            }
        }
        LinuxFd::Ext4File {
            name,
            name_len,
            ino,
            buf,
            pos,
            readable,
            writable,
            dirty,
            is_secret,
        } => LinuxFd::Ext4File {
            name: *name,
            name_len: *name_len,
            ino: *ino,
            buf: linux_copy_vec(buf, budget)?,
            pos: *pos,
            readable: *readable,
            writable: *writable,
            dirty: *dirty,
            is_secret: *is_secret,
        },
        LinuxFd::LandlockRuleset(_) | LinuxFd::Epoll(_) => return Err(-LINUX_EINVAL),
        LinuxFd::EventFd {
            counter,
            semaphore,
            nonblock,
        } => LinuxFd::EventFd {
            counter: *counter,
            semaphore: *semaphore,
            nonblock: *nonblock,
        },
        LinuxFd::TimerFd {
            armed,
            interval_ticks,
            next_expiry_tick,
            expirations,
            nonblock,
        } => LinuxFd::TimerFd {
            armed: *armed,
            interval_ticks: *interval_ticks,
            next_expiry_tick: *next_expiry_tick,
            expirations: *expirations,
            nonblock: *nonblock,
        },
        LinuxFd::McpDevice {
            reply_buf,
            reply_pos,
        } => LinuxFd::McpDevice {
            reply_buf: linux_copy_vec(reply_buf, budget)?,
            reply_pos: *reply_pos,
        },
        LinuxFd::UnixSocket {
            rx_pipe,
            tx_pipe,
            shutdown_wr,
        } => {
            let rx = *rx_pipe;
            let tx = *tx_pipe;
            let sw = *shutdown_wr;
            if let Some(pipe) = proc.pipes.get_mut(rx).and_then(Option::as_mut) {
                pipe.readers = pipe.readers.saturating_add(1);
            }
            if let Some(pipe) = proc.pipes.get_mut(tx).and_then(Option::as_mut) {
                pipe.writers = pipe.writers.saturating_add(1);
            }
            LinuxFd::UnixSocket {
                rx_pipe: rx,
                tx_pipe: tx,
                shutdown_wr: sw,
            }
        }
        LinuxFd::PipeRead(p) => {
            let p_idx = *p;
            if let Some(pipe) = proc.pipes.get_mut(p_idx).and_then(Option::as_mut) {
                pipe.readers = pipe.readers.saturating_add(1);
            }
            LinuxFd::PipeRead(p_idx)
        }
        LinuxFd::PipeWrite(p) => {
            let p_idx = *p;
            if let Some(pipe) = proc.pipes.get_mut(p_idx).and_then(Option::as_mut) {
                pipe.writers = pipe.writers.saturating_add(1);
            }
            LinuxFd::PipeWrite(p_idx)
        }
        LinuxFd::TcpSocket {
            remote_port,
            connected,
            bound_port,
            listening,
            accept_seq,
            tx_buf,
            rx_buf,
            rx_pos,
            exchanged,
            shutdown_wr,
        } => LinuxFd::TcpSocket {
            remote_port: *remote_port,
            connected: *connected,
            bound_port: *bound_port,
            listening: *listening,
            accept_seq: *accept_seq,
            tx_buf: linux_copy_vec(tx_buf, budget)?,
            rx_buf: linux_copy_vec(rx_buf, budget)?,
            rx_pos: *rx_pos,
            exchanged: *exchanged,
            shutdown_wr: *shutdown_wr,
        },
        LinuxFd::TcpServerConn {
            conn,
            rx_buf,
            rx_pos,
            tx_buf,
            replied,
        } => LinuxFd::TcpServerConn {
            conn: *conn,
            rx_buf: linux_copy_vec(rx_buf, budget)?,
            rx_pos: *rx_pos,
            tx_buf: linux_copy_vec(tx_buf, budget)?,
            replied: *replied,
        },
        LinuxFd::UdpSocket {
            remote_ip,
            remote_port,
            connected,
            rx_buf,
            rx_pos,
            last_peer_ip,
            last_peer_port,
        } => LinuxFd::UdpSocket {
            remote_ip: *remote_ip,
            remote_port: *remote_port,
            connected: *connected,
            rx_buf: linux_copy_vec(rx_buf, budget)?,
            rx_pos: *rx_pos,
            last_peer_ip: *last_peer_ip,
            last_peer_port: *last_peer_port,
        },
    };
    Ok(cloned)
}

#[inline(never)]
fn linux_dup_fd(
    proc: &mut LinuxProcState,
    oldfd: u64,
    target_opt: Option<u64>,
    min_fd: usize,
    reject_same: bool,
    budget: &mut AllocBudget,
) -> i64 {
    let Ok(old_idx) = usize::try_from(oldfd) else {
        return -LINUX_EBADF;
    };
    if old_idx >= BOOT_MAX_FDS || proc.fds[old_idx].is_none() {
        return -LINUX_EBADF;
    }
    if let Some(newfd) = target_opt {
        let Ok(new_idx) = usize::try_from(newfd) else {
            return -LINUX_EBADF;
        };
        if new_idx >= BOOT_MAX_FDS {
            return -LINUX_EBADF;
        }
        if old_idx == new_idx {
            return if reject_same {
                -LINUX_EINVAL
            } else {
                new_idx as i64
            };
        }
        let cloned = match linux_clone_fd(proc, old_idx, budget) {
            Ok(fd) => fd,
            Err(e) => return e,
        };
        let _ = proc.close_fd_index(new_idx);
        proc.fds[new_idx] = Some(cloned);
        return new_idx as i64;
    }
    let cloned = match linux_clone_fd(proc, old_idx, budget) {
        Ok(fd) => fd,
        Err(e) => return e,
    };
    match proc.alloc_fd_from(min_fd, cloned) {
        Ok(new_idx) => new_idx as i64,
        Err(e) => {
            // Undo pipe refcount bump if no fd slot was available.
            match &proc.fds[old_idx] {
                Some(LinuxFd::PipeRead(p)) => {
                    if let Some(pipe) = proc.pipes.get_mut(*p).and_then(Option::as_mut) {
                        pipe.readers = pipe.readers.saturating_sub(1);
                    }
                }
                Some(LinuxFd::PipeWrite(p)) => {
                    if let Some(pipe) = proc.pipes.get_mut(*p).and_then(Option::as_mut) {
                        pipe.writers = pipe.writers.saturating_sub(1);
                    }
                }
                Some(LinuxFd::UnixSocket {
                    rx_pipe, tx_pipe, ..
                }) => {
                    let rx = *rx_pipe;
                    let tx = *tx_pipe;
                    if let Some(pipe) = proc.pipes.get_mut(rx).and_then(Option::as_mut) {
                        pipe.readers = pipe.readers.saturating_sub(1);
                    }
                    if let Some(pipe) = proc.pipes.get_mut(tx).and_then(Option::as_mut) {
                        pipe.writers = pipe.writers.saturating_sub(1);
                    }
                }
                _ => {}
            }
            e
        }
    }
}

#[inline(never)]
fn linux_fcntl(
    proc: &mut LinuxProcState,
    fd: u64,
    cmd: u64,
    arg: u64,
    budget: &mut AllocBudget,
) -> i64 {
    let Ok(idx) = usize::try_from(fd) else {
        return -LINUX_EBADF;
    };
    let Some(entry) = proc.fds.get(idx).and_then(Option::as_ref) else {
        return -LINUX_EBADF;
    };
    match cmd {
        LINUX_F_DUPFD | LINUX_F_DUPFD_CLOEXEC => {
            let Ok(min_fd) = usize::try_from(arg) else {
                return -LINUX_EINVAL;
            };
            if min_fd >= BOOT_MAX_FDS {
                return -LINUX_EMFILE;
            }
            linux_dup_fd(proc, fd, None, min_fd, false, budget)
        }
        LINUX_F_GETFD | LINUX_F_SETFD | LINUX_F_SETFL => 0,
        LINUX_F_GETFL => match entry {
            LinuxFd::Ext4File {
                readable, writable, ..
            } => {
                if *readable && *writable {
                    LINUX_O_RDWR as i64
                } else if *writable {
                    LINUX_O_WRONLY as i64
                } else {
                    0
                }
            }
            LinuxFd::PipeWrite(_) | LinuxFd::Console => LINUX_O_WRONLY as i64,
            LinuxFd::TcpSocket { .. }
            | LinuxFd::TcpServerConn { .. }
            | LinuxFd::UdpSocket { .. }
            | LinuxFd::UnixSocket { .. }
            | LinuxFd::McpDevice { .. }
            | LinuxFd::EventFd { .. }
            | LinuxFd::DevNull => LINUX_O_RDWR as i64,
            LinuxFd::ConsoleIn
            | LinuxFd::StaticFile { .. }
            | LinuxFd::Dir { .. }
            | LinuxFd::PipeRead(_)
            | LinuxFd::TimerFd { .. }
            | LinuxFd::Epoll(_)
            | LinuxFd::LandlockRuleset(_) => 0,
        },
        _ => -LINUX_EINVAL,
    }
}

#[inline(never)]
fn linux_clock_gettime(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    clk_id: u64,
    tp_va: u64,
) -> Result<i64, &'static str> {
    let base_sec: i64 = match clk_id {
        0 | 5 => 1_766_000_000, // CLOCK_REALTIME / CLOCK_REALTIME_COARSE
        1 | 4 | 6 | 7 => 1,     // CLOCK_MONOTONIC* / CLOCK_BOOTTIME
        _ => return Ok(-LINUX_EINVAL),
    };
    proc.clock_ticks = proc.clock_ticks.saturating_add(1);
    let total_ns = proc.clock_ticks.saturating_mul(1_000_000);
    let tv_sec = base_sec + (total_ns / 1_000_000_000) as i64;
    let tv_nsec = (total_ns % 1_000_000_000) as i64;
    let mut wire = [0u8; 16];
    wire[0..8].copy_from_slice(&tv_sec.to_le_bytes());
    wire[8..16].copy_from_slice(&tv_nsec.to_le_bytes());
    match linux_write_user(enter, tp_va, &wire)? {
        Ok(()) => Ok(0),
        Err(errno) => Ok(errno),
    }
}

#[inline(never)]
fn linux_rt_sigprocmask(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    how: u64,
    set_va: u64,
    oldset_va: u64,
    sigsetsize: u64,
) -> Result<i64, &'static str> {
    if sigsetsize != 8 {
        return Ok(-LINUX_EINVAL);
    }
    if oldset_va != 0 {
        let old = proc.sigmask.to_le_bytes();
        if let Err(errno) = linux_write_user(enter, oldset_va, &old)? {
            return Ok(errno);
        }
    }
    if set_va != 0 {
        let mut raw = [0u8; 8];
        if let Err(errno) = linux_read_user(enter, set_va, &mut raw)? {
            return Ok(errno);
        }
        let val = u64::from_le_bytes(raw);
        match how {
            0 => proc.sigmask |= val,  // SIG_BLOCK
            1 => proc.sigmask &= !val, // SIG_UNBLOCK
            2 => proc.sigmask = val,   // SIG_SETMASK
            _ => return Ok(-LINUX_EINVAL),
        }
    }
    Ok(0)
}

#[inline(never)]
fn linux_arch_prctl(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    code: u64,
    addr: u64,
) -> Result<i64, &'static str> {
    match code {
        // Frame installs it for every later entry (`fos-lsuqz`).
        linux_abi::x86_64::arch_prctl::ARCH_SET_FS => {
            match enter(LoadedStep::SetThreadPointer(addr))? {
                LoadedStop::MemoryOk(_) => {
                    proc.fs_base = addr;
                    Ok(0)
                }
                LoadedStop::MemoryDenied => Ok(-LINUX_EPERM),
                _ => Err("reason=loaded_memory"),
            }
        }
        linux_abi::x86_64::arch_prctl::ARCH_GET_FS => {
            let wire = proc.fs_base.to_le_bytes();
            match linux_write_user(enter, addr, &wire)? {
                Ok(()) => Ok(0),
                Err(errno) => Ok(errno),
            }
        }
        _ => Ok(-LINUX_EINVAL),
    }
}

/// Verify and stack a classic BPF (`cBPF`) seccomp filter via
/// `fos_nucleus_region::seccomp_landlock::VerifiedBpfProgram::verify`.
#[inline(never)]
fn linux_install_seccomp_filter<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    fprog_va: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    if !proc.sandbox.no_new_privs {
        return Ok(-LINUX_EACCES);
    }
    let mut fprog = [0u8; 16];
    if let Err(errno) = linux_read_user(enter, fprog_va, &mut fprog)? {
        return Ok(errno);
    }
    let count = usize::from(u16::from_le_bytes([fprog[0], fprog[1]]));
    let filter_va = u64::from_le_bytes([
        fprog[8], fprog[9], fprog[10], fprog[11], fprog[12], fprog[13], fprog[14], fprog[15],
    ]);
    if count == 0 || count > BOOT_SECCOMP_MAX_INSNS || filter_va == 0 {
        return Ok(-LINUX_EINVAL);
    }
    let byte_len = count * 8;
    let Some(mut raw) = alloc_zeroed_buf(byte_len, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    if let Err(errno) = linux_read_user(enter, filter_va, &mut raw)? {
        return Ok(errno);
    }
    if budget.charge().is_err() {
        return Ok(-LINUX_ENOMEM);
    }
    let mut insns = Vec::new();
    if insns.try_reserve_exact(count).is_err() {
        return Ok(-LINUX_ENOMEM);
    }
    for i in 0..count {
        let base = i * 8;
        insns.push(SockFilter {
            code: u16::from_le_bytes([raw[base], raw[base + 1]]),
            jt: raw[base + 2],
            jf: raw[base + 3],
            k: u32::from_le_bytes([raw[base + 4], raw[base + 5], raw[base + 6], raw[base + 7]]),
        });
    }
    let id = proc.sandbox.next_filter_id;
    let Ok(verified) = VerifiedBpfProgram::verify(id, insns) else {
        return Ok(-LINUX_EINVAL);
    };
    if budget.charge().is_err() || proc.sandbox.seccomp_filters.try_reserve(1).is_err() {
        return Ok(-LINUX_ENOMEM);
    }
    proc.sandbox.next_filter_id = proc.sandbox.next_filter_id.saturating_add(1);
    proc.sandbox.seccomp_filters.push(verified);
    let mut tbuf = [0u8; 32];
    let mut bs = BoundedSlice::new(&mut tbuf);
    bs.push_bytes(b"seccomp:insns=");
    bs.push_u64(count as u64);
    let target = core::str::from_utf8(bs.as_slice()).unwrap_or("seccomp");
    if let Err(e) = linux_witness_record(
        services,
        WITNESS_KIND_SANDBOX_LOAD,
        WITNESS_DECISION_ALLOW,
        0,
        target,
    ) {
        return Ok(e);
    }
    Ok(0)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_prctl<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    option: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    match option {
        LINUX_PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Ok(-LINUX_EINVAL);
            }
            proc.sandbox.no_new_privs = true;
            Ok(0)
        }
        LINUX_PR_GET_NO_NEW_PRIVS => Ok(i64::from(proc.sandbox.no_new_privs)),
        LINUX_PR_GET_SECCOMP => Ok(if proc.sandbox.seccomp_filters.is_empty() {
            0
        } else {
            2
        }),
        LINUX_PR_SET_SECCOMP => {
            if arg2 != LINUX_SECCOMP_MODE_FILTER {
                return Ok(-LINUX_EINVAL);
            }
            linux_install_seccomp_filter(enter, proc, services, arg3, budget)
        }
        _ => Ok(-LINUX_EINVAL),
    }
}

#[inline(never)]
fn linux_seccomp<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    operation: u64,
    flags: u64,
    args_va: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    if operation != LINUX_SECCOMP_SET_MODE_FILTER {
        return Ok(-LINUX_EINVAL);
    }
    if (flags & !LINUX_SECCOMP_FILTER_FLAG_TSYNC) != 0 {
        return Ok(-LINUX_EINVAL);
    }
    linux_install_seccomp_filter(enter, proc, services, args_va, budget)
}

#[inline(never)]
fn linux_landlock_create_ruleset(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    attr_va: u64,
    size: u64,
    flags: u64,
) -> Result<i64, &'static str> {
    if flags == LINUX_LANDLOCK_CREATE_RULESET_VERSION {
        if attr_va != 0 || size != 0 {
            return Ok(-LINUX_EINVAL);
        }
        return Ok(BOOT_LANDLOCK_ABI_VERSION);
    }
    if flags != 0 || attr_va == 0 || !(8..=64).contains(&size) {
        return Ok(-LINUX_EINVAL);
    }
    let read_len = (size as usize).min(16);
    let mut attr = [0u8; 16];
    if let Err(errno) = linux_read_user(enter, attr_va, &mut attr[..read_len])? {
        return Ok(errno);
    }
    let handled_fs = u64::from_le_bytes([
        attr[0], attr[1], attr[2], attr[3], attr[4], attr[5], attr[6], attr[7],
    ]);
    let handled_net = if read_len >= 16 {
        u64::from_le_bytes([
            attr[8], attr[9], attr[10], attr[11], attr[12], attr[13], attr[14], attr[15],
        ])
    } else {
        0
    };
    if handled_fs == 0 && handled_net == 0 {
        return Ok(-LINUX_EINVAL);
    }
    let Some(slot) = proc
        .sandbox
        .landlock_builders
        .iter()
        .position(Option::is_none)
    else {
        return Ok(-LINUX_EMFILE);
    };
    let layer = KernelLandlockLayer::empty(
        handled_fs != 0,
        (handled_net & 1) != 0,
        (handled_net & 2) != 0,
    );
    proc.sandbox.landlock_builders[slot] = Some(layer);
    match proc.alloc_fd(LinuxFd::LandlockRuleset(slot)) {
        Ok(fd) => Ok(fd as i64),
        Err(e) => {
            proc.sandbox.landlock_builders[slot] = None;
            Ok(e)
        }
    }
}

#[inline(never)]
fn linux_landlock_add_rule(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    ruleset_fd: u64,
    rule_type: u64,
    rule_attr_va: u64,
    flags: u64,
) -> Result<i64, &'static str> {
    if flags != 0 || rule_attr_va == 0 {
        return Ok(-LINUX_EINVAL);
    }
    let Ok(ridx) = usize::try_from(ruleset_fd) else {
        return Ok(-LINUX_EBADF);
    };
    let Some(LinuxFd::LandlockRuleset(slot)) = proc.fds.get(ridx).and_then(Option::as_ref) else {
        return Ok(-LINUX_EBADF);
    };
    let slot = *slot;
    let mut attr = [0u8; 16];
    if let Err(errno) = linux_read_user(enter, rule_attr_va, &mut attr)? {
        return Ok(errno);
    }
    let allowed_access = u64::from_le_bytes([
        attr[0], attr[1], attr[2], attr[3], attr[4], attr[5], attr[6], attr[7],
    ]);
    if allowed_access == 0 {
        return Ok(-LINUX_EINVAL);
    }
    match rule_type {
        LINUX_LANDLOCK_RULE_PATH_BENEATH => {
            let parent_fd = i32::from_le_bytes([attr[8], attr[9], attr[10], attr[11]]);
            let Ok(pidx) = usize::try_from(parent_fd) else {
                return Ok(-LINUX_EBADF);
            };
            let (path_buf, path_len) = match proc.fds.get(pidx).and_then(Option::as_ref) {
                Some(LinuxFd::Dir { path, path_len, .. }) => (*path, usize::from(*path_len)),
                Some(_) => return Ok(-LINUX_EINVAL),
                None => return Ok(-LINUX_EBADF),
            };
            let Some(builder) = proc
                .sandbox
                .landlock_builders
                .get_mut(slot)
                .and_then(Option::as_mut)
            else {
                return Ok(-LINUX_EBADF);
            };
            match builder.add_path(&path_buf[..path_len.min(64)]) {
                Ok(()) => Ok(0),
                Err(e) => Ok(e),
            }
        }
        LINUX_LANDLOCK_RULE_NET_PORT => {
            let port_raw = u64::from_le_bytes([
                attr[8], attr[9], attr[10], attr[11], attr[12], attr[13], attr[14], attr[15],
            ]);
            let Ok(port) = u16::try_from(port_raw) else {
                return Ok(-LINUX_EINVAL);
            };
            if port == 0 {
                return Ok(-LINUX_EINVAL);
            }
            let Some(builder) = proc
                .sandbox
                .landlock_builders
                .get_mut(slot)
                .and_then(Option::as_mut)
            else {
                return Ok(-LINUX_EBADF);
            };
            match builder.add_port(port, (allowed_access & 1) != 0, (allowed_access & 2) != 0) {
                Ok(()) => Ok(0),
                Err(e) => Ok(e),
            }
        }
        _ => Ok(-LINUX_EINVAL),
    }
}

#[inline(never)]
fn linux_landlock_restrict_self<I: LoadedIo>(
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    ruleset_fd: u64,
    flags: u64,
    budget: &mut AllocBudget,
) -> i64 {
    if flags != 0 {
        return -LINUX_EINVAL;
    }
    if !proc.sandbox.no_new_privs {
        return -LINUX_EPERM;
    }
    let Ok(ridx) = usize::try_from(ruleset_fd) else {
        return -LINUX_EBADF;
    };
    let Some(LinuxFd::LandlockRuleset(slot)) = proc.fds.get(ridx).and_then(Option::as_ref) else {
        return -LINUX_EBADF;
    };
    let Some(layer) = proc
        .sandbox
        .landlock_builders
        .get(*slot)
        .and_then(Option::as_ref)
        .copied()
    else {
        return -LINUX_EBADF;
    };
    if budget.charge().is_err() || proc.sandbox.landlock_layers.try_reserve(1).is_err() {
        return -LINUX_ENOMEM;
    }
    proc.sandbox.landlock_layers.push(layer);
    let mut tbuf = [0u8; 32];
    let mut bs = BoundedSlice::new(&mut tbuf);
    bs.push_bytes(b"landlock:paths=");
    bs.push_u64(u64::from(layer.path_count));
    let target = core::str::from_utf8(bs.as_slice()).unwrap_or("landlock");
    if let Err(e) = linux_witness_record(
        services,
        WITNESS_KIND_SANDBOX_LOAD,
        WITNESS_DECISION_ALLOW,
        0,
        target,
    ) {
        return e;
    }
    0
}

#[inline(never)]
fn linux_getcwd(
    enter: &mut LoadedEntry<'_>,
    proc: &LinuxProcState,
    buf_va: u64,
    buf_len: u64,
) -> Result<i64, &'static str> {
    let cwd_len = usize::from(proc.cwd_len).min(proc.cwd.len());
    let total = if cwd_len == 0 { 2 } else { cwd_len + 2 };
    if buf_len < total as u64 {
        return Ok(-LINUX_ERANGE);
    }
    let mut wire = [0u8; 66];
    wire[0] = b'/';
    if cwd_len > 0 {
        wire[1..1 + cwd_len].copy_from_slice(&proc.cwd[..cwd_len]);
        wire[1 + cwd_len] = 0;
    } else {
        wire[1] = 0;
    }
    match linux_write_user(enter, buf_va, &wire[..total])? {
        Ok(()) => Ok(total as i64),
        Err(errno) => Ok(errno),
    }
}

#[inline(never)]
fn linux_chdir<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    path_va: u64,
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let Some(mut path_buf) = alloc_zeroed_buf(128, budget) else {
        return Ok(-LINUX_ENOMEM);
    };
    let len = match linux_read_cstr(enter, path_va, &mut path_buf)? {
        Ok(n) => n,
        Err(errno) => return Ok(errno),
    };
    let Ok(raw_path) = core::str::from_utf8(&path_buf[..len]) else {
        return Ok(-LINUX_EINVAL);
    };
    let mut norm_buf = [0u8; 128];
    let cwd_slice = &proc.cwd[..usize::from(proc.cwd_len).min(proc.cwd.len())];
    let norm_len = match linux_resolve_path(
        cwd_slice,
        LINUX_AT_FDCWD as u64,
        raw_path.as_bytes(),
        &mut norm_buf,
    ) {
        Ok(n) => n,
        Err((errno, escaped)) => {
            if escaped
                && let Err(e) = linux_witness_record(
                    services.as_deref_mut(),
                    WITNESS_KIND_POLICY_DENY,
                    WITNESS_DECISION_DENY,
                    LINUX_ENOENT as u8,
                    raw_path,
                )
            {
                return Ok(e);
            }
            return Ok(errno);
        }
    };
    if norm_len > proc.cwd.len() {
        return Ok(-LINUX_EINVAL);
    }
    let Ok(norm) = core::str::from_utf8(&norm_buf[..norm_len]) else {
        return Ok(-LINUX_EINVAL);
    };
    if let Err(errno) = linux_landlock_check_path(proc, services.as_deref_mut(), norm) {
        return Ok(errno);
    }
    let st = match linux_resolve_stat(proc, services, norm, budget) {
        Ok(s) => s,
        Err(e) => return Ok(e),
    };
    if (st.mode & 0xF000) != 0x4000 {
        return Ok(-LINUX_ENOTDIR);
    }
    proc.cwd.fill(0);
    proc.cwd[..norm_len].copy_from_slice(&norm_buf[..norm_len]);
    proc.cwd_len = norm_len as u8;
    Ok(0)
}

#[inline(never)]
fn linux_zero_user_pages(
    enter: &mut LoadedEntry<'_>,
    base_va: u64,
    pages: usize,
) -> Result<Result<(), i64>, &'static str> {
    static ZEROS: [u8; 512] = [0u8; 512];
    for p in 0..pages {
        let page_va = base_va + (p * PAGE) as u64;
        let mut off = 0usize;
        while off < PAGE {
            if let Err(errno) = linux_write_user(enter, page_va + off as u64, &ZEROS)? {
                return Ok(Err(errno));
            }
            off += ZEROS.len();
        }
    }
    Ok(Ok(()))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_mmap<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    _addr: u64,
    length: u64,
    prot: u64,
    flags: u64,
    fd: u64,
    offset: u64,
) -> Result<i64, &'static str> {
    // Structural W^X (`FOS-INV-05`): refuse RWX and anonymous executable mappings
    // with `-EACCES` and record a durable SHA-256 Witness policy denial.
    if (prot & LINUX_PROT_EXEC) != 0 {
        let label = if (prot & LINUX_PROT_WRITE) != 0 {
            "mmap_wx"
        } else {
            "mmap_exec"
        };
        if let Err(e) = linux_witness_record(
            services,
            WITNESS_KIND_POLICY_DENY,
            WITNESS_DECISION_DENY,
            LINUX_EACCES as u8,
            label,
        ) {
            return Ok(e);
        }
        return Ok(-LINUX_EACCES);
    }
    if (prot & !(LINUX_PROT_READ | LINUX_PROT_WRITE)) != 0
        || length == 0
        || (flags & LINUX_MAP_FIXED) != 0
        || (flags & LINUX_MAP_ANONYMOUS) == 0
        || (flags & LINUX_MAP_PRIVATE) == 0
        || ((fd as i32) != -1 && fd != 0)
        || offset != 0
    {
        return Ok(-LINUX_EINVAL);
    }
    let total = usize::from(proc.mmap_pages);
    let Ok(need) = usize::try_from(length.div_ceil(PAGE as u64)) else {
        return Ok(-LINUX_ENOMEM);
    };
    if need == 0 || need > total || proc.mmap_base == 0 {
        return Ok(-LINUX_ENOMEM);
    }
    // The lowest free run that is long enough.
    let mut run = 0;
    let Some(last) = (0..total).find(|&page| {
        run = if proc.mmap_taken(page) { 0 } else { run + 1 };
        run == need
    }) else {
        return Ok(-LINUX_ENOMEM);
    };
    let first = last + 1 - need;
    let va = proc.mmap_base + (first * PAGE) as u64;
    if let Err(errno) = linux_zero_user_pages(enter, va, need)? {
        return Ok(errno);
    }
    proc.mmap_mark(first..last + 1, true);
    Ok(va as i64)
}

#[inline(never)]
fn linux_munmap(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    addr: u64,
    length: u64,
) -> Result<i64, &'static str> {
    if length == 0 || !addr.is_multiple_of(PAGE as u64) || proc.mmap_base == 0 {
        return Ok(-LINUX_EINVAL);
    }
    let Some(rel) = addr.checked_sub(proc.mmap_base) else {
        return Ok(-LINUX_EINVAL);
    };
    let Ok(first) = usize::try_from(rel / PAGE as u64) else {
        return Ok(-LINUX_EINVAL);
    };
    let Ok(count) = usize::try_from(length.div_ceil(PAGE as u64)) else {
        return Ok(-LINUX_EINVAL);
    };
    let total = usize::from(proc.mmap_pages);
    if count == 0 || first.checked_add(count).is_none_or(|end| end > total) {
        return Ok(-LINUX_EINVAL);
    }
    if let Err(errno) = linux_zero_user_pages(enter, addr, count)? {
        return Ok(errno);
    }
    proc.mmap_mark(first..first + count, false);
    Ok(0)
}

#[inline(never)]
fn linux_fd_poll_mask(proc: &LinuxProcState, idx: usize) -> u32 {
    let Some(entry) = proc.fds.get(idx).and_then(Option::as_ref) else {
        return LINUX_POLLNVAL;
    };
    match entry {
        LinuxFd::DevNull | LinuxFd::StaticFile { .. } | LinuxFd::Ext4File { .. } => {
            LINUX_POLLIN | LINUX_POLLOUT
        }
        LinuxFd::ConsoleIn => LINUX_POLLIN,
        LinuxFd::Console => LINUX_POLLOUT,
        LinuxFd::Dir { .. } | LinuxFd::LandlockRuleset(_) | LinuxFd::Epoll(_) => LINUX_POLLIN,
        LinuxFd::PipeRead(p) => {
            let Some(pipe) = proc.pipes.get(*p).and_then(Option::as_ref) else {
                return LINUX_POLLNVAL;
            };
            let mut m = 0u32;
            if pipe.pos < pipe.buf.len() {
                m |= LINUX_POLLIN;
            }
            if pipe.writers == 0 {
                m |= LINUX_POLLHUP;
            }
            m
        }
        LinuxFd::PipeWrite(p) => {
            let Some(pipe) = proc.pipes.get(*p).and_then(Option::as_ref) else {
                return LINUX_POLLNVAL;
            };
            if pipe.readers == 0 {
                LINUX_POLLERR
            } else if pipe.buf.len().saturating_sub(pipe.pos) < BOOT_PIPE_CAP {
                LINUX_POLLOUT
            } else {
                0
            }
        }
        LinuxFd::UnixSocket {
            rx_pipe,
            tx_pipe,
            shutdown_wr,
        } => {
            let mut m = 0u32;
            if let Some(rx) = proc.pipes.get(*rx_pipe).and_then(Option::as_ref) {
                if rx.pos < rx.buf.len() {
                    m |= LINUX_POLLIN;
                }
                if rx.writers == 0 {
                    m |= LINUX_POLLHUP;
                }
            }
            if !*shutdown_wr
                && let Some(tx) = proc.pipes.get(*tx_pipe).and_then(Option::as_ref)
                && tx.readers > 0
                && tx.buf.len().saturating_sub(tx.pos) < BOOT_PIPE_CAP
            {
                m |= LINUX_POLLOUT;
            }
            m
        }
        LinuxFd::EventFd { counter, .. } => {
            let mut m = 0u32;
            if *counter > 0 {
                m |= LINUX_POLLIN;
            }
            if *counter < u64::MAX - 1 {
                m |= LINUX_POLLOUT;
            }
            m
        }
        LinuxFd::TimerFd {
            armed,
            next_expiry_tick,
            expirations,
            ..
        } => {
            if *expirations > 0 || (*armed && proc.clock_ticks >= *next_expiry_tick) {
                LINUX_POLLIN
            } else {
                0
            }
        }
        LinuxFd::McpDevice {
            reply_buf,
            reply_pos,
        } => {
            let mut m = LINUX_POLLOUT;
            if *reply_pos < reply_buf.len() {
                m |= LINUX_POLLIN;
            }
            m
        }
        LinuxFd::TcpSocket {
            connected,
            listening,
            rx_buf,
            rx_pos,
            shutdown_wr,
            ..
        } => {
            let mut m = 0u32;
            if *listening || (*connected && *rx_pos < rx_buf.len()) {
                m |= LINUX_POLLIN;
            }
            if *connected && !*shutdown_wr {
                m |= LINUX_POLLOUT;
            }
            m
        }
        LinuxFd::TcpServerConn {
            rx_buf,
            rx_pos,
            replied,
            ..
        } => {
            let mut m = 0u32;
            if *rx_pos < rx_buf.len() {
                m |= LINUX_POLLIN;
            }
            if !*replied {
                m |= LINUX_POLLOUT;
            }
            m
        }
        LinuxFd::UdpSocket { rx_buf, rx_pos, .. } => {
            let mut m = LINUX_POLLOUT;
            if *rx_pos < rx_buf.len() {
                m |= LINUX_POLLIN;
            }
            m
        }
    }
}

#[inline(never)]
fn linux_advance_armed_timers(proc: &mut LinuxProcState) -> bool {
    let mut soonest: Option<u64> = None;
    for slot in proc.fds.iter().flatten() {
        if let LinuxFd::TimerFd {
            armed: true,
            next_expiry_tick,
            expirations: 0,
            ..
        } = slot
            && *next_expiry_tick > proc.clock_ticks
        {
            soonest = Some(match soonest {
                Some(cur) => cur.min(*next_expiry_tick),
                None => *next_expiry_tick,
            });
        }
    }
    if let Some(target) = soonest {
        proc.clock_ticks = target;
        true
    } else {
        false
    }
}

#[inline(never)]
fn linux_poll(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    fds_va: u64,
    nfds: u64,
    allow_wait: bool,
) -> Result<i64, &'static str> {
    let Ok(n) = usize::try_from(nfds) else {
        return Ok(-LINUX_EINVAL);
    };
    if n > BOOT_MAX_FDS {
        return Ok(-LINUX_EINVAL);
    }
    if n == 0 {
        return Ok(0);
    }
    let mut entries = [(0i32, 0u16, 0u16); BOOT_MAX_FDS];
    for (i, slot) in entries.iter_mut().take(n).enumerate() {
        let Some(ptr) = fds_va.checked_add((i * 8) as u64) else {
            return Ok(-LINUX_EFAULT);
        };
        let mut raw = [0u8; 8];
        if let Err(errno) = linux_read_user(enter, ptr, &mut raw)? {
            return Ok(errno);
        }
        let fd = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let events = u16::from_le_bytes([raw[4], raw[5]]);
        *slot = (fd, events, 0);
    }
    let mut ready = 0i64;
    for pass in 0..2 {
        ready = 0;
        for (fd, events, revents) in entries.iter_mut().take(n) {
            if *fd < 0 {
                *revents = 0;
                continue;
            }
            let mask = linux_fd_poll_mask(proc, *fd as usize);
            let want = u32::from(*events) | LINUX_POLLERR | LINUX_POLLHUP | LINUX_POLLNVAL;
            let got = (mask & want) as u16;
            *revents = got;
            if got != 0 {
                ready += 1;
            }
        }
        if ready > 0 || !allow_wait || pass == 1 || !linux_advance_armed_timers(proc) {
            break;
        }
    }
    for (i, (fd, events, revents)) in entries.iter().take(n).enumerate() {
        let Some(ptr) = fds_va.checked_add((i * 8) as u64) else {
            return Ok(-LINUX_EFAULT);
        };
        let mut raw = [0u8; 8];
        raw[0..4].copy_from_slice(&fd.to_le_bytes());
        raw[4..6].copy_from_slice(&events.to_le_bytes());
        raw[6..8].copy_from_slice(&revents.to_le_bytes());
        if let Err(errno) = linux_write_user(enter, ptr, &raw)? {
            return Ok(errno);
        }
    }
    Ok(ready)
}

#[inline(never)]
fn linux_socketpair(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    domain: u64,
    sock_type: u64,
    protocol: u64,
    sv_va: u64,
) -> Result<i64, &'static str> {
    if domain != u64::from(LINUX_AF_UNIX) {
        return Ok(-LINUX_EAFNOSUPPORT);
    }
    let stype = sock_type & 0xFF;
    if stype != LINUX_SOCK_STREAM && stype != LINUX_SOCK_DGRAM {
        return Ok(-LINUX_EPROTONOSUPPORT);
    }
    if protocol != 0 {
        return Ok(-LINUX_EPROTONOSUPPORT);
    }
    let mut free_pipes = [0usize; 2];
    let mut found_p = 0usize;
    for (i, slot) in proc.pipes.iter().enumerate() {
        if slot.is_none() {
            free_pipes[found_p] = i;
            found_p += 1;
            if found_p == 2 {
                break;
            }
        }
    }
    if found_p < 2 {
        return Ok(-LINUX_EMFILE);
    }
    let mut free_fds = [0usize; 2];
    let mut found_f = 0usize;
    for (i, slot) in proc.fds.iter().enumerate() {
        if slot.is_none() {
            free_fds[found_f] = i;
            found_f += 1;
            if found_f == 2 {
                break;
            }
        }
    }
    if found_f < 2 {
        return Ok(-LINUX_EMFILE);
    }
    let mut wire = [0u8; 8];
    wire[0..4].copy_from_slice(&(free_fds[0] as i32).to_le_bytes());
    wire[4..8].copy_from_slice(&(free_fds[1] as i32).to_le_bytes());
    if let Err(errno) = linux_write_user(enter, sv_va, &wire)? {
        return Ok(errno);
    }
    proc.pipes[free_pipes[0]] = Some(LinuxPipe {
        buf: Vec::new(),
        pos: 0,
        readers: 1,
        writers: 1,
    });
    proc.pipes[free_pipes[1]] = Some(LinuxPipe {
        buf: Vec::new(),
        pos: 0,
        readers: 1,
        writers: 1,
    });
    proc.fds[free_fds[0]] = Some(LinuxFd::UnixSocket {
        rx_pipe: free_pipes[0],
        tx_pipe: free_pipes[1],
        shutdown_wr: false,
    });
    proc.fds[free_fds[1]] = Some(LinuxFd::UnixSocket {
        rx_pipe: free_pipes[1],
        tx_pipe: free_pipes[0],
        shutdown_wr: false,
    });
    Ok(0)
}

#[inline(never)]
fn linux_eventfd2(proc: &mut LinuxProcState, initval: u64, flags: u64) -> i64 {
    let allowed = LINUX_EFD_SEMAPHORE | LINUX_O_NONBLOCK | LINUX_O_CLOEXEC;
    if (flags & !allowed) != 0 {
        return -LINUX_EINVAL;
    }
    let init = u64::from(initval as u32);
    proc.alloc_fd(LinuxFd::EventFd {
        counter: init,
        semaphore: (flags & LINUX_EFD_SEMAPHORE) != 0,
        nonblock: (flags & LINUX_O_NONBLOCK) != 0,
    })
    .map_or_else(|e| e, |f| f as i64)
}

#[inline(never)]
fn linux_timerfd_create(proc: &mut LinuxProcState, clockid: u64, flags: u64) -> i64 {
    if clockid != LINUX_CLOCK_REALTIME && clockid != LINUX_CLOCK_MONOTONIC {
        return -LINUX_EINVAL;
    }
    if (flags & !(LINUX_O_NONBLOCK | LINUX_O_CLOEXEC)) != 0 {
        return -LINUX_EINVAL;
    }
    proc.alloc_fd(LinuxFd::TimerFd {
        armed: false,
        interval_ticks: 0,
        next_expiry_tick: 0,
        expirations: 0,
        nonblock: (flags & LINUX_O_NONBLOCK) != 0,
    })
    .map_or_else(|e| e, |f| f as i64)
}

#[inline(never)]
fn linux_timerfd_settime(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    fd: u64,
    flags: u64,
    new_va: u64,
    old_va: u64,
) -> Result<i64, &'static str> {
    if flags > 1 || new_va == 0 {
        return Ok(-LINUX_EINVAL);
    }
    let mut raw = [0u8; 32];
    if let Err(errno) = linux_read_user(enter, new_va, &mut raw)? {
        return Ok(errno);
    }
    let int_sec = i64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let int_nsec = i64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let val_sec = i64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    let val_nsec = i64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ]);
    if int_sec < 0
        || val_sec < 0
        || !(0..1_000_000_000).contains(&int_nsec)
        || !(0..1_000_000_000).contains(&val_nsec)
    {
        return Ok(-LINUX_EINVAL);
    }
    let now = proc.clock_ticks;
    let entry = match proc.fd_mut(fd) {
        Ok(f) => f,
        Err(e) => return Ok(e),
    };
    let LinuxFd::TimerFd {
        armed,
        interval_ticks,
        next_expiry_tick,
        expirations,
        ..
    } = entry
    else {
        return Ok(-LINUX_EINVAL);
    };
    let old_int = *interval_ticks;
    let old_rem = if *armed {
        next_expiry_tick.saturating_sub(now)
    } else {
        0
    };
    let val_nonzero = val_sec > 0 || val_nsec > 0;
    let int_nonzero = int_sec > 0 || int_nsec > 0;
    if val_nonzero {
        let delta = (val_sec as u64)
            .saturating_mul(1000)
            .saturating_add((val_nsec as u64).div_ceil(1_000_000))
            .max(1);
        *armed = true;
        *next_expiry_tick = now.saturating_add(delta);
        *interval_ticks = if int_nonzero {
            (int_sec as u64)
                .saturating_mul(1000)
                .saturating_add((int_nsec as u64).div_ceil(1_000_000))
                .max(1)
        } else {
            0
        };
        *expirations = 0;
    } else {
        *armed = false;
        *interval_ticks = 0;
        *next_expiry_tick = 0;
        *expirations = 0;
    }
    if old_va != 0 {
        let mut old_raw = [0u8; 32];
        old_raw[0..8].copy_from_slice(&((old_int / 1000) as i64).to_le_bytes());
        old_raw[8..16].copy_from_slice(&(((old_int % 1000) * 1_000_000) as i64).to_le_bytes());
        old_raw[16..24].copy_from_slice(&((old_rem / 1000) as i64).to_le_bytes());
        old_raw[24..32].copy_from_slice(&(((old_rem % 1000) * 1_000_000) as i64).to_le_bytes());
        if let Err(errno) = linux_write_user(enter, old_va, &old_raw)? {
            return Ok(errno);
        }
    }
    Ok(0)
}

#[inline(never)]
fn linux_timerfd_gettime(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    fd: u64,
    cur_va: u64,
) -> Result<i64, &'static str> {
    if cur_va == 0 {
        return Ok(-LINUX_EFAULT);
    }
    let now = proc.clock_ticks;
    let entry = match proc.fd_mut(fd) {
        Ok(f) => f,
        Err(e) => return Ok(e),
    };
    let LinuxFd::TimerFd {
        armed,
        interval_ticks,
        next_expiry_tick,
        ..
    } = entry
    else {
        return Ok(-LINUX_EINVAL);
    };
    let int_t = *interval_ticks;
    let rem_t = if *armed {
        next_expiry_tick.saturating_sub(now)
    } else {
        0
    };
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&((int_t / 1000) as i64).to_le_bytes());
    raw[8..16].copy_from_slice(&(((int_t % 1000) * 1_000_000) as i64).to_le_bytes());
    raw[16..24].copy_from_slice(&((rem_t / 1000) as i64).to_le_bytes());
    raw[24..32].copy_from_slice(&(((rem_t % 1000) * 1_000_000) as i64).to_le_bytes());
    match linux_write_user(enter, cur_va, &raw)? {
        Ok(()) => Ok(0),
        Err(errno) => Ok(errno),
    }
}

#[inline(never)]
fn linux_epoll_create1(proc: &mut LinuxProcState, flags: u64) -> i64 {
    if (flags & !LINUX_O_CLOEXEC) != 0 {
        return -LINUX_EINVAL;
    }
    let Some(ep_slot) = proc.epolls.iter().position(Option::is_none) else {
        return -LINUX_EMFILE;
    };
    match proc.alloc_fd(LinuxFd::Epoll(ep_slot)) {
        Ok(fd) => {
            proc.epolls[ep_slot] = Some(LinuxEpollTable::new());
            fd as i64
        }
        Err(e) => e,
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_epoll_ctl(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    isa: TargetIsa,
    epfd: u64,
    op: u64,
    target_fd: u64,
    event_va: u64,
) -> Result<i64, &'static str> {
    let Ok(ep_idx) = usize::try_from(epfd) else {
        return Ok(-LINUX_EBADF);
    };
    let Some(&LinuxFd::Epoll(ep_slot)) = proc.fds.get(ep_idx).and_then(Option::as_ref) else {
        return Ok(if ep_idx < BOOT_MAX_FDS && proc.fds[ep_idx].is_some() {
            -LINUX_EINVAL
        } else {
            -LINUX_EBADF
        });
    };
    let Ok(t_idx) = usize::try_from(target_fd) else {
        return Ok(-LINUX_EBADF);
    };
    if t_idx >= BOOT_MAX_FDS || proc.fds[t_idx].is_none() {
        return Ok(-LINUX_EBADF);
    }
    if t_idx == ep_idx {
        return Ok(-LINUX_EINVAL);
    }
    let ev_pair = if op == LINUX_EPOLL_CTL_ADD || op == LINUX_EPOLL_CTL_MOD {
        if event_va == 0 {
            return Ok(-LINUX_EFAULT);
        }
        let (ev_size, ev_off, data_off) = match isa {
            TargetIsa::X86_64 => (
                linux_abi::x86_64::layout::epoll_event::STRIDE,
                linux_abi::x86_64::layout::epoll_event::EVENTS_OFFSET,
                linux_abi::x86_64::layout::epoll_event::DATA_OFFSET,
            ),
            TargetIsa::Aarch64 => (
                linux_abi::aarch64::layout::epoll_event::STRIDE,
                linux_abi::aarch64::layout::epoll_event::EVENTS_OFFSET,
                linux_abi::aarch64::layout::epoll_event::DATA_OFFSET,
            ),
        };
        let mut raw = [0u8; linux_abi::aarch64::layout::epoll_event::STRIDE];
        if let Err(errno) = linux_read_user(enter, event_va, &mut raw[..ev_size])? {
            return Ok(errno);
        }
        let events = u32::from_le_bytes([
            raw[ev_off],
            raw[ev_off + 1],
            raw[ev_off + 2],
            raw[ev_off + 3],
        ]);
        let data = u64::from_le_bytes([
            raw[data_off],
            raw[data_off + 1],
            raw[data_off + 2],
            raw[data_off + 3],
            raw[data_off + 4],
            raw[data_off + 5],
            raw[data_off + 6],
            raw[data_off + 7],
        ]);
        Some((events, data))
    } else {
        None
    };
    let Some(table) = proc.epolls.get_mut(ep_slot).and_then(Option::as_mut) else {
        return Ok(-LINUX_EINVAL);
    };
    let existing = table
        .entries
        .iter()
        .position(|e| matches!(e, Some(x) if usize::from(x.fd) == t_idx));
    match op {
        LINUX_EPOLL_CTL_ADD => {
            if existing.is_some() {
                return Ok(-LINUX_EEXIST);
            }
            let Some(free) = table.entries.iter().position(Option::is_none) else {
                return Ok(-LINUX_ENOSPC);
            };
            let (events, data) = ev_pair.unwrap_or((0, 0));
            table.entries[free] = Some(LinuxEpollEntry {
                fd: t_idx as u16,
                events,
                data,
            });
            Ok(0)
        }
        LINUX_EPOLL_CTL_MOD => {
            let Some(pos) = existing else {
                return Ok(-LINUX_ENOENT);
            };
            let (events, data) = ev_pair.unwrap_or((0, 0));
            table.entries[pos] = Some(LinuxEpollEntry {
                fd: t_idx as u16,
                events,
                data,
            });
            Ok(0)
        }
        LINUX_EPOLL_CTL_DEL => {
            let Some(pos) = existing else {
                return Ok(-LINUX_ENOENT);
            };
            table.entries[pos] = None;
            Ok(0)
        }
        _ => Ok(-LINUX_EINVAL),
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_epoll_wait(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    isa: TargetIsa,
    epfd: u64,
    events_va: u64,
    maxevents: u64,
    timeout_ms: i64,
) -> Result<i64, &'static str> {
    let Ok(max_ev) = usize::try_from(maxevents) else {
        return Ok(-LINUX_EINVAL);
    };
    if max_ev == 0 || max_ev > BOOT_EPOLL_MAX_ENTRIES {
        return Ok(-LINUX_EINVAL);
    }
    let Ok(ep_idx) = usize::try_from(epfd) else {
        return Ok(-LINUX_EBADF);
    };
    let Some(&LinuxFd::Epoll(ep_slot)) = proc.fds.get(ep_idx).and_then(Option::as_ref) else {
        return Ok(if ep_idx < BOOT_MAX_FDS && proc.fds[ep_idx].is_some() {
            -LINUX_EINVAL
        } else {
            -LINUX_EBADF
        });
    };
    let Some(table) = proc.epolls.get(ep_slot).and_then(Option::as_ref).copied() else {
        return Ok(-LINUX_EINVAL);
    };
    let mut ready = [(0u32, 0u64); BOOT_EPOLL_MAX_ENTRIES];
    let mut count = 0usize;
    for pass in 0..2 {
        count = 0;
        for entry in table.entries.iter().flatten() {
            if count >= max_ev {
                break;
            }
            let mask = linux_fd_poll_mask(proc, usize::from(entry.fd));
            if (mask & LINUX_POLLNVAL) != 0 {
                continue;
            }
            let want = entry.events | LINUX_POLLERR | LINUX_POLLHUP;
            let got = mask & want;
            if got != 0 {
                ready[count] = (got, entry.data);
                count += 1;
            }
        }
        if count > 0 || timeout_ms == 0 || pass == 1 || !linux_advance_armed_timers(proc) {
            break;
        }
    }
    let (ev_size, ev_off, data_off) = match isa {
        TargetIsa::X86_64 => (
            linux_abi::x86_64::layout::epoll_event::STRIDE,
            linux_abi::x86_64::layout::epoll_event::EVENTS_OFFSET,
            linux_abi::x86_64::layout::epoll_event::DATA_OFFSET,
        ),
        TargetIsa::Aarch64 => (
            linux_abi::aarch64::layout::epoll_event::STRIDE,
            linux_abi::aarch64::layout::epoll_event::EVENTS_OFFSET,
            linux_abi::aarch64::layout::epoll_event::DATA_OFFSET,
        ),
    };
    for (i, &(events, data)) in ready.iter().take(count).enumerate() {
        let Some(ptr) = events_va.checked_add((i * ev_size) as u64) else {
            return Ok(-LINUX_EFAULT);
        };
        let mut raw = [0u8; linux_abi::aarch64::layout::epoll_event::STRIDE];
        raw[ev_off..ev_off + 4].copy_from_slice(&events.to_le_bytes());
        raw[data_off..data_off + 8].copy_from_slice(&data.to_le_bytes());
        if let Err(errno) = linux_write_user(enter, ptr, &raw[..ev_size])? {
            return Ok(errno);
        }
    }
    Ok(count as i64)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn linux_dispatch_syscall<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mut services: Option<&mut I>,
    isa: TargetIsa,
    nr: u64,
    args: [u64; 6],
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    let Some(call) = decode_linux_syscall(isa, nr) else {
        return Ok(-LINUX_ENOSYS);
    };
    match call {
        LinuxSyscall::Getpid | LinuxSyscall::SetTidAddress => Ok(proc.pid as i64),
        LinuxSyscall::Getppid => Ok(1),
        LinuxSyscall::Getuid
        | LinuxSyscall::Geteuid
        | LinuxSyscall::Getgid
        | LinuxSyscall::Getegid => Ok(1000),
        LinuxSyscall::Brk => {
            let req = args[0];
            if req != 0 && req >= proc.brk_base && req <= proc.brk_limit {
                proc.brk_cur = req;
            }
            Ok(proc.brk_cur as i64)
        }
        LinuxSyscall::Uname => linux_uname(enter, isa, args[0], budget),
        LinuxSyscall::Getcwd => linux_getcwd(enter, proc, args[0], args[1]),
        LinuxSyscall::Chdir => linux_chdir(enter, proc, services, args[0], budget),
        LinuxSyscall::Mmap => linux_mmap(
            enter, proc, services, args[0], args[1], args[2], args[3], args[4], args[5],
        ),
        LinuxSyscall::Munmap => linux_munmap(enter, proc, args[0], args[1]),
        LinuxSyscall::Getrandom => {
            // Published `getrandom(2)` flag bits: GRND_NONBLOCK (1), GRND_RANDOM (2), GRND_INSECURE (4).
            const GRND_NONBLOCK: u64 = 0x0001;
            const GRND_RANDOM: u64 = 0x0002;
            const GRND_INSECURE: u64 = 0x0004;
            let flags = args[2];
            if (flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE)) != 0
                || (flags & (GRND_RANDOM | GRND_INSECURE)) == (GRND_RANDOM | GRND_INSECURE)
            {
                return Ok(-LINUX_EINVAL);
            }
            if proc.csprng.is_none() {
                return Ok(-LINUX_EAGAIN);
            }
            let len = usize::try_from(args[1]).unwrap_or(256).min(256);
            if len == 0 {
                return Ok(0);
            }
            let Some(mut tmp) = alloc_zeroed_buf(len, budget) else {
                return Ok(-LINUX_ENOMEM);
            };
            let res = match fos_kernel_crypto::csprng::getrandom_checked(
                proc.csprng.as_mut(),
                &mut tmp,
            ) {
                Ok(n) => match linux_write_user(enter, args[0], &tmp[..n])? {
                    Ok(()) => Ok(n as i64),
                    Err(errno) => Ok(errno),
                },
                Err(fos_kernel_crypto::csprng::CsprngError::NoEntropySeed) => Ok(-LINUX_EAGAIN),
                Err(fos_kernel_crypto::csprng::CsprngError::RequestTooLarge) => Ok(-LINUX_EINVAL),
            };
            fos_kernel_crypto::sha256::wipe_bytes(&mut tmp);
            res
        }
        LinuxSyscall::Openat => linux_openat(
            enter, proc, services, isa, args[0], args[1], args[2], budget,
        ),
        LinuxSyscall::Close => {
            let Ok(idx) = usize::try_from(args[0]) else {
                return Ok(-LINUX_EBADF);
            };
            let flush_rc = linux_flush_server_reply(proc, services, idx);
            if !proc.close_fd_index(idx) {
                return Ok(-LINUX_EBADF);
            }
            Ok(flush_rc)
        }
        LinuxSyscall::Stat | LinuxSyscall::Lstat => linux_newfstatat(
            enter,
            proc,
            services,
            isa,
            LINUX_AT_FDCWD as u64,
            args[0],
            args[1],
            0,
            budget,
        ),
        LinuxSyscall::Newfstatat => linux_newfstatat(
            enter, proc, services, isa, args[0], args[1], args[2], args[3], budget,
        ),
        LinuxSyscall::Fstat => {
            let st = match linux_stat_of_fd(proc, args[0]) {
                Ok(s) => s,
                Err(e) => return Ok(e),
            };
            linux_encode_stat(enter, isa, args[1], st)
        }
        LinuxSyscall::Getdents64 => linux_getdents64(enter, proc, args[0], args[1], args[2]),
        LinuxSyscall::Mkdir => linux_mkdirat(
            enter,
            proc,
            services,
            LINUX_AT_FDCWD as u64,
            args[0],
            budget,
        ),
        LinuxSyscall::Mkdirat => linux_mkdirat(enter, proc, services, args[0], args[1], budget),
        LinuxSyscall::Unlink => linux_unlinkat(
            enter,
            proc,
            services,
            LINUX_AT_FDCWD as u64,
            args[0],
            0,
            budget,
        ),
        LinuxSyscall::Rmdir => linux_unlinkat(
            enter,
            proc,
            services,
            LINUX_AT_FDCWD as u64,
            args[0],
            LINUX_AT_REMOVEDIR,
            budget,
        ),
        LinuxSyscall::Unlinkat => {
            linux_unlinkat(enter, proc, services, args[0], args[1], args[2], budget)
        }
        LinuxSyscall::Rename => linux_renameat(
            enter,
            proc,
            services,
            LINUX_AT_FDCWD as u64,
            args[0],
            LINUX_AT_FDCWD as u64,
            args[1],
            0,
            budget,
        ),
        LinuxSyscall::Renameat => linux_renameat(
            enter, proc, services, args[0], args[1], args[2], args[3], 0, budget,
        ),
        LinuxSyscall::Renameat2 => linux_renameat(
            enter, proc, services, args[0], args[1], args[2], args[3], args[4], budget,
        ),
        LinuxSyscall::Faccessat => {
            linux_faccessat(enter, proc, services, args[0], args[1], args[2], budget)
        }
        LinuxSyscall::Pipe => linux_pipe2(enter, proc, args[0], 0),
        LinuxSyscall::Pipe2 => linux_pipe2(enter, proc, args[0], args[1]),
        LinuxSyscall::Socketpair => {
            linux_socketpair(enter, proc, args[0], args[1], args[2], args[3])
        }
        LinuxSyscall::Poll => linux_poll(enter, proc, args[0], args[1], (args[2] as i32) != 0),
        LinuxSyscall::Ppoll => {
            let allow_wait = if args[2] == 0 {
                true
            } else {
                let mut ts = [0u8; 16];
                if let Err(errno) = linux_read_user(enter, args[2], &mut ts)? {
                    return Ok(errno);
                }
                ts.iter().any(|&b| b != 0)
            };
            linux_poll(enter, proc, args[0], args[1], allow_wait)
        }
        LinuxSyscall::Eventfd => Ok(linux_eventfd2(proc, args[0], 0)),
        LinuxSyscall::Eventfd2 => Ok(linux_eventfd2(proc, args[0], args[1])),
        LinuxSyscall::TimerfdCreate => Ok(linux_timerfd_create(proc, args[0], args[1])),
        LinuxSyscall::TimerfdSettime => {
            linux_timerfd_settime(enter, proc, args[0], args[1], args[2], args[3])
        }
        LinuxSyscall::TimerfdGettime => linux_timerfd_gettime(enter, proc, args[0], args[1]),
        LinuxSyscall::EpollCreate1 => Ok(linux_epoll_create1(proc, args[0])),
        LinuxSyscall::EpollCtl => {
            linux_epoll_ctl(enter, proc, isa, args[0], args[1], args[2], args[3])
        }
        LinuxSyscall::EpollWait | LinuxSyscall::EpollPwait => linux_epoll_wait(
            enter,
            proc,
            isa,
            args[0],
            args[1],
            args[2],
            i64::from(args[3] as i32),
        ),
        LinuxSyscall::Dup => Ok(linux_dup_fd(proc, args[0], None, 0, false, budget)),
        LinuxSyscall::Dup2 => Ok(linux_dup_fd(proc, args[0], Some(args[1]), 0, false, budget)),
        LinuxSyscall::Dup3 => {
            if (args[2] & !LINUX_O_CLOEXEC) != 0 {
                return Ok(-LINUX_EINVAL);
            }
            Ok(linux_dup_fd(proc, args[0], Some(args[1]), 0, true, budget))
        }
        LinuxSyscall::Fcntl => Ok(linux_fcntl(proc, args[0], args[1], args[2], budget)),
        LinuxSyscall::Ioctl => match proc.fd_mut(args[0]) {
            Ok(_) => Ok(-LINUX_ENOTTY),
            Err(e) => Ok(e),
        },
        LinuxSyscall::ClockGettime => linux_clock_gettime(enter, proc, args[0], args[1]),
        LinuxSyscall::RtSigaction => {
            if args[3] != 8 || args[0] == 0 || args[0] > 64 {
                return Ok(-LINUX_EINVAL);
            }
            if args[2] != 0 {
                let zeros = [0u8; 32];
                if let Err(errno) = linux_write_user(enter, args[2], &zeros)? {
                    return Ok(errno);
                }
            }
            Ok(0)
        }
        LinuxSyscall::RtSigprocmask => {
            linux_rt_sigprocmask(enter, proc, args[0], args[1], args[2], args[3])
        }
        LinuxSyscall::Prctl => linux_prctl(
            enter, proc, services, args[0], args[1], args[2], args[3], args[4], budget,
        ),
        LinuxSyscall::ArchPrctl => linux_arch_prctl(enter, proc, args[0], args[1]),
        LinuxSyscall::Seccomp => {
            linux_seccomp(enter, proc, services, args[0], args[1], args[2], budget)
        }
        LinuxSyscall::LandlockCreateRuleset => {
            linux_landlock_create_ruleset(enter, proc, args[0], args[1], args[2])
        }
        LinuxSyscall::LandlockAddRule => {
            linux_landlock_add_rule(enter, proc, args[0], args[1], args[2], args[3])
        }
        LinuxSyscall::LandlockRestrictSelf => Ok(linux_landlock_restrict_self(
            proc, services, args[0], args[1], budget,
        )),
        LinuxSyscall::Read => linux_read_fd(
            enter, proc, services, args[0], args[1], args[2], None, budget,
        ),
        LinuxSyscall::Pread64 => linux_read_fd(
            enter,
            proc,
            services,
            args[0],
            args[1],
            args[2],
            Some(args[3] as i64),
            budget,
        ),
        LinuxSyscall::Write => linux_write_fd(
            enter, proc, services, args[0], args[1], args[2], None, budget,
        ),
        LinuxSyscall::Pwrite64 => linux_write_fd(
            enter,
            proc,
            services,
            args[0],
            args[1],
            args[2],
            Some(args[3] as i64),
            budget,
        ),
        LinuxSyscall::Readv | LinuxSyscall::Writev => {
            let is_write = call == LinuxSyscall::Writev;
            let Ok(cnt) = usize::try_from(args[2]) else {
                return Ok(-LINUX_EINVAL);
            };
            if cnt > 16 {
                return Ok(-LINUX_EINVAL);
            }
            let mut total = 0i64;
            for idx in 0..cnt {
                let mut iov = [0u8; 16];
                let Some(ptr) = args[1].checked_add((idx * 16) as u64) else {
                    return Ok(-LINUX_EFAULT);
                };
                if let Err(errno) = linux_read_user(enter, ptr, &mut iov)? {
                    return Ok(if total > 0 { total } else { errno });
                }
                let base = u64::from_le_bytes([
                    iov[0], iov[1], iov[2], iov[3], iov[4], iov[5], iov[6], iov[7],
                ]);
                let len = u64::from_le_bytes([
                    iov[8], iov[9], iov[10], iov[11], iov[12], iov[13], iov[14], iov[15],
                ]);
                if len == 0 {
                    continue;
                }
                let res = if is_write {
                    linux_write_fd(
                        enter,
                        proc,
                        services.as_deref_mut(),
                        args[0],
                        base,
                        len,
                        None,
                        budget,
                    )?
                } else {
                    linux_read_fd(
                        enter,
                        proc,
                        services.as_deref_mut(),
                        args[0],
                        base,
                        len,
                        None,
                        budget,
                    )?
                };
                if res < 0 {
                    return Ok(if total > 0 { total } else { res });
                }
                total += res;
                if (res as u64) < len {
                    break;
                }
            }
            Ok(total)
        }
        LinuxSyscall::Lseek => {
            let entry = match proc.fd_mut(args[0]) {
                Ok(f) => f,
                Err(e) => return Ok(e),
            };
            let (cur, len) = match entry {
                LinuxFd::StaticFile { data, pos } => (pos, data.len()),
                LinuxFd::Ext4File { buf, pos, .. } => (pos, buf.len()),
                _ => return Ok(-LINUX_ESPIPE),
            };
            let base = match args[2] {
                LINUX_SEEK_SET => 0i64,
                LINUX_SEEK_CUR => *cur as i64,
                LINUX_SEEK_END => len as i64,
                _ => return Ok(-LINUX_EINVAL),
            };
            let Some(next) = base.checked_add(args[1] as i64) else {
                return Ok(-LINUX_EINVAL);
            };
            if next < 0 {
                return Ok(-LINUX_EINVAL);
            }
            *cur = next as usize;
            Ok(next)
        }
        LinuxSyscall::Ftruncate => {
            let new_len = match usize::try_from(args[1]) {
                Ok(n) if n <= EXT4_MAX_FILE_BYTES => n,
                _ => return Ok(-LINUX_EINVAL),
            };
            let entry = match proc.fd_mut(args[0]) {
                Ok(f) => f,
                Err(e) => return Ok(e),
            };
            let LinuxFd::Ext4File {
                buf,
                writable,
                dirty,
                ..
            } = entry
            else {
                return Ok(-LINUX_EINVAL);
            };
            if !*writable {
                return Ok(-LINUX_EBADF);
            }
            if new_len <= buf.len() {
                buf.truncate(new_len);
            } else {
                let Some(mut grown) = alloc_zeroed_buf(new_len, budget) else {
                    return Ok(-LINUX_ENOMEM);
                };
                grown[..buf.len()].copy_from_slice(buf.as_slice());
                *buf = grown;
            }
            *dirty = true;
            Ok(0)
        }
        LinuxSyscall::Fsync | LinuxSyscall::Fdatasync => {
            Ok(linux_fsync(proc, services, args[0], budget))
        }
        LinuxSyscall::Socket => {
            if args[0] != u64::from(LINUX_AF_INET) {
                return Ok(-LINUX_EAFNOSUPPORT);
            }
            let stype = args[1] & 0xFF;
            if stype == LINUX_SOCK_STREAM {
                if args[2] != 0 && args[2] != 6 {
                    return Ok(-LINUX_EPROTONOSUPPORT);
                }
                Ok(proc
                    .alloc_fd(LinuxFd::TcpSocket {
                        remote_port: 0,
                        connected: false,
                        bound_port: 0,
                        listening: false,
                        accept_seq: 0,
                        tx_buf: Vec::new(),
                        rx_buf: Vec::new(),
                        rx_pos: 0,
                        exchanged: false,
                        shutdown_wr: false,
                    })
                    .map_or_else(|e| e, |f| f as i64))
            } else if stype == LINUX_SOCK_DGRAM {
                if args[2] != 0 && args[2] != 17 {
                    return Ok(-LINUX_EPROTONOSUPPORT);
                }
                Ok(proc
                    .alloc_fd(LinuxFd::UdpSocket {
                        remote_ip: [0; 4],
                        remote_port: 0,
                        connected: false,
                        rx_buf: Vec::new(),
                        rx_pos: 0,
                        last_peer_ip: [0; 4],
                        last_peer_port: 0,
                    })
                    .map_or_else(|e| e, |f| f as i64))
            } else {
                Ok(-LINUX_EPROTONOSUPPORT)
            }
        }
        LinuxSyscall::Connect => {
            linux_connect(enter, proc, services, args[0], args[1], args[2], budget)
        }
        LinuxSyscall::Bind => linux_bind(enter, proc, services, args[0], args[1], args[2]),
        LinuxSyscall::Listen => Ok(linux_listen(proc, args[0])),
        LinuxSyscall::Accept => {
            linux_accept(enter, proc, services, args[0], args[1], args[2], 0, budget)
        }
        LinuxSyscall::Accept4 => linux_accept(
            enter, proc, services, args[0], args[1], args[2], args[3], budget,
        ),
        LinuxSyscall::Getsockname => linux_getsock_or_peer_name(
            enter,
            proc,
            services.as_deref(),
            args[0],
            args[1],
            args[2],
            false,
        ),
        LinuxSyscall::Getpeername => linux_getsock_or_peer_name(
            enter,
            proc,
            services.as_deref(),
            args[0],
            args[1],
            args[2],
            true,
        ),
        LinuxSyscall::Setsockopt => match proc.fd_mut(args[0]) {
            Ok(
                LinuxFd::TcpSocket { .. }
                | LinuxFd::TcpServerConn { .. }
                | LinuxFd::UdpSocket { .. }
                | LinuxFd::UnixSocket { .. },
            ) => Ok(0),
            Ok(_) => Ok(-LINUX_ENOTSOCK),
            Err(e) => Ok(e),
        },
        LinuxSyscall::Getsockopt => match proc.fd_mut(args[0]) {
            Ok(
                LinuxFd::TcpSocket { .. }
                | LinuxFd::TcpServerConn { .. }
                | LinuxFd::UdpSocket { .. }
                | LinuxFd::UnixSocket { .. },
            ) => {
                if args[3] != 0 {
                    let zeros = [0u8; 4];
                    if let Err(errno) = linux_write_user(enter, args[3], &zeros)? {
                        return Ok(errno);
                    }
                }
                if args[4] != 0
                    && let Err(errno) = linux_write_user(enter, args[4], &4u32.to_le_bytes())?
                {
                    return Ok(errno);
                }
                Ok(0)
            }
            Ok(_) => Ok(-LINUX_ENOTSOCK),
            Err(e) => Ok(e),
        },
        LinuxSyscall::Sendto => linux_sendto(
            enter, proc, services, args[0], args[1], args[2], args[4], args[5], budget,
        ),
        LinuxSyscall::Recvfrom => linux_recvfrom(
            enter, proc, services, args[0], args[1], args[2], args[4], args[5], budget,
        ),
        LinuxSyscall::Shutdown => {
            let Ok(idx) = usize::try_from(args[0]) else {
                return Ok(-LINUX_EBADF);
            };
            if matches!(
                proc.fds.get(idx).and_then(Option::as_ref),
                Some(LinuxFd::TcpServerConn { .. })
            ) {
                return match args[1] {
                    0 => Ok(0),
                    1 | 2 => Ok(linux_flush_server_reply(proc, services, idx)),
                    _ => Ok(-LINUX_EINVAL),
                };
            }
            let entry = match proc.fd_mut(args[0]) {
                Ok(f) => f,
                Err(e) => return Ok(e),
            };
            if let LinuxFd::UnixSocket { shutdown_wr, .. } = entry {
                return match args[1] {
                    0 => Ok(0),
                    1 | 2 => {
                        *shutdown_wr = true;
                        Ok(0)
                    }
                    _ => Ok(-LINUX_EINVAL),
                };
            }
            let LinuxFd::TcpSocket {
                connected,
                shutdown_wr,
                ..
            } = entry
            else {
                return Ok(-LINUX_EINVAL);
            };
            if !*connected {
                return Ok(-LINUX_ENOTCONN);
            }
            match args[1] {
                0 => Ok(0),
                1 | 2 => {
                    *shutdown_wr = true;
                    Ok(0)
                }
                _ => Ok(-LINUX_EINVAL),
            }
        }
        LinuxSyscall::SchedYield | LinuxSyscall::Exit | LinuxSyscall::ExitGroup => Ok(0),
        other => match linux_abi::syscall_meta(other).disposition {
            linux_abi::SyscallDisposition::Refused("EPERM") => Ok(-LINUX_EPERM),
            _ => Ok(-LINUX_ENOSYS),
        },
    }
}

/// Run one unmodified static Linux ELF64 instance inside a funded child region
/// under `Personality::Linux` (`FOS-INV-10`, `FOS-INV-11`, `FOS-INV-26`).
/// The native syscall gateway is never mapped (`image.gateway == 0`), zero
/// native handles are exposed (`initial_handle == 0`, `service_handle == 0`),
/// every trap is verified via `GatewayDispatcher` as `RouteToGraft`, and
/// `supervise=restart` kills at the first `sched_yield`, wiping all unflushed
/// dirty ext4 buffers with the region before a fresh instance starts.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn run_linux_instance<I: LoadedIo>(
    sched: &mut Scheduler<'_>,
    evidence: &mut EvidenceRuntime,
    enter: &mut LoadedEntry<'_>,
    composed: ComposedProgram<'_>,
    isa: TargetIsa,
    thread: u64,
    (rights, mut supervisor): (Rights, Option<&mut LoadedSupervisor<'_>>),
    dead: Option<DeadInstance>,
    mut services: Option<&mut I>,
    csprng: Option<fos_kernel_crypto::csprng::ProcessCsprng>,
    budget: &mut AllocBudget,
) -> Result<Instance, &'static str> {
    const REGION: &str = "reason=loaded_region";
    const SCHED: &str = "reason=loaded_schedule";
    const KILL: &str = "reason=loaded_kill";
    let (image, mmap) = (composed.image, composed.mmap);
    if !image.is_linux()
        || image.gateway != 0
        || image.initial_handle != 0
        || image.service_handle != 0
    {
        return Err("reason=loaded_gateway");
    }
    let kill = thread == KILLED_THREAD;
    let (handles, held) = grant_loaded(sched, rights, budget)?;
    let child = handles.child;
    if let Some(supervisor) = supervisor.as_deref_mut() {
        supervisor.bind(child)?;
    }
    if let Some(dead_inst) = dead {
        let old = dead_inst.handles;
        let root = sched.regions().map_err(|_| REGION)?;
        if old.table == handles.table
            || old.child == child
            || root
                .objects
                .read_value(&root.core, old.table, old.issued)
                .is_ok()
            || root
                .objects
                .authorize(&root.core, old.table, old.issued, None, Rights::NONE)
                .is_ok()
        {
            return Err(KILL);
        }
    }
    let brk_base = if mmap.0 != 0 {
        mmap.0
    } else {
        image
            .image_spans()
            .filter(|span| span.access == PageAccess::ReadWrite)
            .map(LoadedSpan::end)
            .max()
            .unwrap_or(0)
    };
    let mut proc_box = alloc_linux_proc_state(
        thread,
        brk_base,
        brk_base,
        mmap,
        services.as_deref().and_then(|s| s.os_release()),
        csprng,
        budget,
    )?;
    sched
        .spawn_thread(
            ThreadSpec {
                id: thread,
                home_region: child,
                group: 1,
                base_priority: 4,
                budget_ceiling: LOADED_GRANT.priority_ceiling,
                lane: LaneKind::Ready,
                deadline_ns: None,
                cancel_severity: 0,
                initial_cpu: 0,
                home_node: 0,
                pinned: true,
                budget: BudgetMode::Own {
                    remaining_ns: LOADED_CALL_COUNT,
                    exhaustion: ExhaustionPolicy::Fail,
                },
            },
            budget,
            &NoopYield,
        )
        .map_err(|_| SCHED)?;
    let running = |sched: &Scheduler, action: &DispatchAction| {
        matches!(
            action,
            DispatchAction::Switch {
                to,
                lane: LaneKind::Ready,
                ..
            } if *to == thread
        ) && sched.thread(thread).is_ok_and(|t| {
            t.home_region == child && matches!(t.state, ThreadState::Running { cpu: 0, .. })
        })
    };
    let dispatch = sched
        .dispatch_cpu(0, budget, &NoopYield)
        .map_err(|_| SCHED)?;
    if !running(sched, &dispatch) {
        return Err(SCHED);
    }
    composed.stage(enter)?;
    drop(composed);
    let mut stop = enter(LoadedStep::Start(&image))?;
    let mut dispatcher = GatewayDispatcher::new();
    let mut space: Option<ProcessSpace> = None;
    let mut calls = 0u64;
    let outcome = loop {
        let LoadedStop::LinuxSyscall {
            root,
            instruction,
            nr,
            args,
            exit_status,
            is_yield,
        } = stop
        else {
            break Err("reason=loaded_refused");
        };
        if !image.exec_contains(instruction) {
            break Err("reason=loaded_gateway");
        }
        let bound_space = match space.as_mut() {
            Some(s) => {
                if s.as_id != root {
                    break Err("reason=loaded_gateway");
                }
                s
            }
            None => {
                if root == 0 || !root.is_multiple_of(4096) {
                    break Err("reason=loaded_gateway");
                }
                let Ok(created) = ProcessSpace::new(root, Personality::Linux, None) else {
                    break Err("reason=loaded_gateway");
                };
                space.insert(created)
            }
        };
        if calls >= LOADED_CALL_COUNT
            || sched
                .region_step(RegionOp::SpendCpu(child, 1), budget)
                .is_err()
        {
            break Err("reason=loaded_accounting");
        }
        calls += 1;
        let request = TrapRequest {
            trap_pc: instruction,
            observed_mapping_id: 0,
            observed_as_gen: 1,
            abi_version: 0,
            call_number: nr as u32,
            handle: 0,
            arg_size_bytes: 0,
            unknown_tail_nonzero: false,
            reserved_flags: 0,
            call_deadline_expired: false,
            cx_deadline_expired: false,
            audit_degraded: evidence.audit_degraded(),
            ring_gen_operand: None,
        };
        if !matches!(
            dispatcher.dispatch_trap(bound_space, &request),
            TrapDisposition::RouteToGraft {
                raw_registers_preserved: true,
                ..
            }
        ) || dispatcher.privileged_dispatches() != 0
        {
            break Err("reason=loaded_gateway");
        }
        // `GFT.17 G2`: evaluate stacked classic BPF (`cBPF`) seccomp filters BEFORE
        // syscall decoding or dispatch!
        if let Some(proc_state) = proc_box.first_mut()
            && !proc_state.sandbox.seccomp_filters.is_empty()
        {
            let arch = match isa {
                TargetIsa::X86_64 => linux_abi::x86_64::audit::AUDIT_ARCH,
                TargetIsa::Aarch64 => linux_abi::aarch64::audit::AUDIT_ARCH,
            };
            let sdata = SeccompData {
                nr: nr as u32,
                arch,
                instruction_pointer: instruction,
                args,
            };
            let raw_action = proc_state.sandbox.eval_seccomp(&sdata);
            let act = raw_action & SECCOMP_RET_ACTION_FULL;
            let data = (raw_action & SECCOMP_RET_DATA) as u16;
            match act {
                SECCOMP_RET_ALLOW => {}
                SECCOMP_RET_LOG => {
                    let mut tbuf = [0u8; 24];
                    let mut bs = BoundedSlice::new(&mut tbuf);
                    bs.push_bytes(b"seccomp_log:");
                    bs.push_u64(nr);
                    let target = core::str::from_utf8(bs.as_slice()).unwrap_or("seccomp_log");
                    if linux_witness_record(
                        services.as_deref_mut(),
                        WITNESS_KIND_SANDBOX_LOAD,
                        WITNESS_DECISION_ALLOW,
                        0,
                        target,
                    )
                    .is_err()
                    {
                        break Err("reason=loaded_refused");
                    }
                }
                SECCOMP_RET_ERRNO => {
                    proc_state.sandbox.seccomp_denies += 1;
                    let mut tbuf = [0u8; 28];
                    let mut bs = BoundedSlice::new(&mut tbuf);
                    bs.push_bytes(b"seccomp_errno:");
                    bs.push_u64(nr);
                    let target = core::str::from_utf8(bs.as_slice()).unwrap_or("seccomp_errno");
                    if linux_witness_record(
                        services.as_deref_mut(),
                        WITNESS_KIND_POLICY_DENY,
                        WITNESS_DECISION_DENY,
                        data as u8,
                        target,
                    )
                    .is_err()
                    {
                        break Err("reason=loaded_refused");
                    }
                    let errno_ret = -(i64::from(data));
                    stop = enter(LoadedStep::AfterLinuxSyscall(errno_ret as u64))?;
                    continue;
                }
                // SECCOMP_RET_KILL_PROCESS / KILL_THREAD / TRAP / unknown actions all fail closed.
                _ => {
                    proc_state.sandbox.seccomp_denies += 1;
                    let mut tbuf = [0u8; 28];
                    let mut bs = BoundedSlice::new(&mut tbuf);
                    bs.push_bytes(b"seccomp_kill:");
                    bs.push_u64(nr);
                    let target = core::str::from_utf8(bs.as_slice()).unwrap_or("seccomp_kill");
                    let _ = linux_witness_record(
                        services.as_deref_mut(),
                        WITNESS_KIND_POLICY_DENY,
                        WITNESS_DECISION_DENY,
                        LINUX_EPERM as u8,
                        target,
                    );
                    break Err("reason=loaded_refused");
                }
            }
        }
        if let Some(code) = exit_status {
            match sched.exit_current(0, budget, &NoopYield) {
                Ok(exited) if exited == thread && code == 0 => break Ok(false),
                Ok(exited) if exited == thread => break Err("reason=loaded_status"),
                _ => break Err(SCHED),
            }
        }
        if is_yield {
            if let Some(supervisor) = supervisor.as_deref_mut()
                && let Err(reason) = supervisor.yielded(sched, kill, budget)
            {
                break Err(reason);
            }
            if kill {
                break Ok(true);
            }
            match sched.yield_current(0, thread, budget, &NoopYield) {
                Ok(next) if running(sched, &next) => {}
                _ => break Err(SCHED),
            }
            stop = enter(LoadedStep::AfterLinuxSyscall(0))?;
            continue;
        }
        let Some(proc_state) = proc_box.first_mut() else {
            break Err("reason=loaded_memory");
        };
        proc_state.audit_degraded = evidence.audit_degraded();
        let ret = match linux_dispatch_syscall(
            enter,
            proc_state,
            services.as_deref_mut(),
            isa,
            nr,
            args,
            budget,
        ) {
            Ok(v) => v as u64,
            Err(reason) => break Err(reason),
        };
        stop = enter(LoadedStep::AfterLinuxSyscall(ret))?;
    };
    // Drop all Linux FD state (wiping any unflushed ext4 buffers) and unmap user pages.
    drop(proc_box);
    let step = if outcome == Ok(true) {
        LoadedStep::Kill
    } else {
        LoadedStep::Retire
    };
    if enter(step)? != LoadedStop::Retired {
        return Err("reason=loaded_retire");
    }
    let was_killed = outcome?;
    if was_killed {
        if sched.region_step(RegionOp::Cancel(child), budget) != Ok(RegionReply::Done)
            || sched.exit_current(0, budget, &NoopYield) != Ok(thread)
        {
            return Err(KILL);
        }
    } else if kill {
        return Err(KILL);
    }
    if sched.thread(thread).map_err(|_| SCHED)?.state != ThreadState::Exited
        || !matches!(
            sched.dispatch_cpu(0, budget, &NoopYield),
            Ok(DispatchAction::Idle {
                next_deadline_ns: None,
                ..
            })
        )
    {
        return Err(SCHED);
    }
    let (live_entries, before_spent, before_prot, before_free) = {
        let root = sched.regions().map_err(|_| REGION)?;
        let acc = root.core.account(child).map_err(|_| REGION)?;
        (
            root.objects.owned_entry_count(child) as u64,
            acc.cpu_spent,
            acc.cpu_protected.unwrap_or(0),
            acc.cpu_free,
        )
    };
    if live_entries > LOADED_ENTRIES
        || before_spent < calls
        || before_spent
            .checked_add(before_prot)
            .and_then(|v| v.checked_add(before_free))
            != Some(LOADED_GRANT.cpu)
    {
        return Err(REGION);
    }
    let ops = [
        RegionOp::Cancel(child),
        RegionOp::Drain(child),
        RegionOp::Finalize(child),
        RegionOp::Close(child),
    ];
    for op in &ops[usize::from(kill)..] {
        if sched.region_step(*op, budget) != Ok(RegionReply::Done) {
            return Err(REGION);
        }
    }
    if was_killed {
        evidence
            .emit_supervision_restart(ROOT_REGION, EVIDENCE_SVC_WITNESSD, budget)
            .map_err(|_| "reason=nucleus_evidence")?;
    }
    evidence
        .emit_teardown_audit(1, child, AuditKind::ForcedFinalization, thread, budget)
        .map_err(|_| "reason=nucleus_evidence")?;
    let root = sched.regions().map_err(|_| REGION)?;
    let closed = root.core.account(child).map_err(|_| REGION)?;
    let tombstone = closed.tombstone.ok_or(REGION)?;
    let spent = tombstone.final_cpu_spent;
    let refund = LOADED_GRANT.cpu.checked_sub(spent).ok_or(REGION)?;
    if closed.phase != RegionPhase::Closed
        || tombstone.parent != Some(ROOT_REGION)
        || tombstone.outcome != RegionOutcome::Cancelled(CancelKind::User)
        || tombstone.historical_grant != LOADED_GRANT
        || spent != before_spent + before_prot
        || refund != before_free
        || tombstone.leaked_obligations != 0
        || root.objects.owned_entry_count(child) != 0
    {
        return Err(REGION);
    }
    let UserHandles { table, issued, .. } = handles;
    if root.objects.read_value(&root.core, table, issued).is_ok()
        || root
            .objects
            .authorize(&root.core, table, issued, None, Rights::NONE)
            .is_ok()
    {
        return Err(if kill { KILL } else { REGION });
    }
    let own = root.table_id;
    if root.objects.read_value(&root.core, own, held) != Ok(LOADED_VALUE)
        || sched.region_step(RegionOp::Release(held), budget) != Ok(RegionReply::Done)
    {
        return Err(REGION);
    }
    let root = sched.regions().map_err(|_| REGION)?;
    if root.objects.read_value(&root.core, own, held) != Err(ObjectError::StaleHandle) {
        return Err(REGION);
    }
    if let Some(supervisor) = supervisor {
        supervisor.closed(sched, child, budget)?;
    }
    Ok(Instance {
        spent,
        refund,
        subregions_closed: 0,
        handles,
        extra_handles: [None; 4],
    })
}

/// After thread_exit and an idle dispatch, the supervisor closes the scope.
/// The explicit cancellation belongs to the scope, not the thread's exit code.
fn retire_user(
    sched: &mut Scheduler<'_>,
    child: RegionId,
    budget: &mut AllocBudget,
) -> Result<(), SchedError> {
    let root = sched.regions()?;
    let account = root.core.account(child)?;
    if account.cpu_spent != USER_CALLS
        || account.cpu_free != USER_ENTRIES
        || account.cpu_protected != Some(1)
        || account.memory_local != 0
        || root.census().live_handles != 0
    {
        return Err(RegionError::Busy.into());
    }
    for op in [
        RegionOp::Cancel(child),
        RegionOp::Drain(child),
        RegionOp::Finalize(child),
        RegionOp::Close(child),
    ] {
        if sched.region_step(op, budget)? != RegionReply::Done {
            return Err(RegionError::WrongPhase.into());
        }
    }
    // Check the live ports before dropping the scheduler. Cancellation
    // must already have retired both armed generations and unread packets.
    if sched.cancel_region_timers(child) != 0
        || sched.arm_timer(0, child, 0, 0, 0, budget)
            != Err(SchedError::Region(RegionError::Closing))
        || sched.compute_next_deadline(0)?.is_some()
        || sched.take_timer_packet(0, ROOT_REGION)?.is_some()
    {
        return Err(SchedError::WrongState);
    }
    let outcome = RegionOutcome::Cancelled(CancelKind::User);
    let expected = RegionClosedEvent {
        region: child,
        parent: ROOT_REGION,
        returned_cost: 0,
        returned_cpu: USER_ENTRIES,
        returned_memory_guarantee: USER_GRANT.memory_guarantee,
        charged_cost_spent: 0,
        charged_cpu_spent: USER_CALLS + 1,
        outcome,
    };
    let closed = sched.regions()?.core.account(child)?;
    let tombstone = closed.tombstone.ok_or(RegionError::WrongPhase)?;
    if closed.phase != RegionPhase::Closed
        || tombstone.region != child
        || tombstone.parent != Some(ROOT_REGION)
        || tombstone.outcome != outcome
        || tombstone.historical_grant != USER_GRANT
        || tombstone.final_cpu_spent != expected.charged_cpu_spent
        || tombstone.leaked_obligations != 0
        || sched.region_step(RegionOp::SpendCpu(child, 1), budget)
            != Err(SchedError::Region(RegionError::Closing))
        || sched.region_step(RegionOp::Close(child), budget)
            != Err(SchedError::Region(RegionError::WrongPhase))
        || sched.regions()?.closed_events() != [expected]
    {
        return Err(RegionError::WrongPhase.into());
    }
    Ok(())
}

#[inline(never)]
fn alloc_probe_warden(budget: &mut AllocBudget) -> Result<Vec<KernelWarden>, &'static str> {
    const ERR: &str = "reason=audit_degraded_memory";
    let warden = KernelWarden::init(None, 42, budget).map_err(|_| ERR)?;
    budget.charge().map_err(|_| ERR)?;
    let mut slot = Vec::new();
    slot.try_reserve_exact(1).map_err(|_| ERR)?;
    slot.push(warden);
    Ok(slot)
}

#[inline(never)]
fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Native `FOS-INV-33` (`fos-edx4x`) verification harness executed inside `fos-boot`:
/// overflows the kernel's teardown and supervision reserves with `witnessd` absent,
/// proves the native dispatcher refuses non-exempt calls (`AbiErr::AuditDegraded`) while
/// admitting exempt teardown calls, proves `KernelWarden` refuses new R2 (`FsPromote`)
/// and R3 (`NetEgress`) permits with `WardenError::AuditDegraded` (zero permits/intents
/// minted), proves `witnessd_drain_and_record_gap(false)` keeps `audit_degraded` latched,
/// and proves `witnessd_drain_and_record_gap(true)` records exact drops, clears the state,
/// and restores dispatcher + Warden R2/R3 operation.
///
/// Under [`AuditDegradedProbe::Ignore`], simulates the seeded bug where `audit_degraded` is
/// ignored (`false`) despite reserve overflow and fails closed with
/// `reason=audit_degraded_ignored`.
#[inline(never)]
fn exercise_native_audit_degraded(
    evidence: &mut EvidenceRuntime,
    mode: AuditDegradedProbe,
    has_user: bool,
    budget: &mut AllocBudget,
) -> Result<(u64, u64), &'static str> {
    const ERR_BASE: &str = "reason=audit_degraded_baseline";
    const ERR_LATCH: &str = "reason=audit_degraded_latch";
    const ERR_IGNORED: &str = "reason=audit_degraded_ignored";
    const ERR_DISP: &str = "reason=audit_degraded_dispatch";
    const ERR_WARDEN: &str = "reason=audit_degraded_warden";
    const ERR_GAP: &str = "reason=audit_degraded_gap";
    const ERR_RECOVER: &str = "reason=audit_degraded_recover";

    if evidence.audit_degraded() {
        return Err(ERR_BASE);
    }
    let baseline = evidence.witnessd_drain_and_record_gap(false);
    if has_user && baseline.teardown_drained == 0 {
        return Err(ERR_BASE);
    }
    // Non-borrowable reserve isolation (`§7.10` rules 1 & 3).
    if evidence.emit_teardown_audit(1, ROOT_REGION, AuditKind::FlowDenial, 0, budget)
        != Err(EvidenceError::NotTeardownRecord)
        || evidence.emit_supervision_restart(99, EVIDENCE_SVC_WITNESSD, budget)
            != Err(EvidenceError::NotSupervisor)
    {
        return Err(ERR_BASE);
    }

    // Overflow teardown reserve (capacity 4): 4 buffered, 5th drops & latches audit_degraded.
    for idx in 0..4u64 {
        let buffered = evidence
            .emit_teardown_audit(1, ROOT_REGION, AuditKind::ForcedFinalization, idx, budget)
            .map_err(|_| ERR_LATCH)?;
        if !buffered || evidence.audit_degraded() {
            return Err(ERR_LATCH);
        }
    }
    let td_overflow = evidence
        .emit_teardown_audit(1, ROOT_REGION, AuditKind::ForcedFinalization, 4, budget)
        .map_err(|_| ERR_LATCH)?;
    if td_overflow || !evidence.audit_degraded() {
        return Err(ERR_LATCH);
    }

    // Overflow supervision reserve (capacity 2): 2 buffered, 3rd drops & increments sup_drops.
    for svc in [EVIDENCE_SVC_WITNESSD, EVIDENCE_SVC_BLOCKD] {
        let buffered = evidence
            .emit_supervision_restart(ROOT_REGION, svc, budget)
            .map_err(|_| ERR_LATCH)?;
        if !buffered {
            return Err(ERR_LATCH);
        }
    }
    let sup_overflow = evidence
        .emit_supervision_restart(ROOT_REGION, EVIDENCE_SVC_WITNESSD, budget)
        .map_err(|_| ERR_LATCH)?;
    if sup_overflow || !evidence.audit_degraded() {
        return Err(ERR_LATCH);
    }

    let observed = match mode {
        AuditDegradedProbe::Enforce => evidence.audit_degraded(),
        AuditDegradedProbe::Ignore => false,
    };

    let mut dispatcher = GatewayDispatcher::new();
    let mut space = ProcessSpace::new(
        0x2000,
        Personality::Native,
        Some(GatewayMapping {
            base_va: 0x1000,
            mapping_id: 0x1000,
            sealed: true,
            pinned: true,
        }),
    )
    .map_err(|_| ERR_DISP)?;
    let dispatch_probe = |disp: &mut GatewayDispatcher,
                          sp: &mut ProcessSpace,
                          call_id: u16,
                          degraded: bool|
     -> Result<(bool, AbiOutcome), &'static str> {
        let req = TrapRequest {
            trap_pc: 0x1000 + 16 * u64::from(call_id),
            observed_mapping_id: 0x1000,
            observed_as_gen: 1,
            abi_version: NATIVE_ABI_VERSION,
            call_number: u32::from(call_id),
            handle: 0x1_0000_0000,
            arg_size_bytes: NATIVE_CALL_TABLE[call_id as usize].expected_arg_bytes,
            unknown_tail_nonzero: false,
            reserved_flags: 0,
            call_deadline_expired: false,
            cx_deadline_expired: false,
            audit_degraded: degraded,
            ring_gen_operand: None,
        };
        let mut admitted = false;
        match disp.dispatch_with(sp, &req, |_, _| {
            admitted = true;
            AbiOutcome::Ok(0)
        }) {
            TrapDisposition::NativeDispatched { outcome, .. } => Ok((admitted, outcome)),
            _ => Err(ERR_DISP),
        }
    };

    let mut warden_box = alloc_probe_warden(budget)?;
    let warden = warden_box.first_mut().ok_or(ERR_WARDEN)?;
    let permits_before = warden.engine.permits().len();
    let intents_before = warden.engine.intents().len();
    let decisions_before = warden.engine.decisions().len();

    let (disp_admitted, disp_outcome) =
        dispatch_probe(&mut dispatcher, &mut space, HANDLE_DUPLICATE_ID, observed)?;
    let r2_res = warden.authorize_fs_promote(2, "audit_probe.txt", b"r2-payload", observed, budget);
    let r3_res = warden.authorize_net_egress(LAB_GATEWAY, 18080, b"r3-payload", observed, budget);

    if disp_admitted || r2_res.is_ok() || r3_res.is_ok() {
        return Err(ERR_IGNORED);
    }
    if disp_outcome != AbiOutcome::Err(AbiErr::AuditDegraded) {
        return Err(ERR_DISP);
    }
    if r2_res != Err(WardenError::AuditDegraded) || r3_res != Err(WardenError::AuditDegraded) {
        return Err(ERR_WARDEN);
    }
    if warden.engine.permits().len() != permits_before
        || warden.engine.intents().len() != intents_before
        || warden.engine.decisions().len() != decisions_before
        || warden.audit_degraded_denies != 2
    {
        return Err(ERR_WARDEN);
    }
    let status_degraded = warden
        .format_status(observed, budget)
        .map_err(|_| ERR_WARDEN)?;
    if !bytes_contain(&status_degraded, b"audit_degraded=1\n")
        || !bytes_contain(&status_degraded, b"audit_degraded_denies=2\n")
    {
        return Err(ERR_WARDEN);
    }
    drop(status_degraded);

    // Exempt teardown call (`handle_close`) MUST still proceed while audit is degraded.
    let (exempt_admitted, exempt_outcome) =
        dispatch_probe(&mut dispatcher, &mut space, HANDLE_CLOSE_ID, observed)?;
    if !exempt_admitted || exempt_outcome != AbiOutcome::Ok(0) {
        return Err(ERR_DISP);
    }

    // Drain WITHOUT recording the gap: rings empty, but sticky `audit_degraded` stays SET.
    let no_gap = evidence.witnessd_drain_and_record_gap(false);
    if no_gap.teardown_drained != 4
        || no_gap.supervision_drained != 2
        || no_gap.degraded_cleared
        || !evidence.audit_degraded()
    {
        return Err(ERR_GAP);
    }
    let live_after_no_gap = evidence.audit_degraded();
    let (ng_admitted, ng_outcome) = dispatch_probe(
        &mut dispatcher,
        &mut space,
        HANDLE_DUPLICATE_ID,
        live_after_no_gap,
    )?;
    if ng_admitted || ng_outcome != AbiOutcome::Err(AbiErr::AuditDegraded) {
        return Err(ERR_GAP);
    }
    if warden.authorize_fs_promote(
        2,
        "audit_probe.txt",
        b"r2-no-gap",
        live_after_no_gap,
        budget,
    ) != Err(WardenError::AuditDegraded)
        || warden.authorize_net_egress(LAB_GATEWAY, 18080, b"r3-no-gap", live_after_no_gap, budget)
            != Err(WardenError::AuditDegraded)
        || warden.engine.permits().len() != permits_before
        || warden.engine.intents().len() != intents_before
        || warden.audit_degraded_denies != 4
    {
        return Err(ERR_GAP);
    }

    // Drain WITH gap recording: exact drop counts recorded and `audit_degraded` clears!
    let with_gap = evidence.witnessd_drain_and_record_gap(true);
    let td_drops = with_gap.audit_drops_recorded[AuditKind::ForcedFinalization as usize];
    let sup_drops = with_gap.supervision_drops_recorded;
    if !with_gap.degraded_cleared || td_drops != 1 || sup_drops != 1 || evidence.audit_degraded() {
        return Err(ERR_GAP);
    }

    // Recovery: non-exempt dispatcher call and Warden R2/R3 permits succeed again.
    let live_recovered = evidence.audit_degraded();
    let (rec_admitted, rec_outcome) = dispatch_probe(
        &mut dispatcher,
        &mut space,
        HANDLE_DUPLICATE_ID,
        live_recovered,
    )?;
    if !rec_admitted || rec_outcome != AbiOutcome::Ok(0) {
        return Err(ERR_RECOVER);
    }
    let (r2_permit, r2_intent, r2_broker) = warden
        .authorize_fs_promote(2, "audit_probe.txt", b"r2-ok", live_recovered, budget)
        .map_err(|_| ERR_RECOVER)?;
    warden.commit_effect(r2_permit, r2_intent, r2_broker, true, budget);
    let (r3_permit, r3_intent, r3_broker) = warden
        .authorize_net_egress(LAB_GATEWAY, 18080, b"r3-ok", live_recovered, budget)
        .map_err(|_| ERR_RECOVER)?;
    warden.commit_effect(r3_permit, r3_intent, r3_broker, true, budget);
    if warden.engine.permits().len() != permits_before + 2
        || warden.engine.intents().len() != intents_before + 2
        || warden.engine.receipts().len() != 2
        || warden.receiver.dispatches().len() != 2
    {
        return Err(ERR_RECOVER);
    }
    let status_recovered = warden
        .format_status(live_recovered, budget)
        .map_err(|_| ERR_RECOVER)?;
    if !bytes_contain(&status_recovered, b"audit_degraded=0\n")
        || !bytes_contain(&status_recovered, b"audit_degraded_denies=4\n")
    {
        return Err(ERR_RECOVER);
    }
    Ok((td_drops, sup_drops))
}

/// Each return from Frame represents one IRQ observed on the selected stack.
/// The ordinal belongs to that stack, not the scheduler. The timer advances
/// logical deadlines. No assumption about the host's clock frequency is made.
pub fn run(
    free_pages: usize,
    resume: &mut dyn FnMut(usize) -> Result<u64, &'static str>,
    out: &mut dyn Write,
    fail_at: Option<usize>,
    user: Option<UserProgram<'_>>,
) -> Result<(), &'static str> {
    run_programs::<NoLoadedIo>(free_pages, resume, out, fail_at, user, None)
}

/// [`run`], then the loaded program once the fixed one has retired.
pub fn run_programs<I: LoadedIo>(
    free_pages: usize,
    resume: &mut dyn FnMut(usize) -> Result<u64, &'static str>,
    out: &mut dyn Write,
    fail_at: Option<usize>,
    user: Option<UserProgram<'_>>,
    loaded: Option<LoadedProgram<'_, I>>,
) -> Result<(), &'static str> {
    run_programs_with_audit_probe(free_pages, resume, out, fail_at, user, loaded, None)
}

/// [`run_programs`], optionally followed by the native `FOS-INV-33` audit-degraded
/// reserve-overflow verification probe (`probe_audit_degraded` in `BOOT.CFG`).
pub fn run_programs_with_audit_probe<I: LoadedIo>(
    free_pages: usize,
    resume: &mut dyn FnMut(usize) -> Result<u64, &'static str>,
    out: &mut dyn Write,
    fail_at: Option<usize>,
    user: Option<UserProgram<'_>>,
    loaded: Option<LoadedProgram<'_, I>>,
    audit_probe: Option<AuditDegradedProbe>,
) -> Result<(), &'static str> {
    const REGION: &str = "reason=nucleus_region";
    const SCHED: &str = "reason=nucleus_schedule";
    const TIMER: &str = "reason=nucleus_timer";
    const ACCOUNT: &str = "reason=nucleus_accounting";
    const TURNS: u64 = 4;
    const CPU: u64 = TURNS * DEFAULT_TIMESLICE_NS;
    if free_pages == 0 {
        return Err("reason=nucleus_no_memory");
    }
    let mut budget = AllocBudget {
        allocations: 0,
        fail_at,
    };
    let file = user.as_ref().and_then(|program| program.handoff);
    if let Some((seal, images)) = file {
        mount_handoff(seal, images, &mut budget)?;
    }
    let has_user = user.is_some();
    let has_loaded = loaded.is_some();
    // `fos-lbmwn`: a supervised restart funds a second loaded instance.
    let loaded_regions =
        u64::from(has_loaded) + u64::from(loaded.as_ref().is_some_and(|p| p.restart.is_some()));
    if has_loaded && !has_user {
        return Err("reason=loaded_alone");
    }
    let grant = Budget {
        // Fund the receiver before refunding the workers' entry.
        cpu: CPU
            + 3
            + if has_user { USER_GRANT.cpu } else { 0 }
            + loaded_regions * (LOADED_GRANT.cpu + LOADED_ROOT_UNITS),
        memory_guarantee: free_pages as u64,
        memory_limit: free_pages as u64,
        priority_ceiling: 7,
        ..Budget::cost(64)
    };
    let mut root =
        RegionRuntime::with_budget(grant, true, PAGE as u32, &mut budget).map_err(|_| REGION)?;
    let mut evidence_box = init_kernel_evidence(&mut budget)?;
    let evidence = evidence_box.first_mut().ok_or("reason=nucleus_evidence")?;
    let RegionReply::Handle(mailbox) = root
        .step(RegionOp::Create(ROOT_REGION, 0), &mut budget)
        .map_err(|_| REGION)?
    else {
        return Err(REGION);
    };
    let mut sched =
        Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).map_err(|_| SCHED)?;
    sched.bind_regions(&mut root).map_err(|_| REGION)?;
    sched
        .add_group(1, 100, None, &mut budget)
        .map_err(|_| SCHED)?;
    let thread = |id, home_region, budget_ceiling, remaining_ns| ThreadSpec {
        id,
        home_region,
        group: 1,
        base_priority: 4,
        budget_ceiling,
        lane: LaneKind::Ready,
        deadline_ns: None,
        cancel_severity: 0,
        initial_cpu: 0,
        home_node: 0,
        pinned: true,
        budget: BudgetMode::Own {
            remaining_ns,
            exhaustion: ExhaustionPolicy::Fail,
        },
    };
    for id in 1..=2 {
        sched
            .spawn_thread(
                thread(id, ROOT_REGION, grant.priority_ceiling, CPU),
                &mut budget,
                &NoopYield,
            )
            .map_err(|_| SCHED)?;
    }
    // Prove the first wake comes from the wheel even before dispatch
    // installs a slice. Later one-shots cross the near-heap horizon.
    for turn in 1..=TURNS {
        let deadline = turn * DEFAULT_TIMESLICE_NS;
        sched
            .arm_timer(0, ROOT_REGION, deadline, deadline, 0, &mut budget)
            .map_err(|_| TIMER)?;
    }
    if sched.compute_next_deadline(0) != Ok(Some(DEFAULT_TIMESLICE_NS)) {
        return Err(TIMER);
    }
    // Two half-slice edges can share each existing worker interrupt. The
    // first edge precedes the one-shot, so its batch is delivered first.
    let half_slice = DEFAULT_TIMESLICE_NS / 2;
    let periodic = sched
        .arm_periodic_timer(
            0,
            ROOT_REGION,
            0,
            PeriodicTimer {
                first_deadline_ns: half_slice,
                period_ns: half_slice.try_into().map_err(|_| TIMER)?,
                slack_ns: half_slice,
            },
            &mut budget,
        )
        .map_err(|_| TIMER)?;
    let mut action = sched
        .dispatch_cpu(0, &mut budget, &NoopYield)
        .map_err(|_| SCHED)?;
    let mut visits = [0u64; 2];
    let mut turns = 0;
    let mut previous = 0;
    for turn in 1..=TURNS {
        let DispatchAction::Switch {
            to,
            lane: LaneKind::Ready,
            next_deadline_ns: Some(deadline),
            ..
        } = action
        else {
            return Err(SCHED);
        };
        if !(1..=2).contains(&to) || deadline != turn * DEFAULT_TIMESLICE_NS {
            return Err(SCHED);
        }
        if sched.take_timer_packet(0, ROOT_REGION) != Ok(None) {
            return Err(TIMER);
        }
        let index = (to - 1) as usize;
        let ordinal = resume(index)?;
        visits[index] += 1;
        if ordinal != visits[index] || to != (turn - 1) % 2 + 1 {
            return Err("reason=nucleus_resume");
        }
        if sched
            .region_step(RegionOp::Read(mailbox), &mut budget)
            .map_err(|_| REGION)?
            != RegionReply::Value(previous)
        {
            return Err(REGION);
        }
        previous = (to << 32) | ordinal;
        sched
            .region_step(RegionOp::Write(mailbox, previous), &mut budget)
            .map_err(|_| REGION)?;
        let tick = sched
            .on_timer_tick(0, deadline, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
        if tick.charged_ns != DEFAULT_TIMESLICE_NS {
            return Err(ACCOUNT);
        }
        let edges = PortPacket {
            key: 0,
            observed: Signals::SIGNALLED,
            seq: 3 * turn - 1,
            edge_count: 2,
            trigger: TriggerMode::EdgeTriggered,
        };
        let expected = PortPacket {
            key: deadline,
            observed: Signals::SIGNALLED,
            seq: 3 * turn,
            edge_count: 1,
            trigger: TriggerMode::OneShot,
        };
        if sched.regions().map_err(|_| REGION)?.now() != deadline
            || sched.take_timer_packet(0, ROOT_REGION) != Ok(Some(edges))
            || sched.take_timer_packet(0, ROOT_REGION) != Ok(Some(expected))
            || sched.take_timer_packet(0, ROOT_REGION) != Ok(None)
        {
            return Err(TIMER);
        }
        if turn == TURNS {
            // No one-shot remains to absorb the next half-slice. Check the
            // renewal and withdraw it before retiring the worker threads.
            if sched.compute_next_deadline(0) != Ok(Some(deadline + half_slice)) {
                return Err(TIMER);
            }
            sched.cancel_timer(periodic).map_err(|_| TIMER)?;
        }
        turns += 1;
        sched
            .region_step(
                RegionOp::SpendCpu(ROOT_REGION, tick.charged_ns),
                &mut budget,
            )
            .map_err(|_| ACCOUNT)?;
        action = tick.action;
    }
    for id in 1..=2 {
        if sched
            .exit_current(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?
            != id
        {
            return Err(SCHED);
        }
        let thread = sched.thread(id).map_err(|_| SCHED)?;
        if thread.state != ThreadState::Exited || thread.total_runtime_ns != CPU / 2 {
            return Err(ACCOUNT);
        }
        action = sched
            .dispatch_cpu(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
    }
    if sched.region_step(RegionOp::Read(mailbox), &mut budget) != Ok(RegionReply::Value(previous))
        || sched.regions().map_err(|_| REGION)?.census().live_handles != 1
    {
        return Err(REGION);
    }
    if !matches!(
        action,
        DispatchAction::Idle {
            next_deadline_ns: None,
            ..
        }
    ) || turns != visits[0] + visits[1]
    {
        return Err(SCHED);
    }
    let workers = sched.threads_slice().len();
    let mut loaded_acct: Option<(u64, u64)> = None;
    let mut killed_acct: Option<(u64, u64)> = None;
    let mut loaded_subregions = 0u64;
    if let Some(UserProgram { enter, .. }) = user {
        let handles = grant_mailbox(
            sched.process_access().map_err(|_| REGION)?,
            mailbox,
            previous,
            &mut budget,
        )
        .map_err(|_| REGION)?;
        if sched.region_step(RegionOp::Read(mailbox), &mut budget)
            != Err(SchedError::Region(RegionError::Stale))
        {
            return Err(REGION);
        }
        let UserHandles {
            table,
            child,
            issued,
        } = handles;
        let handle = encode_handle(issued).map_err(|_| REGION)?;
        sched
            .spawn_thread(
                thread(3, child, USER_GRANT.priority_ceiling, USER_CALLS),
                &mut budget,
                &NoopYield,
            )
            .map_err(|_| SCHED)?;
        let dispatch = sched
            .dispatch_cpu(0, &mut budget, &NoopYield)
            .map_err(|_| SCHED)?;
        let running = |sched: &Scheduler, action: &DispatchAction| {
            matches!(
                action,
                DispatchAction::Switch {
                    to: 3,
                    lane: LaneKind::Ready,
                    ..
                }
            ) && sched.thread(3).is_ok_and(|t| {
                t.home_region == child && matches!(t.state, ThreadState::Running { cpu: 0, .. })
            })
        };
        if !running(&sched, &dispatch) {
            return Err(SCHED);
        }
        let isolation = enter(UserStep::Isolation)?;
        let mut space = bind_user(isolation)?;
        if let Some((seal, images)) = file {
            let expected = UserStop {
                instruction: isolation
                    .instruction
                    .checked_add(fos_frame_api::trap::FILE_STORE)
                    .ok_or(GATEWAY)?,
                ..isolation
            };
            if enter(UserStep::BootFile)? != expected {
                return Err(GATEWAY);
            }
            // Recheck the protected bytes after the attempted user store.
            seal.verify_pages(images)?;
        }
        let mut dispatcher = GatewayDispatcher::new();
        let mut step = UserStep::Start { handle };
        loop {
            let stop = enter(step)?;
            let before = sched.regions().map_err(|_| REGION)?.census();
            let outcome =
                dispatch_user(&mut dispatcher, &mut space, evidence, step, stop, |call| {
                    if sched
                        .region_step(RegionOp::SpendCpu(child, 1), &mut budget)
                        .is_err()
                    {
                        return AbiOutcome::Err(AbiErr::BudgetExhausted);
                    }
                    let operation = match call {
                        THREAD_YIELD_ID => {
                            return match sched.yield_current(0, 3, &mut budget, &NoopYield) {
                                Ok(next) if running(&sched, &next) => AbiOutcome::Ok(0),
                                _ => AbiOutcome::Err(AbiErr::BadState),
                            };
                        }
                        THREAD_EXIT_ID => {
                            return match sched.exit_current(0, &mut budget, &NoopYield) {
                                Ok(3) => AbiOutcome::Ok(0),
                                _ => AbiOutcome::Err(AbiErr::BadState),
                            };
                        }
                        HANDLE_CLOSE_ID => HandleOperation::Close,
                        HANDLE_DUPLICATE_ID => {
                            HandleOperation::Duplicate(Rights::from_bits(stop.mask))
                        }
                        HANDLE_REPLACE_ID => HandleOperation::Replace(Rights::from_bits(stop.mask)),
                        _ => return AbiOutcome::Err(AbiErr::NotImplemented),
                    };
                    let Ok(mut access) = sched.process_access() else {
                        return AbiOutcome::Err(AbiErr::BadState);
                    };
                    access.native_handle_call(child, table, stop.handle, operation, &mut budget)
                })?;
            let access = sched.process_access().map_err(|_| REGION)?;
            let root = access.inspect();
            step = match (step, outcome) {
                (UserStep::Start { .. }, AbiOutcome::Ok(0)) => UserStep::AfterYield { handle },
                (UserStep::AfterYield { .. }, AbiOutcome::Ok(returned)) => {
                    verify_copy(access, &handles, previous, returned, None).map_err(|_| REGION)?;
                    UserStep::AfterDuplicate { handle: returned }
                }
                (UserStep::AfterDuplicate { handle: old }, AbiOutcome::Ok(returned)) => {
                    verify_copy(access, &handles, previous, returned, Some(old))
                        .map_err(|_| REGION)?;
                    UserStep::AfterReplace {
                        old,
                        handle: returned,
                    }
                }
                (UserStep::AfterReplace { old, handle }, AbiOutcome::Err(AbiErr::BadHandle))
                    if root.census() == before =>
                {
                    verify_copy(access, &handles, previous, handle, Some(old))
                        .map_err(|_| REGION)?;
                    UserStep::AfterStaleCopy { handle }
                }
                (UserStep::AfterStaleCopy { .. }, AbiOutcome::Ok(0)) => {
                    let copy = decode_handle(stop.handle).map_err(|_| REGION)?;
                    if before.live_handles != 2
                        || root.census().live_handles != 1
                        || root.objects.read_value(&root.core, table, copy)
                            != Err(ObjectError::StaleHandle)
                        || root.objects.read_value(&root.core, table, issued) != Ok(previous)
                        || root.core.account(child).map_err(|_| ACCOUNT)?.memory_local != 1
                    {
                        return Err(REGION);
                    }
                    UserStep::AfterDuplicateClose { handle }
                }
                (UserStep::AfterDuplicateClose { .. }, AbiOutcome::Ok(0))
                    if before.live_handles == 1 && root.census().live_handles == 0 =>
                {
                    UserStep::AfterClose { handle }
                }
                (UserStep::AfterClose { .. }, AbiOutcome::Err(AbiErr::BadHandle))
                    if root.census() == before =>
                {
                    UserStep::AfterBadHandle
                }
                (UserStep::AfterBadHandle, AbiOutcome::Ok(0)) => break,
                (_, AbiOutcome::Err(AbiErr::AuditDegraded)) => return Err("reason=audit_degraded"),
                (_, AbiOutcome::Err(AbiErr::BudgetExhausted)) => return Err(ACCOUNT),
                (UserStep::Start { .. } | UserStep::AfterBadHandle, _) => return Err(SCHED),
                _ => return Err(REGION),
            };
        }
        if dispatcher.privileged_dispatches() != USER_CALLS
            || sched.thread(3).map_err(|_| SCHED)?.state != ThreadState::Exited
            || !matches!(
                sched.dispatch_cpu(0, &mut budget, &NoopYield),
                Ok(DispatchAction::Idle {
                    next_deadline_ns: None,
                    ..
                })
            )
        {
            return Err(SCHED);
        }
        retire_user(&mut sched, child, &mut budget).map_err(|_| "reason=nucleus_retire")?;
        evidence
            .emit_teardown_audit(1, child, AuditKind::ForcedFinalization, 3, &mut budget)
            .map_err(|_| "reason=nucleus_evidence")?;
        let root = sched.regions().map_err(|_| REGION)?;
        if root.objects.read_value(&root.core, table, issued) != Err(ObjectError::StaleHandle)
            || root.objects.owned_entry_count(child) != 0
        {
            return Err(REGION);
        }
        if let Some(program) = loaded {
            // Both workers have exited. Worker 1's stack carries the idle CPU
            // through the one interrupt a supervised restart waits for.
            let mut idle = || {
                visits[0] += 1;
                if resume(0)? != visits[0] {
                    return Err("reason=nucleus_resume");
                }
                Ok(())
            };
            let run = run_loaded(&mut sched, evidence, program, &mut idle, &mut budget)?;
            loaded_acct = Some((run.spent, run.refund));
            killed_acct = run.killed;
            loaded_subregions = run.subregions_closed;
        }
    } else if sched.region_step(RegionOp::Release(mailbox), &mut budget) != Ok(RegionReply::Done) {
        return Err(REGION);
    }
    drop(sched);
    let census = root.census();
    if root.step(RegionOp::Read(mailbox), &mut budget) != Err(RegionError::Stale)
        || census.live_handles != 0
        || census.live_regions != 1
        || census.closed_tombstones as u64
            != u64::from(has_user) + loaded_regions + loaded_subregions
        || census.active_guests != 0
        || census.reserved_obligations != 0
        || census.leaked_obligations != 0
        || census.active_consumers_on_revoked != 0
    {
        return Err(REGION);
    }
    let parent = root.core.account(ROOT_REGION).map_err(|_| ACCOUNT)?;
    let child_spend = if has_user { USER_CALLS + 1 } else { 0 };
    // Each loaded instance spends one unit per call plus its region and
    // surviving-entry teardown units; the unused grant returns to the root.
    let (loaded_spend, loaded_refund) = [loaded_acct, killed_acct]
        .into_iter()
        .flatten()
        .fold((0, 0), |(spend, refund), (s, r)| (spend + s, refund + r));
    if parent.phase != RegionPhase::Open
        || loaded_acct.is_some() != has_loaded
        || u64::from(loaded_acct.is_some()) + u64::from(killed_acct.is_some()) != loaded_regions
        || parent.cpu_spent != CPU + child_spend + loaded_spend
        || parent.cpu_free
            != 1 + USER_ENTRIES * u64::from(has_user) + loaded_refund + loaded_regions
        // Each loaded instance's revoked object keeps its teardown unit.
        || parent.cpu_protected != Some(2 + loaded_regions)
        || parent.memory_unassigned != grant.memory_guarantee
        || root.verify_invariants().is_err()
    {
        return Err(ACCOUNT);
    }
    drop(root);
    let audit_probe_drops = if let Some(mode) = audit_probe {
        Some(exercise_native_audit_degraded(
            evidence,
            mode,
            has_user,
            &mut budget,
        )?)
    } else {
        None
    };
    drop(evidence_box);
    if file.is_some() {
        out.write_str(" elf=1 bootfs=1 file=1")
            .map_err(|_| "reason=handoff_marker")?;
    }
    write!(
        out,
        " root={} workers={} turns={turns} resumes={} idle=1",
        census.live_regions,
        workers,
        turns - 2
    )
    .map_err(|_| "reason=nucleus_marker")?;
    if has_user {
        write!(
            out,
            " user=1 isolated=1 table=1 calls={USER_CALLS} dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1"
        )
        .map_err(|_| "reason=nucleus_marker")?;
    }
    if let Some((td_drops, sup_drops)) = audit_probe_drops {
        write!(
            out,
            " audit_degraded=1 td_drops={td_drops} sup_drops={sup_drops} disp_refused=1 r2_refused=1 r3_refused=1 gap_kept=1 gap_cleared=1 recovered=1"
        )
        .map_err(|_| "reason=nucleus_marker")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fos_nucleus_region::block_ring::{SimDisk, build_gpt_fixture, crc32_ieee};
    use fos_nucleus_region::virtqueue_guard::VirtioDeviceClass;

    struct BootDisk {
        disk: SimDisk<SECTOR>,
        headers: usize,
        fail_readback: bool,
    }

    impl BlockBackend<SECTOR> for BootDisk {
        fn blocks(&self) -> u64 {
            self.disk.blocks()
        }

        fn read_blocks(&mut self, lba: u64, dst: &mut [[u8; SECTOR]]) -> Result<(), BlockStatus> {
            if lba == 1 {
                self.headers += 1;
                if self.headers > 1 {
                    return Err(BlockStatus::DeviceGone);
                }
            }
            if lba == 8 && self.fail_readback {
                return Err(BlockStatus::MediaError);
            }
            self.disk.read_blocks(lba, dst)
        }

        fn write_blocks(&mut self, lba: u64, src: &[[u8; SECTOR]]) -> Result<(), BlockStatus> {
            self.disk.write_blocks(lba, src)
        }
    }

    fn boot_disk(alloc: &mut AllocBudget) -> BootDisk {
        let mut disk = SimDisk::try_new(16, alloc).unwrap();
        let esp = GptPartitionSpec {
            slot_index: 0,
            type_guid: ESP_TYPE,
            unique_guid: [1; 16],
            first_lba: 4,
            last_lba: 7,
        };
        let data = GptPartitionSpec {
            slot_index: 1,
            type_guid: DATA_TYPE,
            unique_guid: [2; 16],
            first_lba: 8,
            last_lba: 10,
        };
        let gpt = build_gpt_fixture(16, &[esp, data], alloc).unwrap();
        let (header, entries) = gpt.as_slice().split_at(92);
        let mut blocks = [[0; SECTOR]; 2];
        blocks[0][..92].copy_from_slice(header);
        blocks[0][40..48].copy_from_slice(&3u64.to_le_bytes());
        blocks[0][16..20].fill(0);
        let crc = crc32_ieee(&blocks[0][..92]);
        blocks[0][16..20].copy_from_slice(&crc.to_le_bytes());
        blocks[1][..entries.len()].copy_from_slice(entries);
        disk.write_blocks(1, &blocks).unwrap();
        disk.write_blocks(4, &[[0x41; SECTOR]]).unwrap();
        BootDisk {
            disk,
            headers: 0,
            fail_readback: false,
        }
    }

    fn check_boot_record() {
        let mut alloc = AllocBudget::unlimited();
        let mut lost = boot_disk(&mut alloc);
        lost.fail_readback = true;
        assert_eq!(
            write_boot_data(&mut lost, &[0; SECTOR], &mut alloc),
            Err("data_readback")
        );
        let mut disk = boot_disk(&mut alloc);
        let (volume, data, init) =
            boot_volumes(&mut disk, None, None, &mut alloc, |_| Ok(())).unwrap();
        assert!(init.is_none());
        let record = data_record(&[0x41; SECTOR]);
        assert_eq!(volume, (4, 4, [0x41; SECTOR], None));
        assert_eq!(data, Ok(Some((8, 3, record))));
        assert_eq!(disk.headers, 1);
        let mut refused = boot_disk(&mut alloc);
        let (_, data, _) = boot_volumes(&mut refused, None, None, &mut alloc, |_| {
            Err("disk_refused")
        })
        .unwrap();
        assert_eq!(data, Err("disk_refused"));
        let mut sector = [[0xff; SECTOR]];
        refused.read_blocks(8, &mut sector).unwrap();
        assert_eq!(sector, [[0; SECTOR]]);
    }

    #[test]
    fn probe_refusals_keep_the_names_the_read_line_documents() {
        check_boot_record();
        let reasons = [
            ProbeError::Timeout,
            ProbeError::Transport(virtio_pci::PciError::NotVirtio),
            ProbeError::Ring(virtio_ring_io::RingIoError::NoQueue(0)),
            ProbeError::BlockStatus(1),
            ProbeError::Beyond {
                sector: 0,
                capacity: 0,
            },
            ProbeError::FramesPoisoned,
            ProbeError::WrongDevice(VirtioDeviceClass::Net),
            ProbeError::Request(0),
            ProbeError::Unaligned(1),
            ProbeError::SharedFrame(0x1000),
            ProbeError::ReadOnly,
            ProbeError::BadFrame,
        ]
        .map(probe_reason);
        assert_eq!(
            reasons,
            [
                "probe_timeout",
                "probe_transport",
                "probe_ring",
                "probe_status",
                "probe_beyond",
                "probe_poisoned",
                "probe_refused",
                "probe_refused",
                "probe_refused",
                "probe_refused",
                "probe_refused",
                "probe_bad_frame",
            ]
        );
    }

    const WINDOW: LoadedWindow = LoadedWindow {
        base: 0x4020_0000,
        gateway: 0x4010_0000,
    };

    /// A static PIE laid out like the loader's own: page 0 the headers (R),
    /// page 1 code (RX), page 2 data (RW) with one more page of zeros past
    /// its file bytes, and a non-executable stack.
    fn three_segment_elf(machine: u16, stack_flags: u32) -> std::vec::Vec<u8> {
        let mut elf = std::vec![0u8; 0x2000 + 24];
        let put = |elf: &mut std::vec::Vec<u8>, at: usize, bytes: &[u8]| {
            elf[at..at + bytes.len()].copy_from_slice(bytes);
        };
        put(&mut elf, 0, &[0x7F, b'E', b'L', b'F', 2, 1, 1]);
        put(&mut elf, 16, &3u16.to_le_bytes());
        put(&mut elf, 18, &machine.to_le_bytes());
        put(&mut elf, 20, &1u32.to_le_bytes());
        put(&mut elf, 24, &0x1010u64.to_le_bytes());
        put(&mut elf, 32, &64u64.to_le_bytes());
        put(&mut elf, 52, &64u16.to_le_bytes());
        put(&mut elf, 54, &56u16.to_le_bytes());
        put(&mut elf, 56, &4u16.to_le_bytes());
        // type, flags, offset, vaddr, filesz, memsz
        let phdrs: [(u32, u32, u64, u64, u64, u64); 4] = [
            (1, 4, 0, 0, 64 + 4 * 56, 64 + 4 * 56),
            (1, 5, 0x1000, 0x1000, 0x20, 0x20),
            (1, 6, 0x2000, 0x2000, 24, 0x1800),
            (0x6474_E551, stack_flags, 0, 0, 0, 0),
        ];
        for (i, (kind, flags, offset, vaddr, filesz, memsz)) in phdrs.into_iter().enumerate() {
            let at = 64 + 56 * i;
            put(&mut elf, at, &kind.to_le_bytes());
            put(&mut elf, at + 4, &flags.to_le_bytes());
            put(&mut elf, at + 8, &offset.to_le_bytes());
            put(&mut elf, at + 16, &vaddr.to_le_bytes());
            put(&mut elf, at + 24, &vaddr.to_le_bytes());
            put(&mut elf, at + 32, &filesz.to_le_bytes());
            put(&mut elf, at + 40, &memsz.to_le_bytes());
            put(&mut elf, at + 48, &0x1000u64.to_le_bytes());
        }
        put(&mut elf, 0x1000, &[0xAA; 0x20]);
        // The code page's file bytes past the segment must not be mapped.
        put(&mut elf, 0x1020, &[0xEE; 8]);
        put(&mut elf, 0x2000, b"data-initial-0123456789!");
        elf
    }

    /// Frame's side of staging: pieces land in a window that is zero before
    /// the first.
    fn stage_into(
        ram: &mut Vec<u8>,
        staged: &mut bool,
        va: u64,
        src: &[u8],
    ) -> Result<LoadedStop, &'static str> {
        if !core::mem::replace(staged, true) {
            ram.clear();
            ram.resize(LoadedWindow::BYTES, 0);
        }
        let at = WINDOW.offset(va, src.len()).ok_or("reason=loaded_layout")?;
        ram[at..at + src.len()].copy_from_slice(src);
        Ok(LoadedStop::MemoryOk(src.len()))
    }

    /// The image and the window's bytes once every piece is staged.
    fn composed_window(
        elf: &[u8],
        isa: TargetIsa,
        linux: bool,
        at_random: [u8; 16],
    ) -> (LoadedImage, Vec<u8>) {
        let budget = &mut AllocBudget::unlimited();
        let program = compose_loaded(elf, isa, WINDOW, linux, budget, at_random).unwrap();
        let (mut bytes, mut staged) = (Vec::new(), false);
        program
            .stage(&mut |step| match step {
                LoadedStep::Stage { va, src } => stage_into(&mut bytes, &mut staged, va, src),
                _ => Err("reason=loaded_order"),
            })
            .unwrap();
        assert_eq!(WINDOW.accepts(&program.image, &bytes), Ok(()));
        (program.image, bytes)
    }

    #[test]
    fn loaded_program_pages_and_stack_are_composed_exactly() {
        let elf = three_segment_elf(62, 6);
        let at_random_a: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x10,
        ];
        let at_random_b: [u8; 16] = [
            0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B, 0x3C, 0x2D,
            0x1E, 0x0F,
        ];
        let (image, bytes) = composed_window(&elf, TargetIsa::X86_64, false, at_random_a);
        let bytes = bytes.as_slice();
        assert_eq!(bytes.len(), LoadedWindow::BYTES);
        let base = WINDOW.base;
        let span = |at: u64, pages, access| LoadedSpan {
            base: base + at,
            pages,
            access,
        };
        let spans: std::vec::Vec<_> = image.image_spans().collect();
        let segments = [
            span(0, 1, PageAccess::Read),
            span(0x1000, 1, PageAccess::ReadExecute),
            span(0x2000, 2, PageAccess::ReadWrite),
        ];
        assert_eq!(spans, segments);
        // The same program under `Linux` also maps every page up to the
        // stack's guard, zero, as its anonymous memory.
        let (linux, linux_bytes) = composed_window(&elf, TargetIsa::X86_64, true, at_random_b);
        let spans: std::vec::Vec<_> = linux.image_spans().collect();
        let pool = LOADED_WINDOW - LOADED_STACK_PAGES - 1 - 4;
        assert_eq!(spans[..3], segments);
        assert_eq!(spans[3..], [span(0x4000, pool, PageAccess::ReadWrite)]);
        assert_eq!(linux.access(linux.stack - 1), None, "the stack's guard");
        assert_eq!((linux.gateway, linux.stack), (0, image.stack));
        assert_eq!(linux.page_count(), LOADED_WINDOW - 1);
        assert!(linux_bytes[0x4000..][..pool * PAGE].iter().all(|&b| b == 0));
        assert_eq!(image.gateway, WINDOW.gateway);
        assert_eq!(image.entry, base + 0x1010);
        assert_eq!(image.stack_pages, LOADED_STACK_PAGES);
        let stack_at = (LOADED_WINDOW - LOADED_STACK_PAGES) * PAGE;
        assert_eq!(image.stack, base + stack_at as u64);
        assert_eq!(image.page_count(), 4 + LOADED_STACK_PAGES);
        // Headers, code, data: the file pages up to each segment's end.
        assert_eq!(bytes[..64 + 4 * 56], elf[..64 + 4 * 56]);
        assert!(bytes[64 + 4 * 56..0x1000].iter().all(|&b| b == 0));
        assert_eq!(bytes[0x1000..0x1020], [0xAA; 0x20]);
        assert!(bytes[0x1020..0x2000].iter().all(|&b| b == 0));
        assert_eq!(&bytes[0x2000..0x2018], b"data-initial-0123456789!");
        assert!(bytes[0x2018..stack_at].iter().all(|&b| b == 0));
        // The System V stack: argc, argv, NULL, NULL envp, then the auxv.
        let sp = (image.sp - base) as usize;
        assert!(bytes[stack_at..sp].iter().all(|&b| b == 0));
        assert_eq!(image.sp % 16, 0);
        let word =
            |i: usize| u64::from_le_bytes(bytes[sp + 8 * i..sp + 8 * i + 8].try_into().unwrap());
        assert_eq!(word(0), 1);
        let argv0 = (word(1) - base) as usize;
        assert_eq!(&bytes[argv0..argv0 + 5], b"init\0");
        assert_eq!((word(2), word(3)), (0, 0));
        let mut auxv = std::collections::BTreeMap::new();
        let mut i = 4;
        while word(i) != 0 {
            auxv.insert(word(i), word(i + 1));
            i += 2;
        }
        assert_eq!(auxv[&3], base + 64, "AT_PHDR");
        assert_eq!(auxv[&4], 56, "AT_PHENT");
        assert_eq!(auxv[&5], 4, "AT_PHNUM");
        assert_eq!(auxv[&6], 4096, "AT_PAGESZ");
        assert_eq!(auxv[&9], image.entry, "AT_ENTRY");
        assert_eq!(auxv[&33], 0, "AT_SYSINFO_EHDR: no vDSO");
        let random = (auxv[&25] - base) as usize;
        assert_eq!(bytes[random..random + 16], at_random_a);
        assert_eq!(linux_bytes[random..random + 16], at_random_b);
        assert_ne!(bytes[random..random + 16], linux_bytes[random..random + 16]);
    }

    #[test]
    fn loaded_program_refuses_foreign_or_unsafe_images_before_running() {
        let budget = &mut AllocBudget::unlimited();
        let compose = |elf: &[u8], isa, budget: &mut AllocBudget| {
            compose_loaded(elf, isa, WINDOW, false, budget, [0x5A; 16]).map(|program| program.image)
        };
        let x86 = three_segment_elf(62, 6);
        assert!(compose(&x86, TargetIsa::X86_64, budget).is_ok());
        assert!(compose(&three_segment_elf(183, 6), TargetIsa::Aarch64, budget).is_ok());
        assert_eq!(
            compose(&x86, TargetIsa::Aarch64, budget),
            Err("reason=loaded_elf")
        );
        assert_eq!(
            compose(&three_segment_elf(62, 7), TargetIsa::X86_64, budget),
            Err("reason=loaded_elf"),
            "executable stack"
        );
        let mut wx = x86.clone();
        wx[64 + 56 + 4] = 7;
        assert_eq!(
            compose(&wx, TargetIsa::X86_64, budget),
            Err("reason=loaded_elf"),
            "writable and executable code"
        );
        // A data segment may reach the stack's guard page and no further.
        let room = ((LOADED_WINDOW - LOADED_STACK_PAGES - 1 - 2) * PAGE) as u64;
        let mut long = x86.clone();
        long[64 + 2 * 56 + 40..64 + 2 * 56 + 48].copy_from_slice(&(room + 1).to_le_bytes());
        assert_eq!(
            compose(&long, TargetIsa::X86_64, budget),
            Err("reason=loaded_span")
        );
        let mut fits = x86.clone();
        fits[64 + 2 * 56 + 40..64 + 2 * 56 + 48].copy_from_slice(&room.to_le_bytes());
        let image = compose(&fits, TargetIsa::X86_64, budget).unwrap();
        assert_eq!(image.page_count(), LOADED_WINDOW - 1);
        assert_eq!(image.access(image.stack - 1), None, "the stack's guard");
        // It then has no anonymous memory under `Linux`, and still composes.
        let linux =
            compose_loaded(&fits, TargetIsa::X86_64, WINDOW, true, budget, [0x5A; 16]).unwrap();
        assert_eq!(
            (linux.mmap, linux.image.page_count()),
            ((0, 0), LOADED_WINDOW - 1)
        );
        assert_eq!(
            compose(&x86[..0x1800], TargetIsa::X86_64, budget),
            Err("reason=loaded_elf"),
            "truncated"
        );
    }

    #[test]
    fn loaded_defects_change_one_field_and_reach_their_refusal() {
        let budget = &mut AllocBudget::unlimited();
        let changed = |a: &[u8], b: &[u8]| -> std::vec::Vec<usize> {
            assert_eq!(a.len(), b.len());
            (0..a.len()).filter(|&i| a[i] != b[i]).collect()
        };
        for (machine, isa, undefined) in [
            (62, TargetIsa::X86_64, &[0x0F, 0x0B][..]),
            (183, TargetIsa::Aarch64, &[0; 4][..]),
        ] {
            let elf = three_segment_elf(machine, 6);
            let wx = LoadedDefect::WriteExecute.apply(&elf).unwrap();
            assert_eq!(changed(&elf, &wx), [64 + 56 + 4]);
            assert_eq!(wx[64 + 56 + 4], 7);
            let entry = LoadedDefect::Entry.apply(&elf).unwrap();
            assert_eq!(changed(&elf, &entry), [24, 25]);
            assert_eq!(entry[24..32], [0; 8]);
            for bad in [&wx, &entry] {
                assert_eq!(
                    compose_loaded(bad, isa, WINDOW, false, budget, [0x5A; 16]).map(|_| ()),
                    Err("reason=loaded_elf")
                );
            }
            // The other two compose: the program then traps, or fails its
            // own data check and exits nonzero.
            let trap = LoadedDefect::Trap.apply(&elf).unwrap();
            assert_eq!(
                changed(&elf, &trap),
                (0x1010..0x1010 + undefined.len()).collect::<std::vec::Vec<_>>()
            );
            let (image, bytes) = composed_window(&trap, isa, false, [0x5A; 16]);
            let at = (image.entry - WINDOW.base) as usize;
            assert_eq!(&bytes[at..at + undefined.len()], undefined);
            let status = LoadedDefect::Status.apply(&elf).unwrap();
            assert_eq!(changed(&elf, &status), [0x2000]);
            let (_, bytes) = composed_window(&status, isa, false, [0x5A; 16]);
            assert_eq!(bytes[0x2000], !b'd');
            assert_eq!(bytes[0x2001..0x2018], b"data-initial-0123456789!"[1..]);
        }
        // No copy for a machine without an undefined instruction here, for a
        // division on one where it does not trap, or for an image whose
        // program headers are cut off.
        assert_eq!(LoadedDefect::Trap.apply(&three_segment_elf(3, 6)), None);
        assert_eq!(LoadedDefect::Divide.apply(&three_segment_elf(183, 6)), None);
        let elf = three_segment_elf(62, 6);
        let divide = LoadedDefect::Divide.apply(&elf).unwrap();
        assert_eq!(divide[0x1010..0x1016], [0x31, 0xD2, 0x31, 0xC9, 0xF7, 0xF1]);
        assert_eq!(
            (&divide[..0x1010], &divide[0x1016..]),
            (&elf[..0x1010], &elf[0x1016..])
        );
        for defect in [
            LoadedDefect::WriteExecute,
            LoadedDefect::Entry,
            LoadedDefect::Trap,
            LoadedDefect::Divide,
            LoadedDefect::Status,
        ] {
            assert_eq!(defect.apply(&elf[..64]), None, "{defect:?}");
        }
    }

    /// The fixed program's Frame stand-in, as in LAB.09.
    fn fixed_stop(step: UserStep) -> Result<UserStop, &'static str> {
        let gateway = 0x4100_1000;
        let instruction = match step {
            UserStep::Isolation => 0x4100_0000,
            UserStep::Start { .. } => gateway + 160,
            UserStep::AfterYield { .. } => gateway + 32,
            UserStep::AfterDuplicate { .. } => gateway + 48,
            UserStep::AfterReplace { .. }
            | UserStep::AfterStaleCopy { .. }
            | UserStep::AfterDuplicateClose { .. }
            | UserStep::AfterClose { .. } => gateway + 16,
            UserStep::AfterBadHandle => gateway + 144,
            UserStep::BootFile => return Err("no file"),
        };
        Ok(UserStop {
            root: 0x4300_0000,
            gateway,
            instruction,
            handle: step.handle_operand(match step {
                UserStep::AfterDuplicate { .. } | UserStep::AfterReplace { .. } => (1u64 << 32) | 1,
                UserStep::AfterStaleCopy { .. } => (2u64 << 32) | 1,
                _ => 1u64 << 32,
            }),
            mask: u64::from(matches!(step, UserStep::AfterYield { .. })),
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Seen {
        Start,
        Yield,
        Call(u64, u64),
        Linux(u64),
        Retire,
        Kill,
    }

    type Booted = (
        Result<(), &'static str>,
        std::vec::Vec<Seen>,
        std::string::String,
    );

    /// Run both programs with a Frame stand-in that answers the loaded
    /// program's steps from `script`, one stop per start or resume.
    fn boot_loaded(elf: &[u8], script: &[LoadedStop], fail_at: Option<usize>) -> Booted {
        boot_supervised(elf, script, fail_at, false)
    }

    /// Format a deterministic single-group 4 KiB ext4 volume inside a `SimDisk`
    /// starting at `data_first_lba + EXT4_DATA_OFFSET_SECTORS`, keeping Data
    /// sector 0 (`FOS-DATA-PROBE1`) untouched.
    fn format_test_ext4_disk(data_first_lba: u64, data_blocks: u64) -> SimDisk<SECTOR> {
        let mut alloc = AllocBudget::unlimited();
        let total = data_first_lba + data_blocks;
        let mut disk = SimDisk::try_new(total, &mut alloc).unwrap();
        let mut probe = [0u8; SECTOR];
        probe[..15].copy_from_slice(b"FOS-DATA-PROBE1");
        disk.write_blocks(data_first_lba, &[probe]).unwrap();

        let ext4_lba = data_first_lba + EXT4_DATA_OFFSET_SECTORS;
        let blocks_count: u32 = 160;
        let inodes_count: u32 = 64;
        let write_blk = |disk: &mut SimDisk<SECTOR>, blk: u32, bytes: &[u8; EXT4_BLOCK_BYTES]| {
            let mut secs = [[0u8; SECTOR]; EXT4_SECTORS_PER_BLOCK as usize];
            for (i, sec) in secs.iter_mut().enumerate() {
                sec.copy_from_slice(&bytes[i * SECTOR..(i + 1) * SECTOR]);
            }
            disk.write_blocks(ext4_lba + u64::from(blk) * EXT4_SECTORS_PER_BLOCK, &secs)
                .unwrap();
        };

        // Block 0: Superblock at offset 1024.
        let mut sb_blk = [0u8; EXT4_BLOCK_BYTES];
        let sb = &mut sb_blk[1024..2048];
        ext4_put_u32(sb, 0, inodes_count);
        ext4_put_u32(sb, 4, blocks_count);
        ext4_put_u32(sb, 12, blocks_count - 9);
        ext4_put_u32(sb, 16, inodes_count - 10);
        ext4_put_u32(sb, 20, 0); // first_data_block
        ext4_put_u32(sb, 24, 2); // log_block_size (4096)
        ext4_put_u32(sb, 28, 2);
        ext4_put_u32(sb, 32, 32768);
        ext4_put_u32(sb, 36, 32768);
        ext4_put_u32(sb, 40, inodes_count);
        ext4_put_u16(sb, 56, EXT4_SUPER_MAGIC);
        ext4_put_u16(sb, 58, 1);
        ext4_put_u16(sb, 60, 1);
        ext4_put_u32(sb, 76, 1); // dynamic rev
        ext4_put_u32(sb, 84, 11); // first_ino
        ext4_put_u16(sb, 88, 256); // inode_size
        ext4_put_u32(sb, 96, 0x0042); // FILETYPE | EXTENTS
        ext4_put_u32(sb, 100, 0); // ro_compat
        ext4_put_u16(sb, 254, 32); // desc_size
        write_blk(&mut disk, 0, &sb_blk);

        // Block 1: Group Descriptor 0.
        let mut gd_blk = [0u8; EXT4_BLOCK_BYTES];
        ext4_put_u32(&mut gd_blk, 0, 2); // block bitmap
        ext4_put_u32(&mut gd_blk, 4, 3); // inode bitmap
        ext4_put_u32(&mut gd_blk, 8, 4); // inode table (blocks 4..=7)
        ext4_put_u16(&mut gd_blk, 12, (blocks_count - 9) as u16);
        ext4_put_u16(&mut gd_blk, 14, (inodes_count - 10) as u16);
        ext4_put_u16(&mut gd_blk, 16, 1); // used dirs
        write_blk(&mut disk, 1, &gd_blk);

        // Block 2: Block bitmap (blocks 0..=8 used).
        let mut bbmp = [0u8; EXT4_BLOCK_BYTES];
        bbmp[0] = 0xFF;
        bbmp[1] = 0x01;
        write_blk(&mut disk, 2, &bbmp);

        // Block 3: Inode bitmap (inodes 1..=10 reserved).
        let mut ibmp = [0u8; EXT4_BLOCK_BYTES];
        ibmp[0] = 0xFF;
        ibmp[1] = 0x03;
        write_blk(&mut disk, 3, &ibmp);

        // Block 4: Inode table (inode 2 at offset 256 = root dir on block 8).
        let mut itbl = [0u8; EXT4_BLOCK_BYTES];
        let root_ino = &mut itbl[256..512];
        ext4_put_u16(root_ino, 0, 0x41ED); // S_IFDIR | 0755
        ext4_put_u32(root_ino, 4, EXT4_BLOCK_BYTES as u32);
        ext4_put_u16(root_ino, 26, 2);
        ext4_put_u32(root_ino, 28, EXT4_SECTORS_PER_BLOCK as u32);
        ext4_put_u32(root_ino, 32, EXT4_EXTENTS_FL);
        ext4_put_u16(root_ino, 40, EXT4_EXTENT_MAGIC);
        ext4_put_u16(root_ino, 42, 1);
        ext4_put_u16(root_ino, 44, 4);
        ext4_put_u16(root_ino, 46, 0);
        ext4_put_u32(root_ino, 52, 0);
        ext4_put_u16(root_ino, 56, 1);
        ext4_put_u16(root_ino, 58, 0);
        ext4_put_u32(root_ino, 60, 8);
        write_blk(&mut disk, 4, &itbl);

        // Block 8: Root directory entries "." and "..".
        let mut rdir = [0u8; EXT4_BLOCK_BYTES];
        ext4_put_u32(&mut rdir, 0, EXT4_ROOT_INO);
        ext4_put_u16(&mut rdir, 4, 12);
        rdir[6] = 1;
        rdir[7] = 2; // EXT4_FT_DIR
        rdir[8] = b'.';
        ext4_put_u32(&mut rdir, 12, EXT4_ROOT_INO);
        ext4_put_u16(&mut rdir, 16, (EXT4_BLOCK_BYTES - 12) as u16);
        rdir[18] = 2;
        rdir[19] = 2;
        rdir[20] = b'.';
        rdir[21] = b'.';
        write_blk(&mut disk, 8, &rdir);
        disk
    }

    struct SimLoadedIo {
        os_release: Option<&'static [u8]>,
        slot: Option<VerifiedSlotSummary>,
        trial_active: bool,
        has_console: bool,
        console_writes: Vec<Vec<u8>>,
        console_rx: Vec<Vec<u8>>,
        has_net: bool,
        tcp_seen: Vec<(u16, Vec<u8>)>,
        http_seen: Vec<(u16, std::string::String)>,
        udp_seen: Vec<([u8; 4], u16, Vec<u8>)>,
        pending_accepts: Vec<(u16, Vec<u8>)>,
        server_replies: Vec<(u16, Vec<u8>)>,
        sectors: Vec<[u8; SECTOR]>,
        ext4_disk: SimDisk<SECTOR>,
        ext4_first_lba: u64,
        ext4_data_blocks: u64,
    }

    impl SimLoadedIo {
        fn new(os_release: &'static [u8]) -> Self {
            let ext4_first_lba = 2048;
            let ext4_data_blocks = 1311;
            Self {
                os_release: Some(os_release),
                slot: Some(VerifiedSlotSummary {
                    slot: 2,
                    generation: 4,
                    mode: BootMode::Trial {
                        trial_id: 42,
                        remaining_attempts: 1,
                    },
                    ab_mode: true,
                }),
                trial_active: true,
                has_console: true,
                console_writes: Vec::new(),
                console_rx: Vec::new(),
                has_net: true,
                tcp_seen: Vec::new(),
                http_seen: Vec::new(),
                udp_seen: Vec::new(),
                pending_accepts: Vec::new(),
                server_replies: Vec::new(),
                sectors: std::vec![[0u8; SECTOR]; 4],
                ext4_disk: format_test_ext4_disk(ext4_first_lba, ext4_data_blocks),
                ext4_first_lba,
                ext4_data_blocks,
            }
        }
    }

    impl LoadedIo for SimLoadedIo {
        fn os_release(&self) -> Option<&[u8]> {
            self.os_release
        }

        fn slot_info(&self) -> Option<VerifiedSlotSummary> {
            self.slot
        }

        fn slot_commit(&mut self) -> Result<TrialCommitResult, &'static str> {
            if !self.trial_active {
                return Err("not_trial");
            }
            let slot_num = self.slot.map_or(0, |s| s.slot);
            self.witness_append(
                WITNESS_KIND_SLOT_COMMIT,
                WITNESS_DECISION_ALLOW,
                slot_num,
                "slot_commit",
            )?;
            self.trial_active = false;
            let (slot, next_gen) = match self.slot.as_mut() {
                Some(s) => {
                    s.generation += 1;
                    s.mode = BootMode::Committed;
                    (s.slot, s.generation)
                }
                None => return Err("not_trial"),
            };
            Ok(TrialCommitResult {
                slot,
                generation: next_gen,
                committed: true,
                healthy_credits: 1,
                required_boots: 1,
            })
        }

        fn has_console(&self) -> bool {
            self.has_console
        }

        fn console_write(&mut self, bytes: &[u8]) -> Result<usize, &'static str> {
            if !self.has_console {
                return Err("no_dev");
            }
            if bytes.is_empty()
                || bytes.len() > CONSOLE_LINE
                || !bytes
                    .iter()
                    .all(|&b| matches!(b, 0x20..=0x7E | b'\n' | b'\t'))
            {
                return Err("bad_arg");
            }
            self.console_writes.push(bytes.to_vec());
            Ok(bytes.len())
        }

        fn console_read(&mut self, out: &mut [u8]) -> Result<usize, &'static str> {
            if !self.has_console {
                return Err("no_dev");
            }
            if out.is_empty() || out.len() > CONSOLE_LINE {
                return Err("bad_arg");
            }
            if self.console_rx.is_empty() {
                return Ok(0);
            }
            let take = out.len().min(self.console_rx[0].len());
            out[..take].copy_from_slice(&self.console_rx[0][..take]);
            if take == self.console_rx[0].len() {
                self.console_rx.remove(0);
            } else {
                self.console_rx[0].drain(..take);
            }
            Ok(take)
        }

        fn net_info(&self) -> Option<([u8; 4], [u8; 4])> {
            self.has_net.then_some((LAB_IP, LAB_GATEWAY))
        }

        fn net_tcp(
            &mut self,
            port: u16,
            payload: &[u8],
            out: &mut [u8],
        ) -> Result<usize, &'static str> {
            if !self.has_net {
                return Err("no_dev");
            }
            self.tcp_seen.push((port, payload.to_vec()));
            let mut reply = BoundedSlice::new(out);
            reply.push_bytes(b"ACK:");
            reply.push_bytes(payload);
            Ok(reply.as_slice().len())
        }

        fn net_http(
            &mut self,
            port: u16,
            path: &str,
            out: &mut [u8],
        ) -> Result<(u16, usize), &'static str> {
            if !self.has_net {
                return Err("no_dev");
            }
            self.http_seen.push((port, std::string::String::from(path)));
            let mut reply = BoundedSlice::new(out);
            reply.push_bytes(b"NONCE:");
            reply.push_bytes(path.as_bytes());
            Ok((200, reply.as_slice().len()))
        }

        fn net_udp(
            &mut self,
            remote_ip: [u8; 4],
            port: u16,
            payload: &[u8],
            out: &mut [u8],
        ) -> Result<usize, &'static str> {
            if !self.has_net {
                return Err("no_dev");
            }
            self.udp_seen.push((remote_ip, port, payload.to_vec()));
            let mut reply = BoundedSlice::new(out);
            reply.push_bytes(b"UDP:");
            reply.push_bytes(payload);
            Ok(reply.as_slice().len())
        }

        fn net_dns(
            &mut self,
            remote_ip: [u8; 4],
            port: u16,
            host: &[u8],
        ) -> Result<DnsARecord, &'static str> {
            if !self.has_net {
                return Err("no_dev");
            }
            self.udp_seen.push((remote_ip, port, host.to_vec()));
            Ok(DnsARecord {
                ip: [93, 184, 216, 34],
                ttl: 300,
            })
        }

        fn net_tcp_accept(
            &mut self,
            local_port: u16,
            accept_seq: u32,
            req_out: &mut [u8],
        ) -> Result<(TcpAcceptedState, usize), &'static str> {
            if !self.has_net {
                return Err("no_dev");
            }
            if self.pending_accepts.is_empty() {
                return Err("net_tcp");
            }
            let (remote_port, req) = self.pending_accepts.remove(0);
            let take = req.len().min(req_out.len());
            req_out[..take].copy_from_slice(&req[..take]);
            Ok((
                TcpAcceptedState {
                    local_mac: [0x52, 0x54, 0x00, 0x11, 0x22, 0x33],
                    remote_mac: [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02],
                    local_ip: LAB_IP,
                    remote_ip: LAB_GATEWAY,
                    local_port,
                    remote_port,
                    snd_una: 1000 + accept_seq,
                    snd_nxt: 1000 + accept_seq,
                    rcv_nxt: 2000 + take as u32,
                    peer_fin: false,
                },
                take,
            ))
        }

        fn net_tcp_reply(
            &mut self,
            conn: TcpAcceptedState,
            response: &[u8],
        ) -> Result<usize, &'static str> {
            if !self.has_net {
                return Err("no_dev");
            }
            self.server_replies
                .push((conn.local_port, response.to_vec()));
            Ok(response.len())
        }

        fn blk_info(&self) -> Option<(u64, u64)> {
            (!self.sectors.is_empty()).then_some((2048, self.sectors.len() as u64))
        }

        fn blk_write(&mut self, rel_sector: u64, data: &[u8]) -> Result<(), &'static str> {
            if rel_sector == 0 || rel_sector as usize >= self.sectors.len() {
                return Err("out_of_range");
            }
            if data.is_empty() || data.len() > SECTOR {
                return Err("bad_arg");
            }
            let slot = &mut self.sectors[rel_sector as usize];
            slot.fill(0);
            slot[..data.len()].copy_from_slice(data);
            Ok(())
        }

        fn blk_read(&mut self, rel_sector: u64, out: &mut [u8]) -> Result<usize, &'static str> {
            if rel_sector == 0 || rel_sector as usize >= self.sectors.len() {
                return Err("out_of_range");
            }
            if out.is_empty() || out.len() > SECTOR {
                return Err("bad_arg");
            }
            let len = out.len();
            out.copy_from_slice(&self.sectors[rel_sector as usize][..len]);
            Ok(len)
        }

        fn ext4_available(&mut self) -> bool {
            let mut alloc = AllocBudget::unlimited();
            ext4_probe_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                &mut alloc,
            )
            .unwrap_or(false)
        }

        fn ext4_stat(&mut self, rel_path: &str) -> Result<Ext4Stat, &'static str> {
            let mut alloc = AllocBudget::unlimited();
            ext4_stat_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                rel_path,
                &mut alloc,
            )
        }

        fn ext4_list_dir(&mut self, dir_rel: &str) -> Result<Vec<Ext4DirEntry>, &'static str> {
            let mut alloc = AllocBudget::unlimited();
            ext4_list_dir_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                dir_rel,
                &mut alloc,
            )
        }

        fn ext4_read_file(&mut self, name: &str, out: &mut [u8]) -> Result<usize, &'static str> {
            let mut alloc = AllocBudget::unlimited();
            ext4_read_file_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                name,
                out,
                &mut alloc,
            )
        }

        fn ext4_write_sync_file(&mut self, name: &str, data: &[u8]) -> Result<(), &'static str> {
            let mut alloc = AllocBudget::unlimited();
            ext4_write_sync_file_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                name,
                data,
                &mut alloc,
            )
        }

        fn ext4_mkdir(&mut self, rel_path: &str) -> Result<(), &'static str> {
            let mut alloc = AllocBudget::unlimited();
            ext4_mkdir_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                rel_path,
                &mut alloc,
            )
        }

        fn ext4_unlink(&mut self, rel_path: &str, remove_dir: bool) -> Result<(), &'static str> {
            let mut alloc = AllocBudget::unlimited();
            ext4_unlink_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                rel_path,
                remove_dir,
                &mut alloc,
            )
        }

        fn ext4_rename(&mut self, old_rel: &str, new_rel: &str) -> Result<(), &'static str> {
            let mut alloc = AllocBudget::unlimited();
            ext4_rename_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                old_rel,
                new_rel,
                &mut alloc,
            )
        }

        fn witness_append(
            &mut self,
            kind: u16,
            decision: u8,
            outcome: u8,
            target: &str,
        ) -> Result<WitnessSummary, &'static str> {
            let mut alloc = AllocBudget::unlimited();
            witness_append_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                kind,
                decision,
                outcome,
                target,
                &mut alloc,
            )
        }

        fn witness_read(
            &mut self,
            out: &mut [u8],
        ) -> Result<(WitnessSummary, usize), &'static str> {
            let mut alloc = AllocBudget::unlimited();
            witness_read_text_backend(
                &mut self.ext4_disk,
                self.ext4_first_lba,
                self.ext4_data_blocks,
                out,
                &mut alloc,
            )
        }
    }

    /// [`boot_loaded`], with `supervise=restart` when `restart` is set.
    fn boot_loaded_with_service<I: LoadedIo>(
        elf: &[u8],
        script: &[LoadedStop],
        fail_at: Option<usize>,
        restart: bool,
        services: Option<&mut I>,
        user_ram: Option<&mut Vec<u8>>,
    ) -> Booted {
        boot_logged(elf, script, fail_at, restart, services, user_ram).0
    }

    /// [`boot_loaded_with_service`], and one log of Frame's steps, the idle
    /// interrupts after both workers exited, and the supervisor's lines.
    fn boot_logged<I: LoadedIo>(
        elf: &[u8],
        script: &[LoadedStop],
        fail_at: Option<usize>,
        restart: bool,
        services: Option<&mut I>,
        user_ram: Option<&mut Vec<u8>>,
    ) -> (Booted, std::string::String) {
        let log = core::cell::RefCell::new(std::string::String::new());
        let mut audit = |line: &SerialAuditLine, region: Option<RegionId>| {
            write_supervision_line(&mut *log.borrow_mut(), "x86_64", "a-1", line, region)
        };
        let mut seen = std::vec::Vec::new();
        let mut marker = std::string::String::new();
        let mut visits = [0; 2];
        let mut fixed = fixed_stop;
        let mut next = script.iter();
        let mut live_image: Option<LoadedImage> = None;
        let mut fallback_ram = Vec::new();
        let ram = user_ram.unwrap_or(&mut fallback_ram);
        let mut staged = false;
        let has_service = services.is_some();
        let mut loaded = |step: LoadedStep<'_>| {
            log.borrow_mut().push_str(match &step {
                LoadedStep::Start(_) => "enter\n",
                LoadedStep::AfterYield => "resume\n",
                LoadedStep::Retire => "retire\n",
                LoadedStep::Kill => "kill\n",
                _ => "",
            });
            match step {
                LoadedStep::ReadUser { va, dst } => {
                    let img = live_image.ok_or("reason=loaded_order")?;
                    let Some(off) = img.user_slice_offset(WINDOW, va, dst.len(), false) else {
                        return Ok(LoadedStop::MemoryDenied);
                    };
                    if !dst.is_empty() {
                        dst.copy_from_slice(&ram[off..off + dst.len()]);
                    }
                    return Ok(LoadedStop::MemoryOk(dst.len()));
                }
                LoadedStep::WriteUser { va, src } => {
                    let img = live_image.ok_or("reason=loaded_order")?;
                    let Some(off) = img.user_slice_offset(WINDOW, va, src.len(), true) else {
                        return Ok(LoadedStop::MemoryDenied);
                    };
                    if !src.is_empty() {
                        ram[off..off + src.len()].copy_from_slice(src);
                    }
                    return Ok(LoadedStop::MemoryOk(src.len()));
                }
                LoadedStep::SetThreadPointer(_) => return Err("reason=loaded_order"),
                LoadedStep::Stage { va, src } => {
                    assert!(live_image.is_none());
                    return stage_into(ram, &mut staged, va, src);
                }
                LoadedStep::Start(image) => {
                    assert!(core::mem::take(&mut staged));
                    assert_eq!(WINDOW.accepts(image, ram), Ok(()));
                    assert_eq!(image.initial_handle, 1u64 << 32);
                    if has_service {
                        assert_eq!(image.service_handle, (1u64 << 32) | 1);
                    } else {
                        assert_eq!(image.service_handle, 0);
                    }
                    live_image = Some(*image);
                    seen.push(Seen::Start);
                }
                LoadedStep::AfterYield => seen.push(Seen::Yield),
                LoadedStep::AfterCall(v, s) => seen.push(Seen::Call(v, s)),
                LoadedStep::AfterLinuxSyscall(ret) => seen.push(Seen::Linux(ret)),
                LoadedStep::Retire => {
                    live_image = None;
                    seen.push(Seen::Retire);
                    return Ok(LoadedStop::Retired);
                }
                LoadedStep::Kill => {
                    live_image = None;
                    seen.push(Seen::Kill);
                    return Ok(LoadedStop::Retired);
                }
            }
            next.next().copied().ok_or("reason=script_ended")
        };
        // The heap's pages, as the loader passes them.
        let mut boot_seed = Some([0xA5u8; 32]);
        let result = run_programs(
            HEAP_PAGES,
            &mut |id| {
                visits[id] += 1;
                if visits[id] > 2 {
                    log.borrow_mut().push_str("interrupt\n");
                }
                Ok(visits[id])
            },
            &mut marker,
            fail_at,
            Some(UserProgram {
                enter: &mut fixed,
                handoff: None,
            }),
            Some(LoadedProgram {
                enter: &mut loaded,
                window: WINDOW,
                elf,
                isa: TargetIsa::X86_64,
                restart: restart.then_some(&mut audit as &mut SupervisionSink<'_>),
                linux_personality: false,
                services,
                boot_entropy: Some(&mut boot_seed),
            }),
        );
        drop(loaded);
        ((result, seen, marker), log.into_inner())
    }

    fn boot_supervised(
        elf: &[u8],
        script: &[LoadedStop],
        fail_at: Option<usize>,
        restart: bool,
    ) -> Booted {
        boot_loaded_with_service::<NoLoadedIo>(elf, script, fail_at, restart, None, None)
    }

    fn call(id: u16, argument: u64) -> LoadedStop {
        call_args(id, argument, 0, [0; 4])
    }

    fn call_mask(id: u16, argument: u64, mask: u64) -> LoadedStop {
        call_args(id, argument, mask, [0; 4])
    }

    fn call_args(id: u16, argument: u64, mask: u64, args: [u64; 4]) -> LoadedStop {
        LoadedStop::Call {
            root: 0x4300_0000,
            id,
            instruction: WINDOW.gateway + 16 * u64::from(id),
            argument,
            mask,
            args,
        }
    }

    #[test]
    fn loaded_program_runs_after_the_fixed_one_and_retires() {
        let elf = three_segment_elf(62, 6);
        let full = [
            call(THREAD_YIELD_ID, 0),
            call(THREAD_YIELD_ID, 0),
            call(THREAD_EXIT_ID, 0),
        ];
        let (result, seen, marker) = boot_loaded(&elf, &full, None);
        assert_eq!(result, Ok(()));
        assert_eq!(seen, [Seen::Start, Seen::Yield, Seen::Yield, Seen::Retire]);
        assert!(marker.ends_with(" exited=1 retired=1"), "{marker}");
        // Exiting at once refunds the unmade calls to the root.
        let (result, seen, _) = boot_loaded(&elf, &[call(THREAD_EXIT_ID, 0)], None);
        assert_eq!(result, Ok(()));
        assert_eq!(seen, [Seen::Start, Seen::Retire]);

        // Full 12-call native ABI lifecycle: abi_query, capability attenuation/
        // replacement/revocation, nested region open/close (Bet B1), NUC.07
        // channel IPC with payload copy + atomic handle transfer + W^X RX-write
        // refusal (BadAddress) + PeerClosed.
        let init_h = 1u64 << 32;
        let dup_h = (1u64 << 32) | 1;
        let rep_h = (2u64 << 32) | 1;
        let reg_h = (3u64 << 32) | 1;
        let ep_a = (4u64 << 32) | 1;
        let ep_b = (1u64 << 32) | 2;
        let xfer_h = (1u64 << 32) | 3;
        let recv_h = (2u64 << 32) | 3;
        let access_denied = abi_err_bits(AbiErr::AccessDenied);
        let invalid_arg = abi_err_bits(AbiErr::InvalidArgument);
        let budget_exhausted = abi_err_bits(AbiErr::BudgetExhausted);
        let bad_addr = abi_err_bits(AbiErr::BadAddress);
        let revoked = abi_err_bits(AbiErr::Revoked);
        let peer_closed = abi_err_bits(AbiErr::PeerClosed);
        let rx_va = WINDOW.base + PAGE as u64; // segment 1: RX
        let rw_va = WINDOW.base + 2 * PAGE as u64; // segment 2: RW (contains 0x55 bytes)
        let dst_va = rw_va + 64;
        let cap_script = [
            call(ABI_QUERY_ID, 0),
            call(ABI_QUERY_ID, 7),
            call_mask(HANDLE_DUPLICATE_ID, init_h, MAILBOX_READ_MASK),
            // Attenuated READ-only copy lacks Rights::DUPLICATE -> AccessDenied!
            call_mask(HANDLE_DUPLICATE_ID, dup_h, MAILBOX_READ_MASK),
            // Root-owned initial handle lacks Rights::REVOKE -> AccessDenied!
            call(HANDLE_REVOKE_ID, init_h),
            // Replace copy with NONE -> gen 2 in slot 1; old gen 1 -> BAD_HANDLE!
            call_mask(HANDLE_REPLACE_ID, dup_h, 0),
            call(HANDLE_CLOSE_ID, dup_h),
            call(HANDLE_CLOSE_ID, rep_h),
            // Bet B1 nested child region: over-budget refused, valid open+close refunds!
            call_mask(REGION_OPEN_ID, 999, 0),
            call_mask(REGION_OPEN_ID, 4, 2),
            call(REGION_CLOSE_ID, reg_h),
            call(REGION_CLOSE_ID, reg_h),
            // NUC.07 channel pair + duplicate transferable handle + atomic send/recv!
            call(CHANNEL_CREATE_ID, 4),
            call_mask(
                HANDLE_DUPLICATE_ID,
                ep_a,
                Rights::READ.union(Rights::TRANSFER).bits(),
            ),
            // Send 4 bytes from RW page + transfer xfer_h attenuated to READ only.
            call_args(
                CHANNEL_SEND_ID,
                ep_a,
                xfer_h,
                [rw_va, 4, Rights::READ.bits(), 0],
            ),
            // Transferred handle is immediately stale in sender's table!
            call(HANDLE_CLOSE_ID, xfer_h),
            // Send a second 4-byte message to test W^X RX-write refusal on receive.
            call_args(CHANNEL_SEND_ID, ep_a, 0, [rw_va, 4, 0, 0]),
            // Receive msg 1 into RW buffer -> gets 4 bytes + fresh recv_h!
            call_args(CHANNEL_RECEIVE_ID, ep_b, dst_va, [64, 0, 0, 0]),
            // Received handle was attenuated to READ -> duplicate refused!
            call_mask(HANDLE_DUPLICATE_ID, recv_h, Rights::READ.bits()),
            // Receive msg 2 into RX .text page -> W^X refuses with BadAddress!
            call_args(CHANNEL_RECEIVE_ID, ep_b, rx_va, [64, 0, 0, 0]),
            // Revoking ep_a makes ep_a Revoked and causes ep_b receive -> PeerClosed!
            call(HANDLE_REVOKE_ID, ep_a),
            call_args(CHANNEL_SEND_ID, ep_a, 0, [rw_va, 4, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, ep_b, dst_va, [64, 0, 0, 0]),
            call(THREAD_YIELD_ID, 0),
            call(THREAD_EXIT_ID, 0),
        ];
        let mut ram = Vec::new();
        let (result, seen, marker) = boot_loaded_with_service::<NoLoadedIo>(
            &elf,
            &cap_script,
            None,
            false,
            None,
            Some(&mut ram),
        );
        assert_eq!(result, Ok(()));
        assert!(marker.ends_with(" exited=1 retired=1"), "{marker}");
        assert_eq!(
            seen,
            [
                Seen::Start,
                Seen::Call(u64::from(NATIVE_ABI_VERSION), LOADED_ABI_CAPS),
                Seen::Call(0, invalid_arg),
                Seen::Call(dup_h, 0),
                Seen::Call(0, access_denied),
                Seen::Call(access_denied, access_denied),
                Seen::Call(rep_h, 0),
                Seen::Call(BAD_HANDLE_RESULT, BAD_HANDLE_RESULT),
                Seen::Call(0, 0),
                Seen::Call(0, budget_exhausted),
                Seen::Call(reg_h, 0),
                Seen::Call(3, 0),
                Seen::Call(0, BAD_HANDLE_RESULT),
                Seen::Call(ep_a, ep_b),
                Seen::Call(xfer_h, 0),
                Seen::Call(4, 0),
                Seen::Call(BAD_HANDLE_RESULT, BAD_HANDLE_RESULT),
                Seen::Call(4, 0),
                Seen::Call(4, recv_h),
                Seen::Call(0, access_denied),
                Seen::Call(bad_addr, 0),
                Seen::Call(0, 0),
                Seen::Call(0, revoked),
                Seen::Call(peer_closed, 0),
                Seen::Yield,
                Seen::Retire,
            ]
        );
        // Verify exact 4 bytes were copied across the NUC.07 channel into RW user RAM.
        let src_off = (rw_va - WINDOW.base) as usize;
        let dst_off = (dst_va - WINDOW.base) as usize;
        assert_eq!(&ram[dst_off..dst_off + 4], &ram[src_off..src_off + 4]);

        // Bootstrap STO.02 bootfs + SLOT:INFO/COMMIT + capability-scoped
        // CON/NET/BLK services + attenuation & out-of-range refusals + unclosed
        // nested region teardown.
        let os_rel = b"NAME=FrankenOS\nID=frankenos\nVERSION_ID=0.2.0\n";
        let svc_h = (1u64 << 32) | 1;
        let mut svc_elf = elf.clone();
        svc_elf.resize(0x2000 + 1024, 0);
        svc_elf[64 + 56 * 2 + 32..64 + 56 * 2 + 40].copy_from_slice(&1024u64.to_le_bytes());
        let reqs: &[&[u8]] = &[
            b"GET:/etc/os-release",
            b"GET:/etc/missing",
            b"SLOT:INFO",
            b"OPEN:CON",
            b"CON:WRITE:hello-fos\n",
            b"CON:WRITE:",
            b"OPEN:NET",
            b"NET:INFO",
            b"HTTP:18081:/r1",
            b"TCP:18080:PING1",
            b"OPEN:BLK",
            b"BLK:INFO",
            b"BLK:WRITE:0:FORBIDDEN",
            b"BLK:WRITE:1:NONCE:/r1",
            b"BLK:READ:1:9",
            b"SLOT:COMMIT",
        ];
        let mut req_va = Vec::new();
        let mut cur = 0usize;
        for req in reqs {
            svc_elf[0x2000 + cur..0x2000 + cur + req.len()].copy_from_slice(req);
            req_va.push((rw_va + cur as u64, req.len() as u64));
            cur += (req.len() + 7) & !7;
        }
        let reply_va = |slot: usize| rw_va + 0x400 + (slot as u64) * 64;
        // Slot allocations in handles.table:
        // slot 0: initial_handle; slot 1: svc_h; slot 2: nested region;
        // slot 3: con_h; slot 4: con_ro_h (attenuated READ-only);
        // slot 5: net_h; slot 6: blk_h.
        let con_h = (1u64 << 32) | 3;
        let con_ro_h = (1u64 << 32) | 4;
        let net_h = (1u64 << 32) | 5;
        let blk_h = (1u64 << 32) | 6;
        let svc_script = [
            call_mask(REGION_OPEN_ID, 3, 1),
            call_args(CHANNEL_SEND_ID, svc_h, 0, [req_va[0].0, req_va[0].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(0), [64, 0, 0, 0]),
            call_args(CHANNEL_SEND_ID, svc_h, 0, [req_va[1].0, req_va[1].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(1), [64, 0, 0, 0]),
            call_args(CHANNEL_SEND_ID, svc_h, 0, [req_va[2].0, req_va[2].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(2), [64, 0, 0, 0]),
            // OPEN:CON -> receive con_h, test attenuated READ-only refusal, write & bad_arg.
            call_args(CHANNEL_SEND_ID, svc_h, 0, [req_va[3].0, req_va[3].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(3), [64, 0, 0, 0]),
            call_mask(HANDLE_DUPLICATE_ID, con_h, Rights::READ.bits()),
            call_args(
                CHANNEL_SEND_ID,
                con_ro_h,
                0,
                [req_va[4].0, req_va[4].1, 0, 0],
            ),
            call_args(CHANNEL_SEND_ID, con_h, 0, [req_va[4].0, req_va[4].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, con_h, reply_va(4), [64, 0, 0, 0]),
            call_args(CHANNEL_SEND_ID, con_h, 0, [req_va[5].0, req_va[5].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, con_h, reply_va(5), [64, 0, 0, 0]),
            // OPEN:NET -> NET:INFO + HTTP + TCP.
            call_args(CHANNEL_SEND_ID, svc_h, 0, [req_va[6].0, req_va[6].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(6), [64, 0, 0, 0]),
            call_args(CHANNEL_SEND_ID, net_h, 0, [req_va[7].0, req_va[7].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, net_h, reply_va(7), [64, 0, 0, 0]),
            call_args(CHANNEL_SEND_ID, net_h, 0, [req_va[8].0, req_va[8].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, net_h, reply_va(8), [64, 0, 0, 0]),
            call_args(CHANNEL_SEND_ID, net_h, 0, [req_va[9].0, req_va[9].1, 0, 0]),
            call_args(CHANNEL_RECEIVE_ID, net_h, reply_va(9), [64, 0, 0, 0]),
            // OPEN:BLK -> BLK:INFO + sector-0 refusal + write/read sector 1.
            call_args(
                CHANNEL_SEND_ID,
                svc_h,
                0,
                [req_va[10].0, req_va[10].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(10), [64, 0, 0, 0]),
            call_args(
                CHANNEL_SEND_ID,
                blk_h,
                0,
                [req_va[11].0, req_va[11].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, blk_h, reply_va(11), [64, 0, 0, 0]),
            call_args(
                CHANNEL_SEND_ID,
                blk_h,
                0,
                [req_va[12].0, req_va[12].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, blk_h, reply_va(12), [64, 0, 0, 0]),
            call_args(
                CHANNEL_SEND_ID,
                blk_h,
                0,
                [req_va[13].0, req_va[13].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, blk_h, reply_va(13), [64, 0, 0, 0]),
            call_args(
                CHANNEL_SEND_ID,
                blk_h,
                0,
                [req_va[14].0, req_va[14].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, blk_h, reply_va(14), [64, 0, 0, 0]),
            // SLOT:COMMIT succeeds once, second SLOT:COMMIT refuses with ERR:NOT_TRIAL.
            call_args(
                CHANNEL_SEND_ID,
                svc_h,
                0,
                [req_va[15].0, req_va[15].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(15), [64, 0, 0, 0]),
            call_args(
                CHANNEL_SEND_ID,
                svc_h,
                0,
                [req_va[15].0, req_va[15].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(16), [64, 0, 0, 0]),
            call(THREAD_EXIT_ID, 0),
        ];
        let mut sim_io = SimLoadedIo::new(os_rel);
        let mut svc_ram = Vec::new();
        let (result, seen, _) = boot_loaded_with_service(
            &svc_elf,
            &svc_script,
            None,
            false,
            Some(&mut sim_io),
            Some(&mut svc_ram),
        );
        assert_eq!(result, Ok(()));
        let reply_bytes = |slot: usize, len: usize| {
            let off = (reply_va(slot) - WINDOW.base) as usize;
            &svc_ram[off..off + len]
        };
        assert_eq!(reply_bytes(0, os_rel.len()), os_rel);
        assert_eq!(reply_bytes(1, 10), b"ERR:ENOENT");
        assert_eq!(reply_bytes(2, 33), b"OK:slot=2 gen=4 mode=trial rem=1 ");
        assert_eq!(reply_bytes(3, 6), b"OK:CON");
        assert!(seen.contains(&Seen::Call(6, con_h)));
        assert!(seen.contains(&Seen::Call(0, access_denied)));
        assert_eq!(reply_bytes(4, 5), b"OK:10");
        assert_eq!(reply_bytes(5, 11), b"ERR:BAD_ARG");
        assert_eq!(reply_bytes(6, 6), b"OK:NET");
        assert!(seen.contains(&Seen::Call(6, net_h)));
        assert_eq!(reply_bytes(7, 25), b"OK:ip=10.0.2.15 gw=10.0.2");
        assert_eq!(reply_bytes(8, 16), b"OK:200:NONCE:/r1");
        assert_eq!(reply_bytes(9, 12), b"OK:ACK:PING1");
        assert_eq!(reply_bytes(10, 6), b"OK:BLK");
        assert!(seen.contains(&Seen::Call(6, blk_h)));
        assert_eq!(reply_bytes(11, 29), b"OK:base=2048 count=4 user_sta");
        assert_eq!(reply_bytes(12, 16), b"ERR:OUT_OF_RANGE");
        assert_eq!(reply_bytes(13, 6), b"OK:1:9");
        assert_eq!(reply_bytes(14, 12), b"OK:NONCE:/r1");
        assert_eq!(reply_bytes(15, 25), b"OK:committed slot=2 gen=5");
        assert_eq!(reply_bytes(16, 13), b"ERR:NOT_TRIAL");
        assert_eq!(sim_io.console_writes, std::vec![b"hello-fos\n".to_vec()]);
        assert_eq!(sim_io.sectors[0], [0u8; SECTOR]);
        assert_eq!(&sim_io.sectors[1][..9], b"NONCE:/r1");
        assert!(!sim_io.trial_active);

        // Supervised restart (`fos-lbmwn` + `fos-gmu0o.2`): instance 1 opens BLK,
        // persists sector 1, and yields -> Nucleus kills it, proves its service +
        // BLK handles dead, starts fresh instance 2 which reads sector 1 cleanly.
        let inst_blk_h = (1u64 << 32) | 2;
        let restart_script = [
            // Instance 1: OPEN:BLK -> BLK:WRITE:1:NONCE:/r1 -> yield (killed!)
            call_args(
                CHANNEL_SEND_ID,
                svc_h,
                0,
                [req_va[10].0, req_va[10].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(0), [64, 0, 0, 0]),
            call_args(
                CHANNEL_SEND_ID,
                inst_blk_h,
                0,
                [req_va[13].0, req_va[13].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, inst_blk_h, reply_va(1), [64, 0, 0, 0]),
            call(THREAD_YIELD_ID, 0),
            // Instance 2 (fresh region & table): OPEN:BLK -> BLK:READ:1:9 -> exit(0)
            call_args(
                CHANNEL_SEND_ID,
                svc_h,
                0,
                [req_va[10].0, req_va[10].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, svc_h, reply_va(0), [64, 0, 0, 0]),
            call_args(
                CHANNEL_SEND_ID,
                inst_blk_h,
                0,
                [req_va[14].0, req_va[14].1, 0, 0],
            ),
            call_args(CHANNEL_RECEIVE_ID, inst_blk_h, reply_va(2), [64, 0, 0, 0]),
            call(THREAD_EXIT_ID, 0),
        ];
        let mut restart_io = SimLoadedIo::new(os_rel);
        let mut restart_ram = Vec::new();
        let (result, seen, _) = boot_loaded_with_service(
            &svc_elf,
            &restart_script,
            None,
            true,
            Some(&mut restart_io),
            Some(&mut restart_ram),
        );
        assert_eq!(result, Ok(()));
        assert!(seen.contains(&Seen::Kill));
        let off2 = (reply_va(2) - WINDOW.base) as usize;
        assert_eq!(&restart_ram[off2..off2 + 12], b"OK:NONCE:/r1");

        // Track E (`fos-gmu0o.2` / `FOS-INV-10` / `FOS-INV-11` / `FOS-INV-26`):
        // 1. Direct on-disk ext4 engine test on `SimDisk` via `BlockDeviceRuntime`:
        //    create, readback, overwrite, invalid-name refusal, and untouched Data sector 0.
        let mut ext4_io = SimLoadedIo::new(os_rel);
        assert!(ext4_io.ext4_available());
        let mut ebuf = [0u8; 64];
        assert_eq!(
            ext4_io.ext4_read_file("missing.txt", &mut ebuf),
            Err("enoent")
        );
        assert_eq!(
            ext4_io.ext4_write_sync_file("../escape", b"bad"),
            Err("bad_arg")
        );
        assert_eq!(
            ext4_io.ext4_write_sync_file("seed.txt", b"hello-ext4-v1"),
            Ok(())
        );
        assert_eq!(ext4_io.ext4_read_file("seed.txt", &mut ebuf), Ok(13));
        assert_eq!(&ebuf[..13], b"hello-ext4-v1");
        assert_eq!(
            ext4_io.ext4_write_sync_file("seed.txt", b"overwrite-ok!"),
            Ok(())
        );
        assert_eq!(ext4_io.ext4_read_file("seed.txt", &mut ebuf), Ok(13));
        assert_eq!(&ebuf[..13], b"overwrite-ok!");
        let mut sec0 = [[0u8; SECTOR]];
        ext4_io
            .ext4_disk
            .read_blocks(ext4_io.ext4_first_lba, &mut sec0)
            .unwrap();
        assert_eq!(&sec0[0][..15], b"FOS-DATA-PROBE1");

        // 2. Full `Personality::Linux` execution on BOTH x86_64 and aarch64 syscall tables,
        //    proving FOS-INV-11 (zero gateway & zero native handles), real on-disk ext4 with
        //    `fsync` durability cut under `supervise=restart`, confined TCP (`10.0.2.2` OK,
        //    `1.1.1.1` -> `-EACCES`), `/dev/kvm` -> `-ENOENT`, unknown syscall -> `-ENOSYS`,
        //    and bad VA -> `-EFAULT` without crashing the kernel.
        let boot_linux = |elf_bytes: &[u8],
                          isa: TargetIsa,
                          script: &[LoadedStop],
                          restart: bool,
                          services: Option<&mut SimLoadedIo>,
                          user_ram: Option<&mut Vec<u8>>|
         -> Booted {
            let mut seen = std::vec::Vec::new();
            let mut marker = std::string::String::new();
            let mut visits = [0; 2];
            let mut fixed = fixed_stop;
            let mut next = script.iter();
            let mut live_image: Option<LoadedImage> = None;
            let mut fallback_ram = Vec::new();
            let ram = user_ram.unwrap_or(&mut fallback_ram);
            let mut staged = false;
            let mut loaded = |step: LoadedStep<'_>| {
                match step {
                    LoadedStep::ReadUser { va, dst } => {
                        let img = live_image.ok_or("reason=loaded_order")?;
                        let Some(off) = img.user_slice_offset(WINDOW, va, dst.len(), false) else {
                            return Ok(LoadedStop::MemoryDenied);
                        };
                        if !dst.is_empty() {
                            dst.copy_from_slice(&ram[off..off + dst.len()]);
                        }
                        return Ok(LoadedStop::MemoryOk(dst.len()));
                    }
                    LoadedStep::WriteUser { va, src } => {
                        let img = live_image.ok_or("reason=loaded_order")?;
                        let Some(off) = img.user_slice_offset(WINDOW, va, src.len(), true) else {
                            return Ok(LoadedStop::MemoryDenied);
                        };
                        if !src.is_empty() {
                            ram[off..off + src.len()].copy_from_slice(src);
                        }
                        return Ok(LoadedStop::MemoryOk(src.len()));
                    }
                    LoadedStep::SetThreadPointer(addr) => {
                        return Ok(if addr >> 47 == 0 {
                            LoadedStop::MemoryOk(0)
                        } else {
                            LoadedStop::MemoryDenied
                        });
                    }
                    LoadedStep::Stage { va, src } => {
                        assert!(live_image.is_none());
                        return stage_into(ram, &mut staged, va, src);
                    }
                    LoadedStep::Start(image) => {
                        // FOS-INV-11: Linux space has ZERO gateway and ZERO native handles!
                        assert!(core::mem::take(&mut staged));
                        assert_eq!(WINDOW.accepts(image, ram), Ok(()));
                        assert_eq!(image.personality, TrapPersonality::Linux);
                        assert_eq!(image.gateway, 0);
                        assert_eq!(image.initial_handle, 0);
                        assert_eq!(image.service_handle, 0);
                        live_image = Some(*image);
                        seen.push(Seen::Start);
                    }
                    LoadedStep::AfterLinuxSyscall(ret) => seen.push(Seen::Linux(ret)),
                    LoadedStep::Retire => {
                        live_image = None;
                        seen.push(Seen::Retire);
                        return Ok(LoadedStop::Retired);
                    }
                    LoadedStep::Kill => {
                        live_image = None;
                        seen.push(Seen::Kill);
                        return Ok(LoadedStop::Retired);
                    }
                    _ => return Err("reason=loaded_order"),
                }
                next.next().copied().ok_or("reason=script_ended")
            };
            let mut records = 0;
            let mut last = None;
            let mut audit = |line: &SerialAuditLine, region: Option<RegionId>| {
                records += 1;
                last = Some(line.event_kind);
                assert!(line.seq == records && region.is_some(), "{line:?}");
                Ok(())
            };
            let mut boot_seed = Some([0x3Cu8; 32]);
            let result = run_programs(
                HEAP_PAGES,
                &mut |id| {
                    visits[id] += 1;
                    Ok(visits[id])
                },
                &mut marker,
                None,
                Some(UserProgram {
                    enter: &mut fixed,
                    handoff: None,
                }),
                Some(LoadedProgram {
                    enter: &mut loaded,
                    window: WINDOW,
                    elf: elf_bytes,
                    isa,
                    restart: restart.then_some(&mut audit as &mut SupervisionSink<'_>),
                    linux_personality: true,
                    services,
                    boot_entropy: Some(&mut boot_seed),
                }),
            );
            assert!(result.is_err() || boot_seed.is_none());
            drop(loaded);
            // A complete supervised boot's last record is the stop. A program
            // that exits without yielding was never ready, so it has seven.
            let stop = restart.then_some(AuditEventKind::ServiceShutdown);
            assert!(result.is_err() || last == stop, "{last:?}");
            (result, seen, marker)
        };

        let mut linux_elf = svc_elf.clone();
        linux_elf.resize(0x2000 + 2048, 0);
        linux_elf[64 + 56 * 2 + 32..64 + 56 * 2 + 40].copy_from_slice(&2048u64.to_le_bytes());
        let put_str = |buf: &mut [u8], off: usize, s: &[u8]| -> u64 {
            buf[0x2000 + off..0x2000 + off + s.len()].copy_from_slice(s);
            rw_va + off as u64
        };
        let p_r1 = put_str(&mut linux_elf, 0x00, b"/data/r1.txt\0");
        let p_unflushed = put_str(&mut linux_elf, 0x20, b"/data/unflushed.txt\0");
        let p_osrel = put_str(&mut linux_elf, 0x40, b"/etc/os-release\0");
        let p_status = put_str(&mut linux_elf, 0x60, b"/proc/self/status\0");
        let p_kvm = put_str(&mut linux_elf, 0x80, b"/dev/kvm\0");
        let p_devnull = put_str(&mut linux_elf, 0xA0, b"/dev/null\0");
        let p_payload = put_str(&mut linux_elf, 0xC0, b"LINUX-R1-DATA");
        let p_decoy = put_str(&mut linux_elf, 0xE0, b"UNFLUSHED-DECOY");
        let p_tcp_req = put_str(&mut linux_elf, 0x100, b"PING-LINUX");
        let p_con_msg = put_str(&mut linux_elf, 0x120, b"LINUX_FIRST_BREATH_OK\n");
        let p_pwrite = put_str(&mut linux_elf, 0x140, b"V2");
        // sockaddr_in for 10.0.2.2:18080 (allowed) and 1.1.1.1:80 (refused -> -EACCES).
        let mut sa_ok = [0u8; 16];
        sa_ok[0..2].copy_from_slice(&2u16.to_le_bytes());
        sa_ok[2..4].copy_from_slice(&18080u16.to_be_bytes());
        sa_ok[4..8].copy_from_slice(&[10, 0, 2, 2]);
        let p_sa_ok = put_str(&mut linux_elf, 0x160, &sa_ok);
        let mut sa_bad = [0u8; 16];
        sa_bad[0..2].copy_from_slice(&2u16.to_le_bytes());
        sa_bad[2..4].copy_from_slice(&80u16.to_be_bytes());
        sa_bad[4..8].copy_from_slice(&[1, 1, 1, 1]);
        let p_sa_bad = put_str(&mut linux_elf, 0x180, &sa_bad);
        // iovec[1] pointing to p_con_msg (22 bytes) for writev(1, ...).
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&p_con_msg.to_le_bytes());
        iov[8..16].copy_from_slice(&22u64.to_le_bytes());
        let p_iov = put_str(&mut linux_elf, 0x1A0, &iov);

        let b_r1 = rw_va + 0x200;
        let b_tcp = rw_va + 0x280;
        let b_osrel = rw_va + 0x300;
        let b_status = rw_va + 0x380;
        let b_cwd = rw_va + 0x440;
        let b_rand = rw_va + 0x460;
        let b_uts = rw_va + 0x480;

        let lsys = |nr: u64, args: [u64; 6], exit_status: Option<u64>, is_yield: bool| {
            LoadedStop::LinuxSyscall {
                root: 0x4300_0000,
                instruction: rx_va + 0x10,
                nr,
                args,
                exit_status,
                is_yield,
            }
        };
        let at_fdcwd = LINUX_AT_FDCWD as i64 as u64;
        let linux_script = [
            // --- Instance #1 (killed on sched_yield) ---
            // openat("/data/r1.txt", O_CREAT|O_WRONLY|O_TRUNC) -> fd 3
            lsys(
                257,
                [
                    at_fdcwd,
                    p_r1,
                    LINUX_O_CREAT | LINUX_O_WRONLY | LINUX_O_TRUNC,
                    0o644,
                    0,
                    0,
                ],
                None,
                false,
            ),
            // write(3, "LINUX-R1-DATA", 13) -> 13
            lsys(1, [3, p_payload, 13, 0, 0, 0], None, false),
            // fsync(3) -> 0 (persists to real SimDisk ext4!)
            lsys(74, [3, 0, 0, 0, 0, 0], None, false),
            // close(3) -> 0
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // openat("/data/unflushed.txt", O_CREAT|O_WRONLY|O_TRUNC) -> fd 3
            lsys(
                257,
                [
                    at_fdcwd,
                    p_unflushed,
                    LINUX_O_CREAT | LINUX_O_WRONLY | LINUX_O_TRUNC,
                    0o644,
                    0,
                    0,
                ],
                None,
                false,
            ),
            // write(3, "UNFLUSHED-DECOY", 15) -> 15 (NO fsync!)
            lsys(1, [3, p_decoy, 15, 0, 0, 0], None, false),
            // close(3) -> 0
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // sched_yield() -> supervise=restart KILL!
            lsys(24, [0; 6], None, true),
            // --- Instance #2 (fresh region & FD table) ---
            // getpid() -> 4, getppid() -> 1, getuid() -> 1000
            lsys(39, [0; 6], None, false),
            lsys(110, [0; 6], None, false),
            lsys(102, [0; 6], None, false),
            // uname(b_uts) -> 0, getcwd(b_cwd, 32) -> 2, getrandom(b_rand, 16, 0) -> 16
            lsys(63, [b_uts, 0, 0, 0, 0, 0], None, false),
            lsys(79, [b_cwd, 32, 0, 0, 0, 0], None, false),
            lsys(318, [b_rand, 16, 0, 0, 0, 0], None, false),
            // Durability cut check: openat("/data/unflushed.txt", O_RDONLY) -> -ENOENT!
            lsys(257, [at_fdcwd, p_unflushed, 0, 0, 0, 0], None, false),
            // Read persisted /data/r1.txt -> fd 3, read 13 bytes, pwrite64("V2"@11), fdatasync, close
            lsys(257, [at_fdcwd, p_r1, LINUX_O_RDWR, 0, 0, 0], None, false),
            lsys(0, [3, b_r1, 32, 0, 0, 0], None, false),
            lsys(18, [3, p_pwrite, 2, 11, 0, 0], None, false),
            lsys(75, [3, 0, 0, 0, 0, 0], None, false),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // Read /etc/os-release (RO OK, WR -> -EROFS) & /proc/self/status & /dev/null
            lsys(
                257,
                [at_fdcwd, p_osrel, LINUX_O_WRONLY, 0, 0, 0],
                None,
                false,
            ),
            lsys(257, [at_fdcwd, p_osrel, 0, 0, 0, 0], None, false),
            lsys(0, [3, b_osrel, 64, 0, 0, 0], None, false),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            lsys(257, [at_fdcwd, p_status, 0, 0, 0, 0], None, false),
            lsys(0, [3, b_status, 96, 0, 0, 0], None, false),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            lsys(
                257,
                [at_fdcwd, p_devnull, LINUX_O_RDWR, 0, 0, 0],
                None,
                false,
            ),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // Confinement: /dev/kvm -> -ENOENT!
            lsys(257, [at_fdcwd, p_kvm, 0, 0, 0, 0], None, false),
            // Confined TCP socket: 1.1.1.1 -> -EACCES, 10.0.2.2:18080 -> ACK:PING-LINUX
            lsys(41, [2, 1, 0, 0, 0, 0], None, false),
            lsys(42, [3, p_sa_bad, 16, 0, 0, 0], None, false),
            lsys(42, [3, p_sa_ok, 16, 0, 0, 0], None, false),
            lsys(44, [3, p_tcp_req, 10, 0, 0, 0], None, false),
            lsys(45, [3, b_tcp, 32, 0, 0, 0], None, false),
            lsys(48, [3, 1, 0, 0, 0, 0], None, false),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // writev(1, iov, 1) -> console, unknown syscall 999 -> -ENOSYS, bad VA -> -EFAULT
            lsys(20, [1, p_iov, 1, 0, 0, 0], None, false),
            lsys(999, [0; 6], None, false),
            lsys(257, [at_fdcwd, 0xDEAD_0000, 0, 0, 0, 0], None, false),
            // exit_group(0) -> clean retire!
            lsys(231, [0; 6], Some(0), false),
        ];
        let mut linux_io = SimLoadedIo::new(os_rel);
        let mut linux_ram = Vec::new();
        let (res, lseen, lmarker) = boot_linux(
            &linux_elf,
            TargetIsa::X86_64,
            &linux_script,
            true,
            Some(&mut linux_io),
            Some(&mut linux_ram),
        );
        assert_eq!(res, Ok(()));
        assert!(lmarker.ends_with(" exited=1 retired=1"), "{lmarker}");
        assert!(lseen.contains(&Seen::Kill));
        assert!(lseen.contains(&Seen::Linux((-LINUX_ENOENT) as u64)));
        assert!(lseen.contains(&Seen::Linux((-LINUX_EROFS) as u64)));
        assert!(lseen.contains(&Seen::Linux((-LINUX_EACCES) as u64)));
        assert!(lseen.contains(&Seen::Linux((-LINUX_ENOSYS) as u64)));
        assert!(lseen.contains(&Seen::Linux((-LINUX_EFAULT) as u64)));
        let ram_slice = |va: u64, len: usize| {
            let off = (va - WINDOW.base) as usize;
            &linux_ram[off..off + len]
        };
        assert_eq!(ram_slice(b_r1, 13), b"LINUX-R1-DATA");
        assert_eq!(ram_slice(b_tcp, 14), b"ACK:PING-LINUX");
        assert_eq!(ram_slice(b_osrel, os_rel.len()), os_rel);
        assert!(ram_slice(b_status, 64).starts_with(b"Name:\tinit\nPid:\t4\n"));
        assert_eq!(ram_slice(b_cwd, 2), b"/\0");
        assert_eq!(ram_slice(b_uts, 6), b"Linux\0");
        assert_eq!(ram_slice(b_uts + 4 * 65, 7), b"x86_64\0");
        assert_eq!(
            linux_io.console_writes,
            std::vec![b"LINUX_FIRST_BREATH_OK\n".to_vec()]
        );
        // Verify on-disk ext4 after shutdown has updated r1.txt ("LINUX-R1-DAV2") and NO unflushed.txt!
        assert_eq!(
            linux_io.ext4_read_file("unflushed.txt", &mut ebuf),
            Err("enoent")
        );
        assert_eq!(linux_io.ext4_read_file("r1.txt", &mut ebuf), Ok(13));
        assert_eq!(&ebuf[..13], b"LINUX-R1-DAV2");

        // Negative controls under Personality::Linux:
        // (a) Nonzero exit_group(7) -> reason=loaded_status
        let (bad_exit, _, _) = boot_linux(
            &linux_elf,
            TargetIsa::X86_64,
            &[lsys(231, [7, 0, 0, 0, 0, 0], Some(7), false)],
            false,
            None,
            None,
        );
        assert_eq!(bad_exit, Err("reason=loaded_status"));
        // (b) Unmapped gateway jump / Refused stop -> reason=loaded_refused (FOS-INV-11)
        let (gw_fault, _, _) = boot_linux(
            &linux_elf,
            TargetIsa::X86_64,
            &[LoadedStop::Refused {
                pc: WINDOW.gateway,
                syndrome: 14,
            }],
            false,
            None,
            None,
        );
        assert_eq!(gw_fault, Err("reason=loaded_refused"));
        // (c) AArch64 Linux syscall table decode sanity check (getpid=172, uname=160, exit_group=94)
        let mut arm_elf = three_segment_elf(183, 6);
        arm_elf.resize(0x2000 + 2048, 0);
        arm_elf[64 + 56 * 2 + 32..64 + 56 * 2 + 40].copy_from_slice(&2048u64.to_le_bytes());
        let mut arm_ram = Vec::new();
        let (arm_res, arm_seen, _) = boot_linux(
            &arm_elf,
            TargetIsa::Aarch64,
            &[
                lsys(172, [0; 6], None, false),                 // getpid -> 4
                lsys(160, [b_uts, 0, 0, 0, 0, 0], None, false), // uname -> aarch64
                lsys(94, [0; 6], Some(0), false),               // exit_group(0)
            ],
            false,
            None,
            Some(&mut arm_ram),
        );
        assert_eq!(arm_res, Ok(()));
        assert_eq!(
            arm_seen,
            [Seen::Start, Seen::Linux(4), Seen::Linux(0), Seen::Retire]
        );
        let uts_off = (b_uts - WINDOW.base) as usize;
        assert_eq!(
            &arm_ram[uts_off + 4 * 65..uts_off + 4 * 65 + 8],
            b"aarch64\0"
        );

        // Track F (`FOS-INV-26`, Bet B3/B4/B5):
        // 1. Multi-block (12 KiB = 3 blocks) ext4 + subdirs + rename (atomic replace &
        //    cross-dir) + unlink/rmdir + exact block/inode/used_dir reclamation!
        let mut f_io = SimLoadedIo::new(os_rel);
        let read_sb_counts = |io: &mut SimLoadedIo| -> (u32, u32, u16) {
            let mut alloc = AllocBudget::unlimited();
            let (first, secs, vblks) =
                ext4_slice_extent(io.ext4_first_lba, io.ext4_data_blocks).unwrap();
            let mut sb_b = alloc_zeroed_buf(EXT4_BLOCK_BYTES, &mut alloc).unwrap();
            let mut gd_b = alloc_zeroed_buf(EXT4_BLOCK_BYTES, &mut alloc).unwrap();
            ext4_read_block(&mut io.ext4_disk, first, secs, 0, &mut sb_b, &mut alloc).unwrap();
            ext4_read_block(&mut io.ext4_disk, first, secs, 1, &mut gd_b, &mut alloc).unwrap();
            let sb = Ext4Super::parse(&sb_b, &gd_b, vblks).unwrap();
            assert_eq!(sb.free_blocks as u16, sb.gd_free_blocks);
            assert_eq!(sb.free_inodes as u16, sb.gd_free_inodes);
            (sb.free_blocks, sb.free_inodes, sb.gd_used_dirs)
        };
        let init_counts = read_sb_counts(&mut f_io);
        assert_eq!(f_io.ext4_mkdir("sub"), Ok(()));
        assert_eq!(f_io.ext4_mkdir("sub"), Err("eexist"));
        assert_eq!(f_io.ext4_mkdir("sub/deep"), Ok(()));
        let big_data: std::vec::Vec<u8> = (0..12288usize)
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        assert_eq!(f_io.ext4_write_sync_file("sub/big.bin", &big_data), Ok(()));
        let st_big = f_io.ext4_stat("sub/big.bin").unwrap();
        assert_eq!(
            (st_big.mode, st_big.size, st_big.blocks_512),
            (0x81A4, 12288, 24)
        );
        let mut big_back = std::vec![0u8; 12288];
        assert_eq!(f_io.ext4_read_file("sub/big.bin", &mut big_back), Ok(12288));
        assert_eq!(big_back, big_data);
        // Shrink overwrite (3 blocks -> 2 blocks) exercises CoW extent reallocation + free!
        assert_eq!(
            f_io.ext4_write_sync_file("sub/big.bin", &big_data[..5000]),
            Ok(())
        );
        let st_shrunk = f_io.ext4_stat("sub/big.bin").unwrap();
        assert_eq!((st_shrunk.size, st_shrunk.blocks_512), (5000, 16));
        let mut shrunk_back = std::vec![0u8; 5000];
        assert_eq!(
            f_io.ext4_read_file("sub/big.bin", &mut shrunk_back),
            Ok(5000)
        );
        assert_eq!(shrunk_back, &big_data[..5000]);
        // Atomic same-dir replace rename + cross-dir rename + non-empty rmdir refusal.
        assert_eq!(
            f_io.ext4_write_sync_file("sub/tmp.txt", b"ATOMIC-V2"),
            Ok(())
        );
        assert_eq!(
            f_io.ext4_write_sync_file("sub/final.txt", b"OLD-TARGET"),
            Ok(())
        );
        assert_eq!(f_io.ext4_rename("sub/tmp.txt", "sub/final.txt"), Ok(()));
        assert_eq!(f_io.ext4_stat("sub/tmp.txt"), Err("enoent"));
        assert_eq!(f_io.ext4_read_file("sub/final.txt", &mut ebuf), Ok(9));
        assert_eq!(&ebuf[..9], b"ATOMIC-V2");
        assert_eq!(
            f_io.ext4_rename("sub/final.txt", "sub/deep/moved.txt"),
            Ok(())
        );
        let deep_entries = f_io.ext4_list_dir("sub/deep").unwrap();
        assert!(
            deep_entries
                .iter()
                .any(|e| &e.name[..usize::from(e.name_len)] == b"moved.txt")
        );
        assert_eq!(f_io.ext4_unlink("sub/deep", true), Err("enotempty"));
        assert_eq!(f_io.ext4_unlink("sub/deep", false), Err("eisdir"));
        assert_eq!(f_io.ext4_unlink("sub/deep/moved.txt", true), Err("enotdir"));
        assert_eq!(f_io.ext4_unlink("sub/deep/moved.txt", false), Ok(()));
        assert_eq!(f_io.ext4_unlink("sub/deep", true), Ok(()));
        assert_eq!(f_io.ext4_unlink("sub/big.bin", false), Ok(()));
        assert_eq!(f_io.ext4_unlink("sub", true), Ok(()));
        assert_eq!(
            read_sb_counts(&mut f_io),
            init_counts,
            "zero leaked ext4 blocks/inodes/dirs"
        );

        // 2. Full Tier-1 Linux POSIX syscalls + SHA-256 Witness audit log + tamper control
        //    on BOTH x86_64 and aarch64!
        let mut posix_elf = three_segment_elf(62, 6);
        posix_elf.resize(0x2000 + 4096, 0);
        // Map 4 RW pages (0x2000..0x6000 = 16 KiB) so we can exercise multi-block 5000B I/O!
        posix_elf[64 + 56 * 2 + 32..64 + 56 * 2 + 40].copy_from_slice(&4096u64.to_le_bytes());
        posix_elf[64 + 56 * 2 + 40..64 + 56 * 2 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        let p_sub = put_str(&mut posix_elf, 0x00, b"/data/sub\0");
        let p_tmp = put_str(&mut posix_elf, 0x20, b"/data/sub/tmp.bin\0");
        let p_fin = put_str(&mut posix_elf, 0x40, b"/data/sub/fin.bin\0");
        let p_wit = put_str(&mut posix_elf, 0x60, b"/proc/self/witness\0");
        let p_tam = put_str(&mut posix_elf, 0x80, b"/data/tamper\0");
        let p_pipe_msg = put_str(&mut posix_elf, 0xA0, b"PIPE-DUP3-OK");
        let p_fs_val = WINDOW.base + 0x1238;
        // Fill 2000 bytes at offset 0x200 (multi-chunk > 512B MAX_LOADED_IO!) for write+readback.
        for i in 0..2000usize {
            posix_elf[0x2000 + 0x200 + i] = ((i * 13 + 7) & 0xFF) as u8;
        }
        let va_src2k = rw_va + 0x200;
        let va_dst2k = rw_va + 0x1000;
        let va_stat = rw_va + 0x2000;
        let va_dents = rw_va + 0x2100;
        let va_pipefd = rw_va + 0x2300;
        let va_pbuf = rw_va + 0x2320;
        let va_ts1 = rw_va + 0x2360;
        let va_ts2 = rw_va + 0x2380;
        let va_fs = rw_va + 0x23A0;
        let va_wit = rw_va + 0x2400;

        let posix_script = [
            // mkdirat("/data/sub") -> 0
            lsys(258, [at_fdcwd, p_sub, 0o755, 0, 0, 0], None, false),
            // openat("/data/sub/tmp.bin", O_CREAT|O_RDWR|O_TRUNC) -> fd 3
            lsys(
                257,
                [
                    at_fdcwd,
                    p_tmp,
                    LINUX_O_CREAT | LINUX_O_RDWR | LINUX_O_TRUNC,
                    0o644,
                    0,
                    0,
                ],
                None,
                false,
            ),
            // write(3, va_src2k, 2000) -> 2000 (crosses 512B MAX_LOADED_IO boundary!)
            lsys(1, [3, va_src2k, 2000, 0, 0, 0], None, false),
            // fsync(3) -> 0 (ext4 + Witness record #2)
            lsys(74, [3, 0, 0, 0, 0, 0], None, false),
            // close(3) -> 0
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // renameat2("/data/sub/tmp.bin", "/data/sub/fin.bin", 0) -> 0 (Witness record #3)
            lsys(316, [at_fdcwd, p_tmp, at_fdcwd, p_fin, 0, 0], None, false),
            // newfstatat("/data/sub/fin.bin", va_stat, 0) -> 0
            lsys(262, [at_fdcwd, p_fin, va_stat, 0, 0, 0], None, false),
            // openat("/data/sub/fin.bin", O_RDONLY) -> fd 3; read 2000 bytes; close
            lsys(257, [at_fdcwd, p_fin, 0, 0, 0, 0], None, false),
            lsys(0, [3, va_dst2k, 2000, 0, 0, 0], None, false),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // openat("/data/sub", O_RDONLY|O_DIRECTORY) -> fd 3; getdents64; close
            lsys(
                257,
                [
                    at_fdcwd,
                    p_sub,
                    linux_abi::x86_64::open::O_DIRECTORY,
                    0,
                    0,
                    0,
                ],
                None,
                false,
            ),
            lsys(217, [3, va_dents, 512, 0, 0, 0], None, false),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // faccessat("/data/sub/fin.bin", R_OK|W_OK=6) -> 0
            lsys(269, [at_fdcwd, p_fin, 6, 0, 0, 0], None, false),
            // pipe2(va_pipefd, O_CLOEXEC) -> fd 3 (r), fd 4 (w)
            lsys(293, [va_pipefd, LINUX_O_CLOEXEC, 0, 0, 0, 0], None, false),
            // dup3(4, 7, 0) -> 7; close(4); write(7, "PIPE-DUP3-OK", 12); close(7)
            lsys(292, [4, 7, 0, 0, 0, 0], None, false),
            lsys(3, [4, 0, 0, 0, 0, 0], None, false),
            lsys(1, [7, p_pipe_msg, 12, 0, 0, 0], None, false),
            lsys(3, [7, 0, 0, 0, 0, 0], None, false),
            // read(3, va_pbuf, 32) -> 12; read(3, va_pbuf, 32) -> 0 (EOF!); close(3)
            lsys(0, [3, va_pbuf, 32, 0, 0, 0], None, false),
            lsys(0, [3, va_pbuf, 32, 0, 0, 0], None, false),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            // ioctl(1, 0x5401, 0) -> -ENOTTY; clock_gettime monotonic x2; arch_prctl SET FS, a
            // SET FS Frame refuses (-EPERM, the old value stays), GET FS
            lsys(16, [1, 0x5401, 0, 0, 0, 0], None, false),
            lsys(228, [1, va_ts1, 0, 0, 0, 0], None, false),
            lsys(228, [1, va_ts2, 0, 0, 0, 0], None, false),
            lsys(
                158,
                [
                    linux_abi::x86_64::arch_prctl::ARCH_SET_FS,
                    p_fs_val,
                    0,
                    0,
                    0,
                    0,
                ],
                None,
                false,
            ),
            lsys(
                158,
                [
                    linux_abi::x86_64::arch_prctl::ARCH_SET_FS,
                    0xFFFF_8000_0000_0000,
                    0,
                    0,
                    0,
                    0,
                ],
                None,
                false,
            ),
            lsys(
                158,
                [
                    linux_abi::x86_64::arch_prctl::ARCH_GET_FS,
                    va_fs,
                    0,
                    0,
                    0,
                    0,
                ],
                None,
                false,
            ),
            // unlinkat("/data/sub/fin.bin", 0) -> 0 (Witness record #4)
            lsys(263, [at_fdcwd, p_fin, 0, 0, 0, 0], None, false),
            // openat("/proc/self/witness", O_RDONLY) -> fd 3; read; close
            lsys(257, [at_fdcwd, p_wit, 0, 0, 0, 0], None, false),
            lsys(0, [3, va_wit, 1024, 0, 0, 0], None, false),
            lsys(3, [3, 0, 0, 0, 0, 0], None, false),
            lsys(231, [0; 6], Some(0), false),
        ];
        let mut p_io = SimLoadedIo::new(os_rel);
        let mut p_ram = Vec::new();
        let (pres, pseen, _) = boot_linux(
            &posix_elf,
            TargetIsa::X86_64,
            &posix_script,
            false,
            Some(&mut p_io),
            Some(&mut p_ram),
        );
        assert_eq!(pres, Ok(()));
        assert!(pseen.contains(&Seen::Linux(2000)));
        assert!(pseen.contains(&Seen::Linux((-LINUX_ENOTTY) as u64)));
        assert!(pseen.contains(&Seen::Linux((-LINUX_EPERM) as u64)));
        let p_slice = |va: u64, len: usize| {
            let off = (va - WINDOW.base) as usize;
            &p_ram[off..off + len]
        };
        assert_eq!(p_slice(va_dst2k, 2000), p_slice(va_src2k, 2000));
        assert_eq!(p_slice(va_pbuf, 12), b"PIPE-DUP3-OK");
        // Verify x86_64 struct stat: st_mode@24 = 0x81A4, st_size@48 = 2000!
        let st_mode_x86 = u32::from_le_bytes(p_slice(va_stat + 24, 4).try_into().unwrap());
        let st_size_x86 = i64::from_le_bytes(p_slice(va_stat + 48, 8).try_into().unwrap());
        assert_eq!((st_mode_x86, st_size_x86), (0x81A4, 2000));
        // Verify getdents64 output contains "fin.bin\0".
        assert!(p_slice(va_dents, 256).windows(8).any(|w| w == b"fin.bin\0"));
        // Verify monotonic clock_gettime advanced and arch_prctl round-tripped fs_base.
        let ns1 = i64::from_le_bytes(p_slice(va_ts1 + 8, 8).try_into().unwrap());
        let ns2 = i64::from_le_bytes(p_slice(va_ts2 + 8, 8).try_into().unwrap());
        assert!(ns2 > ns1, "monotonic clock must advance");
        assert_eq!(
            u64::from_le_bytes(p_slice(va_fs, 8).try_into().unwrap()),
            p_fs_val
        );
        // Verify persisted SHA-256 Witness log has all 4 durable records!
        let wit_text = core::str::from_utf8(p_slice(va_wit, 512)).unwrap();
        assert!(wit_text.contains("seq=1 kind=ext4_mkdir dec=ALLOW"));
        assert!(wit_text.contains("seq=2 kind=ext4_fsync dec=ALLOW"));
        assert!(wit_text.contains("seq=3 kind=ext4_rename dec=ALLOW"));
        assert!(wit_text.contains("seq=4 kind=ext4_unlink dec=ALLOW"));

        // Verify aarch64 struct stat layout (`st_mode@16`, `st_size@48`) via newfstatat=79!
        let mut arm_stat_elf = posix_elf.clone();
        arm_stat_elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        let mut arm_stat_ram = Vec::new();
        let (as_res, _, _) = boot_linux(
            &arm_stat_elf,
            TargetIsa::Aarch64,
            &[
                lsys(79, [at_fdcwd, p_sub, va_stat, 0, 0, 0], None, false), // newfstatat("/data/sub")
                lsys(94, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut p_io),
            Some(&mut arm_stat_ram),
        );
        assert_eq!(as_res, Ok(()));
        let st_off = (va_stat - WINDOW.base) as usize;
        let st_mode_arm =
            u32::from_le_bytes(arm_stat_ram[st_off + 16..st_off + 20].try_into().unwrap());
        assert_eq!(
            st_mode_arm, 0x41ED,
            "aarch64 struct stat st_mode at offset 16"
        );

        // 3. Witness Tamper Fail-Closed Negative Control (`FOS-INV-08` / C8):
        //    Flip 1 bit in persisted FOSWIT01 sector 4 on SimDisk -> witness_read,
        //    slot_commit, openat("/proc/self/witness"), and mkdirat("/data/tamper")
        //    ALL fail closed (-EIO / witness_tampered) with ZERO ext4 mutation!
        let wit_lba = p_io.ext4_first_lba + WITNESS_DATA_OFFSET_SECTORS;
        let mut wsec = [[0u8; SECTOR]];
        p_io.ext4_disk.read_blocks(wit_lba, &mut wsec).unwrap();
        wsec[0][40] ^= 0x01;
        p_io.ext4_disk.write_blocks(wit_lba, &wsec).unwrap();
        assert_eq!(p_io.witness_read(&mut []), Err("witness_tampered"));
        assert_eq!(p_io.slot_commit(), Err("witness_tampered"));
        let (t_res, t_seen, _) = boot_linux(
            &posix_elf,
            TargetIsa::X86_64,
            &[
                lsys(257, [at_fdcwd, p_wit, 0, 0, 0, 0], None, false), // -> -EIO!
                lsys(258, [at_fdcwd, p_tam, 0o755, 0, 0, 0], None, false), // -> -EIO!
                lsys(231, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut p_io),
            None,
        );
        assert_eq!(t_res, Ok(()));
        assert_eq!(
            t_seen,
            [
                Seen::Start,
                Seen::Linux((-LINUX_EIO) as u64),
                Seen::Linux((-LINUX_EIO) as u64),
                Seen::Retire,
            ]
        );
        assert_eq!(
            p_io.ext4_stat("tamper"),
            Err("enoent"),
            "tampered Witness must block ext4 mkdir"
        );

        // Track G (`FOS-INV-05`, `FOS-INV-10`, `FOS-INV-11`):
        // Bidirectional console RX (`CON:READ` + Linux `read(0)`), working directory
        // (`chdir`/`getcwd` + relative path resolution + root-escape confinement),
        // and W^X-enforced anonymous `mmap`/`munmap` with page scrub + Witness audit!
        let mut g_io = SimLoadedIo::new(os_rel);
        g_io.console_rx.push(b"CON-RX-OK".to_vec());
        // Native CON:READ test on ServiceKind::Console
        let mut g_nat_elf = svc_elf.clone();
        let g_r_open_con = rw_va + 0x40;
        let g_r_read_con = rw_va + 0x60;
        let g_r_read_eof = rw_va + 0x80;
        let g_r_buf0 = rw_va + 0x100;
        let g_r_buf1 = rw_va + 0x140;
        let g_r_buf2 = rw_va + 0x180;
        g_nat_elf[0x2000 + 0x40..0x2000 + 0x48].copy_from_slice(b"OPEN:CON");
        g_nat_elf[0x2000 + 0x60..0x2000 + 0x6B].copy_from_slice(b"CON:READ:16");
        g_nat_elf[0x2000 + 0x80..0x2000 + 0x8B].copy_from_slice(b"CON:READ:16");
        let mut g_nat_ram = Vec::new();
        let (gn_res, _, _) = boot_loaded_with_service(
            &g_nat_elf,
            &[
                call_args(CHANNEL_SEND_ID, svc_h, 0, [g_r_open_con, 8, 0, 0]),
                call_args(CHANNEL_RECEIVE_ID, svc_h, g_r_buf0, [32, 0, 0, 0]),
                call_args(CHANNEL_SEND_ID, inst_blk_h, 0, [g_r_read_con, 11, 0, 0]),
                call_args(CHANNEL_RECEIVE_ID, inst_blk_h, g_r_buf1, [32, 0, 0, 0]),
                call_args(CHANNEL_SEND_ID, inst_blk_h, 0, [g_r_read_eof, 11, 0, 0]),
                call_args(CHANNEL_RECEIVE_ID, inst_blk_h, g_r_buf2, [32, 0, 0, 0]),
                call(THREAD_EXIT_ID, 0),
            ],
            None,
            false,
            Some(&mut g_io),
            Some(&mut g_nat_ram),
        );
        assert_eq!(gn_res, Ok(()));
        let gn_off = |va: u64, len: usize| {
            let off = (va - WINDOW.base) as usize;
            &g_nat_ram[off..off + len]
        };
        assert_eq!(gn_off(g_r_buf0, 6), b"OK:CON");
        assert_eq!(gn_off(g_r_buf1, 12), b"OK:CON-RX-OK");
        assert_eq!(gn_off(g_r_buf2, 3), b"OK:");

        // Linux Track G: read(0), chdir/getcwd + relative mkdir/open/cd .., W^X mmap/munmap
        let mut g_lin_elf = three_segment_elf(62, 6);
        g_lin_elf.resize(0x2000 + 2048, 0);
        g_lin_elf[64 + 56 * 2 + 32..64 + 56 * 2 + 40].copy_from_slice(&2048u64.to_le_bytes());
        let gp = |buf: &mut [u8], off: usize, s: &[u8]| -> u64 {
            buf[0x2000 + off..0x2000 + off + s.len()].copy_from_slice(s);
            rw_va + off as u64
        };
        let gp_data = gp(&mut g_lin_elf, 0x00, b"/data\0");
        let gp_sh = gp(&mut g_lin_elf, 0x10, b"sh\0");
        let gp_note = gp(&mut g_lin_elf, 0x20, b"note.txt\0");
        let gp_dotdot = gp(&mut g_lin_elf, 0x30, b"..\0");
        let gp_escape = gp(&mut g_lin_elf, 0x40, b"../etc/os-release\0");
        let gp_text = gp(&mut g_lin_elf, 0x60, b"REL-CWD-OK");
        let gp_wit = gp(&mut g_lin_elf, 0x80, b"/proc/self/witness\0");
        let gp_notdir = gp(&mut g_lin_elf, 0xA0, b"/etc/os-release\0");
        let gb_in = rw_va + 0x100;
        let gb_cwd1 = rw_va + 0x140;
        let gb_cwd2 = rw_va + 0x180;
        let gb_cwd3 = rw_va + 0x1C0;
        let gb_wit = rw_va + 0x200;
        // Expected anonymous mmap pool base for three_segment_elf (pages 0..4 -> pool starts page 4)
        let mmap_va = WINDOW.base + 4 * PAGE as u64;
        let anon_rw = LINUX_PROT_READ | LINUX_PROT_WRITE;
        let anon_rwx = LINUX_PROT_READ | LINUX_PROT_WRITE | LINUX_PROT_EXEC;
        let anon_flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS;
        let mut g_lin_io = SimLoadedIo::new(os_rel);
        g_lin_io.console_rx.push(b"pwd\n".to_vec());
        let mut g_lin_ram = Vec::new();
        let (gl_res, gl_seen, _) = boot_linux(
            &g_lin_elf,
            TargetIsa::X86_64,
            &[
                // read(0) -> "pwd\n" (4), read(0) -> 0 EOF, pread64(0) -> -ESPIPE, write(0) -> -EBADF
                lsys(0, [0, gb_in, 32, 0, 0, 0], None, false),
                lsys(0, [0, gb_in + 16, 32, 0, 0, 0], None, false),
                lsys(17, [0, gb_in, 8, 0, 0, 0], None, false),
                lsys(1, [0, gp_text, 4, 0, 0, 0], None, false),
                // chdir("/etc/os-release") -> -ENOTDIR
                lsys(80, [gp_notdir, 0, 0, 0, 0, 0], None, false),
                // chdir("/data") -> 0; getcwd -> "/data\0"; mkdir("sh") -> 0; chdir("sh") -> 0; getcwd -> "/data/sh\0"
                lsys(80, [gp_data, 0, 0, 0, 0, 0], None, false),
                lsys(79, [gb_cwd1, 32, 0, 0, 0, 0], None, false),
                lsys(83, [gp_sh, 0o755, 0, 0, 0, 0], None, false),
                lsys(80, [gp_sh, 0, 0, 0, 0, 0], None, false),
                lsys(79, [gb_cwd2, 32, 0, 0, 0, 0], None, false),
                // relative openat("note.txt", O_CREAT|O_WRONLY) -> fd 3; write; fsync; close
                lsys(
                    257,
                    [
                        at_fdcwd,
                        gp_note,
                        LINUX_O_CREAT | LINUX_O_WRONLY | LINUX_O_TRUNC,
                        0o644,
                        0,
                        0,
                    ],
                    None,
                    false,
                ),
                lsys(1, [3, gp_text, 10, 0, 0, 0], None, false),
                lsys(74, [3, 0, 0, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                // chdir("..") -> "/data"; chdir("..") -> "/"; getcwd -> "/\0"; openat("../etc/os-release") -> -ENOENT + Witness deny!
                lsys(80, [gp_dotdot, 0, 0, 0, 0, 0], None, false),
                lsys(80, [gp_dotdot, 0, 0, 0, 0, 0], None, false),
                lsys(79, [gb_cwd3, 32, 0, 0, 0, 0], None, false),
                lsys(257, [at_fdcwd, gp_escape, 0, 0, 0, 0], None, false),
                // mmap(RWX) -> -EACCES + Witness policy_deny (FOS-INV-05)!
                lsys(9, [0, 4096, anon_rwx, anon_flags, u64::MAX, 0], None, false),
                // mmap(RW, 4096) -> mmap_va; read /etc/os-release or write directly? munmap -> 0; re-mmap -> mmap_va!
                lsys(9, [0, 4096, anon_rw, anon_flags, u64::MAX, 0], None, false),
                lsys(11, [mmap_va, 4096, 0, 0, 0, 0], None, false),
                lsys(9, [0, 4096, anon_rw, anon_flags, u64::MAX, 0], None, false),
                // openat("/proc/self/witness") -> read -> verify policy_deny("mmap_wx") recorded!
                lsys(257, [at_fdcwd, gp_wit, 0, 0, 0, 0], None, false),
                lsys(0, [3, gb_wit, 768, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                lsys(231, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut g_lin_io),
            Some(&mut g_lin_ram),
        );
        assert_eq!(gl_res, Ok(()));
        assert!(gl_seen.contains(&Seen::Linux(4)));
        assert!(gl_seen.contains(&Seen::Linux((-LINUX_ESPIPE) as u64)));
        assert!(gl_seen.contains(&Seen::Linux((-LINUX_EBADF) as u64)));
        assert!(gl_seen.contains(&Seen::Linux((-LINUX_ENOTDIR) as u64)));
        assert!(gl_seen.contains(&Seen::Linux((-LINUX_EACCES) as u64)));
        assert_eq!(
            gl_seen
                .iter()
                .filter(|&&s| s == Seen::Linux(mmap_va))
                .count(),
            2,
            "munmap must allow exact page reuse on re-mmap"
        );
        // The whole pool, past one bitmap word: the lowest run that fits, a
        // hole reused exactly, and every page given out before -ENOMEM.
        let pool = (LOADED_WINDOW - LOADED_STACK_PAGES - 1 - 4) as u64;
        let at = |page: u64| mmap_va + page * PAGE as u64;
        let map = |pages: u64| {
            let args = [0, pages * PAGE as u64, anon_rw, anon_flags, u64::MAX, 0];
            lsys(9, args, None, false)
        };
        let unmap = [at(10), 60 * PAGE as u64, 0, 0, 0, 0];
        let script = [
            (map(1), at(0)),
            (map(70), at(1)),
            (map(1), at(71)),
            (lsys(11, unmap, None, false), 0),
            (map(61), at(72)),
            (map(60), at(10)),
            (map(pool - 132), (-LINUX_ENOMEM) as u64),
            (map(pool - 133), at(133)),
            (map(1), (-LINUX_ENOMEM) as u64),
        ];
        let mut calls: std::vec::Vec<_> = script.iter().map(|&(call, _)| call).collect();
        calls.push(lsys(231, [0; 6], Some(0), false));
        let mut expected = std::vec![Seen::Start];
        expected.extend(script.iter().map(|&(_, ret)| Seen::Linux(ret)));
        expected.push(Seen::Retire);
        let (pool_res, pool_seen, _) =
            boot_linux(&g_lin_elf, TargetIsa::X86_64, &calls, false, None, None);
        assert_eq!((pool_res, pool_seen), (Ok(()), expected));
        let gl_slice = |va: u64, len: usize| {
            let off = (va - WINDOW.base) as usize;
            &g_lin_ram[off..off + len]
        };
        assert_eq!(gl_slice(gb_in, 4), b"pwd\n");
        assert_eq!(gl_slice(gb_cwd1, 6), b"/data\0");
        assert_eq!(gl_slice(gb_cwd2, 9), b"/data/sh\0");
        assert_eq!(gl_slice(gb_cwd3, 2), b"/\0");
        assert_eq!(g_lin_io.ext4_read_file("sh/note.txt", &mut ebuf), Ok(10));
        assert_eq!(&ebuf[..10], b"REL-CWD-OK");
        let gw_text = core::str::from_utf8(gl_slice(gb_wit, 768)).unwrap();
        assert!(gw_text.contains("kind=policy_deny dec=DENY"), "{gw_text}");
        assert!(gw_text.contains("target=mmap_wx"), "{gw_text}");

        // Verify aarch64 Track G syscalls (chdir=49, getcwd=17, mmap=222, munmap=215)
        let mut g_arm_elf = g_lin_elf.clone();
        g_arm_elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        let mut g_arm_ram = Vec::new();
        let (ga_res, ga_seen, _) = boot_linux(
            &g_arm_elf,
            TargetIsa::Aarch64,
            &[
                lsys(49, [gp_data, 0, 0, 0, 0, 0], None, false),
                lsys(17, [gb_cwd1, 32, 0, 0, 0, 0], None, false),
                lsys(
                    222,
                    [0, 4096, anon_rwx, anon_flags, u64::MAX, 0],
                    None,
                    false,
                ),
                lsys(
                    222,
                    [0, 4096, anon_rw, anon_flags, u64::MAX, 0],
                    None,
                    false,
                ),
                lsys(215, [mmap_va, 4096, 0, 0, 0, 0], None, false),
                lsys(94, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut g_lin_io),
            Some(&mut g_arm_ram),
        );
        assert_eq!(ga_res, Ok(()));
        assert_eq!(
            ga_seen,
            [
                Seen::Start,
                Seen::Linux(0),
                Seen::Linux(6),
                Seen::Linux((-LINUX_EACCES) as u64),
                Seen::Linux(mmap_va),
                Seen::Linux(0),
                Seen::Retire,
            ]
        );
        let ga_off = (gb_cwd1 - WINDOW.base) as usize;
        assert_eq!(&g_arm_ram[ga_off..ga_off + 6], b"/data\0");

        // Track H (`FOS-INV-13`, `FOS-INV-29`, `FOS-INV-39`, Bet B4/B5):
        // Live WardenEngine enforcement (port pinning, budget exhaustion, ControlAdmin refusal,
        // /proc/self/warden), UDP SOCK_DGRAM sendto/recvfrom, and passive TCP server
        // (setsockopt/bind/getsockname/listen/accept/getpeername/read/write/close) on BOTH arches!
        let h_policy: &'static [u8] = b"NAME=FrankenOS\nID=frankenos\nFOS_WARDEN_NET_PORTS=18080,53\nFOS_WARDEN_NET_USES=1\nFOS_WARDEN_FS_USES=1\n";
        let mut h_io = SimLoadedIo::new(h_policy);
        h_io.pending_accepts
            .push((54_321, b"GET /proc/self/warden HTTP/1.0\r\n\r\n".to_vec()));
        let mut h_elf = three_segment_elf(62, 6);
        h_elf.resize(0x2000 + 4096, 0);
        h_elf[64 + 56 * 2 + 32..64 + 56 * 2 + 40].copy_from_slice(&4096u64.to_le_bytes());
        h_elf[64 + 56 * 2 + 40..64 + 56 * 2 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
        let hp_warden = put_str(&mut h_elf, 0x00, b"/proc/self/warden\0");
        let hp_dir1 = put_str(&mut h_elf, 0x20, b"/data/w1\0");
        let hp_dir2 = put_str(&mut h_elf, 0x30, b"/data/w2\0");
        let hp_udp_msg = put_str(&mut h_elf, 0x40, b"HELLO-UDP");
        let hp_srv_resp = put_str(&mut h_elf, 0x60, b"HTTP/1.0 200 OK\r\n\r\nSERVED-BY-FOS");
        let put_sa = |elf: &mut Vec<u8>, off: usize, ip: [u8; 4], port: u16| -> u64 {
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&LINUX_AF_INET.to_le_bytes());
            sa[2..4].copy_from_slice(&port.to_be_bytes());
            sa[4..8].copy_from_slice(&ip);
            elf[0x2000 + off..0x2000 + off + 16].copy_from_slice(&sa);
            rw_va + off as u64
        };
        let hsa_udp_ok = put_sa(&mut h_elf, 0xA0, LAB_GATEWAY, 18_080);
        let hsa_udp_denied_port = put_sa(&mut h_elf, 0xB0, LAB_GATEWAY, 9999);
        let hsa_dns_ok = put_sa(&mut h_elf, 0xC0, QEMU_DNS_IP, 53);
        let hsa_bind = put_sa(&mut h_elf, 0xD0, [0, 0, 0, 0], 8080);
        let hsa_out = rw_va + 0x100;
        let hsa_len = rw_va + 0x110;
        h_elf[0x2000 + 0x110..0x2000 + 0x114].copy_from_slice(&16u32.to_le_bytes());
        let h_optval = rw_va + 0x120;
        h_elf[0x2000 + 0x120..0x2000 + 0x124].copy_from_slice(&1u32.to_le_bytes());
        let h_udp_rx = rw_va + 0x200;
        let h_srv_rx = rw_va + 0x300;
        let h_warden_buf = rw_va + 0x400;

        let mut h_ram = Vec::new();
        let (h_res, h_seen, _) = boot_linux(
            &h_elf,
            TargetIsa::X86_64,
            &[
                // 1. UDP socket (fd 3): sendto 10.0.2.2:18080 allowed -> 9; recvfrom -> 13 ("UDP:HELLO-UDP")
                lsys(41, [2, LINUX_SOCK_DGRAM, 17, 0, 0, 0], None, false),
                lsys(44, [3, hp_udp_msg, 9, 0, hsa_udp_ok, 16], None, false),
                lsys(45, [3, h_udp_rx, 64, 0, hsa_out, hsa_len], None, false),
                // 2. Denied unpinned port 10.0.2.2:9999 -> -EACCES (0 packets!)
                lsys(
                    44,
                    [3, hp_udp_msg, 9, 0, hsa_udp_denied_port, 16],
                    None,
                    false,
                ),
                // 3. Exhausted budget on port 18080 (FOS_WARDEN_NET_USES=1) -> -EACCES!
                lsys(44, [3, hp_udp_msg, 9, 0, hsa_udp_ok, 16], None, false),
                // 4. Separate standing grant on DNS 10.0.2.3:53 still has 1 use -> 9!
                lsys(44, [3, hp_udp_msg, 9, 0, hsa_dns_ok, 16], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                // 5. FS budget exhaustion (FOS_WARDEN_FS_USES=1): /data/w1 succeeds, /data/w2 -> -EACCES!
                lsys(83, [hp_dir1, 0o755, 0, 0, 0, 0], None, false),
                lsys(83, [hp_dir2, 0o755, 0, 0, 0, 0], None, false),
                // 6. Passive TCP server: socket(fd 3) -> setsockopt -> bind(:8080) -> listen -> accept(fd 4)
                //    -> getpeername -> read -> write -> close(4) flushes reply!
                lsys(41, [2, LINUX_SOCK_STREAM, 6, 0, 0, 0], None, false),
                lsys(54, [3, 1, 2, h_optval, 4, 0], None, false),
                lsys(49, [3, hsa_bind, 16, 0, 0, 0], None, false),
                lsys(50, [3, 4, 0, 0, 0, 0], None, false),
                lsys(43, [3, hsa_out, hsa_len, 0, 0, 0], None, false),
                lsys(52, [4, hsa_out, hsa_len, 0, 0, 0], None, false),
                lsys(0, [4, h_srv_rx, 128, 0, 0, 0], None, false),
                lsys(1, [4, hp_srv_resp, 32, 0, 0, 0], None, false),
                lsys(3, [4, 0, 0, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                // 7. Read live /proc/self/warden telemetry!
                lsys(257, [at_fdcwd, hp_warden, 0, 0, 0, 0], None, false),
                lsys(0, [3, h_warden_buf, 512, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                lsys(231, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut h_io),
            Some(&mut h_ram),
        );
        assert_eq!(h_res, Ok(()));
        // Only the 2 authorized UDP packets (18080 and 10.0.2.3:53) ever touched the NIC!
        assert_eq!(h_io.udp_seen.len(), 2);
        assert_eq!(h_io.udp_seen[0].0, LAB_GATEWAY);
        assert_eq!(h_io.udp_seen[0].1, 18_080);
        assert_eq!(h_io.udp_seen[1].0, QEMU_DNS_IP);
        assert_eq!(h_io.udp_seen[1].1, 53);
        // Server reply flushed cleanly on close(4)!
        assert_eq!(h_io.server_replies.len(), 1);
        assert_eq!(h_io.server_replies[0].0, 8080);
        assert_eq!(
            h_io.server_replies[0].1.as_slice(),
            b"HTTP/1.0 200 OK\r\n\r\nSERVED-BY-FOS"
        );
        // FS budget stopped /data/w2 BEFORE touching ext4!
        assert!(h_io.ext4_stat("w1").is_ok());
        assert_eq!(h_io.ext4_stat("w2"), Err("enoent"));
        // Three Warden denials (port 9999, exhausted 18080, exhausted FS w2) all returned -EACCES!
        assert_eq!(
            h_seen
                .iter()
                .filter(|&&s| s == Seen::Linux((-LINUX_EACCES) as u64))
                .count(),
            3
        );
        let h_slice = |va: u64, len: usize| {
            let off = (va - WINDOW.base) as usize;
            &h_ram[off..off + len]
        };
        assert_eq!(h_slice(h_udp_rx, 13), b"UDP:HELLO-UDP");
        assert_eq!(
            h_slice(h_srv_rx, 34),
            b"GET /proc/self/warden HTTP/1.0\r\n\r\n"
        );
        let w_raw = h_slice(h_warden_buf, 320);
        let w_end = w_raw.iter().position(|&b| b == 0).unwrap_or(w_raw.len());
        let w_txt = core::str::from_utf8(&w_raw[..w_end]).unwrap();
        assert!(w_txt.contains("mediation=enforce"), "{w_txt}");
        assert!(w_txt.contains("control_admin_refused=1"), "{w_txt}");
        assert!(w_txt.contains("decisions=6"), "{w_txt}");
        assert!(w_txt.contains("permits=3"), "{w_txt}");
        assert!(w_txt.contains("intents=3"), "{w_txt}");
        assert!(w_txt.contains("receipts=3"), "{w_txt}");
        assert!(w_txt.contains("observed=3"), "{w_txt}");
        assert!(w_txt.contains("denied=3"), "{w_txt}");
        assert!(w_txt.contains("net_ports=18080,53"), "{w_txt}");
        assert!(w_txt.contains("net_uses_remaining=0"), "{w_txt}");
        assert!(w_txt.contains("fs_uses_remaining=0"), "{w_txt}");

        // Verify aarch64 Track H socket/server syscalls (socket=198, bind=200, listen=201,
        // accept4=242, getsockname=204, sendto=206, recvfrom=207)
        let mut h_arm_elf = h_elf.clone();
        h_arm_elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        h_io.pending_accepts.push((55_555, b"ARM-PING".to_vec()));
        let mut h_arm_ram = Vec::new();
        let (ha_res, ha_seen, _) = boot_linux(
            &h_arm_elf,
            TargetIsa::Aarch64,
            &[
                lsys(198, [2, LINUX_SOCK_STREAM, 6, 0, 0, 0], None, false),
                lsys(200, [3, hsa_bind, 16, 0, 0, 0], None, false),
                lsys(204, [3, hsa_out, hsa_len, 0, 0, 0], None, false),
                lsys(201, [3, 2, 0, 0, 0, 0], None, false),
                lsys(
                    242,
                    [3, hsa_out, hsa_len, LINUX_O_CLOEXEC, 0, 0],
                    None,
                    false,
                ),
                lsys(63, [4, h_srv_rx, 64, 0, 0, 0], None, false),
                lsys(64, [4, hp_srv_resp, 32, 0, 0, 0], None, false),
                lsys(57, [4, 0, 0, 0, 0, 0], None, false),
                lsys(57, [3, 0, 0, 0, 0, 0], None, false),
                lsys(94, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut h_io),
            Some(&mut h_arm_ram),
        );
        assert_eq!(ha_res, Ok(()));
        assert_eq!(
            ha_seen,
            [
                Seen::Start,
                Seen::Linux(3),
                Seen::Linux(0),
                Seen::Linux(0),
                Seen::Linux(0),
                Seen::Linux(4),
                Seen::Linux(8),
                Seen::Linux(32),
                Seen::Linux(0),
                Seen::Linux(0),
                Seen::Retire,
            ]
        );
        assert_eq!(h_io.server_replies.len(), 2);

        // Track I: live `LabelPolicyEngine` IFC (secret exfil + untrusted-net taint protection),
        // classic BPF `seccomp(2)` + `prctl(2)`, and Landlock (`444`/`445`/`446`) on BOTH ISAs!
        let mut i_data = std::vec![0u8; PAGE];
        let mut i_off = 0usize;
        let mut put_i_cstr = |s: &[u8]| -> u64 {
            let va = WINDOW.base + 2 * PAGE as u64 + i_off as u64;
            i_data[i_off..i_off + s.len()].copy_from_slice(s);
            i_data[i_off + s.len()] = 0;
            i_off += s.len() + 1;
            va
        };
        let ip_labels = put_i_cstr(b"/proc/self/labels");
        let ip_secret = put_i_cstr(b"/data/secret/api.key");
        let ip_prot_dir = put_i_cstr(b"/data/protected/pwn");
        let ip_sandbox = put_i_cstr(b"/data/sandbox");
        let ip_proc_self = put_i_cstr(b"/proc/self");
        let ip_sb_ok = put_i_cstr(b"/data/sandbox/ok.txt");
        let ip_outside = put_i_cstr(b"/data/outside.txt");
        let ip_udp_msg = put_i_cstr(b"DNS-PROBE");
        let i_align = |off: &mut usize| *off = (*off + 7) & !7;
        let mut put_i_sa = |ip: [u8; 4], port: u16| -> u64 {
            i_align(&mut i_off);
            let va = WINDOW.base + 2 * PAGE as u64 + i_off as u64;
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&LINUX_AF_INET.to_le_bytes());
            sa[2..4].copy_from_slice(&port.to_be_bytes());
            sa[4..8].copy_from_slice(&ip);
            i_data[i_off..i_off + 16].copy_from_slice(&sa);
            i_off += 16;
            va
        };
        let isa_udp_ok = put_i_sa(LAB_GATEWAY, 18_080);
        let isa_tcp_exfil = put_i_sa(LAB_GATEWAY, 8080);
        let isa_bind_8080 = put_i_sa([0, 0, 0, 0], 8080);
        let isa_bind_9090 = put_i_sa([0, 0, 0, 0], 9090);

        // Classic BPF program: reject `getrandom` (`318` x86_64) with `SECCOMP_RET_ERRNO | EPERM`, allow all else.
        let mut put_i_bpf = |insns: &[(u16, u8, u8, u32)]| -> u64 {
            i_align(&mut i_off);
            let arr_va = WINDOW.base + 2 * PAGE as u64 + i_off as u64;
            for &(code, jt, jf, k) in insns {
                i_data[i_off..i_off + 2].copy_from_slice(&code.to_le_bytes());
                i_data[i_off + 2] = jt;
                i_data[i_off + 3] = jf;
                i_data[i_off + 4..i_off + 8].copy_from_slice(&k.to_le_bytes());
                i_off += 8;
            }
            i_align(&mut i_off);
            let fprog_va = WINDOW.base + 2 * PAGE as u64 + i_off as u64;
            i_data[i_off..i_off + 2].copy_from_slice(&(insns.len() as u16).to_le_bytes());
            i_data[i_off + 8..i_off + 16].copy_from_slice(&arr_va.to_le_bytes());
            i_off += 16;
            fprog_va
        };
        let i_bpf_bad = put_i_bpf(&[(0x20, 0, 0, 0)]); // non-terminating -> -EINVAL
        let i_bpf_x86 = put_i_bpf(&[
            (0x20, 0, 0, 0),                     // LD W ABS [0] (nr)
            (0x15, 0, 1, 318),                   // JEQ 318 (getrandom)
            (0x06, 0, 0, SECCOMP_RET_ERRNO | 1), // RET ERRNO(EPERM)
            (0x06, 0, 0, SECCOMP_RET_ALLOW),     // RET ALLOW
        ]);
        let i_bpf_arm = put_i_bpf(&[
            (0x20, 0, 0, 0),                     // LD W ABS [0] (nr)
            (0x15, 0, 1, 278),                   // JEQ 278 (aarch64 getrandom)
            (0x06, 0, 0, SECCOMP_RET_ERRNO | 1), // RET ERRNO(EPERM)
            (0x06, 0, 0, SECCOMP_RET_ALLOW),     // RET ALLOW
        ]);

        // Landlock structs: ruleset attr (fs=1, net_bind=1), path_beneath attrs for fd 4 (/data/sandbox) & fd 5 (/proc/self), net_port=8080.
        let mut put_i_bytes = |raw: &[u8]| -> u64 {
            i_align(&mut i_off);
            let va = WINDOW.base + 2 * PAGE as u64 + i_off as u64;
            i_data[i_off..i_off + raw.len()].copy_from_slice(raw);
            i_off += raw.len();
            va
        };
        let mut ll_attr = [0u8; 16];
        ll_attr[0..8].copy_from_slice(&1u64.to_le_bytes()); // handled_access_fs = 1
        ll_attr[8..16].copy_from_slice(&1u64.to_le_bytes()); // handled_access_net = bind(1)
        let i_ll_attr = put_i_bytes(&ll_attr);
        let mut ll_path_sb = [0u8; 16];
        ll_path_sb[0..8].copy_from_slice(&1u64.to_le_bytes());
        ll_path_sb[8..12].copy_from_slice(&4i32.to_le_bytes()); // fd 4 = /data/sandbox
        let i_ll_path_sb = put_i_bytes(&ll_path_sb);
        let mut ll_path_proc = [0u8; 16];
        ll_path_proc[0..8].copy_from_slice(&1u64.to_le_bytes());
        ll_path_proc[8..12].copy_from_slice(&5i32.to_le_bytes()); // fd 5 = /proc/self
        let i_ll_path_proc = put_i_bytes(&ll_path_proc);
        let mut ll_port_8080 = [0u8; 16];
        ll_port_8080[0..8].copy_from_slice(&1u64.to_le_bytes()); // bind
        ll_port_8080[8..16].copy_from_slice(&8080u64.to_le_bytes());
        let i_ll_port_8080 = put_i_bytes(&ll_port_8080);

        let i_scratch = WINDOW.base + 2 * PAGE as u64 + 1024;
        let i_labels_buf = WINDOW.base + 2 * PAGE as u64 + 1280;
        let mut i_elf = three_segment_elf(62, 6);
        i_elf.resize(0x2000 + 4096, 0);
        i_elf[64 + 56 * 2 + 32..64 + 56 * 2 + 40].copy_from_slice(&4096u64.to_le_bytes());
        i_elf[64 + 56 * 2 + 40..64 + 56 * 2 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
        i_elf[0x2000..0x2000 + PAGE].copy_from_slice(&i_data);

        let mut i_io = SimLoadedIo::new(b"NAME=FrankenOS\nID=frankenos\n");
        i_io.ext4_mkdir("secret").unwrap();
        i_io.ext4_mkdir("protected").unwrap();
        i_io.ext4_write_sync_file("secret/api.key", b"TOP-SECRET-TOKEN")
            .unwrap();

        let mut i_ram = Vec::new();
        let (i_res, i_seen, _) = boot_linux(
            &i_elf,
            TargetIsa::X86_64,
            &[
                // 1. Pre-secret UDP sendto -> allowed (9), recvfrom -> taints TAINT_NET_RAW!
                lsys(41, [2, LINUX_SOCK_DGRAM, 17, 0, 0, 0], None, false),
                lsys(44, [3, ip_udp_msg, 9, 0, isa_udp_ok, 16], None, false),
                lsys(45, [3, i_scratch, 64, 0, 0, 0], None, false),
                // 2. Network-tainted mkdir under /data/protected -> -EACCES! General /data/sandbox -> 0!
                lsys(83, [ip_prot_dir, 0o755, 0, 0, 0, 0], None, false),
                lsys(83, [ip_sandbox, 0o755, 0, 0, 0, 0], None, false),
                // 3. Read /data/secret/api.key -> raises CAT_SECRET_CRED BEFORE delivering bytes!
                lsys(257, [at_fdcwd, ip_secret, 0, 0, 0, 0], None, false), // fd 4
                lsys(0, [4, i_scratch, 32, 0, 0, 0], None, false),
                lsys(3, [4, 0, 0, 0, 0, 0], None, false),
                // 4. Secret exfiltration over UDP AND TCP -> BOTH refused -EACCES (0 packets!)
                lsys(44, [3, ip_udp_msg, 9, 0, isa_udp_ok, 16], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                lsys(41, [2, LINUX_SOCK_STREAM, 6, 0, 0, 0], None, false), // fd 3
                lsys(42, [3, isa_tcp_exfil, 16, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                // 5. seccomp: refused without no_new_privs (-EACCES), invalid BPF (-EINVAL), valid filter (0)!
                lsys(317, [1, 0, i_bpf_x86, 0, 0, 0], None, false),
                lsys(157, [LINUX_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0], None, false),
                lsys(157, [LINUX_PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0, 0], None, false),
                lsys(317, [1, 0, i_bpf_bad, 0, 0, 0], None, false),
                lsys(317, [1, 0, i_bpf_x86, 0, 0, 0], None, false),
                lsys(157, [LINUX_PR_GET_SECCOMP, 0, 0, 0, 0, 0], None, false),
                // getrandom -> intercepted by cBPF -> -EPERM (-1); getpid -> allowed (4)!
                lsys(318, [i_scratch, 8, 0, 0, 0, 0], None, false),
                lsys(39, [0; 6], None, false),
                // 6. Landlock: ABI version(3), create ruleset (fd 3), open /data/sandbox (fd 4) & /proc/self (fd 5),
                //    add rules + port 8080, restrict_self!
                lsys(
                    444,
                    [0, 0, LINUX_LANDLOCK_CREATE_RULESET_VERSION, 0, 0, 0],
                    None,
                    false,
                ),
                lsys(444, [i_ll_attr, 16, 0, 0, 0, 0], None, false), // fd 3
                lsys(
                    257,
                    [
                        at_fdcwd,
                        ip_sandbox,
                        linux_abi::x86_64::open::O_DIRECTORY,
                        0,
                        0,
                        0,
                    ],
                    None,
                    false,
                ), // fd 4
                lsys(
                    257,
                    [
                        at_fdcwd,
                        ip_proc_self,
                        linux_abi::x86_64::open::O_DIRECTORY,
                        0,
                        0,
                        0,
                    ],
                    None,
                    false,
                ), // fd 5
                lsys(
                    445,
                    [3, LINUX_LANDLOCK_RULE_PATH_BENEATH, i_ll_path_sb, 0, 0, 0],
                    None,
                    false,
                ),
                lsys(
                    445,
                    [3, LINUX_LANDLOCK_RULE_PATH_BENEATH, i_ll_path_proc, 0, 0, 0],
                    None,
                    false,
                ),
                lsys(
                    445,
                    [3, LINUX_LANDLOCK_RULE_NET_PORT, i_ll_port_8080, 0, 0, 0],
                    None,
                    false,
                ),
                lsys(446, [3, 0, 0, 0, 0, 0], None, false),
                lsys(3, [5, 0, 0, 0, 0, 0], None, false),
                lsys(3, [4, 0, 0, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                // Inside /data/sandbox -> allowed (fd 3); /data/outside.txt -> -EACCES!
                lsys(
                    257,
                    [
                        at_fdcwd,
                        ip_sb_ok,
                        LINUX_O_CREAT | LINUX_O_RDWR,
                        0o644,
                        0,
                        0,
                    ],
                    None,
                    false,
                ),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                lsys(
                    257,
                    [
                        at_fdcwd,
                        ip_outside,
                        LINUX_O_CREAT | LINUX_O_RDWR,
                        0o644,
                        0,
                        0,
                    ],
                    None,
                    false,
                ),
                // Bind port 9090 -> -EACCES; bind port 8080 -> 0!
                lsys(41, [2, LINUX_SOCK_STREAM, 6, 0, 0, 0], None, false), // fd 3
                lsys(49, [3, isa_bind_9090, 16, 0, 0, 0], None, false),
                lsys(49, [3, isa_bind_8080, 16, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                // 7. Read live /proc/self/labels!
                lsys(257, [at_fdcwd, ip_labels, 0, 0, 0, 0], None, false), // fd 3
                lsys(0, [3, i_labels_buf, 512, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                lsys(231, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut i_io),
            Some(&mut i_ram),
        );
        assert_eq!(i_res, Ok(()));
        // Only the 1 pre-secret UDP packet ever reached the NIC; exfil blocked!
        assert_eq!(i_io.udp_seen.len(), 1);
        // /data/protected/pwn was blocked BEFORE ext4; /data/sandbox succeeded!
        assert_eq!(i_io.ext4_stat("protected/pwn"), Err("enoent"));
        assert!(i_io.ext4_stat("sandbox").is_ok());
        // Verify exact syscall return sequence highlights:
        assert!(i_seen.contains(&Seen::Linux((-LINUX_EPERM) as u64)));
        assert!(i_seen.contains(&Seen::Linux((-LINUX_EINVAL) as u64)));
        assert_eq!(
            i_seen
                .iter()
                .filter(|&&s| s == Seen::Linux((-LINUX_EACCES) as u64))
                .count(),
            6, // protected mkdir, udp exfil, tcp exfil, seccomp w/o nnp, outside open, bind 9090
            "{i_seen:?}"
        );
        let i_slice = |va: u64, len: usize| {
            let off = (va - WINDOW.base) as usize;
            &i_ram[off..off + len]
        };
        let lbl_raw = i_slice(i_labels_buf, 320);
        let lbl_end = lbl_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(lbl_raw.len());
        let lbl_txt = core::str::from_utf8(&lbl_raw[..lbl_end]).unwrap();
        assert!(lbl_txt.contains("conf=2\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("integrity=untrusted\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("taint=2\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("label_allows=2\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("label_denies=3\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("invariant_ok=1\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("no_new_privs=1\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("seccomp_filters=1\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("seccomp_denies=1\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("landlock_layers=1\n"), "{lbl_txt}");
        assert!(lbl_txt.contains("landlock_denies=2\n"), "{lbl_txt}");
        assert!(
            lbl_txt.contains("native_gateway_dispatches=0\n"),
            "{lbl_txt}"
        );

        // Verify aarch64 Track I syscalls (prctl=167, seccomp=277, getrandom=278, landlock=444/445/446)!
        let mut i_arm_elf = i_elf.clone();
        i_arm_elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        let mut i_arm_ram = Vec::new();
        let (ia_res, ia_seen, _) = boot_linux(
            &i_arm_elf,
            TargetIsa::Aarch64,
            &[
                lsys(167, [LINUX_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0], None, false),
                lsys(277, [1, 0, i_bpf_arm, 0, 0, 0], None, false),
                lsys(278, [i_scratch, 8, 0, 0, 0, 0], None, false), // blocked -> -EPERM
                lsys(172, [0; 6], None, false),                     // getpid -> 4
                lsys(
                    444,
                    [0, 0, LINUX_LANDLOCK_CREATE_RULESET_VERSION, 0, 0, 0],
                    None,
                    false,
                ),
                lsys(94, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut i_io),
            Some(&mut i_arm_ram),
        );
        assert_eq!(ia_res, Ok(()));
        assert_eq!(
            ia_seen,
            [
                Seen::Start,
                Seen::Linux(0),
                Seen::Linux(0),
                Seen::Linux((-LINUX_EPERM) as u64),
                Seen::Linux(4),
                Seen::Linux(BOOT_LANDLOCK_ABI_VERSION as u64),
                Seen::Retire,
            ]
        );

        // Track J: Live Bet B5 (AtlasReplica rebuilt from on-disk FOSWIT01),
        // Live Bet B6 (McpGateway + SessionRuntime via /dev/mcp & /proc/self/{atlas,mcp,session}),
        // and Linux async event-loop syscalls (epoll, poll/ppoll, eventfd2, timerfd, AF_UNIX socketpair)
        // verified on BOTH x86_64 and aarch64!
        let mut j_elf = three_segment_elf(62, 6);
        j_elf.resize(0x2000 + 4096, 0);
        j_elf[64 + 56 * 2 + 32..64 + 56 * 2 + 40].copy_from_slice(&4096u64.to_le_bytes());
        j_elf[64 + 56 * 2 + 40..64 + 56 * 2 + 48].copy_from_slice(&0x2000u64.to_le_bytes());
        let j_data_file = 0x2000usize;
        let j_data_va = WINDOW.base + 0x2000;
        let mut j_cur = 0usize;
        let mut put_j = |bytes: &[u8]| -> u64 {
            j_cur = (j_cur + 7) & !7;
            let va = j_data_va + j_cur as u64;
            j_elf[j_data_file + j_cur..j_data_file + j_cur + bytes.len()].copy_from_slice(bytes);
            j_cur += bytes.len();
            va
        };
        let jp_dev_mcp = put_j(b"/dev/mcp\0");
        let jp_atlas = put_j(b"/proc/self/atlas\0");
        let jp_mcp = put_j(b"/proc/self/mcp\0");
        let jp_sess = put_j(b"/proc/self/session\0");
        let jc_discover = put_j(b"discover");
        let jc_search1 = put_j(b"search 1");
        let jc_call101 = put_j(b"call 101 42");
        let jc_call301 = put_j(b"call 301 42");
        let jc_call401 = put_j(b"call 401 1");
        let jc_badcall = put_j(b"badcall");
        let jc_call999 = put_j(b"call 999 1");
        let jc_revoke2 = put_j(b"revoke 2");
        let jc_call201 = put_j(b"call 201 7");
        let jc_explain0 = put_j(b"explain 0");
        let jc_explain2 = put_j(b"explain 2");
        let jc_ho_bad = put_j(b"handoff 4 7");
        let jc_ho_ok = put_j(b"handoff 4 6");
        let jc_atlas_q1 = put_j(b"atlas_query 1 0");
        let jc_atlas_q2 = put_j(b"atlas_query 2 2");
        let jc_atlas_mut = put_j(b"atlas_mutate");
        let j_unix_msg = put_j(b"unix-ping");
        let j_u64_two = put_j(&2u64.to_le_bytes());
        let j_u64_max = put_j(&u64::MAX.to_le_bytes());
        // itimerspec: interval=0, value=0s + 5ms -> 5 ticks
        let mut tspec = [0u8; 32];
        tspec[24..32].copy_from_slice(&5_000_000i64.to_le_bytes());
        let j_tspec = put_j(&tspec);
        // x86_64 packed 12B epoll_event: events=POLLIN, data=0xCAFE_0001
        let mut ep_ev_x86 = [0u8; 12];
        ep_ev_x86[0..4].copy_from_slice(&LINUX_POLLIN.to_le_bytes());
        ep_ev_x86[4..12].copy_from_slice(&0xCAFE_0001u64.to_le_bytes());
        let j_ep_ev_x86 = put_j(&ep_ev_x86);
        // aarch64 aligned 16B epoll_event: events=POLLIN, pad=0, data=0xCAFE_0002
        let mut ep_ev_arm = [0u8; 16];
        ep_ev_arm[0..4].copy_from_slice(&LINUX_POLLIN.to_le_bytes());
        ep_ev_arm[8..16].copy_from_slice(&0xCAFE_0002u64.to_le_bytes());
        let j_ep_ev_arm = put_j(&ep_ev_arm);
        // pollfd array for fd 4 (timerfd) + fd 5 (eventfd): 2 * 8B = 16B
        let mut pfd = [0u8; 16];
        pfd[0..4].copy_from_slice(&4i32.to_le_bytes());
        pfd[4..6].copy_from_slice(&(LINUX_POLLIN as u16).to_le_bytes());
        pfd[8..12].copy_from_slice(&5i32.to_le_bytes());
        pfd[12..14].copy_from_slice(&(LINUX_POLLIN as u16).to_le_bytes());
        let j_pollfds = put_j(&pfd);
        let j_out_base = j_data_va + 0x400;
        let j_r_disc = j_out_base;
        let j_r_srch1 = j_out_base + 0x40;
        let j_r_c101 = j_out_base + 0x80;
        let j_r_c301 = j_out_base + 0xE0;
        let j_r_c401 = j_out_base + 0x140;
        let j_r_bad = j_out_base + 0x1A0;
        let j_r_c999 = j_out_base + 0x1E0;
        let j_r_rev = j_out_base + 0x220;
        let j_r_srch2 = j_out_base + 0x260;
        let j_r_c201 = j_out_base + 0x2A0;
        let j_r_ex0 = j_out_base + 0x300;
        let j_r_ex2 = j_out_base + 0x360;
        let j_r_hobad = j_out_base + 0x3C0;
        let j_r_hook = j_out_base + 0x400;
        let j_r_aq1 = j_out_base + 0x480;
        let j_r_aq2 = j_out_base + 0x500;
        let j_r_amut = j_out_base + 0x580;
        let j_r_atlas_proc = j_out_base + 0x600;
        let j_r_mcp_proc = j_out_base + 0x740;
        let j_r_sess_proc = j_out_base + 0x840;
        let j_sv_buf = j_out_base + 0x980;
        let j_unix_rx = j_out_base + 0x990;
        let j_efd_rx = j_out_base + 0x9B0;
        let j_tfd_rx = j_out_base + 0x9C0;
        let j_ep_out = j_out_base + 0x9E0;

        let mut j_io = SimLoadedIo::new(b"NAME=FrankenOS\n");
        // Seed one public witness record on disk before running!
        assert!(j_io.ext4_mkdir("app").is_ok());
        assert!(
            j_io.witness_append(WITNESS_KIND_EXT4_MKDIR, WITNESS_DECISION_ALLOW, 0, "app")
                .is_ok()
        );
        let mut j_ram = Vec::new();
        let (j_res, j_seen, _) = boot_linux(
            &j_elf,
            TargetIsa::X86_64,
            &[
                // Open /dev/mcp -> fd 3
                lsys(
                    257,
                    [at_fdcwd, jp_dev_mcp, LINUX_O_RDWR, 0, 0, 0],
                    None,
                    false,
                ),
                // discover
                lsys(1, [3, jc_discover, 8, 0, 0, 0], None, false),
                lsys(0, [3, j_r_disc, 60, 0, 0, 0], None, false),
                // search 1 -> 101,201
                lsys(1, [3, jc_search1, 8, 0, 0, 0], None, false),
                lsys(0, [3, j_r_srch1, 60, 0, 0, 0], None, false),
                // call 101 42 (Core) & call 301 42 (CompatAlias -> identical method & digest)
                lsys(1, [3, jc_call101, 11, 0, 0, 0], None, false),
                lsys(0, [3, j_r_c101, 90, 0, 0, 0], None, false),
                lsys(1, [3, jc_call301, 11, 0, 0, 0], None, false),
                lsys(0, [3, j_r_c301, 90, 0, 0, 0], None, false),
                // call 401 1 -> PermissionDenied (adds zone 2 witness deny!)
                lsys(1, [3, jc_call401, 10, 0, 0, 0], None, false),
                lsys(0, [3, j_r_c401, 90, 0, 0, 0], None, false),
                // badcall -> ProtocolError(ParseError); call 999 1 -> MethodNotFound
                lsys(1, [3, jc_badcall, 7, 0, 0, 0], None, false),
                lsys(0, [3, j_r_bad, 60, 0, 0, 0], None, false),
                lsys(1, [3, jc_call999, 10, 0, 0, 0], None, false),
                lsys(0, [3, j_r_c999, 60, 0, 0, 0], None, false),
                // revoke 2 (CAP_MAIL_SEND), verify search narrows & call 201 denied!
                lsys(1, [3, jc_revoke2, 8, 0, 0, 0], None, false),
                lsys(0, [3, j_r_rev, 60, 0, 0, 0], None, false),
                lsys(1, [3, jc_search1, 8, 0, 0, 0], None, false),
                lsys(0, [3, j_r_srch2, 60, 0, 0, 0], None, false),
                lsys(1, [3, jc_call201, 10, 0, 0, 0], None, false),
                lsys(0, [3, j_r_c201, 90, 0, 0, 0], None, false),
                // explain 0 (withheld=1, exposed=0) vs explain 2 (withheld=0, exposed=30)
                lsys(1, [3, jc_explain0, 9, 0, 0, 0], None, false),
                lsys(0, [3, j_r_ex0, 90, 0, 0, 0], None, false),
                lsys(1, [3, jc_explain2, 9, 0, 0, 0], None, false),
                lsys(0, [3, j_r_ex2, 90, 0, 0, 0], None, false),
                // handoff 4 7 -> overcommitted; handoff 4 6 -> succeeds & isolates old handle!
                lsys(1, [3, jc_ho_bad, 11, 0, 0, 0], None, false),
                lsys(0, [3, j_r_hobad, 60, 0, 0, 0], None, false),
                lsys(1, [3, jc_ho_ok, 11, 0, 0, 0], None, false),
                lsys(0, [3, j_r_hook, 120, 0, 0, 0], None, false),
                // Live Atlas queries rebuilt from FOSWIT01: zone 1 pub, zone 2 sec, mutate refused!
                lsys(1, [3, jc_atlas_q1, 15, 0, 0, 0], None, false),
                lsys(0, [3, j_r_aq1, 120, 0, 0, 0], None, false),
                lsys(1, [3, jc_atlas_q2, 15, 0, 0, 0], None, false),
                lsys(0, [3, j_r_aq2, 120, 0, 0, 0], None, false),
                lsys(1, [3, jc_atlas_mut, 12, 0, 0, 0], None, false),
                lsys(0, [3, j_r_amut, 60, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                // Read /proc/self/atlas, /proc/self/mcp, /proc/self/session!
                lsys(257, [at_fdcwd, jp_atlas, 0, 0, 0, 0], None, false),
                lsys(0, [3, j_r_atlas_proc, 300, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                lsys(257, [at_fdcwd, jp_mcp, 0, 0, 0, 0], None, false),
                lsys(0, [3, j_r_mcp_proc, 240, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                lsys(257, [at_fdcwd, jp_sess, 0, 0, 0, 0], None, false),
                lsys(0, [3, j_r_sess_proc, 300, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                // Event-loop & AF_UNIX syscalls on x86_64:
                // socketpair(AF_UNIX, SOCK_STREAM, 0) -> fds 3, 4
                lsys(53, [1, LINUX_SOCK_STREAM, 0, j_sv_buf, 0, 0], None, false),
                lsys(1, [3, j_unix_msg, 9, 0, 0, 0], None, false),
                lsys(0, [4, j_unix_rx, 16, 0, 0, 0], None, false),
                lsys(3, [3, 0, 0, 0, 0, 0], None, false),
                lsys(3, [4, 0, 0, 0, 0, 0], None, false),
                // epoll_create1(0) -> fd 3; timerfd_create(MONO,0) -> fd 4; eventfd2(1, SEM) -> fd 5
                lsys(291, [0, 0, 0, 0, 0, 0], None, false),
                lsys(283, [LINUX_CLOCK_MONOTONIC, 0, 0, 0, 0, 0], None, false),
                lsys(290, [1, LINUX_EFD_SEMAPHORE, 0, 0, 0, 0], None, false),
                // eventfd2 write u64::MAX -> -EINVAL; write 2 -> 8; read -> 1 (semaphore)
                lsys(1, [5, j_u64_max, 8, 0, 0, 0], None, false),
                lsys(1, [5, j_u64_two, 8, 0, 0, 0], None, false),
                lsys(0, [5, j_efd_rx, 8, 0, 0, 0], None, false),
                // Arm timerfd (5ms) + add timerfd (fd 4) to epoll (fd 3) + epoll_wait(timeout=10)
                lsys(286, [4, 0, j_tspec, 0, 0, 0], None, false),
                lsys(
                    233,
                    [3, LINUX_EPOLL_CTL_ADD, 4, j_ep_ev_x86, 0, 0],
                    None,
                    false,
                ),
                lsys(232, [3, j_ep_out, 4, 10, 0, 0], None, false),
                // Read expired timerfd (fd 4) -> 8B (val=1); poll(fd4, fd5) -> fd 5 ready!
                lsys(0, [4, j_tfd_rx, 8, 0, 0, 0], None, false),
                lsys(7, [j_pollfds, 2, 0, 0, 0, 0], None, false),
                lsys(231, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut j_io),
            Some(&mut j_ram),
        );
        assert_eq!(j_res, Ok(()));
        let j_str = |va: u64, cap: usize| -> &str {
            let off = (va - WINDOW.base) as usize;
            let raw = &j_ram[off..off + cap];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            core::str::from_utf8(&raw[..end]).unwrap()
        };
        assert_eq!(j_str(j_r_disc, 60), "OK discover=101,102\n");
        assert_eq!(j_str(j_r_srch1, 60), "OK search=101,201\n");
        let s101 = j_str(j_r_c101, 90);
        let s301 = j_str(j_r_c301, 90);
        assert!(
            s101.starts_with("OK tool=101 method=101 principal=100 digest="),
            "{s101}"
        );
        assert!(
            s301.starts_with("OK tool=301 method=101 principal=100 digest="),
            "{s301}"
        );
        // CompatAlias 301 must produce the EXACT same NativeEnvelope digest as tool 101!
        assert_eq!(
            &s101[s101.find("digest=").unwrap()..],
            &s301[s301.find("digest=").unwrap()..]
        );
        assert_eq!(
            j_str(j_r_c401, 90),
            "ERR tool_denied method=401 code=PermissionDenied hint=403\n"
        );
        assert_eq!(j_str(j_r_bad, 60), "ERR protocol=ParseError\n");
        assert_eq!(j_str(j_r_c999, 60), "ERR protocol=MethodNotFound\n");
        assert_eq!(j_str(j_r_rev, 60), "OK caps=9\n");
        assert_eq!(j_str(j_r_srch2, 60), "OK search=101\n");
        assert_eq!(
            j_str(j_r_c201, 90),
            "ERR tool_denied method=201 code=PermissionDenied hint=403\n"
        );
        assert!(
            j_str(j_r_ex0, 90).contains("withheld=1 exposed=0 last_denial=403"),
            "{}",
            j_str(j_r_ex0, 90)
        );
        assert!(
            j_str(j_r_ex2, 90).contains("withheld=0 exposed=30 last_denial=403"),
            "{}",
            j_str(j_r_ex2, 90)
        );
        assert_eq!(j_str(j_r_hobad, 60), "ERR budget_overcommitted\n");
        assert_eq!(
            j_str(j_r_hook, 120),
            "OK handoff old=1 new=2 principal=101 zone=1001 budget=6 old_handle_denied=1\n"
        );
        assert!(
            j_str(j_r_aq1, 120).contains("replay=1\n"),
            "{}",
            j_str(j_r_aq1, 120)
        );
        assert!(
            j_str(j_r_aq2, 120).contains("visible=2 scanned=2"),
            "{}",
            j_str(j_r_aq2, 120)
        );
        assert_eq!(j_str(j_r_amut, 60), "ERR atlas_non_select_refused\n");
        assert!(j_str(j_r_atlas_proc, 300).contains("replay_match=1\n"));
        assert!(j_str(j_r_atlas_proc, 300).contains("mutation_refused=1\n"));
        assert!(j_str(j_r_atlas_proc, 300).contains("invariants=ok\n"));
        assert!(j_str(j_r_mcp_proc, 240).contains("session_id=2\nprincipal_id=101\n"));
        assert!(j_str(j_r_mcp_proc, 240).contains("invariants=ok\n"));
        assert!(j_str(j_r_sess_proc, 300).contains("exec_zone_id=1001\n"));
        assert!(j_str(j_r_sess_proc, 300).contains("invariants=ok\n"));
        assert_eq!(j_str(j_unix_rx, 9), "unix-ping");
        let j_off = |va: u64| (va - WINDOW.base) as usize;
        assert_eq!(
            u64::from_le_bytes(
                j_ram[j_off(j_efd_rx)..j_off(j_efd_rx) + 8]
                    .try_into()
                    .unwrap()
            ),
            1
        );
        assert_eq!(
            u64::from_le_bytes(
                j_ram[j_off(j_tfd_rx)..j_off(j_tfd_rx) + 8]
                    .try_into()
                    .unwrap()
            ),
            1
        );
        assert_eq!(
            u32::from_le_bytes(
                j_ram[j_off(j_ep_out)..j_off(j_ep_out) + 4]
                    .try_into()
                    .unwrap()
            ),
            LINUX_POLLIN
        );
        assert_eq!(
            u64::from_le_bytes(
                j_ram[j_off(j_ep_out) + 4..j_off(j_ep_out) + 12]
                    .try_into()
                    .unwrap()
            ),
            0xCAFE_0001
        );
        assert!(j_seen.contains(&Seen::Linux((-LINUX_EINVAL) as u64)));

        // Verify aarch64 Track J event-loop syscalls (16-byte aligned epoll_event,
        // epoll_create1=20, epoll_ctl=21, epoll_pwait=22, eventfd2=19, timerfd=85/86, ppoll=73, socketpair=199)!
        let mut j_arm_elf = j_elf.clone();
        j_arm_elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        let mut j_arm_ram = Vec::new();
        let (ja_res, ja_seen, _) = boot_linux(
            &j_arm_elf,
            TargetIsa::Aarch64,
            &[
                lsys(20, [0, 0, 0, 0, 0, 0], None, false), // epoll_create1 -> fd 3
                lsys(85, [LINUX_CLOCK_MONOTONIC, 0, 0, 0, 0, 0], None, false), // timerfd -> fd 4
                lsys(19, [2, 0, 0, 0, 0, 0], None, false), // eventfd2(2, 0) -> fd 5
                lsys(86, [4, 0, j_tspec, 0, 0, 0], None, false), // timerfd_settime
                lsys(
                    21,
                    [3, LINUX_EPOLL_CTL_ADD, 4, j_ep_ev_arm, 0, 0],
                    None,
                    false,
                ),
                lsys(22, [3, j_ep_out, 4, 10, 0, 0], None, false), // epoll_pwait -> 1
                lsys(73, [j_pollfds, 2, 0, 0, 0, 0], None, false), // ppoll -> 2 ready (fd4+fd5)
                lsys(199, [1, LINUX_SOCK_STREAM, 0, j_sv_buf, 0, 0], None, false), // socketpair -> 0 (fds 6, 7)
                // Clean-room ISA divergence checks (fos-58ky4):
                // aarch64 O_DIRECTORY is 0x4000 (-> -ENOTDIR on /dev/mcp), while x86_64's 0x10000 is not!
                lsys(
                    56,
                    [
                        at_fdcwd,
                        jp_dev_mcp,
                        linux_abi::aarch64::open::O_DIRECTORY,
                        0,
                        0,
                        0,
                    ],
                    None,
                    false,
                ),
                lsys(
                    56,
                    [
                        at_fdcwd,
                        jp_dev_mcp,
                        linux_abi::x86_64::open::O_DIRECTORY,
                        0,
                        0,
                        0,
                    ],
                    None,
                    false,
                ),
                lsys(57, [8, 0, 0, 0, 0, 0], None, false),
                // x86_64-only arch_prctl (158) has no aarch64 row -> -ENOSYS!
                lsys(158, [0; 6], None, false),
                lsys(94, [0; 6], Some(0), false),
            ],
            false,
            Some(&mut j_io),
            Some(&mut j_arm_ram),
        );
        assert_eq!(ja_res, Ok(()));
        assert_eq!(
            ja_seen,
            [
                Seen::Start,
                Seen::Linux(3),
                Seen::Linux(4),
                Seen::Linux(5),
                Seen::Linux(0),
                Seen::Linux(0),
                Seen::Linux(1),
                Seen::Linux(2),
                Seen::Linux(0),
                Seen::Linux((-LINUX_ENOTDIR) as u64),
                Seen::Linux(8),
                Seen::Linux(0),
                Seen::Linux((-LINUX_ENOSYS) as u64),
                Seen::Retire,
            ]
        );
        assert_eq!(
            u32::from_le_bytes(
                j_arm_ram[j_off(j_ep_out)..j_off(j_ep_out) + 4]
                    .try_into()
                    .unwrap()
            ),
            LINUX_POLLIN
        );
        assert_eq!(
            u64::from_le_bytes(
                j_arm_ram[j_off(j_ep_out) + 8..j_off(j_ep_out) + 16]
                    .try_into()
                    .unwrap()
            ),
            0xCAFE_0002
        );

        // `fos-4954o` (`GFT.03 G1`): boot-conditioned CSPRNG for `AT_RANDOM` and `getrandom(2)`.
        // Proves: (1) two seeds give different streams, (2) same seed gives identical stream,
        // (3) two instances in one boot differ (`AT_RANDOM` and `getrandom`), (4) handoff slot
        // is wiped in place, (5) missing seed is refused with `-EAGAIN` without fallback,
        // (6) invalid flags return `-EINVAL`, on BOTH x86_64 and aarch64.
        let run_entropy_probe = |elf_bytes: &[u8],
                                 isa: TargetIsa,
                                 restart: bool,
                                 seed_opt: Option<&mut Option<[u8; 32]>>,
                                 script: &[LoadedStop]|
         -> (
            Result<(), &'static str>,
            std::vec::Vec<Seen>,
            std::vec::Vec<[u8; 16]>,
            std::vec::Vec<[u8; 32]>,
        ) {
            let mut seen = std::vec::Vec::new();
            let mut at_randoms = std::vec::Vec::new();
            let mut getrandoms = std::vec::Vec::new();
            let mut marker = std::string::String::new();
            let mut visits = [0; 2];
            let mut fixed = fixed_stop;
            let mut next = script.iter();
            let mut live_image: Option<LoadedImage> = None;
            let mut ram = Vec::new();
            let mut staged = false;
            let mut loaded = |step: LoadedStep<'_>| {
                match step {
                    LoadedStep::ReadUser { va, dst } => {
                        let img = live_image.ok_or("reason=loaded_order")?;
                        let Some(off) = img.user_slice_offset(WINDOW, va, dst.len(), false) else {
                            return Ok(LoadedStop::MemoryDenied);
                        };
                        if !dst.is_empty() {
                            dst.copy_from_slice(&ram[off..off + dst.len()]);
                        }
                        return Ok(LoadedStop::MemoryOk(dst.len()));
                    }
                    LoadedStep::WriteUser { va, src } => {
                        let img = live_image.ok_or("reason=loaded_order")?;
                        let Some(off) = img.user_slice_offset(WINDOW, va, src.len(), true) else {
                            return Ok(LoadedStop::MemoryDenied);
                        };
                        if !src.is_empty() {
                            ram[off..off + src.len()].copy_from_slice(src);
                        }
                        return Ok(LoadedStop::MemoryOk(src.len()));
                    }
                    LoadedStep::Stage { va, src } => {
                        return stage_into(&mut ram, &mut staged, va, src);
                    }
                    LoadedStep::Start(image) => {
                        assert!(core::mem::take(&mut staged));
                        let sp_off = (image.sp - WINDOW.base) as usize;
                        let word = |idx: usize| {
                            u64::from_le_bytes(
                                ram[sp_off + 8 * idx..sp_off + 8 * idx + 8]
                                    .try_into()
                                    .unwrap(),
                            )
                        };
                        let mut i = 4;
                        let mut at_rand = None;
                        while word(i) != 0 {
                            if word(i) == 25 {
                                let at = (word(i + 1) - WINDOW.base) as usize;
                                at_rand = Some(ram[at..at + 16].try_into().unwrap());
                            }
                            i += 2;
                        }
                        at_randoms.push(at_rand.expect("AT_RANDOM must be present"));
                        let rand_off = (b_rand - WINDOW.base) as usize;
                        ram[rand_off..rand_off + 32].fill(0xCC);
                        live_image = Some(*image);
                        seen.push(Seen::Start);
                    }
                    LoadedStep::AfterLinuxSyscall(ret) => seen.push(Seen::Linux(ret)),
                    LoadedStep::Kill => {
                        let rand_off = (b_rand - WINDOW.base) as usize;
                        getrandoms.push(ram[rand_off..rand_off + 32].try_into().unwrap());
                        live_image = None;
                        seen.push(Seen::Kill);
                        return Ok(LoadedStop::Retired);
                    }
                    LoadedStep::Retire => {
                        let rand_off = (b_rand - WINDOW.base) as usize;
                        getrandoms.push(ram[rand_off..rand_off + 32].try_into().unwrap());
                        live_image = None;
                        seen.push(Seen::Retire);
                        return Ok(LoadedStop::Retired);
                    }
                    _ => return Err("reason=loaded_order"),
                }
                next.next().copied().ok_or("reason=script_ended")
            };
            let mut audit = |_: &SerialAuditLine, _: Option<RegionId>| Ok(());
            let res = run_programs::<NoLoadedIo>(
                HEAP_PAGES,
                &mut |id| {
                    visits[id] += 1;
                    Ok(visits[id])
                },
                &mut marker,
                None,
                Some(UserProgram {
                    enter: &mut fixed,
                    handoff: None,
                }),
                Some(LoadedProgram {
                    enter: &mut loaded,
                    window: WINDOW,
                    elf: elf_bytes,
                    isa,
                    restart: restart.then_some(&mut audit as &mut SupervisionSink<'_>),
                    linux_personality: true,
                    services: None,
                    boot_entropy: seed_opt,
                }),
            );
            (res, seen, at_randoms, getrandoms)
        };
        let x86_rand_restart_script = [
            // Instance 1: getrandom(b_rand, 32, 0) -> 32, invalid flags -> -EINVAL, yield -> kill.
            lsys(318, [b_rand, 32, 0, 0, 0, 0], None, false),
            lsys(318, [b_rand, 32, 0x80, 0, 0, 0], None, false),
            lsys(318, [b_rand, 32, 0x06, 0, 0, 0], None, false),
            lsys(24, [0; 6], None, true),
            // Instance 2: getrandom(b_rand, 32, 0) -> 32, exit_group(0).
            lsys(318, [b_rand, 32, 0, 0, 0, 0], None, false),
            lsys(231, [0; 6], Some(0), false),
        ];
        let mut seed_a1 = Some([0x11u8; 32]);
        let (r_a1, s_a1, at_a1, gr_a1) = run_entropy_probe(
            &linux_elf,
            TargetIsa::X86_64,
            true,
            Some(&mut seed_a1),
            &x86_rand_restart_script,
        );
        assert_eq!(r_a1, Ok(()));
        assert_eq!(seed_a1, None, "boot entropy handoff slot must be wiped");
        assert_eq!(
            s_a1,
            [
                Seen::Start,
                Seen::Linux(32),
                Seen::Linux((-LINUX_EINVAL) as u64),
                Seen::Linux((-LINUX_EINVAL) as u64),
                Seen::Kill,
                Seen::Start,
                Seen::Linux(32),
                Seen::Retire,
            ]
        );
        assert_eq!(at_a1.len(), 2);
        assert_eq!(gr_a1.len(), 2);
        assert_ne!(at_a1[0], [0u8; 16]);
        assert_ne!(at_a1[1], [0u8; 16]);
        assert_ne!(
            at_a1[0], at_a1[1],
            "two instances in one boot must differ (AT_RANDOM)"
        );
        assert_ne!(gr_a1[0], [0u8; 32]);
        assert_ne!(gr_a1[1], [0u8; 32]);
        assert_ne!(
            gr_a1[0], gr_a1[1],
            "two instances in one boot must differ (getrandom)"
        );
        assert_ne!(
            &gr_a1[0][..16],
            &at_a1[0][..],
            "AT_RANDOM and getrandom must be independent"
        );

        // Same boot seed -> deterministic identical AT_RANDOM and getrandom streams.
        let mut seed_a2 = Some([0x11u8; 32]);
        let (r_a2, _, at_a2, gr_a2) = run_entropy_probe(
            &linux_elf,
            TargetIsa::X86_64,
            true,
            Some(&mut seed_a2),
            &x86_rand_restart_script,
        );
        assert_eq!(r_a2, Ok(()));
        assert_eq!(seed_a2, None);
        assert_eq!(at_a2, at_a1);
        assert_eq!(gr_a2, gr_a1);

        // Different boot seed -> different AT_RANDOM and getrandom streams for both instances.
        let mut seed_b = Some([0x22u8; 32]);
        let (r_b, _, at_b, gr_b) = run_entropy_probe(
            &linux_elf,
            TargetIsa::X86_64,
            true,
            Some(&mut seed_b),
            &x86_rand_restart_script,
        );
        assert_eq!(r_b, Ok(()));
        assert_eq!(seed_b, None);
        assert_ne!(at_b[0], at_a1[0]);
        assert_ne!(at_b[1], at_a1[1]);
        assert_ne!(gr_b[0], gr_a1[0]);
        assert_ne!(gr_b[1], gr_a1[1]);

        // Missing seed (`None` and `Some(&mut None)`) -> getrandom MUST fail closed with -EAGAIN!
        let missing_seed_script = [
            lsys(318, [b_rand, 32, 0, 0, 0, 0], None, false),
            lsys(318, [b_rand, 0, 0, 0, 0, 0], None, false),
            lsys(318, [b_rand, 32, 0x04, 0, 0, 0], None, false), // GRND_INSECURE still fails closed
            lsys(231, [0; 6], Some(0), false),
        ];
        for use_some_none in [false, true] {
            let mut empty_slot: Option<[u8; 32]> = None;
            let (r_m, s_m, at_m, gr_m) = run_entropy_probe(
                &linux_elf,
                TargetIsa::X86_64,
                false,
                use_some_none.then_some(&mut empty_slot),
                &missing_seed_script,
            );
            assert_eq!(r_m, Ok(()));
            assert_eq!(
                s_m,
                [
                    Seen::Start,
                    Seen::Linux((-LINUX_EAGAIN) as u64),
                    Seen::Linux((-LINUX_EAGAIN) as u64),
                    Seen::Linux((-LINUX_EAGAIN) as u64),
                    Seen::Retire,
                ]
            );
            assert_eq!(at_m, [[0u8; 16]]);
            assert_eq!(
                gr_m,
                [[0xCCu8; 32]],
                "refused getrandom must not overwrite user buffer"
            );
        }

        // AArch64 getrandom (nr=278): seeded determinism, distinctness, and missing-seed refusal.
        let arm_rand_script = [
            lsys(278, [b_rand, 32, 0, 0, 0, 0], None, false),
            lsys(94, [0; 6], Some(0), false),
        ];
        let mut arm_seed_1 = Some([0x33u8; 32]);
        let mut arm_seed_2 = Some([0x44u8; 32]);
        let (ra1, sa1, ata1, gra1) = run_entropy_probe(
            &arm_elf,
            TargetIsa::Aarch64,
            false,
            Some(&mut arm_seed_1),
            &arm_rand_script,
        );
        let (ra2, _, ata2, gra2) = run_entropy_probe(
            &arm_elf,
            TargetIsa::Aarch64,
            false,
            Some(&mut arm_seed_2),
            &arm_rand_script,
        );
        let (ram_res, sam_seen, _, gram_buf) =
            run_entropy_probe(&arm_elf, TargetIsa::Aarch64, false, None, &arm_rand_script);
        assert_eq!(ra1, Ok(()));
        assert_eq!(ra2, Ok(()));
        assert_eq!(ram_res, Ok(()));
        assert_eq!(arm_seed_1, None);
        assert_eq!(arm_seed_2, None);
        assert_eq!(sa1, [Seen::Start, Seen::Linux(32), Seen::Retire]);
        assert_ne!(ata1[0], ata2[0]);
        assert_ne!(gra1[0], gra2[0]);
        assert_eq!(
            sam_seen,
            [
                Seen::Start,
                Seen::Linux((-LINUX_EAGAIN) as u64),
                Seen::Retire
            ]
        );
        assert_eq!(gram_buf, [[0xCCu8; 32]]);

        // `fos-edx4x` (`NUC.12` / `FOS-INV-33`): native audit-degraded wiring to dispatcher & Warden.
        // 1. End-to-end Enforce mode succeeds and emits exact drops + refusal + gap-clear + recovery markers.
        let mut enforce_marker = std::string::String::new();
        let mut enforce_visits = [0u64; 2];
        let mut enforce_fixed = fixed_stop;
        let enforce_res = run_programs_with_audit_probe::<NoLoadedIo>(
            HEAP_PAGES,
            &mut |id| {
                enforce_visits[id] += 1;
                Ok(enforce_visits[id])
            },
            &mut enforce_marker,
            None,
            Some(UserProgram {
                enter: &mut enforce_fixed,
                handoff: None,
            }),
            None,
            Some(AuditDegradedProbe::Enforce),
        );
        assert_eq!(enforce_res, Ok(()));
        assert!(
            enforce_marker.ends_with(
                " retired=1 audit_degraded=1 td_drops=1 sup_drops=1 disp_refused=1 r2_refused=1 r3_refused=1 gap_kept=1 gap_cleared=1 recovered=1"
            ),
            "{enforce_marker}"
        );

        // 2. Seeded Ignore negative control fails closed with `reason=audit_degraded_ignored` and empty marker.
        let mut ignore_marker = std::string::String::new();
        let mut ignore_visits = [0u64; 2];
        let mut ignore_fixed = fixed_stop;
        let ignore_res = run_programs_with_audit_probe::<NoLoadedIo>(
            HEAP_PAGES,
            &mut |id| {
                ignore_visits[id] += 1;
                Ok(ignore_visits[id])
            },
            &mut ignore_marker,
            None,
            Some(UserProgram {
                enter: &mut ignore_fixed,
                handoff: None,
            }),
            None,
            Some(AuditDegradedProbe::Ignore),
        );
        assert_eq!(ignore_res, Err("reason=audit_degraded_ignored"));
        assert!(ignore_marker.is_empty(), "{ignore_marker}");

        // 3. Direct `dispatch_user` + live `EvidenceRuntime`: non-exempt call refused with AuditDegraded
        //    without running operation closure, while exempt `HANDLE_CLOSE_ID` proceeds.
        let mut eb = AllocBudget::unlimited();
        let mut ev_box = init_kernel_evidence(&mut eb).unwrap();
        let ev = &mut ev_box[0];
        for i in 0..5u64 {
            let _ = ev
                .emit_teardown_audit(1, ROOT_REGION, AuditKind::ForcedFinalization, i, &mut eb)
                .unwrap();
        }
        assert!(ev.audit_degraded());
        let mut disp = GatewayDispatcher::new();
        let mut sp = ProcessSpace::new(
            0x2000,
            Personality::Native,
            Some(GatewayMapping {
                base_va: 0x1000,
                mapping_id: 0x1000,
                sealed: true,
                pinned: true,
            }),
        )
        .unwrap();
        let dup_stop = UserStop {
            root: 0x2000,
            gateway: 0x1000,
            instruction: 0x1000 + 16 * u64::from(HANDLE_DUPLICATE_ID),
            handle: 0x1_0000_0000,
            mask: Rights::READ.bits(),
        };
        let mut ran_non_exempt = false;
        let dup_out = dispatch_user(
            &mut disp,
            &mut sp,
            ev,
            UserStep::AfterYield {
                handle: 0x1_0000_0000,
            },
            dup_stop,
            |_| {
                ran_non_exempt = true;
                AbiOutcome::Ok(0)
            },
        );
        assert_eq!(dup_out, Ok(AbiOutcome::Err(AbiErr::AuditDegraded)));
        assert!(!ran_non_exempt);
        let close_stop = UserStop {
            root: 0x2000,
            gateway: 0x1000,
            instruction: 0x1000 + 16 * u64::from(HANDLE_CLOSE_ID),
            handle: 0x1_0000_0000,
            mask: 0,
        };
        let mut ran_exempt = false;
        let close_out = dispatch_user(
            &mut disp,
            &mut sp,
            ev,
            UserStep::AfterDuplicateClose {
                handle: 0x1_0000_0000,
            },
            close_stop,
            |_| {
                ran_exempt = true;
                AbiOutcome::Ok(0)
            },
        );
        assert_eq!(close_out, Ok(AbiOutcome::Ok(0)));
        assert!(ran_exempt);

        // 4. Direct `KernelWarden` + live `EvidenceRuntime`: R2/R3 refused while degraded,
        //    seeded ignore caught (mints permit), drain(false) keeps refused, drain(true) restores!
        let mut w = KernelWarden::init(None, 77, &mut eb).unwrap();
        assert_eq!(
            w.authorize_fs_promote(2, "f.txt", b"a", ev.audit_degraded(), &mut eb),
            Err(WardenError::AuditDegraded)
        );
        assert_eq!(
            w.authorize_net_egress(LAB_GATEWAY, 18080, b"b", ev.audit_degraded(), &mut eb),
            Err(WardenError::AuditDegraded)
        );
        assert_eq!(w.engine.permits().len(), 0);
        assert_eq!(w.audit_degraded_denies, 2);
        let st = w.format_status(ev.audit_degraded(), &mut eb).unwrap();
        assert!(bytes_contain(&st, b"audit_degraded=1\n"));
        assert!(bytes_contain(&st, b"audit_degraded_denies=2\n"));
        // Seeded negative control on Warden alone: ignoring audit_degraded would mint a permit!
        let mut w_ignored = KernelWarden::init(None, 78, &mut eb).unwrap();
        assert!(
            w_ignored
                .authorize_fs_promote(2, "f.txt", b"a", false, &mut eb)
                .is_ok()
        );
        assert_eq!(w_ignored.engine.permits().len(), 1);
        // Drain without gap -> still degraded & refused; drain with gap -> cleared & recovered!
        assert!(!ev.witnessd_drain_and_record_gap(false).degraded_cleared);
        assert!(ev.audit_degraded());
        assert_eq!(
            w.authorize_net_egress(LAB_GATEWAY, 18080, b"c", ev.audit_degraded(), &mut eb),
            Err(WardenError::AuditDegraded)
        );
        let rep = ev.witnessd_drain_and_record_gap(true);
        assert!(rep.degraded_cleared);
        assert_eq!(
            rep.audit_drops_recorded[AuditKind::ForcedFinalization as usize],
            1
        );
        assert!(!ev.audit_degraded());
        assert!(
            w.authorize_fs_promote(2, "f.txt", b"d", ev.audit_degraded(), &mut eb)
                .is_ok()
        );
        assert!(
            w.authorize_net_egress(LAB_GATEWAY, 18080, b"e", ev.audit_degraded(), &mut eb)
                .is_ok()
        );
        assert_eq!(w.engine.permits().len(), 2);

        // 5. Allocation failure sweep on Enforce probe: every fail_at fails closed with empty marker!
        let mut enforce_ok = false;
        for nth in 1..=512 {
            let mut m = std::string::String::new();
            let mut v = [0u64; 2];
            let mut fx = fixed_stop;
            let r = run_programs_with_audit_probe::<NoLoadedIo>(
                HEAP_PAGES,
                &mut |id| {
                    v[id] += 1;
                    Ok(v[id])
                },
                &mut m,
                Some(nth),
                Some(UserProgram {
                    enter: &mut fx,
                    handoff: None,
                }),
                None,
                Some(AuditDegradedProbe::Enforce),
            );
            if r.is_ok() {
                assert!(m.contains("audit_degraded=1"));
                enforce_ok = true;
                break;
            }
            assert!(m.is_empty(), "audit probe allocation {nth}: {m}");
        }
        assert!(enforce_ok, "audit probe never reached a fully funded run");
    }

    #[test]
    fn supervisor_kills_the_first_instance_at_a_yield_and_restarts_it() {
        let elf = three_segment_elf(62, 6);
        let yields = call(THREAD_YIELD_ID, 0);
        let exit = call(THREAD_EXIT_ID, 0);
        // The first instance is killed at its first yield and never resumed;
        // the restart is a fresh start that runs to its exit.
        let (result, seen, marker) =
            boot_supervised(&elf, &[yields, yields, yields, exit], None, true);
        assert_eq!(result, Ok(()));
        assert_eq!(
            seen,
            [
                Seen::Start,
                Seen::Kill,
                Seen::Start,
                Seen::Yield,
                Seen::Yield,
                Seen::Retire
            ]
        );
        // Frame reports the kill; the ready record is the usual one.
        assert!(marker.ends_with(" exited=1 retired=1"), "{marker}");
        // Without supervision there is no kill.
        let (result, seen, _) = boot_loaded(&elf, &[yields, yields, exit], None);
        assert_eq!(result, Ok(()));
        assert!(!seen.contains(&Seen::Kill));
        // An instance that exits before the supervisor's kill, one refused
        // before it, and a restart that fails, each fail the boot, unmapped.
        let refused = LoadedStop::Refused {
            pc: WINDOW.base + 0x1010,
            syndrome: 6 << 32,
        };
        for (script, reason, frames) in [
            (
                &[exit][..],
                "reason=loaded_kill",
                &[Seen::Start, Seen::Retire][..],
            ),
            (
                &[refused][..],
                "reason=loaded_refused",
                &[Seen::Start, Seen::Retire][..],
            ),
            (
                &[yields, call(THREAD_EXIT_ID, 5)][..],
                "reason=loaded_status",
                &[Seen::Start, Seen::Kill, Seen::Start, Seen::Retire][..],
            ),
            (
                &[yields, yields, refused][..],
                "reason=loaded_refused",
                &[
                    Seen::Start,
                    Seen::Kill,
                    Seen::Start,
                    Seen::Yield,
                    Seen::Retire,
                ][..],
            ),
        ] {
            let (result, seen, marker) = boot_supervised(&elf, script, None, true);
            assert_eq!(result, Err(reason), "{script:?}");
            assert_eq!(seen, frames, "{script:?}");
            assert!(marker.is_empty(), "{script:?}");
        }
        // No allocation failure reaches ready, every started instance is
        // unmapped, and some strike after the kill.
        let script = [yields, yields, yields, exit];
        let mut after_kill = false;
        for nth in 1..=1024 {
            let (result, seen, marker) = boot_supervised(&elf, &script, Some(nth), true);
            if result.is_ok() {
                assert!(after_kill, "no allocation after the kill");
                return;
            }
            assert!(marker.is_empty(), "allocation {nth}");
            let starts = seen.iter().filter(|s| **s == Seen::Start).count();
            let unmapped = seen
                .iter()
                .filter(|s| matches!(s, Seen::Kill | Seen::Retire))
                .count();
            assert_eq!(starts, unmapped, "allocation {nth}: {seen:?}");
            after_kill |= seen.contains(&Seen::Kill);
        }
        panic!("never reached a fully funded supervised boot");
    }

    /// `fos-u1uu5`: what the log of one supervised boot must be. Frame's
    /// steps are the anchors: an instance is ready and faulted before it is
    /// unmapped, its region is closed after, and the replacement is granted
    /// only once the back-off's interrupt has come.
    #[test]
    fn init_supervisor_orders_the_native_restart() {
        let elf = three_segment_elf(62, 6);
        let yields = call(THREAD_YIELD_ID, 0);
        let exit = call(THREAD_EXIT_ID, 0);
        let boot = |script: &[LoadedStop], restart| {
            boot_logged::<NoLoadedIo>(&elf, script, None, restart, None, None)
        };
        let ((result, ..), log) = boot(&[yields, yields, yields, exit], true);
        assert_eq!(result, Ok(()));
        let lines: std::vec::Vec<&str> = log.lines().collect();
        let field = |event: &str, key: &str| -> u64 {
            let line = lines.iter().find(|line| line.starts_with(event)).unwrap();
            let value = line.split(' ').find_map(|f| f.strip_prefix(key));
            value.unwrap().parse().unwrap()
        };
        let closed = field("FOS_SVC:closed", "tick=");
        let granted = field("FOS_SVC:grant", "tick=");
        let first = field("FOS_SVC:start", "region=");
        let second = field("FOS_SVC:grant", "region=");
        assert_eq!(closed, 4 * DEFAULT_TIMESLICE_NS);
        // One slice of back-off and under a quarter of it in jitter.
        assert!((DEFAULT_TIMESLICE_NS..DEFAULT_TIMESLICE_NS * 5 / 4).contains(&(granted - closed)));
        assert_ne!(first, second);
        let record = |event: &str, seq, tick, region| {
            std::format!(
                "FOS_SVC:{event} arch=x86_64 attempt=a-1 seq={seq} tick={tick} service=3 region={region} pool=ordinary ok"
            )
        };
        let expected = [
            record("start", 1, closed, first),
            "enter".into(),
            record("ready", 2, closed, first),
            record("fault", 3, closed, first),
            "kill".into(),
            record("closed", 4, closed, first),
            "interrupt".into(),
            record("grant", 5, granted, second),
            record("restart", 6, granted, second),
            "enter".into(),
            record("ready", 7, granted, second),
            "resume".into(),
            "resume".into(),
            "retire".into(),
            record("stop", 8, granted, second),
        ];
        let at = expected.iter().zip(&lines).position(|(e, l)| e != l);
        assert_eq!((at, lines.len()), (None, expected.len()), "{log}");
        // An unsupervised boot has no records and no idle interrupt, and a
        // replacement that fails is never recorded as stopped.
        let (_, log) = boot(&[yields, yields, exit], false);
        assert_eq!(log, "enter\nresume\nresume\nretire\n");
        let ((result, ..), log) = boot(&[yields, call(THREAD_EXIT_ID, 5)], true);
        assert_eq!(result, Err("reason=loaded_status"));
        assert!(log.ends_with("enter\nretire\n"), "{log}");
    }

    /// `fos-u1uu5`: the supervisor refuses a replacement while the old
    /// region is open, for a region it did not bind, and past the manifest's
    /// restart limit.
    #[test]
    fn init_supervisor_refuses_overlap_and_a_second_restart() {
        const REFUSED: &str = "reason=loaded_supervise";
        let mut budget = AllocBudget::unlimited();
        let grant = Budget {
            cpu: 16,
            memory_guarantee: 64,
            memory_limit: 64,
            ..Budget::cost(64)
        };
        let mut root = RegionRuntime::with_budget(grant, true, PAGE as u32, &mut budget).unwrap();
        let mut sched =
            Scheduler::try_new(&[CpuTopology::uniform(0, 0, 0)], 8, &mut budget).unwrap();
        sched.bind_regions(&mut root).unwrap();
        let mut log = std::string::String::new();
        let mut waits = 0;
        {
            let mut sink = |line: &SerialAuditLine, region: Option<RegionId>| {
                write_supervision_line(&mut log, "aarch64", "b", line, region)
            };
            let mut idle = || {
                waits += 1;
                Ok(())
            };
            let mut boxed = LoadedSupervisor::boxed(b"elf", &mut sink, &mut budget).unwrap();
            let supervisor = &mut boxed[0];
            assert_eq!(
                supervisor.start(&mut sched, &mut idle, &mut budget),
                Ok(MAILBOX_RIGHTS)
            );
            supervisor.bind(7).unwrap();
            supervisor.yielded(&sched, true, &mut budget).unwrap();
            assert_eq!(
                supervisor.start(&mut sched, &mut idle, &mut budget),
                Err(REFUSED)
            );
            assert_eq!(supervisor.closed(&sched, 8, &mut budget), Err(REFUSED));
            supervisor.closed(&sched, 7, &mut budget).unwrap();
            assert_eq!(
                supervisor.start(&mut sched, &mut idle, &mut budget),
                Ok(MAILBOX_RIGHTS)
            );
            supervisor.bind(9).unwrap();
            supervisor.yielded(&sched, true, &mut budget).unwrap();
            supervisor.closed(&sched, 9, &mut budget).unwrap();
            assert_eq!(
                supervisor.start(&mut sched, &mut idle, &mut budget),
                Err(REFUSED)
            );
        }
        // Neither refusal before the closure waited; the limit's did.
        assert_eq!(waits, 2);
        let events: std::vec::Vec<&str> = log
            .lines()
            .map(|line| line.split(' ').next().unwrap())
            .collect();
        assert_eq!(
            events,
            [
                "FOS_SVC:start",
                "FOS_SVC:ready",
                "FOS_SVC:fault",
                "FOS_SVC:closed",
                "FOS_SVC:grant",
                "FOS_SVC:restart",
                "FOS_SVC:ready",
                "FOS_SVC:fault",
                "FOS_SVC:closed",
                "FOS_SVC:recovery",
            ]
        );
        assert!(
            log.lines()
                .last()
                .unwrap()
                .ends_with(" region=none pool=ordinary ok"),
            "{log}"
        );
    }

    #[test]
    fn loaded_program_failures_retire_it_and_fail_the_boot() {
        let elf = three_segment_elf(62, 6);
        let refused = LoadedStop::Refused {
            pc: WINDOW.base + 0x1010,
            syndrome: 6 << 32,
        };
        let moved = LoadedStop::Call {
            root: 0x4400_0000,
            id: THREAD_YIELD_ID,
            instruction: WINDOW.gateway + 160,
            argument: 0,
            mask: 0,
            args: [0; 4],
        };
        let off_site = LoadedStop::Call {
            root: 0x4300_0000,
            id: THREAD_YIELD_ID,
            instruction: WINDOW.gateway + 144,
            argument: 0,
            mask: 0,
            args: [0; 4],
        };
        let yields = call(THREAD_YIELD_ID, 0);
        let mut over_budget = std::vec![yields; LOADED_CALL_COUNT as usize];
        over_budget.push(call(THREAD_EXIT_ID, 0));
        for (script, reason) in [
            (&[call(THREAD_EXIT_ID, 5)][..], "reason=loaded_status"),
            (&[refused][..], "reason=loaded_refused"),
            (&[yields, refused][..], "reason=loaded_refused"),
            (&[yields, moved][..], "reason=loaded_gateway"),
            (&[off_site][..], "reason=loaded_gateway"),
            (&[call(13, 0)][..], "reason=loaded_call"),
            (&over_budget[..], "reason=loaded_accounting"),
        ] {
            let (result, seen, marker) = boot_loaded(&elf, script, None);
            assert_eq!(result, Err(reason), "{script:?}");
            assert_eq!(seen.first(), Some(&Seen::Start), "{script:?}");
            assert_eq!(seen.last(), Some(&Seen::Retire), "{script:?}");
            assert_eq!(
                seen.iter().filter(|s| **s == Seen::Retire).count(),
                1,
                "{script:?}"
            );
            assert!(marker.is_empty(), "{script:?}");
        }
        // A foreign image never reaches Frame.
        let (result, seen, _) = boot_loaded(&three_segment_elf(183, 6), &[], None);
        assert_eq!(result, Err("reason=loaded_elf"));
        assert!(seen.is_empty());
    }

    #[test]
    fn loaded_program_allocation_failures_never_reach_ready() {
        let elf = three_segment_elf(62, 6);
        // Every allocation of composition is charged, the stack's once.
        let counted = &mut AllocBudget::unlimited();
        compose_loaded(&elf, TargetIsa::X86_64, WINDOW, false, counted, [0x5A; 16]).unwrap();
        let reasons: std::vec::Vec<_> = (1..=counted.allocations)
            .map(|nth| {
                let short = &mut AllocBudget::fail_on(nth);
                compose_loaded(&elf, TargetIsa::X86_64, WINDOW, false, short, [0x5A; 16])
                    .map(|_| ())
                    .unwrap_err()
            })
            .collect();
        assert_eq!(
            reasons
                .iter()
                .filter(|&&r| r == "reason=loaded_memory")
                .count(),
            1,
            "{reasons:?}"
        );
        let full = [
            call(THREAD_YIELD_ID, 0),
            call(THREAD_YIELD_ID, 0),
            call(THREAD_EXIT_ID, 0),
        ];
        // Sweep admissions through the last allocation: no failure may
        // reach ready, and some must strike once the loaded program ran.
        let mut after_start = false;
        for nth in 1..=512 {
            let (result, seen, marker) = boot_loaded(&elf, &full, Some(nth));
            if result.is_ok() {
                assert_eq!(seen, [Seen::Start, Seen::Yield, Seen::Yield, Seen::Retire]);
                assert!(after_start, "no allocation after the loaded start");
                return;
            }
            assert!(marker.is_empty(), "allocation {nth}");
            if seen.first() == Some(&Seen::Start) {
                assert_eq!(seen.last(), Some(&Seen::Retire), "allocation {nth}");
                after_start = true;
            }
        }
        panic!("never reached a fully funded boot");
    }
}
