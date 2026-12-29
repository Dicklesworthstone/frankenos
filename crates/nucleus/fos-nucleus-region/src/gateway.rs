//! `NUC.17 G1` (`fos-0agt4`: `fos-fp06`, `fos-0wgt`, `fos-zn9w`):
//! Native ABI v0 sealed gateway dispatch (`DEC-10`, `DEC-35`), per-thread read-only
//! control page (`clock_read`, `checkpoint` with zero traps), bounded team deferral page,
//! Hybrid-to-Linux clean `exec` downgrade fencing, Appendix A.2 size-prefixed struct
//! checking, Appendix A.7 four-class outcome & retry-class error space, synchronous
//! refusal vs consumed invalid ring entry distinction, and deterministic ABI fuzz oracle.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::cx::LabelSet;
use crate::ring::{CompletionRing, Cqe, CqeStatus, RingError, Sqe};
use crate::shared::{At, Host, MemberKey, RegionTree, TableKey};
use crate::{CancelKind, RegionError, RegionRuntime};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{HandleValue, ObjectError, RegionId, RegionPhase, Rights, TableId};

/// Unstable Native ABI v0 version matching `abi/native.toml`.
pub const NATIVE_ABI_VERSION: u32 = 0;
pub const GATEWAY_STUB_STRIDE: u64 = 16;
pub const NATIVE_CALL_COUNT: u32 = 27;

/// Appendix A.7 retry classification for agents and generated stubs (never parse message text!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryClass {
    Never,
    AfterChange,
    Retry,
}

/// Appendix A.7 flat typed versioned `Err` codes matching `abi/native.toml` (no Linux errnos!).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiErr {
    InvalidArgument = 1,
    BadAddress = 2,
    BufferTooSmall = 3,
    OutOfRange = 4,
    Unsupported = 5,
    BadHandle = 16,
    WrongType = 17,
    AccessDenied = 18,
    Revoked = 19,
    PolicyDenied = 20,
    FlowDenied = 21,
    PermitRequired = 22,
    BadState = 32,
    NotFound = 33,
    AlreadyExists = 34,
    Busy = 35,
    Sealed = 36,
    RegionClosing = 37,
    StaleToken = 38,
    AuditDegraded = 39,
    NoMemory = 48,
    BudgetExhausted = 49,
    LimitExceeded = 50,
    RingFull = 51,
    WouldBlock = 52,
    NoSpace = 53,
    TimedOut = 64,
    IoError = 80,
    DataIntegrity = 81,
    PeerClosed = 82,
    ServerLost = 83,
    NotConnected = 84,
    ConnectionReset = 85,
    Unreachable = 86,
    AbiMismatch = 96,
    NotImplemented = 97,
}

impl AbiErr {
    pub const fn retry_class(self) -> RetryClass {
        match self {
            Self::InvalidArgument
            | Self::BadAddress
            | Self::OutOfRange
            | Self::Unsupported
            | Self::BadHandle
            | Self::WrongType
            | Self::AccessDenied
            | Self::Revoked
            | Self::AlreadyExists
            | Self::Sealed
            | Self::RegionClosing
            | Self::StaleToken
            | Self::LimitExceeded
            | Self::DataIntegrity
            | Self::PeerClosed
            | Self::AbiMismatch
            | Self::NotImplemented => RetryClass::Never,
            Self::BufferTooSmall
            | Self::PolicyDenied
            | Self::FlowDenied
            | Self::PermitRequired
            | Self::BadState
            | Self::NotFound
            | Self::BudgetExhausted
            | Self::NoSpace
            | Self::NotConnected => RetryClass::AfterChange,
            Self::Busy
            | Self::AuditDegraded
            | Self::NoMemory
            | Self::RingFull
            | Self::WouldBlock
            | Self::TimedOut
            | Self::IoError
            | Self::ServerLost
            | Self::ConnectionReset
            | Self::Unreachable => RetryClass::Retry,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanicOrigin {
    ThreadFault,
    ServerFault,
    ComponentFault,
    ObligationLeaked,
}

/// §10.6 / §A.7 four-class outcome: `Ok`, `Err`, `Cancelled`, `Panicked`!
/// Rule 1: `Err(TimedOut)` is call's own deadline; `Cancelled(Deadline)` is `Cx` deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiOutcome {
    Ok(u64),
    Err(AbiErr),
    Cancelled(CancelKind),
    Panicked(PanicOrigin),
}

/// Native v0 uses a 32-bit slot and a nonzero 32-bit generation.
pub fn encode_handle(value: HandleValue) -> Result<u64, AbiErr> {
    let slot = u32::try_from(value.slot).map_err(|_| AbiErr::LimitExceeded)?;
    let generation = u32::try_from(value.generation.0).map_err(|_| AbiErr::LimitExceeded)?;
    if generation == 0 {
        return Err(AbiErr::BadHandle);
    }
    Ok((u64::from(generation) << 32) | u64::from(slot))
}

pub fn decode_handle(bits: u64) -> Result<HandleValue, AbiErr> {
    if bits >> 32 == 0 {
        return Err(AbiErr::BadHandle);
    }
    Ok(HandleValue::new((bits as u32) as usize, bits >> 32))
}

/// What a program hears when the regions refuse its call.
impl From<RegionError> for AbiErr {
    fn from(error: RegionError) -> Self {
        match error {
            RegionError::Stale => Self::BadHandle,
            RegionError::Revoked => Self::Revoked,
            RegionError::Denied => Self::AccessDenied,
            RegionError::WrongKind => Self::WrongType,
            RegionError::Closing | RegionError::WrongPhase => Self::RegionClosing,
            RegionError::Busy => Self::Busy,
            RegionError::Exhausted => Self::BudgetExhausted,
            RegionError::NoSlot | RegionError::TooDeep => Self::LimitExceeded,
            RegionError::OutOfMemory => Self::NoMemory,
            _ => Self::BadState,
        }
    }
}

fn handle_error(error: ObjectError) -> AbiErr {
    match error {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleOperation {
    Close,
    Duplicate(Rights),
    Replace(Rights),
}

/// What a handle call has done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleReply {
    /// The new handle, as the program gets it.
    New(u64),
    /// The handle is gone. If it was the last one, its object can be gone too.
    Closed { object_ended: bool },
}

impl RegionTree {
    /// Execute an admitted handle operation. The kernel supplies the running thread
    /// and its table. Only the handle and the mask are user data.
    pub fn handle_call<H: Host>(
        &self,
        at: &At<'_, H>,
        who: MemberKey,
        table: TableKey,
        bits: u64,
        operation: HandleOperation,
        budget: &mut AllocBudget,
    ) -> Result<HandleReply, AbiErr> {
        let handle = decode_handle(bits)?;
        let new = match operation {
            HandleOperation::Close => {
                let object_ended = self.release(at, who, table, handle)?;
                return Ok(HandleReply::Closed { object_ended });
            }
            HandleOperation::Duplicate(mask) => {
                self.duplicate(at, who, table, handle, mask, budget)?
            }
            HandleOperation::Replace(mask) => self.replace(at, who, table, handle, mask, budget)?,
        };
        // This cannot refuse, or the old handle would be gone without a new one: no table
        // has a slot or a generation beyond 32 bits (`RegionTree::make_table`).
        encode_handle(new).map(HandleReply::New)
    }
}

impl RegionRuntime {
    /// Execute an admitted handle operation. The running thread supplies
    /// the region and table. Only the opaque handle and mask are user data.
    pub fn native_handle_call(
        &mut self,
        region: RegionId,
        table: TableId,
        bits: u64,
        operation: HandleOperation,
        budget: &mut AllocBudget,
    ) -> AbiOutcome {
        let Ok(process) = self.core.account(region) else {
            return AbiOutcome::Err(AbiErr::BadState);
        };
        let Ok(entries) = self.objects.table(table) else {
            return AbiOutcome::Err(AbiErr::BadState);
        };
        if entries.process_id != process.process_id {
            return AbiOutcome::Err(AbiErr::AccessDenied);
        }
        if process.user_fenced()
            || matches!(process.phase, RegionPhase::Finalizing | RegionPhase::Closed)
            || (process.phase != RegionPhase::Open && operation != HandleOperation::Close)
        {
            return AbiOutcome::Err(AbiErr::RegionClosing);
        }
        if self.core.at_home(region).is_err() {
            return AbiOutcome::Err(AbiErr::Busy);
        }
        let Ok(value) = decode_handle(bits) else {
            return AbiOutcome::Err(AbiErr::BadHandle);
        };
        if let Some(slot) = entries.slots().get(value.slot)
            && slot.high_water_generation == value.generation.0
            && let fos_nucleus_object::SlotState::Occupied(entry) = slot.state
            && region != entry.owner
            && u64::try_from(region).ok() != Some(entries.process_id)
        {
            return AbiOutcome::Err(AbiErr::AccessDenied);
        }
        let result = match operation {
            HandleOperation::Close => self
                .objects
                .release(&mut self.core, table, value, budget)
                .map(|()| 0)
                .map_err(handle_error),
            HandleOperation::Duplicate(mask) | HandleOperation::Replace(mask) => {
                // An encoding failure after replacement would consume the
                // caller's only reference without returning its successor.
                if entries.max_generation > u64::from(u32::MAX)
                    || entries.max_slots.saturating_sub(1) > u32::MAX as usize
                {
                    return AbiOutcome::Err(AbiErr::LimitExceeded);
                }
                let published = if matches!(operation, HandleOperation::Replace(_)) {
                    self.objects
                        .replace(&mut self.core, table, value, mask, budget)
                } else {
                    self.objects
                        .duplicate(&mut self.core, table, value, mask, budget)
                };
                published.map_err(handle_error).and_then(encode_handle)
            }
        };
        match result {
            Ok(value) => AbiOutcome::Ok(value),
            Err(error) => AbiOutcome::Err(error),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Personality {
    Native,
    Hybrid,
    Linux,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallKind {
    Sync,
    Blocking,
    NoTrap,
}

/// Static table entry mirroring `abi/native.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeCallDescriptor {
    pub number: u32,
    pub name: &'static str,
    pub kind: CallKind,
    pub stub_offset: u64,
    pub expected_arg_bytes: u32,
    pub exempt_from_audit_degraded: bool,
}

pub const NATIVE_CALL_TABLE: [NativeCallDescriptor; 27] = [
    NativeCallDescriptor {
        number: 0,
        name: "abi_query",
        kind: CallKind::Sync,
        stub_offset: 0,
        expected_arg_bytes: 16,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 1,
        name: "handle_close",
        kind: CallKind::Sync,
        stub_offset: 16,
        expected_arg_bytes: 16,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 2,
        name: "handle_duplicate",
        kind: CallKind::Sync,
        stub_offset: 32,
        expected_arg_bytes: 24,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 3,
        name: "handle_replace",
        kind: CallKind::Sync,
        stub_offset: 48,
        expected_arg_bytes: 24,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 4,
        name: "handle_revoke",
        kind: CallKind::Sync,
        stub_offset: 64,
        expected_arg_bytes: 16,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 5,
        name: "region_open",
        kind: CallKind::Sync,
        stub_offset: 80,
        expected_arg_bytes: 64,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 6,
        name: "region_close",
        kind: CallKind::Sync,
        stub_offset: 96,
        expected_arg_bytes: 16,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 7,
        name: "thread_control_page",
        kind: CallKind::Sync,
        stub_offset: 112,
        expected_arg_bytes: 8,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 8,
        name: "process_exit",
        kind: CallKind::Sync,
        stub_offset: 128,
        expected_arg_bytes: 8,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 9,
        name: "thread_exit",
        kind: CallKind::Sync,
        stub_offset: 144,
        expected_arg_bytes: 8,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 10,
        name: "thread_yield",
        kind: CallKind::Sync,
        stub_offset: 160,
        expected_arg_bytes: 8,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 11,
        name: "ring_create",
        kind: CallKind::Sync,
        stub_offset: 176,
        expected_arg_bytes: 32,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 12,
        name: "ring_enter",
        kind: CallKind::Blocking,
        stub_offset: 192,
        expected_arg_bytes: 32,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 13,
        name: "ring_control",
        kind: CallKind::Sync,
        stub_offset: 208,
        expected_arg_bytes: 32,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 14,
        name: "channel_create",
        kind: CallKind::Sync,
        stub_offset: 224,
        expected_arg_bytes: 24,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 15,
        name: "channel_send",
        kind: CallKind::Sync,
        stub_offset: 240,
        expected_arg_bytes: 40,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 16,
        name: "channel_receive",
        kind: CallKind::Blocking,
        stub_offset: 256,
        expected_arg_bytes: 40,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 17,
        name: "channel_call",
        kind: CallKind::Blocking,
        stub_offset: 272,
        expected_arg_bytes: 48,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 18,
        name: "channel_reply",
        kind: CallKind::Sync,
        stub_offset: 288,
        expected_arg_bytes: 40,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 19,
        name: "channel_reply_and_receive",
        kind: CallKind::Blocking,
        stub_offset: 304,
        expected_arg_bytes: 56,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 20,
        name: "port_create",
        kind: CallKind::Sync,
        stub_offset: 320,
        expected_arg_bytes: 16,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 21,
        name: "port_wait",
        kind: CallKind::Blocking,
        stub_offset: 336,
        expected_arg_bytes: 32,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 22,
        name: "wait",
        kind: CallKind::Blocking,
        stub_offset: 352,
        expected_arg_bytes: 32,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 23,
        name: "wake",
        kind: CallKind::Sync,
        stub_offset: 368,
        expected_arg_bytes: 32,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 24,
        name: "entropy_read",
        kind: CallKind::Sync,
        stub_offset: 384,
        expected_arg_bytes: 16,
        exempt_from_audit_degraded: false,
    },
    NativeCallDescriptor {
        number: 25,
        name: "clock_read",
        kind: CallKind::NoTrap,
        stub_offset: 400,
        expected_arg_bytes: 8,
        exempt_from_audit_degraded: true,
    },
    NativeCallDescriptor {
        number: 26,
        name: "checkpoint",
        kind: CallKind::NoTrap,
        stub_offset: 416,
        expected_arg_bytes: 8,
        exempt_from_audit_degraded: true,
    },
];

const _: () = {
    let mut i = 0usize;
    while i < NATIVE_CALL_TABLE.len() {
        assert!(NATIVE_CALL_TABLE[i].number == i as u32);
        assert!(NATIVE_CALL_TABLE[i].stub_offset == (i as u64) * GATEWAY_STUB_STRIDE);
        i += 1;
    }
};

/// §10.1 per-thread read-only control page (written by kernel, read by user without trapping!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlPage {
    pub generation: u64,
    pub cancel_pending: bool,
    pub cancel_kind: Option<CancelKind>,
    pub coarse_budget_cost: u64,
    pub coarse_budget_cpu: u64,
    pub deadline_ns: u64,
    pub cpu_id: u32,
    pub team_generation: u64,
    pub team_running: bool,
    pub clone_generation: u64,
    pub clock_now_ns: u64,
}

/// Zero-trap `clock_read` (`§10.1`, `§A.4`): reads monotonic clock from read-only control page.
pub const fn gateway_clock_read(page: &ControlPage) -> u64 {
    page.clock_now_ns
}

/// Zero-trap `checkpoint` (`§10.1`, `§A.4`): observes cancellation state without trapping!
pub const fn gateway_checkpoint(page: &ControlPage) -> AbiOutcome {
    if page.cancel_pending {
        match page.cancel_kind {
            Some(kind) => AbiOutcome::Cancelled(kind),
            None => AbiOutcome::Cancelled(CancelKind::User),
        }
    } else {
        AbiOutcome::Ok(0)
    }
}

/// §10.1 per-team user-writable deferral page (bounds-checked and grace-capped by kernel!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TeamPage {
    pub barrier_mark: u64,
    pub requested_deferral_ns: u64,
}

/// Kernel bounds-checked preemption deferral: NEVER exceeds `grace_cap_ns` regardless of user write!
pub const fn bounded_team_deferral_ns(page: &TeamPage, grace_cap_ns: u64) -> u64 {
    if page.requested_deferral_ns > grace_cap_ns {
        grace_cap_ns
    } else {
        page.requested_deferral_ns
    }
}

/// Sealed gateway mapping descriptor (`DEC-35`, `§10.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayMapping {
    pub base_va: u64,
    pub mapping_id: u64,
    pub sealed: bool,
    pub pinned: bool,
}

/// Process address-space personality & gateway binding (`fos-fp06`, `DEC-35`).
#[derive(Clone, Debug)]
pub struct ProcessSpace {
    pub as_id: u64,
    pub as_generation: u64,
    pub personality: Personality,
    pub gateway: Option<GatewayMapping>,
    pub has_seccomp_or_tracer: bool,
    pub live_ring_gens: FallibleVec<u64>,
    pub live_native_handles: FallibleVec<u64>,
    pub first_exit_code: Option<i32>,
}

impl ProcessSpace {
    pub fn new(
        as_id: u64,
        personality: Personality,
        gateway: Option<GatewayMapping>,
    ) -> Result<Self, AbiErr> {
        // Pure Linux address space MUST NEVER hold a live native gateway!
        if personality == Personality::Linux && gateway.is_some() {
            return Err(AbiErr::AccessDenied);
        }
        Ok(Self {
            as_id,
            as_generation: 1,
            personality,
            gateway,
            has_seccomp_or_tracer: false,
            live_ring_gens: FallibleVec::new(),
            live_native_handles: FallibleVec::new(),
            first_exit_code: None,
        })
    }

    pub fn attach_ring(&mut self, ring_gen: u64, budget: &mut AllocBudget) -> Result<(), AbiErr> {
        if self.personality == Personality::Linux {
            return Err(AbiErr::AccessDenied);
        }
        self.live_ring_gens
            .try_push(ring_gen, budget)
            .map_err(|_| AbiErr::NoMemory)
    }

    pub fn attach_handle(&mut self, handle: u64, budget: &mut AllocBudget) -> Result<(), AbiErr> {
        if self.personality == Personality::Linux {
            return Err(AbiErr::AccessDenied);
        }
        if handle == 0 {
            return Err(AbiErr::BadHandle);
        }
        self.live_native_handles
            .try_push(handle, budget)
            .map_err(|_| AbiErr::NoMemory)
    }

    /// §10.1: Reject Linux-only sandbox installation (`seccomp` / `Landlock`) on Hybrid!
    pub fn install_linux_sandbox(&mut self) -> AbiOutcome {
        match self.personality {
            Personality::Linux => {
                self.has_seccomp_or_tracer = true;
                AbiOutcome::Ok(0)
            }
            Personality::Hybrid | Personality::Native => AbiOutcome::Err(AbiErr::Unsupported),
        }
    }

    /// §10.1: Clean Linux `exec` downgrade atomically fences threads, mappings, gateway (`AT_FOS_GATEWAY`),
    /// rings, and inherited native handles BEFORE untrusted Linux code runs!
    pub fn downgrade_to_linux_exec(&mut self) -> AbiOutcome {
        self.personality = Personality::Linux;
        self.as_generation += 1;
        self.gateway = None;
        self.live_ring_gens.clear();
        self.live_native_handles.clear();
        AbiOutcome::Ok(self.as_generation)
    }

    /// §10.1: NEVER promote a Linux process back to Hybrid or Native via exec, fork, ptrace, or shared VM!
    pub fn attempt_promote(&self, _target: Personality) -> AbiOutcome {
        AbiOutcome::Err(AbiErr::AccessDenied)
    }
}

/// Trap frame submitted to the sealed gateway dispatcher (`DEC-35`, `fos-fp06`, `fos-0wgt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrapRequest {
    pub trap_pc: u64,
    pub observed_mapping_id: u64,
    pub observed_as_gen: u64,
    pub abi_version: u32,
    pub call_number: u32,
    pub handle: u64,
    pub arg_size_bytes: u32,
    pub unknown_tail_nonzero: bool,
    pub reserved_flags: u64,
    pub call_deadline_expired: bool,
    pub cx_deadline_expired: bool,
    pub audit_degraded: bool,
    pub ring_gen_operand: Option<u64>,
}

/// Disposition returned by the gateway trap entry (`DEC-35`, `§10.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapDisposition {
    /// Authorized Native or Hybrid gateway dispatch completed with typed Appendix A.7 `AbiOutcome`.
    NativeDispatched {
        call_name: &'static str,
        outcome: AbiOutcome,
    },
    /// Linux trap (or Hybrid off-gateway trap) routed to Graft with raw registers intact!
    RouteToGraft {
        raw_registers_preserved: bool,
        seccomp_pre_lookup: bool,
    },
    /// Native trap outside the sealed gateway (or copied stub / unsealed mapping / stale AS gen) faults!
    FaultOffGateway,
}

/// Result of comparing synchronous refusal vs consumed invalid ring entry (`fos-0wgt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncVsRingComparison {
    pub sync_outcome: AbiOutcome,
    pub sync_cqes_emitted: usize,
    pub ring_admitted: usize,
    pub ring_cqe: Cqe,
}

/// `NUC.17 G1` sealed gateway dispatcher (`DEC-35`, `§10.1`, `§10.2`, `§10.6`, `§A.2`, `§A.7`).
pub struct GatewayDispatcher {
    privileged_dispatches: u64,
    graft_routes: u64,
    off_gateway_faults: u64,
    abi_mismatches: u64,
}

impl Default for GatewayDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewayDispatcher {
    pub const fn new() -> Self {
        Self {
            privileged_dispatches: 0,
            graft_routes: 0,
            off_gateway_faults: 0,
            abi_mismatches: 0,
        }
    }

    pub const fn privileged_dispatches(&self) -> u64 {
        self.privileged_dispatches
    }

    pub const fn graft_routes(&self) -> u64 {
        self.graft_routes
    }

    pub const fn off_gateway_faults(&self) -> u64 {
        self.off_gateway_faults
    }

    pub const fn abi_mismatches(&self) -> u64 {
        self.abi_mismatches
    }

    /// Standalone routing model for the NUC.17 lab. Except for abi_query
    /// and process_exit it observes admission only. Live callers supply
    /// their operations through dispatch_with.
    pub fn dispatch_trap(
        &mut self,
        space: &mut ProcessSpace,
        req: &TrapRequest,
    ) -> TrapDisposition {
        self.dispatch_with(space, req, |space, desc| {
            let value = match desc.number {
                0 => u64::from(NATIVE_ABI_VERSION),
                8 => *space.first_exit_code.get_or_insert(req.handle as i32) as u64,
                _ => 0,
            };
            AbiOutcome::Ok(value)
        })
    }

    /// DEC-35. Invoke the kernel operation exactly once after all admission
    /// checks. Forward its outcome verbatim, including synchronous errors.
    pub fn dispatch_with(
        &mut self,
        space: &mut ProcessSpace,
        req: &TrapRequest,
        operation: impl FnOnce(&mut ProcessSpace, &NativeCallDescriptor) -> AbiOutcome,
    ) -> TrapDisposition {
        // 1. Pure Linux NEVER enters the native gateway — even at the former gateway VA or copied stub!
        if space.personality == Personality::Linux {
            self.graft_routes += 1;
            return TrapDisposition::RouteToGraft {
                raw_registers_preserved: true,
                seccomp_pre_lookup: space.has_seccomp_or_tracer,
            };
        }

        // 2. Verify exact sealed & pinned gateway site + mapping identity + AS generation!
        let site_valid = match space.gateway {
            Some(gw) if gw.sealed && gw.pinned => {
                let offset = req.trap_pc.checked_sub(gw.base_va);
                match offset {
                    Some(off)
                        if req.observed_mapping_id == gw.mapping_id
                            && req.observed_as_gen == space.as_generation
                            && off.is_multiple_of(GATEWAY_STUB_STRIDE)
                            && (off / GATEWAY_STUB_STRIDE) < u64::from(NATIVE_CALL_COUNT) =>
                    {
                        Some((off / GATEWAY_STUB_STRIDE) as u32)
                    }
                    _ => None,
                }
            }
            _ => None,
        };

        let Some(stub_call_num) = site_valid else {
            return match space.personality {
                Personality::Hybrid => {
                    // §10.1: Hybrid trap outside the sealed gateway goes to Graft with raw registers!
                    self.graft_routes += 1;
                    TrapDisposition::RouteToGraft {
                        raw_registers_preserved: true,
                        seccomp_pre_lookup: false,
                    }
                }
                Personality::Native => {
                    // §10.1: Off-gateway Native trap (including copied gateway instructions) faults!
                    self.off_gateway_faults += 1;
                    TrapDisposition::FaultOffGateway
                }
                Personality::Linux => unreachable!(),
            };
        };

        // 3. Reject unknown ABI version BEFORE dispatching any privileged operation (`fos-fp06`)!
        if req.abi_version != NATIVE_ABI_VERSION {
            self.abi_mismatches += 1;
            return TrapDisposition::NativeDispatched {
                call_name: "abi_mismatch",
                outcome: AbiOutcome::Err(AbiErr::AbiMismatch),
            };
        }

        // 4. Reject unknown syscall numbers OR mismatch between stub site & call number!
        if req.call_number >= NATIVE_CALL_COUNT || req.call_number != stub_call_num {
            return TrapDisposition::NativeDispatched {
                call_name: "unknown",
                outcome: AbiOutcome::Err(AbiErr::NotImplemented),
            };
        }

        let desc = &NATIVE_CALL_TABLE[req.call_number as usize];

        // 5. Reject non-zero reserved bits (`§A.2`)!
        if req.reserved_flags != 0 {
            return TrapDisposition::NativeDispatched {
                call_name: desc.name,
                outcome: AbiOutcome::Err(AbiErr::InvalidArgument),
            };
        }

        // 6. Appendix A.2 size-prefixed struct rule:
        //    - shorter older struct accepted with defaults
        //    - longer struct with NON-ZERO unknown tail rejected with UNSUPPORTED!
        if req.arg_size_bytes > desc.expected_arg_bytes && req.unknown_tail_nonzero {
            return TrapDisposition::NativeDispatched {
                call_name: desc.name,
                outcome: AbiOutcome::Err(AbiErr::Unsupported),
            };
        }

        // 7. Appendix A.7 rule 1: NEVER conflate `Cx` deadline (`Cancelled(Deadline)`) with call deadline (`Err(TimedOut)`)!
        if req.cx_deadline_expired {
            return TrapDisposition::NativeDispatched {
                call_name: desc.name,
                outcome: AbiOutcome::Cancelled(CancelKind::Deadline),
            };
        }
        if req.call_deadline_expired {
            return TrapDisposition::NativeDispatched {
                call_name: desc.name,
                outcome: AbiOutcome::Err(AbiErr::TimedOut),
            };
        }

        // 8. §10.2: Audit backpressure is a synchronous pre-admission refusal for kind S
        //    (revocation & teardown retain their non-waiting reserve path)!
        if req.audit_degraded && desc.kind == CallKind::Sync && !desc.exempt_from_audit_degraded {
            return TrapDisposition::NativeDispatched {
                call_name: desc.name,
                outcome: AbiOutcome::Err(AbiErr::AuditDegraded),
            };
        }

        // 9. Stale ring generation check (e.g. after Hybrid -> Linux downgrade or ring recreation)!
        if let Some(rg) = req.ring_gen_operand
            && !space.live_ring_gens.as_slice().contains(&rg)
        {
            return TrapDisposition::NativeDispatched {
                call_name: desc.name,
                outcome: AbiOutcome::Err(AbiErr::StaleToken),
            };
        }

        // 10. Handle-bearing calls MUST reject zero handle (`§A.2`: zero is never a valid handle)!
        let needs_handle = matches!(desc.number, 1..=6 | 12 | 13 | 15..=19 | 21);
        if needs_handle && req.handle == 0 {
            return TrapDisposition::NativeDispatched {
                call_name: desc.name,
                outcome: AbiOutcome::Err(AbiErr::BadHandle),
            };
        }

        // 11. No-trap control-page entry points (`clock_read`, `checkpoint`) never execute privileged
        //     kernel transitions; trapping onto them returns Unsupported cleanly!
        if desc.kind == CallKind::NoTrap {
            return TrapDisposition::NativeDispatched {
                call_name: desc.name,
                outcome: AbiOutcome::Err(AbiErr::Unsupported),
            };
        }

        // Authorized native dispatch!
        self.privileged_dispatches += 1;
        TrapDisposition::NativeDispatched {
            call_name: desc.name,
            outcome: operation(space, desc),
        }
    }

    /// `fos-0wgt`: Directly compare a synchronous refusal (immediate error, 0 CQEs) against a
    /// consumed invalid ring entry (admitted by `ring_enter`, emits exact 1 identified terminal CQE)!
    #[allow(clippy::too_many_arguments)]
    pub fn compare_sync_refusal_vs_invalid_ring_entry(
        &mut self,
        space: &mut ProcessSpace,
        ring: &mut CompletionRing,
        caller_region: RegionId,
        caller_rights: Rights,
        caller_label: LabelSet,
        invalid_sqe: Sqe,
        budget: &mut AllocBudget,
    ) -> Result<SyncVsRingComparison, RingError> {
        let gw = space.gateway.ok_or(RingError::RingClosed)?;
        let cqe_before = ring.total_cqes_emitted();
        // A. Synchronous refusal: `handle_close` with handle=0 -> immediate `BadHandle`, 0 CQEs!
        let sync_req = TrapRequest {
            trap_pc: gw.base_va + 16, // handle_close
            observed_mapping_id: gw.mapping_id,
            observed_as_gen: space.as_generation,
            abi_version: NATIVE_ABI_VERSION,
            call_number: 1,
            handle: 0,
            arg_size_bytes: 16,
            unknown_tail_nonzero: false,
            reserved_flags: 0,
            call_deadline_expired: false,
            cx_deadline_expired: false,
            audit_degraded: false,
            ring_gen_operand: None,
        };
        let sync_outcome = match self.dispatch_trap(space, &sync_req) {
            TrapDisposition::NativeDispatched { outcome, .. } => outcome,
            _ => AbiOutcome::Err(AbiErr::AccessDenied),
        };
        let sync_cqes_emitted = (ring.total_cqes_emitted() - cqe_before) as usize;
        let cqe_before_ring = ring.total_cqes_emitted();

        // B. Consumed invalid ring entry: `ring_enter` consumes the SQE and emits exact 1 identified CQE!
        let seq = ring.user_publish_sqe(invalid_sqe)?;
        let enter = ring.ring_enter(
            ring.header().owner_as_gen,
            ring.header().owner_domain,
            caller_region,
            caller_rights,
            caller_label,
            0,
            budget,
        )?;
        if ring.total_cqes_emitted() != cqe_before_ring + 1 {
            return Err(RingError::InvariantViolation(
                "invalid ring entry did not emit exactly 1 CQE",
            ));
        }
        let unread = ring.unread_cqes();
        let cqe = unread
            .checked_sub(1)
            .and_then(|idx| ring.peek_unread_cqe(idx))
            .ok_or(RingError::InvariantViolation(
                "missing CQE for consumed invalid SQE",
            ))?;
        if cqe.user_data != invalid_sqe.user_data
            || cqe.sq_seq != seq
            || cqe.status != CqeStatus::InvalidOperand
        {
            return Err(RingError::InvariantViolation(
                "invalid ring entry CQE lacked identity or InvalidOperand status",
            ));
        }
        Ok(SyncVsRingComparison {
            sync_outcome,
            sync_cqes_emitted,
            ring_admitted: enter.admitted,
            ring_cqe: cqe,
        })
    }
}

/// Deterministic `NUC.17` ABI fuzz campaign in the lab (`fos-0agt4`):
/// proves ZERO unauthorized dispatches across Linux, copied stubs, unknown versions,
/// reserved bits, and non-zero extension tails over `iterations` seeded adversarial traps!
pub fn run_abi_fuzz_campaign(seed: u64, iterations: u32) -> Result<u32, &'static str> {
    let mut state = seed;
    let mut next = || -> u64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    let gw = GatewayMapping {
        base_va: 0x0000_7FFF_F000_0000,
        mapping_id: 0xABCD,
        sealed: true,
        pinned: true,
    };
    let mut disp = GatewayDispatcher::new();
    let mut tested = 0u32;

    for _ in 0..iterations {
        let r = next();
        let pers = match r % 3 {
            0 => Personality::Linux,
            1 => Personality::Hybrid,
            _ => Personality::Native,
        };
        let mut space = ProcessSpace::new(
            1,
            pers,
            if pers == Personality::Linux {
                None
            } else {
                Some(gw)
            },
        )
        .map_err(|_| "space init")?;
        let copied_stub = (r & 0x10) != 0;
        let bad_version = (r & 0x20) != 0;
        let bad_reserved = (r & 0x40) != 0;
        let bad_tail = (r & 0x80) != 0;
        let call_num = ((r >> 8) as u32) % 32;
        let trap_pc = if copied_stub {
            0x0000_0000_0040_1000 + u64::from(call_num) * GATEWAY_STUB_STRIDE
        } else {
            gw.base_va + u64::from(call_num) * GATEWAY_STUB_STRIDE
        };
        let req = TrapRequest {
            trap_pc,
            observed_mapping_id: if copied_stub { 0x9999 } else { gw.mapping_id },
            observed_as_gen: space.as_generation,
            abi_version: if bad_version { 99 } else { NATIVE_ABI_VERSION },
            call_number: call_num,
            handle: 1,
            arg_size_bytes: if bad_tail { 256 } else { 8 },
            unknown_tail_nonzero: bad_tail,
            reserved_flags: if bad_reserved { 1 } else { 0 },
            call_deadline_expired: false,
            cx_deadline_expired: false,
            audit_degraded: false,
            ring_gen_operand: None,
        };
        let priv_before = disp.privileged_dispatches();
        let out = disp.dispatch_trap(&mut space, &req);
        let priv_after = disp.privileged_dispatches();
        let must_not_dispatch = pers == Personality::Linux
            || copied_stub
            || bad_version
            || bad_reserved
            || bad_tail
            || call_num >= NATIVE_CALL_COUNT
            || NATIVE_CALL_TABLE[call_num as usize].kind == CallKind::NoTrap;
        if must_not_dispatch && priv_after != priv_before {
            return Err("ABI fuzz detected unauthorized privileged dispatch!");
        }
        if pers == Personality::Linux && !matches!(out, TrapDisposition::RouteToGraft { .. }) {
            return Err("Linux trap did not route to Graft");
        }
        if pers == Personality::Native && copied_stub && out != TrapDisposition::FaultOffGateway {
            return Err("Native copied stub did not fault off-gateway");
        }
        tested += 1;
    }
    Ok(tested)
}
